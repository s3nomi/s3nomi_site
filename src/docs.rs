//! Developer documentation: out-of-band reads using the coordinate metadata
//! the S3nomi gateway returns. Derived from the s3nomi gateway source
//! (`gateway.rs`, `manifest.rs`).

use crate::app::PageMeta;
use leptos::prelude::*;
use leptos_router::components::A;

const SYNC_PUT: &str = r#"import os
import boto3
from botocore.config import Config

s3 = boto3.client(
    "s3",
    endpoint_url=os.environ.get("AWS_ENDPOINT_URL", "https://s3.s3nomi.net"),
    region_name="us-east-1",
    aws_access_key_id=os.environ["AWS_ACCESS_KEY_ID"],
    aws_secret_access_key=os.environ["AWS_SECRET_ACCESS_KEY"],
    # S3nomi supports both path-style (https://s3.s3nomi.net/{bucket}) and
    # virtual-hosted-style (https://{bucket}.s3.s3nomi.net) URLs; synchronous commits wait up to 240s by default.
    config=Config(s3={"addressing_style": "path"}, read_timeout=300),
)

# Request synchronous commit per call via x-amz-meta-s3nomi-sync: true
# (or attach request header x-s3nomi-sync: true / query ?sync=true).
# Add "s3nomi-standalone": "true" (or header x-s3nomi-standalone: true) to force
# an isolated 1-object container (12 MiB floor) suitable for S3S\x01 share capsules.
resp = s3.put_object(
    Bucket=os.environ["S3NOMI_BUCKET"],
    Key="backup.tar.enc",
    Body=ciphertext,
    Metadata={"s3nomi-sync": "true"},
)
h = resp["ResponseMetadata"]["HTTPHeaders"]

datamap      = h["x-amz-meta-datamap"].removeprefix("autonomi://")  # JSON text
batch_offset = int(h["x-amz-meta-batch-offset"])
file_length  = int(h["x-amz-meta-file-length"])
standalone   = h.get("x-amz-meta-standalone") == "true""#;

const HEAD: &str = r#"aws --endpoint-url "${AWS_ENDPOINT_URL:-https://s3.s3nomi.net}" \
  s3api head-object \
  --bucket "$S3NOMI_BUCKET" \
  --key backup.tar.enc

{
  "AcceptRanges": "bytes",
  "LastModified": "2026-10-14T22:41:07+00:00",
  "ContentLength": 1048576,
  "ETag": "\"6f4b9c1e8a2d4f073b5e1c9d8a7f6e5d4c3b2a1908f7e6d5c4b3a291807f6e5d\"",
  "Metadata": {
    "datamap": "autonomi://{\"child\":null,\"infos\":[...]}",
    "batch-offset": "0",
    "file-length": "1048576",
    "standalone": "false"
  }
}"#;

const MANIFEST: &str = r#"# Pipe x-api-key via stdin (-H @-) so AWS_SECRET_ACCESS_KEY never appears in ps/history.
# Inspect x-s3nomi-has-more / x-s3nomi-next-cursor headers and pass &cursor=sn1:... for
# subsequent pages, or pass ?format=ndjson for streaming NDJSON (always check every line
# and any trailing sentinel for {"s3nomi:stream-error": "..."}).
printf 'x-api-key: %s:%s\n' "$AWS_ACCESS_KEY_ID" "$AWS_SECRET_ACCESS_KEY" | \
  curl -fsS -H @- -D - \
    "${AWS_ENDPOINT_URL:-https://s3.s3nomi.net}/_s3nomi/manifest/${S3NOMI_BUCKET}?prefix=photos/&versions=true&limit=1000"

[
  {
    "key": "photos/2026/cat.jpg.enc",
    "size": 48213,
    "etag": "9b2cf535f27731c974343645a39853281d4e6f7a8b9c0d1e2f3a4b5c6d7e8f90",
    "datamap": "{\"child\":null,\"infos\":[]}",
    "datamap_json": { "child": null, "infos": [] },
    "batch_offset": 8192,
    "file_length": 48213,
    "standalone": false,
    "created_at": "2026-10-14T22:41:07.418293104+00:00",
    "version_id": "v1760481667418-1",
    "is_latest": true
  }
]"#;

const SHARES_AND_NOTICES: &str = r#"# 1. Create, list, or revoke a client-token-bound S3S\x01 share capsule (upload the target
#    object with x-s3nomi-standalone: true first; pipe credentials via stdin -H @-):
printf 'x-api-key: %s:%s\n' "$AWS_ACCESS_KEY_ID" "$AWS_SECRET_ACCESS_KEY" | \
  curl -fsS -H @- -H 'Content-Type: application/json' \
    -X POST "${AWS_ENDPOINT_URL:-https://s3.s3nomi.net}/_s3nomi/shares" \
    --data-binary @capsule_s3s01.json

printf 'x-api-key: %s:%s\n' "$AWS_ACCESS_KEY_ID" "$AWS_SECRET_ACCESS_KEY" | \
  curl -fsS -H @- "${AWS_ENDPOINT_URL:-https://s3.s3nomi.net}/_s3nomi/shares"

printf 'x-api-key: %s:%s\n' "$AWS_ACCESS_KEY_ID" "$AWS_SECRET_ACCESS_KEY" | \
  curl -fsS -H @- -X DELETE "${AWS_ENDPOINT_URL:-https://s3.s3nomi.net}/_s3nomi/shares/<share_id>"

# 2. Public zero-auth capsule fetch (the #<capsule_key> fragment stays client-side;
#    statutorily disabled shares return HTTP 451 Unavailable For Legal Reasons):
curl -fsS "${AWS_ENDPOINT_URL:-https://s3.s3nomi.net}/_s3nomi/shares/<share_id>" -o share.s3s

# Or decrypt and download directly out-of-band (route over Tor/VPN for P2P IP privacy):
s3nomi-cli open-share 'https://app.s3nomi.net/s/<share_id>#<capsule_key>' -o ./recovered-file

# 3. Poll zero-email account notices (also signaled in-band via x-s3nomi-pending-notices):
printf 'x-api-key: %s:%s\n' "$AWS_ACCESS_KEY_ID" "$AWS_SECRET_ACCESS_KEY" | \
  curl -fsS -H @- "${AWS_ENDPOINT_URL:-https://s3.s3nomi.net}/_s3nomi/notices""#;

const READ: &str = r#"// Cargo.toml (https://crates.io/crates/ant-core, https://github.com/WithAutonomi/ant-client):
// [dependencies]
// ant-core = "0.14.0"
// serde_json = "1"
// tokio = { version = "1", features = ["macros", "rt-multi-thread"] }

use ant_core::data::{Client, ClientConfig, DataMap};
use ant_core::network_defaults::bundled_bootstrap_seeds;

// 1. Connect a read-only Autonomi client using bundled mainnet QUIC bootstrap peers.
let seeds = bundled_bootstrap_seeds()?;
let client = Client::connect_multiaddrs(&seeds.quic, ClientConfig::default()).await?;

// 2. Parse the DataMap (`strip_prefix` handles both HTTP headers and manifest JSON).
let raw_map = item.datamap.strip_prefix("autonomi://").unwrap_or(&item.datamap);
let map: DataMap = serde_json::from_str(raw_map)?;

// 3. Fetch the container straight from the network and slice with checked arithmetic.
let container = client.data_download(&map).await?;
let start = usize::try_from(item.batch_offset)
    .map_err(|_| "invalid negative or oversized batch_offset")?;
let len = usize::try_from(item.file_length)
    .map_err(|_| "invalid negative or oversized file_length")?;
let end = start
    .checked_add(len)
    .ok_or("batch_offset + file_length overflowed usize")?;
let ciphertext = container
    .get(start..end)
    .ok_or("container shorter than batch_offset + file_length")?;

// 4. Decrypt with YOUR key. The gateway never has it.
let plaintext = decrypt(ciphertext, &my_key)?;"#;

/// Overflow-safe byte-slice extractor matching the `READ` developer snippet: validates non-negative
/// `i64` coordinate bounds via `usize::try_from`, checks `start + len` with `checked_add`, and
/// slices `container[start..end]` without truncation or arithmetic wraparound on 32-bit/WASM or 64-bit targets.
pub fn slice_container_object(
    container: &[u8],
    batch_offset: i64,
    file_length: i64,
) -> Result<&[u8], &'static str> {
    let start =
        usize::try_from(batch_offset).map_err(|_| "invalid negative or oversized batch_offset")?;
    let len =
        usize::try_from(file_length).map_err(|_| "invalid negative or oversized file_length")?;
    let end = start
        .checked_add(len)
        .ok_or("batch_offset + file_length overflowed usize")?;
    container
        .get(start..end)
        .ok_or("container shorter than batch_offset + file_length")
}

#[component]
fn Code(label: &'static str, code: &'static str) -> impl IntoView {
    view! {
        <pre tabindex="0" aria-label=label><code>{code}</code></pre>
    }
}

#[component]
fn DocsIntroAndCoords() -> impl IntoView {
    view! {
        <h2 id="why">"Why read out of band?"</h2>
        <p>
            <span>
                "A normal "<code>"GetObject"</code>" goes through the gateway, which streams \
                 full objects directly from Autonomi or coalesces concurrent "<code>"Range"</code>", "
            </span>
            <span>
                <code>"?partNumber="</code>", and batch-constituent reads through a singleflight \
                 cache. That is simple, but it makes the gateway the bottleneck for download \
                 bandwidth. "
            </span>
            <span>
                "If you record an object's coordinates when you write it, your own workers, edge \
                 nodes or user devices can fetch it from the network directly and use the gateway \
                 for what it is best at: writes, versioning, listings and the Fjall index."
            </span>
        </p>

        <h2 id="coords">"The four coordinates"</h2>
        <div class="table-scroll">
            <table>
                <caption class="visually-hidden">"Object coordinate fields"</caption>
                <thead>
                    <tr><th scope="col">"Field"</th><th scope="col">"Meaning"</th></tr>
                </thead>
                <tbody>
                    <tr>
                        <th scope="row"><code>"datamap"</code></th>
                        <td>
                            <span>
                                "The Autonomi DataMap ("<code>"self_encryption::DataMap"</code>
                                ", re-exported as "<code>"ant_core::data::DataMap"</code>
                                ") for the stored container: the pointer that lets a client locate \
                                 and fetch the chunks. "
                            </span>
                            <span>
                                "In HTTP headers it is prefixed with "<code>"autonomi://"</code>
                                " followed by JSON. In the manifest it is plain JSON (alongside parsed "
                                <code>"datamap_json"</code>")."
                            </span>
                        </td>
                    </tr>
                    <tr>
                        <th scope="row"><code>"batch-offset"</code></th>
                        <td>
                            "Byte offset of your object inside that container. Small files (≤ 18 MB) \
                             are batched together into ~18 MiB containers in async mode, so this is \
                             often non-zero. It is "<code>"0"</code>" for a standalone object."
                        </td>
                    </tr>
                    <tr>
                        <th scope="row"><code>"file-length"</code></th>
                        <td>
                            "Length in bytes of your object. Your object is the slice "
                            <code>"[batch-offset, batch-offset + file-length)"</code>
                            " of the downloaded container."
                        </td>
                    </tr>
                    <tr>
                        <th scope="row"><code>"standalone"</code></th>
                        <td>
                            <span>
                                "Boolean isolation marker ("<code>"true"</code>" or "
                                <code>"false"</code>"). Set to "<code>"true"</code>
                                " when an object was uploaded into its own isolated 1-object Autonomi \
                                 container via "<code>"x-s3nomi-standalone: true"</code>" (or "
                            </span>
                            <span>
                                <code>"x-amz-meta-s3nomi-standalone: true"</code>
                                ", carrying the 12 MiB standalone minimum billable quota floor) so \
                                 sharing its DataMap never exposes sibling objects in a shared ~18 MiB \
                                 batch container ("<code>"false"</code>" for multi-object batched containers)."
                            </span>
                        </td>
                    </tr>
                </tbody>
            </table>
        </div>
    }
}

#[component]
fn DocsManifestSubsection() -> impl IntoView {
    view! {
        <h3>"3. In bulk: the manifest API"</h3>
        <p>
            <span>
                <code>"GET /_s3nomi/manifest/{bucket}"</code>" (or "
                <code>"GET /s3nomi/manifest/{bucket}"</code>", with "<code>"HEAD"</code>
                " also supported) returns committed objects in the bucket, optionally filtered with "
                <code>"?prefix="</code>" and expanded across all committed versions with "
                <code>"?versions=true"</code>". "
            </span>
            <span>
                "Pagination is bounded via "<code>"?limit=1..=10000"</code>
                " (default 1,000 objects per page) and opaque continuation cursor "
                <code>"?cursor=sn1:..."</code>", returning "
                <code>"x-s3nomi-has-more: true|false"</code>" and "
                <code>"x-s3nomi-next-cursor: sn1:..."</code>" headers. "
            </span>
            <span>
                "For large buckets, pass "<code>"?format=ndjson"</code>" to stream one JSON object \
                 per line ("<code>"x-s3nomi-stream: ndjson"</code>", "
                <code>"Content-Type: application/x-ndjson"</code>
                "). Because HTTP "<code>"200 OK"</code>" headers are committed before streaming \
                 begins, always inspect every line and any trailing sentinel for "
                <code>"s3nomi:stream-error"</code>" ("
                <code>"{\"s3nomi:stream-error\": \"...\"}"</code>
                ") before treating a stream as complete. Only committed objects belonging to your \
                 own account are ever returned."
            </span>
        </p>
        <p>"Authenticate with "<strong>"exactly one"</strong>" of:"</p>
        <ul>
            <li>
                <span>
                    "AWS SigV4, in the "<code>"Authorization: AWS4-HMAC-SHA256 ..."</code>
                    " header (signing "<code>"host"</code>" and "<code>"x-amz-date"</code>" or "
                    <code>"date"</code>" within 15 minutes, plus any "<code>"x-amz-*"</code>
                </span>
                <span>
                    " headers, with the empty-body SHA-256 or "<code>"UNSIGNED-PAYLOAD"</code>
                    ") or as a presigned query string ("
                    <code>"X-Amz-Algorithm=AWS4-HMAC-SHA256"</code>", "
                    <code>"X-Amz-Credential"</code>", "<code>"X-Amz-Date"</code>", "
                </span>
                <span>
                    <code>"X-Amz-Expires"</code>" in "<code>"1..=604800"</code>", "
                    <code>"X-Amz-SignedHeaders"</code>", and "<code>"X-Amz-Signature"</code>
                    "). Sign the "<strong>"exact path you request"</strong>" ("
                </span>
                <span>
                    <code>"/_s3nomi/manifest/{bucket}"</code>" or "
                    <code>"/s3nomi/manifest/{bucket}"</code>
                    "—cross-route signature replay between the two paths is rejected with "
                    <code>"403 Forbidden"</code>")."
                </span>
            </li>
            <li><code>"x-api-key: ACCESS_KEY:SECRET_KEY"</code></li>
            <li><code>"Authorization: Bearer ACCESS_KEY:SECRET_KEY"</code></li>
            <li><code>"x-access-key"</code>" and "<code>"x-secret-key"</code>" headers"</li>
        </ul>
        <p class="fine">
            <span>
                "Do "<strong>"not"</strong>" combine multiple authentication mechanisms on the same \
                 request: the gateway rejects requests that mix SigV4 headers/presigned parameters \
                 with "<code>"x-api-key"</code>", "<code>"x-access-key"</code>", "
            </span>
            <span>
                <code>"Bearer"</code>", or query credentials (or send duplicate "
                <code>"Authorization"</code>" headers) with "
                <code>"401 Unauthorized (Multiple authentication mechanisms are not allowed)"</code>
                "—a common gotcha when using an S3 SDK or CLI helper that attaches SigV4 \
                 automatically. "
            </span>
            <span>
                "Non-loopback or proxy-forwarded ("<code>"X-Forwarded-For"</code>" / "
                <code>"X-Real-IP"</code>") "<code>"?access_key=&secret_key="</code>
                " query-parameter credentials are rejected with "<strong>"403 Forbidden"</strong>
                " so secret keys never leak into external URLs, reverse-proxy logs, or browser \
                 history (permitted strictly on direct un-forwarded loopback "
                <code>"127.0.0.1"</code>" / "<code>"[::1]"</code>" developer calls)."
            </span>
        </p>
        <Code label="curl example: manifest listing" code=MANIFEST />
        <p>
            <span>
                "Each item carries "<code>"key"</code>", "<code>"size"</code>", "<code>"etag"</code>
                " (64-character lowercase hex BLAKE3 digest, or "<code>"<blake3>-<parts>"</code>
                " for multipart objects), "<code>"datamap"</code>", "
            </span>
            <span>
                <code>"datamap_json"</code>", "<code>"batch_offset"</code>", "
                <code>"file_length"</code>", "<code>"standalone"</code>", and RFC 3339 UTC "
                <code>"created_at"</code>" (plus "<code>"version_id"</code>" and "
            </span>
            <span>
                <code>"is_latest"</code>" when "<code>"?versions=true"</code>" is set; "
                <code>"is_latest"</code>" is "<code>"false"</code>" when a newer uncommitted write \
                 for the same key is still buffered in the local spool). When "
                <code>"file_length"</code>" was not recorded, the manifest falls back to "
                <code>"size"</code>"."
            </span>
        </p>
        <p>
            <span>
                "Normal manifest responses count against your "<strong>"10x"</strong>
                " annual gateway HTTP egress allowance ("<code>"1,000 GiB/year"</code>"). However, \
                 active accounts retain a protected "
                <strong>"64 MiB/month Sovereign Manifest Rescue Reserve"</strong>
                " on "<code>"GET /_s3nomi/manifest/{bucket}"</code>
                " even if "<code>"10x"</code>" "<code>"GetObject"</code>" egress is exhausted. "
            </span>
            <span>
                "Naturally expired accounts ("<code>"LapsedNaturalExpiry"</code>
                "—unlike "<code>"PaymentRevoked"</code>" chargebacks/refunds or "
                <code>"SuspendedAbuse"</code>" terminations, which block all endpoints) also \
                 retain bounded "<strong>"64 MiB"</strong>
                " read-only manifest export access so you can recover files directly from Autonomi \
                 at zero gateway egress."
            </span>
        </p>
    }
}

#[component]
fn DocsSourcesSection() -> impl IntoView {
    view! {
        <h2 id="sources">"Where to get them"</h2>

        <h3>"1. At write time: synchronous PutObject, CopyObject, or CompleteMultipartUpload"</h3>
        <p>
            <span>
                "Send the "<code>"x-s3nomi-sync: true"</code>" header (or "
                <code>"x-amz-meta-s3nomi-sync: true"</code>" via S3 "<code>"Metadata"</code>
                ", or query parameter "<code>"?sync=true"</code>") with "<code>"PutObject"</code>
                ", "<code>"CopyObject"</code>", or "<code>"CompleteMultipartUpload"</code>". "
            </span>
            <span>
                "The gateway then waits until the object is committed to the network and returns the \
                 coordinates on the response as "<code>"x-amz-meta-datamap"</code>", "
                <code>"x-amz-meta-batch-offset"</code>", "<code>"x-amz-meta-file-length"</code>
                ", and "<code>"x-amz-meta-standalone"</code>". "
            </span>
            <span>
                "The server-side wait is capped at "<strong>"240 seconds"</strong>" by default ("
                <code>"--sync-timeout-secs 240"</code>"; clampable per request via "
                <code>"x-s3nomi-sync-timeout-secs"</code>" / "
                <code>"x-s3nomi-sync-timeout-ms"</code>" or "<code>"?sync_timeout_secs="</code>
                ", so set your HTTP client socket read timeout to ≥ 300s). "
            </span>
            <span>
                "If the wait runs out you get a "<code>"408 RequestTimeout"</code>
                " error: by default the object stays queued in the spool to finish committing in \
                 the background (pass "<code>"x-s3nomi-idempotency-key"</code>
                " so retries re-attach without double-charging quota, or "
                <code>"x-s3nomi-sync-cancel-on-timeout: true"</code>
                " to roll back unstarted uploads on timeout). "
            </span>
            <span>
                "Standalone synchronous uploads and explicit "
                <code>"x-s3nomi-standalone: true"</code>" uploads bypass the ~18 MiB container \
                 batcher and carry a 12 MiB minimum billable quota floor; synchronous "
                <code>"CopyObject"</code>" of an already-committed object still uses zero-copy \
                 DataMap cloning at only the 32 KiB metadata floor."
            </span>
        </p>
        <Code label="Python example: synchronous PutObject" code=SYNC_PUT />

        <h3>"2. Per object: HeadObject and GetObject"</h3>
        <p>
            <span>
                "Both "<code>"HeadObject"</code>" and "<code>"GetObject"</code>" (including \
                 versioned queries with "<code>"?versionId="</code>") return the same four values as "
                <code>"x-amz-meta-*"</code>" headers once the object version is committed "
            </span>
            <span>
                "("<code>"datamap"</code>", "<code>"batch-offset"</code>", "
                <code>"file-length"</code>", and "<code>"standalone"</code>"). "
            </span>
            <span>
                "Before that, while it is still queued locally in the spool, you get "
                <code>"batch-offset"</code>" and "<code>"file-length"</code>" but no "
                <code>"datamap"</code>". Treat a missing "<code>"datamap"</code>
                " as \"not committed yet\" and retry."
            </span>
        </p>
        <Code label="AWS CLI example: head-object" code=HEAD />

        <DocsManifestSubsection />
    }
}

#[component]
fn DocsReadSection() -> impl IntoView {
    view! {
        <h2 id="read">"Reading the object"</h2>
        <ol>
            <li>
                "Parse the DataMap into "<code>"ant_core::data::DataMap"</code>
                " (strip the "<code>"autonomi://"</code>" prefix if it came from an HTTP header)."
            </li>
            <li>
                "Connect a read-only Autonomi client ("<code>"ant-core = \"0.14.0\""</code>
                " on crates.io) with "<code>"bundled_bootstrap_seeds()"</code>
                " and download the container."
            </li>
            <li>
                <span>
                    "Convert "<code>"batch-offset"</code>" and "<code>"file-length"</code>
                    " with "<code>"usize::try_from"</code>" + "<code>"checked_add"</code>" "
                </span>
                <span>
                    "(never raw "<code>"as usize"</code>" casts or unchecked "<code>"+"</code>
                    ", which can truncate or overflow on 32-bit/WASM targets) and slice "
                    <code>"container.get(start..end)"</code>"."
                </span>
            </li>
            <li>"Decrypt the result with your own key."</li>
        </ol>
        <p>
            <span>
                "For a byte range inside a large standalone object or container, validate the range \
                 offset with "<code>"checked_add"</code>" onto "<code>"batch-offset"</code>
                " and either slice a cached container or call "
            </span>
            <span>
                <code>"client.data_download_range(&map, range_start, range_len).await?"</code>
                " to fetch only the overlapping 4 MiB chunk records (always check "
                <code>"bytes.len() == range_len"</code>", since "<code>"data_download_range"</code>
                " clamps at container EOF)."
            </span>
        </p>
        <Code label="Rust example: reading an object from the network" code=READ />
    }
}

#[component]
fn DocsSharesAndNoticesSection() -> impl IntoView {
    view! {
        <h2 id="shares">"Zero-egress share capsules & account notices"</h2>
        <p>
            <span>
                <strong>"Standalone 1-object isolation ("<code>"x-s3nomi-standalone: true"</code>"): "</strong>
                "Because an Autonomi DataMap grants access to every byte in its container, never \
                 share a DataMap from a multi-object batched container ("
                <code>"standalone: false"</code>"). "
            </span>
            <span>
                "Upload shareable objects with "<code>"x-s3nomi-standalone: true"</code>" (or "
                <code>"x-amz-meta-s3nomi-standalone: true"</code>
                ", carrying the 12 MiB standalone minimum billable quota floor) so the gateway \
                 isolates the object in a dedicated 1-object container ("
                <code>"batch-offset: 0"</code>", "<code>"standalone: true"</code>")."
            </span>
        </p>
        <p>
            <span>
                <strong>"Client-token-bound "<code>"S3S\\x01"</code>" share capsules ("<code>"/_s3nomi/shares"</code>"): "</strong>
                "Wrap the standalone DataMap and decryption material inside a client-encrypted "
                <code>"S3S\\x01"</code>" capsule and publish or manage it via authenticated "
                <code>"POST /_s3nomi/shares"</code>", "<code>"GET /_s3nomi/shares"</code>", and "
                <code>"DELETE /_s3nomi/shares/{share_id}"</code>". "
            </span>
            <span>
                "Recipients fetch the opaque capsule unauthenticated via "
                <code>"GET /_s3nomi/shares/{share_id}"</code>
                " while the capsule decryption key stays strictly in the URL fragment ("
                <code>"/s/<share_id>#<capsule_key>"</code>") and never reaches the gateway. "
            </span>
            <span>
                "Share links disabled following a statutory DMCA "<code>"17 U.S.C. § 512(c)"</code>
                " takedown return "<strong>"HTTP 451 Unavailable For Legal Reasons"</strong>"."
            </span>
        </p>
        <p>
            <span>
                <strong>"Zero-email notice discovery ("<code>"x-s3nomi-pending-notices"</code>" & "<code>"/_s3nomi/notices"</code>"): "</strong>
                "Zero-email accounts have no email address on file, so the gateway signals pending \
                 billing, expiration, and statutory notices via the in-band "
                <code>"x-s3nomi-pending-notices"</code>" response header "
            </span>
            <span>
                "and serves full notice payloads on authenticated "
                <code>"GET /_s3nomi/notices"</code>" (also inspectable interactively at "
                <A href="/pricing#manage-account">"/pricing#manage-account"</A>")."
            </span>
        </p>
        <p>
            <span>
                <strong>"CLI consumption & Tor / VPN P2P OpSec: "</strong>
                "Consume share links out-of-band at zero gateway egress via "
                <code>"s3nomi-cli open-share 'https://app.s3nomi.net/s/<share_id>#<capsule_key>' -o <output>"</code>
                " or "<code>"s3nomi_app"</code>". "
            </span>
            <span>
                "Whenever network-layer IP anonymity is required, route both "
                <code>"/s/<share_id>"</code>" HTTPS capsule fetches and direct Autonomi P2P reads ("
                <code>"QUIC"</code>" / "<code>"WebRTC Direct"</code>
                ") over "<strong>"Tor"</strong>" or a "<strong>"trusted no-log VPN"</strong>
                " so peer nodes and gateways cannot observe your IP address."
            </span>
        </p>
        <Code label="curl & CLI example: standalone share capsules and account notices" code=SHARES_AND_NOTICES />
    }
}

#[component]
fn DocsNotesAndSecuritySection() -> impl IntoView {
    view! {
        <h2 id="notes">"Gotchas"</h2>
        <ul>
            <li>
                <strong>"Path-style & virtual-hosted S3 addressing and opaque CSPRNG bucket names."</strong>
                <span>
                    " S3nomi's gateway ("<code>"https://s3.s3nomi.net"</code>", region "
                    <code>"us-east-1"</code>") supports both path-style ("
                    <code>"https://s3.s3nomi.net/{bucket}/{key}"</code>
                    ") and virtual-hosted-style ("<code>"https://{bucket}.s3.s3nomi.net/{key}"</code>
                    ") S3 URLs. Modern AWS v2/v3 SDKs default to virtual-hosted-style and work out of \
                     the box, or you can enable path-style explicitly ("
                </span>
                <span>
                    <code>"s3={\"addressing_style\": \"path\"}"</code>" in Python "
                    <code>"boto3"</code>", "<code>".force_path_style(true)"</code>" in Rust "
                    <code>"aws-sdk-s3"</code>", "
                </span>
                <span>
                    <code>"forcePathStyle: true"</code>" in JS "
                    <code>"@aws-sdk/client-s3"</code>", or "<code>"UsePathStyle = true"</code>
                    " in Go "<code>"aws-sdk-go-v2"</code>"). "
                </span>
                <span>
                    "Bucket names are globally unique across tenants and default to opaque CSPRNG \
                     identifiers: use your provisioned bucket ("<code>"$S3NOMI_BUCKET"</code>", "
                    <code>"sn-<16-char-base32>"</code>", e.g. "<code>"sn-a7k9m2p4q8r3t5v2"</code>
                    ") rather than generic names like "<code>"my-bucket"</code>
                </span>
                <span>
                    " (writing to another tenant's bucket fails with "<code>"403 AccessDenied"</code>
                    ", and calling "<code>"PutBucketVersioning"</code>
                    " on an uncreated bucket returns "<code>"404 NoSuchBucket"</code>")."
                </span>
            </li>
            <li>
                <strong>"You download the whole container (unless using ranged chunk reads)."</strong>
                <span>
                    " In asynchronous mode, objects ≤ 18 MB stage in volatile RAM "<code>"tmpfs"</code>" ("
                    <code>"/run/s3nomi-fastspool"</code>") and batch into ~18 MiB containers under a size- and \
                     pressure-scaled dwell policy ("<code>"0s"</code>" immediate flush at ≥ 18 MiB or ≥ 500 items, "
                    <code>"60s"</code>" at 4–18 MiB, and "<code>"15m–6h"</code>
                    " below 4 MiB). The DataMap refers to the container, not to your slice, so cache downloaded \
                     containers in memory or on disk if you read multiple objects sharing the same "
                    <code>"datamap"</code>"."
                </span>
            </li>
            <li>
                <strong>"Ciphertext in, ciphertext out — plus client-side SIV filename privacy."</strong>
                <span>
                    " What you fetch is exactly what you uploaded: already client-side encrypted \
                     (and verified across every "<code>"64 KiB"</code>
                    " block by full-stream sliding-window Q32.32 Shannon entropy and "
                    <code>"150+"</code>" / "<code>"151"</code>"-node format inspection). Both "
                    <code>"s3nomi_app"</code>" and shared-core "<code>"s3nomi-cli"</code>
                    " ("<code>"open-share"</code>", "<code>"audit-web"</code>
                    ") encrypt filenames using prefix-preserving SIV path encryption with zero \
                     GUI/CLI path collisions. "
                </span>
                <span>
                    "For third-party S3 tools, pair "<code>"rclone crypt"</code>" ("
                    <code>"filename_encryption = standard"</code>" EME) and opt-in "
                    <code>"--require-opaque-keys"</code>
                    " so sensitive filenames stay opaque. Keep your keys, because nobody else can decrypt it."
                </span>
            </li>
            <li>
                <strong>"Overwrites, versioning, and quota."</strong>
                <span>
                    " Refresh coordinates after an overwrite or delete rather than caching them \
                     forever. Because Autonomi storage is permanent and paid for at commit time, \
                     deleting or overwriting an object version that has already been committed to \
                     the network does not refund storage quota. "
                </span>
                <span>
                    "However: (1) deleting or overwriting an uncommitted object still in the local \
                     spool—including rapid overwrites coalesced in place under default "
                    <code>"EconomicCoalesced"</code>" bucket versioning (opt into "
                    <code>"StrictS3"</code>" via "<code>"x-s3nomi-versioning-mode: strict"</code>
                    " on "<code>"PutBucketVersioning"</code>
                    " if you want every intermediate uncommitted write preserved)—refunds the \
                     uncommitted quota in full; "
                </span>
                <span>
                    "(2) uploading a modified object whose convergent 4 MiB chunks already exist on \
                     the network ("<code>"AlreadyStored"</code>") automatically credits the \
                     deduplicated byte fraction back to your monthly and annual quotas on commit; \
                     and (3) copying a committed object via server-side "<code>"CopyObject"</code>
                    " clones its encrypted DataMap without re-uploading payload bytes, charging only \
                     the 32 KiB metadata disaster-recovery floor (vs. the 16 KiB batched object floor \
                     or 12 MiB standalone sync floor)."
                </span>
            </li>
            <li>
                <strong>"Verify what you fetch."</strong>
                <span>
                    " Compare the length you sliced against "<code>"file-length"</code>
                    " and, if you stored a checksum or AEAD tag with your data, verify it during decryption."
                </span>
            </li>
            <li>
                <strong>"Keep using the gateway for writes."</strong>
                <span>
                    " Out-of-band access is for reads. Uploads, deletes, versioning, quota and \
                     the index all still go through your S3 endpoint."
                </span>
            </li>
        </ul>

        <h2 id="security">"Security"</h2>
        <p>
            "Treat a DataMap as a secret capability. Anyone holding it can locate and fetch \
             the stored chunks, so don't log it, put it in URLs or send it to untrusted \
             parties. Your payloads are encrypted with your own keys before upload, so a \
             leaked DataMap on its own does not expose plaintext, but you should still keep it \
             private."
        </p>
        <p>
            <span>
                <strong>"Hybrid post-quantum disaster recovery: "</strong>
                "Gateway disaster-recovery metadata commits use hybrid post-quantum "
                <code>"X25519 + ML-KEM-768"</code>" ("<code>"FIPS 203"</code>
                ") sealed boxes anchored by an "<code>"ML-DSA-65"</code>" ("
                <code>"FIPS 204"</code>")-signed Autonomi "<code>"Pointer"</code>
                " whose 32-byte recovery decryption seed is held 100% offline against \
                 Harvest-Now, Decrypt-Later (HNDL) adversaries."
            </span>
        </p>
        <p>
            <span>
                <strong>"Post-quantum CLI encryption & Grover passphrase bound: "</strong>
                "For external S3 CLI/SDK uploads, prefer hybrid post-quantum "
                <code>"age-keygen -pq"</code>" ("<code>"age1pq1..."</code>", e.g. "
                <code>"age -r age1pq1... -o backup.tar.enc backup.tar"</code>") or 256-bit AEAD keys. "
            </span>
            <span>
                "Under Grover's quantum search algorithm (2^(n/2)), 256-bit keys ("
                <code>"ChaCha20-Poly1305"</code>", 256-bit keyless "<code>"Vault Key"</code>
                " / 24-word BIP-39 Recovery Kit, and "<code>"age1pq1..."</code>
                " recipients) retain 128-bit post-quantum security, whereas passphrases used in \
                 Master Passphrase Mode or "<code>"age -p"</code>
                " should carry ≥ 256 bits of entropy (≥ 20 random Diceware/EFF words) for \
                 equivalent post-quantum HNDL resistance."
            </span>
        </p>
        <ul>
            <li>
                <span>
                    <strong>"External boundary 1 — Public WebPKI ACME X.509 certificate signatures: "</strong>
                    "Public browser CAs sign TLS leaf certificates with classical "
                    <code>"ECDSA"</code>"/"<code>"RSA"</code>", even while TLS 1.3 key exchange \
                     uses hybrid "<code>"X25519MLKEM768"</code>" forward secrecy against passive \
                     HNDL capture."
                </span>
            </li>
            <li>
                <span>
                    <strong>"External boundary 2 — Arbitrum One secp256k1 EVM gas/payment wallet signatures: "</strong>
                    "Used solely by the gateway's hot wallet to pay on-chain Autonomi storage \
                     fees—never holding or encrypting customer data."
                </span>
            </li>
            <li>
                <span>
                    <strong>"External boundary 3 — Bring-Your-Own Client-Side Encryption (BYO-CSE) CLI cipher choice: "</strong>
                    "External S3 CLI/SDK callers who opt for classical "<code>"X25519"</code>
                    "-only "<code>"age1..."</code>", classical PGP, or low-entropy passphrases \
                     instead of "<code>"age-keygen -pq"</code>" ("<code>"age1pq1..."</code>
                    ") or 256-bit AEAD keys retain classical security for those objects."
                </span>
            </li>
            <li>
                <span>
                    <strong>"Browser Web-Vault origin trust vs. native binary verification: "</strong>
                    "Unlike native "<code>"s3nomi_app"</code>" and "<code>"s3nomi-cli"</code>
                    " binaries (verified once offline against 2-of-2 "
                    <code>"Ed25519 + ML-DSA-65"</code>" "<code>"release-manifest.v1.json"</code>" "
                </span>
                <span>
                    "+ the Autonomi "<code>"ML-DSA-65"</code>" "<code>"Pointer"</code>
                    "), the browser Web Vault ("
                    <code>{crate::download::active_app_release_config().web_app_url}</code>
                    ") inherently trusts the live HTTPS web origin on each load—audit it first with "
                    <code>
                        {format!(
                            "s3nomi-cli audit-web {}",
                            crate::download::active_app_release_config().web_app_url
                        )}
                    </code>
                    " or use verified native binaries."
                </span>
            </li>
        </ul>
        <p>
            {
                let legal = crate::legal::active_legal_config();
                let mailto_href = format!("mailto:{}", legal.contact_email);
                view! {
                    "Questions or something unclear? Email "
                    <a href=mailto_href>{legal.contact_email}</a>
                    " or see contact details on the "
                    <A href="/terms#changes">"Terms page"</A>"."
                }
            }
        </p>
        <p><A href="/pricing" {..} class="btn btn-primary">"Get an endpoint"</A></p>
    }
}

#[component]
pub fn Docs() -> impl IntoView {
    view! {
        <PageMeta
            title="Developer docs: out-of-band reads — S3nomi"
            description="Developer guide to S3nomi out-of-band Autonomi 4-coordinate DataMap reads, synchronous PutObject headers, S3S\\x01 share capsules, zero-email account notices, and paginated/NDJSON bucket manifests."
            canonical_path="/docs"
        />
        <article class="wrap section narrow prose docs">
            <p class="eyebrow">"For S3 endpoint developers"</p>
            <h1>"Out-of-band reads"</h1>
            <p class="lead">
                "The S3nomi gateway can tell you exactly where an object lives on the Autonomi \
                 network. Use that to fetch data directly from the network instead of streaming \
                 every byte back through the gateway."
            </p>
            <p class="fine">
                "These interfaces are part of the early-access service and may change. Pin your \
                 integration to what you test. Looking for our ready-to-use desktop, mobile, or \
                 browser client instead? "<A href="/download">"Download the S3nomi app or launch the Web Vault"</A>"."
            </p>

            <nav aria-label="On this page" class="toc">
                <ul>
                    <li><a href="#why">"Why read out of band?"</a></li>
                    <li><a href="#coords">"The four coordinates"</a></li>
                    <li><a href="#sources">"Where to get them"</a></li>
                    <li><a href="#read">"Reading the object"</a></li>
                    <li><a href="#shares">"Zero-egress share capsules & account notices"</a></li>
                    <li><a href="#notes">"Gotchas"</a></li>
                    <li><a href="#security">"Security"</a></li>
                </ul>
            </nav>

            <DocsIntroAndCoords />
            <DocsSourcesSection />
            <DocsReadSection />
            <DocsSharesAndNoticesSection />
            <DocsNotesAndSecuritySection />
        </article>
    }
}

#[cfg(test)]
mod unit_tests {
    use super::*;

    #[test]
    fn slice_container_object_validates_negative_overflow_and_container_bounds_5_4() {
        let container = b"0123456789abcdef";

        // 1. Standalone object at offset 0 and batched constituent at non-zero offset
        assert_eq!(
            slice_container_object(container, 0, 16).unwrap(),
            b"0123456789abcdef"
        );
        assert_eq!(slice_container_object(container, 4, 6).unwrap(), b"456789");
        assert_eq!(slice_container_object(container, 16, 0).unwrap(), b"");

        // 2. Negative `i64` offsets or lengths fail closed without `as usize` wraparound
        assert_eq!(
            slice_container_object(container, -1, 4),
            Err("invalid negative or oversized batch_offset")
        );
        assert_eq!(
            slice_container_object(container, i64::MIN, 1),
            Err("invalid negative or oversized batch_offset")
        );
        assert_eq!(
            slice_container_object(container, 0, -1),
            Err("invalid negative or oversized file_length")
        );

        // 3. Large `i64` coordinates (`(1 << 31) + (1 << 31)` and `i64::MAX + i64::MAX`) never
        //    truncate or wrap around on either 32-bit/WASM or 64-bit targets:
        let two_gib = 1i64 << 31;
        #[cfg(target_pointer_width = "32")]
        {
            assert_eq!(
                slice_container_object(container, two_gib, two_gib),
                Err("batch_offset + file_length overflowed usize")
            );
            assert_eq!(
                slice_container_object(container, i64::MAX, 1),
                Err("invalid negative or oversized batch_offset")
            );
        }
        #[cfg(target_pointer_width = "64")]
        {
            assert_eq!(
                slice_container_object(container, two_gib, two_gib),
                Err("container shorter than batch_offset + file_length")
            );
            assert_eq!(
                slice_container_object(container, i64::MAX, i64::MAX),
                Err("container shorter than batch_offset + file_length")
            );
        }

        // 4. Out-of-bounds range against container length returns deterministic slice error
        assert_eq!(
            slice_container_object(container, 10, 7),
            Err("container shorter than batch_offset + file_length")
        );
        assert_eq!(
            slice_container_object(container, 17, 0),
            Err("container shorter than batch_offset + file_length")
        );
    }

    #[test]
    fn docs_code_constants_contain_valid_json_no_placeholders_and_safe_cli_idioms_5_4_and_5_18() {
        // 1. Zero stale `YOUR-ENDPOINT`, cross-tenant `my-bucket`, or argv secret leaks across all 5 snippets
        for (name, snippet) in [
            ("SYNC_PUT", SYNC_PUT),
            ("HEAD", HEAD),
            ("MANIFEST", MANIFEST),
            ("SHARES_AND_NOTICES", SHARES_AND_NOTICES),
            ("READ", READ),
        ] {
            assert!(
                !snippet.contains("YOUR-ENDPOINT") && !snippet.contains("my-bucket"),
                "{name} must not contain stale YOUR-ENDPOINT or colliding my-bucket placeholders"
            );
            assert!(
                !snippet.contains("-H \"x-api-key:") && !snippet.contains("-H 'x-api-key:"),
                "{name} must not pass secret keys directly in command-line -H arguments"
            );
        }

        // 2. Python `SYNC_PUT`: path-style S3 config, 300s read_timeout (> 240s gateway sync cap),
        //    explicit us-east-1 region, env-sourced credentials/bucket, per-call Metadata sync flag,
        //    and 4-coordinate `x-amz-meta-standalone` extraction
        assert!(SYNC_PUT.contains("s3={\"addressing_style\": \"path\"}"));
        assert!(SYNC_PUT.contains("read_timeout=300"));
        assert!(SYNC_PUT.contains("region_name=\"us-east-1\""));
        assert!(SYNC_PUT.contains("Metadata={\"s3nomi-sync\": \"true\"}"));
        assert!(SYNC_PUT.contains("x-amz-meta-standalone"));
        assert!(SYNC_PUT.contains("x-s3nomi-standalone: true"));
        assert!(
            !SYNC_PUT.contains("before-call.s3.PutObject"),
            "SYNC_PUT should not mutate every subsequent PutObject on the client via a global hook"
        );

        // 3. AWS CLI `HEAD`: explicit `--endpoint-url` + valid JSON output block with 64-hex BLAKE3 ETag
        //    and 4th `standalone` coordinate
        assert!(HEAD.contains("aws --endpoint-url "));
        assert!(HEAD.contains("--bucket \"$S3NOMI_BUCKET\""));
        let head_json_start = HEAD.find("{\n").expect("JSON object in HEAD");
        let head_val: serde_json::Value =
            serde_json::from_str(&HEAD[head_json_start..]).expect("HEAD JSON sample must parse");
        let head_etag = head_val["ETag"].as_str().unwrap().trim_matches('"');
        assert_eq!(head_etag.len(), 64, "HEAD ETag must be 64-char BLAKE3 hex");
        assert!(head_etag.bytes().all(|b| b.is_ascii_hexdigit()));
        assert!(
            head_val["Metadata"]["datamap"]
                .as_str()
                .unwrap()
                .starts_with("autonomi://")
        );
        assert_eq!(head_val["Metadata"]["standalone"], "false");

        // 4. `MANIFEST`: pipes `x-api-key` over stdin (`-H @-`) without exposing secret on argv,
        //    documents bounded cursor pagination + streaming NDJSON sentinel check, and sample JSON
        //    parses with `"standalone": false`, 64-hex BLAKE3 `etag`, and RFC 3339 `created_at`
        assert!(MANIFEST.contains("curl -fsS -H @-"));
        assert!(MANIFEST.contains("limit=1000"));
        assert!(MANIFEST.contains("cursor=sn1:"));
        assert!(MANIFEST.contains("x-s3nomi-has-more"));
        assert!(MANIFEST.contains("x-s3nomi-next-cursor"));
        assert!(MANIFEST.contains("format=ndjson"));
        assert!(MANIFEST.contains("s3nomi:stream-error"));
        let manifest_json_start = MANIFEST.find("[\n").expect("JSON array in MANIFEST");
        let manifest_val: serde_json::Value =
            serde_json::from_str(&MANIFEST[manifest_json_start..])
                .expect("MANIFEST JSON sample must parse");
        let item0 = &manifest_val.as_array().unwrap()[0];
        assert_eq!(item0["standalone"], serde_json::json!(false));
        let etag = item0["etag"].as_str().unwrap();
        assert_eq!(
            etag.len(),
            64,
            "manifest etag must be 64-char lowercase BLAKE3 hex"
        );
        assert!(etag.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')));
        let created_at = item0["created_at"].as_str().unwrap();
        assert!(
            created_at.contains('T') && created_at.ends_with("+00:00"),
            "manifest created_at must be RFC 3339 UTC, got {created_at}"
        );

        // 5. `SHARES_AND_NOTICES`: stdin `-H @-`, `x-s3nomi-standalone: true`, `S3S\x01`,
        //    `/_s3nomi/shares`, `451`, `s3nomi-cli open-share`, Tor/VPN guidance, and `/_s3nomi/notices`
        assert!(SHARES_AND_NOTICES.contains("curl -fsS -H @-"));
        assert!(SHARES_AND_NOTICES.contains("x-s3nomi-standalone: true"));
        assert!(SHARES_AND_NOTICES.contains("S3S\\x01"));
        assert!(SHARES_AND_NOTICES.contains("/_s3nomi/shares"));
        assert!(SHARES_AND_NOTICES.contains("451 Unavailable For Legal Reasons"));
        assert!(SHARES_AND_NOTICES.contains("s3nomi-cli open-share"));
        assert!(SHARES_AND_NOTICES.contains("Tor/VPN"));
        assert!(SHARES_AND_NOTICES.contains("/_s3nomi/notices"));
        assert!(SHARES_AND_NOTICES.contains("x-s3nomi-pending-notices"));

        // 6. Rust `READ`: `ant-core = "0.14.0"` Cargo.toml coordinates, `bundled_bootstrap_seeds`,
        //    `Client::connect_multiaddrs`, `strip_prefix("autonomi://")`, and `usize::try_from` + `checked_add`
        assert!(READ.contains("ant-core = \"0.14.0\""));
        assert!(READ.contains("bundled_bootstrap_seeds"));
        assert!(READ.contains("Client::connect_multiaddrs(&seeds.quic, ClientConfig::default())"));
        assert!(READ.contains("strip_prefix(\"autonomi://\")"));
        assert!(READ.contains("usize::try_from(item.batch_offset)"));
        assert!(READ.contains("usize::try_from(item.file_length)"));
        assert!(READ.contains("checked_add(len)"));
        assert!(
            !READ.contains("as usize"),
            "READ must not use unchecked `as usize` casts on i64 manifest fields"
        );
    }
}

#[cfg(all(test, feature = "ssr"))]
mod tests {
    use crate::legal::LegalConfig;

    #[tokio::test]
    async fn docs_ssr_renders_canonical_opengraph_code_blocks_and_valid_toc_anchors() {
        let (status, html) =
            crate::app::render_ssr_for_test("/docs", LegalConfig::default(), "https://s3nomi.net")
                .await;
        assert_eq!(status, axum::http::StatusCode::OK);
        assert!(html.contains("<title>Developer docs: out-of-band reads — S3nomi</title>"));
        assert!(html.contains("href=\"https://s3nomi.net/docs\""));
        assert!(html.contains("property=\"og:url\" content=\"https://s3nomi.net/docs\""));
        assert!(html.contains("Out-of-band reads"));
        assert!(html.contains("x-s3nomi-sync"));
        assert!(html.contains("240 seconds"));
        assert!(!html.contains("capped at 30 seconds"));
        assert!(html.contains("x-s3nomi-sync-timeout-secs"));
        assert!(html.contains("x-s3nomi-sync-cancel-on-timeout"));
        assert!(html.contains("x-s3nomi-idempotency-key"));
        assert!(html.contains("/_s3nomi/manifest/"));
        assert!(html.contains("exact path you request"));
        assert!(html.contains("Multiple authentication mechanisms are not allowed"));
        assert!(
            html.contains("ant-core = &quot;0.14.0&quot;")
                || html.contains("ant-core = \"0.14.0\"")
        );
        assert!(html.contains("Client::connect_multiaddrs"));
        assert!(html.contains("checked_add"));
        assert!(html.contains("data_download"));
        assert!(html.contains("data_download_range"));
        assert!(html.contains("force_path_style"));
        assert!(html.contains("https://s3.s3nomi.net/{bucket}"));
        assert!(html.contains("{bucket}.s3.s3nomi.net"));
        assert!(html.contains("sn-&lt;16-char-base32&gt;") || html.contains("sn-<16-char-base32>"));
        assert!(html.contains("sn-a7k9m2p4q8r3t5v2"));
        assert!(!html.contains("s3nomi-cus-"));
        assert!(html.contains("s3nomi-cli"));
        assert!(html.contains("open-share"));
        assert!(html.contains("audit-web"));
        assert!(html.contains("SIV"));
        assert!(html.contains("rclone crypt"));
        assert!(html.contains("filename_encryption = standard"));
        assert!(html.contains("--require-opaque-keys"));
        assert!(!html.contains("YOUR-ENDPOINT"));
        assert!(html.contains("mailto:info@s3nomi.net"));
        assert!(html.contains("href=\"/terms#changes\""));

        // 6.4 & 6.5 negative assertions: stale 3-coordinate text, stale non-loopback ?access_key= claim,
        // stale 146-format/pricing strings removed, zero `-H "x-api-key:` argv secret leaks anywhere in rendered HTML
        assert!(!html.contains("The three coordinates"));
        assert!(!html.contains("same three values"));
        assert!(!html.contains("also accepts <code>?access_key="));
        assert!(!html.contains("also accepts ?access_key="));
        assert!(!html.contains("-H \"x-api-key:") && !html.contains("-H &quot;x-api-key:"));
        assert!(!html.contains("146-format"));
        assert!(!html.contains("146 file types"));
        assert!(!html.contains("$89"));
        assert!(!html.contains("$7.42"));

        // 6.5 positive assertions: tmpfs /run/s3nomi-fastspool scaled dwell + 64 KiB Q32.32 + 150+/151-node inspection
        assert!(html.contains("/run/s3nomi-fastspool"));
        assert!(html.contains("15m–6h"));
        assert!(html.contains("64 KiB"));
        assert!(html.contains("Q32.32"));
        assert!(html.contains("150+"));
        assert!(html.contains("151"));

        // 6.4 positive assertions: 4-coordinate model, 12.14 403 query-auth rejection, bounded cursor
        // & NDJSON streaming pagination, 64 MiB Sovereign Rescue Reserve + LapsedNaturalExpiry,
        // S3S\x01 /_s3nomi/shares (451), /_s3nomi/notices, s3nomi-cli open-share, and Tor/VPN P2P OpSec
        assert!(html.contains("The four coordinates"));
        assert!(html.contains("same four values"));
        assert_eq!(html.matches("<th scope=\"row\">").count(), 4);
        assert!(html.contains("403 Forbidden"));
        assert!(html.contains("X-Forwarded-For"));
        assert!(html.contains("X-Real-IP"));
        assert!(html.contains("127.0.0.1"));
        assert!(html.contains("[::1]"));
        assert!(html.contains("?limit=1..=10000"));
        assert!(html.contains("?cursor=sn1:"));
        assert!(html.contains("x-s3nomi-has-more"));
        assert!(html.contains("x-s3nomi-next-cursor"));
        assert!(html.contains("?format=ndjson"));
        assert!(html.contains("x-s3nomi-stream"));
        assert!(html.contains("s3nomi:stream-error"));
        assert!(html.contains("x-s3nomi-standalone"));
        assert!(html.contains("S3S\\x01"));
        assert!(html.contains("/_s3nomi/shares"));
        assert!(html.contains("451 Unavailable For Legal Reasons"));
        assert!(html.contains("x-s3nomi-pending-notices"));
        assert!(html.contains("/_s3nomi/notices"));
        assert!(html.contains("href=\"/pricing#manage-account\""));
        assert!(html.contains("s3nomi-cli open-share"));
        assert!(html.contains("Tor") && html.contains("no-log VPN"));
        assert!(html.contains("64 MiB/month Sovereign Manifest Rescue Reserve"));
        assert!(html.contains("LapsedNaturalExpiry"));
        assert!(html.contains("PaymentRevoked"));
        assert!(html.contains("SuspendedAbuse"));

        // 6.12 positive assertions: hybrid PQ DR, age-keygen -pq, Grover bound, 3 external boundaries, audit-web
        assert!(html.contains("X25519 + ML-KEM-768"));
        assert!(html.contains("FIPS 203"));
        assert!(html.contains("ML-DSA-65"));
        assert!(html.contains("FIPS 204"));
        assert!(html.contains("100% offline"));
        assert!(html.contains("age-keygen -pq"));
        assert!(html.contains("age1pq1..."));
        assert!(html.contains("20 random Diceware/EFF words"));
        assert!(html.contains("256 bits of entropy"));
        assert!(html.contains("WebPKI"));
        assert!(html.contains("X.509"));
        assert!(html.contains("X25519MLKEM768"));
        assert!(html.contains("Arbitrum"));
        assert!(html.contains("secp256k1"));
        assert!(html.contains("BYO-CSE"));
        assert!(html.contains("s3nomi-cli audit-web https://app.s3nomi.net"));
        assert!(!html.contains("age -pq"));

        // Custom `S3NOMI_WEB_APP_URL` propagates into `/docs` `#security` Web-Vault `audit-web` notice
        let (cst_status, cst_html) = crate::app::render_ssr_for_test_with_release(
            "/docs",
            LegalConfig::default(),
            crate::download::AppReleaseConfig {
                web_app_url: "https://vault.s3nomi.net".into(),
                ..Default::default()
            },
            "https://s3nomi.net",
        )
        .await;
        assert_eq!(cst_status, axum::http::StatusCode::OK);
        assert!(cst_html.contains("Web Vault (<code>https://vault.s3nomi.net</code>)"));
        assert!(cst_html.contains("s3nomi-cli audit-web https://vault.s3nomi.net"));
        assert!(!cst_html.contains("Web Vault (<code>https://app.s3nomi.net</code>)"));
        assert!(!cst_html.contains("s3nomi-cli audit-web https://app.s3nomi.net"));

        // Verify all 5 code blocks are keyboard-focusable (`<pre tabindex="0" aria-label=...>`).
        assert_eq!(html.matches("<pre tabindex=\"0\" aria-label=\"").count(), 5);

        // Every table-of-contents `#anchor` in `/docs` must match a heading `id="..."` in the document.
        let mut rest = html.as_str();
        let mut anchors = Vec::new();
        while let Some(pos) = rest.find("href=\"#") {
            let after = &rest[pos + "href=\"#".len()..];
            let end = after.find('"').expect("closing quote");
            let anchor = &after[..end];
            if anchor != "main" {
                assert!(
                    html.contains(&format!("id=\"{anchor}\"")),
                    "/docs TOC anchor #{anchor} missing matching heading id"
                );
                anchors.push(anchor.to_string());
            }
            rest = &after[end + 1..];
        }
        assert_eq!(
            anchors,
            vec![
                "why", "coords", "sources", "read", "shares", "notes", "security"
            ]
        );
    }
}
