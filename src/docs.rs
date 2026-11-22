//! Developer documentation: out-of-band reads using the coordinate metadata
//! the S3nomi gateway returns. Derived from the s3nomi gateway source
//! (`gateway.rs`, `manifest.rs`).

use crate::app::PageMeta;
use leptos::prelude::*;
use leptos_router::components::A;

const SYNC_PUT: &str = r#"import boto3

s3 = boto3.client("s3", endpoint_url="https://YOUR-ENDPOINT",
                  aws_access_key_id="ACCESS_KEY", aws_secret_access_key="SECRET_KEY")

# Ask the gateway to wait until the network has committed the object.
s3.meta.events.register(
    "before-call.s3.PutObject",
    lambda params, **kw: params["headers"].update({"x-s3nomi-sync": "true"}),
)

resp = s3.put_object(Bucket="my-bucket", Key="backup.tar.enc", Body=ciphertext)
h = resp["ResponseMetadata"]["HTTPHeaders"]

datamap       = h["x-amz-meta-datamap"].removeprefix("autonomi://")  # JSON text
batch_offset  = int(h["x-amz-meta-batch-offset"])
file_length   = int(h["x-amz-meta-file-length"])"#;

const HEAD: &str = r#"aws s3api head-object --endpoint-url https://YOUR-ENDPOINT \
  --bucket my-bucket --key backup.tar.enc

{
  "ContentLength": 1048576,
  "Metadata": {
    "datamap": "autonomi://{...}",
    "batch-offset": "0",
    "file-length": "1048576"
  }
}"#;

const MANIFEST: &str = r#"curl -s -H "x-api-key: ACCESS_KEY:SECRET_KEY" \
  "https://YOUR-ENDPOINT/_s3nomi/manifest/my-bucket?prefix=photos/&versions=true"

[
  {
    "key": "photos/2026/cat.jpg.enc",
    "size": 48213,
    "etag": "9b2cf535f27731c974343645a3985328",
    "datamap": "{...}",
    "datamap_json": { ... },
    "batch_offset": 8192,
    "file_length": 48213,
    "created_at": "2026-10-14 22:41:07",
    "version_id": "v1760481667000-1",
    "is_latest": true
  }
]"#;

const READ: &str = r#"use ant_core::data::{Client, DataMap};

// `item` comes from the manifest, or from the headers shown above.
let map: DataMap = serde_json::from_str(&item.datamap)?;

// 1. Fetch the container straight from the network.
let container = client.data_download(&map).await?;

// 2. Slice out your object.
let start = item.batch_offset as usize;
let end   = start + item.file_length as usize;
let ciphertext = container
    .get(start..end)
    .ok_or("container shorter than batch_offset + file_length")?;

// 3. Decrypt with YOUR key. The gateway never has it.
let plaintext = decrypt(ciphertext, &my_key)?;"#;

#[component]
fn Code(label: &'static str, code: &'static str) -> impl IntoView {
    view! {
        <pre tabindex="0" aria-label=label><code>{code}</code></pre>
    }
}

#[component]
pub fn Docs() -> impl IntoView {
    view! {
        <PageMeta
            title="Developer docs: out-of-band reads — S3nomi"
            description="Developer guide to S3nomi out-of-band Autonomi DataMap reads, synchronous PutObject headers, and the bucket manifest API."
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
                    <li><a href="#coords">"The three coordinates"</a></li>
                    <li><a href="#sources">"Where to get them"</a></li>
                    <li><a href="#read">"Reading the object"</a></li>
                    <li><a href="#notes">"Gotchas"</a></li>
                    <li><a href="#security">"Security"</a></li>
                </ul>
            </nav>

            <h2 id="why">"Why read out of band?"</h2>
            <p>
                "A normal "<code>"GetObject"</code>" goes through the gateway, which streams \
                 full objects directly from Autonomi or coalesces concurrent "<code>"Range"</code>", "
                <code>"?partNumber="</code>", and batch-constituent reads through a singleflight \
                 cache. That is simple, but it makes the gateway the bottleneck for download \
                 bandwidth. If you record an object's coordinates when you write it, your own \
                 workers, edge nodes or user devices can fetch it from the network directly and \
                 use the gateway for what it is best at: writes, versioning, listings and the \
                 Fjall index."
            </p>

            <h2 id="coords">"The three coordinates"</h2>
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
                                "The Autonomi DataMap for the stored container: the pointer that lets a \
                                 client locate and fetch the chunks. In HTTP headers it is prefixed with "
                                <code>"autonomi://"</code>" followed by JSON. In the manifest it is plain \
                                 JSON (alongside parsed "<code>"datamap_json"</code>")."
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
                    </tbody>
                </table>
            </div>

            <h2 id="sources">"Where to get them"</h2>

            <h3>"1. At write time: synchronous PutObject, CopyObject, or CompleteMultipartUpload"</h3>
            <p>
                "Send the "<code>"x-s3nomi-sync: true"</code>" header (or "
                <code>"x-amz-meta-s3nomi-sync: true"</code>" or query parameter "
                <code>"?sync=true"</code>") with "<code>"PutObject"</code>", "
                <code>"CopyObject"</code>", or "<code>"CompleteMultipartUpload"</code>". The \
                 gateway then waits until the object is committed to the network and returns the \
                 coordinates on the response as "<code>"x-amz-meta-datamap"</code>", "
                <code>"x-amz-meta-batch-offset"</code>" and "<code>"x-amz-meta-file-length"</code>". \
                 The wait is capped at 30 seconds. If it runs out you get a "
                <code>"RequestTimeout"</code>" error, but the object stays queued in the spool \
                 and will commit in the background. Note that standalone synchronous uploads \
                 bypass the ~18 MiB container batcher and therefore carry a 12 MiB minimum \
                 billable quota floor."
            </p>
            <Code label="Python example: synchronous PutObject" code=SYNC_PUT />

            <h3>"2. Per object: HeadObject and GetObject"</h3>
            <p>
                "Both "<code>"HeadObject"</code>" and "<code>"GetObject"</code>" (including \
                 versioned queries with "<code>"?versionId="</code>") return the same three \
                 values as "<code>"x-amz-meta-*"</code>" headers once the object version is \
                 committed. Before that, while it is still queued locally in the spool, you get "
                <code>"batch-offset"</code>" and "<code>"file-length"</code>
                " but no "<code>"datamap"</code>". Treat a missing "<code>"datamap"</code>
                " as \"not committed yet\" and retry."
            </p>
            <Code label="AWS CLI example: head-object" code=HEAD />

            <h3>"3. In bulk: the manifest API"</h3>
            <p>
                <code>"GET /_s3nomi/manifest/{bucket}"</code>" (or "
                <code>"GET /s3nomi/manifest/{bucket}"</code>") returns a JSON array of every \
                 committed object in the bucket, optionally filtered with "<code>"?prefix="</code>
                " and expanded across all committed object versions with "
                <code>"?versions=true"</code>". It is the easiest way to build or refresh a \
                 local index. Only committed objects appear, and only your own account's \
                 objects are ever returned."
            </p>
            <p>"Authenticate with any one of:"</p>
            <ul>
                <li>"AWS SigV4, in the "<code>"Authorization"</code>" header or as a presigned query string ("<code>"X-Amz-Expires"</code>" and "<code>"X-Amz-Date"</code>"). Sign the path "<code>"/_s3nomi/manifest/{bucket}"</code>"."</li>
                <li><code>"x-api-key: ACCESS_KEY:SECRET_KEY"</code></li>
                <li><code>"Authorization: Bearer ACCESS_KEY:SECRET_KEY"</code></li>
                <li><code>"x-access-key"</code>" and "<code>"x-secret-key"</code>" headers"</li>
            </ul>
            <p class="fine">
                "The gateway also accepts keys as query parameters, but avoid it: URLs end up in \
                 logs and browser history."
            </p>
            <Code label="curl example: manifest listing" code=MANIFEST />
            <p>
                "Each item carries "<code>"key"</code>", "<code>"size"</code>", "<code>"etag"</code>
                ", "<code>"datamap"</code>", "<code>"datamap_json"</code>", "
                <code>"batch_offset"</code>", "<code>"file_length"</code>" and "
                <code>"created_at"</code>" (plus "<code>"version_id"</code>" and "
                <code>"is_latest"</code>" when "<code>"?versions=true"</code>" is set). When "
                <code>"file_length"</code>" was not recorded, the manifest falls back to "
                <code>"size"</code>"."
            </p>

            <h2 id="read">"Reading the object"</h2>
            <ol>
                <li>"Parse the DataMap (strip the "<code>"autonomi://"</code>" prefix if it came from a header)."</li>
                <li>"Download the container from the Autonomi network with your own client."</li>
                <li>"Slice "<code>"file-length"</code>" bytes starting at "<code>"batch-offset"</code>"."</li>
                <li>"Decrypt the result with your own key."</li>
            </ol>
            <p>
                "For a byte range inside the object, add the range start to "<code>"batch-offset"</code>
                " before slicing. That is what the gateway does when you send a "<code>"Range"</code>
                " header or "<code>"?partNumber="</code>" query."
            </p>
            <Code label="Rust example: reading an object from the network" code=READ />

            <h2 id="notes">"Gotchas"</h2>
            <ul>
                <li>
                    <strong>"You download the whole container."</strong>
                    " In asynchronous mode, objects ≤ 18 MB are batched into ~18 MiB containers \
                     (using a 3-tier dwell policy: immediate flush at ≥ 18 MiB or ≥ 500 items, \
                     60s at ≥ 4 MiB, and 15m below 4 MiB). The DataMap refers to the container, \
                     not to your slice, so a small object in a batch still costs the full \
                     container download. Cache containers if you read many objects from the same \
                     batch (same "<code>"datamap"</code>")."
                </li>
                <li>
                    <strong>"Ciphertext in, ciphertext out."</strong>
                    " What you fetch is exactly what you uploaded: already client-side encrypted \
                     (and verified by the gateway's Shannon entropy and 146-format MIME inspector). \
                     Keep your keys, because nobody else can decrypt it."
                </li>
                <li>
                    <strong>"Overwrites, versioning, and quota."</strong>
                    " Refresh coordinates after an overwrite or delete rather than caching them \
                     forever. Because Autonomi storage is permanent and paid for at commit time, \
                     deleting or overwriting an object version that has already been committed to \
                     the network does not refund storage quota. However: (1) deleting or \
                     overwriting an uncommitted object still in the local spool—including rapid \
                     overwrites coalesced in place under default "<code>"EconomicCoalesced"</code>" \
                     bucket versioning (opt into "<code>"StrictS3"</code>" via "
                    <code>"x-s3nomi-versioning-mode: strict"</code>" on "
                    <code>"PutBucketVersioning"</code>" if you want every intermediate uncommitted \
                     write preserved)—refunds the uncommitted quota in full; (2) uploading a \
                     modified object whose convergent 4 MiB chunks already exist on the network \
                     ("<code>"AlreadyStored"</code>") automatically credits the deduplicated byte \
                     fraction back to your monthly and annual quotas on commit; and (3) copying a \
                     committed object via server-side "<code>"CopyObject"</code>" clones its \
                     encrypted DataMap without re-uploading payload bytes, charging only the \
                     32 KiB metadata disaster-recovery floor (vs. the 16 KiB batched object floor \
                     or 12 MiB standalone sync floor)."
                </li>
                <li>
                    <strong>"Verify what you fetch."</strong>
                    " Compare the length you sliced against "<code>"file-length"</code>
                    " and, if you stored a checksum with your data, check it after decrypting."
                </li>
                <li>
                    <strong>"Keep using the gateway for writes."</strong>
                    " Out-of-band access is for reads. Uploads, deletes, versioning, quota and \
                     the index all still go through your S3 endpoint."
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
        </article>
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
        assert!(html.contains("/_s3nomi/manifest/"));
        assert!(html.contains("data_download"));
        assert!(html.contains("mailto:info@s3nomi.net"));
        assert!(html.contains("href=\"/terms#changes\""));

        // Verify all 4 code blocks are keyboard-focusable (`<pre tabindex="0" aria-label=...>`).
        assert_eq!(html.matches("<pre tabindex=\"0\" aria-label=\"").count(), 4);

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
            vec!["why", "coords", "sources", "read", "notes", "security"]
        );
    }
}
