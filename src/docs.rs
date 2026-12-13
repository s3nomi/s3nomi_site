//! Developer documentation: out-of-band reads using the coordinate metadata
//! the S3nomi gateway returns. Derived from the s3nomi gateway source
//! (`gateway.rs`, `manifest.rs`).

use crate::app::PageMeta;
use crate::i18n::docs::{docs_copy, format_docs_web_vault_boundary};
use crate::i18n::{SiteLocale, active_locale, render_prose_with_ltr_code};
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
    # Explicit path-style (addressing_style = "path", https://s3.s3nomi.net/{bucket}) avoids
    # {bucket}.s3.s3nomi.net wildcard TLS hostname mismatches against https://s3.s3nomi.net;
    # synchronous commits wait up to 240s by default.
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

const HEAD: &str = r#"aws configure set default.s3.addressing_style path
# rclone: force_path_style = true | restic: -o s3.bucket-lookup=path | s3nomi-cli: native path-style default
aws --endpoint-url "${AWS_ENDPOINT_URL:-https://s3.s3nomi.net}" \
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

const SHARES_AND_NOTICES: &str = r#"# 1. Create, probe, or revoke an object-blind S3S\x01 share capsule (upload the target
#    object with x-s3nomi-standalone: true first; zero bucket/key is persisted server-side;
#    pipe credentials and capability headers via stdin -H @-):
printf 'x-api-key: %s:%s\n' "$AWS_ACCESS_KEY_ID" "$AWS_SECRET_ACCESS_KEY" | \
  curl -fsS -H @- -H 'Content-Type: application/json' \
    -X POST "${AWS_ENDPOINT_URL:-https://s3.s3nomi.net}/_s3nomi/shares" \
    -d '{"capsule_id_token_b64":"...","revoke_verifier_b64":"...","capsule_b64":"...","ttl_secs":604800,"max_opens":0}'

printf 'x-api-key: %s:%s\n' "$AWS_ACCESS_KEY_ID" "$AWS_SECRET_ACCESS_KEY" | \
  curl -fsS -H @- -H 'Content-Type: application/json' \
    -X POST "${AWS_ENDPOINT_URL:-https://s3.s3nomi.net}/_s3nomi/shares/status" \
    -d '{"share_ids":["<share_id>"]}'

printf 'X-S3nomi-Share-Revoke-Token: %s\n' "$S3NOMI_SHARE_REVOKE_TOKEN" | \
  curl -fsS -H @- -X DELETE "${AWS_ENDPOINT_URL:-https://s3.s3nomi.net}/_s3nomi/shares/<share_id>"

# 2. Public zero-auth capsule fetch on s3nomi.link (the #<capsule_key> fragment stays
#    client-side; statutorily disabled shares return HTTP 451 Unavailable For Legal Reasons):
curl -fsS "https://s3nomi.link/_s3nomi/shares/<share_id>" -o share.s3s

# Or decrypt and download directly out-of-band (route over Tor/VPN for P2P IP privacy):
s3nomi-cli open-share 'https://s3nomi.link/s/<share_id>#<capsule_key>' -o ./recovered-file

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
        <pre tabindex="0" aria-label=label lang="en" dir="ltr"><code>{code}</code></pre>
    }
}

#[component]
fn DocsIntroAndCoords(loc: SiteLocale) -> impl IntoView {
    let d = docs_copy(loc);
    view! {
        <h2 id="why">{d.why_h2}</h2>
        <p>{render_prose_with_ltr_code(d.why_body)}</p>

        <h2 id="coords">{d.coords_h2}</h2>
        <div class="table-scroll" tabindex="0" role="region" aria-labelledby="coords">
            <table>
                <caption class="visually-hidden">{d.table_caption}</caption>
                <thead>
                    <tr><th scope="col">{d.th_field}</th><th scope="col">{d.th_meaning}</th></tr>
                </thead>
                <tbody>
                    <tr>
                        <th scope="row"><code dir="ltr">"datamap"</code></th>
                        <td>{render_prose_with_ltr_code(d.coord_datamap_desc)}</td>
                    </tr>
                    <tr>
                        <th scope="row"><code dir="ltr">"batch-offset"</code></th>
                        <td>{render_prose_with_ltr_code(d.coord_batch_offset_desc)}</td>
                    </tr>
                    <tr>
                        <th scope="row"><code dir="ltr">"file-length"</code></th>
                        <td>{render_prose_with_ltr_code(d.coord_file_length_desc)}</td>
                    </tr>
                    <tr>
                        <th scope="row"><code dir="ltr">"standalone"</code></th>
                        <td>{render_prose_with_ltr_code(d.coord_standalone_desc)}</td>
                    </tr>
                </tbody>
            </table>
        </div>
    }
}

#[component]
fn DocsManifestSubsection(loc: SiteLocale) -> impl IntoView {
    let d = docs_copy(loc);
    view! {
        <h3>{d.s3_h3}</h3>
        <p>{render_prose_with_ltr_code(d.s3_intro)}</p>
        <p>{render_prose_with_ltr_code(d.s3_pagination_body)}</p>
        <p>{render_prose_with_ltr_code(d.s3_auth_lead)}</p>
        <ul>
            <li>{render_prose_with_ltr_code(d.s3_sigv4_bullet)}</li>
            <li><code dir="ltr">"x-api-key: ACCESS_KEY:SECRET_KEY"</code></li>
            <li><code dir="ltr">"Authorization: Bearer ACCESS_KEY:SECRET_KEY"</code></li>
            <li>
                <code dir="ltr">"x-access-key"</code>
                {d.s3_and_headers_join}
                <code dir="ltr">"x-secret-key"</code>
                {d.s3_headers_suffix}
            </li>
        </ul>
        <p class="fine">{render_prose_with_ltr_code(d.s3_mutual_excl_and_loopback_403_fine)}</p>
        <Code label=d.code_manifest_aria code=MANIFEST />
        <p>{render_prose_with_ltr_code(d.s3_item_fields_body)}</p>
        <p>{render_prose_with_ltr_code(d.s3_egress_and_64mib_rescue_body)}</p>
    }
}

#[component]
fn DocsSourcesSection(loc: SiteLocale) -> impl IntoView {
    let d = docs_copy(loc);
    view! {
        <h2 id="sources">{d.sources_h2}</h2>

        <h3>{d.s1_h3}</h3>
        <p>{render_prose_with_ltr_code(d.s1_body)}</p>
        <Code label=d.code_sync_put_aria code=SYNC_PUT />

        <h3>{d.s2_h3}</h3>
        <p>{render_prose_with_ltr_code(d.s2_body)}</p>
        <Code label=d.code_head_aria code=HEAD />

        <DocsManifestSubsection loc=loc />
    }
}

#[component]
fn DocsReadSection(loc: SiteLocale) -> impl IntoView {
    let d = docs_copy(loc);
    let steps = d
        .read_steps
        .into_iter()
        .map(|step| view! { <li>{render_prose_with_ltr_code(step)}</li> })
        .collect_view();
    view! {
        <h2 id="read">{d.read_h2}</h2>
        <ol>{steps}</ol>
        <p>{render_prose_with_ltr_code(d.read_range_body)}</p>
        <Code label=d.code_read_aria code=READ />
    }
}

#[component]
fn DocsSharesAndNoticesSection(loc: SiteLocale) -> impl IntoView {
    let d = docs_copy(loc);
    view! {
        <h2 id="shares">{d.shares_h2}</h2>
        <p>{render_prose_with_ltr_code(d.shares_standalone_and_s3s_body)}</p>
        <p>
            {render_prose_with_ltr_code(d.shares_notices_before_link)}
            <A href=loc.localize_path("/pricing#manage-account")>{d.shares_manage_account_label}</A>
            {render_prose_with_ltr_code(d.shares_notices_after_link)}
        </p>
        <p>{render_prose_with_ltr_code(d.shares_opsec_body)}</p>
        <Code label=d.code_shares_aria code=SHARES_AND_NOTICES />
    }
}

#[component]
fn DocsNotesAndSecuritySection(loc: SiteLocale) -> impl IntoView {
    let d = docs_copy(loc);
    let legal = crate::legal::active_legal_config();
    let mailto_href = format!("mailto:{}", legal.contact_email);
    let web_app_url = crate::download::active_app_release_config().web_app_url;
    let gotchas_list = d
        .gotchas
        .into_iter()
        .map(|(heading, body)| {
            view! {
                <li>
                    <strong>{render_prose_with_ltr_code(heading)}</strong>
                    " "
                    {render_prose_with_ltr_code(body)}
                </li>
            }
        })
        .collect_view();
    let ext_boundaries_list = d
        .security_ext_boundaries
        .into_iter()
        .map(|b| view! { <li>{render_prose_with_ltr_code(b)}</li> })
        .collect_view();

    let web_vault_li = if loc == SiteLocale::En {
        let audit_cmd = format!("s3nomi-cli audit-web {web_app_url}");
        view! {
            <li>
                <span>
                    <strong>"Browser Web-Vault origin trust vs. native binary verification: "</strong>
                    "Unlike native "<code dir="ltr">"s3nomi_app"</code>" and "<code dir="ltr">"s3nomi-cli"</code>
                    " binaries (verified once offline against 2-of-2 "
                    <code dir="ltr">"Ed25519 + ML-DSA-65"</code>" "<code dir="ltr">"release-manifest.v1.json"</code>" "
                </span>
                <span>
                    "+ the Autonomi "<code dir="ltr">"ML-DSA-65"</code>" "<code dir="ltr">"Pointer"</code>
                    "), the browser Web Vault ("
                    <code>{web_app_url}</code>
                    ") inherently trusts the live HTTPS web origin on each load—audit it first with "
                    <code dir="ltr">{audit_cmd}</code>
                    " or use verified native binaries."
                </span>
            </li>
        }
        .into_any()
    } else {
        let formatted = format_docs_web_vault_boundary(loc, &web_app_url);
        view! { <li>{render_prose_with_ltr_code(&formatted)}</li> }.into_any()
    };

    view! {
        <h2 id="notes">{d.notes_h2}</h2>
        <ul>{gotchas_list}</ul>

        <h2 id="security">{d.security_h2}</h2>
        <p>{render_prose_with_ltr_code(d.security_datamap_body)}</p>
        <p>{render_prose_with_ltr_code(d.security_pq_dr_body)}</p>
        <p>{render_prose_with_ltr_code(d.security_grover_body)}</p>
        <ul>
            {ext_boundaries_list}
            {web_vault_li}
        </ul>
        <p>
            {d.questions_before_email}
            <a href=mailto_href>{legal.contact_email}</a>
            {d.questions_mid_terms}
            <A href=loc.localize_path("/terms#changes")>{d.terms_link_label}</A>
            {d.questions_after_terms}
        </p>
        <p><A href=loc.localize_path("/pricing") {..} class="btn btn-primary">{d.cta_get_endpoint}</A></p>
    }
}

#[component]
pub fn Docs() -> impl IntoView {
    view! {
        <PageMeta
            title=move || docs_copy(active_locale()).meta_title
            description=move || docs_copy(active_locale()).meta_description
            canonical_path="/docs"
        />
        {move || {
            let loc = active_locale();
            let d = docs_copy(loc);
            view! {
                <article class="wrap section narrow prose docs">
                    <p class="eyebrow">{d.eyebrow}</p>
                    <h1>{d.h1}</h1>
                    <p class="lead">{render_prose_with_ltr_code(d.lead)}</p>
                    <p class="fine">
                        {d.early_access_before_link}
                        <A href=loc.localize_path("/download")>{d.download_link_label}</A>
                        {d.early_access_after_link}
                    </p>

                    <nav aria-label=d.toc_nav_aria class="toc">
                        <ul>
                            <li><a href="#why">{d.toc_why}</a></li>
                            <li><a href="#coords">{d.toc_coords}</a></li>
                            <li><a href="#sources">{d.toc_sources}</a></li>
                            <li><a href="#read">{d.toc_read}</a></li>
                            <li><a href="#shares">{d.toc_shares}</a></li>
                            <li><a href="#notes">{d.toc_notes}</a></li>
                            <li><a href="#security">{d.toc_security}</a></li>
                        </ul>
                    </nav>

                    <DocsIntroAndCoords loc=loc />
                    <DocsSourcesSection loc=loc />
                    <DocsReadSection loc=loc />
                    <DocsSharesAndNoticesSection loc=loc />
                    <DocsNotesAndSecuritySection loc=loc />
                </article>
            }
        }}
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

        // 3. AWS CLI `HEAD`: explicit path-style config (`addressing_style path`, `rclone`, `restic`,
        //    `s3nomi-cli` note) + explicit `--endpoint-url` + valid JSON output block with 64-hex BLAKE3 ETag
        //    and 4th `standalone` coordinate
        assert!(HEAD.contains("aws configure set default.s3.addressing_style path"));
        assert!(HEAD.contains("force_path_style = true"));
        assert!(HEAD.contains("-o s3.bucket-lookup=path"));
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
        //    object-blind `/_s3nomi/shares` capability workflow, `s3nomi.link/s/`, `451`,
        //    `s3nomi-cli open-share`, Tor/VPN guidance, and `/_s3nomi/notices`
        assert!(SHARES_AND_NOTICES.contains("curl -fsS -H @-"));
        assert!(SHARES_AND_NOTICES.contains("x-s3nomi-standalone: true"));
        assert!(SHARES_AND_NOTICES.contains("S3S\\x01"));
        assert!(SHARES_AND_NOTICES.contains("/_s3nomi/shares"));
        assert!(SHARES_AND_NOTICES.contains("/_s3nomi/shares/status"));
        assert!(SHARES_AND_NOTICES.contains("X-S3nomi-Share-Revoke-Token"));
        assert!(SHARES_AND_NOTICES.contains("capsule_id_token_b64"));
        assert!(SHARES_AND_NOTICES.contains("https://s3nomi.link/s/<share_id>#<capsule_key>"));
        assert!(!SHARES_AND_NOTICES.contains("app.s3nomi.net/s/"));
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
        assert!(html.contains("/_s3nomi/shares/status"));
        assert!(html.contains("X-S3nomi-Share-Revoke-Token"));
        assert!(html.contains("capsule_id_token_b64"));
        assert!(html.contains("sealed_issuer_box"));
        assert!(html.contains("s3nomi_oob_wasm"));
        assert!(html.contains("https://s3nomi.link/s/"));
        assert!(!html.contains("app.s3nomi.net/s/"));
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
