//! Developer documentation: out-of-band reads using the coordinate metadata
//! the S3nomi gateway returns. Derived from the s3nomi gateway source
//! (`gateway.rs`, `manifest.rs`).

use leptos::prelude::*;
use leptos_meta::Title;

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
  "https://YOUR-ENDPOINT/_s3nomi/manifest/my-bucket?prefix=photos/"

[
  {
    "key": "photos/2026/cat.jpg.enc",
    "size": 48213,
    "etag": "9b2cf535f27731c974343645a3985328",
    "datamap": "{...}",
    "datamap_json": { ... },
    "batch_offset": 8192,
    "file_length": 48213,
    "created_at": "2026-10-14 22:41:07"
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
        <Title text="Developer docs: out-of-band reads — S3nomi" />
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
                 integration to what you test."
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
                "A normal "<code>"GetObject"</code>" goes through the gateway, which downloads the \
                 chunks from the network and streams them to you. That is simple, but it makes the \
                 gateway the bottleneck for download bandwidth. If you record an object's \
                 coordinates when you write it, your own workers, edge nodes or user devices can \
                 fetch it from the network directly and use the gateway for what it is best at: \
                 writes, listings and the index."
            </p>

            <h2 id="coords">"The three coordinates"</h2>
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
                             client locate and fetch the chunks. In headers it is prefixed with "
                            <code>"autonomi://"</code>" followed by JSON. In the manifest it is plain JSON."
                        </td>
                    </tr>
                    <tr>
                        <th scope="row"><code>"batch-offset"</code></th>
                        <td>
                            "Byte offset of your object inside that container. Small files are \
                             batched together into one container, so this is often non-zero. It is "
                            <code>"0"</code>" for an object stored on its own."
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

            <h2 id="sources">"Where to get them"</h2>

            <h3>"1. At write time: synchronous PutObject"</h3>
            <p>
                "Send the "<code>"x-s3nomi-sync: true"</code>" header with "<code>"PutObject"</code>
                ". The gateway then waits until the object is committed to the network and returns \
                 the coordinates on the response as "<code>"x-amz-meta-datamap"</code>", "
                <code>"x-amz-meta-batch-offset"</code>" and "<code>"x-amz-meta-file-length"</code>". \
                 The wait is capped at 30 seconds. If it runs out you get a "
                <code>"RequestTimeout"</code>" error, but the object stays queued and will \
                 commit. Fetch its coordinates later with one of the methods below."
            </p>
            <Code label="Python example: synchronous PutObject" code=SYNC_PUT />

            <h3>"2. Per object: HeadObject"</h3>
            <p>
                <code>"HeadObject"</code>" returns the same three values as user metadata once the \
                 object is committed. Before that, while it is still queued locally, you get "
                <code>"batch-offset"</code>" and "<code>"file-length"</code>
                " but no "<code>"datamap"</code>". Treat a missing "<code>"datamap"</code>
                " as \"not committed yet\" and retry."
            </p>
            <Code label="AWS CLI example: head-object" code=HEAD />

            <h3>"3. In bulk: the manifest API"</h3>
            <p>
                <code>"GET /_s3nomi/manifest/{bucket}"</code>" returns a JSON array of every \
                 committed object in the bucket, optionally filtered with "<code>"?prefix="</code>
                ". It is the easiest way to build or refresh a local index. Only committed \
                 objects appear, and only your own account's objects are ever returned."
            </p>
            <p>"Authenticate with any one of:"</p>
            <ul>
                <li>"AWS SigV4, in the "<code>"Authorization"</code>" header or as a presigned query string. Sign the path "<code>"/_s3nomi/manifest/{bucket}"</code>"."</li>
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
                "Each item also carries "<code>"key"</code>", "<code>"size"</code>", "<code>"etag"</code>
                " and "<code>"created_at"</code>". When "<code>"file_length"</code>
                " was not recorded, the manifest falls back to "<code>"size"</code>"."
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
                " header."
            </p>
            <Code label="Rust example: reading an object from the network" code=READ />

            <h2 id="notes">"Gotchas"</h2>
            <ul>
                <li>
                    <strong>"You download the whole container."</strong>
                    " The DataMap refers to the container, not to your slice, so a small object in a \
                     large batch still costs the full container download. Cache containers if you \
                     read many objects from the same batch (same "<code>"datamap"</code>")."
                </li>
                <li>
                    <strong>"Ciphertext in, ciphertext out."</strong>
                    " What you fetch is exactly what you uploaded: already client-side encrypted. \
                     Keep your keys, because nobody else can decrypt it."
                </li>
                <li>
                    <strong>"Overwrites and quota."</strong>
                    " If you write the same key again, the newest entry wins—refresh coordinates \
                     after an overwrite or delete rather than caching them forever. Because \
                     Autonomi storage is permanent and paid for at commit time, deleting or \
                     overwriting an object that has already been committed to the network does not \
                     refund storage quota (overwriting a committed key charges the new object's \
                     full size against your quota). Quota is only refunded when deleting or \
                     replacing an uncommitted object still in the local spool or aborting a \
                     multipart upload."
                </li>
                <li>
                    <strong>"Verify what you fetch."</strong>
                    " Compare the length you sliced against "<code>"file-length"</code>
                    " and, if you stored a checksum with your data, check it after decrypting."
                </li>
                <li>
                    <strong>"Keep using the gateway for writes."</strong>
                    " Out-of-band access is for reads. Uploads, deletes, quota and the index all \
                     still go through your S3 endpoint."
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
                "Questions or something unclear? Contact details are on the "
                <a href="/terms#changes">"Terms page"</a>"."
            </p>
            <p><a class="btn btn-primary" href="/pricing">"Get an endpoint"</a></p>
        </article>
    }
}
