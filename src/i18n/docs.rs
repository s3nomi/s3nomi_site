//! Compile-time 6-locale translations for `/docs` out-of-band developer documentation (`6.16`).

use crate::i18n::SiteLocale;

#[derive(Clone, Copy, Debug)]
pub struct DocsCopy {
    // SEO & Hero
    pub meta_title: &'static str,
    pub meta_description: &'static str,
    pub eyebrow: &'static str,
    pub h1: &'static str,
    pub lead: &'static str,
    pub early_access_before_link: &'static str,
    pub download_link_label: &'static str,
    pub early_access_after_link: &'static str,

    // Table of Contents
    pub toc_nav_aria: &'static str,
    pub toc_why: &'static str,
    pub toc_coords: &'static str,
    pub toc_sources: &'static str,
    pub toc_read: &'static str,
    pub toc_shares: &'static str,
    pub toc_notes: &'static str,
    pub toc_security: &'static str,

    // #why
    pub why_h2: &'static str,
    pub why_body: &'static str,

    // #coords
    pub coords_h2: &'static str,
    pub table_caption: &'static str,
    pub th_field: &'static str,
    pub th_meaning: &'static str,
    pub coord_datamap_desc: &'static str,
    pub coord_batch_offset_desc: &'static str,
    pub coord_file_length_desc: &'static str,
    pub coord_standalone_desc: &'static str,

    // #sources
    pub sources_h2: &'static str,
    pub s1_h3: &'static str,
    pub s1_body: &'static str,
    pub code_sync_put_aria: &'static str,
    pub s2_h3: &'static str,
    pub s2_body: &'static str,
    pub code_head_aria: &'static str,
    pub s3_h3: &'static str,
    pub s3_intro: &'static str,
    pub s3_pagination_body: &'static str,
    pub s3_auth_lead: &'static str,
    pub s3_sigv4_bullet: &'static str,
    pub s3_and_headers_join: &'static str,
    pub s3_headers_suffix: &'static str,
    pub s3_mutual_excl_and_loopback_403_fine: &'static str,
    pub code_manifest_aria: &'static str,
    pub s3_item_fields_body: &'static str,
    pub s3_egress_and_64mib_rescue_body: &'static str,

    // #read
    pub read_h2: &'static str,
    pub read_steps: [&'static str; 4],
    pub read_range_body: &'static str,
    pub code_read_aria: &'static str,

    // #shares
    pub shares_h2: &'static str,
    pub shares_standalone_and_s3s_body: &'static str,
    pub shares_notices_before_link: &'static str,
    pub shares_manage_account_label: &'static str,
    pub shares_notices_after_link: &'static str,
    pub shares_opsec_body: &'static str,
    pub code_shares_aria: &'static str,

    // #notes
    pub notes_h2: &'static str,
    pub gotchas: [(&'static str, &'static str); 6],

    // #security
    pub security_h2: &'static str,
    pub security_datamap_body: &'static str,
    pub security_pq_dr_body: &'static str,
    pub security_grover_body: &'static str,
    pub security_ext_boundaries: [&'static str; 3],
    pub questions_before_email: &'static str,
    pub questions_mid_terms: &'static str,
    pub terms_link_label: &'static str,
    pub questions_after_terms: &'static str,
    pub cta_get_endpoint: &'static str,
}

const EN: DocsCopy = DocsCopy {
    meta_title: "Developer docs: out-of-band reads — S3nomi",
    meta_description: "Developer guide to S3nomi out-of-band Autonomi 4-coordinate DataMap reads, synchronous PutObject headers, S3S\\x01 share capsules, zero-email account notices, and paginated/NDJSON bucket manifests.",
    eyebrow: "For S3 endpoint developers",
    h1: "Out-of-band reads",
    lead: "The S3nomi gateway can tell you exactly where an object lives on the Autonomi network. Use that to fetch data directly from the network instead of streaming every byte back through the gateway.",
    early_access_before_link: "These interfaces are part of the early-access service and may change. Pin your integration to what you test. Looking for our ready-to-use desktop, mobile, or browser client instead? ",
    download_link_label: "Download the S3nomi app or launch the Web Vault",
    early_access_after_link: ".",

    toc_nav_aria: "On this page",
    toc_why: "Why read out of band?",
    toc_coords: "The four coordinates",
    toc_sources: "Where to get them",
    toc_read: "Reading the object",
    toc_shares: "Zero-egress share capsules & account notices",
    toc_notes: "Gotchas",
    toc_security: "Security",

    why_h2: "Why read out of band?",
    why_body: "A normal `GetObject` goes through the gateway, which streams full objects directly from Autonomi or coalesces concurrent `Range`, `?partNumber=`, and batch-constituent reads through a singleflight cache. That is simple, but it makes the gateway the bottleneck for download bandwidth. If you record an object's coordinates when you write it, your own workers, edge nodes or user devices can fetch it from the network directly and use the gateway for what it is best at: writes, versioning, listings and the Fjall index.",

    coords_h2: "The four coordinates",
    table_caption: "Object coordinate fields",
    th_field: "Field",
    th_meaning: "Meaning",
    coord_datamap_desc: "The Autonomi DataMap (`self_encryption::DataMap`, re-exported as `ant_core::data::DataMap`) for the stored container: the pointer that lets a client locate and fetch the chunks. In HTTP headers it is prefixed with `autonomi://` followed by JSON. In the manifest it is plain JSON (alongside parsed `datamap_json`).",
    coord_batch_offset_desc: "Byte offset of your object inside that container. Small files (≤ 18 MB) are batched together into ~18 MiB containers in async mode, so this is often non-zero. It is `0` for a standalone object.",
    coord_file_length_desc: "Length in bytes of your object. Your object is the slice `[batch-offset, batch-offset + file-length)` of the downloaded container.",
    coord_standalone_desc: "Boolean isolation marker (`true` or `false`). Set to `true` when an object was uploaded into its own isolated 1-object Autonomi container via `x-s3nomi-standalone: true` (or `x-amz-meta-s3nomi-standalone: true`, carrying the 12 MiB standalone minimum billable quota floor) so sharing its DataMap never exposes sibling objects in a shared ~18 MiB batch container (`false` for multi-object batched containers).",

    sources_h2: "Where to get them",
    s1_h3: "1. At write time: synchronous PutObject, CopyObject, or CompleteMultipartUpload",
    s1_body: "Send the `x-s3nomi-sync: true` header (or `x-amz-meta-s3nomi-sync: true` via S3 `Metadata`, or query parameter `?sync=true`) with `PutObject`, `CopyObject`, or `CompleteMultipartUpload`. The gateway then waits until the object is committed to the network and returns the coordinates on the response as `x-amz-meta-datamap`, `x-amz-meta-batch-offset`, `x-amz-meta-file-length`, and `x-amz-meta-standalone`. The server-side wait is capped at 240 seconds by default (`--sync-timeout-secs 240`; clampable per request via `x-s3nomi-sync-timeout-secs` / `x-s3nomi-sync-timeout-ms` or `?sync_timeout_secs=`, so set your HTTP client socket read timeout to ≥ 300s). If the wait runs out you get a `408 RequestTimeout` error: by default the object stays queued in the spool to finish committing in the background (pass `x-s3nomi-idempotency-key` so retries re-attach without double-charging quota, or `x-s3nomi-sync-cancel-on-timeout: true` to roll back unstarted uploads on timeout). Standalone synchronous uploads and explicit `x-s3nomi-standalone: true` uploads bypass the ~18 MiB container batcher and carry a 12 MiB minimum billable quota floor; synchronous `CopyObject` of an already-committed object still uses zero-copy DataMap cloning at only the 32 KiB metadata floor.",
    code_sync_put_aria: "Python example: synchronous PutObject",
    s2_h3: "2. Per object: HeadObject and GetObject",
    s2_body: "Both `HeadObject` and `GetObject` (including versioned queries with `?versionId=`) return the same four values as `x-amz-meta-*` headers once the object version is committed (`datamap`, `batch-offset`, `file-length`, and `standalone`). Before that, while it is still queued locally in the spool, you get `batch-offset` and `file-length` but no `datamap`. Treat a missing `datamap` as \"not committed yet\" and retry.",
    code_head_aria: "AWS CLI example: head-object",
    s3_h3: "3. In bulk: the manifest API",
    s3_intro: "`GET /_s3nomi/manifest/{bucket}` (or `GET /s3nomi/manifest/{bucket}`, with `HEAD` also supported) returns committed objects in the bucket, optionally filtered with `?prefix=` and expanded across all committed versions with `?versions=true`.",
    s3_pagination_body: "Pagination is bounded via `?limit=1..=10000` (default 1,000 objects per page) and opaque continuation cursor `?cursor=sn1:...`, returning `x-s3nomi-has-more: true|false` and `x-s3nomi-next-cursor: sn1:...` headers. For large buckets, pass `?format=ndjson` to stream one JSON object per line (`x-s3nomi-stream: ndjson`, `Content-Type: application/x-ndjson`). Because HTTP `200 OK` headers are committed before streaming begins, always inspect every line and any trailing sentinel for `s3nomi:stream-error` (`{\"s3nomi:stream-error\": \"...\"}`) before treating a stream as complete. Only committed objects belonging to your own account are ever returned.",
    s3_auth_lead: "Authenticate with exactly one of:",
    s3_sigv4_bullet: "AWS SigV4, in the `Authorization: AWS4-HMAC-SHA256 ...` header (signing `host` and `x-amz-date` or `date` within 15 minutes, plus any `x-amz-*` headers, with the empty-body SHA-256 or `UNSIGNED-PAYLOAD`) or as a presigned query string (`X-Amz-Algorithm=AWS4-HMAC-SHA256`, `X-Amz-Credential`, `X-Amz-Date`, `X-Amz-Expires` in `1..=604800`, `X-Amz-SignedHeaders`, and `X-Amz-Signature`). Sign the exact path you request (`/_s3nomi/manifest/{bucket}` or `/s3nomi/manifest/{bucket}`—cross-route signature replay between the two paths is rejected with `403 Forbidden`).",
    s3_and_headers_join: " and ",
    s3_headers_suffix: " headers",
    s3_mutual_excl_and_loopback_403_fine: "Do not combine multiple authentication mechanisms on the same request: the gateway rejects requests that mix SigV4 headers/presigned parameters with `x-api-key`, `x-access-key`, `Bearer`, or query credentials (or send duplicate `Authorization` headers) with `401 Unauthorized (Multiple authentication mechanisms are not allowed)`—a common gotcha when using an S3 SDK or CLI helper that attaches SigV4 automatically. Non-loopback or proxy-forwarded (`X-Forwarded-For` / `X-Real-IP`) `?access_key=&secret_key=` query-parameter credentials are rejected with `403 Forbidden` so secret keys never leak into external URLs, reverse-proxy logs, or browser history (permitted strictly on direct un-forwarded loopback `127.0.0.1` / `[::1]` developer calls).",
    code_manifest_aria: "curl example: manifest listing",
    s3_item_fields_body: "Each item carries `key`, `size`, `etag` (64-character lowercase hex BLAKE3 digest, or `<blake3>-<parts>` for multipart objects), `datamap`, `datamap_json`, `batch_offset`, `file_length`, `standalone`, and RFC 3339 UTC `created_at` (plus `version_id` and `is_latest` when `?versions=true` is set; `is_latest` is `false` when a newer uncommitted write for the same key is still buffered in the local spool). When `file_length` was not recorded, the manifest falls back to `size`.",
    s3_egress_and_64mib_rescue_body: "Normal manifest responses count against your 10x annual gateway HTTP egress allowance (`1,000 GiB/year`). However, active accounts retain a protected 64 MiB/month Sovereign Manifest Rescue Reserve on `GET /_s3nomi/manifest/{bucket}` even if 10x `GetObject` egress is exhausted. Naturally expired accounts (`LapsedNaturalExpiry`—unlike `PaymentRevoked` chargebacks/refunds or `SuspendedAbuse` terminations, which block all endpoints) also retain bounded 64 MiB read-only manifest export access so you can recover files directly from Autonomi at zero gateway egress.",

    read_h2: "Reading the object",
    read_steps: [
        "Parse the DataMap into `ant_core::data::DataMap` (strip the `autonomi://` prefix if it came from an HTTP header).",
        "Connect a read-only Autonomi client (`ant-core = \"0.14.0\"` on crates.io) with `bundled_bootstrap_seeds()` and download the container.",
        "Convert `batch-offset` and `file-length` with `usize::try_from` + `checked_add` (never raw `as usize` casts or unchecked `+`, which can truncate or overflow on 32-bit/WASM targets) and slice `container.get(start..end)`.",
        "Decrypt the result with your own key.",
    ],
    read_range_body: "For a byte range inside a large standalone object or container, validate the range offset with `checked_add` onto `batch-offset` and either slice a cached container or call `client.data_download_range(&map, range_start, range_len).await?` to fetch only the overlapping 4 MiB chunk records (always check `bytes.len() == range_len`, since `data_download_range` clamps at container EOF).",
    code_read_aria: "Rust example: reading an object from the network",

    shares_h2: "Zero-egress share capsules & account notices",
    shares_standalone_and_s3s_body: "Standalone 1-object isolation (`x-s3nomi-standalone: true`): Because an Autonomi DataMap grants access to every byte in its container, never share a DataMap from a multi-object batched container (`standalone: false`). Upload shareable objects with `x-s3nomi-standalone: true` (or `x-amz-meta-s3nomi-standalone: true`, carrying the 12 MiB standalone minimum billable quota floor) so the gateway isolates the object in a dedicated 1-object container (`batch-offset: 0`, `standalone: true`). Object-blind capability-authenticated `S3S\\x01` share capsules (`/_s3nomi/shares`): Wrap the standalone DataMap and decryption material inside a client-encrypted `S3S\\x01` capsule and publish it via `POST /_s3nomi/shares` accepting `{ capsule_id_token_b64, revoke_verifier_b64, capsule_b64, ttl_secs, max_opens }` with zero `bucket` or `key` persisted (`0` `share_id -> (bucket, key)` mapping; each record embeds only a fixed-size `1,200`-byte `sealed_issuer_box` encrypted via `X25519 + ML-KEM-768` `seal_box_hybrid_pq` to `s3nomi LLC`'s `100%` offline cold key for statutory `HTTP 451` takedowns). Probe batch status via `POST /_s3nomi/shares/status` and revoke a capsule via `DELETE /_s3nomi/shares/{share_id}` using capability header `X-S3nomi-Share-Revoke-Token`. Share links are hosted on a dedicated eTLD+1 share-drop domain at `https://s3nomi.link/s/<share_id>#<capsule_key>` (serving strictly the Flutter-free `s3nomi_oob_wasm` WebRTC Direct viewer and unauthenticated single-capsule `GET /_s3nomi/shares/{share_id}`, with `/s/*` disabled on `app.s3nomi.net` to insulate the Web Vault and `s3nomi.net` from third-party URL blocklists) while `#<capsule_key>` stays strictly in the URL fragment and never reaches the gateway. Share links disabled following a statutory DMCA `17 U.S.C. § 512(c)` takedown return `HTTP 451 Unavailable For Legal Reasons`.",
    shares_notices_before_link: "Zero-email notice discovery (`x-s3nomi-pending-notices` & `/_s3nomi/notices`): Zero-email accounts have no email address on file, so the gateway signals pending billing, expiration, and statutory notices via the in-band `x-s3nomi-pending-notices` response header and serves full notice payloads on authenticated `GET /_s3nomi/notices` (also inspectable interactively at ",
    shares_manage_account_label: "/pricing#manage-account",
    shares_notices_after_link: ").",
    shares_opsec_body: "CLI consumption & Tor / VPN P2P OpSec: Consume share links out-of-band at zero gateway egress via `s3nomi-cli open-share 'https://s3nomi.link/s/<share_id>#<capsule_key>' -o <output>`, `s3nomi_app`, or the dedicated `s3nomi_oob_wasm` viewer on `s3nomi.link` (`/s/*` is disabled on `app.s3nomi.net`). Whenever network-layer IP anonymity is required, route both `/_s3nomi/shares/{share_id}` / `/s/<share_id>` HTTPS capsule fetches on `s3nomi.link` and direct Autonomi P2P reads (`QUIC` / `WebRTC Direct`) over Tor or a trusted no-log VPN so peer nodes and gateways cannot observe your IP address.",
    code_shares_aria: "curl & CLI example: standalone share capsules and account notices",

    notes_h2: "Gotchas",
    gotchas: [
        (
            "Path-style & virtual-hosted S3 addressing and opaque CSPRNG bucket names.",
            "S3nomi's gateway (`https://s3.s3nomi.net`, region `us-east-1`) supports both path-style (`https://s3.s3nomi.net/{bucket}/{key}`) and virtual-hosted-style (`https://{bucket}.s3.s3nomi.net/{key}`) S3 URLs. External S3 CLIs and SDKs default to virtual-hosted `{bucket}.s3.s3nomi.net` addressing and hit TLS hostname errors against `https://s3.s3nomi.net`, so configure path-style upfront: `aws configure set default.s3.addressing_style path` (`aws-cli` v2), `s3={\"addressing_style\": \"path\"}` (`boto3`), `force_path_style = true` (`rclone`), `-o s3.bucket-lookup=path` (`restic`), `.force_path_style(true)` (Rust `aws-sdk-s3`), `forcePathStyle: true` (JS `@aws-sdk/client-s3`), or `UsePathStyle = true` (Go `aws-sdk-go-v2`); `s3nomi_app` and `s3nomi-cli` use path-style natively by default. Bucket names are globally unique across tenants and default to opaque CSPRNG identifiers: use your provisioned bucket (`$S3NOMI_BUCKET`, `sn-<16-char-base32>`, e.g. `sn-a7k9m2p4q8r3t5v2`) rather than generic names like `my-bucket` (writing to another tenant's bucket fails with `403 AccessDenied`, and calling `PutBucketVersioning` on an uncreated bucket returns `404 NoSuchBucket`).",
        ),
        (
            "You download the whole container (unless using ranged chunk reads).",
            "In asynchronous mode, objects ≤ 18 MB stage in volatile RAM `tmpfs` (`/run/s3nomi-fastspool`) and batch into ~18 MiB containers under a size- and pressure-scaled dwell policy (`0s` immediate flush at ≥ 18 MiB or ≥ 500 items, `60s` at 4–18 MiB, and `15m–6h` below 4 MiB). The DataMap refers to the container, not to your slice, so cache downloaded containers in memory or on disk if you read multiple objects sharing the same `datamap`.",
        ),
        (
            "Ciphertext in, ciphertext out — plus client-side SIV filename privacy.",
            "What you fetch is exactly what you uploaded: already client-side encrypted (and verified across every `64 KiB` block by full-stream sliding-window Q32.32 Shannon entropy and `150+` / `151`-node format inspection). Both `s3nomi_app` and shared-core `s3nomi-cli` (`open-share`, `audit-web`) encrypt filenames using prefix-preserving SIV path encryption with zero GUI/CLI path collisions. For third-party S3 tools, pair `rclone crypt` (`filename_encryption = standard` EME) and opt-in `--require-opaque-keys` so sensitive filenames stay opaque. Keep your keys, because nobody else can decrypt it.",
        ),
        (
            "Overwrites, versioning, and quota.",
            "Refresh coordinates after an overwrite or delete rather than caching them forever. Because Autonomi storage is permanent and paid for at commit time, deleting or overwriting an object version that has already been committed to the network does not refund storage quota. However: (1) deleting or overwriting an uncommitted object still in the local spool—including rapid overwrites coalesced in place under default `EconomicCoalesced` bucket versioning (opt into `StrictS3` via `x-s3nomi-versioning-mode: strict` on `PutBucketVersioning` if you want every intermediate uncommitted write preserved)—refunds the uncommitted quota in full; (2) uploading a modified object whose convergent 4 MiB chunks already exist on the network (`AlreadyStored`) automatically credits the deduplicated byte fraction back to your monthly and annual quotas on commit; and (3) copying a committed object via server-side `CopyObject` clones its encrypted DataMap without re-uploading payload bytes, charging only the 32 KiB metadata disaster-recovery floor (vs. the 16 KiB batched object floor or 12 MiB standalone sync floor).",
        ),
        (
            "Verify what you fetch.",
            "Compare the length you sliced against `file-length` and, if you stored a checksum or AEAD tag with your data, verify it during decryption.",
        ),
        (
            "Keep using the gateway for writes.",
            "Out-of-band access is for reads. Uploads, deletes, versioning, quota and the index all still go through your S3 endpoint.",
        ),
    ],

    security_h2: "Security",
    security_datamap_body: "Treat a DataMap as a secret capability. Anyone holding it can locate and fetch the stored chunks, so don't log it, put it in URLs or send it to untrusted parties. Your payloads are encrypted with your own keys before upload, so a leaked DataMap on its own does not expose plaintext, but you should still keep it private.",
    security_pq_dr_body: "Hybrid post-quantum disaster recovery: Gateway disaster-recovery metadata commits use hybrid post-quantum `X25519 + ML-KEM-768` (`FIPS 203`) sealed boxes anchored by an `ML-DSA-65` (`FIPS 204`)-signed Autonomi `Pointer` whose 32-byte recovery decryption seed is held 100% offline against Harvest-Now, Decrypt-Later (HNDL) adversaries.",
    security_grover_body: "Post-quantum CLI encryption & Grover passphrase bound: For external S3 CLI/SDK uploads, prefer hybrid post-quantum `age-keygen -pq` (`age1pq1...`, e.g. `age -r age1pq1... -o backup.tar.enc backup.tar`) or 256-bit AEAD keys. Under Grover's quantum search algorithm (`2^(n/2)`), 256-bit keys (`ChaCha20-Poly1305`, 256-bit keyless `Vault Key` / 24-word BIP-39 Recovery Kit, and `age1pq1...` recipients) retain 128-bit post-quantum security, whereas passphrases used in Master Passphrase Mode or `age -p` should carry ≥ 256 bits of entropy (≥ 20 random Diceware/EFF words) for equivalent post-quantum HNDL resistance.",
    security_ext_boundaries: [
        "External boundary 1 — Public WebPKI ACME X.509 certificate signatures: Public browser CAs sign TLS leaf certificates with classical `ECDSA`/`RSA`, even while TLS 1.3 key exchange uses hybrid `X25519MLKEM768` forward secrecy against passive HNDL capture.",
        "External boundary 2 — Arbitrum One secp256k1 EVM gas/payment wallet signatures: Used solely by the gateway's hot wallet to pay on-chain Autonomi storage fees—never holding or encrypting customer data.",
        "External boundary 3 — Bring-Your-Own Client-Side Encryption (BYO-CSE) CLI cipher choice: External S3 CLI/SDK callers who opt for classical `X25519`-only `age1...`, classical PGP, or low-entropy passphrases instead of `age-keygen -pq` (`age1pq1...`) or 256-bit AEAD keys retain classical security for those objects.",
    ],
    questions_before_email: "Questions or something unclear? Email ",
    questions_mid_terms: " or see contact details on the ",
    terms_link_label: "Terms page",
    questions_after_terms: ".",
    cta_get_endpoint: "Get an endpoint",
};

const ES: DocsCopy = DocsCopy {
    meta_title: "Documentación para desarrolladores: lecturas fuera de banda — S3nomi",
    meta_description: "Guía para desarrolladores sobre lecturas DataMap de 4 coordenadas en Autonomi fuera de banda, encabezados PutObject síncronos, cápsulas compartidas S3S\\x01, avisos de cuenta sin correo y manifiestos paginados/NDJSON.",
    eyebrow: "Para desarrolladores de puntos de conexión S3",
    h1: "Lecturas fuera de banda",
    lead: "La pasarela S3nomi puede indicarles exactamente dónde vive un objeto en la red Autonomi. Usen esa información para obtener los datos directamente de la red en lugar de transmitir cada byte de vuelta a través de la pasarela.",
    early_access_before_link: "Estas interfaces forman parte del servicio de acceso anticipado y pueden cambiar. Fijen su integración a lo que prueben. ¿Buscan en cambio nuestro cliente listo para usar de escritorio, móvil o navegador? ",
    download_link_label: "Descarguen la app de S3nomi o abran la Bóveda Web",
    early_access_after_link: ".",

    toc_nav_aria: "En esta página",
    toc_why: "¿Por qué leer fuera de banda?",
    toc_coords: "Las cuatro coordenadas",
    toc_sources: "Dónde obtenerlas",
    toc_read: "Leer el objeto",
    toc_shares: "Cápsulas compartidas sin salida y avisos de cuenta",
    toc_notes: "Detalles importantes",
    toc_security: "Seguridad",

    why_h2: "¿Por qué leer fuera de banda?",
    why_body: "Un `GetObject` normal pasa por la pasarela, que transmite objetos completos directamente desde Autonomi o agrupa lecturas concurrentes `Range`, `?partNumber=` y constituyentes de lote mediante una caché singleflight. Eso es sencillo, pero convierte a la pasarela en el cuello de botella del ancho de banda de descarga. Si registran las coordenadas de un objeto al escribirlo, sus propios workers, nodos de borde o dispositivos de usuario pueden recuperarlo directamente desde la red y reservar la pasarela para lo que mejor hace: escrituras, versionado, listados y el índice Fjall.",

    coords_h2: "Las cuatro coordenadas",
    table_caption: "Campos de coordenadas del objeto",
    th_field: "Campo",
    th_meaning: "Significado",
    coord_datamap_desc: "El DataMap de Autonomi (`self_encryption::DataMap`, reexportado como `ant_core::data::DataMap`) del contenedor almacenado: el puntero que permite a un cliente localizar y descargar los fragmentos. En encabezados HTTP lleva el prefijo `autonomi://` seguido de JSON. En el manifiesto es JSON plano (junto con `datamap_json` ya analizado).",
    coord_batch_offset_desc: "Desplazamiento en bytes de su objeto dentro de ese contenedor. Los archivos pequeños (≤ 18 MB) se agrupan en contenedores de ~18 MiB en modo asíncrono, por lo que suele ser distinto de cero. Es `0` para un objeto aislado.",
    coord_file_length_desc: "Longitud en bytes de su objeto. Su objeto corresponde al segmento `[batch-offset, batch-offset + file-length)` del contenedor descargado.",
    coord_standalone_desc: "Marcador booleano de aislamiento (`true` o `false`). Vale `true` cuando un objeto se subió a su propio contenedor Autonomi aislado de 1 objeto mediante `x-s3nomi-standalone: true` (o `x-amz-meta-s3nomi-standalone: true`, con el piso mínimo facturable de cuota de 12 MiB para objetos aislados), de modo que compartir su DataMap nunca exponga objetos vecinos en un contenedor por lotes de ~18 MiB (`false` para contenedores por lotes de múltiples objetos).",

    sources_h2: "Dónde obtenerlas",
    s1_h3: "1. Al escribir: PutObject, CopyObject o CompleteMultipartUpload síncrono",
    s1_body: "Envíen el encabezado `x-s3nomi-sync: true` (o `x-amz-meta-s3nomi-sync: true` vía `Metadata` de S3, o el parámetro de consulta `?sync=true`) con `PutObject`, `CopyObject` o `CompleteMultipartUpload`. La pasarela espera entonces hasta que el objeto quede confirmado en la red y devuelve las coordenadas en la respuesta como `x-amz-meta-datamap`, `x-amz-meta-batch-offset`, `x-amz-meta-file-length` y `x-amz-meta-standalone`. La espera del lado del servidor tiene un límite predeterminado de 240 segundos (`--sync-timeout-secs 240`; ajustable por solicitud mediante `x-s3nomi-sync-timeout-secs` / `x-s3nomi-sync-timeout-ms` o `?sync_timeout_secs=`, así que configuren el tiempo de espera de lectura de socket de su cliente HTTP a ≥ 300s). Si vence la espera reciben `408 RequestTimeout`: de forma predeterminada el objeto permanece en cola en el spool para terminar de confirmarse en segundo plano (envíen `x-s3nomi-idempotency-key` para que los reintentos se reenganchen sin cobrar cuota dos veces, o `x-s3nomi-sync-cancel-on-timeout: true` para revertir cargas no iniciadas al agotarse el tiempo). Las cargas síncronas aisladas y las cargas explícitas `x-s3nomi-standalone: true` omiten el agrupador de ~18 MiB y conllevan un piso mínimo facturable de 12 MiB; un `CopyObject` síncrono sobre un objeto ya confirmado sigue usando clonación DataMap sin copia, aplicando solo el piso de metadatos de 32 KiB.",
    code_sync_put_aria: "Ejemplo en Python: PutObject síncrono",
    s2_h3: "2. Por objeto: HeadObject y GetObject",
    s2_body: "Tanto `HeadObject` como `GetObject` (incluidas consultas versionadas con `?versionId=`) devuelven los mismos cuatro valores como encabezados `x-amz-meta-*` una vez confirmada la versión del objeto (`datamap`, `batch-offset`, `file-length` y `standalone`). Antes de eso, mientras sigue en cola localmente en el spool, reciben `batch-offset` y `file-length` pero no `datamap`. Traten un `datamap` ausente como \"aún no confirmado\" y reintenten.",
    code_head_aria: "Ejemplo con AWS CLI: head-object",
    s3_h3: "3. En lote: la API de manifiesto",
    s3_intro: "`GET /_s3nomi/manifest/{bucket}` (o `GET /s3nomi/manifest/{bucket}`, con `HEAD` también compatible) devuelve los objetos confirmados del bucket, filtrados opcionalmente con `?prefix=` y expandidos a todas las versiones confirmadas con `?versions=true`.",
    s3_pagination_body: "La paginación está acotada mediante `?limit=1..=10000` (1,000 objetos por página de forma predeterminada) y un cursor opaco de continuación `?cursor=sn1:...`, devolviendo los encabezados `x-s3nomi-has-more: true|false` y `x-s3nomi-next-cursor: sn1:...`. Para buckets grandes, pasen `?format=ndjson` para transmitir un objeto JSON por línea (`x-s3nomi-stream: ndjson`, `Content-Type: application/x-ndjson`). Dado que los encabezados HTTP `200 OK` se envían antes de comenzar la transmisión, inspeccionen siempre cada línea y cualquier centinela final buscando `s3nomi:stream-error` (`{\"s3nomi:stream-error\": \"...\"}`) antes de dar por completo un flujo. Solo se devuelven objetos confirmados pertenecientes a su propia cuenta.",
    s3_auth_lead: "Autentíquense con exactamente uno de estos métodos:",
    s3_sigv4_bullet: "AWS SigV4 en el encabezado `Authorization: AWS4-HMAC-SHA256 ...` (firmando `host` y `x-amz-date` o `date` dentro de 15 minutos, además de cualquier encabezado `x-amz-*`, con el SHA-256 de cuerpo vacío o `UNSIGNED-PAYLOAD`) o como cadena de consulta prefirmada (`X-Amz-Algorithm=AWS4-HMAC-SHA256`, `X-Amz-Credential`, `X-Amz-Date`, `X-Amz-Expires` en `1..=604800`, `X-Amz-SignedHeaders` y `X-Amz-Signature`). Firmen la ruta exacta que solicitan (`/_s3nomi/manifest/{bucket}` o `/s3nomi/manifest/{bucket}`: la repetición de firma entre ambas rutas se rechaza con `403 Forbidden`).",
    s3_and_headers_join: " y ",
    s3_headers_suffix: " (encabezados)",
    s3_mutual_excl_and_loopback_403_fine: "No combinen múltiples mecanismos de autenticación en la misma solicitud: la pasarela rechaza solicitudes que mezclen encabezados o parámetros prefirmados SigV4 con `x-api-key`, `x-access-key`, `Bearer` o credenciales en consulta (o envíen encabezados `Authorization` duplicados) con `401 Unauthorized (Multiple authentication mechanisms are not allowed)`—un error frecuente al usar un SDK o helper CLI de S3 que adjunta SigV4 automáticamente. Las credenciales por parámetros de consulta `?access_key=&secret_key=` que no sean loopback directo o lleguen reenviadas por proxy (`X-Forwarded-For` / `X-Real-IP`) se rechazan con `403 Forbidden` para que las claves secretas nunca se filtren en URLs externas, registros de proxy inverso o historial del navegador (permitidas estrictamente en llamadas de desarrollo directas sin reenvío a loopback `127.0.0.1` / `[::1]`).",
    code_manifest_aria: "Ejemplo con curl: listado de manifiesto",
    s3_item_fields_body: "Cada elemento incluye `key`, `size`, `etag` (resumen BLAKE3 hexadecimal en minúsculas de 64 caracteres, o `<blake3>-<parts>` para objetos multiparte), `datamap`, `datamap_json`, `batch_offset`, `file_length`, `standalone` y `created_at` en UTC RFC 3339 (más `version_id` e `is_latest` cuando se pasa `?versions=true`; `is_latest` vale `false` cuando una escritura más reciente sin confirmar para la misma clave sigue en el búfer local). Cuando no se registró `file_length`, el manifiesto usa `size` como respaldo.",
    s3_egress_and_64mib_rescue_body: "Las respuestas normales del manifiesto consumen su asignación anual de salida HTTP de la pasarela 10x (`1,000 GiB/year`). Sin embargo, las cuentas activas conservan una Reserva Soberana de Rescate de Manifiesto protegida de 64 MiB/mes en `GET /_s3nomi/manifest/{bucket}` incluso si se agota la salida 10x de `GetObject`. Las cuentas vencidas naturalmente (`LapsedNaturalExpiry`—a diferencia de contracargos/reembolsos `PaymentRevoked` o suspensiones `SuspendedAbuse`, que bloquean todos los endpoints) también conservan acceso acotado de 64 MiB solo de lectura para exportar el manifiesto y recuperar archivos directamente desde Autonomi con cero salida de pasarela.",

    read_h2: "Leer el objeto",
    read_steps: [
        "Analicen el DataMap en `ant_core::data::DataMap` (eliminen el prefijo `autonomi://` si provino de un encabezado HTTP).",
        "Conecten un cliente Autonomi de solo lectura (`ant-core = \"0.14.0\"` en crates.io) con `bundled_bootstrap_seeds()` y descarguen el contenedor.",
        "Conviertan `batch-offset` y `file-length` con `usize::try_from` + `checked_add` (nunca conversiones directas `as usize` ni sumas `+` sin verificación, que pueden truncar o desbordar en objetivos de 32 bits/WASM) y extraigan el segmento `container.get(start..end)`.",
        "Descifren el resultado con su propia clave.",
    ],
    read_range_body: "Para un rango de bytes dentro de un objeto aislado grande o contenedor, validen el desplazamiento del rango sumando con `checked_add` sobre `batch-offset` y extraigan el tramo de un contenedor en caché o llamen a `client.data_download_range(&map, range_start, range_len).await?` para descargar solo los registros de fragmentos de 4 MiB superpuestos (verifiquen siempre `bytes.len() == range_len`, ya que `data_download_range` recorta al final del contenedor).",
    code_read_aria: "Ejemplo en Rust: lectura de un objeto desde la red",

    shares_h2: "Cápsulas compartidas sin salida y avisos de cuenta",
    shares_standalone_and_s3s_body: "Aislamiento de 1 objeto (`x-s3nomi-standalone: true`): Dado que un DataMap de Autonomi otorga acceso a cada byte de su contenedor, nunca compartan un DataMap de un contenedor por lotes con múltiples objetos (`standalone: false`). Suban los objetos compartibles con `x-s3nomi-standalone: true` (o `x-amz-meta-s3nomi-standalone: true`, con el piso mínimo facturable de 12 MiB) para que la pasarela aísle el objeto en un contenedor dedicado de 1 objeto (`batch-offset: 0`, `standalone: true`). Cápsulas compartidas `S3S\\x01` ciegas al objeto con capacidades autenticadas (`/_s3nomi/shares`): Envuelvan el DataMap aislado y el material de descifrado en una cápsula `S3S\\x01` cifrada en el cliente y publíquenla mediante `POST /_s3nomi/shares`, que acepta `{ capsule_id_token_b64, revoke_verifier_b64, capsule_b64, ttl_secs, max_opens }` con cero `bucket` o `key` persistidos (`0` mapeo `share_id -> (bucket, key)`; cada registro incrusta únicamente un `sealed_issuer_box` de tamaño fijo de `1,200` bytes cifrado con `X25519 + ML-KEM-768` `seal_box_hybrid_pq` hacia la clave fría `100%` sin conexión de `s3nomi LLC` para retiros legales `HTTP 451`). Consulten el estado por lotes mediante `POST /_s3nomi/shares/status` y revoquen una cápsula mediante `DELETE /_s3nomi/shares/{share_id}` con el encabezado de capacidad `X-S3nomi-Share-Revoke-Token`. Los enlaces compartidos se alojan en un dominio eTLD+1 dedicado en `https://s3nomi.link/s/<share_id>#<capsule_key>` (que sirve estrictamente el visor WebRTC Direct sin Flutter `s3nomi_oob_wasm` y la lectura sin autenticación de una sola cápsula `GET /_s3nomi/shares/{share_id}`, con `/s/*` deshabilitado en `app.s3nomi.net` para aislar el Web Vault y `s3nomi.net` de listas de bloqueo de URL de terceros), mientras `#<capsule_key>` permanece estrictamente en el fragmento de URL y nunca llega a la pasarela. Los enlaces deshabilitados por una notificación legal DMCA `17 U.S.C. § 512(c)` devuelven `HTTP 451 Unavailable For Legal Reasons`.",
    shares_notices_before_link: "Descubrimiento de avisos sin correo electrónico (`x-s3nomi-pending-notices` y `/_s3nomi/notices`): Las cuentas sin correo no tienen dirección registrada, por lo que la pasarela señala avisos pendientes de facturación, vencimiento y notificaciones legales mediante el encabezado de respuesta en banda `x-s3nomi-pending-notices` y sirve los avisos completos en `GET /_s3nomi/notices` autenticado (también consultables de forma interactiva en ",
    shares_manage_account_label: "/pricing#manage-account",
    shares_notices_after_link: ").",
    shares_opsec_body: "Consumo por CLI y OpSec P2P con Tor / VPN: Consuman enlaces compartidos fuera de banda con cero salida de pasarela mediante `s3nomi-cli open-share 'https://s3nomi.link/s/<share_id>#<capsule_key>' -o <output>`, `s3nomi_app` o el visor dedicado `s3nomi_oob_wasm` en `s3nomi.link` (`/s/*` está deshabilitado en `app.s3nomi.net`). Cuando se requiera anonimato de IP en la capa de red, enruten tanto las descargas HTTPS de cápsulas `/_s3nomi/shares/{share_id}` / `/s/<share_id>` en `s3nomi.link` como las lecturas P2P directas en Autonomi (`QUIC` / `WebRTC Direct`) a través de Tor o de una VPN confiable sin registros para que ni los nodos pares ni las pasarelas observen su dirección IP.",
    code_shares_aria: "Ejemplo con curl y CLI: cápsulas compartidas aisladas y avisos de cuenta",

    notes_h2: "Detalles importantes",
    gotchas: [
        (
            "Direccionamiento S3 de estilo ruta y virtual-hosted, y nombres de bucket CSPRNG opacos.",
            "La pasarela de S3nomi (`https://s3.s3nomi.net`, región `us-east-1`) admite URLs S3 tanto de estilo ruta (`https://s3.s3nomi.net/{bucket}/{key}`) como virtual-hosted (`https://{bucket}.s3.s3nomi.net/{key}`). Las CLI y los SDK S3 externos usan por defecto el direccionamiento virtual-hosted `{bucket}.s3.s3nomi.net` y sufren errores de nombre de host TLS contra `https://s3.s3nomi.net`, así que configuren estilo ruta desde el inicio: `aws configure set default.s3.addressing_style path` (`aws-cli` v2), `s3={\"addressing_style\": \"path\"}` (`boto3`), `force_path_style = true` (`rclone`), `-o s3.bucket-lookup=path` (`restic`), `.force_path_style(true)` (Rust `aws-sdk-s3`), `forcePathStyle: true` (JS `@aws-sdk/client-s3`) o `UsePathStyle = true` (Go `aws-sdk-go-v2`); `s3nomi_app` y `s3nomi-cli` usan estilo ruta de forma nativa por defecto. Los nombres de bucket son únicos globalmente entre inquilinos y usan identificadores CSPRNG opacos por defecto: utilicen su bucket aprovisionado (`$S3NOMI_BUCKET`, `sn-<16-char-base32>`, p. ej. `sn-a7k9m2p4q8r3t5v2`) en lugar de nombres genéricos como `my-bucket` (escribir en el bucket de otro inquilino falla con `403 AccessDenied`, y llamar a `PutBucketVersioning` sobre un bucket inexistente devuelve `404 NoSuchBucket`).",
        ),
        (
            "Descargan el contenedor completo (salvo que usen lecturas de fragmentos por rango).",
            "En modo asíncrono, los objetos ≤ 18 MB se almacenan temporalmente en RAM volátil `tmpfs` (`/run/s3nomi-fastspool`) y se agrupan en contenedores de ~18 MiB bajo una política de permanencia escalada por tamaño y presión (`0s` vaciado inmediato con ≥ 18 MiB o ≥ 500 elementos, `60s` entre 4 y 18 MiB, y `15m–6h` por debajo de 4 MiB). El DataMap apunta al contenedor y no a su segmento, así que almacenen en caché en memoria o en disco los contenedores descargados si leen múltiples objetos que comparten el mismo `datamap`.",
        ),
        (
            "Texto cifrado entra, texto cifrado sale — más privacidad SIV de nombres de archivo en el cliente.",
            "Lo que recuperan es exactamente lo que subieron: ya cifrado en el cliente (y verificado en cada bloque de `64 KiB` mediante entropía de Shannon Q32.32 en ventana deslizante sobre todo el flujo e inspección de formato de `150+` / `151` nodos). Tanto `s3nomi_app` como `s3nomi-cli` de núcleo compartido (`open-share`, `audit-web`) cifran los nombres de archivo usando cifrado de rutas SIV que preserva prefijos con cero colisiones entre GUI y CLI. Para herramientas S3 de terceros, combinen `rclone crypt` (`filename_encryption = standard` EME) y `--require-opaque-keys` opcional para mantener opacos también los nombres sensibles. Conserven sus claves, porque nadie más puede descifrarlo.",
        ),
        (
            "Sobrescrituras, versionado y cuota.",
            "Actualicen las coordenadas tras una sobrescritura o eliminación en lugar de almacenarlas en caché indefinidamente. Dado que el almacenamiento en Autonomi es permanente y se paga al confirmar, eliminar o sobrescribir una versión de objeto ya confirmada en la red no reembolsa cuota de almacenamiento. Sin embargo: (1) eliminar o sobrescribir un objeto sin confirmar aún en el spool local —incluidas sobrescrituras rápidas fusionadas en el lugar bajo el versionado de bucket predeterminado `EconomicCoalesced` (activen `StrictS3` mediante `x-s3nomi-versioning-mode: strict` en `PutBucketVersioning` si desean conservar cada escritura intermedia sin confirmar)— reembolsa íntegra la cuota no confirmada; (2) subir un objeto modificado cuyos fragmentos convergentes de 4 MiB ya existan en la red (`AlreadyStored`) acredita automáticamente la fracción de bytes deduplicada en sus cuotas mensual y anual al confirmarse; y (3) copiar un objeto confirmado mediante `CopyObject` del lado del servidor clona su DataMap cifrado sin volver a subir bytes de carga útil, cobrando solo el piso de metadatos de recuperación ante desastres de 32 KiB (frente al piso de 16 KiB por objeto en lote o 12 MiB de carga síncrona aislada).",
        ),
        (
            "Verifiquen lo que obtienen.",
            "Comparen la longitud del segmento extraído con `file-length` y, si guardaron una suma de verificación o etiqueta AEAD con sus datos, verifíquenla al descifrar.",
        ),
        (
            "Sigan usando la pasarela para escrituras.",
            "El acceso fuera de banda es para lecturas. Las cargas, eliminaciones, versionado, cuota e índice siguen pasando por su punto de conexión S3.",
        ),
    ],

    security_h2: "Seguridad",
    security_datamap_body: "Traten un DataMap como una capacidad secreta. Cualquiera que lo posea puede localizar y descargar los fragmentos almacenados, así que no lo registren en logs, no lo coloquen en URLs ni lo envíen a terceros no confiables. Sus datos se cifran con sus propias claves antes de subirlos, por lo que un DataMap filtrado por sí solo no expone texto plano, pero igualmente deben mantenerlo privado.",
    security_pq_dr_body: "Recuperación ante desastres poscuántica híbrida: Las confirmaciones de metadatos de recuperación ante desastres de la pasarela usan cajas selladas híbridas poscuánticas `X25519 + ML-KEM-768` (`FIPS 203`) ancladas por un `Pointer` de Autonomi firmado con `ML-DSA-65` (`FIPS 204`) cuya semilla de descifrado de recuperación de 32 bytes se custodia 100% fuera de línea frente a adversarios de captura presente y descifrado futuro (HNDL).",
    security_grover_body: "Cifrado poscuántico en CLI y cota de Grover para frases: Para cargas CLI/SDK externas, prefieran `age-keygen -pq` poscuántico híbrido (`age1pq1...`, p. ej. `age -r age1pq1... -o backup.tar.enc backup.tar`) o claves AEAD de 256 bits. Bajo el algoritmo de búsqueda cuántica de Grover (`2^(n/2)`), las claves de 256 bits (`ChaCha20-Poly1305`, la `Vault Key` sin contraseña de 256 bits / Kit de Recuperación BIP-39 de 24 palabras y los destinatarios `age1pq1...`) conservan 128 bits de seguridad poscuántica, mientras que las frases usadas en Modo Frase de Contraseña Maestra o `age -p` deben aportar ≥ 256 bits de entropía (≥ 20 palabras aleatorias Diceware/EFF) para lograr resistencia HNDL poscuántica equivalente.",
    security_ext_boundaries: [
        "Frontera externa 1 — Firmas de certificados X.509 de WebPKI ACME público: Las autoridades de certificación públicas de navegadores firman los certificados hoja TLS con `ECDSA`/`RSA` clásico, aun cuando el intercambio de claves TLS 1.3 emplea secreto directo híbrido `X25519MLKEM768` contra captura pasiva HNDL.",
        "Frontera externa 2 — Firmas `secp256k1` de billetera de gas/pago EVM en Arbitrum One: Utilizadas únicamente por la billetera operativa de la pasarela para pagar tarifas de almacenamiento en Autonomi en cadena; nunca almacenan ni cifran datos de clientes.",
        "Frontera externa 3 — Elección de cifrado CLI de cliente propio (BYO-CSE): Quienes llamen desde CLI/SDK S3 externos eligiendo `age1...` solo `X25519` clásico, PGP clásico o frases de baja entropía en lugar de `age-keygen -pq` (`age1pq1...`) o claves AEAD de 256 bits conservan seguridad clásica para esos objetos.",
    ],
    questions_before_email: "¿Preguntas o algo poco claro? Escriban a ",
    questions_mid_terms: " o consulten los datos de contacto en la ",
    terms_link_label: "página de Términos",
    questions_after_terms: ".",
    cta_get_endpoint: "Obtener un punto de conexión",
};

const AR: DocsCopy = DocsCopy {
    meta_title: "وثائق المطورين: القراءة خارج النطاق — S3nomi",
    meta_description: "دليل المطورين لقراءة DataMap رباعية الإحداثيات خارج النطاق على شبكة Autonomi، وترويسات PutObject المتزامنة، وكبسولات المشاركة S3S\\x01، وإشعارات الحساب دون بريد إلكتروني، وقوائم البيان المقسّمة وNDJSON.",
    eyebrow: "لمطوري نقاط نهاية S3",
    h1: "القراءة خارج النطاق",
    lead: "تستطيع بوابة S3nomi إخبارك بمكان وجود الكائن على شبكة Autonomi بالضبط. استخدم ذلك لجلب البيانات مباشرة من الشبكة بدل تمرير كل بايت عبر البوابة.",
    early_access_before_link: "هذه الواجهات جزء من خدمة الوصول المبكر وقد تتغير. ثبّت تكاملك على ما تختبره. هل تبحث بدلًا من ذلك عن تطبيقنا الجاهز لسطح المكتب أو الجوال أو المتصفح؟ ",
    download_link_label: "نزّل تطبيق S3nomi أو شغّل خزنة الويب",
    early_access_after_link: ".",

    toc_nav_aria: "في هذه الصفحة",
    toc_why: "لماذا القراءة خارج النطاق؟",
    toc_coords: "الإحداثيات الأربعة",
    toc_sources: "من أين تحصل عليها",
    toc_read: "قراءة الكائن",
    toc_shares: "كبسولات المشاركة دون خروج وإشعارات الحساب",
    toc_notes: "نقاط مهمة",
    toc_security: "الأمان",

    why_h2: "لماذا القراءة خارج النطاق؟",
    why_body: "يمر طلب `GetObject` العادي عبر البوابة، التي تبث الكائنات الكاملة مباشرة من Autonomi أو تدمج قراءات `Range` و`?partNumber=` ومكوّنات الدفعات المتزامنة عبر ذاكرة تخزين مؤقت singleflight. هذا بسيط، لكنه يجعل البوابة عنق الزجاجة لعرض نطاق التنزيل. إذا سجّلت إحداثيات الكائن عند كتابته، فيمكن لعُقد الحافة أو العمليات الخلفية أو أجهزة المستخدمين لديك جلبه من الشبكة مباشرة واستخدام البوابة لما تتقنه: الكتابة، وإدارة الإصدارات، والفهارس، وفهرس Fjall.",

    coords_h2: "الإحداثيات الأربعة",
    table_caption: "حقول إحداثيات الكائن",
    th_field: "الحقل",
    th_meaning: "المعنى",
    coord_datamap_desc: "خريطة بيانات Autonomi (`self_encryption::DataMap`، المُعاد تصديرها كـ `ant_core::data::DataMap`) للحاوية المخزنة: المؤشر الذي يمكّن العميل من تحديد موقع الأجزاء وجلبها. في ترويسات HTTP تسبقه البادئة `autonomi://` متبوعة بـ JSON. وفي بيان القائمة يكون JSON صريحًا (إلى جانب `datamap_json` المحلَّل).",
    coord_batch_offset_desc: "إزاحة البايت الخاصة بكائنك داخل تلك الحاوية. تُجمَّع الملفات الصغيرة (≤ 18 MB) معًا في حاويات بحجم ~18 MiB في الوضع غير المتزامن، لذا غالبًا ما تكون غير صفرية. وتكون `0` للكائن المستقل.",
    coord_file_length_desc: "طول كائنك بالبايت. كائنك هو الشريحة `[batch-offset, batch-offset + file-length)` من الحاوية المنزَّلة.",
    coord_standalone_desc: "مؤشر عزل منطقي (`true` أو `false`). يُضبط على `true` عند رفع الكائن في حاوية Autonomi معزولة لكائن واحد عبر `x-s3nomi-standalone: true` (أو `x-amz-meta-s3nomi-standalone: true`، مع حد أدنى قابل للفوترة قدره 12 MiB للحصة المستقلة) بحيث لا يكشف مشاركة DataMap الخاص به عن أي كائنات شقيقة في حاوية دفعات مشتركة بحجم ~18 MiB (`false` للحاويات المجمّعة متعددة الكائنات).",

    sources_h2: "من أين تحصل عليها",
    s1_h3: "1. وقت الكتابة: PutObject أو CopyObject أو CompleteMultipartUpload متزامن",
    s1_body: "أرسل ترويسة `x-s3nomi-sync: true` (أو `x-amz-meta-s3nomi-sync: true` عبر `Metadata` في S3، أو معامل الاستعلام `?sync=true`) مع `PutObject` أو `CopyObject` أو `CompleteMultipartUpload`. تنتظر البوابة عندئذ حتى يتم تثبيت الكائن على الشبكة وتُعيد الإحداثيات في الاستجابة عبر `x-amz-meta-datamap` و`x-amz-meta-batch-offset` و`x-amz-meta-file-length` و`x-amz-meta-standalone`. يُحَدَّد انتظار الخادم افتراضيًا بـ 240 ثانية (`--sync-timeout-secs 240`؛ وقابل للتقييد لكل طلب عبر `x-s3nomi-sync-timeout-secs` / `x-s3nomi-sync-timeout-ms` أو `?sync_timeout_secs=`، لذا اضبط مهلة قراءة مقبس عميل HTTP على ≥ 300s). إذا انتهت المهلة تحصل على خطأ `408 RequestTimeout`: افتراضيًا يبقى الكائن في طابور التخزين المؤقت ليكمل التثبيت في الخلفية (مرّر `x-s3nomi-idempotency-key` كي تعيد المحاولات الارتباط دون احتساب الحصة مرتين، أو `x-s3nomi-sync-cancel-on-timeout: true` للتراجع عن عمليات الرفع التي لم تبدأ عند انتهاء المهلة). تتجاوز عمليات الرفع المستقلة المتزامنة وعمليات `x-s3nomi-standalone: true` الصريحة مجمّع الحاويات بحجم ~18 MiB وتحمل حدًا أدنى للحصة قدره 12 MiB؛ أما `CopyObject` المتزامن لكائن مثبّت مسبقًا فيستخدم استنساخ DataMap دون نسخ بحد أدنى للبيانات الوصفية يبلغ 32 KiB فقط.",
    code_sync_put_aria: "مثال Python: طلب PutObject متزامن",
    s2_h3: "2. لكل كائن: HeadObject وGetObject",
    s2_body: "يُعيد كل من `HeadObject` و`GetObject` (بما في ذلك الاستعلامات المؤرَّخة بـ `?versionId=`) القيم الأربع نفسها كترويسات `x-amz-meta-*` فور تثبيت إصدار الكائن (`datamap` و`batch-offset` و`file-length` و`standalone`). قبل ذلك، وأثناء بقائه في طابور الانتظار المحلي، تحصل على `batch-offset` و`file-length` دون `datamap`. تعامل مع غياب `datamap` على أنه \"غير مثبّت بعد\" وأعد المحاولة.",
    code_head_aria: "مثال AWS CLI: head-object",
    s3_h3: "3. بالجملة: واجهة برمجة تطبيقات البيان (Manifest API)",
    s3_intro: "يُعيد `GET /_s3nomi/manifest/{bucket}` (أو `GET /s3nomi/manifest/{bucket}`، مع دعم `HEAD` أيضًا) الكائنات المثبّتة في الحاوية، مع إمكانية التصفية اختياريًا عبر `?prefix=` والتوسيع عبر جميع الإصدارات المثبّتة باستخدام `?versions=true`.",
    s3_pagination_body: "التقسيم إلى صفحات مضبوط عبر `?limit=1..=10000` (الافتراضي 1,000 كائن لكل صفحة) ومؤشر استكمال معتم `?cursor=sn1:...`، مع إرجاع ترويستَي `x-s3nomi-has-more: true|false` و`x-s3nomi-next-cursor: sn1:...`. للحاويات الكبيرة، مرّر `?format=ndjson` لبث كائن JSON واحد في كل سطر (`x-s3nomi-stream: ndjson`، و`Content-Type: application/x-ndjson`). ونظرًا لأن ترويسات `200 OK` تُثبَّت قبل بدء البث، افحص دائمًا كل سطر وأي مؤشر ختامي بحثًا عن `s3nomi:stream-error` (`{\"s3nomi:stream-error\": \"...\"}`) قبل اعتبار التدفق مكتملًا. لا تُرجَع أبدًا سوى الكائنات المثبّتة التابعة لحسابك فقط.",
    s3_auth_lead: "قم بالمصادقة باستخدام طريقة واحدة بالضبط من:",
    s3_sigv4_bullet: "توقيع AWS SigV4 في ترويسة `Authorization: AWS4-HMAC-SHA256 ...` (مع توقيع `host` و`x-amz-date` أو `date` خلال 15 دقيقة وأي ترويسات `x-amz-*`، مع SHA-256 للجسم الفارغ أو `UNSIGNED-PAYLOAD`) أو كسلسلة استعلام موقّعة مسبقًا (`X-Amz-Algorithm=AWS4-HMAC-SHA256` و`X-Amz-Credential` و`X-Amz-Date` و`X-Amz-Expires` ضمن `1..=604800` و`X-Amz-SignedHeaders` و`X-Amz-Signature`). وقّع المسار الدقيق الذي تطلبه (`/_s3nomi/manifest/{bucket}` أو `/s3nomi/manifest/{bucket}` — يُرفض إعادة استخدام التوقيع بين المسارين برمز `403 Forbidden`).",
    s3_and_headers_join: " و",
    s3_headers_suffix: " (ترويستان)",
    s3_mutual_excl_and_loopback_403_fine: "لا تجمع عدة آليات مصادقة في الطلب نفسه: ترفض البوابة الطلبات التي تخلط ترويسات أو معاملات SigV4 الموقّعة مسبقًا مع `x-api-key` أو `x-access-key` أو `Bearer` أو بيانات اعتماد الاستعلام (أو ترسل ترويسات `Authorization` مكررة) برمز `401 Unauthorized (Multiple authentication mechanisms are not allowed)` — وهو خطأ شائع عند استخدام SDK أو أداة CLI تضيف SigV4 تلقائيًا. تُرفض بيانات الاعتماد في معاملات الاستعلام `?access_key=&secret_key=` من غير عنوان loopback المباشر أو المُمرَّرة عبر وكيل (`X-Forwarded-For` / `X-Real-IP`) برمز `403 Forbidden` حتى لا تتسرب المفاتيح السرية إلى عناوين URL الخارجية أو سجلات الوكيل العكسي أو سجل المتصفح (مسموح بها حصريًا لنداءات المطور المباشرة غير المُمرَّرة على `127.0.0.1` / `[::1]`).",
    code_manifest_aria: "مثال curl: سرد بيان الحاوية",
    s3_item_fields_body: "يحمل كل عنصر الحقول `key` و`size` و`etag` (بصمة BLAKE3 سداسية عشرية من 64 حرفًا بأحرف صغيرة، أو `<blake3>-<parts>` للكائنات متعددة الأجزاء) و`datamap` و`datamap_json` و`batch_offset` و`file_length` و`standalone` و`created_at` بصيغة RFC 3339 UTC (بالإضافة إلى `version_id` و`is_latest` عند ضبط `?versions=true`؛ وتكون `is_latest` بقيمة `false` عندما تكون هناك كتابة أحدث غير مثبّتة للمفتاح نفسه ما زالت في الطابور المحلي). وعند عدم تسجيل `file_length`، يعود البيان تلقائيًا إلى `size`.",
    s3_egress_and_64mib_rescue_body: "تُحتسب استجابات البيان العادية ضمن حد الخروج السنوي عبر البوابة البالغ 10 أضعاف (`1,000 GiB/year`). ومع ذلك، تحتفظ الحسابات النشطة باحتياطي إنقاذ سيادي للبيان محمي قدره 64 MiB/شهر على `GET /_s3nomi/manifest/{bucket}` حتى لو استُنفد خروج `GetObject` البالغ 10 أضعاف. كما تحتفظ الحسابات المنتهية طبيعيًا (`LapsedNaturalExpiry` — بخلاف حالات الاسترداد/الرفض المالي `PaymentRevoked` أو الإيقاف `SuspendedAbuse` التي تحظر جميع نقاط النهاية) بوصول تصدير بيان للقراءة فقط ضمن حد 64 MiB لتتمكن من استرداد ملفاتك مباشرة من Autonomi بصفر خروج عبر البوابة.",

    read_h2: "قراءة الكائن",
    read_steps: [
        "حلّل DataMap إلى `ant_core::data::DataMap` (أزل البادئة `autonomi://` إذا جاءت من ترويسة HTTP).",
        "اتصل بعميل Autonomi للقراءة فقط (`ant-core = \"0.14.0\"` على crates.io) باستخدام `bundled_bootstrap_seeds()` ونزّل الحاوية.",
        "حوّل `batch-offset` و`file-length` باستخدام `usize::try_from` + `checked_add` (ولا تستخدم أبدًا التحويل المباشر `as usize` أو الجمع `+` غير المفحوص اللذين قد يقتطعان أو يفيضان على معماريات 32 بت/WASM)، ثم اقتطع `container.get(start..end)`.",
        "فكّ تشفير النتيجة باستخدام مفتاحك الخاص.",
    ],
    read_range_body: "لنطاق بايت داخل كائن مستقل كبير أو حاوية، تحقّق من إزاحة النطاق باستخدام `checked_add` فوق `batch-offset` ثم اقتطع من حاوية مخبأة مؤقتًا أو استدعِ `client.data_download_range(&map, range_start, range_len).await?` لجلب سجلات الأجزاء المتداخلة بحجم 4 MiB فقط (تحقّق دائمًا من `bytes.len() == range_len` لأن `data_download_range` يتوقف عند نهاية الحاوية).",
    code_read_aria: "مثال Rust: قراءة كائن من الشبكة",

    shares_h2: "كبسولات المشاركة دون خروج وإشعارات الحساب",
    shares_standalone_and_s3s_body: "عزل الكائن الواحد (`x-s3nomi-standalone: true`): لأن Autonomi DataMap يمنح وصولًا إلى كل بايت في حاويته، لا تشارك أبدًا DataMap من حاوية مجمّعة متعددة الكائنات (`standalone: false`). ارفع الكائنات القابلة للمشاركة عبر `x-s3nomi-standalone: true` (أو `x-amz-meta-s3nomi-standalone: true` مع حد أدنى قابل للفوترة قدره 12 MiB) كي تعزل البوابة الكائن في حاوية مخصصة لكائن واحد (`batch-offset: 0` و`standalone: true`). كبسولات المشاركة `S3S\\x01` العمياء عن الكائن والمصادق عليها بالقدرات (`/_s3nomi/shares`): غلّف DataMap المستقل ومواد فك التشفير داخل كبسولة `S3S\\x01` مشفرة لدى العميل وانشرها عبر `POST /_s3nomi/shares` الذي يقبل `{ capsule_id_token_b64, revoke_verifier_b64, capsule_b64, ttl_secs, max_opens }` مع صفر تخزين لـ `bucket` أو `key` (`0` ربط `share_id -> (bucket, key)`؛ يتضمن كل سجل فقط `sealed_issuer_box` بحجم ثابت قدره `1,200` بايت مشفرًا عبر `X25519 + ML-KEM-768` `seal_box_hybrid_pq` إلى المفتاح البارد غير المتصل بنسبة `100%` التابع لـ `s3nomi LLC` لإجراءات الإزالة القانونية `HTTP 451`). استعلم عن الحالة دفعةً واحدة عبر `POST /_s3nomi/shares/status` وألغِ صلاحية الكبسولة عبر `DELETE /_s3nomi/shares/{share_id}` باستخدام ترويسة القدرة `X-S3nomi-Share-Revoke-Token`. تُستضاف روابط المشاركة على نطاق eTLD+1 مخصص عبر `https://s3nomi.link/s/<share_id>#<capsule_key>` (الذي يقدّم حصريًا عارض WebRTC Direct الخالي من Flutter `s3nomi_oob_wasm` وجلب الكبسولة المفردة دون مصادقة `GET /_s3nomi/shares/{share_id}`، مع تعطيل `/s/*` على `app.s3nomi.net` لعزل Web Vault و`s3nomi.net` عن قوائم حظر الروابط الخارجية)، بينما يبقى `#<capsule_key>` حصريًا في جزء الرابط ولا يصل إلى البوابة أبدًا. تُعيد روابط المشاركة المعطّلة إثر إزالة قانونية بموجب DMCA `17 U.S.C. § 512(c)` الرمز `HTTP 451 Unavailable For Legal Reasons`.",
    shares_notices_before_link: "اكتشاف الإشعارات دون بريد إلكتروني (`x-s3nomi-pending-notices` و`/_s3nomi/notices`): لا تملك الحسابات الخالية من البريد عنوانًا مسجلًا، لذا تُشير البوابة إلى إشعارات الفوترة والانتهاء والإشعارات القانونية المعلّقة عبر ترويسة الاستجابة المضمنة `x-s3nomi-pending-notices` وتوفّر الحمولات الكاملة عبر `GET /_s3nomi/notices` المصادق عليه (كما يمكن معاينتها تفاعليًا في ",
    shares_manage_account_label: "/pricing#manage-account",
    shares_notices_after_link: ").",
    shares_opsec_body: "الاستهلاك عبر CLI وأمن عمليات P2P عبر Tor / VPN: استهلك روابط المشاركة خارج النطاق بصفر خروج عبر البوابة باستخدام `s3nomi-cli open-share 'https://s3nomi.link/s/<share_id>#<capsule_key>' -o <output>` أو `s3nomi_app` أو عارض `s3nomi_oob_wasm` المخصص على `s3nomi.link` (حيث تم تعطيل `/s/*` على `app.s3nomi.net`). كلما تطلب الأمر إخفاء هوية IP على طبقة الشبكة، وجّه كلًا من جلب كبسولات HTTPS عبر `/_s3nomi/shares/{share_id}` / `/s/<share_id>` على `s3nomi.link` وقراءات Autonomi P2P المباشرة (`QUIC` / `WebRTC Direct`) عبر Tor أو VPN موثوق دون سجلات حتى لا تتمكن العُقد النظيرة أو البوابات من رصد عنوان IP الخاص بك.",
    code_shares_aria: "مثال curl وCLI: كبسولات المشاركة المستقلة وإشعارات الحساب",

    notes_h2: "نقاط مهمة",
    gotchas: [
        (
            "عنونة S3 بنمط المسار والنمط الافتراضي للمضيف وأسماء الحاويات المعتمة CSPRNG.",
            "تدعم بوابة S3nomi (`https://s3.s3nomi.net`، المنطقة `us-east-1`) كلًا من عناوين S3 بنمط المسار (`https://s3.s3nomi.net/{bucket}/{key}`) والنمط الافتراضي للمضيف (`https://{bucket}.s3.s3nomi.net/{key}`). تعتمد أدوات CLI وحزم SDK الخارجية لـ S3 افتراضيًا العنونة الافتراضية للمضيف `{bucket}.s3.s3nomi.net` فتواجه أخطاء تطابق اسم المضيف TLS أمام `https://s3.s3nomi.net`، لذا اضبط نمط المسار مسبقًا: `aws configure set default.s3.addressing_style path` (`aws-cli` v2)، أو `s3={\"addressing_style\": \"path\"}` (`boto3`)، أو `force_path_style = true` (`rclone`)، أو `-o s3.bucket-lookup=path` (`restic`)، أو `.force_path_style(true)` (Rust `aws-sdk-s3`)، أو `forcePathStyle: true` (JS `@aws-sdk/client-s3`)، أو `UsePathStyle = true` (Go `aws-sdk-go-v2`)؛ بينما يستخدم `s3nomi_app` و`s3nomi-cli` نمط المسار أصليًا بشكل افتراضي. أسماء الحاويات فريدة عالميًا عبر المستأجرين وتُخصَّص افتراضيًا بمعرّفات CSPRNG معتمة: استخدم حاويتك المخصّصة (`$S3NOMI_BUCKET`، بصيغة `sn-<16-char-base32>`، مثل `sn-a7k9m2p4q8r3t5v2`) بدلًا من الأسماء العامة مثل `my-bucket` (تفشل الكتابة إلى حاوية مستأجر آخر برمز `403 AccessDenied`، ويُعيد استدعاء `PutBucketVersioning` على حاوية غير منشأة الرمز `404 NoSuchBucket`).",
        ),
        (
            "أنت تنزّل الحاوية كاملة (ما لم تستخدم قراءات الأجزاء بالنطاق).",
            "في الوضع غير المتزامن، تتجمع الكائنات ≤ 18 MB مؤقتًا في ذاكرة `tmpfs` المتطايرة (`/run/s3nomi-fastspool`) وتُدمج في حاويات بحجم ~18 MiB وفق سياسة بقاء تتدرج حسب الحجم والضغط (`0s` تفريغ فوري عند ≥ 18 MiB أو ≥ 500 عنصر، و`60s` بين 4 و18 MiB، و`15m–6h` دون 4 MiB). يشير DataMap إلى الحاوية لا إلى شريحتك، لذا خزّن الحاويات المنزَّلة مؤقتًا في الذاكرة أو القرص إذا كنت تقرأ عدة كائنات تشترك في نفس `datamap`.",
        ),
        (
            "نص مشفر يدخل، نص مشفر يخرج — مع خصوصية أسماء الملفات عبر SIV لدى العميل.",
            "ما تجلبه هو بالضبط ما رفعته: مشفر مسبقًا لدى العميل (ومُتحقَّق منه عبر كل كتلة `64 KiB` بقياس إنتروبيا شانون Q32.32 بنوافذ منزلقة على كامل التدفق وفحص تنسيق `150+` / `151` عقدة). يشفر كل من `s3nomi_app` و`s3nomi-cli` ذي النواة المشتركة (`open-share` و`audit-web`) أسماء الملفات باستخدام تشفير المسارات SIV الحافظ للبادئة دون تصادم بين الواجهة الرسومية وسطر الأوامر. ولأدوات S3 الخارجية، اجمع بين `rclone crypt` (`filename_encryption = standard` EME) وخيار `--require-opaque-keys` لإبقاء الأسماء الحساسة معتمة. احتفظ بمفاتيحك لأنه لا أحد سواك يستطيع فك التشفير.",
        ),
        (
            "الكتابة الفوقية والإصدارات والحصة.",
            "حدّث الإحداثيات بعد أي كتابة فوقية أو حذف بدل تخزينها للأبد. وبما أن تخزين Autonomi دائم ويُدفع عند التثبيت، فإن حذف أو استبدال إصدار كائن ثُبِّت بالفعل على الشبكة لا يردّ حصة التخزين. ومع ذلك: (1) حذف أو استبدال كائن غير مثبّت ما زال في الطابور المحلي — بما في ذلك الكتابات الفوقية المتلاحقة المدمجة في مكانها تحت وضع إصدارات الحاوية الافتراضي `EconomicCoalesced` (فعّل `StrictS3` عبر `x-s3nomi-versioning-mode: strict` في `PutBucketVersioning` إذا أردت حفظ كل كتابة وسيطة غير مثبّتة) — يردّ الحصة غير المثبّتة بالكامل؛ (2) رفع كائن معدَّل تتطابق أجزاؤه المتقاربة بحجم 4 MiB مسبقًا على الشبكة (`AlreadyStored`) يعيد تلقائيًا رصيد نسبة البايتات المكررة إلى حصتيك الشهرية والسنوية عند التثبيت؛ و(3) نسخ كائن مثبّت عبر `CopyObject` من طرف الخادم يستنسخ DataMap المشفر دون إعادة رفع بايتات الحمولة، محتسبًا فقط حد 32 KiB للتعافي من الكوارث للبيانات الوصفية (مقابل 16 KiB للكائن المجمّع أو 12 MiB للرفع المتزامن المستقل).",
        ),
        (
            "تحقق مما تجلبه.",
            "قارن الطول الذي اقتطعته مع `file-length`، وإذا خزّنت مجموع تحقق أو وسم AEAD مع بياناتك فتحقق منه أثناء فك التشفير.",
        ),
        (
            "استمر في استخدام البوابة للكتابة.",
            "الوصول خارج النطاق مخصص للقراءة. أما الرفع والحذف والإصدارات والحصة والفهرس فتستمر جميعها عبر نقطة نهاية S3 الخاصة بك.",
        ),
    ],

    security_h2: "الأمان",
    security_datamap_body: "تعامل مع DataMap بوصفه صلاحية سرية. فأي شخص يحمله يستطيع تحديد موقع الأجزاء المخزنة وجلبها، لذا لا تسجّله في السجلات ولا تضعه في روابط URL ولا ترسله إلى جهات غير موثوقة. حمولاتك مشفرة بمفاتيحك قبل الرفع، لذا فإن تسرب DataMap وحده لا يكشف النص الصريح، لكن يجب إبقاؤه خاصًا.",
    security_pq_dr_body: "التعافي الهجين ما بعد الكم من الكوارث: تستخدم عمليات تثبيت البيانات الوصفية للتعافي من الكوارث في البوابة صناديق مختومة هجينة ما بعد الكم `X25519 + ML-KEM-768` (`FIPS 203`) مثبتة عبر `Pointer` على Autonomi موقّع بـ `ML-DSA-65` (`FIPS 204`) وتُحفظ بذرة فك تشفير الاسترداد المكوّنة من 32 بايت دون اتصال بنسبة 100% ضد خصوم الالتقاط الآن وفك التشفير لاحقًا (HNDL).",
    security_grover_body: "التشفير ما بعد الكم في CLI وحدّ غروفر لعبارات المرور: لعمليات رفع S3 عبر CLI/SDK الخارجية، فضّل التشفير الهجين ما بعد الكم `age-keygen -pq` (`age1pq1...`، مثل `age -r age1pq1... -o backup.tar.enc backup.tar`) أو مفاتيح AEAD بقياس 256 بت. وفق خوارزمية البحث الكمومي لغروفر (`2^(n/2)`)، تحتفظ مفاتيح 256 بت (`ChaCha20-Poly1305` و`Vault Key` دون كلمة مرور بقياس 256 بت / طقم الاسترداد BIP-39 من 24 كلمة ومستلمي `age1pq1...`) بأمان ما بعد الكم بمستوى 128 بت، بينما يجب أن تحمل عبارات المرور في وضع عبارة المرور الرئيسية أو `age -p` إنتروبيا ≥ 256 بت (≥ 20 كلمة عشوائية من Diceware/EFF) لمقاومة HNDL ما بعد الكم المكافئة.",
    security_ext_boundaries: [
        "الحد الخارجي 1 — تواقيع شهادات X.509 لـ WebPKI ACME العامة: توقّع هيئات الشهادات العامة شهادات TLS الطرفية بخوارزميات `ECDSA`/`RSA` الكلاسيكية، حتى مع استخدام تبادل مفاتيح TLS 1.3 لسرية أمامية هجينة `X25519MLKEM768` ضد الالتقاط السلبي HNDL.",
        "الحد الخارجي 2 — تواقيع محفظة الغاز/الدفع `secp256k1` EVM على Arbitrum One: تُستخدم حصريًا بواسطة المحفظة التشغيلية للبوابة لدفع رسوم تخزين Autonomi على السلسلة — ولا تحتفظ ببيانات العملاء أو تشفرها أبدًا.",
        "الحد الخارجي 3 — خيار خوارزمية CLI للتشفير لدى العميل (BYO-CSE): المتصلون عبر S3 CLI/SDK الخارجيون الذين يختارون `age1...` الكلاسيكي القائم على `X25519` فقط أو PGP الكلاسيكي أو عبارات مرور منخفضة الإنتروبيا بدلًا من `age-keygen -pq` (`age1pq1...`) أو مفاتيح AEAD بقياس 256 بت يحتفظون بأمان كلاسيكي لتلك الكائنات.",
    ],
    questions_before_email: "هل لديك أسئلة أو أمر غير واضح؟ راسل ",
    questions_mid_terms: " أو راجع بيانات التواصل في ",
    terms_link_label: "صفحة الشروط",
    questions_after_terms: ".",
    cta_get_endpoint: "احصل على نقطة نهاية",
};

const ZH: DocsCopy = DocsCopy {
    meta_title: "开发者文档：带外读取 — S3nomi",
    meta_description: "S3nomi 开发者指南：带外 Autonomi 四坐标 DataMap 读取、同步 PutObject 响应头、S3S\\x01 分享胶囊、无邮箱账户通知以及分页/NDJSON 存储桶清单。",
    eyebrow: "面向 S3 端点开发者",
    h1: "带外读取",
    lead: "S3nomi 网关可以精确告诉您对象在 Autonomi 网络上的位置。利用这些信息直接从网络获取数据，而无需将每个字节都经由网关回传。",
    early_access_before_link: "这些接口属于抢先体验服务的一部分，可能会发生变更。请将您的集成固定在您实际测试的版本上。如果您正在寻找开箱即用的桌面端、移动端或浏览器客户端，请 ",
    download_link_label: "下载 S3nomi 应用或启动 Web 保险库",
    early_access_after_link: "。",

    toc_nav_aria: "本页目录",
    toc_why: "为什么采用带外读取？",
    toc_coords: "四个坐标",
    toc_sources: "如何获取坐标",
    toc_read: "读取对象",
    toc_shares: "零出站分享胶囊与账户通知",
    toc_notes: "注意事项",
    toc_security: "安全性",

    why_h2: "为什么采用带外读取？",
    why_body: "常规的 `GetObject` 会经过网关，由网关直接从 Autonomi 流式传输完整对象，或通过 singleflight 缓存合并并发的 `Range`、`?partNumber=` 以及批次成员读取。这种方式很简单，但会让网关成为下载带宽的瓶颈。如果在写入对象时记录其坐标，您自己的工作节点、边缘节点或用户设备就能直接从网络获取数据，而让网关专注于它最擅长的部分：写入、版本控制、列表查询以及 Fjall 索引。",

    coords_h2: "四个坐标",
    table_caption: "对象坐标字段",
    th_field: "字段",
    th_meaning: "含义",
    coord_datamap_desc: "已存储容器的 Autonomi DataMap（`self_encryption::DataMap`，重导出为 `ant_core::data::DataMap`）：客户端用于定位并拉取分块的指针。在 HTTP 响应头中以 `autonomi://` 为前缀后接 JSON；在清单中则为纯 JSON（同时附带已解析的 `datamap_json`）。",
    coord_batch_offset_desc: "您的对象在该容器内的字节偏移量。异步模式下小文件（≤ 18 MB）会被打包进约 ~18 MiB 的容器中，因此该值通常非零；独立对象则为 `0`。",
    coord_file_length_desc: "您的对象的字节长度。您的对象即为所下载容器的 `[batch-offset, batch-offset + file-length)` 切片。",
    coord_standalone_desc: "布尔隔离标记（`true` 或 `false`）。当对象通过 `x-s3nomi-standalone: true`（或 `x-amz-meta-s3nomi-standalone: true`，附带 12 MiB 独立最小计费配额下限）上传到独立的单对象 Autonomi 容器时，该值为 `true`，从而确保分享其 DataMap 时绝不会暴露共享 ~18 MiB 批处理容器中的同批对象（多对象批处理容器则为 `false`）。",

    sources_h2: "如何获取坐标",
    s1_h3: "1. 写入时：同步 PutObject、CopyObject 或 CompleteMultipartUpload",
    s1_body: "在调用 `PutObject`、`CopyObject` 或 `CompleteMultipartUpload` 时发送 `x-s3nomi-sync: true` 请求头（或通过 S3 `Metadata` 发送 `x-amz-meta-s3nomi-sync: true`，或查询参数 `?sync=true`）。网关随后会等待对象提交到网络，并在响应中以 `x-amz-meta-datamap`、`x-amz-meta-batch-offset`、`x-amz-meta-file-length` 和 `x-amz-meta-standalone` 返回坐标。服务端等待默认上限为 240 秒（`--sync-timeout-secs 240`；可通过 `x-s3nomi-sync-timeout-secs` / `x-s3nomi-sync-timeout-ms` 或 `?sync_timeout_secs=` 按请求限制，因此请将 HTTP 客户端套接字读取超时设为 ≥ 300s）。若等待超时将返回 `408 RequestTimeout` 错误：默认情况下对象仍留在队列中于后台继续提交（传入 `x-s3nomi-idempotency-key` 可使重试重新挂接而不重复扣减配额，或传入 `x-s3nomi-sync-cancel-on-timeout: true` 在超时时回滚尚未开始的上传）。独立同步上传与显式 `x-s3nomi-standalone: true` 上传会绕过 ~18 MiB 容器打包器并适用 12 MiB 最小计费配额下限；对已提交对象执行同步 `CopyObject` 仍使用零拷贝 DataMap 克隆，仅收取 32 KiB 元数据下限。",
    code_sync_put_aria: "Python 示例：同步 PutObject",
    s2_h3: "2. 按单个对象：HeadObject 与 GetObject",
    s2_body: "一旦对象版本已提交，`HeadObject` 和 `GetObject`（包括带 `?versionId=` 的版本查询）都会以 `x-amz-meta-*` 响应头返回相同的四个值（`datamap`、`batch-offset`、`file-length` 和 `standalone`）。在此之前，当对象仍在本地缓冲队列中排队时，只会返回 `batch-offset` 和 `file-length` 而没有 `datamap`。请将缺少 `datamap` 视为“尚未提交”并重试。",
    code_head_aria: "AWS CLI 示例：head-object",
    s3_h3: "3. 批量获取：清单 API",
    s3_intro: "`GET /_s3nomi/manifest/{bucket}`（或 `GET /s3nomi/manifest/{bucket}`，同样支持 `HEAD`）会返回存储桶中已提交的对象，可通过 `?prefix=` 按前缀过滤，并通过 `?versions=true` 展开所有已提交版本。",
    s3_pagination_body: "分页通过 `?limit=1..=10000`（默认每页 1,000 个对象）和不透明续传游标 `?cursor=sn1:...` 进行限制，并返回 `x-s3nomi-has-more: true|false` 与 `x-s3nomi-next-cursor: sn1:...` 响应头。对于大型存储桶，可传入 `?format=ndjson` 按每行一个 JSON 对象进行流式传输（`x-s3nomi-stream: ndjson`，`Content-Type: application/x-ndjson`）。由于 HTTP `200 OK` 响应头在开始流式传输前即已发送，请务必检查每一行及末尾哨兵是否包含 `s3nomi:stream-error`（`{\"s3nomi:stream-error\": \"...\"}`），然后再确认流已完整结束。接口始终仅返回属于您本人账户的已提交对象。",
    s3_auth_lead: "请严格选用以下认证方式之一：",
    s3_sigv4_bullet: "AWS SigV4：放在 `Authorization: AWS4-HMAC-SHA256 ...` 请求头中（在 15 分钟内签名 `host` 和 `x-amz-date` 或 `date` 以及所有 `x-amz-*` 请求头，正文哈希为空载荷 SHA-256 或 `UNSIGNED-PAYLOAD`），或作为预签名查询字符串（`X-Amz-Algorithm=AWS4-HMAC-SHA256`、`X-Amz-Credential`、`X-Amz-Date`、`X-Amz-Expires` 位于 `1..=604800`、`X-Amz-SignedHeaders` 与 `X-Amz-Signature`）。请严格签名您所请求的精确路径（`/_s3nomi/manifest/{bucket}` 或 `/s3nomi/manifest/{bucket}`——跨路径重放签名会被拒绝并返回 `403 Forbidden`）。",
    s3_and_headers_join: " 与 ",
    s3_headers_suffix: " 请求头",
    s3_mutual_excl_and_loopback_403_fine: "切勿在同一请求中混用多种认证机制：如果请求将 SigV4 请求头/预签名参数与 `x-api-key`、`x-access-key`、`Bearer` 或查询凭据混用（或发送重复的 `Authorization` 请求头），网关将返回 `401 Unauthorized (Multiple authentication mechanisms are not allowed)`——这是使用自动附加 SigV4 的 S3 SDK 或 CLI 辅助工具时常见的踩坑点。非回环地址或经代理转发（`X-Forwarded-For` / `X-Real-IP`）的 `?access_key=&secret_key=` 查询参数凭据一律返回 `403 Forbidden`，以确保秘密密钥绝不会泄露到外部 URL、反向代理日志或浏览器历史记录中（仅允许用于未转发的直连本地回环 `127.0.0.1` / `[::1]` 开发者调用）。",
    code_manifest_aria: "curl 示例：清单列表查询",
    s3_item_fields_body: "每个条目包含 `key`、`size`、`etag`（64 位小写十六进制 BLAKE3 摘要，分段对象为 `<blake3>-<parts>`）、`datamap`、`datamap_json`、`batch_offset`、`file_length`、`standalone` 以及 RFC 3339 UTC 格式的 `created_at`（当设置 `?versions=true` 时还包含 `version_id` 和 `is_latest`；若同一键名有更新的未提交写入仍缓存在本地缓冲队列中，则 `is_latest` 为 `false`）。当未记录 `file_length` 时，清单会回退使用 `size`。",
    s3_egress_and_64mib_rescue_body: "常规清单响应会计入您的 10x 年度网关 HTTP 出站流量额度（`1,000 GiB/year`）。不过，即便 10x 的 `GetObject` 出站流量已耗尽，活跃账户在 `GET /_s3nomi/manifest/{bucket}` 上仍保留受保护的 64 MiB/月主权清单救援保留额度。自然到期的账户（`LapsedNaturalExpiry`——不同于会封锁全部端点的拒付/退款 `PaymentRevoked` 或滥用封禁 `SuspendedAbuse`）同样保留有界的 64 MiB 只读清单导出权限，以便您以零网关出站流量直接从 Autonomi 恢复文件。",

    read_h2: "读取对象",
    read_steps: [
        "将 DataMap 解析为 `ant_core::data::DataMap`（如果来自 HTTP 响应头，请先剥离 `autonomi://` 前缀）。",
        "使用 `bundled_bootstrap_seeds()` 连接只读 Autonomi 客户端（crates.io 上的 `ant-core = \"0.14.0\"`）并下载容器。",
        "使用 `usize::try_from` + `checked_add` 转换 `batch-offset` 与 `file-length`（绝不使用原始 `as usize` 强转或未检查的 `+`，以免在 32 位/WASM 目标上截断或溢出），再切片 `container.get(start..end)`。",
        "使用您自己的密钥解密结果。",
    ],
    read_range_body: "如需读取大型独立对象或容器中的某个字节区间，请用 `checked_add` 将区间偏移量加到 `batch-offset` 上并校验，然后从缓存容器切片或调用 `client.data_download_range(&map, range_start, range_len).await?` 仅获取重叠的 4 MiB 分块记录（务必检查 `bytes.len() == range_len`，因为 `data_download_range` 会在容器末尾截断）。",
    code_read_aria: "Rust 示例：从网络读取对象",

    shares_h2: "零出站分享胶囊与账户通知",
    shares_standalone_and_s3s_body: "单对象独立隔离（`x-s3nomi-standalone: true`）：由于 Autonomi DataMap 会授予其所在容器中每一个字节的访问权限，切勿分享来自多对象批处理容器（`standalone: false`）的 DataMap。请使用 `x-s3nomi-standalone: true`（或 `x-amz-meta-s3nomi-standalone: true`，适用 12 MiB 独立最小计费配额下限）上传可分享对象，使网关将其隔离在专用的单对象容器中（`batch-offset: 0`、`standalone: true`）。对对象盲化的权能认证 `S3S\\x01` 分享胶囊（`/_s3nomi/shares`）：将独立 DataMap 与解密材料封装在客户端加密的 `S3S\\x01` 胶囊中，并通过 `POST /_s3nomi/shares` 发布，接口接收 `{ capsule_id_token_b64, revoke_verifier_b64, capsule_b64, ttl_secs, max_opens }` 且服务端零持久化 `bucket` 或 `key`（`0` `share_id -> (bucket, key)` 映射；每条记录仅嵌入一个固定 `1,200` 字节的 `sealed_issuer_box`，通过 `X25519 + ML-KEM-768` `seal_box_hybrid_pq` 加密至 `s3nomi LLC` 的 `100%` 离线冷密钥，用于法定 `HTTP 451` 下架）。通过 `POST /_s3nomi/shares/status` 批量探测状态，并通过携带权能请求头 `X-S3nomi-Share-Revoke-Token` 的 `DELETE /_s3nomi/shares/{share_id}` 撤销胶囊。分享链接托管在独立的 eTLD+1 分享域名 `https://s3nomi.link/s/<share_id>#<capsule_key>` 上（严格仅提供不含 Flutter 的 `s3nomi_oob_wasm` WebRTC Direct 查看器以及无需认证的单胶囊读取 `GET /_s3nomi/shares/{share_id}`，同时在 `app.s3nomi.net` 上禁用 `/s/*`，以保护 Web Vault 和 `s3nomi.net` 免受第三方 URL 封锁名单波及），而 `#<capsule_key>` 严格保留在 URL 片段中，绝不会发送至网关。因法定 DMCA `17 U.S.C. § 512(c)` 下架通知而被禁用的分享链接会返回 `HTTP 451 Unavailable For Legal Reasons`。",
    shares_notices_before_link: "无邮箱账户通知发现（`x-s3nomi-pending-notices` 与 `/_s3nomi/notices`）：无邮箱账户未在服务端留存邮箱地址，因此网关会通过带内 `x-s3nomi-pending-notices` 响应头提示待处理的账单、到期与法定通知，并在已认证的 `GET /_s3nomi/notices` 提供完整通知载荷（也可在 ",
    shares_manage_account_label: "/pricing#manage-account",
    shares_notices_after_link: " 交互式查看）。",
    shares_opsec_body: "CLI 使用与 Tor / VPN P2P 操作安全：通过 `s3nomi-cli open-share 'https://s3nomi.link/s/<share_id>#<capsule_key>' -o <output>`、`s3nomi_app` 或 `s3nomi.link` 上的专用 `s3nomi_oob_wasm` 查看器以零网关出站流量带外读取分享链接（`app.s3nomi.net` 已禁用 `/s/*`）。当需要网络层 IP 匿名性时，请将 `s3nomi.link` 上的 `/_s3nomi/shares/{share_id}` / `/s/<share_id>` HTTPS 胶囊拉取以及直接的 Autonomi P2P 读取（`QUIC` / `WebRTC Direct`）一并经由 Tor 或可信的无日志 VPN 路由，使对等节点和网关均无法观测到您的 IP 地址。",
    code_shares_aria: "curl 与 CLI 示例：独立分享胶囊与账户通知",

    notes_h2: "注意事项",
    gotchas: [
        (
            "路径风格与虚拟托管风格 S3 寻址及不透明 CSPRNG 存储桶名称。",
            "S3nomi 网关（`https://s3.s3nomi.net`，区域 `us-east-1`）同时支持路径风格（`https://s3.s3nomi.net/{bucket}/{key}`）与虚拟托管风格（`https://{bucket}.s3.s3nomi.net/{key}`）S3 URL。外部 S3 CLI 与 SDK 默认采用虚拟托管风格 `{bucket}.s3.s3nomi.net` 寻址，针对 `https://s3.s3nomi.net` 会触发 TLS 主机名不匹配错误，因此请预先配置路径风格：`aws configure set default.s3.addressing_style path`（`aws-cli` v2）、`s3={\"addressing_style\": \"path\"}`（`boto3`）、`force_path_style = true`（`rclone`）、`-o s3.bucket-lookup=path`（`restic`）、`.force_path_style(true)`（Rust `aws-sdk-s3`）、`forcePathStyle: true`（JS `@aws-sdk/client-s3`）或 `UsePathStyle = true`（Go `aws-sdk-go-v2`）；而 `s3nomi_app` 与 `s3nomi-cli` 原生默认即使用路径风格。存储桶名称在所有租户间全局唯一且默认分配不透明 CSPRNG 标识符：请使用为您配置的存储桶（`$S3NOMI_BUCKET`、`sn-<16-char-base32>`，例如 `sn-a7k9m2p4q8r3t5v2`），而不要使用 `my-bucket` 等通用名称（向他人存储桶写入会返回 `403 AccessDenied`，对未创建的存储桶调用 `PutBucketVersioning` 会返回 `404 NoSuchBucket`）。",
        ),
        (
            "您下载的是整个容器（除非使用范围分块读取）。",
            "在异步模式下，≤ 18 MB 的对象会暂存在易失性内存 `tmpfs`（`/run/s3nomi-fastspool`）中，并依据基于大小与压力动态调整的驻留策略打包进 ~18 MiB 容器（≥ 18 MiB 或 ≥ 500 项时 `0s` 立即刷新，4–18 MiB 为 `60s`，低于 4 MiB 为 `15m–6h`）。DataMap 指向整个容器而非您的单个切片，因此若要读取共享同一 `datamap` 的多个对象，请将下载的容器缓存在内存或磁盘中。",
        ),
        (
            "密文进、密文出——外加客户端 SIV 文件名隐私。",
            "您取回的数据与上传的完全一致：已在客户端完成加密（并在每 `64 KiB` 块上通过全流滑动窗口 Q32.32 香农熵及 `150+` / `151` 节点格式检查验证）。`s3nomi_app` 与共享核心 `s3nomi-cli`（`open-share`、`audit-web`）均使用保留前缀的 SIV 路径加密且零 GUI/CLI 路径冲突。若使用第三方 S3 工具，请搭配 `rclone crypt`（`filename_encryption = standard` EME）和可选参数 `--require-opaque-keys` 以确保敏感文件名同样保持不透明。请妥善保管您的密钥，因为没有任何其他人能够解密。",
        ),
        (
            "覆盖、版本控制与配额。",
            "覆盖或删除对象后请刷新坐标，切勿永久缓存旧坐标。由于 Autonomi 存储具有永久性并在提交时付费，删除或覆盖已提交到网络的对象版本不会退还存储配额。不过：（1）删除或覆盖仍在本地缓冲队列中的未提交对象——包括在默认 `EconomicCoalesced` 存储桶版本控制模式下就地合并的快速覆盖（若希望保留每一次中间未提交写入，请在 `PutBucketVersioning` 中通过 `x-s3nomi-versioning-mode: strict` 启用 `StrictS3`）——将全额退还尚未提交的配额；（2）上传修改后的对象时，若其收敛 4 MiB 分块已存在于网络上（`AlreadyStored`），系统会在提交时自动将去重字节比例返还至您的月度与年度配额；（3）通过服务端 `CopyObject` 复制已提交对象只会克隆其加密 DataMap 而无需重新上传载荷字节，仅收取 32 KiB 元数据容灾计费下限（相较 16 KiB 批处理对象下限或 12 MiB 独立同步下限）。",
        ),
        (
            "校验您获取的数据。",
            "将切片长度与 `file-length` 进行比对；如果您在数据中存储了校验和或 AEAD 标签，请在解密时予以验证。",
        ),
        (
            "写入操作仍需通过网关。",
            "带外访问仅用于读取。上传、删除、版本控制、配额与索引依然全部通过您的 S3 端点完成。",
        ),
    ],

    security_h2: "安全性",
    security_datamap_body: "请将 DataMap 视为秘密访问凭据。任何持有它的人都可以定位并下载已存储的分块，因此切勿将其写入日志、放入 URL 或发送给不受信任的第三方。您的数据在上传前已使用您自己的密钥加密，因此仅泄露 DataMap 本身不会暴露明文，但仍应严格保密。",
    security_pq_dr_body: "混合后量子容灾恢复：网关的容灾元数据提交使用混合后量子 `X25519 + ML-KEM-768`（`FIPS 203`）封装盒，并锚定于由 `ML-DSA-65`（`FIPS 204`）签名的 Autonomi `Pointer`，其 32 字节恢复解密种子 100% 离线保管，以抵御“先窃取、后解密”（HNDL）攻击者。",
    security_grover_body: "后量子 CLI 加密与 Grover 密码短语边界：对于外部 S3 CLI/SDK 上传，请优先采用混合后量子 `age-keygen -pq`（`age1pq1...`，例如 `age -r age1pq1... -o backup.tar.enc backup.tar`）或 256 位 AEAD 密钥。在 Grover 量子搜索算法（`2^(n/2)`）下，256 位密钥（`ChaCha20-Poly1305`、256 位无密码 `Vault Key` / 24 词 BIP-39 恢复套件及 `age1pq1...` 接收方）保留 128 位后量子安全强度；而主密码短语模式或 `age -p` 中使用的密码短语应具备 ≥ 256 位熵（≥ 20 个随机 Diceware/EFF 词），以达到同等的后量子抗 HNDL 能力。",
    security_ext_boundaries: [
        "外部边界 1 — 公共 WebPKI ACME X.509 证书签名：公共浏览器 CA 使用经典 `ECDSA`/`RSA` 签发 TLS 叶证书，即便 TLS 1.3 密钥交换已采用混合 `X25519MLKEM768` 前向保密来抵御被动 HNDL 截获。",
        "外部边界 2 — Arbitrum One secp256k1 EVM Gas/支付钱包签名：仅由网关热钱包用于在链上支付 Autonomi 存储费用，绝不持有或加密任何客户数据。",
        "外部边界 3 — 自带客户端加密（BYO-CSE）CLI 算法选择：外部 S3 CLI/SDK 调用方若选用仅经典 `X25519` 的 `age1...`、经典 PGP 或低熵密码短语，而非 `age-keygen -pq`（`age1pq1...`）或 256 位 AEAD 密钥，则这些对象仅具备经典安全强度。",
    ],
    questions_before_email: "如有疑问或不清楚之处？请发送邮件至 ",
    questions_mid_terms: " 或查看 ",
    terms_link_label: "服务条款页面",
    questions_after_terms: " 上的联系方式。",
    cta_get_endpoint: "获取端点",
};

const RU: DocsCopy = DocsCopy {
    meta_title: "Документация для разработчиков: внесетевое чтение — S3nomi",
    meta_description: "Руководство разработчика по внесетевому чтению 4-координатных DataMap из Autonomi, синхронным заголовкам PutObject, капсулам доступа S3S\\x01, уведомлениям аккаунта без email и постраничным/NDJSON манифестам бакета.",
    eyebrow: "Для разработчиков S3-интеграций",
    h1: "Внесетевое чтение",
    lead: "Шлюз S3nomi точно сообщает, где объект хранится в сети Autonomi. Используйте эти координаты для прямой загрузки из сети вместо пропускания каждого байта обратно через шлюз.",
    early_access_before_link: "Эти интерфейсы относятся к сервису раннего доступа и могут изменяться. Привязывайте интеграцию к протестированному поведению. Ищете готовый клиент для ПК, мобильного устройства или браузера? ",
    download_link_label: "Скачайте приложение S3nomi или откройте Веб-хранилище",
    early_access_after_link: ".",

    toc_nav_aria: "На этой странице",
    toc_why: "Зачем читать вне сети шлюза?",
    toc_coords: "Четыре координаты",
    toc_sources: "Где их получить",
    toc_read: "Чтение объекта",
    toc_shares: "Капсулы доступа без исходящего трафика и уведомления аккаунта",
    toc_notes: "Нюансы",
    toc_security: "Безопасность",

    why_h2: "Зачем читать вне сети шлюза?",
    why_body: "Обычный запрос `GetObject` проходит через шлюз, который транслирует полные объекты напрямую из Autonomi либо объединяет конкурентные запросы `Range`, `?partNumber=` и чтение элементов пакета через кэш singleflight. Это просто, но превращает шлюз в узкое место по пропускной способности скачивания. Если фиксировать координаты объекта при записи, ваши воркеры, периферийные узлы или устройства пользователей смогут забирать данные напрямую из сети, оставляя шлюзу то, с чем он справляется лучше всего: запись, версионирование, листинги и индекс Fjall.",

    coords_h2: "Четыре координаты",
    table_caption: "Поля координат объекта",
    th_field: "Поле",
    th_meaning: "Значение",
    coord_datamap_desc: "Autonomi DataMap (`self_encryption::DataMap`, реэкспортируется как `ant_core::data::DataMap`) сохранённого контейнера: указатель, позволяющий клиенту найти и скачать фрагменты. В HTTP-заголовках начинается с префикса `autonomi://`, за которым следует JSON. В манифесте передаётся как обычный JSON (наряду с разобранным `datamap_json`).",
    coord_batch_offset_desc: "Смещение вашего объекта в байтах внутри контейнера. Небольшие файлы (≤ 18 MB) в асинхронном режиме объединяются в пакетные контейнеры размером ~18 MiB, поэтому это значение часто ненулевое. Для изолированного объекта равно `0`.",
    coord_file_length_desc: "Длина вашего объекта в байтах. Ваш объект — это срез `[batch-offset, batch-offset + file-length)` загруженного контейнера.",
    coord_standalone_desc: "Логический маркер изоляции (`true` или `false`). Имеет значение `true`, если объект был загружен в собственный изолированный однообъектный контейнер Autonomi с заголовком `x-s3nomi-standalone: true` (или `x-amz-meta-s3nomi-standalone: true` с минимальным тарифицируемым порогом квоты 12 MiB для изолированных объектов), благодаря чему передача его DataMap никогда не раскроет соседние объекты в общем пакетном контейнере ~18 MiB (`false` для многообъектных пакетных контейнеров).",

    sources_h2: "Где их получить",
    s1_h3: "1. При записи: синхронный PutObject, CopyObject или CompleteMultipartUpload",
    s1_body: "Отправьте заголовок `x-s3nomi-sync: true` (или `x-amz-meta-s3nomi-sync: true` через S3 `Metadata`, либо параметр запроса `?sync=true`) в запросе `PutObject`, `CopyObject` или `CompleteMultipartUpload`. Шлюз дождётся фиксации объекта в сети и вернёт координаты в заголовках ответа: `x-amz-meta-datamap`, `x-amz-meta-batch-offset`, `x-amz-meta-file-length` и `x-amz-meta-standalone`. По умолчанию серверное ожидание ограничено 240 секундами (`--sync-timeout-secs 240`; можно уменьшить на уровне запроса через `x-s3nomi-sync-timeout-secs` / `x-s3nomi-sync-timeout-ms` или `?sync_timeout_secs=`, поэтому установите таймаут чтения сокета HTTP-клиента ≥ 300s). Если время ожидания истечёт, вы получите `408 RequestTimeout`: по умолчанию объект остаётся в локальной очереди буфера и дозаписывается в фоне (передайте `x-s3nomi-idempotency-key`, чтобы повторные попытки привязались к той же операции без повторного списания квоты, или `x-s3nomi-sync-cancel-on-timeout: true`, чтобы откатить ещё не начатые загрузки при таймауте). Изолированные синхронные загрузки и явные загрузки `x-s3nomi-standalone: true` обходят упаковщик ~18 MiB и имеют минимальный порог квоты 12 MiB; синхронный `CopyObject` уже зафиксированного объекта по-прежнему использует клонирование DataMap без копирования данных с порогом метаданных всего 32 KiB.",
    code_sync_put_aria: "Пример на Python: синхронный PutObject",
    s2_h3: "2. Для отдельного объекта: HeadObject и GetObject",
    s2_body: "Как `HeadObject`, так и `GetObject` (включая запросы конкретных версий с `?versionId=`) возвращают те же четыре значения в заголовках `x-amz-meta-*` сразу после фиксации версии объекта (`datamap`, `batch-offset`, `file-length` и `standalone`). Пока объект ещё находится в локальной очереди буфера, вы получите `batch-offset` и `file-length` без `datamap`. Воспринимайте отсутствие `datamap` как «ещё не зафиксировано» и повторите запрос.",
    code_head_aria: "Пример для AWS CLI: head-object",
    s3_h3: "3. Пакетно: API манифеста",
    s3_intro: "`GET /_s3nomi/manifest/{bucket}` (или `GET /s3nomi/manifest/{bucket}`; метод `HEAD` также поддерживается) возвращает зафиксированные объекты бакета с необязательной фильтрацией по `?prefix=` и развёртыванием всех зафиксированных версий при `?versions=true`.",
    s3_pagination_body: "Пагинация ограничена параметром `?limit=1..=10000` (по умолчанию 1,000 объектов на страницу) и непрозрачным курсором продолжения `?cursor=sn1:...` с возвратом заголовков `x-s3nomi-has-more: true|false` и `x-s3nomi-next-cursor: sn1:...`. Для больших бакетов передайте `?format=ndjson` для потоковой выдачи по одному JSON-объекту на строку (`x-s3nomi-stream: ndjson`, `Content-Type: application/x-ndjson`). Поскольку заголовки `200 OK` отправляются до начала потока, всегда проверяйте каждую строку и завершающий маркер на наличие `s3nomi:stream-error` (`{\"s3nomi:stream-error\": \"...\"}`), прежде чем считать поток успешно завершённым. Возвращаются исключительно зафиксированные объекты вашего аккаунта.",
    s3_auth_lead: "Выполняйте аутентификацию ровно одним из способов:",
    s3_sigv4_bullet: "AWS SigV4 в заголовке `Authorization: AWS4-HMAC-SHA256 ...` (с подписью `host` и `x-amz-date` или `date` в пределах 15 минут плюс всех заголовков `x-amz-*`, с SHA-256 пустого тела или `UNSIGNED-PAYLOAD`) либо в виде предварительно подписанной строки запроса (`X-Amz-Algorithm=AWS4-HMAC-SHA256`, `X-Amz-Credential`, `X-Amz-Date`, `X-Amz-Expires` в диапазоне `1..=604800`, `X-Amz-SignedHeaders` и `X-Amz-Signature`). Подписывайте точный запрашиваемый путь (`/_s3nomi/manifest/{bucket}` или `/s3nomi/manifest/{bucket}` — перекрёстный повтор подписи между этими путями отклоняется с `403 Forbidden`).",
    s3_and_headers_join: " и ",
    s3_headers_suffix: " (заголовки)",
    s3_mutual_excl_and_loopback_403_fine: "Не комбинируйте несколько механизмов аутентификации в одном запросе: шлюз отклоняет запросы, смешивающие заголовки/параметры SigV4 с `x-api-key`, `x-access-key`, `Bearer` или параметрами запроса (а также дублирующие заголовки `Authorization`), с кодом `401 Unauthorized (Multiple authentication mechanisms are not allowed)` — это частая ошибка при использовании S3 SDK или CLI, автоматически добавляющих SigV4. Передача учётных данных через параметры запроса `?access_key=&secret_key=` с не-loopback адреса или через прокси (`X-Forwarded-For` / `X-Real-IP`) отклоняется с `403 Forbidden`, чтобы секретные ключи никогда не попадали во внешние URL, логи обратного прокси или историю браузера (разрешено строго для прямых непроксированных вызовов разработчика на loopback `127.0.0.1` / `[::1]`).",
    code_manifest_aria: "Пример curl: получение манифеста",
    s3_item_fields_body: "Каждый элемент содержит `key`, `size`, `etag` (64-символьный hex-дайджест BLAKE3 в нижнем регистре или `<blake3>-<parts>` для составных объектов), `datamap`, `datamap_json`, `batch_offset`, `file_length`, `standalone` и `created_at` в формате RFC 3339 UTC (плюс `version_id` и `is_latest` при `?versions=true`; `is_latest` имеет значение `false`, если более новая незафиксированная запись для того же ключа всё ещё находится в локальном буфере). Если `file_length` не был записан, манифест использует `size`.",
    s3_egress_and_64mib_rescue_body: "Обычные ответы манифеста расходуют ваш годовой лимит исходящего HTTP-трафика шлюза 10x (`1,000 GiB/year`). Однако активные аккаунты сохраняют защищённый Суверенный резерв спасения манифеста объёмом 64 MiB/месяц для `GET /_s3nomi/manifest/{bucket}`, даже если трафик `GetObject` 10x исчерпан. Естественно истёкшие аккаунты (`LapsedNaturalExpiry` — в отличие от возвратов платежей `PaymentRevoked` или блокировок за нарушения `SuspendedAbuse`, закрывающих все эндпоинты) также сохраняют ограниченный доступ объёмом 64 MiB только на чтение к экспорту манифеста, чтобы вы могли восстановить файлы напрямую из Autonomi без исходящего трафика шлюза.",

    read_h2: "Чтение объекта",
    read_steps: [
        "Разберите DataMap в `ant_core::data::DataMap` (удалите префикс `autonomi://`, если строка получена из HTTP-заголовка).",
        "Подключите клиент Autonomi в режиме только для чтения (`ant-core = \"0.14.0\"` на crates.io) с `bundled_bootstrap_seeds()` и скачайте контейнер.",
        "Преобразуйте `batch-offset` и `file-length` с помощью `usize::try_from` + `checked_add` (никогда не используйте прямое приведение `as usize` или непроверенное сложение `+`, которые могут усечь или переполнить значения на 32-битных/WASM платформах) и возьмите срез `container.get(start..end)`.",
        "Расшифруйте результат собственным ключом.",
    ],
    read_range_body: "Для чтения диапазона байтов внутри крупного изолированного объекта или контейнера проверьте смещение диапазона сложением `checked_add` к `batch-offset` и либо возьмите срез из кэшированного контейнера, либо вызовите `client.data_download_range(&map, range_start, range_len).await?`, чтобы загрузить только пересекающиеся 4 MiB-сегменты (всегда проверяйте `bytes.len() == range_len`, так как `data_download_range` обрезает чтение на конце контейнера).",
    code_read_aria: "Пример на Rust: чтение объекта из сети",

    shares_h2: "Капсулы доступа без исходящего трафика и уведомления аккаунта",
    shares_standalone_and_s3s_body: "Изоляция одного объекта (`x-s3nomi-standalone: true`): поскольку Autonomi DataMap даёт доступ ко всем байтам своего контейнера, никогда не передавайте другим DataMap от многообъектного пакетного контейнера (`standalone: false`). Загружайте объекты для обмена с `x-s3nomi-standalone: true` (или `x-amz-meta-s3nomi-standalone: true` с минимальным порогом квоты 12 MiB), чтобы шлюз изолировал объект в отдельном однообъектном контейнере (`batch-offset: 0`, `standalone: true`). Слепые к объектам капсулы доступа `S3S\\x01` с проверкой по способностям (`/_s3nomi/shares`): упакуйте изолированный DataMap и материал для расшифровки в клиентски зашифрованную капсулу `S3S\\x01` и публикуйте её через `POST /_s3nomi/shares`, принимающий `{ capsule_id_token_b64, revoke_verifier_b64, capsule_b64, ttl_secs, max_opens }` с нулевым сохранением `bucket` или `key` (`0` сопоставлений `share_id -> (bucket, key)`; каждая запись содержит лишь фиксированный `1,200`-байтовый `sealed_issuer_box`, зашифрованный по схеме `X25519 + ML-KEM-768` `seal_box_hybrid_pq` на `100%` офлайн-ключ `s3nomi LLC` для предусмотренных законом удалений `HTTP 451`). Пакетную проверку статуса выполняйте через `POST /_s3nomi/shares/status`, а отзыв капсулы — через `DELETE /_s3nomi/shares/{share_id}` с заголовком способности `X-S3nomi-Share-Revoke-Token`. Ссылки размещаются на выделенном eTLD+1 домене `https://s3nomi.link/s/<share_id>#<capsule_key>` (обслуживающем исключительно лёгкий WebRTC Direct-просмотрщик `s3nomi_oob_wasm` без Flutter и неаутентифицированное чтение одной капсулы `GET /_s3nomi/shares/{share_id}`; маршруты `/s/*` на `app.s3nomi.net` отключены для изоляции Web Vault и `s3nomi.net` от сторонних списков блокировки URL), тогда как `#<capsule_key>` остаётся строго во фрагменте URL и никогда не попадает на шлюз. Ссылки, отключённые по предусмотренному законом уведомлению DMCA `17 U.S.C. § 512(c)`, возвращают `HTTP 451 Unavailable For Legal Reasons`.",
    shares_notices_before_link: "Обнаружение уведомлений без email (`x-s3nomi-pending-notices` и `/_s3nomi/notices`): у аккаунтов без email нет адреса электронной почты в базе, поэтому шлюз сигнализирует об ожидающих биллинговых, сроковых и юридических уведомлениях через заголовок ответа `x-s3nomi-pending-notices` и отдаёт полные тексты уведомлений по аутентифицированному `GET /_s3nomi/notices` (также доступно интерактивно на ",
    shares_manage_account_label: "/pricing#manage-account",
    shares_notices_after_link: ").",
    shares_opsec_body: "Использование через CLI и сетевая анонимность (Tor / VPN): открывайте ссылки вне шлюза с нулевым исходящим трафиком через `s3nomi-cli open-share 'https://s3nomi.link/s/<share_id>#<capsule_key>' -o <output>`, `s3nomi_app` или выделенный просмотрщик `s3nomi_oob_wasm` на `s3nomi.link` (`/s/*` на `app.s3nomi.net` отключён). Когда требуется анонимность IP-адреса на сетевом уровне, направляйте как HTTPS-запросы за капсулой `/_s3nomi/shares/{share_id}` / `/s/<share_id>` на `s3nomi.link`, так и прямое P2P-чтение Autonomi (`QUIC` / `WebRTC Direct`) через Tor или доверенный VPN без ведения логов, чтобы ни пиры, ни шлюзы не видели ваш IP-адрес.",
    code_shares_aria: "Пример curl и CLI: изолированные капсулы доступа и уведомления аккаунта",

    notes_h2: "Нюансы",
    gotchas: [
        (
            "Path-style и virtual-hosted адресация S3 и непрозрачные CSPRNG-имена бакетов.",
            "Шлюз S3nomi (`https://s3.s3nomi.net`, регион `us-east-1`) поддерживает S3 URL как в формате path-style (`https://s3.s3nomi.net/{bucket}/{key}`), так и virtual-hosted-style (`https://{bucket}.s3.s3nomi.net/{key}`). Внешние S3 CLI и SDK по умолчанию используют адресацию virtual-hosted `{bucket}.s3.s3nomi.net` и сталкиваются с ошибкой имени хоста TLS при обращении к `https://s3.s3nomi.net`, поэтому настройте path-style заранее: `aws configure set default.s3.addressing_style path` (`aws-cli` v2), `s3={\"addressing_style\": \"path\"}` (`boto3`), `force_path_style = true` (`rclone`), `-o s3.bucket-lookup=path` (`restic`), `.force_path_style(true)` (Rust `aws-sdk-s3`), `forcePathStyle: true` (JS `@aws-sdk/client-s3`) или `UsePathStyle = true` (Go `aws-sdk-go-v2`); при этом `s3nomi_app` и `s3nomi-cli` используют path-style нативно по умолчанию. Имена бакетов глобально уникальны между арендаторами и по умолчанию представляют собой непрозрачные CSPRNG-идентификаторы: используйте свой выделенный бакет (`$S3NOMI_BUCKET`, `sn-<16-char-base32>`, например `sn-a7k9m2p4q8r3t5v2`) вместо общих имён вроде `my-bucket` (запись в чужой бакет завершается ошибкой `403 AccessDenied`, а вызов `PutBucketVersioning` для несуществующего бакета возвращает `404 NoSuchBucket`).",
        ),
        (
            "Вы скачиваете весь контейнер целиком (если не используете диапазонное чтение сегментов).",
            "В асинхронном режиме объекты ≤ 18 MB размещаются в энергозависимом RAM-диске `tmpfs` (`/run/s3nomi-fastspool`) и упаковываются в контейнеры ~18 MiB по политике выдержки, зависящей от размера и нагрузки (`0s` немедленный сброс при ≥ 18 MiB или ≥ 500 элементах, `60s` при 4–18 MiB и `15m–6h` ниже 4 MiB). DataMap ссылается на весь контейнер, а не на ваш срез, поэтому кэшируйте скачанные контейнеры в памяти или на диске, если читаете несколько объектов с одним `datamap`.",
        ),
        (
            "Шифротекст на входе, шифротекст на выходе — плюс клиентская приватность имён файлов через SIV.",
            "Вы получаете ровно то, что загрузили: данные уже зашифрованы на стороне клиента (и проверены по каждому блоку `64 KiB` скользящим окном энтропии Шеннона Q32.32 по всему потоку и анализом формата для `150+` / `151` узлов). И `s3nomi_app`, и `s3nomi-cli` с общим ядром (`open-share`, `audit-web`) шифруют имена файлов с помощью SIV-шифрования путей с сохранением префиксов без коллизий между GUI и CLI. Для сторонних S3-инструментов используйте `rclone crypt` (`filename_encryption = standard` EME) и опцию `--require-opaque-keys`, чтобы чувствительные имена файлов оставались непрозрачными. Берегите свои ключи: никто другой не сможет их расшифровать.",
        ),
        (
            "Перезапись, версионирование и квота.",
            "Обновляйте координаты после перезаписи или удаления вместо вечного кэширования. Поскольку хранение в Autonomi бессрочно и оплачивается при фиксации, удаление или перезапись уже зафиксированной в сети версии объекта не возвращает квоту. Однако: (1) удаление или перезапись ещё не зафиксированного объекта в локальном буфере — включая частые перезаписи, объединяемые на месте при версионировании бакета `EconomicCoalesced` по умолчанию (включите `StrictS3` через `x-s3nomi-versioning-mode: strict` в `PutBucketVersioning`, если нужно сохранять каждую промежуточную незафиксированную запись), — полностью возвращает незафиксированную квоту; (2) загрузка изменённого объекта, чьи конвергентные 4 MiB-фрагменты уже есть в сети (`AlreadyStored`), автоматически возвращает долю дедуплицированных байтов в вашу месячную и годовую квоту при фиксации; и (3) серверное копирование зафиксированного объекта через `CopyObject` клонирует его зашифрованный DataMap без повторной загрузки полезных байтов, списывая только порог метаданных аварийного восстановления 32 KiB (вместо 16 KiB для пакетного объекта или 12 MiB для изолированной синхронной загрузки).",
        ),
        (
            "Проверяйте всё, что скачиваете.",
            "Сравнивайте длину полученного среза с `file-length` и, если вы сохранили контрольную сумму или тег AEAD вместе с данными, проверяйте их при расшифровке.",
        ),
        (
            "Продолжайте использовать шлюз для записи.",
            "Внесетевой доступ предназначен для чтения. Загрузка, удаление, версионирование, учёт квоты и индекс по-прежнему работают через ваш S3-эндпоинт.",
        ),
    ],

    security_h2: "Безопасность",
    security_datamap_body: "Относитесь к DataMap как к секретному мандату доступа. Любой, кто им обладает, может найти и скачать сохранённые фрагменты, поэтому не записывайте его в логи, не помещайте в URL и не передавайте недоверенным лицам. Ваши данные шифруются вашими ключами до загрузки, поэтому утечка одного лишь DataMap не раскрывает открытый текст, но его всё равно нужно хранить в тайне.",
    security_pq_dr_body: "Гибридное постквантовое аварийное восстановление: фиксации метаданных аварийного восстановления шлюза используют гибридные постквантовые запечатанные контейнеры `X25519 + ML-KEM-768` (`FIPS 203`), привязанные к Autonomi `Pointer` с подписью `ML-DSA-65` (`FIPS 204`), 32-байтный ключ расшифровки которых хранится на 100% офлайн для защиты от атак «перехвати сейчас — расшифруй потом» (HNDL).",
    security_grover_body: "Постквантовое шифрование в CLI и граница Гровера для парольных фраз: для внешних загрузок через S3 CLI/SDK предпочитайте гибридный постквантовый `age-keygen -pq` (`age1pq1...`, например `age -r age1pq1... -o backup.tar.enc backup.tar`) или 256-битные ключи AEAD. По квантовому алгоритму поиска Гровера (`2^(n/2)`) 256-битные ключи (`ChaCha20-Poly1305`, 256-битный беспарольный `Vault Key` / Набор восстановления BIP-39 из 24 слов и получатели `age1pq1...`) сохраняют 128-битную постквантовую стойкость, тогда как парольные фразы в режиме Мастер-парольной фразы или `age -p` должны нести ≥ 256 бит энтропии (≥ 20 случайных слов Diceware/EFF) для эквивалентной постквантовой защиты от HNDL.",
    security_ext_boundaries: [
        "Внешняя граница 1 — подписи публичных сертификатов WebPKI ACME X.509: публичные браузерные УЦ подписывают листовые TLS-сертификаты классическими алгоритмами `ECDSA`/`RSA`, даже при том что обмен ключами TLS 1.3 использует гибридную прямую секретность `X25519MLKEM768` против пассивного перехвата HNDL.",
        "Внешняя граница 2 — подписи EVM-кошелька оплаты/газа `secp256k1` в сети Arbitrum One: используются исключительно горячим кошельком шлюза для оплаты сетевых комиссий хранения Autonomi — никогда не хранят и не шифруют данные клиентов.",
        "Внешняя граница 3 — выбор алгоритма при клиентском шифровании (BYO-CSE) через CLI: внешние пользователи S3 CLI/SDK, выбирающие классический `X25519`-вариант `age1...`, классический PGP или слабые парольные фразы вместо `age-keygen -pq` (`age1pq1...`) или 256-битных ключей AEAD, сохраняют для таких объектов классический уровень стойкости.",
    ],
    questions_before_email: "Есть вопросы или неясности? Напишите на ",
    questions_mid_terms: " или посмотрите контакты на ",
    terms_link_label: "странице Условий",
    questions_after_terms: ".",
    cta_get_endpoint: "Получить эндпоинт",
};

const HI: DocsCopy = DocsCopy {
    meta_title: "डेवलपर दस्तावेज़: आउट-ऑफ़-बैंड रीड्स — S3nomi",
    meta_description: "S3nomi आउट-ऑफ़-बैंड Autonomi 4-निर्देशांक DataMap रीड्स, सिंक्रोनस PutObject हेडर, S3S\\x01 शेयर कैप्सूल, शून्य-ईमेल खाता सूचनाओं और पेजिनेटेड/NDJSON बकेट मैनिफ़ेस्ट के लिए डेवलपर गाइड।",
    eyebrow: "S3 एंडपॉइंट डेवलपर्स के लिए",
    h1: "आउट-ऑफ़-बैंड रीड्स",
    lead: "S3nomi गेटवे आपको ठीक-ठीक बता सकता है कि Autonomi नेटवर्क पर कोई ऑब्जेक्ट कहाँ स्थित है। हर बाइट को गेटवे के ज़रिए वापस स्ट्रीम करने के बजाय सीधे नेटवर्क से डेटा लाने के लिए इसका उपयोग करें।",
    early_access_before_link: "ये इंटरफ़ेस अर्ली-एक्सेस सेवा का हिस्सा हैं और बदल सकते हैं। अपने एकीकरण को उसी व्यवहार पर पिन करें जिसका आप परीक्षण करते हैं। इसके बजाय क्या आप हमारा उपयोग के लिए तैयार डेस्कटॉप, मोबाइल या ब्राउज़र क्लाइंट ढूँढ रहे हैं? ",
    download_link_label: "S3nomi ऐप डाउनलोड करें या वेब वॉल्ट खोलें",
    early_access_after_link: "।",

    toc_nav_aria: "इस पृष्ठ पर",
    toc_why: "आउट-ऑफ़-बैंड क्यों पढ़ें?",
    toc_coords: "चार निर्देशांक",
    toc_sources: "इन्हें कहाँ से प्राप्त करें",
    toc_read: "ऑब्जेक्ट पढ़ना",
    toc_shares: "शून्य-ईग्रेस शेयर कैप्सूल और खाता सूचनाएँ",
    toc_notes: "ध्यान देने योग्य बातें",
    toc_security: "सुरक्षा",

    why_h2: "आउट-ऑफ़-बैंड क्यों पढ़ें?",
    why_body: "सामान्य `GetObject` गेटवे से होकर जाता है, जो सीधे Autonomi से पूर्ण ऑब्जेक्ट स्ट्रीम करता है या समवर्ती `Range`, `?partNumber=` और बैच-घटक रीड्स को सिंगलफ़्लाइट कैश के ज़रिए समेकित करता है। यह सरल है, लेकिन डाउनलोड बैंडविड्थ के लिए गेटवे को अवरोध बना देता है। यदि आप लिखते समय किसी ऑब्जेक्ट के निर्देशांक सहेज लेते हैं, तो आपके अपने वर्कर, एज नोड या उपयोगकर्ता डिवाइस इसे सीधे नेटवर्क से प्राप्त कर सकते हैं और गेटवे का उपयोग उसी काम के लिए कर सकते हैं जिसमें वह सर्वश्रेष्ठ है: लेखन, वर्ज़निंग, लिस्टिंग और Fjall इंडेक्स।",

    coords_h2: "चार निर्देशांक",
    table_caption: "ऑब्जेक्ट निर्देशांक फ़ील्ड",
    th_field: "फ़ील्ड",
    th_meaning: "अर्थ",
    coord_datamap_desc: "संग्रहीत कंटेनर के लिए Autonomi DataMap (`self_encryption::DataMap`, जिसे `ant_core::data::DataMap` के रूप में पुनः निर्यात किया गया है): वह पॉइंटर जो क्लाइंट को चंक्स खोजने और लाने देता है। HTTP हेडर में इसके आगे `autonomi://` और फिर JSON होता है। मैनिफ़ेस्ट में यह सामान्य JSON होता है (पार्स किए गए `datamap_json` के साथ)।",
    coord_batch_offset_desc: "उस कंटेनर के भीतर आपके ऑब्जेक्ट का बाइट ऑफ़सेट। एसिंक मोड में छोटी फ़ाइलें (≤ 18 MB) ~18 MiB कंटेनरों में एक साथ बैच की जाती हैं, इसलिए यह अक्सर शून्येतर होता है। स्टैंडअलोन ऑब्जेक्ट के लिए यह `0` होता है।",
    coord_file_length_desc: "बाइट्स में आपके ऑब्जेक्ट की लंबाई। आपका ऑब्जेक्ट डाउनलोड किए गए कंटेनर का `[batch-offset, batch-offset + file-length)` स्लाइस होता है।",
    coord_standalone_desc: "बूलियन आइसोलेशन मार्कर (`true` या `false`)। जब किसी ऑब्जेक्ट को `x-s3nomi-standalone: true` (या `x-amz-meta-s3nomi-standalone: true`, जिस पर 12 MiB स्टैंडअलोन न्यूनतम बिल योग्य कोटा फ़्लोर लागू होता है) के माध्यम से उसके अपने अलग 1-ऑब्जेक्ट Autonomi कंटेनर में अपलोड किया जाता है, तो यह `true` सेट होता है ताकि उसका DataMap साझा करने से साझा ~18 MiB बैच कंटेनर में अन्य सहोदर ऑब्जेक्ट कभी उजागर न हों (बहु-ऑब्जेक्ट बैच कंटेनरों के लिए `false`)।",

    sources_h2: "इन्हें कहाँ से प्राप्त करें",
    s1_h3: "1. लिखते समय: सिंक्रोनस PutObject, CopyObject, या CompleteMultipartUpload",
    s1_body: "`PutObject`, `CopyObject`, या `CompleteMultipartUpload` के साथ `x-s3nomi-sync: true` हेडर (या S3 `Metadata` के ज़रिए `x-amz-meta-s3nomi-sync: true`, या क्वेरी पैरामीटर `?sync=true`) भेजें। तब गेटवे ऑब्जेक्ट के नेटवर्क पर कमिट होने तक प्रतीक्षा करता है और प्रतिक्रिया में `x-amz-meta-datamap`, `x-amz-meta-batch-offset`, `x-amz-meta-file-length`, और `x-amz-meta-standalone` के रूप में निर्देशांक लौटाता है। सर्वर-साइड प्रतीक्षा डिफ़ॉल्ट रूप से 240 सेकंड तक सीमित है (`--sync-timeout-secs 240`; जिसे प्रति अनुरोध `x-s3nomi-sync-timeout-secs` / `x-s3nomi-sync-timeout-ms` या `?sync_timeout_secs=` से सीमित किया जा सकता है, इसलिए अपने HTTP क्लाइंट सॉकेट रीड टाइमआउट को ≥ 300s पर सेट करें)। प्रतीक्षा समाप्त होने पर आपको `408 RequestTimeout` त्रुटि मिलती है: डिफ़ॉल्ट रूप से ऑब्जेक्ट पृष्ठभूमि में कमिट पूरा करने के लिए स्पूल कतार में रहता है (`x-s3nomi-idempotency-key` पास करें ताकि पुनः प्रयास दोहरे कोटा शुल्क के बिना जुड़ जाएँ, या टाइमआउट पर अनारंभ अपलोड वापस लेने के लिए `x-s3nomi-sync-cancel-on-timeout: true` पास करें)। स्टैंडअलोन सिंक्रोनस अपलोड और स्पष्ट `x-s3nomi-standalone: true` अपलोड ~18 MiB कंटेनर बैचर को बायपास करते हैं और उन पर 12 MiB न्यूनतम बिल योग्य कोटा फ़्लोर लागू होता है; पहले से कमिट किए गए ऑब्जेक्ट का सिंक्रोनस `CopyObject` अभी भी केवल 32 KiB मेटाडेटा फ़्लोर पर ज़ीरो-कॉपी DataMap क्लोनिंग का उपयोग करता है।",
    code_sync_put_aria: "Python उदाहरण: सिंक्रोनस PutObject",
    s2_h3: "2. प्रति ऑब्जेक्ट: HeadObject और GetObject",
    s2_body: "ऑब्जेक्ट संस्करण कमिट हो जाने के बाद `HeadObject` और `GetObject` (जिसमें `?versionId=` वाली वर्ज़न क्वेरी भी शामिल हैं) दोनों वही चार मान `x-amz-meta-*` हेडर के रूप में लौटाते हैं (`datamap`, `batch-offset`, `file-length`, और `standalone`)। उससे पहले, जब यह अभी भी स्थानीय रूप से स्पूल में कतारबद्ध होता है, तो आपको `batch-offset` और `file-length` मिलते हैं पर `datamap` नहीं। अनुपस्थित `datamap` को \"अभी कमिट नहीं हुआ\" मानें और पुनः प्रयास करें।",
    code_head_aria: "AWS CLI उदाहरण: head-object",
    s3_h3: "3. थोक में: मैनिफ़ेस्ट API",
    s3_intro: "`GET /_s3nomi/manifest/{bucket}` (या `GET /s3nomi/manifest/{bucket}`, जिसमें `HEAD` भी समर्थित है) बकेट में कमिट किए गए ऑब्जेक्ट लौटाता है, जिन्हें वैकल्पिक रूप से `?prefix=` से फ़िल्टर और `?versions=true` के साथ सभी कमिट किए गए संस्करणों तक विस्तारित किया जा सकता है।",
    s3_pagination_body: "पेजिनेशन `?limit=1..=10000` (डिफ़ॉल्ट 1,000 ऑब्जेक्ट प्रति पृष्ठ) और अपारदर्शी निरंतरता कर्सर `?cursor=sn1:...` द्वारा सीमित होता है, तथा `x-s3nomi-has-more: true|false` और `x-s3nomi-next-cursor: sn1:...` हेडर लौटाता है। बड़े बकेट के लिए, प्रति पंक्ति एक JSON ऑब्जेक्ट स्ट्रीम करने हेतु `?format=ndjson` पास करें (`x-s3nomi-stream: ndjson`, `Content-Type: application/x-ndjson`)। चूँकि स्ट्रीमिंग शुरू होने से पहले ही HTTP `200 OK` हेडर कमिट हो जाते हैं, इसलिए किसी स्ट्रीम को पूर्ण मानने से पहले हमेशा प्रत्येक पंक्ति और किसी भी अंतिम सेंटिनल में `s3nomi:stream-error` (`{\"s3nomi:stream-error\": \"...\"}`) की जाँच करें। केवल आपके अपने खाते से संबंधित कमिट किए गए ऑब्जेक्ट ही लौटाए जाते हैं।",
    s3_auth_lead: "निम्न में से ठीक किसी एक विधि से प्रमाणीकरण करें:",
    s3_sigv4_bullet: "AWS SigV4: `Authorization: AWS4-HMAC-SHA256 ...` हेडर में (15 मिनट के भीतर `host` और `x-amz-date` या `date` तथा किसी भी `x-amz-*` हेडर पर खाली-बॉडी SHA-256 या `UNSIGNED-PAYLOAD` के साथ हस्ताक्षर करते हुए) या प्री-साइन की गई क्वेरी स्ट्रिंग के रूप में (`X-Amz-Algorithm=AWS4-HMAC-SHA256`, `X-Amz-Credential`, `X-Amz-Date`, `1..=604800` में `X-Amz-Expires`, `X-Amz-SignedHeaders`, और `X-Amz-Signature`)। ठीक उसी पथ पर हस्ताक्षर करें जिसका आप अनुरोध करते हैं (`/_s3nomi/manifest/{bucket}` या `/s3nomi/manifest/{bucket}`—दोनों पथों के बीच क्रॉस-रूट हस्ताक्षर रीप्ले `403 Forbidden` के साथ अस्वीकार किया जाता है)।",
    s3_and_headers_join: " और ",
    s3_headers_suffix: " हेडर",
    s3_mutual_excl_and_loopback_403_fine: "एक ही अनुरोध में एकाधिक प्रमाणीकरण तंत्र न मिलाएँ: गेटवे उन अनुरोधों को `401 Unauthorized (Multiple authentication mechanisms are not allowed)` के साथ अस्वीकार करता है जो SigV4 हेडर/प्री-साइन पैरामीटर को `x-api-key`, `x-access-key`, `Bearer`, या क्वेरी क्रेडेंशियल के साथ मिलाते हैं (या डुप्लिकेट `Authorization` हेडर भेजते हैं)—यह एक सामान्य समस्या है जब कोई S3 SDK या CLI हेल्पर स्वतः SigV4 जोड़ देता है। गैर-लूपबैक या प्रॉक्सी-फ़ॉरवर्डेड (`X-Forwarded-For` / `X-Real-IP`) `?access_key=&secret_key=` क्वेरी-पैरामीटर क्रेडेंशियल `403 Forbidden` के साथ अस्वीकार किए जाते हैं ताकि गुप्त कुंजियाँ कभी बाहरी URL, रिवर्स-प्रॉक्सी लॉग या ब्राउज़र इतिहास में लीक न हों (केवल प्रत्यक्ष अन-फ़ॉरवर्डेड लूपबैक `127.0.0.1` / `[::1]` डेवलपर कॉल पर सख़्ती से अनुमत)।",
    code_manifest_aria: "curl उदाहरण: मैनिफ़ेस्ट सूची",
    s3_item_fields_body: "प्रत्येक आइटम में `key`, `size`, `etag` (64-अक्षर लोअरकेस हेक्स BLAKE3 डाइजेस्ट, या मल्टीपार्ट ऑब्जेक्ट के लिए `<blake3>-<parts>`), `datamap`, `datamap_json`, `batch_offset`, `file_length`, `standalone`, और RFC 3339 UTC `created_at` (साथ ही `?versions=true` सेट होने पर `version_id` और `is_latest`; जब उसी कुंजी के लिए कोई नया अनकमिटेड लेख अभी भी स्थानीय स्पूल में बफ़र हो, तो `is_latest` का मान `false` होता है) शामिल होते हैं। जब `file_length` रिकॉर्ड न हो, तो मैनिफ़ेस्ट `size` पर वापस आ जाता है।",
    s3_egress_and_64mib_rescue_body: "सामान्य मैनिफ़ेस्ट प्रतिक्रियाएँ आपके 10x वार्षिक गेटवे HTTP ईग्रेस भत्ते (`1,000 GiB/year`) में गिनी जाती हैं। हालाँकि, यदि 10x `GetObject` ईग्रेस समाप्त भी हो जाए, तब भी सक्रिय खातों के पास `GET /_s3nomi/manifest/{bucket}` पर सुरक्षित 64 MiB/माह संप्रभु मैनिफ़ेस्ट रेस्क्यू रिज़र्व बना रहता है। स्वाभाविक रूप से समाप्त हुए खाते (`LapsedNaturalExpiry`—`PaymentRevoked` चार्जबैक/रिफ़ंड या `SuspendedAbuse` समाप्ति के विपरीत, जो सभी एंडपॉइंट अवरुद्ध करते हैं) भी सीमित 64 MiB रीड-ओनली मैनिफ़ेस्ट निर्यात पहुँच बनाए रखते हैं ताकि आप शून्य गेटवे ईग्रेस पर सीधे Autonomi से फ़ाइलें पुनर्प्राप्त कर सकें।",

    read_h2: "ऑब्जेक्ट पढ़ना",
    read_steps: [
        "DataMap को `ant_core::data::DataMap` में पार्स करें (यदि यह HTTP हेडर से आया हो तो `autonomi://` उपसर्ग हटाएँ)।",
        "`bundled_bootstrap_seeds()` के साथ रीड-ओनली Autonomi क्लाइंट (crates.io पर `ant-core = \"0.14.0\"`) कनेक्ट करें और कंटेनर डाउनलोड करें।",
        "`batch-offset` और `file-length` को `usize::try_from` + `checked_add` से बदलें (कभी भी कच्चे `as usize` कास्ट या बिना जाँच के `+` का उपयोग न करें, जो 32-बिट/WASM लक्ष्यों पर ट्रंकेट या ओवरफ़्लो हो सकते हैं) और `container.get(start..end)` स्लाइस करें।",
        "परिणाम को अपनी स्वयं की कुंजी से डिक्रिप्ट करें।",
    ],
    read_range_body: "किसी बड़े स्टैंडअलोन ऑब्जेक्ट या कंटेनर के भीतर बाइट रेंज के लिए, `batch-offset` पर `checked_add` से रेंज ऑफ़सेट सत्यापित करें और या तो कैश किए गए कंटेनर को स्लाइस करें या केवल ओवरलैप होने वाले 4 MiB चंक रिकॉर्ड लाने के लिए `client.data_download_range(&map, range_start, range_len).await?` कॉल करें (हमेशा `bytes.len() == range_len` जाँचें, क्योंकि `data_download_range` कंटेनर के अंत पर क्लैंप कर देता है)।",
    code_read_aria: "Rust उदाहरण: नेटवर्क से ऑब्जेक्ट पढ़ना",

    shares_h2: "शून्य-ईग्रेस शेयर कैप्सूल और खाता सूचनाएँ",
    shares_standalone_and_s3s_body: "स्टैंडअलोन 1-ऑब्जेक्ट आइसोलेशन (`x-s3nomi-standalone: true`): चूँकि एक Autonomi DataMap अपने कंटेनर के प्रत्येक बाइट तक पहुँच प्रदान करता है, इसलिए कभी भी बहु-ऑब्जेक्ट बैच कंटेनर (`standalone: false`) से DataMap साझा न करें। साझा करने योग्य ऑब्जेक्ट को `x-s3nomi-standalone: true` (या `x-amz-meta-s3nomi-standalone: true`, जिस पर 12 MiB स्टैंडअलोन न्यूनतम बिल योग्य कोटा फ़्लोर लागू होता है) के साथ अपलोड करें ताकि गेटवे ऑब्जेक्ट को एक समर्पित 1-ऑब्जेक्ट कंटेनर (`batch-offset: 0`, `standalone: true`) में अलग रखे। ऑब्जेक्ट-अंध क्षमता-प्रमाणित `S3S\\x01` शेयर कैप्सूल (`/_s3nomi/shares`): स्टैंडअलोन DataMap और डिक्रिप्शन सामग्री को क्लाइंट-एन्क्रिप्टेड `S3S\\x01` कैप्सूल के भीतर लपेटें और इसे `POST /_s3nomi/shares` के ज़रिए प्रकाशित करें, जो `{ capsule_id_token_b64, revoke_verifier_b64, capsule_b64, ttl_secs, max_opens }` स्वीकार करता है और सर्वर पर शून्य `bucket` या `key` सहेजता है (`0` `share_id -> (bucket, key)` मैपिंग; प्रत्येक रिकॉर्ड में केवल एक निश्चित-आकार `1,200`-बाइट `sealed_issuer_box` एम्बेड होता है जो वैधानिक `HTTP 451` टेकडाउन के लिए `s3nomi LLC` की `100%` ऑफ़लाइन कोल्ड कुंजी पर `X25519 + ML-KEM-768` `seal_box_hybrid_pq` के ज़रिए एन्क्रिप्टेड होता है)। `POST /_s3nomi/shares/status` से बैच क्षमता स्थिति जाँचें और क्षमता हेडर `X-S3nomi-Share-Revoke-Token` के साथ `DELETE /_s3nomi/shares/{share_id}` द्वारा कैप्सूल रद्द करें। शेयर लिंक समर्पित eTLD+1 शेयर-ड्रॉप डोमेन `https://s3nomi.link/s/<share_id>#<capsule_key>` पर होस्ट किए जाते हैं (जो विशेष रूप से Flutter-रहित `s3nomi_oob_wasm` WebRTC Direct व्यूअर और बिना प्रमाणीकरण एकल-कैप्सूल `GET /_s3nomi/shares/{share_id}` परोसता है, जबकि Web Vault और `s3nomi.net` को तृतीय-पक्ष URL ब्लॉकलिस्ट से अलग रखने के लिए `app.s3nomi.net` पर `/s/*` अक्षम है), और `#<capsule_key>` सख़्ती से URL फ़्रैगमेंट में रहता है तथा कभी गेटवे तक नहीं पहुँचता। वैधानिक DMCA `17 U.S.C. § 512(c)` टेकडाउन के बाद अक्षम किए गए शेयर लिंक `HTTP 451 Unavailable For Legal Reasons` लौटाते हैं।",
    shares_notices_before_link: "शून्य-ईमेल सूचना खोज (`x-s3nomi-pending-notices` और `/_s3nomi/notices`): शून्य-ईमेल खातों में फ़ाइल पर कोई ईमेल पता नहीं होता, इसलिए गेटवे इन-बैंड `x-s3nomi-pending-notices` प्रतिक्रिया हेडर के माध्यम से लंबित बिलिंग, समाप्ति और वैधानिक सूचनाओं का संकेत देता है तथा प्रमाणित `GET /_s3nomi/notices` पर पूर्ण सूचना पेलोड प्रदान करता है (जिसे आप संवादात्मक रूप से यहाँ भी देख सकते हैं: ",
    shares_manage_account_label: "/pricing#manage-account",
    shares_notices_after_link: ")।",
    shares_opsec_body: "CLI उपभोग और Tor / VPN P2P OpSec: शून्य गेटवे ईग्रेस पर `s3nomi-cli open-share 'https://s3nomi.link/s/<share_id>#<capsule_key>' -o <output>`, `s3nomi_app`, या `s3nomi.link` पर समर्पित `s3nomi_oob_wasm` व्यूअर के ज़रिए आउट-ऑफ़-बैंड शेयर लिंक खोलें (`app.s3nomi.net` पर `/s/*` अक्षम है)। जब भी नेटवर्क-लेयर IP गुमनामी आवश्यक हो, तो `s3nomi.link` पर `/_s3nomi/shares/{share_id}` / `/s/<share_id>` HTTPS कैप्सूल फ़ेच और प्रत्यक्ष Autonomi P2P रीड्स (`QUIC` / `WebRTC Direct`) दोनों को Tor या विश्वसनीय नो-लॉग VPN के ज़रिए रूट करें ताकि पीयर नोड और गेटवे आपका IP पता न देख सकें।",
    code_shares_aria: "curl और CLI उदाहरण: स्टैंडअलोन शेयर कैप्सूल और खाता सूचनाएँ",

    notes_h2: "ध्यान देने योग्य बातें",
    gotchas: [
        (
            "पाथ-स्टाइल व वर्चुअल-होस्टेड S3 एड्रेसिंग और अपारदर्शी CSPRNG बकेट नाम।",
            "S3nomi का गेटवे (`https://s3.s3nomi.net`, क्षेत्र `us-east-1`) पाथ-स्टाइल (`https://s3.s3nomi.net/{bucket}/{key}`) और वर्चुअल-होस्टेड-स्टाइल (`https://{bucket}.s3.s3nomi.net/{key}`) दोनों S3 URL का समर्थन करता है। बाहरी S3 CLI और SDK डिफ़ॉल्ट रूप से वर्चुअल-होस्टेड `{bucket}.s3.s3nomi.net` एड्रेसिंग का उपयोग करते हैं और `https://s3.s3nomi.net` के विरुद्ध TLS होस्टनाम त्रुटि का सामना करते हैं, इसलिए पहले ही पाथ-स्टाइल कॉन्फ़िगर करें: `aws configure set default.s3.addressing_style path` (`aws-cli` v2), `s3={\"addressing_style\": \"path\"}` (`boto3`), `force_path_style = true` (`rclone`), `-o s3.bucket-lookup=path` (`restic`), `.force_path_style(true)` (Rust `aws-sdk-s3`), `forcePathStyle: true` (JS `@aws-sdk/client-s3`), या `UsePathStyle = true` (Go `aws-sdk-go-v2`); जबकि `s3nomi_app` और `s3nomi-cli` डिफ़ॉल्ट रूप से मूल रूप में पाथ-स्टाइल का उपयोग करते हैं। बकेट नाम सभी टेनेंट में वैश्विक रूप से अद्वितीय होते हैं और डिफ़ॉल्ट रूप से अपारदर्शी CSPRNG पहचानकर्ता होते हैं: `my-bucket` जैसे सामान्य नामों के बजाय अपने आवंटित बकेट (`$S3NOMI_BUCKET`, `sn-<16-char-base32>`, जैसे `sn-a7k9m2p4q8r3t5v2`) का उपयोग करें (किसी अन्य टेनेंट के बकेट में लिखना `403 AccessDenied` के साथ विफल होता है, और अनबने बकेट पर `PutBucketVersioning` कॉल करने पर `404 NoSuchBucket` मिलता है)।",
        ),
        (
            "आप पूरा कंटेनर डाउनलोड करते हैं (जब तक कि रेंज्ड चंक रीड्स का उपयोग न करें)।",
            "एसिंक्रोनस मोड में, ≤ 18 MB के ऑब्जेक्ट अस्थिर RAM `tmpfs` (`/run/s3nomi-fastspool`) में स्टेज होते हैं और आकार व दबाव के अनुसार स्केल की गई ड्वेल नीति के तहत ~18 MiB कंटेनरों में बैच किए जाते हैं (≥ 18 MiB या ≥ 500 आइटम पर `0s` तत्काल फ़्लश, 4–18 MiB पर `60s`, और 4 MiB से नीचे `15m–6h`)। DataMap आपके स्लाइस को नहीं बल्कि पूरे कंटेनर को संदर्भित करता है, इसलिए यदि आप एक ही `datamap` साझा करने वाले कई ऑब्जेक्ट पढ़ते हैं तो डाउनलोड किए गए कंटेनरों को मेमोरी या डिस्क पर कैश करें।",
        ),
        (
            "सिफ़रटेक्स्ट अंदर, सिफ़रटेक्स्ट बाहर — साथ ही क्लाइंट-साइड SIV फ़ाइल नाम गोपनीयता।",
            "आप जो वापस लाते हैं वह ठीक वही है जो आपने अपलोड किया था: क्लाइंट-साइड पर पहले से एन्क्रिप्टेड (और पूर्ण-स्ट्रीम स्लाइडिंग-विंडो Q32.32 शैनन एन्ट्रॉपी और `150+` / `151`-नोड फ़ॉर्मेट निरीक्षण द्वारा प्रत्येक `64 KiB` ब्लॉक पर सत्यापित)। `s3nomi_app` और साझा-कोर `s3nomi-cli` (`open-share`, `audit-web`) दोनों शून्य GUI/CLI पथ टकराव के साथ प्रीफ़िक्स-संरक्षण SIV पथ एन्क्रिप्शन से फ़ाइल नाम एन्क्रिप्ट करते हैं। तृतीय-पक्ष S3 टूल के लिए `rclone crypt` (`filename_encryption = standard` EME) और वैकल्पिक `--require-opaque-keys` जोड़ें ताकि संवेदनशील फ़ाइल नाम अपारदर्शी रहें। अपनी कुंजियाँ सुरक्षित रखें, क्योंकि कोई और इसे डिक्रिप्ट नहीं कर सकता।",
        ),
        (
            "ओवरराइट, वर्ज़निंग और कोटा।",
            "ओवरराइट या डिलीट के बाद निर्देशांक हमेशा के लिए कैश करने के बजाय उन्हें रीफ़्रेश करें। चूँकि Autonomi स्टोरेज स्थायी है और कमिट समय पर इसका भुगतान होता है, इसलिए नेटवर्क पर पहले से कमिट हो चुके ऑब्जेक्ट संस्करण को हटाने या ओवरराइट करने से स्टोरेज कोटा वापस नहीं मिलता। हालाँकि: (1) स्थानीय स्पूल में अभी भी मौजूद अनकमिटेड ऑब्जेक्ट को हटाना या ओवरराइट करना—जिसमें डिफ़ॉल्ट `EconomicCoalesced` बकेट वर्ज़निंग के तहत जगह पर समाहित होने वाले त्वरित ओवरराइट शामिल हैं (यदि आप हर मध्यवर्ती अनकमिटेड लेख को सुरक्षित रखना चाहते हैं तो `PutBucketVersioning` पर `x-s3nomi-versioning-mode: strict` के ज़रिए `StrictS3` चुनें)—अनकमिटेड कोटा को पूरा वापस कर देता है; (2) ऐसा संशोधित ऑब्जेक्ट अपलोड करना जिसके अभिसारी 4 MiB चंक्स पहले से नेटवर्क पर मौजूद हैं (`AlreadyStored`), कमिट होने पर डिडुप्लिकेटेड बाइट अंश को स्वतः आपके मासिक और वार्षिक कोटा में वापस जोड़ देता है; और (3) सर्वर-साइड `CopyObject` के ज़रिए कमिटेड ऑब्जेक्ट की प्रतिलिपि बनाना पेलोड बाइट्स को फिर से अपलोड किए बिना उसके एन्क्रिप्टेड DataMap को क्लोन कर देता है, जिस पर केवल 32 KiB मेटाडेटा आपदा-पुनर्प्राप्ति फ़्लोर लगता है (16 KiB बैच्ड ऑब्जेक्ट फ़्लोर या 12 MiB स्टैंडअलोन सिंक फ़्लोर की तुलना में)।",
        ),
        (
            "जो प्राप्त करें उसे सत्यापित करें।",
            "स्लाइस की गई लंबाई की तुलना `file-length` से करें और यदि आपने अपने डेटा के साथ कोई चेकसम या AEAD टैग सहेजा है, तो डिक्रिप्शन के दौरान उसे सत्यापित करें।",
        ),
        (
            "लेखन के लिए गेटवे का उपयोग जारी रखें।",
            "आउट-ऑफ़-बैंड पहुँच केवल पढ़ने के लिए है। अपलोड, डिलीट, वर्ज़निंग, कोटा और इंडेक्स सभी अभी भी आपके S3 एंडपॉइंट के माध्यम से ही जाते हैं।",
        ),
    ],

    security_h2: "सुरक्षा",
    security_datamap_body: "DataMap को एक गुप्त क्षमता (secret capability) मानें। इसे रखने वाला कोई भी व्यक्ति संग्रहीत चंक्स को खोज और डाउनलोड कर सकता है, इसलिए इसे लॉग न करें, URL में न रखें या अविश्वसनीय पक्षों को न भेजें। अपलोड से पहले आपका पेलोड आपकी अपनी कुंजियों से एन्क्रिप्ट होता है, इसलिए अकेले लीक हुआ DataMap सादा पाठ उजागर नहीं करता, फिर भी आपको इसे निजी रखना चाहिए।",
    security_pq_dr_body: "हाइब्रिड पोस्ट-क्वांटम आपदा पुनर्प्राप्ति: गेटवे आपदा-पुनर्प्राप्ति मेटाडेटा कमिट्स हाइब्रिड पोस्ट-क्वांटम `X25519 + ML-KEM-768` (`FIPS 203`) सील्ड बॉक्स का उपयोग करते हैं जो `ML-DSA-65` (`FIPS 204`)-हस्ताक्षरित Autonomi `Pointer` से एंकर होते हैं, जिनका 32-बाइट रिकवरी डिक्रिप्शन सीड हार्वेस्ट-नाउ, डिक्रिप्ट-लेटर (HNDL) विरोधियों के विरुद्ध 100% ऑफ़लाइन रखा जाता है।",
    security_grover_body: "पोस्ट-क्वांटम CLI एन्क्रिप्शन और ग्रोवर पासफ़्रेज़ सीमा: बाहरी S3 CLI/SDK अपलोड के लिए हाइब्रिड पोस्ट-क्वांटम `age-keygen -pq` (`age1pq1...`, जैसे `age -r age1pq1... -o backup.tar.enc backup.tar`) या 256-बिट AEAD कुंजियों को प्राथमिकता दें। ग्रोवर के क्वांटम खोज एल्गोरिथ्म (`2^(n/2)`) के अंतर्गत, 256-बिट कुंजियाँ (`ChaCha20-Poly1305`, 256-बिट पासवर्ड-रहित `Vault Key` / 24-शब्द BIP-39 रिकवरी किट, और `age1pq1...` प्राप्तकर्ता) 128-बिट पोस्ट-क्वांटम सुरक्षा बनाए रखती हैं, जबकि मास्टर पासफ़्रेज़ मोड या `age -p` में प्रयुक्त पासफ़्रेज़ में समतुल्य पोस्ट-क्वांटम HNDL प्रतिरोध के लिए ≥ 256 बिट एन्ट्रॉपी (≥ 20 यादृच्छिक Diceware/EFF शब्द) होनी चाहिए।",
    security_ext_boundaries: [
        "बाहरी सीमा 1 — सार्वजनिक WebPKI ACME X.509 प्रमाणपत्र हस्ताक्षर: सार्वजनिक ब्राउज़र CA क्लासिकल `ECDSA`/`RSA` से TLS लीफ़ प्रमाणपत्रों पर हस्ताक्षर करते हैं, भले ही TLS 1.3 कुंजी विनिमय निष्क्रिय HNDL कैप्चर के विरुद्ध हाइब्रिड `X25519MLKEM768` फ़ॉरवर्ड सीक्रेसी का उपयोग करता हो।",
        "बाहरी सीमा 2 — Arbitrum One `secp256k1` EVM गैस/भुगतान वॉलेट हस्ताक्षर: इनका उपयोग केवल गेटवे के हॉट वॉलेट द्वारा ऑन-चेन Autonomi स्टोरेज शुल्क का भुगतान करने के लिए किया जाता है—ये कभी ग्राहक डेटा नहीं रखते या एन्क्रिप्ट नहीं करते।",
        "बाहरी सीमा 3 — स्वयं-का-क्लाइंट-साइड एन्क्रिप्शन (BYO-CSE) CLI सिफ़र चयन: बाहरी S3 CLI/SDK कॉलर जो `age-keygen -pq` (`age1pq1...`) या 256-बिट AEAD कुंजियों के बजाय केवल-क्लासिकल `X25519` `age1...`, क्लासिकल PGP, या कम-एन्ट्रॉपी पासफ़्रेज़ चुनते हैं, वे उन ऑब्जेक्ट के लिए क्लासिकल सुरक्षा ही बनाए रखते हैं।",
    ],
    questions_before_email: "कोई प्रश्न या कुछ अस्पष्ट है? ईमेल करें ",
    questions_mid_terms: " या संपर्क विवरण देखें ",
    terms_link_label: "नियम पृष्ठ",
    questions_after_terms: " पर।",
    cta_get_endpoint: "एंडपॉइंट प्राप्त करें",
};

pub const fn docs_copy(locale: SiteLocale) -> &'static DocsCopy {
    match locale {
        SiteLocale::En => &EN,
        SiteLocale::Es => &ES,
        SiteLocale::Ar => &AR,
        SiteLocale::Zh => &ZH,
        SiteLocale::Ru => &RU,
        SiteLocale::Hi => &HI,
    }
}

pub fn format_docs_web_vault_boundary(locale: SiteLocale, web_url: &str) -> String {
    match locale {
        SiteLocale::En => format!(
            "Browser Web-Vault origin trust vs. native binary verification: Unlike native `s3nomi_app` and `s3nomi-cli` binaries (verified once offline against 2-of-2 `Ed25519 + ML-DSA-65` `release-manifest.v1.json` + the Autonomi `ML-DSA-65` `Pointer`), the browser Web Vault (`{web_url}`) inherently trusts the live HTTPS web origin on each load—audit it first with `s3nomi-cli audit-web {web_url}` or use verified native binaries."
        ),
        SiteLocale::Es => format!(
            "Confianza en el origen de la Bóveda Web frente a verificación de binarios nativos: A diferencia de los binarios nativos `s3nomi_app` y `s3nomi-cli` (verificados una vez sin conexión frente a `release-manifest.v1.json` `Ed25519 + ML-DSA-65` 2 de 2 + el testigo `Pointer` `ML-DSA-65` de Autonomi), la Bóveda Web del navegador (`{web_url}`) confía inherentemente en el origen web HTTPS activo en cada carga: audítenlo primero con `s3nomi-cli audit-web {web_url}` o usen binarios nativos verificados."
        ),
        SiteLocale::Ar => format!(
            "ثقة أصل خزنة الويب في المتصفح مقابل التحقق من الملفات التنفيذية الأصلية: على عكس الملفات التنفيذية الأصلية `s3nomi_app` و`s3nomi-cli` (التي يُتحقَّق منها مرة واحدة دون اتصال مقابل `release-manifest.v1.json` بتوقيع `Ed25519 + ML-DSA-65` 2 من 2 + شاهد `Pointer` `ML-DSA-65` على Autonomi)، فإن خزنة الويب في المتصفح (`{web_url}`) تثق بطبيعتها في أصل الويب HTTPS الحي عند كل تحميل — دقّقه أولًا عبر `s3nomi-cli audit-web {web_url}` أو استخدم الملفات التنفيذية الأصلية المُتحقَّق منها."
        ),
        SiteLocale::Zh => format!(
            "浏览器 Web 保险库源站信任与原生二进制验证的差异：与原生 `s3nomi_app` 和 `s3nomi-cli` 二进制文件不同（它们只需离线验证一次 2-of-2 `Ed25519 + ML-DSA-65` `release-manifest.v1.json` + Autonomi `ML-DSA-65` `Pointer`），浏览器 Web 保险库（`{web_url}`）在每次加载时固有地信任实时 HTTPS 网页源站——请先使用 `s3nomi-cli audit-web {web_url}` 进行审计，或使用经过验证的原生二进制文件。"
        ),
        SiteLocale::Ru => format!(
            "Доверие к источнику Веб-хранилища в браузере и проверка нативных бинарников: в отличие от нативных бинарных файлов `s3nomi_app` и `s3nomi-cli` (проверяемых один раз офлайн по 2-из-2 `Ed25519 + ML-DSA-65` `release-manifest.v1.json` + свидетелю Autonomi `ML-DSA-65` `Pointer`), браузерное Веб-хранилище (`{web_url}`) при каждой загрузке по своей природе доверяет живому HTTPS-источнику — сначала проведите его аудит командой `s3nomi-cli audit-web {web_url}` или используйте проверенные нативные бинарники."
        ),
        SiteLocale::Hi => format!(
            "ब्राउज़र वेब-वॉल्ट मूल विश्वास बनाम नेटिव बाइनरी सत्यापन: नेटिव `s3nomi_app` और `s3nomi-cli` बाइनरी फ़ाइलों (जिन्हें 2-ऑफ़-2 `Ed25519 + ML-DSA-65` `release-manifest.v1.json` + Autonomi `ML-DSA-65` `Pointer` के विरुद्ध एक बार ऑफ़लाइन सत्यापित किया जाता है) के विपरीत, ब्राउज़र वेब वॉल्ट (`{web_url}`) प्रत्येक लोड पर स्वाभाविक रूप से लाइव HTTPS वेब मूल पर भरोसा करता है—पहले `s3nomi-cli audit-web {web_url}` से इसका ऑडिट करें या सत्यापित नेटिव बाइनरी का उपयोग करें।"
        ),
    }
}
