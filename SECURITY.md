# S3nomi Site (`s3nomi_site`) — Cryptographic & Web Security Architecture

Authoritative security reference for **`s3nomi_site`** (`https://s3nomi.net`), covering privilege separation, per-request 128-bit nonce Content-Security-Policy (CSP), strict same-origin CSRF & scoped Web-Vault CORS, client-only 256-bit WebAssembly Vault Key (`vk`) generation, the anti-honeypot **`12-Character SLOT4-SAS4-PIN4` `X-Wing` (`X25519 + ML-KEM-768`) cross-device & Family Guardian (`S3G\x01`) pairing relay (`/api/pair/*`)**, constant-time `Stripe-Signature` HMAC verification, `ssr`-gated `rustls-post-quantum` outbound TLS 1.3 (`X25519MLKEM768`), hourly-rotated keyed-BLAKE3 anti-ARTEX scanner rate limiting, 2-of-2 PQ release attestation, and coordinated vulnerability disclosure.

**Companion Documents:** [THREAT_MODEL.md](THREAT_MODEL.md) | [SPECIFICATION.md](SPECIFICATION.md) | [PRIVACY.md](PRIVACY.md) | [COMPLIANCE.md](COMPLIANCE.md)

---

## 1. Security Philosophy & Privilege Separation

`s3nomi_site` is architected on **"Hope for the Best, Plan for the Worst"**: subscribers get a 1-scan QR or 12-character keyless setup experience, while the server assumes every network hop is passively recorded by a future Cryptographically Relevant Quantum Computer (CRQC), every public endpoint is continuously probed by autonomous red-team scanners, and disk or RAM state could be inspected at any moment.

Strict least-privilege boundaries isolate `s3nomi_site` from the core storage tier:
- **Zero Client Encryption Key or Guardian Custody:** `s3nomi_site` never generates, receives, logs, or stores customer passphrases, 24-word BIP-39 mnemonics, 256-bit Account Vault Keys (`vk`), or `S3G\x01` 2-of-3 Shamir Family Guardian lists/shares.
- **Zero Gateway Master Key Custody:** `s3nomi_site` never holds `S3NOMI_SERVER_KEY` (used by `s3nomi` to seal active API keys at rest) and never holds the `100%` offline 32-byte hybrid-PQ disaster-recovery decryption seed.
- **Zero Payment-Card Custody:** Payment collection runs entirely on Stripe-hosted Checkout and Billing Portal origins (`checkout.stripe.com`, `billing.stripe.com`) under a PCI-DSS v4.0 SAQ-A boundary, with two-layer 30-country EEA exclusion, first-90-day `4`-pack (`+40 GiB`) and `$20` (`2`-pack) prepaid-card top-up blast-radius caps, authenticated `POST /checkout/renew`, and secretless `POST /checkout/topup` isolation from saved `cus_*` profiles.

---

## 2. Outermost Security Headers & Per-Request 128-Bit Nonce CSP

`apply_outer_security_headers` (`src/main.rs`) wraps the entire Axum router **outside** `EndpointRateLimiter::check_ssr_get`, `concurrency_sem(256)`, and `TimeoutLayer(25s)`. Even early-rejected `403`, `408`, `413`, `429`, and `503` responses carry full browser isolation headers:

- **Cross-Origin Isolation & Framing Defense:**
  - `Cross-Origin-Opener-Policy: same-origin`
  - `Cross-Origin-Resource-Policy: same-origin` (overridden to `cross-origin` on `/api/pair/*` and on `OPTIONS` / JSON `POST` / `S3NOMI_WEB_APP_URL`-origin requests to `/account/rotate-key`, with `Access-Control-Allow-Origin` + `Vary: Origin` emitted only when `resolve_matched_pair_cors_origin` matches `SITE_URL` / dev loopback or `S3NOMI_WEB_APP_URL`)
  - `X-Frame-Options: DENY` & CSP `frame-ancestors 'none'`
  - `X-Content-Type-Options: nosniff`
  - `Permissions-Policy: camera=(), microphone=(), geolocation=()`
  - `Strict-Transport-Security: max-age=31536000; includeSubDomains; preload` (in effective production)
- **Sensitive-Route Cache & Referrer Stripping:** All responses under `/welcome*`, `/api*`, `/checkout*`, `/billing-portal*`, `/account*`, and `/stripe/webhook*` emit `Cache-Control: no-store, no-cache, must-revalidate`, `Pragma: no-cache`, `Referrer-Policy: no-referrer`, and `X-Robots-Tag: noindex, nofollow, noarchive, nosnippet`, preventing browser disk/bfcache retention and `cs_...` bearer capability leaks via `Referer`.
- **Per-Request 128-Bit CSPRNG Nonce CSP (`build_csp_header_value`):**
  - Every SSR HTML request mints a fresh 16-byte CSPRNG nonce encoded in base64:
    `default-src 'none'; script-src 'self' 'nonce-{b64}' 'wasm-unsafe-eval'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src <'self'|dev-ws>; manifest-src 'self'; object-src 'none'; media-src 'none'; frame-src 'none'; frame-ancestors 'none'; base-uri 'self'; form-action <route-scoped>`
  - `form-action` is locked to `'self'` on credential-bearing routes (`/welcome*`, `/account*`, `/api*`) and `'self' https://checkout.stripe.com https://billing.stripe.com` on checkout/portal pages. When a valid `STRIPE_PUBLISHABLE_KEY` is configured, non-sensitive public SPA routes allow `js.stripe.com`, `*.js.stripe.com`, `hooks.stripe.com`, and `api.stripe.com` for lazy-loaded Stripe.js `Payment Element` checkouts across client-side `<A>` navigations, while `/welcome*`, `/account/*`, `/api/*`, and standalone zero-JS pages retain strict `frame-src 'none'` with zero `stripe.com` origins (and leaving `/welcome` performs a full HTTP document navigation to wipe WASM memory and refresh CSP).
  - **Standalone Zero-JS Secret Reveal CSP (`ZERO_JS_STANDALONE_CSP`):** Zero-JS HTML responses from `POST /welcome/claim-secret?format=html` and `POST /account/rotate-key?format=html` enforce `"default-src 'none'; script-src 'none'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'none'; object-src 'none'; media-src 'none'; frame-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"`, eliminating script execution completely while sensitive credentials are on screen.

---

## 3. Strict Same-Origin CSRF & Scoped Web-Vault CORS

State-mutating endpoints enforce pre-body origin and Fetch Metadata validation:

1. **Duplicate-Header Smuggling Rejection:** `verify_same_origin_post_ext` rejects duplicate `Origin`, `Sec-Fetch-Site`, and `Referer` headers (plus duplicate `X-S3nomi-Claim` when claim headers are enabled, and disables `Host`-derived `DEV` loopback fallback whenever `Host` is duplicated), while `verify_pair_or_json_rotate_origin` and `verify_pair_lookup_origin` unconditionally reject duplicate `Origin`, `Sec-Fetch-Site`, `Referer`, `Host`, and `X-S3nomi-Claim` headers with `403 Forbidden`.
2. **Strict Same-Origin CSRF (`verify_same_origin_post_ext`):** Enforced on `POST /checkout`, `/checkout/pass`, `/checkout/renew`, `/checkout/claim-ticket` (and `/{es,ar,zh,ru,hi}/checkout/claim-ticket`), `/checkout/topup`, `/billing-portal`, `/account/status`, `/welcome/claim-secret` (and `/{es,ar,zh,ru,hi}/welcome/claim-secret`), `/api/get_welcome_order_view`, and form-encoded `/account/rotate-key`. Requires `Origin` / `Referer` matching `SITE_URL` (`https://s3nomi.net`) and strictly requires `Sec-Fetch-Site: same-origin` whenever `Sec-Fetch-Site` is present (**rejecting** `none`, `same-site`, and `cross-site`). Because browsers serialize `Origin: null` on non-CORS HTML `<form method="post">` navigations from `Referrer-Policy: no-referrer` pages (such as `/checkout*` and `/welcome*`), `Origin: null` is treated as neutral (neither proof nor veto) **only** when exactly one `Sec-Fetch-Site: same-origin` header is present and no `Referer` contradicts it; `Origin: null` without `Sec-Fetch-Site: same-origin` (even if `X-S3nomi-Claim: 1` is set) is unconditionally rejected `403`. CSRF rejections on localized claim-ticket and `/welcome` claim-secret POST paths resolve the error page locale from the request path prefix before falling back to `Referer`.
3. **Dedicated Pairing, JSON Rotation & Preflight Validators (`verify_pair_or_json_rotate_origin`, `verify_pair_lookup_origin`, `pair_cors_preflight`):**
   - `verify_pair_or_json_rotate_origin` (on `POST /api/pair/{init,seal,consume}` and JSON `POST /account/rotate-key`), `verify_pair_lookup_origin` (on `GET /api/pair/lookup`), and `pair_cors_preflight` -> `resolve_matched_pair_cors_origin` (on `OPTIONS` preflights to `/api/pair/*` and `/account/rotate-key`, requiring an explicit `Origin` header matching `SITE_URL` / dev loopback or `S3NOMI_WEB_APP_URL`) allow the browser-hosted `s3nomi_app` Web Vault (`S3NOMI_WEB_APP_URL`, `https://app.s3nomi.net`) and native `s3nomi_app` / `s3nomi-cli` clients to operate without weakening CSRF elsewhere.
   - Accepts `Origin == SITE_URL` (`Sec-Fetch-Site: same-origin` or omitted), exact `Origin == S3NOMI_WEB_APP_URL` (`Sec-Fetch-Site` in `{same-origin, same-site}` or omitted — with `apply_outer_security_headers` emitting `Access-Control-Allow-Origin: https://app.s3nomi.net`, `Vary: Origin`, and `Cross-Origin-Resource-Policy: cross-origin` on actual responses, and `pair_cors_preflight` emitting `Access-Control-Allow-Methods: GET, POST, OPTIONS`, `Access-Control-Allow-Headers: content-type, authorization, cache-control, x-s3nomi-claim`, and `Access-Control-Max-Age: 600` on `OPTIONS` preflight), or `Origin`-less native callers (`verify_pair_or_json_rotate_origin`: `Sec-Fetch-Site: same-origin`, OR valid same-origin `Referer`, OR `Sec-Fetch-Site` omitted + `X-S3nomi-Claim: 1` + `Content-Type: application/json` + prod `Host` match; `verify_pair_lookup_origin`: `Sec-Fetch-Site: same-origin` or omitted with same-origin/dev-loopback `Referer` if present and duplicate `X-S3nomi-Claim` rejected).

---

## 4. Zero-Knowledge Keyless `vk` Generation, One-Time Burn & Rotation

### 4.1 Client-Only 256-Bit WASM Vault Key (`"m": "claim"`)
- Upon `POST /welcome/claim-secret`, `s3nomi_site` reveals the S3 `{ ak, sk }` pair **at most once** under an exclusive non-blocking `flock(LOCK_EX | LOCK_NB)` lock on `<ORDERS_FILE>.results.lock`, scrubbing `secret_key` to `null` (`"secret_key_burned": true, "secret_key_claimed": true`) across **all** matching `session_id` records and syncing both file data (`sync_all()`) and the parent directory (`O_DIRECTORY` `fsync`).
- Inside the subscriber's browser, pure-Rust WebAssembly immediately generates a non-zero 32-byte (`256`-bit, $\ge 128$-bit post-quantum security against Grover search) CSPRNG Account Vault Key `vk` via `getrandom` / `crypto.getRandomValues`.
- `vk` is packaged locally into the canonical `v = 1` envelope (`{"v":1,"m":"claim","ep":"...","tid":"...","bkt":"sn-...","ak":"AKIA...","sk":"...","vk":"...","pm":"siv"|"cleartext"}` + 4-byte `blake3` CRC trailer verified via `subtle::ConstantTimeEq`) for:
  - **Mode A:** Pure-Rust zero-network single-`<path>` inline SVG QR (`s3nomi://claim/v1#...`, `#000000` on `#ffffff` `21:1` contrast), hidden behind `[ Show Pairing QR Code ]` against shoulder-surfing and zeroized on hide/unmount.
  - **Mode B1:** Client-side `Blob` download (`s3nomi-recovery-kit.s3nomi-kit`), `s3nomi-kit-v1:...` setup token, and standard 2048-word English **BIP-39 24-word recovery phrase** (`256`-bit `vk` + `8`-bit `SHA-256` checksum rendered inside `<ol class="bip39-list" role="list" dir="ltr" lang="en">`) paired with case-sensitive `Tenant ID`.
- Passphrase/No-JS connection kits (`"m": "conn"`) and credential rotations (`"m": "rotate"`) always omit `vk`, and `"m": "rotate"` serializes empty `"bkt": ""` when bucket is omitted so `s3nomi_app` rotates `{ ak, sk }` without overwriting an existing bucket's `vk` or active bucket.

### 4.2 Anti-Oracle `401` Responses, `300s` Rotation Cooldown & Secretless Top-Up Isolation
- `POST /account/rotate-key`, `POST /account/status`, and `POST /billing-portal` verify `secret_access_key` in constant time before inspecting revocation state and emit byte-identical `401 Unauthorized` (`invalid_credentials`, `Cache-Control: no-store`) shapes on unknown `AKIA...` vs wrong secret, eliminating `AKIA` existence oracles.
- `EndpointRateLimiter` (`has_any_active_tenant_rotation_cooldown`, `check_tenant_rotation_cooldown`, `check_key_rotation_cooldown`, `record_successful_key_rotation`) enforces a `300s` per-tenant cooldown across all client IPs and rotated `AKIA`s (and propagates upstream `429` + `Retry-After` from `s3nomi`) without clearing accumulated IP failure backoffs.
- `POST /checkout/topup` isolates unauthenticated `AKIA...`-only top-up sessions from saved Stripe `cus_*` customer profiles, enforces the first-90-day `4`-pack (`+40 GiB`) and `$20` (`2`-pack) prepaid-card top-up caps, and redacts top-up metadata on `/welcome`, whereas `POST /checkout/renew` strictly verifies both `AKIA...` and `AWS_SECRET_ACCESS_KEY` with uniform `401` anti-oracle rejection.

---

## 5. Anti-Honeypot `12-Character SLOT4-SAS4-PIN4` Hybrid-PQ Pairing Relay (`/api/pair/*`)

Mode B2 transfers a claimed envelope (`"m": "claim" | "conn" | "rotate"`) or an app-to-app **`S3G\x01` 2-of-3 Shamir Family Guardian Remote Rescue share (`"m": "guardian_share"`)** across devices via a **12-character human-typable code (`K7M4-9R2W-T8X3`)** using `PairingRelayStore` (`<= 1,024` active RAM-only slots, `<= 2,048` tombstones, `120s` hard TTL, `MAX_PAIR_BODY_BYTES = 16,384` control-plane / `1.5 MiB` `/api/pair/seal`, `MAX_PAIR_SEALED_CIPHERTEXT_BYTES = 1,048,576` [`1 MiB`] decoded ciphertext under a global `32 MiB` RAM cap, `0` server key or guardian custody):

1. **Dual Classical + Lattice Key Validation (`/api/pair/init`):** Rejects all-zero/small-order/non-contributory `X25519` points and validates all 12-bit polynomial coefficients of the `1,184`-byte `app_mlkem768_ek` strictly `< 3329` per FIPS 203 §7.2. Allocates a 4-char CSPRNG Crockford Base32 `slot4` (`20` bits) and stores only `blake3(consume_token)` in RAM.
2. **Anti-Honeypot `pin4`-Keyed Composite SAS (`"s3nomi-pair-sas-v3"`):** `s3nomi_app` mints a 4-char local CSPRNG **`pin4`** (never transmitted to `s3nomi_site`) and computes `sas4` as 4 MSB-first 5-bit Crockford Base32 indices from `blake3::derive_key("s3nomi-pair-sas-v3", transcript_74B)` over the **`74`-byte SAS transcript**:
   `pin4_4B || ":" || slot4_4B || ":" || app_x25519_pk_32B || blake3(app_mlkem768_ek)_32B`.
   Because `/welcome` sends **only** `slot4` (`K7M4`) to `GET /api/pair/lookup`, a passive/active server honeypot lacking `pin4` cannot precompute `sas4` or forge a passing SAS check.
3. **`X-Wing` Hybrid Sealed Box (`"s3nomi-pair-xwing-seal-v3"`):** After constant-time `sas4` verification, the sender encapsulates `(ss_mlkem768, mlkem768_ct) = ML-KEM-768.Encaps(app_mlkem768_ek)` and ephemeral `X25519(sender_x25519_sk, app_x25519_pk)` (rejecting non-contributory/zero secrets), derives `aead_key` via `blake3::derive_key("s3nomi-pair-xwing-seal-v3", transcript_1260B)` over the **`1,260`-byte AEAD key transcript**:
   `ss_mlkem768_32B || ss_x25519_32B || mlkem768_ct_1088B || sender_x25519_pk_32B || app_x25519_pk_32B || blake3(app_mlkem768_ek)_32B || slot4_4B || sas4_4B || pin4_4B`,
   and seals with `ChaCha20Poly1305` (`nonce = [0u8; 12]`, `aad = b"S3P\x03:" || slot4_4B`).
4. **Authenticated Single-Read Burn (`/api/pair/consume`):** Verifies `consume_token` in constant time (`subtle::ConstantTimeEq`), returning `202 Accepted` while pending and atomically popping + `Zeroize`-wiping the slot on the first `200 OK` read (`410 Gone` thereafter).

---

## 6. Constant-Time `Stripe-Signature` HMAC, Outbound Hybrid-PQ TLS 1.3 & Release Attestation

- **Webhook Authentication (`src/stripe.rs`):** `POST /stripe/webhook` rejects duplicate `Stripe-Signature` headers, staging secret `whsec_staging_void_vm_secret_key_0123456789`, live/test `livemode` mismatches, multiple `t=` timestamps, timestamps outside `|now - t| <= 300s`, and `> 8` `v1=` tags, decoding hex onto a fixed stack buffer (`hex::decode_to_slice`) and comparing HMAC-SHA256 tags via `subtle::ConstantTimeEq`. Automatic EEA exclusion refunds (`s3nomi_eea_excluded`) carry anti-clawback protection.
- **Route-Scoped Stripe.js `Payment Element` Isolation & Devnet Sandbox Fail-Closed:** When `STRIPE_PUBLISHABLE_KEY` is configured (`<meta name="s3nomi-stripe-pk">`), CSP permits `js.stripe.com`, `*.js.stripe.com`, `hooks.stripe.com`, and `api.stripe.com` strictly on `/` and `/pricing` (and localized equivalents); `/welcome` and all other pages retain `frame-src 'none'`. `https://js.stripe.com/v3/` is lazy-loaded only upon checkout initiation (`wallets.link: 'never'`, optional client-only receipt email sent directly browser -> Stripe and never received by `s3nomi_site`, 256-bit `pei_{live|test}_{43_b64url}_{pi_id}` capability claim tokens, subscription-only `request_three_d_secure="any"` vs `"automatic"` on one-time passes/renewals/top-ups). Setting `S3NOMI_DEVNET=true` (`1`/`true`) switches to sandbox credentials (`STRIPE_TEST_SECRET_KEY`, `STRIPE_TEST_PUBLISHABLE_KEY`, `STRIPE_TEST_WEBHOOK_SECRET`, and test price/portal IDs), fails startup closed if any `sk_live_`/`rk_live_`/`pk_live_` key is active, and automatically enforces invitation-only alpha mode (failing checkouts closed if no invite codes are configured, supporting single-use `once:` codes tracked via keyed-`BLAKE3` digests in mode-`0600` `<ORDERS_FILE>.invites.used`, and gating `skip_stripe: true` / `cs_test_skip_*` strictly behind `S3NOMI_DEVNET=true`).
- **Outbound `rustls-post-quantum` TLS 1.3 (`X25519MLKEM768`):** Both internal `http_client()` (`src/stripe.rs`) and split-host `admin_http_client()` (`src/main.rs`) use `stripe::build_pq_rustls_client_config()` with `ssr`-gated `rustls_post_quantum::provider()` advertising TLS 1.3 **`X25519MLKEM768` (`0x11ec`)** as top preferred key exchange (excluded from `wasm32` `hydrate` so `aws-lc-sys` never enters browser WASM), with `.redirect(Policy::none())`, `.no_proxy()` + `validate_local_admin_base_url` on local/WireGuard (`100.64.0.0/10`) admin calls, and continuous `cargo audit --deny warnings` enforcement past `RUSTSEC-2026-0349` and `RUSTSEC-2026-0620`.
- **2-of-2 Post-Quantum Release Attestation (`/download`):** Production startup mandates `S3NOMI_SHA256_{LINUX,MACOS,WINDOWS,ANDROID}` (plus optional `S3NOMI_SHA256_CLI`), backed by dual-signed `Ed25519 + ML-DSA-65` `release-manifest.v1.json`, an Autonomi `ML-DSA-65` `Pointer`, `s3nomi-cli self-verify`, and `s3nomi-cli audit-web https://app.s3nomi.net`.
- **Honest External Protocol Boundaries:** Public disclosures explicitly note the three external boundaries outside S3nomi's cryptographic control: (1) classical WebPKI X.509 ACME signatures (affecting only live-CRQC active MITM, never passive HNDL capture of `X25519MLKEM768` sessions), (2) Arbitrum One `secp256k1` storage-fee gas float (never protecting customer data or `DataMap`s), and (3) external BYO-CSE cipher selection (`age-keygen -pq` `age1pq1...` or 256-bit symmetric keys recommended, with `>= 20` Diceware/EFF words / `>= 256`-bit entropy under Grover's bound).

---

## 7. Anti-ARTEX Volumetric & Memory-Hygiene Defenses

- **Pre-Permit Scanner Rate Limiting (`EndpointRateLimiter::check_ssr_get`):** Sits outside `concurrency_sem(256)` and inside `apply_outer_security_headers`, enforcing a unified pre-permit token bucket with hourly-rotated keyed-BLAKE3 `/32` IPv4 and `/64` IPv6 digests (`60` burst, `2.0/s` refill covering both matched SSR `GET`/`HEAD` routes and unmatched `404` scanner paths; loopback `/healthz` exempt; `60s` idle sweep) so autonomous scanners cannot exhaust global SSR permits into `503` and raw client IPs never linger in RAM.
- **`Zeroizing` Memory & Disk Hygiene:** All API keys, webhook secrets (`without_webhook_secret()` stripped from SSR context), blind-index keys, `pin4`/pairing tokens, claim response buffers (`Bytes::from_owner`), and crash-orphaned `.tmp.*` sidecars (zero-overwritten before `unlink`) are deterministically scrubbed, while `100%` zero-email normalization (`"email"` key omitted on every `orders.jsonl` line) and `pr1:<64-hex>`-only payment-ref blind indexing ensure zero subscriber emails or email hashes ever touch disk.

---

## 8. Coordinated Vulnerability Disclosure Policy

If you discover a security or cryptographic vulnerability in `s3nomi_site`, `s3nomi`, `s3nomi_app`, or `bigger_picture`:

1. **Report Privately:** Email **`info@s3nomi.net`** with subject `SECURITY DISCLOSURE: <brief summary>`, including reproduction steps, affected endpoint/file, and impact analysis. Do **not** open public GitHub issues for undisclosed vulnerabilities.
2. **Safe-Harbor Rules:** Do not test denial-of-service floods against live `s3nomi.net` / `s3.s3nomi.net` infrastructure, do not access or modify another subscriber's data or pairing slots, and run destructive/fuzzing tests strictly against a local standalone `LEPTOS_ENV=DEV` instance.
3. **Response Target:** **s3nomi LLC** acknowledges vulnerability reports within **48 hours** and targets remediation of verified critical/high findings within **7 days**.
