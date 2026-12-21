# S3nomi Site (`s3nomi_site`) — Technical Architecture & Protocol Specification

Authoritative technical and cryptographic specification of **`s3nomi_site`**, the Rust (Edition 2024) **Leptos 0.8 + Axum 0.8** server-side rendered (`ssr`) and WebAssembly-hydrated (`hydrate`) marketing, developer documentation, multilingual (`en`, `es`, `ar`, `zh`, `ru`, `hi`) WCAG 2.1 AAA portal, Stripe subscription/top-up checkout coordinator, zero-knowledge keyless claim engine, and anti-honeypot `12-Character SLOT4-SAS4-PIN4` hybrid post-quantum cross-device pairing relay for **S3nomi**.

---

## Table of Contents

1. [System Topology and Dual-Target Compilation](#1-system-topology-and-dual-target-compilation)
2. [HTTP Server Limits, Pre-Permit Scanner Guard and Concurrency Shedding](#2-http-server-limits-pre-permit-scanner-guard-and-concurrency-shedding)
3. [Complete Route, Security Header, Nonce CSP and CSRF/CORS Specification](#3-complete-route-security-header-nonce-csp-and-csrfcors-specification)
4. [Keyless `v=1` Claim Envelope, Single-Path SVG QR, BIP-39 and Hybrid-PQ Pairing (`/api/pair/*`)](#4-keyless-v1-claim-envelope-single-path-svg-qr-bip-39-and-hybrid-pq-pairing-apipair)
5. [Post-Quantum Outbound TLS (`X25519MLKEM768`) and External Claim Boundaries](#5-post-quantum-outbound-tls-x25519mlkem768-and-external-claim-boundaries)
6. [Rate Limiting, Anti-Oracle Rotation Cooldowns, Non-EEA Checks and `StripeLookupGuard`](#6-rate-limiting-anti-oracle-rotation-cooldowns-non-eea-checks-and-stripelookupguard)
7. [`OrderQueue`, Zero-Email Infrastructure, `pr1:` Sidecars and Bounded Compaction](#7-orderqueue-zero-email-infrastructure-pr1-sidecars-and-bounded-compaction)
8. [6-Locale `src/i18n/` Parity and WCAG 2.1 AAA Screen-Reader Hardening](#8-6-locale-srci18n-parity-and-wcag-21-aaa-screen-reader-hardening)
9. [`/docs` Developer Contracts, `/download` Attestation and `/mission` Verification Metrics](#9-docs-developer-contracts-download-attestation-and-mission-verification-metrics)

---

## 1. System Topology and Dual-Target Compilation

`s3nomi_site` follows the **"Hope for the Best, Plan for the Worst"** design discipline: effortless 1-scan or 12-character keyless onboarding and instant SSR page loads under normal conditions, paired with strict cryptographic zero-knowledge, post-quantum Harvest-Now-Decrypt-Later (HNDL) protection, and pre-permit volumetric DoS isolation under worst-case adversarial conditions.

```text
Browser / Tor (WASM Hydrated or No-JS)      s3nomi_app (Native or Web Vault)   Stripe Webhooks
        │ HTTPS TLS 1.3 (X25519MLKEM768)            │ /api/pair/* & JSON rotate       │ POST /stripe/webhook
        ▼                                           ▼                                 ▼
┌─────────────────────────────────────────────────────────────────────────────────────────────────┐
│ s3nomi_site (Axum 0.8 + Hyper 1.x + Leptos 0.8 SSR, 127.0.0.1:3000)                             │
│  ├─ Outer Layers: PrefaceAndIdleTimeoutIo(10s) -> Semaphore(512) TCP                            │
│  │   -> apply_outer_security_headers (128-bit Nonce CSP, COOP/CORP, HSTS, no-store/no-referrer) │
│  │   -> EndpointRateLimiter::check_ssr_get (hourly BLAKE3 /32 IPv4, /64 IPv6 SSR+404 guard)     │
│  │   -> Semaphore(256) Shedding (2s -> 503 Retry-After: 1) -> GlobalConcurrencyLimitLayer(256)  │
│  │   -> TimeoutLayer(25s) -> apply_sensitive_route_headers                                      │
│  ├─ Pre-Body Guards: Content-Length (8 KiB forms / 16 KiB pair / 256 KiB webhook), CSRF & CORS  │
│  │   (scoped CORS on /api/pair/* & JSON /account/rotate-key), 300s rotation cooldown + 401      │
│  ├─ PairingRelayStore: Ephemeral RAM-only (<= 1,024 slots, 120s TTL, 32 MiB RAM cap)            │
│  │   12-char SLOT4-SAS4-PIN4 X-Wing (X25519 + ML-KEM-768 + ChaCha20-Poly1305) ("vk" never seen!)│
│  ├─ OrderQueue (src/orders.rs): Mode-0600 O_NOFOLLOW orders.jsonl + bounded sidecars            │
│  │   (.results.jsonl/.lock 24h-pruned/30d-stubs, .processed, .failed[.1], .awaiting.jsonl)      │
│  └─ Outbound rustls-post-quantum Clients (X25519MLKEM768): Stripe REST (15s) & s3nomi Admin (5s)│
└───────────────────────────────────────┬──────────────────────────────────┬──────────────────────┘
                                        │ Mode-0600 JSONL (bounded queue)  │ Loopback / WireGuard (100.64/10)
                                        ▼                                  ▼
                           s3nomi_provisioner                       s3nomi Gateway
                      (s3nomi-onboard --watch-orders)          (POST /_s3nomi/admin/onboard)
```

### Dual-Target Build Matrix
- **`[lib]` (`src/lib.rs`, `cdylib` + `rlib`, `--no-default-features --features hydrate`):**
  - Compiles to `wasm32-unknown-unknown` under the `wasm-release` profile (`opt-level = "z"`, `lto = true`, `codegen-units = 1`, `panic = "abort"`).
  - Hydrates `SiteOrigin`, `LegalConfig`, `CheckoutGatePublicConfig`, `AppReleaseConfig`, and initial `SiteLocale` synchronously from `<head>` `<meta name="s3nomi-*">` tags prior to `hydrate_body(App)`.
  - Executes 100% pure-Rust `no_std`-compatible client cryptography (`src/vault_kit/*`: `getrandom` / WebCrypto CSPRNG 256-bit `vk` generation, single-`<path>` inline SVG QR matrix encoding, 2048-word English BIP-39 encoding, `X25519` + FIPS 203 `ML-KEM-768` encapsulation, `BLAKE3` KDF/CRC, and `ChaCha20-Poly1305` AEAD sealing) with **zero C/CMake `aws-lc-sys` linkage**.
- **`[[bin]] s3nomi_site` (`src/main.rs`, `--features ssr`):**
  - Compiles the native Axum 0.8 + Hyper 1.x HTTP server with embedded compile-time static assets (`FAVICON_SVG`, `ROBOTS_TXT`, `MAIN_CSS`) so SSR pages and standalone zero-JS secret-reveal responses render completely styled even without `target/site/` on disk.
  - Activates `ssr`-only `rustls`, `rustls-post-quantum`, `tokio`, `reqwest`, `hmac`, and `libc` (while `sha2`, `subtle`, and `serde_json` are shared across both `hydrate` and `ssr`).

---

## 2. HTTP Server Limits, Pre-Permit Scanner Guard and Concurrency Shedding

All socket and middleware bounds are enforced deterministically in `src/main.rs` (`PrefaceAndIdleTimeoutIo` and `HttpServerLimits`):

| Parameter | Value | Enforcement Layer & Behavior |
| :--- | :--- | :--- |
| `max_connections` | `512` | TCP accept loop `Semaphore(512)` (`TCP_NODELAY`, `50ms` accept-error backoff). |
| `check_ssr_get` (Pre-Permit Scanner Guard) | `60` burst, `2.0/s` refill (unified SSR + `404`) | Executes **outside** `concurrency_sem` and **inside** `apply_outer_security_headers`; throttles hourly-rotated keyed-BLAKE3 `/32` IPv4 & `/64` IPv6 requests across **both** matched SSR `GET`/`HEAD` routes and unmatched `404` scanner paths with `429 Too Many Requests` + `Retry-After` before acquiring any global concurrency permit (`is_known_get_route_or_asset` selects localized HTML vs plain-text `429` body). Direct non-forwarded loopback `GET /healthz` is exempt. |
| `max_concurrent_requests` | `256` | Outer HTTP `Semaphore(256)` (`2s` acquire deadline -> `503 Service Unavailable` + `Retry-After: 1`) + inner `GlobalConcurrencyLimitLayer(256)`. |
| `header_read_timeout` | `10s` | `PrefaceAndIdleTimeoutIo` pre-HTTP/2-preface deadline, HTTP/1 `header_read_timeout`, and HTTP/2 `keep_alive_timeout` (`max_headers = 64`, `max_buf_size = 64 KiB`, `max_concurrent_streams = 64`). |
| `form_body_timeout` / `MAX_CHECKOUT_FORM_BYTES` | `5s` / `8,192 B` (`8 KiB`) | Enforced on `POST /checkout`, `/checkout/claim-ticket`, `/checkout/topup`, `/billing-portal`, `/account/status`, `/account/rotate-key`, `/welcome/claim-secret`, and `/api/get_welcome_order_view` (`413` on size, `408` on deadline). |
| `MAX_PAIR_BODY_BYTES` | `5s` / `16,384 B` (`16 KiB` control); `20s` / `1.5 MiB` (`/api/pair/seal`) | Enforced on `POST /api/pair/init`, `/api/pair/consume` (`5s` / `16 KiB`) and `/api/pair/seal` (`pair_seal_body_timeout = 20s`, `1,572,864 B` body, `MAX_PAIR_SEALED_CIPHERTEXT_BYTES = 1,048,576 B` [`1 MiB`] decoded AEAD ciphertext under global `32 MiB` RAM cap with `1 MiB` reserved for `<= 8 KiB` pairings). |
| `webhook_body_timeout` / `MAX_STRIPE_WEBHOOK_BYTES` | `10s` / `262,144 B` (`256 KiB`) | Enforced on `POST /stripe/webhook` after pre-body `Stripe-Signature` plausibility check. |
| `request_timeout` | `25s` | `TimeoutLayer` returning `408 Request Timeout` inside `apply_outer_security_headers`. |
| `idle_keepalive_timeout` / `h2_keep_alive_interval` | `60s` / `20s` | Evicts idle keep-alive sockets and dead HTTP/2 peers. |
| `shutdown_drain_timeout` | `5s` | Hard drain cap on `SIGINT`/`SIGTERM` (`< 7s` `runit` `sv stop` window) guaranteeing `OrderQueue::flush()` completes before exit. |

---

## 3. Complete Route, Security Header, Nonce CSP and CSRF/CORS Specification

### 3.1 Public SSR & Static Routes (`GET` / `HEAD`)
- **60 Localized SSR Page Routes (`9` public pages + `/welcome` across `en`, `es`, `ar`, `zh`, `ru`, `hi`):** `/` (`Home`), `/pricing` (`Pricing`), `/download` (`Download`), `/docs` (`Docs`), `/mission` (`Mission`), `/faq` (`Faq`), `/terms` (`Terms`), `/privacy` (`Privacy`), `/law-enforcement` (`LawEnforcement`), and `/welcome` (`Welcome`, `SsrMode::Async`) plus prefixed equivalents under `/es/*`, `/ar/*`, `/zh/*`, `/ru/*`, and `/hi/*` (resulting in `54` localized public routes + `6` `/welcome` routes).
- `/welcome` (`SsrMode::Async`): Non-destructive provisioning status poller (`secret_claimable: true`, `secret_key` strictly excluded from SSR HTML and Leptos hydration `<script>` payloads; hydrated client backoff `[2, 3, 5, 8, 12, 15, 15]` = `60s`; No-JS `<noscript><meta http-equiv="refresh">` backoff `[3, 4, 6, 8, 12, 15, 15]` = `63s`).
- `/healthz` (`"ok"`), `/favicon.svg`, `/robots.txt`, `/pkg/s3nomi_site.css`, plus `308 Permanent Redirect` canonicalizers across all 6 locales (`/app`, `/app/` -> `/download`; trailing-slash redirects on all routes, with `no-store` & `no-referrer` preserved on `/welcome/` redirects).

### 3.2 Mutating, Claim, Status, Pairing & Webhook Endpoints
- **`POST /checkout`, `POST /checkout/pass` & `POST /checkout/claim-ticket`:** Same-origin CSRF + mandatory 14-day waiver (`confirm_immediate_provisioning=1`) + `BetaCheckoutGate` (`S3NOMI_CHECKOUT_PAUSED` returns `503` pre-Stripe on new-account `POST /checkout*` and renders a localized capacity banner on `/pricing` while keeping `POST /checkout/topup`, `POST /checkout/renew`, `/billing-portal`, `/welcome`, `/account/*`, `/api/pair/*`, and `/stripe/webhook` `100%` active; optional `S3NOMI_BETA_INVITE_CODE[_FILE]` hashes 1 or comma-separated codes into `Zeroizing` keyed-`BLAKE3` digests verified in constant time via `subtle::ConstantTimeEq` pre-Stripe with `403` + IP failure backoff; boolean hydration `<meta name="s3nomi-checkout-paused">` & `<meta name="s3nomi-beta-invite">` emit `0` extra UI fields when unset) + IP (`5/min`), uncompleted-session (`MAX_UNCOMPLETED_CHECKOUTS_PER_IP_HOUR = 3` per `/32` IPv4 / `/64` IPv6), & global (`25` burst, `10/s`) token buckets -> `POST /checkout` creates `$100.00 USD/yr` (`~$8.33/mo`, `100 GiB/yr`, `8.4 GiB/30d`, `mode: "subscription"`) and `POST /checkout/pass` creates non-renewing one-time `mode: "payment"` passes (`$100 / 100 GiB / 365d` or `plan=starter` `$40 / 40 GiB / 6.7 GiB/30d / 180d`) with zero-email Stripe Checkout (omitting `customer` and `customer_email`, with unconditional email discard at `s3nomi_site`) and **always returns `200 OK` on session creation** (rendering the Pre-Checkout Claim Ticket HTML interstitial with `POST /checkout/claim-ticket` `.txt` receipt download or JSON `{ "status": "ok", "session_id", "claim_url", "checkout_url" }`; guard/upstream errors return `400`/`403`/`429`/`503`).
- **`POST /checkout/topup` & `POST /checkout/renew`:** Same-origin CSRF + waiver (`confirm_immediate_provisioning=1`) + IP/AKIA/secret backoffs + uncompleted-session IP cap (`3/hr`) -> validates `AKIA...` (normalized uppercase, without requiring `secret_access_key`) via `POST {S3NOMI_ADMIN_URL}/_s3nomi/admin/onboard` (`order_type: "validate_key"`). `POST /checkout/topup` isolates secretless top-up Checkout Sessions from saved `cus_*` Stripe customer profiles (and redacts top-up metadata on `/welcome`), creating `$10` × `1..=10` (`10 GiB` per pack, `10..=100 GiB`; `card_funding = "prepaid"` capped at `2` packs / `$20` on webhook) Stripe Top-Up Checkout Sessions (`303 See Other`). `POST /checkout/renew` (`allow_inactive: true` for naturally lapsed passes) creates `mode: "payment"` `order_type: "renewal"` sessions (`$100 / 100 GiB / 365d` or `plan=starter` `$40 / 40 GiB / 180d`) extending the existing Tenant ID and bucket without rotating keys.
- **`POST /account/status`:** Same-origin CSRF + `account_mgmt` rate-limit + constant-time `AKIA...` + `AWS_SECRET_ACCESS_KEY` verification (`allow_inactive: true`, uniform `401` on unknown `AKIA` vs bad secret) -> returns live quota/ingress/egress meters, UTC billing dates, `DeactivationReason` (`PaymentRevoked`, `LapsedNaturalExpiry` with `64 MiB` `/_s3nomi/manifest` P2P rescue guidance, or `SuspendedAbuse`), and pending DMCA/terms notices.
- **`POST /billing-portal`:** Same-origin CSRF + IP/AKIA/secret backoffs -> validates both `AKIA...` and `AWS_SECRET_ACCESS_KEY` (`allow_inactive: true`, uniform `401` anti-oracle response) -> creates Stripe Billing Portal Session (`303 See Other`).
- **`POST /account/rotate-key`:** Same-origin CSRF (`X-S3nomi-Claim: 1` permitted; scoped Web-Vault CORS on JSON `POST` + `pair_cors_preflight` on `OPTIONS`) + IP/AKIA/secret backoffs + `300s` per-tenant cooldown (`has_any_active_tenant_rotation_cooldown` / `check_tenant_rotation_cooldown` / `check_key_rotation_cooldown` / `record_successful_key_rotation` + upstream `429` `Retry-After` pass-through) + `confirm_rotate=1` -> atomically rotates key via `s3nomi` (`order_type: "rotate_key"`), scrubs prior `.results.jsonl` entries via `record_rotated_key_in_results`, and returns `format=html` (standalone `script-src 'none'`), `format=env`, `format=kit` (`"m": "rotate"`, zero `vk`, `"bkt": ""` when empty), or `format=json` (uniform `401`).
- **`POST /welcome/claim-secret`:** Same-origin CSRF (`X-S3nomi-Claim: 1` permitted) + IP limit (`10` burst, `15/min`) -> atomically reveals and burns `secret_key` across **all** matching `session_id` lines under `flock(LOCK_EX)` (recovering TTL-scrubbed unclaimed subscription keys via local `s3nomi` under `CLAIM_IN_FLIGHT_LEASE_SECS = 30s`), returning `format=html` (`script-src 'none'`), `format=env`, `format=kit` (`"m": "conn"`, zero `vk`), or `format=json`. Returns `410 Gone` if already claimed/expired, or `503 Service Unavailable` (without burning `secret_key`) on lock/storage errors.
- **`GET /api/order-status?session_id=cs_...` & `POST /api/get_welcome_order_view`:** Strict `cs_` prefix check + IP rate limit (`30` burst, `60/min`) + `StripeLookupGuard` -> non-destructive status resolution (`secret_key: null`).
- **`POST /api/pair/init`, `GET /api/pair/lookup`, `POST /api/pair/seal`, `POST /api/pair/consume`:** Anti-honeypot `12-Character SLOT4-SAS4-PIN4` hybrid post-quantum pairing relay specified in [§4.4](#44-mode-b2-anti-honeypot-12-character-slot4-sas4-pin4-hybrid-pq-pairing-relay-apipair).
- **`POST /stripe/webhook`:** Rejects duplicate `Stripe-Signature` headers, verifies single canonical positive `t=` (`|now - t| <= 300s`) and `<= 8` `v1=` HMAC-SHA256 signatures via stack `hex::decode_to_slice` + `subtle::ConstantTimeEq`, rejects staging `whsec_staging_void_vm_secret_key_0123456789` and live/test `livemode` mismatches, enforces two-layer 30-country EEA exclusion with automatic `s3nomi_eea_excluded` refunds, auto-refunds `card_funding = "prepaid"` top-ups exceeding `2` packs (`$20`), auto-refunds `radar.early_fraud_warning.created` charges (`reason="fraudulent"`) while emitting `"deactivate"` / `"revoke_topup"`, and appends normalized records to `OrderQueue`.

### 3.3 Outermost Security Headers, Nonce CSP, CSRF & Scoped CORS
- **Outermost headers (`apply_outer_security_headers`):** Applied outside `check_ssr_get`, `concurrency_sem`, and `TimeoutLayer` so every `200`/`303`/`401`/`403`/`404`/`408`/`410`/`429`/`503` response carries:
  - `Cross-Origin-Opener-Policy: same-origin`
  - `Cross-Origin-Resource-Policy: same-origin` (overridden to `cross-origin` on `/api/pair/*` and on `OPTIONS` / JSON `POST` / `S3NOMI_WEB_APP_URL`-origin requests to `/account/rotate-key`, with `Access-Control-Allow-Origin` + `Vary: Origin` emitted only when `resolve_matched_pair_cors_origin` matches `SITE_URL` / dev loopback or `S3NOMI_WEB_APP_URL`)
  - `X-Content-Type-Options: nosniff`
  - `X-Frame-Options: DENY`
  - `Permissions-Policy: camera=(), microphone=(), geolocation=()`
  - `Strict-Transport-Security: max-age=31536000; includeSubDomains; preload` (when `is_effective_production == true`)
  - Sensitive-route cache & referrer isolation on `/welcome*` (and `/{es,ar,zh,ru,hi}/welcome*`), `/api*`, `/checkout*` (and `/{es,ar,zh,ru,hi}/checkout/claim-ticket`), `/billing-portal*`, `/account*`, `/stripe/webhook*`: `Referrer-Policy: no-referrer`, `Cache-Control: no-store, no-cache, must-revalidate`, `Pragma: no-cache`, and `X-Robots-Tag: noindex, nofollow, noarchive, nosnippet`.
- **Per-request Nonce CSP (`build_csp_header_value`):**
  - 128-bit CSPRNG base64 nonce per HTTP request: `default-src 'none'; script-src 'self' 'nonce-{b64}' 'wasm-unsafe-eval'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src <'self'|dev-ws>; manifest-src 'self'; object-src 'none'; media-src 'none'; frame-src 'none'; frame-ancestors 'none'; base-uri 'self'; form-action <route-scoped>` (`'self'` on sensitive/claim/pairing routes; `'self' https://checkout.stripe.com https://billing.stripe.com` on checkout/portal pages).
  - Standalone zero-JS HTML credential responses (`POST /welcome/claim-secret?format=html`, `POST /account/rotate-key?format=html`) enforce `ZERO_JS_STANDALONE_CSP`: `"default-src 'none'; script-src 'none'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'none'; object-src 'none'; media-src 'none'; frame-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"`.
- **Same-Origin CSRF (`verify_same_origin_post_ext`) & Dedicated Pairing/JSON Validators (`verify_pair_or_json_rotate_origin`, `verify_pair_lookup_origin`):**
  - Reject duplicate `Sec-Fetch-Site`, `Origin`, and `Referer` headers across all origin checks (`verify_pair_or_json_rotate_origin` and `verify_pair_lookup_origin` additionally reject duplicate `Host` and `X-S3nomi-Claim` unconditionally, whereas `verify_same_origin_post_ext` rejects duplicate `X-S3nomi-Claim` when claim headers are enabled and disables `Host`-based `DEV` loopback fallback when `Host` is duplicated).
  - `verify_same_origin_post_ext` (enforced on `/checkout*`, `/{es,ar,zh,ru,hi}/checkout/claim-ticket`, `/billing-portal`, `/account/status`, `/welcome/claim-secret`, `/{es,ar,zh,ru,hi}/welcome/claim-secret`, `/api/get_welcome_order_view`, and form-encoded `/account/rotate-key`) requires `Origin` / `Referer` matching `SITE_URL` (`https://s3nomi.net`) and strictly requires `Sec-Fetch-Site: same-origin` whenever `Sec-Fetch-Site` is present (rejecting `none`, `same-site`, and `cross-site`). For HTML `<form method="post">` navigations sent from `Referrer-Policy: no-referrer` pages (where browsers emit `Origin: null` with omitted `Referer`), `Origin: null` is treated as neutral (neither proof nor veto) **only** when a single `Sec-Fetch-Site: same-origin` header is present and no `Referer` contradicts it; `Origin: null` without `Sec-Fetch-Site: same-origin` fails closed `403` even when `X-S3nomi-Claim: 1` is present. Localized claim-ticket and `/welcome` claim-secret POST paths resolve rejection-page locale from the request path prefix before falling back to `Referer`.
  - `/api/pair/{init,seal,consume}` and JSON `POST /account/rotate-key` use `verify_pair_or_json_rotate_origin`, `GET /api/pair/lookup` uses `verify_pair_lookup_origin`, and `OPTIONS` preflights on `/api/pair/*` and `/account/rotate-key` dispatch to `pair_cors_preflight` (`resolve_matched_pair_cors_origin`, which requires an explicit `Origin` header matching `SITE_URL` / dev loopback or `S3NOMI_WEB_APP_URL` and rejects `Origin`-less preflights). `verify_pair_or_json_rotate_origin` and `verify_pair_lookup_origin` accept `Origin == SITE_URL` (`Sec-Fetch-Site: same-origin` or omitted), exact `Origin == S3NOMI_WEB_APP_URL` (`https://app.s3nomi.net`, `Sec-Fetch-Site` in `{same-origin, same-site}` or omitted — with `apply_outer_security_headers` emitting `Access-Control-Allow-Origin`, `Vary: Origin`, and `Cross-Origin-Resource-Policy: cross-origin` on matched-origin responses, and `pair_cors_preflight` emitting `Access-Control-Allow-Methods: GET, POST, OPTIONS`, `Access-Control-Allow-Headers: content-type, authorization, cache-control, x-s3nomi-claim`, and `Access-Control-Max-Age: 600` on `OPTIONS` preflight), or `Origin`-less native `s3nomi_app` / `s3nomi-cli` callers: `verify_pair_or_json_rotate_origin` accepts omitted `Origin` when `Sec-Fetch-Site: same-origin`, OR valid same-origin `Referer`, OR native caller (`Sec-Fetch-Site` omitted + `X-S3nomi-Claim: 1` + `Content-Type: application/json`, plus production `Host` match); `verify_pair_lookup_origin` accepts `Origin`-less `GET /api/pair/lookup` whenever `Sec-Fetch-Site` is `same-origin` or omitted (and `Referer`, if present, matches `SITE_URL` / dev loopback, while rejecting duplicate `X-S3nomi-Claim` headers).

---

## 4. Keyless `v=1` Claim Envelope, Single-Path SVG QR, BIP-39 and Hybrid-PQ Pairing (`/api/pair/*`)

### 4.1 Canonical `v = 1` Claim & Rotation Envelope
`s3nomi_site` and `s3nomi_app` share a deterministic, canonical UTF-8 JSON payload (`v = 1`) with keys serialized in fixed order (`src/vault_kit/envelope.rs`):

```json
{"v":1,"m":"claim","ep":"https://s3.s3nomi.net","tid":"cus_...","bkt":"sn-k7m4p9r2wt8x3q5n","ak":"AKIA...","sk":"...","vk":"<base64url_nopad_32B>","pm":"siv"}
```

Integrity encoding:
1. Compute `crc4 = blake3::hash(json_utf8_bytes).as_bytes()[0..4]`.
2. Concatenate `payload = json_utf8_bytes || crc4`.
3. Encode `token_body = base64url_nopad(payload)` (verified in constant time via `subtle::ConstantTimeEq`).

Fields & mode discriminants:
- **`"pm": "siv" | "cleartext"` (Profile Path Mode):** Defaults to `"siv"` (client-side prefix-preserving SIV filename encryption in `s3nomi_app`).
- **`"m": "claim"` (Default Keyless High-Assurance Mode in Hydrated `/welcome`):** Browser WASM generates a fresh non-zero 32-byte (`256`-bit, $\ge 128$-bit Grover PQ security) CSPRNG Account Vault Key `vk` via `generate_nonzero_vault_key()`. **`vk` never touches any `s3nomi_site` or `s3nomi` socket, disk sidecar, or log.**
- **`"m": "conn"` (Passphrase Mode or Standalone No-JS `format=kit`):** Omits `"vk"` entirely. Used when a hydrated user opts into a traditional passphrase ($\ge 20$ random Diceware/EFF words / $\ge 256$ bits entropy recommended against Grover's algorithm) or downloads `s3nomi-connection-kit.s3nomi-kit` via No-JS `POST /welcome/claim-secret?format=kit`.
- **`"m": "rotate"` (`#rotate-keys` & No-JS `POST /account/rotate-key?format=kit`):** Always omits `"vk"` and serializes `"bkt": ""` whenever the `s3nomi` gateway response omits or returns an empty bucket (never substituting the `"your-existing-bucket"` CLI placeholder) so `s3nomi_app` rotates `{ ak, sk }` without overwriting an existing bucket's `vk` or active bucket.

### 4.2 Mode A: Pure-Rust Zero-Network Single-Path Inline SVG QR Code
- Rendered via `<QrPairingSvg>` inside `WelcomeVaultKitPanel` (`"m": "claim"` and `"m": "conn"`) and `RotationVaultKitPanel` (`"m": "rotate"`) using the in-tree pure-Rust ISO/IEC 18004 QR encoder (`src/vault_kit/qr.rs`, `img-src 'self' data:` compliant; standalone zero-JS `format=html` views emit the `s3nomi-kit-v1:...` setup token and `format=kit` download without inline QR `<svg>` toggles).
- Encodes `s3nomi://claim/v1#<base64url_nopad(json || crc4)>`. Placing the token after `#` ensures accidental URL opens never transmit credentials in an HTTP request line or `Referer` header.
- Renders `<svg class="qr-svg" role="img" aria-labelledby="...">` collapsing all dark modules into a **single `<path aria-hidden="true">`** inside an explicit 4-module `#ffffff` quiet zone with `#000000` modules (`21:1` WCAG 2.1 AAA contrast across light/dark themes), gated behind `[ Show Pairing QR Code ]` and wiped via `Zeroizing` on hide/unmount.

### 4.3 Mode B1: Same-Device `.s3nomi-kit`, Setup Token & 24-Word BIP-39 Recovery Phrase
- **`.s3nomi-kit` Download:** 1-click client-side WASM `Blob` download (`s3nomi-recovery-kit.s3nomi-kit`, `chmod 0600` guidance; `s3nomi-rotation-kit.s3nomi-kit` on rotation) or zero-JS `format=kit` download (`s3nomi-connection-kit.s3nomi-kit`).
- **Armored Setup Token:** 1-click clipboard copy of `s3nomi-kit-v1:<base64url_nopad(json || crc4)>`.
- **Canonical 24-Word English BIP-39 Paper Backup (`src/vault_kit/bip39.rs`):** Deterministic encoding of the raw 32-byte (`256`-bit) `vk` + `8`-bit `SHA-256(vk)[0]` checksum into `24 × 11`-bit indices over the standard 2048-word English BIP-39 wordlist, rendered inside `<ol class="bip39-list" role="list" dir="ltr" lang="en">` behind an explicit `aria-expanded` toggle alongside case-sensitive `Tenant ID` (`cus_...`).

### 4.4 Mode B2: Anti-Honeypot `12-Character SLOT4-SAS4-PIN4` Hybrid-PQ Pairing Relay (`/api/pair/*`)
To transfer a claimed envelope (`"m": "claim" | "conn" | "rotate"`) or an app-to-app **`"m": "guardian_share"` (`S3G\x01` 2-of-3 Information-Theoretic Shamir Family Guardian Remote Rescue share, with `0` server key or guardian custody)** across devices—while defeating both active relay honeypots and passive CRQC Harvest-Now-Decrypt-Later (HNDL) traffic recording—`s3nomi_site` runs an ephemeral, zero-disk **`PairingRelayStore`**:

- **Hard Memory & Lifetime Bounds:** `MAX_ACTIVE_PAIR_SLOTS = 1,024`, `MAX_PAIR_TOMBSTONES = 2,048`, `PAIR_SLOT_TTL = 120s`, `MAX_PAIR_BODY_BYTES = 16,384` (`16 KiB` control-plane; `MAX_PAIR_SEAL_BODY_BYTES = 1,572,864` [`1.5 MiB`] on `/api/pair/seal`), `MAX_PAIR_SEALED_CIPHERTEXT_BYTES = 1,048,576` (`1 MiB` decoded AEAD ciphertext for `S3G\x01` Guardian rescue bundles, `MAX_PAIR_PLAINTEXT_BYTES = 1,048,560`), total global sealed RAM capped at `MAX_PAIR_REGISTRY_TOTAL_BYTES = 33,554,432` (`32 MiB`), zero disk writes, `Cache-Control: no-store`.
- **Anti-Honeypot `12-Character SLOT4-SAS4-PIN4` (`K7M4-9R2W-T8X3`):**
  - `slot4` (`K7M4`): 4-char CSPRNG Crockford Base32 (`20` bits) allocated by `s3nomi_site` on `/api/pair/init`.
  - `pin4` (`T8X3`): 4-char CSPRNG Crockford Base32 (`20` bits) generated locally on the target device (`s3nomi_app`) and **never transmitted to `s3nomi_site`**.
  - `sas4` (`9R2W`): 4-char `pin4`-keyed Short Authentication String derived locally via `blake3::derive_key("s3nomi-pair-sas-v3", transcript_74B)` (taking 4 MSB-first 5-bit Crockford Base32 indices) over the **`74`-byte SAS transcript**:
    `pin4_4B || ":" || slot4_4B || ":" || app_x25519_pk_32B || blake3(app_mlkem768_ek_1184B)_32B`.
    Because `s3nomi_site` never sees `pin4`, a rogue relay cannot precompute `sas4` for substituted honeypot keys.

```text
s3nomi_app (Target / Guardian)                s3nomi_site (RAM Registry)            /welcome Browser WASM / Sender App
──────────────────────────────                ──────────────────────────            ──────────────────────────────────
1. Mint ephemeral X25519 (sk_a, pk_a)
   + ML-KEM-768 (dk_a, ek_a [1184 B])
   + local CSPRNG pin4 ("T8X3", never sent!)
   ── POST /api/pair/init {pk_a, ek_a} ────►  Validate X25519 & FIPS 203 §7.2 (<3329)
                                              Allocate 4-char slot4 ("K7M4")
                                              + 32B consume_token (store blake3 hash)
   ◄── 200 {slot_id, consume_token, 120s} ──
2. Compute 4-char pin4-keyed SAS locally:
   sas4 = Crockford32_4(blake3::derive_key(
     "s3nomi-pair-sas-v3", 74B_transcript))
   Display 12-char code: "K7M4-9R2W-T8X3"
                    ┄┄┄┄┄┄┄┄┄┄ User types "K7M4-9R2W-T8X3" into sender ┄┄┄┄┄┄┄┄┄┄►
                                              ◄── GET /api/pair/lookup?slot=K7M4 ── (sas4 & pin4 NEVER sent!)
                                              ──► 200 {pk_a, ek_a, expires_in} ────►
                                                                                    3. Validate pk_a & ek_a (<3329)
                                                                                       Constant-time check local sas4
                                                                                       (using pin4) == "9R2W" (abort!)
                                                                                    4. Encapsulate X-Wing hybrid box:
                                                                                       (ss_pq, ct_pq[1088B]) = Encaps(ek_a)
                                                                                       ss_cl = X25519(sk_w, pk_a) != 0
                                                                                       aead_key = blake3::derive_key(
                                                                                         "s3nomi-pair-xwing-seal-v3",
                                                                                         1260B_transcript)
                                                                                       ct = ChaCha20Poly1305(aead_key,
                                                                                         nonce=0^12,
                                                                                         aad=b"S3P\x03:" || slot4,
                                                                                         payload)
                                              ◄── POST /api/pair/seal ──────────────   (slot4, pk_w, ct_pq, ct; 409 if sealed)
5. Poll POST /api/pair/consume
   {slot_id, consume_token} ───────────────►  Constant-time blake3(consume_token) check
                                              (202 while pending; on first read, pop &
   ◄── 200 {pk_w, ct_pq, ct} (410 after) ───   zeroize slot + record tombstone)
6. Decapsulate ss_pq & ss_cl, derive aead_key,
   open ChaCha20Poly1305, import v1 / S3G\x01!
```

Endpoint invariants:
1. **`POST /api/pair/init`** (`5/min` per `/64`-IP): Rejects all-zero/small-order/non-contributory `X25519` public keys and enforces FIPS 203 §7.2 encapsulation-key modulus validation (`< 3329` on all coefficients of `1,184`-byte `app_mlkem768_ek`). Stores `blake3::hash(&consume_token)`—never the raw token.
2. **`GET /api/pair/lookup?slot=K7M4`** (`10/min` per `/64`-IP): Accepts **only** the 4-character Crockford Base32 `slot4` (rejecting longer strings containing `sas4`/`pin4` with `400 Bad Request`). Non-destructively returns `{ slot_id, app_x25519_pk, app_mlkem768_ek, expires_in }`.
3. **`POST /api/pair/seal`** (`5/min` per `/64`-IP): Write-once (`409 Conflict` if already sealed). Sender re-validates `app_x25519_pk` and FIPS 203 §7.2 `app_mlkem768_ek`, verifies `"s3nomi-pair-sas-v3"` (`74`-byte transcript) in constant time before encapsulating, rejects non-contributory `X25519` shared secrets, and seals with `"s3nomi-pair-xwing-seal-v3"` (`1,260`-byte transcript: `ss_mlkem768_32B || ss_x25519_32B || mlkem768_ct_1088B || sender_x25519_pk_32B || app_x25519_pk_32B || blake3(app_mlkem768_ek)_32B || slot4_4B || sas4_4B || pin4_4B`) + `ChaCha20Poly1305` (`nonce = [0u8; 12]`, `aad = b"S3P\x03:" || slot4_4B`).
4. **`POST /api/pair/consume`** (`120/min`, burst `90` per `/64`-IP): Verifies `blake3::hash(&consume_token)` in constant time (`subtle::ConstantTimeEq`) before revealing slot state. Returns `202 Accepted` while unsealed, and on first sealed read atomically pops, subtracts `ciphertext.len()` from `total_sealed_bytes`, records a tombstone, and `Zeroize`s the slot (`200 OK`, followed by `410 Gone` thereafter).

---

## 5. Post-Quantum Outbound TLS (`X25519MLKEM768`) and External Claim Boundaries

### 5.1 `ssr`-Gated `rustls-post-quantum` Outbound Clients
- Both internal `http_client()` (`src/stripe.rs`, `15s` timeout, `https://api.stripe.com`) and split-host `admin_http_client()` (`src/main.rs`, `5s` timeout, local loopback or split-host WireGuard/private `s3nomi` admin endpoint) construct their `reqwest::Client` via `.use_preconfigured_tls(tls_config)` backed by `stripe::build_pq_rustls_client_config()` and `rustls_post_quantum::provider()` (`ssr`-only optional dependencies `rustls`, `rustls-post-quantum`, and `webpki-roots`).
- The shared `rustls::ClientConfig` advertises TLS 1.3 **`NamedGroup::X25519MLKEM768` (`0x11ec`)** as its top preferred key-exchange group ahead of classical `X25519`, protecting live `STRIPE_SECRET_KEY` headers, checkout session metadata, and split-host onboarding traffic against passive HNDL capture.
- Both clients enforce `.redirect(Policy::none())`, and `admin_http_client()` additionally enforces `.no_proxy()` and pre-flight `validate_local_admin_base_url` (permitting solely `127.0.0.0/8`, `::1`, RFC 1918 private IPv4, IPv6 ULA `fc00::/7`, RFC 6598 `100.64.0.0/10` WireGuard interfaces, or local service names without userinfo/path/query/fragment).
- `Cargo.lock` is verified against `cargo audit --deny warnings` during release gating, patched past `RUSTSEC-2026-0349` (`rustls` pre-authentication `ServerHello` key-exchange group-hint downgrade) and `RUSTSEC-2026-0620` (`curve25519-dalek` `4.1.3` patched via `[patch.crates-io]` `patches/curve25519-dalek` with AVX-512 IFMA backend removed).

### 5.2 Honest External Post-Quantum Protocol Boundaries
Across `/mission`, `/faq`, `/docs`, `/terms`, and `/privacy`, `s3nomi_site` states three external cryptographic boundaries outside S3nomi's direct protocol control with zero overclaiming:
1. **Public WebPKI X.509 ACME Certificate Signatures:** Public browser TLS certificates issued via Let's Encrypt / ACME use classical ECDSA/RSA leaf/chain signatures until CA/Browser Forum post-quantum WebPKI certificates deploy globally. Because key exchange already uses hybrid `X25519MLKEM768` (`0x11ec`), classical X.509 signatures **do not** expose recorded TLS 1.3 sessions to passive HNDL decryption (affecting only active MITM by a live CRQC forging a certificate in real time).
2. **Arbitrum One EVM `secp256k1` Gas Float:** `s3nomi` pays decentralized Autonomi storage quotes on Arbitrum One using EVM `secp256k1` transactions from a bounded hot-wallet float. `secp256k1` authorizes gateway storage-fee payments only and **never** protects customer file confidentiality, `S3N\x03` keys, `DataMap` integrity, or `ML-DSA-65`-signed hybrid-PQ DR pointers.
3. **External BYO-CSE Cipher Choice:** Customers bypassing `s3nomi_app` to upload via standard S3 CLIs control their own client-side encryption parameters and must select post-quantum recipients (`age-keygen -pq` generating `age1pq1...` `mlkem768x25519` keys) or 256-bit symmetric keys (`>= 20` random Diceware/EFF words / `>= 256`-bit entropy in Master Passphrase Mode or `age -p` under Grover's `2^(n/2)` bound).

---

## 6. Rate Limiting, Anti-Oracle Rotation Cooldowns, Non-EEA Checks and `StripeLookupGuard`

- **Spoof-Resistant Ephemeral Keyed-BLAKE3 Client Keys (`extract_canonical_client_ip` / `extract_request_rate_key`):** Trusts the **last** `X-Real-IP` header or immediate rightmost hop of the **last** `X-Forwarded-For` header strictly when the direct TCP peer `SocketAddr` is loopback (`127.0.0.0/8`, `::1`) or matches an opt-in CIDR in `S3NOMI_TRUSTED_PROXY_CIDRS` (e.g. split-host WireGuard `100.64.0.0/10`; loopback-only admin/metrics guards still reject forwarded headers). Canonicalizes IPv4-mapped IPv6 (`::ffff:0:0/96`) to `/32` IPv4, masks native IPv6 to `/64` (keeping `::1` distinct), and hashes keys in RAM using a **per-boot CSPRNG keyed-BLAKE3 key rotated every `3,600s` (`1h`, with `300s` dual-key overlap)**, running background idle sweeps every **`60s`** (`IP_BUCKET_IDLE_TTL = 600s`, `MAX_IP_BUCKETS = 8,192`).
- **Identity-Blind `24h` Differentially-Private Macro-Zone Capacity Aggregation (`s3nomi` Gateway Companion):** For infrastructure region capacity planning, authenticated `s3nomi` gateway requests classify only the coarse `/24` IPv4 or `/48` IPv6 prefix in `< 100 ns` against an in-RAM static 10-macro-zone table (`NA-East`, `NA-West`, `APAC`, etc.) and zeroize the IP immediately—storing **zero** IP addresses, **zero** IP sketches (`HyperLogLog`/Bloom), **zero** `tenant_id` / `access_key` / `bucket` links, and **zero** per-request timestamps, and flushing only `24h` Discrete-Laplace-noised (`ε = 1.0`) and `k-anonymity`-thresholded aggregate zone counters (producing `0` per-account geographic records in `s3nomi.db` or under `18 U.S.C. § 2703` / `HEL1` imaging).
- **Pre-Permit SSR & Scanner Guard (`EndpointRateLimiter::check_ssr_get`):** Sits ahead of `concurrency_sem(256)` as a single unified per-IP-digest token bucket (`60.0` burst, `2.0/s` refill covering **both** matched SSR `GET`/`HEAD` routes and unmatched `404` scanner paths; `is_known_get_route_or_asset` picks localized HTML vs plain-text `429` body; direct loopback `GET /healthz` exempt), logging zero client IPs or query tokens.
- **Two-Layer 30-Country EEA Exclusion & 14-Day Waiver (`src/stripe.rs`):** Enforces pre-checkout `confirm_immediate_provisioning=1` waiver (`400` if unchecked), blocks EEA billing countries (`EU-27` + `IS`, `LI`, `NO`) and EEA-only payment methods while preserving non-EEA multi-currency cards (`US`, `GB`, `CH`, `UA`, `CA`, etc.), and issues automatic `POST /v1/refunds` (`s3nomi_eea_excluded`) with anti-clawback protection prior to provisioning.
- **Per-Tenant Post-Rotation Cooldown (`check_tenant_rotation_cooldown` / `check_key_rotation_cooldown` / `record_successful_key_rotation`) & Anti-Oracle `401` Parity:** Enforces a `300s` (`5-minute`) cooldown keyed by `tenant_id` across all client IPs and rotated `AKIA...` keys (checked via `has_any_active_tenant_rotation_cooldown` after read-only credential authentication so wrong-secret probes emit zero cooldown oracle), propagates upstream `HTTP 429` (`Retry-After`), never clears IP failure backoffs on valid rotation, and emits byte-identical `401 Unauthorized` (`"status": "invalid_credentials"`, `Cache-Control: no-store`) on unknown `AKIA` vs bad secret across `/account/rotate-key`, `/account/status`, and `/billing-portal`.
- **`StripeLookupGuard` & Credential Failure Backoff:** Protects Stripe's `100 req/s` live API budget (`15/s` minted vs `2/s` un-minted global caps, `0.5/s` per-IP, `300s` `404` negative cache), paired with `2s..=300s` exponential backoff on failed secrets (`secret_access_key` non-empty only so secretless top-ups stay unblocked).
- **Closed-Beta Checkout Gate (`BetaCheckoutGate`):** Optional pre-Stripe gate protecting new-account `POST /checkout` during closed beta (`0` extra UI fields and `0` latency overhead when unset for general availability, signaled to WASM hydration solely via `<meta name="s3nomi-checkout-paused">` and `<meta name="s3nomi-beta-invite">` boolean metas):
  - `S3NOMI_CHECKOUT_PAUSED` (`true` / `1`): Returns `HTTP 503` pre-Stripe on new-account `POST /checkout` and displays a localized capacity banner on `/pricing` while keeping `POST /checkout/topup`, `/billing-portal`, `/welcome`, `/account/*`, `/api/pair/*`, and `/stripe/webhook` `100%` active for existing testers.
  - `S3NOMI_BETA_INVITE_CODE_FILE` (regular non-symlink `O_NOFOLLOW` file `<= 4 KiB`) or `S3NOMI_BETA_INVITE_CODE` (conflicts fail closed via `resolve_secret_env_or_file_with`): Parses one or comma-separated active codes into `Zeroizing` keyed-`BLAKE3` digests and verifies `invite_code` in constant time (`subtle::ConstantTimeEq` over fixed-length digests so code length never leaks) pre-Stripe, applying IP failure rate-limiting and localized `HTTP 403` error feedback on missing or invalid codes.

---

## 7. `OrderQueue`, Zero-Email Infrastructure, `pr1:` Sidecars and Bounded Compaction

### 7.1 Normalized `orders.jsonl` Record Types (100% Zero-Email & Deactivation-Reason Compatible)
1. **`"order_type": "subscription"` / `"topup"`:** Emitted on `checkout.session.completed` (`"paid"` | `"no_payment_required"`) and `checkout.session.async_payment_succeeded` (`session_id: "cs_..."`, **`"email"` key omitted unconditionally on `100%` of `orders.jsonl` records** across all zero-email Stripe.js / Stripe Checkout sessions—`customer_details.email`, `customer_email`, `billing_details.email`, `receipt_email`, and `metadata.email` are discarded at the checkout/webhook boundary across all 6 Stripe event families—binary `GiB` `quota_gb: "100"` / `"10".."100"`, `monthly_quota_gb: "8.4" | null`, `access_key_id: null | "AKIA..."`, `status: "pending_provisioning"`).
2. **`"order_type": "renewal"`:** Emitted on recurring `invoice.paid` / `invoice.payment_succeeded` (excluding `billing_reason` in `{"subscription_create", "subscription_update", "upcoming", "manual"}` and excluding subscriptionless invoices unless `billing_reason == "subscription_cycle"`, with `u128` fixed-point quota scaling, `"email"` key omitted).
3. **`"order_type": "deactivate"` / `"revoke_topup"`:** Emitted on `charge.dispute.created` (hydrating unexpanded `ch_*` via `GET /v1/charges/{id}?expand[]=invoice`), full `charge.refunded` (excluding `s3nomi_eea_excluded` auto-refunds), non-`incomplete` `customer.subscription.deleted`, and `subscription_cycle` `invoice.payment_failed` (always omitting `"email"`). Distinguishes **`"PaymentRevoked"`** vs **`"LapsedNaturalExpiry"`** (retaining `64 MiB` read-only `/_s3nomi/manifest` P2P rescue) vs **`"SuspendedAbuse"`** (canonicalized via `canonicalize_deactivation_reason`, matching `s3nomi`'s `DeactivationReason`), using `session_id: null`, `invoice_id: null`, `target_session_id`, `target_invoice_id`, and `revocation_id` (`seen_revocations`) while immediately burning unclaimed `secret_key`s.

### 7.2 Mode-`0600` Sidecars, `pr1:`-Only Blind Indexing, `30d` Stubs & `QueueRetentionPolicy` Compaction
- **`<ORDERS_FILE>` (`0600`, `O_NOFOLLOW`, `sync_all()`, parent `fsync`):** Crash-safe single-writer queue (`last_synced_len` runtime `ENOSPC` truncation rollback, startup `repair_append_jsonl_file` UTF-8/NUL salvage, `.corrupt[.1]` `<= 1 MiB` quarantine with secret redaction). `QueueRetentionPolicy` compacts `orders.jsonl` by count (`> 2,048` completed orders -> retains latest `512` plus all pending orders, archiving rotated history into `.archive.jsonl` / `.archive.1.jsonl` `<= 4 MiB`), `.processed` by count (`> 16,384` -> `4,096`), `.failed` by count (`> 2,048` -> `512` + `.failed.1`), and `.awaiting.jsonl` by age (`45d` prune); `OrderQueue` tracks `(dev, ino)` (`FileIdentity`) to reopen cleanly whenever the live inode rotates (`unlinked-inode` safe).
- **`<ORDERS_FILE>.results.jsonl` & `<ORDERS_FILE>.results.lock`:** Synchronized via non-blocking `flock(LOCK_SH | LOCK_NB)` / `flock(LOCK_EX | LOCK_NB)` (`5s` timeout) inside `run_queue_blocking_io` (`Semaphore(8)`). `ResultsCache` (`ResultsCacheState`) fingerprints `.results.jsonl` by `(byte_len, fnv1a64)` with incremental FNV-1a64 prefix append verification ($O(\Delta)$ tail-only reads without full re-parse), while `QueueRetentionPolicy` prunes full metadata of **claimed/revoked** entries to compact tombstones after **`24h`** (`RESULTS_CLAIMED_RETENTION_SECS = 86,400s`, or `> 4,096` records) and preserves **unclaimed** burned stubs for **`30d` (`UNCLAIMED_SECRET_RECOVERY_WINDOW_SECS = 2,592,000s`)**. `S3NOMI_SECRET_TTL_SECS` defaults to `900s` (`60..=86,400s`), `tenant_id` (`cus_...`) stays unhashed for `s3nomi_app` v3's `s3nomi-v3-argon2id-tenant-salt` salt, and default buckets use opaque `sn-<16-char-base32>` names.
- **`S3NOMI_BLIND_INDEX_KEY` (`pr1:<64-hex>`-Only) Alignment:** Matches both raw `cs_...` / `evt_...` tokens inside active sidecars and **`pr1:<64-hex>` keyed-BLAKE3** payment-ref markers in `.processed`/`.results.jsonl`/`.awaiting.jsonl` (`S3NOMI_BLIND_INDEX_KEY` or `S3NOMI_BLIND_INDEX_KEY_FILE`, mandatory non-default 64-hex in production). S3nomi servers ingest, store, hash, and send **`0` subscriber email addresses** (retaining zero email hashes; cardholder/receipt PII resides exclusively with Stripe, Inc., and valid S3nomi account/lawful-process selectors are strictly `tenant_id` [`cus_...`], `access_key` [`AKIA...`], `bucket` [`sn-...`], and `payment_ref` [`cs_...` / `in_...` / `pr1:<64-hex>`]).

---

## 8. 6-Locale `src/i18n/` Parity and WCAG 2.1 AAA Screen-Reader Hardening

- **Dependency-Free 6-Locale System (`src/i18n/*`):** Covers `en` (English), `es` (`es-419` / Americas Spanish), `ar` (Arabic RTL), `zh` (Simplified Chinese), `ru` (Russian), and `hi` (Hindi) with `#![deny(unreachable_patterns)]`, `0` `_ =>` wildcards, explicit static prefix routes (`/{es,ar,zh,ru,hi}/*`), zero cookies, zero external fonts, `<LanguageSwitcher />` (`lang`/`dir`/`hreflang`, `InMemoryLocaleOverride` + `OneTimeSecretLiveFlag` in-place switching on hydrated revealed secrets, paired with `target="_blank" rel="noopener noreferrer"` tab protection on standalone zero-JS `build_standalone_lang_switcher_html` pages), Stripe `stripe_locale()` (`"auto"` for `ar`/`hi`, `"es-419"` for `es`), logical RTL CSS + `dir="ltr"` bidi protection, Legal Precedence Callout, and WCAG 2.1 AAA `SC 3.1.1` / `SC 3.1.2`.
- **Screen-Reader & WCAG 2.1 AAA Hardening (`src/app.rs`, `style/main.css`):** Cohesive `.visually-hidden` full-currency readouts paired with `aria-hidden="true"` visual spans and `<meter aria-label="...">`; `#s3nomi-route-announcer` SPA route announcements + non-stealing `RouteHashSync` / `s3nomi_sync_hash_target` focus handoff; throttled `/welcome` `#welcome-status-announcer` (`0s`, `15s`, `30s`, `60s`, terminal milestones) + `role="note"` non-error banners; scoped `aria-invalid` + `aria-describedby` form errors; progressive `SecretKeyToggleButton`; `>= 2.75rem` (`44px`) `.copy-btn`/`.btn-sm` targets; `tabindex="0" role="region"` `.table-scroll`; single-`<path>` QR SVG; `<ol class="bip39-list" role="list" dir="ltr" lang="en">` BIP-39; and character-spaced `SLOT4-SAS4-PIN4` speech (`K 7 M 4 — 9 R 2 W — T 8 X 3`).

---

## 9. `/docs` Developer Contracts, `/download` Attestation and `/mission` Verification Metrics

- **`/docs` S3, PQ BYO-CSE & Out-of-Band Manifest Contracts:** Hosted path-style addressing (`https://s3.s3nomi.net/{bucket}/{key}`; virtual-hosted `*.s3.<domain>` only on optional self-hosted custom DNS-01 Caddy deployments) with explicit path-style external S3 CLI/SDK configuration (`aws configure set default.s3.addressing_style path`, `rclone` `force_path_style = true`, `restic` `-o s3.bucket-lookup=path`, `boto3` `s3={"addressing_style": "path"}`, and `s3nomi-cli` native path-style defaults), `240s` `?sync=true` (`read_timeout=300`), `12 MiB` standalone & 2nd+ rolling-24h solo sub-`4 MiB` micro-batch floors, `32 KiB` `CopyObject` DR floor, `3x` ingress (`300 GiB/yr`) / `10x` egress (`1,000 GiB/yr`, with `64 MiB` Sovereign Manifest Rescue Reserve) caps, opaque `sn-<16-char-base32>` + `age-keygen -pq` (`age1pq1...`) + `rclone crypt` (`filename_encryption = standard`) + `--require-opaque-keys`, and bounded/NDJSON Manifest API (`GET`/`HEAD /_s3nomi/manifest/{bucket}`, `?limit=1..=10000`, `?cursor=sn1:...`, `?format=ndjson`, `?secret_key=` `403` block).
- **Internal/Ops Reference — Dedicated `https://s3nomi.link` Share Drops (Year-2 Post-Refund Tenure Eligible), Capability `/_s3nomi/shares` & Offline Hybrid-PQ Abuse Escrow:** Not marketed on public UI or `/docs`. Out-of-band P2P share drops (silently enabled only in a subscriber's second year past the refund period) are served strictly at **`https://s3nomi.link/s/<share_id>#<capsule_key>`** (hosting only the `< 15 KiB` Flutter-free `s3nomi_oob_wasm` WebRTC Direct viewer and unauthenticated read-only `GET`/`HEAD /_s3nomi/shares/{share_id}`, with **`/s/*` disabled on `app.s3nomi.net`** to insulate the Web Vault and `s3nomi.net` from third-party URL blocklists). Capability share management uses `POST /_s3nomi/shares` (`{ capsule_id_token_b64, revoke_verifier_b64, capsule_b64, ttl_secs, max_opens }` with **zero** `bucket` or `key` persisted), `POST /_s3nomi/shares/status` (batch capability probing), `DELETE /_s3nomi/shares/{share_id}` (`X-S3nomi-Share-Revoke-Token`), and recipient `GET /_s3nomi/shares/{share_id}`. `s3nomi.db` (`share_cap\0{share_id}`) stores **zero** `share_id -> (bucket, key)` mapping, **zero** `share_tenant\0` / `share_obj\0` index, **zero** millisecond mint timestamps, and **zero** live-decryptable or brute-forceable `tenant_id` tag (`0` bits exposed under `HEL1` imaging or `--tenant-id` subpoenas); each `share_cap\0{share_id}` embeds a fixed-size `1,200`-byte `sealed_issuer_box` encrypted via randomized IND-CCA2 `X25519 + ML-KEM-768` (`seal_box_hybrid_pq`) to **s3nomi LLC**'s **100% offline** cold key so valid DMCA `17 U.S.C. § 512(c)` (`dmca@s3nomi.net`, U.S. Copyright Office `dmca.copyright.gov` Designated Agent per `§ 512(c)(2)`) or malware/CSAM (`stop@s3nomi.net`) takedowns immediately zero-wipe `capsule_bytes` (`HTTP 451 Unavailable For Legal Reasons`), deliver statutory `§ 512(g)` in-band notices (`/_s3nomi/notices` + `POST /_s3nomi/shares/status`), and enforce `§ 512(i)` repeat-infringer (`3`-strike DMCA; `1`-strike malware/CSAM) `SuspendedAbuse` termination without ever identifying any private vault object.
- **`/download` 2-of-2 PQ Release Attestation (`src/download.rs`):** Mandatory prod `S3NOMI_SHA256_{LINUX,MACOS,WINDOWS,ANDROID}` + optional `S3NOMI_SHA256_CLI`, dual-signed `Ed25519 + ML-DSA-65` `release-manifest.v1.json`, Autonomi `ML-DSA-65` `Pointer`, `s3nomi-cli self-verify`, and `s3nomi-cli audit-web https://app.s3nomi.net`.
- **`/mission` Production & Formal Verification Metrics:** Documents `s3nomi`'s `16`-keyspace Fjall LSM-tree engine (auditable for a fee under an NDA for the time being, while `s3nomi_app` and `s3nomi-cli` are open-source under `MIT OR Apache-2.0`), `64 KiB` full-stream sliding-window Q32.32 Shannon entropy (`H >= 7.9`) + `151`-node inspection, `23`-variant hybrid-PQ DR chain, `51` Prometheus metrics, and `1,100+` tests alongside `bigger_picture`'s **`413` headline theorems** and **`13,772` kernel-checked Lean 4.33.0 declarations** across Layers 1–3 (`Veil` + `ant-protocol`, seL4 MCS `AARCH64` + Microkit 2.3.x 9-carrel multikernel, Sireum HAMR `.sysml`/GUMBO) plus pre-freeze Layer 1–2 fidelity items and clean-rewrite `ant-node-sel4` Layers 4–6.
