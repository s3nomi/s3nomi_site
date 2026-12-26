# s3nomi Site (`s3nomi_site`)

**`s3nomi_site`** is the official marketing, developer documentation, legal/privacy/law-enforcement portal, zero-knowledge keyless onboarding coordinator, and Stripe subscription & top-up checkout application for **s3nomi** — a post-quantum-hardened, zero-knowledge, S3-compatible cloud storage service backed by the decentralized [Autonomi](https://autonomi.com) peer-to-peer storage network.

Built in Rust (Edition 2024) using **[Leptos 0.8](https://leptos.dev)** and **[Axum 0.8](https://github.com/tokio-rs/axum)** with server-side rendering (`ssr`) and WebAssembly client hydration (`hydrate`), `s3nomi_site` is engineered around a single guiding principle — **"Hope for the Best, Plan for the Worst"**:
- **Hope for the Best (Zero-Friction Day-to-Day Ergonomics):** Instant 1-scan single-`<path>` optical SVG QR onboarding (`s3nomi://claim/v1#...`), camera-free **12-character `SLOT4-SAS4-PIN4` cross-device & Family Guardian pairing (`K7M4-9R2W-T8X3`)**, 1-click `.s3nomi-kit` + 24-word BIP-39 recovery kits, zero-email s3nomi accounts (`"email"` key omitted on all orders; any optional billing email entered on Stripe Hosted Checkout stays exclusively with Stripe + Pre-Checkout Claim Ticket), 6-locale native UI (`en`, `es`, `ar` RTL, `zh`, `ru`, `hi`), sub-millisecond NVMe/RAM spooling, and zero-egress out-of-band P2P downloads.
- **Plan for the Worst (Catastrophe-Proof Survival):** Client-only 256-bit WASM Vault Key (`vk`) generation ($\ge 128$-bit Grover post-quantum security, zero server key custody), anti-honeypot `pin4`-keyed hybrid `X25519 + ML-KEM-768` (`X-Wing`) pairing and outbound TLS 1.3 (`X25519MLKEM768`, `0x11ec`), pre-permit hourly-rotated keyed-BLAKE3 `/32`-IPv4 & `/64`-IPv6 SSR/`404` rate limiting against autonomous LLM red-team scanners (ARTEX), two-layer 30-country EEA exclusion + automatic refunds, secretless top-up `cus_*` isolation, immediate chargeback credential burn (`"PaymentRevoked"`) vs `"LapsedNaturalExpiry"` `64 MiB` manifest rescue, zero emails stored on s3nomi servers (`0` subscriber emails in `orders.jsonl` or `s3nomi.db`) with count-bounded & `24h`-pruned `pr1:<64-hex>`-only blind-indexed sidecars (`30d` unclaimed stub retention), volatile RAM `tmpfs` logs, and total survival of customer data even under complete server seizure (`HEL1`) or permanent disappearance of **s3nomi LLC**.

---

## Features & Architecture

- **Full-Stack Rust (Leptos 0.8 + Axum 0.8):**
  - **60 Localized SSR Routes + API/Webhook Endpoints:** Localized routes across `en`, `es`, `ar` (RTL), `zh`, `ru`, and `hi` (`/{es,ar,zh,ru,hi}/*`) for Home (`/`), Pricing (`/pricing`), App Download & Web Vault (`/download`), Developer Docs (`/docs`), Mission (`/mission`), FAQ (`/faq`), Terms of Service (`/terms`), Privacy Policy (`/privacy`), Law Enforcement Guidelines (`/law-enforcement`), and Post-Checkout Welcome (`/welcome`, `SsrMode::Async`), plus `GET /api/order-status`, `POST /api/get_welcome_order_view`, `POST /welcome/claim-secret`, `POST /checkout`, `POST /checkout/pass`, `POST /checkout/renew`, `POST /checkout/claim-ticket`, `POST /checkout/topup`, `POST /account/status`, `POST /account/rotate-key`, `POST /billing-portal`, `/api/pair/{init,lookup,seal,consume}`, `/healthz`, `/favicon.svg`, `/robots.txt`, and `/pkg/s3nomi_site.css`.
  - **Dependency-Free 6-Locale i18n, Dual-Detail (`Simple` / `?view=advanced`) Presentation, WCAG 2.1 Level AAA & 100% No-JS Parity:** Zero cookies, zero `localStorage`, and zero external fonts across all 6 locales (`#![deny(unreachable_patterns)]`, `0` `_ =>` wildcards, `<LanguageSwitcher />`, `stripe_locale()`), defaulting to a plain-language Abridged view (`DetailMode::Simple`, including non-binding `<LegalPlainSummaryCard />` cards above the full binding `/terms`, `/privacy`, and `/law-enforcement` texts) with 1-click progressive-enhanced `<DetailLevelToggle />` (`aria-pressed` `<form method="get">`) and `<InlineAdvancedSwitch />` toggles into `?view=advanced` (`DetailMode::Advanced`, `<meta name="s3nomi-view-mode">`, `InMemoryDetailModeOverride` preserving revealed one-time secrets without page reload), `>= 7.0:1` body/link/accent contrast, `>= 4.5:1` UI component border contrast (`--ui-border`), `21:1` (`#000000` on `#ffffff`) single-`<path>` inline SVG QR codes, `>= 2.75rem` (`44px`) `.copy-btn`/`.btn-sm` touch targets, `.visually-hidden` currency readouts, `#s3nomi-route-announcer` + non-stealing `#hash` focus handoff, throttled `/welcome` `#welcome-status-announcer`, scoped `aria-invalid`/`aria-describedby` form errors, `<ol class="bip39-list" role="list" dir="ltr" lang="en">`, character-spaced `SLOT4-SAS4-PIN4` speech (`K 7 M 4 — 9 R 2 W — T 8 X 3`), `320px` overflow-free RTL/LTR reflow, Windows High Contrast (`forced-colors: active`), and 100% No-JS progressive enhancement (`Tor Browser` / `NoScript`).
  - **Defense-in-Depth HTTP Edge & Anti-ARTEX Scanner Hardening:** Outermost per-request 128-bit CSPRNG nonce `Content-Security-Policy` (`ZERO_JS_STANDALONE_CSP` with `script-src 'none'` on standalone zero-JS credential pages), `Cross-Origin-Opener-Policy: same-origin`, `Cross-Origin-Resource-Policy: same-origin` (with scoped `cross-origin` CORS + `OPTIONS` preflight strictly on `/api/pair/*` and JSON `POST /account/rotate-key` for `S3NOMI_WEB_APP_URL`, allowing `cache-control`), `Strict-Transport-Security` in production, `X-Content-Type-Options: nosniff`, route-scoped `Referrer-Policy: no-referrer` + `Cache-Control: no-store` + `X-Robots-Tag: noindex`, `X-Frame-Options: DENY`, and `Permissions-Policy`. Spoof-resistant unified pre-permit SSR `GET`/`HEAD` & unmatched `404` scanner rate limiting (`EndpointRateLimiter::check_ssr_get`, using hourly-rotated keyed-BLAKE3 `/32`-IPv4 & `/64`-IPv6 RAM digests, `60s` idle sweep, loopback `/healthz` exempt) executes **ahead of** `concurrency_sem` (`256` permits) inside `apply_outer_security_headers`, logging zero client IPs or `cs_...` tokens. Bounded Hyper HTTP/1 + HTTP/2 timeouts (`PrefaceAndIdleTimeoutIo` `10s`, `5s`/`8 KiB` form, `5s`/`16 KiB` pairing control & `1.5 MiB` `/api/pair/seal`, `10s`/`256 KiB` webhook body caps, `512` max TCP connections, `25s` request timeout, `5s` graceful-shutdown drain).
- **Keyless High-Assurance Onboarding, Recovery Kit & Anti-Honeypot `SLOT4-SAS4-PIN4` Hybrid-PQ Pairing (`/welcome` & `/pricing#rotate-keys`):**
  - **Canonical `v = 1` Claim Envelope:** Deterministic UTF-8 JSON `{"v":1,"m":"claim"|"conn"|"rotate","ep":"...","tid":"...","bkt":"...","ak":"...","sk":"...","vk":"...","pm":"siv"|"cleartext"}` protected by a 4-byte `blake3` integrity CRC trailer (`base64url_nopad`, constant-time verified).
  - **Client-Only 256-Bit Vault Key (`"m": "claim"`, Default Hydrated Mode):** Browser WASM mints a non-zero 32-byte (`256`-bit, $\ge 128$-bit Grover PQ security) CSPRNG Account Vault Key `vk` strictly locally (`vk` **never** touches `s3nomi_site` or `s3nomi`), offering:
    - **Mode A (Optical Air-Gap QR):** Pure-Rust zero-network single-`<path>` inline SVG QR (`s3nomi://claim/v1#...`, `21:1` contrast, `#fragment` never sent over HTTP), gated behind `[ Show Pairing QR Code ]` and zeroized on hide/unmount.
    - **Mode B1 (Same-Device Kit & Paper Backup):** 1-click `s3nomi-recovery-kit.s3nomi-kit` WASM `Blob` download, `s3nomi-kit-v1:...` setup token copy, and standard 2048-word English **BIP-39 24-word recovery phrase** (`<ol class="bip39-list" role="list" dir="ltr" lang="en">`) alongside case-sensitive `Tenant ID`.
    - **Mode B2 (`/api/pair/{init,lookup,seal,consume}`):** Ephemeral RAM-only (`<= 1,024` active slots, `<= 2,048` tombstones, `120s` TTL, `MAX_PAIR_BODY_BYTES = 16,384` control-plane / `1.5 MiB` `/api/pair/seal`, `<= 1,048,576 B` [`1 MiB`] decoded AEAD ciphertext cap under a global `32 MiB` RAM cap, `cache-control` allowed in CORS preflight) rendezvous relay sealing `"m": "claim" | "conn" | "rotate"` or app-to-app **`"m": "guardian_share"` (`S3G\x01` 2-of-3 Shamir Family Guardian Remote Rescue with `0` server key or guardian custody)** inside an **`X-Wing` hybrid `X25519 + ML-KEM-768` + `ChaCha20-Poly1305`** sealed box (`"s3nomi-pair-xwing-seal-v3"`, `1,260`-byte transcript, `nonce = [0u8; 12]`, `aad = b"S3P\x03:" || slot4`) authenticated by a **12-character `SLOT4-SAS4-PIN4` code (`K7M4-9R2W-T8X3`)**, where local CSPRNG `pin4` is **never transmitted to `s3nomi_site`** and `sas4` (`"s3nomi-pair-sas-v3"`, `74`-byte transcript) binds `pin4`, `slot4`, `app_x25519_pk`, and `blake3(app_mlkem768_ek)` locally in constant time.
  - **Connection & Rotation Envelopes (`"m": "conn"` & `"m": "rotate"`):** Opt-in Passphrase Mode ($\ge 20$ random Diceware/EFF words / $\ge 256$-bit entropy) and No-JS `POST /welcome/claim-secret?format=kit` emit `"m": "conn"` (zero `vk` on server). Key rotation (`#rotate-keys` & `POST /account/rotate-key?format=kit`) emits `"m": "rotate"` omitting `vk` and serializing `"bkt": ""` when bucket is blank so `s3nomi_app` rotates `{ ak, sk }` without overwriting an existing bucket's `vk` or active bucket.
- **Post-Quantum Outbound TLS & Minimal-Surface Stripe Integration (`src/stripe.rs`):**
  - Outbound SSR `reqwest` clients (internal `stripe` `http_client()` and split-host `admin_http_client()` in `src/main.rs`) are configured via `stripe::build_pq_rustls_client_config()` using `ssr`-gated `rustls-post-quantum` negotiating TLS 1.3 **`X25519MLKEM768` (`0x11ec`)** (`cargo audit` clean, patched past `RUSTSEC-2026-0349` and `RUSTSEC-2026-0620`), `.redirect(Policy::none())`, and `.no_proxy()` on local/WireGuard admin calls.
  - Creates hosted Stripe Subscription & Prepaid Pass Checkout Sessions (`POST /checkout` `$100/year` [`$100/yr`] / `~$8.33/mo` auto-renewing for `8.4 GiB/month` and `100 GiB/year`, plus non-renewing one-time `POST /checkout/pass` `$100 / 100 GiB / 365d` 1-Year Prepaid Pass and `$40 / 40 GiB / 6.7 GiB per 30d / 180d` 6-Month Starter Pass, enforcing `confirm_immediate_provisioning=1` waiver, optional closed-beta gate via `S3NOMI_CHECKOUT_PAUSED` [`HTTP 503` pre-Stripe + localized `/pricing` capacity banner while keeping `POST /checkout/topup`, `POST /checkout/renew`, `/billing-portal`, `/welcome`, `/account/*`, `/api/pair/*`, and `/stripe/webhook` `100%` active] and `S3NOMI_ALPHA_INVITE_CODE[_FILE]` [`Zeroizing` keyed-`BLAKE3` + `subtle::ConstantTimeEq` pre-Stripe invite verification with `HTTP 403` + IP failure backoff, `0` extra UI fields when unset], two-layer 30-country EEA exclusion + automatic `s3nomi_eea_excluded` refunds while preserving US/UK/Swiss/Ukrainian & non-EEA multi-currency cards, zero-email s3nomi accounts + Pre-Checkout Claim Ticket where any optional billing email entered on Stripe Hosted Checkout stays exclusively with Stripe, and unconditional email discard at `s3nomi_site`), secretless Top-Up Checkout Sessions (`POST /checkout/topup`, `$10` per `10 GiB` pack across `1`–`10` packs / `10`–`100 GiB`, capped at `4` cumulative packs / `+40 GiB` during an account's first `90` days and `2` packs / `$20` per transaction for `card_funding = "prepaid"`, isolated from saved `cus_*` profiles + `/welcome` metadata redaction), authenticated self-service Pass Renewal (`POST /checkout/renew`, requiring both `AKIA...` and `AWS_SECRET_ACCESS_KEY`), `POST /account/status` live usage/UTC/rescue queries, `POST /billing-portal`, and `POST /account/rotate-key` (`300s` per-tenant cooldown + uniform `401` anti-oracle responses).
  - Verifies `POST /stripe/webhook` requests using constant-time HMAC-SHA256 (`Stripe-Signature` v1, `subtle::ConstantTimeEq`, `300s` replay window), queueing paid/promo subscriptions, top-ups, delayed bank/SEPA/ACH checkouts (`.awaiting.jsonl`), annual renewals, and chargeback/refund/cancellation/payment-failure revocations (`"PaymentRevoked"` vs `"LapsedNaturalExpiry"` vs `"SuspendedAbuse"`), while `StripeLookupGuard` protects Stripe's `100 req/s` live API limit.
- **Idempotent Mode-`0600` Order Queue, `QueueRetentionPolicy` Compaction & One-Time Secret Burn (`src/orders.rs`):**
  - Single-writer MPSC `OrderQueue` writes mode-`0600` (`O_NOFOLLOW`) `orders.jsonl` with `sync_all()`, parent-directory `fsync`, UTF-8/NUL crash-tail repair, `(dev, ino)` unlinked-inode reopening, `(byte_len, fnv1a64)` incremental `ResultsCache` fingerprinting, bounded `BoundedDedupSet` memory, count-bounded queue compaction (`orders.jsonl` > `2,048` completed -> `512` + `.archive.jsonl`/`.archive.1.jsonl`, `.processed` > `16,384` -> `4,096`, `.failed` > `2,048` -> `512`, `.awaiting.jsonl` `45d` prune) + `24h` claimed/revoked `.results.jsonl` metadata pruning (`30d` unclaimed stub retention), unconditional omission of the `"email"` key on `100%` of records, and `S3NOMI_BLIND_INDEX_KEY` (`pr1:<64-hex>`-only payment-ref blind indexing; `0` subscriber emails or email hashes) compatibility with `s3nomi_provisioner` (while keeping `tenant_id` `cus_...` unhashed for `s3nomi_app` v3's `s3nomi-v3-argon2id-tenant-salt` salt).
  - Non-destructive `GET /welcome` (`SsrMode::Async`) and `GET /api/order-status` never burn secrets on passive reads; CSRF-verified `POST /welcome/claim-secret` reveals and wipes `secret_key` **at most once** under exclusive `flock(LOCK_EX)` (`S3NOMI_SECRET_TTL_SECS` default `900s`, clamped `60..=86400s`), immediately burning unclaimed secrets on deactivation.

---

## 1. Prerequisites & Fresh Machine Setup

### System & Rust Toolchain Requirements
- **Rust:** `1.85+` (Rust Edition 2024)
- **WebAssembly Target:** `wasm32-unknown-unknown`
- **`cargo-leptos` & `cargo-audit`:** Dual-target SSR/WASM build orchestrator and RustSec supply-chain advisory verifier

Install the prerequisites on a fresh computer:

```bash
# 1. Install Rust (if not already installed)
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
source "$HOME/.cargo/env"

# 2. Add the WebAssembly compilation target
rustup target add wasm32-unknown-unknown

# 3. Install cargo-leptos and cargo-audit
cargo install --locked cargo-leptos cargo-audit
```

---

## 2. Building, Running & Testing

### Local Development Mode (No Live Stripe Keys Required)
When `LEPTOS_ENV=DEV` in debug builds, missing Stripe and admin-token environment variables are logged as warnings rather than fatal startup errors:

```bash
# Run with live reload on http://127.0.0.1:3000 (reload port 3001)
LEPTOS_ENV=DEV cargo leptos watch
```

Or compile and run the SSR server directly with Cargo (`LEPTOS_OUTPUT_NAME` defaults automatically to `s3nomi_site`, and `/pkg/s3nomi_site.css`, `/favicon.svg`, and `/robots.txt` serve directly from embedded assets even without `target/site/`):

```bash
LEPTOS_ENV=DEV cargo run --features ssr

# Release builds (`--release`) default to strict production validation unless
# `S3NOMI_ALLOW_DEV=1` is explicitly set (and no live Stripe keys or `S3NOMI_DEVNET=false` are present):
LEPTOS_ENV=DEV S3NOMI_ALLOW_DEV=1 cargo run --release --features ssr
```

### Production Build & Execution
Build the optimized Axum SSR server binary (`rustls-post-quantum` enabled) and size-optimized WebAssembly bundle (`wasm-release` profile with `opt-level = "z"`, LTO, pure-Rust client crypto):

```bash
cargo leptos build --release
```

Run in production mode (requires valid live Stripe keys, a public `https://` `SITE_URL`, at least one verified primary-platform digest among `S3NOMI_SHA256_{LINUX,MACOS,WINDOWS,ANDROID}`, non-default 64-hex `S3NOMI_BLIND_INDEX_KEY[_FILE]`, and the local/WireGuard `s3nomi` admin bearer token):

```bash
export LEPTOS_ENV=PROD
export LEPTOS_OUTPUT_NAME="s3nomi_site"
export LEPTOS_SITE_ADDR="127.0.0.1:3000"
export LEPTOS_SITE_ROOT="/var/www/s3nomi_site/target/site"
export LEPTOS_SITE_PKG_DIR="pkg"
export S3NOMI_DEVNET="false"
export SITE_URL="https://s3nomi.net"
export S3NOMI_PUBLIC_ENDPOINT="https://s3.s3nomi.net"
export S3NOMI_WEB_APP_URL="https://app.s3nomi.net"
export S3NOMI_SHA256_LINUX="REPLACE_WITH_64_HEX_SHA256"
export S3NOMI_SHA256_MACOS="REPLACE_WITH_64_HEX_SHA256"
export S3NOMI_SHA256_WINDOWS="REPLACE_WITH_64_HEX_SHA256"
export S3NOMI_SHA256_ANDROID="REPLACE_WITH_64_HEX_SHA256"
export S3NOMI_BLIND_INDEX_KEY_FILE="/etc/s3nomi/blind_index.key"
export STRIPE_SECRET_KEY="rk_live_REPLACE_WITH_LIVE_KEY"
export STRIPE_WEBHOOK_SECRET="whsec_REPLACE_WITH_LIVE_WEBHOOK_SECRET"
export S3NOMI_ADMIN_URL="http://127.0.0.1:8080"
export S3NOMI_ADMIN_TOKEN="REPLACE_WITH_SHARED_ADMIN_BEARER_TOKEN"
export ORDERS_FILE="/var/lib/s3nomi_site/orders.jsonl"

./target/release/s3nomi_site
```

### Running the Test & Audit Suite
Run formatting, Clippy lints (across both `ssr` and `wasm32-unknown-unknown` `hydrate` targets), the unit/SSR/pairing/i18n/WCAG/TLS/concurrency test suite, startup validation, and supply-chain audit:

```bash
cargo fmt --all -- --check
cargo clippy --all-targets --features ssr -- -D warnings
cargo check --lib --target wasm32-unknown-unknown --no-default-features --features hydrate
cargo clippy --lib --target wasm32-unknown-unknown --no-default-features --features hydrate -- -D warnings
cargo test --features ssr
cargo test --release --test startup_validation --features ssr
cargo audit --deny warnings
```

---

## 3. Environment Variables Reference

| Variable | Default | Required in Prod | Description |
| :--- | :--- | :---: | :--- |
| `LEPTOS_ENV` | `DEV` | Yes (`PROD`) | Set to `DEV` for local debug builds or `PROD` to enforce strict production checks (release builds default to strict production checks unless `S3NOMI_ALLOW_DEV=1`) |
| `S3NOMI_ALLOW_DEV` | `0` | Must be unset/`0` | Explicit opt-in (`1` / `true`) allowing a release binary (`--release`) to run in local/VM `DEV` mode when no live Stripe keys or `S3NOMI_DEVNET=false` are set |
| `S3NOMI_DEVNET` | Unset | Optional (`false`) | When set to `false` / `0` (e.g., when sharing `/etc/s3nomi/s3nomi.env`), forces strict production validation and requires `LEPTOS_ENV=PROD`. When truthy (`1`/`true`), automatically enables invitation-only alpha mode (`<meta name="s3nomi-devnet-alpha" content="true">`), renders the global 6-locale "Alpha Test Mode Only" banner, opens the pre-checkout invitation & disclaimer modal (offering Stripe Test Sandbox or `skip_stripe: true` -> `cs_test_skip_*` direct claim), and switches Stripe credentials to sandbox keys (`STRIPE_TEST_SECRET_KEY`, `STRIPE_TEST_PUBLISHABLE_KEY`, `STRIPE_TEST_WEBHOOK_SECRET`, and test price/portal IDs) |
| `LEPTOS_OUTPUT_NAME` | `s3nomi_site` | Optional | Base filename of compiled WASM/JS bundles (`<LEPTOS_OUTPUT_NAME>.js` and `<LEPTOS_OUTPUT_NAME>_bg.wasm`) |
| `LEPTOS_SITE_ADDR` | `127.0.0.1:3000` | Optional | Socket address the Axum HTTP server binds to (e.g., `127.0.0.1:3000` behind local Caddy) |
| `LEPTOS_SITE_ROOT` | `target/site` | Optional | Directory containing compiled static assets and WASM/CSS bundles |
| `LEPTOS_SITE_PKG_DIR` | `pkg` | Optional | Subdirectory inside `LEPTOS_SITE_ROOT` holding `wasm-bindgen` output |
| `LEPTOS_RELOAD_PORT` | `3001` | Optional | Local WebSocket live-reload port used by `cargo-leptos` in `DEV` mode |
| `LEPTOS_RELOAD_EXTERNAL_PORT` | None | Optional | Optional external live-reload WebSocket port override (reflected in `DEV` `LEPTOS_WATCH` CSP `connect-src`) |
| `LEPTOS_RELOAD_WS_PROTOCOL` | `ws` | Optional | Live-reload WebSocket protocol (`ws` or `wss`) in `DEV` mode |
| `LEPTOS_WATCH` | Unset | Must be unset | Set automatically by `cargo leptos watch` in non-production builds to allow localhost reload WebSockets in CSP `connect-src` |
| `LEPTOS_NOT_FOUND_PATH` | `/404` | Optional | Fallback not-found path setting passed into `LeptosOptions` |
| `LEPTOS_HASH_FILES` | `false` | Optional | Enable hashed asset filenames via `LeptosOptions` (`true` / `false`) |
| `LEPTOS_HASH_FILE_NAME` | `hash.txt` | Optional | Hash manifest filename inside `LEPTOS_SITE_ROOT` when `LEPTOS_HASH_FILES=true` |
| `SERVER_FN_PREFIX` | None | Optional | Optional custom route prefix override for Leptos `#[server]` endpoints |
| `DISABLE_SERVER_FN_HASH` | Unset | Optional | Presence flag disabling Leptos server-function URL hash suffixes |
| `SERVER_FN_MOD_PATH` | Unset | Optional | Presence flag enabling module-path inclusion in Leptos server-function URLs |
| `SITE_URL` | `http://127.0.0.1:3000` | Yes (`https://...`) | Public base origin URL (`https://s3nomi.net`) used for Stripe Checkout redirects, canonical/OpenGraph/hreflang URLs, and strict same-origin CSRF checks |
| `STRIPE_SECRET_KEY` | None | Yes (`sk_live_...` / `rk_live_...`) | Stripe API secret or restricted key fallback when `STRIPE_SECRET_KEY_FILE` is unset, for creating Checkout, automatic EEA refund, and Billing Portal Sessions over hybrid-PQ TLS 1.3 (`X25519MLKEM768`) |
| `STRIPE_SECRET_KEY_FILE` | None | Optional (`PROD` alternative) | Path (e.g., `/run/s3nomi-secrets-site/stripe_secret_key.key`) to a regular non-symlink file (`O_NOFOLLOW`, `<= 4 KiB`) containing `STRIPE_SECRET_KEY`; conflicts with a differing `STRIPE_SECRET_KEY` fail closed |
| `STRIPE_WEBHOOK_SECRET` | None | Yes (`whsec_...`) | Stripe Webhook signing secret fallback when `STRIPE_WEBHOOK_SECRET_FILE` is unset, for verifying `POST /stripe/webhook` payloads |
| `STRIPE_WEBHOOK_SECRET_FILE` | None | Optional (`PROD` alternative) | Path (e.g., `/run/s3nomi-secrets-site/stripe_webhook_secret.key`) to a regular non-symlink file (`O_NOFOLLOW`, `<= 4 KiB`) containing `STRIPE_WEBHOOK_SECRET`; conflicts with a differing `STRIPE_WEBHOOK_SECRET` fail closed |
| `STRIPE_API_BASE` | `https://api.stripe.com` | Optional (`https://...`) | Base origin URL for Stripe's REST API (overridable for local mock testing in `DEV` mode) |
| `STRIPE_PRICE_ID` | None | Optional (`price_...`) | Optional pre-created Stripe Price ID for the annual plan; if omitted, inline `price_data` (`$100/yr` for `100 GiB/yr`, `8.4 GiB/30d`) is used |
| `STRIPE_PASS_PRICE_ID` | None | Optional (`price_...`) | Optional pre-created Stripe one-time Price ID for the 1-Year Prepaid Pass (`POST /checkout/pass` & `POST /checkout/renew`, `mode: "payment"`); if omitted, inline `price_data` (`$100` for `100 GiB/yr`, `8.4 GiB/30d`, `365` days) is used |
| `STRIPE_STARTER_PASS_PRICE_ID` | None | Optional (`price_...`) | Optional pre-created Stripe one-time Price ID for the 6-Month Starter Pass (`POST /checkout/pass` `plan=starter` & `POST /checkout/renew`, `mode: "payment"`); if omitted, inline `price_data` (`$40` for `40 GiB`, `6.7 GiB/30d`, `180` days) is used |
| `STRIPE_TOPUP_PRICE_ID` | None | Optional (`price_...`) | Optional pre-created Stripe Price ID for the `10 GiB` top-up; if omitted, inline `price_data` (`$10` per `10 GiB` top-up) is used |
| `STRIPE_PORTAL_CONFIG_ID` | None | Optional (`bpc_...`) | Optional Stripe Billing Portal Configuration ID passed to `POST /v1/billing_portal/sessions` on `POST /billing-portal` |
| `STRIPE_PORTAL_LOGIN_URL` | None | Optional (`https://...`) | Optional custom Stripe-hosted Customer Portal URL origin allowlist (`https://...`) for CSP `form-action` (unused by zero-email UI; Billing Portal sessions authenticate strictly via `AWS_ACCESS_KEY_ID` + `AWS_SECRET_ACCESS_KEY`) |
| `STRIPE_AUTOMATIC_TAX` | `false` | Optional (`true` in `PROD` with tax-exclusive prices) | Set to `true` / `1` to send `automatic_tax[enabled]=true` on all 4 Checkout Session builders and `customer_update[address]=auto` iff `customer` is bound |
| `STRIPE_PUBLISHABLE_KEY` | None | Optional (`pk_live_...` in `PROD`) | Optional non-secret Stripe publishable key (`pk_live_...` / `pk_test_...`, emitted via `<meta name="s3nomi-stripe-pk">`) enabling embedded zero-email Stripe.js `Payment Element` checkouts on `/` and `/pricing` (`https://js.stripe.com/v3/` lazy-loaded only on checkout initiation; optional client-only receipt email sent directly browser -> Stripe and never received by `s3nomi_site`; `wallets.link: 'never'`; No-JS Hosted Checkout fallback preserved) |
| `STRIPE_TEST_SECRET_KEY` | None | Optional (devnet only) | Stripe sandbox secret/restricted key (`sk_test_...` / `rk_test_...`) automatically selected when `S3NOMI_DEVNET=true` (`1`/`true`); any active `sk_live_`/`rk_live_` key fails devnet startup closed |
| `STRIPE_TEST_SECRET_KEY_FILE` | None | Optional (devnet alternative) | Path to a regular non-symlink file (`O_NOFOLLOW`, `<= 4 KiB`) containing `STRIPE_TEST_SECRET_KEY` when `S3NOMI_DEVNET=true` |
| `STRIPE_TEST_PUBLISHABLE_KEY` | None | Optional (devnet only) | Stripe sandbox publishable key (`pk_test_...`) automatically selected when `S3NOMI_DEVNET=true`; any active `pk_live_` key fails devnet startup closed |
| `STRIPE_TEST_WEBHOOK_SECRET` | None | Optional (devnet only) | Stripe sandbox webhook signing secret (`whsec_...`) automatically selected when `S3NOMI_DEVNET=true` |
| `STRIPE_TEST_WEBHOOK_SECRET_FILE` | None | Optional (devnet alternative) | Path to a regular non-symlink file (`O_NOFOLLOW`, `<= 4 KiB`) containing `STRIPE_TEST_WEBHOOK_SECRET` when `S3NOMI_DEVNET=true` |
| `STRIPE_TEST_PRICE_ID` | None | Optional (devnet only) | Sandbox Stripe Price ID for the annual auto-renew plan when `S3NOMI_DEVNET=true` |
| `STRIPE_TEST_PASS_PRICE_ID` | None | Optional (devnet only) | Sandbox Stripe Price ID for the 1-Year Prepaid Pass when `S3NOMI_DEVNET=true` |
| `STRIPE_TEST_STARTER_PASS_PRICE_ID` | None | Optional (devnet only) | Sandbox Stripe Price ID for the 6-Month Starter Pass when `S3NOMI_DEVNET=true` |
| `STRIPE_TEST_TOPUP_PRICE_ID` | None | Optional (devnet only) | Sandbox Stripe Price ID for the `10 GiB` top-up when `S3NOMI_DEVNET=true` |
| `STRIPE_TEST_PORTAL_CONFIG_ID` | None | Optional (devnet only) | Sandbox Stripe Billing Portal Configuration ID (`bpc_...`) when `S3NOMI_DEVNET=true` |
| `S3NOMI_ADMIN_URL` | `http://127.0.0.1:8080` | Validated (default local/WireGuard) | Base origin URL of the `s3nomi` admin server (`127.0.0.0/8`, `::1`, RFC 1918, IPv6 ULA `fc00::/7`, or RFC 6598 `100.64.0.0/10` WireGuard tunnel; falls back to `S3NOMI_BIND` port when unset) |
| `S3NOMI_BIND` | `127.0.0.1:8080` | Optional | Optional fallback socket address read to derive the local admin port when `S3NOMI_ADMIN_URL` is unset |
| `S3NOMI_ADMIN_TOKEN` | None | Yes | Shared bearer token fallback when `S3NOMI_ADMIN_TOKEN_FILE` is unset (`/_s3nomi/admin/onboard`) for fail-closed top-up validation, account status, Billing Portal auth, S3 key rotation, and unclaimed async secret recovery |
| `S3NOMI_ADMIN_TOKEN_FILE` | None | Optional (`PROD` alternative) | Path (e.g., `/run/s3nomi-secrets-site/admin_token.key`) to a regular non-symlink file (`O_NOFOLLOW`, `<= 4 KiB`) containing `S3NOMI_ADMIN_TOKEN`; conflicts with a differing `S3NOMI_ADMIN_TOKEN` fail closed |
| `S3NOMI_BLIND_INDEX_KEY` | Devnet default (`DEV` only) | Yes (`PROD`: 64-hex) | 32-byte (`64`-hex) keyed-`BLAKE3` blind-index key matching `s3nomi_provisioner` when resolving `pr1:<64-hex>` blind-indexed sidecar markers across `orders.jsonl`, `.results.jsonl`, `.awaiting.jsonl`, and `.processed` (mandatory non-zero, non-default in production) |
| `S3NOMI_BLIND_INDEX_KEY_FILE` | None | Optional (`PROD` alternative) | Path to a regular non-symlink file (`O_NOFOLLOW`, `<= 4 KiB`) containing the `64`-hex `S3NOMI_BLIND_INDEX_KEY` when `S3NOMI_BLIND_INDEX_KEY` is unset; conflicts with a differing `S3NOMI_BLIND_INDEX_KEY` fail closed |
| `S3NOMI_TRUSTED_PROXY_CIDRS` | Unset (loopback-only) | Optional | Optional comma-separated IPv4/IPv6 CIDR list (e.g., `100.64.0.0/10` for split-host WireGuard) trusted to supply `X-Real-IP` / rightmost `X-Forwarded-For` to `extract_canonical_client_ip` (loopback-only metrics/admin guards still reject forwarded headers) |
| `S3NOMI_PUBLIC_ENDPOINT` | `https://s3.s3nomi.net` | Optional (`https://...`) | Default public S3 gateway endpoint URL shown on `/welcome`, `.s3nomi-kit`, and `s3nomi-credentials.env` when `results.jsonl` omits `endpoint_url` |
| `S3NOMI_WEB_APP_URL` | `https://app.s3nomi.net` | Validated (default `https://app.s3nomi.net`) | Public URL of the `s3nomi_app` WebAssembly Zero-Knowledge Vault linked from `/`, `/download`, `/welcome`, and permitted as the scoped CORS origin strictly on `/api/pair/*` and JSON `POST /account/rotate-key` (on `S3NOMI_DEVNET=true` localhost `127.0.0.1`/`localhost`, automatically routes to `http://<loopback_host>:18088` when unset) |
| `S3NOMI_RELEASES_BASE_URL` | `https://releases.s3nomi.net/v1.0.5` | Validated (default derives from `S3NOMI_APP_VERSION`) | Base URL for direct `s3nomi_app` / `s3nomi-cli` binary downloads, `SHA256SUMS`, and `release-manifest.v1.json` rendered on `/download` (on `S3NOMI_DEVNET=true` localhost, defaults to `http://<loopback_host>:18088/releases/v<S3NOMI_APP_VERSION>/...`; production derives `https://releases.s3nomi.net/v<S3NOMI_APP_VERSION>`; GitHub Releases overrides resolve `release-manifest.v1.json` on `releases.s3nomi.net`) |
| `S3NOMI_RELEASE_MANIFEST_URL` | Derived (`releases.s3nomi.net`) | Optional (`https://...`) | Optional explicit URL override for the signed `release-manifest.v1.json` attestation manifest rendered on `/download#verify` |
| `S3NOMI_APP_VERSION` | `1.0.5` | Validated (default `MAJOR.MINOR.PATCH`) | Semantic version string for `s3nomi_app` and `s3nomi-cli` release artifacts (`s3nomi-app-{ver}-...`, `s3nomi-cli-{ver}-...`) rendered on `/download` |
| `S3NOMI_IOS_APP_URL` | None | Optional (`https://...`) | Optional Apple App Store / TestFlight URL for the native iOS & iPadOS app on `/download` (falls back to mobile Safari Web Vault when unset) |
| `S3NOMI_SHA256_LINUX` | None | Staggered (`PROD`: `>= 1` of 4 primary 64-hex) | Pinned SHA-256 digest displayed inline on `/download` for the Linux x86_64 `.AppImage` binary (when omitted during a staggered `PROD` release, startup logs a warning and keeps the card disabled with Web Vault fallback) |
| `S3NOMI_SHA256_MACOS` | None | Staggered (`PROD`: `>= 1` of 4 primary 64-hex) | Pinned SHA-256 digest displayed inline on `/download` for the macOS Universal `.dmg` image (when omitted during a staggered `PROD` release, startup logs a warning and keeps the card disabled with Web Vault fallback) |
| `S3NOMI_SHA256_WINDOWS` | None | Staggered (`PROD`: `>= 1` of 4 primary 64-hex) | Pinned SHA-256 digest displayed inline on `/download` for the Windows x86_64 portable single-file `.exe` binary (when omitted during a staggered `PROD` release, startup logs a warning and keeps the card disabled with Web Vault fallback) |
| `S3NOMI_SHA256_ANDROID` | None | Staggered (`PROD`: `>= 1` of 4 primary 64-hex) | Pinned SHA-256 digest displayed inline on `/download` for the signed Android `.apk` package (when omitted during a staggered `PROD` release, startup logs a warning and keeps the card disabled with Web Vault fallback) |
| `S3NOMI_SHA256_CLI` | None | Optional (64-hex) | Optional pinned SHA-256 digest displayed inline on `/download` for the standalone `s3nomi-cli` Linux x86_64 `.tar.gz` verifier archive (alias/companion to `S3NOMI_SHA256_CLI_LINUX`; differing values fail closed) |
| `S3NOMI_SHA256_CLI_LINUX` | None | Optional (64-hex) | Optional pinned SHA-256 digest for `s3nomi-cli-{ver}-linux-x86_64.tar.gz` (matches `S3NOMI_SHA256_CLI` if both are set; conflicts fail closed) |
| `S3NOMI_SHA256_CLI_MACOS` | None | Optional (64-hex) | Optional pinned SHA-256 digest displayed inline on `/download` for the standalone `s3nomi-cli` macOS Universal `.tar.gz` verifier archive |
| `S3NOMI_SHA256_CLI_WINDOWS` | None | Optional (64-hex) | Optional pinned SHA-256 digest displayed inline on `/download` for the standalone `s3nomi-cli` Windows x86_64 `.zip` verifier archive |
| `LEGAL_COMPANY_NAME` | `s3nomi LLC` | Validated (default non-empty, no placeholders) | Legal entity name rendered across `/terms`, `/privacy`, `/law-enforcement`, and page footers |
| `LEGAL_COMPANY_ADDRESS` | `Bremerton, WA` | Validated (default non-empty, no placeholders) | Physical/mailing address rendered on `/terms`, `/privacy`, `/law-enforcement`, and page footers |
| `LEGAL_GOVERNING_STATE` | `the State of Washington` | Validated (default non-empty, no placeholders) | Governing law jurisdiction rendered in `/terms` and `/law-enforcement` |
| `LEGAL_CONTACT_EMAIL` | `info@s3nomi.net` | Validated (default matches `SITE_URL` domain) | Legal, privacy, credential-compromise, and support email rendered across legal/support pages and footers (alongside `dmca@s3nomi.net` per `17 U.S.C. § 512(c)(2)` and `stop@s3nomi.net` for statutory abuse takedowns) |
| `LEGAL_ALLOW_EXTERNAL_EMAIL_DOMAIN` | `false` | Optional | Set to `true` only if `LEGAL_CONTACT_EMAIL` intentionally uses a domain distinct from `SITE_URL` |
| `ORDERS_FILE` | `data/orders.jsonl` | Optional | File path where verified subscription, top-up, renewal, and revocation order records are appended (`0600`; `.gitignore` excludes `*.jsonl`, `*.jsonl.*`, and `*.lock` except `!Cargo.lock`) |
| `S3NOMI_SECRET_TTL_SECS` | `900` | Optional | Maximum lifetime in seconds (clamped to `60`–`86400`) before unclaimed `secret_key` entries in `orders.jsonl.results.jsonl` are scrubbed |
| `S3NOMI_CHECKOUT_PAUSED` | `false` | Optional | Set to `true` / `1` to pause new-account `POST /checkout` & `POST /checkout/pass` (`HTTP 503`) and render a localized beta-capacity banner on `/pricing` while keeping `POST /checkout/topup`, `POST /checkout/renew`, `/billing-portal`, `/welcome`, `/account/*`, `/api/pair/*`, and `/stripe/webhook` `100%` active |
| `S3NOMI_ALPHA_INVITE_CODE` | None | Optional (mandatory fail-closed on devnet) | Single or comma-separated alpha/closed-beta invite code(s) fallback when `S3NOMI_ALPHA_INVITE_CODE_FILE` is unset. Supports shared multi-use codes (`ALPHA-TEAM-2026`) and single-use per-user codes prefixed with `once:` (`once:ALPHA-ALICE-01`, recorded as keyed-`BLAKE3` digests in mode-`0600` `<ORDERS_FILE>.invites.used`). Hashed into `Zeroizing` keyed-`BLAKE3` digests and verified via `subtle::ConstantTimeEq` pre-Stripe (`HTTP 403` + IP failure backoff; zero extra UI fields when unset/empty outside devnet) |
| `S3NOMI_ALPHA_INVITE_CODE_FILE` | None | Optional (devnet alternative) | Path (e.g., `/run/s3nomi-secrets-site/beta_invite_code.key`) to a regular non-symlink file (`O_NOFOLLOW`, `<= 4 KiB`) containing 1 or comma-separated shared or single-use `once:` alpha/closed-beta invite codes; conflicts with a differing `S3NOMI_ALPHA_INVITE_CODE` fail closed |
| `RUST_LOG` | `warn,s3nomi_site=info` | Optional | Zero-PII tracing log filter directive (never logs client IPs, `cs_...` tokens, customer emails, or bucket names) |

---

## 4. Sibling Repository Workflow (`../s3nomi`, `../s3nomi_app`, `../bigger_picture`)

`s3nomi_site` is **completely standalone** at compile time and runtime—it does **not** require any sibling repositories to build, test, or serve traffic.

In a full s3nomi deployment, `s3nomi_site` integrates with the **`s3nomi`** gateway & provisioner (`../s3nomi`), the **`s3nomi_app`** cross-platform client (`../s3nomi_app`), and the **`bigger_picture`** formal verification workspace (`../bigger_picture`):

### 1. Webhook & Fallback Order Queue (`ORDERS_FILE`)
When Stripe delivers a verified webhook to `POST /stripe/webhook` (or when `GET /welcome?session_id=cs_...` reconciles a paid session ahead of the webhook), `s3nomi_site` unconditionally discards `customer_details.email`, `customer_email`, `billing_details.email`, `receipt_email`, and `metadata.email` across all checkouts and all 6 Stripe webhook event families, durably appending mode-`0600` JSONL records with the `"email"` key omitted entirely on `100%` of lines to `ORDERS_FILE` (default `data/orders.jsonl`, `/var/lib/s3nomi_site/orders.jsonl` in production):

```json
{"access_key_id":null,"customer":"cus_...","event_id":"evt_...","monthly_quota_gb":"8.4","order_type":"subscription","quota_gb":"100","session_id":"cs_live_...","status":"pending_provisioning","subscription":"sub_..."}
{"access_key_id":"AKIA...","customer":"cus_...","event_id":"evt_...","monthly_quota_gb":null,"order_type":"topup","quota_gb":"20","secret_authenticated":false,"session_id":"cs_live_...","status":"pending_provisioning","subscription":null}
{"access_key_id":null,"customer":"cus_...","event_id":"evt_...","invoice_id":"in_...","monthly_quota_gb":"8.4","order_type":"renewal","quota_gb":"100","status":"pending_provisioning","subscription":"sub_..."}
{"access_key_id":"AKIA...","charge_id":"ch_...","customer":"cus_...","deactivation_reason":null,"dispute_id":null,"event_id":"evt_...","invoice_id":null,"monthly_quota_gb":null,"order_type":"revoke_topup","payment_intent_id":"pi_...","quota_gb":"20","reason":"charge_refunded","revocation_id":"refund:ch_...","session_id":null,"status":"pending_provisioning","subscription":null,"target_invoice_id":null,"target_session_id":"cs_live_..."}
```

Disputes (`charge.dispute.created`), refunds (`charge.refunded`), terminated subscriptions (`customer.subscription.deleted`), and recurring renewal payment failures (`invoice.payment_failed` with `billing_reason == "subscription_cycle"`, deferring deactivation while `next_payment_attempt` Smart Retries remain pending) append `"order_type": "deactivate"`, `"order_type": "revoke_renewal"`, or `"order_type": "revoke_topup"` (including proportional delta-based partial top-up refunds keyed by cumulative `amount_refunded`) records keyed by `revocation_id` (`target_session_id` / `target_invoice_id`) while immediately burning any unclaimed `secret_key` in `<ORDERS_FILE>.results.jsonl`.

### 2. Automated Provisioning Daemon (`s3nomi-onboard --watch-orders` — Primary Production Workflow)
In production (`../s3nomi/deploy.sh`, supervised as `s3nomi_provisioner`), the `onboard` binary from `../s3nomi` (`/usr/local/bin/s3nomi-onboard`) runs continuously with `--watch-orders` against the live `s3nomi` loopback or WireGuard (`100.64.0.0/10`) admin endpoint (`POST /_s3nomi/admin/onboard`), minting opaque CSPRNG `sn-<16-char-base32>` default buckets and indexing persistent billing correlations strictly via keyed-`BLAKE3` (`pr1:<64-hex>`) payment-reference blind digests (`0` subscriber email addresses or email hashes stored anywhere):

```bash
export S3NOMI_DEVNET="false"
export S3NOMI_ADMIN_TOKEN="REPLACE_WITH_SHARED_ADMIN_BEARER_TOKEN"
export S3NOMI_BLIND_INDEX_KEY_FILE="/etc/s3nomi/blind_index.key"

/usr/local/bin/s3nomi-onboard \
  --watch-orders /var/lib/s3nomi_site/orders.jsonl \
  --admin-url http://127.0.0.1:8080 \
  --endpoint-url https://s3.s3nomi.net \
  --devnet=false
```

`s3nomi-onboard --watch-orders` coordinates with `s3nomi_site` through mode-`0600` (`O_NOFOLLOW`) sidecars next to `ORDERS_FILE` without needing `S3NOMI_SERVER_KEY` or `STRIPE_SECRET_KEY` in the provisioner's environment:
- **`<ORDERS_FILE>.results.jsonl` & `<ORDERS_FILE>.results.lock`:** Provisioned `subscription`, `topup`, and `renewal` outcomes (synchronized under advisory `flock`, keeping `tenant_id` `cus_...` unhashed for `s3nomi_app` v3 Argon2id vault salting). `/welcome?session_id=cs_...` reads non-secret metadata under `LOCK_SH`, and `POST /welcome/claim-secret` atomically reveals and wipes `secret_key` under `LOCK_EX` (unclaimed `secret_key` fields scrub automatically after `S3NOMI_SECRET_TTL_SECS`, claimed/revoked entries prune to compact tombstones after `24h` with `30d` unclaimed stub retention, and `ResultsCache` `(byte_len, fnv1a64)` / `OrderQueue` `(dev, ino)` re-sync seamlessly across compactions).
- **`<ORDERS_FILE>.processed`, `<ORDERS_FILE>.failed`, & `<ORDERS_FILE>.failed.1`:** Idempotent `event_id` completion log (`pr1:` compatible) and rotated dead-letter logs (secrets redacted) for permanent `400`/`422` errors after 5 attempts.
- **`<ORDERS_FILE>.awaiting.jsonl`, `.archive.jsonl` / `.archive.1.jsonl`, & `.corrupt` / `.corrupt.1`:** Delayed bank/SEPA/ACH payment state (`"awaiting_payment"`, re-checked against Stripe after `60s`), secretless top-up & EEA-refund markers, 2-generation `4 MiB` rotated completed-order archives, and `1 MiB` quarantined crash-truncated fragments alongside automatic zero-overwriting sweeps of crash-orphaned `.tmp.*` files.

### 3. Manual One-Shot Administrative Onboarding (Out-of-Band / Comp Accounts Only)
> **Important production caveats:**
> 1. `s3nomi-onboard` defaults `--devnet` to `true` unless **`--devnet=false`** (or `S3NOMI_DEVNET=false`) is explicitly passed—omitting `--devnet=false` encrypts tenant secrets with the devnet key instead of `S3NOMI_SERVER_KEY`!
> 2. Opening `--db /var/lib/s3nomi/s3nomi.db` directly conflicts with a running `s3nomi` daemon's `16`-keyspace Fjall lock unless **`--admin-url http://127.0.0.1:8080`** and **`S3NOMI_ADMIN_TOKEN`** (or `--admin-token`) are supplied.
> 3. One-shot CLI runs print credentials to stdout rather than writing `<ORDERS_FILE>.results.jsonl`, so **never** use manual one-shot runs to fulfill website Stripe checkouts.

To manually provision an out-of-band tenant with an opaque `sn-<16-char-base32>` bucket against a running production `s3nomi` gateway with zero downtime:

```bash
cd ../s3nomi
S3NOMI_ADMIN_TOKEN="REPLACE_WITH_SHARED_ADMIN_BEARER_TOKEN" \
  cargo run --release --bin onboard -- \
  --devnet=false \
  --admin-url http://127.0.0.1:8080 \
  --endpoint-url https://s3.s3nomi.net \
  --tenant "cus_..." \
  --bucket "sn-a7k9m2p4q8r3t5v2" \
  --quota-gb 100
```

### 4. Client Onboarding (`../s3nomi_app`), Post-Quantum BYO-CSE & Formal Verification (`../bigger_picture`)
- **`../s3nomi_app` & `s3nomi-cli` (`MIT OR Apache-2.0`):** Subscribers download native binaries (`Linux`, `macOS`, `Windows`, `Android`, `iOS`), the shared-core `s3nomi-cli` (`audit-web`, `self-verify`, with native path-style defaults), or launch the WebAssembly Vault (`https://app.s3nomi.net`) from `/download` and claim their account in one gesture via Mode A single-`<path>` inline SVG QR (`s3nomi://claim/v1#...`), Mode B1 `.s3nomi-kit` / `s3nomi-kit-v1:...` token (+ 24-word BIP-39 recovery phrase inside `<ol class="bip39-list" role="list" dir="ltr" lang="en">`), or Mode B2 **12-character `SLOT4-SAS4-PIN4` hybrid-PQ cross-device pairing (`K7M4-9R2W-T8X3`)**, encrypting object payloads (`S3N\x03` 8 MiB STREAM ChaCha20-Poly1305) and paths (prefix-preserving SIV, `"pm": "siv"`, enabled by default across both `s3nomi_app` and `s3nomi-cli`) automatically. Native binaries are verified offline against 2-of-2 `Ed25519 + ML-DSA-65` `release-manifest.v1.json` + the Autonomi `ML-DSA-65` `Pointer`, whereas high-assurance Web Vault users can verify live bundles via `s3nomi-cli audit-web https://app.s3nomi.net`. Both `s3nomi_app` and `s3nomi-cli` share default prefix-preserving SIV path/filename encryption; external S3 CLIs and SDKs targeting `https://s3.s3nomi.net` should explicitly configure path-style addressing (`aws configure set default.s3.addressing_style path`, `rclone` `force_path_style = true`, `restic` `-o s3.bucket-lookup=path`, `boto3` `s3={"addressing_style": "path"}`, while `s3nomi-cli` uses path-style defaults natively) to avoid virtual-hosted `{bucket}.s3.s3nomi.net` TLS hostname errors, and pair opaque `sn-<16-char-base32>` buckets with `rclone crypt` (`filename_encryption = standard`), opt-in `--require-opaque-keys`, and hybrid post-quantum `age-keygen -pq` (`age1pq1...` `X25519 + ML-KEM-768`) recipients (or `age -p` / Master Passphrase Mode with `>= 20` random Diceware/EFF words / `>= 256`-bit entropy under Grover's `2^(n/2)` bound). Gateway disaster-recovery commits use hybrid `X25519 + ML-KEM-768` (`FIPS 203`) sealed boxes anchored by an `ML-DSA-65` (`FIPS 204`) Autonomi `Pointer` with a `100%` offline 32-byte decryption seed, while public docs disclose the 3 remaining external classical boundaries (`WebPKI ACME X.509` leaf signatures, `Arbitrum One` `secp256k1` gas wallet signatures, and external `BYO-CSE` CLI cipher choice).
- **`../bigger_picture` & `../s3nomi` Transparency (`/mission`):** Documents `s3nomi`'s `16`-keyspace Fjall LSM-tree engine (auditable for a fee under an NDA for the time being, while `s3nomi_app` and `s3nomi-cli` are open-source under `MIT OR Apache-2.0`), `23`-variant hybrid-PQ `X25519 + ML-KEM-768` (`ML-DSA-65`-signed) `CommitOp` DR chain, `53` Prometheus metrics, and `1,353` unit tests alongside `bigger_picture`'s `413` headline theorems and `13,772` kernel-checked Lean 4.33.0 declarations across Layers 1–3 (`Veil` + byte-level `ant-protocol` wire spec, seL4 MCS `AARCH64` + Microkit 2.3.x 9-carrel multikernel LTS, and Sireum HAMR `.sysml`/GUMBO extraction), with transparent reporting on pre-freeze Layer 1–2 fidelity items and the clean-rewrite `ant-node-sel4` Layers 4–6 roadmap.

---

## 5. Documentation Links

- **[AGENTS.md](AGENTS.md):** Module ownership map, dual-target (`ssr` + `wasm32` `hydrate`) verification gates, and the 10 non-negotiable engineering invariants.
- **[README.md](README.md):** Architectural overview, quickstart build/test/audit commands, complete environment variable reference, and sibling repository integration guide.
- **[SPECIFICATION.md](SPECIFICATION.md):** Unabridged technical & protocol specification covering all 60 localized routes, Hyper/Tower timeouts, `check_ssr_get` pre-permit scanner rate limiting, nonce CSP, CSRF/CORS, canonical `v=1` keyless claim envelopes, `12-Character SLOT4-SAS4-PIN4` `X-Wing` `/api/pair/*` relay, `rustls-post-quantum` outbound TLS, `StripeLookupGuard`, and `QueueRetentionPolicy` bounded `OrderQueue` sidecars.
- **[SETUP.md](SETUP.md):** Local development, production `/etc/s3nomi/s3nomi_site.env` configuration, `S3NOMI_BLIND_INDEX_KEY_FILE` setup, `runit` supervision, Caddy TLS 1.3 (`X25519MLKEM768`) edge proxy, and WireGuard (`100.64.0.0/10`) split-host deployment.
- **[LAUNCH.md](LAUNCH.md):** Production build & supply-chain audit gates, Stripe Live Mode product/portal/webhook verification, `§ 512(c)(2)` agent & release checksum pinning (`S3NOMI_SHA256_*`), and end-to-end live keyless claim/pairing/rotation smoke drill.
- **[SCALING.md](SCALING.md):** Capacity thresholds, pre-permit SSR/404 rate limiting & `32 MiB` `/api/pair/*` RAM budgets, `StripeLookupGuard` API budget protection, WireGuard split-host isolation, and multi-cell `s3nomi` tenant routing.
- **[COMPLIANCE.md](COMPLIANCE.md):** Self-assessed PCI-DSS v4.0 SAQ-A hosted-checkout boundary, SOC 2 Trust Services Criteria mapping, data-minimization/erasure lifecycle controls, and WCAG 2.1 Level AAA summary.
- **[TERMS_OF_SERVICE.md](TERMS_OF_SERVICE.md):** Canonical Markdown reference for `/terms` (`s3nomi LLC`, Bremerton, WA), including binary `GiB` quotas, `3x`/`10x` bandwidth caps, Non-EEA 30-country exclusion & final-sale waiver, three-way `DeactivationReason`, DMCA `§ 512(c)`/`§ 512(c)(2)` (`dmca@s3nomi.net` / `dmca.copyright.gov`)/`§ 512(g)`/`§ 512(i)` (`3`-strike DMCA, `1`-strike malware/CSAM `stop@s3nomi.net`), hybrid-PQ DR, honest PQ claim boundaries, and HIPAA/`ePHI` prohibition.
- **[LAW_ENFORCEMENT.md](LAW_ENFORCEMENT.md):** Canonical reference for `/law-enforcement` detailing statutory legal-process guidelines (`18 U.S.C. §§ 2701–2713`, `§ 2523`, `§ 3123`, CALEA `§ 1002(b)`), `HEL1` territorial disclosures, and technical zero-possession boundaries (zero client `vk`, zero `S3G\x01` guardian custody, zero `secret_key`, zero persistent logs, and RAM-only `/api/pair/*`).
- **[SECURITY.md](SECURITY.md):** Deep-dive cryptographic & web-security architecture covering per-request 128-bit nonce CSP, strict CSRF, client-only 256-bit WASM `vk` generation, anti-honeypot `12-Character SLOT4-SAS4-PIN4` `X-Wing` `/api/pair/*` sealing, constant-time `Stripe-Signature` HMAC, `rustls-post-quantum` outbound TLS 1.3, 2-of-2 PQ release attestation, and coordinated vulnerability disclosure.
- **[THREAT_MODEL.md](THREAT_MODEL.md):** Comprehensive STRIDE/DREAD + CRQC Harvest-Now-Decrypt-Later (HNDL) + Structured-Lattice-Break + Autonomous ARTEX Scanner + Credential Theft/Chargeback + Operator Disappearance survival matrix (*"Hope for the Best, Plan for the Worst"*).
- **[PRIVACY.md](PRIVACY.md):** Canonical privacy architecture & `/privacy` reference detailing zero-cookie/zero-analytics policy across 6 locales, zero emails stored on s3nomi servers (`"email"` key omitted on `100%` of `orders.jsonl` records; optional billing email entered on Stripe Hosted Checkout stays solely with Stripe), `pr1:<64-hex>`-only blind indexing, `QueueRetentionPolicy` bounded sidecar compaction & `24h` `.results.jsonl` metadata pruning, hourly-rotated IP rate-limit digests, volatile `tmpfs` logs, and RAM-only `/api/pair/*` rendezvous.
- **[ACCESSIBILITY.md](ACCESSIBILITY.md):** VPAT / WCAG 2.1 Level AA & Level AAA conformance report detailing light/dark contrast ratios, `320px` CSS reflow, `21:1` single-`<path>` inline SVG QR codes, `<ol dir="ltr" lang="en">` BIP-39, `SLOT4-SAS4-PIN4` screen-reader speech, `@media (forced-colors: active)`, SPA route/hash focus management, and 100% No-JS progressive enhancement.
- **[CONTRIBUTING.md](CONTRIBUTING.md):** Contributor workflow for dual-target Leptos 0.8 (`ssr` + `wasm32` `hydrate`) development, pure-Rust client crypto (`src/vault_kit/*`), 6-locale `src/i18n/*` parity, accessibility/No-JS testing, `cargo audit` hygiene, and PR verification gates.
