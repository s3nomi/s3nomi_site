# S3nomi Site (`s3nomi_site`)

**`s3nomi_site`** is the official marketing, developer documentation, legal/privacy portal, and Stripe subscription & top-up checkout application for **S3nomi** — a zero-knowledge, S3-compatible cloud storage service backed by the decentralized [Autonomi](https://autonomi.com) peer-to-peer storage network.

Built in Rust (Edition 2024) using **[Leptos 0.8](https://leptos.dev)** and **[Axum 0.8](https://github.com/tokio-rs/axum)** with server-side rendering (`ssr`) and WebAssembly client hydration (`hydrate`), `s3nomi_site` provides a minimal-dependency Stripe Checkout & Webhook integration that durably queues paid customer subscriptions (`$89/year` for `8.4 GB/month` / `100 GB/year`) and one-time storage top-ups (`$10 / 10 GB`) into an idempotent JSONL provisioning log (`data/orders.jsonl`).

---

## Features & Architecture

- **Full-Stack Rust (Leptos 0.8 + Axum 0.8):**
  - Routes: Home (`/`), Pricing (`/pricing`), App Download & Web Vault (`/download`, with `/app` redirect), Developer Docs (`/docs`), Mission (`/mission`), FAQ (`/faq`), Post-Checkout Welcome (`/welcome`), Terms of Service (`/terms`), Privacy Policy (`/privacy`), and Health Check (`/healthz`).
  - Hardened HTTP response headers (per-request CSPRNG nonce `Content-Security-Policy` with `script-src 'none'` on one-time credential reveal pages, `cross-origin-opener-policy: same-origin`, `cross-origin-resource-policy: same-origin`, `strict-transport-security` in production, `x-content-type-options: nosniff`, `referrer-policy: strict-origin-when-cross-origin` / `no-referrer`, `x-frame-options: DENY`, `permissions-policy: camera=(), microphone=(), geolocation=()`), same-origin CSRF / `Sec-Fetch-Site` enforcement on all mutation routes, and bounded Hyper HTTP/1 + HTTP/2 server timeouts, Slowloris preface/body deadlines, concurrency shedding, and `5s` graceful-shutdown draining.
- **Minimal-Surface Stripe Integration (`src/stripe.rs`):**
  - Creates hosted Stripe Subscription Checkout Sessions (`POST /checkout`, `$89/year` for `8.4 GB/month` and `100 GB/year`), fail-closed key-validated Top-Up Checkout Sessions (`POST /checkout/topup`, `$10` per `10 GB` pack across `1`–`10` packs / `10`–`100 GB`), and secret-authenticated Stripe Billing Portal Sessions (`POST /billing-portal`, `POST /v1/billing_portal/sessions` for self-service cancellation, card updates, and invoice/VAT downloads, plus `POST /account/rotate-key` S3 credential rotation) via Stripe's REST API (`reqwest` with `rustls-tls` and bounded connect/request timeouts), guarded by per-IP token buckets (`5 req/min`), `InvalidKey` & shared failed-secret exponential backoff (`2s`–`300s`), per-key caps, and isolated global session creation limits.
  - Verifies `POST /stripe/webhook` requests using HMAC-SHA256 (`Stripe-Signature` v1 scheme) with constant-time equality (`subtle::ConstantTimeEq`), strict canonical positive timestamp validation, duplicate-`t=` / duplicate-header / `v1=`-amplification rejection, and a 5-minute replay tolerance window.
  - Processes verified S3nomi `checkout.session.completed` (`payment_status` `"paid"` or `"no_payment_required"`), `checkout.session.async_payment_succeeded`, and recurring `invoice.paid` / `invoice.payment_succeeded` annual renewal webhooks (`"order_type": "renewal"`), ignoring foreign non-S3nomi sessions and Year-1 `subscription_create` invoices while rejecting live/test mode mismatches.
  - Protects Stripe's live API rate limit (`100 req/s`) against unauthenticated polling amplification via strict `cs_live_` / `cs_test_` prefix & mode validation, bounded 48h minted-session tracking, bounded negative caching, and spoof-resistant per-IP (`/64`-masked IPv6) + isolated minted/un-minted global token buckets (`StripeLookupGuard`).
  - Strict startup configuration validation in production (`validate_production` — enforced on all release builds unless `S3NOMI_ALLOW_DEV=1` is explicitly set, and unconditionally whenever `LEPTOS_ENV=PROD`, a live `sk_live_*`/`rk_live_*` key is set, or `S3NOMI_DEVNET=false`) refuses to boot if `SITE_URL` is not a clean public `https://` origin, `STRIPE_SECRET_KEY` or `STRIPE_WEBHOOK_SECRET` is missing/test-mode/placeholder, or `S3NOMI_ADMIN_TOKEN` / local `S3NOMI_ADMIN_URL` is missing or malformed.
- **Idempotent Mode-`0600` Single-Writer Order Queue & One-Time Secret Burn (`src/orders.rs`):**
  - Serializes all verified webhook and Stripe fallback order records through a single shared MPSC writer task into mode-`0600` (`O_NOFOLLOW`) `data/orders.jsonl` with `sync_data()`, flushing cleanly on both `SIGTERM` (`runit` `sv stop`) and `SIGINT`.
  - Deduplicates Stripe event IDs (`event_id`), Checkout Session IDs (`session_id`), and renewal Invoice IDs (`invoice_id`) in memory and across server restarts.
  - Protects newly provisioned `AWS_SECRET_ACCESS_KEY` credentials against speculative prefetching, link scanners, inline hydration script leaks, and accidental navigation: `GET /welcome` (`SsrMode::Async`, No-JS compatible with bounded `<noscript>` `<meta http-equiv="refresh">` + hydrated exponential-backoff polling up to 60s) and `GET /api/order-status` are strictly non-destructive (`secret_claimable: true`, `Referrer-Policy: no-referrer`, `Cache-Control: no-store`, `Pragma: no-cache`), while same-origin-verified `POST /welcome/claim-secret` reveals (in-place JSON with Copy buttons, client-side `Blob` `s3nomi-credentials.env` download, and `beforeunload`/navigation confirmation in hydrated mode, or zero-JS HTML / `.env` stream without JS) and burns `secret_key` **at most once** under an advisory `flock(LOCK_EX)` lockfile, enforcing `S3NOMI_SECRET_TTL_SECS` (default `900`s, clamped to `60`–`86400`s) for disk plaintext and supporting one-time loopback recovery of unclaimed delayed/async-payment subscriptions.

---

## 1. Prerequisites & Fresh Machine Setup

### System & Rust Toolchain Requirements
- **Rust:** `1.85+` (Rust Edition 2024)
- **WebAssembly Target:** `wasm32-unknown-unknown`
- **`cargo-leptos`:** Build orchestrator for compiling the server binary (`ssr`) and WebAssembly frontend bundle (`hydrate`)

Install the prerequisites on a fresh computer:

```bash
# 1. Install Rust (if not already installed)
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
source "$HOME/.cargo/env"

# 2. Add the WebAssembly compilation target
rustup target add wasm32-unknown-unknown

# 3. Install cargo-leptos
cargo install --locked cargo-leptos
```

---

## 2. Building, Running & Testing

### Local Development Mode (No Live Stripe Keys Required)
When `LEPTOS_ENV=DEV` (the default in `Cargo.toml`), missing Stripe environment variables are logged as warnings rather than fatal startup errors:

```bash
# Run with live reload on http://127.0.0.1:3000 (reload port 3001)
LEPTOS_ENV=DEV cargo leptos watch
```

Or compile and run the SSR server directly with Cargo:

```bash
LEPTOS_ENV=DEV cargo run --features ssr
```

### Production Build & Execution
To build the optimized server binary and size-optimized WebAssembly bundle (`wasm-release` profile with `opt-level = "z"` and LTO):

```bash
cargo leptos build --release
```

Run in production mode (requires valid live Stripe keys, a public `https://` `SITE_URL`, and the local `s3nomi` admin token):

```bash
export LEPTOS_ENV=PROD
export LEPTOS_SITE_ADDR="0.0.0.0:3000"
export LEPTOS_SITE_ROOT="/var/www/s3nomi_site/target/site"
export LEPTOS_SITE_PKG_DIR="pkg"
export SITE_URL="https://s3nomi.net"
export STRIPE_SECRET_KEY="sk_live_REPLACE_WITH_LIVE_KEY"
export STRIPE_WEBHOOK_SECRET="whsec_REPLACE_WITH_LIVE_WEBHOOK_SECRET"
export S3NOMI_ADMIN_URL="http://127.0.0.1:8080"
export S3NOMI_ADMIN_TOKEN="REPLACE_WITH_SHARED_ADMIN_BEARER_TOKEN"
export ORDERS_FILE="/var/lib/s3nomi_site/orders.jsonl"

./target/release/s3nomi_site
```

### Running the Test Suite
Run formatting, Clippy lints (across both `ssr` and `wasm32-unknown-unknown` `hydrate` targets), and the unit/SSR/concurrency integration test suite:

```bash
cargo fmt --all -- --check
cargo clippy --all-targets --features ssr -- -D warnings
cargo clippy --lib --target wasm32-unknown-unknown --no-default-features --features hydrate -- -D warnings
cargo test --features ssr
cargo test --release --test startup_validation --features ssr
```

---

## 3. Environment Variables Reference

| Variable | Default | Required in Prod | Description |
| :--- | :--- | :---: | :--- |
| `LEPTOS_ENV` | `DEV` | Yes (`PROD`) | Set to `DEV` for local debug builds or `PROD` to enforce strict production checks (release builds default to strict production checks unless `S3NOMI_ALLOW_DEV=1`) |
| `S3NOMI_ALLOW_DEV` | `0` | Must be unset/`0` | Explicit opt-in (`1` / `true`) allowing a release binary (`--release`) to run in local/staging `DEV` mode when no live Stripe keys or `S3NOMI_DEVNET=false` are set |
| `LEPTOS_SITE_ADDR` | `127.0.0.1:3000` | Optional | Socket address the Axum HTTP server binds to (e.g., `0.0.0.0:3000` behind Caddy) |
| `LEPTOS_SITE_ROOT` | `target/site` | Optional | Directory containing compiled static assets and WASM/CSS bundles |
| `LEPTOS_SITE_PKG_DIR` | `pkg` | Optional | Subdirectory inside `LEPTOS_SITE_ROOT` holding `wasm-bindgen` output |
| `SITE_URL` | `http://127.0.0.1:3000` | Yes (`https://...`) | Public base origin URL used for Stripe Checkout redirects and same-origin CSRF checks |
| `STRIPE_SECRET_KEY` | None | Yes (`sk_live_...` / `rk_live_...`) | Stripe API secret or restricted key for creating Checkout Sessions |
| `STRIPE_WEBHOOK_SECRET`| None | Yes (`whsec_...`) | Stripe Webhook signing secret for verifying `POST /stripe/webhook` payloads |
| `STRIPE_PRICE_ID` | None | Optional (`price_...`) | Optional pre-created Stripe Price ID for the annual plan; if omitted, inline `price_data` ($89/yr for 100 GB/yr, 8.4 GB/mo) is used |
| `STRIPE_TOPUP_PRICE_ID`| None | Optional (`price_...`) | Optional pre-created Stripe Price ID for the 10 GB top-up; if omitted, inline `price_data` ($10 per 10 GB top-up) is used |
| `STRIPE_PORTAL_CONFIG_ID` | None | Optional (`bpc_...`) | Optional Stripe Billing Portal Configuration ID passed to `POST /v1/billing_portal/sessions` on `POST /billing-portal` |
| `STRIPE_PORTAL_LOGIN_URL` | None | Optional (`https://...`) | Optional hosted Stripe Customer Portal email-login URL (`https://billing.stripe.com/p/login/...`) rendered as a lost-key billing fallback on `/pricing` and `/faq` |
| `S3NOMI_ADMIN_URL` | `http://127.0.0.1:8080` | Yes (`http://...` local/private) | Base origin URL of the local `s3nomi` admin server (falls back to `S3NOMI_BIND` port when unset) |
| `S3NOMI_ADMIN_TOKEN` | None | Yes | Shared bearer token (`/_s3nomi/admin/onboard`) for fail-closed top-up key validation and 30-day unclaimed async secret recovery (falls back to `S3NOMI_METRICS_TOKEN` when unset) |
| `S3NOMI_METRICS_TOKEN` | None | Fallback | Optional fallback bearer token used when `S3NOMI_ADMIN_TOKEN` is unset |
| `S3NOMI_PUBLIC_ENDPOINT` | `https://s3.s3nomi.net` | Optional (`https://...`) | Default public S3 gateway endpoint URL shown on `/welcome` and `s3nomi-credentials.env` when `results.jsonl` omits `endpoint_url` |
| `S3NOMI_WEB_APP_URL` | `https://app.s3nomi.net` | Yes (`https://...`) | Public URL of the `s3nomi_app` WebAssembly Zero-Knowledge Vault linked from `/`, `/download`, `/welcome`, and `POST /welcome/claim-secret` |
| `S3NOMI_RELEASES_BASE_URL` | `https://releases.s3nomi.net/v1.0.0` | Yes (`https://...`) | Base URL for `s3nomi_app` platform binaries, `SHA256SUMS`, and `SHA256SUMS.asc` rendered on `/download` |
| `S3NOMI_APP_VERSION` | `1.0.0` | Yes (`MAJOR.MINOR.PATCH`) | Semantic version string for `s3nomi_app` release artifacts (`s3nomi-app-{ver}-...`) rendered on `/download` |
| `S3NOMI_IOS_APP_URL` | None | Optional (`https://...`) | Optional Apple App Store / TestFlight URL for the native iOS & iPadOS app on `/download` (falls back to mobile Safari Web Vault when unset) |
| `S3NOMI_SHA256_LINUX` | None | Optional (64-char hex) | Optional pinned SHA-256 digest displayed inline on `/download` for the Linux x86_64 `.tar.gz` archive |
| `S3NOMI_SHA256_MACOS` | None | Optional (64-char hex) | Optional pinned SHA-256 digest displayed inline on `/download` for the macOS Universal `.dmg` image |
| `S3NOMI_SHA256_WINDOWS` | None | Optional (64-char hex) | Optional pinned SHA-256 digest displayed inline on `/download` for the Windows x86_64 `.zip` archive |
| `S3NOMI_SHA256_ANDROID` | None | Optional (64-char hex) | Optional pinned SHA-256 digest displayed inline on `/download` for the signed Android `.apk` package |
| `LEGAL_COMPANY_NAME` | `s3nomi LLC` | Yes (non-empty, no placeholders) | Legal entity name rendered across `/terms`, `/privacy`, and page footers |
| `LEGAL_COMPANY_ADDRESS` | `Bremerton, WA` | Yes (non-empty, no placeholders) | Physical/mailing address rendered on `/terms`, `/privacy`, and page footers |
| `LEGAL_GOVERNING_STATE` | `the State of Washington` | Yes (non-empty, no placeholders) | Governing law jurisdiction rendered in `/terms` §10.1 |
| `LEGAL_CONTACT_EMAIL` | `info@s3nomi.net` | Yes (matches `SITE_URL` domain) | Legal, privacy, credential-compromise, and support email rendered across `/terms`, `/privacy`, `/docs`, `/pricing`, `/welcome`, and footers |
| `LEGAL_ALLOW_EXTERNAL_EMAIL_DOMAIN` | `false` | Optional | Set to `true` only if `LEGAL_CONTACT_EMAIL` intentionally uses a domain distinct from `SITE_URL` |
| `ORDERS_FILE` | `data/orders.jsonl` | Optional | File path where verified subscription, top-up, and annual renewal order records are appended (`0600`) |
| `S3NOMI_SECRET_TTL_SECS` | `900` | Optional | Maximum lifetime in seconds (clamped to `60`–`86400`) before unclaimed `secret_key` entries in `orders.jsonl.results.jsonl` are scrubbed |
| `RUST_LOG` | `info` | Optional | Tracing log filter directive (e.g., `info,s3nomi_site=debug`) |

---

## 4. Sibling Repository Workflow (`../s3nomi`, `../s3nomi_app`, `../bigger_picture`)

`s3nomi_site` is **completely standalone** at compile time and runtime—it does **not** require any sibling repositories to build, test, or serve traffic.

In a full S3nomi deployment, `s3nomi_site` works alongside the **`s3nomi`** gateway repository (`../s3nomi`) via the `data/orders.jsonl` provisioning queue:

1. **Customer Subscribes or Tops Up via `s3nomi_site`:**
   When Stripe delivers a verified `checkout.session.completed` webhook to `POST /stripe/webhook`, `s3nomi_site` durably appends a JSON record to `data/orders.jsonl`:
   ```json
   {"customer":"cus_...","email":"user@example.com","event_id":"evt_...","monthly_quota_gb":"8.4","order_type":"subscription","quota_gb":"100","session_id":"cs_...","status":"pending_provisioning","subscription":"sub_..."}
   ```
2. **Operator Provisions or Tops Up Account via `../s3nomi` (`onboard` CLI):**
   The gateway operator reads pending entries from `data/orders.jsonl` and runs the `onboard` binary (`s3nomi-onboard`) from the `s3nomi` repository to create or update the tenant, S3 bucket, Fjall storage quotas (`100 GiB/year` and `8.4 GiB/month`, with `$10 / 10 GB` top-ups applied directly to the current month and carried over until exhausted or the end of the annual term), and encrypted SigV4 credentials:
   ```bash
   cd ../s3nomi
   cargo run --release --bin onboard -- \
     --db /var/lib/s3nomi/s3nomi.db \
     --tenant "cus_..." \
     --bucket "tenant-default-bucket" \
     --quota-gb 100
   ```
