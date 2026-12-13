# S3nomi Site (`s3nomi_site`)

**`s3nomi_site`** is the official marketing, developer documentation, legal/privacy portal, and Stripe subscription & top-up checkout application for **S3nomi** — a zero-knowledge, S3-compatible cloud storage service backed by the decentralized [Autonomi](https://autonomi.com) peer-to-peer storage network.

Built in Rust (Edition 2024) using **[Leptos 0.8](https://leptos.dev)** and **[Axum 0.8](https://github.com/tokio-rs/axum)** with server-side rendering (`ssr`) and WebAssembly client hydration (`hydrate`), `s3nomi_site` provides a minimal-dependency Stripe Checkout, Billing Portal, and Webhook integration that durably queues paid customer subscriptions (`$100/year` for `8.4 GiB/month` / `100 GiB/year`), multi-pack storage top-ups (`$10`–`$100` for `10`–`100 GiB`), annual renewals, and dispute/refund/cancellation revocations into an idempotent JSONL provisioning log (`data/orders.jsonl`).

---

## Features & Architecture

- **Full-Stack Rust (Leptos 0.8 + Axum 0.8):**
  - Routes: Home (`/`), Pricing (`/pricing`), App Download & Web Vault (`/download`, with `/app` redirect), Developer Docs (`/docs`), Mission (`/mission`), FAQ (`/faq`), Post-Checkout Welcome (`/welcome`), Terms of Service (`/terms`), Privacy Policy (`/privacy`), and Health Check (`/healthz`), with canonical trailing-slash `308` redirects and embedded `/favicon.svg`, `/robots.txt`, and `/pkg/s3nomi_site.css` assets.
  - WCAG 2.1 Level AAA (`>= 7.0:1`) body/link/accent contrast and `>= 4.5:1` UI component border contrast (`--ui-border`) across light and dark modes, `320px` mobile reflow, `forced-colors` support, and keyboard/screen-reader focus handoff.
  - Hardened HTTP response headers (per-request CSPRNG nonce `Content-Security-Policy` with `script-src 'none'` on one-time credential reveal pages, `cross-origin-opener-policy: same-origin`, `cross-origin-resource-policy: same-origin`, `strict-transport-security` in production, `x-content-type-options: nosniff`, `referrer-policy: strict-origin-when-cross-origin` / `same-origin` / `no-referrer`, `x-frame-options: DENY`, `permissions-policy: camera=(), microphone=(), geolocation=()`), same-origin CSRF / `Sec-Fetch-Site` enforcement on all mutation routes, and bounded Hyper HTTP/1 + HTTP/2 server timeouts, Slowloris preface/body deadlines, concurrency shedding, and `5s` graceful-shutdown draining.
- **Minimal-Surface Stripe Integration (`src/stripe.rs`):**
  - Creates hosted Stripe Subscription Checkout Sessions (`POST /checkout`, `$100/year` for `8.4 GiB/month` and `100 GiB/year`), fail-closed key-validated Top-Up Checkout Sessions (`POST /checkout/topup`, `$10` per `10 GiB` pack across `1`–`10` packs / `10`–`100 GiB`), and secret-authenticated Stripe Billing Portal Sessions (`POST /billing-portal`, `POST /v1/billing_portal/sessions` for self-service cancellation, card updates, and invoice/VAT downloads, plus `POST /account/rotate-key` S3 credential rotation) via Stripe's REST API (`reqwest` with hybrid post-quantum `X25519MLKEM768` outbound TLS via `rustls-post-quantum` on `stripe::http_client()` and `admin_http_client()`, `.no_proxy()` on local admin calls, `.redirect(Policy::none())`, and bounded connect/request timeouts), guarded by per-IP token buckets, `InvalidKey` & shared failed-secret exponential backoff (`2s`–`300s`), per-key caps, and isolated global session creation limits.
  - Verifies `POST /stripe/webhook` requests using HMAC-SHA256 (`Stripe-Signature` v1 scheme) with constant-time equality (`subtle::ConstantTimeEq`), strict canonical positive timestamp validation, duplicate-`t=` / duplicate-header / `v1=`-amplification rejection, and a 5-minute replay tolerance window.
  - Processes verified S3nomi `checkout.session.completed` (`"paid"` / `"no_payment_required"`, plus `"unpaid"` delayed bank/SEPA/ACH tracking in `<orders_path>.awaiting.jsonl`), `checkout.session.async_payment_succeeded`, `checkout.session.async_payment_failed`, recurring `invoice.paid` / `invoice.payment_succeeded` annual renewals (`"order_type": "renewal"`), and revocation webhooks (`charge.dispute.created` with authenticated `GET /v1/charges/{id}?expand[]=invoice` hydration, full `charge.refunded`, terminated `customer.subscription.deleted`, and `subscription_cycle` `invoice.payment_failed` -> `"order_type": "deactivate"` / `"revoke_topup"`), ignoring foreign non-S3nomi sessions and Year-1 `subscription_create` invoices while rejecting live/test mode mismatches.
  - Protects Stripe's live API rate limit (`100 req/s`) against unauthenticated polling amplification via strict `cs_live_` / `cs_test_` prefix & mode validation, bounded 48h minted-session tracking, bounded negative caching, and spoof-resistant per-IP (`/64`-masked IPv6) + isolated minted/un-minted global token buckets (`StripeLookupGuard`).
  - Strict startup configuration validation in production (`validate_production` — enforced on all release builds unless `S3NOMI_ALLOW_DEV=1` is explicitly set, and unconditionally whenever `LEPTOS_ENV=PROD`, a live `sk_live_*`/`rk_live_*` key is set, or `S3NOMI_DEVNET=false`) refuses to boot if `SITE_URL` is not a clean public `https://` origin, `STRIPE_SECRET_KEY` or `STRIPE_WEBHOOK_SECRET` is missing/test-mode/placeholder, `LEGAL_*` or `S3NOMI_*` release/app URLs contain placeholders or domain mismatches, or `S3NOMI_ADMIN_TOKEN` / local `S3NOMI_ADMIN_URL` is missing or malformed.
- **Idempotent Mode-`0600` Single-Writer Order Queue & One-Time Secret Burn (`src/orders.rs`):**
  - Serializes all verified webhook and Stripe fallback order records through a single shared MPSC writer task into mode-`0600` (`O_NOFOLLOW`) `data/orders.jsonl` with `sync_all()`, parent-directory `fsync`, startup/runtime crash-tail repair (`.corrupt`), and automatic single-writer compaction/rotation (`.archive.jsonl`), flushing cleanly on both `SIGTERM` (`runit` `sv stop`) and `SIGINT`.
  - Deduplicates Stripe event IDs (`event_id`), positive Checkout Session IDs (`session_id`), renewal Invoice IDs (`invoice_id`), and revocation IDs (`revocation_id`) via bounded FIFO sets (`BoundedDedupSet`) in memory and across server restarts.
  - Protects newly provisioned `AWS_SECRET_ACCESS_KEY` credentials against speculative prefetching, link scanners, inline hydration script leaks, and accidental navigation: `GET /welcome` (`SsrMode::Async`, No-JS compatible with bounded `<noscript>` `<meta http-equiv="refresh">` + hydrated exponential-backoff polling up to 60s) and `GET /api/order-status` are strictly non-destructive (`secret_claimable: true`, `Referrer-Policy: no-referrer`, `Cache-Control: no-store`, `Pragma: no-cache`), while same-origin-verified `POST /welcome/claim-secret` reveals (in-place JSON with Copy buttons, client-side `Blob` `s3nomi-credentials.env` download, and `beforeunload`/navigation confirmation in hydrated mode, or zero-JS HTML / `.env` stream without JS) and burns `secret_key` **at most once** under an advisory `flock(LOCK_EX)` lockfile, enforcing `S3NOMI_SECRET_TTL_SECS` (default `900`s, clamped to `60`–`86400`s) for disk plaintext, immediately revoking unclaimed secrets on account deactivation, and supporting one-time loopback recovery of unclaimed delayed/async-payment subscriptions.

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
When `LEPTOS_ENV=DEV` in debug builds, missing Stripe and admin-token environment variables are logged as warnings rather than fatal startup errors:

```bash
# Run with live reload on http://127.0.0.1:3000 (reload port 3001)
LEPTOS_ENV=DEV cargo leptos watch
```

Or compile and run the SSR server directly with Cargo (`LEPTOS_OUTPUT_NAME` defaults automatically to `s3nomi_site`, and `/pkg/s3nomi_site.css`, `/favicon.svg`, and `/robots.txt` are served directly from embedded assets even without `target/site/`):

```bash
LEPTOS_ENV=DEV cargo run --features ssr

# Note: Release builds (`--release`) default to strict production validation unless
# `S3NOMI_ALLOW_DEV=1` is explicitly set (and no live Stripe keys or `S3NOMI_DEVNET=false` are present):
LEPTOS_ENV=DEV S3NOMI_ALLOW_DEV=1 cargo run --release --features ssr
```

### Production Build & Execution
To build the optimized server binary and size-optimized WebAssembly bundle (`wasm-release` profile with `opt-level = "z"` and LTO):

```bash
cargo leptos build --release
```

Run in production mode (requires valid live Stripe keys, a public `https://` `SITE_URL`, and the local `s3nomi` admin bearer token):

```bash
export LEPTOS_ENV=PROD
export LEPTOS_OUTPUT_NAME="s3nomi_site"
export LEPTOS_SITE_ADDR="0.0.0.0:3000"
export LEPTOS_SITE_ROOT="/var/www/s3nomi_site/target/site"
export LEPTOS_SITE_PKG_DIR="pkg"
export S3NOMI_DEVNET="false"
export SITE_URL="https://s3nomi.net"
export S3NOMI_PUBLIC_ENDPOINT="https://s3.s3nomi.net"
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
| `S3NOMI_DEVNET` | Unset | Optional (`false`) | When set to `false` / `0` (e.g., when sharing `/etc/s3nomi/s3nomi.env`), forces strict production validation and requires `LEPTOS_ENV=PROD` |
| `LEPTOS_OUTPUT_NAME` | `s3nomi_site` | Optional | Base filename of compiled WASM/JS bundles (`<LEPTOS_OUTPUT_NAME>.js` and `<LEPTOS_OUTPUT_NAME>_bg.wasm`) |
| `LEPTOS_SITE_ADDR` | `127.0.0.1:3000` | Optional | Socket address the Axum HTTP server binds to (e.g., `0.0.0.0:3000` behind Caddy) |
| `LEPTOS_SITE_ROOT` | `target/site` | Optional | Directory containing compiled static assets and WASM/CSS bundles |
| `LEPTOS_SITE_PKG_DIR` | `pkg` | Optional | Subdirectory inside `LEPTOS_SITE_ROOT` holding `wasm-bindgen` output |
| `SITE_URL` | `http://127.0.0.1:3000` | Yes (`https://...`) | Public base origin URL used for Stripe Checkout redirects, canonical/OpenGraph URLs, and same-origin CSRF checks |
| `STRIPE_SECRET_KEY` | None | Yes (`sk_live_...` / `rk_live_...`) | Stripe API secret or restricted key for creating Checkout and Billing Portal Sessions |
| `STRIPE_WEBHOOK_SECRET`| None | Yes (`whsec_...`) | Stripe Webhook signing secret for verifying `POST /stripe/webhook` payloads |
| `STRIPE_API_BASE` | `https://api.stripe.com` | Optional (`https://...`) | Base origin URL for Stripe's REST API (overridable for local mock testing in `DEV` mode) |
| `STRIPE_PRICE_ID` | None | Optional (`price_...`) | Optional pre-created Stripe Price ID for the annual plan; if omitted, inline `price_data` ($100/yr for 100 GiB/yr, 8.4 GiB/mo) is used |
| `STRIPE_TOPUP_PRICE_ID`| None | Optional (`price_...`) | Optional pre-created Stripe Price ID for the 10 GiB top-up; if omitted, inline `price_data` ($10 per 10 GiB top-up) is used |
| `STRIPE_PORTAL_CONFIG_ID` | None | Optional (`bpc_...`) | Optional Stripe Billing Portal Configuration ID passed to `POST /v1/billing_portal/sessions` on `POST /billing-portal` |
| `STRIPE_PORTAL_LOGIN_URL` | None | Optional (`https://...`) | Optional hosted Stripe Customer Portal email-login URL (`https://billing.stripe.com/p/login/...`) rendered as a lost-key billing fallback on `/pricing` and `/faq` |
| `S3NOMI_ADMIN_URL` | `http://127.0.0.1:8080` | Yes (`http://...` local/private) | Base origin URL of the local `s3nomi` admin server (falls back to `S3NOMI_BIND` port when unset) |
| `S3NOMI_BIND` | `127.0.0.1:8080` | Optional | Optional fallback socket address read to derive the local admin port when `S3NOMI_ADMIN_URL` is unset |
| `S3NOMI_ADMIN_TOKEN` | None | Yes | Shared bearer token (`/_s3nomi/admin/onboard`) for fail-closed top-up validation, Billing Portal auth, S3 key rotation, and 30-day unclaimed async secret recovery (falls back to `S3NOMI_METRICS_TOKEN` when unset) |
| `S3NOMI_METRICS_TOKEN` | None | Fallback | Optional fallback bearer token used when `S3NOMI_ADMIN_TOKEN` is unset |
| `S3NOMI_PUBLIC_ENDPOINT` | `https://s3.s3nomi.net` | Optional (`https://...`) | Default public S3 gateway endpoint URL shown on `/welcome` and `s3nomi-credentials.env` when `results.jsonl` omits `endpoint_url` |
| `S3NOMI_WEB_APP_URL` | `https://app.s3nomi.net` | Yes (`https://...`) | Public URL of the `s3nomi_app` WebAssembly Zero-Knowledge Vault linked from `/`, `/download`, `/welcome`, and `POST /welcome/claim-secret` |
| `S3NOMI_RELEASES_BASE_URL` | `https://releases.s3nomi.net/v1.0.0` | Yes (`https://...`) | Base URL for `s3nomi_app` / `s3nomi-cli` binaries, `SHA256SUMS`, and `release-manifest.v1.json` rendered on `/download` |
| `S3NOMI_APP_VERSION` | `1.0.0` | Yes (`MAJOR.MINOR.PATCH`) | Semantic version string for `s3nomi_app` release artifacts (`s3nomi-app-{ver}-...`) rendered on `/download` |
| `S3NOMI_IOS_APP_URL` | None | Optional (`https://...`) | Optional Apple App Store / TestFlight URL for the native iOS & iPadOS app on `/download` (falls back to mobile Safari Web Vault when unset) |
| `S3NOMI_SHA256_LINUX` | None | Yes (`PROD`: 64-hex) | Pinned SHA-256 digest (mandatory in `PROD`) displayed inline on `/download` for the Linux x86_64 `.tar.gz` archive |
| `S3NOMI_SHA256_MACOS` | None | Yes (`PROD`: 64-hex) | Pinned SHA-256 digest (mandatory in `PROD`) displayed inline on `/download` for the macOS Universal `.dmg` image |
| `S3NOMI_SHA256_WINDOWS` | None | Yes (`PROD`: 64-hex) | Pinned SHA-256 digest (mandatory in `PROD`) displayed inline on `/download` for the Windows x86_64 `.zip` archive |
| `S3NOMI_SHA256_ANDROID` | None | Yes (`PROD`: 64-hex) | Pinned SHA-256 digest (mandatory in `PROD`) displayed inline on `/download` for the signed Android `.apk` package |
| `S3NOMI_SHA256_CLI` | None | Optional (64-hex) | Optional pinned SHA-256 digest displayed inline on `/download` for the standalone `s3nomi-cli` Linux x86_64 `.tar.gz` verifier archive |
| `LEGAL_COMPANY_NAME` | `s3nomi LLC` | Yes (non-empty, no placeholders) | Legal entity name rendered across `/terms`, `/privacy`, and page footers |
| `LEGAL_COMPANY_ADDRESS` | `Bremerton, WA` | Yes (non-empty, no placeholders) | Physical/mailing address rendered on `/terms`, `/privacy`, and page footers |
| `LEGAL_GOVERNING_STATE` | `the State of Washington` | Yes (non-empty, no placeholders) | Governing law jurisdiction rendered in `/terms` §10.1 |
| `LEGAL_CONTACT_EMAIL` | `info@s3nomi.net` | Yes (matches `SITE_URL` domain) | Legal, privacy, credential-compromise, and support email rendered across `/terms`, `/privacy`, `/docs`, `/pricing`, `/welcome`, and footers |
| `LEGAL_ALLOW_EXTERNAL_EMAIL_DOMAIN` | `false` | Optional | Set to `true` only if `LEGAL_CONTACT_EMAIL` intentionally uses a domain distinct from `SITE_URL` |
| `ORDERS_FILE` | `data/orders.jsonl` | Optional | File path where verified subscription, top-up, renewal, and revocation order records are appended (`0600`) |
| `S3NOMI_SECRET_TTL_SECS` | `900` | Optional | Maximum lifetime in seconds (clamped to `60`–`86400`) before unclaimed `secret_key` entries in `orders.jsonl.results.jsonl` are scrubbed |
| `S3NOMI_BLIND_INDEX_KEY` | Devnet default (`DEV` only) | Yes (`PROD`: 64-hex) | 32-byte (`64`-hex) keyed-BLAKE3 key used to resolve `pr1:` blind-indexed sidecar records across `orders.jsonl`, `.results.jsonl`, and `.processed` (mandatory non-zero, non-default in production) |
| `S3NOMI_BLIND_INDEX_KEY_FILE` | None | Optional (`PROD` alternative) | Path to a regular non-symlink file containing the `64`-hex `S3NOMI_BLIND_INDEX_KEY` when `S3NOMI_BLIND_INDEX_KEY` is unset |
| `RUST_LOG` | `warn,s3nomi_site=info` | Optional | Tracing log filter directive (e.g., `warn,s3nomi_site=debug`; default suppresses verbose dependency logs) |

---

## 4. Sibling Repository Workflow (`../s3nomi`, `../s3nomi_app`, `../bigger_picture`)

`s3nomi_site` is **completely standalone** at compile time and runtime—it does **not** require any sibling repositories to build, test, or serve traffic.

In a full S3nomi deployment, `s3nomi_site` integrates with the **`s3nomi`** gateway & provisioner (`../s3nomi`), the **`s3nomi_app`** cross-platform client (`../s3nomi_app`), and the **`bigger_picture`** formal verification workspace (`../bigger_picture`):

### 1. Webhook & Fallback Order Queue (`ORDERS_FILE`)
When Stripe delivers a verified webhook to `POST /stripe/webhook` (or when `GET /welcome?session_id=cs_...` reconciles a paid session ahead of the webhook), `s3nomi_site` durably appends mode-`0600` JSONL records to `ORDERS_FILE` (default `data/orders.jsonl`, `/var/lib/s3nomi_site/orders.jsonl` in production):

```json
{"customer":"cus_...","email":"alice@s3nomi.net","event_id":"evt_...","monthly_quota_gb":"8.4","order_type":"subscription","quota_gb":"100","session_id":"cs_live_...","status":"pending_provisioning","subscription":"sub_..."}
{"access_key_id":"AKIA...","customer":"cus_...","email":"alice@s3nomi.net","event_id":"evt_...","order_type":"topup","quota_gb":"20","session_id":"cs_live_...","status":"pending_provisioning","topup_quantity":2,"unit_quota_gb":"10"}
{"customer":"cus_...","email":"alice@s3nomi.net","event_id":"evt_...","invoice_id":"in_...","monthly_quota_gb":"8.4","order_type":"renewal","quota_gb":"100","status":"pending_provisioning","subscription":"sub_..."}
```

Disputes (`charge.dispute.created`), full refunds (`charge.refunded`), terminated subscriptions (`customer.subscription.deleted`), and recurring renewal payment failures (`invoice.payment_failed` with `billing_reason == "subscription_cycle"`) append `"order_type": "deactivate"` or `"order_type": "revoke_topup"` records keyed by `revocation_id` (`target_session_id` / `target_invoice_id`) while immediately burning any unclaimed `secret_key` in `<ORDERS_FILE>.results.jsonl`.

### 2. Automated Provisioning Daemon (`s3nomi-onboard --watch-orders` — Primary Production Workflow)
In production (`../s3nomi/deploy.sh`, supervised as `s3nomi_provisioner`), the `onboard` binary from `../s3nomi` (installed at `/usr/local/bin/s3nomi-onboard`) runs continuously with `--watch-orders` against the live `s3nomi` loopback admin endpoint (`POST /_s3nomi/admin/onboard`):

```bash
export S3NOMI_DEVNET="false"
export S3NOMI_ADMIN_TOKEN="REPLACE_WITH_SHARED_ADMIN_BEARER_TOKEN"

# Installed production binary (or `cargo run --release --bin onboard --` inside ../s3nomi):
/usr/local/bin/s3nomi-onboard \
  --watch-orders /var/lib/s3nomi_site/orders.jsonl \
  --admin-url http://127.0.0.1:8080 \
  --endpoint-url https://s3.s3nomi.net \
  --devnet=false
```

`s3nomi-onboard --watch-orders` coordinates with `s3nomi_site` through mode-`0600` (`O_NOFOLLOW`) sidecar files next to `ORDERS_FILE` without needing `S3NOMI_SERVER_KEY` or `STRIPE_SECRET_KEY` in the provisioner's environment:
- **`<ORDERS_FILE>.results.jsonl` & `<ORDERS_FILE>.results.lock`:** Provisioned `subscription`, `topup`, and `renewal` outcomes (synchronized under advisory `flock`). `/welcome?session_id=cs_...` reads non-secret metadata under `LOCK_SH`, and `POST /welcome/claim-secret` atomically reveals and wipes `secret_key` under `LOCK_EX` (unclaimed plaintext `secret_key` fields are also scrubbed automatically after `S3NOMI_SECRET_TTL_SECS`).
- **`<ORDERS_FILE>.processed` & `<ORDERS_FILE>.failed`:** Idempotent `event_id` completion log and dead-letter log for permanent `400`/`422` errors after 5 attempts (surfaced on `/welcome` as `"failed"` with support contact instructions).
- **`<ORDERS_FILE>.awaiting.jsonl`, `.archive.jsonl`, & `.corrupt`:** Delayed bank/SEPA/ACH payment state (`"awaiting_payment"`), rotated completed-order history, and quarantined crash-truncated fragments.

### 3. Manual One-Shot Administrative Onboarding (Out-of-Band / Comp Accounts Only)
> **Important production caveats:**
> 1. `s3nomi-onboard` defaults `--devnet` to `true` unless **`--devnet=false`** (or `S3NOMI_DEVNET=false`) is explicitly passed—omitting `--devnet=false` encrypts tenant secrets with the devnet key instead of `S3NOMI_SERVER_KEY`!
> 2. Opening `--db /var/lib/s3nomi/s3nomi.db` directly conflicts with a running `s3nomi` daemon's Fjall lock unless **`--admin-url http://127.0.0.1:8080`** and **`S3NOMI_ADMIN_TOKEN`** (or `--admin-token`) are supplied.
> 3. One-shot CLI runs print credentials to stdout rather than writing `<ORDERS_FILE>.results.jsonl`, so **never** use manual one-shot runs to fulfill website Stripe checkouts (customers waiting on `/welcome?session_id=cs_...` rely on `--watch-orders`).

To manually provision an out-of-band tenant against a running production `s3nomi` gateway with zero downtime:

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

### 4. Client Onboarding (`../s3nomi_app`) & Verification Stack (`../bigger_picture`)
- **`../s3nomi_app` & `s3nomi-cli`:** Subscribers download native binaries (`Linux`, `macOS`, `Windows`, `Android`, `iOS`), the shared-core `s3nomi-cli` (`open-share`, `audit-web`, `self-verify`), or launch the WebAssembly Vault (`https://app.s3nomi.net`) from `/download` and enter the 6 **Connection & Vault** fields shown on `/welcome` (`S3nomi Gateway Endpoint URL`, case-sensitive `Tenant ID` used as the v3 `s3nomi-v3-argon2id-tenant-salt` Argon2id salt, opaque CSPRNG `Default Bucket` [`sn-<16-char-base32>`], `AWS Access Key ID`, one-time `AWS Secret Access Key`, and zero-knowledge `Master Passphrase`). Native binaries are verified once offline against 2-of-2 `Ed25519 + ML-DSA-65` `release-manifest.v1.json` + the Autonomi `ML-DSA-65` `Pointer`, whereas the browser Web Vault inherently trusts the live HTTPS web origin on each load—high-assurance users should run `s3nomi-cli audit-web https://app.s3nomi.net` first or use verified native binaries. Both `s3nomi_app` and `s3nomi-cli` share prefix-preserving SIV path/filename encryption with zero GUI/CLI path collisions; third-party S3 tools can pair `rclone crypt` (`filename_encryption = standard` EME), opt-in `--require-opaque-keys`, and hybrid post-quantum `age-keygen -pq` (`age1pq1...` `X25519 + ML-KEM-768`) recipients (or `age -p` / Master Passphrase Mode with `>= 20` random Diceware/EFF words / `>= 256`-bit entropy under Grover's `2^(n/2)` bound). Gateway disaster-recovery commits use hybrid `X25519 + ML-KEM-768` (`FIPS 203`) sealed boxes anchored by an `ML-DSA-65` (`FIPS 204`) Autonomi `Pointer` with a `100%` offline 32-byte decryption seed, while public docs disclose the 3 remaining external classical boundaries (public WebPKI ACME X.509 leaf signatures, Arbitrum One `secp256k1` EVM gas wallet signatures, and external BYO-CSE CLI cipher choice).
- **`../bigger_picture`:** Unified Lean 4.33.0, seL4 MCS (`AARCH64`), Microkit `2.3.x`, SysML/GUMBO codegen, Verus, and Vermilion formal verification workspace funded by S3nomi subscriptions and documented on `/mission` (`13,772` audited declarations and `413` headline theorems across Layers 1–3, with pre-freeze Layer 1–2 fidelity items and the clean-rewrite `ant-node-sel4` Layers 4–6 implementation roadmap).
