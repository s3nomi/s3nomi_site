# S3nomi Site (`s3nomi_site`)

**`s3nomi_site`** is the official marketing, developer documentation, legal/privacy portal, and Stripe subscription checkout application for **S3nomi** — a zero-knowledge, S3-compatible cloud storage service backed by the decentralized [Autonomi](https://autonomi.com) peer-to-peer storage network.

Built in Rust (Edition 2024) using **[Leptos 0.8](https://leptos.dev)** and **[Axum 0.8](https://github.com/tokio-rs/axum)** with server-side rendering (`ssr`) and WebAssembly client hydration (`hydrate`), `s3nomi_site` provides a minimal-dependency Stripe Checkout & Webhook integration that durably queues paid customer subscriptions into an idempotent JSONL provisioning log (`data/orders.jsonl`).

---

## Features & Architecture

- **Full-Stack Rust (Leptos 0.8 + Axum 0.8):**
  - Routes: Home (`/`), Pricing (`/pricing`), Developer Docs (`/docs`), Mission (`/mission`), FAQ (`/faq`), Post-Checkout Welcome (`/welcome`), Terms of Service (`/terms`), Privacy Policy (`/privacy`), and Health Check (`/healthz`).
  - Hardened HTTP response headers (`x-content-type-options: nosniff`, `referrer-policy: strict-origin-when-cross-origin`, `x-frame-options: DENY`, `permissions-policy: camera=(), microphone=(), geolocation=()`).
- **Minimal-Surface Stripe Integration (`src/stripe.rs`):**
  - Creates hosted Stripe Subscription Checkout Sessions (`POST /checkout`) via Stripe's REST API (`reqwest` with `rustls-tls`).
  - Verifies `POST /stripe/webhook` requests using HMAC-SHA256 (`Stripe-Signature` v1 scheme) with constant-time equality (`subtle::ConstantTimeEq`) and a 5-minute replay tolerance window.
  - Strict startup configuration validation in production (`validate_production`) refuses to boot if `SITE_URL` is not `https://`, points to `localhost`/`127.0.0.1`, or uses a Stripe test key (`sk_test_*` / `rk_test_*`).
- **Idempotent Single-Writer Order Queue (`src/orders.rs`):**
  - Serializes all verified `checkout.session.completed` webhook events through a single MPSC writer task into `data/orders.jsonl` with `sync_data()`.
  - Deduplicates Stripe event IDs (`event_id`) in memory and across server restarts so webhook retries never produce duplicate provisioning entries.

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

Run in production mode (requires valid live Stripe keys and an `https://` `SITE_URL`):

```bash
export LEPTOS_ENV=PROD
export SITE_URL="https://s3nomi.example.com"
export STRIPE_SECRET_KEY="sk_live_..."
export STRIPE_WEBHOOK_SECRET="whsec_..."
export ORDERS_FILE="/var/lib/s3nomi_site/orders.jsonl"

./target/release/s3nomi_site
```

### Running the Test Suite
Run the unit and concurrency tests (covering HMAC-SHA256 webhook signature verification, production config validation, concurrent JSONL appends, and restart idempotency):

```bash
cargo test --features ssr
```

Check both SSR and WASM hydrate targets:

```bash
cargo check --features ssr
cargo check --lib --target wasm32-unknown-unknown --no-default-features --features hydrate
```

---

## 3. Environment Variables Reference

| Variable | Default | Required in Prod | Description |
| :--- | :--- | :---: | :--- |
| `LEPTOS_ENV` | `DEV` | Yes (`PROD`) | Set to `DEV` for local development or `PROD` to enforce strict production checks |
| `SITE_URL` | `http://127.0.0.1:3000` | Yes (`https://...`) | Public base URL used for Stripe Checkout `success_url` and `cancel_url` redirects |
| `STRIPE_SECRET_KEY` | None | Yes (`sk_live_...` / `rk_live_...`) | Stripe API secret or restricted key for creating Checkout Sessions |
| `STRIPE_WEBHOOK_SECRET`| None | Yes (`whsec_...`) | Stripe Webhook signing secret for verifying `POST /stripe/webhook` payloads |
| `STRIPE_PRICE_ID` | None | Optional (`price_...`) | Optional pre-created Stripe Price ID; if omitted, inline `price_data` ($89/yr for 250 GB) is used |
| `ORDERS_FILE` | `data/orders.jsonl` | Optional | File path where verified `checkout.session.completed` order records are appended |
| `RUST_LOG` | `info` | Optional | Tracing log filter directive (e.g., `info,s3nomi_site=debug`) |

---

## 4. Sibling Repository Workflow (`../s3nomi`)

`s3nomi_site` is **completely standalone** at compile time and runtime—it does **not** require any sibling repositories to build, test, or serve traffic.

In a full S3nomi deployment, `s3nomi_site` works alongside the **`s3nomi`** gateway repository (`../s3nomi`) via the `data/orders.jsonl` provisioning queue:

1. **Customer Subscribes via `s3nomi_site`:**
   When Stripe delivers a verified `checkout.session.completed` webhook to `POST /stripe/webhook`, `s3nomi_site` durably appends a JSON record to `data/orders.jsonl`:
   ```json
   {"customer":"cus_...","email":"user@example.com","event_id":"evt_...","quota_gb":"250","session_id":"cs_...","status":"pending_provisioning","subscription":"sub_..."}
   ```
2. **Operator Provisions Account via `../s3nomi` (`onboard` CLI):**
   The gateway operator reads pending entries from `data/orders.jsonl` and runs the `onboard` binary from the `s3nomi` repository to create the tenant, S3 bucket, storage quota, and encrypted SigV4 credentials:
   ```bash
   cd ../s3nomi
   cargo run --release --bin onboard -- \
     --db sqlite:///var/lib/s3nomi/s3nomi.db?mode=rwc \
     --tenant "cus_..." \
     --bucket "tenant-default-bucket" \
     --quota-gb 250
   ```
