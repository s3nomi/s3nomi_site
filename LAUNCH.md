# S3nomi Site (`s3nomi_site`) — Production Launch Runbook & Release Verification

Operational release-verification and go-live runbook for **`s3nomi_site`** (`https://s3nomi.net`). Execute this runbook on every production deployment alongside `../s3nomi/LAUNCH.md`.

---

## 1. Build, Dual-Target Lint & Supply-Chain Audit Gate

Run all 7 verification gates locally before staging release artifacts (matching `.github/workflows/ci.yml`'s automated format, dual-target `clippy`/`check`, static-asset/`README.md` link check, `cargo test --features ssr`, and `--release` startup-validation gates, plus the local pre-release `cargo audit --deny warnings` advisory gate):

```bash
cargo fmt --all -- --check
cargo clippy --all-targets --features ssr -- -D warnings
cargo check --lib --target wasm32-unknown-unknown --no-default-features --features hydrate
cargo clippy --lib --target wasm32-unknown-unknown --no-default-features --features hydrate -- -D warnings
cargo test --features ssr
cargo test --release --test startup_validation --features ssr
cargo audit --deny warnings
```

Confirm `cargo audit --deny warnings` reports zero advisories (verifying `rustls` / `rustls-post-quantum` is patched past `RUSTSEC-2026-0349` and `curve25519-dalek` `4.1.3` is patched via `patches/curve25519-dalek` past `RUSTSEC-2026-0620`) and that `public/` contains strictly `favicon.svg` and `robots.txt`.

---

## 2. Stripe Live Mode Configuration Verification

1. **Live Products & Prices in Stripe Dashboard:**
   - **Annual Auto-Renew Plan (`$100.00 USD / year`, `~$8.33/mo`):** Recurring annual price (`POST /checkout`, `mode: "subscription"`) with metadata `order_type=subscription`, `quota_gb=100`, `monthly_quota_gb=8.4` (`100 GiB/year`, `8.4 GiB/30-day cycle`, `1 GiB = 1,073,741,824 bytes`) -> configure `STRIPE_PRICE_ID=price_...`.
   - **1-Year Prepaid Pass (`$100.00 USD` one-time):** Non-renewing one-time price (`POST /checkout/pass` & `POST /checkout/renew`, `mode: "payment"`) with metadata `order_type=subscription` (or `renewal`), `auto_renew=false`, `quota_gb=100`, `monthly_quota_gb=8.4`, `duration_days=365` (compatible with non-reloadable retail Visa/Mastercard gift cards) -> configure `STRIPE_PASS_PRICE_ID=price_...`.
   - **6-Month Starter Pass (`$40.00 USD` one-time):** Non-renewing one-time price (`POST /checkout/pass` `plan=starter` & `POST /checkout/renew`, `mode: "payment"`) with metadata `order_type=subscription` (or `renewal`), `auto_renew=false`, `quota_gb=40`, `monthly_quota_gb=6.7`, `duration_days=180` (sized for `$50` retail gift cards) -> configure `STRIPE_STARTER_PASS_PRICE_ID=price_...`.
   - **Storage Top-Up (`$10.00 USD` one-time):** One-time price with metadata `order_type=topup`, `quota_gb=10` (`10 GiB` pack, `1..=10` packs per checkout; capped at `2` packs / `$20` for `card_funding = "prepaid"`) -> configure `STRIPE_TOPUP_PRICE_ID=price_...`.
   - **100% Zero-Email Stripe.js Checkout & Non-EEA Exclusion:** Confirm Stripe.js / Stripe Checkout disables customer email collection (paired with the `200 OK` Pre-Checkout Claim Ticket interstitial and `POST /checkout/claim-ticket`), `s3nomi_site` unconditionally discards customer emails across all checkouts and all 6 Stripe webhook event families (`"email"` key omitted on `100%` of `orders.jsonl` records; `0` subscriber emails stored, hashed, or sent by S3nomi), and non-EEA multi-currency payments (US, UK, CH, UA, CA, etc.) remain enabled while `s3nomi_site` enforces the two-layer 30-country EEA exclusion (`EEA_EXCLUDED_COUNTRIES`, `confirm_immediate_provisioning=1`, and automatic `s3nomi_eea_excluded` refunds with anti-clawback).
2. **Customer Billing Portal Configuration:**
   - Confirm cancellation at period end, payment-method updates, and invoice/VAT receipt downloads are enabled in Stripe Billing Portal -> optionally configure `STRIPE_PORTAL_CONFIG_ID=bpc_...` (and `STRIPE_PORTAL_LOGIN_URL` only if a custom Stripe Billing Portal domain needs CSP `form-action` allowlisting).
3. **Live Webhook Endpoint (`https://s3nomi.net/stripe/webhook`):**
   - Confirm subscription to all 9 handled webhook event types:
     1. `checkout.session.completed`
     2. `checkout.session.async_payment_succeeded`
     3. `checkout.session.async_payment_failed`
     4. `invoice.paid` (and/or `invoice.payment_succeeded`)
     5. `invoice.payment_failed`
     6. `charge.dispute.created`
     7. `charge.refunded`
     8. `customer.subscription.deleted`
     9. `radar.early_fraud_warning.created` (auto-issues full `reason=fraudulent` Stripe refund and emits `deactivate` / `revoke_topup` before formal `$15` chargeback escalation)
   - Configure `STRIPE_WEBHOOK_SECRET=whsec_...` (verified distinct from staging `whsec_staging_void_vm_secret_key_0123456789`).
4. **Stripe Radar Rules (Gift-Card Compatibility & Blast-Radius Caps):**
   - **Relax Unregistered Gift-Card AVS `U`:** Do not auto-block `AVS = Unavailable (U)` on prepaid/unregistered retail gift cards (restrict hard AVS `N` blocks to non-prepaid cards if desired).
   - **Smart 3DS:** Request 3D Secure (`automatic` / `any` on standard bank cards) to shift fraud liability to the issuer while allowing unenrolled US prepaid gift-card BINs (`3DS = unavailable/attempted`) when Radar risk is normal.
   - **Prepaid Top-Up Blast-Radius Cap:** Block `card_funding = 'prepaid' and :amount_in_usd: > 20 and metadata['order_type'] = 'topup'` in Radar (backed by `s3nomi_site` webhook auto-refund if `> 2` packs slip through).
5. **Restricted Live API Key (`STRIPE_SECRET_KEY=rk_live_...` or `sk_live_...`):**
   - Grant least-privilege permissions: Checkout Sessions (`write`), Billing Portal Sessions (`write`), Refunds (`write`, for automatic `s3nomi_eea_excluded`, `s3nomi_early_fraud_warning`, and `s3nomi_prepaid_cap_exceeded` refunds), and Charges/Invoices (`read`, required for unexpanded `charge.dispute.created` and `radar.early_fraud_warning.created` metadata hydration).

---

## 3. Release Artifact, Blind-Index & Legal Metadata Pinning

Verify `/etc/s3nomi/s3nomi_site.env` (`0600`, zero plaintext secrets) and `/run/s3nomi-secrets-site/*.key` (`0400 s3nomi_site:s3nomi_site`, regular non-symlink files, `O_NOFOLLOW`, `<= 4 KiB`) on the target host:
1. **Canonical `s3nomi.net` Origins & Mandatory Release SHA-256 Digests:**
   - `LEPTOS_ENV="PROD"`
   - `SITE_URL="https://s3nomi.net"`
   - `S3NOMI_PUBLIC_ENDPOINT="https://s3.s3nomi.net"`
   - `S3NOMI_WEB_APP_URL="https://app.s3nomi.net"`
   - `S3NOMI_RELEASES_BASE_URL="https://github.com/s3nomi/s3nomi_app/releases/download/v<MAJOR.MINOR.PATCH>"` (defaults to `https://github.com/s3nomi/s3nomi_app/releases/download/v<S3NOMI_APP_VERSION>` when unset; override only if mirroring assets on `releases.s3nomi.net` or another origin)
   - `S3NOMI_APP_VERSION="<MAJOR.MINOR.PATCH>"`
   - **Mandatory in `PROD`:** `S3NOMI_SHA256_LINUX` (`.AppImage`), `S3NOMI_SHA256_MACOS` (`.dmg`), `S3NOMI_SHA256_WINDOWS` (portable single-file `.exe`), and `S3NOMI_SHA256_ANDROID` (`.apk`) (plus optional `S3NOMI_SHA256_CLI`), matching `SHA256SUMS` and the 2-of-2 `Ed25519 + ML-DSA-65` `release-manifest.v1.json` + Autonomi `ML-DSA-65` `Pointer` served from `S3NOMI_RELEASES_BASE_URL`.
2. **Sidecar, `tmpfs` Secret Files & Blind-Index Alignment:**
   - Bare-metal `PROD` loads all secrets via `*_FILE` paths in `/run/s3nomi-secrets-site/*.key` (`0400 s3nomi_site:s3nomi_site`): `STRIPE_SECRET_KEY_FILE`, `STRIPE_WEBHOOK_SECRET_FILE`, `S3NOMI_ADMIN_TOKEN_FILE`, and `S3NOMI_BLIND_INDEX_KEY_FILE` (mandatory non-default 64-hex key matching `s3nomi` and `s3nomi_provisioner`). Conflicting plain env (`STRIPE_SECRET_KEY`, `STRIPE_WEBHOOK_SECRET`, `S3NOMI_ADMIN_TOKEN`, `S3NOMI_BLIND_INDEX_KEY`, `S3NOMI_BETA_INVITE_CODE`) and `*_FILE` values fail startup closed.
   - `S3NOMI_ADMIN_URL` (`http://127.0.0.1:8080` or WireGuard `http://100.64.0.2:8080`) matches `s3nomi`.
   - `S3NOMI_ALLOW_DEV` and `LEPTOS_WATCH` are completely unset.
3. **Legal Entity, Dedicated `s3nomi.link` Share DNS & `§ 512(c)(2)` Agent Configuration:**
   - `LEGAL_COMPANY_NAME="s3nomi LLC"`, `LEGAL_COMPANY_ADDRESS="Bremerton, WA"`, `LEGAL_GOVERNING_STATE="the State of Washington"`, `LEGAL_CONTACT_EMAIL="info@s3nomi.net"`.
   - Confirm authoritative DNS (`A`/`AAAA`) and Caddy TLS 1.3 (`X25519MLKEM768`) are live for the dedicated **`https://s3nomi.link`** share-drop eTLD+1 (silently enabled only in a subscriber's second year past the refund period; `< 15 KiB` Flutter-free `s3nomi_oob_wasm` + read-only `GET`/`HEAD /_s3nomi/shares/{share_id}`) and that `/s/*` is disabled on `https://app.s3nomi.net`.
   - Confirm **s3nomi LLC**'s Designated Copyright Agent is registered at `dmca.copyright.gov` (`17 U.S.C. § 512(c)(2)`, `dmca@s3nomi.net`; malware/CSAM abuse reports: `stop@s3nomi.net`), matching the **100% offline** `X25519 + ML-KEM-768` cold key used to open `1,200`-byte `sealed_issuer_box` records in `s3nomi.db` (`share_cap\0{share_id}`).
4. **Closed-Beta vs. General-Availability DNS Cutover Controls:**
   - **Closed-Beta Cutover:** Before pointing public `s3nomi.net` DNS at the production host, configure `S3NOMI_BETA_INVITE_CODE_FILE="/run/s3nomi-secrets-site/beta_invite_code.key"` (or `S3NOMI_BETA_INVITE_CODE` fallback) for invite-only onboarding, or set `S3NOMI_CHECKOUT_PAUSED="true"` when beta capacity is full. Both controls block uninvited or paused new-account `POST /checkout` requests pre-Stripe (`HTTP 403` + IP failure backoff or `HTTP 503`), preventing uninvited purchases, card-testing bursts, and unintended Arbitrum `ANT`/`ETH` spend while keeping `POST /checkout/topup`, `/billing-portal`, `/welcome`, `/account/*`, `/api/pair/*`, and `/stripe/webhook` `100%` active for existing beta testers.
   - **General Availability Cutover:** Leave `S3NOMI_CHECKOUT_PAUSED`, `S3NOMI_BETA_INVITE_CODE_FILE`, and `S3NOMI_BETA_INVITE_CODE` completely unset/commented in `/etc/s3nomi/s3nomi_site.env` and restart `s3nomi_site` (`0` extra invite UI fields rendered on `/pricing`).

---

- **Content-Hashed Hydration Bundles & WASM Size Budget (`hash-files = true`):**
  - `Cargo.toml` sets `hash-files = true` (deploy scripts may also pass `LEPTOS_HASH_FILES=true`); stage `target/release/hash.txt` alongside `/usr/local/bin/s3nomi_site` so `HydrationScripts` emits hashed `/pkg/s3nomi_site.<hash>.{js,wasm}` URLs.
  - Hashed `/pkg/*.{js,wasm}` and matching `/pkg/s3nomi_site.css?v=<hash>` serve `Cache-Control: public, max-age=31536000, immutable`; unhashed `/pkg/*` fallbacks serve `Cache-Control: no-cache`.
  - Measured `cargo leptos build --release` (`wasm-release` profile) bundle sizes: `s3nomi_site.<hash>.wasm` **`3,651,332` B (`3.48 MiB`)** (raw pre-`wasm-bindgen` artifact: `14,452,199` B / `13.78 MiB`), `s3nomi_site.<hash>.js` **`28,808` B (`28.1 KiB`)**, `s3nomi_site.<hash>.css` **`18,284` B (`17.9 KiB`)**. CI enforces a **`16,777,216` B (`16 MiB`)** raw pre-`wasm-bindgen` ceiling on `wasm-release`.

## 4. Live Go-Live Smoke Drill

1. **TLS 1.3 (`X25519MLKEM768`), Localized Routes, Health & Outermost Security Headers Probe:**
   ```bash
   curl -fsSI http://127.0.0.1:3000/healthz
   curl -fsSI https://s3nomi.net/healthz
   curl -fsSI https://s3nomi.net/pricing
   curl -fsSI https://s3nomi.net/ar/pricing
   curl -fsSI https://s3nomi.net/law-enforcement
   curl -fsSI https://s3nomi.net/welcome
   ```
   Confirm `HTTP/2 200`, TLS 1.3 `X25519MLKEM768` key exchange, `strict-transport-security`, `content-security-policy` (with per-request `'nonce-...'`), `cross-origin-opener-policy: same-origin`, `cross-origin-resource-policy: same-origin`, and `cache-control: no-store` + `referrer-policy: no-referrer` + `x-robots-tag: noindex` on `/welcome`.
2. **Keyless High-Assurance Onboarding, `SLOT4-SAS4-PIN4` Hybrid-PQ Pairing & One-Time Burn Drill:**
   - Complete a live `$100` checkout (or 100%-off launch promo `"no_payment_required"` session, confirming the `confirm_immediate_provisioning=1` waiver gate) -> verify `/welcome?session_id=cs_live_...` transitions to ready with an opaque `sn-<16-char-base32>` default bucket without burning `secret_key` across passive reloads.
   - Click **Reveal One-Time Secret Key** (`POST /welcome/claim-secret`) -> verify client-side WASM mints the 256-bit `vk` (`"m": "claim"`, `"pm": "siv"`), renders `[ Show Pairing QR Code ]` (`21:1` `#000000`/`#ffffff` single-`<path>` inline SVG QR `s3nomi://claim/v1#...`), offers `s3nomi-recovery-kit.s3nomi-kit` + 24-word BIP-39 phrase (`<ol class="bip39-list" dir="ltr" lang="en">`), and pairs cleanly with `https://app.s3nomi.net` via a **12-character `SLOT4-SAS4-PIN4` code (`K7M4-9R2W-T8X3`)** over `/api/pair/{init,lookup,seal,consume}` (confirming second `/api/pair/consume` and second `/welcome/claim-secret` both return `410 Gone`).
3. **Secretless Top-Up, Account Status, Billing Portal & Cooldown-Protected Rotation Drill:**
   - Validate secretless `$10 / 10 GiB` top-up session creation on `/pricing#topup` with the minted `AKIA...` key (confirming `cus_*` isolation and `/welcome` metadata redaction).
   - Inspect live usage meters & UTC dates via `POST /account/status`, open Stripe Billing Portal from `/pricing#manage-billing` (verifying unknown `AKIA` vs wrong secret returns uniform `401`), and verify `s3nomi-cli audit-web https://app.s3nomi.net`.
   - Rotate S3 credentials from `/pricing#rotate-keys` (`"m": "rotate"`, confirming `vk` is omitted and `"bkt": ""` when blank, old `AKIA...` is immediately rejected by `https://s3.s3nomi.net`, and an immediate second rotation attempt within `300s` returns `429 Too Many Requests` + `Retry-After`).
4. **Dedicated `s3nomi.link` Share-Drop & Capability `/_s3nomi/shares` Isolation Drill:**
   - Confirm `/s/*` share routes are disabled (`404`) on `https://app.s3nomi.net`, while `https://s3nomi.link/s/<share_id>#<capsule_key>` serves the `< 15 KiB` Flutter-free `s3nomi_oob_wasm` WebRTC Direct viewer.
   - Verify capability share lifecycle (`POST /_s3nomi/shares` `{ capsule_id_token_b64, revoke_verifier_b64, capsule_b64, ttl_secs, max_opens }` persisting zero `bucket`/`key` in `s3nomi.db`, `GET /_s3nomi/shares/{share_id}`, `POST /_s3nomi/shares/status` batch probing, and `DELETE /_s3nomi/shares/{share_id}` via `X-S3nomi-Share-Revoke-Token`) and confirm `share_cap\0{share_id}` embeds only the fixed-size `1,200`-byte offline hybrid-PQ `sealed_issuer_box` (`0` live-decryptable `tenant_id` tags or `share_tenant\0`/`share_obj\0` indexes).
