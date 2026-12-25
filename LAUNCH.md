# s3nomi Site (`s3nomi_site`) — Multi-Path Operator Runbook (VM / Alpha / Stable)

Copy-pasteable operator runbook for **`s3nomi_site`** (`https://s3nomi.net`). Execute alongside `../s3nomi/LAUNCH.md` and `../s3nomi/deploy.sh`.

> **Key Model at a Glance**
> - **Unpaid Alpha (`S3NOMI_DEVNET=true`):** `../s3nomi/deploy.sh init-keys` auto-populates `S3NOMI_ALPHA_INVITE_CODE` (100 single-use `once:ALPHA-...` codes; rotatable anytime via `../s3nomi/deploy.sh rotate-alpha-invites [target] [--count <1..=100>]`) plus `STRIPE_TEST_SECRET_KEY`, `STRIPE_TEST_PUBLISHABLE_KEY`, and `STRIPE_TEST_WEBHOOK_SECRET` from local gitignored `.secrets/stripe_sandbox.env`. Invite codes are strictly for unpaid Alpha.
> - **Paid Beta & Stable (`S3NOMI_DEVNET=false`):** **No invite codes** and **no test keys**. Live `STRIPE_SECRET_KEY` (`rk_live_...`) and `STRIPE_WEBHOOK_SECRET` (`whsec_...`) are **never** stored in plaintext on workstation or server disk — they are sealed directly in RAM into `/etc/s3nomi/s3nomi_site.secrets.age` and decrypted at boot into volatile `tmpfs` `/run/s3nomi-secrets-site/` (`0400 s3nomi_site:s3nomi_site`).

---

## 1. Path A — Local Void Linux VM (`http://127.0.0.1:13000`)

Use this path to test the full UI, 6-locale Alpha banner, Terms & Privacy scrollwrap, Stripe Sandbox Payment Element, `/welcome` claim ceremony, and `:18088` Web Vault pairing locally before touching bare metal.

1. **Build & Verify Locally:**
   Use low-footprint debug compilation flags and a post-build sweep so local Leptos SSR + WASM builds do not exhaust workstation disk space:
   ```bash
   export CARGO_INCREMENTAL=0 CARGO_PROFILE_DEV_SPLIT_DEBUGINFO=off CARGO_PROFILE_TEST_SPLIT_DEBUGINFO=off CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 CARGO_BUILD_JOBS=2
   cargo fmt --all -- --check
   cargo clippy --all-targets --features ssr -- -D warnings
   cargo clippy --lib --target wasm32-unknown-unknown --no-default-features --features hydrate -- -D warnings
   cargo test --lib --features ssr
   cargo test --bins --features ssr
   cargo test --test startup_validation --features ssr
   cargo leptos build --release
   cargo sweep --maxsize 4GB . && rm -f sweep.timestamp
   ```
2. **Loopback Devnet Runtime Rules:**
   - `--release` builds allow `LEPTOS_ENV="DEV"` **without** `S3NOMI_ALLOW_DEV` **only** when `S3NOMI_DEVNET="true"`, `SITE_URL` is a loopback URL (`http://127.0.0.1:13000`, `http://localhost:13000`, or `http://[::1]:13000`), and no live Stripe key (`sk_live_`, `rk_live_`, `pk_live_`) is set.
   - Set:
     ```bash
     LEPTOS_ENV="DEV"
     S3NOMI_DEVNET="true"
     SITE_URL="http://127.0.0.1:13000"
     S3NOMI_WEB_APP_URL="http://127.0.0.1:18088"
     S3NOMI_PUBLIC_ENDPOINT="http://127.0.0.1:18090"
     S3NOMI_ADMIN_URL="http://127.0.0.1:8080"
     STRIPE_AUTOMATIC_TAX="false"
     ```
   - `../s3nomi/deploy.sh init-keys` writes 100 single-use `once:ALPHA-...` codes into `S3NOMI_ALPHA_INVITE_CODE_FILE` (or `S3NOMI_ALPHA_INVITE_CODE`; rotate anytime with `../s3nomi/deploy.sh rotate-alpha-invites`) and loads `STRIPE_TEST_SECRET_KEY`, `STRIPE_TEST_PUBLISHABLE_KEY`, `STRIPE_TEST_WEBHOOK_SECRET`, `STRIPE_TEST_PRICE_ID`, `STRIPE_TEST_PASS_PRICE_ID`, `STRIPE_TEST_STARTER_PASS_PRICE_ID`, and `STRIPE_TEST_TOPUP_PRICE_ID` from local gitignored `.secrets/stripe_sandbox.env`.
   - CORS on `/api/pair/*` permits loopback `:18088` Web Vault origins (`http://127.0.0.1:18088`, `http://localhost:18088`, `http://[::1]:18088`).
3. **Smoke Check:**
   ```bash
   curl -fsSI http://127.0.0.1:13000/healthz
   ```

---

## 2. Path B — Hetzner Bare-Metal Alpha (`LEPTOS_ENV="PROD"` + `S3NOMI_DEVNET="true"`)

Public HTTPS devnet alpha keeps **every** public edge security check enabled (non-loopback `https://` `SITE_URL`, HSTS, strict `VerifySameOrigin`, non-loopback CSP `form-action`, non-default `S3NOMI_BLIND_INDEX_KEY`, non-demo `S3NOMI_ADMIN_TOKEN`, `LegalConfig::validate_production()`) while running strictly against Stripe Sandbox (or `skip_stripe`-only invite testing if sandbox keys are omitted).

1. **Mandatory Startup Fail-Closed Guards:**
   - Startup **aborts** if no `S3NOMI_ALPHA_INVITE_CODE` / `S3NOMI_ALPHA_INVITE_CODE_FILE` verifier is configured, or if any live Stripe key (`sk_live_`, `rk_live_`, `pk_live_`) is active.
   - If `STRIPE_TEST_SECRET_KEY` / `STRIPE_TEST_SECRET_KEY_FILE` is set, a valid non-demo `STRIPE_TEST_WEBHOOK_SECRET` / `STRIPE_TEST_WEBHOOK_SECRET_FILE` is required.
   - Any non-empty `S3NOMI_SHA256_LINUX`, `S3NOMI_SHA256_MACOS`, `S3NOMI_SHA256_WINDOWS`, `S3NOMI_SHA256_ANDROID`, or `S3NOMI_SHA256_CLI` digest is strictly validated (64-hex, non-all-zero, non-all-ff); unset platform digests log a warning instead of aborting startup during Alpha.
2. **Environment (`/etc/s3nomi/s3nomi_site.env`, mode `0600`, zero plaintext secrets):**
   ```bash
   LEPTOS_ENV="PROD"
   S3NOMI_DEVNET="true"
   SITE_URL="https://s3nomi.net"
   S3NOMI_PUBLIC_ENDPOINT="https://s3.s3nomi.net"
   S3NOMI_WEB_APP_URL="https://app.s3nomi.net"
   S3NOMI_ADMIN_URL="http://127.0.0.1:8080"
   S3NOMI_BLIND_INDEX_KEY_FILE="/run/s3nomi-secrets-site/blind_index.key"
   S3NOMI_ADMIN_TOKEN_FILE="/run/s3nomi-secrets-site/admin_token.key"
   S3NOMI_ALPHA_INVITE_CODE_FILE="/run/s3nomi-secrets-site/alpha_invite_code.key"
   STRIPE_TEST_SECRET_KEY_FILE="/run/s3nomi-secrets-site/stripe_test_secret.key"
   STRIPE_TEST_WEBHOOK_SECRET_FILE="/run/s3nomi-secrets-site/stripe_test_webhook.key"
   STRIPE_TEST_PUBLISHABLE_KEY="pk_test_..."
   STRIPE_TEST_PRICE_ID="price_..."
   STRIPE_TEST_PASS_PRICE_ID="price_..."
   STRIPE_TEST_STARTER_PASS_PRICE_ID="price_..."
   STRIPE_TEST_TOPUP_PRICE_ID="price_..."
   STRIPE_TEST_PORTAL_CONFIG_ID="bpc_..."
   STRIPE_AUTOMATIC_TAX="false"
   S3NOMI_APP_VERSION="1.0.1"
   S3NOMI_RELEASES_BASE_URL="https://github.com/s3nomi/s3nomi_app/releases/download/v1.0.1"
   LEGAL_COMPANY_NAME="s3nomi LLC"
   LEGAL_COMPANY_ADDRESS="Bremerton, WA"
   LEGAL_GOVERNING_STATE="the State of Washington"
   LEGAL_CONTACT_EMAIL="info@s3nomi.net"
   ```
   - `once:<CODE>` single-use invite codes are reserved in memory for 30 minutes when creating a Stripe Checkout Session or PaymentIntent, released on `payment_intent.canceled` / `payment_intent.payment_failed` / `checkout.session.expired`, and permanently burned as keyed-`BLAKE3` digests in mode-`0600` `<ORDERS_FILE>.invites.used` only upon paid settlement (or `skip_stripe` completion).
   - Rotate or replenish the 100 single-use Alpha invite codes anytime via `../s3nomi/deploy.sh rotate-alpha-invites root@<IP> [--count <1..=100>]` (re-seals `/etc/s3nomi/s3nomi_site.secrets.age`, updates `/run/s3nomi-secrets-site/alpha_invite_code.key`, and restarts `s3nomi_site`).
   - Ensure `S3NOMI_ALLOW_DEV` and `LEPTOS_WATCH` are unset.

---

## 3. Path C — Hetzner Bare-Metal Paid Beta & Stable (`LEPTOS_ENV="PROD"` + `S3NOMI_DEVNET="false"`)

Zero live keys ever touch workstation or server disk in plaintext. Zero invite codes are used in Paid Beta or Stable.

1. **Mandatory Production Environment Variables (All 19 Required in `PROD` Stable):**
   - Core & origins: `LEPTOS_ENV` (`PROD`), `SITE_URL` (`https://s3nomi.net`), `S3NOMI_PUBLIC_ENDPOINT` (`https://s3.s3nomi.net`), `S3NOMI_WEB_APP_URL` (`https://app.s3nomi.net`), `S3NOMI_RELEASES_BASE_URL` (defaults to GitHub Releases for `S3NOMI_APP_VERSION`), `S3NOMI_APP_VERSION`.
   - Sidecar & blind index: `S3NOMI_ADMIN_URL` (`http://127.0.0.1:8080` or WireGuard `http://100.64.0.2:8080`), `S3NOMI_ADMIN_TOKEN` (loaded via `S3NOMI_ADMIN_TOKEN_FILE` on bare metal), `S3NOMI_BLIND_INDEX_KEY_FILE` (mandatory non-default 64-hex key matching `s3nomi` and `s3nomi_provisioner`).
   - Stripe live billing: `STRIPE_SECRET_KEY` (loaded via `STRIPE_SECRET_KEY_FILE` on bare metal from `/run/s3nomi-secrets-site/` — never plaintext on disk!), `STRIPE_WEBHOOK_SECRET` (loaded via `STRIPE_WEBHOOK_SECRET_FILE`), `STRIPE_PUBLISHABLE_KEY` (`pk_live_...`), `STRIPE_PRICE_ID`, `STRIPE_PASS_PRICE_ID`, `STRIPE_STARTER_PASS_PRICE_ID`, `STRIPE_TOPUP_PRICE_ID`, optional `STRIPE_PORTAL_CONFIG_ID` & `STRIPE_PORTAL_LOGIN_URL`, `STRIPE_AUTOMATIC_TAX="true"`.
   - Mandatory platform SHA-256 digests (matching `SHA256SUMS` and the 2-of-2 `Ed25519 + ML-DSA-65` `release-manifest.v1.json`): `S3NOMI_SHA256_LINUX`, `S3NOMI_SHA256_MACOS`, `S3NOMI_SHA256_WINDOWS`, `S3NOMI_SHA256_ANDROID` (plus optional `S3NOMI_SHA256_CLI`).
   - Legal entity & `17 U.S.C. § 512(c)(2)` Designated Copyright Agent (`dmca.copyright.gov`, `dmca@s3nomi.net`; abuse: `stop@s3nomi.net`): `LEGAL_COMPANY_NAME="s3nomi LLC"`, `LEGAL_COMPANY_ADDRESS="Bremerton, WA"`, `LEGAL_GOVERNING_STATE="the State of Washington"`, `LEGAL_CONTACT_EMAIL="info@s3nomi.net"`.
   - Optional emergency kill-switch: `S3NOMI_CHECKOUT_PAUSED="true"` pauses new `POST /checkout` and `POST /checkout/pass` (`HTTP 503`) while keeping top-ups, renewals, billing portal, `/welcome`, `/account/*`, `/api/pair/*`, and `/stripe/webhook` online. Leave `S3NOMI_ALPHA_INVITE_CODE`, `S3NOMI_ALPHA_INVITE_CODE_FILE`, `S3NOMI_ALLOW_DEV`, and `LEPTOS_WATCH` completely unset.
2. **RAM-Only Live Secret Sealing (`age` -> `tmpfs`):**
   - Seal live `STRIPE_SECRET_KEY` (`rk_live_...`) and `STRIPE_WEBHOOK_SECRET` (`whsec_...`) directly in RAM into `/etc/s3nomi/s3nomi_site.secrets.age` (decrypted at boot into `/run/s3nomi-secrets-site/*.key`, mode `0400 s3nomi_site:s3nomi_site`, regular non-symlink files verified with `O_NOFOLLOW`, `<= 4 KiB`).
   - Conflicting plain env vars and file-backed counterparts fail startup closed without logging secret bytes.

---

## 4. Stripe Dashboard & Webhook Reference

1. **Products & Prices:**
   - **Annual Auto-Renew (`$100.00 USD / year`, `~$8.33/mo`):** Recurring annual price (`POST /checkout`, `mode: "subscription"`), metadata `order_type=subscription`, `quota_gb=100`, `monthly_quota_gb=8.4` (`100 GiB/yr`, `8.4 GiB/30d`).
   - **1-Year Prepaid Pass (`$100.00 USD` one-time):** Non-renewing price (`POST /checkout/pass` & `POST /checkout/renew`, `mode: "payment"`), metadata `order_type=subscription` (or `renewal`), `auto_renew=false`, `quota_gb=100`, `monthly_quota_gb=8.4`, `duration_days=365`.
   - **6-Month Starter Pass (`$40.00 USD` one-time):** Non-renewing price (`plan=starter`, `mode: "payment"`), metadata `order_type=subscription` (or `renewal`), `auto_renew=false`, `quota_gb=40`, `monthly_quota_gb=6.7`, `duration_days=180`.
   - **Storage Top-Up (`$10.00 USD` one-time):** `order_type=topup`, `quota_gb=10` (`10 GiB` pack, `1..=10` packs; capped at `4` cumulative packs / `+40 GiB` in first `90` days and `2` packs / `$20` per checkout for `card_funding = "prepaid"`).
   - **Zero-Email, Strict Scrollwrap Waiver & Non-EEA Exclusion:** Payment Element (`wallets.link: 'never'`, optional browser-to-Stripe-only receipt email) and Hosted Checkout omit server-side email collection; `s3nomi_site` unconditionally discards upstream email fields (`"email"` key omitted on `100%` of `orders.jsonl` records). Every checkout enforces the full-width Terms + Privacy + Tails/SecureDrop Limits scrollwrap (with No-JS inline fallback) and stamps `s3nomi_tos_accepted=true`, `s3nomi_tos_version`, and `s3nomi_refund_waiver=final_non_refundable_scrollwrap` into every Checkout Session and PaymentIntent. Non-EEA multi-currency payments remain enabled; the 30-country EEA exclusion automatically refunds and cancels EEA cards (`s3nomi_eea_excluded`).
2. **Restricted Live Key Least-Privilege Permissions (`rk_live_...`):**
   - `Checkout Sessions`: Write
   - `Billing Portal Sessions`: Write
   - `PaymentIntents`: Write
   - `SetupIntents`: Write
   - `Refunds`: Write (`s3nomi_eea_excluded`, `s3nomi_early_fraud_warning`, `s3nomi_prepaid_cap_exceeded`)
   - `Charges` & `Invoices`: Read (unexpanded `charge.dispute.created`, `charge.refunded`, and `radar.early_fraud_warning.created` metadata hydration)
3. **Webhook Endpoint (`https://s3nomi.net/stripe/webhook`) — 13 Handled Events:**
   1. `checkout.session.completed`
   2. `checkout.session.async_payment_succeeded`
   3. `checkout.session.async_payment_failed`
   4. `checkout.session.expired` (releases in-memory `once:<CODE>` reservation)
   5. `payment_intent.succeeded` (Payment Element settlement + permanent `once:<CODE>` burn)
   6. `payment_intent.payment_failed` (releases in-memory `once:<CODE>` reservation)
   7. `payment_intent.canceled` (releases in-memory `once:<CODE>` reservation)
   8. `invoice.paid` (and/or `invoice.payment_succeeded`)
   9. `invoice.payment_failed`
   10. `charge.dispute.created`
   11. `charge.refunded`
   12. `customer.subscription.deleted`
   13. `radar.early_fraud_warning.created` (auto-refund + instant revocation before chargeback)
4. **Stripe Radar & Prepaid Gift-Card Settings (Sandbox & Live):**
   - **Disable** Stripe Dashboard's default built-in `"Block if postal code verification fails"` (`:address_zip_check: = 'fail'`) toggle in both Sandbox and Live mode so unregistered retail gift cards clear. When custom Radar rules are enabled, replace it with: `Block if :address_zip_check: = 'fail' and :card_funding: != 'prepaid' and @metadata['auto_renew'] != 'false'`.
   - Do not auto-block `AVS = Unavailable (U)` on prepaid cards.
   - Block `card_funding = 'prepaid' and :amount_in_usd: > 20 and metadata['order_type'] = 'topup'` (backed by webhook auto-refund).
   - Recurring annual subscriptions request `request_three_d_secure="any"`; one-time Prepaid Passes, renewals, and top-ups use `request_three_d_secure="automatic"`.
   - Payment Element `POST /v1/payment_intents` sends `allowed_payment_method_types[0]=card` for Stripe 2026-09-30 ("Endive")+ accounts and automatically retries once with `payment_method_types[0]=card` on legacy pre-2026-09-30 accounts returning `parameter_unknown`.

---

## 5. Day-2 Verification, WASM Bundle Metrics & Alpha-to-Stable Cutover

1. **Supply-Chain & Static-Asset Gate:**
   - Confirm `cargo audit --deny warnings` reports zero advisories (`rustls` / `rustls-post-quantum` past `RUSTSEC-2026-0349`; `patches/curve25519-dalek` past `RUSTSEC-2026-0620`) and `public/` contains strictly `apple-touch-icon.png`, `favicon-48x48.png`, `favicon-96x96.png`, `favicon.ico`, `favicon.svg`, `og-card.png`, and `robots.txt`.
2. **Content-Hashed Assets & WASM Bundle Ceiling (`hash-files = true`):**
   - Stage `target/release/hash.txt` alongside `/usr/local/bin/s3nomi_site` so `HydrationScripts` emits content-hashed `/pkg/s3nomi_site.<hash>.{js,wasm}` URLs (`Cache-Control: public, max-age=31536000, immutable`; unhashed fallbacks serve `no-cache`).
   - CI enforces a **`25,165,824` B (`24 MiB`)** raw pre-`wasm-bindgen` ceiling on `target/front/wasm32-unknown-unknown/wasm-release/s3nomi_site.wasm` (verified after every `cargo leptos build --release`).
3. **Live Edge Smoke Drill:**
   ```bash
   curl -fsSI http://127.0.0.1:3000/healthz
   curl -fsSI https://s3nomi.net/healthz
   curl -fsSI https://s3nomi.net/favicon.ico
   curl -fsSI https://s3nomi.net/download
   curl -fsSI https://s3nomi.net/pricing
   curl -fsSI https://s3nomi.net/ar/pricing
   curl -fsSI https://s3nomi.net/law-enforcement
   curl -fsSI https://s3nomi.net/welcome
   ```
   - Verify `HTTP/2 200`, TLS 1.3 `X25519MLKEM768`, `strict-transport-security`, per-request `'nonce-...'` CSP, `COOP`/`CORP: same-origin`, and `cache-control: no-store` + `referrer-policy: no-referrer` + `x-robots-tag: noindex` on `/welcome`.
   - Complete a checkout -> `/welcome?session_id=cs_live_...` -> verify quick-burn leave warning fires before and after reveal -> **Reveal One-Time Secret Key** (`POST /welcome/claim-secret`, second call `410 Gone`) -> pair via `SLOT4-SAS4-PIN4` (`K7M4-9R2W-T8X3`) over `/api/pair/{init,lookup,seal,consume}` (second consume `410 Gone`) -> verify secretless `$10` top-up, `POST /account/status`, `/billing-portal` (uniform `401` anti-oracle), `s3nomi-cli audit-web https://app.s3nomi.net`, and `/account/rotate-key` (`300s` cooldown `429`).
4. **Day-2 Client Release Digest Sync (`/download` & Partial-Matrix `HEAD` Probe):**
   - When shipping a new client version (`1.0.x`), update `S3NOMI_APP_VERSION`, `S3NOMI_RELEASES_BASE_URL`, `S3NOMI_SHA256_LINUX`, `S3NOMI_SHA256_MACOS`, `S3NOMI_SHA256_WINDOWS`, `S3NOMI_SHA256_ANDROID`, and `S3NOMI_SHA256_CLI` in `/etc/s3nomi/s3nomi_site.env` (and local `.secrets/<IP>_22/s3nomi_site.env`) **in place**, then run `sv restart /etc/runit/runsvdir/current/s3nomi_site`. Never overwrite `/run/s3nomi-secrets-site/alpha_invite_code.key` or `<ORDERS_FILE>.invites.used` during a client release bump.
   - During Alpha (`S3NOMI_DEVNET="true"`), `/download` runs a cached live `HEAD` availability check against `S3NOMI_RELEASES_BASE_URL` and automatically greys out unavailable platform downloads (for example if hosted macOS runners are unavailable on a tag) while keeping built desktop/Android assets and the `S3NOMI_WEB_APP_URL` Web Vault fallback active. Paid Beta & Stable (`S3NOMI_DEVNET="false"`) fail startup closed unless all 4 mandatory platform digests are present.
5. **Alpha -> Paid Beta / Stable Cutover:**
   - Wipe `/var/lib/s3nomi_site/orders.jsonl*` alongside the devnet `s3nomi` Fjall DB.
   - Rotate the offline `Ed25519 + ML-DSA-65` release signing root in `../s3nomi` and update `RELEASE_ROOT_COMPOSITE_FINGERPRINT` and `RELEASE_AUTONOMI_POINTER_WITNESS` in `src/download.rs` to match `../s3nomi_app/rust/s3nomi_loader_verify/src/lib.rs` (checked by `../s3nomi/deploy.sh prelaunch-check`).
   - Switch `S3NOMI_DEVNET="false"`, seal live Stripe secrets in RAM into `/etc/s3nomi/s3nomi_site.secrets.age`, remove `S3NOMI_ALPHA_INVITE_CODE` / `S3NOMI_ALPHA_INVITE_CODE_FILE` and all test Stripe variables, confirm all 4 mandatory platform SHA-256 digests are set, and restart `s3nomi_site`.
