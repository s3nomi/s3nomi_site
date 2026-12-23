# s3nomi Site (`s3nomi_site`) — Local Setup, Reverse Proxy & Production Deployment Guide

Complete operational setup guide for building, testing, auditing, and deploying **`s3nomi_site`** (`https://s3nomi.net`) both standalone for development and paired with `s3nomi` + `s3nomi_provisioner` + `s3nomi_app` Web Vault on bare-metal Void Linux (`HEL1`).

---

## 1. Toolchain & Local Development Setup

### 1.1 Install Rust, `cargo-leptos` & `cargo-audit`
```bash
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
source "$HOME/.cargo/env"
rustup target add wasm32-unknown-unknown
cargo install --locked cargo-leptos cargo-audit
```

### 1.2 Run Locally (Zero Stripe Account or Sibling Repo Needed)
- **Live-reload SSR + WASM hydration (`http://127.0.0.1:3000`, WS reload `:3001`):**
  ```bash
  LEPTOS_ENV=DEV cargo leptos watch
  ```
- **Fast SSR-only server (`MAIN_CSS`, `FAVICON_SVG`, and `ROBOTS_TXT` serve directly from embedded binary assets):**
  ```bash
  LEPTOS_ENV=DEV cargo run --features ssr
  ```
- **Local / QEMU Staging VM `--release` testing:** Release binaries enforce strict fail-closed production validation (`validate_production()`) by default. Pass `S3NOMI_ALLOW_DEV=1` strictly on local developer workstations or local Void Linux staging VMs (`void_vm.sh`) when testing a `--release` build without live Stripe keys (`S3NOMI_ALLOW_DEV` is stripped automatically on non-VM production hosts):
  ```bash
  LEPTOS_ENV=DEV S3NOMI_ALLOW_DEV=1 cargo run --release --features ssr
  ```

---

## 2. Production Compilation & Artifact Layout

Build the release Axum SSR binary (`ssr`-gated `rustls-post-quantum` TLS 1.3 `X25519MLKEM768` outbound client) and the size-optimized `wasm-release` (`opt-level = "z"`, LTO, pure-Rust client crypto) hydration bundle:

```bash
cargo audit --deny warnings
cargo leptos build --release
```

Generated artifacts staged by `../s3nomi/deploy.sh`:
- Server binary: `target/release/s3nomi_site` -> `/usr/local/bin/s3nomi_site`
- Static & WASM root: `target/site/` (`pkg/s3nomi_site.<hash>.js`, `pkg/s3nomi_site.<hash>.wasm`, `pkg/s3nomi_site.css`, `favicon.svg`, `robots.txt`) -> `/var/www/s3nomi_site/target/site`, plus `hash.txt` copied alongside `/usr/local/bin/s3nomi_site` (`hash-files = true` in `Cargo.toml`; hashed `/pkg/*.{js,wasm}` and matched CSS `?v=` serve `Cache-Control: public, max-age=31536000, immutable`, while unhashed fallbacks serve `no-cache`).

---

## 3. Production Environment File (`/etc/s3nomi/s3nomi_site.env`)

Create `/etc/s3nomi/s3nomi_site.env` with mode `0600` (`root:root`), keeping `S3NOMI_SERVER_KEY` and the offline DR recovery seed completely isolated out of `s3nomi_site`'s environment:

```bash
LEPTOS_ENV="PROD"
LEPTOS_OUTPUT_NAME="s3nomi_site"
LEPTOS_SITE_ADDR="127.0.0.1:3000"
LEPTOS_SITE_ROOT="/var/www/s3nomi_site/target/site"
LEPTOS_SITE_PKG_DIR="pkg"
LEPTOS_HASH_FILES="true"
S3NOMI_DEVNET="false"

SITE_URL="https://s3nomi.net"
S3NOMI_PUBLIC_ENDPOINT="https://s3.s3nomi.net"
S3NOMI_WEB_APP_URL="https://app.s3nomi.net"
S3NOMI_RELEASES_BASE_URL="https://github.com/s3nomi/s3nomi_app/releases/download/v1.0.0"
S3NOMI_APP_VERSION="1.0.0"
# Mandatory in PROD (64-hex digests matching SHA256SUMS & release-manifest.v1.json):
# Linux x86_64 `.AppImage`, macOS Universal `.dmg`, Windows portable single-file `.exe`, Android `.apk`:
S3NOMI_SHA256_LINUX="<64-hex>"
S3NOMI_SHA256_MACOS="<64-hex>"
S3NOMI_SHA256_WINDOWS="<64-hex>"
S3NOMI_SHA256_ANDROID="<64-hex>"
# Optional standalone verifier CLI digest & iOS store link:
# S3NOMI_SHA256_CLI="<64-hex>"
# S3NOMI_IOS_APP_URL="https://apps.apple.com/..."

# Bare-metal PROD reads secrets from /run/s3nomi-secrets-site/*.key (0400 s3nomi_site:s3nomi_site)
# so zero plaintext secrets live in /etc/s3nomi/s3nomi_site.env or /proc/<pid>/environ:
STRIPE_SECRET_KEY_FILE="/run/s3nomi-secrets-site/stripe_secret_key.key"
STRIPE_WEBHOOK_SECRET_FILE="/run/s3nomi-secrets-site/stripe_webhook_secret.key"
STRIPE_PRICE_ID="price_REPLACE_ANNUAL_100_USD"
# STRIPE_PASS_PRICE_ID="price_REPLACE_PASS_100_USD"
# STRIPE_STARTER_PASS_PRICE_ID="price_REPLACE_STARTER_40_USD"
STRIPE_TOPUP_PRICE_ID="price_REPLACE_TOPUP_10_USD"
STRIPE_AUTOMATIC_TAX="true"
# Optional non-secret publishable key (pk_live_... in PROD) enabling embedded zero-email
# Stripe.js Payment Element checkouts on `/` and `/pricing` (No-JS Hosted Checkout always works):
# STRIPE_PUBLISHABLE_KEY="pk_live_REPLACE_ME"
# Optional Stripe sandbox overrides automatically selected when S3NOMI_DEVNET=true:
# STRIPE_TEST_SECRET_KEY="sk_test_..."
# STRIPE_TEST_PUBLISHABLE_KEY="pk_test_..."
# STRIPE_TEST_WEBHOOK_SECRET="whsec_..."
# Optional Billing Portal config & custom portal CSP origin allowlist:
# STRIPE_PORTAL_CONFIG_ID="bpc_..."
# STRIPE_PORTAL_LOGIN_URL="https://billing.stripe.com/p/login/..."

S3NOMI_ADMIN_URL="http://127.0.0.1:8080"
S3NOMI_ADMIN_TOKEN_FILE="/run/s3nomi-secrets-site/admin_token.key"
# Mandatory non-default 32-byte (64-hex) blind-index key in PROD (via file or env):
S3NOMI_BLIND_INDEX_KEY_FILE="/run/s3nomi-secrets-site/blind_index.key"
ORDERS_FILE="/var/lib/s3nomi_site/orders.jsonl"
S3NOMI_SECRET_TTL_SECS="900"
# Optional closed-beta gate controls (leave unset/commented for general availability):
# S3NOMI_CHECKOUT_PAUSED="false"
# S3NOMI_ALPHA_INVITE_CODE_FILE="/run/s3nomi-secrets-site/beta_invite_code.key"
# S3NOMI_ALPHA_INVITE_CODE=""

LEGAL_COMPANY_NAME="s3nomi LLC"
LEGAL_COMPANY_ADDRESS="Bremerton, WA"
LEGAL_GOVERNING_STATE="the State of Washington"
LEGAL_CONTACT_EMAIL="info@s3nomi.net"
RUST_LOG="warn,s3nomi_site=info"
```

> **Bare-Metal `tmpfs` Secret Files (`/run/s3nomi-secrets-site/*.key`):** Production reads `STRIPE_SECRET_KEY_FILE`, `STRIPE_WEBHOOK_SECRET_FILE`, `S3NOMI_ADMIN_TOKEN_FILE`, and `S3NOMI_BLIND_INDEX_KEY_FILE` (plus optional `S3NOMI_ALPHA_INVITE_CODE_FILE`) from regular non-symlink files (`O_NOFOLLOW`, `<= 4 KiB`, mode `0400 s3nomi_site:s3nomi_site`). Plain env vars (`STRIPE_SECRET_KEY`, `STRIPE_WEBHOOK_SECRET`, `S3NOMI_ADMIN_TOKEN`, `S3NOMI_BLIND_INDEX_KEY`) remain accepted only as dev/migration fallbacks; setting both a plain env var and its `*_FILE` counterpart to conflicting values fails startup closed without logging secret bytes.

> **Blind-Index Key Sharing (`S3NOMI_BLIND_INDEX_KEY_FILE`):** Production startup (`validate_production`) requires a non-zero, non-default 64-hex `S3NOMI_BLIND_INDEX_KEY` or `S3NOMI_BLIND_INDEX_KEY_FILE` (`0400` or `0440` regular non-symlink file readable by `s3nomi_site` and `s3nomi_provisioner`) matching `s3nomi` so `pr1:<64-hex>` payment-reference blind-indexed sidecar markers and `QueueRetentionPolicy` compactions (`> 2,048` completed orders, `24h` claimed `.results.jsonl` pruning, `30d` unclaimed stubs) remain 100% aligned while omitting the `"email"` key on `100%` of `orders.jsonl` records and storing `0` subscriber emails or email hashes on disk.

> **Closed-Beta & Devnet Alpha Invite Codes (`S3NOMI_ALPHA_INVITE_CODE` / `S3NOMI_ALPHA_INVITE_CODE_FILE`):** Whenever `S3NOMI_DEVNET=true`, invitation-only alpha mode turns **ON automatically** (`<meta name="s3nomi-devnet-alpha" content="true">`): if neither `S3NOMI_ALPHA_INVITE_CODE` nor `S3NOMI_ALPHA_INVITE_CODE_FILE` is configured, `s3nomi_site` boots cleanly (`/healthz` `200 OK`) with a warning and rejects all checkouts fail-closed until at least one code is set. Every page renders a 6-locale **"Alpha Test Mode Only"** banner, and checkout opens an accessible pre-checkout **Alpha Invitation & Disclaimer Modal** letting invited testers choose either **Continue to Stripe Test Screen** (`Payment Element` sandbox) or **Skip Payment & Claim Test Account** (`skip_stripe: true` -> mints `cs_test_skip_<43_b64url>` directly into `orders.jsonl`, strictly blocked whenever `S3NOMI_DEVNET != true`). Two provisioning patterns are supported (zero extra env var names; mode `0400`/`0440`, `O_NOFOLLOW`, `<= 4 KiB` for `S3NOMI_ALPHA_INVITE_CODE_FILE`):
> - **One shared multi-use code for all alpha testers:** `S3NOMI_ALPHA_INVITE_CODE="ALPHA-TEAM-2026"` (or comma-separated `CODE1,CODE2`).
> - **One single-use code per alpha tester (`once:` prefix):** `S3NOMI_ALPHA_INVITE_CODE="once:ALPHA-ALICE-01,once:ALPHA-BOB-02"` (testers enter `ALPHA-ALICE-01` without `once:`). Consumed digests are recorded atomically as keyed-`BLAKE3` (`S3NOMI_BLIND_INDEX_KEY`) entries in mode-`0600` `<ORDERS_FILE>.invites.used` so each `once:` code can claim at most 1 account.
>
> In production (`S3NOMI_DEVNET=false`), leave `S3NOMI_CHECKOUT_PAUSED`, `S3NOMI_ALPHA_INVITE_CODE_FILE`, and `S3NOMI_ALPHA_INVITE_CODE` unset/commented for friction-free general availability (`0` extra UI fields on `/pricing`).

---

## 4. `runit` Service Supervision & Caddy TLS 1.3 Edge Proxy

### 4.1 Void Linux `runit` Service (`/etc/sv/s3nomi_site/run`)
- Runs as unprivileged user `s3nomi_site:s3nomi_site` (`992:992`) via `chpst -u s3nomi_site:s3nomi_site`.
- Owns `/var/lib/s3nomi_site` (`0700`) containing mode-`0600` `orders.jsonl` and `QueueRetentionPolicy`-compacted sidecars (`24h` claimed `.results.jsonl` metadata pruning, `30d` unclaimed stub retention), shared with `s3nomi_provisioner` (`s3nomi-onboard --watch-orders /var/lib/s3nomi_site/orders.jsonl --admin-url http://127.0.0.1:8080 --endpoint-url https://s3.s3nomi.net --devnet=false`).
- Logs zero PII/IPs to `/var/log/s3nomi_site` -> `/var/log/s3nomi-volatile/s3nomi_site` (`32 MiB` RAM `tmpfs`, `svlogd` `2 × 1 MiB` ring, `<= 24h` retention, never touching NVMe flash).

### 4.2 Caddy TLS 1.3 (`X25519MLKEM768`) Multi-Vhost Requirements
In production, Caddy terminates hybrid post-quantum TLS 1.3 (`X25519MLKEM768`, `0x11ec`) across the four public production vhosts (`s3nomi.net`, `app.s3nomi.net`, `releases.s3nomi.net`, and `s3.s3nomi.net`) with HTTP access logging disabled:

1. **`s3nomi.net` & `www.s3nomi.net` (`reverse_proxy 127.0.0.1:3000`):**
   - Configure `protocols tls1.3`, `trusted_proxies static 127.0.0.1/8 ::1`, `trusted_proxies_strict`, and `header_up X-Real-IP {client_ip}` so `extract_canonical_client_ip` / `extract_request_rate_key` and `EndpointRateLimiter::check_ssr_get` enforce accurate `/32` IPv4 and `/64` IPv6 hourly-rotated keyed-BLAKE3 digest limits.
   - **Preserve the browser `Origin` header untouched** (never strip or rewrite `Origin` via `header_up -Origin`) so `verify_same_origin_post_ext` validates `SITE_URL` (`https://s3nomi.net`) on `/checkout*`, `/billing-portal`, `/welcome/claim-secret`, `/account/status`, and form-encoded `/account/rotate-key`, whereas `POST /api/pair/{init,seal,consume}` & JSON `POST /account/rotate-key` use `verify_pair_or_json_rotate_origin`, `GET /api/pair/lookup` uses `verify_pair_lookup_origin`, and `OPTIONS` preflights on `/api/pair/*` & `/account/rotate-key` use `pair_cors_preflight` (`resolve_matched_pair_cors_origin` for `SITE_URL` + `S3NOMI_WEB_APP_URL`).
   - Prefix conditional edge fallback headers with `?` so Caddy protects synthetic upstream-down `502`/`503` responses without duplicating `s3nomi_site`'s dynamic per-request 128-bit nonce CSP:
     ```caddyfile
     header {
         ?Strict-Transport-Security "max-age=31536000; includeSubDomains; preload"
         ?X-Frame-Options "DENY"
         ?X-Content-Type-Options "nosniff"
         ?Cross-Origin-Opener-Policy "same-origin"
         ?Cross-Origin-Resource-Policy "same-origin"
         ?Permissions-Policy "camera=(), microphone=(), geolocation=()"
         ?Content-Security-Policy "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"
     }
     ```
   - Set `flush_interval -1` and `response_header_timeout 30s` (`> 25s` internal `TimeoutLayer`, distinct from `s3.s3nomi.net`'s `300s` timeout for `240s` `?sync=true` S3 commits).
2. **`app.s3nomi.net` (`s3nomi_app` WebAssembly Zero-Knowledge Vault):**
   - Serves static WASM/JS vault assets under a hash-free `Content-Security-Policy` (`script-src 'self' 'wasm-unsafe-eval'`, `web/coi_bootstrap.js`) with `Cross-Origin-Opener-Policy: same-origin` and `Cross-Origin-Embedder-Policy: require-corp` so WebAssembly multi-threading (`SharedArrayBuffer` Argon2id / STREAM workers) runs at full native speed.
3. **`releases.s3nomi.net` (Optional Mirror — `s3nomi_app` Signed Binaries, `SHA256SUMS` & 2-of-2 PQ `release-manifest.v1.json`):**
   - Optional self-hosted mirror for immutable versioned desktop/mobile/CLI binaries (`.AppImage`, `.dmg`, portable single-file `.exe`, `.apk`), `SHA256SUMS`, and `release-manifest.v1.json` (`Ed25519 + ML-DSA-65`); by default `/download` links directly to version-pinned GitHub Releases binaries (`https://github.com/s3nomi/s3nomi_app/releases/download/v<app_version>/<artifact>`) unless `S3NOMI_RELEASES_BASE_URL` is overridden.
4. **`s3.s3nomi.net` (`s3nomi` S3 Storage Gateway):**
   - Proxies `127.0.0.1:8080` (`response_header_timeout 300s`), blocks non-loopback `?secret_key=` query strings (`403 Forbidden`), serves authenticated `GET /_s3nomi/notices` for `§ 512(g)` and billing/terms in-band notices, and applies browser CORS preflight + `Access-Control-Expose-Headers` (`ETag`, `Content-Length`, `Content-Range`, `x-amz-request-id`, `x-amz-version-id`, `x-amz-meta-s3nomi-cipher`, `x-amz-meta-datamap`, `x-amz-meta-batch-offset`, `x-amz-meta-file-length`, `x-amz-meta-standalone`, `x-s3nomi-has-more`, `x-s3nomi-next-cursor`, `x-s3nomi-stream`, `x-s3nomi-tenant-*`, `x-s3nomi-pending-notices`) scoped strictly to `https://app.s3nomi.net`.

### 4.3 Split-Host Deployment Over WireGuard (Optional)
If isolating `s3nomi_site` on a dedicated web host separate from the bare-metal `s3nomi` storage gateway:
- Run `caddy` (`s3nomi.net`), `s3nomi_site`, `/var/lib/s3nomi_site/orders.jsonl`, and `s3nomi_provisioner` together on the web host (sharing `/etc/s3nomi/blind_index.key`).
- Establish an encrypted WireGuard point-to-point interface (`wg0`, e.g., `100.64.0.1` web host `<->` `100.64.0.2` `s3nomi` storage host) and set `S3NOMI_ADMIN_URL="http://100.64.0.2:8080"`. Both `s3nomi_site`'s `validate_local_admin_base_url` and `s3nomi`'s `verify_admin_http_request` natively accept direct RFC 6598 `100.64.0.0/10` (as well as RFC 1918 and IPv6 ULA `fc00::/7`) peers while rejecting proxy-forwarded headers.

### 4.4 External S3 CLI & SDK Path-Style Quickstart (`https://s3.s3nomi.net`)
External S3 tools default to virtual-hosted-style URLs (`{bucket}.s3.s3nomi.net`), which trigger TLS hostname mismatches against `https://s3.s3nomi.net` unless explicitly configured for path-style addressing (`https://s3.s3nomi.net/{bucket}/{key}`):

- **AWS CLI v2:**
  ```bash
  aws configure set default.s3.addressing_style path
  aws s3 ls s3://$S3NOMI_BUCKET --endpoint-url https://s3.s3nomi.net --region eu-north-1
  ```
- **rclone (`~/.config/rclone/rclone.conf`):** Set `force_path_style = true` alongside `endpoint = https://s3.s3nomi.net` and `region = eu-north-1`.
- **restic:** Pass `-o s3.bucket-lookup=path` (e.g., `restic -r s3:https://s3.s3nomi.net/$S3NOMI_BUCKET -o s3.bucket-lookup=path snapshots`).
- **Python `boto3`:** Configure `Config(s3={"addressing_style": "path"}, read_timeout=300)` against `endpoint_url="https://s3.s3nomi.net"` and `region_name="eu-north-1"`.
- **`s3nomi-cli`:** Uses path-style addressing against `https://s3.s3nomi.net` natively out of the box (with client-side `S3N\x03` encryption and prefix-preserving SIV paths enabled by default).

---

## 5. Troubleshooting

- **Process exits immediately with `configuration error:` in `--release`:** Inspect stderr; release builds enforce `validate_production()` unless `S3NOMI_ALLOW_DEV=1` is set (and no live Stripe keys or `S3NOMI_DEVNET=false` are present). Confirm `SITE_URL` is `https://s3nomi.net` (never `.com` or `.io`), `LEGAL_CONTACT_EMAIL` matches `SITE_URL`'s registrable domain, `STRIPE_WEBHOOK_SECRET` is not `whsec_staging_void_vm_secret_key_0123456789`, `S3NOMI_SHA256_{LINUX,MACOS,WINDOWS,ANDROID}` and `S3NOMI_BLIND_INDEX_KEY[_FILE]` are valid 64-hex values, and `S3NOMI_ADMIN_TOKEN` is set and non-placeholder.
- **`POST /checkout/topup` redirects to `/pricing?topup_error=unavailable`:** Confirm `s3nomi` is reachable at `S3NOMI_ADMIN_URL` (`127.0.0.1:8080` or WireGuard IP) and `S3NOMI_ADMIN_TOKEN` matches `/etc/s3nomi/s3nomi.env` byte-for-byte.
- **`POST /welcome/claim-secret` or `POST /api/pair/seal` returns `403 Forbidden`:** Verify `SITE_URL` matches the exact `https://` origin in the browser address bar and Caddy is forwarding `Origin` and `Sec-Fetch-Site` unmodified.
- **Web Vault (`app.s3nomi.net`) cross-device pairing (`POST /api/pair/init`) or JSON rotation fails CORS:** Verify `S3NOMI_WEB_APP_URL` in `/etc/s3nomi/s3nomi_site.env` matches the exact `https://` origin of the deployed Web Vault (`https://app.s3nomi.net`) without a trailing slash.
- **`POST /account/rotate-key` returns `429 Too Many Requests` (`rate_limited`):** `s3nomi_site` and `s3nomi` enforce a `300s` (`5-minute`) per-tenant cooldown between consecutive successful key rotations to prevent credential-churn DoS on the DR chain; wait for the `Retry-After` window before rotating again.
