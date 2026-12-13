# S3nomi Site (`s3nomi_site`): Security, Privacy, PCI & Accessibility Compliance Mapping (Self-Assessment)

**Reference Frameworks (Self-Assessed):** PCI-DSS v4.0 SAQ-A Posture | SOC 2 Trust Services Criteria | GDPR (Regulation (EU) 2016/679) / Non-EEA Scoping | WCAG 2.1 Level AA & AAA  
**Companion Deep-Dive Documents:** [SECURITY.md](SECURITY.md) | [THREAT_MODEL.md](THREAT_MODEL.md) | [PRIVACY.md](PRIVACY.md) | [ACCESSIBILITY.md](ACCESSIBILITY.md) | [TERMS_OF_SERVICE.md](TERMS_OF_SERVICE.md) | [LAW_ENFORCEMENT.md](LAW_ENFORCEMENT.md)

> **Non-Certification & HIPAA Disclaimer:** This document is an internal engineering self-assessment mapping `s3nomi_site`'s shipped technical controls to PCI-DSS v4.0 SAQ-A hosted-checkout boundaries, SOC 2 Trust Services Criteria, GDPR Articles 17/25/32 data-minimization/erasure principles, and WCAG 2.1 Level AAA accessibility criteria. **s3nomi LLC** is **not** independently SOC 2 Type II audited, **not** ISO/IEC 27001 certified, and **not** HIPAA-certified. S3nomi does not offer a Business Associate Agreement (`BAA`), and uploading or processing Electronic Protected Health Information (`ePHI`) is prohibited under [TERMS_OF_SERVICE.md](TERMS_OF_SERVICE.md).

---

## 1. Executive Summary & Architectural Boundaries

`s3nomi_site` (`https://s3nomi.net`) is the public marketing, developer documentation, legal portal, Stripe subscription/top-up checkout coordinator, zero-knowledge keyless onboarding portal, and ephemeral cross-device pairing relay for **S3nomi**:

1. **Zero Payment-Card Custody & Non-EEA Commercial Scoping (Hosted Stripe Checkout & Billing Portal — SAQ-A Posture):**
   - `s3nomi_site` never renders credit-card input fields, never loads third-party payment iframes on credential-bearing pages, and never receives, transmits, logs, or stores Primary Account Numbers (PAN), CVV codes, or bank routing numbers.
   - `POST /checkout` (`200 OK` Pre-Checkout Claim Ticket interstitial / JSON checkout payload) and `POST /checkout/topup` / `POST /billing-portal` (`303 See Other` redirects to Stripe) create server-side sessions against `https://api.stripe.com` over hybrid post-quantum TLS 1.3 (`rustls-post-quantum` negotiating `X25519MLKEM768`, `0x11ec`) and direct users to Stripe-hosted pages (`https://checkout.stripe.com` and `https://billing.stripe.com`), enforcing a mandatory 14-day digital-provisioning waiver (`confirm_immediate_provisioning=1`), two-layer 30-country EEA exclusion with automatic refunds (`s3nomi_eea_excluded`), and secretless top-up `cus_*` isolation.
2. **Zero Tracking, Zero Third-Party Scripts, & Strict Per-Request Nonce CSP:**
   - `s3nomi_site` sets zero tracking, locale, or session cookies across all 6 locales (`en`, `es`, `ar` [RTL], `zh`, `ru`, `hi`), embeds zero analytics/telemetry/fingerprinting scripts, and loads zero external fonts or CDN assets (all CSS, SVG, QR encoder, and `robots.txt` assets are compiled directly into the Rust binary).
   - Every SSR HTML response carries a per-request 128-bit CSPRNG `Content-Security-Policy` nonce (`default-src 'none'`, `frame-ancestors 'none'`, `object-src 'none'`), while standalone zero-JS credential-reveal responses enforce `script-src 'none'; connect-src 'none'; base-uri 'none'`.
3. **Zero-Knowledge Keyless Vault Key (`vk`), Hybrid-PQ Pairing & One-Time Secret Burn:**
   - `s3nomi_site` never handles customer file uploads, object ciphertexts, client-side passphrases, `S3G\x01` Family Guardian shares, or 256-bit Account Vault Keys (`vk`). In default Keyless High-Assurance Mode (`"m": "claim"`), `vk` is generated strictly in browser WASM (`crypto.getRandomValues`) and exported via local single-`<path>` inline SVG QR (`s3nomi://claim/v1#...`), `.s3nomi-kit` + 24-word BIP-39 mnemonic (`<ol class="bip39-list" dir="ltr" lang="en">`), or an ephemeral `120s` RAM-only `12-Character SLOT4-SAS4-PIN4` `X-Wing` (`X25519 + ML-KEM-768` + `ChaCha20-Poly1305`) sealed box (`/api/pair/*`).
   - Provisioned S3 `AWS_SECRET_ACCESS_KEY` values written by `s3nomi_provisioner` to mode-`0600` `orders.jsonl.results.jsonl` are protected against passive `GET` prefetch destruction, revealed **at most once** on CSRF-verified `POST /welcome/claim-secret` under exclusive `flock(LOCK_EX)`, scrubbed automatically after `S3NOMI_SECRET_TTL_SECS` (`900s` default, clamped `60..=86400s`), immediately burned on `PaymentRevoked` / `SuspendedAbuse` deactivations, and pruned to compact tombstones after `24h` (`30d` unclaimed stub retention) alongside count-bounded queue compaction (`QueueRetentionPolicy`).
4. **WCAG 2.1 Level AAA Accessibility & 100% Zero-JS Progressive Enhancement:**
   - Every route (`60` localized SSR endpoints), form, and credential reveal/rotation flow (`format=html|env|kit`) works both with WebAssembly hydration enabled and with JavaScript completely disabled (`Tor Browser` / `NoScript`), maintaining `>= 7.0:1` AAA text contrast, `>= 4.5:1` UI border/icon contrast, `21:1` (`#000000` on `#ffffff`) single-`<path>` inline SVG QR contrast, `>= 44px` touch targets, `320px` CSS viewport reflow without horizontal scrolling, screen-reader route/status live regions, and Windows High Contrast (`@media (forced-colors: active)`) support (detailed in [ACCESSIBILITY.md](ACCESSIBILITY.md)).

---

## 2. Data Minimization & Lifecycle Controls (GDPR Articles 17, 25 & 32 Principles)

| Data Category | Storage Location & Protection | Retention & Erasure Lifecycle |
| :--- | :--- | :--- |
| **Payment Card / Bank Details** | Hosted exclusively by **Stripe** (`checkout.stripe.com` / `billing.stripe.com`). | Never received or stored by `s3nomi_site`. EEA cards are auto-refunded (`s3nomi_eea_excluded`) before provisioning. |
| **Client 256-Bit Vault Key (`vk`), BIP-39 & `S3G\x01` Shares** | Browser WASM `Zeroizing` RAM only (or end-to-end sealed `X25519 + ML-KEM-768` + `ChaCha20-Poly1305` ciphertext in `/api/pair/*` RAM). | `vk`, `pin4`, and `S3G\x01` shares never touch `s3nomi_site` in cleartext; sealed `/api/pair/*` slots (`<= 1,024`) pop & zeroize on first `consume` or expire in `<= 120s`. |
| **Customer Email & Checkout Session Refs** | **`0` subscriber emails stored, hashed, or sent by S3nomi** (`s3nomi_site` unconditionally discards `customer_details.email`, `customer_email`, `billing_details.email`, `receipt_email`, and `metadata.email` across all checkouts and all 6 Stripe webhook event families, writing `"email": null` on `100%` of `orders.jsonl` records; opt-in `anonymous=1` sends `anon-<32hex>@no-email.s3nomi.net` + Claim Ticket so even Stripe collects no email, while leaving `anonymous=1` unchecked confines email strictly to **Stripe, Inc.** for receipts). Mode-`0600` `/var/lib/s3nomi_site/orders.jsonl*` (`992:992`). | Queues compact by `QueueRetentionPolicy` count thresholds (`orders.jsonl` > `2,048` completed -> `512`) and `.results.jsonl` prunes claimed/revoked full metadata after `24h` (`30d` unclaimed stub retention); persistent `s3nomi` & `.processed` state stores strictly **`pr1:<64-hex>` keyed-BLAKE3** payment-reference blind digests (zero email hashes; valid account selectors are strictly `tenant_id`, `access_key`, `bucket`, and `payment_ref`). |
| **Provisioned `AWS_SECRET_ACCESS_KEY`** | Mode `0600` `<ORDERS_FILE>.results.jsonl`, held in `Zeroizing<String>` RAM during reveal; orphan `.tmp.*` files zero-overwritten before unlink. | Burned to `null` (`"secret_key_burned": true`) immediately upon `POST /welcome/claim-secret`, on `POST /account/rotate-key`, on `"deactivate"` revocation webhooks, or automatically after `S3NOMI_SECRET_TTL_SECS` (`15m` default). |
| **Client IP Addresses (Rate Limiting)** | Ephemeral in-memory token-bucket tables (`EndpointRateLimiter` & `StripeLookupGuard`) storing **hourly-rotated keyed-BLAKE3 digests** of `/32` IPv4 & `/64` IPv6 addresses (`MAX_IP_BUCKETS = 8,192`). | Key rotated every `3,600s` (`300s` overlap); idle buckets swept every `60s` and evicted after `600s`; never logged at `INFO`/`WARN`/`ERROR` and never written to disk or cookies. |
| **Gateway Region Capacity Telemetry (`s3nomi`)** | Coarse `/24` IPv4 or `/48` IPv6 prefix classified in `< 100 ns` against an in-RAM static 10-macro-zone table (`NA-East`, `NA-West`, `APAC`, etc.) with immediate IP zeroization; stores **zero** IP addresses, **zero** IP sketches (`HyperLogLog`/Bloom), **zero** `tenant_id` / `access_key` / `bucket` links, and **zero** per-request timestamps. | Flushes only `24h` Discrete-Laplace-noised (`ε = 1.0`) and `k-anonymity`-thresholded aggregate zone counters, producing `0` per-account geographic records in `s3nomi.db` or under `18 U.S.C. § 2703` / `HEL1` imaging. |
| **Application & Edge Logs** | Caddy edge runs with HTTP access logging disabled; on bare-metal Void Linux hosts (`HEL1`), `/var/log/s3nomi_site` writes zero-PII operational telemetry to volatile RAM `tmpfs` (`/var/log/s3nomi-volatile`, `32 MiB`, `2 × 1 MiB` `svlogd` ring). | Never written to persistent NVMe flash; rotates out of volatile RAM automatically within `<= 24h` or on reboot. |

---

## 3. Self-Assessed SOC 2 Trust Services Criteria Mapping

| TSC ID | Criterion | `s3nomi_site` Technical Control | Code Reference |
| :--- | :--- | :--- | :--- |
| **CC6.1** | **Logical Access & Secret Isolation** | Local/WireGuard (`100.64.0.0/10`) `s3nomi` admin requests (`/_s3nomi/admin/onboard`) use constant-time-verified Bearer tokens (`S3NOMI_ADMIN_TOKEN`), `validate_local_admin_base_url`, `.no_proxy()`, and `.redirect(Policy::none())`. `s3nomi_site` never holds `S3NOMI_SERVER_KEY` or the offline DR recovery seed. | `src/main.rs` |
| **CC6.2** | **Keyless Onboarding, Delivery & Rotation** | Client-only 256-bit WASM `vk` generation (`"m": "claim"`), FIPS 203 §7.2-validated `12-Character SLOT4-SAS4-PIN4` `X25519 + ML-KEM-768` `/api/pair/*` relay with constant-time `consume_token` verification, atomic `LOCK_EX` one-time claim (`POST /welcome/claim-secret`), self-service `POST /account/status` & `POST /account/rotate-key` (`300s` per-tenant cooldown & uniform `401` anti-oracle responses), and chargeback revocation burn. | `src/app.rs`, `src/vault_kit/*`, `src/orders.rs`, `src/main.rs` |
| **CC6.6** | **DoS, Scanner, Slowloris & Amplification Defense** | Unified pre-permit `EndpointRateLimiter::check_ssr_get` (hourly-rotated keyed-BLAKE3 `/32` IPv4, `/64` IPv6 covering matched SSR routes and unmatched `404` paths) ahead of `concurrency_sem(256)`, `PrefaceAndIdleTimeoutIo` (`10s`), body caps (`5s`/`8 KiB` forms, `16 KiB` `/api/pair/*`; `10s`/`256 KiB` webhooks), `512` TCP cap, `StripeLookupGuard` protecting Stripe's `100 req/s` budget, and `2s..=300s` credential-failure exponential backoff. | `src/main.rs`, `src/stripe.rs` |
| **CC6.7** | **Post-Quantum Transport, Headers & Release Integrity** | `ssr`-gated `rustls-post-quantum` outbound TLS 1.3 (`X25519MLKEM768`, `0x11ec`), constant-time HMAC-SHA256 `Stripe-Signature` verification (`subtle::ConstantTimeEq`), per-request 128-bit nonce CSP, `HSTS`, `COOP`/`CORP`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `Zeroizing` buffers, and mandatory prod `S3NOMI_SHA256_*` + 2-of-2 `Ed25519 + ML-DSA-65` `release-manifest.v1.json`. | `src/stripe.rs`, `src/main.rs`, `src/download.rs` |
| **CC7.1** | **Startup & Supply-Chain Guardrails** | Fail-closed `evaluate_startup_config_for_build` on all release builds (unless dev-only `S3NOMI_ALLOW_DEV=1`), rejecting staging secrets, missing platform SHA-256 digests, non-`https://` or private `SITE_URL`s, and domain mismatches (`s3nomi.net`), paired with pre-release `cargo audit --deny warnings` advisory gating (`RUSTSEC-2026-0349`, `RUSTSEC-2026-0620`). | `src/main.rs`, `src/legal.rs`, `tests/startup_validation.rs` |

---

## 4. WCAG 2.1 Level AA & AAA Accessibility Conformance Summary

- **Contrast (`SC 1.4.3`, `1.4.6`, `1.4.11`):** Light and dark palettes in `style/main.css` enforce `>= 7.0:1` AAA body, muted, link, and button text contrast (`--text`, `--muted`, `--accent`), `>= 4.5:1` UI component border contrast (`--ui-border`) and `::placeholder` contrast, `>= 4.5:1` brand SVG strokes (`public/favicon.svg`: `4.7:1` light / `4.6:1` dark), and `21:1` (`#000000` on `#ffffff`) single-`<path>` inline SVG pairing QR codes.
- **Reflow, Multilingual & Screen-Reader Semantics (`SC 1.4.4`, `1.4.10`, `3.1.1`, `3.1.2`, `4.1.3`):** Responsive CSS Grid tracks (`minmax(min(100%, 15rem), 1fr)` / `minmax(min(100%, 19rem), 1fr)`) reflow cleanly down to `320px` CSS width across all 6 languages (`en`, `es`, `ar` [RTL], `zh`, `ru`, `hi`) with zero horizontal overflow, cohesive `.visually-hidden` currency readouts, `#s3nomi-route-announcer`, throttled `/welcome` `#welcome-status-announcer`, scoped `aria-invalid` + `aria-describedby` error bindings, and `>= 2.75rem` (`44px`) touch targets.
- **Keyboard, Focus & Forced Colors (`SC 2.1.1`, `2.4.1`, `2.4.7`, `2.5.5`):** Hydrated `.skip-link` and `RouteHashSync` / `s3nomi_sync_hash_target` manage focus without stealing initial load focus, URL hash navigation auto-expands target `<details>` disclosures, `tabindex="0" role="region"` `.table-scroll` enables keyboard table scrolling, and `@media (forced-colors: active)` preserves system high-contrast tokens across buttons, inputs, meters, BIP-39 lists, and focus rings. See [ACCESSIBILITY.md](ACCESSIBILITY.md) for the full VPAT criterion matrix.

---

## 5. Recurring Release Compliance Verification Protocol

Every production release passes `.github/workflows/ci.yml`'s automated CI checks (steps 1–5 and 7 below) plus local pre-release supply-chain auditing (step 6) prior to deployment:

1. `cargo fmt --all -- --check` (CI & local)
2. `cargo clippy --all-targets --features ssr -- -D warnings` (CI & local)
3. `cargo check --lib --target wasm32-unknown-unknown --no-default-features --features hydrate && cargo clippy --lib --target wasm32-unknown-unknown --no-default-features --features hydrate -- -D warnings` (CI & local)
4. `cargo test --features ssr` — including `src/main.rs`'s automated 14-document link, GFM anchor, runtime env-var, and contract parity tests (CI & local)
5. `cargo test --release --test startup_validation --features ssr` (CI & local)
6. `cargo audit --deny warnings` (local pre-release supply-chain gate)
7. `.github/workflows/ci.yml` static-asset & `README.md` link gate confirming `public/` contains strictly `["favicon.svg", "robots.txt"]` and `!Path("nots").exists()` (CI & local).
