# Contributing to s3nomi Site (`s3nomi_site`)

Engineering workflow and contributor guide for **`s3nomi_site`**, the dual-target Rust (Edition 2024) **Leptos 0.8 + Axum 0.8** server-side rendered (`ssr`) and WebAssembly-hydrated (`hydrate`) web application for **s3nomi**.

Before opening a pull request or running an AI coding session, read **[AGENTS.md](AGENTS.md)** (the 10 non-negotiable engineering invariants and behavior-named testing rule) and **[SPECIFICATION.md](SPECIFICATION.md)** (wire, security, localization, accessibility, and sidecar contracts).

---

## 1. Hermetic Standalone Architecture & Dual-Target Model

`s3nomi_site` is **100% standalone**: you never need `../s3nomi`, `../s3nomi_app`, or `../bigger_picture` checked out on disk to build, lint, or run the complete test suite.

Every commit compiles **twice** from the same Rust crate:
1. **Server Target (`--features ssr`, binary `s3nomi_site`):** Native Axum 0.8 + Hyper 1.x HTTP server linking `tokio`, `leptos_axum`, `reqwest` with `rustls-post-quantum` (TLS 1.3 `X25519MLKEM768`), `hmac`/`sha2`/`subtle`, and `libc` (`flock`, `O_NOFOLLOW`, `O_DIRECTORY` `fsync`).
2. **Client Target (`--target wasm32-unknown-unknown --no-default-features --features hydrate`, `cdylib`):** Size-optimized (`wasm-release`: `opt-level = "z"`, LTO) browser WebAssembly bundle running reactive Leptos hydration across all 6 locales (`src/i18n/*`) and pure-Rust client-side keyless cryptography (`src/vault_kit/*`: `256`-bit CSPRNG `vk` generation, single-`<path>` inline SVG QR encoding, 24-word BIP-39 encoding, and `12-Character SLOT4-SAS4-PIN4` `X-Wing` `X25519 + ML-KEM-768` + `ChaCha20-Poly1305` cross-device pairing).

---

## 2. Local Development Setup

### 2.1 Toolchain Prerequisites
```bash
# Rust 1.85+ (Edition 2024)
rustup update stable
rustup target add wasm32-unknown-unknown
cargo install --locked cargo-leptos cargo-audit
```

### 2.2 Running Locally
- **Interactive SSR + WASM live reload (`http://127.0.0.1:3000`, reload WS `:3001`):**
  ```bash
  LEPTOS_ENV=DEV cargo leptos watch
  ```
- **Fast SSR-only cycle (`MAIN_CSS`, `FAVICON_SVG`, and `ROBOTS_TXT` serve from embedded compile-time assets):**
  ```bash
  LEPTOS_ENV=DEV cargo run --features ssr
  ```
- **Testing `--release` builds locally without live Stripe keys:**
  Release binaries default to fail-closed production validation (`validate_production()`); pass `S3NOMI_ALLOW_DEV=1` explicitly during local release testing:
  ```bash
  LEPTOS_ENV=DEV S3NOMI_ALLOW_DEV=1 cargo run --release --features ssr
  ```

---

## 3. Coding Rules for Dual-Target Rust, Client Crypto, i18n & Accessibility

### 3.1 Strict `ssr` vs. `hydrate` Feature Gating
- **Never leak C/OS crates into `wasm32`:** Keep `tokio`, `axum`, `reqwest`, `rustls`, `rustls-post-quantum` (`aws-lc-sys`), and `libc` strictly optional in `Cargo.toml` and gated behind `#[cfg(feature = "ssr")]`. Pulling `aws-lc-sys` or `tokio::net` into unguarded shared modules breaks `--target wasm32-unknown-unknown --no-default-features --features hydrate`.
- **Keep client crypto 100% pure-Rust `no_std`-clean (`src/vault_kit/*`):** Shared cryptographic primitives used in `/welcome` and `/pricing#rotate-keys` (`X25519`, pure-Rust FIPS 203 `ML-KEM-768`, `ChaCha20-Poly1305`, `BLAKE3`, BIP-39, Crockford Base32 `SLOT4-SAS4-PIN4`, and the single-`<path>` inline SVG QR generator) must compile cleanly to `wasm32-unknown-unknown` with zero external JS or CDN calls.
- **`Zeroizing` Memory Discipline:** Wrap every secret key, webhook secret, admin/blind-index token, client `vk`, BIP-39 phrase, QR payload, and `/api/pair/*` token/`pin4` in `zeroize::Zeroizing` (or `SharedZeroizedSecret` / `Bytes::from_owner`). Never log client IPs, `session_id` (`cs_...`), `email`, `payment_ref`, or `bucket` at `INFO`/`WARN`/`ERROR`.

### 3.2 Synchronous `<meta name="s3nomi-*">` Hydration & Zero-Dependency 6-Locale Parity
- **Hydration Tags:** Runtime server configuration rendered inside shared UI components (`SiteOrigin`, `LegalConfig`, `CheckoutGatePublicConfig`, `AppReleaseConfig`, initial `SiteLocale`, and initial `DetailMode` [`s3nomi-view-mode`]) is emitted into `<head>` `<meta name="s3nomi-*">` tags during SSR and cached synchronously in `src/lib.rs` **before** `hydrate_body(App)`.
- **Zero-Wildcard 6-Locale `src/i18n/` & Dual-Detail (`DetailMode`) Parity:** Keep `#![deny(unreachable_patterns)]` and `0` `_ =>` wildcards across all `SiteLocale` and `DetailMode` matches (`en` / `En`, `es` [`es-419`] / `Es`, `ar` [RTL] / `Ar`, `zh` / `Zh`, `ru` / `Ru`, `hi` / `Hi`; `Simple` default vs. `?view=advanced` `Advanced`). Never store language or view-mode preferences in cookies or `localStorage`, never load external Google/CDN fonts, maintain exact static prefix routing (`/{es,ar,zh,ru,hi}/*`), and keep `stripe_locale()` mapping `ar`/`hi` -> `"auto"` and `es` -> `"es-419"`.
- **Leptos `tachys` View Tuple Limits:** Keep every `view! { ... }` element/fragment tuple strictly `< 16` children by splitting cohesive sub-components whenever adding new sections.

### 3.3 Route, Security, Accessibility & Asset Checklists
- **New HTTP routes (`src/main.rs`):**
  - Keep `apply_outer_security_headers` outermost and `EndpointRateLimiter::check_ssr_get` (backed by ephemeral per-boot keyed-BLAKE3 `/32`-IPv4 & `/64`-IPv6 RAM rate-limit digests rotating hourly) outside `concurrency_sem(256)` so error/throttled responses always carry nonce CSP, HSTS, COOP/CORP, and `Cache-Control: no-store` on sensitive paths.
  - Enforce `MAX_CHECKOUT_FORM_BYTES` (`8 KiB`; `MAX_PAIR_BODY_BYTES = 16,384` on `/api/pair/*`), `verify_same_origin_post_ext` (keeping `S3NOMI_WEB_APP_URL` CORS + `OPTIONS` preflight scoped strictly to `/api/pair/*` and JSON `POST /account/rotate-key`), and `EndpointRateLimiter` **before** reading bodies or spawning `run_queue_blocking_io` (`Semaphore(8)`) tasks.
- **Accessibility & No-JS Parity ([ACCESSIBILITY.md](ACCESSIBILITY.md)):**
  - Verify `>= 7.0:1` AAA text contrast, `>= 4.5:1` UI border contrast (`--ui-border`), `21:1` (`#000000` on `#ffffff`) single-`<path>` QR contrast, `>= 2.75rem` (`44px`) `.copy-btn`/`.btn-sm` touch targets, `.visually-hidden` currency readouts paired with `aria-hidden="true"` price spans, `#s3nomi-route-announcer` & throttled `/welcome` `#welcome-status-announcer`, scoped `aria-invalid` + `aria-describedby` error bindings, `<ol class="bip39-list" role="list" dir="ltr" lang="en">`, character-spaced `SLOT4-SAS4-PIN4` readouts (`K 7 M 4 — 9 R 2 W — T 8 X 3`), `320px` overflow-free RTL/LTR reflow, `@media (forced-colors: active)`, and full `<form method="post">` / `<noscript>` No-JS operation.
- **Static Asset & Sidecar Git Hygiene:**
  - `.github/workflows/ci.yml` enforces that `public/` contains strictly `["favicon.svg", "robots.txt"]` (no stray scratch files).
  - Keep `.gitignore` covering `/data`, `*.jsonl`, `*.jsonl.*`, and `*.lock` (`!Cargo.lock`) so local `orders.jsonl*` test sidecars are never committed.
- **Frozen Cross-Repo Contracts:**
  - Do not alter `orders.jsonl*` (`"email"` key omitted on `100%` of records) / `pr1:<64-hex>` schemas, `POST /_s3nomi/admin/onboard` payloads, canonical `v = 1` claim envelopes (`"m": "claim" | "conn" | "rotate"`, `"pm": "siv" | "cleartext"`, empty `"bkt": ""` on blank-bucket rotation, `vk` omitted on `"conn"`/`"rotate"`), or `/api/pair/*` cryptographic domain strings (`"s3nomi-pair-sas-v3"`, `"s3nomi-pair-xwing-seal-v3"`, `b"S3P\x03:"`, `"m": "guardian_share"` `S3G\x01`) without coordinated lockstep verification across `s3nomi` and `s3nomi_app`.

---

## 4. Mandatory Pre-PR Verification & Supply-Chain Audit Gate

Run and pass **all 7 verification gates** locally before submitting any pull request (and never weaken, delete, or `#[ignore]` existing tests; name all tests strictly after the behavior or invariant they verify):

```bash
# 1. Formatting check
cargo fmt --all -- --check

# 2. Server (ssr) Clippy lints (zero warnings allowed)
cargo clippy --all-targets --features ssr -- -D warnings

# 3. Client (wasm32 hydrate) compilation & Clippy lints (verifies zero ssr/aws-lc-sys leakage)
cargo check --lib --target wasm32-unknown-unknown --no-default-features --features hydrate
cargo clippy --lib --target wasm32-unknown-unknown --no-default-features --features hydrate -- -D warnings

# 4. Full unit, SSR, pairing, i18n, WCAG, outbound PQ-TLS, concurrency & 14-doc parity test suite
cargo test --features ssr

# 5. Subprocess release-mode fail-closed startup validation suite
cargo test --release --test startup_validation --features ssr

# 6. RustSec supply-chain advisory gate (verifies RUSTSEC-2026-0349 & RUSTSEC-2026-0620 clean)
cargo audit --deny warnings

# 7. Full production SSR binary + wasm-release bundle build
cargo leptos build --release
```

If you add, rename, or change any environment variable or documentation heading/file, update **[README.md](README.md)** (§3 Environment Variables Reference and §5 Documentation Links) and the affected suite docs so CI's `cargo test --features ssr` 14-document link, anchor, and env-var parity tests (and `.github/workflows/ci.yml`'s `public/` & `README.md` link check) pass cleanly.
