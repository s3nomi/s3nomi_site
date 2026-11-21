# S3nomi Site — Audit & Engineering Roadmap (`TODO.md`)

Comprehensive audit of **`s3nomi_site`** covering security vulnerabilities, backend/SSR bugs, usability & accessibility gaps, and cross-repository integration and documentation discrepancies with **`../s3nomi`** (gateway & provisioner), **`../bigger_picture`** (Lean 4 / seL4 MCS / Microkit formal verification stack), and **`../s3nomi_app`** (cross-platform client).

Severity levels:
- **`[P0 CRITICAL]`** — Data/credential loss, checkout/service availability DoS, or material technical/legal misrepresentation that must be fixed before taking live customer payments.
- **`[P1 HIGH]`** — Production operational footguns, security/rate-limit gaps, major onboarding friction, or broken operator documentation.
- **`[P2 MEDIUM]`** — Defense-in-depth hardening, UX polish, WCAG accessibility compliance, unit/terminology consistency, and test/CI coverage.
- **`[P3 LOW]`** — Repository hygiene, dead assets, and minor ergonomic improvements.

---

## 1. Security, Provisioning & Integration Bugs (`s3nomi_site` ↔ `s3nomi`)

- [x] **1.1 [P0 CRITICAL] Passive `GET` One-Time Secret Burn + Leptos `SsrMode::OutOfOrder` Streaming Destroys Customer `AWS_SECRET_ACCESS_KEY` Credentials**
  - **Location**: `src/app.rs:60, 843-939, 1006-1196`, `src/main.rs:336-389, 575-596`, `src/orders.rs:439-575` (and cross-repo interaction with `../s3nomi/src/bin/onboard.rs:462-467, 1221, 1653-1657`)
  - **Bug**:
    1. **`SsrMode::OutOfOrder` drops security headers on `/welcome` and permanently blackholes No-JS users (`src/app.rs:60, 885-896, 1016-1026`)**: `<Route path=StaticSegment("welcome") view=Welcome />` uses Leptos 0.8's default `SsrMode::OutOfOrder` (`render_app_to_stream_with_context`) paired with a non-blocking `Resource::new(session_id, get_welcome_order_view)`. During `GET /welcome?session_id=cs_...`:
       - `leptos_axum` flushes the initial HTML `<head>` (`<MetaTags />`), `<Suspense>` fallback (`"Preparing your S3nomi account…"`), and HTTP response headers **before** `get_welcome_order_view` resolves.
       - Consequently, `ResponseOptions::insert_header` (`Cache-Control: no-store, no-cache, must-revalidate` and `Referrer-Policy: no-referrer` at `src/app.rs:885-896`) runs *too late* to affect the `GET /welcome` HTML response headers, which instead go out with router-level `referrer-policy: strict-origin-when-cross-origin` and **no `Cache-Control: no-store`**, allowing browser disk caches / bfcache to persist the streamed HTML containing `AWS_SECRET_ACCESS_KEY`.
       - Because `OutOfOrder` streaming injects the resolved `<Suspense>` view via a trailing `<template>` + inline `<script>` swap fragment, any privacy-conscious user with JavaScript disabled (e.g., Tor Browser or NoScript — despite `CheckoutForm` at `src/app.rs:150` explicitly advertising No-JS support) sees only `"Preparing your S3nomi account…"` forever, **even though the server already executed `find_provisioned_result` during SSR and permanently burned their `secret_key` from `orders.jsonl.results.jsonl`**.
       - Likewise, when `order.status == "pending"`, `<Meta http_equiv="refresh" content="2" />` (`src/app.rs:1187`) is rendered *inside* `<Suspense>` after `<MetaTags />` in `<head>` has already streamed out, so `<meta http-equiv="refresh">` is never emitted in `<head>` without client JS hydration.
    2. **State-mutating secret burn on passive `GET` loses credentials on prefetch, scanners, or refresh races (`src/orders.rs:532-549`, `src/main.rs:369-388`, `src/app.rs:914-939`)**: Both `GET /welcome?session_id=...` and `GET /api/order-status?session_id=...` immediately overwrite `secret_key` with `null` (`secret_key_burned: true`) on the first read. Browser speculative prerendering, corporate/antivirus link scanners, mobile tab reloads, or a race between the 2-second auto-refresh (`src/app.rs:1187`) and a manual click consumes `secret_key` on an aborted/unrendered HTTP response. The next rendered response shows *"your AWS_SECRET_ACCESS_KEY ... has already been permanently wiped from our server"* (`src/app.rs:1093-1096`) to a paying customer who never saw it, and there is no key-rotation endpoint.
    3. **100% credential loss on delayed/asynchronous payment methods (`src/stripe.rs:337` vs `src/orders.rs:17, 516-530`)**: `s3nomi_site` processes `checkout.session.async_payment_succeeded` (SEPA Debit, ACH, bank redirects, etc., which clear hours or days after checkout when the customer is offline). `s3nomi_provisioner` provisions the account as soon as the webhook arrives, writes `secret_key` to `results.jsonl` with `provisioned_at = now` (never emailing `secret_key`, per `onboard.rs:1221`), and scrubs it after `DEFAULT_SECRET_KEY_TTL_SECS = 900` (15 minutes). By the time the customer opens their confirmation email and visits `/welcome`, `secret_key` is guaranteed to be expired and permanently erased.
    4. **Plaintext `secret_key` persists in inline hydration `<script>` DOM (`src/app.rs:844-857`)**: `WelcomeOrderView::into_vec` embeds `secret_key` in Leptos's serialized resource payload inside inline `<script>` tags in `document.body`, leaving it exposed to DOM inspection/serialization even after viewing.
  - **Fix**:
    1. Apply `Cache-Control: no-store, no-cache, must-revalidate`, `Pragma: no-cache`, and `Referrer-Policy: no-referrer` via an Axum route/middleware layer directly on `/welcome` and `/api/*`, and switch the `/welcome` route to `SsrMode::Async` (or `Resource::new_blocking`) so headers, `<Meta http_equiv="refresh">`, and No-JS HTML work deterministically.
    2. **Never burn `secret_key` on passive `GET`**: change `GET /welcome` and `GET /api/order-status` to non-destructively report `secret_claimable: true` (without returning `secret_key`), and require an explicit user-triggered `POST /welcome/claim-secret` (with CSRF/Origin check, returning the secret once or streaming a downloadable credentials file) to burn `secret_key`.
    3. For `checkout.session.async_payment_succeeded` (or unclaimed secrets in general), either decouple the 15-minute TTL from background webhook provisioning (e.g., mint/decrypt or rotate the initial key on first authenticated claim, or extend TTL + include a one-time `/welcome?session_id=...` claim link in the `s3nomi-onboard` confirmation email).

- [x] **1.2 [P0 CRITICAL] Unauthenticated Stripe API Rate-Limit Exhaustion (Checkout DoS) & Divergent Fallback Order Records**
  - **Location**: `src/main.rs:349-437`, `src/app.rs:897-998`, `src/stripe.rs:232-267`
  - **Bug**:
    1. **Unauthenticated 1:1 Stripe API amplification (`src/main.rs:405`, `src/app.rs:956`, `src/orders.rs:52-59`)**: Whenever `session_id` is absent from local JSONL files, both `GET /api/order-status?session_id=...` and `POST /api/get_welcome_order_view` call `stripe::fetch_paid_checkout_session(&cfg, sid)` for *any* string matching `[A-Za-z0-9_-]{1..128}` (`is_valid_lookup_id` does not even require a `cs_` prefix!). An unauthenticated attacker requesting random `cs_...` IDs triggers 1:1 outbound `GET https://api.stripe.com/v1/checkout/sessions/{sid}` calls with the live `STRIPE_SECRET_KEY`, exhausting Stripe's live `100 req/s` account rate limit and causing legitimate `POST /checkout` and `POST /checkout/topup` sessions to fail with HTTP `429`.
    2. **Fallback record diverges from `extract_webhook_order_record` & accepts non-S3nomi sessions (`src/main.rs:406-425`, `src/app.rs:958-977` vs `src/stripe.rs:345-374`)**:
       - The duplicated fallback code omits `s["customer_email"]` fallback (`s["customer_details"]["email"]` only), omits `str_or_obj_id` on `customer` and `subscription`, does not verify that the Checkout Session actually belongs to `s3nomi_site` (e.g., checking `metadata.order_type` / `price_id`), and silently swallows `st.orders.append(...)` I/O errors (`let _ = ...` at `src/main.rs:426` and `src/app.rs:985`), returning fake `"status": "pending"` even if disk write failed!
    3. **Copy-paste drift between `order_status_api` and `get_welcome_order_view`**: `main.rs` and `app.rs` duplicate ~90 lines of order-resolution logic with inconsistent status codes/strings (`"missing_session_id"` / `"invalid_session_id"` vs `"missing"` / `"not_found"`), inconsistent defaults (`endpoint_url` defaults to `"https://s3.s3nomi.com"` in `app.rs:929` vs `null` in `main.rs:382`; `res["quota_gb"].as_u64().unwrap_or(100)` in `app.rs:931` turns string `"10"` into `100` on top-ups), and `get_welcome_order_view` falls back to `StripeConfig::from_env()` + `OrderQueue::spawn` per call if context is missing (`src/app.rs:913, 980`).
  - **Fix**:
    1. Enforced strict Checkout Session prefix & key-mode validation (`is_valid_stripe_checkout_session_id`: `cs_live_` in live mode / `cs_test_` in test mode, length `20..=128`), added `StripeLookupGuard` tracking locally-minted `cs_*` IDs on `create_checkout_session_tracked` / `create_topup_checkout_session_tracked` in a bounded 48h TTL cache alongside bounded negative caching (`300s` on `404`, `5s` on open/foreign) and spoof-resistant per-IP (`/64`-masked IPv6) + isolated minted vs un-minted global token buckets (`429 Too Many Requests` + `Retry-After`), and propagated `orders.append` errors as HTTP `503 Service Unavailable` (`TemporaryError`).
    2. Extracted `stripe::normalize_checkout_session_record` / `classify_s3nomi_session_ownership` (verifying `metadata.order_type` in `{"subscription", "topup"}`, `mode`, `access_key_id`, `price_id`, `success_url`, and `livemode`) and unified `/api/order-status` + `Welcome` on `orders::resolve_order_status` using `AppState` SSR context without `StripeConfig::from_env()` or `OrderQueue::spawn` per-call fallbacks.

- [x] **1.3 [P1 HIGH] Crash-Truncated `orders.jsonl` EOF Line Concatenation Silently Drops Next Paid Order + Missing Parent-Directory `fsync` on Secret Burn**
  - **Location**: `src/orders.rs:114-154, 283-384`
  - **Bug**:
    1. **Truncated partial line at EOF corrupts subsequent valid order (`src/orders.rs:301-320, 358-361`)**: If an OS crash, power loss, or `SIGKILL` leaves a partial non-`\n`-terminated line at the end of `orders.jsonl`, `OrderQueue::spawn` reopens `orders.jsonl` with `.append(true)` without inspecting or repairing the trailing byte. The very next verified paid Stripe webhook is appended directly onto the end of that broken fragment (`{"truncated...{"event_id":"evt_paid",...}\n`), causing `s3nomi-onboard` (`../s3nomi/src/bin/onboard.rs:1675`) to fail `serde_json::from_str(line)` and skip **both** records, while `s3nomi_site` marks `evt_paid` / `session_id` as `seen` and returns `200 OK` to Stripe so it is never retried.
    2. **Missing parent-directory `fsync` after atomic `rename` & file creation (`src/orders.rs:145-149, 309-319`)**: `write_mode_0600_atomic` calls `f.sync_data()?` on the temp file and `std::fs::rename(&tmp_path, path)` without `fsync`ing the parent directory. An unclean power loss right after burning `secret_key` in `orders.jsonl.results.jsonl` can roll back the directory entry to the old inode and resurrect the unburned `AWS_SECRET_ACCESS_KEY` on disk.
  - **Fix**:
    1. Repaired non-`\n`-terminated and crash-corrupted `orders.jsonl` files in `OrderQueue::spawn` (`repair_append_jsonl_file`) before hydrating `seen` deduplication state: complete valid JSON records missing only a trailing `\n` have `\n` appended + `sync_all()`, whereas truncated/corrupt fragments are quarantined to mode-`0600` `<orders_path>.corrupt` (redacting any potential secret substrings) and truncated back to the last `\n` + `sync_all()` so both subsequent paid webhooks and Stripe retries of the interrupted webhook succeed cleanly.
    2. Added `sync_parent_dir` / `ensure_parent_dirs_synced` (`O_RDONLY | O_DIRECTORY` + `sync_all()` on Unix, normalizing bare filenames via `.`) and upgraded `write_mode_0600_atomic` (`f.sync_all()?` + `rename` + `sync_parent_dir`), `OrderQueue::spawn`, `record_awaiting_async_order_at`, and `quarantine_corrupt_jsonl_fragment` so newly created files, `0600` permissions, and secret-burn renames survive power loss.

- [x] **1.4 [P1 HIGH] Blocking `std::fs` + `libc::flock(LOCK_EX)` & $O(N)$ Full-File JSON Re-Serialization on Async Tokio Worker Threads + Unbounded Queue Files**
  - **Location**: `src/orders.rs:93-208, 279-281, 439-637`, `src/main.rs:369-404`, `src/app.rs:914-954`
  - **Bug**:
    1. **Blocking syscalls on async worker threads**: `find_provisioned_result` (`consume_provisioned_result_with_ttl`), `find_failed_order`, and `find_pending_order` perform synchronous `std::fs` reads, synchronous temp-file `sync_data()`, `std::sync::Mutex::lock()`, and blocking `libc::flock(LOCK_EX)` directly inside async request handlers without `tokio::task::spawn_blocking`. Contention on `.results.lock` (e.g., while `s3nomi-onboard` scrubs/appends `results.jsonl`) or slow disk `fsync` stalls Tokio worker threads serving SSR pages, `/healthz`, and `/stripe/webhook`.
    2. **$O(N)$ full-file JSON parse + serialize on every status check (`src/orders.rs:495-561`)**: `consume_provisioned_result_with_ttl` parses every historical line of `results.jsonl` into `serde_json::Value` and re-serializes every line into `out_buf` on **every single `/welcome` or `/api/order-status` request**, even when `dirty == false` (e.g., polling a pending or unknown order!).
    3. **Swallowed lock/I/O errors in `consume_provisioned_result_with_ttl` (`src/orders.rs:563-575`)**: `.ok().flatten()` silently turns `ENOSPC` / `EACCES` / `flock` errors into `None` with zero `tracing::error!` output, causing `order_status_api` / `Welcome` to fall through to `find_pending_order` and loop forever on `"pending"`.
    4. **Unbounded memory & file growth (`src/orders.rs:160, 279-281`)**: `seen`, `seen_sessions`, and `seen_invoices` `HashSet`s and the four JSONL files (`orders.jsonl`, `.results.jsonl`, `.processed`, `.failed`) grow forever without compaction/archival, and `IN_PROC_LOCK` (`src/orders.rs:160`) is a single global `Mutex<()>` shared across unrelated `orders_path` instances.
  - **Fix**:
    1. Moved all file/lock operations onto `tokio::task::spawn_blocking` gated behind bounded per-queue `tokio::sync::Semaphore`s (`run_queue_blocking_io`), keyed in-process locks per `canonical_queue_key(orders_path)` (`RESULTS_STATES` `RwLock`), switched passive status checks to shared `flock(LOCK_SH)` + an in-memory non-secret `ResultsCache` (`0` JSON parses/serializations on cache hits and $O(\Delta)$ tail-only indexing on live `s3nomi-onboard` appends), copied unmodified lines verbatim (`OutLine::Borrowed`) without re-serializing `results.jsonl` when `dirty == true`, and propagated lock/storage errors via fallible `try_*` lookups as HTTP `503 Service Unavailable` (`TemporaryError`).
    2. Replaced unbounded deduplication `HashSet`s with `BoundedDedupSet` (FIFO eviction with active-pending order pinning) and added `QueueRetentionPolicy` + automatic single-writer compaction/rotation across `orders.jsonl` (preserving 100% of pending orders, rotating completed history into bounded mode-`0600` `.archive.jsonl`/`.archive.1.jsonl`, and reopening `OrderQueue`'s `tokio::fs::File` on the live inode), `.results.jsonl` (shrinking aged/excess burned entries into compact deduplication tombstones while protecting live & 30d recoverable secrets), `.processed`, `.failed`/`.failed.1`, `.awaiting.jsonl`, and `.corrupt`/`.corrupt.1`.

- [ ] **1.5 [P1 HIGH] `validate_production()` Ignores `S3NOMI_ADMIN_TOKEN` / `S3NOMI_ADMIN_URL` (Allowing Silent 100% Top-Up Outage in Production) + Unclamped `S3NOMI_SECRET_TTL_SECS`**
  - **Location**: `src/main.rs:34-55, 153-161, 515-538`, `src/stripe.rs:97-111`, `src/orders.rs:68-73`
  - **Bug**:
    1. **`AdminAuthConfig` is completely unchecked at startup**: `StripeConfig::validate_production()` checks `SITE_URL`, `STRIPE_SECRET_KEY`, and `STRIPE_WEBHOOK_SECRET`, while `main::run()` never validates `AdminAuthConfig` (`S3NOMI_ADMIN_TOKEN` / `S3NOMI_METRICS_TOKEN` and `S3NOMI_ADMIN_URL`) — not even emitting a `tracing::warn!` when `admin_token` is `None`. Because `README.md:75-82` also omits `S3NOMI_ADMIN_TOKEN` from its Production Execution snippet, an operator following `README.md` boots `s3nomi_site` cleanly with zero warnings while **100% of `$10 / 10 GB` customer top-ups (`POST /checkout/topup`) fail closed** with `/pricing?error=1&ref=...`!
    2. **`resolve_secret_key_ttl_secs()` does not clamp `60..=86400` (`src/orders.rs:68-73` & `../s3nomi/src/bin/onboard.rs:462-467`)**: Contrary to `README.md:113` (*"Maximum lifetime in seconds (`60`–`86400`)"*), `resolve_secret_key_ttl_secs()` accepts any `u64`, including `0` (which immediately expires and scrubs every newly provisioned `secret_key` before any user can ever read it) or `u64::MAX` (disabling secret scrubbing forever). Also non-numeric values like `S3NOMI_SECRET_TTL_SECS=15m` silently fall back to `900` without logging a configuration warning.
  - **Fix**:
    1. Validate `AdminAuthConfig` at startup in `run()` (refusing to boot in `PROD` when `admin_token` is missing or `admin_url` is malformed, and logging a warning in `DEV`).
    2. Clamp `S3NOMI_SECRET_TTL_SECS` to `60..=86_400` (matching `README.md:113` and syncing the same clamp in `../s3nomi/src/bin/onboard.rs:462`) and warn on unparseable values.

- [ ] **1.6 [P1 HIGH] Unhandled Stripe Disputes/Refunds/Cancellations Leave Revoked Accounts Active on `s3nomi` + Orphan Stripe `Customer` Creation on Every Top-Up**
  - **Location**: `src/stripe.rs:175-228, 322-463`, `src/legal.rs:160-165`
  - **Bug**:
    1. **Zero webhook handling for chargebacks, refunds, or immediate cancellations (`src/stripe.rs:336-462`)**: `extract_webhook_order_record` ignores `charge.dispute.created`, `charge.refunded`, `customer.subscription.deleted`, and `invoice.payment_failed`. If a bad actor purchases an `$89` subscription or multiple `$10` top-ups with a stolen card and triggers a chargeback/refund, `s3nomi_site` returns `200 OK` without queueing a tenant deactivation or quota clawback event for `s3nomi` — leaving the tenant `is_active = true` for up to 365 days to burn irreversible Arbitrum ETH gas and ANT tokens from the gateway's hot wallet.
    2. **`customer_creation = "always"` on top-ups creates duplicate Stripe `Customer` records (`src/stripe.rs:187`)**: `create_topup_checkout_session` passes `("customer_creation", "always")` without passing an existing `customer` ID, minting a brand-new orphan `cus_...` object in Stripe on every `$10` top-up purchase (left over from before top-ups were bound directly to `metadata[access_key_id]`).
    3. **Renewal metadata precedence risk (`src/stripe.rs:430-445`)**: On `invoice.paid`, `meta_sources` prioritizes `subscription_details.metadata` (`quota_gb = "100"`, `monthly_quota_gb = "8.4"` stamped at Year-1 checkout) ahead of `line0_meta`. If a subscriber upgrades their plan/quantity in Stripe, Year-1 `subscription_details.metadata` overrides the new invoice line metadata on renewal.
  - **Fix**:
    1. Emit structured `"order_type": "deactivate"` / `"revoke_topup"` events in `extract_webhook_order_record` on `charge.dispute.created`, full `charge.refunded`, and immediate `customer.subscription.deleted` (and wire corresponding handlers in `s3nomi-onboard` / `/_s3nomi/admin/onboard`).
    2. Remove `"customer_creation": "always"` from `create_topup_checkout_session` (or resolve the tenant's existing `cus_...` ID from `validate_key` response `tenant_id` when `tenant_id.starts_with("cus_")` and pass `("customer", tenant_id)` to Stripe Checkout!).
    3. Check invoice line-item metadata/price before falling back to `subscription_details.metadata` on renewals.

- [x] **1.7 [P1 HIGH] Trailing-Slash SSR Fallback (`GET /welcome/?session_id=...`) Drops `AppState` Context and Returns HTTP `404 Not Found` on Matched Pages**
  - **Location**: `src/main.rs:589` (`leptos_axum::file_and_error_handler::<AppState, _>(shell)`)
  - **Bug**:
    1. Axum registers `/welcome` without a trailing slash, so `GET /welcome/?session_id=cs_...` fell through to `.fallback(file_and_error_handler(shell))`.
    2. `file_and_error_handler` invoked `shell` with an empty `|| ()` context (omitting `OrderQueue`, `StripeConfig`, and `WelcomeAdminRecoveryCap`, causing `Welcome` to fall back to `StripeConfig::from_env()` instead of `AppState`) and unconditionally rewrote `StatusCode::OK` to `StatusCode::NOT_FOUND` (`404`) even when `leptos_router` matched `Welcome`.
  - **Fix**:
    1. Switched fallback handler to `file_and_error_handler_with_context` providing full `AppState` SSR context, and added an explicit `GET /welcome/` -> `/welcome` (`308 Permanent Redirect` with `Cache-Control: no-store`, `Pragma: no-cache`, and `Referrer-Policy: no-referrer`) route inside the shared `build_app_router`.

- [x] **1.8 [P1 HIGH] Duplicate `results.jsonl` Records for Same `session_id` Leave Earlier Plaintext `secret_key` Unburned on Disk + Missing `"provisioned_at"` `mtime` TTL Refresh**
  - **Location**: `src/orders.rs:462-561`
  - **Bug**:
    1. `consume_provisioned_result_with_ttl` previously located only the *last* matching line (`target_idx`) via `.rev().break` and scrubbed `"secret_key"` only on `Some(idx) == target_idx`. If `results.jsonl` contained duplicate lines for the same `session_id` (e.g., if `s3nomi-onboard` crashed between appending `results.jsonl` and `.processed`, or across manual re-runs), claiming the secret left earlier lines' plaintext `secret_key` unburned on disk and claimable a second time.
    2. Records in `results.jsonl` lacking an explicit `"provisioned_at"` timestamp fell back to `results.jsonl`'s current file `mtime`, which reset to `now` whenever any subsequent order modified `results.jsonl`, preventing TTL expiration as long as traffic continued.
  - **Fix**:
    1. Updated `attempt_claim_provisioned_secret_with_ttl` and `finalize_admin_secret_claim` to scrub `"secret_key"` and set `"secret_key_burned": true, "secret_key_claimed": true` across **every** matching record in `results.jsonl`, and stamped missing `"provisioned_at"` once on first inspection so `mtime` updates cannot extend TTL indefinitely.

- [x] **1.9 [P1 HIGH] `fetch_paid_checkout_session` Rejects `100%`-Promo `"no_payment_required"` Sessions & `/welcome` Misreports Delayed Bank/SEPA/ACH Checkouts (`"unpaid"`) as `"not_found"`**
  - **Location**: `src/stripe.rs:125, 194, 232-267, 341`, `src/main.rs:298-437`, `src/app.rs:955-1212`
  - **Bug**:
    1. Both `create_checkout_session` and `create_topup_checkout_session` enable `allow_promotion_codes = true` and `extract_webhook_order_record` accepts `Some("paid") | Some("no_payment_required")`, but `fetch_paid_checkout_session` checked only `== Some("paid")`, dropping `100%`-discount promo sessions when `/welcome` raced ahead of the webhook.
    2. When a customer completed checkout with a delayed payment method (SEPA Direct Debit, ACH, bank transfer: `status == "complete"`, `payment_status == "unpaid"`), Stripe immediately redirected them to `/welcome?session_id=cs_...` while settlement took days. Both webhook processing and `fetch_paid_checkout_session` left `/welcome` showing the generic `"not_found"` screen with zero notice that their bank payment was processing or that they must bookmark `/welcome?session_id=cs_...` to claim their one-time `AWS_SECRET_ACCESS_KEY` once cleared.
  - **Fix**:
    1. Added `CheckoutSessionLookup` (`Paid` accepting `"paid" | "no_payment_required"`, `AwaitingAsyncPayment` for `status == "complete"` + `"unpaid"`, `NotFound`) and isolated `<orders_path>.awaiting.jsonl` tracking (`checkout.session.completed` `"unpaid"` -> `"awaiting_payment"`, `checkout.session.async_payment_failed` -> `"failed"`), rendering a clear `"Bank Payment Processing — Bookmark This Page"` notice on `/welcome`.

- [x] **1.10 [P1 HIGH] `matches_lookup_id` Capability Confusion Allows Non-Secret `event_id` (`evt_...`) and `invoice_id` (`in_...`) to Leak Tenant Metadata and Claim/Burn `AWS_SECRET_ACCESS_KEY`**
  - **Location**: `src/orders.rs:69-77, 448-452, 684, 871, 1115, 1175, 1442, 1465`, `src/main.rs:926`
  - **Bug**:
    1. `/welcome?session_id=...`, `POST /welcome/claim-secret`, and `GET /api/order-status?session_id=...` use `session_id` (`cs_...`) as the sole bearer capability token authorizing credential claim and account metadata inspection. However, `matches_lookup_id` matched `val["event_id"] == Some(sid)` and `val["invoice_id"] == Some(sid)` in addition to `val["session_id"]`, and `is_valid_lookup_id` accepted any `[A-Za-z0-9_-]{1..128}`.
    2. Unlike `cs_...`, `evt_...` appears in server logs and plaintext confirmation emails (`../s3nomi/src/bin/onboard.rs:1188, 1205, 1991`), and `in_...` appears on Stripe invoice emails/PDFs. Anyone possessing `evt_...` or `in_...` could invoke `POST /welcome/claim-secret` (`session_id=evt_...`) to steal and permanently burn a subscriber's `AWS_SECRET_ACCESS_KEY`, or query `GET /api/order-status` to disclose `tenant_id` (`cus_...`), `bucket`, `AWS_ACCESS_KEY_ID`, and quota caps.
  - **Fix**:
    1. Replaced `is_valid_lookup_id` with `is_valid_checkout_session_id` requiring a `"cs_"` prefix (`4..=128` ASCII `[A-Za-z0-9_-]`) and restricted `matches_session_id` strictly to `val["session_id"] == Some(sid)`.

- [x] **1.11 [P1 HIGH] `fetch_checkout_session_status` Conflates Stripe HTTP `429` / `5xx` / `401` Errors with `NotFound` & `POST /api/get_welcome_order_view*` Lacks Same-Origin CSRF / Body-Limit Guards**
  - **Location**: `src/stripe.rs:267-269`, `src/orders.rs:1422`, `src/main.rs:377-384, 1230-1251`, `src/app.rs:884-955`
  - **Bug**:
    1. `fetch_checkout_session_status` returned `Ok(CheckoutSessionLookup::NotFound)` whenever `!resp.status().is_success()`, mapping Stripe HTTP `429 Too Many Requests`, `5xx` outages, and `401` errors to `"not_found"` instead of `Err(...)` — halting `/welcome` auto-refresh for paying customers and risking negative-cache poisoning during transient Stripe blips.
    2. `leptos_routes_with_context` registered `POST /api/get_welcome_order_view*` with Axum's 2 MiB default body limit and no `Origin` / `Sec-Fetch-Site` validation, allowing cross-site pages to trigger browser-botnet `POST /api/*` amplification against per-IP and global Stripe lookup budgets.
  - **Fix**:
    1. Restricted `Ok(CheckoutSessionLookup::NonExistent)` strictly to HTTP `404`, returning `Err(...)` on `401`/`403`/`429`/`5xx` and surfacing HTTP `503 Service Unavailable` (`TemporaryError`, `<meta http-equiv="refresh" content="5">`) on `/welcome` and `/api/order-status`.
    2. Enforced `verify_same_origin_post` (`403 Forbidden`) and `MAX_CHECKOUT_FORM_BYTES` (`8 KiB`, `413 Payload Too Large`) on non-`GET`/`HEAD` `/api/*` requests in router middleware.

- [x] **1.12 [P1 HIGH] `<orders_path>.awaiting.jsonl` Permanently Short-Circuits Stripe Fallback After Async Settlement & `webhook` Swallows Async-State Disk Errors / Accepts Live-vs-Test Mismatch**
  - **Location**: `src/orders.rs:1367-1381`, `src/main.rs:324-351`, `src/stripe.rs:389-445`
  - **Bug**:
    1. Once `"awaiting_payment"` was written to `<orders_path>.awaiting.jsonl`, `resolve_order_status` unconditionally returned `AwaitingAsyncPayment` before reaching `fetch_checkout_session_status`. If the later `checkout.session.async_payment_succeeded` (or `async_payment_failed`) webhook was delayed or dropped, clicking `"Check payment status"` on `/welcome` never re-queried Stripe and stranded the customer on `"Bank Payment Processing"` forever.
    2. `webhook` ignored `record_awaiting_async_order` I/O errors (`let _ = ...`, returning `200 OK` so Stripe never retried failed `async_payment_failed` transitions), did not verify `payment_status` on `checkout.session.async_payment_succeeded`, and did not reject `"livemode": false` webhook events when `STRIPE_SECRET_KEY` is a live key (`whsec_*` shares the same prefix across test and live modes).
  - **Fix**:
    1. Added a `60s` local cache cooldown (`AWAITING_ASYNC_RECHECK_COOLDOWN_SECS`) on `awaiting_payment` entries in `resolve_order_status`, allowing rate-limited Stripe re-verification after `60s` to promote settled async sessions to `Pending` or expired sessions to `Failed`.
    2. Returned `500 Internal Server Error` when `record_awaiting_async_order` fails in `webhook`, verified `payment_status` on `async_payment_succeeded`, and rejected live/test `livemode` mismatches across webhook and session handlers.

- [x] **1.13 [P1 HIGH] Non-UTF-8 / NUL Crash Bytes Blind JSONL Readers & `s3nomi-onboard`, Mid-Runtime `ENOSPC` Short Writes Concatenate Next Order, & `<orders_path>.awaiting.jsonl` Lacks Crash-Tail Repair**
  - **Location**: `src/orders.rs:61-70, 108-127, 298-389, 1277-1356, 1544-1588`
  - **Bug**:
    1. **`File::read_to_string` fails entire file on a single crash-truncated multi-byte UTF-8 byte (`src/orders.rs:108-127, 304, 667, 853, 1338, 1553, 1576`)**: If an OS crash splits a multi-byte UTF-8 character (e.g. a customer email/name) or injects NUL/non-UTF-8 bytes in `orders.jsonl`, `.processed`, `.results.jsonl`, `.failed`, or `.awaiting.jsonl`, `read_non_symlink_zeroizing` (`read_to_string`) returns `Err(InvalidData)`. `OrderQueue::spawn` silently skipped the entire file (wiping all historical `seen` / `seen_sessions` / `seen_invoices` deduplication state), status lookups returned `None` for all valid records, and merely appending `\n` onto a non-UTF-8 tail would leave `../s3nomi/src/bin/onboard.rs:1660` (`std::fs::read_to_string`) permanently unable to process any orders.
    2. **Mid-runtime partial write (`ENOSPC` / `EIO`) concatenates next order without a restart (`src/orders.rs:373-389`)**: If `file.write_all` wrote a partial prefix before failing at runtime, `O_APPEND` left `orders.jsonl` without a trailing `\n`, concatenating the next `Job::Append` onto the partial fragment once disk space recovered.
    3. **`<orders_path>.awaiting.jsonl` & `canonical_queue_key` crash/race gaps (`src/orders.rs:61-70, 280-352, 1277-1319`)**: `record_awaiting_async_order_at` lacked crash-tail repair and file-creation parent-directory `fsync`, `canonical_queue_key("orders.jsonl")` skipped `canonicalize(".")` when `parent()` was `Some("")` (diverging from `"./orders.jsonl"`), and concurrent `OrderQueue::spawn` calls were not serialized across repair/open.
  - **Fix**:
    1. Replaced `read_to_string` across all JSONL readers with `read_non_symlink_bytes_zeroizing` + per-line UTF-8/NUL validation, and updated `repair_append_jsonl_file` to salvage NUL-prefixed valid JSON records while quarantining/removing non-UTF-8 segments so `orders.jsonl` stays 100% valid UTF-8.
    2. Tracked `last_synced_len` in `OrderQueue`'s writer task so failed mid-line `write_all` calls immediately truncate back to the last synced `\n` boundary (`needs_tail_repair` guard before accepting subsequent appends), applied `repair_append_jsonl_file` + creation `sync_parent_dir` to `<orders_path>.awaiting.jsonl`, normalized empty parent paths to `"."`, and serialized `OrderQueue::spawn` per canonical path.

- [x] **1.14 [P1 HIGH] Crash-Orphaned `.results.jsonl.tmp.*` Snapshots & Truncated `results.jsonl` Fragments Retain Unburned `AWS_SECRET_ACCESS_KEY` Forever + Secret-Burn Storage Errors Misreported as `404 Not Found`**
  - **Location**: `src/orders.rs:129-169, 706-710, 928-932, 1056-1066`, `src/main.rs:1020-1170`
  - **Bug**:
    1. **Crash-orphaned `.results.jsonl.tmp.*` snapshots bypass one-time burn & 15m TTL (`src/orders.rs:140-168`)**: An OS crash or `SIGKILL` between writing `&tmp_path` and `std::fs::rename(&tmp_path, path)` in `write_mode_0600_atomic` (or `s3nomi-onboard`'s `write_mode_0600_file`) left `<orders_path>.results.jsonl.tmp.*` on disk permanently, preserving in plaintext every unexpired customer `AWS_SECRET_ACCESS_KEY` present at the moment of the crash.
    2. **Truncated `results.jsonl` lines preserve immortal plaintext `secret_key`s & corrupt next provisioner append (`src/orders.rs:706-710, 928-932`)**: Unparseable lines in `results.jsonl` were re-emitted verbatim (`out_buf.push_str(trimmed)`) when `dirty == true` and left un-`\n`-terminated when `dirty == false`, allowing a `results.jsonl` line truncated *after* `"secret_key":"..."` to evade TTL scrubbing forever and causing `s3nomi-onboard`'s next append to concatenate onto an un-terminated tail.
    3. **`POST /welcome/claim-secret` mapped storage/lock/`fsync` errors to HTTP `404 Not Found` (`src/orders.rs:1062-1065`, `src/main.rs:1023-1028, 1163-1169`)**: `attempt_claim_provisioned_secret_with_ttl` collapsed lock/read/atomic-write errors into `SecretClaimAttempt::NotFound`, returning misleading HTTP `404` instead of `503 Service Unavailable`.
  - **Fix**:
    1. Added exclusive-lock sweeps (`sweep_results_and_awaiting_orphan_tmps_locked` + startup `.tmp.*` cleanup) that zero-overwrite, `sync_all()`, unlink, and parent-dir `fsync` crash-orphaned `.results.jsonl.tmp.*` and `.awaiting.jsonl.tmp.*` files, and dropped/scrubbed corrupt or truncated `results.jsonl` fragments via `write_mode_0600_atomic` without logging or quarantining raw secret bytes.
    2. Added `SecretClaimAttempt::StorageError` (fail-closed without burning `secret_key`) and mapped it in `POST /welcome/claim-secret` to HTTP `503 Service Unavailable` (`"service_unavailable"`).

- [x] **1.15 [P1 HIGH] Unbounded `tokio::task::spawn_blocking` Fan-Out & Indefinite Blocking `flock(LOCK_EX)` Contention Exhaust Tokio's Blocking Thread Pool and Deadlock Webhook Persistence**
  - **Location**: `src/orders.rs:754-818, 863, 876, 1372-1554, 2233-2266`, `src/main.rs:344-367, 1023-1029, 1045-1048, 1106-1129`
  - **Bug**:
    1. **Global blocking-pool starvation under `.results.lock` contention (`src/orders.rs:789, 2233`)**: `with_results_file_lock` executed blocking `libc::flock(fd, libc::LOCK_EX)` in an infinite loop with no timeout, and `resolve_order_status` spawned an unbounded `tokio::task::spawn_blocking` task on every `/welcome` or `/api/order-status` request without a per-queue concurrency gate. If `s3nomi-onboard` stalled while holding `.results.lock` (or disk `fsync` stalled under load), concurrent status polls parked all 512 threads of Tokio's global blocking pool inside `Mutex::lock()` / `flock(LOCK_EX)` — starving `tokio::fs::File` in `OrderQueue` and deadlocking `POST /stripe/webhook`.
    2. **Exclusive `LOCK_EX` serialization on passive read-only status checks (`src/orders.rs:1391`) & residual async-thread `std::fs` syscalls in `OrderQueue::spawn` (`src/orders.rs:863, 876`)**: `peek_provisioned_result_with_ttl` acquired exclusive `LOCK_EX` even when `results.jsonl` needed zero mutations (`dirty == false`), and `OrderQueue::spawn` invoked synchronous `std::fs::symlink_metadata` and `std::fs::canonicalize` directly on the async Tokio worker thread.
  - **Fix**:
    1. Added `run_queue_blocking_io` gating per-queue blocking tasks behind a bounded `tokio::sync::Semaphore` (`8` permits, lexical non-blocking key, `5s` timeout) and replaced infinite blocking `flock` loops with bounded non-blocking `flock(LOCK_SH | LOCK_NB)` / `flock(LOCK_EX | LOCK_NB)` retry backoff returning `ErrorKind::TimedOut` (`503 Service Unavailable`).
    2. Switched passive `results.jsonl` reads to shared `RwLock::read` + `flock(LOCK_SH)` (upgrading to `LOCK_EX` only when a write is due) and moved `OrderQueue::spawn`'s initial `symlink_metadata` + `canonical_queue_key` inside `spawn_blocking`.

- [x] **1.16 [P1 HIGH] Swallowed Storage/Symlink Errors Across Local Order Probes Trap Provisioned/Failed Customers on Infinite `"pending"` Loop + Duplicate-Line Claimability Mismatch & `.awaiting.jsonl` Bloat/Race**
  - **Location**: `src/orders.rs:1384-1389, 1418-1440, 1498-1553, 1897-1946, 1962, 2094-2201, 2233-2258, 2339-2363, 2389-2447`, `src/app.rs:1146-1161`
  - **Bug**:
    1. **Swallowed read/lock/symlink errors in `peek_provisioned_result_with_ttl`, `find_failed_order`, `find_pending_order`, and `find_awaiting_async_order_with_timestamp`**: Non-`NotFound` errors (`EACCES`, `EIO`, `ENOSPC`, `TimedOut`, and `O_NOFOLLOW` symlink rejections) were collapsed into `None`, causing `resolve_order_status` to fall through to `find_pending_order` (which always matched the append-only entry in `orders.jsonl`) and trap already-provisioned or dead-lettered customers on `200 OK {"status": "pending"}` forever (or hammer Stripe when `orders.jsonl` was unreadable).
    2. **Duplicate `results.jsonl` line mismatch hid `"Reveal One-Time Secret Key"` & skipped duplicate scrubs in `finalize_admin_secret_claim` (`src/orders.rs:1498-1522, 1942-1945`)**: `peek_provisioned_result_with_ttl` checked `has_secret && !is_expired` only on the last matching line (`target_idx`), hiding the claim button (`secret_claimable: false`) when an earlier duplicate line still held a live secret and `allow_admin_recovery == false`; meanwhile, `finalize_admin_secret_claim` returned early without writing `out_buf` if one duplicate line already had `secret_key_claimed: true` even when another duplicate still held an unburned `secret_key`.
    3. **Unlocked reads, duplicate re-check appends, and hardcoded `"subscription"` type on `<orders_path>.awaiting.jsonl` (`src/orders.rs:2094-2201, 2341-2363`)**: `find_awaiting_async_order_with_timestamp` read `.awaiting.jsonl` without holding `.results.lock`, every >60s Stripe re-check appended another duplicate `"awaiting_payment"` line without pruning settled sessions, and `CheckoutSessionLookup::Expired` overwrote `"topup"` sessions with `"subscription"` while ignoring `record_awaiting_async_order` errors.
  - **Fix**:
    1. Added fallible `try_peek_provisioned_result*`, `try_find_failed_order`, `try_find_pending_order`, and `try_find_awaiting_async_order_details` returning `Ok(None)` strictly on `ErrorKind::NotFound` and propagating storage/symlink/lock errors in `resolve_order_status` as `TemporaryError` (`503 Service Unavailable`).
    2. Aggregated `latest_disk_secret_prov_at` and `any_claimed` across all matching `session_id` records in `ResultsCache`, persisted pending secret scrubs in `finalize_admin_secret_claim` even when `already_claimed` is set on a sibling line, logged `abort_admin_secret_claim` errors, synchronized `.awaiting.jsonl` reads under `LOCK_SH`, deduplicated/pruned `.awaiting.jsonl` entries, preserved `order_type` on expiry, and guarded empty fields on archived tombstones in `Welcome`.

---

## 2. General Security, Legal & Engineering Bugs (`s3nomi_site`)

- [ ] **2.1 [P1 HIGH] Zero Rate Limiting, HTTP Timeouts, or CSRF / `Sec-Fetch-Site` Protections — Public `AKIA...` Key Enumeration & Session Flood**
  - **Location**: `src/main.rs:232-296, 562-605`, `../s3nomi/Caddyfile:16-37`
  - **Bug**:
    1. **Public key-enumeration & secret brute-force oracle (`POST /checkout/topup`, `src/main.rs:243-296`)**: `POST /checkout/topup` proxies unauthenticated public internet requests straight to local loopback `POST /_s3nomi/admin/onboard` (`order_type: "validate_key"`) with **zero per-IP rate limiting** in either `s3nomi_site` or `Caddyfile`. Attackers can probe whether arbitrary `AKIA...` keys exist and are active (`303 -> /pricing?topup_error=invalid_key` vs `303 -> https://checkout.stripe.com/...`), brute-force `secret_access_key` against a known `AKIA...`, and spam Stripe Customer + Checkout Session creation on valid keys.
    2. **No CSRF / cross-origin form submission check (`POST /checkout` & `POST /checkout/topup`)**: Cross-site pages can auto-submit `<form method="post" action="https://s3nomi.com/checkout">` to trigger unwanted Stripe session creation and exhaust Stripe API rate limits.
    3. **No HTTP server timeouts or concurrency limits (`src/main.rs:599-604`)**: Bare `axum::serve(listener, app.into_make_service())` sets no header read timeout, slowloris body timeout, or max-connection limit.
  - **Fix**:
    1. Add per-IP token-bucket rate limiting on `POST /checkout`, `POST /checkout/topup` (strict, e.g., `5 req/min` per IP + exponential backoff on `InvalidKey`), and `GET /api/order-status`.
    2. Enforce `Origin` / `Sec-Fetch-Site` (`same-origin`) validation on `POST /checkout` and `POST /checkout/topup`.
    3. Configure bounded HTTP timeouts / `ConcurrencyLimitLayer` on the Axum server.

- [ ] **2.2 [P1 HIGH — LAUNCH BLOCKER] Unfilled Legal Placeholders (`[Company Legal Name]`, `[Company Physical Address]`, `[State/Province]`) & `s3nomi.io` vs `s3nomi.com` Email Domain Mismatch**
  - **Location**: `src/legal.rs:11-15, 70, 291-295, 374, 382-386`, `src/app.rs:1180`, `src/docs.rs:292`
  - **Bug**:
    1. **Bracketed legal placeholders compiled into production (`src/legal.rs:11-13`)**: `COMPANY = "[Company Legal Name]"`, `COMPANY_ADDRESS = "[Company Physical Address]"`, and `GOVERNING_STATE = "[State/Province]"` are rendered verbatim on `/terms` and `/privacy` (linked directly from the Stripe Checkout submit message at `src/stripe.rs:129, 199`!), and `validate_production()` does not block startup when placeholders remain unconfigured.
    2. **Wrong contact domain (`legal@s3nomi.io` vs `s3nomi.com`)**: `LEGAL_EMAIL` (`src/legal.rs:14`) is hardcoded to `legal@s3nomi.io` — used for Terms/Privacy contact, compromised-credential reporting (`Clause 2.3`), GDPR deletion requests, `/docs` developer questions, and `/welcome` failed-order refund/support requests (`src/app.rs:1180`) — whereas production infrastructure (`Caddyfile`, `deploy.sh`, `src/app.rs:929`) uses **`s3nomi.com`**. If `s3nomi.io` lacks MX routing (or belongs to another party!), urgent customer support and key-compromise emails will bounce or leak externally!
  - **Fix**:
    1. Load `LEGAL_COMPANY_NAME`, `LEGAL_COMPANY_ADDRESS`, `LEGAL_GOVERNING_STATE`, and `LEGAL_CONTACT_EMAIL` (defaulting to `support@s3nomi.com` / `legal@s3nomi.com`) from config/env, and fail `validate_production()` if any value is empty or contains `[` / `]`.

- [ ] **2.3 [P2 MEDIUM] Missing CSP / COOP / HSTS Headers, Non-Zeroized `StripeConfig` Secrets, & Duplicate `t=` Header Acceptance**
  - **Location**: `src/main.rs:590-596`, `src/stripe.rs:31-41, 466-491`, `Cargo.toml:68`
  - **Bug**:
    1. **Missing `Content-Security-Policy` & `Cross-Origin-Opener-Policy` (`src/main.rs:590-596`)**: Neither `s3nomi_site` nor `Caddyfile` sets a `Content-Security-Policy` (`frame-ancestors 'none'; base-uri 'self'; object-src 'none'; connect-src 'self'`) or `Cross-Origin-Opener-Policy: same-origin` — important defense-in-depth on `/welcome` where `AWS_SECRET_ACCESS_KEY` is rendered.
    2. **`StripeConfig` stores live secrets in plain `String`s (`src/stripe.rs:32-34`)**: Unlike `AdminAuthConfig::admin_token` (`Zeroizing<String>`), `StripeConfig::secret_key` and `webhook_secret` are plain `String`s cloned into `AppState` and per-request Leptos context (`src/main.rs:582` —note that `Welcome` only needs `orders_path`, or a server-only state handle, rather than cloning `StripeConfig` on every SSR route!).
    3. **Duplicate `t=` timestamp fields in `verify_signature` (`src/stripe.rs:469-474`)**: `Some(("t", v)) => ts = v.parse().ok()` overwrites earlier `t=` parts instead of rejecting headers containing multiple `t=` parameters.
    4. **`Cargo.toml:68` sets `env = "DEV"` while `deploy.sh:665` copies `Cargo.toml` to `/var/www/s3nomi_site/`**: If `LEPTOS_ENV=PROD` is accidentally omitted from the environment (`deploy.sh:308` sets `LEPTOS_ENV=DEV` whenever `STRIPE_SECRET_KEY` was blank at `init-keys` time!), `./target/release/s3nomi_site` silently boots in `DEV` mode in production and skips `validate_production()`.
  - **Fix**:
    1. Add `Content-Security-Policy` and `Cross-Origin-Opener-Policy: same-origin` headers (plus `Strict-Transport-Security` when `production == true`).
    2. Wrap `StripeConfig::secret_key` and `webhook_secret` in `Arc<Zeroizing<String>>`, and reject duplicate `t=` tags in `verify_signature`.
    3. Default release binary builds (`#[cfg(not(debug_assertions))]`) to strict production validation unless an explicit opt-in `S3NOMI_ALLOW_DEV=1` flag is set.

- [ ] **2.4 [P2 MEDIUM] Router Duplication (`build_api_router` vs `run()`), Zero SSR/Component Tests, Missing CI, & Dead/Duplicate Repository Files**
  - **Location**: `src/main.rs:470-501, 562-597`, `src/app.rs`, `src/docs.rs`, `src/legal.rs`, `public/`, `nots`
  - **Bug**:
    1. **`#[cfg(test)] build_api_router` duplicates `run()` (`src/main.rs:470-501` vs `562-597`)**: Route definitions, body limits, and response-header layers are copy-pasted rather than shared, and `app.rs`, `docs.rs`, and `legal.rs` have **0 tests** (which is why the `/welcome` `OutOfOrder` SSR header/No-JS bug in `1.1` went uncaught).
    2. **No `.github/workflows` CI pipeline**: Unlike `../s3nomi` and `../bigger_picture`, `s3nomi_site` has no CI running `cargo test --features ssr`, `cargo clippy --all-targets --features ssr -- -D warnings`, `cargo check --lib --target wasm32-unknown-unknown --no-default-features --features hydrate`, or cross-checking doc links.
    3. **Unused/duplicate static assets & scratch files (`public/`, `nots`)**:
       - `public/favicon.svg` and `public/s3nomi_snake_icon.svg` are byte-for-byte identical (`s3nomi_snake_icon.svg` is never referenced anywhere), and `public/favicon.svg` hardcodes light-mode `#0b6b5f` without dark-mode `@media (prefers-color-scheme: dark)` styling.
       - Untracked `public/s3nomi_snake_icon_animated.svg` (`53.5 KB`) sits in `assets-dir = "public"` (`Cargo.toml:64`), so `cargo-leptos` copies 53.5 KB of unused SVG into `target/site/` on every release build.
       - Root scratch file `nots` (`213 B`, tracked in git) contains two old notes already implemented in `src/app.rs:656-673`.
       - Missing `public/robots.txt` (`Disallow: /welcome`, `Disallow: /api/`, `Disallow: /checkout`) and OpenGraph / canonical `<Link rel="canonical">` metadata.
  - **Fix**:
    1. Make `run()` build on `build_api_router`, add full SSR integration tests covering `/welcome` headers + No-JS HTML + all routes + `NotFound` (`404`), and add a GitHub Actions CI workflow.
    2. Remove `nots` and unused `public/s3nomi_snake_icon*.svg` (or wire the animated icon intentionally if desired), add dark-mode support to `public/favicon.svg`, and add `public/robots.txt`.

---

## 3. Usability, UX & Accessibility Issues (`s3nomi_site` & `s3nomi_app` Onboarding)

- [ ] **3.1 [P1 HIGH] Zero Download Links, Web App URL, or Connection/Vault-Salt Onboarding for `s3nomi_app` Anywhere on the Site**
  - **Location**: `src/app.rs:105-123, 234, 254, 339-350, 424, 710, 1120-1167`, `src/docs.rs`
  - **Issue**:
    1. `s3nomi_site` markets *"our cross-platform app (`s3nomi_app`) for Linux, macOS, Windows, Web, Android, and iOS"* on every major page (`/`, `/pricing`, `/mission`, `/faq`, `/terms`, `/privacy`), **yet provides zero download links, release checksums, Web app URL, or installation/setup page anywhere on the site!**
    2. On `/welcome` (`src/app.rs:1120-1167`), non-CLI subscribers who bought S3nomi specifically to use the GUI/mobile/web app are shown *only* a bash snippet using `age` + `aws s3 cp`, with zero instructions on how to enter their `S3 Endpoint URL`, `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, `Default Bucket`, **`Tenant ID`**, and vault passphrase into `s3nomi_app`.
    3. **Critical cross-repo UX trap (`../s3nomi_app/TODO.md` `29.6`)**: `s3nomi_app`'s v3 encryption derives the 16-byte Argon2id master salt from `tenant_id.trim()` (`blake3::derive_key("s3nomi-v3-argon2id-tenant-salt", ...)`). `/welcome` lists `Tenant ID` (`cus_...`) without warning users that `s3nomi_app` binds vault decryption to the exact `Tenant ID` + passphrase!
  - **Fix**:
    1. Add a dedicated `/download` (or `/app`) section/route with platform binaries, signatures/SHA-256 hashes, and Web client link, linked from the header/footer and Home `"2. The S3nomi app"` panel.
    2. Add a `"Quickstart with the S3nomi App"` tab/card on `/welcome` alongside the AWS CLI snippet, clearly highlighting `Tenant ID` + vault passphrase backup requirements.

- [ ] **3.2 [P1 HIGH] Broken `"Refresh credentials now"` Button in Hydrated Mode, Unbounded 2s Polling, & High-Risk Credential Saving UX on `/welcome`**
  - **Location**: `src/app.rs:1120-1196`
  - **Issue**:
    1. **Clicking `"Refresh credentials now"` does nothing after WASM hydration (`src/app.rs:1185-1194`)**: `<a class="btn btn-primary" href=refresh_href>"Refresh credentials now"</a>` is a plain `<a>` inside `<Router>` without `rel="external"`. Once hydrated, `leptos_router` intercepts clicks to `/welcome?session_id=<same_sid>`, sees no change in the `session_id` reactive source (`src/app.rs:1008-1018`), and **never re-triggers `order_res`**.
    2. **Infinite 2-second full-page reload loop (`src/app.rs:1187`)**: If `s3nomi_provisioner` is temporarily stopped or slow, `/welcome` reloads every 2 seconds forever with no backoff, elapsed-time message, or fallback support guidance.
    3. **Zero copy/download helpers or accidental-navigation guard on one-time credentials (`src/app.rs:1135-1167`)**: Users are shown a 40-character `AWS_SECRET_ACCESS_KEY` once with **no "Copy" buttons**, **no "Download `s3nomi-credentials.env`" button**, **no "I have saved my secret key" confirmation gate**, and an immediate `<a class="btn btn-ghost" href="/">"Back to home"</a>` link right underneath that permanently wipes the view if clicked prematurely.
    4. **Unquoted shell interpolation in `cli_snippet` (`src/app.rs:1127`)**: `aws --endpoint-url {} s3 cp backup.tar.enc s3://{}/backup.tar.enc` leaves `endpoint_url` and `bucket` unquoted (unlike lines 1121–1123).
  - **Fix**:
    1. Replace the `<meta http-equiv="refresh">` + broken `<a>` loop with bounded client polling (`order_res.refetch()` with exponential backoff up to ~60s before displaying support instructions) plus `rel="external"` or an explicit `<button on:click=move |_| order_res.refetch()>` for manual refresh, keeping `<meta http-equiv="refresh" content="3">` strictly as a `<noscript>` fallback.
    2. Add one-click Copy buttons (for `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, and the CLI `.env` block), a client-side `Blob` download button (`s3nomi-credentials.env`), `beforeunload` + navigation confirmation until the user checks *"I have saved my secret key"*, and shell-quote all interpolated CLI arguments.

- [ ] **3.3 [P1 HIGH] No Self-Service Subscription Management / Cancellation Flow (Stripe Billing Portal) or Key Rotation UI**
  - **Location**: `src/app.rs:160, 805-812`, `src/legal.rs:120-122, 264`
  - **Issue**:
    1. Home, Pricing, FAQ (`"How do I pay and cancel?"`), and Terms (`Clause 4.2`) all state *"you can cancel any time"*, yet `s3nomi_site` has no customer login, no `POST /billing-portal` route (`POST /v1/billing_portal/sessions`), and zero instructions explaining *how* a subscriber actually cancels auto-renewal, updates an expiring credit card before Year-2 renewal, or downloads VAT/tax receipts!
    2. Similarly, if a subscriber loses or suspects compromise of their `AWS_SECRET_ACCESS_KEY` (or misses the one-time `/welcome` display), there is no self-service credential rotation flow (e.g., Stripe Billing Portal / email-verified magic link or authenticating with current `AKIA` + `secret_key` to rotate).
  - **Fix**:
    1. Add a `"Manage Subscription / Billing"` flow on `/pricing` and `/faq` (e.g., authenticating via `AWS_ACCESS_KEY_ID` + `AWS_SECRET_ACCESS_KEY` against `s3nomi` to resolve `cus_...` and create a hosted Stripe Billing Portal session, or Stripe's hosted customer portal login link) and document the exact cancellation steps in `/faq`.

- [ ] **3.4 [P2 MEDIUM] `/pricing` Top-Up Form UX & Validation Friction**
  - **Location**: `src/app.rs:152-221, 371-449`, `src/main.rs:243-296`, `src/stripe.rs:166-228`
  - **Issue**:
    1. **Off-screen error banner & wiped form inputs (`src/app.rs:392-409` vs `430-443`)**: Submitting `TopupCheckoutForm` at the bottom of `/pricing` redirects on failure to `/pricing?topup_error=invalid_key` or `/pricing?error=1&ref=...` (no `#topup` hash fragment!), rendering the alert at the **top** of the page above the `$89` card while wiping the user's typed `AKIA...` key.
    2. **Misleading error message conflates 4 distinct failure causes (`src/main.rs:221-225, 275-277`, `src/app.rs:406-408`)**: Whether (a) `AKIA...` does not exist, (b) the user made a typo in the *optional* `AWS_SECRET_ACCESS_KEY`, (c) the tenant's annual subscription expired (needs renewal, not top-up!), or (d) the key was deactivated, `s3nomi_site` shows the same message blaming the `AWS_ACCESS_KEY_ID`.
    3. **Case sensitivity mismatch on `AKIA...` (`src/app.rs:187`, `src/stripe.rs:166-172` vs `../s3nomi/src/quota.rs:3055`)**: `s3nomi` generates strictly uppercase `AKIA[A-Z0-9]{16}` keys; `s3nomi_site` accepts mixed case `AKIA[A-Za-z0-9]{12,32}` and forwards it without `.to_ascii_uppercase()`, failing lookup in `s3nomi::DbStore::get_api_key` if the user pasted lowercase characters, while rejecting lowercase `akia...` at the HTML pattern level without auto-uppercasing.
    4. **Single-unit top-up friction & double-submit hazard (`src/stripe.rs:202`, `src/app.rs:156, 208`)**: `create_topup_checkout_session` hardcodes `line_items[0][quantity] = 1` without `adjustable_quantity[enabled] = true` (or a quantity selector `1..=10`), forcing users wanting `+50 GB` to complete Stripe Checkout 5 times; neither checkout button disables itself or shows `"Redirecting to Stripe…"` during the 3–15s server roundtrip. Also `CheckoutForm` has dead prop `#[prop(optional)] id_suffix: &'static str` (`let _ = id_suffix;` at `src/app.rs:152-153`).
  - **Fix**:
    1. Add `id="topup"` to the top-up card, redirect top-up errors to `/pricing?topup_error=...#topup`, render top-up alerts directly inside the top-up card, normalize `access_key_id` to ASCII uppercase, and distinguish expired/deactivated vs bad-secret vs unknown-key responses from `/_s3nomi/admin/onboard`.
    2. Support multi-pack top-up quantities (ensuring `extract_webhook_order_record` multiplies `TOPUP_QUOTA_GB * quantity` or reads line quantity!) and add progressive-enhancement submit-button disabling.

- [ ] **3.5 [P2 MEDIUM] WCAG 2.1 Contrast Violations (`1.39:1` Input/Button Borders & Light-Mode AAA Misses), Mobile Table CSS Bug, & Mixed Link Routing**
  - **Location**: `style/main.css:1-44, 113-136, 221-228`, `src/app.rs:109, 163, 217, 240, 335, 364, 681, 684`
  - **Issue**:
    1. **WCAG 2.1 Level AA SC 1.4.11 Non-text Contrast failure on form inputs & ghost buttons (`style/main.css:8, 31, 122, 134`)**: `style/main.css:1` targets `body text >= 7:1, UI >= 4.5:1 (AAA body)`, yet `--border` (`#d6d2c6` in light mode, `#2a3441` in dark mode) achieves only **`1.45:1`** on `--bg` (`1.51:1` on `--surface`) in light mode and **`1.50:1`** on `--bg` (`1.39:1` on `--surface`) in dark mode — failing even WCAG AA's `3.0:1` minimum for `.text-input` boundaries and `.btn-ghost` button borders!
    2. **Light-mode AAA (`7.0:1`) contrast misses vs stated design target (`style/main.css:1-16`)**:
       - `.site-footer` (`--muted: #4a515c` on `--surface-2: #f1efe8`): **`6.96:1`** (`< 7.0:1`)
       - Links inside `.band` / `.site-footer` (`--link: #0a5c52` on `--surface-2: #f1efe8`): **`6.85:1`** (`< 7.0:1`)
       - `.btn-primary` (`--on-accent: #ffffff` on `--accent: #0b6b5f`): **`6.40:1`** (`< 7.0:1`)
       - `.eyebrow` (`0.85rem`) & inline `<em>` (`--accent: #0b6b5f` on `--bg: #fbfaf6` = **`6.13:1`**; on `--surface-2` = **`5.56:1`**)
    3. **Broken responsive mobile table layout on `/docs` (`style/main.css:228`)**: At `@media (max-width: 40rem)`, `.docs th, .docs td { display: block; }` stacks `<thead><tr><th>Field</th><th>Meaning</th></tr></thead>` as two detached block cells at the top of the table with no association to the stacked data blocks below.
    4. **Inconsistent `<A>` vs `<a>` internal navigation**: `SiteHeader` and `SiteFooter` use Leptos `<A>` (SPA routing + `aria-current="page"`), whereas internal links across `Home`, `Mission`, `Faq`, `Docs`, and `Welcome` use raw `<a href="...">` causing unnecessary full-page reloads (except `#how` / `/terms#funding` hash links where raw `<a>` or verified hash scrolling is needed).
  - **Fix**:
    1. Add a dedicated `--ui-border` token with `>= 4.5:1` contrast (e.g., `#6e6a60` in light mode, `#788496` in dark mode) for `.text-input` and `.btn-ghost`, and darken light-mode `--muted` (`#464d58`), `--link` (`#08544b`), and `--accent` (`#096156`) so every pair meets the stated `>= 7.0:1` AAA target.
    2. Hide `.docs thead` (`position: absolute; clip: rect(0 0 0 0); ...`) at `max-width: 40rem` or keep horizontal scroll (`overflow-x: auto`) on narrow viewports.

- [x] **3.6 [P1 HIGH] Double-Quoted Shell Interpolation in Credential Quickstart (`export ...="{}"`) Allows Bash `$` / `` ` `` / `!` Expansion & Newline Injection**
  - **Location**: `src/app.rs:1121-1133`, `src/main.rs` (`render_claimed_credentials_response`)
  - **Issue**:
    1. Item `3.2.4` noted only that `endpoint_url` and `bucket` on line `1127` lacked quotes, assuming lines `1121–1123` (`export AWS_SECRET_ACCESS_KEY="{}"`, etc.) were safe. In POSIX/bash shells, double quotes `"..."` still expand `$var`, `$(...)`, `` `...` ``, `\"`, `\\`, and interactive `!` history expansion, and permit newline injection in `.env` files if any credential/endpoint/bucket field contains shell metacharacters.
  - **Fix**:
    1. Replaced double-quoted interpolation with `posix_shell_quote_zeroizing` (strict POSIX `'...'` single-quoting with `'` escaped as `'\''` and CR/LF/NUL stripped) across both the one-time HTML AWS CLI quickstart and the downloadable `s3nomi-credentials.env` stream.

---

## 4. Documentation & Technical Claim Errors With Respect to `bigger_picture`

- [ ] **4.1 [P0 CRITICAL — HONESTY & SPEC ACCURACY] `/mission` Overstates Unconditional Upstream Fidelity of Layer 1 (`ant-protocol` / `evmlib`) and Layer 2 (`l4v` seL4 MCS + Microkit 2.3.x) Where Active P0/P1 Spec Bugs Exist**
  - **Location**: `src/app.rs:538-654` vs `../bigger_picture/TODO.md:132-185, 280-425`
  - **Error**:
    - `/mission` rightly emphasizes *"We refuse to market fake proofs... We'd rather be rigorous and upfront about every layer than oversell it"* (`src/app.rs:514, 652-653`), but Section 3 (`src/app.rs:547-611`) currently states as unconditionally achieved fact several Layer 1 and Layer 2 properties in `bigger_picture` that `../bigger_picture/TODO.md`'s recent ground-truth audit proved still contain **open P0/P1 discrepancies against upstream `ant-node`, `ant-protocol`, `l4v` (`origin/rt`), and `microkit` (`2.3.x`)**:
      1. **Layer 1 claims (`src/app.rs:553-575`) vs `bigger_picture/TODO.md` `1.34`–`1.45`**:
         - Claims *"aligned with `ant-protocol` and `evmlib-0.10.0` ... 3× tie-aware 7-quote median `SingleNodePayment`"* (`src/app.rs:553, 558-559`) — whereas **`1.34` [P0]** documents broken `SingleNodePayment` (`0x01`) verification vs `ant-node` / `ADR-0006`, and **`1.36` [P1]** documents unconstrained free `replayed : Bool` & `sidecarVerified : Bool` witnesses in `byteVerifyPaymentStep`.
         - Claims *"canonical `postcard` ULEB128 varint codecs (`StorageCommitment`...) [and] full `rmp_serde` MessagePack AST codecs"* (`src/app.rs:568-572`) — whereas **`1.35` [P0]** shows `StorageCommitment` sidecars are serialized with `postcard` in `AntProtocolWireSpec.lean` instead of upstream `rmp_serde` MessagePack, and **`1.42`–`1.43` [P1]** document remaining `rmp_serde` and `postcard` / `QuotingMetricsWire` codec discrepancies.
         - Claims *"ADR-0016/ADR-0018 mutable-pointer CRDT convergence ... and 7-replica close-group"* (`src/app.rs:563-566`) — whereas **`1.37` [P1]** documents `4`-of-`7` pointer quorum thresholds in `BiggerPicture` vs `5`-of-`7` write & `>= 2` corroborated read in `ADR-0016`, **`1.38` [P1]** documents `ADR-0016` vs `ADR-0018` `u64::MAX` version skew, and **`1.41` [P1]** notes `PointerError.InvalidOwnerKey` is currently dead code lacking FIPS 204 `MlDsaPublicKey::from_bytes` validation.
      2. **Layer 2 claims (`src/app.rs:578-611`) vs `bigger_picture/TODO.md` `2.50`–`2.74`**:
         - Claims *"all 11 MCS syscalls including `SysNBSendRecv` and `SysReplyRecv`"* (`src/app.rs:588`) — whereas **`2.50` [P0]** shows `handle_send_or_call_on_cptr` omits `set_thread_state s.curThread .Restart` (making IPC/SGI/SchedContext syscalls from a `Running` thread a `pure ()` no-op), **`2.51` [P0]** shows `UserContext.nbsendRecvDest` reads `x7` (syscall number) instead of `x8`, **`2.54` [P0]** documents split `UserContext` register aliasing corruption, **`2.55` [P0]** documents `refill_split` `UInt64` budget underflow, and **`2.56` [P0]** documents legacy FIFO wait queues instead of MCS priority queues.
         - Claims *"`noGrantOnEndpointsAndReplies` proving unconditional static CSpace capability immutability across all IPC"* (`src/app.rs:593-594`) — whereas **`2.53` [P0]** shows `noGrantOnEndpointsAndReplies` checks `!rights.allowGrantReply` instead of `!rights.allowGrant` on `ReplyCap`!
         - Claims *"seL4 Microkit 2.3.x + Multikernel (Monitor and 512-slot Protection Domain CSpace geometry, passive-PD `seL4_SchedContext_Bind` initialization...)"* and *"4-level recursive AARCH64 `pt_walk_lookup` VSpace translation"* (`src/app.rs:589-593`) — whereas **`2.52` [P0]** truncates 64-bit badges to 28 bits, **`2.57` [P1]** notes `AARCH64-Hyp` (`ArmVmm`!) uses Stage-2 IPA rather than 48-bit Stage-1 VA, **`2.65` [P1]** documents `DomainSepInv` inverting `= IRQInactive` into `≠ .IRQInactive`, **`2.66`–`2.69` [P1]** document 1-level mutable PD CNodes (`.AGarbage 14`) & reversed passive-PD init order vs Microkit 2.3.x's mandatory 2-level (`6 + 49 + 9`) immutable CSpace, and **`2.72` / `2.74`** document 3-payment ring eviction on the 4th payment and the `CARREL_MAX_ADDRESS_SLOTS = 3` hard cap.
  - **Fix**:
    1. Qualify Section 3 (`"What is formalized in Lean 4 today"`) so it accurately describes the abstract/byte-level models proved in Lean 4 without overclaiming 100% upstream ABI/wire bug-freedom on subsystems with open P0/P1 audit items.
    2. Explicitly summarize the active pre-freeze Layer 1–3 ground-truth fidelity audit (`bigger_picture/TODO.md` `1.34`–`1.48`, `2.20`, `2.50`–`2.74`, and `3.5`) in Section 4 (`"What remains to be built"`), reinforcing S3nomi's radical-honesty positioning.

- [ ] **4.2 [P1 HIGH — STALE METRICS & LAYER STATUS] `/mission` Cites Outdated `bigger_picture` Metrics (`8,563` Declarations / `215` Theorems) and Lists Completed Items (`2.46`–`2.49` & Layer 3 `3.1`) as Unbuilt**
  - **Location**: `src/app.rs:540-544, 607-649` vs `../bigger_picture/docs/PORT_STATUS.md:39, 59-75`, `../bigger_picture/scripts/gates/headline.txt`, `../bigger_picture/README.md:17`
  - **Error**:
    1. **Stale declaration & headline theorem counts (`src/app.rs:541-542`)**: `/mission` states **`8,563` kernel-checked declarations** and **`215` headline theorems** (snapshot from `2026-11-15`, Step `2.45`). As of `2026-11-21` (`c830567`), `bigger_picture` compiles **`10,197` kernel-checked declarations** and **`292` headline theorems** (`wc -l ../bigger_picture/scripts/gates/headline.txt == 292`). *(Note: `../bigger_picture/README.md:17` is even older and still says `"All 59 headline theorems"` and `Main.lean:8` omits Layer 3.)*
    2. **Completed Layer 2 items `2.46`–`2.49` still listed under `"4. What remains to be built"` (`src/app.rs:622-632`)**:
       - `2.46` (per-worker 4 KiB status pages `0x9000_1000..0x9000_4FFF` & explicit `sgiDoorbellStep` propagation removing `syncCarrelProtocolPage`, `e3ca54e`),
       - `2.47` (packed 8-bytes-per-`Word64` `readByteSliceShm` / `writeByteSliceShm`, `468dd1c`),
       - `2.48` (multi-address storage map bridge `absMultikernelByteMulti` & 8-stage `multikernel_multi_address_commitment_trace`, `9b82dc6`), and
       - `2.49` (consumed payment anti-replay history & 7-replica close-group shared-memory simulation, `a8df821`)
       are **all completed** in `bigger_picture` (with follow-up audit refinements tracked in `2.70`–`2.74`).
    3. **Stale `"only Layers 1 and 2 exist today"` & `"11-step"` trace claims (`src/app.rs:608, 616-618, 635-637`)**:
       - Layer 3 architecture extraction, GUMBO evaluators, and emitters (`TODO.md` `3.1`, `9dc7c6b`, 12 headline theorems) now exist in `L4vMultikernelModel.lean` / `L4vMultikernelLTS.lean`, with open parser/schema fidelity item **`3.5`** before freezing Layer 3 outputs for Sireum HAMR / Microkit `sdf` / Verus.
       - `multikernel_end_to_end_sat_trace` was expanded beyond 11 steps when explicit SGI doorbell propagation (`2.46`), empty-store retirement (`1.31`), and post-create pointer re-quoting (`1.30`) were added.
  - **Fix**:
    1. Update `/mission` Sections 3 & 4 to reflect current `bigger_picture` metrics (`10,197` declarations, `292` headline theorems), completed Layer 2 milestones (`2.46`–`2.49`) + initial Layer 3 AST/GUMBO extraction (`3.1`), and the actual remaining work: pre-freeze spec/codegen fixes (`1.34`–`1.48`, `2.20`, `2.50`–`2.74`, `3.5`) followed by clean-rewrite `ant-node-sel4` implementation in Layers 4–6 (`3.2`–`3.4`).

---

## 5. Documentation & Specification Errors With Respect to `s3nomi` & `s3nomi_app`

- [ ] **5.1 [P1 HIGH] `README.md` Sibling Provisioning Workflow (`onboard` CLI) Is Broken for Production & Omits `s3nomi-onboard --watch-orders`**
  - **Location**: `README.md:118-138` vs `../s3nomi/src/bin/onboard.rs:53-90, 1637-2088`, `../s3nomi/deploy.sh:958-963`
  - **Error**:
    1. **Defaults to `--devnet=true` (`../s3nomi/src/bin/onboard.rs:55-61`)**: `README.md:132-137` instructs operators to run:
       `cargo run --release --bin onboard -- --db /var/lib/s3nomi/s3nomi.db --tenant "cus_..." --bucket "tenant-default-bucket" --quota-gb 100`
       Because `onboard.rs` defaults `--devnet` to `true` unless `--devnet=false` or `S3NOMI_DEVNET=false` is supplied, running this command as written encrypts tenant secrets with the **devnet key** instead of `S3NOMI_SERVER_KEY`!
    2. **Fails when `s3nomi` is running & strands `/welcome` forever**: Opening `--db /var/lib/s3nomi/s3nomi.db` directly conflicts with a running `s3nomi` daemon's Fjall lock unless `--admin-url` + `--admin-token` are passed, **and** manual one-shot CLI onboarding never writes `<orders_path>.results.jsonl`, leaving the customer stuck on `/welcome?session_id=cs_...` (`"Provisioning your S3nomi account…"`) forever and ignoring `"topup"` and `"renewal"` orders in `orders.jsonl`!
    3. **Omits the actual `s3nomi_provisioner` daemon**: Production (`deploy.sh:958-962`) runs `s3nomi-onboard --watch-orders /var/lib/s3nomi_site/orders.jsonl --admin-url http://127.0.0.1:8080 --endpoint-url https://s3.s3nomi.com --devnet=false`, which automatically handles `subscription`, `topup`, and `renewal` records and writes mode-`0600` `orders.jsonl.results.jsonl` and `orders.jsonl.failed`.
  - **Fix**:
    1. Rewrite `README.md` §4 (`Sibling Repository Workflow`) to document the automated `s3nomi-onboard --watch-orders` daemon workflow (`results.jsonl`, `.failed`, `.processed`, `.results.lock`) as primary, and include `--devnet=false --admin-url http://127.0.0.1:8080` on any manual `onboard` CLI example.

- [ ] **5.2 [P1 HIGH] `README.md` Environment Variable & Build Errors (`S3NOMI_ADMIN_URL` Port `9000` vs `8080`, Missing `LEPTOS_SITE_*` / `S3NOMI_METRICS_TOKEN`, Missing Prod Vars)**
  - **Location**: `README.md:29, 75-82, 100-115` vs `src/main.rs:35-50`, `../s3nomi/deploy.sh:312-326`
  - **Error**:
    1. **Wrong `S3NOMI_ADMIN_URL` default port (`README.md:110` vs `src/main.rs:39`)**: `README.md:110` documents the default of `S3NOMI_ADMIN_URL` as `http://127.0.0.1:9000`, whereas `AdminAuthConfig::from_env()` (`src/main.rs:39`) defaults to `http://127.0.0.1:8080` (matching `s3nomi`'s actual default `127.0.0.1:8080`).
    2. **Incomplete Production Execution snippet (`README.md:75-82`)**: Omits `S3NOMI_ADMIN_TOKEN`, `S3NOMI_ADMIN_URL`, `LEPTOS_SITE_ADDR`, `LEPTOS_SITE_ROOT`, and `LEPTOS_SITE_PKG_DIR`. Running `./target/release/s3nomi_site` from any directory without `Cargo.toml` fails `get_configuration(None)` unless `LEPTOS_OUTPUT_NAME` / `LEPTOS_SITE_ROOT` are set, and omitting `S3NOMI_ADMIN_TOKEN` breaks all top-up checkouts (`1.5`).
    3. **Undocumented `S3NOMI_METRICS_TOKEN` fallback (`src/main.rs:44-49`)**: `AdminAuthConfig::from_env()` falls back to `S3NOMI_METRICS_TOKEN` when `S3NOMI_ADMIN_TOKEN` is unset, which is omitted from the Environment Variables Reference table (`README.md:102-114`).
  - **Fix**:
    1. Fix `S3NOMI_ADMIN_URL` default in `README.md:110` to `http://127.0.0.1:8080`, document `S3NOMI_METRICS_TOKEN`, `LEPTOS_SITE_ADDR`, `LEPTOS_SITE_ROOT`, and `LEPTOS_SITE_PKG_DIR`, and include `S3NOMI_ADMIN_TOKEN` and `S3NOMI_ADMIN_URL` in the Production Execution example.

- [ ] **5.3 [P1 HIGH] Licensing & Source-Availability Contradiction Across `s3nomi_site`, `../s3nomi`, and `../s3nomi_app`**
  - **Location**: `src/app.rs:361-362, 667-673`, `src/legal.rs:199-205` vs `../s3nomi/LICENSE*`, `../s3nomi/README.md:5`, `../s3nomi_app/README.md:12, 134`, `../s3nomi_app/TODO.md:1074-1080`
  - **Error**:
    1. `s3nomi_site` (`/`, `/mission` §5, `/terms` §6) states that `s3nomi` is currently proprietary/source-available *only* inside `s3nomi_app`'s DRM Code Vault (prohibiting redistribution in `Terms` §6) and will be open-sourced under `MIT OR Apache-2.0` once S3nomi reaches **2,000 active paying subscribers**.
    2. Meanwhile, `../s3nomi` already contains `LICENSE` -> `LICENSE-MIT`, `LICENSE-APACHE`, and a `license: MIT OR Apache-2.0` badge (`../s3nomi/README.md:5`), `../s3nomi_app/README.md:12, 134` links publicly to `https://github.com/autonomi/s3nomi`, and `../s3nomi_app/TODO.md` (`29.10`) notes that `s3nomi_app`'s public WASM/native binary currently compiles in all 4 XOR shares of the vault master key alongside the 42 encrypted `s3nomi` files.
  - **Fix**:
    1. Align the licensing posture consistently across all three repositories before launch: either replace `../s3nomi/LICENSE*` and badges with the pre-2,000-subscriber proprietary/source-available license (and resolve `s3nomi_app` `TODO.md` `29.10`), or update `s3nomi_site` (`Home`, `Mission` §5, `Terms` §6) if `s3nomi` is already open-source.

- [ ] **5.4 [P2 MEDIUM] `/docs` & `Home` Developer Code Example Issues (`ant_core` Crate Availability, Overflow-Safe Slicing, & AWS CLI Endpoint Compatibility)**
  - **Location**: `src/docs.rs:8-73, 189-217`, `src/app.rs:325-333` vs `../s3nomi/Cargo.toml:26`, `../s3nomi/src/transfer.rs:8`
  - **Error**:
    1. **Unresolvable `use ant_core::data::{Client, DataMap};` for external Rust developers (`src/docs.rs:56-62`)**: `ant-core = "0.14.0"` in `../s3nomi/Cargo.toml:26` is an internal/workspace dependency rather than a self-contained snippet with `Cargo.toml` coordinates and `Client` initialization, so external developers cannot compile the `/docs` Rust example out of the box.
    2. **Unchecked `start + item.file_length as usize` addition (`src/docs.rs:65-66`)**: On 32-bit/WASM targets (or malformed `i64` manifest values), `as usize` truncation or `start + len` overflow can panic or slice the wrong range; use `usize::try_from` + `checked_add`.
    3. **`Home` AWS CLI snippet omits `--endpoint-url` / region / credentials (`src/app.rs:326-332`)**: `export AWS_ENDPOINT_URL=...` requires AWS CLI `>= 2.13.0` (older Debian/Ubuntu `awscli` packages silently ignore `AWS_ENDPOINT_URL` and attempt to talk to real AWS S3!), and `s3://my-bucket/` fails unless created first or replaced with the user's provisioned default bucket.
    4. **`/docs` Manifest authentication rules omit mutual-exclusivity restriction (`src/docs.rs:197-206` vs `../s3nomi/src/manifest.rs:1817-1830`)**: `s3nomi` rejects requests that combine e.g. `AWS4-HMAC-SHA256` ( which standard S3 SDKs/tools attach automatically!) with `x-api-key` or query credentials (`401 Multiple authentication mechanisms are not allowed`), a common gotcha worth noting in `/docs`.
  - **Fix**:
    1. Document the exact public crate (`autonomi` or git dependency for `ant-core` + `Client::init().await?`) and `checked_add` bounds in `src/docs.rs:56-72`, note the single-auth-mechanism rule under Manifest authentication, and include `--endpoint-url` + `AWS_DEFAULT_REGION="us-east-1"` in `Home`'s AWS CLI example (matching `Welcome`).

- [ ] **5.5 [P2 MEDIUM] Binary `GiB` vs Decimal `GB` Unit Mislabelling & Unexplained `8.4 GiB/mo` vs `100 GiB/yr` Cycle Math**
  - **Location**: `src/app.rs:12-15, 251, 286, 476, 1000-1003`, `src/legal.rs:105-113` vs `../s3nomi/src/main.rs:2360`, `../s3nomi/src/quota.rs`
  - **Error**:
    1. **`format_gib` computes binary `GiB` (`bytes / 1024^3`) but prints `"GB"` (`src/app.rs:1000-1003`)**: `s3nomi` enforces binary `GiB` (`100 GiB = 107,374,182,400` bytes, `8.4 GiB = 9,019,431,321` bytes, `10 GiB = 10,737,418,240` bytes), while `s3nomi_site` labels quotas `"GB"` on Home/Pricing/FAQ/Welcome (`format_gib` outputs `"100.0 GB (107374182400 bytes)"`, which is mathematically self-contradictory since `107,374,182,400` bytes is `107.4 GB` / `100.0 GiB`!), `"GiB"` on `/mission` (`src/app.rs:476`), and both `"GB"` and `"GiB"` side by side on `/terms` (`src/legal.rs:105-112`). (Similarly, `s3nomi` batches objects `<= 18,000,000` decimal bytes (`18 MB`) into `18 MiB` (`18,874,368`-byte) containers.)
    2. **Unexplained final-month cap (`8.4 × 12 = 100.8 > 100`, and `365 / 30 = 12.17` cycles = `102.2`)**: Because monthly quota resets every **30 days** (`src/app.rs:419, 769`) while the annual cap is `100 GiB` over **365 days**, a subscriber who uses the full `8.4 GiB` in each of the first eleven 30-day cycles (`92.4 GiB` by day 330) has only **`7.6 GiB`** remaining for days `331–365` unless they add a top-up.
  - **Fix**:
    1. Label `format_gib` output accurately as `GiB` (e.g., `"100.0 GiB (107.4 GB)"` or clarify once on `/pricing` and `/faq` that all S3nomi storage quotas are generous binary `GiB` = $2^{30}$ bytes).
    2. Add a clear one-sentence note in `/faq` explaining how the twelve 30-day `8.4 GiB` pacing windows interact with the `100 GiB` 365-day annual total.

- [ ] **5.6 [P2 MEDIUM] `../s3nomi/src/bin/onboard.rs` Confirmation Email Omits `/welcome?session_id=...` Claim Link & `scrub_expired_results_secrets_locked` Refreshes Missing-`provisioned_at` TTL via `mtime`**
  - **Location**: `../s3nomi/src/bin/onboard.rs:571-612, 1208-1229, 1983-1995`
  - **Error**:
    1. When `checkout.session.async_payment_succeeded` clears days after checkout, `s3nomi_site` now supports one-time loopback recovery of the unclaimed `AWS_SECRET_ACCESS_KEY` on `POST /welcome/claim-secret`, and `/welcome` instructs async-payment customers to bookmark `/welcome?session_id=cs_...`. However, `deliver_customer_email` in `../s3nomi/src/bin/onboard.rs:1221` says *"[Displayed once on the post-checkout Welcome page; never emailed]"* without including the `https://<SITE_URL>/welcome?session_id=cs_...` claim URL (still never emailing `secret_key`!) for customers who closed their tab before bookmarking.
    2. Mirrors `s3nomi_site` `1.8.2`: `scrub_expired_results_secrets_locked` in `../s3nomi/src/bin/onboard.rs:571-612` falls back to `results.jsonl` `mtime` without stamping `"provisioned_at"` if a manual entry omitted it.
  - **Fix**:
    1. Pass `--site-url` / `SITE_URL` to `s3nomi-onboard` so subscription confirmation emails include `<SITE_URL>/welcome?session_id=<cs_...>` (for `cs_*` session refs only, never emailing `secret_key`), and stamp missing `"provisioned_at"` fields during `scrub_expired_results_secrets_locked`.

- [ ] **5.7 [P2 MEDIUM] `../s3nomi/src/bin/onboard.rs` Lacks Parent-Directory `fsync` on `write_mode_0600_file` / `append_mode_0600_line` & Uses `read_to_string` Without Crash-Tail Repair**
  - **Location**: `../s3nomi/src/bin/onboard.rs:415-449, 586-640, 676-700, 1660`
  - **Error**:
    1. Mirrors `s3nomi_site` `1.3` & `1.13`–`1.14`: `write_mode_0600_file` (`../s3nomi/src/bin/onboard.rs:441-443`) calls `file.sync_data()?` and `std::fs::rename` without `sync_all()` or parent-directory `fsync` (so power loss right after TTL-scrubbing `results.jsonl` can roll back the directory entry to the unburned inode), and `append_mode_0600_line` (`onboard.rs:676-700`) appends to `.results.jsonl`, `.processed`, and `.failed` without checking for crash-truncated non-`\n` tails or syncing the parent directory on file creation.
    2. `scrub_expired_results_secrets_locked` (`onboard.rs:587, 600-603`) and `process_orders_once_with_shutdown` (`onboard.rs:1660`) use `read_to_string` (failing the entire file if an OS crash splits a multi-byte UTF-8 sequence) and re-emit unparseable `results.jsonl` lines verbatim (`out_buf.push_str(trimmed)`).
  - **Fix**:
    1. Sync `write_mode_0600_file` and `append_mode_0600_line` in `../s3nomi/src/bin/onboard.rs` with `s3nomi_site`'s `sync_all()` + parent-directory `fsync` (`O_RDONLY | O_DIRECTORY`) and crash-tail repair, and switch JSONL scanning to raw-byte per-line UTF-8 decoding while dropping corrupt `results.jsonl` fragments.

- [ ] **5.8 [P2 MEDIUM] `../s3nomi/src/bin/onboard.rs` Uses Process-Global `IN_PROC_LOCK` + Blocking `flock(LOCK_EX)` on Async Worker Threads, Re-Serializes Full `results.jsonl` Every Poll, & Unbounded `processed` `HashSet`**
  - **Location**: `../s3nomi/src/bin/onboard.rs:501-550, 594-639, 1653, 1927, 2152-2160`
  - **Error**:
    1. Mirrors `s3nomi_site` `1.4` & `1.15`: `with_results_file_lock` in `onboard.rs:501-549` uses a single global `OnceLock<Mutex<()>>` and infinite blocking `libc::flock(LOCK_EX)` invoked directly inside async `process_orders_once_with_shutdown` (`onboard.rs:1653, 1927`) without `spawn_blocking` or lock timeout.
    2. `scrub_expired_results_secrets_locked` (`onboard.rs:594-639`) parses and re-serializes every line of `results.jsonl` into `out_buf` on every 60s poll pass and after every order append even when `scrubbed_count == 0`, and `processed: HashSet<String>` (`onboard.rs:2152`) grows unboundedly in memory across years of operation.
  - **Fix**:
    1. Move `scrub_expired_results_secrets` and `append_result_and_scrub_expired` onto `tokio::task::spawn_blocking` with bounded `flock(LOCK_EX | LOCK_NB)` retry backoff and per-path locking, skip `serde_json::to_string` on unmodified lines, and bound `processed` with a FIFO `BoundedDedupSet`.
