# S3nomi Site (`s3nomi_site`) — Scaling Runbook & Capacity Triggers

Operator capacity guide for **`s3nomi_site`** (`https://s3nomi.net`), detailing why a single Rust SSR process absorbs heavy organic traffic across 60 localized routes and adversarial scanner bursts within a `< 50 MiB` RAM footprint, when to split `s3nomi_site` onto a dedicated web host over WireGuard, and how to route new subscribers across multiple horizontal `s3nomi` storage cells.

---

## 1. Why `s3nomi_site` Is Tiny to Operate ("Hope for the Best, Plan for the Worst")

- **Pure-Rust SSR + Zero-Database Embedded Assets:** Public pages (`/`, `/pricing`, `/download`, `/docs`, `/mission`, `/faq`, `/terms`, `/privacy`, `/law-enforcement` across all 6 locales: `en`, `es`, `ar`, `zh`, `ru`, `hi`) render purely from compiled Rust strings and embedded static assets (`MAIN_CSS`, `FAVICON_SVG`, `ROBOTS_TXT`) with zero SQL/LSM queries and zero external network calls.
- **Pre-Permit Scanner & Volumetric Shield (`EndpointRateLimiter::check_ssr_get`):** Automated LLM red-team agents (ARTEX), headless browsers (`Playwright`), and directory/template enumerators are throttled by a unified pre-permit token bucket using hourly-rotated keyed-BLAKE3 digests of `/32` IPv4 and `/64` IPv6 addresses (`MAX_IP_BUCKETS = 8,192`, `60s` sweep, `600s` idle TTL, covering both matched SSR `GET`/`HEAD` routes and unmatched `404` paths) in microseconds **before** acquiring any of the `256` global `concurrency_sem` permits, preserving 100% of SSR capacity for real visitors.
- **Client-Offloaded Keyless Crypto & `32 MiB` Pairing Relay:** 256-bit `vk` generation, pure-Rust single-`<path>` SVG QR rendering, BIP-39 encoding, and `12-Character SLOT4-SAS4-PIN4` `X-Wing` (`X25519 + ML-KEM-768` + `ChaCha20-Poly1305`) hybrid encapsulation execute entirely inside the visitor's browser WASM. `s3nomi_site`'s `PairingRelayStore` stores only opaque byte buffers in RAM (`<= 1,024` active slots, `<= 2,048` tombstones, `120s` hard TTL, `MAX_PAIR_BODY_BYTES = 16,384` control-plane / `1.5 MiB` `/api/pair/seal`, `MAX_PAIR_SEALED_CIPHERTEXT_BYTES = 1,048,576` [`1 MiB`], `32 MiB` global RAM cap, zero disk I/O), supporting `"m": "claim" | "conn" | "rotate" | "guardian_share"`.
- **$O(1)$ Fingerprinted `ResultsCache` & `(dev, ino)` `OrderQueue` Reopen Across Compactions (`src/orders.rs`):** `/welcome` and `/api/order-status` polls hit an in-memory `ResultsCache` (`ResultsCacheState`) fingerprinting `.results.jsonl` by `(byte_len, fnv1a64)` under shared `flock(LOCK_SH)`, performing **zero JSON parsing** on steady-state checks, $O(\Delta)$ tail-only reads via incremental FNV-1a64 prefix verification on appends, and clean re-indexing across `24h` claimed/revoked `.results.jsonl` tombstone pruning (`30d` unclaimed stub retention), while `OrderQueue` omits the `"email"` key on `100%` of records (`pr1:<64-hex>`-only payment-ref blind indexing, zero outbound SMTP/mailer queues) and tracks `(dev, ino)` (`FileIdentity`) on `orders.jsonl` for seamless unlinked-inode reopening across count-bounded compactions (`> 2,048` completed -> `512` + `.archive.jsonl`).
- **Protected Stripe `100 req/s` Account Quota (`StripeLookupGuard`):** Random `cs_...` probes are rejected locally or absorbed by negative caching (`16,384` entries) and a `2 req/s` un-minted cap, reserving outbound hybrid-PQ TLS 1.3 (`X25519MLKEM768`) Stripe lookups (`15 req/s`) for sessions actually minted by `s3nomi_site`.
- **Automatic Disk & RAM Bounding (`QueueRetentionPolicy`):** All dedup sets (`BoundedDedupSet`, `65,536` max), IP/tenant cooldown maps (`8,192` max), `orders.jsonl*` archives (`<= 4 MiB` × 2 generations), and volatile RAM `tmpfs` logs (`32 MiB` cap, `2 × 1 MiB` ring) are strictly bounded so memory and disk never grow monotonically over years of uptime.

---

## 2. Quick-Reference Capacity Triggers

| Signal | Healthy (Green) | Warning (Yellow) | Action Trigger (Red) |
| :--- | :--- | :--- | :--- |
| **Pre-Permit Scanner Throttling (`check_ssr_get`)** | Occasional `429` on SSR/`404` scanner probes; `0` `503`s for real users | Sustained distributed botnet hitting `> 4,000` `/64` IP digest buckets | Edge bandwidth saturation on co-hosted S3 gateway NIC -> **Run §3 (Split `s3nomi_site` onto Dedicated Web Host)** |
| **`s3nomi_site` HTTP `503` Concurrency Shedding** | `0` shed requests; `/healthz` `< 15 ms` | Legitimate viral burst sustaining `> 120` concurrent requests on co-hosted gateway | Any `503 Service Unavailable` (`Retry-After: 1`) from `256`-permit `concurrency_sem` **or** CPU contention with `s3nomi` -> **Run §3 (Dedicated Web Host)** |
| **Pairing Relay (`PairingRelayStore`)** | `< 50` concurrent `120s` slots (`< 500 KiB` RAM) | Launch surge reaching `> 500` concurrent active pairing slots | `1,024`-slot cap reached (`429`/`503` on `/api/pair/init` during mega-launch, `32 MiB` global RAM cap) -> **Confirm per-IP `5/min` `/api/pair/init` guard & raise `MAX_ACTIVE_PAIR_SLOTS` if organic** |
| **Queue Blocking I/O (`Semaphore(8)` / `.results.lock`)** | Order status polls `< 5 ms`; `0` lock timeouts | Slow disk `fsync` during heavy S3 spool writes on shared NVMe | `503` (`ErrorKind::TimedOut` after `5s` on `.results.lock`) -> **Run §3 (Dedicated Web Host NVMe for `/var/lib/s3nomi_site`)** |
| **Stripe API Rate Budget (`100 req/s` Stripe Live Limit)** | Outbound Stripe calls `< 15 req/s` | Sustained `> 30 req/s` during major launch campaign | HTTP `429` from `api.stripe.com` -> **Request Stripe live rate-limit increase & verify `StripeLookupGuard` counters** |
| **Downstream `s3nomi` Storage Cell Capacity** | Assigned `s3nomi` cell in Green zone (`../s3nomi/SCALING.md`) | Cell #1 approaching `s3nomi` Yellow thresholds | Cell #1 hits Red thresholds or regional latency split needed -> **Run §4 (Multi-Cell Tenant Routing)** |

---

## 3. Stage 2 Split: Dedicated Web Host Over WireGuard (Zero Code Changes)

When you want complete CPU, network, and disk-I/O fault isolation between public web/checkout/pairing traffic (`https://s3nomi.net`) and heavy S3 object uploads (`https://s3.s3nomi.net`):

1. Provision a small dedicated Linux server (`2–4` vCPU, `4–8 GiB` RAM, local NVMe) for **`s3nomi.net`** (and optionally `app.s3nomi.net` / `s3nomi.link` / `releases.s3nomi.net`).
2. Run `caddy`, `s3nomi_site`, `/var/lib/s3nomi_site/orders.jsonl`, `/etc/s3nomi/blind_index.key`, and `s3nomi_provisioner` together on the web host.
3. Configure an encrypted WireGuard point-to-point link (`wg0`, e.g., `100.64.0.1` web host `<->` `100.64.0.2` `s3nomi` storage host).
4. Set `S3NOMI_ADMIN_URL="http://100.64.0.2:8080"` in `/etc/s3nomi/s3nomi_site.env` and pass `--admin-url http://100.64.0.2:8080` to `s3nomi_provisioner` (`validate_local_admin_base_url` and `s3nomi`'s `verify_admin_http_request` natively allow direct `100.64.0.0/10` WireGuard traffic while rejecting proxy-forwarded headers).
5. Point DNS `A`/`AAAA` for `s3nomi.net` (and `www.s3nomi.net`) to the dedicated web host while leaving `s3.s3nomi.net` pointed directly at the bare-metal `s3nomi` storage host (`HEL1`).

---

## 4. Stage 3 Horizontal Scaling: Routing New Signups Across Independent `s3nomi` Cells

Keep **`s3nomi_site` as a single active writer per `orders.jsonl` host**: its `OrderQueue`, `ResultsCache`, `StripeLookupGuard` minted-session cache, `PairingRelayStore`, and `.results.lock` are single-host in-memory/advisory-lock primitives, and one Rust `s3nomi_site` node effortlessly serves tens of thousands of daily visitors.

When your storage tier scales horizontally to multiple independent `s3nomi` gateway cells (`s3-eu1.s3nomi.net`, `s3-eu2.s3nomi.net`, `s3-us1.s3nomi.net` — see `../s3nomi/SCALING.md` §8):
1. Connect the `s3nomi_site` web host to each storage cell's private `/_s3nomi/admin/*` port over WireGuard (`100.64.0.2:8080`, `100.64.0.3:8080`, ...).
2. Assign new subscription checkouts to the target regional or least-loaded cell (`--endpoint-url https://s3-eu2.s3nomi.net`), recording the provisioned `endpoint_url` and opaque `sn-<16-char-base32>` bucket in `orders.jsonl.results.jsonl`.
3. `/welcome`, canonical `v = 1` keyless claim kits (`s3nomi://claim/v1#...`, `.s3nomi-kit`, `/api/pair/*`), and `s3nomi-credentials.env` automatically deliver each subscriber their assigned cell URL while routing top-ups, account status checks, renewals, Billing Portal checks, and key rotations to that tenant's home cell.
