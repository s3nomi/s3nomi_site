# S3nomi Site (`s3nomi_site`) — Privacy Policy & Data-Minimization Architecture (`/privacy` Canonical Reference)

**Last Updated: December 12, 2026**  
**Operator:** **s3nomi LLC** (`Bremerton, WA`, governed by the laws of **the State of Washington**)  
**Privacy & Data-Rights Contact:** `info@s3nomi.net`  
**Live Route Implementation:** `src/legal.rs` & `src/i18n/legal.rs` (`GET /privacy` across `en`, `es`, `ar`, `zh`, `ru`, `hi`)  
**Companion Documents:** [TERMS_OF_SERVICE.md](TERMS_OF_SERVICE.md) | [LAW_ENFORCEMENT.md](LAW_ENFORCEMENT.md) | [SECURITY.md](SECURITY.md) | [COMPLIANCE.md](COMPLIANCE.md)

> **Note:** This Markdown document serves both as the canonical reference for `https://s3nomi.net/privacy` and as the technical specification of `s3nomi_site`'s zero-cookie, zero-analytics, zero-email anonymous checkout, `em2:`/`pr1:` blind-indexed, and volatile-RAM data-minimization controls. (Consistent with our Legal Precedence Callout on localized routes, the English text governs legal interpretation if any translation variance arises.)

---

## 1. Executive Summary ("Short Version")

S3nomi is operated by **s3nomi LLC** under a simple privacy rule — **we cannot leak, sell, or surrender data we never collect or possess**:
- **Zero File, Encryption Key, or Family Guardian Custody:** Your files are encrypted on your device prior to upload (`S3N\x03` 8 MiB STREAM ChaCha20-Poly1305 in `s3nomi_app`, or external post-quantum `age1pq1...` / 256-bit `rclone crypt` / `restic` / `kopia`). Your 256-bit Account Vault Key (`vk`), 24-word BIP-39 recovery phrase, and `S3G\x01` 2-of-3 Shamir Family Guardian lists/shares are generated and managed strictly client-side and **never** touch `s3nomi_site` or `s3nomi`.
- **Zero Cookies, Zero Analytics, Zero External Fonts Across All 6 Locales:** `s3nomi_site` (`en`, `es`, `ar` [RTL], `zh`, `ru`, `hi`) and `s3nomi_app` set **zero** tracking, preference, or session cookies, run **zero** analytics, telemetry, advertising, or fingerprinting scripts, and load **zero** third-party fonts or CDN scripts.
- **Zero-Email Anonymous Checkouts & `em2:`/`pr1:` Blind Indexing:** Subscribers may check out without supplying an email address (`anon-<32hex>@no-email.s3nomi.net` discarded at Stripe Checkout alongside a `200 OK` Pre-Checkout Claim Ticket interstitial and `POST /checkout/claim-ticket`, persisting `email: null` in `orders.jsonl`). Active queues compact by `QueueRetentionPolicy` count thresholds (`orders.jsonl` > `2,048` completed -> `512` + `.archive.jsonl`, `.processed` > `16,384` -> `4,096`, `.failed` > `2,048` -> `512`, `.awaiting.jsonl` `45d` prune) while `.results.jsonl` prunes claimed/revoked full metadata to compact tombstones after **`24h`** (`30d` stub retention strictly for unclaimed async accounts), and persistent gateway records store solely **`em2:` Argon2id email blind digests** and **`pr1:` keyed-BLAKE3 payment-reference blind digests**.
- **Zero Persistent Access Logs, Ephemeral IP Hash Rotation & `120s` RAM-Only Device Pairing:** Caddy HTTP access logs are disabled, production daemon logs scrub client IPs, `cs_...` tokens, emails, and bucket names inside a volatile `32 MiB` RAM `tmpfs` ring (`<= 24h`, never written to NVMe), rate-limiters store only **hourly rotated keyed-BLAKE3 `/32`-IPv4 & `/64`-IPv6 RAM digests**, and `/api/pair/*` cross-device pairing holds end-to-end `X25519 + ML-KEM-768` + `ChaCha20-Poly1305` ciphertexts strictly in volatile RAM for **at most `120` seconds**.

---

## 2. Zero-Cookie, Zero-Analytics & Zero-CDN Website Architecture

1. **100% Self-Contained Binary Assets & 6-Locale Routing:** All CSS (`style/main.css`), brand SVG (`public/favicon.svg`), `robots.txt`, 6-locale UI strings (`src/i18n/*`), and the pure-Rust single-`<path>` inline SVG QR encoder execute locally with zero outbound browser requests to external origins. Language selection uses explicit static URL prefixes (`/{es,ar,zh,ru,hi}/*`) and in-memory state (`InMemoryLocaleOverride`) rather than tracking cookies.
2. **Cache, Referrer & Search-Crawler Isolation:** All credential, checkout, status, rotation, and pairing endpoints (`/welcome*`, `/api*`, `/checkout*`, `/billing-portal*`, `/account*`) emit `Cache-Control: no-store, no-cache, must-revalidate`, `Pragma: no-cache`, `Referrer-Policy: no-referrer`, and `X-Robots-Tag: noindex, nofollow, noarchive, nosnippet`, ensuring bearer checkout session IDs (`cs_...`) and one-time credentials never leak into browser disk caches, `Referer` headers, or search indexes.
3. **Hybrid Post-Quantum Transport (`X25519MLKEM768`):** Both inbound browser HTTPS connections to `s3nomi.net` and outbound SSR HTTPS calls from `s3nomi_site` (`rustls-post-quantum` to `api.stripe.com` and split-host admin endpoints) negotiate TLS 1.3 **`X25519MLKEM768` (`0x11ec`)** to defeat passive Harvest-Now-Decrypt-Later (HNDL) traffic recording.

---

## 3. Billing Metadata, Zero-Email Onboarding, `em2:`/`pr1:` Blind Indexes & Bounded Compaction

| Data Element | Collection & Transit Scope | Storage Format & Retention Lifecycle |
| :--- | :--- | :--- |
| **Payment Card / Bank Account & Non-EEA Check** | Collected directly by **Stripe** on `checkout.stripe.com` / `billing.stripe.com` (PCI-DSS SAQ-A boundary). Two-layer 30-country EEA exclusion automatically refunds & cancels EEA cards (`s3nomi_eea_excluded`) before provisioning while preserving US, UK, Swiss, Ukrainian & non-EEA global multi-currency cards. | **Never** received, viewed, or stored by `s3nomi_site` or `s3nomi`. |
| **Customer Email Address** | Optional (`anonymous=true` generates an ephemeral discard `anon-<32hex>@no-email.s3nomi.net` address for Stripe and presents a `200 OK` Pre-Checkout Claim Ticket interstitial + `POST /checkout/claim-ticket`, persisting `email: null`). If supplied and SMTP notices are active, held solely in `Zeroizing` RAM during one-time notice dispatch. | Persistent gateway storage and hybrid-PQ DR commits store **only** **`em2:` Argon2id + keyed-BLAKE3 blind digests** (`S3NOMI_BLIND_INDEX_KEY` / `S3NOMI_BLIND_INDEX_KEY_FILE`). Ephemeral `orders.jsonl*` queues compact by count (`> 2,048` completed -> `512`), and `.results.jsonl` prunes claimed/revoked full metadata after **`24h`**. |
| **Stripe Checkout / Invoice Refs (`cs_...`, `in_...`)** | Used on `/welcome?session_id=cs_...` during initial credential claim and webhook deduplication. | `orders.jsonl`/`.processed`/`.failed` compact by count (`.awaiting.jsonl` `45d` prune) and `.results.jsonl` prunes claimed/revoked metadata after **`24h`** (`30d` unclaimed stub retention for delayed async payments); persistent payment-reference correlations store **only** **`pr1:<64-hex>` keyed-BLAKE3 blind digests**. |
| **Secretless Top-Up Isolation (`POST /checkout/topup`)** | Validates active `AKIA...` without requiring `AWS_SECRET_ACCESS_KEY`; isolates top-up Checkout Sessions from saved `cus_*` Stripe customer profiles and redacts top-up metadata on `/welcome`. | Prevents unauthenticated `AKIA` top-up forms from exposing saved Stripe payment methods or customer billing emails. |
| **Opaque `Tenant ID` (`cus_...` / `acct-...`)** | Assigned at account creation and returned in `/welcome` and canonical `v = 1` claim envelopes. | Kept unhashed as an opaque account identifier because `s3nomi_app` v3 uses `Tenant ID` deterministically as its `s3nomi-v3-argon2id-tenant-salt` key-derivation salt. |
| **S3 `AWS_SECRET_ACCESS_KEY`** | Written by `s3nomi_provisioner` to mode-`0600` `<ORDERS_FILE>.results.jsonl` (`O_NOFOLLOW`, `sync_all()`, parent `fsync`). | Revealed **at most once** on `POST /welcome/claim-secret` under `flock(LOCK_EX)` and immediately burned to `null` (or burned automatically after `S3NOMI_SECRET_TTL_SECS = 900s`, on key rotation, or on account deactivation; crash-orphaned `.tmp.*` files are zero-overwritten before unlink). |

---

## 4. Account, Storage & Ephemeral Pairing Data

- **Gateway Operational Metadata & Opaque Defaults:** To authenticate requests, maintain your bucket index, and enforce quotas, the `s3nomi` gateway processes your `AKIA...` Access Key ID, bucket names, object keys, version IDs, object sizes, custom `x-amz-meta-*` headers, timestamps, `autonomi://{json}` chunk coordinates, and byte counters (`monthly_used_bytes`, `yearly_used_bytes`, `total_uploaded_bytes`, `total_egress_bytes`). Onboarding assigns an opaque random default bucket (`sn-<16-char-base32>`), and `s3nomi_app` (`"pm": "siv"` prefix-preserving SIV) and `rclone crypt` (`filename_encryption = standard`) encrypt directory and file names client-side before upload.
- **RAM-Only Hybrid-PQ Cross-Device Pairing (`/api/pair/*`):** When you pair another device or transfer a `S3G\x01` Family Guardian share using a **12-character `SLOT4-SAS4-PIN4` code (`K7M4-9R2W-T8X3`)**, `PairingRelayStore` stores only the 4-char `slot4`, target ephemeral `X25519` + `ML-KEM-768` public keys, `blake3(consume_token)`, and the sealed `ChaCha20-Poly1305` ciphertext (`"s3nomi-pair-xwing-seal-v3"`, `aad = b"S3P\x03:" || slot4`, bound to the local-only `pin4` & `sas4` that `s3nomi_site` never receives) strictly in server RAM (`<= 1,024` slots, `< 10 MiB`). The slot is atomically removed and `Zeroize`-wiped on first read or after **`120` seconds**—never touching disk.
- **Volatile RAM `dlcache` & `HEL1` Physical Disclosure:** Gateway read-acceleration caching (`/run/s3nomi-dlcache`) resides on volatile RAM `tmpfs` (`300s` TTL, `<= 2 GiB` LRU). Bare-metal gateway hardware operates inside Hetzner **`HEL1`** (Tuusula, Finland), physically subject to Finnish territorial law (`Pakkokeinolaki 806/2011` and Act `1061/2026`), where stored payloads remain client-side encrypted ciphertext and disk secrets are `age1pq1...` post-quantum wrapped.

---

## 5. Zero-PII Volatile RAM Operational Logs & Ephemeral IP Digest Rate Limiting

- **Zero Persistent HTTP Access Logs:** Caddy runs with HTTP access logging disabled. `s3nomi_site`'s `tracing` configuration (`warn,s3nomi_site=info`) never logs client IP addresses, `session_id` (`cs_...`) query tokens, customer emails, payment references, or bucket names. On bare-metal Void Linux hosts, `/var/log/s3nomi_site` writes strictly to a bounded `32 MiB` volatile RAM `tmpfs` mount (`/var/log/s3nomi-volatile`, `2 × 1 MiB` `svlogd` ring, `<= 24h` max age) that vanishes on rotation or reboot.
- **Hourly-Rotated Keyed-BLAKE3 RAM Rate-Limit Digests:** Anti-scanner (`EndpointRateLimiter::check_ssr_get`), checkout/rotation, pairing, and `StripeLookupGuard` rate limiters hash normalized `/32` IPv4 and `/64`-masked IPv6 client keys in RAM using a **per-boot CSPRNG keyed-BLAKE3 key** rotated every **`3,600` seconds (`1h`, with `300s` dual-key overlap)**, running background idle sweeps every **`60` seconds** (`IP_BUCKET_IDLE_TTL = 600s`, `MAX_IP_BUCKETS = 8,192`) so raw client IP addresses are not even retained in rate-limiter hash tables.

---

## 6. Subprocessors, Lawful Process & Honest External Protocol Boundaries

- **Third Parties:** **Stripe** processes subscription and top-up payments under Stripe's Privacy Policy; our bare-metal hosting infrastructure (`HEL1`) carries encrypted network traffic; and the public decentralized **Autonomi** peer-to-peer network stores only convergent-encrypted ciphertext chunks. We never sell personal data or share it with advertisers.
- **Lawful Process & Statutory Scope Separation:** **s3nomi LLC** responds to valid United States legal process strictly under the Stored Communications Act (`18 U.S.C. §§ 2701–2713`) as published on `/law-enforcement` and in [LAW_ENFORCEMENT.md](LAW_ENFORCEMENT.md), enforcing exact-selector non-overproduction scopes (`basic` subpoena/NSL vs. `metadata` court order vs. `warrant` search warrant, plus `§ 2703(f)` 90-day isolated AEAD holds) and CALEA `§ 1002(b)` / foreign backdoor rejection. Neither `s3nomi_site` nor `s3nomi` possesses client Vault Keys (`vk`), `S3G\x01` Family Guardian shares, S3 `secret_key`s, or the `100%` offline hybrid-PQ disaster-recovery decryption seed.
- **External Cryptographic Boundaries:** As disclosed in [TERMS_OF_SERVICE.md](TERMS_OF_SERVICE.md) §5.3, public WebPKI X.509 ACME TLS signatures (classical ECDSA/RSA, affecting only live-CRQC active MITM and never passive HNDL capture of `X25519MLKEM768` sessions), Arbitrum One `secp256k1` gateway storage-fee transactions (never protecting customer data), and cipher choices made in external BYO-CSE CLI tools operate outside **s3nomi LLC**'s cryptographic control.

---

## 7. Cryptographic Erasure (GDPR Article 17), Your Rights & Contact

You may inspect live usage/dates via `POST /account/status` or request access to, correction of, or deletion of your account metadata—or account closure—at any time by emailing **`info@s3nomi.net`**. When an object is deleted or an account is purged, local gateway index records are removed; while immutable ciphertext chunks previously committed to the decentralized Autonomi network cannot be recalled from independent P2P nodes, permanently destroying your client-side Account Vault Key (`vk`), `.s3nomi-kit`, 24-word BIP-39 phrase, and encryption keys renders those chunks permanently and irreversibly unreadable (**cryptographic erasure** under GDPR Article 17). We honor applicable privacy rights under CCPA/CPRA, Washington State law, and applicable non-EEA statutes.

**Contact:** **s3nomi LLC**, Bremerton, WA — `info@s3nomi.net`.
