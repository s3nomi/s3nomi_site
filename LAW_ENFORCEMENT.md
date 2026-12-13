# S3nomi Site (`s3nomi_site`): Law Enforcement & Legal Process Operational Guidelines (`/law-enforcement` Canonical Reference)

**Operator:** s3nomi LLC (Bremerton, WA — governed by the laws of the State of Washington and United States federal law, including the Stored Communications Act, `18 U.S.C. §§ 2701–2713`)  
**Live Route Implementation:** `src/legal.rs` & `src/i18n/legal.rs` (`GET /law-enforcement` across `en`, `es`, `ar`, `zh`, `ru`, `hi`)  
**Legal Process & Preservation Contact:** `info@s3nomi.net`  
**Companion Documents:** [TERMS_OF_SERVICE.md](TERMS_OF_SERVICE.md) | [PRIVACY.md](PRIVACY.md) | [COMPLIANCE.md](COMPLIANCE.md) | [SPECIFICATION.md](SPECIFICATION.md)

---

## 1. Architectural Zero-Possession Boundaries of `s3nomi_site` (`https://s3nomi.net`)

`s3nomi_site` is the stateless web front-end, Stripe Checkout redirector, client-side keyless onboarding portal, ephemeral cross-device pairing relay, and bounded/compacted order-queue writer for S3nomi. Agencies serving legal process on **s3nomi LLC** should understand what `s3nomi_site` **never possesses** by technical design:

1. **Zero Customer File Payloads, Client Vault Keys (`vk`), BIP-39 Phrases, or `S3G\x01` Family Guardian Custody:**
   - `s3nomi_site` handles zero S3 object uploads, downloads, bucket listings, passphrases, or 256-bit Account Vault Keys (`vk`).
   - In Keyless High-Assurance Mode (`"m": "claim"`), `vk` and its 24-word BIP-39 recovery phrase are generated exclusively inside the subscriber's browser WebAssembly (`crypto.getRandomValues`) and never transmitted to `s3nomi_site` in cleartext.
   - Neither `s3nomi` nor `s3nomi_site` ever receives, stores, or indexes `S3G\x01` 2-of-3 Shamir Family Guardian lists, guardian names, emails, phone numbers, social graphs, or shares.
   - When a subscriber pairs a device or transfers a `S3G\x01` guardian share via `/api/pair/{init,lookup,seal,consume}`, `s3nomi_site`'s `PairingRelayStore` holds only a 4-char `slot4` and an end-to-end encrypted `X-Wing` (`X25519 + ML-KEM-768` + `ChaCha20-Poly1305`) ciphertext keyed with the client-only **`pin4` & `sas4`** (`SLOT4-SAS4-PIN4`, where `pin4` is never transmitted to `s3nomi_site`) in volatile RAM for **at most `120` seconds**, atomically popping and zeroizing the slot upon first consumption.
   - Stored customer objects undergo full-stream `64 KiB` sliding-window Shannon entropy (`H >= 7.9` bits/byte) and `151`-node (`150+` file format) validation before entering the `s3nomi` storage gateway, residing solely as client-side encrypted ciphertexts dispersed across the public Autonomi P2P network.
2. **Zero Payment-Card Custody:**
   - Payment collection and invoicing run exclusively on Stripe-hosted Checkout and Billing Portal sessions (`checkout.stripe.com`, `billing.stripe.com`). `s3nomi_site` never receives or stores full payment card numbers or bank account details.
3. **One-Time Burned S3 Secret Keys & `QueueRetentionPolicy`-Compacted Sidecars (`orders.jsonl*`):**
   - Newly provisioned `AWS_SECRET_ACCESS_KEY` values are scrubbed to `null` (`"secret_key_burned": true`) immediately upon one-time customer claim (`POST /welcome/claim-secret`), upon key rotation (`POST /account/rotate-key`), upon account deactivation, or automatically after `S3NOMI_SECRET_TTL_SECS` (`900s` default). Neither `s3nomi_site` nor `s3nomi` compliance exports ever produce tenant `secret_key` values.
   - `orders.jsonl`, `.processed`, and `.failed` compact by `QueueRetentionPolicy` count thresholds (`.awaiting.jsonl` prunes after `45d`) while `.results.jsonl` prunes claimed/revoked full metadata after `24h` (`30d` unclaimed stub retention); **S3nomi operates 100% zero-email infrastructure** (`s3nomi_site` unconditionally discards `customer_details.email`, `customer_email`, `billing_details.email`, `receipt_email`, and `metadata.email` across all checkouts—both standard `anonymous=false` and `anonymous=true` / `anon-<32hex>@no-email.s3nomi.net`—and all 6 Stripe webhook event families, persisting `"email": null` on **`100%` of `orders.jsonl` records**), S3nomi servers ingest, store, hash, and send **`0` subscriber email addresses or email hashes**, cardholder/receipt PII resides exclusively with **Stripe, Inc.**, and persistent billing correlations in `s3nomi` and `.processed` are stored strictly as **`pr1:<64-hex>` keyed-BLAKE3** payment-reference blind digests.
4. **Zero Persistent HTTP Access Logs, Ephemeral IP Digests, Identity-Blind Macro-Zone Capacity Counters & `100%` Offline DR Seed:**
   - `s3nomi_site` sets zero tracking cookies, Caddy edge HTTP access logging is disabled, `tracing` logs zero client IPs / `cs_...` tokens / emails / bucket names, in-memory IP rate-limit buckets (`/32` IPv4, `/64` IPv6) retain only **hourly-rotated keyed-BLAKE3 digests** (`60s` idle sweep, `600s` idle TTL) so zero historical IP logs exist, bare-metal Void Linux service logs reside strictly in a `32 MiB` volatile RAM `tmpfs` ring (`/var/log/s3nomi-volatile`, `<= 24h` retention, never touching NVMe), and the `s3nomi` gateway's hybrid post-quantum `X25519 + ML-KEM-768` disaster-recovery decryption seed is kept `100%` offline.
   - For infrastructure region capacity planning, authenticated `s3nomi` gateway requests classify only the coarse `/24` IPv4 or `/48` IPv6 prefix in `< 100 ns` against an in-RAM static 10-macro-zone table (`NA-East`, `NA-West`, `APAC`, etc.) and zeroize the IP immediately—storing **zero** IP addresses, **zero** IP sketches (`HyperLogLog`/Bloom), **zero** `tenant_id` / `access_key` / `bucket` links, and **zero** per-request timestamps, and flushing only `24h` Discrete-Laplace-noised (`ε = 1.0`) and `k-anonymity`-thresholded aggregate zone counters (producing `0` per-account geographic records in `s3nomi.db` or under `18 U.S.C. § 2703` / `HEL1` imaging).

---

## 2. Service of Valid Legal Process, Statutory Scopes & `HEL1` OpSec Disclosures

All preservation requests (`18 U.S.C. § 2703(f)`) and valid United States legal instruments (subpoenas, `§ 2703(d)` court orders, `§ 2703(a)` probable-cause search warrants, `§ 2523` US–UK CLOUD Act Overseas Production Orders for non-US targets, and prospective `§ 3123` pen-register orders) are fulfilled exclusively through the **`s3nomi` gateway compliance engine** (`POST /_s3nomi/admin/compliance/{preserve,export,release-hold}` / `./deploy.sh compliance-{preserve,export,release-hold}`) rather than by copying raw multi-tenant `orders.jsonl` queue files:

1. **Mandatory Exact Selector (Zero Wildcard, Email, IP, Date-Range, or Bulk Searches):**
   Every request must specify at least one exact S3nomi account selector (S3nomi holds **`0` subscriber emails or email hashes**—email selectors cannot match any S3nomi record, and any cardholder/receipt PII resides exclusively with **Stripe, Inc.**):
   - `tenant_id`: `--tenant-id <ID>` (e.g., `cus_...` or `acct-...`)
   - `access_key`: `--access-key <AKIA...>`
   - `bucket`: `--bucket <BUCKET>` (e.g., `sn-<16-char-base32>`)
   - `payment_ref`: `--payment-ref <REF>` (`cs_...` / `in_...`, matched against **`pr1:<64-hex>` keyed-BLAKE3** blind digest)
2. **Enforced `18 U.S.C. § 2702(a)` Blocking Bar, Scopes & Rejection of Backdoor Notices:**
   - **`--scope basic`** (`18 U.S.C. § 2703(c)(2)` subpoena / `§ 2709` NSL): Basic subscriber status, subscription timestamps, quota/bandwidth/egress byte counters, public `AKIA...` metadata (never `secret_key`), and matched `pr1:<64-hex>` payment-reference blind digests (`0` subscriber emails or email hashes).
   - **`--scope metadata`** (`18 U.S.C. § 2703(d)` court order): Adds bucket names (`sn-...`) and non-content object version / multipart headers (`s3_key` [often client-side encrypted via `s3nomi_app` SIV or `rclone crypt`], `version_id`, `size`, `etag`, `created_at`).
   - **`--scope warrant`** (`18 U.S.C. § 2703(a)` search warrant): Adds `ObjectExtraMeta`, `autonomi://{json}` chunk coordinates, and exact byte-range-isolated `.spool`/`.part` ciphertexts belonging solely to the target tenant (still client-side encrypted; **s3nomi LLC** holds zero decryption keys).
   - **Foreign Non-US Blocking & Backdoor Rejection:** `18 U.S.C. § 2702(a)` prohibits direct disclosure of stored contents/records to foreign governments absent qualifying US statutory authority (`18 U.S.C. § 2523` CLOUD Act excluded). S3nomi categorically rejects demands seeking backdoors, weakened encryption, or silent code mutation (including UK IPA 2016 `TCN` and Australian `TOLA 2018` `TAN`/`TCN`), and relies on US CALEA (`47 U.S.C. § 1002(b)(2)` information-service & `§ 1002(b)(3)` customer-controlled encryption exemptions).
3. **`18 U.S.C. § 2703(f)` 90-Day Holds, Negative Certificates & `HEL1` Territorial Jurisdiction:**
   - Valid `§ 2703(f)` requests freeze a retrospective, ChaCha20-Poly1305 AEAD-encrypted snapshot (`"s3nomi-2703f-hold-v1"`) on the `s3nomi` gateway for `90` days (renewable once for `+90` days under `§ 2703(f)(2)`).
   - Every export (including `0`-record **Negative Search Certificates**) emits `MANIFEST.sha256` and `CUSTODIAN_TECHNICAL_DECLARATION.txt`.
   - **Finnish `HEL1` (Tuusula) Territorial Jurisdiction:** Bare-metal gateway and spool servers operate inside Hetzner **`HEL1`** (Tuusula, Finland). Physical hardware, rack access, and upstream switch-port telemetry are physically subject to Finnish territorial law under Finland's Coercive Measures Act (*Pakkokeinolaki* `806/2011` and Act `1061/2026`); even in physical seizure scenarios, stored payloads remain client-side encrypted ciphertext and gateway disk secrets are `age1pq1...` post-quantum wrapped.
