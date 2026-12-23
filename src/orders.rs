//! Provisioning queue: a single writer task per orders file appends paid orders
//! to a mode-`0600` JSONL file. All webhook handlers and fallback polls share
//! the same channel, so concurrent appends never interleave or duplicate events.
//! Provisioned `AWS_SECRET_ACCESS_KEY` values in `<orders_path>.results.jsonl`
//! are never returned or burned on passive `GET` requests: they are scrubbed from
//! disk after a bounded TTL and burned only upon an explicit `POST /welcome/claim-secret`.
//!
//! All blocking file I/O and `flock` acquisitions run off Tokio's async worker threads
//! behind a bounded per-queue `tokio::sync::Semaphore` + bounded non-blocking `flock`
//! backoff, passive status checks use shared `LOCK_SH` + an in-memory non-secret
//! `ResultsCache` (`0` JSON parses/serializations on cache hits), mutations copy
//! unmodified lines verbatim without re-serializing the file, and all queue/auxiliary
//! files and in-memory deduplication sets are bounded via automatic compaction/rotation.

use std::collections::{HashMap, HashSet, VecDeque};
use std::path::{Component, Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock, RwLock, Weak};
use std::time::{Duration, Instant};

use subtle::ConstantTimeEq;
use tokio::io::AsyncWriteExt;
use tokio::sync::{Semaphore, mpsc, oneshot};
use zeroize::{Zeroize, Zeroizing};

pub use crate::stripe::is_valid_checkout_session_id;
use crate::stripe::{
    self, CanonicalClientIp, CheckoutSessionLookup, StripeConfig, StripeLookupGate,
    StripeLookupGuard,
};

/// Minimum allowed time-to-live (60 seconds) before unclaimed plaintext `secret_key` fields
/// in `<orders_path>.results.jsonl` can expire, preventing `S3NOMI_SECRET_TTL_SECS=0` from
/// immediately scrubbing newly provisioned secrets before a customer can claim them.
pub const MIN_SECRET_KEY_TTL_SECS: u64 = 60;

/// Default time-to-live (15 minutes) before unclaimed plaintext `secret_key` fields
/// in `<orders_path>.results.jsonl` expire and are scrubbed from disk.
pub const DEFAULT_SECRET_KEY_TTL_SECS: u64 = 900;

/// Maximum allowed time-to-live (24 hours) before unclaimed plaintext `secret_key` fields
/// in `<orders_path>.results.jsonl` expire, preventing `u64::MAX` from disabling disk scrubbing.
pub const MAX_SECRET_KEY_TTL_SECS: u64 = 86_400;

/// Maximum window (30 days) during which an *unclaimed* subscription (`secret_key_claimed != true`)
/// whose plaintext `secret_key` was scrubbed from `results.jsonl` (e.g. delayed SEPA/ACH
/// `checkout.session.async_payment_succeeded` webhooks) can still be claimed once over local
/// loopback `POST /_s3nomi/admin/onboard`.
pub const UNCLAIMED_SECRET_RECOVERY_WINDOW_SECS: u64 = 30 * 24 * 60 * 60;

/// Retention window (24 hours) for full non-secret metadata on claimed or revoked records in
/// `<orders_path>.results.jsonl` before compaction shrinks them into compact tombstones (`16.4`),
/// while burned-unclaimed stubs (`!claimed && !revoked`) remain protected for the full 30 days.
pub const RESULTS_CLAIMED_RETENTION_SECS: u64 = 24 * 60 * 60;

/// Prefix for keyed-BLAKE3 blind-indexed `payment_ref` / `session_id` tokens matching `../s3nomi/src/crypto.rs`.
pub const PAYMENT_REF_BLIND_INDEX_PREFIX: &str = "pr1:";

/// Devnet-only seed matching `../s3nomi/src/crypto.rs` (`DEFAULT_BLIND_INDEX_KEY_SEED`).
pub const DEFAULT_BLIND_INDEX_KEY_SEED: [u8; 32] = [0x42; 32];

/// Context string matching `../s3nomi/src/crypto.rs` (`DEFAULT_BLIND_INDEX_KEY_CTX`).
pub const DEFAULT_BLIND_INDEX_KEY_CTX: &str = "s3nomi-dev-blind-index-key-v1";

/// Returns the deterministic devnet fallback blind-index key matching `../s3nomi/src/crypto.rs`.
/// MUST NEVER be accepted in production or when an explicit `S3NOMI_BLIND_INDEX_KEY[_FILE]` is set.
pub fn default_blind_index_key() -> [u8; 32] {
    blake3::derive_key(DEFAULT_BLIND_INDEX_KEY_CTX, &DEFAULT_BLIND_INDEX_KEY_SEED)
}

/// Validates that `s` is a canonical `pr1:<64-lowercase-hex>` blind-index token.
pub fn is_payment_ref_blind_index_token(s: &str) -> bool {
    s.len() == 68
        && s.starts_with(PAYMENT_REF_BLIND_INDEX_PREFIX)
        && s[PAYMENT_REF_BLIND_INDEX_PREFIX.len()..]
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Computes `pr1:<64-lowercase-hex>` matching `../s3nomi/src/crypto.rs::blind_index_payment_ref`,
/// rejecting control chars, trimming whitespace, rejecting empty or `> 512`-byte inputs, returning
/// existing `pr1:` tokens idempotently, and zeroizing intermediate key/hex buffers.
pub fn blind_index_payment_ref(blind_key: &[u8; 32], raw_ref: &str) -> Option<String> {
    if raw_ref.chars().any(|c| c.is_control()) {
        return None;
    }
    let trimmed = raw_ref.trim();
    if trimmed.is_empty() || trimmed.len() > 512 {
        return None;
    }
    if is_payment_ref_blind_index_token(trimmed) {
        return Some(trimmed.to_string());
    }
    let sub = Zeroizing::new(blake3::derive_key("s3nomi-blind-payment-ref-v1", blind_key));
    let mut hash = blake3::keyed_hash(&sub, trimmed.as_bytes());
    let mut hex_buf = Zeroizing::new(hash.to_hex().to_string());
    hash.zeroize();
    let out = format!("{PAYMENT_REF_BLIND_INDEX_PREFIX}{}", hex_buf.as_str());
    hex_buf.zeroize();
    Some(out)
}

/// Computes the canonical `pr1:<64-lowercase-hex>` blind-index token for a kind-prefixed
/// cross-order marker (`"session:{id}"`, `"invoice:{id}"`, or `"revocation:{id}"`), returning
/// already-blinded `pr1:` tokens idempotently without double-hashing.
fn blind_kind_marker(blind_key: &[u8; 32], prefix: &str, raw_ref: &str) -> Option<String> {
    if raw_ref.chars().any(|c| c.is_control()) {
        return None;
    }
    let trimmed = raw_ref.trim();
    if trimmed.is_empty() || trimmed.len() > 512 {
        return None;
    }
    if is_payment_ref_blind_index_token(trimmed) {
        return Some(trimmed.to_string());
    }
    blind_index_payment_ref(blind_key, &format!("{prefix}:{trimmed}"))
}

/// Crash-safe lease duration (30 seconds) held in `results.jsonl` while an async loopback
/// secret-recovery request to `s3nomi` is in flight.
const CLAIM_IN_FLIGHT_LEASE_SECS: u64 = 30;

/// Default timeout (5 seconds) when waiting for a per-queue blocking I/O permit or `.results.lock` `flock`.
const DEFAULT_RESULTS_LOCK_TIMEOUT_MS: u64 = 5_000;

/// Maximum concurrent `spawn_blocking` tasks permitted per `orders_path` so contention on `.results.lock`
/// can never starve Tokio's global blocking thread pool.
const MAX_CONCURRENT_BLOCKING_OPS_PER_QUEUE: usize = 8;

/// Maximum entries kept in static per-path registries before pruning idle/closed entries.
const MAX_STATIC_PATH_REGISTRY_ENTRIES: usize = 64;

const ORPHAN_TMP_SWEEP_INTERVAL_SECS: u64 = 60;

/// Cooldown (60 seconds) during which an `"awaiting_payment"` record in `<orders_path>.awaiting.jsonl`
/// is served from local disk before allowing a rate-limited Stripe API re-verification on manual status check.
const AWAITING_ASYNC_RECHECK_COOLDOWN_SECS: u64 = 60;

/// Leptos SSR context flag indicating whether `s3nomi_site` has local admin credentials configured
/// to recover TTL-scrubbed unclaimed subscription secrets on first `POST /welcome/claim-secret`.
#[derive(Clone, Copy, Debug, Default)]
pub struct WelcomeAdminRecoveryCap(pub bool);

/// Configurable size, count, and age bounds governing in-memory deduplication sets and on-disk
/// compaction/rotation of `orders.jsonl`, `.results.jsonl`, `.processed`, `.failed`, `.awaiting.jsonl`,
/// and `.corrupt`.
#[derive(Clone, Copy, Debug)]
pub struct QueueRetentionPolicy {
    /// Maximum IDs retained per in-memory `BoundedDedupSet` (`seen`, `seen_sessions`, `seen_invoices`).
    pub max_seen_ids: usize,
    /// Compaction trigger: maximum already-completed orders kept in active `orders.jsonl`.
    pub max_completed_orders_in_queue: usize,
    /// Number of most-recent completed orders retained in `orders.jsonl` after compaction
    /// (100% of unprocessed/pending orders are always retained).
    pub keep_completed_orders_in_queue: usize,
    /// Maximum byte size per rotated `<orders_path>.archive.jsonl` generation (capped at `.archive.jsonl` + `.archive.1.jsonl`).
    pub max_orders_archive_bytes: usize,
    /// Retention window (seconds) for full non-secret metadata on burned/claimed records in `results.jsonl`
    /// before shrinking them to compact deduplication tombstones.
    pub results_full_metadata_retention_secs: u64,
    /// Maximum burned/claimed full-metadata records in `results.jsonl` before oldest burned entries shrink to tombstones.
    pub max_full_results_records: usize,
    /// Maximum compact deduplication tombstones retained in `results.jsonl` (oldest tombstones not referenced
    /// by active `orders.jsonl` are evicted beyond this cap).
    pub max_results_tombstones: usize,
    /// Maximum lines in `<orders_path>.processed` before deduplicating and compacting.
    pub max_processed_lines: usize,
    /// Number of most-recent `.processed` markers retained after compaction (plus all IDs still in `orders.jsonl`).
    pub keep_processed_lines: usize,
    /// Maximum lines in `<orders_path>.failed` before deduplicating and rotating oldest entries to `.failed.1`.
    pub max_failed_lines: usize,
    /// Number of most-recent `.failed` entries retained in primary `<orders_path>.failed` after rotation.
    pub keep_failed_lines: usize,
    /// Maximum unique entries and age (seconds) retained in `<orders_path>.awaiting.jsonl`.
    pub max_awaiting_entries: usize,
    pub awaiting_retention_secs: u64,
    /// Maximum byte size of `<source>.corrupt` quarantine log before rotating to `<source>.corrupt.1`.
    pub max_corrupt_bytes: u64,
}

impl Default for QueueRetentionPolicy {
    fn default() -> Self {
        Self {
            max_seen_ids: 65_536,
            max_completed_orders_in_queue: 2_048,
            keep_completed_orders_in_queue: 512,
            max_orders_archive_bytes: 4 * 1024 * 1024,
            results_full_metadata_retention_secs: RESULTS_CLAIMED_RETENTION_SECS,
            max_full_results_records: 4_096,
            max_results_tombstones: 16_384,
            max_processed_lines: 16_384,
            keep_processed_lines: 4_096,
            max_failed_lines: 2_048,
            keep_failed_lines: 512,
            max_awaiting_entries: 1_024,
            awaiting_retention_secs: 45 * 24 * 60 * 60,
            max_corrupt_bytes: 1024 * 1024,
        }
    }
}

/// Bounded O(1) FIFO deduplication set with optional active-pending pinning so historical churn
/// never evicts an unprocessed order's deduplication marker while strictly bounding RAM usage.
#[derive(Debug)]
pub struct BoundedDedupSet {
    max_entries: usize,
    set: HashSet<String>,
    fifo: VecDeque<String>,
}

impl BoundedDedupSet {
    pub fn new(max_entries: usize) -> Self {
        Self {
            max_entries: max_entries.max(1),
            set: HashSet::new(),
            fifo: VecDeque::new(),
        }
    }

    pub fn contains(&self, key: &str) -> bool {
        self.set.contains(key)
    }

    pub fn len(&self) -> usize {
        self.set.len()
    }

    pub fn is_empty(&self) -> bool {
        self.set.is_empty()
    }

    pub fn insert(&mut self, key: String) {
        self.insert_with_pinned(key, None);
    }

    pub fn insert_with_pinned(&mut self, key: String, pinned: Option<&HashSet<String>>) {
        if key.is_empty() || self.set.contains(&key) {
            return;
        }
        while self.set.len() >= self.max_entries {
            let tries = self.fifo.len();
            if tries == 0 {
                break;
            }
            let mut evicted = false;
            for _ in 0..tries {
                let Some(oldest) = self.fifo.pop_front() else {
                    break;
                };
                if !self.set.contains(&oldest) {
                    continue;
                }
                if pinned.is_some_and(|p| p.contains(&oldest)) {
                    self.fifo.push_back(oldest);
                    continue;
                }
                self.set.remove(&oldest);
                evicted = true;
                break;
            }
            if !evicted {
                // Every currently tracked entry is an actively pending order; never drop pending dedup state.
                break;
            }
        }
        self.set.insert(key.clone());
        self.fifo.push_back(key);
    }
}

enum Job {
    Append {
        event_id: String,
        session_id: Option<String>,
        invoice_id: Option<String>,
        revocation_id: Option<String>,
        line: String,
        reply: oneshot::Sender<Result<(), String>>,
    },
    Compact {
        reply: oneshot::Sender<Result<(), String>>,
    },
    Flush {
        reply: oneshot::Sender<()>,
    },
}

#[derive(Clone)]
pub struct OrderQueue {
    tx: Arc<mpsc::Sender<Job>>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct FileIdentity {
    #[cfg(unix)]
    dev: u64,
    #[cfg(unix)]
    ino: u64,
}

impl FileIdentity {
    fn from_metadata(meta: &std::fs::Metadata) -> Self {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            Self {
                dev: meta.dev(),
                ino: meta.ino(),
            }
        }
        #[cfg(not(unix))]
        {
            let _ = meta;
            Self {}
        }
    }
}

#[derive(Clone, Debug)]
struct CachedSessionEntry {
    base_meta: ProvisionedOrderMetadata,
    is_subscription: bool,
    is_tombstone: bool,
    any_claimed: bool,
    any_revoked: bool,
    has_tenant_and_ref: bool,
    latest_prov_at: u64,
    latest_disk_secret_prov_at: Option<u64>,
}

#[derive(Clone, Default)]
struct ResultsCacheState {
    fingerprint: Option<(usize, u64)>,
    by_session_id: HashMap<String, CachedSessionEntry>,
    earliest_unburned_secret_prov_at: Option<u64>,
    earliest_full_burned_prov_at: Option<u64>,
    earliest_unclaimed_burned_prov_at: Option<u64>,
    full_burned_count: usize,
    tombstone_count: usize,
    has_duplicate_keys: bool,
    backup: Option<Box<ResultsCacheState>>,
}

fn merge_cached_session_entry(acc: &mut Option<CachedSessionEntry>, entry: &CachedSessionEntry) {
    match acc {
        None => *acc = Some(entry.clone()),
        Some(cur) => {
            if !entry.is_tombstone || cur.is_tombstone {
                cur.base_meta = entry.base_meta.clone();
                cur.is_tombstone = entry.is_tombstone;
                cur.is_subscription = entry.is_subscription;
            }
            cur.has_tenant_and_ref |= entry.has_tenant_and_ref;
            cur.any_claimed |= entry.any_claimed;
            cur.any_revoked |= entry.any_revoked;
            cur.latest_prov_at = cur.latest_prov_at.max(entry.latest_prov_at);
            if let Some(ts) = entry.latest_disk_secret_prov_at {
                cur.latest_disk_secret_prov_at = Some(
                    cur.latest_disk_secret_prov_at
                        .map_or(ts, |prev| prev.max(ts)),
                );
            }
            if cur.any_claimed || cur.any_revoked {
                cur.latest_disk_secret_prov_at = None;
            }
        }
    }
}

fn resolve_merged_session(
    primary: Option<&ResultsCacheState>,
    backup: Option<&ResultsCacheState>,
    sid: &str,
    blind_key: &[u8; 32],
    ttl_secs: u64,
    now_secs: u64,
    allow_admin_recovery: bool,
) -> Option<ProvisionedOrderMetadata> {
    let tokens = SessionMatchTokens::for_session(blind_key, sid)?;
    let mut matched: Option<CachedSessionEntry> = None;
    if let Some(b) = backup {
        b.collect_matching_entry(&tokens, &mut matched);
    }
    if let Some(p) = primary {
        p.collect_matching_entry(&tokens, &mut matched);
    }
    let entry = matched?;
    let has_unexpired_disk_secret = !entry.any_claimed
        && !entry.any_revoked
        && entry
            .latest_disk_secret_prov_at
            .is_some_and(|ts| now_secs.saturating_sub(ts) <= ttl_secs);
    let recoverable_via_admin = allow_admin_recovery
        && entry.is_subscription
        && !entry.is_tombstone
        && !entry.any_claimed
        && !entry.any_revoked
        && entry.has_tenant_and_ref
        && now_secs.saturating_sub(entry.latest_prov_at) <= UNCLAIMED_SECRET_RECOVERY_WINDOW_SECS;
    let secret_claimable = entry.is_subscription
        && !entry.is_tombstone
        && !entry.any_claimed
        && !entry.any_revoked
        && (has_unexpired_disk_secret || recoverable_via_admin);
    let secret_key_burned = !has_unexpired_disk_secret;
    Some(ProvisionedOrderMetadata {
        secret_claimable,
        secret_key_burned,
        secret_key_claimed: entry.any_claimed || entry.any_revoked,
        revoked: entry.any_revoked,
        ..entry.base_meta
    })
}

impl ResultsCacheState {
    fn invalidate(&mut self) {
        *self = Self::default();
    }

    fn collect_matching_entry(
        &self,
        tokens: &SessionMatchTokens,
        acc: &mut Option<CachedSessionEntry>,
    ) {
        if let Some(entry) = self.by_session_id.get(tokens.pr1_key()) {
            merge_cached_session_entry(acc, entry);
        }
    }

    fn needs_compaction(&self, now_secs: u64, policy: &QueueRetentionPolicy) -> bool {
        self.full_burned_count > policy.max_full_results_records
            || self.tombstone_count > policy.max_results_tombstones
            || self.earliest_full_burned_prov_at.is_some_and(|ts| {
                now_secs.saturating_sub(ts) > policy.results_full_metadata_retention_secs
            })
            || self.earliest_unclaimed_burned_prov_at.is_some_and(|ts| {
                now_secs.saturating_sub(ts) > UNCLAIMED_SECRET_RECOVERY_WINDOW_SECS
            })
    }
}

static ACTIVE_QUEUES: OnceLock<Mutex<HashMap<PathBuf, Weak<mpsc::Sender<Job>>>>> = OnceLock::new();

type BlindIndexKeyMap = HashMap<PathBuf, Arc<Zeroizing<[u8; 32]>>>;

static BLIND_INDEX_KEYS: OnceLock<Mutex<BlindIndexKeyMap>> = OnceLock::new();

static SPAWN_LOCKS: OnceLock<Mutex<HashMap<PathBuf, Arc<tokio::sync::Mutex<()>>>>> =
    OnceLock::new();

static QUEUE_IO_SEMAPHORES: OnceLock<Mutex<HashMap<PathBuf, Arc<Semaphore>>>> = OnceLock::new();

static RESULTS_STATES: OnceLock<Mutex<HashMap<PathBuf, Arc<RwLock<ResultsCacheState>>>>> =
    OnceLock::new();

static QUEUE_POLICIES: OnceLock<Mutex<HashMap<PathBuf, QueueRetentionPolicy>>> = OnceLock::new();

static LAST_ORPHAN_TMP_SWEEP: OnceLock<Mutex<HashMap<PathBuf, u64>>> = OnceLock::new();

#[cfg(test)]
static TEST_DIR_FSYNC_COUNTS: OnceLock<Mutex<HashMap<PathBuf, usize>>> = OnceLock::new();

#[cfg(test)]
static TEST_RESULTS_PARSE_COUNTS: OnceLock<Mutex<HashMap<PathBuf, usize>>> = OnceLock::new();

#[cfg(test)]
static TEST_RESULTS_SERIALIZE_COUNTS: OnceLock<Mutex<HashMap<PathBuf, usize>>> = OnceLock::new();

#[cfg(test)]
static TEST_LOCK_TIMEOUTS_MS: OnceLock<Mutex<HashMap<PathBuf, u64>>> = OnceLock::new();

fn parent_dir_or_dot(path: &str) -> &Path {
    match Path::new(path).parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    }
}

/// Pure in-memory lexical path normalization (resolving `.` and `..` without any `std::fs` syscalls)
/// safe to call directly on async Tokio worker threads.
fn lexical_normalize_path(path: &str) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in Path::new(path).components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                if !out.pop() {
                    out.push(comp);
                }
            }
            other => out.push(other),
        }
    }
    if out.as_os_str().is_empty() {
        PathBuf::from(".")
    } else {
        out
    }
}

fn canonical_queue_key(path: &str) -> PathBuf {
    let p = Path::new(path);
    let parent = parent_dir_or_dot(path);
    if let Ok(canon_dir) = std::fs::canonicalize(parent)
        && let Some(name) = p.file_name()
    {
        return canon_dir.join(name);
    }
    lexical_normalize_path(path)
}

fn spawn_lock_for_key(key: &Path) -> Arc<tokio::sync::Mutex<()>> {
    let mut map = SPAWN_LOCKS
        .get_or_init(|| Mutex::new(HashMap::new()))
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    if map.len() >= MAX_STATIC_PATH_REGISTRY_ENTRIES && !map.contains_key(key) {
        map.retain(|_, arc| Arc::strong_count(arc) > 1);
    }
    map.entry(key.to_path_buf())
        .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(())))
        .clone()
}

fn queue_io_semaphore_for_path(orders_path: &str) -> Arc<Semaphore> {
    let key = lexical_normalize_path(orders_path);
    let mut map = QUEUE_IO_SEMAPHORES
        .get_or_init(|| Mutex::new(HashMap::new()))
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    if map.len() >= MAX_STATIC_PATH_REGISTRY_ENTRIES && !map.contains_key(&key) {
        map.retain(|_, sem| sem.available_permits() < MAX_CONCURRENT_BLOCKING_OPS_PER_QUEUE);
    }
    map.entry(key)
        .or_insert_with(|| Arc::new(Semaphore::new(MAX_CONCURRENT_BLOCKING_OPS_PER_QUEUE)))
        .clone()
}

fn results_state_for_path(orders_path: &str) -> Arc<RwLock<ResultsCacheState>> {
    let key = canonical_queue_key(orders_path);
    let mut map = RESULTS_STATES
        .get_or_init(|| Mutex::new(HashMap::new()))
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    if map.len() >= MAX_STATIC_PATH_REGISTRY_ENTRIES && !map.contains_key(&key) {
        map.retain(|_, arc| Arc::strong_count(arc) > 1);
    }
    map.entry(key)
        .or_insert_with(|| Arc::new(RwLock::new(ResultsCacheState::default())))
        .clone()
}

fn policy_for_path(orders_path: &str) -> QueueRetentionPolicy {
    let key = canonical_queue_key(orders_path);
    QUEUE_POLICIES
        .get_or_init(|| Mutex::new(HashMap::new()))
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get(&key)
        .copied()
        .unwrap_or_default()
}

fn set_policy_for_key(key: &Path, policy: QueueRetentionPolicy) {
    let mut map = QUEUE_POLICIES
        .get_or_init(|| Mutex::new(HashMap::new()))
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    if map.len() >= MAX_STATIC_PATH_REGISTRY_ENTRIES && !map.contains_key(key) {
        map.clear();
    }
    map.insert(key.to_path_buf(), policy);
}

/// Parses a 64-character hex-encoded 32-byte blind-index key from `raw_hex`, rejecting empty,
/// malformed, all-zero `[0u8; 32]`, and insecure `default_blind_index_key()` values.
pub fn parse_blind_index_key_hex(
    raw_hex: &str,
    source_name: &str,
) -> Result<Zeroizing<[u8; 32]>, String> {
    let trimmed = raw_hex.trim();
    if trimmed.is_empty() {
        return Err(format!(
            "{source_name} is empty (expected 64 hexadecimal characters)"
        ));
    }
    if trimmed.len() != 64 || !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!(
            "{source_name} must be exactly 64 hexadecimal characters (32 bytes)"
        ));
    }
    let mut key = Zeroizing::new([0u8; 32]);
    if hex::decode_to_slice(trimmed, &mut *key).is_err() {
        return Err(format!(
            "{source_name} must be valid hexadecimal (64 hex characters)"
        ));
    }
    if bool::from(key.ct_eq(&[0u8; 32])) {
        return Err(format!("{source_name} must not be all-zero"));
    }
    let dev_default = Zeroizing::new(default_blind_index_key());
    if bool::from(key.ct_eq(&*dev_default)) {
        return Err(format!(
            "{source_name} must not equal the insecure devnet default blind-index key"
        ));
    }
    Ok(key)
}

/// Maximum byte size accepted for `*_FILE` secret files (`O_NOFOLLOW`, regular file).
pub const SECRET_FILE_MAX_BYTES: u64 = 4096;

/// Reads a secret file named by `env_var` via `O_NOFOLLOW | O_NONBLOCK`, verifying regular-file
/// type via both `symlink_metadata` and `fstat` (`file.metadata()`), bounded to
/// [`SECRET_FILE_MAX_BYTES`] (`4,096` bytes), into `Zeroizing<Vec<u8>>`.
/// Never includes secret contents in returned error messages.
pub fn read_secret_file_zeroizing(path: &str, env_var: &str) -> Result<Zeroizing<Vec<u8>>, String> {
    use std::io::Read;
    if path.chars().any(|c| c.is_control()) {
        return Err(format!("{env_var} contains invalid control characters"));
    }
    let trimmed = path.trim();
    if trimmed.is_empty() {
        return Err(format!("{env_var} path must not be empty"));
    }
    let meta = std::fs::symlink_metadata(trimmed)
        .map_err(|e| format!("cannot stat {env_var} ({trimmed}): {e}"))?;
    if meta.file_type().is_symlink() {
        return Err(format!("refusing to read symlinked {env_var} ({trimmed})"));
    }
    if !meta.file_type().is_file() {
        return Err(format!(
            "{env_var} ({trimmed}) must point to a regular file"
        ));
    }
    if meta.len() > SECRET_FILE_MAX_BYTES {
        return Err(format!(
            "{env_var} ({trimmed}) exceeds {SECRET_FILE_MAX_BYTES} bytes"
        ));
    }
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = opts
        .open(trimmed)
        .map_err(|e| format!("cannot open {env_var} ({trimmed}): {e}"))?;
    let file_meta = file
        .metadata()
        .map_err(|e| format!("cannot inspect {env_var} ({trimmed}) metadata: {e}"))?;
    if !file_meta.file_type().is_file() {
        return Err(format!(
            "{env_var} ({trimmed}) must point to a regular file"
        ));
    }
    if file_meta.len() > SECRET_FILE_MAX_BYTES {
        return Err(format!(
            "{env_var} ({trimmed}) exceeds {SECRET_FILE_MAX_BYTES} bytes"
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = file_meta.permissions().mode() & 0o777;
        if (mode & 0o027) != 0 {
            return Err(format!(
                "{env_var} ({trimmed}) has insecure permissions (0o{mode:03o}); require no group-write or world access"
            ));
        }
    }
    let mut out = Zeroizing::new(Vec::with_capacity(
        file_meta.len().min(SECRET_FILE_MAX_BYTES) as usize,
    ));
    file.take(SECRET_FILE_MAX_BYTES + 1)
        .read_to_end(&mut out)
        .map_err(|e| format!("cannot read {env_var} ({trimmed}): {e}"))?;
    if out.len() > SECRET_FILE_MAX_BYTES as usize {
        return Err(format!(
            "{env_var} ({trimmed}) exceeds {SECRET_FILE_MAX_BYTES} bytes"
        ));
    }
    Ok(out)
}

/// Resolves a secret from `env_var` or `file_env_var` using `read_file`.
///
/// Rules:
/// - Plain `env_var` wins when non-empty and `file_env_var` is unset or empty.
/// - `file_env_var` alone reads, UTF-8-validates, and trims trailing newlines/whitespace.
/// - Setting both `env_var` and `file_env_var` to conflicting values returns an error naming
///   both env vars without ever exposing secret bytes.
/// - Whitespace-only or control-character paths in `file_env_var`, empty files, and I/O errors
///   fail closed with diagnostics naming `file_env_var`.
pub fn resolve_secret_env_or_file_with<F, R>(
    env_var: &str,
    file_env_var: &str,
    mut lookup_env: F,
    mut read_file: R,
) -> Result<Option<Zeroizing<String>>, String>
where
    F: FnMut(&str) -> Result<Option<Zeroizing<String>>, String>,
    R: FnMut(&str, &str) -> Result<Zeroizing<Vec<u8>>, String>,
{
    fn read_trimmed_secret_file<R>(
        path: &str,
        file_env_var: &str,
        read_file: &mut R,
    ) -> Result<Zeroizing<String>, String>
    where
        R: FnMut(&str, &str) -> Result<Zeroizing<Vec<u8>>, String>,
    {
        let mut bytes = read_file(path, file_env_var)?;
        let raw_vec = std::mem::take(&mut *bytes);
        let text = match String::from_utf8(raw_vec) {
            Ok(s) => Zeroizing::new(s),
            Err(err) => {
                let mut bad = err.into_bytes();
                bad.zeroize();
                return Err(format!(
                    "{file_env_var} ({path}) contains invalid non-UTF-8 bytes"
                ));
            }
        };
        let trimmed = text.trim();
        if trimmed.is_empty() {
            return Err(format!("{file_env_var} ({path}) is empty"));
        }
        Ok(Zeroizing::new(trimmed.to_owned()))
    }

    let raw_env = lookup_env(env_var)?;
    let raw_file = lookup_env(file_env_var)?;

    let env_val = raw_env.and_then(|v| {
        let trimmed = v.trim();
        if trimmed.is_empty() {
            None
        } else {
            Some(Zeroizing::new(trimmed.to_owned()))
        }
    });

    let file_path = match raw_file {
        None => None,
        Some(p) if p.is_empty() => None,
        Some(p) => {
            if p.chars().any(|c| c.is_control()) {
                return Err(format!(
                    "{file_env_var} contains invalid control characters"
                ));
            }
            if p.trim().is_empty() {
                return Err(format!("{file_env_var} path must not be empty"));
            }
            Some(p)
        }
    };

    match (env_val, file_path) {
        (Some(env_secret), Some(path)) => {
            let file_secret = read_trimmed_secret_file(path.trim(), file_env_var, &mut read_file)?;
            if bool::from(env_secret.as_bytes().ct_eq(file_secret.as_bytes())) {
                Ok(Some(env_secret))
            } else {
                Err(format!(
                    "{env_var} and {file_env_var} are both set with conflicting values"
                ))
            }
        }
        (Some(env_secret), None) => Ok(Some(env_secret)),
        (None, Some(path)) => {
            read_trimmed_secret_file(path.trim(), file_env_var, &mut read_file).map(Some)
        }
        (None, None) => Ok(None),
    }
}

/// Reads `S3NOMI_BLIND_INDEX_KEY_FILE` via `O_NOFOLLOW` non-symlink file I/O into `Zeroizing`.
pub fn read_blind_index_key_file_zeroizing(path: &str) -> Result<Zeroizing<Vec<u8>>, String> {
    read_secret_file_zeroizing(path, "S3NOMI_BLIND_INDEX_KEY_FILE")
}

/// Resolution result for `S3NOMI_BLIND_INDEX_KEY` / `S3NOMI_BLIND_INDEX_KEY_FILE`.
#[derive(Clone)]
pub struct BlindIndexKeyResolution {
    pub key: Option<Zeroizing<[u8; 32]>>,
    pub explicit_error: Option<String>,
    pub missing_for_prod: Option<String>,
}

impl std::fmt::Debug for BlindIndexKeyResolution {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BlindIndexKeyResolution")
            .field("key", &self.key.as_ref().map(|_| "[REDACTED]"))
            .field("explicit_error", &self.explicit_error)
            .field("missing_for_prod", &self.missing_for_prod)
            .finish()
    }
}

impl BlindIndexKeyResolution {
    pub fn for_key(key: [u8; 32]) -> Self {
        Self {
            key: Some(Zeroizing::new(key)),
            explicit_error: None,
            missing_for_prod: None,
        }
    }
}

pub fn resolve_blind_index_key_from_env_with<F, R>(
    mut lookup_env: F,
    mut read_file: R,
) -> BlindIndexKeyResolution
where
    F: FnMut(&str) -> Result<Option<Zeroizing<String>>, String>,
    R: FnMut(&str) -> Result<Zeroizing<Vec<u8>>, String>,
{
    let mut file_source_used = false;
    let resolved = resolve_secret_env_or_file_with(
        "S3NOMI_BLIND_INDEX_KEY",
        "S3NOMI_BLIND_INDEX_KEY_FILE",
        |k| {
            let v = lookup_env(k)?;
            if k == "S3NOMI_BLIND_INDEX_KEY_FILE"
                && matches!(v.as_deref(), Some(s) if !s.is_empty())
            {
                file_source_used = true;
            }
            Ok(v)
        },
        |path, _var| read_file(path),
    );

    match resolved {
        Err(e) => BlindIndexKeyResolution {
            key: None,
            explicit_error: Some(e),
            missing_for_prod: None,
        },
        Ok(Some(secret)) => {
            let source = if file_source_used {
                "S3NOMI_BLIND_INDEX_KEY_FILE"
            } else {
                "S3NOMI_BLIND_INDEX_KEY"
            };
            match parse_blind_index_key_hex(secret.as_str(), source) {
                Ok(key) => BlindIndexKeyResolution {
                    key: Some(key),
                    explicit_error: None,
                    missing_for_prod: None,
                },
                Err(e) => BlindIndexKeyResolution {
                    key: None,
                    explicit_error: Some(e),
                    missing_for_prod: None,
                },
            }
        }
        Ok(None) => BlindIndexKeyResolution {
            key: Some(Zeroizing::new(default_blind_index_key())),
            explicit_error: None,
            missing_for_prod: Some(
                "S3NOMI_BLIND_INDEX_KEY or S3NOMI_BLIND_INDEX_KEY_FILE must be set in production (64 hexadecimal characters)"
                    .into(),
            ),
        },
    }
}

pub fn inspect_blind_index_key_env() -> BlindIndexKeyResolution {
    resolve_blind_index_key_from_env_with(
        read_utf8_env_zeroizing,
        read_blind_index_key_file_zeroizing,
    )
}

pub fn resolve_blind_index_key_with_mode(
    effective_production: bool,
) -> Result<Zeroizing<[u8; 32]>, String> {
    let res = inspect_blind_index_key_env();
    if let Some(err) = res.explicit_error {
        return Err(err);
    }
    if effective_production && let Some(err) = res.missing_for_prod {
        return Err(err);
    }
    Ok(res
        .key
        .unwrap_or_else(|| Zeroizing::new(default_blind_index_key())))
}

pub fn set_blind_index_key_for_path(orders_path: &str, key: [u8; 32]) {
    let qk = canonical_queue_key(orders_path);
    set_blind_index_key_for_canonical_key(&qk, Arc::new(Zeroizing::new(key)));
}

fn set_blind_index_key_for_canonical_key(key_path: &Path, blind_key: Arc<Zeroizing<[u8; 32]>>) {
    let mut map = BLIND_INDEX_KEYS
        .get_or_init(|| Mutex::new(HashMap::new()))
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    if map.len() >= MAX_STATIC_PATH_REGISTRY_ENTRIES && !map.contains_key(key_path) {
        let active_keys: HashSet<PathBuf> = ACTIVE_QUEUES
            .get_or_init(|| Mutex::new(HashMap::new()))
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .filter(|(_, w)| w.strong_count() > 0)
            .map(|(k, _)| k.clone())
            .collect();
        map.retain(|k, _| active_keys.contains(k));
        if map.len() >= MAX_STATIC_PATH_REGISTRY_ENTRIES {
            map.clear();
        }
    }
    map.insert(key_path.to_path_buf(), blind_key);
}

fn blind_index_key_for_path(orders_path: &str) -> Arc<Zeroizing<[u8; 32]>> {
    let key_path = canonical_queue_key(orders_path);
    if let Some(existing) = BLIND_INDEX_KEYS
        .get_or_init(|| Mutex::new(HashMap::new()))
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get(&key_path)
        .cloned()
    {
        return existing;
    }
    let resolved = inspect_blind_index_key_env()
        .key
        .unwrap_or_else(|| Zeroizing::new(default_blind_index_key()));
    Arc::new(resolved)
}

fn lock_timeout_for_lexical_path(lex_key: &Path) -> Duration {
    #[cfg(test)]
    {
        if let Some(&ms) = TEST_LOCK_TIMEOUTS_MS
            .get_or_init(|| Mutex::new(HashMap::new()))
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(lex_key)
        {
            return Duration::from_millis(ms.max(5));
        }
    }
    let _ = lex_key;
    Duration::from_millis(DEFAULT_RESULTS_LOCK_TIMEOUT_MS)
}

fn lock_timeout_for_orders_path(orders_path: &str) -> Duration {
    #[cfg(test)]
    {
        let map = TEST_LOCK_TIMEOUTS_MS
            .get_or_init(|| Mutex::new(HashMap::new()))
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let lex = lexical_normalize_path(orders_path);
        if let Some(&ms) = map.get(&lex) {
            return Duration::from_millis(ms.max(5));
        }
        let canon = canonical_queue_key(orders_path);
        if let Some(&ms) = map.get(&canon) {
            return Duration::from_millis(ms.max(5));
        }
    }
    let _ = orders_path;
    Duration::from_millis(DEFAULT_RESULTS_LOCK_TIMEOUT_MS)
}

#[cfg(test)]
fn set_test_lock_timeout_ms(orders_path: &str, timeout_ms: Option<u64>) {
    let mut map = TEST_LOCK_TIMEOUTS_MS
        .get_or_init(|| Mutex::new(HashMap::new()))
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let lex = lexical_normalize_path(orders_path);
    let canon = canonical_queue_key(orders_path);
    match timeout_ms {
        Some(ms) => {
            map.insert(lex, ms);
            map.insert(canon, ms);
        }
        None => {
            map.remove(&lex);
            map.remove(&canon);
        }
    }
}

/// Executes a blocking queue/results file closure on Tokio's `spawn_blocking` pool gated behind a
/// per-queue `Semaphore` (`MAX_CONCURRENT_BLOCKING_OPS_PER_QUEUE = 8`) and bounded wait timeout so
/// `.results.lock` contention can never exhaust Tokio's global blocking thread pool.
pub async fn run_queue_blocking_io<T, F>(orders_path: &str, f: F) -> std::io::Result<T>
where
    T: Send + 'static,
    F: FnOnce() -> std::io::Result<T> + Send + 'static,
{
    let lex_key = lexical_normalize_path(orders_path);
    let timeout = lock_timeout_for_lexical_path(&lex_key);
    let sem = queue_io_semaphore_for_path(orders_path);
    let permit = match tokio::time::timeout(timeout, sem.acquire_owned()).await {
        Ok(Ok(p)) => p,
        Ok(Err(_)) => {
            return Err(std::io::Error::other(format!(
                "queue I/O semaphore closed for {orders_path}"
            )));
        }
        Err(_) => {
            return Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                format!("timed out waiting for queue I/O concurrency permit on {orders_path}"),
            ));
        }
    };
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        f()
    })
    .await
    .map_err(|e| std::io::Error::other(format!("blocking queue I/O task panicked: {e}")))?
}

fn fnv1a64(bytes: &[u8]) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in bytes {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    hash
}

fn contains_bytes(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty()
        && haystack.len() >= needle.len()
        && haystack.windows(needle.len()).any(|w| w == needle)
}

fn count_subslice(haystack: &[u8], needle: &[u8]) -> usize {
    if needle.is_empty() || haystack.len() < needle.len() {
        return 0;
    }
    haystack
        .windows(needle.len())
        .filter(|&w| w == needle)
        .count()
}

/// Canonical `pr1:<64-hex>` blind-index matcher for sidecar files (`.results.jsonl[.1]`,
/// `.awaiting.jsonl`, `.archive[.1].jsonl`, `.processed[.1]`, `.failed[.1]`). Never falls back
/// to plaintext `cs_...` session IDs.
#[derive(Clone, Debug)]
struct SessionMatchTokens {
    pr1_session: String,
}

impl SessionMatchTokens {
    fn for_session(blind_key: &[u8; 32], sid: &str) -> Option<Self> {
        let pr1_session = blind_kind_marker(blind_key, "session", sid)?;
        Some(Self { pr1_session })
    }

    fn pr1_key(&self) -> &str {
        self.pr1_session.as_str()
    }

    fn line_may_match(&self, clean: &[u8]) -> bool {
        clean.contains(&b'\\') || contains_bytes(clean, self.pr1_session.as_bytes())
    }

    fn matches_token(&self, candidate: &str) -> bool {
        self.pr1_session == candidate.trim()
    }

    fn matches_json_session(&self, val: &serde_json::Value) -> bool {
        val["session_id"]
            .as_str()
            .is_some_and(|s| self.matches_token(s))
    }
}

/// Raw inbound `session_id` matcher reserved strictly for uncompacted `orders.jsonl`,
/// `orders.jsonl.1`, and `orders.jsonl.done` carrying fresh orders for `s3nomi-onboard`.
#[derive(Clone, Debug)]
struct InboundSessionMatch {
    raw: String,
}

impl InboundSessionMatch {
    fn for_session(sid: &str) -> Self {
        Self {
            raw: sid.trim().to_owned(),
        }
    }

    fn line_may_match(&self, clean: &[u8]) -> bool {
        clean.contains(&b'\\') || contains_bytes(clean, self.raw.as_bytes())
    }

    fn matches_json_session(&self, val: &serde_json::Value) -> bool {
        val["session_id"]
            .as_str()
            .is_some_and(|s| s.trim() == self.raw)
    }
}

fn line_may_match_sid(clean: &[u8], tokens: &SessionMatchTokens) -> bool {
    tokens.line_may_match(clean)
}

#[cfg(test)]
fn bump_path_counter(lock: &OnceLock<Mutex<HashMap<PathBuf, usize>>>, path_or_dir: &Path) {
    let canon = std::fs::canonicalize(path_or_dir).unwrap_or_else(|_| path_or_dir.to_path_buf());
    let mut counts = lock
        .get_or_init(|| Mutex::new(HashMap::new()))
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    *counts.entry(canon).or_insert(0) += 1;
}

#[cfg(test)]
fn read_path_counter(lock: &OnceLock<Mutex<HashMap<PathBuf, usize>>>, path_or_dir: &Path) -> usize {
    let canon = std::fs::canonicalize(path_or_dir).unwrap_or_else(|_| path_or_dir.to_path_buf());
    lock.get_or_init(|| Mutex::new(HashMap::new()))
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get(&canon)
        .copied()
        .unwrap_or(0)
}

fn parse_results_json_line(orders_path: &str, s: &str) -> Option<serde_json::Value> {
    #[cfg(test)]
    bump_path_counter(
        &TEST_RESULTS_PARSE_COUNTS,
        &canonical_queue_key(orders_path),
    );
    let _ = orders_path;
    serde_json::from_str::<serde_json::Value>(s)
        .ok()
        .filter(serde_json::Value::is_object)
}

fn serialize_results_json_line(
    orders_path: &str,
    val: &serde_json::Value,
) -> Option<Zeroizing<String>> {
    #[cfg(test)]
    bump_path_counter(
        &TEST_RESULTS_SERIALIZE_COUNTS,
        &canonical_queue_key(orders_path),
    );
    let _ = orders_path;
    serde_json::to_string(val).ok().map(Zeroizing::new)
}

#[cfg(test)]
fn test_results_parse_count(orders_path: &str) -> usize {
    read_path_counter(
        &TEST_RESULTS_PARSE_COUNTS,
        &canonical_queue_key(orders_path),
    )
}

#[cfg(test)]
fn test_results_serialize_count(orders_path: &str) -> usize {
    read_path_counter(
        &TEST_RESULTS_SERIALIZE_COUNTS,
        &canonical_queue_key(orders_path),
    )
}

fn sync_dir_path(dir: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let dir_file = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY)
            .open(dir)?;
        dir_file.sync_all()?;
    }
    #[cfg(not(unix))]
    {
        let _ = dir;
    }
    #[cfg(test)]
    {
        bump_path_counter(&TEST_DIR_FSYNC_COUNTS, dir);
    }
    Ok(())
}

/// Opens the parent directory of `path` (`O_RDONLY | O_DIRECTORY` on Unix) and `fsync`s (`sync_all`)
/// it so newly created files, unlinks, and atomic `rename(2)` directory-entry updates survive sudden
/// power loss without rolling back to a stale or unburned inode.
pub(crate) fn sync_parent_dir(path: &str) -> std::io::Result<()> {
    sync_dir_path(parent_dir_or_dot(path))
}

#[cfg(test)]
fn test_dir_fsync_count(dir: &Path) -> usize {
    read_path_counter(&TEST_DIR_FSYNC_COUNTS, dir)
}

fn ensure_parent_dirs_synced(path: &str) -> std::io::Result<()> {
    let dir = parent_dir_or_dot(path);
    if dir == Path::new(".") || dir.exists() {
        return Ok(());
    }
    let mut missing: Vec<PathBuf> = Vec::new();
    let mut cur: Option<&Path> = Some(dir);
    let mut existing_anchor: Option<PathBuf> = None;
    while let Some(c) = cur {
        if c.as_os_str().is_empty() {
            existing_anchor = Some(PathBuf::from("."));
            break;
        }
        if c.exists() {
            existing_anchor = Some(c.to_path_buf());
            break;
        }
        missing.push(c.to_path_buf());
        cur = c.parent();
    }
    std::fs::create_dir_all(dir)?;
    for d in missing.iter().rev() {
        sync_dir_path(d)?;
    }
    if let Some(anchor) = existing_anchor {
        sync_dir_path(&anchor)?;
    }
    Ok(())
}

pub fn current_unix_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Converts an `OsString` (such as from `std::env::var_os`) into a `Zeroizing<String>`,
/// zeroizing the raw OS byte buffer on Unix if it contains invalid non-UTF-8 bytes.
pub fn os_string_into_zeroizing_utf8(
    raw: std::ffi::OsString,
    var_name: &str,
) -> Result<Zeroizing<String>, String> {
    match raw.into_string() {
        Ok(s) => Ok(Zeroizing::new(s)),
        Err(bad_os) => {
            #[cfg(unix)]
            {
                use std::os::unix::ffi::OsStringExt;
                let mut bytes = bad_os.into_vec();
                bytes.zeroize();
            }
            #[cfg(not(unix))]
            {
                let _ = bad_os;
            }
            Err(format!("{var_name} contains invalid non-UTF-8 bytes"))
        }
    }
}

/// Reads an environment variable via `std::env::var_os` into a `Zeroizing<String>`,
/// returning `Ok(None)` when unset and `Err(...)` (after zeroizing raw bytes) on non-UTF-8 data.
pub fn read_utf8_env_zeroizing(var_name: &str) -> Result<Option<Zeroizing<String>>, String> {
    match std::env::var_os(var_name) {
        None => Ok(None),
        Some(os) => os_string_into_zeroizing_utf8(os, var_name).map(Some),
    }
}

/// Result of parsing and clamping `S3NOMI_SECRET_TTL_SECS` (`60..=86_400`, default `900`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SecretKeyTtlResolution {
    pub ttl_secs: u64,
    pub warning: Option<String>,
}

/// Pure helper that parses and clamps `S3NOMI_SECRET_TTL_SECS` to
/// `MIN_SECRET_KEY_TTL_SECS..=MAX_SECRET_KEY_TTL_SECS` (`60..=86_400`), returning a configuration
/// warning when the value is out-of-range, unparseable, or non-UTF-8.
pub fn resolve_secret_key_ttl_from_env_result(
    env_res: Result<Option<&str>, &str>,
) -> SecretKeyTtlResolution {
    match env_res {
        Ok(None) => SecretKeyTtlResolution {
            ttl_secs: DEFAULT_SECRET_KEY_TTL_SECS,
            warning: None,
        },
        Ok(Some(raw)) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                return SecretKeyTtlResolution {
                    ttl_secs: DEFAULT_SECRET_KEY_TTL_SECS,
                    warning: None,
                };
            }
            match trimmed.parse::<u64>() {
                Ok(parsed) if parsed < MIN_SECRET_KEY_TTL_SECS => SecretKeyTtlResolution {
                    ttl_secs: MIN_SECRET_KEY_TTL_SECS,
                    warning: Some(format!(
                        "S3NOMI_SECRET_TTL_SECS={trimmed} is below minimum {MIN_SECRET_KEY_TTL_SECS}s; clamping to {MIN_SECRET_KEY_TTL_SECS}s"
                    )),
                },
                Ok(parsed) if parsed > MAX_SECRET_KEY_TTL_SECS => SecretKeyTtlResolution {
                    ttl_secs: MAX_SECRET_KEY_TTL_SECS,
                    warning: Some(format!(
                        "S3NOMI_SECRET_TTL_SECS={trimmed} exceeds maximum {MAX_SECRET_KEY_TTL_SECS}s; clamping to {MAX_SECRET_KEY_TTL_SECS}s"
                    )),
                },
                Ok(valid) => SecretKeyTtlResolution {
                    ttl_secs: valid,
                    warning: None,
                },
                Err(_) => {
                    let preview = if trimmed.chars().count() > 32 {
                        let short: String = trimmed.chars().take(32).collect();
                        format!("{short:?}…")
                    } else {
                        format!("{trimmed:?}")
                    };
                    SecretKeyTtlResolution {
                        ttl_secs: DEFAULT_SECRET_KEY_TTL_SECS,
                        warning: Some(format!(
                            "S3NOMI_SECRET_TTL_SECS={preview} is not a valid integer in {MIN_SECRET_KEY_TTL_SECS}..={MAX_SECRET_KEY_TTL_SECS}; falling back to default {DEFAULT_SECRET_KEY_TTL_SECS}s"
                        )),
                    }
                }
            }
        }
        Err(err) => SecretKeyTtlResolution {
            ttl_secs: DEFAULT_SECRET_KEY_TTL_SECS,
            warning: Some(format!(
                "{err}; falling back to default S3NOMI_SECRET_TTL_SECS={DEFAULT_SECRET_KEY_TTL_SECS}s"
            )),
        },
    }
}

/// Inspects `S3NOMI_SECRET_TTL_SECS` from the process environment without logging.
pub fn inspect_secret_key_ttl_env() -> SecretKeyTtlResolution {
    let raw_res = read_utf8_env_zeroizing("S3NOMI_SECRET_TTL_SECS");
    let borrowed = match &raw_res {
        Ok(opt) => Ok(opt.as_deref().map(String::as_str)),
        Err(e) => Err(e.as_str()),
    };
    resolve_secret_key_ttl_from_env_result(borrowed)
}

/// Resolves the effective disk plaintext `secret_key` TTL in seconds, clamping to `60..=86_400`
/// and emitting a deduplicated `tracing::warn!` on out-of-range or unparseable values.
pub fn resolve_secret_key_ttl_secs() -> u64 {
    static LAST_WARNED: OnceLock<Mutex<Option<String>>> = OnceLock::new();
    let res = inspect_secret_key_ttl_env();
    if let Some(ref warn_msg) = res.warning {
        let mut guard = LAST_WARNED
            .get_or_init(|| Mutex::new(None))
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if guard.as_deref() != Some(warn_msg.as_str()) {
            tracing::warn!("configuration warning: {warn_msg}");
            *guard = Some(warn_msg.clone());
        }
    }
    res.ttl_secs
}

/// Recursively zeroizes all `String` values inside a `serde_json::Value` in place.
pub fn zeroize_json_value(val: &mut serde_json::Value) {
    match val {
        serde_json::Value::String(s) => s.zeroize(),
        serde_json::Value::Array(arr) => {
            for item in arr {
                zeroize_json_value(item);
            }
        }
        serde_json::Value::Object(map) => {
            for (_, v) in map.iter_mut() {
                zeroize_json_value(v);
            }
        }
        _ => {}
    }
}

fn read_non_symlink_bytes_zeroizing(path: &str) -> std::io::Result<Zeroizing<Vec<u8>>> {
    use std::io::Read;
    let meta = std::fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("refusing to read symlink at {path}"),
        ));
    }
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let cap = usize::try_from(meta.len())
        .unwrap_or(0)
        .min(64 * 1024 * 1024);
    let mut out = Zeroizing::new(Vec::with_capacity(cap));
    opts.open(path)?.read_to_end(&mut out)?;
    Ok(out)
}

fn trim_ascii_ws_bytes(bytes: &[u8]) -> &[u8] {
    let start = bytes
        .iter()
        .position(|b| !matches!(b, b' ' | b'\t' | b'\r' | b'\n'))
        .unwrap_or(bytes.len());
    let end = bytes
        .iter()
        .rposition(|b| !matches!(b, b' ' | b'\t' | b'\r' | b'\n'))
        .map(|p| p + 1)
        .unwrap_or(start);
    &bytes[start..end]
}

fn trim_nul_and_ascii_ws_bytes(bytes: &[u8]) -> &[u8] {
    let start = bytes
        .iter()
        .position(|b| !matches!(b, 0 | b' ' | b'\t' | b'\r' | b'\n'))
        .unwrap_or(bytes.len());
    let end = bytes
        .iter()
        .rposition(|b| !matches!(b, 0 | b' ' | b'\t' | b'\r' | b'\n'))
        .map(|p| p + 1)
        .unwrap_or(start);
    &bytes[start..end]
}

fn split_nonempty_byte_lines(raw: &[u8]) -> Vec<&[u8]> {
    if raw.is_empty() {
        return Vec::new();
    }
    let stripped = raw.strip_suffix(b"\n").unwrap_or(raw);
    stripped
        .split(|&b| b == b'\n')
        .map(trim_ascii_ws_bytes)
        .filter(|line| !line.is_empty())
        .collect()
}

fn best_effort_wipe_and_unlink_file(path: &Path) -> bool {
    use std::io::Write;
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return false;
    };
    if !meta.file_type().is_file() {
        return false;
    }
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    if let Ok(mut f) = opts.open(path) {
        let to_wipe = usize::try_from(meta.len())
            .unwrap_or(0)
            .min(16 * 1024 * 1024);
        let zeros = [0u8; 4096];
        let mut remaining = to_wipe;
        while remaining > 0 {
            let chunk = remaining.min(zeros.len());
            if f.write_all(&zeros[..chunk]).is_err() {
                break;
            }
            remaining -= chunk;
        }
        let _ = f.set_len(0);
        let _ = f.sync_all();
    }
    std::fs::remove_file(path).is_ok()
}

fn wipe_and_remove_orphan_tmp_files_with_age(
    dir: &Path,
    prefixes: &[String],
    min_age: Option<Duration>,
) -> usize {
    if prefixes.is_empty() {
        return 0;
    }
    let Ok(entries) = std::fs::read_dir(dir) else {
        return 0;
    };
    let now = std::time::SystemTime::now();
    let mut removed = 0usize;
    for entry in entries.flatten() {
        let file_name_os = entry.file_name();
        let Some(name) = file_name_os.to_str() else {
            continue;
        };
        if !prefixes.iter().any(|pfx| name.starts_with(pfx)) {
            continue;
        }
        if let Some(min_d) = min_age
            && let Ok(meta) = std::fs::symlink_metadata(entry.path())
            && let Ok(modified) = meta.modified()
            && now.duration_since(modified).is_ok_and(|age| age < min_d)
        {
            continue;
        }
        if best_effort_wipe_and_unlink_file(&entry.path()) {
            removed += 1;
        }
    }
    if removed > 0 {
        let _ = sync_dir_path(dir);
        tracing::warn!(
            "wiped and removed {removed} crash-orphaned temporary file(s) in {}",
            dir.display()
        );
    }
    removed
}

fn wipe_and_remove_orphan_tmp_files(dir: &Path, prefixes: &[String]) -> usize {
    wipe_and_remove_orphan_tmp_files_with_age(dir, prefixes, None)
}

fn is_orphan_tmp_sweep_due(orders_path: &str, now_secs: u64) -> bool {
    let key = canonical_queue_key(orders_path);
    let map = LAST_ORPHAN_TMP_SWEEP
        .get_or_init(|| Mutex::new(HashMap::new()))
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    match map.get(&key) {
        Some(&last) => now_secs.saturating_sub(last) >= ORPHAN_TMP_SWEEP_INTERVAL_SECS,
        None => true,
    }
}

fn sweep_results_and_awaiting_orphan_tmps_locked(orders_path: &str, force: bool) {
    let Some(base_name) = Path::new(orders_path).file_name().and_then(|n| n.to_str()) else {
        return;
    };
    let now = current_unix_secs();
    let key = canonical_queue_key(orders_path);
    {
        let mut map = LAST_ORPHAN_TMP_SWEEP
            .get_or_init(|| Mutex::new(HashMap::new()))
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if !force
            && let Some(&last) = map.get(&key)
            && now.saturating_sub(last) < ORPHAN_TMP_SWEEP_INTERVAL_SECS
        {
            return;
        }
        if map.len() >= MAX_STATIC_PATH_REGISTRY_ENTRIES && !map.contains_key(&key) {
            map.clear();
        }
        map.insert(key, now);
    }
    let dir = parent_dir_or_dot(orders_path);
    let prefixes = [
        format!("{base_name}.results.jsonl.tmp."),
        format!("{base_name}.results.jsonl.1.tmp."),
        format!("{base_name}.awaiting.jsonl.tmp."),
        format!("{base_name}.invites.used.tmp."),
        format!("{base_name}.processed.tmp."),
        format!("{base_name}.processed.1.tmp."),
        format!("{base_name}.failed.tmp."),
        format!("{base_name}.failed.1.tmp."),
        format!("{base_name}.archive.jsonl.tmp."),
        format!("{base_name}.1.tmp."),
        format!("{base_name}.done.tmp."),
    ];
    let _ = wipe_and_remove_orphan_tmp_files(dir, &prefixes);
    let email_map_prefixes = [format!("{base_name}.email_map.json.tmp.")];
    let email_min_age = (!force).then_some(Duration::from_secs(30));
    let _ = wipe_and_remove_orphan_tmp_files_with_age(dir, &email_map_prefixes, email_min_age);
}

fn write_mode_0600_atomic(path: &str, contents: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    if std::fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_symlink()) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("refusing to write to symlink at {path}"),
        ));
    }
    ensure_parent_dirs_synced(path)?;
    static TMP_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let seq = TMP_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let tmp_path = format!(
        "{path}.tmp.{}.{}.{}",
        std::process::id(),
        current_unix_secs(),
        seq
    );
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    let res: std::io::Result<()> = (|| {
        let mut f = opts.open(&tmp_path)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            f.set_permissions(std::fs::Permissions::from_mode(0o600))?;
        }
        f.write_all(contents)?;
        f.sync_all()?;
        drop(f);
        std::fs::rename(&tmp_path, path)?;
        sync_parent_dir(path)
    })();
    if res.is_err() && best_effort_wipe_and_unlink_file(Path::new(&tmp_path)) {
        let _ = sync_parent_dir(path);
    }
    res
}

/// Appends `data` to a bounded mode-`0600` rotation log (`primary_path`), rotating `primary_path` ->
/// `backup_path` (wiping any prior `backup_path`) whenever `primary_path` reaches `max_bytes` so rotated
/// logs remain strictly bounded on disk.
fn append_bounded_rotated_mode_0600(
    primary_path: &str,
    backup_path: &str,
    data: &[u8],
    max_bytes: u64,
) -> std::io::Result<()> {
    use std::io::{Read, Seek, SeekFrom, Write};
    if data.is_empty() {
        return Ok(());
    }
    for check_p in [primary_path, backup_path] {
        if std::fs::symlink_metadata(check_p).is_ok_and(|m| m.file_type().is_symlink()) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("refusing to write symlinked archive file at {check_p}"),
            ));
        }
    }
    ensure_parent_dirs_synced(primary_path)?;
    if let Ok(meta) = std::fs::symlink_metadata(primary_path)
        && meta.len().saturating_add(data.len() as u64) > max_bytes.max(512)
        && meta.len() > 0
    {
        let _ = best_effort_wipe_and_unlink_file(Path::new(backup_path));
        std::fs::rename(primary_path, backup_path)?;
        sync_parent_dir(primary_path)?;
    }

    let existed = std::fs::symlink_metadata(primary_path).is_ok();
    let mut opts = std::fs::OpenOptions::new();
    opts.create(true).read(true).write(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    let mut f = opts.open(primary_path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        f.set_permissions(std::fs::Permissions::from_mode(0o600))?;
    }
    let len = f.metadata()?.len();
    if len > 0 {
        let mut last = [0u8; 1];
        if f.seek(SeekFrom::End(-1)).is_ok() && f.read_exact(&mut last).is_ok() && last[0] != b'\n'
        {
            f.write_all(b"\n")?;
        }
    }
    f.write_all(data)?;
    if !data.ends_with(b"\n") {
        f.write_all(b"\n")?;
    }
    f.sync_all()?;
    drop(f);
    if !existed {
        sync_parent_dir(primary_path)?;
    }
    Ok(())
}

fn quarantine_corrupt_jsonl_fragment(
    source_path: &str,
    byte_offset: u64,
    raw_fragment: &[u8],
) -> std::io::Result<()> {
    let corrupt_path = format!("{source_path}.corrupt");
    let backup_path = format!("{corrupt_path}.1");
    let max_corrupt = policy_for_path(source_path).max_corrupt_bytes;

    let capped = &raw_fragment[..raw_fragment.len().min(4096)];
    let mut lossy = Zeroizing::new(String::from_utf8_lossy(capped).into_owned());
    let mut hex_str = Zeroizing::new(hex::encode(capped));
    if lossy.to_ascii_lowercase().contains("secret") {
        lossy.zeroize();
        *lossy = "[REDACTED_POTENTIAL_SECRET]".to_string();
        hex_str.zeroize();
        *hex_str = "[REDACTED_POTENTIAL_SECRET]".to_string();
    }
    let mut rec = serde_json::json!({
        "quarantined_at": current_unix_secs(),
        "source": source_path,
        "byte_offset": byte_offset,
        "byte_len": raw_fragment.len(),
        "fragment_utf8_lossy": lossy.as_str(),
        "fragment_hex": hex_str.as_str(),
    });
    let line = Zeroizing::new(format!("{rec}\n"));
    zeroize_json_value(&mut rec);
    append_bounded_rotated_mode_0600(&corrupt_path, &backup_path, line.as_bytes(), max_corrupt)
}

fn is_complete_jsonl_record(s: &str, require_order_key: bool) -> bool {
    let Ok(mut val) = serde_json::from_str::<serde_json::Value>(s.trim()) else {
        return false;
    };
    let ok = if !val.is_object() {
        false
    } else if require_order_key {
        val["event_id"]
            .as_str()
            .is_some_and(|v| !v.trim().is_empty())
            || val["session_id"]
                .as_str()
                .is_some_and(|v| !v.trim().is_empty())
            || val["invoice_id"]
                .as_str()
                .is_some_and(|v| !v.trim().is_empty())
            || val["revocation_id"]
                .as_str()
                .is_some_and(|v| !v.trim().is_empty())
    } else {
        true
    };
    zeroize_json_value(&mut val);
    ok
}

/// Inspects an append-only JSONL file (`orders.jsonl` or `<orders_path>.awaiting.jsonl`) for:
/// 1. Crash-truncated non-`\n`-terminated tails at EOF (completing with `\n` if already a valid JSON
///    record, or quarantining to `<path>.corrupt` and truncating cleanly back to the last `\n`), and
/// 2. Crash-injected NUL (`0x00`) or invalid UTF-8 bytes that would otherwise break `read_to_string`
///    in `s3nomi-onboard` or concatenate onto subsequent appends.
fn repair_append_jsonl_file(path: &str, require_order_key: bool) -> std::io::Result<bool> {
    use std::io::Write;
    match std::fs::symlink_metadata(path) {
        Ok(m) if m.file_type().is_symlink() => {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("refusing to repair symlinked file {path}"),
            ));
        }
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(e),
    }

    let raw = read_non_symlink_bytes_zeroizing(path)?;
    if raw.is_empty() {
        return Ok(false);
    }

    let ends_with_nl = raw.ends_with(b"\n");
    let has_nul = raw.contains(&0);
    if ends_with_nl && !has_nul && std::str::from_utf8(&raw).is_ok() {
        return Ok(false);
    }

    let good_prefix_len = if ends_with_nl {
        raw.len()
    } else {
        raw.iter()
            .rposition(|&b| b == b'\n')
            .map(|p| p + 1)
            .unwrap_or(0)
    };
    let prefix = &raw[..good_prefix_len];
    let tail = &raw[good_prefix_len..];

    if !ends_with_nl && !prefix.contains(&0) && std::str::from_utf8(prefix).is_ok() {
        let tail_ws = trim_ascii_ws_bytes(tail);
        if tail_ws.is_empty() {
            let mut opts = std::fs::OpenOptions::new();
            opts.write(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.custom_flags(libc::O_NOFOLLOW);
            }
            let f = opts.open(path)?;
            f.set_len(good_prefix_len as u64)?;
            f.sync_all()?;
            return Ok(true);
        }

        if !tail_ws.contains(&0)
            && let Ok(tail_str) = std::str::from_utf8(tail_ws)
            && is_complete_jsonl_record(tail_str, require_order_key)
        {
            tracing::warn!(
                "JSONL file {path} had complete record at EOF without trailing newline; appending '\\n' and syncing"
            );
            let mut opts = std::fs::OpenOptions::new();
            opts.append(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.custom_flags(libc::O_NOFOLLOW);
            }
            let mut f = opts.open(path)?;
            f.write_all(b"\n")?;
            f.sync_all()?;
            return Ok(true);
        }

        if let Err(qe) = quarantine_corrupt_jsonl_fragment(path, good_prefix_len as u64, tail) {
            tracing::error!("failed to quarantine corrupt EOF tail for {path}: {qe}");
        }
        tracing::warn!(
            "quarantined and truncated {}-byte corrupt EOF tail at byte offset {} in {path}",
            tail.len(),
            good_prefix_len
        );

        let mut opts = std::fs::OpenOptions::new();
        opts.write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.custom_flags(libc::O_NOFOLLOW);
        }
        let f = opts.open(path)?;
        match f.set_len(good_prefix_len as u64) {
            Ok(()) => {
                f.sync_all()?;
                return Ok(true);
            }
            Err(e)
                if e.kind() == std::io::ErrorKind::PermissionDenied
                    && !tail.contains(&0)
                    && std::str::from_utf8(tail).is_ok() =>
            {
                drop(f);
                let mut aopts = std::fs::OpenOptions::new();
                aopts.append(true);
                #[cfg(unix)]
                {
                    use std::os::unix::fs::OpenOptionsExt;
                    aopts.custom_flags(libc::O_NOFOLLOW);
                }
                let mut af = aopts.open(path)?;
                af.write_all(b"\n")?;
                af.sync_all()?;
                return Ok(true);
            }
            Err(e) => return Err(e),
        }
    }

    let mut clean_buf = Zeroizing::new(Vec::with_capacity(raw.len() + 16));
    let mut offset = 0usize;
    while offset < raw.len() {
        let rel_nl = raw[offset..].iter().position(|&b| b == b'\n');
        let (seg, had_nl, next_offset) = match rel_nl {
            Some(pos) => (&raw[offset..offset + pos], true, offset + pos + 1),
            None => (&raw[offset..], false, raw.len()),
        };
        let ws_trimmed = trim_ascii_ws_bytes(seg);
        if ws_trimmed.is_empty() {
            offset = next_offset;
            continue;
        }
        if !seg.contains(&0)
            && had_nl
            && let Ok(valid_str) = std::str::from_utf8(ws_trimmed)
        {
            clean_buf.extend_from_slice(valid_str.as_bytes());
            clean_buf.push(b'\n');
            offset = next_offset;
            continue;
        }

        let nul_stripped = trim_nul_and_ascii_ws_bytes(seg);
        if !nul_stripped.is_empty()
            && !nul_stripped.contains(&0)
            && let Ok(salvaged_str) = std::str::from_utf8(nul_stripped)
            && is_complete_jsonl_record(salvaged_str, require_order_key)
        {
            if seg.contains(&0) {
                let _ = quarantine_corrupt_jsonl_fragment(path, offset as u64, seg);
                tracing::warn!(
                    "salvaged valid JSON record after stripping crash NUL bytes at offset {offset} in {path}"
                );
            } else {
                tracing::warn!(
                    "appended missing trailing newline to complete JSON record at offset {offset} in {path}"
                );
            }
            clean_buf.extend_from_slice(salvaged_str.trim().as_bytes());
            clean_buf.push(b'\n');
        } else {
            if let Err(qe) = quarantine_corrupt_jsonl_fragment(path, offset as u64, seg) {
                tracing::error!("failed to quarantine corrupt segment in {path}: {qe}");
            }
            tracing::warn!(
                "quarantined and removed {}-byte corrupt segment at offset {offset} in {path}",
                seg.len()
            );
        }
        offset = next_offset;
    }

    write_mode_0600_atomic(path, &clean_buf)?;
    Ok(true)
}

/// Repairs `<orders_path>.results.jsonl` while caller holds `with_results_file_lock`:
/// ensures trailing `\n` alignment and drops any crash-truncated / non-UTF-8 / non-JSON fragments
/// without re-serializing valid unmodified lines (and never copying raw `results.jsonl` fragments
/// to quarantine files or logs so partial `secret_key`s are wiped from disk).
fn repair_results_jsonl_locked(
    orders_path: &str,
    results_path: &str,
    cache: &mut ResultsCacheState,
) -> std::io::Result<bool> {
    match std::fs::symlink_metadata(results_path) {
        Ok(m) if m.file_type().is_symlink() => {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("refusing to read symlink at {results_path}"),
            ));
        }
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            cache.invalidate();
            return Ok(false);
        }
        Err(e) => return Err(e),
    }

    let raw = read_non_symlink_bytes_zeroizing(results_path)?;
    if raw.is_empty() {
        cache.fingerprint = Some((0, fnv1a64(b"")));
        return Ok(false);
    }

    let mut dirty = !raw.ends_with(b"\n") || raw.contains(&0) || std::str::from_utf8(&raw).is_err();
    let lines = split_nonempty_byte_lines(&raw);
    let mut kept_slices: Vec<&[u8]> = Vec::with_capacity(lines.len());
    for (idx, &line) in lines.iter().enumerate() {
        let clean = trim_nul_and_ascii_ws_bytes(line);
        if clean.len() != line.len() {
            dirty = true;
        }
        let valid_obj = !clean.is_empty()
            && !clean.contains(&0)
            && std::str::from_utf8(clean)
                .ok()
                .and_then(|s| parse_results_json_line(orders_path, s))
                .is_some_and(|mut v| {
                    zeroize_json_value(&mut v);
                    true
                });
        if valid_obj {
            kept_slices.push(clean);
        } else {
            tracing::warn!(
                "dropping corrupt/truncated record in {results_path} (line {}, {} bytes)",
                idx + 1,
                line.len()
            );
            dirty = true;
        }
    }

    if dirty {
        let mut out_bytes = Zeroizing::new(Vec::with_capacity(raw.len() + 16));
        for slice in kept_slices {
            out_bytes.extend_from_slice(slice);
            out_bytes.push(b'\n');
        }
        write_mode_0600_atomic(results_path, &out_bytes)?;
        cache.invalidate();
    }
    Ok(dirty)
}

struct FlockGuard(std::fs::File);

impl Drop for FlockGuard {
    fn drop(&mut self) {
        #[cfg(unix)]
        {
            use std::os::unix::io::AsRawFd;
            unsafe {
                let _ = libc::flock(self.0.as_raw_fd(), libc::LOCK_UN);
            }
        }
    }
}

fn open_and_flock_results_lock_file(
    orders_path: &str,
    exclusive: bool,
    timeout: Duration,
) -> std::io::Result<FlockGuard> {
    let lock_path = format!("{orders_path}.results.lock");
    let existed_before = match std::fs::symlink_metadata(&lock_path) {
        Ok(m) if m.file_type().is_symlink() => {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("refusing to open symlinked lock file {lock_path}"),
            ));
        }
        Ok(_) => true,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
        Err(e) => return Err(e),
    };
    ensure_parent_dirs_synced(&lock_path)?;
    let mut opts = std::fs::OpenOptions::new();
    opts.create(true).read(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    let lock_file = opts.open(&lock_path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        use std::os::unix::io::AsRawFd;
        if exclusive || !existed_before {
            let _ = lock_file.set_permissions(std::fs::Permissions::from_mode(0o600));
        }
        let op = if exclusive {
            libc::LOCK_EX | libc::LOCK_NB
        } else {
            libc::LOCK_SH | libc::LOCK_NB
        };
        let deadline = Instant::now() + timeout;
        let mut sleep_ms = 1u64;
        loop {
            let rc = unsafe { libc::flock(lock_file.as_raw_fd(), op) };
            if rc == 0 {
                break;
            }
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            let would_block = err.kind() == std::io::ErrorKind::WouldBlock
                || err.raw_os_error() == Some(libc::EWOULDBLOCK)
                || err.raw_os_error() == Some(libc::EAGAIN);
            if !would_block {
                return Err(err);
            }
            let now = Instant::now();
            if now >= deadline {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    format!("timed out acquiring flock on {lock_path}"),
                ));
            }
            let rem = deadline.saturating_duration_since(now);
            std::thread::sleep(Duration::from_millis(sleep_ms).min(rem));
            sleep_ms = (sleep_ms * 2).min(15);
        }
    }
    #[cfg(not(unix))]
    {
        let _ = (exclusive, timeout);
    }
    if !existed_before {
        let _ = lock_file.sync_all();
        let _ = sync_parent_dir(&lock_path);
    }
    Ok(FlockGuard(lock_file))
}

fn with_results_shared_lock<T, F>(orders_path: &str, f: F) -> std::io::Result<T>
where
    F: FnOnce(&ResultsCacheState) -> std::io::Result<T>,
{
    let timeout = lock_timeout_for_orders_path(orders_path);
    let deadline = Instant::now() + timeout;
    let state_arc = results_state_for_path(orders_path);
    let mut sleep_ms = 1u64;
    let read_guard = loop {
        match state_arc.try_read() {
            Ok(g) => break g,
            Err(std::sync::TryLockError::Poisoned(p)) => break p.into_inner(),
            Err(std::sync::TryLockError::WouldBlock) => {
                let now = Instant::now();
                if now >= deadline {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        format!("timed out acquiring shared in-process lock for {orders_path}"),
                    ));
                }
                let rem = deadline.saturating_duration_since(now);
                std::thread::sleep(Duration::from_millis(sleep_ms).min(rem));
                sleep_ms = (sleep_ms * 2).min(10);
            }
        }
    };
    let rem_timeout = deadline
        .saturating_duration_since(Instant::now())
        .max(Duration::from_millis(5));
    let _flock = open_and_flock_results_lock_file(orders_path, false, rem_timeout)?;
    f(&read_guard)
}

fn with_results_file_lock<T, F>(orders_path: &str, f: F) -> std::io::Result<T>
where
    F: FnOnce(&mut ResultsCacheState) -> std::io::Result<T>,
{
    let timeout = lock_timeout_for_orders_path(orders_path);
    let deadline = Instant::now() + timeout;
    let state_arc = results_state_for_path(orders_path);
    let mut sleep_ms = 1u64;
    let mut write_guard = loop {
        match state_arc.try_write() {
            Ok(g) => break g,
            Err(std::sync::TryLockError::Poisoned(p)) => break p.into_inner(),
            Err(std::sync::TryLockError::WouldBlock) => {
                let now = Instant::now();
                if now >= deadline {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        format!("timed out acquiring exclusive in-process lock for {orders_path}"),
                    ));
                }
                let rem = deadline.saturating_duration_since(now);
                std::thread::sleep(Duration::from_millis(sleep_ms).min(rem));
                sleep_ms = (sleep_ms * 2).min(10);
            }
        }
    };
    let rem_timeout = deadline
        .saturating_duration_since(Instant::now())
        .max(Duration::from_millis(5));
    let _flock = open_and_flock_results_lock_file(orders_path, true, rem_timeout)?;
    sweep_results_and_awaiting_orphan_tmps_locked(orders_path, false);
    f(&mut write_guard)
}

fn extract_ids_from_json_val(
    v: &serde_json::Value,
) -> (
    Option<String>,
    Option<String>,
    Option<String>,
    Option<String>,
) {
    let evt = v["event_id"]
        .as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned);
    let sid = v["session_id"]
        .as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned);
    let inv = v["invoice_id"]
        .as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned);
    let rev = v["revocation_id"]
        .as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned);
    (evt, sid, inv, rev)
}

#[allow(clippy::too_many_arguments)]
fn record_seen_markers_from_json_line(
    blind_key: &[u8; 32],
    line: &str,
    seen: &mut BoundedDedupSet,
    seen_sessions: &mut BoundedDedupSet,
    seen_invoices: &mut BoundedDedupSet,
    seen_revocations: &mut BoundedDedupSet,
    pinned_events: Option<&HashSet<String>>,
    pinned_sessions: Option<&HashSet<String>>,
    pinned_invoices: Option<&HashSet<String>>,
    pinned_revocations: Option<&HashSet<String>>,
) {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return;
    }
    if let Ok(mut v) = serde_json::from_str::<serde_json::Value>(trimmed) {
        let (evt, sid, inv, rev) = extract_ids_from_json_val(&v);
        zeroize_json_value(&mut v);
        if let Some(tok) = evt
            .as_deref()
            .and_then(|e| blind_index_payment_ref(blind_key, e))
        {
            seen.insert_with_pinned(tok, pinned_events);
        }
        if let Some(tok) = sid
            .as_deref()
            .and_then(|s| blind_kind_marker(blind_key, "session", s))
        {
            seen_sessions.insert_with_pinned(tok, pinned_sessions);
        }
        if let Some(tok) = inv
            .as_deref()
            .and_then(|i| blind_kind_marker(blind_key, "invoice", i))
        {
            seen_invoices.insert_with_pinned(tok, pinned_invoices);
        }
        if let Some(tok) = rev
            .as_deref()
            .and_then(|r| blind_kind_marker(blind_key, "revocation", r))
        {
            seen_revocations.insert_with_pinned(tok, pinned_revocations);
        }
    } else if !trimmed.starts_with('{') {
        if let Some(s) = trimmed.strip_prefix("session:") {
            if let Some(tok) = blind_kind_marker(blind_key, "session", s) {
                seen_sessions.insert_with_pinned(tok, pinned_sessions);
            }
        } else if let Some(i) = trimmed.strip_prefix("invoice:") {
            if let Some(tok) = blind_kind_marker(blind_key, "invoice", i) {
                seen_invoices.insert_with_pinned(tok, pinned_invoices);
            }
        } else if let Some(r) = trimmed.strip_prefix("revocation:") {
            if let Some(tok) = blind_kind_marker(blind_key, "revocation", r) {
                seen_revocations.insert_with_pinned(tok, pinned_revocations);
            }
        } else if is_payment_ref_blind_index_token(trimmed) {
            seen.insert_with_pinned(trimmed.to_owned(), pinned_events);
            seen_sessions.insert_with_pinned(trimmed.to_owned(), pinned_sessions);
            seen_invoices.insert_with_pinned(trimmed.to_owned(), pinned_invoices);
            seen_revocations.insert_with_pinned(trimmed.to_owned(), pinned_revocations);
        } else if let Some(tok) = blind_index_payment_ref(blind_key, trimmed) {
            seen.insert_with_pinned(tok, pinned_events);
        }
    }
}

fn redact_secret_fields_in_order_line(blind_key: &[u8; 32], raw_line: &[u8]) -> Zeroizing<Vec<u8>> {
    let Ok(line_str) = std::str::from_utf8(raw_line) else {
        return Zeroizing::new(Vec::new());
    };
    let Ok(mut val) = serde_json::from_str::<serde_json::Value>(line_str.trim()) else {
        return Zeroizing::new(Vec::new());
    };
    if let Some(obj) = val.as_object_mut() {
        for key in ["secret_key", "secret_access_key"] {
            if let Some(v) = obj.get_mut(key) {
                zeroize_json_value(v);
                *v = serde_json::Value::String("[REDACTED]".to_string());
            }
        }
        for (key, prefix) in [
            ("event_id", None),
            ("session_id", Some("session")),
            ("invoice_id", Some("invoice")),
            ("revocation_id", Some("revocation")),
            ("payment_ref", None),
            ("target_session_id", None),
            ("target_invoice_id", None),
        ] {
            if let Some(v) = obj.get_mut(key)
                && let Some(raw_s) = v.as_str()
            {
                let blinded = match prefix {
                    Some(pfx) => blind_kind_marker(blind_key, pfx, raw_s),
                    None => blind_index_payment_ref(blind_key, raw_s),
                };
                // Fail closed: zeroize and null malformed/oversized (> 512 B) ID fields
                // rather than leaving raw unblinded strings in `.archive.jsonl` or `.failed`.
                zeroize_json_value(v);
                *v = match blinded {
                    Some(tok) => serde_json::Value::String(tok),
                    None => serde_json::Value::Null,
                };
            }
        }
    }
    let ser = serde_json::to_vec(&val).unwrap_or_default();
    zeroize_json_value(&mut val);
    Zeroizing::new(ser)
}

#[derive(Default)]
struct CompletedMarkers {
    events: HashSet<String>,
    sessions: HashSet<String>,
    invoices: HashSet<String>,
    revocations: HashSet<String>,
    blind_tokens: HashSet<String>,
}

impl CompletedMarkers {
    fn insert_event(&mut self, blind_key: &[u8; 32], evt: String) {
        if let Some(p) = blind_index_payment_ref(blind_key, &evt) {
            self.events.insert(p);
        }
    }

    fn insert_session(&mut self, blind_key: &[u8; 32], sid: String) {
        if let Some(p) = blind_kind_marker(blind_key, "session", &sid) {
            self.sessions.insert(p);
        }
    }

    fn insert_invoice(&mut self, blind_key: &[u8; 32], inv: String) {
        if let Some(p) = blind_kind_marker(blind_key, "invoice", &inv) {
            self.invoices.insert(p);
        }
    }

    fn insert_revocation(&mut self, blind_key: &[u8; 32], rev: String) {
        if let Some(p) = blind_kind_marker(blind_key, "revocation", &rev) {
            self.revocations.insert(p);
        }
    }

    fn insert_ids(
        &mut self,
        blind_key: &[u8; 32],
        evt: Option<String>,
        sid: Option<String>,
        inv: Option<String>,
        rev: Option<String>,
    ) {
        if let Some(e) = evt {
            self.insert_event(blind_key, e);
        }
        if let Some(s) = sid {
            self.insert_session(blind_key, s);
        }
        if let Some(i) = inv {
            self.insert_invoice(blind_key, i);
        }
        if let Some(r) = rev {
            self.insert_revocation(blind_key, r);
        }
    }

    fn is_order_completed(
        &self,
        blind_key: &[u8; 32],
        evt: Option<&str>,
        sid: Option<&str>,
        inv: Option<&str>,
        rev: Option<&str>,
    ) -> bool {
        let evt_hit = evt.is_some_and(|e| {
            blind_index_payment_ref(blind_key, e)
                .is_some_and(|p| self.events.contains(&p) || self.blind_tokens.contains(&p))
        });
        let sid_hit = sid.is_some_and(|s| {
            blind_kind_marker(blind_key, "session", s)
                .is_some_and(|p| self.sessions.contains(&p) || self.blind_tokens.contains(&p))
        });
        let inv_hit = inv.is_some_and(|i| {
            blind_kind_marker(blind_key, "invoice", i)
                .is_some_and(|p| self.invoices.contains(&p) || self.blind_tokens.contains(&p))
        });
        let rev_hit = rev.is_some_and(|r| {
            blind_kind_marker(blind_key, "revocation", r)
                .is_some_and(|p| self.revocations.contains(&p) || self.blind_tokens.contains(&p))
        });
        evt_hit || sid_hit || inv_hit || rev_hit
    }

    fn expand_pinned_tokens(&self) -> HashSet<String> {
        let mut out = HashSet::new();
        out.extend(self.events.iter().cloned());
        out.extend(self.sessions.iter().cloned());
        out.extend(self.invoices.iter().cloned());
        out.extend(self.revocations.iter().cloned());
        out.extend(self.blind_tokens.iter().cloned());
        out
    }
}

fn load_completed_markers_from_aux_files(orders_path: &str) -> CompletedMarkers {
    let blind_key = blind_index_key_for_path(orders_path);
    let mut done = CompletedMarkers::default();
    for candidate in [
        format!("{orders_path}.results.jsonl"),
        format!("{orders_path}.results.jsonl.1"),
        format!("{orders_path}.failed"),
        format!("{orders_path}.failed.1"),
        format!("{orders_path}.processed"),
        format!("{orders_path}.processed.1"),
    ] {
        let Ok(raw) = read_non_symlink_bytes_zeroizing(&candidate) else {
            continue;
        };
        for line_bytes in split_nonempty_byte_lines(&raw) {
            let clean = trim_nul_and_ascii_ws_bytes(line_bytes);
            if clean.is_empty() || clean.contains(&0) {
                continue;
            }
            let Ok(s) = std::str::from_utf8(clean) else {
                continue;
            };
            let trimmed = s.trim();
            if trimmed.starts_with('{') {
                if let Ok(mut v) = serde_json::from_str::<serde_json::Value>(trimmed) {
                    let (evt, sid, inv, rev) = extract_ids_from_json_val(&v);
                    zeroize_json_value(&mut v);
                    done.insert_ids(&blind_key, evt, sid, inv, rev);
                }
            } else if !trimmed.is_empty() {
                if let Some(s) = trimmed.strip_prefix("session:") {
                    done.insert_session(&blind_key, s.to_owned());
                } else if let Some(i) = trimmed.strip_prefix("invoice:") {
                    done.insert_invoice(&blind_key, i.to_owned());
                } else if let Some(r) = trimmed.strip_prefix("revocation:") {
                    done.insert_revocation(&blind_key, r.to_owned());
                } else if is_payment_ref_blind_index_token(trimmed) {
                    done.blind_tokens.insert(trimmed.to_owned());
                } else {
                    done.insert_event(&blind_key, trimmed.to_owned());
                }
            }
        }
    }
    done
}

fn build_results_tombstone_json(
    disk_val: &serde_json::Value,
    prov_at: u64,
    claimed: bool,
) -> serde_json::Value {
    let mut map = serde_json::Map::new();
    for key in [
        "event_id",
        "session_id",
        "invoice_id",
        "revocation_id",
        "order_type",
    ] {
        if let Some(s) = disk_val[key]
            .as_str()
            .map(str::trim)
            .filter(|v| !v.is_empty())
        {
            map.insert(key.to_string(), serde_json::Value::String(s.to_owned()));
        }
    }
    map.insert(
        "provisioned_at".to_string(),
        serde_json::Value::Number(prov_at.into()),
    );
    map.insert(
        "secret_key_burned".to_string(),
        serde_json::Value::Bool(true),
    );
    map.insert(
        "secret_key_claimed".to_string(),
        serde_json::Value::Bool(claimed),
    );
    if disk_val.get("revoked").and_then(serde_json::Value::as_bool) == Some(true) {
        map.insert("revoked".to_string(), serde_json::Value::Bool(true));
    }
    map.insert("tombstone".to_string(), serde_json::Value::Bool(true));
    serde_json::Value::Object(map)
}

fn compact_results_jsonl_locked(
    orders_path: &str,
    active_orders: &CompletedMarkers,
    ttl_secs: u64,
    now_secs: u64,
    policy: &QueueRetentionPolicy,
    cache: &mut ResultsCacheState,
) -> std::io::Result<bool> {
    let results_path = format!("{orders_path}.results.jsonl");
    let meta = match std::fs::symlink_metadata(&results_path) {
        Ok(m) if m.file_type().is_symlink() => {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("refusing to compact symlink at {results_path}"),
            ));
        }
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            cache.invalidate();
            return Ok(false);
        }
        Err(e) => return Err(e),
    };
    let fallback_mtime = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_secs())
        .unwrap_or(now_secs);

    let raw = read_non_symlink_bytes_zeroizing(&results_path)?;
    if raw.is_empty() {
        cache.fingerprint = Some((0, fnv1a64(b"")));
        return Ok(false);
    }

    struct ParsedRes<'a> {
        raw_clean: &'a [u8],
        modified: bool,
        val: serde_json::Value,
        dedup_key: Option<String>,
        prov_at: u64,
        has_live_secret: bool,
        has_active_lease: bool,
        claimed: bool,
        is_tombstone: bool,
        protect_full_meta: bool,
        pinned_in_orders: bool,
    }

    let raw_lines = split_nonempty_byte_lines(&raw);
    let blind_key = blind_index_key_for_path(orders_path);
    let mut dirty = !raw.ends_with(b"\n");
    let mut records: Vec<ParsedRes<'_>> = Vec::with_capacity(raw_lines.len());
    let mut claimed_by_key: HashMap<String, bool> = HashMap::new();

    for &line in &raw_lines {
        let clean = trim_nul_and_ascii_ws_bytes(line);
        let mut line_mod = clean.len() != line.len();
        if line_mod {
            dirty = true;
        }
        let Some(mut val) = (!clean.is_empty() && !clean.contains(&0))
            .then(|| std::str::from_utf8(clean).ok())
            .flatten()
            .and_then(|s| parse_results_json_line(orders_path, s))
        else {
            dirty = true;
            continue;
        };

        let (evt, sid, inv, rev) = extract_ids_from_json_val(&val);
        let dedup_key = sid
            .as_deref()
            .and_then(|s| blind_kind_marker(&blind_key, "session", s))
            .map(|norm| format!("s:{norm}"))
            .or_else(|| {
                inv.as_deref()
                    .and_then(|i| blind_kind_marker(&blind_key, "invoice", i))
                    .map(|norm| format!("i:{norm}"))
            })
            .or_else(|| {
                rev.as_deref()
                    .and_then(|r| blind_kind_marker(&blind_key, "revocation", r))
                    .map(|norm| format!("r:{norm}"))
            })
            .or_else(|| {
                evt.as_deref()
                    .and_then(|e| blind_index_payment_ref(&blind_key, e))
                    .map(|norm| format!("e:{norm}"))
            });

        let prov_at = match val
            .get("provisioned_at")
            .and_then(serde_json::Value::as_u64)
        {
            Some(ts) => ts,
            None => {
                if let Some(obj) = val.as_object_mut() {
                    obj.insert(
                        "provisioned_at".to_string(),
                        serde_json::Value::Number(fallback_mtime.into()),
                    );
                    line_mod = true;
                    dirty = true;
                }
                fallback_mtime
            }
        };
        let mut has_secret = val
            .get("secret_key")
            .and_then(serde_json::Value::as_str)
            .is_some_and(|s| !s.is_empty());
        if has_secret && now_secs.saturating_sub(prov_at) > ttl_secs {
            if let Some(obj) = val.as_object_mut() {
                scrub_secret_field_in_obj(obj, false);
            }
            has_secret = false;
            line_mod = true;
            dirty = true;
        }
        let is_revoked = val
            .get("revoked")
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(false);
        let claimed = val
            .get("secret_key_claimed")
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(false)
            || is_revoked;
        if let Some(ref dk) = dedup_key
            && claimed
        {
            claimed_by_key.insert(dk.clone(), true);
        }
        let has_active_lease = val
            .get("secret_key_claiming_at")
            .and_then(serde_json::Value::as_u64)
            .is_some_and(|ts| now_secs.saturating_sub(ts) < CLAIM_IN_FLIGHT_LEASE_SECS);
        let is_tombstone = val
            .get("tombstone")
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(false);
        let is_sub = val["order_type"]
            .as_str()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("subscription")
            .eq_ignore_ascii_case("subscription");
        let unclaimed_recoverable_sub = is_sub
            && !claimed
            && !is_revoked
            && !is_tombstone
            && now_secs.saturating_sub(prov_at) <= UNCLAIMED_SECRET_RECOVERY_WINDOW_SECS;
        let protect_full_meta = has_secret || has_active_lease || unclaimed_recoverable_sub;
        let pinned_in_orders = active_orders.is_order_completed(
            &blind_key,
            evt.as_deref(),
            sid.as_deref(),
            inv.as_deref(),
            rev.as_deref(),
        );

        records.push(ParsedRes {
            raw_clean: clean,
            modified: line_mod,
            val,
            dedup_key,
            prov_at,
            has_live_secret: has_secret,
            has_active_lease,
            claimed,
            is_tombstone,
            protect_full_meta,
            pinned_in_orders,
        });
    }

    // Collapse burned/claimed duplicate keys (retaining the latest entry per key when no earlier duplicate holds a live secret).
    let mut latest_idx_by_key: HashMap<String, usize> = HashMap::new();
    let mut key_has_live_secret: HashMap<String, bool> = HashMap::new();
    for (idx, r) in records.iter().enumerate() {
        if let Some(ref dk) = r.dedup_key {
            latest_idx_by_key.insert(dk.clone(), idx);
            if r.has_live_secret || r.has_active_lease {
                key_has_live_secret.insert(dk.clone(), true);
            }
        }
    }

    let mut drop_flags = vec![false; records.len()];
    for (idx, r) in records.iter_mut().enumerate() {
        if let Some(ref dk) = r.dedup_key {
            let any_claimed = claimed_by_key.get(dk).copied().unwrap_or(false);
            if any_claimed && !r.claimed {
                if let Some(obj) = r.val.as_object_mut() {
                    scrub_secret_field_in_obj(obj, true);
                }
                r.claimed = true;
                r.has_live_secret = false;
                r.protect_full_meta = false;
                r.modified = true;
                dirty = true;
            }
            let is_latest = latest_idx_by_key.get(dk) == Some(&idx);
            let live_on_key = key_has_live_secret.get(dk).copied().unwrap_or(false);
            if !is_latest && (!live_on_key || any_claimed) && !r.pinned_in_orders {
                drop_flags[idx] = true;
                dirty = true;
            }
        }
    }

    // Shrink aged or excess burned full-metadata records into compact deduplication tombstones.
    let mut shrinkable_full_indices: Vec<usize> = Vec::new();
    for (idx, r) in records.iter_mut().enumerate() {
        if drop_flags[idx] || r.is_tombstone || r.protect_full_meta {
            continue;
        }
        if now_secs.saturating_sub(r.prov_at) > policy.results_full_metadata_retention_secs {
            let tomb = build_results_tombstone_json(&r.val, r.prov_at, r.claimed);
            zeroize_json_value(&mut r.val);
            r.val = tomb;
            r.is_tombstone = true;
            r.modified = true;
            dirty = true;
        } else {
            shrinkable_full_indices.push(idx);
        }
    }

    if shrinkable_full_indices.len() > policy.max_full_results_records {
        let excess = shrinkable_full_indices.len() - policy.max_full_results_records;
        for &idx in shrinkable_full_indices.iter().take(excess) {
            let r = &mut records[idx];
            let tomb = build_results_tombstone_json(&r.val, r.prov_at, r.claimed);
            zeroize_json_value(&mut r.val);
            r.val = tomb;
            r.is_tombstone = true;
            r.modified = true;
            dirty = true;
        }
    }

    // Bound total tombstones in `results.jsonl` while preserving all tombstones still referenced by active `orders.jsonl`.
    let total_tombstones = records
        .iter()
        .enumerate()
        .filter(|&(i, r)| !drop_flags[i] && r.is_tombstone)
        .count();
    if total_tombstones > policy.max_results_tombstones {
        let mut to_evict = total_tombstones - policy.max_results_tombstones;
        for (idx, r) in records.iter().enumerate() {
            if to_evict == 0 {
                break;
            }
            if !drop_flags[idx] && r.is_tombstone && !r.pinned_in_orders {
                drop_flags[idx] = true;
                dirty = true;
                to_evict -= 1;
            }
        }
    }

    if !dirty {
        for r in &mut records {
            zeroize_json_value(&mut r.val);
        }
        return Ok(false);
    }

    let mut out_bytes = Zeroizing::new(Vec::with_capacity(raw.len()));
    for (idx, mut r) in records.into_iter().enumerate() {
        if drop_flags[idx] {
            zeroize_json_value(&mut r.val);
            continue;
        }
        if r.modified {
            if let Some(ser) = serialize_results_json_line(orders_path, &r.val) {
                out_bytes.extend_from_slice(ser.as_bytes());
                out_bytes.push(b'\n');
            }
        } else {
            out_bytes.extend_from_slice(r.raw_clean);
            out_bytes.push(b'\n');
        }
        zeroize_json_value(&mut r.val);
    }

    write_mode_0600_atomic(&results_path, &out_bytes)?;
    *cache = build_cache_from_clean_bytes(orders_path, &out_bytes, fallback_mtime);
    Ok(true)
}

fn compact_processed_and_failed_locked(
    orders_path: &str,
    done_before_compaction: &CompletedMarkers,
    active_orders: &CompletedMarkers,
    policy: &QueueRetentionPolicy,
) -> std::io::Result<()> {
    let blind_key = blind_index_key_for_path(orders_path);
    // 1. Compact `<orders_path>.processed` if line count exceeds `policy.max_processed_lines`
    let processed_path = format!("{orders_path}.processed");
    if let Ok(raw) = read_non_symlink_bytes_zeroizing(&processed_path) {
        let lines = split_nonempty_byte_lines(&raw);
        if lines.len() > policy.max_processed_lines {
            let mut unique_rev: Vec<String> = Vec::new();
            let mut seen_ids: HashSet<String> = HashSet::new();
            for line_bytes in lines.into_iter().rev() {
                let clean = trim_nul_and_ascii_ws_bytes(line_bytes);
                if !clean.is_empty()
                    && !clean.contains(&0)
                    && let Ok(s) = std::str::from_utf8(clean)
                {
                    let id = s.trim();
                    if !id.is_empty() && seen_ids.insert(id.to_owned()) {
                        unique_rev.push(id.to_owned());
                    }
                }
            }
            unique_rev.reverse();
            let pinned_tokens = active_orders.expand_pinned_tokens();
            let keep_tail_start = unique_rev.len().saturating_sub(policy.keep_processed_lines);
            let mut out = Vec::new();
            for (idx, id) in unique_rev.iter().enumerate() {
                if idx >= keep_tail_start || pinned_tokens.contains(id) {
                    out.extend_from_slice(id.as_bytes());
                    out.push(b'\n');
                }
            }
            write_mode_0600_atomic(&processed_path, &out)?;
        }
    }

    // 2. Compact/rotate `<orders_path>.failed` -> `<orders_path>.failed.1` if line count exceeds `policy.max_failed_lines`
    let failed_path = format!("{orders_path}.failed");
    if let Ok(raw) = read_non_symlink_bytes_zeroizing(&failed_path) {
        let lines = split_nonempty_byte_lines(&raw);
        if lines.len() > policy.max_failed_lines {
            struct FailEntry {
                raw_redacted: Zeroizing<Vec<u8>>,
                pinned: bool,
                dedup_key: Option<String>,
            }
            let mut parsed: Vec<FailEntry> = Vec::with_capacity(lines.len());
            let mut last_idx_by_key: HashMap<String, usize> = HashMap::new();
            for line_bytes in lines {
                let clean = trim_nul_and_ascii_ws_bytes(line_bytes);
                if clean.is_empty() || clean.contains(&0) {
                    continue;
                }
                let Ok(s) = std::str::from_utf8(clean) else {
                    continue;
                };
                let Ok(mut v) = serde_json::from_str::<serde_json::Value>(s) else {
                    continue;
                };
                let (evt, sid, inv, rev) = extract_ids_from_json_val(&v);
                zeroize_json_value(&mut v);
                let pinned = active_orders.is_order_completed(
                    &blind_key,
                    evt.as_deref(),
                    sid.as_deref(),
                    inv.as_deref(),
                    rev.as_deref(),
                );
                let dk = sid
                    .as_deref()
                    .and_then(|x| blind_kind_marker(&blind_key, "session", x))
                    .map(|norm| format!("s:{norm}"))
                    .or_else(|| {
                        rev.as_deref()
                            .and_then(|x| blind_kind_marker(&blind_key, "revocation", x))
                            .map(|norm| format!("r:{norm}"))
                    })
                    .or_else(|| {
                        evt.as_deref()
                            .and_then(|x| blind_index_payment_ref(&blind_key, x))
                            .map(|norm| format!("e:{norm}"))
                    });
                let idx = parsed.len();
                if let Some(ref k) = dk {
                    last_idx_by_key.insert(k.clone(), idx);
                }
                parsed.push(FailEntry {
                    raw_redacted: redact_secret_fields_in_order_line(&blind_key, clean),
                    pinned,
                    dedup_key: dk,
                });
            }

            let deduped: Vec<FailEntry> = parsed
                .into_iter()
                .enumerate()
                .filter(|(idx, e)| {
                    e.dedup_key
                        .as_ref()
                        .is_none_or(|k| last_idx_by_key.get(k) == Some(idx))
                })
                .map(|(_, e)| e)
                .collect();

            let keep_start = deduped.len().saturating_sub(policy.keep_failed_lines);
            let mut kept_buf = Zeroizing::new(Vec::new());
            let mut rotated_buf = Zeroizing::new(Vec::new());
            for (idx, e) in deduped.into_iter().enumerate() {
                if e.raw_redacted.is_empty() {
                    continue;
                }
                if idx >= keep_start || e.pinned {
                    kept_buf.extend_from_slice(&e.raw_redacted);
                    kept_buf.push(b'\n');
                } else {
                    rotated_buf.extend_from_slice(&e.raw_redacted);
                    rotated_buf.push(b'\n');
                }
            }
            if !rotated_buf.is_empty() {
                let fail_bak = format!("{failed_path}.1");
                let fail_bak2 = format!("{failed_path}.2");
                let _ = append_bounded_rotated_mode_0600(
                    &fail_bak,
                    &fail_bak2,
                    &rotated_buf,
                    policy.max_orders_archive_bytes as u64,
                );
                let _ = best_effort_wipe_and_unlink_file(Path::new(&fail_bak2));
            }
            write_mode_0600_atomic(&failed_path, &kept_buf)?;
        }
    }

    // 3. Compact `<orders_path>.awaiting.jsonl` (deduplicate per session_id, prune settled/aged, cap count)
    compact_awaiting_jsonl_locked(
        orders_path,
        Some(done_before_compaction),
        Some(active_orders),
        current_unix_secs(),
        policy,
    )?;
    Ok(())
}

const MAX_AWAITING_REFUND_TOMBSTONES: usize = 1_024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AwaitingEntryTier {
    /// Transient `"awaiting_payment"` / `"failed"` markers.
    Ephemeral,
    /// Unpaid `"secretless_topup"` / `"secretless_renewal"` markers (never share capacity with refund tombstones).
    Secretless,
    /// Anti-clawback `"refunded_eea_excluded"` / `"refunded_prepaid_cap_exceeded"` tombstones
    /// isolated into their own dedicated bounded slice (up to `MAX_AWAITING_REFUND_TOMBSTONES`).
    RefundTombstone,
}

fn classify_awaiting_tier(status: &str) -> AwaitingEntryTier {
    if is_protected_refund_tombstone_status(status) {
        AwaitingEntryTier::RefundTombstone
    } else if matches!(status, "secretless_topup" | "secretless_renewal") {
        AwaitingEntryTier::Secretless
    } else {
        AwaitingEntryTier::Ephemeral
    }
}

fn bounded_awaiting_slices<'a>(
    entries: &[(AwaitingEntryTier, &'a [u8])],
    max_non_tombstone_cap: usize,
    max_tombstone_cap: usize,
) -> (Vec<&'a [u8]>, bool) {
    let mut tombstone_count = 0usize;
    let mut secretless_count = 0usize;
    let mut ephemeral_count = 0usize;
    for &(tier, _) in entries {
        match tier {
            AwaitingEntryTier::RefundTombstone => tombstone_count += 1,
            AwaitingEntryTier::Secretless => secretless_count += 1,
            AwaitingEntryTier::Ephemeral => ephemeral_count += 1,
        }
    }
    let non_tombstone_count = secretless_count + ephemeral_count;
    let mut drop_tombstone = tombstone_count.saturating_sub(max_tombstone_cap);
    let mut drop_ephemeral = non_tombstone_count
        .saturating_sub(max_non_tombstone_cap)
        .min(ephemeral_count);
    let mut drop_secretless = non_tombstone_count
        .saturating_sub(max_non_tombstone_cap)
        .saturating_sub(drop_ephemeral);

    let trimmed = drop_tombstone > 0 || drop_ephemeral > 0 || drop_secretless > 0;
    if !trimmed {
        return (entries.iter().map(|(_, s)| *s).collect(), false);
    }
    let mut out = Vec::with_capacity(
        entries
            .len()
            .saturating_sub(drop_tombstone + drop_ephemeral + drop_secretless),
    );
    for &(tier, slice) in entries {
        match tier {
            AwaitingEntryTier::RefundTombstone if drop_tombstone > 0 => {
                drop_tombstone -= 1;
                continue;
            }
            AwaitingEntryTier::Ephemeral if drop_ephemeral > 0 => {
                drop_ephemeral -= 1;
                continue;
            }
            AwaitingEntryTier::Secretless if drop_secretless > 0 => {
                drop_secretless -= 1;
                continue;
            }
            _ => out.push(slice),
        }
    }
    (out, true)
}

fn compact_awaiting_jsonl_locked(
    orders_path: &str,
    prior_done: Option<&CompletedMarkers>,
    settled_or_active: Option<&CompletedMarkers>,
    now_secs: u64,
    policy: &QueueRetentionPolicy,
) -> std::io::Result<bool> {
    let awaiting_path = format!("{orders_path}.awaiting.jsonl");
    match std::fs::symlink_metadata(&awaiting_path) {
        Ok(m) if m.file_type().is_symlink() => {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("refusing to compact symlink at {awaiting_path}"),
            ));
        }
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(e),
    }

    let raw = read_non_symlink_bytes_zeroizing(&awaiting_path)?;
    if raw.is_empty() {
        return Ok(false);
    }
    let done = load_completed_markers_from_aux_files(orders_path);
    let blind_key = blind_index_key_for_path(orders_path);
    let lines = split_nonempty_byte_lines(&raw);
    let enforce_age_ttl = lines.len() > policy.max_awaiting_entries;
    let mut dirty = !raw.ends_with(b"\n");

    struct AwaitRec<'a> {
        sid: String,
        tier: AwaitingEntryTier,
        raw_clean: &'a [u8],
    }
    let mut entries: Vec<AwaitRec<'_>> = Vec::with_capacity(lines.len());
    let mut latest_by_sid: HashMap<(String, bool), usize> = HashMap::new();

    for line_bytes in lines {
        let clean = trim_nul_and_ascii_ws_bytes(line_bytes);
        if clean.is_empty() || clean.contains(&0) {
            dirty = true;
        }
        let Some((sid, updated_at, tier)) = (!clean.is_empty() && !clean.contains(&0))
            .then(|| std::str::from_utf8(clean).ok())
            .flatten()
            .and_then(|s| serde_json::from_str::<serde_json::Value>(s).ok())
            .and_then(|mut v| {
                let sid_opt = v["session_id"]
                    .as_str()
                    .map(str::trim)
                    .filter(|x| is_payment_ref_blind_index_token(x))
                    .map(ToOwned::to_owned);
                let ts = v["updated_at"].as_u64().unwrap_or(0);
                let tier = classify_awaiting_tier(v["status"].as_str().unwrap_or(""));
                zeroize_json_value(&mut v);
                sid_opt.map(|sid| (sid, ts, tier))
            })
        else {
            dirty = true;
            continue;
        };

        let is_secretless_topup = tier == AwaitingEntryTier::Secretless;
        let is_protected = tier != AwaitingEntryTier::Ephemeral;
        let is_settled = !is_protected
            && (done.is_order_completed(&blind_key, None, Some(&sid), None, None)
                || prior_done.is_some_and(|m| {
                    m.is_order_completed(&blind_key, None, Some(&sid), None, None)
                })
                || settled_or_active.is_some_and(|m| {
                    m.is_order_completed(&blind_key, None, Some(&sid), None, None)
                }));
        let is_expired_age = tier != AwaitingEntryTier::RefundTombstone
            && enforce_age_ttl
            && updated_at > 0
            && now_secs.saturating_sub(updated_at) > policy.awaiting_retention_secs;
        if is_settled || is_expired_age {
            dirty = true;
            // Remove any earlier occurrence for this settled/expired `(sid, kind)` too!
            if let Some(prev_idx) = latest_by_sid.remove(&(sid, is_secretless_topup)) {
                entries[prev_idx].sid.clear();
            }
            continue;
        }

        let idx = entries.len();
        if let Some(prev_idx) = latest_by_sid.insert((sid.clone(), is_secretless_topup), idx) {
            entries[prev_idx].sid.clear();
            dirty = true;
        }
        entries.push(AwaitRec {
            sid,
            tier,
            raw_clean: clean,
        });
    }

    let kept: Vec<(AwaitingEntryTier, &[u8])> = entries
        .iter()
        .filter(|e| !e.sid.is_empty())
        .map(|e| (e.tier, e.raw_clean))
        .collect();
    let (bounded, trimmed) = bounded_awaiting_slices(
        &kept,
        policy.max_awaiting_entries,
        MAX_AWAITING_REFUND_TOMBSTONES,
    );
    if trimmed {
        dirty = true;
    }
    if !dirty {
        return Ok(false);
    }

    let mut out = Zeroizing::new(Vec::new());
    for slice in bounded {
        out.extend_from_slice(slice);
        out.push(b'\n');
    }
    write_mode_0600_atomic(&awaiting_path, &out)?;
    Ok(true)
}

struct CompactedOrdersOutcome {
    reopened_file: Option<(std::fs::File, u64, FileIdentity)>,
    pending_pins: CompletedMarkers,
}

fn open_orders_append_file(
    orders_path: &str,
    existed_before: bool,
) -> Result<(std::fs::File, u64, FileIdentity), String> {
    let mut opts = std::fs::OpenOptions::new();
    opts.create(true).write(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    let f = opts
        .open(orders_path)
        .map_err(|e| format!("cannot open orders file {orders_path}: {e}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        f.set_permissions(std::fs::Permissions::from_mode(0o600))
            .map_err(|e| format!("cannot set 0600 permissions on {orders_path}: {e}"))?;
    }
    if !existed_before {
        f.sync_all()
            .map_err(|e| format!("cannot fsync newly created {orders_path}: {e}"))?;
        sync_parent_dir(orders_path)
            .map_err(|e| format!("cannot fsync parent directory for {orders_path}: {e}"))?;
    }
    let meta = f
        .metadata()
        .map_err(|e| format!("cannot read metadata for {orders_path}: {e}"))?;
    Ok((f, meta.len(), FileIdentity::from_metadata(&meta)))
}

fn reopen_orders_if_replaced(
    orders_path: &str,
    current_id: FileIdentity,
) -> std::io::Result<Option<(std::fs::File, u64, FileIdentity)>> {
    let existed_before = match std::fs::symlink_metadata(orders_path) {
        Ok(m) if m.file_type().is_symlink() => {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("refusing to write to symlinked orders file {orders_path}"),
            ));
        }
        Ok(m) => {
            if FileIdentity::from_metadata(&m) == current_id {
                return Ok(None);
            }
            true
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
        Err(e) => return Err(e),
    };
    if existed_before {
        repair_append_jsonl_file(orders_path, true)?;
    } else {
        ensure_parent_dirs_synced(orders_path)?;
    }
    let (f, len, fid) =
        open_orders_append_file(orders_path, existed_before).map_err(std::io::Error::other)?;
    Ok(Some((f, len, fid)))
}

/// Compacts `orders.jsonl` (never dropping unprocessed/pending orders, archiving evicted completed
/// orders into bounded `<orders_path>.archive.jsonl` / `.archive.1.jsonl`), followed by compacting
/// `.results.jsonl`, `.processed`, `.failed`, and `.awaiting.jsonl` while preserving every marker
/// still referenced by active `orders.jsonl`.
fn compact_all_queue_files_blocking(
    orders_path: &str,
    policy: &QueueRetentionPolicy,
    force_check: bool,
) -> Result<CompactedOrdersOutcome, String> {
    with_results_file_lock(orders_path, |cache| {
        let done = load_completed_markers_from_aux_files(orders_path);
        let blind_key = blind_index_key_for_path(orders_path);
        let mut active_markers = CompletedMarkers::default();
        let mut pending_pins = CompletedMarkers::default();
        let mut orders_rewritten = false;

        if let Ok(raw) = read_non_symlink_bytes_zeroizing(orders_path) {
            let lines = split_nonempty_byte_lines(&raw);
            let _ = force_check;
            if !lines.is_empty() {
                struct OrderEntry {
                    clean_bytes: Vec<u8>,
                    evt: Option<String>,
                    sid: Option<String>,
                    inv: Option<String>,
                    rev: Option<String>,
                    completed: bool,
                }
                let mut parsed: Vec<OrderEntry> = Vec::with_capacity(lines.len());
                let mut completed_positions: Vec<usize> = Vec::new();
                for line_bytes in lines {
                    let clean = trim_nul_and_ascii_ws_bytes(line_bytes);
                    if clean.is_empty() || clean.contains(&0) {
                        continue;
                    }
                    let Ok(s) = std::str::from_utf8(clean) else {
                        continue;
                    };
                    let Ok(mut v) = serde_json::from_str::<serde_json::Value>(s) else {
                        continue;
                    };
                    let (evt, sid, inv, rev) = extract_ids_from_json_val(&v);
                    zeroize_json_value(&mut v);
                    let is_comp = done.is_order_completed(
                        &blind_key,
                        evt.as_deref(),
                        sid.as_deref(),
                        inv.as_deref(),
                        rev.as_deref(),
                    );
                    let pos = parsed.len();
                    if is_comp {
                        completed_positions.push(pos);
                    }
                    parsed.push(OrderEntry {
                        clean_bytes: clean.to_vec(),
                        evt,
                        sid,
                        inv,
                        rev,
                        completed: is_comp,
                    });
                }

                let evict_completed_count =
                    if completed_positions.len() > policy.max_completed_orders_in_queue {
                        completed_positions
                            .len()
                            .saturating_sub(policy.keep_completed_orders_in_queue)
                    } else {
                        0
                    };

                let mut evict_set: HashSet<usize> = HashSet::with_capacity(evict_completed_count);
                for &pos in completed_positions.iter().take(evict_completed_count) {
                    evict_set.insert(pos);
                }

                if !evict_set.is_empty() {
                    let mut kept_buf = Zeroizing::new(Vec::new());
                    let mut archive_buf = Zeroizing::new(Vec::new());
                    for (pos, entry) in parsed.into_iter().enumerate() {
                        if evict_set.contains(&pos) {
                            let red =
                                redact_secret_fields_in_order_line(&blind_key, &entry.clean_bytes);
                            if !red.is_empty() {
                                archive_buf.extend_from_slice(&red);
                                archive_buf.push(b'\n');
                            }
                        } else {
                            if !entry.completed {
                                pending_pins.insert_ids(
                                    &blind_key,
                                    entry.evt.clone(),
                                    entry.sid.clone(),
                                    entry.inv.clone(),
                                    entry.rev.clone(),
                                );
                            }
                            active_markers
                                .insert_ids(&blind_key, entry.evt, entry.sid, entry.inv, entry.rev);
                            kept_buf.extend_from_slice(&entry.clean_bytes);
                            kept_buf.push(b'\n');
                        }
                    }
                    if !archive_buf.is_empty() {
                        let arch_primary = format!("{orders_path}.archive.jsonl");
                        let arch_backup = format!("{orders_path}.archive.1.jsonl");
                        append_bounded_rotated_mode_0600(
                            &arch_primary,
                            &arch_backup,
                            &archive_buf,
                            policy.max_orders_archive_bytes as u64,
                        )?;
                    }
                    write_mode_0600_atomic(orders_path, &kept_buf)?;
                    orders_rewritten = true;
                } else {
                    for entry in parsed {
                        if !entry.completed {
                            pending_pins.insert_ids(
                                &blind_key,
                                entry.evt.clone(),
                                entry.sid.clone(),
                                entry.inv.clone(),
                                entry.rev.clone(),
                            );
                        }
                        active_markers
                            .insert_ids(&blind_key, entry.evt, entry.sid, entry.inv, entry.rev);
                    }
                }
            }
        }

        let ttl_secs = resolve_secret_key_ttl_secs();
        let now_secs = current_unix_secs();
        compact_results_jsonl_locked(
            orders_path,
            &active_markers,
            ttl_secs,
            now_secs,
            policy,
            cache,
        )?;
        compact_processed_and_failed_locked(orders_path, &done, &active_markers, policy)?;

        let reopened_file = if orders_rewritten {
            let (f, len, fid) =
                open_orders_append_file(orders_path, true).map_err(std::io::Error::other)?;
            Some((f, len, fid))
        } else {
            None
        };

        Ok(CompactedOrdersOutcome {
            reopened_file,
            pending_pins,
        })
    })
    .map_err(|e| format!("queue compaction failed for {orders_path}: {e}"))
}

impl OrderQueue {
    /// Opens (creating with mode `0600` if needed) the orders file using default retention bounds,
    /// repairs any crash-truncated EOF partial lines or orphaned `.tmp.*` snapshots, `fsync`s newly
    /// created files and parent directories, and starts or reuses the single writer task for `path`.
    pub async fn spawn(path: &str) -> Result<Self, String> {
        Self::spawn_with_policy(path, QueueRetentionPolicy::default()).await
    }

    /// Opens or reuses the single writer task for `path` with explicit blind-index key and default
    /// retention policy.
    pub async fn spawn_with_blind_key(path: &str, blind_key: [u8; 32]) -> Result<Self, String> {
        Self::spawn_with_policy_and_blind_key(path, QueueRetentionPolicy::default(), blind_key)
            .await
    }

    /// Opens or reuses the single writer task for `path` with explicit retention & compaction bounds.
    pub async fn spawn_with_policy(
        path: &str,
        policy: QueueRetentionPolicy,
    ) -> Result<Self, String> {
        let res = inspect_blind_index_key_env();
        if let Some(err) = res.explicit_error {
            return Err(err);
        }
        let blind_key = res
            .key
            .unwrap_or_else(|| Zeroizing::new(default_blind_index_key()));
        Self::spawn_with_policy_and_blind_key(path, policy, *blind_key).await
    }

    /// Opens or reuses the single writer task for `path` with explicit retention policy and
    /// blind-index key.
    pub async fn spawn_with_policy_and_blind_key(
        path: &str,
        policy: QueueRetentionPolicy,
        blind_key: [u8; 32],
    ) -> Result<Self, String> {
        let path_owned = path.to_owned();
        let path_for_setup = path_owned.clone();
        let key = tokio::task::spawn_blocking(move || -> Result<PathBuf, String> {
            if std::fs::symlink_metadata(&path_for_setup).is_ok_and(|m| m.file_type().is_symlink())
            {
                return Err(format!(
                    "refusing to open symlinked orders file {path_for_setup}"
                ));
            }
            ensure_parent_dirs_synced(&path_for_setup)
                .map_err(|e| format!("cannot create parent directory for {path_for_setup}: {e}"))?;
            Ok(canonical_queue_key(&path_for_setup))
        })
        .await
        .map_err(|e| format!("directory setup task panicked for {path}: {e}"))??;

        let init_lock = spawn_lock_for_key(&key);
        let _init_guard = init_lock.lock().await;
        set_policy_for_key(&key, policy);
        let blind_key_arc = Arc::new(Zeroizing::new(blind_key));
        set_blind_index_key_for_canonical_key(&key, Arc::clone(&blind_key_arc));

        {
            let mut map = ACTIVE_QUEUES
                .get_or_init(|| Mutex::new(HashMap::new()))
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            map.retain(|_, w| w.strong_count() > 0);
            if let Some(weak) = map.get(&key)
                && let Some(existing) = weak.upgrade()
                && !existing.is_closed()
            {
                return Ok(Self { tx: existing });
            }
        }

        let path_for_open = path_owned.clone();
        let (
            std_file,
            initial_len,
            initial_fid,
            mut seen,
            mut seen_sessions,
            mut seen_invoices,
            mut seen_revocations,
            mut pending_pins,
        ) = tokio::task::spawn_blocking(move || -> Result<_, String> {
            if std::fs::symlink_metadata(&path_for_open).is_ok_and(|m| m.file_type().is_symlink()) {
                return Err(format!(
                    "refusing to open symlinked orders file {path_for_open}"
                ));
            }

            if let Some(base_name) = Path::new(&path_for_open)
                .file_name()
                .and_then(|n| n.to_str())
            {
                let prefixes = [
                    format!("{base_name}.tmp."),
                    format!("{base_name}.corrupt.tmp."),
                ];
                let _ =
                    wipe_and_remove_orphan_tmp_files(parent_dir_or_dot(&path_for_open), &prefixes);
            }

            let results_candidate = format!("{path_for_open}.results.jsonl");
            let awaiting_candidate = format!("{path_for_open}.awaiting.jsonl");
            if let Err(e) = with_results_file_lock(&path_for_open, |cache| {
                sweep_results_and_awaiting_orphan_tmps_locked(&path_for_open, true);
                repair_results_jsonl_locked(&path_for_open, &results_candidate, cache)?;
                repair_append_jsonl_file(&awaiting_candidate, false)?;
                Ok(())
            }) {
                tracing::warn!("startup auxiliary state repair warning for {path_for_open}: {e}");
            }

            let existed_before = match std::fs::symlink_metadata(&path_for_open) {
                Ok(m) if m.file_type().is_symlink() => {
                    return Err(format!(
                        "refusing to open symlinked orders file {path_for_open}"
                    ));
                }
                Ok(_) => true,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
                Err(e) => {
                    return Err(format!("cannot stat orders file {path_for_open}: {e}"));
                }
            };

            if existed_before {
                repair_append_jsonl_file(&path_for_open, true)
                    .map_err(|e| format!("cannot repair orders file {path_for_open}: {e}"))?;
            }

            let mut pending_pins = CompletedMarkers::default();
            if existed_before {
                match compact_all_queue_files_blocking(&path_for_open, &policy, false) {
                    Ok(outcome) => {
                        pending_pins = outcome.pending_pins;
                    }
                    Err(e) => {
                        tracing::warn!("startup compaction warning for {path_for_open}: {e}");
                    }
                }
            }

            let init_blind_key = blind_index_key_for_path(&path_for_open);
            let mut seen = BoundedDedupSet::new(policy.max_seen_ids);
            let mut seen_sessions = BoundedDedupSet::new(policy.max_seen_ids);
            let mut seen_invoices = BoundedDedupSet::new(policy.max_seen_ids);
            let mut seen_revocations = BoundedDedupSet::new(policy.max_seen_ids);

            // Hydrate auxiliary files first, then active `orders.jsonl` last so active/recent orders
            // sit at the newest end of the bounded FIFO ring (with pending orders pinned).
            for candidate in [
                format!("{path_for_open}.archive.1.jsonl"),
                format!("{path_for_open}.archive.jsonl"),
                format!("{path_for_open}.processed.1"),
                format!("{path_for_open}.processed"),
                format!("{results_candidate}.1"),
                results_candidate,
                format!("{path_for_open}.failed.1"),
                format!("{path_for_open}.failed"),
                format!("{path_for_open}.done"),
                format!("{path_for_open}.1"),
                path_for_open.clone(),
            ] {
                if let Ok(raw) = read_non_symlink_bytes_zeroizing(&candidate) {
                    let lines = split_nonempty_byte_lines(&raw);
                    let start = lines
                        .len()
                        .saturating_sub(policy.max_seen_ids.saturating_mul(2));
                    for line_bytes in &lines[start..] {
                        let clean = trim_nul_and_ascii_ws_bytes(line_bytes);
                        if !clean.contains(&0)
                            && let Ok(line_str) = std::str::from_utf8(clean)
                        {
                            record_seen_markers_from_json_line(
                                &init_blind_key,
                                line_str,
                                &mut seen,
                                &mut seen_sessions,
                                &mut seen_invoices,
                                &mut seen_revocations,
                                Some(&pending_pins.events),
                                Some(&pending_pins.sessions),
                                Some(&pending_pins.invoices),
                                Some(&pending_pins.revocations),
                            );
                        }
                    }
                }
            }

            let (f, len, fid) = open_orders_append_file(&path_for_open, existed_before)?;
            Ok((
                f,
                len,
                fid,
                seen,
                seen_sessions,
                seen_invoices,
                seen_revocations,
                pending_pins,
            ))
        })
        .await
        .map_err(|e| format!("orders queue startup task panicked for {path}: {e}"))??;

        let mut file = tokio::fs::File::from_std(std_file);

        let mut map = ACTIVE_QUEUES
            .get_or_init(|| Mutex::new(HashMap::new()))
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        map.retain(|_, w| w.strong_count() > 0);
        if let Some(weak) = map.get(&key)
            && let Some(existing) = weak.upgrade()
            && !existing.is_closed()
        {
            return Ok(Self { tx: existing });
        }

        let (tx_raw, mut rx) = mpsc::channel::<Job>(256);
        let tx = Arc::new(tx_raw);
        map.insert(key, Arc::downgrade(&tx));
        drop(map);

        let writer_orders_path = path_owned;
        let writer_blind_key = blind_key_arc;
        tokio::spawn(async move {
            let mut last_synced_len: u64 = initial_len;
            let mut current_fid: FileIdentity = initial_fid;
            let mut needs_tail_repair = false;
            let mut appends_since_compact_check: usize = 0;
            let compact_check_interval = (policy.max_completed_orders_in_queue / 2).max(1);

            while let Some(job) = rx.recv().await {
                match job {
                    Job::Append {
                        event_id,
                        session_id,
                        invoice_id,
                        revocation_id,
                        mut line,
                        reply,
                    } => {
                        if !line.ends_with('\n') {
                            line.push('\n');
                        }
                        let evt_tok = blind_index_payment_ref(&writer_blind_key, &event_id);
                        let sid_tok = session_id
                            .as_deref()
                            .and_then(|sid| blind_kind_marker(&writer_blind_key, "session", sid));
                        let inv_tok = invoice_id
                            .as_deref()
                            .and_then(|inv| blind_kind_marker(&writer_blind_key, "invoice", inv));
                        let rev_tok = revocation_id.as_deref().and_then(|rev| {
                            blind_kind_marker(&writer_blind_key, "revocation", rev)
                        });
                        let already_seen = evt_tok.as_deref().is_some_and(|p| seen.contains(p))
                            || sid_tok
                                .as_deref()
                                .is_some_and(|p| seen_sessions.contains(p))
                            || inv_tok
                                .as_deref()
                                .is_some_and(|p| seen_invoices.contains(p))
                            || rev_tok
                                .as_deref()
                                .is_some_and(|p| seen_revocations.contains(p));
                        let mut should_check_compact = false;
                        let result = if already_seen {
                            Ok(())
                        } else {
                            let p_reopen = writer_orders_path.clone();
                            match run_queue_blocking_io(&writer_orders_path, move || {
                                reopen_orders_if_replaced(&p_reopen, current_fid)
                            })
                            .await
                            {
                                Ok(Some((new_f, new_len, new_fid))) => {
                                    file = tokio::fs::File::from_std(new_f);
                                    last_synced_len = new_len;
                                    current_fid = new_fid;
                                    needs_tail_repair = false;
                                }
                                Ok(None) => {}
                                Err(e) => {
                                    let _ = reply.send(Err(format!(
                                        "failed to verify/reopen orders file: {e}"
                                    )));
                                    continue;
                                }
                            }
                            if needs_tail_repair {
                                match file.set_len(last_synced_len).await {
                                    Ok(()) => {
                                        if let Err(e) = file.sync_all().await {
                                            let _ = reply.send(Err(format!(
                                                "failed to sync repaired orders tail: {e}"
                                            )));
                                            continue;
                                        }
                                        needs_tail_repair = false;
                                    }
                                    Err(e) => {
                                        let _ = reply.send(Err(format!(
                                            "refusing to append after unrecovered partial write: {e}"
                                        )));
                                        continue;
                                    }
                                }
                            }

                            match file.write_all(line.as_bytes()).await {
                                Ok(()) => match file.sync_data().await {
                                    Ok(()) => {
                                        last_synced_len += line.len() as u64;
                                        if let Some(tok) = evt_tok {
                                            pending_pins.events.insert(tok.clone());
                                            seen.insert_with_pinned(
                                                tok,
                                                Some(&pending_pins.events),
                                            );
                                        }
                                        if let Some(tok) = sid_tok {
                                            pending_pins.sessions.insert(tok.clone());
                                            seen_sessions.insert_with_pinned(
                                                tok,
                                                Some(&pending_pins.sessions),
                                            );
                                        }
                                        if let Some(tok) = inv_tok {
                                            pending_pins.invoices.insert(tok.clone());
                                            seen_invoices.insert_with_pinned(
                                                tok,
                                                Some(&pending_pins.invoices),
                                            );
                                        }
                                        if let Some(tok) = rev_tok {
                                            pending_pins.revocations.insert(tok.clone());
                                            seen_revocations.insert_with_pinned(
                                                tok,
                                                Some(&pending_pins.revocations),
                                            );
                                        }
                                        appends_since_compact_check += 1;
                                        if appends_since_compact_check >= compact_check_interval {
                                            appends_since_compact_check = 0;
                                            should_check_compact = true;
                                        }
                                        Ok(())
                                    }
                                    Err(sync_err) => {
                                        if let Ok(m) = file.metadata().await
                                            && m.len() == last_synced_len + line.len() as u64
                                        {
                                            last_synced_len = m.len();
                                        } else {
                                            needs_tail_repair = true;
                                        }
                                        Err(sync_err.to_string())
                                    }
                                },
                                Err(write_err) => {
                                    if file.set_len(last_synced_len).await.is_ok() {
                                        let _ = file.sync_all().await;
                                    } else {
                                        needs_tail_repair = true;
                                    }
                                    Err(write_err.to_string())
                                }
                            }
                        };
                        let _ = reply.send(result);

                        if should_check_compact && !needs_tail_repair {
                            let _ = file.sync_all().await;
                            let p = writer_orders_path.clone();
                            if let Ok(outcome) =
                                run_queue_blocking_io(&writer_orders_path, move || {
                                    compact_all_queue_files_blocking(&p, &policy, true)
                                        .map_err(std::io::Error::other)
                                })
                                .await
                            {
                                pending_pins = outcome.pending_pins;
                                if let Some((new_f, new_len, new_fid)) = outcome.reopened_file {
                                    file = tokio::fs::File::from_std(new_f);
                                    last_synced_len = new_len;
                                    current_fid = new_fid;
                                }
                            }
                        }
                    }
                    Job::Compact { reply } => {
                        if needs_tail_repair {
                            let _ = reply.send(Err(
                                "cannot compact while orders.jsonl tail repair is pending".into(),
                            ));
                            continue;
                        }
                        if let Err(e) = file.sync_all().await {
                            let _ = reply.send(Err(format!(
                                "failed to flush orders.jsonl before compaction: {e}"
                            )));
                            continue;
                        }
                        let p = writer_orders_path.clone();
                        let res = match run_queue_blocking_io(&writer_orders_path, move || {
                            compact_all_queue_files_blocking(&p, &policy, true)
                                .map_err(std::io::Error::other)
                        })
                        .await
                        {
                            Ok(outcome) => {
                                pending_pins = outcome.pending_pins;
                                if let Some((new_f, new_len, new_fid)) = outcome.reopened_file {
                                    file = tokio::fs::File::from_std(new_f);
                                    last_synced_len = new_len;
                                    current_fid = new_fid;
                                }
                                Ok(())
                            }
                            Err(e) => Err(e.to_string()),
                        };
                        let _ = reply.send(res);
                    }
                    Job::Flush { reply } => {
                        let _ = file.sync_all().await;
                        let _ = reply.send(());
                    }
                }
            }
        });

        Ok(Self { tx })
    }

    /// Queues one order. Returns once it is durably on disk (or an error, in
    /// which case the webhook should fail so Stripe retries).
    pub async fn append(&self, event_id: String, record: &serde_json::Value) -> Result<(), String> {
        let (reply, rx) = oneshot::channel();
        let session_id = record["session_id"]
            .as_str()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned);
        let invoice_id = record["invoice_id"]
            .as_str()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned);
        let revocation_id = record["revocation_id"]
            .as_str()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned);
        let line = format!("{record}\n");
        self.tx
            .send(Job::Append {
                event_id,
                session_id,
                invoice_id,
                revocation_id,
                line,
                reply,
            })
            .await
            .map_err(|_| "order writer stopped".to_string())?;
        rx.await
            .map_err(|_| "order writer dropped reply".to_string())?
    }

    /// Runs an immediate compaction pass inside the single-writer actor task, preserving all
    /// unprocessed orders and reopening the writer's `orders.jsonl` handle on the compacted inode.
    pub async fn compact_now(&self) -> Result<(), String> {
        let (reply, rx) = oneshot::channel();
        self.tx
            .send(Job::Compact { reply })
            .await
            .map_err(|_| "order writer stopped".to_string())?;
        rx.await
            .map_err(|_| "order writer dropped reply".to_string())?
    }

    /// Flushes all previously queued order writes to disk before graceful shutdown exits.
    pub async fn flush(&self) {
        let (reply, rx) = oneshot::channel();
        if self.tx.send(Job::Flush { reply }).await.is_ok() {
            let _ = rx.await;
        }
    }
}

/// Parses `quota_gb` from either a JSON integer (`100`) or numeric string (`"10"`).
pub fn parse_json_quota_gb(val: &serde_json::Value, default_gb: u64) -> u64 {
    val.as_u64()
        .or_else(|| val.as_str().and_then(|s| s.trim().parse::<u64>().ok()))
        .filter(|&q| q > 0)
        .unwrap_or(default_gb)
}

/// Non-secret metadata for a provisioned order in `<orders_path>.results.jsonl`.
/// Intentionally omits `secret_key` so passive `GET` handlers and SSR hydration scripts
/// can never serialize or leak `AWS_SECRET_ACCESS_KEY`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ProvisionedOrderMetadata {
    pub event_id: String,
    pub session_id: String,
    pub invoice_id: String,
    pub order_type: String,
    pub tenant_id: String,
    pub bucket: String,
    pub access_key: String,
    pub endpoint_url: String,
    pub quota_gb: u64,
    pub monthly_quota_gb: String,
    pub duration_days: Option<u32>,
    pub auto_renew: Option<bool>,
    pub monthly_quota_bytes: i64,
    pub yearly_quota_bytes: i64,
    pub secret_claimable: bool,
    pub secret_key_burned: bool,
    pub secret_key_claimed: bool,
    pub secret_authenticated: bool,
    pub revoked: bool,
}

/// Returns `true` for order types that accept an optional `secret_access_key` and must redact
/// account-identifying metadata when purchased without secret verification (`6.14`, `6.23`).
pub fn is_secretless_redactable_order_type(order_type: &str) -> bool {
    order_type.trim().eq_ignore_ascii_case("topup")
        || order_type.trim().eq_ignore_ascii_case("renewal")
}

impl ProvisionedOrderMetadata {
    /// Redacts account-identifying and cumulative-quota metadata on secretless top-ups or renewals
    /// (`order_type` in `{"topup", "renewal"}` and `secret_authenticated == false`) so `/welcome`
    /// and `/api/order-status` expose only the credited pack/renewal delta.
    pub fn redact_secretless_topup_metadata(&mut self) {
        self.secret_authenticated = false;
        self.tenant_id.clear();
        self.bucket.clear();
        self.monthly_quota_bytes = 0;
        self.yearly_quota_bytes = 0;
        self.secret_claimable = false;
    }
}

/// One-time claimed credentials returned only by `POST /welcome/claim-secret`.
#[derive(Debug)]
pub struct ClaimedCredentials {
    pub metadata: ProvisionedOrderMetadata,
    pub secret_key: Zeroizing<String>,
}

/// Result of an explicit `POST /welcome/claim-secret` attempt on `results.jsonl`.
#[derive(Debug)]
pub enum SecretClaimAttempt {
    /// Plaintext `secret_key` was present within TTL and has now been atomically burned & marked claimed.
    Claimed(ClaimedCredentials),
    /// Disk plaintext `secret_key` was TTL-scrubbed prior to first claim; an exclusive `secret_key_claiming_at`
    /// lease was recorded so the caller can recover the key once via `POST /_s3nomi/admin/onboard`.
    NeedsAdminRecovery {
        metadata: ProvisionedOrderMetadata,
        payment_ref: String,
    },
    /// Another concurrent claim request holds an active `secret_key_claiming_at` lease.
    ClaimInProgress,
    /// `secret_key` was already claimed (`secret_key_claimed == true`), or order is not a subscription.
    AlreadyClaimed(ProvisionedOrderMetadata),
    /// Disk `secret_key` expired and admin recovery is unavailable or past the recovery window.
    Expired(ProvisionedOrderMetadata),
    /// Lock, disk read, atomic rename, or parent-directory `fsync` failed (fail-closed without burning).
    StorageError(String),
    /// No provisioned order matching `session_id` was found.
    NotFound,
}

/// Asynchronous checkout settlement state recorded in `<orders_path>.awaiting.jsonl`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AsyncOrderState {
    AwaitingPayment,
    PaymentFailed,
    RefundedEeaExcluded,
    RefundedPrepaidCapExceeded,
}

/// Unified non-destructive order status lookup result shared by `GET /api/order-status` and `GET /welcome`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OrderStatusResolution {
    MissingSessionId,
    InvalidSessionId,
    Provisioned(Box<ProvisionedOrderMetadata>),
    AlreadyClaimedAndCompacted,
    Failed,
    RefundedEeaExcluded,
    RefundedPrepaidCapExceeded,
    Pending,
    AwaitingAsyncPayment,
    RateLimited { retry_after_secs: u64 },
    TemporaryError,
    NotFound,
}

const AWAITING_STATUS_REFUNDED_EEA: &str = "refunded_eea_excluded";
const AWAITING_STATUS_REFUNDED_PREPAID_CAP: &str = "refunded_prepaid_cap_exceeded";

fn is_protected_refund_tombstone_status(st: &str) -> bool {
    st == AWAITING_STATUS_REFUNDED_EEA || st == AWAITING_STATUS_REFUNDED_PREPAID_CAP
}

/// Default public S3 gateway endpoint URL displayed on `/welcome`, `/api/order-status`, and
/// `s3nomi-credentials.env` when `<orders_path>.results.jsonl` omits `"endpoint_url"` and
/// `S3NOMI_PUBLIC_ENDPOINT` is unset.
pub const DEFAULT_PUBLIC_S3_ENDPOINT_URL: &str = "https://s3.s3nomi.net";

/// Resolves the fallback S3 gateway endpoint URL from `S3NOMI_PUBLIC_ENDPOINT`, falling back to
/// `DEFAULT_PUBLIC_S3_ENDPOINT_URL` (`https://s3.s3nomi.net`) when unset or malformed.
pub fn resolve_default_public_s3_endpoint() -> String {
    match read_utf8_env_zeroizing("S3NOMI_PUBLIC_ENDPOINT") {
        Ok(Some(raw)) => {
            let trimmed = raw.trim().trim_end_matches('/');
            if !trimmed.is_empty()
                && stripe::validate_origin_base_url(trimmed, "S3NOMI_PUBLIC_ENDPOINT").is_ok()
            {
                trimmed.to_string()
            } else {
                DEFAULT_PUBLIC_S3_ENDPOINT_URL.to_string()
            }
        }
        _ => DEFAULT_PUBLIC_S3_ENDPOINT_URL.to_string(),
    }
}

/// Validates an optional `S3NOMI_PUBLIC_ENDPOINT` environment value during startup checks.
pub fn validate_public_s3_endpoint_from_env_result(
    env_res: Result<Option<Zeroizing<String>>, String>,
    production: bool,
) -> Vec<String> {
    match env_res {
        Err(_) => vec!["S3NOMI_PUBLIC_ENDPOINT contains invalid non-UTF-8 bytes".into()],
        Ok(None) => Vec::new(),
        Ok(Some(raw)) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                return Vec::new();
            }
            let norm = trimmed.trim_end_matches('/');
            let mut problems = Vec::new();
            match stripe::validate_origin_base_url(norm, "S3NOMI_PUBLIC_ENDPOINT") {
                Err(e) => problems.push(e),
                Ok(host) if production => {
                    if !norm.starts_with("https://") {
                        problems
                            .push("S3NOMI_PUBLIC_ENDPOINT must be https:// in production".into());
                    }
                    let is_private_v4 = host.parse::<std::net::Ipv4Addr>().is_ok_and(|v4| {
                        v4.is_loopback()
                            || v4.is_private()
                            || v4.is_unspecified()
                            || v4.is_link_local()
                    });
                    let is_private_v6 = host
                        .strip_prefix('[')
                        .and_then(|s| s.strip_suffix(']'))
                        .and_then(|s| s.parse::<std::net::Ipv6Addr>().ok())
                        .is_some_and(|v6| {
                            v6.is_loopback()
                                || v6.is_unspecified()
                                || (v6.segments()[0] & 0xfe00) == 0xfc00
                        });
                    if !host.contains('.')
                        || is_private_v4
                        || is_private_v6
                        || crate::legal::is_reserved_or_disallowed_production_domain(&host)
                    {
                        problems.push(
                            "S3NOMI_PUBLIC_ENDPOINT points at a local, private, reserved, or legacy address in production"
                                .into(),
                        );
                    }
                }
                Ok(_) => {}
            }
            problems
        }
    }
}

pub fn validate_public_s3_endpoint_env(production: bool) -> Vec<String> {
    validate_public_s3_endpoint_from_env_result(
        read_utf8_env_zeroizing("S3NOMI_PUBLIC_ENDPOINT"),
        production,
    )
}

fn derive_monthly_quota_gb_from_bytes(monthly_quota_bytes: i64, quota_gb: u64) -> String {
    const GIB: u128 = 1024 * 1024 * 1024;
    if monthly_quota_bytes <= 0 || quota_gb == 0 {
        return String::new();
    }
    let bytes = monthly_quota_bytes as u128;
    let Some(max_bytes) = (quota_gb as u128).checked_mul(GIB) else {
        return String::new();
    };
    if bytes > max_bytes {
        return String::new();
    }
    for (scale, decimals) in [(1u128, 0usize), (10, 1), (100, 2), (1000, 3)] {
        let Some(scaled_sum) = bytes
            .checked_mul(scale)
            .and_then(|v| v.checked_add(GIB / 2))
        else {
            continue;
        };
        let rounded = scaled_sum / GIB;
        if rounded == 0 {
            continue;
        }
        let Some(max_scaled) = (quota_gb as u128).checked_mul(scale) else {
            continue;
        };
        if rounded > max_scaled {
            continue;
        }
        let Some(prod) = rounded.checked_mul(GIB) else {
            continue;
        };
        let expected_floor = prod / scale;
        if expected_floor.abs_diff(bytes) <= 1 {
            if decimals == 0 {
                return rounded.to_string();
            }
            let whole = rounded / scale;
            let frac = rounded % scale;
            let frac_str = format!("{frac:0width$}", width = decimals);
            let frac_trimmed = frac_str.trim_end_matches('0');
            if frac_trimmed.is_empty() {
                return whole.to_string();
            }
            return format!("{whole}.{frac_trimmed}");
        }
    }
    String::new()
}

fn extract_metadata_from_disk_val(
    disk_val: &serde_json::Value,
    secret_claimable: bool,
    secret_key_burned: bool,
    secret_key_claimed: bool,
) -> ProvisionedOrderMetadata {
    let is_tombstone = disk_val
        .get("tombstone")
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false);
    let order_type = disk_val["order_type"]
        .as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("subscription")
        .to_string();
    let default_q = if order_type.eq_ignore_ascii_case("topup") {
        10
    } else if order_type.eq_ignore_ascii_case("renewal") {
        0
    } else {
        100
    };
    let endpoint_url = disk_val["endpoint_url"]
        .as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .unwrap_or_else(|| {
            if is_tombstone {
                String::new()
            } else {
                resolve_default_public_s3_endpoint()
            }
        });
    let raw_access_key = disk_val["access_key"].as_str().map(str::trim).unwrap_or("");
    let access_key = if raw_access_key.is_empty() {
        String::new()
    } else {
        let upper = stripe::normalize_access_key_id(raw_access_key);
        if stripe::is_valid_access_key_id(&upper) {
            upper
        } else {
            raw_access_key.to_string()
        }
    };
    let bucket = disk_val["bucket"]
        .as_str()
        .map(str::trim)
        .unwrap_or("")
        .to_string();

    let secret_authenticated = disk_val
        .get("secret_authenticated")
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(true);
    let quota_gb = parse_json_quota_gb(&disk_val["quota_gb"], default_q);
    let monthly_quota_bytes = disk_val["monthly_quota_bytes"].as_i64().unwrap_or(0);
    let explicit_monthly_quota_gb = match disk_val.get("monthly_quota_gb") {
        Some(serde_json::Value::String(s)) => s.trim().to_string(),
        Some(serde_json::Value::Number(n)) => n.to_string(),
        _ => String::new(),
    };
    let monthly_quota_gb = if !explicit_monthly_quota_gb.is_empty() {
        explicit_monthly_quota_gb
    } else if !is_tombstone && order_type.eq_ignore_ascii_case("subscription") {
        derive_monthly_quota_gb_from_bytes(monthly_quota_bytes, quota_gb)
    } else {
        String::new()
    };
    let duration_days = match disk_val.get("duration_days") {
        Some(serde_json::Value::Number(n)) => n
            .as_u64()
            .and_then(|v| u32::try_from(v).ok())
            .filter(|&d| (1..=3650).contains(&d)),
        Some(serde_json::Value::String(s)) => s
            .trim()
            .parse::<u32>()
            .ok()
            .filter(|&d| (1..=3650).contains(&d)),
        _ => None,
    };
    let auto_renew = match disk_val.get("auto_renew") {
        Some(serde_json::Value::Bool(b)) => Some(*b),
        Some(serde_json::Value::String(s)) if s.trim().eq_ignore_ascii_case("false") => Some(false),
        Some(serde_json::Value::String(s)) if s.trim().eq_ignore_ascii_case("true") => Some(true),
        _ => None,
    };
    let mut meta = ProvisionedOrderMetadata {
        event_id: disk_val["event_id"]
            .as_str()
            .map(str::trim)
            .unwrap_or("")
            .to_string(),
        session_id: disk_val["session_id"]
            .as_str()
            .map(str::trim)
            .unwrap_or("")
            .to_string(),
        invoice_id: disk_val["invoice_id"]
            .as_str()
            .map(str::trim)
            .unwrap_or("")
            .to_string(),
        order_type,
        tenant_id: disk_val["tenant_id"]
            .as_str()
            .map(str::trim)
            .unwrap_or("")
            .to_string(),
        bucket,
        access_key,
        endpoint_url,
        quota_gb,
        monthly_quota_gb,
        duration_days,
        auto_renew,
        monthly_quota_bytes,
        yearly_quota_bytes: disk_val["yearly_quota_bytes"].as_i64().unwrap_or(0),
        secret_claimable,
        secret_key_burned,
        secret_key_claimed,
        secret_authenticated,
        revoked: disk_val
            .get("revoked")
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(false),
    };
    if is_secretless_redactable_order_type(&meta.order_type) && !meta.secret_authenticated {
        meta.redact_secretless_topup_metadata();
    }
    meta
}

fn payment_ref_from_disk_val(disk_val: &serde_json::Value) -> Option<String> {
    disk_val["session_id"]
        .as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| {
            disk_val["invoice_id"]
                .as_str()
                .map(str::trim)
                .filter(|s| !s.is_empty())
        })
        .or_else(|| {
            disk_val["event_id"]
                .as_str()
                .map(str::trim)
                .filter(|s| !s.is_empty())
        })
        .map(ToOwned::to_owned)
}

fn scrub_secret_field_in_obj(
    obj: &mut serde_json::Map<String, serde_json::Value>,
    mark_claimed: bool,
) {
    if let Some(sk_v) = obj.get_mut("secret_key") {
        zeroize_json_value(sk_v);
        *sk_v = serde_json::Value::Null;
    }
    obj.insert(
        "secret_key_burned".to_string(),
        serde_json::Value::Bool(true),
    );
    if mark_claimed {
        obj.insert(
            "secret_key_claimed".to_string(),
            serde_json::Value::Bool(true),
        );
        obj.remove("secret_key_claiming_at");
    }
}

fn ingest_val_into_cache_state(
    cache: &mut ResultsCacheState,
    disk_val: &serde_json::Value,
    fallback_mtime: u64,
) {
    let prov_at = disk_val
        .get("provisioned_at")
        .and_then(serde_json::Value::as_u64)
        .unwrap_or(fallback_mtime);
    let has_secret = disk_val
        .get("secret_key")
        .and_then(serde_json::Value::as_str)
        .is_some_and(|s| !s.is_empty());
    let claimed = disk_val
        .get("secret_key_claimed")
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false);
    let revoked = disk_val
        .get("revoked")
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false);
    let is_tombstone = disk_val
        .get("tombstone")
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false);
    let has_active_lease = disk_val
        .get("secret_key_claiming_at")
        .and_then(serde_json::Value::as_u64)
        .is_some();

    if has_secret {
        cache.earliest_unburned_secret_prov_at = Some(
            cache
                .earliest_unburned_secret_prov_at
                .map_or(prov_at, |prev| prev.min(prov_at)),
        );
    }
    if is_tombstone {
        cache.tombstone_count += 1;
    } else if !has_secret && !has_active_lease {
        let is_sub = disk_val["order_type"]
            .as_str()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("subscription")
            .eq_ignore_ascii_case("subscription");
        if claimed || revoked || !is_sub {
            cache.full_burned_count += 1;
            cache.earliest_full_burned_prov_at = Some(
                cache
                    .earliest_full_burned_prov_at
                    .map_or(prov_at, |prev| prev.min(prov_at)),
            );
        } else {
            cache.earliest_unclaimed_burned_prov_at = Some(
                cache
                    .earliest_unclaimed_burned_prov_at
                    .map_or(prov_at, |prev| prev.min(prov_at)),
            );
        }
    }

    let Some(sid) = disk_val["session_id"]
        .as_str()
        .map(str::trim)
        .filter(|s| is_payment_ref_blind_index_token(s))
        .map(ToOwned::to_owned)
    else {
        return;
    };

    let order_type = disk_val["order_type"]
        .as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("subscription");
    let is_subscription = order_type.eq_ignore_ascii_case("subscription");
    let has_tenant_and_ref = disk_val["tenant_id"]
        .as_str()
        .is_some_and(|s| !s.trim().is_empty())
        && payment_ref_from_disk_val(disk_val).is_some();
    let new_meta = extract_metadata_from_disk_val(disk_val, false, true, claimed || revoked);

    match cache.by_session_id.get_mut(&sid) {
        Some(existing) => {
            cache.has_duplicate_keys = true;
            if !is_tombstone || existing.is_tombstone {
                existing.base_meta = new_meta;
                existing.is_tombstone = is_tombstone;
                existing.is_subscription = is_subscription;
                existing.has_tenant_and_ref |= has_tenant_and_ref;
            }
            existing.any_claimed |= claimed;
            existing.any_revoked |= revoked;
            existing.latest_prov_at = prov_at;
            if has_secret {
                existing.latest_disk_secret_prov_at = Some(prov_at);
            }
            if existing.any_claimed || existing.any_revoked {
                existing.latest_disk_secret_prov_at = None;
            }
        }
        None => {
            cache.by_session_id.insert(
                sid,
                CachedSessionEntry {
                    base_meta: new_meta,
                    is_subscription,
                    is_tombstone,
                    any_claimed: claimed,
                    any_revoked: revoked,
                    has_tenant_and_ref,
                    latest_prov_at: prov_at,
                    latest_disk_secret_prov_at: if has_secret && !claimed && !revoked {
                        Some(prov_at)
                    } else {
                        None
                    },
                },
            );
        }
    }
}

fn build_cache_from_clean_bytes(
    orders_path: &str,
    raw: &[u8],
    fallback_mtime: u64,
) -> ResultsCacheState {
    let mut cache = ResultsCacheState {
        fingerprint: Some((raw.len(), fnv1a64(raw))),
        ..Default::default()
    };
    for line in split_nonempty_byte_lines(raw) {
        let clean = trim_nul_and_ascii_ws_bytes(line);
        if !clean.is_empty()
            && !clean.contains(&0)
            && let Ok(s) = std::str::from_utf8(clean)
            && let Some(mut v) = parse_results_json_line(orders_path, s)
        {
            ingest_val_into_cache_state(&mut cache, &v, fallback_mtime);
            zeroize_json_value(&mut v);
        }
    }
    cache
}

/// Inspects `raw` (or only the newly appended suffix when `prev_cache` matches the prefix!) without
/// allocating `out_buf` or calling `serde_json::to_string`. Returns `Ok(Some(updated_cache))` when
/// no disk mutation is required, or `Ok(None)` when a `LOCK_EX` scrub/repair/compaction write is due.
fn try_index_clean_results_without_rewrite(
    orders_path: &str,
    raw: &[u8],
    fallback_mtime: u64,
    ttl_secs: u64,
    now_secs: u64,
    policy: &QueueRetentionPolicy,
    prev_cache: &ResultsCacheState,
) -> Option<ResultsCacheState> {
    if raw.is_empty() {
        return Some(ResultsCacheState {
            fingerprint: Some((0, fnv1a64(b""))),
            ..Default::default()
        });
    }
    if !raw.ends_with(b"\n") {
        return None;
    }

    // Incremental O(delta) fast path when `s3nomi-onboard` appended new line(s) onto an already-indexed prefix.
    let (mut next_cache, scan_slice) = if let Some((prev_len, prev_hash)) = prev_cache.fingerprint
        && prev_len > 0
        && raw.len() > prev_len
        && raw[..prev_len].ends_with(b"\n")
        && fnv1a64(&raw[..prev_len]) == prev_hash
    {
        if prev_cache
            .earliest_unburned_secret_prov_at
            .is_some_and(|ts| now_secs.saturating_sub(ts) > ttl_secs)
        {
            return None;
        }
        (prev_cache.clone(), &raw[prev_len..])
    } else {
        (ResultsCacheState::default(), raw)
    };

    for line in split_nonempty_byte_lines(scan_slice) {
        let clean = trim_nul_and_ascii_ws_bytes(line);
        if clean.len() != line.len() || clean.is_empty() || clean.contains(&0) {
            return None;
        }
        let s = std::str::from_utf8(clean).ok()?;
        let mut v = parse_results_json_line(orders_path, s)?;
        let Some(prov_at) = v.get("provisioned_at").and_then(serde_json::Value::as_u64) else {
            zeroize_json_value(&mut v);
            return None;
        };
        let has_secret = v
            .get("secret_key")
            .and_then(serde_json::Value::as_str)
            .is_some_and(|sk| !sk.is_empty());
        if has_secret && now_secs.saturating_sub(prov_at) > ttl_secs {
            zeroize_json_value(&mut v);
            return None;
        }
        ingest_val_into_cache_state(&mut next_cache, &v, fallback_mtime);
        zeroize_json_value(&mut v);
    }

    if next_cache.needs_compaction(now_secs, policy) {
        return None;
    }
    next_cache.backup = None;
    next_cache.fingerprint = Some((raw.len(), fnv1a64(raw)));
    Some(next_cache)
}

enum OutLine<'a> {
    Borrowed(&'a [u8]),
    Owned(Zeroizing<String>),
}

/// Returns `true` when `clean` is guaranteed to be a clean, already-burned, `provisioned_at`-stamped
/// JSON line that cannot match `tokens_opt`, allowing mutating passes to copy `clean` verbatim without
/// `serde_json::from_str` or `serde_json::to_string`.
fn can_bypass_json_parse_on_clean_burned_line(
    clean: &[u8],
    raw_line: &[u8],
    tokens_opt: Option<&SessionMatchTokens>,
    is_cache_verified: bool,
) -> bool {
    if clean.len() != raw_line.len()
        || clean.len() < 2
        || clean[0] != b'{'
        || clean[clean.len() - 1] != b'}'
        || clean.contains(&0)
        || clean.contains(&b'\\')
    {
        return false;
    }
    if tokens_opt.is_some_and(|t| t.line_may_match(clean)) {
        return false;
    }
    if !contains_bytes(clean, b"\"provisioned_at\":") {
        return false;
    }
    let sk_mentions = count_subslice(clean, b"\"secret_key\"");
    let secret_already_null =
        sk_mentions == 0 || (sk_mentions == 1 && contains_bytes(clean, b"\"secret_key\":null"));
    if !secret_already_null {
        return false;
    }
    is_cache_verified
}

fn reject_if_symlink(path: &str, op: &str) -> std::io::Result<Option<std::fs::Metadata>> {
    match std::fs::symlink_metadata(path) {
        Ok(m) if m.file_type().is_symlink() => Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("refusing to {op} symlink at {path}"),
        )),
        Ok(m) => Ok(Some(m)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

fn build_backup_cache_read_only(
    orders_path: &str,
    raw: &[u8],
    fallback_mtime: u64,
    ttl_secs: u64,
    now_secs: u64,
) -> Option<ResultsCacheState> {
    if raw.is_empty() {
        return Some(ResultsCacheState {
            fingerprint: Some((0, fnv1a64(b""))),
            ..Default::default()
        });
    }
    if !raw.ends_with(b"\n") {
        return None;
    }
    let mut backup_cache = ResultsCacheState::default();
    for line in split_nonempty_byte_lines(raw) {
        let clean = trim_nul_and_ascii_ws_bytes(line);
        if clean.len() != line.len() || clean.is_empty() || clean.contains(&0) {
            return None;
        }
        let s = std::str::from_utf8(clean).ok()?;
        let mut v = parse_results_json_line(orders_path, s)?;
        let Some(prov_at) = v.get("provisioned_at").and_then(serde_json::Value::as_u64) else {
            zeroize_json_value(&mut v);
            return None;
        };
        let has_secret = v
            .get("secret_key")
            .and_then(serde_json::Value::as_str)
            .is_some_and(|sk| !sk.is_empty());
        if has_secret && now_secs.saturating_sub(prov_at) > ttl_secs {
            zeroize_json_value(&mut v);
            return None;
        }
        ingest_val_into_cache_state(&mut backup_cache, &v, fallback_mtime);
        zeroize_json_value(&mut v);
    }
    backup_cache.fingerprint = Some((raw.len(), fnv1a64(raw)));
    Some(backup_cache)
}

#[allow(clippy::too_many_arguments)]
fn repair_and_scrub_results_file_locked(
    orders_path: &str,
    target_path: &str,
    cache: &mut ResultsCacheState,
    tokens: &SessionMatchTokens,
    ttl_secs: u64,
    now_secs: u64,
    policy: &QueueRetentionPolicy,
    compact_if_primary: bool,
) -> std::io::Result<bool> {
    let Some(meta) = reject_if_symlink(target_path, "read")? else {
        cache.invalidate();
        return Ok(false);
    };
    let fallback_mtime = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_secs())
        .unwrap_or(now_secs);

    let raw = read_non_symlink_bytes_zeroizing(target_path)?;
    if raw.is_empty() {
        cache.fingerprint = Some((0, fnv1a64(b"")));
        return Ok(true);
    }
    let lacked_trailing_nl = !raw.ends_with(b"\n");
    let raw_lines = split_nonempty_byte_lines(&raw);
    if raw_lines.is_empty() {
        if lacked_trailing_nl {
            write_mode_0600_atomic(target_path, b"")?;
        }
        cache.fingerprint = Some((0, fnv1a64(b"")));
        return Ok(true);
    }

    let is_cache_verified = cache.fingerprint == Some((raw.len(), fnv1a64(&raw)));
    let mut dirty = lacked_trailing_nl;
    let mut out_lines: Vec<OutLine<'_>> = Vec::with_capacity(raw_lines.len());

    for (idx, &line) in raw_lines.iter().enumerate() {
        let clean = trim_nul_and_ascii_ws_bytes(line);
        if can_bypass_json_parse_on_clean_burned_line(clean, line, Some(tokens), is_cache_verified)
        {
            out_lines.push(OutLine::Borrowed(clean));
            continue;
        }
        let mut line_mod = clean.len() != line.len();
        if line_mod {
            dirty = true;
        }
        let parsed_opt = if clean.is_empty() || clean.contains(&0) {
            None
        } else {
            std::str::from_utf8(clean)
                .ok()
                .and_then(|s| parse_results_json_line(orders_path, s))
        };
        let Some(mut disk_val) = parsed_opt else {
            tracing::warn!(
                "dropping corrupt/truncated record in {target_path} (line {}, {} bytes)",
                idx + 1,
                line.len()
            );
            dirty = true;
            continue;
        };

        let has_secret = disk_val
            .get("secret_key")
            .and_then(serde_json::Value::as_str)
            .is_some_and(|s| !s.is_empty());
        let prov_at = match disk_val
            .get("provisioned_at")
            .and_then(serde_json::Value::as_u64)
        {
            Some(ts) => ts,
            None => {
                if let Some(obj) = disk_val.as_object_mut() {
                    obj.insert(
                        "provisioned_at".to_string(),
                        serde_json::Value::Number(fallback_mtime.into()),
                    );
                    line_mod = true;
                    dirty = true;
                }
                fallback_mtime
            }
        };
        if has_secret && now_secs.saturating_sub(prov_at) > ttl_secs {
            if let Some(obj) = disk_val.as_object_mut() {
                scrub_secret_field_in_obj(obj, false);
            }
            line_mod = true;
            dirty = true;
        }

        if line_mod {
            if let Some(ser) = serialize_results_json_line(orders_path, &disk_val) {
                out_lines.push(OutLine::Owned(ser));
            }
        } else {
            out_lines.push(OutLine::Borrowed(clean));
        }
        zeroize_json_value(&mut disk_val);
    }

    let final_bytes: Zeroizing<Vec<u8>> = if dirty {
        let mut buf = Zeroizing::new(Vec::with_capacity(raw.len() + 32));
        for item in &out_lines {
            match item {
                OutLine::Borrowed(b) => buf.extend_from_slice(b),
                OutLine::Owned(s) => buf.extend_from_slice(s.as_bytes()),
            }
            buf.push(b'\n');
        }
        write_mode_0600_atomic(target_path, &buf)?;
        buf
    } else {
        raw
    };

    *cache = build_cache_from_clean_bytes(orders_path, &final_bytes, fallback_mtime);
    if compact_if_primary && cache.needs_compaction(now_secs, policy) {
        let blind_key = blind_index_key_for_path(orders_path);
        let mut active_orders = CompletedMarkers::default();
        if let Ok(ord_raw) = read_non_symlink_bytes_zeroizing(orders_path) {
            for l in split_nonempty_byte_lines(&ord_raw) {
                if let Ok(s) = std::str::from_utf8(trim_nul_and_ascii_ws_bytes(l))
                    && let Ok(mut v) = serde_json::from_str::<serde_json::Value>(s)
                {
                    let (evt, si, iv, rv) = extract_ids_from_json_val(&v);
                    zeroize_json_value(&mut v);
                    active_orders.insert_ids(&blind_key, evt, si, iv, rv);
                }
            }
        }
        compact_results_jsonl_locked(
            orders_path,
            &active_orders,
            ttl_secs,
            now_secs,
            policy,
            cache,
        )?;
    }
    Ok(true)
}

/// Fallible non-destructive inspection of `<orders_path>.results.jsonl` (and `<orders_path>.results.jsonl.1`)
/// for `session_id`:
/// - Returns `Ok(None)` when neither results file contains `session_id`,
/// - Returns `Err(io::Error)` on symlink, permission, lock-timeout, read, or atomic-write (`ENOSPC`) errors
///   so `resolve_order_status` surfaces HTTP `503` (`TemporaryError`) instead of looping forever on `"pending"`,
/// - Uses shared `LOCK_SH` + `ResultsCache` (`0` JSON parses/serializations on cache hits), upgrading to
///   `LOCK_EX` only when a disk TTL scrub, missing `provisioned_at` stamp, repair, orphan sweep, or compaction is due.
pub fn try_peek_provisioned_result_with_ttl(
    orders_path: &str,
    session_id: &str,
    ttl_secs: u64,
    now_secs: u64,
    allow_admin_recovery: bool,
) -> std::io::Result<Option<ProvisionedOrderMetadata>> {
    let sid = session_id.trim();
    if !is_valid_checkout_session_id(sid) {
        return Ok(None);
    }
    let blind_key = blind_index_key_for_path(orders_path);
    let Some(tokens) = SessionMatchTokens::for_session(&blind_key, sid) else {
        return Ok(None);
    };
    let results_path = format!("{orders_path}.results.jsonl");
    let results_backup_path = format!("{results_path}.1");
    let primary_exists = reject_if_symlink(&results_path, "read")?.is_some();
    let backup_exists = reject_if_symlink(&results_backup_path, "read")?.is_some();
    if !primary_exists && !backup_exists {
        return Ok(None);
    }

    let policy = policy_for_path(orders_path);
    enum SharedProbe {
        Hit(Option<ProvisionedOrderMetadata>),
        CacheBuild {
            new_primary: Option<ResultsCacheState>,
            new_backup: Option<Option<Box<ResultsCacheState>>>,
            resolved: Option<ProvisionedOrderMetadata>,
        },
        NeedsExclusiveWrite,
    }

    let probe = with_results_shared_lock(orders_path, |cache| {
        let primary_meta = reject_if_symlink(&results_path, "read")?;
        let backup_meta = reject_if_symlink(&results_backup_path, "read")?;
        if primary_meta.is_none() && backup_meta.is_none() {
            return Ok(SharedProbe::Hit(None));
        }
        if is_orphan_tmp_sweep_due(orders_path, now_secs) {
            return Ok(SharedProbe::NeedsExclusiveWrite);
        }

        let mut new_primary: Option<ResultsCacheState> = None;
        let primary_present = primary_meta.is_some();
        if let Some(meta) = primary_meta {
            let fallback_mtime = meta
                .modified()
                .ok()
                .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                .map(|d| d.as_secs())
                .unwrap_or(now_secs);
            let raw = read_non_symlink_bytes_zeroizing(&results_path)?;
            let fp = (raw.len(), fnv1a64(&raw));
            if cache.fingerprint == Some(fp) {
                let expired_due = cache
                    .earliest_unburned_secret_prov_at
                    .is_some_and(|ts| now_secs.saturating_sub(ts) > ttl_secs);
                if expired_due || cache.needs_compaction(now_secs, &policy) {
                    return Ok(SharedProbe::NeedsExclusiveWrite);
                }
            } else {
                let Some(built) = try_index_clean_results_without_rewrite(
                    orders_path,
                    &raw,
                    fallback_mtime,
                    ttl_secs,
                    now_secs,
                    &policy,
                    cache,
                ) else {
                    return Ok(SharedProbe::NeedsExclusiveWrite);
                };
                new_primary = Some(built);
            }
        }

        let mut new_backup: Option<Option<Box<ResultsCacheState>>> = None;
        let backup_present = backup_meta.is_some();
        if let Some(b_meta) = backup_meta {
            let b_mtime = b_meta
                .modified()
                .ok()
                .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                .map(|d| d.as_secs())
                .unwrap_or(now_secs);
            let b_raw = read_non_symlink_bytes_zeroizing(&results_backup_path)?;
            let b_fp = (b_raw.len(), fnv1a64(&b_raw));
            if let Some(b_cached) = cache
                .backup
                .as_deref()
                .filter(|b| b.fingerprint == Some(b_fp))
            {
                let b_expired = b_cached
                    .earliest_unburned_secret_prov_at
                    .is_some_and(|ts| now_secs.saturating_sub(ts) > ttl_secs);
                if b_expired {
                    return Ok(SharedProbe::NeedsExclusiveWrite);
                }
            } else {
                let Some(built_backup) =
                    build_backup_cache_read_only(orders_path, &b_raw, b_mtime, ttl_secs, now_secs)
                else {
                    return Ok(SharedProbe::NeedsExclusiveWrite);
                };
                new_backup = Some(Some(Box::new(built_backup)));
            }
        } else if cache.backup.is_some() {
            new_backup = Some(None);
        }

        let primary_state = primary_present.then(|| new_primary.as_ref().unwrap_or(cache));
        let backup_state = backup_present
            .then(|| match new_backup.as_ref() {
                Some(Some(b)) => Some(b.as_ref()),
                Some(None) => None,
                None => cache.backup.as_deref(),
            })
            .flatten();
        let resolved = resolve_merged_session(
            primary_state,
            backup_state,
            sid,
            &blind_key,
            ttl_secs,
            now_secs,
            allow_admin_recovery,
        );
        if new_primary.is_none() && new_backup.is_none() {
            Ok(SharedProbe::Hit(resolved))
        } else {
            Ok(SharedProbe::CacheBuild {
                new_primary,
                new_backup,
                resolved,
            })
        }
    })?;

    match probe {
        SharedProbe::Hit(res) => return Ok(res),
        SharedProbe::CacheBuild {
            new_primary,
            new_backup,
            resolved,
        } => {
            let state_arc = results_state_for_path(orders_path);
            if let Ok(mut wg) = state_arc.try_write() {
                let kept_backup = wg.backup.take();
                if let Some(p) = new_primary {
                    *wg = p;
                }
                wg.backup = match new_backup {
                    Some(b) => b,
                    None => kept_backup,
                };
            }
            return Ok(resolved);
        }
        SharedProbe::NeedsExclusiveWrite => {}
    }

    with_results_file_lock(orders_path, |cache| {
        let prev_backup = cache.backup.take();
        let primary_ok = repair_and_scrub_results_file_locked(
            orders_path,
            &results_path,
            cache,
            &tokens,
            ttl_secs,
            now_secs,
            &policy,
            true,
        )?;

        let mut backup_cache = prev_backup.map(|b| *b).unwrap_or_default();
        let backup_ok = repair_and_scrub_results_file_locked(
            orders_path,
            &results_backup_path,
            &mut backup_cache,
            &tokens,
            ttl_secs,
            now_secs,
            &policy,
            false,
        )?;
        if backup_ok {
            cache.backup = Some(Box::new(backup_cache));
        } else {
            cache.backup = None;
        }
        let primary_state = primary_ok.then_some(&*cache);
        let backup_state = backup_ok.then_some(cache.backup.as_deref()).flatten();
        Ok(resolve_merged_session(
            primary_state,
            backup_state,
            sid,
            &blind_key,
            ttl_secs,
            now_secs,
            allow_admin_recovery,
        ))
    })
}

/// Fallible non-destructive inspection using configured TTL and current time.
pub fn try_peek_provisioned_result(
    orders_path: &str,
    session_id: &str,
    allow_admin_recovery: bool,
) -> std::io::Result<Option<ProvisionedOrderMetadata>> {
    try_peek_provisioned_result_with_ttl(
        orders_path,
        session_id,
        resolve_secret_key_ttl_secs(),
        current_unix_secs(),
        allow_admin_recovery,
    )
}

/// Non-destructively inspects `<orders_path>.results.jsonl` for `session_id`:
/// - Scrubs any TTL-expired plaintext `secret_key` values on disk (without setting `secret_key_claimed`),
/// - Stamps missing `provisioned_at` fields once so file `mtime` updates never extend TTL indefinitely,
/// - **Never** burns or returns an unexpired `secret_key`.
pub fn peek_provisioned_result_with_ttl(
    orders_path: &str,
    session_id: &str,
    ttl_secs: u64,
    now_secs: u64,
    allow_admin_recovery: bool,
) -> Option<ProvisionedOrderMetadata> {
    match try_peek_provisioned_result_with_ttl(
        orders_path,
        session_id,
        ttl_secs,
        now_secs,
        allow_admin_recovery,
    ) {
        Ok(v) => v,
        Err(e) => {
            tracing::error!("failed to inspect provisioned results: {e}");
            None
        }
    }
}

/// Non-destructively inspects `<orders_path>.results.jsonl` using configured TTL and current time.
pub fn peek_provisioned_result(
    orders_path: &str,
    session_id: &str,
    allow_admin_recovery: bool,
) -> Option<ProvisionedOrderMetadata> {
    peek_provisioned_result_with_ttl(
        orders_path,
        session_id,
        resolve_secret_key_ttl_secs(),
        current_unix_secs(),
        allow_admin_recovery,
    )
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum CrossFileClaimDirective {
    EvaluateOrClaim,
    ScrubMarkClaimed,
    ScrubRevokedKeepUnclaimedFlag,
    RepairAndScrubExpiredOnly,
}

#[derive(Default)]
struct FileClaimScan {
    matched_count: usize,
    any_claimed: bool,
    any_revoked: bool,
    active_lease: bool,
    has_claimable_secret: bool,
    has_non_tombstone_sub: bool,
}

fn scan_results_file_for_claim(
    orders_path: &str,
    target_path: &str,
    tokens: &SessionMatchTokens,
    ttl_secs: u64,
    now_secs: u64,
) -> std::io::Result<FileClaimScan> {
    let Some(meta) = reject_if_symlink(target_path, "read")? else {
        return Ok(FileClaimScan::default());
    };
    let fallback_mtime = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_secs())
        .unwrap_or(now_secs);
    let raw = read_non_symlink_bytes_zeroizing(target_path)?;
    if raw.is_empty() {
        return Ok(FileClaimScan::default());
    }
    let mut scan = FileClaimScan::default();
    for line in split_nonempty_byte_lines(&raw) {
        let clean = trim_nul_and_ascii_ws_bytes(line);
        if clean.is_empty() || clean.contains(&0) || !line_may_match_sid(clean, tokens) {
            continue;
        }
        let Ok(line_str) = std::str::from_utf8(clean) else {
            continue;
        };
        let Some(mut val) = parse_results_json_line(orders_path, line_str) else {
            continue;
        };
        if tokens.matches_json_session(&val) {
            scan.matched_count += 1;
            let claimed = val
                .get("secret_key_claimed")
                .and_then(serde_json::Value::as_bool)
                .unwrap_or(false);
            let revoked = val
                .get("revoked")
                .and_then(serde_json::Value::as_bool)
                .unwrap_or(false);
            scan.any_claimed |= claimed;
            scan.any_revoked |= revoked;
            if let Some(lease_ts) = val
                .get("secret_key_claiming_at")
                .and_then(serde_json::Value::as_u64)
                && now_secs.saturating_sub(lease_ts) < CLAIM_IN_FLIGHT_LEASE_SECS
            {
                scan.active_lease = true;
            }
            let order_type = val["order_type"]
                .as_str()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("subscription");
            let is_sub = order_type.eq_ignore_ascii_case("subscription");
            let is_tombstone = val
                .get("tombstone")
                .and_then(serde_json::Value::as_bool)
                .unwrap_or(false);
            if is_sub && !is_tombstone {
                scan.has_non_tombstone_sub = true;
            }
            let prov_at = val
                .get("provisioned_at")
                .and_then(serde_json::Value::as_u64)
                .unwrap_or(fallback_mtime);
            if is_sub
                && !is_tombstone
                && now_secs.saturating_sub(prov_at) <= ttl_secs
                && val
                    .get("secret_key")
                    .and_then(serde_json::Value::as_str)
                    .is_some_and(|s| !s.is_empty())
            {
                scan.has_claimable_secret = true;
            }
        }
        zeroize_json_value(&mut val);
    }
    Ok(scan)
}

#[allow(clippy::too_many_arguments)]
fn claim_or_scrub_in_results_file_locked(
    orders_path: &str,
    target_path: &str,
    mut cache_opt: Option<&mut ResultsCacheState>,
    tokens: &SessionMatchTokens,
    ttl_secs: u64,
    now_secs: u64,
    allow_admin_recovery: bool,
    directive: CrossFileClaimDirective,
) -> std::io::Result<SecretClaimAttempt> {
    let Some(meta) = reject_if_symlink(target_path, "read")? else {
        if let Some(cache) = cache_opt.as_deref_mut() {
            cache.invalidate();
        }
        return Ok(SecretClaimAttempt::NotFound);
    };
    let fallback_mtime = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_secs())
        .unwrap_or(now_secs);

    let raw = read_non_symlink_bytes_zeroizing(target_path)?;
    if raw.is_empty() {
        if let Some(cache) = cache_opt.as_deref_mut() {
            cache.fingerprint = Some((0, fnv1a64(b"")));
        }
        return Ok(SecretClaimAttempt::NotFound);
    }
    let lacked_trailing_nl = !raw.ends_with(b"\n");
    let raw_lines = split_nonempty_byte_lines(&raw);
    if raw_lines.is_empty() {
        if lacked_trailing_nl {
            write_mode_0600_atomic(target_path, b"")?;
        }
        if let Some(cache) = cache_opt.as_deref_mut() {
            cache.fingerprint = Some((0, fnv1a64(b"")));
        }
        return Ok(SecretClaimAttempt::NotFound);
    }

    let is_cache_verified = cache_opt
        .as_deref()
        .is_some_and(|c| c.fingerprint == Some((raw.len(), fnv1a64(&raw))));
    let mut matched_indices: Vec<usize> = Vec::new();
    let mut any_claimed = false;
    let mut any_revoked = false;
    let mut active_lease = false;
    let mut claimed_secret: Option<Zeroizing<String>> = None;

    for (idx, &line) in raw_lines.iter().enumerate() {
        let clean = trim_nul_and_ascii_ws_bytes(line);
        if clean.is_empty() || clean.contains(&0) || !line_may_match_sid(clean, tokens) {
            continue;
        }
        if let Ok(line_str) = std::str::from_utf8(clean)
            && let Some(mut val) = parse_results_json_line(orders_path, line_str)
        {
            if tokens.matches_json_session(&val) {
                matched_indices.push(idx);
                if val
                    .get("secret_key_claimed")
                    .and_then(serde_json::Value::as_bool)
                    .unwrap_or(false)
                {
                    any_claimed = true;
                }
                if val
                    .get("revoked")
                    .and_then(serde_json::Value::as_bool)
                    .unwrap_or(false)
                {
                    any_revoked = true;
                }
                if let Some(lease_ts) = val
                    .get("secret_key_claiming_at")
                    .and_then(serde_json::Value::as_u64)
                    && now_secs.saturating_sub(lease_ts) < CLAIM_IN_FLIGHT_LEASE_SECS
                {
                    active_lease = true;
                }
                let prov_at = val
                    .get("provisioned_at")
                    .and_then(serde_json::Value::as_u64)
                    .unwrap_or(fallback_mtime);
                if now_secs.saturating_sub(prov_at) <= ttl_secs
                    && let Some(sk) = val
                        .get("secret_key")
                        .and_then(serde_json::Value::as_str)
                        .filter(|s| !s.is_empty())
                {
                    claimed_secret = Some(Zeroizing::new(sk.to_owned()));
                }
            }
            zeroize_json_value(&mut val);
        }
    }

    if any_claimed
        || any_revoked
        || active_lease
        || directive != CrossFileClaimDirective::EvaluateOrClaim
    {
        claimed_secret = None;
    }

    let Some(&target_idx) = matched_indices.last() else {
        drop(raw_lines);
        drop(raw);
        if let Some(cache) = cache_opt {
            let _ = repair_results_jsonl_locked(orders_path, target_path, cache)?;
        }
        return Ok(SecretClaimAttempt::NotFound);
    };

    let mut dirty = lacked_trailing_nl;
    let mut non_target_mutated = lacked_trailing_nl;
    let mut out_attempt: Option<SecretClaimAttempt> = None;
    let mut out_lines: Vec<OutLine<'_>> = Vec::with_capacity(raw_lines.len());

    for (idx, &line) in raw_lines.iter().enumerate() {
        let clean = trim_nul_and_ascii_ws_bytes(line);
        let is_match = matched_indices.binary_search(&idx).is_ok();
        if !is_match
            && can_bypass_json_parse_on_clean_burned_line(
                clean,
                line,
                Some(tokens),
                is_cache_verified,
            )
        {
            out_lines.push(OutLine::Borrowed(clean));
            continue;
        }

        let mut line_mod = clean.len() != line.len();
        if line_mod {
            dirty = true;
            if !is_match {
                non_target_mutated = true;
            }
        }
        let parsed_opt = if clean.is_empty() || clean.contains(&0) {
            None
        } else {
            std::str::from_utf8(clean)
                .ok()
                .and_then(|s| parse_results_json_line(orders_path, s))
        };
        let Some(mut disk_val) = parsed_opt else {
            tracing::warn!(
                "dropping corrupt/truncated record in {target_path} (line {}, {} bytes)",
                idx + 1,
                line.len()
            );
            dirty = true;
            non_target_mutated = true;
            continue;
        };

        let has_secret = disk_val
            .get("secret_key")
            .and_then(serde_json::Value::as_str)
            .is_some_and(|s| !s.is_empty());
        let prov_at = match disk_val
            .get("provisioned_at")
            .and_then(serde_json::Value::as_u64)
        {
            Some(ts) => ts,
            None => {
                if let Some(obj) = disk_val.as_object_mut() {
                    obj.insert(
                        "provisioned_at".to_string(),
                        serde_json::Value::Number(fallback_mtime.into()),
                    );
                    line_mod = true;
                    dirty = true;
                    if !is_match {
                        non_target_mutated = true;
                    }
                }
                fallback_mtime
            }
        };
        if has_secret && now_secs.saturating_sub(prov_at) > ttl_secs {
            if let Some(obj) = disk_val.as_object_mut() {
                scrub_secret_field_in_obj(obj, false);
            }
            line_mod = true;
            dirty = true;
            if !is_match {
                non_target_mutated = true;
            }
        }

        if is_match {
            match directive {
                CrossFileClaimDirective::ScrubMarkClaimed => {
                    let already_line_claimed = disk_val
                        .get("secret_key_claimed")
                        .and_then(serde_json::Value::as_bool)
                        .unwrap_or(false);
                    let had_lease = disk_val.get("secret_key_claiming_at").is_some();
                    if has_secret || !already_line_claimed || had_lease {
                        if let Some(obj) = disk_val.as_object_mut() {
                            scrub_secret_field_in_obj(obj, true);
                        }
                        line_mod = true;
                        dirty = true;
                    }
                    if idx == target_idx {
                        let metadata = extract_metadata_from_disk_val(&disk_val, false, true, true);
                        out_attempt = Some(SecretClaimAttempt::AlreadyClaimed(metadata));
                    }
                }
                CrossFileClaimDirective::ScrubRevokedKeepUnclaimedFlag => {
                    let had_lease = disk_val.get("secret_key_claiming_at").is_some();
                    if (has_secret || had_lease)
                        && let Some(obj) = disk_val.as_object_mut()
                    {
                        scrub_secret_field_in_obj(obj, false);
                        obj.remove("secret_key_claiming_at");
                        line_mod = true;
                        dirty = true;
                    }
                    if idx == target_idx {
                        let line_claimed = disk_val
                            .get("secret_key_claimed")
                            .and_then(serde_json::Value::as_bool)
                            .unwrap_or(false);
                        let mut metadata =
                            extract_metadata_from_disk_val(&disk_val, false, true, line_claimed);
                        metadata.revoked = true;
                        metadata.secret_key_burned = true;
                        metadata.secret_claimable = false;
                        out_attempt = Some(SecretClaimAttempt::Expired(metadata));
                    }
                }
                CrossFileClaimDirective::RepairAndScrubExpiredOnly => {
                    if idx == target_idx {
                        out_attempt = Some(SecretClaimAttempt::ClaimInProgress);
                    }
                }
                CrossFileClaimDirective::EvaluateOrClaim => {
                    let order_type = disk_val["order_type"]
                        .as_str()
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .unwrap_or("subscription");
                    let is_subscription = order_type.eq_ignore_ascii_case("subscription");
                    let is_tombstone = disk_val
                        .get("tombstone")
                        .and_then(serde_json::Value::as_bool)
                        .unwrap_or(false);

                    if claimed_secret.is_some() && is_subscription && !is_tombstone {
                        if let Some(obj) = disk_val.as_object_mut() {
                            scrub_secret_field_in_obj(obj, true);
                        }
                        line_mod = true;
                        dirty = true;
                        if idx == target_idx
                            && let Some(sk) = claimed_secret.take()
                        {
                            let metadata =
                                extract_metadata_from_disk_val(&disk_val, false, true, true);
                            out_attempt = Some(SecretClaimAttempt::Claimed(ClaimedCredentials {
                                metadata,
                                secret_key: sk,
                            }));
                        }
                    } else if idx == target_idx {
                        if any_revoked {
                            let had_lease = disk_val.get("secret_key_claiming_at").is_some();
                            if (has_secret || had_lease)
                                && let Some(obj) = disk_val.as_object_mut()
                            {
                                scrub_secret_field_in_obj(obj, false);
                                obj.remove("secret_key_claiming_at");
                                line_mod = true;
                                dirty = true;
                            }
                            let line_claimed = disk_val
                                .get("secret_key_claimed")
                                .and_then(serde_json::Value::as_bool)
                                .unwrap_or(false);
                            let mut metadata = extract_metadata_from_disk_val(
                                &disk_val,
                                false,
                                true,
                                line_claimed,
                            );
                            metadata.revoked = true;
                            metadata.secret_key_burned = true;
                            metadata.secret_claimable = false;
                            out_attempt = Some(SecretClaimAttempt::Expired(metadata));
                        } else if !is_subscription || any_claimed {
                            let already_line_claimed = disk_val
                                .get("secret_key_claimed")
                                .and_then(serde_json::Value::as_bool)
                                .unwrap_or(false);
                            let had_lease = disk_val.get("secret_key_claiming_at").is_some();
                            if (has_secret || (any_claimed && (!already_line_claimed || had_lease)))
                                && let Some(obj) = disk_val.as_object_mut()
                            {
                                scrub_secret_field_in_obj(obj, any_claimed);
                                line_mod = true;
                                dirty = true;
                            }
                            let metadata =
                                extract_metadata_from_disk_val(&disk_val, false, true, any_claimed);
                            out_attempt = Some(SecretClaimAttempt::AlreadyClaimed(metadata));
                        } else if active_lease {
                            out_attempt = Some(SecretClaimAttempt::ClaimInProgress);
                        } else if is_tombstone {
                            let metadata =
                                extract_metadata_from_disk_val(&disk_val, false, true, false);
                            out_attempt = Some(SecretClaimAttempt::Expired(metadata));
                        } else {
                            let pref_opt = payment_ref_from_disk_val(&disk_val);
                            let has_tid = disk_val["tenant_id"]
                                .as_str()
                                .is_some_and(|s| !s.trim().is_empty());
                            let within_recovery = now_secs.saturating_sub(prov_at)
                                <= UNCLAIMED_SECRET_RECOVERY_WINDOW_SECS;
                            if allow_admin_recovery
                                && has_tid
                                && within_recovery
                                && let Some(payment_ref) = pref_opt
                            {
                                if let Some(obj) = disk_val.as_object_mut() {
                                    scrub_secret_field_in_obj(obj, false);
                                    obj.insert(
                                        "secret_key_claiming_at".to_string(),
                                        serde_json::Value::Number(now_secs.into()),
                                    );
                                }
                                line_mod = true;
                                dirty = true;
                                let metadata =
                                    extract_metadata_from_disk_val(&disk_val, false, true, false);
                                out_attempt = Some(SecretClaimAttempt::NeedsAdminRecovery {
                                    metadata,
                                    payment_ref,
                                });
                            } else {
                                let metadata =
                                    extract_metadata_from_disk_val(&disk_val, false, true, false);
                                out_attempt = Some(SecretClaimAttempt::Expired(metadata));
                            }
                        }
                    } else if any_claimed {
                        let already_line_claimed = disk_val
                            .get("secret_key_claimed")
                            .and_then(serde_json::Value::as_bool)
                            .unwrap_or(false);
                        let had_lease = disk_val.get("secret_key_claiming_at").is_some();
                        if has_secret || !already_line_claimed || had_lease {
                            if let Some(obj) = disk_val.as_object_mut() {
                                scrub_secret_field_in_obj(obj, true);
                            }
                            line_mod = true;
                            dirty = true;
                        }
                    } else if any_revoked {
                        let had_lease = disk_val.get("secret_key_claiming_at").is_some();
                        if (has_secret || had_lease)
                            && let Some(obj) = disk_val.as_object_mut()
                        {
                            scrub_secret_field_in_obj(obj, false);
                            obj.remove("secret_key_claiming_at");
                            line_mod = true;
                            dirty = true;
                        }
                    } else if !active_lease
                        && allow_admin_recovery
                        && is_subscription
                        && !is_tombstone
                        && now_secs.saturating_sub(prov_at) <= UNCLAIMED_SECRET_RECOVERY_WINDOW_SECS
                    {
                        if let Some(obj) = disk_val.as_object_mut() {
                            scrub_secret_field_in_obj(obj, false);
                            obj.insert(
                                "secret_key_claiming_at".to_string(),
                                serde_json::Value::Number(now_secs.into()),
                            );
                        }
                        line_mod = true;
                        dirty = true;
                    }
                }
            }
        }

        if line_mod {
            if let Some(ser) = serialize_results_json_line(orders_path, &disk_val) {
                out_lines.push(OutLine::Owned(ser));
            } else {
                dirty = true;
            }
        } else {
            out_lines.push(OutLine::Borrowed(clean));
        }
        zeroize_json_value(&mut disk_val);
    }

    if dirty {
        let mut out_bytes = Zeroizing::new(Vec::with_capacity(raw.len() + 64));
        for item in &out_lines {
            match item {
                OutLine::Borrowed(b) => out_bytes.extend_from_slice(b),
                OutLine::Owned(s) => out_bytes.extend_from_slice(s.as_bytes()),
            }
            out_bytes.push(b'\n');
        }
        write_mode_0600_atomic(target_path, &out_bytes)?;
        if let Some(cache) = cache_opt {
            if is_cache_verified && !non_target_mutated {
                cache.by_session_id.remove(tokens.pr1_key());
                for item in &out_lines {
                    if let OutLine::Owned(s) = item
                        && let Ok(mut v) = serde_json::from_str::<serde_json::Value>(s)
                    {
                        ingest_val_into_cache_state(cache, &v, fallback_mtime);
                        zeroize_json_value(&mut v);
                    }
                }
                cache.earliest_unburned_secret_prov_at = cache
                    .by_session_id
                    .values()
                    .filter_map(|e| {
                        (!e.any_claimed && !e.any_revoked)
                            .then_some(e.latest_disk_secret_prov_at)
                            .flatten()
                    })
                    .min();
                cache.fingerprint = Some((out_bytes.len(), fnv1a64(&out_bytes)));
            } else {
                *cache = build_cache_from_clean_bytes(orders_path, &out_bytes, fallback_mtime);
            }
        }
    } else if !is_cache_verified && let Some(cache) = cache_opt {
        *cache = build_cache_from_clean_bytes(orders_path, &raw, fallback_mtime);
    }
    Ok(out_attempt.unwrap_or(SecretClaimAttempt::NotFound))
}

/// Atomically claims a provisioned subscription's `secret_key` across `<orders_path>.results.jsonl`
/// and `<orders_path>.results.jsonl.1` for all lines matching `session_id`, copying unmodified
/// non-matching lines verbatim without full-file JSON re-serialization.
pub fn attempt_claim_provisioned_secret_with_ttl(
    orders_path: &str,
    session_id: &str,
    ttl_secs: u64,
    now_secs: u64,
    allow_admin_recovery: bool,
) -> SecretClaimAttempt {
    let sid = session_id.trim();
    if !is_valid_checkout_session_id(sid) {
        return SecretClaimAttempt::NotFound;
    }
    let blind_key = blind_index_key_for_path(orders_path);
    let Some(tokens) = SessionMatchTokens::for_session(&blind_key, sid) else {
        return SecretClaimAttempt::NotFound;
    };
    let results_path = format!("{orders_path}.results.jsonl");
    let results_backup_path = format!("{results_path}.1");
    let primary_exists = match reject_if_symlink(&results_path, "read") {
        Ok(m) => m.is_some(),
        Err(e) => return SecretClaimAttempt::StorageError(e.to_string()),
    };
    let backup_exists = match reject_if_symlink(&results_backup_path, "read") {
        Ok(m) => m.is_some(),
        Err(e) => return SecretClaimAttempt::StorageError(e.to_string()),
    };
    if !primary_exists && !backup_exists {
        return SecretClaimAttempt::NotFound;
    }

    match with_results_file_lock(orders_path, |cache| {
        let backup_exists_now = reject_if_symlink(&results_backup_path, "read")?.is_some();
        let b_scan = if backup_exists_now {
            scan_results_file_for_claim(
                orders_path,
                &results_backup_path,
                &tokens,
                ttl_secs,
                now_secs,
            )?
        } else {
            FileClaimScan::default()
        };

        if b_scan.matched_count == 0 {
            let p_res = claim_or_scrub_in_results_file_locked(
                orders_path,
                &results_path,
                Some(cache),
                &tokens,
                ttl_secs,
                now_secs,
                allow_admin_recovery,
                CrossFileClaimDirective::EvaluateOrClaim,
            )?;
            if backup_exists_now {
                let _ = claim_or_scrub_in_results_file_locked(
                    orders_path,
                    &results_backup_path,
                    None,
                    &tokens,
                    ttl_secs,
                    now_secs,
                    allow_admin_recovery,
                    CrossFileClaimDirective::RepairAndScrubExpiredOnly,
                )?;
            }
            cache.backup = None;
            return Ok(p_res);
        }

        let p_scan =
            scan_results_file_for_claim(orders_path, &results_path, &tokens, ttl_secs, now_secs)?;

        let cross_revoked = p_scan.any_revoked || b_scan.any_revoked;
        let cross_claimed = p_scan.any_claimed || b_scan.any_claimed;
        let cross_active_lease = p_scan.active_lease || b_scan.active_lease;

        let sibling_directive_for = |winner: &SecretClaimAttempt| match winner {
            SecretClaimAttempt::Claimed(_) | SecretClaimAttempt::AlreadyClaimed(_) => {
                CrossFileClaimDirective::ScrubMarkClaimed
            }
            _ => CrossFileClaimDirective::RepairAndScrubExpiredOnly,
        };

        let out = if cross_revoked {
            let p_res = claim_or_scrub_in_results_file_locked(
                orders_path,
                &results_path,
                Some(cache),
                &tokens,
                ttl_secs,
                now_secs,
                allow_admin_recovery,
                CrossFileClaimDirective::ScrubRevokedKeepUnclaimedFlag,
            )?;
            let b_res = if backup_exists_now {
                claim_or_scrub_in_results_file_locked(
                    orders_path,
                    &results_backup_path,
                    None,
                    &tokens,
                    ttl_secs,
                    now_secs,
                    allow_admin_recovery,
                    CrossFileClaimDirective::ScrubRevokedKeepUnclaimedFlag,
                )?
            } else {
                SecretClaimAttempt::NotFound
            };
            if !matches!(p_res, SecretClaimAttempt::NotFound) {
                p_res
            } else {
                b_res
            }
        } else if cross_claimed {
            let p_res = claim_or_scrub_in_results_file_locked(
                orders_path,
                &results_path,
                Some(cache),
                &tokens,
                ttl_secs,
                now_secs,
                allow_admin_recovery,
                CrossFileClaimDirective::ScrubMarkClaimed,
            )?;
            let b_res = if backup_exists_now {
                claim_or_scrub_in_results_file_locked(
                    orders_path,
                    &results_backup_path,
                    None,
                    &tokens,
                    ttl_secs,
                    now_secs,
                    allow_admin_recovery,
                    CrossFileClaimDirective::ScrubMarkClaimed,
                )?
            } else {
                SecretClaimAttempt::NotFound
            };
            if !matches!(p_res, SecretClaimAttempt::NotFound) {
                p_res
            } else {
                b_res
            }
        } else if cross_active_lease {
            let _ = claim_or_scrub_in_results_file_locked(
                orders_path,
                &results_path,
                Some(cache),
                &tokens,
                ttl_secs,
                now_secs,
                allow_admin_recovery,
                CrossFileClaimDirective::RepairAndScrubExpiredOnly,
            )?;
            if backup_exists_now {
                let _ = claim_or_scrub_in_results_file_locked(
                    orders_path,
                    &results_backup_path,
                    None,
                    &tokens,
                    ttl_secs,
                    now_secs,
                    allow_admin_recovery,
                    CrossFileClaimDirective::RepairAndScrubExpiredOnly,
                )?;
            }
            SecretClaimAttempt::ClaimInProgress
        } else if !p_scan.has_claimable_secret
            && (b_scan.has_claimable_secret
                || p_scan.matched_count == 0
                || (allow_admin_recovery
                    && !p_scan.has_non_tombstone_sub
                    && b_scan.has_non_tombstone_sub))
        {
            let b_res = if backup_exists_now {
                claim_or_scrub_in_results_file_locked(
                    orders_path,
                    &results_backup_path,
                    None,
                    &tokens,
                    ttl_secs,
                    now_secs,
                    allow_admin_recovery,
                    CrossFileClaimDirective::EvaluateOrClaim,
                )?
            } else {
                SecretClaimAttempt::NotFound
            };
            let sibling_dir = sibling_directive_for(&b_res);
            let _ = claim_or_scrub_in_results_file_locked(
                orders_path,
                &results_path,
                Some(cache),
                &tokens,
                ttl_secs,
                now_secs,
                allow_admin_recovery,
                sibling_dir,
            )?;
            b_res
        } else {
            let p_res = claim_or_scrub_in_results_file_locked(
                orders_path,
                &results_path,
                Some(cache),
                &tokens,
                ttl_secs,
                now_secs,
                allow_admin_recovery,
                CrossFileClaimDirective::EvaluateOrClaim,
            )?;
            if backup_exists_now {
                let sibling_dir = sibling_directive_for(&p_res);
                let _ = claim_or_scrub_in_results_file_locked(
                    orders_path,
                    &results_backup_path,
                    None,
                    &tokens,
                    ttl_secs,
                    now_secs,
                    allow_admin_recovery,
                    sibling_dir,
                )?;
            }
            p_res
        };
        cache.backup = None;
        Ok(out)
    }) {
        // `../s3nomi` indexes `PaymentRefKind::Onboard` in Fjall under unprefixed
        // `blind_index_payment_ref(&blind_key, sid)` (`blind(sid)`), whereas `.results.jsonl`
        // stores kind-prefixed `session_id = blind_kind_marker(&blind_key, "session", sid)`
        // (`blind("session:{sid}")`). Forward the unprefixed `pr1:` token so
        // `POST /_s3nomi/admin/onboard` matches `try_replay_onboard_payment_ref_locked` 1:1
        // while keeping zero plaintext `cs_...` on disk or on the admin HTTP wire.
        Ok(SecretClaimAttempt::NeedsAdminRecovery {
            metadata,
            payment_ref,
        }) => {
            let aligned_pref = if is_payment_ref_blind_index_token(sid) {
                payment_ref
            } else {
                blind_index_payment_ref(&blind_key, sid).unwrap_or(payment_ref)
            };
            SecretClaimAttempt::NeedsAdminRecovery {
                metadata,
                payment_ref: aligned_pref,
            }
        }
        Ok(res) => res,
        Err(e) => {
            tracing::error!("failed to claim provisioned secret: {e}");
            SecretClaimAttempt::StorageError(e.to_string())
        }
    }
}

/// Atomically claims a provisioned subscription's `secret_key` using configured TTL and current time.
pub fn attempt_claim_provisioned_secret(
    orders_path: &str,
    session_id: &str,
    allow_admin_recovery: bool,
) -> SecretClaimAttempt {
    attempt_claim_provisioned_secret_with_ttl(
        orders_path,
        session_id,
        resolve_secret_key_ttl_secs(),
        current_unix_secs(),
        allow_admin_recovery,
    )
}

fn finalize_admin_secret_claim_in_file_locked(
    orders_path: &str,
    target_path: &str,
    mut cache_opt: Option<&mut ResultsCacheState>,
    tokens: &SessionMatchTokens,
    recovered_access_key: Option<&str>,
    recovered_bucket: Option<&str>,
) -> std::io::Result<(bool, bool)> {
    let Some(meta) = reject_if_symlink(target_path, "read")? else {
        if let Some(cache) = cache_opt.as_deref_mut() {
            cache.invalidate();
        }
        return Ok((false, false));
    };
    let fallback_mtime = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_secs())
        .unwrap_or_else(current_unix_secs);
    let raw = read_non_symlink_bytes_zeroizing(target_path)?;
    if raw.is_empty() {
        if let Some(cache) = cache_opt.as_deref_mut() {
            cache.fingerprint = Some((0, fnv1a64(b"")));
        }
        return Ok((false, false));
    }
    let raw_lines = split_nonempty_byte_lines(&raw);
    let mut matched_any = false;
    let mut already_claimed = false;
    let mut dirty = !raw.is_empty() && !raw.ends_with(b"\n");
    let mut out_lines: Vec<OutLine<'_>> = Vec::with_capacity(raw_lines.len());

    for (idx, line) in raw_lines.into_iter().enumerate() {
        let clean = trim_nul_and_ascii_ws_bytes(line);
        if clean.len() == line.len()
            && !clean.is_empty()
            && !clean.contains(&0)
            && !line_may_match_sid(clean, tokens)
            && std::str::from_utf8(clean).is_ok()
        {
            out_lines.push(OutLine::Borrowed(clean));
            continue;
        }
        let mut line_mod = clean.len() != line.len();
        if line_mod {
            dirty = true;
        }
        let parsed_opt = if clean.is_empty() || clean.contains(&0) {
            None
        } else {
            std::str::from_utf8(clean)
                .ok()
                .and_then(|s| parse_results_json_line(orders_path, s))
        };
        let Some(mut disk_val) = parsed_opt else {
            tracing::warn!(
                "dropping corrupt/truncated record in {target_path} (line {}, {} bytes)",
                idx + 1,
                line.len()
            );
            dirty = true;
            continue;
        };
        if tokens.matches_json_session(&disk_val) {
            matched_any = true;
            let line_claimed = disk_val
                .get("secret_key_claimed")
                .and_then(serde_json::Value::as_bool)
                .unwrap_or(false);
            if line_claimed {
                already_claimed = true;
            }
            let had_secret_or_lease = disk_val.get("secret_key").is_some_and(|v| !v.is_null())
                || disk_val.get("secret_key_claiming_at").is_some();
            if !line_claimed || had_secret_or_lease {
                if let Some(obj) = disk_val.as_object_mut() {
                    if !line_claimed {
                        if let Some(ak) = recovered_access_key.filter(|s| !s.is_empty()) {
                            obj.insert(
                                "access_key".to_owned(),
                                serde_json::Value::String(ak.to_owned()),
                            );
                        }
                        if let Some(bucket) = recovered_bucket.filter(|s| !s.is_empty()) {
                            obj.insert(
                                "bucket".to_owned(),
                                serde_json::Value::String(bucket.to_owned()),
                            );
                        }
                    }
                    scrub_secret_field_in_obj(obj, true);
                }
                line_mod = true;
                dirty = true;
            }
        }
        if line_mod {
            if let Some(ser) = serialize_results_json_line(orders_path, &disk_val) {
                out_lines.push(OutLine::Owned(ser));
            }
        } else {
            out_lines.push(OutLine::Borrowed(clean));
        }
        zeroize_json_value(&mut disk_val);
    }

    if dirty {
        let mut out_bytes = Zeroizing::new(Vec::with_capacity(raw.len() + 64));
        for item in &out_lines {
            match item {
                OutLine::Borrowed(b) => out_bytes.extend_from_slice(b),
                OutLine::Owned(s) => out_bytes.extend_from_slice(s.as_bytes()),
            }
            out_bytes.push(b'\n');
        }
        write_mode_0600_atomic(target_path, &out_bytes)?;
        if let Some(cache) = cache_opt {
            *cache = build_cache_from_clean_bytes(orders_path, &out_bytes, fallback_mtime);
        }
    }
    Ok((matched_any, already_claimed))
}

/// Marks an admin-recovered subscription secret as permanently claimed (`secret_key_claimed: true`)
/// across all matching records in `<orders_path>.results.jsonl` and `<orders_path>.results.jsonl.1`
/// (copying non-matching lines verbatim), updating `access_key` and `bucket` when cold-DR recovery
/// minted fresh replacements. Returns `Ok(false)` if another caller already finalized the claim
/// (still persisting any pending duplicate-line secret scrubs!).
pub fn finalize_admin_secret_claim(
    orders_path: &str,
    session_id: &str,
    recovered_access_key: Option<&str>,
    recovered_bucket: Option<&str>,
) -> std::io::Result<bool> {
    let sid = session_id.trim();
    if !is_valid_checkout_session_id(sid) {
        return Ok(false);
    }
    let blind_key = blind_index_key_for_path(orders_path);
    let Some(tokens) = SessionMatchTokens::for_session(&blind_key, sid) else {
        return Ok(false);
    };
    let results_path = format!("{orders_path}.results.jsonl");
    let results_backup_path = format!("{results_path}.1");
    with_results_file_lock(orders_path, |cache| {
        let (m1, a1) = finalize_admin_secret_claim_in_file_locked(
            orders_path,
            &results_path,
            Some(cache),
            &tokens,
            recovered_access_key,
            recovered_bucket,
        )?;
        let (m2, a2) = finalize_admin_secret_claim_in_file_locked(
            orders_path,
            &results_backup_path,
            None,
            &tokens,
            recovered_access_key,
            recovered_bucket,
        )?;
        cache.backup = None;
        Ok((m1 || m2) && !(a1 || a2))
    })
}

fn abort_admin_secret_claim_in_file_locked(
    orders_path: &str,
    target_path: &str,
    mut cache_opt: Option<&mut ResultsCacheState>,
    tokens: &SessionMatchTokens,
    mark_unrecoverable: bool,
) -> std::io::Result<()> {
    let Some(meta) = reject_if_symlink(target_path, "read")? else {
        if let Some(cache) = cache_opt.as_deref_mut() {
            cache.invalidate();
        }
        return Ok(());
    };
    let fallback_mtime = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_secs())
        .unwrap_or_else(current_unix_secs);
    let raw = read_non_symlink_bytes_zeroizing(target_path)?;
    if raw.is_empty() {
        if let Some(cache) = cache_opt.as_deref_mut() {
            cache.fingerprint = Some((0, fnv1a64(b"")));
        }
        return Ok(());
    }
    let raw_lines = split_nonempty_byte_lines(&raw);
    let mut dirty = !raw.is_empty() && !raw.ends_with(b"\n");
    let mut out_lines: Vec<OutLine<'_>> = Vec::with_capacity(raw_lines.len());

    for (idx, line) in raw_lines.into_iter().enumerate() {
        let clean = trim_nul_and_ascii_ws_bytes(line);
        if clean.len() == line.len()
            && !clean.is_empty()
            && !clean.contains(&0)
            && !line_may_match_sid(clean, tokens)
            && std::str::from_utf8(clean).is_ok()
        {
            out_lines.push(OutLine::Borrowed(clean));
            continue;
        }
        let mut line_mod = clean.len() != line.len();
        if line_mod {
            dirty = true;
        }
        let parsed_opt = if clean.is_empty() || clean.contains(&0) {
            None
        } else {
            std::str::from_utf8(clean)
                .ok()
                .and_then(|s| parse_results_json_line(orders_path, s))
        };
        let Some(mut disk_val) = parsed_opt else {
            tracing::warn!(
                "dropping corrupt/truncated record in {target_path} (line {}, {} bytes)",
                idx + 1,
                line.len()
            );
            dirty = true;
            continue;
        };
        if tokens.matches_json_session(&disk_val)
            && let Some(obj) = disk_val.as_object_mut()
        {
            if obj.remove("secret_key_claiming_at").is_some() {
                line_mod = true;
                dirty = true;
            }
            if mark_unrecoverable {
                obj.insert(
                    "secret_key_claimed".to_string(),
                    serde_json::Value::Bool(true),
                );
                line_mod = true;
                dirty = true;
            }
        }
        if line_mod {
            if let Some(ser) = serialize_results_json_line(orders_path, &disk_val) {
                out_lines.push(OutLine::Owned(ser));
            }
        } else {
            out_lines.push(OutLine::Borrowed(clean));
        }
        zeroize_json_value(&mut disk_val);
    }

    if dirty {
        let mut out_bytes = Zeroizing::new(Vec::with_capacity(raw.len() + 64));
        for item in &out_lines {
            match item {
                OutLine::Borrowed(b) => out_bytes.extend_from_slice(b),
                OutLine::Owned(s) => out_bytes.extend_from_slice(s.as_bytes()),
            }
            out_bytes.push(b'\n');
        }
        write_mode_0600_atomic(target_path, &out_bytes)?;
        if let Some(cache) = cache_opt {
            *cache = build_cache_from_clean_bytes(orders_path, &out_bytes, fallback_mtime);
        }
    }
    Ok(())
}

/// Releases an in-flight `secret_key_claiming_at` lease after a failed admin-recovery attempt
/// (optionally marking `secret_key_claimed: true` on permanent deactivation/rejection) across
/// `.results.jsonl` and `.results.jsonl.1`.
pub fn abort_admin_secret_claim(orders_path: &str, session_id: &str, mark_unrecoverable: bool) {
    let sid = session_id.trim();
    if !is_valid_checkout_session_id(sid) {
        return;
    }
    let blind_key = blind_index_key_for_path(orders_path);
    let Some(tokens) = SessionMatchTokens::for_session(&blind_key, sid) else {
        return;
    };
    let results_path = format!("{orders_path}.results.jsonl");
    let results_backup_path = format!("{results_path}.1");
    if let Err(e) = with_results_file_lock(orders_path, |cache| {
        abort_admin_secret_claim_in_file_locked(
            orders_path,
            &results_path,
            Some(cache),
            &tokens,
            mark_unrecoverable,
        )?;
        let res = abort_admin_secret_claim_in_file_locked(
            orders_path,
            &results_backup_path,
            None,
            &tokens,
            mark_unrecoverable,
        );
        cache.backup = None;
        res
    }) {
        tracing::error!("failed to release in-flight secret claim lease: {e}");
    }
}

fn revoke_in_results_file_locked(
    orders_path: &str,
    target_path: &str,
    mut cache_opt: Option<&mut ResultsCacheState>,
    cid: Option<&str>,
    ak: Option<&str>,
    tokens_opt: Option<&SessionMatchTokens>,
) -> std::io::Result<usize> {
    let Some(meta) = reject_if_symlink(target_path, "write")? else {
        if let Some(cache) = cache_opt.as_deref_mut() {
            cache.invalidate();
        }
        return Ok(0);
    };
    let fallback_mtime = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_secs())
        .unwrap_or_else(current_unix_secs);

    let raw = read_non_symlink_bytes_zeroizing(target_path)?;
    if raw.is_empty() {
        if let Some(cache) = cache_opt.as_deref_mut() {
            cache.fingerprint = Some((0, fnv1a64(b"")));
        }
        return Ok(0);
    }
    let raw_lines = split_nonempty_byte_lines(&raw);
    let mut dirty = !raw.ends_with(b"\n");
    let mut revoked_count = 0usize;
    let mut out_lines: Vec<OutLine<'_>> = Vec::with_capacity(raw_lines.len());

    for (idx, line) in raw_lines.into_iter().enumerate() {
        let clean = trim_nul_and_ascii_ws_bytes(line);
        let may_match = clean.contains(&b'\\')
            || cid.is_some_and(|c| contains_bytes(clean, c.as_bytes()))
            || ak.is_some_and(|a| {
                clean
                    .windows(a.len())
                    .any(|w| w.eq_ignore_ascii_case(a.as_bytes()))
            })
            || tokens_opt.is_some_and(|t| t.line_may_match(clean));
        if clean.len() == line.len()
            && !clean.is_empty()
            && !clean.contains(&0)
            && !may_match
            && std::str::from_utf8(clean).is_ok()
        {
            out_lines.push(OutLine::Borrowed(clean));
            continue;
        }
        let mut line_mod = clean.len() != line.len();
        if line_mod {
            dirty = true;
        }
        let parsed_opt = if clean.is_empty() || clean.contains(&0) {
            None
        } else {
            std::str::from_utf8(clean)
                .ok()
                .and_then(|s| parse_results_json_line(orders_path, s))
        };
        let Some(mut disk_val) = parsed_opt else {
            tracing::warn!(
                "dropping corrupt/truncated record in {target_path} (line {}, {} bytes)",
                idx + 1,
                line.len()
            );
            dirty = true;
            continue;
        };

        let ot = disk_val["order_type"]
            .as_str()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("subscription");
        let sid_matches = tokens_opt.is_some_and(|t| t.matches_json_session(&disk_val));
        let tenant_matches = cid.is_some_and(|c| {
            disk_val["tenant_id"]
                .as_str()
                .map(str::trim)
                .is_some_and(|t| t == c)
        });
        let ak_matches = ak.is_some_and(|a| {
            disk_val["access_key"]
                .as_str()
                .map(str::trim)
                .is_some_and(|k| k.eq_ignore_ascii_case(a))
        });
        let is_sub_or_renewal = !ot.eq_ignore_ascii_case("topup");

        if sid_matches || (is_sub_or_renewal && (tenant_matches || ak_matches)) {
            let already_revoked = disk_val
                .get("revoked")
                .and_then(serde_json::Value::as_bool)
                .unwrap_or(false);
            let had_secret_or_lease = disk_val.get("secret_key").is_some_and(|v| !v.is_null())
                || disk_val.get("secret_key_claiming_at").is_some();
            if !already_revoked || had_secret_or_lease {
                if let Some(obj) = disk_val.as_object_mut() {
                    scrub_secret_field_in_obj(obj, true);
                    obj.insert("revoked".to_string(), serde_json::Value::Bool(true));
                }
                line_mod = true;
                dirty = true;
                revoked_count += 1;
            }
        }

        if line_mod {
            if let Some(ser) = serialize_results_json_line(orders_path, &disk_val) {
                out_lines.push(OutLine::Owned(ser));
            }
        } else {
            out_lines.push(OutLine::Borrowed(clean));
        }
        zeroize_json_value(&mut disk_val);
    }

    if dirty {
        let mut out_bytes = Zeroizing::new(Vec::with_capacity(raw.len() + 64));
        for item in &out_lines {
            match item {
                OutLine::Borrowed(b) => out_bytes.extend_from_slice(b),
                OutLine::Owned(s) => out_bytes.extend_from_slice(s.as_bytes()),
            }
            out_bytes.push(b'\n');
        }
        write_mode_0600_atomic(target_path, &out_bytes)?;
        if let Some(cache) = cache_opt {
            *cache = build_cache_from_clean_bytes(orders_path, &out_bytes, fallback_mtime);
        }
    }
    Ok(revoked_count)
}

/// Immediately burns and marks `"revoked": true` across all provisioned records in
/// `<orders_path>.results.jsonl` and `<orders_path>.results.jsonl.1` matching a deactivated tenant
/// (`customer_id`), `access_key_id`, or `target_session_id` (and transitions any matching
/// `"awaiting_payment"` session in `<orders_path>.awaiting.jsonl` to `"failed"`).
pub fn revoke_provisioned_secrets_for_deactivation(
    orders_path: &str,
    customer_id: Option<&str>,
    access_key_id: Option<&str>,
    target_session_id: Option<&str>,
) -> std::io::Result<usize> {
    let cid = customer_id.map(str::trim).filter(|s| !s.is_empty());
    let ak = access_key_id.map(str::trim).filter(|s| !s.is_empty());
    let tsid = target_session_id
        .map(str::trim)
        .filter(|s| is_valid_checkout_session_id(s));
    if cid.is_none() && ak.is_none() && tsid.is_none() {
        return Ok(0);
    }

    if let Some(sid) = tsid
        && let Ok(Some((AsyncOrderState::AwaitingPayment, _, ot))) =
            try_find_awaiting_async_order_details(orders_path, sid)
    {
        record_awaiting_async_order(orders_path, sid, &ot, "failed")?;
    }

    let blind_key = blind_index_key_for_path(orders_path);
    let tokens_opt = tsid.and_then(|s| SessionMatchTokens::for_session(&blind_key, s));
    let results_path = format!("{orders_path}.results.jsonl");
    let results_backup_path = format!("{results_path}.1");
    let primary_exists = reject_if_symlink(&results_path, "write")?.is_some();
    let backup_exists = reject_if_symlink(&results_backup_path, "write")?.is_some();
    if !primary_exists && !backup_exists {
        return Ok(0);
    }

    with_results_file_lock(orders_path, |cache| {
        let c1 = revoke_in_results_file_locked(
            orders_path,
            &results_path,
            Some(cache),
            cid,
            ak,
            tokens_opt.as_ref(),
        )?;
        let c2 = revoke_in_results_file_locked(
            orders_path,
            &results_backup_path,
            None,
            cid,
            ak,
            tokens_opt.as_ref(),
        )?;
        cache.backup = None;
        Ok(c1 + c2)
    })
}

fn record_rotated_key_in_file_locked(
    orders_path: &str,
    target_path: &str,
    mut cache_opt: Option<&mut ResultsCacheState>,
    tid: Option<&str>,
    old_ak: &str,
    new_ak: &str,
) -> std::io::Result<usize> {
    let Some(meta) = reject_if_symlink(target_path, "write")? else {
        if let Some(cache) = cache_opt.as_deref_mut() {
            cache.invalidate();
        }
        return Ok(0);
    };
    let fallback_mtime = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_secs())
        .unwrap_or_else(current_unix_secs);

    let raw = read_non_symlink_bytes_zeroizing(target_path)?;
    if raw.is_empty() {
        if let Some(cache) = cache_opt.as_deref_mut() {
            cache.fingerprint = Some((0, fnv1a64(b"")));
        }
        return Ok(0);
    }
    let raw_lines = split_nonempty_byte_lines(&raw);
    let mut dirty = !raw.ends_with(b"\n");
    let mut updated_count = 0usize;
    let mut out_lines: Vec<OutLine<'_>> = Vec::with_capacity(raw_lines.len());

    for (idx, line) in raw_lines.into_iter().enumerate() {
        let clean = trim_nul_and_ascii_ws_bytes(line);
        let may_match = clean.contains(&b'\\')
            || tid.is_some_and(|t| contains_bytes(clean, t.as_bytes()))
            || (!old_ak.is_empty()
                && clean
                    .windows(old_ak.len())
                    .any(|w| w.eq_ignore_ascii_case(old_ak.as_bytes())));
        if clean.len() == line.len()
            && !clean.is_empty()
            && !clean.contains(&0)
            && !may_match
            && std::str::from_utf8(clean).is_ok()
        {
            out_lines.push(OutLine::Borrowed(clean));
            continue;
        }
        let mut line_mod = clean.len() != line.len();
        if line_mod {
            dirty = true;
        }
        let parsed_opt = if clean.is_empty() || clean.contains(&0) {
            None
        } else {
            std::str::from_utf8(clean)
                .ok()
                .and_then(|s| parse_results_json_line(orders_path, s))
        };
        let Some(mut disk_val) = parsed_opt else {
            tracing::warn!(
                "dropping corrupt/truncated record in {target_path} (line {}, {} bytes)",
                idx + 1,
                line.len()
            );
            dirty = true;
            continue;
        };

        let ot = disk_val["order_type"]
            .as_str()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("subscription");
        let is_tombstone = disk_val
            .get("tombstone")
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(false);
        let ak_matches = !old_ak.is_empty()
            && disk_val["access_key"]
                .as_str()
                .map(str::trim)
                .is_some_and(|k| k.eq_ignore_ascii_case(old_ak));
        let tenant_matches = tid.is_some_and(|t| {
            disk_val["tenant_id"]
                .as_str()
                .map(str::trim)
                .is_some_and(|dt| dt == t)
        });
        let is_sub_or_renewal = !ot.eq_ignore_ascii_case("topup");

        if !is_tombstone && (ak_matches || (is_sub_or_renewal && tenant_matches)) {
            let already_claimed = disk_val
                .get("secret_key_claimed")
                .and_then(serde_json::Value::as_bool)
                .unwrap_or(false);
            let had_secret_or_lease = disk_val.get("secret_key").is_some_and(|v| !v.is_null())
                || disk_val.get("secret_key_claiming_at").is_some();
            let ak_needs_update = !new_ak.is_empty()
                && disk_val["access_key"]
                    .as_str()
                    .map(str::trim)
                    .is_some_and(|cur| cur != new_ak);
            if !already_claimed || had_secret_or_lease || ak_needs_update {
                if let Some(obj) = disk_val.as_object_mut() {
                    scrub_secret_field_in_obj(obj, true);
                    if ak_needs_update {
                        obj.insert(
                            "access_key".to_string(),
                            serde_json::Value::String(new_ak.to_owned()),
                        );
                    }
                }
                line_mod = true;
                dirty = true;
                updated_count += 1;
            }
        }

        if line_mod {
            if let Some(ser) = serialize_results_json_line(orders_path, &disk_val) {
                out_lines.push(OutLine::Owned(ser));
            }
        } else {
            out_lines.push(OutLine::Borrowed(clean));
        }
        zeroize_json_value(&mut disk_val);
    }

    if dirty {
        let mut out_bytes = Zeroizing::new(Vec::with_capacity(raw.len() + 64));
        for item in &out_lines {
            match item {
                OutLine::Borrowed(b) => out_bytes.extend_from_slice(b),
                OutLine::Owned(s) => out_bytes.extend_from_slice(s.as_bytes()),
            }
            out_bytes.push(b'\n');
        }
        write_mode_0600_atomic(target_path, &out_bytes)?;
        if let Some(cache) = cache_opt {
            *cache = build_cache_from_clean_bytes(orders_path, &out_bytes, fallback_mtime);
        }
    }
    Ok(updated_count)
}

/// Atomically scrubs any unburned plaintext `secret_key` across `<orders_path>.results.jsonl` and
/// `<orders_path>.results.jsonl.1` belonging to `old_access_key` (or `tenant_id` on
/// subscription/renewal entries), marks `secret_key_claimed = true`, and updates `"access_key"`
/// to `new_access_key` without marking the account `revoked`.
pub fn record_rotated_key_in_results(
    orders_path: &str,
    tenant_id: Option<&str>,
    old_access_key: &str,
    new_access_key: &str,
) -> std::io::Result<usize> {
    let tid = tenant_id.map(str::trim).filter(|s| !s.is_empty());
    let old_ak = old_access_key.trim();
    let new_ak = new_access_key.trim();
    if old_ak.is_empty() && tid.is_none() {
        return Ok(0);
    }

    let results_path = format!("{orders_path}.results.jsonl");
    let results_backup_path = format!("{results_path}.1");
    let primary_exists = reject_if_symlink(&results_path, "write")?.is_some();
    let backup_exists = reject_if_symlink(&results_backup_path, "write")?.is_some();
    if !primary_exists && !backup_exists {
        return Ok(0);
    }

    with_results_file_lock(orders_path, |cache| {
        let u1 = record_rotated_key_in_file_locked(
            orders_path,
            &results_path,
            Some(cache),
            tid,
            old_ak,
            new_ak,
        )?;
        let u2 = record_rotated_key_in_file_locked(
            orders_path,
            &results_backup_path,
            None,
            tid,
            old_ak,
            new_ak,
        )?;
        cache.backup = None;
        Ok(u1 + u2)
    })
}

/// Records an asynchronous-payment checkout session state (`"awaiting_payment"` or `"failed"`)
/// in `<orders_path>.awaiting.jsonl` (mode `0600`, `O_NOFOLLOW`), deduplicating existing entries
/// for `session_id` and bounding file growth.
pub fn record_awaiting_async_order(
    orders_path: &str,
    session_id: &str,
    order_type: &str,
    status: &str,
) -> std::io::Result<()> {
    record_awaiting_async_order_at(
        orders_path,
        session_id,
        order_type,
        status,
        current_unix_secs(),
    )
}

fn record_awaiting_async_order_at(
    orders_path: &str,
    session_id: &str,
    order_type: &str,
    status: &str,
    updated_at: u64,
) -> std::io::Result<()> {
    use std::io::Write;
    let sid = session_id.trim();
    if !is_valid_checkout_session_id(sid) {
        return Ok(());
    }
    let policy = policy_for_path(orders_path);
    let blind_key = blind_index_key_for_path(orders_path);
    let Some(blinded_sid) = blind_kind_marker(&blind_key, "session", sid) else {
        return Ok(());
    };
    let tokens = SessionMatchTokens {
        pr1_session: blinded_sid.clone(),
    };
    let awaiting_path = format!("{orders_path}.awaiting.jsonl");
    with_results_file_lock(orders_path, |_| {
        let existed_before = match std::fs::symlink_metadata(&awaiting_path) {
            Ok(m) if m.file_type().is_symlink() => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!("refusing to write symlink at {awaiting_path}"),
                ));
            }
            Ok(_) => true,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
            Err(e) => return Err(e),
        };
        ensure_parent_dirs_synced(&awaiting_path)?;
        let new_line = serde_json::json!({
            "session_id": blinded_sid,
            "order_type": order_type,
            "status": status,
            "updated_at": updated_at,
        });
        let encoded = format!("{new_line}\n");

        if existed_before {
            let raw = read_non_symlink_bytes_zeroizing(&awaiting_path)?;
            let lines = split_nonempty_byte_lines(&raw);
            let needs_rewrite = !raw.ends_with(b"\n")
                || raw.contains(&0)
                || lines.len() >= policy.max_awaiting_entries
                || lines.iter().any(|l| line_may_match_sid(l, &tokens));
            if needs_rewrite {
                let mut kept: Vec<(AwaitingEntryTier, &[u8])> = Vec::with_capacity(lines.len());
                let mut existing_is_eea = false;
                for l in &lines {
                    let clean = trim_nul_and_ascii_ws_bytes(l);
                    if clean.is_empty() || clean.contains(&0) {
                        continue;
                    }
                    let Ok(s) = std::str::from_utf8(clean) else {
                        continue;
                    };
                    let Ok(mut v) = serde_json::from_str::<serde_json::Value>(s) else {
                        continue;
                    };
                    if !v.is_object() {
                        zeroize_json_value(&mut v);
                        continue;
                    }
                    let tier = classify_awaiting_tier(v["status"].as_str().unwrap_or(""));
                    let is_refund_tombstone = tier == AwaitingEntryTier::RefundTombstone;
                    let is_secretless = tier == AwaitingEntryTier::Secretless;
                    let is_same = line_may_match_sid(clean, &tokens)
                        && (tokens.matches_json_session(&v)
                            || (is_refund_tombstone
                                && v["payment_refs"].as_array().is_some_and(|arr| {
                                    arr.iter().any(|x| {
                                        x.as_str().is_some_and(|r| tokens.matches_token(r))
                                    })
                                })));
                    zeroize_json_value(&mut v);
                    if is_same {
                        if is_refund_tombstone {
                            // Never downgrade an existing refund tombstone (`refunded_eea_excluded`
                            // or `refunded_prepaid_cap_exceeded`) to `"awaiting_payment"` or `"failed"`.
                            existing_is_eea = true;
                            kept.push((tier, clean));
                        } else if is_secretless {
                            // Always preserve `"secretless_topup"` markers without blocking async payment updates.
                            kept.push((tier, clean));
                        }
                        continue;
                    }
                    kept.push((tier, clean));
                }
                let max_prior = if existing_is_eea {
                    policy.max_awaiting_entries
                } else {
                    policy.max_awaiting_entries.saturating_sub(1)
                };
                let (bounded, _) =
                    bounded_awaiting_slices(&kept, max_prior, MAX_AWAITING_REFUND_TOMBSTONES);
                let mut out = Zeroizing::new(Vec::with_capacity(raw.len() + encoded.len()));
                for slice in bounded {
                    out.extend_from_slice(slice);
                    out.push(b'\n');
                }
                if !existing_is_eea {
                    out.extend_from_slice(encoded.as_bytes());
                }
                return write_mode_0600_atomic(&awaiting_path, &out);
            }
        }

        let mut opts = std::fs::OpenOptions::new();
        opts.create(true).write(true).append(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
        }
        let mut f = opts.open(&awaiting_path)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            f.set_permissions(std::fs::Permissions::from_mode(0o600))?;
        }
        let prev_len = f.metadata()?.len();
        if let Err(write_err) = f.write_all(encoded.as_bytes()) {
            let _ = f.set_len(prev_len);
            let _ = f.sync_all();
            return Err(write_err);
        }
        if !existed_before {
            f.sync_all()?;
            drop(f);
            sync_parent_dir(&awaiting_path)
        } else {
            f.sync_data()
        }
    })
}

/// Durably appends or updates a `pr1:`-blinded `"refunded_eea_excluded"` tombstone in
/// `<orders_path>.awaiting.jsonl` (mode `0600`, `O_NOFOLLOW`, `sync_all`, parent-dir `fsync`),
/// blinding `session_id` and every correlated payment reference (`pi_...`, `ch_...`, `in_...`,
/// `sub_...`) while never persisting plaintext Stripe IDs.
pub fn record_refunded_eea_excluded(
    orders_path: &str,
    session_id: &str,
    order_type: &str,
    refs: &[&str],
    refund_state: &str,
) -> std::io::Result<()> {
    record_refund_tombstone_at(
        orders_path,
        session_id,
        order_type,
        AWAITING_STATUS_REFUNDED_EEA,
        refs,
        refund_state,
        current_unix_secs(),
    )
}

/// Durably appends or updates a `pr1:`-blinded `"refunded_prepaid_cap_exceeded"` tombstone in
/// `<orders_path>.awaiting.jsonl` (mode `0600`, `O_NOFOLLOW`, `sync_all`, parent-dir `fsync`),
/// blinding `session_id` and every correlated payment reference (`pi_...`, `ch_...`, `in_...`,
/// `sub_...`) while never persisting plaintext Stripe IDs.
pub fn record_refunded_prepaid_cap_exceeded(
    orders_path: &str,
    session_id: &str,
    order_type: &str,
    refs: &[&str],
    refund_state: &str,
) -> std::io::Result<()> {
    record_refund_tombstone_at(
        orders_path,
        session_id,
        order_type,
        AWAITING_STATUS_REFUNDED_PREPAID_CAP,
        refs,
        refund_state,
        current_unix_secs(),
    )
}

fn push_unique_blinded_ref(blind_key: &[u8; 32], out: &mut Vec<String>, raw_ref: &str) {
    let trimmed = raw_ref.trim();
    if trimmed.is_empty() {
        return;
    }
    let tok_opt = if trimmed.starts_with("cs_") {
        blind_kind_marker(blind_key, "session", trimmed)
    } else {
        blind_index_payment_ref(blind_key, trimmed)
    };
    if let Some(tok) = tok_opt
        && !out.iter().any(|existing| existing == &tok)
    {
        out.push(tok);
    }
}

fn record_refund_tombstone_at(
    orders_path: &str,
    session_id: &str,
    order_type: &str,
    tombstone_status: &str,
    refs: &[&str],
    refund_state: &str,
    updated_at: u64,
) -> std::io::Result<()> {
    let sid = session_id.trim();
    if !is_valid_checkout_session_id(sid) {
        return Ok(());
    }
    let policy = policy_for_path(orders_path);
    let blind_key = blind_index_key_for_path(orders_path);
    let Some(blinded_sid) = blind_kind_marker(&blind_key, "session", sid) else {
        return Ok(());
    };
    let tokens = SessionMatchTokens {
        pr1_session: blinded_sid.clone(),
    };
    let awaiting_path = format!("{orders_path}.awaiting.jsonl");

    let mut merged_refs: Vec<String> = Vec::new();
    push_unique_blinded_ref(&blind_key, &mut merged_refs, sid);
    for r in refs {
        push_unique_blinded_ref(&blind_key, &mut merged_refs, r);
    }

    with_results_file_lock(orders_path, |_| {
        let existed_before = match std::fs::symlink_metadata(&awaiting_path) {
            Ok(m) if m.file_type().is_symlink() => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!("refusing to write symlink at {awaiting_path}"),
                ));
            }
            Ok(_) => true,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
            Err(e) => return Err(e),
        };
        ensure_parent_dirs_synced(&awaiting_path)?;

        let mut kept: Vec<(AwaitingEntryTier, Zeroizing<Vec<u8>>)> = Vec::new();
        let mut final_state = refund_state.trim().to_string();
        if final_state.is_empty() {
            final_state = "pending_refund".to_string();
        }
        if existed_before {
            let raw = read_non_symlink_bytes_zeroizing(&awaiting_path)?;
            for l in split_nonempty_byte_lines(&raw) {
                let clean = trim_nul_and_ascii_ws_bytes(l);
                if clean.is_empty() || clean.contains(&0) {
                    continue;
                }
                let Ok(s) = std::str::from_utf8(clean) else {
                    continue;
                };
                let Ok(mut v) = serde_json::from_str::<serde_json::Value>(s) else {
                    continue;
                };
                if !v.is_object() {
                    zeroize_json_value(&mut v);
                    continue;
                }
                let st_str = v["status"].as_str().unwrap_or("");
                let tier = classify_awaiting_tier(st_str);
                let is_refund_tombstone = tier == AwaitingEntryTier::RefundTombstone;
                let is_same_kind = st_str == tombstone_status;
                if tier == AwaitingEntryTier::Secretless {
                    zeroize_json_value(&mut v);
                    kept.push((tier, Zeroizing::new(clean.to_vec())));
                    continue;
                }
                let is_same = tokens.matches_json_session(&v)
                    || (is_refund_tombstone
                        && v["payment_refs"].as_array().is_some_and(|arr| {
                            arr.iter()
                                .any(|x| x.as_str().is_some_and(|r| tokens.matches_token(r)))
                        }));
                if is_same {
                    if is_refund_tombstone && !is_same_kind {
                        // Never overwrite an EEA tombstone with a prepaid-cap tombstone (or vice versa).
                        zeroize_json_value(&mut v);
                        kept.push((tier, Zeroizing::new(clean.to_vec())));
                        continue;
                    }
                    if is_same_kind {
                        if let Some(arr) = v["payment_refs"].as_array() {
                            for item in arr {
                                if let Some(tok) = item.as_str() {
                                    push_unique_blinded_ref(&blind_key, &mut merged_refs, tok);
                                }
                            }
                        }
                        if v["refund_state"].as_str() == Some("completed")
                            && final_state == "pending_refund"
                        {
                            final_state = "completed".to_string();
                        }
                    }
                    zeroize_json_value(&mut v);
                    continue;
                }
                zeroize_json_value(&mut v);
                kept.push((tier, Zeroizing::new(clean.to_vec())));
            }
        }

        let new_line = serde_json::json!({
            "session_id": blinded_sid,
            "order_type": order_type,
            "status": tombstone_status,
            "refund_state": final_state,
            "payment_refs": merged_refs,
            "updated_at": updated_at,
        });
        let encoded = format!("{new_line}\n");

        let refs_slice: Vec<(AwaitingEntryTier, &[u8])> = kept
            .iter()
            .map(|(tier, buf)| (*tier, buf.as_slice()))
            .collect();
        let max_tombstones_prior = MAX_AWAITING_REFUND_TOMBSTONES.saturating_sub(1);
        let (bounded, _) = bounded_awaiting_slices(
            &refs_slice,
            policy.max_awaiting_entries,
            max_tombstones_prior,
        );
        let mut out = Zeroizing::new(Vec::with_capacity(encoded.len() + bounded.len() * 128));
        for slice in bounded {
            out.extend_from_slice(slice);
            out.push(b'\n');
        }
        out.extend_from_slice(encoded.as_bytes());
        write_mode_0600_atomic(&awaiting_path, &out)
    })
}

/// Durably records a `pr1:`-blinded `"secretless_topup"` or `"secretless_renewal"` marker in
/// `<orders_path>.awaiting.jsonl` (mode `0600`, `O_NOFOLLOW`, `sync_all`, parent-dir `fsync`).
pub fn record_secretless_topup_marker(orders_path: &str, session_id: &str) -> std::io::Result<()> {
    record_secretless_order_marker_at(orders_path, session_id, "topup", current_unix_secs())
}

pub fn record_secretless_order_marker(
    orders_path: &str,
    session_id: &str,
    order_type: &str,
) -> std::io::Result<()> {
    record_secretless_order_marker_at(orders_path, session_id, order_type, current_unix_secs())
}

fn record_secretless_order_marker_at(
    orders_path: &str,
    session_id: &str,
    order_type: &str,
    updated_at: u64,
) -> std::io::Result<()> {
    use std::io::Write;
    let sid = session_id.trim();
    if !is_valid_checkout_session_id(sid) {
        return Ok(());
    }
    let (norm_order_type, marker_status) = if order_type.trim().eq_ignore_ascii_case("renewal") {
        ("renewal", "secretless_renewal")
    } else {
        ("topup", "secretless_topup")
    };
    let policy = policy_for_path(orders_path);
    let blind_key = blind_index_key_for_path(orders_path);
    let Some(blinded_sid) = blind_kind_marker(&blind_key, "session", sid) else {
        return Ok(());
    };
    let tokens = SessionMatchTokens {
        pr1_session: blinded_sid.clone(),
    };
    let awaiting_path = format!("{orders_path}.awaiting.jsonl");
    with_results_file_lock(orders_path, |_| {
        let existed_before = match std::fs::symlink_metadata(&awaiting_path) {
            Ok(m) if m.file_type().is_symlink() => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!("refusing to write symlink at {awaiting_path}"),
                ));
            }
            Ok(_) => true,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
            Err(e) => return Err(e),
        };
        ensure_parent_dirs_synced(&awaiting_path)?;
        let new_line = serde_json::json!({
            "session_id": blinded_sid,
            "order_type": norm_order_type,
            "status": marker_status,
            "secret_authenticated": false,
            "updated_at": updated_at,
        });
        let encoded = format!("{new_line}\n");

        if existed_before {
            let raw = read_non_symlink_bytes_zeroizing(&awaiting_path)?;
            let lines = split_nonempty_byte_lines(&raw);
            let needs_rewrite = !raw.ends_with(b"\n")
                || raw.contains(&0)
                || lines.len() >= policy.max_awaiting_entries
                || lines.iter().any(|l| line_may_match_sid(l, &tokens));
            if needs_rewrite {
                let mut kept: Vec<(AwaitingEntryTier, &[u8])> = Vec::with_capacity(lines.len());
                for l in &lines {
                    let clean = trim_nul_and_ascii_ws_bytes(l);
                    if clean.is_empty() || clean.contains(&0) {
                        continue;
                    }
                    let Ok(s) = std::str::from_utf8(clean) else {
                        continue;
                    };
                    let Ok(mut v) = serde_json::from_str::<serde_json::Value>(s) else {
                        continue;
                    };
                    if !v.is_object() {
                        zeroize_json_value(&mut v);
                        continue;
                    }
                    let tier = classify_awaiting_tier(v["status"].as_str().unwrap_or(""));
                    let is_same_secretless = tier == AwaitingEntryTier::Secretless
                        && line_may_match_sid(clean, &tokens)
                        && tokens.matches_json_session(&v);
                    zeroize_json_value(&mut v);
                    if is_same_secretless {
                        continue;
                    }
                    kept.push((tier, clean));
                }
                let max_prior = policy.max_awaiting_entries.saturating_sub(1);
                let (bounded, _) =
                    bounded_awaiting_slices(&kept, max_prior, MAX_AWAITING_REFUND_TOMBSTONES);
                let mut out = Zeroizing::new(Vec::with_capacity(raw.len() + encoded.len()));
                for slice in bounded {
                    out.extend_from_slice(slice);
                    out.push(b'\n');
                }
                out.extend_from_slice(encoded.as_bytes());
                return write_mode_0600_atomic(&awaiting_path, &out);
            }
        }

        let mut opts = std::fs::OpenOptions::new();
        opts.create(true).write(true).append(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
        }
        let mut f = opts.open(&awaiting_path)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            f.set_permissions(std::fs::Permissions::from_mode(0o600))?;
        }
        let prev_len = f.metadata()?.len();
        if let Err(write_err) = f.write_all(encoded.as_bytes()) {
            let _ = f.set_len(prev_len);
            let _ = f.sync_all();
            return Err(write_err);
        }
        if !existed_before {
            f.sync_all()?;
            drop(f);
            sync_parent_dir(&awaiting_path)
        } else {
            f.sync_data()
        }
    })
}

/// Computes a persistent keyed-BLAKE3 digest for a `once:` single-use invitation code
/// bound to `S3NOMI_BLIND_INDEX_KEY` under domain `"s3nomi-once-invite-v1:"`.
pub fn blind_single_use_invite_digest(orders_path: &str, candidate: &str) -> [u8; 32] {
    let blind_key = blind_index_key_for_path(orders_path);
    let msg = Zeroizing::new(format!("s3nomi-once-invite-v1:{}", candidate.trim()));
    let mut hash = blake3::keyed_hash(&blind_key, msg.as_bytes());
    let out = *hash.as_bytes();
    hash.zeroize();
    out
}

fn hex_line_matches_digest_ct(line: &[u8], target_lower_hex: &[u8]) -> bool {
    if line.len() != target_lower_hex.len() {
        return false;
    }
    let mut lower = Zeroizing::new(line.to_vec());
    lower.make_ascii_lowercase();
    bool::from(subtle::ConstantTimeEq::ct_eq(
        lower.as_slice(),
        target_lower_hex,
    ))
}

/// Parses a 64-character ASCII hex digest stored in Stripe `metadata[s3nomi_once_invite_digest]`.
pub fn parse_once_invite_digest_hex(raw: &str) -> Option<[u8; 32]> {
    let trimmed = raw.trim();
    if trimmed.len() != 64 || !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let mut out = [0u8; 32];
    hex::decode_to_slice(trimmed, &mut out).ok()?;
    Some(out)
}

/// Extracts the blinded single-use invite digest (`s3nomi_once_invite_digest`) from a Stripe
/// Checkout Session, PaymentIntent, or Invoice JSON object without ever touching raw invite codes.
pub fn extract_once_invite_digest_from_json(val: &serde_json::Value) -> Option<[u8; 32]> {
    for candidate in [
        val["metadata"][crate::stripe::ONCE_INVITE_DIGEST_META_KEY].as_str(),
        val["payment_intent"]["metadata"][crate::stripe::ONCE_INVITE_DIGEST_META_KEY].as_str(),
        val["subscription_details"]["metadata"][crate::stripe::ONCE_INVITE_DIGEST_META_KEY]
            .as_str(),
        val["subscription_data"]["metadata"][crate::stripe::ONCE_INVITE_DIGEST_META_KEY].as_str(),
        val["payment_intent_data"]["metadata"][crate::stripe::ONCE_INVITE_DIGEST_META_KEY].as_str(),
    ]
    .into_iter()
    .flatten()
    {
        if let Some(d) = parse_once_invite_digest_hex(candidate) {
            return Some(d);
        }
    }
    None
}

/// Read-only check verifying whether a single-use invitation digest has already been permanently
/// burned to mode-`0600` `<orders_path>.invites.used` (`O_NOFOLLOW`, constant-time comparison).
pub fn is_single_use_invite_consumed_on_disk(
    orders_path: &str,
    digest: &[u8; 32],
) -> std::io::Result<bool> {
    let sidecar_path = format!("{orders_path}.invites.used");
    let target_hex = hex::encode(digest);
    with_results_shared_lock(orders_path, |_| {
        match std::fs::symlink_metadata(&sidecar_path) {
            Ok(m) if m.file_type().is_symlink() => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!("refusing to read symlink at {sidecar_path}"),
                ));
            }
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
            Err(e) => return Err(e),
        }
        let raw = read_non_symlink_bytes_zeroizing(&sidecar_path)?;
        let mut found = false;
        for line in raw.split(|&b| b == b'\n').map(trim_nul_and_ascii_ws_bytes) {
            found |= hex_line_matches_digest_ct(line, target_hex.as_bytes());
        }
        Ok(found)
    })
}

/// Atomically records a single-use invitation digest in mode-`0600` `<orders_path>.invites.used`
/// (`O_NOFOLLOW`, `flock(LOCK_EX)`, `sync_all`, parent-dir `fsync`). Returns `Ok(true)` if newly
/// consumed, or `Ok(false)` if already redeemed.
pub fn try_consume_single_use_invite_on_disk(
    orders_path: &str,
    digest: &[u8; 32],
) -> std::io::Result<bool> {
    use std::io::Write;
    let sidecar_path = format!("{orders_path}.invites.used");
    let target_hex = hex::encode(digest);
    with_results_file_lock(orders_path, |_| {
        let existed_before = match std::fs::symlink_metadata(&sidecar_path) {
            Ok(m) if m.file_type().is_symlink() => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!("refusing to write symlink at {sidecar_path}"),
                ));
            }
            Ok(_) => true,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
            Err(e) => return Err(e),
        };
        if existed_before {
            let raw = read_non_symlink_bytes_zeroizing(&sidecar_path)?;
            let mut found = false;
            for line in raw.split(|&b| b == b'\n').map(trim_nul_and_ascii_ws_bytes) {
                found |= hex_line_matches_digest_ct(line, target_hex.as_bytes());
            }
            if found {
                return Ok(false);
            }
        } else {
            ensure_parent_dirs_synced(&sidecar_path)?;
        }
        let mut opts = std::fs::OpenOptions::new();
        opts.create(true).write(true).append(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
        }
        let mut f = opts.open(&sidecar_path)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            f.set_permissions(std::fs::Permissions::from_mode(0o600))?;
        }
        let prev_len = f.metadata()?.len();
        let line = format!("{target_hex}\n");
        if let Err(write_err) = f.write_all(line.as_bytes()) {
            let _ = f.set_len(prev_len);
            let _ = f.sync_all();
            return Err(write_err);
        }
        if !existed_before {
            f.sync_all()?;
            drop(f);
            sync_parent_dir(&sidecar_path)?;
        } else {
            f.sync_data()?;
        }
        Ok(true)
    })
}

/// Best-effort rollback removing a single-use invitation digest from `<orders_path>.invites.used`
/// when downstream provisioning/Stripe creation fails transiently.
pub fn try_unconsume_single_use_invite_on_disk(
    orders_path: &str,
    digest: &[u8; 32],
) -> std::io::Result<()> {
    let sidecar_path = format!("{orders_path}.invites.used");
    let target_hex = hex::encode(digest);
    with_results_file_lock(orders_path, |_| {
        match std::fs::symlink_metadata(&sidecar_path) {
            Ok(m) if m.file_type().is_symlink() => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!("refusing to write symlink at {sidecar_path}"),
                ));
            }
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(e),
        }
        let raw = read_non_symlink_bytes_zeroizing(&sidecar_path)?;
        let mut out = Zeroizing::new(Vec::with_capacity(raw.len()));
        for line in raw.split(|&b| b == b'\n') {
            let clean = trim_nul_and_ascii_ws_bytes(line);
            if clean.is_empty() || hex_line_matches_digest_ct(clean, target_hex.as_bytes()) {
                continue;
            }
            out.extend_from_slice(clean);
            out.push(b'\n');
        }
        write_mode_0600_atomic(&sidecar_path, &out)
    })
}

/// Returns `true` when `session_id` is marked as a secretless top-up or renewal (`secret_authenticated == false`)
/// via a `pr1:`-blinded `"secretless_topup"` / `"secretless_renewal"` marker in `<orders_path>.awaiting.jsonl` or via
/// `"secret_authenticated": false` in `orders.jsonl` (including `.1`, `.done`, `.archive.jsonl`, `.archive.1.jsonl`).
pub fn try_is_secretless_topup_session(
    orders_path: &str,
    session_id: &str,
) -> std::io::Result<bool> {
    let sid = session_id.trim();
    if !is_valid_checkout_session_id(sid) {
        return Ok(false);
    }
    let blind_key = blind_index_key_for_path(orders_path);
    let Some(tokens) = SessionMatchTokens::for_session(&blind_key, sid) else {
        return Ok(false);
    };
    let inbound_tokens = InboundSessionMatch::for_session(sid);
    let awaiting_path = format!("{orders_path}.awaiting.jsonl");
    let ord_1 = format!("{orders_path}.1");
    let ord_done = format!("{orders_path}.done");
    let arch = format!("{orders_path}.archive.jsonl");
    let arch_1 = format!("{orders_path}.archive.1.jsonl");
    let candidates = [
        awaiting_path.as_str(),
        orders_path,
        ord_1.as_str(),
        ord_done.as_str(),
        arch.as_str(),
        arch_1.as_str(),
    ];
    let mut any_exists = false;
    for path in candidates {
        if reject_if_symlink(path, "read")?.is_some() {
            any_exists = true;
        }
    }
    if !any_exists {
        return Ok(false);
    }

    with_results_shared_lock(orders_path, |_| {
        match read_non_symlink_bytes_zeroizing(&awaiting_path) {
            Ok(raw) => {
                for line in split_nonempty_byte_lines(&raw).into_iter().rev() {
                    let clean = trim_nul_and_ascii_ws_bytes(line);
                    if clean.is_empty() || clean.contains(&0) || !line_may_match_sid(clean, &tokens)
                    {
                        continue;
                    }
                    let Ok(line_str) = std::str::from_utf8(clean) else {
                        continue;
                    };
                    let Ok(mut val) = serde_json::from_str::<serde_json::Value>(line_str) else {
                        continue;
                    };
                    let matched = tokens.matches_json_session(&val)
                        && (matches!(
                            val["status"].as_str(),
                            Some("secretless_topup" | "secretless_renewal")
                        ) || (val["order_type"]
                            .as_str()
                            .is_some_and(is_secretless_redactable_order_type)
                            && val
                                .get("secret_authenticated")
                                .and_then(serde_json::Value::as_bool)
                                == Some(false)));
                    zeroize_json_value(&mut val);
                    if matched {
                        return Ok(true);
                    }
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }

        for path in [orders_path, ord_1.as_str(), ord_done.as_str()] {
            if let Some(mut val) =
                try_find_matching_inbound_session_in_jsonl(path, &inbound_tokens)?
            {
                let is_secretless = val["order_type"]
                    .as_str()
                    .is_some_and(is_secretless_redactable_order_type)
                    && val
                        .get("secret_authenticated")
                        .and_then(serde_json::Value::as_bool)
                        == Some(false);
                zeroize_json_value(&mut val);
                if is_secretless {
                    return Ok(true);
                }
            }
        }
        for path in [arch.as_str(), arch_1.as_str()] {
            if let Some(mut val) = try_find_matching_session_in_jsonl(path, &tokens)? {
                let is_secretless = val["order_type"]
                    .as_str()
                    .is_some_and(is_secretless_redactable_order_type)
                    && val
                        .get("secret_authenticated")
                        .and_then(serde_json::Value::as_bool)
                        == Some(false);
                zeroize_json_value(&mut val);
                if is_secretless {
                    return Ok(true);
                }
            }
        }
        Ok(false)
    })
}

fn try_find_refund_tombstone_session_token_by_refs(
    orders_path: &str,
    refs: &[&str],
    tombstone_status: &str,
) -> std::io::Result<Option<String>> {
    let blind_key = blind_index_key_for_path(orders_path);
    let mut candidates: Vec<String> = Vec::new();
    for &raw in refs {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        push_unique_blinded_ref(&blind_key, &mut candidates, trimmed);
    }
    if candidates.is_empty() {
        return Ok(None);
    }
    let awaiting_path = format!("{orders_path}.awaiting.jsonl");
    if reject_if_symlink(&awaiting_path, "read")?.is_none() {
        return Ok(None);
    }

    with_results_shared_lock(orders_path, |_| {
        let raw = match read_non_symlink_bytes_zeroizing(&awaiting_path) {
            Ok(b) => b,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e),
        };
        for line in split_nonempty_byte_lines(&raw).into_iter().rev() {
            let clean = trim_nul_and_ascii_ws_bytes(line);
            if clean.is_empty() || clean.contains(&0) {
                continue;
            }
            let Ok(line_str) = std::str::from_utf8(clean) else {
                continue;
            };
            let Ok(mut val) = serde_json::from_str::<serde_json::Value>(line_str) else {
                continue;
            };
            let mut matched_sid: Option<String> = None;
            if val["status"].as_str() == Some(tombstone_status) {
                let sid_tok = val["session_id"]
                    .as_str()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(ToOwned::to_owned);
                let hit = sid_tok
                    .as_deref()
                    .is_some_and(|tok| candidates.iter().any(|c| c == tok))
                    || val["payment_refs"].as_array().is_some_and(|arr| {
                        arr.iter().any(|item| {
                            item.as_str()
                                .map(str::trim)
                                .is_some_and(|tok| candidates.iter().any(|c| c == tok))
                        })
                    });
                if hit {
                    matched_sid = sid_tok;
                }
            }
            zeroize_json_value(&mut val);
            if let Some(sid) = matched_sid {
                return Ok(Some(sid));
            }
        }
        Ok(None)
    })
}

/// Returns `true` when `<orders_path>.awaiting.jsonl` contains a `"refunded_eea_excluded"`
/// tombstone whose `pr1:`-blinded `session_id` or `payment_refs` matches any identifier in `refs`
/// (`cs_...`, `pi_...`, `ch_...`, `in_...`, or `sub_...`). Used by `POST /stripe/webhook` to
/// suppress `"revoke_topup"` / `"deactivate"` on refunds/cancellations triggered by EEA exclusion.
pub fn try_is_refunded_eea_excluded_by_refs(
    orders_path: &str,
    refs: &[&str],
) -> std::io::Result<bool> {
    Ok(try_find_refund_tombstone_session_token_by_refs(
        orders_path,
        refs,
        AWAITING_STATUS_REFUNDED_EEA,
    )?
    .is_some())
}

/// Returns `true` when `<orders_path>.awaiting.jsonl` contains a `"refunded_prepaid_cap_exceeded"`
/// tombstone matching any identifier in `refs`.
pub fn try_is_refunded_prepaid_cap_by_refs(
    orders_path: &str,
    refs: &[&str],
) -> std::io::Result<bool> {
    Ok(try_find_refund_tombstone_session_token_by_refs(
        orders_path,
        refs,
        AWAITING_STATUS_REFUNDED_PREPAID_CAP,
    )?
    .is_some())
}

fn blind_session_field_matches_candidates(row_sid: &str, blind_candidates: &[String]) -> bool {
    let trimmed = row_sid.trim();
    is_payment_ref_blind_index_token(trimmed) && blind_candidates.iter().any(|c| c == trimmed)
}

fn inbound_session_field_matches_candidates(
    blind_key: &[u8; 32],
    row_sid: &str,
    raw_candidates: &[String],
    blind_candidates: &[String],
) -> bool {
    let trimmed = row_sid.trim();
    if trimmed.is_empty() {
        return false;
    }
    if raw_candidates.iter().any(|c| c == trimmed) {
        return true;
    }
    if is_valid_checkout_session_id(trimmed)
        && let Some(m) = blind_kind_marker(blind_key, "session", trimmed)
        && blind_candidates.iter().any(|c| c == &m)
    {
        return true;
    }
    false
}

fn try_has_positive_order_for_session_candidates(
    orders_path: &str,
    blind_key: &[u8; 32],
    raw_sid_candidates: &[String],
    blind_sid_candidates: &[String],
) -> std::io::Result<bool> {
    if raw_sid_candidates.is_empty() && blind_sid_candidates.is_empty() {
        return Ok(false);
    }
    let ord_1 = format!("{orders_path}.1");
    let ord_done = format!("{orders_path}.done");
    let arch = format!("{orders_path}.archive.jsonl");
    let arch_1 = format!("{orders_path}.archive.1.jsonl");
    let res = format!("{orders_path}.results.jsonl");
    let res_1 = format!("{res}.1");
    let proc_file = format!("{orders_path}.processed");
    let proc_1 = format!("{proc_file}.1");

    let mut blind_proc_candidates: Vec<String> = blind_sid_candidates.to_vec();
    for raw in raw_sid_candidates {
        if is_valid_checkout_session_id(raw) {
            if let Some(m) = blind_kind_marker(blind_key, "session", raw)
                && !blind_proc_candidates.iter().any(|c| c == &m)
            {
                blind_proc_candidates.push(m);
            }
            let sync_evt = format!("evt_sync_{raw}");
            if let Some(m) = blind_index_payment_ref(blind_key, &sync_evt)
                && !blind_proc_candidates.iter().any(|c| c == &m)
            {
                blind_proc_candidates.push(m);
            }
        }
    }

    with_results_shared_lock(orders_path, |_| {
        for path in [orders_path, ord_1.as_str(), ord_done.as_str()] {
            if reject_if_symlink(path, "read")?.is_none() {
                continue;
            }
            let raw = match read_non_symlink_bytes_zeroizing(path) {
                Ok(b) => b,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                Err(e) => return Err(e),
            };
            for line in split_nonempty_byte_lines(&raw) {
                let clean = trim_nul_and_ascii_ws_bytes(line);
                if clean.is_empty() || clean.contains(&0) {
                    continue;
                }
                let Ok(line_str) = std::str::from_utf8(clean) else {
                    continue;
                };
                let Ok(mut val) = serde_json::from_str::<serde_json::Value>(line_str) else {
                    continue;
                };
                let is_positive = !matches!(
                    val["order_type"].as_str(),
                    Some("deactivate" | "revoke_topup" | "revoke_renewal")
                ) && val["session_id"].as_str().is_some_and(|s| {
                    inbound_session_field_matches_candidates(
                        blind_key,
                        s,
                        raw_sid_candidates,
                        blind_sid_candidates,
                    )
                });
                zeroize_json_value(&mut val);
                if is_positive {
                    return Ok(true);
                }
            }
        }

        for path in [arch.as_str(), arch_1.as_str()] {
            if reject_if_symlink(path, "read")?.is_none() {
                continue;
            }
            let raw = match read_non_symlink_bytes_zeroizing(path) {
                Ok(b) => b,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                Err(e) => return Err(e),
            };
            for line in split_nonempty_byte_lines(&raw) {
                let clean = trim_nul_and_ascii_ws_bytes(line);
                if clean.is_empty() || clean.contains(&0) {
                    continue;
                }
                if !clean.contains(&b'\\')
                    && !blind_sid_candidates
                        .iter()
                        .any(|tok| contains_bytes(clean, tok.as_bytes()))
                {
                    continue;
                }
                let Ok(line_str) = std::str::from_utf8(clean) else {
                    continue;
                };
                let Ok(mut val) = serde_json::from_str::<serde_json::Value>(line_str) else {
                    continue;
                };
                let is_positive = !matches!(
                    val["order_type"].as_str(),
                    Some("deactivate" | "revoke_topup" | "revoke_renewal")
                ) && val["session_id"].as_str().is_some_and(|s| {
                    blind_session_field_matches_candidates(s, blind_sid_candidates)
                });
                zeroize_json_value(&mut val);
                if is_positive {
                    return Ok(true);
                }
            }
        }

        for path in [res.as_str(), res_1.as_str()] {
            if reject_if_symlink(path, "read")?.is_none() {
                continue;
            }
            let raw = match read_non_symlink_bytes_zeroizing(path) {
                Ok(b) => b,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                Err(e) => return Err(e),
            };
            for line in split_nonempty_byte_lines(&raw) {
                let clean = trim_nul_and_ascii_ws_bytes(line);
                if clean.is_empty() || clean.contains(&0) {
                    continue;
                }
                if !clean.contains(&b'\\')
                    && !blind_sid_candidates
                        .iter()
                        .any(|tok| contains_bytes(clean, tok.as_bytes()))
                {
                    continue;
                }
                let Ok(line_str) = std::str::from_utf8(clean) else {
                    continue;
                };
                let Ok(mut val) = serde_json::from_str::<serde_json::Value>(line_str) else {
                    continue;
                };
                let matched = val["session_id"].as_str().is_some_and(|s| {
                    blind_session_field_matches_candidates(s, blind_sid_candidates)
                });
                zeroize_json_value(&mut val);
                if matched {
                    return Ok(true);
                }
            }
        }

        for path in [proc_file.as_str(), proc_1.as_str()] {
            if reject_if_symlink(path, "read")?.is_none() {
                continue;
            }
            let raw = match read_non_symlink_bytes_zeroizing(path) {
                Ok(b) => b,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                Err(e) => return Err(e),
            };
            for line in split_nonempty_byte_lines(&raw) {
                let clean = trim_nul_and_ascii_ws_bytes(line);
                if clean.is_empty() || clean.contains(&0) {
                    continue;
                }
                let Ok(s) = std::str::from_utf8(clean) else {
                    continue;
                };
                let trimmed = s.trim();
                if trimmed.is_empty() {
                    continue;
                }
                if trimmed.starts_with('{') {
                    if let Ok(mut v) = serde_json::from_str::<serde_json::Value>(trimmed) {
                        let (evt, s_val, _, _) = extract_ids_from_json_val(&v);
                        zeroize_json_value(&mut v);
                        if evt.as_deref().is_some_and(|x| {
                            blind_session_field_matches_candidates(x, &blind_proc_candidates)
                        }) || s_val.as_deref().is_some_and(|x| {
                            blind_session_field_matches_candidates(x, &blind_proc_candidates)
                        }) {
                            return Ok(true);
                        }
                    }
                } else if blind_session_field_matches_candidates(trimmed, &blind_proc_candidates) {
                    return Ok(true);
                }
            }
        }
        Ok(false)
    })
}

/// Returns `true` when `refs` match a local `"refunded_prepaid_cap_exceeded"` tombstone AND no
/// positive order for that session was ever queued/provisioned in `orders.jsonl*`,
/// `.results.jsonl*`, or `.processed*`. If a positive order *was* written by a race, returns
/// `false` so `revoke_topup` still runs to preserve anti-clawback safety.
pub fn try_should_suppress_prepaid_cap_revocation(
    orders_path: &str,
    refs: &[&str],
    target_session_id: Option<&str>,
) -> std::io::Result<bool> {
    let Some(tombstone_sid_tok) = try_find_refund_tombstone_session_token_by_refs(
        orders_path,
        refs,
        AWAITING_STATUS_REFUNDED_PREPAID_CAP,
    )?
    else {
        return Ok(false);
    };
    let blind_key = blind_index_key_for_path(orders_path);
    let mut raw_sid_candidates: Vec<String> = Vec::new();
    let mut blind_sid_candidates: Vec<String> = Vec::new();
    if is_payment_ref_blind_index_token(&tombstone_sid_tok) {
        blind_sid_candidates.push(tombstone_sid_tok);
    }
    if let Some(raw_sid) = target_session_id
        .map(str::trim)
        .filter(|s| is_valid_checkout_session_id(s))
    {
        raw_sid_candidates.push(raw_sid.to_owned());
        if let Some(blinded) = blind_kind_marker(&blind_key, "session", raw_sid)
            && !blind_sid_candidates.iter().any(|c| c == &blinded)
        {
            blind_sid_candidates.push(blinded);
        }
    }
    let has_positive = try_has_positive_order_for_session_candidates(
        orders_path,
        &blind_key,
        &raw_sid_candidates,
        &blind_sid_candidates,
    )?;
    Ok(!has_positive)
}

struct AwaitingAsyncOrderEntry {
    state: AsyncOrderState,
    updated_at: u64,
    order_type: String,
    refund_state: Option<String>,
}

fn try_find_awaiting_async_order_details_with_refund_state(
    orders_path: &str,
    session_id: &str,
) -> std::io::Result<Option<AwaitingAsyncOrderEntry>> {
    let sid = session_id.trim();
    if !is_valid_checkout_session_id(sid) {
        return Ok(None);
    }
    let blind_key = blind_index_key_for_path(orders_path);
    let Some(tokens) = SessionMatchTokens::for_session(&blind_key, sid) else {
        return Ok(None);
    };
    let awaiting_path = format!("{orders_path}.awaiting.jsonl");
    if reject_if_symlink(&awaiting_path, "read")?.is_none() {
        return Ok(None);
    }

    with_results_shared_lock(orders_path, |_| {
        let raw = match read_non_symlink_bytes_zeroizing(&awaiting_path) {
            Ok(b) => b,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e),
        };
        for line in split_nonempty_byte_lines(&raw).into_iter().rev() {
            let clean = trim_nul_and_ascii_ws_bytes(line);
            if clean.is_empty() || clean.contains(&0) || !line_may_match_sid(clean, &tokens) {
                continue;
            }
            let Ok(line_str) = std::str::from_utf8(clean) else {
                continue;
            };
            let Ok(mut val) = serde_json::from_str::<serde_json::Value>(line_str) else {
                continue;
            };
            let st = val["status"]
                .as_str()
                .map(str::trim)
                .unwrap_or("")
                .to_owned();
            if matches!(st.as_str(), "secretless_topup" | "secretless_renewal") {
                zeroize_json_value(&mut val);
                continue;
            }
            let is_refund_tombstone = is_protected_refund_tombstone_status(st.as_str());
            let matched = tokens.matches_json_session(&val)
                || (is_refund_tombstone
                    && val["payment_refs"].as_array().is_some_and(|arr| {
                        arr.iter()
                            .any(|x| x.as_str().is_some_and(|r| tokens.matches_token(r)))
                    }));
            let ot = val["order_type"]
                .as_str()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("subscription")
                .to_owned();
            let refund_state = val["refund_state"]
                .as_str()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToOwned::to_owned);
            let ts = val["updated_at"].as_u64().unwrap_or(0);
            zeroize_json_value(&mut val);
            if matched {
                return Ok(match st.as_str() {
                    AWAITING_STATUS_REFUNDED_EEA => Some(AwaitingAsyncOrderEntry {
                        state: AsyncOrderState::RefundedEeaExcluded,
                        updated_at: ts,
                        order_type: ot,
                        refund_state,
                    }),
                    AWAITING_STATUS_REFUNDED_PREPAID_CAP => Some(AwaitingAsyncOrderEntry {
                        state: AsyncOrderState::RefundedPrepaidCapExceeded,
                        updated_at: ts,
                        order_type: ot,
                        refund_state,
                    }),
                    "failed" => Some(AwaitingAsyncOrderEntry {
                        state: AsyncOrderState::PaymentFailed,
                        updated_at: ts,
                        order_type: ot,
                        refund_state: None,
                    }),
                    "awaiting_payment" => Some(AwaitingAsyncOrderEntry {
                        state: AsyncOrderState::AwaitingPayment,
                        updated_at: ts,
                        order_type: ot,
                        refund_state: None,
                    }),
                    _ => None,
                });
            }
        }
        Ok(None)
    })
}

/// Fallible lookup of the latest asynchronous payment state in `<orders_path>.awaiting.jsonl`
/// synchronized under shared `.results.lock` (`LOCK_SH`).
pub fn try_find_awaiting_async_order_details(
    orders_path: &str,
    session_id: &str,
) -> std::io::Result<Option<(AsyncOrderState, u64, String)>> {
    Ok(
        try_find_awaiting_async_order_details_with_refund_state(orders_path, session_id)?
            .map(|e| (e.state, e.updated_at, e.order_type)),
    )
}

/// Looks up the latest asynchronous payment state in `<orders_path>.awaiting.jsonl` for `session_id`.
pub fn find_awaiting_async_order(orders_path: &str, session_id: &str) -> Option<AsyncOrderState> {
    match try_find_awaiting_async_order_details(orders_path, session_id) {
        Ok(opt) => opt.map(|(st, _, _)| st),
        Err(e) => {
            tracing::error!("failed to read awaiting async order state: {e}");
            None
        }
    }
}

/// Checks `.processed` and `.processed.1` under shared `.results.lock` (`LOCK_SH`) for
/// canonical `pr1:` blind-indexed markers for `session:{sid}` or `evt_sync_{sid}`.
pub fn try_is_session_marked_processed(
    orders_path: &str,
    session_id: &str,
) -> std::io::Result<bool> {
    let sid = session_id.trim();
    if !is_valid_checkout_session_id(sid) {
        return Ok(false);
    }
    let blind_key = blind_index_key_for_path(orders_path);
    let processed_path = format!("{orders_path}.processed");
    let processed_backup_path = format!("{processed_path}.1");
    let any_exists = reject_if_symlink(&processed_path, "read")?.is_some()
        || reject_if_symlink(&processed_backup_path, "read")?.is_some();
    if !any_exists {
        return Ok(false);
    }

    let sync_evt = format!("evt_sync_{sid}");
    let candidates: Vec<String> = [
        blind_kind_marker(&blind_key, "session", sid),
        blind_index_payment_ref(&blind_key, &sync_evt),
    ]
    .into_iter()
    .flatten()
    .collect();

    with_results_shared_lock(orders_path, |_| {
        for candidate in [&processed_path, &processed_backup_path] {
            let raw = match read_non_symlink_bytes_zeroizing(candidate) {
                Ok(b) => b,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                Err(e) => return Err(e),
            };
            for line_bytes in split_nonempty_byte_lines(&raw) {
                let clean = trim_nul_and_ascii_ws_bytes(line_bytes);
                if clean.is_empty() || clean.contains(&0) {
                    continue;
                }
                let Ok(s) = std::str::from_utf8(clean) else {
                    continue;
                };
                let trimmed = s.trim();
                if trimmed.is_empty() {
                    continue;
                }
                if trimmed.starts_with('{') {
                    if let Ok(mut v) = serde_json::from_str::<serde_json::Value>(trimmed) {
                        let (evt, s_val, _, _) = extract_ids_from_json_val(&v);
                        zeroize_json_value(&mut v);
                        if evt
                            .as_deref()
                            .is_some_and(|x| candidates.iter().any(|c| c == x))
                            || s_val
                                .as_deref()
                                .is_some_and(|x| candidates.iter().any(|c| c == x))
                        {
                            return Ok(true);
                        }
                    }
                } else if candidates.iter().any(|c| c == trimmed) {
                    return Ok(true);
                }
            }
        }
        Ok(false)
    })
}

enum PendingQueueLookup {
    Pending(serde_json::Value),
    CompletedInProcessed,
    NotFound,
}

fn probe_pending_order_in_queue_files(
    orders_path: &str,
    session_id: &str,
) -> std::io::Result<PendingQueueLookup> {
    let sid = session_id.trim();
    if !is_valid_checkout_session_id(sid) {
        return Ok(PendingQueueLookup::NotFound);
    }
    let backup_1 = format!("{orders_path}.1");
    let backup_done = format!("{orders_path}.done");
    let mut any_exists = false;
    for candidate in [orders_path, backup_1.as_str(), backup_done.as_str()] {
        if reject_if_symlink(candidate, "read")?.is_some() {
            any_exists = true;
        }
    }
    for aux in [
        format!("{orders_path}.processed"),
        format!("{orders_path}.processed.1"),
        format!("{orders_path}.results.jsonl"),
        format!("{orders_path}.results.jsonl.1"),
        format!("{orders_path}.failed"),
        format!("{orders_path}.failed.1"),
    ] {
        let _ = reject_if_symlink(&aux, "read")?;
    }
    if !any_exists {
        return Ok(PendingQueueLookup::NotFound);
    }

    let blind_key = blind_index_key_for_path(orders_path);
    let inbound_tokens = InboundSessionMatch::for_session(sid);
    with_results_shared_lock(orders_path, |_| {
        let done = load_completed_markers_from_aux_files(orders_path);
        let mut saw_completed = false;
        for candidate in [orders_path, backup_1.as_str(), backup_done.as_str()] {
            let raw = match read_non_symlink_bytes_zeroizing(candidate) {
                Ok(b) => b,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                Err(e) => return Err(e),
            };
            for line in split_nonempty_byte_lines(&raw).into_iter().rev() {
                let clean = trim_nul_and_ascii_ws_bytes(line);
                if clean.is_empty() || clean.contains(&0) || !inbound_tokens.line_may_match(clean) {
                    continue;
                }
                let Ok(line_str) = std::str::from_utf8(clean) else {
                    continue;
                };
                let Ok(mut val) = serde_json::from_str::<serde_json::Value>(line_str) else {
                    continue;
                };
                if inbound_tokens.matches_json_session(&val) {
                    let (evt, s_val, inv, rev) = extract_ids_from_json_val(&val);
                    if done.is_order_completed(
                        &blind_key,
                        evt.as_deref(),
                        s_val.as_deref().or(Some(sid)),
                        inv.as_deref(),
                        rev.as_deref(),
                    ) {
                        zeroize_json_value(&mut val);
                        saw_completed = true;
                        continue;
                    }
                    return Ok(PendingQueueLookup::Pending(val));
                }
                zeroize_json_value(&mut val);
            }
        }
        Ok(if saw_completed {
            PendingQueueLookup::CompletedInProcessed
        } else {
            PendingQueueLookup::NotFound
        })
    })
}

/// Enforces the Two-Layer 30-Country EEA Exclusion on a verified s3nomi Checkout Session:
/// 1. Durably writes a `pr1:`-blinded `"refunded_eea_excluded"` tombstone to `<orders_path>.awaiting.jsonl`
///    first (`0600`, `O_NOFOLLOW`, `sync_all`, parent-dir `fsync`),
/// 2. Cancels `sub_...` (`DELETE /v1/subscriptions/{sub_id}`) so Year 2 never re-bills,
/// 3. Issues `POST /v1/refunds` (`metadata[s3nomi_eea_excluded]="1"`) if paid with positive amount
///    (or best-effort cancels `pi_...` if unpaid SEPA without failing `500`),
/// 4. Upgrades the tombstone's `refund_state` + any newly discovered `charge`/`payment_intent` refs,
/// 5. Never appends the EEA order to `orders.jsonl`.
pub async fn enforce_eea_excluded_checkout_session(
    stripe_cfg: &StripeConfig,
    lookup_guard: Option<&StripeLookupGuard>,
    details: &stripe::CheckoutSessionEeaDetails,
) -> Result<(), String> {
    let Some(sid) = details
        .session_id
        .as_deref()
        .map(str::trim)
        .filter(|s| is_valid_checkout_session_id(s))
    else {
        return Err("EEA-excluded checkout session missing valid cs_ session_id".into());
    };

    let orders_path = stripe_cfg.orders_path.clone();
    let orders_path_tomb = orders_path.clone();
    let sid_owned = sid.to_owned();
    let ot_owned = details.order_type.clone();
    let initial_refs: Vec<String> = details
        .correlation_refs()
        .into_iter()
        .map(ToOwned::to_owned)
        .collect();
    run_queue_blocking_io(&orders_path, move || {
        let ref_slices: Vec<&str> = initial_refs.iter().map(String::as_str).collect();
        record_refunded_eea_excluded(
            &orders_path_tomb,
            &sid_owned,
            &ot_owned,
            &ref_slices,
            "pending_refund",
        )
    })
    .await
    .map_err(|e| format!("failed to persist initial EEA refund tombstone: {e}"))?;
    if let Some(guard) = lookup_guard {
        guard.clear_session(sid);
    }

    if let Some(ref sub_id) = details.subscription_id {
        stripe::cancel_stripe_subscription_for_eea(stripe_cfg, sub_id).await?;
    }

    let mut extra_refs: Vec<String> = details
        .correlation_refs()
        .into_iter()
        .map(ToOwned::to_owned)
        .collect();
    let final_state = if details.should_issue_refund() {
        let outcome = stripe::create_eea_excluded_refund(
            stripe_cfg,
            details.payment_intent_id.as_deref(),
            details.charge_id.as_deref(),
        )
        .await?;
        if let Some(ch) = outcome.charge_id {
            extra_refs.push(ch);
        }
        if let Some(pi) = outcome.payment_intent_id {
            extra_refs.push(pi);
        }
        "completed"
    } else if details.payment_status == "unpaid" {
        if let Some(ref pi_id) = details.payment_intent_id {
            stripe::best_effort_cancel_unpaid_payment_intent(stripe_cfg, pi_id).await;
        }
        "unpaid_canceled"
    } else {
        "completed"
    };

    let orders_path_fin = stripe_cfg.orders_path.clone();
    let sid_fin = sid.to_owned();
    let ot_fin = details.order_type.clone();
    let state_fin = final_state.to_owned();
    run_queue_blocking_io(&orders_path, move || {
        let ref_slices: Vec<&str> = extra_refs.iter().map(String::as_str).collect();
        record_refunded_eea_excluded(&orders_path_fin, &sid_fin, &ot_fin, &ref_slices, &state_fin)
    })
    .await
    .map_err(|e| format!("failed to finalize EEA refund tombstone: {e}"))?;

    if let Some(guard) = lookup_guard {
        guard.clear_session(sid);
    }
    Ok(())
}

/// Enforces the prepaid top-up cap (`> MAX_PREPAID_TOPUP_QUANTITY` packs on a `prepaid` card):
/// 1. Durably writes a `pr1:`-blinded `"refunded_prepaid_cap_exceeded"` tombstone to
///    `<orders_path>.awaiting.jsonl` first (`0600`, `O_NOFOLLOW`, `sync_all`, parent-dir `fsync`),
/// 2. Issues `POST /v1/refunds` (`metadata[s3nomi_prepaid_cap_exceeded]="1"`) if not already
///    refunded and `amount_total != Some(0)`,
/// 3. Upgrades the tombstone's `refund_state` to `"completed"` + any newly discovered
///    `charge`/`payment_intent` refs,
/// 4. Never appends the over-cap top-up order to `orders.jsonl`.
pub async fn enforce_prepaid_cap_exceeded_checkout_session(
    stripe_cfg: &StripeConfig,
    lookup_guard: Option<&StripeLookupGuard>,
    session: &serde_json::Value,
) -> Result<(), String> {
    let Some(sid) = session["id"]
        .as_str()
        .map(str::trim)
        .filter(|s| is_valid_checkout_session_id(s))
    else {
        return Err("prepaid-cap-exceeded checkout session missing valid cs_ session_id".into());
    };
    let pi_id = session["payment_intent"]["id"]
        .as_str()
        .or_else(|| session["payment_intent"].as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let first_pi_charge = session["payment_intent"]["charges"]["data"]
        .as_array()
        .and_then(|a| a.first());
    let ch_id = session["payment_intent"]["latest_charge"]["id"]
        .as_str()
        .or_else(|| session["payment_intent"]["latest_charge"].as_str())
        .or_else(|| session["latest_charge"]["id"].as_str())
        .or_else(|| session["latest_charge"].as_str())
        .or_else(|| session["charge"]["id"].as_str())
        .or_else(|| session["charge"].as_str())
        .or_else(|| first_pi_charge.and_then(|c| c["id"].as_str()))
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let mut refs: Vec<String> = Vec::new();
    for r in [pi_id, ch_id].into_iter().flatten() {
        refs.push(r.to_owned());
    }

    let orders_path = stripe_cfg.orders_path.clone();
    let orders_path_tomb = orders_path.clone();
    let sid_owned = sid.to_owned();
    let initial_refs = refs.clone();
    run_queue_blocking_io(&orders_path, move || {
        let ref_slices: Vec<&str> = initial_refs.iter().map(String::as_str).collect();
        record_refunded_prepaid_cap_exceeded(
            &orders_path_tomb,
            &sid_owned,
            "topup",
            &ref_slices,
            "pending_refund",
        )
    })
    .await
    .map_err(|e| format!("failed to persist initial prepaid-cap refund tombstone: {e}"))?;
    if let Some(guard) = lookup_guard {
        guard.clear_session(sid);
    }

    let already_refunded = stripe::is_checkout_session_already_refunded(session);
    let is_zero_amount = session["amount_total"].as_i64() == Some(0);
    if !already_refunded && !is_zero_amount {
        let outcome = stripe::create_prepaid_cap_refund(stripe_cfg, pi_id, ch_id).await?;
        if let Some(ch) = outcome.charge_id {
            refs.push(ch);
        }
        if let Some(pi) = outcome.payment_intent_id {
            refs.push(pi);
        }
    }

    let orders_path_fin = stripe_cfg.orders_path.clone();
    let sid_fin = sid.to_owned();
    run_queue_blocking_io(&orders_path, move || {
        let ref_slices: Vec<&str> = refs.iter().map(String::as_str).collect();
        record_refunded_prepaid_cap_exceeded(
            &orders_path_fin,
            &sid_fin,
            "topup",
            &ref_slices,
            "completed",
        )
    })
    .await
    .map_err(|e| format!("failed to finalize prepaid-cap refund tombstone: {e}"))?;

    if let Some(guard) = lookup_guard {
        guard.clear_session(sid);
    }
    Ok(())
}

/// Resolves the current non-destructive status of `session_id` without blocking Tokio async worker
/// threads on `std::fs`, `flock`, or `sync_data`, gating concurrent blocking probes behind a bounded
/// per-queue `Semaphore`, propagating local storage/lock/symlink errors as `TemporaryError` (`503`)
/// instead of trapping customers in infinite `"pending"`, and falling back to Stripe's Checkout Session
/// API only when `lookup_guard` permits the request.
/// Performs a local-only probe against `.results.jsonl`, `.failed`, and `.processed` without
/// touching Stripe APIs or consuming `StripeLookupGuard` rate-limit tokens. Returns `Some(...)`
/// once an order has left the `Pending` state (provisioned, failed, or compacted).
pub async fn peek_local_order_terminal_or_ready(
    stripe_cfg: &StripeConfig,
    allow_admin_recovery: bool,
    session_id: &str,
) -> Option<OrderStatusResolution> {
    let sid = session_id.trim();
    if sid.is_empty() || !is_valid_checkout_session_id(sid) {
        return None;
    }
    let orders_path = stripe_cfg.orders_path.clone();
    let orders_path_for_probe = orders_path.clone();
    let sid_owned = sid.to_owned();
    let now_secs = current_unix_secs();
    run_queue_blocking_io(&orders_path, move || {
        if let Some(mut meta) = try_peek_provisioned_result_with_ttl(
            &orders_path_for_probe,
            &sid_owned,
            resolve_secret_key_ttl_secs(),
            now_secs,
            allow_admin_recovery,
        )? {
            if meta.revoked {
                return Ok(Some(OrderStatusResolution::Failed));
            }
            if is_secretless_redactable_order_type(&meta.order_type)
                && (!meta.secret_authenticated
                    || try_is_secretless_topup_session(&orders_path_for_probe, &sid_owned)?)
            {
                meta.redact_secretless_topup_metadata();
            }
            return Ok(Some(OrderStatusResolution::Provisioned(Box::new(meta))));
        }
        if try_find_failed_order(&orders_path_for_probe, &sid_owned)?.is_some() {
            return Ok(Some(OrderStatusResolution::Failed));
        }
        if try_is_session_marked_processed(&orders_path_for_probe, &sid_owned)? {
            return Ok(Some(OrderStatusResolution::AlreadyClaimedAndCompacted));
        }
        if matches!(
            probe_pending_order_in_queue_files(&orders_path_for_probe, &sid_owned)?,
            PendingQueueLookup::CompletedInProcessed
        ) {
            return Ok(Some(OrderStatusResolution::AlreadyClaimedAndCompacted));
        }
        Ok(None)
    })
    .await
    .ok()
    .flatten()
}

pub async fn resolve_order_status(
    stripe_cfg: &StripeConfig,
    queue: &OrderQueue,
    lookup_guard: &StripeLookupGuard,
    allow_admin_recovery: bool,
    session_id: &str,
    client_rate_key: Option<&CanonicalClientIp>,
) -> OrderStatusResolution {
    let sid = session_id.trim();
    if sid.is_empty() {
        return OrderStatusResolution::MissingSessionId;
    }
    if !is_valid_checkout_session_id(sid) {
        return OrderStatusResolution::InvalidSessionId;
    }
    if let Err(retry_after_secs) = lookup_guard.check_local_probe_rate(client_rate_key) {
        return OrderStatusResolution::RateLimited { retry_after_secs };
    }

    enum LocalProbe {
        Resolved(OrderStatusResolution),
        StaleAwaitingAsync { order_type: String },
        PendingRefund(AsyncOrderState),
        Absent,
    }

    let orders_path = stripe_cfg.orders_path.clone();
    let orders_path_for_probe = orders_path.clone();
    let sid_owned = sid.to_owned();
    let now_secs = current_unix_secs();
    let has_stripe_secret = stripe_cfg.secret_key.is_some();
    let local_probe = match run_queue_blocking_io(&orders_path, move || {
        let awaiting_entry = try_find_awaiting_async_order_details_with_refund_state(
            &orders_path_for_probe,
            &sid_owned,
        )?;
        if let Some(AwaitingAsyncOrderEntry {
            state:
                state @ (AsyncOrderState::RefundedEeaExcluded
                | AsyncOrderState::RefundedPrepaidCapExceeded),
            ref refund_state,
            ..
        }) = awaiting_entry
        {
            if refund_state.as_deref() != Some("pending_refund") || !has_stripe_secret {
                let resolved = match state {
                    AsyncOrderState::RefundedEeaExcluded => {
                        OrderStatusResolution::RefundedEeaExcluded
                    }
                    AsyncOrderState::RefundedPrepaidCapExceeded => {
                        OrderStatusResolution::RefundedPrepaidCapExceeded
                    }
                    _ => unreachable!(),
                };
                return Ok(LocalProbe::Resolved(resolved));
            }
            return Ok(LocalProbe::PendingRefund(state));
        }
        if let Some(mut meta) = try_peek_provisioned_result_with_ttl(
            &orders_path_for_probe,
            &sid_owned,
            resolve_secret_key_ttl_secs(),
            now_secs,
            allow_admin_recovery,
        )? {
            if meta.revoked {
                return Ok(LocalProbe::Resolved(OrderStatusResolution::Failed));
            }
            if is_secretless_redactable_order_type(&meta.order_type)
                && (!meta.secret_authenticated
                    || try_is_secretless_topup_session(&orders_path_for_probe, &sid_owned)?)
            {
                meta.redact_secretless_topup_metadata();
            }
            return Ok(LocalProbe::Resolved(OrderStatusResolution::Provisioned(
                Box::new(meta),
            )));
        }
        // Check `.failed` and `.processed` BEFORE `orders.jsonl` since `orders.jsonl` is append-only!
        if try_find_failed_order(&orders_path_for_probe, &sid_owned)?.is_some() {
            return Ok(LocalProbe::Resolved(OrderStatusResolution::Failed));
        }
        if try_is_session_marked_processed(&orders_path_for_probe, &sid_owned)? {
            return Ok(LocalProbe::Resolved(
                OrderStatusResolution::AlreadyClaimedAndCompacted,
            ));
        }
        match probe_pending_order_in_queue_files(&orders_path_for_probe, &sid_owned)? {
            PendingQueueLookup::Pending(_) => {
                return Ok(LocalProbe::Resolved(OrderStatusResolution::Pending));
            }
            PendingQueueLookup::CompletedInProcessed => {
                return Ok(LocalProbe::Resolved(
                    OrderStatusResolution::AlreadyClaimedAndCompacted,
                ));
            }
            PendingQueueLookup::NotFound => {}
        }
        match awaiting_entry {
            Some(AwaitingAsyncOrderEntry {
                state: AsyncOrderState::RefundedEeaExcluded,
                ..
            }) => Ok(LocalProbe::Resolved(
                OrderStatusResolution::RefundedEeaExcluded,
            )),
            Some(AwaitingAsyncOrderEntry {
                state: AsyncOrderState::RefundedPrepaidCapExceeded,
                ..
            }) => Ok(LocalProbe::Resolved(
                OrderStatusResolution::RefundedPrepaidCapExceeded,
            )),
            Some(AwaitingAsyncOrderEntry {
                state: AsyncOrderState::PaymentFailed,
                ..
            }) => Ok(LocalProbe::Resolved(OrderStatusResolution::Failed)),
            Some(AwaitingAsyncOrderEntry {
                state: AsyncOrderState::AwaitingPayment,
                updated_at,
                order_type,
                ..
            }) => {
                if now_secs.saturating_sub(updated_at) < AWAITING_ASYNC_RECHECK_COOLDOWN_SECS {
                    Ok(LocalProbe::Resolved(
                        OrderStatusResolution::AwaitingAsyncPayment,
                    ))
                } else {
                    Ok(LocalProbe::StaleAwaitingAsync { order_type })
                }
            }
            None => Ok(LocalProbe::Absent),
        }
    })
    .await
    {
        Ok(p) => p,
        Err(e) => {
            tracing::error!("local order status probe failed: {e}");
            return OrderStatusResolution::TemporaryError;
        }
    };

    let (stale_awaiting_order_type, pending_refund_kind) = match local_probe {
        LocalProbe::Resolved(resolved) => return resolved,
        LocalProbe::StaleAwaitingAsync { order_type } => (Some(order_type), None),
        LocalProbe::PendingRefund(kind) => (None, Some(kind)),
        LocalProbe::Absent => (None, None),
    };
    let pending_refund = pending_refund_kind.is_some();
    let had_stale_awaiting = stale_awaiting_order_type.is_some();

    if stripe_cfg.secret_key.is_none() || !stripe::is_valid_stripe_claim_session_id(stripe_cfg, sid)
    {
        return if pending_refund {
            OrderStatusResolution::TemporaryError
        } else if had_stale_awaiting {
            OrderStatusResolution::AwaitingAsyncPayment
        } else {
            OrderStatusResolution::NotFound
        };
    }

    if pending_refund {
        lookup_guard.clear_session(sid);
    }
    match lookup_guard.check_before_stripe_lookup(sid, client_rate_key) {
        StripeLookupGate::CachedNotFound => {
            return if pending_refund {
                OrderStatusResolution::TemporaryError
            } else if had_stale_awaiting {
                OrderStatusResolution::AwaitingAsyncPayment
            } else {
                OrderStatusResolution::NotFound
            };
        }
        StripeLookupGate::RateLimited { retry_after_secs } => {
            return if pending_refund {
                OrderStatusResolution::TemporaryError
            } else if had_stale_awaiting {
                OrderStatusResolution::AwaitingAsyncPayment
            } else {
                OrderStatusResolution::RateLimited { retry_after_secs }
            };
        }
        StripeLookupGate::Allow { .. } => {}
    }

    match stripe::fetch_checkout_session_status(stripe_cfg, sid).await {
        Ok(CheckoutSessionLookup::Paid(s)) => {
            let eea = stripe::inspect_checkout_session_eea_details(&s);
            if eea.eea_excluded || pending_refund_kind == Some(AsyncOrderState::RefundedEeaExcluded)
            {
                return match enforce_eea_excluded_checkout_session(
                    stripe_cfg,
                    Some(lookup_guard),
                    &eea,
                )
                .await
                {
                    Ok(()) => OrderStatusResolution::RefundedEeaExcluded,
                    Err(e) => {
                        tracing::error!("EEA exclusion enforcement failed on /welcome lookup: {e}");
                        OrderStatusResolution::TemporaryError
                    }
                };
            }
            if stripe::is_prepaid_topup_over_cap(&s)
                || pending_refund_kind == Some(AsyncOrderState::RefundedPrepaidCapExceeded)
            {
                return match enforce_prepaid_cap_exceeded_checkout_session(
                    stripe_cfg,
                    Some(lookup_guard),
                    &s,
                )
                .await
                {
                    Ok(()) => OrderStatusResolution::RefundedPrepaidCapExceeded,
                    Err(e) => {
                        tracing::error!(
                            "prepaid top-up cap refund enforcement failed on /welcome lookup: {e}"
                        );
                        OrderStatusResolution::TemporaryError
                    }
                };
            }
            if stripe::is_checkout_session_already_refunded(&s) {
                lookup_guard.clear_session(sid);
                return OrderStatusResolution::Failed;
            }
            let evt_id = format!("evt_sync_{sid}");
            let record = match stripe::normalize_checkout_session_order_record_with_cfg(
                &evt_id,
                &s,
                Some(sid),
                Some(stripe_cfg),
            ) {
                Ok(rec) => rec,
                Err(reason) => {
                    tracing::warn!("rejected fallback Checkout Session: {reason}");
                    lookup_guard
                        .record_negative_lookup(sid, stripe::NEGATIVE_UNPAID_OR_FOREIGN_TTL);
                    return OrderStatusResolution::NotFound;
                }
            };
            if let Some(ot) = record["order_type"].as_str()
                && is_secretless_redactable_order_type(ot)
                && record["secret_authenticated"].as_bool() == Some(false)
            {
                let orders_path = stripe_cfg.orders_path.clone();
                let orders_path_inner = orders_path.clone();
                let sid_owned = sid.to_owned();
                let ot_owned = ot.to_owned();
                if let Err(e) = run_queue_blocking_io(&orders_path, move || {
                    record_secretless_order_marker(&orders_path_inner, &sid_owned, &ot_owned)
                })
                .await
                {
                    tracing::error!("failed to persist secretless order marker: {e}");
                    return OrderStatusResolution::TemporaryError;
                }
            }
            let once_invite_digest = extract_once_invite_digest_from_json(&s);
            match queue.append(evt_id, &record).await {
                Ok(()) => {
                    if let Some(digest) = once_invite_digest {
                        let orders_path = stripe_cfg.orders_path.clone();
                        let orders_path_inner = orders_path.clone();
                        if let Err(e) = run_queue_blocking_io(&orders_path, move || {
                            try_consume_single_use_invite_on_disk(&orders_path_inner, &digest)
                                .map(|_| ())
                        })
                        .await
                        {
                            tracing::error!(
                                "failed persisting single-use invite burn on settlement: {e}"
                            );
                        }
                        lookup_guard.release_once_invite(&digest);
                    }
                    lookup_guard.clear_session(sid);
                    OrderStatusResolution::Pending
                }
                Err(e) => {
                    tracing::error!("failed to queue paid fallback session: {e}");
                    OrderStatusResolution::TemporaryError
                }
            }
        }
        Ok(CheckoutSessionLookup::AwaitingAsyncPayment(s)) => {
            let order_type = match stripe::classify_s3nomi_session_ownership(&s, Some(stripe_cfg)) {
                stripe::SessionOwnership::S3nomi(ot) => ot.to_owned(),
                _ => {
                    lookup_guard
                        .record_negative_lookup(sid, stripe::NEGATIVE_UNPAID_OR_FOREIGN_TTL);
                    return OrderStatusResolution::NotFound;
                }
            };
            let eea = stripe::inspect_checkout_session_eea_details(&s);
            if eea.eea_excluded {
                return match enforce_eea_excluded_checkout_session(
                    stripe_cfg,
                    Some(lookup_guard),
                    &eea,
                )
                .await
                {
                    Ok(()) => OrderStatusResolution::RefundedEeaExcluded,
                    Err(e) => {
                        tracing::error!(
                            "EEA exclusion enforcement failed on awaiting async lookup: {e}"
                        );
                        OrderStatusResolution::TemporaryError
                    }
                };
            }
            let is_secretless_order = is_secretless_redactable_order_type(&order_type)
                && !stripe::is_topup_checkout_session_secret_authenticated(&s);
            let orders_path = stripe_cfg.orders_path.clone();
            let orders_path_inner = orders_path.clone();
            let sid_owned = sid.to_owned();
            let ot_for_marker = order_type.clone();
            if let Err(e) = run_queue_blocking_io(&orders_path, move || {
                record_awaiting_async_order(
                    &orders_path_inner,
                    &sid_owned,
                    &order_type,
                    "awaiting_payment",
                )?;
                if is_secretless_order {
                    record_secretless_order_marker(&orders_path_inner, &sid_owned, &ot_for_marker)?;
                }
                Ok(())
            })
            .await
            {
                tracing::error!("failed to persist awaiting_payment state: {e}");
            }
            OrderStatusResolution::AwaitingAsyncPayment
        }
        Ok(CheckoutSessionLookup::Expired) => {
            if pending_refund {
                OrderStatusResolution::TemporaryError
            } else if let Some(order_type) = stale_awaiting_order_type {
                let orders_path = stripe_cfg.orders_path.clone();
                let orders_path_inner = orders_path.clone();
                let sid_owned = sid.to_owned();
                if let Err(e) = run_queue_blocking_io(&orders_path, move || {
                    record_awaiting_async_order(
                        &orders_path_inner,
                        &sid_owned,
                        &order_type,
                        "failed",
                    )
                })
                .await
                {
                    tracing::error!("failed to persist expired async checkout failure: {e}");
                }
                OrderStatusResolution::Failed
            } else {
                lookup_guard.record_negative_lookup(sid, stripe::NEGATIVE_NONEXISTENT_TTL);
                OrderStatusResolution::NotFound
            }
        }
        Ok(CheckoutSessionLookup::NonExistent) => {
            if pending_refund {
                OrderStatusResolution::TemporaryError
            } else {
                lookup_guard.record_negative_lookup(sid, stripe::NEGATIVE_NONEXISTENT_TTL);
                OrderStatusResolution::NotFound
            }
        }
        Ok(CheckoutSessionLookup::NotFound) => {
            if pending_refund {
                OrderStatusResolution::TemporaryError
            } else {
                lookup_guard.record_negative_lookup(sid, stripe::NEGATIVE_UNPAID_OR_FOREIGN_TTL);
                OrderStatusResolution::NotFound
            }
        }
        Err(e) => {
            tracing::error!("outbound Stripe session status lookup failed: {e}");
            if had_stale_awaiting {
                OrderStatusResolution::AwaitingAsyncPayment
            } else {
                OrderStatusResolution::TemporaryError
            }
        }
    }
}

fn try_find_matching_inbound_session_in_jsonl(
    path: &str,
    tokens: &InboundSessionMatch,
) -> std::io::Result<Option<serde_json::Value>> {
    let raw = match read_non_symlink_bytes_zeroizing(path) {
        Ok(b) => b,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    for line in split_nonempty_byte_lines(&raw).into_iter().rev() {
        let clean = trim_nul_and_ascii_ws_bytes(line);
        if clean.is_empty() || clean.contains(&0) || !tokens.line_may_match(clean) {
            continue;
        }
        let Ok(line_str) = std::str::from_utf8(clean) else {
            continue;
        };
        let Ok(mut val) = serde_json::from_str::<serde_json::Value>(line_str) else {
            continue;
        };
        if tokens.matches_json_session(&val) {
            return Ok(Some(val));
        }
        zeroize_json_value(&mut val);
    }
    Ok(None)
}

fn try_find_matching_session_in_jsonl(
    path: &str,
    tokens: &SessionMatchTokens,
) -> std::io::Result<Option<serde_json::Value>> {
    let raw = match read_non_symlink_bytes_zeroizing(path) {
        Ok(b) => b,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    for line in split_nonempty_byte_lines(&raw).into_iter().rev() {
        let clean = trim_nul_and_ascii_ws_bytes(line);
        if clean.is_empty() || clean.contains(&0) || !line_may_match_sid(clean, tokens) {
            continue;
        }
        let Ok(line_str) = std::str::from_utf8(clean) else {
            continue;
        };
        let Ok(mut val) = serde_json::from_str::<serde_json::Value>(line_str) else {
            continue;
        };
        if tokens.matches_json_session(&val) {
            return Ok(Some(val));
        }
        zeroize_json_value(&mut val);
    }
    Ok(None)
}

/// Fallible lookup of a dead-lettered order in `<orders_path>.failed` or rotated `<orders_path>.failed.1`
/// by `session_id` under shared `.results.lock` (`LOCK_SH`), returning `Ok(None)` only when neither file
/// contains `session_id`, and `Err` on storage/symlink errors.
pub fn try_find_failed_order(
    orders_path: &str,
    session_id: &str,
) -> std::io::Result<Option<serde_json::Value>> {
    let sid = session_id.trim();
    if !is_valid_checkout_session_id(sid) {
        return Ok(None);
    }
    let blind_key = blind_index_key_for_path(orders_path);
    let Some(tokens) = SessionMatchTokens::for_session(&blind_key, sid) else {
        return Ok(None);
    };
    let failed_path = format!("{orders_path}.failed");
    let failed_backup_path = format!("{failed_path}.1");
    let any_exists = reject_if_symlink(&failed_path, "read")?.is_some()
        || reject_if_symlink(&failed_backup_path, "read")?.is_some();
    if !any_exists {
        return Ok(None);
    }

    with_results_shared_lock(orders_path, |_| {
        if let Some(found) = try_find_matching_session_in_jsonl(&failed_path, &tokens)? {
            return Ok(Some(found));
        }
        try_find_matching_session_in_jsonl(&failed_backup_path, &tokens)
    })
}

/// Looks up a dead-lettered order in `<orders_path>.failed` by `session_id`.
pub fn find_failed_order(orders_path: &str, session_id: &str) -> Option<serde_json::Value> {
    match try_find_failed_order(orders_path, session_id) {
        Ok(v) => v,
        Err(e) => {
            tracing::error!("failed to inspect dead-lettered orders: {e}");
            None
        }
    }
}

/// Fallible lookup of a pending order in `orders_path`, `<orders_path>.1`, and `<orders_path>.done`
/// by `session_id`, excluding any order already marked completed in `.processed[.1]`,
/// `.results.jsonl[.1]`, or `.failed[.1]`.
pub fn try_find_pending_order(
    orders_path: &str,
    session_id: &str,
) -> std::io::Result<Option<serde_json::Value>> {
    match probe_pending_order_in_queue_files(orders_path, session_id)? {
        PendingQueueLookup::Pending(v) => Ok(Some(v)),
        PendingQueueLookup::CompletedInProcessed | PendingQueueLookup::NotFound => Ok(None),
    }
}

/// Looks up a pending order in `orders_path` (`orders.jsonl`, `.1`, `.done`) by `session_id`.
pub fn find_pending_order(orders_path: &str, session_id: &str) -> Option<serde_json::Value> {
    match try_find_pending_order(orders_path, session_id) {
        Ok(v) => v,
        Err(e) => {
            tracing::error!("failed to inspect pending orders: {e}");
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp(name: &str) -> String {
        let mut p = std::env::temp_dir();
        p.push(format!("s3nomi_orders_{}_{name}.jsonl", std::process::id()));
        for suffix in [
            "",
            ".1",
            ".done",
            ".results.jsonl",
            ".results.jsonl.1",
            ".results.lock",
            ".failed",
            ".failed.1",
            ".processed",
            ".processed.1",
            ".awaiting.jsonl",
            ".archive.jsonl",
            ".archive.1.jsonl",
            ".corrupt",
            ".corrupt.1",
            ".awaiting.jsonl.corrupt",
        ] {
            let _ = std::fs::remove_file(format!("{}{suffix}", p.display()));
        }
        p.to_string_lossy().into_owned()
    }

    #[tokio::test]
    async fn concurrent_appends_stay_one_record_per_line() {
        let path = tmp("concurrent");
        let q = OrderQueue::spawn(&path).await.unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "orders.jsonl must be created with mode 0600");
        }
        let mut tasks = Vec::new();
        for i in 0..100 {
            let q = q.clone();
            tasks.push(tokio::spawn(async move {
                let rec =
                    serde_json::json!({"event_id": format!("evt_{i}"), "pad": "x".repeat(8000)});
                q.append(format!("evt_{i}"), &rec).await.unwrap();
            }));
        }
        for t in tasks {
            t.await.unwrap();
        }
        let text = std::fs::read_to_string(&path).unwrap();
        assert_eq!(text.lines().count(), 100);
        for l in text.lines() {
            serde_json::from_str::<serde_json::Value>(l).expect("every line is intact JSON");
        }
    }

    #[tokio::test]
    async fn duplicate_events_sessions_and_invoices_are_shared_and_ignored_across_restarts() {
        let path = tmp("dedupe");
        let rec = serde_json::json!({"event_id": "evt_1", "session_id": "cs_1"});
        let q = OrderQueue::spawn(&path).await.unwrap();
        let q_shared = OrderQueue::spawn(&path).await.unwrap();
        q.append("evt_1".into(), &rec).await.unwrap();
        q_shared
            .append(
                "evt_sync_cs_1".into(),
                &serde_json::json!({"event_id": "evt_sync_cs_1", "session_id": "cs_1"}),
            )
            .await
            .unwrap();
        q.append(
            "evt_inv_paid_1".into(),
            &serde_json::json!({"event_id": "evt_inv_paid_1", "invoice_id": "in_yr2_1", "order_type": "renewal"}),
        )
        .await
        .unwrap();
        q_shared
            .append(
                "evt_inv_succ_1".into(),
                &serde_json::json!({"event_id": "evt_inv_succ_1", "invoice_id": "in_yr2_1", "order_type": "renewal"}),
            )
            .await
            .unwrap();
        q.flush().await;
        drop(q);
        drop(q_shared);

        let q2 = OrderQueue::spawn(&path).await.unwrap();
        q2.append("evt_1".into(), &rec).await.unwrap();
        q2.append(
            "evt_inv_retry".into(),
            &serde_json::json!({"event_id": "evt_inv_retry", "invoice_id": "in_yr2_1", "order_type": "renewal"}),
        )
        .await
        .unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap().lines().count(), 2);
    }

    fn pr1_sid(orders_path: &str, sid: &str) -> String {
        let bk = blind_index_key_for_path(orders_path);
        blind_kind_marker(&bk, "session", sid).unwrap()
    }

    fn pr1_evt(orders_path: &str, evt: &str) -> String {
        let bk = blind_index_key_for_path(orders_path);
        blind_index_payment_ref(&bk, evt).unwrap()
    }

    #[tokio::test]
    async fn passive_peek_never_burns_secret_and_explicit_claim_burns_all_duplicates() {
        let path = tmp("lookup");
        let results_path = format!("{path}.results.jsonl");
        let failed_path = format!("{path}.failed");
        let q = OrderQueue::spawn(&path).await.unwrap();
        let pending_rec = serde_json::json!({
            "event_id": "evt_lookup_1",
            "session_id": "cs_lookup_1",
            "order_type": "subscription"
        });
        q.append("evt_lookup_1".into(), &pending_rec).await.unwrap();

        assert!(find_pending_order(&path, "cs_lookup_1").is_some());
        assert!(find_failed_order(&path, "cs_lookup_1").is_none());
        assert!(peek_provisioned_result(&path, "cs_lookup_1", false).is_none());

        let now = current_unix_secs();
        let prov_rec_dup_old = serde_json::json!({
            "event_id": pr1_evt(&path, "evt_lookup_1_dup"),
            "session_id": pr1_sid(&path, "cs_lookup_1"),
            "order_type": "subscription",
            "tenant_id": "cus_lookup_1",
            "bucket": "s3nomi-cus-lookup-1",
            "access_key": "AKIA1234567890ABCDEF",
            "secret_key": "0123456789abcdef0123456789abcdef01234567",
            "endpoint_url": "https://s3.s3nomi.com",
            "quota_gb": "100"
        });
        let prov_rec = serde_json::json!({
            "event_id": pr1_evt(&path, "evt_lookup_1"),
            "session_id": pr1_sid(&path, "cs_lookup_1"),
            "order_type": "subscription",
            "tenant_id": "cus_lookup_1",
            "bucket": "s3nomi-cus-lookup-1",
            "access_key": "AKIA1234567890ABCDEF",
            "secret_key": "0123456789abcdef0123456789abcdef01234567",
            "endpoint_url": "https://s3.s3nomi.com",
            "quota_gb": 100,
            "provisioned_at": now
        });
        write_mode_0600_atomic(
            &results_path,
            format!("{prov_rec_dup_old}\n{prov_rec}\n").as_bytes(),
        )
        .unwrap();

        for _ in 0..5 {
            let peeked = peek_provisioned_result(&path, "cs_lookup_1", false).unwrap();
            assert_eq!(peeked.access_key, "AKIA1234567890ABCDEF");
            assert_eq!(peeked.quota_gb, 100);
            assert!(peeked.secret_claimable);
            assert!(!peeked.secret_key_burned);
            assert!(!peeked.secret_key_claimed);
        }
        let disk_after_peeks = std::fs::read_to_string(&results_path).unwrap();
        assert!(
            disk_after_peeks.contains("0123456789abcdef0123456789abcdef01234567"),
            "passive peeks must never wipe secret_key before explicit claim"
        );
        let line0: serde_json::Value =
            serde_json::from_str(disk_after_peeks.lines().next().unwrap()).unwrap();
        assert!(line0["provisioned_at"].as_u64().is_some());

        let claim1 = attempt_claim_provisioned_secret(&path, "cs_lookup_1", true);
        let SecretClaimAttempt::Claimed(creds) = claim1 else {
            panic!("expected Claimed, got {claim1:?}");
        };
        assert_eq!(creds.metadata.access_key, "AKIA1234567890ABCDEF");
        assert_eq!(
            creds.secret_key.as_str(),
            "0123456789abcdef0123456789abcdef01234567"
        );
        assert!(
            !std::fs::read_to_string(&results_path)
                .unwrap()
                .contains("0123456789abcdef0123456789abcdef01234567"),
            "explicit claim must scrub secret_key across ALL matching lines on disk"
        );

        assert!(matches!(
            attempt_claim_provisioned_secret(&path, "cs_lookup_1", true),
            SecretClaimAttempt::AlreadyClaimed(_)
        ));
        let peek_after = peek_provisioned_result(&path, "cs_lookup_1", true).unwrap();
        assert!(!peek_after.secret_claimable);
        assert!(peek_after.secret_key_burned);
        assert!(peek_after.secret_key_claimed);

        let expired_rec = serde_json::json!({
            "event_id": pr1_evt(&path, "evt_lookup_exp"),
            "session_id": pr1_sid(&path, "cs_lookup_exp"),
            "order_type": "subscription",
            "tenant_id": "cus_lookup_exp",
            "bucket": "s3nomi-cus-lookup-exp",
            "access_key": "AKIAEXPIREDKEY123456",
            "secret_key": "EXPIRED_SECRET_MUST_NEVER_BE_RETURNED_99",
            "endpoint_url": "https://s3.s3nomi.com",
            "quota_gb": 100,
            "provisioned_at": now.saturating_sub(1000)
        });
        write_mode_0600_atomic(&results_path, format!("{expired_rec}\n").as_bytes()).unwrap();
        let peek_no_admin =
            peek_provisioned_result_with_ttl(&path, "cs_lookup_exp", 900, now, false).unwrap();
        assert!(!peek_no_admin.secret_claimable);
        assert!(peek_no_admin.secret_key_burned);
        assert!(!peek_no_admin.secret_key_claimed);
        assert!(
            !std::fs::read_to_string(&results_path)
                .unwrap()
                .contains("EXPIRED_SECRET_MUST_NEVER_BE_RETURNED_99")
        );

        let peek_with_admin =
            peek_provisioned_result_with_ttl(&path, "cs_lookup_exp", 900, now, true).unwrap();
        assert!(peek_with_admin.secret_claimable);
        match attempt_claim_provisioned_secret_with_ttl(&path, "cs_lookup_exp", 900, now, true) {
            SecretClaimAttempt::NeedsAdminRecovery { payment_ref, .. } => {
                // `payment_ref` uses unprefixed `blind_index_payment_ref(sid)` to match
                // `../s3nomi`'s Fjall `PaymentRefKind::Onboard` index, distinct from
                // `.results.jsonl`'s `blind_kind_marker("session", sid)`.
                let expected_pref = pr1_evt(&path, "cs_lookup_exp");
                assert_eq!(payment_ref, expected_pref);
                assert_ne!(payment_ref, pr1_sid(&path, "cs_lookup_exp"));
            }
            other => panic!("expected NeedsAdminRecovery, got {other:?}"),
        }
        assert!(matches!(
            attempt_claim_provisioned_secret_with_ttl(&path, "cs_lookup_exp", 900, now + 5, true),
            SecretClaimAttempt::ClaimInProgress
        ));
        abort_admin_secret_claim(&path, "cs_lookup_exp", false);
        assert!(matches!(
            attempt_claim_provisioned_secret_with_ttl(&path, "cs_lookup_exp", 900, now + 6, true),
            SecretClaimAttempt::NeedsAdminRecovery { .. }
        ));
        assert!(finalize_admin_secret_claim(&path, "cs_lookup_exp", None, None).unwrap());
        assert!(!finalize_admin_secret_claim(&path, "cs_lookup_exp", None, None).unwrap());
        assert!(matches!(
            attempt_claim_provisioned_secret_with_ttl(&path, "cs_lookup_exp", 900, now + 7, true),
            SecretClaimAttempt::AlreadyClaimed(_)
        ));

        let fail_rec = serde_json::json!({
            "event_id": pr1_evt(&path, "evt_fail_1"),
            "session_id": pr1_sid(&path, "cs_fail_1"),
            "order_type": "topup"
        });
        write_mode_0600_atomic(&failed_path, format!("{fail_rec}\n").as_bytes()).unwrap();
        assert!(find_failed_order(&path, "cs_fail_1").is_some());

        let unburned_sub = serde_json::json!({
            "event_id": pr1_evt(&path, "evt_cap_leak_99"),
            "session_id": pr1_sid(&path, "cs_cap_secret_99"),
            "invoice_id": blind_kind_marker(&blind_index_key_for_path(&path), "invoice", "in_cap_leak_99").unwrap(),
            "order_type": "subscription",
            "tenant_id": "cus_cap_99",
            "bucket": "s3nomi-cus-cap-99",
            "access_key": "AKIACAP99KEYABCDEF01",
            "secret_key": "NEVER_CLAIMABLE_BY_EVT_OR_INV_ID_012345",
            "provisioned_at": now
        });
        write_mode_0600_atomic(&results_path, format!("{unburned_sub}\n").as_bytes()).unwrap();
        for non_session_id in [
            "evt_cap_leak_99",
            "in_cap_leak_99",
            "evt_lookup_1",
            "evt_fail_1",
        ] {
            assert!(peek_provisioned_result(&path, non_session_id, true).is_none());
            assert!(matches!(
                attempt_claim_provisioned_secret(&path, non_session_id, true),
                SecretClaimAttempt::NotFound
            ));
            assert!(find_pending_order(&path, non_session_id).is_none());
            assert!(find_failed_order(&path, non_session_id).is_none());
        }
        assert!(matches!(
            attempt_claim_provisioned_secret(&path, "cs_cap_secret_99", false),
            SecretClaimAttempt::Claimed(_)
        ));
    }

    #[tokio::test]
    async fn resolve_order_status_propagates_append_and_stripe_errors_and_heals_stale_awaiting() {
        let path = tmp("resolve_1_2");
        let q = OrderQueue::spawn(&path).await.unwrap();

        let stripe_hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let stripe_hits_srv = stripe_hits.clone();
        let sepa_settled = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let sepa_settled_srv = sepa_settled.clone();

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let mock_stripe = axum::Router::new().route(
            "/v1/checkout/sessions/{sid}",
            axum::routing::get(move |axum::extract::Path(sid): axum::extract::Path<String>| {
                let hits = stripe_hits_srv.clone();
                let settled = sepa_settled_srv.clone();
                async move {
                    hits.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    match sid.as_str() {
                        "cs_live_429_rate_limited_123456" => (
                            axum::http::StatusCode::TOO_MANY_REQUESTS,
                            axum::Json(serde_json::json!({ "error": { "message": "rate limit" } })),
                        ),
                        "cs_live_404_nonexistent_1234567" => (
                            axum::http::StatusCode::NOT_FOUND,
                            axum::Json(serde_json::json!({ "error": { "message": "no such session" } })),
                        ),
                        "cs_live_foreign_product_1234567" => (
                            axum::http::StatusCode::OK,
                            axum::Json(serde_json::json!({
                                "id": sid,
                                "object": "checkout.session",
                                "livemode": true,
                                "status": "complete",
                                "payment_status": "paid",
                                "metadata": {}
                            })),
                        ),
                        "cs_live_sepa_stale_123456789012" => {
                            let ps = if settled.load(std::sync::atomic::Ordering::SeqCst) {
                                "paid"
                            } else {
                                "unpaid"
                            };
                            (
                                axum::http::StatusCode::OK,
                                axum::Json(serde_json::json!({
                                    "id": sid,
                                    "object": "checkout.session",
                                    "livemode": true,
                                    "mode": "subscription",
                                    "status": "complete",
                                    "payment_status": ps,
                                    "customer": "cus_sepa_healed",
                                    "metadata": { "order_type": "subscription", "quota_gb": "100", "monthly_quota_gb": "8.4" }
                                })),
                            )
                        }
                        "cs_live_topup_expired_123456789" => (
                            axum::http::StatusCode::OK,
                            axum::Json(serde_json::json!({
                                "id": sid,
                                "object": "checkout.session",
                                "livemode": true,
                                "mode": "payment",
                                "status": "expired",
                                "payment_status": "unpaid",
                                "metadata": {
                                    "order_type": "topup",
                                    "access_key_id": "AKIA1234567890ABCDEF"
                                }
                            })),
                        ),
                        _ => (
                            axum::http::StatusCode::OK,
                            axum::Json(serde_json::json!({
                                "id": sid,
                                "object": "checkout.session",
                                "livemode": true,
                                "mode": "subscription",
                                "status": "complete",
                                "payment_status": "paid",
                                "customer": "cus_paid_ok",
                                "metadata": { "order_type": "subscription", "quota_gb": "100", "monthly_quota_gb": "8.4" }
                            })),
                        ),
                    }
                }
            }),
        );
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, mock_stripe).await;
        });

        let cfg = StripeConfig {
            secret_key: Some(stripe::shared_secret("sk_live_mock_key")),
            secret_key_error: None,
            webhook_secret: Some(stripe::shared_secret("whsec_mock")),
            webhook_secret_error: None,
            site_url: "https://s3nomi.com".into(),
            api_base: format!("http://{addr}"),
            price_id: None,
            pass_price_id: None,
            starter_pass_price_id: None,
            topup_price_id: None,
            portal_config_id: None,
            automatic_tax: false,
            automatic_tax_error: None,
            publishable_key: None,
            devnet_sandbox: false,
            devnet_sandbox_error: None,
            orders_path: path.clone(),
        };
        let guard = StripeLookupGuard::new();

        assert_eq!(
            resolve_order_status(
                &cfg,
                &q,
                &guard,
                false,
                "cs_live_429_rate_limited_123456",
                Some(&CanonicalClientIp::from("203.0.113.10")),
            )
            .await,
            OrderStatusResolution::TemporaryError
        );

        let before_404 = stripe_hits.load(std::sync::atomic::Ordering::SeqCst);
        assert_eq!(
            resolve_order_status(
                &cfg,
                &q,
                &guard,
                false,
                "cs_live_404_nonexistent_1234567",
                Some(&CanonicalClientIp::from("203.0.113.11")),
            )
            .await,
            OrderStatusResolution::NotFound
        );
        assert_eq!(
            stripe_hits.load(std::sync::atomic::Ordering::SeqCst),
            before_404 + 1
        );
        assert_eq!(
            resolve_order_status(
                &cfg,
                &q,
                &guard,
                false,
                "cs_live_404_nonexistent_1234567",
                Some(&CanonicalClientIp::from("203.0.113.12")),
            )
            .await,
            OrderStatusResolution::NotFound
        );
        assert_eq!(
            stripe_hits.load(std::sync::atomic::Ordering::SeqCst),
            before_404 + 1,
            "cached 404 session must not re-query Stripe"
        );

        assert_eq!(
            resolve_order_status(
                &cfg,
                &q,
                &guard,
                false,
                "cs_live_foreign_product_1234567",
                Some(&CanonicalClientIp::from("203.0.113.13")),
            )
            .await,
            OrderStatusResolution::NotFound
        );
        assert_eq!(std::fs::read_to_string(&path).unwrap().lines().count(), 0);

        let (dead_tx, dead_rx) = mpsc::channel::<Job>(1);
        drop(dead_rx);
        let dead_queue = OrderQueue {
            tx: Arc::new(dead_tx),
        };
        guard.record_minted_session("cs_live_append_fail_12345678901");
        assert_eq!(
            resolve_order_status(
                &cfg,
                &dead_queue,
                &guard,
                false,
                "cs_live_append_fail_12345678901",
                Some(&CanonicalClientIp::from("203.0.113.14")),
            )
            .await,
            OrderStatusResolution::TemporaryError
        );

        let now = current_unix_secs();
        record_awaiting_async_order_at(
            &path,
            "cs_live_sepa_stale_123456789012",
            "subscription",
            "awaiting_payment",
            now,
        )
        .unwrap();
        sepa_settled.store(true, std::sync::atomic::Ordering::SeqCst);
        let hits_before_fresh = stripe_hits.load(std::sync::atomic::Ordering::SeqCst);
        assert_eq!(
            resolve_order_status(
                &cfg,
                &q,
                &guard,
                false,
                "cs_live_sepa_stale_123456789012",
                Some(&CanonicalClientIp::from("203.0.113.15")),
            )
            .await,
            OrderStatusResolution::AwaitingAsyncPayment
        );
        assert_eq!(
            stripe_hits.load(std::sync::atomic::Ordering::SeqCst),
            hits_before_fresh,
            "fresh awaiting.jsonl entry (<60s) must not hit Stripe"
        );

        record_awaiting_async_order_at(
            &path,
            "cs_live_sepa_stale_123456789012",
            "subscription",
            "awaiting_payment",
            now.saturating_sub(120),
        )
        .unwrap();
        // Verify repeated `record_awaiting_async_order_at` deduplicated in place (1 line, not 2!)
        assert_eq!(
            std::fs::read_to_string(format!("{path}.awaiting.jsonl"))
                .unwrap()
                .lines()
                .count(),
            1
        );
        guard.record_minted_session("cs_live_sepa_stale_123456789012");
        assert_eq!(
            resolve_order_status(
                &cfg,
                &q,
                &guard,
                false,
                "cs_live_sepa_stale_123456789012",
                Some(&CanonicalClientIp::from("203.0.113.15")),
            )
            .await,
            OrderStatusResolution::Pending
        );
        assert!(find_pending_order(&path, "cs_live_sepa_stale_123456789012").is_some());

        // Regression test for 1.16.3: Expired awaiting `"topup"` session preserves `"order_type": "topup"`!
        record_awaiting_async_order_at(
            &path,
            "cs_live_topup_expired_123456789",
            "topup",
            "awaiting_payment",
            now.saturating_sub(120),
        )
        .unwrap();
        guard.record_minted_session("cs_live_topup_expired_123456789");
        assert_eq!(
            resolve_order_status(
                &cfg,
                &q,
                &guard,
                false,
                "cs_live_topup_expired_123456789",
                Some(&CanonicalClientIp::from("203.0.113.16")),
            )
            .await,
            OrderStatusResolution::Failed
        );
        let (_, _, preserved_ot) =
            try_find_awaiting_async_order_details(&path, "cs_live_topup_expired_123456789")
                .unwrap()
                .unwrap();
        assert_eq!(preserved_ot, "topup");

        srv.abort();
    }

    #[tokio::test]
    async fn crash_truncated_orders_eof_quarantine_utf8_nul_repair_and_parent_dir_fsync() {
        use std::io::Write;

        let root_dir =
            std::env::temp_dir().join(format!("s3nomi_orders_1_3_crash_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root_dir);
        std::fs::create_dir_all(&root_dir).unwrap();
        let nested_dir = root_dir.join("nested");
        let orders_path = nested_dir
            .join("orders.jsonl")
            .to_string_lossy()
            .into_owned();
        let corrupt_path = format!("{orders_path}.corrupt");

        assert_eq!(
            canonical_queue_key("orders.jsonl"),
            canonical_queue_key("./orders.jsonl"),
            "bare filename and ./filename must resolve to identical canonical queue keys"
        );

        let root_fsync_before = test_dir_fsync_count(&root_dir);
        let q1 = OrderQueue::spawn(&orders_path).await.unwrap();
        assert!(
            test_dir_fsync_count(&root_dir) > root_fsync_before,
            "creating nested parent directory must fsync ancestor directory"
        );
        assert!(
            test_dir_fsync_count(&nested_dir) >= 2,
            "creating orders.jsonl in nested directory must fsync parent directory"
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&orders_path)
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);
        }

        let rec1 = serde_json::json!({
            "event_id": "evt_before_crash",
            "session_id": "cs_before_crash",
            "order_type": "subscription"
        });
        q1.append("evt_before_crash".into(), &rec1).await.unwrap();
        q1.flush().await;
        drop(q1);

        {
            let mut f = std::fs::OpenOptions::new()
                .append(true)
                .open(&orders_path)
                .unwrap();
            f.write_all(
                br#"{"event_id":"evt_crashed_half","session_id":"cs_crashed_half","customer":"cus_half"#,
            )
            .unwrap();
        }
        assert!(!std::fs::read(&orders_path).unwrap().ends_with(b"\n"));

        let q2 = OrderQueue::spawn(&orders_path).await.unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let cmode = std::fs::metadata(&corrupt_path)
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(cmode, 0o600, "orders.jsonl.corrupt must be mode 0600");
        }
        let corrupt_text = std::fs::read_to_string(&corrupt_path).unwrap();
        let corrupt_rec: serde_json::Value =
            serde_json::from_str(corrupt_text.lines().next().unwrap()).unwrap();
        assert!(
            corrupt_rec["fragment_utf8_lossy"]
                .as_str()
                .unwrap()
                .contains("evt_crashed_half")
        );

        let rec_next = serde_json::json!({
            "event_id": "evt_next_paid",
            "session_id": "cs_next_paid",
            "order_type": "subscription"
        });
        q2.append("evt_next_paid".into(), &rec_next).await.unwrap();

        let rec_retried = serde_json::json!({
            "event_id": "evt_crashed_half",
            "session_id": "cs_crashed_half",
            "order_type": "subscription"
        });
        q2.append("evt_crashed_half".into(), &rec_retried)
            .await
            .unwrap();

        q2.append("evt_before_crash".into(), &rec1).await.unwrap();
        q2.flush().await;
        drop(q2);

        let after_q2 = std::fs::read_to_string(&orders_path).unwrap();
        assert!(after_q2.ends_with('\n'));
        let parsed_q2: Vec<serde_json::Value> = after_q2
            .lines()
            .map(|l| {
                serde_json::from_str(l).expect("every line after crash recovery must be valid JSON")
            })
            .collect();
        assert_eq!(parsed_q2.len(), 3);
        assert_eq!(parsed_q2[0]["event_id"], "evt_before_crash");
        assert_eq!(parsed_q2[1]["event_id"], "evt_next_paid");
        assert_eq!(parsed_q2[2]["event_id"], "evt_crashed_half");

        {
            let mut f = std::fs::OpenOptions::new()
                .append(true)
                .open(&orders_path)
                .unwrap();
            f.write_all(
                br#"{"event_id":"evt_complete_no_nl","session_id":"cs_complete_no_nl","order_type":"topup"}"#,
            )
            .unwrap();
        }
        let q3 = OrderQueue::spawn(&orders_path).await.unwrap();
        q3.append(
            "evt_complete_no_nl".into(),
            &serde_json::json!({"event_id": "evt_complete_no_nl", "session_id": "cs_complete_no_nl"}),
        )
        .await
        .unwrap();
        q3.append(
            "evt_after_no_nl".into(),
            &serde_json::json!({"event_id": "evt_after_no_nl", "session_id": "cs_after_no_nl"}),
        )
        .await
        .unwrap();
        q3.flush().await;
        drop(q3);

        let after_q3 = std::fs::read_to_string(&orders_path).unwrap();
        assert_eq!(after_q3.lines().count(), 5);
        assert!(find_pending_order(&orders_path, "cs_complete_no_nl").is_some());
        assert!(find_pending_order(&orders_path, "cs_after_no_nl").is_some());

        {
            let mut f = std::fs::OpenOptions::new()
                .append(true)
                .open(&orders_path)
                .unwrap();
            f.write_all(
                b"\0\0\0{\"event_id\":\"evt_nul_salvaged\",\"session_id\":\"cs_nul_salvaged\"}\n",
            )
            .unwrap();
            f.write_all(b"\xff\xfe_corrupt_sector_line\n").unwrap();
            f.write_all(b"{\"event_id\":\"evt_utf8_cut\",\"email\":\"jos\xc3")
                .unwrap();
        }
        std::fs::write(
            format!("{orders_path}.processed"),
            b"evt_proc_preserved_1\n\xff\xfe\nevt_proc_preserved_2\n",
        )
        .unwrap();
        let fail_utf8_line = serde_json::json!({
            "event_id": pr1_evt(&orders_path, "evt_fail_utf8"),
            "session_id": pr1_sid(&orders_path, "cs_fail_utf8"),
        });
        let mut failed_bytes = b"\xff\xfe_bad\n".to_vec();
        failed_bytes.extend_from_slice(format!("{fail_utf8_line}\n").as_bytes());
        std::fs::write(format!("{orders_path}.failed"), &failed_bytes).unwrap();
        let await_valid_line = serde_json::json!({
            "session_id": pr1_sid(&orders_path, "cs_await_valid_1"),
            "order_type": "subscription",
            "status": "awaiting_payment",
            "updated_at": 100,
        });
        std::fs::write(
            format!("{orders_path}.awaiting.jsonl"),
            format!("{await_valid_line}\n{{\"session_id\":\"cs_await_cut\",\"stat").as_bytes(),
        )
        .unwrap();

        let q4 = OrderQueue::spawn(&orders_path).await.unwrap();
        let repaired_utf8 = std::fs::read_to_string(&orders_path)
            .expect("repaired orders.jsonl must be valid UTF-8");
        assert!(repaired_utf8.ends_with('\n'));
        for line in repaired_utf8.lines() {
            serde_json::from_str::<serde_json::Value>(line).unwrap();
        }
        assert!(find_pending_order(&orders_path, "cs_nul_salvaged").is_some());
        assert!(find_failed_order(&orders_path, "cs_fail_utf8").is_some());

        let count_before_dedup = repaired_utf8.lines().count();
        q4.append(
            "evt_proc_preserved_2".into(),
            &serde_json::json!({"event_id": "evt_proc_preserved_2", "session_id": "cs_proc_2"}),
        )
        .await
        .unwrap();
        q4.flush().await;
        assert_eq!(
            std::fs::read_to_string(&orders_path)
                .unwrap()
                .lines()
                .count(),
            count_before_dedup,
            "non-UTF-8 line in .processed must not blind deduplication of valid lines"
        );

        record_awaiting_async_order(
            &orders_path,
            "cs_await_after_repair",
            "subscription",
            "failed",
        )
        .unwrap();
        assert_eq!(
            find_awaiting_async_order(&orders_path, "cs_await_valid_1"),
            Some(AsyncOrderState::AwaitingPayment)
        );
        assert_eq!(
            find_awaiting_async_order(&orders_path, "cs_await_after_repair"),
            Some(AsyncOrderState::PaymentFailed)
        );
        for line in std::fs::read_to_string(format!("{orders_path}.awaiting.jsonl"))
            .unwrap()
            .lines()
        {
            serde_json::from_str::<serde_json::Value>(line).unwrap();
        }

        drop(q4);
        let _ = std::fs::remove_dir_all(&root_dir);
    }

    #[tokio::test]
    async fn secret_burn_fsyncs_parent_dir_wipes_orphan_tmps_and_scrubs_truncated_results() {
        let dir =
            std::env::temp_dir().join(format!("s3nomi_orders_1_3_burn_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let orders_path = dir.join("orders.jsonl").to_string_lossy().into_owned();
        let results_path = format!("{orders_path}.results.jsonl");

        let orphan_tmp = dir.join("orders.jsonl.results.jsonl.tmp.99999.1700000000.0");
        std::fs::write(
            &orphan_tmp,
            br#"{"session_id":"cs_orphan_1","secret_key":"ORPHAN_TMP_UNBURNED_SECRET_KEY_00001"}"#,
        )
        .unwrap();

        let now = current_unix_secs();
        let valid_res = serde_json::json!({
            "event_id": pr1_evt(&orders_path, "evt_burn_1"),
            "session_id": pr1_sid(&orders_path, "cs_burn_fsync_1"),
            "order_type": "subscription",
            "tenant_id": "cus_burn_1",
            "bucket": "s3nomi-cus-burn-1",
            "access_key": "AKIABURN1234567890AB",
            "secret_key": "LIVE_CLAIMABLE_SECRET_KEY_0123456789ABCD",
            "endpoint_url": "https://s3.s3nomi.com",
            "quota_gb": 100,
            "provisioned_at": now
        });
        let mut raw_results = format!("{valid_res}\n").into_bytes();
        raw_results.extend_from_slice(
            b"{\"event_id\":\"evt_trunc_res\",\"session_id\":\"cs_trunc_res\",\"secret_key\":\"IMMORTAL_TRUNCATED_SECRET_999\",\"bucket\":\"\xff",
        );
        std::fs::write(&results_path, &raw_results).unwrap();

        let q = OrderQueue::spawn(&orders_path).await.unwrap();

        assert!(
            !orphan_tmp.exists(),
            "crash-orphaned .results.jsonl.tmp.* snapshot must be unlinked on startup"
        );

        let cleaned_results = std::fs::read_to_string(&results_path)
            .expect("repaired results.jsonl must be valid UTF-8");
        assert!(cleaned_results.ends_with('\n'));
        assert!(!cleaned_results.contains("IMMORTAL_TRUNCATED_SECRET_999"));
        assert!(!Path::new(&format!("{results_path}.corrupt")).exists());
        assert!(peek_provisioned_result(&orders_path, "cs_burn_fsync_1", false).is_some());

        let fsync_before_burn = test_dir_fsync_count(&dir);
        match attempt_claim_provisioned_secret(&orders_path, "cs_burn_fsync_1", false) {
            SecretClaimAttempt::Claimed(creds) => {
                assert_eq!(
                    creds.secret_key.as_str(),
                    "LIVE_CLAIMABLE_SECRET_KEY_0123456789ABCD"
                );
            }
            other => panic!("expected Claimed, got {other:?}"),
        }
        assert!(
            test_dir_fsync_count(&dir) > fsync_before_burn,
            "atomic secret burn in write_mode_0600_atomic must fsync parent directory"
        );
        assert!(
            !std::fs::read_to_string(&results_path)
                .unwrap()
                .contains("LIVE_CLAIMABLE_SECRET_KEY_0123456789ABCD")
        );

        #[cfg(unix)]
        {
            let unburned_2 = serde_json::json!({
                "event_id": pr1_evt(&orders_path, "evt_burn_2"),
                "session_id": pr1_sid(&orders_path, "cs_burn_fail_closed_2"),
                "order_type": "subscription",
                "tenant_id": "cus_burn_2",
                "bucket": "s3nomi-cus-burn-2",
                "access_key": "AKIABURN2222222222AB",
                "secret_key": "FAIL_CLOSED_SECRET_KEY_PRESERVED_1234567",
                "provisioned_at": now
            });
            write_mode_0600_atomic(&results_path, format!("{unburned_2}\n").as_bytes()).unwrap();
            let lock_path = format!("{orders_path}.results.lock");
            let _ = std::fs::remove_file(&lock_path);
            std::os::unix::fs::symlink("/dev/null", &lock_path).unwrap();

            assert!(matches!(
                attempt_claim_provisioned_secret(&orders_path, "cs_burn_fail_closed_2", false),
                SecretClaimAttempt::StorageError(_)
            ));
            std::fs::remove_file(&lock_path).unwrap();
            assert!(matches!(
                attempt_claim_provisioned_secret(&orders_path, "cs_burn_fail_closed_2", false),
                SecretClaimAttempt::Claimed(_)
            ));
        }

        drop(q);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn o1_results_cache_zero_reserialize_incremental_append_and_single_line_claim() {
        use std::io::Write;

        let dir = std::env::temp_dir().join(format!("s3nomi_orders_1_4_o1_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let orders_path = dir.join("orders.jsonl").to_string_lossy().into_owned();
        let results_path = format!("{orders_path}.results.jsonl");
        let _q = OrderQueue::spawn(&orders_path).await.unwrap();

        let now = current_unix_secs();
        let mut initial_buf = String::new();
        for i in 0..200 {
            let rec = serde_json::json!({
                "event_id": pr1_evt(&orders_path, &format!("evt_hist_{i}")),
                "session_id": pr1_sid(&orders_path, &format!("cs_hist_{i:06}")),
                "order_type": "subscription",
                "tenant_id": format!("cus_hist_{i}"),
                "bucket": format!("s3nomi-cus-hist-{i}"),
                "access_key": format!("AKIAHIST{i:012}"),
                "secret_key": serde_json::Value::Null,
                "secret_key_burned": true,
                "secret_key_claimed": true,
                "endpoint_url": "https://s3.s3nomi.com",
                "quota_gb": 100,
                "provisioned_at": now.saturating_sub(60)
            });
            initial_buf.push_str(&rec.to_string());
            initial_buf.push('\n');
        }
        write_mode_0600_atomic(&results_path, initial_buf.as_bytes()).unwrap();

        // Warm cache on first peek (`dirty == false` -> 0 serializations, 0 disk writes!)
        let ser_before_warm = test_results_serialize_count(&orders_path);
        let m0 =
            try_peek_provisioned_result_with_ttl(&orders_path, "cs_hist_000042", 900, now, false)
                .unwrap()
                .unwrap();
        assert_eq!(m0.access_key, "AKIAHIST000000000042");
        assert_eq!(
            test_results_serialize_count(&orders_path),
            ser_before_warm,
            "clean results.jsonl peek must perform ZERO JSON serializations"
        );

        // 50 steady-state passive status checks (provisioned, pending, unknown) MUST perform
        // ZERO JSON parses, ZERO JSON serializations, and ZERO directory fsyncs!
        let parses_after_warm = test_results_parse_count(&orders_path);
        let fsyncs_after_warm = test_dir_fsync_count(&dir);
        for i in 0..50 {
            let sid = if i % 2 == 0 {
                format!("cs_hist_{:06}", i)
            } else {
                format!("cs_unknown_poll_{i:06}")
            };
            let _ =
                try_peek_provisioned_result_with_ttl(&orders_path, &sid, 900, now, false).unwrap();
        }
        assert_eq!(
            test_results_parse_count(&orders_path),
            parses_after_warm,
            "cached steady-state peeks must perform ZERO JSON parses"
        );
        assert_eq!(
            test_results_serialize_count(&orders_path),
            ser_before_warm,
            "cached steady-state peeks must perform ZERO JSON serializations"
        );
        assert_eq!(test_dir_fsync_count(&dir), fsyncs_after_warm);

        // Simulate `s3nomi-onboard` appending ONE new live claimable order onto `results.jsonl`:
        // incremental tail indexing MUST parse ONLY the 1 new line (not all 201 lines)!
        let live_rec = serde_json::json!({
            "event_id": pr1_evt(&orders_path, "evt_new_live"),
            "session_id": pr1_sid(&orders_path, "cs_new_live_201"),
            "order_type": "subscription",
            "tenant_id": "cus_new_201",
            "bucket": "s3nomi-cus-new-201",
            "access_key": "AKIANEW201KEYABCDEF0",
            "secret_key": "LIVE_201_SECRET_KEY_VALUE_0123456789ABCD",
            "endpoint_url": "https://s3.s3nomi.com",
            "quota_gb": 100,
            "provisioned_at": now
        });
        {
            let mut f = std::fs::OpenOptions::new()
                .append(true)
                .open(&results_path)
                .unwrap();
            writeln!(f, "{live_rec}").unwrap();
            f.sync_data().unwrap();
        }

        let parses_before_delta = test_results_parse_count(&orders_path);
        let peek_live =
            try_peek_provisioned_result_with_ttl(&orders_path, "cs_new_live_201", 900, now, false)
                .unwrap()
                .unwrap();
        assert!(peek_live.secret_claimable);
        assert_eq!(
            test_results_parse_count(&orders_path) - parses_before_delta,
            1,
            "incremental append must parse ONLY the 1 newly appended line, not the 200 prefix lines"
        );
        assert_eq!(test_results_serialize_count(&orders_path), ser_before_warm);

        // Explicit claim on `cs_new_live_201` among 200 historical burned lines MUST serialize
        // ONLY the 1 modified line (copying the 200 burned lines verbatim as byte slices)!
        let parses_before_claim = test_results_parse_count(&orders_path);
        let ser_before_claim = test_results_serialize_count(&orders_path);
        match attempt_claim_provisioned_secret_with_ttl(
            &orders_path,
            "cs_new_live_201",
            900,
            now,
            false,
        ) {
            SecretClaimAttempt::Claimed(creds) => {
                assert_eq!(
                    creds.secret_key.as_str(),
                    "LIVE_201_SECRET_KEY_VALUE_0123456789ABCD"
                );
            }
            other => panic!("expected Claimed, got {other:?}"),
        }
        assert_eq!(
            test_results_serialize_count(&orders_path) - ser_before_claim,
            1,
            "claiming 1 order must serialize ONLY the 1 modified line, not all 201 lines"
        );
        assert!(
            test_results_parse_count(&orders_path) - parses_before_claim <= 2,
            "claiming 1 order must bypass JSON parsing on clean historical burned lines"
        );
        // Verify all 201 lines remain valid JSON and secret is wiped!
        let disk_after = std::fs::read_to_string(&results_path).unwrap();
        assert!(!disk_after.contains("LIVE_201_SECRET_KEY_VALUE_0123456789ABCD"));
        assert_eq!(disk_after.lines().count(), 201);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn storage_errors_and_held_flock_surface_temporary_error_without_blocking_pool_starvation()
     {
        let dir =
            std::env::temp_dir().join(format!("s3nomi_orders_1_4_err_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let orders_path = dir.join("orders.jsonl").to_string_lossy().into_owned();
        let results_path = format!("{orders_path}.results.jsonl");
        let failed_path = format!("{orders_path}.failed");

        let q = OrderQueue::spawn(&orders_path).await.unwrap();
        // Queue a pending order in `orders.jsonl` AND provision it in `results.jsonl`
        q.append(
            "evt_prov_err_1".into(),
            &serde_json::json!({
                "event_id": "evt_prov_err_1",
                "session_id": "cs_prov_err_1",
                "order_type": "subscription"
            }),
        )
        .await
        .unwrap();
        let prov = serde_json::json!({
            "event_id": pr1_evt(&orders_path, "evt_prov_err_1"),
            "session_id": pr1_sid(&orders_path, "cs_prov_err_1"),
            "order_type": "subscription",
            "tenant_id": "cus_err_1",
            "bucket": "s3nomi-cus-err-1",
            "access_key": "AKIAERR1111111111111",
            "secret_key": "LIVE_SECRET_NOT_LOST_ON_IO_ERR_012345678",
            "provisioned_at": current_unix_secs()
        });
        write_mode_0600_atomic(&results_path, format!("{prov}\n").as_bytes()).unwrap();

        let cfg = StripeConfig {
            secret_key: None,
            secret_key_error: None,
            webhook_secret: None,
            webhook_secret_error: None,
            site_url: "https://s3nomi.com".into(),
            api_base: "https://api.stripe.com".into(),
            price_id: None,
            pass_price_id: None,
            starter_pass_price_id: None,
            topup_price_id: None,
            portal_config_id: None,
            automatic_tax: false,
            automatic_tax_error: None,
            publishable_key: None,
            devnet_sandbox: false,
            devnet_sandbox_error: None,
            orders_path: orders_path.clone(),
        };
        let guard = StripeLookupGuard::new();

        // 1. Regression test for 1.4.3 & 1.16.1: Symlinked `results.jsonl` or `.failed` MUST return
        //    `OrderStatusResolution::TemporaryError` (NOT fall through to `Pending` forever!)
        #[cfg(unix)]
        {
            let saved_res = format!("{results_path}.saved_test");
            std::fs::rename(&results_path, &saved_res).unwrap();
            std::os::unix::fs::symlink(&saved_res, &results_path).unwrap();
            assert_eq!(
                resolve_order_status(&cfg, &q, &guard, false, "cs_prov_err_1", None).await,
                OrderStatusResolution::TemporaryError,
                "symlinked results.jsonl must return TemporaryError instead of Pending"
            );
            std::fs::remove_file(&results_path).unwrap();

            // With `results.jsonl` absent, symlinked `.failed` MUST ALSO return `TemporaryError`!
            std::os::unix::fs::symlink("/dev/null", &failed_path).unwrap();
            assert_eq!(
                resolve_order_status(&cfg, &q, &guard, false, "cs_prov_err_1", None).await,
                OrderStatusResolution::TemporaryError,
                "symlinked .failed must return TemporaryError instead of Pending"
            );
            std::fs::remove_file(&failed_path).unwrap();
            std::fs::rename(&saved_res, &results_path).unwrap();
        }

        // 2. Regression test for 1.15: External holder of `flock(LOCK_EX)` on `.results.lock` + 40 concurrent
        //    status polls MUST time out cleanly as `TemporaryError` without starving Tokio's blocking pool
        //    (verified by running a concurrent unrelated `spawn_blocking` probe alongside the flood)!
        #[cfg(unix)]
        {
            use std::os::unix::io::AsRawFd;
            set_test_lock_timeout_ms(&orders_path, Some(50));
            let lock_path = format!("{orders_path}.results.lock");
            let ext_lock_file = std::fs::OpenOptions::new()
                .create(true)
                .truncate(false)
                .read(true)
                .write(true)
                .open(&lock_path)
                .unwrap();
            let rc =
                unsafe { libc::flock(ext_lock_file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
            assert_eq!(rc, 0);

            let mut flood = Vec::new();
            for _ in 0..40 {
                let c = cfg.clone();
                let qc = q.clone();
                let gc = guard.clone();
                flood.push(tokio::spawn(async move {
                    resolve_order_status(&c, &qc, &gc, false, "cs_prov_err_1", None).await
                }));
            }
            // Concurrent unrelated `spawn_blocking` task completes immediately while flood is active!
            let unrelated_ok = tokio::time::timeout(
                Duration::from_millis(500),
                tokio::task::spawn_blocking(|| 42usize),
            )
            .await
            .expect("blocking pool must never starve during .results.lock contention")
            .unwrap();
            assert_eq!(unrelated_ok, 42);

            for handle in flood {
                assert_eq!(
                    handle.await.unwrap(),
                    OrderStatusResolution::TemporaryError,
                    "wedged .results.lock must surface TemporaryError cleanly"
                );
            }
            unsafe {
                let _ = libc::flock(ext_lock_file.as_raw_fd(), libc::LOCK_UN);
            }
            drop(ext_lock_file);
            set_test_lock_timeout_ms(&orders_path, None);

            // Once `.results.lock` is released, status resolution immediately recovers to `Provisioned`!
            match resolve_order_status(&cfg, &q, &guard, false, "cs_prov_err_1", None).await {
                OrderStatusResolution::Provisioned(m) => {
                    assert!(m.secret_claimable);
                    assert_eq!(m.access_key, "AKIAERR1111111111111");
                }
                other => panic!("expected Provisioned after lock release, got {other:?}"),
            }
        }

        // 3. Regression test for 1.16.2: Duplicate `results.jsonl` lines where line 0 has a live secret
        //    and line 1 has `secret_key: null` MUST still report `secret_claimable: true` when `allow_admin_recovery = false`,
        //    AND `finalize_admin_secret_claim` MUST scrub unburned secrets even if a duplicate already had `secret_key_claimed: true`!
        let now = current_unix_secs();
        let dup_line0_live = serde_json::json!({
            "event_id": pr1_evt(&orders_path, "evt_dup_16_a"),
            "session_id": pr1_sid(&orders_path, "cs_dup_16"),
            "order_type": "subscription",
            "tenant_id": "cus_dup_16",
            "bucket": "s3nomi-cus-dup-16",
            "access_key": "AKIADUP16KEYABCDEF01",
            "secret_key": "EARLIER_LIVE_SECRET_STILL_CLAIMABLE_1234",
            "provisioned_at": now
        });
        let dup_line1_null = serde_json::json!({
            "event_id": pr1_evt(&orders_path, "evt_dup_16_b"),
            "session_id": pr1_sid(&orders_path, "cs_dup_16"),
            "order_type": "subscription",
            "tenant_id": "cus_dup_16",
            "bucket": "s3nomi-cus-dup-16",
            "access_key": "AKIADUP16KEYABCDEF01",
            "secret_key": serde_json::Value::Null,
            "secret_key_burned": true,
            "provisioned_at": now
        });
        write_mode_0600_atomic(
            &results_path,
            format!("{dup_line0_live}\n{dup_line1_null}\n").as_bytes(),
        )
        .unwrap();
        let peek_dup = peek_provisioned_result_with_ttl(&orders_path, "cs_dup_16", 900, now, false)
            .expect("found cs_dup_16");
        assert!(
            peek_dup.secret_claimable,
            "earlier duplicate line holding live secret must keep secret_claimable=true even without admin recovery"
        );

        let mixed_claimed = serde_json::json!({
            "event_id": pr1_evt(&orders_path, "evt_fin_a"),
            "session_id": pr1_sid(&orders_path, "cs_fin_mixed"),
            "secret_key": serde_json::Value::Null,
            "secret_key_burned": true,
            "secret_key_claimed": true,
            "provisioned_at": now
        });
        let mixed_unburned = serde_json::json!({
            "event_id": pr1_evt(&orders_path, "evt_fin_b"),
            "session_id": pr1_sid(&orders_path, "cs_fin_mixed"),
            "secret_key": "LEFTOVER_DUP_SECRET_MUST_BE_SCRUBBED_777",
            "provisioned_at": now
        });
        write_mode_0600_atomic(
            &results_path,
            format!("{mixed_claimed}\n{mixed_unburned}\n").as_bytes(),
        )
        .unwrap();
        assert!(!finalize_admin_secret_claim(&orders_path, "cs_fin_mixed", None, None).unwrap());
        assert!(
            !std::fs::read_to_string(&results_path)
                .unwrap()
                .contains("LEFTOVER_DUP_SECRET_MUST_BE_SCRUBBED_777"),
            "finalize_admin_secret_claim must still scrub leftover duplicate secret_key on disk"
        );

        drop(q);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn bounded_dedup_set_and_automatic_multi_file_compaction_preserve_pending_orders_and_live_inode()
     {
        let dir =
            std::env::temp_dir().join(format!("s3nomi_orders_1_4_compact_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let orders_path = dir.join("orders.jsonl").to_string_lossy().into_owned();
        let results_path = format!("{orders_path}.results.jsonl");
        let processed_path = format!("{orders_path}.processed");
        let failed_path = format!("{orders_path}.failed");
        let awaiting_path = format!("{orders_path}.awaiting.jsonl");

        // 1. Unit-check `BoundedDedupSet`: strictly enforces `max_entries` while never evicting pinned pending IDs!
        let mut pinned = HashSet::new();
        pinned.insert("evt_pinned_pending".to_string());
        let mut bset = BoundedDedupSet::new(4);
        bset.insert_with_pinned("evt_pinned_pending".into(), Some(&pinned));
        for i in 1..=10 {
            bset.insert_with_pinned(format!("evt_old_{i}"), Some(&pinned));
        }
        assert_eq!(bset.len(), 4);
        assert!(
            bset.contains("evt_pinned_pending"),
            "pinned pending ID must never be evicted by historical churn"
        );
        assert!(!bset.contains("evt_old_1"));
        assert!(bset.contains("evt_old_10"));

        // 2. Spawn `OrderQueue` with tight test bounds so compaction & rotation run deterministically!
        let policy = QueueRetentionPolicy {
            max_seen_ids: 16,
            max_completed_orders_in_queue: 6,
            keep_completed_orders_in_queue: 3,
            max_orders_archive_bytes: 600,
            results_full_metadata_retention_secs: 3600,
            max_full_results_records: 3,
            max_results_tombstones: 5,
            max_processed_lines: 6,
            keep_processed_lines: 3,
            max_failed_lines: 4,
            keep_failed_lines: 2,
            max_awaiting_entries: 3,
            awaiting_retention_secs: 3600,
            max_corrupt_bytes: 512,
        };
        let q = OrderQueue::spawn_with_policy(&orders_path, policy)
            .await
            .unwrap();

        let now = current_unix_secs();
        let mut proc_buf = String::new();
        let mut res_buf = String::new();

        // Append 12 completed orders + 2 UNPROCESSED pending orders (`cs_pending_keep_1`, `cs_pending_keep_2`)!
        for i in 0..12 {
            let eid = format!("evt_done_{i}");
            let sid = format!("cs_done_{i:04}");
            q.append(
                eid.clone(),
                &serde_json::json!({
                    "event_id": eid,
                    "session_id": sid,
                    "order_type": "subscription"
                }),
            )
            .await
            .unwrap();
            proc_buf.push_str(&format!("{eid}\n{eid}\n")); // include duplicates to verify dedup
            let res_rec = serde_json::json!({
                "event_id": pr1_evt(&orders_path, &eid),
                "session_id": pr1_sid(&orders_path, &sid),
                "order_type": "subscription",
                "tenant_id": format!("cus_done_{i}"),
                "bucket": format!("s3nomi-cus-done-{i}"),
                "access_key": format!("AKIADONE{i:012}"),
                "secret_key": serde_json::Value::Null,
                "secret_key_burned": true,
                "secret_key_claimed": true,
                "endpoint_url": "https://s3.s3nomi.com",
                "quota_gb": 100,
                "provisioned_at": now.saturating_sub(7200) // > 3600s -> eligible for tombstone compaction!
            });
            res_buf.push_str(&format!("{res_rec}\n"));
        }
        // Also include 1 LIVE unburned secret & 1 UNCLAIMED async-payment subscription (<30d): BOTH must keep full metadata!
        let live_keep = serde_json::json!({
            "event_id": pr1_evt(&orders_path, "evt_live_keep"),
            "session_id": pr1_sid(&orders_path, "cs_live_keep"),
            "order_type": "subscription",
            "tenant_id": "cus_live_keep",
            "bucket": "s3nomi-cus-live-keep",
            "access_key": "AKIALIVEKEEP12345678",
            "secret_key": "PROTECTED_LIVE_SECRET_DURING_COMPACT_123",
            "provisioned_at": now
        });
        let sepa_unclaimed_keep = serde_json::json!({
            "event_id": pr1_evt(&orders_path, "evt_sepa_keep"),
            "session_id": pr1_sid(&orders_path, "cs_sepa_keep"),
            "order_type": "subscription",
            "tenant_id": "cus_sepa_keep",
            "bucket": "s3nomi-cus-sepa-keep",
            "access_key": "AKIASEPAKEEP12345678",
            "secret_key": serde_json::Value::Null,
            "secret_key_burned": true,
            "secret_key_claimed": false,
            "provisioned_at": now.saturating_sub(7200)
        });
        res_buf.push_str(&format!("{live_keep}\n{sepa_unclaimed_keep}\n"));

        write_mode_0600_atomic(&processed_path, proc_buf.as_bytes()).unwrap();
        write_mode_0600_atomic(&results_path, res_buf.as_bytes()).unwrap();

        // Populate `.failed` (> max_failed_lines = 4) and `.awaiting.jsonl` (including settled `cs_done_0001`!)
        let mut fail_buf = String::new();
        for i in 0..7 {
            fail_buf.push_str(&format!(
                "{}\n",
                serde_json::json!({
                    "event_id": format!("evt_dead_{i}"),
                    "session_id": format!("cs_dead_{i:04}"),
                    "secret_key": "MUST_BE_REDACTED_IN_FAILED_ROTATION"
                })
            ));
        }
        write_mode_0600_atomic(&failed_path, fail_buf.as_bytes()).unwrap();
        record_awaiting_async_order_at(
            &orders_path,
            "cs_done_0001",
            "subscription",
            "awaiting_payment",
            now,
        )
        .unwrap();
        record_awaiting_async_order_at(
            &orders_path,
            "cs_still_awaiting",
            "subscription",
            "awaiting_payment",
            now,
        )
        .unwrap();

        // Append 2 UNPROCESSED pending orders BEFORE compaction!
        for k in [1, 2] {
            q.append(
                format!("evt_pending_keep_{k}"),
                &serde_json::json!({
                    "event_id": format!("evt_pending_keep_{k}"),
                    "session_id": format!("cs_pending_keep_{k}"),
                    "order_type": "subscription"
                }),
            )
            .await
            .unwrap();
        }

        // Run compaction inside `OrderQueue`!
        q.compact_now().await.unwrap();

        // Verify `orders.jsonl` kept ONLY `keep_completed_orders_in_queue (3)` completed + BOTH `2` pending orders = `5` lines!
        let compacted_orders = std::fs::read_to_string(&orders_path).unwrap();
        assert_eq!(compacted_orders.lines().count(), 5);
        assert!(find_pending_order(&orders_path, "cs_pending_keep_1").is_some());
        assert!(find_pending_order(&orders_path, "cs_pending_keep_2").is_some());

        // CRITICAL: Appending a NEW order AFTER compaction MUST land in the NEW `orders.jsonl` inode (not an unlinked inode)!
        q.append(
            "evt_post_compact_new".into(),
            &serde_json::json!({
                "event_id": "evt_post_compact_new",
                "session_id": "cs_post_compact_new",
                "order_type": "topup"
            }),
        )
        .await
        .unwrap();
        q.flush().await;
        assert!(
            find_pending_order(&orders_path, "cs_post_compact_new").is_some(),
            "post-compaction OrderQueue appends must write to the newly compacted orders.jsonl inode"
        );
        assert_eq!(
            std::fs::read_to_string(&orders_path)
                .unwrap()
                .lines()
                .count(),
            6
        );

        // Verify bounded archive files (`orders.jsonl.archive.jsonl` & `.archive.1.jsonl`) exist with mode `0600`!
        let arch_path = format!("{orders_path}.archive.jsonl");
        let arch_bak_path = format!("{orders_path}.archive.1.jsonl");
        assert!(Path::new(&arch_path).exists() || Path::new(&arch_bak_path).exists());
        #[cfg(unix)]
        if Path::new(&arch_path).exists() {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(&arch_path).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }

        // Verify `results.jsonl` shrunk aged burned entries to compact tombstones, bounded total tombstones
        // to `<= max_results_tombstones` (5), AND preserved BOTH `cs_live_keep` AND 30d recoverable `cs_sepa_keep`!
        let compacted_results = std::fs::read_to_string(&results_path).unwrap();
        assert!(compacted_results.lines().count() <= 7); // <= 5 tombstones + 2 protected full records
        assert!(
            peek_provisioned_result(&orders_path, "cs_live_keep", false)
                .unwrap()
                .secret_claimable
        );
        assert!(
            peek_provisioned_result(&orders_path, "cs_sepa_keep", true)
                .unwrap()
                .secret_claimable,
            "unclaimed async subscription within 30d window must retain full metadata across compaction"
        );
        // Recent retained tombstone (`cs_done_0011`) still resolves locally as `Provisioned` without hitting Stripe!
        let tomb_meta = peek_provisioned_result(&orders_path, "cs_done_0011", true).unwrap();
        assert!(!tomb_meta.secret_claimable);
        assert!(tomb_meta.secret_key_burned);

        // Verify `.processed`, `.failed`, and `.awaiting.jsonl` were all compacted cleanly!
        assert!(
            std::fs::read_to_string(&processed_path)
                .unwrap()
                .lines()
                .count()
                <= 6
        );
        assert_eq!(
            std::fs::read_to_string(&failed_path)
                .unwrap()
                .lines()
                .count(),
            2
        );
        assert!(
            !std::fs::read_to_string(format!("{failed_path}.1"))
                .unwrap()
                .contains("MUST_BE_REDACTED_IN_FAILED_ROTATION")
        );
        assert_eq!(
            find_awaiting_async_order(&orders_path, "cs_done_0001"),
            None
        );
        assert_eq!(
            find_awaiting_async_order(&orders_path, "cs_still_awaiting"),
            Some(AsyncOrderState::AwaitingPayment)
        );
        assert_eq!(
            std::fs::read_to_string(&awaiting_path)
                .unwrap()
                .lines()
                .count(),
            1
        );

        drop(q);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn secret_key_ttl_clamps_bounds_and_warns_on_out_of_range_or_unparseable_values() {
        // 1. Unset or whitespace-only -> default 900s, no warning
        assert_eq!(
            resolve_secret_key_ttl_from_env_result(Ok(None)),
            SecretKeyTtlResolution {
                ttl_secs: 900,
                warning: None,
            }
        );
        assert_eq!(
            resolve_secret_key_ttl_from_env_result(Ok(Some("   "))),
            SecretKeyTtlResolution {
                ttl_secs: 900,
                warning: None,
            }
        );

        // 2. Exact boundary and interior values (60, 900, 86400) -> accepted without warning
        for valid in ["60", " 900 ", "86400"] {
            let r = resolve_secret_key_ttl_from_env_result(Ok(Some(valid)));
            assert_eq!(r.ttl_secs, valid.trim().parse::<u64>().unwrap());
            assert!(
                r.warning.is_none(),
                "unexpected warning for {valid}: {:?}",
                r.warning
            );
        }

        // 3. Below minimum (0, 1, 59) -> clamped to 60s with warning!
        for low in ["0", "1", "59"] {
            let r = resolve_secret_key_ttl_from_env_result(Ok(Some(low)));
            assert_eq!(r.ttl_secs, MIN_SECRET_KEY_TTL_SECS);
            assert!(
                r.warning
                    .as_deref()
                    .is_some_and(|w| w.contains("below minimum") && w.contains("clamping to 60s")),
                "expected low-clamp warning for {low}, got {:?}",
                r.warning
            );
        }

        // 4. Above maximum (86401, u64::MAX) -> clamped to 86_400s with warning!
        let max_u64_str = u64::MAX.to_string();
        for high in ["86401", max_u64_str.as_str()] {
            let r = resolve_secret_key_ttl_from_env_result(Ok(Some(high)));
            assert_eq!(r.ttl_secs, MAX_SECRET_KEY_TTL_SECS);
            assert!(
                r.warning.as_deref().is_some_and(
                    |w| w.contains("exceeds maximum") && w.contains("clamping to 86400s")
                ),
                "expected high-clamp warning for {high}, got {:?}",
                r.warning
            );
        }

        // 5. Non-numeric / negative / u64 overflow / non-UTF-8 -> default 900s with warning!
        for bad in ["15m", "-10", "abc", "99999999999999999999999999999"] {
            let r = resolve_secret_key_ttl_from_env_result(Ok(Some(bad)));
            assert_eq!(r.ttl_secs, DEFAULT_SECRET_KEY_TTL_SECS);
            assert!(
                r.warning
                    .as_deref()
                    .is_some_and(|w| w.contains("not a valid integer") && w.contains("900s")),
                "expected unparseable warning for {bad}, got {:?}",
                r.warning
            );
        }
        let non_utf8 = resolve_secret_key_ttl_from_env_result(Err(
            "S3NOMI_SECRET_TTL_SECS contains invalid non-UTF-8 bytes",
        ));
        assert_eq!(non_utf8.ttl_secs, DEFAULT_SECRET_KEY_TTL_SECS);
        assert!(
            non_utf8
                .warning
                .as_deref()
                .is_some_and(|w| w.contains("invalid non-UTF-8"))
        );

        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStringExt;
            let bad_os = std::ffi::OsString::from_vec(vec![0xff, 0xfe, b'x']);
            let err = os_string_into_zeroizing_utf8(bad_os, "S3NOMI_ADMIN_TOKEN").unwrap_err();
            assert!(err.contains("S3NOMI_ADMIN_TOKEN contains invalid non-UTF-8 bytes"));
        }
    }

    #[tokio::test]
    async fn revocation_dedup_preserves_post_failure_renewals_compaction_pins_and_revokes_unclaimed_secrets()
     {
        let tmp_dir =
            std::env::temp_dir().join(format!("s3nomi_site_orders_1_19_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp_dir);
        std::fs::create_dir_all(&tmp_dir).unwrap();
        let orders_path = tmp_dir.join("orders.jsonl").to_string_lossy().into_owned();
        let results_path = format!("{orders_path}.results.jsonl");

        let policy = QueueRetentionPolicy {
            max_completed_orders_in_queue: 2,
            keep_completed_orders_in_queue: 1,
            results_full_metadata_retention_secs: 1,
            ..Default::default()
        };
        let q = OrderQueue::spawn_with_policy(&orders_path, policy)
            .await
            .unwrap();

        // 1. Seed 3 completed positive purchases (`cs_done_1`, `cs_done_2`, `cs_topup_done`) so compaction will run.
        for (eid, sid, ot) in [
            ("evt_done_1", "cs_done_1", "subscription"),
            ("evt_done_2", "cs_done_2", "subscription"),
            ("evt_topup_done", "cs_topup_done", "topup"),
        ] {
            let rec = serde_json::json!({
                "event_id": eid,
                "session_id": sid,
                "order_type": ot,
                "customer": format!("cus_{sid}"),
                "status": "pending_provisioning"
            });
            q.append(eid.into(), &rec).await.unwrap();
        }
        let now = current_unix_secs();
        let r1 = serde_json::json!({
            "event_id": pr1_evt(&orders_path, "evt_done_1"),
            "session_id": pr1_sid(&orders_path, "cs_done_1"),
            "order_type": "subscription",
            "tenant_id": "cus_cs_done_1",
            "bucket": "bkt-1",
            "access_key": "AKIADONE111111111111",
            "secret_key": "UNCLAIMED_SECRET_MUST_BE_BURNED_ON_DISPUTE",
            "provisioned_at": now.saturating_sub(10)
        });
        let r2 = serde_json::json!({
            "event_id": pr1_evt(&orders_path, "evt_done_2"),
            "session_id": pr1_sid(&orders_path, "cs_done_2"),
            "order_type": "subscription",
            "tenant_id": "cus_cs_done_2",
            "bucket": "bkt-2",
            "access_key": "AKIADONE222222222222",
            "secret_key": null,
            "secret_key_burned": true,
            "secret_key_claimed": true,
            "provisioned_at": now.saturating_sub(10)
        });
        let r3 = serde_json::json!({
            "event_id": pr1_evt(&orders_path, "evt_topup_done"),
            "session_id": pr1_sid(&orders_path, "cs_topup_done"),
            "order_type": "topup",
            "tenant_id": "cus_cs_done_2",
            "access_key": "AKIADONE222222222222",
            "quota_gb": 10,
            "provisioned_at": now.saturating_sub(10)
        });
        std::fs::write(&results_path, format!("{r1}\n{r2}\n{r3}\n")).unwrap();

        // 2. Append a `revoke_topup` referencing `target_session_id: "cs_topup_done"` — MUST NOT collide with `seen_sessions`!
        let rev_topup = serde_json::json!({
            "event_id": "evt_rev_topup_1",
            "revocation_id": "refund:ch_topup_done",
            "session_id": null,
            "invoice_id": null,
            "order_type": "revoke_topup",
            "reason": "charge_refunded",
            "access_key_id": "AKIADONE222222222222",
            "quota_gb": "10",
            "target_session_id": "cs_topup_done",
            "status": "pending_provisioning"
        });
        q.append("evt_rev_topup_1".into(), &rev_topup)
            .await
            .unwrap();
        // Duplicate delivery under a different `event_id` for the same `revocation_id` IS deduplicated!
        let rev_topup_dup = serde_json::json!({
            "event_id": "evt_rev_topup_dup",
            "revocation_id": "refund:ch_topup_done",
            "session_id": null,
            "invoice_id": null,
            "order_type": "revoke_topup",
            "status": "pending_provisioning"
        });
        q.append("evt_rev_topup_dup".into(), &rev_topup_dup)
            .await
            .unwrap();

        // 3. Append `invoice.payment_failed` (`target_invoice_id: "in_yr2_recover"`) followed by `invoice.paid`
        //    (`invoice_id: "in_yr2_recover"`) — paid recovery renewal MUST NOT be dropped by `seen_invoices`!
        let inv_fail = serde_json::json!({
            "event_id": "evt_inv_fail_rec",
            "revocation_id": "invoice_failed:in_yr2_recover:attempt_1",
            "session_id": null,
            "invoice_id": null,
            "order_type": "deactivate",
            "reason": "invoice_payment_failed",
            "customer": "cus_cs_done_2",
            "target_invoice_id": "in_yr2_recover",
            "status": "pending_provisioning"
        });
        q.append("evt_inv_fail_rec".into(), &inv_fail)
            .await
            .unwrap();

        let inv_paid = serde_json::json!({
            "event_id": "evt_inv_paid_rec",
            "invoice_id": "in_yr2_recover",
            "order_type": "renewal",
            "customer": "cus_cs_done_2",
            "status": "pending_provisioning"
        });
        q.append("evt_inv_paid_rec".into(), &inv_paid)
            .await
            .unwrap();

        // 4. Compact queue: completed orders (`cs_done_1`, `cs_done_2`) rotate to `.archive.jsonl`, while ALL
        //    unprocessed revocation & recovery-renewal records remain intact in `orders.jsonl`!
        q.compact_now().await.unwrap();
        let active_orders: Vec<serde_json::Value> = std::fs::read_to_string(&orders_path)
            .unwrap()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        let active_evts: Vec<&str> = active_orders
            .iter()
            .filter_map(|v| v["event_id"].as_str())
            .collect();
        assert!(active_evts.contains(&"evt_rev_topup_1"));
        assert!(!active_evts.contains(&"evt_rev_topup_dup"));
        assert!(active_evts.contains(&"evt_inv_fail_rec"));
        assert!(active_evts.contains(&"evt_inv_paid_rec"));

        // 5. `revoke_provisioned_secrets_for_deactivation` immediately burns `UNCLAIMED_SECRET_...` on disk,
        //    blocks `attempt_claim_provisioned_secret` (even with `allow_admin_recovery = true`), and transitions
        //    `resolve_order_status` to `Failed` (surviving tombstone compaction too!).
        let count = revoke_provisioned_secrets_for_deactivation(
            &orders_path,
            Some("cus_cs_done_1"),
            None,
            None,
        )
        .unwrap();
        assert_eq!(count, 1);
        let raw_results = std::fs::read_to_string(&results_path).unwrap();
        assert!(
            !raw_results.contains("UNCLAIMED_SECRET_MUST_BE_BURNED_ON_DISPUTE"),
            "revoked secret must be wiped from results.jsonl immediately"
        );
        assert!(matches!(
            attempt_claim_provisioned_secret(&orders_path, "cs_done_1", true),
            SecretClaimAttempt::Expired(_)
        ));

        let stripe_cfg = StripeConfig {
            secret_key: None,
            secret_key_error: None,
            webhook_secret: None,
            webhook_secret_error: None,
            site_url: "https://s3nomi.com".into(),
            api_base: "https://api.stripe.com".into(),
            price_id: None,
            pass_price_id: None,
            starter_pass_price_id: None,
            topup_price_id: None,
            portal_config_id: None,
            automatic_tax: false,
            automatic_tax_error: None,
            publishable_key: None,
            devnet_sandbox: false,
            devnet_sandbox_error: None,
            orders_path: orders_path.clone(),
        };
        let guard = StripeLookupGuard::new();
        assert_eq!(
            resolve_order_status(&stripe_cfg, &q, &guard, true, "cs_done_1", None).await,
            OrderStatusResolution::Failed
        );

        // Force tombstone compaction (`results_full_metadata_retention_secs = 1`) and verify `cs_done_1` stays `Failed`!
        q.compact_now().await.unwrap();
        assert_eq!(
            resolve_order_status(&stripe_cfg, &q, &guard, true, "cs_done_1", None).await,
            OrderStatusResolution::Failed
        );

        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn default_public_s3_endpoint_uses_s3nomi_net_and_validates_overrides() {
        let meta = extract_metadata_from_disk_val(
            &serde_json::json!({
                "event_id": "evt_def_ep",
                "session_id": "cs_def_ep",
                "order_type": "subscription",
                "tenant_id": "cus_def_ep",
                "bucket": "s3nomi-cus-def-ep",
                "access_key": "AKIADEFEP1234567890"
            }),
            true,
            false,
            false,
        );
        assert_eq!(meta.endpoint_url, "https://s3.s3nomi.net");

        let tomb = extract_metadata_from_disk_val(
            &serde_json::json!({
                "session_id": "cs_tomb_ep",
                "tombstone": true
            }),
            false,
            true,
            true,
        );
        assert_eq!(tomb.endpoint_url, "");

        assert!(validate_public_s3_endpoint_from_env_result(Ok(None), true).is_empty());
        assert!(
            validate_public_s3_endpoint_from_env_result(
                Ok(Some(Zeroizing::new("https://s3.s3nomi.net/".into()))),
                true
            )
            .is_empty()
        );
        for bad_prod_ep in [
            "http://s3.s3nomi.net",
            "https://127.0.0.1:8080",
            "https://s3.s3nomi.io",
            "https://s3.example.com",
            "https://s3.s3nomi.net/bucket",
        ] {
            let probs = validate_public_s3_endpoint_from_env_result(
                Ok(Some(Zeroizing::new(bad_prod_ep.into()))),
                true,
            );
            assert!(
                !probs.is_empty(),
                "expected production rejection for S3NOMI_PUBLIC_ENDPOINT={bad_prod_ep}"
            );
        }
    }

    #[tokio::test]
    async fn record_rotated_key_in_results_scrubs_old_secrets_blocks_admin_recovery_exfiltration_and_updates_access_key()
     {
        let dir =
            std::env::temp_dir().join(format!("s3nomi_site_rotate_key_3_9_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let orders_path = dir.join("orders.jsonl").to_string_lossy().into_owned();
        let results_path = format!("{orders_path}.results.jsonl");
        let now = current_unix_secs();

        // 1. Active unclaimed subscription (`cs_rot_unclaimed`) with live `old_secret_key` on disk
        let rec_unclaimed = serde_json::json!({
            "event_id": pr1_evt(&orders_path, "evt_rot_1"),
            "session_id": pr1_sid(&orders_path, "cs_rot_unclaimed_1234"),
            "order_type": "subscription",
            "tenant_id": "cus_rot_tenant_1",
            "bucket": "s3nomi-cus-rot-1",
            "access_key": "AKIAOLDKEY1111111111",
            "secret_key": "OLD_UNCLAIMED_SECRET_MUST_BE_WIPED_ON_ROTATE",
            "endpoint_url": "https://s3.s3nomi.net",
            "quota_gb": 100,
            "provisioned_at": now
        });
        // 2. TTL-scrubbed subscription (`cs_rot_ttl_expired`, `secret_key: null`, `secret_key_claimed: false`)
        //    within the 30-day `NeedsAdminRecovery` window — prior to `3.9.3`, rotating the key left
        //    `secret_key_claimed: false`, allowing `/welcome?session_id=cs_rot_ttl_expired` to trigger
        //    `NeedsAdminRecovery` and exfiltrate the NEWLY rotated secret key!
        let rec_ttl_window = serde_json::json!({
            "event_id": pr1_evt(&orders_path, "evt_rot_2"),
            "session_id": pr1_sid(&orders_path, "cs_rot_ttl_window_5678"),
            "order_type": "subscription",
            "tenant_id": "cus_rot_tenant_1",
            "bucket": "s3nomi-cus-rot-1",
            "access_key": "AKIAOLDKEY1111111111",
            "secret_key": serde_json::Value::Null,
            "secret_key_burned": true,
            "secret_key_claimed": false,
            "endpoint_url": "https://s3.s3nomi.net",
            "quota_gb": 100,
            "provisioned_at": now.saturating_sub(1800)
        });
        // 3. Unrelated subscriber's unclaimed secret must remain 100% untouched!
        let rec_other = serde_json::json!({
            "event_id": pr1_evt(&orders_path, "evt_other_3"),
            "session_id": pr1_sid(&orders_path, "cs_other_untouched_99"),
            "order_type": "subscription",
            "tenant_id": "cus_other_tenant_2",
            "bucket": "s3nomi-cus-other-2",
            "access_key": "AKIAOTHER22222222222",
            "secret_key": "OTHER_SUBSCRIBER_SECRET_STAYS_CLAIMABLE",
            "endpoint_url": "https://s3.s3nomi.net",
            "quota_gb": 100,
            "provisioned_at": now
        });
        write_mode_0600_atomic(
            &results_path,
            format!("{rec_unclaimed}\n{rec_ttl_window}\n{rec_other}\n").as_bytes(),
        )
        .unwrap();

        let updated = record_rotated_key_in_results(
            &orders_path,
            Some("cus_rot_tenant_1"),
            "akiaoldkey1111111111",
            "AKIANEWKEY9999999999",
        )
        .unwrap();
        assert_eq!(updated, 2);

        let disk_after = std::fs::read_to_string(&results_path).unwrap();
        assert!(
            !disk_after.contains("OLD_UNCLAIMED_SECRET_MUST_BE_WIPED_ON_ROTATE"),
            "revoked plaintext secret must be wiped from results.jsonl on rotation"
        );
        assert!(
            disk_after.contains("OTHER_SUBSCRIBER_SECRET_STAYS_CLAIMABLE"),
            "unrelated subscriber's secret must remain untouched"
        );

        // Both `cs_rot_unclaimed_1234` and `cs_rot_ttl_window_5678` now return `AlreadyClaimed` (NOT `Claimed`
        // and NOT `NeedsAdminRecovery`!) even when `allow_admin_recovery == true`, and reflect `AKIANEWKEY9999999999`!
        for sid in ["cs_rot_unclaimed_1234", "cs_rot_ttl_window_5678"] {
            match attempt_claim_provisioned_secret(&orders_path, sid, true) {
                SecretClaimAttempt::AlreadyClaimed(meta) => {
                    assert_eq!(meta.access_key, "AKIANEWKEY9999999999");
                    assert!(!meta.revoked);
                }
                other => {
                    panic!("expected AlreadyClaimed after key rotation for {sid}, got {other:?}")
                }
            }
            let peek = try_peek_provisioned_result(&orders_path, sid, true)
                .unwrap()
                .expect("provisioned metadata remains visible on /welcome");
            assert_eq!(peek.access_key, "AKIANEWKEY9999999999");
            assert!(!peek.secret_claimable);
            assert!(peek.secret_key_claimed);
            assert!(!peek.revoked);
        }

        // Unrelated subscriber can still claim their secret normally!
        match attempt_claim_provisioned_secret(&orders_path, "cs_other_untouched_99", true) {
            SecretClaimAttempt::Claimed(creds) => {
                assert_eq!(
                    creds.secret_key.as_str(),
                    "OTHER_SUBSCRIBER_SECRET_STAYS_CLAIMABLE"
                );
            }
            other => panic!("expected Claimed for unrelated tenant, got {other:?}"),
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn extract_metadata_suppresses_synthetic_akia_bucket_on_topup_and_uppercases_ak() {
        let topup_with_fake_bucket = serde_json::json!({
            "event_id": "evt_topup_5_16",
            "session_id": "cs_test_topup_5_16_abcd1234",
            "order_type": "topup",
            "tenant_id": "cus_topup_5_16",
            "bucket": "akia1234567890abcdef",
            "access_key": "akia1234567890abcdef",
            "quota_gb": 30,
            "monthly_quota_bytes": 41_875_931_136_i64,
            "yearly_quota_bytes": 139_586_437_120_i64,
        });
        let meta = extract_metadata_from_disk_val(&topup_with_fake_bucket, false, true, false);
        assert_eq!(meta.access_key, "AKIA1234567890ABCDEF");
        // Synthetic akia... pseudo-bucket suppression was removed (UNCOMPAT 7.4): `s3nomi` omits
        // default bucket synthesis on top-ups, so `bucket` passes through verbatim.
        assert_eq!(meta.bucket, "akia1234567890abcdef");
        assert_eq!(meta.quota_gb, 30);

        let topup_with_real_bucket = serde_json::json!({
            "event_id": "evt_topup_real_bkt",
            "session_id": "cs_test_topup_real_abcd1234",
            "order_type": "topup",
            "tenant_id": "cus_topup_5_16",
            "bucket": "s3nomi-cus-topup-5-16",
            "access_key": "AKIA1234567890ABCDEF",
            "quota_gb": "40",
        });
        let meta_real = extract_metadata_from_disk_val(&topup_with_real_bucket, false, true, false);
        assert_eq!(meta_real.bucket, "s3nomi-cus-topup-5-16");
        assert_eq!(meta_real.quota_gb, 40);
    }

    #[tokio::test]
    async fn rotated_failed_backup_preserves_failed_resolution_dedup_hydration_and_orphan_tmp_sweep()
     {
        let dir = std::env::temp_dir().join(format!(
            "s3nomi_site_failed_rot_1_21_{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let orders_path = dir.join("orders.jsonl").to_string_lossy().into_owned();
        let failed_path = format!("{orders_path}.failed");
        let failed_bak_path = format!("{failed_path}.1");
        let processed_path = format!("{orders_path}.processed");

        let policy = QueueRetentionPolicy {
            max_seen_ids: 16,
            max_completed_orders_in_queue: 2,
            keep_completed_orders_in_queue: 1,
            max_failed_lines: 2,
            keep_failed_lines: 1,
            ..Default::default()
        };
        let q = OrderQueue::spawn_with_policy(&orders_path, policy)
            .await
            .unwrap();

        let rotated_sid = "cs_live_dead_rot_000000000001";
        let mut fail_buf = String::new();
        for i in 1..=4 {
            let eid = format!("evt_dead_rot_{i}");
            let sid = format!("cs_live_dead_rot_{i:012}");
            q.append(
                eid.clone(),
                &serde_json::json!({
                    "event_id": eid,
                    "session_id": sid,
                    "order_type": "topup"
                }),
            )
            .await
            .unwrap();
            fail_buf.push_str(&format!(
                "{}\n",
                serde_json::json!({
                    "event_id": eid,
                    "session_id": sid,
                    "order_type": "topup"
                })
            ));
        }
        write_mode_0600_atomic(&failed_path, fail_buf.as_bytes()).unwrap();
        write_mode_0600_atomic(&processed_path, b"evt_extra_done\n").unwrap();

        // Compact so `cs_live_dead_rot_000000000001` is evicted from `orders.jsonl` AND rotated into `.failed.1`!
        let rotated_pr1_sid = pr1_sid(&orders_path, rotated_sid);
        q.compact_now().await.unwrap();
        assert!(find_pending_order(&orders_path, rotated_sid).is_none());
        assert!(
            !std::fs::read_to_string(&failed_path)
                .unwrap()
                .contains(&rotated_pr1_sid),
            "oldest failed order must have rotated out of primary .failed"
        );
        assert!(
            !std::fs::read_to_string(&failed_bak_path)
                .unwrap()
                .contains(rotated_sid),
            "rotated .failed.1 must never persist plaintext cs_ session_id"
        );
        assert!(
            std::fs::read_to_string(&failed_bak_path)
                .unwrap()
                .contains(&rotated_pr1_sid),
            "oldest failed order must reside in .failed.1 as canonical pr1: token"
        );
        assert!(
            try_find_failed_order(&orders_path, rotated_sid)
                .unwrap()
                .is_some(),
            "try_find_failed_order must locate dead-lettered sessions rotated into .failed.1"
        );

        // Spawn a mock Stripe server that would return 200 Paid if `resolve_order_status` wrongly fell through!
        let stripe_hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let stripe_hits_srv = stripe_hits.clone();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let mock_stripe = axum::Router::new().route(
            "/v1/checkout/sessions/{sid}",
            axum::routing::get(
                move |axum::extract::Path(sid): axum::extract::Path<String>| {
                    let hits = stripe_hits_srv.clone();
                    async move {
                        hits.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                        (
                            axum::http::StatusCode::OK,
                            axum::Json(serde_json::json!({
                                "id": sid,
                                "object": "checkout.session",
                                "livemode": true,
                                "mode": "payment",
                                "status": "complete",
                                "payment_status": "paid",
                                "metadata": {
                                    "order_type": "topup",
                                    "access_key_id": "AKIA1234567890ABCDEF",
                                    "quota_gb": "10"
                                }
                            })),
                        )
                    }
                },
            ),
        );
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, mock_stripe).await;
        });

        let cfg = StripeConfig {
            secret_key: Some(stripe::shared_secret("sk_live_mock_rot")),
            secret_key_error: None,
            webhook_secret: Some(stripe::shared_secret("whsec_mock_rot")),
            webhook_secret_error: None,
            site_url: "https://s3nomi.net".into(),
            api_base: format!("http://{addr}"),
            price_id: None,
            pass_price_id: None,
            starter_pass_price_id: None,
            topup_price_id: None,
            portal_config_id: None,
            automatic_tax: false,
            automatic_tax_error: None,
            publishable_key: None,
            devnet_sandbox: false,
            devnet_sandbox_error: None,
            orders_path: orders_path.clone(),
        };
        let guard = StripeLookupGuard::new();
        guard.record_minted_session(rotated_sid);

        assert_eq!(
            resolve_order_status(
                &cfg,
                &q,
                &guard,
                false,
                rotated_sid,
                Some(&CanonicalClientIp::from("203.0.113.55"))
            )
            .await,
            OrderStatusResolution::Failed,
            "rotated .failed.1 session must resolve as Failed without falling back to Stripe Paid"
        );
        assert_eq!(stripe_hits.load(std::sync::atomic::Ordering::SeqCst), 0);

        // Verify orphan `.failed.1.tmp.*` is swept immediately while fresh (<30s) `.email_map.json.tmp.*`
        // survives non-forced runtime sweep and is wiped on forced startup sweep!
        let orphan_fail1_tmp = dir.join("orders.jsonl.failed.1.tmp.12345.0");
        let fresh_email_tmp = dir.join("orders.jsonl.email_map.json.tmp.12345.0");
        std::fs::write(&orphan_fail1_tmp, b"{}").unwrap();
        std::fs::write(&fresh_email_tmp, br#"{"u@example.com":"cus_1"}"#).unwrap();
        LAST_ORPHAN_TMP_SWEEP
            .get_or_init(|| Mutex::new(HashMap::new()))
            .lock()
            .unwrap()
            .remove(&canonical_queue_key(&orders_path));
        sweep_results_and_awaiting_orphan_tmps_locked(&orders_path, false);
        assert!(
            !orphan_fail1_tmp.exists(),
            "locked sidecar .failed.1.tmp.* must be wiped immediately"
        );
        assert!(
            fresh_email_tmp.exists(),
            "fresh (<30s) .email_map.json.tmp.* must survive non-forced runtime sweep"
        );
        sweep_results_and_awaiting_orphan_tmps_locked(&orders_path, true);
        assert!(
            !fresh_email_tmp.exists(),
            "forced startup sweep must wipe orphan .email_map.json.tmp.*"
        );

        // Remove `.archive.jsonl` and restart `OrderQueue`: `.failed.1` hydration must still deduplicate `rotated_sid`!
        drop(q);
        let _ = std::fs::remove_file(format!("{orders_path}.archive.jsonl"));
        let _ = std::fs::remove_file(format!("{orders_path}.archive.1.jsonl"));
        let q2 = OrderQueue::spawn_with_policy(&orders_path, policy)
            .await
            .unwrap();
        let before_lines = std::fs::read_to_string(&orders_path)
            .unwrap()
            .lines()
            .count();
        q2.append(
            "evt_retry_dead_rot_1".into(),
            &serde_json::json!({
                "event_id": "evt_retry_dead_rot_1",
                "session_id": rotated_sid,
                "order_type": "topup"
            }),
        )
        .await
        .unwrap();
        q2.flush().await;
        assert_eq!(
            std::fs::read_to_string(&orders_path)
                .unwrap()
                .lines()
                .count(),
            before_lines,
            "OrderQueue::spawn must hydrate .failed.1 so rotated dead-lettered sessions are never re-queued"
        );

        srv.abort();
        drop(q2);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn startup_spawn_below_compaction_threshold_preserves_active_tombstones_and_pins_pending_orders()
     {
        let dir = std::env::temp_dir().join(format!(
            "s3nomi_orders_1_22_startup_pins_{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let orders_path = dir.join("orders.jsonl").to_string_lossy().into_owned();
        let results_path = format!("{orders_path}.results.jsonl");
        let processed_path = format!("{orders_path}.processed");
        let archive_path = format!("{orders_path}.archive.jsonl");

        // `max_completed_orders_in_queue = 50` while `orders.jsonl` has only 4 lines (`<= 50`),
        // exercising the `force_check == false` startup path in `OrderQueue::spawn_with_policy`!
        let policy = QueueRetentionPolicy {
            max_seen_ids: 3,
            max_completed_orders_in_queue: 50,
            keep_completed_orders_in_queue: 25,
            max_orders_archive_bytes: 64 * 1024,
            results_full_metadata_retention_secs: 60,
            max_full_results_records: 2,
            max_results_tombstones: 2,
            max_processed_lines: 3,
            keep_processed_lines: 1,
            max_failed_lines: 10,
            keep_failed_lines: 5,
            max_awaiting_entries: 10,
            awaiting_retention_secs: 3600,
            max_corrupt_bytes: 16 * 1024,
        };

        let active_done_evt = "evt_done_still_in_orders";
        let active_done_sid = "cs_live_done_still_in_orders_01";
        let orders_seed = format!(
            "{}\n{}\n{}\n{}\n",
            serde_json::json!({
                "event_id": active_done_evt,
                "session_id": active_done_sid,
                "order_type": "subscription"
            }),
            serde_json::json!({
                "event_id": "evt_pending_pin_1",
                "session_id": "cs_live_pending_pin_00000001",
                "order_type": "subscription"
            }),
            serde_json::json!({
                "event_id": "evt_pending_pin_2",
                "session_id": "cs_live_pending_pin_00000002",
                "order_type": "subscription"
            }),
            serde_json::json!({
                "event_id": "evt_pending_pin_3",
                "invoice_id": "in_pending_pin_00000003",
                "order_type": "renewal"
            }),
        );
        write_mode_0600_atomic(&orders_path, orders_seed.as_bytes()).unwrap();

        // Seed `.results.jsonl` with 4 tombstones (> `max_results_tombstones = 2`), placing
        // `active_done_sid` FIRST (oldest) so it would be evicted first if `active_markers` were empty!
        let old_ts = current_unix_secs().saturating_sub(86_400 * 60);
        let mut results_seed = String::new();
        for (eid, sid) in [
            (active_done_evt, active_done_sid),
            ("evt_unpinned_tomb_1", "cs_live_unpinned_tomb_000001"),
            ("evt_unpinned_tomb_2", "cs_live_unpinned_tomb_000002"),
            ("evt_unpinned_tomb_3", "cs_live_unpinned_tomb_000003"),
        ] {
            results_seed.push_str(&format!(
                "{}\n",
                serde_json::json!({
                    "event_id": pr1_evt(&orders_path, eid),
                    "session_id": pr1_sid(&orders_path, sid),
                    "order_type": "subscription",
                    "provisioned_at": old_ts,
                    "secret_key_burned": true,
                    "secret_key_claimed": true,
                    "tombstone": true
                })
            ));
        }
        write_mode_0600_atomic(&results_path, results_seed.as_bytes()).unwrap();

        // Seed `.processed` with 5 lines (> `max_processed_lines = 3`), placing canonical `pr1:` for `active_done_evt` FIRST!
        let active_done_pr1 =
            blind_index_payment_ref(&blind_index_key_for_path(&orders_path), active_done_evt)
                .unwrap();
        write_mode_0600_atomic(
            &processed_path,
            format!(
                "{active_done_pr1}\nevt_old_proc_1\nevt_old_proc_2\nevt_old_proc_3\nevt_old_proc_4\n"
            )
            .as_bytes(),
        )
        .unwrap();

        // Seed `.archive.jsonl` with 8 historical completed events (> `max_seen_ids = 3`)!
        let mut arch_seed = String::new();
        for i in 0..8 {
            arch_seed.push_str(&format!(
                "{}\n",
                serde_json::json!({
                    "event_id": format!("evt_arch_churn_{i}"),
                    "session_id": format!("cs_live_arch_churn_{i:010}")
                })
            ));
        }
        write_mode_0600_atomic(&archive_path, arch_seed.as_bytes()).unwrap();

        let q = OrderQueue::spawn_with_policy(&orders_path, policy)
            .await
            .unwrap();

        // 1. `active_done_sid` tombstone & `.processed` marker MUST survive startup compaction!
        let active_done_pr1_sid = pr1_sid(&orders_path, active_done_sid);
        let results_after = std::fs::read_to_string(&results_path).unwrap();
        assert!(
            results_after.contains(&active_done_pr1_sid),
            "startup compaction must never evict a results.jsonl tombstone still referenced in orders.jsonl"
        );
        assert_eq!(
            results_after.lines().count(),
            2,
            "unpinned excess tombstones must still be compacted to max_results_tombstones"
        );
        let processed_after = std::fs::read_to_string(&processed_path).unwrap();
        assert!(
            processed_after.lines().any(|l| l.trim() == active_done_pr1),
            "startup compaction must never evict a canonical pr1: .processed marker still referenced in orders.jsonl"
        );

        // 2. Push 10 new already-completed/churned events or verify the 3 pending orders stayed pinned
        //    despite `max_seen_ids = 3` and 8 `.archive.jsonl` entries!
        q.append(
            "evt_pending_pin_1".into(),
            &serde_json::json!({
                "event_id": "evt_pending_pin_1",
                "session_id": "cs_live_pending_pin_00000001",
                "order_type": "subscription"
            }),
        )
        .await
        .unwrap();
        q.append(
            "evt_dup_session_for_pin_2".into(),
            &serde_json::json!({
                "event_id": "evt_dup_session_for_pin_2",
                "session_id": "cs_live_pending_pin_00000002",
                "order_type": "subscription"
            }),
        )
        .await
        .unwrap();
        q.append(
            "evt_dup_inv_for_pin_3".into(),
            &serde_json::json!({
                "event_id": "evt_dup_inv_for_pin_3",
                "invoice_id": "in_pending_pin_00000003",
                "order_type": "renewal"
            }),
        )
        .await
        .unwrap();
        q.flush().await;
        assert_eq!(
            std::fs::read_to_string(&orders_path)
                .unwrap()
                .lines()
                .count(),
            4,
            "pending orders in orders.jsonl (< 2048 lines) must be pinned across restart hydration"
        );

        // 3. Verify `OrderQueue::compact_now` respects `run_queue_blocking_io` semaphore saturation!
        set_test_lock_timeout_ms(&orders_path, Some(30));
        let sem = queue_io_semaphore_for_path(&orders_path);
        let held_all = sem
            .acquire_many(MAX_CONCURRENT_BLOCKING_OPS_PER_QUEUE as u32)
            .await
            .unwrap();
        let sat_err = q
            .compact_now()
            .await
            .expect_err("compact_now must fail fast when queue I/O semaphore is saturated");
        assert!(sat_err.contains("timed out"));
        drop(held_all);
        set_test_lock_timeout_ms(&orders_path, None);
        q.compact_now().await.unwrap();

        drop(q);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn blind_index_payment_ref_vectors_and_env_file_validation() {
        let def_key = default_blind_index_key();
        let expected_def =
            blake3::derive_key(DEFAULT_BLIND_INDEX_KEY_CTX, &DEFAULT_BLIND_INDEX_KEY_SEED);
        assert_eq!(def_key, expected_def);

        // Exact `../s3nomi/src/crypto.rs` `"s3nomi-blind-payment-ref-v1"` vector check + idempotency.
        let tok = blind_index_payment_ref(&def_key, "  cs_live_abc123  ").unwrap();
        assert_eq!(tok.len(), 68);
        assert!(tok.starts_with(PAYMENT_REF_BLIND_INDEX_PREFIX));
        assert!(is_payment_ref_blind_index_token(&tok));

        let sub = blake3::derive_key("s3nomi-blind-payment-ref-v1", &def_key);
        let manual = format!(
            "pr1:{}",
            blake3::keyed_hash(&sub, b"cs_live_abc123").to_hex()
        );
        assert_eq!(tok, manual);
        assert_eq!(blind_index_payment_ref(&def_key, &tok), Some(tok.clone()));

        // Control chars, empty, and >512-byte refs return `None`.
        assert!(blind_index_payment_ref(&def_key, "").is_none());
        assert!(blind_index_payment_ref(&def_key, "   \t ").is_none());
        assert!(blind_index_payment_ref(&def_key, "cs_bad\0id").is_none());
        assert!(blind_index_payment_ref(&def_key, "cs_bad\nid").is_none());
        assert!(blind_index_payment_ref(&def_key, &"a".repeat(513)).is_none());
        assert!(!is_payment_ref_blind_index_token(&format!(
            "pr1:{}",
            "Z".repeat(64)
        )));

        // Env & file resolution rules:
        let unset =
            resolve_blind_index_key_from_env_with(|_| Ok(None), |_| Ok(Zeroizing::new(Vec::new())));
        assert_eq!(unset.key.as_deref(), Some(&def_key));
        assert!(unset.explicit_error.is_none());
        assert!(unset.missing_for_prod.is_some());

        let valid_hex = "ab".repeat(32);
        let valid_env = resolve_blind_index_key_from_env_with(
            |k| match k {
                "S3NOMI_BLIND_INDEX_KEY" => {
                    Ok(Some(Zeroizing::new(valid_hex.to_ascii_uppercase())))
                }
                _ => Ok(None),
            },
            |_| Ok(Zeroizing::new(Vec::new())),
        );
        assert_eq!(valid_env.key.as_deref(), Some(&[0xab; 32]));
        assert!(valid_env.explicit_error.is_none());
        assert!(valid_env.missing_for_prod.is_none());

        for bad_val in [
            "short_hex",
            &"zz".repeat(32),
            &"00".repeat(32),
            &hex::encode(def_key),
        ] {
            let bad = resolve_blind_index_key_from_env_with(
                |k| match k {
                    "S3NOMI_BLIND_INDEX_KEY" => Ok(Some(Zeroizing::new(bad_val.to_string()))),
                    _ => Ok(None),
                },
                |_| Ok(Zeroizing::new(Vec::new())),
            );
            assert!(bad.key.is_none(), "expected rejection for {bad_val}");
            assert!(bad.explicit_error.is_some(), "expected error for {bad_val}");
        }

        // Real file read via `read_blind_index_key_file_zeroizing`: valid `0600`, symlink rejected, non-UTF-8 rejected.
        let dir =
            std::env::temp_dir().join(format!("s3nomi_blind_file_6_1_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let key_file = dir.join("blind.key");
        std::fs::write(&key_file, format!("{}\n", "cd".repeat(32))).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&key_file, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        let file_ok = resolve_blind_index_key_from_env_with(
            |k| match k {
                "S3NOMI_BLIND_INDEX_KEY_FILE" => Ok(Some(Zeroizing::new(
                    key_file.to_string_lossy().into_owned(),
                ))),
                _ => Ok(None),
            },
            read_blind_index_key_file_zeroizing,
        );
        assert_eq!(file_ok.key.as_deref(), Some(&[0xcd; 32]));
        assert!(file_ok.explicit_error.is_none());
        assert!(file_ok.missing_for_prod.is_none());

        let bad_utf8_file = dir.join("bad_utf8.key");
        std::fs::write(&bad_utf8_file, b"\xff\xfe\xfd\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&bad_utf8_file, std::fs::Permissions::from_mode(0o600))
                .unwrap();
        }
        let file_bad_utf8 = resolve_blind_index_key_from_env_with(
            |k| match k {
                "S3NOMI_BLIND_INDEX_KEY_FILE" => Ok(Some(Zeroizing::new(
                    bad_utf8_file.to_string_lossy().into_owned(),
                ))),
                _ => Ok(None),
            },
            read_blind_index_key_file_zeroizing,
        );
        assert!(file_bad_utf8.explicit_error.is_some());

        #[cfg(unix)]
        {
            let sym_file = dir.join("sym.key");
            std::os::unix::fs::symlink(&key_file, &sym_file).unwrap();
            let file_sym = resolve_blind_index_key_from_env_with(
                |k| match k {
                    "S3NOMI_BLIND_INDEX_KEY_FILE" => Ok(Some(Zeroizing::new(
                        sym_file.to_string_lossy().into_owned(),
                    ))),
                    _ => Ok(None),
                },
                read_blind_index_key_file_zeroizing,
            );
            assert!(file_sym.explicit_error.is_some());
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn blind_index_key_loader_enforces_conflict_detection_and_file_validation() {
        let key_a = "aa".repeat(32);
        let key_b = "bb".repeat(32);

        // Matching env + _FILE succeeds with the decoded key.
        let matching = resolve_blind_index_key_from_env_with(
            |k| match k {
                "S3NOMI_BLIND_INDEX_KEY" => Ok(Some(Zeroizing::new(format!(" {key_a} ")))),
                "S3NOMI_BLIND_INDEX_KEY_FILE" => Ok(Some(Zeroizing::new("/fake/blind.key".into()))),
                _ => Ok(None),
            },
            |_| Ok(Zeroizing::new(format!("{key_a}\r\n").into_bytes())),
        );
        assert_eq!(matching.key.as_deref(), Some(&[0xaa; 32]));
        assert!(matching.explicit_error.is_none());
        assert!(matching.missing_for_prod.is_none());

        // Conflicting env + _FILE fails closed without leaking either key value.
        let conflict = resolve_blind_index_key_from_env_with(
            |k| match k {
                "S3NOMI_BLIND_INDEX_KEY" => Ok(Some(Zeroizing::new(key_a.clone()))),
                "S3NOMI_BLIND_INDEX_KEY_FILE" => Ok(Some(Zeroizing::new("/fake/blind.key".into()))),
                _ => Ok(None),
            },
            |_| Ok(Zeroizing::new(format!("{key_b}\n").into_bytes())),
        );
        assert!(conflict.key.is_none());
        assert!(conflict.missing_for_prod.is_none());
        let err = conflict.explicit_error.expect("expected conflict error");
        assert!(err.contains("S3NOMI_BLIND_INDEX_KEY"));
        assert!(err.contains("S3NOMI_BLIND_INDEX_KEY_FILE"));
        assert!(!err.contains(&key_a));
        assert!(!err.contains(&key_b));

        // Whitespace-only and control-character _FILE paths fail closed (never falling back to default).
        for bad_path in ["   ", "\t\n", "/fake/bad\nblind.key", "/fake/bad\x00.key"] {
            let res = resolve_blind_index_key_from_env_with(
                |k| match k {
                    "S3NOMI_BLIND_INDEX_KEY_FILE" => Ok(Some(Zeroizing::new(bad_path.into()))),
                    _ => Ok(None),
                },
                |_| Ok(Zeroizing::new(key_a.as_bytes().to_vec())),
            );
            assert!(res.key.is_none(), "expected fail-closed for {bad_path:?}");
            assert!(res.missing_for_prod.is_none());
            assert!(
                res.explicit_error
                    .as_deref()
                    .is_some_and(|e| e.contains("S3NOMI_BLIND_INDEX_KEY_FILE")),
                "expected S3NOMI_BLIND_INDEX_KEY_FILE error for {bad_path:?}"
            );
        }

        // Whitespace-only, empty, and non-UTF-8 _FILE contents fail closed.
        for bad_bytes in [
            b"".as_slice(),
            b"  \r\n\t ".as_slice(),
            b"\xff\xfe\xfd\n".as_slice(),
        ] {
            let res = resolve_blind_index_key_from_env_with(
                |k| match k {
                    "S3NOMI_BLIND_INDEX_KEY_FILE" => {
                        Ok(Some(Zeroizing::new("/fake/blind.key".into())))
                    }
                    _ => Ok(None),
                },
                |_| Ok(Zeroizing::new(bad_bytes.to_vec())),
            );
            assert!(res.key.is_none(), "expected fail-closed for {bad_bytes:?}");
            assert!(res.missing_for_prod.is_none());
            assert!(
                res.explicit_error
                    .as_deref()
                    .is_some_and(|e| e.contains("S3NOMI_BLIND_INDEX_KEY_FILE")),
                "expected S3NOMI_BLIND_INDEX_KEY_FILE error for {bad_bytes:?}"
            );
        }
    }

    #[tokio::test]
    async fn order_queue_unlinked_inode_reopen_and_sidecar_rotations() {
        let dir = std::env::temp_dir().join(format!("s3nomi_inode_6_1_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let orders_path = dir.join("orders.jsonl").to_string_lossy().into_owned();
        let key = [0x22; 32];

        let q = OrderQueue::spawn_with_blind_key(&orders_path, key)
            .await
            .unwrap();
        q.append(
            "evt_inode_1".into(),
            &serde_json::json!({
                "event_id": "evt_inode_1",
                "session_id": "cs_live_inode_0001",
                "order_type": "subscription"
            }),
        )
        .await
        .unwrap();

        // 1. Simulate external `s3nomi-onboard` renaming `orders.jsonl` -> `orders.jsonl.done`!
        let done_path = format!("{orders_path}.done");
        std::fs::rename(&orders_path, &done_path).unwrap();

        // Next append must recreate & open the live `orders.jsonl` path rather than writing into the unlinked inode!
        q.append(
            "evt_inode_2".into(),
            &serde_json::json!({
                "event_id": "evt_inode_2",
                "session_id": "cs_live_inode_0002",
                "order_type": "subscription"
            }),
        )
        .await
        .unwrap();
        let live_after_done = std::fs::read_to_string(&orders_path).unwrap();
        assert!(live_after_done.contains("cs_live_inode_0002"));
        assert!(!live_after_done.contains("cs_live_inode_0001"));

        // 2. Simulate atomic rename replacement of `orders.jsonl` onto a fresh inode with an existing line:
        let replacement_tmp = format!("{orders_path}.new");
        let existing_in_new = serde_json::json!({
            "event_id": "evt_existing_new_inode",
            "session_id": "cs_live_existing_new_01",
            "order_type": "subscription"
        });
        std::fs::write(&replacement_tmp, format!("{existing_in_new}\n")).unwrap();
        std::fs::rename(&replacement_tmp, &orders_path).unwrap();

        q.append(
            "evt_inode_3".into(),
            &serde_json::json!({
                "event_id": "evt_inode_3",
                "session_id": "cs_live_inode_0003",
                "order_type": "subscription"
            }),
        )
        .await
        .unwrap();
        let live_after_replace = std::fs::read_to_string(&orders_path).unwrap();
        assert!(live_after_replace.contains("cs_live_existing_new_01"));
        assert!(live_after_replace.contains("cs_live_inode_0003"));

        // 3. `try_find_pending_order` inspects `orders.jsonl`, `.1`, and `.done`, excluding orders
        //    already completed via `.processed.1` (`pr1:` blind-indexed session marker):
        let dot1_path = format!("{orders_path}.1");
        let pending_dot1 = serde_json::json!({
            "event_id": "evt_in_dot1",
            "session_id": "cs_live_in_dot_1_0001",
            "order_type": "subscription"
        });
        std::fs::write(&dot1_path, format!("{pending_dot1}\n")).unwrap();
        assert!(
            try_find_pending_order(&orders_path, "cs_live_in_dot_1_0001")
                .unwrap()
                .is_some()
        );
        assert!(
            try_find_pending_order(&orders_path, "cs_live_inode_0001")
                .unwrap()
                .is_some(),
            "orders.jsonl.done pending entry must be found when uncompleted"
        );

        let pr1_done = blind_index_payment_ref(&key, "session:cs_live_inode_0001").unwrap();
        std::fs::write(
            format!("{orders_path}.processed.1"),
            format!("{pr1_done}\n"),
        )
        .unwrap();
        assert!(
            try_find_pending_order(&orders_path, "cs_live_inode_0001")
                .unwrap()
                .is_none(),
            "orders.jsonl.done entry marked completed via pr1: in .processed.1 must be excluded"
        );

        drop(q);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn blind_indexed_results_backup_claim_revoke_rotate_and_compaction() {
        let dir = std::env::temp_dir().join(format!("s3nomi_pr1_6_1_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let orders_path = dir.join("orders.jsonl").to_string_lossy().into_owned();
        let key = [0x33; 32];
        let now = current_unix_secs();

        // Build `results.jsonl.1` (rotated primary) holding a `pr1:` blind-indexed unburned record
        // whose `tenant_id` (`cus_*`) remains plaintext/unhashed!
        let sid_backup = "cs_live_backup_pr1_0001";
        let pr1_backup = blind_index_payment_ref(&key, &format!("session:{sid_backup}")).unwrap();
        let sid_rev = "cs_live_rev_pr1_0001";
        let pr1_rev = blind_kind_marker(&key, "session", sid_rev).unwrap();
        let res_bak_path = format!("{orders_path}.results.jsonl.1");
        let rec_bak = serde_json::json!({
            "event_id": blind_index_payment_ref(&key, "evt_bak_1").unwrap(),
            "session_id": pr1_backup,
            "order_type": "subscription",
            "tenant_id": "cus_pr1_tenant_01",
            "bucket": "sn-pr1backup0000001",
            "access_key": "AKIAPR1BAK0000000001",
            "secret_key": "PR1_BACKUP_SECRET_KEY_VALUE",
            "endpoint_url": "https://s3.s3nomi.net",
            "quota_gb": 100,
            "provisioned_at": now
        });
        let rec_rev = serde_json::json!({
            "event_id": blind_index_payment_ref(&key, "evt_rev_1").unwrap(),
            "session_id": pr1_rev,
            "order_type": "subscription",
            "tenant_id": "cus_pr1_rev_01",
            "bucket": "sn-pr1rev000000001",
            "access_key": "AKIAPR1REV0000000001",
            "secret_key": "PR1_REV_SECRET_NEVER_LEAKED",
            "endpoint_url": "https://s3.s3nomi.net",
            "quota_gb": 100,
            "provisioned_at": now
        });
        std::fs::write(&res_bak_path, format!("{rec_bak}\n{rec_rev}\n")).unwrap();

        let q = OrderQueue::spawn_with_blind_key(&orders_path, key)
            .await
            .unwrap();

        // 1. Public `is_valid_checkout_session_id("pr1:...")` MUST stay rejected (`cs_` only capability token)!
        assert!(!is_valid_checkout_session_id(&pr1_backup));
        assert!(
            try_peek_provisioned_result_with_ttl(&orders_path, &pr1_backup, 900, now, true)
                .unwrap()
                .is_none()
        );

        // 2. Real `cs_...` token matches `pr1:` entry inside `.results.jsonl.1` and preserves `tenant_id` unhashed!
        let peeked = try_peek_provisioned_result_with_ttl(&orders_path, sid_backup, 900, now, true)
            .unwrap()
            .expect("must resolve pr1: record in .results.jsonl.1");
        assert_eq!(peeked.tenant_id, "cus_pr1_tenant_01");
        assert!(peeked.secret_claimable);
        assert!(!peeked.secret_key_claimed);

        match attempt_claim_provisioned_secret_with_ttl(&orders_path, sid_backup, 900, now, true) {
            SecretClaimAttempt::Claimed(creds) => {
                assert_eq!(creds.metadata.tenant_id, "cus_pr1_tenant_01");
                assert_eq!(creds.secret_key.as_str(), "PR1_BACKUP_SECRET_KEY_VALUE");
            }
            other => panic!("expected Claimed from .results.jsonl.1, got {other:?}"),
        }
        assert!(
            !std::fs::read_to_string(&res_bak_path)
                .unwrap()
                .contains("PR1_BACKUP_SECRET_KEY_VALUE")
        );
        assert!(matches!(
            attempt_claim_provisioned_secret_with_ttl(&orders_path, sid_backup, 900, now + 1, true),
            SecretClaimAttempt::AlreadyClaimed(_)
        ));

        // 3. Rotation and revocation helpers update `.results.jsonl.1` too!
        assert_eq!(
            record_rotated_key_in_results(
                &orders_path,
                Some("cus_pr1_tenant_01"),
                "AKIAPR1BAK0000000001",
                "AKIAPR1NEW0000000002",
            )
            .unwrap(),
            1
        );
        assert!(
            std::fs::read_to_string(&res_bak_path)
                .unwrap()
                .contains("AKIAPR1NEW0000000002")
        );
        assert_eq!(
            revoke_provisioned_secrets_for_deactivation(&orders_path, None, None, Some(sid_rev))
                .unwrap(),
            1
        );
        assert!(
            !std::fs::read_to_string(&res_bak_path)
                .unwrap()
                .contains("PR1_REV_SECRET_NEVER_LEAKED")
        );

        // 4. `24h` (`RESULTS_CLAIMED_RETENTION_SECS`) vs `30d` (`UNCLAIMED_SECRET_RECOVERY_WINDOW_SECS`) compaction:
        let results_path = format!("{orders_path}.results.jsonl");
        let sid_claimed_24h = "cs_live_claimed_25h_001";
        let sid_unclaimed_25h = "cs_live_unclaimed_25h_001";
        let sid_unclaimed_31d = "cs_live_unclaimed_31d_001";
        let pr1_claimed_24h = pr1_sid(&orders_path, sid_claimed_24h);
        let pr1_unclaimed_25h = pr1_sid(&orders_path, sid_unclaimed_25h);
        let pr1_unclaimed_31d = pr1_sid(&orders_path, sid_unclaimed_31d);
        let rows = [
            serde_json::json!({
                "event_id": pr1_evt(&orders_path, "evt_c25"),
                "session_id": pr1_claimed_24h,
                "order_type": "subscription",
                "tenant_id": "cus_c25",
                "bucket": "sn-c250000000000001",
                "access_key": "AKIAC250000000000001",
                "secret_key": serde_json::Value::Null,
                "secret_key_burned": true,
                "secret_key_claimed": true,
                "provisioned_at": now.saturating_sub(RESULTS_CLAIMED_RETENTION_SECS + 3_600)
            }),
            serde_json::json!({
                "event_id": pr1_evt(&orders_path, "evt_u25"),
                "session_id": pr1_unclaimed_25h,
                "order_type": "subscription",
                "tenant_id": "cus_u25",
                "bucket": "sn-u250000000000001",
                "access_key": "AKIAU250000000000001",
                "secret_key": serde_json::Value::Null,
                "secret_key_burned": true,
                "secret_key_claimed": false,
                "provisioned_at": now.saturating_sub(RESULTS_CLAIMED_RETENTION_SECS + 3_600)
            }),
            serde_json::json!({
                "event_id": pr1_evt(&orders_path, "evt_u31d"),
                "session_id": pr1_unclaimed_31d,
                "order_type": "subscription",
                "tenant_id": "cus_u31d",
                "bucket": "sn-u31d000000000001",
                "access_key": "AKIAU31D000000000001",
                "secret_key": serde_json::Value::Null,
                "secret_key_burned": true,
                "secret_key_claimed": false,
                "provisioned_at": now.saturating_sub(UNCLAIMED_SECRET_RECOVERY_WINDOW_SECS + 60)
            }),
        ];
        write_mode_0600_atomic(
            &results_path,
            rows.iter()
                .map(|v| format!("{v}\n"))
                .collect::<String>()
                .as_bytes(),
        )
        .unwrap();
        let _ = with_results_file_lock(&orders_path, |cache| {
            cache.invalidate();
            compact_results_jsonl_locked(
                &orders_path,
                &CompletedMarkers::default(),
                900,
                now,
                &QueueRetentionPolicy::default(),
                cache,
            )
        })
        .unwrap();
        let compacted_raw = std::fs::read_to_string(&results_path).unwrap();
        let by_sid: HashMap<String, serde_json::Value> = compacted_raw
            .lines()
            .map(|l| serde_json::from_str::<serde_json::Value>(l).unwrap())
            .map(|v| (v["session_id"].as_str().unwrap().to_owned(), v))
            .collect();
        assert_eq!(by_sid[&pr1_claimed_24h]["tombstone"], true);
        assert!(by_sid[&pr1_claimed_24h].get("tenant_id").is_none());
        assert!(by_sid[&pr1_unclaimed_25h].get("tombstone").is_none());
        assert_eq!(by_sid[&pr1_unclaimed_25h]["tenant_id"], "cus_u25");
        assert_eq!(by_sid[&pr1_unclaimed_31d]["tombstone"], true);

        // 5. Compacted session present ONLY as `pr1:` in `.processed.1` returns `AlreadyClaimedAndCompacted`
        //    without touching Stripe or re-queuing `evt_sync_cs_*`!
        let sid_compacted = "cs_live_compacted_only_01";
        let pr1_compacted =
            blind_index_payment_ref(&key, &format!("session:{sid_compacted}")).unwrap();
        std::fs::write(
            format!("{orders_path}.processed.1"),
            format!("{pr1_compacted}\n"),
        )
        .unwrap();

        let stripe_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let sc_srv = stripe_calls.clone();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let saddr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let app = axum::Router::new().route(
                "/v1/checkout/sessions/{id}",
                axum::routing::get(move || {
                    sc_srv.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    async { axum::http::StatusCode::INTERNAL_SERVER_ERROR }
                }),
            );
            let _ = axum::serve(listener, app).await;
        });

        let stripe_cfg = StripeConfig {
            secret_key: Some(crate::stripe::shared_secret("sk_live_test_compacted_1")),
            secret_key_error: None,
            webhook_secret: None,
            webhook_secret_error: None,
            site_url: "https://s3nomi.net".into(),
            api_base: format!("http://{saddr}"),
            price_id: None,
            pass_price_id: None,
            starter_pass_price_id: None,
            topup_price_id: None,
            portal_config_id: None,
            automatic_tax: false,
            automatic_tax_error: None,
            publishable_key: None,
            devnet_sandbox: false,
            devnet_sandbox_error: None,
            orders_path: orders_path.clone(),
        };
        let guard = StripeLookupGuard::new();
        let res = resolve_order_status(&stripe_cfg, &q, &guard, true, sid_compacted, None).await;
        assert_eq!(res, OrderStatusResolution::AlreadyClaimedAndCompacted);
        assert_eq!(stripe_calls.load(std::sync::atomic::Ordering::SeqCst), 0);

        srv.abort();

        // 6. Orphan `.results.jsonl.1.tmp.*` / `.processed.1.tmp.*` wipe + `.results.jsonl.1` expired-TTL scrub
        //    still execute even when primary `.results.jsonl` holds a matching hit!
        let sid_prim_hit = "cs_live_primary_hit_0001";
        let sid_bak_exp = "cs_live_backup_expired_01";
        write_mode_0600_atomic(
            &results_path,
            format!(
                "{}\n",
                serde_json::json!({
                    "event_id": pr1_evt(&orders_path, "evt_prim_hit"),
                    "session_id": pr1_sid(&orders_path, sid_prim_hit),
                    "order_type": "subscription",
                    "tenant_id": "cus_prim_hit",
                    "bucket": "sn-primhit000000001",
                    "access_key": "AKIAPRIMHIT000000001",
                    "secret_key": "PRIMARY_ACTIVE_SECRET",
                    "provisioned_at": now
                })
            )
            .as_bytes(),
        )
        .unwrap();
        write_mode_0600_atomic(
            &res_bak_path,
            format!(
                "{}\n",
                serde_json::json!({
                    "event_id": pr1_evt(&orders_path, "evt_bak_exp"),
                    "session_id": pr1_sid(&orders_path, sid_bak_exp),
                    "order_type": "subscription",
                    "tenant_id": "cus_bak_exp",
                    "bucket": "sn-bakexp0000000001",
                    "access_key": "AKIABAKEXP0000000001",
                    "secret_key": "EXPIRED_BACKUP_SECRET_MUST_BE_WIPED",
                    "provisioned_at": now.saturating_sub(2_000)
                })
            )
            .as_bytes(),
        )
        .unwrap();
        let orphan_res_bak_tmp = format!("{res_bak_path}.tmp.99999");
        let orphan_proc_bak_tmp = format!("{orders_path}.processed.1.tmp.99999");
        std::fs::write(&orphan_res_bak_tmp, "ORPHAN_SECRET_MATERIAL").unwrap();
        std::fs::write(&orphan_proc_bak_tmp, "ORPHAN_PROC_TMP").unwrap();
        {
            let qkey = canonical_queue_key(&orders_path);
            LAST_ORPHAN_TMP_SWEEP
                .get_or_init(|| Mutex::new(HashMap::new()))
                .lock()
                .unwrap()
                .remove(&qkey);
        }
        let hit_meta =
            try_peek_provisioned_result_with_ttl(&orders_path, sid_prim_hit, 900, now, true)
                .unwrap()
                .expect("primary hit must still succeed");
        assert_eq!(hit_meta.tenant_id, "cus_prim_hit");
        assert!(!Path::new(&orphan_res_bak_tmp).exists());
        assert!(!Path::new(&orphan_proc_bak_tmp).exists());
        assert!(
            !std::fs::read_to_string(&res_bak_path)
                .unwrap()
                .contains("EXPIRED_BACKUP_SECRET_MUST_BE_WIPED"),
            "expired plaintext secret in .results.jsonl.1 must be scrubbed even when primary matches"
        );

        drop(q);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn compaction_pins_pr1_blinded_results_and_failed_from_plaintext_orders() {
        let dir = std::env::temp_dir().join(format!(
            "s3nomi_pin_pr1_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let orders_path = dir.join("orders.jsonl").to_string_lossy().into_owned();
        let blind_key = [0x5a; 32];
        let now = current_unix_secs();
        let very_old = now.saturating_sub(UNCLAIMED_SECRET_RECOVERY_WINDOW_SECS + 10_000);

        let policy = QueueRetentionPolicy {
            max_orders_archive_bytes: 64 * 1024,
            max_completed_orders_in_queue: 20,
            keep_completed_orders_in_queue: 20,
            max_full_results_records: 2,
            max_results_tombstones: 2,
            results_full_metadata_retention_secs: 60,
            max_processed_lines: 2,
            keep_processed_lines: 2,
            max_failed_lines: 2,
            keep_failed_lines: 2,
            ..QueueRetentionPolicy::default()
        };

        let sid_plain = "cs_live_pinned_plain_001";
        let evt_plain = "evt_pinned_plain_001";
        let inv_plain = "in_pinned_plain_001";
        let rev_plain = "rev_pinned_plain_001";

        let pr1_sid = blind_kind_marker(&blind_key, "session", sid_plain).unwrap();
        let pr1_session_marker = pr1_sid.clone();
        let pr1_evt = blind_index_payment_ref(&blind_key, evt_plain).unwrap();

        // Canonical `pr1:`-blinded active orders in `orders.jsonl` (using `session:`, `invoice:`, `revocation:` preimages).
        let orders_content = format!(
            "{}\n{}\n",
            serde_json::json!({
                "event_id": pr1_evt,
                "session_id": pr1_sid,
                "invoice_id": blind_kind_marker(&blind_key, "invoice", inv_plain).unwrap(),
                "revocation_id": blind_kind_marker(&blind_key, "revocation", rev_plain).unwrap(),
                "order_type": "subscription"
            }),
            serde_json::json!({
                "event_id": blind_index_payment_ref(&blind_key, "evt_rev_dir_002").unwrap(),
                "session_id": blind_kind_marker(&blind_key, "session", "cs_live_rev_dir_002").unwrap(),
                "order_type": "subscription"
            })
        );
        write_mode_0600_atomic(&orders_path, orders_content.as_bytes()).unwrap();

        // `.results.jsonl`: canonical pr1:-blinded tombstones + unpinned old tombstones
        let results_path = format!("{orders_path}.results.jsonl");
        let pr1_sid_002 = blind_kind_marker(&blind_key, "session", "cs_live_rev_dir_002").unwrap();
        let results_lines = [
            serde_json::json!({
                "event_id": pr1_evt,
                "session_id": pr1_sid,
                "order_type": "subscription",
                "secret_key_burned": true,
                "secret_key_claimed": true,
                "tombstone": true,
                "provisioned_at": very_old
            }),
            serde_json::json!({
                "event_id": blind_index_payment_ref(&blind_key, "evt_rev_dir_002").unwrap(),
                "session_id": pr1_sid_002,
                "order_type": "subscription",
                "secret_key_burned": true,
                "secret_key_claimed": true,
                "tombstone": true,
                "provisioned_at": very_old
            }),
            serde_json::json!({
                "event_id": "evt_unpinned_1",
                "session_id": "cs_live_unpinned_1",
                "order_type": "subscription",
                "secret_key_burned": true,
                "secret_key_claimed": true,
                "tombstone": true,
                "provisioned_at": very_old
            }),
            serde_json::json!({
                "event_id": "evt_unpinned_2",
                "session_id": "cs_live_unpinned_2",
                "order_type": "subscription",
                "secret_key_burned": true,
                "secret_key_claimed": true,
                "tombstone": true,
                "provisioned_at": very_old
            }),
            serde_json::json!({
                "event_id": "evt_unpinned_3",
                "session_id": "cs_live_unpinned_3",
                "order_type": "subscription",
                "secret_key_burned": true,
                "secret_key_claimed": true,
                "tombstone": true,
                "provisioned_at": very_old
            }),
        ];
        let mut results_buf = String::new();
        for v in &results_lines {
            results_buf.push_str(&v.to_string());
            results_buf.push('\n');
        }
        write_mode_0600_atomic(&results_path, results_buf.as_bytes()).unwrap();

        // `.failed`: canonical pr1:-blinded failures followed by 3 unpinned filler failures
        let failed_path = format!("{orders_path}.failed");
        let failed_lines = [
            serde_json::json!({ "event_id": pr1_evt, "session_id": pr1_sid }),
            serde_json::json!({
                "event_id": blind_index_payment_ref(&blind_key, "evt_rev_dir_002").unwrap(),
                "session_id": pr1_sid_002
            }),
            serde_json::json!({ "event_id": "evt_fail_unpinned_1", "session_id": "cs_live_fail_u1" }),
            serde_json::json!({ "event_id": "evt_fail_unpinned_2", "session_id": "cs_live_fail_u2" }),
            serde_json::json!({ "event_id": "evt_fail_unpinned_3", "session_id": "cs_live_fail_u3" }),
        ];
        let mut failed_buf = String::new();
        for v in &failed_lines {
            failed_buf.push_str(&v.to_string());
            failed_buf.push('\n');
        }
        write_mode_0600_atomic(&failed_path, failed_buf.as_bytes()).unwrap();

        // `.processed`: pr1_session_marker at index 0 followed by 4 unpinned processed markers
        let processed_path = format!("{orders_path}.processed");
        let processed_buf =
            format!("{pr1_session_marker}\nevt_proc_u1\nevt_proc_u2\nevt_proc_u3\nevt_proc_u4\n");
        write_mode_0600_atomic(&processed_path, processed_buf.as_bytes()).unwrap();

        let q = OrderQueue::spawn_with_policy_and_blind_key(&orders_path, policy, blind_key)
            .await
            .unwrap();
        q.compact_now().await.unwrap();

        let compacted_results = std::fs::read_to_string(&results_path).unwrap();
        assert!(
            compacted_results.contains(&pr1_sid),
            "canonical pr1:-blinded results tombstone must stay pinned across forced compaction: {compacted_results}"
        );
        assert!(
            compacted_results.contains(&pr1_sid_002),
            "canonical pr1:-blinded results tombstone 002 must stay pinned across forced compaction: {compacted_results}"
        );

        let compacted_failed = std::fs::read_to_string(&failed_path).unwrap();
        assert!(
            compacted_failed.contains(&pr1_sid),
            "canonical pr1:-blinded .failed row must stay pinned in .failed: {compacted_failed}"
        );
        assert!(
            compacted_failed.contains(&pr1_sid_002),
            "canonical pr1:-blinded .failed row 002 must stay pinned in .failed: {compacted_failed}"
        );
        assert!(
            !compacted_failed.contains("cs_live_fail_u1"),
            "oldest unpinned .failed row should compact out when exceeding keep_failed_lines: {compacted_failed}"
        );

        let compacted_processed = std::fs::read_to_string(&processed_path).unwrap();
        assert!(
            compacted_processed.contains(&pr1_session_marker),
            "canonical pr1:-blinded .processed marker must stay pinned: {compacted_processed}"
        );

        drop(q);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn cross_generation_results_backup_peek_claim_revoked_and_lease_coordination() {
        let dir = std::env::temp_dir().join(format!(
            "s3nomi_cross_gen_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let orders_path = dir.join("orders.jsonl").to_string_lossy().into_owned();
        let res_path = format!("{orders_path}.results.jsonl");
        let bak_path = format!("{res_path}.1");
        let now = current_unix_secs();

        // A. `revoked: true` in `.results.jsonl.1` + unclaimed duplicate in `.results.jsonl`:
        //    - peek merges both -> revoked=true, secret_claimable=false
        //    - claim returns Expired (with revoked=true), scrubs primary secret, and NEVER fabricates secret_key_claimed=true
        let sid_rev = "cs_live_cross_rev_0001";
        write_mode_0600_atomic(
            &res_path,
            format!(
                "{}\n",
                serde_json::json!({
                    "event_id": pr1_evt(&orders_path, "evt_cross_rev_p"),
                    "session_id": pr1_sid(&orders_path, sid_rev),
                    "order_type": "subscription",
                    "tenant_id": "cus_cross_rev",
                    "bucket": "sn-crossrev0000000001",
                    "access_key": "AKIACROSSREV00000001",
                    "secret_key": "UNCLAIMED_DUP_MUST_BE_BURNED_NOT_CLAIMED",
                    "secret_key_claimed": false,
                    "provisioned_at": now
                })
            )
            .as_bytes(),
        )
        .unwrap();
        write_mode_0600_atomic(
            &bak_path,
            format!(
                "{}\n",
                serde_json::json!({
                    "event_id": pr1_evt(&orders_path, "evt_cross_rev_b"),
                    "session_id": pr1_sid(&orders_path, sid_rev),
                    "order_type": "subscription",
                    "revoked": true,
                    "secret_key_burned": true,
                    "secret_key_claimed": false,
                    "tombstone": true,
                    "provisioned_at": now.saturating_sub(100)
                })
            )
            .as_bytes(),
        )
        .unwrap();

        let peek_rev_uncached =
            try_peek_provisioned_result_with_ttl(&orders_path, sid_rev, 900, now, true)
                .unwrap()
                .unwrap();
        assert!(peek_rev_uncached.revoked);
        assert!(!peek_rev_uncached.secret_claimable);

        // Second peek hits SharedProbe fast cache path and must match!
        let peek_rev_cached =
            try_peek_provisioned_result_with_ttl(&orders_path, sid_rev, 900, now, true)
                .unwrap()
                .unwrap();
        assert!(peek_rev_cached.revoked);
        assert!(!peek_rev_cached.secret_claimable);

        match attempt_claim_provisioned_secret_with_ttl(&orders_path, sid_rev, 900, now, true) {
            SecretClaimAttempt::Expired(meta) => {
                assert!(meta.revoked);
                assert!(meta.secret_key_burned);
                assert!(!meta.secret_claimable);
            }
            other => panic!(
                "expected Expired(revoked=true) when .results.jsonl.1 is revoked, got {other:?}"
            ),
        }
        let primary_after_rev = std::fs::read_to_string(&res_path).unwrap();
        assert!(!primary_after_rev.contains("UNCLAIMED_DUP_MUST_BE_BURNED_NOT_CLAIMED"));
        let parsed_rev_p: serde_json::Value =
            serde_json::from_str(primary_after_rev.trim()).unwrap();
        assert_eq!(parsed_rev_p["secret_key_claimed"], serde_json::json!(false));

        // B. `secret_key_claimed: true` in `.results.jsonl.1` + unclaimed duplicate in `.results.jsonl`:
        //    - peek reports secret_key_claimed=true, secret_claimable=false
        //    - claim returns AlreadyClaimed, scrubs duplicate secret, and stamps secret_key_claimed=true in both
        let sid_claimed = "cs_live_cross_clm_0002";
        write_mode_0600_atomic(
            &res_path,
            format!(
                "{}\n",
                serde_json::json!({
                    "event_id": pr1_evt(&orders_path, "evt_cross_clm_p"),
                    "session_id": pr1_sid(&orders_path, sid_claimed),
                    "order_type": "subscription",
                    "tenant_id": "cus_cross_clm",
                    "bucket": "sn-crossclm0000000001",
                    "access_key": "AKIACROSSCLM00000001",
                    "secret_key": "UNCLAIMED_DUP_MUST_NEVER_LEAK",
                    "secret_key_claimed": false,
                    "provisioned_at": now
                })
            )
            .as_bytes(),
        )
        .unwrap();
        write_mode_0600_atomic(
            &bak_path,
            format!(
                "{}\n",
                serde_json::json!({
                    "event_id": pr1_evt(&orders_path, "evt_cross_clm_b"),
                    "session_id": pr1_sid(&orders_path, sid_claimed),
                    "order_type": "subscription",
                    "secret_key_burned": true,
                    "secret_key_claimed": true,
                    "tombstone": true,
                    "provisioned_at": now.saturating_sub(100)
                })
            )
            .as_bytes(),
        )
        .unwrap();

        let peek_clm =
            try_peek_provisioned_result_with_ttl(&orders_path, sid_claimed, 900, now, true)
                .unwrap()
                .unwrap();
        assert!(peek_clm.secret_key_claimed);
        assert!(!peek_clm.secret_claimable);

        assert!(matches!(
            attempt_claim_provisioned_secret_with_ttl(&orders_path, sid_claimed, 900, now, true),
            SecretClaimAttempt::AlreadyClaimed(_)
        ));
        let primary_after_clm = std::fs::read_to_string(&res_path).unwrap();
        assert!(!primary_after_clm.contains("UNCLAIMED_DUP_MUST_NEVER_LEAK"));
        let parsed_clm_p: serde_json::Value =
            serde_json::from_str(primary_after_clm.trim()).unwrap();
        assert_eq!(parsed_clm_p["secret_key_claimed"], serde_json::json!(true));

        // C1. Primary `NeedsAdminRecovery` / active lease MUST NOT prematurely set `secret_key_claimed: true` in `.results.jsonl.1`!
        let sid_lease = "cs_live_cross_lse_0003";
        let expired_ts = now.saturating_sub(2_000);
        write_mode_0600_atomic(
            &res_path,
            format!(
                "{}\n",
                serde_json::json!({
                    "event_id": pr1_evt(&orders_path, "evt_cross_lse_p"),
                    "session_id": pr1_sid(&orders_path, sid_lease),
                    "order_type": "subscription",
                    "tenant_id": "cus_cross_lse",
                    "bucket": "sn-crosslse0000000001",
                    "access_key": "AKIACROSSLSE00000001",
                    "secret_key": null,
                    "secret_key_burned": true,
                    "secret_key_claimed": false,
                    "provisioned_at": expired_ts
                })
            )
            .as_bytes(),
        )
        .unwrap();
        write_mode_0600_atomic(
            &bak_path,
            format!(
                "{}\n",
                serde_json::json!({
                    "event_id": pr1_evt(&orders_path, "evt_cross_lse_b"),
                    "session_id": pr1_sid(&orders_path, sid_lease),
                    "order_type": "subscription",
                    "tenant_id": "cus_cross_lse",
                    "bucket": "sn-crosslse0000000001",
                    "access_key": "AKIACROSSLSE00000001",
                    "secret_key": null,
                    "secret_key_burned": true,
                    "secret_key_claimed": false,
                    "provisioned_at": expired_ts
                })
            )
            .as_bytes(),
        )
        .unwrap();

        assert!(matches!(
            attempt_claim_provisioned_secret_with_ttl(&orders_path, sid_lease, 900, now, true),
            SecretClaimAttempt::NeedsAdminRecovery { .. }
        ));
        let parsed_bak_during_lease: serde_json::Value =
            serde_json::from_str(std::fs::read_to_string(&bak_path).unwrap().trim()).unwrap();
        assert_eq!(
            parsed_bak_during_lease["secret_key_claimed"],
            serde_json::json!(false),
            ".results.jsonl.1 must remain secret_key_claimed: false during unfinalized NeedsAdminRecovery"
        );

        // Concurrent caller hitting active primary lease gets ClaimInProgress without claiming backup
        assert!(matches!(
            attempt_claim_provisioned_secret_with_ttl(&orders_path, sid_lease, 900, now + 5, true),
            SecretClaimAttempt::ClaimInProgress
        ));
        let parsed_bak_after_cip: serde_json::Value =
            serde_json::from_str(std::fs::read_to_string(&bak_path).unwrap().trim()).unwrap();
        assert_eq!(
            parsed_bak_after_cip["secret_key_claimed"],
            serde_json::json!(false)
        );

        // Abort (recoverable=false) clears primary lease, backup still unclaimed; re-acquire then finalize!
        abort_admin_secret_claim(&orders_path, sid_lease, false);
        assert!(matches!(
            attempt_claim_provisioned_secret_with_ttl(&orders_path, sid_lease, 900, now + 10, true),
            SecretClaimAttempt::NeedsAdminRecovery { .. }
        ));
        assert!(finalize_admin_secret_claim(&orders_path, sid_lease, None, None).unwrap());
        assert!(!finalize_admin_secret_claim(&orders_path, sid_lease, None, None).unwrap());
        let parsed_p_final: serde_json::Value =
            serde_json::from_str(std::fs::read_to_string(&res_path).unwrap().trim()).unwrap();
        let parsed_b_final: serde_json::Value =
            serde_json::from_str(std::fs::read_to_string(&bak_path).unwrap().trim()).unwrap();
        assert_eq!(
            parsed_p_final["secret_key_claimed"],
            serde_json::json!(true)
        );
        assert_eq!(
            parsed_b_final["secret_key_claimed"],
            serde_json::json!(true)
        );

        // C2. Primary expired stub + `.results.jsonl.1` holding unexpired live secret -> claims live secret & scrubs both!
        let sid_bak_live = "cs_live_cross_baklive_04";
        write_mode_0600_atomic(
            &res_path,
            format!(
                "{}\n",
                serde_json::json!({
                    "event_id": pr1_evt(&orders_path, "evt_baklive_p"),
                    "session_id": pr1_sid(&orders_path, sid_bak_live),
                    "order_type": "subscription",
                    "tenant_id": "cus_baklive",
                    "bucket": "sn-baklive0000000001",
                    "access_key": "AKIABAKLIVE000000001",
                    "secret_key": null,
                    "secret_key_burned": true,
                    "secret_key_claimed": false,
                    "provisioned_at": expired_ts
                })
            )
            .as_bytes(),
        )
        .unwrap();
        write_mode_0600_atomic(
            &bak_path,
            format!(
                "{}\n",
                serde_json::json!({
                    "event_id": pr1_evt(&orders_path, "evt_baklive_b"),
                    "session_id": pr1_sid(&orders_path, sid_bak_live),
                    "order_type": "subscription",
                    "tenant_id": "cus_baklive",
                    "bucket": "sn-baklive0000000001",
                    "access_key": "AKIABAKLIVE000000001",
                    "secret_key": "LIVE_BACKUP_SECRET_CLAIMED_CLEANLY",
                    "secret_key_claimed": false,
                    "provisioned_at": now
                })
            )
            .as_bytes(),
        )
        .unwrap();
        match attempt_claim_provisioned_secret_with_ttl(&orders_path, sid_bak_live, 900, now, true)
        {
            SecretClaimAttempt::Claimed(creds) => {
                assert_eq!(
                    creds.secret_key.as_str(),
                    "LIVE_BACKUP_SECRET_CLAIMED_CLEANLY"
                );
            }
            other => panic!("expected live Claimed from .results.jsonl.1, got {other:?}"),
        }
        let p_after_live: serde_json::Value =
            serde_json::from_str(std::fs::read_to_string(&res_path).unwrap().trim()).unwrap();
        let b_raw_live = std::fs::read_to_string(&bak_path).unwrap();
        assert!(!b_raw_live.contains("LIVE_BACKUP_SECRET_CLAIMED_CLEANLY"));
        let b_after_live: serde_json::Value = serde_json::from_str(b_raw_live.trim()).unwrap();
        assert_eq!(p_after_live["secret_key_claimed"], serde_json::json!(true));
        assert_eq!(b_after_live["secret_key_claimed"], serde_json::json!(true));

        // C3. Active lease sitting in `.results.jsonl.1` prevents primary from claiming or setting `secret_key_claimed: true`!
        let sid_bak_lease = "cs_live_cross_baklease_5";
        write_mode_0600_atomic(
            &res_path,
            format!(
                "{}\n",
                serde_json::json!({
                    "event_id": pr1_evt(&orders_path, "evt_baklease_p"),
                    "session_id": pr1_sid(&orders_path, sid_bak_lease),
                    "order_type": "subscription",
                    "tenant_id": "cus_baklease",
                    "bucket": "sn-baklease000000001",
                    "access_key": "AKIABAKLEASE00000001",
                    "secret_key": "LIVE_PRIMARY_WITH_BACKUP_LEASE",
                    "secret_key_claimed": false,
                    "provisioned_at": now
                })
            )
            .as_bytes(),
        )
        .unwrap();
        write_mode_0600_atomic(
            &bak_path,
            format!(
                "{}\n",
                serde_json::json!({
                    "event_id": pr1_evt(&orders_path, "evt_baklease_b"),
                    "session_id": pr1_sid(&orders_path, sid_bak_lease),
                    "order_type": "subscription",
                    "tenant_id": "cus_baklease",
                    "bucket": "sn-baklease000000001",
                    "access_key": "AKIABAKLEASE00000001",
                    "secret_key": null,
                    "secret_key_burned": true,
                    "secret_key_claimed": false,
                    "secret_key_claiming_at": now,
                    "provisioned_at": expired_ts
                })
            )
            .as_bytes(),
        )
        .unwrap();
        assert!(matches!(
            attempt_claim_provisioned_secret_with_ttl(
                &orders_path,
                sid_bak_lease,
                900,
                now + 5,
                true
            ),
            SecretClaimAttempt::ClaimInProgress
        ));
        let p_after_bak_lease: serde_json::Value =
            serde_json::from_str(std::fs::read_to_string(&res_path).unwrap().trim()).unwrap();
        assert_eq!(
            p_after_bak_lease["secret_key_claimed"],
            serde_json::json!(false)
        );
        assert_eq!(
            p_after_bak_lease["secret_key"],
            serde_json::json!("LIVE_PRIMARY_WITH_BACKUP_LEASE")
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn eea_refunded_tombstones_blinded_in_awaiting_skip_stripe_survive_compaction_and_suppress_revocations()
     {
        use axum::extract::Path as AxumPath;
        use axum::routing::{delete, get, post};
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

        let dir =
            std::env::temp_dir().join(format!("s3nomi_orders_eea_6_13_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let orders_path = dir.join("orders.jsonl").to_string_lossy().into_owned();
        let awaiting_path = format!("{orders_path}.awaiting.jsonl");

        let policy = QueueRetentionPolicy {
            max_awaiting_entries: 4,
            ..Default::default()
        };
        let blind_key = [0x77u8; 32];
        let q = OrderQueue::spawn_with_policy_and_blind_key(&orders_path, policy, blind_key)
            .await
            .unwrap();

        let sid_eea = "cs_live_eea_orders_fallback_12345";
        let pi_eea = "pi_eea_orders_1";
        let ch_eea = "ch_eea_orders_1";
        let in_eea = "in_eea_orders_1";
        let sub_eea = "sub_eea_orders_1";

        let session_gets = Arc::new(AtomicUsize::new(0));
        let sub_deletes = Arc::new(AtomicUsize::new(0));
        let refund_posts = Arc::new(AtomicUsize::new(0));
        let fail_refund = Arc::new(AtomicBool::new(true));
        let sg = session_gets.clone();
        let sd = sub_deletes.clone();
        let rp = refund_posts.clone();
        let fr = fail_refund.clone();

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let app = axum::Router::new()
                .route(
                    "/v1/checkout/sessions/{sid}",
                    get(move |AxumPath(sid): AxumPath<String>| {
                        let sg = sg.clone();
                        async move {
                            sg.fetch_add(1, Ordering::SeqCst);
                            axum::Json(serde_json::json!({
                                "id": sid,
                                "object": "checkout.session",
                                "livemode": true,
                                "mode": "subscription",
                                "status": "complete",
                                "payment_status": "paid",
                                "amount_total": 10000,
                                "customer": "cus_eea_1",
                                "subscription": sub_eea,
                                "invoice": in_eea,
                                "customer_details": { "address": { "country": "US" } },
                                "metadata": { "order_type": "subscription" }
                            }))
                        }
                    }),
                )
                .route(
                    "/v1/invoices/{id}",
                    get(move |AxumPath(id): AxumPath<String>| async move {
                        axum::Json(serde_json::json!({
                            "id": id,
                            "payment_intent": {
                                "id": pi_eea,
                                "latest_charge": {
                                    "id": ch_eea,
                                    "payment_method_details": {
                                        "type": "card",
                                        "card": { "country": "FR" }
                                    }
                                }
                            }
                        }))
                    }),
                )
                .route(
                    "/v1/subscriptions/{id}",
                    delete(move |AxumPath(id): AxumPath<String>| {
                        let sd = sd.clone();
                        async move {
                            sd.fetch_add(1, Ordering::SeqCst);
                            axum::Json(serde_json::json!({ "id": id, "status": "canceled" }))
                        }
                    }),
                )
                .route(
                    "/v1/refunds",
                    post(move || {
                        let rp = rp.clone();
                        let fr = fr.clone();
                        async move {
                            rp.fetch_add(1, Ordering::SeqCst);
                            if fr.load(Ordering::SeqCst) {
                                (
                                    axum::http::StatusCode::SERVICE_UNAVAILABLE,
                                    axum::Json(
                                        serde_json::json!({ "error": { "type": "api_error" } }),
                                    ),
                                )
                            } else {
                                (
                                    axum::http::StatusCode::OK,
                                    axum::Json(serde_json::json!({
                                        "id": "re_orders_eea_1",
                                        "charge": ch_eea,
                                        "payment_intent": pi_eea
                                    })),
                                )
                            }
                        }
                    }),
                );
            let _ = axum::serve(listener, app).await;
        });

        let cfg = StripeConfig {
            secret_key: Some(stripe::shared_secret("sk_live_orders_eea_test")),
            secret_key_error: None,
            webhook_secret: None,
            webhook_secret_error: None,
            site_url: "https://s3nomi.net".into(),
            api_base: format!("http://{addr}"),
            price_id: None,
            pass_price_id: None,
            starter_pass_price_id: None,
            topup_price_id: None,
            portal_config_id: None,
            automatic_tax: false,
            automatic_tax_error: None,
            publishable_key: None,
            devnet_sandbox: false,
            devnet_sandbox_error: None,
            orders_path: orders_path.clone(),
        };
        let guard = StripeLookupGuard::new();

        // 1. Transient 503 during refund returns `TemporaryError`, persists `"pending_refund"`
        //    tombstone, and NEVER appends the EEA order to `orders.jsonl`!
        assert_eq!(
            resolve_order_status(&cfg, &q, &guard, false, sid_eea, None).await,
            OrderStatusResolution::TemporaryError
        );
        assert_eq!(sub_deletes.load(Ordering::SeqCst), 1);
        assert_eq!(refund_posts.load(Ordering::SeqCst), 1);
        assert_eq!(
            std::fs::read_to_string(&orders_path)
                .unwrap_or_default()
                .lines()
                .count(),
            0
        );

        // Verify `.awaiting.jsonl` contains ONLY `pr1:`-blinded tokens (ZERO plaintext cs_/pi_/ch_/in_/sub_)!
        let raw_awaiting_1 = std::fs::read_to_string(&awaiting_path).unwrap();
        for plain in [sid_eea, pi_eea, ch_eea, in_eea, sub_eea] {
            assert!(
                !raw_awaiting_1.contains(plain),
                ".awaiting.jsonl must not store plaintext {plain}"
            );
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&awaiting_path)
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600);
        }

        // 2. Even if `StripeLookupGuard` carries a fresh `NEGATIVE_UNPAID_OR_FOREIGN_TTL` cache entry
        //    while `refund_state == "pending_refund"` (`fail_refund == true`), `resolve_order_status`
        //    MUST clear/bypass `CachedNotFound` and return `TemporaryError` (`503`) rather than
        //    prematurely claiming `RefundedEeaExcluded` or `NotFound`, until the refund succeeds!
        guard.record_negative_lookup(sid_eea, stripe::NEGATIVE_UNPAID_OR_FOREIGN_TTL);
        assert_eq!(
            resolve_order_status(&cfg, &q, &guard, false, sid_eea, None).await,
            OrderStatusResolution::TemporaryError
        );
        assert_eq!(refund_posts.load(Ordering::SeqCst), 2);

        // Once Stripe recovers (even if negative cache was primed again), `resolve_order_status`
        // completes the refund and transitions to `RefundedEeaExcluded`!
        fail_refund.store(false, Ordering::SeqCst);
        guard.record_negative_lookup(sid_eea, stripe::NEGATIVE_UNPAID_OR_FOREIGN_TTL);
        assert_eq!(
            resolve_order_status(&cfg, &q, &guard, false, sid_eea, None).await,
            OrderStatusResolution::RefundedEeaExcluded
        );
        assert_eq!(refund_posts.load(Ordering::SeqCst), 3);
        let calls_after_refund = session_gets.load(Ordering::SeqCst);

        // 3. Subsequent `resolve_order_status` polls return `RefundedEeaExcluded` purely from
        //    `.awaiting.jsonl` with ZERO outbound Stripe calls (even though Stripe mock stays `paid`)!
        for _ in 0..3 {
            assert_eq!(
                resolve_order_status(&cfg, &q, &guard, false, sid_eea, None).await,
                OrderStatusResolution::RefundedEeaExcluded
            );
        }
        assert_eq!(session_gets.load(Ordering::SeqCst), calls_after_refund);
        assert_eq!(
            std::fs::read_to_string(&orders_path)
                .unwrap_or_default()
                .lines()
                .count(),
            0
        );

        // 4. `try_is_refunded_eea_excluded_by_refs` matches every correlated ref, and ignores unrelated `cus_`/`cs_`!
        for correlated in [sid_eea, pi_eea, ch_eea, in_eea, sub_eea] {
            assert!(
                try_is_refunded_eea_excluded_by_refs(&orders_path, &[correlated]).unwrap(),
                "expected EEA tombstone match for {correlated}"
            );
        }
        assert!(
            !try_is_refunded_eea_excluded_by_refs(
                &orders_path,
                &["cus_eea_1", "ch_unrelated_legit", "sub_unrelated"]
            )
            .unwrap()
        );

        // 5. Attempting to write `"awaiting_payment"` or `"failed"` for `sid_eea` NEVER overwrites
        //    `"refunded_eea_excluded"`, AND compaction preserves the EEA tombstone over filler entries!
        record_awaiting_async_order(&orders_path, sid_eea, "subscription", "failed").unwrap();
        assert_eq!(
            find_awaiting_async_order(&orders_path, sid_eea),
            Some(AsyncOrderState::RefundedEeaExcluded)
        );
        for i in 0..6 {
            record_awaiting_async_order(
                &orders_path,
                &format!("cs_live_filler_awaiting_{i:04}"),
                "subscription",
                "awaiting_payment",
            )
            .unwrap();
        }
        q.compact_now().await.unwrap();
        assert_eq!(
            find_awaiting_async_order(&orders_path, sid_eea),
            Some(AsyncOrderState::RefundedEeaExcluded),
            "EEA tombstone must survive .awaiting.jsonl compaction ahead of older awaiting_payment rows"
        );

        srv.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn secretless_topup_marker_survives_awaiting_transitions_and_compaction_and_redacts_metadata()
     {
        let dir = std::env::temp_dir().join(format!(
            "s3nomi_site_secretless_topup_6_14_{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let orders_path = dir.join("orders.jsonl").to_string_lossy().into_owned();
        let results_path = format!("{orders_path}.results.jsonl");
        let processed_path = format!("{orders_path}.processed");
        let awaiting_path = format!("{orders_path}.awaiting.jsonl");

        let policy = QueueRetentionPolicy {
            max_completed_orders_in_queue: 2,
            keep_completed_orders_in_queue: 1,
            max_awaiting_entries: 4,
            ..Default::default()
        };
        let q = OrderQueue::spawn_with_policy(&orders_path, policy)
            .await
            .unwrap();

        let sid_secretless = "cs_live_secretless_614_0001";
        let sid_auth = "cs_live_auth_topup_614_0002";

        // 1. Record `pr1:`-blinded `"secretless_topup"` marker and verify zero plaintext `cs_...` in `.awaiting.jsonl`
        record_secretless_topup_marker(&orders_path, sid_secretless).unwrap();
        let awaiting_raw_1 = std::fs::read_to_string(&awaiting_path).unwrap();
        assert!(!awaiting_raw_1.contains(sid_secretless));
        assert!(awaiting_raw_1.contains("\"status\":\"secretless_topup\""));

        // 2. Async payment transitions (`awaiting_payment` -> `failed`) MUST work normally without erasing
        //    `"secretless_topup"` AND `"secretless_topup"` must NOT shadow `awaiting_payment` / `failed`!
        record_awaiting_async_order(&orders_path, sid_secretless, "topup", "awaiting_payment")
            .unwrap();
        assert_eq!(
            find_awaiting_async_order(&orders_path, sid_secretless),
            Some(AsyncOrderState::AwaitingPayment)
        );
        // Re-recording secretless marker does not break `AwaitingPayment` or `PaymentFailed`!
        record_secretless_topup_marker(&orders_path, sid_secretless).unwrap();
        assert_eq!(
            find_awaiting_async_order(&orders_path, sid_secretless),
            Some(AsyncOrderState::AwaitingPayment)
        );
        record_awaiting_async_order(&orders_path, sid_secretless, "topup", "failed").unwrap();
        assert_eq!(
            find_awaiting_async_order(&orders_path, sid_secretless),
            Some(AsyncOrderState::PaymentFailed)
        );
        assert!(try_is_secretless_topup_session(&orders_path, sid_secretless).unwrap());

        // 3. Append both secretless and secret-authenticated topups to `orders.jsonl`, simulate
        //    `s3nomi-onboard` writing `.results.jsonl` WITHOUT `secret_authenticated`, mark processed,
        //    and compact both `orders.jsonl` and `.awaiting.jsonl` with filler entries!
        q.append(
            "evt_sl_1".into(),
            &serde_json::json!({
                "event_id": "evt_sl_1",
                "session_id": sid_secretless,
                "order_type": "topup",
                "access_key_id": "AKIASECRETLESS614001",
                "quota_gb": "20",
                "secret_authenticated": false,
            }),
        )
        .await
        .unwrap();
        q.append(
            "evt_auth_2".into(),
            &serde_json::json!({
                "event_id": "evt_auth_2",
                "session_id": sid_auth,
                "order_type": "topup",
                "access_key_id": "AKIAAUTHENTICATED6142",
                "quota_gb": "30",
                "secret_authenticated": true,
            }),
        )
        .await
        .unwrap();
        for i in 0..4 {
            let f_sid = format!("cs_live_filler_done_{i:04}");
            q.append(
                format!("evt_fill_{i}"),
                &serde_json::json!({
                    "event_id": format!("evt_fill_{i}"),
                    "session_id": f_sid,
                    "order_type": "topup",
                }),
            )
            .await
            .unwrap();
            record_awaiting_async_order(
                &orders_path,
                &format!("cs_live_filler_await_{i:04}"),
                "subscription",
                "awaiting_payment",
            )
            .unwrap();
        }

        // Write `.results.jsonl` WITHOUT `secret_authenticated` (matching `s3nomi-onboard` contract!)
        let now_u64 = current_unix_secs();
        let results_lines = format!(
            "{}\n{}\n",
            serde_json::json!({
                "event_id": pr1_evt(&orders_path, "evt_sl_1"),
                "session_id": pr1_sid(&orders_path, sid_secretless),
                "order_type": "topup",
                "tenant_id": "cus_victim_secretless_614",
                "bucket": "sn-victim-secretless-614",
                "access_key": "AKIASECRETLESS614001",
                "quota_gb": 20,
                "monthly_quota_bytes": 9_019_431_321_i64,
                "yearly_quota_bytes": 107_374_182_400_i64,
                "provisioned_at": now_u64,
            }),
            serde_json::json!({
                "event_id": pr1_evt(&orders_path, "evt_auth_2"),
                "session_id": pr1_sid(&orders_path, sid_auth),
                "order_type": "topup",
                "tenant_id": "cus_auth_topup_614",
                "bucket": "sn-auth-topup-614",
                "access_key": "AKIAAUTHENTICATED6142",
                "quota_gb": 30,
                "monthly_quota_bytes": 41_875_931_136_i64,
                "yearly_quota_bytes": 139_586_437_120_i64,
                "provisioned_at": now_u64,
            }),
        );
        std::fs::write(&results_path, results_lines).unwrap();
        std::fs::write(&processed_path, "evt_sl_1\nevt_auth_2\n").unwrap();

        q.compact_now().await.unwrap();

        let mut cfg = StripeConfig::from_env_with(|_| Ok(None));
        cfg.orders_path = orders_path.clone();
        let guard = StripeLookupGuard::new();

        // Secretless top-up is redacted even after `.results.jsonl` omits `secret_authenticated` & compaction ran!
        let res_sl = resolve_order_status(&cfg, &q, &guard, false, sid_secretless, None).await;
        let OrderStatusResolution::Provisioned(meta_sl) = res_sl else {
            panic!("expected Provisioned for secretless topup, got {res_sl:?}");
        };
        assert_eq!(meta_sl.order_type, "topup");
        assert!(!meta_sl.secret_authenticated);
        assert_eq!(meta_sl.tenant_id, "");
        assert_eq!(meta_sl.bucket, "");
        assert_eq!(meta_sl.monthly_quota_bytes, 0);
        assert_eq!(meta_sl.yearly_quota_bytes, 0);
        assert_eq!(meta_sl.quota_gb, 20);
        assert!(!meta_sl.secret_claimable);

        // Secret-authenticated top-up preserves full tenant_id, bucket, and cumulative quotas!
        let res_auth = resolve_order_status(&cfg, &q, &guard, false, sid_auth, None).await;
        let OrderStatusResolution::Provisioned(meta_auth) = res_auth else {
            panic!("expected Provisioned for authenticated topup, got {res_auth:?}");
        };
        assert_eq!(meta_auth.order_type, "topup");
        assert!(meta_auth.secret_authenticated);
        assert_eq!(meta_auth.tenant_id, "cus_auth_topup_614");
        assert_eq!(meta_auth.bucket, "sn-auth-topup-614");
        assert_eq!(meta_auth.monthly_quota_bytes, 41_875_931_136_i64);
        assert_eq!(meta_auth.yearly_quota_bytes, 139_586_437_120_i64);
        assert_eq!(meta_auth.quota_gb, 30);

        // 4. `extract_metadata_from_disk_val` directly redacts if `"secret_authenticated": false` is present
        let direct_redacted = extract_metadata_from_disk_val(
            &serde_json::json!({
                "event_id": "evt_direct_sl",
                "session_id": "cs_live_direct_sl_0001",
                "order_type": "topup",
                "secret_authenticated": false,
                "tenant_id": "cus_direct_leak",
                "bucket": "sn-direct-leak",
                "access_key": "AKIADIRECTLEAK123456",
                "quota_gb": 10,
                "monthly_quota_bytes": 9_019_431_321_i64,
                "yearly_quota_bytes": 107_374_182_400_i64,
            }),
            false,
            true,
            false,
        );
        assert!(!direct_redacted.secret_authenticated);
        assert_eq!(direct_redacted.tenant_id, "");
        assert_eq!(direct_redacted.bucket, "");
        assert_eq!(direct_redacted.monthly_quota_bytes, 0);
        assert_eq!(direct_redacted.yearly_quota_bytes, 0);

        // 5. Synthetic akia... pseudo-bucket suppression was removed (UNCOMPAT 7.4): `s3nomi` never
        //    synthesizes pseudo-buckets on top-up, so `bucket` values pass through verbatim.
        for bkt in [
            "akia516pseudo1234567",
            "s3nomi-akia516pseudo1234567",
            "sn-realbucket516",
        ] {
            let meta_bkt = extract_metadata_from_disk_val(
                &serde_json::json!({
                    "event_id": "evt_5_16_bkt",
                    "session_id": "cs_live_5_16_bkt_0001",
                    "order_type": "topup",
                    "secret_authenticated": true,
                    "tenant_id": "cus_516",
                    "bucket": bkt,
                    "access_key": "AKIA516PSEUDO1234567",
                    "quota_gb": 10,
                }),
                false,
                true,
                false,
            );
            assert_eq!(meta_bkt.bucket, bkt);
        }
        let real_bkt = extract_metadata_from_disk_val(
            &serde_json::json!({
                "event_id": "evt_5_16_real",
                "session_id": "cs_live_5_16_real_0001",
                "order_type": "topup",
                "secret_authenticated": true,
                "tenant_id": "cus_516",
                "bucket": "sn-realbucket516",
                "access_key": "AKIA516PSEUDO1234567",
                "quota_gb": 10,
            }),
            false,
            true,
            false,
        );
        assert_eq!(real_bkt.bucket, "sn-realbucket516");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn shared_secret_file_loader_enforces_size_type_conflicts_and_zero_leak_errors() {
        let dir =
            std::env::temp_dir().join(format!("s3nomi_secret_loader_6_27_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let valid_secret = "sk_live_super_secret_value_627";
        let secret_file = dir.join("stripe_secret.key");
        std::fs::write(&secret_file, format!("{valid_secret}\r\n")).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&secret_file, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        let secret_path = secret_file.to_string_lossy().into_owned();

        // File-only read trims trailing CRLF cleanly.
        let loaded = resolve_secret_env_or_file_with(
            "STRIPE_SECRET_KEY",
            "STRIPE_SECRET_KEY_FILE",
            |k| match k {
                "STRIPE_SECRET_KEY_FILE" => Ok(Some(Zeroizing::new(secret_path.clone()))),
                _ => Ok(None),
            },
            read_secret_file_zeroizing,
        )
        .expect("valid file should load");
        assert_eq!(loaded.as_deref().map(String::as_str), Some(valid_secret));

        // Plain env wins when _FILE is unset or empty.
        let env_only = resolve_secret_env_or_file_with(
            "STRIPE_SECRET_KEY",
            "STRIPE_SECRET_KEY_FILE",
            |k| match k {
                "STRIPE_SECRET_KEY" => Ok(Some(Zeroizing::new(valid_secret.into()))),
                "STRIPE_SECRET_KEY_FILE" => Ok(Some(Zeroizing::new(String::new()))),
                _ => Ok(None),
            },
            read_secret_file_zeroizing,
        )
        .expect("plain env should win");
        assert_eq!(env_only.as_deref().map(String::as_str), Some(valid_secret));

        // Identical env + _FILE is accepted without error.
        let matching = resolve_secret_env_or_file_with(
            "STRIPE_SECRET_KEY",
            "STRIPE_SECRET_KEY_FILE",
            |k| match k {
                "STRIPE_SECRET_KEY" => Ok(Some(Zeroizing::new(valid_secret.into()))),
                "STRIPE_SECRET_KEY_FILE" => Ok(Some(Zeroizing::new(secret_path.clone()))),
                _ => Ok(None),
            },
            read_secret_file_zeroizing,
        )
        .expect("matching env and file should succeed");
        assert_eq!(matching.as_deref().map(String::as_str), Some(valid_secret));

        // Conflicting env + _FILE fails closed without leaking either secret.
        let other_secret = "sk_live_conflicting_secret_999";
        let conflict_err = resolve_secret_env_or_file_with(
            "STRIPE_SECRET_KEY",
            "STRIPE_SECRET_KEY_FILE",
            |k| match k {
                "STRIPE_SECRET_KEY" => Ok(Some(Zeroizing::new(other_secret.into()))),
                "STRIPE_SECRET_KEY_FILE" => Ok(Some(Zeroizing::new(secret_path.clone()))),
                _ => Ok(None),
            },
            read_secret_file_zeroizing,
        )
        .unwrap_err();
        assert!(conflict_err.contains("STRIPE_SECRET_KEY"));
        assert!(conflict_err.contains("STRIPE_SECRET_KEY_FILE"));
        assert!(!conflict_err.contains(valid_secret));
        assert!(!conflict_err.contains(other_secret));

        // Oversized (> 4096 bytes), directory (non-regular), empty, whitespace-only path,
        // control-char path, missing, non-UTF-8, and symlinked files are rejected naming the var.
        let oversized = dir.join("oversized.key");
        let oversized_body = "x".repeat(SECRET_FILE_MAX_BYTES as usize + 1);
        std::fs::write(&oversized, &oversized_body).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&oversized, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let world_readable = dir.join("world_readable.key");
            std::fs::write(&world_readable, "sk_live_world_readable\n").unwrap();
            std::fs::set_permissions(&world_readable, std::fs::Permissions::from_mode(0o644))
                .unwrap();
            let perm_err = read_secret_file_zeroizing(
                world_readable.to_str().unwrap(),
                "STRIPE_SECRET_KEY_FILE",
            )
            .unwrap_err();
            assert!(perm_err.contains("insecure permissions"));
            assert!(!perm_err.contains("sk_live_world_readable"));
        }
        let oversized_err =
            read_secret_file_zeroizing(oversized.to_str().unwrap(), "STRIPE_WEBHOOK_SECRET_FILE")
                .unwrap_err();
        assert!(oversized_err.contains("STRIPE_WEBHOOK_SECRET_FILE"));
        assert!(oversized_err.contains("4096"));
        assert!(!oversized_err.contains(&oversized_body));

        let dir_err = read_secret_file_zeroizing(dir.to_str().unwrap(), "S3NOMI_ADMIN_TOKEN_FILE")
            .unwrap_err();
        assert!(dir_err.contains("S3NOMI_ADMIN_TOKEN_FILE"));
        assert!(dir_err.contains("regular file"));

        let missing = dir.join("does_not_exist.key");
        let missing_err =
            read_secret_file_zeroizing(missing.to_str().unwrap(), "STRIPE_SECRET_KEY_FILE")
                .unwrap_err();
        assert!(missing_err.contains("STRIPE_SECRET_KEY_FILE"));
        assert!(missing_err.contains("does_not_exist.key"));

        let ws_err = read_secret_file_zeroizing("   ", "S3NOMI_ADMIN_TOKEN_FILE").unwrap_err();
        assert!(ws_err.contains("S3NOMI_ADMIN_TOKEN_FILE"));

        let ctrl_err =
            read_secret_file_zeroizing("/tmp/bad\npath.key", "STRIPE_SECRET_KEY_FILE").unwrap_err();
        assert!(ctrl_err.contains("STRIPE_SECRET_KEY_FILE"));

        let empty_file = dir.join("empty.key");
        std::fs::write(&empty_file, "\n  \r\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&empty_file, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        let empty_err = resolve_secret_env_or_file_with(
            "S3NOMI_ADMIN_TOKEN",
            "S3NOMI_ADMIN_TOKEN_FILE",
            |k| match k {
                "S3NOMI_ADMIN_TOKEN_FILE" => Ok(Some(Zeroizing::new(
                    empty_file.to_string_lossy().into_owned(),
                ))),
                _ => Ok(None),
            },
            read_secret_file_zeroizing,
        )
        .unwrap_err();
        assert!(empty_err.contains("S3NOMI_ADMIN_TOKEN_FILE"));
        assert!(empty_err.contains("empty"));

        let bad_utf8 = dir.join("bad_utf8.key");
        std::fs::write(&bad_utf8, b"\xff\xfeSECRET_BYTES\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&bad_utf8, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        let utf8_err = resolve_secret_env_or_file_with(
            "STRIPE_WEBHOOK_SECRET",
            "STRIPE_WEBHOOK_SECRET_FILE",
            |k| match k {
                "STRIPE_WEBHOOK_SECRET_FILE" => Ok(Some(Zeroizing::new(
                    bad_utf8.to_string_lossy().into_owned(),
                ))),
                _ => Ok(None),
            },
            read_secret_file_zeroizing,
        )
        .unwrap_err();
        assert!(utf8_err.contains("STRIPE_WEBHOOK_SECRET_FILE"));
        assert!(!utf8_err.contains("SECRET_BYTES"));

        #[cfg(unix)]
        {
            let sym = dir.join("sym.key");
            std::os::unix::fs::symlink(&secret_file, &sym).unwrap();
            let sym_err =
                read_secret_file_zeroizing(sym.to_str().unwrap(), "STRIPE_SECRET_KEY_FILE")
                    .unwrap_err();
            assert!(sym_err.contains("STRIPE_SECRET_KEY_FILE"));
            assert!(sym_err.contains("symlink"));
            assert!(!sym_err.contains(valid_secret));

            let fifo = dir.join("pipe.key");
            let status = std::process::Command::new("mkfifo")
                .arg(&fifo)
                .status()
                .expect("mkfifo should run on unix");
            assert!(status.success(), "mkfifo failed for {:?}", fifo);
            let fifo_err =
                read_secret_file_zeroizing(fifo.to_str().unwrap(), "STRIPE_SECRET_KEY_FILE")
                    .unwrap_err();
            assert!(fifo_err.contains("STRIPE_SECRET_KEY_FILE"));
            assert!(fifo_err.contains("regular file"));
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn prepaid_over_cap_webhook_refund_tombstone_blocks_welcome_fallback_from_queuing_order()
    {
        use axum::extract::Path as AxumPath;
        use axum::routing::{get, post};
        use std::sync::atomic::{AtomicUsize, Ordering};

        let dir =
            std::env::temp_dir().join(format!("s3nomi_orders_prepaid_tomb_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let orders_path = dir.join("orders.jsonl").to_string_lossy().into_owned();
        let awaiting_path = format!("{orders_path}.awaiting.jsonl");
        let blind_key = [0x55u8; 32];
        let q = OrderQueue::spawn_with_policy_and_blind_key(
            &orders_path,
            QueueRetentionPolicy::default(),
            blind_key,
        )
        .await
        .unwrap();

        let sid = "cs_live_prepaid_tenpack_wh_12345";
        let pi = "pi_prepaid_tenpack_wh_1";
        let ch = "ch_prepaid_tenpack_wh_1";
        let refund_posts = Arc::new(AtomicUsize::new(0));
        let session_gets = Arc::new(AtomicUsize::new(0));
        let rp = refund_posts.clone();
        let sg = session_gets.clone();

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let app = axum::Router::new()
                .route(
                    "/v1/refunds",
                    post(move || {
                        let rp = rp.clone();
                        async move {
                            rp.fetch_add(1, Ordering::SeqCst);
                            axum::Json(serde_json::json!({
                                "id": "re_prepaid_wh_1",
                                "charge": ch,
                                "payment_intent": pi
                            }))
                        }
                    }),
                )
                .route(
                    "/v1/checkout/sessions/{id}",
                    get(move |AxumPath(id): AxumPath<String>| {
                        let sg = sg.clone();
                        async move {
                            sg.fetch_add(1, Ordering::SeqCst);
                            // Stripe leaves `payment_status: "paid"` even after `POST /v1/refunds`.
                            axum::Json(serde_json::json!({
                                "id": id,
                                "object": "checkout.session",
                                "livemode": true,
                                "mode": "payment",
                                "status": "complete",
                                "payment_status": "paid",
                                "amount_total": 10000,
                                "metadata": {
                                    "order_type": "topup",
                                    "access_key_id": "AKIA1234567890ABCDEF",
                                    "unit_quota_gb": "10",
                                    "topup_quantity": "10"
                                },
                                "payment_intent": {
                                    "id": pi,
                                    "latest_charge": {
                                        "id": ch,
                                        "refunded": true,
                                        "amount": 10000,
                                        "amount_refunded": 10000,
                                        "payment_method_details": {
                                            "type": "card",
                                            "card": { "country": "US", "funding": "prepaid" }
                                        }
                                    }
                                }
                            }))
                        }
                    }),
                );
            let _ = axum::serve(listener, app).await;
        });

        let cfg = StripeConfig {
            secret_key: Some(stripe::shared_secret("sk_live_prepaid_wh_test")),
            secret_key_error: None,
            webhook_secret: None,
            webhook_secret_error: None,
            site_url: "https://s3nomi.net".into(),
            api_base: format!("http://{addr}"),
            price_id: None,
            pass_price_id: None,
            starter_pass_price_id: None,
            topup_price_id: None,
            portal_config_id: None,
            automatic_tax: false,
            automatic_tax_error: None,
            publishable_key: None,
            devnet_sandbox: false,
            devnet_sandbox_error: None,
            orders_path: orders_path.clone(),
        };
        let guard = StripeLookupGuard::new();

        let webhook_session = serde_json::json!({
            "id": sid,
            "object": "checkout.session",
            "livemode": true,
            "mode": "payment",
            "payment_status": "paid",
            "amount_total": 10000,
            "metadata": {
                "order_type": "topup",
                "access_key_id": "AKIA1234567890ABCDEF",
                "unit_quota_gb": "10",
                "topup_quantity": "10"
            },
            "payment_intent": {
                "id": pi,
                "latest_charge": {
                    "id": ch,
                    "refunded": false,
                    "amount": 10000,
                    "amount_refunded": 0,
                    "payment_method_details": {
                        "type": "card",
                        "card": { "country": "US", "funding": "prepaid" }
                    }
                }
            }
        });
        enforce_prepaid_cap_exceeded_checkout_session(&cfg, Some(&guard), &webhook_session)
            .await
            .unwrap();
        assert_eq!(refund_posts.load(Ordering::SeqCst), 1);

        // Tombstone must store only `pr1:`-blinded tokens (no plaintext Stripe IDs).
        let raw_awaiting = std::fs::read_to_string(&awaiting_path).unwrap();
        for plain in [sid, pi, ch] {
            assert!(!raw_awaiting.contains(plain));
        }

        // `/welcome` fallback lookup must return `RefundedPrepaidCapExceeded` from local tombstone
        // with zero outbound Stripe GETs and zero `orders.jsonl` rows.
        assert_eq!(
            resolve_order_status(&cfg, &q, &guard, false, sid, None).await,
            OrderStatusResolution::RefundedPrepaidCapExceeded
        );
        assert_eq!(session_gets.load(Ordering::SeqCst), 0);
        assert_eq!(
            std::fs::read_to_string(&orders_path)
                .unwrap_or_default()
                .lines()
                .count(),
            0
        );

        // Local tombstone suppresses `charge.refunded` -> `revoke_topup` when unprovisioned.
        assert!(
            try_should_suppress_prepaid_cap_revocation(&orders_path, &[ch, pi], Some(sid)).unwrap()
        );
        assert!(try_should_suppress_prepaid_cap_revocation(&orders_path, &[ch], None).unwrap());

        // Attempting to overwrite with `"failed"` or `"awaiting_payment"` must not downgrade tombstone.
        record_awaiting_async_order(&orders_path, sid, "topup", "failed").unwrap();
        assert_eq!(
            find_awaiting_async_order(&orders_path, sid),
            Some(AsyncOrderState::RefundedPrepaidCapExceeded)
        );

        // Anti-clawback safety: if a positive order WAS written by a race, revocation is NOT suppressed.
        q.append(
            "evt_race_pos_1".into(),
            &serde_json::json!({
                "event_id": "evt_race_pos_1",
                "session_id": sid,
                "order_type": "topup",
                "access_key_id": "AKIA1234567890ABCDEF",
                "quota_gb": "100"
            }),
        )
        .await
        .unwrap();
        assert!(
            !try_should_suppress_prepaid_cap_revocation(&orders_path, &[ch, pi], Some(sid))
                .unwrap()
        );
        assert!(!try_should_suppress_prepaid_cap_revocation(&orders_path, &[ch], None).unwrap());

        srv.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn welcome_fallback_enforces_prepaid_over_cap_auto_refund_when_webhook_delayed() {
        use axum::extract::Path as AxumPath;
        use axum::routing::{get, post};
        use std::sync::{
            Mutex,
            atomic::{AtomicBool, AtomicUsize, Ordering},
        };

        let dir = std::env::temp_dir().join(format!(
            "s3nomi_orders_prepaid_delayed_{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let orders_path = dir.join("orders.jsonl").to_string_lossy().into_owned();
        let awaiting_path = format!("{orders_path}.awaiting.jsonl");
        let blind_key = [0x66u8; 32];
        let q = OrderQueue::spawn_with_policy_and_blind_key(
            &orders_path,
            QueueRetentionPolicy::default(),
            blind_key,
        )
        .await
        .unwrap();

        let sid_prepaid = "cs_live_prepaid_delayed_123456";
        let sid_refunded_other = "cs_live_other_refunded_1234567";
        let pi_prepaid = "pi_prepaid_delayed_1";
        let ch_prepaid = "ch_prepaid_delayed_1";
        let pi_other = "pi_other_refunded_1";
        let ch_other = "ch_other_refunded_1";

        let refund_bodies: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let fail_refund = Arc::new(AtomicBool::new(true));
        let session_gets = Arc::new(AtomicUsize::new(0));
        let rb = refund_bodies.clone();
        let fr = fail_refund.clone();
        let sg = session_gets.clone();

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let app = axum::Router::new()
                .route(
                    "/v1/checkout/sessions/{sid}",
                    get(move |AxumPath(sid): AxumPath<String>| {
                        let sg = sg.clone();
                        async move {
                            sg.fetch_add(1, Ordering::SeqCst);
                            if sid == sid_refunded_other {
                                axum::Json(serde_json::json!({
                                    "id": sid,
                                    "object": "checkout.session",
                                    "livemode": true,
                                    "mode": "payment",
                                    "status": "complete",
                                    "payment_status": "paid",
                                    "amount_total": 3000,
                                    "metadata": {
                                        "order_type": "topup",
                                        "access_key_id": "AKIA1234567890ABCDEF",
                                        "unit_quota_gb": "10",
                                        "topup_quantity": "3"
                                    },
                                    "payment_intent": pi_other
                                }))
                            } else {
                                axum::Json(serde_json::json!({
                                    "id": sid,
                                    "object": "checkout.session",
                                    "livemode": true,
                                    "mode": "payment",
                                    "status": "complete",
                                    "payment_status": "paid",
                                    "amount_total": 5000,
                                    "metadata": {
                                        "order_type": "topup",
                                        "access_key_id": "AKIA1234567890ABCDEF",
                                        "unit_quota_gb": "10",
                                        "topup_quantity": "5"
                                    },
                                    "payment_intent": pi_prepaid
                                }))
                            }
                        }
                    }),
                )
                .route(
                    "/v1/payment_intents/{id}",
                    get(move |AxumPath(id): AxumPath<String>| async move {
                        if id == pi_other {
                            axum::Json(serde_json::json!({
                                "id": id,
                                "payment_method": {
                                    "card": { "country": "US", "funding": "credit" }
                                },
                                "latest_charge": {
                                    "id": ch_other,
                                    "refunded": true,
                                    "amount": 3000,
                                    "amount_refunded": 3000,
                                    "payment_method_details": {
                                        "type": "card",
                                        "card": { "country": "US", "funding": "credit" }
                                    }
                                }
                            }))
                        } else {
                            axum::Json(serde_json::json!({
                                "id": id,
                                "payment_method": {
                                    "card": { "country": "US", "funding": "prepaid" }
                                },
                                "latest_charge": {
                                    "id": ch_prepaid,
                                    "refunded": false,
                                    "amount": 5000,
                                    "amount_refunded": 0,
                                    "payment_method_details": {
                                        "type": "card",
                                        "card": { "country": "US", "funding": "prepaid" }
                                    }
                                }
                            }))
                        }
                    }),
                )
                .route(
                    "/v1/refunds",
                    post(move |body: String| {
                        let rb = rb.clone();
                        let fr = fr.clone();
                        async move {
                            rb.lock().unwrap().push(body);
                            if fr.load(Ordering::SeqCst) {
                                (
                                    axum::http::StatusCode::SERVICE_UNAVAILABLE,
                                    axum::Json(
                                        serde_json::json!({ "error": { "type": "api_error" } }),
                                    ),
                                )
                            } else {
                                (
                                    axum::http::StatusCode::OK,
                                    axum::Json(serde_json::json!({
                                        "id": "re_prepaid_delayed_1",
                                        "charge": ch_prepaid,
                                        "payment_intent": pi_prepaid
                                    })),
                                )
                            }
                        }
                    }),
                );
            let _ = axum::serve(listener, app).await;
        });

        let cfg = StripeConfig {
            secret_key: Some(stripe::shared_secret("sk_live_prepaid_delayed_test")),
            secret_key_error: None,
            webhook_secret: None,
            webhook_secret_error: None,
            site_url: "https://s3nomi.net".into(),
            api_base: format!("http://{addr}"),
            price_id: None,
            pass_price_id: None,
            starter_pass_price_id: None,
            topup_price_id: None,
            portal_config_id: None,
            automatic_tax: false,
            automatic_tax_error: None,
            publishable_key: None,
            devnet_sandbox: false,
            devnet_sandbox_error: None,
            orders_path: orders_path.clone(),
        };
        let guard = StripeLookupGuard::new();

        // 1. Transient refund 503 returns `TemporaryError` (never queues `evt_sync_<sid>`),
        //    writes `pending_refund` tombstone, and retries when Stripe recovers.
        assert_eq!(
            resolve_order_status(&cfg, &q, &guard, false, sid_prepaid, None).await,
            OrderStatusResolution::TemporaryError
        );
        assert_eq!(refund_bodies.lock().unwrap().len(), 1);
        assert_eq!(
            std::fs::read_to_string(&orders_path)
                .unwrap_or_default()
                .lines()
                .count(),
            0
        );

        fail_refund.store(false, Ordering::SeqCst);
        guard.record_negative_lookup(sid_prepaid, stripe::NEGATIVE_UNPAID_OR_FOREIGN_TTL);
        assert_eq!(
            resolve_order_status(&cfg, &q, &guard, false, sid_prepaid, None).await,
            OrderStatusResolution::RefundedPrepaidCapExceeded
        );
        let bodies = refund_bodies.lock().unwrap().clone();
        assert_eq!(bodies.len(), 2);
        assert!(bodies[1].contains("metadata%5Bs3nomi_prepaid_cap_exceeded%5D=1"));
        assert_eq!(
            find_awaiting_async_order(&orders_path, sid_prepaid),
            Some(AsyncOrderState::RefundedPrepaidCapExceeded)
        );
        let raw_awaiting = std::fs::read_to_string(&awaiting_path).unwrap();
        assert!(!raw_awaiting.contains(sid_prepaid));
        assert!(!raw_awaiting.contains(pi_prepaid));
        assert!(!raw_awaiting.contains(ch_prepaid));

        // 2. Subsequent polls return `RefundedPrepaidCapExceeded` purely from local tombstone.
        let gets_after = session_gets.load(Ordering::SeqCst);
        assert_eq!(
            resolve_order_status(&cfg, &q, &guard, false, sid_prepaid, None).await,
            OrderStatusResolution::RefundedPrepaidCapExceeded
        );
        assert_eq!(session_gets.load(Ordering::SeqCst), gets_after);

        // 3. Even a non-prepaid already-refunded Checkout Session (`payment_status: "paid"`) must
        //    never be fallback-provisioned as `evt_sync_<sid>`.
        assert_eq!(
            resolve_order_status(&cfg, &q, &guard, false, sid_refunded_other, None).await,
            OrderStatusResolution::Failed
        );
        assert_eq!(
            std::fs::read_to_string(&orders_path)
                .unwrap_or_default()
                .lines()
                .count(),
            0
        );

        srv.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn unclaimed_starter_pass_metadata_survives_ttl_scrub_cache_reload_and_compaction() {
        let dir = std::env::temp_dir().join(format!(
            "s3nomi_starter_pass_meta_persist_{}_{}",
            std::process::id(),
            current_unix_secs()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let orders_path = dir.join("orders.jsonl").to_string_lossy().into_owned();
        let results_path = format!("{orders_path}.results.jsonl");

        let t0 = 1_760_000_000u64;
        let starter_sid = "cs_live_starter_pass_persist_001";
        let claimed_sid = "cs_live_claimed_old_compact_001";
        let legacy_sid = "cs_live_legacy_prepaid_fallback_001";
        let pr1_starter_sid = pr1_sid(&orders_path, starter_sid);
        let pr1_claimed_sid = pr1_sid(&orders_path, claimed_sid);
        let pr1_legacy_sid = pr1_sid(&orders_path, legacy_sid);

        let starter_line = serde_json::json!({
            "event_id": pr1_evt(&orders_path, "evt_starter_persist_1"),
            "session_id": pr1_starter_sid,
            "order_type": "subscription",
            "tenant_id": "cus_starter_persist_1",
            "bucket": "sn-starterpass0001",
            "access_key": "AKIASTARTERPERSIST01",
            "secret_key": "SECRET_STARTER_PASS_UNCLAIMED_0123456789",
            "endpoint_url": "https://s3.s3nomi.net",
            "quota_gb": 40,
            "monthly_quota_gb": "6.7",
            "duration_days": 180,
            "auto_renew": false,
            "monthly_quota_bytes": 7_194_070_220_i64,
            "yearly_quota_bytes": 42_949_672_960_i64,
            "provisioned_at": t0
        });
        let legacy_line = serde_json::json!({
            "event_id": pr1_evt(&orders_path, "evt_legacy_prepaid_1"),
            "session_id": pr1_legacy_sid,
            "order_type": "subscription",
            "tenant_id": "cus_legacy_prepaid_1",
            "bucket": "sn-legacyprepaid001",
            "access_key": "AKIALEGACYPREPAID001",
            "secret_key": "SECRET_LEGACY_PREPAID_UNCLAIMED_01234567",
            "endpoint_url": "https://s3.s3nomi.net",
            "quota_gb": 100,
            "duration_days": 365,
            "auto_renew": false,
            "monthly_quota_bytes": 9_019_431_321_i64,
            "yearly_quota_bytes": 107_374_182_400_i64,
            "provisioned_at": t0
        });
        let claimed_line = serde_json::json!({
            "event_id": pr1_evt(&orders_path, "evt_claimed_old_1"),
            "session_id": pr1_claimed_sid,
            "order_type": "subscription",
            "tenant_id": "cus_claimed_old_1",
            "bucket": "sn-claimedold00001",
            "access_key": "AKIACLAIMEDOLD000001",
            "secret_key": serde_json::Value::Null,
            "secret_key_burned": true,
            "secret_key_claimed": true,
            "endpoint_url": "https://s3.s3nomi.net",
            "quota_gb": 100,
            "monthly_quota_gb": "8.4",
            "duration_days": 365,
            "auto_renew": false,
            "provisioned_at": t0
        });
        write_mode_0600_atomic(
            &results_path,
            format!("{starter_line}\n{legacy_line}\n{claimed_line}\n").as_bytes(),
        )
        .unwrap();

        let policy = QueueRetentionPolicy {
            results_full_metadata_retention_secs: 86_400,
            max_full_results_records: 1,
            max_results_tombstones: 100,
            ..QueueRetentionPolicy::default()
        };

        // 1. After 15m TTL (t0 + 1800), read triggers disk secret scrub without stripping pass metadata.
        let meta_after_ttl = try_peek_provisioned_result_with_ttl(
            &orders_path,
            starter_sid,
            DEFAULT_SECRET_KEY_TTL_SECS,
            t0 + 1_800,
            true,
        )
        .unwrap()
        .expect("unclaimed starter pass must remain visible after TTL scrub");
        assert!(meta_after_ttl.secret_key_burned);
        assert!(meta_after_ttl.secret_claimable);
        assert!(!meta_after_ttl.secret_key_claimed);
        assert_eq!(meta_after_ttl.quota_gb, 40);
        assert_eq!(meta_after_ttl.monthly_quota_gb, "6.7");
        assert_eq!(meta_after_ttl.duration_days, Some(180));
        assert_eq!(meta_after_ttl.auto_renew, Some(false));

        // 2. Verify TTL-scrubbed JSON on disk nulled secret_key and retained pass fields verbatim.
        let disk_after_ttl = std::fs::read_to_string(&results_path).unwrap();
        assert!(!disk_after_ttl.contains("SECRET_STARTER_PASS_UNCLAIMED"));
        let starter_disk: serde_json::Value = disk_after_ttl
            .lines()
            .map(|l| serde_json::from_str::<serde_json::Value>(l).unwrap())
            .find(|v| v["session_id"] == pr1_starter_sid)
            .unwrap();
        assert!(starter_disk["secret_key"].is_null());
        assert_eq!(starter_disk["secret_key_burned"], true);
        assert_eq!(starter_disk["monthly_quota_gb"], "6.7");
        assert_eq!(starter_disk["duration_days"], 180);
        assert_eq!(starter_disk["auto_renew"], false);

        // 3. Cache hit returns identical Starter Pass metadata without losing any field.
        let parses_before = test_results_parse_count(&orders_path);
        let meta_cached = try_peek_provisioned_result_with_ttl(
            &orders_path,
            starter_sid,
            DEFAULT_SECRET_KEY_TTL_SECS,
            t0 + 1_805,
            true,
        )
        .unwrap()
        .unwrap();
        assert_eq!(test_results_parse_count(&orders_path), parses_before);
        assert_eq!(meta_cached, meta_after_ttl);

        // 4. Compaction past 24h retention shrinks claimed record to tombstone while preserving
        //    both unclaimed pass stubs intact throughout the 30-day recovery window.
        let compacted = with_results_file_lock(&orders_path, |cache| {
            compact_results_jsonl_locked(
                &orders_path,
                &CompletedMarkers::default(),
                DEFAULT_SECRET_KEY_TTL_SECS,
                t0 + 2 * 86_400,
                &policy,
                cache,
            )
        })
        .unwrap();
        assert!(compacted);

        let disk_after_compact = std::fs::read_to_string(&results_path).unwrap();
        let rows: Vec<serde_json::Value> = disk_after_compact
            .lines()
            .map(|l| serde_json::from_str::<serde_json::Value>(l).unwrap())
            .collect();
        let claimed_row = rows
            .iter()
            .find(|v| v["session_id"] == pr1_claimed_sid)
            .unwrap();
        assert_eq!(claimed_row["tombstone"], true);

        let starter_row = rows
            .iter()
            .find(|v| v["session_id"] == pr1_starter_sid)
            .unwrap();
        assert_ne!(starter_row["tombstone"], true);
        assert_eq!(starter_row["monthly_quota_gb"], "6.7");
        assert_eq!(starter_row["duration_days"], 180);
        assert_eq!(starter_row["auto_renew"], false);

        // 5. Cold cache reload + NeedsAdminRecovery claim retains exact Starter Pass and legacy fallback metadata.
        with_results_file_lock(&orders_path, |cache| {
            cache.invalidate();
            Ok(())
        })
        .unwrap();
        match attempt_claim_provisioned_secret_with_ttl(
            &orders_path,
            starter_sid,
            DEFAULT_SECRET_KEY_TTL_SECS,
            t0 + 2 * 86_400,
            true,
        ) {
            SecretClaimAttempt::NeedsAdminRecovery { metadata, .. } => {
                assert_eq!(metadata.quota_gb, 40);
                assert_eq!(metadata.monthly_quota_gb, "6.7");
                assert_eq!(metadata.duration_days, Some(180));
                assert_eq!(metadata.auto_renew, Some(false));
            }
            other => panic!("expected NeedsAdminRecovery for starter pass, got {other:?}"),
        }

        match attempt_claim_provisioned_secret_with_ttl(
            &orders_path,
            legacy_sid,
            DEFAULT_SECRET_KEY_TTL_SECS,
            t0 + 2 * 86_400,
            true,
        ) {
            SecretClaimAttempt::NeedsAdminRecovery { metadata, .. } => {
                assert_eq!(metadata.quota_gb, 100);
                assert_eq!(metadata.monthly_quota_gb, "8.4");
                assert_eq!(metadata.duration_days, Some(365));
                assert_eq!(metadata.auto_renew, Some(false));
            }
            other => panic!("expected NeedsAdminRecovery for legacy prepaid pass, got {other:?}"),
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn derives_monthly_quota_gb_from_bytes_only_for_exact_subscription_values() {
        assert_eq!(derive_monthly_quota_gb_from_bytes(7_194_070_220, 40), "6.7");
        assert_eq!(derive_monthly_quota_gb_from_bytes(7_194_070_221, 40), "6.7");
        assert_eq!(
            derive_monthly_quota_gb_from_bytes(9_019_431_321, 100),
            "8.4"
        );
        assert_eq!(
            derive_monthly_quota_gb_from_bytes(26_843_545_600, 100),
            "25"
        );
        assert_eq!(
            derive_monthly_quota_gb_from_bytes(13_421_772_800, 100),
            "12.5"
        );
        assert_eq!(
            derive_monthly_quota_gb_from_bytes(11_005_853_696, 100),
            "10.25"
        );
        assert_eq!(derive_monthly_quota_gb_from_bytes(0, 40), "");
        assert_eq!(derive_monthly_quota_gb_from_bytes(-5, 40), "");
        assert_eq!(derive_monthly_quota_gb_from_bytes(7_194_070_220, 0), "");
        assert_eq!(derive_monthly_quota_gb_from_bytes(100_000_000_000, 40), "");
        assert_eq!(derive_monthly_quota_gb_from_bytes(1_000_000, 40), "");

        // Explicit monthly_quota_gb always wins over monthly_quota_bytes, and top-ups never derive it.
        let explicit_meta = extract_metadata_from_disk_val(
            &serde_json::json!({
                "order_type": "subscription",
                "quota_gb": 40,
                "monthly_quota_gb": "6.7",
                "monthly_quota_bytes": 9_019_431_321_i64,
                "duration_days": 180,
                "auto_renew": false
            }),
            false,
            true,
            false,
        );
        assert_eq!(explicit_meta.monthly_quota_gb, "6.7");

        let topup_meta = extract_metadata_from_disk_val(
            &serde_json::json!({
                "order_type": "topup",
                "quota_gb": 10,
                "monthly_quota_bytes": 9_019_431_321_i64
            }),
            false,
            true,
            true,
        );
        assert_eq!(topup_meta.monthly_quota_gb, "");

        let tomb_meta = extract_metadata_from_disk_val(
            &serde_json::json!({
                "order_type": "subscription",
                "quota_gb": 40,
                "monthly_quota_bytes": 7_194_070_220_i64,
                "tombstone": true
            }),
            false,
            true,
            true,
        );
        assert_eq!(tomb_meta.monthly_quota_gb, "");
    }

    #[tokio::test]
    async fn sidecars_reject_plaintext_session_ids_and_match_only_canonical_pr1_tokens() {
        let dir = std::env::temp_dir().join(format!(
            "s3nomi_sidecar_pr1_only_{}_{}",
            std::process::id(),
            current_unix_secs()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let orders_path = dir.join("orders.jsonl").to_string_lossy().into_owned();
        let results_path = format!("{orders_path}.results.jsonl");
        let results_bak_path = format!("{results_path}.1");
        let awaiting_path = format!("{orders_path}.awaiting.jsonl");
        let failed_path = format!("{orders_path}.failed");
        let archive_path = format!("{orders_path}.archive.jsonl");
        let now = current_unix_secs();

        let _q = OrderQueue::spawn(&orders_path).await.unwrap();
        let sid_raw = "cs_live_plaintext_sidecar_reject_01";
        let sid_canon = "cs_live_canonical_pr1_sidecar_02";
        let sid_inbound = "cs_live_inbound_orders_raw_03";

        // 1. Plant raw unblinded session_id across every sidecar file.
        let raw_result = serde_json::json!({
            "event_id": "evt_raw_reject_1",
            "session_id": sid_raw,
            "order_type": "subscription",
            "tenant_id": "cus_raw_reject",
            "bucket": "sn-rawreject00000001",
            "access_key": "AKIARAWREJECT0000001",
            "secret_key": "RAW_PLAINTEXT_MUST_NOT_MATCH_0123456789",
            "provisioned_at": now
        });
        let canon_result = serde_json::json!({
            "event_id": pr1_evt(&orders_path, "evt_canon_ok_2"),
            "session_id": pr1_sid(&orders_path, sid_canon),
            "order_type": "subscription",
            "tenant_id": "cus_canon_ok",
            "bucket": "sn-canonok0000000001",
            "access_key": "AKIACANONOK000000001",
            "secret_key": "CANON_PR1_MATCHES_0123456789ABCDEFGHIJK",
            "provisioned_at": now
        });
        write_mode_0600_atomic(
            &results_path,
            format!("{raw_result}\n{canon_result}\n").as_bytes(),
        )
        .unwrap();
        write_mode_0600_atomic(&results_bak_path, format!("{raw_result}\n").as_bytes()).unwrap();
        write_mode_0600_atomic(
            &awaiting_path,
            format!(
                "{}\n{}\n",
                serde_json::json!({
                    "session_id": sid_raw,
                    "order_type": "subscription",
                    "status": "awaiting_payment",
                    "updated_at": now
                }),
                serde_json::json!({
                    "session_id": sid_raw,
                    "order_type": "topup",
                    "status": "secretless_topup",
                    "secret_authenticated": false,
                    "updated_at": now
                })
            )
            .as_bytes(),
        )
        .unwrap();
        write_mode_0600_atomic(
            &failed_path,
            format!(
                "{}\n",
                serde_json::json!({
                    "event_id": "evt_raw_fail",
                    "session_id": sid_raw,
                    "order_type": "topup"
                })
            )
            .as_bytes(),
        )
        .unwrap();
        write_mode_0600_atomic(
            &archive_path,
            format!(
                "{}\n",
                serde_json::json!({
                    "event_id": "evt_raw_arch",
                    "session_id": sid_raw,
                    "order_type": "topup",
                    "secret_authenticated": false
                })
            )
            .as_bytes(),
        )
        .unwrap();

        // Active uncompacted inbound orders.jsonl still carries raw session_id.
        write_mode_0600_atomic(
            &orders_path,
            format!(
                "{}\n",
                serde_json::json!({
                    "event_id": "evt_inbound_raw_3",
                    "session_id": sid_inbound,
                    "order_type": "topup",
                    "secret_authenticated": false
                })
            )
            .as_bytes(),
        )
        .unwrap();

        // Every sidecar lookup must reject the raw unblinded session_id.
        assert!(peek_provisioned_result(&orders_path, sid_raw, true).is_none());
        assert!(matches!(
            attempt_claim_provisioned_secret(&orders_path, sid_raw, true),
            SecretClaimAttempt::NotFound
        ));
        assert!(!finalize_admin_secret_claim(&orders_path, sid_raw, None, None).unwrap());
        assert_eq!(
            revoke_provisioned_secrets_for_deactivation(&orders_path, None, None, Some(sid_raw))
                .unwrap(),
            0
        );
        assert_eq!(find_awaiting_async_order(&orders_path, sid_raw), None);
        assert!(find_failed_order(&orders_path, sid_raw).is_none());
        assert!(!try_is_secretless_topup_session(&orders_path, sid_raw).unwrap());

        // Canonical pr1: in .results.jsonl still matches cleanly.
        let peek_ok = peek_provisioned_result(&orders_path, sid_canon, false)
            .expect("canonical pr1: row in .results.jsonl must match");
        assert_eq!(peek_ok.tenant_id, "cus_canon_ok");
        assert!(peek_ok.secret_claimable);

        // Active uncompacted inbound orders.jsonl still matches raw session_id.
        assert!(find_pending_order(&orders_path, sid_inbound).is_some());
        assert!(try_is_secretless_topup_session(&orders_path, sid_inbound).unwrap());

        // 2. record_awaiting_async_order writes only pr1:<64-hex> and never plaintext cs_...
        let sid_await_new = "cs_live_await_blinded_writer_04";
        record_awaiting_async_order(
            &orders_path,
            sid_await_new,
            "subscription",
            "awaiting_payment",
        )
        .unwrap();
        let awaiting_disk = std::fs::read_to_string(&awaiting_path).unwrap();
        assert!(
            !awaiting_disk.contains(sid_await_new),
            "record_awaiting_async_order must never write plaintext cs_ session_id"
        );
        assert!(awaiting_disk.contains(&pr1_sid(&orders_path, sid_await_new)));
        assert_eq!(
            find_awaiting_async_order(&orders_path, sid_await_new),
            Some(AsyncOrderState::AwaitingPayment)
        );

        // 3. redact_secret_fields_in_order_line fails closed (nulls) oversized/malformed ID fields.
        let bk = blind_index_key_for_path(&orders_path);
        let oversized_sid = format!("cs_{}", "a".repeat(600));
        let ctrl_evt = "evt_bad\u{0007}ctrl";
        let raw_line = serde_json::json!({
            "event_id": ctrl_evt,
            "session_id": oversized_sid,
            "invoice_id": "in_valid_redact_01",
            "secret_key": "SUPER_SECRET_KEY_VALUE"
        })
        .to_string();
        let redacted_bytes = redact_secret_fields_in_order_line(&bk, raw_line.as_bytes());
        let redacted_val: serde_json::Value = serde_json::from_slice(&redacted_bytes).unwrap();
        assert!(redacted_val["event_id"].is_null());
        assert!(redacted_val["session_id"].is_null());
        assert_eq!(
            redacted_val["invoice_id"],
            blind_kind_marker(&bk, "invoice", "in_valid_redact_01").unwrap()
        );
        assert_eq!(redacted_val["secret_key"], "[REDACTED]");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn unpaid_topup_flood_never_evicts_refund_tombstones_from_awaiting_journal() {
        let dir = std::env::temp_dir().join(format!(
            "s3nomi_awaiting_tombstone_iso_{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let orders_path = dir.join("orders.jsonl").to_string_lossy().into_owned();
        let sid_eea = "cs_live_eea_survives_flood_1234";
        let sid_cap = "cs_live_cap_survives_flood_1234";

        // Record both protected anti-clawback refund tombstones first (with old timestamps).
        let old_ts = current_unix_secs().saturating_sub(90 * 24 * 60 * 60);
        record_refund_tombstone_at(
            &orders_path,
            sid_eea,
            "subscription",
            AWAITING_STATUS_REFUNDED_EEA,
            &["ch_eea_survive_1"],
            "completed",
            old_ts,
        )
        .unwrap();
        record_refund_tombstone_at(
            &orders_path,
            sid_cap,
            "topup",
            AWAITING_STATUS_REFUNDED_PREPAID_CAP,
            &["ch_cap_survive_1"],
            "completed",
            old_ts,
        )
        .unwrap();

        // Flood more than `max_awaiting_entries` (1,024) unpaid secretless top-up markers and compact.
        for i in 0..1_050u32 {
            let sid = format!("cs_live_flood_topup_{i:06}");
            record_secretless_topup_marker(&orders_path, &sid).unwrap();
        }
        compact_awaiting_jsonl_locked(
            &orders_path,
            None,
            None,
            current_unix_secs(),
            &QueueRetentionPolicy::default(),
        )
        .unwrap();

        assert!(try_is_refunded_eea_excluded_by_refs(&orders_path, &[sid_eea]).unwrap());
        assert!(try_is_refunded_prepaid_cap_by_refs(&orders_path, &[sid_cap]).unwrap());

        // Verify direct slice bounding enforces the dedicated 1,024 tombstone cap independently.
        let mut entries: Vec<(AwaitingEntryTier, &[u8])> = Vec::new();
        for _ in 0..1_030 {
            entries.push((AwaitingEntryTier::RefundTombstone, b"tombstone"));
        }
        for _ in 0..1_200 {
            entries.push((AwaitingEntryTier::Secretless, b"secretless"));
        }
        for _ in 0..100 {
            entries.push((AwaitingEntryTier::Ephemeral, b"ephemeral"));
        }
        let (bounded, trimmed) = bounded_awaiting_slices(&entries, 1_024, 1_024);
        assert!(trimmed);
        assert_eq!(
            bounded.iter().filter(|&&b| b == b"tombstone").count(),
            1_024
        );
        assert_eq!(
            bounded.iter().filter(|&&b| b == b"secretless").count(),
            1_024
        );
        assert_eq!(bounded.iter().filter(|&&b| b == b"ephemeral").count(), 0);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn finalize_admin_secret_claim_updates_access_key_and_bucket_from_cold_dr_recovery() {
        let dir =
            std::env::temp_dir().join(format!("s3nomi_cold_dr_finalize_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let orders_path = dir.join("orders.jsonl").to_string_lossy().into_owned();
        let results_path = format!("{orders_path}.results.jsonl");
        let sid = "cs_live_cold_dr_replace_1234";

        write_mode_0600_atomic(
            &results_path,
            format!(
                "{}\n",
                serde_json::json!({
                    "event_id": pr1_evt(&orders_path, "evt_cold_dr_1"),
                    "session_id": pr1_sid(&orders_path, sid),
                    "order_type": "subscription",
                    "tenant_id": "cus_cold_dr_1",
                    "access_key": "AKIAOLDSTALE12345678",
                    "bucket": "sn-oldstalebucket0",
                    "secret_key_burned": true,
                    "secret_key_claimed": false,
                    "provisioned_at": current_unix_secs()
                })
            )
            .as_bytes(),
        )
        .unwrap();

        assert!(
            finalize_admin_secret_claim(
                &orders_path,
                sid,
                Some("AKIANEWMINTED1234567"),
                Some("sn-newmintedbucket"),
            )
            .unwrap()
        );
        let raw = std::fs::read_to_string(&results_path).unwrap();
        let parsed: serde_json::Value = serde_json::from_str(raw.trim()).unwrap();
        assert_eq!(parsed["access_key"], "AKIANEWMINTED1234567");
        assert_eq!(parsed["bucket"], "sn-newmintedbucket");
        assert_eq!(parsed["secret_key_claimed"], true);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
