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
            results_full_metadata_retention_secs: UNCLAIMED_SECRET_RECOVERY_WINDOW_SECS,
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
    full_burned_count: usize,
    tombstone_count: usize,
    has_duplicate_keys: bool,
}

impl ResultsCacheState {
    fn invalidate(&mut self) {
        *self = Self::default();
    }

    fn resolve_session(
        &self,
        sid: &str,
        ttl_secs: u64,
        now_secs: u64,
        allow_admin_recovery: bool,
    ) -> Option<ProvisionedOrderMetadata> {
        let entry = self.by_session_id.get(sid)?;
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
            && now_secs.saturating_sub(entry.latest_prov_at)
                <= UNCLAIMED_SECRET_RECOVERY_WINDOW_SECS;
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
            ..entry.base_meta.clone()
        })
    }

    fn needs_compaction(&self, now_secs: u64, policy: &QueueRetentionPolicy) -> bool {
        self.full_burned_count > policy.max_full_results_records
            || self.tombstone_count > policy.max_results_tombstones
            || self.earliest_full_burned_prov_at.is_some_and(|ts| {
                now_secs.saturating_sub(ts) > policy.results_full_metadata_retention_secs
            })
    }
}

static ACTIVE_QUEUES: OnceLock<Mutex<HashMap<PathBuf, Weak<mpsc::Sender<Job>>>>> = OnceLock::new();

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

fn line_may_match_sid(clean: &[u8], sid: &str) -> bool {
    contains_bytes(clean, sid.as_bytes()) || clean.contains(&b'\\')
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
        opts.custom_flags(libc::O_NOFOLLOW);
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
        opts.custom_flags(libc::O_NOFOLLOW);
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
        format!("{base_name}.awaiting.jsonl.tmp."),
        format!("{base_name}.processed.tmp."),
        format!("{base_name}.failed.tmp."),
        format!("{base_name}.failed.1.tmp."),
        format!("{base_name}.archive.jsonl.tmp."),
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
        if let Some(id) = evt {
            seen.insert_with_pinned(id, pinned_events);
        }
        if let Some(s) = sid {
            seen_sessions.insert_with_pinned(s, pinned_sessions);
        }
        if let Some(i) = inv {
            seen_invoices.insert_with_pinned(i, pinned_invoices);
        }
        if let Some(r) = rev {
            seen_revocations.insert_with_pinned(r, pinned_revocations);
        }
    } else if !trimmed.starts_with('{') {
        seen.insert_with_pinned(trimmed.to_owned(), pinned_events);
    }
}

fn redact_secret_fields_in_order_line(raw_line: &[u8]) -> Zeroizing<Vec<u8>> {
    let Ok(line_str) = std::str::from_utf8(raw_line) else {
        return Zeroizing::new(Vec::new());
    };
    if !contains_bytes(raw_line, b"secret") && !raw_line.contains(&b'\\') {
        return Zeroizing::new(line_str.trim().as_bytes().to_vec());
    }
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
}

impl CompletedMarkers {
    fn is_order_completed(
        &self,
        evt: Option<&str>,
        sid: Option<&str>,
        inv: Option<&str>,
        rev: Option<&str>,
    ) -> bool {
        evt.is_some_and(|e| self.events.contains(e))
            || sid.is_some_and(|s| self.sessions.contains(s))
            || inv.is_some_and(|i| self.invoices.contains(i))
            || rev.is_some_and(|r| self.revocations.contains(r))
    }
}

fn load_completed_markers_from_aux_files(orders_path: &str) -> CompletedMarkers {
    let mut done = CompletedMarkers::default();
    for candidate in [
        format!("{orders_path}.results.jsonl"),
        format!("{orders_path}.failed"),
        format!("{orders_path}.failed.1"),
        format!("{orders_path}.processed"),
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
                    if let Some(e) = evt {
                        done.events.insert(e);
                    }
                    if let Some(si) = sid {
                        done.sessions.insert(si);
                    }
                    if let Some(iv) = inv {
                        done.invoices.insert(iv);
                    }
                    if let Some(rv) = rev {
                        done.revocations.insert(rv);
                    }
                }
            } else if !trimmed.is_empty() {
                done.events.insert(trimmed.to_owned());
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
            .as_ref()
            .map(|s| format!("s:{s}"))
            .or_else(|| inv.as_ref().map(|i| format!("i:{i}")))
            .or_else(|| rev.as_ref().map(|r| format!("r:{r}")))
            .or_else(|| evt.as_ref().map(|e| format!("e:{e}")));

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
            let keep_tail_start = unique_rev.len().saturating_sub(policy.keep_processed_lines);
            let mut out = Vec::new();
            for (idx, id) in unique_rev.iter().enumerate() {
                if idx >= keep_tail_start || active_orders.events.contains(id) {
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
                    evt.as_deref(),
                    sid.as_deref(),
                    inv.as_deref(),
                    rev.as_deref(),
                );
                let dk = sid
                    .map(|x| format!("s:{x}"))
                    .or_else(|| rev.map(|x| format!("r:{x}")))
                    .or_else(|| evt.map(|x| format!("e:{x}")));
                let idx = parsed.len();
                if let Some(ref k) = dk {
                    last_idx_by_key.insert(k.clone(), idx);
                }
                parsed.push(FailEntry {
                    raw_redacted: redact_secret_fields_in_order_line(clean),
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
    let lines = split_nonempty_byte_lines(&raw);
    let enforce_age_ttl = lines.len() > policy.max_awaiting_entries;
    let mut dirty = !raw.ends_with(b"\n");

    struct AwaitRec<'a> {
        sid: String,
        raw_clean: &'a [u8],
    }
    let mut entries: Vec<AwaitRec<'_>> = Vec::with_capacity(lines.len());
    let mut latest_by_sid: HashMap<String, usize> = HashMap::new();

    for line_bytes in lines {
        let clean = trim_nul_and_ascii_ws_bytes(line_bytes);
        if clean.len() != line_bytes.len() {
            dirty = true;
        }
        let Some((sid, updated_at)) = (!clean.is_empty() && !clean.contains(&0))
            .then(|| std::str::from_utf8(clean).ok())
            .flatten()
            .and_then(|s| serde_json::from_str::<serde_json::Value>(s).ok())
            .and_then(|mut v| {
                let sid_opt = v["session_id"]
                    .as_str()
                    .map(str::trim)
                    .filter(|x| is_valid_checkout_session_id(x))
                    .map(ToOwned::to_owned);
                let ts = v["updated_at"].as_u64().unwrap_or(0);
                zeroize_json_value(&mut v);
                sid_opt.map(|sid| (sid, ts))
            })
        else {
            dirty = true;
            continue;
        };

        let is_settled = done.sessions.contains(&sid)
            || prior_done.is_some_and(|m| m.sessions.contains(&sid))
            || settled_or_active.is_some_and(|m| m.sessions.contains(&sid));
        let is_expired_age = enforce_age_ttl
            && updated_at > 0
            && now_secs.saturating_sub(updated_at) > policy.awaiting_retention_secs;
        if is_settled || is_expired_age {
            dirty = true;
            // Remove any earlier occurrence for this settled/expired `sid` too!
            if let Some(prev_idx) = latest_by_sid.remove(&sid) {
                entries[prev_idx].sid.clear();
            }
            continue;
        }

        let idx = entries.len();
        if let Some(prev_idx) = latest_by_sid.insert(sid.clone(), idx) {
            entries[prev_idx].sid.clear();
            dirty = true;
        }
        entries.push(AwaitRec {
            sid,
            raw_clean: clean,
        });
    }

    let kept: Vec<&[u8]> = entries
        .iter()
        .filter(|e| !e.sid.is_empty())
        .map(|e| e.raw_clean)
        .collect();
    let cap_start = kept.len().saturating_sub(policy.max_awaiting_entries);
    if cap_start > 0 {
        dirty = true;
    }
    if !dirty {
        return Ok(false);
    }

    let mut out = Zeroizing::new(Vec::new());
    for &slice in &kept[cap_start..] {
        out.extend_from_slice(slice);
        out.push(b'\n');
    }
    write_mode_0600_atomic(&awaiting_path, &out)?;
    Ok(true)
}

struct CompactedOrdersOutcome {
    reopened_file: Option<(std::fs::File, u64)>,
    pending_pins: CompletedMarkers,
}

fn open_orders_append_file(
    orders_path: &str,
    existed_before: bool,
) -> Result<(std::fs::File, u64), String> {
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
    let len = f
        .metadata()
        .map_err(|e| format!("cannot read metadata for {orders_path}: {e}"))?
        .len();
    Ok((f, len))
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
                            let red = redact_secret_fields_in_order_line(&entry.clean_bytes);
                            if !red.is_empty() {
                                archive_buf.extend_from_slice(&red);
                                archive_buf.push(b'\n');
                            }
                        } else {
                            if !entry.completed {
                                if let Some(ref e) = entry.evt {
                                    pending_pins.events.insert(e.clone());
                                }
                                if let Some(ref s) = entry.sid {
                                    pending_pins.sessions.insert(s.clone());
                                }
                                if let Some(ref i) = entry.inv {
                                    pending_pins.invoices.insert(i.clone());
                                }
                                if let Some(ref r) = entry.rev {
                                    pending_pins.revocations.insert(r.clone());
                                }
                            }
                            if let Some(e) = entry.evt {
                                active_markers.events.insert(e);
                            }
                            if let Some(s) = entry.sid {
                                active_markers.sessions.insert(s);
                            }
                            if let Some(i) = entry.inv {
                                active_markers.invoices.insert(i);
                            }
                            if let Some(r) = entry.rev {
                                active_markers.revocations.insert(r);
                            }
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
                            if let Some(ref e) = entry.evt {
                                pending_pins.events.insert(e.clone());
                            }
                            if let Some(ref s) = entry.sid {
                                pending_pins.sessions.insert(s.clone());
                            }
                            if let Some(ref i) = entry.inv {
                                pending_pins.invoices.insert(i.clone());
                            }
                            if let Some(ref r) = entry.rev {
                                pending_pins.revocations.insert(r.clone());
                            }
                        }
                        if let Some(e) = entry.evt {
                            active_markers.events.insert(e);
                        }
                        if let Some(s) = entry.sid {
                            active_markers.sessions.insert(s);
                        }
                        if let Some(i) = entry.inv {
                            active_markers.invoices.insert(i);
                        }
                        if let Some(r) = entry.rev {
                            active_markers.revocations.insert(r);
                        }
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
            let (f, len) =
                open_orders_append_file(orders_path, true).map_err(std::io::Error::other)?;
            Some((f, len))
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

    /// Opens or reuses the single writer task for `path` with explicit retention & compaction bounds.
    pub async fn spawn_with_policy(
        path: &str,
        policy: QueueRetentionPolicy,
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

            let mut seen = BoundedDedupSet::new(policy.max_seen_ids);
            let mut seen_sessions = BoundedDedupSet::new(policy.max_seen_ids);
            let mut seen_invoices = BoundedDedupSet::new(policy.max_seen_ids);
            let mut seen_revocations = BoundedDedupSet::new(policy.max_seen_ids);

            // Hydrate auxiliary files first, then active `orders.jsonl` last so active/recent orders
            // sit at the newest end of the bounded FIFO ring (with pending orders pinned).
            for candidate in [
                format!("{path_for_open}.archive.1.jsonl"),
                format!("{path_for_open}.archive.jsonl"),
                format!("{path_for_open}.processed"),
                results_candidate,
                format!("{path_for_open}.failed.1"),
                format!("{path_for_open}.failed"),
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

            let (f, len) = open_orders_append_file(&path_for_open, existed_before)?;
            Ok((
                f,
                len,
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
        tokio::spawn(async move {
            let mut last_synced_len: u64 = initial_len;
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
                        let already_seen = seen.contains(&event_id)
                            || session_id
                                .as_deref()
                                .is_some_and(|sid| seen_sessions.contains(sid))
                            || invoice_id
                                .as_deref()
                                .is_some_and(|inv| seen_invoices.contains(inv))
                            || revocation_id
                                .as_deref()
                                .is_some_and(|rev| seen_revocations.contains(rev));
                        let mut should_check_compact = false;
                        let result = if already_seen {
                            Ok(())
                        } else {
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
                                        pending_pins.events.insert(event_id.clone());
                                        seen.insert_with_pinned(
                                            event_id,
                                            Some(&pending_pins.events),
                                        );
                                        if let Some(sid) = session_id {
                                            pending_pins.sessions.insert(sid.clone());
                                            seen_sessions.insert_with_pinned(
                                                sid,
                                                Some(&pending_pins.sessions),
                                            );
                                        }
                                        if let Some(inv) = invoice_id {
                                            pending_pins.invoices.insert(inv.clone());
                                            seen_invoices.insert_with_pinned(
                                                inv,
                                                Some(&pending_pins.invoices),
                                            );
                                        }
                                        if let Some(rev) = revocation_id {
                                            pending_pins.revocations.insert(rev.clone());
                                            seen_revocations.insert_with_pinned(
                                                rev,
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
                                if let Some((new_f, new_len)) = outcome.reopened_file {
                                    file = tokio::fs::File::from_std(new_f);
                                    last_synced_len = new_len;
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
                                if let Some((new_f, new_len)) = outcome.reopened_file {
                                    file = tokio::fs::File::from_std(new_f);
                                    last_synced_len = new_len;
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

fn matches_session_id(val: &serde_json::Value, sid: &str) -> bool {
    val["session_id"].as_str().map(str::trim) == Some(sid)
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
    pub monthly_quota_bytes: i64,
    pub yearly_quota_bytes: i64,
    pub secret_claimable: bool,
    pub secret_key_burned: bool,
    pub secret_key_claimed: bool,
    pub revoked: bool,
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
}

/// Unified non-destructive order status lookup result shared by `GET /api/order-status` and `GET /welcome`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OrderStatusResolution {
    MissingSessionId,
    InvalidSessionId,
    Provisioned(Box<ProvisionedOrderMetadata>),
    Failed,
    Pending,
    AwaitingAsyncPayment,
    RateLimited { retry_after_secs: u64 },
    TemporaryError,
    NotFound,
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
    let raw_bucket = disk_val["bucket"].as_str().map(str::trim).unwrap_or("");
    // Defense-in-depth (`5.16`): `s3nomi`'s `admin_onboard_handler` (`is_topup`) currently omits `"bucket"`,
    // causing `s3nomi-onboard` to fall back to `sanitize_default_bucket_name(&access_key)` (`"akia..."`).
    // Suppress that synthetic pseudo-bucket so `/api/order-status` never reports an access key as a bucket name.
    let bucket = if order_type.eq_ignore_ascii_case("topup")
        && !access_key.is_empty()
        && raw_bucket.eq_ignore_ascii_case(&access_key)
    {
        String::new()
    } else {
        raw_bucket.to_string()
    };

    ProvisionedOrderMetadata {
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
        quota_gb: parse_json_quota_gb(&disk_val["quota_gb"], default_q),
        monthly_quota_bytes: disk_val["monthly_quota_bytes"].as_i64().unwrap_or(0),
        yearly_quota_bytes: disk_val["yearly_quota_bytes"].as_i64().unwrap_or(0),
        secret_claimable,
        secret_key_burned,
        secret_key_claimed,
        revoked: disk_val
            .get("revoked")
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(false),
    }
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
        cache.full_burned_count += 1;
        let is_sub = disk_val["order_type"]
            .as_str()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("subscription")
            .eq_ignore_ascii_case("subscription");
        if claimed || revoked || !is_sub {
            cache.earliest_full_burned_prov_at = Some(
                cache
                    .earliest_full_burned_prov_at
                    .map_or(prov_at, |prev| prev.min(prov_at)),
            );
        }
    }

    let Some(sid) = disk_val["session_id"]
        .as_str()
        .map(str::trim)
        .filter(|s| is_valid_checkout_session_id(s))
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
    next_cache.fingerprint = Some((raw.len(), fnv1a64(raw)));
    Some(next_cache)
}

enum OutLine<'a> {
    Borrowed(&'a [u8]),
    Owned(Zeroizing<String>),
}

/// Returns `true` when `clean` is guaranteed to be a clean, already-burned, `provisioned_at`-stamped
/// JSON line that cannot match `sid`, allowing mutating passes to copy `clean` verbatim without
/// `serde_json::from_str` or `serde_json::to_string`.
fn can_bypass_json_parse_on_clean_burned_line(
    clean: &[u8],
    raw_line: &[u8],
    sid_opt: Option<&str>,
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
    if sid_opt.is_some_and(|sid| contains_bytes(clean, sid.as_bytes())) {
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

/// Fallible non-destructive inspection of `<orders_path>.results.jsonl` for `session_id`:
/// - Returns `Ok(None)` when `results.jsonl` does not exist (`ErrorKind::NotFound`) or lacks `session_id`,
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
    let results_path = format!("{orders_path}.results.jsonl");
    match std::fs::symlink_metadata(&results_path) {
        Ok(m) if m.file_type().is_symlink() => {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("refusing to read symlink at {results_path}"),
            ));
        }
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    }

    let policy = policy_for_path(orders_path);
    enum SharedProbe {
        Hit(Option<ProvisionedOrderMetadata>),
        CacheBuild(ResultsCacheState),
        NeedsExclusiveWrite,
    }

    let probe = with_results_shared_lock(orders_path, |cache| {
        let meta = match std::fs::symlink_metadata(&results_path) {
            Ok(m) if m.file_type().is_symlink() => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!("refusing to read symlink at {results_path}"),
                ));
            }
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Ok(SharedProbe::Hit(None));
            }
            Err(e) => return Err(e),
        };
        if is_orphan_tmp_sweep_due(orders_path, now_secs) {
            return Ok(SharedProbe::NeedsExclusiveWrite);
        }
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
            if !expired_due && !cache.needs_compaction(now_secs, &policy) {
                return Ok(SharedProbe::Hit(cache.resolve_session(
                    sid,
                    ttl_secs,
                    now_secs,
                    allow_admin_recovery,
                )));
            }
            return Ok(SharedProbe::NeedsExclusiveWrite);
        }

        match try_index_clean_results_without_rewrite(
            orders_path,
            &raw,
            fallback_mtime,
            ttl_secs,
            now_secs,
            &policy,
            cache,
        ) {
            Some(new_cache) => Ok(SharedProbe::CacheBuild(new_cache)),
            None => Ok(SharedProbe::NeedsExclusiveWrite),
        }
    })?;

    match probe {
        SharedProbe::Hit(res) => return Ok(res),
        SharedProbe::CacheBuild(built) => {
            let resolved = built.resolve_session(sid, ttl_secs, now_secs, allow_admin_recovery);
            let state_arc = results_state_for_path(orders_path);
            if let Ok(mut wg) = state_arc.try_write() {
                *wg = built;
            }
            return Ok(resolved);
        }
        SharedProbe::NeedsExclusiveWrite => {}
    }

    with_results_file_lock(orders_path, |cache| {
        let meta = match std::fs::symlink_metadata(&results_path) {
            Ok(m) if m.file_type().is_symlink() => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!("refusing to read symlink at {results_path}"),
                ));
            }
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                cache.invalidate();
                return Ok(None);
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
            return Ok(None);
        }
        let lacked_trailing_nl = !raw.ends_with(b"\n");
        let raw_lines = split_nonempty_byte_lines(&raw);
        if raw_lines.is_empty() {
            if lacked_trailing_nl {
                write_mode_0600_atomic(&results_path, b"")?;
            }
            cache.fingerprint = Some((0, fnv1a64(b"")));
            return Ok(None);
        }

        let is_cache_verified = cache.fingerprint == Some((raw.len(), fnv1a64(&raw)));
        let mut dirty = lacked_trailing_nl;
        let mut out_lines: Vec<OutLine<'_>> = Vec::with_capacity(raw_lines.len());

        for (idx, &line) in raw_lines.iter().enumerate() {
            let clean = trim_nul_and_ascii_ws_bytes(line);
            if can_bypass_json_parse_on_clean_burned_line(clean, line, Some(sid), is_cache_verified)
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
                    "dropping corrupt/truncated record in {results_path} (line {}, {} bytes)",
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
            write_mode_0600_atomic(&results_path, &buf)?;
            buf
        } else {
            raw
        };

        *cache = build_cache_from_clean_bytes(orders_path, &final_bytes, fallback_mtime);
        if cache.needs_compaction(now_secs, &policy) {
            let mut active_orders = CompletedMarkers::default();
            if let Ok(ord_raw) = read_non_symlink_bytes_zeroizing(orders_path) {
                for l in split_nonempty_byte_lines(&ord_raw) {
                    if let Ok(s) = std::str::from_utf8(trim_nul_and_ascii_ws_bytes(l))
                        && let Ok(mut v) = serde_json::from_str::<serde_json::Value>(s)
                    {
                        let (evt, si, iv, rv) = extract_ids_from_json_val(&v);
                        zeroize_json_value(&mut v);
                        if let Some(e) = evt {
                            active_orders.events.insert(e);
                        }
                        if let Some(x) = si {
                            active_orders.sessions.insert(x);
                        }
                        if let Some(x) = iv {
                            active_orders.invoices.insert(x);
                        }
                        if let Some(x) = rv {
                            active_orders.revocations.insert(x);
                        }
                    }
                }
            }
            compact_results_jsonl_locked(
                orders_path,
                &active_orders,
                ttl_secs,
                now_secs,
                &policy,
                cache,
            )?;
        }

        Ok(cache.resolve_session(sid, ttl_secs, now_secs, allow_admin_recovery))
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
            tracing::error!(
                "failed to inspect provisioned results for {}: {e}",
                session_id.trim()
            );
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

/// Atomically claims a provisioned subscription's `secret_key` in `<orders_path>.results.jsonl`
/// across **all** lines matching `session_id`, copying unmodified non-matching lines verbatim without
/// full-file JSON re-serialization.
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
    let results_path = format!("{orders_path}.results.jsonl");
    match std::fs::symlink_metadata(&results_path) {
        Ok(m) if m.file_type().is_symlink() => {
            return SecretClaimAttempt::StorageError(format!(
                "refusing to read symlink at {results_path}"
            ));
        }
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return SecretClaimAttempt::NotFound;
        }
        Err(e) => {
            return SecretClaimAttempt::StorageError(format!("cannot stat {results_path}: {e}"));
        }
    }

    match with_results_file_lock(orders_path, |cache| {
        let meta = match std::fs::symlink_metadata(&results_path) {
            Ok(m) if m.file_type().is_symlink() => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!("refusing to read symlink at {results_path}"),
                ));
            }
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                cache.invalidate();
                return Ok(SecretClaimAttempt::NotFound);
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
            return Ok(SecretClaimAttempt::NotFound);
        }
        let lacked_trailing_nl = !raw.ends_with(b"\n");
        let raw_lines = split_nonempty_byte_lines(&raw);
        if raw_lines.is_empty() {
            if lacked_trailing_nl {
                write_mode_0600_atomic(&results_path, b"")?;
            }
            cache.fingerprint = Some((0, fnv1a64(b"")));
            return Ok(SecretClaimAttempt::NotFound);
        }

        let is_cache_verified = cache.fingerprint == Some((raw.len(), fnv1a64(&raw)));
        let mut matched_indices: Vec<usize> = Vec::new();
        let mut any_claimed = false;
        let mut any_revoked = false;
        let mut active_lease = false;
        let mut claimed_secret: Option<Zeroizing<String>> = None;

        // Pre-scan ONLY lines whose raw bytes can match `sid` (`O(matches)` instead of `O(N)` JSON parses!).
        for (idx, &line) in raw_lines.iter().enumerate() {
            let clean = trim_nul_and_ascii_ws_bytes(line);
            if clean.is_empty() || clean.contains(&0) || !line_may_match_sid(clean, sid) {
                continue;
            }
            if let Ok(line_str) = std::str::from_utf8(clean)
                && let Some(mut val) = parse_results_json_line(orders_path, line_str)
            {
                if matches_session_id(&val, sid) {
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

        if any_claimed || any_revoked || active_lease {
            claimed_secret = None;
        }

        let Some(&target_idx) = matched_indices.last() else {
            drop(raw_lines);
            drop(raw);
            let _ = repair_results_jsonl_locked(orders_path, &results_path, cache)?;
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
                    Some(sid),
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
                    "dropping corrupt/truncated record in {results_path} (line {}, {} bytes)",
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
                        let metadata = extract_metadata_from_disk_val(&disk_val, false, true, true);
                        out_attempt = Some(SecretClaimAttempt::Claimed(ClaimedCredentials {
                            metadata,
                            secret_key: sk,
                        }));
                    }
                } else if idx == target_idx {
                    if any_revoked {
                        if has_secret && let Some(obj) = disk_val.as_object_mut() {
                            scrub_secret_field_in_obj(obj, true);
                            line_mod = true;
                            dirty = true;
                        }
                        let metadata = extract_metadata_from_disk_val(&disk_val, false, true, true);
                        out_attempt = Some(SecretClaimAttempt::Expired(metadata));
                    } else if !is_subscription || any_claimed {
                        if has_secret && let Some(obj) = disk_val.as_object_mut() {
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
                } else if (any_claimed || any_revoked) && has_secret {
                    if let Some(obj) = disk_val.as_object_mut() {
                        scrub_secret_field_in_obj(obj, true);
                    }
                    line_mod = true;
                    dirty = true;
                } else if !any_claimed && !active_lease && allow_admin_recovery && is_subscription {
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
            write_mode_0600_atomic(&results_path, &out_bytes)?;
            if is_cache_verified && !non_target_mutated {
                cache.by_session_id.remove(sid);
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
        } else if !is_cache_verified {
            *cache = build_cache_from_clean_bytes(orders_path, &raw, fallback_mtime);
        }
        Ok(out_attempt.unwrap_or(SecretClaimAttempt::NotFound))
    }) {
        Ok(res) => res,
        Err(e) => {
            tracing::error!("failed to claim provisioned secret for {sid}: {e}");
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

/// Marks an admin-recovered subscription secret as permanently claimed (`secret_key_claimed: true`)
/// across all matching records in `<orders_path>.results.jsonl` (copying non-matching lines verbatim).
/// Returns `Ok(false)` if another caller already finalized the claim (still persisting any pending
/// duplicate-line secret scrubs!).
pub fn finalize_admin_secret_claim(orders_path: &str, session_id: &str) -> std::io::Result<bool> {
    let sid = session_id.trim();
    if !is_valid_checkout_session_id(sid) {
        return Ok(false);
    }
    let results_path = format!("{orders_path}.results.jsonl");
    with_results_file_lock(orders_path, |cache| {
        let fallback_mtime = std::fs::symlink_metadata(&results_path)
            .ok()
            .and_then(|m| m.modified().ok())
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|d| d.as_secs())
            .unwrap_or_else(current_unix_secs);
        let raw = read_non_symlink_bytes_zeroizing(&results_path)?;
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
                && !line_may_match_sid(clean, sid)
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
                    "dropping corrupt/truncated record in {results_path} (line {}, {} bytes)",
                    idx + 1,
                    line.len()
                );
                dirty = true;
                continue;
            };
            if matches_session_id(&disk_val, sid) {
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
            write_mode_0600_atomic(&results_path, &out_bytes)?;
            *cache = build_cache_from_clean_bytes(orders_path, &out_bytes, fallback_mtime);
        }
        Ok(matched_any && !already_claimed)
    })
}

/// Releases an in-flight `secret_key_claiming_at` lease after a failed admin-recovery attempt
/// (optionally marking `secret_key_claimed: true` on permanent deactivation/rejection).
pub fn abort_admin_secret_claim(orders_path: &str, session_id: &str, mark_unrecoverable: bool) {
    let sid = session_id.trim();
    if !is_valid_checkout_session_id(sid) {
        return;
    }
    let results_path = format!("{orders_path}.results.jsonl");
    if let Err(e) = with_results_file_lock(orders_path, |cache| {
        let fallback_mtime = std::fs::symlink_metadata(&results_path)
            .ok()
            .and_then(|m| m.modified().ok())
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|d| d.as_secs())
            .unwrap_or_else(current_unix_secs);
        let raw = read_non_symlink_bytes_zeroizing(&results_path)?;
        let raw_lines = split_nonempty_byte_lines(&raw);
        let mut dirty = !raw.is_empty() && !raw.ends_with(b"\n");
        let mut out_lines: Vec<OutLine<'_>> = Vec::with_capacity(raw_lines.len());

        for (idx, line) in raw_lines.into_iter().enumerate() {
            let clean = trim_nul_and_ascii_ws_bytes(line);
            if clean.len() == line.len()
                && !clean.is_empty()
                && !clean.contains(&0)
                && !line_may_match_sid(clean, sid)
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
                    "dropping corrupt/truncated record in {results_path} (line {}, {} bytes)",
                    idx + 1,
                    line.len()
                );
                dirty = true;
                continue;
            };
            if matches_session_id(&disk_val, sid)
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
            write_mode_0600_atomic(&results_path, &out_bytes)?;
            *cache = build_cache_from_clean_bytes(orders_path, &out_bytes, fallback_mtime);
        }
        Ok(())
    }) {
        tracing::error!("failed to release in-flight secret claim lease for {sid}: {e}");
    }
}

/// Immediately burns and marks `"revoked": true` across all provisioned records in
/// `<orders_path>.results.jsonl` matching a deactivated tenant (`customer_id`), `access_key_id`,
/// or `target_session_id` (and transitions any matching `"awaiting_payment"` session in
/// `<orders_path>.awaiting.jsonl` to `"failed"`).
///
/// Ensures that disputed, refunded, or canceled subscriptions can never have their unclaimed
/// `AWS_SECRET_ACCESS_KEY` revealed via `POST /welcome/claim-secret` or `NeedsAdminRecovery`
/// even before `s3nomi-onboard` polls `orders.jsonl`.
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

    let results_path = format!("{orders_path}.results.jsonl");
    match std::fs::symlink_metadata(&results_path) {
        Ok(m) if m.file_type().is_symlink() => {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("refusing to write symlink at {results_path}"),
            ));
        }
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(0),
        Err(e) => return Err(e),
    }

    with_results_file_lock(orders_path, |cache| {
        let meta = match std::fs::symlink_metadata(&results_path) {
            Ok(m) if m.file_type().is_symlink() => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!("refusing to write symlink at {results_path}"),
                ));
            }
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                cache.invalidate();
                return Ok(0);
            }
            Err(e) => return Err(e),
        };
        let fallback_mtime = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|d| d.as_secs())
            .unwrap_or_else(current_unix_secs);

        let raw = read_non_symlink_bytes_zeroizing(&results_path)?;
        if raw.is_empty() {
            cache.fingerprint = Some((0, fnv1a64(b"")));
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
                || tsid.is_some_and(|s| contains_bytes(clean, s.as_bytes()));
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
                    "dropping corrupt/truncated record in {results_path} (line {}, {} bytes)",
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
            let sid_matches = tsid.is_some_and(|s| matches_session_id(&disk_val, s));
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
            write_mode_0600_atomic(&results_path, &out_bytes)?;
            *cache = build_cache_from_clean_bytes(orders_path, &out_bytes, fallback_mtime);
        }
        Ok(revoked_count)
    })
}

/// Atomically scrubs any unburned plaintext `secret_key` in `<orders_path>.results.jsonl` belonging
/// to `old_access_key` (or `tenant_id` on subscription/renewal entries), marks `secret_key_claimed = true`,
/// and updates `"access_key"` to `new_access_key` without marking the account `revoked`.
///
/// Defends against two post-rotation hazards (`3.9.3`):
/// 1. Prevents any unexpired `old_secret_key` from lingering in plaintext on disk after rotation, and
/// 2. Marks `secret_key_claimed = true` so an old `/welcome?session_id=cs_...` link within the 30-day
///    `NeedsAdminRecovery` window can never invoke `recover_unclaimed_secret_from_s3nomi` (which replays
///    `existing.last_access_key` in `s3nomi`) and exfiltrate the **newly rotated** `AWS_SECRET_ACCESS_KEY`.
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
    match std::fs::symlink_metadata(&results_path) {
        Ok(m) if m.file_type().is_symlink() => {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("refusing to write symlink at {results_path}"),
            ));
        }
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(0),
        Err(e) => return Err(e),
    }

    with_results_file_lock(orders_path, |cache| {
        let meta = match std::fs::symlink_metadata(&results_path) {
            Ok(m) if m.file_type().is_symlink() => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!("refusing to write symlink at {results_path}"),
                ));
            }
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                cache.invalidate();
                return Ok(0);
            }
            Err(e) => return Err(e),
        };
        let fallback_mtime = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|d| d.as_secs())
            .unwrap_or_else(current_unix_secs);

        let raw = read_non_symlink_bytes_zeroizing(&results_path)?;
        if raw.is_empty() {
            cache.fingerprint = Some((0, fnv1a64(b"")));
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
                    "dropping corrupt/truncated record in {results_path} (line {}, {} bytes)",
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
            write_mode_0600_atomic(&results_path, &out_bytes)?;
            *cache = build_cache_from_clean_bytes(orders_path, &out_bytes, fallback_mtime);
        }
        Ok(updated_count)
    })
}

/// Legacy test/helper wrapper: atomically claims and returns the raw JSON result once.
pub fn consume_provisioned_result_with_ttl(
    orders_path: &str,
    session_id: &str,
    ttl_secs: u64,
    now_secs: u64,
) -> Option<serde_json::Value> {
    match attempt_claim_provisioned_secret_with_ttl(
        orders_path,
        session_id,
        ttl_secs,
        now_secs,
        false,
    ) {
        SecretClaimAttempt::Claimed(creds) => Some(serde_json::json!({
            "event_id": creds.metadata.event_id,
            "session_id": creds.metadata.session_id,
            "invoice_id": creds.metadata.invoice_id,
            "order_type": creds.metadata.order_type,
            "tenant_id": creds.metadata.tenant_id,
            "bucket": creds.metadata.bucket,
            "access_key": creds.metadata.access_key,
            "secret_key": creds.secret_key.as_str(),
            "secret_key_burned": false,
            "secret_key_claimed": true,
            "endpoint_url": creds.metadata.endpoint_url,
            "quota_gb": creds.metadata.quota_gb,
            "monthly_quota_bytes": creds.metadata.monthly_quota_bytes,
            "yearly_quota_bytes": creds.metadata.yearly_quota_bytes,
        })),
        SecretClaimAttempt::AlreadyClaimed(meta) | SecretClaimAttempt::Expired(meta) => {
            Some(serde_json::json!({
                "event_id": meta.event_id,
                "session_id": meta.session_id,
                "invoice_id": meta.invoice_id,
                "order_type": meta.order_type,
                "tenant_id": meta.tenant_id,
                "bucket": meta.bucket,
                "access_key": meta.access_key,
                "secret_key": serde_json::Value::Null,
                "secret_key_burned": true,
                "secret_key_claimed": meta.secret_key_claimed,
                "endpoint_url": meta.endpoint_url,
                "quota_gb": meta.quota_gb,
                "monthly_quota_bytes": meta.monthly_quota_bytes,
                "yearly_quota_bytes": meta.yearly_quota_bytes,
            }))
        }
        SecretClaimAttempt::NeedsAdminRecovery { .. }
        | SecretClaimAttempt::ClaimInProgress
        | SecretClaimAttempt::StorageError(_)
        | SecretClaimAttempt::NotFound => None,
    }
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
            "session_id": sid,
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
                || lines.iter().any(|l| line_may_match_sid(l, sid));
            if needs_rewrite {
                let mut kept: Vec<&[u8]> = Vec::with_capacity(lines.len());
                for l in &lines {
                    let clean = trim_nul_and_ascii_ws_bytes(l);
                    if clean.is_empty() || clean.contains(&0) {
                        continue;
                    }
                    let Ok(s) = std::str::from_utf8(clean) else {
                        continue;
                    };
                    if line_may_match_sid(clean, sid) {
                        let Ok(mut v) = serde_json::from_str::<serde_json::Value>(s) else {
                            continue;
                        };
                        let is_same = matches_session_id(&v, sid);
                        zeroize_json_value(&mut v);
                        if is_same {
                            continue;
                        }
                    } else {
                        let Ok(mut v) = serde_json::from_str::<serde_json::Value>(s) else {
                            continue;
                        };
                        let is_obj = v.is_object();
                        zeroize_json_value(&mut v);
                        if !is_obj {
                            continue;
                        }
                    }
                    kept.push(clean);
                }
                let max_prior = policy.max_awaiting_entries.saturating_sub(1);
                let start = kept.len().saturating_sub(max_prior);
                let mut out = Vec::with_capacity(raw.len() + encoded.len());
                for &slice in &kept[start..] {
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

/// Fallible lookup of the latest asynchronous payment state in `<orders_path>.awaiting.jsonl`
/// synchronized under shared `.results.lock` (`LOCK_SH`).
pub fn try_find_awaiting_async_order_details(
    orders_path: &str,
    session_id: &str,
) -> std::io::Result<Option<(AsyncOrderState, u64, String)>> {
    let sid = session_id.trim();
    if !is_valid_checkout_session_id(sid) {
        return Ok(None);
    }
    let awaiting_path = format!("{orders_path}.awaiting.jsonl");
    match std::fs::symlink_metadata(&awaiting_path) {
        Ok(m) if m.file_type().is_symlink() => {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("refusing to read symlink at {awaiting_path}"),
            ));
        }
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    }

    with_results_shared_lock(orders_path, |_| {
        let raw = match read_non_symlink_bytes_zeroizing(&awaiting_path) {
            Ok(b) => b,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e),
        };
        for line in split_nonempty_byte_lines(&raw).into_iter().rev() {
            let clean = trim_nul_and_ascii_ws_bytes(line);
            if clean.is_empty() || clean.contains(&0) || !line_may_match_sid(clean, sid) {
                continue;
            }
            let Ok(line_str) = std::str::from_utf8(clean) else {
                continue;
            };
            let Ok(mut val) = serde_json::from_str::<serde_json::Value>(line_str) else {
                continue;
            };
            let matched = matches_session_id(&val, sid);
            let st = val["status"]
                .as_str()
                .map(str::trim)
                .unwrap_or("")
                .to_owned();
            let ot = val["order_type"]
                .as_str()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("subscription")
                .to_owned();
            let ts = val["updated_at"].as_u64().unwrap_or(0);
            zeroize_json_value(&mut val);
            if matched {
                return Ok(match st.as_str() {
                    "failed" => Some((AsyncOrderState::PaymentFailed, ts, ot)),
                    "awaiting_payment" => Some((AsyncOrderState::AwaitingPayment, ts, ot)),
                    _ => None,
                });
            }
        }
        Ok(None)
    })
}

/// Looks up the latest asynchronous payment state in `<orders_path>.awaiting.jsonl` for `session_id`.
pub fn find_awaiting_async_order(orders_path: &str, session_id: &str) -> Option<AsyncOrderState> {
    match try_find_awaiting_async_order_details(orders_path, session_id) {
        Ok(opt) => opt.map(|(st, _, _)| st),
        Err(e) => {
            tracing::error!(
                "failed to read awaiting async order state for {}: {e}",
                session_id.trim()
            );
            None
        }
    }
}

/// Resolves the current non-destructive status of `session_id` without blocking Tokio async worker
/// threads on `std::fs`, `flock`, or `sync_data`, gating concurrent blocking probes behind a bounded
/// per-queue `Semaphore`, propagating local storage/lock/symlink errors as `TemporaryError` (`503`)
/// instead of trapping customers in infinite `"pending"`, and falling back to Stripe's Checkout Session
/// API only when `lookup_guard` permits the request.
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
        Absent,
    }

    let orders_path = stripe_cfg.orders_path.clone();
    let orders_path_for_probe = orders_path.clone();
    let sid_owned = sid.to_owned();
    let now_secs = current_unix_secs();
    let local_probe = match run_queue_blocking_io(&orders_path, move || {
        if let Some(meta) = try_peek_provisioned_result_with_ttl(
            &orders_path_for_probe,
            &sid_owned,
            resolve_secret_key_ttl_secs(),
            now_secs,
            allow_admin_recovery,
        )? {
            if meta.revoked {
                return Ok(LocalProbe::Resolved(OrderStatusResolution::Failed));
            }
            return Ok(LocalProbe::Resolved(OrderStatusResolution::Provisioned(
                Box::new(meta),
            )));
        }
        // Check `.failed` BEFORE `orders.jsonl` since `orders.jsonl` is append-only!
        if try_find_failed_order(&orders_path_for_probe, &sid_owned)?.is_some() {
            return Ok(LocalProbe::Resolved(OrderStatusResolution::Failed));
        }
        if try_find_pending_order(&orders_path_for_probe, &sid_owned)?.is_some() {
            return Ok(LocalProbe::Resolved(OrderStatusResolution::Pending));
        }
        match try_find_awaiting_async_order_details(&orders_path_for_probe, &sid_owned)? {
            Some((AsyncOrderState::PaymentFailed, _, _)) => {
                Ok(LocalProbe::Resolved(OrderStatusResolution::Failed))
            }
            Some((AsyncOrderState::AwaitingPayment, updated_at, order_type)) => {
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
            tracing::error!("local order status probe failed for {sid}: {e}");
            return OrderStatusResolution::TemporaryError;
        }
    };

    let stale_awaiting_order_type = match local_probe {
        LocalProbe::Resolved(resolved) => return resolved,
        LocalProbe::StaleAwaitingAsync { order_type } => Some(order_type),
        LocalProbe::Absent => None,
    };
    let had_stale_awaiting = stale_awaiting_order_type.is_some();

    if stripe_cfg.secret_key.is_none()
        || !stripe::is_valid_stripe_checkout_session_id(stripe_cfg, sid)
    {
        return if had_stale_awaiting {
            OrderStatusResolution::AwaitingAsyncPayment
        } else {
            OrderStatusResolution::NotFound
        };
    }

    match lookup_guard.check_before_stripe_lookup(sid, client_rate_key) {
        StripeLookupGate::CachedNotFound => {
            return if had_stale_awaiting {
                OrderStatusResolution::AwaitingAsyncPayment
            } else {
                OrderStatusResolution::NotFound
            };
        }
        StripeLookupGate::RateLimited { retry_after_secs } => {
            return if had_stale_awaiting {
                OrderStatusResolution::AwaitingAsyncPayment
            } else {
                OrderStatusResolution::RateLimited { retry_after_secs }
            };
        }
        StripeLookupGate::Allow { .. } => {}
    }

    match stripe::fetch_checkout_session_status(stripe_cfg, sid).await {
        Ok(CheckoutSessionLookup::Paid(s)) => {
            let evt_id = format!("evt_sync_{sid}");
            let record = match stripe::normalize_checkout_session_order_record_with_cfg(
                &evt_id,
                &s,
                Some(sid),
                Some(stripe_cfg),
            ) {
                Ok(rec) => rec,
                Err(reason) => {
                    tracing::warn!("rejected fallback Checkout Session {sid}: {reason}");
                    lookup_guard
                        .record_negative_lookup(sid, stripe::NEGATIVE_UNPAID_OR_FOREIGN_TTL);
                    return OrderStatusResolution::NotFound;
                }
            };
            match queue.append(evt_id, &record).await {
                Ok(()) => {
                    lookup_guard.clear_session(sid);
                    OrderStatusResolution::Pending
                }
                Err(e) => {
                    tracing::error!("failed to queue paid fallback session {sid}: {e}");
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
            let orders_path = stripe_cfg.orders_path.clone();
            let orders_path_inner = orders_path.clone();
            let sid_owned = sid.to_owned();
            if let Err(e) = run_queue_blocking_io(&orders_path, move || {
                record_awaiting_async_order(
                    &orders_path_inner,
                    &sid_owned,
                    &order_type,
                    "awaiting_payment",
                )
            })
            .await
            {
                tracing::error!("failed to persist awaiting_payment state for {sid}: {e}");
            }
            OrderStatusResolution::AwaitingAsyncPayment
        }
        Ok(CheckoutSessionLookup::Expired) => {
            if let Some(order_type) = stale_awaiting_order_type {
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
                    tracing::error!(
                        "failed to persist expired async checkout failure for {sid}: {e}"
                    );
                }
                OrderStatusResolution::Failed
            } else {
                lookup_guard.record_negative_lookup(sid, stripe::NEGATIVE_NONEXISTENT_TTL);
                OrderStatusResolution::NotFound
            }
        }
        Ok(CheckoutSessionLookup::NonExistent) => {
            lookup_guard.record_negative_lookup(sid, stripe::NEGATIVE_NONEXISTENT_TTL);
            OrderStatusResolution::NotFound
        }
        Ok(CheckoutSessionLookup::NotFound) => {
            lookup_guard.record_negative_lookup(sid, stripe::NEGATIVE_UNPAID_OR_FOREIGN_TTL);
            OrderStatusResolution::NotFound
        }
        Err(e) => {
            tracing::error!("outbound Stripe session status lookup failed for {sid}: {e}");
            if had_stale_awaiting {
                OrderStatusResolution::AwaitingAsyncPayment
            } else {
                OrderStatusResolution::TemporaryError
            }
        }
    }
}

fn try_find_matching_session_in_jsonl(
    path: &str,
    session_id: &str,
) -> std::io::Result<Option<serde_json::Value>> {
    let sid = session_id.trim();
    if !is_valid_checkout_session_id(sid) {
        return Ok(None);
    }
    let raw = match read_non_symlink_bytes_zeroizing(path) {
        Ok(b) => b,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    for line in split_nonempty_byte_lines(&raw).into_iter().rev() {
        let clean = trim_nul_and_ascii_ws_bytes(line);
        if clean.is_empty() || clean.contains(&0) || !line_may_match_sid(clean, sid) {
            continue;
        }
        let Ok(line_str) = std::str::from_utf8(clean) else {
            continue;
        };
        let Ok(mut val) = serde_json::from_str::<serde_json::Value>(line_str) else {
            continue;
        };
        if matches_session_id(&val, sid) {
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
    let failed_path = format!("{orders_path}.failed");
    let failed_backup_path = format!("{failed_path}.1");
    let mut any_exists = false;
    for candidate in [&failed_path, &failed_backup_path] {
        match std::fs::symlink_metadata(candidate) {
            Ok(m) if m.file_type().is_symlink() => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!("refusing to read symlink at {candidate}"),
                ));
            }
            Ok(_) => any_exists = true,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
    }
    if !any_exists {
        return Ok(None);
    }

    with_results_shared_lock(orders_path, |_| {
        if let Some(found) = try_find_matching_session_in_jsonl(&failed_path, sid)? {
            return Ok(Some(found));
        }
        try_find_matching_session_in_jsonl(&failed_backup_path, sid)
    })
}

/// Looks up a dead-lettered order in `<orders_path>.failed` by `session_id`.
pub fn find_failed_order(orders_path: &str, session_id: &str) -> Option<serde_json::Value> {
    match try_find_failed_order(orders_path, session_id) {
        Ok(v) => v,
        Err(e) => {
            tracing::error!(
                "failed to inspect dead-lettered orders for {}: {e}",
                session_id.trim()
            );
            None
        }
    }
}

/// Fallible lookup of a pending order in `orders_path` (`orders.jsonl`) by `session_id`.
pub fn try_find_pending_order(
    orders_path: &str,
    session_id: &str,
) -> std::io::Result<Option<serde_json::Value>> {
    try_find_matching_session_in_jsonl(orders_path, session_id)
}

/// Looks up a pending order in `orders_path` (`orders.jsonl`) by `session_id`.
pub fn find_pending_order(orders_path: &str, session_id: &str) -> Option<serde_json::Value> {
    match try_find_pending_order(orders_path, session_id) {
        Ok(v) => v,
        Err(e) => {
            tracing::error!(
                "failed to inspect pending orders for {}: {e}",
                session_id.trim()
            );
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
            ".results.jsonl",
            ".results.lock",
            ".failed",
            ".failed.1",
            ".processed",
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
            "event_id": "evt_lookup_1_dup",
            "session_id": "cs_lookup_1",
            "order_type": "subscription",
            "tenant_id": "cus_lookup_1",
            "bucket": "s3nomi-cus-lookup-1",
            "access_key": "AKIA1234567890ABCDEF",
            "secret_key": "0123456789abcdef0123456789abcdef01234567",
            "endpoint_url": "https://s3.s3nomi.com",
            "quota_gb": "100"
        });
        let prov_rec = serde_json::json!({
            "event_id": "evt_lookup_1",
            "session_id": "cs_lookup_1",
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
            "event_id": "evt_lookup_exp",
            "session_id": "cs_lookup_exp",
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
                assert_eq!(payment_ref, "cs_lookup_exp");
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
        assert!(finalize_admin_secret_claim(&path, "cs_lookup_exp").unwrap());
        assert!(!finalize_admin_secret_claim(&path, "cs_lookup_exp").unwrap());
        assert!(matches!(
            attempt_claim_provisioned_secret_with_ttl(&path, "cs_lookup_exp", 900, now + 7, true),
            SecretClaimAttempt::AlreadyClaimed(_)
        ));

        let fail_rec = serde_json::json!({
            "event_id": "evt_fail_1",
            "session_id": "cs_fail_1",
            "order_type": "topup"
        });
        write_mode_0600_atomic(&failed_path, format!("{fail_rec}\n").as_bytes()).unwrap();
        assert!(find_failed_order(&path, "cs_fail_1").is_some());

        let unburned_sub = serde_json::json!({
            "event_id": "evt_cap_leak_99",
            "session_id": "cs_cap_secret_99",
            "invoice_id": "in_cap_leak_99",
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
            webhook_secret: Some(stripe::shared_secret("whsec_mock")),
            site_url: "https://s3nomi.com".into(),
            api_base: format!("http://{addr}"),
            price_id: None,
            topup_price_id: None,
            portal_config_id: None,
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
        std::fs::write(
            format!("{orders_path}.failed"),
            b"\xff\xfe_bad\n{\"event_id\":\"evt_fail_utf8\",\"session_id\":\"cs_fail_utf8\"}\n",
        )
        .unwrap();
        std::fs::write(
            format!("{orders_path}.awaiting.jsonl"),
            b"{\"session_id\":\"cs_await_valid_1\",\"order_type\":\"subscription\",\"status\":\"awaiting_payment\",\"updated_at\":100}\n{\"session_id\":\"cs_await_cut\",\"stat",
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
            "event_id": "evt_burn_1",
            "session_id": "cs_burn_fsync_1",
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
                "event_id": "evt_burn_2",
                "session_id": "cs_burn_fail_closed_2",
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
                "event_id": format!("evt_hist_{i}"),
                "session_id": format!("cs_hist_{i:06}"),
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
            "event_id": "evt_new_live",
            "session_id": "cs_new_live_201",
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
            "event_id": "evt_prov_err_1",
            "session_id": "cs_prov_err_1",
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
            webhook_secret: None,
            site_url: "https://s3nomi.com".into(),
            api_base: "https://api.stripe.com".into(),
            price_id: None,
            topup_price_id: None,
            portal_config_id: None,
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
            "event_id": "evt_dup_16_a",
            "session_id": "cs_dup_16",
            "order_type": "subscription",
            "tenant_id": "cus_dup_16",
            "bucket": "s3nomi-cus-dup-16",
            "access_key": "AKIADUP16KEYABCDEF01",
            "secret_key": "EARLIER_LIVE_SECRET_STILL_CLAIMABLE_1234",
            "provisioned_at": now
        });
        let dup_line1_null = serde_json::json!({
            "event_id": "evt_dup_16_b",
            "session_id": "cs_dup_16",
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
            "event_id": "evt_fin_a",
            "session_id": "cs_fin_mixed",
            "secret_key": serde_json::Value::Null,
            "secret_key_burned": true,
            "secret_key_claimed": true,
            "provisioned_at": now
        });
        let mixed_unburned = serde_json::json!({
            "event_id": "evt_fin_b",
            "session_id": "cs_fin_mixed",
            "secret_key": "LEFTOVER_DUP_SECRET_MUST_BE_SCRUBBED_777",
            "provisioned_at": now
        });
        write_mode_0600_atomic(
            &results_path,
            format!("{mixed_claimed}\n{mixed_unburned}\n").as_bytes(),
        )
        .unwrap();
        assert!(!finalize_admin_secret_claim(&orders_path, "cs_fin_mixed").unwrap());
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
                "event_id": eid,
                "session_id": sid,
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
            "event_id": "evt_live_keep",
            "session_id": "cs_live_keep",
            "order_type": "subscription",
            "tenant_id": "cus_live_keep",
            "bucket": "s3nomi-cus-live-keep",
            "access_key": "AKIALIVEKEEP12345678",
            "secret_key": "PROTECTED_LIVE_SECRET_DURING_COMPACT_123",
            "provisioned_at": now
        });
        let sepa_unclaimed_keep = serde_json::json!({
            "event_id": "evt_sepa_keep",
            "session_id": "cs_sepa_keep",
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
            "event_id": "evt_done_1",
            "session_id": "cs_done_1",
            "order_type": "subscription",
            "tenant_id": "cus_cs_done_1",
            "bucket": "bkt-1",
            "access_key": "AKIADONE111111111111",
            "secret_key": "UNCLAIMED_SECRET_MUST_BE_BURNED_ON_DISPUTE",
            "provisioned_at": now.saturating_sub(10)
        });
        let r2 = serde_json::json!({
            "event_id": "evt_done_2",
            "session_id": "cs_done_2",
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
            "event_id": "evt_topup_done",
            "session_id": "cs_topup_done",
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
            webhook_secret: None,
            site_url: "https://s3nomi.com".into(),
            api_base: "https://api.stripe.com".into(),
            price_id: None,
            topup_price_id: None,
            portal_config_id: None,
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
            "event_id": "evt_rot_1",
            "session_id": "cs_rot_unclaimed_1234",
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
            "event_id": "evt_rot_2",
            "session_id": "cs_rot_ttl_window_5678",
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
            "event_id": "evt_other_3",
            "session_id": "cs_other_untouched_99",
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
        assert_eq!(
            meta.bucket, "",
            "synthetic akia... fallback bucket must be suppressed on topup"
        );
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
        q.compact_now().await.unwrap();
        assert!(find_pending_order(&orders_path, rotated_sid).is_none());
        assert!(
            !std::fs::read_to_string(&failed_path)
                .unwrap()
                .contains(rotated_sid),
            "oldest failed order must have rotated out of primary .failed"
        );
        assert!(
            std::fs::read_to_string(&failed_bak_path)
                .unwrap()
                .contains(rotated_sid),
            "oldest failed order must reside in .failed.1"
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
            webhook_secret: Some(stripe::shared_secret("whsec_mock_rot")),
            site_url: "https://s3nomi.net".into(),
            api_base: format!("http://{addr}"),
            price_id: None,
            topup_price_id: None,
            portal_config_id: None,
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
                    "event_id": eid,
                    "session_id": sid,
                    "order_type": "subscription",
                    "provisioned_at": old_ts,
                    "secret_key_burned": true,
                    "secret_key_claimed": true,
                    "tombstone": true
                })
            ));
        }
        write_mode_0600_atomic(&results_path, results_seed.as_bytes()).unwrap();

        // Seed `.processed` with 5 lines (> `max_processed_lines = 3`), placing `active_done_evt` FIRST!
        write_mode_0600_atomic(
            &processed_path,
            format!(
                "{active_done_evt}\nevt_old_proc_1\nevt_old_proc_2\nevt_old_proc_3\nevt_old_proc_4\n"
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
        let results_after = std::fs::read_to_string(&results_path).unwrap();
        assert!(
            results_after.contains(active_done_sid),
            "startup compaction must never evict a results.jsonl tombstone still referenced in orders.jsonl"
        );
        assert_eq!(
            results_after.lines().count(),
            2,
            "unpinned excess tombstones must still be compacted to max_results_tombstones"
        );
        let processed_after = std::fs::read_to_string(&processed_path).unwrap();
        assert!(
            processed_after.lines().any(|l| l.trim() == active_done_evt),
            "startup compaction must never evict a .processed marker still referenced in orders.jsonl"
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
}
