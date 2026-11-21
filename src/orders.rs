//! Provisioning queue: a single writer task per orders file appends paid orders
//! to a mode-`0600` JSONL file. All webhook handlers and fallback polls share
//! the same channel, so concurrent appends never interleave or duplicate events.
//! Provisioned `AWS_SECRET_ACCESS_KEY` values in `<orders_path>.results.jsonl`
//! are never returned or burned on passive `GET` requests: they are scrubbed from
//! disk after a bounded TTL and burned only upon an explicit `POST /welcome/claim-secret`.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock, Weak};

use tokio::io::AsyncWriteExt;
use tokio::sync::{mpsc, oneshot};
use zeroize::{Zeroize, Zeroizing};

use crate::stripe::{
    self, CheckoutSessionLookup, StripeConfig, StripeLookupGate, StripeLookupGuard,
};
pub use crate::stripe::is_valid_checkout_session_id;

/// Default time-to-live (15 minutes) before unclaimed plaintext `secret_key` fields
/// in `<orders_path>.results.jsonl` expire and are scrubbed from disk.
pub const DEFAULT_SECRET_KEY_TTL_SECS: u64 = 900;

/// Maximum window (30 days) during which an *unclaimed* subscription (`secret_key_claimed != true`)
/// whose plaintext `secret_key` was scrubbed from `results.jsonl` (e.g. delayed SEPA/ACH
/// `checkout.session.async_payment_succeeded` webhooks) can still be claimed once over local
/// loopback `POST /_s3nomi/admin/onboard`.
pub const UNCLAIMED_SECRET_RECOVERY_WINDOW_SECS: u64 = 30 * 24 * 60 * 60;

/// Crash-safe lease duration (30 seconds) held in `results.jsonl` while an async loopback
/// secret-recovery request to `s3nomi` is in flight.
const CLAIM_IN_FLIGHT_LEASE_SECS: u64 = 30;

/// Leptos SSR context flag indicating whether `s3nomi_site` has local admin credentials configured
/// to recover TTL-scrubbed unclaimed subscription secrets on first `POST /welcome/claim-secret`.
#[derive(Clone, Copy, Debug, Default)]
pub struct WelcomeAdminRecoveryCap(pub bool);

enum Job {
    Append {
        event_id: String,
        session_id: Option<String>,
        invoice_id: Option<String>,
        line: String,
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

static ACTIVE_QUEUES: OnceLock<Mutex<HashMap<PathBuf, Weak<mpsc::Sender<Job>>>>> =
    OnceLock::new();

fn canonical_queue_key(path: &str) -> PathBuf {
    let p = Path::new(path);
    if let Some(parent) = p.parent().filter(|d| !d.as_os_str().is_empty())
        && let Ok(canon_dir) = std::fs::canonicalize(parent)
        && let Some(name) = p.file_name()
    {
        return canon_dir.join(name);
    }
    p.to_path_buf()
}

/// Cooldown (60 seconds) during which an `"awaiting_payment"` record in `<orders_path>.awaiting.jsonl`
/// is served from local disk before allowing a rate-limited Stripe API re-verification on manual status check.
const AWAITING_ASYNC_RECHECK_COOLDOWN_SECS: u64 = 60;

pub fn current_unix_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub fn resolve_secret_key_ttl_secs() -> u64 {
    std::env::var("S3NOMI_SECRET_TTL_SECS")
        .ok()
        .and_then(|s| s.trim().parse::<u64>().ok())
        .unwrap_or(DEFAULT_SECRET_KEY_TTL_SECS)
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

fn read_non_symlink_zeroizing(path: &str) -> std::io::Result<Zeroizing<String>> {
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
    let mut out = Zeroizing::new(String::new());
    opts.open(path)?.read_to_string(&mut out)?;
    Ok(out)
}

fn write_mode_0600_atomic(path: &str, contents: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    if std::fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_symlink()) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("refusing to write to symlink at {path}"),
        ));
    }
    static TMP_SEQ: std::sync::atomic::AtomicU64 =
        std::sync::atomic::AtomicU64::new(0);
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
        f.sync_data()?;
        drop(f);
        std::fs::rename(&tmp_path, path)
    })();
    if res.is_err() {
        let _ = std::fs::remove_file(&tmp_path);
    }
    res
}

fn with_results_file_lock<T, F>(orders_path: &str, f: F) -> std::io::Result<T>
where
    F: FnOnce() -> std::io::Result<T>,
{
    static IN_PROC_LOCK: OnceLock<Mutex<()>> = OnceLock::new();
    let _proc_guard = IN_PROC_LOCK
        .get_or_init(|| Mutex::new(()))
        .lock()
        .unwrap_or_else(|e| e.into_inner());

    let lock_path = format!("{orders_path}.results.lock");
    if std::fs::symlink_metadata(&lock_path)
        .is_ok_and(|m| m.file_type().is_symlink())
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("refusing to open symlinked lock file {lock_path}"),
        ));
    }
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
        let _ =
            lock_file.set_permissions(std::fs::Permissions::from_mode(0o600));
        let rc = unsafe { libc::flock(lock_file.as_raw_fd(), libc::LOCK_EX) };
        if rc != 0 {
            return Err(std::io::Error::last_os_error());
        }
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
    let _flock = FlockGuard(lock_file);
    f()
}

fn record_seen_markers_from_json_line(
    line: &str,
    seen: &mut HashSet<String>,
    seen_sessions: &mut HashSet<String>,
    seen_invoices: &mut HashSet<String>,
) {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return;
    }
    if let Ok(mut v) = serde_json::from_str::<serde_json::Value>(trimmed) {
        if let Some(id) = v["event_id"]
            .as_str()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            seen.insert(id.to_owned());
        }
        if let Some(sid) = v["session_id"]
            .as_str()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            seen_sessions.insert(sid.to_owned());
        }
        if let Some(inv) = v["invoice_id"]
            .as_str()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            seen_invoices.insert(inv.to_owned());
        }
        zeroize_json_value(&mut v);
    } else if !trimmed.starts_with('{') {
        seen.insert(trimmed.to_owned());
    }
}

impl OrderQueue {
    /// Opens (creating with mode `0600` if needed) the orders file and starts or reuses the
    /// process-wide single writer task for `path`.
    pub async fn spawn(path: &str) -> Result<Self, String> {
        if std::fs::symlink_metadata(path)
            .is_ok_and(|m| m.file_type().is_symlink())
        {
            return Err(format!("refusing to open symlinked orders file {path}"));
        }
        if let Some(dir) =
            Path::new(path).parent().filter(|d| !d.as_os_str().is_empty())
        {
            tokio::fs::create_dir_all(dir)
                .await
                .map_err(|e| format!("cannot create {}: {e}", dir.display()))?;
        }

        let key = canonical_queue_key(path);
        {
            let map = ACTIVE_QUEUES
                .get_or_init(|| Mutex::new(HashMap::new()))
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if let Some(weak) = map.get(&key)
                && let Some(existing) = weak.upgrade()
                && !existing.is_closed()
            {
                return Ok(Self { tx: existing });
            }
        }

        let mut seen: HashSet<String> = HashSet::new();
        let mut seen_sessions: HashSet<String> = HashSet::new();
        let mut seen_invoices: HashSet<String> = HashSet::new();

        for candidate in [
            path.to_string(),
            format!("{path}.processed"),
            format!("{path}.results.jsonl"),
            format!("{path}.failed"),
        ] {
            if let Ok(text) = read_non_symlink_zeroizing(&candidate) {
                for line in text.lines() {
                    record_seen_markers_from_json_line(
                        line,
                        &mut seen,
                        &mut seen_sessions,
                        &mut seen_invoices,
                    );
                }
            }
        }

        let std_file = {
            let mut opts = std::fs::OpenOptions::new();
            opts.create(true).append(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
            }
            let f = opts
                .open(path)
                .map_err(|e| format!("cannot open orders file {path}: {e}"))?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ =
                    f.set_permissions(std::fs::Permissions::from_mode(0o600));
            }
            f
        };
        let mut file = tokio::fs::File::from_std(std_file);

        let mut map = ACTIVE_QUEUES
            .get_or_init(|| Mutex::new(HashMap::new()))
            .lock()
            .unwrap_or_else(|e| e.into_inner());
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

        tokio::spawn(async move {
            while let Some(job) = rx.recv().await {
                match job {
                    Job::Append {
                        event_id,
                        session_id,
                        invoice_id,
                        line,
                        reply,
                    } => {
                        let already_seen = seen.contains(&event_id)
                            || session_id
                                .as_deref()
                                .is_some_and(|sid| seen_sessions.contains(sid))
                            || invoice_id
                                .as_deref()
                                .is_some_and(|inv| seen_invoices.contains(inv));
                        let result = if already_seen {
                            Ok(())
                        } else {
                            let write = async {
                                file.write_all(line.as_bytes()).await?;
                                file.sync_data().await
                            };
                            match write.await {
                                Ok(()) => {
                                    seen.insert(event_id);
                                    if let Some(sid) = session_id {
                                        seen_sessions.insert(sid);
                                    }
                                    if let Some(inv) = invoice_id {
                                        seen_invoices.insert(inv);
                                    }
                                    Ok(())
                                }
                                Err(e) => Err(e.to_string()),
                            }
                        };
                        let _ = reply.send(result);
                    }
                    Job::Flush { reply } => {
                        let _ = file.sync_data().await;
                        let _ = reply.send(());
                    }
                }
            }
        });

        Ok(Self { tx })
    }

    /// Queues one order. Returns once it is durably on disk (or an error, in
    /// which case the webhook should fail so Stripe retries).
    pub async fn append(
        &self,
        event_id: String,
        record: &serde_json::Value,
    ) -> Result<(), String> {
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
        let line = format!("{record}\n");
        self.tx
            .send(Job::Append {
                event_id,
                session_id,
                invoice_id,
                line,
                reply,
            })
            .await
            .map_err(|_| "order writer stopped".to_string())?;
        rx.await.map_err(|_| "order writer dropped reply".to_string())?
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

fn extract_metadata_from_disk_val(
    disk_val: &serde_json::Value,
    secret_claimable: bool,
    secret_key_burned: bool,
    secret_key_claimed: bool,
) -> ProvisionedOrderMetadata {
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
        bucket: disk_val["bucket"]
            .as_str()
            .map(str::trim)
            .unwrap_or("")
            .to_string(),
        access_key: disk_val["access_key"]
            .as_str()
            .map(str::trim)
            .unwrap_or("")
            .to_string(),
        endpoint_url: disk_val["endpoint_url"]
            .as_str()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("https://s3.s3nomi.com")
            .to_string(),
        quota_gb: parse_json_quota_gb(&disk_val["quota_gb"], default_q),
        monthly_quota_bytes: disk_val["monthly_quota_bytes"].as_i64().unwrap_or(0),
        yearly_quota_bytes: disk_val["yearly_quota_bytes"].as_i64().unwrap_or(0),
        secret_claimable,
        secret_key_burned,
        secret_key_claimed,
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
    let sid = session_id.trim();
    if !is_valid_checkout_session_id(sid) {
        return None;
    }
    let results_path = format!("{orders_path}.results.jsonl");
    if std::fs::symlink_metadata(&results_path)
        .map(|m| m.file_type().is_symlink())
        .unwrap_or(true)
    {
        return None;
    }

    match with_results_file_lock(orders_path, || {
        let meta = std::fs::symlink_metadata(&results_path)?;
        if meta.file_type().is_symlink() {
            return Ok(None);
        }
        let fallback_mtime = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|d| d.as_secs())
            .unwrap_or(now_secs);

        let raw = read_non_symlink_zeroizing(&results_path)?;
        if raw.trim().is_empty() {
            return Ok(None);
        }

        let raw_lines: Vec<&str> = raw.lines().collect();
        let mut target_idx: Option<usize> = None;
        let mut any_matched_claimed = false;
        for (idx, line) in raw_lines.iter().enumerate().rev() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            if let Ok(mut val) = serde_json::from_str::<serde_json::Value>(trimmed) {
                if matches_session_id(&val, sid) {
                    if target_idx.is_none() {
                        target_idx = Some(idx);
                    }
                    if val
                        .get("secret_key_claimed")
                        .and_then(serde_json::Value::as_bool)
                        .unwrap_or(false)
                    {
                        any_matched_claimed = true;
                    }
                }
                zeroize_json_value(&mut val);
            }
        }

        let mut dirty = false;
        let mut found_meta: Option<ProvisionedOrderMetadata> = None;
        let mut out_buf = Zeroizing::new(String::with_capacity(raw.len() + 64));

        for (idx, line) in raw_lines.iter().enumerate() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let Ok(mut disk_val) = serde_json::from_str::<serde_json::Value>(trimmed) else {
                out_buf.push_str(trimmed);
                out_buf.push('\n');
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
                        dirty = true;
                    }
                    fallback_mtime
                }
            };
            let is_expired = now_secs.saturating_sub(prov_at) > ttl_secs;

            if has_secret && is_expired {
                if let Some(obj) = disk_val.as_object_mut() {
                    scrub_secret_field_in_obj(obj, false);
                }
                dirty = true;
            }

            if Some(idx) == target_idx {
                let order_type = disk_val["order_type"]
                    .as_str()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or("subscription");
                let is_subscription = order_type.eq_ignore_ascii_case("subscription");
                let already_claimed = any_matched_claimed
                    || disk_val
                        .get("secret_key_claimed")
                        .and_then(serde_json::Value::as_bool)
                        .unwrap_or(false);
                let has_unexpired_disk_secret = has_secret && !is_expired && !already_claimed;
                let has_tenant_and_ref = disk_val["tenant_id"]
                    .as_str()
                    .is_some_and(|s| !s.trim().is_empty())
                    && payment_ref_from_disk_val(&disk_val).is_some();
                let recoverable_via_admin = allow_admin_recovery
                    && is_subscription
                    && !already_claimed
                    && has_tenant_and_ref
                    && now_secs.saturating_sub(prov_at) <= UNCLAIMED_SECRET_RECOVERY_WINDOW_SECS;
                let secret_claimable =
                    is_subscription && !already_claimed && (has_unexpired_disk_secret || recoverable_via_admin);
                let secret_burned = !has_unexpired_disk_secret;

                found_meta = Some(extract_metadata_from_disk_val(
                    &disk_val,
                    secret_claimable,
                    secret_burned,
                    already_claimed,
                ));
            }

            if let Ok(serialized) = serde_json::to_string(&disk_val) {
                let mut ser = Zeroizing::new(serialized);
                out_buf.push_str(&ser);
                out_buf.push('\n');
                ser.zeroize();
            } else {
                out_buf.push_str(trimmed);
                out_buf.push('\n');
            }
            zeroize_json_value(&mut disk_val);
        }

        if dirty {
            write_mode_0600_atomic(&results_path, out_buf.as_bytes())?;
        }
        Ok(found_meta)
    }) {
        Ok(v) => v,
        Err(e) => {
            tracing::error!("failed to inspect provisioned results for {sid}: {e}");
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
/// across **all** lines matching `session_id`:
/// - If an unexpired `secret_key` is on disk, burns `secret_key: null` + `secret_key_burned: true` +
///   `secret_key_claimed: true` across every matching record and returns `Claimed`.
/// - If the disk `secret_key` was TTL-scrubbed before ever being claimed (`secret_key_claimed != true`)
///   and `allow_admin_recovery` is enabled within `UNCLAIMED_SECRET_RECOVERY_WINDOW_SECS`, records a
///   short `secret_key_claiming_at` lease and returns `NeedsAdminRecovery`.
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
    if std::fs::symlink_metadata(&results_path)
        .map(|m| m.file_type().is_symlink())
        .unwrap_or(true)
    {
        return SecretClaimAttempt::NotFound;
    }

    match with_results_file_lock(orders_path, || {
        let meta = std::fs::symlink_metadata(&results_path)?;
        if meta.file_type().is_symlink() {
            return Ok(SecretClaimAttempt::NotFound);
        }
        let fallback_mtime = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|d| d.as_secs())
            .unwrap_or(now_secs);

        let raw = read_non_symlink_zeroizing(&results_path)?;
        if raw.trim().is_empty() {
            return Ok(SecretClaimAttempt::NotFound);
        }

        let raw_lines: Vec<&str> = raw.lines().collect();
        let mut matched_indices: Vec<usize> = Vec::new();
        let mut any_claimed = false;
        let mut active_lease = false;
        for (idx, line) in raw_lines.iter().enumerate() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            if let Ok(mut val) = serde_json::from_str::<serde_json::Value>(trimmed) {
                if matches_session_id(&val, sid) {
                    matched_indices.push(idx);
                    if val
                        .get("secret_key_claimed")
                        .and_then(serde_json::Value::as_bool)
                        .unwrap_or(false)
                    {
                        any_claimed = true;
                    }
                    if let Some(lease_ts) = val
                        .get("secret_key_claiming_at")
                        .and_then(serde_json::Value::as_u64)
                        && now_secs.saturating_sub(lease_ts) < CLAIM_IN_FLIGHT_LEASE_SECS
                    {
                        active_lease = true;
                    }
                }
                zeroize_json_value(&mut val);
            }
        }

        let Some(&target_idx) = matched_indices.last() else {
            return Ok(SecretClaimAttempt::NotFound);
        };

        // Pre-scan whether any matching line holds an unexpired plaintext secret (preferring latest).
        let mut claimed_secret: Option<Zeroizing<String>> = None;
        if !any_claimed && !active_lease {
            for &idx in matched_indices.iter().rev() {
                if let Ok(mut val) = serde_json::from_str::<serde_json::Value>(raw_lines[idx].trim())
                {
                    let prov_at = val
                        .get("provisioned_at")
                        .and_then(serde_json::Value::as_u64)
                        .unwrap_or(fallback_mtime);
                    let is_expired = now_secs.saturating_sub(prov_at) > ttl_secs;
                    if !is_expired
                        && let Some(sk) = val
                            .get("secret_key")
                            .and_then(serde_json::Value::as_str)
                            .filter(|s| !s.is_empty())
                    {
                        claimed_secret = Some(Zeroizing::new(sk.to_owned()));
                        zeroize_json_value(&mut val);
                        break;
                    }
                    zeroize_json_value(&mut val);
                }
            }
        }

        let mut dirty = false;
        let mut out_attempt: Option<SecretClaimAttempt> = None;
        let mut out_buf = Zeroizing::new(String::with_capacity(raw.len() + 128));

        for (idx, line) in raw_lines.iter().enumerate() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let Ok(mut disk_val) = serde_json::from_str::<serde_json::Value>(trimmed) else {
                out_buf.push_str(trimmed);
                out_buf.push('\n');
                continue;
            };

            let is_match = matched_indices.binary_search(&idx).is_ok();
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
                        dirty = true;
                    }
                    fallback_mtime
                }
            };
            let is_expired = now_secs.saturating_sub(prov_at) > ttl_secs;

            if has_secret && is_expired {
                if let Some(obj) = disk_val.as_object_mut() {
                    scrub_secret_field_in_obj(obj, false);
                }
                dirty = true;
            }

            if is_match {
                let order_type = disk_val["order_type"]
                    .as_str()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or("subscription");
                let is_subscription = order_type.eq_ignore_ascii_case("subscription");

                if claimed_secret.is_some() && is_subscription {
                    // Scrub EVERY matching line so duplicate results.jsonl lines never leave plaintext on disk!
                    if let Some(obj) = disk_val.as_object_mut() {
                        scrub_secret_field_in_obj(obj, true);
                    }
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
                    if !is_subscription || any_claimed {
                        let metadata = extract_metadata_from_disk_val(
                            &disk_val,
                            false,
                            true,
                            any_claimed,
                        );
                        out_attempt = Some(SecretClaimAttempt::AlreadyClaimed(metadata));
                    } else if active_lease {
                        out_attempt = Some(SecretClaimAttempt::ClaimInProgress);
                    } else {
                        let pref_opt = payment_ref_from_disk_val(&disk_val);
                        let has_tid = disk_val["tenant_id"]
                            .as_str()
                            .is_some_and(|s| !s.trim().is_empty());
                        let within_recovery =
                            now_secs.saturating_sub(prov_at) <= UNCLAIMED_SECRET_RECOVERY_WINDOW_SECS;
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
                } else if !any_claimed && !active_lease && allow_admin_recovery && is_subscription {
                    // Also stamp lease on any earlier duplicate lines for the same session_id
                    if let Some(obj) = disk_val.as_object_mut() {
                        scrub_secret_field_in_obj(obj, false);
                        obj.insert(
                            "secret_key_claiming_at".to_string(),
                            serde_json::Value::Number(now_secs.into()),
                        );
                    }
                    dirty = true;
                }
            }

            if let Ok(serialized) = serde_json::to_string(&disk_val) {
                let mut ser = Zeroizing::new(serialized);
                out_buf.push_str(&ser);
                out_buf.push('\n');
                ser.zeroize();
            } else {
                out_buf.push_str(trimmed);
                out_buf.push('\n');
            }
            zeroize_json_value(&mut disk_val);
        }

        if dirty {
            write_mode_0600_atomic(&results_path, out_buf.as_bytes())?;
        }
        Ok(out_attempt.unwrap_or(SecretClaimAttempt::NotFound))
    }) {
        Ok(res) => res,
        Err(e) => {
            tracing::error!("failed to claim provisioned secret for {sid}: {e}");
            SecretClaimAttempt::NotFound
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
/// across all matching records in `<orders_path>.results.jsonl`. Returns `Ok(false)` if another
/// caller already finalized the claim.
pub fn finalize_admin_secret_claim(
    orders_path: &str,
    session_id: &str,
) -> std::io::Result<bool> {
    let sid = session_id.trim();
    if !is_valid_checkout_session_id(sid) {
        return Ok(false);
    }
    let results_path = format!("{orders_path}.results.jsonl");
    with_results_file_lock(orders_path, || {
        let raw = read_non_symlink_zeroizing(&results_path)?;
        let mut matched_any = false;
        let mut already_claimed = false;
        let mut out_buf = Zeroizing::new(String::with_capacity(raw.len() + 64));

        for line in raw.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let Ok(mut disk_val) = serde_json::from_str::<serde_json::Value>(trimmed) else {
                out_buf.push_str(trimmed);
                out_buf.push('\n');
                continue;
            };
            if matches_session_id(&disk_val, sid) {
                matched_any = true;
                if disk_val
                    .get("secret_key_claimed")
                    .and_then(serde_json::Value::as_bool)
                    .unwrap_or(false)
                {
                    already_claimed = true;
                }
                if let Some(obj) = disk_val.as_object_mut() {
                    scrub_secret_field_in_obj(obj, true);
                }
            }
            if let Ok(serialized) = serde_json::to_string(&disk_val) {
                let mut ser = Zeroizing::new(serialized);
                out_buf.push_str(&ser);
                out_buf.push('\n');
                ser.zeroize();
            } else {
                out_buf.push_str(trimmed);
                out_buf.push('\n');
            }
            zeroize_json_value(&mut disk_val);
        }

        if !matched_any || already_claimed {
            return Ok(false);
        }
        write_mode_0600_atomic(&results_path, out_buf.as_bytes())?;
        Ok(true)
    })
}

/// Releases an in-flight `secret_key_claiming_at` lease after a failed admin-recovery attempt
/// (optionally marking `secret_key_claimed: true` on permanent deactivation/rejection).
pub fn abort_admin_secret_claim(
    orders_path: &str,
    session_id: &str,
    mark_unrecoverable: bool,
) {
    let sid = session_id.trim();
    if !is_valid_checkout_session_id(sid) {
        return;
    }
    let results_path = format!("{orders_path}.results.jsonl");
    let _ = with_results_file_lock(orders_path, || {
        let raw = read_non_symlink_zeroizing(&results_path)?;
        let mut dirty = false;
        let mut out_buf = Zeroizing::new(String::with_capacity(raw.len() + 64));

        for line in raw.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let Ok(mut disk_val) = serde_json::from_str::<serde_json::Value>(trimmed) else {
                out_buf.push_str(trimmed);
                out_buf.push('\n');
                continue;
            };
            if matches_session_id(&disk_val, sid)
                && let Some(obj) = disk_val.as_object_mut()
            {
                if obj.remove("secret_key_claiming_at").is_some() {
                    dirty = true;
                }
                if mark_unrecoverable {
                    obj.insert(
                        "secret_key_claimed".to_string(),
                        serde_json::Value::Bool(true),
                    );
                    dirty = true;
                }
            }
            if let Ok(serialized) = serde_json::to_string(&disk_val) {
                let mut ser = Zeroizing::new(serialized);
                out_buf.push_str(&ser);
                out_buf.push('\n');
                ser.zeroize();
            } else {
                out_buf.push_str(trimmed);
                out_buf.push('\n');
            }
            zeroize_json_value(&mut disk_val);
        }

        if dirty {
            write_mode_0600_atomic(&results_path, out_buf.as_bytes())?;
        }
        Ok(())
    });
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
        | SecretClaimAttempt::NotFound => None,
    }
}

/// Records an asynchronous-payment checkout session state (`"awaiting_payment"` or `"failed"`)
/// in `<orders_path>.awaiting.jsonl` (mode `0600`, `O_NOFOLLOW`), separate from `orders.jsonl`
/// so `s3nomi-onboard` never prematurely provisions an unpaid session.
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
    let awaiting_path = format!("{orders_path}.awaiting.jsonl");
    with_results_file_lock(orders_path, || {
        if std::fs::symlink_metadata(&awaiting_path).is_ok_and(|m| m.file_type().is_symlink()) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("refusing to write symlink at {awaiting_path}"),
            ));
        }
        let mut opts = std::fs::OpenOptions::new();
        opts.create(true).append(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
        }
        let mut f = opts.open(&awaiting_path)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = f.set_permissions(std::fs::Permissions::from_mode(0o600));
        }
        let line = serde_json::json!({
            "session_id": sid,
            "order_type": order_type,
            "status": status,
            "updated_at": updated_at,
        });
        writeln!(f, "{line}")?;
        f.sync_data()
    })
}

/// Looks up the latest asynchronous payment state in `<orders_path>.awaiting.jsonl` for `session_id`.
pub fn find_awaiting_async_order(
    orders_path: &str,
    session_id: &str,
) -> Option<AsyncOrderState> {
    find_awaiting_async_order_with_timestamp(orders_path, session_id).map(|(st, _)| st)
}

fn find_awaiting_async_order_with_timestamp(
    orders_path: &str,
    session_id: &str,
) -> Option<(AsyncOrderState, u64)> {
    let sid = session_id.trim();
    if !is_valid_checkout_session_id(sid) {
        return None;
    }
    let awaiting_path = format!("{orders_path}.awaiting.jsonl");
    let text = read_non_symlink_zeroizing(&awaiting_path).ok()?;
    for line in text.lines().rev() {
        let Ok(mut val) = serde_json::from_str::<serde_json::Value>(line.trim()) else {
            continue;
        };
        let matched = val["session_id"].as_str().map(str::trim) == Some(sid);
        let st = val["status"].as_str().map(str::trim).unwrap_or("").to_owned();
        let ts = val["updated_at"].as_u64().unwrap_or(0);
        zeroize_json_value(&mut val);
        if matched {
            return match st.as_str() {
                "failed" => Some((AsyncOrderState::PaymentFailed, ts)),
                "awaiting_payment" => Some((AsyncOrderState::AwaitingPayment, ts)),
                _ => None,
            };
        }
    }
    None
}

/// Resolves the current non-destructive status of `session_id` without blocking Tokio async worker
/// threads on `flock` or `sync_data`, falling back to Stripe's Checkout Session API only when:
/// 1. `session_id` passes strict `cs_live_` / `cs_test_` validation aligned with `STRIPE_SECRET_KEY`,
/// 2. `lookup_guard` permits the request under bounded negative caching and per-IP + global token buckets, and
/// 3. `orders.append` durability and Stripe HTTP errors are propagated (`TemporaryError`) rather than masked as `NotFound`.
pub async fn resolve_order_status(
    stripe_cfg: &StripeConfig,
    queue: &OrderQueue,
    lookup_guard: &StripeLookupGuard,
    allow_admin_recovery: bool,
    session_id: &str,
    client_rate_key: Option<&str>,
) -> OrderStatusResolution {
    let sid = session_id.trim();
    if sid.is_empty() {
        return OrderStatusResolution::MissingSessionId;
    }
    if !is_valid_checkout_session_id(sid) {
        return OrderStatusResolution::InvalidSessionId;
    }

    enum LocalProbe {
        Resolved(OrderStatusResolution),
        StaleAwaitingAsync,
        Absent,
    }

    let orders_path = stripe_cfg.orders_path.clone();
    let sid_owned = sid.to_owned();
    let now_secs = current_unix_secs();
    let local_probe = match tokio::task::spawn_blocking(move || {
        if let Some(meta) = peek_provisioned_result(&orders_path, &sid_owned, allow_admin_recovery)
        {
            return LocalProbe::Resolved(OrderStatusResolution::Provisioned(Box::new(meta)));
        }
        // Check `.failed` BEFORE `orders.jsonl` since `orders.jsonl` is append-only!
        if find_failed_order(&orders_path, &sid_owned).is_some() {
            return LocalProbe::Resolved(OrderStatusResolution::Failed);
        }
        if find_pending_order(&orders_path, &sid_owned).is_some() {
            return LocalProbe::Resolved(OrderStatusResolution::Pending);
        }
        match find_awaiting_async_order_with_timestamp(&orders_path, &sid_owned) {
            Some((AsyncOrderState::PaymentFailed, _)) => {
                LocalProbe::Resolved(OrderStatusResolution::Failed)
            }
            Some((AsyncOrderState::AwaitingPayment, updated_at)) => {
                if now_secs.saturating_sub(updated_at) < AWAITING_ASYNC_RECHECK_COOLDOWN_SECS {
                    LocalProbe::Resolved(OrderStatusResolution::AwaitingAsyncPayment)
                } else {
                    LocalProbe::StaleAwaitingAsync
                }
            }
            None => LocalProbe::Absent,
        }
    })
    .await
    {
        Ok(p) => p,
        Err(e) => {
            tracing::error!("local order lookup task panicked for {sid}: {e}");
            return OrderStatusResolution::TemporaryError;
        }
    };

    let had_stale_awaiting = match local_probe {
        LocalProbe::Resolved(resolved) => return resolved,
        LocalProbe::StaleAwaitingAsync => true,
        LocalProbe::Absent => false,
    };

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
            let sid_owned = sid.to_owned();
            if let Ok(Err(e)) = tokio::task::spawn_blocking(move || {
                record_awaiting_async_order(
                    &orders_path,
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
            if had_stale_awaiting {
                let orders_path = stripe_cfg.orders_path.clone();
                let sid_owned = sid.to_owned();
                let _ = tokio::task::spawn_blocking(move || {
                    record_awaiting_async_order(&orders_path, &sid_owned, "subscription", "failed")
                })
                .await;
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

/// Looks up a dead-lettered order in `<orders_path>.failed` by `session_id`.
pub fn find_failed_order(
    orders_path: &str,
    session_id: &str,
) -> Option<serde_json::Value> {
    let sid = session_id.trim();
    if !is_valid_checkout_session_id(sid) {
        return None;
    }
    let failed_path = format!("{orders_path}.failed");
    let text = read_non_symlink_zeroizing(&failed_path).ok()?;
    for line in text.lines().rev() {
        let Ok(mut val) = serde_json::from_str::<serde_json::Value>(line.trim())
        else {
            continue;
        };
        if matches_session_id(&val, sid) {
            return Some(val);
        }
        zeroize_json_value(&mut val);
    }
    None
}

/// Looks up a pending order in `orders_path` (`orders.jsonl`) by `session_id`.
pub fn find_pending_order(
    orders_path: &str,
    session_id: &str,
) -> Option<serde_json::Value> {
    let sid = session_id.trim();
    if !is_valid_checkout_session_id(sid) {
        return None;
    }
    let text = read_non_symlink_zeroizing(orders_path).ok()?;
    for line in text.lines().rev() {
        let Ok(mut val) = serde_json::from_str::<serde_json::Value>(line.trim())
        else {
            continue;
        };
        if matches_session_id(&val, sid) {
            return Some(val);
        }
        zeroize_json_value(&mut val);
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp(name: &str) -> String {
        let mut p = std::env::temp_dir();
        p.push(format!("s3nomi_orders_{}_{name}.jsonl", std::process::id()));
        let _ = std::fs::remove_file(&p);
        let _ = std::fs::remove_file(format!("{}.results.jsonl", p.display()));
        let _ = std::fs::remove_file(format!("{}.results.lock", p.display()));
        let _ = std::fs::remove_file(format!("{}.failed", p.display()));
        let _ = std::fs::remove_file(format!("{}.processed", p.display()));
        let _ = std::fs::remove_file(format!("{}.awaiting.jsonl", p.display()));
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
                let rec = serde_json::json!({"event_id": format!("evt_{i}"), "pad": "x".repeat(8000)});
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
        // Calling OrderQueue::spawn again while `q` is alive shares the exact same writer task!
        let q_shared = OrderQueue::spawn(&path).await.unwrap();
        q.append("evt_1".into(), &rec).await.unwrap();
        q_shared
            .append(
                "evt_sync_cs_1".into(),
                &serde_json::json!({"event_id": "evt_sync_cs_1", "session_id": "cs_1"}),
            )
            .await
            .unwrap();
        // Duplicate invoice_id across `invoice.paid` + `invoice.payment_succeeded` is also deduplicated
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
        // Write TWO duplicate entries for `cs_lookup_1` (regression test for duplicate results.jsonl lines)
        // AND omit `provisioned_at` on the first line to verify missing `provisioned_at` gets stamped!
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

        // Repeated passive peeks NEVER burn `secret_key` on disk and report `secret_claimable: true`!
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
        // Verify missing `provisioned_at` on line 0 was stamped so mtime updates cannot extend TTL forever
        let line0: serde_json::Value =
            serde_json::from_str(disk_after_peeks.lines().next().unwrap()).unwrap();
        assert!(line0["provisioned_at"].as_u64().is_some());

        // Explicit claim returns `secret_key` ONCE and scrubs ALL matching lines in `results.jsonl`!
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

        // Second claim attempt is rejected as AlreadyClaimed (even with `allow_admin_recovery = true`!)
        assert!(matches!(
            attempt_claim_provisioned_secret(&path, "cs_lookup_1", true),
            SecretClaimAttempt::AlreadyClaimed(_)
        ));
        let peek_after = peek_provisioned_result(&path, "cs_lookup_1", true).unwrap();
        assert!(!peek_after.secret_claimable);
        assert!(peek_after.secret_key_burned);
        assert!(peek_after.secret_key_claimed);

        // Unclaimed secret older than disk TTL:
        // - Scrubs plaintext from disk immediately,
        // - Without admin recovery (`false`) -> Expired (`secret_claimable: false`),
        // - With admin recovery (`true`, e.g. delayed SEPA/ACH webhook) -> `secret_claimable: true` & `NeedsAdminRecovery` lease!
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

        // With admin recovery enabled (unclaimed async payment), peek reports claimable and claim acquires lease!
        let peek_with_admin =
            peek_provisioned_result_with_ttl(&path, "cs_lookup_exp", 900, now, true).unwrap();
        assert!(peek_with_admin.secret_claimable);
        match attempt_claim_provisioned_secret_with_ttl(&path, "cs_lookup_exp", 900, now, true) {
            SecretClaimAttempt::NeedsAdminRecovery { payment_ref, .. } => {
                assert_eq!(payment_ref, "cs_lookup_exp");
            }
            other => panic!("expected NeedsAdminRecovery, got {other:?}"),
        }
        // Concurrent claim while lease is active returns ClaimInProgress
        assert!(matches!(
            attempt_claim_provisioned_secret_with_ttl(&path, "cs_lookup_exp", 900, now + 5, true),
            SecretClaimAttempt::ClaimInProgress
        ));
        // Aborting transient failure releases lease so retry succeeds
        abort_admin_secret_claim(&path, "cs_lookup_exp", false);
        assert!(matches!(
            attempt_claim_provisioned_secret_with_ttl(&path, "cs_lookup_exp", 900, now + 6, true),
            SecretClaimAttempt::NeedsAdminRecovery { .. }
        ));
        // Finalizing claim permanently marks `secret_key_claimed: true`
        assert!(finalize_admin_secret_claim(&path, "cs_lookup_exp").unwrap());
        assert!(!finalize_admin_secret_claim(&path, "cs_lookup_exp").unwrap());
        assert!(matches!(
            attempt_claim_provisioned_secret_with_ttl(&path, "cs_lookup_exp", 900, now + 7, true),
            SecretClaimAttempt::AlreadyClaimed(_)
        ));

        // Dead-lettered order in `.failed` is detected by `find_failed_order`
        let fail_rec = serde_json::json!({
            "event_id": "evt_fail_1",
            "session_id": "cs_fail_1",
            "order_type": "topup"
        });
        write_mode_0600_atomic(&failed_path, format!("{fail_rec}\n").as_bytes()).unwrap();
        assert!(find_failed_order(&path, "cs_fail_1").is_some());

        // Regression test for 1.10: `evt_*` and `in_*` IDs MUST NEVER match `results.jsonl`,
        // `orders.jsonl`, or `.failed` as capability tokens!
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
        for non_session_id in ["evt_cap_leak_99", "in_cap_leak_99", "evt_lookup_1", "evt_fail_1"] {
            assert!(peek_provisioned_result(&path, non_session_id, true).is_none());
            assert!(matches!(
                attempt_claim_provisioned_secret(&path, non_session_id, true),
                SecretClaimAttempt::NotFound
            ));
            assert!(find_pending_order(&path, non_session_id).is_none());
            assert!(find_failed_order(&path, non_session_id).is_none());
        }
        // Confirm the real `cs_*` capability token was NOT burned by the `evt_*` / `in_*` attempts!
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
            secret_key: Some("sk_live_mock_key".into()),
            webhook_secret: Some("whsec_mock".into()),
            site_url: "https://s3nomi.com".into(),
            api_base: format!("http://{addr}"),
            price_id: None,
            topup_price_id: None,
            orders_path: path.clone(),
        };
        let guard = StripeLookupGuard::new();

        // 1. Stripe HTTP 429 MUST return `TemporaryError` (NOT `NotFound` and NOT negatively cached!)
        assert_eq!(
            resolve_order_status(
                &cfg,
                &q,
                &guard,
                false,
                "cs_live_429_rate_limited_123456",
                Some("203.0.113.10"),
            )
            .await,
            OrderStatusResolution::TemporaryError
        );

        // 2. Stripe HTTP 404 IS negatively cached: 2nd poll makes 0 extra Stripe calls!
        let before_404 = stripe_hits.load(std::sync::atomic::Ordering::SeqCst);
        assert_eq!(
            resolve_order_status(
                &cfg,
                &q,
                &guard,
                false,
                "cs_live_404_nonexistent_1234567",
                Some("203.0.113.11"),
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
                Some("203.0.113.12"),
            )
            .await,
            OrderStatusResolution::NotFound
        );
        assert_eq!(
            stripe_hits.load(std::sync::atomic::Ordering::SeqCst),
            before_404 + 1,
            "cached 404 session must not re-query Stripe"
        );

        // 3. Foreign paid Checkout Session is rejected and never appended to `orders.jsonl`!
        assert_eq!(
            resolve_order_status(
                &cfg,
                &q,
                &guard,
                false,
                "cs_live_foreign_product_1234567",
                Some("203.0.113.13"),
            )
            .await,
            OrderStatusResolution::NotFound
        );
        assert_eq!(std::fs::read_to_string(&path).unwrap().lines().count(), 0);

        // 4. Closed `OrderQueue` writer (`orders.append` error) propagates `TemporaryError` instead of `NotFound`!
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
                Some("203.0.113.14"),
            )
            .await,
            OrderStatusResolution::TemporaryError
        );

        // 5. Regression test for 1.12: `awaiting.jsonl` serves cached `AwaitingAsyncPayment` within 60s,
        //    and self-heals to `Pending` once `updated_at` is >= 60s old and SEPA settled in Stripe!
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
                Some("203.0.113.15"),
            )
            .await,
            OrderStatusResolution::AwaitingAsyncPayment
        );
        assert_eq!(
            stripe_hits.load(std::sync::atomic::Ordering::SeqCst),
            hits_before_fresh,
            "fresh awaiting.jsonl entry (<60s) must not hit Stripe"
        );

        // Age the awaiting record past the 60s cooldown -> re-verifies against Stripe and queues the settled order!
        record_awaiting_async_order_at(
            &path,
            "cs_live_sepa_stale_123456789012",
            "subscription",
            "awaiting_payment",
            now.saturating_sub(120),
        )
        .unwrap();
        guard.record_minted_session("cs_live_sepa_stale_123456789012");
        assert_eq!(
            resolve_order_status(
                &cfg,
                &q,
                &guard,
                false,
                "cs_live_sepa_stale_123456789012",
                Some("203.0.113.15"),
            )
            .await,
            OrderStatusResolution::Pending
        );
        assert!(find_pending_order(&path, "cs_live_sepa_stale_123456789012").is_some());

        srv.abort();
    }
}
