//! Provisioning queue: a single writer task per orders file appends paid orders
//! to a mode-`0600` JSONL file. All webhook handlers and fallback polls share
//! the same channel, so concurrent appends never interleave or duplicate events,
//! and provisioned `AWS_SECRET_ACCESS_KEY` values in `<orders_path>.results.jsonl`
//! are burned on first read and scrubbed after a bounded TTL.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock, Weak};

use tokio::io::AsyncWriteExt;
use tokio::sync::{mpsc, oneshot};
use zeroize::{Zeroize, Zeroizing};

/// Default time-to-live (15 minutes) before unclaimed plaintext `secret_key` fields
/// in `<orders_path>.results.jsonl` expire and are scrubbed from disk.
pub const DEFAULT_SECRET_KEY_TTL_SECS: u64 = 900;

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

/// Validates that `id` is a safe Stripe session, event, or invoice identifier (`1..=128` ASCII `[A-Za-z0-9_-]`).
pub fn is_valid_lookup_id(id: &str) -> bool {
    let trimmed = id.trim();
    !trimmed.is_empty()
        && trimmed.len() <= 128
        && trimmed
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
}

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

fn matches_lookup_id(val: &serde_json::Value, sid: &str) -> bool {
    val["session_id"].as_str().map(str::trim) == Some(sid)
        || val["event_id"].as_str().map(str::trim) == Some(sid)
        || val["invoice_id"].as_str().map(str::trim) == Some(sid)
}

/// Atomically looks up a provisioned order result in `<orders_path>.results.jsonl`, scrubbing
/// any TTL-expired `secret_key` values and burning `secret_key` on disk upon first retrieval
/// so plaintext `AWS_SECRET_ACCESS_KEY` values cannot be replayed or retained indefinitely.
pub fn consume_provisioned_result_with_ttl(
    orders_path: &str,
    session_id: &str,
    ttl_secs: u64,
    now_secs: u64,
) -> Option<serde_json::Value> {
    let sid = session_id.trim();
    if !is_valid_lookup_id(sid) {
        return None;
    }
    let results_path = format!("{orders_path}.results.jsonl");
    if std::fs::symlink_metadata(&results_path)
        .map(|m| m.file_type().is_symlink())
        .unwrap_or(true)
    {
        return None;
    }

    with_results_file_lock(orders_path, || {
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
        for (idx, line) in raw_lines.iter().enumerate().rev() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            if let Ok(mut val) = serde_json::from_str::<serde_json::Value>(trimmed) {
                let matched = matches_lookup_id(&val, sid);
                zeroize_json_value(&mut val);
                if matched {
                    target_idx = Some(idx);
                    break;
                }
            }
        }

        let mut dirty = false;
        let mut found_out: Option<serde_json::Value> = None;
        let mut out_buf = Zeroizing::new(String::with_capacity(raw.len()));

        for (idx, line) in raw_lines.iter().enumerate() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let Ok(mut disk_val) =
                serde_json::from_str::<serde_json::Value>(trimmed)
            else {
                out_buf.push_str(trimmed);
                out_buf.push('\n');
                continue;
            };

            let has_secret = disk_val
                .get("secret_key")
                .and_then(serde_json::Value::as_str)
                .is_some_and(|s| !s.is_empty());
            let prov_at = disk_val
                .get("provisioned_at")
                .and_then(serde_json::Value::as_u64)
                .unwrap_or(fallback_mtime);
            let is_expired = now_secs.saturating_sub(prov_at) > ttl_secs;

            if has_secret && is_expired {
                if let Some(obj) = disk_val.as_object_mut() {
                    if let Some(sk_v) = obj.get_mut("secret_key") {
                        zeroize_json_value(sk_v);
                        *sk_v = serde_json::Value::Null;
                    }
                    obj.insert(
                        "secret_key_burned".to_string(),
                        serde_json::Value::Bool(true),
                    );
                }
                dirty = true;
            }

            if Some(idx) == target_idx {
                let ret_val = disk_val.clone();
                if has_secret && !is_expired {
                    // Burn secret_key on disk immediately so it can only be retrieved once!
                    if let Some(obj) = disk_val.as_object_mut() {
                        if let Some(sk_v) = obj.get_mut("secret_key") {
                            zeroize_json_value(sk_v);
                            *sk_v = serde_json::Value::Null;
                        }
                        obj.insert(
                            "secret_key_burned".to_string(),
                            serde_json::Value::Bool(true),
                        );
                    }
                    dirty = true;
                }
                found_out = Some(ret_val);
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

        if dirty
            && let Err(e) = write_mode_0600_atomic(&results_path, out_buf.as_bytes())
        {
            if let Some(ref mut v) = found_out {
                zeroize_json_value(v);
            }
            return Err(e);
        }
        Ok(found_out)
    })
    .ok()
    .flatten()
}

/// Looks up and claims a provisioned order result in `<orders_path>.results.jsonl` by
/// `session_id` (or `event_id` / `invoice_id`), burning `secret_key` after the first read
/// and enforcing `S3NOMI_SECRET_TTL_SECS` (default 900s).
pub fn find_provisioned_result(
    orders_path: &str,
    session_id: &str,
) -> Option<serde_json::Value> {
    consume_provisioned_result_with_ttl(
        orders_path,
        session_id,
        resolve_secret_key_ttl_secs(),
        current_unix_secs(),
    )
}

/// Looks up a dead-lettered order in `<orders_path>.failed` by `session_id` (or `event_id` / `invoice_id`).
pub fn find_failed_order(
    orders_path: &str,
    session_id: &str,
) -> Option<serde_json::Value> {
    let sid = session_id.trim();
    if !is_valid_lookup_id(sid) {
        return None;
    }
    let failed_path = format!("{orders_path}.failed");
    let text = read_non_symlink_zeroizing(&failed_path).ok()?;
    for line in text.lines().rev() {
        let Ok(mut val) = serde_json::from_str::<serde_json::Value>(line.trim())
        else {
            continue;
        };
        if matches_lookup_id(&val, sid) {
            return Some(val);
        }
        zeroize_json_value(&mut val);
    }
    None
}

/// Looks up a pending order in `orders_path` (`orders.jsonl`) by `session_id` (or `event_id` / `invoice_id`).
pub fn find_pending_order(
    orders_path: &str,
    session_id: &str,
) -> Option<serde_json::Value> {
    let sid = session_id.trim();
    if !is_valid_lookup_id(sid) {
        return None;
    }
    let text = read_non_symlink_zeroizing(orders_path).ok()?;
    for line in text.lines().rev() {
        let Ok(mut val) = serde_json::from_str::<serde_json::Value>(line.trim())
        else {
            continue;
        };
        if matches_lookup_id(&val, sid) {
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
    async fn finds_pending_failed_and_one_time_burned_provisioned_orders() {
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
        assert!(find_provisioned_result(&path, "cs_lookup_1").is_none());

        let now = current_unix_secs();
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
        write_mode_0600_atomic(&results_path, format!("{prov_rec}\n").as_bytes()).unwrap();

        // First read returns the plaintext secret_key AND burns it from disk!
        let found1 = find_provisioned_result(&path, "cs_lookup_1").unwrap();
        assert_eq!(found1["access_key"], "AKIA1234567890ABCDEF");
        assert_eq!(
            found1["secret_key"],
            "0123456789abcdef0123456789abcdef01234567"
        );
        assert!(
            !std::fs::read_to_string(&results_path)
                .unwrap()
                .contains("0123456789abcdef0123456789abcdef01234567"),
            "results.jsonl on disk must immediately scrub secret_key after first read"
        );

        // Second read (replay) still finds the provisioned account metadata, but secret_key is null/burned!
        let found2 = find_provisioned_result(&path, "cs_lookup_1").unwrap();
        assert_eq!(found2["access_key"], "AKIA1234567890ABCDEF");
        assert!(found2["secret_key"].is_null());
        assert_eq!(found2["secret_key_burned"], true);

        // Unclaimed secret older than TTL is scrubbed without ever returning plaintext secret_key!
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
        let exp_found =
            consume_provisioned_result_with_ttl(&path, "cs_lookup_exp", 900, now).unwrap();
        assert!(exp_found["secret_key"].is_null());
        assert_eq!(exp_found["secret_key_burned"], true);
        assert!(
            !std::fs::read_to_string(&results_path)
                .unwrap()
                .contains("EXPIRED_SECRET_MUST_NEVER_BE_RETURNED_99")
        );

        // Dead-lettered order in `.failed` is detected by `find_failed_order`
        let fail_rec = serde_json::json!({
            "event_id": "evt_fail_1",
            "session_id": "cs_fail_1",
            "order_type": "topup"
        });
        write_mode_0600_atomic(&failed_path, format!("{fail_rec}\n").as_bytes()).unwrap();
        assert!(find_failed_order(&path, "cs_fail_1").is_some());
    }
}
