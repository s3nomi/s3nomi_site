//! Provisioning queue: a single writer task appends paid orders to a JSONL
//! file. All webhook handlers send records through one channel, so concurrent
//! webhooks can never interleave partial lines, and duplicate Stripe event
//! deliveries are ignored (idempotent).

use std::collections::HashSet;
use std::path::Path;

use tokio::io::AsyncWriteExt;
use tokio::sync::{mpsc, oneshot};

struct Job {
    event_id: String,
    session_id: Option<String>,
    line: String,
    reply: oneshot::Sender<Result<(), String>>,
}

#[derive(Clone)]
pub struct OrderQueue {
    tx: mpsc::Sender<Job>,
}

impl OrderQueue {
    /// Opens (creating if needed) the orders file and starts the writer task.
    /// Event ids and checkout session ids already present in the file are remembered
    /// so retries of the same Stripe event or checkout session are not recorded twice.
    pub async fn spawn(path: &str) -> Result<Self, String> {
        if let Some(dir) = Path::new(path).parent().filter(|d| !d.as_os_str().is_empty()) {
            tokio::fs::create_dir_all(dir)
                .await
                .map_err(|e| format!("cannot create {}: {e}", dir.display()))?;
        }

        let mut seen: HashSet<String> = HashSet::new();
        let mut seen_sessions: HashSet<String> = HashSet::new();
        if let Ok(text) = tokio::fs::read_to_string(path).await {
            for line in text.lines() {
                if let Ok(v) = serde_json::from_str::<serde_json::Value>(line) {
                    if let Some(id) = v["event_id"].as_str().map(str::trim).filter(|s| !s.is_empty()) {
                        seen.insert(id.to_owned());
                    }
                    if let Some(sid) = v["session_id"].as_str().map(str::trim).filter(|s| !s.is_empty()) {
                        seen_sessions.insert(sid.to_owned());
                    }
                }
            }
        }

        let mut file = tokio::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
            .await
            .map_err(|e| format!("cannot open orders file {path}: {e}"))?;

        let (tx, mut rx) = mpsc::channel::<Job>(256);
        tokio::spawn(async move {
            while let Some(job) = rx.recv().await {
                let already_seen = seen.contains(&job.event_id)
                    || job
                        .session_id
                        .as_deref()
                        .is_some_and(|sid| seen_sessions.contains(sid));
                let result = if already_seen {
                    Ok(())
                } else {
                    let write = async {
                        file.write_all(job.line.as_bytes()).await?;
                        file.sync_data().await
                    };
                    match write.await {
                        Ok(()) => {
                            seen.insert(job.event_id.clone());
                            if let Some(sid) = job.session_id {
                                seen_sessions.insert(sid);
                            }
                            Ok(())
                        }
                        Err(e) => Err(e.to_string()),
                    }
                };
                let _ = job.reply.send(result);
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
        let line = format!("{record}\n");
        self.tx
            .send(Job {
                event_id,
                session_id,
                line,
                reply,
            })
            .await
            .map_err(|_| "order writer stopped".to_string())?;
        rx.await.map_err(|_| "order writer dropped reply".to_string())?
    }
}

/// Looks up a provisioned order result in `<orders_path>.results.jsonl` by `session_id` (or `event_id`).
pub fn find_provisioned_result(
    orders_path: &str,
    session_id: &str,
) -> Option<serde_json::Value> {
    let sid = session_id.trim();
    if sid.is_empty() {
        return None;
    }
    let results_path = format!("{orders_path}.results.jsonl");
    let text = std::fs::read_to_string(&results_path).ok()?;
    for line in text.lines().rev() {
        let Ok(val) = serde_json::from_str::<serde_json::Value>(line.trim()) else {
            continue;
        };
        if val["session_id"].as_str().map(str::trim) == Some(sid)
            || val["event_id"].as_str().map(str::trim) == Some(sid)
        {
            return Some(val);
        }
    }
    None
}

/// Looks up a pending order in `orders_path` (`orders.jsonl`) by `session_id` (or `event_id`).
pub fn find_pending_order(
    orders_path: &str,
    session_id: &str,
) -> Option<serde_json::Value> {
    let sid = session_id.trim();
    if sid.is_empty() {
        return None;
    }
    let text = std::fs::read_to_string(orders_path).ok()?;
    for line in text.lines().rev() {
        let Ok(val) = serde_json::from_str::<serde_json::Value>(line.trim()) else {
            continue;
        };
        if val["session_id"].as_str().map(str::trim) == Some(sid)
            || val["event_id"].as_str().map(str::trim) == Some(sid)
        {
            return Some(val);
        }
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
        p.to_string_lossy().into_owned()
    }

    #[tokio::test]
    async fn concurrent_appends_stay_one_record_per_line() {
        let path = tmp("concurrent");
        let q = OrderQueue::spawn(&path).await.unwrap();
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
    async fn duplicate_events_are_ignored_even_across_restarts() {
        let path = tmp("dedupe");
        let rec = serde_json::json!({"event_id": "evt_1"});
        let q = OrderQueue::spawn(&path).await.unwrap();
        q.append("evt_1".into(), &rec).await.unwrap();
        q.append("evt_1".into(), &rec).await.unwrap();
        drop(q);
        let q2 = OrderQueue::spawn(&path).await.unwrap();
        q2.append("evt_1".into(), &rec).await.unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap().lines().count(), 1);
    }

    #[tokio::test]
    async fn finds_pending_and_provisioned_orders_by_session_id() {
        let path = tmp("lookup");
        let results_path = format!("{path}.results.jsonl");
        let _ = std::fs::remove_file(&results_path);
        let q = OrderQueue::spawn(&path).await.unwrap();
        let pending_rec = serde_json::json!({
            "event_id": "evt_lookup_1",
            "session_id": "cs_lookup_1",
            "order_type": "subscription"
        });
        q.append("evt_lookup_1".into(), &pending_rec).await.unwrap();

        assert!(find_pending_order(&path, "cs_lookup_1").is_some());
        assert!(find_provisioned_result(&path, "cs_lookup_1").is_none());

        let prov_rec = serde_json::json!({
            "event_id": "evt_lookup_1",
            "session_id": "cs_lookup_1",
            "order_type": "subscription",
            "tenant_id": "cus_lookup_1",
            "bucket": "s3nomi-cus-lookup-1",
            "access_key": "AKIA1234567890ABCDEF",
            "secret_key": "0123456789abcdef0123456789abcdef01234567",
            "endpoint_url": "https://s3.s3nomi.com",
            "quota_gb": 100
        });
        std::fs::write(&results_path, format!("{prov_rec}\n")).unwrap();

        let found = find_provisioned_result(&path, "cs_lookup_1").unwrap();
        assert_eq!(found["access_key"], "AKIA1234567890ABCDEF");
        assert_eq!(
            found["secret_key"],
            "0123456789abcdef0123456789abcdef01234567"
        );
    }
}
