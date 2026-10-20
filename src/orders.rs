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
    line: String,
    reply: oneshot::Sender<Result<(), String>>,
}

#[derive(Clone)]
pub struct OrderQueue {
    tx: mpsc::Sender<Job>,
}

impl OrderQueue {
    /// Opens (creating if needed) the orders file and starts the writer task.
    /// Event ids already present in the file are remembered so retries of the
    /// same Stripe event are not recorded twice.
    pub async fn spawn(path: &str) -> Result<Self, String> {
        if let Some(dir) = Path::new(path).parent().filter(|d| !d.as_os_str().is_empty()) {
            tokio::fs::create_dir_all(dir)
                .await
                .map_err(|e| format!("cannot create {}: {e}", dir.display()))?;
        }

        let mut seen: HashSet<String> = HashSet::new();
        if let Ok(text) = tokio::fs::read_to_string(path).await {
            for line in text.lines() {
                if let Ok(v) = serde_json::from_str::<serde_json::Value>(line) {
                    if let Some(id) = v["event_id"].as_str() {
                        seen.insert(id.to_owned());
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
                let result = if seen.contains(&job.event_id) {
                    Ok(())
                } else {
                    let write = async {
                        file.write_all(job.line.as_bytes()).await?;
                        file.sync_data().await
                    };
                    match write.await {
                        Ok(()) => {
                            seen.insert(job.event_id.clone());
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
        let line = format!("{record}\n");
        self.tx
            .send(Job { event_id, line, reply })
            .await
            .map_err(|_| "order writer stopped".to_string())?;
        rx.await.map_err(|_| "order writer dropped reply".to_string())?
    }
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
}
