//! The durable delivery ledger: publications confirmed delivered, recorded as soon as the
//! destination confirms them, outside the checkpoint.
//!
//! The outbox's own record of deliveries travels in the stage snapshot, so a delivery
//! confirmed after the last checkpoint is forgotten by a crash and the publication would be
//! sent again on restart. With a ledger in `Services` (`Arc<dyn DeliveryLedger>`), the stage
//! records each confirmed delivery at once and, after a restore, asks the ledger before it
//! submits anything restored: what the ledger shows delivered is not sent again. A send still
//! unconfirmed at the crash is sent again, with the same publication id (the downstream
//! idempotency key).
//!
//! [`StoreDeliveryLedger`] keeps the ledger in rsh-store's keyed-document table (kind
//! `delivery_ledger`, one document per publication id, written once).

use std::collections::BTreeSet;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use rsh_base::BoxFuture;
use serde_json::json;
use tokio::sync::mpsc;

use crate::sinks::store::{DocKind, DocMode, DocStore};

/// Ids looked up at once.
pub const MAX_LOOKUP: usize = 100_000;

/// A durable record of delivered publications.
pub trait DeliveryLedger: Send + Sync + 'static {
    /// Records that `ids` were delivered. Called from the delivery engine's log: must not
    /// block (queue the write).
    fn delivered(&self, ids: &[String]);

    /// Which of `ids` are recorded as delivered.
    fn lookup<'a>(&'a self, ids: &'a [String]) -> BoxFuture<'a, Result<BTreeSet<String>, String>>;
}

/// Counters of a [`StoreDeliveryLedger`].
#[derive(Debug, Default)]
pub struct LedgerStats {
    /// Ids written.
    pub written: AtomicU64,
    /// Ids not queued (queue full: the next checkpoint still covers them).
    pub dropped: AtomicU64,
    /// Writes that failed (the next checkpoint still covers them).
    pub failed: AtomicU64,
}

/// The ledger in rsh-store.
pub struct StoreDeliveryLedger {
    docs: DocStore,
    tx: mpsc::Sender<String>,
    stats: Arc<LedgerStats>,
}

impl std::fmt::Debug for StoreDeliveryLedger {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StoreDeliveryLedger")
            .finish_non_exhaustive()
    }
}

fn entity(id: &str) -> String {
    format!("publish/delivered/{id}")
}

impl StoreDeliveryLedger {
    /// A ledger writing through a background task (spawned on the current runtime) with a
    /// queue of `queue` ids.
    pub fn spawn(docs: DocStore, queue: usize) -> Arc<Self> {
        let (tx, mut rx) = mpsc::channel::<String>(queue.max(1));
        let stats = Arc::new(LedgerStats::default());
        let writer_docs = docs.clone();
        let writer_stats = stats.clone();
        tokio::spawn(async move {
            while let Some(id) = rx.recv().await {
                let e = entity(&id);
                let mut attempt = 0u32;
                loop {
                    match writer_docs
                        .put(
                            DocKind::DeliveryLedger,
                            &e,
                            &e,
                            DocMode::Once,
                            json!({ "publication_id": id }),
                        )
                        .await
                    {
                        Ok(_) => {
                            writer_stats.written.fetch_add(1, Ordering::Relaxed);
                            break;
                        }
                        Err(err) if err.is_retryable() && attempt < 5 => {
                            attempt += 1;
                            tokio::time::sleep(std::time::Duration::from_millis(
                                50u64 << attempt.min(6),
                            ))
                            .await;
                        }
                        Err(err) => {
                            writer_stats.failed.fetch_add(1, Ordering::Relaxed);
                            tracing::warn!(error = %err, "delivery ledger write failed; the next checkpoint covers it");
                            break;
                        }
                    }
                }
            }
        });
        Arc::new(Self { docs, tx, stats })
    }

    /// Counters.
    pub fn stats(&self) -> Arc<LedgerStats> {
        self.stats.clone()
    }
}

impl DeliveryLedger for StoreDeliveryLedger {
    fn delivered(&self, ids: &[String]) {
        for id in ids {
            if self.tx.try_send(id.clone()).is_err() {
                self.stats.dropped.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    fn lookup<'a>(&'a self, ids: &'a [String]) -> BoxFuture<'a, Result<BTreeSet<String>, String>> {
        Box::pin(async move {
            let mut out = BTreeSet::new();
            for id in ids.iter().take(MAX_LOOKUP) {
                match self.docs.get(DocKind::DeliveryLedger, &entity(id)).await {
                    Ok(Some(_)) => {
                        out.insert(id.clone());
                    }
                    Ok(None) => {}
                    Err(e) => return Err(e.to_string()),
                }
            }
            Ok(out)
        })
    }
}
