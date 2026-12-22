//! The periodic job that folds the lanes' rarity deltas into novelty's shared baseline and
//! keeps it in rsh-store (see [`super::shared`] for the hand-over protocol).
//!
//! Storage: rsh-store's keyed-document table, namespace `rsh-workers/novelty-baseline/<name>`,
//! the baseline's JSON ([`rsh_novelty::Baseline::to_json`]) in chunks `b<generation>.<n>` and a
//! head record written last under compare-and-set, so a stored baseline is complete or
//! invisible and two writers never interleave (the loser reloads and merges again). Several
//! worker processes may share one baseline: contributor names (`<name>/lane-<i>.<epoch>`)
//! keep their deltas apart, and the baseline refuses a delta number it already merged.

use std::collections::{BTreeMap, VecDeque};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use bytes::Bytes;
use parking_lot::Mutex;
use rsh_base::Env;
use rsh_novelty::state::StateSnapshot;
use rsh_novelty::{Baseline, BaselineLimits, MemoryState, Millis, StateLimits};
use rsh_store::actor_state::{CasActorStateStore, CasOutcome};
use serde::{Deserialize, Serialize};
use tokio_util::sync::CancellationToken;

use super::baseline::SharedBaseline;
use super::shared::{BaselineSlot, DeltaSink};
use crate::error::WorkerError;
use crate::idempotency::sha256;

/// Value of the head record's `format`.
const HEAD_FORMAT: &str = "rsh-workers/novelty-baseline/1";
/// Most chunks of a stored baseline read back.
const MAX_CHUNKS: u32 = 1 << 16;
/// Attempts of a flush when another writer moved the head meanwhile.
const FLUSH_ATTEMPTS: usize = 4;

fn default_name() -> String {
    "workers".into()
}

/// `store.novelty_baseline`: the periodic baseline job (off by default).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct BaselineJobSettings {
    /// Run the job: lanes hand their deltas over and read the merged baseline.
    pub enabled: bool,
    /// Baseline name (`[A-Za-z0-9_-]{1,64}`): processes sharing one baseline use the same.
    #[serde(default = "default_name")]
    pub name: String,
    /// Time between merges, in milliseconds.
    pub interval_ms: u64,
    /// Chunk size of the stored baseline, in bytes (at most the store's value limit).
    pub chunk_bytes: usize,
    /// Deltas waiting for the next merge; beyond, lanes keep theirs and submit them later.
    pub max_queued: usize,
    /// rsh-novelty's caps on the baseline (contributors tracked, JSON size).
    pub limits: BaselineLimits,
}

impl Default for BaselineJobSettings {
    fn default() -> Self {
        Self {
            enabled: false,
            name: default_name(),
            interval_ms: 300_000,
            chunk_bytes: 1024 * 1024,
            max_queued: 4_096,
            limits: BaselineLimits::default(),
        }
    }
}

impl BaselineJobSettings {
    /// Checks the settings.
    pub fn validate(&self) -> Result<(), WorkerError> {
        let ok = !self.name.is_empty()
            && self.name.len() <= 64
            && self
                .name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-');
        if !ok {
            return Err(WorkerError::config(format!(
                "store.novelty_baseline.name {:?}: expected [A-Za-z0-9_-]{{1,64}}",
                self.name
            )));
        }
        if self.interval_ms < 1_000 {
            return Err(WorkerError::config(
                "store.novelty_baseline.interval_ms must be at least 1000",
            ));
        }
        if self.max_queued == 0 || self.max_queued > 1_000_000 {
            return Err(WorkerError::config(
                "store.novelty_baseline.max_queued must be in 1..=1000000",
            ));
        }
        if self.chunk_bytes < 1024 {
            return Err(WorkerError::config(
                "store.novelty_baseline.chunk_bytes must be at least 1024",
            ));
        }
        Ok(())
    }
}

#[derive(Serialize, Deserialize)]
struct Head {
    format: String,
    generation: u64,
    chunks: u32,
    len: u64,
    sha256: String,
    merges: u64,
    updated_at_ms: u64,
}

struct Queued {
    contributor: String,
    seq: u64,
    delta: StateSnapshot,
}

struct Loaded {
    baseline: Baseline,
    /// Revision of the head this baseline was read from or written as (`None`: not stored).
    revision: Option<i64>,
    generation: u64,
    chunks: u32,
}

/// What one merge did.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct FlushReport {
    /// Deltas merged.
    pub merged: u64,
    /// Deltas skipped as already merged.
    pub duplicates: u64,
    /// Deltas the baseline refused (logged, dropped).
    pub rejected: u64,
    /// Generation written (0: nothing to write).
    pub generation: u64,
    /// Bytes of the stored baseline.
    pub bytes: u64,
}

/// Counters of the job.
#[derive(Debug, Default)]
pub struct BaselineJobStats {
    /// Merges written.
    pub flushes: AtomicU64,
    /// Deltas merged.
    pub merged: AtomicU64,
    /// Deltas skipped as duplicates.
    pub duplicates: AtomicU64,
    /// Deltas refused.
    pub rejected: AtomicU64,
    /// Merges that failed (retried at the next interval).
    pub failures: AtomicU64,
    /// Submissions refused because the queue was full.
    pub queue_full: AtomicU64,
}

/// The periodic baseline job. Insert [`BaselineJob::sink`] in `Services` before the
/// pipeline starts, run [`BaselineJob::spawn`], and [`BaselineJob::flush`] once after the
/// pipeline drained.
pub struct BaselineJob {
    docs: Arc<dyn CasActorStateStore>,
    namespace: String,
    settings: BaselineJobSettings,
    chunk_bytes: usize,
    state_limits: StateLimits,
    env: Arc<dyn Env>,
    slot: BaselineSlot,
    queue: Mutex<VecDeque<Queued>>,
    stored: Mutex<BTreeMap<String, u64>>,
    current: Mutex<Option<Loaded>>,
    seed: Mutex<Option<MemoryState>>,
    flushing: tokio::sync::Mutex<()>,
    stats: BaselineJobStats,
}

impl std::fmt::Debug for BaselineJob {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BaselineJob")
            .field("namespace", &self.namespace)
            .field("stats", &self.stats)
            .finish_non_exhaustive()
    }
}

fn store_err(e: impl std::fmt::Display) -> WorkerError {
    WorkerError::config(format!("novelty baseline store: {e}"))
}

fn now_ms(env: &dyn Env) -> u64 {
    env.now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

enum FlushError {
    /// Another writer moved the head: reload and merge again.
    Moved,
    Other(WorkerError),
}

impl From<WorkerError> for FlushError {
    fn from(e: WorkerError) -> Self {
        FlushError::Other(e)
    }
}

impl BaselineJob {
    /// Opens the job: reads the stored baseline (if any) into the slot. `state_limits` are
    /// the lanes' rarity-state caps (`stages.novelty.engine.state`), used when no baseline is
    /// stored yet. Fails when the stored baseline is damaged (it is never overwritten
    /// silently).
    pub async fn open(
        docs: Arc<dyn CasActorStateStore>,
        settings: &BaselineJobSettings,
        state_limits: StateLimits,
        env: Arc<dyn Env>,
    ) -> Result<Arc<Self>, WorkerError> {
        settings.validate()?;
        let max = docs.limits().max_value_bytes;
        let job = Self {
            chunk_bytes: settings.chunk_bytes.clamp(1024, max.max(1024)),
            namespace: format!("rsh-workers/novelty-baseline/{}", settings.name),
            docs,
            settings: settings.clone(),
            state_limits,
            env,
            slot: BaselineSlot::default(),
            queue: Mutex::new(VecDeque::new()),
            stored: Mutex::new(BTreeMap::new()),
            current: Mutex::new(None),
            seed: Mutex::new(None),
            flushing: tokio::sync::Mutex::new(()),
            stats: BaselineJobStats::default(),
        };
        if let Some(loaded) = job.load().await? {
            job.publish(&loaded);
            *job.current.lock() = Some(loaded);
        }
        Ok(Arc::new(job))
    }

    /// The sink the lanes use (insert it in `Services`).
    pub fn sink(self: &Arc<Self>) -> Arc<dyn DeltaSink> {
        self.clone()
    }

    /// Counters.
    pub fn stats(&self) -> &BaselineJobStats {
        &self.stats
    }

    /// Prometheus text of the counters.
    pub fn render_metrics(&self) -> String {
        let s = &self.stats;
        let mut o = String::new();
        for (name, help, v) in [
            ("flushes_total", "Baseline merges written.", &s.flushes),
            ("merged_total", "Lane deltas merged.", &s.merged),
            (
                "duplicates_total",
                "Lane deltas skipped as already merged.",
                &s.duplicates,
            ),
            (
                "rejected_total",
                "Lane deltas the baseline refused.",
                &s.rejected,
            ),
            (
                "failures_total",
                "Baseline merges that failed.",
                &s.failures,
            ),
            (
                "queue_full_total",
                "Submissions refused: queue full.",
                &s.queue_full,
            ),
        ] {
            o.push_str(&format!(
                "# HELP rsh_workers_novelty_baseline_{name} {help}\n# TYPE rsh_workers_novelty_baseline_{name} counter\nrsh_workers_novelty_baseline_{name} {}\n",
                v.load(Ordering::Relaxed)
            ));
        }
        o
    }

    /// Runs [`BaselineJob::flush`] every `interval_ms` until `cancel`.
    pub fn spawn(self: Arc<Self>, cancel: CancellationToken) -> tokio::task::JoinHandle<()> {
        let every = Duration::from_millis(self.settings.interval_ms);
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = cancel.cancelled() => break,
                    _ = tokio::time::sleep(every) => {}
                }
                if let Err(e) = self.flush().await {
                    tracing::warn!(error = %e, "novelty baseline merge failed; retried later");
                }
            }
        })
    }

    fn contributor(&self, lane: &str) -> String {
        format!("{}/{lane}", self.settings.name)
    }

    /// Makes `loaded` the baseline the lanes read and records what it covers.
    fn publish(&self, loaded: &Loaded) {
        let state: SharedBaseline = Arc::new(loaded.baseline.state().clone());
        self.slot.set(Some(state));
        let mut stored = self.stored.lock();
        for (k, c) in loaded.baseline.contributors() {
            let e = stored.entry(k.clone()).or_insert(0);
            *e = (*e).max(c.last_seq);
        }
    }

    async fn head(&self) -> Result<Option<(Head, i64)>, WorkerError> {
        let Some(e) = self
            .docs
            .get_entry(&self.namespace, "head")
            .await
            .map_err(store_err)?
        else {
            return Ok(None);
        };
        let head: Head = serde_json::from_slice(&e.value)
            .map_err(|err| store_err(format!("{}: damaged head: {err}", self.namespace)))?;
        if head.format != HEAD_FORMAT {
            return Err(store_err(format!(
                "{}: head format {:?} (expected {HEAD_FORMAT:?})",
                self.namespace, head.format
            )));
        }
        Ok(Some((head, e.revision)))
    }

    /// Reads the stored baseline.
    async fn load(&self) -> Result<Option<Loaded>, WorkerError> {
        let Some((head, revision)) = self.head().await? else {
            return Ok(None);
        };
        let len = usize::try_from(head.len).unwrap_or(usize::MAX);
        if len > self.settings.limits.max_json_bytes || head.chunks > MAX_CHUNKS {
            return Err(store_err(format!(
                "{}: stored baseline of {} bytes in {} chunks exceeds the limits",
                self.namespace, head.len, head.chunks
            )));
        }
        let mut bytes = Vec::with_capacity(len);
        for n in 0..head.chunks {
            let key = format!("b{}.{n}", head.generation);
            let chunk = self
                .docs
                .get(&self.namespace, &key)
                .await
                .map_err(store_err)?
                .ok_or_else(|| store_err(format!("{}: chunk {key} missing", self.namespace)))?;
            if bytes.len().saturating_add(chunk.len()) > len {
                return Err(store_err(format!(
                    "{}: chunks longer than the head says",
                    self.namespace
                )));
            }
            bytes.extend_from_slice(&chunk);
        }
        if bytes.len() != len || hex::encode(sha256(&bytes)) != head.sha256 {
            return Err(store_err(format!(
                "{}: stored baseline digest mismatch",
                self.namespace
            )));
        }
        let baseline = Baseline::from_json(&bytes, self.settings.limits.clone())
            .map_err(|e| store_err(format!("{}: {e}", self.namespace)))?;
        Ok(Some(Loaded {
            baseline,
            revision: Some(revision),
            generation: head.generation,
            chunks: head.chunks,
        }))
    }

    /// Merges every queued delta into the stored baseline and publishes it. Deltas stay
    /// queued when the store fails.
    pub async fn flush(&self) -> Result<FlushReport, WorkerError> {
        let _one = self.flushing.lock().await;
        let batch: Vec<Queued> = self.queue.lock().drain(..).collect();
        if batch.is_empty() {
            return Ok(FlushReport::default());
        }
        let mut last = None;
        for _ in 0..FLUSH_ATTEMPTS {
            match self.try_flush(&batch).await {
                Ok(r) => {
                    let s = &self.stats;
                    s.flushes.fetch_add(1, Ordering::Relaxed);
                    s.merged.fetch_add(r.merged, Ordering::Relaxed);
                    s.duplicates.fetch_add(r.duplicates, Ordering::Relaxed);
                    s.rejected.fetch_add(r.rejected, Ordering::Relaxed);
                    return Ok(r);
                }
                Err(FlushError::Moved) => {
                    *self.current.lock() = None;
                    last = Some(store_err(format!(
                        "{}: the head kept moving (another writer)",
                        self.namespace
                    )));
                }
                Err(FlushError::Other(e)) => {
                    *self.current.lock() = None;
                    last = Some(e);
                    break;
                }
            }
        }
        self.stats.failures.fetch_add(1, Ordering::Relaxed);
        // Put the batch back in front, in order, within the queue's bound.
        {
            let mut q = self.queue.lock();
            for item in batch.into_iter().rev() {
                if q.len() >= self.settings.max_queued {
                    break;
                }
                q.push_front(item);
            }
        }
        Err(last.unwrap_or_else(|| store_err("merge failed")))
    }

    async fn try_flush(&self, batch: &[Queued]) -> Result<FlushReport, FlushError> {
        let head = self.head().await?;
        let held = self.current.lock().take();
        let mut loaded = match (held, &head) {
            (Some(c), h) if c.revision == h.as_ref().map(|(_, r)| *r) => c,
            (_, Some(_)) => match self.load().await? {
                Some(l) => l,
                None => return Err(FlushError::Moved),
            },
            (_, None) => {
                // Cloned: the seed must survive a failed write.
                let state = self
                    .seed
                    .lock()
                    .clone()
                    .unwrap_or_else(|| MemoryState::new(self.state_limits.clone()));
                Loaded {
                    baseline: Baseline::from_state(state, self.settings.limits.clone()),
                    revision: None,
                    generation: 0,
                    chunks: 0,
                }
            }
        };
        let mut report = FlushReport::default();
        let at = Millis(now_ms(self.env.as_ref()));
        for q in batch {
            let name = self.contributor(&q.contributor);
            let done = loaded
                .baseline
                .contributors()
                .get(&name)
                .is_some_and(|c| q.seq <= c.last_seq);
            if done {
                report.duplicates = report.duplicates.saturating_add(1);
                continue;
            }
            match loaded.baseline.merge_delta(&name, q.seq, &q.delta, at) {
                Ok(_) => report.merged = report.merged.saturating_add(1),
                Err(e) => {
                    tracing::warn!(contributor = %name, seq = q.seq, error = %e,
                        "novelty baseline refused a lane delta; dropped");
                    report.rejected = report.rejected.saturating_add(1);
                    // Released: the lane must not keep resubmitting it.
                    let mut stored = self.stored.lock();
                    let e = stored.entry(name).or_insert(0);
                    *e = (*e).max(q.seq);
                }
            }
        }
        let bytes = loaded
            .baseline
            .to_json()
            .map_err(|e| WorkerError::config(format!("novelty baseline encoding: {e}")))?;
        if bytes.len() > self.settings.limits.max_json_bytes {
            return Err(FlushError::Other(store_err(format!(
                "baseline of {} bytes exceeds max_json_bytes {}",
                bytes.len(),
                self.settings.limits.max_json_bytes
            ))));
        }
        let generation = loaded.generation.saturating_add(1);
        let chunks: Vec<&[u8]> = bytes.chunks(self.chunk_bytes).collect();
        let count = u32::try_from(chunks.len())
            .ok()
            .filter(|n| *n <= MAX_CHUNKS)
            .ok_or_else(|| FlushError::Other(store_err("baseline needs too many chunks")))?;
        for (n, c) in chunks.iter().enumerate() {
            self.docs
                .put(
                    &self.namespace,
                    &format!("b{generation}.{n}"),
                    Bytes::copy_from_slice(c),
                    None,
                )
                .await
                .map_err(store_err)?;
        }
        let head_doc = Head {
            format: HEAD_FORMAT.into(),
            generation,
            chunks: count,
            len: bytes.len() as u64,
            sha256: hex::encode(sha256(&bytes)),
            merges: loaded.baseline.merges(),
            updated_at_ms: at.0,
        };
        let head_bytes = serde_json::to_vec(&head_doc).map_err(store_err)?;
        let outcome = self
            .docs
            .compare_and_set(
                &self.namespace,
                "head",
                loaded.revision,
                Bytes::from(head_bytes),
                None,
            )
            .await
            .map_err(store_err)?;
        let revision = match outcome {
            CasOutcome::Applied { revision } => revision,
            CasOutcome::Conflict { .. } => {
                for n in 0..count {
                    let _ = self
                        .docs
                        .delete(&self.namespace, &format!("b{generation}.{n}"))
                        .await;
                }
                return Err(FlushError::Moved);
            }
        };
        for n in 0..loaded.chunks {
            let _ = self
                .docs
                .delete(&self.namespace, &format!("b{}.{n}", loaded.generation))
                .await;
        }
        loaded.revision = Some(revision);
        loaded.generation = generation;
        loaded.chunks = count;
        // Slot first, then the stored numbers: a lane drops a pending layer only once the
        // baseline it reads covers it.
        self.publish(&loaded);
        report.generation = generation;
        report.bytes = bytes.len() as u64;
        *self.current.lock() = Some(loaded);
        *self.seed.lock() = None;
        Ok(report)
    }
}

impl DeltaSink for BaselineJob {
    fn submit(&self, contributor: &str, seq: u64, delta: StateSnapshot) -> bool {
        let mut q = self.queue.lock();
        if q.len() >= self.settings.max_queued {
            self.stats.queue_full.fetch_add(1, Ordering::Relaxed);
            return false;
        }
        q.push_back(Queued {
            contributor: contributor.to_owned(),
            seq,
            delta,
        });
        true
    }

    fn stored_through(&self, contributor: &str) -> u64 {
        self.stored
            .lock()
            .get(&self.contributor(contributor))
            .copied()
            .unwrap_or(0)
    }

    fn slot(&self) -> BaselineSlot {
        self.slot.clone()
    }

    fn seed(&self, baseline: &SharedBaseline) {
        if self.current.lock().is_some() {
            return;
        }
        let mut seed = self.seed.lock();
        if seed.is_some() {
            return;
        }
        match MemoryState::restore(baseline.snapshot()) {
            Ok(s) => {
                *seed = Some(s);
                if self.slot.get().is_none() {
                    self.slot.set(Some(baseline.clone()));
                }
            }
            Err(e) => {
                tracing::warn!(error = %e, "novelty: the configured baseline cannot seed the shared one")
            }
        }
    }
}
