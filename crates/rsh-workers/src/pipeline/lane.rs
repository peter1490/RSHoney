//! One lane: the stages of a segment, run in order on the items routed to it.
//!
//! Every stage call runs under its time budget with panics contained. Failures follow the
//! stage's policy (retry, then skip with an annotation or quarantine); a panic quarantines the
//! item. The lane always answers each input with exactly one output.

use std::panic::AssertUnwindSafe;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Instant;

use futures::FutureExt;
use rsh_base::Env;
use tokio::sync::{mpsc, watch};

use super::merge::{LaneOut, Msg};
use crate::item::{ItemKind, WorkItem};
use crate::metrics::{Metrics, StageStats};
use crate::stage::{LaneInfo, OnFailure, Stage, StageContext, StageError, StageSpec};
use crate::state::StageState;

/// Most carriers one stage call may emit; beyond, they are dropped and counted.
pub(crate) const MAX_EMIT_PER_CALL: usize = 100_000;

pub(crate) struct LaneStage {
    pub spec: StageSpec,
    pub stats: Arc<StageStats>,
    pub inst: Box<dyn Stage>,
}

/// A snapshot (or its failure) sent by a lane at a barrier.
#[derive(Debug)]
pub(crate) struct SnapshotMsg {
    pub barrier: u64,
    pub states: Result<Vec<StageState>, String>,
}

pub(crate) struct Lane {
    pub info: LaneInfo,
    pub stages: Vec<LaneStage>,
    pub env: Arc<dyn Env>,
    pub metrics: Arc<Metrics>,
    /// The latest committed checkpoint (0: none yet), announced by the commit task.
    pub committed: watch::Receiver<u64>,
    /// The latest checkpoint announced to the stages.
    pub announced: u64,
    /// The latest barrier snapshotted.
    pub last_barrier: u64,
    /// Whether the commit task can still announce.
    pub commit_open: bool,
}

/// Longest wait, when the input ends, for the final checkpoint to be announced before the
/// stages are shut down.
const FINAL_COMMIT_WAIT: std::time::Duration = std::time::Duration::from_secs(30);

fn panic_text(p: &(dyn std::any::Any + Send)) -> String {
    if let Some(s) = p.downcast_ref::<&str>() {
        (*s).to_owned()
    } else if let Some(s) = p.downcast_ref::<String>() {
        s.clone()
    } else {
        "panic".to_owned()
    }
}

enum Failure {
    Timeout,
    Panic(String),
    Error(StageError),
}

impl Lane {
    pub async fn run(
        mut self,
        mut rx: mpsc::Receiver<Msg>,
        tx: mpsc::Sender<LaneOut>,
        snapshots: mpsc::Sender<SnapshotMsg>,
    ) -> Result<(), String> {
        loop {
            let msg = if self.commit_open {
                tokio::select! {
                    biased;
                    changed = self.committed.changed() => {
                        match changed {
                            Ok(()) => self.announce().await,
                            // The commit task is gone: no more announcements.
                            Err(_) => self.commit_open = false,
                        }
                        continue;
                    }
                    m = rx.recv() => match m {
                        Some(m) => m,
                        None => break,
                    },
                }
            } else {
                match rx.recv().await {
                    Some(m) => m,
                    None => break,
                }
            };
            let out = match msg {
                Msg::Item(item) => LaneOut::Items(self.process(*item).await),
                Msg::Tick { seq, floor } => LaneOut::Tick {
                    seq,
                    floor,
                    items: self.tick(seq, floor).await,
                },
                Msg::Barrier(b) => {
                    self.before_snapshot(b.id);
                    self.last_barrier = self.last_barrier.max(b.id);
                    let states = self.snapshot();
                    snapshots
                        .send(SnapshotMsg {
                            barrier: b.id,
                            states,
                        })
                        .await
                        .map_err(|_| "commit task stopped".to_owned())?;
                    LaneOut::Barrier(b)
                }
            };
            if tx.send(out).await.is_err() {
                break;
            }
        }
        // Draining: the final checkpoint is announced before the stages shut down, so a stage
        // can release what it committed (bounded; the commit task ending stops the wait).
        let deadline = tokio::time::Instant::now() + FINAL_COMMIT_WAIT;
        while *self.committed.borrow() < self.last_barrier {
            match tokio::time::timeout_at(deadline, self.committed.changed()).await {
                Ok(Ok(())) => {}
                _ => break,
            }
        }
        self.announce().await;
        for s in &mut self.stages {
            s.inst.shutdown().await;
        }
        Ok(())
    }

    /// Tells every stage about the latest committed checkpoint, once.
    async fn announce(&mut self) {
        let id = *self.committed.borrow_and_update();
        if id <= self.announced {
            return;
        }
        self.announced = id;
        for st in &mut self.stages {
            let res = AssertUnwindSafe(st.inst.on_checkpoint_committed(id))
                .catch_unwind()
                .await;
            if let Err(p) = res {
                st.stats.panics.fetch_add(1, Ordering::Relaxed);
                tracing::error!(stage = st.spec.name, lane = self.info.lane, panic = %crate::item::sanitize_detail(&panic_text(p.as_ref())), "checkpoint hook panicked");
            }
        }
    }

    fn before_snapshot(&mut self, id: u64) {
        for st in &mut self.stages {
            let r = std::panic::catch_unwind(AssertUnwindSafe(|| st.inst.before_snapshot(id)));
            if let Err(p) = r {
                st.stats.panics.fetch_add(1, Ordering::Relaxed);
                tracing::error!(stage = st.spec.name, lane = self.info.lane, panic = %crate::item::sanitize_detail(&panic_text(p.as_ref())), "before_snapshot panicked");
            }
        }
    }

    fn eligible(spec: &StageSpec, item: &WorkItem) -> bool {
        item.is_active() && (item.kind == ItemKind::Event || spec.sees_carriers)
    }

    async fn process(&mut self, item: WorkItem) -> Vec<WorkItem> {
        let mut list: Vec<(WorkItem, usize)> = vec![(item, 0)];
        for s in 0..self.stages.len() {
            let mut next = Vec::with_capacity(list.len());
            for (mut it, start) in list {
                let mut emitted = Vec::new();
                let call = start <= s
                    && self
                        .stages
                        .get(s)
                        .is_some_and(|st| Self::eligible(&st.spec, &it));
                if call {
                    emitted = self.call(s, &mut it).await;
                }
                next.push((it, start));
                next.extend(emitted.into_iter().map(|c| (c, s + 1)));
            }
            list = next;
        }
        list.into_iter().map(|(i, _)| i).collect()
    }

    async fn tick(&mut self, seq: u64, floor: i64) -> Vec<WorkItem> {
        let mut list: Vec<(WorkItem, usize)> = Vec::new();
        for s in 0..self.stages.len() {
            let mut next = Vec::with_capacity(list.len());
            for (mut it, start) in list {
                let mut emitted = Vec::new();
                let call = start <= s
                    && self
                        .stages
                        .get(s)
                        .is_some_and(|st| Self::eligible(&st.spec, &it));
                if call {
                    emitted = self.call(s, &mut it).await;
                }
                next.push((it, start));
                next.extend(emitted.into_iter().map(|c| (c, s + 1)));
            }
            list = next;
            let emitted = self.call_tick(s, seq, floor).await;
            list.extend(emitted.into_iter().map(|c| (c, s + 1)));
        }
        list.into_iter().map(|(i, _)| i).collect()
    }

    async fn call_tick(&mut self, s: usize, seq: u64, floor: i64) -> Vec<WorkItem> {
        let Some(st) = self.stages.get_mut(s) else {
            return Vec::new();
        };
        st.stats.ticks.fetch_add(1, Ordering::Relaxed);
        let mut cx = StageContext::new(st.spec.name, self.info, &self.env, &self.metrics, seq);
        cx.tick_floor_ms = floor;
        let res = tokio::time::timeout(
            st.spec.budget.saturating_mul(4),
            AssertUnwindSafe(st.inst.on_tick(&mut cx)).catch_unwind(),
        )
        .await;
        match res {
            Ok(Ok(Ok(()))) => {}
            Ok(Ok(Err(e))) => {
                st.stats.failures.fetch_add(1, Ordering::Relaxed);
                tracing::warn!(stage = st.spec.name, lane = self.info.lane, error = %e, "tick failed");
            }
            Ok(Err(p)) => {
                st.stats.panics.fetch_add(1, Ordering::Relaxed);
                tracing::error!(stage = st.spec.name, lane = self.info.lane, panic = %crate::item::sanitize_detail(&panic_text(p.as_ref())), "tick panicked");
            }
            Err(_) => {
                st.stats.timeouts.fetch_add(1, Ordering::Relaxed);
                tracing::warn!(
                    stage = st.spec.name,
                    lane = self.info.lane,
                    "tick over budget"
                );
            }
        }
        let mut emitted = cx.emitted;
        if emitted.len() > MAX_EMIT_PER_CALL {
            emitted.truncate(MAX_EMIT_PER_CALL);
            self.metrics.stage_counter(st.spec.name, "emit_dropped", 1);
        }
        emitted
    }

    /// Calls stage `s` on `item` with the failure policy; returns the carriers it emitted.
    async fn call(&mut self, s: usize, item: &mut WorkItem) -> Vec<WorkItem> {
        let Some(st) = self.stages.get_mut(s) else {
            return Vec::new();
        };
        let policy = st.spec.on_failure;
        let name = st.spec.name;
        let mut attempt: u32 = 0;
        loop {
            st.stats
                .items
                .fetch_add(u64::from(attempt == 0), Ordering::Relaxed);
            let mut cx = StageContext::new(name, self.info, &self.env, &self.metrics, item.seq);
            let started = Instant::now();
            let res = tokio::time::timeout(
                st.spec.budget,
                AssertUnwindSafe(st.inst.process(item, &mut cx)).catch_unwind(),
            )
            .await;
            st.stats.latency.observe(started.elapsed());
            let failure = match res {
                Ok(Ok(Ok(()))) => {
                    let mut emitted = cx.emitted;
                    if emitted.len() > MAX_EMIT_PER_CALL {
                        emitted.truncate(MAX_EMIT_PER_CALL);
                        self.metrics.stage_counter(name, "emit_dropped", 1);
                    }
                    return emitted;
                }
                Ok(Ok(Err(e))) => Failure::Error(e),
                Ok(Err(p)) => Failure::Panic(panic_text(p.as_ref())),
                Err(_) => Failure::Timeout,
            };
            // Whatever the call emitted before failing is discarded.
            let retryable = matches!(
                failure,
                Failure::Timeout | Failure::Error(StageError::Retryable(_))
            );
            if retryable && attempt < policy.retries {
                attempt += 1;
                st.stats.retries.fetch_add(1, Ordering::Relaxed);
                if matches!(failure, Failure::Timeout) {
                    st.stats.timeouts.fetch_add(1, Ordering::Relaxed);
                }
                if !policy.backoff.is_zero() {
                    tokio::time::sleep(policy.backoff).await;
                }
                continue;
            }
            st.stats.failures.fetch_add(1, Ordering::Relaxed);
            let (code, detail, force_quarantine) = match failure {
                Failure::Timeout => {
                    st.stats.timeouts.fetch_add(1, Ordering::Relaxed);
                    (
                        "stage_timeout".to_owned(),
                        format!("over budget of {:?}", st.spec.budget),
                        false,
                    )
                }
                Failure::Panic(text) => {
                    st.stats.panics.fetch_add(1, Ordering::Relaxed);
                    tracing::error!(stage = name, lane = self.info.lane, key = %item.key, panic = %crate::item::sanitize_detail(&text), "stage panicked; item quarantined");
                    ("stage_panicked".to_owned(), format!("panic: {text}"), true)
                }
                Failure::Error(StageError::Quarantine { code, detail }) => {
                    (crate::metrics::label_safe(&code), detail, true)
                }
                Failure::Error(e) => ("stage_failed".to_owned(), e.to_string(), false),
            };
            if force_quarantine || policy.then == OnFailure::Quarantine {
                st.stats.quarantined.fetch_add(1, Ordering::Relaxed);
                item.quarantine(name, &code, detail);
            } else {
                st.stats.skipped.fetch_add(1, Ordering::Relaxed);
                item.annotations.skipped.push(name.to_owned());
                item.annotations
                    .flag(name, "stage_skipped", Some(format!("{code}: {detail}")));
            }
            return Vec::new();
        }
    }

    fn snapshot(&self) -> Result<Vec<StageState>, String> {
        let mut out = Vec::new();
        for st in &self.stages {
            let r = std::panic::catch_unwind(AssertUnwindSafe(|| st.inst.snapshot()));
            match r {
                Ok(Ok(Some(data))) => out.push(StageState {
                    stage: st.spec.name.to_owned(),
                    lane: self.info.lane,
                    lanes: self.info.lanes,
                    data,
                }),
                Ok(Ok(None)) => {}
                Ok(Err(e)) => return Err(format!("{}: {e}", st.spec.name)),
                Err(p) => {
                    return Err(format!(
                        "{}: snapshot panicked: {}",
                        st.spec.name,
                        crate::item::sanitize_detail(&panic_text(p.as_ref()))
                    ));
                }
            }
        }
        Ok(out)
    }
}
