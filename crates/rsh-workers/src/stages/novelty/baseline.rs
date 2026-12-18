//! The rarity state of one lane: its own recent state, layered over a long-lived shared
//! baseline.
//!
//! The lane's [`MemoryState`] records every observation of the lane and is checkpointed in
//! the lane snapshot. The baseline is either fixed for the run (from `Services` or
//! `baseline_file`), or, with the baseline job, read through a [`BaselineSlot`] the job
//! replaces after each merge; in that case the deltas the lane split off and the job has not
//! stored yet stay readable as pending layers. Reads combine every layer:
//!
//! * counts and request totals add up (the baseline covers the time before the lane's state);
//! * distinct counts take the larger (sources and decoys cannot be united without the sets);
//! * first and last seen take the earliest and the latest;
//! * length baselines merge their running moments (Chan's parallel formula).
//!
//! With a fixed baseline the lanes need no locking and a restored lane rescores exactly as
//! before, provided the baseline is the same; its size counters are recorded in the snapshot
//! to detect a change.

use std::sync::Arc;

use rsh_novelty::features::length::{LengthBaselines, LengthStats};
use rsh_novelty::state::{Record, SourceView, StateCounters, StateSnapshot, TemplateView};
use rsh_novelty::{MemoryState, NoveltyState};

use super::shared::{BaselineSlot, PendingLayer, PendingLayers, is_empty};

/// A shared, read-only baseline handed in through `Services`. It is read on every request,
/// so it must answer from memory, and it must not change during a run.
pub type SharedBaseline = Arc<dyn NoveltyState + Sync>;

/// Where a lane's baseline comes from.
#[derive(Clone, Default)]
pub enum BaseRef {
    /// No baseline.
    #[default]
    None,
    /// Fixed for the run.
    Fixed(SharedBaseline),
    /// Replaced by the baseline job.
    Slot(BaselineSlot),
}

impl BaseRef {
    fn get(&self) -> Option<SharedBaseline> {
        match self {
            BaseRef::None => None,
            BaseRef::Fixed(b) => Some(b.clone()),
            BaseRef::Slot(s) => s.get(),
        }
    }
}

/// Lane state over an optional baseline.
pub struct Layered {
    local: MemoryState,
    base: BaseRef,
    /// Split-off deltas (only with the baseline job).
    pending: Option<PendingLayers>,
}

impl Layered {
    /// A lane state over `base`, with the pending deltas of the lane when the baseline job
    /// runs.
    pub fn new(local: MemoryState, base: BaseRef, pending: Option<PendingLayers>) -> Self {
        Self {
            local,
            base,
            pending,
        }
    }
}

fn min_opt<T: Ord + Copy>(a: Option<T>, b: Option<T>) -> Option<T> {
    match (a, b) {
        (Some(x), Some(y)) => Some(x.min(y)),
        (x, y) => x.or(y),
    }
}

fn max_opt<T: Ord + Copy>(a: Option<T>, b: Option<T>) -> Option<T> {
    match (a, b) {
        (Some(x), Some(y)) => Some(x.max(y)),
        (x, y) => x.or(y),
    }
}

/// Merges two running-moment summaries of `ln(1 + len)`.
fn merge_stats(a: &LengthStats, b: &LengthStats) -> LengthStats {
    let n = a.n.saturating_add(b.n);
    if n == 0 {
        return LengthStats::default();
    }
    if a.n == 0 {
        return *b;
    }
    if b.n == 0 {
        return *a;
    }
    let (na, nb, nn) = (a.n as f64, b.n as f64, n as f64);
    let delta = b.mean - a.mean;
    let mean = a.mean + delta * nb / nn;
    let m2 = a.m2 + b.m2 + delta * delta * na * nb / nn;
    if mean.is_finite() && m2.is_finite() {
        LengthStats { n, mean, m2 }
    } else {
        *a
    }
}

fn add_template(l: TemplateView, b: TemplateView) -> TemplateView {
    TemplateView {
        count: l.count.saturating_add(b.count),
        distinct_sources: l.distinct_sources.max(b.distinct_sources),
        distinct_decoys: l.distinct_decoys.max(b.distinct_decoys),
        first_seen: min_opt(l.first_seen, b.first_seen),
        last_seen: max_opt(l.last_seen, b.last_seen),
        max_score: l.max_score.max(b.max_score),
        in_table: l.in_table || b.in_table,
    }
}

fn add_source(l: SourceView, b: SourceView) -> SourceView {
    SourceView {
        requests: l.requests.saturating_add(b.requests),
        distinct_templates: l.distinct_templates.max(b.distinct_templates),
        distinct_decoys: l.distinct_decoys.max(b.distinct_decoys),
        first_seen: min_opt(l.first_seen, b.first_seen),
        last_seen: max_opt(l.last_seen, b.last_seen),
    }
}

fn add_baselines(l: &mut LengthBaselines, other: LengthBaselines) {
    for (k, b) in other {
        let merged = match l.get(&k) {
            Some(a) => merge_stats(a, &b),
            None => b,
        };
        l.insert(k, merged);
    }
}

impl NoveltyState for Layered {
    fn template(&self, product: &str, template: &str) -> TemplateView {
        let mut v = self.local.template(product, template);
        if let Some(p) = &self.pending {
            for layer in &p.read().layers {
                v = add_template(v, layer.state.template(product, template));
            }
        }
        if let Some(base) = self.base.get() {
            v = add_template(v, base.template(product, template));
        }
        v
    }

    fn source(&self, source: &str) -> SourceView {
        let mut v = self.local.source(source);
        if let Some(p) = &self.pending {
            for layer in &p.read().layers {
                v = add_source(v, layer.state.source(source));
            }
        }
        if let Some(base) = self.base.get() {
            v = add_source(v, base.source(source));
        }
        v
    }

    fn baselines(&self, route: &str) -> LengthBaselines {
        let mut l = self.local.baselines(route);
        if let Some(p) = &self.pending {
            for layer in &p.read().layers {
                add_baselines(&mut l, layer.state.baselines(route));
            }
        }
        if let Some(base) = self.base.get() {
            add_baselines(&mut l, base.baselines(route));
        }
        l
    }

    fn record(&mut self, rec: &Record<'_>) {
        self.local.record(rec);
    }

    fn note_score(&mut self, product: &str, template: &str, score: f64) {
        self.local.note_score(product, template, score);
    }

    fn set_protected(&mut self, product: &str, template: &str, protected: bool) {
        self.local.set_protected(product, template, protected);
    }

    fn counters(&self) -> StateCounters {
        self.local.counters()
    }

    fn snapshot(&self) -> StateSnapshot {
        self.local.snapshot()
    }

    /// Splits the lane's recent state off as the next pending delta (only with the baseline
    /// job; `None` otherwise or when nothing was learnt).
    fn take_delta(&mut self) -> Option<StateSnapshot> {
        let pending = self.pending.as_ref()?;
        let delta = self.local.split_off_delta();
        if is_empty(&delta) {
            // Nothing learnt: put back what the split kept aside (protected entries).
            let _ = self.local.merge_snapshot(&delta);
            return None;
        }
        let layer = match MemoryState::restore(delta.clone()) {
            Ok(l) => l,
            Err(e) => {
                tracing::warn!(error = %e, "novelty: a split delta did not restore; kept local");
                let _ = self.local.merge_snapshot(&delta);
                return None;
            }
        };
        let mut g = pending.write();
        g.next_seq = g.next_seq.saturating_add(1);
        let seq = g.next_seq;
        let checkpoint = g.barrier;
        g.layers.push(PendingLayer {
            seq,
            checkpoint,
            state: layer,
        });
        Some(delta)
    }
}

/// What identifies a baseline in a lane snapshot.
pub fn fingerprint(base: Option<&SharedBaseline>) -> Option<StateCounters> {
    base.map(|b| b.counters())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn merged_moments_match_one_pass() {
        let mut a = LengthStats::default();
        let mut b = LengthStats::default();
        let mut all = LengthStats::default();
        for (i, len) in [3usize, 10, 400, 7, 9, 12, 5000, 1].iter().enumerate() {
            if i % 2 == 0 {
                a.push(*len);
            } else {
                b.push(*len);
            }
            all.push(*len);
        }
        let m = merge_stats(&a, &b);
        assert_eq!(m.n, all.n);
        assert!((m.mean - all.mean).abs() < 1e-9);
        assert!((m.m2 - all.m2).abs() < 1e-9);
    }
}
