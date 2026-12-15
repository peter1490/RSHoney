//! The rarity state of one lane: its own recent state, layered over a long-lived shared
//! baseline.
//!
//! The lane's [`MemoryState`] records every observation of the lane and is checkpointed in
//! the lane snapshot. The baseline (from `Services` or `baseline_file`) is read-only during a
//! run, so the lanes need no locking and a restored lane rescores exactly as before, provided
//! the baseline is the same; its size counters are recorded in the snapshot to detect a
//! change. Reads combine both:
//!
//! * counts and request totals add up (the baseline covers the time before the lane's state);
//! * distinct counts take the larger (sources and decoys cannot be united without the sets);
//! * first and last seen take the earliest and the latest;
//! * length baselines merge their running moments (Chan's parallel formula).

use std::sync::Arc;

use rsh_novelty::features::length::{LengthBaselines, LengthStats};
use rsh_novelty::state::{Record, SourceView, StateCounters, StateSnapshot, TemplateView};
use rsh_novelty::{MemoryState, NoveltyState};

/// A shared, read-only baseline handed in through `Services`. It is read on every request,
/// so it must answer from memory, and it must not change during a run.
pub type SharedBaseline = Arc<dyn NoveltyState + Sync>;

/// Lane state over an optional baseline.
pub struct Layered {
    local: MemoryState,
    base: Option<SharedBaseline>,
}

impl Layered {
    /// A lane state.
    pub fn new(local: MemoryState, base: Option<SharedBaseline>) -> Self {
        Self { local, base }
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

impl NoveltyState for Layered {
    fn template(&self, product: &str, template: &str) -> TemplateView {
        let l = self.local.template(product, template);
        let Some(base) = &self.base else {
            return l;
        };
        let b = base.template(product, template);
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

    fn source(&self, source: &str) -> SourceView {
        let l = self.local.source(source);
        let Some(base) = &self.base else {
            return l;
        };
        let b = base.source(source);
        SourceView {
            requests: l.requests.saturating_add(b.requests),
            distinct_templates: l.distinct_templates.max(b.distinct_templates),
            distinct_decoys: l.distinct_decoys.max(b.distinct_decoys),
            first_seen: min_opt(l.first_seen, b.first_seen),
            last_seen: max_opt(l.last_seen, b.last_seen),
        }
    }

    fn baselines(&self, route: &str) -> LengthBaselines {
        let mut l = self.local.baselines(route);
        let Some(base) = &self.base else {
            return l;
        };
        for (k, b) in base.baselines(route) {
            let merged = match l.get(&k) {
                Some(a) => merge_stats(a, &b),
                None => b,
            };
            l.insert(k, merged);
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
