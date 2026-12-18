//! Per-session state: progress of multi-step rules, tool indicators seen, timing, and the
//! furthest exploit stage reached with the evidence for each transition.
//!
//! All of it is bounded by [`Limits`]. A [`SessionState`] belongs to the
//! [`crate::Attributor`] that created it; used with another one, its rule progress is reset
//! (stage history is kept).

use std::collections::{BTreeMap, VecDeque};

use serde::{Deserialize, Serialize};

use crate::limits::Limits;
use crate::stage::Stage;

/// One observation's position in its session.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Hit {
    pub index: u64,
    pub ts: u64,
}

/// Evidence that one step of a multi-step rule was observed.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StepEvidence {
    /// Step identifier.
    pub step: String,
    /// Index of the observation in its session (0 = first seen).
    pub observation_index: u64,
    /// Timestamp of that observation, ms since the epoch.
    pub ts_ms: u64,
}

#[derive(Clone, Debug, Default)]
pub(crate) struct SeqProgress {
    steps: Vec<VecDeque<Hit>>,
    last_ts: u64,
}

/// A change of the session's furthest stage.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct StageTransition {
    /// Previous furthest stage.
    pub from: Option<Stage>,
    /// New furthest stage.
    pub to: Stage,
    /// Index of the observation that caused it.
    pub observation_index: u64,
    /// Its timestamp.
    pub ts_ms: u64,
    /// Finding key (vulnerability identifier or `source:id`).
    pub finding: String,
    /// Confidence of that finding.
    pub confidence: f64,
    /// Contributions behind it, as `source:id`.
    pub evidence: Vec<String>,
}

/// Furthest stage reached in a session, and how it got there.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct StageTracker {
    /// Furthest stage reached so far.
    pub furthest: Option<Stage>,
    /// Every advance of `furthest`, oldest first (bounded; see `truncated`).
    pub transitions: Vec<StageTransition>,
    /// Furthest stage per vulnerability identifier (bounded).
    pub per_vuln: BTreeMap<String, Stage>,
    /// Set when transitions or vulnerabilities were dropped because of limits.
    pub truncated: bool,
}

impl StageTracker {
    // Internal; the arguments are the fields of one transition.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn update(
        &mut self,
        finding: &str,
        vuln: Option<&str>,
        stage: Stage,
        confidence: f64,
        evidence: Vec<String>,
        at: Hit,
        limits: &Limits,
    ) {
        if let Some(v) = vuln {
            match self.per_vuln.get_mut(v) {
                Some(s) => {
                    if stage > *s {
                        *s = stage;
                    }
                }
                None => {
                    if self.per_vuln.len() < limits.max_tracked_vulns {
                        self.per_vuln.insert(v.to_owned(), stage);
                    } else {
                        self.truncated = true;
                    }
                }
            }
        }
        if self.furthest.is_none_or(|f| stage > f) {
            if self.transitions.len() < limits.max_stage_transitions {
                self.transitions.push(StageTransition {
                    from: self.furthest,
                    to: stage,
                    observation_index: at.index,
                    ts_ms: at.ts,
                    finding: finding.to_owned(),
                    confidence,
                    evidence,
                });
            } else {
                self.truncated = true;
            }
            self.furthest = Some(stage);
        }
    }
}

/// Timing statistics over a session's inter-arrival times.
#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
pub struct TimingStats {
    /// Observations considered.
    pub observations: usize,
    /// Median interval, ms.
    pub median_interval_ms: f64,
    /// Coefficient of variation of the intervals (0 = perfectly regular).
    pub cv: f64,
}

/// Version of [`SessionSnapshot`].
pub const SESSION_SNAPSHOT_VERSION: u32 = 1;

/// One observation inside a [`SessionSnapshot`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HitSnapshot {
    /// Index of the observation in its session.
    pub index: u64,
    /// Its timestamp, ms since the epoch.
    pub ts_ms: u64,
}

fn hit_out(h: Hit) -> HitSnapshot {
    HitSnapshot {
        index: h.index,
        ts_ms: h.ts,
    }
}

fn hit_in(h: HitSnapshot) -> Hit {
    Hit {
        index: h.index,
        ts: h.ts_ms,
    }
}

/// Progress of one multi-step rule, keyed by a stable rule key.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SequenceSnapshot {
    /// `signature:<id>` or `tool:<tool id>/<indicator id>`.
    pub rule: String,
    /// Remembered hits per step, oldest first.
    pub steps: Vec<Vec<HitSnapshot>>,
    /// Timestamp of the last progress (eviction order).
    pub last_ts_ms: u64,
}

/// A tool indicator that matched in the session (first hit).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolHitSnapshot {
    /// Tool identifier.
    pub tool: String,
    /// Indicator identifier, unique within the tool.
    pub indicator: String,
    /// The observation that matched it first.
    pub hit: HitSnapshot,
}

/// Serialisable copy of a [`SessionState`], made by
/// [`crate::Attributor::snapshot_session`] and read back by
/// [`crate::Attributor::restore_session`].
///
/// Rule progress is keyed by rule identifiers, not by compile order, so a snapshot survives a
/// restart with the same library and, for the rules that still exist with the same number of
/// steps, a library reload. Restoring re-applies every [`Limits`] bound.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct SessionSnapshot {
    /// [`SESSION_SNAPSHOT_VERSION`].
    pub version: u32,
    /// Observations seen so far.
    pub observations: u64,
    /// Remembered timestamps (timing features), oldest first.
    pub timestamps: Vec<u64>,
    /// Furthest stage and its transitions.
    pub stages: StageTracker,
    /// Multi-step rules in progress.
    pub sequences: Vec<SequenceSnapshot>,
    /// Tool indicators matched so far.
    pub tool_hits: Vec<ToolHitSnapshot>,
}

/// State one session carries between observations.
#[derive(Clone, Debug, Default)]
pub struct SessionState {
    pub(crate) generation: u64,
    pub(crate) next_index: u64,
    pub(crate) seq: BTreeMap<u32, SeqProgress>,
    pub(crate) tool_hits: BTreeMap<(u32, u32), Hit>,
    pub(crate) timestamps: VecDeque<u64>,
    pub(crate) stages: StageTracker,
}

impl SessionState {
    /// A fresh state. Prefer [`crate::Attributor::new_session`].
    pub fn new() -> Self {
        Self::default()
    }

    /// Observations seen so far.
    pub fn observations(&self) -> u64 {
        self.next_index
    }

    /// Furthest stage and its transitions.
    pub fn stages(&self) -> &StageTracker {
        &self.stages
    }

    /// Timing statistics over the remembered timestamps, when there are at least three.
    pub fn timing(&self) -> Option<TimingStats> {
        timing_stats(&self.timestamps)
    }

    pub(crate) fn sync_generation(&mut self, generation: u64) {
        if self.generation != generation {
            self.generation = generation;
            self.seq.clear();
            self.tool_hits.clear();
        }
    }

    /// Assigns the next observation index and remembers the timestamp.
    pub(crate) fn begin(&mut self, ts: u64, limits: &Limits) -> Hit {
        let hit = Hit {
            index: self.next_index,
            ts,
        };
        self.next_index = self.next_index.saturating_add(1);
        self.timestamps.push_back(ts);
        while self.timestamps.len() > limits.max_session_timestamps.max(1) {
            self.timestamps.pop_front();
        }
        hit
    }

    /// Records the steps of rule `rule` that the current observation matched and returns the
    /// chosen step hits when the sequence is complete.
    // Internal; the arguments describe one rule's step hits.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn record_sequence(
        &mut self,
        rule: u32,
        nsteps: usize,
        matched_steps: &[usize],
        ordered: bool,
        within_ms: Option<u64>,
        cur: Hit,
        limits: &Limits,
    ) -> Option<Vec<Hit>> {
        if matched_steps.is_empty() || nsteps == 0 {
            return None;
        }
        if !self.seq.contains_key(&rule) && self.seq.len() >= limits.max_session_sequence_rules {
            let oldest = self
                .seq
                .iter()
                .min_by_key(|(_, p)| p.last_ts)
                .map(|(k, _)| *k);
            if let Some(k) = oldest {
                tracing::debug!(
                    evicted_rule = k,
                    "session sequence state full; dropping the least recently progressed rule"
                );
                self.seq.remove(&k);
            }
        }
        let progress = self.seq.entry(rule).or_default();
        if progress.steps.len() != nsteps {
            progress.steps = vec![VecDeque::new(); nsteps];
        }
        progress.last_ts = cur.ts;
        for s in matched_steps {
            if let Some(q) = progress.steps.get_mut(*s) {
                q.push_back(cur);
                while q.len() > limits.max_hits_per_step.max(1) {
                    q.pop_front();
                }
            }
        }
        let chosen = if ordered {
            if !matched_steps.contains(&(nsteps - 1)) {
                return None;
            }
            ordered_completion(&progress.steps, cur)?
        } else {
            unordered_completion(&progress.steps, cur, within_ms)?
        };
        let min_ts = chosen.iter().map(|h| h.ts).min().unwrap_or(cur.ts);
        let max_ts = chosen.iter().map(|h| h.ts).max().unwrap_or(cur.ts);
        if let Some(w) = within_ms
            && max_ts.saturating_sub(min_ts) > w
        {
            return None;
        }
        Some(chosen)
    }

    /// Serialisable copy. `rule_key` names a sequence rule, `tool_key` a tool indicator; rule
    /// progress is left out when the state belongs to another attributor (`generation`).
    pub(crate) fn export(
        &self,
        generation: u64,
        rule_key: impl Fn(u32) -> Option<String>,
        tool_key: impl Fn(u32, u32) -> Option<(String, String)>,
    ) -> SessionSnapshot {
        let own = self.generation == generation;
        let sequences = if own {
            self.seq
                .iter()
                .filter_map(|(rule, p)| {
                    Some(SequenceSnapshot {
                        rule: rule_key(*rule)?,
                        steps: p
                            .steps
                            .iter()
                            .map(|q| q.iter().map(|h| hit_out(*h)).collect())
                            .collect(),
                        last_ts_ms: p.last_ts,
                    })
                })
                .collect()
        } else {
            Vec::new()
        };
        let tool_hits = if own {
            self.tool_hits
                .iter()
                .filter_map(|((t, i), h)| {
                    let (tool, indicator) = tool_key(*t, *i)?;
                    Some(ToolHitSnapshot {
                        tool,
                        indicator,
                        hit: hit_out(*h),
                    })
                })
                .collect()
        } else {
            Vec::new()
        };
        SessionSnapshot {
            version: SESSION_SNAPSHOT_VERSION,
            observations: self.next_index,
            timestamps: self.timestamps.iter().copied().collect(),
            stages: self.stages.clone(),
            sequences,
            tool_hits,
        }
    }

    /// Rebuilds a state from a snapshot, bound to `generation`. `rule` resolves a rule key to
    /// the rule number and its step count, `tool` a tool indicator to its numbers; unknown
    /// keys and mismatched step counts are dropped. Every bound of `limits` is re-applied.
    pub(crate) fn import(
        snap: &SessionSnapshot,
        generation: u64,
        rule: impl Fn(&str) -> Option<(u32, usize)>,
        tool: impl Fn(&str, &str) -> Option<(u32, u32)>,
        limits: &Limits,
    ) -> SessionState {
        let mut st = SessionState {
            generation,
            next_index: snap.observations,
            ..SessionState::default()
        };
        let keep_ts = limits.max_session_timestamps.max(1);
        let skip_ts = snap.timestamps.len().saturating_sub(keep_ts);
        st.timestamps = snap.timestamps.iter().skip(skip_ts).copied().collect();

        let mut stages = snap.stages.clone();
        if stages.transitions.len() > limits.max_stage_transitions {
            stages.transitions.truncate(limits.max_stage_transitions);
            stages.truncated = true;
        }
        if stages.per_vuln.len() > limits.max_tracked_vulns {
            let keep: BTreeMap<String, Stage> = stages
                .per_vuln
                .iter()
                .take(limits.max_tracked_vulns)
                .map(|(k, v)| (k.clone(), *v))
                .collect();
            stages.per_vuln = keep;
            stages.truncated = true;
        }
        st.stages = stages;

        // Most recently progressed rules first, so that the cap keeps those.
        let mut seqs: Vec<&SequenceSnapshot> = snap.sequences.iter().collect();
        seqs.sort_by(|a, b| {
            b.last_ts_ms
                .cmp(&a.last_ts_ms)
                .then_with(|| a.rule.cmp(&b.rule))
        });
        let per_step = limits.max_hits_per_step.max(1);
        for s in seqs {
            if st.seq.len() >= limits.max_session_sequence_rules {
                break;
            }
            let Some((rule_no, nsteps)) = rule(&s.rule) else {
                continue;
            };
            if nsteps == 0 || s.steps.len() != nsteps || st.seq.contains_key(&rule_no) {
                continue;
            }
            let steps = s
                .steps
                .iter()
                .map(|q| {
                    let skip = q.len().saturating_sub(per_step);
                    q.iter().skip(skip).map(|h| hit_in(*h)).collect()
                })
                .collect();
            st.seq.insert(
                rule_no,
                SeqProgress {
                    steps,
                    last_ts: s.last_ts_ms,
                },
            );
        }
        for th in &snap.tool_hits {
            if st.tool_hits.len() >= limits.max_session_tool_hits {
                break;
            }
            if let Some(k) = tool(&th.tool, &th.indicator) {
                st.tool_hits.entry(k).or_insert_with(|| hit_in(th.hit));
            }
        }
        st
    }

    /// Remembers that a tool indicator matched (first hit kept).
    pub(crate) fn record_tool_hit(&mut self, tool: u32, indicator: u32, cur: Hit, limits: &Limits) {
        if self.tool_hits.contains_key(&(tool, indicator)) {
            return;
        }
        if self.tool_hits.len() < limits.max_session_tool_hits {
            self.tool_hits.insert((tool, indicator), cur);
        }
    }
}

/// Latest-first backward choice: the last step is the current observation, each earlier step
/// the latest hit strictly before the next one.
fn ordered_completion(steps: &[VecDeque<Hit>], cur: Hit) -> Option<Vec<Hit>> {
    let n = steps.len();
    let mut chosen = vec![cur; n];
    let mut bound = cur.index;
    for k in (0..n.saturating_sub(1)).rev() {
        let h = steps
            .get(k)?
            .iter()
            .filter(|h| h.index < bound)
            .max_by_key(|h| h.index)?;
        if let Some(slot) = chosen.get_mut(k) {
            *slot = *h;
        }
        bound = h.index;
    }
    Some(chosen)
}

/// Distinct observations for every step, all within the window around the current one
/// (bipartite matching; steps and hits are small and bounded).
fn unordered_completion(
    steps: &[VecDeque<Hit>],
    cur: Hit,
    within_ms: Option<u64>,
) -> Option<Vec<Hit>> {
    let in_window = |h: &Hit| within_ms.is_none_or(|w| h.ts.abs_diff(cur.ts) <= w);
    let cands: Vec<Vec<Hit>> = steps
        .iter()
        .map(|q| q.iter().filter(|h| in_window(h)).copied().collect())
        .collect();
    if cands.iter().any(Vec::is_empty) {
        return None;
    }
    // owner[observation index] = step currently assigned to it
    let mut owner: BTreeMap<u64, usize> = BTreeMap::new();
    fn augment(
        step: usize,
        cands: &[Vec<Hit>],
        owner: &mut BTreeMap<u64, usize>,
        visited: &mut Vec<u64>,
    ) -> bool {
        for h in cands.get(step).map(Vec::as_slice).unwrap_or(&[]) {
            if visited.contains(&h.index) {
                continue;
            }
            visited.push(h.index);
            let current = owner.get(&h.index).copied();
            let free = match current {
                None => true,
                Some(other) => augment(other, cands, owner, visited),
            };
            if free {
                owner.insert(h.index, step);
                return true;
            }
        }
        false
    }
    for s in 0..cands.len() {
        let mut visited = Vec::new();
        if !augment(s, &cands, &mut owner, &mut visited) {
            return None;
        }
    }
    let mut chosen = vec![cur; cands.len()];
    for (idx, step) in &owner {
        if let Some(h) = cands
            .get(*step)
            .and_then(|c| c.iter().find(|h| h.index == *idx))
            && let Some(slot) = chosen.get_mut(*step)
        {
            *slot = *h;
        }
    }
    Some(chosen)
}

pub(crate) fn timing_stats(ts: &VecDeque<u64>) -> Option<TimingStats> {
    if ts.len() < 3 {
        return None;
    }
    let mut intervals: Vec<f64> = ts
        .iter()
        .zip(ts.iter().skip(1))
        .map(|(a, b)| b.saturating_sub(*a) as f64)
        .collect();
    let n = intervals.len() as f64;
    let mean = intervals.iter().sum::<f64>() / n;
    let var = intervals
        .iter()
        .map(|x| (x - mean) * (x - mean))
        .sum::<f64>()
        / n;
    let cv = if mean > 0.0 { var.sqrt() / mean } else { 0.0 };
    intervals.sort_by(f64::total_cmp);
    let mid = intervals.len() / 2;
    let median = if intervals.len().is_multiple_of(2) {
        (intervals.get(mid.saturating_sub(1)).copied().unwrap_or(0.0)
            + intervals.get(mid).copied().unwrap_or(0.0))
            / 2.0
    } else {
        intervals.get(mid).copied().unwrap_or(0.0)
    };
    Some(TimingStats {
        observations: ts.len(),
        median_interval_ms: median,
        cv,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hit(index: u64, ts: u64) -> Hit {
        Hit { index, ts }
    }

    #[test]
    fn ordered_requires_order_and_window() {
        let limits = Limits::default();
        let mut s = SessionState::new();
        // step1 first: nothing.
        assert!(
            s.record_sequence(0, 2, &[1], true, Some(1000), hit(0, 0), &limits)
                .is_none()
        );
        // step0 later: still not complete (step1 must come after).
        assert!(
            s.record_sequence(0, 2, &[0], true, Some(1000), hit(1, 10), &limits)
                .is_none()
        );
        let done = s
            .record_sequence(0, 2, &[1], true, Some(1000), hit(2, 20), &limits)
            .unwrap();
        assert_eq!(done, vec![hit(1, 10), hit(2, 20)]);
        // Outside the window.
        let mut s = SessionState::new();
        s.record_sequence(0, 2, &[0], true, Some(1000), hit(0, 0), &limits);
        assert!(
            s.record_sequence(0, 2, &[1], true, Some(1000), hit(1, 5000), &limits)
                .is_none()
        );
    }

    #[test]
    fn unordered_needs_distinct_observations() {
        let limits = Limits::default();
        let mut s = SessionState::new();
        // One observation matching both steps is not a two-step sequence.
        assert!(
            s.record_sequence(0, 2, &[0, 1], false, None, hit(0, 0), &limits)
                .is_none()
        );
        let done = s
            .record_sequence(0, 2, &[0], false, None, hit(1, 5), &limits)
            .unwrap();
        assert_eq!(done.len(), 2);
        assert_ne!(done[0].index, done[1].index);
    }

    #[test]
    fn timing() {
        let ts: VecDeque<u64> = [0, 100, 200, 300, 400].into_iter().collect();
        let t = timing_stats(&ts).unwrap();
        assert_eq!(t.median_interval_ms, 100.0);
        assert!(t.cv < 1e-9);
        let ts: VecDeque<u64> = [0, 10, 5000, 5020, 90000].into_iter().collect();
        assert!(timing_stats(&ts).unwrap().cv > 1.0);
    }

    #[test]
    fn stage_tracker_records_transitions() {
        let limits = Limits::default();
        let mut t = StageTracker::default();
        t.update(
            "CVE-1",
            Some("CVE-1"),
            Stage::Check,
            0.5,
            vec![],
            hit(0, 0),
            &limits,
        );
        t.update(
            "CVE-1",
            Some("CVE-1"),
            Stage::Check,
            0.5,
            vec![],
            hit(1, 1),
            &limits,
        );
        t.update(
            "CVE-1",
            Some("CVE-1"),
            Stage::Trigger,
            0.9,
            vec![],
            hit(2, 2),
            &limits,
        );
        t.update(
            "CVE-2",
            Some("CVE-2"),
            Stage::Check,
            0.9,
            vec![],
            hit(3, 3),
            &limits,
        );
        assert_eq!(t.furthest, Some(Stage::Trigger));
        assert_eq!(t.transitions.len(), 2);
        assert_eq!(t.transitions[1].from, Some(Stage::Check));
        assert_eq!(t.per_vuln.get("CVE-2"), Some(&Stage::Check));
    }
}
