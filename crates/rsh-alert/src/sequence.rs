//! Sequence state: ordered and unordered multi-step correlation by key within a span.
//!
//! Each group keeps, per step, a bounded buffer of the events that satisfied the step,
//! sorted by event time. When an event arrives, the engine looks for a chain that includes
//! it, so a step that arrives out of order (its event time is earlier than steps already
//! buffered) still completes the sequence. A completed sequence resets its group.

use serde::{Deserialize, Serialize};

use crate::alert::{Entities, EventRef};
use crate::lru::LruMap;
use crate::rule::SequenceSpec;
use crate::time::{Millis, Timestamp};

/// A buffered step event.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub(crate) struct StepEvent {
    pub t: i64,
    pub seq: u64,
    pub ev: EventRef,
    pub entities: Entities,
}

/// Per-group buffers, one per step.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub(crate) struct SeqGroup {
    pub steps: Vec<Vec<StepEvent>>,
}

/// Sequence state of one rule.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub(crate) struct SequenceState {
    pub groups: LruMap<String, SeqGroup>,
}

/// What an observation produced.
#[derive(Debug, Default)]
pub(crate) struct SeqObserved {
    /// The completed chain, in step order.
    pub chain: Option<Vec<StepEvent>>,
    pub late: bool,
    pub group_evicted: bool,
    pub entries_evicted: u64,
}

impl SequenceState {
    pub fn new(max_groups: usize) -> Self {
        Self {
            groups: LruMap::new(max_groups),
        }
    }

    /// Records an event that satisfied `matched` steps and looks for a completed chain.
    #[allow(clippy::too_many_arguments)]
    pub fn observe(
        &mut self,
        spec: &SequenceSpec,
        group: String,
        matched: &[usize],
        ev: StepEvent,
        now: Timestamp,
        lateness: Millis,
        max_per_step: usize,
    ) -> SeqObserved {
        let mut out = SeqObserved::default();
        let horizon = now
            .0
            .saturating_sub(spec.within.0.saturating_add(lateness.0));
        if ev.t <= horizon {
            out.late = true;
            return out;
        }
        let n = spec.steps.len();
        if !self.groups.contains(&group) {
            let fresh = SeqGroup {
                steps: vec![Vec::new(); n],
            };
            if self.groups.insert(group.clone(), fresh).is_some() {
                out.group_evicted = true;
            }
        }
        let Some(g) = self.groups.get_mut(&group) else {
            return out;
        };
        if g.steps.len() != n {
            g.steps = vec![Vec::new(); n];
        }
        for buf in g.steps.iter_mut() {
            let before = buf.len();
            buf.retain(|e| e.t > horizon);
            out.entries_evicted += (before - buf.len()) as u64;
        }
        for &k in matched {
            if let Some(buf) = g.steps.get_mut(k) {
                let pos = buf.partition_point(|e| (e.t, e.seq) <= (ev.t, ev.seq));
                buf.insert(pos, ev.clone());
                while buf.len() > max_per_step.max(1) {
                    buf.remove(0);
                    out.entries_evicted += 1;
                }
            }
        }
        for &k in matched {
            let chain = if spec.ordered {
                ordered_chain(&g.steps, k, &ev, spec.within.0)
            } else {
                unordered_chain(&g.steps, k, &ev, spec.within.0)
            };
            if let Some(c) = chain {
                out.chain = Some(c);
                break;
            }
        }
        if out.chain.is_some() {
            self.groups.remove(&group);
        }
        out
    }

    /// Drops buffered events that can no longer complete a sequence. Returns how many.
    pub fn expire(&mut self, spec: &SequenceSpec, now: Timestamp, lateness: Millis) -> u64 {
        let horizon = now
            .0
            .saturating_sub(spec.within.0.saturating_add(lateness.0));
        let mut n = 0u64;
        for (_, g) in self.groups.iter_mut() {
            for buf in g.steps.iter_mut() {
                let before = buf.len();
                buf.retain(|e| e.t > horizon);
                n += (before - buf.len()) as u64;
            }
        }
        self.groups
            .retain(|_, g| g.steps.iter().any(|b| !b.is_empty()));
        n
    }
}

/// Finds an ordered chain with the new event at step `k`: for earlier steps the latest
/// event not after its successor, for later steps the earliest event not before its
/// predecessor (which minimises the span), then checks the span.
fn ordered_chain(
    steps: &[Vec<StepEvent>],
    k: usize,
    ev: &StepEvent,
    within: i64,
) -> Option<Vec<StepEvent>> {
    let n = steps.len();
    let mut chain: Vec<Option<&StepEvent>> = vec![None; n];
    let mut used = vec![ev.seq];
    *chain.get_mut(k)? = Some(ev);
    let mut cur = ev.t;
    for j in (0..k).rev() {
        let buf = steps.get(j)?;
        let pick = buf
            .iter()
            .rev()
            .find(|e| e.t <= cur && !used.contains(&e.seq))?;
        used.push(pick.seq);
        cur = pick.t;
        *chain.get_mut(j)? = Some(pick);
    }
    let first = cur;
    cur = ev.t;
    for j in (k + 1)..n {
        let buf = steps.get(j)?;
        let pick = buf.iter().find(|e| e.t >= cur && !used.contains(&e.seq))?;
        used.push(pick.seq);
        cur = pick.t;
        *chain.get_mut(j)? = Some(pick);
    }
    if cur.saturating_sub(first) > within {
        return None;
    }
    chain.into_iter().map(|c| c.cloned()).collect()
}

/// Finds an unordered chain including the new event: some span `[a, a + within]` holding
/// `t` and one distinct event of every step.
fn unordered_chain(
    steps: &[Vec<StepEvent>],
    k: usize,
    ev: &StepEvent,
    within: i64,
) -> Option<Vec<StepEvent>> {
    let lo = ev.t.saturating_sub(within);
    let mut starts: Vec<i64> = steps
        .iter()
        .flat_map(|b| b.iter().map(|e| e.t))
        .filter(|t| *t >= lo && *t <= ev.t)
        .collect();
    starts.push(ev.t);
    starts.sort_unstable();
    starts.dedup();
    'outer: for a in starts {
        let b = a.saturating_add(within);
        let mut chain: Vec<StepEvent> = Vec::with_capacity(steps.len());
        let mut used = vec![ev.seq];
        for (j, buf) in steps.iter().enumerate() {
            if j == k {
                chain.push(ev.clone());
                continue;
            }
            match buf
                .iter()
                .find(|e| e.t >= a && e.t <= b && !used.contains(&e.seq))
            {
                Some(e) => {
                    used.push(e.seq);
                    chain.push(e.clone());
                }
                None => continue 'outer,
            }
        }
        return Some(chain);
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::condition::Condition;
    use crate::rule::Step;

    fn spec(ordered: bool, within_s: i64, steps: usize) -> SequenceSpec {
        SequenceSpec {
            ordered,
            within: Millis::secs(within_s),
            by: vec![],
            steps: (0..steps)
                .map(|i| Step {
                    name: format!("s{i}"),
                    when: Condition::Const(true),
                })
                .collect(),
        }
    }
    fn se(t_s: i64, seq: u64) -> StepEvent {
        StepEvent {
            t: t_s * 1000,
            seq,
            ev: EventRef {
                id: None,
                timestamp: Timestamp(t_s * 1000),
                dataset: None,
                session: None,
                decoy: None,
                digest: format!("{seq}"),
            },
            entities: Entities::default(),
        }
    }
    const NOW: Timestamp = Timestamp(1_000_000);
    const LATE: Millis = Millis(100_000_000);

    #[test]
    fn ordered_in_order() {
        let sp = spec(true, 60, 2);
        let mut st = SequenceState::new(10);
        assert!(
            st.observe(&sp, "g".into(), &[0], se(900, 1), NOW, LATE, 8)
                .chain
                .is_none()
        );
        let c = st
            .observe(&sp, "g".into(), &[1], se(930, 2), NOW, LATE, 8)
            .chain
            .unwrap();
        assert_eq!(c.iter().map(|e| e.seq).collect::<Vec<_>>(), vec![1, 2]);
        assert!(st.groups.is_empty());
    }

    #[test]
    fn ordered_rejects_wrong_order_and_span() {
        let sp = spec(true, 60, 2);
        let mut st = SequenceState::new(10);
        // Step 1 happened before step 0 in event time: not a sequence.
        assert!(
            st.observe(&sp, "g".into(), &[1], se(900, 1), NOW, LATE, 8)
                .chain
                .is_none()
        );
        assert!(
            st.observe(&sp, "g".into(), &[0], se(930, 2), NOW, LATE, 8)
                .chain
                .is_none()
        );
        // Too far apart.
        let mut st = SequenceState::new(10);
        assert!(
            st.observe(&sp, "g".into(), &[0], se(900, 1), NOW, LATE, 8)
                .chain
                .is_none()
        );
        assert!(
            st.observe(&sp, "g".into(), &[1], se(961, 2), NOW, LATE, 8)
                .chain
                .is_none()
        );
        // Exactly the span is accepted.
        assert!(
            st.observe(&sp, "g".into(), &[1], se(960, 3), NOW, LATE, 8)
                .chain
                .is_some()
        );
    }

    #[test]
    fn ordered_out_of_order_arrival() {
        let sp = spec(true, 60, 3);
        let mut st = SequenceState::new(10);
        assert!(
            st.observe(&sp, "g".into(), &[2], se(950, 3), NOW, LATE, 8)
                .chain
                .is_none()
        );
        assert!(
            st.observe(&sp, "g".into(), &[0], se(900, 1), NOW, LATE, 8)
                .chain
                .is_none()
        );
        // The middle step arrives last, with an event time between the two.
        let c = st
            .observe(&sp, "g".into(), &[1], se(920, 2), NOW, LATE, 8)
            .chain
            .unwrap();
        assert_eq!(c.iter().map(|e| e.seq).collect::<Vec<_>>(), vec![1, 2, 3]);
    }

    #[test]
    fn unordered_any_order() {
        let sp = spec(false, 60, 2);
        let mut st = SequenceState::new(10);
        assert!(
            st.observe(&sp, "g".into(), &[1], se(900, 1), NOW, LATE, 8)
                .chain
                .is_none()
        );
        assert!(
            st.observe(&sp, "g".into(), &[0], se(950, 2), NOW, LATE, 8)
                .chain
                .is_some()
        );
    }

    #[test]
    fn one_event_cannot_fill_two_steps() {
        let sp = spec(false, 60, 2);
        let mut st = SequenceState::new(10);
        assert!(
            st.observe(&sp, "g".into(), &[0, 1], se(900, 1), NOW, LATE, 8)
                .chain
                .is_none()
        );
        assert!(
            st.observe(&sp, "g".into(), &[0, 1], se(901, 2), NOW, LATE, 8)
                .chain
                .is_some()
        );
    }

    #[test]
    fn late_events_dropped_and_expired() {
        let sp = spec(true, 60, 2);
        let mut st = SequenceState::new(10);
        assert!(
            st.observe(&sp, "g".into(), &[0], se(100, 1), NOW, Millis(0), 8)
                .late
        );
        assert!(
            !st.observe(&sp, "g".into(), &[0], se(990, 2), NOW, Millis(0), 8)
                .late
        );
        assert_eq!(st.expire(&sp, Timestamp(2_000_000), Millis(0)), 1);
        assert!(st.groups.is_empty());
    }
}
