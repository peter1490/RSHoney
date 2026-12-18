//! Threshold state: sliding and tumbling windows per group, with distinct counts.
//!
//! Windows run on event time. An event older than `now - (window + lateness)` is late: it
//! is counted and dropped (single-event rules still see it). Each group holds a bounded
//! number of entries and the number of groups per rule is bounded; evictions are counted.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use serde::{Deserialize, Serialize};

use crate::alert::EventRef;
use crate::lru::LruMap;
use crate::rule::{FireMode, ThresholdSpec, WindowKind};
use crate::time::{Millis, Timestamp};

/// One event in a sliding window.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub(crate) struct Entry {
    pub t: i64,
    pub seq: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub distinct: Option<String>,
    pub ev: EventRef,
}

/// One tumbling bucket.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub(crate) struct Bucket {
    pub count: u64,
    pub distinct: BTreeSet<String>,
    pub sample: Vec<EventRef>,
    pub first_t: i64,
    pub last_t: i64,
    /// The bucket already fired (rules with `fire: once_per_window`).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub fired: bool,
}

/// Per-group window state.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "window", rename_all = "snake_case")]
pub(crate) enum Group {
    Sliding {
        entries: VecDeque<Entry>,
        /// With `fire: once_per_window`: windows ending before this event time do not fire
        /// (set to the end of the window that fired plus the window length).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        quiet_until: Option<i64>,
    },
    Tumbling {
        #[serde(with = "bucket_list")]
        buckets: BTreeMap<i64, Bucket>,
    },
}

/// Buckets serialise as a list of `[start, bucket]` pairs: integer map keys do not survive
/// the buffering serde does for internally tagged enums.
mod bucket_list {
    use std::collections::BTreeMap;

    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    use super::Bucket;

    pub fn serialize<S: Serializer>(m: &BTreeMap<i64, Bucket>, s: S) -> Result<S::Ok, S::Error> {
        let pairs: Vec<(&i64, &Bucket)> = m.iter().collect();
        pairs.serialize(s)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<BTreeMap<i64, Bucket>, D::Error> {
        let pairs: Vec<(i64, Bucket)> = Vec::deserialize(d)?;
        Ok(pairs.into_iter().collect())
    }
}

/// Threshold state of one rule.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub(crate) struct ThresholdState {
    pub groups: LruMap<String, Group>,
}

/// What an observation produced.
#[derive(Debug, Default)]
pub(crate) struct Observed {
    pub hit: Option<Hit>,
    pub late: bool,
    pub group_evicted: bool,
    pub entries_evicted: u64,
}

/// A threshold reached.
#[derive(Debug)]
pub(crate) struct Hit {
    pub count: u64,
    pub distinct: Option<u64>,
    pub values: Vec<String>,
    pub refs: Vec<EventRef>,
    pub first_t: i64,
    pub last_t: i64,
}

/// Bounds used by a threshold observation.
#[derive(Clone, Copy, Debug)]
pub(crate) struct WindowLimits {
    pub max_entries: usize,
    pub max_evidence: usize,
    pub lateness: Millis,
}

impl ThresholdState {
    pub fn new(max_groups: usize) -> Self {
        Self {
            groups: LruMap::new(max_groups),
        }
    }

    /// Adds an event to its group's window and evaluates the threshold.
    pub fn observe(
        &mut self,
        spec: &ThresholdSpec,
        group: String,
        entry: Entry,
        now: Timestamp,
        lim: WindowLimits,
    ) -> Observed {
        let mut out = Observed::default();
        let horizon = now
            .0
            .saturating_sub(spec.window.0.saturating_add(lim.lateness.0));
        let cap = lim
            .max_entries
            .max(usize::try_from(spec.min).unwrap_or(usize::MAX));
        match spec.kind {
            WindowKind::Sliding => {
                if entry.t <= horizon {
                    out.late = true;
                    return out;
                }
            }
            WindowKind::Tumbling => {
                let start = bucket_start(entry.t, spec.window.0);
                if start
                    .saturating_add(spec.window.0)
                    .saturating_add(lim.lateness.0)
                    <= now.0
                {
                    out.late = true;
                    return out;
                }
            }
        }
        if !self.groups.contains(&group) {
            let fresh = match spec.kind {
                WindowKind::Sliding => Group::Sliding {
                    entries: VecDeque::new(),
                    quiet_until: None,
                },
                WindowKind::Tumbling => Group::Tumbling {
                    buckets: BTreeMap::new(),
                },
            };
            if self.groups.insert(group.clone(), fresh).is_some() {
                out.group_evicted = true;
            }
        }
        let Some(g) = self.groups.get_mut(&group) else {
            return out;
        };
        match g {
            Group::Sliding {
                entries,
                quiet_until,
            } => {
                out.entries_evicted += pop_expired(entries, horizon);
                let pos = entries.partition_point(|e| (e.t, e.seq) <= (entry.t, entry.seq));
                if pos == entries.len() {
                    entries.push_back(entry.clone());
                } else {
                    entries.insert(pos, entry.clone());
                }
                while entries.len() > cap {
                    entries.pop_front();
                    out.entries_evicted += 1;
                }
                let min_end = match spec.fire {
                    FireMode::EveryEvent => None,
                    FireMode::OncePerWindow => *quiet_until,
                };
                out.hit = evaluate_sliding(
                    entries.make_contiguous(),
                    &entry,
                    spec,
                    lim.max_evidence,
                    min_end,
                );
                if spec.fire == FireMode::OncePerWindow
                    && let Some(h) = &out.hit
                {
                    *quiet_until = Some(h.last_t.saturating_add(spec.window.0));
                }
            }
            Group::Tumbling { buckets } => {
                let w = spec.window.0;
                let late_before = buckets.len();
                buckets.retain(|start, _| {
                    start.saturating_add(w).saturating_add(lim.lateness.0) > now.0
                });
                out.entries_evicted += (late_before - buckets.len()) as u64;
                let start = bucket_start(entry.t, w);
                let b = buckets.entry(start).or_insert_with(|| Bucket {
                    first_t: entry.t,
                    last_t: entry.t,
                    ..Bucket::default()
                });
                b.count = b.count.saturating_add(1);
                b.first_t = b.first_t.min(entry.t);
                b.last_t = b.last_t.max(entry.t);
                if let Some(d) = &entry.distinct {
                    if b.distinct.len() < cap {
                        b.distinct.insert(d.clone());
                    } else if !b.distinct.contains(d) {
                        out.entries_evicted += 1;
                    }
                }
                if b.sample.len() < lim.max_evidence {
                    b.sample.push(entry.ev.clone());
                }
                let metric = if spec.distinct.is_some() {
                    b.distinct.len() as u64
                } else {
                    b.count
                };
                let quiet = spec.fire == FireMode::OncePerWindow && b.fired;
                if metric >= spec.min && !quiet {
                    if spec.fire == FireMode::OncePerWindow {
                        b.fired = true;
                    }
                    let mut refs = b.sample.clone();
                    if !refs.iter().any(|r| r.digest == entry.ev.digest) {
                        if refs.len() >= lim.max_evidence && !refs.is_empty() {
                            refs.pop();
                        }
                        refs.push(entry.ev.clone());
                    }
                    out.hit = Some(Hit {
                        count: b.count,
                        distinct: spec.distinct.as_ref().map(|_| b.distinct.len() as u64),
                        values: b.distinct.iter().take(20).cloned().collect(),
                        refs,
                        first_t: b.first_t,
                        last_t: b.last_t,
                    });
                }
            }
        }
        out
    }

    /// Drops entries and groups that can no longer contribute. Returns entries evicted.
    pub fn expire(&mut self, spec: &ThresholdSpec, now: Timestamp, lateness: Millis) -> u64 {
        let horizon = now
            .0
            .saturating_sub(spec.window.0.saturating_add(lateness.0));
        let mut n = 0u64;
        for (_, g) in self.groups.iter_mut() {
            match g {
                Group::Sliding { entries, .. } => n += pop_expired(entries, horizon),
                Group::Tumbling { buckets } => {
                    let before = buckets.len();
                    let w = spec.window.0;
                    buckets.retain(|s, _| s.saturating_add(w).saturating_add(lateness.0) > now.0);
                    n += (before - buckets.len()) as u64;
                }
            }
        }
        self.groups.retain(|_, g| match g {
            Group::Sliding {
                entries,
                quiet_until,
            } => !entries.is_empty() || quiet_until.is_some_and(|q| q > horizon),
            Group::Tumbling { buckets } => !buckets.is_empty(),
        });
        n
    }
}

/// Pops entries at or before `horizon` from the front (entries are sorted by time).
fn pop_expired(entries: &mut VecDeque<Entry>, horizon: i64) -> u64 {
    let mut n = 0;
    while entries.front().is_some_and(|e| e.t <= horizon) {
        entries.pop_front();
        n += 1;
    }
    n
}

/// Start of the tumbling bucket holding `t` (buckets aligned on multiples of `w` since the
/// epoch).
pub(crate) fn bucket_start(t: i64, w: i64) -> i64 {
    if w <= 0 {
        return t;
    }
    t.div_euclid(w).saturating_mul(w)
}

/// Evaluates every sliding window `(x - W, x]` that contains the new event, i.e. every
/// `x` among entry times in `[t, t + W)`, skipping windows that end before `min_end`.
/// Returns the first window that meets the threshold.
fn evaluate_sliding(
    entries: &[Entry],
    new: &Entry,
    spec: &ThresholdSpec,
    max_evidence: usize,
    min_end: Option<i64>,
) -> Option<Hit> {
    let w = spec.window.0;
    let t = new.t;
    let from = min_end.map_or(t, |m| m.max(t));
    let first_candidate = entries.partition_point(|e| e.t < from);
    let end_candidate = entries.partition_point(|e| e.t < t.saturating_add(w));
    let mut c = first_candidate;
    while c < end_candidate {
        let x = entries.get(c)?.t;
        let r_end = entries.partition_point(|e| e.t <= x); // exclusive
        let l = entries.partition_point(|e| e.t <= x.saturating_sub(w));
        let window = entries.get(l..r_end)?;
        let count = window.len() as u64;
        let (metric, distinct_set) = match &spec.distinct {
            Some(_) => {
                let set: BTreeSet<&str> = window
                    .iter()
                    .filter_map(|e| e.distinct.as_deref())
                    .collect();
                (set.len() as u64, Some(set))
            }
            None => (count, None),
        };
        if metric >= spec.min {
            let mut refs: Vec<EventRef> = Vec::new();
            let half = max_evidence.max(2) / 2;
            if window.len() <= max_evidence {
                refs.extend(window.iter().map(|e| e.ev.clone()));
            } else {
                refs.extend(window.iter().take(half).map(|e| e.ev.clone()));
                refs.extend(
                    window
                        .iter()
                        .skip(window.len() - half)
                        .map(|e| e.ev.clone()),
                );
            }
            if !refs.iter().any(|r| r.digest == new.ev.digest) {
                refs.pop();
                refs.push(new.ev.clone());
            }
            return Some(Hit {
                count,
                distinct: distinct_set.as_ref().map(|s| s.len() as u64),
                values: distinct_set
                    .map(|s| s.into_iter().take(20).map(str::to_owned).collect())
                    .unwrap_or_default(),
                refs,
                first_t: window.first().map_or(t, |e| e.t),
                last_t: window.last().map_or(t, |e| e.t),
            });
        }
        c = r_end.max(c + 1);
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::path::FieldPath;

    fn spec(kind: WindowKind, window_s: i64, min: u64, distinct: bool) -> ThresholdSpec {
        ThresholdSpec {
            window: Millis::secs(window_s),
            kind,
            by: vec![],
            distinct: distinct.then(|| FieldPath::parse("user.name").unwrap()),
            min,
            fire: FireMode::EveryEvent,
        }
    }
    fn entry(t_s: i64, seq: u64, d: Option<&str>) -> Entry {
        Entry {
            t: t_s * 1000,
            seq,
            distinct: d.map(str::to_owned),
            ev: EventRef {
                id: Some(format!("e{seq}")),
                timestamp: Timestamp(t_s * 1000),
                dataset: None,
                session: None,
                decoy: None,
                digest: format!("{seq:064}"),
            },
        }
    }
    const LIM: WindowLimits = WindowLimits {
        max_entries: 100,
        max_evidence: 10,
        lateness: Millis(100_000_000),
    };

    #[test]
    fn sliding_boundary_is_half_open() {
        let sp = spec(WindowKind::Sliding, 10, 2, false);
        let mut st = ThresholdState::new(10);
        let now = Timestamp(100_000);
        assert!(
            st.observe(&sp, "g".into(), entry(90, 1, None), now, LIM)
                .hit
                .is_none()
        );
        // Exactly W later: (100-10, 100] excludes 90.
        assert!(
            st.observe(&sp, "g".into(), entry(100, 2, None), now, LIM)
                .hit
                .is_none()
        );
        // Inside the window of the second event.
        assert!(
            st.observe(&sp, "g".into(), entry(99, 3, None), now, LIM)
                .hit
                .is_some()
        );
    }

    #[test]
    fn sliding_out_of_order_completes_later_window() {
        let sp = spec(WindowKind::Sliding, 10, 3, false);
        let mut st = ThresholdState::new(10);
        let now = Timestamp(200_000);
        assert!(
            st.observe(&sp, "g".into(), entry(105, 1, None), now, LIM)
                .hit
                .is_none()
        );
        assert!(
            st.observe(&sp, "g".into(), entry(108, 2, None), now, LIM)
                .hit
                .is_none()
        );
        // Arrives late but in order of event time before both: window ending at 108 holds 3.
        let h = st
            .observe(&sp, "g".into(), entry(100, 3, None), now, LIM)
            .hit
            .unwrap();
        assert_eq!(h.count, 3);
    }

    #[test]
    fn distinct_counts() {
        let sp = spec(WindowKind::Sliding, 60, 3, true);
        let mut st = ThresholdState::new(10);
        let now = Timestamp(1_000_000);
        for (i, u) in ["a", "a", "b", "b"].iter().enumerate() {
            assert!(
                st.observe(
                    &sp,
                    "g".into(),
                    entry(900 + i as i64, i as u64, Some(u)),
                    now,
                    LIM
                )
                .hit
                .is_none()
            );
        }
        let h = st
            .observe(&sp, "g".into(), entry(910, 9, Some("c")), now, LIM)
            .hit
            .unwrap();
        assert_eq!(h.distinct, Some(3));
        assert_eq!(h.values, vec!["a", "b", "c"]);
    }

    #[test]
    fn late_events_are_dropped() {
        let sp = spec(WindowKind::Sliding, 10, 1, false);
        let mut st = ThresholdState::new(10);
        let strict = WindowLimits {
            lateness: Millis(0),
            ..LIM
        };
        let o = st.observe(
            &sp,
            "g".into(),
            entry(50, 1, None),
            Timestamp(100_000),
            strict,
        );
        assert!(o.late && o.hit.is_none());
        let lim = WindowLimits {
            lateness: Millis::secs(60),
            ..LIM
        };
        let o = st.observe(&sp, "g".into(), entry(50, 1, None), Timestamp(100_000), lim);
        assert!(!o.late && o.hit.is_some());
    }

    #[test]
    fn tumbling_buckets_align() {
        let sp = spec(WindowKind::Tumbling, 10, 2, false);
        let mut st = ThresholdState::new(10);
        let now = Timestamp(30_000);
        assert!(
            st.observe(&sp, "g".into(), entry(19, 1, None), now, LIM)
                .hit
                .is_none()
        );
        // 20 starts a new bucket even though it is 1 s later.
        assert!(
            st.observe(&sp, "g".into(), entry(20, 2, None), now, LIM)
                .hit
                .is_none()
        );
        assert!(
            st.observe(&sp, "g".into(), entry(29, 3, None), now, LIM)
                .hit
                .is_some()
        );
        assert_eq!(bucket_start(-1, 10), -10);
    }

    #[test]
    fn caps_groups_and_entries() {
        let sp = spec(WindowKind::Sliding, 1000, 50, false);
        let mut st = ThresholdState::new(3);
        let now = Timestamp(10_000_000);
        let mut evicted_groups = 0;
        for i in 0..10 {
            if st
                .observe(
                    &sp,
                    format!("g{i}"),
                    entry(9_000 + i, i as u64, None),
                    now,
                    LIM,
                )
                .group_evicted
            {
                evicted_groups += 1;
            }
        }
        assert_eq!(st.groups.len(), 3);
        assert_eq!(evicted_groups, 7);
        let lim = WindowLimits {
            max_entries: 5,
            ..LIM
        };
        let sp = spec(WindowKind::Sliding, 1000, 2, false);
        let mut st = ThresholdState::new(3);
        let mut ev = 0;
        for i in 0..20 {
            ev += st
                .observe(&sp, "g".into(), entry(9_000 + i, i as u64, None), now, lim)
                .entries_evicted;
        }
        assert_eq!(ev, 15);
        assert_eq!(st.expire(&sp, Timestamp(100_000_000), Millis(0)), 5);
        assert!(st.groups.is_empty());
    }
}
