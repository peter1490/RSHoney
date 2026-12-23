//! Rate caps: how many alert records reach the security team per window, per rule and in
//! total.
//!
//! Windows are tumbling, aligned on multiples of `window_secs` of lane time. A record over a
//! cap is **deferred**, not dropped: it waits in a bounded queue ordered by severity (highest
//! first) then arrival, and is released as soon as a later window has room. So a flood of
//! low-severity alerts from one attacker delays, but cannot hide, a critical alert about
//! someone else. Only when the queue is full is the lowest-priority record dropped (counted).
//! The first time a rule is capped in a window, one notice record says so; notices bypass
//! the caps and are bounded by the number of rules per window. The record of a muted alert
//! notifies nobody: it takes no room under either cap.

use std::collections::{BTreeMap, BTreeSet};

use rsh_core::Severity;
use serde::{Deserialize, Serialize};

use crate::partition::PartitionHints;
use crate::records::{Derived, DerivedRecord};

use super::RateCapConfig;

/// A record waiting for room.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub(super) struct Pending {
    /// Arrival order.
    pub seq: u64,
    /// Rule (the cap's key).
    pub rule: String,
    /// Severity (the queue's priority).
    pub severity: Severity,
    /// Routing of the carrier, when released on a tick.
    pub hints: PartitionHints,
    /// The record.
    pub derived: Derived,
}

/// Why a record was held back.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Capped {
    /// The rule's cap.
    Rule,
    /// The global cap.
    Global,
}

/// What one pass over the queue did.
#[derive(Debug, Default)]
pub(super) struct Released {
    /// Records to emit now, in emission order.
    pub out: Vec<Pending>,
    /// Rules capped for the first time in this window, with the cap that applied.
    pub newly_capped: Vec<(String, Severity, Capped)>,
    /// Records deferred by this pass (new arrivals held back).
    pub deferred_rule: u64,
    /// Same, by the global cap.
    pub deferred_global: u64,
    /// Records dropped because the queue was full.
    pub dropped: u64,
    /// Deferred records released by this pass.
    pub released_late: u64,
}

/// Cap state of a lane (checkpointed).
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub(super) struct Caps {
    window_start_ms: i64,
    global_used: u64,
    per_rule_used: BTreeMap<String, u64>,
    noticed: BTreeSet<String>,
    queue: Vec<Pending>,
    next_seq: u64,
    /// Records dropped since start (also counted in metrics).
    pub dropped_total: u64,
}

/// The alert a record of a muted one is about.
fn muted(p: &Pending) -> Option<&str> {
    match &p.derived.record {
        DerivedRecord::Alert(a) if a.muted => Some(&a.dedup_key),
        _ => None,
    }
}

/// Muted records last: they take no room, and are the first dropped from a full queue.
fn priority(p: &Pending) -> (bool, std::cmp::Reverse<Severity>, u64) {
    (muted(p).is_some(), std::cmp::Reverse(p.severity), p.seq)
}

impl Caps {
    /// Records waiting.
    pub fn queued(&self) -> usize {
        self.queue.len()
    }

    /// The start of the window containing `clock_ms`.
    fn roll(&mut self, cfg: &RateCapConfig, clock_ms: i64) {
        let w = i64::try_from(cfg.window_secs)
            .unwrap_or(i64::MAX / 1000)
            .saturating_mul(1000)
            .max(1);
        let start = clock_ms.div_euclid(w).saturating_mul(w);
        if start != self.window_start_ms {
            self.window_start_ms = start;
            self.global_used = 0;
            self.per_rule_used.clear();
            self.noticed.clear();
        }
    }

    /// Start of the current window, milliseconds.
    pub fn window_start_ms(&self) -> i64 {
        self.window_start_ms
    }

    fn admit(&mut self, cfg: &RateCapConfig, rule: &str) -> Result<(), Capped> {
        let used = self.per_rule_used.get(rule).copied().unwrap_or(0);
        if used >= cfg.cap_of(rule) {
            return Err(Capped::Rule);
        }
        if self.global_used >= cfg.global {
            return Err(Capped::Global);
        }
        self.global_used = self.global_used.saturating_add(1);
        // A rule's counter exists only while it is used in the window, so the map holds at
        // most the configured rules plus the notice rule.
        self.per_rule_used
            .insert(rule.to_owned(), used.saturating_add(1));
        Ok(())
    }

    /// Queues `new` records, then releases what the caps allow at `clock_ms`, highest
    /// severity first.
    pub fn pass(
        &mut self,
        cfg: &RateCapConfig,
        clock_ms: i64,
        new: Vec<(String, Severity, PartitionHints, Derived)>,
    ) -> Released {
        self.roll(cfg, clock_ms);
        let mut r = Released::default();
        let first_new = self.next_seq;
        for (rule, severity, hints, derived) in new {
            let seq = self.next_seq;
            self.next_seq = self.next_seq.saturating_add(1);
            self.queue.push(Pending {
                seq,
                rule,
                severity,
                hints,
                derived,
            });
        }
        self.queue.sort_by_key(priority);
        let mut keep = Vec::with_capacity(self.queue.len());
        let queue = std::mem::take(&mut self.queue);
        // The alerts of which a record waits.
        let mut waiting = BTreeSet::new();
        for p in queue {
            // Nothing notifies a muted alert, so it takes no room. Its record only waits
            // behind an earlier one of the same alert, so as not to overtake it.
            if let Some(alert) = muted(&p) {
                if waiting.contains(alert) {
                    keep.push(p);
                } else {
                    r.out.push(p);
                }
                continue;
            }
            match self.admit(cfg, &p.rule) {
                Ok(()) => {
                    if p.seq < first_new {
                        r.released_late = r.released_late.saturating_add(1);
                    }
                    r.out.push(p);
                }
                Err(why) => {
                    if p.seq >= first_new {
                        match why {
                            Capped::Rule => r.deferred_rule = r.deferred_rule.saturating_add(1),
                            Capped::Global => {
                                r.deferred_global = r.deferred_global.saturating_add(1)
                            }
                        }
                    }
                    if self.noticed.insert(p.rule.clone()) {
                        r.newly_capped.push((p.rule.clone(), p.severity, why));
                    }
                    if let DerivedRecord::Alert(a) = &p.derived.record {
                        waiting.insert(a.dedup_key.clone());
                    }
                    keep.push(p);
                }
            }
        }
        // `keep` is in priority order: the tail is the lowest priority.
        while keep.len() > cfg.max_deferred {
            keep.pop();
            r.dropped = r.dropped.saturating_add(1);
        }
        self.dropped_total = self.dropped_total.saturating_add(r.dropped);
        // Emit in arrival order: an alert's opening before its later actions.
        r.out.sort_by_key(|p| p.seq);
        self.queue = keep;
        r
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::records::AlertRecord;

    fn rec(rule: &str, sev: Severity, n: u32) -> (String, Severity, PartitionHints, Derived) {
        let d = Derived::published(
            format!("alert:{rule}:{n}"),
            DerivedRecord::Alert(AlertRecord::new(rule, sev, "", "")),
        );
        (rule.into(), sev, PartitionHints::default(), d)
    }

    fn cfg() -> RateCapConfig {
        RateCapConfig {
            window_secs: 60,
            per_rule: 2,
            global: 3,
            max_deferred: 4,
            ..RateCapConfig::default()
        }
    }

    #[test]
    fn caps_defer_by_priority_and_release_later() {
        let c = cfg();
        let mut caps = Caps::default();
        let batch: Vec<_> = (0..5).map(|i| rec("low.x", Severity::Low, i)).collect();
        let r = caps.pass(&c, 0, batch);
        assert_eq!(r.out.len(), 2);
        assert_eq!(r.deferred_rule, 3);
        assert_eq!(r.newly_capped.len(), 1);
        // A critical alert of another rule in the same window still gets the global room.
        let r = caps.pass(&c, 1000, vec![rec("crit.y", Severity::Critical, 0)]);
        assert_eq!(r.out.len(), 1);
        // Global cap reached now: the next critical waits, ahead of the low ones.
        let r = caps.pass(&c, 2000, vec![rec("crit.y", Severity::Critical, 1)]);
        assert!(r.out.is_empty());
        assert_eq!(r.deferred_global, 1);
        // Next window: the critical goes first.
        let r = caps.pass(&c, 61_000, vec![]);
        assert_eq!(r.released_late, 3);
        assert!(r.out.iter().any(|p| p.rule == "crit.y"));
        assert_eq!(caps.queued(), 1);
    }

    fn muted(rule: &str, dedup: &str, n: u32) -> (String, Severity, PartitionHints, Derived) {
        let mut a = AlertRecord::new(rule, Severity::Critical, "", dedup);
        a.muted = true;
        let d = Derived::published(format!("alert:{rule}:{n}"), DerivedRecord::Alert(a));
        (
            rule.into(),
            Severity::Critical,
            PartitionHints::default(),
            d,
        )
    }

    #[test]
    fn a_muted_alert_takes_no_room() {
        let c = cfg();
        let mut caps = Caps::default();
        let mut batch: Vec<_> = (0..5).map(|i| muted("crit.quiet", "q", i)).collect();
        batch.push(rec("crit.y", Severity::Critical, 0));
        batch.push(rec("low.x", Severity::Low, 0));
        batch.push(rec("low.x", Severity::Low, 1));
        let r = caps.pass(&c, 0, batch);
        // The global cap of 3 is the unmuted ones' alone, and no notice is about the muted.
        assert_eq!(r.out.len(), 8);
        assert_eq!(
            (r.deferred_rule, r.deferred_global, caps.queued()),
            (0, 0, 0)
        );
        assert!(r.newly_capped.is_empty());
    }

    #[test]
    fn a_muted_record_does_not_overtake_one_of_its_alert_that_waits() {
        let c = cfg();
        let mut caps = Caps::default();
        let opening = |dedup: &str, n: u32| {
            let mut a = AlertRecord::new("high.z", Severity::High, "", dedup);
            a.dedup_key = dedup.to_owned();
            let d = Derived::published(format!("alert:{dedup}:{n}"), DerivedRecord::Alert(a));
            (
                "high.z".to_owned(),
                Severity::High,
                PartitionHints::default(),
                d,
            )
        };
        // The rule's cap of 2: the third opening waits, and so does what follows it.
        let r = caps.pass(
            &c,
            0,
            vec![opening("a", 0), opening("b", 1), opening("c", 2)],
        );
        assert_eq!((r.out.len(), caps.queued()), (2, 1));
        let r = caps.pass(
            &c,
            1000,
            vec![muted("high.z", "c", 3), muted("high.z", "a", 4)],
        );
        assert_eq!(r.out.len(), 1, "the one of an alert already sent");
        assert_eq!(caps.queued(), 2);
        // Next window: both, in arrival order.
        let r = caps.pass(&c, 61_000, vec![]);
        let keys: Vec<&str> = r.out.iter().map(|p| p.derived.key.as_str()).collect();
        assert_eq!(keys, ["alert:c:2", "alert:high.z:3"]);
        assert_eq!(caps.queued(), 0);
    }

    #[test]
    fn a_full_queue_drops_the_lowest_priority() {
        let c = cfg();
        let mut caps = Caps::default();
        let batch: Vec<_> = (0..10).map(|i| rec("low.x", Severity::Low, i)).collect();
        let r = caps.pass(&c, 0, batch);
        assert_eq!(r.out.len(), 2);
        assert_eq!(r.dropped, 4);
        assert_eq!(caps.queued(), 4);
        let r = caps.pass(&c, 0, vec![rec("high.z", Severity::High, 0)]);
        assert_eq!(r.out.len(), 1, "global room left for another rule");
        let r = caps.pass(&c, 0, vec![rec("high.z", Severity::High, 1)]);
        assert!(r.out.is_empty());
        assert_eq!(r.dropped, 1, "a low one made room for the high one");
        assert!(caps.queue.iter().any(|p| p.rule == "high.z"));
    }
}
