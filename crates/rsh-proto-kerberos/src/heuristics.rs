//! Neutral facts for a later attribution stage, driven by a data table.
//!
//! The façade raises *signals* (an unknown client name, a failed pre-authentication, a
//! request without pre-authentication…). A [`HeuristicTable`] — shipped as
//! `descriptors/heuristics.yaml` and replaceable — turns counts of signals per source
//! address into [`crate::events::FactRecord`]s. Every rule is a heuristic: thresholds are
//! judgement calls, not measurements, and a fact is an observation, not an attribution.

use std::collections::HashMap;
use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash, Hasher};
use std::net::IpAddr;

use serde::{Deserialize, Serialize};

use crate::events::FactRecord;

/// A signal raised by the exchange logic.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SignalKind {
    /// AS-REQ for a name the directory does not hold.
    ClientUnknown,
    /// AS-REQ for a name the directory holds.
    ClientKnown,
    /// Pre-authentication that failed.
    PreauthFailed,
    /// Any pre-authentication attempt.
    PreauthAttempt,
    /// AS-REQ without pre-authentication.
    AsReqWithoutPreauth,
    /// AS-REP issued without pre-authentication.
    AsRepWithoutPreauth,
    /// TGS-REQ (distinct value: the requested service).
    TgsRequest,
    /// The client offered only weak encryption types.
    WeakEtypeOnly,
    /// The client's first encryption type is weak.
    WeakEtypeFirst,
    /// A ticket that this decoy did not issue, or that did not verify.
    TicketRejected,
    /// Delegation extensions (S4U, user-to-user).
    Delegation,
    /// Undecodable request.
    Malformed,
    /// NT-ENTERPRISE client name.
    EnterpriseName,
}

/// One rule.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HeuristicRule {
    /// Identifier, used in facts.
    pub id: String,
    /// Description, copied into facts.
    pub description: String,
    /// The signal counted.
    pub signal: SignalKind,
    /// Window, seconds.
    pub window_secs: u32,
    /// Signals needed in the window.
    pub min_count: u32,
    /// Distinct values needed in the window.
    pub min_distinct: u32,
}

/// The table.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HeuristicTable {
    /// Must be true: the table is a heuristic.
    pub heuristic: bool,
    /// Encryption types considered weak for the downgrade signals.
    pub weak_etypes: Vec<i32>,
    /// Most source addresses tracked per rule.
    pub max_sources: usize,
    /// The rules.
    pub rules: Vec<HeuristicRule>,
}

/// The table shipped with the crate.
pub const DEFAULT_TABLE: &str = include_str!("../descriptors/heuristics.yaml");

/// Error in a heuristic table.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("invalid heuristic table: {0}")]
pub struct HeuristicError(pub String);

impl HeuristicTable {
    /// Parses and validates YAML.
    pub fn from_yaml(text: &str) -> Result<Self, HeuristicError> {
        let t: Self = serde_yaml_ng::from_str(text).map_err(|e| HeuristicError(e.to_string()))?;
        if !t.heuristic {
            return Err(HeuristicError("`heuristic: true` is required".into()));
        }
        if t.max_sources == 0 || t.max_sources > 1_000_000 {
            return Err(HeuristicError("max_sources must be 1..=1000000".into()));
        }
        if t.rules.len() > 64 {
            return Err(HeuristicError("at most 64 rules".into()));
        }
        for r in &t.rules {
            if r.id.is_empty() || r.window_secs == 0 || r.min_count == 0 {
                return Err(HeuristicError(format!(
                    "rule `{}`: id, window and min_count required",
                    r.id
                )));
            }
        }
        Ok(t)
    }

    /// The shipped table.
    pub fn shipped() -> Self {
        // The shipped table is tested; an error here would be a build defect, and an empty
        // table is the safe fallback.
        Self::from_yaml(DEFAULT_TABLE).unwrap_or(Self {
            heuristic: true,
            weak_etypes: Vec::new(),
            max_sources: 1,
            rules: Vec::new(),
        })
    }
}

const MAX_DISTINCT: usize = 256;
const SAMPLE: usize = 8;

#[derive(Debug)]
struct Window {
    start: u64,
    last: u64,
    count: u32,
    distinct: Vec<u64>,
    sample: Vec<String>,
    fired: bool,
}

/// Counts signals per rule and source; bounded memory.
#[derive(Debug)]
pub struct FactTracker {
    table: HeuristicTable,
    windows: Vec<HashMap<IpAddr, Window>>,
}

impl FactTracker {
    /// A tracker for `table`.
    pub fn new(table: HeuristicTable) -> Self {
        let windows = table.rules.iter().map(|_| HashMap::new()).collect();
        Self { table, windows }
    }

    /// The table.
    pub fn table(&self) -> &HeuristicTable {
        &self.table
    }

    /// Records a signal at monotonic second `now`; returns the facts that fire.
    pub fn record(
        &mut self,
        now: u64,
        source: IpAddr,
        kind: SignalKind,
        value: &str,
    ) -> Vec<FactRecord> {
        let mut out = Vec::new();
        let max = self.table.max_sources;
        for (rule, map) in self.table.rules.iter().zip(self.windows.iter_mut()) {
            if rule.signal != kind {
                continue;
            }
            if !map.contains_key(&source) && map.len() >= max {
                evict_oldest_half(map);
            }
            let w = map.entry(source).or_insert_with(|| Window {
                start: now,
                last: now,
                count: 0,
                distinct: Vec::new(),
                sample: Vec::new(),
                fired: false,
            });
            if now.saturating_sub(w.start) >= u64::from(rule.window_secs) {
                *w = Window {
                    start: now,
                    last: now,
                    count: 0,
                    distinct: Vec::new(),
                    sample: Vec::new(),
                    fired: false,
                };
            }
            w.last = now;
            w.count = w.count.saturating_add(1);
            let mut h = DefaultHasher::new();
            value.hash(&mut h);
            let hv = h.finish();
            if !w.distinct.contains(&hv) && w.distinct.len() < MAX_DISTINCT {
                w.distinct.push(hv);
                if w.sample.len() < SAMPLE {
                    w.sample.push(value.chars().take(128).collect());
                }
            }
            let distinct = u32::try_from(w.distinct.len()).unwrap_or(u32::MAX);
            if !w.fired && w.count >= rule.min_count && distinct >= rule.min_distinct {
                w.fired = true;
                out.push(FactRecord {
                    rule: rule.id.clone(),
                    heuristic: true,
                    description: rule.description.clone(),
                    source: source.to_string(),
                    count: w.count,
                    distinct,
                    window_secs: rule.window_secs,
                    sample: w.sample.clone(),
                });
            }
        }
        out
    }
}

/// Removes the least recently seen half of a map keyed by source address.
fn evict_oldest_half(map: &mut HashMap<IpAddr, Window>) {
    let mut lasts: Vec<u64> = map.values().map(|w| w.last).collect();
    if lasts.is_empty() {
        return;
    }
    let mid = lasts.len() / 2;
    let (_, cut, _) = lasts.select_nth_unstable(mid);
    let cut = *cut;
    map.retain(|_, w| w.last > cut);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shipped_table_parses_and_is_marked_heuristic() {
        let t = HeuristicTable::from_yaml(DEFAULT_TABLE).unwrap_or_else(|e| panic!("{e}"));
        assert!(t.heuristic);
        assert!(!t.rules.is_empty());
        assert!(
            HeuristicTable::from_yaml(
                "heuristic: false\nweak_etypes: []\nmax_sources: 1\nrules: []"
            )
            .is_err()
        );
    }

    #[test]
    fn fires_once_per_window_and_is_bounded() {
        let t = HeuristicTable {
            heuristic: true,
            weak_etypes: vec![],
            max_sources: 4,
            rules: vec![HeuristicRule {
                id: "enum".into(),
                description: "d".into(),
                signal: SignalKind::ClientUnknown,
                window_secs: 60,
                min_count: 3,
                min_distinct: 3,
            }],
        };
        let mut f = FactTracker::new(t);
        let ip: IpAddr = "192.0.2.1".parse().unwrap_or_else(|e| panic!("{e}"));
        assert!(f.record(0, ip, SignalKind::ClientUnknown, "a").is_empty());
        assert!(f.record(1, ip, SignalKind::ClientUnknown, "a").is_empty());
        assert!(f.record(2, ip, SignalKind::ClientUnknown, "b").is_empty());
        let fired = f.record(3, ip, SignalKind::ClientUnknown, "c");
        assert_eq!(fired.len(), 1);
        assert_eq!(fired[0].distinct, 3);
        assert!(f.record(4, ip, SignalKind::ClientUnknown, "d").is_empty());
        // New window.
        for i in 0..3 {
            let _ = f.record(100 + i, ip, SignalKind::ClientUnknown, &format!("x{i}"));
        }
        for i in 0..1000u32 {
            let src = IpAddr::from(i.to_be_bytes());
            let _ = f.record(200, src, SignalKind::ClientUnknown, "z");
        }
        assert!(f.windows[0].len() <= 4);
    }
}
