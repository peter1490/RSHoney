//! Absence state: when each group was last heard from, evaluated on clock ticks.
//!
//! Absence works on processing time (the engine clock), because silence is a property of
//! the feed, not of any event. When the group table is full, new groups are refused (and
//! counted) rather than evicting known ones, since evicting the quietest group would hide
//! exactly the silence the rule exists to report.

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::lru::LruMap;
use crate::path::{KeyExpr, MISSING};
use crate::rule::AbsenceSpec;
use crate::time::{Millis, Timestamp};

/// One watched group.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub(crate) struct AbsenceGroup {
    /// Key values, one per `by` key.
    pub parts: Vec<String>,
    /// Processing time of the latest matching event (or of registration).
    pub last_seen: Timestamp,
    /// Processing time of the latest absence firing since `last_seen`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_fired: Option<Timestamp>,
}

/// Absence state of one rule.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub(crate) struct AbsenceState {
    pub groups: LruMap<String, AbsenceGroup>,
}

/// A group found silent on a tick.
#[derive(Debug)]
pub(crate) struct Silent {
    pub parts: Vec<String>,
    pub idle: Millis,
    pub last_seen: Timestamp,
}

impl AbsenceState {
    /// State watching the declared `expected` groups from `now`.
    pub fn new(spec: &AbsenceSpec, max_groups: usize, now: Timestamp) -> Self {
        let mut groups = LruMap::new(max_groups.max(spec.expected.len()));
        for parts in &spec.expected {
            groups.insert(
                group_key(parts),
                AbsenceGroup {
                    parts: parts.clone(),
                    last_seen: now,
                    last_fired: None,
                },
            );
        }
        Self { groups }
    }

    /// Records presence. Returns false when the group is new and the table is full.
    pub fn observe(&mut self, parts: Vec<String>, now: Timestamp) -> bool {
        let key = group_key(&parts);
        if let Some(g) = self.groups.get_mut(&key) {
            g.last_seen = g.last_seen.max(now);
            g.last_fired = None;
            return true;
        }
        if self.groups.len() >= self.groups.cap() {
            return false;
        }
        self.groups.insert(
            key,
            AbsenceGroup {
                parts,
                last_seen: now,
                last_fired: None,
            },
        );
        true
    }

    /// Groups silent for at least `after`, each reported again every `after` while silent.
    pub fn tick(&mut self, after: Millis, now: Timestamp) -> Vec<Silent> {
        let mut out = Vec::new();
        for (_, g) in self.groups.iter_mut() {
            let idle = now.since(g.last_seen);
            let due = idle >= after && g.last_fired.is_none_or(|f| now.since(f) >= after);
            if due {
                g.last_fired = Some(now);
                out.push(Silent {
                    parts: g.parts.clone(),
                    idle,
                    last_seen: g.last_seen,
                });
            }
        }
        out
    }
}

/// The group key for key values.
pub(crate) fn group_key(parts: &[String]) -> String {
    parts.join("\u{1f}")
}

/// Builds a document holding the group's key values at the paths of the first alternative
/// of each key, so suppressions, entities and templates see them as event fields.
pub(crate) fn synthetic_doc(by: &[KeyExpr], parts: &[String]) -> Value {
    let mut root = Map::new();
    for (k, v) in by.iter().zip(parts) {
        if v == MISSING {
            continue;
        }
        let Some(first) = k.alternatives().first() else {
            continue;
        };
        let segs: Vec<&str> = first.as_str().split('.').collect();
        insert_path(&mut root, &segs, Value::String(v.clone()));
    }
    Value::Object(root)
}

fn insert_path(map: &mut Map<String, Value>, segs: &[&str], v: Value) {
    let Some((head, rest)) = segs.split_first() else {
        return;
    };
    if rest.is_empty() {
        map.entry((*head).to_owned()).or_insert(v);
        return;
    }
    let child = map
        .entry((*head).to_owned())
        .or_insert_with(|| Value::Object(Map::new()));
    if let Value::Object(m) = child {
        insert_path(m, rest, v);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn spec(expected: Vec<Vec<String>>) -> AbsenceSpec {
        AbsenceSpec {
            after: Millis::hours(6),
            by: vec![KeyExpr::parse("rshoney.decoy.id").unwrap()],
            expected,
        }
    }

    #[test]
    fn fires_after_silence_and_repeats() {
        let sp = spec(vec![vec!["dcy_a".into()]]);
        let mut st = AbsenceState::new(&sp, 10, Timestamp(0));
        assert!(st.tick(sp.after, Timestamp(Millis::hours(5).0)).is_empty());
        let s = st.tick(sp.after, Timestamp(Millis::hours(6).0));
        assert_eq!(s.len(), 1);
        assert_eq!(s[0].idle, Millis::hours(6));
        assert!(st.tick(sp.after, Timestamp(Millis::hours(7).0)).is_empty());
        assert_eq!(st.tick(sp.after, Timestamp(Millis::hours(12).0)).len(), 1);
        assert!(st.observe(vec!["dcy_a".into()], Timestamp(Millis::hours(13).0)));
        assert!(st.tick(sp.after, Timestamp(Millis::hours(18).0)).is_empty());
        assert_eq!(st.tick(sp.after, Timestamp(Millis::hours(19).0)).len(), 1);
    }

    #[test]
    fn full_table_refuses_new_groups() {
        let sp = spec(vec![]);
        let mut st = AbsenceState::new(&sp, 1, Timestamp(0));
        assert!(st.observe(vec!["a".into()], Timestamp(0)));
        assert!(!st.observe(vec!["b".into()], Timestamp(0)));
        assert!(st.observe(vec!["a".into()], Timestamp(5)));
    }

    #[test]
    fn synthetic_doc_places_values() {
        let by = vec![
            KeyExpr::parse("rshoney.decoy.id").unwrap(),
            KeyExpr::parse("rshoney.sensor.id || x").unwrap(),
        ];
        let d = synthetic_doc(&by, &["dcy_1".into(), "sns_2".into()]);
        assert_eq!(
            d,
            json!({"rshoney": {"decoy": {"id": "dcy_1"}, "sensor": {"id": "sns_2"}}})
        );
    }
}
