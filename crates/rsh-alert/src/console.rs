//! The console's records in engine form.
//!
//! rsh-api stores alert rules, notification routes, maintenance windows and suppressions, and
//! rsh-workers loads them into the engine. Both go through this module, so that what the API
//! accepts is exactly what the engine is given. A rule needs no conversion: a stored rule is a
//! rule of a pack (`RULES.md`).
//!
//! A suppression is a filter over the alerts in the console. The engine decides when a rule
//! fires, so only what is known at that moment can be applied: the rule, its severity, and
//! the triggering event's source address, decoy, session and actor ([`MatchField`]). The API
//! refuses a filter over anything else, and turns the filter into a [`Matcher`] that
//! [`mutes_of`] applies to a rule pack.

pub mod values;

use regex::escape;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use crate::alert::{EntityFields, Severity};
use crate::rule::RulePack;
use crate::suppress::MuteScope;

/// What a term of a [`Matcher`] tests.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MatchField {
    /// The rule that fires.
    Rule,
    /// The severity of that rule.
    Severity,
    /// The source address of the triggering event.
    SourceIp,
    /// Its decoy.
    Decoy,
    /// Its session.
    Session,
    /// Its actor.
    Actor,
}

/// The test of a term.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MatchTest {
    /// The field has a value.
    Exists,
    /// Equal, ignoring case.
    Equals(String),
    /// The whole value matches the pattern, `*` standing for any run of characters, ignoring
    /// case.
    Glob(String),
    /// The address is in the network (`10.0.0.0/8`, or a bare address).
    Cidr(String),
}

/// The boolean expression of a suppression.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Matcher {
    /// Every child matches.
    All(Vec<Matcher>),
    /// Any child matches.
    Any(Vec<Matcher>),
    /// The child does not match.
    Not(Box<Matcher>),
    /// A test of one field.
    Term {
        /// The field.
        field: MatchField,
        /// The test.
        test: MatchTest,
    },
}

/// Namespace of the keyed documents in which each engine instance reports what it runs.
pub const REPORT_NAMESPACE: &str = "alert_config_reports";

/// Format of [`RunReport`].
pub const REPORT_FORMAT: u32 = 1;

/// What one engine instance runs of the console's configuration. Written by rsh-workers with
/// a time to live, read by rsh-api to say what is enforced.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunReport {
    /// [`REPORT_FORMAT`].
    pub format: u32,
    /// The instance (a process and one of its lanes).
    pub instance: String,
    /// The latest time, in Unix milliseconds, at which what the instance runs was seen to be
    /// what the store holds (0: nothing loaded).
    pub loaded_at_ms: i64,
    /// Rule id → the revision of the stored rule the engine runs.
    pub rules: std::collections::BTreeMap<String, u64>,
    /// Destination name → kind of sink (`webhook`, `intake`, `syslog`, `chat`, `paging`) of
    /// every destination of the instance that alerts are delivered to.
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub channels: std::collections::BTreeMap<String, String>,
    /// Why the latest configuration was refused, if it was (the engine keeps the last good
    /// one).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refused: Option<String>,
    /// The part of that which concerns the known-scanner and allow lists: what cannot be
    /// read of them, and what is therefore not published.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lists_refused: Option<String>,
}

/// Deepest nesting of a [`Matcher`] that is applied. The conditions it becomes are bounded
/// by the rule language.
pub const MAX_MATCHER_DEPTH: usize = 24;

impl Matcher {
    /// Whether the matcher is nested no deeper than [`MAX_MATCHER_DEPTH`]. A deeper one
    /// covers nothing.
    pub fn within_bounds(&self) -> bool {
        fn walk(m: &Matcher, depth: usize) -> bool {
            depth <= MAX_MATCHER_DEPTH
                && match m {
                    Matcher::All(children) | Matcher::Any(children) => {
                        children.iter().all(|c| walk(c, depth + 1))
                    }
                    Matcher::Not(child) => walk(child, depth + 1),
                    Matcher::Term { .. } => true,
                }
        }
        walk(self, 0)
    }
}

/// What is left of a matcher once the rule is known.
#[derive(Clone, Debug)]
enum Residual {
    Always,
    Never,
    When(Value),
}

fn glob_regex(pattern: &str) -> String {
    let parts: Vec<String> = pattern.split('*').map(escape).collect();
    format!("(?s)^{}$", parts.join(".*"))
}

fn glob_matches(pattern: &str, value: &str) -> bool {
    let (pattern, value) = (pattern.to_lowercase(), value.to_lowercase());
    regex::Regex::new(&glob_regex(&pattern)).is_ok_and(|r| r.is_match(&value))
}

/// The test against a value known now (the rule id or its severity).
fn fixed(test: &MatchTest, value: &str) -> bool {
    match test {
        MatchTest::Exists => !value.is_empty(),
        MatchTest::Equals(want) => want.eq_ignore_ascii_case(value),
        MatchTest::Glob(pattern) => glob_matches(pattern, value),
        MatchTest::Cidr(_) => false,
    }
}

/// The condition of the rule language testing the event at `paths`.
fn condition(test: &MatchTest, paths: &[String]) -> Value {
    let one = |path: &String| match test {
        MatchTest::Exists => json!({"field": path, "exists": true}),
        MatchTest::Equals(want) => json!({"field": path, "eq": want, "ci": true}),
        MatchTest::Glob(pattern) => {
            json!({"field": path, "regex": glob_regex(&pattern.to_lowercase()), "ci": true})
        }
        MatchTest::Cidr(net) => json!({"field": path, "cidr": [net]}),
    };
    let mut tests: Vec<Value> = paths.iter().map(one).collect();
    match tests.len() {
        1 => tests.pop().unwrap_or(Value::Bool(false)),
        _ => json!({ "any": tests }),
    }
}

fn residual(m: &Matcher, rule: &str, severity: Severity, fields: &EntityFields) -> Residual {
    match m {
        Matcher::All(children) => {
            let mut kept = Vec::new();
            for c in children {
                match residual(c, rule, severity, fields) {
                    Residual::Always => {}
                    Residual::Never => return Residual::Never,
                    Residual::When(v) => kept.push(v),
                }
            }
            combine(kept, "all", Residual::Always)
        }
        Matcher::Any(children) => {
            let mut kept = Vec::new();
            for c in children {
                match residual(c, rule, severity, fields) {
                    Residual::Never => {}
                    Residual::Always => return Residual::Always,
                    Residual::When(v) => kept.push(v),
                }
            }
            combine(kept, "any", Residual::Never)
        }
        Matcher::Not(child) => match residual(child, rule, severity, fields) {
            Residual::Always => Residual::Never,
            Residual::Never => Residual::Always,
            Residual::When(v) => Residual::When(json!({ "not": v })),
        },
        Matcher::Term { field, test } => {
            let paths = match field {
                MatchField::Rule => {
                    return if fixed(test, rule) {
                        Residual::Always
                    } else {
                        Residual::Never
                    };
                }
                MatchField::Severity => {
                    return if fixed(test, severity.as_str()) {
                        Residual::Always
                    } else {
                        Residual::Never
                    };
                }
                MatchField::SourceIp => &fields.source,
                MatchField::Decoy => &fields.decoy,
                MatchField::Session => &fields.session,
                MatchField::Actor => &fields.actor,
            };
            // A bare address tests as the host network.
            let test = match (field, test) {
                (MatchField::SourceIp, MatchTest::Equals(a)) => MatchTest::Cidr(a.clone()),
                _ => test.clone(),
            };
            if paths.is_empty() {
                Residual::Never
            } else {
                Residual::When(condition(&test, paths))
            }
        }
    }
}

fn combine(mut kept: Vec<Value>, op: &str, empty: Residual) -> Residual {
    match kept.len() {
        0 => empty,
        1 => kept.pop().map_or(empty, Residual::When),
        _ => {
            let mut o = Map::new();
            o.insert(op.to_owned(), Value::Array(kept));
            Residual::When(Value::Object(o))
        }
    }
}

/// The mutes a suppression becomes against the rules of `pack`: rules sharing a condition
/// are one mute; one that covers every rule without naming any is global. Empty when the
/// matcher matches no rule of the pack, or is nested too deeply to be read.
pub fn mutes_of(
    matcher: &Matcher,
    pack: &RulePack,
    fields: &EntityFields,
) -> Vec<(MuteScope, Option<Value>)> {
    // Nothing is hidden by what cannot be understood. The whole matcher is refused: a part
    // left out under a `Not` would cover everything.
    if !matcher.within_bounds() {
        return Vec::new();
    }
    // Condition (serialised, `None` for "always") → the rules it applies to.
    let mut groups: std::collections::BTreeMap<Option<String>, (Option<Value>, Vec<String>)> =
        std::collections::BTreeMap::new();
    for rule in &pack.rules {
        let (key, when) = match residual(matcher, &rule.id, rule.severity, fields) {
            Residual::Never => continue,
            Residual::Always => (None, None),
            Residual::When(v) => (Some(v.to_string()), Some(v)),
        };
        groups
            .entry(key)
            .or_insert_with(|| (when, Vec::new()))
            .1
            .push(rule.id.clone());
    }
    let total = pack.rules.len();
    groups
        .into_values()
        .map(|(when, rules)| {
            let scope = if rules.len() == total {
                MuteScope::Global
            } else {
                MuteScope::Rules(rules)
            };
            (scope, when)
        })
        .collect()
}

fn field(spec: &Value, key: &str) -> Value {
    spec.get(key).cloned().unwrap_or(Value::Null)
}

fn or(spec: &Value, key: &str, default: Value) -> Value {
    match spec.get(key) {
        Some(v) if !v.is_null() => v.clone(),
        _ => default,
    }
}

/// A stored notification route as an engine destination (`DestinationSpec`'s serde form).
pub fn destination_of(spec: &Value) -> Value {
    let rules = match spec.get("rules").and_then(Value::as_array) {
        Some(a) if !a.is_empty() => Value::Array(a.clone()),
        _ => Value::Null,
    };
    let rate_limit = match spec.get("rate_limit") {
        Some(r) if !r.is_null() => json!({
            "max": field(r, "max"),
            "per": field(r, "per"),
            "overflow": or(r, "overflow", json!("digest")),
            "exempt_min_severity": field(r, "exempt_min_severity"),
        }),
        _ => Value::Null,
    };
    let digest = match spec.get("digest") {
        Some(d) if !d.is_null() => json!({
            "every": field(d, "every"),
            "immediate_min_severity": field(d, "immediate_min_severity"),
            "max_items": or(d, "max_items", json!(100)),
        }),
        _ => Value::Null,
    };
    json!({
        "name": field(spec, "name"),
        "enabled": or(spec, "enabled", json!(true)),
        "min_severity": field(spec, "min_severity"),
        "notify_on": or(spec, "notify_on", json!(["opened", "renotified"])),
        "rules": rules,
        "exclude_rules": or(spec, "exclude_rules", json!([])),
        "rate_limit": rate_limit,
        "digest": digest,
    })
}

/// A stored maintenance window as an engine window (`MaintenanceSpec`'s serde form), under
/// the identifier `id`.
pub fn maintenance_of(spec: &Value, id: &str) -> Value {
    json!({
        "id": id,
        "reason": field(spec, "reason"),
        "decoys": or(spec, "decoys", json!([])),
        "sensors": or(spec, "sensors", json!([])),
        "sensor_groups": or(spec, "sensor_groups", json!([])),
        "start": field(spec, "start"),
        "end": field(spec, "end"),
        "repeat_every": field(spec, "repeat_every"),
        "until": field(spec, "until"),
        "max_severity": field(spec, "max_severity"),
        "calendar": field(spec, "calendar"),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::condition::{Condition, EvalCtx};
    use crate::time::Timestamp;

    fn pack() -> RulePack {
        RulePack::from_value(&json!({
            "format": 1, "pack": "t", "version": 1,
            "rules": [
                {"id": "a.low", "version": 1, "severity": "low", "title": "a", "when": true},
                {"id": "b.high", "version": 1, "severity": "high", "title": "b", "when": true},
                {"id": "c.low", "version": 1, "severity": "low", "title": "c", "when": true},
            ]
        }))
        .expect("pack")
    }

    fn term(field: MatchField, test: MatchTest) -> Matcher {
        Matcher::Term { field, test }
    }

    fn eq(field: MatchField, v: &str) -> Matcher {
        term(field, MatchTest::Equals(v.into()))
    }

    fn hides(m: &Matcher, rule: &str, event: &Value) -> bool {
        mutes_of(m, &pack(), &EntityFields::default())
            .iter()
            .any(|(scope, when)| {
                let in_scope = match scope {
                    MuteScope::Global => true,
                    MuteScope::Rules(r) => r.iter().any(|x| x == rule),
                };
                in_scope
                    && when.as_ref().is_none_or(|w| {
                        let ctx = EvalCtx {
                            event_time: Timestamp(0),
                            max_values: 256,
                            max_field_bytes: 65_536,
                        };
                        Condition::compile(w, "when")
                            .expect("compiles")
                            .eval(event, &ctx)
                    })
            })
    }

    #[test]
    fn a_filter_without_rule_terms_is_one_global_mute() {
        let m = eq(MatchField::SourceIp, "203.0.113.9");
        let mutes = mutes_of(&m, &pack(), &EntityFields::default());
        assert_eq!(mutes.len(), 1);
        assert_eq!(mutes[0].0, MuteScope::Global);
        let hit = json!({"source": {"ip": "203.0.113.9"}});
        let miss = json!({"source": {"ip": "203.0.113.10"}});
        assert!(hides(&m, "a.low", &hit));
        assert!(!hides(&m, "a.low", &miss));
        assert!(!hides(&m, "a.low", &json!({})));
    }

    #[test]
    fn a_matcher_nested_too_deeply_hides_nothing() {
        let mut m = eq(MatchField::SourceIp, "203.0.113.9");
        for _ in 0..=MAX_MATCHER_DEPTH {
            m = Matcher::Not(Box::new(m));
        }
        assert!(!m.within_bounds());
        assert!(mutes_of(&m, &pack(), &EntityFields::default()).is_empty());
    }

    #[test]
    fn rule_and_severity_terms_select_rules() {
        let low = eq(MatchField::Severity, "LOW");
        assert!(hides(&low, "a.low", &json!({})));
        assert!(hides(&low, "c.low", &json!({})));
        assert!(!hides(&low, "b.high", &json!({})));
        let glob = term(MatchField::Rule, MatchTest::Glob("*.low".into()));
        assert!(hides(&glob, "c.low", &json!({})));
        assert!(!hides(&glob, "b.high", &json!({})));
        assert!(
            mutes_of(
                &eq(MatchField::Rule, "none"),
                &pack(),
                &EntityFields::default()
            )
            .is_empty()
        );
    }

    #[test]
    fn or_and_not_keep_their_meaning_per_rule() {
        // rule:b.high OR source.ip:203.0.113.0/24
        let either = Matcher::Any(vec![
            eq(MatchField::Rule, "b.high"),
            term(
                MatchField::SourceIp,
                MatchTest::Cidr("203.0.113.0/24".into()),
            ),
        ]);
        let inside = json!({"source": {"ip": "203.0.113.200"}});
        let outside = json!({"source": {"ip": "198.51.100.1"}});
        assert!(hides(&either, "b.high", &outside));
        assert!(hides(&either, "a.low", &inside));
        assert!(!hides(&either, "a.low", &outside));
        // NOT rule:a.low AND NOT source.ip:...: hides everything but both.
        let neither = Matcher::All(vec![
            Matcher::Not(Box::new(eq(MatchField::Rule, "a.low"))),
            Matcher::Not(Box::new(eq(MatchField::SourceIp, "203.0.113.200"))),
        ]);
        assert!(!hides(&neither, "a.low", &outside));
        assert!(!hides(&neither, "b.high", &inside));
        assert!(hides(&neither, "b.high", &outside));
        assert!(hides(&neither, "b.high", &json!({})));
    }

    #[test]
    fn keywords_and_globs_ignore_case_and_escape() {
        let m = eq(MatchField::Session, "Ses_AbC");
        assert!(hides(
            &m,
            "a.low",
            &json!({"rshoney": {"session": {"id": "ses_abc"}}})
        ));
        let m = term(MatchField::Decoy, MatchTest::Glob("dcy_(fs)*".into()));
        assert!(hides(
            &m,
            "a.low",
            &json!({"rshoney": {"decoy": {"id": "DCY_(fs)9"}}})
        ));
        assert!(!hides(
            &m,
            "a.low",
            &json!({"rshoney": {"decoy": {"id": "dcy_fs9"}}})
        ));
        let exists = term(MatchField::Actor, MatchTest::Exists);
        assert!(hides(
            &exists,
            "a.low",
            &json!({"rshoney": {"actor": {"id": "act_1"}}})
        ));
        assert!(!hides(&exists, "a.low", &json!({})));
    }

    #[test]
    fn a_route_record_is_a_destination() {
        let spec = json!({
            "id": "rte_x", "name": "siem", "channel": "siem", "min_severity": "medium",
            "notify_on": ["opened"], "rules": [], "exclude_rules": [], "enabled": false,
            "rate_limit": {"max": 5, "per": "1m"}
        });
        let d: crate::route::DestinationSpec =
            serde_json::from_value(destination_of(&spec)).expect("destination");
        assert_eq!(d.name, "siem");
        assert!(!d.enabled);
        assert!(d.rules.is_none());
        assert_eq!(d.rate_limit.map(|r| r.max), Some(5));
    }

    #[test]
    fn a_window_record_is_a_maintenance_spec() {
        let spec = json!({
            "id": "mwn_x", "reason": "patching", "decoys": ["dcy_a"],
            "start": "2026-12-01T00:00:00Z", "end": "2026-12-01T01:00:00Z"
        });
        let w: crate::suppress::MaintenanceSpec =
            serde_json::from_value(maintenance_of(&spec, "mwn_x")).expect("window");
        assert_eq!((w.id.as_str(), w.decoys.len()), ("mwn_x", 1));
    }

    #[test]
    fn matchers_round_trip() {
        let m = Matcher::Any(vec![Matcher::Not(Box::new(eq(MatchField::Rule, "x")))]);
        let v = serde_json::to_value(&m).expect("json");
        assert_eq!(serde_json::from_value::<Matcher>(v).expect("back"), m);
    }
}
