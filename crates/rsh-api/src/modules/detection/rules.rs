//! Alert rules in the rule format of `rsh-alert` (`crates/rsh-alert/RULES.md`), one rule per
//! resource, keyed by the rule id. The alert engine loads them as a pack (JSON is YAML, so a
//! pack serialised from these records is read by `RulePack::from_yaml`).
//!
//! Validation goes through the [`RuleValidator`] port. The in-memory validator checks the
//! structure documented in `RULES.md` (keys, kinds, operators, operand types, durations,
//! templates, paths, limits); production plugs `rsh-alert`'s loader in, which is stricter
//! (regular expressions compiled, CIDR checked byte by byte).

use std::sync::LazyLock;
use std::time::Duration;

use axum::response::Response;
use rsh_base::BoxFuture;
use rsh_core::Timestamp;
use rsh_core::vocab::Severity;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use crate::app::{ApiJson, ApiPath, Ctx, ListReq};
use crate::audit::AuditEvent;
use crate::error::{ApiError, ErrorCode, FieldProblem, Location};
use crate::etag::ViewMeta;
use crate::list::filter::{Filter, Term};
use crate::list::{FieldSet, ListQuery};
use crate::modules::shared::{Resource, Stored, list_resources, load};
use crate::store::{Repository, Versioned};

use super::backtest::BacktestRun;
use super::jobs::{
    BacktestRequest, JobKind, JobState, Progress, RuleTester, accepted, jobs, new_job, store_job,
};
use super::live::{LiveAlertConfig, refusal};
use super::routing::{cidr_contains, parse_cidr};

fn yes() -> bool {
    true
}

/// An alert rule (keys and meaning as in `rsh-alert`'s `RULES.md` §2).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AlertRule {
    /// Rule id: 1–128 characters of `a-z 0-9 . _ -`, starting with a letter or digit. Stable
    /// across versions; the resource identifier.
    pub id: String,
    /// Version (≥ 1). Must increase when the logic (`when`, kind, `dedup`) changes.
    pub version: u32,
    /// Enabled (default true).
    #[serde(default = "yes")]
    pub enabled: bool,
    /// Severity (docs/05 §6).
    pub severity: Severity,
    /// Title template (`{{source.ip}}`, `{{$count}}`…).
    pub title: String,
    /// Summary template.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub summary: Option<String>,
    /// Description.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// References.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub references: Vec<String>,
    /// Tags, copied to alerts.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<String>,
    /// Condition selecting events (required except for sequences).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub when: Option<Value>,
    /// Threshold kind.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "Option<Map<String, Value>>")]
    pub threshold: Option<Value>,
    /// Sequence kind.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "Option<Map<String, Value>>")]
    pub sequence: Option<Value>,
    /// Absence kind.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "Option<Map<String, Value>>")]
    pub absence: Option<Value>,
    /// First-seen kind.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "Option<Map<String, Value>>")]
    pub first_seen: Option<Value>,
    /// Deduplication keys (`{by: [...]}`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "Option<Map<String, Value>>")]
    pub dedup: Option<Value>,
    /// Exclusive group.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "Option<ExclusiveGroup>")]
    pub exclusive: Option<Value>,
    /// Auto-close after this long without a firing (duration or `never`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auto_close: Option<String>,
    /// Re-notification intervals (list of durations, or `never`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub renotify: Option<Value>,
}

impl AlertRule {
    /// The rule kind (`match`, `threshold`, `sequence`, `absence`, `first_seen`).
    pub fn kind(&self) -> &'static str {
        if self.threshold.is_some() {
            "threshold"
        } else if self.sequence.is_some() {
            "sequence"
        } else if self.absence.is_some() {
            "absence"
        } else if self.first_seen.is_some() {
            "first_seen"
        } else {
            "match"
        }
    }

    fn logic(&self) -> (Option<&Value>, [Option<&Value>; 4], Option<&Value>) {
        (
            self.when.as_ref(),
            [
                self.threshold.as_ref(),
                self.sequence.as_ref(),
                self.absence.as_ref(),
                self.first_seen.as_ref(),
            ],
            self.dedup.as_ref(),
        )
    }
}

/// Exclusive group of a rule: its name, or `{group, by}` with the keys identifying the same
/// activity across the group's rules (rsh-alert `RULES.md`).
#[derive(JsonSchema)]
#[serde(untagged)]
#[allow(dead_code)]
pub enum ExclusiveGroup {
    /// Group name.
    Name(String),
    /// Group name and keys.
    Keyed {
        /// Group name.
        group: String,
        /// Keys (field paths).
        #[serde(default)]
        by: Vec<Value>,
    },
}

/// One problem found in a rule.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, JsonSchema)]
pub struct RuleProblem {
    /// Location (`when.any[1].cidr`).
    pub location: String,
    /// What is wrong.
    pub message: String,
}

/// Validates alert rules (production: `rsh_alert::RulePack::from_yaml` on a one-rule pack).
pub trait RuleValidator: Send + Sync + 'static {
    /// The problems of `rule` (empty when valid).
    fn validate(&self, rule: &AlertRule) -> Vec<RuleProblem>;
}

/// The engine's own validation: the rule as a one-rule pack through
/// `rsh_alert::RulePack::from_value` (every key and form the engine accepts: `threshold.fire`,
/// `exclusive: {group, by}`…), then the structural checks of [`StructuralRuleValidator`] the
/// engine does not make (templates, list sizes) on the keys both know.
#[derive(Default)]
pub struct EngineRuleValidator;

impl RuleValidator for EngineRuleValidator {
    fn validate(&self, rule: &AlertRule) -> Vec<RuleProblem> {
        let Ok(value) = serde_json::to_value(rule) else {
            return vec![RuleProblem {
                location: String::new(),
                message: "the rule does not serialise".into(),
            }];
        };
        let pack = serde_json::json!({
            "format": rsh_alert::rule::FORMAT_VERSION,
            "pack": "api.validation",
            "version": 1,
            "rules": [value],
        });
        let mut out: Vec<RuleProblem> = match rsh_alert::RulePack::from_value(&pack) {
            Ok(_) => Vec::new(),
            Err(e) => {
                let issues = e.issues();
                if issues.is_empty() {
                    vec![RuleProblem {
                        location: String::new(),
                        message: crate::error::clip(&e.to_string(), 500),
                    }]
                } else {
                    issues
                        .iter()
                        .take(100)
                        .map(|i| RuleProblem {
                            location: i
                                .location
                                .trim_start_matches("$.")
                                .trim_start_matches("rules[0]")
                                .trim_start_matches('.')
                                .to_owned(),
                            message: crate::error::clip(&i.message, 500),
                        })
                        .collect()
                }
            }
        };
        // Structural checks the engine does not make, on locations it did not contest.
        for p in StructuralRuleValidator.validate(rule) {
            if !out.iter().any(|o| p.location.starts_with(&o.location))
                && matches!(
                    p.location.split('.').next(),
                    Some("title" | "summary" | "description" | "references" | "tags")
                )
            {
                out.push(p);
            }
        }
        out
    }
}

/// Structural validator following `RULES.md`.
#[derive(Default)]
pub struct StructuralRuleValidator;

/// Operators of field tests.
const OPERATORS: &[&str] = &[
    "eq",
    "ne",
    "in",
    "not_in",
    "cidr",
    "prefix",
    "suffix",
    "contains",
    "regex",
    "gt",
    "gte",
    "lt",
    "lte",
    "before",
    "after",
    "older_than",
    "newer_than",
    "exists",
];
const CI_OPERATORS: &[&str] = &[
    "eq", "ne", "in", "not_in", "prefix", "suffix", "contains", "regex",
];
const VARIABLES: &[&str] = &[
    "$rule",
    "$rule_version",
    "$severity",
    "$count",
    "$distinct",
    "$values",
    "$group",
    "$window",
    "$idle",
];
const ENTITIES: &[&str] = &[
    "decoy",
    "session",
    "actor",
    "source",
    "vulnerability",
    "token",
    "user",
    "artifact",
    "sensor",
];

/// Parses a duration of `RULES.md` (`500ms`, `30s`, `10m`, `1h30m`, `2d`, `1w`; at most 3660
/// days).
pub fn parse_duration(s: &str) -> Option<Duration> {
    let b = s.as_bytes();
    if b.is_empty() || b.len() > 32 {
        return None;
    }
    let mut total: u128 = 0;
    let mut i = 0;
    while i < b.len() {
        let start = i;
        while b.get(i).is_some_and(u8::is_ascii_digit) {
            i += 1;
        }
        let n: u128 = s.get(start..i)?.parse().ok()?;
        let unit_start = i;
        while b.get(i).is_some_and(u8::is_ascii_lowercase) {
            i += 1;
        }
        let ms: u128 = match s.get(unit_start..i)? {
            "ms" => 1,
            "s" => 1_000,
            "m" => 60_000,
            "h" => 3_600_000,
            "d" => 86_400_000,
            "w" => 604_800_000,
            _ => return None,
        };
        total = total.checked_add(n.checked_mul(ms)?)?;
    }
    if total == 0 || total > 3660 * 86_400_000 {
        return None;
    }
    Some(Duration::from_millis(u64::try_from(total).ok()?))
}

/// True for a field path of `RULES.md`.
pub fn path_ok(p: &str) -> bool {
    let segs: Vec<&str> = p.split('.').collect();
    !p.is_empty()
        && segs.len() <= 16
        && segs.iter().all(|s| {
            !s.is_empty()
                && s.len() <= 128
                && !s
                    .chars()
                    .any(|c| c.is_whitespace() || c.is_control() || matches!(c, '|' | '{' | '}'))
        })
}

fn id_ok(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"._-".contains(&b))
        && s.bytes().next().is_some_and(|b| b.is_ascii_alphanumeric())
}

struct Checker {
    problems: Vec<RuleProblem>,
    tests: usize,
}

impl Checker {
    fn add(&mut self, loc: &str, msg: &str) {
        if self.problems.len() < 100 {
            self.problems.push(RuleProblem {
                location: loc.to_owned(),
                message: msg.to_owned(),
            });
        }
    }

    fn template(&mut self, loc: &str, t: &str) {
        if t.chars().count() > 4096 {
            return self.add(loc, "at most 4096 characters");
        }
        let mut rest = t;
        while let Some(open) = rest.find("{{") {
            let after = &rest[open + 2..];
            let Some(close) = after.find("}}") else {
                return self.add(loc, "unclosed `{{`");
            };
            let var = after[..close].trim();
            let ok = if let Some(kind) = var.strip_prefix("$entities.") {
                ENTITIES.contains(&kind)
            } else if var.starts_with('$') {
                VARIABLES.contains(&var)
            } else {
                path_ok(var)
            };
            if !ok {
                self.add(loc, "unknown template variable");
            }
            rest = &after[close + 2..];
        }
    }

    fn keys(&mut self, loc: &str, v: &Value, by_key_alternatives: bool) {
        match v.as_array() {
            Some(a) if a.len() <= 8 => {
                for (i, k) in a.iter().enumerate() {
                    let ok = k.as_str().is_some_and(|s| {
                        if by_key_alternatives {
                            s.split("||").all(|p| path_ok(p.trim()))
                        } else {
                            path_ok(s)
                        }
                    });
                    if !ok {
                        self.add(&format!("{loc}[{i}]"), "a field path");
                    }
                }
            }
            _ => self.add(loc, "a list of at most 8 keys"),
        }
    }

    fn duration(&mut self, loc: &str, v: Option<&Value>, required: bool) {
        match v {
            None if !required => {}
            Some(Value::String(s)) if parse_duration(s).is_some() => {}
            _ => self.add(loc, "a duration (`30s`, `10m`, `1h30m`, `2d`)"),
        }
    }

    fn only(&mut self, loc: &str, obj: &Map<String, Value>, allowed: &[&str]) {
        for k in obj.keys() {
            if !allowed.contains(&k.as_str()) {
                self.add(&format!("{loc}.{k}"), "unknown key");
            }
        }
    }

    fn condition(&mut self, loc: &str, v: &Value, depth: usize) {
        if depth > 32 {
            return self.add(loc, "conditions nest at most 32 deep");
        }
        let obj = match v {
            Value::Bool(_) => return,
            Value::Object(o) => o,
            _ => {
                return self.add(
                    loc,
                    "a condition: `true`, `false`, `all`, `any`, `not` or a field test",
                );
            }
        };
        for combinator in ["all", "any"] {
            if let Some(list) = obj.get(combinator) {
                if obj.len() != 1 {
                    return self.add(loc, "a combinator stands alone");
                }
                match list.as_array() {
                    Some(a) if !a.is_empty() => {
                        for (i, c) in a.iter().enumerate() {
                            self.condition(&format!("{loc}.{combinator}[{i}]"), c, depth + 1);
                        }
                    }
                    _ => self.add(loc, "a non-empty list of conditions"),
                }
                return;
            }
        }
        if let Some(c) = obj.get("not") {
            if obj.len() != 1 {
                return self.add(loc, "`not` stands alone");
            }
            return self.condition(&format!("{loc}.not"), c, depth + 1);
        }
        self.tests += 1;
        if self.tests > 1024 {
            return self.add(loc, "at most 1024 field tests");
        }
        if !obj
            .get("field")
            .and_then(Value::as_str)
            .is_some_and(path_ok)
        {
            self.add(&format!("{loc}.field"), "a field path");
        }
        let ops: Vec<&str> = obj
            .keys()
            .map(String::as_str)
            .filter(|k| OPERATORS.contains(k))
            .collect();
        self.only(loc, obj, &[OPERATORS, &["field", "ci"]].concat());
        let [op] = ops.as_slice() else {
            return self.add(loc, "exactly one operator");
        };
        if let Some(ci) = obj.get("ci") {
            if !ci.is_boolean() {
                self.add(&format!("{loc}.ci"), "a boolean");
            } else if !CI_OPERATORS.contains(op) {
                self.add(&format!("{loc}.ci"), "not allowed with this operator");
            }
        }
        let operand = obj.get(*op).unwrap_or(&Value::Null);
        let oloc = format!("{loc}.{op}");
        let scalar = |v: &Value| v.is_string() || v.is_number() || v.is_boolean();
        let strings = |v: &Value| match v {
            Value::String(_) => true,
            Value::Array(a) => !a.is_empty() && a.len() <= 10_000 && a.iter().all(Value::is_string),
            _ => false,
        };
        let ok = match *op {
            "eq" | "ne" => scalar(operand),
            "in" | "not_in" => operand
                .as_array()
                .is_some_and(|a| !a.is_empty() && a.len() <= 10_000 && a.iter().all(scalar)),
            "cidr" => {
                strings(operand)
                    && match operand {
                        Value::String(s) => parse_cidr(s).is_some(),
                        Value::Array(a) => {
                            a.iter().all(|s| s.as_str().and_then(parse_cidr).is_some())
                        }
                        _ => false,
                    }
            }
            "prefix" | "suffix" | "contains" => strings(operand),
            "regex" => operand
                .as_str()
                .is_some_and(|s| !s.is_empty() && s.chars().count() <= 4096),
            "gt" | "gte" | "lt" | "lte" => operand.is_number(),
            "before" | "after" => operand
                .as_str()
                .is_some_and(|s| Timestamp::parse(s).is_ok()),
            "older_than" | "newer_than" => operand
                .as_str()
                .is_some_and(|s| parse_duration(s).is_some()),
            "exists" => operand.is_boolean(),
            _ => false,
        };
        if !ok {
            self.add(&oloc, "operand of the wrong type or out of range");
        }
    }
}

impl RuleValidator for StructuralRuleValidator {
    fn validate(&self, r: &AlertRule) -> Vec<RuleProblem> {
        let mut c = Checker {
            problems: Vec::new(),
            tests: 0,
        };
        if !id_ok(&r.id) {
            c.add(
                "id",
                "1 to 128 characters of a-z 0-9 . _ -, starting with a letter or digit",
            );
        }
        if r.version == 0 {
            c.add("version", "at least 1");
        }
        if r.title.trim().is_empty() {
            c.add("title", "required");
        }
        c.template("title", &r.title);
        if let Some(s) = &r.summary {
            c.template("summary", s);
        }
        if r.description
            .as_ref()
            .is_some_and(|d| d.chars().count() > 4096)
        {
            c.add("description", "at most 4096 characters");
        }
        for (name, list) in [("references", &r.references), ("tags", &r.tags)] {
            if list.len() > 64 || list.iter().any(|s| s.chars().count() > 1024) {
                c.add(name, "at most 64 strings of at most 1024 characters");
            }
        }
        let kinds = [&r.threshold, &r.sequence, &r.absence, &r.first_seen]
            .iter()
            .filter(|k| k.is_some())
            .count();
        if kinds > 1 {
            c.add(
                "threshold",
                "at most one of threshold, sequence, absence, first_seen",
            );
        }
        match &r.when {
            Some(w) => c.condition("when", w, 0),
            None if r.sequence.is_none() => c.add("when", "required (except for sequences)"),
            None => {}
        }
        if let Some(t) = &r.threshold {
            match t.as_object() {
                Some(o) => {
                    c.only(
                        "threshold",
                        o,
                        &["window", "type", "by", "distinct", "gte", "gt", "fire"],
                    );
                    c.duration("threshold.window", o.get("window"), true);
                    if let Some(ty) = o.get("type")
                        && !matches!(ty.as_str(), Some("sliding" | "tumbling"))
                    {
                        c.add("threshold.type", "`sliding` or `tumbling`");
                    }
                    if let Some(by) = o.get("by") {
                        c.keys("threshold.by", by, true);
                    }
                    if let Some(d) = o.get("distinct")
                        && !d.as_str().is_some_and(path_ok)
                    {
                        c.add("threshold.distinct", "a field path");
                    }
                    let n = match (o.get("gte"), o.get("gt")) {
                        (Some(v), None) => v.as_u64(),
                        (None, Some(v)) => v.as_u64().map(|x| x.saturating_add(1)),
                        _ => None,
                    };
                    if !n.is_some_and(|n| (1..=100_000).contains(&n)) {
                        c.add(
                            "threshold",
                            "one of `gte` or `gt`, a threshold between 1 and 100000",
                        );
                    }
                }
                None => c.add("threshold", "an object"),
            }
        }
        if let Some(s) = &r.sequence {
            match s.as_object() {
                Some(o) => {
                    c.only("sequence", o, &["ordered", "within", "by", "steps"]);
                    c.duration("sequence.within", o.get("within"), true);
                    if o.get("ordered").is_some_and(|v| !v.is_boolean()) {
                        c.add("sequence.ordered", "a boolean");
                    }
                    if let Some(by) = o.get("by") {
                        c.keys("sequence.by", by, true);
                    }
                    match o.get("steps").and_then(Value::as_array) {
                        Some(steps) if (2..=16).contains(&steps.len()) => {
                            let mut names = std::collections::BTreeSet::new();
                            for (i, st) in steps.iter().enumerate() {
                                let loc = format!("sequence.steps[{i}]");
                                let Some(so) = st.as_object() else {
                                    c.add(&loc, "an object with `name` and `when`");
                                    continue;
                                };
                                c.only(&loc, so, &["name", "when"]);
                                match so.get("name").and_then(Value::as_str) {
                                    Some(n)
                                        if !n.is_empty() && n.len() <= 128 && names.insert(n) => {}
                                    _ => c.add(&format!("{loc}.name"), "a unique name"),
                                }
                                match so.get("when") {
                                    Some(w) => c.condition(&format!("{loc}.when"), w, 0),
                                    None => c.add(&format!("{loc}.when"), "required"),
                                }
                            }
                        }
                        _ => c.add("sequence.steps", "2 to 16 steps"),
                    }
                }
                None => c.add("sequence", "an object"),
            }
        }
        if let Some(a) = &r.absence {
            match a.as_object() {
                Some(o) => {
                    c.only("absence", o, &["after", "by", "expected"]);
                    c.duration("absence.after", o.get("after"), true);
                    match o.get("by") {
                        Some(by) if by.as_array().is_some_and(|a| !a.is_empty()) => {
                            c.keys("absence.by", by, true);
                        }
                        _ => c.add("absence.by", "at least one key"),
                    }
                    if let Some(e) = o.get("expected")
                        && !e.as_array().is_some_and(|a| {
                            a.len() <= 10_000
                                && a.iter().all(|g| {
                                    g.as_array().is_some_and(|g| g.iter().all(Value::is_string))
                                })
                        })
                    {
                        c.add("absence.expected", "a list of key lists");
                    }
                }
                None => c.add("absence", "an object"),
            }
        }
        if let Some(f) = &r.first_seen {
            match f.as_object() {
                Some(o) => {
                    c.only("first_seen", o, &["value", "by", "mode"]);
                    if !o.get("value").and_then(Value::as_str).is_some_and(path_ok) {
                        c.add("first_seen.value", "a field path");
                    }
                    if let Some(by) = o.get("by") {
                        c.keys("first_seen.by", by, true);
                    }
                    if let Some(m) = o.get("mode")
                        && !matches!(m.as_str(), Some("new" | "change"))
                    {
                        c.add("first_seen.mode", "`new` or `change`");
                    }
                }
                None => c.add("first_seen", "an object"),
            }
        }
        if let Some(d) = &r.dedup {
            match d.as_object() {
                Some(o) => {
                    c.only("dedup", o, &["by"]);
                    match o.get("by") {
                        Some(by) => c.keys("dedup.by", by, true),
                        None => c.add("dedup.by", "required"),
                    }
                }
                None => c.add("dedup", "an object `{by: [...]}`"),
            }
        }
        match &r.exclusive {
            None => {}
            Some(Value::String(e)) if id_ok(e) => {}
            Some(Value::Object(o)) => {
                c.only("exclusive", o, &["group", "by"]);
                if !o.get("group").and_then(Value::as_str).is_some_and(id_ok) {
                    c.add("exclusive.group", "a group name of a-z 0-9 . _ -");
                }
                if let Some(by) = o.get("by") {
                    c.keys("exclusive.by", by, true);
                }
            }
            Some(_) => c.add(
                "exclusive",
                "a group name of a-z 0-9 . _ -, or `{group, by}`",
            ),
        }
        if let Some(a) = &r.auto_close
            && a != "never"
            && parse_duration(a).is_none()
        {
            c.add("auto_close", "a duration or `never`");
        }
        match &r.renotify {
            None => {}
            Some(Value::String(s)) if s == "never" => {}
            Some(Value::Array(a)) if a.len() <= 16 => {
                for (i, d) in a.iter().enumerate() {
                    c.duration(&format!("renotify[{i}]"), Some(d), true);
                }
            }
            Some(_) => c.add("renotify", "a list of at most 16 durations, or `never`"),
        }
        c.problems
    }
}

/// The catalog name of the group of the object form of `exclusive`.
const GROUP_FIELD: &str = "exclusive_group";

/// `query` with every test of `exclusive` also made against the group of `{group, by}`: the
/// rule format writes `exclusive: name` and `exclusive: {group: name, by: [...]}` for the same
/// thing.
fn exclusive_groups(mut query: ListQuery) -> ListQuery {
    if let (Some((name, _)), Some((group, _))) =
        (query.fields.get("exclusive"), query.fields.get(GROUP_FIELD))
    {
        query.filter = query.filter.map(|f| either_form(f, name, group));
    }
    query
}

/// Recursion as deep as the parsed filter, which its limits bound.
fn either_form(filter: Filter, name: usize, group: usize) -> Filter {
    let each = |c: Vec<Filter>| -> Vec<Filter> {
        c.into_iter().map(|c| either_form(c, name, group)).collect()
    };
    match filter {
        Filter::And(c) => Filter::And(each(c)),
        Filter::Or(c) => Filter::Or(each(c)),
        Filter::Not(c) => Filter::Not(Box::new(either_form(*c, name, group))),
        Filter::Term(t) if t.field == Some(name) => Filter::Or(vec![
            Filter::Term(Term {
                field: Some(group),
                predicate: t.predicate.clone(),
            }),
            Filter::Term(t),
        ]),
        term @ Filter::Term(_) => term,
    }
}

/// `GET` the rules: the generic collection, with `exclusive` reading both forms.
pub async fn list(ctx: Ctx, ListReq(mut req): ListReq) -> Result<Response, ApiError> {
    req.query = exclusive_groups(req.query);
    list_resources::<AlertRule>(ctx, ListReq(req)).await
}

/// An alert rule as served. Filter fields point into this shape (`/spec/…`, `/meta/…`), which
/// is also the stored shape, so filters and exports agree; `enforced` is added when it is
/// served.
#[derive(Debug, Serialize, JsonSchema)]
pub struct AlertRuleView {
    /// Identifier.
    pub id: String,
    /// Specification.
    pub spec: AlertRule,
    /// Revision, entity tag, creation and change.
    pub meta: ViewMeta,
    /// Whether the alert engine that raises alerts has reported that it runs this revision of
    /// the rule. `false` when nothing applies the console's rules to it: the rule is stored
    /// (it can be back-tested) and raises nothing.
    pub enforced: bool,
    /// Why the running engines refuse what the console holds, naming the record at fault
    /// (not necessarily this rule). Until that record is fixed or deleted, nothing written
    /// since the last configuration they took is in force. Absent when they take it, or when
    /// nothing can say.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub refused: Option<String>,
}

impl Resource for AlertRule {
    fn enforced<'a>(
        ctx: &'a Ctx,
        items: &'a [(String, Versioned<Stored<Self>>)],
    ) -> BoxFuture<'a, Option<Vec<bool>>> {
        Box::pin(async move {
            // No adapter, or one that cannot say: nothing is known to be in force.
            let loaded = match ctx.port::<dyn LiveAlertConfig>() {
                Ok(live) => live.loaded().await.unwrap_or_else(|e| {
                    tracing::warn!(error = ?e, "what the alert engine runs is not known");
                    None
                }),
                Err(_) => None,
            };
            Some(
                items
                    .iter()
                    .map(|(id, v)| {
                        loaded
                            .as_ref()
                            .is_some_and(|l| l.runs(id, v.revision, v.value.meta.updated_at))
                    })
                    .collect(),
            )
        })
    }
    const KIND: &'static str = "alert_rule";
    fn refused(ctx: &Ctx) -> BoxFuture<'_, Option<String>> {
        Box::pin(refusal(ctx))
    }
    fn key(&self) -> String {
        self.id.clone()
    }
    fn fields() -> &'static FieldSet {
        static SET: LazyLock<FieldSet> = LazyLock::new(|| {
            FieldSet::builder("/spec/id")
                .keyword("id", "/spec/id", "Rule id.")
                .sortable()
                .number("version", "/spec/version", "Version.")
                .sortable()
                .enumeration(
                    "severity",
                    "/spec/severity",
                    "Severity.",
                    crate::enum_values!(Severity),
                )
                .sortable()
                .boolean("enabled", "/spec/enabled", "Enabled.")
                .keyword("tag", "/spec/tags", "Tag.")
                .keyword(
                    "exclusive",
                    "/spec/exclusive",
                    "Exclusive group, in either form.",
                )
                .keyword(
                    GROUP_FIELD,
                    "/spec/exclusive/group",
                    "Exclusive group of the `{group, by}` form (`exclusive` matches it too).",
                )
                .not_exported()
                .keyword("created_by", "/meta/created_by", "Creator.")
                .date("created_at", "/meta/created_at", "Creation time.")
                .sortable()
                .time()
                .date("updated_at", "/meta/updated_at", "Last change.")
                .sortable()
                .free_text("/spec/title")
                .free_text("/spec/description")
                .build()
        });
        &SET
    }
    fn validate(&self, ctx: &Ctx) -> Result<(), ApiError> {
        let problems = ctx.port::<dyn RuleValidator>()?.validate(self);
        if problems.is_empty() {
            return Ok(());
        }
        Err(ApiError::new(ErrorCode::ValidationFailed).fields(
            problems
                .into_iter()
                .take(20)
                .map(|p| FieldProblem::new(Location::Body, p.location, p.message)),
        ))
    }
    fn check_change(&self, old: &Self, _ctx: &Ctx) -> Result<(), ApiError> {
        if self.version < old.version {
            return Err(ApiError::invalid_field(
                "version",
                "a version never decreases",
            ));
        }
        if self.logic() != old.logic() && self.version == old.version {
            return Err(ApiError::invalid_field(
                "version",
                "the logic changed (`when`, kind or `dedup`): increase the version",
            ));
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------------------------
// Back-test evaluation (in-memory tester)

/// Evaluates a rule's conditions on single events: exact for match rules over the operators it
/// knows, approximate otherwise.
pub struct BacktestEval {
    conditions: Vec<Value>,
    stateful: bool,
    unknown_op: std::sync::atomic::AtomicBool,
}

impl BacktestEval {
    /// The evaluator of `rule`.
    pub fn of(rule: &AlertRule) -> Self {
        let mut conditions: Vec<Value> = rule.when.iter().cloned().collect();
        if let Some(steps) = rule
            .sequence
            .as_ref()
            .and_then(|s| s.get("steps"))
            .and_then(Value::as_array)
        {
            conditions.extend(steps.iter().filter_map(|s| s.get("when").cloned()));
        }
        Self {
            conditions,
            stateful: rule.kind() != "match",
            unknown_op: std::sync::atomic::AtomicBool::new(false),
        }
    }

    /// Whether the counts are only an approximation of the engine's.
    pub fn approximate(&self) -> bool {
        self.stateful || self.unknown_op.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Whether an event matches (any of the conditions).
    pub fn matches(&self, doc: &Value) -> bool {
        self.conditions.iter().any(|c| self.eval(c, doc, 0))
    }

    fn eval(&self, c: &Value, doc: &Value, depth: usize) -> bool {
        if depth > 32 {
            return false;
        }
        let Some(o) = c.as_object() else {
            return c.as_bool().unwrap_or(false);
        };
        if let Some(a) = o.get("all").and_then(Value::as_array) {
            return a.iter().all(|x| self.eval(x, doc, depth + 1));
        }
        if let Some(a) = o.get("any").and_then(Value::as_array) {
            return a.iter().any(|x| self.eval(x, doc, depth + 1));
        }
        if let Some(x) = o.get("not") {
            return !self.eval(x, doc, depth + 1);
        }
        let Some(path) = o.get("field").and_then(Value::as_str) else {
            return false;
        };
        let ci = o.get("ci").and_then(Value::as_bool).unwrap_or(false);
        let values = values_at(doc, path);
        let norm = |s: &str| if ci { s.to_lowercase() } else { s.to_owned() };
        let strs = |v: &Value| -> Vec<String> {
            match v {
                Value::String(s) => vec![norm(s)],
                Value::Array(a) => a.iter().filter_map(Value::as_str).map(norm).collect(),
                _ => Vec::new(),
            }
        };
        let eq = |a: &Value, b: &Value| match (a, b) {
            (Value::String(x), Value::String(y)) => norm(x) == norm(y),
            (Value::Number(x), Value::Number(y)) => x.as_f64() == y.as_f64(),
            _ => a == b,
        };
        let num = |op: &str, bound: &Value| {
            let Some(b) = bound.as_f64() else {
                return false;
            };
            values.iter().filter_map(|v| v.as_f64()).any(|x| match op {
                "gt" => x > b,
                "gte" => x >= b,
                "lt" => x < b,
                _ => x <= b,
            })
        };
        for (op, operand) in o {
            match op.as_str() {
                "field" | "ci" => continue,
                "eq" => return values.iter().any(|v| eq(v, operand)),
                "ne" => return !values.iter().any(|v| eq(v, operand)),
                "in" | "not_in" => {
                    let list = operand.as_array().cloned().unwrap_or_default();
                    let hit = values.iter().any(|v| list.iter().any(|x| eq(v, x)));
                    return if op == "in" { hit } else { !hit };
                }
                "prefix" | "suffix" | "contains" => {
                    let needles = strs(operand);
                    return values.iter().filter_map(|v| v.as_str()).any(|s| {
                        let s = norm(s);
                        needles.iter().any(|n| match op.as_str() {
                            "prefix" => s.starts_with(n.as_str()),
                            "suffix" => s.ends_with(n.as_str()),
                            _ => s.contains(n.as_str()),
                        })
                    });
                }
                "exists" => return operand.as_bool() == Some(!values.is_empty()),
                "gt" | "gte" | "lt" | "lte" => return num(op, operand),
                "cidr" => {
                    let nets: Vec<_> = match operand {
                        Value::String(s) => parse_cidr(s).into_iter().collect(),
                        Value::Array(a) => a
                            .iter()
                            .filter_map(|s| s.as_str().and_then(parse_cidr))
                            .collect(),
                        _ => Vec::new(),
                    };
                    return values
                        .iter()
                        .filter_map(|v| v.as_str()?.parse().ok())
                        .any(|ip| nets.iter().any(|n| cidr_contains(*n, ip)));
                }
                _ => {
                    self.unknown_op
                        .store(true, std::sync::atomic::Ordering::Relaxed);
                    return false;
                }
            }
        }
        false
    }
}

/// Values of a dotted path in a document: the longest literal key wins at each level, arrays
/// are traversed, `null` counts as absent. At most 256 values.
pub fn values_at<'a>(doc: &'a Value, path: &str) -> Vec<&'a Value> {
    let segs: Vec<&str> = path.split('.').take(16).collect();
    let mut out = Vec::new();
    walk(doc, &segs, &mut out, 0);
    out
}

fn walk<'a>(v: &'a Value, segs: &[&str], out: &mut Vec<&'a Value>, depth: usize) {
    if out.len() >= 256 || depth > 64 {
        return;
    }
    match v {
        Value::Array(a) => {
            for x in a {
                walk(x, segs, out, depth + 1);
            }
        }
        Value::Null => {}
        _ if segs.is_empty() => out.push(v),
        Value::Object(o) => {
            for k in (1..=segs.len()).rev() {
                let key = segs[..k].join(".");
                if let Some(next) = o.get(&key) {
                    walk(next, &segs[k..], out, depth + 1);
                    return;
                }
            }
        }
        _ => {}
    }
}

/// A back-test window.
#[derive(Deserialize, JsonSchema, Default)]
#[serde(deny_unknown_fields)]
pub struct BacktestWindow {
    /// Start (default: seven days before `to`).
    #[serde(default)]
    pub from: Option<Timestamp>,
    /// End (default: now).
    #[serde(default)]
    pub to: Option<Timestamp>,
}

/// Longest back-test window.
pub const MAX_BACKTEST: Duration = Duration::from_secs(31 * 86_400);

pub(super) async fn backtest(
    ctx: Ctx,
    ApiPath(id): ApiPath<String>,
    ApiJson(w): ApiJson<BacktestWindow>,
) -> Result<Response, ApiError> {
    let rule = load::<AlertRule>(&ctx, &id).await?;
    let to = w.to.unwrap_or_else(|| ctx.now());
    let from = match w.from {
        Some(f) => f,
        None => to
            .checked_sub(Duration::from_secs(7 * 86_400))
            .ok_or_else(|| ApiError::invalid_field("to", "out of range"))?,
    };
    match to.duration_since(from) {
        Some(d) if !d.is_zero() && d <= MAX_BACKTEST => {}
        _ => {
            return Err(ApiError::invalid_field(
                "from",
                "`from` must be before `to`, at most 31 days apart",
            ));
        }
    }
    let mut job = new_job(
        &ctx,
        JobKind::RuleBacktest,
        &id,
        u64::from(rule.value.spec.version),
    );
    let req = BacktestRequest {
        job: job.id,
        rule: rule.value.spec.clone(),
        from,
        to,
    };
    ctx.audit(
        AuditEvent::object(AlertRule::KIND, &id)
            .action("detection.rule.backtest")
            .detail(json!({"job": job.id, "from": from, "to": to, "version": req.rule.version})),
    )
    .await?;
    let progress = ctx
        .port::<dyn RuleTester>()?
        .backtest(&req)
        .await
        .map_err(|e| {
            tracing::warn!(error = %e, "rule tester failed");
            ApiError::unavailable().detail("the rule tester is unavailable")
        })?;
    let stored = match progress {
        Progress::Done(s) => {
            job.backtest = Some(s);
            store_job(&ctx, job, true).await?
        }
        Progress::Pending => {
            // The job first: whoever takes the run up writes its result there.
            let runs = ctx.port::<dyn Repository<BacktestRun>>()?;
            let stored = store_job(&ctx, job, false).await?;
            if let Err(e) = runs
                .insert(&req.job.to_string(), BacktestRun::of(&req))
                .await
            {
                // Nobody will ever take the job up: do not leave it waiting.
                let mut lost = stored.value;
                lost.state = JobState::Failed;
                lost.finished_at = Some(ctx.now());
                lost.failure = Some("the back-test could not be queued".to_owned());
                jobs(&ctx)?
                    .update(&req.job.to_string(), stored.revision, lost)
                    .await?;
                return Err(e.into());
            }
            stored
        }
    };
    Ok(accepted(stored.value))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(v: Value) -> AlertRule {
        serde_json::from_value(v).unwrap()
    }

    #[test]
    fn the_engine_validator_takes_the_engines_rule_keys() {
        let mut v = serde_json::json!({
            "id": "t.brute", "version": 1, "severity": "high", "title": "t", "when": true,
            "threshold": {"window": "10m", "by": ["source.ip"], "gte": 3,
                          "fire": "once_per_window"},
            "exclusive": {"group": "brute", "by": ["source.ip"]},
        });
        assert!(EngineRuleValidator.validate(&rule(v.clone())).is_empty());
        v["threshold"]["fire"] = "sometimes".into();
        let refused = EngineRuleValidator.validate(&rule(v.clone()));
        assert!(
            refused.iter().any(|p| p.location == "threshold.fire"),
            "{refused:?}"
        );
        v["threshold"]["fire"] = "every_event".into();
        v["exclusive"] = serde_json::json!({"group": "brute", "per": []});
        let refused = EngineRuleValidator.validate(&rule(v));
        assert!(
            refused.iter().any(|p| p.location.starts_with("exclusive")),
            "{refused:?}"
        );
    }

    #[test]
    fn durations() {
        assert_eq!(parse_duration("1h30m"), Some(Duration::from_secs(5400)));
        assert_eq!(parse_duration("500ms"), Some(Duration::from_millis(500)));
        assert_eq!(parse_duration("2d"), Some(Duration::from_secs(172_800)));
        assert!(parse_duration("").is_none());
        assert!(parse_duration("5").is_none());
        assert!(parse_duration("0s").is_none());
        assert!(parse_duration("99999d").is_none());
        assert!(parse_duration("1y").is_none());
    }

    #[test]
    fn structural_validation() {
        let v = StructuralRuleValidator;
        let ok = rule(json!({
            "id": "crit.internal", "version": 1, "severity": "critical",
            "title": "Internal decoy {{rshoney.decoy.id}} touched by {{source.ip}} ({{$count}})",
            "when": {"all": [{"field": "rshoney.decoy.exposure", "eq": "internal"},
                             {"field": "source.ip", "cidr": ["10.0.0.0/8"]},
                             {"not": {"field": "user.name", "in": ["backup"], "ci": true}}]},
            "dedup": {"by": ["rshoney.decoy.id", "source.ip"]},
            "renotify": ["15m", "1h"]
        }));
        assert!(v.validate(&ok).is_empty(), "{:?}", v.validate(&ok));
        let bad = rule(json!({
            "id": "Bad Id", "version": 0, "severity": "low", "title": "{{$nope}} {{",
            "when": {"field": "a", "eq": 1, "gt": 2},
            "threshold": {"window": "10x"}, "sequence": {}
        }));
        let p = v.validate(&bad);
        for loc in ["id", "version", "title", "when", "threshold"] {
            assert!(
                p.iter().any(|x| x.location.starts_with(loc)),
                "{loc}: {p:?}"
            );
        }
    }

    #[test]
    fn evaluation() {
        let r = rule(json!({
            "id": "x", "version": 1, "severity": "low", "title": "t",
            "when": {"all": [{"field": "url.original", "contains": "LOGIN", "ci": true},
                             {"field": "source.ip", "cidr": "203.0.113.0/24"}]}
        }));
        let e = BacktestEval::of(&r);
        assert!(e.matches(
            &json!({"url": {"original": "/remote/login"}, "source": {"ip": "203.0.113.9"}})
        ));
        assert!(!e.matches(
            &json!({"url": {"original": "/remote/login"}, "source": {"ip": "198.51.100.9"}})
        ));
        assert!(e.matches(&json!({"url.original": "/login", "source": {"ip": "203.0.113.9"}})));
        assert!(!e.approximate());
    }
}
