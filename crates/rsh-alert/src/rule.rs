//! Rule packs: the YAML rule language (see `RULES.md`) and its strict loader.

use std::collections::BTreeSet;

use serde_json::{Map, Value};

use crate::alert::Severity;
use crate::condition::{Condition, EvalCtx};
use crate::error::{LoadError, LoadIssue};
use crate::path::{FieldPath, KeyExpr};
use crate::template::Template;
use crate::time::{Millis, parse_duration};

/// Largest rule file accepted.
pub const MAX_PACK_BYTES: usize = 4 * 1024 * 1024;
/// Largest number of rules in a pack.
pub const MAX_RULES: usize = 10_000;
/// Largest number of issues reported by one load.
pub const MAX_ISSUES: usize = 100;
/// Largest threshold count.
pub const MAX_THRESHOLD: u64 = 100_000;
/// Largest number of sequence steps.
pub const MAX_STEPS: usize = 16;
/// Largest number of `by` keys.
pub const MAX_KEYS: usize = 8;
/// Largest number of declared `expected` groups in an absence rule.
pub const MAX_EXPECTED: usize = 10_000;
/// The only file format version this build reads.
pub const FORMAT_VERSION: u64 = 1;

/// Shape of a threshold window.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WindowKind {
    /// A window of fixed length ending at each event.
    Sliding,
    /// Consecutive fixed windows aligned on multiples of the length since the Unix epoch.
    Tumbling,
}

/// When a threshold rule fires while its threshold holds.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FireMode {
    /// Every further event fires again while the threshold holds (deduplication folds the
    /// firings into one alert).
    #[default]
    EveryEvent,
    /// One firing per window: a tumbling bucket fires once when it first reaches the
    /// threshold; a sliding group, after firing on the window `(x − window, x]`, fires again
    /// only for a window ending at `x + window` or later (a window disjoint from the one that
    /// fired).
    OncePerWindow,
}

impl FireMode {
    /// The name used in rule files (`every_event`, `once_per_window`).
    pub fn as_str(self) -> &'static str {
        match self {
            FireMode::EveryEvent => "every_event",
            FireMode::OncePerWindow => "once_per_window",
        }
    }
}

/// Threshold rule parameters.
#[derive(Clone, Debug)]
pub struct ThresholdSpec {
    /// Window length.
    pub window: Millis,
    /// Window shape.
    pub kind: WindowKind,
    /// Group-by keys.
    pub by: Vec<KeyExpr>,
    /// When set, count distinct values of this field instead of events.
    pub distinct: Option<FieldPath>,
    /// Fires when the count reaches this value (`gte: n` gives `n`, `gt: n` gives `n + 1`).
    pub min: u64,
    /// Firing behaviour while the threshold holds (`fire:`; default every event).
    pub fire: FireMode,
}

/// One step of a sequence.
#[derive(Clone, Debug)]
pub struct Step {
    /// Step name, unique in the rule.
    pub name: String,
    /// Events that satisfy the step.
    pub when: Condition,
}

/// Sequence rule parameters.
#[derive(Clone, Debug)]
pub struct SequenceSpec {
    /// Steps must occur in event-time order.
    pub ordered: bool,
    /// Maximum span from the first to the last step.
    pub within: Millis,
    /// Correlation keys.
    pub by: Vec<KeyExpr>,
    /// Steps.
    pub steps: Vec<Step>,
}

/// Absence rule parameters.
#[derive(Clone, Debug)]
pub struct AbsenceSpec {
    /// Silence that raises the alert.
    pub after: Millis,
    /// Group keys (which thing is silent).
    pub by: Vec<KeyExpr>,
    /// Groups watched from the start, even before any event (one value per `by` key).
    pub expected: Vec<Vec<String>>,
}

/// What counts as new for a first-seen rule.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FirstSeenMode {
    /// A value never recorded before for the group.
    New,
    /// A value different from the last one recorded for the group (the first value
    /// observed is recorded silently).
    Change,
}

/// First-seen rule parameters.
#[derive(Clone, Debug)]
pub struct FirstSeenSpec {
    /// Field whose values are tracked (each element of an array separately).
    pub value: FieldPath,
    /// Group keys (empty: global).
    pub by: Vec<KeyExpr>,
    /// New value or change.
    pub mode: FirstSeenMode,
}

/// The evaluation strategy of a rule.
#[derive(Clone, Debug)]
pub enum RuleKind {
    /// Fires on every matching event.
    Match,
    /// Fires when a window holds enough matching events or distinct values.
    Threshold(ThresholdSpec),
    /// Fires when every step is seen, correlated by key, within a span.
    Sequence(SequenceSpec),
    /// Fires on a clock tick when a group has been silent long enough.
    Absence(AbsenceSpec),
    /// Fires when a value is new (or changed) for its group.
    FirstSeen(FirstSeenSpec),
}

impl RuleKind {
    /// Short name (`match`, `threshold`, `sequence`, `absence`, `first_seen`).
    pub fn name(&self) -> &'static str {
        match self {
            RuleKind::Match => "match",
            RuleKind::Threshold(_) => "threshold",
            RuleKind::Sequence(_) => "sequence",
            RuleKind::Absence(_) => "absence",
            RuleKind::FirstSeen(_) => "first_seen",
        }
    }
}

/// A compiled rule.
#[derive(Clone, Debug)]
pub struct Rule {
    /// Stable identifier.
    pub id: String,
    /// Version, bumped on every change.
    pub version: u32,
    /// Whether the rule is evaluated.
    pub enabled: bool,
    /// Severity of its alerts.
    pub severity: Severity,
    /// Title template.
    pub title: Template,
    /// Summary template.
    pub summary: Template,
    /// Free-text description.
    pub description: String,
    /// References (plan sections, advisories).
    pub references: Vec<String>,
    /// Tags, copied to alerts.
    pub tags: Vec<String>,
    /// Exclusive group: for one event, only the most severe firing of the group is kept;
    /// across events, an open alert of the group for the same activity is superseded by a
    /// more severe one (see [`Rule::exclusive_by`]).
    pub exclusive: Option<String>,
    /// Keys identifying "the same activity" across events for the exclusive group
    /// (`exclusive: {group, by}`). Empty: the rule's deduplication values.
    pub exclusive_by: Vec<KeyExpr>,
    /// Event filter (for sequences, applied before the steps).
    pub when: Option<Condition>,
    /// Strategy.
    pub kind: RuleKind,
    /// Deduplication keys, as written or defaulted.
    pub dedup_by: Vec<KeyExpr>,
    /// Whether `dedup.by` was written explicitly.
    pub dedup_explicit: bool,
    /// Quiet time before auto-close: `None` engine default, `Some(None)` never.
    pub auto_close: Option<Option<Millis>>,
    /// Re-notification intervals: `None` engine default, `Some(vec![])` never.
    pub renotify: Option<Vec<Millis>>,
}

impl Rule {
    /// Every field path the rule reads.
    pub fn fields(&self) -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        let mut push = |s: String| {
            if !out.contains(&s) {
                out.push(s);
            }
        };
        if let Some(w) = &self.when {
            w.fields().into_iter().for_each(&mut push);
        }
        let keys = |v: &[KeyExpr]| -> Vec<String> {
            v.iter()
                .flat_map(|k| k.alternatives().iter().map(|a| a.as_str().to_owned()))
                .collect()
        };
        match &self.kind {
            RuleKind::Match => {}
            RuleKind::Threshold(t) => {
                keys(&t.by).into_iter().for_each(&mut push);
                if let Some(d) = &t.distinct {
                    push(d.as_str().to_owned());
                }
            }
            RuleKind::Sequence(s) => {
                keys(&s.by).into_iter().for_each(&mut push);
                for st in &s.steps {
                    st.when.fields().into_iter().for_each(&mut push);
                }
            }
            RuleKind::Absence(a) => keys(&a.by).into_iter().for_each(&mut push),
            RuleKind::FirstSeen(f) => {
                keys(&f.by).into_iter().for_each(&mut push);
                push(f.value.as_str().to_owned());
            }
        }
        keys(&self.dedup_by).into_iter().for_each(&mut push);
        keys(&self.exclusive_by).into_iter().for_each(&mut push);
        out
    }

    /// True when the rule's event filter matches (rules without one match everything).
    pub fn filter_matches(&self, event: &Value, ctx: &EvalCtx) -> bool {
        self.when.as_ref().is_none_or(|w| w.eval(event, ctx))
    }
}

/// A versioned set of rules.
#[derive(Clone, Debug, Default)]
pub struct RulePack {
    /// Pack name.
    pub name: String,
    /// Pack version.
    pub version: u32,
    /// Description.
    pub description: String,
    /// Rules, in evaluation order.
    pub rules: Vec<Rule>,
}

const DEFAULT_PACK: &str = include_str!("../rules/default.yaml");
const EXAMPLE_PACK: &str = include_str!("../rules/examples.yaml");

impl RulePack {
    /// The default pack implementing the severity model of docs/05 §6.
    pub fn default_pack() -> Result<RulePack, LoadError> {
        RulePack::from_yaml(DEFAULT_PACK)
    }

    /// The illustrative examples pack (every rule kind; all rules disabled).
    pub fn example_pack() -> Result<RulePack, LoadError> {
        RulePack::from_yaml(EXAMPLE_PACK)
    }

    /// The YAML source of the default pack.
    pub fn default_pack_source() -> &'static str {
        DEFAULT_PACK
    }

    /// Loads a pack from YAML (JSON is valid YAML).
    pub fn from_yaml(src: &str) -> Result<RulePack, LoadError> {
        let v = yaml_to_json(src, MAX_PACK_BYTES)?;
        RulePack::from_value(&v)
    }

    /// Loads a pack from its JSON form.
    pub fn from_value(v: &Value) -> Result<RulePack, LoadError> {
        let mut issues = Vec::new();
        let pack = parse_pack(v, &mut issues);
        if issues.is_empty() {
            pack.ok_or_else(|| LoadError::Invalid(vec![LoadIssue::new("$", "invalid pack")]))
        } else {
            issues.truncate(MAX_ISSUES);
            Err(LoadError::Invalid(issues))
        }
    }

    /// The rule with this identifier.
    pub fn rule(&self, id: &str) -> Option<&Rule> {
        self.rules.iter().find(|r| r.id == id)
    }

    /// Enables or disables a rule; returns false when no such rule exists.
    pub fn set_enabled(&mut self, id: &str, enabled: bool) -> bool {
        match self.rules.iter_mut().find(|r| r.id == id) {
            Some(r) => {
                r.enabled = enabled;
                true
            }
            None => false,
        }
    }

    /// A pack holding only the named rule, forced enabled (for dry runs of one rule).
    pub fn only(&self, id: &str) -> Option<RulePack> {
        let mut r = self.rule(id)?.clone();
        r.enabled = true;
        Some(RulePack {
            name: format!("{}:{id}", self.name),
            version: self.version,
            description: String::new(),
            rules: vec![r],
        })
    }

    /// Identifiers of the enabled rules whose event filter matches `event` (single-event view;
    /// windows, sequences and first-seen state are not consulted).
    pub fn matching(&self, event: &Value, ctx: &EvalCtx) -> Vec<&str> {
        self.rules
            .iter()
            .filter(|r| r.enabled && r.when.is_some() && r.filter_matches(event, ctx))
            .map(|r| r.id.as_str())
            .collect()
    }
}

/// Parses YAML into JSON, mapping parser errors to [`LoadError::Syntax`].
pub fn yaml_to_json(src: &str, limit: usize) -> Result<Value, LoadError> {
    if src.len() > limit {
        return Err(LoadError::TooLarge {
            size: src.len(),
            limit,
        });
    }
    let y: serde_yaml_ng::Value = serde_yaml_ng::from_str(src).map_err(|e| {
        let loc = e.location();
        LoadError::Syntax {
            line: loc.as_ref().map(|l| l.line()),
            column: loc.as_ref().map(|l| l.column()),
            message: e.to_string(),
        }
    })?;
    serde_json::to_value(&y).map_err(|e| LoadError::Syntax {
        line: None,
        column: None,
        message: format!("unsupported YAML construct (non-string key or tag?): {e}"),
    })
}

// ---------------------------------------------------------------------------------------------
// Field helpers
// ---------------------------------------------------------------------------------------------

pub(crate) fn check_keys(
    map: &Map<String, Value>,
    allowed: &[&str],
    loc: &str,
) -> Result<(), LoadIssue> {
    let unknown: Vec<&str> = map
        .keys()
        .map(String::as_str)
        .filter(|k| !allowed.contains(k))
        .collect();
    if unknown.is_empty() {
        Ok(())
    } else {
        Err(LoadIssue::new(
            loc,
            format!(
                "unknown key(s) {unknown:?}; allowed: {}",
                allowed.join(", ")
            ),
        ))
    }
}

pub(crate) fn as_map<'a>(
    v: &'a Value,
    loc: &str,
    what: &str,
) -> Result<&'a Map<String, Value>, LoadIssue> {
    v.as_object()
        .ok_or_else(|| LoadIssue::new(loc, format!("{what} must be a map")))
}

pub(crate) fn req<'a>(
    map: &'a Map<String, Value>,
    key: &str,
    loc: &str,
) -> Result<&'a Value, LoadIssue> {
    map.get(key)
        .ok_or_else(|| LoadIssue::new(loc, format!("missing required key `{key}`")))
}

pub(crate) fn str_of<'a>(v: &'a Value, loc: &str) -> Result<&'a str, LoadIssue> {
    v.as_str()
        .ok_or_else(|| LoadIssue::new(loc, "expected a string"))
}

pub(crate) fn opt_str(
    map: &Map<String, Value>,
    key: &str,
    loc: &str,
) -> Result<Option<String>, LoadIssue> {
    match map.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(v) => str_of(v, &format!("{loc}.{key}")).map(|s| Some(s.to_owned())),
    }
}

pub(crate) fn opt_bool(
    map: &Map<String, Value>,
    key: &str,
    loc: &str,
) -> Result<Option<bool>, LoadIssue> {
    match map.get(key) {
        None => Ok(None),
        Some(Value::Bool(b)) => Ok(Some(*b)),
        Some(_) => Err(LoadIssue::new(
            format!("{loc}.{key}"),
            "expected true or false",
        )),
    }
}

pub(crate) fn u64_of(v: &Value, loc: &str) -> Result<u64, LoadIssue> {
    v.as_u64()
        .ok_or_else(|| LoadIssue::new(loc, "expected a non-negative integer"))
}

pub(crate) fn duration_of(v: &Value, loc: &str) -> Result<Millis, LoadIssue> {
    let s = v
        .as_str()
        .ok_or_else(|| LoadIssue::new(loc, "expected a duration such as 10m, 1h or 1d"))?;
    parse_duration(s).map_err(|m| LoadIssue::new(loc, m))
}

pub(crate) fn string_list(v: &Value, loc: &str, max: usize) -> Result<Vec<String>, LoadIssue> {
    let items = v
        .as_array()
        .ok_or_else(|| LoadIssue::new(loc, "expected a list of strings"))?;
    if items.len() > max {
        return Err(LoadIssue::new(loc, format!("more than {max} entries")));
    }
    items
        .iter()
        .enumerate()
        .map(|(i, x)| str_of(x, &format!("{loc}[{i}]")).map(str::to_owned))
        .collect()
}

pub(crate) fn severity_of(v: &Value, loc: &str) -> Result<Severity, LoadIssue> {
    let s = str_of(v, loc)?;
    Severity::parse(s).ok_or_else(|| {
        LoadIssue::new(
            loc,
            format!(
                "unknown severity {s:?}; expected informational, low, medium, high or critical"
            ),
        )
    })
}

fn keys_of(v: &Value, loc: &str) -> Result<Vec<KeyExpr>, LoadIssue> {
    let items = v
        .as_array()
        .ok_or_else(|| LoadIssue::new(loc, "expected a list of field paths"))?;
    if items.len() > MAX_KEYS {
        return Err(LoadIssue::new(loc, format!("more than {MAX_KEYS} keys")));
    }
    items
        .iter()
        .enumerate()
        .map(|(i, x)| {
            let here = format!("{loc}[{i}]");
            KeyExpr::parse(str_of(x, &here)?).map_err(|m| LoadIssue::new(here, m))
        })
        .collect()
}

fn valid_id(s: &str) -> bool {
    let b = s.as_bytes();
    !b.is_empty()
        && b.len() <= 128
        && (b[0].is_ascii_lowercase() || b[0].is_ascii_digit())
        && b.iter().all(|c| {
            c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, b'.' | b'_' | b'-')
        })
}

// ---------------------------------------------------------------------------------------------
// Pack and rule parsing
// ---------------------------------------------------------------------------------------------

fn parse_pack(v: &Value, issues: &mut Vec<LoadIssue>) -> Option<RulePack> {
    let map = match as_map(v, "$", "a rule pack") {
        Ok(m) => m,
        Err(e) => {
            issues.push(e);
            return None;
        }
    };
    if let Err(e) = check_keys(
        map,
        &["format", "pack", "version", "description", "rules"],
        "$",
    ) {
        issues.push(e);
    }
    match map.get("format").map(|f| u64_of(f, "$.format")) {
        Some(Ok(FORMAT_VERSION)) => {}
        Some(Ok(other)) => issues.push(LoadIssue::new(
            "$.format",
            format!("format {other} is not supported; this build reads format {FORMAT_VERSION}"),
        )),
        Some(Err(e)) => issues.push(e),
        None => issues.push(LoadIssue::new(
            "$",
            "missing required key `format` (use `format: 1`)",
        )),
    }
    let name = match req(map, "pack", "$").and_then(|v| str_of(v, "$.pack")) {
        Ok(s) if !s.trim().is_empty() && s.len() <= 128 => s.to_owned(),
        Ok(_) => {
            issues.push(LoadIssue::new(
                "$.pack",
                "pack name must be 1 to 128 characters",
            ));
            String::new()
        }
        Err(e) => {
            issues.push(e);
            String::new()
        }
    };
    let version = match req(map, "version", "$").and_then(|v| u64_of(v, "$.version")) {
        Ok(n) => u32::try_from(n).unwrap_or_else(|_| {
            issues.push(LoadIssue::new("$.version", "version too large"));
            0
        }),
        Err(e) => {
            issues.push(e);
            0
        }
    };
    let description = opt_str(map, "description", "$").unwrap_or_else(|e| {
        issues.push(e);
        None
    });
    let items = match map.get("rules") {
        Some(Value::Array(a)) => a.as_slice(),
        Some(_) => {
            issues.push(LoadIssue::new("$.rules", "`rules` must be a list"));
            &[]
        }
        None => {
            issues.push(LoadIssue::new("$", "missing required key `rules`"));
            &[]
        }
    };
    if items.len() > MAX_RULES {
        issues.push(LoadIssue::new(
            "$.rules",
            format!("more than {MAX_RULES} rules"),
        ));
        return None;
    }
    let mut rules = Vec::with_capacity(items.len());
    let mut seen = BTreeSet::new();
    for (i, item) in items.iter().enumerate() {
        if issues.len() >= MAX_ISSUES {
            break;
        }
        let loc = format!("rules[{i}]");
        let id_hint = item
            .get("id")
            .and_then(Value::as_str)
            .map(|s| crate::template::sanitize(s, 64));
        match parse_rule(item, &loc) {
            Ok(r) => {
                if !seen.insert(r.id.clone()) {
                    issues.push(LoadIssue {
                        location: format!("{loc}.id"),
                        rule: Some(r.id.clone()),
                        message: "duplicate rule id".into(),
                    });
                }
                rules.push(r);
            }
            Err(mut e) => {
                e.rule = id_hint;
                issues.push(e);
            }
        }
    }
    Some(RulePack {
        name,
        version,
        description: description.unwrap_or_default(),
        rules,
    })
}

const RULE_KEYS: &[&str] = &[
    "id",
    "version",
    "enabled",
    "severity",
    "title",
    "summary",
    "description",
    "references",
    "tags",
    "exclusive",
    "when",
    "threshold",
    "sequence",
    "absence",
    "first_seen",
    "dedup",
    "auto_close",
    "renotify",
];

fn parse_rule(v: &Value, loc: &str) -> Result<Rule, LoadIssue> {
    let map = as_map(v, loc, "a rule")?;
    check_keys(map, RULE_KEYS, loc)?;
    let id = str_of(req(map, "id", loc)?, &format!("{loc}.id"))?;
    if !valid_id(id) {
        return Err(LoadIssue::new(
            format!("{loc}.id"),
            format!(
                "rule id {id:?} must be 1-128 characters of a-z, 0-9, '.', '_' or '-', starting with a letter or digit"
            ),
        ));
    }
    let id = id.to_owned();
    let with_rule = |mut e: LoadIssue| {
        e.rule = Some(id.clone());
        e
    };
    parse_rule_body(map, loc, id.clone()).map_err(with_rule)
}

fn parse_rule_body(map: &Map<String, Value>, loc: &str, id: String) -> Result<Rule, LoadIssue> {
    let version = u64_of(req(map, "version", loc)?, &format!("{loc}.version"))?;
    let version = u32::try_from(version)
        .ok()
        .filter(|v| *v >= 1)
        .ok_or_else(|| LoadIssue::new(format!("{loc}.version"), "version must be 1 or more"))?;
    let enabled = opt_bool(map, "enabled", loc)?.unwrap_or(true);
    let severity = severity_of(req(map, "severity", loc)?, &format!("{loc}.severity"))?;
    let title = Template::parse(
        str_of(req(map, "title", loc)?, &format!("{loc}.title"))?,
        &format!("{loc}.title"),
    )?;
    let summary = Template::parse(
        &opt_str(map, "summary", loc)?.unwrap_or_default(),
        &format!("{loc}.summary"),
    )?;
    let description = opt_str(map, "description", loc)?.unwrap_or_default();
    let references = match map.get("references") {
        Some(v) => string_list(v, &format!("{loc}.references"), 64)?,
        None => Vec::new(),
    };
    let tags = match map.get("tags") {
        Some(v) => string_list(v, &format!("{loc}.tags"), 64)?,
        None => Vec::new(),
    };
    let (exclusive, exclusive_by) = match map.get("exclusive") {
        None | Some(Value::Null) => (None, Vec::new()),
        Some(Value::String(s)) => (Some(s.clone()), Vec::new()),
        Some(Value::Object(m)) => {
            let here = format!("{loc}.exclusive");
            check_keys(m, &["group", "by"], &here)?;
            let group = str_of(req(m, "group", &here)?, &format!("{here}.group"))?.to_owned();
            let by = match m.get("by") {
                Some(b) => keys_of(b, &format!("{here}.by"))?,
                None => Vec::new(),
            };
            (Some(group), by)
        }
        Some(_) => {
            return Err(LoadIssue::new(
                format!("{loc}.exclusive"),
                "expected a group name or {group: <name>, by: [keys]}",
            ));
        }
    };
    if let Some(x) = &exclusive
        && !valid_id(x)
    {
        return Err(LoadIssue::new(
            format!("{loc}.exclusive"),
            "exclusive group must be a lower-case identifier",
        ));
    }
    let when = match map.get("when") {
        Some(w) => Some(Condition::compile(w, &format!("{loc}.when"))?),
        None => None,
    };

    let kinds: Vec<&str> = ["threshold", "sequence", "absence", "first_seen"]
        .into_iter()
        .filter(|k| map.contains_key(*k))
        .collect();
    if kinds.len() > 1 {
        return Err(LoadIssue::new(
            loc,
            format!(
                "a rule has at most one of threshold, sequence, absence, first_seen; found {kinds:?}"
            ),
        ));
    }
    let kind = match kinds.first().copied() {
        None => RuleKind::Match,
        Some(k) => {
            let here = format!("{loc}.{k}");
            let spec = req(map, k, loc)?;
            match k {
                "threshold" => RuleKind::Threshold(parse_threshold(spec, &here)?),
                "sequence" => RuleKind::Sequence(parse_sequence(spec, &here)?),
                "absence" => RuleKind::Absence(parse_absence(spec, &here)?),
                _ => RuleKind::FirstSeen(parse_first_seen(spec, &here)?),
            }
        }
    };
    if when.is_none() && !matches!(kind, RuleKind::Sequence(_)) {
        return Err(LoadIssue::new(
            loc,
            format!(
                "missing required key `when` (required for {} rules; use `when: true` to match every event)",
                kind.name()
            ),
        ));
    }

    let (dedup_by, dedup_explicit) = match map.get("dedup") {
        Some(d) => {
            let here = format!("{loc}.dedup");
            let dm = as_map(d, &here, "`dedup`")?;
            check_keys(dm, &["by"], &here)?;
            (keys_of(req(dm, "by", &here)?, &format!("{here}.by"))?, true)
        }
        None => {
            let by = match &kind {
                RuleKind::Match => vec![
                    KeyExpr::parse("source.ip").map_err(|m| LoadIssue::new(loc, m))?,
                    KeyExpr::parse("rshoney.decoy.id").map_err(|m| LoadIssue::new(loc, m))?,
                ],
                RuleKind::Threshold(t) => t.by.clone(),
                RuleKind::Sequence(s) => s.by.clone(),
                RuleKind::Absence(a) => a.by.clone(),
                RuleKind::FirstSeen(f) => f.by.clone(),
            };
            (by, false)
        }
    };

    let auto_close = match map.get("auto_close") {
        None => None,
        Some(Value::String(s)) if s == "never" => Some(None),
        Some(v) => Some(Some(duration_of(v, &format!("{loc}.auto_close"))?)),
    };
    let renotify = match map.get("renotify") {
        None => None,
        Some(Value::String(s)) if s == "never" => Some(Vec::new()),
        Some(v) => Some(renotify_of(v, &format!("{loc}.renotify"))?),
    };

    Ok(Rule {
        id,
        version,
        enabled,
        severity,
        title,
        summary,
        description,
        references,
        tags,
        exclusive,
        exclusive_by,
        when,
        kind,
        dedup_by,
        dedup_explicit,
        auto_close,
        renotify,
    })
}

pub(crate) fn renotify_of(v: &Value, loc: &str) -> Result<Vec<Millis>, LoadIssue> {
    let items = v.as_array().ok_or_else(|| {
        LoadIssue::new(
            loc,
            "expected a list of durations (e.g. [15m, 1h, 4h, 1d]) or `never`",
        )
    })?;
    if items.len() > 32 {
        return Err(LoadIssue::new(loc, "more than 32 intervals"));
    }
    let mut out = Vec::with_capacity(items.len());
    for (i, x) in items.iter().enumerate() {
        let d = duration_of(x, &format!("{loc}[{i}]"))?;
        if d.0 < 1_000 {
            return Err(LoadIssue::new(
                format!("{loc}[{i}]"),
                "interval must be at least 1s",
            ));
        }
        out.push(d);
    }
    Ok(out)
}

fn parse_threshold(v: &Value, loc: &str) -> Result<ThresholdSpec, LoadIssue> {
    let m = as_map(v, loc, "`threshold`")?;
    check_keys(
        m,
        &["window", "type", "by", "distinct", "gte", "gt", "fire"],
        loc,
    )?;
    let window = duration_of(req(m, "window", loc)?, &format!("{loc}.window"))?;
    if window.0 < 1_000 {
        return Err(LoadIssue::new(
            format!("{loc}.window"),
            "window must be at least 1s",
        ));
    }
    let kind = match opt_str(m, "type", loc)?.as_deref() {
        None | Some("sliding") => WindowKind::Sliding,
        Some("tumbling") => WindowKind::Tumbling,
        Some(o) => {
            return Err(LoadIssue::new(
                format!("{loc}.type"),
                format!("unknown window type {o:?}; expected sliding or tumbling"),
            ));
        }
    };
    let by = match m.get("by") {
        Some(b) => keys_of(b, &format!("{loc}.by"))?,
        None => Vec::new(),
    };
    let distinct = match opt_str(m, "distinct", loc)? {
        Some(p) => {
            Some(FieldPath::parse(&p).map_err(|e| LoadIssue::new(format!("{loc}.distinct"), e))?)
        }
        None => None,
    };
    let min = match (m.get("gte"), m.get("gt")) {
        (Some(n), None) => u64_of(n, &format!("{loc}.gte"))?,
        (None, Some(n)) => u64_of(n, &format!("{loc}.gt"))?.saturating_add(1),
        (Some(_), Some(_)) => {
            return Err(LoadIssue::new(loc, "use either `gte` or `gt`, not both"));
        }
        (None, None) => return Err(LoadIssue::new(loc, "missing `gte: <n>` or `gt: <n>`")),
    };
    if min == 0 || min > MAX_THRESHOLD {
        return Err(LoadIssue::new(
            loc,
            format!("threshold must be between 1 and {MAX_THRESHOLD}"),
        ));
    }
    let fire = match opt_str(m, "fire", loc)?.as_deref() {
        None | Some("every_event") => FireMode::EveryEvent,
        Some("once_per_window") => FireMode::OncePerWindow,
        Some(o) => {
            return Err(LoadIssue::new(
                format!("{loc}.fire"),
                format!("unknown fire mode {o:?}; expected every_event or once_per_window"),
            ));
        }
    };
    Ok(ThresholdSpec {
        window,
        kind,
        by,
        distinct,
        min,
        fire,
    })
}

fn parse_sequence(v: &Value, loc: &str) -> Result<SequenceSpec, LoadIssue> {
    let m = as_map(v, loc, "`sequence`")?;
    check_keys(m, &["ordered", "within", "by", "steps"], loc)?;
    let ordered = opt_bool(m, "ordered", loc)?.unwrap_or(true);
    let within = duration_of(req(m, "within", loc)?, &format!("{loc}.within"))?;
    let by = keys_of(req(m, "by", loc)?, &format!("{loc}.by"))?;
    let here = format!("{loc}.steps");
    let items = req(m, "steps", loc)?
        .as_array()
        .ok_or_else(|| LoadIssue::new(here.clone(), "`steps` must be a list"))?;
    if items.len() < 2 || items.len() > MAX_STEPS {
        return Err(LoadIssue::new(
            here,
            format!("a sequence needs 2 to {MAX_STEPS} steps"),
        ));
    }
    let mut steps = Vec::with_capacity(items.len());
    let mut names = BTreeSet::new();
    for (i, s) in items.iter().enumerate() {
        let sl = format!("{here}[{i}]");
        let sm = as_map(s, &sl, "a step")?;
        check_keys(sm, &["name", "when"], &sl)?;
        let name = str_of(req(sm, "name", &sl)?, &format!("{sl}.name"))?.to_owned();
        if !valid_id(&name) {
            return Err(LoadIssue::new(
                format!("{sl}.name"),
                "step name must be a lower-case identifier",
            ));
        }
        if !names.insert(name.clone()) {
            return Err(LoadIssue::new(
                format!("{sl}.name"),
                format!("duplicate step name {name:?}"),
            ));
        }
        let when = Condition::compile(req(sm, "when", &sl)?, &format!("{sl}.when"))?;
        steps.push(Step { name, when });
    }
    Ok(SequenceSpec {
        ordered,
        within,
        by,
        steps,
    })
}

fn parse_absence(v: &Value, loc: &str) -> Result<AbsenceSpec, LoadIssue> {
    let m = as_map(v, loc, "`absence`")?;
    check_keys(m, &["after", "by", "expected"], loc)?;
    let after = duration_of(req(m, "after", loc)?, &format!("{loc}.after"))?;
    if after.0 < 1_000 {
        return Err(LoadIssue::new(
            format!("{loc}.after"),
            "must be at least 1s",
        ));
    }
    let by = keys_of(req(m, "by", loc)?, &format!("{loc}.by"))?;
    if by.is_empty() {
        return Err(LoadIssue::new(
            format!("{loc}.by"),
            "an absence rule needs at least one key",
        ));
    }
    let mut expected = Vec::new();
    if let Some(e) = m.get("expected") {
        let here = format!("{loc}.expected");
        let items = e
            .as_array()
            .ok_or_else(|| LoadIssue::new(here.clone(), "expected a list"))?;
        if items.len() > MAX_EXPECTED {
            return Err(LoadIssue::new(
                here,
                format!("more than {MAX_EXPECTED} groups"),
            ));
        }
        for (i, g) in items.iter().enumerate() {
            let gl = format!("{here}[{i}]");
            let vals = match g {
                Value::String(s) => vec![s.clone()],
                Value::Array(_) => string_list(g, &gl, MAX_KEYS)?,
                _ => return Err(LoadIssue::new(gl, "expected a string or a list of strings")),
            };
            if vals.len() != by.len() {
                return Err(LoadIssue::new(
                    gl,
                    format!("expected {} value(s), one per `by` key", by.len()),
                ));
            }
            expected.push(vals);
        }
    }
    Ok(AbsenceSpec {
        after,
        by,
        expected,
    })
}

fn parse_first_seen(v: &Value, loc: &str) -> Result<FirstSeenSpec, LoadIssue> {
    let m = as_map(v, loc, "`first_seen`")?;
    check_keys(m, &["value", "by", "mode"], loc)?;
    let value = FieldPath::parse(str_of(req(m, "value", loc)?, &format!("{loc}.value"))?)
        .map_err(|e| LoadIssue::new(format!("{loc}.value"), e))?;
    let by = match m.get("by") {
        Some(b) => keys_of(b, &format!("{loc}.by"))?,
        None => Vec::new(),
    };
    let mode = match opt_str(m, "mode", loc)?.as_deref() {
        None | Some("new") => FirstSeenMode::New,
        Some("change") => FirstSeenMode::Change,
        Some(o) => {
            return Err(LoadIssue::new(
                format!("{loc}.mode"),
                format!("unknown mode {o:?}; expected new or change"),
            ));
        }
    };
    Ok(FirstSeenSpec { value, by, mode })
}

#[cfg(test)]
mod tests {
    use super::*;

    const MINI: &str = r#"
format: 1
pack: test
version: 3
rules:
  - id: a.match
    version: 1
    severity: high
    title: "hit {{source.ip}}"
    when: { field: rshoney.decoy.exposure, eq: internal }
  - id: b.thr
    version: 2
    enabled: false
    severity: low
    title: "brute"
    when: { field: event.dataset, eq: rshoney.credential }
    threshold: { window: 10m, by: [source.ip], distinct: user.name, gt: 5 }
"#;

    #[test]
    fn loads_a_minimal_pack() {
        let p = RulePack::from_yaml(MINI).unwrap();
        assert_eq!(p.name, "test");
        assert_eq!(p.version, 3);
        assert_eq!(p.rules.len(), 2);
        assert!(!p.rules[1].enabled);
        match &p.rules[1].kind {
            RuleKind::Threshold(t) => assert_eq!(t.min, 6),
            k => panic!("unexpected kind {k:?}"),
        }
        assert_eq!(p.rules[0].dedup_by.len(), 2);
        assert_eq!(p.rules[1].dedup_by.len(), 1);
    }

    #[test]
    fn reports_every_problem_with_location() {
        let src = r#"
format: 1
pack: test
version: 1
rules:
  - id: ok.one
    version: 1
    severity: low
    title: t
    when: true
  - id: bad.sev
    version: 1
    severity: urgent
    title: t
    when: true
  - id: bad.cond
    version: 1
    severity: low
    title: t
    when: { all: [ { field: a, eq: 1 }, { field: b, equals: 2 } ] }
  - id: ok.one
    version: 1
    severity: low
    title: t
    when: true
  - id: bad.key
    version: 1
    severity: low
    title: t
    when: true
    treshold: {}
"#;
        let e = RulePack::from_yaml(src).unwrap_err();
        let issues = e.issues();
        assert_eq!(issues.len(), 4, "{e}");
        assert_eq!(issues[0].location, "rules[1].severity");
        assert_eq!(issues[0].rule.as_deref(), Some("bad.sev"));
        assert_eq!(issues[1].location, "rules[2].when.all[1].equals");
        assert_eq!(issues[2].location, "rules[3].id");
        assert!(issues[2].message.contains("duplicate"));
        assert!(issues[3].message.contains("treshold"));
    }

    #[test]
    fn syntax_errors_carry_position() {
        let e = RulePack::from_yaml("format: 1\npack: [unclosed\n").unwrap_err();
        match e {
            LoadError::Syntax { line, .. } => assert!(line.is_some()),
            other => panic!("unexpected {other:?}"),
        }
        let big = "x".repeat(MAX_PACK_BYTES + 1);
        assert!(matches!(
            RulePack::from_yaml(&big),
            Err(LoadError::TooLarge { .. })
        ));
    }

    #[test]
    fn rejects_structural_mistakes() {
        let base = "format: 1\npack: p\nversion: 1\nrules:\n";
        let cases = [
            (
                "  - {id: x, version: 1, severity: low, title: t}",
                "missing required key `when`",
            ),
            (
                "  - {id: X, version: 1, severity: low, title: t, when: true}",
                "rule id",
            ),
            (
                "  - {id: x, version: 0, severity: low, title: t, when: true}",
                "version must be",
            ),
            (
                "  - {id: x, version: 1, severity: low, title: t, when: true, threshold: {window: 1m, gte: 1}, absence: {after: 1h, by: [a]}}",
                "at most one",
            ),
            (
                "  - {id: x, version: 1, severity: low, title: t, when: true, threshold: {window: 1m}}",
                "gte",
            ),
            (
                "  - {id: x, version: 1, severity: low, title: t, when: true, threshold: {window: 1m, gte: 0}}",
                "between",
            ),
            (
                "  - {id: x, version: 1, severity: low, title: t, sequence: {within: 1h, by: [a], steps: [{name: s, when: true}]}}",
                "2 to",
            ),
            (
                "  - {id: x, version: 1, severity: low, title: t, when: true, absence: {after: 1h, by: [a, b], expected: [[x]]}}",
                "one per",
            ),
            (
                "  - {id: x, version: 1, severity: low, title: '{{$bogus}}', when: true}",
                "unknown variable",
            ),
            (
                "  - {id: x, version: 1, severity: low, title: t, when: true, first_seen: {value: a, mode: sometimes}}",
                "unknown mode",
            ),
            (
                "  - {id: x, version: 1, severity: low, title: t, when: true, renotify: [0s]}",
                "at least 1s",
            ),
        ];
        for (rule, needle) in cases {
            let e = RulePack::from_yaml(&format!("{base}{rule}\n")).unwrap_err();
            assert!(e.to_string().contains(needle), "{rule}: {e}");
        }
        assert!(RulePack::from_yaml("format: 2\npack: p\nversion: 1\nrules: []").is_err());
        assert!(RulePack::from_yaml("pack: p\nversion: 1\nrules: []").is_err());
        assert!(
            RulePack::from_yaml("format: 1\npack: p\nversion: 1\nrules: []\nextra: 1").is_err()
        );
        assert!(RulePack::from_yaml("[1, 2]").is_err());
    }

    #[test]
    fn default_and_example_packs_load() {
        let d = RulePack::default_pack().unwrap();
        assert!(d.rules.len() >= 16);
        let e = RulePack::example_pack().unwrap();
        assert!(e.rules.iter().all(|r| !r.enabled));
    }
}
