//! The rule library: signature and tool files, strictly loaded.
//!
//! The format is documented in `SIGNATURES.md`. Unknown keys, wrong types, malformed
//! conditions, bad identifiers and duplicate rule identifiers are errors with file, line,
//! column, rule identifier and path whenever they are known.

use std::collections::{BTreeMap, HashSet};
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::condition::{Condition, RawCondition, at};
use crate::error::RuleError;
use crate::limits::Limits;
use crate::stage::Stage;

/// The only file format version understood.
pub const FORMAT_VERSION: u32 = 1;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawFile {
    version: u32,
    #[serde(default)]
    pack: Option<String>,
    #[serde(default)]
    signatures: Vec<RawSignature>,
    #[serde(default)]
    tools: Vec<RawTool>,
}

/// One signature: a condition (or a sequence of conditions) and what a match means.
#[derive(Clone, Debug, Deserialize)]
#[serde(try_from = "RawSignature")]
pub struct SignatureSpec {
    /// Unique identifier (`[A-Za-z0-9._:/-]`, at most 128 characters).
    pub id: String,
    /// Short human title.
    pub title: Option<String>,
    /// Longer description.
    pub description: Option<String>,
    /// Vuln pack that ships this signature. A match is certain when the decoy's route
    /// annotation names the same pack.
    pub pack: Option<String>,
    /// Restricts the signature to observations of this protocol.
    pub protocol: Option<String>,
    /// Single-observation condition.
    pub when: Option<Condition>,
    /// Multi-step condition over a session.
    pub sequence: Option<SequenceSpec>,
    /// What a match means.
    pub yields: Yields,
    /// Disabled signatures are loaded and validated but never matched.
    pub enabled: bool,
}

fn yes() -> bool {
    true
}

/// A multi-step condition: every step must be observed in the same session within the
/// window, in order when `ordered`.
#[derive(Clone, Debug)]
pub struct SequenceSpec {
    /// Steps must be observed in the listed order (default `true`).
    pub ordered: bool,
    /// Largest time between the first and the last step, in milliseconds. Absent means no
    /// limit within the session.
    pub within_ms: Option<u64>,
    /// The steps (two or more).
    pub steps: Vec<StepSpec>,
}

/// One step of a sequence.
#[derive(Clone, Debug)]
pub struct StepSpec {
    /// Name used in evidence (`step<N>` when not given).
    pub id: String,
    /// The step condition.
    pub when: Condition,
}

/// What a signature match means.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Yields {
    /// Vulnerability identifiers (CVE identifiers are normalised to `CVE-YYYY-NNNN`).
    #[serde(default)]
    pub vulns: Vec<String>,
    /// Affected product.
    #[serde(default)]
    pub product: Option<String>,
    /// Stage the matched traffic represents.
    #[serde(default)]
    pub stage: Option<Stage>,
    /// Tool identified by this signature.
    #[serde(default)]
    pub tool: Option<String>,
    /// ATT&CK technique identifiers (`T1190`, `T1059.004`).
    #[serde(default)]
    pub techniques: Vec<String>,
    /// Confidence in `(0, 1]` that a match means what this signature says.
    pub confidence: f64,
    /// References (advisories, write-ups, lab capture identifiers).
    #[serde(default)]
    pub references: Vec<String>,
}

/// A tool in the tool library: weighted indicators combined into a confidence.
#[derive(Clone, Debug, Deserialize)]
#[serde(try_from = "RawTool")]
pub struct ToolSpec {
    /// Unique identifier.
    pub id: String,
    /// Display name.
    pub name: String,
    /// Kind (`scanner`, `exploit_framework`, `bot`, `library`…), free text.
    pub kind: Option<String>,
    /// Version or version range the indicators were captured from.
    pub version: Option<String>,
    /// References (lab run identifiers…).
    pub references: Vec<String>,
    /// Smallest combined confidence reported (default: the attributor's
    /// `tool_min_confidence`).
    pub min_confidence: Option<f64>,
    /// Indicators.
    pub indicators: Vec<IndicatorSpec>,
}

/// One tool indicator: exactly one of `when`, `sequence`, `timing` is set.
#[derive(Clone, Debug)]
pub struct IndicatorSpec {
    /// Identifier, unique within the tool.
    pub id: String,
    /// Weight in `(0, 1]`; matched weights combine as `1 − Π(1 − w)`.
    pub weight: f64,
    /// The tool is not reported unless this indicator matched in the session.
    pub required: bool,
    /// Restricts the indicator to one protocol.
    pub protocol: Option<String>,
    /// Single-observation condition (user agent, header order hash, TLS or HTTP/2
    /// fingerprint, payload marker…).
    pub when: Option<Condition>,
    /// Characteristic request sequence.
    pub sequence: Option<SequenceSpec>,
    /// Characteristic timing over the session.
    pub timing: Option<TimingSpec>,
}

/// Timing indicator: statistics over inter-arrival times of the session's observations.
#[derive(Clone, Debug, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TimingSpec {
    /// Fewest observations before the indicator is evaluated (at least 3).
    pub min_observations: usize,
    /// Median interval bounds `[low, high]` in milliseconds.
    #[serde(default)]
    pub median_interval_ms: Option<[u64; 2]>,
    /// Largest coefficient of variation of the intervals (regular cadence).
    #[serde(default)]
    pub max_cv: Option<f64>,
    /// Smallest coefficient of variation (irregular cadence).
    #[serde(default)]
    pub min_cv: Option<f64>,
}

// ---- raw (as written) forms; validation turns them into the specs above ----------------------

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawSignature {
    id: String,
    #[serde(default)]
    title: Option<String>,
    #[serde(default)]
    description: Option<String>,
    #[serde(default)]
    pack: Option<String>,
    #[serde(default)]
    protocol: Option<String>,
    #[serde(default)]
    when: Option<RawCondition>,
    #[serde(default)]
    sequence: Option<RawSequence>,
    yields: Yields,
    #[serde(default = "yes")]
    enabled: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawSequence {
    #[serde(default = "yes")]
    ordered: bool,
    #[serde(default)]
    within_ms: Option<u64>,
    steps: Vec<RawStep>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawStep {
    #[serde(default)]
    id: Option<String>,
    when: RawCondition,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawTool {
    id: String,
    name: String,
    #[serde(default)]
    kind: Option<String>,
    #[serde(default)]
    version: Option<String>,
    #[serde(default)]
    references: Vec<String>,
    #[serde(default)]
    min_confidence: Option<f64>,
    indicators: Vec<RawIndicator>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawIndicator {
    id: String,
    weight: f64,
    #[serde(default)]
    required: bool,
    #[serde(default)]
    protocol: Option<String>,
    #[serde(default)]
    when: Option<RawCondition>,
    #[serde(default)]
    sequence: Option<RawSequence>,
    #[serde(default)]
    timing: Option<TimingSpec>,
}

fn sequence_from_raw(raw: RawSequence, path: &str) -> Result<SequenceSpec, String> {
    if raw.steps.len() < 2 {
        return Err(at(
            &format!("{path}.steps"),
            "a sequence needs at least two steps; use `when` for one",
        ));
    }
    let mut names = HashSet::new();
    let mut steps = Vec::with_capacity(raw.steps.len());
    for (i, step) in raw.steps.into_iter().enumerate() {
        let name = step.id.unwrap_or_else(|| format!("step{i}"));
        valid_id(&name).map_err(|m| at(&format!("{path}.steps[{i}].id"), m))?;
        if !names.insert(name.clone()) {
            return Err(at(
                &format!("{path}.steps[{i}].id"),
                format!("duplicate step identifier `{name}`"),
            ));
        }
        let when = Condition::from_raw(step.when, &format!("{path}.steps[{i}].when"))?;
        steps.push(StepSpec { id: name, when });
    }
    Ok(SequenceSpec {
        ordered: raw.ordered,
        within_ms: raw.within_ms,
        steps,
    })
}

impl TryFrom<RawSignature> for SignatureSpec {
    type Error = String;

    fn try_from(r: RawSignature) -> Result<Self, String> {
        valid_id(&r.id).map_err(|m| at("id", m))?;
        if let Some(p) = &r.pack {
            valid_id(p).map_err(|m| at("pack", m))?;
        }
        let (when, sequence) = match (r.when, r.sequence) {
            (Some(_), Some(_)) => {
                return Err("a signature takes `when` or `sequence`, not both".into());
            }
            (None, None) => return Err("a signature needs `when` or `sequence`".into()),
            (Some(w), None) => (Some(Condition::from_raw(w, "when")?), None),
            (None, Some(s)) => (None, Some(sequence_from_raw(s, "sequence")?)),
        };
        let mut yields = r.yields;
        validate_yields(&mut yields).map_err(|(p, m)| at(&p, m))?;
        if yields.vulns.is_empty()
            && yields.techniques.is_empty()
            && yields.tool.is_none()
            && yields.stage.is_none()
        {
            return Err(at(
                "yields",
                "yields must name at least one of vulns, techniques, tool or stage",
            ));
        }
        Ok(SignatureSpec {
            id: r.id,
            title: r.title,
            description: r.description,
            pack: r.pack,
            protocol: r.protocol,
            when,
            sequence,
            yields,
            enabled: r.enabled,
        })
    }
}

impl TryFrom<RawTool> for ToolSpec {
    type Error = String;

    fn try_from(t: RawTool) -> Result<Self, String> {
        valid_id(&t.id).map_err(|m| at("id", m))?;
        if t.name.trim().is_empty() {
            return Err(at("name", "tool name must not be empty"));
        }
        if let Some(m) = t.min_confidence {
            validate_confidence(m, "min_confidence").map_err(|e| at("min_confidence", e))?;
        }
        if t.indicators.is_empty() {
            return Err(at("indicators", "a tool needs at least one indicator"));
        }
        let mut names: BTreeMap<String, usize> = BTreeMap::new();
        let mut indicators = Vec::with_capacity(t.indicators.len());
        for (i, ind) in t.indicators.into_iter().enumerate() {
            let p = format!("indicators[{i}]");
            valid_id(&ind.id).map_err(|m| at(&format!("{p}.id"), m))?;
            if let Some(prev) = names.insert(ind.id.clone(), i) {
                return Err(at(
                    &format!("{p}.id"),
                    format!("duplicate indicator `{}` (also indicators[{prev}])", ind.id),
                ));
            }
            validate_confidence(ind.weight, "weight").map_err(|m| at(&format!("{p}.weight"), m))?;
            let kinds = usize::from(ind.when.is_some())
                + usize::from(ind.sequence.is_some())
                + usize::from(ind.timing.is_some());
            if kinds != 1 {
                return Err(at(
                    &p,
                    "an indicator takes exactly one of `when`, `sequence` or `timing`",
                ));
            }
            if let Some(tm) = &ind.timing {
                validate_timing(tm).map_err(|(sub, m)| at(&format!("{p}.timing{sub}"), m))?;
            }
            let when = match ind.when {
                Some(w) => Some(Condition::from_raw(w, &format!("{p}.when"))?),
                None => None,
            };
            let sequence = match ind.sequence {
                Some(s) => Some(sequence_from_raw(s, &format!("{p}.sequence"))?),
                None => None,
            };
            indicators.push(IndicatorSpec {
                id: ind.id,
                weight: ind.weight,
                required: ind.required,
                protocol: ind.protocol,
                when,
                sequence,
                timing: ind.timing,
            });
        }
        Ok(ToolSpec {
            id: t.id,
            name: t.name,
            kind: t.kind,
            version: t.version,
            references: t.references,
            min_confidence: t.min_confidence,
            indicators,
        })
    }
}

fn validate_timing(tm: &TimingSpec) -> Result<(), (String, String)> {
    if tm.min_observations < 3 {
        return Err((
            ".min_observations".into(),
            "a timing indicator needs at least 3 observations".into(),
        ));
    }
    if tm.median_interval_ms.is_none() && tm.max_cv.is_none() && tm.min_cv.is_none() {
        return Err((
            String::new(),
            "a timing indicator needs median_interval_ms, max_cv or min_cv".into(),
        ));
    }
    if let Some([lo, hi]) = tm.median_interval_ms
        && lo > hi
    {
        return Err((
            ".median_interval_ms".into(),
            format!("low bound {lo} is above high bound {hi}"),
        ));
    }
    for cv in [tm.max_cv, tm.min_cv].into_iter().flatten() {
        if !cv.is_finite() || cv < 0.0 {
            return Err((
                String::new(),
                "coefficients of variation must be finite and non-negative".into(),
            ));
        }
    }
    Ok(())
}

/// A signature with where it came from.
#[derive(Clone, Debug)]
pub struct LoadedSignature {
    /// The signature.
    pub spec: SignatureSpec,
    /// Origin label of the file.
    pub origin: String,
}

/// A tool with where it came from.
#[derive(Clone, Debug)]
pub struct LoadedTool {
    /// The tool.
    pub spec: ToolSpec,
    /// Origin label of the file.
    pub origin: String,
}

/// What one file contributed.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LoadSummary {
    /// Signatures added.
    pub signatures: usize,
    /// Tools added.
    pub tools: usize,
}

/// A validated, not yet compiled, set of signatures and tools.
#[derive(Clone, Debug, Default)]
pub struct Library {
    pub(crate) signatures: Vec<LoadedSignature>,
    pub(crate) tools: Vec<LoadedTool>,
    ids: HashSet<String>,
    rule_count: usize,
}

impl Library {
    /// An empty library.
    pub fn new() -> Self {
        Self::default()
    }

    /// Signatures loaded so far.
    pub fn signatures(&self) -> &[LoadedSignature] {
        &self.signatures
    }

    /// Tools loaded so far.
    pub fn tools(&self) -> &[LoadedTool] {
        &self.tools
    }

    /// Parses and validates one YAML file. On error nothing from the file is added.
    pub fn add_yaml(
        &mut self,
        origin: &str,
        text: &str,
        limits: &Limits,
    ) -> Result<LoadSummary, RuleError> {
        if text.len() > limits.max_rule_file_bytes {
            return Err(RuleError::new(
                origin,
                format!(
                    "file is {} bytes, the limit is {}",
                    text.len(),
                    limits.max_rule_file_bytes
                ),
            ));
        }
        let raw: RawFile = serde_yaml_ng::from_str(text).map_err(|e| {
            let mut err = RuleError::from_yaml(origin, &e);
            if let Some(path) = &err.path
                && let Some(id) = rule_id_for_path(text, path)
            {
                err.rule = Some(id);
            }
            err
        })?;
        if raw.version != FORMAT_VERSION {
            return Err(RuleError::new(
                origin,
                format!(
                    "unsupported format version {}, this loader reads version {FORMAT_VERSION}",
                    raw.version
                ),
            )
            .with_path("version"));
        }
        let mut seen_here: HashSet<String> = HashSet::new();
        let mut added_rules = 0usize;
        let mut sigs = Vec::with_capacity(raw.signatures.len());
        for (i, r) in raw.signatures.into_iter().enumerate() {
            let at = format!("signatures[{i}]");
            let id = r.id.clone();
            let mut s = SignatureSpec::try_from(r)
                .map_err(|m| structural_error(origin, text, &id, &at, &m))?;
            if s.pack.is_none() {
                s.pack.clone_from(&raw.pack);
            }
            validate_signature(&s, limits)
                .map_err(|(p, m)| err_at(origin, text, &s.id, &at, &p, m))?;
            self.check_unique(origin, text, &s.id, &at, &mut seen_here)?;
            added_rules = added_rules.saturating_add(1);
            sigs.push(LoadedSignature {
                spec: s,
                origin: origin.to_owned(),
            });
        }
        let mut tools = Vec::with_capacity(raw.tools.len());
        for (i, r) in raw.tools.into_iter().enumerate() {
            let at = format!("tools[{i}]");
            let id = r.id.clone();
            let t =
                ToolSpec::try_from(r).map_err(|m| structural_error(origin, text, &id, &at, &m))?;
            validate_tool(&t, limits).map_err(|(p, m)| err_at(origin, text, &t.id, &at, &p, m))?;
            self.check_unique(origin, text, &t.id, &at, &mut seen_here)?;
            added_rules = added_rules.saturating_add(t.indicators.len());
            tools.push(LoadedTool {
                spec: t,
                origin: origin.to_owned(),
            });
        }
        if self.rule_count.saturating_add(added_rules) > limits.max_rules {
            return Err(RuleError::new(
                origin,
                format!(
                    "library would hold {} rules, the limit is {}",
                    self.rule_count.saturating_add(added_rules),
                    limits.max_rules
                ),
            ));
        }
        let summary = LoadSummary {
            signatures: sigs.len(),
            tools: tools.len(),
        };
        self.ids.extend(seen_here);
        self.rule_count = self.rule_count.saturating_add(added_rules);
        self.signatures.extend(sigs);
        self.tools.extend(tools);
        Ok(summary)
    }

    /// Loads every `.yaml` / `.yml` file directly inside `dir`, in name order. Stops at the
    /// first error.
    pub fn add_dir(&mut self, dir: &Path, limits: &Limits) -> Result<LoadSummary, RuleError> {
        let label = dir.display().to_string();
        let mut entries: Vec<_> = std::fs::read_dir(dir)
            .map_err(|e| RuleError::new(&label, format!("cannot read directory: {e}")))?
            .filter_map(Result::ok)
            .map(|e| e.path())
            .filter(|p| {
                p.extension()
                    .and_then(|x| x.to_str())
                    .is_some_and(|x| x == "yaml" || x == "yml")
            })
            .collect();
        entries.sort();
        let mut total = LoadSummary::default();
        for p in entries {
            let origin = p.display().to_string();
            let meta = std::fs::symlink_metadata(&p)
                .map_err(|e| RuleError::new(&origin, format!("cannot stat: {e}")))?;
            if !meta.is_file() {
                continue;
            }
            if meta.len() > limits.max_rule_file_bytes as u64 {
                return Err(RuleError::new(
                    &origin,
                    format!(
                        "file is {} bytes, the limit is {}",
                        meta.len(),
                        limits.max_rule_file_bytes
                    ),
                ));
            }
            let text = std::fs::read_to_string(&p)
                .map_err(|e| RuleError::new(&origin, format!("cannot read: {e}")))?;
            let s = self.add_yaml(&origin, &text, limits)?;
            total.signatures += s.signatures;
            total.tools += s.tools;
        }
        Ok(total)
    }

    fn check_unique(
        &self,
        origin: &str,
        text: &str,
        id: &str,
        at: &str,
        seen_here: &mut HashSet<String>,
    ) -> Result<(), RuleError> {
        if self.ids.contains(id) || !seen_here.insert(id.to_owned()) {
            let mut e = RuleError::new(origin, format!("duplicate rule identifier `{id}`"))
                .with_rule(id)
                .with_path(at);
            // The second occurrence is the offending one.
            e.line = rule_lines(text, id).get(1).copied().and_then(line_u32);
            return Err(e);
        }
        Ok(())
    }
}

fn err_at(origin: &str, text: &str, id: &str, at: &str, sub: &str, message: String) -> RuleError {
    let path = if sub.is_empty() {
        at.to_owned()
    } else {
        format!("{at}.{sub}")
    };
    let mut e = RuleError::new(origin, message)
        .with_rule(id)
        .with_path(path);
    e.line = rule_lines(text, id).first().copied().and_then(line_u32);
    e
}

/// Turns a `"<sub path>: <message>"` validation error into a located [`RuleError`].
fn structural_error(origin: &str, text: &str, id: &str, at: &str, msg: &str) -> RuleError {
    let (sub, message) = match msg.split_once(": ") {
        Some((p, rest))
            if !p.is_empty()
                && p.chars()
                    .all(|c| c.is_ascii_alphanumeric() || "_[].-".contains(c)) =>
        {
            (p, rest)
        }
        _ => ("", msg),
    };
    err_at(origin, text, id, at, sub, message.to_owned())
}

/// 1-based lines that declare `id: <id>` (block or flow style, quoted or not). Used to
/// locate errors found after parsing; best effort.
fn line_u32(l: usize) -> Option<u32> {
    u32::try_from(l).ok()
}

fn rule_lines(text: &str, id: &str) -> Vec<usize> {
    let mut out = Vec::new();
    for (n, line) in text.lines().enumerate() {
        let t = line.trim_start().trim_start_matches(['-', '{', ' ']);
        if let Some(rest) = t.strip_prefix("id:") {
            let v = rest
                .trim()
                .split([',', '}', '#'])
                .next()
                .unwrap_or("")
                .trim()
                .trim_matches(['"', '\'']);
            if v == id {
                out.push(n + 1);
                if out.len() > 1 {
                    break;
                }
            }
        }
    }
    out
}

/// Looks up `signatures[N].id` or `tools[N].id` for an error path, by re-reading the file
/// leniently. Best effort.
fn rule_id_for_path(text: &str, path: &str) -> Option<String> {
    let (list, rest) = match path.strip_prefix("signatures[") {
        Some(r) => ("signatures", r),
        None => ("tools", path.strip_prefix("tools[")?),
    };
    let idx: usize = rest.split(']').next()?.parse().ok()?;
    let v: serde_yaml_ng::Value = serde_yaml_ng::from_str(text).ok()?;
    v.get(list)?
        .get(idx)?
        .get("id")?
        .as_str()
        .map(str::to_owned)
}

pub(crate) fn valid_id(id: &str) -> Result<(), String> {
    if id.is_empty() || id.len() > 128 {
        return Err("identifier must be 1 to 128 characters".into());
    }
    if let Some(c) = id
        .chars()
        .find(|c| !(c.is_ascii_alphanumeric() || "._:/-".contains(*c)))
    {
        return Err(format!(
            "identifier `{id}` contains `{c}`; use letters, digits and `._:/-`"
        ));
    }
    Ok(())
}

/// `T1234` or `T1234.567`.
pub(crate) fn valid_technique(t: &str) -> bool {
    let b = t.as_bytes();
    let digits = |s: &[u8]| s.iter().all(u8::is_ascii_digit);
    match b {
        [b'T', rest @ ..] if rest.len() == 4 => digits(rest),
        [b'T', rest @ ..] if rest.len() == 8 => {
            digits(rest.get(..4).unwrap_or(&[]))
                && rest.get(4) == Some(&b'.')
                && digits(rest.get(5..).unwrap_or(&[]))
        }
        _ => false,
    }
}

/// Whether `s` is a normalised CVE identifier (`CVE-YYYY-NNNN`, 4 to 7 digits).
pub fn is_cve(s: &str) -> bool {
    let Some(rest) = s.strip_prefix("CVE-") else {
        return false;
    };
    let Some((year, num)) = rest.split_once('-') else {
        return false;
    };
    year.len() == 4
        && year.bytes().all(|b| b.is_ascii_digit())
        && (4..=7).contains(&num.len())
        && num.bytes().all(|b| b.is_ascii_digit())
}

/// Normalises a vulnerability identifier: CVE identifiers in any case and with `-`, `_` or
/// space separators become `CVE-YYYY-NNNN`; others are trimmed.
pub fn normalize_vuln_id(id: &str) -> String {
    let t = id.trim();
    let upper = t.to_ascii_uppercase();
    if let Some(rest) = upper.strip_prefix("CVE") {
        let parts: Vec<&str> = rest
            .split(['-', '_', ' '])
            .filter(|p| !p.is_empty())
            .collect();
        if let [year, num] = parts.as_slice()
            && year.len() == 4
            && year.chars().all(|c| c.is_ascii_digit())
            && (4..=7).contains(&num.len())
            && num.chars().all(|c| c.is_ascii_digit())
        {
            return format!("CVE-{year}-{num}");
        }
    }
    t.to_owned()
}

fn validate_confidence(c: f64, what: &str) -> Result<(), String> {
    if c.is_finite() && c > 0.0 && c <= 1.0 {
        Ok(())
    } else {
        Err(format!("{what} must be in (0, 1], got {c}"))
    }
}

pub(crate) fn validate_yields(y: &mut Yields) -> Result<(), (String, String)> {
    validate_confidence(y.confidence, "confidence")
        .map_err(|m| ("yields.confidence".to_owned(), m))?;
    for (i, t) in y.techniques.iter().enumerate() {
        if !valid_technique(t) {
            return Err((
                format!("yields.techniques[{i}]"),
                format!("invalid ATT&CK technique `{t}` (expected T1234 or T1234.001)"),
            ));
        }
    }
    let mut vulns = Vec::with_capacity(y.vulns.len());
    for (i, v) in y.vulns.iter().enumerate() {
        let n = normalize_vuln_id(v);
        if n.is_empty() || n.chars().any(char::is_whitespace) {
            return Err((
                format!("yields.vulns[{i}]"),
                format!("invalid vulnerability identifier `{v}`"),
            ));
        }
        if !vulns.contains(&n) {
            vulns.push(n);
        }
    }
    y.vulns = vulns;
    Ok(())
}

fn validate_condition(c: &Condition, path: &str, limits: &Limits) -> Result<(), (String, String)> {
    if c.node.depth() > limits.max_condition_depth {
        return Err((
            path.to_owned(),
            format!(
                "condition nests {} levels deep, the limit is {}",
                c.node.depth(),
                limits.max_condition_depth
            ),
        ));
    }
    if c.node.size() > limits.max_condition_nodes {
        return Err((
            path.to_owned(),
            format!(
                "condition has {} nodes, the limit is {}",
                c.node.size(),
                limits.max_condition_nodes
            ),
        ));
    }
    Ok(())
}

fn validate_sequence_limits(
    seq: &SequenceSpec,
    path: &str,
    limits: &Limits,
) -> Result<(), (String, String)> {
    if seq.steps.len() > limits.max_sequence_steps {
        return Err((
            format!("{path}.steps"),
            format!(
                "a sequence has {} steps, the limit is {}",
                seq.steps.len(),
                limits.max_sequence_steps
            ),
        ));
    }
    for (i, step) in seq.steps.iter().enumerate() {
        validate_condition(&step.when, &format!("{path}.steps[{i}].when"), limits)?;
    }
    Ok(())
}

/// Checks that depend on configured limits (structure was validated while parsing).
fn validate_signature(s: &SignatureSpec, limits: &Limits) -> Result<(), (String, String)> {
    if let Some(p) = &s.pack {
        valid_id(p).map_err(|m| ("pack".to_owned(), m))?;
    }
    if let Some(w) = &s.when {
        validate_condition(w, "when", limits)?;
    }
    if let Some(seq) = &s.sequence {
        validate_sequence_limits(seq, "sequence", limits)?;
    }
    Ok(())
}

fn validate_tool(t: &ToolSpec, limits: &Limits) -> Result<(), (String, String)> {
    for (i, ind) in t.indicators.iter().enumerate() {
        if let Some(w) = &ind.when {
            validate_condition(w, &format!("indicators[{i}].when"), limits)?;
        }
        if let Some(seq) = &ind.sequence {
            validate_sequence_limits(seq, &format!("indicators[{i}].sequence"), limits)?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vuln_ids_normalise() {
        assert_eq!(normalize_vuln_id("cve_2021_44228"), "CVE-2021-44228");
        assert_eq!(normalize_vuln_id(" CVE-2024-3400 "), "CVE-2024-3400");
        assert_eq!(normalize_vuln_id("GHSA-xxxx"), "GHSA-xxxx");
        assert_eq!(normalize_vuln_id("CVE-21-1"), "CVE-21-1");
    }

    #[test]
    fn techniques_validate() {
        assert!(valid_technique("T1190"));
        assert!(valid_technique("T1059.004"));
        assert!(!valid_technique("T119"));
        assert!(!valid_technique("t1190"));
        assert!(!valid_technique("T1059.04"));
    }
}
