//! Output of the variability analysis (`rsh-lab/analysis@1`): the classified-capture format the
//! profile compiler consumes and the differ normalises with. Documented in `FORMATS.md`.

use std::collections::BTreeMap;
use std::fmt;

use serde::{Deserialize, Serialize};

use crate::capture::model::{Condition, ConditionKind, CorpusRef, OutcomeKind, Party};
use crate::corpus::TransportKind;
use crate::recognise::{Alphabet, DateStyle, Entropy, Structure, Transform};
use crate::segment::{Framing, Protocol};
use crate::util::ByteString;

/// Schema identifier.
pub const ANALYSIS_SCHEMA: &str = "rsh-lab/analysis@1";

/// The analysis document.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Analysis {
    pub schema: String,
    pub tool: String,
    pub corpus: CorpusRef,
    pub captures: Vec<CaptureSummary>,
    pub verdict: Verdict,
    pub probes: Vec<ProbeModel>,
    /// The variable registry: every field referenced by a template.
    pub fields: Vec<Field>,
    /// Everything that blocks the profile (and what an engineer explained).
    pub issues: Vec<Issue>,
}

impl Analysis {
    /// Finds a field by id.
    pub fn field(&self, id: &str) -> Option<&Field> {
        self.fields.iter().find(|f| f.id == id)
    }

    /// Finds a probe model by id.
    pub fn probe(&self, id: &str) -> Option<&ProbeModel> {
        self.probes.iter().find(|p| p.probe == id)
    }
}

/// A capture used by the analysis.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CaptureSummary {
    pub id: String,
    #[serde(rename = "ref")]
    pub ref_id: String,
    pub variant: String,
    pub condition: Condition,
    pub runs: usize,
}

/// Overall result.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Verdict {
    /// `false` when any issue is unexplained.
    pub ok: bool,
    pub unclassified: usize,
    pub explained: usize,
    pub responses: usize,
    pub constant_segments: usize,
    pub fields: usize,
    /// Field count per class family.
    pub by_class: BTreeMap<String, usize>,
}

/// Reference behaviour of one probe.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ProbeModel {
    pub probe: String,
    pub route_class: String,
    pub tags: Vec<String>,
    pub transport: TransportKind,
    pub service: String,
    pub runs: usize,
    pub outcome: OutcomeModel,
    pub responses: Vec<ResponseModel>,
}

/// How the reference ended the connection.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutcomeModel {
    pub kind: OutcomeKind,
    pub by: Party,
    /// Same kind and party in every reference run.
    pub consistent: bool,
}

/// Reference model of the bytes received by one `recv` step.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ResponseModel {
    pub step: usize,
    pub protocol: Protocol,
    /// Binary generic responses were cut into windows of this size.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub window: Option<usize>,
    pub messages: Vec<MessageModel>,
    /// Response times (µs) of the reference runs.
    pub response_us: Vec<u64>,
}

/// One HTTP message, or the single pseudo-message of a generic response.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct MessageModel {
    pub framing: Framing,
    /// Header names in order with exact casing (HTTP only).
    #[serde(default)]
    pub header_order: Vec<ByteString>,
    /// Status line, header lines (keyed `m<i>/h/<lower-name>/<occurrence>`), end of head.
    #[serde(default)]
    pub head: Vec<SegmentModel>,
    pub body: Vec<SegmentModel>,
    /// Header name sequences (exact casing) the reference runs showed, when they differ
    /// between runs: the first run's first. Empty when every run had `header_order`. A
    /// candidate matches when its sequence is one of them.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub header_orders: Vec<Vec<ByteString>>,
    /// Body shapes the reference runs showed, when some body rows are optional: per shape,
    /// the indices in `body` of the rows present, the first run's first. Empty when every row
    /// is present in every run. A candidate body matches when it matches one shape.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub body_variants: Vec<Vec<usize>>,
}

impl MessageModel {
    /// Body rows of each observed shape (every row when the body has one shape).
    pub fn body_shapes(&self) -> Vec<Vec<&SegmentModel>> {
        if self.body_variants.is_empty() {
            return vec![self.body.iter().collect()];
        }
        self.body_variants
            .iter()
            .map(|v| v.iter().filter_map(|&i| self.body.get(i)).collect())
            .collect()
    }

    /// Header name sequences a candidate may show.
    pub fn header_sequences(&self) -> Vec<&[ByteString]> {
        if self.header_orders.is_empty() {
            vec![self.header_order.as_slice()]
        } else {
            self.header_orders.iter().map(Vec::as_slice).collect()
        }
    }
}

/// An aligned segment and its template.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SegmentModel {
    pub key: String,
    /// Absent in some reference runs.
    #[serde(default)]
    pub optional: bool,
    pub template: Vec<TPart>,
}

impl SegmentModel {
    /// `true` when the template has no field.
    pub fn is_constant(&self) -> bool {
        self.template.iter().all(|p| matches!(p, TPart::Lit(_)))
    }
}

/// A template part: literal bytes or a reference to a field of the registry.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TPart {
    Lit(ByteString),
    Field(String),
}

/// A variable field: where it is, what it is, what a generator must reproduce.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Field {
    /// `<probe>/<step>/<segment key>/<n>`.
    pub id: String,
    pub probe: String,
    pub step: usize,
    pub segment: String,
    pub class: FieldClass,
    pub samples: usize,
    pub len_min: usize,
    pub len_max: usize,
    pub alphabet: Alphabet,
    /// Conditions under which the value was seen to change.
    pub varies_with: Vec<ConditionKind>,
    pub examples: Vec<ByteString>,
    /// An earlier field of the same response whose value this one equals in every reference
    /// run, while the value changes from run to run: one draw of the server, written twice
    /// (an element id, a multipart boundary). A generator uses one variable for both, and the
    /// differ requires them equal.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub same_as: Option<String>,
}

/// A fixed character at a position of a random value.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FixedChar {
    pub pos: usize,
    pub byte: u8,
}

/// Where a state-derived value comes from.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", tag = "kind")]
pub enum StateSource {
    /// Repeats a field of an earlier response in the same connection.
    Echo { field: String },
    /// Constant per history, different between histories (`state` captures).
    Condition {
        by_label: BTreeMap<String, ByteString>,
    },
}

/// Classification of a field (docs/03 §4.3).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case", tag = "class")]
pub enum FieldClass {
    /// A written date/time correlated with the capture time: value ≈ now + `offset_s`.
    Time {
        style: DateStyle,
        offset_s: f64,
        jitter_s: f64,
    },
    /// A Unix timestamp in `unit` (`s`, `ms`, `us`) ≈ now + `offset_s`.
    Epoch {
        unit: String,
        digits: usize,
        offset_s: f64,
        jitter_s: f64,
    },
    /// A number growing with time at `per_second` (uptime-like) since `origin_unix`.
    Elapsed { per_second: f64, origin_unix: f64 },
    /// A number increasing between requests.
    Counter {
        base: u32,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        width: Option<usize>,
        step_min: u64,
        step_max: u64,
    },
    /// Fresh random value per response.
    Random {
        alphabet: Alphabet,
        len_min: usize,
        len_max: usize,
        structure: Structure,
        entropy: Entropy,
        fixed: Vec<FixedChar>,
        distinct: usize,
        samples: usize,
    },
    /// Non-deterministic choice among a few values.
    Enumerated { values: Vec<ByteString> },
    /// Equals a persona fact of the instance through `transform`. `confirmed` when it was
    /// seen to follow the fact across persona variants.
    Persona {
        fact: String,
        transform: Transform,
        confirmed: bool,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        alternatives: Vec<String>,
        /// Which value of a fact with several values (a list such as `page_slugs`), counted
        /// from 0 in the reference's target definition. `None`: the fact's only (or first) value.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        index: Option<usize>,
    },
    /// Reflects a request value (`placeholder:<expr>@<n>`, `target.host`, `target.addr`,
    /// `target.port`, `client.addr`, `client.port`) through `transform`.
    Client {
        source: String,
        transform: Transform,
        confirmed: bool,
    },
    /// Length of the body (`body`) or of the chunk (`chunk`) in base `base`.
    Length { of: String, base: u32 },
    /// Depends on prior requests.
    State { source: StateSource },
    /// Explained by an engineer.
    Explained {
        note: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        as_class: Option<String>,
    },
    /// Not explained: blocks the profile.
    Unclassified { reason: String, hint: String },
}

impl FieldClass {
    /// Class family used in summaries (`time-derived`, `random`, `counter`, `persona-derived`,
    /// `client-derived`, `length`, `state-derived`, `explained`, `unclassified`).
    pub fn family(&self) -> &'static str {
        match self {
            FieldClass::Time { .. } | FieldClass::Epoch { .. } | FieldClass::Elapsed { .. } => {
                "time-derived"
            }
            FieldClass::Counter { .. } => "counter",
            FieldClass::Random { .. } | FieldClass::Enumerated { .. } => "random",
            FieldClass::Persona { .. } => "persona-derived",
            FieldClass::Client { .. } => "client-derived",
            FieldClass::Length { .. } => "length",
            FieldClass::State { .. } => "state-derived",
            FieldClass::Explained { .. } => "explained",
            FieldClass::Unclassified { .. } => "unclassified",
        }
    }

    /// Short human description.
    pub fn describe(&self) -> String {
        match self {
            FieldClass::Time {
                style, offset_s, ..
            } => format!("time {:?} offset {offset_s:+.0}s", style.format),
            FieldClass::Epoch { unit, offset_s, .. } => {
                format!("unix time ({unit}) offset {offset_s:+.0}s")
            }
            FieldClass::Elapsed { per_second, .. } => format!("elapsed counter ×{per_second}/s"),
            FieldClass::Counter {
                step_min, step_max, ..
            } => format!("counter (+{step_min}..+{step_max})"),
            FieldClass::Random {
                alphabet,
                len_min,
                len_max,
                structure,
                ..
            } => {
                let len = if len_min == len_max {
                    format!("{len_min}")
                } else {
                    format!("{len_min}-{len_max}")
                };
                format!("random {alphabet:?} len {len} {structure:?}")
            }
            FieldClass::Enumerated { values } => format!("one of {} values", values.len()),
            FieldClass::Persona {
                fact,
                transform,
                confirmed,
                ..
            } => format!(
                "persona fact {fact} ({transform:?}){}",
                if *confirmed { "" } else { ", unconfirmed" }
            ),
            FieldClass::Client {
                source,
                transform,
                confirmed,
            } => format!(
                "reflects {source} ({transform:?}){}",
                if *confirmed { "" } else { ", unconfirmed" }
            ),
            FieldClass::Length { of, base } => format!("length of {of} (base {base})"),
            FieldClass::State { source } => match source {
                StateSource::Echo { field } => format!("echo of {field}"),
                StateSource::Condition { by_label } => {
                    format!("state-dependent ({} histories)", by_label.len())
                }
            },
            FieldClass::Explained { note, .. } => format!("explained: {note}"),
            FieldClass::Unclassified { reason, .. } => format!("UNCLASSIFIED: {reason}"),
        }
    }
}

/// Kind of a blocking issue.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum IssueKind {
    /// A field could not be classified.
    UnclassifiedField,
    /// Responses differ in structure (protocol, message count).
    Structure,
    /// Header order or casing differs between reference runs.
    HeaderOrder,
    /// A segment is present in some runs only.
    Presence,
    /// The connection outcome differs between reference runs.
    Outcome,
}

impl fmt::Display for IssueKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = serde_json::to_value(self)
            .ok()
            .and_then(|v| v.as_str().map(str::to_owned))
            .unwrap_or_default();
        f.write_str(&s)
    }
}

/// Something the analysis could not explain.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Issue {
    pub kind: IssueKind,
    pub probe: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub step: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub segment: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub field: Option<String>,
    pub reason: String,
    pub hint: String,
    #[serde(default)]
    pub examples: Vec<ByteString>,
    /// Set when an explanation matched; the issue then no longer blocks.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub explained: Option<String>,
}

/// An engineer's explanation of an issue (`--explain file.yaml`, key `explanations:`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Explanation {
    /// Probe id, or `*`.
    pub probe: String,
    #[serde(default)]
    pub step: Option<usize>,
    /// Segment key; a trailing `*` matches a prefix.
    #[serde(default)]
    pub segment: Option<String>,
    #[serde(default)]
    pub kind: Option<IssueKind>,
    /// Class the engineer assigns (free text, e.g. `random-per-instance`).
    #[serde(default)]
    pub class: Option<String>,
    pub note: String,
}

impl Explanation {
    /// Whether this explanation covers `issue`.
    pub fn matches(&self, issue: &Issue) -> bool {
        if self.probe != "*" && self.probe != issue.probe {
            return false;
        }
        if self.step.is_some() && self.step != issue.step {
            return false;
        }
        if self.kind.is_some_and(|k| k != issue.kind) {
            return false;
        }
        match (&self.segment, &issue.segment) {
            (None, _) => true,
            (Some(pat), Some(seg)) => match pat.strip_suffix('*') {
                Some(prefix) => seg.starts_with(prefix),
                None => pat == seg,
            },
            (Some(_), None) => false,
        }
    }
}

/// The explanations file.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Explanations {
    #[serde(default)]
    pub explanations: Vec<Explanation>,
}
