//! OCSF export of RSHoney events, driven by the correspondence table `schemas/ocsf-mapping.yaml`.
//!
//! The table says, per dataset, which OCSF class an event becomes and where each RSHoney field
//! goes. [`OcsfMapping`] is that table, typed; [`OcsfExporter`] compiles it once (every target
//! path checked, every `activity` text parsed) and turns [`Event`]s into OCSF JSON objects.
//!
//! Rules, from the table's header:
//!
//! * `common.fields` apply to every dataset, then the dataset's `fields`, then the fields of the
//!   first `variants` entry whose `when` matches; a later layer overrides an earlier one for the
//!   same RSHoney field, and wins when two layers write one OCSF attribute.
//! * A target `a.b[].c` is an array of objects: values from an RSHoney array of objects keep
//!   their element index, so `dns.answers.data` and `dns.answers.ttl` land in the same answer;
//!   a scalar adds one element. A target ending in `[]` receives the values themselves.
//! * Every field without a mapping goes to `unmapped`, keyed by its RSHoney dotted path, so
//!   nothing is lost ([`OcsfOptions::include_unmapped`]).
//! * `class_uid: null` means no OCSF class fits: such events are not exported
//!   ([`OcsfExport::Skipped`]). So are datasets the table does not list.
//!
//! What the exporter adds beyond the table: `class_uid`, `class_name`, `category_uid`,
//! `activity_id` and `activity_name` (parsed from the `activity` text, see below), `type_uid`
//! (`class_uid × 100 + activity_id`), `type_name`, `severity_id` (through the table's
//! `severity_id`, informational when the event has none), `metadata.version` (the table's
//! `ocsf_version`) and `metadata.product`. Timestamps written to an attribute named `time` or
//! `…_time` become epoch milliseconds; `event.duration` (nanoseconds) becomes milliseconds.
//!
//! Secrets never leave: the exporter works on [`Event::redacted`] and drops
//! `rshoney.credential.secret` entirely (only `secret_hash` remains), as the table requires.
//!
//! The `activity` text is prose in the table. The parser understands three shapes: `"6 Traffic"`
//! (a constant), `"field: value -> 1 Name, value -> 2 Name"` and `"field: VALUE 1, VALUE 2,
//! other 99"` (a lookup on the event's value of `field`, case-insensitive). In any other text the
//! first `<number> <Capitalised Words>` entry is the constant. An unknown value falls back to
//! `other`, then to the constant, then to `0` (unknown).
//!
//! The table is marked `status: unverified` (written from knowledge of OCSF 1.3, not checked
//! against the OCSF schema server); so is everything this module emits.

use std::collections::BTreeMap;
use std::sync::OnceLock;

use serde::Deserialize;
use serde_json::{Map, Value};

use crate::event::Event;
use crate::timestamp::Timestamp;

/// The copy of `schemas/ocsf-mapping.yaml` bundled with this crate (refreshed by hand when the
/// published table changes; load the published file with [`OcsfMapping::from_yaml_str`] to be
/// sure to use the current one).
pub const BUNDLED_MAPPING_YAML: &str = include_str!("../data/ocsf-mapping.yaml");

/// Largest mapping document accepted by [`OcsfMapping::from_yaml_str`].
pub const MAX_MAPPING_BYTES: usize = 1 << 20;

/// Deepest nesting walked when collecting `unmapped` fields; deeper objects are kept whole.
const MAX_FLATTEN_DEPTH: usize = 32;

/// Why a mapping table is unusable.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum OcsfError {
    /// The document is larger than [`MAX_MAPPING_BYTES`].
    #[error("mapping of {size} bytes exceeds the {limit}-byte limit")]
    TooLarge {
        /// Size of the input.
        size: usize,
        /// The limit.
        limit: usize,
    },
    /// The YAML does not parse or does not have the table's shape.
    #[error("invalid OCSF mapping: {0}")]
    Parse(String),
    /// A field path is malformed.
    #[error("{scope}: bad mapping `{source_path}` -> `{target}`: {reason}")]
    BadPath {
        /// Dataset (or `common`) and variant.
        scope: String,
        /// RSHoney path.
        source_path: String,
        /// OCSF path.
        target: String,
        /// What is wrong.
        reason: &'static str,
    },
}

/// A `fields` block: RSHoney dotted path → OCSF dotted path.
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize)]
pub struct FieldBlock {
    /// The correspondences.
    #[serde(default)]
    pub fields: BTreeMap<String, String>,
}

/// The condition of a variant.
#[derive(Clone, Debug, PartialEq, Deserialize)]
pub struct VariantCondition {
    /// RSHoney dotted path.
    pub field: String,
    /// Value it must have (strings compare case-insensitively).
    pub equals: Value,
}

/// A variant of a dataset's mapping.
#[derive(Clone, Debug, PartialEq, Deserialize)]
pub struct VariantMapping {
    /// When it applies.
    pub when: VariantCondition,
    /// OCSF class (absent: the dataset's).
    #[serde(default)]
    pub class_uid: Option<u32>,
    /// OCSF class name (absent: the dataset's).
    #[serde(default)]
    pub class_name: Option<String>,
    /// OCSF category (absent: the dataset's).
    #[serde(default)]
    pub category_uid: Option<u32>,
    /// Activity text (absent: the dataset's).
    #[serde(default)]
    pub activity: Option<String>,
    /// Extra correspondences.
    #[serde(default)]
    pub fields: BTreeMap<String, String>,
}

/// The mapping of one dataset.
#[derive(Clone, Debug, PartialEq, Deserialize)]
pub struct DatasetMapping {
    /// OCSF class; `None` (`null`) when no class fits.
    #[serde(default)]
    pub class_uid: Option<u32>,
    /// OCSF class name.
    #[serde(default)]
    pub class_name: Option<String>,
    /// OCSF category.
    #[serde(default)]
    pub category_uid: Option<u32>,
    /// Activity text (see the [module documentation](self)).
    #[serde(default)]
    pub activity: Option<String>,
    /// Remark.
    #[serde(default)]
    pub note: Option<String>,
    /// Correspondences.
    #[serde(default)]
    pub fields: BTreeMap<String, String>,
    /// Variants, first match wins.
    #[serde(default)]
    pub variants: Vec<VariantMapping>,
}

/// The table `schemas/ocsf-mapping.yaml`, typed. Unknown keys are ignored so a newer table
/// still loads.
#[derive(Clone, Debug, PartialEq, Deserialize)]
pub struct OcsfMapping {
    /// OCSF version the table targets.
    pub ocsf_version: String,
    /// `unverified` until checked against the OCSF schema.
    #[serde(default)]
    pub status: Option<String>,
    /// OCSF `severity_id` per RSHoney severity.
    #[serde(default)]
    pub severity_id: BTreeMap<String, u32>,
    /// Correspondences applied to every dataset.
    #[serde(default)]
    pub common: FieldBlock,
    /// Per-dataset mappings, keyed by `event.dataset`.
    #[serde(default)]
    pub datasets: BTreeMap<String, DatasetMapping>,
}

impl OcsfMapping {
    /// Parses a mapping document.
    pub fn from_yaml_str(text: &str) -> Result<Self, OcsfError> {
        if text.len() > MAX_MAPPING_BYTES {
            return Err(OcsfError::TooLarge {
                size: text.len(),
                limit: MAX_MAPPING_BYTES,
            });
        }
        serde_yaml_ng::from_str(text).map_err(|e| OcsfError::Parse(e.to_string()))
    }

    /// The bundled copy ([`BUNDLED_MAPPING_YAML`]), parsed once.
    pub fn bundled() -> Result<&'static OcsfMapping, OcsfError> {
        static BUNDLED: OnceLock<Result<OcsfMapping, OcsfError>> = OnceLock::new();
        BUNDLED
            .get_or_init(|| OcsfMapping::from_yaml_str(BUNDLED_MAPPING_YAML))
            .as_ref()
            .map_err(Clone::clone)
    }
}

/// What the exporter adds to every OCSF event.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OcsfOptions {
    /// `metadata.product.name`.
    pub product_name: String,
    /// `metadata.product.vendor_name`.
    pub vendor_name: String,
    /// `metadata.product.version`, when known.
    pub product_version: Option<String>,
    /// Whether fields without a mapping go to `unmapped` (otherwise they are dropped).
    pub include_unmapped: bool,
}

impl Default for OcsfOptions {
    /// Product and vendor `RSHoney`, no version, `unmapped` kept.
    fn default() -> Self {
        Self {
            product_name: "RSHoney".to_owned(),
            vendor_name: "RSHoney".to_owned(),
            product_version: None,
            include_unmapped: true,
        }
    }
}

/// Why an event was not exported.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OcsfSkip {
    /// The table has no entry for the dataset.
    DatasetNotMapped {
        /// `event.dataset`.
        dataset: String,
    },
    /// No OCSF class fits this event (`class_uid: null`, and no variant matched).
    NoClass {
        /// `event.dataset`.
        dataset: String,
        /// The table's note.
        note: Option<String>,
    },
}

/// Result of [`OcsfExporter::export`].
#[derive(Clone, Debug, PartialEq)]
pub enum OcsfExport {
    /// The OCSF event.
    Event(Map<String, Value>),
    /// Not exported, and why.
    Skipped(OcsfSkip),
}

impl OcsfExport {
    /// The OCSF event, if one was produced.
    pub fn into_event(self) -> Option<Map<String, Value>> {
        match self {
            OcsfExport::Event(m) => Some(m),
            OcsfExport::Skipped(_) => None,
        }
    }
}

/// An OCSF attribute path: `a.b`, `a.b[].c` or `a.b[]`.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Target {
    text: String,
    /// Segments up to (and including) the array key, or all segments.
    head: Vec<String>,
    /// `Some(rest)` when the path crosses an array of objects at the last `head` segment.
    array_tail: Option<Vec<String>>,
}

impl Target {
    fn parse(text: &str) -> Result<Self, &'static str> {
        if text.is_empty() || text.len() > 256 {
            return Err("path must be 1 to 256 bytes");
        }
        let mut head = Vec::new();
        let mut tail: Option<Vec<String>> = None;
        for seg in text.split('.') {
            let (name, is_array) = match seg.strip_suffix("[]") {
                Some(n) => (n, true),
                None => (seg, false),
            };
            if name.is_empty() || name.contains('[') || name.contains(']') {
                return Err("empty segment or misplaced `[]`");
            }
            match tail.as_mut() {
                Some(t) => {
                    if is_array {
                        return Err("at most one `[]` per path");
                    }
                    t.push(name.to_owned());
                }
                None => {
                    head.push(name.to_owned());
                    if is_array {
                        tail = Some(Vec::new());
                    }
                }
            }
        }
        Ok(Self {
            text: text.to_owned(),
            head,
            array_tail: tail,
        })
    }

    fn last(&self) -> &str {
        self.array_tail
            .as_ref()
            .and_then(|t| t.last())
            .or_else(|| self.head.last())
            .map_or("", String::as_str)
    }

    fn is(&self, name: &str) -> bool {
        self.array_tail.is_none() && self.head.len() == 1 && self.head[0] == name
    }
}

/// A parsed `activity` text.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct ActivityRule {
    field: Option<Vec<String>>,
    by_value: Vec<(String, u32, Option<String>)>,
    other: Option<(u32, Option<String>)>,
    constant: Option<(u32, Option<String>)>,
}

/// `"6 Traffic …"` → `(6, Some("Traffic"))`: a number, then the capitalised words after it.
fn number_and_name(text: &str) -> Option<(u32, Option<String>)> {
    let mut words = text.split_whitespace();
    let id: u32 = words.next()?.parse().ok()?;
    let name: Vec<&str> = words
        .map(|w| w.trim_end_matches('…'))
        .take_while(|w| w.chars().next().is_some_and(char::is_uppercase))
        .collect();
    Some((id, (!name.is_empty()).then(|| name.join(" "))))
}

fn is_dotted_path(s: &str) -> bool {
    !s.is_empty()
        && s.contains('.')
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'.')
}

impl ActivityRule {
    fn parse(text: &str) -> Self {
        let mut rule = ActivityRule::default();
        let body = match text.split_once(": ") {
            Some((field, rest)) if is_dotted_path(field.trim()) => {
                rule.field = Some(field.trim().split('.').map(str::to_owned).collect());
                rest
            }
            _ => text,
        };
        for entry in body.split([',', ';']) {
            let entry = entry.trim().trim_end_matches('…').trim();
            if entry.is_empty() {
                continue;
            }
            if let Some((value, result)) = entry.split_once("->") {
                if let Some((id, name)) = number_and_name(result.trim()) {
                    rule.by_value.push((value.trim().to_owned(), id, name));
                }
                continue;
            }
            if rule.field.is_some() {
                let words: Vec<&str> = entry.split_whitespace().collect();
                if let Some((last, before)) = words.split_last()
                    && !before.is_empty()
                    && let Ok(id) = last.parse::<u32>()
                {
                    let value = before.join(" ");
                    if value.eq_ignore_ascii_case("other") {
                        rule.other = Some((id, Some("Other".to_owned())));
                    } else {
                        rule.by_value.push((value, id, None));
                    }
                    continue;
                }
            }
            if rule.constant.is_none()
                && let Some(c) = number_and_name(entry)
            {
                rule.constant = Some(c);
            }
        }
        rule
    }

    fn resolve(&self, doc: &Value) -> (u32, Option<String>) {
        if let Some(field) = &self.field {
            let value = get_path(doc, field).and_then(Value::as_str);
            if let Some(v) = value
                && let Some((_, id, name)) = self
                    .by_value
                    .iter()
                    .find(|(k, _, _)| k.eq_ignore_ascii_case(v))
            {
                return (*id, name.clone());
            }
            if value.is_some()
                && let Some(o) = &self.other
            {
                return o.clone();
            }
        }
        self.constant.clone().unwrap_or((0, None))
    }
}

/// One compiled correspondence.
#[derive(Clone, Debug)]
struct FieldMap {
    source: String,
    source_path: Vec<String>,
    target: Target,
}

/// A class with its merged correspondences.
#[derive(Clone, Debug)]
struct CompiledClass {
    class_uid: Option<u32>,
    class_name: Option<String>,
    category_uid: Option<u32>,
    activity: ActivityRule,
    fields: Vec<FieldMap>,
}

#[derive(Clone, Debug)]
struct CompiledDataset {
    note: Option<String>,
    base: CompiledClass,
    variants: Vec<(Vec<String>, Value, CompiledClass)>,
}

/// Merges correspondence layers: a later layer overrides an earlier one for the same source;
/// the result keeps layer order (earlier layers are applied first).
fn merge_layers(
    scope: &str,
    layers: &[&BTreeMap<String, String>],
) -> Result<Vec<FieldMap>, OcsfError> {
    let mut chosen: BTreeMap<&str, (usize, &str)> = BTreeMap::new();
    for (i, layer) in layers.iter().enumerate() {
        for (source, target) in layer.iter() {
            chosen.insert(source.as_str(), (i, target.as_str()));
        }
    }
    let mut ordered: Vec<(usize, &str, &str)> = chosen
        .into_iter()
        .map(|(source, (layer, target))| (layer, source, target))
        .collect();
    ordered.sort();
    ordered
        .into_iter()
        .map(|(_, source, target)| {
            let bad = |reason| OcsfError::BadPath {
                scope: scope.to_owned(),
                source_path: source.to_owned(),
                target: target.to_owned(),
                reason,
            };
            if source.is_empty() || source.split('.').any(str::is_empty) {
                return Err(bad("empty RSHoney path segment"));
            }
            Ok(FieldMap {
                source: source.to_owned(),
                source_path: source.split('.').map(str::to_owned).collect(),
                target: Target::parse(target).map_err(bad)?,
            })
        })
        .collect()
}

/// Turns events into OCSF objects according to an [`OcsfMapping`].
#[derive(Clone, Debug)]
pub struct OcsfExporter {
    version: String,
    severity: BTreeMap<String, u32>,
    datasets: BTreeMap<String, CompiledDataset>,
    options: OcsfOptions,
}

impl OcsfExporter {
    /// Compiles `mapping`. Fails on a malformed field path.
    pub fn new(mapping: &OcsfMapping, options: OcsfOptions) -> Result<Self, OcsfError> {
        let mut datasets = BTreeMap::new();
        for (name, ds) in &mapping.datasets {
            let base_activity = ds.activity.as_deref().map(ActivityRule::parse);
            let base = CompiledClass {
                class_uid: ds.class_uid,
                class_name: ds.class_name.clone(),
                category_uid: ds.category_uid,
                activity: base_activity.clone().unwrap_or_default(),
                fields: merge_layers(name, &[&mapping.common.fields, &ds.fields])?,
            };
            let mut variants = Vec::new();
            for (i, v) in ds.variants.iter().enumerate() {
                let scope = format!("{name}.variants[{i}]");
                if v.when.field.is_empty() || v.when.field.split('.').any(str::is_empty) {
                    return Err(OcsfError::BadPath {
                        scope,
                        source_path: v.when.field.clone(),
                        target: String::new(),
                        reason: "empty segment in `when.field`",
                    });
                }
                let class = CompiledClass {
                    class_uid: v.class_uid.or(ds.class_uid),
                    class_name: v.class_name.clone().or_else(|| ds.class_name.clone()),
                    category_uid: v.category_uid.or(ds.category_uid),
                    activity: v
                        .activity
                        .as_deref()
                        .map(ActivityRule::parse)
                        .or_else(|| base_activity.clone())
                        .unwrap_or_default(),
                    fields: merge_layers(&scope, &[&mapping.common.fields, &ds.fields, &v.fields])?,
                };
                variants.push((
                    v.when.field.split('.').map(str::to_owned).collect(),
                    v.when.equals.clone(),
                    class,
                ));
            }
            datasets.insert(
                name.clone(),
                CompiledDataset {
                    note: ds.note.clone(),
                    base,
                    variants,
                },
            );
        }
        Ok(Self {
            version: mapping.ocsf_version.clone(),
            severity: mapping
                .severity_id
                .iter()
                .map(|(k, v)| (k.to_ascii_lowercase(), *v))
                .collect(),
            datasets,
            options,
        })
    }

    /// An exporter over the bundled table ([`OcsfMapping::bundled`]).
    pub fn bundled(options: OcsfOptions) -> Result<Self, OcsfError> {
        Self::new(OcsfMapping::bundled()?, options)
    }

    /// The OCSF version of the table.
    pub fn ocsf_version(&self) -> &str {
        &self.version
    }

    /// Exports one event.
    pub fn export(&self, event: &Event) -> OcsfExport {
        let dataset = event.dataset().as_str();
        let Some(ds) = self.datasets.get(dataset) else {
            return OcsfExport::Skipped(OcsfSkip::DatasetNotMapped {
                dataset: dataset.to_owned(),
            });
        };
        let mut doc = event.redacted().to_json_value();
        // The secret never leaves, not even sealed: only `secret_hash` does.
        let _ = take(&mut doc, &["rshoney", "credential", "secret"]);

        let class = ds
            .variants
            .iter()
            .find(|(field, equals, _)| {
                get_path(&doc, field).is_some_and(|v| values_match(v, equals))
            })
            .map_or(&ds.base, |(_, _, c)| c);
        let Some(class_uid) = class.class_uid else {
            return OcsfExport::Skipped(OcsfSkip::NoClass {
                dataset: dataset.to_owned(),
                note: ds.note.clone(),
            });
        };
        let (mut activity_id, mut activity_name) = class.activity.resolve(&doc);
        let mut severity_id = self.severity.get("informational").copied().unwrap_or(0);

        let mut out = Map::new();
        let mut leftovers: Vec<(String, Value)> = Vec::new();
        for fm in &class.fields {
            let segs: Vec<&str> = fm.source_path.iter().map(String::as_str).collect();
            let Some(taken) = take(&mut doc, &segs) else {
                continue;
            };
            if fm.target.is("activity_id") {
                // The activity rule already read the value; a number overrides it.
                if let Taken::One(v) = &taken
                    && let Some(n) = v.as_u64().and_then(|n| u32::try_from(n).ok())
                {
                    activity_id = n;
                    activity_name = None;
                }
                continue;
            }
            if fm.target.is("severity_id") {
                match &taken {
                    Taken::One(Value::String(s)) => {
                        match self.severity.get(&s.to_ascii_lowercase()) {
                            Some(id) => severity_id = *id,
                            None => leftovers.push((fm.source.clone(), taken.into_value())),
                        }
                    }
                    _ => leftovers.push((fm.source.clone(), taken.into_value())),
                }
                continue;
            }
            let taken = taken.map(|v| convert(&fm.source, &fm.target, v));
            place(&mut out, &fm.target, taken);
        }

        out.insert("class_uid".into(), Value::from(class_uid));
        if let Some(n) = &class.class_name {
            out.insert("class_name".into(), Value::from(n.clone()));
        }
        if let Some(c) = class.category_uid {
            out.insert("category_uid".into(), Value::from(c));
        }
        out.insert("activity_id".into(), Value::from(activity_id));
        if let Some(n) = &activity_name {
            out.insert("activity_name".into(), Value::from(n.clone()));
        }
        if let Some(t) = u64::from(class_uid)
            .checked_mul(100)
            .and_then(|t| t.checked_add(u64::from(activity_id)))
        {
            out.insert("type_uid".into(), Value::from(t));
        }
        if let (Some(c), Some(a)) = (&class.class_name, &activity_name) {
            out.insert("type_name".into(), Value::from(format!("{c}: {a}")));
        }
        out.insert("severity_id".into(), Value::from(severity_id));
        let mut product = Map::new();
        product.insert(
            "name".into(),
            Value::from(self.options.product_name.clone()),
        );
        product.insert(
            "vendor_name".into(),
            Value::from(self.options.vendor_name.clone()),
        );
        if let Some(v) = &self.options.product_version {
            product.insert("version".into(), Value::from(v.clone()));
        }
        if let Some(metadata) = object_at(&mut out, &["metadata"]) {
            metadata.insert("version".into(), Value::from(self.version.clone()));
            metadata.insert("product".into(), Value::Object(product));
        }

        if self.options.include_unmapped {
            let mut unmapped = Map::new();
            flatten(&doc, &mut String::new(), 0, &mut unmapped);
            for (k, v) in leftovers {
                unmapped.insert(k, v);
            }
            if !unmapped.is_empty()
                && let Some(slot) = object_at(&mut out, &["unmapped"])
            {
                slot.extend(unmapped);
            }
        }
        OcsfExport::Event(out)
    }

    /// Exports one event as a JSON value; `None` when it is not exported.
    pub fn export_value(&self, event: &Event) -> Option<Value> {
        self.export(event).into_event().map(Value::Object)
    }
}

/// Values taken from the event: one value, or one per element of an array of objects.
enum Taken {
    One(Value),
    Many(Vec<(usize, Value)>),
}

impl Taken {
    fn map(self, f: impl Fn(Value) -> Value) -> Taken {
        match self {
            Taken::One(v) => Taken::One(f(v)),
            Taken::Many(vs) => Taken::Many(vs.into_iter().map(|(i, v)| (i, f(v))).collect()),
        }
    }

    fn into_value(self) -> Value {
        match self {
            Taken::One(v) => v,
            Taken::Many(vs) => Value::Array(vs.into_iter().map(|(_, v)| v).collect()),
        }
    }
}

fn values_match(actual: &Value, expected: &Value) -> bool {
    match (actual, expected) {
        (Value::String(a), Value::String(e)) => a.eq_ignore_ascii_case(e),
        (a, e) => a == e,
    }
}

fn get_path<'v, S: AsRef<str>>(doc: &'v Value, path: &[S]) -> Option<&'v Value> {
    let mut node = doc;
    for seg in path {
        node = node.as_object()?.get(seg.as_ref())?;
    }
    Some(node)
}

/// Removes the value at `path` from `node`. A path through an array of objects collects one
/// value per element, keeping the element index.
fn take(node: &mut Value, path: &[&str]) -> Option<Taken> {
    let (first, rest) = path.split_first()?;
    let obj = node.as_object_mut()?;
    if rest.is_empty() {
        return obj.remove(*first).map(Taken::One);
    }
    let child = obj.get_mut(*first)?;
    match child {
        Value::Object(_) => take(child, rest),
        Value::Array(items) => {
            let mut out = Vec::new();
            for (i, item) in items.iter_mut().enumerate() {
                match take(item, rest) {
                    Some(Taken::One(v)) => out.push((i, v)),
                    Some(Taken::Many(vs)) => out.extend(vs.into_iter().map(|(_, v)| (i, v))),
                    None => {}
                }
            }
            (!out.is_empty()).then_some(Taken::Many(out))
        }
        _ => None,
    }
}

/// Unit conversions OCSF expects.
fn convert(source: &str, target: &Target, value: Value) -> Value {
    if source == "event.duration"
        && let Some(ns) = value.as_u64()
    {
        return Value::from(ns / 1_000_000);
    }
    let last = target.last();
    if (last == "time" || last.ends_with("_time"))
        && let Some(t) = value.as_str().and_then(|s| Timestamp::parse(s).ok())
    {
        return Value::from(t.unix_millis());
    }
    value
}

/// The object at `path` under `root`, created (or replacing a non-object) as needed.
fn object_at<'m>(
    root: &'m mut Map<String, Value>,
    path: &[&str],
) -> Option<&'m mut Map<String, Value>> {
    let Some((first, rest)) = path.split_first() else {
        return Some(root);
    };
    let slot = root
        .entry((*first).to_owned())
        .or_insert_with(|| Value::Object(Map::new()));
    if !slot.is_object() {
        *slot = Value::Object(Map::new());
    }
    object_at(slot.as_object_mut()?, rest)
}

/// Writes `value` at `path` under `root` (the last segment is the key).
fn set_at(root: &mut Map<String, Value>, path: &[String], value: Value) {
    let Some((last, parents)) = path.split_last() else {
        return;
    };
    let parents: Vec<&str> = parents.iter().map(String::as_str).collect();
    if let Some(obj) = object_at(root, &parents) {
        obj.insert(last.clone(), value);
    }
}

/// Places taken values at an OCSF target.
fn place(out: &mut Map<String, Value>, target: &Target, taken: Taken) {
    let Some(tail) = &target.array_tail else {
        set_at(out, &target.head, taken.into_value());
        return;
    };
    let Some((key, parents)) = target.head.split_last() else {
        return;
    };
    let parents: Vec<&str> = parents.iter().map(String::as_str).collect();
    let Some(parent) = object_at(out, &parents) else {
        return;
    };
    let slot = parent
        .entry(key.clone())
        .or_insert_with(|| Value::Array(Vec::new()));
    if !slot.is_array() {
        *slot = Value::Array(Vec::new());
    }
    let Value::Array(items) = slot else {
        return;
    };
    let element = |v: Value| -> Value {
        if tail.is_empty() {
            v
        } else {
            let mut m = Map::new();
            set_at(&mut m, tail, v);
            Value::Object(m)
        }
    };
    match taken {
        Taken::One(Value::Array(vs)) => items.extend(vs.into_iter().map(element)),
        Taken::One(v) => items.push(element(v)),
        Taken::Many(vs) if tail.is_empty() => items.extend(vs.into_iter().map(|(_, v)| v)),
        Taken::Many(vs) => {
            for (i, v) in vs {
                while items.len() <= i {
                    items.push(Value::Object(Map::new()));
                }
                if let Some(item) = items.get_mut(i) {
                    if !item.is_object() {
                        *item = Value::Object(Map::new());
                    }
                    if let Value::Object(m) = item {
                        set_at(m, tail, v);
                    }
                }
            }
        }
    }
}

/// Collects the leaves of `node` (scalars and arrays, kept whole) under dotted paths, skipping
/// empty objects. Objects deeper than [`MAX_FLATTEN_DEPTH`] are kept whole.
fn flatten(node: &Value, prefix: &mut String, depth: usize, out: &mut Map<String, Value>) {
    match node {
        Value::Object(map) if depth < MAX_FLATTEN_DEPTH => {
            for (k, v) in map {
                let len = prefix.len();
                if !prefix.is_empty() {
                    prefix.push('.');
                }
                prefix.push_str(k);
                flatten(v, prefix, depth + 1, out);
                prefix.truncate(len);
            }
        }
        Value::Object(map) if map.is_empty() => {}
        Value::Array(items) if items.is_empty() => {
            out.insert(prefix.clone(), Value::Array(Vec::new()));
        }
        other => {
            if !prefix.is_empty() {
                out.insert(prefix.clone(), other.clone());
            }
        }
    }
}
