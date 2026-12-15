//! STIX 2.1 bundles: identity, indicator, observed-data with its cyber-observables, and
//! `based-on` relationships.
//!
//! * Identifiers are deterministic: SDO and SRO identifiers are UUIDv5 in the descriptor's
//!   namespace over the feed and the indicator key, so a re-published indicator keeps its id and
//!   carries a newer `modified`; SCO identifiers follow the STIX 2.1 rule (UUIDv5 in the STIX
//!   namespace over the canonical JSON of the identifier-contributing properties).
//! * Pattern string literals are escaped with [`crate::escape::stix_string`].
//! * Timestamps are UTC with millisecond precision.
//! * [`validate_bundle`] checks the structural rules this module implements; tests run every
//!   rendered bundle through it.
//!
//! Client fingerprints have no standard cyber-observable. They are expressed as
//! `x-rshoney-client-fingerprint` patterns and carry no observed-data.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use uuid::Uuid;

use super::FormatError;
use crate::compiler::{CompiledFeed, FeedEntry};
use crate::escape::stix_string;
use crate::indicator::{HashAlgorithm, IndicatorValue};
use crate::timestamp::Timestamp;

/// The namespace STIX 2.1 defines for deterministic cyber-observable identifiers.
pub const STIX_SCO_NAMESPACE: Uuid = Uuid::from_u128(0x00ab_edb4_aa42_466c_9c01_fed2_3315_a9b7);

/// Bundle settings.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StixDescriptor {
    /// Namespace for this producer's object identifiers. Keep it stable across releases.
    pub namespace: Uuid,
    /// Name of the producing identity.
    pub producer_name: String,
    /// `identity_class` of the producer (open vocabulary: `organization`, `system`…).
    #[serde(default = "default_identity_class")]
    pub identity_class: String,
    /// `created` of the producer identity (fixed so the identity object never changes).
    pub identity_created: Timestamp,
    /// `indicator_types` of every indicator (open vocabulary).
    #[serde(default = "default_indicator_types")]
    pub indicator_types: Vec<String>,
    /// Marking-definition identifiers applied to every object (for example a TLP marking).
    #[serde(default)]
    pub object_marking_refs: Vec<String>,
    /// Emit observed-data objects and their cyber-observables, related by `based-on`.
    #[serde(default = "default_true")]
    pub include_observed_data: bool,
    /// Add session references as external references.
    #[serde(default = "default_true")]
    pub include_session_refs: bool,
    /// `source_name` of the session external references.
    #[serde(default = "default_ref_source")]
    pub session_ref_source: String,
    /// Copy entry tags into `labels`.
    #[serde(default)]
    pub include_tags_as_labels: bool,
}

fn default_identity_class() -> String {
    "system".to_owned()
}
fn default_indicator_types() -> Vec<String> {
    vec!["malicious-activity".to_owned()]
}
fn default_true() -> bool {
    true
}
fn default_ref_source() -> String {
    "rshoney-session".to_owned()
}

impl StixDescriptor {
    /// A descriptor with defaults for everything but the namespace, the producer and its
    /// creation time.
    pub fn new(namespace: Uuid, producer_name: &str, identity_created: Timestamp) -> Self {
        Self {
            namespace,
            producer_name: producer_name.to_owned(),
            identity_class: default_identity_class(),
            identity_created,
            indicator_types: default_indicator_types(),
            object_marking_refs: Vec::new(),
            include_observed_data: true,
            include_session_refs: true,
            session_ref_source: default_ref_source(),
            include_tags_as_labels: false,
        }
    }
}

#[derive(Serialize)]
struct ExternalReference<'a> {
    source_name: &'a str,
    external_id: &'a str,
}

/// Serialisable STIX objects. Field order is fixed so output is byte-stable.
#[derive(Serialize)]
#[serde(untagged)]
enum Object<'a> {
    Identity {
        #[serde(rename = "type")]
        kind: &'static str,
        spec_version: &'static str,
        id: String,
        created: String,
        modified: String,
        name: &'a str,
        identity_class: &'a str,
    },
    Indicator {
        #[serde(rename = "type")]
        kind: &'static str,
        spec_version: &'static str,
        id: String,
        created_by_ref: &'a str,
        created: String,
        modified: String,
        name: String,
        indicator_types: &'a [String],
        pattern: String,
        pattern_type: &'static str,
        pattern_version: &'static str,
        valid_from: String,
        valid_until: String,
        confidence: u8,
        #[serde(skip_serializing_if = "Vec::is_empty")]
        labels: Vec<&'a str>,
        #[serde(skip_serializing_if = "Vec::is_empty")]
        external_references: Vec<ExternalReference<'a>>,
        #[serde(skip_serializing_if = "<[String]>::is_empty")]
        object_marking_refs: &'a [String],
    },
    ObservedData {
        #[serde(rename = "type")]
        kind: &'static str,
        spec_version: &'static str,
        id: String,
        created_by_ref: &'a str,
        created: String,
        modified: String,
        first_observed: String,
        last_observed: String,
        number_observed: u64,
        object_refs: Vec<String>,
        #[serde(skip_serializing_if = "<[String]>::is_empty")]
        object_marking_refs: &'a [String],
    },
    Relationship {
        #[serde(rename = "type")]
        kind: &'static str,
        spec_version: &'static str,
        id: String,
        created_by_ref: &'a str,
        created: String,
        modified: String,
        relationship_type: &'static str,
        source_ref: String,
        target_ref: String,
        #[serde(skip_serializing_if = "<[String]>::is_empty")]
        object_marking_refs: &'a [String],
    },
    ValueSco {
        #[serde(rename = "type")]
        kind: &'static str,
        spec_version: &'static str,
        id: String,
        value: String,
    },
    FileSco {
        #[serde(rename = "type")]
        kind: &'static str,
        spec_version: &'static str,
        id: String,
        hashes: BTreeMap<&'static str, String>,
    },
}

#[derive(Serialize)]
struct Bundle<'a> {
    #[serde(rename = "type")]
    kind: &'static str,
    id: String,
    objects: Vec<Object<'a>>,
}

fn sdo_id(kind: &str, ns: &Uuid, name: &str) -> String {
    format!("{kind}--{}", Uuid::new_v5(ns, name.as_bytes()))
}

/// The STIX hash name of an algorithm.
pub fn stix_hash_name(a: HashAlgorithm) -> &'static str {
    match a {
        HashAlgorithm::Md5 => "MD5",
        HashAlgorithm::Sha1 => "SHA-1",
        HashAlgorithm::Sha256 => "SHA-256",
        HashAlgorithm::Sha512 => "SHA-512",
    }
}

/// The pattern for one indicator value.
pub fn pattern_for(v: &IndicatorValue) -> String {
    match v {
        IndicatorValue::Address { value } => {
            let t = if value.is_ipv4() {
                "ipv4-addr"
            } else {
                "ipv6-addr"
            };
            format!("[{t}:value = {}]", stix_string(&value.to_string()))
        }
        IndicatorValue::Network { value } => {
            let t = match value.net() {
                ipnet::IpNet::V4(_) => "ipv4-addr",
                ipnet::IpNet::V6(_) => "ipv6-addr",
            };
            format!("[{t}:value ISSUBSET {}]", stix_string(&value.to_string()))
        }
        IndicatorValue::Url { value } => format!("[url:value = {}]", stix_string(value)),
        IndicatorValue::Domain { value } => {
            format!("[domain-name:value = {}]", stix_string(value))
        }
        IndicatorValue::FileHash { algorithm, value } => format!(
            "[file:hashes.{} = {}]",
            stix_string(stix_hash_name(*algorithm)),
            stix_string(value)
        ),
        IndicatorValue::ClientFingerprint { method, value } => format!(
            "[x-rshoney-client-fingerprint:method = {} AND x-rshoney-client-fingerprint:value = {}]",
            stix_string(method),
            stix_string(value)
        ),
    }
}

/// The cyber-observable for a value (type, id, and the object), if one exists.
fn sco_for(v: &IndicatorValue) -> Option<(String, Object<'static>)> {
    let value_sco = |kind: &'static str, value: String| {
        let canonical =
            serde_json::to_string(&serde_json::json!({ "value": value })).unwrap_or_default();
        let id = format!(
            "{kind}--{}",
            Uuid::new_v5(&STIX_SCO_NAMESPACE, canonical.as_bytes())
        );
        (
            id.clone(),
            Object::ValueSco {
                kind,
                spec_version: "2.1",
                id,
                value,
            },
        )
    };
    match v {
        IndicatorValue::Address { value } => Some(value_sco(
            if value.is_ipv4() {
                "ipv4-addr"
            } else {
                "ipv6-addr"
            },
            value.to_string(),
        )),
        IndicatorValue::Network { value } => Some(value_sco(
            match value.net() {
                ipnet::IpNet::V4(_) => "ipv4-addr",
                ipnet::IpNet::V6(_) => "ipv6-addr",
            },
            value.to_string(),
        )),
        IndicatorValue::Url { value } => Some(value_sco("url", value.clone())),
        IndicatorValue::Domain { value } => Some(value_sco("domain-name", value.clone())),
        IndicatorValue::FileHash { algorithm, value } => {
            let name = stix_hash_name(*algorithm);
            let mut hashes = BTreeMap::new();
            hashes.insert(name, value.clone());
            let canonical =
                serde_json::to_string(&serde_json::json!({ "hashes": { name: value } }))
                    .unwrap_or_default();
            let id = format!(
                "file--{}",
                Uuid::new_v5(&STIX_SCO_NAMESPACE, canonical.as_bytes())
            );
            Some((
                id.clone(),
                Object::FileSco {
                    kind: "file",
                    spec_version: "2.1",
                    id,
                    hashes,
                },
            ))
        }
        IndicatorValue::ClientFingerprint { .. } => None,
    }
}

fn indicator_name(e: &FeedEntry) -> String {
    let v = &e.indicator;
    let what = match v {
        IndicatorValue::Address { .. } => "Address",
        IndicatorValue::Network { .. } => "Network",
        IndicatorValue::Url { .. } => "URL",
        IndicatorValue::Domain { .. } => "Domain",
        IndicatorValue::FileHash { .. } => "File hash",
        IndicatorValue::ClientFingerprint { .. } => "Client fingerprint",
    };
    crate::escape::visible(&format!("{what} {}", v.value_string()), 512)
}

/// Renders a STIX 2.1 bundle for the feed.
pub fn render(feed: &CompiledFeed, d: &StixDescriptor) -> Result<Vec<u8>, FormatError> {
    for m in &d.object_marking_refs {
        if !valid_stix_id(m, Some("marking-definition")) {
            return Err(FormatError::Descriptor(format!(
                "invalid marking reference: {}",
                crate::escape::visible(m, 80)
            )));
        }
    }
    if d.producer_name.is_empty() || d.indicator_types.is_empty() {
        return Err(FormatError::Descriptor(
            "producer_name and indicator_types are required".into(),
        ));
    }
    let ns = d.namespace;
    let identity_id = sdo_id("identity", &ns, &format!("identity|{}", d.producer_name));
    let ic = d.identity_created.to_rfc3339();
    let mut objects = vec![Object::Identity {
        kind: "identity",
        spec_version: "2.1",
        id: identity_id.clone(),
        created: ic.clone(),
        modified: ic,
        name: &d.producer_name,
        identity_class: &d.identity_class,
    }];
    let mut scos: BTreeMap<String, Object<'static>> = BTreeMap::new();
    for e in &feed.entries {
        let key = e.key();
        let created = e.first_seen;
        let modified = e.last_seen.max(created);
        let ind_id = sdo_id(
            "indicator",
            &ns,
            &format!("indicator|{}|{key}", feed.feed_id),
        );
        let external_references = if d.include_session_refs {
            e.sessions
                .iter()
                .map(|s| ExternalReference {
                    source_name: &d.session_ref_source,
                    external_id: s,
                })
                .collect()
        } else {
            Vec::new()
        };
        let labels = if d.include_tags_as_labels {
            e.tags.iter().map(String::as_str).collect()
        } else {
            Vec::new()
        };
        objects.push(Object::Indicator {
            kind: "indicator",
            spec_version: "2.1",
            id: ind_id.clone(),
            created_by_ref: &identity_id,
            created: created.to_rfc3339(),
            modified: modified.to_rfc3339(),
            name: indicator_name(e),
            indicator_types: &d.indicator_types,
            pattern: pattern_for(&e.indicator),
            pattern_type: "stix",
            pattern_version: "2.1",
            valid_from: e.first_seen.to_rfc3339(),
            valid_until: e.expires.to_rfc3339(),
            confidence: e.confidence.min(100),
            labels,
            external_references,
            object_marking_refs: &d.object_marking_refs,
        });
        if d.include_observed_data
            && let Some((sco_id, sco)) = sco_for(&e.indicator)
        {
            let od_id = sdo_id(
                "observed-data",
                &ns,
                &format!("observed-data|{}|{key}", feed.feed_id),
            );
            let n = u64::try_from(e.session_count.max(1))
                .unwrap_or(1)
                .min(999_999_999);
            objects.push(Object::ObservedData {
                kind: "observed-data",
                spec_version: "2.1",
                id: od_id.clone(),
                created_by_ref: &identity_id,
                created: created.to_rfc3339(),
                modified: modified.to_rfc3339(),
                first_observed: e.first_seen.to_rfc3339(),
                last_observed: e.last_seen.to_rfc3339(),
                number_observed: n,
                object_refs: vec![sco_id.clone()],
                object_marking_refs: &d.object_marking_refs,
            });
            let rel_id = sdo_id(
                "relationship",
                &ns,
                &format!("relationship|based-on|{ind_id}|{od_id}"),
            );
            objects.push(Object::Relationship {
                kind: "relationship",
                spec_version: "2.1",
                id: rel_id,
                created_by_ref: &identity_id,
                created: created.to_rfc3339(),
                modified: modified.to_rfc3339(),
                relationship_type: "based-on",
                source_ref: ind_id,
                target_ref: od_id,
                object_marking_refs: &d.object_marking_refs,
            });
            scos.entry(sco_id).or_insert(sco);
        }
    }
    objects.extend(scos.into_values());
    let content = serde_json::to_vec(&objects).unwrap_or_default();
    let digest = hex::encode(Sha256::digest(&content));
    let bundle = Bundle {
        kind: "bundle",
        id: sdo_id(
            "bundle",
            &ns,
            &format!(
                "bundle|{}|{}|{digest}",
                feed.feed_id,
                feed.generated_at.to_rfc3339()
            ),
        ),
        objects,
    };
    serde_json::to_vec(&bundle)
        .map(|v| {
            crate::escape::json_line_safe(String::from_utf8(v).unwrap_or_default()).into_bytes()
        })
        .map_err(|e| FormatError::Descriptor(e.to_string()))
}

/// Whether `id` is `type--uuid` (optionally of the expected type).
pub fn valid_stix_id(id: &str, expected_type: Option<&str>) -> bool {
    let Some((t, u)) = id.split_once("--") else {
        return false;
    };
    if t.len() < 3
        || t.len() > 250
        || !t
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    {
        return false;
    }
    if expected_type.is_some_and(|e| e != t) {
        return false;
    }
    u.len() == 36 && Uuid::parse_str(u).is_ok_and(|x| x.hyphenated().to_string() == u)
}

fn is_stix_timestamp(s: &str) -> bool {
    // YYYY-MM-DDTHH:MM:SS[.s+]Z, UTC.
    s.len() >= 20
        && s.ends_with('Z')
        && s.get(10..11) == Some("T")
        && Timestamp::parse_rfc3339(s).is_ok()
}

/// A structural violation found by [`validate_bundle`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StixViolation {
    /// Object identifier (or `bundle`).
    pub object: String,
    /// What is wrong.
    pub problem: String,
}

/// Checks the STIX 2.1 rules this crate relies on: bundle shape; `type--UUID` identifiers whose
/// prefix matches `type`; `spec_version` `2.1`; required properties per object type; UTC
/// timestamps with `modified >= created`; `valid_until > valid_from`; confidence 0–100;
/// relationship and object references resolve inside the bundle; patterns are bracketed with
/// balanced, correctly escaped string literals; no duplicate identifiers.
pub fn validate_bundle(json: &[u8]) -> Vec<StixViolation> {
    let mut v = Vec::new();
    let mut bad = |object: &str, problem: &str| {
        v.push(StixViolation {
            object: object.to_owned(),
            problem: problem.to_owned(),
        })
    };
    let Ok(doc) = serde_json::from_slice::<Value>(json) else {
        bad("bundle", "not JSON");
        return v;
    };
    if doc.get("type").and_then(Value::as_str) != Some("bundle") {
        bad("bundle", "type is not bundle");
    }
    if !doc
        .get("id")
        .and_then(Value::as_str)
        .is_some_and(|id| valid_stix_id(id, Some("bundle")))
    {
        bad("bundle", "invalid bundle id");
    }
    let Some(objects) = doc.get("objects").and_then(Value::as_array) else {
        bad("bundle", "objects missing");
        return v;
    };
    let mut ids = BTreeSet::new();
    for o in objects {
        if let Some(id) = o.get("id").and_then(Value::as_str)
            && !ids.insert(id.to_owned())
        {
            bad(id, "duplicate id");
        }
    }
    for o in objects {
        let id = o
            .get("id")
            .and_then(Value::as_str)
            .unwrap_or("?")
            .to_owned();
        let t = o.get("type").and_then(Value::as_str).unwrap_or("");
        if !valid_stix_id(&id, Some(t)) {
            bad(&id, "id does not match type--UUID");
        }
        if o.get("spec_version").and_then(Value::as_str) != Some("2.1") {
            bad(&id, "spec_version is not 2.1");
        }
        let s = |k: &str| o.get(k).and_then(Value::as_str);
        let is_sdo = matches!(
            t,
            "identity" | "indicator" | "observed-data" | "relationship"
        );
        if is_sdo {
            match (s("created"), s("modified")) {
                (Some(c), Some(m)) if is_stix_timestamp(c) && is_stix_timestamp(m) => {
                    if Timestamp::parse_rfc3339(m).ok() < Timestamp::parse_rfc3339(c).ok() {
                        bad(&id, "modified before created");
                    }
                }
                _ => bad(&id, "created/modified missing or not UTC timestamps"),
            }
            if let Some(r) = s("created_by_ref")
                && !ids.contains(r)
            {
                bad(&id, "created_by_ref does not resolve");
            }
        }
        match t {
            "identity" => {
                if s("name").is_none_or(str::is_empty) {
                    bad(&id, "identity without name");
                }
            }
            "indicator" => {
                for k in ["pattern", "pattern_type", "valid_from"] {
                    if s(k).is_none() {
                        bad(&id, &format!("indicator without {k}"));
                    }
                }
                if s("pattern_type") != Some("stix") {
                    bad(&id, "pattern_type is not stix");
                }
                if let (Some(f), Some(u)) = (s("valid_from"), s("valid_until")) {
                    if !is_stix_timestamp(f) || !is_stix_timestamp(u) {
                        bad(&id, "valid_from/valid_until not UTC timestamps");
                    } else if Timestamp::parse_rfc3339(u).ok() <= Timestamp::parse_rfc3339(f).ok() {
                        bad(&id, "valid_until not after valid_from");
                    }
                }
                if let Some(c) = o.get("confidence")
                    && !c.as_u64().is_some_and(|c| c <= 100)
                {
                    bad(&id, "confidence out of range");
                }
                if !s("pattern").is_some_and(pattern_well_formed) {
                    bad(&id, "malformed pattern");
                }
            }
            "observed-data" => {
                match (s("first_observed"), s("last_observed")) {
                    (Some(f), Some(l)) if is_stix_timestamp(f) && is_stix_timestamp(l) => {
                        if Timestamp::parse_rfc3339(l).ok() < Timestamp::parse_rfc3339(f).ok() {
                            bad(&id, "last_observed before first_observed");
                        }
                    }
                    _ => bad(&id, "first_observed/last_observed missing"),
                }
                if !o
                    .get("number_observed")
                    .and_then(Value::as_u64)
                    .is_some_and(|n| (1..=999_999_999).contains(&n))
                {
                    bad(&id, "number_observed out of range");
                }
                match o.get("object_refs").and_then(Value::as_array) {
                    Some(refs) if !refs.is_empty() => {
                        for r in refs {
                            if !r.as_str().is_some_and(|r| ids.contains(r)) {
                                bad(&id, "object_refs does not resolve");
                            }
                        }
                    }
                    _ => bad(&id, "observed-data without object_refs"),
                }
            }
            "relationship" => {
                if s("relationship_type").is_none() {
                    bad(&id, "relationship without relationship_type");
                }
                for k in ["source_ref", "target_ref"] {
                    if !s(k).is_some_and(|r| ids.contains(r)) {
                        bad(&id, &format!("{k} does not resolve"));
                    }
                }
            }
            "ipv4-addr" | "ipv6-addr" | "url" | "domain-name" => {
                if s("value").is_none_or(str::is_empty) {
                    bad(&id, "observable without value");
                }
            }
            "file" => {
                if !o
                    .get("hashes")
                    .and_then(Value::as_object)
                    .is_some_and(|h| !h.is_empty())
                {
                    bad(&id, "file without hashes");
                }
            }
            _ => bad(&id, "unexpected object type"),
        }
        if let Some(refs) = o.get("object_marking_refs") {
            let ok = refs.as_array().is_some_and(|a| {
                a.iter().all(|r| {
                    r.as_str()
                        .is_some_and(|r| valid_stix_id(r, Some("marking-definition")))
                })
            });
            if !ok {
                bad(&id, "invalid object_marking_refs");
            }
        }
    }
    v
}

/// Checks a pattern produced by this module: one bracketed observation expression, string
/// literals closed, only `\'` and `\\` escapes inside literals, nothing outside literals but
/// object paths, operators and whitespace.
pub fn pattern_well_formed(p: &str) -> bool {
    let Some(inner) = p.strip_prefix('[').and_then(|r| r.strip_suffix(']')) else {
        return false;
    };
    let mut in_str = false;
    let mut chars = inner.chars();
    while let Some(c) = chars.next() {
        if in_str {
            match c {
                '\\' => match chars.next() {
                    Some('\'' | '\\') => {}
                    _ => return false,
                },
                '\'' => in_str = false,
                _ => {}
            }
        } else {
            match c {
                '\'' => in_str = true,
                '[' | ']' => return false,
                c if c.is_ascii_alphanumeric() || " :=.-_".contains(c) => {}
                _ => return false,
            }
        }
    }
    !in_str
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sco_namespace_constant() {
        assert_eq!(
            STIX_SCO_NAMESPACE.hyphenated().to_string(),
            "00abedb4-aa42-466c-9c01-fed23315a9b7"
        );
    }

    #[test]
    fn patterns_escape_quotes() {
        let p = pattern_for(&IndicatorValue::Url {
            value: "http://x.example-host.net/a'b\\c".into(),
        });
        assert_eq!(p, "[url:value = 'http://x.example-host.net/a\\'b\\\\c']");
        assert!(pattern_well_formed(&p));
        assert!(!pattern_well_formed("[url:value = 'a' OR 1=1 ']"));
        assert!(!pattern_well_formed("[url:value = 'a\\n']"));
        let h = pattern_for(&IndicatorValue::FileHash {
            algorithm: HashAlgorithm::Sha256,
            value: "ab".repeat(32),
        });
        assert!(h.starts_with("[file:hashes.'SHA-256' = '"));
        assert!(pattern_well_formed(&h));
    }

    #[test]
    fn ids() {
        assert!(valid_stix_id(
            "indicator--8e2e2d2b-17d4-4cbf-938f-98ee46b3cd3f",
            Some("indicator")
        ));
        assert!(!valid_stix_id(
            "indicator--8E2E2D2B-17D4-4CBF-938F-98EE46B3CD3F",
            None
        ));
        assert!(!valid_stix_id("indicator-8e2e2d2b", None));
        assert!(!valid_stix_id(
            "indicator--8e2e2d2b-17d4-4cbf-938f-98ee46b3cd3f",
            Some("malware")
        ));
    }
}
