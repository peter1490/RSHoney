//! MISP event JSON.
//!
//! The attribute type, category and `to_ids` flag of each indicator kind come from
//! [`MispDescriptor::attribute_map`], so they can be aligned with the receiving instance. The
//! defaults in [`MispDescriptor::new`] use common MISP attribute types but have not been checked
//! against a live instance; see the crate README.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::FormatError;
use crate::compiler::{CompiledFeed, FeedEntry};
use crate::indicator::IndicatorValue;

/// How one indicator kind is written as a MISP attribute.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MispAttributeSpec {
    /// Attribute `type`.
    #[serde(rename = "type")]
    pub attr_type: String,
    /// Attribute `category`.
    pub category: String,
    /// Attribute `to_ids`.
    pub to_ids: bool,
}

/// Event settings.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MispDescriptor {
    /// Namespace for deterministic event and attribute UUIDs.
    pub namespace: Uuid,
    /// Creator organisation name.
    pub org_name: String,
    /// Creator organisation UUID.
    pub org_uuid: Uuid,
    /// Event `info` (title). The feed name is appended.
    pub info_prefix: String,
    /// Event `distribution` level.
    pub distribution: u8,
    /// Event `threat_level_id`.
    pub threat_level_id: u8,
    /// Event `analysis` state.
    pub analysis: u8,
    /// Event-level tags (for example a TLP tag).
    #[serde(default)]
    pub event_tags: Vec<String>,
    /// Copy entry tags onto attributes.
    #[serde(default)]
    pub attribute_tags: bool,
    /// Kind key → attribute spec. Keys: `address`, `network`, `url`, `domain`, `md5`, `sha1`,
    /// `sha256`, `sha512`, `fingerprint:<method>`, and `fingerprint` as the fallback. Kinds with
    /// no mapping are skipped.
    pub attribute_map: BTreeMap<String, MispAttributeSpec>,
}

fn spec(t: &str, c: &str, ids: bool) -> MispAttributeSpec {
    MispAttributeSpec {
        attr_type: t.to_owned(),
        category: c.to_owned(),
        to_ids: ids,
    }
}

impl MispDescriptor {
    /// Defaults: distribution 0, threat level 2, analysis 2, and a generic attribute map.
    pub fn new(namespace: Uuid, org_name: &str, org_uuid: Uuid) -> Self {
        let mut m = BTreeMap::new();
        m.insert("address".into(), spec("ip-src", "Network activity", true));
        m.insert("network".into(), spec("ip-src", "Network activity", true));
        m.insert("url".into(), spec("url", "Network activity", true));
        m.insert("domain".into(), spec("domain", "Network activity", true));
        for h in ["md5", "sha1", "sha256", "sha512"] {
            m.insert(h.into(), spec(h, "Payload delivery", true));
        }
        m.insert(
            "fingerprint".into(),
            spec("text", "Network activity", false),
        );
        Self {
            namespace,
            org_name: org_name.to_owned(),
            org_uuid,
            info_prefix: "RSHoney feed".to_owned(),
            distribution: 0,
            threat_level_id: 2,
            analysis: 2,
            event_tags: Vec::new(),
            attribute_tags: false,
            attribute_map: m,
        }
    }

    fn spec_for(&self, v: &IndicatorValue) -> Option<&MispAttributeSpec> {
        match v {
            IndicatorValue::Address { .. } => self.attribute_map.get("address"),
            IndicatorValue::Network { .. } => self.attribute_map.get("network"),
            IndicatorValue::Url { .. } => self.attribute_map.get("url"),
            IndicatorValue::Domain { .. } => self.attribute_map.get("domain"),
            IndicatorValue::FileHash { algorithm, .. } => {
                self.attribute_map.get(algorithm.as_str())
            }
            IndicatorValue::ClientFingerprint { method, .. } => self
                .attribute_map
                .get(&format!("fingerprint:{method}"))
                .or_else(|| self.attribute_map.get("fingerprint")),
        }
    }
}

#[derive(Serialize)]
struct Tag<'a> {
    name: &'a str,
}

#[derive(Serialize)]
struct Org<'a> {
    name: &'a str,
    uuid: String,
}

#[derive(Serialize)]
struct Attribute<'a> {
    uuid: String,
    #[serde(rename = "type")]
    attr_type: &'a str,
    category: &'a str,
    value: String,
    to_ids: bool,
    comment: String,
    timestamp: String,
    first_seen: String,
    last_seen: String,
    #[serde(rename = "Tag", skip_serializing_if = "Vec::is_empty")]
    tags: Vec<Tag<'a>>,
}

#[derive(Serialize)]
struct Event<'a> {
    uuid: String,
    info: String,
    date: String,
    timestamp: String,
    threat_level_id: String,
    analysis: String,
    distribution: String,
    published: bool,
    #[serde(rename = "Orgc")]
    orgc: Org<'a>,
    #[serde(rename = "Tag", skip_serializing_if = "Vec::is_empty")]
    tags: Vec<Tag<'a>>,
    #[serde(rename = "Attribute")]
    attributes: Vec<Attribute<'a>>,
}

#[derive(Serialize)]
struct Root<'a> {
    #[serde(rename = "Event")]
    event: Event<'a>,
}

fn comment(e: &FeedEntry) -> String {
    let stage = e
        .max_stage
        .and_then(|s| serde_json::to_value(s).ok())
        .and_then(|v| v.as_str().map(str::to_owned))
        .unwrap_or_else(|| "none".to_owned());
    format!(
        "confidence={} class={} stage={} honey_credential={} sessions={} expires={}",
        e.confidence,
        e.source_class.as_str(),
        stage,
        e.honey_credential,
        e.sessions.join(","),
        e.expires.to_rfc3339()
    )
}

/// Renders a MISP event holding every mapped entry. Returns the bytes and the keys of entries
/// whose kind has no mapping.
pub fn render(
    feed: &CompiledFeed,
    d: &MispDescriptor,
) -> Result<(Vec<u8>, Vec<String>), FormatError> {
    if d.org_name.is_empty() {
        return Err(FormatError::Descriptor("org_name is required".into()));
    }
    for t in &d.event_tags {
        if t.is_empty() || t.chars().any(crate::escape::is_dangerous_char) {
            return Err(FormatError::Descriptor("invalid event tag".into()));
        }
    }
    let event_uuid = Uuid::new_v5(
        &d.namespace,
        format!("misp-event|{}", feed.feed_id).as_bytes(),
    );
    let mut skipped = Vec::new();
    let mut attributes = Vec::new();
    for e in &feed.entries {
        let Some(s) = d.spec_for(&e.indicator) else {
            skipped.push(e.key());
            continue;
        };
        let key = e.key();
        let value = match &e.indicator {
            IndicatorValue::ClientFingerprint { value, .. } if s.attr_type != "text" => {
                value.clone()
            }
            other => other.value_string(),
        };
        let tags = if d.attribute_tags {
            e.tags.iter().map(|t| Tag { name: t }).collect()
        } else {
            Vec::new()
        };
        attributes.push(Attribute {
            uuid: Uuid::new_v5(
                &d.namespace,
                format!("misp-attribute|{}|{key}", feed.feed_id).as_bytes(),
            )
            .hyphenated()
            .to_string(),
            attr_type: &s.attr_type,
            category: &s.category,
            value,
            to_ids: s.to_ids,
            comment: comment(e),
            timestamp: e.last_seen.unix_secs().to_string(),
            first_seen: e.first_seen.to_rfc3339(),
            last_seen: e.last_seen.to_rfc3339(),
            tags,
        });
    }
    let root = Root {
        event: Event {
            uuid: event_uuid.hyphenated().to_string(),
            info: format!(
                "{} {}",
                crate::escape::visible(&d.info_prefix, 256),
                crate::escape::visible(&feed.name, 256)
            ),
            date: feed.generated_at.date_string(),
            timestamp: feed.generated_at.unix_secs().to_string(),
            threat_level_id: d.threat_level_id.to_string(),
            analysis: d.analysis.to_string(),
            distribution: d.distribution.to_string(),
            published: false,
            orgc: Org {
                name: &d.org_name,
                uuid: d.org_uuid.hyphenated().to_string(),
            },
            tags: d.event_tags.iter().map(|t| Tag { name: t }).collect(),
            attributes,
        },
    };
    let bytes = serde_json::to_string(&root)
        .map(crate::escape::json_line_safe)
        .map_err(|e| FormatError::Descriptor(e.to_string()))?;
    Ok((bytes.into_bytes(), skipped))
}
