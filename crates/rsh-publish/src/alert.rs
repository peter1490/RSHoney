//! The alert envelope: what the alerting stage hands to delivery.
//!
//! Events inside an envelope are `serde_json::Value` documents in the docs/06 §2 shape (Elastic
//! Common Schema names plus the `rshoney.*` namespace). Everything in them is attacker-influenced
//! and passes the opsec filter before it leaves.

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::indicator::IndicatorValue;
use crate::sink::{DeliveryItem, ItemKind};
use crate::timestamp::Timestamp;

/// Alert severity (docs/05 §6).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    /// Commodity scanning, known research scanners.
    Informational,
    /// Known exploits against products we do not run; generic brute force.
    Low,
    /// Known exploits against products we run; credential attacks with real user names.
    Medium,
    /// Targeted activity, code execution followed by manual activity, new malware family.
    High,
    /// Internal decoy touched, honeytoken used in production, confirmed novel exploit.
    Critical,
}

impl Severity {
    /// Lower-case name.
    pub fn as_str(self) -> &'static str {
        match self {
            Severity::Informational => "informational",
            Severity::Low => "low",
            Severity::Medium => "medium",
            Severity::High => "high",
            Severity::Critical => "critical",
        }
    }
}

/// An alert ready for delivery.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AlertEnvelope {
    /// Stable alert identifier; also the item's idempotency identifier.
    pub alert_id: String,
    /// Identifier of the rule that raised it.
    pub rule_id: String,
    /// Severity.
    pub severity: Severity,
    /// Short title (may quote attacker material).
    pub title: String,
    /// Longer summary.
    #[serde(default)]
    pub summary: Option<String>,
    /// When the alert was raised.
    pub created: Timestamp,
    /// Link back to the console.
    #[serde(default)]
    pub link: Option<String>,
    /// Tags.
    #[serde(default)]
    pub tags: Vec<String>,
    /// Attributed actor identifier.
    #[serde(default)]
    pub actor: Option<String>,
    /// Supporting events, docs/06 §2 shape.
    #[serde(default)]
    pub events: Vec<Value>,
    /// Indicators extracted for this alert.
    #[serde(default)]
    pub indicators: Vec<IndicatorValue>,
}

impl AlertEnvelope {
    /// The envelope as a delivery item (identifier = `alert_id`).
    pub fn to_item(&self) -> DeliveryItem {
        DeliveryItem {
            id: self.alert_id.clone(),
            kind: ItemKind::Alert,
            severity: Some(self.severity),
            body: serde_json::to_value(self).unwrap_or(Value::Null),
        }
    }
}
