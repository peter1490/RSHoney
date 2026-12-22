//! The alert object and the actions the engine emits.

use std::collections::BTreeSet;
use std::fmt;
use std::sync::OnceLock;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::path::{FieldPath, cap_key_part, scalar_string};
use crate::time::{Millis, Timestamp};

/// Alert severity (docs/05 §6). Ordered: `Informational < Low < Medium < High < Critical`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    /// Commodity scanning, known research scanners.
    Informational,
    /// Known exploits against products we do not run; generic brute force.
    Low,
    /// Known exploits against products we run; real user names; novel candidates.
    Medium,
    /// Targeted activity, execution followed by manual activity, new malware, exposed assets.
    High,
    /// Internal decoys, production honeytoken use, valid credentials, confirmed novel
    /// exploits, containment breaches.
    Critical,
}

impl Severity {
    /// All severities, lowest first.
    pub const ALL: [Severity; 5] = [
        Severity::Informational,
        Severity::Low,
        Severity::Medium,
        Severity::High,
        Severity::Critical,
    ];

    /// Parses the lower-case name.
    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "informational" => Severity::Informational,
            "low" => Severity::Low,
            "medium" => Severity::Medium,
            "high" => Severity::High,
            "critical" => Severity::Critical,
            _ => return None,
        })
    }

    /// The lower-case name.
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

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// The entities an alert involves. Each set is sorted, deduplicated and capped.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Entities {
    /// Decoy identifiers.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub decoy: BTreeSet<String>,
    /// Session identifiers.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub session: BTreeSet<String>,
    /// Actor identifiers.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub actor: BTreeSet<String>,
    /// Source addresses.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub source: BTreeSet<String>,
    /// Vulnerability identifiers.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub vulnerability: BTreeSet<String>,
    /// Honeytoken identifiers.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub token: BTreeSet<String>,
    /// User names.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub user: BTreeSet<String>,
    /// Artifact identifiers.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub artifact: BTreeSet<String>,
    /// Sensor identifiers.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub sensor: BTreeSet<String>,
    /// True when some set reached its cap and values were dropped.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub truncated: bool,
}

impl Entities {
    /// The set for a kind name (as in `$entities.<kind>`).
    pub fn get(&self, kind: &str) -> Option<&BTreeSet<String>> {
        Some(match kind {
            "decoy" => &self.decoy,
            "session" => &self.session,
            "actor" => &self.actor,
            "source" => &self.source,
            "vulnerability" => &self.vulnerability,
            "token" => &self.token,
            "user" => &self.user,
            "artifact" => &self.artifact,
            "sensor" => &self.sensor,
            _ => return None,
        })
    }

    fn get_mut(&mut self, kind: &str) -> Option<&mut BTreeSet<String>> {
        Some(match kind {
            "decoy" => &mut self.decoy,
            "session" => &mut self.session,
            "actor" => &mut self.actor,
            "source" => &mut self.source,
            "vulnerability" => &mut self.vulnerability,
            "token" => &mut self.token,
            "user" => &mut self.user,
            "artifact" => &mut self.artifact,
            "sensor" => &mut self.sensor,
            _ => return None,
        })
    }

    /// Adds a value of `kind`, respecting `cap` values per kind and 256 bytes per value.
    pub fn add(&mut self, kind: &str, value: &str, cap: usize) {
        let Some(set) = self.get_mut(kind) else {
            return;
        };
        if set.contains(value) {
            return;
        }
        if set.len() >= cap {
            self.truncated = true;
            return;
        }
        set.insert(cap_key_part(value, 256));
    }

    /// Merges `other` into `self`.
    pub fn merge(&mut self, other: &Entities, cap: usize) {
        for kind in crate::template::ENTITY_KINDS {
            if let Some(set) = other.get(kind) {
                for v in set {
                    self.add(kind, v, cap);
                }
            }
        }
        self.truncated |= other.truncated;
    }

    /// True when every set is empty.
    pub fn is_empty(&self) -> bool {
        crate::template::ENTITY_KINDS
            .iter()
            .all(|k| self.get(k).is_none_or(BTreeSet::is_empty))
    }
}

/// Field paths from which entities are extracted. Every kind may list several paths.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct EntityFields {
    /// Decoy.
    pub decoy: Vec<String>,
    /// Session.
    pub session: Vec<String>,
    /// Actor.
    pub actor: Vec<String>,
    /// Source address.
    pub source: Vec<String>,
    /// Vulnerability.
    pub vulnerability: Vec<String>,
    /// Honeytoken.
    pub token: Vec<String>,
    /// User name.
    pub user: Vec<String>,
    /// Artifact.
    pub artifact: Vec<String>,
    /// Sensor.
    pub sensor: Vec<String>,
}

impl Default for EntityFields {
    fn default() -> Self {
        let v = |s: &[&str]| s.iter().map(|x| (*x).to_owned()).collect();
        Self {
            decoy: v(&["rshoney.decoy.id"]),
            session: v(&["rshoney.session.id"]),
            actor: v(&["rshoney.actor.id"]),
            source: v(&["source.ip"]),
            vulnerability: v(&["rshoney.attribution.vuln"]),
            token: v(&["rshoney.honeytoken.id"]),
            user: v(&["user.name"]),
            artifact: v(&["rshoney.artifact.id"]),
            sensor: v(&["rshoney.sensor.id"]),
        }
    }
}

impl EntityFields {
    pub(crate) fn compile(&self) -> Result<Vec<(&'static str, Vec<FieldPath>)>, String> {
        let mut out = Vec::new();
        for kind in crate::template::ENTITY_KINDS {
            let paths = match *kind {
                "decoy" => &self.decoy,
                "session" => &self.session,
                "actor" => &self.actor,
                "source" => &self.source,
                "vulnerability" => &self.vulnerability,
                "token" => &self.token,
                "user" => &self.user,
                "artifact" => &self.artifact,
                _ => &self.sensor,
            };
            let mut compiled = Vec::new();
            for p in paths {
                compiled
                    .push(FieldPath::parse(p).map_err(|e| format!("entity_fields.{kind}: {e}"))?);
            }
            out.push((*kind, compiled));
        }
        Ok(out)
    }
}

/// Extracts entities from an event.
pub(crate) fn extract_entities(
    doc: &Value,
    fields: &[(&'static str, Vec<FieldPath>)],
    cap: usize,
) -> Entities {
    let mut e = Entities::default();
    for (kind, paths) in fields {
        for p in paths {
            for v in p.resolve(doc, cap.max(1)) {
                if let Some(s) = scalar_string(v)
                    && !s.is_empty()
                {
                    e.add(kind, &s, cap);
                }
            }
        }
    }
    e
}

/// A reference to an event that contributed to an alert.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EventRef {
    /// `event.id` or, failing that, `rshoney.transaction.id`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    /// Event time used by the engine.
    pub timestamp: Timestamp,
    /// `event.dataset`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dataset: Option<String>,
    /// `rshoney.session.id`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session: Option<String>,
    /// `rshoney.decoy.id`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decoy: Option<String>,
    /// SHA-256 of the event's canonical JSON (sorted keys), hexadecimal.
    pub digest: String,
}

impl EventRef {
    /// Builds a reference for `doc` with the engine's event time `t`.
    pub fn of(doc: &Value, t: Timestamp) -> Self {
        static PATHS: OnceLock<Vec<Option<FieldPath>>> = OnceLock::new();
        let paths = PATHS.get_or_init(|| {
            [
                "event.id",
                "rshoney.transaction.id",
                "event.dataset",
                "rshoney.session.id",
                "rshoney.decoy.id",
            ]
            .iter()
            .map(|p| FieldPath::parse(p).ok())
            .collect()
        });
        let s = |i: usize| -> Option<String> {
            paths
                .get(i)
                .and_then(Option::as_ref)
                .and_then(|fp| fp.first(doc).and_then(scalar_string))
                .map(|v| cap_key_part(&v, 128))
        };
        Self {
            id: s(0).or_else(|| s(1)),
            timestamp: t,
            dataset: s(2),
            session: s(3),
            decoy: s(4),
            digest: canonical_digest(doc),
        }
    }
}

/// SHA-256 over a canonical serialisation of `v` (object keys sorted), computed without
/// recursion so that hostile nesting cannot exhaust the stack.
pub fn canonical_digest(v: &Value) -> String {
    enum Item<'a> {
        Val(&'a Value),
        Raw(&'static [u8]),
        Key(&'a str),
    }
    let mut h = Sha256::new();
    let mut stack = vec![Item::Val(v)];
    while let Some(item) = stack.pop() {
        match item {
            Item::Raw(b) => h.update(b),
            Item::Key(k) => {
                h.update(serde_json::to_string(k).unwrap_or_default().as_bytes());
                h.update(b":");
            }
            Item::Val(v) => match v {
                Value::Null => h.update(b"null"),
                Value::Bool(b) => h.update(if *b { &b"true"[..] } else { &b"false"[..] }),
                Value::Number(n) => h.update(n.to_string().as_bytes()),
                Value::String(s) => {
                    h.update(serde_json::to_string(s).unwrap_or_default().as_bytes())
                }
                Value::Array(a) => {
                    h.update(b"[");
                    stack.push(Item::Raw(b"]"));
                    for (i, x) in a.iter().enumerate().rev() {
                        stack.push(Item::Val(x));
                        if i > 0 {
                            stack.push(Item::Raw(b","));
                        }
                    }
                }
                Value::Object(m) => {
                    h.update(b"{");
                    stack.push(Item::Raw(b"}"));
                    let mut keys: Vec<(&String, &Value)> = m.iter().collect();
                    keys.sort_by(|a, b| a.0.cmp(b.0));
                    for (i, (k, x)) in keys.into_iter().enumerate().rev() {
                        stack.push(Item::Val(x));
                        stack.push(Item::Key(k));
                        if i > 0 {
                            stack.push(Item::Raw(b","));
                        }
                    }
                }
            },
        }
    }
    hex::encode(h.finalize())
}

/// Lifecycle state of an alert.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AlertStatus {
    /// Receiving firings.
    Open,
    /// Closed; a later firing with the same key opens a new alert.
    Closed,
}

/// Why an alert closed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CloseReason {
    /// No firing for the quiet period.
    Quiet,
    /// Closed by an operator.
    Manual,
    /// Evicted to respect the open-alert cap.
    Evicted,
    /// The rule was removed from the pack.
    RuleRemoved,
    /// A more severe alert of the same exclusive group opened for the same activity
    /// ([`Alert::superseded_by`] names it).
    Superseded,
}

/// An alert: one open problem, fed by every firing that shares its deduplication key.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Alert {
    /// Identifier (`alr_` + 26 base-32 characters).
    pub id: String,
    /// Rule that raised it.
    pub rule_id: String,
    /// Version of that rule at the latest firing.
    pub rule_version: u32,
    /// Kind of rule (`match`, `threshold`…).
    pub rule_kind: String,
    /// Severity.
    pub severity: Severity,
    /// Title, rendered at opening.
    pub title: String,
    /// Summary, re-rendered at every firing.
    pub summary: String,
    /// Rule tags.
    #[serde(default)]
    pub tags: Vec<String>,
    /// Entities involved.
    pub entities: Entities,
    /// A sample of the triggering events: the first ones, then the most recent ones.
    pub evidence: Vec<EventRef>,
    /// Number of events referenced over the alert's life (including those not sampled).
    pub event_count: u64,
    /// Event time of the earliest triggering event.
    pub first_seen: Timestamp,
    /// Event time of the latest triggering event.
    pub last_seen: Timestamp,
    /// Number of firings merged into this alert.
    pub count: u64,
    /// Deduplication key (`<rule id>/<hash>`).
    pub dedup_key: String,
    /// The values the key was computed from.
    pub dedup_values: Vec<String>,
    /// Lifecycle state.
    pub status: AlertStatus,
    /// The latest firing is covered by a silent mute: the alert is kept and nobody is
    /// notified of it.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub silenced: bool,
    /// Processing time of opening.
    pub opened_at: Timestamp,
    /// Processing time of the latest firing.
    pub updated_at: Timestamp,
    /// Processing time of closing.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub closed_at: Option<Timestamp>,
    /// Why it closed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub close_reason: Option<CloseReason>,
    /// Notifications sent so far (opening counts as the first; 0 while every firing was
    /// silently muted).
    pub notifications: u32,
    /// Processing time of the latest notification (of the opening when there was none).
    pub last_notified_at: Timestamp,
    /// Firings merged since the latest notification.
    pub pending_firings: u64,
    /// One of them is covered by no silent mute: it is still owed a re-notification,
    /// whatever covered the latest.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub notify_pending: bool,
    /// Processing time of the latest firing no silent mute covered. While it is recent the
    /// alert speaks for its activity in an exclusive group, whatever covered the latest one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unmuted_at: Option<Timestamp>,
    /// The previous alert with the same key, when this one re-opened a closed problem.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous_alert: Option<String>,
    /// Exclusive group of the rule at opening.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exclusive_group: Option<String>,
    /// Activity key within the exclusive group (hash of the `exclusive.by` values, or of the
    /// deduplication values).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub activity: Option<String>,
    /// The more severe alert that superseded this one (close reason `superseded`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub superseded_by: Option<String>,
}

/// Why a destination is being told about an alert.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NotifyReason {
    /// The alert opened.
    Opened,
    /// The alert received new firings and its re-notification interval elapsed.
    Renotified,
    /// The alert received a firing that does not warrant a notification.
    Updated,
    /// The alert closed.
    Closed,
}

/// One delivery decision: tell `destination` about `alert` because of `reason`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct RoutedAlert {
    /// Destination name.
    pub destination: String,
    /// Why.
    pub reason: NotifyReason,
    /// The alert as it stands.
    pub alert: Alert,
}

/// Which suppression hid a firing.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct SuppressionRef {
    /// `own_tooling`, `known_scanner`, `maintenance` or `mute`.
    pub kind: String,
    /// Identifier of the list, window or mute.
    pub id: String,
}

/// A firing that a suppression hid. It is still counted and queryable.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct SuppressedFiring {
    /// Rule.
    pub rule_id: String,
    /// Rule version.
    pub rule_version: u32,
    /// Severity the alert would have had.
    pub severity: Severity,
    /// Title it would have had.
    pub title: String,
    /// Its deduplication key.
    pub dedup_key: String,
    /// Processing time.
    pub at: Timestamp,
    /// Triggering events (sample).
    pub evidence: Vec<EventRef>,
    /// Entities.
    pub entities: Entities,
    /// Every suppression that matched.
    pub by: Vec<SuppressionRef>,
}

/// What the engine decided for one event or tick.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum AlertAction {
    /// A new alert.
    Opened {
        /// The alert.
        alert: Alert,
        /// Destinations to notify.
        routes: Vec<RoutedAlert>,
    },
    /// An open alert received a firing, or its re-notification fell due on a tick.
    Updated {
        /// The alert after the update.
        alert: Alert,
        /// True when this update is a re-notification.
        renotified: bool,
        /// Destinations to notify (empty unless re-notified or a destination asked for
        /// every update).
        routes: Vec<RoutedAlert>,
    },
    /// An alert closed.
    Closed {
        /// The alert.
        alert: Alert,
        /// Destinations to notify.
        routes: Vec<RoutedAlert>,
    },
    /// A firing was suppressed.
    Suppressed {
        /// What was hidden.
        firing: SuppressedFiring,
    },
    /// Notifications withheld from one destination (digest schedule or rate limit),
    /// released together.
    Digest {
        /// The digest.
        digest: crate::throttle::Digest,
    },
}

impl AlertAction {
    /// The alert, for every variant except `Suppressed`.
    pub fn alert(&self) -> Option<&Alert> {
        match self {
            AlertAction::Opened { alert, .. }
            | AlertAction::Updated { alert, .. }
            | AlertAction::Closed { alert, .. } => Some(alert),
            AlertAction::Suppressed { .. } | AlertAction::Digest { .. } => None,
        }
    }

    /// The digest, for the `Digest` variant.
    pub fn digest(&self) -> Option<&crate::throttle::Digest> {
        match self {
            AlertAction::Digest { digest } => Some(digest),
            _ => None,
        }
    }

    /// The routes.
    pub fn routes(&self) -> &[RoutedAlert] {
        match self {
            AlertAction::Opened { routes, .. }
            | AlertAction::Updated { routes, .. }
            | AlertAction::Closed { routes, .. } => routes,
            AlertAction::Suppressed { .. } | AlertAction::Digest { .. } => &[],
        }
    }

    /// Short name of the variant.
    pub fn kind(&self) -> &'static str {
        match self {
            AlertAction::Opened { .. } => "opened",
            AlertAction::Updated { .. } => "updated",
            AlertAction::Closed { .. } => "closed",
            AlertAction::Suppressed { .. } => "suppressed",
            AlertAction::Digest { .. } => "digest",
        }
    }
}

/// Re-notification schedule: the n-th re-notification waits `intervals[n-1]` after the
/// previous notification (the last interval repeats). Empty means never re-notify.
pub(crate) fn renotify_due(intervals: &[Millis], notifications: u32) -> Option<Millis> {
    if intervals.is_empty() {
        return None;
    }
    let idx = usize::try_from(notifications.saturating_sub(1))
        .unwrap_or(usize::MAX)
        .min(intervals.len() - 1);
    intervals.get(idx).copied()
}

/// Crockford base-32 encoding (no padding).
pub(crate) fn base32(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 32] = b"0123456789abcdefghjkmnpqrstvwxyz";
    let mut out = String::with_capacity(bytes.len() * 8 / 5 + 1);
    let mut buf: u32 = 0;
    let mut bits = 0u32;
    for b in bytes {
        buf = (buf << 8) | u32::from(*b);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            let idx = ((buf >> bits) & 31) as usize;
            out.push(char::from(ALPHABET[idx]));
        }
        buf &= (1 << bits) - 1;
    }
    if bits > 0 {
        let idx = ((buf << (5 - bits)) & 31) as usize;
        out.push(char::from(ALPHABET[idx]));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn severity_orders_and_parses() {
        assert!(Severity::Critical > Severity::High);
        assert!(Severity::Informational < Severity::Low);
        for s in Severity::ALL {
            assert_eq!(Severity::parse(s.as_str()), Some(s));
        }
        assert_eq!(
            serde_json::to_value(Severity::Medium).unwrap(),
            json!("medium")
        );
    }

    #[test]
    fn digest_is_key_order_independent() {
        let a = json!({"a": 1, "b": [1, {"y": 2, "x": 3}], "c": "s"});
        let b: Value = serde_json::from_str(r#"{"c":"s","b":[1,{"x":3,"y":2}],"a":1}"#).unwrap();
        assert_eq!(canonical_digest(&a), canonical_digest(&b));
        assert_ne!(canonical_digest(&a), canonical_digest(&json!({"a": 2})));
        // Deep nesting does not recurse.
        let mut deep = json!(1);
        for _ in 0..10_000 {
            deep = Value::Array(vec![deep]);
        }
        assert_eq!(canonical_digest(&deep).len(), 64);
        // Avoid a recursive drop of the deep value in the test itself.
        let mut cur = deep;
        while let Value::Array(mut v) = cur {
            cur = v.pop().unwrap_or(Value::Null);
        }
    }

    #[test]
    fn entities_cap() {
        let mut e = Entities::default();
        for i in 0..10 {
            e.add("source", &format!("192.0.2.{i}"), 3);
        }
        assert_eq!(e.source.len(), 3);
        assert!(e.truncated);
        e.add("nope", "x", 3);
    }

    #[test]
    fn renotify_schedule() {
        let iv = [Millis::mins(15), Millis::hours(1)];
        assert_eq!(renotify_due(&iv, 1), Some(Millis::mins(15)));
        assert_eq!(renotify_due(&iv, 2), Some(Millis::hours(1)));
        assert_eq!(renotify_due(&iv, 9), Some(Millis::hours(1)));
        assert_eq!(renotify_due(&[], 1), None);
    }

    #[test]
    fn base32_encodes() {
        assert_eq!(base32(&[0u8; 5]), "00000000");
        assert_eq!(base32(&[0xff; 16]).len(), 26);
    }
}
