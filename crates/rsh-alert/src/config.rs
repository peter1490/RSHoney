//! Engine configuration: limits, timing, lifecycle defaults, suppression and routing.

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::json;

use crate::alert::EntityFields;
use crate::error::LoadError;
use crate::route::DestinationSpec;
use crate::suppress::{ListKind, MaintenanceSpec, MuteSpec, ScopeFields, SuppressionListSpec};
use crate::time::{Millis, parse_duration};

/// Largest configuration file accepted.
pub const MAX_CONFIG_BYTES: usize = 4 * 1024 * 1024;

/// Explicit bounds on everything the engine keeps in memory or examines.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Limits {
    /// Groups per threshold or sequence rule (least recently used evicted).
    pub max_groups_per_rule: usize,
    /// Events kept per sliding-window group or distinct values per tumbling bucket (raised
    /// to a rule's threshold when that is larger).
    pub max_entries_per_group: usize,
    /// Events buffered per sequence step per group.
    pub max_events_per_step: usize,
    /// Groups per absence rule (new groups refused when full).
    pub max_absence_groups: usize,
    /// Open alerts (least recently updated closed as `evicted`).
    pub max_open_alerts: usize,
    /// Event references kept per alert (half first ones, half most recent).
    pub max_evidence: usize,
    /// Values kept per entity kind per alert.
    pub max_entities_per_kind: usize,
    /// Hidden firings sampled per suppression.
    pub max_suppressed_samples: usize,
    /// Suppression reports kept (inactive ones evicted first).
    pub max_suppression_reports: usize,
    /// Values examined per field path.
    pub max_values_per_field: usize,
    /// Bytes of a string examined by string operators.
    pub max_field_bytes: usize,
    /// Bytes per rendered key component (longer values are hashed).
    pub max_key_part_bytes: usize,
    /// Rendered title length.
    pub max_title_bytes: usize,
    /// Rendered summary length.
    pub max_summary_bytes: usize,
    /// Closed-alert keys remembered for linking a re-opened alert to its predecessor.
    pub max_closed_index: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_groups_per_rule: 10_000,
            max_entries_per_group: 1_000,
            max_events_per_step: 16,
            max_absence_groups: 50_000,
            max_open_alerts: 50_000,
            max_evidence: 20,
            max_entities_per_kind: 50,
            max_suppressed_samples: 50,
            max_suppression_reports: 10_000,
            max_values_per_field: 256,
            max_field_bytes: 65_536,
            max_key_part_bytes: 256,
            max_title_bytes: 256,
            max_summary_bytes: 2_048,
            max_closed_index: 50_000,
        }
    }
}

/// A duration or `never`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Quiet {
    /// Never.
    Never,
    /// After this long.
    After(Millis),
}

impl Quiet {
    /// The duration, if any.
    pub fn duration(self) -> Option<Millis> {
        match self {
            Quiet::Never => None,
            Quiet::After(d) => Some(d),
        }
    }
}

impl Serialize for Quiet {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        match self {
            Quiet::Never => s.serialize_str("never"),
            Quiet::After(d) => d.serialize(s),
        }
    }
}

impl<'de> Deserialize<'de> for Quiet {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        if s == "never" {
            return Ok(Quiet::Never);
        }
        parse_duration(&s)
            .map(Quiet::After)
            .map_err(serde::de::Error::custom)
    }
}

/// Engine configuration. Every field has a default; see the README for the reference.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct EngineConfig {
    /// Memory and work bounds.
    pub limits: Limits,
    /// Event-time field.
    pub time_field: String,
    /// How late (behind the engine clock) an event may arrive and still enter windows.
    pub allowed_lateness: Millis,
    /// Event times further ahead of the engine clock than this are clamped to the clock.
    pub max_future_skew: Millis,
    /// Quiet time after which an open alert closes (rules may override).
    pub auto_close: Quiet,
    /// Re-notification intervals (the last repeats; rules may override; empty: never).
    pub renotify: Vec<Millis>,
    /// Longest mute accepted.
    pub max_mute: Millis,
    /// How far the engine clock may be behind the clock of whoever wrote a mute: a mute that
    /// starts "now" may run this much longer than `max_mute` by the engine's clock.
    pub mute_clock_tolerance: Millis,
    /// Events whose `event.dataset` is listed are ignored (the engine's own alerts).
    pub ignore_datasets: Vec<String>,
    /// Where entities are read from.
    pub entity_fields: EntityFields,
    /// Fields used to scope maintenance windows.
    pub scope_fields: ScopeFields,
    /// Noise lists.
    pub suppression_lists: Vec<SuppressionListSpec>,
    /// Mutes present at start.
    pub mutes: Vec<MuteSpec>,
    /// Maintenance windows present at start.
    pub maintenance: Vec<MaintenanceSpec>,
    /// Destinations.
    pub destinations: Vec<DestinationSpec>,
    /// Emit `Updated` actions for firings that do not notify anyone (the console wants them;
    /// a pure notifier may not).
    pub emit_silent_updates: bool,
    /// Apply exclusive groups across events: an open alert of a group is closed as
    /// `superseded` when a more severe rule of the group fires for the same activity, and a
    /// less severe firing is dropped while a more severe alert of the group is open for it.
    pub exclusive_across_events: bool,
    /// `Updated` actions of one alert, for firings that re-notify nobody, sent at once before
    /// they are coalesced: each carries a copy of the whole alert, so a flood of firings on
    /// one alert would cost one copy each. Past this many, one per `update_interval`, carrying
    /// the alert as it then is (the rest are sent on `tick`, never lost: a re-notification or
    /// the closing carries the whole state). 0: no limit.
    pub update_burst: u32,
    /// How often one more `Updated` action of an alert is allowed after the burst. Zero or
    /// negative: no limit.
    pub update_interval: Millis,
}

impl Default for EngineConfig {
    fn default() -> Self {
        Self {
            limits: Limits::default(),
            time_field: "@timestamp".into(),
            allowed_lateness: Millis::mins(5),
            max_future_skew: Millis::mins(5),
            auto_close: Quiet::After(Millis::hours(24)),
            renotify: vec![
                Millis::mins(15),
                Millis::hours(1),
                Millis::hours(4),
                Millis::days(1),
            ],
            max_mute: Millis::days(30),
            mute_clock_tolerance: Millis::mins(5),
            ignore_datasets: vec!["rshoney.alert".into()],
            entity_fields: EntityFields::default(),
            scope_fields: ScopeFields::default(),
            suppression_lists: default_lists(),
            mutes: Vec::new(),
            maintenance: Vec::new(),
            destinations: DestinationSpec::defaults(),
            emit_silent_updates: true,
            exclusive_across_events: true,
            update_burst: 8,
            update_interval: Millis::secs(1),
        }
    }
}

/// The default noise lists (docs/06 §4.4): own tooling suppressed; known research scanners
/// suppressed except for the informational rule that collapses them.
pub fn default_lists() -> Vec<SuppressionListSpec> {
    vec![
        SuppressionListSpec {
            id: "own-tooling".into(),
            kind: ListKind::OwnTooling,
            reason: "Declared own tooling: tagged, suppressed (docs/06 §4.4)".into(),
            when: json!({"any": [
                {"field": "rshoney.attribution.source_class", "eq": "own_tooling"},
                {"field": "rshoney.source.own_tooling", "eq": true}
            ]}),
            max_severity: crate::alert::Severity::High,
            except_rules: Vec::new(),
        },
        SuppressionListSpec {
            id: "known-scanners".into(),
            kind: ListKind::KnownScanner,
            reason: "Known research scanners: informational, collapsed (docs/06 §4.4)".into(),
            when: json!({"any": [
                {"field": "rshoney.attribution.source_class", "eq": "research_scanner"},
                {"field": "rshoney.source.known_scanner", "eq": true}
            ]}),
            max_severity: crate::alert::Severity::High,
            except_rules: vec!["info.research-scanner".into()],
        },
    ]
}

impl EngineConfig {
    /// Loads a configuration from YAML. Unknown keys are errors; omitted keys take defaults.
    pub fn from_yaml(src: &str) -> Result<EngineConfig, LoadError> {
        if src.len() > MAX_CONFIG_BYTES {
            return Err(LoadError::TooLarge {
                size: src.len(),
                limit: MAX_CONFIG_BYTES,
            });
        }
        serde_yaml_ng::from_str(src).map_err(|e| {
            let loc = e.location();
            LoadError::Syntax {
                line: loc.as_ref().map(|l| l.line()),
                column: loc.as_ref().map(|l| l.column()),
                message: e.to_string(),
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::suppress::MuteScope;

    #[test]
    fn a_mute_scope_reads_as_the_readme_writes_it() {
        for (scope, expected) in [
            ("global", MuteScope::Global),
            (
                "{ rules: [a, b] }",
                MuteScope::Rules(vec!["a".into(), "b".into()]),
            ),
        ] {
            let yaml = format!(
                "mutes: [{{ id: m, reason: r, scope: {scope}, expires_at: '2027-01-01T00:00:00Z' }}]"
            );
            let config = EngineConfig::from_yaml(&yaml).unwrap();
            assert_eq!(config.mutes[0].scope, expected);
            let round = serde_yaml_ng::to_string(&config).unwrap();
            assert_eq!(EngineConfig::from_yaml(&round).unwrap(), config);
            // The JSON form is what it was.
            let json = serde_json::to_value(&config.mutes[0]).unwrap();
            let read: MuteSpec = serde_json::from_value(json.clone()).unwrap();
            assert_eq!(read, config.mutes[0], "{json}");
        }
    }

    #[test]
    fn yaml_overrides_and_rejects_unknown() {
        let c = EngineConfig::from_yaml(
            "allowed_lateness: 1m\nauto_close: never\nlimits: {max_open_alerts: 5}\n",
        )
        .unwrap();
        assert_eq!(c.allowed_lateness, Millis::mins(1));
        assert_eq!(c.auto_close, Quiet::Never);
        assert_eq!(c.limits.max_open_alerts, 5);
        assert_eq!(c.limits.max_evidence, 20);
        assert_eq!(c.destinations.len(), 3);
        let e = EngineConfig::from_yaml("alowed_lateness: 1m\n").unwrap_err();
        assert!(e.to_string().contains("alowed_lateness"), "{e}");
        assert!(EngineConfig::from_yaml("renotify: [5x]\n").is_err());
        let round = serde_yaml_ng::to_string(&EngineConfig::default()).unwrap();
        assert_eq!(
            EngineConfig::from_yaml(&round).unwrap(),
            EngineConfig::default()
        );
    }
}
