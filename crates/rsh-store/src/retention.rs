//! Retention periods of docs/06 §8, as one parameter set that drives the ClickHouse TTL
//! clauses, the S3 lifecycle rules and the retention jobs.

use serde::{Deserialize, Serialize};

/// A storage-class transition for objects (S3 lifecycle).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Transition {
    /// Days after creation.
    pub days: u32,
    /// Target storage class (`STANDARD_IA`, `GLACIER_IR`…).
    pub storage_class: String,
}

/// Retention periods, in days. Defaults are the docs/06 §8 table; they are to be confirmed by
/// the privacy review (docs/07).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RetentionPolicy {
    /// Events stay on the fast tier ("hot, interactive") this long.
    pub events_hot_days: u32,
    /// Events are deleted after this long (one year), once aggregated.
    pub events_total_days: u32,
    /// ClickHouse volume that events move to after `events_hot_days` (needs a storage policy
    /// with that volume). `None`: no tiering, events stay on the default volume.
    pub events_cold_volume: Option<String>,
    /// Shorter retention for events of internal decoys (employee data rules), if any.
    pub internal_events_days: Option<u32>,
    /// Credential-attempt events, and per-credential roll-ups that carry the secret hash, are
    /// deleted after this long; user-name aggregates stay.
    pub credentials_days: u32,
    /// Aggregates without personal data (hourly overview, user names, vulnerabilities). `None`:
    /// kept indefinitely.
    pub aggregates_days: Option<u32>,
    /// Per-source-address roll-ups (personal data, so they follow the events).
    pub source_rollup_days: u32,
    /// Packet captures of sessions that are not flagged, not linked to a case and not above
    /// low severity.
    pub captures_days: u32,
    /// The legal period of a closed case: its evidence is kept this long after the closure
    /// when the case records no date of its own (docs/06 §8: "the life of the case plus the
    /// legal period"; the plan names no figure).
    pub case_legal_days: u32,
    /// Minimum life of the audit log (it is never deleted by this crate).
    pub audit_min_days: u32,
    /// Incomplete multipart uploads and staging objects.
    pub staging_days: u32,
    /// Optional storage-class transition for kept objects.
    pub objects_transition: Option<Transition>,
    /// Events newer than this are not down-sampled (late arrivals still land), hours.
    pub downsample_lag_hours: u32,
}

impl Default for RetentionPolicy {
    fn default() -> Self {
        Self {
            events_hot_days: 90,
            // The project owner set one year for personal data on 23 December 2026.
            events_total_days: 365,
            events_cold_volume: None,
            internal_events_days: None,
            credentials_days: 90,
            // Assumption: docs/06 §8 says "then aggregated" without a period; five years.
            aggregates_days: Some(1825),
            source_rollup_days: 365,
            captures_days: 30,
            // One year from the closure, as the other personal data.
            case_legal_days: 365,
            audit_min_days: 395,
            staging_days: 1,
            objects_transition: None,
            downsample_lag_hours: 48,
        }
    }
}

impl RetentionPolicy {
    /// Whether `name` can name the cold volume: the rule [`Self::validate`] applies, for a
    /// caller that checks a setting before it stores it.
    pub fn is_volume_name(name: &str) -> bool {
        crate::config::is_identifier(name)
    }

    /// Consistency checks: hot within total, credentials within total, non-zero periods.
    pub fn validate(&self) -> Result<(), String> {
        let positive = [
            ("events_hot_days", self.events_hot_days),
            ("events_total_days", self.events_total_days),
            ("credentials_days", self.credentials_days),
            ("source_rollup_days", self.source_rollup_days),
            ("captures_days", self.captures_days),
            ("case_legal_days", self.case_legal_days),
            ("audit_min_days", self.audit_min_days),
            ("staging_days", self.staging_days),
        ];
        for (name, v) in positive {
            if v == 0 {
                return Err(format!("{name} must be positive"));
            }
        }
        if self.events_hot_days > self.events_total_days {
            return Err("events_hot_days exceeds events_total_days".into());
        }
        if self.credentials_days > self.events_total_days {
            return Err("credentials_days exceeds events_total_days".into());
        }
        if let Some(d) = self.internal_events_days
            && (d == 0 || d > self.events_total_days)
        {
            return Err("internal_events_days must be in 1..=events_total_days".into());
        }
        if self.aggregates_days == Some(0) {
            return Err("aggregates_days must be positive".into());
        }
        if self.audit_min_days < 395 {
            return Err("audit_min_days is at least 13 months (395 days)".into());
        }
        if let Some(v) = &self.events_cold_volume
            && !Self::is_volume_name(v)
        {
            return Err("events_cold_volume must match [a-z_][a-z0-9_]{0,62}".into());
        }
        if let Some(t) = &self.objects_transition
            && (t.storage_class.is_empty()
                || !t
                    .storage_class
                    .bytes()
                    .all(|b| b.is_ascii_uppercase() || b == b'_'))
        {
            return Err("objects_transition.storage_class must be A-Z and _".into());
        }
        Ok(())
    }

    /// Seconds in `days` days.
    pub fn days_secs(days: u32) -> u64 {
        u64::from(days) * 86_400
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_are_valid_and_match_docs() {
        let p = RetentionPolicy::default();
        p.validate().unwrap();
        assert_eq!(p.events_hot_days, 90);
        assert_eq!(p.events_total_days, 365);
        assert_eq!(p.source_rollup_days, 365);
        assert_eq!(p.case_legal_days, 365);
        assert_eq!(p.audit_min_days, 395);
        assert_eq!(p.credentials_days, 90);
        assert_eq!(p.captures_days, 30);
    }

    #[test]
    fn rejects_inconsistent() {
        let p = RetentionPolicy {
            events_hot_days: 400,
            ..Default::default()
        };
        assert!(p.validate().is_err());
        let p = RetentionPolicy {
            audit_min_days: 30,
            ..Default::default()
        };
        assert!(p.validate().is_err());
        let p = RetentionPolicy {
            events_cold_volume: Some("cold; DROP".into()),
            ..Default::default()
        };
        assert!(p.validate().is_err());
    }
}
