//! Routing: which named destinations hear about an alert. Delivery is another crate's job.

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::alert::{Alert, NotifyReason, RoutedAlert, Severity};
use crate::condition::{Condition, EvalCtx};
use crate::error::LoadIssue;
use crate::throttle::{DigestSpec, RateLimitSpec};

/// A named destination with a severity floor and optional filters.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DestinationSpec {
    /// Name (`siem`, `chat`, `paging`, `email`, a webhook name…).
    pub name: String,
    /// Whether the destination receives anything.
    #[serde(default = "yes")]
    pub enabled: bool,
    /// Least severe alert delivered.
    pub min_severity: Severity,
    /// Lifecycle moments delivered (default: opened, renotified, closed).
    #[serde(default = "default_notify_on")]
    pub notify_on: Vec<NotifyReason>,
    /// Only these rules (default: all).
    #[serde(default)]
    pub rules: Option<Vec<String>>,
    /// Never these rules.
    #[serde(default)]
    pub exclude_rules: Vec<String>,
    /// Condition over the alert's JSON form (`rule_id`, `tags`, `entities.decoy`…).
    #[serde(default)]
    pub when: Option<Value>,
    /// At most so many notifications per window; beyond, they are digested or dropped.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rate_limit: Option<RateLimitSpec>,
    /// Hold notifications (below a severity) and release them together on a schedule.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub digest: Option<DigestSpec>,
}

fn yes() -> bool {
    true
}

fn default_notify_on() -> Vec<NotifyReason> {
    vec![
        NotifyReason::Opened,
        NotifyReason::Renotified,
        NotifyReason::Closed,
    ]
}

impl DestinationSpec {
    /// The defaults of docs/05 §6 and §2.12: the SIEM receives medium and above, chat high
    /// and above, paging only critical.
    pub fn defaults() -> Vec<DestinationSpec> {
        let d = |name: &str, min: Severity, on: Vec<NotifyReason>| DestinationSpec {
            name: name.into(),
            enabled: true,
            min_severity: min,
            notify_on: on,
            rules: None,
            exclude_rules: Vec::new(),
            when: None,
            rate_limit: None,
            digest: None,
        };
        vec![
            d("siem", Severity::Medium, default_notify_on()),
            d(
                "chat",
                Severity::High,
                vec![NotifyReason::Opened, NotifyReason::Renotified],
            ),
            d(
                "paging",
                Severity::Critical,
                vec![NotifyReason::Opened, NotifyReason::Renotified],
            ),
        ]
    }
}

/// Compiled routing table.
#[derive(Debug, Default)]
pub(crate) struct Router {
    dests: Vec<(DestinationSpec, Option<Condition>)>,
}

impl Router {
    pub fn new(specs: &[DestinationSpec]) -> Result<Self, LoadIssue> {
        let mut dests = Vec::with_capacity(specs.len());
        for (i, s) in specs.iter().enumerate() {
            let loc = format!("destinations[{i}]");
            if s.name.trim().is_empty() || s.name.len() > 64 {
                return Err(LoadIssue::new(
                    format!("{loc}.name"),
                    "name must be 1 to 64 characters",
                ));
            }
            if specs.iter().take(i).any(|o| o.name == s.name) {
                return Err(LoadIssue::new(
                    format!("{loc}.name"),
                    format!("duplicate destination {:?}", s.name),
                ));
            }
            crate::throttle::validate(s, &loc)?;
            let cond = match &s.when {
                Some(w) => Some(Condition::compile(w, &format!("{loc}.when"))?),
                None => None,
            };
            dests.push((s.clone(), cond));
        }
        Ok(Self { dests })
    }

    /// The destination named `name`.
    pub fn spec(&self, name: &str) -> Option<&DestinationSpec> {
        self.dests.iter().map(|(d, _)| d).find(|d| d.name == name)
    }

    /// Destinations for `alert` at this lifecycle moment.
    pub fn route(&self, alert: &Alert, reason: NotifyReason, ctx: &EvalCtx) -> Vec<RoutedAlert> {
        let mut doc: Option<Value> = None;
        let mut out = Vec::new();
        for (d, cond) in &self.dests {
            if !d.enabled
                || alert.severity < d.min_severity
                || !d.notify_on.contains(&reason)
                || d.exclude_rules.contains(&alert.rule_id)
                || d.rules
                    .as_ref()
                    .is_some_and(|rs| !rs.contains(&alert.rule_id))
            {
                continue;
            }
            if let Some(c) = cond {
                let v =
                    doc.get_or_insert_with(|| serde_json::to_value(alert).unwrap_or(Value::Null));
                if !c.eval(v, ctx) {
                    continue;
                }
            }
            out.push(RoutedAlert {
                destination: d.name.clone(),
                reason,
                alert: alert.clone(),
            });
        }
        out
    }
}
