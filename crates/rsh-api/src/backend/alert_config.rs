//! What the running alert engines report they run: [`LiveAlertConfig`] over the keyed
//! documents `rsh-workers` writes ([`rsh_alert::console::RunReport`]).
//!
//! Each engine instance writes one report with a time to live, so a stopped one drops out by
//! itself. The answer is what **every** reporting instance runs: a rule is listed only when all
//! of them report the same revision of it, and the load time is the oldest of theirs. A report
//! that cannot be read counts as an instance that runs nothing.

use std::collections::BTreeMap;
use std::sync::Arc;

use rsh_alert::console::{REPORT_FORMAT, REPORT_NAMESPACE, RunReport};
use rsh_base::BoxFuture;
use rsh_core::Timestamp;
use rsh_core::ports::{ActorStateStore, PortError};

use crate::error::ApiError;
use crate::modules::detection::live::{LiveAlertConfig, LoadedAlertConfig};

/// Most engine instances one answer is made of.
pub const MAX_REPORTS: usize = 1024;

/// Most characters of an engine's refusal that are served.
const MAX_REFUSAL: usize = 4096;

/// [`LiveAlertConfig`] from the engines' own reports.
pub struct ReportedAlertConfig {
    docs: Arc<dyn ActorStateStore>,
}

impl ReportedAlertConfig {
    /// Reads the reports from the documents the workers share with the API.
    pub fn new(docs: Arc<dyn ActorStateStore>) -> Self {
        Self { docs }
    }

    async fn read(&self) -> Result<Option<LoadedAlertConfig>, ApiError> {
        let keys = self
            .docs
            .keys(REPORT_NAMESPACE, MAX_REPORTS.saturating_add(1))
            .await
            .map_err(unread)?;
        if keys.len() > MAX_REPORTS {
            tracing::warn!(limit = MAX_REPORTS, "too many alert engine reports");
            return Err(ApiError::unavailable());
        }
        let mut reports = Vec::with_capacity(keys.len());
        for key in keys {
            // A report that expired since it was listed is an instance that stopped.
            let Some(bytes) = self
                .docs
                .get(REPORT_NAMESPACE, &key)
                .await
                .map_err(unread)?
            else {
                continue;
            };
            let report = serde_json::from_slice::<RunReport>(&bytes)
                .ok()
                .filter(|r| r.format == REPORT_FORMAT);
            if report.is_none() {
                tracing::warn!(instance = %key, "alert engine report in an unknown format");
            }
            reports.push(report);
        }
        Ok(common(&reports))
    }
}

fn unread(e: PortError) -> ApiError {
    tracing::warn!(error = %e, "the alert engines' reports cannot be read");
    ApiError::unavailable()
}

/// What all of `reports` run; `None` without any report.
fn common(reports: &[Option<RunReport>]) -> Option<LoadedAlertConfig> {
    // One instance's refusal is worth saying, whatever the others report.
    let said = |of: fn(&RunReport) -> Option<&str>| -> Option<String> {
        reports
            .iter()
            .flatten()
            .find_map(of)
            .map(|r| r.chars().take(MAX_REFUSAL).collect())
    };
    let refused = said(|r| r.refused.as_deref());
    let lists_refused = said(|r| r.lists_refused.as_deref());
    let nothing = |channels| LoadedAlertConfig {
        loaded_at: Timestamp::UNIX_EPOCH,
        rules: BTreeMap::new(),
        channels,
        refused: refused.clone(),
        lists_refused: lists_refused.clone(),
    };
    let mut reports = reports.iter();
    let Some(first) = reports.next()? else {
        return Some(nothing(BTreeMap::new()));
    };
    let mut rules = first.rules.clone();
    // Where alerts can be delivered does not depend on what the engines loaded.
    let mut channels = first.channels.clone();
    let mut oldest = first.loaded_at_ms;
    for report in reports {
        let Some(report) = report else {
            return Some(nothing(BTreeMap::new()));
        };
        rules.retain(|id, revision| report.rules.get(id) == Some(revision));
        channels.retain(|name, kind| report.channels.get(name) == Some(kind));
        oldest = oldest.min(report.loaded_at_ms);
    }
    match Timestamp::from_unix_millis(oldest) {
        Some(loaded_at) if oldest > 0 => Some(LoadedAlertConfig {
            loaded_at,
            rules,
            channels,
            refused,
            lists_refused,
        }),
        _ => Some(nothing(channels)),
    }
}

impl LiveAlertConfig for ReportedAlertConfig {
    fn loaded(&self) -> BoxFuture<'_, Result<Option<LoadedAlertConfig>, ApiError>> {
        Box::pin(self.read())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn report(loaded_at_ms: i64, rules: &[(&str, u64)]) -> Option<RunReport> {
        Some(RunReport {
            format: REPORT_FORMAT,
            instance: "i".to_owned(),
            loaded_at_ms,
            rules: rules.iter().map(|(k, v)| ((*k).to_owned(), *v)).collect(),
            channels: BTreeMap::new(),
            refused: None,
            lists_refused: None,
        })
    }

    #[test]
    fn only_what_every_instance_runs_counts() {
        assert_eq!(common(&[]), None);
        let one = common(&[report(5_000, &[("a", 1), ("b", 2)])]).expect("one");
        assert_eq!(one.rules.len(), 2);
        // The second instance lags on `b` and loaded earlier.
        let two = common(&[
            report(5_000, &[("a", 1), ("b", 2)]),
            report(4_000, &[("a", 1), ("b", 1)]),
        ])
        .expect("two");
        assert_eq!(two.rules.keys().collect::<Vec<_>>(), ["a"]);
        assert_eq!(
            two.loaded_at,
            Timestamp::from_unix_millis(4_000).expect("t")
        );
    }

    #[test]
    fn an_instance_that_loaded_nothing_or_cannot_be_read_runs_nothing() {
        for other in [report(0, &[]), None] {
            let out = common(&[report(5_000, &[("a", 1)]), other]).expect("some");
            assert!(out.rules.is_empty());
        }
        let out = common(&[None, report(5_000, &[("a", 1)])]).expect("some");
        assert!(out.rules.is_empty());
    }

    #[test]
    fn only_destinations_every_instance_has_can_be_routed_to() {
        let with = |loaded: i64, channels: &[(&str, &str)]| {
            report(loaded, &[]).map(|mut r| {
                r.channels = channels
                    .iter()
                    .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                    .collect();
                r
            })
        };
        let out = common(&[
            with(
                5_000,
                &[("soc", "chat"), ("siem", "intake"), ("x", "syslog")],
            ),
            // Loaded nothing, and still says where it delivers.
            with(0, &[("soc", "chat"), ("siem", "syslog")]),
        ])
        .expect("some");
        assert_eq!(out.channels.keys().collect::<Vec<_>>(), ["soc"]);
        assert!(
            common(&[with(5_000, &[("soc", "chat")]), None])
                .expect("some")
                .channels
                .is_empty()
        );
    }

    #[test]
    fn a_refusal_of_any_instance_is_said() {
        let refusing = |why: &str| {
            report(4_000, &[("a", 1)]).map(|mut r| {
                r.refused = Some(why.to_owned());
                r
            })
        };
        let one = common(&[report(5_000, &[("a", 1)]), refusing("rule a: no")]).expect("two");
        assert_eq!(one.refused.as_deref(), Some("rule a: no"));
        // Also when another instance's report cannot be read.
        let unread = common(&[None, refusing("rule a: no")]).expect("two");
        assert!(unread.rules.is_empty());
        assert_eq!(unread.refused.as_deref(), Some("rule a: no"));
        // It is served bounded.
        let long = common(&[refusing(&"x".repeat(2 * MAX_REFUSAL))]).expect("one");
        assert_eq!(long.refused.map(|r| r.len()), Some(MAX_REFUSAL));
        assert_eq!(common(&[report(5_000, &[])]).expect("one").refused, None);

        // What an instance holds back from its feeds is its own field.
        let holding = report(4_000, &[]).map(|mut r| {
            r.lists_refused = Some("x".repeat(2 * MAX_REFUSAL));
            r
        });
        let held = common(&[report(5_000, &[]), holding]).expect("two");
        assert_eq!(held.lists_refused.map(|r| r.len()), Some(MAX_REFUSAL));
        assert_eq!(held.refused, None);
    }
}
