//! [`FleetTelemetry`] from what the platform stores, nothing else:
//!
//! * per decoy, from the hourly roll-up of the events: the sessions of the last 24 hours (to the
//!   hour), those of known research scanners, the answers given by a class rule, and the last
//!   session within [`LOOKBACK`]. Our own tooling is not counted;
//! * per node, its last kill-list report: when, and what it says is wrong with the list.
//!
//! What nothing reports is left out: public honeypot tags, the desired-state generation a node
//! applied and its sessions in progress.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use rsh_base::{BoxFuture, Env};
use rsh_core::Timestamp;
use rsh_store::events::{
    DimFilter, EventStore, MetricValue, Rollup, RollupQuery, RollupRow, TimeRange,
};

use crate::error::ApiError;
use crate::modules::fleet::health::{
    DecoyTelemetry, FleetTelemetry, NodeTelemetry, TelemetrySnapshot,
};
use crate::modules::fleet::model::NodeKillReport;
use crate::store::{Repository, StoreError};

/// How far back the last session of a decoy is looked for.
pub const LOOKBACK: Duration = Duration::from_secs(90 * 86_400);
/// The window of the counts.
const DAY: Duration = Duration::from_secs(86_400);
/// Most roll-up rows of one query (one per decoy and source class).
const MAX_ROWS: u32 = 10_000;
/// Most node reports read.
const MAX_REPORTS: usize = 10_000;

const DECOY: &str = "rshoney_decoy_id";
const CLASS: &str = "rshoney_attribution_source_class";
const RESPONSE: &str = "rshoney_response_source";

/// See the module documentation.
pub struct StoreFleetTelemetry {
    events: Arc<dyn EventStore>,
    reports: Arc<dyn Repository<NodeKillReport>>,
    env: Arc<dyn Env>,
}

fn dim<'a>(row: &'a RollupRow, name: &str) -> &'a str {
    row.dims
        .iter()
        .find(|(n, _)| *n == name)
        .map_or("", |(_, v)| v.as_str())
}

fn last_seen(row: &RollupRow) -> Option<Timestamp> {
    match row.metric("last_seen") {
        Some(MetricValue::Time(t)) => t,
        _ => None,
    }
}

impl StoreFleetTelemetry {
    /// Telemetry from `events` and the node `reports`.
    pub fn new(
        events: Arc<dyn EventStore>,
        reports: Arc<dyn Repository<NodeKillReport>>,
        env: Arc<dyn Env>,
    ) -> Self {
        Self {
            events,
            reports,
            env,
        }
    }

    /// Rows per decoy and source class since `since`, our own tooling left out.
    async fn rows(
        &self,
        now: Timestamp,
        since: Duration,
        filters: Vec<DimFilter>,
    ) -> Result<Vec<RollupRow>, ApiError> {
        let from = now.checked_sub(since).unwrap_or(Timestamp::UNIX_EPOCH);
        // Sensor clocks a little ahead of ours still count.
        let to = now.checked_add(Duration::from_secs(3600)).unwrap_or(now);
        let query = RollupQuery {
            rollup: Rollup::EventsHourly,
            range: TimeRange::new(from, to),
            filters,
            group_by: vec![DECOY.to_owned(), CLASS.to_owned()],
            order_by: None,
            limit: MAX_ROWS,
        };
        let mut rows = self.events.rollup(&query).await.map_err(|e| {
            ApiError::from(StoreError::Unavailable(format!("fleet telemetry: {e}")))
        })?;
        // A cut answer would show decoys as quiet that are not.
        if rows.len() >= MAX_ROWS as usize {
            return Err(ApiError::unavailable().detail("too many decoys for one health snapshot"));
        }
        rows.retain(|r| !dim(r, DECOY).is_empty() && dim(r, CLASS) != "own_tooling");
        Ok(rows)
    }

    async fn take(&self) -> Result<TelemetrySnapshot, ApiError> {
        let now = self.env.now();
        let now = Timestamp::from_system_time(now).unwrap_or(Timestamp::UNIX_EPOCH);
        let mut decoys: BTreeMap<String, DecoyTelemetry> = BTreeMap::new();
        for row in self.rows(now, LOOKBACK, Vec::new()).await? {
            let d = decoys.entry(dim(&row, DECOY).to_owned()).or_default();
            d.last_session_at = d.last_session_at.max(last_seen(&row));
        }
        for row in self.rows(now, DAY, Vec::new()).await? {
            let d = decoys.entry(dim(&row, DECOY).to_owned()).or_default();
            let sessions = row.count("sessions");
            d.sessions_24h = d.sessions_24h.saturating_add(sessions);
            if dim(&row, CLASS) == "research_scanner" {
                d.scanner_sessions_24h = d.scanner_sessions_24h.saturating_add(sessions);
            }
        }
        let degraded = DimFilter {
            dim: RESPONSE.to_owned(),
            values: vec!["degraded".to_owned()],
        };
        for row in self.rows(now, DAY, vec![degraded]).await? {
            let d = decoys.entry(dim(&row, DECOY).to_owned()).or_default();
            d.degraded_answers_24h = d.degraded_answers_24h.saturating_add(row.count("events"));
        }
        let mut nodes = BTreeMap::new();
        for (_, v) in self.reports.scan_readable(MAX_REPORTS).await? {
            let report = v.value;
            let Some((kind, name)) = report.node.split_once(':') else {
                continue;
            };
            // A farm node's kill list is judged by the health view, which reads the report.
            let judged = kind == "farm_node";
            nodes.insert(
                name.to_owned(),
                NodeTelemetry {
                    last_report_at: Some(report.reported_at),
                    applied_generation: None,
                    active_sessions: None,
                    error: (!judged && report.status != "applied")
                        .then(|| format!("kill list {}", report.status)),
                },
            );
        }
        Ok(TelemetrySnapshot {
            taken_at: Some(now),
            decoys,
            nodes,
            applied_generation_unreported: true,
        })
    }
}

impl FleetTelemetry for StoreFleetTelemetry {
    fn snapshot(&self) -> BoxFuture<'_, Result<TelemetrySnapshot, ApiError>> {
        Box::pin(self.take())
    }
}
