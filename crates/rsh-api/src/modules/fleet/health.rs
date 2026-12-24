//! Fleet health: burn status of exposed decoys and the state of sensors and farm nodes, from
//! the fleet stores and a telemetry snapshot (port [`FleetTelemetry`], fed by the metrics
//! pipeline, the burn monitor and node reports), judged by thresholds from [`HealthPolicy`].

use std::collections::{BTreeMap, BTreeSet};

use axum::Json;
use parking_lot::RwLock;
use rsh_base::BoxFuture;
use rsh_core::fleet::catalogue::{
    DocumentFailure, FARM_NODE_LABEL, MAX_REPORT_ENTRIES, NodeCatalogue, NodeReport,
};
use rsh_core::fleet::{Decoy, DesiredState, FarmNode, LifecycleState, NodeState, Sensor};
use rsh_core::vocab::ExposureClass;
use rsh_core::{DecoyId, Timestamp};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use super::delivery::{self, NodeContent};
use super::model::{
    DEVELOPMENT_RELEASES_LABEL, NodeKillReport, NodeRuntimeReport, ProfileVersion, Published,
    ReleaseChannel, Said,
};
use super::{exposure, leaving, state, tags};
use crate::app::Ctx;
use crate::error::ApiError;
use crate::macros::api_enum;
use crate::modules::shared::repo_of;
use crate::store::Repository;

const SCAN: usize = 100_000;
/// Most decoys and most nodes listed.
pub const MAX_ROWS: usize = 1000;

/// What the telemetry knows of one decoy over the last 24 hours.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DecoyTelemetry {
    /// Last session.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_session_at: Option<Timestamp>,
    /// Sessions.
    #[serde(default)]
    pub sessions_24h: u64,
    /// Sessions from known scanners.
    #[serde(default)]
    pub scanner_sessions_24h: u64,
    /// Degraded answers (misses answered by a class rule).
    #[serde(default)]
    pub degraded_answers_24h: u64,
    /// Public tags calling the address a honeypot (search engine, source).
    #[serde(default)]
    pub honeypot_tags: Vec<String>,
    /// Sessions in progress: connections opened in the last hour and not closed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_sessions: Option<u64>,
}

/// What the telemetry knows of one node.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct NodeTelemetry {
    /// Last report.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_report_at: Option<Timestamp>,
    /// Desired-state generation the node applied.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub applied_generation: Option<u64>,
    /// Sessions in progress.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_sessions: Option<u64>,
    /// Last error the node reported.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// A telemetry snapshot. Decoys are keyed by identifier, sensors by identifier, farm nodes by
/// name.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct TelemetrySnapshot {
    /// When it was taken.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub taken_at: Option<Timestamp>,
    /// Per decoy.
    #[serde(default)]
    pub decoys: BTreeMap<String, DecoyTelemetry>,
    /// Per node.
    #[serde(default)]
    pub nodes: BTreeMap<String, NodeTelemetry>,
    /// The source cannot know which desired-state generation a node applied: no node is then
    /// judged behind on its word.
    #[serde(default)]
    pub applied_generation_unreported: bool,
    /// The source counted every decoy's sessions in progress: a decoy it says nothing about
    /// has none.
    #[serde(default)]
    pub sessions_counted: bool,
}

/// Source of fleet telemetry.
pub trait FleetTelemetry: Send + Sync + 'static {
    /// The latest snapshot.
    fn snapshot(&self) -> BoxFuture<'_, Result<TelemetrySnapshot, ApiError>>;
}

/// In-memory [`FleetTelemetry`] (tests and development).
#[derive(Default)]
pub struct MemoryTelemetry {
    snap: RwLock<TelemetrySnapshot>,
}

impl MemoryTelemetry {
    /// Records a decoy's telemetry.
    pub fn set_decoy(&self, id: &str, t: DecoyTelemetry) {
        let mut s = self.snap.write();
        if s.decoys.len() < SCAN || s.decoys.contains_key(id) {
            s.decoys.insert(id.to_owned(), t);
        }
    }
    /// Records a node's telemetry.
    pub fn set_node(&self, id: &str, t: NodeTelemetry) {
        let mut s = self.snap.write();
        if s.nodes.len() < SCAN || s.nodes.contains_key(id) {
            s.nodes.insert(id.to_owned(), t);
        }
    }
    /// Sets the snapshot time.
    pub fn set_taken_at(&self, at: Timestamp) {
        self.snap.write().taken_at = Some(at);
    }
}

impl FleetTelemetry for MemoryTelemetry {
    fn snapshot(&self) -> BoxFuture<'_, Result<TelemetrySnapshot, ApiError>> {
        Box::pin(async move { Ok(self.snap.read().clone()) })
    }
}

/// Thresholds of the health view (deployment configuration, not attacker-visible).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct HealthPolicy {
    /// An exposed decoy with no session for this long is `quiet`.
    pub silent_after_hours: u64,
    /// Share of scanner sessions (per mille) from which a decoy is `suspected`.
    pub scanner_only_share_permille: u64,
    /// Sessions needed before the scanner share counts.
    pub min_sessions_for_share: u64,
    /// A node with no report for this long is `stale`.
    pub node_stale_after_minutes: u64,
}

impl Default for HealthPolicy {
    fn default() -> Self {
        Self {
            silent_after_hours: 24,
            scanner_only_share_permille: 950,
            min_sessions_for_share: 20,
            node_stale_after_minutes: 10,
        }
    }
}

api_enum! {
    /// Burn status of a decoy.
    pub enum BurnStatus {
        /// Marked burned, or tagged as a honeypot in public.
        Burned => "burned",
        /// Traffic dropped to scanners only.
        Suspected => "suspected",
        /// No session for a while.
        Quiet => "quiet",
        /// Nothing unusual.
        Ok => "ok",
        /// Not exposed (draft, approved, paused, retiring, retired).
        NotExposed => "not_exposed",
    }
}

api_enum! {
    /// Health of a node.
    pub enum NodeHealthStatus {
        /// Down, or reporting an error.
        Down => "down",
        /// No recent report.
        Stale => "stale",
        /// Behind the published desired state.
        Lagging => "lagging",
        /// No telemetry.
        Unknown => "unknown",
        /// Healthy.
        Ok => "ok",
    }
}

api_enum! {
    /// Kind of node.
    pub enum NodeKind {
        /// Sensor.
        Sensor => "sensor",
        /// Farm node.
        FarmNode => "farm_node",
    }
}

/// Health of one decoy.
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct DecoyBurnHealth {
    /// Decoy.
    pub id: DecoyId,
    /// Name.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Lifecycle state.
    pub lifecycle: LifecycleState,
    /// Sensor group.
    pub sensor_group: String,
    /// Exposure.
    pub exposure: ExposureClass,
    /// Burn status.
    pub burn: BurnStatus,
    /// Why.
    pub reasons: Vec<String>,
    /// What to do about a decoy that was found out: a public honeypot tag or a burned mark
    /// triggers rotation (absent otherwise, and while the decoy rotates).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rotation: Option<tags::RotationAdvice>,
    /// Public tags calling the decoy a honeypot: standing findings and what the telemetry
    /// brought.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub honeypot_tags: Vec<String>,
    /// Telemetry (absent when none was reported).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub telemetry: Option<DecoyTelemetry>,
}

/// Health of one node.
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct NodeHealth {
    /// Kind.
    pub kind: NodeKind,
    /// Sensor identifier or farm node name.
    pub id: String,
    /// Name.
    pub name: String,
    /// Sensor group (sensors).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub group: Option<String>,
    /// Declared state.
    pub state: NodeState,
    /// Health.
    pub status: NodeHealthStatus,
    /// Why.
    pub reasons: Vec<String>,
    /// Telemetry (absent when none was reported).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub telemetry: Option<NodeTelemetry>,
    /// Farm nodes: the releases the node says it runs, and what it could not get.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub content: Option<NodeContent>,
    /// How old that report is.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub content_age_seconds: Option<u64>,
    /// A farm node that was deleted or retired and has not stopped yet. It is listed until it
    /// reports that it stopped, or, its credential revoked or expired, until a day after it was
    /// last heard.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub leaving: bool,
    /// The removal of this farm node was not recorded: it is not told to stop, and only
    /// revoking its credential takes anything from it.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub removal_unrecorded: bool,
    /// What the node last said of its kill list, in its own word (`applied`, `refused`,
    /// `missing`, `stale`, `unsaved`), while that says something about now; absent: nothing
    /// recent was said. Anything but `applied` means a kill switch may not be in force on it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kill_list_status: Option<String>,
}

/// The word of a kill-list report that is recent enough to say something about now.
fn kill_word(report: Option<&NodeKillReport>, now: Timestamp) -> Option<String> {
    report
        .filter(|k| {
            now.unix_seconds() - k.reported_at.unix_seconds() < CONTENT_STALE_SECONDS as i64
        })
        .map(|k| crate::error::clip(&k.status, 100))
}

/// Counts.
#[derive(Clone, Debug, Default, Serialize, JsonSchema)]
pub struct HealthTotals {
    /// Decoys (not retired).
    pub decoys: u64,
    /// Exposed decoys.
    pub exposed: u64,
    /// Burned.
    pub burned: u64,
    /// Suspected.
    pub suspected: u64,
    /// Quiet.
    pub quiet: u64,
    /// Nodes (not retired).
    pub nodes: u64,
    /// Nodes not `ok`.
    pub nodes_degraded: u64,
}

/// Health and burn status of the fleet.
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct FleetHealth {
    /// When computed.
    pub generated_at: Timestamp,
    /// Published desired-state generation.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub published_generation: Option<u64>,
    /// When the telemetry snapshot was taken.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub telemetry_at: Option<Timestamp>,
    /// Thresholds applied.
    pub policy: HealthPolicy,
    /// Counts (over everything, not only the rows listed).
    pub totals: HealthTotals,
    /// Decoys, worst first (at most 1000).
    pub decoys: Vec<DecoyBurnHealth>,
    /// Nodes, worst first (at most 1000).
    pub nodes: Vec<NodeHealth>,
    /// Rows were left out past the limits.
    pub truncated: bool,
}

/// Burn status of `d`.
pub fn burn_of(
    d: &Decoy,
    t: Option<&DecoyTelemetry>,
    p: &HealthPolicy,
    now: Timestamp,
) -> (BurnStatus, Vec<String>) {
    if !d.lifecycle.is_exposed() {
        return (BurnStatus::NotExposed, Vec::new());
    }
    let mut reasons = Vec::new();
    if d.lifecycle == LifecycleState::Burned {
        reasons.push("marked burned".to_owned());
    }
    let tags = t.map(|t| t.honeypot_tags.as_slice()).unwrap_or_default();
    if !tags.is_empty() {
        reasons.push(tagged_reason(tags));
    }
    if !reasons.is_empty() {
        return (BurnStatus::Burned, reasons);
    }
    if let Some(t) = t
        && t.sessions_24h >= p.min_sessions_for_share.max(1)
    {
        let share = t
            .scanner_sessions_24h
            .min(t.sessions_24h)
            .saturating_mul(1000)
            / t.sessions_24h;
        if share >= p.scanner_only_share_permille {
            let mut r = vec![format!(
                "scanner traffic only ({share}‰ of {} sessions)",
                t.sessions_24h
            )];
            if t.degraded_answers_24h > 0 {
                r.push(format!("{} degraded answers", t.degraded_answers_24h));
            }
            return (BurnStatus::Suspected, r);
        }
    }
    let silent = p.silent_after_hours.saturating_mul(3600);
    let last = t.and_then(|t| t.last_session_at);
    let quiet = match last {
        None => true,
        Some(l) => {
            let age = now.unix_seconds().saturating_sub(l.unix_seconds());
            u64::try_from(age.max(0)).unwrap_or(0) >= silent
        }
    };
    if quiet {
        return (
            BurnStatus::Quiet,
            vec![format!(
                "no session for {} hours or more",
                p.silent_after_hours
            )],
        );
    }
    (BurnStatus::Ok, Vec::new())
}

/// The reason a tagged decoy gives.
fn tagged_reason(tags: &[String]) -> String {
    let shown: Vec<String> = tags
        .iter()
        .take(5)
        .map(|s| crate::error::clip(s, 80))
        .collect();
    format!("tagged as a honeypot: {}", shown.join(", "))
}

/// Health of a node.
pub fn node_status(
    state: NodeState,
    t: Option<&NodeTelemetry>,
    published: Option<u64>,
    p: &HealthPolicy,
    now: Timestamp,
) -> (NodeHealthStatus, Vec<String>) {
    if state == NodeState::Down {
        return (NodeHealthStatus::Down, vec!["declared down".to_owned()]);
    }
    let Some(t) = t else {
        return (NodeHealthStatus::Unknown, vec!["no telemetry".to_owned()]);
    };
    if let Some(e) = &t.error {
        return (
            NodeHealthStatus::Down,
            vec![format!("error: {}", crate::error::clip(e, 200))],
        );
    }
    let stale = match t.last_report_at {
        None => true,
        Some(l) => {
            let age = now.unix_seconds().saturating_sub(l.unix_seconds());
            u64::try_from(age.max(0)).unwrap_or(0) >= p.node_stale_after_minutes.saturating_mul(60)
        }
    };
    if stale {
        return (
            NodeHealthStatus::Stale,
            vec![format!(
                "no report for {} minutes or more",
                p.node_stale_after_minutes
            )],
        );
    }
    if let Some(g) = published
        && t.applied_generation.is_none_or(|a| a < g)
    {
        return (
            NodeHealthStatus::Lagging,
            vec![format!(
                "applied generation {} of {g}",
                t.applied_generation
                    .map(|a| a.to_string())
                    .unwrap_or_else(|| "none".into())
            )],
        );
    }
    (NodeHealthStatus::Ok, Vec::new())
}

/// The number a node said, while it says something about now.
fn recent(said: Option<Said>, within_seconds: i64, now: Timestamp) -> Option<Said> {
    said.filter(|s| now.unix_seconds().saturating_sub(s.at.unix_seconds()) < within_seconds)
}

/// `telemetry` with what the node itself said it runs, and whether it said which generation
/// it applies.
fn with_runtime(
    telemetry: Option<NodeTelemetry>,
    said: Option<&NodeRuntimeReport>,
    within_seconds: i64,
    now: Timestamp,
) -> (Option<NodeTelemetry>, bool) {
    let desired = said.and_then(|r| recent(r.desired_generation, within_seconds, now));
    let sessions = said.and_then(|r| recent(r.active_sessions, within_seconds, now));
    if desired.is_none() && sessions.is_none() {
        return (telemetry, false);
    }
    let mut t = telemetry.unwrap_or_default();
    if let Some(d) = desired {
        t.applied_generation = (d.value > 0).then_some(d.value);
        t.last_report_at = t.last_report_at.max(Some(d.at));
    }
    if let Some(a) = sessions {
        t.active_sessions = Some(a.value);
        t.last_report_at = t.last_report_at.max(Some(a.at));
    }
    (Some(t), desired.is_some())
}

/// The sessions in progress of the decoys that have an address on `sensor`. `None` when no
/// decoy has one: nothing then says what the sensor carries.
fn sensor_sessions(sensor: &Sensor, decoys: &[Decoy], snap: &TelemetrySnapshot) -> Option<u64> {
    let mut bound = decoys
        .iter()
        .filter(|d| d.sensor_group == sensor.group)
        .filter(|d| d.addresses.iter().any(|a| sensor.addresses.contains(a)))
        .peekable();
    bound.peek()?;
    Some(
        bound
            .filter_map(|d| snap.decoys.get(&d.id.to_string())?.active_sessions)
            .fold(0, u64::saturating_add),
    )
}

/// Most reasons of one kind about a node's content.
const MAX_CONTENT_REASONS: usize = 5;
/// Nodes send an unchanged report every ten minutes: one twice that old says nothing about now.
const CONTENT_STALE_SECONDS: u64 = 20 * 60;
/// What `report` says that differs from what farm node `node` was published.
async fn differences(
    ctx: &Ctx,
    published: Option<&Published>,
    node: &str,
    report: &NodeReport,
) -> Result<Vec<String>, ApiError> {
    let Some(published) = published else {
        return Ok(Vec::new());
    };
    let catalogue: Option<NodeCatalogue> = published
        .catalogues
        .get(node)
        .and_then(|d| serde_json::from_str(&d.payload).ok());
    let desired: Option<DesiredState> = published
        .documents
        .get(&state::farm_audience(node))
        .and_then(|d| serde_json::from_str(&d.payload).ok());
    let mut out = Vec::new();
    // Behind: it misses a publication it has had time to apply and to report.
    if let Some(due) = published.due(ctx.now()) {
        let mut behind = |what: &str, holds: Option<u64>, published: u64| {
            if holds.is_none_or(|g| g < published.min(due)) {
                let holds = holds.map_or_else(|| "none".to_owned(), |g| g.to_string());
                out.push(format!("reports {what} generation {holds} of {published}"));
            }
        };
        behind("desired", report.desired_generation, published.generation);
        // A node that takes no content holds no catalogue.
        if let Some(c) = catalogue.as_ref().filter(|_| !report.local_content) {
            behind("catalogue", report.catalogue_generation, c.generation);
        }
    }
    let versions = repo_of::<ProfileVersion>(ctx)?;
    let mut releases = 0;
    for r in &report.releases {
        if releases >= MAX_CONTENT_REASONS {
            break;
        }
        let version = versions.get(&r.profile.to_string()).await?;
        let version = version.map(|v| v.value.spec);
        if version
            .as_ref()
            .is_some_and(|v| v.channel == ReleaseChannel::Withdrawn)
        {
            releases += 1;
            out.push(format!(
                "still runs {}, which was withdrawn: a node keeps it until it restarts or the \
                 decoy changes",
                r.profile
            ));
            continue;
        }
        // The release the catalogue names, else the registered one the node has a file of.
        let named = catalogue
            .as_ref()
            .and_then(|c| c.releases.iter().find(|e| e.profile == r.profile))
            .map(|e| e.manifest.sha256);
        match named.or_else(|| version.map(|v| v.bundle_sha256)) {
            Some(sha) if sha == r.bundle_sha256 => {}
            Some(_) => {
                releases += 1;
                out.push(format!(
                    "runs another bundle of {} than the published one",
                    r.profile
                ));
            }
            None => {
                releases += 1;
                out.push(format!("runs {}, which is not registered", r.profile));
            }
        }
    }
    let Some(desired) = desired else {
        return Ok(out);
    };
    let named: BTreeSet<DecoyId> = report
        .releases
        .iter()
        .flat_map(|r| r.decoys.iter().copied())
        .chain(report.failed.iter().map(|f| f.decoy))
        .collect();
    let given: BTreeSet<DecoyId> = desired.decoys.iter().map(|d| d.id).collect();
    let unknown = named.difference(&given).count();
    if unknown > 0 {
        out.push(format!("names {unknown} decoys it was not given"));
    }
    // What it should serve and says nothing about. Only of the generation it says it applies,
    // and only when its lists are whole.
    let stopped = desired.farm_nodes.iter().any(|n| {
        matches!(
            n.state,
            NodeState::Draining | NodeState::Down | NodeState::Retired
        )
    });
    let cut = report.releases.len() >= MAX_REPORT_ENTRIES
        || report
            .releases
            .iter()
            .any(|r| r.decoys.len() >= MAX_REPORT_ENTRIES);
    if stopped || cut || report.desired_generation != Some(published.generation) {
        return Ok(out);
    }
    let missing: Vec<String> = desired
        .decoys
        .iter()
        .filter(|d| d.lifecycle.is_exposed())
        .filter(|d| !report.labelled_only || d.labels.contains_key(FARM_NODE_LABEL))
        .filter(|d| !named.contains(&d.id))
        .map(|d| d.id.to_string())
        .collect();
    if !missing.is_empty() {
        let shown: Vec<&str> = missing
            .iter()
            .take(MAX_CONTENT_REASONS)
            .map(String::as_str)
            .collect();
        let more = missing.len() - shown.len();
        let more = if more > 0 {
            format!(" and {more} more")
        } else {
            String::new()
        };
        out.push(format!(
            "does not report running decoy {}{more}",
            shown.join(", ")
        ));
    }
    Ok(out)
}

/// Why a node says it does not apply, or did not keep, the desired state, and what to do.
pub(super) fn desired_state_reason(why: DocumentFailure) -> &'static str {
    match why {
        DocumentFailure::WrongNode => {
            "refuses the desired state (wrong_node): it names another node. Set node.name in \
             the node's configuration to this node's name and restart it"
        }
        DocumentFailure::Unnamed => {
            "refuses the desired state (unnamed): it names no node and an earlier one did. \
             Check that desired_state.url is this control plane, at this version or later"
        }
        DocumentFailure::BadSignature => {
            "refuses the desired state (bad_signature): no key under \
             desired_state.trusted_keys verifies it. Add the control plane's signing key and \
             restart the node"
        }
        DocumentFailure::Unreadable => {
            "refuses the desired state (unreadable): it cannot read it. Upgrade the node to the \
             control plane's version"
        }
        DocumentFailure::Outdated => {
            "refuses the desired state (outdated): it is older than the one it applied. After a \
             restore of the control plane, publish past what the nodes have"
        }
        DocumentFailure::TooLarge => {
            "refuses the desired state (too_large): raise desired_state.max_document_bytes"
        }
        DocumentFailure::NotStored => {
            "could not store the desired state (not_stored): a restart would not know it. Check \
             the disk and the permissions of node.state_dir"
        }
    }
}

/// What a node's kill-list report says is wrong, and what to do.
pub(super) fn kill_list_reason(status: &str) -> Option<&'static str> {
    match status {
        "refused" => Some(
            "refuses the kill list: check desired_state.trusted_keys, the clocks, and the \
             node's log",
        ),
        "unsaved" => Some(
            "could not store its kill list: a restart would not know it. Check the disk and \
             the permissions of node.state_dir",
        ),
        _ => None,
    }
}

/// A node that says it lacks content, could not build a decoy or does not take what it is
/// given, that reports something else than it was published, or whose report is old, is
/// behind.
fn with_content(
    status: NodeHealthStatus,
    mut reasons: Vec<String>,
    report: Option<&NodeReport>,
    age: Option<u64>,
    differences: Vec<String>,
) -> (NodeHealthStatus, Vec<String>) {
    let Some(report) = report else {
        return (status, reasons);
    };
    let before = reasons.len();
    for why in &report.desired_state_problems {
        reasons.push(desired_state_reason(*why).to_owned());
    }
    for p in report.problems.iter().take(MAX_CONTENT_REASONS) {
        reasons.push(format!(
            "{} {}: {}",
            p.kind.as_str(),
            crate::error::clip(&p.name, 100),
            p.code.as_str()
        ));
    }
    if report.problems.len() > MAX_CONTENT_REASONS {
        reasons.push(format!("{} content problems", report.problems.len()));
    }
    if !report.failed.is_empty() {
        reasons.push(format!(
            "{} decoys not built as published",
            report.failed.len()
        ));
    }
    reasons.extend(differences);
    if let Some(age) = age.filter(|a| *a >= CONTENT_STALE_SECONDS) {
        reasons.push(format!("content report is {} minutes old", age / 60));
    }
    let status = match status {
        NodeHealthStatus::Ok | NodeHealthStatus::Unknown if reasons.len() > before => {
            NodeHealthStatus::Lagging
        }
        other => other,
    };
    (status, reasons)
}

fn burn_rank(b: BurnStatus) -> u8 {
    match b {
        BurnStatus::Burned => 0,
        BurnStatus::Suspected => 1,
        BurnStatus::Quiet => 2,
        BurnStatus::Ok => 3,
        BurnStatus::NotExposed => 4,
    }
}

fn node_rank(s: NodeHealthStatus) -> u8 {
    match s {
        NodeHealthStatus::Down => 0,
        NodeHealthStatus::Stale => 1,
        NodeHealthStatus::Lagging => 2,
        NodeHealthStatus::Unknown => 3,
        NodeHealthStatus::Ok => 4,
    }
}

/// `GET /api/v1/fleet/health`.
pub async fn health(ctx: Ctx) -> Result<Json<FleetHealth>, ApiError> {
    let now = ctx.now();
    let policy = ctx.port::<HealthPolicy>()?.as_ref().clone();
    let snap = ctx.port::<dyn FleetTelemetry>()?.snapshot().await?;
    let publication = ctx
        .port::<dyn Repository<Published>>()?
        .get(state::DESIRED_KEY)
        .await?
        .map(|p| p.value);
    let published = publication.as_ref().map(|p| p.generation);
    let registered: BTreeSet<String> = repo_of::<FarmNode>(&ctx)?
        .scan(SCAN)
        .await?
        .into_iter()
        .filter(|(_, v)| v.value.spec.state != NodeState::Retired)
        .map(|(_, v)| v.value.spec.name)
        .collect();
    let mut totals = HealthTotals::default();
    let mut decoys = Vec::new();
    let served: Vec<Decoy> = repo_of::<Decoy>(&ctx)?
        .scan(SCAN)
        .await?
        .into_iter()
        .map(|(_, v)| v.value.spec)
        .filter(|d| d.lifecycle != LifecycleState::Retired)
        .collect();
    let mut tagged = tags::standing(&ctx, &served).await?;
    for d in &served {
        let mut t = snap.decoys.get(&d.id.to_string()).cloned();
        let found = tagged.remove(&d.id).unwrap_or_default();
        let since = found.iter().map(tags::HoneypotTag::since).min();
        let mut honeypot_tags = t
            .as_ref()
            .map(|t| t.honeypot_tags.clone())
            .unwrap_or_default();
        honeypot_tags.extend(found.iter().map(tags::HoneypotTag::label));
        // A finding is judged with what was reported; it is not itself a report: a decoy
        // nobody reported on keeps no telemetry.
        if let Some(t) = &mut t {
            t.honeypot_tags.clone_from(&honeypot_tags);
        }
        let judged = match &t {
            Some(t) => Some(t.clone()),
            None => (!honeypot_tags.is_empty()).then(|| DecoyTelemetry {
                honeypot_tags: honeypot_tags.clone(),
                ..DecoyTelemetry::default()
            }),
        };
        let (burn, mut reasons) = burn_of(d, judged.as_ref(), &policy, now);
        if !d.lifecycle.is_exposed() && !honeypot_tags.is_empty() {
            reasons.push(tagged_reason(&honeypot_tags));
        }
        let rotation = tags::rotation_advice(d.lifecycle, !honeypot_tags.is_empty(), since);
        if let Some(node) = d.labels.get(FARM_NODE_LABEL)
            && exposure::deployed(d.lifecycle)
            && !registered.contains(node)
        {
            reasons.push(format!(
                "served nowhere: labelled for farm node `{}`, which is not registered",
                crate::error::clip(node, 100)
            ));
        }
        totals.decoys = totals.decoys.saturating_add(1);
        if d.lifecycle.is_exposed() {
            totals.exposed = totals.exposed.saturating_add(1);
        }
        match burn {
            BurnStatus::Burned => totals.burned = totals.burned.saturating_add(1),
            BurnStatus::Suspected => totals.suspected = totals.suspected.saturating_add(1),
            BurnStatus::Quiet => totals.quiet = totals.quiet.saturating_add(1),
            _ => {}
        }
        decoys.push(DecoyBurnHealth {
            id: d.id,
            name: d.name.clone(),
            lifecycle: d.lifecycle,
            sensor_group: d.sensor_group.clone(),
            exposure: d.exposure,
            burn,
            reasons,
            rotation,
            honeypot_tags,
            telemetry: t,
        });
    }
    let mut nodes = Vec::new();
    // Judged against the published generation only where nodes report what they applied.
    let expected = published.filter(|_| !snap.applied_generation_unreported);
    let judge = |declared: NodeState, t: Option<&NodeTelemetry>| {
        let (status, mut reasons) = node_status(declared, t, expected, &policy, now);
        if published.is_some() && expected.is_none() && status == NodeHealthStatus::Ok {
            reasons.push("applied desired-state generation not reported".to_owned());
        }
        (status, reasons)
    };
    let kills: BTreeMap<String, NodeKillReport> = ctx
        .port::<dyn Repository<NodeKillReport>>()?
        .scan(SCAN)
        .await?
        .into_iter()
        .map(|(_, v)| (v.value.node.clone(), v.value))
        .collect();
    let runtime: BTreeMap<String, NodeRuntimeReport> = ctx
        .port::<dyn Repository<NodeRuntimeReport>>()?
        .scan(SCAN)
        .await?
        .into_iter()
        .map(|(_, v)| (v.value.node.clone(), v.value))
        .collect();
    // What a node said longer ago than it takes to call it stale says nothing about now.
    let within =
        i64::try_from(policy.node_stale_after_minutes.saturating_mul(60)).unwrap_or(i64::MAX);
    // The generation a node has had time to apply.
    let due = publication.as_ref().and_then(|p| p.due(now));
    for (_, v) in repo_of::<Sensor>(&ctx)?.scan(SCAN).await? {
        let s = v.value.spec;
        if s.state == NodeState::Retired {
            continue;
        }
        let id = s.id.to_string();
        let key = format!("sensor:{id}");
        let (mut t, said) =
            with_runtime(snap.nodes.get(&id).cloned(), runtime.get(&key), within, now);
        if let Some(t) = t.as_mut().filter(|_| snap.sessions_counted)
            && t.active_sessions.is_none()
        {
            t.active_sessions = sensor_sessions(&s, &served, &snap);
        }
        // A sensor that says which generation it applies is judged by it, whatever the
        // telemetry knows.
        let (status, reasons) = if said {
            node_status(s.state, t.as_ref(), due, &policy, now)
        } else {
            judge(s.state, t.as_ref())
        };
        let kill_list_status = kill_word(kills.get(&key), now);
        nodes.push(NodeHealth {
            kind: NodeKind::Sensor,
            id,
            name: s.name.clone(),
            group: Some(s.group.clone()),
            state: s.state,
            status,
            reasons,
            telemetry: t,
            content: None,
            content_age_seconds: None,
            leaving: false,
            removal_unrecorded: false,
            kill_list_status,
        });
    }
    let mut reported = delivery::reports(&ctx).await?;
    for (_, v) in repo_of::<FarmNode>(&ctx)?.scan(SCAN).await? {
        let n = v.value.spec;
        if n.state == NodeState::Retired {
            continue;
        }
        let t = snap.nodes.get(&n.name);
        let (status, reasons) = node_status(n.state, t, expected, &policy, now);
        let content = reported.remove(&n.name);
        let age = content.as_ref().map(|c| {
            let age = now
                .unix_seconds()
                .saturating_sub(c.reported_at.unix_seconds());
            u64::try_from(age).unwrap_or(0)
        });
        let report = content.as_ref().map(|c| &c.report);
        let other = match report {
            Some(report) => differences(&ctx, publication.as_ref(), &n.name, report).await?,
            None => Vec::new(),
        };
        let (mut status, mut reasons) = with_content(status, reasons, report, age, other);
        // A content report says which generation the node holds; without one, nothing does.
        if published.is_some()
            && expected.is_none()
            && content.is_none()
            && status == NodeHealthStatus::Ok
        {
            reasons.push("applied desired-state generation not reported".to_owned());
        }
        // What the node said of its kill list, while that says something about now, and what
        // the control plane itself could not give it.
        let kill = kills
            .get(&format!("farm_node:{}", n.name))
            .filter(|k| {
                now.unix_seconds() - k.reported_at.unix_seconds() < CONTENT_STALE_SECONDS as i64
            })
            .and_then(|k| {
                let plain = || {
                    (k.status != "applied")
                        .then(|| format!("kill list {}", crate::error::clip(&k.status, 100)))
                };
                kill_list_reason(&k.status)
                    .map(str::to_owned)
                    .or_else(plain)
            });
        let unbuilt = publication
            .as_ref()
            .is_some_and(|p| p.stale_catalogues.contains(&n.name))
            .then(|| {
                "its catalogue could not be built: it keeps the previous one. See the API's log; \
                 it is tried again"
                    .to_owned()
            });
        let kill_list_status = kill_word(kills.get(&format!("farm_node:{}", n.name)), now);
        for why in kill.into_iter().chain(unbuilt) {
            reasons.push(why);
            if matches!(status, NodeHealthStatus::Ok | NodeHealthStatus::Unknown) {
                status = NodeHealthStatus::Lagging;
            }
        }
        // An operator's choice that lifts a protection stays in view.
        if let Some(why) = n.labels.get(DEVELOPMENT_RELEASES_LABEL) {
            reasons.push(format!(
                "takes development releases: {}",
                crate::error::clip(why, 200)
            ));
        }
        // What the node's own reports add to what the telemetry shows of it.
        let (mut shown, _) = with_runtime(
            t.cloned(),
            runtime.get(&format!("farm_node:{}", n.name)),
            within,
            now,
        );
        if let Some(t) = shown.as_mut()
            && t.applied_generation.is_none()
            && age.is_some_and(|a| a < CONTENT_STALE_SECONDS)
        {
            t.applied_generation = content.as_ref().and_then(|c| c.report.desired_generation);
        }
        nodes.push(NodeHealth {
            kind: NodeKind::FarmNode,
            id: n.name.clone(),
            name: n.name.clone(),
            group: None,
            state: n.state,
            status,
            reasons,
            telemetry: shown,
            content,
            content_age_seconds: age,
            leaving: false,
            removal_unrecorded: false,
            kill_list_status,
        });
    }
    let stale =
        i64::try_from(policy.node_stale_after_minutes.saturating_mul(60)).unwrap_or(i64::MAX);
    let mut going: Vec<(leaving::Leaving, bool)> = leaving::standing(&ctx)
        .await?
        .into_iter()
        .map(|l| (l, true))
        .collect();
    going.extend(
        leaving::unrecorded(&ctx)
            .await?
            .into_iter()
            .map(|l| (l, false)),
    );
    for ((_, v), recorded) in going {
        let l = v.value;
        let mut reasons = leaving::waiting_for(&ctx, &l).await?;
        if !recorded {
            reasons.insert(
                0,
                "its removal was not recorded: it is not told to stop. Revoke its credential"
                    .to_owned(),
            );
        }
        let heard = l
            .content
            .as_ref()
            .map(|c| c.reported_at)
            .max(l.kill.as_ref().map(|k| k.reported_at));
        let silent = heard.is_none_or(|h| now.unix_seconds() - h.unix_seconds() >= stale);
        let age = l.content.as_ref().map(|c| {
            let age = now
                .unix_seconds()
                .saturating_sub(c.reported_at.unix_seconds());
            u64::try_from(age).unwrap_or(0)
        });
        let kill_list_status = kill_word(l.kill.as_ref(), now);
        nodes.push(NodeHealth {
            kind: NodeKind::FarmNode,
            id: l.node.clone(),
            name: l.node,
            group: None,
            state: NodeState::Down,
            status: if silent {
                NodeHealthStatus::Stale
            } else {
                NodeHealthStatus::Lagging
            },
            reasons,
            telemetry: None,
            content: l.content,
            content_age_seconds: age,
            leaving: true,
            removal_unrecorded: !recorded,
            kill_list_status,
        });
    }
    totals.nodes = u64::try_from(nodes.len()).unwrap_or(u64::MAX);
    totals.nodes_degraded = u64::try_from(
        nodes
            .iter()
            .filter(|n| n.status != NodeHealthStatus::Ok)
            .count(),
    )
    .unwrap_or(u64::MAX);
    decoys.sort_by(|a, b| {
        burn_rank(a.burn)
            .cmp(&burn_rank(b.burn))
            .then_with(|| a.id.to_string().cmp(&b.id.to_string()))
    });
    nodes.sort_by(|a, b| {
        node_rank(a.status)
            .cmp(&node_rank(b.status))
            .then_with(|| a.id.cmp(&b.id))
    });
    let truncated = decoys.len() > MAX_ROWS || nodes.len() > MAX_ROWS;
    decoys.truncate(MAX_ROWS);
    nodes.truncate(MAX_ROWS);
    Ok(Json(FleetHealth {
        generated_at: now,
        published_generation: published,
        telemetry_at: snap.taken_at,
        policy,
        totals,
        decoys,
        nodes,
        truncated,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use rsh_core::fleet::{EgressPolicy, TwinQualificationPolicy};

    fn at(s: i64) -> Timestamp {
        Timestamp::from_unix_seconds(s).unwrap()
    }

    fn decoy(l: LifecycleState) -> Decoy {
        Decoy {
            id: DecoyId::generate(&rsh_base::TestEnv::new(1_767_225_600, 1)),
            name: None,
            persona: rsh_core::PersonaId::generate(&rsh_base::TestEnv::new(1_767_225_600, 2)),
            profiles: Vec::new(),
            addresses: Vec::new(),
            sensor_group: "eu".into(),
            exposure: ExposureClass::Internal,
            twin_policy: TwinQualificationPolicy::default(),
            egress: EgressPolicy::default(),
            lifecycle: l,
            approvals: Vec::new(),
            labels: BTreeMap::new(),
        }
    }

    #[test]
    fn burn_rules() {
        let p = HealthPolicy::default();
        let now = at(1_000_000);
        let active = decoy(LifecycleState::Active);
        assert_eq!(
            burn_of(&decoy(LifecycleState::Draft), None, &p, now).0,
            BurnStatus::NotExposed
        );
        assert_eq!(
            burn_of(&decoy(LifecycleState::Burned), None, &p, now).0,
            BurnStatus::Burned
        );
        assert_eq!(burn_of(&active, None, &p, now).0, BurnStatus::Quiet);
        let t = |sessions, scanners, last: i64, tags: &[&str]| DecoyTelemetry {
            last_session_at: Some(at(last)),
            sessions_24h: sessions,
            scanner_sessions_24h: scanners,
            degraded_answers_24h: 0,
            honeypot_tags: tags.iter().map(|s| (*s).to_owned()).collect(),
            active_sessions: None,
        };
        assert_eq!(
            burn_of(&active, Some(&t(10, 0, 999_000, &["x"])), &p, now).0,
            BurnStatus::Burned
        );
        assert_eq!(
            burn_of(&active, Some(&t(100, 95, 999_000, &[])), &p, now).0,
            BurnStatus::Suspected
        );
        assert_eq!(
            burn_of(&active, Some(&t(100, 94, 999_000, &[])), &p, now).0,
            BurnStatus::Ok
        );
        // Too few sessions for the share to count; scanner counts above sessions are clamped.
        assert_eq!(
            burn_of(&active, Some(&t(5, 500, 999_000, &[])), &p, now).0,
            BurnStatus::Ok
        );
        assert_eq!(
            burn_of(&active, Some(&t(100, u64::MAX, 999_000, &[])), &p, now).0,
            BurnStatus::Suspected
        );
        assert_eq!(
            burn_of(&active, Some(&t(100, 0, 1_000_000 - 86_400, &[])), &p, now).0,
            BurnStatus::Quiet
        );
        // A session time in the future (clock skew) is not quiet.
        assert_eq!(
            burn_of(&active, Some(&t(100, 0, 2_000_000, &[])), &p, now).0,
            BurnStatus::Ok
        );
        let zero = HealthPolicy {
            min_sessions_for_share: 0,
            ..HealthPolicy::default()
        };
        assert_eq!(
            burn_of(&active, Some(&t(0, 0, 999_000, &[])), &zero, now).0,
            BurnStatus::Ok
        );
    }

    #[test]
    fn node_rules() {
        let p = HealthPolicy::default();
        let now = at(1_000_000);
        let t = |last: i64, applied: Option<u64>, error: Option<&str>| NodeTelemetry {
            last_report_at: Some(at(last)),
            applied_generation: applied,
            active_sessions: None,
            error: error.map(str::to_owned),
        };
        assert_eq!(
            node_status(NodeState::Down, None, None, &p, now).0,
            NodeHealthStatus::Down
        );
        assert_eq!(
            node_status(NodeState::Active, None, None, &p, now).0,
            NodeHealthStatus::Unknown
        );
        assert_eq!(
            node_status(
                NodeState::Active,
                Some(&t(999_990, Some(3), Some("disk"))),
                Some(3),
                &p,
                now
            )
            .0,
            NodeHealthStatus::Down
        );
        assert_eq!(
            node_status(
                NodeState::Active,
                Some(&t(999_000, Some(3), None)),
                Some(3),
                &p,
                now
            )
            .0,
            NodeHealthStatus::Stale
        );
        assert_eq!(
            node_status(
                NodeState::Active,
                Some(&t(999_990, Some(2), None)),
                Some(3),
                &p,
                now
            )
            .0,
            NodeHealthStatus::Lagging
        );
        assert_eq!(
            node_status(
                NodeState::Active,
                Some(&t(999_990, None, None)),
                Some(3),
                &p,
                now
            )
            .0,
            NodeHealthStatus::Lagging
        );
        assert_eq!(
            node_status(
                NodeState::Active,
                Some(&t(999_990, None, None)),
                None,
                &p,
                now
            )
            .0,
            NodeHealthStatus::Ok
        );
        assert_eq!(
            node_status(
                NodeState::Active,
                Some(&t(999_990, Some(3), None)),
                Some(3),
                &p,
                now
            )
            .0,
            NodeHealthStatus::Ok
        );
    }
}
