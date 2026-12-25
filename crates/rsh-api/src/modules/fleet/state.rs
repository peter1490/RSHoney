//! Desired state (assemble, validate, version, sign, publish), node pull, kill switches and the
//! two-person executors of the fleet.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Semaphore;

use ipnet::IpNet;
use rsh_base::BoxFuture;
use rsh_core::fleet::catalogue::{CATALOGUE_KIND, NodeCatalogue, on_farm_node};
use rsh_core::fleet::kill::{KillEntry, KillList, KillScope};
use rsh_core::fleet::signing::{DESIRED_STATE_KIND, SignedDocument};
use rsh_core::fleet::{
    Approval, Decoy, DesiredState, EgressPolicy, FarmNode, FleetIssueCode, LifecycleState,
    NodeState, ProfileBinding, Sensor, TwinPoolSpec, TwinQualificationPolicy,
};
use rsh_core::persona::Persona;
use rsh_core::vocab::ExposureClass;
use rsh_core::{SessionId, Sha256Digest, Timestamp};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::exposure;
use super::holds::Holds;
use super::model::{
    KeepPaused, KillNotification, KillSwitch, KillSwitchNotifier, KillSwitchScope, KillSwitchState,
    LeftOut, NodeApplication, NodeApplicationStatus, NodeKillReport, NodeRuntimeReport,
    NotificationState, PendingPublication, PriorState, Published, Said, Signer,
};
use super::{delivery, leaving, ranges, retire};
use crate::app::Ctx;
use crate::audit::{AuditEvent, AuditUnit};
use crate::authz::approvals::{ApprovalExecutor, ApprovalKind, ApprovalRequest, Prepared};
use crate::error::{ApiError, ErrorCode, FieldProblem, Location};
use crate::modules::sessions::model::SessionStore;
use crate::modules::shared::{Resource, Stored, load, repo_of};
use crate::store::{Repository, StoreError, Versioned};

pub use rsh_core::fleet::kill::KILL_SWITCH_KIND;
/// Collection of the pending publication (the world builder writes it too).
pub const PENDING_COLLECTION: &str = "pending_publication";
/// Key of the published desired state.
pub const DESIRED_KEY: &str = "desired_state";
/// Key of the published kill-switch list.
pub const KILL_KEY: &str = "kill_switches";
/// The object of the `killswitch.release` request that moves publications past what the
/// nodes have seen, after a restore.
pub const GENERATION_OBJECT: &str = "generation";
const SCAN: usize = 100_000;
/// A signed kill list older than this is signed again when a node asks for it: nodes release
/// nothing on an old list, and report one that stays old.
const RESIGN_AFTER: Duration = Duration::from_secs(30);
/// The published desired state is signed again when a node asks for it and it is older than
/// this, so that nodes can refuse one older than they accept.
const RESIGN_DESIRED_AFTER: Duration = Duration::from_secs(60);
/// Furthest a stored signing time may be ahead of this instance's clock and still be followed:
/// what nodes tolerate. One further ahead never counted for a node as a sign of life.
const SIGNING_LEAD: Duration = Duration::from_secs(3600);
/// Publications that may wait or run at once. Each goes on when its request is cut off, so a
/// signer that hangs would pile them up without end: one more is flagged and left to a retry.
const MAX_PUBLICATIONS: usize = 16;
/// How long one signature may take.
const SIGN_TIMEOUT: Duration = Duration::from_secs(10);
/// A session switch stays in the list this long (no session lasts as long).
const SESSION_KILL_TTL: Duration = Duration::from_secs(86_400);
/// A node not heard from for this long counts as silent.
const SILENT_AFTER: Duration = Duration::from_secs(90);
/// An unchanged node report is written again after this long.
const REPORT_REFRESH: Duration = Duration::from_secs(15);
/// What could not be published is tried again, on a node's pull, at most this often.
const RETRY_AFTER: Duration = Duration::from_secs(30);
/// A catalogue that keeps failing is tried less and less often, down to this.
const RETRY_AT_LEAST_EVERY: Duration = Duration::from_secs(3600);
/// A node-reported generation further than this above the clock is not believed.
const GENERATION_SLACK: u64 = 1_000_000;

/// Orders the changes of switches and the publications within this process. Across processes
/// the stores' compare-and-swap refuses a stale write.
#[derive(Debug)]
pub struct FleetLocks {
    /// Held while switches and the states they change are read and written.
    pub switches: tokio::sync::Mutex<()>,
    desired_state: tokio::sync::Mutex<()>,
    kill_list: tokio::sync::Mutex<()>,
    /// Desired-state publications under way or waiting for the lock.
    publications: Arc<Semaphore>,
}

impl Default for FleetLocks {
    fn default() -> Self {
        Self {
            switches: Default::default(),
            desired_state: Default::default(),
            kill_list: Default::default(),
            publications: Arc::new(Semaphore::new(MAX_PUBLICATIONS)),
        }
    }
}

async fn scan<R: Resource>(ctx: &Ctx) -> Result<Vec<(String, Versioned<Stored<R>>)>, ApiError> {
    Ok(repo_of::<R>(ctx)?.scan(SCAN).await?)
}

/// The specs of every record of `R`, oldest first: of two records that claim one thing, the
/// older keeps it.
pub(super) async fn records<R: Resource>(ctx: &Ctx) -> Result<Vec<R>, ApiError> {
    let mut all = scan::<R>(ctx).await?;
    all.sort_by(|(a, x), (b, y)| (x.value.meta.created_at, a).cmp(&(y.value.meta.created_at, b)));
    Ok(all.into_iter().map(|(_, v)| v.value.spec).collect())
}

/// The engaged kill switches.
pub(super) async fn engaged_switches(ctx: &Ctx) -> Result<Vec<KillSwitch>, ApiError> {
    Ok(ctx
        .port::<dyn Repository<KillSwitch>>()?
        .scan(SCAN)
        .await?
        .into_iter()
        .map(|(_, v)| v.value)
        .filter(|k| k.state == KillSwitchState::Engaged)
        .collect())
}

/// Whether `k` takes `sensor`'s authorisation away.
pub(super) fn covers_sensor(k: &KillSwitch, sensor: &Sensor) -> bool {
    let target = k.target.as_deref();
    match k.scope {
        KillSwitchScope::Global => true,
        KillSwitchScope::Sensor => target == Some(sensor.id.to_string().as_str()),
        KillSwitchScope::SensorGroup => target == Some(sensor.group.as_str()),
        _ => false,
    }
}

/// Whether `k` stops `decoy`: itself, its group, or a sensor that carries one of its
/// addresses.
pub(super) fn covers_decoy<'a>(
    k: &KillSwitch,
    decoy: &Decoy,
    mut sensors: impl Iterator<Item = &'a Sensor>,
) -> bool {
    let target = k.target.as_deref();
    let mut by_sensor = || {
        sensors
            .any(|s| covers_sensor(k, s) && s.addresses.iter().any(|a| decoy.addresses.contains(a)))
    };
    match k.scope {
        KillSwitchScope::Global => true,
        KillSwitchScope::Decoy => target == Some(decoy.id.to_string().as_str()),
        KillSwitchScope::SensorGroup => target == Some(decoy.sensor_group.as_str()) || by_sensor(),
        KillSwitchScope::Sensor => by_sensor(),
        KillSwitchScope::Session | KillSwitchScope::TwinFarm => false,
    }
}

/// The desired state the stores and the engaged switches describe now (generation 0,
/// unsigned). The switches are applied here as well as to the records, so that a record that
/// could not be changed, or was changed back, is still published as stopped.
pub async fn assemble(ctx: &Ctx) -> Result<DesiredState, ApiError> {
    let holds = Holds::load(ctx).await?;
    let global = holds
        .engaged
        .iter()
        .any(|k| k.scope == KillSwitchScope::Global);
    let decoys = holds
        .decoys
        .iter()
        .filter(|d| exposure::deployed(d.lifecycle))
        .map(|d| {
            let mut d = d.clone();
            if holds.stops_decoy(&d).is_some() {
                pause(&mut d);
            }
            d
        })
        .collect();
    let sensors = holds
        .sensors
        .iter()
        .filter(|s| s.state != NodeState::Retired)
        .map(|s| {
            let mut s = s.clone();
            s.killed = holds.stops_sensor(&s).is_some();
            if s.killed {
                down(&mut s.state);
            }
            s
        })
        .collect();
    let farm_nodes = records::<FarmNode>(ctx)
        .await?
        .into_iter()
        .filter(|n| n.state != NodeState::Retired)
        .map(|mut n| {
            if global {
                down(&mut n.state);
            }
            n
        })
        .collect();
    Ok(DesiredState {
        generation: 0,
        issued_at: ctx.now(),
        decoys,
        sensors,
        farm_nodes,
        twin_pools: records::<TwinPoolSpec>(ctx).await?,
        twins_disabled: holds
            .engaged
            .iter()
            .any(|k| matches!(k.scope, KillSwitchScope::TwinFarm | KillSwitchScope::Global)),
        internal_ranges: ranges::internal_ranges(ctx).await?,
        audience: None,
    })
}

/// A validation finding of the desired state.
#[derive(Clone, Debug, Serialize, schemars::JsonSchema)]
pub struct FleetFinding {
    /// Code (`address_conflict`, `exposure_not_approved`…).
    pub code: FleetIssueCode,
    /// Dotted path in the desired state.
    pub path: String,
    /// Message.
    pub message: String,
}

/// Validates `state` as of now.
pub fn findings(state: &DesiredState, now: Timestamp) -> Vec<FleetFinding> {
    state
        .validate(now)
        .into_iter()
        .map(|i| FleetFinding {
            code: i.code,
            path: i.path,
            message: i.message,
        })
        .collect()
}

/// What a finding of `state` is about: `decoy:<id>`, `sensor:<id>`, `farm_node:<name>` or
/// `twin_pool:<name>`.
pub fn object_of(state: &DesiredState, path: &str) -> Option<String> {
    let mut parts = path.splitn(3, '.');
    let list = parts.next()?;
    let i: usize = parts.next()?.parse().ok()?;
    match list {
        "decoys" => state.decoys.get(i).map(|d| format!("decoy:{}", d.id)),
        "sensors" => state.sensors.get(i).map(|s| format!("sensor:{}", s.id)),
        "farm_nodes" => state
            .farm_nodes
            .get(i)
            .map(|n| format!("farm_node:{}", n.name)),
        "twin_pools" => state
            .twin_pools
            .get(i)
            .map(|p| format!("twin_pool:{}", p.name)),
        _ => None,
    }
}

/// `message` with a `decoys.3` or `sensors.1` it names replaced by the object itself.
fn named(message: &str, state: &DesiredState) -> String {
    for list in ["decoys.", "sensors."] {
        let Some((head, tail)) = message.split_once(list) else {
            continue;
        };
        let digits = tail.chars().take_while(char::is_ascii_digit).count();
        let index = tail.get(..digits).unwrap_or_default();
        if let Some(object) = object_of(state, &format!("{list}{index}")) {
            return format!("{head}{object}{}", tail.get(digits..).unwrap_or_default());
        }
    }
    message.to_owned()
}

/// Takes out of `state` whatever does not validate, until what is left does, and says why.
/// Twins are an addition: a twin policy or pool that does not validate costs the decoys
/// concerned their twins, not their place. Anything else wrong with an object leaves it out,
/// so that an invalid part of the fleet never blocks the rest, a withdrawal or a switch.
pub fn leave_out_invalid(
    state: &mut DesiredState,
    now: Timestamp,
) -> Result<Vec<LeftOut>, ApiError> {
    use FleetIssueCode as C;
    let mut left = Vec::new();
    loop {
        let issues = state.validate(now);
        if issues.is_empty() {
            return Ok(left);
        }
        let mut out: BTreeSet<String> = BTreeSet::new();
        let mut untwinned: BTreeSet<String> = BTreeSet::new();
        for i in issues {
            let Some(object) = object_of(state, &i.path) else {
                continue;
            };
            let mut message = named(&i.message, state);
            if object.starts_with("decoy:")
                && matches!(i.code, C::UnknownTwinPool | C::TwinPolicyInert)
            {
                message.push_str(" (served without twins)");
                untwinned.insert(object.clone());
            } else {
                out.insert(object.clone());
            }
            if left.len() < 1000 {
                left.push(LeftOut {
                    object,
                    code: i.code,
                    message,
                });
            }
        }
        // Nothing to take out although something is wrong: publish nothing.
        if out.is_empty() && untwinned.is_empty() {
            return Err(ApiError::new(ErrorCode::PolicyViolation)
                .detail("the desired state does not validate; nothing was published"));
        }
        for d in &mut state.decoys {
            if untwinned.contains(&format!("decoy:{}", d.id)) {
                d.twin_policy = TwinQualificationPolicy::default();
            }
        }
        state
            .decoys
            .retain(|d| !out.contains(&format!("decoy:{}", d.id)));
        state
            .sensors
            .retain(|s| !out.contains(&format!("sensor:{}", s.id)));
        state
            .farm_nodes
            .retain(|n| !out.contains(&format!("farm_node:{}", n.name)));
        state
            .twin_pools
            .retain(|p| !out.contains(&format!("twin_pool:{}", p.name)));
    }
}

fn published_repo(ctx: &Ctx) -> Result<Arc<dyn Repository<Published>>, ApiError> {
    ctx.port::<dyn Repository<Published>>()
}

/// The sensor-group view of a desired state.
pub fn for_group(state: &DesiredState, group: &str) -> DesiredState {
    DesiredState {
        generation: state.generation,
        issued_at: state.issued_at,
        decoys: state
            .decoys
            .iter()
            .filter(|d| d.sensor_group == group)
            .cloned()
            .collect(),
        sensors: state
            .sensors
            .iter()
            .filter(|s| s.group == group)
            .cloned()
            .collect(),
        farm_nodes: state.farm_nodes.clone(),
        twin_pools: Vec::new(),
        twins_disabled: state.twins_disabled,
        internal_ranges: state.internal_ranges.clone(),
        audience: None,
    }
}

/// The desired state farm node `node` gets: without the decoys that are another node's and
/// without the other farm nodes, and saying whom it is for.
pub fn for_farm_node(state: &DesiredState, node: &str) -> DesiredState {
    let mut view = state.clone();
    view.decoys.retain(|d| on_farm_node(d, node));
    view.farm_nodes.retain(|n| n.name == node);
    view.audience = Some(node.to_owned());
    view
}

/// What a farm node gets of a desired state: its own view of it, and the node catalogue of
/// that view.
struct FarmDocuments {
    desired: SignedDocument,
    /// `Err` when the catalogue could not be built: it never keeps the desired state back,
    /// which is what pauses and withdraws.
    content: Result<FarmContent, ApiError>,
}

/// The node catalogue and what it names.
struct FarmContent {
    catalogue: SignedDocument,
    personas: BTreeMap<String, String>,
    release_files: BTreeMap<String, Vec<Sha256Digest>>,
}

async fn sign_for_farm_node(
    ctx: &Ctx,
    state: &DesiredState,
    node: &str,
) -> Result<FarmDocuments, ApiError> {
    let view = for_farm_node(state, node);
    let desired = sign(ctx, DESIRED_STATE_KIND, &view).await?;
    let content = async {
        let built = delivery::catalogue(ctx, &view, node).await?;
        Ok(FarmContent {
            catalogue: sign(ctx, CATALOGUE_KIND, &built.catalogue).await?,
            personas: built.personas,
            release_files: built.release_files,
        })
    }
    .await;
    Ok(FarmDocuments { desired, content })
}

/// The audience of farm node `node`'s desired state.
pub fn farm_audience(node: &str) -> String {
    format!("farm:{node}")
}

/// The audience of the documents of a removed farm node `node` that has not stopped, and the
/// key of its catalogue. A new node of the same name has [`farm_audience`].
pub fn leaving_audience(node: &str) -> String {
    format!("leaving:{node}")
}

/// What a farm node that must stop is told: itself `down`, and nothing to serve.
fn leaving_view(state: &DesiredState, node: &FarmNode) -> DesiredState {
    let mut node = node.clone();
    node.state = NodeState::Down;
    DesiredState {
        generation: state.generation,
        issued_at: state.issued_at,
        decoys: Vec::new(),
        sensors: Vec::new(),
        audience: Some(node.name.clone()),
        farm_nodes: vec![node],
        twin_pools: Vec::new(),
        twins_disabled: state.twins_disabled,
        internal_ranges: state.internal_ranges.clone(),
    }
}

/// Signs the documents of a farm node the last publication does not know (it was registered
/// after it), from what was published then.
pub async fn documents_for_new_node(ctx: &Ctx, node: &str) -> Result<(), ApiError> {
    if has_document(ctx, &farm_audience(node)).await? {
        return Ok(());
    }
    let locks = ctx.port::<FleetLocks>()?;
    let _one = locks.desired_state.lock().await;
    let repo = published_repo(ctx)?;
    let Some(current) = repo.get(DESIRED_KEY).await? else {
        return Ok(());
    };
    let mut next = current.value;
    if next.documents.contains_key(&farm_audience(node)) {
        return Ok(());
    }
    let state: DesiredState = next
        .documents
        .get("farm")
        .and_then(|d| serde_json::from_str(&d.payload).ok())
        .ok_or_else(ApiError::internal)?;
    let made = sign_for_farm_node(ctx, &state, node).await?;
    let content = made.content?;
    next.documents.insert(farm_audience(node), made.desired);
    next.catalogues.insert(node.to_owned(), content.catalogue);
    next.personas.extend(content.personas);
    next.release_files.extend(content.release_files);
    match repo.update(DESIRED_KEY, current.revision, next).await {
        // Published meanwhile: that publication has the node.
        Ok(_) | Err(StoreError::Conflict { .. }) => Ok(()),
        Err(e) => Err(e.into()),
    }
}

/// What a sensor that must stop is told: itself `down` (not listed at all once deleted) and no
/// decoys.
fn stopped_view(state: &DesiredState, sensor: Option<&Sensor>) -> DesiredState {
    DesiredState {
        generation: state.generation,
        issued_at: state.issued_at,
        decoys: Vec::new(),
        sensors: sensor
            .map(|s| {
                let mut s = s.clone();
                s.state = NodeState::Down;
                s.killed = true;
                s
            })
            .into_iter()
            .collect(),
        farm_nodes: state.farm_nodes.clone(),
        twin_pools: Vec::new(),
        twins_disabled: state.twins_disabled,
        internal_ranges: state.internal_ranges.clone(),
        audience: None,
    }
}

async fn sign(ctx: &Ctx, kind: &str, value: &impl Serialize) -> Result<SignedDocument, ApiError> {
    let signer = ctx.port::<dyn Signer>()?;
    let payload = serde_json::to_value(value).map_err(|_| ApiError::internal())?;
    let why = match tokio::time::timeout(SIGN_TIMEOUT, signer.sign(kind, &payload)).await {
        Ok(Ok(doc)) => return Ok(doc),
        Ok(Err(e)) => e.to_string(),
        Err(_) => format!("no answer within {} s", SIGN_TIMEOUT.as_secs()),
    };
    tracing::error!(error = %why, "signing failed");
    Err(ApiError::unavailable().detail("the signing service is unavailable"))
}

/// The time to sign at: later than the `last` publication's, also after a restart or a
/// failover to an instance whose clock is behind. A last one absurdly far ahead (a clock that
/// was wrong) is not followed: it would leave every later document dated in the future.
fn signing_time(now: Timestamp, last: Option<Timestamp>) -> Timestamp {
    match last {
        Some(last) if last.duration_since(now).is_some_and(|d| d <= SIGNING_LEAD) => {
            if last.duration_since(now).is_some_and(|d| d.as_secs() > 0) {
                tracing::warn!(%last, "this instance's clock is behind the last signing time");
            }
            Timestamp::from_unix_nanos(last.unix_nanos().saturating_add(1_000_000)).unwrap_or(last)
        }
        _ => now,
    }
}

/// How far apart two instants are, whichever is later.
fn apart(a: Timestamp, b: Timestamp) -> Duration {
    a.duration_since(b)
        .or_else(|| b.duration_since(a))
        .unwrap_or_default()
}

/// Summary of a publication.
#[derive(Clone, Debug, Serialize, schemars::JsonSchema)]
pub struct PublicationSummary {
    /// Generation.
    pub generation: u64,
    /// Issue time.
    pub issued_at: Timestamp,
    /// Publisher.
    pub issued_by: String,
    /// Signing key.
    pub key_id: String,
    /// Audiences with a document (`farm`, `farm:<node>`, `leaving:<node>`, `group:<name>`,
    /// `sensor:<id>`).
    pub audiences: Vec<String>,
    /// What was left out because it does not validate, and why. The nodes do not have it.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub left_out: Vec<LeftOut>,
    /// Farm nodes whose catalogue could not be built: they have the desired state and keep the
    /// content they had. It is tried again.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub stale_catalogues: Vec<String>,
}

impl PublicationSummary {
    /// Summary of `p`.
    pub fn of(p: &Published) -> Self {
        Self {
            generation: p.generation,
            issued_at: p.issued_at,
            issued_by: p.issued_by.clone(),
            key_id: p.key_id.clone(),
            audiences: p.documents.keys().cloned().collect(),
            left_out: p.left_out.clone(),
            stale_catalogues: p.stale_catalogues.clone(),
        }
    }

    /// Why decoy `id` is not in this publication, if it was left out of it.
    pub fn why_left_out(&self, id: &str) -> Option<String> {
        let object = format!("decoy:{id}");
        self.left_out
            .iter()
            .find(|l| l.object == object && !l.message.ends_with("(served without twins)"))
            .map(|l| {
                format!(
                    "left out of the desired state: {}: {}",
                    l.code.as_str(),
                    l.message
                )
            })
    }
}

/// Versions, signs and publishes the desired state. What does not validate is left out and
/// listed in the publication ([`leave_out_invalid`]). What could not be published, the desired
/// state or a node's catalogue, stays flagged and is tried again ([`retry_pending`]).
pub async fn publish(ctx: &Ctx) -> Result<Published, ApiError> {
    publish_past(ctx, 0, None).await
}

/// Records that the nodes do not have a change `by` made. `tried_at` is when publishing it was
/// last started, or none if nothing was tried: it is then due at once. Never fails the caller:
/// the change is recorded, and any later publication carries it. Returns the record as written.
pub async fn flag_pending(
    repo: &dyn Repository<PendingPublication>,
    by: &str,
    reason: &str,
    now: Timestamp,
    tried_at: Option<Timestamp>,
) -> Option<Versioned<PendingPublication>> {
    let reason = crate::error::clip(reason, 1000);
    let mut next = PendingPublication {
        since: now,
        by: by.to_owned(),
        tried_at,
        reason,
        done: false,
        catalogues_only: false,
        attempts: 0,
    };
    for _ in 0..3 {
        let written = match repo.get(DESIRED_KEY).await {
            Ok(Some(current)) => {
                if !current.value.done {
                    next.since = current.value.since;
                }
                repo.update(DESIRED_KEY, current.revision, next.clone())
                    .await
            }
            Ok(None) => repo.insert(DESIRED_KEY, next.clone()).await,
            Err(e) => Err(e),
        };
        match written {
            Ok(v) => return Some(v),
            Err(StoreError::Conflict { .. } | StoreError::AlreadyExists) => continue,
            Err(e) => {
                tracing::error!(error = %e, "pending publication not recorded");
                return None;
            }
        }
    }
    tracing::error!("pending publication not recorded: the record kept changing");
    None
}

/// Changes the flag a publication set, unless something was flagged since it did.
async fn settle(
    repo: &dyn Repository<PendingPublication>,
    mine: Option<Versioned<PendingPublication>>,
    change: impl FnOnce(&mut PendingPublication),
) {
    let Some(mine) = mine else {
        return;
    };
    let mut next = mine.value;
    change(&mut next);
    match repo.update(DESIRED_KEY, mine.revision, next).await {
        Ok(_) | Err(StoreError::Conflict { .. }) => {}
        Err(e) => tracing::warn!(error = %e, "pending publication not updated"),
    }
}

async fn flag(ctx: &Ctx, reason: &str, tried_at: Option<Timestamp>) {
    match ctx.port::<dyn Repository<PendingPublication>>() {
        Ok(repo) => {
            let by = ctx.principal().id.clone();
            flag_pending(&*repo, &by, reason, ctx.now(), tried_at).await;
        }
        Err(e) => tracing::error!(error = %e, "pending publication not recorded"),
    }
}

/// Flags a change the caller made, to be published at a node's next pull.
pub async fn publish_later(ctx: &Ctx, reason: &str) {
    flag(ctx, reason, None).await;
}

/// Flags a change the caller is about to publish, before anything that can be cut off: if the
/// caller never gets there, a node's pull does.
pub async fn announce(ctx: &Ctx, reason: &str) {
    flag(ctx, reason, Some(ctx.now())).await;
}

/// Runs `work` in a task of its own, so that a request that is cut off (a timeout, a client
/// that went away) does not stop a publication half way. Its audit records are staged and
/// committed as a request's are.
pub(crate) async fn outlive<T: Send + 'static>(
    work: impl Future<Output = T> + Send + 'static,
) -> Result<T, ApiError> {
    tokio::spawn(AuditUnit::scope(Arc::new(AuditUnit::default()), work))
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "publication task failed");
            ApiError::internal()
        })
}

/// How long after the last attempt a flagged publication is tried again.
fn retry_after(p: &PendingPublication) -> Duration {
    if !p.catalogues_only {
        return RETRY_AFTER;
    }
    let doubled = 1u32 << p.attempts.saturating_sub(1).min(16);
    RETRY_AFTER
        .saturating_mul(doubled)
        .min(RETRY_AT_LEAST_EVERY)
}

/// Publishes what an earlier publication could not, when a node asks for its documents.
pub async fn retry_pending(ctx: &Ctx) {
    let Ok(repo) = ctx.port::<dyn Repository<PendingPublication>>() else {
        return;
    };
    let current = match repo.get(DESIRED_KEY).await {
        Ok(Some(current)) if !current.value.done => current,
        Ok(_) => return,
        Err(e) => {
            tracing::warn!(error = %e, "pending publication not read");
            return;
        }
    };
    let now = ctx.now();
    let wait = retry_after(&current.value);
    if current.value.tried_at.is_some_and(|t| apart(now, t) < wait) {
        return;
    }
    // Claimed before the attempt: of the nodes pulling now, one tries.
    let mut claimed = current.value;
    claimed.tried_at = Some(now);
    let Ok(claimed) = repo.update(DESIRED_KEY, current.revision, claimed).await else {
        return;
    };
    let since = claimed.value.since;
    let outcome = if claimed.value.catalogues_only {
        rebuild_catalogues(ctx, claimed).await
    } else {
        publish_past(ctx, 0, Some(&claimed.value.by))
            .await
            .map(|_| ())
    };
    if let Err(e) = outcome {
        tracing::warn!(error = %e, %since, "pending publication failed again");
    }
}

fn could_not_build(nodes: &[String]) -> String {
    format!(
        "the node catalogue of {} could not be built",
        nodes.join(", ")
    )
}

/// Builds only the catalogues the last publication could not, for the generation it made: the
/// desired state is out and is not published again.
async fn rebuild_catalogues(
    ctx: &Ctx,
    claimed: Versioned<PendingPublication>,
) -> Result<(), ApiError> {
    let ctx = ctx.clone();
    outlive(async move {
        let pending = ctx.port::<dyn Repository<PendingPublication>>()?;
        let locks = ctx.port::<FleetLocks>()?;
        let _one = locks.desired_state.lock().await;
        let repo = published_repo(&ctx)?;
        let Some(current) = repo.get(DESIRED_KEY).await? else {
            settle(&*pending, Some(claimed), |p| p.done = true).await;
            return Ok(());
        };
        let mut next = current.value;
        let state: DesiredState = next
            .documents
            .get("farm")
            .and_then(|d| serde_json::from_str(&d.payload).ok())
            .ok_or_else(ApiError::internal)?;
        let mut missing = Vec::new();
        for node in &next.stale_catalogues {
            match sign_for_farm_node(&ctx, &state, node).await?.content {
                Ok(content) => {
                    next.catalogues.insert(node.clone(), content.catalogue);
                    next.personas.extend(content.personas);
                    next.release_files.extend(content.release_files);
                }
                Err(e) => {
                    tracing::warn!(%node, error = %e, "node catalogue still not built");
                    missing.push(node.clone());
                }
            }
        }
        if missing != next.stale_catalogues {
            let built: Vec<&String> = next
                .stale_catalogues
                .iter()
                .filter(|n| !missing.contains(n))
                .collect();
            ctx.audit_write(
                AuditEvent::object("desired_state", next.generation)
                    .action("fleet.catalogue.publish")
                    .detail(json!({"built": built, "still_missing": missing})),
            )
            .await?;
            next.stale_catalogues = missing.clone();
            repo.update(DESIRED_KEY, current.revision, next).await?;
        }
        settle(&*pending, Some(claimed), |p| {
            if missing.is_empty() {
                p.done = true;
            } else {
                p.attempts = p.attempts.saturating_add(1);
                p.reason = could_not_build(&missing);
            }
        })
        .await;
        Ok(())
    })
    .await?
}

/// Puts what the nodes already have ahead of what is new: of two that cannot both be served
/// (they claim one address), validation then leaves out the newcomer and not the one serving.
fn serving_first(state: &mut DesiredState, published: &Published) {
    let Some(had) = published
        .documents
        .get("farm")
        .and_then(|d| serde_json::from_str::<DesiredState>(&d.payload).ok())
    else {
        return;
    };
    let decoys: BTreeSet<_> = had.decoys.iter().map(|d| d.id).collect();
    let sensors: BTreeSet<_> = had.sensors.iter().map(|s| s.id).collect();
    state.decoys.sort_by_key(|d| !decoys.contains(&d.id));
    state.sensors.sort_by_key(|s| !sensors.contains(&s.id));
}

/// [`publish`], with a generation of at least `floor`, for a change `by` made (by default the
/// caller).
async fn publish_past(ctx: &Ctx, floor: u64, by: Option<&str>) -> Result<Published, ApiError> {
    let by = by.map_or_else(|| ctx.principal().id.clone(), str::to_owned);
    let room = ctx.port::<FleetLocks>()?.publications.clone();
    let Ok(permit) = room.try_acquire_owned() else {
        // Not started: flagged, as tried now, for a node's pull to publish.
        flag(ctx, "too many publications are waiting", Some(ctx.now())).await;
        return Err(ApiError::unavailable()
            .detail("too many publications are waiting; this change is published later"));
    };
    let ctx = ctx.clone();
    outlive(async move {
        let _permit = permit;
        publish_flagged(&ctx, floor, &by).await
    })
    .await?
}

async fn publish_flagged(ctx: &Ctx, floor: u64, by: &str) -> Result<Published, ApiError> {
    let pending = ctx.port::<dyn Repository<PendingPublication>>()?;
    // Flagged before the first signature: what is cut off, by anything, is tried again. What
    // is flagged while this publication is made moves the revision and stays flagged.
    let now = ctx.now();
    let unfinished = "a publication did not finish";
    let mine = flag_pending(&*pending, by, unfinished, now, Some(now)).await;
    let made = publish_now(ctx, floor, by).await;
    settle(&*pending, mine, |p| match &made {
        Ok(made) if made.stale_catalogues.is_empty() => p.done = true,
        Ok(made) => {
            p.catalogues_only = true;
            p.attempts = 1;
            p.reason = could_not_build(&made.stale_catalogues);
        }
        Err(e) => p.reason = crate::error::clip(&e.to_string(), 1000),
    })
    .await;
    made
}

async fn publish_now(ctx: &Ctx, floor: u64, by: &str) -> Result<Published, ApiError> {
    let locks = ctx.port::<FleetLocks>()?;
    let _one = locks.desired_state.lock().await;
    // Read before assembling: a publication made meanwhile (by another process) makes the
    // write below conflict instead of being overwritten by this older state.
    let repo = published_repo(ctx)?;
    let current = repo.get(DESIRED_KEY).await?;
    // The switches whose failed publication this one makes good: read before assembling.
    let waiting: Vec<String> = ctx
        .port::<dyn Repository<KillSwitch>>()?
        .scan(SCAN)
        .await?
        .into_iter()
        .filter(|(_, v)| v.value.desired_state_error.is_some())
        .map(|(k, _)| k)
        .collect();
    let mut state = assemble(ctx).await?;
    let now = ctx.now();
    if let Some(c) = &current {
        serving_first(&mut state, &c.value);
    }
    let left_out = leave_out_invalid(&mut state, now)?;
    state.generation = current
        .as_ref()
        .map_or(1, |c| c.value.generation.saturating_add(1))
        .max(floor);
    let dated = signing_time(
        now,
        current
            .as_ref()
            .map(|c| c.value.dated_at.unwrap_or(c.value.issued_at)),
    );
    state.issued_at = dated;
    // The removed farm nodes that have not stopped: sensors see them down.
    let going = leaving::standing(ctx).await?;
    let registered: BTreeSet<String> = records::<FarmNode>(ctx)
        .await?
        .into_iter()
        .filter(|n| n.state != NodeState::Retired)
        .map(|n| n.name)
        .collect();
    let mut seen_by_sensors = state.clone();
    for (_, l) in &going {
        let name = &l.value.node;
        let listed = seen_by_sensors.farm_nodes.iter().any(|n| n.name == *name);
        if !registered.contains(name) && !listed {
            let mut n = l.value.spec.clone();
            n.state = NodeState::Down;
            seen_by_sensors.farm_nodes.push(n);
        }
    }
    let mut documents = BTreeMap::new();
    documents.insert(
        "farm".to_owned(),
        sign(ctx, DESIRED_STATE_KIND, &state).await?,
    );
    let groups: BTreeSet<&str> = state.sensors.iter().map(|s| s.group.as_str()).collect();
    for g in groups {
        let doc = sign(ctx, DESIRED_STATE_KIND, &for_group(&seen_by_sensors, g)).await?;
        documents.insert(format!("group:{g}"), doc);
    }
    // Sensors that must stop get a document of their own.
    let mut stopped: BTreeMap<String, Option<Sensor>> = retire::stopping(ctx).await?;
    for s in state.sensors.iter().filter(|s| s.killed) {
        stopped.insert(s.id.to_string(), Some(s.clone()));
    }
    for (id, sensor) in stopped {
        let view = stopped_view(&seen_by_sensors, sensor.as_ref());
        let doc = sign(ctx, DESIRED_STATE_KIND, &view).await?;
        documents.insert(format!("sensor:{id}"), doc);
    }
    let mut catalogues = BTreeMap::new();
    let mut personas = BTreeMap::new();
    let mut release_files = BTreeMap::new();
    let mut stale_catalogues = Vec::new();
    for node in &state.farm_nodes {
        let made = sign_for_farm_node(ctx, &state, &node.name).await?;
        documents.insert(farm_audience(&node.name), made.desired);
        match made.content {
            Ok(content) => {
                catalogues.insert(node.name.clone(), content.catalogue);
                personas.extend(content.personas);
                release_files.extend(content.release_files);
            }
            // The node keeps the catalogue it holds: the previous one, or none served.
            Err(e) => {
                tracing::error!(node = %node.name, error = %e, "node catalogue not published");
                stale_catalogues.push(node.name.clone());
                let had = current
                    .as_ref()
                    .and_then(|c| c.value.catalogues.get(&node.name).cloned());
                catalogues.extend(had.map(|c| (node.name.clone(), c)));
            }
        }
    }
    // What a carried-over catalogue names stays available with it.
    if !stale_catalogues.is_empty()
        && let Some(c) = &current
    {
        for (sha, persona) in &c.value.personas {
            personas
                .entry(sha.clone())
                .or_insert_with(|| persona.clone());
        }
        for (sha, files) in &c.value.release_files {
            release_files
                .entry(sha.clone())
                .or_insert_with(|| files.clone());
        }
    }
    for (_, l) in &going {
        let audience = leaving_audience(&l.value.node);
        if documents.contains_key(&audience) {
            continue;
        }
        let view = leaving_view(&state, &l.value.spec);
        documents.insert(
            audience.clone(),
            sign(ctx, DESIRED_STATE_KIND, &view).await?,
        );
        let mut empty = NodeCatalogue::empty(view.generation, view.issued_at);
        empty.audience = view.audience;
        catalogues.insert(audience, sign(ctx, CATALOGUE_KIND, &empty).await?);
    }
    let published = Published {
        generation: state.generation,
        issued_at: dated,
        issued_by: by.to_owned(),
        key_id: ctx.port::<dyn Signer>()?.key_id(),
        documents,
        catalogues,
        personas,
        release_files,
        stale_catalogues,
        signed_at: Some(now),
        dated_at: None,
        left_out,
        retired: BTreeMap::new(),
        history: current
            .as_ref()
            .map_or_else(Vec::new, |c| c.value.history_before(dated)),
    };
    ctx.audit_write(
        AuditEvent::object("desired_state", state.generation)
            .action("fleet.desired_state.publish")
            .after(&state)
            .detail(json!({
                "generation": state.generation,
                "decoys": state.decoys.len(),
                "left_out": published.left_out.len(),
                "for": by,
            })),
    )
    .await?;
    match current {
        Some(c) => {
            repo.update(DESIRED_KEY, c.revision, published.clone())
                .await?
        }
        None => repo.insert(DESIRED_KEY, published.clone()).await?,
    };
    let told: Vec<String> = going.into_iter().map(|(key, _)| key).collect();
    leaving::mark_published(ctx, &told, published.generation).await;
    for key in waiting {
        if let Err(e) = edit_switch(ctx, &key, |k| k.desired_state_error = None).await {
            tracing::warn!(switch = %key, error = %e, "publication not recorded");
        }
    }
    Ok(published)
}

/// Signs the published documents again, unchanged but for their issue time.
async fn sign_again(ctx: &Ctx) -> Result<Published, ApiError> {
    let locks = ctx.port::<FleetLocks>()?;
    let _one = locks.desired_state.lock().await;
    let repo = published_repo(ctx)?;
    let current = repo
        .get(DESIRED_KEY)
        .await?
        .ok_or_else(|| ApiError::not_found("published document"))?;
    let now = ctx.now();
    if fresh(&current.value, now) {
        return Ok(current.value);
    }
    let dated = signing_time(
        now,
        Some(current.value.dated_at.unwrap_or(current.value.issued_at)),
    );
    let mut next = current.value;
    for doc in next.documents.values_mut() {
        *doc = redated(ctx, DESIRED_STATE_KIND, doc, dated).await?;
    }
    for doc in next.catalogues.values_mut() {
        *doc = redated(ctx, CATALOGUE_KIND, doc, dated).await?;
    }
    next.signed_at = Some(now);
    next.dated_at = Some(dated);
    next.key_id = ctx.port::<dyn Signer>()?.key_id();
    repo.update(DESIRED_KEY, current.revision, next.clone())
        .await?;
    Ok(next)
}

/// `doc` signed again as issued at `dated`.
async fn redated(
    ctx: &Ctx,
    kind: &str,
    doc: &SignedDocument,
    dated: Timestamp,
) -> Result<SignedDocument, ApiError> {
    let mut payload: Value =
        serde_json::from_str(&doc.payload).map_err(|_| ApiError::internal())?;
    payload
        .as_object_mut()
        .ok_or_else(ApiError::internal)?
        .insert("issued_at".to_owned(), json!(dated));
    sign(ctx, kind, &payload).await
}

/// The published catalogue of farm node `node`, as this server signed it, with the
/// publication that carries what it names.
pub async fn published_catalogue(
    ctx: &Ctx,
    node: &str,
) -> Result<Option<(NodeCatalogue, Published)>, ApiError> {
    let Some(current) = published_repo(ctx)?.get(DESIRED_KEY).await? else {
        return Ok(None);
    };
    let Some(doc) = current.value.catalogues.get(node) else {
        return Ok(None);
    };
    let catalogue = serde_json::from_str(&doc.payload).map_err(|_| ApiError::internal())?;
    Ok(Some((catalogue, current.value)))
}

/// The catalogue farm node `node` pulls, signed again when it is old, as the desired state is.
pub async fn catalogue_document(ctx: &Ctx, node: &str) -> Result<SignedDocument, ApiError> {
    let current = published_repo(ctx)?
        .get(DESIRED_KEY)
        .await?
        .ok_or_else(|| ApiError::not_found("published document"))?;
    let published = if fresh(&current.value, ctx.now()) {
        current.value
    } else {
        sign_again(ctx).await.unwrap_or_else(|e| {
            tracing::error!(error = %e, "node catalogue not signed again");
            current.value
        })
    };
    published
        .catalogues
        .get(node)
        .cloned()
        .ok_or_else(|| ApiError::not_found("published document"))
}

fn fresh(p: &Published, now: Timestamp) -> bool {
    apart(now, p.signed_at.unwrap_or(p.issued_at)) < RESIGN_DESIRED_AFTER
}

/// The desired state a node pulls: the first of `audiences` the publication has, signed again
/// when it is old.
pub async fn desired_document(
    ctx: &Ctx,
    audiences: &[String],
) -> Result<(u64, SignedDocument), ApiError> {
    let current = published_repo(ctx)?
        .get(DESIRED_KEY)
        .await?
        .ok_or_else(|| ApiError::not_found("published document"))?;
    let published = if fresh(&current.value, ctx.now()) {
        current.value
    } else {
        sign_again(ctx).await.unwrap_or_else(|e| {
            tracing::error!(error = %e, "desired state not signed again");
            current.value
        })
    };
    audiences
        .iter()
        .find_map(|a| published.documents.get(a))
        .map(|d| (published.generation, d.clone()))
        .ok_or_else(|| ApiError::not_found("published document"))
}

/// Whether the publication has a document for `audience`.
pub async fn has_document(ctx: &Ctx, audience: &str) -> Result<bool, ApiError> {
    Ok(published_repo(ctx)?
        .get(DESIRED_KEY)
        .await?
        .is_some_and(|p| p.value.documents.contains_key(audience)))
}

fn kill_entry(k: &KillSwitch, now: Timestamp) -> Option<KillEntry> {
    if k.state != KillSwitchState::Engaged {
        return None;
    }
    let scope = match k.scope {
        KillSwitchScope::Session => KillScope::Session,
        KillSwitchScope::Decoy => KillScope::Decoy,
        KillSwitchScope::Sensor => KillScope::Sensor,
        KillSwitchScope::SensorGroup => KillScope::SensorGroup,
        KillSwitchScope::TwinFarm => KillScope::TwinFarm,
        KillSwitchScope::Global => KillScope::Global,
    };
    let over = scope == KillScope::Session
        && now
            .duration_since(k.engaged_at)
            .is_some_and(|age| age > SESSION_KILL_TTL);
    (!over).then(|| KillEntry {
        id: k.id.to_string(),
        scope,
        target: k.target.clone(),
    })
}

/// Signs and publishes the list of engaged kill switches ([`KillList`]), and records on each
/// switch the first list that carries its state. Returns the publication. With `if_older`, a
/// published list younger than that is returned instead. The list never depends on the rest of
/// the fleet being valid.
pub async fn publish_kill_switches(
    ctx: &Ctx,
    if_older: Option<Duration>,
) -> Result<Published, ApiError> {
    publish_kill_list(ctx, if_older, 0).await
}

/// [`publish_kill_switches`], with a generation of at least `floor`.
async fn publish_kill_list(
    ctx: &Ctx,
    if_older: Option<Duration>,
    floor: u64,
) -> Result<Published, ApiError> {
    let locks = ctx.port::<FleetLocks>()?;
    let _one = locks.kill_list.lock().await;
    let switches = ctx.port::<dyn Repository<KillSwitch>>()?;
    let repo = published_repo(ctx)?;
    let mut conflicts = 0;
    loop {
        // Read before the switches: see `publish`.
        let current = repo.get(KILL_KEY).await?;
        let now = ctx.now();
        if let (Some(age), Some(c)) = (if_older, &current)
            && apart(now, c.value.signed_at.unwrap_or(c.value.issued_at)) < age
        {
            return Ok(c.value.clone());
        }
        let all = switches.scan(SCAN).await?;
        let generation = current
            .as_ref()
            .map_or(1, |c| c.value.generation.saturating_add(1))
            .max(floor);
        let mut engaged: Vec<KillEntry> = all
            .iter()
            .filter_map(|(_, v)| kill_entry(&v.value, now))
            .collect();
        // Retired and deleted sensors that have not stopped yet.
        let mut retired = BTreeMap::new();
        for id in retire::stopping(ctx).await?.into_keys() {
            engaged.push(KillEntry {
                id: format!("retired-{id}"),
                scope: KillScope::Sensor,
                target: Some(id.clone()),
            });
            let first = current
                .as_ref()
                .and_then(|c| c.value.retired.get(&id).copied())
                .unwrap_or(generation);
            retired.insert(id, first);
        }
        let dated = signing_time(now, current.as_ref().map(|c| c.value.issued_at));
        let list = KillList {
            generation,
            issued_at: dated,
            engaged,
        };
        let doc = sign(ctx, KILL_SWITCH_KIND, &list).await?;
        let published = Published {
            generation,
            issued_at: dated,
            issued_by: ctx.principal().id.clone(),
            key_id: doc.key_id.clone(),
            documents: [("all".to_owned(), doc)].into_iter().collect(),
            catalogues: BTreeMap::new(),
            personas: BTreeMap::new(),
            release_files: BTreeMap::new(),
            stale_catalogues: Vec::new(),
            signed_at: Some(now),
            dated_at: None,
            left_out: Vec::new(),
            retired,
            history: Vec::new(),
        };
        let written = match current {
            Some(c) => repo.update(KILL_KEY, c.revision, published.clone()).await,
            None => repo.insert(KILL_KEY, published.clone()).await,
        };
        match written {
            Ok(_) => {
                // This list carries every switch as read: what an earlier one could not is
                // done.
                for (key, v) in all {
                    if v.value.kill_list_generation.is_some() && v.value.publication_error.is_none()
                    {
                        continue;
                    }
                    let mut next = v.value;
                    next.kill_list_generation.get_or_insert(generation);
                    next.publication_error = None;
                    if let Err(e) = switches.update(&key, v.revision, next).await {
                        tracing::warn!(switch = %key, error = %e, "kill-list generation not recorded");
                    }
                }
                return Ok(published);
            }
            Err(StoreError::Conflict { .. } | StoreError::AlreadyExists) if conflicts < 3 => {
                conflicts += 1;
            }
            Err(e) => return Err(e.into()),
        }
    }
}

/// The signed kill list for a node: signed again when it is old, so that nodes can tell a
/// current list from a replayed one. There is one from the first pull on, empty if nothing was
/// ever switched.
pub async fn kill_list_document(ctx: &Ctx) -> Result<SignedDocument, ApiError> {
    let current = published_repo(ctx)?.get(KILL_KEY).await?;
    let published = match publish_kill_switches(ctx, Some(RESIGN_AFTER)).await {
        Ok(p) => p,
        Err(e) => {
            tracing::error!(error = %e, "kill list not signed again");
            current.ok_or(e)?.value
        }
    };
    published
        .documents
        .get("all")
        .cloned()
        .ok_or_else(|| ApiError::not_found("published document"))
}

/// Records what the calling node says about its kill list (best effort), and revokes the
/// credential of a retired sensor that says it stopped.
pub async fn note_node_report(ctx: &Ctx, generation: u64, status: &str) {
    let Some(node) = ctx.principal().node.as_ref().map(|n| n.label()) else {
        return;
    };
    let now = ctx.now();
    let written = async {
        let repo = ctx.port::<dyn Repository<NodeKillReport>>()?;
        let current = repo.get(&node).await?;
        if current.as_ref().is_some_and(|c| {
            c.value.generation == generation
                && c.value.status == status
                && now
                    .duration_since(c.value.reported_at)
                    .is_some_and(|d| d < REPORT_REFRESH)
        }) {
            return Ok(());
        }
        let report = NodeKillReport {
            node: node.clone(),
            generation,
            status: status.to_owned(),
            reported_at: now,
            stopped_document: current.as_ref().and_then(|c| c.value.stopped_document),
        };
        match current {
            Some(c) => repo.update(&node, c.revision, report).await?,
            None => repo.insert(&node, report).await?,
        };
        Ok::<(), ApiError>(())
    };
    if let Err(e) = written.await {
        tracing::warn!(%node, error = %e, "kill-list report of a node not recorded");
    }
    if let Err(e) = retire::revoke_if_stopped(ctx, generation, status).await {
        tracing::warn!(%node, error = %e, "credential of a retired sensor not revoked");
    }
}

/// Records what the calling node says it runs (best effort): the desired-state generation it
/// applies and its sessions in progress. A number it does not say keeps the one it said last,
/// with the time it said it.
pub async fn note_node_runtime(ctx: &Ctx, desired: Option<u64>, sessions: Option<u64>) {
    if desired.is_none() && sessions.is_none() {
        return;
    }
    let Some(node) = ctx.principal().node.as_ref().map(|n| n.label()) else {
        return;
    };
    let now = ctx.now();
    let written = async {
        let repo = ctx.port::<dyn Repository<NodeRuntimeReport>>()?;
        let current = repo.get(&node).await?;
        let mut next = current
            .as_ref()
            .map(|c| c.value.clone())
            .unwrap_or_default();
        next.node.clone_from(&node);
        let mut changed = false;
        let mut take = |held: &mut Option<Said>, said: Option<u64>| {
            let Some(value) = said else {
                return;
            };
            let fresh = held.is_some_and(|h| {
                h.value == value && now.duration_since(h.at).is_some_and(|d| d < REPORT_REFRESH)
            });
            if !fresh {
                *held = Some(Said { value, at: now });
                changed = true;
            }
        };
        take(&mut next.desired_generation, desired);
        take(&mut next.active_sessions, sessions);
        if !changed {
            return Ok(());
        }
        match current {
            Some(c) => repo.update(&node, c.revision, next).await?,
            None => repo.insert(&node, next).await?,
        };
        Ok::<(), ApiError>(())
    };
    if let Err(e) = written.await {
        tracing::warn!(%node, error = %e, "runtime report of a node not recorded");
    }
}

/// What is known about the nodes, to say which of them apply a switch.
#[derive(Debug)]
pub struct NodeView {
    now: Timestamp,
    /// Generation of the published list.
    published: u64,
    nodes: BTreeSet<String>,
    reports: BTreeMap<String, NodeKillReport>,
    /// Removed farm nodes that have not stopped: a name of theirs may be a new node's too.
    leaving: Vec<(String, Option<NodeKillReport>)>,
}

impl NodeView {
    /// The farm nodes and sensors of the fleet, the removed ones that have not stopped yet, and
    /// every farm node that reported.
    pub async fn load(ctx: &Ctx) -> Result<Self, ApiError> {
        let mut nodes: BTreeSet<String> = records::<FarmNode>(ctx)
            .await?
            .into_iter()
            .filter(|n| n.state != NodeState::Retired)
            .map(|n| format!("farm_node:{}", n.name))
            .collect();
        nodes.extend(
            records::<Sensor>(ctx)
                .await?
                .into_iter()
                .filter(|s| s.state != NodeState::Retired)
                .map(|s| format!("sensor:{}", s.id)),
        );
        nodes.extend(
            retire::live_credentials(ctx)
                .await?
                .into_keys()
                .map(|id| format!("sensor:{id}")),
        );
        let reports: BTreeMap<String, NodeKillReport> = ctx
            .port::<dyn Repository<NodeKillReport>>()?
            .scan(SCAN)
            .await?
            .into_iter()
            .map(|(_, v)| (v.value.node.clone(), v.value))
            .collect();
        nodes.extend(
            reports
                .keys()
                .filter(|k| k.starts_with("farm_node:"))
                .cloned(),
        );
        let published = published_repo(ctx)?
            .get(KILL_KEY)
            .await?
            .map_or(0, |p| p.value.generation);
        let leaving: Vec<(String, Option<NodeKillReport>)> = leaving::standing(ctx)
            .await?
            .into_iter()
            .map(|(_, v)| (format!("farm_node:{}", v.value.node), v.value.kill))
            .collect();
        // A removed node is listed once, as leaving, unless the name is a node's again.
        let registered: BTreeSet<String> = records::<FarmNode>(ctx)
            .await?
            .into_iter()
            .filter(|n| n.state != NodeState::Retired)
            .map(|n| format!("farm_node:{}", n.name))
            .collect();
        for (node, _) in &leaving {
            if !registered.contains(node) {
                nodes.remove(node);
            }
        }
        Ok(Self {
            now: ctx.now(),
            published,
            nodes,
            reports,
            leaving,
        })
    }

    /// `switch` with `nodes` filled in.
    pub fn of(&self, mut switch: KillSwitch) -> KillSwitch {
        let registered = self
            .nodes
            .iter()
            .map(|node| (node, self.reports.get(node), false));
        let going = self
            .leaving
            .iter()
            .map(|(node, report)| (node, report.as_ref(), true));
        switch.nodes = registered
            .chain(going)
            .map(|(node, report, leaving)| {
                let heard = report.is_some_and(|r| {
                    self.now
                        .duration_since(r.reported_at)
                        .is_none_or(|d| d < SILENT_AFTER)
                });
                let status = match report.map(|r| r.generation) {
                    // What it said once says nothing about what it does now.
                    _ if !heard => NodeApplicationStatus::Silent,
                    // A generation above the published one is from before a restore of the
                    // control plane and says nothing about this list.
                    Some(g) if g > self.published => NodeApplicationStatus::Ahead,
                    Some(g) if switch.kill_list_generation.is_some_and(|from| g >= from) => {
                        NodeApplicationStatus::Applied
                    }
                    _ => NodeApplicationStatus::Pending,
                };
                NodeApplication {
                    node: node.clone(),
                    status,
                    generation: report.map(|r| r.generation),
                    list_status: report.map(|r| r.status.clone()),
                    reported_at: report.map(|r| r.reported_at),
                    leaving,
                }
            })
            .collect();
        switch
    }
}

/// An engaged switch that covers `decoy` or holds one of its addresses.
pub async fn switch_covering(ctx: &Ctx, decoy: &Decoy) -> Result<Option<KillSwitch>, ApiError> {
    Ok(Holds::load(ctx).await?.stops_decoy(decoy).cloned())
}

/// Request to engage a kill switch.
#[derive(Clone, Debug, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct EngageKillSwitch {
    /// Scope.
    pub scope: KillSwitchScope,
    /// Target (required except for `twin_farm` and `global`).
    #[serde(default)]
    pub target: Option<String>,
    /// Why (1–1000 characters).
    pub reason: String,
}

async fn update_with_retry<R: Resource>(
    ctx: &Ctx,
    key: &str,
    f: impl Fn(&mut R) -> bool,
) -> Result<bool, ApiError> {
    let repo = repo_of::<R>(ctx)?;
    for _ in 0..3 {
        let Some(cur) = repo.get(key).await? else {
            return Ok(false);
        };
        let mut next = cur.value.clone();
        if !f(&mut next.spec) {
            return Ok(false);
        }
        next.meta.touch(ctx.now(), &ctx.principal().id);
        match repo.update(key, cur.revision, next).await {
            Ok(_) => return Ok(true),
            Err(StoreError::Conflict { .. }) => continue,
            Err(e) => return Err(e.into()),
        }
    }
    Err(ApiError::new(ErrorCode::Conflict).detail("the object kept changing; retry"))
}

/// A stored object a switch stops by changing its state.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Stopped {
    Decoy(String),
    Sensor(String),
    FarmNode(String),
}

impl Stopped {
    /// As kept in [`PriorState::object`] and `affected`.
    fn label(&self) -> String {
        match self {
            Stopped::Decoy(k) => format!("decoy:{k}"),
            Stopped::Sensor(k) => format!("sensor:{k}"),
            Stopped::FarmNode(k) => format!("farm_node:{k}"),
        }
    }

    fn of(label: &str) -> Option<Self> {
        let (kind, key) = label.split_once(':')?;
        let key = key.to_owned();
        match kind {
            "decoy" => Some(Stopped::Decoy(key)),
            "sensor" => Some(Stopped::Sensor(key)),
            "farm_node" => Some(Stopped::FarmNode(key)),
            _ => None,
        }
    }
}

fn pause(d: &mut Decoy) -> bool {
    if d.lifecycle.is_exposed() || d.lifecycle == LifecycleState::Approved {
        d.lifecycle = LifecycleState::Paused;
        true
    } else {
        false
    }
}

fn down(state: &mut NodeState) -> bool {
    if matches!(
        state,
        NodeState::Active | NodeState::Provisioning | NodeState::Draining
    ) {
        *state = NodeState::Down;
        true
    } else {
        false
    }
}

/// The stored fleet, as read before a switch changes it.
struct Stores {
    decoys: Vec<(String, Versioned<Stored<Decoy>>)>,
    sensors: Vec<(String, Versioned<Stored<Sensor>>)>,
    farm_nodes: Vec<(String, Versioned<Stored<FarmNode>>)>,
}

impl Stores {
    async fn read(ctx: &Ctx) -> Result<Self, ApiError> {
        Ok(Self {
            decoys: scan::<Decoy>(ctx).await?,
            sensors: scan::<Sensor>(ctx).await?,
            farm_nodes: scan::<FarmNode>(ctx).await?,
        })
    }

    /// Whether `k` stops `object`.
    fn covered(&self, k: &KillSwitch, object: &Stopped) -> bool {
        let sensors = self.sensors.iter().map(|(_, v)| &v.value.spec);
        match object {
            Stopped::Decoy(key) => self
                .decoys
                .iter()
                .find(|(k, _)| k == key)
                .is_some_and(|(_, d)| covers_decoy(k, &d.value.spec, sensors)),
            Stopped::Sensor(key) => self
                .sensors
                .iter()
                .find(|(k, _)| k == key)
                .is_some_and(|(_, s)| covers_sensor(k, &s.value.spec)),
            Stopped::FarmNode(_) => k.scope == KillSwitchScope::Global,
        }
    }

    /// What to say when nothing deployed is under `k`.
    fn nothing_covered(&self, k: &KillSwitch) -> Option<String> {
        if matches!(
            k.scope,
            KillSwitchScope::Session | KillSwitchScope::TwinFarm
        ) {
            return None;
        }
        let sensors = self.sensors.iter().map(|(_, v)| &v.value.spec);
        let sensor = sensors
            .clone()
            .any(|s| s.state != NodeState::Retired && covers_sensor(k, s));
        let decoy = self.decoys.iter().any(|(_, d)| {
            exposure::deployed(d.value.spec.lifecycle)
                && covers_decoy(k, &d.value.spec, sensors.clone())
        });
        (!sensor && !decoy).then(|| {
            "nothing deployed is covered by this switch now: it stops nothing until something \
             under it is deployed"
                .to_owned()
        })
    }

    /// Whether any sensor or decoy is in sensor group `group`.
    fn has_group(&self, group: &str) -> bool {
        self.sensors
            .iter()
            .any(|(_, s)| s.value.spec.group == group)
            || self
                .decoys
                .iter()
                .any(|(_, d)| d.value.spec.sensor_group == group)
    }

    /// The objects `k` changes, with the state each has now when the change would alter it.
    fn priors(&self, k: &KillSwitch) -> Vec<PriorState> {
        let target = k.target.as_deref().unwrap_or_default();
        let decoys = self.decoys.iter().filter(|(key, d)| match k.scope {
            KillSwitchScope::Global => true,
            KillSwitchScope::Decoy => key == target,
            KillSwitchScope::SensorGroup => d.value.spec.sensor_group == target,
            _ => false,
        });
        let mut out: Vec<PriorState> = decoys
            .filter(|(_, d)| pause(&mut d.value.spec.clone()))
            .map(|(key, d)| PriorState {
                object: Stopped::Decoy(key.clone()).label(),
                state: d.value.spec.lifecycle.as_str().to_owned(),
            })
            .collect();
        out.extend(
            self.sensors
                .iter()
                .filter(|(key, _)| k.scope == KillSwitchScope::Sensor && key == target)
                .filter(|(_, s)| down(&mut s.value.spec.state.clone()))
                .map(|(key, s)| PriorState {
                    object: Stopped::Sensor(key.clone()).label(),
                    state: s.value.spec.state.as_str().to_owned(),
                }),
        );
        out.extend(
            self.farm_nodes
                .iter()
                .filter(|_| k.scope == KillSwitchScope::Global)
                .filter(|(_, n)| down(&mut n.value.spec.state.clone()))
                .map(|(key, n)| PriorState {
                    object: Stopped::FarmNode(key.clone()).label(),
                    state: n.value.spec.state.as_str().to_owned(),
                }),
        );
        out
    }
}

/// Rewrites a switch's record with `edit`, whoever else wrote it meanwhile.
async fn edit_switch(
    ctx: &Ctx,
    key: &str,
    edit: impl Fn(&mut KillSwitch),
) -> Result<Versioned<KillSwitch>, ApiError> {
    let repo = ctx.port::<dyn Repository<KillSwitch>>()?;
    for _ in 0..3 {
        let cur = repo
            .get(key)
            .await?
            .ok_or_else(|| ApiError::not_found("kill switch"))?;
        let mut next = cur.value;
        edit(&mut next);
        match repo.update(key, cur.revision, next).await {
            Ok(v) => return Ok(v),
            Err(StoreError::Conflict { .. }) => continue,
            Err(e) => return Err(e.into()),
        }
    }
    Err(ApiError::new(ErrorCode::Conflict).detail("the object kept changing; retry"))
}

/// Publishes the kill list and the desired state after a switch changed; returns why each
/// could not be.
async fn publish_change(ctx: &Ctx) -> (Option<String>, Option<String>) {
    // The list first: it reaches nodes whatever the desired state looks like.
    let list = publish_kill_switches(ctx, None).await.err().map(|e| {
        tracing::error!(error = %e, "kill-switch list not published");
        e.to_string()
    });
    let desired = publish(ctx).await.err().map(|e| {
        tracing::warn!(error = %e, "desired state not published after a kill switch change");
        e.to_string()
    });
    (list, desired)
}

/// What a kill switch says from being stored until its notification is queued.
const NOT_TOLD_YET: &str = "the notification was not queued yet";

/// Notifies operators of a change of a switch that is already recorded. A notification that
/// could not be queued is said on the switch, so that whoever changed it knows that nobody was
/// told; it stops nothing else.
async fn tell(ctx: &Ctx, mut stored: Versioned<KillSwitch>) -> Versioned<KillSwitch> {
    // What receivers are sent does not speak of itself.
    let mut message = stored.value.clone();
    message.notification_failure = None;
    message.notification = None;
    let failure = match ctx.port::<dyn KillSwitchNotifier>() {
        Ok(n) => n.notify(&message).await.err().map(|e| {
            tracing::error!(error = %e, id = %message.id, "kill-switch notification not queued");
            "the notification could not be queued".to_owned()
        }),
        Err(_) => Some("no notification channel is configured for kill switches".to_owned()),
    };
    let of = message.state;
    let note = KillNotification {
        of,
        state: if failure.is_some() {
            NotificationState::NotQueued
        } else {
            NotificationState::Queued
        },
        at: ctx.now(),
        detail: None,
        attempts: None,
    };
    let record = |k: &mut KillSwitch| {
        k.notification_failure = failure.clone();
        // The sender may have been faster: what it already says of this change stands.
        let told = k.notification.as_ref().is_some_and(|n| {
            n.of == of
                && matches!(
                    n.state,
                    NotificationState::Delivered | NotificationState::GivenUp
                )
        });
        if !told {
            k.notification = Some(note.clone());
        }
    };
    let key = message.id.to_string();
    match edit_switch(ctx, &key, record).await {
        Ok(v) => v,
        Err(e) => {
            tracing::error!(error = %e, id = %message.id, "notification state not recorded");
            record(&mut stored.value);
            stored
        }
    }
}

/// Whether the session store has `id`; `None` when it cannot say.
async fn known_session(ctx: &Ctx, id: SessionId) -> Option<bool> {
    let store = ctx.port::<dyn SessionStore>().ok()?;
    match store.get(id, 0).await {
        Ok(found) => Some(found.is_some()),
        Err(e) => {
            tracing::warn!(error = %e, "session lookup for a kill switch failed");
            None
        }
    }
}

/// Engages a kill switch: records it, publishes the kill list, changes the states it stops,
/// publishes the desired state and notifies. Once recorded it stays engaged; what could not be
/// done is returned in the switch.
pub async fn engage(ctx: &Ctx, body: EngageKillSwitch) -> Result<KillSwitch, ApiError> {
    let reason = body.reason.trim();
    if reason.is_empty() || reason.chars().count() > 1000 {
        return Err(ApiError::invalid_field(
            "reason",
            "give a reason of 1 to 1000 characters",
        ));
    }
    let needs_target = !matches!(
        body.scope,
        KillSwitchScope::TwinFarm | KillSwitchScope::Global
    );
    let target = body
        .target
        .as_deref()
        .map(str::trim)
        .filter(|t| !t.is_empty());
    if needs_target != target.is_some() {
        return Err(ApiError::invalid_field(
            "target",
            if needs_target {
                "required for this scope"
            } else {
                "not allowed for this scope"
            },
        ));
    }
    if target.is_some_and(|t| t.len() > 128) {
        return Err(ApiError::invalid_field("target", "at most 128 characters"));
    }
    let locks = ctx.port::<FleetLocks>()?;
    let _one = locks.switches.lock().await;
    let stores = Stores::read(ctx).await?;
    let t = target.unwrap_or_default();
    // A mistyped target would be a switch that stops nothing and looks as if it did.
    let mut unsure = None;
    match body.scope {
        KillSwitchScope::Session => {
            let id: SessionId = t
                .parse()
                .map_err(|_| ApiError::invalid_field("target", "not a session identifier"))?;
            match known_session(ctx, id).await {
                Some(true) => {}
                Some(false) => return Err(ApiError::not_found("session")),
                // The switch is worth more than the check.
                None => {
                    unsure = Some(
                        "the session store did not answer: whether this session exists is not \
                         known"
                            .to_owned(),
                    );
                }
            }
        }
        KillSwitchScope::Decoy if !stores.decoys.iter().any(|(k, _)| k == t) => {
            return Err(ApiError::not_found("decoy"));
        }
        KillSwitchScope::Sensor if !stores.sensors.iter().any(|(k, _)| k == t) => {
            return Err(ApiError::not_found("sensor"));
        }
        KillSwitchScope::SensorGroup if !stores.has_group(t) => {
            return Err(ApiError::not_found("sensor group"));
        }
        _ => {}
    }
    let mut switch = KillSwitch {
        id: crate::ids::KillSwitchId::generate(ctx.env()),
        scope: body.scope,
        target: target.map(str::to_owned),
        reason: reason.to_owned(),
        state: KillSwitchState::Engaged,
        engaged_by: ctx.principal().id.clone(),
        engaged_at: ctx.now(),
        affected: Vec::new(),
        notification_failure: None,
        notification: None,
        released_by: None,
        released_at: None,
        release_approval: None,
        previous: Vec::new(),
        kill_list_generation: None,
        publication_error: None,
        desired_state_error: None,
        not_changed: Vec::new(),
        notice: None,
        keep_paused: None,
        nodes: Vec::new(),
    };
    switch.notice = unsure.or_else(|| stores.nothing_covered(&switch));
    switch.previous = stores.priors(&switch);
    switch.affected = switch.previous.iter().map(|p| p.object.clone()).collect();
    ctx.audit(
        AuditEvent::object("kill_switch", switch.id)
            .after(&switch)
            .detail(json!({"scope": body.scope.as_str(), "target": switch.target})),
    )
    .await?;
    // Recorded before anything changes: the list, the desired state and a later release all
    // start from the record.
    let key = switch.id.to_string();
    // Until it is queued, the record says that nobody was told: a server that stops right here
    // must not leave a switch that looks announced.
    switch.notification_failure = Some(NOT_TOLD_YET.to_owned());
    ctx.port::<dyn Repository<KillSwitch>>()?
        .insert(&key, switch.clone())
        .await?;
    announce(ctx, "a kill switch was engaged").await;
    let list_error = publish_kill_switches(ctx, None).await.err().map(|e| {
        tracing::error!(error = %e, "kill-switch list not published");
        e.to_string()
    });
    let mut not_changed = Vec::new();
    for p in &switch.previous {
        let done = match Stopped::of(&p.object) {
            Some(Stopped::Decoy(k)) => update_with_retry::<Decoy>(ctx, &k, pause).await,
            Some(Stopped::Sensor(k)) => {
                update_with_retry::<Sensor>(ctx, &k, |s| down(&mut s.state)).await
            }
            Some(Stopped::FarmNode(k)) => {
                update_with_retry::<FarmNode>(ctx, &k, |n| down(&mut n.state)).await
            }
            None => Ok(false),
        };
        if let Err(e) = done {
            not_changed.push(crate::error::clip(
                &format!("{} not stopped: {e}", p.object),
                300,
            ));
        }
    }
    let desired_error = publish(ctx).await.err().map(|e| {
        tracing::warn!(error = %e, "desired state not published after a kill switch");
        crate::error::clip(&e.to_string(), 1000)
    });
    let stored = edit_switch(ctx, &key, |k| {
        k.publication_error = list_error.clone();
        k.desired_state_error = desired_error.clone();
        k.not_changed = not_changed.clone();
    })
    .await?;
    let stored = tell(ctx, stored).await;
    Ok(NodeView::load(ctx).await?.of(stored.value))
}

/// Puts back the states a released switch had changed, except the decoys `keep` leaves
/// paused. A state another engaged switch still covers stays, and that switch takes over
/// putting it back. Returns what was restored and what could not be: nothing here stops the
/// publication of the release.
async fn restore(
    ctx: &Ctx,
    released: &KillSwitch,
    keep: &KeepPaused,
) -> (Vec<String>, Vec<String>) {
    let mut restored = Vec::new();
    let mut failed = Vec::new();
    let failure = |object: &str, e: &ApiError| {
        crate::error::clip(&format!("{object} not restored: {e}"), 300)
    };
    if released.previous.is_empty() {
        return (restored, failed);
    }
    let read =
        async { Ok::<_, ApiError>((engaged_switches(ctx).await?, Stores::read(ctx).await?)) };
    let (engaged, stores) = match read.await {
        Ok(read) => read,
        Err(e) => {
            failed.extend(released.previous.iter().map(|p| failure(&p.object, &e)));
            return (restored, failed);
        }
    };
    for p in &released.previous {
        let Some(object) = Stopped::of(&p.object) else {
            continue;
        };
        if let Stopped::Decoy(k) = &object
            && keep.keeps(k)
        {
            continue;
        }
        if let Some(other) = engaged.iter().find(|k| stores.covered(k, &object)) {
            let taken = edit_switch(ctx, &other.id.to_string(), |k| {
                if !k.previous.iter().any(|x| x.object == p.object) {
                    k.previous.push(p.clone());
                }
            })
            .await;
            if let Err(e) = taken {
                failed.push(failure(&p.object, &e));
            }
            continue;
        }
        // Only an object still in the state the switch put it in goes back.
        let back = match &object {
            Stopped::Decoy(k) => restore_decoy(ctx, k, &p.state).await,
            Stopped::Sensor(k) => {
                let to = node_state(&p.state);
                update_with_retry::<Sensor>(ctx, k, |s| up(&mut s.state, to)).await
            }
            Stopped::FarmNode(k) => {
                let to = node_state(&p.state);
                update_with_retry::<FarmNode>(ctx, k, |n| up(&mut n.state, to)).await
            }
        };
        match back {
            Ok(true) => restored.push(p.object.clone()),
            Ok(false) => {}
            Err(e) => failed.push(failure(&p.object, &e)),
        }
    }
    (restored, failed)
}

/// The node state spelled `s` that a switch may have replaced.
fn node_state(s: &str) -> Option<NodeState> {
    [
        NodeState::Active,
        NodeState::Provisioning,
        NodeState::Draining,
    ]
    .into_iter()
    .find(|n| n.as_str() == s)
}

fn up(state: &mut NodeState, to: Option<NodeState>) -> bool {
    match to {
        Some(to) if *state == NodeState::Down => {
            *state = to;
            true
        }
        _ => false,
    }
}

async fn restore_decoy(ctx: &Ctx, key: &str, to: &str) -> Result<bool, ApiError> {
    let Some(to) = [
        LifecycleState::Approved,
        LifecycleState::Active,
        LifecycleState::Burned,
        LifecycleState::Rotating,
    ]
    .into_iter()
    .find(|l| l.as_str() == to) else {
        return Ok(false);
    };
    let Some(cur) = repo_of::<Decoy>(ctx)?.get(key).await? else {
        return Ok(false);
    };
    if cur.value.spec.lifecycle != LifecycleState::Paused {
        return Ok(false);
    }
    if to.is_exposed() {
        // As when a person resumes it: the world its persona claims must still be allowed.
        let persona = load::<Persona>(ctx, &cur.value.spec.persona.to_string()).await?;
        crate::modules::world::ensure_deployable(ctx, &[&persona.value.spec]).await?;
    }
    update_with_retry::<Decoy>(ctx, key, |d| {
        let stopped = d.lifecycle == LifecycleState::Paused;
        if stopped {
            d.lifecycle = to;
        }
        stopped
    })
    .await
}

/// What a `killswitch.release` request may say (and what the server adds to it).
#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct ReleaseChange {
    /// Decoys the release leaves paused.
    #[serde(default)]
    keep_paused: KeepPaused,
    /// Written by the server: what comes back.
    #[serde(default)]
    #[allow(dead_code)]
    restores: Vec<String>,
}

/// `names`, at most twenty of them spelled out.
fn some_of(names: &[String]) -> String {
    let mut out = names
        .iter()
        .take(20)
        .cloned()
        .collect::<Vec<_>>()
        .join(", ");
    if names.len() > 20 {
        out.push_str(&format!(" and {} more", names.len().saturating_sub(20)));
    }
    if names.is_empty() {
        out.push_str("nothing");
    }
    out
}

/// The switch `id`, engaged and releasable.
async fn releasable(ctx: &Ctx, id: &str) -> Result<Versioned<KillSwitch>, ApiError> {
    let v = ctx
        .port::<dyn Repository<KillSwitch>>()?
        .get(id)
        .await?
        .ok_or_else(|| ApiError::not_found("kill switch"))?;
    if v.value.state != KillSwitchState::Engaged {
        return Err(ApiError::new(ErrorCode::Conflict).detail("the kill switch is not engaged"));
    }
    if v.value.scope == KillSwitchScope::Session {
        return Err(ApiError::new(ErrorCode::PolicyViolation)
            .detail("session kill switches are one-shot; nothing to release"));
    }
    Ok(v)
}

/// Every decoy of `ids` is one the switch paused.
fn check_keep(k: &KillSwitch, keep: &KeepPaused) -> Result<(), ApiError> {
    let unknown = keep.decoys.iter().find(|id| {
        let object = Stopped::Decoy((*id).clone()).label();
        !k.previous.iter().any(|p| p.object == object)
    });
    match unknown {
        Some(id) => Err(ApiError::invalid_field(
            "decoys",
            format!(
                "the switch did not pause decoy `{}`",
                crate::error::clip(id, 64)
            ),
        )),
        None => Ok(()),
    }
}

/// Leaves decoys of an engaged switch paused when it is released. Only ever keeps more
/// stopped, so one person may do it.
pub async fn keep_paused(ctx: &Ctx, id: &str, keep: KeepPaused) -> Result<KillSwitch, ApiError> {
    if keep.decoys.len() > 10_000 {
        return Err(ApiError::invalid_field("decoys", "at most 10000"));
    }
    let locks = ctx.port::<FleetLocks>()?;
    let _one = locks.switches.lock().await;
    let cur = releasable(ctx, id).await?;
    check_keep(&cur.value, &keep)?;
    ctx.audit(
        AuditEvent::object("kill_switch", cur.value.id)
            .action("fleet.kill_switch.keep_paused")
            .detail(json!({"keep_paused": keep})),
    )
    .await?;
    let stored = edit_switch(ctx, id, |k| {
        k.keep_paused.get_or_insert_default().add(&keep);
    })
    .await?;
    Ok(NodeView::load(ctx).await?.of(stored.value))
}

/// The highest believable list generation a node reports, and the published one.
async fn generations(ctx: &Ctx) -> Result<(u64, u64), ApiError> {
    let now = u64::try_from(ctx.now().unix_seconds()).unwrap_or(0);
    let most = now.saturating_add(GENERATION_SLACK);
    let reports = ctx
        .port::<dyn Repository<NodeKillReport>>()?
        .scan(SCAN)
        .await?;
    // A leaving node's reports are kept with its removal.
    let leaving = leaving::standing(ctx).await?;
    let highest = reports
        .into_iter()
        .map(|(_, v)| v.value.generation)
        .chain(
            leaving
                .into_iter()
                .filter_map(|(_, v)| v.value.kill.map(|k| k.generation)),
        )
        .filter(|g| *g <= most)
        .max()
        .unwrap_or(0);
    let published = published_repo(ctx)?
        .get(KILL_KEY)
        .await?
        .map_or(0, |p| p.value.generation);
    Ok((highest, published))
}

async fn prepare_generation(ctx: &Ctx) -> Result<Prepared, ApiError> {
    let (highest, published) = generations(ctx).await?;
    if highest <= published {
        return Err(ApiError::new(ErrorCode::PolicyViolation)
            .detail("no node reports a list newer than the published one"));
    }
    Ok(Prepared {
        object_revision: 0,
        change: json!({}),
        summary: format!(
            "after a restore of the control plane: publish past what the nodes have (a node \
             reports list {highest}, the published one is {published}). Kill switches engaged \
             after the restored backup and not engaged again are released."
        ),
    })
}

async fn execute_generation(ctx: &Ctx, req: &ApprovalRequest) -> Result<Value, ApiError> {
    let locks = ctx.port::<FleetLocks>()?;
    let _one = locks.switches.lock().await;
    let (highest, published) = generations(ctx).await?;
    // Past every counter a node can have seen: earlier ones counted up from one, or from the
    // time of an earlier run of this.
    let floor = u64::try_from(ctx.now().unix_seconds())
        .unwrap_or(0)
        .max(highest.saturating_add(1))
        .max(published.saturating_add(1));
    ctx.audit(
        AuditEvent::object("kill_switch", GENERATION_OBJECT)
            .action("fleet.generation.advance")
            .approval(req.id)
            .detail(json!({"to": floor, "highest_reported": highest, "published": published})),
    )
    .await?;
    let list = publish_kill_list(ctx, None, floor).await?;
    let desired = publish_past(ctx, floor, None).await;
    Ok(json!({
        "generation": list.generation,
        "desired_state_generation": desired.as_ref().ok().map(|p| p.generation),
        "desired_state_error": desired.err().map(|e| e.to_string()),
    }))
}

/// Executes `killswitch.release`.
pub struct ReleaseExecutor;

impl ApprovalExecutor for ReleaseExecutor {
    fn prepare<'a>(
        &'a self,
        ctx: &'a Ctx,
        object_id: &'a str,
        change: &'a Value,
    ) -> BoxFuture<'a, Result<Prepared, ApiError>> {
        Box::pin(async move {
            if object_id == GENERATION_OBJECT {
                return prepare_generation(ctx).await;
            }
            let v = releasable(ctx, object_id).await?;
            let asked = if change.is_null() {
                ReleaseChange::default()
            } else {
                parse_change::<ReleaseChange>(change, "{\"keep_paused\"?: {\"all\"|\"decoys\"}}")?
            };
            check_keep(&v.value, &asked.keep_paused)?;
            let mut keep = v.value.keep_paused.clone().unwrap_or_default();
            keep.add(&asked.keep_paused);
            let engaged = engaged_switches(ctx).await?;
            let stores = Stores::read(ctx).await?;
            let (mut restores, mut stays) = (Vec::new(), Vec::new());
            for p in &v.value.previous {
                let Some(object) = Stopped::of(&p.object) else {
                    continue;
                };
                let kept = matches!(&object, Stopped::Decoy(k) if keep.keeps(k));
                let covered = engaged
                    .iter()
                    .any(|k| k.id != v.value.id && stores.covered(k, &object));
                if kept || covered {
                    stays.push(p.object.clone());
                } else {
                    restores.push(p.object.clone());
                }
            }
            let summary = format!(
                "release kill switch {} ({}{}); comes back: {}; stays stopped: {}",
                v.value.id,
                v.value.scope.as_str(),
                v.value
                    .target
                    .as_deref()
                    .map(|t| format!(" {t}"))
                    .unwrap_or_default(),
                some_of(&restores),
                some_of(&stays),
            );
            Ok(Prepared {
                object_revision: v.revision,
                change: json!({"keep_paused": asked.keep_paused, "restores": restores}),
                summary,
            })
        })
    }

    fn execute<'a>(
        &'a self,
        ctx: &'a Ctx,
        req: &'a ApprovalRequest,
    ) -> BoxFuture<'a, Result<Value, ApiError>> {
        Box::pin(async move {
            if req.object_id == GENERATION_OBJECT {
                return execute_generation(ctx, req).await;
            }
            let asked =
                parse_change::<ReleaseChange>(&req.change, "{\"keep_paused\"?, \"restores\"?}")?;
            let locks = ctx.port::<FleetLocks>()?;
            let _one = locks.switches.lock().await;
            let repo = ctx.port::<dyn Repository<KillSwitch>>()?;
            let cur = repo
                .get(&req.object_id)
                .await?
                .ok_or_else(|| ApiError::not_found("kill switch"))?;
            // What was approved (the switch, its scope and target) never changes; the rest of
            // the record is bookkeeping, so its revision says nothing.
            if cur.value.state != KillSwitchState::Engaged {
                return Err(ApiError::new(ErrorCode::ApprovalStale));
            }
            let mut keep = cur.value.keep_paused.clone().unwrap_or_default();
            keep.add(&asked.keep_paused);
            let mut next = cur.value.clone();
            next.state = KillSwitchState::Released;
            next.released_by = Some(ctx.principal().id.clone());
            next.released_at = Some(ctx.now());
            next.release_approval = Some(req.id);
            next.kill_list_generation = None;
            next.notice = None;
            next.keep_paused = (keep != KeepPaused::default()).then(|| keep.clone());
            ctx.audit(
                AuditEvent::object("kill_switch", next.id)
                    .before(&cur.value)
                    .after(&next)
                    .approval(req.id)
                    .action("fleet.kill_switch.release"),
            )
            .await?;
            next.notification_failure = Some(NOT_TOLD_YET.to_owned());
            next.notification = None;
            repo.update(&req.object_id, cur.revision, next.clone())
                .await
                .map_err(|e| match e {
                    StoreError::Conflict { .. } => ApiError::new(ErrorCode::ApprovalStale),
                    e => e.into(),
                })?;
            announce(ctx, "a kill switch was released").await;
            let (restored, not_restored) = restore(ctx, &next, &keep).await;
            let (list_error, desired_error) = publish_change(ctx).await;
            let desired_error = desired_error.map(|e| crate::error::clip(&e, 1000));
            let stored = edit_switch(ctx, &req.object_id, |k| {
                k.publication_error = list_error.clone();
                k.desired_state_error = desired_error.clone();
                k.not_changed = not_restored.clone();
            })
            .await?;
            let told = tell(ctx, stored).await.value;
            let mut out = json!({
                "released": next.id,
                "restored": restored,
                "not_restored": not_restored,
                "publication_error": list_error,
                "desired_state_error": desired_error,
            });
            if let Some(why) = told.notification_failure {
                out["notification_failure"] = json!(why);
            }
            Ok(out)
        })
    }
}

/// What `decoy.exposure` proposes: any of these, together.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ExposureChange {
    #[serde(default)]
    exposure: Option<ExposureClass>,
    #[serde(default)]
    addresses: Option<Vec<std::net::IpAddr>>,
    #[serde(default)]
    profiles: Option<Vec<ProfileBinding>>,
    #[serde(default)]
    sensor_group: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EgressChange {
    egress: EgressPolicy,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TwinChange {
    twin_policy: TwinQualificationPolicy,
}

fn parse_change<T: serde::de::DeserializeOwned>(
    change: &Value,
    shape: &str,
) -> Result<T, ApiError> {
    T::deserialize(change).map_err(|e| {
        ApiError::new(ErrorCode::ValidationFailed).field(FieldProblem::new(
            Location::Body,
            "change",
            format!(
                "expected {shape}: {}",
                crate::error::clip(&e.to_string(), 160)
            ),
        ))
    })
}

/// Executes the decoy changes that need two persons.
pub struct DecoyChangeExecutor(pub ApprovalKind);

impl DecoyChangeExecutor {
    /// Applies the change to `d`; returns a summary. Errors when the change is pointless.
    fn apply(&self, d: &mut Decoy, change: &Value, internal: &[IpNet]) -> Result<String, ApiError> {
        match self.0 {
            ApprovalKind::DecoyExposure => {
                let c: ExposureChange = parse_change(
                    change,
                    "{\"exposure\": <exposure class>, \"addresses\"?, \"profiles\"?, \"sensor_group\"?}",
                )?;
                let mut next = d.clone();
                if let Some(e) = c.exposure {
                    next.exposure = e;
                }
                if let Some(a) = c.addresses {
                    next.addresses = a;
                }
                if let Some(p) = c.profiles {
                    next.profiles = p;
                }
                if let Some(g) = c.sensor_group {
                    next.sensor_group = g;
                }
                if next == *d {
                    return Err(ApiError::new(ErrorCode::PolicyViolation)
                        .detail("the decoy already has this exposure"));
                }
                if !exposure::needs_exposure_approval(d, &next, internal) {
                    return Err(ApiError::new(ErrorCode::PolicyViolation).detail(
                        "only internet-facing exposure needs approval; change it directly",
                    ));
                }
                *d = next;
                Ok(format!(
                    "expose decoy {} as {}: {} addresses, {} profiles, sensor group {}",
                    d.id,
                    d.exposure.as_str(),
                    d.addresses.len(),
                    d.profiles.len(),
                    crate::error::clip(&d.sensor_group, 64),
                ))
            }
            ApprovalKind::EgressPolicy => {
                let c: EgressChange = parse_change(change, "{\"egress\": <egress policy>}")?;
                if c.egress == d.egress {
                    return Err(ApiError::new(ErrorCode::PolicyViolation)
                        .detail("the egress policy is unchanged"));
                }
                d.egress = c.egress;
                Ok(format!(
                    "change egress policy of decoy {} to {}",
                    d.id,
                    d.egress.mode.as_str()
                ))
            }
            ApprovalKind::TwinPolicy => {
                let c: TwinChange =
                    parse_change(change, "{\"twin_policy\": <twin qualification policy>}")?;
                if c.twin_policy == d.twin_policy {
                    return Err(ApiError::new(ErrorCode::PolicyViolation)
                        .detail("the twin policy is unchanged"));
                }
                d.twin_policy = c.twin_policy;
                Ok(format!("change twin policy of decoy {}", d.id))
            }
            // Registered only for the three decoy kinds.
            _ => Err(ApiError::internal()),
        }
    }
}

impl ApprovalExecutor for DecoyChangeExecutor {
    fn prepare<'a>(
        &'a self,
        ctx: &'a Ctx,
        object_id: &'a str,
        change: &'a Value,
    ) -> BoxFuture<'a, Result<Prepared, ApiError>> {
        Box::pin(async move {
            if self.0 == ApprovalKind::DecoyExposure && object_id == ranges::OBJECT {
                return ranges::prepare(ctx, change).await;
            }
            let v = load::<Decoy>(ctx, object_id).await?;
            let mut d = v.value.spec.clone();
            let summary = self.apply(&mut d, change, &ranges::internal_ranges(ctx).await?)?;
            d.validate(ctx)?;
            super::check_references(ctx, &d).await?;
            Holds::load(ctx)
                .await?
                .check_decoy(Some(&v.value.spec), &d)?;
            Ok(Prepared {
                object_revision: v.revision,
                change: change.clone(),
                summary,
            })
        })
    }

    fn execute<'a>(
        &'a self,
        ctx: &'a Ctx,
        req: &'a ApprovalRequest,
    ) -> BoxFuture<'a, Result<Value, ApiError>> {
        Box::pin(async move {
            if self.0 == ApprovalKind::DecoyExposure && req.object_id == ranges::OBJECT {
                return ranges::execute(ctx, req).await;
            }
            let repo = repo_of::<Decoy>(ctx)?;
            let cur = repo
                .get(&req.object_id)
                .await?
                .ok_or_else(|| ApiError::not_found("decoy"))?;
            if cur.revision != req.object_revision {
                return Err(ApiError::new(ErrorCode::ApprovalStale)
                    .detail("the decoy changed after the request; file a new request"));
            }
            let mut next = cur.value.clone();
            self.apply(
                &mut next.spec,
                &req.change,
                &ranges::internal_ranges(ctx).await?,
            )?;
            if let Some(scope) = self.0.scope() {
                next.spec.approvals.push(Approval {
                    approver: req.requested_by.clone(),
                    scope,
                    at: req.requested_at,
                    comment: Some(crate::error::clip(&req.reason, 500)),
                });
                if let (Some(by), Some(at)) = (&req.decided_by, req.decided_at) {
                    next.spec.approvals.push(Approval {
                        approver: by.clone(),
                        scope,
                        at,
                        comment: req.decision_comment.clone(),
                    });
                }
            }
            next.spec.validate(ctx)?;
            super::check_references(ctx, &next.spec).await?;
            // No engage runs between the check and the write.
            let locks = ctx.port::<FleetLocks>()?;
            let ordered = locks.switches.lock().await;
            Holds::load(ctx)
                .await?
                .check_decoy(Some(&cur.value.spec), &next.spec)?;
            next.meta.touch(ctx.now(), &ctx.principal().id);
            let reaches_nodes = exposure::deployed(next.spec.lifecycle);
            ctx.audit(
                AuditEvent::object("decoy", &req.object_id)
                    .before(&cur.value)
                    .after(&next)
                    .approval(req.id)
                    .action(&format!("fleet.{}", self.0.as_str())),
            )
            .await?;
            repo.update(&req.object_id, cur.revision, next)
                .await
                .map_err(|e| match e {
                    StoreError::Conflict { .. } => ApiError::new(ErrorCode::ApprovalStale),
                    e => e.into(),
                })?;
            drop(ordered);
            let (publication, mut publication_error) = if reaches_nodes {
                exposure::publish(ctx).await
            } else {
                (None, None)
            };
            if publication_error.is_none() {
                publication_error = publication
                    .as_ref()
                    .and_then(|p| p.why_left_out(&req.object_id));
            }
            Ok(json!({
                "decoy": req.object_id,
                "generation": publication.map(|p| p.generation),
                "publication_error": publication_error,
            }))
        })
    }
}
