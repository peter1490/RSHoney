//! Desired state (assemble, validate, version, sign, publish), node pull, kill switches and the
//! two-person executors of the fleet.

use std::collections::BTreeSet;
use std::sync::Arc;

use rsh_base::BoxFuture;
use rsh_core::Timestamp;
use rsh_core::fleet::signing::{DESIRED_STATE_KIND, SignedDocument};
use rsh_core::fleet::{
    Approval, Decoy, DesiredState, EgressPolicy, FarmNode, LifecycleState, NodeState, Sensor,
    TwinPoolSpec, TwinQualificationPolicy,
};
use rsh_core::vocab::ExposureClass;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::model::{
    KillSwitch, KillSwitchNotifier, KillSwitchScope, KillSwitchState, Published, Signer,
};
use crate::app::Ctx;
use crate::audit::AuditEvent;
use crate::authz::approvals::{ApprovalExecutor, ApprovalKind, ApprovalRequest, Prepared};
use crate::error::{ApiError, ErrorCode, FieldProblem, Location};
use crate::modules::shared::{Resource, Stored, repo_of};
use crate::store::{Repository, StoreError, Versioned};

/// Kind of the signed kill-switch document.
pub const KILL_SWITCH_KIND: &str = "rshoney.kill-switches.v1";
/// Key of the published desired state.
pub const DESIRED_KEY: &str = "desired_state";
/// Key of the published kill-switch list.
pub const KILL_KEY: &str = "kill_switches";
const SCAN: usize = 100_000;

async fn scan<R: Resource>(ctx: &Ctx) -> Result<Vec<(String, Versioned<Stored<R>>)>, ApiError> {
    Ok(repo_of::<R>(ctx)?.scan(SCAN).await?)
}

/// The desired state the stores describe now (generation 0, unsigned).
pub async fn assemble(ctx: &Ctx) -> Result<DesiredState, ApiError> {
    let decoys = scan::<Decoy>(ctx)
        .await?
        .into_iter()
        .map(|(_, v)| v.value.spec)
        .filter(|d| !matches!(d.lifecycle, LifecycleState::Draft | LifecycleState::Retired))
        .collect();
    let sensors = scan::<Sensor>(ctx)
        .await?
        .into_iter()
        .map(|(_, v)| v.value.spec)
        .filter(|s| s.state != NodeState::Retired)
        .collect();
    let farm_nodes = scan::<FarmNode>(ctx)
        .await?
        .into_iter()
        .map(|(_, v)| v.value.spec)
        .filter(|n| n.state != NodeState::Retired)
        .collect();
    let twin_pools = scan::<TwinPoolSpec>(ctx)
        .await?
        .into_iter()
        .map(|(_, v)| v.value.spec)
        .collect();
    Ok(DesiredState {
        generation: 0,
        issued_at: ctx.now(),
        decoys,
        sensors,
        farm_nodes,
        twin_pools,
    })
}

/// A validation finding of the desired state.
#[derive(Clone, Debug, Serialize, schemars::JsonSchema)]
pub struct FleetFinding {
    /// Code (`address_conflict`, `exposure_not_approved`…).
    pub code: rsh_core::fleet::FleetIssueCode,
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
    }
}

async fn sign(ctx: &Ctx, kind: &str, value: &impl Serialize) -> Result<SignedDocument, ApiError> {
    let signer = ctx.port::<dyn Signer>()?;
    let payload = serde_json::to_value(value).map_err(|_| ApiError::internal())?;
    signer.sign(kind, &payload).await.map_err(|e| {
        tracing::error!(error = %e, "signing failed");
        ApiError::unavailable().detail("the signing service is unavailable")
    })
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
    /// Audiences with a document (`farm`, `group:<name>`).
    pub audiences: Vec<String>,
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
        }
    }
}

/// Validates, versions, signs and publishes the desired state.
pub async fn publish(ctx: &Ctx) -> Result<Published, ApiError> {
    let mut state = assemble(ctx).await?;
    let now = ctx.now();
    let issues = findings(&state, now);
    if !issues.is_empty() {
        return Err(ApiError::new(ErrorCode::PolicyViolation)
            .detail("the desired state does not validate; nothing was published")
            .fields(issues.into_iter().take(200).map(|i| {
                FieldProblem::new(
                    Location::Body,
                    i.path,
                    format!("{}: {}", i.code.as_str(), i.message),
                )
            })));
    }
    let repo = published_repo(ctx)?;
    let current = repo.get(DESIRED_KEY).await?;
    state.generation = current
        .as_ref()
        .map(|c| c.value.generation.saturating_add(1))
        .unwrap_or(1);
    state.issued_at = now;
    let mut documents = std::collections::BTreeMap::new();
    documents.insert(
        "farm".to_owned(),
        sign(ctx, DESIRED_STATE_KIND, &state).await?,
    );
    let groups: BTreeSet<&str> = state.sensors.iter().map(|s| s.group.as_str()).collect();
    for g in groups {
        let doc = sign(ctx, DESIRED_STATE_KIND, &for_group(&state, g)).await?;
        documents.insert(format!("group:{g}"), doc);
    }
    let published = Published {
        generation: state.generation,
        issued_at: now,
        issued_by: ctx.principal().id.clone(),
        key_id: ctx.port::<dyn Signer>()?.key_id(),
        documents,
    };
    ctx.audit_write(
        AuditEvent::object("desired_state", state.generation)
            .action("fleet.desired_state.publish")
            .after(&state)
            .detail(json!({"generation": state.generation, "decoys": state.decoys.len()})),
    )
    .await?;
    match current {
        Some(c) => {
            repo.update(DESIRED_KEY, c.revision, published.clone())
                .await?
        }
        None => repo.insert(DESIRED_KEY, published.clone()).await?,
    };
    Ok(published)
}

/// Payload of the kill-switch document.
#[derive(Clone, Debug, Serialize, Deserialize, schemars::JsonSchema)]
pub struct KillSwitchList {
    /// Generation.
    pub generation: u64,
    /// Issue time.
    pub issued_at: Timestamp,
    /// Engaged switches.
    pub engaged: Vec<KillSwitch>,
}

/// Signs and publishes the list of engaged kill switches.
pub async fn publish_kill_switches(ctx: &Ctx) -> Result<(), ApiError> {
    let switches = ctx.port::<dyn Repository<KillSwitch>>()?.scan(SCAN).await?;
    let repo = published_repo(ctx)?;
    let current = repo.get(KILL_KEY).await?;
    let generation = current
        .as_ref()
        .map(|c| c.value.generation.saturating_add(1))
        .unwrap_or(1);
    let list = KillSwitchList {
        generation,
        issued_at: ctx.now(),
        engaged: switches
            .into_iter()
            .map(|(_, v)| v.value)
            .filter(|k| k.state == KillSwitchState::Engaged)
            .collect(),
    };
    let doc = sign(ctx, KILL_SWITCH_KIND, &list).await?;
    let published = Published {
        generation,
        issued_at: list.issued_at,
        issued_by: ctx.principal().id.clone(),
        key_id: doc.key_id.clone(),
        documents: [("all".to_owned(), doc)].into_iter().collect(),
    };
    match current {
        Some(c) => repo.update(KILL_KEY, c.revision, published).await?,
        None => repo.insert(KILL_KEY, published).await?,
    };
    Ok(())
}

/// The document a node pulls.
pub async fn node_document(
    ctx: &Ctx,
    key: &str,
    audience: &str,
) -> Result<SignedDocument, ApiError> {
    let p = published_repo(ctx)?
        .get(key)
        .await?
        .ok_or_else(|| ApiError::not_found("published document"))?;
    p.value
        .documents
        .get(audience)
        .cloned()
        .ok_or_else(|| ApiError::not_found("published document"))
}

/// An engaged switch covering `decoy`.
pub async fn switch_covering(ctx: &Ctx, decoy: &Decoy) -> Result<Option<KillSwitch>, ApiError> {
    let id = decoy.id.to_string();
    let switches = ctx.port::<dyn Repository<KillSwitch>>()?.scan(SCAN).await?;
    Ok(switches.into_iter().map(|(_, v)| v.value).find(|k| {
        k.state == KillSwitchState::Engaged
            && match k.scope {
                KillSwitchScope::Global => true,
                KillSwitchScope::Decoy => k.target.as_deref() == Some(id.as_str()),
                KillSwitchScope::SensorGroup => {
                    k.target.as_deref() == Some(decoy.sensor_group.as_str())
                }
                _ => false,
            }
    }))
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

/// Engages a kill switch: records it, applies its effects, notifies and republishes.
pub async fn engage(ctx: &Ctx, body: EngageKillSwitch) -> Result<Versioned<KillSwitch>, ApiError> {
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
    // Decide what changes before recording anything.
    let decoys = scan::<Decoy>(ctx).await?;
    let mut decoy_keys = Vec::new();
    let mut sensor_keys = Vec::new();
    let mut farm_keys = Vec::new();
    match body.scope {
        KillSwitchScope::Session => {
            if let Some(t) = target {
                t.parse::<rsh_core::SessionId>()
                    .map_err(|_| ApiError::invalid_field("target", "not a session identifier"))?;
            }
        }
        KillSwitchScope::Decoy => {
            let t = target.unwrap_or_default();
            if !decoys.iter().any(|(k, _)| k == t) {
                return Err(ApiError::not_found("decoy"));
            }
            decoy_keys.push(t.to_owned());
        }
        KillSwitchScope::Sensor => {
            let t = target.unwrap_or_default();
            if repo_of::<Sensor>(ctx)?.get(t).await?.is_none() {
                return Err(ApiError::not_found("sensor"));
            }
            sensor_keys.push(t.to_owned());
        }
        KillSwitchScope::SensorGroup => {
            let t = target.unwrap_or_default();
            decoy_keys.extend(
                decoys
                    .iter()
                    .filter(|(_, d)| d.value.spec.sensor_group == t)
                    .map(|(k, _)| k.clone()),
            );
        }
        KillSwitchScope::TwinFarm => {
            farm_keys.extend(scan::<FarmNode>(ctx).await?.into_iter().map(|(k, _)| k));
        }
        KillSwitchScope::Global => {
            decoy_keys.extend(decoys.iter().map(|(k, _)| k.clone()));
            farm_keys.extend(scan::<FarmNode>(ctx).await?.into_iter().map(|(k, _)| k));
        }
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
        released_by: None,
        released_at: None,
        release_approval: None,
    };
    ctx.audit(
        AuditEvent::object("kill_switch", switch.id)
            .after(&switch)
            .detail(json!({"scope": body.scope.as_str(), "target": switch.target})),
    )
    .await?;
    for k in &decoy_keys {
        if update_with_retry::<Decoy>(ctx, k, pause).await? {
            switch.affected.push(format!("decoy:{k}"));
        }
    }
    for k in &sensor_keys {
        if update_with_retry::<Sensor>(ctx, k, |s| down(&mut s.state)).await? {
            switch.affected.push(format!("sensor:{k}"));
        }
    }
    for k in &farm_keys {
        if update_with_retry::<FarmNode>(ctx, k, |n| down(&mut n.state)).await? {
            switch.affected.push(format!("farm_node:{k}"));
        }
    }
    // Until it is queued, the record says that nobody was told: a server that stops right here
    // must not leave a switch that looks announced.
    switch.notification_failure = Some(NOT_TOLD_YET.to_owned());
    let repo = ctx.port::<dyn Repository<KillSwitch>>()?;
    let stored = repo.insert(&switch.id.to_string(), switch.clone()).await?;
    Ok(after_change(ctx, stored).await)
}

/// What a kill switch says from being stored until its notification is queued.
const NOT_TOLD_YET: &str = "the notification was not queued yet";

/// Notifies and republishes after a kill switch changes (best effort: the switch itself is
/// already recorded). A notification that could not be queued is said on the switch, so that
/// whoever engaged it knows that nobody was told.
async fn after_change(ctx: &Ctx, stored: Versioned<KillSwitch>) -> Versioned<KillSwitch> {
    let mut switch = stored.value.clone();
    // What receivers are sent does not speak of itself.
    switch.notification_failure = None;
    switch.notification_failure = match ctx.port::<dyn KillSwitchNotifier>() {
        Ok(n) => n.notify(&switch).await.err().map(|e| {
            tracing::error!(error = %e, id = %switch.id, "kill-switch notification not queued");
            "the notification could not be queued".to_owned()
        }),
        Err(_) => Some("no notification channel is configured for kill switches".to_owned()),
    };
    let mut stored = stored;
    if switch.notification_failure != stored.value.notification_failure {
        let kept = match ctx.port::<dyn Repository<KillSwitch>>() {
            Ok(repo) => {
                repo.update(&switch.id.to_string(), stored.revision, switch.clone())
                    .await
            }
            Err(_) => Err(StoreError::NotFound),
        };
        match kept {
            Ok(v) => stored = v,
            Err(e) => {
                tracing::error!(error = %e, id = %switch.id, "notification state not recorded");
                stored.value.notification_failure = switch.notification_failure.clone();
            }
        }
    }
    if let Err(e) = publish_kill_switches(ctx).await {
        tracing::error!(error = %e, "kill-switch list not republished");
    }
    if let Err(e) = publish(ctx).await {
        tracing::warn!(error = %e, "desired state not republished after kill switch");
    }
    stored
}

/// Executes `killswitch.release`.
pub struct ReleaseExecutor;

impl ApprovalExecutor for ReleaseExecutor {
    fn prepare<'a>(
        &'a self,
        ctx: &'a Ctx,
        object_id: &'a str,
        _change: &'a Value,
    ) -> BoxFuture<'a, Result<Prepared, ApiError>> {
        Box::pin(async move {
            let v = ctx
                .port::<dyn Repository<KillSwitch>>()?
                .get(object_id)
                .await?
                .ok_or_else(|| ApiError::not_found("kill switch"))?;
            if v.value.state != KillSwitchState::Engaged {
                return Err(
                    ApiError::new(ErrorCode::Conflict).detail("the kill switch is not engaged")
                );
            }
            if v.value.scope == KillSwitchScope::Session {
                return Err(ApiError::new(ErrorCode::PolicyViolation)
                    .detail("session kill switches are one-shot; nothing to release"));
            }
            Ok(Prepared {
                object_revision: v.revision,
                change: json!({}),
                summary: format!(
                    "release kill switch {} ({})",
                    v.value.id,
                    v.value.scope.as_str()
                ),
            })
        })
    }

    fn execute<'a>(
        &'a self,
        ctx: &'a Ctx,
        req: &'a ApprovalRequest,
    ) -> BoxFuture<'a, Result<Value, ApiError>> {
        Box::pin(async move {
            let repo = ctx.port::<dyn Repository<KillSwitch>>()?;
            let cur = repo
                .get(&req.object_id)
                .await?
                .ok_or_else(|| ApiError::not_found("kill switch"))?;
            if cur.revision != req.object_revision {
                return Err(ApiError::new(ErrorCode::ApprovalStale));
            }
            let mut next = cur.value.clone();
            next.state = KillSwitchState::Released;
            next.released_by = Some(ctx.principal().id.clone());
            next.released_at = Some(ctx.now());
            next.release_approval = Some(req.id);
            ctx.audit(
                AuditEvent::object("kill_switch", next.id)
                    .before(&cur.value)
                    .after(&next)
                    .approval(req.id)
                    .action("fleet.kill_switch.release"),
            )
            .await?;
            next.notification_failure = Some(NOT_TOLD_YET.to_owned());
            let stored = repo
                .update(&req.object_id, cur.revision, next.clone())
                .await
                .map_err(|e| match e {
                    StoreError::Conflict { .. } => ApiError::new(ErrorCode::ApprovalStale),
                    e => e.into(),
                })?;
            let told = after_change(ctx, stored).await.value;
            Ok(match told.notification_failure {
                None => json!({"released": next.id}),
                Some(why) => json!({"released": next.id, "notification_failure": why}),
            })
        })
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ExposureChange {
    exposure: ExposureClass,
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
    fn apply(&self, d: &mut Decoy, change: &Value) -> Result<String, ApiError> {
        match self.0 {
            ApprovalKind::DecoyExposure => {
                let c: ExposureChange = parse_change(change, "{\"exposure\": <exposure class>}")?;
                if !c.exposure.is_internet_facing() {
                    return Err(ApiError::new(ErrorCode::PolicyViolation).detail(
                        "only internet-facing exposure needs approval; change it directly",
                    ));
                }
                if c.exposure == d.exposure {
                    return Err(ApiError::new(ErrorCode::PolicyViolation)
                        .detail("the decoy already has this exposure"));
                }
                d.exposure = c.exposure;
                Ok(format!("expose decoy {} as {}", d.id, c.exposure.as_str()))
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
            let v = crate::modules::shared::load::<Decoy>(ctx, object_id).await?;
            let mut d = v.value.spec.clone();
            let summary = self.apply(&mut d, change)?;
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
            self.apply(&mut next.spec, &req.change)?;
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
            next.meta.touch(ctx.now(), &ctx.principal().id);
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
            Ok(json!({"decoy": req.object_id}))
        })
    }
}
