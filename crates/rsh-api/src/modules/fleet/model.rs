//! Fleet resources, field catalogs, ports and their in-memory adapters.

use std::collections::BTreeMap;
use std::sync::{Arc, LazyLock};

use parking_lot::Mutex;
use rsh_base::{BoxFuture, Env};
use rsh_core::fleet::signing::{
    SignedDocument, SigningError, generate_signing_key, key_id_for, sign,
};
use rsh_core::fleet::{Decoy, FarmNode, LifecycleState, NodeState, Sensor, TwinPoolSpec};
use rsh_core::persona::Persona;
use rsh_core::vocab::ExposureClass;
use rsh_core::{PersonaId, ProfileRef, Sha256Digest, Timestamp};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::delivery::NodeContent;
use super::{exposure, leaving, state};
use crate::app::Ctx;
use crate::authz::Permission;
use crate::error::{ApiError, ErrorCode, FieldProblem, Location};
use crate::ids::{KillSwitchId, NodeCredentialId};
use crate::list::FieldSet;
use crate::macros::api_enum;
use crate::modules::shared::{Resource, Stored, repo_of};

fn meta_fields(b: crate::list::fields::FieldSetBuilder) -> crate::list::fields::FieldSetBuilder {
    b.date("created_at", "/meta/created_at", "Creation time.")
        .sortable()
        .keyword("created_by", "/meta/created_by", "Creator.")
        .date("updated_at", "/meta/updated_at", "Last change.")
        .sortable()
        .time()
        .keyword("updated_by", "/meta/updated_by", "Last changer.")
}

impl Resource for Decoy {
    const KIND: &'static str = "decoy";
    fn key(&self) -> String {
        self.id.to_string()
    }
    fn fields() -> &'static FieldSet {
        static SET: LazyLock<FieldSet> = LazyLock::new(|| {
            meta_fields(
                FieldSet::builder("/spec/id")
                    .keyword("id", "/spec/id", "Decoy identifier.")
                    .sortable()
                    .text("name", "/spec/name", "Name.")
                    .sortable()
                    .keyword("persona", "/spec/persona", "Persona identifier.")
                    .keyword(
                        "profile",
                        "/spec/profiles/*/profile",
                        "Bound profile `name@version`.",
                    )
                    .keyword(
                        "protocol",
                        "/spec/profiles/*/surfaces/*/protocol",
                        "Protocol of a surface.",
                    )
                    .number(
                        "port",
                        "/spec/profiles/*/surfaces/*/port",
                        "Port of a surface.",
                    )
                    .ip("address", "/spec/addresses", "Address.")
                    .keyword("sensor_group", "/spec/sensor_group", "Sensor group.")
                    .sortable()
                    .enumeration(
                        "exposure",
                        "/spec/exposure",
                        "Exposure class.",
                        crate::enum_values!(ExposureClass),
                    )
                    .sortable()
                    .enumeration(
                        "lifecycle",
                        "/spec/lifecycle",
                        "Lifecycle state.",
                        crate::enum_values!(LifecycleState),
                    )
                    .sortable()
                    .keyword("label", "/spec/labels/*", "Label value."),
            )
            .free_text("/spec/name")
            .free_text("/spec/id")
            .build()
        });
        &SET
    }
    fn prepare_new(&mut self, _ctx: &Ctx) {}
    fn validate(&self, _ctx: &Ctx) -> Result<(), ApiError> {
        let mut problems = Vec::new();
        if self.name.as_ref().is_some_and(|n| n.chars().count() > 200) {
            problems.push(FieldProblem::new(
                Location::Body,
                "name",
                "at most 200 characters",
            ));
        }
        if self.addresses.len() > 256 {
            problems.push(FieldProblem::new(
                Location::Body,
                "addresses",
                "at most 256 addresses",
            ));
        }
        if self.labels.len() > 64 {
            problems.push(FieldProblem::new(
                Location::Body,
                "labels",
                "at most 64 labels",
            ));
        }
        if problems.is_empty() {
            Ok(())
        } else {
            Err(ApiError::new(ErrorCode::ValidationFailed).fields(problems))
        }
    }
}

impl Resource for Sensor {
    const KIND: &'static str = "sensor";
    fn key(&self) -> String {
        self.id.to_string()
    }
    fn fields() -> &'static FieldSet {
        static SET: LazyLock<FieldSet> = LazyLock::new(|| {
            meta_fields(
                FieldSet::builder("/spec/id")
                    .keyword("id", "/spec/id", "Sensor identifier.")
                    .sortable()
                    .text("name", "/spec/name", "Name.")
                    .sortable()
                    .keyword("group", "/spec/group", "Group.")
                    .sortable()
                    .keyword("provider", "/spec/provider", "Hosting provider.")
                    .keyword("region", "/spec/region", "Region.")
                    .ip("address", "/spec/addresses", "Owned address.")
                    .enumeration(
                        "state",
                        "/spec/state",
                        "State.",
                        crate::enum_values!(rsh_core::fleet::NodeState),
                    )
                    .sortable(),
            )
            .free_text("/spec/name")
            .build()
        });
        &SET
    }
    fn validate(&self, _ctx: &Ctx) -> Result<(), ApiError> {
        if self.killed {
            return Err(ApiError::invalid_field(
                "killed",
                "set by kill switches (POST /api/v1/kill-switches)",
            ));
        }
        Ok(())
    }
}

/// Label of a farm node that takes releases still in `development`; its value says why.
/// Without it a node gets only `canary` and `fleet` versions through its catalogue.
pub const DEVELOPMENT_RELEASES_LABEL: &str = "rsh.development-releases";

impl Resource for FarmNode {
    const KIND: &'static str = "farm_node";
    fn key(&self) -> String {
        self.name.clone()
    }
    fn fields() -> &'static FieldSet {
        static SET: LazyLock<FieldSet> = LazyLock::new(|| {
            meta_fields(
                FieldSet::builder("/spec/name")
                    .keyword("name", "/spec/name", "Name.")
                    .sortable()
                    .keyword("region", "/spec/region", "Region.")
                    .number("max_sessions", "/spec/max_sessions", "Concurrent sessions.")
                    .enumeration(
                        "state",
                        "/spec/state",
                        "State.",
                        crate::enum_values!(rsh_core::fleet::NodeState),
                    )
                    .sortable(),
            )
            .free_text("/spec/name")
            .build()
        });
        &SET
    }
    const WRITE_NOTE: &'static str = "A change of `state` is published at once. Retiring or deleting a node whose \
         credential was used makes it leave: it is told `down`, keeps receiving the kill list, \
         and is revoked once it reports that it stopped. Its other credentials are revoked \
         before the change. A node that never answers keeps its credential until it expires or \
         is revoked.";
    fn validate(&self, _ctx: &Ctx) -> Result<(), ApiError> {
        if let Some(reason) = self.labels.get(DEVELOPMENT_RELEASES_LABEL)
            && (reason.trim().is_empty() || reason.chars().count() > 500)
        {
            return Err(ApiError::invalid_field(
                "labels",
                format!("`{DEVELOPMENT_RELEASES_LABEL}` gives the reason, in 1 to 500 characters"),
            ));
        }
        name_ok(&self.name)
    }
    fn after_replace<'a>(ctx: &'a Ctx, old: &'a Self, new: &'a Self) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            let choice = |n: &Self| n.labels.contains_key(DEVELOPMENT_RELEASES_LABEL);
            if old.state != new.state {
                leaving::state_changed(ctx, &new.name, old.state, new.state).await;
            } else if choice(old) != choice(new) {
                state::publish_later(ctx, "a farm node's development releases changed").await;
            }
        })
    }
    // A node that is deleted or retired is told to stop before its credential goes
    // ([`leaving`]); the record is written first, and counts only once the change is stored.
    fn before_delete<'a>(ctx: &'a Ctx, key: &'a str) -> BoxFuture<'a, Result<(), ApiError>> {
        Box::pin(async move {
            state::announce(ctx, "a farm node was removed").await;
            leaving::open(ctx, key).await
        })
    }
    // Its records count only once the deletion is marked ([`leaving`]).
    const DELETE_OUTLIVES_REQUEST: bool = true;
    fn after_delete<'a>(ctx: &'a Ctx, key: &'a str) -> BoxFuture<'a, ()> {
        Box::pin(leaving::deleted(ctx, key))
    }
    fn before_replace<'a>(ctx: &'a Ctx, next: &'a Self) -> BoxFuture<'a, Result<(), ApiError>> {
        Box::pin(async move {
            let current = repo_of::<Self>(ctx)?.get(&next.name).await?;
            if current.is_none_or(|c| c.value.spec.state == next.state) {
                return Ok(());
            }
            state::announce(ctx, "a farm node changed state").await;
            if next.state != NodeState::Retired {
                return Ok(());
            }
            leaving::open(ctx, &next.name).await
        })
    }
}

impl Resource for TwinPoolSpec {
    const KIND: &'static str = "twin_pool";
    fn key(&self) -> String {
        self.name.clone()
    }
    fn fields() -> &'static FieldSet {
        static SET: LazyLock<FieldSet> = LazyLock::new(|| {
            meta_fields(
                FieldSet::builder("/spec/name")
                    .keyword("name", "/spec/name", "Name.")
                    .sortable()
                    .keyword("image", "/spec/image", "Image.")
                    .keyword("hypervisor", "/spec/hypervisor", "Hypervisor.")
                    .keyword("profile", "/spec/profile", "Profile.")
                    .number("max_size", "/spec/max_size", "Largest size.")
                    .boolean("dressed", "/spec/dressed", "Dressed with a persona."),
            )
            .free_text("/spec/name")
            .build()
        });
        &SET
    }
    fn validate(&self, _ctx: &Ctx) -> Result<(), ApiError> {
        name_ok(&self.name)
    }
}

/// Names used as keys: 1–64 characters of `[A-Za-z0-9._-]`.
pub fn name_ok(name: &str) -> Result<(), ApiError> {
    let ok = (1..=64).contains(&name.len())
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'));
    if ok {
        Ok(())
    } else {
        Err(ApiError::invalid_field(
            "name",
            "1–64 characters of letters, digits, `.`, `_`, `-`",
        ))
    }
}

impl Resource for Persona {
    const WRITE_NOTE: &'static str = "A persona that a deployed decoy uses goes to the farm \
        nodes through the signed node catalogue, and they rebuild the decoys that use it. A node \
        with a file-based desired state reads its own files. A replacement says in \
        `publication_error` that the nodes do not have it yet; it is then tried again.";
    const KIND: &'static str = "persona";
    fn key(&self) -> String {
        self.id.map(|i| i.to_string()).unwrap_or_default()
    }
    fn fields() -> &'static FieldSet {
        static SET: LazyLock<FieldSet> = LazyLock::new(|| {
            meta_fields(
                FieldSet::builder("/spec/id")
                    .keyword("id", "/spec/id", "Persona identifier.")
                    .sortable()
                    .text("persona", "/spec/persona", "Persona name.")
                    .sortable()
                    .keyword("timezone", "/spec/timezone", "Time zone."),
            )
            .free_text("/spec/persona")
            .build()
        });
        &SET
    }
    fn prepare_new(&mut self, ctx: &Ctx) {
        if self.id.is_none() {
            self.id = Some(PersonaId::generate(ctx.env()));
        }
    }
    fn validate(&self, _ctx: &Ctx) -> Result<(), ApiError> {
        if self.id.is_none() {
            return Err(ApiError::invalid_field("id", "required"));
        }
        let errors = self.validate();
        if errors.is_empty() {
            return Ok(());
        }
        Err(ApiError::new(ErrorCode::ValidationFailed).fields(
            errors
                .into_iter()
                .take(100)
                .map(|e| FieldProblem::new(Location::Body, e.path, e.message)),
        ))
    }
    fn redact(mut self, ctx: &Ctx) -> Self {
        // Honey passwords are deception material: only deception managers see them.
        if !ctx.holds(Permission::DeceptionManage) {
            for a in &mut self.accounts {
                if a.password.is_some() {
                    a.password = Some("[redacted]".into());
                }
            }
        }
        self
    }
    fn check_change(&self, old: &Self, ctx: &Ctx) -> Result<(), ApiError> {
        let _ = (old, ctx);
        Ok(())
    }
    fn before_delete<'a>(ctx: &'a Ctx, key: &'a str) -> BoxFuture<'a, Result<(), ApiError>> {
        Box::pin(async move {
            let decoys = repo_of::<Decoy>(ctx)?.scan(100_000).await?;
            if decoys
                .iter()
                .any(|(_, d)| d.value.spec.persona.to_string() == key)
            {
                return Err(ApiError::new(ErrorCode::InUse).detail("a decoy uses this persona"));
            }
            Ok(())
        })
    }
}

api_enum! {
    /// Release channel of a profile version.
    pub enum ReleaseChannel {
        /// In development.
        Development => "development",
        /// On canary decoys.
        Canary => "canary",
        /// Released to the fleet.
        Fleet => "fleet",
        /// Withdrawn.
        Withdrawn => "withdrawn",
    }
}

/// A registered profile version.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ProfileVersion {
    /// `name@version`.
    pub profile: ProfileRef,
    /// Digest of the signed profile bundle.
    pub bundle_sha256: Sha256Digest,
    /// Key that signed the bundle.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signed_by: Option<String>,
    /// Channel.
    pub channel: ReleaseChannel,
    /// Notes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notes: Option<String>,
}

/// Carries a change of a version's channel to the nodes, when a deployed decoy uses it.
pub(crate) async fn publish_channel_change(ctx: &Ctx, version: &ProfileVersion) {
    let used = async {
        Ok::<_, ApiError>(
            repo_of::<Decoy>(ctx)?
                .scan(100_000)
                .await?
                .iter()
                .any(|(_, d)| {
                    exposure::deployed(d.value.spec.lifecycle)
                        && d.value
                            .spec
                            .profiles
                            .iter()
                            .any(|b| b.profile == version.profile)
                }),
        )
    };
    // Not knowing, publish: that changes nothing where no decoy uses the version.
    if used.await.unwrap_or(true) {
        state::publish_later(ctx, "a profile version changed channel").await;
    }
}

impl Resource for ProfileVersion {
    fn after_replace<'a>(ctx: &'a Ctx, old: &'a Self, new: &'a Self) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            if old.channel != new.channel {
                publish_channel_change(ctx, new).await;
            }
        })
    }
    const WRITE_NOTE: &'static str = "A record of the version. Farm nodes get the bundle once \
        it is uploaded (`uploadProfileBundle`), a deployed decoy uses the version and it is on \
        `canary` or `fleet` (a `development` one only where a farm node is labelled for it); \
        otherwise they read their own files.";
    const KIND: &'static str = "profile_version";
    fn key(&self) -> String {
        self.profile.to_string()
    }
    fn fields() -> &'static FieldSet {
        static SET: LazyLock<FieldSet> = LazyLock::new(|| {
            meta_fields(
                FieldSet::builder("/spec/profile")
                    .keyword("profile", "/spec/profile", "`name@version`.")
                    .sortable()
                    .enumeration(
                        "channel",
                        "/spec/channel",
                        "Release channel.",
                        crate::enum_values!(ReleaseChannel),
                    )
                    .sortable()
                    .keyword("bundle_sha256", "/spec/bundle_sha256", "Bundle digest.")
                    .keyword("signed_by", "/spec/signed_by", "Signing key."),
            )
            .free_text("/spec/profile")
            .build()
        });
        &SET
    }
    fn validate(&self, _ctx: &Ctx) -> Result<(), ApiError> {
        if self
            .notes
            .as_ref()
            .is_some_and(|n| n.chars().count() > 2000)
        {
            return Err(ApiError::invalid_field("notes", "at most 2000 characters"));
        }
        Ok(())
    }
    /// A version is registered in `development`: `canary` and `fleet` are reached only through
    /// `promoteProfileVersion`, which holds the fidelity gate (and its two-person override).
    fn check_new(&self, _ctx: &Ctx) -> Result<(), ApiError> {
        if self.channel != ReleaseChannel::Development {
            return Err(ApiError::new(ErrorCode::PolicyViolation).detail(
                "a version is registered in `development`; promote it with `promoteProfileVersion`",
            ));
        }
        Ok(())
    }
    /// The bundle never changes; the channel changes here only to `withdrawn` (promotion goes
    /// through the fidelity gate, and a withdrawn version stays withdrawn).
    fn check_change(&self, old: &Self, _ctx: &Ctx) -> Result<(), ApiError> {
        if self.bundle_sha256 != old.bundle_sha256 {
            return Err(ApiError::new(ErrorCode::PolicyViolation)
                .detail("a registered version is immutable; register a new version"));
        }
        if self.channel != old.channel
            && (self.channel != ReleaseChannel::Withdrawn
                || old.channel == ReleaseChannel::Withdrawn)
        {
            return Err(ApiError::new(ErrorCode::PolicyViolation).detail(
                "the channel changes here only to `withdrawn`; promote with `promoteProfileVersion`",
            ));
        }
        Ok(())
    }
    fn before_delete<'a>(ctx: &'a Ctx, key: &'a str) -> BoxFuture<'a, Result<(), ApiError>> {
        Box::pin(async move {
            let decoys = repo_of::<Decoy>(ctx)?.scan(100_000).await?;
            let used = decoys.iter().any(|(_, d)| {
                d.value
                    .spec
                    .profiles
                    .iter()
                    .any(|b| b.profile.to_string() == key)
            });
            if used {
                return Err(
                    ApiError::new(ErrorCode::InUse).detail("a decoy uses this profile version")
                );
            }
            Ok(())
        })
    }
}

api_enum! {
    /// What a kill switch stops.
    pub enum KillSwitchScope {
        /// One session (one-shot: terminated, nothing to release).
        Session => "session",
        /// One decoy (paused).
        Decoy => "decoy",
        /// One sensor (marked down and its authorisation withdrawn; its decoys stop answering).
        Sensor => "sensor",
        /// Every decoy of a sensor group (paused) and its sensors (authorisation withdrawn).
        SensorGroup => "sensor_group",
        /// The twin farm (no twins; the replicas go on).
        TwinFarm => "twin_farm",
        /// Everything (every decoy paused, every farm node down, every sensor withdrawn).
        Global => "global",
    }
}

api_enum! {
    /// State of a kill switch.
    pub enum KillSwitchState {
        /// In force.
        Engaged => "engaged",
        /// Released (by a two-person approval).
        Released => "released",
    }
}

api_enum! {
    /// Where the notification of a switch's last change is.
    pub enum NotificationState {
        /// Queued for the receiver; nothing says it arrived.
        Queued => "queued",
        /// The receiver accepted it.
        Delivered => "delivered",
        /// Delivery was given up: the receiver never accepted it. It is a dead letter
        /// (`/api/v1/deliveries`), and an alert says so.
        GivenUp => "given_up",
        /// It could not be queued (see `notification_failure`): nobody was told.
        NotQueued => "not_queued",
    }
}

/// The notification of one change of a kill switch.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct KillNotification {
    /// The change it tells of: the switch was engaged, or released.
    pub of: KillSwitchState,
    /// Where it is.
    pub state: NotificationState,
    /// Since when.
    pub at: Timestamp,
    /// Why it was given up.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    /// Attempts made, once it arrived or was given up.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attempts: Option<u32>,
}

/// A kill switch.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct KillSwitch {
    /// Identifier.
    pub id: KillSwitchId,
    /// Scope.
    pub scope: KillSwitchScope,
    /// Target (session, decoy or sensor identifier, sensor group; none for twin farm and global).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    /// Why.
    pub reason: String,
    /// State.
    pub state: KillSwitchState,
    /// Who engaged it.
    pub engaged_by: String,
    /// When.
    pub engaged_at: Timestamp,
    /// Objects changed when it was engaged.
    pub affected: Vec<String>,
    /// Why operators were not notified of the last change (engaged or released); absent when
    /// the notification was queued. The switch is in force either way.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notification_failure: Option<String>,
    /// Where the notification of the last change is: queued, delivered or given up. Absent on
    /// a switch changed before this was recorded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notification: Option<KillNotification>,
    /// Who released it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub released_by: Option<String>,
    /// When.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub released_at: Option<Timestamp>,
    /// Approval that released it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub release_approval: Option<crate::ids::ApprovalId>,
    /// The states engaging it changed, which releasing it puts back.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub previous: Vec<PriorState>,
    /// The first signed kill list that carries the switch's current state; absent while no
    /// published list does.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kill_list_generation: Option<u64>,
    /// Why the signed kill list could not be published at the last change. Nodes do not have
    /// the change until a later publication (the next one, or the next node pull), which
    /// clears this.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub publication_error: Option<String>,
    /// Why the desired state could not be published at the last change; cleared by the next
    /// publication. The kill list does not depend on it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub desired_state_error: Option<String>,
    /// Records that could not be changed (or, on release, put back). What is published
    /// follows the switches, not the records.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub not_changed: Vec<String>,
    /// Said when the switch covers nothing that is deployed now.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notice: Option<String>,
    /// Decoys that stay paused when the switch is released.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub keep_paused: Option<KeepPaused>,
    /// Whether each node applies the switch's current state, from what nodes report. Filled
    /// when the switch is served; not stored.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub nodes: Vec<NodeApplication>,
}

/// Decoys a release leaves paused instead of putting back.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct KeepPaused {
    /// Every decoy the switch paused.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub all: bool,
    /// These decoys (at most 10 000).
    #[serde(default, skip_serializing_if = "std::collections::BTreeSet::is_empty")]
    pub decoys: std::collections::BTreeSet<String>,
}

impl KeepPaused {
    /// Whether decoy `id` stays paused.
    pub fn keeps(&self, id: &str) -> bool {
        self.all || self.decoys.contains(id)
    }

    /// Both: what either keeps paused.
    pub fn add(&mut self, other: &KeepPaused) {
        self.all |= other.all;
        self.decoys.extend(other.decoys.iter().cloned());
    }
}

/// The state an object had before a kill switch changed it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PriorState {
    /// `decoy:<id>`, `sensor:<id>` or `farm_node:<name>`.
    pub object: String,
    /// Lifecycle or node state it returns to.
    pub state: String,
}

api_enum! {
    /// Whether a node applies a kill switch's current state.
    pub enum NodeApplicationStatus {
        /// It reported a kill list that carries it.
        Applied => "applied",
        /// It polls, and has not reported such a list.
        Pending => "pending",
        /// Nothing was heard from it for 90 seconds, or ever; what it applied when last heard
        /// is in `generation` and `reported_at`.
        Silent => "silent",
        /// It reports a list newer than the published one: the control plane was restored
        /// from a backup or lost data. It keeps what it has and only adds; releases do not
        /// reach it until the generation is moved past it (the runbook).
        Ahead => "ahead",
    }
}

/// One node's standing on a kill switch.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct NodeApplication {
    /// `farm_node:<name>` or `sensor:<id>`.
    pub node: String,
    /// Standing.
    pub status: NodeApplicationStatus,
    /// Generation of the kill list it last reported.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub generation: Option<u64>,
    /// What it said of its list: `applied`, `stale`, `refused`, `unreachable`, `missing`, or
    /// `unknown` for a word this control plane does not know (a newer node).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub list_status: Option<String>,
    /// When it last reported.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reported_at: Option<Timestamp>,
    /// A farm node that was deleted or retired and has not stopped yet.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub leaving: bool,
}

/// What a node last said about its kill list (stored per node).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeKillReport {
    /// `farm_node:<name>` or `sensor:<id>`.
    pub node: String,
    /// Generation applied.
    pub generation: u64,
    /// Its standing, as it spells it.
    pub status: String,
    /// When.
    pub reported_at: Timestamp,
    /// Generation of the last desired state telling this retired or deleted sensor to stop
    /// that it fetched.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stopped_document: Option<u64>,
}

/// What a node last said of what it runs (stored per node, apart from its kill-list report:
/// each is as old as the pull it came with).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeRuntimeReport {
    /// `farm_node:<name>` or `sensor:<id>`.
    pub node: String,
    /// The desired-state generation the node applies (0: none), and when it said so.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub desired_generation: Option<Said>,
    /// Sessions in progress on the node, and when it said so.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_sessions: Option<Said>,
}

/// A number a node said, and when.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Said {
    /// What it said.
    pub value: u64,
    /// When.
    pub at: Timestamp,
}

/// A farm node that was deleted or retired and has not stopped yet, one record per machine,
/// stored by its newest credential. While it lasts, the machine that holds one of the
/// credentials is served a document that stops it, and the kill list.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct FarmLeaving {
    /// The node's name. A new node may take it meanwhile: the record is not about that one.
    pub node: String,
    /// The machine's credentials (two while a rotation overlaps).
    pub credentials: Vec<NodeCredentialId>,
    /// The record as it was.
    pub spec: FarmNode,
    /// When it was bound.
    pub since: Timestamp,
    /// The node's record is gone (not only retired): nothing undoes it.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub deleted: bool,
    /// The first published generation that tells it to stop.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub generation: Option<u64>,
    /// What it last said of its content.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content: Option<NodeContent>,
    /// What it last said of its kill list.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kill: Option<NodeKillReport>,
}

/// An object of the fleet that a publication left out because it does not validate, and why.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct LeftOut {
    /// `decoy:<id>`, `sensor:<id>`, `farm_node:<name>` or `twin_pool:<name>`.
    pub object: String,
    /// What was found (`address_conflict`, `callback_expired`…).
    pub code: rsh_core::fleet::FleetIssueCode,
    /// The finding.
    pub message: String,
}

/// The organisation's own public ranges that count as internal (one record, changed only by
/// two persons).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct InternalRanges {
    /// Ranges, as `address/prefix`.
    pub ranges: Vec<String>,
    /// Who asked for the last change.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub requested_by: Option<String>,
    /// Who approved it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approved_by: Option<String>,
    /// When it was made.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub changed_at: Option<Timestamp>,
}

/// Filterable fields of kill switches.
pub fn kill_switch_fields() -> &'static FieldSet {
    static SET: LazyLock<FieldSet> = LazyLock::new(|| {
        FieldSet::builder("/id")
            .keyword("id", "/id", "Identifier.")
            .enumeration(
                "scope",
                "/scope",
                "Scope.",
                crate::enum_values!(KillSwitchScope),
            )
            .sortable()
            .keyword("target", "/target", "Target.")
            .enumeration(
                "state",
                "/state",
                "State.",
                crate::enum_values!(KillSwitchState),
            )
            .sortable()
            .keyword("engaged_by", "/engaged_by", "Who engaged it.")
            .date("engaged_at", "/engaged_at", "When.")
            .sortable()
            .time()
            .text("reason", "/reason", "Reason.")
            .free_text("/reason")
            .build()
    });
    &SET
}

/// A published, signed set of documents.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Published {
    /// Generation.
    pub generation: u64,
    /// Issue time.
    pub issued_at: Timestamp,
    /// Who published.
    pub issued_by: String,
    /// Signing key.
    pub key_id: String,
    /// Documents by audience: `farm` (complete state), `farm:<node>` (the state one farm
    /// node gets), `leaving:<node>` (a removed farm node that has not stopped),
    /// `group:<sensor group>` (sensors), `sensor:<id>` (a sensor that must stop).
    pub documents: BTreeMap<String, SignedDocument>,
    /// The node catalogue of each farm node, by name: what the decoys of its `farm:<node>`
    /// document refer to (`rshoney.node-catalogue.v1`). `leaving:<node>` holds an empty one.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub catalogues: BTreeMap<String, SignedDocument>,
    /// The persona documents those catalogues name, by the hex SHA-256 of their bytes. A node
    /// gets what its catalogue names until another publication replaces it, whatever happened
    /// to the persona record since.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub personas: BTreeMap<String, String>,
    /// The files of each release the catalogues name, by the hex SHA-256 of its manifest.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub release_files: BTreeMap<String, Vec<Sha256Digest>>,
    /// Farm nodes whose catalogue could not be built, and keep their previous one.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub stale_catalogues: Vec<String>,
    /// When the documents were signed last, by the clock of the instance that did.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signed_at: Option<Timestamp>,
    /// The `issued_at` in the documents, when they were signed again after `issued_at`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dated_at: Option<Timestamp>,
    /// What the desired state leaves out because it does not validate.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub left_out: Vec<LeftOut>,
    /// Kill list: the first generation that carried the stop of each retired or deleted
    /// sensor, by sensor id.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub retired: BTreeMap<String, u64>,
    /// Desired state: the earlier publications a node may not have had time to apply, and the
    /// newest older one, oldest first ([`Published::due`]).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub history: Vec<(u64, Timestamp)>,
}

/// How long after a publication a node is given to apply it and report it.
const APPLY_GRACE_SECONDS: i64 = 120;
/// Recent publications closer than this are one in the history.
const HISTORY_STEP_SECONDS: i64 = 5;

impl Published {
    /// The newest generation published long enough before `now` for a node to hold it: a node
    /// with an older one is behind, however often something newer is published.
    pub(super) fn due(&self, now: Timestamp) -> Option<u64> {
        std::iter::once((self.generation, self.issued_at))
            .chain(self.history.iter().copied())
            .filter(|(_, at)| age_at(*at, now) >= APPLY_GRACE_SECONDS)
            .map(|(generation, _)| generation)
            .max()
    }

    /// The history of the publication that follows this one, issued at `next`.
    pub(super) fn history_before(&self, next: Timestamp) -> Vec<(u64, Timestamp)> {
        let step = |at: Timestamp| at.unix_seconds().div_euclid(HISTORY_STEP_SECONDS);
        let recent = |at: Timestamp| age_at(at, next) < APPLY_GRACE_SECONDS;
        let mut out: Vec<(u64, Timestamp)> = Vec::new();
        let entries = self.history.iter().copied();
        for entry in entries.chain([(self.generation, self.issued_at)]) {
            match out.last_mut() {
                // Of the older ones the newest is enough.
                Some(last) if !recent(entry.1) => *last = entry,
                Some(last) if recent(last.1) && step(last.1) == step(entry.1) => *last = entry,
                _ => out.push(entry),
            }
        }
        out
    }
}

fn age_at(at: Timestamp, now: Timestamp) -> i64 {
    now.unix_seconds().saturating_sub(at.unix_seconds())
}

/// A publication the nodes do not have, tried again when one of them pulls.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct PendingPublication {
    /// Since when something waits.
    pub since: Timestamp,
    /// Who made the change that waits.
    pub by: String,
    /// The last attempt; none when nothing was tried yet.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tried_at: Option<Timestamp>,
    /// Why it is not published.
    pub reason: String,
    /// Published since: nothing waits. The record stays, so that its revision only grows and
    /// a publication never clears what was flagged after it began.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub done: bool,
    /// Only node catalogues wait: the desired state is out.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub catalogues_only: bool,
    /// Failed attempts at those catalogues so far; each waits twice as long.
    #[serde(default, skip_serializing_if = "u32_is_zero")]
    pub attempts: u32,
}

fn u32_is_zero(n: &u32) -> bool {
    *n == 0
}

/// Why signing failed.
#[derive(Clone, Debug, thiserror::Error)]
#[error("signing failed: {0}")]
pub struct SignError(pub String);

/// Signs documents for nodes (an HSM or KMS in production).
pub trait Signer: Send + Sync + 'static {
    /// Identifier of the signing key (nodes pin it).
    fn key_id(&self) -> String;
    /// Signs `payload` as a `kind` document.
    fn sign<'a>(
        &'a self,
        kind: &'a str,
        payload: &'a Value,
    ) -> BoxFuture<'a, Result<SignedDocument, SignError>>;
}

/// [`Signer`] holding an Ed25519 key in memory (development and tests).
pub struct LocalSigner {
    key: rsh_core::fleet::signing::SigningKey,
    key_id: String,
}

impl LocalSigner {
    /// A signer with a fresh key from `env`.
    pub fn generate(env: &dyn Env) -> Self {
        let key = generate_signing_key(env);
        let key_id = key_id_for(&key.verifying_key());
        Self { key, key_id }
    }

    /// A signer over a kept Ed25519 seed: 64 hexadecimal characters (surrounding white space
    /// ignored). The same seed gives the same key id across restarts, so documents published
    /// before a restart still verify on the nodes that pinned the key. Errors never quote the
    /// text.
    pub fn from_seed_hex(text: &str) -> Result<Self, String> {
        let text = text.trim();
        if text.len() != 64 {
            return Err(format!(
                "expected 64 hexadecimal characters (an Ed25519 seed), found {} characters",
                text.chars().count()
            ));
        }
        let mut seed = [0u8; 32];
        hex::decode_to_slice(text, &mut seed)
            .map_err(|_| "expected 64 hexadecimal characters (an Ed25519 seed)".to_owned())?;
        let key = rsh_core::fleet::signing::SigningKey::from_bytes(&seed);
        seed.fill(0);
        let key_id = key_id_for(&key.verifying_key());
        Ok(Self { key, key_id })
    }

    /// The verifying key (for tests and for configuring nodes).
    pub fn verifying_key(&self) -> rsh_core::fleet::signing::VerifyingKey {
        self.key.verifying_key()
    }

    /// The verifying key as nodes pin it (`desired_state.trusted_keys`: key id → this hex).
    pub fn public_key_hex(&self) -> String {
        hex::encode(self.key.verifying_key().to_bytes())
    }
}

impl Signer for LocalSigner {
    fn key_id(&self) -> String {
        self.key_id.clone()
    }
    fn sign<'a>(
        &'a self,
        kind: &'a str,
        payload: &'a Value,
    ) -> BoxFuture<'a, Result<SignedDocument, SignError>> {
        Box::pin(async move {
            sign(payload, kind, &self.key, &self.key_id)
                .map_err(|e: SigningError| SignError(e.to_string()))
        })
    }
}

/// Told when a kill switch is engaged or released (paging, session termination on nodes).
pub trait KillSwitchNotifier: Send + Sync + 'static {
    /// Notifies; failures are logged, never block the switch.
    fn notify<'a>(&'a self, switch: &'a KillSwitch) -> BoxFuture<'a, Result<(), String>>;
}

/// [`KillSwitchNotifier`] that records notifications (tests, development).
#[derive(Default)]
pub struct MemoryNotifier {
    /// Notified switches.
    pub sent: Mutex<Vec<KillSwitch>>,
}

impl KillSwitchNotifier for MemoryNotifier {
    fn notify<'a>(&'a self, switch: &'a KillSwitch) -> BoxFuture<'a, Result<(), String>> {
        Box::pin(async move {
            let mut sent = self.sent.lock();
            if sent.len() < 10_000 {
                sent.push(switch.clone());
            }
            Ok(())
        })
    }
}

/// Fleet ports in one place.
#[derive(Clone)]
pub struct FleetPorts {
    /// Signer.
    pub signer: Arc<dyn Signer>,
    /// Notifier.
    pub notifier: Arc<dyn KillSwitchNotifier>,
}

/// `Stored<Decoy>` as served, documented with the mirror schema.
pub type DecoyStored = Stored<Decoy>;

#[cfg(test)]
mod history_tests {
    use super::*;

    /// However often it is published, the history stays short and `due` stays within a step of
    /// the grace.
    #[test]
    fn frequent_publications_keep_a_short_history() {
        let start = 1_700_000_000;
        let at = |s: i64| Timestamp::from_unix_seconds(start + s).expect("a time");
        let mut published = Published {
            generation: 1,
            issued_at: at(0),
            issued_by: String::new(),
            key_id: String::new(),
            documents: BTreeMap::new(),
            catalogues: BTreeMap::new(),
            personas: BTreeMap::new(),
            release_files: BTreeMap::new(),
            stale_catalogues: Vec::new(),
            signed_at: None,
            dated_at: None,
            left_out: Vec::new(),
            retired: BTreeMap::new(),
            history: Vec::new(),
        };
        for second in 1..=1000 {
            let next = at(second);
            published.history = published.history_before(next);
            published.generation += 1;
            published.issued_at = next;
            assert!(published.history.len() <= 26, "{}", published.history.len());
            // Generation g was issued at second g - 1. (The very first step is only due once
            // it is complete.)
            if second >= APPLY_GRACE_SECONDS + HISTORY_STEP_SECONDS {
                let due = published.due(next).expect("something is due");
                let age = second - (i64::try_from(due).expect("small") - 1);
                assert!(
                    (APPLY_GRACE_SECONDS..APPLY_GRACE_SECONDS + HISTORY_STEP_SECONDS)
                        .contains(&age),
                    "second {second}: due is {age} s old"
                );
            }
        }
    }
}
