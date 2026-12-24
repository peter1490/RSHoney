//! What stands behind each port, and what the shipped binary does where only a stand-in does.
//!
//! A module registers every port with a default, so that the test suites and development run
//! without adapters. Those defaults keep what they are given in process memory, and several of
//! them answer "done" for work nobody does. Under a strict [`StandInPolicy`] none of them may:
//! each default port has to be in [`classify`], which says whether it is the real thing anyway,
//! needs an adapter for the server to start, makes one capability answer `not_configured`, or is
//! a reviewed stand-in that cannot report a success that did not happen.
//!
//! A port that is not in the table stops a strict build, and `tests/it/inventory.rs` fails as
//! soon as one is registered.

use std::any::TypeId;

use crate::audit::AuditLog;
use crate::modules::actors::store::ClusterPort;
use crate::modules::admin::backups::BackupRunner;
use crate::modules::admin::integrations::AuditForwarder;
use crate::modules::admin::pipeline::PipelineMaintenance;
use crate::modules::admin::settings::{RetentionApplier, RetentionGuard, SsoApplier};
use crate::modules::artifacts::model::{
    ArchiveBuilder, ArtifactCatalog, CtiSink, SampleVault, ShareSettings,
};
use crate::modules::cases::CaseDirectory;
use crate::modules::cases::ports::{CaseToolSync, EvidencePackager};
use crate::modules::credentials::CredentialStore;
use crate::modules::credentials::directory::DirectoryIndex;
use crate::modules::credentials::honey::HoneyCredentialStore;
use crate::modules::credentials::patterns::PatternStore;
use crate::modules::credentials::validity::{ValidityChecker, ValiditySettings};
use crate::modules::detection::jobs::{RuleRepository, RuleTester};
use crate::modules::detection::live::LiveAlertConfig;
use crate::modules::detection::rules::RuleValidator;
use crate::modules::detection::webhooks::WebhookSender;
use crate::modules::exploits::exposure::ExposureCorrelator;
use crate::modules::exploits::imports::{ImportLimits, StoredInventory};
use crate::modules::exploits::novelty::NoveltyQueue;
use crate::modules::exploits::stats::ExploitStats;
use crate::modules::fleet::delivery::{BundleLimits, BundleObjects};
use crate::modules::fleet::health::{FleetTelemetry, HealthPolicy};
use crate::modules::fleet::model::{KillSwitchNotifier, Signer};
use crate::modules::fleet::state::FleetLocks;
use crate::modules::honeytokens::model::{TokenMinter, TripStore};
use crate::modules::live::LiveHub;
use crate::modules::live::pins::PinNotifier;
use crate::modules::overview::ports::{ActivityStats, PlatformSignals};
use crate::modules::profiles::ports::{FidelityLab, ProfileRegistry};
use crate::modules::profiles::registry::BundleTrust;
use crate::modules::reports::ScheduleRunner;
use crate::modules::reports::render::ReportRenderer;
use crate::modules::reports::schedule::ReportNotifier;
use crate::modules::sessions::actions::{
    AllowList, BlockingFeed, CaseOpener, LabReplayQueue, SessionControl,
};
use crate::modules::sessions::evidence::{LabEvidence, RecorderTrust};
use crate::modules::sessions::model::SessionStore;
use crate::modules::sessions::objects::ObjectCatalog;
use crate::modules::sessions::replay::ReplaySource;
use crate::modules::sharing::opsec::OpsecInventory;
use crate::modules::sharing::ports::{DisclosureChannel, DisclosurePackager, PublicationEngine};
use crate::modules::sharing::taxii::TaxiiMount;
use crate::modules::world::ports::{ContentQueue, WorldChecker, WorldPolicy};
use crate::outbound::feed::ChangeFeed;
use rsh_core::ports::{ObjectStore, SecretBox};

/// A store this API writes for another component to act on. The port inventory below cannot
/// see such a store: its port is a real one that keeps what it is given, and nothing fails when
/// nobody ever reads it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Handoff {
    /// A repository collection, an actor-state namespace, or a typed table (`table:Name`).
    pub store: &'static str,
    /// What the other component is to do with it.
    pub for_what: &'static str,
    /// The source file under `crates/` that takes it up, and a string found where it does;
    /// `None` while nothing does.
    pub reader: Option<(&'static str, &'static str)>,
}

const fn read(
    store: &'static str,
    for_what: &'static str,
    file: &'static str,
    at: &'static str,
) -> Handoff {
    Handoff {
        store,
        for_what,
        reader: Some((file, at)),
    }
}

const fn unread(store: &'static str, for_what: &'static str) -> Handoff {
    Handoff {
        store,
        for_what,
        reader: None,
    }
}

/// Every store written here for somebody else, reviewed. `tests/it/inventory.rs` fails on a
/// store that is neither here nor among the API's own, and on a reader that no longer holds
/// the string it is listed with.
pub const HANDOFFS: &[Handoff] = &[
    // Taken up.
    read(
        "published",
        "signed desired state the farm and the sensors pull",
        "rsh-farm/src/desired.rs",
        "desired_state",
    ),
    read(
        "kill_switch",
        "switches the sensors pull",
        "rsh-edge/src/kill.rs",
        "rshoney.kill-switches.v1",
    ),
    read(
        "cluster_ops",
        "merges, splits and pins for the clustering engine",
        "rsh-workers/src/stages/cluster/ops.rs",
        "\"cluster_ops\"",
    ),
    read(
        "novelty_verdicts",
        "triage verdicts for the novelty engine",
        "rsh-workers/src/stages/novelty/verdicts.rs",
        "\"novelty_verdicts\"",
    ),
    read(
        "table:TokenRow",
        "planted honeytokens the pipeline records trips against",
        "rsh-workers/src/sinks/store/derived.rs",
        "list::<Honeytoken>",
    ),
    read(
        "table:AlertDetails",
        "analyst fields of alerts, which the pipeline's updates keep",
        "rsh-workers/src/sinks/store/derived.rs",
        "get::<AlertDetails>",
    ),
    read(
        "persona",
        "personas for the farm nodes (the signed node catalogue)",
        "rsh-api/src/modules/fleet/delivery.rs",
        "repo_of::<Persona>",
    ),
    read(
        "profile_version",
        "profile releases for the farm nodes (the signed node catalogue)",
        "rsh-api/src/modules/fleet/delivery.rs",
        "repo_of::<ProfileVersion>",
    ),
    read(
        "placement",
        "where honeytokens are planted, which the pipeline writes into their trips",
        "rsh-workers/src/sinks/store/derived.rs",
        "PLACEMENT_INDEX",
    ),
    read(
        "generated_world",
        "generated worlds for the farm nodes (the signed node catalogue)",
        "rsh-api/src/modules/fleet/delivery.rs",
        "Repository<GeneratedWorld>",
    ),
    read(
        "alert_rule",
        "rules for the alert engine",
        "rsh-workers/src/console/mod.rs",
        "collection(\"alert_rule\")",
    ),
    read(
        "suppression",
        "suppressions for the alert engine, through their typed table",
        "rsh-workers/src/console/mod.rs",
        "list::<SuppressionRule>",
    ),
    read(
        "table:SuppressionRule",
        "suppressions, typed",
        "rsh-workers/src/console/mod.rs",
        "list::<SuppressionRule>",
    ),
    read(
        "notification_route",
        "routes for the alert engine",
        "rsh-workers/src/console/mod.rs",
        "up_to(\"notification_route\"",
    ),
    read(
        "maintenance_window",
        "windows for the alert engine",
        "rsh-workers/src/console/mod.rs",
        "collection(\"maintenance_window\")",
    ),
    read(
        "known_scanner",
        "scanners, for this API's response guard and the pipeline's stages",
        "rsh-workers/src/console/mod.rs",
        "list(\"known_scanner\")",
    ),
    read(
        "allow_entry",
        "the allow-list, for what this API serves and what the pipeline publishes",
        "rsh-workers/src/console/mod.rs",
        "list(\"allow_entry\")",
    ),
    unread("table:PersonaRow", "personas, typed"),
    unread("table:ProfileRow", "profile releases, typed"),
    unread("table:DecoyRow", "decoys, typed"),
    unread("table:SensorRow", "sensors, typed"),
    unread("table:DesiredStateDoc", "published states, typed"),
    unread("table:IntegrationRow", "integrations, typed"),
    unread("integration_record", "settings of the tools to connect to"),
    unread(
        "estate_exposure",
        "whether we run what a vulnerability affects and how many assets are exposed, for \
         the alert stage's `rshoney.estate` fields",
    ),
    unread("table:ApiKey", "API keys, typed"),
    unread("table:Approval", "approvals, typed"),
    unread("table:NamedGrant", "grants, typed"),
];

/// How the builder treats ports that are still in-memory stand-ins.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum StandInPolicy {
    /// Keep every stand-in: the test suites, and development on in-memory stores.
    #[default]
    Keep,
    /// Development on real stores: a capability without an adapter answers `not_configured`; a
    /// missing required adapter is tolerated (and left for the caller to log).
    Development,
    /// Anything else: as [`StandInPolicy::Development`], and a missing required adapter stops
    /// the build.
    Production,
}

/// A capability that answers `not_configured` while nothing real stands behind it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Capability {
    /// Stable name, the `capability` member of the problem document.
    pub name: &'static str,
    /// The `detail` of the problem document: what is missing.
    pub detail: &'static str,
}

macro_rules! capabilities {
    ($($const:ident = $name:literal: $detail:literal;)+) => {
        $(
            #[doc = concat!("`", $name, "`: ", $detail)]
            pub const $const: Capability = Capability { name: $name, detail: $detail };
        )+
        /// Every capability name a `not_configured` answer can carry.
        pub const CAPABILITIES: &[Capability] = &[$($const),+];
    };
}

capabilities! {
    BACKUPS = "backups":
        "no backup system is configured on this server; nothing was started";
    CASE_SYNC = "case_sync":
        "no case or ticketing tool is configured on this server; nothing was synchronised";
    SESSION_CONTROL = "session_control":
        "no control channel to the decoys is configured on this server; the session was not \
         touched";
    LAB_REPLAY = "lab_replay":
        "no lab replay queue is configured on this server; nothing was queued";
    FIDELITY_LAB = "fidelity_lab":
        "no fidelity lab is configured on this server; nothing was queued or scored";
    RETENTION = "retention":
        "this server cannot apply retention settings to the stores; nothing was changed";
    EVIDENCE_HOLDS = "evidence_holds":
        "this server has no store in which evidence could be held or counted; nothing was \
         changed";
    SINGLE_SIGN_ON = "single_sign_on":
        "single sign-on is set in the server's own configuration file and cannot be changed \
         here; nothing was changed";
    AUDIT_FORWARDING = "audit_forwarding":
        "no audit forwarder is configured on this server; the audit log would not be sent";
    LIVE_ALERT_CONFIG = "live_alert_config":
        "this server has no documents shared with the workers, so nothing says the alert engine \
         would apply this; nothing was stored";
    WEBHOOKS = "webhooks":
        "webhook delivery is not configured on this server; nothing would be sent";
    NOTIFICATIONS = "notifications":
        "no notification channel is configured on this server; nobody would be notified";
    KILL_SWITCH_NOTIFICATION = "kill_switch_notification":
        "no notification channel is configured for kill switches";
    RULE_EXPORT = "rule_export":
        "no rule repository is configured on this server; nothing was exported";
    HONEYTOKEN_MINTING = "honeytoken_minting":
        "no honeytoken keyring is configured on this server; no value was minted";
    WORLD_CONTENT = "world_content":
        "no world content builder is configured on this server; nothing was queued";
    CTI_SHARING = "cti_sharing":
        "no CTI platform is configured on this server; nothing was sent";
    CREDENTIAL_VALIDITY = "credential_validity":
        "no credential validity checker is configured on this server; nothing was checked";
    REPORT_SCHEDULES = "report_schedules":
        "nothing on this server runs report schedules; the schedule was not stored";
    REPORT_DELIVERY = "report_delivery":
        "no notification channel is configured on this server; the recipients of a report would \
         not be told";
}

/// An operation that answers `not_configured` without a capability.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Refusal {
    /// Operation id.
    pub operation: &'static str,
    /// Only the requests whose first member (a field or parameter) is the second are refused;
    /// `non_empty` stands for a list with something in it.
    pub variant: Option<(&'static str, &'static str)>,
}

const fn all(operation: &'static str) -> Refusal {
    Refusal {
        operation,
        variant: None,
    }
}

const fn only(operation: &'static str, field: &'static str, value: &'static str) -> Refusal {
    Refusal {
        operation,
        variant: Some((field, value)),
    }
}

/// Which operations answer `not_configured` without each capability (`listCapabilities`; the
/// contract declares the code on each, and the tests ask for every entry).
pub const REFUSALS: &[(Capability, &[Refusal])] = &[
    (BACKUPS, &[all("startBackup")]),
    (CASE_SYNC, &[all("syncCase")]),
    (
        SESSION_CONTROL,
        &[only("runSessionAction", "action", "hand_over_to_twin")],
    ),
    (
        LAB_REPLAY,
        &[only("runSessionAction", "action", "replay_in_lab")],
    ),
    (
        FIDELITY_LAB,
        &[
            all("getFidelityScorecard"),
            all("getProfileDiff"),
            all("replayMiss"),
            // Also refused, like a replay, while no lab worker is registered.
            all("createProfileLabJob"),
        ],
    ),
    (
        RETENTION,
        &[
            all("replaceRetention"),
            only("requestAdminChange", "change.kind", "retention"),
            only("executeAdminChange", "change.kind", "retention"),
            only("createApproval", "kind", "admin.retention_below_floor"),
            only("executeApproval", "kind", "admin.retention_below_floor"),
        ],
    ),
    (
        EVIDENCE_HOLDS,
        &[
            all("holdCase"),
            all("previewRetention"),
            only("requestAdminChange", "change.kind", "legal_hold_release"),
            only("executeAdminChange", "change.kind", "legal_hold_release"),
            only("createApproval", "kind", "admin.legal_hold_release"),
            only("executeApproval", "kind", "admin.legal_hold_release"),
        ],
    ),
    (
        SINGLE_SIGN_ON,
        &[
            only("requestAdminChange", "change.kind", "sso_settings"),
            only("executeAdminChange", "change.kind", "sso_settings"),
            only("createApproval", "kind", "admin.sso_change"),
            only("executeApproval", "kind", "admin.sso_change"),
        ],
    ),
    (
        AUDIT_FORWARDING,
        &[
            only("createIntegration", "forward_audit", "true"),
            only("replaceIntegration", "forward_audit", "true"),
            all("resetAuditForwarding"),
        ],
    ),
    (
        LIVE_ALERT_CONFIG,
        &[
            all("createNotificationRoute"),
            all("replaceNotificationRoute"),
            all("createMaintenanceWindow"),
            all("replaceMaintenanceWindow"),
            all("createSuppression"),
            all("replaceSuppression"),
        ],
    ),
    (
        WEBHOOKS,
        &[
            all("createWebhook"),
            all("replaceWebhook"),
            all("testWebhook"),
            all("retryDelivery"),
        ],
    ),
    (
        NOTIFICATIONS,
        &[
            only("runSessionAction", "action", "watch"),
            all("pinForNotification"),
            all("replacePin"),
        ],
    ),
    // Engaging a switch is never refused for it: the switch records that nobody was told.
    (KILL_SWITCH_NOTIFICATION, &[]),
    (RULE_EXPORT, &[all("exportRuleDraft")]),
    (
        HONEYTOKEN_MINTING,
        &[all("listTokenDescriptors"), all("createHoneytoken")],
    ),
    (WORLD_CONTENT, &[all("generateWorldContent")]),
    (
        CTI_SHARING,
        &[
            all("shareArtifact"),
            only("createApproval", "kind", "artifact.sharing"),
            only("executeApproval", "kind", "artifact.sharing"),
        ],
    ),
    (
        CREDENTIAL_VALIDITY,
        &[
            all("checkCredentialValidity"),
            all("approveValidityCheck"),
            only("executeApproval", "kind", "credentials.validity_check"),
        ],
    ),
    (
        REPORT_SCHEDULES,
        &[all("createReportSchedule"), all("replaceReportSchedule")],
    ),
    (
        REPORT_DELIVERY,
        &[
            only("createReportSchedule", "recipients", "non_empty"),
            only("replaceReportSchedule", "recipients", "non_empty"),
        ],
    ),
];

/// What the default of a port is worth.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PortClass {
    /// The default is the real thing: computed from the state repositories or configuration.
    Builtin,
    /// The server needs an adapter: outside development it does not start without one.
    Required,
    /// The server runs without an adapter and the capability answers `not_configured`.
    Capability(Capability),
    /// A reviewed stand-in that stays, with why it cannot report a success that did not happen.
    Reviewed(&'static str),
}

/// Where the implementation of a port came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PortSource {
    /// Given to the builder: an adapter.
    Injected,
    /// The default of the module that registered it.
    Default,
    /// A repository on the state store.
    Repository,
    /// A repository in process memory.
    MemoryRepository,
}

/// One port of an assembled application.
#[derive(Clone, Copy, Debug)]
pub struct PortEntry {
    /// The port's type.
    pub port: &'static str,
    /// Where its implementation came from.
    pub source: PortSource,
    /// What a default is worth (`None` for adapters and repositories, and for a default that
    /// is not in the table).
    pub class: Option<PortClass>,
    /// The capability that answers `not_configured` because of it.
    pub unconfigured: Option<Capability>,
}

impl PortEntry {
    /// Whether what stands behind the port only lives in this process.
    pub fn is_stand_in(&self) -> bool {
        match self.source {
            PortSource::Injected | PortSource::Repository => false,
            PortSource::MemoryRepository => true,
            PortSource::Default => !matches!(self.class, Some(PortClass::Builtin)),
        }
    }
}

macro_rules! table {
    ($id:ident: $($class:expr => [$($port:ty),+ $(,)?]),+ $(,)?) => {
        $($(
            if $id == TypeId::of::<$port>() {
                return Some($class);
            }
        )+)+
    };
}

/// The reviewed list: what the default of each port is worth. `None` for a port nobody has
/// classified, which a strict build refuses.
pub fn classify(id: TypeId) -> Option<PortClass> {
    use PortClass::{Builtin, Capability as Missing, Required, Reviewed};
    table! { id:
        // Computed from the state repositories, or plain configuration with safe defaults.
        Builtin => [
            BundleLimits,
            dyn OpsecInventory,
            dyn PublicationEngine,
            dyn AllowList,
            dyn ObjectCatalog,
            dyn CaseDirectory,
            dyn CaseOpener,
            dyn BlockingFeed,
            dyn RuleValidator,
            dyn ActivityStats,
            LiveHub,
            FleetLocks,
            TaxiiMount,
            ValiditySettings,
            ShareSettings,
            RecorderTrust,
            WorldPolicy,
            HealthPolicy,
            // Read from the uploaded releases.
            dyn ProfileRegistry,
            // No key: bundle signatures read as `unverified`, which a promotion needs an
            // approval for.
            BundleTrust,
            // The stored asset inventory: with nothing imported it names no asset and says
            // that no source is available.
            dyn ExposureCorrelator,
            StoredInventory,
            ImportLimits,
        ],
        // Nothing useful, or nothing safe, happens without an adapter.
        Required => [
            BundleObjects,
            dyn AuditLog,
            dyn SessionStore,
            dyn ObjectStore,
            dyn ClusterPort,
            dyn CredentialStore,
            dyn PatternStore,
            dyn DirectoryIndex,
            dyn HoneyCredentialStore,
            dyn TripStore,
            dyn ArtifactCatalog,
            dyn SampleVault,
            dyn ArchiveBuilder,
            dyn DisclosurePackager,
            dyn EvidencePackager,
            dyn ReportRenderer,
            dyn PlatformSignals,
            dyn ExploitStats,
            dyn NoveltyQueue,
            dyn PipelineMaintenance,
            dyn SecretBox,
            dyn Signer,
            dyn ChangeFeed,
        ],
        Missing(BACKUPS) => [dyn BackupRunner],
        Missing(CASE_SYNC) => [dyn CaseToolSync],
        Missing(SESSION_CONTROL) => [dyn SessionControl],
        Missing(LAB_REPLAY) => [dyn LabReplayQueue],
        Missing(FIDELITY_LAB) => [dyn FidelityLab],
        Missing(RETENTION) => [dyn RetentionApplier],
        Missing(EVIDENCE_HOLDS) => [dyn RetentionGuard],
        Missing(SINGLE_SIGN_ON) => [dyn SsoApplier],
        Missing(AUDIT_FORWARDING) => [dyn AuditForwarder],
        Missing(LIVE_ALERT_CONFIG) => [dyn LiveAlertConfig],
        Missing(WEBHOOKS) => [dyn WebhookSender],
        Missing(NOTIFICATIONS) => [dyn PinNotifier],
        Missing(KILL_SWITCH_NOTIFICATION) => [dyn KillSwitchNotifier],
        Missing(RULE_EXPORT) => [dyn RuleRepository],
        Missing(HONEYTOKEN_MINTING) => [dyn TokenMinter],
        Missing(WORLD_CONTENT) => [dyn ContentQueue],
        Missing(CTI_SHARING) => [dyn CtiSink],
        Missing(CREDENTIAL_VALIDITY) => [dyn ValidityChecker],
        Missing(REPORT_SCHEDULES) => [dyn ScheduleRunner],
        Missing(REPORT_DELIVERY) => [dyn ReportNotifier],
        Reviewed("answers that a disclosure is held, never that it was sent") => [
            dyn DisclosureChannel,
        ],
        Reviewed("holds no telemetry, so health is reported as unknown") => [dyn FleetTelemetry],
        Reviewed("holds no lab reference or result, so those views are empty") => [
            dyn LabEvidence,
        ],
        Reviewed("rebuilds replay frames from the stored transactions and objects") => [
            dyn ReplaySource,
        ],
        Reviewed("evaluates rules over the stored sessions it can read") => [dyn RuleTester],
        Reviewed(
            "runs the platform's world rules and adds only the findings a builder recorded"
        ) => [dyn WorldChecker],
    }
    None
}
