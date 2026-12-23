//! Identifiers of objects the control plane owns that `rsh-core` does not name.
//!
//! They reuse `rsh_core::ids::Id`: same `<prefix>_<26 Crockford base32>` layout (a UUIDv7), same
//! strict parsing, same JSON Schema. Objects named by `rsh-core` (decoys, sessions, alerts…) use
//! the `rsh-core` identifiers directly.

use rsh_core::ids::{Id, IdKind};

macro_rules! api_kinds {
    ($($(#[$m:meta])* $kind:ident / $alias:ident => $prefix:literal),+ $(,)?) => {
        /// Marker types of the identifiers below.
        pub mod kind {
            $(
                $(#[$m])*
                #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
                pub enum $kind {}
                impl rsh_core::ids::IdKind for $kind {
                    const PREFIX: &'static str = $prefix;
                    const NAME: &'static str = stringify!($kind);
                }
            )+
        }
        $(
            $(#[$m])*
            pub type $alias = Id<kind::$kind>;
        )+

        /// Every prefix defined here (they must not collide with `rsh-core`'s).
        pub const API_PREFIXES: &[&str] = &[$($prefix),+];
    };
}

api_kinds! {
    /// A request handled by the API (`req_`), echoed in `X-Request-Id`.
    Request / RequestId => "req",
    /// A two-person approval request (`apv_`).
    Approval / ApprovalId => "apv",
    /// An API key for automation (`key_`).
    ApiKey / ApiKeyId => "key",
    /// A named grant (`grt_`).
    Grant / GrantId => "grt",
    /// An audit record (`aud_`).
    AuditRecord / AuditRecordId => "aud",
    /// A kill-switch activation (`ksw_`).
    KillSwitch / KillSwitchId => "ksw",
    /// A node credential (`ncr_`).
    NodeCredential / NodeCredentialId => "ncr",
    /// An alert suppression or mute rule (`sup_`).
    Suppression / SuppressionId => "sup",
    /// A webhook subscription (`whk_`).
    Webhook / WebhookId => "whk",
    /// One webhook delivery (`dlv_`).
    Delivery / DeliveryId => "dlv",
    /// A saved search (`svs_`).
    SavedSearch / SavedSearchId => "svs",
    /// A credential attempt (`cra_`).
    CredentialAttempt / CredentialAttemptId => "cra",
    /// A detection rule (`rul_`).
    Rule / RuleId => "rul",
    /// A detection-rule draft from the content factory (`rdr_`).
    RuleDraft / RuleDraftId => "rdr",
    /// A notification route (`rte_`).
    NotificationRoute / NotificationRouteId => "rte",
    /// A maintenance window (`mnt_`).
    MaintenanceWindow / MaintenanceWindowId => "mnt",
    /// A known-scanner list entry (`ksc_`).
    KnownScanner / KnownScannerId => "ksc",
    /// An intelligence feed (`fed_`).
    Feed / FeedId => "fed",
    /// A key that reads the list of one feed (`fky_`).
    FeedKey / FeedKeyId => "fky",
    /// The key of a lab worker (`lbw_`).
    LabWorker / LabWorkerId => "lbw",
    /// An entry of a feed (`fde_`).
    FeedEntry / FeedEntryId => "fde",
    /// An allow-list entry (`alw_`).
    AllowEntry / AllowEntryId => "alw",
    /// A disclosure package (`dsc_`).
    Disclosure / DisclosureId => "dsc",
    /// A report (`rpt_`).
    Report / ReportId => "rpt",
    /// A report schedule (`rsc_`).
    ReportSchedule / ReportScheduleId => "rsc",
    /// A fictional organisation of the world builder (`wrl_`).
    World / WorldId => "wrl",
    /// A content-generation job (`cjb_`).
    ContentJob / ContentJobId => "cjb",
    /// A miss: a request without an exact answer (`mis_`).
    Miss / MissId => "mis",
    /// A probe corpus (`cor_`).
    Corpus / CorpusId => "cor",
    /// A lab replay (`lrp_`).
    LabReplay / LabReplayId => "lrp",
    /// A case note (`not_`).
    Note / NoteId => "not",
    /// An item attached to a case (`itm_`).
    CaseItem / CaseItemId => "itm",
    /// A sealed evidence export (`evx_`).
    EvidenceExport / EvidenceExportId => "evx",
    /// A novelty candidate (`nov_`).
    NoveltyCandidate / NoveltyCandidateId => "nov",
    /// An integration (`int_`).
    Integration / IntegrationId => "int",
    /// A licence-register entry (`lic_`).
    Licence / LicenceId => "lic",
    /// A backup (`bak_`).
    Backup / BackupId => "bak",
    /// A pin for notification (`pin_`).
    Pin / PinId => "pin",
    /// A honeytoken placement (`plc_`).
    Placement / PlacementId => "plc",
    /// A honeytoken trip (`trp_`).
    TokenTrip / TokenTripId => "trp",
    /// An artifact archive job (`arc_`).
    ArchiveJob / ArchiveJobId => "arc",
    /// A request to check captured credentials against the directory (`vck_`).
    ValidityCheck / ValidityCheckId => "vck",
    /// A share of an artifact with a partner (`ash_`).
    ArtifactShare / ArtifactShareId => "ash",
    /// A detection job: rule test, backtest or export (`djb_`).
    DetectionJob / DetectionJobId => "djb",
    /// A triage verdict on a novelty candidate (`nvd_`).
    NoveltyVerdict / NoveltyVerdictId => "nvd",
    /// An analyst operation on actors (`aop_`).
    ActorOperation / ActorOperationId => "aop",
}

/// Prefix of an `rsh-api` identifier kind (for messages).
pub fn prefix_of<K: IdKind>() -> &'static str {
    K::PREFIX
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prefixes_are_unique_and_disjoint_from_core() {
        let mut all: Vec<&str> = API_PREFIXES.to_vec();
        all.extend_from_slice(rsh_core::AnyId::PREFIXES);
        let n = all.len();
        all.sort_unstable();
        all.dedup();
        assert_eq!(all.len(), n, "duplicate identifier prefix");
    }

    #[test]
    fn round_trip() {
        let env = rsh_base::TestEnv::default();
        let id = ApprovalId::generate(&env);
        assert!(id.to_string().starts_with("apv_"));
        assert_eq!(id.to_string().parse::<ApprovalId>().ok(), Some(id));
        assert_eq!(prefix_of::<kind::Approval>(), "apv");
    }
}
