//! Tables the workers pipeline writes and the API reads (docs/06 §3, docs/05 §7): session
//! and visit summaries, findings, source links, and the alert details that the console's
//! triage works on.
//!
//! They arrive with migration 0003 and are listed by [`super::model::all_tables`], not by
//! [`super::model::tables`] (whose set is frozen with migration 0002). Migration 0004 adds the
//! intake tables ([`intake_tables`]): protected credential records, late enrichment updates
//! and quarantined events, which the workers wrote only as generic documents before. Every value an
//! attacker could influence (paths, user names, user agents, tool names…) is stored as data
//! and bound as a parameter; the writers bound list lengths and text sizes.
//!
//! Lists over these tables go through [`super::StateStore::query_rows`] (filters, sort and
//! keyset pagination pushed down to the store) and counts through
//! [`super::StateStore::aggregate_rows`].

use std::net::IpAddr;

use rsh_core::ids::{Id, kind as core};
use rsh_core::{ExposureClass, Severity, Timestamp};

use super::entity::{entity, kinds};

/// Identifier kinds of the pipeline tables (rsh-core covers sessions and alerts).
pub mod kind {
    use super::kinds;

    kinds! {
        /// A visit: one source's activity across decoys within a window.
        Visit => "vis",
        /// A finding of an analysis stage (exploit match, novelty, internal source…).
        Finding => "fnd",
        /// A link between two sources, or a source and something else.
        SourceLink => "slk",
        /// A protected credential record (migration 0004).
        CredentialRecord => "crd",
        /// A full enrichment result that arrived after its event (migration 0004).
        EnrichmentUpdate => "enu",
        /// An event the pipeline quarantined (migration 0004).
        Quarantine => "qrn",
    }
}

entity! {
    /// A session summary as the sessionise stage last published it. The row id is the
    /// session's identifier; `version` only grows.
    pub struct SessionRow {
        table: "sessions",
        id: core::Session,
        fields: {
            /// Summary version (later versions replace earlier ones).
            version: i64,
            /// Whether the session is closed.
            closed: bool,
            /// Why it closed.
            close_reason: Option<String>,
            /// First event.
            started_at: Timestamp,
            /// Last event.
            last_seen: Timestamp,
            /// Duration, milliseconds.
            duration_ms: i64,
            /// Decoy identifier.
            decoy_id: Option<String>,
            /// Sensor identifier.
            sensor_id: Option<String>,
            /// Persona.
            persona: Option<String>,
            /// Profile `name@version`.
            profile: Option<String>,
            /// Exposure class of the decoy.
            exposure: Option<ExposureClass>,
            /// Source address.
            source_ip: Option<IpAddr>,
            /// Source port.
            source_port: Option<i64>,
            /// Source autonomous system.
            asn: Option<i64>,
            /// Its organisation.
            as_org: Option<String>,
            /// Source country (ISO 3166 alpha-2).
            country: Option<String>,
            /// Destination address.
            destination_ip: Option<IpAddr>,
            /// Destination port.
            destination_port: Option<i64>,
            /// Transport.
            transport: Option<String>,
            /// First application protocol.
            protocol: Option<String>,
            /// Every application protocol.
            protocols: Vec<String>,
            /// Events.
            event_count: i64,
            /// Transactions.
            transaction_count: i64,
            /// Credential attempts.
            credential_count: i64,
            /// Accepted credential attempts.
            credentials_accepted: i64,
            /// Files.
            file_count: i64,
            /// Commands.
            command_count: i64,
            /// Honeytoken trips.
            token_trip_count: i64,
            /// Response sources that answered (`exact`, `twin`…).
            response_sources: Vec<String>,
            /// Furthest attack stage.
            stage: Option<String>,
            /// Outcome.
            outcome: String,
            /// Attributed vulnerabilities.
            vulns: Vec<String>,
            /// Techniques.
            techniques: Vec<String>,
            /// Tool.
            tool: Option<String>,
            /// Source class.
            source_class: Option<String>,
            /// The pipeline's cluster reference.
            actor_ref: Option<String>,
            /// The actor that cluster maps to, when known.
            actor_id: Option<Id<core::Actor>>,
            /// Highest severity of the alerts on this session.
            severity: Option<Severity>,
            /// Highest novelty score.
            novelty_max: Option<f64>,
            /// JA3.
            ja3: Option<String>,
            /// JA4.
            ja4: Option<String>,
            /// HASSH.
            hassh: Option<String>,
            /// User agent.
            user_agent: Option<String>,
            /// User names tried (bounded).
            usernames: Vec<String>,
            /// Paths requested (bounded).
            paths: Vec<String>,
            /// SHA-256 of the files seen.
            file_digests: Vec<String>,
            /// Whether a honey credential was used.
            honey_credential_used: bool,
            /// Packet capture in the object store.
            capture_sha256: Option<String>,
            /// The rest of the summary (counts, datasets, fingerprints, files), bounded.
            detail: serde_json::Value,
        },
        unique: [],
        references: [],
        checks: [],
        indexes: [["started_at"], ["last_seen"], ["source_ip"], ["decoy_id"], ["actor_id"]],
        soft_delete: false,
        history: false,
    }
}

entity! {
    /// A visit: one source's activity across decoys.
    pub struct VisitRow {
        table: "visits",
        id: kind::Visit,
        fields: {
            /// The pipeline's visit key.
            visit_key: String,
            /// Summary version.
            version: i64,
            /// Whether the visit is closed.
            closed: bool,
            /// Why it closed.
            close_reason: Option<String>,
            /// Source address.
            source_ip: Option<IpAddr>,
            /// First activity.
            first_seen: Timestamp,
            /// Last activity.
            last_seen: Timestamp,
            /// Sessions (bounded).
            sessions: Vec<String>,
            /// Sessions in total.
            session_count: i64,
            /// Decoys (bounded).
            decoys: Vec<String>,
            /// Decoys in total.
            decoy_count: i64,
            /// Protocols.
            protocols: Vec<String>,
        },
        unique: [["visit_key"]],
        references: [],
        checks: [],
        indexes: [["last_seen"], ["source_ip"]],
        soft_delete: false,
        history: false,
    }
}

entity! {
    /// A finding of an analysis stage.
    pub struct FindingRow {
        table: "findings",
        id: kind::Finding,
        fields: {
            /// The pipeline's record key (idempotence).
            record_key: String,
            /// Stage that produced it.
            stage: String,
            /// Kind (`exploit_match`, `novelty`, `internal_source`…).
            kind: String,
            /// Severity.
            severity: Severity,
            /// Detection time.
            detected_at: Timestamp,
            /// Source address.
            source_ip: Option<IpAddr>,
            /// Session.
            session_id: Option<String>,
            /// Decoy.
            decoy_id: Option<String>,
            /// Event key.
            event_key: Option<String>,
            /// Summary.
            summary: String,
            /// Stage-specific detail (bounded).
            detail: serde_json::Value,
        },
        unique: [["record_key"]],
        references: [],
        checks: [],
        indexes: [["detected_at"], ["kind"], ["session_id"], ["source_ip"]],
        soft_delete: false,
        history: false,
    }
}

entity! {
    /// A link between two sources (shared credentials, fingerprints, infrastructure…).
    pub struct SourceLinkRow {
        table: "source_links",
        id: kind::SourceLink,
        fields: {
            /// The pipeline's record key (idempotence).
            record_key: String,
            /// Link type.
            link_type: String,
            /// One end.
            from_ref: String,
            /// The other end.
            to_ref: String,
            /// Strength, 0–1.
            strength: f64,
            /// Evidence references (bounded).
            evidence: Vec<String>,
            /// When the pipeline last linked them.
            linked_at: Timestamp,
        },
        unique: [["record_key"]],
        references: [],
        checks: [],
        indexes: [["from_ref"], ["to_ref"]],
        soft_delete: false,
        history: false,
    }
}

entity! {
    /// The details of an alert that the console lists and triages. Same identifier as the
    /// `alerts` row; the pipeline writes the detection fields, analysts the triage fields,
    /// each keeping the other's (revision-checked read-merge-write).
    pub struct AlertDetails {
        table: "alert_details",
        id: core::Alert,
        fields: {
            /// Rule.
            rule: String,
            /// Title.
            title: String,
            /// Severity.
            severity: Severity,
            /// Triage state as the console shows it (`open`, `acknowledged`, `closed`).
            status: String,
            /// First occurrence.
            raised_at: Timestamp,
            /// Last occurrence.
            last_seen: Timestamp,
            /// Occurrences.
            occurrences: i64,
            /// Sessions (bounded).
            sessions: Vec<String>,
            /// First decoy.
            decoy_id: Option<String>,
            /// Decoys (bounded).
            decoys: Vec<String>,
            /// First source address.
            source_ip: Option<IpAddr>,
            /// Sources (bounded).
            sources: Vec<String>,
            /// First actor.
            actor_id: Option<String>,
            /// Actors (bounded).
            actors: Vec<String>,
            /// Why it was raised (bounded).
            reasons: Vec<String>,
            /// Deduplication key.
            dedup_key: Option<String>,
            /// Summary.
            summary: Option<String>,
            /// Exposure class of the decoy, as the pipeline computed it (W3).
            decoy_exposure: Option<ExposureClass>,
            /// Exposure correlation, as the pipeline computed it (W1: affected assets of
            /// ours, their versions and owners; open shape, bounded by the writer).
            exposure_correlation: Option<serde_json::Value>,
            /// Assignee (principal).
            assignee: Option<String>,
            /// Who acknowledged it.
            acknowledged_by: Option<String>,
            /// When.
            acknowledged_at: Option<Timestamp>,
            /// Who closed it.
            closed_by: Option<String>,
            /// When.
            closed_at: Option<Timestamp>,
            /// Why.
            close_reason: Option<String>,
            /// Comment.
            close_comment: Option<String>,
            /// Linked case.
            case_id: Option<String>,
            /// Suppression rule that matched.
            suppressed_by: Option<String>,
            /// Sessions of the alert, when known: more than `sessions` lists when the list
            /// was cut. With `sessions_cut` it is a lower bound.
            sessions_total: Option<i64>,
            /// The list of sessions does not hold every session of the alert (`None`: written
            /// before this was recorded).
            sessions_cut: Option<bool>,
        },
        unique: [],
        references: [],
        checks: [],
        indexes: [["raised_at"], ["status"], ["rule"], ["source_ip"], ["assignee"], ["case_id"]],
        later_indexes: [["created_at", "id"]],
        later_columns: ["sessions_total", "sessions_cut"],
        soft_delete: false,
        history: true,
    }
}

entity! {
    /// A protected credential record (rsh-credintel), as the credentials stage produced it:
    /// the capture context, the user name as received, keyed hashes and the shape of the
    /// secret. It holds no clear secret and no sealed material: those stay in the record's
    /// document, which only the reveal path reads. Rows follow the credential retention
    /// (`RetentionPolicy::credentials_days`, [`crate::jobs::Jobs::expire_credentials`]).
    pub struct CredentialRow {
        table: "credential_records",
        id: kind::CredentialRecord,
        fields: {
            /// rsh-credintel record identifier (`cred_…`).
            record_id: String,
            /// The pipeline's record key (idempotence).
            record_key: String,
            /// Record format version.
            schema_version: i64,
            /// Capture time.
            observed_at: Timestamp,
            /// Decoy.
            decoy_id: Option<String>,
            /// Product profile served.
            product: Option<String>,
            /// Engine protocol (`ssh`, `http`…).
            service: String,
            /// Source address.
            source_ip: Option<IpAddr>,
            /// Source port.
            source_port: Option<i64>,
            /// Session.
            session_id: Option<String>,
            /// Source class from enrichment.
            source_class: Option<String>,
            /// Whether the decoy is an internal tripwire.
            internal_decoy: bool,
            /// Mechanism (`password`, `ntlm`, `basic`…).
            mechanism: String,
            /// User name as received (lossy text, bounded).
            username: Option<String>,
            /// Domain, realm or database as received (bounded).
            auth_domain: Option<String>,
            /// Client-declared workstation (bounded).
            workstation: Option<String>,
            /// Keyed hash of the canonical user name, `<key id>:<hex>`.
            user_hash: Option<String>,
            /// Kind of secret (`none`, `plaintext`, `challenge_response`, `hash`, `public_key`).
            secret_kind: String,
            /// Scheme of a challenge–response or hash, algorithm of a public key.
            secret_scheme: Option<String>,
            /// Keyed hash of the full secret, `<key id>:<hex>` (grouping and equality).
            secret_hash: Option<String>,
            /// Keyed hash of the (user name, secret) pair, `<key id>:<hex>`.
            pair_hash: Option<String>,
            /// SHA-256 fingerprint of an offered public key.
            public_key_fingerprint: Option<String>,
            /// Length of the secret as received, bytes.
            secret_len: i64,
            /// Whether the sealed copy was truncated.
            truncated: bool,
            /// Whether sealed material includes an offline-cracking line.
            crackable: bool,
            /// Whether sealed material exists (in the record's document).
            sealed: bool,
            /// Shape features of a clear-text password and other open detail (bounded).
            detail: serde_json::Value,
        },
        unique: [["record_id"]],
        references: [],
        checks: [],
        indexes: [["observed_at"], ["source_ip"], ["session_id"], ["secret_hash"], ["user_hash"]],
        soft_delete: false,
        history: false,
    }
}

entity! {
    /// A full enrichment result that completed after its event was processed: what changed
    /// and the main facts of the new context, the full context bounded in `context`.
    pub struct EnrichmentRow {
        table: "enrichment_updates",
        id: kind::EnrichmentUpdate,
        fields: {
            /// The pipeline's record key (idempotence).
            record_key: String,
            /// Source address.
            source_ip: Option<IpAddr>,
            /// Session of the event that requested it.
            session_id: Option<String>,
            /// Key of the event that requested it.
            event_key: String,
            /// When the enrichment completed.
            enriched_at: Timestamp,
            /// Fields that differ from the fast-path context.
            changed: Vec<String>,
            /// Autonomous system.
            asn: Option<i64>,
            /// Its organisation.
            as_org: Option<String>,
            /// Country (ISO 3166 alpha-2).
            country: Option<String>,
            /// Reverse DNS name.
            reverse_dns: Option<String>,
            /// Whether the name resolves back to the address.
            reverse_dns_confirmed: bool,
            /// Network classes set (`hosting`, `tor`, `research_scanner`…).
            classes: Vec<String>,
            /// Whether the address is on an allow-list.
            allow_listed: bool,
            /// The full context (bounded).
            context: serde_json::Value,
        },
        unique: [["record_key"]],
        references: [],
        checks: [],
        indexes: [["enriched_at"], ["source_ip"], ["session_id"]],
        soft_delete: false,
        history: false,
    }
}

entity! {
    /// An event the pipeline quarantined, with the reason. The payload itself is not stored
    /// here (it is in the dead-letter stream); only its digest and length.
    pub struct QuarantineRow {
        table: "quarantines",
        id: kind::Quarantine,
        fields: {
            /// The pipeline's record key (idempotence).
            record_key: String,
            /// Stage that quarantined it.
            stage: String,
            /// Reason code (`oversize`, `malformed_json`, `schema_mismatch`…).
            code: String,
            /// Detail (sanitised, bounded).
            detail: String,
            /// Bus subject.
            subject: Option<String>,
            /// Stream.
            stream: Option<String>,
            /// Sequence in the stream.
            stream_sequence: Option<i64>,
            /// Producer.
            producer: Option<String>,
            /// SHA-256 of the payload, hexadecimal.
            payload_sha256: String,
            /// Payload size, bytes.
            payload_len: i64,
            /// When it was quarantined (pipeline clock).
            quarantined_at: Timestamp,
        },
        unique: [["record_key"]],
        references: [],
        checks: [],
        indexes: [["quarantined_at"], ["code"], ["producer"]],
        soft_delete: false,
        history: false,
    }
}

/// The intake tables of migration 0004 (credential records, enrichment updates, quarantines),
/// in creation order.
pub fn intake_tables() -> Vec<&'static super::table::TableSpec> {
    use super::entity::Entity;
    vec![
        CredentialRow::TABLE,
        EnrichmentRow::TABLE,
        QuarantineRow::TABLE,
    ]
}

/// The pipeline tables of migration 0003, in creation order (the intake tables of migration
/// 0004 are [`intake_tables`]).
pub fn tables() -> Vec<&'static super::table::TableSpec> {
    use super::entity::Entity;
    vec![
        SessionRow::TABLE,
        VisitRow::TABLE,
        FindingRow::TABLE,
        SourceLinkRow::TABLE,
        AlertDetails::TABLE,
    ]
}
