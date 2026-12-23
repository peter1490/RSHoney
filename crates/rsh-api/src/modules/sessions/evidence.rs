//! Session evidence for the console (docs/05 §2.3 "Evidence", §2.13 custody, workflows W5 and
//! W7): the custody record of a session and what the lab learned about it.
//!
//! **Custody** (`getSessionCustody`). The recorder seals one manifest per session
//! (`rsh-recorder`, `rshoney.recorder.session-manifest/1`) and stores it under its SHA-256; the
//! pipeline reports that digest as the session's `capture_sha256`. The record reads the
//! manifest from the object store, re-hashes it, checks its Ed25519 seal (against the key it
//! names, and against the configured trust anchors, [`RecorderTrust`], when there are any),
//! places it in its decoy's chain (sequence, the predecessor's digest, whether that predecessor
//! is held and links back), lists the recorded artifacts with whether each is held, and adds
//! the session's audit trail: every audited action on the session and every download of its
//! recording, the manifest and its other files but not the bodies, whose digest names the same
//! bytes in any session (who, what, when, outcome, the record's hash and its predecessor's in
//! the audit chain). Source addresses and details of those records stay behind `audit.read`; the record
//! itself needs only `data.read`, and reading it is audited.
//!
//! **Lab** (`getSessionLabEvidence`). Responses a reference system gave in the lab to the
//! session's requests, and the results of lab replays (`replay_in_lab`), from the
//! [`LabEvidence`] port; requests still in the [`LabReplayQueue`](super::actions::LabReplayQueue)
//! appear as `queued`. Reference bytes answer attacker requests (they can reflect them), so
//! they are served like replay frames: base64 data, cut at 64 KiB each and 4 MiB per answer,
//! never as content the console could render. Nothing writes the port in this crate: the lab's
//! replay runner (`rsh-lab`, consuming the replay queue inside the lab network) must record
//! each result and each reference response through an adapter of [`LabEvidence`]; the default
//! is [`MemoryLabEvidence`].

use std::collections::{BTreeSet, HashMap};
use std::sync::Arc;

use axum::response::{IntoResponse, Response};
use base64::Engine;
use bytes::Bytes;
use http::{HeaderValue, StatusCode, header};
use parking_lot::RwLock;
use rsh_base::BoxFuture;
use rsh_core::ports::ObjectStore;
use rsh_core::{SessionId, Sha256Digest, Timestamp, TransactionId};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::json;

use super::actions::{LabReplayQueue, LabReplayRequest};
use super::marks::{self, Withheld};
use super::model::SessionStore;
use crate::app::{ApiPath, Ctx, Registrar};
use crate::audit::{AuditEvent, AuditOutcome, AuditRecord, audit_fields};
use crate::auth::PrincipalKind;
use crate::authz::{Access, Permission};
use crate::contract::Op;
use crate::error::ApiError;
use crate::ids::LabReplayId;
use crate::list::filter::Filter;
use crate::list::{ListQuery, SortKey, SortSpec};
use crate::macros::api_enum;
use crate::modules::profiles::lab::model::{LabProvenance, LabWorkerRef};
use crate::store::StoreError;

/// Largest manifest read, bytes.
pub const MAX_MANIFEST_BYTES: usize = 8 * 1024 * 1024;
/// Most artifacts listed (and checked) per manifest.
pub const MAX_CUSTODY_ARTIFACTS: usize = 500;
/// Most audit records in a custody record.
pub const MAX_CUSTODY_AUDIT: usize = 500;
/// Most files of a recording whose audit records a custody record lists (a recorder writes a
/// packet capture, a key log and notes).
const MAX_CUSTODY_OBJECTS: usize = 16;
/// Most reference responses per answer.
pub const MAX_REFERENCES: usize = 200;
/// Most lab replays per answer.
pub const MAX_LAB_REPLAYS: usize = 100;
/// Most bytes of one reference response served.
pub const MAX_REFERENCE_BYTES: usize = 64 * 1024;
/// Most reference bytes per answer (before base64).
pub const MAX_LAB_PAGE_BYTES: usize = 4 * 1024 * 1024;
/// Most transactions of one lab replay result served.
pub const MAX_REPLAYED_TRANSACTIONS: usize = 1000;
/// Most differences listed per comparison.
pub const MAX_DIFFERENCES: usize = 50;

/// Registers the routes.
pub fn register(r: &mut Registrar) {
    r.port(|| Arc::new(RecorderTrust::default()));
    r.port(|| Arc::new(MemoryLabEvidence::default()) as Arc<dyn LabEvidence>);
    r.add(
        Op::get(
            "/api/v1/sessions/{id}/custody",
            "getSessionCustody",
            Access::Permission(Permission::Read),
        )
        .summary("Custody record of a session: sealed manifest, chain position, audit trail")
        .describe(
            "The recorder's manifest of the session (read from the object store and re-hashed), \
             its Ed25519 seal (checked against the key it names and, when the deployment \
             configures trust anchors, against those), its position in the decoy's manifest \
             chain (sequence, predecessor digest, whether the predecessor is held and links \
             back), the recorded artifacts with whether each is held, and the session's audit \
             trail (actions on the session, downloads of its recording: who, what, when, \
             outcome, record hashes). Readable with `data.read`; source addresses and details \
             of the audit records need `audit.read` (`listAuditRecords`). Every read is \
             audited.",
        )
        .path_param::<SessionId>("id", "Session identifier.")
        .ok::<SessionCustody>(200, "The custody record.")
        .response_header("Cache-Control", "`no-store`.")
        .audit_read(),
        custody,
    );
    r.add(
        Op::get(
            "/api/v1/sessions/{id}/lab",
            "getSessionLabEvidence",
            Access::Permission(Permission::Read),
        )
        .summary("Reference (lab) responses and lab replay results of a session")
        .describe(
            "What the reference systems answered in the lab to this session's requests, and \
             each lab replay (`replay_in_lab`): queued, running, completed (per transaction: \
             identical, different, no answer, error) or failed, and whether a reference \
             misbehaved (a candidate unknown flaw, workflow W7). Reference bytes are served \
             base64-encoded only (`data_b64`, media type `application/octet-stream`), cut at \
             64 KiB each and 4 MiB per answer; the console must decode them as data and never \
             render them. Every read is audited.",
        )
        .path_param::<SessionId>("id", "Session identifier.")
        .ok::<SessionLabEvidence>(200, "Reference responses and replay results.")
        .response_header(
            "Content-Disposition",
            "`attachment`: never displayed inline.",
        )
        .response_header("Cache-Control", "`no-store`.")
        .audit_read(),
        lab,
    );
}

// ---------------------------------------------------------------------------------------------
// Custody
// ---------------------------------------------------------------------------------------------

/// Public keys trusted to seal recording manifests (the farm nodes' recorder keys). Empty by
/// default: seals are then checked against the key each manifest names only.
#[derive(Clone, Debug, Default)]
pub struct RecorderTrust {
    /// Trusted keys.
    pub keys: Vec<rsh_recorder::TrustedKey>,
}

api_enum! {
    /// What the seal check of a manifest found.
    pub enum SealStatus {
        /// The signature verifies and the key is one of the configured trust anchors.
        Trusted => "trusted",
        /// The signature verifies under the key the manifest names; no trust anchor is
        /// configured, so who holds that key is not established here.
        ValidUnpinned => "valid_unpinned",
        /// The signature verifies, but the key is not among the configured trust anchors.
        UntrustedKey => "untrusted_key",
        /// The signature does not match the manifest (altered after sealing) or is malformed.
        Invalid => "invalid",
        /// The manifest carries no seal.
        Unsealed => "unsealed",
    }
}

/// The seal of a manifest.
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct SealCheck {
    /// What the check found.
    pub status: SealStatus,
    /// Algorithm (`ed25519`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub algorithm: Option<String>,
    /// Key identifier the manifest names.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key_id: Option<String>,
    /// Public key the manifest names (hex).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub public_key: Option<String>,
    /// Why the check failed, when it did.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub problem: Option<String>,
}

/// Where a manifest sits in its decoy's chain.
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct ChainPosition {
    /// Decoy whose chain it is.
    pub decoy_id: String,
    /// Position (0 for the decoy's first manifest).
    pub sequence: u64,
    /// Digest of the previous manifest (absent for sequence 0).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub prev_manifest_sha256: Option<Sha256Digest>,
    /// Whether the previous manifest is held in the object store.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub previous_held: Option<bool>,
    /// Whether the previous manifest belongs to the same decoy and has the sequence just
    /// before (a gap or another decoy means a deletion or an alteration).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub previous_links: Option<bool>,
}

/// One artifact the recorder listed.
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct CustodyArtifact {
    /// Name in the manifest (`wire.pcapng`, `body-0001`…).
    pub name: String,
    /// Kind (`packet_capture`, `tls_key_log`, `notes`, `body`).
    pub kind: String,
    /// Media type the recorder declared.
    pub media_type: String,
    /// Digest.
    pub sha256: Sha256Digest,
    /// Size, bytes.
    pub size: u64,
    /// A recording limit cut it.
    pub truncated: bool,
    /// Whether the object store holds it.
    pub held: bool,
    /// It holds, or may hold, a credential and the caller has no `credentials.cleartext`:
    /// why `downloadObject` refuses it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub withheld: Option<Withheld>,
}

/// The recording of a session and its integrity.
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct RecordingCustody {
    /// Digest of the sealed manifest (the session's `capture_sha256`).
    pub manifest_sha256: Sha256Digest,
    /// Whether the object store holds the manifest.
    pub held: bool,
    /// Whether the stored bytes hash to that digest.
    pub digest_verified: bool,
    /// Size of the manifest, bytes.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub size: Option<u64>,
    /// Manifest format.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub format: Option<String>,
    /// Software that recorded it (`rsh-recorder 0.1.0`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub software: Option<String>,
    /// Session identifier the manifest names (it must be this session).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub manifest_session_id: Option<String>,
    /// Recording start (RFC 3339, nanoseconds).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub started_at: Option<String>,
    /// Recording end.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub finished_at: Option<String>,
    /// Why it ended (`finished`, `cancelled`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub end_reason: Option<String>,
    /// The seal.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub seal: Option<SealCheck>,
    /// The chain position.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub chain: Option<ChainPosition>,
    /// Artifacts (at most 500).
    pub artifacts: Vec<CustodyArtifact>,
    /// More artifacts are listed in the manifest.
    pub artifacts_truncated: bool,
    /// A recording limit truncated the session.
    pub recording_truncated: bool,
    /// Recording limits hit.
    pub limits_hit: u64,
    /// Storage failures the recorder reported.
    pub storage_failures: u64,
    /// Why the manifest could not be read, when it could not.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub problem: Option<String>,
}

/// One audited action on the session or its recording.
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct CustodyEvent {
    /// Position in the audit log.
    pub seq: u64,
    /// Time.
    pub at: Timestamp,
    /// Who.
    pub actor: String,
    /// Principal kind.
    pub actor_kind: PrincipalKind,
    /// Action (operation id).
    pub action: String,
    /// Object kind (`session`, `object`).
    pub object_kind: String,
    /// Outcome.
    pub outcome: AuditOutcome,
    /// Hash of the audit record.
    pub record_hash: Sha256Digest,
    /// Hash of the record before it in the audit chain.
    pub prev_hash: Sha256Digest,
}

/// The custody record of a session.
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct SessionCustody {
    /// Session.
    pub session: SessionId,
    /// Decoy.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub decoy_id: Option<String>,
    /// When this record was assembled.
    pub generated_at: Timestamp,
    /// The recording (absent when the pipeline reported no manifest).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub recording: Option<RecordingCustody>,
    /// Audited actions on the session and its recording, oldest first.
    pub audit: Vec<CustodyEvent>,
    /// More audit records exist than listed (or the scan bound was reached).
    pub audit_truncated: bool,
}

fn digest_of(d: &rsh_recorder::sink::Sha256Digest) -> Sha256Digest {
    Sha256Digest(d.0)
}

fn artifact_kind(k: &rsh_recorder::ArtifactKind) -> &'static str {
    match k {
        rsh_recorder::ArtifactKind::PacketCapture { .. } => "packet_capture",
        rsh_recorder::ArtifactKind::TlsKeyLog { .. } => "tls_key_log",
        rsh_recorder::ArtifactKind::Notes { .. } => "notes",
        rsh_recorder::ArtifactKind::Body { .. } => "body",
    }
}

fn seal_check(
    bytes: &[u8],
    manifest: &rsh_recorder::SessionManifest,
    trust: &RecorderTrust,
) -> SealCheck {
    let Some(seal) = &manifest.seal else {
        return SealCheck {
            status: SealStatus::Unsealed,
            algorithm: None,
            key_id: None,
            public_key: None,
            problem: None,
        };
    };
    let named = [rsh_recorder::TrustedKey {
        key_id: seal.key_id.clone(),
        public_key: seal.public_key.clone(),
    }];
    let mut check = SealCheck {
        status: SealStatus::Invalid,
        algorithm: Some(crate::error::clip(&seal.algorithm, 32)),
        key_id: Some(crate::error::clip(&seal.key_id, 256)),
        public_key: Some(crate::error::clip(&seal.public_key, 128)),
        problem: None,
    };
    match rsh_recorder::verify_manifest_json(bytes, &named) {
        Err(e) => {
            check.problem = Some(crate::error::clip(&e.to_string(), 300));
        }
        Ok(_) if trust.keys.is_empty() => check.status = SealStatus::ValidUnpinned,
        Ok(_) => {
            check.status = match rsh_recorder::verify_manifest_json(bytes, &trust.keys) {
                Ok(_) => SealStatus::Trusted,
                Err(_) => SealStatus::UntrustedKey,
            };
        }
    }
    check
}

async fn chain_position(
    objects: &dyn ObjectStore,
    manifest: &rsh_recorder::SessionManifest,
) -> ChainPosition {
    let prev = manifest.chain.prev_manifest_sha256.as_ref().map(digest_of);
    let mut pos = ChainPosition {
        decoy_id: crate::error::clip(&manifest.decoy_id, 128),
        sequence: manifest.chain.sequence,
        prev_manifest_sha256: prev,
        previous_held: None,
        previous_links: None,
    };
    let Some(prev) = prev else {
        return pos;
    };
    match objects.get(&prev).await {
        Ok(Some(b)) => {
            pos.previous_held = Some(true);
            let links = b.len() <= MAX_MANIFEST_BYTES
                && Sha256Digest::of(&b) == prev
                && serde_json::from_slice::<rsh_recorder::SessionManifest>(&b).is_ok_and(|p| {
                    p.decoy_id == manifest.decoy_id
                        && p.chain.sequence.checked_add(1) == Some(manifest.chain.sequence)
                });
            pos.previous_links = Some(links);
        }
        Ok(None) => pos.previous_held = Some(false),
        Err(e) => tracing::warn!(error = %e, "previous manifest unreadable"),
    }
    pos
}

async fn recording(
    objects: &dyn ObjectStore,
    trust: &RecorderTrust,
    session: SessionId,
    sha: Sha256Digest,
) -> RecordingCustody {
    let mut rec = RecordingCustody {
        manifest_sha256: sha,
        held: false,
        digest_verified: false,
        size: None,
        format: None,
        software: None,
        manifest_session_id: None,
        started_at: None,
        finished_at: None,
        end_reason: None,
        seal: None,
        chain: None,
        artifacts: Vec::new(),
        artifacts_truncated: false,
        recording_truncated: false,
        limits_hit: 0,
        storage_failures: 0,
        problem: None,
    };
    let bytes = match objects.get(&sha).await {
        Ok(Some(b)) => b,
        Ok(None) => {
            rec.problem = Some("the manifest is not in the object store".into());
            return rec;
        }
        Err(e) => {
            tracing::warn!(error = %e, "manifest unreadable");
            rec.problem = Some("the object store did not answer".into());
            return rec;
        }
    };
    rec.held = true;
    rec.size = u64::try_from(bytes.len()).ok();
    rec.digest_verified = Sha256Digest::of(&bytes) == sha;
    if bytes.len() > MAX_MANIFEST_BYTES {
        rec.problem = Some(format!(
            "the manifest is larger than {MAX_MANIFEST_BYTES} bytes and was not parsed"
        ));
        return rec;
    }
    let manifest: rsh_recorder::SessionManifest = match serde_json::from_slice(&bytes) {
        Ok(m) => m,
        Err(e) => {
            rec.problem = Some(crate::error::clip(
                &format!("not a recorder manifest: {e}"),
                300,
            ));
            return rec;
        }
    };
    rec.format = Some(crate::error::clip(&manifest.format, 128));
    rec.software = Some(crate::error::clip(
        &format!("{} {}", manifest.software.name, manifest.software.version),
        128,
    ));
    rec.manifest_session_id = Some(crate::error::clip(&manifest.session_id, 128));
    if manifest.session_id != session.to_string() {
        rec.problem = Some("the manifest names another session".into());
    }
    rec.started_at = Some(manifest.started_at.to_string());
    rec.finished_at = Some(manifest.finished_at.to_string());
    rec.end_reason = Some(
        match manifest.end_reason {
            rsh_recorder::SessionEndReason::Finished => "finished",
            rsh_recorder::SessionEndReason::Cancelled => "cancelled",
        }
        .to_owned(),
    );
    rec.seal = Some(seal_check(&bytes, &manifest, trust));
    rec.chain = Some(chain_position(objects, &manifest).await);
    rec.recording_truncated = manifest.truncated();
    rec.limits_hit = u64::try_from(manifest.limits.hit.len()).unwrap_or(u64::MAX);
    rec.storage_failures = u64::try_from(manifest.storage_failures.len()).unwrap_or(u64::MAX);
    rec.artifacts_truncated = manifest.artifacts.len() > MAX_CUSTODY_ARTIFACTS;
    for a in manifest.artifacts.iter().take(MAX_CUSTODY_ARTIFACTS) {
        let d = digest_of(&a.sha256);
        let held = objects.exists(&d).await.unwrap_or(false);
        rec.artifacts.push(CustodyArtifact {
            name: crate::error::clip(&a.name, 256),
            kind: artifact_kind(&a.kind).to_owned(),
            media_type: crate::error::clip(&a.media_type, 128),
            sha256: d,
            size: a.size,
            truncated: a.truncated,
            held,
            withheld: None,
        });
    }
    rec
}

/// The audit records about `session` and its manifest, oldest first.
/// The audit records of the session and of `objects`, its recording's own files.
async fn audit_trail(
    ctx: &Ctx,
    session: SessionId,
    objects: &[Sha256Digest],
) -> Result<(Vec<AuditRecord>, bool), ApiError> {
    let set = audit_fields();
    let pair = |kind: &str, id: &str| {
        Filter::and_opt(
            Filter::field_equals(set, "object_kind", kind),
            Filter::field_equals(set, "object_id", id),
        )
    };
    let mut any: Vec<Filter> = pair("session", &session.to_string()).into_iter().collect();
    for sha in objects {
        any.extend(pair("object", &sha.to_hex()));
    }
    let Some(seq) = set.get("seq").map(|(i, _)| i) else {
        return Err(ApiError::internal());
    };
    let query = ListQuery {
        fields: set,
        filter: Some(Filter::Or(any)),
        sort: SortSpec {
            keys: vec![SortKey {
                field: seq,
                descending: false,
            }],
        },
        after: None,
        limit: MAX_CUSTODY_AUDIT,
        fingerprint: String::new(),
    };
    let page = ctx.state.audit_log().list(&query).await.map_err(|e| {
        tracing::error!(error = %e, "audit log unavailable for a custody record");
        ApiError::unavailable()
    })?;
    let truncated = page.next.is_some();
    Ok((page.items, truncated))
}

async fn custody(ctx: Ctx, ApiPath(id): ApiPath<SessionId>) -> Result<Response, ApiError> {
    let sessions = ctx.port::<dyn SessionStore>()?;
    let (record, _) = sessions
        .get(id, 1)
        .await?
        .ok_or_else(|| ApiError::not_found("session"))?;
    let manifest = record.summary.capture_sha256;
    let objects = ctx.port::<dyn ObjectStore>()?;
    let trust = ctx
        .state
        .port::<RecorderTrust>()
        .unwrap_or_else(|| Arc::new(RecorderTrust::default()));
    let mut recording = match manifest {
        Some(sha) => Some(recording(objects.as_ref(), &trust, id, sha).await),
        None => None,
    };
    // Which of them a download would refuse this caller (the marks are computed, and the
    // captures remembered, for everybody).
    if let Some(r) = recording.as_mut()
        && let Some(marks) = marks::of_session(&ctx, id).await?
        && marks::cleartext(&ctx).await.is_none()
    {
        for a in &mut r.artifacts {
            a.withheld = marks.object(&a.sha256);
        }
    }
    // The manifest and the files of this recording alone (packet capture, key log, notes):
    // a body's digest names the same bytes in any session, so its records are not this one's.
    let objects: Vec<Sha256Digest> = manifest
        .into_iter()
        .chain(
            recording
                .iter()
                .flat_map(|r| &r.artifacts)
                .filter(|a| a.kind != "body")
                .map(|a| a.sha256)
                .take(MAX_CUSTODY_OBJECTS),
        )
        .collect();
    let (records, audit_truncated) = audit_trail(&ctx, id, &objects).await?;
    let audit = records
        .into_iter()
        .map(|r| CustodyEvent {
            seq: r.seq,
            at: r.at,
            actor: r.actor.id,
            actor_kind: r.actor.kind,
            action: r.action,
            object_kind: r.object.map(|o| o.kind).unwrap_or_default(),
            outcome: r.outcome,
            record_hash: r.hash,
            prev_hash: r.prev_hash,
        })
        .collect();
    ctx.audit(AuditEvent::object("session", id).detail(json!({
        "custody": true,
        "manifest": manifest.map(|m| m.to_hex()),
        "seal": recording
            .as_ref()
            .and_then(|r| r.seal.as_ref())
            .map(|s| s.status.as_str()),
    })))
    .await?;
    let body = SessionCustody {
        session: id,
        decoy_id: record.summary.decoy_id,
        generated_at: ctx.now(),
        recording,
        audit,
        audit_truncated,
    };
    let mut resp = (StatusCode::OK, axum::Json(body)).into_response();
    resp.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    Ok(resp)
}

// ---------------------------------------------------------------------------------------------
// Lab evidence
// ---------------------------------------------------------------------------------------------

api_enum! {
    /// State of a lab replay.
    pub enum LabReplayStatus {
        /// Waiting in the replay queue.
        Queued => "queued",
        /// Being replayed in the lab.
        Running => "running",
        /// Done; per-transaction comparisons are listed.
        Completed => "completed",
        /// The lab could not replay it (`detail` says why).
        Failed => "failed",
    }
}

api_enum! {
    /// How a reference system's answer compares with the decoy's.
    pub enum LabComparison {
        /// Byte for byte the decoy's answer (after the profile's declared variables).
        Identical => "identical",
        /// The answers differ (`differences` lists where).
        Different => "different",
        /// The reference gave no answer (closed, timed out).
        NoAnswer => "no_answer",
        /// The reference behaved abnormally (crash, hang, error page, reset).
        Misbehaved => "misbehaved",
        /// The replay of this transaction failed in the lab.
        Error => "error",
    }
}

/// A reference system's response to one of the session's requests, as the lab recorded it.
#[derive(Clone, Debug, PartialEq)]
pub struct StoredReference {
    /// Transaction whose request was replayed.
    pub transaction: TransactionId,
    /// Reference system (`fortigate-7.4.3`, `fortigate-7.4.3-patched`).
    pub reference: String,
    /// Whether the reference is patched against the flaw the session targets, when known.
    pub patched: Option<bool>,
    /// When the lab captured it.
    pub captured_at: Timestamp,
    /// The replay that produced it.
    pub lab_replay: Option<LabReplayId>,
    /// Response bytes as the reference sent them.
    pub bytes: Bytes,
    /// Length of the answer when the lab kept only its beginning (`None`: `bytes` is all of
    /// it).
    pub full_length: Option<u64>,
    /// Digest of the decoy's response to the same request.
    pub decoy_response_sha256: Option<Sha256Digest>,
    /// Comparison with the decoy's response.
    pub comparison: Option<LabComparison>,
    /// Where they differ (offsets, headers, outcome), as the lab's diff reported it.
    pub differences: Vec<String>,
}

/// A reference response, served as data.
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct ReferenceResponse {
    /// Transaction whose request was replayed.
    pub transaction: TransactionId,
    /// Reference system.
    pub reference: String,
    /// Patched against the targeted flaw, when known.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub patched: Option<bool>,
    /// When the lab captured it.
    pub captured_at: Timestamp,
    /// The replay that produced it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lab_replay: Option<LabReplayId>,
    /// Media type of the decoded bytes (always `application/octet-stream`).
    pub media_type: String,
    /// Length of the whole response, bytes.
    pub length: u64,
    /// Digest of the response as kept (the whole response unless the lab cut it).
    pub sha256: Sha256Digest,
    /// Only the first 64 KiB (or less, within the answer's budget) are in `data_b64`.
    pub truncated: bool,
    /// The bytes, base64 (decode as data; never render); empty when `withheld`.
    pub data_b64: String,
    /// The request it answers holds, or may hold, a credential and the caller has no
    /// `credentials.cleartext`: why none of the answer, nor of its differences, is here.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub withheld: Option<Withheld>,
    /// Digest of the decoy's response to the same request.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub decoy_response_sha256: Option<Sha256Digest>,
    /// Comparison with the decoy's response.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub comparison: Option<LabComparison>,
    /// Where they differ (at most 50).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub differences: Vec<String>,
}

/// One transaction of a lab replay.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct ReplayedTransaction {
    /// Transaction replayed.
    pub transaction: TransactionId,
    /// Reference system it was replayed against.
    pub reference: String,
    /// Outcome (absent: the decoy's answer was not kept, so nothing was compared).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub comparison: Option<LabComparison>,
    /// Digest of the reference's response (see the reference responses).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reference_response_sha256: Option<Sha256Digest>,
    /// What the lab noted (bounded text).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// A lab replay of the session and its result.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct LabReplayResult {
    /// Replay (the `lab_replay` of the `replay_in_lab` action).
    pub id: LabReplayId,
    /// State.
    pub status: LabReplayStatus,
    /// Who asked.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub requested_by: Option<String>,
    /// When.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub requested_at: Option<Timestamp>,
    /// The worker that took it, and reported what follows.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub worker: Option<LabWorkerRef>,
    /// When the lab started.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub started_at: Option<Timestamp>,
    /// When it finished.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub completed_at: Option<Timestamp>,
    /// Reference systems replayed against.
    #[serde(default)]
    pub references: Vec<String>,
    /// Per transaction and reference (at most 1000).
    #[serde(default)]
    pub transactions: Vec<ReplayedTransaction>,
    /// A reference misbehaved: a candidate unknown flaw (workflow W7).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reference_misbehaved: Option<bool>,
    /// What the lab reported (bounded text; why it failed).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    /// What it was measured against.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provenance: Option<LabProvenance>,
}

/// Reference responses and replay results of a session.
#[derive(Clone, Debug, Serialize, JsonSchema)]
pub struct SessionLabEvidence {
    /// Session.
    pub session: SessionId,
    /// Lab replays, newest first: results the lab recorded, then requests still queued.
    pub replays: Vec<LabReplayResult>,
    /// Reference responses (at most 200).
    pub references: Vec<ReferenceResponse>,
    /// More reference responses exist, or the byte budget cut the list.
    pub references_truncated: bool,
    /// Encoding of `data_b64` (`base64`).
    pub encoding: String,
}

/// What the lab learned about sessions (production: the lab replay runner of `rsh-lab`, which
/// consumes the replay queue inside the lab network, records each result and each reference
/// response through an adapter of this port).
pub trait LabEvidence: Send + Sync + 'static {
    /// Reference responses to `session`'s requests, at most `max`.
    fn references(
        &self,
        session: SessionId,
        max: usize,
    ) -> BoxFuture<'_, Result<Vec<StoredReference>, StoreError>>;
    /// Lab replay results of `session`, newest first, at most `max`.
    fn replays(
        &self,
        session: SessionId,
        max: usize,
    ) -> BoxFuture<'_, Result<Vec<LabReplayResult>, StoreError>>;
}

/// In-memory [`LabEvidence`] (bounded per session and in sessions).
pub struct MemoryLabEvidence {
    references: RwLock<HashMap<SessionId, Vec<StoredReference>>>,
    replays: RwLock<HashMap<SessionId, Vec<LabReplayResult>>>,
    max_sessions: usize,
}

impl Default for MemoryLabEvidence {
    fn default() -> Self {
        Self::new(10_000)
    }
}

impl MemoryLabEvidence {
    /// Holding the evidence of at most `max_sessions` sessions.
    pub fn new(max_sessions: usize) -> Self {
        Self {
            references: RwLock::new(HashMap::new()),
            replays: RwLock::new(HashMap::new()),
            max_sessions,
        }
    }

    /// Records a reference response (at most [`MAX_REFERENCES`] per session; the oldest goes).
    /// False when the session bound is reached.
    pub fn record_reference(&self, session: SessionId, r: StoredReference) -> bool {
        let mut m = self.references.write();
        if !m.contains_key(&session) && m.len() >= self.max_sessions {
            return false;
        }
        let v = m.entry(session).or_default();
        if v.len() >= MAX_REFERENCES {
            v.remove(0);
        }
        v.push(r);
        true
    }

    /// Records or replaces (same id) a replay result (at most [`MAX_LAB_REPLAYS`] per session).
    /// False when the session bound is reached.
    pub fn record_replay(&self, session: SessionId, mut r: LabReplayResult) -> bool {
        r.transactions.truncate(MAX_REPLAYED_TRANSACTIONS);
        let mut m = self.replays.write();
        if !m.contains_key(&session) && m.len() >= self.max_sessions {
            return false;
        }
        let v = m.entry(session).or_default();
        v.retain(|x| x.id != r.id);
        if v.len() >= MAX_LAB_REPLAYS {
            v.remove(0);
        }
        v.push(r);
        true
    }
}

impl LabEvidence for MemoryLabEvidence {
    fn references(
        &self,
        session: SessionId,
        max: usize,
    ) -> BoxFuture<'_, Result<Vec<StoredReference>, StoreError>> {
        Box::pin(async move {
            Ok(self
                .references
                .read()
                .get(&session)
                .map(|v| v.iter().take(max).cloned().collect())
                .unwrap_or_default())
        })
    }

    fn replays(
        &self,
        session: SessionId,
        max: usize,
    ) -> BoxFuture<'_, Result<Vec<LabReplayResult>, StoreError>> {
        Box::pin(async move {
            Ok(self
                .replays
                .read()
                .get(&session)
                .map(|v| v.iter().rev().take(max).cloned().collect())
                .unwrap_or_default())
        })
    }
}

fn clip_opt(v: Option<String>, max: usize) -> Option<String> {
    v.map(|s| crate::error::clip(&s, max))
}

/// A served result: texts bounded.
fn bounded(mut r: LabReplayResult) -> LabReplayResult {
    r.requested_by = clip_opt(r.requested_by, 256);
    r.detail = clip_opt(r.detail, 1000);
    r.references.truncate(16);
    r.references = r
        .references
        .iter()
        .map(|x| crate::error::clip(x, 128))
        .collect();
    r.transactions.truncate(MAX_REPLAYED_TRANSACTIONS);
    for t in &mut r.transactions {
        t.reference = crate::error::clip(&t.reference, 128);
        t.detail = clip_opt(t.detail.take(), 500);
    }
    r
}

fn queued(q: LabReplayRequest) -> LabReplayResult {
    LabReplayResult {
        id: q.id,
        status: LabReplayStatus::Queued,
        requested_by: Some(q.requested_by),
        requested_at: Some(q.requested_at),
        worker: None,
        started_at: None,
        completed_at: None,
        references: Vec::new(),
        transactions: Vec::new(),
        reference_misbehaved: None,
        detail: None,
        provenance: None,
    }
}

async fn lab(ctx: Ctx, ApiPath(id): ApiPath<SessionId>) -> Result<Response, ApiError> {
    let sessions = ctx.port::<dyn SessionStore>()?;
    let (record, _) = sessions
        .get(id, MAX_REPLAYED_TRANSACTIONS)
        .await?
        .ok_or_else(|| ApiError::not_found("session"))?;
    let port = ctx.port::<dyn LabEvidence>()?;
    let mut replays: Vec<LabReplayResult> = port
        .replays(id, MAX_LAB_REPLAYS)
        .await?
        .into_iter()
        .take(MAX_LAB_REPLAYS)
        .map(bounded)
        .collect();
    let known: BTreeSet<LabReplayId> = replays.iter().map(|r| r.id).collect();
    if let Ok(queue) = ctx.port::<dyn LabReplayQueue>() {
        match queue.for_session(id, MAX_LAB_REPLAYS).await {
            Ok(waiting) => {
                let mut waiting: Vec<LabReplayResult> = waiting
                    .into_iter()
                    .filter(|q| q.session == id && !known.contains(&q.id))
                    .map(queued)
                    .map(bounded)
                    .collect();
                waiting.reverse();
                let room = MAX_LAB_REPLAYS.saturating_sub(replays.len());
                replays.extend(waiting.into_iter().take(room));
            }
            Err(e) => tracing::warn!(error = %e, "lab replay queue unavailable"),
        }
    }
    let stored = port
        .references(id, MAX_REFERENCES.saturating_add(1))
        .await?;
    let marks = marks::of_session(&ctx, id)
        .await?
        .ok_or_else(|| ApiError::not_found("session"))?;
    let held = |t: TransactionId, bytes: Option<&Bytes>| {
        marks
            .request(t)
            .or_else(|| bytes.and_then(|b| marks.object(&Sha256Digest::of(b))))
    };
    let marked_somewhere = stored
        .iter()
        .any(|r| held(r.transaction, Some(&r.bytes)).is_some())
        || replays
            .iter()
            .flat_map(|r| &r.transactions)
            .any(|t| marks.request(t.transaction).is_some());
    // Asked once, and only when something is marked.
    let clear = if marked_somewhere {
        marks::cleartext(&ctx).await
    } else {
        None
    };
    // A request the lab was not given says why, rather than what the worker could know.
    for t in replays.iter_mut().flat_map(|r| &mut r.transactions) {
        if t.comparison.is_none()
            && t.reference_response_sha256.is_none()
            && let Some(Err(why)) = record
                .transactions
                .iter()
                .find(|x| x.id == t.transaction)
                .map(|x| super::actions::whole_request(&x.event))
        {
            t.detail = Some(why);
        }
    }
    let mut revealed: Vec<TransactionId> = Vec::new();
    // What the lab noted of a marked request can quote it.
    for r in &mut replays {
        let mut any = None;
        for t in &mut r.transactions {
            if let Some(why) = marks.request(t.transaction) {
                if clear.is_some() {
                    revealed.push(t.transaction);
                } else {
                    t.detail = t.detail.take().map(|_| why.detail().to_owned());
                    any = Some(why);
                }
            }
        }
        if let Some(why) = any {
            r.detail = r.detail.take().map(|_| why.detail().to_owned());
        }
    }
    let mut references_truncated = stored.len() > MAX_REFERENCES;
    let mut budget = MAX_LAB_PAGE_BYTES;
    let mut references = Vec::new();
    for r in stored.into_iter().take(MAX_REFERENCES) {
        let why = held(r.transaction, Some(&r.bytes));
        let hidden = why.filter(|_| clear.is_none());
        if why.is_some() && clear.is_some() {
            revealed.push(r.transaction);
        }
        let keep = if hidden.is_some() {
            0
        } else {
            r.bytes.len().min(MAX_REFERENCE_BYTES).min(budget)
        };
        if keep == 0 && !r.bytes.is_empty() && hidden.is_none() {
            references_truncated = true;
            break;
        }
        budget = budget.saturating_sub(keep);
        let data = r.bytes.get(..keep).unwrap_or_default();
        let length = r
            .full_length
            .unwrap_or_else(|| u64::try_from(r.bytes.len()).unwrap_or(u64::MAX));
        references.push(ReferenceResponse {
            transaction: r.transaction,
            reference: crate::error::clip(&r.reference, 128),
            patched: r.patched,
            captured_at: r.captured_at,
            lab_replay: r.lab_replay,
            media_type: super::replay::FRAME_MEDIA_TYPE.to_owned(),
            length,
            sha256: Sha256Digest::of(&r.bytes),
            truncated: hidden.is_none() && u64::try_from(keep).unwrap_or(u64::MAX) < length,
            data_b64: base64::engine::general_purpose::STANDARD.encode(data),
            withheld: hidden,
            decoy_response_sha256: r.decoy_response_sha256,
            comparison: r.comparison,
            differences: r
                .differences
                .iter()
                .take(if hidden.is_some() { 0 } else { MAX_DIFFERENCES })
                .map(|d| crate::error::clip(d, 300))
                .collect(),
        });
    }
    if let Some(decision) = clear.as_ref().filter(|_| !revealed.is_empty()) {
        revealed.sort();
        revealed.dedup();
        marks::reveal(&ctx, decision, "session", id, json!({ "lab": revealed })).await?;
    }
    ctx.audit(AuditEvent::object("session", id).detail(json!({
        "lab": true,
        "replays": replays.len(),
        "references": references.len(),
    })))
    .await?;
    let body = SessionLabEvidence {
        session: id,
        replays,
        references,
        references_truncated,
        encoding: "base64".into(),
    };
    let mut resp = (StatusCode::OK, axum::Json(body)).into_response();
    let h = resp.headers_mut();
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    h.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    if let Ok(v) = HeaderValue::from_str(&format!("attachment; filename=\"lab-{id}.json\"")) {
        h.insert(header::CONTENT_DISPOSITION, v);
    }
    Ok(resp)
}
