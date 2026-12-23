//! Ports of the cases module and their in-memory implementations.
//!
//! | Port | In-memory | Production implementer |
//! |---|---|---|
//! | [`CaseDirectory`](super::CaseDirectory) | [`RepoCaseDirectory`](super::RepoCaseDirectory) (over the case repository) | same, or the case-tool adapter |
//! | [`CaseToolSync`] | [`MemoryCaseTool`] | an adapter of the organisation's case tool (integration crate) |
//! | [`EvidencePackager`] | [`MemoryEvidencePackager`] (JSON documents, SHA-256 manifest, custody) | [`super::archive::StoreEvidencePackager`] (`rsh-publish`'s tar archive in the object store), injected by the binary |
//! | [`ArtifactNames`] | none: artifacts are named by their SHA-256 only | [`crate::backend::artifact_names::EventArtifactNames`] (the events store) |

use std::collections::BTreeMap;

use parking_lot::RwLock;
use rsh_base::BoxFuture;
use rsh_core::{Sha256Digest, Timestamp};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::model::{Case, CaseItem, CaseStatus};
use crate::ids::EvidenceExportId;
use crate::macros::api_enum;
use crate::modules::sharing::model::PackageManifest;
use crate::modules::sharing::opsec::{OpsecFilter, OpsecSnapshot};
use crate::modules::sharing::ports::manifest_of;

/// What a farm event means by an `art_` identifier.
pub trait ArtifactNames: Send + Sync + 'static {
    /// The digest of the file a stored event names `id`, `None` when none does.
    fn digest_of(
        &self,
        id: rsh_core::ids::ArtifactId,
    ) -> BoxFuture<'_, Result<Option<Sha256Digest>, String>>;
}

/// The state of a case in the external case tool.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct RemoteCase {
    /// Key there.
    pub key: String,
    /// Link to it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    /// State there, mapped to ours.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<CaseStatus>,
    /// Assignee there, mapped to a principal or team.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub assignee: Option<String>,
    /// Last change there.
    pub updated_at: Timestamp,
}

/// Two-way synchronisation with the organisation's case tool.
pub trait CaseToolSync: Send + Sync + 'static {
    /// Name of the case tool (`memory`, the product's name…).
    fn system(&self) -> String;
    /// Creates or updates the remote case from ours; returns its state there.
    fn push<'a>(
        &'a self,
        case: &'a Case,
        key: Option<&'a str>,
    ) -> BoxFuture<'a, Result<RemoteCase, String>>;
    /// The remote case, if it exists.
    fn pull<'a>(&'a self, key: &'a str) -> BoxFuture<'a, Result<Option<RemoteCase>, String>>;
    /// Whether the tool takes comments.
    fn comments(&self) -> bool {
        false
    }
    /// Adds the text of one item to the remote case. `Ok(false)`: the tool takes none.
    fn comment<'a>(
        &'a self,
        key: &'a str,
        item: &'a CaseItem,
    ) -> BoxFuture<'a, Result<bool, String>> {
        let _ = (key, item);
        Box::pin(async { Ok(false) })
    }
}

/// Most cases kept by [`MemoryCaseTool`].
pub const MAX_REMOTE: usize = 100_000;

/// An in-memory case tool: keys `CASE-000001`, …; tests change remote cases with
/// [`MemoryCaseTool::edit_remote`].
#[derive(Default)]
pub struct MemoryCaseTool {
    cases: RwLock<BTreeMap<String, (Case, RemoteCase)>>,
    comments: RwLock<Vec<(String, String)>>,
}

impl MemoryCaseTool {
    /// Simulates a change made in the case tool.
    pub fn edit_remote(
        &self,
        key: &str,
        status: Option<CaseStatus>,
        assignee: Option<String>,
        at: Timestamp,
    ) -> bool {
        match self.cases.write().get_mut(key) {
            Some((_, r)) => {
                r.status = status.or(r.status);
                r.assignee = assignee.or(r.assignee.clone());
                r.updated_at = at;
                true
            }
            None => false,
        }
    }

    /// The last snapshot pushed under `key`.
    pub fn pushed(&self, key: &str) -> Option<Case> {
        self.cases.read().get(key).map(|(c, _)| c.clone())
    }

    /// The comments added to `key`, in order.
    pub fn comment_texts(&self, key: &str) -> Vec<String> {
        self.comments
            .read()
            .iter()
            .filter(|(k, _)| k == key)
            .map(|(_, t)| t.clone())
            .collect()
    }
}

impl CaseToolSync for MemoryCaseTool {
    fn system(&self) -> String {
        "memory".to_owned()
    }

    fn push<'a>(
        &'a self,
        case: &'a Case,
        key: Option<&'a str>,
    ) -> BoxFuture<'a, Result<RemoteCase, String>> {
        Box::pin(async move {
            let mut cases = self.cases.write();
            let key = match key {
                Some(k) if cases.contains_key(k) => k.to_owned(),
                _ => {
                    if cases.len() >= MAX_REMOTE {
                        return Err("the case tool is full".to_owned());
                    }
                    format!("CASE-{:06}", cases.len().saturating_add(1))
                }
            };
            let remote = RemoteCase {
                key: key.clone(),
                url: None,
                status: Some(case.status),
                assignee: case.assignee.clone(),
                updated_at: case.updated_at,
            };
            cases.insert(key, (case.clone(), remote.clone()));
            Ok(remote)
        })
    }

    fn pull<'a>(&'a self, key: &'a str) -> BoxFuture<'a, Result<Option<RemoteCase>, String>> {
        Box::pin(async move { Ok(self.cases.read().get(key).map(|(_, r)| r.clone())) })
    }

    fn comments(&self) -> bool {
        true
    }

    fn comment<'a>(
        &'a self,
        key: &'a str,
        item: &'a CaseItem,
    ) -> BoxFuture<'a, Result<bool, String>> {
        Box::pin(async move {
            let mut comments = self.comments.write();
            if comments.len() >= MAX_REMOTE {
                return Err("the case tool is full".to_owned());
            }
            comments.push((key.to_owned(), item.text.clone().unwrap_or_default()));
            Ok(true)
        })
    }
}

/// One item of an evidence request, with what the platform knows about the referenced object
/// (a session summary with its capture digest, an alert).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct EvidenceItem {
    /// The item.
    pub item: CaseItem,
    /// The referenced object, when a store knows it.
    pub resolved: Option<Value>,
}

/// What to package.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct EvidenceRequest {
    /// Export identifier (the package reference).
    pub export_id: EvidenceExportId,
    /// The case as exported.
    pub case: Case,
    /// Items with their resolved objects.
    pub items: Vec<EvidenceItem>,
    /// Requester.
    pub requested_by: String,
    /// Request time.
    pub requested_at: Timestamp,
    /// Why (custody record).
    pub reason: String,
    /// What to scrub, when redaction was requested.
    pub redact: Option<OpsecSnapshot>,
}

api_enum! {
    /// State of a packaging job.
    pub enum ExportState {
        /// Waiting.
        Queued => "queued",
        /// Packaged; the manifest is available.
        Ready => "ready",
        /// Packaging failed.
        Failed => "failed",
    }
}

/// A packaging job as the packager reports it.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct EvidenceJob {
    /// Job reference.
    pub job: String,
    /// State.
    pub state: ExportState,
    /// Manifest with the SHA-256 of every file, when ready.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub manifest: Option<PackageManifest>,
    /// Detail.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    /// Completion time.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub finished_at: Option<Timestamp>,
    /// SHA-256 of the stored archive: `downloadObject` serves it. Absent when the packager
    /// keeps no archive.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub archive_sha256: Option<Sha256Digest>,
    /// Size of the archive, bytes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub archive_size: Option<u64>,
}

/// Packages case evidence (a long job).
pub trait EvidencePackager: Send + Sync + 'static {
    /// Queues a package; returns the job reference.
    fn enqueue(&self, req: EvidenceRequest) -> BoxFuture<'_, Result<String, String>>;
    /// The state of a job.
    fn status<'a>(&'a self, job: &'a str) -> BoxFuture<'a, Result<Option<EvidenceJob>, String>>;
}

/// Most jobs kept by [`MemoryEvidencePackager`].
pub const MAX_EXPORTS: usize = 10_000;

/// In-memory packager: `case.json`, one JSON document per item (with the resolved object and
/// its digests), `custody.json`, and a SHA-256 manifest. It packages on enqueue.
#[derive(Default)]
pub struct MemoryEvidencePackager {
    jobs: RwLock<BTreeMap<String, (EvidenceJob, PackageFiles)>>,
}

/// Named files of a package.
type PackageFiles = Vec<(String, Vec<u8>)>;

impl MemoryEvidencePackager {
    /// The bytes of one file of a package.
    pub fn file(&self, job: &str, name: &str) -> Option<Vec<u8>> {
        self.jobs
            .read()
            .get(job)
            .and_then(|(_, fs)| fs.iter().find(|(n, _)| n == name).map(|(_, b)| b.clone()))
    }
}

/// One entry of the custody record of an evidence package.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Custody {
    /// When.
    pub at: Timestamp,
    /// Who.
    pub actor: String,
    /// What (`opened`, `exported`, `redacted`).
    pub action: &'static str,
    /// Why, or what was done.
    pub note: String,
}

/// The custody record of a request: who opened the case, who exported it and why, and whether
/// the documents were scrubbed.
pub fn custody_of(req: &EvidenceRequest) -> Vec<Custody> {
    let mut custody = vec![
        Custody {
            at: req.case.created_at,
            actor: req.case.created_by.clone(),
            action: "opened",
            note: String::new(),
        },
        Custody {
            at: req.requested_at,
            actor: req.requested_by.clone(),
            action: "exported",
            note: req.reason.clone(),
        },
    ];
    if req.redact.is_some() {
        custody.push(Custody {
            at: req.requested_at,
            actor: req.requested_by.clone(),
            action: "redacted",
            note: "operational-security filter applied to the documents".to_owned(),
        });
    }
    custody
}

/// Builds the files of an evidence package (pure).
pub fn evidence_files(req: &EvidenceRequest) -> Vec<(String, String, Vec<u8>, bool)> {
    let filter = req.redact.as_ref().map(OpsecFilter::new);
    let redacted = filter.is_some();
    let doc = |v: &Value| -> Vec<u8> {
        let v = match &filter {
            Some(f) => f.scrub_json(v).0,
            None => v.clone(),
        };
        serde_json::to_vec_pretty(&v).unwrap_or_default()
    };
    let mut files = Vec::with_capacity(req.items.len().saturating_add(2));
    let case = serde_json::to_value(&req.case).unwrap_or(Value::Null);
    files.push((
        "case.json".to_owned(),
        "application/json".to_owned(),
        doc(&case),
        redacted,
    ));
    for (n, it) in req.items.iter().enumerate() {
        let v = json!({"item": it.item, "object": it.resolved});
        files.push((
            format!("items/{:04}-{}.json", n.saturating_add(1), it.item.kind),
            "application/json".to_owned(),
            doc(&v),
            redacted,
        ));
    }
    let custody: Vec<Value> = custody_of(req)
        .into_iter()
        .map(|c| json!({"at": c.at, "actor": c.actor, "action": c.action, "note": c.note}))
        .collect();
    files.push((
        "custody.json".to_owned(),
        "application/json".to_owned(),
        serde_json::to_vec_pretty(&custody).unwrap_or_default(),
        false,
    ));
    files
}

impl EvidencePackager for MemoryEvidencePackager {
    fn enqueue(&self, req: EvidenceRequest) -> BoxFuture<'_, Result<String, String>> {
        Box::pin(async move {
            let job = format!("evidence:{}", req.export_id);
            let files = evidence_files(&req);
            let manifest = manifest_of(
                &req.export_id.to_string(),
                req.requested_at,
                &req.requested_by,
                &files,
            );
            let status = EvidenceJob {
                job: job.clone(),
                state: ExportState::Ready,
                manifest: Some(manifest),
                detail: None,
                finished_at: Some(req.requested_at),
                archive_sha256: None,
                archive_size: None,
            };
            let mut jobs = self.jobs.write();
            if jobs.len() >= MAX_EXPORTS {
                return Err("the packager is full".to_owned());
            }
            jobs.insert(
                job.clone(),
                (
                    status,
                    files.into_iter().map(|(n, _, b, _)| (n, b)).collect(),
                ),
            );
            Ok(job)
        })
    }

    fn status<'a>(&'a self, job: &'a str) -> BoxFuture<'a, Result<Option<EvidenceJob>, String>> {
        Box::pin(async move { Ok(self.jobs.read().get(job).map(|(s, _)| s.clone())) })
    }
}
