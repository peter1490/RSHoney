//! Evidence packages in the object store: [`StoreEvidencePackager`] writes each export as one
//! tar archive (`rsh-publish`'s evidence package: the documents, `custody.json`,
//! `manifest.json` and its digest), keeps the job with its manifest in a repository, and
//! registers the archive so that `downloadObject` serves it as a package (to holders of
//! `evidence.download`, audited, as every download).

use std::sync::Arc;

use bytes::Bytes;
use rsh_base::BoxFuture;
use rsh_core::ports::ObjectStore;
use rsh_publish::package::{EvidencePackageBuilder, Manifest, PackageError};
use sha2::{Digest, Sha256};

use super::ports::{
    EvidenceJob, EvidencePackager, EvidenceRequest, ExportState, custody_of, evidence_files,
};
use crate::backend::objects::BuiltObject;
use crate::modules::sharing::model::{ManifestFile, PackageManifest};
use crate::modules::sharing::publish::{Bounded, MAX_PACKAGE_BYTES, publish_time};
use crate::store::{Repository, StoreError};

/// The prefix of a job reference; the rest is the export identifier.
const JOB_PREFIX: &str = "evidence:";

/// [`EvidencePackager`] over the object store. It packages on enqueue.
pub struct StoreEvidencePackager {
    objects: Arc<dyn ObjectStore>,
    jobs: Arc<dyn Repository<EvidenceJob>>,
    built: Arc<dyn Repository<BuiltObject>>,
    max_bytes: usize,
}

impl StoreEvidencePackager {
    /// A packager writing archives to `objects`, its jobs to `jobs`, and registering every
    /// archive in `built` under its SHA-256.
    pub fn new(
        objects: Arc<dyn ObjectStore>,
        jobs: Arc<dyn Repository<EvidenceJob>>,
        built: Arc<dyn Repository<BuiltObject>>,
    ) -> Self {
        Self {
            objects,
            jobs,
            built,
            max_bytes: MAX_PACKAGE_BYTES,
        }
    }

    /// Bounds the size of one archive (default [`MAX_PACKAGE_BYTES`]).
    pub fn with_max_bytes(mut self, max_bytes: usize) -> Self {
        self.max_bytes = max_bytes;
        self
    }
}

/// Writes the archive of `req`.
fn archive(req: &EvidenceRequest, max: usize) -> Result<(Manifest, Vec<u8>), PackageError> {
    let mut builder = EvidencePackageBuilder::new(
        &req.export_id.to_string(),
        &req.requested_by,
        publish_time(req.requested_at),
    );
    for (name, media_type, bytes, redacted) in evidence_files(req) {
        // The builder writes the custody record itself, from the entries below.
        if name == "custody.json" {
            continue;
        }
        if redacted {
            builder.add_redacted_file(&name, &media_type, bytes)?;
        } else {
            builder.add_file(&name, &media_type, bytes)?;
        }
    }
    for c in custody_of(req) {
        builder.custody(publish_time(c.at), &c.actor, c.action, &c.note);
    }
    let mut w = Bounded {
        buf: Vec::new(),
        max,
    };
    let manifest = builder.write_to(&mut w)?;
    Ok((manifest, w.buf))
}

/// The API form of the archive's manifest, with the digest of its canonical JSON.
fn api_manifest(req: &EvidenceRequest, manifest: Manifest) -> PackageManifest {
    let mut m = PackageManifest {
        format: manifest.format,
        reference: req.export_id.to_string(),
        created: req.requested_at,
        created_by: req.requested_by.clone(),
        files: manifest
            .files
            .into_iter()
            .map(|f| ManifestFile {
                name: f.name,
                media_type: f.media_type,
                size: f.size,
                sha256: f.sha256,
                redacted: f.redacted,
            })
            .collect(),
        manifest_sha256: String::new(),
    };
    let canonical = serde_json::to_vec(&m).unwrap_or_default();
    m.manifest_sha256 = hex::encode(Sha256::digest(canonical));
    m
}

fn text(e: StoreError) -> String {
    e.to_string()
}

impl EvidencePackager for StoreEvidencePackager {
    fn enqueue(&self, req: EvidenceRequest) -> BoxFuture<'_, Result<String, String>> {
        Box::pin(async move {
            let key = req.export_id.to_string();
            let job = format!("{JOB_PREFIX}{key}");
            let max = self.max_bytes;
            let at = req.requested_at;
            let (req, packed) = tokio::task::spawn_blocking(move || {
                let packed = archive(&req, max);
                (req, packed)
            })
            .await
            .map_err(|_| "the packager stopped".to_owned())?;
            let status = match packed {
                Ok((manifest, bytes)) => {
                    let size = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
                    let stored = self
                        .objects
                        .put(Bytes::from(bytes))
                        .await
                        .map_err(|e| format!("evidence archive not stored: {e}"))?;
                    // Register before the job says "ready": a ready export can be downloaded.
                    let record = BuiltObject {
                        what: "evidence_export".to_owned(),
                        reference: key.clone(),
                        size,
                        built_at: at,
                        marked: false,
                    };
                    match self.built.insert(&stored.sha256.to_hex(), record).await {
                        Ok(_) | Err(StoreError::AlreadyExists) => {}
                        Err(e) => return Err(text(e)),
                    }
                    EvidenceJob {
                        job: job.clone(),
                        state: ExportState::Ready,
                        manifest: Some(api_manifest(&req, manifest)),
                        detail: None,
                        finished_at: Some(at),
                        archive_sha256: Some(stored.sha256),
                        archive_size: Some(size),
                    }
                }
                // The same request would fail the same way: record why.
                Err(e) => EvidenceJob {
                    job: job.clone(),
                    state: ExportState::Failed,
                    manifest: None,
                    detail: Some(format!("the package could not be built: {e}")),
                    finished_at: Some(at),
                    archive_sha256: None,
                    archive_size: None,
                },
            };
            self.jobs.insert(&key, status).await.map_err(text)?;
            Ok(job)
        })
    }

    fn status<'a>(&'a self, job: &'a str) -> BoxFuture<'a, Result<Option<EvidenceJob>, String>> {
        Box::pin(async move {
            let Some(key) = job.strip_prefix(JOB_PREFIX) else {
                return Ok(None);
            };
            Ok(self.jobs.get(key).await.map_err(text)?.map(|v| v.value))
        })
    }
}
