//! The profile registry over the uploaded releases.
//!
//! A release (`uploadProfileBundle`) is kept as a record on the state store and its files by
//! hash in the profiles bucket. What the registry says about one (product, corpus, vulnerability
//! packs, fidelity gate, signature) is derived from those bytes with `rsh-profile` and kept
//! beside it, so it survives a restart and is the same on every instance. It is derived again
//! when the release, the trusted keys or the way of deriving change.
//!
//! **Signatures.** The node that serves a release checks its signature against its own pinned
//! keys. The registry checks it against [`BundleTrust`]: with no key for the signer, or another
//! algorithm than Ed25519, the signature is `unverified`; with a key and a wrong signature it
//! is `rejected`, which a promotion can never override.

use std::collections::BTreeMap;
use std::sync::Arc;

use bytes::Bytes;
use ring::signature::{ED25519, UnparsedPublicKey};
use rsh_base::BoxFuture;
use rsh_core::fleet::catalogue::{MAX_MANIFEST_BYTES, MAX_SIGNATURE_BYTES};
use rsh_core::{ProfileRef, Sha256Digest, Timestamp};
use rsh_profile::spec::{ManifestSpec, SignatureSpec};
use rsh_profile::{Bundle, GateStatus as ProfileGate, LoadOptions};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::model::{
    BundleRecord, GateState, GateStatus, SignatureState, SignatureStatus, VulnPackInfo,
};
use super::ports::ProfileRegistry;
use crate::audit::AuditUnit;
use crate::error::ApiError;
use crate::modules::fleet::delivery::{BundleObjects, BundleRelease};
use crate::store::{Repository, StoreError};

/// Changed when what is derived from a release changes: kept records are derived again.
const DERIVATION: u32 = 1;
/// Most files of a release that is read.
const MAX_FILES: usize = 2_000;
/// Most bytes of the files of a release that are read.
const MAX_BYTES: u64 = 64 << 20;
/// Most warnings, vulnerability packs and corpus names kept of a release.
const MAX_ITEMS: usize = 100;
/// Most builds and CVE identifiers kept of one pack.
const MAX_BUILDS: usize = 500;
/// Most characters of a kept text.
const MAX_TEXT: usize = 500;
/// Releases read from the store at most.
const MAX_RELEASES: usize = 100_000;

/// The public keys the registry checks bundle signatures against (Ed25519, `key id → 32
/// bytes`). Empty by default: every signature is then `unverified`.
#[derive(Clone, Debug, Default)]
pub struct BundleTrust {
    keys: BTreeMap<String, [u8; 32]>,
}

impl BundleTrust {
    /// The keys `key id → public key in hexadecimal`, as a farm node's `bundle_keys`.
    pub fn from_hex<'a>(
        keys: impl IntoIterator<Item = (&'a str, &'a str)>,
    ) -> Result<Self, String> {
        let mut out = BTreeMap::new();
        for (id, value) in keys {
            let mut key = [0u8; 32];
            hex::decode_to_slice(value.trim(), &mut key)
                .map_err(|_| format!("bundle key `{id}`: not 32 hexadecimal bytes"))?;
            out.insert(id.to_owned(), key);
        }
        Ok(Self { keys: out })
    }

    /// Whether no key is configured.
    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }

    /// Changes when the keys do.
    fn fingerprint(&self) -> String {
        let mut h = Sha256::new();
        for (id, key) in &self.keys {
            h.update(u64::try_from(id.len()).unwrap_or(u64::MAX).to_be_bytes());
            h.update(id.as_bytes());
            h.update(key);
        }
        hex::encode(h.finalize())
    }

    /// The signature state of `signature` over `manifest`, and what to warn about.
    fn judge(
        &self,
        signature: &SignatureSpec,
        manifest: &[u8],
    ) -> (SignatureState, Option<String>) {
        let state = |status| SignatureState {
            status,
            key_id: Some(clip(&signature.key_id)),
            algorithm: Some(clip(&signature.algorithm)),
        };
        if !signature.algorithm.eq_ignore_ascii_case("ed25519") {
            return (
                state(SignatureStatus::Unverified),
                Some(format!(
                    "the signature algorithm `{}` is not one this server checks",
                    clip(&signature.algorithm)
                )),
            );
        }
        let Some(key) = self.keys.get(&signature.key_id) else {
            return (
                state(SignatureStatus::Unverified),
                Some(format!(
                    "signed by key `{}`, which this server does not trust",
                    clip(&signature.key_id)
                )),
            );
        };
        let ok = base64::Engine::decode(
            &base64::engine::general_purpose::STANDARD,
            signature.signature.trim(),
        )
        .ok()
        .is_some_and(|s| {
            UnparsedPublicKey::new(&ED25519, key)
                .verify(manifest, &s)
                .is_ok()
        });
        if ok {
            (state(SignatureStatus::Verified), None)
        } else {
            (
                state(SignatureStatus::Rejected),
                Some("the signature does not verify".to_owned()),
            )
        }
    }
}

/// What was derived from one release, kept beside it.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Derived {
    /// The `manifest.yaml` it was derived from.
    manifest_sha256: Sha256Digest,
    /// The `signature.yaml` uploaded with it: an upload may add or change the signature alone.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    signature_sha256: Option<Sha256Digest>,
    /// [`DERIVATION`] of the code that derived it.
    derivation: u32,
    /// Fingerprint of the keys the signature was checked against.
    trust: String,
    /// The record (`None`: the release cannot be loaded).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    record: Option<BundleRecord>,
    /// Why it cannot be loaded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    problem: Option<String>,
}

/// Why nothing could be derived from a release now.
enum Unread {
    /// The stores do not answer: the same may work later.
    Unavailable(String),
    /// A file of the release is not in the object store.
    Missing(Sha256Digest),
    /// The release does not load: the same bytes never will.
    Bad(String),
}

/// [`ProfileRegistry`] over the uploaded releases (see the module).
pub struct ReleaseRegistry {
    releases: Arc<dyn Repository<BundleRelease>>,
    derived: Arc<dyn Repository<Derived>>,
    objects: Arc<BundleObjects>,
    trust: Arc<BundleTrust>,
}

impl ReleaseRegistry {
    /// The registry of `releases`, whose files are in `objects`, keeping what it derives in
    /// `derived` and checking signatures against `trust`.
    pub fn new(
        releases: Arc<dyn Repository<BundleRelease>>,
        derived: Arc<dyn Repository<Derived>>,
        objects: Arc<BundleObjects>,
        trust: Arc<BundleTrust>,
    ) -> Self {
        Self {
            releases,
            derived,
            objects,
            trust,
        }
    }

    /// The release in force of each profile version (the latest uploaded).
    async fn current(&self) -> Result<BTreeMap<String, BundleRelease>, ApiError> {
        let mut out: BTreeMap<String, BundleRelease> = BTreeMap::new();
        for (_, v) in self.releases.scan_readable(MAX_RELEASES).await? {
            let release = v.value;
            let key = release.profile.to_string();
            if out
                .get(&key)
                .is_none_or(|old| old.uploaded_at < release.uploaded_at)
            {
                out.insert(key, release);
            }
        }
        Ok(out)
    }

    async fn object(&self, sha256: &Sha256Digest) -> Result<Bytes, Unread> {
        match self.objects.0.get(sha256).await {
            Ok(Some(bytes)) => Ok(bytes),
            Ok(None) => Err(Unread::Missing(*sha256)),
            Err(e) => Err(Unread::Unavailable(e.to_string())),
        }
    }

    /// The files of `release` under their paths.
    async fn files(&self, release: &BundleRelease) -> Result<BTreeMap<String, Bytes>, Unread> {
        if release.manifest.size > MAX_MANIFEST_BYTES {
            return Err(Unread::Bad("manifest.yaml is too large".into()));
        }
        let manifest = self.object(&release.manifest.sha256).await?;
        let listed: ManifestSpec = serde_yaml_ng::from_slice(&manifest)
            .map_err(|e| Unread::Bad(format!("manifest.yaml: {e}")))?;
        if listed.files.len() > MAX_FILES {
            return Err(Unread::Bad("too many files".into()));
        }
        let mut total = 0u64;
        let mut files = BTreeMap::new();
        for entry in &listed.files {
            let sha256 = Sha256Digest::parse(&entry.sha256)
                .map_err(|_| Unread::Bad("manifest.yaml: a digest is not a SHA-256".into()))?;
            total = total.saturating_add(entry.size);
            if total > MAX_BYTES {
                return Err(Unread::Bad("the bundle is too large".into()));
            }
            let bytes = self.object(&sha256).await?;
            // The size the manifest states is what the budget above counted.
            if u64::try_from(bytes.len()).ok() != Some(entry.size) {
                return Err(Unread::Bad(
                    "a file is not of the size manifest.yaml states".into(),
                ));
            }
            files.insert(entry.path.clone(), bytes);
        }
        files.insert("manifest.yaml".into(), manifest);
        if let Some(signature) = &release.signature {
            if signature.size > MAX_SIGNATURE_BYTES {
                return Err(Unread::Bad("signature.yaml is too large".into()));
            }
            files.insert(
                "signature.yaml".into(),
                self.object(&signature.sha256).await?,
            );
        }
        Ok(files)
    }

    /// Reads and compiles `release`.
    async fn derive(&self, release: &BundleRelease) -> Result<BundleRecord, Unread> {
        let files = self.files(release).await?;
        let manifest = files.get("manifest.yaml").cloned().unwrap_or_default();
        let signature = files
            .get("signature.yaml")
            .map(|s| serde_yaml_ng::from_slice::<SignatureSpec>(s))
            .transpose()
            .map_err(|e| Unread::Bad(format!("signature.yaml: {e}")))?;
        let (state, warning) = match &signature {
            None => (
                SignatureState {
                    status: SignatureStatus::Absent,
                    key_id: None,
                    algorithm: None,
                },
                None,
            ),
            Some(s) => self.trust.judge(s, &manifest),
        };
        let profile = release.profile.clone();
        let manifest_sha256 = release.manifest.sha256;
        // Parsing and compilation take a while.
        tokio::task::spawn_blocking(move || {
            Bundle::from_files(files, &LoadOptions::default())
                .map(|b| record_of(profile, manifest_sha256, &b, state, warning))
                .map_err(|e| {
                    Unread::Bad(
                        e.diagnostics
                            .first()
                            .map(|d| clip(&d.message))
                            .unwrap_or_else(|| "the bundle does not load".to_owned()),
                    )
                })
        })
        .await
        .map_err(|_| Unread::Bad("reading the bundle failed".into()))?
    }

    /// Keeps what was derived. A concurrent writer's is as good, and an error only costs
    /// deriving it again.
    async fn keep(&self, key: &str, value: Derived, expected: Option<u64>) {
        let derived = self.derived.clone();
        let key = key.to_owned();
        // Its own unit: the records a request staged are for the request's writes.
        let write = async move {
            match expected {
                Some(revision) => derived.update(&key, revision, value).await,
                None => derived.insert(&key, value).await,
            }
        };
        match AuditUnit::scope(Arc::new(AuditUnit::default()), write).await {
            Ok(_) | Err(StoreError::Conflict { .. } | StoreError::AlreadyExists) => {}
            Err(e) => tracing::warn!(error = %e, "derived profile record not kept"),
        }
    }

    /// The record of `release`: the kept one, else derived now. `None` when the release cannot
    /// be loaded; an error when the stores do not answer.
    async fn record(&self, release: &BundleRelease) -> Result<Option<BundleRecord>, ApiError> {
        let key = release.profile.to_string();
        let trust = self.trust.fingerprint();
        let kept = self.derived.get(&key).await?;
        let signature_sha256 = release.signature.as_ref().map(|s| s.sha256);
        if let Some(k) = &kept
            && k.value.manifest_sha256 == release.manifest.sha256
            && k.value.signature_sha256 == signature_sha256
            && k.value.derivation == DERIVATION
            && k.value.trust == trust
        {
            return Ok(k.value.record.clone());
        }
        let (record, problem) = match self.derive(release).await {
            Ok(record) => (Some(record), None),
            Err(Unread::Bad(why)) => (None, Some(why)),
            Err(Unread::Missing(sha256)) => {
                tracing::warn!(profile = %release.profile, %sha256,
                               "a file of an uploaded release is not in the object store");
                return Ok(None);
            }
            Err(Unread::Unavailable(why)) => {
                return Err(ApiError::unavailable().detail(why));
            }
        };
        if let Some(why) = &problem {
            tracing::warn!(profile = %release.profile, why, "an uploaded release does not load");
        }
        self.keep(
            &key,
            Derived {
                manifest_sha256: release.manifest.sha256,
                signature_sha256,
                derivation: DERIVATION,
                trust,
                record: record.clone(),
                problem,
            },
            kept.map(|k| k.revision),
        )
        .await;
        Ok(record)
    }
}

/// `s` cut to [`MAX_TEXT`] characters.
fn clip(s: &str) -> String {
    crate::error::clip(s, MAX_TEXT)
}

fn clipped(list: &[String], max: usize) -> Vec<String> {
    list.iter().take(max).map(|s| clip(s)).collect()
}

/// The registry record of a loaded bundle.
fn record_of(
    profile: ProfileRef,
    bundle_sha256: Sha256Digest,
    bundle: &Bundle,
    signature: SignatureState,
    warning: Option<String>,
) -> BundleRecord {
    let spec = bundle.spec();
    let (status, reasons) = match bundle.gate_status() {
        ProfileGate::Passed => (GateStatus::Passed, Vec::new()),
        ProfileGate::Failed(why) => (GateStatus::Failed, clipped(&why, MAX_ITEMS)),
        ProfileGate::NotMeasured => (GateStatus::NotMeasured, Vec::new()),
        ProfileGate::Incomplete => (
            GateStatus::NotMeasured,
            vec!["a required check ran over only part of its probes".to_owned()],
        ),
    };
    let mut warnings: Vec<String> = warning.into_iter().collect();
    warnings.extend(
        bundle
            .warnings()
            .iter()
            .take(MAX_ITEMS)
            .map(|d| clip(&format!("{}: {}", d.location.file, d.message))),
    );
    warnings.truncate(MAX_ITEMS);
    BundleRecord {
        profile,
        bundle_sha256,
        product: Some(clip(&spec.product.name)),
        product_version: Some(clip(&spec.product.version)),
        platform_build: Some(clip(&spec.product.build)),
        captured: format!("{}T00:00:00Z", spec.source.captured)
            .parse::<Timestamp>()
            .ok(),
        corpus: clipped(&spec.source.corpus, MAX_ITEMS),
        signature,
        gate: GateState {
            status,
            reasons,
            measured_at: spec
                .fidelity_gate
                .measured
                .as_ref()
                .and_then(|m| m.at.parse::<Timestamp>().ok()),
        },
        vuln_packs: bundle
            .packs()
            .take(MAX_ITEMS)
            .map(|p| VulnPackInfo {
                id: clip(&p.id),
                title: Some(clip(&p.title)),
                cves: clipped(&p.cves, MAX_BUILDS),
                affected_builds: clipped(&p.affected_builds, MAX_BUILDS),
                fixed_builds: clipped(&p.fixed_builds, MAX_BUILDS),
                outcome: serde_json::to_value(p.outcome.kind)
                    .ok()
                    .and_then(|v| v.as_str().map(str::to_owned)),
                advisory: p.advisory.as_deref().map(clip),
            })
            .collect(),
        warnings,
    }
}

impl ProfileRegistry for ReleaseRegistry {
    fn get<'a>(
        &'a self,
        profile: &'a ProfileRef,
    ) -> BoxFuture<'a, Result<Option<BundleRecord>, ApiError>> {
        Box::pin(async move {
            match self.current().await?.remove(&profile.to_string()) {
                Some(release) => self.record(&release).await,
                None => Ok(None),
            }
        })
    }

    fn list(&self, limit: usize) -> BoxFuture<'_, Result<Vec<BundleRecord>, ApiError>> {
        Box::pin(async move {
            let mut out = Vec::new();
            for release in self.current().await?.into_values() {
                if out.len() >= limit {
                    break;
                }
                if let Some(record) = self.record(&release).await? {
                    out.push(record);
                }
            }
            Ok(out)
        })
    }
}
