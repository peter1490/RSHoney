//! The facade wiring intake, directory match, honey credentials, detectors and the store.

use std::collections::BTreeMap;
use std::sync::Arc;

use parking_lot::Mutex;
use serde::{Deserialize, Serialize};

use crate::detect::{
    DefaultCredentialList, DetectionConfig, DetectorStats, Detectors, RecordContext,
    SimilarityLink, evidence_of, internal_floor, single_entities,
};
use crate::directory::{
    DirectoryLimits, DirectoryMatch, DirectoryMatcher, MatchClass, MatchStrength,
};
use crate::finding::{Finding, FindingDetail, FindingKind, SeverityPolicy, finding_id};
use crate::honey::{HoneyHit, HoneyMatchKind, HoneyRegistry};
use crate::intake::{IntakeError, IntakeLimits, Protector};
use crate::keys::KeyProvider;
use crate::names::{self, NormalizedName};
use crate::observation::{CredentialRecord, Observation};
use crate::shape::ShapeConfig;
use crate::store::CredStore;
use crate::validity::{Validity, ValidityResult};

/// Configuration of the whole crate. Every field has a documented default.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct CredIntelConfig {
    /// Intake size limits.
    pub intake: IntakeLimits,
    /// Shape analysis.
    pub shape: ShapeConfig,
    /// Detectors.
    pub detection: DetectionConfig,
    /// Severity hints.
    pub severity: SeverityPolicy,
    /// Directory snapshot limits.
    pub directory: DirectoryLimits,
}

/// Everything learnt from one observation.
#[derive(Clone, Debug)]
pub struct Outcome {
    /// The protected record (store it; it holds no clear secret).
    pub record: CredentialRecord,
    /// Normalised user name.
    pub name: Option<NormalizedName>,
    /// Directory classification of the user name.
    pub directory: Option<DirectoryMatch>,
    /// Honey credential matches.
    pub honey: Vec<HoneyHit>,
    /// Findings raised by this observation.
    pub findings: Vec<Finding>,
}

/// Credential intelligence engine.
pub struct CredIntel {
    protector: Protector,
    directory: DirectoryMatcher,
    honey: HoneyRegistry,
    detectors: Mutex<Detectors>,
    store: Arc<dyn CredStore>,
    severity: SeverityPolicy,
}

impl std::fmt::Debug for CredIntel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CredIntel")
            .field("directory", &self.directory)
            .field("honey", &self.honey)
            .finish_non_exhaustive()
    }
}

impl CredIntel {
    /// Builds the engine.
    pub fn new(
        config: CredIntelConfig,
        keys: Arc<dyn KeyProvider>,
        store: Arc<dyn CredStore>,
    ) -> Self {
        Self {
            protector: Protector::new(keys, config.shape, config.intake),
            directory: DirectoryMatcher::new(config.directory),
            honey: HoneyRegistry::default(),
            detectors: Mutex::new(Detectors::new(config.detection)),
            store,
            severity: config.severity,
        }
    }

    /// The intake.
    pub fn protector(&self) -> &Protector {
        &self.protector
    }

    /// The directory matcher (install snapshots here).
    pub fn directory(&self) -> &DirectoryMatcher {
        &self.directory
    }

    /// The honey credential registry.
    pub fn honey(&self) -> &HoneyRegistry {
        &self.honey
    }

    /// The aggregate store.
    pub fn store(&self) -> &Arc<dyn CredStore> {
        &self.store
    }

    /// Replaces the default-credential descriptor list. Returns the number of descriptors.
    pub fn set_default_credentials(&self, list: DefaultCredentialList) -> usize {
        self.detectors.lock().set_default_credentials(list)
    }

    /// Detector memory counters.
    pub fn detector_stats(&self) -> DetectorStats {
        self.detectors.lock().stats()
    }

    /// Protects one observation and runs every analysis on the resulting record.
    pub fn observe(
        &self,
        obs: Observation,
        env: &dyn rsh_base::Env,
    ) -> Result<Outcome, IntakeError> {
        let record = self.protector.protect(obs, env)?;
        let (name, directory, honey, findings) = self.analyse(&record, env);
        Ok(Outcome {
            record,
            name,
            directory,
            honey,
            findings,
        })
    }

    /// Runs the analyses on an already protected record (also used to replay stored
    /// records after a restart).
    #[allow(clippy::type_complexity)]
    pub fn analyse(
        &self,
        record: &CredentialRecord,
        env: &dyn rsh_base::Env,
    ) -> (
        Option<NormalizedName>,
        Option<DirectoryMatch>,
        Vec<HoneyHit>,
        Vec<Finding>,
    ) {
        let name = record
            .username
            .as_ref()
            .map(|u| names::normalize(u.as_bytes(), record.domain.as_ref().map(|d| d.as_bytes())));
        let directory = name.as_ref().map(|n| self.directory.classify(n));
        let honey = self.honey.check(record, name.as_ref());
        let mut findings = Vec::new();
        let t = record.context.observed_at.unix_millis();

        let mut det = self.detectors.lock();
        let realert = det.config().per_subject_realert_secs.saturating_mul(1000);
        let dedup_cap = det.config().max_dedup_entries;

        // Honey credentials: full matches always, partial ones de-duplicated.
        for hit in &honey {
            let kind = match hit.kind {
                HoneyMatchKind::Full => FindingKind::HoneyCredentialUsed,
                HoneyMatchKind::NameOnly | HoneyMatchKind::SecretOnly => {
                    let key = format!(
                        "honey|{}|{}|{:?}",
                        record.context.source_ip, hit.honey_id, hit.kind
                    );
                    if !det.dedup().should_emit(key, t, realert, dedup_cap) {
                        continue;
                    }
                    FindingKind::HoneyCredentialPartial
                }
            };
            let mut entities = single_entities(record);
            entities.honey_credentials.push(hit.honey_id.clone());
            let mut counts = BTreeMap::new();
            counts.insert("attempts".into(), 1);
            findings.push(Finding {
                finding_id: finding_id(env),
                kind,
                variant: None,
                severity: internal_floor(self.severity.base(kind), record, &self.severity),
                detected_at: record.context.observed_at,
                window: None,
                entities,
                counts,
                evidence: vec![evidence_of(record)],
                detail: FindingDetail::Honey {
                    matched: hit.kind,
                    planted_at: hit.planted_at.clone(),
                    planted_on: hit.planted_on,
                    campaign: hit.campaign.clone(),
                    secret_presented: hit.secret_presented,
                },
            });
        }

        // Directory match, de-duplicated per (source, accounts).
        if let Some(m) = directory
            .as_ref()
            .filter(|m| m.class != MatchClass::NoMatch)
        {
            let subject = if m.account_ids.is_empty() {
                name.as_ref().map(|n| n.local.clone()).unwrap_or_default()
            } else {
                m.account_ids.join(",")
            };
            let key = format!("dir|{}|{:?}|{}", record.context.source_ip, m.class, subject);
            if det.dedup().should_emit(key, t, realert, dedup_cap) {
                let mut sev = self
                    .severity
                    .directory
                    .get(&m.class)
                    .copied()
                    .unwrap_or_else(|| self.severity.base(FindingKind::DirectoryMatch));
                if m.strength == Some(MatchStrength::Confusable) {
                    sev = sev.min(self.severity.confusable_cap);
                }
                sev = internal_floor(sev, record, &self.severity);
                let mut entities = single_entities(record);
                entities.accounts.clone_from(&m.account_ids);
                let mut counts = BTreeMap::new();
                counts.insert("attempts".into(), 1);
                findings.push(Finding {
                    finding_id: finding_id(env),
                    kind: FindingKind::DirectoryMatch,
                    variant: None,
                    severity: sev,
                    detected_at: record.context.observed_at,
                    window: None,
                    entities,
                    counts,
                    evidence: vec![evidence_of(record)],
                    detail: FindingDetail::Directory {
                        class: m.class,
                        strength: m.strength,
                        flags: m.flags,
                        snapshot_version: m.snapshot_version,
                    },
                });
            }
        }

        let ctx = RecordContext {
            directory: directory.as_ref(),
            name: name.as_ref(),
        };
        findings.extend(det.observe(
            record,
            &ctx,
            self.protector.keys().as_ref(),
            env,
            &self.severity,
        ));
        drop(det);

        if let Err(e) = self.store.ingest(record) {
            tracing::warn!(error = %e, record = %record.record_id, "aggregate store rejected a record");
        }
        (name, directory, honey, findings)
    }

    /// Periodic work: reports new shared-word-list links. Call every few minutes.
    pub fn sweep(&self, env: &dyn rsh_base::Env) -> Vec<Finding> {
        self.detectors.lock().sweep(env, &self.severity)
    }

    /// Current similarity links between sources, for clustering.
    pub fn similarity_links(&self) -> Vec<SimilarityLink> {
        self.detectors.lock().similarity_links()
    }

    /// The finding for a validity result: `Some` only when the pair is valid.
    pub fn validity_finding(
        &self,
        record: &CredentialRecord,
        result: &ValidityResult,
        env: &dyn rsh_base::Env,
    ) -> Option<Finding> {
        if result.validity != Validity::Valid {
            return None;
        }
        let mut counts = BTreeMap::new();
        counts.insert("attempts".into(), 1);
        Some(Finding {
            finding_id: finding_id(env),
            kind: FindingKind::ValidCredential,
            variant: None,
            severity: self.severity.base(FindingKind::ValidCredential),
            detected_at: result.checked_at,
            window: None,
            entities: single_entities(record),
            counts,
            evidence: vec![evidence_of(record)],
            detail: FindingDetail::Validity {
                valid: true,
                audit_id: result.audit_id.clone(),
            },
        })
    }
}
