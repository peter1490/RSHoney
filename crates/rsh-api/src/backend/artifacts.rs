//! Artifacts on what the workers write: an `objects` row per captured file (kind `artifact`:
//! digest, size, session, source, severity) and the malware stage's `malware_analysis` finding
//! (`findings` table: hashes, file kind, verdict, capabilities, extracted configuration). The
//! sessions table gives the decoys and sightings.
//!
//! Lists scan at most [`MAX_SCAN`] objects (newest first), read their analyses and sessions in
//! batches, and evaluate the request in memory; one artifact reads its object row, its latest
//! analysis and at most [`MAX_SIGHTINGS`] sessions.

use std::collections::{BTreeSet, HashMap};
use std::net::IpAddr;
use std::sync::Arc;

use rsh_base::BoxFuture;
use rsh_core::ports::ObjectStore;
use rsh_core::{DecoyId, SessionId, Sha256Digest};
use rsh_store::state::model::{ObjectKind, ObjectRecord};
use rsh_store::state::value::SqlValue;
use rsh_store::state::{
    Cond, Entity, FindingRow, ListQuery as StateQuery, RowFilter, RowQuery, RowSort, SessionRow,
    StateStore, StateStoreExt, TextOp, Versioned as Row,
};
use serde_json::Value;

use super::store_error;
use crate::list::{ListQuery, PageOut};
use crate::modules::artifacts::model::*;
use crate::modules::credentials::rows::select_rows;
use crate::store::{StoreError, Versioned};

/// Most objects a list scans.
pub const MAX_SCAN: usize = 2_000;
/// Most sightings (sessions) read for one artifact.
pub const MAX_SIGHTINGS: u32 = 100;
const MAX_LIST: usize = 100;
const BATCH: usize = 200;

fn s(v: &Value, k: &str) -> Option<String> {
    v.get(k)
        .and_then(Value::as_str)
        .filter(|x| !x.is_empty())
        .map(str::to_owned)
}

fn strings(v: &Value, k: &str) -> Vec<String> {
    v.get(k)
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(Value::as_str)
                .take(MAX_LIST)
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default()
}

fn layer(v: &Value) -> u32 {
    v.get("layer")
        .and_then(Value::as_u64)
        .and_then(|l| u32::try_from(l).ok())
        .unwrap_or(0)
}

fn parsed<T: std::str::FromStr>(v: &Value, k: &str) -> Option<T> {
    v.get(k)
        .and_then(Value::as_str)
        .and_then(|x| x.parse().ok())
}

fn items(v: &Value, k: &str) -> Vec<Value> {
    v.get(k)
        .and_then(Value::as_array)
        .map(|a| a.iter().take(MAX_LIST).cloned().collect())
        .unwrap_or_default()
}

/// `script:sh`, `elf`, `pe`… from the analysis' file kind.
fn file_type(d: &Value) -> String {
    let k = d.get("file_kind").cloned().unwrap_or(Value::Null);
    match (
        s(&k, "class"),
        s(&k, "interpreter").or_else(|| s(&k, "format")),
    ) {
        (Some(c), Some(i)) => format!("{c}:{i}"),
        (Some(c), None) => c,
        _ => "unknown".to_owned(),
    }
}

/// The static analysis of a `malware_analysis` finding detail.
fn analysis_of(d: &Value) -> ArtifactAnalysis {
    let analyser = d.get("analyser").cloned().unwrap_or(Value::Null);
    let cfg = d.get("configuration").cloned().unwrap_or(Value::Null);
    ArtifactAnalysis {
        analyser: format!(
            "{} {}",
            s(&analyser, "name").unwrap_or_default(),
            s(&analyser, "version").unwrap_or_default()
        )
        .trim()
        .to_owned(),
        rules_version: s(&analyser, "rules_version").unwrap_or_default(),
        layers: Vec::new(),
        indicators: Vec::new(),
        credentials: items(&cfg, "credentials")
            .iter()
            .map(|c| ArtifactCredential {
                rule: s(c, "rule").unwrap_or_default(),
                context: s(c, "context").unwrap_or_default(),
                username: s(c, "username"),
                secret_kind: s(c, "secret_kind").unwrap_or_else(|| "unknown".into()),
                layer: layer(c),
            })
            .collect(),
        persistence: items(&cfg, "persistence")
            .iter()
            .map(|p| ArtifactPersistence {
                kind: s(p, "kind").unwrap_or_default(),
                rule: s(p, "rule").unwrap_or_default(),
                target: s(p, "target"),
                layer: layer(p),
            })
            .collect(),
        next_stages: items(&cfg, "next_stages")
            .iter()
            .map(|n| ArtifactNextStage {
                url: s(n, "url").unwrap_or_default(),
                fetcher: s(n, "fetcher").unwrap_or_default(),
                saved_to: s(n, "saved_to"),
                made_executable: n
                    .get("made_executable")
                    .and_then(Value::as_bool)
                    .unwrap_or(false),
                executed: n.get("executed").and_then(Value::as_bool).unwrap_or(false),
                layer: layer(n),
            })
            .collect(),
        capabilities: items(d, "capability_hits")
            .iter()
            .filter_map(|c| {
                Some(ArtifactCapability {
                    tag: s(c, "tag")?,
                    rule: s(c, "rule").unwrap_or_default(),
                    layer: layer(c),
                    confidence: parsed(c, "confidence").unwrap_or(Confidence::Low),
                })
            })
            .collect(),
        signatures: items(d, "signatures")
            .iter()
            .map(|g| ArtifactSignature {
                engine: s(g, "engine").unwrap_or_default(),
                rule: s(g, "rule").unwrap_or_default(),
                family: s(g, "family"),
                tags: strings(g, "tags"),
                layer: layer(g),
            })
            .collect(),
        family: d.get("family").and_then(|f| {
            Some(ArtifactFamily {
                family: s(f, "family").or_else(|| f.as_str().map(str::to_owned))?,
                method: parsed(f, "method").unwrap_or(FamilyMethod::Signature),
                confidence: parsed(f, "confidence").unwrap_or(Confidence::Low),
                layer: layer(f),
                score: f
                    .get("score")
                    .and_then(Value::as_f64)
                    .filter(|x| x.is_finite()),
                reason: s(f, "reason").unwrap_or_default(),
            })
        }),
        findings: items(d, "findings")
            .iter()
            .map(|f| ArtifactFinding {
                layer: layer(f),
                severity: parsed(f, "severity").unwrap_or(FindingSeverity::Info),
                code: s(f, "code").unwrap_or_default(),
                message: s(f, "message").unwrap_or_default(),
            })
            .collect(),
        limits_hit: strings(d, "limits_hit"),
    }
}

/// What one artifact is made of.
struct Parts {
    object: Row<ObjectRecord>,
    analysis: Option<FindingRow>,
    sessions: Vec<SessionRow>,
    held: bool,
}

fn artifact_of(p: &Parts) -> Option<StoredArtifact> {
    let o = &p.object.record;
    let sha256: Sha256Digest = o.sha256.parse().ok()?;
    let d = p.analysis.as_ref().map(|f| &f.detail);
    let hashes = d
        .and_then(|d| d.get("hashes"))
        .cloned()
        .unwrap_or(Value::Null);
    let mut source_ips: BTreeSet<IpAddr> = p.sessions.iter().filter_map(|s| s.source_ip).collect();
    source_ips.extend(o.source_ip.map(|n| n.addr()));
    let decoys: BTreeSet<DecoyId> = p
        .sessions
        .iter()
        .filter_map(|s| s.decoy_id.as_deref().and_then(|d| d.parse().ok()))
        .collect();
    let first_seen = p
        .sessions
        .iter()
        .map(|s| s.started_at)
        .min()
        .unwrap_or(p.object.meta.created_at);
    let last_seen = p
        .sessions
        .iter()
        .map(|s| s.last_seen)
        .max()
        .unwrap_or(p.object.meta.updated_at)
        .max(first_seen);
    let analysis = d.map(analysis_of);
    let artifact = Artifact {
        sha256,
        sha1: s(&hashes, "sha1").unwrap_or_default(),
        md5: s(&hashes, "md5").unwrap_or_default(),
        size: u64::try_from(o.size).unwrap_or(0),
        tlsh: s(&hashes, "tlsh"),
        file_type: d.map(file_type).unwrap_or_else(|| "unknown".to_owned()),
        mime: None,
        names: Vec::new(),
        family: analysis
            .as_ref()
            .and_then(|a| a.family.as_ref().map(|f| f.family.clone())),
        family_confidence: analysis
            .as_ref()
            .and_then(|a| a.family.as_ref().map(|f| f.confidence)),
        capabilities: d.map(|d| strings(d, "capabilities")).unwrap_or_default(),
        detonation: DetonationState::NotSubmitted,
        verdict: d.and_then(|d| parsed(d, "verdict")),
        first_seen,
        last_seen,
        sightings: u64::try_from(p.sessions.len().max(1)).unwrap_or(1),
        decoys: decoys.into_iter().take(MAX_LIST).collect(),
        source_ips: source_ips.into_iter().take(MAX_LIST).collect(),
        channels: Vec::new(),
        tags: Vec::new(),
        sample_held: p.held,
    };
    let recent_sightings = p
        .sessions
        .iter()
        .take(MAX_LIST)
        .map(|s| ArtifactSighting {
            observed_at: s.started_at,
            channel: ArrivalKind::Other,
            channel_detail: s.protocol.clone(),
            session_id: Some(s.id),
            decoy_id: s.decoy_id.as_deref().and_then(|d| d.parse().ok()),
            source_ip: s.source_ip,
            original_name: None,
            parent_sha256: None,
        })
        .collect();
    Some(StoredArtifact {
        artifact,
        analysis,
        sandbox: None,
        recent_sightings,
    })
}

/// [`ArtifactCatalog`] on the `objects`, `findings` and `sessions` tables.
pub struct StoreArtifactCatalog {
    state: Arc<dyn StateStore>,
    bucket: Arc<dyn ObjectStore>,
    max_scan: usize,
}

impl StoreArtifactCatalog {
    /// Over `state`; `bucket` says whether the bytes are held. Lists scan at most `max_scan`
    /// objects (capped at [`MAX_SCAN`]).
    pub fn new(state: Arc<dyn StateStore>, bucket: Arc<dyn ObjectStore>, max_scan: usize) -> Self {
        Self {
            state,
            bucket,
            max_scan: max_scan.clamp(1, MAX_SCAN),
        }
    }

    fn by_digest(sha256: &str) -> StateQuery {
        StateQuery::new(1)
            .when(Cond::Eq(
                "kind".into(),
                SqlValue::Text(ObjectKind::Artifact.as_str().to_owned()),
            ))
            .when(Cond::Eq("sha256".into(), SqlValue::Text(sha256.to_owned())))
    }

    /// The latest `malware_analysis` finding of each digest (bounded scan, newest first).
    async fn analyses(
        &self,
        digests: &BTreeSet<String>,
    ) -> Result<HashMap<String, FindingRow>, StoreError> {
        let mut out = HashMap::new();
        for sha in digests {
            if let Some(f) = self.analysis(sha).await? {
                out.insert(sha.clone(), f);
            }
        }
        Ok(out)
    }

    async fn analysis(&self, sha256: &str) -> Result<Option<FindingRow>, StoreError> {
        let mut q = RowQuery::new(1);
        q.filter = RowFilter::and([
            RowFilter::Cond(Cond::Eq("stage".into(), SqlValue::Text("malware".into()))),
            RowFilter::Cond(Cond::Eq(
                "kind".into(),
                SqlValue::Text("malware_analysis".into()),
            )),
            RowFilter::text("record_key", TextOp::Prefix, format!("malware:{sha256}:")),
        ]);
        q.sort = vec![RowSort::new("detected_at", true)];
        let page = self
            .state
            .query_rows(FindingRow::TABLE, &q)
            .await
            .map_err(store_error)?;
        page.rows
            .first()
            .map(|r| {
                let id = rsh_core::ids::Id::from_uuid(r.id)
                    .map_err(|e| StoreError::Unavailable(format!("finding id: {e}")))?;
                FindingRow::from_row(id, r.values.clone())
                    .map_err(|e| StoreError::Unavailable(format!("finding row: {e}")))
            })
            .transpose()
    }

    async fn sessions(
        &self,
        ids: &BTreeSet<SessionId>,
    ) -> Result<HashMap<SessionId, SessionRow>, StoreError> {
        let mut out = HashMap::new();
        let ids: Vec<SessionId> = ids.iter().copied().collect();
        for chunk in ids.chunks(BATCH) {
            let q = StateQuery::new(u32::try_from(chunk.len()).unwrap_or(1).max(1)).when(Cond::In(
                "id".into(),
                chunk.iter().map(|i| SqlValue::Uuid(i.uuid())).collect(),
            ));
            for v in self
                .state
                .list::<SessionRow>(&q)
                .await
                .map_err(store_error)?
                .items
            {
                out.insert(v.record.id, v.record);
            }
        }
        Ok(out)
    }

    /// Sessions that carried `sha256` (newest first), at most [`MAX_SIGHTINGS`].
    async fn sightings(&self, sha256: &str) -> Result<Vec<SessionRow>, StoreError> {
        let mut q = RowQuery::new(MAX_SIGHTINGS);
        q.filter = RowFilter::text("file_digests", TextOp::Equals, sha256);
        q.sort = vec![RowSort::new("started_at", true)];
        let page = self
            .state
            .query_rows(SessionRow::TABLE, &q)
            .await
            .map_err(store_error)?;
        page.rows
            .iter()
            .map(|r| {
                let id = SessionId::from_uuid(r.id)
                    .map_err(|e| StoreError::Unavailable(format!("session id: {e}")))?;
                SessionRow::from_row(id, r.values.clone())
                    .map_err(|e| StoreError::Unavailable(format!("session row: {e}")))
            })
            .collect()
    }

    async fn held(&self, sha256: &str) -> bool {
        match sha256.parse::<Sha256Digest>() {
            Ok(d) => self.bucket.exists(&d).await.unwrap_or(false),
            Err(_) => false,
        }
    }
}

impl ArtifactCatalog for StoreArtifactCatalog {
    fn search<'a>(
        &'a self,
        query: &'a ListQuery,
    ) -> BoxFuture<'a, Result<PageOut<Artifact>, StoreError>> {
        Box::pin(async move {
            let mut objects = Vec::new();
            let mut q = StateQuery::new(u32::try_from(self.max_scan.min(1_000)).unwrap_or(1_000))
                .when(Cond::Eq(
                    "kind".into(),
                    SqlValue::Text(ObjectKind::Artifact.as_str().to_owned()),
                ));
            q.descending = true;
            while objects.len() < self.max_scan {
                let page = self
                    .state
                    .list::<ObjectRecord>(&q)
                    .await
                    .map_err(store_error)?;
                let n = page.items.len();
                objects.extend(page.items);
                match page.next {
                    Some(after) if n > 0 => q.after = Some(after),
                    _ => break,
                }
            }
            objects.truncate(self.max_scan);
            let digests: BTreeSet<String> =
                objects.iter().map(|o| o.record.sha256.clone()).collect();
            let analyses = self.analyses(&digests).await?;
            let session_ids: BTreeSet<SessionId> = objects
                .iter()
                .filter_map(|o| o.record.session_id.as_deref().and_then(|s| s.parse().ok()))
                .collect();
            let sessions = self.sessions(&session_ids).await?;
            let mut rows = Vec::with_capacity(objects.len());
            for o in objects {
                let sha = o.record.sha256.clone();
                let sess: Vec<SessionRow> = o
                    .record
                    .session_id
                    .as_deref()
                    .and_then(|s| s.parse::<SessionId>().ok())
                    .and_then(|i| sessions.get(&i).cloned())
                    .into_iter()
                    .collect();
                let held = self.held(&sha).await;
                let parts = Parts {
                    analysis: analyses.get(&sha).cloned(),
                    object: o,
                    sessions: sess,
                    held,
                };
                if let Some(a) = artifact_of(&parts) {
                    rows.push((sha, a.artifact));
                }
            }
            Ok(select_rows(rows, query))
        })
    }

    fn get<'a>(
        &'a self,
        sha256: &'a Sha256Digest,
    ) -> BoxFuture<'a, Result<Option<Versioned<StoredArtifact>>, StoreError>> {
        Box::pin(async move {
            let hex = sha256.to_hex();
            let Some(object) = self
                .state
                .list::<ObjectRecord>(&Self::by_digest(&hex))
                .await
                .map_err(store_error)?
                .items
                .into_iter()
                .next()
            else {
                return Ok(None);
            };
            let analysis = self.analysis(&hex).await?;
            let mut sessions = self.sightings(&hex).await?;
            if let Some(sid) = object
                .record
                .session_id
                .as_deref()
                .and_then(|s| s.parse::<SessionId>().ok())
                && !sessions.iter().any(|s| s.id == sid)
                && let Some(s) = self
                    .state
                    .get::<SessionRow>(sid)
                    .await
                    .map_err(store_error)?
            {
                sessions.push(s.record);
            }
            let revision = u64::try_from(object.meta.revision)
                .unwrap_or(0)
                .saturating_add(u64::from(analysis.is_some()));
            let held = self.held(&hex).await;
            let parts = Parts {
                object,
                analysis,
                sessions,
                held,
            };
            Ok(artifact_of(&parts).map(|value| Versioned { revision, value }))
        })
    }
}
