//! The generic form: derived records that have no table of their own in rsh-store, kept as
//! JSON documents in rsh-store's keyed-document store (the `actor_state` table behind
//! [`CasActorStateStore`]).
//!
//! * Namespace: `rsh-workers/<kind>/<shard>`, `<kind>` from the fixed [`DocKind`] list and
//!   `<shard>` four hexadecimal digits from the entity digest (the store bounds entries per
//!   namespace, so a kind is spread over [`DocStore::shards`] namespaces).
//! * Key: the hexadecimal SHA-256 of the entity (`session:<id>`, `visit:<id>`, or the record's
//!   idempotency key). Nothing attacker-controlled chooses a namespace or a key.
//! * Value: a [`DocEnvelope`] (JSON) holding the record in its tagged form
//!   (`{"kind": "session", "body": {…}}`, decodable as a [`DerivedRecord`]).
//!
//! Two write modes: **once** (first write wins: a record keyed by its idempotency key never
//! changes) and **versioned** (a compare-and-set loop that replaces the document only with a
//! higher version: a session that grows, a visit). Both are idempotent.
//!
//! [`DerivedRecord`]: crate::records::DerivedRecord

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use rsh_store::StoreError;
use rsh_store::actor_state::{CasActorStateStore, CasOutcome};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::Digest as _;

use super::ids::sha256_hex;

/// Format marker of every document.
pub const DOC_FORMAT: &str = "rsh-workers/doc/1";

/// First segment of every namespace the pipeline writes.
pub const NAMESPACE_ROOT: &str = "rsh-workers";

/// Most shards per kind.
pub const MAX_SHARDS: u16 = 4096;

/// Compare-and-set attempts before a versioned write reports contention (retryable).
const CAS_ATTEMPTS: usize = 16;

/// Bytes kept free under the store's value limit for the envelope around a cut record.
const ENVELOPE_MARGIN: usize = 4096;

macro_rules! doc_kinds {
    ($( $(#[$m:meta])* $v:ident => $s:literal ),* $(,)?) => {
        /// What a document holds. The name is the namespace segment.
        #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
        #[serde(rename_all = "snake_case")]
        pub enum DocKind {
            $( $(#[$m])* $v, )*
        }

        impl DocKind {
            /// Every kind.
            pub const ALL: &'static [DocKind] = &[$(DocKind::$v),*];

            /// Namespace segment.
            pub fn as_str(self) -> &'static str {
                match self {
                    $( DocKind::$v => $s, )*
                }
            }

            /// The kind named `s`.
            pub fn parse(s: &str) -> Option<Self> {
                match s {
                    $( $s => Some(DocKind::$v), )*
                    _ => None,
                }
            }
        }
    };
}

doc_kinds! {
    /// Session summary, latest version (`session:<id>`).
    Session => "session",
    /// Visit summary, latest version (`visit:<id>`).
    Visit => "visit",
    /// Finding (any stage).
    Finding => "finding",
    /// Honeytoken trip (always; also a `honeytoken_trips` row when the token is known).
    TokenTrip => "token_trip",
    /// Late enrichment.
    EnrichmentUpdate => "enrichment_update",
    /// Protected credential record (sealed secret, keyed hashes; restricted).
    Credential => "credential",
    /// Quarantined message.
    Quarantine => "quarantine",
    /// Link between two entities (clustering).
    Link => "link",
    /// Alert record, one per engine action (the `alerts` row holds the current state).
    Alert => "alert",
    /// Indicator as observed (the `published_indicators` row holds the current state).
    Indicator => "indicator",
    /// Publication decision or delivery outcome.
    Publication => "publication",
    /// Record of a kind without a typed variant.
    Custom => "custom",
    /// Event the event store refused as unacceptable (kept here, never dropped).
    RejectedEvent => "rejected_event",
    /// A typed projection the state store refused (the record itself is in its own kind).
    ProjectionFailure => "projection_failure",
    /// Cluster actor identifier → `actors` row identifier.
    ClusterActor => "cluster_actor",
    /// Pipeline checkpoints (state backend `store`).
    Checkpoint => "checkpoint",
    /// Highest alert severity of a session (`session-severity:<id>`, version = rank), so a
    /// `sessions` row written after its alerts still gets it.
    SessionSeverity => "session_severity",
    /// Side state of a stage (shared baselines).
    StageState => "stage_state",
    /// Publications confirmed delivered (publish stage ledger).
    DeliveryLedger => "delivery_ledger",
    /// Absorbed identifier → the one that took it in ([`crate::alias`], which lays out its
    /// own namespaces; named here for the retention).
    Alias => "alias",
    /// The latest run that wrote an alert with a revision (`alert-revision:<row id>`, version
    /// = [`crate::records::Derived::revision`]): records of earlier runs leave its texts.
    AlertRevision => "alert_revision",
}

/// A stored document.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct DocEnvelope {
    /// [`DOC_FORMAT`].
    pub format: String,
    /// Kind.
    pub kind: DocKind,
    /// Entity the document is about (its digest is the key).
    pub entity: String,
    /// Idempotency key of the record written last.
    pub key: String,
    /// Version (versioned documents).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<u64>,
    /// The record (tagged form), absent when it did not fit.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub record: Option<Value>,
    /// The record did not fit the store's value limit: only its digest and size are kept.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub truncated: bool,
    /// SHA-256 of the record's JSON (cut records).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub record_sha256: Option<String>,
    /// Length of the record's JSON (cut records).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub record_len: Option<u64>,
}

/// How a document is written.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DocMode {
    /// First write wins.
    Once,
    /// Replaced by higher versions only.
    Versioned(u64),
    /// Like [`DocMode::Versioned`], but only over a document that is there: a retraction of
    /// something that may never have been written.
    Replace(u64),
}

/// What a write did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DocOutcome {
    /// Written.
    Written,
    /// Already there (same key, or a version at least as high).
    Unchanged,
}

/// Expiry per kind.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct DocRetention {
    /// Days kept for kinds not listed in `per_kind` (0: no expiry).
    pub default_days: u32,
    /// Days per kind name (0: no expiry).
    pub per_kind: BTreeMap<String, u32>,
}

impl Default for DocRetention {
    /// 400 days; credential records 90 days; the delivery ledger 30 days; identifier maps,
    /// checkpoints and stage state never expire.
    fn default() -> Self {
        let mut per_kind = BTreeMap::new();
        per_kind.insert("credential".to_owned(), 90);
        per_kind.insert("cluster_actor".to_owned(), 0);
        per_kind.insert("checkpoint".to_owned(), 0);
        per_kind.insert("stage_state".to_owned(), 0);
        per_kind.insert("delivery_ledger".to_owned(), 30);
        Self {
            default_days: 400,
            per_kind,
        }
    }
}

impl DocRetention {
    /// Expiry of a write of `kind`.
    pub fn ttl(&self, kind: DocKind) -> Option<Duration> {
        let days = self
            .per_kind
            .get(kind.as_str())
            .copied()
            .unwrap_or(self.default_days);
        (days > 0).then(|| Duration::from_secs(u64::from(days).saturating_mul(86_400)))
    }

    /// Checks kind names.
    pub fn validate(&self) -> Result<(), String> {
        for k in self.per_kind.keys() {
            if DocKind::parse(k).is_none() {
                return Err(format!("unknown document kind {k:?}"));
            }
        }
        Ok(())
    }
}

/// The document store.
#[derive(Clone)]
pub struct DocStore {
    store: Arc<dyn CasActorStateStore>,
    shards: u16,
    retention: DocRetention,
}

impl std::fmt::Debug for DocStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DocStore")
            .field("shards", &self.shards)
            .finish_non_exhaustive()
    }
}

/// Namespace and key of a document.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DocLocation {
    /// Namespace.
    pub namespace: String,
    /// Key.
    pub key: String,
}

impl DocStore {
    /// Over `store`, with `shards` namespaces per kind (1 to [`MAX_SHARDS`]).
    pub fn new(store: Arc<dyn CasActorStateStore>, shards: u16, retention: DocRetention) -> Self {
        Self {
            store,
            shards: shards.clamp(1, MAX_SHARDS),
            retention,
        }
    }

    /// Expiry of a write of `kind`.
    pub fn ttl(&self, kind: DocKind) -> Option<Duration> {
        self.retention.ttl(kind)
    }

    /// Namespaces per kind.
    pub fn shards(&self) -> u16 {
        self.shards
    }

    /// The underlying store.
    pub fn inner(&self) -> &Arc<dyn CasActorStateStore> {
        &self.store
    }

    /// Where the document of `kind` about `entity` lives.
    pub fn location(&self, kind: DocKind, entity: &str) -> DocLocation {
        let key = sha256_hex(entity);
        let prefix = key.get(..8).unwrap_or("0");
        let n = u32::from_str_radix(prefix, 16).unwrap_or(0);
        let shard = n % u32::from(self.shards.max(1));
        DocLocation {
            namespace: format!("{NAMESPACE_ROOT}/{}/{shard:04x}", kind.as_str()),
            key,
        }
    }

    fn encode(&self, env: &DocEnvelope) -> Bytes {
        let limit = self
            .store
            .limits()
            .max_value_bytes
            .saturating_sub(ENVELOPE_MARGIN)
            .max(1024);
        let full = serde_json::to_vec(env).unwrap_or_default();
        if full.len() <= limit {
            return Bytes::from(full);
        }
        let record = env
            .record
            .as_ref()
            .map(|r| serde_json::to_vec(r).unwrap_or_default())
            .unwrap_or_default();
        let mut cut = env.clone();
        cut.record = None;
        cut.truncated = true;
        cut.record_sha256 = Some(hex::encode(sha2::Sha256::digest(&record)));
        cut.record_len = Some(u64::try_from(record.len()).unwrap_or(u64::MAX));
        // The entity and key are pipeline-bounded; cut them too in case a caller did not.
        if cut.entity.len() > 1024 {
            cut.entity = format!("sha256:{}", sha256_hex(&cut.entity));
        }
        if cut.key.len() > 1024 {
            cut.key = format!("sha256:{}", sha256_hex(&cut.key));
        }
        Bytes::from(serde_json::to_vec(&cut).unwrap_or_default())
    }

    /// Writes the document of `kind` about `entity`.
    pub async fn put(
        &self,
        kind: DocKind,
        entity: &str,
        key: &str,
        mode: DocMode,
        record: Value,
    ) -> Result<DocOutcome, StoreError> {
        let loc = self.location(kind, entity);
        let env = DocEnvelope {
            format: DOC_FORMAT.to_owned(),
            kind,
            entity: entity.to_owned(),
            key: key.to_owned(),
            version: match mode {
                DocMode::Once => None,
                DocMode::Versioned(v) | DocMode::Replace(v) => Some(v),
            },
            record: Some(record),
            truncated: false,
            record_sha256: None,
            record_len: None,
        };
        let value = self.encode(&env);
        let ttl = self.retention.ttl(kind);
        match mode {
            DocMode::Once => {
                for _ in 0..CAS_ATTEMPTS {
                    match self
                        .store
                        .compare_and_set(&loc.namespace, &loc.key, None, value.clone(), ttl)
                        .await?
                    {
                        CasOutcome::Applied { .. } => return Ok(DocOutcome::Written),
                        CasOutcome::Conflict { current: Some(_) } => {
                            return Ok(DocOutcome::Unchanged);
                        }
                        // Expired between the check and the write: try again.
                        CasOutcome::Conflict { current: None } => continue,
                    }
                }
                Err(StoreError::Unavailable(format!(
                    "document {} kept changing",
                    kind.as_str()
                )))
            }
            DocMode::Versioned(version) | DocMode::Replace(version) => {
                for _ in 0..CAS_ATTEMPTS {
                    let current = self.store.get_entry(&loc.namespace, &loc.key).await?;
                    let expected = match &current {
                        None if matches!(mode, DocMode::Replace(_)) => {
                            return Ok(DocOutcome::Unchanged);
                        }
                        None => None,
                        Some(e) => {
                            let stored = serde_json::from_slice::<DocEnvelope>(&e.value)
                                .ok()
                                .and_then(|d| d.version);
                            if stored.is_some_and(|v| v >= version) {
                                return Ok(DocOutcome::Unchanged);
                            }
                            Some(e.revision)
                        }
                    };
                    match self
                        .store
                        .compare_and_set(&loc.namespace, &loc.key, expected, value.clone(), ttl)
                        .await?
                    {
                        CasOutcome::Applied { .. } => return Ok(DocOutcome::Written),
                        CasOutcome::Conflict { .. } => continue,
                    }
                }
                Err(StoreError::Unavailable(format!(
                    "document {} kept changing",
                    kind.as_str()
                )))
            }
        }
    }

    /// The document of `kind` about `entity`.
    pub async fn get(
        &self,
        kind: DocKind,
        entity: &str,
    ) -> Result<Option<DocEnvelope>, StoreError> {
        let loc = self.location(kind, entity);
        match self.store.get_entry(&loc.namespace, &loc.key).await? {
            None => Ok(None),
            Some(e) => serde_json::from_slice(&e.value)
                .map(Some)
                .map_err(|err| StoreError::Integrity(format!("document {}: {err}", kind.as_str()))),
        }
    }

    /// Up to `max` documents of `kind`, shard by shard (no particular order).
    pub async fn list(&self, kind: DocKind, max: usize) -> Result<Vec<DocEnvelope>, StoreError> {
        let mut out = Vec::new();
        for shard in 0..self.shards {
            if out.len() >= max {
                break;
            }
            let ns = format!("{NAMESPACE_ROOT}/{}/{shard:04x}", kind.as_str());
            let keys = self
                .store
                .keys(&ns, max.saturating_sub(out.len()))
                .await
                .map_err(StoreError::from)?;
            for k in keys {
                if let Some(e) = self.store.get_entry(&ns, &k).await?
                    && let Ok(d) = serde_json::from_slice::<DocEnvelope>(&e.value)
                {
                    out.push(d);
                }
            }
        }
        Ok(out)
    }

    /// Deletes the document of `kind` about `entity`, whatever its revision.
    pub async fn remove(&self, kind: DocKind, entity: &str) -> Result<bool, StoreError> {
        let loc = self.location(kind, entity);
        for _ in 0..CAS_ATTEMPTS {
            let Some(e) = self.store.get_entry(&loc.namespace, &loc.key).await? else {
                return Ok(false);
            };
            if self
                .store
                .compare_and_delete(&loc.namespace, &loc.key, e.revision)
                .await?
                .is_applied()
            {
                return Ok(true);
            }
        }
        Err(StoreError::Unavailable(format!(
            "document {} kept changing",
            kind.as_str()
        )))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rsh_base::TestEnv;
    use rsh_store::actor_state::{ActorStateLimits, MemoryCasActorStateStore};
    use serde_json::json;

    fn store(limits: ActorStateLimits) -> DocStore {
        let env: Arc<dyn rsh_base::Env> = Arc::new(TestEnv::default());
        DocStore::new(
            Arc::new(MemoryCasActorStateStore::with_limits(env, limits)),
            16,
            DocRetention::default(),
        )
    }

    #[tokio::test]
    async fn once_and_versioned_writes_are_idempotent() {
        let s = store(ActorStateLimits::default());
        let w = s
            .put(DocKind::Finding, "k1", "k1", DocMode::Once, json!({"a": 1}))
            .await
            .unwrap();
        assert_eq!(w, DocOutcome::Written);
        let again = s
            .put(DocKind::Finding, "k1", "k1", DocMode::Once, json!({"a": 2}))
            .await
            .unwrap();
        assert_eq!(again, DocOutcome::Unchanged);
        assert_eq!(
            s.get(DocKind::Finding, "k1").await.unwrap().unwrap().record,
            Some(json!({"a": 1}))
        );

        for (v, expect) in [
            (2, DocOutcome::Written),
            (1, DocOutcome::Unchanged),
            (2, DocOutcome::Unchanged),
            (5, DocOutcome::Written),
        ] {
            let got = s
                .put(
                    DocKind::Session,
                    "session:s1",
                    &format!("session:s1:v{v}"),
                    DocMode::Versioned(v),
                    json!({ "v": v }),
                )
                .await
                .unwrap();
            assert_eq!(got, expect, "version {v}");
        }
        let d = s
            .get(DocKind::Session, "session:s1")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(d.version, Some(5));
        assert_eq!(s.list(DocKind::Session, 10).await.unwrap().len(), 1);
    }

    #[tokio::test]
    async fn oversized_records_keep_their_digest() {
        let s = store(ActorStateLimits {
            max_value_bytes: 8 * 1024,
            ..ActorStateLimits::default()
        });
        let big = json!({ "x": "y".repeat(20_000) });
        s.put(DocKind::Custom, "big", "big", DocMode::Once, big)
            .await
            .unwrap();
        let d = s.get(DocKind::Custom, "big").await.unwrap().unwrap();
        assert!(d.truncated);
        assert!(d.record.is_none());
        assert_eq!(d.record_len, Some(20_008));
    }

    #[test]
    fn locations_are_digests() {
        let s = store(ActorStateLimits::default());
        let l = s.location(DocKind::Session, "session:../../etc\0/passwd");
        assert!(l.namespace.starts_with("rsh-workers/session/"));
        assert_eq!(l.namespace.len(), "rsh-workers/session/".len() + 4);
        assert_eq!(l.key.len(), 64);
        assert!(l.key.bytes().all(|b| b.is_ascii_hexdigit()));
    }
}
