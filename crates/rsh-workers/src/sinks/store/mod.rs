//! Sinks on rsh-store: events into the event store (ClickHouse), derived records into the
//! state store (PostgreSQL: typed rows plus generic documents in the keyed-document table).
//!
//! | Derived record | Generic document (`rsh-workers/<kind>/…`) | Typed row (state store) |
//! |---|---|---|
//! | `event` | — (event store) | — |
//! | `session` | `session`, versioned by summary version | `objects` (artifact) per file digest |
//! | `visit` | `visit`, versioned | — |
//! | `finding` | `finding` | cluster changes: `actors`, `campaigns`, `actor_links`; `malware_analysis`: `objects` |
//! | `token_trip` | `token_trip` | `honeytoken_trips` (+ token `planted → tripped`) when the token is known |
//! | `enrichment_update` | `enrichment_update` | — |
//! | `credential` | `credential` (90-day expiry by default) | — |
//! | `quarantine` | `quarantine` | — |
//! | `link` | `link` | — |
//! | `alert` | `alert` (one per engine action) | `alerts` (current state, by alert identifier) |
//! | `indicator` | `indicator` | `published_indicators` in the observed feed |
//! | `publication` | `publication` | `published_indicators` of the destination's feed (deliveries) |
//! | `custom` | `custom` | — |
//!
//! Keys: documents by SHA-256 of the entity, rows by version-7 identifiers derived from a
//! record time and a digest of a pipeline key ([`ids`]). Updates use the row revision
//! (optimistic concurrency) and merge so that replays change nothing.

mod derived;
mod docs;
mod events;
pub mod ids;
pub mod mapping;
pub mod promote;
pub mod rows;

use std::sync::Arc;

use rsh_base::Env;
use rsh_store::actor_state::{CasActorStateStore, MemoryCasActorStateStore};
use rsh_store::config::{IngestConfig, QueryLimits};
use rsh_store::events::Ingester;
use rsh_store::state::{MemoryStateStore, StateStore};
use serde::{Deserialize, Serialize};

pub use derived::{
    DerivedMappingConfig, DerivedReader, DerivedSinkStats, LEFT_OUT_LIMITS, MissSettings,
    StoreDerivedSink,
};
pub use docs::{
    DOC_FORMAT, DocEnvelope, DocKind, DocLocation, DocMode, DocOutcome, DocRetention, DocStore,
    MAX_SHARDS, NAMESPACE_ROOT,
};
pub use events::{EventSinkStats, StoreEventSink};

use crate::sinks::SinkPolicy;

/// Settings of the rsh-store sinks (`sinks.store` in the configuration).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct StoreSinkSettings {
    /// rsh-store's batching ingester (queue, batch size, linger, retries).
    pub ingest: IngestConfig,
    /// Events waiting for their write confirmation before `write` waits.
    pub max_pending_events: usize,
    /// Typed rows and audit actor.
    pub mapping: DerivedMappingConfig,
    /// Namespaces per document kind (1 to 4096).
    pub doc_shards: u16,
    /// Document expiry.
    pub retention: DocRetention,
    /// Batching of the event sink (the committer's side).
    pub events_policy: SinkPolicy,
    /// Batching of the derived sink.
    pub derived_policy: SinkPolicy,
}

impl Default for StoreSinkSettings {
    fn default() -> Self {
        Self {
            ingest: IngestConfig {
                queue_capacity: 10_000,
                linger_ms: 100,
                ..IngestConfig::default()
            },
            max_pending_events: 20_000,
            mapping: DerivedMappingConfig::default(),
            doc_shards: 256,
            retention: DocRetention::default(),
            events_policy: SinkPolicy {
                max_batch: 1_000,
                max_delay_ms: 200,
                ..SinkPolicy::default()
            },
            derived_policy: SinkPolicy {
                max_batch: 256,
                max_delay_ms: 200,
                ..SinkPolicy::default()
            },
        }
    }
}

impl StoreSinkSettings {
    /// Checks the values.
    pub fn validate(&self) -> Result<(), String> {
        self.mapping.validate()?;
        self.retention.validate()?;
        if self.doc_shards == 0 || self.doc_shards > MAX_SHARDS {
            return Err(format!("doc_shards: 1 to {MAX_SHARDS}"));
        }
        if self.max_pending_events == 0 || self.ingest.queue_capacity == 0 {
            return Err("max_pending_events and ingest.queue_capacity must be positive".into());
        }
        Ok(())
    }
}

/// The rsh-store backends the sinks (and the malware stage) use.
#[derive(Clone)]
pub struct StoreBackends {
    /// Event store.
    pub events: Arc<dyn rsh_store::events::EventStore>,
    /// State store.
    pub state: Arc<dyn StateStore>,
    /// Keyed documents (generic form, checkpoints, side state).
    pub docs: Arc<dyn CasActorStateStore>,
    /// Captured objects (artifacts bucket).
    pub objects: Arc<dyn rsh_core::ports::ObjectStore>,
    /// In-memory doubles (refused in production unless allowed).
    pub in_memory: bool,
    /// The clock the backends were opened with.
    pub env: Arc<dyn Env>,
    probes: Vec<Probe>,
}

impl std::fmt::Debug for StoreBackends {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StoreBackends")
            .field("in_memory", &self.in_memory)
            .finish_non_exhaustive()
    }
}

impl StoreBackends {
    /// rsh-store's in-memory doubles (development, tests).
    pub fn memory(env: Arc<dyn Env>) -> Self {
        Self {
            events: Arc::new(rsh_store::events::MemoryEventStore::new(
                env.clone(),
                QueryLimits::default(),
                2_000_000,
            )),
            state: Arc::new(MemoryStateStore::new(env.clone())),
            docs: Arc::new(MemoryCasActorStateStore::new(env.clone())),
            objects: Arc::new(rsh_store::objects::MemoryObjects::new(env.clone())),
            in_memory: true,
            env,
            probes: Vec::new(),
        }
    }

    /// ClickHouse, PostgreSQL and S3 (artifacts bucket) per `cfg`. Connections are lazy:
    /// nothing is contacted (and nothing written) until the first operation.
    pub fn connect(
        cfg: &rsh_store::StoreConfig,
        env: Arc<dyn Env>,
    ) -> Result<Self, rsh_store::StoreError> {
        let events = Arc::new(rsh_store::events::ClickHouseEventStore::new(
            cfg.clickhouse.clone(),
            cfg.retention.clone(),
            env.clone(),
        )?);
        let pg = Arc::new(rsh_store::state::PgStateStore::connect(
            &cfg.postgres,
            env.clone(),
        )?);
        let docs = Arc::new(rsh_store::actor_state::PgActorStateStore::from_state_store(
            &pg,
        ));
        let objects = Arc::new(rsh_store::objects::S3ObjectStore::new(
            &cfg.s3,
            rsh_store::objects::ObjectKind::Artifact,
            env.clone(),
        )?);
        // Samples the farm recorded live in the captures bucket (see [`promote`]).
        let captures = Arc::new(rsh_store::objects::S3ObjectStore::new(
            &cfg.s3,
            rsh_store::objects::ObjectKind::Capture,
            env.clone(),
        )?);
        let samples: Arc<dyn rsh_core::ports::ObjectStore> = Arc::new(
            promote::PromotingObjectStore::new(objects.clone(), captures),
        );
        let probes: Vec<Probe> = vec![
            {
                let e = events.clone();
                Arc::new(move || {
                    let e = e.clone();
                    Box::pin(async move { rsh_store::events::EventStore::health(e.as_ref()).await })
                        as rsh_base::BoxFuture<'static, rsh_store::health::HealthReport>
                })
            },
            {
                let p = pg.clone();
                Arc::new(move || {
                    let p = p.clone();
                    Box::pin(async move { StateStore::health(p.as_ref()).await })
                        as rsh_base::BoxFuture<'static, rsh_store::health::HealthReport>
                })
            },
            {
                let o = objects.clone();
                Arc::new(move || {
                    let o = o.clone();
                    Box::pin(
                        async move { rsh_store::objects::ObjectStoreExt::health(o.as_ref()).await },
                    )
                        as rsh_base::BoxFuture<'static, rsh_store::health::HealthReport>
                })
            },
        ];
        Ok(Self {
            events,
            state: pg,
            docs,
            objects: samples,
            in_memory: false,
            env,
            probes,
        })
    }

    /// Read-only health checks of every backend (reachability and schema version). Writes
    /// nothing. Empty for the in-memory doubles.
    pub async fn health(&self) -> Vec<rsh_store::health::HealthReport> {
        let mut out = Vec::new();
        for p in &self.probes {
            out.push(p().await);
        }
        out
    }
}

/// A health check.
type Probe =
    Arc<dyn Fn() -> rsh_base::BoxFuture<'static, rsh_store::health::HealthReport> + Send + Sync>;

/// The rsh-store sinks, built over [`StoreBackends`].
#[derive(Clone)]
pub struct StoreSinks {
    /// Event sink.
    pub events: Arc<StoreEventSink>,
    /// Derived-record sink.
    pub derived: Arc<StoreDerivedSink>,
    /// Reader of what the derived sink wrote.
    pub reader: DerivedReader,
    /// The document store.
    pub docs: DocStore,
}

impl std::fmt::Debug for StoreSinks {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StoreSinks").finish_non_exhaustive()
    }
}

impl StoreSinks {
    /// Builds the sinks (starts the ingester on the current tokio runtime).
    pub fn build(
        backends: &StoreBackends,
        env: Arc<dyn Env>,
        settings: &StoreSinkSettings,
    ) -> Result<Self, String> {
        settings.validate()?;
        let docs = DocStore::new(
            backends.docs.clone(),
            settings.doc_shards,
            settings.retention.clone(),
        );
        let ingester = Ingester::spawn(backends.events.clone(), env, settings.ingest, None);
        let events = Arc::new(
            StoreEventSink::new(
                ingester,
                docs.clone(),
                settings.max_pending_events,
                settings.events_policy,
            )
            .registering_in(backends.state.clone())
            .checking_replays_in(backends.events.clone()),
        );
        let derived = Arc::new(StoreDerivedSink::new(
            docs.clone(),
            backends.state.clone(),
            settings.mapping.clone(),
            settings.derived_policy,
        ));
        Ok(Self {
            events,
            derived,
            reader: DerivedReader::new(docs.clone(), backends.state.clone()),
            docs,
        })
    }

    /// As the pipeline's [`crate::sinks::Sinks`] (no publisher).
    pub fn sinks(&self) -> crate::sinks::Sinks {
        crate::sinks::Sinks {
            events: Some(self.events.clone()),
            derived: Some(self.derived.clone()),
            publisher: None,
        }
    }
}
