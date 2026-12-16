//! Assembling the adapters: [`StoreBackend`] holds the three stores and injects every port the
//! API needs into an [`ApiBuilder`].

use std::sync::Arc;

use rsh_base::{BoxFuture, Env};
use rsh_core::ports::ObjectStore;
use rsh_store::config::QueryLimits;
use rsh_store::events::{EventStore, MemoryEventStore};
use rsh_store::health::HealthReport;
use rsh_store::objects::MemoryObjects;
use rsh_store::state::StateStore;
use rsh_store::state::memory::MemoryStateStore;

use super::actors::StoreClusterPort;
use super::alerts::AlertRepository;
use super::artifacts::StoreArtifactCatalog;
use super::audit::StateAuditLog;
use super::credentials::EventCredentialStore;
use super::objects::{BucketObjects, Buckets, ObjectIndex};
use super::overview::{StoreActivity, StoreSignals};
use super::sessions::EventSessionStore;
use super::summaries::SummarySessionStore;
use super::trips::StoreTripStore;
use super::{BackendLimits, StateShared};
use crate::app::{ApiBuilder, RepoBackend};
use crate::audit::AuditLog;
use crate::modules::actors::store::ClusterPort;
use crate::modules::artifacts::model::ArtifactCatalog;
use crate::modules::credentials::CredentialStore;
use crate::modules::detection::alerts::Alert;
use crate::modules::honeytokens::model::TripStore;
use crate::modules::overview::ports::{ActivityStats, PlatformSignals};
use crate::modules::sessions::model::SessionStore;
use crate::modules::system::{Check, ReadinessProbe};
use crate::store::Repository;

/// Rows the in-memory events double keeps (development and tests).
const MEMORY_EVENT_ROWS: usize = 1_000_000;

/// The stores behind the API.
pub struct StoreBackend {
    shared: Arc<StateShared>,
    audit: Arc<StateAuditLog>,
    events: Arc<dyn EventStore>,
    query_limits: QueryLimits,
    buckets: Buckets,
    env: Arc<dyn Env>,
    limits: BackendLimits,
}

impl StoreBackend {
    /// A backend over connected stores. `query_limits` are the events store's own limits.
    pub fn new(
        state: Arc<dyn StateStore>,
        events: Arc<dyn EventStore>,
        query_limits: QueryLimits,
        buckets: Buckets,
        env: Arc<dyn Env>,
        limits: BackendLimits,
    ) -> Self {
        let shared = Arc::new(StateShared::new(state, env.clone(), limits));
        Self {
            audit: Arc::new(StateAuditLog::new(shared.clone())),
            shared,
            events,
            query_limits,
            buckets,
            env,
            limits,
        }
    }

    /// A backend on `rsh-store`'s in-memory doubles (tests and explicit development runs only).
    pub fn memory(env: Arc<dyn Env>) -> Self {
        let query_limits = QueryLimits::default();
        let bucket = || Arc::new(MemoryObjects::new(env.clone()));
        let buckets = Buckets {
            captures: bucket(),
            artifacts: bucket(),
            samples: bucket(),
            profiles: bucket(),
        };
        Self::new(
            Arc::new(MemoryStateStore::new(env.clone())),
            Arc::new(MemoryEventStore::new(
                env.clone(),
                query_limits,
                MEMORY_EVENT_ROWS,
            )),
            query_limits,
            buckets,
            env.clone(),
            BackendLimits::default(),
        )
    }

    /// The state store and its shared adapter state.
    pub fn shared(&self) -> &Arc<StateShared> {
        &self.shared
    }

    /// The API's audit log on the state store's chain.
    pub fn audit_log(&self) -> &Arc<StateAuditLog> {
        &self.audit
    }

    /// The events store.
    pub fn events(&self) -> &Arc<dyn EventStore> {
        &self.events
    }

    /// The buckets.
    pub fn buckets(&self) -> &Buckets {
        &self.buckets
    }

    /// The session store on the events store.
    pub fn sessions(&self) -> Arc<EventSessionStore> {
        Arc::new(EventSessionStore::new(
            self.events.clone(),
            self.env.clone(),
            self.limits,
            self.query_limits,
        ))
    }

    /// The session store on the pipeline's summaries, the events store behind it.
    pub fn summaries(&self) -> Arc<SummarySessionStore> {
        Arc::new(SummarySessionStore::new(
            self.shared.state.clone(),
            self.sessions(),
        ))
    }

    /// Alerts on the pipeline's `alerts` and `alert_details` rows.
    pub fn alerts(&self) -> Arc<AlertRepository> {
        Arc::new(AlertRepository::new(self.shared.clone()))
    }

    /// Actors and campaigns on the cluster stage's rows.
    pub fn actors(&self) -> Arc<StoreClusterPort> {
        Arc::new(StoreClusterPort::new(
            self.shared.state.clone(),
            self.limits.max_collection_scan,
        ))
    }

    /// Credential attempts on the events store.
    pub fn credentials(&self) -> Arc<EventCredentialStore> {
        Arc::new(EventCredentialStore::new(
            self.events.clone(),
            self.env.clone(),
            self.limits,
            self.query_limits,
        ))
    }

    /// Artifacts on the objects rows and the malware stage's analyses.
    pub fn artifacts(&self) -> Arc<StoreArtifactCatalog> {
        let bucket: Arc<dyn ObjectStore> = self.buckets.artifacts.clone();
        Arc::new(StoreArtifactCatalog::new(
            self.shared.state.clone(),
            bucket,
            self.limits.max_collection_scan,
        ))
    }

    /// Honeytoken trips on the trip rows.
    pub fn trips(&self) -> Arc<StoreTripStore> {
        Arc::new(StoreTripStore::new(
            self.shared.state.clone(),
            self.limits.max_collection_scan,
        ))
    }

    /// Health of every store.
    pub async fn health(&self) -> Vec<HealthReport> {
        let mut out = vec![self.shared.state.health().await, self.events.health().await];
        for b in [
            &self.buckets.captures,
            &self.buckets.artifacts,
            &self.buckets.samples,
            &self.buckets.profiles,
        ] {
            out.push(b.health().await);
        }
        out
    }

    /// Injects the repositories, the audit log, sessions, objects, the object index (under the
    /// sessions module's catalogue) and the readiness probe into `builder`. Ports injected before this call are replaced; ports
    /// injected after it win.
    pub fn install(self: &Arc<Self>, builder: ApiBuilder) -> ApiBuilder {
        let sessions: Arc<dyn SessionStore> = self.summaries();
        let alerts: Arc<dyn Repository<Alert>> = self.alerts();
        let actors: Arc<dyn ClusterPort> = self.actors();
        let credentials: Arc<dyn CredentialStore> = self.credentials();
        let artifacts: Arc<dyn ArtifactCatalog> = self.artifacts();
        let trips: Arc<dyn TripStore> = self.trips();
        let objects: Arc<dyn ObjectStore> = Arc::new(BucketObjects::new(self.buckets.clone()));
        // The sessions module layers its session catalogue under this index.
        let index = Arc::new(ObjectIndex::new(
            self.shared.state.clone(),
            self.buckets.clone(),
        ));
        builder
            .with_repositories(RepoBackend::State(self.shared.clone()))
            .with_port::<dyn AuditLog>(self.audit.clone())
            .with_port::<dyn SessionStore>(sessions)
            .with_port::<dyn Repository<Alert>>(alerts)
            .with_port::<dyn ClusterPort>(actors)
            .with_port::<dyn CredentialStore>(credentials)
            .with_port::<dyn ArtifactCatalog>(artifacts)
            .with_port::<dyn TripStore>(trips)
            .with_port::<dyn ActivityStats>(Arc::new(StoreActivity::new(self.shared.state.clone())))
            .with_port::<dyn PlatformSignals>(Arc::new(StoreSignals::new(
                self.shared.state.clone(),
            )))
            .with_port::<dyn ObjectStore>(objects)
            .with_port::<ObjectIndex>(index)
            .with_port::<dyn ReadinessProbe>(Arc::new(Probe(self.clone())))
    }
}

/// Readiness from the stores' `health()`.
struct Probe(Arc<StoreBackend>);

impl ReadinessProbe for Probe {
    fn checks(&self) -> BoxFuture<'_, Vec<Check>> {
        Box::pin(async move {
            let reports = self.0.health().await;
            let names = [
                "state_store",
                "events_store",
                "objects_captures",
                "objects_artifacts",
                "objects_samples",
                "objects_profiles",
            ];
            reports
                .iter()
                .zip(names)
                .map(|(r, name)| {
                    if !r.is_healthy() {
                        tracing::warn!(
                            backend = r.backend,
                            reachable = r.reachable,
                            schema_current = r.schema_current,
                            detail = r.detail.as_deref().unwrap_or(""),
                            "store not ready"
                        );
                    }
                    Check {
                        name: name.to_owned(),
                        ok: r.is_healthy(),
                    }
                })
                .collect()
        })
    }
}
