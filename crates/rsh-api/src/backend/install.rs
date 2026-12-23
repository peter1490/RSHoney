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
use rsh_store::state::misses::MISS_TALLY_COLLECTION;

use super::actors::StoreClusterPort;
use super::alerts::AlertRepository;
use super::artifact_names::EventArtifactNames;
use super::artifacts::StoreArtifactCatalog;
use super::audit::StateAuditLog;
use super::credentials::EventCredentialStore;
use super::credintel::{FindingsDirectoryIndex, StoreHoneyCredentials, StorePatternStore};
use super::exploits::StoreExploitStats;
use super::feeds::StorePipelineFeeds;
use super::fleet_telemetry::StoreFleetTelemetry;
use super::novelty::StoreNoveltyQueue;
use super::objects::{
    BUILT_OBJECTS, BucketObjects, Buckets, BuiltObject, MAX_BUILT_OBJECTS, ObjectIndex,
};
use super::overview::{StoreActivity, StoreSignals};
use super::sessions::EventSessionStore;
use super::summaries::SummarySessionStore;
use super::trips::StoreTripStore;
use super::{BackendLimits, StateShared};
use crate::app::{ApiBuilder, RepoBackend};
use crate::audit::AuditLog;
use crate::modules::actors::store::ClusterPort;
use crate::modules::admin::pipeline::PipelineMaintenance;
use crate::modules::artifacts::model::ArtifactCatalog;
use crate::modules::cases::ports::ArtifactNames;
use crate::modules::credentials::CredentialStore;
use crate::modules::credentials::directory::DirectoryIndex;
use crate::modules::credentials::honey::HoneyCredentialStore;
use crate::modules::credentials::patterns::PatternStore;
use crate::modules::detection::alerts::Alert;
use crate::modules::detection::drafts::DraftRecord;
use crate::modules::detection::live::LiveAlertConfig;
use crate::modules::exploits::novelty::NoveltyQueue;
use crate::modules::exploits::stats::ExploitStats;
use crate::modules::fleet::delivery::BundleObjects;
use crate::modules::fleet::health::FleetTelemetry;
use crate::modules::honeytokens::model::TripStore;
use crate::modules::live::pins::{MAX_PINS_SCANNED, Pin};
use crate::modules::overview::ports::{ActivityStats, PlatformSignals};
use crate::modules::profiles::counted::CountedMisses;
use crate::modules::profiles::lab::model::{LabQueueJob, LabSessionRecord, LabWorkerKey};
use crate::modules::profiles::lab::queue::{LabDoneJob, LabSlot};
use crate::modules::profiles::model::{DiffReport, Miss, Scorecard};
use crate::modules::profiles::ports::FidelityLab;
use crate::modules::sessions::actions::LabReplayQueue;
use crate::modules::sessions::evidence::LabEvidence;
use crate::modules::sessions::marks::BuiltStore;
use crate::modules::sessions::model::SessionStore;
use crate::modules::shared::Resource as _;
use crate::modules::sharing::ports::PipelineFeeds;
use crate::modules::system::{Check, ReadinessProbe};
use crate::modules::world::model::GeneratedWorld;
use crate::outbound::feed::ChangeFeed;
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
    actor_state: Option<Arc<dyn rsh_core::ports::ActorStateStore>>,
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
            actor_state: None,
        }
    }

    /// The keyed documents shared with the workers (revisions required): actor merge, split
    /// and pins are queued there for the clustering engine (namespace `cluster_ops`).
    pub fn with_actor_state(mut self, docs: Arc<dyn rsh_core::ports::ActorStateStore>) -> Self {
        if docs.supports_revisions() {
            self.actor_state = Some(docs);
        } else {
            tracing::warn!(
                "actor-state store without revisions: actor merge, split and pins stay refused"
            );
        }
        self
    }

    /// The keyed documents shared with the workers, when the stores have them.
    pub fn actor_state(&self) -> Option<Arc<dyn rsh_core::ports::ActorStateStore>> {
        self.actor_state.clone()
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
        Arc::new(
            SummarySessionStore::new(self.shared.state.clone(), self.sessions()).with_rollups(
                self.events.clone(),
                self.env.clone(),
                self.limits.default_session_window,
            ),
        )
    }

    /// Alerts on the pipeline's `alerts` and `alert_details` rows.
    pub fn alerts(&self) -> Arc<AlertRepository> {
        Arc::new(AlertRepository::new(self.shared.clone()))
    }

    /// Actors and campaigns on the cluster stage's rows.
    pub fn actors(&self) -> Arc<StoreClusterPort> {
        let port =
            StoreClusterPort::new(self.shared.state.clone(), self.limits.max_collection_scan)
                .with_analyst_log(super::actors::AnalystLog {
                    overlays: Arc::new(super::docs::DocRepository::new(
                        self.shared.clone(),
                        "actor_overlay",
                        super::actors::MAX_OPERATIONS,
                    )),
                    operations: Arc::new(super::docs::DocRepository::new(
                        self.shared.clone(),
                        "actor_operation",
                        super::actors::MAX_OPERATIONS,
                    )),
                    env: self.env.clone(),
                });
        Arc::new(match &self.actor_state {
            Some(docs) => port.with_queue(super::actors::ClusterQueue {
                docs: docs.clone(),
                namespace: super::actors::CLUSTER_OPS_NAMESPACE.to_owned(),
                env: self.env.clone(),
            }),
            None => port,
        })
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

    /// The novelty queue on the novelty stage's findings, its examples' events and, with the
    /// workers' document store, the verdict feed of the engine.
    pub fn novelty(&self) -> StoreNoveltyQueue {
        let queue = StoreNoveltyQueue::new(self.shared.clone(), super::novelty::MAX_SCAN)
            .with_events(self.events.clone());
        match &self.actor_state {
            Some(docs) => queue.with_verdict_feed(super::novelty::VerdictFeed {
                docs: docs.clone(),
                namespace: super::novelty::NOVELTY_VERDICTS_NAMESPACE.to_owned(),
            }),
            None => queue,
        }
    }

    /// Artifacts on the objects rows and the malware stage's analyses.
    pub fn artifacts(&self) -> Arc<StoreArtifactCatalog> {
        let bucket: Arc<dyn ObjectStore> = self.buckets.artifacts.clone();
        Arc::new(
            StoreArtifactCatalog::new(
                self.shared.state.clone(),
                bucket,
                self.limits.max_collection_scan,
            )
            .with_events(self.events.clone()),
        )
    }

    /// Honeytoken trips on the trip rows.
    pub fn trips(&self) -> Arc<StoreTripStore> {
        Arc::new(StoreTripStore::new(
            self.shared.state.clone(),
            self.limits.max_collection_scan,
        ))
    }

    /// Retention over these stores: the port that applies the console's settings and the
    /// runner of the expiry jobs (see [`super::retention`]). `baseline` is the store
    /// configuration's policy, in force until settings are stored.
    pub fn retention(
        &self,
        baseline: rsh_store::RetentionPolicy,
        every: std::time::Duration,
        rebuild_days: u32,
    ) -> Arc<super::retention::StoreRetention> {
        let retention = super::retention::StoreRetention::new(
            self.events.clone(),
            self.shared.state.clone(),
            self.buckets.clone(),
            baseline,
            Arc::new(super::docs::DocRepository::new(
                self.shared.clone(),
                super::retention::PASSES,
                4,
            )),
            Arc::new(
                super::docs::DocRepository::new(self.shared.clone(), "case", 100_000)
                    .with_projection(Arc::new(super::projected::CaseProjection)),
            ),
            Arc::new(super::docs::DocRepository::new(
                self.shared.clone(),
                super::lease::LEASES,
                64,
            )),
            self.env.clone(),
            every,
            rebuild_days,
        );
        Arc::new(
            retention.with_recordings(super::retention::RecordingSources {
                record: self.documents(super::retention::RECORDINGS, 4),
                pins: self.documents(Pin::KIND, MAX_PINS_SCANNED),
                built: self.built_objects(),
                disclosures: self.documents("disclosure_archive", self.limits.max_collection_scan),
            }),
        )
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
        // The rule drafts, read by the detection module and by the vulnerability pages.
        let drafts: Arc<dyn Repository<DraftRecord>> = Arc::new(super::docs::DocRepository::new(
            self.shared.clone(),
            "draft_record",
            self.limits.max_collection_scan,
        ));
        let credentials: Arc<dyn CredentialStore> = self.credentials();
        let artifacts: Arc<dyn ArtifactCatalog> = self.artifacts();
        let trip_rows = self.trips();
        let trips: Arc<dyn TripStore> = trip_rows.clone();
        let scan = self.limits.max_collection_scan;
        let patterns: Arc<dyn PatternStore> =
            Arc::new(StorePatternStore::new(self.shared.state.clone(), scan));
        let directory: Arc<dyn DirectoryIndex> =
            Arc::new(FindingsDirectoryIndex::new(self.shared.state.clone(), scan));
        let honey: Arc<dyn HoneyCredentialStore> = Arc::new(StoreHoneyCredentials::new(
            self.shared.clone(),
            trip_rows,
            scan,
        ));
        let objects: Arc<dyn ObjectStore> = Arc::new(BucketObjects::new(self.buckets.clone()));
        // The sessions module layers its session catalogue under this index.
        let index = Arc::new(
            ObjectIndex::new(self.shared.state.clone(), self.buckets.clone())
                .with_built(self.built_objects()),
        );
        // The fidelity lab's records, shared by its routes and by the ports other modules use.
        let lab_jobs: Arc<dyn Repository<LabQueueJob>> = self.documents("lab_job", 10_000);
        let lab_workers: Arc<dyn Repository<LabWorkerKey>> =
            self.documents("lab_worker", crate::modules::profiles::lab::MAX_WORKERS);
        let lab_done: Arc<dyn Repository<LabDoneJob>> = self.documents("lab_done", 10_000);
        let lab_slots: Arc<dyn Repository<LabSlot>> = self.documents("lab_slot", 100);
        let lab_sessions: Arc<dyn Repository<LabSessionRecord>> =
            self.documents("lab_session", 100_000);
        let lab_scores: Arc<dyn Repository<Scorecard>> = self.documents("lab_score", 10_000);
        let lab_diffs: Arc<dyn Repository<DiffReport>> = self.documents("lab_diff", 10_000);
        // The workers write each miss as a record and its counters.
        let misses: Arc<dyn Repository<Miss>> = Arc::new(CountedMisses::new(
            self.documents("miss", 100_000),
            self.documents(MISS_TALLY_COLLECTION, 100_000),
        ));
        let lab = Arc::new(super::lab::StoreLab {
            jobs: lab_jobs.clone(),
            done: lab_done.clone(),
            slots: lab_slots.clone(),
            workers: lab_workers.clone(),
            misses: misses.clone(),
            sessions: lab_sessions.clone(),
            scores: lab_scores.clone(),
            diffs: lab_diffs.clone(),
            objects: objects.clone(),
            env: self.env.clone(),
        });
        // Only with the documents the engines report to can the console's rules, routes,
        // windows and suppressions be said to run.
        let builder = match &self.actor_state {
            Some(docs) => builder.with_port::<dyn LiveAlertConfig>(Arc::new(
                super::alert_config::ReportedAlertConfig::new(docs.clone()),
            )),
            None => builder,
        };
        builder
            .with_port::<dyn Repository<LabQueueJob>>(lab_jobs)
            .with_port::<dyn Repository<LabDoneJob>>(lab_done)
            .with_port::<dyn Repository<LabSlot>>(lab_slots)
            .with_port::<dyn Repository<LabWorkerKey>>(lab_workers)
            .with_port::<dyn Repository<LabSessionRecord>>(lab_sessions)
            .with_port::<dyn Repository<Scorecard>>(lab_scores)
            .with_port::<dyn Repository<DiffReport>>(lab_diffs)
            .with_port::<dyn Repository<Miss>>(misses)
            .with_port::<dyn FidelityLab>(lab.clone())
            .with_port::<dyn LabReplayQueue>(lab.clone())
            .with_port::<dyn LabEvidence>(lab)
            .with_port::<dyn ChangeFeed>(Arc::new(super::changes::StoreChangeFeed::new(
                self.shared.clone(),
            )))
            .with_repositories(RepoBackend::State(self.shared.clone()))
            .with_port::<dyn AuditLog>(self.audit.clone())
            .with_port::<dyn SessionStore>(sessions)
            .with_port::<dyn Repository<Alert>>(alerts)
            .with_port::<dyn ClusterPort>(actors)
            .with_port::<dyn CredentialStore>(credentials)
            .with_port::<dyn ArtifactCatalog>(artifacts)
            .with_port::<dyn ArtifactNames>(Arc::new(EventArtifactNames::new(self.events.clone())))
            .with_port::<dyn TripStore>(trips)
            .with_port::<dyn PatternStore>(patterns)
            .with_port::<dyn DirectoryIndex>(directory)
            .with_port::<dyn HoneyCredentialStore>(honey)
            .with_port::<dyn PipelineFeeds>(Arc::new(StorePipelineFeeds::new(
                self.shared.state.clone(),
                super::feeds::MAX_SCAN,
            )))
            .with_port::<dyn Repository<DraftRecord>>(drafts.clone())
            .with_port::<dyn ExploitStats>(Arc::new(
                StoreExploitStats::new(self.shared.state.clone(), super::exploits::MAX_SCAN)
                    .with_drafts(drafts),
            ))
            .with_port::<dyn NoveltyQueue>(Arc::new(self.novelty()))
            .with_port::<dyn ActivityStats>(Arc::new(StoreActivity::new(self.shared.state.clone())))
            .with_port::<dyn PlatformSignals>(Arc::new(StoreSignals::new(
                self.shared.state.clone(),
            )))
            .with_port::<dyn FleetTelemetry>(Arc::new(StoreFleetTelemetry::new(
                self.events.clone(),
                Arc::new(super::docs::DocRepository::new(
                    self.shared.clone(),
                    "kill_node_report",
                    scan,
                )),
                self.env.clone(),
            )))
            .with_port::<dyn PipelineMaintenance>(Arc::new(
                super::maintenance::StorePipelineMaintenance::new(
                    self.events.clone(),
                    super::derived::DerivedRows::new(self.shared.state.clone()),
                ),
            ))
            .with_port::<dyn ObjectStore>(objects)
            .with_port::<BundleObjects>(Arc::new(BundleObjects(self.buckets.profiles.clone())))
            .with_port::<dyn Repository<GeneratedWorld>>(Arc::new(super::docs::DocRepository::new(
                self.shared.clone(),
                "generated_world",
                scan,
            )))
            .with_port::<ObjectIndex>(index)
            .with_port::<dyn ReadinessProbe>(Arc::new(Probe(self.clone())))
    }
}

impl StoreBackend {
    /// The repository of `collection` on the state store.
    fn documents<V>(&self, collection: &'static str, capacity: usize) -> Arc<dyn Repository<V>>
    where
        V: Clone + serde::Serialize + serde::de::DeserializeOwned + Send + Sync + 'static,
    {
        Arc::new(super::docs::DocRepository::new(
            self.shared.clone(),
            collection,
            capacity,
        ))
    }

    /// The registry of what the platform built, on the state store.
    fn built_objects(&self) -> Arc<dyn Repository<BuiltObject>> {
        self.documents(BUILT_OBJECTS, MAX_BUILT_OBJECTS)
    }

    /// Injects the library engines a deployment runs, over these stores: `rsh-malware`'s
    /// archive writer (AES-256 by default, its custody record inside) reading samples from the
    /// artifacts bucket, `rsh-publish`'s disclosure packager (tar archives in the captures
    /// bucket, indexed by reference on the state store), the evidence packager of cases (the
    /// same bucket, registered as packages) and the report renderer writing its
    /// output to the captures bucket (served by `downloadObject`); back-tests are queued for a
    /// [`BacktestScheduler`](crate::modules::detection::backtest::BacktestScheduler) over the
    /// events store. Call it after
    /// [`StoreBackend::install`]; the test suites keep the development ports instead (ZipCrypto
    /// archives, an in-memory vault, in-memory packages and reports).
    pub fn install_engines(&self, builder: ApiBuilder) -> ApiBuilder {
        use crate::modules::artifacts::MAX_ARCHIVE_BYTES;
        use crate::modules::artifacts::malware::{BucketSampleVault, MalwareArchiveBuilder};
        use crate::modules::artifacts::model::{ArchiveBuilder, SampleVault};
        use crate::modules::cases::archive::StoreEvidencePackager;
        use crate::modules::cases::ports::EvidencePackager;
        use crate::modules::detection::backtest::{
            BacktestSource, EventStoreSource, QueuedRuleTester,
        };
        use crate::modules::detection::jobs::{MemoryRuleTester, RuleTester};
        use crate::modules::reports::render::{ReportRenderer, StoredReportRenderer};
        use crate::modules::sharing::ports::DisclosurePackager;
        use crate::modules::sharing::publish::PublishDisclosurePackager;
        let bucket: Arc<dyn ObjectStore> = self.buckets.artifacts.clone();
        // Packages the API builds go to the captures bucket, without the expiry tag, and are
        // registered as built: what is not identified there is not served.
        let captures: Arc<dyn ObjectStore> = self.buckets.captures.clone();
        let built: Arc<dyn ObjectStore> = Arc::new(BuiltStore::new(
            captures.clone(),
            self.built_objects(),
            self.env.clone(),
        ));
        let index = Arc::new(super::docs::DocRepository::new(
            self.shared.clone(),
            "disclosure_archive",
            self.limits.max_collection_scan,
        ));
        builder
            .with_port::<dyn RuleTester>(Arc::new(QueuedRuleTester::new(MemoryRuleTester::new(
                self.summaries(),
            ))))
            .with_port::<dyn BacktestSource>(Arc::new(EventStoreSource::new(self.events.clone())))
            .with_port::<dyn SampleVault>(Arc::new(BucketSampleVault::new(
                bucket,
                MAX_ARCHIVE_BYTES,
            )))
            .with_port::<dyn ArchiveBuilder>(Arc::new(MalwareArchiveBuilder::new(
                self.env.clone(),
                MAX_ARCHIVE_BYTES,
            )))
            .with_port::<dyn DisclosurePackager>(Arc::new(PublishDisclosurePackager::new(
                built.clone(),
                index,
            )))
            .with_port::<dyn EvidencePackager>(Arc::new(StoreEvidencePackager::new(
                // It registers its own exports.
                captures,
                Arc::new(super::docs::DocRepository::new(
                    self.shared.clone(),
                    "evidence_package",
                    self.limits.max_collection_scan,
                )),
                self.built_objects(),
            )))
            .with_port::<dyn ReportRenderer>(Arc::new(StoredReportRenderer::new(
                built,
                Arc::new(super::docs::DocRepository::new(
                    self.shared.clone(),
                    "report_job",
                    self.limits.max_collection_scan,
                )),
                Arc::new(super::docs::DocRepository::new(
                    self.shared.clone(),
                    crate::modules::reports::access::RESTRICTED,
                    self.limits.max_collection_scan,
                )),
                self.env.clone(),
            )))
    }

    /// Injects `rsh-world` as the world builder's checker and content queue, generating with
    /// `catalog` and checking against `policy`'s deny lists; the definitions, jobs and outputs
    /// are documents on the state store. The world policy port is set to `policy` too.
    pub fn install_world_engine(
        &self,
        builder: ApiBuilder,
        catalog: rsh_world::Catalog,
        policy: crate::modules::world::ports::WorldPolicy,
    ) -> Result<ApiBuilder, String> {
        use crate::modules::shared::Resource as _;
        use crate::modules::world::engine::{WorldEngine, WorldStores};
        use crate::modules::world::model::WorldDefinition;
        use crate::modules::world::ports::{ContentQueue, WorldChecker, WorldPolicy};
        let cap = self.limits.max_collection_scan;
        let stores = WorldStores {
            definitions: Arc::new(super::docs::DocRepository::new(
                self.shared.clone(),
                WorldDefinition::KIND,
                cap,
            )),
            jobs: Arc::new(super::docs::DocRepository::new(
                self.shared.clone(),
                "content_job",
                cap,
            )),
            generated: Arc::new(super::docs::DocRepository::new(
                self.shared.clone(),
                "generated_world",
                cap,
            )),
            content: self.buckets.profiles.clone(),
            pending: Arc::new(super::docs::DocRepository::new(
                self.shared.clone(),
                crate::modules::fleet::state::PENDING_COLLECTION,
                4,
            )),
        };
        let engine = WorldEngine::new(catalog, &policy.deny, stores, self.env.clone())?;
        Ok(builder
            .with_port::<WorldPolicy>(Arc::new(policy))
            .with_port::<dyn WorldChecker>(Arc::new(engine.clone()))
            .with_port::<dyn ContentQueue>(Arc::new(engine)))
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
