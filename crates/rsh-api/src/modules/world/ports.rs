//! Ports of the world builder: the policy the rules read, the builder's checker, the content
//! job queue, and their in-memory implementations.

use std::collections::BTreeMap;

use parking_lot::Mutex;
use rsh_base::BoxFuture;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use super::model::{
    ContentJob, ContentJobState, GeneratedWorld, WorldDefinition, WorldFinding, WorldSeverity,
};
use crate::app::Ctx;
use crate::error::ApiError;
use crate::ids::ContentJobId;

/// Operator deny lists (`rsh_world` `DenyLists`): matched case- and accent-insensitively, on
/// whole words, over every name and free text of a world and of its personas.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DenyLists {
    /// Real organisations (the operator's company, customers, partners).
    #[serde(default)]
    pub organisations: Vec<String>,
    /// Real people (staff, public figures).
    #[serde(default)]
    pub people: Vec<String>,
    /// Real domains (a name under one of them is refused too).
    #[serde(default)]
    pub domains: Vec<String>,
    /// Other words.
    #[serde(default)]
    pub words: Vec<String>,
}

/// What a fictional world may contain. Deployments provide it from configuration
/// (`ApiBuilder::with_port::<WorldPolicy>`).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct WorldPolicy {
    /// Names reserved for documentation and testing: a world domain must be one of them or
    /// under one of them, unless registered below.
    pub reserved_suffixes: Vec<String>,
    /// Domains the organisation registered for deception.
    #[serde(default)]
    pub registered_fictional_domains: Vec<String>,
    /// Deny lists.
    #[serde(default)]
    pub deny: DenyLists,
}

impl Default for WorldPolicy {
    /// The names RFC 2606 and RFC 6761 reserve; no registered domain, empty deny lists.
    fn default() -> Self {
        Self {
            reserved_suffixes: [
                "example",
                "example.com",
                "example.net",
                "example.org",
                "test",
                "invalid",
                "localhost",
            ]
            .map(str::to_owned)
            .to_vec(),
            registered_fictional_domains: Vec::new(),
            deny: DenyLists::default(),
        }
    }
}

/// The builder's own checker (`rsh_world::check` over the frozen world). The API always runs
/// its own rules ([`super::check`]) in addition, so an adapter cannot relax them.
pub trait WorldChecker: Send + Sync + 'static {
    /// Adapter name (shown in check results).
    fn name(&self) -> String;
    /// Findings of the builder's checker on `generated` (the latest content of `world`).
    fn check<'a>(
        &'a self,
        world: &'a WorldDefinition,
        revision: u64,
        generated: Option<&'a GeneratedWorld>,
    ) -> BoxFuture<'a, Result<Vec<WorldFinding>, ApiError>>;
}

/// [`WorldChecker`] that reports the findings recorded with the generated content, and a
/// warning when that content was generated from an older definition.
#[derive(Default)]
pub struct RecordedChecker;

impl WorldChecker for RecordedChecker {
    fn name(&self) -> String {
        "recorded".into()
    }
    fn check<'a>(
        &'a self,
        _world: &'a WorldDefinition,
        revision: u64,
        generated: Option<&'a GeneratedWorld>,
    ) -> BoxFuture<'a, Result<Vec<WorldFinding>, ApiError>> {
        Box::pin(async move {
            let Some(g) = generated else {
                return Ok(Vec::new());
            };
            let mut out: Vec<WorldFinding> = g.findings.iter().take(10_000).cloned().collect();
            if g.world_revision != revision {
                out.push(WorldFinding {
                    rule: "generation_stale".into(),
                    severity: WorldSeverity::Warning,
                    path: "generated".into(),
                    message: format!(
                        "content was generated from revision {}; the definition is at {revision}",
                        g.world_revision
                    ),
                });
            }
            Ok(out)
        })
    }
}

/// Queue of content-generation jobs (the builder workers: generate, freeze, check).
pub trait ContentQueue: Send + Sync + 'static {
    /// Queues `job` (state `queued`) and returns it as stored.
    fn enqueue<'a>(&'a self, job: ContentJob) -> BoxFuture<'a, Result<ContentJob, ApiError>>;
    /// [`enqueue`](Self::enqueue) with the request that asks for the job. A builder that fills
    /// the world's honeytoken slots mints and records the tokens as this caller. The default
    /// ignores the request.
    fn enqueue_for<'a>(
        &'a self,
        ctx: Ctx,
        job: ContentJob,
    ) -> BoxFuture<'a, Result<ContentJob, ApiError>> {
        drop(ctx);
        self.enqueue(job)
    }
    /// Jobs of `world`, newest first.
    fn jobs<'a>(
        &'a self,
        world: &'a str,
        limit: usize,
    ) -> BoxFuture<'a, Result<Vec<ContentJob>, ApiError>>;
    /// The latest content generated for `world`.
    fn generated<'a>(
        &'a self,
        world: &'a str,
    ) -> BoxFuture<'a, Result<Option<GeneratedWorld>, ApiError>>;
}

/// In-memory [`ContentQueue`]: jobs stay `queued` until [`MemoryContentQueue::complete`] or
/// [`MemoryContentQueue::fail`] is called (by a test or a development worker).
pub struct MemoryContentQueue {
    jobs: Mutex<Vec<ContentJob>>,
    generated: Mutex<BTreeMap<String, GeneratedWorld>>,
    capacity: usize,
}

impl Default for MemoryContentQueue {
    fn default() -> Self {
        Self::new(10_000)
    }
}

impl MemoryContentQueue {
    /// A queue holding at most `capacity` jobs.
    pub fn new(capacity: usize) -> Self {
        Self {
            jobs: Mutex::new(Vec::new()),
            generated: Mutex::new(BTreeMap::new()),
            capacity,
        }
    }

    /// Every job, oldest first.
    pub fn all(&self) -> Vec<ContentJob> {
        self.jobs.lock().clone()
    }

    /// Marks `job` succeeded with the builder's output.
    pub fn complete(&self, job: ContentJobId, output: GeneratedWorld) -> bool {
        let mut jobs = self.jobs.lock();
        let Some(j) = jobs.iter_mut().find(|j| j.id == job) else {
            return false;
        };
        j.state = ContentJobState::Succeeded;
        j.finished_at = Some(output.generated_at);
        j.frozen_sha256 = Some(output.frozen_sha256);
        self.generated.lock().insert(j.world.to_string(), output);
        true
    }

    /// Marks `job` failed.
    pub fn fail(&self, job: ContentJobId, error: &str) -> bool {
        let mut jobs = self.jobs.lock();
        let Some(j) = jobs.iter_mut().find(|j| j.id == job) else {
            return false;
        };
        j.state = ContentJobState::Failed;
        j.error = Some(crate::error::clip(error, 500));
        true
    }
}

impl ContentQueue for MemoryContentQueue {
    fn enqueue<'a>(&'a self, job: ContentJob) -> BoxFuture<'a, Result<ContentJob, ApiError>> {
        Box::pin(async move {
            let mut jobs = self.jobs.lock();
            if jobs.len() >= self.capacity {
                return Err(ApiError::unavailable().detail("the content queue is full"));
            }
            jobs.push(job.clone());
            Ok(job)
        })
    }
    fn jobs<'a>(
        &'a self,
        world: &'a str,
        limit: usize,
    ) -> BoxFuture<'a, Result<Vec<ContentJob>, ApiError>> {
        Box::pin(async move {
            Ok(self
                .jobs
                .lock()
                .iter()
                .rev()
                .filter(|j| j.world.to_string() == world)
                .take(limit)
                .cloned()
                .collect())
        })
    }
    fn generated<'a>(
        &'a self,
        world: &'a str,
    ) -> BoxFuture<'a, Result<Option<GeneratedWorld>, ApiError>> {
        Box::pin(async move { Ok(self.generated.lock().get(world).cloned()) })
    }
}
