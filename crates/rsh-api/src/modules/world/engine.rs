//! The world builder's ports over `rsh-world`: [`WorldEngine`] is both the builder's checker
//! ([`WorldChecker`]: the world generated from the definition, checked by `rsh_world::check`
//! with the operator's deny lists) and the content queue ([`ContentQueue`]: generation, optional
//! refresh, freeze and check run on a blocking thread, one job at a time; jobs and the latest
//! output are kept in repositories, so they survive a restart on the state store).
//!
//! Generation is deterministic (seed and specification), so the checker regenerates rather
//! than storing the world; a generated job does keep the frozen world (its canonical bytes,
//! under their SHA-256, `frozen_sha256`) for the farm nodes. Product facts come from the operator's catalogue
//! (`[world] catalog_file`), never from this crate (rule R1); names, words and calendars come
//! from `rsh-world`'s built-in packs. Every collection is bounded by the specification's
//! limits (`rsh_world::spec::Limits` defaults).
//!
//! Between generation and freeze a job fills the world's honeytoken slots with the honeytoken
//! service of the request that queued it ([`super::tokens`]); frozen content that would still
//! show a slot marker or a synthetic password hash fails the job.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;

use bytes::Bytes;
use rsh_base::{BoxFuture, Env};
use rsh_core::fleet::catalogue::MAX_WORLD_BYTES;
use rsh_core::ports::ObjectStore;
use rsh_core::{Sha256Digest, Timestamp};
use rsh_world::spec::{ContentSpec, ProductSpec};
use rsh_world::{Catalog, CheckOptions, Packs, World, WorldSpec};
use serde_json::Value;
use tokio::sync::Semaphore;

use super::model::{
    ContentJob, ContentJobState, GeneratedWorld, WorldDefinition, WorldFinding, WorldSeverity,
};
use super::ports::{ContentQueue, DenyLists, WorldChecker, WorldPolicy};
use super::tokens::{self, Planting};
use crate::app::Ctx;
use crate::error::ApiError;
use crate::modules::fleet::model::PendingPublication;
use crate::modules::fleet::state;
use crate::modules::shared::Stored;
use crate::store::{Repository, StoreError};

/// Largest catalogue file read, bytes.
const MAX_CATALOG_FILE: u64 = 8 << 20;
/// Most findings kept per check.
const MAX_FINDINGS: usize = 10_000;
/// Most jobs scanned to list a world's jobs.
const MAX_JOB_SCAN: usize = 100_000;
/// Most jobs waiting for the builder.
const MAX_WAITING: usize = 64;

/// What [`WorldEngine`] reads and writes.
pub struct WorldStores {
    /// World definitions (the world module's resource repository).
    pub definitions: Arc<dyn Repository<Stored<WorldDefinition>>>,
    /// Content jobs.
    pub jobs: Arc<dyn Repository<ContentJob>>,
    /// Latest output per world.
    pub generated: Arc<dyn Repository<GeneratedWorld>>,
    /// Holds the frozen worlds by content hash (the profiles bucket), where the node
    /// catalogue reads them.
    pub content: Arc<dyn ObjectStore>,
    /// Flagged when a world was generated, so that the nodes get it with the next publication.
    pub pending: Arc<dyn Repository<PendingPublication>>,
}

struct Inner {
    packs: Packs,
    catalog: Catalog,
    deny: rsh_world::DenyLists,
    stores: WorldStores,
    env: Arc<dyn Env>,
    builder: Semaphore,
    waiting: std::sync::atomic::AtomicUsize,
}

/// [`WorldChecker`] and [`ContentQueue`] over `rsh-world`.
#[derive(Clone)]
pub struct WorldEngine {
    inner: Arc<Inner>,
}

fn port(e: StoreError) -> ApiError {
    e.into()
}

fn named<T: serde::de::DeserializeOwned>(s: &str) -> Result<T, String> {
    serde_json::from_value(Value::String(s.to_owned())).map_err(|_| format!("`{s}` is not valid"))
}

/// The builder's specification of a definition.
pub fn spec_of(def: &WorldDefinition) -> Result<WorldSpec, String> {
    let mut spec = WorldSpec::new(
        &def.slug,
        &def.sector,
        &def.country,
        def.people,
        def.reference_time,
    );
    spec.language = def.language.clone();
    spec.sites = Some(def.sites);
    spec.organisation_name = Some(def.organisation_name.clone());
    spec.domains = def.domains.clone();
    spec.external_domains = def.external_domains.clone();
    spec.public_ranges = def
        .public_ranges
        .iter()
        .map(|r| named(r))
        .collect::<Result<_, _>>()?;
    spec.private_supernet = def.private_supernet.as_deref().map(named).transpose()?;
    spec.products = def
        .products
        .iter()
        .map(|p| {
            Ok(ProductSpec {
                product: p.product.clone(),
                role: named(&p.role)?,
                count: u16::try_from(p.count).map_err(|_| "a product count above 65535")?,
                exposed: p.exposed,
                site: p
                    .site
                    .map(u16::try_from)
                    .transpose()
                    .map_err(|_| "a site index above 65535")?,
            })
        })
        .collect::<Result<_, String>>()?;
    let d = ContentSpec::default();
    if let Some(c) = &def.content {
        spec.content = ContentSpec {
            mailboxes: c.mailboxes.unwrap_or(d.mailboxes),
            threads_per_mailbox: c.threads_per_mailbox.unwrap_or(d.threads_per_mailbox),
            files_per_share: c.files_per_share.unwrap_or(d.files_per_share),
            home_directories: c.home_directories.unwrap_or(d.home_directories),
            cms_posts: c.cms_posts.unwrap_or(d.cms_posts),
            log_tail_days: c.log_tail_days.unwrap_or(d.log_tail_days),
            ..d
        };
    }
    Ok(spec)
}

fn finding(f: &rsh_world::Finding) -> WorldFinding {
    let rule = match serde_json::to_value(f.rule) {
        Ok(Value::String(s)) => s,
        _ => format!("{:?}", f.rule),
    };
    WorldFinding {
        rule,
        severity: match f.severity {
            rsh_world::Severity::Error => WorldSeverity::Error,
            rsh_world::Severity::Warning => WorldSeverity::Warning,
            rsh_world::Severity::Info => WorldSeverity::Info,
        },
        path: crate::error::clip(&f.path, 500),
        message: crate::error::clip(&f.message, 1000),
    }
}

fn counts(w: &World) -> BTreeMap<String, u64> {
    let n = |v: usize| u64::try_from(v).unwrap_or(u64::MAX);
    [
        ("sites", n(w.sites.len())),
        ("partners", n(w.partners.len())),
        ("departments", n(w.departments.len())),
        ("people", n(w.people.len())),
        ("groups", n(w.groups.len())),
        ("service_accounts", n(w.service_accounts.len())),
        ("hosts", n(w.hosts.len())),
        ("certificates", n(w.certificates.len())),
        ("flows", n(w.flows.len())),
    ]
    .into_iter()
    .map(|(k, v)| (k.to_owned(), v))
    .collect()
}

impl Inner {
    fn options(&self) -> CheckOptions {
        let mut o = CheckOptions::from_packs(&self.packs);
        o.deny = self.deny.clone();
        o.max_findings = MAX_FINDINGS;
        o
    }

    /// Generates (and refreshes to `refresh_to`) the world of `def`.
    fn build(&self, def: &WorldDefinition, refresh_to: Option<Timestamp>) -> Result<World, String> {
        let spec = spec_of(def)?;
        let world = rsh_world::generate(def.seed, &spec, &self.packs, &self.catalog)
            .map_err(|e| e.to_string())?;
        match refresh_to {
            Some(to) => rsh_world::refresh(&world, to, &self.packs, &self.catalog)
                .map(|(w, _)| w)
                .map_err(|e| e.to_string()),
            None => Ok(world),
        }
    }

    /// Generates the world of `def`, fills its honeytoken slots, freezes and checks it, and
    /// stores the tokens: what a job keeps.
    async fn content(
        self: Arc<Self>,
        def: &WorldDefinition,
        refresh_to: Option<Timestamp>,
        request: Option<&Ctx>,
    ) -> Result<
        (
            BTreeMap<String, u64>,
            rsh_world::FrozenWorld,
            Vec<WorldFinding>,
        ),
        String,
    > {
        let me = self.clone();
        let spec = def.clone();
        let mut world = tokio::task::spawn_blocking(move || me.build(&spec, refresh_to))
            .await
            .unwrap_or_else(|_| Err("the builder stopped".into()))?;
        let mut planting = Planting::default();
        let mut options = self.options();
        options.require_tokens_filled = true;
        if let Some(ctx) = request {
            planting = tokens::mint(ctx, def, &mut world).await?;
            // Domains registered for deception are fictional here too (canary addresses).
            let policy = ctx.port::<WorldPolicy>().map_err(|e| e.to_string())?;
            options
                .example_suffixes
                .extend(policy.registered_fictional_domains.iter().cloned());
        } else if !world.tokens.slots.is_empty() {
            return Err(
                "the world has honeytoken slots and this job has no honeytoken service to fill \
                 them"
                    .into(),
            );
        }
        let out = tokio::task::spawn_blocking(move || {
            let frozen = rsh_world::freeze(&world).map_err(|e| e.to_string())?;
            tokens::check_frozen(&frozen.canonical)?;
            let findings: Vec<WorldFinding> = rsh_world::check(&world, &options)
                .iter()
                .map(finding)
                .collect();
            Ok::<_, String>((counts(&world), frozen, findings))
        })
        .await
        .unwrap_or_else(|_| Err("the builder stopped".into()))?;
        // Before the world is kept: it shows the token values, so it is withheld from download,
        // and what can be delivered is recognised when it is used.
        if let Some(ctx) = request {
            tokens::withhold(ctx, &out.1.canonical).await?;
            tokens::record(ctx, def, planting).await?;
        }
        Ok(out)
    }

    async fn run(self: Arc<Self>, mut job: ContentJob, request: Option<Ctx>) {
        let _permit = self.builder.acquire().await;
        self.waiting
            .fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
        let key = job.id.to_string();
        let Ok(Some(def)) = self.stores.definitions.get(&job.world.to_string()).await else {
            self.finish(&key, |j| {
                j.state = ContentJobState::Failed;
                j.error = Some("the world definition is gone".into());
            })
            .await;
            return;
        };
        if def.revision != job.world_revision {
            self.finish(&key, |j| {
                j.state = ContentJobState::Failed;
                j.error = Some(format!(
                    "the definition changed (revision {}) since the job was queued",
                    def.revision
                ));
            })
            .await;
            return;
        }
        self.finish(&key, |j| j.state = ContentJobState::Running)
            .await;
        let out = self
            .clone()
            .content(&def.value.spec, job.refresh_to, request.as_ref())
            .await;
        let now = Timestamp::now(self.env.as_ref());
        let out = match out {
            Ok((counts, frozen, findings)) => match Sha256Digest::parse(&frozen.hash) {
                Ok(digest) => self
                    .keep(&key, frozen.canonical)
                    .await
                    .map(|size| (counts, digest, size, findings)),
                Err(_) => Err("the frozen world has no digest".to_owned()),
            },
            Err(e) => Err(e),
        };
        match out {
            Ok((counts, frozen_sha256, frozen_bytes, findings)) => {
                let output = GeneratedWorld {
                    world: job.world,
                    world_revision: job.world_revision,
                    job: job.id,
                    frozen_sha256,
                    frozen_bytes,
                    generated_at: now,
                    counts,
                    findings,
                };
                let wkey = job.world.to_string();
                let stored = match self.stores.generated.get(&wkey).await {
                    Ok(Some(cur)) => self
                        .stores
                        .generated
                        .update(&wkey, cur.revision, output)
                        .await
                        .map(|_| ()),
                    Ok(None) => self
                        .stores
                        .generated
                        .insert(&wkey, output)
                        .await
                        .map(|_| ()),
                    Err(e) => Err(e),
                };
                match stored {
                    Ok(()) => {
                        // Before the job says it succeeded: whoever waits for it may count on
                        // the flag.
                        state::flag_pending(
                            &*self.stores.pending,
                            &job.queued_by,
                            "a world was generated",
                            now,
                            None,
                        )
                        .await;
                        job.frozen_sha256 = Some(frozen_sha256);
                        self.finish(&key, |j| {
                            j.state = ContentJobState::Succeeded;
                            j.finished_at = Some(now);
                            j.frozen_sha256 = Some(frozen_sha256);
                        })
                        .await;
                    }
                    Err(e) => {
                        tracing::error!(error = %e, job = %key, "generated world not stored");
                        self.finish(&key, |j| {
                            j.state = ContentJobState::Failed;
                            j.finished_at = Some(now);
                            j.error = Some("the generated world could not be stored".into());
                        })
                        .await;
                    }
                }
            }
            Err(e) => {
                self.finish(&key, |j| {
                    j.state = ContentJobState::Failed;
                    j.finished_at = Some(now);
                    j.error = Some(crate::error::clip(&e, 500));
                })
                .await;
            }
        }
    }

    /// Keeps the frozen world for the farm nodes. One too large to deliver is not kept (the
    /// job still succeeds: it was generated and checked); a store that fails fails the job.
    async fn keep(&self, job: &str, canonical: Vec<u8>) -> Result<Option<u64>, String> {
        let size = u64::try_from(canonical.len()).unwrap_or(u64::MAX);
        if size > MAX_WORLD_BYTES {
            tracing::warn!(job, bytes = size, "world too large for farm nodes");
            return Ok(None);
        }
        self.stores
            .content
            .put(Bytes::from(canonical))
            .await
            .map(|_| Some(size))
            .map_err(|e| {
                tracing::error!(error = %e, job, "generated world not kept");
                "the generated world could not be kept".to_owned()
            })
    }

    /// Applies `f` to the stored job `key` (one retry on a concurrent change).
    async fn finish(&self, key: &str, f: impl Fn(&mut ContentJob)) {
        for _ in 0..2 {
            let Ok(Some(cur)) = self.stores.jobs.get(key).await else {
                return;
            };
            let mut next = cur.value.clone();
            f(&mut next);
            match self.stores.jobs.update(key, cur.revision, next).await {
                Ok(_) => return,
                Err(StoreError::Conflict { .. }) => continue,
                Err(e) => {
                    tracing::error!(error = %e, job = key, "content job not updated");
                    return;
                }
            }
        }
    }
}

impl WorldEngine {
    /// An engine with `catalog` (product facts), `rsh-world`'s built-in packs and the
    /// operator's deny lists.
    pub fn new(
        catalog: Catalog,
        deny: &DenyLists,
        stores: WorldStores,
        env: Arc<dyn Env>,
    ) -> Result<Self, String> {
        let packs = Packs::builtin().map_err(|e| format!("rsh-world packs: {e}"))?;
        Ok(Self {
            inner: Arc::new(Inner {
                packs,
                catalog,
                deny: rsh_world::DenyLists {
                    organisations: deny.organisations.clone(),
                    people: deny.people.clone(),
                    domains: deny.domains.clone(),
                    words: deny.words.clone(),
                    ..rsh_world::DenyLists::default()
                },
                stores,
                env,
                builder: Semaphore::new(1),
                waiting: std::sync::atomic::AtomicUsize::new(0),
            }),
        })
    }

    /// Loads the catalogue from `path` (YAML, at most 8 MiB).
    pub fn catalog_from_file(path: &Path) -> Result<Catalog, String> {
        let meta = std::fs::metadata(path)
            .map_err(|e| format!("world catalogue {}: {e}", path.display()))?;
        if meta.len() > MAX_CATALOG_FILE {
            return Err(format!(
                "world catalogue {}: larger than {MAX_CATALOG_FILE} bytes",
                path.display()
            ));
        }
        let text = std::fs::read_to_string(path)
            .map_err(|e| format!("world catalogue {}: {e}", path.display()))?;
        Catalog::from_yaml_str(&text).map_err(|e| format!("world catalogue: {e}"))
    }
}

impl WorldChecker for WorldEngine {
    fn name(&self) -> String {
        "rsh-world".into()
    }

    fn check<'a>(
        &'a self,
        world: &'a WorldDefinition,
        revision: u64,
        generated: Option<&'a GeneratedWorld>,
    ) -> BoxFuture<'a, Result<Vec<WorldFinding>, ApiError>> {
        Box::pin(async move {
            let inner = self.inner.clone();
            let def = world.clone();
            let mut out = tokio::task::spawn_blocking(move || match inner.build(&def, None) {
                Ok(w) => rsh_world::check(&w, &inner.options())
                    .iter()
                    .map(finding)
                    .collect(),
                Err(e) => vec![WorldFinding {
                    rule: "generation_failed".into(),
                    severity: WorldSeverity::Error,
                    path: "definition".into(),
                    message: crate::error::clip(&e, 1000),
                }],
            })
            .await
            .map_err(|_| ApiError::unavailable().detail("the world checker stopped"))?;
            if let Some(g) = generated
                && g.world_revision != revision
            {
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

impl WorldEngine {
    fn queue<'a>(
        &'a self,
        job: ContentJob,
        request: Option<Ctx>,
    ) -> BoxFuture<'a, Result<ContentJob, ApiError>> {
        Box::pin(async move {
            use std::sync::atomic::Ordering;
            let inner = &self.inner;
            if inner.waiting.fetch_add(1, Ordering::SeqCst) >= MAX_WAITING {
                inner.waiting.fetch_sub(1, Ordering::SeqCst);
                return Err(ApiError::unavailable().detail("the content queue is full"));
            }
            let stored = match inner.stores.jobs.insert(&job.id.to_string(), job).await {
                Ok(v) => v.value,
                Err(e) => {
                    inner.waiting.fetch_sub(1, Ordering::SeqCst);
                    return Err(port(e));
                }
            };
            tokio::spawn(inner.clone().run(stored.clone(), request));
            Ok(stored)
        })
    }
}

impl ContentQueue for WorldEngine {
    fn enqueue<'a>(&'a self, job: ContentJob) -> BoxFuture<'a, Result<ContentJob, ApiError>> {
        self.queue(job, None)
    }

    fn enqueue_for<'a>(
        &'a self,
        ctx: Ctx,
        job: ContentJob,
    ) -> BoxFuture<'a, Result<ContentJob, ApiError>> {
        self.queue(job, Some(ctx))
    }

    fn jobs<'a>(
        &'a self,
        world: &'a str,
        limit: usize,
    ) -> BoxFuture<'a, Result<Vec<ContentJob>, ApiError>> {
        Box::pin(async move {
            let mut jobs: Vec<ContentJob> = self
                .inner
                .stores
                .jobs
                .scan(MAX_JOB_SCAN)
                .await
                .map_err(port)?
                .into_iter()
                .map(|(_, v)| v.value)
                .filter(|j| j.world.to_string() == world)
                .collect();
            jobs.sort_by(|a, b| b.queued_at.cmp(&a.queued_at).then(b.id.cmp(&a.id)));
            jobs.truncate(limit);
            Ok(jobs)
        })
    }

    fn generated<'a>(
        &'a self,
        world: &'a str,
    ) -> BoxFuture<'a, Result<Option<GeneratedWorld>, ApiError>> {
        Box::pin(async move {
            Ok(self
                .inner
                .stores
                .generated
                .get(world)
                .await
                .map_err(port)?
                .map(|v| v.value))
        })
    }
}
