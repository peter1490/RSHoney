//! World builder (docs/05 §2.10): fictional organisations (the inputs of `rsh-world`), their
//! consistency check, content generation through a job queue, and an exportable fact sheet
//! per persona.
//!
//! Safety rule: a world never contains a real person or a real domain. The API's own rules
//! ([`check`]) run over the definition and over every persona that claims the world; the
//! builder's checker ([`ports::WorldChecker`]) adds its findings on generated content.
//! Error-level findings of the definition's own rules refuse `createWorld`, `replaceWorld`
//! and `generateWorldContent`; any error-level finding refuses deploying a persona of the
//! world ([`ensure_deployable`], called by the fleet module).
//!
//! The honeytoken slots of a generated world are filled before it is frozen ([`tokens`]).

pub mod check;
pub mod engine;
pub mod model;
pub mod ports;
pub mod tokens;

use std::collections::BTreeMap;
use std::sync::Arc;

use axum::Json;
use axum::response::{IntoResponse, Response};
use http::StatusCode;
use rsh_core::fleet::Decoy;
use rsh_core::persona::Persona;
use rsh_core::{Sha256Digest, Timestamp};
use serde_json::json;

use crate::app::{ApiJson, ApiPath, Ctx, Registrar, tagged};
use crate::audit::AuditEvent;
use crate::authz::{Access, Permission};
use crate::contract::{ModuleInfo, ModuleStatus, Op};
use crate::error::{ApiError, ErrorCode, FieldProblem, Location};
use crate::etag::{IfMatch, RecordMeta, etag};
use crate::ids::{ContentJobId, WorldId};
use crate::list::{ListSpec, NoParams};
use crate::modules::shared::{Resource, Stored, View, list_resources, load, repo_of};
use crate::store::{Repository, StoreError, Versioned};
use check::Rules;
use model::{
    ContentJob, ContentJobState, FactAccount, FactAddress, FactCertificate, FactContentRoot,
    FactDecoy, FactFinding, FactIdentity, FactOs, FactPatch, FactWorld, GenerateContent,
    PersonaFactSheet, PersonaLink, WorldCheck, WorldDefinition, WorldDetail, WorldFinding,
    WorldSeverity, WorldStatus,
};
use ports::{ContentQueue, MemoryContentQueue, RecordedChecker, WorldChecker, WorldPolicy};

/// Module description.
pub const MODULE: ModuleInfo = ModuleInfo {
    name: "world",
    title: "World builder",
    description: "Fictional organisations and their hosts, users, content and certificates; content generation; consistency checks; fact sheets.",
    status: ModuleStatus::Complete,
};

const READ: Access = Access::Permission(Permission::Read);
const MANAGE: Access = Access::Permission(Permission::DeceptionManage);
/// Most findings kept per check.
pub const MAX_FINDINGS: usize = 500;
const SCAN: usize = 100_000;

/// Registers the routes and ports.
pub fn register(r: &mut Registrar) {
    r.resource_repository::<WorldDefinition>(10_000);
    r.repository::<WorldCheck>("world_check", 10_000);
    r.repository::<tokens::WorldToken>("world_token", tokens::MAX_PLACES);
    r.port(|| Arc::new(WorldPolicy::default()));
    r.port(|| Arc::new(RecordedChecker) as Arc<dyn WorldChecker>);
    r.port(|| Arc::new(MemoryContentQueue::default()) as Arc<dyn ContentQueue>);

    r.add(
        Op::get("/api/v1/worlds", "listWorlds", READ)
            .summary("List fictional organisations")
            .list::<View<WorldDefinition>, NoParams>(ListSpec {
                fields: <WorldDefinition as Resource>::fields,
                default_sort: "organisation",
            }),
        list_resources::<WorldDefinition>,
    );
    r.add(
        Op::post("/api/v1/worlds", "createWorld", MANAGE)
            .summary("Create a fictional organisation")
            .describe(
                "Refused with `policy_violation` (each finding in `errors`) when the world rules \
                 find an error: a domain that is neither reserved (RFC 2606, RFC 6761) nor \
                 registered for deception, a deny-listed name, a private supernet outside \
                 private space.",
            )
            .body::<WorldDefinition>()
            .body_example(json!({
                "slug": "northwind", "organisation_name": "Northwind Trading Ltd", "sector": "retail",
                "country": "gb", "seed": 42, "people": 400, "sites": 3,
                "reference_time": "2026-12-01T09:00:00Z", "domains": ["northwind-trading.example"],
                "private_supernet": "10.40.0.0/16"
            }))
            .ok::<View<WorldDefinition>>(201, "The world.")
            .etag()
            .errors(&[ErrorCode::AlreadyExists, ErrorCode::PolicyViolation]),
        create_world,
    );
    r.add(
        Op::get("/api/v1/worlds/{id}", "getWorld", READ)
            .summary("Get a fictional organisation")
            .path_param::<WorldId>("id", "World identifier.")
            .ok::<WorldDetail>(200, "The world, its latest check, content and personas.")
            .etag(),
        get_world,
    );
    r.add(
        Op::put("/api/v1/worlds/{id}", "replaceWorld", MANAGE)
            .summary("Replace a fictional organisation")
            .describe(
                "Refused with `policy_violation` when the new definition, or a persona claiming \
                 the world, has an error-level finding. The slug cannot change.",
            )
            .path_param::<WorldId>("id", "World identifier.")
            .body::<WorldDefinition>()
            .if_match()
            .ok::<View<WorldDefinition>>(200, "The world.")
            .etag()
            .error(ErrorCode::PolicyViolation),
        replace_world,
    );
    r.add(
        Op::post("/api/v1/worlds/{id}/check", "checkWorld", READ)
            .summary("Consistency check")
            .describe(
                "Runs the world rules over the definition and every persona claiming the world, \
                 plus the builder's checker over the latest generated content, and records the \
                 result. `blocking` is true when an error-level finding forbids deployment.",
            )
            .path_param::<WorldId>("id", "World identifier.")
            .ok::<WorldCheck>(200, "The check."),
        check_world,
    );
    r.add(
        Op::post(
            "/api/v1/worlds/{id}/content",
            "generateWorldContent",
            MANAGE,
        )
        .summary("Generate content")
        .describe(
            "Queues a generation (or an append-only refresh) and returns the job. Refused with \
                 `policy_violation` while the definition's own rules find an error.",
        )
        .path_param::<WorldId>("id", "World identifier.")
        .body::<GenerateContent>()
        .ok::<ContentJob>(202, "The queued job.")
        .error(ErrorCode::PolicyViolation)
        .error(crate::error::ErrorCode::NotConfigured),
        generate_content,
    );
    r.add(
        Op::get(
            "/api/v1/personas/{id}/fact-sheet",
            "getPersonaFactSheet",
            READ,
        )
        .summary("Exportable fact sheet of a persona")
        .describe(
            "Everything the persona shows an attacker, with the decoys using it and the \
                 findings of the persona checker and of its world. Honey passwords appear only \
                 for holders of `deception.manage`. Every access is audited.",
        )
        .path_param::<rsh_core::PersonaId>("id", "Persona identifier.")
        .ok::<PersonaFactSheet>(200, "The fact sheet.")
        .audit_read(),
        fact_sheet,
    );
}

// ---------------------------------------------------------------------------------------------
// Evaluation

/// The result of running the rules (and optionally the builder's checker) over a world.
pub struct Evaluation {
    /// Findings, errors first.
    pub findings: Vec<WorldFinding>,
    /// Findings were dropped past [`MAX_FINDINGS`].
    pub truncated: bool,
    /// Personas checked.
    pub personas: u64,
    /// Frozen content included.
    pub frozen: Option<Sha256Digest>,
    /// Builder checker name (empty when not run).
    pub checker: String,
}

impl Evaluation {
    /// Error-level findings.
    pub fn errors(&self) -> impl Iterator<Item = &WorldFinding> {
        self.findings
            .iter()
            .filter(|f| f.severity == WorldSeverity::Error)
    }
}

fn rank(s: WorldSeverity) -> u8 {
    match s {
        WorldSeverity::Error => 0,
        WorldSeverity::Warning => 1,
        WorldSeverity::Info => 2,
    }
}

/// Runs the world rules over `def` (stored under `key`, at `revision`) and the personas that
/// claim it; with `builder`, adds the builder checker's findings on the latest content.
pub async fn evaluate(
    ctx: &Ctx,
    key: &str,
    def: &WorldDefinition,
    revision: u64,
    builder: bool,
) -> Result<Evaluation, ApiError> {
    let policy = ctx.port::<WorldPolicy>()?;
    let mut rules = Rules::new(&policy, MAX_FINDINGS);
    rules.world(def);
    let personas = repo_of::<Persona>(ctx)?.scan(SCAN).await?;
    let mut n = 0u64;
    for (pk, v) in &personas {
        if v.value
            .spec
            .world
            .as_ref()
            .is_some_and(|w| def.matches_ref(key, &w.id))
        {
            rules.persona(pk, &v.value.spec);
            n = n.saturating_add(1);
        }
    }
    let mut frozen = None;
    let mut checker_name = String::new();
    if builder {
        // Without a content builder there is no generated content to check.
        let generated = match ctx.state.port::<dyn ContentQueue>() {
            Some(queue) => queue.generated(key).await?,
            None => None,
        };
        let checker = ctx.port::<dyn WorldChecker>()?;
        checker_name = checker.name();
        let extra = checker.check(def, revision, generated.as_ref()).await?;
        for f in extra {
            rules.push(&f.rule, f.severity, f.path, f.message);
        }
        frozen = generated.map(|g| g.frozen_sha256);
    }
    let truncated = rules.truncated;
    let mut findings = rules.findings;
    findings.sort_by_key(|f| rank(f.severity));
    Ok(Evaluation {
        findings,
        truncated,
        personas: n,
        frozen,
        checker: checker_name,
    })
}

fn refuse(e: &Evaluation, what: &str) -> Result<(), ApiError> {
    let problems: Vec<FieldProblem> = e
        .errors()
        .take(200)
        .map(|f| {
            FieldProblem::new(
                Location::Body,
                f.path.clone(),
                format!("{}: {}", f.rule, f.message),
            )
        })
        .collect();
    if problems.is_empty() {
        return Ok(());
    }
    Err(ApiError::new(ErrorCode::PolicyViolation)
        .detail(format!(
            "a world never contains a real person or a real domain: {what} is refused while \
             error-level findings remain"
        ))
        .fields(problems))
}

async fn find_world(
    ctx: &Ctx,
    reference: &str,
) -> Result<Option<(String, Versioned<Stored<WorldDefinition>>)>, ApiError> {
    let repo = repo_of::<WorldDefinition>(ctx)?;
    if reference.parse::<WorldId>().is_ok() {
        return Ok(repo
            .get(reference)
            .await?
            .map(|v| (reference.to_owned(), v)));
    }
    Ok(repo
        .scan(SCAN)
        .await?
        .into_iter()
        .find(|(_, v)| v.value.spec.slug == reference))
}

/// Error-level findings that forbid deploying `persona`: none when it claims no world; an
/// `unknown_world` error when it claims a world that is not registered; otherwise every
/// error-level finding of its world (rules, personas, builder checker).
pub async fn deploy_blockers(ctx: &Ctx, persona: &Persona) -> Result<Vec<WorldFinding>, ApiError> {
    let Some(w) = &persona.world else {
        return Ok(Vec::new());
    };
    let Some((key, v)) = find_world(ctx, &w.id).await? else {
        return Ok(vec![WorldFinding {
            rule: "unknown_world".into(),
            severity: WorldSeverity::Error,
            path: "world.id".into(),
            message: format!(
                "the persona claims world `{}`, which is not registered: register it so it can be checked",
                crate::error::clip(&w.id, 80)
            ),
        }]);
    };
    let e = evaluate(ctx, &key, &v.value.spec, v.revision, true).await?;
    Ok(e.errors().cloned().collect())
}

/// Refuses with `policy_violation` when the world of any of `personas` has an error-level
/// finding (each world is evaluated once). Personas that pass get the honeytokens of their
/// world tied to their decoys ([`tokens::link_personas`]).
pub async fn ensure_deployable(ctx: &Ctx, personas: &[&Persona]) -> Result<(), ApiError> {
    let mut seen: BTreeMap<String, Vec<WorldFinding>> = BTreeMap::new();
    let mut problems = Vec::new();
    for p in personas {
        let Some(w) = &p.world else { continue };
        if !seen.contains_key(&w.id) {
            let blockers = deploy_blockers(ctx, p).await?;
            seen.insert(w.id.clone(), blockers);
        }
        let blockers = seen.get(&w.id).map(Vec::as_slice).unwrap_or_default();
        for f in blockers.iter().take(50) {
            problems.push(FieldProblem::new(
                Location::Body,
                format!("world[{}].{}", crate::error::clip(&w.id, 80), f.path),
                format!("{}: {}", f.rule, f.message),
            ));
        }
        if problems.len() >= 200 {
            break;
        }
    }
    if problems.is_empty() {
        tokens::link_personas(ctx, personas).await;
        return Ok(());
    }
    Err(ApiError::new(ErrorCode::PolicyViolation)
        .detail(
            "a persona's world has error-level findings (a world never contains a real person \
             or a real domain); fix them and run checkWorld before deploying",
        )
        .fields(problems.into_iter().take(200)))
}

// ---------------------------------------------------------------------------------------------
// Handlers

async fn slug_taken(ctx: &Ctx, slug: &str, except: &str) -> Result<bool, ApiError> {
    Ok(repo_of::<WorldDefinition>(ctx)?
        .scan(SCAN)
        .await?
        .iter()
        .any(|(k, v)| k != except && v.value.spec.slug == slug))
}

async fn create_world(
    ctx: Ctx,
    ApiJson(mut def): ApiJson<WorldDefinition>,
) -> Result<Response, ApiError> {
    def.prepare_new(&ctx);
    def.validate(&ctx)?;
    let key = def.key();
    let repo = repo_of::<WorldDefinition>(&ctx)?;
    if repo.get(&key).await?.is_some() {
        return Err(ApiError::new(ErrorCode::AlreadyExists));
    }
    if slug_taken(&ctx, &def.slug, &key).await? {
        return Err(ApiError::new(ErrorCode::AlreadyExists).detail("another world uses this slug"));
    }
    let e = evaluate(&ctx, &key, &def, 1, false).await?;
    refuse(&e, "saving the world")?;
    let stored = Stored {
        spec: def,
        meta: RecordMeta::new(ctx.now(), &ctx.principal().id),
    };
    ctx.audit_write(
        AuditEvent::object("world", &key)
            .after(&stored)
            .detail(json!({"warnings": e.findings.len()})),
    )
    .await?;
    let v = repo.insert(&key, stored).await?;
    let out = View::of("world", &key, &v);
    Ok(tagged(StatusCode::CREATED, &out.meta.etag.clone(), &out))
}

async fn replace_world(
    ctx: Ctx,
    if_match: IfMatch,
    ApiPath(key): ApiPath<String>,
    ApiJson(mut def): ApiJson<WorldDefinition>,
) -> Result<Response, ApiError> {
    let cur = load::<WorldDefinition>(&ctx, &key).await?;
    if_match.check(&etag("world", &key, cur.revision))?;
    if def.id.is_none() {
        def.id = cur.value.spec.id;
    }
    if def.key() != key {
        return Err(ApiError::invalid_field(
            "id",
            "the identifier cannot change",
        ));
    }
    def.check_change(&cur.value.spec, &ctx)?;
    def.validate(&ctx)?;
    let e = evaluate(&ctx, &key, &def, cur.revision.saturating_add(1), false).await?;
    refuse(&e, "replacing the world")?;
    let mut next = Stored {
        spec: def,
        meta: cur.value.meta.clone(),
    };
    next.meta.touch(ctx.now(), &ctx.principal().id);
    ctx.audit_write(
        AuditEvent::object("world", &key)
            .before(&cur.value)
            .after(&next),
    )
    .await?;
    let v = repo_of::<WorldDefinition>(&ctx)?
        .update(&key, cur.revision, next)
        .await?;
    let out = View::of("world", &key, &v);
    Ok(tagged(StatusCode::OK, &out.meta.etag.clone(), &out))
}

async fn get_world(ctx: Ctx, ApiPath(key): ApiPath<String>) -> Result<Response, ApiError> {
    let v = load::<WorldDefinition>(&ctx, &key).await?;
    let queue = ctx.state.port::<dyn ContentQueue>();
    let last_check = ctx
        .port::<dyn Repository<WorldCheck>>()?
        .get(&key)
        .await?
        .map(|c| c.value);
    let (generated, jobs) = match &queue {
        Some(q) => (q.generated(&key).await?, q.jobs(&key, 10).await?),
        None => (None, Vec::new()),
    };
    let personas = repo_of::<Persona>(&ctx)?
        .scan(SCAN)
        .await?
        .into_iter()
        .filter(|(_, p)| {
            p.value
                .spec
                .world
                .as_ref()
                .is_some_and(|w| v.value.spec.matches_ref(&key, &w.id))
        })
        .take(1000)
        .map(|(id, p)| PersonaLink {
            id,
            persona: p.value.spec.persona,
            hostname: p.value.spec.host.hostname,
        })
        .collect();
    let out = WorldDetail {
        world: View::of("world", &key, &v),
        status: WorldStatus {
            last_check,
            generated,
            jobs,
            personas,
        },
    };
    Ok(tagged(StatusCode::OK, &out.world.meta.etag.clone(), &out))
}

async fn check_world(
    ctx: Ctx,
    ApiPath(key): ApiPath<String>,
) -> Result<Json<WorldCheck>, ApiError> {
    let v = load::<WorldDefinition>(&ctx, &key).await?;
    let world = v.value.spec.id.ok_or_else(ApiError::internal)?;
    let e = evaluate(&ctx, &key, &v.value.spec, v.revision, true).await?;
    let errors = u64::try_from(e.errors().count()).unwrap_or(u64::MAX);
    let warnings = u64::try_from(
        e.findings
            .iter()
            .filter(|f| f.severity == WorldSeverity::Warning)
            .count(),
    )
    .unwrap_or(u64::MAX);
    let check = WorldCheck {
        world,
        revision: v.revision,
        checked_at: ctx.now(),
        checked_by: ctx.principal().id.clone(),
        checker: e.checker,
        frozen_sha256: e.frozen,
        personas_checked: e.personas,
        errors,
        warnings,
        blocking: errors > 0,
        findings: e.findings,
        truncated: e.truncated,
    };
    ctx.audit(
        AuditEvent::object("world", &key)
            .action("world.check")
            .detail(json!({"revision": v.revision, "errors": errors, "warnings": warnings})),
    )
    .await?;
    let repo = ctx.port::<dyn Repository<WorldCheck>>()?;
    for _ in 0..3 {
        let res = match repo.get(&key).await? {
            Some(cur) => repo.update(&key, cur.revision, check.clone()).await,
            None => repo.insert(&key, check.clone()).await,
        };
        match res {
            Ok(_) => return Ok(Json(check)),
            Err(StoreError::Conflict { .. } | StoreError::AlreadyExists) => continue,
            Err(e) => return Err(e.into()),
        }
    }
    // Concurrent checks of the same world: the result stands, the stored copy is another's.
    Ok(Json(check))
}

/// Longest refresh step (`rsh_world::refresh`).
const MAX_REFRESH_DAYS: u64 = 400;

async fn generate_content(
    ctx: Ctx,
    ApiPath(key): ApiPath<String>,
    ApiJson(body): ApiJson<GenerateContent>,
) -> Result<Response, ApiError> {
    let v = load::<WorldDefinition>(&ctx, &key).await?;
    let def = &v.value.spec;
    let world = def.id.ok_or_else(ApiError::internal)?;
    let mut kinds = body.kinds.clone();
    kinds.sort();
    kinds.dedup();
    if let Some(to) = body.refresh_to {
        let max = def
            .reference_time
            .checked_add(std::time::Duration::from_secs(MAX_REFRESH_DAYS * 86_400))
            .ok_or_else(ApiError::internal)?;
        if to <= def.reference_time || to > max {
            return Err(ApiError::invalid_field(
                "refresh_to",
                format!("after `reference_time` and at most {MAX_REFRESH_DAYS} days later"),
            ));
        }
    }
    let reason = body
        .reason
        .as_deref()
        .map(str::trim)
        .filter(|r| !r.is_empty());
    if reason.is_some_and(|r| r.chars().count() > 500) {
        return Err(ApiError::invalid_field("reason", "at most 500 characters"));
    }
    let e = evaluate(&ctx, &key, def, v.revision, false).await?;
    refuse(&e, "generating content")?;
    let job = ContentJob {
        id: ContentJobId::generate(ctx.env()),
        world,
        world_revision: v.revision,
        slug: def.slug.clone(),
        seed: def.seed,
        kinds,
        refresh_to: body.refresh_to,
        state: ContentJobState::Queued,
        queued_at: ctx.now(),
        queued_by: ctx.principal().id.clone(),
        reason: reason.map(str::to_owned),
        finished_at: None,
        frozen_sha256: None,
        error: None,
    };
    let queue = ctx.port::<dyn ContentQueue>()?;
    ctx.audit(
        AuditEvent::object("content_job", job.id)
            .after(&job)
            .detail(json!({"world": key, "revision": v.revision})),
    )
    .await?;
    let job = queue.enqueue_for(ctx.clone(), job).await?;
    Ok((StatusCode::ACCEPTED, Json(job)).into_response())
}

fn days_between(later: Timestamp, earlier: Timestamp) -> i64 {
    later.unix_seconds().saturating_sub(earlier.unix_seconds()) / 86_400
}

async fn fact_sheet(
    ctx: Ctx,
    ApiPath(key): ApiPath<String>,
) -> Result<Json<PersonaFactSheet>, ApiError> {
    let v = load::<Persona>(&ctx, &key).await?;
    let p = &v.value.spec;
    let id = p.id.ok_or_else(ApiError::internal)?;
    let now = ctx.now();
    let reveal = ctx.holds(Permission::DeceptionManage);
    let mut findings: Vec<FactFinding> = rsh_core::persona::check(p, now)
        .into_iter()
        .take(MAX_FINDINGS)
        .map(|f| {
            let v = serde_json::to_value(&f).unwrap_or_default();
            let s = |k: &str| {
                v.get(k)
                    .and_then(|x| x.as_str())
                    .unwrap_or_default()
                    .to_owned()
            };
            FactFinding {
                code: s("code"),
                severity: s("severity"),
                path: s("path"),
                message: s("message"),
            }
        })
        .collect();
    let world = match &p.world {
        None => None,
        Some(w) => {
            let blockers = deploy_blockers(&ctx, p).await?;
            let registered = find_world(&ctx, &w.id)
                .await?
                .and_then(|(_, v)| v.value.spec.id);
            let policy = ctx.port::<WorldPolicy>()?;
            let mut rules = Rules::new(&policy, MAX_FINDINGS);
            rules.persona(&key, p);
            findings.extend(rules.findings.into_iter().map(|f| FactFinding {
                code: f.rule,
                severity: f.severity.as_str().to_owned(),
                path: f.path,
                message: f.message,
            }));
            Some(FactWorld {
                reference: w.id.clone(),
                organisation: w.organisation.clone(),
                world: registered,
                blocking: !blockers.is_empty(),
            })
        }
    };
    findings.sort_by_key(|f| match f.severity.as_str() {
        "error" => 0,
        "warning" => 1,
        _ => 2,
    });
    let decoys = repo_of::<Decoy>(&ctx)?
        .scan(SCAN)
        .await?
        .into_iter()
        .filter(|(_, d)| d.value.spec.persona == id)
        .take(1000)
        .map(|(_, d)| {
            let d = d.value.spec;
            FactDecoy {
                id: d.id,
                name: d.name,
                lifecycle: d.lifecycle,
                exposure: d.exposure,
                addresses: d.addresses,
            }
        })
        .collect();
    let sheet = PersonaFactSheet {
        id,
        persona: p.persona.clone(),
        revision: v.revision,
        generated_at: now,
        world,
        identity: FactIdentity {
            hostname: p.host.hostname.clone(),
            fqdn: p.host.fqdn.clone(),
            netbios_name: p.host.netbios_name.clone(),
            dns_domain: p.host.dns_domain.clone(),
            netbios_domain: p.host.netbios_domain.clone(),
            forest: p.host.forest.clone(),
        },
        os: FactOs {
            family: p.os.family.clone(),
            name: p.os.name.clone(),
            version: p.os.version.clone(),
            build: p.os.build.clone(),
            edition: p.os.edition.clone(),
            release_date: p.os.release_date,
        },
        timezone: p.timezone.clone(),
        install_date: p.install_date,
        last_boot: p.last_boot,
        uptime_days: days_between(now, p.last_boot),
        patch: p.patch.as_ref().map(|x| FactPatch {
            level: x.level.clone(),
            installed: x.installed,
            released: x.released,
        }),
        addresses: p
            .addresses
            .iter()
            .map(|a| FactAddress {
                ip: a.ip,
                interface: a.interface.clone(),
                prefix_len: a.prefix_len,
                mac: a.mac.clone(),
            })
            .collect(),
        certificates: p
            .certificates
            .iter()
            .map(|c| FactCertificate {
                id: c.id.clone(),
                usage: c.usage.clone(),
                subject_cn: c.subject_cn.clone(),
                subject_alt_names: c.subject_alt_names.clone(),
                issuer_cn: c.issuer_cn.clone(),
                self_signed: c.self_signed,
                not_before: c.not_before,
                not_after: c.not_after,
                days_left: days_between(c.not_after, now),
                key_algorithm: c.key_algorithm.clone(),
                key_bits: c.key_bits,
            })
            .collect(),
        accounts: p
            .accounts
            .iter()
            .map(|a| FactAccount {
                username: a.username.clone(),
                domain: a.domain.clone(),
                role: a.role,
                honey: a.honey,
                services: a.services.clone(),
                display_name: a.display_name.clone(),
                email: a.email.clone(),
                created: a.created,
                disabled: a.disabled,
                password: a.password.as_ref().map(|pw| {
                    if reveal {
                        pw.clone()
                    } else {
                        "[redacted]".to_owned()
                    }
                }),
            })
            .collect(),
        content_roots: p
            .content_roots
            .iter()
            .map(|c| FactContentRoot {
                name: c.name.clone(),
                source: c.source.clone(),
                mount: c.mount.clone(),
            })
            .collect(),
        facts: p.facts.clone(),
        decoys,
        findings,
    };
    ctx.audit(
        AuditEvent::object("persona", &key)
            .action("world.persona.fact_sheet")
            .detail(json!({"revision": v.revision, "passwords_shown": reveal})),
    )
    .await?;
    Ok(Json(sheet))
}
