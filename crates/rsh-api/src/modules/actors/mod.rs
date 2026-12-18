//! Actors and campaigns (docs/05 §2.4, docs/06 §6): actor list and page, name and annotate,
//! merge, split and pin with author, reason and undo, the operation log, campaigns.
//!
//! Ports: [`store::ClusterPort`] (the clustering engine, `rsh-cluster`; in-memory
//! [`store::MemoryClusterPort`]) and the session store (`sessions::model::SessionStore`) for
//! the actor's recent sessions.

pub mod model;
pub mod store;

use std::sync::Arc;

use axum::response::{IntoResponse, Response};
use http::StatusCode;
use rsh_base::BoxFuture;
use rsh_core::{ActorId, CampaignId};
use serde_json::json;

use crate::app::{ApiJson, ApiPath, Ctx, ListReq, Registrar, tagged};
use crate::audit::AuditEvent;
use crate::authz::{Access, Permission};
use crate::contract::{ModuleInfo, ModuleStatus, Op};
use crate::error::{ApiError, ErrorCode};
use crate::etag::{IfMatch, etag};
use crate::list::export::ListSource;
use crate::list::filter::{Filter, Predicate, Term};
use crate::list::{ListQuery, ListSpec, NoParams, PageOut, SortSpec};
use crate::modules::sessions::model::{SessionStore, session_fields};
use model::*;
use store::{
    ACTOR_KIND, AnalystOp, ClusterOpError, ClusterOperation, ClusterPort, MemoryClusterPort,
    OpOutcome, Submission, actor_fields, campaign_fields, operation_fields, sort_timeline,
};

/// Module description.
pub const MODULE: ModuleInfo = ModuleInfo {
    name: "actors",
    title: "Actors and campaigns",
    description: "Clusters of sources sharing fingerprints, behaviour, payloads or honeytokens; campaigns; merge, split, name and annotate.",
    status: ModuleStatus::Complete,
};

const READ: Access = Access::Permission(Permission::Read);
const WRITE: Access = Access::Permission(Permission::IntelWrite);

/// Most recent sessions shown on the actor page.
pub const RECENT_SESSIONS: usize = 20;
/// Most lineage identifiers searched for the actor's sessions.
const MAX_LINEAGE_TERMS: usize = 50;

/// Registers the routes.
pub fn register(r: &mut Registrar) {
    let env = r.env();
    r.port(move || Arc::new(MemoryClusterPort::new(env)) as Arc<dyn ClusterPort>);
    r.add(
        Op::get("/api/v1/actors", "listActors", READ)
            .summary("List actors")
            .describe(
                "Live actors by default (`include_retired=true` adds merged, split and retired \
                 ones). Filter on name, status, class, address (CIDR), vulnerability, tool, \
                 technique, decoy or member source.",
            )
            .list::<ActorSummary, ActorListParams>(ListSpec {
                fields: actor_fields,
                default_sort: "-last_seen",
            }),
        list_actors,
    );
    r.add(
        Op::get("/api/v1/actors/{id}", "getActor", READ)
            .summary(
                "Actor page: infrastructure, fingerprints, tools, decoys, timeline, ATT&CK view",
            )
            .path_param::<ActorId>("id", "Actor identifier.")
            .ok::<ActorDetail>(200, "The actor.")
            .etag(),
        get_actor,
    );
    r.add(
        Op::patch("/api/v1/actors/{id}", "updateActor", WRITE)
            .summary("Name or annotate an actor")
            .describe(
                "Each change is an analyst operation with author and reason, listed by \
                 `listActorOperations` and reversible with `undoActorOperation`.",
            )
            .path_param::<ActorId>("id", "Actor identifier.")
            .if_match()
            .body::<UpdateActor>()
            .ok::<OperationResult>(200, "The operations and the actor.")
            .etag()
            .error(ErrorCode::Conflict),
        update_actor,
    );
    r.add(
        Op::post("/api/v1/actors/{id}/merge", "mergeActors", WRITE)
            .summary("Merge other actors into this one")
            .describe(
                "The actor in the path survives and keeps its identifier; the others become \
                 `merged`. Refused with `conflict` when an operation in force keeps some of \
                 their sources apart.",
            )
            .path_param::<ActorId>("id", "Actor identifier.")
            .if_match()
            .body::<MergeActors>()
            .ok::<OperationResult>(200, "The operation, the survivor and the absorbed actors.")
            .etag()
            .ok::<ClusterOperation>(
                202,
                "Queued for the clustering engine in the workers; follow `getClusterOperation`.",
            )
            .response_header("Location", "The queued request (`getClusterOperation`).")
            .error(ErrorCode::Conflict),
        merge_actors,
    );
    r.add(
        Op::post("/api/v1/actors/{id}/split", "splitActor", WRITE)
            .summary("Split sources out of an actor")
            .describe(
                "The sources move to a new actor (`split_from` the one in the path) and the two \
                 parts are kept apart. Refused with `conflict` when an operation in force keeps \
                 them together.",
            )
            .path_param::<ActorId>("id", "Actor identifier.")
            .if_match()
            .body::<SplitActor>()
            .ok::<OperationResult>(200, "The operation, the actor and the new actor.")
            .etag()
            .ok::<ClusterOperation>(
                202,
                "Queued for the clustering engine in the workers; follow `getClusterOperation`.",
            )
            .response_header("Location", "The queued request (`getClusterOperation`).")
            .error(ErrorCode::Conflict),
        split_actor,
    );
    r.add(
        Op::post("/api/v1/actors/{id}/pins", "pinActorSources", WRITE)
            .summary("Pin two sources together or apart")
            .describe(
                "`together`: the second source joins this actor and stays with the first. \
                 `apart`: the second source leaves this actor (into a new one) when they share it.",
            )
            .path_param::<ActorId>("id", "Actor identifier.")
            .if_match()
            .body::<PinSources>()
            .ok::<OperationResult>(200, "The operation and the actors changed.")
            .etag()
            .ok::<ClusterOperation>(
                202,
                "Queued for the clustering engine in the workers; follow `getClusterOperation`.",
            )
            .response_header("Location", "The queued request (`getClusterOperation`).")
            .error(ErrorCode::Conflict),
        pin_sources,
    );
    r.add(
        Op::get(
            "/api/v1/actors/{id}/operations",
            "listActorOperations",
            READ,
        )
        .summary("Analyst operations that changed an actor")
        .path_param::<ActorId>("id", "Actor identifier.")
        .list::<ActorOperation, NoParams>(ListSpec {
            fields: operation_fields,
            default_sort: "-at",
        }),
        list_operations,
    );
    r.add(
        Op::post(
            "/api/v1/actor-operations/{op}/undo",
            "undoActorOperation",
            WRITE,
        )
        .summary("Undo an analyst operation")
        .describe(
            "Restores the membership, names, notes and lineage the operation changed. Refused \
             with `conflict` when the operation is already undone or a later operation in force \
             changed the same actors (undo that one first).",
        )
        .path_param::<ActorOpId>("op", "Operation identifier.")
        .body::<UndoOperation>()
        .ok::<OperationResult>(200, "The undo operation and the actors restored.")
        .ok::<ClusterOperation>(
            202,
            "The undo of a request the clustering engine applied, queued for it.",
        )
        .response_header("Location", "The queued request (`getClusterOperation`).")
        .error(ErrorCode::Conflict),
        undo_operation,
    );
    r.add(
        Op::get(
            "/api/v1/cluster-operations/{id}",
            "getClusterOperation",
            READ,
        )
        .summary("A request queued for the clustering engine, and its outcome")
        .describe(
            "Merge, split and pins (and their undo) are applied by the clustering engine in the \
             workers: the API queues them (`202`) and the engine marks each `applied` (with the \
             actors it created and its own operation identifier, `engine_operation`) or \
             `refused` (with the reason; a stale revision gives the actor's current cluster \
             revision in `current_revision`). An undo names this request's `id`; the workers \
             resolve it to the engine's operation.",
        )
        .path_param::<ActorOpId>("id", "Request identifier.")
        .ok::<ClusterOperation>(200, "The request."),
        get_cluster_operation,
    );
    r.add(
        Op::get("/api/v1/campaigns", "listCampaigns", READ)
            .summary("List campaigns")
            .list::<CampaignSummary, NoParams>(ListSpec {
                fields: campaign_fields,
                default_sort: "-last_seen",
            }),
        list_campaigns,
    );
    r.add(
        Op::get("/api/v1/campaigns/{id}", "getCampaign", READ)
            .summary("Get a campaign")
            .path_param::<CampaignId>("id", "Campaign identifier.")
            .ok::<Campaign>(200, "The campaign."),
        get_campaign,
    );
}

fn port(ctx: &Ctx) -> Result<Arc<dyn ClusterPort>, ApiError> {
    ctx.port::<dyn ClusterPort>()
}

/// Maps a port refusal to a problem.
pub fn op_error(e: ClusterOpError) -> ApiError {
    match e {
        ClusterOpError::NotFound(what) => ApiError::not_found(what),
        ClusterOpError::Invalid { field, message } => ApiError::invalid_field(field, message),
        ClusterOpError::Conflict { op, message } => {
            let detail = match op {
                Some(op) => format!("{message} (operation {op})"),
                None => message,
            };
            ApiError::new(ErrorCode::Conflict).detail(detail)
        }
        ClusterOpError::Stale => ApiError::new(ErrorCode::PreconditionFailed)
            .detail("the actor changed since it was read; fetch it again"),
        ClusterOpError::Store(e) => e.into(),
    }
}

async fn list_actors(
    ctx: Ctx,
    ListReq(req): ListReq<ActorListParams>,
) -> Result<Response, ApiError> {
    let p = port(&ctx)?;
    let include = req.extra.include_retired.unwrap_or(false);
    let source: Arc<dyn ListSource<ActorSummary>> = Arc::new(
        move |q: ListQuery| -> BoxFuture<'static, Result<PageOut<ActorSummary>, ApiError>> {
            let p = p.clone();
            Box::pin(async move { Ok(p.list_actors(&q, include).await?) })
        },
    );
    ctx.list(req, source).await
}

/// The actor page without its sessions (`not_found` when unknown).
pub(crate) async fn load(ctx: &Ctx, id: ActorId) -> Result<ActorDetail, ApiError> {
    port(ctx)?
        .actor(id)
        .await?
        .ok_or_else(|| ApiError::not_found("actor"))
}

/// Recent sessions of the actor and of the actors it absorbed, newest first.
pub(crate) async fn recent_sessions(ctx: &Ctx, detail: &mut ActorDetail) -> Result<(), ApiError> {
    let set = session_fields();
    let Some((field, _)) = set.get("actor") else {
        return Ok(());
    };
    let ids: Vec<ActorId> = std::iter::once(detail.summary.id)
        .chain(detail.lineage.absorbed.iter().copied())
        .take(MAX_LINEAGE_TERMS)
        .collect();
    let terms = ids
        .iter()
        .map(|id| {
            Filter::Term(Term {
                field: Some(field),
                predicate: Predicate::Equals(id.to_string().to_lowercase()),
            })
        })
        .collect();
    let mut q = ListQuery::all(set, RECENT_SESSIONS);
    q.sort = SortSpec::parse("-started_at", set)?;
    q.filter = Some(Filter::Or(terms));
    let page = ctx.port::<dyn SessionStore>()?.search(&q).await?;
    detail.recent_sessions_total = page.total;
    for s in page.items {
        detail.timeline.push(TimelineEntry {
            at: s.started_at,
            kind: TimelineKind::Session,
            detail: format!(
                "session{}{}",
                s.protocol
                    .as_deref()
                    .map(|p| format!(" over {}", crate::error::clip(p, 32)))
                    .unwrap_or_default(),
                if s.vulns.is_empty() {
                    String::new()
                } else {
                    format!(" ({})", crate::error::clip(&s.vulns.join(", "), 96))
                }
            ),
            session: Some(s.id),
            operation: None,
        });
        detail.recent_sessions.push(SessionBrief::from(s));
    }
    sort_timeline(&mut detail.timeline);
    Ok(())
}

async fn get_actor(ctx: Ctx, ApiPath(id): ApiPath<ActorId>) -> Result<Response, ApiError> {
    let mut detail = load(&ctx, id).await?;
    recent_sessions(&ctx, &mut detail).await?;
    let tag = detail.summary.etag.clone();
    Ok(tagged(StatusCode::OK, &tag, &detail))
}

fn check_reason(reason: &str) -> Result<(), ApiError> {
    check_text("reason", reason, 1, MAX_REASON, true)
}

/// Loads the actor, checks `If-Match` and returns its summary and the revision to expect.
async fn precondition(
    ctx: &Ctx,
    id: ActorId,
    if_match: &IfMatch,
) -> Result<(ActorSummary, Option<u64>), ApiError> {
    let current = load(ctx, id).await?.summary;
    if_match.check(&etag(ACTOR_KIND, &id.to_string(), current.revision))?;
    let expect = match if_match {
        IfMatch::Any => None,
        IfMatch::Tags(_) => Some(current.revision),
    };
    Ok((current, expect))
}

/// `202 Accepted` with the queued request.
fn queued(op: ClusterOperation) -> Response {
    let location = format!("/api/v1/cluster-operations/{}", op.id);
    let mut res = (StatusCode::ACCEPTED, axum::Json(op)).into_response();
    if let Ok(v) = http::HeaderValue::from_str(&location) {
        res.headers_mut().insert(http::header::LOCATION, v);
    }
    res
}

fn submitted(s: Submission) -> Response {
    match s {
        Submission::Applied(out) => respond(vec![out]),
        Submission::Queued(op) => queued(op),
    }
}

async fn get_cluster_operation(
    ctx: Ctx,
    ApiPath(id): ApiPath<ActorOpId>,
) -> Result<axum::Json<ClusterOperation>, ApiError> {
    port(&ctx)?
        .cluster_operation(id)
        .await?
        .map(axum::Json)
        .ok_or_else(|| ApiError::not_found("cluster operation"))
}

fn respond(outcomes: Vec<OpOutcome>) -> Response {
    let actors = outcomes
        .last()
        .map(|o| o.actors.clone())
        .unwrap_or_default();
    let result = OperationResult {
        operations: outcomes.into_iter().map(|o| o.operation).collect(),
        actors,
    };
    match result.actors.first().map(|a| a.etag.clone()) {
        Some(tag) => tagged(StatusCode::OK, &tag, &result),
        None => (StatusCode::OK, axum::Json(result)).into_response(),
    }
}

async fn audit_plan(
    ctx: &Ctx,
    id: ActorId,
    before: &ActorSummary,
    actions: &[AnalystAction],
    reason: &str,
) -> Result<(), ApiError> {
    ctx.audit(
        AuditEvent::object(ACTOR_KIND, id)
            .before(before)
            .after(&json!({"actions": actions, "reason": reason})),
    )
    .await
    .map(|_| ())
}

async fn update_actor(
    ctx: Ctx,
    if_match: IfMatch,
    ApiPath(id): ApiPath<ActorId>,
    ApiJson(body): ApiJson<UpdateActor>,
) -> Result<Response, ApiError> {
    check_reason(&body.reason)?;
    if let Some(Some(name)) = &body.name {
        check_text("name", name, 1, MAX_NAME, false)?;
    }
    if let Some(note) = &body.note {
        check_text("note", note, 1, MAX_NOTE, true)?;
    }
    let mut actions = Vec::new();
    if let Some(name) = body.name {
        actions.push(AnalystAction::Name { actor: id, name });
    }
    if let Some(note) = body.note {
        actions.push(AnalystAction::Annotate { actor: id, note });
    }
    if actions.is_empty() {
        return Err(ApiError::invalid_field(
            "name",
            "give a name, a note or both",
        ));
    }
    let (before, mut expect) = precondition(&ctx, id, &if_match).await?;
    audit_plan(&ctx, id, &before, &actions, &body.reason).await?;
    let p = port(&ctx)?;
    let author = ctx.principal().id.clone();
    let mut outcomes = Vec::new();
    for action in actions {
        let out = p
            .apply(AnalystOp {
                author: author.clone(),
                reason: body.reason.clone(),
                action,
                context: id,
                expect_revision: expect,
            })
            .await
            .map_err(op_error)?;
        expect = out.actors.first().map(|a| a.revision);
        outcomes.push(out);
    }
    Ok(respond(outcomes))
}

async fn apply_one(
    ctx: &Ctx,
    id: ActorId,
    if_match: &IfMatch,
    action: AnalystAction,
    reason: String,
) -> Result<Response, ApiError> {
    let (before, expect) = precondition(ctx, id, if_match).await?;
    audit_plan(ctx, id, &before, std::slice::from_ref(&action), &reason).await?;
    let out = port(ctx)?
        .submit(AnalystOp {
            author: ctx.principal().id.clone(),
            reason,
            action,
            context: id,
            expect_revision: expect,
        })
        .await
        .map_err(op_error)?;
    Ok(submitted(out))
}

async fn merge_actors(
    ctx: Ctx,
    if_match: IfMatch,
    ApiPath(id): ApiPath<ActorId>,
    ApiJson(body): ApiJson<MergeActors>,
) -> Result<Response, ApiError> {
    check_reason(&body.reason)?;
    if body.actors.is_empty() || body.actors.len() > MAX_MERGE {
        return Err(ApiError::invalid_field("actors", "1 to 50 actors"));
    }
    let action = AnalystAction::Merge {
        survivor: id,
        absorbed: body.actors,
    };
    apply_one(&ctx, id, &if_match, action, body.reason).await
}

async fn split_actor(
    ctx: Ctx,
    if_match: IfMatch,
    ApiPath(id): ApiPath<ActorId>,
    ApiJson(body): ApiJson<SplitActor>,
) -> Result<Response, ApiError> {
    check_reason(&body.reason)?;
    if body.sources.is_empty() || body.sources.len() > MAX_SPLIT {
        return Err(ApiError::invalid_field("sources", "1 to 1000 sources"));
    }
    for s in &body.sources {
        check_source("sources", s)?;
    }
    if let Some(name) = &body.name {
        check_text("name", name, 1, MAX_NAME, false)?;
    }
    let action = AnalystAction::Split {
        actor: id,
        sources: body.sources,
        new_actor: None,
        name: body.name,
    };
    apply_one(&ctx, id, &if_match, action, body.reason).await
}

async fn pin_sources(
    ctx: Ctx,
    if_match: IfMatch,
    ApiPath(id): ApiPath<ActorId>,
    ApiJson(body): ApiJson<PinSources>,
) -> Result<Response, ApiError> {
    check_reason(&body.reason)?;
    check_source("a", &body.a)?;
    check_source("b", &body.b)?;
    let action = match body.mode {
        PinMode::Together => AnalystAction::PinTogether {
            a: body.a,
            b: body.b,
        },
        PinMode::Apart => AnalystAction::PinApart {
            a: body.a,
            b: body.b,
        },
    };
    apply_one(&ctx, id, &if_match, action, body.reason).await
}

async fn list_operations(
    ctx: Ctx,
    ApiPath(id): ApiPath<ActorId>,
    ListReq(req): ListReq,
) -> Result<Response, ApiError> {
    let p = port(&ctx)?;
    if p.actor(id).await?.is_none() {
        return Err(ApiError::not_found("actor"));
    }
    let source: Arc<dyn ListSource<ActorOperation>> = Arc::new(
        move |q: ListQuery| -> BoxFuture<'static, Result<PageOut<ActorOperation>, ApiError>> {
            let p = p.clone();
            Box::pin(async move { Ok(p.operations(&q, Some(id)).await?) })
        },
    );
    ctx.list(req, source).await
}

async fn undo_operation(
    ctx: Ctx,
    ApiPath(op): ApiPath<ActorOpId>,
    ApiJson(body): ApiJson<UndoOperation>,
) -> Result<Response, ApiError> {
    check_reason(&body.reason)?;
    let p = port(&ctx)?;
    let before = match p.operation(op).await? {
        Some(current) => serde_json::to_value(&current).unwrap_or_default(),
        None => match p.cluster_operation(op).await? {
            Some(queued) => serde_json::to_value(&queued).unwrap_or_default(),
            None => return Err(ApiError::not_found("operation")),
        },
    };
    ctx.audit(
        AuditEvent::object("actor_operation", op)
            .before(&before)
            .after(&json!({"undo": op, "reason": body.reason})),
    )
    .await?;
    match p
        .submit_undo(op, &ctx.principal().id, &body.reason)
        .await
        .map_err(op_error)?
    {
        Submission::Applied(out) => {
            let result = OperationResult {
                operations: vec![out.operation],
                actors: out.actors,
            };
            Ok((StatusCode::OK, axum::Json(result)).into_response())
        }
        Submission::Queued(q) => Ok(queued(q)),
    }
}

async fn list_campaigns(ctx: Ctx, ListReq(req): ListReq) -> Result<Response, ApiError> {
    let p = port(&ctx)?;
    let source: Arc<dyn ListSource<CampaignSummary>> = Arc::new(
        move |q: ListQuery| -> BoxFuture<'static, Result<PageOut<CampaignSummary>, ApiError>> {
            let p = p.clone();
            Box::pin(async move { Ok(p.list_campaigns(&q).await?) })
        },
    );
    ctx.list(req, source).await
}

async fn get_campaign(
    ctx: Ctx,
    ApiPath(id): ApiPath<CampaignId>,
) -> Result<axum::Json<Campaign>, ApiError> {
    port(&ctx)?
        .campaign(id)
        .await?
        .map(axum::Json)
        .ok_or_else(|| ApiError::not_found("campaign"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use rsh_base::TestEnv;
    use rsh_core::Timestamp;

    fn facts(source: &str, at: i64) -> SourceFacts {
        SourceFacts {
            source: source.into(),
            first_seen: Timestamp::from_unix_seconds(at)
                .unwrap_or(Timestamp::now(&TestEnv::default())),
            last_seen: Timestamp::from_unix_seconds(at + 60)
                .unwrap_or(Timestamp::now(&TestEnv::default())),
            class: None,
            addresses: Vec::new(),
            networks: Vec::new(),
            autonomous_systems: Vec::new(),
            hosting: Vec::new(),
            fingerprints: Vec::new(),
            tools: vec!["tool-a".into()],
            decoys: Vec::new(),
            products: Vec::new(),
            vulns: Vec::new(),
            techniques: Vec::new(),
            honeytokens_taken: Vec::new(),
            honeytokens_used: Vec::new(),
            intel_refs: Vec::new(),
            sessions: 2,
        }
    }

    fn port() -> (MemoryClusterPort, ActorId, ActorId) {
        let p = MemoryClusterPort::new(Arc::new(TestEnv::new(1_767_225_600, 3)));
        let a = p
            .insert_actor(store::ActorSeed {
                id: None,
                name: None,
                cohesion: None,
                review_required: false,
                sources: vec![
                    facts("ip:203.0.113.1", 1_767_225_600),
                    facts("ip:203.0.113.2", 1_767_225_700),
                ],
            })
            .unwrap();
        let b = p
            .insert_actor(store::ActorSeed {
                id: None,
                name: None,
                cohesion: None,
                review_required: false,
                sources: vec![facts("ip:198.51.100.7", 1_767_225_800)],
            })
            .unwrap();
        (p, a, b)
    }

    fn op(action: AnalystAction, context: ActorId) -> AnalystOp {
        AnalystOp {
            author: "u".into(),
            reason: "r".into(),
            action,
            context,
            expect_revision: None,
        }
    }

    #[tokio::test]
    async fn merge_split_pin_and_undo_restore_exactly() {
        let (p, a, b) = port();
        let before_a = p.members(a).unwrap();
        let m = p
            .apply(op(
                AnalystAction::Merge {
                    survivor: a,
                    absorbed: vec![b],
                },
                a,
            ))
            .await
            .unwrap();
        assert_eq!(p.actor_of("ip:198.51.100.7"), Some(a));
        assert_eq!(m.actors.len(), 2);
        assert_eq!(m.actors[1].status, ActorStatus::Merged);
        // A split across the merge's pin conflicts and names the merge.
        let e = p
            .apply(op(
                AnalystAction::Split {
                    actor: a,
                    sources: vec!["ip:198.51.100.7".into()],
                    new_actor: None,
                    name: None,
                },
                a,
            ))
            .await
            .unwrap_err();
        assert!(matches!(e, ClusterOpError::Conflict { op: Some(o), .. } if o == m.operation.id));
        p.undo(m.operation.id, "u", "wrong").await.unwrap();
        assert_eq!(p.members(a).unwrap(), before_a);
        assert_eq!(p.actor_of("ip:198.51.100.7"), Some(b));
        // Undo twice conflicts.
        assert!(matches!(
            p.undo(m.operation.id, "u", "again").await,
            Err(ClusterOpError::Conflict { .. })
        ));
        // Pin apart inside one actor moves the second source out; undo brings it back.
        let pa = p
            .apply(op(
                AnalystAction::PinApart {
                    a: "ip:203.0.113.1".into(),
                    b: "ip:203.0.113.2".into(),
                },
                a,
            ))
            .await
            .unwrap();
        assert_ne!(p.actor_of("ip:203.0.113.2"), Some(a));
        // Merging the two parts now contradicts the pin.
        let child = p.actor_of("ip:203.0.113.2").unwrap();
        let e = p
            .apply(op(
                AnalystAction::Merge {
                    survivor: a,
                    absorbed: vec![child],
                },
                a,
            ))
            .await
            .unwrap_err();
        assert!(matches!(e, ClusterOpError::Conflict { op: Some(o), .. } if o == pa.operation.id));
        p.undo(pa.operation.id, "u", "undo pin").await.unwrap();
        assert_eq!(p.actor_of("ip:203.0.113.2"), Some(a));
        let d = p.actor(child).await.unwrap().unwrap();
        assert_eq!(d.summary.status, ActorStatus::Retired);
    }

    #[tokio::test]
    async fn stale_revision_and_later_operation_block() {
        let (p, a, _) = port();
        let mut o = op(
            AnalystAction::Name {
                actor: a,
                name: Some("n".into()),
            },
            a,
        );
        o.expect_revision = Some(99);
        assert_eq!(p.apply(o).await.unwrap_err(), ClusterOpError::Stale);
        let n1 = p
            .apply(op(
                AnalystAction::Name {
                    actor: a,
                    name: Some("one".into()),
                },
                a,
            ))
            .await
            .unwrap();
        let n2 = p
            .apply(op(
                AnalystAction::Annotate {
                    actor: a,
                    note: "x".into(),
                },
                a,
            ))
            .await
            .unwrap();
        let e = p.undo(n1.operation.id, "u", "r").await.unwrap_err();
        assert!(matches!(e, ClusterOpError::Conflict { op: Some(o), .. } if o == n2.operation.id));
        p.undo(n2.operation.id, "u", "r").await.unwrap();
        p.undo(n1.operation.id, "u", "r").await.unwrap();
        let d = p.actor(a).await.unwrap().unwrap();
        assert_eq!(d.summary.name, None);
        assert!(d.notes.is_empty());
    }

    #[test]
    fn text_checks() {
        assert!(check_text("f", "ok", 1, 10, false).is_ok());
        assert!(check_text("f", "   ", 1, 10, false).is_err());
        assert!(check_text("f", "a\u{0}", 1, 10, false).is_err());
        assert!(check_text("f", "a\nb", 1, 10, true).is_ok());
        assert!(check_source("s", "ip:203.0.113.1").is_ok());
        assert!(check_source("s", "a b").is_err());
        assert!(check_source("s", "").is_err());
    }
}
