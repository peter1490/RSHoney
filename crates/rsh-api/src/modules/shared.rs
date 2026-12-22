//! Shapes shared by modules: stored records with metadata, served views with revision and
//! entity tag, and helpers to answer list requests from a repository.

use std::sync::Arc;

use axum::response::{IntoResponse, Response};
use http::StatusCode;
use rsh_base::BoxFuture;
use schemars::JsonSchema;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

use crate::app::{ApiJson, ApiPath, Ctx, ListReq, Registrar, tagged};
use crate::audit::AuditEvent;
use crate::authz::{Access, Permission};
use crate::contract::Op;
use crate::error::{ApiError, ErrorCode};
use crate::etag::{IfMatch, RecordMeta, ViewMeta, etag};
use crate::list::export::ListSource;
use crate::list::{FieldSet, ListQuery, ListSpec, NoParams, PageOut};
use crate::modules::fleet::state as fleet_state;
use crate::store::{MemoryRepository, Repository, Versioned};

/// A stored resource: its specification and who created and changed it.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Stored<S> {
    /// Specification.
    pub spec: S,
    /// Metadata.
    pub meta: RecordMeta,
}

/// A resource as served. Filter fields point into this shape (`/spec/…`, `/meta/…`), which is
/// also the stored shape, so filters and exports agree.
#[derive(Clone, Debug, Serialize, JsonSchema)]
#[schemars(rename = "{S}View")]
pub struct View<S> {
    /// Identifier.
    pub id: String,
    /// Specification.
    pub spec: S,
    /// Revision, entity tag, creation and change.
    pub meta: ViewMeta,
}

impl<S: Clone> View<S> {
    /// The view of a stored value.
    pub fn of(kind: &str, id: &str, v: &Versioned<Stored<S>>) -> Self {
        Self {
            id: id.to_owned(),
            spec: v.value.spec.clone(),
            meta: ViewMeta::of(&v.value.meta, kind, id, v.revision),
        }
    }
}

/// A list source over a repository, mapping each stored value to its served form.
pub fn repo_source<V, T>(
    repo: Arc<dyn Repository<V>>,
    map: impl Fn(String, Versioned<V>) -> T + Send + Sync + 'static,
) -> Arc<dyn ListSource<T>>
where
    V: Send + Sync + 'static,
    T: Send + 'static,
{
    let map = Arc::new(map);
    Arc::new(
        move |q: ListQuery| -> BoxFuture<'static, Result<PageOut<T>, ApiError>> {
            let repo = repo.clone();
            let map = map.clone();
            Box::pin(async move {
                let page = repo.list(&q).await?;
                Ok(page.map(|(id, v)| map(id, v)))
            })
        },
    )
}

/// A stored resource managed through the generic handlers below.
pub trait Resource: Clone + Serialize + DeserializeOwned + Send + Sync + 'static {
    /// Kind name (audit objects, entity tags).
    const KIND: &'static str;
    /// Whether some callers may see a value they may not change (`not_owner` is then declared).
    const OWNER_SCOPED: bool = false;
    /// Storage key.
    fn key(&self) -> String;
    /// Filterable fields (pointers into [`View`]).
    fn fields() -> &'static FieldSet;
    /// Fills server-assigned parts of a new resource (identifier).
    fn prepare_new(&mut self, _ctx: &Ctx) {}
    /// Most values of this kind a creation may bring the repository to.
    const LIMIT: Option<usize> = None;
    /// Rewrites a body in the one form it is stored in, before it is checked. What it cannot
    /// read it leaves for [`Resource::validate`] to refuse.
    fn canonicalise(&mut self) {}
    /// Checks a resource before it is written.
    fn validate(&self, _ctx: &Ctx) -> Result<(), ApiError> {
        Ok(())
    }
    /// Checks a new resource (fields a creation may not set).
    fn check_new(&self, _ctx: &Ctx) -> Result<(), ApiError> {
        Ok(())
    }
    /// Checks a change from `old` (fields that need another permission or an approval).
    fn check_change(&self, _old: &Self, _ctx: &Ctx) -> Result<(), ApiError> {
        Ok(())
    }
    /// Removes what the caller may not see.
    fn redact(self, _ctx: &Ctx) -> Self {
        self
    }
    /// Whether `principal` may see a stored value (owner-scoped resources override this).
    fn visible_to(_stored: &Stored<Self>, _principal: &str) -> bool {
        true
    }
    /// Whether `principal` may change or delete a stored value.
    fn writable_by(_stored: &Stored<Self>, _principal: &str) -> bool {
        true
    }
    /// Whether [`Resource::check_applicable`] can refuse, so that the contract says so.
    const MAY_BE_NOT_CONFIGURED: bool = false;
    /// What the contract says of creating and replacing one: who acts on it, when that is not
    /// what the caller would expect.
    const WRITE_NOTE: &'static str = "";
    /// Refuses a creation or replacement that nothing would act on (`not_configured`).
    fn check_applicable(_ctx: &Ctx) -> Result<(), ApiError> {
        Ok(())
    }
    /// Refuses a creation or replacement that the running components could not act on as
    /// written. Called after [`Resource::validate`].
    fn check_reachable<'a>(&'a self, _ctx: &'a Ctx) -> BoxFuture<'a, Result<(), ApiError>> {
        Box::pin(async { Ok(()) })
    }
    /// For a resource that another component has to load before it has any effect: whether
    /// that component runs each of these stored revisions (served as `enforced`). `None` for
    /// every other resource.
    fn enforced<'a>(
        _ctx: &'a Ctx,
        _items: &'a [(String, Versioned<Stored<Self>>)],
    ) -> BoxFuture<'a, Option<Vec<bool>>> {
        Box::pin(async { None })
    }
    /// For a resource the running engines load: why they refuse what the console holds now
    /// (served as `refused`). The type's view declares it.
    fn refused(_ctx: &Ctx) -> BoxFuture<'_, Option<String>> {
        Box::pin(async { None })
    }
    /// What a creation or replacement just made true that its author should know although it
    /// is accepted; served as `warning` on that answer only. The type's view declares it.
    fn written_warning<'a>(&'a self, _ctx: &'a Ctx) -> BoxFuture<'a, Option<String>> {
        Box::pin(async { None })
    }
    /// Refuses deletion while referenced, and does what has to happen before it.
    fn before_delete<'a>(_ctx: &'a Ctx, _key: &'a str) -> BoxFuture<'a, Result<(), ApiError>> {
        Box::pin(async { Ok(()) })
    }
    /// Whether a deletion that passed its checks is finished when its request is cut off:
    /// the store may commit a write nobody waits for, and what follows it would be lost.
    const DELETE_OUTLIVES_REQUEST: bool = false;
    /// What follows a stored deletion; it cannot undo it.
    fn after_delete<'a>(_ctx: &'a Ctx, _key: &'a str) -> BoxFuture<'a, ()> {
        Box::pin(async {})
    }
    /// What has to happen before a replacement is stored, for what the change takes away.
    fn before_replace<'a>(_ctx: &'a Ctx, _next: &'a Self) -> BoxFuture<'a, Result<(), ApiError>> {
        Box::pin(async { Ok(()) })
    }
    /// What follows a stored replacement; it cannot undo it.
    fn after_replace<'a>(_ctx: &'a Ctx, _old: &'a Self, _new: &'a Self) -> BoxFuture<'a, ()> {
        Box::pin(async {})
    }
}

/// The repository port of `R`.
pub fn repo_of<R: Resource>(ctx: &Ctx) -> Result<Arc<dyn Repository<Stored<R>>>, ApiError> {
    ctx.port::<dyn Repository<Stored<R>>>()
}

/// Refuses one more value of a kind of which `held` are stored and at most `max` are taken.
pub fn check_room(held: usize, max: usize, kind: &str) -> Result<(), ApiError> {
    if held >= max {
        return Err(ApiError::new(ErrorCode::PolicyViolation).detail(format!(
            "at most {max} {kind} entries are taken: remove one first"
        )));
    }
    Ok(())
}

/// The in-memory default repository of `R`.
pub fn memory_repo<R: Resource>(capacity: usize) -> Arc<dyn Repository<Stored<R>>> {
    Arc::new(MemoryRepository::<Stored<R>>::new(capacity))
}

/// The served form of a stored record: without what the caller may not see.
pub fn view<R: Resource>(ctx: &Ctx, id: &str, v: &Versioned<Stored<R>>) -> View<R> {
    let mut out = View::of(R::KIND, id, v);
    out.spec = out.spec.redact(ctx);
    out
}

/// A [`View`] with what the server knows beyond the stored record.
#[derive(Serialize)]
struct Served<S> {
    #[serde(flatten)]
    view: View<S>,
    #[serde(skip_serializing_if = "Option::is_none")]
    enforced: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    refused: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    warning: Option<String>,
}

async fn served<R: Resource>(
    ctx: &Ctx,
    items: Vec<(String, Versioned<Stored<R>>)>,
) -> Vec<Served<R>> {
    let enforced = R::enforced(ctx, &items).await;
    let refused = R::refused(ctx).await;
    items
        .iter()
        .enumerate()
        .map(|(i, (id, v))| Served {
            view: view(ctx, id, v),
            enforced: enforced.as_ref().map(|e| e.get(i) == Some(&true)),
            refused: refused.clone(),
            warning: None,
        })
        .collect()
}

/// The response that serves one stored value.
async fn one<R: Resource>(
    ctx: &Ctx,
    status: StatusCode,
    key: String,
    v: Versioned<Stored<R>>,
) -> Result<Response, ApiError> {
    answer(ctx, status, key, v, None).await
}

/// [`one`] for a value just written, with what is worth telling its author.
async fn written<R: Resource>(
    ctx: &Ctx,
    status: StatusCode,
    key: String,
    v: Versioned<Stored<R>>,
) -> Result<Response, ApiError> {
    let warning = v.value.spec.written_warning(ctx).await;
    answer(ctx, status, key, v, warning).await
}

async fn answer<R: Resource>(
    ctx: &Ctx,
    status: StatusCode,
    key: String,
    v: Versioned<Stored<R>>,
    warning: Option<String>,
) -> Result<Response, ApiError> {
    let mut out = served(ctx, vec![(key, v)])
        .await
        .pop()
        .ok_or_else(ApiError::internal)?;
    out.warning = warning;
    Ok(tagged(status, &out.view.meta.etag, &out))
}

/// Loads `key` or 404 (also when the caller may not see it).
pub async fn load<R: Resource>(ctx: &Ctx, key: &str) -> Result<Versioned<Stored<R>>, ApiError> {
    repo_of::<R>(ctx)?
        .get(key)
        .await?
        .filter(|v| R::visible_to(&v.value, &ctx.principal().id))
        .ok_or_else(|| ApiError::not_found(R::KIND))
}

/// Loads `key` for a change: 404 when invisible, 403 `not_owner` when read-only to the caller.
pub async fn load_for_write<R: Resource>(
    ctx: &Ctx,
    key: &str,
) -> Result<Versioned<Stored<R>>, ApiError> {
    let v = load::<R>(ctx, key).await?;
    if !R::writable_by(&v.value, &ctx.principal().id) {
        return Err(ApiError::new(ErrorCode::NotOwner));
    }
    Ok(v)
}

/// `GET` collection.
pub async fn list_resources<R: Resource>(
    ctx: Ctx,
    ListReq(req): ListReq,
) -> Result<Response, ApiError> {
    let c2 = ctx.clone();
    let me = ctx.principal().id.clone();
    let repo = repo_of::<R>(&ctx)?;
    // Owner-scoped resources: rows the caller may not see are dropped from each page (pages
    // can then be shorter than `limit`; the cursor stays valid).
    let source: Arc<dyn ListSource<Served<R>>> = Arc::new(
        move |q: ListQuery| -> BoxFuture<'static, Result<PageOut<Served<R>>, ApiError>> {
            let repo = repo.clone();
            let c3 = c2.clone();
            let me = me.clone();
            Box::pin(async move {
                let page = repo.list(&q).await?;
                let visible = page
                    .items
                    .into_iter()
                    .filter(|(_, v)| R::visible_to(&v.value, &me))
                    .collect();
                Ok(PageOut {
                    items: served(&c3, visible).await,
                    next: page.next,
                    total: None,
                })
            })
        },
    );
    ctx.list(req, source).await
}

/// `GET` one.
pub async fn get_resource<R: Resource>(
    ctx: Ctx,
    ApiPath(key): ApiPath<String>,
) -> Result<Response, ApiError> {
    let v = load::<R>(&ctx, &key).await?;
    one(&ctx, StatusCode::OK, key, v).await
}

/// `POST` collection.
pub async fn create_resource<R: Resource>(
    ctx: Ctx,
    ApiJson(mut spec): ApiJson<R>,
) -> Result<Response, ApiError> {
    R::check_applicable(&ctx)?;
    spec.prepare_new(&ctx);
    spec.canonicalise();
    spec.check_new(&ctx)?;
    spec.validate(&ctx)?;
    spec.check_reachable(&ctx).await?;
    let key = spec.key();
    let repo = repo_of::<R>(&ctx)?;
    if repo.get(&key).await?.is_some() {
        return Err(ApiError::new(ErrorCode::AlreadyExists));
    }
    if let Some(max) = R::LIMIT {
        check_room(repo.scan_readable(max).await?.len(), max, R::KIND)?;
    }
    let stored = Stored {
        spec,
        meta: RecordMeta::new(ctx.now(), &ctx.principal().id),
    };
    ctx.audit_write(AuditEvent::object(R::KIND, &key).after(&stored))
        .await?;
    let v = repo.insert(&key, stored).await?;
    written(&ctx, StatusCode::CREATED, key, v).await
}

/// `PUT` one (with `If-Match`).
pub async fn replace_resource<R: Resource>(
    ctx: Ctx,
    if_match: IfMatch,
    ApiPath(key): ApiPath<String>,
    ApiJson(spec): ApiJson<R>,
) -> Result<Response, ApiError> {
    let v = replace_stored::<R>(&ctx, if_match, &key, spec).await?;
    written(&ctx, StatusCode::OK, key, v).await
}

/// The write of a `PUT`: checks, audit and compare-and-swap; returns the stored record.
pub async fn replace_stored<R: Resource>(
    ctx: &Ctx,
    if_match: IfMatch,
    key: &str,
    mut spec: R,
) -> Result<Versioned<Stored<R>>, ApiError> {
    R::check_applicable(ctx)?;
    spec.canonicalise();
    let current = load_for_write::<R>(ctx, key).await?;
    if_match.check(&etag(R::KIND, key, current.revision))?;
    if spec.key() != key {
        return Err(ApiError::invalid_field(
            "id",
            "the identifier cannot change",
        ));
    }
    spec.check_change(&current.value.spec, ctx)?;
    spec.validate(ctx)?;
    spec.check_reachable(ctx).await?;
    R::before_replace(ctx, &spec).await?;
    let mut next = Stored {
        spec,
        meta: current.value.meta.clone(),
    };
    next.meta.touch(ctx.now(), &ctx.principal().id);
    ctx.audit_write(
        AuditEvent::object(R::KIND, key)
            .before(&current.value)
            .after(&next),
    )
    .await?;
    let v = repo_of::<R>(ctx)?
        .update(key, current.revision, next)
        .await?;
    R::after_replace(ctx, &current.value.spec, &v.value.spec).await;
    Ok(v)
}

/// `DELETE` one (with `If-Match`).
pub async fn delete_resource<R: Resource>(
    ctx: Ctx,
    if_match: IfMatch,
    ApiPath(key): ApiPath<String>,
) -> Result<Response, ApiError> {
    let current = load_for_write::<R>(&ctx, &key).await?;
    if_match.check(&etag(R::KIND, &key, current.revision))?;
    R::before_delete(&ctx, &key).await?;
    let delete = delete_stored::<R>(ctx, key, current);
    if R::DELETE_OUTLIVES_REQUEST {
        fleet_state::outlive(delete).await??;
    } else {
        delete.await?;
    }
    Ok(StatusCode::NO_CONTENT.into_response())
}

/// The write of a `DELETE` and what follows it.
async fn delete_stored<R: Resource>(
    ctx: Ctx,
    key: String,
    current: Versioned<Stored<R>>,
) -> Result<(), ApiError> {
    ctx.audit_write(AuditEvent::object(R::KIND, &key).before(&current.value))
        .await?;
    repo_of::<R>(&ctx)?.delete(&key, current.revision).await?;
    // What the write did not take with it: in a task of its own, nothing else would.
    ctx.flush_audit().await?;
    R::after_delete(&ctx, &key).await;
    Ok(())
}

/// Registers list, get, create, replace and delete for `R` under `base` and `item`.
#[allow(clippy::too_many_arguments)]
pub fn crud<R: Resource, M: JsonSchema>(
    r: &mut Registrar,
    base: &'static str,
    item: &'static str,
    ids: [&'static str; 5],
    noun: [&'static str; 5],
    read: Permission,
    write: Permission,
    default_sort: &'static str,
) {
    crud_served::<R, M, View<M>>(r, base, item, ids, noun, read, write, default_sort);
}

/// [`crud`] for a resource served as `Out` rather than [`View<M>`] (the schema only: the
/// handlers add what [`Resource::enforced`] says).
#[allow(clippy::too_many_arguments)]
pub fn crud_served<R: Resource, M: JsonSchema, Out: JsonSchema>(
    r: &mut Registrar,
    base: &'static str,
    item: &'static str,
    ids: [&'static str; 5],
    noun: [&'static str; 5],
    read: Permission,
    write: Permission,
    default_sort: &'static str,
) {
    let spec = ListSpec {
        fields: R::fields,
        default_sort,
    };
    let owned: &[ErrorCode] = if R::OWNER_SCOPED {
        &[ErrorCode::NotOwner]
    } else {
        &[]
    };
    r.add(
        Op::get(base, ids[0], Access::Permission(read))
            .summary(noun[0])
            .list::<Out, NoParams>(spec),
        list_resources::<R>,
    );
    let refusable: &[ErrorCode] = if R::MAY_BE_NOT_CONFIGURED {
        &[ErrorCode::NotConfigured]
    } else {
        &[]
    };
    r.add(
        Op::post(base, ids[1], Access::Permission(write))
            .summary(noun[1])
            .describe(R::WRITE_NOTE)
            .body::<M>()
            .ok::<Out>(201, "Created.")
            .etag()
            .errors(&[ErrorCode::AlreadyExists, ErrorCode::PolicyViolation])
            .errors(refusable),
        create_resource::<R>,
    );
    r.add(
        Op::get(item, ids[2], Access::Permission(read))
            .summary(noun[2])
            .path_param::<String>("id", "Identifier.")
            .ok::<Out>(200, "The resource.")
            .etag(),
        get_resource::<R>,
    );
    r.add(
        Op::put(item, ids[3], Access::Permission(write))
            .summary(noun[3])
            .describe(R::WRITE_NOTE)
            .path_param::<String>("id", "Identifier.")
            .if_match()
            .body::<M>()
            .ok::<Out>(200, "Replaced.")
            .etag()
            .errors(&[ErrorCode::PolicyViolation, ErrorCode::ApprovalRequired])
            .errors(owned)
            .errors(refusable),
        replace_resource::<R>,
    );
    r.add(
        Op::delete(item, ids[4], Access::Permission(write))
            .summary(noun[4])
            .path_param::<String>("id", "Identifier.")
            .if_match()
            .no_content("Deleted.")
            .error(ErrorCode::InUse)
            .errors(owned),
        delete_resource::<R>,
    );
}
