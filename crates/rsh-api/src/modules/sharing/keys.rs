//! Feed keys and the plain list a firewall polls.
//!
//! A key reads the list of **one** feed and nothing else: the ordinary authenticator does not
//! know it, and the list route accepts no other credential. It is shown once, stored as a
//! SHA-256, expires, and can be revoked. A firewall sends it as `Authorization: Bearer` or as
//! the password of HTTP Basic authentication (the user name is ignored); it is never taken from
//! the query string, which proxies and access logs keep.
//!
//! A revoked or expired key is answered `401`: products that poll a list usually keep the last
//! one they read when a fetch fails, so unblocking is done by withdrawing entries (or deleting
//! the feed, after which its keys read an empty list), not by revoking the key.

use std::collections::BTreeSet;
use std::sync::{Arc, LazyLock};
use std::time::Duration;

use axum::Extension;
use axum::response::{IntoResponse, Response};
use base64::Engine;
use http::header::{AUTHORIZATION, CACHE_CONTROL, CONTENT_TYPE, ETAG, IF_NONE_MATCH};
use http::{HeaderMap, HeaderValue, StatusCode};
use rsh_core::{Sha256Digest, Timestamp};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};

use super::model::{IndicatorKind, PublicationState};
use super::serve::{MAX_SERVED, Suppression, plain_list};
use super::{PUBLISH, check_text, engine, find_feed, pipeline, port_down};
use crate::app::{ApiJson, ApiPath, ApiQuery, AppState, Ctx, ListReq, Registrar, tagged};
use crate::audit::{AuditEvent, AuditOutcome};
use crate::auth::secret::{
    FEED_KEY_PREFIX, digest_eq, format_token, hash_secret, new_secret, split_token,
};
use crate::auth::{Principal, PrincipalKind};
use crate::authz::Access;
use crate::contract::Op;
use crate::error::{ApiError, ErrorCode};
use crate::etag::etag;
use crate::ids::{FeedId, FeedKeyId};
use crate::list::{FieldSet, Filter, ListQuery, ListSpec, NoParams, PageOut};
use crate::store::{Repository, StoreError, Versioned};

/// Most keys kept over all feeds, revoked and expired ones included.
pub const MAX_FEED_KEYS: usize = 10_000;
/// Most usable keys of one feed.
pub const MAX_KEYS_PER_FEED: usize = 20;
/// Lifetime of a key when none is asked for.
pub const DEFAULT_KEY_LIFETIME: Duration = Duration::from_secs(90 * 86_400);
/// How often the last use of a key is written.
const TOUCH_INTERVAL: Duration = Duration::from_secs(60);
/// Longest `Authorization` value read.
const MAX_AUTHORIZATION: usize = 1024;

/// A stored feed key (the secret itself is never stored).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FeedKey {
    /// Identifier.
    pub id: FeedKeyId,
    /// The feed it reads.
    pub feed_id: FeedId,
    /// Which consumer holds it.
    pub name: String,
    /// SHA-256 of the secret.
    pub secret_sha256: Sha256Digest,
    /// Who created it.
    pub created_by: String,
    /// Creation time.
    pub created_at: Timestamp,
    /// Expiry.
    pub expires_at: Timestamp,
    /// Last use.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_used_at: Option<Timestamp>,
    /// Source address of the last use.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_used_from: Option<String>,
    /// Revocation time.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revoked_at: Option<Timestamp>,
    /// Who revoked it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revoked_by: Option<String>,
}

impl FeedKey {
    fn usable(&self, now: Timestamp) -> bool {
        self.revoked_at.is_none() && now < self.expires_at
    }
}

/// A feed key as served (never the secret or its hash).
#[derive(Clone, Debug, Serialize, Deserialize, JsonSchema)]
pub struct FeedKeyView {
    /// Identifier.
    pub id: FeedKeyId,
    /// The feed it reads.
    pub feed_id: FeedId,
    /// Which consumer holds it.
    pub name: String,
    /// Who created it.
    pub created_by: String,
    /// Creation time.
    pub created_at: Timestamp,
    /// Expiry.
    pub expires_at: Timestamp,
    /// Last use (written at most once a minute).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_used_at: Option<Timestamp>,
    /// Source address of the last use.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_used_from: Option<String>,
    /// Revocation time.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revoked_at: Option<Timestamp>,
    /// Who revoked it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revoked_by: Option<String>,
    /// Revision.
    pub revision: u64,
    /// Entity tag.
    pub etag: String,
}

impl FeedKeyView {
    fn of(v: Versioned<FeedKey>) -> Self {
        let k = v.value;
        Self {
            etag: etag("feed_key", &k.id.to_string(), v.revision),
            revision: v.revision,
            id: k.id,
            feed_id: k.feed_id,
            name: k.name,
            created_by: k.created_by,
            created_at: k.created_at,
            expires_at: k.expires_at,
            last_used_at: k.last_used_at,
            last_used_from: k.last_used_from,
            revoked_at: k.revoked_at,
            revoked_by: k.revoked_by,
        }
    }
}

/// A new feed key.
#[derive(Clone, Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct NewFeedKey {
    /// Which consumer will hold it (1–200 characters).
    pub name: String,
    /// Expiry (default: 90 days; at most the longest API-key lifetime).
    #[serde(default)]
    pub expires_at: Option<Timestamp>,
}

/// A created key with its token, shown once.
#[derive(Serialize, JsonSchema)]
pub struct CreatedFeedKey {
    /// The token. It cannot be read again.
    pub token: String,
    /// The key.
    pub key: FeedKeyView,
}

/// Which part of the list to serve.
#[derive(Debug, Default, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PlainListParams {
    /// Comma-separated indicator kinds (`address,network`); default: all the feed carries.
    #[serde(default)]
    pub kind: Option<String>,
}

/// The feed a request's key reads (set by the middleware).
#[derive(Clone, Copy, Debug)]
pub struct FeedScope(pub FeedId);

fn challenge(code: ErrorCode, detail: &'static str) -> ApiError {
    ApiError::new(code).detail(detail).header(
        http::header::WWW_AUTHENTICATE,
        HeaderValue::from_static("Basic realm=\"feed\", charset=\"UTF-8\""),
    )
}

/// The token of a request: a bearer token, or the password of Basic authentication.
fn presented(headers: &HeaderMap) -> Option<String> {
    let mut values = headers.get_all(AUTHORIZATION).iter();
    let value = values.next()?;
    if values.next().is_some() || value.len() > MAX_AUTHORIZATION {
        return None;
    }
    let (scheme, rest) = value.to_str().ok()?.split_once(' ')?;
    let rest = rest.trim_matches(' ');
    if scheme.eq_ignore_ascii_case("bearer") {
        return Some(rest.to_owned());
    }
    if !scheme.eq_ignore_ascii_case("basic") {
        return None;
    }
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(rest)
        .ok()?;
    let text = String::from_utf8(bytes).ok()?;
    text.split_once(':')
        .map(|(_, password)| password.to_owned())
}

/// Authenticates a feed key. The principal it gives holds no role.
pub(crate) async fn authenticate(
    state: &AppState,
    headers: &HeaderMap,
    now: Timestamp,
    from: Option<&str>,
) -> Result<(Principal, FeedScope), ApiError> {
    let unknown = || challenge(ErrorCode::InvalidToken, "unknown or revoked feed key");
    if !headers.contains_key(AUTHORIZATION) {
        return Err(challenge(
            ErrorCode::Unauthenticated,
            "send the key of this feed as a bearer token or as the Basic password",
        ));
    }
    let token = presented(headers).ok_or_else(unknown)?;
    let (suffix, secret) = split_token(FEED_KEY_PREFIX, &token).ok_or_else(unknown)?;
    let id: FeedKeyId = format!("fky_{suffix}").parse().map_err(|_| unknown())?;
    let repo = state
        .port::<dyn Repository<FeedKey>>()
        .ok_or_else(ApiError::unavailable)?;
    let stored = repo.get(&id.to_string()).await?.ok_or_else(unknown)?;
    if !digest_eq(&stored.value.secret_sha256, &hash_secret(secret))
        || stored.value.revoked_at.is_some()
    {
        return Err(unknown());
    }
    if now >= stored.value.expires_at {
        return Err(challenge(
            ErrorCode::TokenExpired,
            "the feed key has expired",
        ));
    }
    let due = stored
        .value
        .last_used_at
        .and_then(|t| now.duration_since(t))
        .is_none_or(|d| d >= TOUCH_INTERVAL);
    if due {
        let mut next = stored.value.clone();
        next.last_used_at = Some(now);
        next.last_used_from = from.map(|f| crate::error::clip(f, 64));
        match repo.update(&id.to_string(), stored.revision, next).await {
            Ok(_) | Err(StoreError::Conflict { .. } | StoreError::NotFound) => {}
            Err(e) => tracing::warn!(error = %e, "feed key last-use update failed"),
        }
    }
    let mut principal = Principal::anonymous();
    principal.id = format!("feedkey:{id}");
    principal.kind = PrincipalKind::ApiKey;
    principal.display_name = Some(stored.value.name.clone());
    principal.expires_at = Some(stored.value.expires_at);
    Ok((principal, FeedScope(stored.value.feed_id)))
}

fn key_fields() -> &'static FieldSet {
    static SET: LazyLock<FieldSet> = LazyLock::new(|| {
        FieldSet::builder("/id")
            .keyword("id", "/id", "Key identifier.")
            .keyword("feed", "/feed_id", "Feed.")
            .not_exported()
            .text("name", "/name", "Name.")
            .sortable()
            .date("created_at", "/created_at", "Creation time.")
            .sortable()
            .time()
            .date("expires_at", "/expires_at", "Expiry.")
            .sortable()
            .date("last_used_at", "/last_used_at", "Last use.")
            .sortable()
            .build()
    });
    &SET
}

fn keys(ctx: &Ctx) -> Result<Arc<dyn Repository<FeedKey>>, ApiError> {
    ctx.port::<dyn Repository<FeedKey>>()
}

/// Registers the routes.
pub(super) fn register(r: &mut Registrar) {
    r.repository::<FeedKey>("feed_key", MAX_FEED_KEYS);
    let fid = "Feed identifier.";
    r.add(
        Op::get("/api/v1/feeds/{id}/list", "getFeedList", Access::FeedKey)
            .summary("The feed as a plain list")
            .describe(
                "What a firewall or proxy polls: one value per line, sorted, `text/plain`. Only \
                 entries that are not expired, that the feed still carries and that neither the \
                 allow-list as it is now nor a protected range covers, so a withdrawal takes \
                 effect at the next poll. `ETag` changes with the content; `If-None-Match` \
                 answers `304`. A feed that was deleted reads as empty. A feed with more than \
                 100 000 entries is refused (`503`) rather than cut.",
            )
            .path_param::<FeedId>("id", fid)
            .query::<PlainListParams>()
            .ok_media(200, "text/plain", None, "The list.")
            .response_header("ETag", "Entity tag of this content.")
            .empty(304, "The content has the entity tag of `If-None-Match`.")
            .error(ErrorCode::Conflict)
            .no_not_found(),
        get_list,
    );
    r.add(
        Op::get("/api/v1/feeds/{id}/keys", "listFeedKeys", PUBLISH)
            .summary("List the keys of a feed")
            .path_param::<FeedId>("id", fid)
            .list::<FeedKeyView, NoParams>(ListSpec {
                fields: key_fields,
                default_sort: "-created_at",
            }),
        list_keys,
    );
    r.add(
        Op::post("/api/v1/feeds/{id}/keys", "createFeedKey", PUBLISH)
            .summary("Create a key that reads this feed's list")
            .describe(
                "For a firewall or proxy. The key reads `getFeedList` of this feed and nothing \
                 else; the token is in this answer only. People only, and the feed is published \
                 (an external feed: approved by its second person).",
            )
            .path_param::<FeedId>("id", fid)
            .body::<NewFeedKey>()
            .body_example(json!({"name": "edge firewall"}))
            .ok::<CreatedFeedKey>(201, "The key and its token.")
            .etag()
            .errors(&[ErrorCode::HumanRequired, ErrorCode::Conflict]),
        create_key,
    );
    r.add(
        Op::delete("/api/v1/feeds/{id}/keys/{key}", "revokeFeedKey", PUBLISH)
            .summary("Revoke a feed key")
            .path_param::<FeedId>("id", fid)
            .path_param::<FeedKeyId>("key", "Key identifier.")
            .no_content("The key no longer reads the list.")
            .error(ErrorCode::Conflict),
        revoke_key,
    );
}

async fn get_list(
    ctx: Ctx,
    Extension(scope): Extension<FeedScope>,
    ApiPath(id): ApiPath<FeedId>,
    ApiQuery(params): ApiQuery<PlainListParams>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    if scope.0 != id {
        let e = ApiError::new(ErrorCode::Forbidden).detail("this key reads another feed");
        ctx.audit_outcome(AuditOutcome::Denied, None, &e, None)
            .await;
        return Err(e);
    }
    let mut kinds = BTreeSet::new();
    if let Some(text) = &params.kind {
        for k in text.split(',').take(IndicatorKind::ALL.len() + 1) {
            kinds.insert(k.parse::<IndicatorKind>().map_err(|_| {
                ApiError::new(ErrorCode::InvalidParameter).detail("`kind`: unknown indicator kind")
            })?);
        }
    }
    let now = ctx.now();
    let body = match find_feed(&ctx, id).await? {
        // Deleted: an empty list, so that whoever polls it stops blocking what it held.
        None => String::new(),
        Some(v) => {
            let feed = v.value;
            if feed.effective_publication(now) != PublicationState::Active {
                return Err(ApiError::new(ErrorCode::Conflict).detail("this feed is not published"));
            }
            let entries = match (feed.origin, pipeline(&ctx)) {
                (super::model::FeedOrigin::Pipeline, Some(p)) => {
                    p.all(id, MAX_SERVED).await.map_err(port_down)?
                }
                _ => engine(&ctx)?.all(id, MAX_SERVED).await.map_err(port_down)?,
            };
            let Some(entries) = entries else {
                return Err(ApiError::unavailable().detail(format!(
                    "the feed holds more than {MAX_SERVED} entries and is not served cut short"
                )));
            };
            let suppression = Suppression::load(&ctx).await?;
            plain_list(&feed, &entries, &kinds, &suppression, now)
        }
    };
    let digest = hex::encode(Sha256::digest(body.as_bytes()));
    let tag = format!("\"{}\"", digest.get(..32).unwrap_or(&digest));
    let unchanged = headers
        .get_all(IF_NONE_MATCH)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .map(|v| v.trim().trim_start_matches("W/"))
        .any(|v| v == tag || v == "*");
    let mut resp = if unchanged {
        StatusCode::NOT_MODIFIED.into_response()
    } else {
        let mut resp = (StatusCode::OK, body).into_response();
        resp.headers_mut().insert(
            CONTENT_TYPE,
            HeaderValue::from_static("text/plain; charset=utf-8"),
        );
        resp
    };
    let h = resp.headers_mut();
    if let Ok(v) = HeaderValue::from_str(&tag) {
        h.insert(ETAG, v);
    }
    // Every poll asks again: a withdrawn entry is not held on to by a cache.
    h.insert(CACHE_CONTROL, HeaderValue::from_static("private, no-cache"));
    Ok(resp)
}

async fn list_keys(
    ctx: Ctx,
    ApiPath(id): ApiPath<FeedId>,
    ListReq(req): ListReq,
) -> Result<Response, ApiError> {
    let repo = keys(&ctx)?;
    let source: Arc<dyn crate::list::export::ListSource<FeedKeyView>> = Arc::new(
        move |q: ListQuery| -> rsh_base::BoxFuture<'static, Result<PageOut<FeedKeyView>, ApiError>> {
            let repo = repo.clone();
            Box::pin(async move {
                let q = q
                    .clone()
                    .and(Filter::field_equals(q.fields, "feed", &id.to_string()));
                let page = repo.list(&q).await?;
                Ok(page.map(|(_, v)| FeedKeyView::of(v)))
            })
        },
    );
    ctx.list(req, source).await
}

async fn create_key(
    ctx: Ctx,
    ApiPath(id): ApiPath<FeedId>,
    ApiJson(body): ApiJson<NewFeedKey>,
) -> Result<Response, ApiError> {
    if !ctx.principal().is_human() {
        return Err(ApiError::new(ErrorCode::HumanRequired).detail("only a person creates a key"));
    }
    check_text("name", &body.name, 1, 200)?;
    let now = ctx.now();
    let feed = find_feed(&ctx, id)
        .await?
        .ok_or_else(|| ApiError::not_found("feed"))?
        .value;
    if feed.effective_publication(now) != PublicationState::Active {
        return Err(ApiError::new(ErrorCode::Conflict).detail("this feed is not published"));
    }
    let longest = ctx.config().api_key_max_lifetime;
    let expires_at = match body.expires_at {
        Some(t) => t,
        None => now
            .checked_add(DEFAULT_KEY_LIFETIME.min(longest))
            .ok_or_else(ApiError::internal)?,
    };
    if expires_at <= now || expires_at.duration_since(now).is_none_or(|d| d > longest) {
        return Err(ApiError::invalid_field(
            "expires_at",
            format!("in the future, within {} days", longest.as_secs() / 86_400),
        ));
    }
    let repo = keys(&ctx)?;
    let usable = repo
        .scan(MAX_FEED_KEYS)
        .await?
        .iter()
        .filter(|(_, v)| v.value.feed_id == id && v.value.usable(now))
        .count();
    if usable >= MAX_KEYS_PER_FEED {
        return Err(ApiError::new(ErrorCode::Conflict).detail(format!(
            "the feed has {MAX_KEYS_PER_FEED} usable keys; revoke one first"
        )));
    }
    let key_id = FeedKeyId::generate(ctx.env());
    let secret = new_secret(ctx.env());
    let record = FeedKey {
        id: key_id,
        feed_id: id,
        name: body.name.trim().to_owned(),
        secret_sha256: hash_secret(&secret),
        created_by: ctx.principal().id.clone(),
        created_at: now,
        expires_at,
        last_used_at: None,
        last_used_from: None,
        revoked_at: None,
        revoked_by: None,
    };
    ctx.audit_write(
        AuditEvent::object("feed_key", key_id)
            .action("sharing.feed.key.create")
            .detail(json!({"feed": id, "name": record.name, "expires_at": expires_at})),
    )
    .await?;
    let stored = repo.insert(&key_id.to_string(), record).await?;
    let key = FeedKeyView::of(stored);
    let tag = key.etag.clone();
    let out = CreatedFeedKey {
        token: format_token(FEED_KEY_PREFIX, &key_id.to_string(), &secret),
        key,
    };
    Ok(tagged(StatusCode::CREATED, &tag, &out))
}

async fn revoke_key(
    ctx: Ctx,
    ApiPath((id, key)): ApiPath<(FeedId, FeedKeyId)>,
) -> Result<Response, ApiError> {
    let repo = keys(&ctx)?;
    let cur = repo
        .get(&key.to_string())
        .await?
        .filter(|v| v.value.feed_id == id)
        .ok_or_else(|| ApiError::not_found("feed key"))?;
    if cur.value.revoked_at.is_some() {
        return Err(ApiError::new(ErrorCode::Conflict).detail("the key is already revoked"));
    }
    let mut next = cur.value.clone();
    next.revoked_at = Some(ctx.now());
    next.revoked_by = Some(ctx.principal().id.clone());
    ctx.audit_write(
        AuditEvent::object("feed_key", key)
            .action("sharing.feed.key.revoke")
            .detail(json!({"feed": id, "name": next.name})),
    )
    .await?;
    repo.update(&key.to_string(), cur.revision, next).await?;
    Ok(StatusCode::NO_CONTENT.into_response())
}
