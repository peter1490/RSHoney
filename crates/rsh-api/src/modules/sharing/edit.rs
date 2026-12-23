//! Changing and removing what was published: feeds, their entries and the allow-list. Each is
//! audited; a withdrawal takes effect at the consumer's next poll (see [`super::serve`]).

use std::collections::BTreeSet;

use axum::response::{IntoResponse, Response};
use http::StatusCode;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::json;

use super::guard::{GuardPolicy, canonical_allow_value, valid_tag};
use super::model::{
    AllowEntry, AllowPatch, Audience, EntryPatch, Feed, FeedOrigin, FeedPatch, PublishedEntry,
    WithdrawEntries,
};
use super::ports::Withdrawn;
use super::{
    AllowView, FeedDetail, PUBLISH, READ, allow_repo, check_text, detail, engine, feeds, load_feed,
    not_pipeline, port_down,
};
use crate::app::{ApiJson, ApiPath, ApiQuery, Ctx, Registrar, tagged};
use crate::audit::AuditEvent;
use crate::contract::Op;
use crate::error::{ApiError, ErrorCode};
use crate::etag::{IfMatch, etag};
use crate::ids::{AllowEntryId, FeedId};
use crate::modules::detection::live::lists_refusal;
use crate::store::Versioned;

/// Most keys in one withdrawal.
pub const MAX_WITHDRAWN: usize = 1000;
/// Longest canonical key accepted.
const MAX_KEY_BYTES: usize = 4096;

/// Which entry of a feed.
#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct EntryKey {
    /// Canonical key (`address:203.0.113.7`).
    pub key: String,
}

/// One entry as served on its own.
#[derive(Serialize, JsonSchema)]
pub struct FeedEntryView {
    /// The entry.
    #[serde(flatten)]
    pub entry: PublishedEntry,
    /// Revision.
    pub revision: u64,
    /// Entity tag.
    pub etag: String,
}

/// What a withdrawal did.
#[derive(Serialize, JsonSchema)]
pub struct WithdrawReport {
    /// Keys withdrawn, unknown and withdrawn without a TAXII announcement.
    #[serde(flatten)]
    pub result: Withdrawn,
    /// Entries left in the feed.
    pub entry_count: u64,
}

fn entry_tag(entry: &PublishedEntry, revision: u64) -> String {
    etag(
        "feed_entry",
        &format!("{}/{}", entry.feed_id, entry.key),
        revision,
    )
}

/// Registers the routes.
pub(super) fn register(r: &mut Registrar) {
    let fid = "Feed identifier.";
    r.add(
        Op::patch("/api/v1/feeds/{id}", "updateFeed", PUBLISH)
            .summary("Change a feed")
            .describe(
                "Purpose, audience and recipient do not change. On an external feed only the \
                 name and the description do: anything that would widen what leaves takes a \
                 new feed and its second person. Narrowing the kinds or raising the minimum \
                 confidence takes effect at the next poll.",
            )
            .path_param::<FeedId>("id", fid)
            .if_match()
            .body::<FeedPatch>()
            .ok::<FeedDetail>(200, "The feed.")
            .etag()
            .error(ErrorCode::Conflict),
        update_feed,
    );
    r.add(
        Op::delete("/api/v1/feeds/{id}", "deleteFeed", PUBLISH)
            .summary("Delete a feed and its entries")
            .describe(
                "Its keys stay valid and read an empty list from the next poll, so that what \
                 the feed held is no longer blocked. A feed the pipeline writes cannot be \
                 deleted here.",
            )
            .path_param::<FeedId>("id", fid)
            .if_match()
            .no_content("Deleted.")
            .error(ErrorCode::Conflict),
        delete_feed,
    );
    r.add(
        Op::get("/api/v1/feeds/{id}/entry", "getFeedEntry", READ)
            .summary("Get one entry of a feed")
            .path_param::<FeedId>("id", fid)
            .query::<EntryKey>()
            .ok::<FeedEntryView>(200, "The entry.")
            .etag()
            .error(ErrorCode::Conflict),
        get_entry,
    );
    r.add(
        Op::patch("/api/v1/feeds/{id}/entry", "updateFeedEntry", PUBLISH)
            .summary("Change one entry of a feed")
            .describe(
                "Expiry (sooner or later, within the feed's maximum lifetime), confidence and \
                 tags. To remove an entry, withdraw it.",
            )
            .path_param::<FeedId>("id", fid)
            .query::<EntryKey>()
            .if_match()
            .body::<EntryPatch>()
            .ok::<FeedEntryView>(200, "The entry.")
            .etag()
            .error(ErrorCode::Conflict),
        update_entry,
    );
    r.add(
        Op::post(
            "/api/v1/feeds/{id}/entries/withdraw",
            "withdrawFeedEntries",
            PUBLISH,
        )
        .summary("Withdraw entries from a feed")
        .describe(
            "For a wrong block: the entries leave the plain list at the next poll and are \
             served over TAXII as revoked. Nothing puts them back but a new publication; add \
             an allow-list entry to refuse that too.",
        )
        .path_param::<FeedId>("id", fid)
        .body::<WithdrawEntries>()
        .body_example(json!({"keys": ["address:203.0.113.7"], "reason": "a partner's gateway"}))
        .ok::<WithdrawReport>(200, "What was withdrawn.")
        .error(ErrorCode::Conflict),
        withdraw,
    );
    let aid = "Allow-list entry identifier.";
    r.add(
        Op::patch("/api/v1/allow-list/{id}", "updateAllowEntry", PUBLISH)
            .summary("Change an allow-list entry")
            .path_param::<AllowEntryId>("id", aid)
            .if_match()
            .body::<AllowPatch>()
            .ok::<AllowView>(200, "The entry.")
            .etag(),
        update_allow,
    );
    r.add(
        Op::delete("/api/v1/allow-list/{id}", "deleteAllowEntry", PUBLISH)
            .summary("Remove an allow-list entry")
            .describe(
                "Entries of feeds that it kept from being served are served again from the \
                 next poll.",
            )
            .path_param::<AllowEntryId>("id", aid)
            .if_match()
            .no_content("Removed."),
        delete_allow,
    );
}

/// The feed `id`, which this API writes, and its current tag checked against `if_match`.
async fn writable(ctx: &Ctx, id: FeedId, if_match: &IfMatch) -> Result<Versioned<Feed>, ApiError> {
    let cur = load_feed(ctx, id).await?;
    if_match.check(&etag("feed", &id.to_string(), cur.revision))?;
    not_pipeline(&cur.value)?;
    Ok(cur)
}

fn patched(mut feed: Feed, p: FeedPatch) -> Result<Feed, ApiError> {
    if feed.audience == Audience::External
        && (p.kinds.is_some()
            || p.format.is_some()
            || p.min_confidence.is_some()
            || p.max_ttl_secs.is_some()
            || p.max_entries.is_some()
            || p.tlp.is_some())
    {
        return Err(ApiError::new(ErrorCode::Conflict).detail(
            "only the name and the description of an external feed change; anything else takes \
             a new feed and its second person",
        ));
    }
    if let Some(name) = p.name {
        check_text("name", &name, 1, 200)?;
        feed.name = name.trim().to_owned();
    }
    if let Some(d) = p.description {
        check_text("description", &d, 0, 2000)?;
        feed.description = Some(d.trim().to_owned()).filter(|d| !d.is_empty());
    }
    if let Some(kinds) = p.kinds {
        if kinds.is_empty() {
            return Err(ApiError::invalid_field("kinds", "at least one kind"));
        }
        feed.kinds = kinds;
    }
    if let Some(format) = p.format {
        feed.format = format;
    }
    if let Some(c) = p.min_confidence {
        if c > 100 {
            return Err(ApiError::invalid_field("min_confidence", "0 to 100"));
        }
        feed.min_confidence = c;
    }
    if let Some(ttl) = p.max_ttl_secs {
        if !(3600..=90 * 86_400).contains(&ttl) {
            return Err(ApiError::invalid_field(
                "max_ttl_secs",
                "1 hour to 90 days, in seconds",
            ));
        }
        feed.max_ttl_secs = ttl;
    }
    if let Some(max) = p.max_entries {
        if !(1..=1_000_000).contains(&max) {
            return Err(ApiError::invalid_field("max_entries", "1 to 1 000 000"));
        }
        feed.max_entries = max;
    }
    if let Some(tlp) = p.tlp {
        feed.tlp = Some(tlp);
    }
    Ok(feed)
}

async fn update_feed(
    ctx: Ctx,
    if_match: IfMatch,
    ApiPath(id): ApiPath<FeedId>,
    ApiJson(body): ApiJson<FeedPatch>,
) -> Result<Response, ApiError> {
    let cur = writable(&ctx, id, &if_match).await?;
    let next = patched(cur.value.clone(), body)?;
    let key = id.to_string();
    ctx.audit_write(
        AuditEvent::object("feed", &key)
            .action("sharing.feed.update")
            .before(&cur.value)
            .after(&next),
    )
    .await?;
    let v = feeds(&ctx)?.update(&key, cur.revision, next).await?;
    detail(&ctx, v, StatusCode::OK).await
}

async fn delete_feed(
    ctx: Ctx,
    if_match: IfMatch,
    ApiPath(id): ApiPath<FeedId>,
) -> Result<Response, ApiError> {
    let cur = writable(&ctx, id, &if_match).await?;
    let eng = engine(&ctx)?;
    let held = eng.count(id).await.map_err(port_down)?;
    let key = id.to_string();
    ctx.audit(
        AuditEvent::object("feed", &key)
            .action("sharing.feed.delete")
            .before(&cur.value)
            .detail(json!({"entries": held})),
    )
    .await?;
    // The feed first: from here on its keys read an empty list.
    feeds(&ctx)?.delete(&key, cur.revision).await?;
    eng.clear(id).await.map_err(port_down)?;
    Ok(StatusCode::NO_CONTENT.into_response())
}

fn check_key(key: &str) -> Result<(), ApiError> {
    if key.is_empty() || key.len() > MAX_KEY_BYTES {
        return Err(ApiError::invalid_field(
            "key",
            format!("1 to {MAX_KEY_BYTES} bytes"),
        ));
    }
    Ok(())
}

async fn load_entry(ctx: &Ctx, id: FeedId, key: &str) -> Result<(u64, PublishedEntry), ApiError> {
    check_key(key)?;
    let feed = load_feed(ctx, id).await?.value;
    not_pipeline(&feed)?;
    engine(ctx)?
        .entry(id, key)
        .await
        .map_err(port_down)?
        .ok_or_else(|| ApiError::not_found("feed entry"))
}

async fn get_entry(
    ctx: Ctx,
    ApiPath(id): ApiPath<FeedId>,
    ApiQuery(q): ApiQuery<EntryKey>,
) -> Result<Response, ApiError> {
    let (revision, entry) = load_entry(&ctx, id, &q.key).await?;
    let view = FeedEntryView {
        etag: entry_tag(&entry, revision),
        revision,
        entry,
    };
    Ok(tagged(StatusCode::OK, &view.etag.clone(), &view))
}

fn checked_tags(tags: BTreeSet<String>) -> Result<BTreeSet<String>, ApiError> {
    let policy = GuardPolicy::default();
    if tags.len() > policy.max_tags || !tags.iter().all(|t| valid_tag(t, policy.max_tag_bytes)) {
        return Err(ApiError::invalid_field(
            "tags",
            format!(
                "at most {} tags of 1 to {} bytes `[A-Za-z0-9_.:/=-]`",
                policy.max_tags, policy.max_tag_bytes
            ),
        ));
    }
    Ok(tags)
}

async fn update_entry(
    ctx: Ctx,
    if_match: IfMatch,
    ApiPath(id): ApiPath<FeedId>,
    ApiQuery(q): ApiQuery<EntryKey>,
    ApiJson(body): ApiJson<EntryPatch>,
) -> Result<Response, ApiError> {
    let (revision, before) = load_entry(&ctx, id, &q.key).await?;
    if_match.check(&entry_tag(&before, revision))?;
    let feed = load_feed(&ctx, id).await?.value;
    let now = ctx.now();
    let mut next = before.clone();
    if let Some(expires) = body.expires {
        let latest = now
            .checked_add(std::time::Duration::from_secs(feed.max_ttl_secs))
            .ok_or_else(ApiError::internal)?;
        if expires <= now || expires > latest {
            return Err(ApiError::invalid_field(
                "expires",
                "in the future, within the feed's maximum lifetime",
            ));
        }
        next.expires = expires;
    }
    if let Some(c) = body.confidence {
        if c > 100 {
            return Err(ApiError::invalid_field("confidence", "0 to 100"));
        }
        next.confidence = c;
    }
    if let Some(tags) = body.tags {
        next.tags = checked_tags(tags)?;
    }
    next.updated_at = now;
    ctx.audit(
        AuditEvent::object("feed", id)
            .action("sharing.feed.entry.update")
            .before(&before)
            .after(&next),
    )
    .await?;
    let Some(revision) = engine(&ctx)?
        .replace(revision, next.clone())
        .await
        .map_err(port_down)?
    else {
        return Err(ApiError::new(ErrorCode::PreconditionFailed)
            .detail("the entry changed meanwhile; read it again"));
    };
    let view = FeedEntryView {
        etag: entry_tag(&next, revision),
        revision,
        entry: next,
    };
    Ok(tagged(StatusCode::OK, &view.etag.clone(), &view))
}

async fn withdraw(
    ctx: Ctx,
    ApiPath(id): ApiPath<FeedId>,
    ApiJson(body): ApiJson<WithdrawEntries>,
) -> Result<Response, ApiError> {
    check_text("reason", &body.reason, 1, 1000)?;
    if body.keys.is_empty() || body.keys.len() > MAX_WITHDRAWN {
        return Err(ApiError::invalid_field(
            "keys",
            format!("1 to {MAX_WITHDRAWN} keys per request"),
        ));
    }
    for k in &body.keys {
        check_key(k)?;
    }
    let feed = load_feed(&ctx, id).await?.value;
    if feed.origin == FeedOrigin::Pipeline {
        return Err(ApiError::new(ErrorCode::Conflict).detail(
            "the pipeline writes this feed; add an allow-list entry to stop a value being \
             served",
        ));
    }
    let keys: Vec<String> = body
        .keys
        .iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .cloned()
        .collect();
    let eng = engine(&ctx)?;
    ctx.audit(
        AuditEvent::object("feed", id)
            .action("sharing.feed.entries.withdraw")
            .after(&keys)
            .detail(json!({"keys": keys.len(), "reason": body.reason.trim()})),
    )
    .await?;
    let result = eng
        .withdraw(id, &keys, ctx.now())
        .await
        .map_err(port_down)?;
    let entry_count = eng.count(id).await.map_err(port_down)?;
    Ok((
        StatusCode::OK,
        axum::Json(WithdrawReport {
            result,
            entry_count,
        }),
    )
        .into_response())
}

async fn load_allow(
    ctx: &Ctx,
    id: AllowEntryId,
    if_match: &IfMatch,
) -> Result<Versioned<AllowEntry>, ApiError> {
    let cur = allow_repo(ctx)?
        .get(&id.to_string())
        .await?
        .ok_or_else(|| ApiError::not_found("allow-list entry"))?;
    if_match.check(&etag("allow_entry", &id.to_string(), cur.revision))?;
    Ok(cur)
}

async fn update_allow(
    ctx: Ctx,
    if_match: IfMatch,
    ApiPath(id): ApiPath<AllowEntryId>,
    ApiJson(body): ApiJson<AllowPatch>,
) -> Result<Response, ApiError> {
    let cur = load_allow(&ctx, id, &if_match).await?;
    let mut next = cur.value.clone();
    if let Some(c) = body.category {
        next.category = c;
    }
    if let Some(note) = body.note {
        check_text("note", &note, 0, 1000)?;
        next.note = note.trim().to_owned();
    }
    if body.value.is_some() || body.algorithm.is_some() || body.method.is_some() {
        let value = body.value.unwrap_or_else(|| next.value.clone());
        let algorithm = body.algorithm.or(next.algorithm);
        let method = body.method.or_else(|| next.method.clone());
        next.value = canonical_allow_value(
            next.kind,
            &value,
            algorithm,
            method.as_deref(),
            &GuardPolicy::default(),
        )
        .map_err(|m| ApiError::invalid_field("value", m))?;
        next.algorithm = algorithm;
        next.method = method.map(|m| m.to_ascii_lowercase());
    }
    next.updated_at = Some(ctx.now());
    let key = id.to_string();
    ctx.audit_write(
        AuditEvent::object("allow_entry", &key)
            .action("sharing.allow.update")
            .before(&cur.value)
            .after(&next),
    )
    .await?;
    let stored = allow_repo(&ctx)?.update(&key, cur.revision, next).await?;
    let v = AllowView::of(stored, lists_refusal(&ctx).await);
    Ok(tagged(StatusCode::OK, &v.etag.clone(), &v))
}

async fn delete_allow(
    ctx: Ctx,
    if_match: IfMatch,
    ApiPath(id): ApiPath<AllowEntryId>,
) -> Result<Response, ApiError> {
    let cur = load_allow(&ctx, id, &if_match).await?;
    let key = id.to_string();
    ctx.audit_write(
        AuditEvent::object("allow_entry", &key)
            .action("sharing.allow.delete")
            .before(&cur.value),
    )
    .await?;
    allow_repo(&ctx)?.delete(&key, cur.revision).await?;
    Ok(StatusCode::NO_CONTENT.into_response())
}
