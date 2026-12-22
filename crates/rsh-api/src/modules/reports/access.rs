//! Who may ask for, keep and read a report with internals.
//!
//! The platform keeps no directory of people: what it knows of a person's roles is what their
//! token carried. Each time a person uses a reports route, whether they then held
//! `deception.manage` is recorded ([`AuthorStanding`]). A scheduled run keeps the internals
//! only while that record says they did and is younger than
//! `ApiConfig::report_standing_max_age`. An API key author is checked against its key. In
//! every other case, and when the record cannot be read, the run is scrubbed as any other and
//! its audit record says why.
//!
//! What keeps internals is read by holders of `deception.manage` only: `getReport`,
//! `listReports`, and the download of the rendered file ([`RestrictedObject`]).

use std::time::Duration;

use rsh_core::Timestamp;
use serde::{Deserialize, Serialize};

use crate::app::{AppState, Ctx};
use crate::auth::PrincipalKind;
use crate::auth::apikey::ApiKeyRecord;
use crate::authz::{Mode, best_mode};
use crate::ids::ReportId;
use crate::modules::sharing::opsec::INTERNALS_PERMISSION;
use crate::store::{Repository, StoreError};

/// Collection of [`AuthorStanding`] records, keyed by principal.
pub const AUTHORS: &str = "report_author";
/// Collection of [`RestrictedObject`] records, keyed by the object's SHA-256.
pub const RESTRICTED: &str = "report_restricted_object";
/// Who reads a report that keeps internals, as the audit records say it.
pub const RESTRICTED_READERS: &str = "deception.manage";
/// Who reads any other report.
pub const OPEN_READERS: &str = "data.read";

/// How old a person's record must be before it is written again.
const REFRESH: Duration = Duration::from_secs(3600);

/// What a person held when they last used a reports route.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct AuthorStanding {
    /// `user:<subject>`.
    pub principal: String,
    /// Whether they held `deception.manage` then.
    pub holds_internals: bool,
    /// When.
    pub seen_at: Timestamp,
}

/// A rendered file that keeps internals.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct RestrictedObject {
    /// The report it was rendered for.
    pub report_id: ReportId,
}

/// Records what a person calling a reports route holds. A record that cannot be written
/// leaves the last one, which only ages.
pub async fn note_standing(ctx: &Ctx) {
    if ctx.principal().kind != PrincipalKind::User {
        return;
    }
    let Ok(repo) = ctx.port::<dyn Repository<AuthorStanding>>() else {
        return;
    };
    let now = ctx.now();
    let holds = ctx.holds(INTERNALS_PERMISSION);
    let id = ctx.principal().id.clone();
    let record = AuthorStanding {
        principal: id.clone(),
        holds_internals: holds,
        seen_at: now,
    };
    let written = match repo.get(&id).await {
        Ok(None) => repo.insert(&id, record).await.map(|_| ()),
        Ok(Some(cur)) => {
            let fresh = cur.value.holds_internals == holds
                && now
                    .duration_since(cur.value.seen_at)
                    .is_none_or(|age| age < REFRESH);
            if fresh {
                return;
            }
            repo.update(&id, cur.revision, record).await.map(|_| ())
        }
        Err(e) => Err(e),
    };
    match written {
        // Another request of theirs wrote it first.
        Ok(()) | Err(StoreError::Conflict { .. } | StoreError::AlreadyExists) => {}
        Err(e) => tracing::warn!(error = %e, "what a report author holds is not recorded"),
    }
}

/// Why a run scheduled by `author` may not keep internals now, or `None` when it may.
pub async fn refuse_internals(
    state: &AppState,
    author: &str,
    max_age: Duration,
) -> Option<&'static str> {
    let now = state.now();
    if let Some(id) = author.strip_prefix("apikey:") {
        let Some(keys) = state.port::<dyn Repository<ApiKeyRecord>>() else {
            return Some("API keys cannot be read");
        };
        return match keys.get(id).await {
            Ok(Some(k))
                if k.value.usable(now)
                    && best_mode(&k.value.roles, INTERNALS_PERMISSION) == Some(Mode::Direct) =>
            {
                None
            }
            Ok(_) => Some("the author's API key is revoked, expired or lacks deception.manage"),
            Err(_) => Some("API keys cannot be read"),
        };
    }
    if !author.starts_with("user:") {
        return Some("the schedule's author is neither a person nor an API key");
    }
    let Some(authors) = state.port::<dyn Repository<AuthorStanding>>() else {
        return Some("what the author holds cannot be read");
    };
    match authors.get(author).await {
        Err(_) => Some("what the author holds cannot be read"),
        Ok(None) => Some("what the author holds is not known"),
        Ok(Some(s)) if !s.value.holds_internals => Some("the author no longer has deception.manage"),
        Ok(Some(s))
            if now
                .duration_since(s.value.seen_at)
                .is_some_and(|age| age > max_age) =>
        {
            Some("the author has not used the reports recently enough to say what they hold")
        }
        Ok(Some(_)) => None,
    }
}
