//! Synchronisation with the organisation's case tool, on demand (`syncCase`) and by polling.
//!
//! * **Status and assignee** go both ways. What the two sides last agreed on is kept
//!   ([`CaseSyncState`]): a field changed on one side only goes to the other; changed on both,
//!   the later change wins. A clock that disagrees cannot undo a change nobody made.
//! * **Comments** go one way: a note, or a comment on an attached object, is added to the
//!   remote case once. Comments written in the tool are not read.
//! * **Title and description** are ours: pushing replaces what was edited in the tool.
//! * **A case edited meanwhile** keeps the edit: what the tool brought is put on the case as it
//!   now is, and what was agreed is remembered only once the case holds it.
//! * **Polling** only touches a case that was linked by `syncCase` and where one side moved. One
//!   process polls at a time; it renews its lease before each case and stops when it lost it.

use std::collections::BTreeSet;
use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use rsh_core::{CaseId, Timestamp};
use serde::{Deserialize, Serialize};
use serde_json::json;

use super::model::{Case, CaseItem, CaseStatus, ExternalLink};
use super::ports::{CaseToolSync, RemoteCase};
use super::{changed, check_assignee, cover, head, kept_until, load, port_down, repo, shield};
use crate::app::{AppState, Ctx};
use crate::audit::AuditEvent;
use crate::modules::admin::settings::settings_in_force;
use crate::authz::Permission;
use crate::backend::lease::{Lease, LeaseRecord};
use crate::error::{ApiError, clip};
use crate::ids::CaseItemId;
use crate::store::{Repository, StoreError, Versioned};

/// The collection of what was last agreed with the tool, one document a case.
pub const SYNC_STATE: &str = "case_sync_state";
/// Name of the poller's lease.
pub const LEASE: &str = "case_sync";
/// How long a pass holds it.
const LEASE_TTL: Duration = Duration::from_secs(600);
/// Most cases looked at in one pass.
const MAX_CASES: usize = 100_000;
/// Closed cases are still polled this long after their last change (they can be reopened).
const CLOSED_FOR: Duration = Duration::from_secs(30 * 86_400);
/// Most comments added to one case in one synchronisation.
const MAX_COMMENTS: usize = 50;
/// Failures in a row after which a pass stops: the tool is down.
const GIVE_UP: usize = 5;
/// Attempts to write a case that is edited while it is synchronised.
const WRITE_TRIES: usize = 5;

/// What both sides held after the last synchronisation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CaseSyncState {
    /// Case tool.
    pub system: String,
    /// Key of the case there.
    pub key: String,
    /// Our status then.
    pub local_status: CaseStatus,
    /// Our assignee then.
    pub local_assignee: Option<String>,
    /// The tool's status then, as mapped to ours.
    pub remote_status: Option<CaseStatus>,
    /// The tool's assignee then.
    pub remote_assignee: Option<String>,
    /// Items whose text was added as a comment.
    pub comments: BTreeSet<CaseItemId>,
}

/// What one synchronisation did.
pub(crate) struct Outcome {
    pub(crate) version: Versioned<Case>,
    pub(crate) remote: RemoteCase,
    /// Fields taken from the tool.
    pub(crate) applied: Vec<String>,
}

fn has_text(i: &CaseItem) -> bool {
    i.text.as_deref().is_some_and(|t| !t.trim().is_empty())
}

/// Whether the tool's value of one field is to be taken.
fn take<T: PartialEq>(
    ours: &T,
    base: Option<(&T, &T)>,
    theirs: &T,
    theirs_newer: bool,
) -> bool {
    match base {
        Some((local, remote)) => theirs != remote && (ours == local || theirs_newer),
        None => theirs_newer,
    }
}

/// `fresh`, edited while the tool was asked, with what was taken from the tool (`taken`, made
/// from `old`). A field changed here meanwhile stays: the next pass sends it.
fn merged(old: &Case, taken: &Case, mut fresh: Case, at: Timestamp, tool_actor: &str) -> Case {
    if taken.status != old.status && fresh.status == old.status {
        fresh.status = taken.status;
        fresh.closed_at = taken.closed_at;
        fresh.retain_until = taken.retain_until;
        fresh.resolution = taken.resolution.clone();
        fresh.record(
            at,
            tool_actor,
            "status",
            Some(taken.status.as_str().to_owned()),
        );
    }
    if taken.assignee != old.assignee && fresh.assignee == old.assignee {
        fresh.assignee = taken.assignee.clone();
        fresh.record(at, tool_actor, "assigned", taken.assignee.clone());
    }
    fresh
}

/// Takes what changed in the tool, pushes what changed here and remembers both. With
/// `only_if_needed`, nothing happens to a case neither side touched (`None`).
pub(crate) async fn synchronise(
    ctx: &Ctx,
    id: CaseId,
    only_if_needed: bool,
) -> Result<Option<Outcome>, ApiError> {
    let cur = load(ctx, id).await?;
    let tool = ctx.port::<dyn CaseToolSync>()?;
    let states = ctx.port::<dyn Repository<CaseSyncState>>()?;
    let system = tool.system();
    let now = ctx.now();
    let by = ctx.principal().id.clone();
    let tool_actor = format!("system:{system}");
    let key = id.to_string();
    let link = cur.value.external.clone().filter(|l| l.system == system);
    let link_key = link.as_ref().map(|l| l.key.clone());
    let stored = states.get(&key).await?;
    let base = stored
        .as_ref()
        .map(|s| &s.value)
        .filter(|s| s.system == system && Some(&s.key) == link_key.as_ref());
    let before = match &link_key {
        Some(k) => tool.pull(k).await.map_err(port_down)?,
        None => None,
    };
    let sent: BTreeSet<CaseItemId> = base.map(|b| b.comments.clone()).unwrap_or_default();
    let unsent = tool.comments()
        && cur
            .value
            .items
            .iter()
            .any(|i| has_text(i) && !sent.contains(&i.id));
    let local_changed = match (&link, base) {
        (Some(l), Some(b)) => {
            cur.value.updated_at > l.synced_at
                || cur.value.status != b.local_status
                || cur.value.assignee != b.local_assignee
                || unsent
        }
        _ => true,
    };
    if only_if_needed {
        let (Some(_), Some(remote)) = (&link, &before) else {
            return Ok(None);
        };
        let remote_changed = base.is_none_or(|b| {
            remote.status != b.remote_status || remote.assignee != b.remote_assignee
        });
        if !remote_changed && !local_changed {
            return Ok(None);
        }
    }

    let legal_days = settings_in_force(ctx).await?.case_legal_days;
    let mut next = cur.value.clone();
    let mut applied = Vec::new();
    if let Some(remote) = &before {
        let newer = remote.updated_at > cur.value.updated_at;
        let status_base = base.map(|b| (Some(b.local_status), b.remote_status));
        if let Some(s) = remote.status
            && s != next.status
            && take(
                &Some(next.status),
                status_base.as_ref().map(|(l, r)| (l, r)),
                &remote.status,
                newer,
            )
        {
            if s == CaseStatus::Closed {
                next.closed_at = Some(now);
                next.retain_until = kept_until(now, legal_days);
                if next.resolution.is_none() {
                    next.resolution = Some(format!("Closed in {system}."));
                }
            } else {
                next.closed_at = None;
                next.retain_until = None;
                next.resolution = None;
            }
            next.status = s;
            next.record(now, &tool_actor, "status", Some(s.as_str().to_owned()));
            applied.push("status".to_owned());
        }
        if let Some(a) = &remote.assignee
            && next.assignee.as_ref() != Some(a)
            && take(
                &next.assignee,
                base.map(|b| (&b.local_assignee, &b.remote_assignee)),
                &remote.assignee,
                newer,
            )
        {
            if check_assignee(a).is_ok() {
                next.assignee = Some(a.clone());
                next.record(now, &tool_actor, "assigned", Some(a.clone()));
                applied.push("assignee".to_owned());
            } else {
                tracing::warn!(case = %id, "assignee from the case tool not understood; kept ours");
            }
        }
    }
    ctx.audit(
        AuditEvent::object("case", &key)
            .before(&head(&cur.value))
            .after(&head(&next))
            .action("cases.sync")
            .detail(json!({"system": system, "key": link_key, "applied": applied})),
    )
    .await?;
    // A poll that only brings a change back has nothing to send.
    let remote = match &before {
        Some(r) if only_if_needed && !local_changed => r.clone(),
        _ => tool
            .push(&next, link_key.as_deref())
            .await
            .map_err(port_down)?,
    };
    let mut sent = sent;
    let mut comments_failed = None;
    for item in next
        .items
        .iter()
        .filter(|i| has_text(i) && !sent.contains(&i.id))
        .cloned()
        .collect::<Vec<_>>()
        .iter()
        .take(MAX_COMMENTS)
    {
        match tool.comment(&remote.key, item).await {
            Ok(true) => {
                sent.insert(item.id);
            }
            Ok(false) => break,
            Err(e) => {
                comments_failed = Some(e);
                break;
            }
        }
    }
    let link = ExternalLink {
        system: system.clone(),
        key: clip(&remote.key, 200),
        url: remote.url.as_deref().map(|u| clip(u, 2000)),
        synced_at: now,
    };
    let agreed = CaseSyncState {
        system: system.clone(),
        key: link.key.clone(),
        local_status: next.status,
        local_assignee: next.assignee.clone(),
        remote_status: remote.status,
        remote_assignee: remote.assignee.clone(),
        comments: sent,
    };
    let done = format!("{system} {}", remote.key);
    let mut write = next.clone();
    write.external = Some(link.clone());
    write.record(now, &by, "synced", Some(done.clone()));
    let mut revision = cur.revision;
    let mut tries = 0usize;
    // A case the tool reopens is evidence again: before it is stored.
    let reopens = cur.value.status == CaseStatus::Closed && next.status != CaseStatus::Closed;
    let may_write = if reopens {
        shield(ctx).await
    } else {
        Ok(None)
    };
    let (shielded, written) = match may_write {
        Err(e) => (None, Err(e)),
        Ok(shielded) => {
            let written = loop {
                match repo(ctx)?.update(&key, revision, write).await {
                    Err(StoreError::Conflict { .. }) if tries < WRITE_TRIES => {
                        tries = tries.saturating_add(1);
                        let fresh = load(ctx, id).await?;
                        revision = fresh.revision;
                        write = merged(&cur.value, &next, fresh.value, now, &tool_actor);
                        // What went to the tool is the case as it was: the next pass sends
                        // the rest.
                        write.external = Some(ExternalLink {
                            synced_at: cur.value.updated_at,
                            ..link.clone()
                        });
                        write.record(now, &by, "synced", Some(done.clone()));
                    }
                    other => break other,
                }
            };
            (shielded, written.map_err(changed))
        }
    };
    let version = match written {
        Ok(v) => v,
        Err(e) => {
            // The case does not hold what was agreed: only the comments are remembered, so that
            // the next pass takes the tool's changes again and does not comment twice.
            if let Some(b) = base {
                let kept = CaseSyncState {
                    comments: agreed.comments,
                    ..b.clone()
                };
                remember(states.as_ref(), &key, stored.as_ref(), kept).await?;
            }
            return Err(e);
        }
    };
    remember(states.as_ref(), &key, stored.as_ref(), agreed).await?;
    cover(shielded, id).await?;
    if let Some(e) = comments_failed {
        tracing::error!(case = %id, error = %e, "comments not added to the case tool");
        return Err(ApiError::unavailable()
            .detail("the case was synchronised, but not all comments were added"));
    }
    Ok(Some(Outcome {
        version,
        remote,
        applied,
    }))
}

/// Writes what both sides agreed on, over what was `stored`.
async fn remember(
    states: &dyn Repository<CaseSyncState>,
    key: &str,
    stored: Option<&Versioned<CaseSyncState>>,
    state: CaseSyncState,
) -> Result<(), ApiError> {
    match stored {
        Some(s) => states.update(key, s.revision, state).await,
        None => states.insert(key, state).await,
    }
    .map(drop)
    .map_err(changed)
}

/// What one polling pass did.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PollReport {
    /// Linked cases looked at.
    pub polled: usize,
    /// Cases where something moved.
    pub synchronised: usize,
    /// Cases that could not be synchronised.
    pub failed: usize,
}

fn due(case: &Case, system: &str, now: Timestamp) -> bool {
    case.external.as_ref().is_some_and(|l| l.system == system)
        && (case.status != CaseStatus::Closed
            || now
                .duration_since(case.updated_at)
                .is_none_or(|age| age <= CLOSED_FOR))
}

/// One pass over the linked cases.
pub async fn poll(state: &AppState) -> Result<PollReport, StoreError> {
    pass(state, None).await
}

/// One pass under the lease `owner`, renewed before each case: a process that lost it stops.
pub async fn poll_under(state: &AppState, owner: &Lease) -> Result<PollReport, StoreError> {
    pass(state, Some(owner)).await
}

async fn pass(state: &AppState, owner: Option<&Lease>) -> Result<PollReport, StoreError> {
    let mut report = PollReport::default();
    let (Some(tool), Some(cases)) = (
        state.port::<dyn CaseToolSync>(),
        state.port::<dyn Repository<Case>>(),
    ) else {
        return Ok(report);
    };
    let system = tool.system();
    let now = state.now();
    let mut in_a_row = 0usize;
    for (_, v) in cases.scan_readable(MAX_CASES).await? {
        if !due(&v.value, &system, now) {
            continue;
        }
        if let Some(owner) = owner
            && !owner.hold(state.now(), LEASE_TTL).await?
        {
            break;
        }
        report.polled = report.polled.saturating_add(1);
        let id = v.value.id;
        let request = format!("case-sync-{id}-{}", now.unix_millis());
        let Some(ctx) = Ctx::system(
            state,
            "case_sync",
            "syncCase",
            Permission::CasesWrite,
            request,
        ) else {
            break;
        };
        match synchronise(&ctx, id, true).await {
            Ok(done) => {
                in_a_row = 0;
                if done.is_some() {
                    report.synchronised = report.synchronised.saturating_add(1);
                }
            }
            Err(e) => {
                tracing::warn!(case = %id, code = ?e.code, "case not synchronised");
                report.failed = report.failed.saturating_add(1);
                in_a_row = in_a_row.saturating_add(1);
                if in_a_row >= GIVE_UP {
                    break;
                }
            }
        }
    }
    Ok(report)
}

/// A pass every `every` until `stop`; one process at a time.
pub async fn run(state: AppState, every: Duration, stop: impl Future<Output = ()> + Send) {
    let Some(leases) = state.port::<dyn Repository<LeaseRecord>>() else {
        tracing::error!("no lease store: the case tool is not polled");
        return;
    };
    let env = Arc::clone(state.env());
    let owner = Lease::new(leases, LEASE, env.as_ref());
    let work = async {
        loop {
            tokio::time::sleep(every).await;
            match owner.hold(state.now(), LEASE_TTL).await {
                Ok(true) => {
                    if let Err(e) = poll_under(&state, &owner).await {
                        tracing::warn!(error = %e, "cases unavailable to the poller");
                    }
                }
                Ok(false) => {}
                Err(e) => tracing::warn!(error = %e, "case sync lease unavailable"),
            }
        }
    };
    tokio::select! {
        () = stop => {}
        () = work => {}
    }
    owner.release().await;
}
