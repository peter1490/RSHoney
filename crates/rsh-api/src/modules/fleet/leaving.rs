//! Removed farm nodes stop before their credential goes.
//!
//! Deleting or retiring a farm node binds each machine that may run with a credential of it to
//! a [`FarmLeaving`] record and publishes at once. The record stands once the change is
//! stored. While it does, the holder of those credentials is served a signed desired state with
//! only itself, `down`, an empty catalogue, no object, and the kill list. Its credentials are
//! revoked once it reports that generation, no release in use and the kill list applied. A
//! machine that never does stays listed while it can authenticate, and a day after it was last
//! heard. Tokens no machine holds are revoked before the change is made.
//!
//! Nothing else stops a node. An unregistered node that no record binds is refused, which
//! changes nothing on it, and a new node of the same name has other credentials.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::Duration;

use rsh_core::Timestamp;
use rsh_core::fleet::{FarmNode, NodeState};
use serde_json::json;

use super::delivery::NodeContent;
use super::model::{FarmLeaving, NodeKillReport};
use super::{health, state};
use crate::app::Ctx;
use crate::audit::AuditEvent;
use crate::auth::node::{NodeCredentialRecord, NodeRef};
use crate::error::ApiError;
use crate::ids::NodeCredentialId;
use crate::modules::shared::repo_of;
use crate::store::{Repository, StoreError, Versioned};

/// Collection of the records.
pub(super) const COLLECTION: &str = "farm_leaving";

const SCAN: usize = 100_000;
/// A node without a current kill list stops everything after this by default, so a machine
/// refused and not heard for this long runs nothing.
const DARK_AFTER: Duration = Duration::from_secs(86_400);
/// An unchanged kill report is written again after this long.
const REFRESH: Duration = Duration::from_secs(15);
/// How often the mark of a deletion is tried.
const MARK_ATTEMPTS: u32 = 9;

/// A stored record, by its key.
pub(super) type Leaving = (String, Versioned<FarmLeaving>);

fn repo(ctx: &Ctx) -> Result<Arc<dyn Repository<FarmLeaving>>, ApiError> {
    ctx.port::<dyn Repository<FarmLeaving>>()
}

fn credentials(ctx: &Ctx) -> Result<Arc<dyn Repository<NodeCredentialRecord>>, ApiError> {
    ctx.port::<dyn Repository<NodeCredentialRecord>>()
}

/// Whether whoever holds `c` may be running: the token still authenticates, or it did less
/// than a day ago.
fn may_hold(c: &NodeCredentialRecord, now: Timestamp) -> bool {
    (c.revoked_at.is_none() && now < c.expires_at)
        || c.last_used_at
            .is_some_and(|t| now.duration_since(t).is_none_or(|d| d < DARK_AFTER))
}

/// The credentials of farm node `name` a machine may run with, one entry per machine: a
/// rotated credential and the one that replaced it are the same machine's. Keyed by the newest.
async fn machines(
    ctx: &Ctx,
    name: &str,
) -> Result<BTreeMap<String, Vec<NodeCredentialRecord>>, ApiError> {
    let theirs: BTreeMap<NodeCredentialId, NodeCredentialRecord> = credentials(ctx)?
        .scan(SCAN)
        .await?
        .into_iter()
        .map(|(_, v)| v.value)
        .filter(|c| matches!(&c.node, NodeRef::FarmNode { name: n } if n == name))
        .map(|c| (c.id, c))
        .collect();
    let mut out: BTreeMap<String, Vec<NodeCredentialRecord>> = BTreeMap::new();
    let now = ctx.now();
    for c in theirs.values().filter(|c| may_hold(c, now)) {
        let mut newest = c;
        // A chain is at most as long as there are credentials.
        for _ in 0..theirs.len() {
            match newest.replaced_by.and_then(|id| theirs.get(&id)) {
                Some(next) => newest = next,
                None => break,
            }
        }
        out.entry(newest.id.to_string())
            .or_default()
            .push(c.clone());
    }
    Ok(out)
}

/// Binds every machine of farm node `name` that may be running to a record, and revokes the
/// tokens no machine holds. Done before the node's record changes: a record counts only once
/// the change is stored ([`standing`]), and a token left alive by a change that was made would
/// open a new node of the same name. An error here refuses the change.
pub(super) async fn open(ctx: &Ctx, name: &str) -> Result<(), ApiError> {
    let Some(record) = repo_of::<FarmNode>(ctx)?.get(name).await? else {
        return Ok(());
    };
    let repo = repo(ctx)?;
    let existing = repo.scan(SCAN).await?;
    let created = record.value.meta.created_at;
    // Bound to an earlier node of this name: not this one's.
    let earlier: BTreeSet<NodeCredentialId> = existing
        .iter()
        .filter(|(_, l)| l.value.node == name && (l.value.deleted || l.value.since < created))
        .flat_map(|(_, l)| l.value.credentials.iter().copied())
        .collect();
    let content = ctx
        .port::<dyn Repository<NodeContent>>()?
        .get(name)
        .await?
        .map(|v| v.value)
        .filter(|c| c.reported_at >= created);
    let kill = ctx
        .port::<dyn Repository<NodeKillReport>>()?
        .get(&format!("farm_node:{name}"))
        .await?
        .map(|v| v.value)
        .filter(|k| k.reported_at >= created);
    let now = ctx.now();
    for (newest, machine) in machines(ctx, name).await? {
        // A machine that never authenticated holds nothing from here.
        let used = machine.iter().any(|c| c.last_used_at.is_some());
        let ids: Vec<NodeCredentialId> = machine
            .iter()
            .map(|c| c.id)
            .filter(|id| !earlier.contains(id))
            .collect();
        if !used || ids.is_empty() {
            continue;
        }
        ctx.audit_write(
            AuditEvent::object("farm_leaving", name)
                .action("farm_node.leaving")
                .detail(json!({"node": name, "credentials": ids})),
        )
        .await?;
        let held = existing.iter().find(|(_, l)| {
            !l.value.deleted
                && l.value.node == name
                && l.value.since >= created
                && l.value.credentials.iter().any(|c| ids.contains(c))
        });
        match held {
            Some((key, current)) => {
                let mut next = current.value.clone();
                for id in ids {
                    if !next.credentials.contains(&id) {
                        next.credentials.push(id);
                    }
                }
                next.spec = record.value.spec.clone();
                repo.update(key, current.revision, next).await?;
            }
            None => {
                let next = FarmLeaving {
                    node: name.to_owned(),
                    credentials: ids,
                    spec: record.value.spec.clone(),
                    since: now,
                    deleted: false,
                    generation: None,
                    content: content.clone(),
                    kill: kill.clone(),
                };
                repo.insert(&newest, next).await?;
            }
        }
    }
    revoke_loose(ctx, name).await
}

/// Revokes the credentials of farm node `name` that no record holds.
async fn revoke_loose(ctx: &Ctx, name: &str) -> Result<(), ApiError> {
    let held: BTreeSet<NodeCredentialId> = repo(ctx)?
        .scan(SCAN)
        .await?
        .iter()
        .flat_map(|(_, v)| v.value.credentials.iter().copied())
        .collect();
    let loose: Vec<NodeCredentialId> = credentials(ctx)?
        .scan(SCAN)
        .await?
        .into_iter()
        .map(|(_, v)| v.value)
        .filter(|c| matches!(&c.node, NodeRef::FarmNode { name: n } if n == name))
        .map(|c| c.id)
        .filter(|id| !held.contains(id))
        .collect();
    let reason = "the removed farm node has no running machine with it";
    revoke(ctx, &loose, reason).await
}

/// Marks the records of the deleted node `name`. The mark is what makes them stand, so it is
/// tried again while the store refuses it (a leaving node's own polls change the records).
async fn mark_deleted(ctx: &Ctx, name: &str) -> Result<(), ApiError> {
    let repo = repo(ctx)?;
    let mut wait = Duration::from_millis(20);
    for attempt in 1.. {
        let marked = async {
            for (key, v) in repo.scan(SCAN).await? {
                if v.value.node == name && !v.value.deleted {
                    let mut next = v.value;
                    next.deleted = true;
                    repo.update(&key, v.revision, next).await?;
                }
            }
            Ok::<(), ApiError>(())
        };
        match marked.await {
            Ok(()) => break,
            Err(e) if attempt >= MARK_ATTEMPTS => return Err(e),
            Err(e) => tracing::warn!(node = name, error = %e, "deletion not recorded yet"),
        }
        tokio::time::sleep(wait).await;
        wait = (wait * 2).min(Duration::from_secs(2));
    }
    Ok(())
}

/// After the change that deleted or retired `name` is stored: its records stand, and what was
/// stored under the name alone goes, with any token made meanwhile.
async fn removed(ctx: &Ctx, name: &str, deleted: bool) -> Result<(), ApiError> {
    if deleted {
        mark_deleted(ctx, name).await?;
    }
    // A node of the same name created this instant keeps its new credential.
    if deleted && repo_of::<FarmNode>(ctx)?.get(name).await?.is_some() {
        return Ok(());
    }
    revoke_loose(ctx, name).await?;
    let contents = ctx.port::<dyn Repository<NodeContent>>()?;
    if let Some(v) = contents.get(name).await? {
        contents.delete(name, v.revision).await?;
    }
    let kills = ctx.port::<dyn Repository<NodeKillReport>>()?;
    let label = format!("farm_node:{name}");
    if let Some(v) = kills.get(&label).await? {
        kills.delete(&label, v.revision).await?;
    }
    Ok(())
}

/// The node is not leaving after all: its retirement was undone.
async fn cancel(ctx: &Ctx, name: &str) -> Result<(), ApiError> {
    let created = repo_of::<FarmNode>(ctx)?
        .get(name)
        .await?
        .map(|r| r.value.meta.created_at);
    let repo = repo(ctx)?;
    for (key, v) in repo.scan(SCAN).await? {
        let l = &v.value;
        if l.node == name && !l.deleted && created.is_none_or(|c| l.since >= c) {
            ctx.audit_write(
                AuditEvent::object("farm_leaving", name)
                    .action("farm_node.leaving_cancelled")
                    .detail(json!({"node": name})),
            )
            .await?;
            repo.delete(&key, v.revision).await?;
        }
    }
    Ok(())
}

/// What follows the deletion of farm node `name`: the records stand and are published at once.
/// In a task of its own, so that a caller that goes away does not leave them unmarked.
pub(super) async fn deleted(ctx: &Ctx, name: &str) {
    let (ctx, name) = (ctx.clone(), name.to_owned());
    let done = state::outlive(async move {
        // Flagged again after the change: a publication that ran meanwhile cleared the flag
        // made before it.
        state::announce(&ctx, "a farm node was removed").await;
        if let Err(e) = removed(&ctx, &name, true).await {
            tracing::error!(node = %name, error = %e, "removal of a farm node not finished");
        }
        publish(&ctx).await;
    })
    .await;
    if let Err(e) = done {
        tracing::error!(error = %e, "removal of a farm node not finished");
    }
}

/// What follows a change of farm node `name` from `old` to `new`, published at once.
pub(super) async fn state_changed(ctx: &Ctx, name: &str, old: NodeState, new: NodeState) {
    let (ctx, name) = (ctx.clone(), name.to_owned());
    let done = state::outlive(async move {
        state::announce(&ctx, "a farm node changed state").await;
        let done = if new == NodeState::Retired {
            removed(&ctx, &name, false).await
        } else if old == NodeState::Retired {
            cancel(&ctx, &name).await
        } else {
            Ok(())
        };
        if let Err(e) = done {
            tracing::error!(node = %name, error = %e, "change of a farm node not finished");
        }
        publish(&ctx).await;
    })
    .await;
    if let Err(e) = done {
        tracing::error!(error = %e, "change of a farm node not finished");
    }
}

async fn publish(ctx: &Ctx) {
    // Flagged by the publication itself, and tried again, when it fails.
    if let Err(e) = state::publish(ctx).await {
        tracing::warn!(error = %e, "desired state not published after a farm node change");
    }
}

/// Whether the machine of `l` has said that it stopped: since it was bound it reported the
/// generation that told it to, no release in use, and its kill list as applied.
fn said_stopped(l: &FarmLeaving) -> bool {
    let Some(told) = l.generation else {
        return false;
    };
    let stopped = l.content.as_ref().is_some_and(|c| {
        c.reported_at >= l.since
            && c.report.desired_generation.is_some_and(|g| g >= told)
            && c.report.releases.is_empty()
    });
    stopped
        && l.kill
            .as_ref()
            .is_some_and(|k| k.reported_at >= l.since && k.status == "applied")
}

/// Whether the machine of `l` may be running: it can still authenticate, or it was heard less
/// than a day ago and has not said that it stopped.
async fn may_run(ctx: &Ctx, l: &FarmLeaving) -> Result<bool, ApiError> {
    let repo = credentials(ctx)?;
    let now = ctx.now();
    let mut heard = false;
    for id in &l.credentials {
        let Some(c) = repo.get(&id.to_string()).await? else {
            continue;
        };
        let c = c.value;
        if c.revoked_at.is_none() && now < c.expires_at {
            return Ok(true);
        }
        heard |= may_hold(&c, now);
    }
    Ok(heard && !said_stopped(l))
}

/// The records that count: the node was deleted, or its record says retired, and a machine of
/// it may run. Only a change that was stored stops a node: a record of a refused one, or a
/// node table that is lost or restored, stops none.
pub(super) async fn standing(ctx: &Ctx) -> Result<Vec<Leaving>, ApiError> {
    let nodes = repo_of::<FarmNode>(ctx)?;
    let mut out = Vec::new();
    for (key, v) in repo(ctx)?.scan(SCAN).await? {
        let l = &v.value;
        let stored = l.deleted
            || nodes.get(&l.node).await?.is_some_and(|r| {
                r.value.spec.state == NodeState::Retired && r.value.meta.created_at <= l.since
            });
        if stored && may_run(ctx, l).await? {
            out.push((key, v));
        }
    }
    Ok(out)
}

/// Records of a machine whose node is gone and whose deletion was never recorded: it is told
/// nothing, and is shown so that it is not forgotten.
pub(super) async fn unrecorded(ctx: &Ctx) -> Result<Vec<Leaving>, ApiError> {
    let nodes = repo_of::<FarmNode>(ctx)?;
    let mut out = Vec::new();
    for (key, v) in repo(ctx)?.scan(SCAN).await? {
        let l = &v.value;
        if !l.deleted && nodes.get(&l.node).await?.is_none() && may_run(ctx, l).await? {
            out.push((key, v));
        }
    }
    Ok(out)
}

/// The record that holds the calling node's credential.
pub(super) async fn of_caller(ctx: &Ctx) -> Result<Option<Leaving>, ApiError> {
    let principal = ctx.principal();
    let Some(NodeRef::FarmNode { .. }) = &principal.node else {
        return Ok(None);
    };
    let Some(id) = principal.id.strip_prefix("node:") else {
        return Ok(None);
    };
    Ok(standing(ctx)
        .await?
        .into_iter()
        .find(|(_, v)| v.value.credentials.iter().any(|c| c.to_string() == id)))
}

/// Whether a record holds credential `id`.
pub(super) async fn holds(ctx: &Ctx, id: NodeCredentialId) -> Result<bool, ApiError> {
    Ok(standing(ctx)
        .await?
        .iter()
        .any(|(_, v)| v.value.credentials.contains(&id)))
}

/// Changes record `key`, again when it changed meanwhile.
async fn edit(
    ctx: &Ctx,
    key: &str,
    change: impl Fn(&mut FarmLeaving) -> bool,
) -> Result<(), ApiError> {
    let repo = repo(ctx)?;
    for _ in 0..3 {
        let Some(current) = repo.get(key).await? else {
            return Ok(());
        };
        let mut next = current.value;
        if !change(&mut next) {
            return Ok(());
        }
        match repo.update(key, current.revision, next).await {
            Ok(_) => return Ok(()),
            Err(StoreError::Conflict { .. }) => {}
            Err(e) => return Err(e.into()),
        }
    }
    Ok(())
}

/// Keeps what a leaving node says of its content, and revokes it when that was the last thing
/// awaited.
pub(super) async fn note_content(
    ctx: &Ctx,
    key: &str,
    content: NodeContent,
) -> Result<(), ApiError> {
    edit(ctx, key, |l| {
        l.content = Some(content.clone());
        true
    })
    .await?;
    revoke_if_left(ctx, key).await
}

/// As [`note_content`], for what it says of its kill list.
pub(super) async fn note_kill(
    ctx: &Ctx,
    key: &str,
    generation: u64,
    status: &str,
) -> Result<(), ApiError> {
    let now = ctx.now();
    edit(ctx, key, |l| {
        let known = l.kill.as_ref().is_some_and(|k| {
            k.generation == generation
                && k.status == status
                && now
                    .duration_since(k.reported_at)
                    .is_some_and(|d| d < REFRESH)
        });
        if !known {
            l.kill = Some(NodeKillReport {
                node: format!("farm_node:{}", l.node),
                generation,
                status: status.to_owned(),
                reported_at: now,
                stopped_document: None,
            });
        }
        !known
    })
    .await?;
    revoke_if_left(ctx, key).await
}

/// Records the generation that first told these machines to stop.
pub(super) async fn mark_published(ctx: &Ctx, keys: &[String], generation: u64) {
    for key in keys {
        let marked = edit(ctx, key, |l| {
            let first = l.generation.is_none();
            l.generation.get_or_insert(generation);
            first
        })
        .await;
        if let Err(e) = marked {
            tracing::warn!(error = %e, "publication of a leaving node not recorded");
        }
    }
}

/// Revokes a leaving machine once it has said that it stopped. What it said is stored before.
async fn revoke_if_left(ctx: &Ctx, key: &str) -> Result<(), ApiError> {
    let repo = repo(ctx)?;
    let Some(current) = repo.get(key).await? else {
        return Ok(());
    };
    let l = &current.value;
    if !said_stopped(l) {
        return Ok(());
    }
    revoke(
        ctx,
        &l.credentials,
        "the removed farm node reported that it stopped",
    )
    .await?;
    // Stopped and revoked, the record no longer stands ([`may_run`]): dropping it only tidies.
    match repo.delete(key, current.revision).await {
        Ok(()) | Err(StoreError::Conflict { .. } | StoreError::NotFound) => Ok(()),
        Err(e) => Err(e.into()),
    }
}

/// Revokes those of `ids` that are not revoked yet.
async fn revoke(ctx: &Ctx, ids: &[NodeCredentialId], reason: &str) -> Result<(), ApiError> {
    let repo = credentials(ctx)?;
    for id in ids {
        let key = id.to_string();
        let Some(v) = repo.get(&key).await? else {
            continue;
        };
        if v.value.revoked_at.is_some() {
            continue;
        }
        let mut next = v.value;
        next.revoked_at = Some(ctx.now());
        ctx.audit_write(
            AuditEvent::object("node_credential", next.id)
                .action("node_credential.revoke")
                .detail(json!({"node": next.node.label(), "reason": reason})),
        )
        .await?;
        // A concurrent change fails the whole write: the caller tries again.
        repo.update(&key, v.revision, next).await?;
    }
    Ok(())
}

/// Why record `l` still stands.
pub(super) async fn waiting_for(ctx: &Ctx, l: &FarmLeaving) -> Result<Vec<String>, ApiError> {
    let how = if l.deleted { "deleted" } else { "retired" };
    let mut out = vec![format!(
        "leaving since {}: {how}; its credential is revoked once it reports that it stopped",
        l.since
    )];
    let report = l.content.as_ref().filter(|c| c.reported_at >= l.since);
    match (l.generation, report) {
        (None, _) => out.push("the publication that stops it has not been made".to_owned()),
        (Some(g), report) => {
            if report.is_none_or(|c| c.report.desired_generation.is_none_or(|a| a < g)) {
                out.push(format!("has not reported generation {g}"));
            }
        }
    }
    for why in report.iter().flat_map(|c| &c.report.desired_state_problems) {
        out.push(health::desired_state_reason(*why).to_owned());
    }
    let releases = l.content.as_ref().map_or(0, |c| c.report.releases.len());
    if releases > 0 {
        out.push(format!("last reported {releases} releases in use"));
    }
    let kill = l.kill.as_ref().filter(|k| k.reported_at >= l.since);
    if !kill.is_some_and(|k| k.status == "applied") {
        out.push("has not reported its kill list as applied".to_owned());
    }
    if let Some(why) = kill.and_then(|k| health::kill_list_reason(&k.status)) {
        out.push(why.to_owned());
    }
    let now = ctx.now();
    let repo = credentials(ctx)?;
    let mut valid_until = None;
    let mut heard = l.kill.as_ref().map(|k| k.reported_at);
    for id in &l.credentials {
        let Some(c) = repo.get(&id.to_string()).await? else {
            continue;
        };
        let c = c.value;
        heard = heard.max(c.last_used_at);
        if c.revoked_at.is_none() && now < c.expires_at {
            valid_until = valid_until.max(Some(c.expires_at));
        }
    }
    match valid_until {
        Some(until) => out.push(format!(
            "its credential is valid until {until}: a node that never answers keeps it until \
             then, unless it is revoked"
        )),
        None => {
            let last = heard.map_or_else(String::new, |t| format!(" (last heard {t})"));
            out.push(format!(
                "its credential is revoked or expired{last}: it can no longer be told to stop. \
                 A machine that still runs keeps what it holds and stops everything a day after \
                 its last kill list"
            ));
        }
    }
    Ok(out)
}
