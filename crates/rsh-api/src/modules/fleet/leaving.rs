//! Removed farm nodes stop before their credential goes.
//!
//! Deleting or retiring a farm node binds each machine that used a credential of it to a
//! [`FarmLeaving`] record and publishes at once. While the record stands, the holder of those
//! credentials is served a signed desired state with only itself, `down`, an empty catalogue,
//! no object, and the kill list. Its credentials are revoked once it reports that generation,
//! no release in use and the kill list applied; a machine that never does stays visible until
//! someone revokes its credential.
//!
//! Nothing else stops a node. An unregistered node that no record binds is refused, which
//! changes nothing on it, and a new node of the same name has other credentials.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::Duration;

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
/// A node without a current kill list stops everything after this at the latest, so a
/// credential that expired longer ago belongs to no running node.
const DARK_AFTER: Duration = Duration::from_secs(86_400);
/// An unchanged kill report is written again after this long.
const REFRESH: Duration = Duration::from_secs(15);

/// A stored record, by its key.
pub(super) type Leaving = (String, Versioned<FarmLeaving>);

fn repo(ctx: &Ctx) -> Result<Arc<dyn Repository<FarmLeaving>>, ApiError> {
    ctx.port::<dyn Repository<FarmLeaving>>()
}

fn credentials(ctx: &Ctx) -> Result<Arc<dyn Repository<NodeCredentialRecord>>, ApiError> {
    ctx.port::<dyn Repository<NodeCredentialRecord>>()
}

/// The credentials of farm node `name` that are not revoked, one entry per machine: a rotated
/// credential and the one that replaced it are the same machine's. Keyed by the newest.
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
    for c in theirs.values().filter(|c| c.revoked_at.is_none()) {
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

/// Binds every machine of farm node `name` that may be running to a record. Written before the
/// node's record changes: it counts only once the node is gone or retired ([`standing`]).
pub(super) async fn open(ctx: &Ctx, name: &str) -> Result<(), ApiError> {
    let Some(record) = repo_of::<FarmNode>(ctx)?.get(name).await? else {
        return Ok(());
    };
    let repo = repo(ctx)?;
    let existing = repo.scan(SCAN).await?;
    // Bound to a node of this name that was deleted earlier: not this one's.
    let earlier: BTreeSet<NodeCredentialId> = existing
        .iter()
        .filter(|(_, l)| l.value.deleted && l.value.node == name)
        .flat_map(|(_, l)| l.value.credentials.iter().copied())
        .collect();
    let content = ctx
        .port::<dyn Repository<NodeContent>>()?
        .get(name)
        .await?
        .map(|v| v.value);
    let kill = ctx
        .port::<dyn Repository<NodeKillReport>>()?
        .get(&format!("farm_node:{name}"))
        .await?
        .map(|v| v.value);
    let now = ctx.now();
    for (newest, machine) in machines(ctx, name).await? {
        // A machine that never authenticated holds nothing from here, and one refused for a
        // day has stopped by itself.
        let used = machine.iter().any(|c| c.last_used_at.is_some());
        let dark = machine.iter().all(|c| {
            now.duration_since(c.expires_at)
                .is_some_and(|d| d >= DARK_AFTER)
        });
        let ids: Vec<NodeCredentialId> = machine
            .iter()
            .map(|c| c.id)
            .filter(|id| !earlier.contains(id))
            .collect();
        if !used || dark || ids.is_empty() {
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
    Ok(())
}

/// After the change that deleted or retired `name` is stored: its records stand, the
/// credentials no record holds go, and what was stored under the name alone goes with them, so
/// that a new node of that name does not show it.
async fn removed(ctx: &Ctx, name: &str, deleted: bool) -> Result<(), ApiError> {
    let repo = repo(ctx)?;
    let records = repo.scan(SCAN).await?;
    if deleted {
        for (key, v) in &records {
            if v.value.node == name && !v.value.deleted {
                let mut next = v.value.clone();
                next.deleted = true;
                repo.update(key, v.revision, next).await?;
            }
        }
    }
    let held: BTreeSet<NodeCredentialId> = records
        .iter()
        .flat_map(|(_, v)| v.value.credentials.iter().copied())
        .collect();
    // A node of the same name created this instant keeps its new credential.
    let taken = deleted && repo_of::<FarmNode>(ctx)?.get(name).await?.is_some();
    if !taken {
        let loose: Vec<NodeCredentialId> = machines(ctx, name)
            .await?
            .into_values()
            .flatten()
            .map(|c| c.id)
            .filter(|id| !held.contains(id))
            .collect();
        let reason = "the removed farm node has no running machine with it";
        revoke(ctx, &loose, reason).await?;
        let contents = ctx.port::<dyn Repository<NodeContent>>()?;
        if let Some(v) = contents.get(name).await? {
            contents.delete(name, v.revision).await?;
        }
        let kills = ctx.port::<dyn Repository<NodeKillReport>>()?;
        let label = format!("farm_node:{name}");
        if let Some(v) = kills.get(&label).await? {
            kills.delete(&label, v.revision).await?;
        }
    }
    Ok(())
}

/// The node is not leaving after all: its retirement was undone.
async fn cancel(ctx: &Ctx, name: &str) -> Result<(), ApiError> {
    let repo = repo(ctx)?;
    for (key, v) in repo.scan(SCAN).await? {
        if v.value.node == name && !v.value.deleted {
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
pub(super) async fn deleted(ctx: &Ctx, name: &str) {
    if let Err(e) = removed(ctx, name, true).await {
        tracing::error!(node = name, error = %e, "removal of a farm node not finished");
    }
    publish(ctx).await;
}

/// What follows a change of farm node `name` from `old` to `new`, published at once.
pub(super) async fn state_changed(ctx: &Ctx, name: &str, old: NodeState, new: NodeState) {
    let done = if new == NodeState::Retired {
        removed(ctx, name, false).await
    } else if old == NodeState::Retired {
        cancel(ctx, name).await
    } else {
        Ok(())
    };
    if let Err(e) = done {
        tracing::error!(node = name, error = %e, "change of a farm node not finished");
    }
    publish(ctx).await;
}

async fn publish(ctx: &Ctx) {
    // Flagged by the publication itself, and tried again, when it fails.
    if let Err(e) = state::publish(ctx).await {
        tracing::warn!(error = %e, "desired state not published after a farm node change");
    }
}

/// The records that count: the node is deleted, retired, or its record is a newer one.
pub(super) async fn standing(ctx: &Ctx) -> Result<Vec<Leaving>, ApiError> {
    let nodes = repo_of::<FarmNode>(ctx)?;
    let mut out = Vec::new();
    for (key, v) in repo(ctx)?.scan(SCAN).await? {
        let l = &v.value;
        let counts = l.deleted
            || nodes.get(&l.node).await?.is_none_or(|r| {
                r.value.spec.state == NodeState::Retired || r.value.meta.created_at > l.since
            });
        if counts {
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

/// Revokes a leaving machine once it has stopped: since it was bound it reported the
/// generation that told it to, no release in use, and its kill list as applied.
async fn revoke_if_left(ctx: &Ctx, key: &str) -> Result<(), ApiError> {
    let repo = repo(ctx)?;
    let Some(current) = repo.get(key).await? else {
        return Ok(());
    };
    let l = &current.value;
    let Some(told) = l.generation else {
        return Ok(());
    };
    let stopped = l.content.as_ref().is_some_and(|c| {
        c.reported_at >= l.since
            && c.report.desired_generation.is_some_and(|g| g >= told)
            && c.report.releases.is_empty()
    });
    let listed = l
        .kill
        .as_ref()
        .is_some_and(|k| k.reported_at >= l.since && k.status == "applied");
    if !stopped || !listed {
        return Ok(());
    }
    revoke(ctx, &l.credentials, "the removed farm node reported that it stopped").await?;
    match repo.delete(key, current.revision).await {
        // Changed meanwhile: the next report removes it.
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

/// Takes credential `id`, revoked by hand, out of the records.
pub(super) async fn forget_credential(ctx: &Ctx, id: NodeCredentialId) -> Result<(), ApiError> {
    let repo = repo(ctx)?;
    for (key, v) in repo.scan(SCAN).await? {
        if !v.value.credentials.contains(&id) {
            continue;
        }
        if v.value.credentials.len() == 1 {
            repo.delete(&key, v.revision).await?;
        } else {
            let mut next = v.value;
            next.credentials.retain(|c| *c != id);
            repo.update(&key, v.revision, next).await?;
        }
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
    let mut live = false;
    for id in &l.credentials {
        live |= repo
            .get(&id.to_string())
            .await?
            .is_some_and(|c| c.value.revoked_at.is_none() && now < c.value.expires_at);
    }
    if !live {
        out.push(
            "its credential expired: it can no longer be told to stop; it stops by itself at \
             most 24 h after its last kill list"
                .to_owned(),
        );
    }
    Ok(out)
}
