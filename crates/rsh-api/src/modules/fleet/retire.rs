//! Retired and deleted sensors stop before their credential goes.
//!
//! Such a sensor keeps a live credential until it has stopped. It is served a signed desired
//! state that tells it to (the sensor `down`, or not listed, and no decoys), and the kill list
//! names it. When it has fetched that document and reported a kill list that names it as
//! applied, its credentials are revoked.

use std::collections::BTreeMap;

use rsh_core::fleet::{NodeState, Sensor};
use serde_json::json;

use super::model::{NodeKillReport, Published};
use super::state::KILL_KEY;
use crate::app::Ctx;
use crate::audit::AuditEvent;
use crate::auth::node::{NodeCredentialRecord, NodeRef};
use crate::error::ApiError;
use crate::modules::shared::repo_of;
use crate::store::{Repository, StoreError, Versioned};

const SCAN: usize = 100_000;

/// Live (not revoked, not expired) credentials of sensors, by sensor id.
pub(super) type Credentials = BTreeMap<String, Vec<(String, Versioned<NodeCredentialRecord>)>>;

pub(super) async fn live_credentials(ctx: &Ctx) -> Result<Credentials, ApiError> {
    let now = ctx.now();
    let mut out = Credentials::new();
    let all = ctx
        .port::<dyn Repository<NodeCredentialRecord>>()?
        .scan(SCAN)
        .await?;
    for (key, v) in all {
        if v.value.revoked_at.is_some() || now >= v.value.expires_at {
            continue;
        }
        if let NodeRef::Sensor { sensor_id } = &v.value.node {
            out.entry(sensor_id.to_string())
                .or_default()
                .push((key, v));
        }
    }
    Ok(out)
}

/// Revokes every live credential of farm node `name`.
pub(super) async fn revoke_farm_credentials(
    ctx: &Ctx,
    name: &str,
    reason: &str,
) -> Result<(), ApiError> {
    let repo = ctx.port::<dyn Repository<NodeCredentialRecord>>()?;
    let now = ctx.now();
    for (key, v) in repo.scan(SCAN).await? {
        let theirs = matches!(&v.value.node, NodeRef::FarmNode { name: n } if n == name);
        if !theirs || v.value.revoked_at.is_some() || now >= v.value.expires_at {
            continue;
        }
        let mut next = v.value;
        next.revoked_at = Some(now);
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

/// The record of sensor `id` when it is retired or deleted (`Some(None)`: deleted), `None`
/// while it is a sensor of the fleet.
pub(super) async fn retired(ctx: &Ctx, id: &str) -> Result<Option<Option<Sensor>>, ApiError> {
    Ok(match repo_of::<Sensor>(ctx)?.get(id).await? {
        None => Some(None),
        Some(v) if v.value.spec.state == NodeState::Retired => Some(Some(v.value.spec)),
        Some(_) => None,
    })
}

/// The retired and deleted sensors that still hold a live credential.
pub(super) async fn stopping(ctx: &Ctx) -> Result<BTreeMap<String, Option<Sensor>>, ApiError> {
    let mut out = BTreeMap::new();
    for id in live_credentials(ctx).await?.into_keys() {
        if let Some(record) = retired(ctx, &id).await? {
            out.insert(id, record);
        }
    }
    Ok(out)
}

/// Records that node `node` fetched the document of `generation` that tells it to stop.
pub(super) async fn note_stop_document(
    ctx: &Ctx,
    node: &str,
    generation: u64,
) -> Result<(), ApiError> {
    let repo = ctx.port::<dyn Repository<NodeKillReport>>()?;
    match repo.get(node).await? {
        Some(c) => {
            let mut next = c.value;
            next.stopped_document = Some(generation);
            repo.update(node, c.revision, next).await?;
        }
        None => {
            let report = NodeKillReport {
                node: node.to_owned(),
                generation: 0,
                status: "missing".to_owned(),
                reported_at: ctx.now(),
                stopped_document: Some(generation),
            };
            repo.insert(node, report).await?;
        }
    }
    Ok(())
}

/// Revokes the calling sensor's credentials once it has stopped: it is retired or deleted, it
/// fetched the document that says so, and it now reports, as applied, a kill list that names
/// it.
pub(super) async fn revoke_if_stopped(
    ctx: &Ctx,
    generation: u64,
    status: &str,
) -> Result<(), ApiError> {
    let Some(node @ NodeRef::Sensor { sensor_id }) = ctx.principal().node.as_ref() else {
        return Ok(());
    };
    let id = sensor_id.to_string();
    let node = node.label();
    if status != "applied" || retired(ctx, &id).await?.is_none() {
        return Ok(());
    }
    let listed = ctx
        .port::<dyn Repository<Published>>()?
        .get(KILL_KEY)
        .await?
        .and_then(|p| {
            let first = p.value.retired.get(&id).copied()?;
            Some((first, p.value.generation))
        });
    let carries = listed.is_some_and(|(first, last)| (first..=last).contains(&generation));
    let fetched = ctx
        .port::<dyn Repository<NodeKillReport>>()?
        .get(&node)
        .await?
        .is_some_and(|r| r.value.stopped_document.is_some());
    if !carries || !fetched {
        return Ok(());
    }
    let repo = ctx.port::<dyn Repository<NodeCredentialRecord>>()?;
    let now = ctx.now();
    for (key, v) in live_credentials(ctx)
        .await?
        .remove(&id)
        .unwrap_or_default()
    {
        let mut next = v.value;
        next.revoked_at = Some(now);
        ctx.audit_write(
            AuditEvent::object("node_credential", next.id)
                .action("node_credential.revoke")
                .detail(json!({
                    "node": node,
                    "reason": "the retired sensor reported that it stopped",
                    "kill_list_generation": generation,
                })),
        )
        .await?;
        match repo.update(&key, v.revision, next).await {
            // Changed meanwhile: the next report revokes it.
            Ok(_) | Err(StoreError::Conflict { .. }) => {}
            Err(e) => return Err(e.into()),
        }
    }
    Ok(())
}
