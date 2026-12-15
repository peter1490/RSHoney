//! Advancing a world in time without changing anything an attacker may have seen.
//!
//! A refresh moves the reference time forward and appends what the elapsed time produced:
//! new mail threads, new log segments, renewed certificates (each renewal is a new
//! certificate pointing at its predecessor). Existing entities are never rewritten; the
//! result is verified with [`crate::freeze::diff`], which must show only additions outside
//! the world's metadata.

use std::collections::BTreeMap;

use rsh_core::Timestamp;
use serde::{Deserialize, Serialize};

use crate::calendar::{DAY, MINUTE};
use crate::catalog::Catalog;
use crate::error::WorldError;
use crate::freeze::{ChangeKind, Diff, content_hash, diff};
use crate::generate::{Ctx, hosts as host_gen, mail, shell};
use crate::model::{Certificate, HostRole, RefreshRecord, World};
use crate::packs::Packs;

/// Longest refresh step accepted at once.
pub const MAX_REFRESH_DAYS: i64 = 400;

/// What a refresh did.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RefreshReport {
    /// Previous reference time.
    pub from: Timestamp,
    /// New reference time.
    pub to: Timestamp,
    /// Entities added, by collection.
    pub added: BTreeMap<String, u32>,
    /// The verified difference between the old and the new world.
    pub diff: Diff,
}

/// Collections a refresh may change (other than by adding entities).
pub const REFRESH_MUTABLE: &[&str] = &["meta"];

/// Verifies that `new` only adds to `old` (apart from the metadata) and returns the diff.
pub fn verify_refresh(old: &World, new: &World) -> Result<Diff, WorldError> {
    let d = diff(old, new)?;
    let bad = d.non_additive(REFRESH_MUTABLE);
    if let Some(first) = bad.first() {
        return Err(WorldError::Refresh(format!(
            "{} change(s) to existing entities, first: {:?} {} `{}` {:?}",
            bad.len(),
            first.kind,
            first.collection,
            first.id,
            first.fields
        )));
    }
    Ok(d)
}

/// Advances `world` to `to`. The catalogue and packs must be the ones the world was built
/// with (the specification is taken from the world itself).
pub fn refresh(
    world: &World,
    to: Timestamp,
    packs: &Packs,
    catalog: &Catalog,
) -> Result<(World, RefreshReport), WorldError> {
    let from = world.meta.reference_time;
    let (from_s, to_s) = (from.unix_seconds(), to.unix_seconds());
    if to_s <= from_s {
        return Err(WorldError::Refresh(format!("{to} is not after {from}")));
    }
    if to_s - from_s > MAX_REFRESH_DAYS * DAY {
        return Err(WorldError::Refresh(format!(
            "a refresh step is limited to {MAX_REFRESH_DAYS} days"
        )));
    }
    let hash_before = content_hash(world)?;
    let spec = world.meta.spec.clone();
    let n = world.meta.refreshes.len() + 1;
    let label = format!("refresh-{n}");
    let mut ctx = Ctx::for_world(world.clone(), to_s, packs, catalog, &spec)?;
    mail::add_threads(
        &mut ctx,
        from_s,
        to_s,
        spec.content.threads_per_mailbox,
        &label,
    )?;
    shell::extend_logs(&mut ctx, from_s, to_s, &label)?;
    renew_certificates(&mut ctx, from_s, to_s, &label)?;
    let mut new = ctx.into_world()?;

    // Count additions, record the refresh.
    let d = verify_refresh(world, &new)?;
    let mut added: BTreeMap<String, u32> = BTreeMap::new();
    for c in d.changes.iter().filter(|c| c.kind == ChangeKind::Added) {
        *added.entry(c.collection.clone()).or_insert(0) += 1;
    }
    new.meta.reference_time = to;
    new.meta.refreshes.push(RefreshRecord {
        from,
        to,
        hash_before,
        added: added.clone(),
    });
    let d = verify_refresh(world, &new)?;
    Ok((
        new,
        RefreshReport {
            from,
            to,
            added,
            diff: d,
        },
    ))
}

/// Renews every certificate chain whose newest certificate is due between `from` and `to`.
fn renew_certificates(
    ctx: &mut Ctx<'_>,
    from: i64,
    to: i64,
    label: &str,
) -> Result<(), WorldError> {
    let w = ctx.w()?;
    let max = usize::try_from(ctx.spec.limits.max_certificates).unwrap_or(usize::MAX);
    let cal = w.organisation.calendar.clone();
    let mut rng = ctx.stream(&format!("{label}:certificates"));
    let successors: std::collections::BTreeSet<&crate::model::CertId> = w
        .certificates
        .iter()
        .filter_map(|c| c.predecessor.as_ref())
        .collect();
    let heads: Vec<&Certificate> = w
        .certificates
        .iter()
        .filter(|c| !successors.contains(&c.id) && !c.is_ca && c.renew_before_days > 0)
        .collect();
    let mut certs = w.certificates.clone();
    let mut notes = Vec::new();
    for head in heads {
        let Some(h) = w.hosts.iter().find(|h| h.id == head.host) else {
            continue;
        };
        if h.role == HostRole::Workstation {
            continue;
        }
        let Some(practice) = host_gen::practice_for(ctx, h) else {
            continue;
        };
        if practice.id != head.practice {
            notes.push(format!(
                "certificate {} not renewed: its practice `{}` is no longer the host's",
                head.id, head.practice
            ));
            continue;
        }
        let nb = head.not_before.unix_seconds();
        let na = head.not_after.unix_seconds();
        // A renewal the attacker could have seen before `from` would contradict what they saw:
        // renewals happen strictly after the previous reference time.
        let next = host_gen::renewal_at(&cal, &mut rng, &practice, nb, na).max(from + 10 * MINUTE);
        if next > to - MINUTE {
            continue;
        }
        let ca = host_gen::ca_cert(w);
        let params = host_gen::params_for(w, ca, h, &practice);
        host_gen::issue_chain(
            &mut certs,
            max,
            &cal,
            &mut rng,
            h,
            &params,
            next,
            Some(head.id.clone()),
            to,
        )?;
    }
    for n in notes {
        ctx.note(n);
    }
    ctx.wm()?.certificates = certs;
    Ok(())
}
