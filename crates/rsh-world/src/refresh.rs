//! Advancing a world in time without contradicting anything an attacker may have seen.
//!
//! A refresh moves the reference time forward and applies what the elapsed time produced:
//! departures and hires (with the new hires' workstations, mailboxes, home directories and
//! group memberships), logons and password changes, patches and reboots (with the rebooted hosts' process lists), new
//! documents on the department shares, new mail threads, new log segments, renewed
//! certificates (each renewal is a new certificate pointing at its predecessor), and the
//! directory entries that mirror those changes.
//!
//! Every change happens after the previous reference time. The result is verified with
//! [`verify_refresh`]: entities are only added, except for the fields listed in
//! [`REFRESH_MUTABLE_FIELDS`], which only move forward in time (a departure is never undone,
//! a boot never goes back, a share only gains files), and except for log rotation: once the
//! logs reach `max_log_entries`, the oldest segments are dropped (those past their stream's
//! retention first), never the newest of a stream.

use std::collections::{BTreeMap, BTreeSet};

use rsh_core::Timestamp;
use serde::{Deserialize, Serialize};

use crate::calendar::{DAY, MINUTE};
use crate::catalog::Catalog;
use crate::error::WorldError;
use crate::freeze::{ChangeKind, Diff, EntityChange, content_hash, diff};
use crate::generate::{Ctx, device, dns, evolve, files, hosts as host_gen, mail, shell, system};
use crate::model::{Certificate, EntryKind, HostRole, RefreshRecord, World};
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
    /// Existing entities changed, by collection (only in the fields a refresh may change).
    #[serde(default)]
    pub changed: BTreeMap<String, u32>,
    /// People who left during the window.
    #[serde(default)]
    pub left: u32,
    /// People hired during the window.
    #[serde(default)]
    pub hired: u32,
    /// Hosts that installed a patch during the window.
    #[serde(default)]
    pub patched: u32,
    /// Documents added to department shares.
    #[serde(default)]
    pub documents: u32,
}

/// Collections a refresh may change as a whole (other than by adding entities).
pub const REFRESH_MUTABLE: &[&str] = &["meta"];

/// Fields of existing entities a refresh may change, by collection.
pub const REFRESH_MUTABLE_FIELDS: &[(&str, &[&str])] = &[
    (
        "people",
        &["left", "disabled", "last_logon", "password_last_set"],
    ),
    ("hosts", &["patch", "last_boot", "applications"]),
    ("groups", &["members"]),
    ("content.file_trees", &["entries"]),
    ("content.device_configs", &["vpn_users"]),
    ("content.shells", &["processes"]),
    ("content.directory", &["attributes"]),
    ("content.dns_zones", &["records"]),
    (
        "content.host_systems",
        &["runs", "accounts", "groups", "mail"],
    ),
];

fn field_change_allowed(c: &EntityChange) -> bool {
    c.kind == ChangeKind::Changed
        && REFRESH_MUTABLE_FIELDS
            .iter()
            .find(|(col, _)| *col == c.collection)
            .is_some_and(|(_, fields)| {
                !c.fields.is_empty() && c.fields.iter().all(|f| fields.contains(&f.as_str()))
            })
}

/// Verifies that `new` only adds to `old`, apart from the metadata and the fields listed in
/// [`REFRESH_MUTABLE_FIELDS`], and that those fields only moved forward: returns the diff.
pub fn verify_refresh(old: &World, new: &World) -> Result<Diff, WorldError> {
    let d = diff(old, new)?;
    let rotated = rotated_out(old, new);
    let bad: Vec<&EntityChange> = d
        .non_additive(REFRESH_MUTABLE)
        .into_iter()
        .filter(|c| !field_change_allowed(c))
        .filter(|c| {
            !(c.kind == ChangeKind::Removed
                && c.collection == "content.log_segments"
                && rotated.contains(c.id.as_str()))
        })
        .collect();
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
    forward_only(old, new)?;
    Ok(d)
}

/// The log segments of `old` that log rotation may have taken: those missing from `new`
/// while their stream goes on there, with nothing older than them left.
fn rotated_out<'o>(old: &'o World, new: &World) -> BTreeSet<&'o str> {
    let present: BTreeSet<&str> = new
        .content
        .log_segments
        .iter()
        .map(|s| s.id.as_str())
        .collect();
    let mut oldest_left: BTreeMap<&str, Timestamp> = BTreeMap::new();
    for s in &new.content.log_segments {
        let at = oldest_left.entry(s.stream.as_str()).or_insert(s.start);
        *at = (*at).min(s.start);
    }
    old.content
        .log_segments
        .iter()
        .filter(|s| !present.contains(s.id.as_str()))
        .filter(|s| {
            oldest_left
                .get(s.stream.as_str())
                .is_some_and(|left| s.end <= *left)
        })
        .map(|s| s.id.as_str())
        .collect()
}

/// The mutable fields only move forward, and only after the old reference time.
fn forward_only(old: &World, new: &World) -> Result<(), WorldError> {
    let then = old.meta.reference_time;
    let fail = |what: String| Err(WorldError::Refresh(what));
    let people: BTreeMap<&str, &crate::model::Person> =
        new.people.iter().map(|p| (p.id.as_str(), p)).collect();
    for p in &old.people {
        let Some(q) = people.get(p.id.as_str()) else {
            continue;
        };
        if p.left.is_some() && q.left != p.left {
            return fail(format!("person {}: a departure was rewritten", p.id));
        }
        if q.left != p.left && q.left.is_some_and(|l| l <= then) {
            return fail(format!(
                "person {}: departure before the last refresh",
                p.id
            ));
        }
        if p.disabled && !q.disabled {
            return fail(format!(
                "person {}: a disabled account was re-enabled",
                p.id
            ));
        }
        if q.last_logon != p.last_logon
            && (q.last_logon < p.last_logon || q.last_logon.is_some_and(|l| l <= then))
        {
            return fail(format!("person {}: last logon moved back", p.id));
        }
        if q.password_last_set != p.password_last_set && q.password_last_set <= then {
            return fail(format!("person {}: password change moved back", p.id));
        }
    }
    let hosts: BTreeMap<&str, &crate::model::Host> =
        new.hosts.iter().map(|h| (h.id.as_str(), h)).collect();
    let mut rebooted = std::collections::BTreeSet::new();
    for h in &old.hosts {
        let Some(g) = hosts.get(h.id.as_str()) else {
            continue;
        };
        if g.last_boot != h.last_boot {
            if g.last_boot <= then || g.last_boot < h.last_boot {
                return fail(format!("host {}: last boot moved back", h.id));
            }
            rebooted.insert(h.id.as_str());
        }
        if g.patch != h.patch && g.patch.as_ref().is_none_or(|p| p.installed <= then) {
            return fail(format!("host {}: a patch was removed or backdated", h.id));
        }
        if g.applications != h.applications {
            let forward = g.applications.len() == h.applications.len()
                && g.applications.iter().zip(&h.applications).all(|(n, o)| {
                    n == o
                        || (n.product == o.product
                            && n.released >= o.released
                            && n.installed > then)
                });
            if !forward {
                return fail(format!(
                    "host {}: an application was removed or backdated",
                    h.id
                ));
            }
        }
    }
    let systems: BTreeMap<&str, &crate::system::HostSystem> = new
        .content
        .host_systems
        .iter()
        .map(|s| (s.id.as_str(), s))
        .collect();
    for s in &old.content.host_systems {
        let Some(t) = systems.get(s.id.as_str()) else {
            continue;
        };
        let kept = t.runs.starts_with(&s.runs)
            && t.accounts.starts_with(&s.accounts)
            && t.mail.starts_with(&s.mail)
            && s.groups.iter().all(|g| {
                t.groups.iter().any(|h| {
                    h.name == g.name && h.gid == g.gid && h.members.starts_with(&g.members)
                })
            });
        if !kept {
            return fail(format!(
                "system {}: something was removed or rewritten",
                s.id
            ));
        }
    }
    let configs: BTreeMap<&str, &crate::model::DeviceConfig> = new
        .content
        .device_configs
        .iter()
        .map(|c| (c.id.as_str(), c))
        .collect();
    let left: BTreeMap<&str, Option<Timestamp>> =
        new.people.iter().map(|p| (p.id.as_str(), p.left)).collect();
    for c in &old.content.device_configs {
        let Some(d) = configs.get(c.id.as_str()) else {
            continue;
        };
        for u in &c.vpn_users {
            let departed = u
                .person
                .as_ref()
                .and_then(|id| left.get(id.as_str()).copied().flatten())
                .is_some_and(|l| l > then);
            if !departed && !d.vpn_users.contains(u) {
                return fail(format!(
                    "device {}: a VPN user was removed or rewritten",
                    c.id
                ));
            }
        }
        if d.vpn_users
            .iter()
            .any(|u| !c.vpn_users.contains(u) && u.created <= then)
        {
            return fail(format!("device {}: a VPN user is backdated", c.id));
        }
    }
    let shells: BTreeMap<&str, &crate::model::ShellState> = new
        .content
        .shells
        .iter()
        .map(|s| (s.id.as_str(), s))
        .collect();
    for s in &old.content.shells {
        if let Some(t) = shells.get(s.id.as_str())
            && t.processes != s.processes
            && !rebooted.contains(s.host.as_str())
        {
            return fail(format!(
                "shell {}: processes changed without a reboot",
                s.id
            ));
        }
    }
    let zones: BTreeMap<&str, &crate::model::DnsZone> = new
        .content
        .dns_zones
        .iter()
        .map(|z| (z.id.as_str(), z))
        .collect();
    for z in &old.content.dns_zones {
        let Some(y) = zones.get(z.id.as_str()) else {
            continue;
        };
        if !y.records.starts_with(&z.records) {
            return fail(format!("zone {}: a record was removed or rewritten", z.id));
        }
    }
    let trees: BTreeMap<&str, &crate::model::FileTree> = new
        .content
        .file_trees
        .iter()
        .map(|t| (t.id.as_str(), t))
        .collect();
    for t in &old.content.file_trees {
        let Some(u) = trees.get(t.id.as_str()) else {
            continue;
        };
        if u.entries == t.entries {
            continue;
        }
        let entries: BTreeMap<&str, &crate::model::FileEntry> =
            u.entries.iter().map(|e| (e.path.as_str(), e)).collect();
        for e in &t.entries {
            let same = entries.get(e.path.as_str()).is_some_and(|f| {
                if e.kind == EntryKind::Dir {
                    f.kind == EntryKind::Dir
                        && f.created == e.created
                        && f.owner == e.owner
                        && f.modified >= e.modified
                } else {
                    *f == e
                }
            });
            if !same {
                return fail(format!(
                    "file tree {}: `{}` was rewritten or removed",
                    t.id, e.path
                ));
            }
        }
        for f in &u.entries {
            if !t.entries.iter().any(|e| e.path == f.path) && f.created <= then {
                return fail(format!("file tree {}: `{}` is backdated", t.id, f.path));
            }
        }
    }
    Ok(())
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
    // People first: who left must not write mail or log on after leaving.
    let staff = evolve::staff(&mut ctx, from_s, to_s, &label)?;
    let patched = evolve::maintain_hosts(&mut ctx, from_s, to_s, &label)?;
    shell::restart_processes(&mut ctx, from_s, &label)?;
    let documents = files::add_documents(&mut ctx, from_s, to_s, &label)?
        + files::grow_homes(&mut ctx, from_s, to_s, &label)?;
    // Mailboxes before the threads, so new hires take part; home directories after, so no
    // attachment can point at a file written later than the message.
    evolve::hire_mailboxes(&mut ctx, &staff.hired, to_s, &label)?;
    mail::add_threads(
        &mut ctx,
        from_s,
        to_s,
        spec.content.threads_per_mailbox,
        &label,
    )?;
    files::hire_homes(&mut ctx, &staff.hired, to_s, &label)?;
    system::refresh_systems(&mut ctx, from_s, to_s, &label)?;
    shell::extend_logs(&mut ctx, from_s, to_s, &label, true)?;
    renew_certificates(&mut ctx, from_s, to_s, &label)?;
    device::refresh_configs(&mut ctx, from_s, to_s, &label)?;
    evolve::rebuild_directory(&mut ctx)?;
    if ctx.spec.content.dns_zones {
        let zones = dns::zones(ctx.w()?, &ctx.packs.naming.dns);
        ctx.wm()?.content.dns_zones = zones;
    }
    let mut new = ctx.into_world()?;

    // Count additions and changes, record the refresh.
    let d = verify_refresh(world, &new)?;
    let mut added: BTreeMap<String, u32> = BTreeMap::new();
    let mut changed: BTreeMap<String, u32> = BTreeMap::new();
    for c in &d.changes {
        let map = match c.kind {
            ChangeKind::Added => &mut added,
            ChangeKind::Changed if c.collection != "meta" => &mut changed,
            _ => continue,
        };
        *map.entry(c.collection.clone()).or_insert(0) += 1;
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
            changed,
            left: u32::try_from(staff.left.len()).unwrap_or(u32::MAX),
            hired: u32::try_from(staff.hired.len()).unwrap_or(u32::MAX),
            patched: u32::try_from(patched).unwrap_or(u32::MAX),
            documents: u32::try_from(documents).unwrap_or(u32::MAX),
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
