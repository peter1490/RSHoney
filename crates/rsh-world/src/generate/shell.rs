//! Shell histories, process lists and home-directory files of decoy hosts and of a few
//! lived-in background servers, and their log streams.
//!
//! Logs are segments of entries ending shortly before the reference time; a refresh appends
//! segments with [`extend_logs`] and never rewrites an existing one.

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};

use crate::calendar::{DAY, HOUR, MINUTE};
use crate::catalog::{LogDescriptor, ProductDescriptor, ShellMaterial};
use crate::error::WorldError;
use crate::model::{
    Host, HostRole, LogEntry, LogSegment, LogStream, LogStreamId, Person, ProcessEntry, SegmentId,
    ShellFile, ShellHistory, ShellId, ShellState, SlotContext, SlotLocation, World, Zone,
    next_number,
};
use crate::rng::Rng;
use crate::text::Slots;

use super::loglines::{self, Extra};
use super::{Ctx, active_at, hosts_of_role, org_slots, person, plant_tokens, secs, ts};

fn products<'c>(ctx: &'c Ctx<'_>, h: &Host) -> Vec<&'c ProductDescriptor> {
    std::iter::once(&h.os)
        .chain(&h.applications)
        .filter_map(|s| ctx.catalog.product(&s.product))
        .collect()
}

/// What the shell of `h` is made of. On a captured system it is the operating system's and
/// every application's material together; elsewhere the first product that has any.
fn shell_material<'c>(ctx: &'c Ctx<'_>, h: &Host) -> Option<Cow<'c, ShellMaterial>> {
    let all = products(ctx, h);
    let captured = all.first().is_some_and(|p| p.image.is_some());
    let mut mats = all.into_iter().filter_map(|p| p.shell.as_ref());
    let first = mats.next()?;
    if !captured {
        return Some(Cow::Borrowed(first));
    }
    let mut merged = first.clone();
    for more in mats {
        merged.history.extend(more.history.iter().cloned());
        merged.processes.extend(more.processes.iter().cloned());
        merged.files.extend(more.files.iter().cloned());
    }
    Some(Cow::Owned(merged))
}

/// Hosts that get shells and logs: decoys, or the first jump host when there is no decoy;
/// then up to `content.background_hosts` other servers whose products have shell material or
/// logs, jump hosts first, so that a pivot from a decoy lands on lived-in hosts.
pub(super) fn shell_hosts<'w>(ctx: &Ctx<'_>, w: &'w World) -> Vec<&'w Host> {
    let mut out: Vec<&Host> = w.hosts.iter().filter(|h| h.decoy).collect();
    if out.is_empty() {
        out.extend(
            hosts_of_role(w, HostRole::JumpHost)
                .into_iter()
                .take(1)
                .filter_map(|i| w.hosts.get(i)),
        );
    }
    let want = usize::try_from(ctx.spec.content.background_hosts).unwrap_or(usize::MAX);
    if want == 0 {
        return out;
    }
    let taken: BTreeSet<&str> = out.iter().map(|h| h.id.as_str()).collect();
    let eligible = |h: &&Host| {
        !h.decoy
            && !taken.contains(h.id.as_str())
            && h.role != HostRole::Workstation
            && !h.role.is_network_device()
            && !h.role.is_embedded()
            && products(ctx, h)
                .iter()
                .any(|p| p.shell.is_some() || !p.logs.is_empty())
    };
    let jump: Vec<&Host> = w
        .hosts
        .iter()
        .filter(|h| h.role == HostRole::JumpHost)
        .filter(eligible)
        .collect();
    let others: Vec<&Host> = w
        .hosts
        .iter()
        .filter(|h| h.role != HostRole::JumpHost)
        .filter(eligible)
        .collect();
    let mut rng = ctx.stream("background-hosts");
    let mut chosen: Vec<&Host> = jump.into_iter().take(want).collect();
    let rest = want.saturating_sub(chosen.len()).min(others.len());
    let mut picks = rng.sample_indices(others.len(), rest);
    picks.sort_unstable();
    chosen.extend(picks.into_iter().filter_map(|i| others.get(i).copied()));
    chosen.sort_by_key(|h| h.id.number());
    out.extend(chosen);
    out
}

/// A neighbour the host plausibly talks to: the target of its first flow, else a domain
/// controller, else another host (an organisation without a directory has no controller).
fn target_of<'w>(w: &'w World, h: &Host) -> Option<&'w Host> {
    w.flows
        .iter()
        .find(|f| matches!(&f.from, crate::model::FlowSource::Host(x) if x == &h.id))
        .and_then(|f| w.hosts.iter().find(|x| x.id == f.to))
        .or_else(|| {
            w.hosts
                .iter()
                .find(|x| x.role == HostRole::DomainController)
        })
        .or_else(|| w.hosts.iter().find(|x| x.id != h.id))
}

fn host_slots(ctx: &Ctx<'_>, w: &World, h: &Host, slots: &mut Slots) {
    org_slots(w, ctx.lang, ctx.now, slots);
    slots
        .set("host.hostname", h.hostname.clone())
        .set("host.fqdn", h.fqdn.clone())
        .set(
            "host.netbios",
            h.hostname
                .chars()
                .take(15)
                .collect::<String>()
                .to_ascii_uppercase(),
        )
        .set(
            "host.ip",
            h.addresses
                .first()
                .map(|a| a.ip.to_string())
                .unwrap_or_default(),
        );
    if let Some(t) = target_of(w, h) {
        slots
            .set("target.hostname", t.hostname.clone())
            .set("target.fqdn", t.fqdn.clone())
            .set(
                "target.ip",
                t.addresses
                    .first()
                    .map(|a| a.ip.to_string())
                    .unwrap_or_default(),
            );
    }
}

/// Home-directory files of one account, from the product's file templates.
#[allow(clippy::too_many_arguments)]
fn account_files(
    ctx: &Ctx<'_>,
    tokens: &mut crate::model::TokenLedger,
    mat: &ShellMaterial,
    h: &Host,
    target: Option<&Host>,
    shell_id: &ShellId,
    account: &str,
    who: Option<&Person>,
    since: i64,
    slots: &Slots,
    rng: &mut Rng,
) -> Result<Vec<ShellFile>, WorldError> {
    let now = ctx.now;
    let mut out = Vec::new();
    let mut written: BTreeSet<&str> = BTreeSet::new();
    for t in &mat.files {
        if t.people_only && who.is_none() {
            continue;
        }
        if t.requires.as_deref().is_some_and(|r| !written.contains(r)) {
            continue;
        }
        if !rng.chance(t.permille) {
            continue;
        }
        written.insert(t.path.as_str());
        let path = ctx.render("shell.file.path", &t.path, slots, rng)?;
        let hi = (now - DAY).max(since);
        let created = rng.range_i64(since.min(hi), hi).min(now - HOUR);
        let mut file_slots = slots.clone();
        if t.text.contains("{token.") {
            let location = SlotLocation {
                collection: "shells".into(),
                entity: shell_id.to_string(),
                field: format!("files[{account}:{path}].text"),
            };
            let context = SlotContext {
                planted_on: Some(h.id.clone()),
                target_host: target.map(|x| x.id.clone()),
                service: Some("ssh".into()),
                account: Some(account.to_owned()),
                person: who.map(|p| p.id.clone()),
                purpose: "client key or secret in a home directory".into(),
            };
            plant_tokens(
                tokens,
                "shell.file.text",
                &t.text,
                &location,
                &context,
                created,
                &mut file_slots,
            )?;
        }
        out.push(ShellFile {
            account: account.to_owned(),
            path,
            mode: t.mode.clone(),
            text: ctx.render("shell.file.text", &t.text, &file_slots, rng)?,
            created: ts(created),
        });
    }
    Ok(out)
}

pub(super) fn shells(ctx: &mut Ctx<'_>) -> Result<(), WorldError> {
    let w = ctx.w()?;
    let now = ctx.now;
    let mut tokens = w.tokens.clone();
    let mut out = Vec::new();
    for h in shell_hosts(ctx, w) {
        let Some(mat) = shell_material(ctx, h) else {
            continue;
        };
        let mat: &ShellMaterial = &mat;
        let mut rng = ctx.stream(&format!("shell:{}", h.id));
        let shell_id = ShellId::new(u32::try_from(out.len() + 1).unwrap_or(u32::MAX));
        let mut base = Slots::new();
        host_slots(ctx, w, h, &mut base);
        // Accounts with a history: the host's administrators, then the local administrator.
        let mut accounts: Vec<(String, Option<&Person>, i64)> = w
            .admin_relations
            .iter()
            .filter(|r| r.host == h.id)
            .filter_map(|r| person(w, &r.person).map(|p| (p, secs(r.since))))
            .filter(|(p, _)| !p.disabled)
            .map(|(p, since)| {
                (
                    p.admin_account.clone().unwrap_or_else(|| p.account.clone()),
                    Some(p),
                    since,
                )
            })
            .collect();
        if let Some(l) = &h.local_admin {
            accounts.push((l.clone(), None, secs(h.installed) + HOUR));
        }
        let target = target_of(w, h);
        let mut frng = ctx.stream(&format!("shell-files:{}", h.id));
        let mut files = Vec::new();
        let mut histories = Vec::new();
        for (account, who, since) in accounts {
            let mut slots = base.clone();
            slots.set("account", account.clone());
            if let Some(svc) = w
                .service_accounts
                .iter()
                .find(|s| s.host.as_ref() == Some(&h.id))
            {
                slots.set("service_account", svc.name.clone());
            } else {
                slots.set("service_account", account.clone());
            }
            let len = rng.range_u32(
                mat.history_length[0],
                mat.history_length[1].max(mat.history_length[0]),
            );
            let mut commands = Vec::new();
            for i in 0..len {
                let Some(src) = rng.pick(&mat.history) else {
                    break;
                };
                let location = SlotLocation {
                    collection: "shells".into(),
                    entity: shell_id.to_string(),
                    field: format!("histories[{account}].commands[{i}]"),
                };
                let context = SlotContext {
                    planted_on: Some(h.id.clone()),
                    target_host: None,
                    service: Some("shell".into()),
                    account: Some(account.clone()),
                    person: who.map(|p| p.id.clone()),
                    purpose: "secret typed on the command line".into(),
                };
                let mut cmd_slots = slots.clone();
                // At most one secret per history keeps them rare, as they are in real ones.
                let has_token = src.contains("{token.");
                if has_token {
                    if commands.iter().any(|c: &String| c.contains("{{token:")) {
                        continue;
                    }
                    plant_tokens(
                        &mut tokens,
                        "shell.history",
                        src,
                        &location,
                        &context,
                        now - DAY,
                        &mut cmd_slots,
                    )?;
                }
                commands.push(ctx.render("shell.history", src, &cmd_slots, &mut rng)?);
            }
            if !mat.files.is_empty() {
                files.extend(account_files(
                    ctx,
                    &mut tokens,
                    mat,
                    h,
                    target,
                    &shell_id,
                    &account,
                    who,
                    since,
                    &slots,
                    &mut frng,
                )?);
            }
            histories.push(ShellHistory {
                account,
                person: who.map(|p| p.id.clone()),
                commands,
            });
        }
        let processes = processes_for(ctx, h, mat, &base, now, &mut rng)?;
        out.push(ShellState {
            id: shell_id,
            host: h.id.clone(),
            histories,
            processes,
            files,
        });
    }
    let wm = ctx.wm()?;
    wm.content.shells = out;
    wm.tokens = tokens;
    Ok(())
}

/// The paths of the packages of the host's captured system that its applications removed.
fn replaced_programs<'c>(ctx: &'c Ctx<'_>, h: &Host) -> BTreeSet<&'c str> {
    let Some(image) = ctx
        .catalog
        .product(&h.os.product)
        .and_then(|p| p.image.as_ref())
    else {
        return BTreeSet::new();
    };
    h.applications
        .iter()
        .filter_map(|a| ctx.catalog.product(&a.product)?.overlay.as_ref())
        .flat_map(|l| &l.removed_packages)
        .filter_map(|name| image.base.lists.get(name))
        .flatten()
        .map(String::as_str)
        .collect()
}

/// The process list of `h` at `now`: boot-time daemons first, then later ones.
fn processes_for(
    ctx: &Ctx<'_>,
    h: &Host,
    mat: &ShellMaterial,
    base: &Slots,
    now: i64,
    rng: &mut Rng,
) -> Result<Vec<ProcessEntry>, WorldError> {
    let boot = secs(h.last_boot);
    let mut processes = Vec::new();
    let mut pid: u32 = 1;
    // A daemon of a package that an application's installation removed is not running.
    let replaced = replaced_programs(ctx, h);
    for (k, t) in mat.processes.iter().enumerate() {
        let program = t.command.split(' ').next().unwrap_or_default();
        if replaced.contains(program) {
            continue;
        }
        pid = pid.saturating_add(rng.range_u32(1, if k == 0 { 1 } else { 400 }));
        let started = if t.at_boot {
            boot + rng.range_i64(1, 90)
        } else {
            rng.range_i64(boot + MINUTE, (now - MINUTE).max(boot + MINUTE))
        };
        let mut slots = base.clone();
        slots.set("account", t.user.clone());
        processes.push(ProcessEntry {
            pid,
            ppid: if k == 0 { 0 } else { 1 },
            user: t.user.clone(),
            command: ctx.render("shell.process", &t.command, &slots, rng)?,
            started: ts(started.min(now - MINUTE).max(boot)),
        });
    }
    Ok(processes)
}

/// Rebuilds the process list of every shell whose host booted after `since` (a refresh that
/// rebooted it); returns the number of shells rebuilt.
pub(crate) fn restart_processes(
    ctx: &mut Ctx<'_>,
    since: i64,
    label: &str,
) -> Result<usize, WorldError> {
    let w = ctx.w()?;
    let now = ctx.now;
    let mut rebuilt: Vec<(usize, Vec<ProcessEntry>)> = Vec::new();
    for (i, s) in w.content.shells.iter().enumerate() {
        let Some(h) = w.hosts.iter().find(|h| h.id == s.host) else {
            continue;
        };
        if secs(h.last_boot) <= since {
            continue;
        }
        let Some(mat) = shell_material(ctx, h) else {
            continue;
        };
        let mat: &ShellMaterial = &mat;
        let mut rng = ctx.stream(&format!("{label}:processes:{}", s.id));
        let mut base = Slots::new();
        host_slots(ctx, w, h, &mut base);
        rebuilt.push((i, processes_for(ctx, h, mat, &base, now, &mut rng)?));
    }
    let n = rebuilt.len();
    let wm = ctx.wm()?;
    for (i, p) in rebuilt {
        if let Some(s) = wm.content.shells.get_mut(i) {
            s.processes = p;
        }
    }
    Ok(n)
}

pub(super) fn logs(ctx: &mut Ctx<'_>) -> Result<(), WorldError> {
    let w = ctx.w()?;
    let now = ctx.now;
    let mut streams = Vec::new();
    for h in shell_hosts(ctx, w) {
        let first = streams.len();
        let descriptors: Vec<&LogDescriptor> = products(ctx, h)
            .into_iter()
            .flat_map(|p| p.logs.iter())
            .collect();
        for d in &descriptors {
            streams.push(LogStream {
                id: LogStreamId::new(u32::try_from(streams.len() + 1).unwrap_or(u32::MAX)),
                host: h.id.clone(),
                name: d.name.clone(),
                path: d.path.clone(),
                rotation_days: d.rotation_days.max(1),
                retention: d.retention,
                rate_per_hour: d.rate_per_hour,
                layout: d.layout.clone(),
                includes: Vec::new(),
                boot_events: boot_only(d),
            });
        }
        // A file that also holds other streams names them by identifier.
        for (i, d) in descriptors.iter().enumerate() {
            let included: Vec<LogStreamId> = d
                .includes
                .iter()
                .filter_map(|name| {
                    streams
                        .get(first..)?
                        .iter()
                        .find(|s| &s.name == name)
                        .map(|s| s.id.clone())
                })
                .collect();
            if let Some(s) = streams.get_mut(first + i) {
                s.includes = included;
            }
        }
    }
    let tail = i64::from(ctx.spec.content.log_tail_days.max(1)) * DAY;
    ctx.wm()?.content.log_streams = streams;
    extend_logs(ctx, now - tail, now, "logs", false)?;
    Ok(())
}

/// The events of a stream that only a start of the host writes.
fn boot_only(d: &LogDescriptor) -> Vec<String> {
    let mut out: Vec<String> = d
        .boot
        .iter()
        .map(|b| &b.event)
        .filter(|name| {
            !d.events
                .iter()
                .any(|e| &e.event == *name || e.follow.iter().any(|f| &f.event == *name))
                && !d.schedule.iter().any(|s| &s.event == *name)
        })
        .cloned()
        .collect();
    out.sort();
    out.dedup();
    out
}

/// The descriptor a stream was created from.
fn descriptor<'c>(ctx: &'c Ctx<'_>, w: &World, s: &LogStream) -> Option<&'c LogDescriptor> {
    let h = w.hosts.iter().find(|h| h.id == s.host)?;
    products(ctx, h)
        .into_iter()
        .flat_map(|p| p.logs.iter())
        .find(|d| d.name == s.name && d.path == s.path)
}

/// The segment of a log stream still being written.
struct Extending<'w> {
    stream: &'w LogStream,
    desc: LogDescriptor,
    host: &'w Host,
    rng: Rng,
    /// Only for streams that have a line layout.
    extra: Option<Extra>,
    /// Start of the next segment.
    next: i64,
    end: i64,
}

/// Order in which segments are rotated out: those past their stream's retention first, then
/// the oldest.
type Age = (bool, i64, usize, usize);

/// Where a segment that may be rotated out is.
#[derive(Clone, Copy)]
enum Slot {
    Old(usize),
    New(usize, usize),
}

/// Which segments to drop so that a world stays within its log limit. The newest segment of
/// each stream is never one of them.
struct Rotation {
    to: i64,
    /// Candidates by age, with their number of entries.
    old_enough: BTreeMap<Age, (Slot, usize)>,
    /// The newest segment of each stream.
    newest: BTreeMap<usize, (Age, Slot, usize)>,
    order: usize,
}

impl Rotation {
    /// Records a segment of stream `index`, the segments of a stream being given oldest
    /// first.
    fn add(
        &mut self,
        index: usize,
        stream: Option<&LogStream>,
        end: i64,
        slot: Slot,
        entries: usize,
    ) {
        let expired = stream.is_some_and(|s| {
            let kept = (i64::from(s.retention) + 1) * i64::from(s.rotation_days.max(1)) * DAY;
            end <= self.to - kept
        });
        self.order += 1;
        let age = (!expired, end, index, self.order);
        if let Some((age, slot, n)) = self.newest.insert(index, (age, slot, entries)) {
            self.old_enough.insert(age, (slot, n));
        }
    }
}

/// Appends log segments covering `(from, to)` (ending a few minutes before `to`) to every
/// stream; a stream continues from the end of its last segment. Returns the entries added.
///
/// With `rotate`, going past `max_log_entries` drops the oldest segments, as log rotation
/// does, instead of failing.
pub(crate) fn extend_logs(
    ctx: &mut Ctx<'_>,
    from: i64,
    to: i64,
    label: &str,
    rotate: bool,
) -> Result<usize, WorldError> {
    let w = ctx.w()?;
    let max = usize::try_from(ctx.spec.limits.max_log_entries).unwrap_or(usize::MAX);
    let over = || WorldError::Limit(format!("log entries exceed max_log_entries {max}"));
    let mut total: usize = w.content.log_segments.iter().map(|s| s.entries.len()).sum();
    let mut next_seg = next_number(w.content.log_segments.iter().map(|s| s.id.number()));
    let index: BTreeMap<&LogStreamId, usize> = w
        .content
        .log_streams
        .iter()
        .enumerate()
        .map(|(i, s)| (&s.id, i))
        .collect();
    let mut rotation = Rotation {
        to,
        old_enough: BTreeMap::new(),
        newest: BTreeMap::new(),
        order: 0,
    };
    let mut old: Vec<(usize, &LogSegment)> = w.content.log_segments.iter().enumerate().collect();
    old.sort_by_key(|(i, s)| (secs(s.end), *i));
    let mut last_end: BTreeMap<&LogStreamId, i64> = BTreeMap::new();
    for (i, s) in old {
        let n = index.get(&s.stream).copied().unwrap_or(usize::MAX);
        rotation.add(
            n,
            w.content.log_streams.get(n),
            secs(s.end),
            Slot::Old(i),
            s.entries.len(),
        );
        last_end.insert(&s.stream, secs(s.end));
    }

    let mut extending = Vec::new();
    for (i, stream) in w.content.log_streams.iter().enumerate() {
        let Some(desc) = descriptor(ctx, w, stream) else {
            continue;
        };
        let Some(host) = w.hosts.iter().find(|h| h.id == stream.host) else {
            continue;
        };
        let mut rng = ctx.stream(&format!("{label}:{}", stream.id));
        let start = last_end
            .get(&stream.id)
            .copied()
            .unwrap_or(from)
            .max(secs(host.installed));
        let end = to - rng.range_i64(1, 20) * MINUTE;
        if end <= start + MINUTE {
            continue;
        }
        let extra = desc
            .layout
            .is_some()
            .then(|| Extra::new(ctx, w, host, desc, &format!("{label}:{}", stream.id)));
        extending.push((
            i,
            Extending {
                stream,
                desc: desc.clone(),
                host,
                extra,
                rng,
                next: start,
                end,
            },
        ));
    }

    // The streams advance together, oldest first, so that what rotation drops is the oldest
    // of all of them and no more than the limit is ever held.
    let cal = &w.organisation.calendar;
    let mut queue: BTreeSet<(i64, usize)> = extending
        .iter()
        .enumerate()
        .map(|(at, (_, e))| (e.next, at))
        .collect();
    let mut new: Vec<Vec<Option<LogSegment>>> = extending.iter().map(|_| Vec::new()).collect();
    let mut dropped: BTreeSet<usize> = BTreeSet::new();
    let mut added = 0usize;
    while let Some((seg_start, at)) = queue.pop_first() {
        let (Some((i, e)), Some(made)) = (extending.get_mut(at), new.get_mut(at)) else {
            break;
        };
        // One segment per rotation period, aligned on local midnight.
        let period = i64::from(e.stream.rotation_days.max(1)) * DAY;
        let local = cal.zone.to_local(seg_start);
        let boundary = cal.zone.to_utc((local.div_euclid(period) + 1) * period);
        let seg_end = boundary.min(e.end).max(seg_start + 1);
        let entries = entries_for(
            ctx,
            w,
            e.host,
            &e.desc,
            &mut e.rng,
            e.extra.as_mut(),
            seg_start,
            seg_end,
        )?;
        added += entries.len();
        total += entries.len();
        rotation.add(
            *i,
            Some(e.stream),
            seg_end,
            Slot::New(at, made.len()),
            entries.len(),
        );
        made.push(Some(LogSegment {
            id: SegmentId::new(0),
            stream: e.stream.id.clone(),
            start: ts(seg_start),
            end: ts(seg_end),
            entries,
        }));
        if seg_end < e.end {
            queue.insert((seg_end, at));
        }
        while total > max {
            let Some((_, (slot, n))) = rotation.old_enough.pop_first().filter(|_| rotate) else {
                return Err(over());
            };
            total -= n;
            match slot {
                Slot::Old(k) => {
                    dropped.insert(k);
                }
                Slot::New(at, k) => {
                    if let Some(seg) = new.get_mut(at).and_then(|v| v.get_mut(k)) {
                        *seg = None;
                    }
                }
            }
        }
    }
    let mut segments = Vec::new();
    for mut seg in new.into_iter().flatten().flatten() {
        seg.id = SegmentId::new(next_seg);
        next_seg += 1;
        segments.push(seg);
    }
    let kept = &mut ctx.wm()?.content.log_segments;
    if !dropped.is_empty() {
        let mut k = 0usize;
        kept.retain(|_| {
            k += 1;
            !dropped.contains(&(k - 1))
        });
    }
    kept.extend(segments);
    Ok(added)
}

#[allow(clippy::too_many_arguments)]
fn entries_for(
    ctx: &Ctx<'_>,
    w: &World,
    host: &Host,
    desc: &LogDescriptor,
    rng: &mut Rng,
    mut extra: Option<&mut Extra>,
    from: i64,
    to: i64,
) -> Result<Vec<LogEntry>, WorldError> {
    let cal = &w.organisation.calendar;
    let weights: Vec<u32> = desc.events.iter().map(|e| e.weight).collect();
    // People employed over the whole segment: nobody logs on after leaving.
    let users: Vec<&Person> = w
        .people
        .iter()
        .filter(|p| active_at(p, from) && p.left.is_none_or(|l| secs(l) >= to) && !p.disabled)
        .collect();
    let user_nets: Vec<&crate::model::Subnet> = w
        .address_plan
        .subnets
        .iter()
        .filter(|s| s.zone == Zone::Users)
        .collect();
    let mut base = Slots::new();
    host_slots(ctx, w, host, &mut base);
    let mut out = Vec::new();
    let mut hour = from - from.rem_euclid(HOUR);
    while hour < to {
        let working = cal.is_working_time(hour + 30 * MINUTE);
        let rate = i64::from(desc.rate_per_hour);
        let n = if working {
            rng.range_i64(rate / 2, rate * 3 / 2)
        } else {
            rng.range_i64(0, (rate / 6).max(1))
        };
        let mut times: Vec<i64> = (0..n)
            .map(|_| hour + rng.range_i64(0, HOUR - 1))
            .filter(|t| *t >= from && *t < to)
            .collect();
        times.sort_unstable();
        for at in times {
            let Some(i) = rng.weighted(&weights) else {
                break;
            };
            let Some(ev) = desc.events.get(i) else {
                continue;
            };
            if ev.working_hours && !cal.is_working_time(at) {
                continue;
            }
            let mut slots = base.clone();
            if let Some(u) = rng.pick(&users) {
                slots
                    .set("user", u.account.clone())
                    .set("user.display_name", u.display_name.clone());
            }
            if let Some(net) = rng.pick(&user_nets) {
                let span = net.network.size().saturating_sub(22).max(1);
                let ip = net.network.nth(20 + rng.below(span)).unwrap_or(net.gateway);
                slots.set("src_ip", ip.to_string());
            }
            slots
                .set("n", rng.range_u32(1, 9999).to_string())
                .set("bytes", rng.log_spread(20_000, 900).to_string())
                .set("pid", rng.range_u32(300, 65_000).to_string());
            if let Some(extra) = extra.as_deref_mut() {
                if loglines::is_login(ev) && !loglines::login_slots(extra, at, &mut slots) {
                    continue;
                }
                loglines::moment(w, host, extra, at, None, &mut slots);
            } else if loglines::is_login(ev) {
                continue;
            }
            let mut fields = BTreeMap::new();
            for (k, v) in &ev.fields {
                fields.insert(k.clone(), ctx.render(&ev.event, v, &slots, rng)?);
            }
            let entry = LogEntry {
                at: ts(at),
                event: ev.event.clone(),
                fields,
            };
            // The line comes before those that follow it, also when they share its instant.
            let first = out.len();
            if let Some(extra) = extra.as_deref_mut() {
                loglines::follow_ups(
                    ctx, w, host, extra, &ev.follow, &entry, &slots, to, &mut out,
                )?;
            }
            out.insert(first, entry);
        }
        hour += HOUR;
    }
    if let Some(extra) = extra {
        loglines::fixed_entries(ctx, w, host, desc, extra, &base, from, to, &mut out)?;
        loglines::sort(&mut out);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::HostId;

    fn stream(retention: u32) -> LogStream {
        LogStream {
            id: LogStreamId::new(1),
            host: HostId::new(1),
            name: "syslog".into(),
            path: "/var/log/syslog".into(),
            rotation_days: 1,
            retention,
            rate_per_hour: 1,
            layout: None,
            includes: Vec::new(),
            boot_events: Vec::new(),
        }
    }

    /// The segments in the order in which rotation would drop them.
    fn dropped(rotation: Rotation) -> Vec<usize> {
        rotation
            .old_enough
            .into_values()
            .map(|(slot, _)| match slot {
                Slot::Old(i) | Slot::New(i, _) => i,
            })
            .collect()
    }

    #[test]
    fn rotation_drops_what_is_past_retention_first_and_never_a_newest_segment() {
        let mut rotation = Rotation {
            to: 100 * DAY,
            old_enough: BTreeMap::new(),
            newest: BTreeMap::new(),
            order: 0,
        };
        let (long, short) = (stream(1000), stream(10));
        rotation.add(0, Some(&long), DAY, Slot::Old(0), 1);
        rotation.add(0, Some(&long), 2 * DAY, Slot::Old(1), 1);
        rotation.add(1, Some(&short), 50 * DAY, Slot::Old(2), 1);
        rotation.add(1, Some(&short), 99 * DAY, Slot::Old(3), 1);
        // The only segment of its stream, older than everything else.
        rotation.add(2, Some(&long), 0, Slot::Old(4), 1);
        // Segment 2 is past its stream's retention, so it goes before the older segment 0.
        assert_eq!(dropped(rotation), [2, 0]);
    }
}
