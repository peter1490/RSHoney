//! Shell histories and process lists of decoy hosts, and their log streams.
//!
//! Logs are segments of entries ending shortly before the reference time; a refresh appends
//! segments with [`extend_logs`] and never rewrites an existing one.

use std::collections::BTreeMap;

use crate::calendar::{DAY, HOUR, MINUTE};
use crate::catalog::{LogDescriptor, ProductDescriptor, ShellMaterial};
use crate::error::WorldError;
use crate::model::{
    Host, HostRole, LogEntry, LogSegment, LogStream, LogStreamId, Person, ProcessEntry, SegmentId,
    ShellHistory, ShellId, ShellState, SlotContext, SlotLocation, World, Zone, next_number,
};
use crate::rng::Rng;
use crate::text::Slots;

use super::{Ctx, active_at, hosts_of_role, org_slots, person, plant_tokens, secs, ts};

fn products<'c>(ctx: &'c Ctx<'_>, h: &Host) -> Vec<&'c ProductDescriptor> {
    std::iter::once(&h.os)
        .chain(&h.applications)
        .filter_map(|s| ctx.catalog.product(&s.product))
        .collect()
}

/// Hosts that get shells and logs: decoys, or the first jump host when there is no decoy.
fn shell_hosts(w: &World) -> Vec<&Host> {
    let decoys: Vec<&Host> = w.hosts.iter().filter(|h| h.decoy).collect();
    if !decoys.is_empty() {
        return decoys;
    }
    hosts_of_role(w, HostRole::JumpHost)
        .into_iter()
        .take(1)
        .filter_map(|i| w.hosts.get(i))
        .collect()
}

fn host_slots(ctx: &Ctx<'_>, w: &World, h: &Host, slots: &mut Slots) {
    org_slots(w, ctx.lang, ctx.now, slots);
    slots
        .set("host.hostname", h.hostname.clone())
        .set("host.fqdn", h.fqdn.clone())
        .set(
            "host.ip",
            h.addresses
                .first()
                .map(|a| a.ip.to_string())
                .unwrap_or_default(),
        );
    // A neighbour the host plausibly talks to.
    let target = w
        .flows
        .iter()
        .find(|f| matches!(&f.from, crate::model::FlowSource::Host(x) if x == &h.id))
        .and_then(|f| w.hosts.iter().find(|x| x.id == f.to))
        .or_else(|| {
            w.hosts
                .iter()
                .find(|x| x.role == HostRole::DomainController)
        });
    if let Some(t) = target {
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

pub(super) fn shells(ctx: &mut Ctx<'_>) -> Result<(), WorldError> {
    let w = ctx.w()?;
    let now = ctx.now;
    let mut tokens = w.tokens.clone();
    let mut out = Vec::new();
    for h in shell_hosts(w) {
        let mats: Vec<&ShellMaterial> = products(ctx, h)
            .into_iter()
            .filter_map(|p| p.shell.as_ref())
            .collect();
        let Some(mat) = mats.first().copied() else {
            continue;
        };
        let mut rng = ctx.stream(&format!("shell:{}", h.id));
        let shell_id = ShellId::new(u32::try_from(out.len() + 1).unwrap_or(u32::MAX));
        let mut base = Slots::new();
        host_slots(ctx, w, h, &mut base);
        // Accounts with a history: the host's administrators, then the local administrator.
        let mut accounts: Vec<(String, Option<&Person>)> = w
            .admin_relations
            .iter()
            .filter(|r| r.host == h.id)
            .filter_map(|r| person(w, &r.person))
            .filter(|p| !p.disabled)
            .map(|p| {
                (
                    p.admin_account.clone().unwrap_or_else(|| p.account.clone()),
                    Some(p),
                )
            })
            .collect();
        if let Some(l) = &h.local_admin {
            accounts.push((l.clone(), None));
        }
        let mut histories = Vec::new();
        for (account, who) in accounts {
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
            histories.push(ShellHistory {
                account,
                person: who.map(|p| p.id.clone()),
                commands,
            });
        }
        // Processes: boot-time daemons first, then later ones.
        let boot = secs(h.last_boot);
        let mut processes = Vec::new();
        let mut pid: u32 = 1;
        for (k, t) in mat.processes.iter().enumerate() {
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
                command: ctx.render("shell.process", &t.command, &slots, &mut rng)?,
                started: ts(started.min(now - MINUTE)),
            });
        }
        out.push(ShellState {
            id: shell_id,
            host: h.id.clone(),
            histories,
            processes,
        });
    }
    let wm = ctx.wm()?;
    wm.content.shells = out;
    wm.tokens = tokens;
    Ok(())
}

pub(super) fn logs(ctx: &mut Ctx<'_>) -> Result<(), WorldError> {
    let w = ctx.w()?;
    let now = ctx.now;
    let mut streams = Vec::new();
    for h in shell_hosts(w) {
        for p in products(ctx, h) {
            for d in &p.logs {
                streams.push(LogStream {
                    id: LogStreamId::new(u32::try_from(streams.len() + 1).unwrap_or(u32::MAX)),
                    host: h.id.clone(),
                    name: d.name.clone(),
                    path: d.path.clone(),
                    rotation_days: d.rotation_days.max(1),
                    retention: d.retention,
                    rate_per_hour: d.rate_per_hour,
                });
            }
        }
    }
    let tail = i64::from(ctx.spec.content.log_tail_days.max(1)) * DAY;
    ctx.wm()?.content.log_streams = streams;
    extend_logs(ctx, now - tail, now, "logs")?;
    Ok(())
}

/// The descriptor a stream was created from.
fn descriptor<'c>(ctx: &'c Ctx<'_>, w: &World, s: &LogStream) -> Option<&'c LogDescriptor> {
    let h = w.hosts.iter().find(|h| h.id == s.host)?;
    products(ctx, h)
        .into_iter()
        .flat_map(|p| p.logs.iter())
        .find(|d| d.name == s.name && d.path == s.path)
}

/// Appends log segments covering `(from, to)` (ending a few minutes before `to`) to every
/// stream; a stream continues from the end of its last segment. Returns the entries added.
pub(crate) fn extend_logs(
    ctx: &mut Ctx<'_>,
    from: i64,
    to: i64,
    label: &str,
) -> Result<usize, WorldError> {
    let w = ctx.w()?;
    let max = usize::try_from(ctx.spec.limits.max_log_entries).unwrap_or(usize::MAX);
    let existing: usize = w.content.log_segments.iter().map(|s| s.entries.len()).sum();
    let mut next_seg = next_number(w.content.log_segments.iter().map(|s| s.id.number()));
    let mut last_end: BTreeMap<&LogStreamId, i64> = BTreeMap::new();
    for s in &w.content.log_segments {
        let e = last_end.entry(&s.stream).or_insert(i64::MIN);
        *e = (*e).max(secs(s.end));
    }
    let mut segments = Vec::new();
    let mut added = 0usize;
    for stream in &w.content.log_streams {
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
        // One segment per rotation period, aligned on local midnight.
        let cal = &w.organisation.calendar;
        let period = i64::from(stream.rotation_days.max(1)) * DAY;
        let mut seg_start = start;
        while seg_start < end {
            let local = cal.zone.to_local(seg_start);
            let boundary = cal.zone.to_utc((local.div_euclid(period) + 1) * period);
            let seg_end = boundary.min(end).max(seg_start + 1);
            let entries = entries_for(ctx, w, host, desc, &mut rng, seg_start, seg_end)?;
            added += entries.len();
            if existing + added > max {
                return Err(WorldError::Limit(format!(
                    "log entries exceed max_log_entries {max}"
                )));
            }
            segments.push(LogSegment {
                id: SegmentId::new(next_seg),
                stream: stream.id.clone(),
                start: ts(seg_start),
                end: ts(seg_end),
                entries,
            });
            next_seg += 1;
            seg_start = seg_end;
        }
    }
    ctx.wm()?.content.log_segments.extend(segments);
    Ok(added)
}

fn entries_for(
    ctx: &Ctx<'_>,
    w: &World,
    host: &Host,
    desc: &LogDescriptor,
    rng: &mut Rng,
    from: i64,
    to: i64,
) -> Result<Vec<LogEntry>, WorldError> {
    let cal = &w.organisation.calendar;
    let weights: Vec<u32> = desc.events.iter().map(|e| e.weight).collect();
    let users: Vec<&Person> = w
        .people
        .iter()
        .filter(|p| active_at(p, from) && !p.disabled)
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
            let mut fields = BTreeMap::new();
            for (k, v) in &ev.fields {
                fields.insert(k.clone(), ctx.render(&ev.event, v, &slots, rng)?);
            }
            out.push(LogEntry {
                at: ts(at),
                event: ev.event.clone(),
                fields,
            });
        }
        hour += HOUR;
    }
    Ok(out)
}
