//! What a log stream that names its line layout needs beyond the random events: events that
//! follow others, boot messages, scheduled jobs, logins by the host's own accounts, and the
//! values a line of a real log holds (process numbers, ports, sub-second parts).
//!
//! Everything here draws from a generator of its own, so that the random events of a
//! catalogue without line layouts come out as they always did.

use std::collections::BTreeMap;

use crate::calendar::{HOUR, MINUTE};
use crate::catalog::{AccountClass, FollowUp, LogDescriptor, LogEventDescriptor, ScheduledEvent};
use crate::error::WorldError;
use crate::logfmt::{boot_before, daemon_pid, format_time, rfc3339_offset};
use crate::model::{Host, LogEntry, World};
use crate::rng::Rng;
use crate::text::Slots;

use super::{Ctx, secs, ts};

/// Largest number of follow-ups chained after one event.
const MAX_CHAIN: usize = 16;

/// An account that can open a session on the host.
pub(super) struct Login {
    pub name: String,
    pub uid: u32,
    pub created: i64,
}

/// What the lines of one stream are made of.
pub(super) struct Extra {
    pub rng: Rng,
    pub logins: Vec<Login>,
    /// Upstream and full version of the product that writes the stream.
    pub version: String,
    pub build: String,
    /// Name of the stream and its `{clock}` format.
    pub stream: String,
    pub clock: Option<String>,
}

impl Extra {
    pub(super) fn new(
        ctx: &Ctx<'_>,
        w: &World,
        host: &Host,
        desc: &LogDescriptor,
        label: &str,
    ) -> Self {
        let mut logins: Vec<Login> = w
            .content
            .host_systems
            .iter()
            .filter(|s| s.host == host.id)
            .flat_map(|s| &s.accounts)
            .filter(|a| a.can_log_in())
            .map(|a| Login {
                name: a.name.clone(),
                uid: a.uid,
                created: secs(a.created),
            })
            .collect();
        logins.sort_by(|a, b| a.name.cmp(&b.name));
        let (version, build) = version_of(ctx, w, host, desc);
        Extra {
            rng: ctx.stream(&format!("{label}:lines")),
            logins,
            version,
            build,
            stream: desc.name.clone(),
            clock: desc.clock.clone(),
        }
    }
}

/// The version of the product whose descriptor `desc` is, as the host has it now.
fn version_of(ctx: &Ctx<'_>, w: &World, host: &Host, desc: &LogDescriptor) -> (String, String) {
    let owner = std::iter::once(&host.os)
        .chain(&host.applications)
        .find(|s| {
            ctx.catalog.product(&s.product).is_some_and(|p| {
                p.logs
                    .iter()
                    .any(|d| d.path == desc.path && d.name == desc.name)
            })
        });
    let Some(software) = owner else {
        return (String::new(), String::new());
    };
    // On a captured system the newest run is what it has: an upgrade moves the version.
    let image = w
        .content
        .host_systems
        .iter()
        .find(|s| s.host == host.id)
        .and_then(|s| {
            let image = w.content.system_images.iter().find(|i| i.id == s.image)?;
            let layer = image.layers.get(&software.product)?;
            let package = layer.version_package.as_ref().or(layer.requested.first())?;
            s.version_of(image, package, w.meta.reference_time.max(ts(ctx.now)))
        });
    match image {
        Some(full) => {
            let upstream = ctx
                .catalog
                .product(&software.product)
                .and_then(|p| p.releases.iter().find(|r| r.build.as_deref() == Some(full)))
                .map_or_else(|| software.version.clone(), |r| r.version.clone());
            (upstream, full.to_owned())
        }
        None => (
            software.version.clone(),
            software.build.clone().unwrap_or_default(),
        ),
    }
}

/// A process number that the streams of one host agree on for a job of one minute.
fn job_pid(host: &str, at: i64) -> u32 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for b in host.bytes().chain(at.div_euclid(MINUTE).to_le_bytes()) {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    300u32.saturating_add(u32::try_from(hash % 60_000).unwrap_or(0))
}

/// The values of one moment. `previous` is the sub-second part of the previous line of the
/// same conversation when it fell in the same second, so that they stay in order.
pub(super) fn moment(
    w: &World,
    host: &Host,
    extra: &mut Extra,
    at: i64,
    previous: Option<u32>,
    slots: &mut Slots,
) -> u32 {
    let zone = &w.organisation.calendar.zone;
    let offset = zone.offset_minutes_at(at);
    let rng = &mut extra.rng;
    let us = match previous {
        Some(p) => p.saturating_add(rng.range_u32(20, 2_000)).min(999_999),
        None => rng.range_u32(0, 980_000),
    };
    let pid = rng.range_u32(300, 65_000);
    let pid2 = pid.saturating_add(rng.range_u32(2, 40));
    let pid3 = rng.range_u32(300, 65_000);
    let queue_id: String = (0..11)
        .map(|_| {
            char::from_digit(rng.range_u32(0, 15), 16)
                .unwrap_or('0')
                .to_ascii_uppercase()
        })
        .collect();
    let job = job_pid(&host.fqdn, at);
    let daemon = daemon_pid(&host.fqdn, &extra.stream, boot_before(host, at));
    let ms = format!("{:03}", us / 1000);
    slots
        .set("us", format!("{us:06}"))
        .set("ms", ms.clone())
        .set("tz", rfc3339_offset(offset))
        .set("year", format_time("%Y", at, offset))
        .set("stamp", format_time("%Y%m%d%H%M%S", at, offset))
        .set(
            "utc",
            format!("{}.{ms}", format_time("%Y-%m-%d %H:%M:%S", at, 0)),
        )
        .set("port", rng.range_u32(32_768, 60_999).to_string())
        .set("pid2", pid2.to_string())
        .set("pid3", pid3.to_string())
        .set("queue_id", queue_id)
        .set("size", rng.log_spread(2_000, 900).to_string())
        .set("tpid", job.to_string())
        .set("tpid2", job.saturating_add(2).to_string())
        // The process of this stream's daemon, the same until the host starts again.
        .set("boot_pid", daemon.to_string())
        .set("version", extra.version.clone())
        .set("build", extra.build.clone())
        // A Debian package version without its epoch, and its revision alone.
        .set(
            "noepoch",
            extra
                .build
                .split_once(':')
                .map_or(extra.build.as_str(), |(_, rest)| rest),
        )
        .set(
            "revision",
            extra.build.rsplit_once('-').map_or("", |(_, rest)| rest),
        );
    if let Some(format) = &extra.clock {
        slots.set("clock", format_time(format, at, offset));
    }
    us
}

fn render_fields(
    ctx: &Ctx<'_>,
    event: &str,
    templates: &BTreeMap<String, String>,
    slots: &Slots,
    rng: &mut Rng,
    fields: &mut BTreeMap<String, String>,
) -> Result<(), WorldError> {
    for (k, v) in templates {
        fields.insert(k.clone(), ctx.render(event, v, slots, rng)?);
    }
    Ok(())
}

/// Picks the account of a `login` event, or `false` when nobody can log in yet.
pub(super) fn login_slots(extra: &mut Extra, at: i64, slots: &mut Slots) -> bool {
    let available: Vec<usize> = extra
        .logins
        .iter()
        .enumerate()
        .filter(|(_, l)| l.created <= at)
        .map(|(i, _)| i)
        .collect();
    let Some(login) = extra
        .rng
        .pick(&available)
        .and_then(|i| extra.logins.get(*i))
    else {
        return false;
    };
    slots
        .set("user", login.name.clone())
        // As sudo pads the name of its caller.
        .set("user8", format!("{:>8}", login.name))
        .set("uid", login.uid.to_string());
    true
}

/// Appends the lines that follow `parent`, each counted from the one before it.
#[allow(clippy::too_many_arguments)]
pub(super) fn follow_ups(
    ctx: &Ctx<'_>,
    w: &World,
    host: &Host,
    extra: &mut Extra,
    follow: &[FollowUp],
    parent: &LogEntry,
    slots: &Slots,
    to: i64,
    out: &mut Vec<LogEntry>,
) -> Result<(), WorldError> {
    let mut at = parent.at.unix_seconds();
    let part = |key: &str| parent.fields.get(key).and_then(|v| v.parse::<u32>().ok());
    let mut us = part("us").or_else(|| part("ms").map(|ms| ms.saturating_mul(1000)));
    let fields = parent.fields.clone();
    for f in follow.iter().take(MAX_CHAIN) {
        if !extra.rng.chance(f.permille) {
            continue;
        }
        let delay = i64::from(extra.rng.range_u32(f.after_seconds[0], f.after_seconds[1]));
        let next = at.saturating_add(delay);
        if next >= to {
            break;
        }
        let same_second = next == at;
        at = next;
        // The values of the conversation stay; only the time of the line moves on.
        let mut line = slots.clone();
        let mut moved = slots.clone();
        let fresh = moment(w, host, extra, at, us.filter(|_| same_second), &mut moved);
        for key in ["us", "ms", "tz", "year", "stamp", "utc"] {
            if let Some(v) = moved.get(key) {
                line.set(key, v.to_owned());
            }
        }
        us = Some(fresh);
        let mut own = fields.clone();
        for key in ["us", "ms", "tz", "year", "stamp", "utc"] {
            if own.contains_key(key)
                && let Some(v) = line.get(key)
            {
                own.insert(key.to_owned(), v.to_owned());
            }
        }
        render_fields(ctx, &f.event, &f.fields, &line, &mut extra.rng, &mut own)?;
        out.push(LogEntry {
            at: ts(at),
            event: f.event.clone(),
            fields: own,
        });
    }
    Ok(())
}

/// One boot message or scheduled job line, with the values of its moment.
#[allow(clippy::too_many_arguments)]
fn fixed_line(
    ctx: &Ctx<'_>,
    w: &World,
    host: &Host,
    extra: &mut Extra,
    base: &Slots,
    event: &str,
    templates: &BTreeMap<String, String>,
    follow: &[FollowUp],
    at: i64,
    previous: Option<u32>,
    to: i64,
    out: &mut Vec<LogEntry>,
) -> Result<u32, WorldError> {
    let mut slots = base.clone();
    let us = moment(w, host, extra, at, previous, &mut slots);
    let pid = extra.rng.range_u32(300, 65_000);
    slots.set("pid", pid.to_string());
    let mut fields = BTreeMap::new();
    render_fields(ctx, event, templates, &slots, &mut extra.rng, &mut fields)?;
    let entry = LogEntry {
        at: ts(at),
        event: event.to_owned(),
        fields,
    };
    // The line comes before those that follow it, also when they share its instant.
    let at = out.len();
    follow_ups(ctx, w, host, extra, follow, &entry, &slots, to, out)?;
    out.insert(at, entry);
    Ok(us)
}

/// The boots of `host` whose messages fall in `[from, to)`.
fn boots(host: &Host, from: i64, to: i64) -> Vec<i64> {
    let mut out = vec![secs(host.installed), secs(host.last_boot)];
    if let Some(p) = &host.patch {
        out.push(secs(p.installed).saturating_add(3 * MINUTE));
    }
    out.retain(|t| *t >= from && *t < to && *t <= secs(host.last_boot));
    out.sort_unstable();
    out.dedup();
    out
}

#[allow(clippy::too_many_arguments)]
fn boot_lines(
    ctx: &Ctx<'_>,
    w: &World,
    host: &Host,
    extra: &mut Extra,
    base: &Slots,
    events: &[LogEventDescriptor],
    from: i64,
    to: i64,
    out: &mut Vec<LogEntry>,
) -> Result<(), WorldError> {
    for boot in boots(host, from, to) {
        let mut at = boot;
        let mut us = None;
        for (i, e) in events.iter().enumerate() {
            // Services start over a few seconds.
            let next = boot.saturating_add(i64::try_from(i / 2).unwrap_or(0));
            let same = next == at;
            at = next;
            if at >= to {
                break;
            }
            us = Some(fixed_line(
                ctx,
                w,
                host,
                extra,
                base,
                &e.event,
                &e.fields,
                &e.follow,
                at,
                us.filter(|_| same),
                to,
                out,
            )?);
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn scheduled_lines(
    ctx: &Ctx<'_>,
    w: &World,
    host: &Host,
    extra: &mut Extra,
    base: &Slots,
    schedule: &[ScheduledEvent],
    from: i64,
    to: i64,
    out: &mut Vec<LogEntry>,
) -> Result<(), WorldError> {
    let zone = &w.organisation.calendar.zone;
    let first = from.max(secs(host.installed));
    let mut hour = zone.to_local(first).div_euclid(HOUR).saturating_mul(HOUR);
    let last = zone.to_local(to);
    while hour <= last {
        for s in schedule {
            let local_hour = u32::try_from((hour / HOUR).rem_euclid(24)).unwrap_or(0);
            if !s.hours.is_empty() && !s.hours.contains(&local_hour) {
                continue;
            }
            for minute in &s.minutes {
                // Jobs run a second after the minute begins.
                let at = zone.to_utc(hour + i64::from(*minute) * MINUTE + 1);
                if at < first || at >= to {
                    continue;
                }
                fixed_line(
                    ctx, w, host, extra, base, &s.event, &s.fields, &s.follow, at, None, to, out,
                )?;
            }
        }
        hour += HOUR;
    }
    Ok(())
}

/// The boot messages and scheduled jobs of the stream in `[from, to)`.
#[allow(clippy::too_many_arguments)]
pub(super) fn fixed_entries(
    ctx: &Ctx<'_>,
    w: &World,
    host: &Host,
    desc: &LogDescriptor,
    extra: &mut Extra,
    base: &Slots,
    from: i64,
    to: i64,
    out: &mut Vec<LogEntry>,
) -> Result<(), WorldError> {
    boot_lines(ctx, w, host, extra, base, &desc.boot, from, to, out)?;
    scheduled_lines(ctx, w, host, extra, base, &desc.schedule, from, to, out)
}

/// Orders the lines of a segment by instant and by their sub-second part.
pub(super) fn sort(entries: &mut [LogEntry]) {
    entries.sort_by(|a, b| {
        (a.at, a.fields.get("us").or_else(|| a.fields.get("ms")))
            .cmp(&(b.at, b.fields.get("us").or_else(|| b.fields.get("ms"))))
    });
}

/// Whether an event is one of the host's own accounts.
pub(super) fn is_login(e: &LogEventDescriptor) -> bool {
    e.account == AccountClass::Login
}
