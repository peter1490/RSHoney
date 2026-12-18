//! Mailboxes, threads and messages between the world's people and external contacts.
//!
//! Threads are generated per mailbox inside a time window; a refresh calls [`add_threads`]
//! with the window between the old and the new reference time, so it only appends threads
//! and never touches a message an attacker may already have read.

use std::collections::BTreeMap;

use crate::calendar::{DAY, HOUR, MINUTE};
use crate::error::WorldError;
use crate::model::{
    Attachment, Delivery, DocumentRef, FolderKind, Host, HostRole, MailMessage, MailParty,
    MailThread, Mailbox, MailboxId, MessageId, Partner, Person, PersonId, SlotContext,
    SlotLocation, TextOrigin, ThreadId, TokenKind, World, next_number,
};
use crate::packs::ThreadTemplate;
use crate::rng::Rng;
use crate::text::Slots;

use super::files::files_by_name;
use super::{
    Ctx, active_at, date_slots, hosts_of_role, new_slot, org_slots, partner_slots, person,
    person_slots, secs, ts,
};

/// How far back the initial mail history reaches.
pub(crate) const MAIL_HISTORY_DAYS: i64 = 180;

pub(super) fn mail(ctx: &mut Ctx<'_>) -> Result<(), WorldError> {
    let w = ctx.w()?;
    let servers = hosts_of_role(w, HostRole::MailServer);
    let Some(host) = servers.first().and_then(|&i| w.hosts.get(i)) else {
        ctx.note("mail skipped: the world has no mail server".into());
        return Ok(());
    };
    let mut rng = ctx.stream("mailboxes");
    let now = ctx.now;
    // Owners: executives, administrators and department heads first, then a sample.
    let active: Vec<&Person> = w.people.iter().filter(|p| !p.disabled).collect();
    let heads: Vec<&PersonId> = w
        .departments
        .iter()
        .filter_map(|d| d.head.as_ref())
        .collect();
    let is_key = |p: &Person| {
        p.privileges.executive
            || p.privileges.server_admin
            || p.privileges.network_admin
            || heads.contains(&&p.id)
    };
    let mut owners: Vec<&Person> = active.iter().filter(|p| is_key(p)).copied().collect();
    let mut rest: Vec<&Person> = active.iter().filter(|p| !is_key(p)).copied().collect();
    rng.shuffle(&mut rest);
    let want = usize::try_from(ctx.spec.content.mailboxes).unwrap_or(0);
    owners.truncate(want);
    let extra = want.saturating_sub(owners.len());
    owners.extend(rest.into_iter().take(extra));
    owners.sort_by(|a, b| a.id.cmp(&b.id));
    let mut mailboxes = Vec::new();
    for (i, p) in owners.into_iter().enumerate() {
        let created =
            secs(p.account_created).max(secs(host.installed)) + rng.range_i64(10, 600) * MINUTE;
        if created >= now - DAY {
            continue;
        }
        let mut folders: Vec<String> = Vec::new();
        let n_folders = rng.index(4);
        for k in rng.sample_indices(ctx.lang.mail.custom_folders.len(), n_folders) {
            if let Some(f) = ctx.lang.mail.custom_folders.get(k) {
                folders.push(f.clone());
            }
        }
        folders.sort();
        mailboxes.push(Mailbox {
            id: MailboxId::new(u32::try_from(i + 1).unwrap_or(u32::MAX)),
            owner: p.id.clone(),
            address: p.email.clone(),
            custom_folders: folders,
            created: ts(created),
            host: host.id.clone(),
        });
    }
    ctx.wm()?.content.mailboxes = mailboxes;
    let per = ctx.spec.content.threads_per_mailbox;
    add_threads(ctx, now - MAIL_HISTORY_DAYS * DAY, now, per, "mail")?;
    Ok(())
}

/// One participant of a thread while it is being written.
#[derive(Clone)]
enum Party<'w> {
    Internal(&'w Person),
    External {
        name: String,
        address: String,
        partner: &'w Partner,
    },
}

impl Party<'_> {
    fn mail_party(&self) -> MailParty {
        match self {
            Party::Internal(p) => MailParty::Person(p.id.clone()),
            Party::External { name, address, .. } => MailParty::External {
                name: name.clone(),
                address: address.clone(),
            },
        }
    }

    fn same(&self, other: &Party<'_>) -> bool {
        match (self, other) {
            (Party::Internal(a), Party::Internal(b)) => a.id == b.id,
            (Party::External { address: a, .. }, Party::External { address: b, .. }) => a == b,
            _ => false,
        }
    }
}

/// Appends threads started in `(from, to)` for every mailbox; returns the number of new
/// messages. `label` keeps the random streams of successive refreshes apart.
pub(crate) fn add_threads(
    ctx: &mut Ctx<'_>,
    from: i64,
    to: i64,
    per_mailbox: u32,
    label: &str,
) -> Result<usize, WorldError> {
    let w = ctx.w()?;
    let max = usize::try_from(ctx.spec.limits.max_messages).unwrap_or(usize::MAX);
    let mut tokens = w.tokens.clone();
    let mut threads: Vec<MailThread> = Vec::new();
    let mut messages: Vec<MailMessage> = Vec::new();
    let mut next_thread = next_number(w.content.threads.iter().map(|t| t.id.number()));
    let mut next_message = next_number(w.content.messages.iter().map(|m| m.id.number()));
    let mailbox_of: BTreeMap<&PersonId, &Mailbox> =
        w.content.mailboxes.iter().map(|m| (&m.owner, m)).collect();
    let files = files_by_name(w);
    let span_days = ((to - from) / DAY).max(1);
    // Scale the number of threads with the window (the full count for the initial history).
    let per = if label == "mail" {
        per_mailbox
    } else {
        u32::try_from((i64::from(per_mailbox) * span_days / MAIL_HISTORY_DAYS).clamp(0, 50))
            .unwrap_or(0)
            .max(u32::from(span_days >= 2))
    };
    for mbx in &w.content.mailboxes {
        let Some(owner) = person(w, &mbx.owner) else {
            continue;
        };
        if owner.disabled {
            continue;
        }
        let mut rng = ctx.stream(&format!("{label}:{}", mbx.id));
        let start = from.max(secs(mbx.created) + DAY);
        if start >= to - 2 * HOUR {
            continue;
        }
        for _ in 0..per {
            let thread_id = ThreadId::new(next_thread);
            let produced = write_thread(
                ctx,
                w,
                &mut rng,
                owner,
                &mailbox_of,
                &files,
                &mut tokens,
                thread_id,
                &mut next_message,
                start,
                to,
            )?;
            if let Some((thread, msgs)) = produced {
                if w.content.messages.len() + messages.len() + msgs.len() > max {
                    return Err(WorldError::Limit(format!(
                        "messages exceed max_messages {max}"
                    )));
                }
                next_thread += 1;
                threads.push(thread);
                messages.extend(msgs);
            }
        }
    }
    // Keep threads and messages in identifier order (they are numbered in creation order).
    let added = messages.len();
    let wm = ctx.wm()?;
    wm.content.threads.extend(threads);
    wm.content.messages.extend(messages);
    wm.tokens = tokens;
    Ok(added)
}

fn site_city(w: &World, p: &Person) -> String {
    w.sites
        .iter()
        .find(|s| s.id == p.site)
        .map(|s| s.city.clone())
        .unwrap_or_default()
}

fn dept_topics<'w>(w: &'w World, p: &Person) -> &'w [String] {
    w.departments
        .iter()
        .find(|d| d.id == p.department)
        .map(|d| d.topics.as_slice())
        .unwrap_or(&[])
}

/// Hosts the person administers, or any server if the person is IT staff without relations.
fn hosts_for<'w>(w: &'w World, p: &Person) -> Vec<&'w Host> {
    let mut v: Vec<&Host> = w
        .admin_relations
        .iter()
        .filter(|r| r.person == p.id)
        .filter_map(|r| w.hosts.iter().find(|h| h.id == r.host))
        .collect();
    if v.is_empty() && p.privileges.it_staff {
        v = w
            .hosts
            .iter()
            .filter(|h| {
                h.role != HostRole::Workstation
                    && !h.role.is_network_device()
                    && !h.role.is_embedded()
            })
            .collect();
    }
    v
}

#[allow(clippy::too_many_arguments)]
fn write_thread<'w>(
    ctx: &Ctx<'_>,
    w: &'w World,
    rng: &mut Rng,
    owner: &'w Person,
    mailbox_of: &BTreeMap<&PersonId, &Mailbox>,
    files: &BTreeMap<String, (crate::model::TreeId, String)>,
    tokens: &mut crate::model::TokenLedger,
    thread_id: ThreadId,
    next_message: &mut u32,
    start: i64,
    to: i64,
) -> Result<Option<(MailThread, Vec<MailMessage>)>, WorldError> {
    let cal = &w.organisation.calendar;
    let lang = ctx.lang;
    let topics = dept_topics(w, owner);
    let owner_hosts = hosts_for(w, owner);
    let candidates: Vec<&ThreadTemplate> = lang
        .mail
        .threads
        .iter()
        .filter(|t| t.topics.is_empty() || t.topics.iter().any(|x| topics.contains(x)))
        .filter(|t| !t.about_host || !owner_hosts.is_empty())
        .filter(|t| !t.external || !w.partners.is_empty())
        .collect();
    let Some(&tpl) = rng.pick(&candidates) else {
        return Ok(None);
    };
    let Some(t0) = cal.sample_working_instant(rng, start, to - 2 * HOUR) else {
        return Ok(None);
    };
    if !active_at(owner, t0) {
        return Ok(None);
    }

    // Participants.
    let mut parties: Vec<Party<'w>> = vec![Party::Internal(owner)];
    let mut canary_slot = None;
    let partner = if tpl.external {
        rng.pick(&w.partners)
    } else {
        None
    };
    if let Some(partner) = partner {
        let contact = rng.pick(&partner.contacts);
        let name = contact.map_or_else(|| partner.short_name.clone(), |c| c.name.clone());
        let mut address = contact.map_or_else(
            || format!("contact@{}", partner.domain),
            |c| c.address.clone(),
        );
        if tpl.canary {
            let (slot, marker) = new_slot(
                tokens,
                TokenKind::CanaryEmail,
                SlotLocation {
                    collection: "messages".into(),
                    entity: MessageId::new(*next_message).to_string(),
                    field: "to[0].address".into(),
                },
                SlotContext {
                    planted_on: mailbox_of.get(&owner.id).map(|m| m.host.clone()),
                    person: Some(owner.id.clone()),
                    purpose: format!("external correspondent in thread `{}`", tpl.id),
                    ..SlotContext::default()
                },
                t0,
            );
            canary_slot = Some(slot);
            address = marker;
        }
        parties.push(Party::External {
            name,
            address,
            partner,
        });
    } else {
        let pool: Vec<&Person> = if tpl.about_host {
            w.people
                .iter()
                .filter(|p| p.id != owner.id && p.privileges.it_staff && active_at(p, t0))
                .collect()
        } else {
            let same: Vec<&Person> = w
                .people
                .iter()
                .filter(|p| {
                    p.id != owner.id && p.department == owner.department && active_at(p, t0)
                })
                .collect();
            if same.is_empty() || rng.chance(300) {
                w.people
                    .iter()
                    .filter(|p| p.id != owner.id && active_at(p, t0))
                    .collect()
            } else {
                same
            }
        };
        // Prefer colleagues who have a mailbox, so threads show up on both sides.
        let with_box: Vec<&Person> = pool
            .iter()
            .filter(|p| mailbox_of.contains_key(&p.id))
            .copied()
            .collect();
        let pool = if !with_box.is_empty() && rng.chance(600) {
            with_box
        } else {
            pool
        };
        let k = if rng.chance(700) { 1 } else { 2 };
        for i in rng.sample_indices(pool.len(), k) {
            if let Some(p) = pool.get(i) {
                parties.push(Party::Internal(p));
            }
        }
    }
    if parties.len() < 2 {
        return Ok(None);
    }
    // Who starts: external templates and canaries start from the organisation.
    let initiator = if tpl.external || rng.chance(500) {
        0
    } else {
        1 + rng.index(parties.len() - 1)
    };

    // Slots.
    let host = if tpl.about_host {
        rng.pick(&owner_hosts).copied()
    } else {
        None
    };
    let mut base = Slots::new();
    org_slots(w, lang, t0, &mut base);
    date_slots(w, lang, t0, &mut base);
    let local_date = cal.zone.local_date(t0);
    base.set(
        "weekday",
        lang.weekdays
            .get(usize::try_from(rng.range_i64(0, 4)).unwrap_or(0))
            .cloned()
            .unwrap_or_default(),
    )
    .set(
        "project",
        rng.pick(&ctx.sector.projects).cloned().unwrap_or_default(),
    )
    .set("percent", rng.range_u32(81, 97).to_string())
    .set("count", rng.range_u32(1000, 98_000).to_string())
    .set("n", rng.range_u32(1, 5).to_string())
    .set("day", local_date.day.to_string());
    if let Some(p) = partner.or_else(|| rng.pick(&w.partners)) {
        partner_slots(p, &mut base);
    }
    if let Some(h) = host {
        base.set("host.name", h.hostname.clone())
            .set("host.fqdn", h.fqdn.clone())
            .set(
                "host.role",
                if h.description.is_empty() {
                    h.role.as_str().replace('_', " ")
                } else {
                    h.description.clone()
                },
            );
    }
    let first_to = if initiator == 0 { 1 } else { 0 };
    for (idx, prefix) in [(initiator, "from"), (first_to, "to")] {
        match parties.get(idx) {
            Some(Party::Internal(p)) => {
                person_slots(w, p, prefix, &mut base);
                if prefix == "from" {
                    base.set("site.city", site_city(w, p));
                }
            }
            Some(Party::External { name, partner, .. }) => {
                let given = name.split_whitespace().next().unwrap_or(name).to_owned();
                base.set(format!("{prefix}.given"), given)
                    .set(format!("{prefix}.display_name"), name.clone())
                    .set(format!("{prefix}.department"), partner.name.clone());
            }
            None => {}
        }
    }
    let subject = ctx.render(&tpl.id, &tpl.subject, &base, rng)?;
    let thread = MailThread {
        id: thread_id.clone(),
        subject: subject.clone(),
        topic: tpl
            .topics
            .iter()
            .find(|t| topics.contains(t))
            .or_else(|| tpl.topics.first())
            .cloned()
            .unwrap_or_else(|| "general".into()),
        participants: parties
            .iter()
            .filter_map(|p| match p {
                Party::Internal(p) => Some(p.id.clone()),
                Party::External { .. } => None,
            })
            .collect(),
        started: ts(t0),
    };

    // Messages: the opening message, then replies alternating between the last two writers.
    let reply_count = if tpl.replies.is_empty() {
        0
    } else {
        rng.range_u32(0, u32::try_from(tpl.replies.len()).unwrap_or(0))
    };
    let mut msgs: Vec<MailMessage> = Vec::new();
    let mut sender = initiator;
    let mut recipient = if initiator == 0 { 1 } else { 0 };
    let mut at = t0;
    for step in 0..=reply_count {
        let (body_src, origin_id) = if step == 0 {
            (tpl.body.as_str(), tpl.id.clone())
        } else {
            let Some(r) = tpl.replies.get(usize::try_from(step - 1).unwrap_or(0)) else {
                break;
            };
            (r.as_str(), format!("{}/reply-{step}", tpl.id))
        };
        if step > 0 {
            std::mem::swap(&mut sender, &mut recipient);
            let Some(next) = cal.working_after(rng, at, 10 * MINUTE, 4 * HOUR, to - MINUTE) else {
                break;
            };
            at = next;
        }
        let Some(from_party) = parties.get(sender).cloned() else {
            break;
        };
        if let Party::Internal(p) = &from_party
            && !active_at(p, at)
        {
            break;
        }
        let Some(to_party) = parties.get(recipient).cloned() else {
            break;
        };
        let cc: Vec<Party<'w>> = parties
            .iter()
            .filter(|p| !p.same(&from_party) && !p.same(&to_party))
            .cloned()
            .collect();
        let mut slots = base.clone();
        date_slots(w, lang, at, &mut slots);
        match &to_party {
            Party::Internal(p) => person_slots(w, p, "to", &mut slots),
            Party::External { name, .. } => {
                let given = name.split_whitespace().next().unwrap_or(name).to_owned();
                slots
                    .set("to.given", given)
                    .set("to.display_name", name.clone());
            }
        }
        let signature = match &from_party {
            Party::Internal(p) => {
                person_slots(w, p, "from", &mut slots);
                slots.set("site.city", site_city(w, p));
                ctx.render("mail.signature", &lang.mail.signature, &slots, rng)?
            }
            Party::External { name, partner, .. } => format!("{name}\n{}", partner.name),
        };
        if step == 0
            && let Party::Internal(p) = &from_party
        {
            base.set("site.city", site_city(w, p));
        }
        let greeting = match rng.pick(&lang.mail.greetings) {
            Some(g) => ctx.render("mail.greeting", g, &slots, rng)?,
            None => String::new(),
        };
        let closing = match rng.pick(&lang.mail.closings) {
            Some(c) => ctx.render("mail.closing", c, &slots, rng)?,
            None => String::new(),
        };
        let text = ctx.render(&origin_id, body_src, &slots, rng)?;
        let body = format!("{greeting}\n\n{text}\n\n{closing}\n{signature}");
        let mut attachments = Vec::new();
        if step == 0
            && let Some(a) = &tpl.attachment
        {
            let name = format!("{}.{}", ctx.render(&tpl.id, &a.name, &slots, rng)?, a.ext);
            let (mime, size) = match ctx.packs.file_type(&a.ext) {
                Some(ft) => (
                    ft.mime.clone(),
                    rng.log_spread(ft.median, ft.spread_permille),
                ),
                None => (
                    "application/octet-stream".to_owned(),
                    rng.log_spread(60_000, 700),
                ),
            };
            attachments.push(Attachment {
                document: files.get(&name).map(|(tree, path)| DocumentRef {
                    tree: tree.clone(),
                    path: path.clone(),
                }),
                name,
                mime,
                size: size.max(1),
            });
        }
        let id = MessageId::new(*next_message);
        *next_message += 1;
        let domain = match &from_party {
            Party::Internal(_) => w.domains.mail.clone(),
            Party::External { partner, .. } => partner.domain.clone(),
        };
        let message_id = format!("<{}.{}@{}>", rng.hex(16), rng.hex(8), domain);
        let in_reply_to = msgs.last().map(|m: &MailMessage| m.id.clone());
        // Deliveries to the mailboxes of internal parties.
        let mut deliveries = Vec::new();
        let age = to - at;
        let all: Vec<(&Party<'w>, bool)> = std::iter::once((&from_party, true))
            .chain(std::iter::once((&to_party, false)))
            .chain(cc.iter().map(|c| (c, false)))
            .collect();
        for (party, is_sender) in all {
            let Party::Internal(p) = party else {
                continue;
            };
            let Some(mbx) = mailbox_of.get(&p.id) else {
                continue;
            };
            if secs(mbx.created) > at {
                continue;
            }
            let (folder, read) = if is_sender {
                (FolderKind::Sent, true)
            } else {
                let read = if age > 2 * DAY {
                    rng.chance(960)
                } else {
                    rng.chance(550)
                };
                let folder = if read && age > 14 * DAY && rng.chance(250) {
                    match rng.pick(&mbx.custom_folders) {
                        Some(f) => FolderKind::Custom(f.clone()),
                        None => FolderKind::Archive,
                    }
                } else if read && rng.chance(40) {
                    FolderKind::Deleted
                } else {
                    FolderKind::Inbox
                };
                (folder, read)
            };
            deliveries.push(Delivery {
                mailbox: mbx.id.clone(),
                folder,
                read,
                flagged: !is_sender && rng.chance(40),
            });
        }
        msgs.push(MailMessage {
            id,
            thread: thread_id.clone(),
            message_id,
            in_reply_to,
            from: from_party.mail_party(),
            to: vec![to_party.mail_party()],
            cc: cc.iter().map(Party::mail_party).collect(),
            subject: if step == 0 {
                subject.clone()
            } else {
                format!("{}{subject}", lang.mail.reply_prefix)
            },
            body,
            sent: ts(at),
            attachments,
            deliveries,
            origin: TextOrigin::Template {
                pack: lang.language.clone(),
                id: origin_id,
            },
        });
    }
    if msgs.is_empty() {
        // The canary slot (if any) was registered for a message that does not exist.
        if let Some(slot) = canary_slot {
            tokens.slots.retain(|s| s.id != slot);
        }
        return Ok(None);
    }
    Ok(Some((thread, msgs)))
}
