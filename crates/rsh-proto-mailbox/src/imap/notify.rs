//! NOTIFY (RFC 5465). The decoy learns of changes by looking at the store: while the client is
//! silent (every `notify.poll_secs`), during IDLE and before a command is executed. After a
//! command the new state is taken as seen, so a client is not told about its own changes.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use tokio::time::Instant;

use super::{End, R, Session, State, lossy, wire};
use crate::persona::{ImapNotify, ImapReply};
use crate::search::SeqSet;
use crate::store::{Annotations, FolderStatus};
use crate::stream::{EarlyLine, Line, StreamError};
use crate::template::Values;
use crate::work;

use super::parser::{FetchItem, NotifyFilter, NotifyGroup, NotifySet};

/// The event types of RFC 5465, as bits.
pub(crate) mod event {
    pub const MESSAGE_NEW: u8 = 1;
    pub const MESSAGE_EXPUNGE: u8 = 2;
    pub const FLAG_CHANGE: u8 = 4;
    pub const ANNOTATION_CHANGE: u8 = 8;
    pub const MAILBOX_NAME: u8 = 16;
    pub const SUBSCRIPTION_CHANGE: u8 = 32;
    pub const MAILBOX_METADATA_CHANGE: u8 = 64;
    pub const SERVER_METADATA_CHANGE: u8 = 128;
    /// The events about the messages of a mailbox.
    pub const MESSAGES: u8 = MESSAGE_NEW | MESSAGE_EXPUNGE | FLAG_CHANGE | ANNOTATION_CHANGE;
}

/// What a NOTIFY SET is told before its events are compared with those on offer: a name
/// that is none, or events that must come together.
fn event_names_refusal<'a>(n: &'a ImapNotify, set: &NotifySet) -> Option<&'a ImapReply> {
    if n.unknown_names_are_arguments
        && set
            .groups
            .iter()
            .flat_map(|g| &g.events)
            .any(|e| event_bit(&e.name).is_none())
    {
        return Some(&n.bad_arguments);
    }
    if n.new_expunge_required.is_none() && n.flag_change_requires.is_none() {
        return None;
    }
    for group in &set.groups {
        let mask = group
            .events
            .iter()
            .filter_map(|e| event_bit(&e.name))
            .fold(0, |a, b| a | b);
        let new = mask & event::MESSAGE_NEW != 0;
        if new != (mask & event::MESSAGE_EXPUNGE != 0) {
            return Some(n.new_expunge_required.as_ref().unwrap_or(&n.bad_arguments));
        }
        if mask & (event::FLAG_CHANGE | event::ANNOTATION_CHANGE) != 0 && !new {
            return Some(n.flag_change_requires.as_ref().unwrap_or(&n.bad_arguments));
        }
    }
    None
}

/// The bit of an event name (any case).
pub(crate) fn event_bit(name: &str) -> Option<u8> {
    const NAMES: [(&str, u8); 8] = [
        ("MessageNew", event::MESSAGE_NEW),
        ("MessageExpunge", event::MESSAGE_EXPUNGE),
        ("FlagChange", event::FLAG_CHANGE),
        ("AnnotationChange", event::ANNOTATION_CHANGE),
        ("MailboxName", event::MAILBOX_NAME),
        ("SubscriptionChange", event::SUBSCRIPTION_CHANGE),
        ("MailboxMetadataChange", event::MAILBOX_METADATA_CHANGE),
        ("ServerMetadataChange", event::SERVER_METADATA_CHANGE),
    ];
    NAMES
        .iter()
        .find(|(n, _)| n.eq_ignore_ascii_case(name))
        .map(|&(_, b)| b)
}

/// The events of one group. `Err` names the reason the command is BAD (§5 and §8), `Ok(None)`
/// an event the server does not offer.
fn group_mask(group: &NotifyGroup, offered: u8) -> Result<Option<u8>, &'static str> {
    let selected = matches!(
        group.filter,
        NotifyFilter::Selected | NotifyFilter::SelectedDelayed
    );
    let mut mask = 0u8;
    for e in &group.events {
        let Some(bit) = event_bit(&e.name).filter(|b| offered & b != 0) else {
            return Ok(None);
        };
        if !e.fetch.is_empty() && !(selected && bit == event::MESSAGE_NEW) {
            return Err("fetch attributes belong to MessageNew of the selected mailbox");
        }
        mask |= bit;
    }
    let new = mask & event::MESSAGE_NEW != 0;
    if new != (mask & event::MESSAGE_EXPUNGE != 0) {
        return Err("MessageNew and MessageExpunge go together");
    }
    if mask & (event::FLAG_CHANGE | event::ANNOTATION_CHANGE) != 0 && !new {
        return Err("FlagChange needs MessageNew and MessageExpunge");
    }
    if selected && mask & !event::MESSAGES != 0 {
        return Err("only message events apply to the selected mailbox");
    }
    Ok(Some(mask))
}

/// What the client asked about the selected mailbox.
#[derive(Debug)]
struct SelectedWatch {
    delayed: bool,
    mask: u8,
    fetch: Vec<FetchItem>,
}

/// One mailbox as last seen.
#[derive(Debug, Default)]
struct Seen {
    /// Events asked for this mailbox.
    mask: u8,
    subscribed: bool,
    readable: bool,
    status: Option<FolderStatus>,
    metadata: Annotations,
}

#[derive(Debug, Default)]
struct Snapshot {
    /// Every mailbox the user can list, by name.
    folders: BTreeMap<String, Seen>,
    server: Annotations,
}

/// The registration of one NOTIFY SET.
#[derive(Debug)]
pub(super) struct Watch {
    selected: Option<SelectedWatch>,
    /// Filters with their mailbox names decoded, and their events. A client may name many
    /// mailboxes: the names are looked up, after every command, not gone through.
    others: Vec<(NotifyFilter, BTreeSet<String>, u8)>,
    seen: Snapshot,
    /// Mailboxes the client has been given a status of.
    told: BTreeSet<String>,
}

impl Watch {
    fn mask_for(&self, name: &str, subscribed: bool, delim: char) -> u8 {
        self.others
            .iter()
            .filter(|(filter, names, _)| match filter {
                NotifyFilter::Selected | NotifyFilter::SelectedDelayed => false,
                // Every mailbox here is personal, and any of them may be delivered to.
                NotifyFilter::Personal | NotifyFilter::Inboxes => true,
                NotifyFilter::Subscribed => subscribed,
                NotifyFilter::Mailboxes(_) => names.contains(name),
                NotifyFilter::Subtree(_) => {
                    names.contains(name)
                        || name
                            .match_indices(delim)
                            .filter_map(|(at, _)| name.get(..at))
                            .any(|above| names.contains(above))
                }
            })
            .fold(0, |m, (.., events)| m | events)
    }

    fn wants(&self, bit: u8) -> bool {
        self.others.iter().any(|(.., m)| m & bit != 0)
    }
}

impl Session {
    fn selected_name(&self) -> Option<String> {
        match &self.state {
            State::Selected(sel) => Some(sel.folder.clone()),
            _ => None,
        }
    }

    async fn notify_snapshot(&mut self, watch: &Watch) -> Snapshot {
        let handler = Arc::clone(&self.handler);
        let store = handler.mail_store();
        let delim = store.delimiter();
        let principal = self.principal();
        let mut snap = Snapshot::default();
        for f in store.folders(&principal).await.unwrap_or_default() {
            let rights = self.rights_on(&f.name).await;
            if !rights.has('l') {
                continue;
            }
            let mut seen = Seen {
                mask: watch.mask_for(&f.name, f.subscribed, delim),
                subscribed: f.subscribed,
                readable: rights.has('r'),
                ..Seen::default()
            };
            if seen.mask & event::MESSAGES != 0 && seen.readable && f.selectable() {
                seen.status = store.status(&principal, &f.name).await.ok();
            }
            // Each mailbox watched is looked through, after every command.
            let looked = seen.status.as_ref().map_or(0, |s| u64::from(s.messages));
            self.work.turn(work::ITEM + work::FLAG * looked).await;
            if seen.mask & event::MAILBOX_METADATA_CHANGE != 0 && seen.readable {
                seen.metadata = store
                    .metadata(&principal, Some(&f.name))
                    .await
                    .unwrap_or_default();
            }
            snap.folders.insert(f.name, seen);
        }
        if watch.wants(event::SERVER_METADATA_CHANGE) {
            snap.server = store.metadata(&principal, None).await.unwrap_or_default();
        }
        snap
    }

    /// Takes the present state as seen (after a command of this client).
    pub(super) async fn notify_absorb(&mut self) {
        let Some(mut watch) = self.notify.take() else {
            return;
        };
        watch.seen = self.notify_snapshot(&watch).await;
        self.notify = Some(watch);
    }

    /// Sends what changed since the last look. `in_command`: a command is being processed or
    /// IDLE runs, so that expunges may be told even with SELECTED-DELAYED.
    pub(super) async fn notify_poll(&mut self, in_command: bool) -> R {
        let Some(mut watch) = self.notify.take() else {
            return Ok(());
        };
        let done = self.notify_deliver(&mut watch, in_command).await;
        self.notify = Some(watch);
        done
    }

    async fn notify_deliver(&mut self, watch: &mut Watch, in_command: bool) -> R {
        if let Some(sel) = &watch.selected
            && sel.mask & event::MESSAGES != 0
        {
            let new = self.resync_with(in_command || !sel.delayed).await?;
            if !new.is_empty() && !sel.fetch.is_empty() {
                let set = SeqSet(
                    new.iter()
                        .map(|&u| {
                            let n = crate::search::SeqNum::Num(u);
                            (n, n)
                        })
                        .collect(),
                );
                let items = sel.fetch.clone();
                Box::pin(self.cmd_fetch("", true, &set, items, None, false)).await?;
            }
        }
        let now = self.notify_snapshot(watch).await;
        let selected = self.selected_name();
        let st = self.string_style();
        let quoting = self.p.syntax.mailbox_quoting;
        let mut delim_b = [0u8; 4];
        let delim = self
            .handler
            .mail_store()
            .delimiter()
            .encode_utf8(&mut delim_b)
            .as_bytes()
            .to_vec();
        let mut out = Vec::new();
        let list = |out: &mut Vec<u8>, s: &Session, attributes: &str, name: &str| {
            out.extend_from_slice(format!("* LIST ({attributes}) ").as_bytes());
            wire::string(out, &delim, st);
            out.push(b' ');
            wire::mailbox(out, &s.wire_name(name), quoting, st);
            out.extend_from_slice(b"\r\n");
        };
        for (name, old) in &watch.seen.folders {
            if !now.folders.contains_key(name) && old.mask & event::MAILBOX_NAME != 0 {
                list(&mut out, self, "\\NonExistent", name);
            }
        }
        for (name, new) in &now.folders {
            let Some(old) = watch.seen.folders.get(name) else {
                if new.mask & event::MAILBOX_NAME != 0 {
                    let a = if new.subscribed { "\\Subscribed" } else { "" };
                    list(&mut out, self, a, name);
                }
                continue;
            };
            if old.subscribed != new.subscribed
                && (old.mask | new.mask) & event::SUBSCRIPTION_CHANGE != 0
            {
                let a = if new.subscribed { "\\Subscribed" } else { "" };
                list(&mut out, self, a, name);
            }
            if old.readable && !new.readable && new.mask & event::MESSAGES != 0 {
                list(&mut out, self, "\\NoAccess", name);
            }
            // The selected mailbox is the business of SELECTED alone (§3.1).
            if selected.as_deref() != Some(name.as_str())
                && let (Some(a), Some(b)) = (&old.status, &new.status)
            {
                let (full_first, inbox_twice) =
                    self.p.notify.as_ref().map_or((false, false), |n| {
                        (n.full_first_status, n.inbox_first_change_twice)
                    });
                let told = full_first.then(|| watch.told.contains(name));
                let items = changed_items(a, b, new.mask, self.condstore, told);
                if !items.is_empty() {
                    let line = self.status_line(name, b, Default::default(), &items);
                    if inbox_twice && told == Some(false) && name.eq_ignore_ascii_case("INBOX") {
                        out.extend_from_slice(&line);
                    }
                    out.extend_from_slice(&line);
                    watch.told.insert(name.clone());
                }
            }
            let changed = changed_entries(&old.metadata, &new.metadata);
            if new.mask & event::MAILBOX_METADATA_CHANGE != 0 && !changed.is_empty() {
                metadata_line(&mut out, &self.wire_name(name), &changed, quoting, st);
            }
        }
        let changed = changed_entries(&watch.seen.server, &now.server);
        if !changed.is_empty() {
            metadata_line(&mut out, b"", &changed, quoting, st);
        }
        // A name which has gone is forgotten, so that no more are kept than there are
        // mailboxes.
        watch.told.retain(|name| now.folders.contains_key(name));
        watch.seen = now;
        self.queue(&out).await
    }

    pub(super) async fn cmd_notify(&mut self, tag: &str, set: Option<NotifySet>) -> R {
        let p = Arc::clone(&self.p);
        let Some(n) = p.notify.as_ref() else {
            return self
                .send(&p.errors.unknown_command, tag, Values::default())
                .await;
        };
        let Some(set) = set else {
            self.notify = None;
            return self.send(&n.ok, tag, Values::default()).await;
        };
        if let Some(r) = event_names_refusal(n, &set) {
            return self.send(r, tag, Values::default()).await;
        }
        let watch = match self.notify_register(n, &set) {
            Ok(w) => w,
            Err(Refusal::Event) => {
                let shown = if n.bad_event_names_refused {
                    let mut refused: Vec<&str> = Vec::new();
                    for e in set.groups.iter().flat_map(|g| &g.events) {
                        if !n.events.iter().any(|o| o.eq_ignore_ascii_case(&e.name))
                            && !refused.iter().any(|r| r.eq_ignore_ascii_case(&e.name))
                            && refused.len() < 16
                        {
                            refused.push(&e.name);
                        }
                    }
                    refused.join(" ")
                } else {
                    n.events.join(" ")
                };
                let v = Values {
                    arg: Some(&shown),
                    ..Values::default()
                };
                return self.send(&n.bad_event, tag, v).await;
            }
            Err(Refusal::Arguments) => {
                return self.send(&n.bad_arguments, tag, Values::default()).await;
            }
        };
        let mut watch = watch;
        if set.status && n.status_flag_change_enables_condstore && watch.wants(event::FLAG_CHANGE) {
            self.enable_condstore();
        }
        let snap = self.notify_snapshot(&watch).await;
        let watched = snap.folders.values().filter(|s| s.mask != 0).count();
        if watched > p.limits.notify_mailboxes_max {
            return self.send(&n.too_complex, tag, Values::default()).await;
        }
        // §3.1: an implicit NOOP on the selected mailbox.
        self.resync().await?;
        let selected = self.selected_name();
        let st = self.string_style();
        let mut delim_b = [0u8; 4];
        let delim = self
            .handler
            .mail_store()
            .delimiter()
            .encode_utf8(&mut delim_b)
            .as_bytes()
            .to_vec();
        let mut out = Vec::new();
        let mut order: Vec<&String> = snap.folders.keys().collect();
        if n.status_inbox_first {
            let stored: Vec<String> = self
                .handler
                .mail_store()
                .folders(&self.principal())
                .await
                .unwrap_or_default()
                .into_iter()
                .map(|f| f.name)
                .collect();
            order.sort_by_cached_key(|name| {
                (
                    !name.eq_ignore_ascii_case("INBOX"),
                    stored
                        .iter()
                        .position(|s| s == *name)
                        .unwrap_or(stored.len()),
                )
            });
        }
        for name in order {
            let Some(seen) = snap.folders.get(name) else {
                continue;
            };
            if selected.as_deref() == Some(name.as_str()) || seen.mask == 0 {
                continue;
            }
            // §3.1: listable but not readable is said, not ignored.
            if !seen.readable {
                out.extend_from_slice(b"* LIST (\\NoAccess) ");
                wire::string(&mut out, &delim, st);
                out.push(b' ');
                wire::mailbox(
                    &mut out,
                    &self.wire_name(name),
                    p.syntax.mailbox_quoting,
                    st,
                );
                out.extend_from_slice(b"\r\n");
                continue;
            }
            if let Some(s) = &seen.status
                && set.status
            {
                let mut items: Vec<String> = ["UIDVALIDITY", "UIDNEXT", "MESSAGES"]
                    .map(String::from)
                    .to_vec();
                if n.status_unseen {
                    items.push("UNSEEN".into());
                }
                if self.condstore && seen.mask & event::FLAG_CHANGE != 0 {
                    items.push("HIGHESTMODSEQ".into());
                }
                out.extend_from_slice(&self.status_line(name, s, Default::default(), &items));
                watch.told.insert(name.clone());
            }
        }
        self.queue(&out).await?;
        watch.seen = snap;
        self.notify = Some(watch);
        self.send(&n.ok, tag, Values::default()).await
    }

    fn notify_register(&mut self, n: &ImapNotify, set: &NotifySet) -> Result<Watch, Refusal> {
        let offered = n
            .events
            .iter()
            .filter_map(|e| event_bit(e))
            .fold(0, |a, b| a | b);
        let mut watch = Watch {
            selected: None,
            others: Vec::new(),
            seen: Snapshot::default(),
            told: BTreeSet::new(),
        };
        for group in &set.groups {
            let mask = group_mask(group, offered)
                .map_err(|_| Refusal::Arguments)?
                .ok_or(Refusal::Event)?;
            match &group.filter {
                NotifyFilter::Selected | NotifyFilter::SelectedDelayed => {
                    if watch.selected.is_some() {
                        return Err(Refusal::Arguments);
                    }
                    watch.selected = Some(SelectedWatch {
                        delayed: group.filter == NotifyFilter::SelectedDelayed,
                        mask,
                        fetch: group
                            .events
                            .iter()
                            .flat_map(|e| e.fetch.iter().cloned())
                            .collect(),
                    });
                }
                filter => {
                    let raw: &[Vec<u8>] = match filter {
                        NotifyFilter::Mailboxes(v) | NotifyFilter::Subtree(v) => v,
                        _ => &[],
                    };
                    // A name that is none is ignored, like a mailbox that does not exist.
                    let names = raw.iter().filter_map(|r| self.decode_name(r)).collect();
                    watch.others.push((filter.clone(), names, mask));
                }
            }
        }
        Ok(watch)
    }

    /// The first line of the next command, looking for changes while the client is silent.
    pub(super) async fn read_line_watching(
        &mut self,
        max: usize,
        secs: u64,
        state: &str,
        early: Option<EarlyLine<'_>>,
    ) -> R<Line> {
        let poll = match (&self.notify, &self.p.notify) {
            (Some(_), Some(n)) if !self.stream.silent() => {
                std::time::Duration::from_secs(n.poll_secs.max(1))
            }
            _ => {
                let (t, dl) = self.read_timeout(secs);
                let mode = self.p.syntax.line_ending;
                return match self.stream.read_line_early(max, t, mode, early).await {
                    Ok(line) => Ok(line),
                    Err(e) => Err(self.read_err(e, state, dl).await),
                };
            }
        };
        let (limit, deadline) = self.read_timeout(secs);
        let end = Instant::now() + limit;
        let mode = self.p.syntax.line_ending;
        let mut watch = self.watch_changes();
        // One look after a moment, for what happened before the watch began.
        watch.due = watch
            .watching()
            .then(|| Instant::now() + poll.min(watch.delay()));
        let mut next_poll = Instant::now() + poll;
        loop {
            let mut wake = end.min(next_poll);
            if let Some(at) = watch.due {
                wake = wake.min(at);
            }
            let wait = wake.saturating_duration_since(Instant::now());
            let read = tokio::select! {
                biased;
                read = self.stream.read_line_early(max, wait, mode, early) => read,
                () = watch.changed() => continue,
            };
            match read {
                Ok(line) => return Ok(line),
                Err(StreamError::Timeout)
                    if Instant::now() < end && self.stream.lost().is_none() =>
                {
                    let now = Instant::now();
                    if watch.take_due(now) || now >= next_poll {
                        self.notify_poll(false).await?;
                        self.flush().await?;
                        next_poll = now + poll;
                    }
                }
                Err(e) => {
                    let end: End = self.read_err(e, state, deadline).await;
                    return Err(end);
                }
            }
        }
    }
}

enum Refusal {
    Event,
    Arguments,
}

/// The STATUS items that tell the change from `a` to `b` to a client that asked for `mask`;
/// empty when there is nothing to tell. `told`: absent for the items of RFC 5465 (§5.1 to
/// §5.3), else whether the client was given a status of this mailbox before, for the items of
/// `notify.full_first_status`.
fn changed_items(
    a: &FolderStatus,
    b: &FolderStatus,
    mask: u8,
    condstore: bool,
    told: Option<bool>,
) -> Vec<String> {
    let messages = mask & (event::MESSAGE_NEW | event::MESSAGE_EXPUNGE) != 0
        && (a.messages != b.messages || a.uid_next != b.uid_next);
    let flags = mask & event::FLAG_CHANGE != 0
        && (a.unseen != b.unseen
            || (condstore || told.is_some()) && a.highest_modseq != b.highest_modseq);
    let validity = mask & event::MESSAGES != 0 && a.uid_validity != b.uid_validity;
    let mut items: Vec<&str> = Vec::new();
    if let Some(told) = told {
        if !(messages || flags || validity) {
            return Vec::new();
        }
        if !told || validity {
            items.extend(["MESSAGES", "UIDNEXT", "UIDVALIDITY", "UNSEEN"]);
        } else if messages {
            items.extend(["MESSAGES", "UIDNEXT", "UNSEEN"]);
        } else if a.unseen != b.unseen {
            items.push("UNSEEN");
        }
        if condstore {
            items.push("HIGHESTMODSEQ");
        }
        return items.into_iter().map(String::from).collect();
    }
    if messages {
        items.extend(["UIDNEXT", "MESSAGES"]);
    }
    if flags && !condstore {
        items.push("UNSEEN");
    }
    if condstore && (messages || flags) {
        items.push("HIGHESTMODSEQ");
    }
    if validity || flags && condstore && !messages {
        items.push("UIDVALIDITY");
    }
    items.into_iter().map(String::from).collect()
}

/// Entry names added, changed or removed.
fn changed_entries(a: &Annotations, b: &Annotations) -> Vec<String> {
    let mut out: Vec<String> = a
        .iter()
        .filter(|(k, v)| b.get(*k) != Some(*v))
        .map(|(k, _)| k.clone())
        .collect();
    out.extend(b.keys().filter(|k| !a.contains_key(*k)).cloned());
    out.sort_unstable();
    out
}

/// `* METADATA mailbox entry …` without values (RFC 5464 §4.4.2).
fn metadata_line(
    out: &mut Vec<u8>,
    mailbox: &[u8],
    entries: &[String],
    quoting: crate::persona::MailboxQuoting,
    st: wire::StringStyle,
) {
    out.extend_from_slice(b"* METADATA ");
    wire::mailbox(out, mailbox, quoting, st);
    for e in entries {
        out.push(b' ');
        wire::astring(out, lossy(e.as_bytes()).as_bytes(), st);
    }
    out.extend_from_slice(b"\r\n");
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::imap::parser::NotifyEvent;

    fn group(filter: NotifyFilter, events: &[&str]) -> NotifyGroup {
        NotifyGroup {
            filter,
            events: events
                .iter()
                .map(|n| NotifyEvent {
                    name: (*n).to_owned(),
                    fetch: Vec::new(),
                })
                .collect(),
        }
    }

    /// The rules of RFC 5465 §5 and §8.
    #[test]
    fn event_rules() {
        let all = u8::MAX;
        let p = |e: &[&str]| group_mask(&group(NotifyFilter::Personal, e), all);
        assert!(p(&["MessageNew"]).is_err());
        assert!(p(&["MessageExpunge"]).is_err());
        assert!(p(&["FlagChange"]).is_err());
        assert_eq!(p(&["messagenew", "MESSAGEEXPUNGE"]), Ok(Some(3)));
        assert_eq!(p(&[]), Ok(Some(0)));
        assert_eq!(p(&["Nonsense"]), Ok(None));
        assert_eq!(
            group_mask(&group(NotifyFilter::Personal, &["MailboxName"]), 3),
            Ok(None)
        );
        assert!(group_mask(&group(NotifyFilter::Selected, &["MailboxName"]), all).is_err());
    }

    #[test]
    fn status_items_of_a_change() {
        let a = FolderStatus {
            messages: 1,
            recent: 0,
            unseen: 1,
            uid_next: 2,
            uid_validity: 9,
            highest_modseq: 5,
            keywords: Vec::new(),
        };
        let mut b = a.clone();
        assert!(changed_items(&a, &b, 255, true, None).is_empty());
        b.messages = 2;
        b.uid_next = 3;
        assert_eq!(
            changed_items(&a, &b, 3, false, None),
            ["UIDNEXT", "MESSAGES"]
        );
        let mut c = a.clone();
        c.unseen = 0;
        c.highest_modseq = 6;
        assert!(changed_items(&a, &c, 3, true, None).is_empty());
        assert_eq!(changed_items(&a, &c, 7, false, None), ["UNSEEN"]);
        assert_eq!(
            changed_items(&a, &c, 7, true, None),
            ["HIGHESTMODSEQ", "UIDVALIDITY"]
        );
        // `notify.full_first_status` (captured: `r4-notify-*`).
        let first = Some(false);
        let later = Some(true);
        let all = ["MESSAGES", "UIDNEXT", "UIDVALIDITY", "UNSEEN"];
        assert_eq!(changed_items(&a, &b, 3, false, first), all);
        assert_eq!(
            changed_items(&a, &b, 3, false, later),
            ["MESSAGES", "UIDNEXT", "UNSEEN"]
        );
        assert_eq!(changed_items(&a, &c, 7, false, later), ["UNSEEN"]);
        // A flag other than `\\Seen`: told only the first time, or by its mod-sequence.
        let mut d = a.clone();
        d.highest_modseq = 6;
        assert_eq!(changed_items(&a, &d, 7, false, first), all);
        assert!(changed_items(&a, &d, 7, false, later).is_empty());
        assert_eq!(changed_items(&a, &d, 7, true, later), ["HIGHESTMODSEQ"]);
        assert!(changed_items(&a, &d, 3, true, first).is_empty());
    }
}
