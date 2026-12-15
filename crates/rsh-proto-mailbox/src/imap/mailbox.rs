//! Mailbox commands: LIST/LSUB, STATUS, SELECT/EXAMINE, CREATE/DELETE/RENAME/(UN)SUBSCRIBE,
//! FETCH, SEARCH, STORE, COPY/MOVE, EXPUNGE, CLOSE/UNSELECT, APPEND, and the resynchronisation
//! of the selected mailbox with changes made by other sessions of the same principal.

use std::sync::Arc;

use bytes::Bytes;
use sha2::{Digest, Sha256};

use super::fetch::{self, FetchStyle};
use super::parser::{self, AppendStart, FetchItem};
use super::wire;
use super::{End, R, Session, State, lossy};
use crate::events::{AnomalyKind, FlagOp, FolderOp, MailboxEventKind, uid_ranges};
use crate::handler::{AppendInfo, AppendOutcome};
use crate::mime::{self, MimeLimits};
use crate::persona::{ImapReply, SelectCondition, UidPlacement, ViolationAction};
use crate::search::{SearchKey, SeqSet, format_ranges};
use crate::store::{MailDate, MessageMeta, SearchLimits, StoreError, canonical_flag};
use crate::template::Values;

/// UID ranges kept in one event.
const EVENT_RANGES: usize = 64;
/// Longest LIST pattern evaluated.
const PATTERN_MAX: usize = 1024;

/// The selected mailbox as this session sees it.
pub(super) struct Selected {
    /// Store folder name.
    pub folder: String,
    pub read_only: bool,
    /// Messages in sequence order (ascending UID).
    pub msgs: Vec<MessageMeta>,
    /// UIDs that are \Recent for this session, ascending.
    pub recent: Vec<u32>,
}

impl Selected {
    fn seq_of(&self, uid: u32) -> Option<usize> {
        self.msgs
            .binary_search_by_key(&uid, |m| m.uid)
            .ok()
            .map(|i| i + 1)
    }

    fn max_uid(&self) -> u32 {
        self.msgs.last().map_or(0, |m| m.uid)
    }

    fn is_recent(&self, uid: u32) -> bool {
        self.recent.binary_search(&uid).is_ok()
    }

    fn count(&self) -> u32 {
        u32::try_from(self.msgs.len()).unwrap_or(u32::MAX)
    }

    /// UIDs addressed by a set, in sequence order. `Err` for an invalid message number.
    fn resolve(&self, set: &SeqSet, uid: bool) -> Result<Vec<u32>, ()> {
        if uid {
            let ranges = set.resolve(self.max_uid());
            return Ok(self
                .msgs
                .iter()
                .map(|m| m.uid)
                .filter(|u| in_ranges(&ranges, *u))
                .collect());
        }
        let n = self.count();
        if n == 0 || set.exceeds(n) {
            return Err(());
        }
        Ok(set
            .resolve(n)
            .iter()
            .flat_map(|&(a, b)| a..=b.min(n))
            .filter_map(|s| {
                let i = usize::try_from(s).ok()?.checked_sub(1)?;
                self.msgs.get(i).map(|m| m.uid)
            })
            .collect())
    }

    /// Message-number ranges converted to UID ranges.
    fn seq_to_uid_ranges(&self, set: &SeqSet) -> Vec<(u32, u32)> {
        let n = self.count();
        let mut uids: Vec<u32> = set
            .resolve(n)
            .iter()
            .flat_map(|&(a, b)| a..=b.min(n))
            .filter_map(|s| {
                let i = usize::try_from(s).ok()?.checked_sub(1)?;
                self.msgs.get(i).map(|m| m.uid)
            })
            .collect();
        uids.sort_unstable();
        to_ranges(&uids)
    }

    fn flags_with_recent(&self, m: &MessageMeta) -> String {
        let mut f = m.flags.clone();
        if self.is_recent(m.uid) && !f.iter().any(|x| x.eq_ignore_ascii_case("\\Recent")) {
            f.push("\\Recent".into());
        }
        wire::flags(&f)
    }
}

fn in_ranges(r: &[(u32, u32)], u: u32) -> bool {
    let i = r.partition_point(|&(_, b)| b < u);
    r.get(i).is_some_and(|&(a, b)| a <= u && u <= b)
}

/// Closed ranges of sorted, distinct values.
fn to_ranges(v: &[u32]) -> Vec<(u32, u32)> {
    let mut out: Vec<(u32, u32)> = Vec::new();
    for &u in v {
        match out.last_mut() {
            Some(r) if r.1.checked_add(1) == Some(u) => r.1 = u,
            Some(r) if r.1 == u => {}
            _ => out.push((u, u)),
        }
    }
    out
}

/// COPYUID source and destination sets that correspond element by element.
fn uid_set_pair(mapping: &[(u32, u32)]) -> (String, String) {
    let mut src: Vec<(u32, u32)> = Vec::new();
    let mut dst: Vec<(u32, u32)> = Vec::new();
    for &(s, d) in mapping {
        match (src.last_mut(), dst.last_mut()) {
            (Some(a), Some(b))
                if a.1.checked_add(1) == Some(s) && b.1.checked_add(1) == Some(d) =>
            {
                a.1 = s;
                b.1 = d;
            }
            _ => {
                src.push((s, s));
                dst.push((d, d));
            }
        }
    }
    (format_ranges(&src), format_ranges(&dst))
}

/// RFC 3501 LIST wildcard match: `*` matches anything, `%` anything but the delimiter.
pub(super) fn wildmatch(pat: &[u8], name: &[u8], delim: u8) -> bool {
    let n = name.len();
    let mut dp = vec![false; n + 1];
    if let Some(d) = dp.first_mut() {
        *d = true;
    }
    for &pc in pat {
        let mut next = vec![false; n + 1];
        match pc {
            b'*' => {
                let mut any = false;
                for (j, slot) in next.iter_mut().enumerate() {
                    any |= dp.get(j).copied().unwrap_or(false);
                    *slot = any;
                }
            }
            b'%' => {
                for j in 0..=n {
                    if !dp.get(j).copied().unwrap_or(false) {
                        continue;
                    }
                    if let Some(s) = next.get_mut(j) {
                        *s = true;
                    }
                    let mut k = j;
                    while let Some(&c) = name.get(k) {
                        if c == delim {
                            break;
                        }
                        k += 1;
                        if let Some(s) = next.get_mut(k) {
                            *s = true;
                        }
                    }
                }
            }
            c => {
                for j in 0..n {
                    if dp.get(j).copied().unwrap_or(false)
                        && name.get(j) == Some(&c)
                        && let Some(s) = next.get_mut(j + 1)
                    {
                        *s = true;
                    }
                }
            }
        }
        if !next.iter().any(|&b| b) {
            return false;
        }
        dp = next;
    }
    dp.get(n).copied().unwrap_or(false)
}

/// Upper-cases a leading `INBOX` (any case) so it matches the store's name.
fn normalise_inbox(name: String, delim: char) -> String {
    let b = name.as_bytes();
    let head = b.get(..5);
    if head.is_some_and(|h| h.eq_ignore_ascii_case(b"INBOX")) {
        let rest = name.get(5..).unwrap_or("");
        if rest.is_empty() || rest.starts_with(delim) {
            return format!("INBOX{rest}");
        }
    }
    name
}

fn item_name(i: &FetchItem, st: &FetchStyle) -> String {
    match i {
        FetchItem::Envelope => "ENVELOPE".into(),
        FetchItem::Flags => "FLAGS".into(),
        FetchItem::InternalDate => "INTERNALDATE".into(),
        FetchItem::Rfc822 => "RFC822".into(),
        FetchItem::Rfc822Header => "RFC822.HEADER".into(),
        FetchItem::Rfc822Size => "RFC822.SIZE".into(),
        FetchItem::Rfc822Text => "RFC822.TEXT".into(),
        FetchItem::Body => "BODY".into(),
        FetchItem::BodyStructure => "BODYSTRUCTURE".into(),
        FetchItem::Uid => "UID".into(),
        FetchItem::Section {
            peek,
            section,
            partial,
        } => {
            let mut v = Vec::new();
            v.extend_from_slice(if *peek { b"BODY.PEEK[" } else { b"BODY[" });
            fetch::section_name(&mut v, section, st);
            v.push(b']');
            if let Some((s, l)) = partial {
                v.extend_from_slice(format!("<{s}.{l}>").as_bytes());
            }
            lossy(&v)
        }
    }
}

impl Session {
    fn store_reply<'p>(p: &'p crate::persona::ImapPersona, e: &StoreError) -> &'p ImapReply {
        let m = &p.mailboxes;
        match e {
            StoreError::NoSuchFolder | StoreError::NotSelectable => &p.errors.no_such_mailbox,
            StoreError::AlreadyExists => &m.already_exists,
            StoreError::HasChildren => &m.has_children,
            StoreError::InboxRefused => &m.inbox_refused,
            StoreError::InvalidName => &m.invalid_name,
            StoreError::LimitReached(_) => &m.limit_reached,
            StoreError::OverQuota => &p.append.over_quota,
            StoreError::NoSuchMessage | StoreError::Backend(_) => &p.errors.server_failure,
        }
    }

    /// Decodes a client mailbox name; `None` (with an anomaly) when it is not valid.
    fn decode_name(&mut self, raw: &[u8]) -> Option<String> {
        let name = match self.p.syntax.mailbox_encoding {
            crate::persona::MailboxEncoding::ModifiedUtf7 => crate::mutf7::decode(raw),
            crate::persona::MailboxEncoding::Utf8 => String::from_utf8(raw.to_vec()).ok(),
        };
        let delim = self.handler.mail_store().delimiter();
        match name {
            Some(n) if !n.chars().any(char::is_control) => Some(normalise_inbox(n, delim)),
            _ => {
                self.anomaly(
                    AnomalyKind::InvalidMailboxName,
                    "mailbox name is not valid in the advertised encoding",
                    Some(raw),
                );
                None
            }
        }
    }

    fn fetch_style(&self) -> FetchStyle {
        FetchStyle {
            case: self.p.fetch.bodystructure_case,
            field_case: self.p.fetch.header_fields_case,
            strings: self.string_style(),
        }
    }

    fn mime_limits(&self) -> MimeLimits {
        MimeLimits {
            depth: self.p.limits.mime_depth_max,
            parts: self.p.limits.mime_parts_max,
        }
    }

    fn selected_folder(&self) -> Option<(String, bool)> {
        match &self.state {
            State::Selected(s) => Some((s.folder.clone(), s.read_only)),
            _ => None,
        }
    }

    // -----------------------------------------------------------------------------------
    // LIST / LSUB
    // -----------------------------------------------------------------------------------

    pub(super) async fn cmd_list(
        &mut self,
        tag: &str,
        lsub: bool,
        reference: &[u8],
        pattern: &[u8],
    ) -> R {
        let p = Arc::clone(&self.p);
        let handler = Arc::clone(&self.handler);
        let store = handler.mail_store();
        let delim = store.delimiter();
        let mut dbuf = [0u8; 4];
        let delim_s = delim.encode_utf8(&mut dbuf).as_bytes().to_vec();
        let st = self.string_style();
        let command = if lsub { "LSUB" } else { "LIST" };
        let ok = if lsub { &p.list.lsub_ok } else { &p.list.ok };
        let decode = |b: &[u8]| match p.syntax.mailbox_encoding {
            crate::persona::MailboxEncoding::ModifiedUtf7 => {
                crate::mutf7::decode(b).unwrap_or_else(|| lossy(b))
            }
            crate::persona::MailboxEncoding::Utf8 => lossy(b),
        };
        let reference_s = decode(reference);
        let pattern_s = decode(pattern);
        if pattern.is_empty() && !lsub {
            let mut out = format!("* {command} (\\Noselect) ").into_bytes();
            wire::string(&mut out, &delim_s, st);
            out.extend_from_slice(b" \"\"\r\n");
            self.queue(&out).await?;
            self.event(MailboxEventKind::FolderList {
                command: command.into(),
                reference: reference_s,
                pattern: pattern_s,
                returned: 1,
            });
            return self.send(ok, tag, Values::default()).await;
        }
        let principal = self.principal();
        let folders = match store.folders(&principal).await {
            Ok(f) => f,
            Err(e) => {
                return self
                    .send(Self::store_reply(&p, &e), tag, Values::default())
                    .await;
            }
        };
        let full = normalise_inbox(format!("{reference_s}{pattern_s}"), delim);
        let mut returned = 0u32;
        if full.len() <= PATTERN_MAX {
            // Candidates: real folders (subscribed ones for LSUB) and their missing ancestors.
            struct Cand {
                name: String,
                attrs: Vec<String>,
                special: Option<String>,
                virtual_parent: bool,
            }
            let mut cands: Vec<Cand> = Vec::new();
            let base: Vec<_> = folders.iter().filter(|f| !lsub || f.subscribed).collect();
            let mut known: std::collections::HashSet<String> =
                base.iter().map(|f| f.name.clone()).collect();
            let wildcard_level = full.contains('%');
            for f in &base {
                if wildcard_level {
                    // Missing ancestors come just before their first descendant.
                    let parts: Vec<&str> = f.name.split(delim).collect();
                    let mut acc = String::new();
                    for (i, seg) in parts.iter().enumerate() {
                        if i + 1 == parts.len() {
                            break;
                        }
                        if i > 0 {
                            acc.push(delim);
                        }
                        acc.push_str(seg);
                        if known.insert(acc.clone()) {
                            cands.push(Cand {
                                name: acc.clone(),
                                attrs: vec!["\\Noselect".into()],
                                special: None,
                                virtual_parent: true,
                            });
                        }
                    }
                }
                cands.push(Cand {
                    name: f.name.clone(),
                    attrs: f.attributes.clone(),
                    special: f.special_use.clone(),
                    virtual_parent: false,
                });
            }
            let all_names: Vec<String> = folders
                .iter()
                .map(|f| f.name.clone())
                .chain(
                    cands
                        .iter()
                        .filter(|c| c.virtual_parent)
                        .map(|c| c.name.clone()),
                )
                .collect();
            let delim_b = u8::try_from(u32::from(delim)).unwrap_or(b'/');
            for c in &cands {
                if returned as usize >= p.limits.list_results_max {
                    break;
                }
                if !wildmatch(full.as_bytes(), c.name.as_bytes(), delim_b) {
                    continue;
                }
                let mut attrs: Vec<String> = Vec::new();
                let special = c
                    .special
                    .clone()
                    .filter(|_| p.list.special_use_attributes && !lsub);
                if p.list.special_use_first
                    && let Some(s) = &special
                {
                    attrs.push(s.clone());
                }
                attrs.extend(c.attrs.iter().cloned());
                if p.list.children_attributes && !lsub {
                    let prefix = format!("{}{delim}", c.name);
                    let has = all_names.iter().any(|n| n.starts_with(&prefix));
                    attrs.push(
                        if has {
                            "\\HasChildren"
                        } else {
                            "\\HasNoChildren"
                        }
                        .into(),
                    );
                }
                if !p.list.special_use_first
                    && let Some(s) = special
                {
                    attrs.push(s);
                }
                let mut out = format!("* {command} ({}) ", attrs.join(" ")).into_bytes();
                wire::string(&mut out, &delim_s, st);
                out.push(b' ');
                let wn = self.wire_name(&c.name);
                wire::mailbox(&mut out, &wn, p.syntax.mailbox_quoting, st);
                out.extend_from_slice(b"\r\n");
                self.queue(&out).await?;
                returned += 1;
            }
        }
        self.event(MailboxEventKind::FolderList {
            command: command.into(),
            reference: reference_s,
            pattern: pattern_s,
            returned,
        });
        self.send(ok, tag, Values::default()).await
    }

    // -----------------------------------------------------------------------------------
    // STATUS
    // -----------------------------------------------------------------------------------

    pub(super) async fn cmd_status(&mut self, tag: &str, raw: &[u8], items: &[String]) -> R {
        let p = Arc::clone(&self.p);
        let shown = lossy(raw);
        let Some(name) = self.decode_name(raw) else {
            return self.send_mb(&p.errors.no_such_mailbox, tag, &shown).await;
        };
        let handler = Arc::clone(&self.handler);
        let principal = self.principal();
        let s = match handler.mail_store().status(&principal, &name).await {
            Ok(s) => s,
            Err(e) => return self.send_mb(Self::store_reply(&p, &e), tag, &shown).await,
        };
        let st = self.string_style();
        let mut out = b"* STATUS ".to_vec();
        wire::mailbox(
            &mut out,
            &self.wire_name(&name),
            p.syntax.mailbox_quoting,
            st,
        );
        out.extend_from_slice(b" (");
        for (i, it) in items.iter().enumerate() {
            if i > 0 {
                out.push(b' ');
            }
            let v = match it.as_str() {
                "MESSAGES" => s.messages,
                "RECENT" => s.recent,
                "UIDNEXT" => s.uid_next,
                "UIDVALIDITY" => s.uid_validity,
                _ => s.unseen,
            };
            out.extend_from_slice(format!("{it} {v}").as_bytes());
        }
        out.extend_from_slice(b")\r\n");
        self.queue(&out).await?;
        self.event(MailboxEventKind::FolderStatus {
            folder: name,
            items: items.to_vec(),
        });
        self.send_mb(&p.status.ok, tag, &shown).await
    }

    // -----------------------------------------------------------------------------------
    // SELECT / EXAMINE
    // -----------------------------------------------------------------------------------

    fn flags_text(&self, keywords: &[String]) -> (String, String) {
        let f = &self.p.flags;
        let mut flags = f.mailbox.clone();
        for k in keywords {
            if !flags.iter().any(|x| x.eq_ignore_ascii_case(k)) {
                flags.push(k.clone());
            }
        }
        let mut perm: Vec<String> = Vec::new();
        let star = f.permanent.iter().position(|x| x == "\\*");
        for (i, x) in f.permanent.iter().enumerate() {
            if Some(i) == star {
                for k in keywords {
                    if !f.permanent.iter().any(|y| y.eq_ignore_ascii_case(k)) {
                        perm.push(k.clone());
                    }
                }
            }
            perm.push(x.clone());
        }
        (wire::flags(&flags), wire::flags(&perm))
    }

    pub(super) async fn cmd_select(&mut self, tag: &str, raw: &[u8], read_only: bool) -> R {
        let p = Arc::clone(&self.p);
        if matches!(self.state, State::Selected(_)) {
            self.state = State::Auth;
        }
        let shown = lossy(raw);
        let Some(name) = self.decode_name(raw) else {
            return self.send_mb(&p.errors.no_such_mailbox, tag, &shown).await;
        };
        let handler = Arc::clone(&self.handler);
        let principal = self.principal();
        let snap = match handler
            .mail_store()
            .open(&principal, &name, !read_only)
            .await
        {
            Ok(s) => s,
            Err(e) => return self.send_mb(Self::store_reply(&p, &e), tag, &shown).await,
        };
        let mut msgs = snap.messages;
        msgs.sort_by_key(|m| m.uid);
        let mut recent = snap.recent;
        recent.sort_unstable();
        let exists = msgs.len() as u64;
        let first_unseen = msgs
            .iter()
            .position(|m| !m.has_flag("\\Seen"))
            .map(|i| i as u64 + 1);
        let (flags, perm) = self.flags_text(&snap.status.keywords);
        let wire_name = lossy(&self.wire_name(&name));
        let mut out = Vec::new();
        {
            let v = Values {
                exists: Some(exists),
                recent: Some(recent.len() as u64),
                first_unseen,
                uid_validity: Some(snap.status.uid_validity),
                uid_next: Some(snap.status.uid_next),
                flags: Some(&flags),
                permanent_flags: Some(&perm),
                mailbox: Some(&wire_name),
                tag: Some(tag),
                ..Values::default()
            };
            let ctx = self.ctx(v);
            for line in &p.select.untagged {
                let send = match line.when {
                    SelectCondition::Always => true,
                    SelectCondition::HasUnseen => first_unseen.is_some(),
                    SelectCondition::ReadWrite => !read_only,
                    SelectCondition::ReadOnly => read_only,
                };
                if send {
                    out.extend_from_slice(b"* ");
                    out.extend_from_slice(line.line.render(&ctx).as_bytes());
                    out.extend_from_slice(b"\r\n");
                }
            }
        }
        self.queue(&out).await?;
        let uid_validity = snap.status.uid_validity;
        let count = u32::try_from(msgs.len()).unwrap_or(u32::MAX);
        self.state = State::Selected(Selected {
            folder: name.clone(),
            read_only,
            msgs,
            recent,
        });
        self.event(MailboxEventKind::FolderSelected {
            folder: name,
            read_only,
            exists: count,
            uid_validity,
        });
        let r = if read_only {
            &p.select.ok_read_only
        } else {
            &p.select.ok_read_write
        };
        self.send(
            r,
            tag,
            Values {
                mailbox: Some(&wire_name),
                exists: Some(exists),
                uid_validity: Some(uid_validity),
                ..Values::default()
            },
        )
        .await
    }

    // -----------------------------------------------------------------------------------
    // CREATE / DELETE / RENAME / SUBSCRIBE / UNSUBSCRIBE
    // -----------------------------------------------------------------------------------

    pub(super) async fn cmd_folder(
        &mut self,
        tag: &str,
        op: FolderOp,
        raw: &[u8],
        raw2: Option<&[u8]>,
    ) -> R {
        let p = Arc::clone(&self.p);
        let shown = lossy(raw);
        let handler = Arc::clone(&self.handler);
        let store = handler.mail_store();
        let delim = store.delimiter();
        let Some(mut name) = self.decode_name(raw) else {
            return self.send_mb(&p.mailboxes.invalid_name, tag, &shown).await;
        };
        if op == FolderOp::Create {
            while name.len() > 1 && name.ends_with(delim) {
                name.pop();
            }
        }
        let new_name = match raw2 {
            None => None,
            Some(r) => match self.decode_name(r) {
                Some(n) => Some(n),
                None => {
                    return self
                        .send_mb(&p.mailboxes.invalid_name, tag, &lossy(r))
                        .await;
                }
            },
        };
        let principal = self.principal();
        let now = self.env.now();
        let res = match (op, &new_name) {
            (FolderOp::Create, _) => store.create(&principal, &name, now).await,
            (FolderOp::Delete, _) => store.delete(&principal, &name).await,
            (FolderOp::Rename, Some(to)) => store.rename(&principal, &name, to, now).await,
            (FolderOp::Rename, None) => Err(StoreError::InvalidName),
            (FolderOp::Subscribe, _) => store.subscribe(&principal, &name, true).await,
            (FolderOp::Unsubscribe, _) => store.subscribe(&principal, &name, false).await,
        };
        match res {
            Ok(()) => {
                if op == FolderOp::Delete
                    && self
                        .selected_folder()
                        .is_some_and(|(f, _)| crate::store::same_folder(&f, &name))
                {
                    self.state = State::Auth;
                }
                self.event(MailboxEventKind::FolderChanged { op, name, new_name });
                let m = &p.mailboxes;
                let r = match op {
                    FolderOp::Create => &m.create_ok,
                    FolderOp::Delete => &m.delete_ok,
                    FolderOp::Rename => &m.rename_ok,
                    FolderOp::Subscribe => &m.subscribe_ok,
                    FolderOp::Unsubscribe => &m.unsubscribe_ok,
                };
                self.send_mb(r, tag, &shown).await
            }
            Err(e) => self.send_mb(Self::store_reply(&p, &e), tag, &shown).await,
        }
    }

    // -----------------------------------------------------------------------------------
    // Resynchronisation and expunge announcements
    // -----------------------------------------------------------------------------------

    /// Removes `uids` from the view and queues `* n EXPUNGE` for each, in ascending order
    /// with numbers adjusted for the earlier removals (RFC 3501 §7.4.1).
    async fn announce_expunged(&mut self, uids: &[u32]) -> R {
        let mut out = Vec::new();
        if let State::Selected(sel) = &mut self.state {
            let mut seqs: Vec<usize> = uids.iter().filter_map(|&u| sel.seq_of(u)).collect();
            seqs.sort_unstable();
            seqs.dedup();
            for (k, s) in seqs.iter().enumerate() {
                out.extend_from_slice(format!("* {} EXPUNGE\r\n", s.saturating_sub(k)).as_bytes());
            }
            let mut gone: Vec<u32> = uids.to_vec();
            gone.sort_unstable();
            sel.msgs.retain(|m| gone.binary_search(&m.uid).is_err());
            sel.recent.retain(|u| gone.binary_search(u).is_err());
        }
        self.queue(&out).await
    }

    /// Announces changes made to the selected mailbox by other sessions.
    pub(super) async fn resync(&mut self) -> R {
        let Some((folder, _)) = self.selected_folder() else {
            return Ok(());
        };
        let handler = Arc::clone(&self.handler);
        let principal = self.principal();
        let Ok(mut metas) = handler.mail_store().messages(&principal, &folder).await else {
            return Ok(());
        };
        metas.sort_by_key(|m| m.uid);
        let gone: Vec<u32> = match &self.state {
            State::Selected(sel) => sel
                .msgs
                .iter()
                .map(|m| m.uid)
                .filter(|u| metas.binary_search_by_key(u, |m| m.uid).is_err())
                .collect(),
            _ => return Ok(()),
        };
        if !gone.is_empty() {
            self.announce_expunged(&gone).await?;
        }
        let mut out = Vec::new();
        if let State::Selected(sel) = &mut self.state {
            let max = sel.max_uid();
            for m in &metas {
                if let Some(seq) = sel.seq_of(m.uid) {
                    let changed = sel
                        .msgs
                        .get(seq - 1)
                        .is_some_and(|old| old.flags != m.flags);
                    if changed {
                        if let Some(old) = sel.msgs.get_mut(seq - 1) {
                            old.flags = m.flags.clone();
                        }
                        let f = sel.flags_with_recent(m);
                        out.extend_from_slice(
                            format!("* {seq} FETCH (FLAGS ({f}))\r\n").as_bytes(),
                        );
                    }
                }
            }
            let new: Vec<MessageMeta> = metas.into_iter().filter(|m| m.uid > max).collect();
            if !new.is_empty() {
                sel.msgs.extend(new);
                out.extend_from_slice(format!("* {} EXISTS\r\n", sel.msgs.len()).as_bytes());
            }
        }
        self.queue(&out).await
    }

    // -----------------------------------------------------------------------------------
    // CLOSE / UNSELECT / EXPUNGE
    // -----------------------------------------------------------------------------------

    pub(super) async fn cmd_close(&mut self, tag: &str, expunge: bool) -> R {
        let p = Arc::clone(&self.p);
        if let Some((folder, read_only)) = self.selected_folder()
            && expunge
            && !read_only
        {
            let handler = Arc::clone(&self.handler);
            let principal = self.principal();
            if let Ok(gone) = handler
                .mail_store()
                .expunge(&principal, &folder, None)
                .await
                && !gone.is_empty()
            {
                self.event(MailboxEventKind::Expunged {
                    folder,
                    uids: uid_ranges(&gone, EVENT_RANGES),
                });
            }
        }
        self.state = State::Auth;
        let r = if expunge {
            &p.replies.close_ok
        } else {
            &p.replies.unselect_ok
        };
        self.send(r, tag, Values::default()).await
    }

    pub(super) async fn cmd_expunge(&mut self, tag: &str, set: Option<SeqSet>) -> R {
        let p = Arc::clone(&self.p);
        let Some((folder, read_only)) = self.selected_folder() else {
            return self
                .send(&p.errors.needs_selected, tag, Values::default())
                .await;
        };
        if read_only {
            return self.send(&p.errors.read_only, tag, Values::default()).await;
        }
        let only: Option<Vec<u32>> = match (&set, &self.state) {
            (Some(s), State::Selected(sel)) => Some(sel.resolve(s, true).unwrap_or_default()),
            _ => None,
        };
        let handler = Arc::clone(&self.handler);
        let principal = self.principal();
        let gone = match handler
            .mail_store()
            .expunge(&principal, &folder, only.as_deref())
            .await
        {
            Ok(g) => g,
            Err(e) => {
                return self
                    .send(Self::store_reply(&p, &e), tag, Values::default())
                    .await;
            }
        };
        self.announce_expunged(&gone).await?;
        if !gone.is_empty() {
            self.event(MailboxEventKind::Expunged {
                folder,
                uids: uid_ranges(&gone, EVENT_RANGES),
            });
        }
        self.send(&p.replies.expunge_ok, tag, Values::default())
            .await
    }

    // -----------------------------------------------------------------------------------
    // SEARCH
    // -----------------------------------------------------------------------------------

    pub(super) async fn cmd_search(
        &mut self,
        tag: &str,
        uid: bool,
        charset: Option<String>,
        key: SearchKey,
        raw: Vec<u8>,
    ) -> R {
        let p = Arc::clone(&self.p);
        if let Some(cs) = &charset
            && !p.search.charsets.iter().any(|c| c.eq_ignore_ascii_case(cs))
        {
            return self
                .send(
                    &p.search.bad_charset,
                    tag,
                    Values {
                        arg: Some(cs),
                        ..Values::default()
                    },
                )
                .await;
        }
        let criteria: String = key.to_string().chars().take(1024).collect();
        let (folder, resolved) = match &self.state {
            State::Selected(sel) => {
                let recent = to_ranges(&sel.recent);
                let resolved = key.map_relative(&|k| match k {
                    SearchKey::Seq(set) => Some(SearchKey::Uids(sel.seq_to_uid_ranges(set))),
                    SearchKey::UidSet(set) => Some(SearchKey::Uids(set.resolve(sel.max_uid()))),
                    SearchKey::Recent => Some(SearchKey::Uids(recent.clone())),
                    SearchKey::New => Some(SearchKey::And(vec![
                        SearchKey::Uids(recent.clone()),
                        SearchKey::Unseen,
                    ])),
                    SearchKey::Old => {
                        Some(SearchKey::Not(Box::new(SearchKey::Uids(recent.clone()))))
                    }
                    _ => None,
                });
                (sel.folder.clone(), resolved)
            }
            _ => {
                return self
                    .send(&p.errors.needs_selected, tag, Values::default())
                    .await;
            }
        };
        let limits = SearchLimits {
            scan_bytes: p.limits.search_scan_bytes_max,
            mime_depth: p.limits.mime_depth_max,
            mime_parts: p.limits.mime_parts_max,
        };
        let handler = Arc::clone(&self.handler);
        let principal = self.principal();
        let outcome = match handler
            .mail_store()
            .search(&principal, &folder, &resolved, limits)
            .await
        {
            Ok(o) => o,
            Err(e) => {
                return self
                    .send(Self::store_reply(&p, &e), tag, Values::default())
                    .await;
            }
        };
        let mut nums: Vec<u32> = match &self.state {
            State::Selected(sel) => outcome
                .uids
                .iter()
                .filter_map(|&u| {
                    let s = sel.seq_of(u)?;
                    if uid { Some(u) } else { u32::try_from(s).ok() }
                })
                .collect(),
            _ => Vec::new(),
        };
        nums.sort_unstable();
        nums.dedup();
        let mut line = String::from("* SEARCH");
        for n in &nums {
            line.push(' ');
            line.push_str(&n.to_string());
        }
        if nums.is_empty() && p.search.empty_trailing_space {
            line.push(' ');
        }
        line.push_str("\r\n");
        self.queue(line.as_bytes()).await?;
        self.event(MailboxEventKind::Search {
            folder,
            criteria,
            raw: super::capped(&raw),
            matches: u32::try_from(nums.len()).unwrap_or(u32::MAX),
            budget_exhausted: outcome.budget_exhausted,
        });
        self.send(&p.search.ok, tag, Values::default()).await
    }

    // -----------------------------------------------------------------------------------
    // FETCH
    // -----------------------------------------------------------------------------------

    pub(super) async fn cmd_fetch(
        &mut self,
        tag: &str,
        uid: bool,
        set: &SeqSet,
        mut items: Vec<FetchItem>,
    ) -> R {
        let p = Arc::clone(&self.p);
        let (folder, read_only, uids) = match &self.state {
            State::Selected(sel) => match sel.resolve(set, uid) {
                Ok(u) => (sel.folder.clone(), sel.read_only, u),
                Err(()) => {
                    return self
                        .send(&p.errors.invalid_sequence, tag, Values::default())
                        .await;
                }
            },
            _ => {
                return self
                    .send(&p.errors.needs_selected, tag, Values::default())
                    .await;
            }
        };
        if uid && !items.contains(&FetchItem::Uid) {
            match p.fetch.uid_placement {
                UidPlacement::First => items.insert(0, FetchItem::Uid),
                UidPlacement::Last => items.push(FetchItem::Uid),
            }
        }
        let needs_raw = items.iter().any(|i| {
            !matches!(
                i,
                FetchItem::Uid | FetchItem::Flags | FetchItem::InternalDate | FetchItem::Rfc822Size
            )
        });
        let needs_mime = items.iter().any(|i| match i {
            FetchItem::Envelope
            | FetchItem::Body
            | FetchItem::BodyStructure
            | FetchItem::Rfc822Header
            | FetchItem::Rfc822Text => true,
            FetchItem::Section { section, .. } => {
                !section.part.is_empty() || section.text.is_some()
            }
            _ => false,
        });
        let sets_seen = !read_only
            && items.iter().any(|i| {
                matches!(
                    i,
                    FetchItem::Rfc822
                        | FetchItem::Rfc822Text
                        | FetchItem::Section { peek: false, .. }
                )
            });
        let handler = Arc::clone(&self.handler);
        let store = handler.mail_store();
        let principal = self.principal();
        let mut implicit: Vec<u32> = Vec::new();
        if sets_seen {
            let unseen: Vec<u32> = match &self.state {
                State::Selected(sel) => uids
                    .iter()
                    .copied()
                    .filter(|u| {
                        sel.seq_of(*u)
                            .and_then(|s| sel.msgs.get(s - 1))
                            .is_some_and(|m| !m.has_flag("\\Seen"))
                    })
                    .collect(),
                _ => Vec::new(),
            };
            if !unseen.is_empty()
                && let Ok(updated) = store
                    .set_flags(
                        &principal,
                        &folder,
                        &unseen,
                        FlagOp::Add,
                        &["\\Seen".to_owned()],
                        true,
                    )
                    .await
            {
                if let State::Selected(sel) = &mut self.state {
                    for (u, f) in &updated {
                        if let Some(s) = sel.seq_of(*u)
                            && let Some(m) = sel.msgs.get_mut(s - 1)
                        {
                            m.flags = f.clone();
                        }
                    }
                }
                implicit = unseen;
                implicit.sort_unstable();
            }
        }
        let style = self.fetch_style();
        let lim = self.mime_limits();
        let st = style.strings;
        let flags_requested = items.contains(&FetchItem::Flags);
        let mut content_bytes = 0u64;
        let mut full = 0u32;
        let mut count = 0u32;
        let mut read_uids: Vec<u32> = Vec::with_capacity(uids.len());
        for &u in &uids {
            let (seq, meta, flags) = match &self.state {
                State::Selected(sel) => {
                    match sel.seq_of(u).and_then(|s| Some((s, sel.msgs.get(s - 1)?))) {
                        Some((s, m)) => (s, m.clone(), sel.flags_with_recent(m)),
                        None => continue,
                    }
                }
                _ => break,
            };
            let raw: Bytes = if needs_raw {
                store
                    .read(&principal, &folder, u, 0..meta.size)
                    .await
                    .unwrap_or_default()
            } else {
                Bytes::new()
            };
            let top = needs_mime.then(|| mime::parse(&raw, lim));
            let mut out = format!("* {seq} FETCH (").into_bytes();
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(b' ');
                }
                match item {
                    FetchItem::Uid => out.extend_from_slice(format!("UID {u}").as_bytes()),
                    FetchItem::Flags => {
                        out.extend_from_slice(format!("FLAGS ({flags})").as_bytes())
                    }
                    FetchItem::InternalDate => out.extend_from_slice(
                        format!(
                            "INTERNALDATE \"{}\"",
                            wire::date_time(meta.internal_date, p.fetch.internaldate_day)
                        )
                        .as_bytes(),
                    ),
                    FetchItem::Rfc822Size => {
                        out.extend_from_slice(format!("RFC822.SIZE {}", meta.size).as_bytes());
                    }
                    FetchItem::Envelope => {
                        out.extend_from_slice(b"ENVELOPE ");
                        if let Some(t) = &top {
                            fetch::envelope(&mut out, &raw, t, st);
                        }
                    }
                    FetchItem::Body | FetchItem::BodyStructure => {
                        let ext = matches!(item, FetchItem::BodyStructure);
                        out.extend_from_slice(if ext { b"BODYSTRUCTURE " } else { b"BODY " });
                        if let Some(t) = &top {
                            fetch::body_structure(&mut out, &raw, t, ext, &style);
                        }
                    }
                    FetchItem::Rfc822 => {
                        out.extend_from_slice(b"RFC822 ");
                        wire::literal(&mut out, &raw);
                        content_bytes = content_bytes.saturating_add(raw.len() as u64);
                        full = full.saturating_add(1);
                    }
                    FetchItem::Rfc822Header | FetchItem::Rfc822Text => {
                        let header = matches!(item, FetchItem::Rfc822Header);
                        out.extend_from_slice(if header {
                            b"RFC822.HEADER "
                        } else {
                            b"RFC822.TEXT "
                        });
                        let range = top
                            .as_ref()
                            .map(|t| {
                                if header {
                                    t.header.clone()
                                } else {
                                    t.body.clone()
                                }
                            })
                            .unwrap_or(0..0);
                        let d = raw.get(range).unwrap_or(&[]);
                        wire::literal(&mut out, d);
                        content_bytes = content_bytes.saturating_add(d.len() as u64);
                    }
                    FetchItem::Section {
                        section, partial, ..
                    } => {
                        out.extend_from_slice(b"BODY[");
                        fetch::section_name(&mut out, section, &style);
                        out.push(b']');
                        let data = match &top {
                            Some(t) => fetch::section_bytes(&raw, t, section),
                            None => Some(std::borrow::Cow::Borrowed(&raw[..])),
                        };
                        match data {
                            None => out.extend_from_slice(b" NIL"),
                            Some(d) => {
                                let slice: &[u8] = match partial {
                                    Some((start, len)) => {
                                        out.extend_from_slice(format!("<{start}>").as_bytes());
                                        let s = (*start as usize).min(d.len());
                                        let e = s.saturating_add(*len as usize).min(d.len());
                                        d.get(s..e).unwrap_or(&[])
                                    }
                                    None => &d,
                                };
                                out.push(b' ');
                                wire::literal(&mut out, slice);
                                content_bytes = content_bytes.saturating_add(slice.len() as u64);
                                if section.part.is_empty()
                                    && section.text.is_none()
                                    && partial.is_none()
                                {
                                    full = full.saturating_add(1);
                                }
                            }
                        }
                    }
                }
            }
            if !flags_requested
                && p.fetch.report_implicit_seen
                && implicit.binary_search(&u).is_ok()
            {
                out.extend_from_slice(format!(" FLAGS ({flags})").as_bytes());
            }
            out.extend_from_slice(b")\r\n");
            self.queue(&out).await?;
            count = count.saturating_add(1);
            read_uids.push(u);
        }
        let names: Vec<String> = items
            .iter()
            .take(64)
            .map(|i| item_name(i, &style))
            .collect();
        self.event(MailboxEventKind::MessagesRead {
            folder,
            uids: uid_ranges(&read_uids, EVENT_RANGES),
            messages: count,
            items: names,
            content_bytes,
            full_messages: full,
        });
        self.stats.messages_read = self.stats.messages_read.saturating_add(count);
        self.stats.content_bytes = self.stats.content_bytes.saturating_add(content_bytes);
        self.send(&p.fetch.ok, tag, Values::default()).await
    }

    // -----------------------------------------------------------------------------------
    // STORE
    // -----------------------------------------------------------------------------------

    pub(super) async fn cmd_store(
        &mut self,
        tag: &str,
        uid: bool,
        set: &SeqSet,
        op: FlagOp,
        silent: bool,
        flags: Vec<String>,
    ) -> R {
        let p = Arc::clone(&self.p);
        let (folder, uids) = match &self.state {
            State::Selected(sel) if sel.read_only => {
                return self.send(&p.errors.read_only, tag, Values::default()).await;
            }
            State::Selected(sel) => match sel.resolve(set, uid) {
                Ok(u) => (sel.folder.clone(), u),
                Err(()) => {
                    return self
                        .send(&p.errors.invalid_sequence, tag, Values::default())
                        .await;
                }
            },
            _ => {
                return self
                    .send(&p.errors.needs_selected, tag, Values::default())
                    .await;
            }
        };
        let flags: Vec<String> = flags
            .iter()
            .filter(|f| !f.eq_ignore_ascii_case("\\Recent"))
            .map(|f| canonical_flag(f))
            .collect();
        let allow_new = p.flags.permanent.iter().any(|f| f == "\\*");
        let handler = Arc::clone(&self.handler);
        let principal = self.principal();
        let updated = match handler
            .mail_store()
            .set_flags(&principal, &folder, &uids, op, &flags, allow_new)
            .await
        {
            Ok(u) => u,
            Err(e) => {
                return self
                    .send(Self::store_reply(&p, &e), tag, Values::default())
                    .await;
            }
        };
        let mut out = Vec::new();
        if let State::Selected(sel) = &mut self.state {
            for (u, f) in &updated {
                let Some(seq) = sel.seq_of(*u) else { continue };
                if let Some(m) = sel.msgs.get_mut(seq - 1) {
                    m.flags = f.clone();
                }
                if silent {
                    continue;
                }
                let fl = sel
                    .msgs
                    .get(seq - 1)
                    .map(|m| sel.flags_with_recent(m))
                    .unwrap_or_default();
                let body = match (uid, p.fetch.uid_placement) {
                    (false, _) => format!("FLAGS ({fl})"),
                    (true, UidPlacement::First) => format!("UID {u} FLAGS ({fl})"),
                    (true, UidPlacement::Last) => format!("FLAGS ({fl}) UID {u}"),
                };
                out.extend_from_slice(format!("* {seq} FETCH ({body})\r\n").as_bytes());
            }
        }
        self.queue(&out).await?;
        let changed: Vec<u32> = updated.iter().map(|(u, _)| *u).collect();
        self.event(MailboxEventKind::FlagsChanged {
            folder,
            uids: uid_ranges(&changed, EVENT_RANGES),
            op,
            flags,
        });
        self.send(&p.store.ok, tag, Values::default()).await
    }

    // -----------------------------------------------------------------------------------
    // COPY / MOVE
    // -----------------------------------------------------------------------------------

    pub(super) async fn cmd_copy(
        &mut self,
        tag: &str,
        uid: bool,
        set: &SeqSet,
        dest: &[u8],
        is_move: bool,
    ) -> R {
        let p = Arc::clone(&self.p);
        let (folder, uids) = match &self.state {
            State::Selected(sel) if is_move && sel.read_only => {
                return self.send(&p.errors.read_only, tag, Values::default()).await;
            }
            State::Selected(sel) => match sel.resolve(set, uid) {
                Ok(u) => (sel.folder.clone(), u),
                Err(()) => {
                    return self
                        .send(&p.errors.invalid_sequence, tag, Values::default())
                        .await;
                }
            },
            _ => {
                return self
                    .send(&p.errors.needs_selected, tag, Values::default())
                    .await;
            }
        };
        let shown = lossy(dest);
        let Some(to) = self.decode_name(dest) else {
            return self.send_mb(&p.copy.trycreate, tag, &shown).await;
        };
        let ok = if is_move {
            &p.copy.move_ok
        } else {
            &p.copy.copy_ok
        };
        if uids.is_empty() {
            return self.send_mb(ok, tag, &shown).await;
        }
        let handler = Arc::clone(&self.handler);
        let store = handler.mail_store();
        let principal = self.principal();
        let res = if is_move {
            store.move_messages(&principal, &folder, &uids, &to).await
        } else {
            store.copy(&principal, &folder, &uids, &to).await
        };
        let r = match res {
            Ok(r) => r,
            Err(StoreError::NoSuchFolder | StoreError::NotSelectable) => {
                return self.send_mb(&p.copy.trycreate, tag, &shown).await;
            }
            Err(e) => return self.send_mb(Self::store_reply(&p, &e), tag, &shown).await,
        };
        let (src, dst) = uid_set_pair(&r.mapping);
        let uidplus = self.has_cap("UIDPLUS");
        let v = Values {
            mailbox: Some(&shown),
            uid_validity: Some(r.uid_validity),
            source_uids: Some(&src),
            dest_uids: Some(&dst),
            ..Values::default()
        };
        let moved: Vec<u32> = r.mapping.iter().map(|(s, _)| *s).collect();
        self.event(MailboxEventKind::Copied {
            from: folder,
            to,
            uids: uid_ranges(&moved, EVENT_RANGES),
            moved: is_move,
        });
        if is_move {
            if uidplus && let Some(cu) = &p.copy.move_copyuid {
                self.send_inner(cu, "*", v.clone()).await?;
            }
            self.announce_expunged(&moved).await?;
            self.send(&p.copy.move_ok, tag, v).await
        } else if uidplus {
            self.send(&p.copy.copy_ok_uidplus, tag, v).await
        } else {
            self.send(&p.copy.copy_ok, tag, v).await
        }
    }

    // -----------------------------------------------------------------------------------
    // APPEND
    // -----------------------------------------------------------------------------------

    pub(super) async fn execute_append(
        &mut self,
        start: AppendStart,
        prefix: Vec<u8>,
        literals: u32,
    ) -> R {
        self.stats.commands = self.stats.commands.saturating_add(1);
        let tag = lossy(&start.tag);
        let raw_verb = parser::raw_verb_of(&prefix).unwrap_or_default();
        self.cur = super::CurCmd {
            tag: Some(tag.clone()),
            verb: "APPEND".into(),
            ..super::CurCmd::default()
        };
        self.record_profile(
            Some(&tag),
            "APPEND",
            raw_verb.bytes().any(|b| b.is_ascii_lowercase()),
        );
        let res = self.append_inner(&start, &tag).await;
        self.emit_command(&prefix, literals.saturating_add(1));
        res
    }

    async fn append_inner(&mut self, s: &AppendStart, tag: &str) -> R {
        let p = Arc::clone(&self.p);
        let shown = lossy(&s.mailbox);
        if !self.verb_enabled("APPEND") {
            self.reject_literal(s.size, s.nonsync).await?;
            return self
                .send(&p.errors.unknown_command, tag, Values::default())
                .await;
        }
        if let Some(r) = self.state_error("APPEND") {
            let r = r.clone();
            self.reject_literal(s.size, s.nonsync).await?;
            return self.send(&r, tag, Values::default()).await;
        }
        if s.nonsync {
            self.profile.nonsync_literals = true;
            let allowed = self.has_cap("LITERAL+")
                || (self.has_cap("LITERAL-") && s.size <= super::LITERAL_MINUS_MAX);
            if !allowed {
                self.anomaly(
                    AnomalyKind::UnadvertisedNonSyncLiteral,
                    format!(
                        "APPEND with a non-synchronising literal of {} bytes",
                        s.size
                    ),
                    None,
                );
                match &p.literals.nonsync_unadvertised {
                    ViolationAction::Tolerate => {}
                    ViolationAction::DiscardInput => {
                        return self.reject_literal(s.size, true).await;
                    }
                    ViolationAction::Reject { reply } => {
                        self.reject_literal(s.size, true).await?;
                        return self.send(reply, tag, Values::default()).await;
                    }
                }
            }
        }
        if s.size > p.limits.append_max {
            self.anomaly(
                AnomalyKind::OversizedLiteral,
                format!("APPEND of {} bytes", s.size),
                None,
            );
            self.reject_literal(s.size, s.nonsync).await?;
            return self
                .send(
                    &p.append.too_big,
                    tag,
                    Values {
                        limit: Some(p.limits.append_max),
                        ..Values::default()
                    },
                )
                .await;
        }
        let Some(folder) = self.decode_name(&s.mailbox) else {
            self.reject_literal(s.size, s.nonsync).await?;
            return self.send_mb(&p.append.trycreate, tag, &shown).await;
        };
        let handler = Arc::clone(&self.handler);
        let store = handler.mail_store();
        let principal = self.principal();
        let budget = store.append_budget(&principal).await;
        if p.append.early_checks {
            if let Err(e) = store.status(&principal, &folder).await {
                self.reject_literal(s.size, s.nonsync).await?;
                let r = match e {
                    StoreError::NoSuchFolder | StoreError::NotSelectable => &p.append.trycreate,
                    other => Self::store_reply(&p, &other),
                };
                return self.send_mb(r, tag, &shown).await;
            }
            if budget < s.size {
                self.reject_literal(s.size, s.nonsync).await?;
                return self.send_mb(&p.append.over_quota, tag, &shown).await;
            }
        }
        if !s.nonsync {
            let text = p.literals.continuation.render(&self.ctx(Values {
                tag: Some(tag),
                ..Values::default()
            }));
            self.continuation(text).await?;
        }
        let info = AppendInfo {
            principal: principal.clone(),
            folder: folder.clone(),
            flags: s.flags.clone(),
            internal_date: s.date.as_ref().map(|(_, t)| t.clone()),
            declared_size: s.size,
        };
        let mut writer = match handler.append_sink().open(&self.conn, &info).await {
            Ok(w) => Some(w),
            Err(e) => {
                tracing::warn!(error = %e, "append sink refused a message");
                None
            }
        };
        let keep = s.size <= budget;
        let mut kept: Vec<u8> = if keep {
            Vec::with_capacity(usize::try_from(s.size.min(1 << 20)).unwrap_or(0))
        } else {
            Vec::new()
        };
        let mut hasher = Sha256::new();
        let mut received = 0u64;
        let mut sink_ok = true;
        let mut failure: Option<End> = None;
        while received < s.size {
            let (t, dl) = self.read_timeout(p.timeouts.literal_secs);
            let want = usize::try_from((s.size - received).min(64 * 1024)).unwrap_or(64 * 1024);
            match self.stream.read_chunk(want, t).await {
                Ok(chunk) => {
                    received = received.saturating_add(chunk.len() as u64);
                    hasher.update(&chunk);
                    if keep {
                        kept.extend_from_slice(&chunk);
                    }
                    if sink_ok
                        && let Some(w) = writer.as_mut()
                        && let Err(e) = w.write(&chunk).await
                    {
                        tracing::warn!(error = %e, "append sink write failed");
                        sink_ok = false;
                    }
                }
                Err(e) => {
                    self.anomaly(
                        AnomalyKind::LiteralInterrupted,
                        format!("APPEND stopped after {received} of {} bytes", s.size),
                        None,
                    );
                    failure = Some(self.read_err(e, "append", dl).await);
                    break;
                }
            }
        }
        let sha256 = hex::encode(hasher.finalize());
        let complete = received == s.size;
        if let Some(w) = writer {
            w.finish(AppendOutcome {
                received,
                sha256: sha256.clone(),
                complete,
            })
            .await;
        }
        let appended = |stored: bool, accepted: bool| MailboxEventKind::Appended {
            folder: folder.clone(),
            size: s.size,
            received,
            sha256: sha256.clone(),
            flags: s.flags.clone(),
            internal_date: s.date.as_ref().map(|(_, t)| t.clone()),
            stored,
            accepted,
        };
        if let Some(end) = failure {
            self.event(appended(false, false));
            return Err(end);
        }
        let secs = self.command_secs();
        let rest = self
            .read_line_timed(p.limits.line_max, secs, "append")
            .await?;
        if rest.too_long || !rest.content.is_empty() {
            self.anomaly(
                AnomalyKind::SyntaxError,
                "data after the APPEND message literal (MULTIAPPEND is not offered)",
                Some(&rest.content),
            );
            self.event(appended(false, false));
            if let Some((n, nonsync)) = parser::literal_marker(&rest.content) {
                self.reject_literal(n, nonsync).await?;
            }
            return self
                .send(&p.errors.syntax_error, tag, Values::default())
                .await;
        }
        let offset = p.date_format.as_ref().map_or(0, |d| d.utc_offset_minutes);
        let date = s.date.as_ref().map_or_else(
            || MailDate::from_system(self.env.now(), offset),
            |(d, _)| *d,
        );
        let flags: Vec<String> = s
            .flags
            .iter()
            .filter(|f| !f.eq_ignore_ascii_case("\\Recent"))
            .map(|f| canonical_flag(f))
            .collect();
        let res = if keep {
            store
                .append(&principal, &folder, &flags, date, Bytes::from(kept))
                .await
        } else {
            Err(StoreError::OverQuota)
        };
        match res {
            Ok(r) => {
                self.stats.appended = self.stats.appended.saturating_add(1);
                self.event(appended(true, true));
                if self
                    .selected_folder()
                    .is_some_and(|(f, _)| crate::store::same_folder(&f, &folder))
                {
                    self.resync().await?;
                }
                let v = Values {
                    mailbox: Some(&shown),
                    uid_validity: Some(r.uid_validity),
                    uid: Some(r.uid),
                    ..Values::default()
                };
                if self.has_cap("UIDPLUS") {
                    self.send(&p.append.ok_uidplus, tag, v).await
                } else {
                    self.send(&p.append.ok, tag, v).await
                }
            }
            Err(e) => {
                self.event(appended(false, false));
                let r = match e {
                    StoreError::NoSuchFolder | StoreError::NotSelectable => &p.append.trycreate,
                    StoreError::OverQuota | StoreError::LimitReached(_) => &p.append.over_quota,
                    other => Self::store_reply(&p, &other),
                };
                self.send_mb(r, tag, &shown).await
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wildcards() {
        assert!(wildmatch(b"*", b"Archive/2025", b'/'));
        assert!(wildmatch(b"%", b"Archive", b'/'));
        assert!(!wildmatch(b"%", b"Archive/2025", b'/'));
        assert!(wildmatch(b"Archive/%", b"Archive/2025", b'/'));
        assert!(wildmatch(b"A*5", b"Archive/2025", b'/'));
        assert!(!wildmatch(b"A%5", b"Archive/2025", b'/'));
        assert!(wildmatch(b"INBOX", b"INBOX", b'/'));
        assert!(!wildmatch(b"", b"INBOX", b'/'));
        assert!(wildmatch(b"%/%", b"a/b", b'/'));
        let long = vec![b'*'; 1000];
        assert!(wildmatch(&long, b"x", b'/'));
    }

    #[test]
    fn inbox_normalisation() {
        assert_eq!(normalise_inbox("inbox".into(), '/'), "INBOX");
        assert_eq!(normalise_inbox("Inbox/Sub".into(), '/'), "INBOX/Sub");
        assert_eq!(normalise_inbox("Inboxes".into(), '/'), "Inboxes");
    }

    #[test]
    fn copyuid_sets() {
        assert_eq!(
            uid_set_pair(&[(1, 10), (2, 11), (3, 12), (7, 13)]),
            ("1:3,7".to_owned(), "10:12,13".to_owned())
        );
        assert_eq!(to_ranges(&[1, 2, 3, 5]), vec![(1, 3), (5, 5)]);
        assert!(in_ranges(&[(1, 3), (5, 9)], 7));
        assert!(!in_ranges(&[(1, 3), (5, 9)], 4));
    }
}
