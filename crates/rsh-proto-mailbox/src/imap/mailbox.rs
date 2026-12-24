//! Mailbox commands: LIST/LSUB, STATUS, SELECT/EXAMINE, CREATE/DELETE/RENAME/(UN)SUBSCRIBE,
//! FETCH, SEARCH, STORE, COPY/MOVE, EXPUNGE, CLOSE/UNSELECT, APPEND, and the resynchronisation
//! of the selected mailbox with changes made by other sessions of the same principal.

use std::borrow::Cow;
use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::Arc;

use bytes::Bytes;
use sha2::{Digest, Sha256};

use super::acl::Rights;
use super::fetch::{self, FetchStyle};
use super::listmatch::{Name, Pattern};
use super::parser::{self, AppendStart, FetchItem, SelectParams};
use super::preview;
use super::wire;
use super::{End, R, Session, State, lossy};
use crate::events::{AnomalyKind, EndReason, FlagOp, FolderOp, MailboxEventKind, uid_ranges};
use crate::handler::{AppendInfo, AppendOutcome};
use crate::mime::{self, MimeLimits, Part};
use crate::persona::{
    ExpungeOrder, ExpungedFetch, ImapPersona, ImapReply, MissingSection, SectionStrings,
    SelectCondition, UidPlacement, ViolationAction,
};
use crate::search::{SearchKey, SeqSet, format_ranges};
use crate::sortthread::{self, Criterion, Entry, SortKey};
use crate::store::{
    AppendMessage, Flags, MailDate, MessageMeta, SearchLimits, SearchOutcome, StoreError,
    canonical_flag,
};
use crate::template::Values;
use crate::work::{self, ByOctets};

/// UID ranges kept in one event.
const EVENT_RANGES: usize = 64;
/// Longest LIST pattern evaluated.
const PATTERN_MAX: usize = 1024;

/// Names one LIST goes through before it lets other sessions run.
const LIST_NAMES_PER_TURN: usize = 64;

/// Bytes of one FETCH line held before they are handed to the connection.
const FETCH_LINE_CHUNK: usize = 64 * 1024;

/// Keywords of one SEARCH or SORT which become known to the mailbox.
const SEARCH_KEYWORDS_MAX: usize = 32;
/// Keywords one session makes known by naming them.
const NAMED_KEYWORDS_MAX: usize = 128;

/// An APPEND message received in full: its declaration, the bytes kept for the store (when they
/// fit the budget), its SHA-256 and its size.
type ReceivedAppend = (parser::AppendPart, Option<Vec<u8>>, String, u64);

/// How SORT or THREAD orders what matched.
pub(super) enum Ordering {
    /// SORT by these criteria, answered as `ESEARCH` when `RETURN` options were given.
    Sort(Vec<Criterion>, Option<Vec<String>>),
    References,
    OrderedSubject,
    /// THREAD REFS.
    Refs,
}

/// The header of a message, up to and with the empty line (all of it when that was not read).
fn header_of(raw: &[u8]) -> &[u8] {
    let end = raw.iter().enumerate().find_map(|(i, &b)| {
        let rest = raw.get(i + 1..).unwrap_or_default();
        (b == b'\n' && (rest.starts_with(b"\r\n") || rest.starts_with(b"\n"))).then_some(i + 1)
    });
    raw.get(..end.unwrap_or(raw.len())).unwrap_or(raw)
}

/// Messages of the selected mailbox which have been removed and which the client has not yet
/// been told are gone.
#[derive(Default)]
pub(super) struct Gone {
    /// Those whose last state has been taken into the view.
    pub(super) seen: BTreeSet<u32>,
    /// Those whose body this session asked for: they are `\Seen` to it, as of the
    /// mod-sequence given.
    read: BTreeMap<u32, u64>,
    /// Those this session replaced: it goes on showing what it knew of them.
    replaced: BTreeSet<u32>,
}

/// The selected mailbox as this session sees it.
pub(super) struct Selected {
    /// Store folder name.
    pub folder: String,
    pub read_only: bool,
    /// Messages in sequence order (ascending UID).
    pub msgs: Vec<MessageMeta>,
    /// UIDs that are \Recent for this session, ascending.
    pub recent: Vec<u32>,
    /// The UIDVALIDITY of the mailbox when it was opened.
    pub uid_validity: u32,
    /// HIGHESTMODSEQ of the mailbox when it was opened.
    pub highest_modseq: u64,
    /// What is known of messages which are gone and not yet announced.
    pub(super) gone: Box<Gone>,
    /// Keywords of the mailbox as announced to the client.
    pub(super) keywords: Vec<String>,
    /// The saved search result, `$` (RFC 5182): UIDs, ascending.
    pub saved: Vec<u32>,
    /// What the user may do with this mailbox (ACL), as of SELECT (RFC 4314 §5.1.1 allows
    /// keeping it until the mailbox is selected again).
    pub(super) rights: Rights,
    /// Messages announced by a quick look at the mailbox, which have not been asked yet
    /// whether they are recent for this session.
    pub(super) unclaimed: Vec<u32>,
}

/// Where a session finds that its selected mailbox is gone.
#[derive(Clone, Copy)]
enum GoneAt {
    /// A look for changes.
    Look,
    /// A command which would change something or answer for the mailbox.
    Refused,
    Close,
    Fetch,
}

/// How far a command may report changes made elsewhere (RFC 3501 §5.5, §7.4.1).
#[derive(Clone, Copy)]
pub(super) struct Sync {
    /// EXPUNGE may be sent.
    pub expunges: bool,
    /// A full look at the mailbox: new messages are also claimed as recent.
    pub full: bool,
    /// Changed flags are written with the UID.
    pub uid: bool,
}

impl Sync {
    /// A quick look after a command which reads: no claim on recent messages, and EXPUNGE
    /// only after a UID command.
    pub(super) fn quick(uid_command: bool) -> Self {
        Self {
            expunges: uid_command,
            full: false,
            uid: false,
        }
    }
}

impl Selected {
    /// The saved messages which are still there, in sequence order.
    fn saved_uids(&self) -> Vec<u32> {
        self.saved
            .iter()
            .copied()
            .filter(|&u| self.seq_of(u).is_some())
            .collect()
    }

    /// UID ranges named by a set of UIDs.
    fn uid_ranges(&self, set: &SeqSet) -> Vec<(u32, u32)> {
        if set.is_saved() {
            to_ranges(&self.saved_uids())
        } else {
            set.resolve(self.max_uid())
        }
    }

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
        if set.is_saved() {
            return Ok(self.saved_uids());
        }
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
        if set.is_saved() {
            return to_ranges(&self.saved_uids());
        }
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

    /// The counters of the mailbox as the session holds it.
    fn status(&self) -> crate::store::FolderStatus {
        let count = |n: usize| u32::try_from(n).unwrap_or(u32::MAX);
        crate::store::FolderStatus {
            uid_validity: self.uid_validity,
            uid_next: self.max_uid().saturating_add(1),
            messages: count(self.msgs.len()),
            recent: count(self.recent.len()),
            unseen: count(self.msgs.iter().filter(|m| !m.has_flag("\\Seen")).count()),
            keywords: self.keywords.clone(),
            highest_modseq: self.highest_modseq,
        }
    }

    /// Takes the last state of a removed message into the view, once. Returns whether its
    /// flags changed.
    fn take_last(&mut self, uid: u32, last: Option<(Flags, u64)>) -> bool {
        let Some((mut flags, modseq)) = last else {
            return false;
        };
        if !self.gone.seen.insert(uid) {
            return false;
        }
        let mut modseq = modseq;
        if let Some(&read_at) = self.gone.read.get(&uid) {
            flags = with_seen(&flags);
            modseq = read_at;
        }
        let Some(m) = self.seq_of(uid).and_then(|s| self.msgs.get_mut(s - 1)) else {
            return false;
        };
        m.modseq = modseq;
        let changed = m.flags != flags;
        m.flags = flags;
        changed
    }

    fn flags_with_recent(&self, m: &MessageMeta, order: &[String]) -> String {
        let mut f = m.flags.to_vec();
        if self.is_recent(m.uid) && !f.iter().any(|x| x.eq_ignore_ascii_case("\\Recent")) {
            f.push("\\Recent".into());
        }
        if !order.is_empty() {
            // Keywords keep their order behind the system flags listed.
            f.sort_by_cached_key(|x| {
                order
                    .iter()
                    .position(|o| o.eq_ignore_ascii_case(x))
                    .unwrap_or(order.len())
            });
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

/// The COPYUID source and destination sets of `mapping`, which is ascending in both: each
/// is written as ranges of its own, so the n-th UID of one is the n-th of the other
/// (RFC 4315 §3).
fn uid_set_pair(mapping: &[(u32, u32)]) -> (String, String) {
    let mut src: Vec<u32> = mapping.iter().map(|m| m.0).collect();
    let mut dst: Vec<u32> = mapping.iter().map(|m| m.1).collect();
    src.sort_unstable();
    dst.sort_unstable();
    (
        format_ranges(&to_ranges(&src)),
        format_ranges(&to_ranges(&dst)),
    )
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

/// Options of an extended LIST (RFC 5258, RFC 5819).
#[derive(Default)]
pub(super) struct ListOpts {
    /// An extended LIST (RFC 5258).
    extended: bool,
    subscribed_only: bool,
    special_only: bool,
    recursive: bool,
    ret_subscribed: bool,
    ret_children: bool,
    ret_special: bool,
    status: Vec<String>,
}

/// What a STORE command changes: the operation, `.SILENT`, the flags and `UNCHANGEDSINCE`.
pub(super) struct StoreChange {
    pub(super) op: FlagOp,
    pub(super) silent: bool,
    pub(super) flags: Vec<String>,
    pub(super) unchanged_since: Option<u64>,
}

/// Ranges of `known` (sorted, merged) holding no UID of `present` (ascending), at most `max`.
fn missing_ranges(known: &[(u32, u32)], present: &[u32], max: usize) -> Vec<(u32, u32)> {
    let mut out = Vec::new();
    let mut i = 0usize;
    for &(a, b) in known {
        while present.get(i).is_some_and(|&u| u < a) {
            i += 1;
        }
        let mut next = Some(a);
        while let Some(&u) = present.get(i) {
            if u > b {
                break;
            }
            if let Some(n) = next
                && u > n
            {
                out.push((n, u - 1));
                if out.len() >= max {
                    return out;
                }
            }
            next = u.checked_add(1);
            i += 1;
        }
        if let Some(n) = next
            && n <= b
        {
            out.push((n, b));
            if out.len() >= max {
                return out;
            }
        }
    }
    out
}

/// STATUS counters computed from the message list.
#[derive(Clone, Copy, Debug, Default)]
pub(super) struct StatusTotals {
    size: u64,
    deleted: u64,
    deleted_storage: u64,
}

/// Whether a search key uses MODSEQ.
fn uses_modseq(k: &SearchKey) -> bool {
    match k {
        SearchKey::Modseq(_) => true,
        SearchKey::Not(k) => uses_modseq(k),
        SearchKey::Or(a, b) => uses_modseq(a) || uses_modseq(b),
        SearchKey::And(v) => v.iter().any(uses_modseq),
        _ => false,
    }
}

/// Drops the second and later asking for an item which takes no argument.
fn once_each(items: &mut Vec<FetchItem>) {
    let mut seen: Vec<FetchItem> = Vec::new();
    items.retain(|i| match i {
        FetchItem::Section { .. }
        | FetchItem::Binary { .. }
        | FetchItem::BinarySize(_)
        | FetchItem::BinarySection { .. }
        | FetchItem::Preview
        | FetchItem::PreviewAs { .. } => true,
        _ if seen.contains(i) => false,
        _ => {
            seen.push(i.clone());
            true
        }
    });
}

/// Message data as it goes into a literal, its NULs replaced where the persona says so.
fn sent_nul(data: &[u8], with: Option<u8>) -> Cow<'_, [u8]> {
    match with {
        Some(b) if data.contains(&0) => {
            Cow::Owned(data.iter().map(|&x| if x == 0 { b } else { x }).collect())
        }
        _ => Cow::Borrowed(data),
    }
}

/// `flags` with `\Seen`.
fn with_seen(flags: &Flags) -> Flags {
    if flags.iter().any(|f| f.eq_ignore_ascii_case("\\Seen")) {
        return flags.clone();
    }
    let mut all = flags.to_vec();
    all.push("\\Seen".to_owned());
    all.into()
}

/// What a session still knows of a removed message, beyond its flags.
struct Kept<'a> {
    /// Its INTERNALDATE and SAVEDATE texts and size, where the session removed it itself.
    own: Option<(String, u64)>,
    /// `FLAGS (...)` to say unasked, and whether ahead of the items.
    unasked: Option<(&'a str, bool)>,
}

/// The FETCH line of a message which has been removed, and whether an item needed the
/// message itself.
fn expunged_line(
    seq: usize,
    items: &[FetchItem],
    meta: &MessageMeta,
    flags: &str,
    texts: &ExpungedFetch,
    style: &FetchStyle,
    kept: Kept<'_>,
) -> (Vec<u8>, bool) {
    let mut out = format!("* {seq} FETCH (").into_bytes();
    let (date, size) = match &kept.own {
        Some((date, size)) => (date.as_str(), *size),
        None => (texts.internal_date.as_str(), 0),
    };
    if let Some((unasked, true)) = kept.unasked {
        out.extend_from_slice(unasked.as_bytes());
        out.push(b' ');
    }
    let mut needed = false;
    let origin = |out: &mut Vec<u8>, partial: &Option<(u64, u64)>| {
        if let Some((start, _)) = partial {
            out.extend_from_slice(format!("<{start}>").as_bytes());
        }
    };
    for (i, item) in items.iter().enumerate() {
        if i > 0 {
            out.push(b' ');
        }
        needed |= !matches!(item, FetchItem::Uid | FetchItem::Flags | FetchItem::Modseq)
            && !(kept.own.is_some()
                && matches!(item, FetchItem::InternalDate | FetchItem::Rfc822Size));
        let text = match item {
            FetchItem::Uid => format!("UID {}", meta.uid),
            FetchItem::Flags => format!("FLAGS ({flags})"),
            FetchItem::Modseq => format!("MODSEQ ({})", meta.modseq),
            FetchItem::InternalDate => format!("INTERNALDATE \"{date}\""),
            FetchItem::Rfc822Size => format!("RFC822.SIZE {size}"),
            FetchItem::SaveDate => "SAVEDATE NIL".to_owned(),
            FetchItem::Envelope => format!("ENVELOPE {}", texts.envelope),
            FetchItem::Body => format!("BODY {}", texts.body),
            FetchItem::BodyStructure => format!("BODYSTRUCTURE {}", texts.body_structure),
            FetchItem::Rfc822 => "RFC822 NIL".to_owned(),
            FetchItem::Rfc822Header => "RFC822.HEADER NIL".to_owned(),
            FetchItem::Rfc822Text => "RFC822.TEXT NIL".to_owned(),
            FetchItem::Preview => "PREVIEW NIL".to_owned(),
            FetchItem::PreviewAs { snippet: false, .. } => "PREVIEW NIL".to_owned(),
            FetchItem::PreviewAs { snippet: true, .. } => "SNIPPET NIL".to_owned(),
            FetchItem::BinarySize(part) => format!("BINARY.SIZE[{}] 0", part_path(part)),
            FetchItem::BinarySection {
                section,
                size: true,
                ..
            } => format!("BINARY.SIZE[{}] 0", section_label(section, style)),
            FetchItem::BinarySection {
                section, partial, ..
            } => {
                let label = section_label(section, style);
                out.extend_from_slice(format!("BINARY[{label}]").as_bytes());
                origin(
                    &mut out,
                    &partial.map(|(a, b)| (u64::from(a), u64::from(b))),
                );
                " NIL".to_owned()
            }
            FetchItem::Binary { part, partial, .. } => {
                out.extend_from_slice(format!("BINARY[{}]", part_path(part)).as_bytes());
                origin(
                    &mut out,
                    &partial.map(|(a, b)| (u64::from(a), u64::from(b))),
                );
                " NIL".to_owned()
            }
            FetchItem::Section {
                section, partial, ..
            } => {
                out.extend_from_slice(b"BODY[");
                fetch::section_name(&mut out, section, style);
                out.push(b']');
                origin(
                    &mut out,
                    &partial.map(|(a, b)| (u64::from(a), u64::from(b))),
                );
                " NIL".to_owned()
            }
        };
        out.extend_from_slice(text.as_bytes());
    }
    if let Some((unasked, false)) = kept.unasked {
        out.push(b' ');
        out.extend_from_slice(unasked.as_bytes());
    }
    out.extend_from_slice(b")\r\n");
    (out, needed)
}

/// The INTERNALDATE an APPEND which gives `asked` is stored with.
fn kept_date(p: &ImapPersona, asked: Option<MailDate>, now: MailDate, offset: i16) -> MailDate {
    let Some(mut date) = asked else {
        return now;
    };
    if let Some(range) = p.append.internaldate_kept {
        if date.unix >= range.before {
            return now;
        }
        date.unix = date.unix.max(range.from);
    }
    if p.append.dates_in_server_zone {
        date.offset_minutes = offset;
    }
    date
}

/// `1.2.3`.
fn part_path(part: &[u32]) -> String {
    part.iter()
        .map(u32::to_string)
        .collect::<Vec<_>>()
        .join(".")
}

/// The name of a section inside the brackets (`1.MIME`, `TEXT`).
fn section_label(section: &parser::Section, st: &FetchStyle) -> String {
    let mut out = Vec::new();
    fetch::section_name(&mut out, section, st);
    String::from_utf8_lossy(&out).into_owned()
}

/// Messages whose PREVIEW a session remembers working out.
const PREVIEWS_REMEMBERED: usize = 4096;

/// The word an item is asked for by, as far as `fetch.items_ahead` names it.
fn item_keyword(i: &FetchItem) -> &'static str {
    match i {
        FetchItem::Flags => "FLAGS",
        FetchItem::Uid => "UID",
        FetchItem::InternalDate => "INTERNALDATE",
        FetchItem::Rfc822Size => "RFC822.SIZE",
        FetchItem::Modseq => "MODSEQ",
        FetchItem::SaveDate => "SAVEDATE",
        FetchItem::Envelope => "ENVELOPE",
        FetchItem::Body => "BODY",
        FetchItem::BodyStructure => "BODYSTRUCTURE",
        FetchItem::Preview | FetchItem::PreviewAs { snippet: false, .. } => "PREVIEW",
        FetchItem::PreviewAs { snippet: true, .. } => "SNIPPET",
        _ => "",
    }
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
        FetchItem::Modseq => "MODSEQ".into(),
        FetchItem::Preview => "PREVIEW".into(),
        FetchItem::PreviewAs { snippet: false, .. } => "PREVIEW".into(),
        FetchItem::PreviewAs { snippet: true, .. } => "SNIPPET".into(),
        FetchItem::SaveDate => "SAVEDATE".into(),
        FetchItem::Binary {
            peek,
            part,
            partial,
        } => {
            let mut v = if *peek { "BINARY.PEEK[" } else { "BINARY[" }.to_owned();
            v.push_str(&part_path(part));
            v.push(']');
            if let Some((s, l)) = partial {
                v.push_str(&format!("<{s}.{l}>"));
            }
            v
        }
        FetchItem::BinarySize(part) => format!("BINARY.SIZE[{}]", part_path(part)),
        FetchItem::BinarySection { section, size, .. } => {
            let kind = if *size { "BINARY.SIZE" } else { "BINARY" };
            format!("{kind}[{}]", section_label(section, st))
        }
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
    pub(super) fn store_reply<'p>(
        p: &'p crate::persona::ImapPersona,
        e: &StoreError,
    ) -> &'p ImapReply {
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
    pub(super) fn decode_name(&mut self, raw: &[u8]) -> Option<String> {
        let name = if self.utf8_names() {
            String::from_utf8(raw.to_vec()).ok()
        } else {
            crate::mutf7::decode(raw)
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

    /// The reply to a mailbox name [`Self::decode_name`] refused: the product's own for
    /// a name which is not the encoding it claims to be, else `otherwise`.
    pub(super) fn undecodable<'p>(
        &self,
        p: &'p crate::persona::ImapPersona,
        raw: &[u8],
        otherwise: &'p ImapReply,
    ) -> &'p ImapReply {
        p.mailboxes
            .undecodable_name
            .as_ref()
            .filter(|_| !self.utf8_names() && crate::mutf7::decode(raw).is_none())
            .unwrap_or(otherwise)
    }

    fn fetch_style(&self) -> FetchStyle {
        FetchStyle {
            case: self.p.fetch.bodystructure_case,
            field_case: self.p.fetch.header_fields_case,
            keep_quotes: self.p.fetch.header_fields_keep_quotes,
            strings: self.string_style(),
            rfc2231: self.p.fetch.rfc2231_params,
            missing_host: self.p.fetch.envelope_missing_host.clone(),
            envelope: self.p.fetch.envelope.clone(),
            structure: self.p.fetch.structure.clone(),
            header_blanks_kept: self.p.fetch.header_blanks_kept,
        }
    }

    fn mime_limits(&self) -> MimeLimits {
        MimeLimits {
            depth: self.p.limits.mime_depth_max,
            parts: self.p.limits.mime_parts_max,
            keep_close_break: self.p.fetch.structure.closing_delimiter_line_break_kept,
            global_is_basic: self.p.fetch.structure.message_global_basic,
            header_ends_at_blank_line: self.p.fetch.structure.header_ends_at_blank_line,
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

    /// Copies the store's modification sequences into the selected view (CONDSTORE).
    async fn refresh_modseqs(&mut self) {
        if !self.condstore {
            return;
        }
        let Some((folder, _)) = self.selected_folder() else {
            return;
        };
        let handler = Arc::clone(&self.handler);
        let principal = self.principal();
        let Ok(metas) = handler.mail_store().messages(&principal, &folder).await else {
            return;
        };
        self.work.turn(work::MESSAGE * metas.len() as u64).await;
        if let State::Selected(sel) = &mut self.state {
            for m in metas {
                if let Some(s) = sel.seq_of(m.uid)
                    && let Some(x) = sel.msgs.get_mut(s - 1)
                {
                    x.modseq = m.modseq;
                }
            }
        }
    }

    /// `VANISHED (EARLIER)` lines for the UIDs of `scope` expunged after `since`, bounded.
    async fn vanished_earlier(
        &mut self,
        folder: &str,
        scope: &[(u32, u32)],
        since: u64,
    ) -> Vec<u8> {
        let max = self
            .p
            .condstore
            .as_ref()
            .map_or(1, |c| c.vanished_ranges_max);
        let handler = Arc::clone(&self.handler);
        let principal = self.principal();
        let known = handler
            .mail_store()
            .expunged_since(&principal, folder, since)
            .await;
        let ranges: Vec<(u32, u32)> = match (known, &self.state) {
            (Ok(Some(v)), _) => {
                let v: Vec<u32> = v.into_iter().filter(|u| in_ranges(scope, *u)).collect();
                let mut r = to_ranges(&v);
                r.truncate(max);
                r
            }
            (_, State::Selected(sel)) => {
                let present: Vec<u32> = sel.msgs.iter().map(|m| m.uid).collect();
                missing_ranges(scope, &present, max)
            }
            _ => Vec::new(),
        };
        if ranges.is_empty() {
            return Vec::new();
        }
        format!("* VANISHED (EARLIER) {}\r\n", format_ranges(&ranges)).into_bytes()
    }

    /// `FLAGS (…)` and, with CONDSTORE, `MODSEQ (…)` of one message, with its UID placed as
    /// the persona places it when `uid` is set.
    fn flag_items(&self, sel: &Selected, m: &MessageMeta, uid: bool) -> String {
        let fl = sel.flags_with_recent(m, &self.p.flags.order);
        let mut body = format!("FLAGS ({fl})");
        if self.condstore {
            body.push_str(&format!(" MODSEQ ({})", m.modseq));
        }
        match (uid, self.p.fetch.uid_placement) {
            (false, _) => body,
            (true, UidPlacement::First) => format!("UID {} {body}", m.uid),
            (true, UidPlacement::Last) => format!("{body} UID {}", m.uid),
        }
    }

    pub(super) async fn cmd_list(
        &mut self,
        tag: &str,
        lsub: bool,
        reference: &[u8],
        pattern: &[u8],
    ) -> R {
        self.list_inner(
            tag,
            lsub,
            reference,
            &[pattern.to_vec()],
            &ListOpts::default(),
        )
        .await
    }

    /// LIST with RFC 5258 selection and return options, several patterns, and the RFC 5819
    /// STATUS return option.
    pub(super) async fn cmd_list_extended(
        &mut self,
        tag: &str,
        reference: &[u8],
        patterns: &[Vec<u8>],
        selection: &[String],
        returns: &[String],
        status: Vec<String>,
    ) -> R {
        let p = Arc::clone(&self.p);
        let has = |v: &[String], o: &str| v.iter().any(|x| x == o);
        let special = has(selection, "SPECIAL-USE") || has(returns, "SPECIAL-USE");
        let refused = !self.has_cap("LIST-EXTENDED")
            || !status.is_empty() && !self.has_cap("LIST-STATUS")
            || special && !self.has_cap("SPECIAL-USE")
            || !self.status_items_allowed(&status)
            || status.iter().any(|i| i == "HIGHESTMODSEQ") && !self.enable_condstore();
        if refused {
            return self
                .send(&p.errors.syntax_error, tag, Values::default())
                .await;
        }
        self.announce_modseq().await?;
        let opts = ListOpts {
            extended: true,
            subscribed_only: has(selection, "SUBSCRIBED"),
            special_only: has(selection, "SPECIAL-USE"),
            recursive: has(selection, "RECURSIVEMATCH"),
            ret_subscribed: has(selection, "SUBSCRIBED") || has(returns, "SUBSCRIBED"),
            ret_children: has(returns, "CHILDREN"),
            ret_special: has(returns, "SPECIAL-USE")
                || p.list.extended_only_requested && has(selection, "SPECIAL-USE"),
            status,
        };
        self.list_inner(tag, false, reference, patterns, &opts)
            .await
    }

    async fn list_inner(
        &mut self,
        tag: &str,
        lsub: bool,
        reference: &[u8],
        patterns: &[Vec<u8>],
        opts: &ListOpts,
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
        let utf8 = self.utf8_names();
        let decode = |b: &[u8]| match (p.syntax.mailbox_encoding, utf8) {
            (crate::persona::MailboxEncoding::ModifiedUtf7, false) => {
                crate::mutf7::decode(b).unwrap_or_else(|| lossy(b))
            }
            _ => lossy(b),
        };
        let reference_s = decode(reference);
        let pattern_list: Vec<String> = patterns.iter().map(|x| decode(x)).collect();
        let pattern_s = pattern_list.join(" ");
        if patterns.len() == 1 && patterns.first().is_some_and(Vec::is_empty) && !lsub {
            let attrs = p.list.root_attributes.join(" ");
            let mut out = format!("* {command} ({attrs}) ").into_bytes();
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
        let mut folders = match store.folders(&principal).await {
            Ok(f) => f,
            Err(e) => {
                return self
                    .send(Self::store_reply(&p, &e), tag, Values::default())
                    .await;
            }
        };
        if lsub || opts.subscribed_only {
            let order = store.subscription_order(&principal).await;
            if !order.is_empty() {
                folders.sort_by_cached_key(|f| {
                    order
                        .iter()
                        .position(|n| *n == f.name)
                        .unwrap_or(order.len())
                });
            }
        }
        // RFC 4314 §4: without the `l` right a mailbox is not listed.
        let mut listed = Vec::with_capacity(folders.len());
        for f in folders.drain(..) {
            if self.rights_on(&f.name).await.has('l') {
                listed.push(f);
            }
        }
        let folders = listed;
        let subscribed_only = lsub || opts.subscribed_only;
        // Subscribed names which have no mailbox are listed where subscriptions are.
        let absent = if subscribed_only {
            store.absent_subscriptions(&principal).await
        } else {
            Vec::new()
        };
        let emptied = store.emptied_parents(&principal).await;
        let order = if subscribed_only && !absent.is_empty() {
            store.subscription_order(&principal).await
        } else {
            Vec::new()
        };
        let fulls: Vec<String> = pattern_list
            .iter()
            .map(|pat| normalise_inbox(format!("{reference_s}{pat}"), delim))
            .collect();
        // Compiled once, however many names they meet.
        let compiled: Vec<Pattern> = fulls
            .iter()
            .map(|f| Pattern::new(f.as_bytes()))
            .filter(|c| c.len() <= PATTERN_MAX)
            .collect();
        let mut returned = 0u32;
        let mut refused = false;
        let mut statuses: Vec<String> = Vec::new();
        if !compiled.is_empty() {
            // Candidates: real folders (subscribed ones for LSUB) and their missing ancestors.
            struct Cand {
                name: String,
                attrs: Vec<String>,
                /// Attributes which follow `\Subscribed`.
                after: Vec<String>,
                special: Option<String>,
                virtual_parent: bool,
                subscribed: bool,
                selectable: bool,
            }
            let mut cands: Vec<Cand> = Vec::new();
            let extended_absent = |attrs: &mut Vec<String>| {
                if opts.extended
                    && let Some(i) = &p.list.implied_parents
                {
                    attrs.extend(i.extended.iter().cloned());
                }
            };
            let real_names: HashSet<&str> = folders.iter().map(|f| f.name.as_str()).collect();
            let mut base: Vec<Cand> = folders
                .iter()
                .filter(|f| !subscribed_only || f.subscribed || opts.recursive)
                .filter(|f| !opts.special_only || f.special_use.is_some())
                .map(|f| Cand {
                    name: f.name.clone(),
                    attrs: f.attributes.clone(),
                    after: Vec::new(),
                    special: f.special_use.clone(),
                    virtual_parent: false,
                    subscribed: f.subscribed,
                    selectable: f.selectable(),
                })
                .collect();
            for (name, special) in &absent {
                if opts.special_only && special.is_none() {
                    continue;
                }
                if real_names.contains(name.as_str()) {
                    continue;
                }
                let mut after = Vec::new();
                if !lsub {
                    extended_absent(&mut after);
                }
                base.push(Cand {
                    name: name.clone(),
                    attrs: Vec::new(),
                    after,
                    special: special.clone(),
                    virtual_parent: false,
                    subscribed: true,
                    selectable: false,
                });
            }
            if !order.is_empty() {
                base.sort_by_cached_key(|c| {
                    order
                        .iter()
                        .position(|n| *n == c.name)
                        .unwrap_or(order.len())
                });
            }
            let mut known: std::collections::HashSet<String> =
                base.iter().map(|c| c.name.clone()).collect();
            let wildcard_level = fulls.iter().any(|f| f.contains('%'));
            let parent_attrs = p.list.missing_parent_attributes.as_ref();
            // Some products show a parent that does not exist whatever the pattern.
            let implied = p.list.implied_parents.as_ref();
            let any_pattern = (parent_attrs.is_some() || implied.is_some())
                && !subscribed_only
                && !opts.special_only;
            for f in base {
                if wildcard_level || any_pattern {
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
                        // A real mailbox is listed by itself when the pattern matches it.
                        if !wildcard_level && real_names.contains(acc.as_str()) {
                            continue;
                        }
                        if known.insert(acc.clone()) {
                            // A mailbox not shown here, one which was deleted and left its
                            // children, or a name which never was one.
                            let real = real_names.contains(acc.as_str());
                            let noselect = || vec!["\\Noselect".to_owned()];
                            let (mut attrs, mut after) = (Vec::new(), Vec::new());
                            match implied {
                                Some(i) if !real && !emptied.contains(&acc) => {
                                    if opts.extended {
                                        after = i.extended.clone();
                                    } else {
                                        attrs = i.list.clone();
                                    }
                                }
                                _ => {
                                    attrs = parent_attrs
                                        .filter(|_| !real)
                                        .cloned()
                                        .unwrap_or_else(noselect);
                                }
                            }
                            cands.push(Cand {
                                name: acc.clone(),
                                attrs,
                                after,
                                special: None,
                                virtual_parent: true,
                                subscribed: false,
                                selectable: false,
                            });
                        }
                    }
                }
                cands.push(f);
            }
            // Sorted, to find out whether a name has children without going through all.
            let all_names: std::collections::BTreeSet<&str> = folders
                .iter()
                .map(|f| f.name.as_str())
                .chain(
                    cands
                        .iter()
                        .filter(|c| c.virtual_parent)
                        .map(|c| c.name.as_str()),
                )
                .collect();
            let has_prefix = |names: &std::collections::BTreeSet<&str>, prefix: &str| {
                names
                    .range(prefix..)
                    .next()
                    .is_some_and(|n| n.starts_with(prefix))
            };
            let subscribed_names: std::collections::BTreeSet<&str> = folders
                .iter()
                .filter(|f| f.subscribed)
                .map(|f| f.name.as_str())
                .chain(absent.iter().map(|(n, _)| n.as_str()))
                .collect();
            let delim_b = u8::try_from(u32::from(delim)).unwrap_or(b'/');
            let matched = |name: &str| {
                let name = Name::new(name.as_bytes(), delim_b);
                compiled.iter().any(|pat| name.matches(pat))
            };
            // The subscribed names no pattern shows, for CHILDINFO.
            let hidden_names: std::collections::BTreeSet<&str> = if opts.recursive {
                subscribed_names
                    .iter()
                    .copied()
                    .filter(|n| !matched(n))
                    .collect()
            } else {
                Default::default()
            };
            let per_name = work::ITEM * (1 + compiled.len() as u64);
            for (i, c) in cands.iter().enumerate() {
                if returned as usize >= p.limits.list_results_max {
                    break;
                }
                if !self.work.charge(per_name).await {
                    refused = true;
                    break;
                }
                // Other sessions have their turn while many names are gone through.
                if i % LIST_NAMES_PER_TURN == LIST_NAMES_PER_TURN - 1 {
                    tokio::task::yield_now().await;
                }
                if !matched(&c.name) {
                    continue;
                }
                let prefix = format!("{}{delim}", c.name);
                // RFC 5258 §3.5: a parent of a subscribed mailbox is listed with CHILDINFO.
                let mut childinfo = false;
                if opts.subscribed_only {
                    // Subscribed children the patterns do not show are told as CHILDINFO.
                    let hidden_child = opts.recursive && has_prefix(&hidden_names, &prefix);
                    if !c.subscribed {
                        if !(opts.recursive && has_prefix(&subscribed_names, &prefix)) {
                            continue;
                        }
                        childinfo = true;
                    } else {
                        childinfo = hidden_child;
                    }
                }
                let mut attrs: Vec<String> = Vec::new();
                // An extended LIST may carry only what its options ask for.
                let requested_only = opts.extended && p.list.extended_only_requested;
                let special = c.special.clone().filter(|_| {
                    if lsub {
                        p.list.lsub_special_use && p.list.special_use_attributes
                    } else if requested_only {
                        opts.ret_special
                    } else {
                        p.list.special_use_attributes || opts.ret_special
                    }
                });
                let subscribed = opts.ret_subscribed && c.subscribed;
                if p.list.special_use_first
                    && let Some(s) = &special
                {
                    attrs.push(s.clone());
                }
                attrs.extend(c.attrs.iter().cloned());
                if subscribed && p.list.subscribed_first {
                    attrs.push("\\Subscribed".into());
                }
                attrs.extend(c.after.iter().cloned());
                let children = opts.ret_children || p.list.children_attributes && !requested_only;
                if children && !lsub {
                    let has = has_prefix(&all_names, &prefix);
                    attrs.push(
                        if has {
                            "\\HasChildren"
                        } else {
                            "\\HasNoChildren"
                        }
                        .into(),
                    );
                }
                if subscribed && !p.list.subscribed_first {
                    attrs.push("\\Subscribed".into());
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
                if childinfo {
                    out.extend_from_slice(if p.list.childinfo_atom {
                        b" (CHILDINFO (\"SUBSCRIBED\"))".as_slice()
                    } else {
                        b" (\"CHILDINFO\" (\"SUBSCRIBED\"))".as_slice()
                    });
                }
                out.extend_from_slice(b"\r\n");
                self.queue(&out).await?;
                if !opts.status.is_empty() && c.selectable && !c.virtual_parent {
                    // RFC 5819: the STATUS response follows its LIST response.
                    if self.rights_on(&c.name).await.has('r')
                        && let Ok(s) = store.status(&principal, &c.name).await
                    {
                        // The counters are worked out from every message.
                        let looked = work::FLAG * u64::from(s.messages);
                        self.work.charge(looked).await;
                        let totals = self.status_totals(&c.name, &opts.status).await;
                        let line = self.status_line(&c.name, &s, totals, &opts.status);
                        self.queue(&line).await?;
                        if statuses.len() < 64 {
                            statuses.push(c.name.clone());
                        }
                    }
                }
                returned += 1;
            }
        }
        self.event(MailboxEventKind::FolderList {
            command: command.into(),
            reference: reference_s,
            pattern: pattern_s,
            returned,
        });
        for folder in statuses {
            self.event(MailboxEventKind::FolderStatus {
                folder,
                items: opts.status.clone(),
            });
        }
        if refused {
            return self.work_refused(tag).await;
        }
        self.send(ok, tag, Values::default()).await
    }

    // -----------------------------------------------------------------------------------
    // STATUS
    // -----------------------------------------------------------------------------------

    /// Whether the client may ask for these STATUS items: SIZE and DELETED come with
    /// IMAP4rev2 or their own capability, DELETED-STORAGE with the storage quota (RFC 9208).
    fn status_items_allowed(&self, items: &[String]) -> bool {
        items.iter().all(|i| self.status_item_allowed(i))
    }

    fn status_item_allowed(&self, item: &str) -> bool {
        match item {
            "SIZE" => self.rev2 || self.has_cap("STATUS=SIZE"),
            "DELETED" => self.rev2 || self.has_cap("QUOTA=RES-MESSAGE"),
            "DELETED-STORAGE" => self.has_cap("QUOTA=RES-STORAGE"),
            _ => true,
        }
    }

    /// The counters of the STATUS items that need the message list.
    async fn status_totals(&mut self, folder: &str, items: &[String]) -> StatusTotals {
        let mut t = StatusTotals::default();
        if !items
            .iter()
            .any(|i| matches!(i.as_str(), "SIZE" | "DELETED" | "DELETED-STORAGE"))
        {
            return t;
        }
        let principal = self.principal();
        let handler = Arc::clone(&self.handler);
        let Ok(metas) = handler.mail_store().messages(&principal, folder).await else {
            return t;
        };
        self.work.turn(work::MESSAGE * metas.len() as u64).await;
        for m in metas {
            t.size = t.size.saturating_add(m.size);
            if m.has_flag("\\Deleted") {
                t.deleted = t.deleted.saturating_add(1);
                t.deleted_storage = t.deleted_storage.saturating_add(m.size);
            }
        }
        t
    }

    /// `* STATUS name (items)`.
    pub(super) fn status_line(
        &self,
        name: &str,
        s: &crate::store::FolderStatus,
        t: StatusTotals,
        items: &[String],
    ) -> Vec<u8> {
        let mut out = b"* STATUS ".to_vec();
        wire::mailbox(
            &mut out,
            &self.wire_name(name),
            self.p.syntax.mailbox_quoting,
            self.string_style(),
        );
        out.extend_from_slice(b" (");
        let order = &self.p.status.item_order;
        let mut sorted: Vec<&String> = items.iter().collect();
        if !order.is_empty() {
            sorted
                .sort_by_cached_key(|i| order.iter().position(|o| o == *i).unwrap_or(order.len()));
            // A product with an order of its own writes each item once.
            sorted.dedup();
        }
        for (i, it) in sorted.into_iter().enumerate() {
            if i > 0 {
                out.push(b' ');
            }
            let v = match it.as_str() {
                "MESSAGES" => u64::from(s.messages),
                "RECENT" => u64::from(s.recent),
                "UIDNEXT" => u64::from(s.uid_next),
                "UIDVALIDITY" => u64::from(s.uid_validity),
                "HIGHESTMODSEQ" => s.highest_modseq,
                "SIZE" => t.size,
                "DELETED" => t.deleted,
                "DELETED-STORAGE" => t.deleted_storage,
                _ => u64::from(s.unseen),
            };
            out.extend_from_slice(format!("{it} {v}").as_bytes());
        }
        out.extend_from_slice(b")\r\n");
        out
    }

    pub(super) async fn cmd_status(&mut self, tag: &str, raw: &[u8], items: &[String]) -> R {
        let p = Arc::clone(&self.p);
        let shown = lossy(raw);
        let Some(name) = self.decode_name(raw) else {
            let r = self.undecodable(&p, raw, &p.errors.no_such_mailbox);
            return self.send_mb(r, tag, &shown).await;
        };
        if let Some(r) = self.name_fault(&p, &name) {
            return self.send_mb(r, tag, &shown).await;
        }
        // A selected mailbox which is gone answers from what the session holds of it.
        let selected = self
            .selected_folder()
            .is_some_and(|(folder, _)| crate::store::same_folder(&folder, &name));
        let gone = selected && self.selected_is_gone().await;
        let held = match &self.state {
            State::Selected(sel) if gone => Some(sel.status()),
            _ => None,
        };
        if let Some(item) = items.iter().find(|i| !self.status_item_allowed(i)) {
            let r = p
                .errors
                .argument_errors
                .get("invalid_status_item")
                .unwrap_or(&p.errors.syntax_error);
            let v = Values {
                arg: Some(item),
                ..Values::default()
            };
            return self.send(r, tag, v).await;
        }
        if items.iter().any(|i| i == "HIGHESTMODSEQ") && !self.enable_condstore() {
            return self
                .send(&p.errors.syntax_error, tag, Values::default())
                .await;
        }
        if held.is_none() && !self.need_right(tag, &name, &shown, "r").await? {
            return Ok(());
        }
        self.announce_modseq().await?;
        let handler = Arc::clone(&self.handler);
        let principal = self.principal();
        let mut s = match held {
            Some(s) => s,
            None => match handler.mail_store().status(&principal, &name).await {
                Ok(s) => s,
                Err(e) => return self.send_mb(Self::store_reply(&p, &e), tag, &shown).await,
            },
        };
        // The counters are worked out from every message.
        self.work.turn(work::FLAG * u64::from(s.messages)).await;
        // What is recent for this session is what it was told was recent.
        if selected && let State::Selected(sel) = &self.state {
            s.recent = u32::try_from(sel.recent.len()).unwrap_or(u32::MAX);
        }
        let totals = self.status_totals(&name, items).await;
        // The store knows INBOX by one spelling; the reply may repeat the client's.
        let asked = p
            .status
            .echo_requested_name
            .then(|| self.decode_name_as_written(raw))
            .flatten();
        let out = self.status_line(asked.as_deref().unwrap_or(&name), &s, totals, items);
        self.queue(&out).await?;
        self.event(MailboxEventKind::FolderStatus {
            folder: name.clone(),
            items: items.to_vec(),
        });
        let ok = p.status.ok_selected.as_ref().filter(|_| selected);
        self.send_mb(ok.unwrap_or(&p.status.ok), tag, &shown).await
    }

    // -----------------------------------------------------------------------------------
    // SELECT / EXAMINE
    // -----------------------------------------------------------------------------------

    /// The `select.keyword_update` lines, if a message of the selected mailbox, `named` or
    /// `shown` has a keyword the client was not told about. A keyword of `named` stays known
    /// for the rest of the session.
    fn keyword_update(&mut self, named: &[String], shown: &[String]) -> Vec<u8> {
        let p = Arc::clone(&self.p);
        if p.select.keyword_update.is_empty() {
            return Vec::new();
        }
        let State::Selected(sel) = &mut self.state else {
            return Vec::new();
        };
        // Every flag of every message is looked at: each is looked up, not searched for,
        // and a list which copies share is read once.
        let listed: HashSet<&str> = sel.keywords.iter().map(String::as_str).collect();
        let mut taken: HashSet<String> = sel
            .keywords
            .iter()
            .map(|k| k.to_ascii_lowercase())
            .collect();
        let mut fresh: Vec<String> = Vec::new();
        let mut last: Option<&Flags> = None;
        let of_messages = sel.msgs.iter().filter_map(|m| {
            let again = last.is_some_and(|l| l.shares(&m.flags));
            last = Some(&m.flags);
            (!again).then_some(&m.flags)
        });
        for f in of_messages.flatten().chain(named).chain(shown) {
            if f.starts_with('\\') || listed.contains(f.as_str()) {
                continue;
            }
            if sel.keywords.len() + fresh.len() >= KEYWORDS_ANNOUNCED_MAX {
                break;
            }
            if taken.insert(f.to_ascii_lowercase()) {
                fresh.push(f.clone());
            }
        }
        let added = !fresh.is_empty();
        sel.keywords.extend(fresh);
        if !added {
            return Vec::new();
        }
        let keywords = sel.keywords.clone();
        let rights = sel.rights;
        let read_only = sel.read_only;
        let (flags, mut perm) = self.flags_text(&keywords, rights);
        let mut lines = &p.select.keyword_update;
        if read_only && !p.select.keyword_update_read_only.is_empty() {
            lines = &p.select.keyword_update_read_only;
            perm.clear();
        }
        let ctx = self.ctx(Values {
            flags: Some(&flags),
            permanent_flags: Some(&perm),
            ..Values::default()
        });
        let mut out = Vec::new();
        for line in lines {
            out.extend_from_slice(b"* ");
            out.extend_from_slice(line.render(&ctx).as_bytes());
            out.extend_from_slice(b"\r\n");
        }
        out
    }

    /// Whether SEARCH, SORT and THREAD take strings of the charset `name`.
    fn charset_taken(p: &ImapPersona, name: &str) -> bool {
        p.search
            .charsets
            .iter()
            .any(|c| c.eq_ignore_ascii_case(name))
            || p.search.charsets_by_label
                && (name.is_empty() || encoding_rs::Encoding::for_label(name.as_bytes()).is_some())
    }

    /// `key` with its strings, given in `charset`, as UTF-8. A string which is not text of
    /// its charset is searched as it is, unless the persona refuses it (`None`).
    fn as_utf8(p: &ImapPersona, key: SearchKey, charset: Option<&str>) -> Option<SearchKey> {
        let label = charset.unwrap_or("").as_bytes();
        let strict = p.search.invalid_key.is_some();
        key.map_strings(&|v| mime::utf8_strict(label, v).or_else(|| (!strict).then(|| v.to_vec())))
    }

    /// The reply for a keyword of `flags` which is too long, where the persona bounds them.
    fn keyword_fault<'p>(p: &'p ImapPersona, flags: &[String]) -> Option<&'p ImapReply> {
        let bound = p.flags.keyword_length.as_ref()?;
        flags
            .iter()
            .any(|f| !f.starts_with('\\') && f.len() > bound.max)
            .then_some(&bound.reply)
    }

    /// The flags one command names, as the product takes them.
    fn taken_flags(p: &ImapPersona, flags: &[String]) -> Vec<String> {
        let mut seen: HashSet<String> = HashSet::new();
        let mut ended = false;
        flags
            .iter()
            .filter(|f| {
                if f.starts_with('\\') || !p.flags.repeated_keyword_ends_list {
                    return true;
                }
                ended |= !seen.insert(f.to_ascii_lowercase());
                !ended
            })
            .map(|f| canonical_flag(f))
            .collect()
    }

    /// Makes keywords a command names known to the selected mailbox for the rest of the
    /// session, and tells of those the client has not heard of, where the product does
    /// that.
    async fn keywords_named(&mut self, named: &[String]) -> R {
        if !self.p.flags.keywords_known_when_named
            || named.is_empty()
            || !self.p.flags.permanent.iter().any(|f| f == "\\*")
        {
            return Ok(());
        }
        let State::Selected(sel) = &self.state else {
            return Ok(());
        };
        let folder = sel.folder.clone();
        let longest = self.p.flags.keyword_length.as_ref().map(|l| l.max);
        let named: Vec<String> = named
            .iter()
            .filter(|k| !k.starts_with('\\') && longest.is_none_or(|max| k.len() <= max))
            .cloned()
            .collect();
        for k in &named {
            let known = (self.named_keywords.iter())
                .any(|(f, x)| *f == folder && x.eq_ignore_ascii_case(k));
            if !known && self.named_keywords.len() < NAMED_KEYWORDS_MAX {
                self.named_keywords.push((folder.clone(), k.clone()));
            }
        }
        let lines = self.keyword_update(&named, &[]);
        self.queue(&lines).await
    }

    /// Leaves the selected mailbox, if there is one, as a SELECT does.
    pub(super) async fn close_for_select(&mut self) -> R {
        if !matches!(self.state, State::Selected(_)) {
            return Ok(());
        }
        let p = Arc::clone(&self.p);
        self.state = State::Auth;
        self.modseq_unannounced = false;
        // RFC 7162 §3.2.11: whether or not the client enabled anything.
        if (self.condstore_available() || self.rev2)
            && let Some(c) = &p.condstore
        {
            let line = c.closed.render(&self.ctx(Values::default()));
            self.queue(format!("* {line}\r\n").as_bytes()).await?;
        }
        Ok(())
    }

    /// The first of `mailboxes.name_rules` that `name` breaks.
    pub(super) fn name_fault<'p>(
        &self,
        p: &'p crate::persona::ImapPersona,
        name: &str,
    ) -> Option<&'p ImapReply> {
        let delimiter = self.handler.mail_store().delimiter();
        p.mailboxes
            .name_rules
            .iter()
            .find(|rule| rule.matches(name, delimiter))
            .map(|rule| &rule.reply)
    }

    /// The name as the client wrote it, without the store's spelling of INBOX.
    fn decode_name_as_written(&self, raw: &[u8]) -> Option<String> {
        if self.utf8_names() {
            String::from_utf8(raw.to_vec()).ok()
        } else {
            crate::mutf7::decode(raw)
        }
        .filter(|n| !n.chars().any(char::is_control))
    }

    fn flags_text(&self, keywords: &[String], rights: Rights) -> (String, String) {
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
        // RFC 4314 §5.1.1: only what the user may change stays.
        perm.retain(|x| rights.may_change(x));
        (wire::flags(&flags), wire::flags(&perm))
    }

    pub(super) async fn cmd_select(
        &mut self,
        tag: &str,
        raw: &[u8],
        read_only: bool,
        params: SelectParams,
    ) -> R {
        let p = Arc::clone(&self.p);
        if p.select.closes_first {
            self.close_for_select().await?;
        }
        if (params.condstore || params.qresync.is_some()) && !self.enable_condstore() {
            return self
                .send(&p.errors.syntax_error, tag, Values::default())
                .await;
        }
        if params.qresync.is_some() && !self.qresync {
            let r = p.errors.argument_errors.get("qresync_not_enabled");
            return self
                .send(r.unwrap_or(&p.errors.syntax_error), tag, Values::default())
                .await;
        }
        // The new mailbox reports its own HIGHESTMODSEQ.
        self.modseq_unannounced = false;
        self.close_for_select().await?;
        let shown = lossy(raw);
        let Some(name) = self.decode_name(raw) else {
            let r = self.undecodable(&p, raw, &p.errors.no_such_mailbox);
            return self.send_mb(r, tag, &shown).await;
        };
        if let Some(r) = self.name_fault(&p, &name) {
            return self.send_mb(r, tag, &shown).await;
        }
        let rights = self.rights_on(&name).await;
        if !rights.has('r') {
            return self.send_mb(Self::denial(&p, rights), tag, &shown).await;
        }
        // RFC 4314 §5.2: nothing the user could change makes the mailbox read-only.
        let read_only = read_only || !rights.any("ieswt");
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
        let flags: usize = msgs.iter().map(|m| m.flags.len()).sum();
        let cost = work::MESSAGE * msgs.len() as u64 + work::FLAG * flags as u64;
        self.work.turn(cost).await;
        msgs.sort_by_key(|m| m.uid);
        // RFC 9051 has no \Recent: nothing is recent for an IMAP4rev2 session.
        let mut recent = if self.rev2 { Vec::new() } else { snap.recent };
        recent.sort_unstable();
        let exists = msgs.len() as u64;
        let first_unseen = msgs
            .iter()
            .position(|m| !m.has_flag("\\Seen"))
            .map(|i| i as u64 + 1);
        let mut keywords = snap.status.keywords.clone();
        for (folder, k) in &self.named_keywords {
            if *folder == name && !keywords.iter().any(|x| x.eq_ignore_ascii_case(k)) {
                keywords.push(k.clone());
            }
        }
        let (flags, perm) = self.flags_text(&keywords, rights);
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
                modseq: Some(snap.status.highest_modseq),
                ..Values::default()
            };
            let ctx = self.ctx(v);
            for line in &p.select.untagged {
                let send = match line.when {
                    SelectCondition::Always => true,
                    SelectCondition::HasUnseen => first_unseen.is_some(),
                    SelectCondition::ReadWrite => !read_only,
                    SelectCondition::ReadOnly => read_only,
                    SelectCondition::Imap4rev1 => !self.rev2,
                    SelectCondition::Imap4rev2 => self.rev2,
                };
                if send {
                    out.extend_from_slice(b"* ");
                    out.extend_from_slice(line.line.render(&ctx).as_bytes());
                    out.extend_from_slice(b"\r\n");
                }
            }
            if self.condstore
                && let Some(c) = &p.condstore
            {
                out.extend_from_slice(b"* ");
                out.extend_from_slice(c.highest_modseq.render(&ctx).as_bytes());
                out.extend_from_slice(b"\r\n");
            }
        }
        self.queue(&out).await?;
        let uid_validity = snap.status.uid_validity;
        let uid_next = snap.status.uid_next;
        let snap_modseq = snap.status.highest_modseq;
        let count = u32::try_from(msgs.len()).unwrap_or(u32::MAX);
        self.state = State::Selected(Selected {
            folder: name.clone(),
            read_only,
            msgs,
            recent,
            uid_validity,
            highest_modseq: snap_modseq,
            gone: Box::default(),
            keywords,
            saved: Vec::new(),
            rights,
            unclaimed: Vec::new(),
        });
        if let Some(q) = &params.qresync
            && q.uid_validity == uid_validity
        {
            // RFC 7162 §3.2.5.1: what changed since the client's mod-sequence.
            let last = uid_next.saturating_sub(1);
            let scope: Vec<(u32, u32)> = match &q.known_uids {
                Some(k) => k
                    .resolve(last)
                    .into_iter()
                    .filter(|&(a, _)| a <= last)
                    .map(|(a, b)| (a, b.min(last)))
                    .collect(),
                None if last > 0 => vec![(1, last)],
                None => Vec::new(),
            };
            let out = self.vanished_earlier(&name, &scope, q.modseq).await;
            self.queue(&out).await?;
            let mut i = 0;
            while i < usize::try_from(count).unwrap_or(0) {
                let mut out = Vec::new();
                if let State::Selected(sel) = &self.state
                    && let Some(m) = sel.msgs.get(i)
                    && m.modseq > q.modseq
                    && (q.known_uids.is_none() || in_ranges(&scope, m.uid))
                {
                    let body = self.flag_items(sel, m, true);
                    out.extend_from_slice(format!("* {} FETCH ({body})\r\n", i + 1).as_bytes());
                }
                self.work.turn(work::ITEM + out.len() as u64).await;
                self.queue(&out).await?;
                i += 1;
            }
        }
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
            let r = self.undecodable(&p, raw, &p.mailboxes.invalid_name);
            return self.send_mb(r, tag, &shown).await;
        };
        let ruled = !p.mailboxes.name_rules.is_empty();
        if op == FolderOp::Create && ruled {
            if name.ends_with(delim) {
                name.pop();
            }
        } else if op == FolderOp::Create {
            while name.len() > 1 && name.ends_with(delim) {
                name.pop();
            }
        }
        let new_name = match raw2 {
            None => None,
            Some(r) => match self.decode_name(r) {
                Some(n) => Some(n),
                None => {
                    let reply = self.undecodable(&p, r, &p.mailboxes.invalid_name);
                    return self.send_mb(reply, tag, &lossy(r)).await;
                }
            },
        };
        if op == FolderOp::Delete
            && name.is_empty()
            && let Some(r) = &p.mailboxes.delete_root
        {
            return self.send_mb(r, tag, &shown).await;
        }
        if op != FolderOp::Subscribe {
            let fault = self
                .name_fault(&p, &name)
                .or_else(|| new_name.as_ref().and_then(|n| self.name_fault(&p, n)));
            if let Some(r) = fault {
                return self.send_mb(r, tag, &shown).await;
            }
        }
        // The name a CREATE or RENAME would give a mailbox, and whether it is too long.
        let given = match op {
            FolderOp::Create => Some(&name),
            FolderOp::Rename => new_name.as_ref(),
            _ => None,
        };
        let lengths = p.mailboxes.name_lengths.as_ref().zip(given);
        if let Some((l, given)) = lengths
            && given.split(delim).any(|level| level.len() > l.level_max)
        {
            return self.send_mb(&l.level_reply, tag, &shown).await;
        }
        let too_long = lengths.filter(|(l, given)| given.len() > l.total_max);
        let too_long = too_long.map(|(l, _)| &l.total_reply);
        if let Some(to) = &new_name {
            if crate::store::same_folder(&name, to)
                && let Some(r) = &p.mailboxes.rename_same
            {
                return self.send_mb(r, tag, &shown).await;
            }
            if let Some(r) = &p.mailboxes.rename_under_self
                && to
                    .strip_prefix(name.as_str())
                    .is_some_and(|rest| rest.starts_with(delim))
            {
                return self.send_mb(r, tag, &shown).await;
            }
            if name.eq_ignore_ascii_case("INBOX")
                && let Some(r) = &p.mailboxes.rename_inbox
            {
                return self.send_mb(r, tag, &shown).await;
            }
        }
        if let Some(r) = too_long {
            return self.send_mb(r, tag, &shown).await;
        }
        // RFC 4314 §4: the rights of CREATE, DELETE, RENAME and SUBSCRIBE.
        let needed = match op {
            FolderOp::Create => self.parent_of(&name).await.map(|f| (f, "k")),
            FolderOp::Delete | FolderOp::Rename => Some((name.clone(), "x")),
            FolderOp::Subscribe => Some((name.clone(), "l")),
            FolderOp::Unsubscribe => None,
        };
        if let Some((folder, right)) = needed
            && !self.need_right(tag, &folder, &shown, right).await?
        {
            return Ok(());
        }
        if let Some(to) = &new_name
            && let Some(parent) = self.parent_of(to).await
            && !self.need_right(tag, &parent, &shown, "k").await?
        {
            return Ok(());
        }
        // The name a CREATE or RENAME would give a mailbox.
        let made = match op {
            FolderOp::Create => Some(&name),
            FolderOp::Rename => new_name.as_ref(),
            _ => None,
        };
        if let Some(made) = made {
            if made.is_empty() {
                let r = p
                    .mailboxes
                    .empty_name
                    .as_ref()
                    .unwrap_or(&p.mailboxes.invalid_name);
                return self.send_mb(r, tag, &shown).await;
            }
            if made
                .chars()
                .any(|c| p.mailboxes.forbidden_name_chars.contains(c))
            {
                return self.send_mb(&p.mailboxes.invalid_name, tag, &shown).await;
            }
        }
        let principal = self.principal();
        let now = self.env.now();
        let res = match (op, &new_name) {
            (FolderOp::Create, _) => store.create(&principal, &name, now).await,
            (FolderOp::Delete, _) => match store.delete(&principal, &name).await {
                Err(StoreError::HasChildren) if p.mailboxes.delete_parent_keeps_children => {
                    store.delete_keeping_children(&principal, &name).await
                }
                r => r,
            },
            (FolderOp::Rename, Some(to)) => store.rename(&principal, &name, to, now).await,
            (FolderOp::Rename, None) => Err(StoreError::InvalidName),
            (FolderOp::Subscribe, _) => store.subscribe(&principal, &name, true).await,
            (FolderOp::Unsubscribe, _) => match store.subscribe(&principal, &name, false).await {
                Err(StoreError::NoSuchFolder) if p.mailboxes.unsubscribe_missing_ok => Ok(()),
                r => r,
            },
        };
        match res {
            Ok(()) => {
                let selected_deleted = op == FolderOp::Delete
                    && self
                        .selected_folder()
                        .is_some_and(|(f, _)| crate::store::same_folder(&f, &name));
                if selected_deleted {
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
                self.send_mb(r, tag, &shown).await?;
                if let Some(g) = m.selected_gone.as_ref().filter(|_| selected_deleted) {
                    self.send_inner(&g.deleted, "*", Values::default()).await?;
                    self.flush().await?;
                    return Err(End(EndReason::PolicyClose));
                }
                Ok(())
            }
            Err(e) => {
                let missing = p
                    .mailboxes
                    .subscribe_missing
                    .as_ref()
                    .filter(|_| op == FolderOp::Subscribe && e == StoreError::NoSuchFolder);
                let exists = p
                    .mailboxes
                    .rename_target_exists
                    .as_ref()
                    .filter(|_| op == FolderOp::Rename && e == StoreError::AlreadyExists);
                let r = missing
                    .or(exists)
                    .unwrap_or_else(|| Self::store_reply(&p, &e));
                self.send_mb(r, tag, &shown).await
            }
        }
    }

    // -----------------------------------------------------------------------------------
    // Resynchronisation and expunge announcements
    // -----------------------------------------------------------------------------------

    /// Which of `uids` the mailbox no longer holds.
    async fn expunged_among(&mut self, folder: &str, uids: &[u32]) -> BTreeSet<u32> {
        let Some(present) = self.flags_now(folder).await else {
            return BTreeSet::new();
        };
        uids.iter()
            .copied()
            .filter(|u| !present.contains_key(u))
            .collect()
    }

    /// The flags every message of `folder` has now, which the client may not have been
    /// told yet.
    async fn flags_now(&mut self, folder: &str) -> Option<HashMap<u32, Flags>> {
        let handler = Arc::clone(&self.handler);
        let principal = self.principal();
        let metas = handler
            .mail_store()
            .messages(&principal, folder)
            .await
            .ok()?;
        self.work.turn(work::MESSAGE * metas.len() as u64).await;
        Some(metas.into_iter().map(|m| (m.uid, m.flags)).collect())
    }

    /// Whether the selected mailbox was deleted or renamed since it was opened, for a
    /// product which closes such a session.
    pub(super) async fn selected_is_gone(&mut self) -> bool {
        if self.p.mailboxes.selected_gone.is_none() {
            return false;
        }
        let State::Selected(sel) = &self.state else {
            return false;
        };
        let (folder, uid_validity) = (sel.folder.clone(), sel.uid_validity);
        // The counters of a mailbox are worked out from every message of it.
        self.work.turn(work::FLAG * sel.msgs.len() as u64).await;
        let handler = Arc::clone(&self.handler);
        match handler
            .mail_store()
            .status(&self.principal(), &folder)
            .await
        {
            Ok(s) => s.uid_validity != uid_validity,
            Err(e) => matches!(e, StoreError::NoSuchFolder | StoreError::NotSelectable),
        }
    }

    /// Whether the mailbox which was selected lives on under another name.
    pub(super) async fn selected_was_renamed(&mut self) -> bool {
        let State::Selected(sel) = &self.state else {
            return false;
        };
        let handler = Arc::clone(&self.handler);
        let store = handler.mail_store();
        let principal = self.principal();
        for f in store.folders(&principal).await.unwrap_or_default() {
            if let Ok(s) = store.status(&principal, &f.name).await
                && s.uid_validity == sel.uid_validity
            {
                return true;
            }
        }
        false
    }

    /// The result of a search in a mailbox which is gone, where there is nothing left to
    /// look into but what the session holds: `ALL` finds it, other keys nothing.
    async fn gone_search(&mut self, key: &SearchKey) -> Option<SearchOutcome> {
        if !self.selected_is_gone().await {
            return None;
        }
        let uids = match &self.state {
            State::Selected(sel) if *key == SearchKey::All => {
                sel.msgs.iter().map(|m| m.uid).collect()
            }
            _ => Vec::new(),
        };
        Some(SearchOutcome {
            uids,
            budget_exhausted: false,
        })
    }

    /// Ends a session whose selected mailbox is gone: what the command says of it, then the
    /// BYE.
    async fn close_gone(&mut self, tag: &str, at: GoneAt) -> R {
        let p = Arc::clone(&self.p);
        let Some(g) = &p.mailboxes.selected_gone else {
            return Ok(());
        };
        let last = match at {
            GoneAt::Look => &g.inconsistent,
            GoneAt::Refused => {
                self.send(&g.refused, tag, Values::default()).await?;
                &g.inconsistent
            }
            GoneAt::Close => {
                self.send_inner(&g.close, "*", Values::default()).await?;
                &g.inconsistent
            }
            GoneAt::Fetch => &g.fetch,
        };
        self.send_inner(last, "*", Values::default()).await?;
        self.flush().await?;
        Err(End(EndReason::PolicyClose))
    }

    /// FETCH in a mailbox which is gone: the first line has what the session knows without
    /// the mailbox.
    async fn fetch_gone(&mut self, uids: &[u32], items: &[FetchItem]) -> R {
        let p = Arc::clone(&self.p);
        let line = match (&self.state, uids.first()) {
            (State::Selected(sel), Some(&u)) => sel
                .seq_of(u)
                .and_then(|seq| Some((seq, sel.msgs.get(seq - 1)?)))
                .map(|(seq, m)| {
                    let mut line = format!("* {seq} FETCH (UID {u}");
                    if items.contains(&FetchItem::Flags) {
                        let flags = sel.flags_with_recent(m, &p.flags.order);
                        line.push_str(&format!(" FLAGS ({flags})"));
                    }
                    line.push_str(")\r\n");
                    line
                }),
            _ => None,
        };
        if let Some(line) = line {
            self.queue(line.as_bytes()).await?;
        }
        self.close_gone("*", GoneAt::Fetch).await
    }

    /// Removes `uids` from the view and queues `* n EXPUNGE` for each, in ascending order
    /// with numbers adjusted for the earlier removals (RFC 3501 §7.4.1).
    async fn announce_expunged(&mut self, uids: &[u32]) -> R {
        let mut out = Vec::new();
        let vanished = self.qresync;
        let per_line = self
            .p
            .condstore
            .as_ref()
            .map_or(1, |c| c.vanished_ranges_max);
        if let State::Selected(sel) = &mut self.state {
            let mut seqs: Vec<usize> = uids.iter().filter_map(|&u| sel.seq_of(u)).collect();
            seqs.sort_unstable();
            seqs.dedup();
            if vanished {
                // RFC 7162 §3.2.10: UIDs instead of message numbers once QRESYNC is enabled.
                let gone: Vec<u32> = seqs
                    .iter()
                    .filter_map(|s| sel.msgs.get(s - 1).map(|m| m.uid))
                    .collect();
                for chunk in to_ranges(&gone).chunks(per_line.max(1)) {
                    out.extend_from_slice(
                        format!("* VANISHED {}\r\n", format_ranges(chunk)).as_bytes(),
                    );
                }
            } else if self.p.syntax.expunge_order == ExpungeOrder::Descending {
                for s in seqs.iter().rev() {
                    out.extend_from_slice(format!("* {s} EXPUNGE\r\n").as_bytes());
                }
            } else {
                for (k, s) in seqs.iter().enumerate() {
                    out.extend_from_slice(
                        format!("* {} EXPUNGE\r\n", s.saturating_sub(k)).as_bytes(),
                    );
                }
            }
            let mut gone: Vec<u32> = uids.to_vec();
            gone.sort_unstable();
            sel.msgs.retain(|m| gone.binary_search(&m.uid).is_err());
            for uid in &gone {
                sel.gone.seen.remove(uid);
                sel.gone.read.remove(uid);
                sel.gone.replaced.remove(uid);
            }
            let recent = sel.recent.len();
            sel.recent.retain(|u| gone.binary_search(u).is_err());
            if self.p.syntax.recent_after_expunge && sel.recent.len() != recent {
                out.extend_from_slice(format!("* {} RECENT\r\n", sel.recent.len()).as_bytes());
            }
        }
        self.queue(&out).await
    }

    /// Announces changes made to the selected mailbox by other sessions.
    pub(super) async fn resync(&mut self) -> R {
        self.resync_with(true).await.map(|_| ())
    }

    /// The same, leaving expunges for later unless `expunges`. Returns the UIDs that arrived.
    pub(super) async fn resync_with(&mut self, expunges: bool) -> R<Vec<u32>> {
        let how = Sync {
            expunges,
            full: true,
            uid: false,
        };
        self.sync(how, BTreeMap::new()).await
    }

    /// The items of an unasked `FETCH` about a changed message.
    fn update_items(&self, sel: &Selected, m: &MessageMeta, uid: bool) -> String {
        if !(self.condstore && self.p.store.modseq_first) {
            return self.flag_items(sel, m, uid);
        }
        let fl = sel.flags_with_recent(m, &self.p.flags.order);
        let body = format!("MODSEQ ({}) FLAGS ({fl})", m.modseq);
        self.with_uid(body, m.uid, uid)
    }

    /// `body`, with the UID placed as the persona places it when `uid` is set.
    fn with_uid(&self, body: String, number: u32, uid: bool) -> String {
        match (uid, self.p.fetch.uid_placement) {
            (false, _) => body,
            (true, UidPlacement::First) => format!("UID {number} {body}"),
            (true, UidPlacement::Last) => format!("{body} UID {number}"),
        }
    }

    /// Reports what has happened to the selected mailbox since it was last looked at: the
    /// changed flags (under the message numbers the client knows) merged with `lines`, what
    /// the command itself has to say about messages, then the expunged messages and the new
    /// ones. Returns the UIDs that arrived.
    pub(super) async fn sync(
        &mut self,
        how: Sync,
        mut lines: BTreeMap<usize, String>,
    ) -> R<Vec<u32>> {
        let mut out = Vec::new();
        let queue_lines = |lines: &BTreeMap<usize, String>, out: &mut Vec<u8>| {
            for (seq, body) in lines {
                out.extend_from_slice(format!("* {seq} FETCH ({body})\r\n").as_bytes());
            }
        };
        let Some((folder, _)) = self.selected_folder() else {
            return Ok(Vec::new());
        };
        if self.selected_is_gone().await {
            queue_lines(&lines, &mut out);
            self.queue(&out).await?;
            self.close_gone("*", GoneAt::Look).await?;
        }
        let handler = Arc::clone(&self.handler);
        let principal = self.principal();
        let Ok(mut metas) = handler.mail_store().messages(&principal, &folder).await else {
            queue_lines(&lines, &mut out);
            self.queue(&out).await?;
            return Ok(Vec::new());
        };
        metas.sort_by_key(|m| m.uid);
        // What is looked at here is paid for; other sessions get their turns meanwhile.
        let flags: usize = metas.iter().map(|m| m.flags.len()).sum();
        let cost = work::MESSAGE * metas.len() as u64 + work::FLAG * flags as u64;
        self.work.turn(cost).await;
        let gone: Vec<u32> = match &self.state {
            State::Selected(sel) => sel
                .msgs
                .iter()
                .map(|m| m.uid)
                .filter(|u| metas.binary_search_by_key(u, |m| m.uid).is_err())
                .collect(),
            _ => return Ok(Vec::new()),
        };
        let mut changed: Vec<usize> = Vec::new();
        let mut new_uids = Vec::new();
        // A removed message which is not announced now may show the flags it went with;
        // one which is announced has nothing more said about it.
        if self.p.fetch.expunged.is_some() {
            for &u in &gone {
                if how.expunges {
                    if let State::Selected(sel) = &self.state
                        && let Some(seq) = sel.seq_of(u)
                    {
                        lines.remove(&seq);
                    }
                    continue;
                }
                let last = handler
                    .mail_store()
                    .expunged_state(&principal, &folder, u)
                    .await;
                if let State::Selected(sel) = &mut self.state
                    && sel.take_last(u, last)
                    && let Some(seq) = sel.seq_of(u)
                {
                    changed.push(seq);
                }
            }
        }
        if let State::Selected(sel) = &mut self.state {
            let max = sel.max_uid();
            for m in &metas {
                if let Some(seq) = sel.seq_of(m.uid)
                    && let Some(old) = sel.msgs.get_mut(seq - 1)
                {
                    old.modseq = m.modseq;
                    if !old.flags.shares(&m.flags) {
                        if old.flags != m.flags {
                            changed.push(seq);
                        }
                        // The view and the store go on holding one list.
                        old.flags = m.flags.clone();
                    }
                }
            }
            let new: Vec<MessageMeta> = metas.into_iter().filter(|m| m.uid > max).collect();
            new_uids = new.iter().map(|m| m.uid).collect();
            sel.msgs.extend(new);
        }
        let mut recent = None;
        if self.p.select.new_messages_recent && !self.rev2 {
            let (pending, read_only) = match &mut self.state {
                State::Selected(sel) => {
                    sel.unclaimed.extend(new_uids.iter().copied());
                    (!sel.unclaimed.is_empty(), sel.read_only)
                }
                _ => (false, true),
            };
            if how.full && pending {
                // What another session has been told about first is not recent here.
                let free = handler
                    .mail_store()
                    .open(&principal, &folder, !read_only)
                    .await
                    .map(|s| s.recent)
                    .unwrap_or_default();
                if let State::Selected(sel) = &mut self.state {
                    let before = sel.recent.len();
                    let claimed = std::mem::take(&mut sel.unclaimed);
                    let free: HashSet<u32> = free.into_iter().collect();
                    sel.recent
                        .extend(claimed.into_iter().filter(|u| free.contains(u)));
                    sel.recent.sort_unstable();
                    sel.recent.dedup();
                    if sel.recent.len() != before {
                        recent = Some(sel.recent.len());
                    }
                }
            }
        }
        out.extend(self.keyword_update(&[], &[]));
        let uid = how.uid || self.uid_in_updates();
        if let State::Selected(sel) = &self.state {
            for seq in changed {
                if let Some(m) = sel.msgs.get(seq - 1) {
                    lines
                        .entry(seq)
                        .or_insert_with(|| self.update_items(sel, m, uid));
                }
            }
        }
        queue_lines(&lines, &mut out);
        self.queue(&out).await?;
        if how.expunges && !gone.is_empty() {
            self.announce_expunged(&gone).await?;
        }
        let mut out = Vec::new();
        if !new_uids.is_empty()
            && let State::Selected(sel) = &self.state
        {
            out.extend_from_slice(format!("* {} EXISTS\r\n", sel.msgs.len()).as_bytes());
        }
        if let Some(n) = recent {
            out.extend_from_slice(format!("* {n} RECENT\r\n").as_bytes());
        }
        self.queue(&out).await?;
        Ok(new_uids)
    }

    // -----------------------------------------------------------------------------------
    // QUOTA (RFC 9208)
    // -----------------------------------------------------------------------------------

    /// `* QUOTA root (STORAGE used limit)` in units of 1024 octets.
    fn quota_line(&self, root: &str, used: u64, limit: u64) -> Vec<u8> {
        let mut out = b"* QUOTA ".to_vec();
        wire::string(&mut out, root.as_bytes(), self.string_style());
        let used_k = used.div_ceil(1024);
        out.extend_from_slice(format!(" (STORAGE {used_k} {})\r\n", limit / 1024).as_bytes());
        out
    }

    pub(super) async fn cmd_getquotaroot(&mut self, tag: &str, raw: &[u8]) -> R {
        let p = Arc::clone(&self.p);
        let shown = lossy(raw);
        let Some(q) = p.quota.as_ref() else {
            return self
                .send(&p.errors.unknown_command, tag, Values::default())
                .await;
        };
        let Some(name) = self.decode_name(raw) else {
            let r = self.undecodable(&p, raw, &p.errors.no_such_mailbox);
            return self.send_mb(r, tag, &shown).await;
        };
        let handler = Arc::clone(&self.handler);
        let store = handler.mail_store();
        let principal = self.principal();
        if let Err(e) = store.status(&principal, &name).await {
            return self.send_mb(Self::store_reply(&p, &e), tag, &shown).await;
        }
        let quota = store.storage_quota(&principal).await;
        let st = self.string_style();
        let mut out = b"* QUOTAROOT ".to_vec();
        wire::mailbox(
            &mut out,
            &self.wire_name(&name),
            p.syntax.mailbox_quoting,
            st,
        );
        if quota.is_some() {
            out.push(b' ');
            wire::string(&mut out, q.root.as_bytes(), st);
        }
        out.extend_from_slice(b"\r\n");
        if let Some((used, limit)) = quota {
            out.extend_from_slice(&self.quota_line(&q.root, used, limit));
        }
        self.queue(&out).await?;
        self.send_mb(&q.ok, tag, &shown).await
    }

    pub(super) async fn cmd_getquota(&mut self, tag: &str, root: &[u8]) -> R {
        let p = Arc::clone(&self.p);
        let Some(q) = p.quota.as_ref() else {
            return self
                .send(&p.errors.unknown_command, tag, Values::default())
                .await;
        };
        let handler = Arc::clone(&self.handler);
        let principal = self.principal();
        let quota = handler.mail_store().storage_quota(&principal).await;
        match quota {
            Some((used, limit)) if root == q.root.as_bytes() => {
                let out = self.quota_line(&q.root, used, limit);
                self.queue(&out).await?;
                self.send(
                    &q.ok,
                    tag,
                    Values {
                        used: Some(used.div_ceil(1024)),
                        quota: Some(limit / 1024),
                        ..Values::default()
                    },
                )
                .await
            }
            _ => {
                self.send(
                    &q.no_such_root,
                    tag,
                    Values {
                        arg: Some(&lossy(root)),
                        ..Values::default()
                    },
                )
                .await
            }
        }
    }

    pub(super) async fn cmd_setquota(
        &mut self,
        tag: &str,
        root: &[u8],
        limits: &[(String, u64)],
    ) -> R {
        let p = Arc::clone(&self.p);
        let Some(q) = p.quota.as_ref() else {
            return self
                .send(&p.errors.unknown_command, tag, Values::default())
                .await;
        };
        let detail: Vec<String> = limits.iter().map(|(r, n)| format!("{r} {n}")).collect();
        self.anomaly(
            AnomalyKind::QuotaChangeAttempt,
            format!("SETQUOTA {:?} ({})", lossy(root), detail.join(" ")),
            None,
        );
        self.send(
            &q.set_refused,
            tag,
            Values {
                arg: Some(&lossy(root)),
                ..Values::default()
            },
        )
        .await
    }

    // -----------------------------------------------------------------------------------
    // CLOSE / UNSELECT / EXPUNGE
    // -----------------------------------------------------------------------------------

    pub(super) async fn cmd_close(&mut self, tag: &str, expunge: bool) -> R {
        let p = Arc::clone(&self.p);
        if expunge && self.selected_is_gone().await {
            return self.close_gone(tag, GoneAt::Close).await;
        }
        if let Some((folder, read_only)) = self.selected_folder()
            && expunge
            && !read_only
            && self.selected_rights().has('e')
        {
            let handler = Arc::clone(&self.handler);
            let principal = self.principal();
            self.charge_selected().await;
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
            let r = p
                .replies
                .expunge_read_only
                .as_ref()
                .unwrap_or(&p.errors.read_only);
            return self.send(r, tag, Values::default()).await;
        }
        let rights = self.selected_rights();
        if !rights.has('e') {
            return self.send_mb(Self::denial(&p, rights), tag, &folder).await;
        }
        if self.selected_is_gone().await {
            return self.close_gone(tag, GoneAt::Refused).await;
        }
        let only: Option<Vec<u32>> = match (&set, &self.state) {
            (Some(s), State::Selected(sel)) => Some(sel.resolve(s, true).unwrap_or_default()),
            _ => None,
        };
        let handler = Arc::clone(&self.handler);
        let principal = self.principal();
        self.charge_selected().await;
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
        self.resync().await?;
        if !gone.is_empty() {
            self.event(MailboxEventKind::Expunged {
                folder,
                uids: uid_ranges(&gone, EVENT_RANGES),
            });
        }
        // RFC 7162 §3.2.7: the new HIGHESTMODSEQ after a removal, once QRESYNC is enabled.
        if self.qresync
            && !gone.is_empty()
            && let Some(r) = p.condstore.as_ref().and_then(|c| c.expunge_ok.as_ref())
            && let Some((folder, _)) = self.selected_folder()
            && let Ok(s) = handler.mail_store().status(&principal, &folder).await
        {
            let v = Values {
                modseq: Some(s.highest_modseq),
                ..Values::default()
            };
            return self.send(r, tag, v).await;
        }
        self.send(&p.replies.expunge_ok, tag, Values::default())
            .await
    }

    // -----------------------------------------------------------------------------------
    // SEARCH
    // -----------------------------------------------------------------------------------

    /// The selected folder, and `key` with everything relative to this session resolved.
    /// Each such key is worked out over the whole mailbox: the work is paid for first, and
    /// the UID ranges written out are bounded.
    async fn resolve_key(&mut self, key: SearchKey) -> Resolved {
        let State::Selected(sel) = &self.state else {
            return Resolved::Unselected;
        };
        let cost = key
            .relative_keys()
            .saturating_mul(work::ITEM + sel.msgs.len() as u64);
        if !self.work.charge(cost).await {
            return Resolved::TooCostly;
        }
        let State::Selected(sel) = &self.state else {
            return Resolved::Unselected;
        };
        let recent = to_ranges(&sel.recent);
        let now = MailDate::from_system(self.env.now(), 0).unix;
        let seeded = self.seeded_save_date();
        // The messages whose arrival or save time passes.
        let uids_where = |pass: &dyn Fn(&MessageMeta) -> bool| {
            let uids: Vec<u32> = sel.msgs.iter().filter(|m| pass(m)).map(|m| m.uid).collect();
            SearchKey::Uids(to_ranges(&uids))
        };
        let age = |m: &MessageMeta| u64::try_from(now.saturating_sub(m.internal_date.unix));
        let saved_day = |m: &MessageMeta| {
            let d = m.saved.or(seeded).unwrap_or(m.internal_date);
            d.unix
                .saturating_add(i64::from(d.offset_minutes) * 60)
                .div_euclid(86_400)
        };
        let written = Cell::new(0usize);
        let resolved = key.map_relative(&|k| {
            if k.relative() && written.get() > RESOLVED_RANGES_MAX {
                return Some(SearchKey::Uids(Vec::new()));
            }
            let found = match k {
                SearchKey::Seq(set) => SearchKey::Uids(sel.seq_to_uid_ranges(set)),
                SearchKey::UidSet(set) => SearchKey::Uids(sel.uid_ranges(set)),
                SearchKey::Recent => SearchKey::Uids(recent.clone()),
                SearchKey::New => {
                    SearchKey::And(vec![SearchKey::Uids(recent.clone()), SearchKey::Unseen])
                }
                SearchKey::Old => SearchKey::Not(Box::new(SearchKey::Uids(recent.clone()))),
                SearchKey::Older(n) => uids_where(&|m| age(m).is_ok_and(|a| a >= *n)),
                SearchKey::Younger(n) => uids_where(&|m| age(m).map_or(true, |a| a <= *n)),
                SearchKey::SavedBefore(d) => uids_where(&|m| saved_day(m) < *d),
                SearchKey::SavedOn(d) => uids_where(&|m| saved_day(m) == *d),
                SearchKey::SavedSince(d) => uids_where(&|m| saved_day(m) >= *d),
                _ => return None,
            };
            written.set(written.get().saturating_add(found.range_count()));
            Some(found)
        });
        if written.get() > RESOLVED_RANGES_MAX {
            return Resolved::TooCostly;
        }
        Resolved::Key(sel.folder.clone(), resolved)
    }

    /// The bounds of one SEARCH, after the work of looking at the whole mailbox.
    async fn search_limits(&mut self) -> SearchLimits {
        let messages = match &self.state {
            State::Selected(sel) => sel.msgs.len() as u64,
            _ => 0,
        };
        self.work.turn(work::MESSAGE * messages).await;
        let l = &self.p.limits;
        SearchLimits {
            scan_bytes: l.search_scan_bytes_max,
            work: self.work.left(),
            mime_depth: l.mime_depth_max,
            mime_parts: l.mime_parts_max,
            dateless_sent_at_epoch: self.p.search.dateless_sent_at_epoch,
        }
    }

    /// When the persona says the messages it did not see arrive were saved.
    fn seeded_save_date(&self) -> Option<MailDate> {
        let text = self.p.fetch.seeded_save_date.as_deref()?;
        parser::parse_date_time(text)
    }

    /// What the user may do with the selected mailbox.
    fn selected_rights(&self) -> Rights {
        match &self.state {
            State::Selected(sel) => sel.rights,
            _ => Rights::ALL,
        }
    }

    /// The saved search result exists for this session (RFC 5182, part of IMAP4rev2).
    pub(super) fn searchres(&self) -> bool {
        self.rev2 || self.has_cap("SEARCHRES")
    }

    /// UIDs of the messages with these sequence numbers.
    fn uids_of(&self, numbers: &[u32]) -> Vec<u32> {
        let State::Selected(sel) = &self.state else {
            return Vec::new();
        };
        numbers
            .iter()
            .filter_map(|&n| {
                let i = usize::try_from(n).ok()?.checked_sub(1)?;
                sel.msgs.get(i).map(|m| m.uid)
            })
            .collect()
    }

    fn save_result(&mut self, uids: Vec<u32>) {
        if let State::Selected(sel) = &mut self.state {
            sel.saved = uids;
        }
    }

    pub(super) async fn cmd_search(
        &mut self,
        tag: &str,
        uid: bool,
        charset: Option<String>,
        key: SearchKey,
        raw: Vec<u8>,
        ret: Option<Vec<String>>,
    ) -> R {
        let p = Arc::clone(&self.p);
        let save = ret.as_ref().is_some_and(|r| r.iter().any(|o| o == "SAVE"));
        let esearch_refused = ret
            .as_ref()
            .is_some_and(|_| !(self.has_cap("ESEARCH") || self.rev2) || save && !self.searchres());
        // RFC 9051 §6.4.4: an IMAP4rev2 session always gets ESEARCH (ALL by default).
        let ret = match ret {
            None if self.rev2 => Some(Vec::new()),
            r => r,
        };
        let modseq_key = uses_modseq(&key);
        if esearch_refused || modseq_key && !self.enable_condstore() {
            return self
                .send(&p.errors.syntax_error, tag, Values::default())
                .await;
        }
        // RFC 6855 §3: no CHARSET once UTF8=ACCEPT is enabled.
        if charset.is_some() && self.utf8_accept {
            return self
                .send(&p.errors.syntax_error, tag, Values::default())
                .await;
        }
        if let Some(cs) = &charset
            && !Self::charset_taken(&p, cs)
        {
            // RFC 5182 §2.1: a refused SEARCH with SAVE leaves an empty result.
            if save {
                self.save_result(Vec::new());
            }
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
        let Some(key) = Self::as_utf8(&p, key, charset.as_deref()) else {
            if save {
                self.save_result(Vec::new());
            }
            let r = p.search.invalid_key.as_ref();
            return self
                .send(r.unwrap_or(&p.errors.syntax_error), tag, Values::default())
                .await;
        };
        self.announce_modseq().await?;
        let criteria = criteria_text(&key);
        let (folder, resolved) = match self.resolve_key(key).await {
            Resolved::Key(folder, resolved) => (folder, resolved),
            Resolved::Unselected => {
                return self
                    .send(&p.errors.needs_selected, tag, Values::default())
                    .await;
            }
            Resolved::TooCostly => {
                if save {
                    self.save_result(Vec::new());
                }
                return self.work_refused(tag).await;
            }
        };
        let limits = self.search_limits().await;
        let mut keywords = Vec::new();
        resolved.keywords(&mut keywords, SEARCH_KEYWORDS_MAX);
        let handler = Arc::clone(&self.handler);
        let principal = self.principal();
        let outcome = match match self.gone_search(&resolved).await {
            Some(o) => Ok(o),
            None => {
                handler
                    .mail_store()
                    .search(&principal, &folder, &resolved, limits)
                    .await
            }
        } {
            Ok(o) => o,
            Err(e) => {
                if save {
                    self.save_result(Vec::new());
                }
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
        if save {
            // RFC 5182 §2.4: with MIN or MAX and no ALL or COUNT, only those are kept.
            let asked = |o: &str| ret.iter().flatten().any(|x| x == o);
            let ends = !(asked("ALL") || asked("COUNT")) && (asked("MIN") || asked("MAX"));
            let kept: Vec<u32> = if ends {
                let min = nums.first().filter(|_| asked("MIN"));
                let max = nums.last().filter(|_| asked("MAX"));
                min.into_iter().chain(max).copied().collect()
            } else {
                nums.clone()
            };
            self.save_result(if uid { kept } else { self.uids_of(&kept) });
        }
        if modseq_key {
            self.refresh_modseqs().await;
        }
        // RFC 4731 §3.2: with only MIN and MAX asked, the MODSEQ is that of the messages
        // returned; otherwise the highest of every match.
        let ends_only = ret
            .as_ref()
            .is_some_and(|r| !r.is_empty() && r.iter().all(|o| o == "MIN" || o == "MAX"));
        let counted: Vec<u32> = if ends_only {
            let asked = |o: &str| ret.iter().flatten().any(|x| x == o);
            let min = nums.first().filter(|_| asked("MIN"));
            let max = nums.last().filter(|_| asked("MAX"));
            min.into_iter().chain(max).copied().collect()
        } else {
            nums.clone()
        };
        let highest = match &self.state {
            State::Selected(sel) if modseq_key => counted
                .iter()
                .filter_map(|&n| {
                    let seq = if uid { sel.seq_of(n)? } else { n as usize };
                    sel.msgs.get(seq.checked_sub(1)?)
                })
                .map(|m| m.modseq)
                .max(),
            _ => None,
        };
        let mut line;
        // RFC 5182: SAVE alone asks for no response at all.
        let silent = ret
            .as_ref()
            .is_some_and(|r| !r.is_empty() && r.iter().all(|o| o == "SAVE"));
        if let Some(opts) = &ret {
            // RFC 4731: one ESEARCH response, also when nothing matches.
            let asked: Vec<String> = if opts.is_empty() {
                vec!["ALL".to_owned()]
            } else {
                opts.clone()
            };
            let order: Vec<String> = match &p.search.esearch_order {
                Some(o) => o.iter().filter(|x| asked.contains(x)).cloned().collect(),
                None => asked,
            };
            line = format!("* ESEARCH (TAG \"{tag}\")");
            if uid {
                line.push_str(" UID");
            }
            for o in &order {
                match o.as_str() {
                    "MIN" => {
                        if let Some(n) = nums.first() {
                            line.push_str(&format!(" MIN {n}"));
                        }
                    }
                    "MAX" => {
                        if let Some(n) = nums.last() {
                            line.push_str(&format!(" MAX {n}"));
                        }
                    }
                    "COUNT" => line.push_str(&format!(" COUNT {}", nums.len())),
                    "ALL" if !nums.is_empty() => {
                        line.push_str(" ALL ");
                        line.push_str(&format_ranges(&to_ranges(&nums)));
                    }
                    // SAVE adds nothing to the response.
                    _ => {}
                }
            }
            if let Some(h) = highest {
                line.push_str(&format!(" MODSEQ {h}"));
            }
        } else {
            line = String::from("* SEARCH");
            for n in &nums {
                line.push(' ');
                line.push_str(&n.to_string());
            }
            if nums.is_empty() && p.search.empty_trailing_space {
                line.push(' ');
            }
            if let Some(h) = highest {
                line.push_str(&format!(" (MODSEQ {h})"));
            }
        }
        line.push_str("\r\n");
        if !silent {
            self.queue(line.as_bytes()).await?;
        }
        self.event(MailboxEventKind::Search {
            folder,
            criteria,
            raw: super::capped(&raw),
            matches: u32::try_from(nums.len()).unwrap_or(u32::MAX),
            budget_exhausted: outcome.budget_exhausted,
        });
        self.keywords_named(&keywords).await?;
        self.sync(Sync::quick(uid), BTreeMap::new()).await?;
        self.send(&p.search.ok, tag, Values::default()).await
    }

    // -----------------------------------------------------------------------------------
    // SORT and THREAD (RFC 5256)
    // -----------------------------------------------------------------------------------

    pub(super) async fn cmd_sort(
        &mut self,
        tag: &str,
        uid: bool,
        order: Ordering,
        charset: String,
        key: SearchKey,
        raw: Vec<u8>,
    ) -> R {
        let p = Arc::clone(&self.p);
        let Some(texts) = &p.sort else {
            return self
                .send(&p.errors.unknown_command, tag, Values::default())
                .await;
        };
        if !Self::charset_taken(&p, &charset) {
            return self
                .send(
                    &p.search.bad_charset,
                    tag,
                    Values {
                        arg: Some(&charset),
                        ..Values::default()
                    },
                )
                .await;
        }
        let modseq_key = uses_modseq(&key);
        if modseq_key && !self.enable_condstore() {
            return self
                .send(&p.errors.syntax_error, tag, Values::default())
                .await;
        }
        let Some(key) = Self::as_utf8(&p, key, Some(&charset)) else {
            let r = p.search.invalid_key.as_ref();
            return self
                .send(r.unwrap_or(&p.errors.syntax_error), tag, Values::default())
                .await;
        };
        self.announce_modseq().await?;
        let criteria = criteria_text(&key);
        let (folder, resolved) = match self.resolve_key(key).await {
            Resolved::Key(folder, resolved) => (folder, resolved),
            Resolved::Unselected => {
                return self
                    .send(&p.errors.needs_selected, tag, Values::default())
                    .await;
            }
            Resolved::TooCostly => return self.work_refused(tag).await,
        };
        let limits = self.search_limits().await;
        let mut keywords = Vec::new();
        resolved.keywords(&mut keywords, SEARCH_KEYWORDS_MAX);
        let handler = Arc::clone(&self.handler);
        let principal = self.principal();
        let found = match self.gone_search(&resolved).await {
            Some(o) => Ok(o),
            None => {
                handler
                    .mail_store()
                    .search(&principal, &folder, &resolved, limits)
                    .await
            }
        };
        let outcome = match found {
            Ok(o) => o,
            Err(e) => {
                return self
                    .send(Self::store_reply(&p, &e), tag, Values::default())
                    .await;
            }
        };
        if modseq_key {
            self.refresh_modseqs().await;
        }
        let mut matched: Vec<(u32, MessageMeta)> = match &self.state {
            State::Selected(sel) => outcome
                .uids
                .iter()
                .filter_map(|&u| {
                    let seq = sel.seq_of(u)?;
                    let meta = sel.msgs.get(seq.checked_sub(1)?)?.clone();
                    Some((u32::try_from(seq).ok()?, meta))
                })
                .collect(),
            _ => Vec::new(),
        };
        matched.sort_unstable_by_key(|(seq, _)| *seq);
        matched.dedup_by_key(|(seq, _)| *seq);
        let mut exhausted = outcome.budget_exhausted || matched.len() > p.limits.sort_messages_max;
        matched.truncate(p.limits.sort_messages_max);
        let highest = matched.iter().map(|(_, m)| m.modseq).max();

        // Arrival time and size need no header.
        let need_header = match &order {
            Ordering::Sort(c, _) => c
                .iter()
                .any(|c| !matches!(c.key, SortKey::Arrival | SortKey::Size)),
            _ => true,
        };
        let mime = MimeLimits {
            depth: p.limits.mime_depth_max,
            parts: p.limits.mime_parts_max,
            keep_close_break: false,
            global_is_basic: p.fetch.structure.message_global_basic,
            header_ends_at_blank_line: p.fetch.structure.header_ends_at_blank_line,
        };
        let mut read: u64 = 0;
        let mut entries = Vec::with_capacity(matched.len());
        for (seq, meta) in &matched {
            let mut header = Bytes::new();
            if need_header {
                let want = meta.size.min(p.limits.sort_header_bytes_max);
                read = read.saturating_add(want);
                if read > p.limits.search_scan_bytes_max
                    || !self.work.charge(work::MESSAGE.saturating_add(want)).await
                {
                    exhausted = true;
                    break;
                }
                header = match handler
                    .mail_store()
                    .read(&principal, &folder, meta.uid, 0..want)
                    .await
                {
                    Ok(b) => b,
                    Err(e) => {
                        return self
                            .send(Self::store_reply(&p, &e), tag, Values::default())
                            .await;
                    }
                };
            }
            entries.push(Entry::read(
                if uid { meta.uid } else { *seq },
                *seq,
                meta.internal_date.unix,
                meta.size,
                header_of(&header),
                mime,
                p.fetch.envelope.missing_mailbox.as_deref().unwrap_or(""),
            ));
        }
        let matches = u32::try_from(entries.len()).unwrap_or(u32::MAX);
        let sorting = matches!(order, Ordering::Sort(..));
        let empty_thread_space = p.sort.as_ref().is_some_and(|s| s.empty_thread_space);
        let owned_tag = tag.to_owned();
        // Ordering the matches takes a moment of its own: it runs where it keeps no other
        // session waiting.
        let order_them = move || match order {
            Ordering::Sort(criteria, ret) => {
                let sorted = sortthread::sort(&mut entries, &criteria);
                let modseq = highest.filter(|_| modseq_key && !sorted.is_empty());
                match &ret {
                    Some(opts) => esort_line(&owned_tag, uid, opts, &sorted, modseq),
                    None => {
                        let mut line = String::from("* SORT");
                        for n in &sorted {
                            line.push(' ');
                            line.push_str(&n.to_string());
                        }
                        // RFC 7162 §3.1.6.
                        if let Some(h) = modseq {
                            line.push_str(&format!(" (MODSEQ {h})"));
                        }
                        line
                    }
                }
            }
            Ordering::References | Ordering::Refs | Ordering::OrderedSubject => {
                let threads = match order {
                    Ordering::References => sortthread::references(&entries),
                    Ordering::Refs => sortthread::refs(&entries),
                    _ => sortthread::ordered_subject(&entries),
                };
                let mut line = String::from("* THREAD");
                if !threads.is_empty() || empty_thread_space {
                    line.push(' ');
                    line.push_str(&threads);
                }
                line
            }
        };
        let Ok(mut line) = tokio::task::spawn_blocking(order_them).await else {
            return self
                .send(&p.errors.server_failure, tag, Values::default())
                .await;
        };
        let ok = if sorting {
            &texts.sort_ok
        } else {
            &texts.thread_ok
        };
        line.push_str("\r\n");
        self.queue(line.as_bytes()).await?;
        self.event(MailboxEventKind::Search {
            folder,
            criteria,
            raw: super::capped(&raw),
            matches,
            budget_exhausted: exhausted,
        });
        if self.selected_is_gone().await {
            return self.close_gone(tag, GoneAt::Refused).await;
        }
        self.keywords_named(&keywords).await?;
        self.sync(Sync::quick(uid), BTreeMap::new()).await?;
        self.send(ok, tag, Values::default()).await
    }

    /// The work of taking up each of the messages `uids` of the selected mailbox with all
    /// its flags, and `named` flags more.
    fn message_costs(&self, uids: &[u32], named: usize) -> u64 {
        let State::Selected(sel) = &self.state else {
            return 0;
        };
        let flags: usize = uids
            .iter()
            .filter_map(|&u| sel.seq_of(u).and_then(|s| sel.msgs.get(s - 1)))
            .map(|m| m.flags.len())
            .sum();
        let messages = uids.len() as u64;
        let flags = flags as u64 + messages.saturating_mul(named as u64);
        work::MESSAGE * messages + work::FLAG.saturating_mul(flags)
    }

    /// Pays for a step which looks at every message of the selected mailbox and its flags.
    async fn charge_selected(&mut self) {
        let cost = match &self.state {
            State::Selected(sel) => {
                let flags: usize = sel.msgs.iter().map(|m| m.flags.len()).sum();
                work::MESSAGE * sel.msgs.len() as u64 + work::FLAG * flags as u64
            }
            _ => 0,
        };
        self.work.turn(cost).await;
    }

    /// The answer to a command which spent its work budget.
    pub(super) async fn work_refused(&mut self, tag: &str) -> R {
        let p = Arc::clone(&self.p);
        let detail = format!("{} units of work spent", p.limits.command_work_max);
        self.anomaly(AnomalyKind::WorkBudgetSpent, detail, None);
        self.send(&p.errors.server_failure, tag, Values::default())
            .await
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
        changed_since: Option<u64>,
        vanished: bool,
    ) -> R {
        let p = Arc::clone(&self.p);
        if (changed_since.is_some() || items.contains(&FetchItem::Modseq))
            && !self.enable_condstore()
            || vanished && (!uid || changed_since.is_none() || !self.qresync)
        {
            return self
                .send(&p.errors.syntax_error, tag, Values::default())
                .await;
        }
        self.announce_modseq().await?;
        self.refresh_modseqs().await;
        let (folder, read_only, mut uids) = match &self.state {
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
        if let (Some(cs), State::Selected(sel)) = (changed_since, &self.state) {
            uids.retain(|u| {
                sel.seq_of(*u)
                    .and_then(|s| sel.msgs.get(s - 1))
                    .is_some_and(|m| m.modseq > cs)
            });
        }
        if let (Some(cs), true) = (changed_since, vanished) {
            let scope = match &self.state {
                State::Selected(sel) => sel.uid_ranges(set),
                _ => Vec::new(),
            };
            let out = self.vanished_earlier(&folder, &scope, cs).await;
            self.queue(&out).await?;
        }
        if (changed_since.is_some()
            || self.condstore && p.fetch.modseq_with_flags && items.contains(&FetchItem::Flags))
            && !items.contains(&FetchItem::Modseq)
        {
            items.push(FetchItem::Modseq);
        }
        if p.fetch.repeated_items_once {
            once_each(&mut items);
        }
        if uid {
            match p.fetch.uid_placement {
                // First even where the client named it elsewhere.
                UidPlacement::First => {
                    items.retain(|i| *i != FetchItem::Uid);
                    items.insert(0, FetchItem::Uid);
                }
                UidPlacement::Last if !items.contains(&FetchItem::Uid) => {
                    items.push(FetchItem::Uid);
                }
                UidPlacement::Last => {}
            }
        }
        // Some products write the cheap items before the others, each group as asked.
        if !p.fetch.items_ahead.is_empty() {
            items.sort_by_cached_key(|i| {
                let name = item_keyword(i);
                !p.fetch
                    .items_ahead
                    .iter()
                    .any(|a| a.eq_ignore_ascii_case(name))
            });
        }
        let needs_raw = items.iter().any(|i| {
            !matches!(
                i,
                FetchItem::Uid
                    | FetchItem::Flags
                    | FetchItem::InternalDate
                    | FetchItem::Rfc822Size
                    | FetchItem::Modseq
                    | FetchItem::SaveDate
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
            // The whole message too, where the parts inside it are decoded.
            FetchItem::Binary { part, .. } | FetchItem::BinarySize(part) => {
                !part.is_empty() || p.fetch.binary_sections
            }
            FetchItem::BinarySection { .. } => true,
            FetchItem::Preview | FetchItem::PreviewAs { .. } => true,
            _ => false,
        });
        if items.iter().any(|i| {
            matches!(
                i,
                FetchItem::Binary { .. }
                    | FetchItem::BinarySize(_)
                    | FetchItem::BinarySection { .. }
            )
        }) && !(self.has_cap("BINARY") || self.rev2)
        {
            return self
                .send(&p.errors.syntax_error, tag, Values::default())
                .await;
        }
        let mut unknown_cte = false;
        let sets_seen = !read_only
            && self.selected_rights().has('s')
            && items.iter().any(|i| {
                matches!(
                    i,
                    FetchItem::Rfc822
                        | FetchItem::Rfc822Text
                        | FetchItem::Section { peek: false, .. }
                        | FetchItem::Binary { peek: false, .. }
                        | FetchItem::BinarySection { peek: false, .. }
                )
            });
        if self.selected_is_gone().await {
            return self.fetch_gone(&uids, &items).await;
        }
        let handler = Arc::clone(&self.handler);
        let store = handler.mail_store();
        let principal = self.principal();
        // FLAGS are answered as the store has them; what the client was last told stays
        // in the view until the command has said what it asked for, and then it hears of
        // the change.
        let mut now = self.flags_now(&folder).await;
        // Messages of the view which another session has removed.
        let expunged: BTreeSet<u32> = match (&p.fetch.expunged, &now, &self.state) {
            (Some(_), Some(now), State::Selected(sel)) => uids
                .iter()
                .copied()
                .filter(|u| !now.contains_key(u) && !sel.gone.replaced.contains(u))
                .collect(),
            _ => BTreeSet::new(),
        };
        let expunged_modseq = match expunged.is_empty() {
            true => 0,
            false => store
                .status(&principal, &folder)
                .await
                .map_or(0, |s| s.highest_modseq),
        };
        let mut needed_expunged = false;
        let mut implicit: Vec<u32> = Vec::new();
        // The mod-sequences from before `\Seen` was set, for a product which reports the new
        // ones on their own.
        let modseq_after = p.fetch.implicit_seen_modseq_after && self.condstore;
        let mut old_modseq: BTreeMap<u32, u64> = BTreeMap::new();
        if sets_seen {
            let unseen: Vec<u32> = match &self.state {
                State::Selected(sel) => uids
                    .iter()
                    .copied()
                    .filter(|u| {
                        !expunged.contains(u)
                            && sel
                                .seq_of(*u)
                                .and_then(|s| sel.msgs.get(s - 1))
                                .is_some_and(|m| {
                                    let flags = now.as_ref().and_then(|n| n.get(u));
                                    !flags
                                        .unwrap_or(&m.flags)
                                        .iter()
                                        .any(|f| f.eq_ignore_ascii_case("\\Seen"))
                                })
                    })
                    .collect(),
                _ => Vec::new(),
            };
            if modseq_after && let State::Selected(sel) = &self.state {
                old_modseq = unseen
                    .iter()
                    .filter_map(|&u| {
                        let m = sel.msgs.get(sel.seq_of(u)?.checked_sub(1)?)?;
                        Some((u, m.modseq))
                    })
                    .collect();
            }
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
                        // A message changed elsewhere stays as the client knows it, so
                        // that the change is told.
                        let had = now.as_mut().and_then(|n| n.insert(*u, f.clone()));
                        if let Some(s) = sel.seq_of(*u)
                            && let Some(m) = sel.msgs.get_mut(s - 1)
                            && had.is_none_or(|had| had == m.flags)
                        {
                            m.flags = f.clone();
                        }
                    }
                }
                implicit = unseen;
                implicit.sort_unstable();
                self.refresh_modseqs().await;
            }
        }
        let style = self.fetch_style();
        let lim = self.mime_limits();
        let leaf_one = p.fetch.structure.leaf_part_one_is_itself;
        let st = style.strings;
        let flags_requested = items.contains(&FetchItem::Flags);
        // How many items are written ahead of the others.
        let ahead = items
            .iter()
            .take_while(|i| {
                let name = item_keyword(i);
                p.fetch
                    .items_ahead
                    .iter()
                    .any(|a| a.eq_ignore_ascii_case(name))
            })
            .count();
        let mut content_bytes = 0u64;
        let mut full = 0u32;
        let mut count = 0u32;
        let mut read_uids: Vec<u32> = Vec::with_capacity(uids.len());
        // Copies of a message share their octets: what was worked out for one serves the
        // others.
        let mut trees: ByOctets<(), Arc<Part>> = ByOctets::new(MESSAGES_REMEMBERED);
        let mut previews: ByOctets<(), Arc<str>> = ByOctets::new(MESSAGES_REMEMBERED);
        let mut sizes: ByOctets<Vec<u32>, Option<usize>> = ByOctets::new(SIZES_REMEMBERED);
        // ENVELOPE (`None`) and BODY or BODYSTRUCTURE as written for large messages.
        let mut described: ByOctets<Option<bool>, Bytes> = ByOctets::new(DESCRIPTIONS_REMEMBERED);
        let scan_max = p.limits.preview_scan_bytes_max;
        // The work budget ran out before every message was answered for.
        let mut cut = false;
        // A reply which shows flags comes after the announcing of the keywords other
        // sessions have brought to the mailbox (captured: `r4-pending-fetch`).
        let mut about_to_show: Vec<String> = Vec::new();
        if flags_requested && let (Some(now), State::Selected(sel)) = (&now, &self.state) {
            let mut met: HashSet<&str> = HashSet::new();
            for m in &sel.msgs {
                if let Some(flags) = now.get(&m.uid)
                    && !flags.shares(&m.flags)
                {
                    about_to_show.extend(
                        flags
                            .iter()
                            .filter(|f| !f.starts_with('\\') && met.insert(f.as_str()))
                            .cloned(),
                    );
                }
            }
        }
        if !about_to_show.is_empty() {
            let lines = self.keyword_update(&[], &about_to_show);
            self.queue(&lines).await?;
        }
        for &u in &uids {
            let (seq, mut meta, flags) = match &self.state {
                State::Selected(sel) => {
                    match sel.seq_of(u).and_then(|s| Some((s, sel.msgs.get(s - 1)?))) {
                        Some((s, m)) => {
                            let mut m = m.clone();
                            if let Some(flags) = now.as_ref().and_then(|n| n.get(&u)) {
                                m.flags = flags.clone();
                            }
                            let shown = sel.flags_with_recent(&m, &p.flags.order);
                            (s, m, shown)
                        }
                        None => continue,
                    }
                }
                _ => break,
            };
            let cost = work::MESSAGE + work::FLAG * meta.flags.len() as u64;
            if !self.work.charge(cost).await {
                cut = true;
                break;
            }
            let replaced =
                matches!(&self.state, State::Selected(s) if s.gone.replaced.contains(&u));
            if let Some(e) = p
                .fetch
                .expunged
                .as_ref()
                .filter(|_| replaced || expunged.contains(&u))
            {
                self.work.charge(work::ITEM * items.len() as u64).await;
                // The flags as last set, which the client may not know yet; a message this
                // session replaced is as it knew it.
                let last = match replaced {
                    true => None,
                    false => store.expunged_state(&principal, &folder, u).await,
                };
                let mut flags = flags;
                let mut newly_read = false;
                if let State::Selected(sel) = &mut self.state {
                    if let Some((last, _)) = last {
                        meta.flags = last;
                    }
                    let seen = meta.has_flag("\\Seen") || sel.gone.read.contains_key(&u);
                    if sets_seen && !seen && !replaced {
                        // The change is told after the line, as any other.
                        let at = expunged_modseq.saturating_add(1);
                        newly_read = sel.gone.read.insert(u, at).is_none();
                        sel.gone.seen.remove(&u);
                    }
                    if sel.gone.read.contains_key(&u) {
                        meta.flags = with_seen(&meta.flags);
                    }
                    flags = sel.flags_with_recent(&meta, &p.flags.order);
                }
                if !replaced {
                    meta.modseq = expunged_modseq;
                }
                let unasked = format!("FLAGS ({flags})");
                let kept = Kept {
                    own: replaced.then(|| {
                        let date = wire::date_time(meta.internal_date, p.fetch.internaldate_day);
                        (date, meta.size)
                    }),
                    unasked: (newly_read && p.fetch.report_implicit_seen && !flags_requested)
                        .then_some((unasked.as_str(), p.fetch.implicit_seen_first)),
                };
                let (line, needed) = expunged_line(seq, &items, &meta, &flags, e, &style, kept);
                needed_expunged |= needed;
                self.work.charge(line.len() as u64).await;
                self.queue(&line).await?;
                count = count.saturating_add(1);
                read_uids.push(u);
                continue;
            }
            let raw: Bytes = if needs_raw {
                store
                    .read(&principal, &folder, u, 0..meta.size)
                    .await
                    .unwrap_or_default()
            } else {
                Bytes::new()
            };
            let top: Option<Arc<Part>> = match trees.get(&raw, &()) {
                _ if !needs_mime => None,
                Some(t) => Some(t),
                None => {
                    let t = parse_apart(&raw, lim).await;
                    // A charge refused here stops the command before anything is written.
                    self.work.charge(t.scanned()).await;
                    trees.put(&raw, (), Arc::clone(&t));
                    Some(t)
                }
            };
            let mut out = format!("* {seq} FETCH (").into_bytes();
            if let Some(&old) = old_modseq.get(&u) {
                meta.modseq = old;
            }
            // Some products put the flags of a message just read before what was asked
            // (after the items which are written ahead of the others).
            let flags_first = p.fetch.implicit_seen_first
                && p.fetch.report_implicit_seen
                && !flags_requested
                && implicit.binary_search(&u).is_ok();
            let mut implicit_flags = format!("FLAGS ({flags})");
            if self.condstore && !modseq_after && !items.contains(&FetchItem::Modseq) {
                implicit_flags.push_str(&format!(" MODSEQ ({})", meta.modseq));
            }
            let mut line_start = out.len();
            // Part of the line has been handed on already.
            let mut begun = false;
            for (i, item) in items.iter().enumerate() {
                // What the item reads is paid for before it is read.
                let reads = match (item, top.as_deref()) {
                    (FetchItem::Envelope, Some(t)) => match described.get(&raw, &None) {
                        Some(_) => 0,
                        None => fetch::envelope_cost(&raw, t),
                    },
                    (FetchItem::Body | FetchItem::BodyStructure, Some(t)) => {
                        let ext = matches!(item, FetchItem::BodyStructure);
                        match described.get(&raw, &Some(ext)) {
                            Some(_) => 0,
                            None => fetch::structure_cost(&raw, t),
                        }
                    }
                    (FetchItem::Binary { part, .. }, Some(t)) => match part.is_empty() {
                        // The whole message is gone through.
                        true => meta.size,
                        false => fetch::part_len(t, part, leaf_one),
                    },
                    (FetchItem::BinarySection { section, .. }, Some(t)) => {
                        match section.part.is_empty() {
                            // The text of the message itself is decoded.
                            true => meta.size,
                            false => fetch::part_len(t, &section.part, leaf_one),
                        }
                    }
                    (FetchItem::BinarySize(part), Some(t)) => match sizes.get(&raw, part) {
                        Some(_) => 0,
                        None if part.is_empty() => meta.size,
                        None => fetch::part_len(t, part, leaf_one),
                    },
                    (FetchItem::Preview | FetchItem::PreviewAs { .. }, Some(_)) => {
                        match previews.get(&raw, &()) {
                            Some(_) => 0,
                            None => raw.len().min(scan_max) as u64,
                        }
                    }
                    // What a section gives is paid for as what is written; no more of
                    // it than that is copied.
                    (FetchItem::Section { section, .. }, Some(t)) => {
                        fetch::header_fields_cost(t, section, leaf_one)
                    }
                    _ => 0,
                };
                if !self.work.charge(work::ITEM.saturating_add(reads)).await {
                    cut = true;
                    break;
                }
                if flags_first && i == ahead {
                    if begun || out.len() > line_start {
                        out.push(b' ');
                    }
                    out.extend_from_slice(implicit_flags.as_bytes());
                }
                // Where this item begins, should it turn out to have no value.
                let before_item = out.len();
                let mut no_value = false;
                if begun || out.len() > line_start {
                    out.push(b' ');
                }
                match item {
                    FetchItem::Uid => out.extend_from_slice(format!("UID {u}").as_bytes()),
                    FetchItem::SaveDate => {
                        let saved = meta
                            .saved
                            .or_else(|| self.seeded_save_date())
                            .unwrap_or(meta.internal_date);
                        let text = wire::date_time(saved, p.fetch.internaldate_day);
                        out.extend_from_slice(format!("SAVEDATE \"{text}\"").as_bytes());
                    }
                    FetchItem::PreviewAs { snippet, lazy } => {
                        out.extend_from_slice(if *snippet { b"SNIPPET " } else { b"PREVIEW " });
                        // LAZY gives what has been worked out before, and nothing else.
                        if *lazy && !self.previewed.contains(&(folder.clone(), u)) {
                            out.extend_from_slice(b"NIL");
                        } else {
                            let text = preview_of(&mut previews, &raw, top.as_deref(), scan_max);
                            if !*lazy {
                                out.extend_from_slice(b"(FUZZY ");
                            }
                            let st = self.string_style();
                            wire::string(&mut out, text.as_bytes(), st);
                            if !*lazy {
                                out.push(b')');
                                self.note_preview(&folder, u);
                            }
                            content_bytes = content_bytes.saturating_add(text.len() as u64);
                        }
                    }
                    FetchItem::Modseq => {
                        out.extend_from_slice(format!("MODSEQ ({})", meta.modseq).as_bytes());
                    }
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
                            if let Some(done) = described.get(&raw, &None) {
                                out.extend_from_slice(&done);
                            } else if t.header.len() > PARSE_APART {
                                let done = describe_apart(&raw, t, None, &style).await;
                                out.extend_from_slice(&done);
                                described.put(&raw, None, done);
                            } else {
                                fetch::envelope(&mut out, &raw, t, &style);
                            }
                        }
                    }
                    FetchItem::Body | FetchItem::BodyStructure => {
                        let ext = matches!(item, FetchItem::BodyStructure);
                        out.extend_from_slice(if ext { b"BODYSTRUCTURE " } else { b"BODY " });
                        if let Some(t) = &top {
                            // `reads` is what writing it reads, as just paid for.
                            if let Some(done) = described.get(&raw, &Some(ext)) {
                                out.extend_from_slice(&done);
                            } else if reads > PARSE_APART as u64 {
                                let done = describe_apart(&raw, t, Some(ext), &style).await;
                                out.extend_from_slice(&done);
                                described.put(&raw, Some(ext), done);
                            } else {
                                fetch::body_structure(&mut out, &raw, t, ext, &style);
                            }
                        }
                    }
                    FetchItem::Rfc822 => {
                        out.extend_from_slice(b"RFC822 ");
                        wire::literal(&mut out, &sent_nul(&raw, p.fetch.nul_sent_as));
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
                        wire::literal(&mut out, &sent_nul(d, p.fetch.nul_sent_as));
                        content_bytes = content_bytes.saturating_add(d.len() as u64);
                    }
                    FetchItem::BinarySection {
                        section,
                        size: true,
                        ..
                    } => {
                        let n = top
                            .as_ref()
                            .and_then(|t| fetch::binary_section(&raw, t, section, leaf_one))
                            .flatten()
                            .map_or(0, |d| d.len());
                        let label = section_label(section, &style);
                        out.extend_from_slice(format!("BINARY.SIZE[{label}] {n}").as_bytes());
                    }
                    FetchItem::Binary { .. } | FetchItem::BinarySection { .. } => {
                        // The name as echoed, the content, the partial and whether this is
                        // the whole message.
                        let (label, data, partial, whole) = match item {
                            FetchItem::Binary { part, partial, .. } => {
                                let data = match &top {
                                    Some(t) => fetch::binary_bytes(
                                        &raw,
                                        t,
                                        part,
                                        leaf_one,
                                        p.fetch.binary_sections,
                                    ),
                                    None => Some(Some(std::borrow::Cow::Borrowed(&raw[..]))),
                                };
                                (part_path(part), data, partial, part.is_empty())
                            }
                            FetchItem::BinarySection {
                                section, partial, ..
                            } => {
                                let data = top.as_ref().and_then(|t| {
                                    fetch::binary_section(&raw, t, section, leaf_one)
                                });
                                (section_label(section, &style), data, partial, false)
                            }
                            _ => continue,
                        };
                        out.extend_from_slice(format!("BINARY[{label}]").as_bytes());
                        let data = match (data, p.fetch.missing_section) {
                            (None, MissingSection::Empty) => {
                                Some(Some(std::borrow::Cow::Borrowed(&[][..])))
                            }
                            (d, _) => d,
                        };
                        match data {
                            None => out.extend_from_slice(b" NIL"),
                            Some(None) => {
                                unknown_cte = true;
                                no_value = p.fetch.unknown_cte_omits_item;
                                out.extend_from_slice(b" NIL");
                            }
                            Some(Some(d)) => {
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
                                // Marked as binary where a transfer encoding was removed.
                                if p.fetch.binary_literal8
                                    && !slice.is_empty()
                                    && matches!(d, std::borrow::Cow::Owned(_))
                                {
                                    out.extend_from_slice(b"~");
                                    wire::literal(&mut out, slice);
                                } else {
                                    wire::literal8(&mut out, slice);
                                }
                                content_bytes = content_bytes.saturating_add(slice.len() as u64);
                                if whole && partial.is_none() {
                                    full = full.saturating_add(1);
                                }
                            }
                        }
                    }
                    FetchItem::Preview => {
                        let text = preview_of(&mut previews, &raw, top.as_deref(), scan_max);
                        out.extend_from_slice(b"PREVIEW ");
                        let st = self.string_style();
                        wire::string(&mut out, text.as_bytes(), st);
                        self.note_preview(&folder, u);
                        content_bytes = content_bytes.saturating_add(text.len() as u64);
                    }
                    FetchItem::BinarySize(part) => {
                        // `None`: the transfer encoding is not one the engine removes.
                        let size = match sizes.get(&raw, part) {
                            Some(size) => size,
                            None => {
                                let data = match &top {
                                    Some(t) => fetch::binary_bytes(
                                        &raw,
                                        t,
                                        part,
                                        leaf_one,
                                        p.fetch.binary_sections,
                                    ),
                                    None => Some(Some(std::borrow::Cow::Borrowed(&raw[..]))),
                                };
                                let size = match data {
                                    Some(data) => data.map(|d| d.len()),
                                    None => Some(0),
                                };
                                sizes.put(&raw, part.clone(), size);
                                size
                            }
                        };
                        let n = size.unwrap_or_else(|| {
                            unknown_cte = true;
                            no_value = p.fetch.unknown_cte_omits_item;
                            0
                        });
                        out.extend_from_slice(
                            format!("BINARY.SIZE[{}] {n}", part_path(part)).as_bytes(),
                        );
                    }
                    FetchItem::Section {
                        section, partial, ..
                    } => {
                        out.extend_from_slice(b"BODY[");
                        fetch::section_name(&mut out, section, &style);
                        out.push(b']');
                        let data = match &top {
                            Some(t) => fetch::section_bytes(&raw, t, section, leaf_one, *partial),
                            None => {
                                Some(std::borrow::Cow::Borrowed(fetch::window_of(&raw, *partial)))
                            }
                        };
                        let data = match (data, p.fetch.missing_section) {
                            (None, MissingSection::Empty) => {
                                Some(std::borrow::Cow::Borrowed(&[][..]))
                            }
                            (d, _) => d,
                        };
                        match data {
                            None => out.extend_from_slice(b" NIL"),
                            Some(slice) => {
                                if let Some((start, _)) = partial {
                                    out.extend_from_slice(format!("<{start}>").as_bytes());
                                }
                                out.push(b' ');
                                let sent = sent_nul(&slice, p.fetch.nul_sent_as);
                                match p.fetch.section_strings {
                                    SectionStrings::Literal => wire::literal(&mut out, &sent),
                                    SectionStrings::Quoted => wire::string(&mut out, &sent, st),
                                }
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
                if no_value {
                    out.truncate(before_item);
                }
                // What was written is part of what the command costs.
                let written = out.len().saturating_sub(before_item);
                self.work.charge(written as u64).await;
                // A command may ask for the same large part many times: what is ready is
                // handed on, so that a line costs no more memory than its largest item.
                if out.len() > FETCH_LINE_CHUNK {
                    self.queue(&out).await?;
                    out.clear();
                    line_start = 0;
                    begun = true;
                }
            }
            if cut {
                // The line is closed where it stands; one with nothing in it is left out.
                if begun || out.len() > line_start {
                    out.extend_from_slice(b")\r\n");
                    self.queue(&out).await?;
                }
                break;
            }
            // A line with nothing to show says whose it is.
            if !begun && out.len() == line_start {
                out.extend_from_slice(format!("UID {u}").as_bytes());
            }
            let newly_seen = implicit.binary_search(&u).is_ok();
            if newly_seen
                && !modseq_after
                && self.uid_in_updates()
                && !items.contains(&FetchItem::Uid)
            {
                out.extend_from_slice(format!(" UID {u}").as_bytes());
            }
            // Where nothing stands behind the items written ahead, the flags close the line.
            let trailing = if flags_first {
                ahead >= items.len()
            } else {
                !flags_requested && p.fetch.report_implicit_seen && newly_seen
            };
            if trailing {
                out.push(b' ');
                out.extend_from_slice(implicit_flags.as_bytes());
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
        // Without a tag this is a notification, not a command.
        if tag.is_empty() {
            return Ok(());
        }
        if modseq_after && !implicit.is_empty() {
            let mut out = Vec::new();
            if let State::Selected(sel) = &self.state {
                for &u in &implicit {
                    let Some(seq) = sel.seq_of(u) else { continue };
                    let Some(m) = sel.msgs.get(seq - 1) else {
                        continue;
                    };
                    let body = format!("MODSEQ ({})", m.modseq);
                    let body = self.with_uid(body, u, self.uid_in_updates());
                    out.extend_from_slice(format!("* {seq} FETCH ({body})\r\n").as_bytes());
                }
            }
            self.queue(&out).await?;
        }
        let how = Sync {
            full: !implicit.is_empty(),
            ..Sync::quick(uid)
        };
        self.sync(how, BTreeMap::new()).await?;
        if cut {
            return self.work_refused(tag).await;
        }
        if needed_expunged && let Some(e) = &p.fetch.expunged {
            return self.send(&e.ok, tag, Values::default()).await;
        }
        if unknown_cte && let Some(r) = &p.fetch.unknown_cte {
            return self.send(r, tag, Values::default()).await;
        }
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
        change: StoreChange,
    ) -> R {
        let StoreChange {
            op,
            silent,
            flags,
            unchanged_since,
        } = change;
        let p = Arc::clone(&self.p);
        if unchanged_since.is_some() && !self.enable_condstore() {
            return self
                .send(&p.errors.syntax_error, tag, Values::default())
                .await;
        }
        self.announce_modseq().await?;
        self.refresh_modseqs().await;
        let (folder, mut uids) = match &self.state {
            State::Selected(sel) if sel.read_only => {
                let r = p.store.read_only.as_ref().unwrap_or(&p.errors.read_only);
                return self.send(r, tag, Values::default()).await;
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
        if self.selected_is_gone().await {
            return self.close_gone(tag, GoneAt::Refused).await;
        }
        if let Some(r) = Self::keyword_fault(&p, &flags) {
            return self.send(r, tag, Values::default()).await;
        }
        let flags: Vec<String> = Self::taken_flags(&p, &flags)
            .into_iter()
            .filter(|f| f != "\\Recent")
            .collect();
        // What the change will read and write is counted before it is made.
        let cost = self.message_costs(&uids, flags.len());
        self.work.turn(cost).await;
        // What the messages have now, and which of them were changed elsewhere since the
        // client was told of them: those are answered for, whatever the STORE does.
        let now = self.flags_now(&folder).await.unwrap_or_default();
        let pending: HashSet<u32> = match &self.state {
            State::Selected(sel) => uids
                .iter()
                .copied()
                .filter(|&u| {
                    let told = sel.seq_of(u).and_then(|s| sel.msgs.get(s - 1));
                    told.zip(now.get(&u))
                        .is_some_and(|(m, flags)| m.flags != *flags)
                })
                .collect(),
            _ => HashSet::new(),
        };
        // RFC 7162 §3.1.3: messages changed after UNCHANGEDSINCE are left alone and listed.
        let mut failed: Vec<u32> = Vec::new();
        let mut before: HashMap<u32, u64> = HashMap::new();
        let mut old_flags: HashMap<u32, Vec<String>> = HashMap::new();
        if let State::Selected(sel) = &self.state {
            before = uids
                .iter()
                .filter_map(|&u| {
                    let m = sel.seq_of(u).and_then(|s| sel.msgs.get(s - 1))?;
                    Some((u, m.modseq))
                })
                .collect();
            if p.store.unchanged_silent {
                old_flags = uids
                    .iter()
                    .filter_map(|&u| {
                        let m = sel.seq_of(u).and_then(|s| sel.msgs.get(s - 1))?;
                        Some((u, sorted_flags(now.get(&u).unwrap_or(&m.flags))))
                    })
                    .collect();
            }
            if let Some(n) = unchanged_since {
                let (keep, fail): (Vec<u32>, Vec<u32>) = uids
                    .iter()
                    .partition(|&&u| before.get(&u).is_some_and(|m| *m <= n));
                uids = keep;
                failed = fail;
            }
        }
        let allow_new = p.flags.permanent.iter().any(|f| f == "\\*");
        let handler = Arc::clone(&self.handler);
        let principal = self.principal();
        // RFC 4314 §4: flags the user has no right to are left alone; a STORE that could
        // change nothing at all is refused.
        let rights = self.selected_rights();
        let allowed: Vec<String> = flags
            .iter()
            .filter(|f| rights.may_change(f))
            .cloned()
            .collect();
        let nothing = match op {
            FlagOp::Replace => !rights.any("swt"),
            FlagOp::Add | FlagOp::Remove => !flags.is_empty() && allowed.is_empty(),
        };
        if nothing {
            return self.send_mb(Self::denial(&p, rights), tag, &folder).await;
        }
        // REPLACE with partial rights keeps the protected flags of each message; messages
        // which keep the same ones are changed together.
        let per_message: Vec<(Vec<u32>, Vec<String>)> =
            if op == FlagOp::Replace && !rights.all_flags() {
                let mut groups: BTreeMap<Vec<String>, Vec<u32>> = BTreeMap::new();
                for &u in &uids {
                    let kept = match (now.get(&u), &self.state) {
                        (Some(flags), _) => &**flags,
                        (None, State::Selected(sel)) => sel
                            .seq_of(u)
                            .and_then(|s| sel.msgs.get(s - 1))
                            .map(|m| &*m.flags)
                            .unwrap_or_default(),
                        _ => &[],
                    };
                    let mut new = allowed.clone();
                    new.extend(kept.iter().filter(|f| !rights.may_change(f)).cloned());
                    groups.entry(new).or_default().push(u);
                }
                groups.into_iter().map(|(new, uids)| (uids, new)).collect()
            } else {
                vec![(uids.clone(), allowed)]
            };
        let mut updated = Vec::new();
        for (targets, new) in &per_message {
            if targets.is_empty() {
                continue;
            }
            // Each change reads the list of keywords of the mailbox.
            self.work.turn(work::MESSAGE).await;
            match handler
                .mail_store()
                .set_flags(&principal, &folder, targets, op, new, allow_new)
                .await
            {
                Ok(u) => updated.extend(u),
                Err(e) => {
                    return self
                        .send(Self::store_reply(&p, &e), tag, Values::default())
                        .await;
                }
            }
        }
        if let State::Selected(sel) = &mut self.state {
            for (u, f) in &updated {
                if let Some(seq) = sel.seq_of(*u)
                    && let Some(m) = sel.msgs.get_mut(seq - 1)
                {
                    m.flags = f.clone();
                }
            }
        }
        // A message which was removed but not yet announced is answered for from the view.
        if p.fetch.expunged.is_some() {
            let store = handler.mail_store();
            let group_of: HashMap<u32, usize> = per_message
                .iter()
                .enumerate()
                .flat_map(|(i, (targets, _))| targets.iter().map(move |&u| (u, i)))
                .collect();
            for u in self.expunged_among(&folder, &uids).await {
                let last = store.expunged_state(&principal, &folder, u).await;
                let Some((_, new)) = group_of.get(&u).and_then(|&i| per_message.get(i)) else {
                    continue;
                };
                let named: HashSet<String> = new.iter().map(|f| f.to_ascii_lowercase()).collect();
                self.work.turn(work::FLAG * named.len() as u64).await;
                if let State::Selected(sel) = &mut self.state {
                    sel.take_last(u, last);
                    if let Some(m) = sel.seq_of(u).and_then(|s| sel.msgs.get_mut(s - 1)) {
                        let flags = match op {
                            FlagOp::Replace => new.clone(),
                            FlagOp::Add => {
                                let had: HashSet<String> =
                                    m.flags.iter().map(|f| f.to_ascii_lowercase()).collect();
                                let added = new
                                    .iter()
                                    .filter(|f| !had.contains(&f.to_ascii_lowercase()));
                                m.flags.iter().chain(added).cloned().collect()
                            }
                            FlagOp::Remove => m
                                .flags
                                .iter()
                                .filter(|x| !named.contains(&x.to_ascii_lowercase()))
                                .cloned()
                                .collect(),
                        };
                        m.flags = flags.into();
                        updated.push((u, m.flags.clone()));
                    }
                }
            }
        }
        self.refresh_modseqs().await;
        let mut lines = BTreeMap::new();
        let mut quiet: Vec<usize> = Vec::new();
        if let State::Selected(sel) = &self.state {
            let with_uid = uid || self.uid_in_updates();
            for (u, _) in &updated {
                let Some(seq) = sel.seq_of(*u) else { continue };
                let Some(m) = sel.msgs.get(seq - 1) else {
                    continue;
                };
                if silent {
                    // With CONDSTORE the new mod-sequence is reported even for .SILENT.
                    let moved = before.get(u).is_some_and(|old| *old != m.modseq);
                    // RFC 7162 §3.1.3: a conditional store always reports the MODSEQ (some
                    // products stay silent about what they did not change).
                    let conditional = unchanged_since.is_some() && !p.store.unchanged_silent;
                    if pending.contains(u) {
                        lines.insert(seq, self.update_items(sel, m, with_uid));
                    } else if self.condstore && (moved || conditional) {
                        let body = format!("MODSEQ ({})", m.modseq);
                        lines.insert(seq, self.with_uid(body, *u, with_uid));
                    }
                    quiet.push(seq);
                    continue;
                }
                if p.store.unchanged_silent
                    && !pending.contains(u)
                    && old_flags
                        .get(u)
                        .is_some_and(|old| *old == sorted_flags(&m.flags))
                {
                    continue;
                }
                lines.insert(seq, self.update_items(sel, m, with_uid));
            }
        }
        // Changes made elsewhere are told here too, with the UID when this command's own
        // would carry it.
        let how = Sync {
            expunges: uid,
            full: true,
            uid: uid && (!silent || self.condstore),
        };
        self.sync(how, lines).await?;
        // Keywords the STORE named, also where it changed nothing.
        if op != FlagOp::Remove {
            self.keywords_named(&flags).await?;
        }
        if !failed.is_empty()
            && let Some(c) = &p.condstore
        {
            let listed: Vec<u32> = match &self.state {
                State::Selected(sel) if !uid => failed
                    .iter()
                    .filter_map(|&u| sel.seq_of(u).and_then(|s| u32::try_from(s).ok()))
                    .collect(),
                _ => failed.clone(),
            };
            let mut listed = listed;
            listed.sort_unstable();
            let set = format_ranges(&to_ranges(&listed));
            let changed: Vec<u32> = updated.iter().map(|(u, _)| *u).collect();
            self.event(MailboxEventKind::FlagsChanged {
                folder,
                uids: uid_ranges(&changed, EVENT_RANGES),
                op,
                flags,
            });
            return self
                .send(
                    &c.modified,
                    tag,
                    Values {
                        set: Some(&set),
                        ..Values::default()
                    },
                )
                .await;
        }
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
            State::Selected(sel) if is_move && sel.read_only && !p.copy.move_in_read_only => {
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
        if self.selected_is_gone().await {
            return self.close_gone(tag, GoneAt::Refused).await;
        }
        let shown = lossy(dest);
        if uids.is_empty()
            && let Some(r) = &p.copy.no_messages
        {
            return self.send_mb(r, tag, &shown).await;
        }
        let Some(to) = self.decode_name(dest) else {
            let r = self.undecodable(&p, dest, &p.copy.trycreate);
            return self.send_mb(r, tag, &shown).await;
        };
        if let Some(r) = self.name_fault(&p, &to) {
            return self.send_mb(r, tag, &shown).await;
        }
        let ok = if is_move {
            &p.copy.move_ok
        } else {
            &p.copy.copy_ok
        };
        if uids.is_empty() {
            return self.send_mb(ok, tag, &shown).await;
        }
        // RFC 4314 §4 and RFC 6851 §3: `i` on the destination; MOVE also removes.
        if !self.need_right(tag, &to, &shown, "i").await? {
            return Ok(());
        }
        let source = self.selected_rights();
        if is_move && !(source.has('t') && source.has('e')) {
            return self.send_mb(Self::denial(&p, source), tag, &folder).await;
        }
        let target = self.rights_on(&to).await;
        let handler = Arc::clone(&self.handler);
        let store = handler.mail_store();
        let principal = self.principal();
        if let Some(r) = &p.copy.expunged
            && !self.expunged_among(&folder, &uids).await.is_empty()
            && store.status(&principal, &to).await.is_ok()
        {
            let how = Sync {
                expunges: true,
                ..Sync::quick(uid)
            };
            self.sync(how, BTreeMap::new()).await?;
            return self.send_mb(r, tag, &shown).await;
        }
        let cost = self.message_costs(&uids, 0);
        self.work.turn(cost).await;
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
        // Flags the user may not set in the destination are not carried over.
        if !target.all_flags() {
            // Copies which lose the same flags lose them together.
            let mut strip: BTreeMap<Vec<String>, Vec<u32>> = BTreeMap::new();
            if let State::Selected(sel) = &self.state {
                for &(s, d) in &r.mapping {
                    let Some(m) = sel.seq_of(s).and_then(|n| sel.msgs.get(n - 1)) else {
                        continue;
                    };
                    let lost: Vec<String> = m
                        .flags
                        .iter()
                        .filter(|f| !target.may_change(f))
                        .cloned()
                        .collect();
                    if !lost.is_empty() {
                        strip.entry(lost).or_default().push(d);
                    }
                }
            }
            for (lost, uids) in strip {
                self.work.turn(work::MESSAGE).await;
                // Best effort: the copy itself has been made.
                let _ = store
                    .set_flags(&principal, &to, &uids, FlagOp::Remove, &lost, true)
                    .await;
            }
        }
        let (src, dst) = uid_set_pair(&r.mapping);
        // A set of nothing cannot be written.
        let uidplus = self.has_cap("UIDPLUS") && !r.mapping.is_empty();
        let v = Values {
            mailbox: Some(&shown),
            uid_validity: Some(r.uid_validity),
            source_uids: Some(&src),
            dest_uids: Some(&dst),
            ..Values::default()
        };
        let moved: Vec<u32> = r.mapping.iter().map(|(s, _)| *s).collect();
        let into_selected = crate::store::same_folder(&folder, &to);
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
        }
        // The copies are new messages of the selected mailbox (RFC 3501 §5.2: EXISTS);
        // otherwise this is a quick look for what happened elsewhere.
        if into_selected {
            self.resync().await?;
        } else {
            // EXPUNGE may be told while COPY runs (RFC 3501 §7.4.1).
            let how = Sync {
                expunges: true,
                ..Sync::quick(uid || is_move)
            };
            self.sync(how, BTreeMap::new()).await?;
        }
        if is_move {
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

    /// Remembers that the preview of a message has been worked out, for `(LAZY)`.
    fn note_preview(&mut self, folder: &str, uid: u32) {
        if self.previewed.len() < PREVIEWS_REMEMBERED {
            self.previewed.insert((folder.to_owned(), uid));
        }
    }

    /// Where an APPEND would go, or the tagged refusal of the name.
    async fn append_refusal(&mut self, raw: &[u8]) -> Option<(ImapReply, String)> {
        let p = Arc::clone(&self.p);
        let shown = lossy(raw);
        let Some(folder) = self.decode_name(raw) else {
            let r = self.undecodable(&p, raw, &p.append.trycreate);
            return Some((r.clone(), shown));
        };
        if let Some(r) = self.name_fault(&p, &folder) {
            return Some((r.clone(), shown));
        }
        let handler = Arc::clone(&self.handler);
        let principal = self.principal();
        match handler.mail_store().status(&principal, &folder).await {
            Ok(_) => None,
            Err(StoreError::NoSuchFolder | StoreError::NotSelectable) => {
                Some((p.append.trycreate.clone(), shown))
            }
            Err(e) => Some((Self::store_reply(&p, &e).clone(), shown)),
        }
    }

    /// Answers an APPEND whose flags or date are bad before its literal is read; whether it
    /// did. A destination that will not do is told first.
    pub(super) async fn judge_append(
        &mut self,
        head: parser::AppendHead,
        cmd: &[u8],
        size: u64,
        nonsync: bool,
    ) -> R<bool> {
        let Some((reason, arg)) = head.fault else {
            return Ok(false);
        };
        let p = Arc::clone(&self.p);
        let tag = lossy(&head.tag);
        self.stats.commands = self.stats.commands.saturating_add(1);
        self.cur = super::CurCmd {
            tag: Some(tag.clone()),
            verb: "APPEND".into(),
            ..super::CurCmd::default()
        };
        self.record_profile(Some(&tag), "APPEND", false);
        if let Some((r, shown)) = self.append_refusal(&head.mailbox).await {
            self.reject_literal(size, nonsync).await?;
            self.send_mb(&r, &tag, &shown).await?;
        } else {
            self.anomaly(AnomalyKind::SyntaxError, reason, Some(cmd));
            let r = p.errors.argument_errors.get(reason);
            let v = Values {
                arg: Some(&arg),
                ..Values::default()
            };
            self.send(r.unwrap_or(&p.errors.syntax_error), &tag, v)
                .await?;
        }
        self.emit_command(cmd, 1);
        Ok(true)
    }

    /// Answers a REPLACE that fails on the message it names before its literal is read;
    /// whether it did.
    pub(super) async fn judge_replace(&mut self, cmd: &[u8], size: u64, nonsync: bool) -> R<bool> {
        let p = Arc::clone(&self.p);
        let Some((tag, uid, number)) = parser::replace_head(cmd, &self.limits) else {
            return Ok(false);
        };
        let Some(texts) = &p.append.replace else {
            return Ok(false);
        };
        if !self.verb_enabled("REPLACE") {
            return Ok(false);
        }
        let tag = lossy(&tag);
        let exists = match &self.state {
            State::Selected(sel) => match number {
                Some(n) if uid => sel.seq_of(n).is_some(),
                Some(n) => usize::try_from(n).is_ok_and(|n| n >= 1 && n <= sel.msgs.len()),
                None => false,
            },
            _ => false,
        };
        let state_error = self.state_error("REPLACE").cloned();
        if state_error.is_none() && exists {
            return Ok(false);
        }
        self.stats.commands = self.stats.commands.saturating_add(1);
        self.cur = super::CurCmd {
            tag: Some(tag.clone()),
            verb: if uid { "UID REPLACE" } else { "REPLACE" }.into(),
            ..super::CurCmd::default()
        };
        self.record_profile(Some(&tag), "REPLACE", false);
        if let Some(r) = state_error {
            self.reject_literal(size, nonsync).await?;
            self.send(&r, &tag, Values::default()).await?;
        } else if number.is_some() && uid {
            self.reject_literal(size, nonsync).await?;
            self.send(&texts.no_such_uid, &tag, Values::default())
                .await?;
        } else {
            // The literal is not read: what follows is taken as commands.
            let r = number
                .and_then(|_| p.errors.argument_errors.get("invalid_replace_sequence"))
                .unwrap_or(&p.errors.syntax_error);
            self.anomaly(AnomalyKind::SyntaxError, "REPLACE of no message", Some(cmd));
            self.send(r, &tag, Values::default()).await?;
        }
        self.emit_command(cmd, 1);
        Ok(true)
    }

    /// The message a REPLACE removes, as a UID.
    fn replaced_uid(&self, replace: Option<(u32, bool)>) -> Option<u32> {
        let (n, uid) = replace?;
        match &self.state {
            State::Selected(sel) if uid => sel.seq_of(n).map(|_| n),
            State::Selected(sel) => {
                let i = usize::try_from(n).ok()?.checked_sub(1)?;
                sel.msgs.get(i).map(|m| m.uid)
            }
            _ => None,
        }
    }

    /// Answers a REPLACE whose new message is stored: the old one goes.
    async fn finish_replace(&mut self, tag: &str, old: u32, into: &str, v: Values<'_>) -> R {
        let p = Arc::clone(&self.p);
        let Some(texts) = &p.append.replace else {
            return self
                .send(&p.errors.syntax_error, tag, Values::default())
                .await;
        };
        self.send(&texts.saved, "*", v).await?;
        let Some((folder, _)) = self.selected_folder() else {
            return self.send(&texts.ok, tag, Values::default()).await;
        };
        let handler = Arc::clone(&self.handler);
        let store = handler.mail_store();
        let principal = self.principal();
        let deleted = ["\\Deleted".to_owned()];
        let gone = match store
            .set_flags(&principal, &folder, &[old], FlagOp::Add, &deleted, true)
            .await
        {
            Ok(_) => store.expunge(&principal, &folder, Some(&[old])).await,
            Err(e) => Err(e),
        };
        let gone = match gone {
            Ok(g) => g,
            Err(e) => {
                return self
                    .send(Self::store_reply(&p, &e), tag, Values::default())
                    .await;
            }
        };
        if !gone.is_empty() {
            self.event(MailboxEventKind::Expunged {
                folder: folder.clone(),
                uids: uid_ranges(&gone, EVENT_RANGES),
            });
        }
        // This session removed it: there are no last flags to report. Until the client is
        // told that a message of the selected mailbox has gone, it goes on showing what was
        // known of it.
        if let State::Selected(sel) = &mut self.state {
            sel.gone.seen.extend(gone.iter().copied());
            if !crate::store::same_folder(&folder, into) {
                sel.gone.replaced.extend(gone.iter().copied());
            }
        }
        // Where the new message went into the selected mailbox the client is told at once,
        // otherwise with whatever next may report it.
        if crate::store::same_folder(&folder, into) {
            self.announce_expunged(&gone).await?;
            self.resync().await?;
        }
        self.send(&texts.ok, tag, Values::default()).await
    }

    /// APPEND with no message.
    pub(super) async fn cmd_append_head(&mut self, tag: &str, raw: &[u8], bare: bool) -> R {
        let p = Arc::clone(&self.p);
        if !p.append.judged_before_literal {
            return self
                .send(&p.errors.syntax_error, tag, Values::default())
                .await;
        }
        if let Some((r, shown)) = self.append_refusal(raw).await {
            return self.send_mb(&r, tag, &shown).await;
        }
        let reason = if bare {
            "missing_message_size"
        } else {
            "incomplete"
        };
        let errors = &p.errors.argument_errors;
        let r = errors
            .get(&format!("APPEND:{reason}"))
            .or_else(|| errors.get(reason))
            .unwrap_or(&p.errors.syntax_error);
        self.send(r, tag, Values::default()).await
    }

    pub(super) async fn execute_append(
        &mut self,
        start: AppendStart,
        prefix: Vec<u8>,
        literals: u32,
    ) -> R {
        self.stats.commands = self.stats.commands.saturating_add(1);
        let tag = lossy(&start.tag);
        let raw_verb = parser::raw_verb_of(&prefix).unwrap_or_default();
        let verb = match start.replace {
            None => "APPEND",
            Some((_, false)) => "REPLACE",
            Some((_, true)) => "UID REPLACE",
        };
        self.cur = super::CurCmd {
            tag: Some(tag.clone()),
            verb: verb.into(),
            ..super::CurCmd::default()
        };
        self.record_profile(
            Some(&tag),
            if start.replace.is_some() {
                "REPLACE"
            } else {
                "APPEND"
            },
            raw_verb.bytes().any(|b| b.is_ascii_lowercase()),
        );
        let res = self.append_inner(&start, &tag).await;
        self.emit_command(&prefix, literals.saturating_add(1));
        res
    }

    async fn append_inner(&mut self, s: &AppendStart, tag: &str) -> R {
        let p = Arc::clone(&self.p);
        let shown = lossy(&s.mailbox);
        let verb = if s.replace.is_some() {
            "REPLACE"
        } else {
            "APPEND"
        };
        let replaced = self.replaced_uid(s.replace);
        if !self.verb_enabled(verb) {
            self.reject_literal(s.size, s.nonsync).await?;
            return self
                .send(&p.errors.unknown_command, tag, Values::default())
                .await;
        }
        if let Some(r) = self.state_error(verb) {
            let r = r.clone();
            self.reject_literal(s.size, s.nonsync).await?;
            return self.send(&r, tag, Values::default()).await;
        }
        let first = parser::AppendPart {
            flags: s.flags.clone(),
            date: s.date.clone(),
            size: s.size,
            nonsync: s.nonsync,
            literal8: s.literal8,
            utf8: s.utf8,
        };
        if self.nonsync_violation(&first, tag).await? {
            return Ok(());
        }
        if !self.append_part_allowed(&first) {
            self.reject_literal(s.size, s.nonsync).await?;
            return self
                .send(&p.errors.syntax_error, tag, Values::default())
                .await;
        }
        if s.size > p.limits.append_max {
            return self.append_too_big(s.size, s.nonsync, tag).await;
        }
        let Some(folder) = self.decode_name(&s.mailbox) else {
            self.reject_literal(s.size, s.nonsync).await?;
            let r = self.undecodable(&p, &s.mailbox, &p.append.trycreate);
            return self.send_mb(r, tag, &shown).await;
        };
        if let Some(r) = self.name_fault(&p, &folder) {
            self.reject_literal(s.size, s.nonsync).await?;
            return self.send_mb(r, tag, &shown).await;
        }
        if let Some(r) = Self::keyword_fault(&p, &first.flags) {
            self.reject_literal(s.size, s.nonsync).await?;
            return self.send_mb(r, tag, &shown).await;
        }
        let rights = self.rights_on(&folder).await;
        if !rights.has('i') {
            self.reject_literal(s.size, s.nonsync).await?;
            return self.send_mb(Self::denial(&p, rights), tag, &shown).await;
        }
        let handler = Arc::clone(&self.handler);
        let store = handler.mail_store();
        let principal = self.principal();
        let mut budget = store.append_budget(&principal).await;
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
            if s.size == 0
                && p.append.empty_refused_early
                && let Some(r) = &p.append.empty_message
            {
                self.reject_literal(s.size, s.nonsync).await?;
                return self.send_mb(r, tag, &shown).await;
            }
        }
        // Every message is received before any is stored (RFC 3502: all or none).
        let mut received: Vec<ReceivedAppend> = Vec::new();
        let mut part = first;
        loop {
            let waiting = tokio::time::Instant::now();
            let (kept, sha256, got) = match self.receive_append(&folder, &part, tag, budget).await {
                Ok(r) => r,
                Err(end) => {
                    self.not_stored(&folder, &received);
                    return Err(end);
                }
            };
            budget = budget.saturating_sub(if kept.is_some() { part.size } else { 0 });
            let secs = self.command_secs();
            let rest = match self
                .read_line_timed(p.limits.line_max, secs, "append")
                .await
            {
                Ok(l) => l,
                Err(end) => {
                    received.push((part, kept, sha256, got));
                    self.not_stored(&folder, &received);
                    return Err(end);
                }
            };
            self.waited = self.waited.saturating_add(waiting.elapsed());
            let mut tail: &[u8] = &rest.content;
            if part.utf8 {
                match tail.strip_prefix(b")") {
                    Some(t) => tail = t,
                    None => tail = b"\x00",
                }
            }
            let multi = self.has_cap("MULTIAPPEND");
            let next = if rest.too_long || tail.is_empty() {
                None
            } else if multi {
                parser::parse_append_more(tail, &self.limits)
            } else {
                None
            };
            received.push((part.clone(), kept, sha256, got));
            self.work.turn(work::MESSAGE.saturating_add(got)).await;
            if !rest.too_long && tail.is_empty() {
                break;
            }
            let count = u32::try_from(received.len()).unwrap_or(u32::MAX);
            let refused = match &next {
                None => true,
                Some(n) => {
                    count >= p.limits.messages_per_append()
                        || n.size > p.limits.append_max
                        || !self.append_part_allowed(n)
                }
            };
            if refused {
                self.anomaly(
                    AnomalyKind::SyntaxError,
                    if multi {
                        "bad data after an APPEND message literal"
                    } else {
                        "data after the APPEND message literal (MULTIAPPEND is not offered)"
                    },
                    Some(&rest.content),
                );
                self.not_stored(&folder, &received);
                if let Some((n, nonsync)) = parser::literal_marker(tail) {
                    self.reject_literal(n, nonsync).await?;
                }
                return self
                    .send(&p.errors.syntax_error, tag, Values::default())
                    .await;
            }
            if let Some(n) = next {
                let violation = self.nonsync_violation(&n, tag).await;
                if !matches!(violation, Ok(false)) {
                    self.not_stored(&folder, &received);
                    return violation.map(|_| ());
                }
                part = n;
            }
        }
        // RFC 3502: a zero-length message cancels the whole APPEND.
        if let Some(r) = &p.append.empty_message
            && received.iter().any(|(part, ..)| part.size == 0)
        {
            self.not_stored(&folder, &received);
            return self.send_mb(r, tag, &shown).await;
        }
        // The later messages of a MULTIAPPEND are held to the same bound.
        let fault = received
            .iter()
            .find_map(|(part, ..)| Self::keyword_fault(&p, &part.flags));
        if let Some(r) = fault {
            self.not_stored(&folder, &received);
            return self.send_mb(r, tag, &shown).await;
        }
        let offset = p.date_format.as_ref().map_or(0, |d| d.utc_offset_minutes);
        let now = MailDate::from_system(self.env.now(), offset);
        let mut messages = Vec::with_capacity(received.len());
        for (part, kept, ..) in &mut received {
            let Some(bytes) = kept.take() else { continue };
            messages.push(AppendMessage {
                flags: Self::taken_flags(&p, &part.flags)
                    .into_iter()
                    .filter(|f| f != "\\Recent" && rights.may_change(f))
                    .collect(),
                internal_date: kept_date(&p, part.date.as_ref().map(|(d, _)| *d), now, offset),
                message: Bytes::from(bytes),
            });
        }
        // A client that could not be told to go on gets nothing stored.
        if self.stream.lost().is_some() {
            self.unanswered();
            self.not_stored(&folder, &received);
            return Ok(());
        }
        // A message that did not fit the budget was not kept: then none is stored.
        let outcome = if messages.len() < received.len() {
            Err(StoreError::OverQuota)
        } else {
            store.append_all(&principal, &folder, messages).await
        };
        for (part, _, sha256, got) in &received {
            if outcome.is_ok() {
                self.stats.appended = self.stats.appended.saturating_add(1);
            }
            self.event(Self::appended_event(
                &folder,
                part,
                *got,
                sha256,
                outcome.is_ok(),
            ));
        }
        let done = match outcome {
            Ok(done) => done,
            Err(e) => {
                let r = match e {
                    StoreError::NoSuchFolder | StoreError::NotSelectable => &p.append.trycreate,
                    StoreError::OverQuota | StoreError::LimitReached(_) => &p.append.over_quota,
                    other => Self::store_reply(&p, &other),
                };
                return self.send_mb(r, tag, &shown).await;
            }
        };
        let uid_validity = done.first().map_or(0, |r| r.uid_validity);
        let uids: Vec<u32> = done.iter().map(|r| r.uid).collect();
        // A REPLACE names the new message before the mailbox is read again.
        if replaced.is_none()
            && self
                .selected_folder()
                .is_some_and(|(f, _)| crate::store::same_folder(&f, &folder))
        {
            self.resync().await?;
        } else if self.selected_is_gone().await {
            self.close_gone("*", GoneAt::Look).await?;
        }
        let set = format_ranges(&to_ranges(&uids));
        if let Some(old) = replaced {
            let v = Values {
                uid_validity: Some(uid_validity),
                uid: uids.last().copied(),
                ..Values::default()
            };
            return self.finish_replace(tag, old, &folder, v).await;
        }
        let v = Values {
            mailbox: Some(&shown),
            uid_validity: Some(uid_validity),
            uid: uids.last().copied(),
            set: Some(&set),
            ..Values::default()
        };
        match (&p.append.multi_ok_uidplus, uids.len() > 1) {
            (Some(r), true) if self.has_cap("UIDPLUS") => self.send(r, tag, v).await,
            _ if self.has_cap("UIDPLUS") => self.send(&p.append.ok_uidplus, tag, v).await,
            _ => self.send(&p.append.ok, tag, v).await,
        }
    }

    /// Reads the messages of an APPEND that is not served: the append sink gets them, the
    /// store does not.
    pub(super) async fn capture_append(&mut self, s: &AppendStart, tag: &str) -> R {
        let p = Arc::clone(&self.p);
        let folder = self
            .decode_name(&s.mailbox)
            .unwrap_or_else(|| lossy(&s.mailbox));
        let mut part = parser::AppendPart {
            flags: s.flags.clone(),
            date: s.date.clone(),
            size: s.size,
            nonsync: s.nonsync,
            literal8: s.literal8,
            utf8: s.utf8,
        };
        for _ in 0..p.limits.messages_per_append().max(1) {
            if part.size > p.limits.append_max {
                self.anomaly(
                    AnomalyKind::OversizedLiteral,
                    format!("APPEND of {} bytes", part.size),
                    None,
                );
                return self.drain(part.size).await;
            }
            let (_, sha256, got) = self.receive_append(&folder, &part, tag, 0).await?;
            self.work.turn(work::MESSAGE.saturating_add(got)).await;
            self.event(Self::appended_event(&folder, &part, got, &sha256, false));
            let secs = self.command_secs();
            let rest = self
                .read_line_timed(p.limits.line_max, secs, "append")
                .await?;
            let mut tail: &[u8] = &rest.content;
            if part.utf8 {
                tail = tail.strip_prefix(b")").unwrap_or(tail);
            }
            match parser::parse_append_more(tail, &self.limits) {
                Some(next) if !rest.too_long => part = next,
                _ => break,
            }
        }
        Ok(())
    }

    /// Applies the persona's policy to a non-synchronising literal that was not advertised.
    /// Returns `true` when the policy ended the command (literal skipped, reply sent if any).
    async fn nonsync_violation(&mut self, part: &parser::AppendPart, tag: &str) -> R<bool> {
        if !part.nonsync {
            return Ok(false);
        }
        self.profile.nonsync_literals = true;
        let allowed = self.has_cap("LITERAL+")
            || (self.has_cap("LITERAL-") && part.size <= super::LITERAL_MINUS_MAX);
        if allowed {
            return Ok(false);
        }
        let p = Arc::clone(&self.p);
        self.anomaly(
            AnomalyKind::UnadvertisedNonSyncLiteral,
            format!(
                "APPEND with a non-synchronising literal of {} bytes",
                part.size
            ),
            None,
        );
        match &p.literals.nonsync_unadvertised {
            ViolationAction::Tolerate => Ok(false),
            ViolationAction::DiscardInput => {
                self.reject_literal(part.size, true).await?;
                Ok(true)
            }
            ViolationAction::Reject { reply } => {
                self.reject_literal(part.size, true).await?;
                self.send(reply, tag, Values::default()).await?;
                Ok(true)
            }
        }
    }

    /// Whether the literal form of one APPEND message is allowed: literal8 only with BINARY
    /// advertised or inside UTF8, UTF8 only once UTF8=ACCEPT is enabled.
    fn append_part_allowed(&self, part: &parser::AppendPart) -> bool {
        let literal8_ok = !part.literal8 || self.has_cap("BINARY") || part.utf8;
        let utf8_ok = !part.utf8 || self.utf8_accept;
        literal8_ok && utf8_ok
    }

    async fn append_too_big(&mut self, size: u64, nonsync: bool, tag: &str) -> R {
        let p = Arc::clone(&self.p);
        self.anomaly(
            AnomalyKind::OversizedLiteral,
            format!("APPEND of {size} bytes"),
            None,
        );
        self.reject_literal(size, nonsync).await?;
        self.send(
            &p.append.too_big,
            tag,
            Values {
                limit: Some(p.limits.append_max),
                ..Values::default()
            },
        )
        .await
    }

    /// Reports messages that arrived in full and were not stored.
    fn not_stored(&mut self, folder: &str, received: &[ReceivedAppend]) {
        for (part, _, sha256, got) in received {
            self.event(Self::appended_event(folder, part, *got, sha256, false));
        }
    }

    fn appended_event(
        folder: &str,
        part: &parser::AppendPart,
        received: u64,
        sha256: &str,
        stored: bool,
    ) -> MailboxEventKind {
        MailboxEventKind::Appended {
            folder: folder.to_owned(),
            size: part.size,
            received,
            sha256: sha256.to_owned(),
            flags: part.flags.clone(),
            internal_date: part.date.as_ref().map(|(_, t)| t.clone()),
            stored,
            accepted: stored,
        }
    }

    /// Receives one APPEND message literal: continuation, bytes to the append sink, and a
    /// copy kept for the store when it fits in `budget`. Returns the copy, the SHA-256 and the
    /// bytes received.
    async fn receive_append(
        &mut self,
        folder: &str,
        part: &parser::AppendPart,
        tag: &str,
        budget: u64,
    ) -> R<(Option<Vec<u8>>, String, u64)> {
        let p = Arc::clone(&self.p);
        if !part.nonsync {
            let text = p.literals.continuation.render(&self.ctx(Values {
                tag: Some(tag),
                ..Values::default()
            }));
            self.continuation(text).await?;
        }
        let handler = Arc::clone(&self.handler);
        let principal = self.principal();
        let info = AppendInfo {
            principal,
            folder: folder.to_owned(),
            flags: part.flags.clone(),
            internal_date: part.date.as_ref().map(|(_, t)| t.clone()),
            declared_size: part.size,
        };
        let mut writer = match handler.append_sink().open(&self.conn, &info).await {
            Ok(w) => Some(w),
            Err(e) => {
                tracing::warn!(error = %e, "append sink refused a message");
                None
            }
        };
        let keep = part.size <= budget;
        let mut kept: Vec<u8> = if keep {
            Vec::with_capacity(usize::try_from(part.size.min(1 << 20)).unwrap_or(0))
        } else {
            Vec::new()
        };
        let mut hasher = Sha256::new();
        let mut received = 0u64;
        let mut sink_ok = true;
        let mut failure: Option<End> = None;
        while received < part.size {
            let (t, dl) = self.read_timeout(p.timeouts.literal_secs);
            let want = usize::try_from((part.size - received).min(64 * 1024)).unwrap_or(64 * 1024);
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
                        format!("APPEND stopped after {received} of {} bytes", part.size),
                        None,
                    );
                    failure = Some(self.read_err(e, "append", dl).await);
                    break;
                }
            }
        }
        let sha256 = hex::encode(hasher.finalize());
        let complete = received == part.size;
        if let Some(w) = writer {
            w.finish(AppendOutcome {
                received,
                sha256: sha256.clone(),
                complete,
            })
            .await;
        }
        if let Some(end) = failure {
            self.event(Self::appended_event(folder, part, received, &sha256, false));
            return Err(end);
        }
        Ok((keep.then_some(kept), sha256, received))
    }
}

/// The `ESEARCH` response of `SORT RETURN` (RFC 5267 §3): `MIN` and `MAX` are the first and
/// last in sort order and `ALL` keeps that order, ascending runs written as ranges.
fn esort_line(
    tag: &str,
    uid: bool,
    opts: &[String],
    sorted: &[u32],
    modseq: Option<u64>,
) -> String {
    let mut line = format!("* ESEARCH (TAG \"{tag}\")");
    if uid {
        line.push_str(" UID");
    }
    let all = ["ALL".to_owned()];
    let opts = if opts.is_empty() { &all[..] } else { opts };
    for o in opts {
        match o.as_str() {
            "MIN" => {
                if let Some(n) = sorted.first() {
                    line.push_str(&format!(" MIN {n}"));
                }
            }
            "MAX" => {
                if let Some(n) = sorted.last() {
                    line.push_str(&format!(" MAX {n}"));
                }
            }
            "COUNT" => line.push_str(&format!(" COUNT {}", sorted.len())),
            "ALL" if !sorted.is_empty() => {
                line.push_str(" ALL ");
                let mut i = 0;
                while let Some(&first) = sorted.get(i) {
                    let mut last = first;
                    while sorted.get(i + 1).copied() == last.checked_add(1) {
                        last = last.saturating_add(1);
                        i += 1;
                    }
                    if first == last {
                        line.push_str(&first.to_string());
                    } else {
                        line.push_str(&format!("{first}:{last}"));
                    }
                    i += 1;
                    if i < sorted.len() {
                        line.push(',');
                    }
                }
            }
            _ => {}
        }
    }
    if let Some(h) = modseq {
        line.push_str(&format!(" MODSEQ {h}"));
    }
    line
}

/// Most keywords remembered as announced for one selected mailbox.
const KEYWORDS_ANNOUNCED_MAX: usize = 1024;

/// Flags in a form that compares regardless of order.
fn sorted_flags(flags: &[String]) -> Vec<String> {
    let mut out = flags.to_vec();
    out.sort_unstable();
    out
}

/// UID ranges the session-relative keys of one SEARCH may be written out as.
const RESOLVED_RANGES_MAX: usize = 1 << 20;
/// Characters of the criteria of a SEARCH kept in its event.
const CRITERIA_MAX: usize = 1024;

/// What [`Session::resolve_key`] made of a key.
enum Resolved {
    Key(String, SearchKey),
    Unselected,
    TooCostly,
}

/// The criteria as the event of a SEARCH shows them; formatting stops at its bound.
fn criteria_text(key: &SearchKey) -> String {
    struct Bounded(String, usize);
    impl std::fmt::Write for Bounded {
        fn write_str(&mut self, s: &str) -> std::fmt::Result {
            for c in s.chars() {
                if self.1 == 0 {
                    return Err(std::fmt::Error);
                }
                self.1 -= 1;
                self.0.push(c);
            }
            Ok(())
        }
    }
    let mut out = Bounded(String::new(), CRITERIA_MAX);
    // An error here only says that the text is cut.
    let _ = std::fmt::Write::write_fmt(&mut out, format_args!("{key}"));
    out.0
}

/// Messages above this size are parsed away from the tasks which serve sessions, and what
/// reads more than this of one to describe it is written there.
const PARSE_APART: usize = 256 * 1024;
/// Messages whose tree and preview one FETCH keeps.
const MESSAGES_REMEMBERED: usize = 16;
/// Decoded sizes one FETCH keeps.
const SIZES_REMEMBERED: usize = 128;
/// Descriptions of large messages one FETCH keeps.
const DESCRIPTIONS_REMEMBERED: usize = 2;

async fn parse_apart(raw: &Bytes, limits: MimeLimits) -> Arc<Part> {
    if raw.len() > PARSE_APART {
        let owned = raw.clone();
        let parsed = tokio::task::spawn_blocking(move || mime::parse(&owned, limits)).await;
        if let Ok(part) = parsed {
            return Arc::new(part);
        }
    }
    Arc::new(mime::parse(raw, limits))
}

/// ENVELOPE (`structure` is `None`), BODY or BODYSTRUCTURE of a large message, written
/// away from the tasks which serve sessions.
async fn describe_apart(
    raw: &Bytes,
    top: &Arc<Part>,
    structure: Option<bool>,
    style: &FetchStyle,
) -> Bytes {
    fn write(raw: &[u8], top: &Part, structure: Option<bool>, style: &FetchStyle) -> Bytes {
        let mut out = Vec::new();
        match structure {
            None => fetch::envelope(&mut out, raw, top, style),
            Some(ext) => fetch::body_structure(&mut out, raw, top, ext, style),
        }
        out.into()
    }
    let (owned, tree, st) = (raw.clone(), Arc::clone(top), style.clone());
    let done = tokio::task::spawn_blocking(move || write(&owned, &tree, structure, &st)).await;
    done.unwrap_or_else(|_| write(raw, top, structure, style))
}

fn preview_of(
    kept: &mut ByOctets<(), Arc<str>>,
    raw: &Bytes,
    top: Option<&Part>,
    scan_max: usize,
) -> Arc<str> {
    if let Some(text) = kept.get(raw, &()) {
        return text;
    }
    let text = top.map(|t| preview::preview(raw, t, scan_max));
    let text: Arc<str> = text.unwrap_or_default().into();
    kept.put(raw, (), Arc::clone(&text));
    text
}

#[cfg(test)]
mod tests {
    use super::*;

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
            ("1:3,7".to_owned(), "10:13".to_owned())
        );
        assert_eq!(
            uid_set_pair(&[(1, 3), (3, 4)]),
            ("1,3".to_owned(), "3:4".to_owned())
        );
        assert_eq!(to_ranges(&[1, 2, 3, 5]), vec![(1, 3), (5, 5)]);
        assert!(in_ranges(&[(1, 3), (5, 9)], 7));
        assert!(!in_ranges(&[(1, 3), (5, 9)], 4));
    }
}
