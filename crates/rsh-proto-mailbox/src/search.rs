//! Sequence sets and search criteria: their representation and their evaluation against a
//! message. Public so other [`crate::MailStore`] implementations can reuse [`matches`].

use std::borrow::Cow;
use std::collections::HashMap;
use std::fmt;

use std::sync::Arc;

use crate::mime::{self, Needle, Part};
use crate::store::{MessageMeta, SearchLimits};

/// One end of a sequence range.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SeqNum {
    /// A number.
    Num(u32),
    /// `*`: the largest number in use.
    Star,
}

/// A sequence set (`1:4,7,9:*`), as parsed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SeqSet(pub Vec<(SeqNum, SeqNum)>);

impl SeqSet {
    /// Closed, ordered ranges given the largest value in use (`*`). With `max == 0`, `*`
    /// matches nothing.
    pub fn resolve(&self, max: u32) -> Vec<(u32, u32)> {
        let v = |n: SeqNum| match n {
            SeqNum::Num(x) => x,
            SeqNum::Star => max,
        };
        let mut out: Vec<(u32, u32)> = self
            .0
            .iter()
            .filter(|(a, b)| !(max == 0 && (*a == SeqNum::Star || *b == SeqNum::Star)))
            .map(|&(a, b)| {
                let (a, b) = (v(a), v(b));
                if a <= b { (a, b) } else { (b, a) }
            })
            .collect();
        out.sort_unstable();
        let mut merged: Vec<(u32, u32)> = Vec::with_capacity(out.len());
        for (a, b) in out {
            match merged.last_mut() {
                Some(last) if a <= last.1.saturating_add(1) => last.1 = last.1.max(b),
                _ => merged.push((a, b)),
            }
        }
        merged
    }

    /// Whether `n` is in the set given `max` for `*`.
    pub fn contains(&self, n: u32, max: u32) -> bool {
        self.0.iter().any(|&(a, b)| {
            let v = |x: SeqNum| match x {
                SeqNum::Num(x) => x,
                SeqNum::Star => max,
            };
            let (a, b) = (v(a), v(b));
            let (lo, hi) = if a <= b { (a, b) } else { (b, a) };
            (lo..=hi).contains(&n)
        })
    }

    /// Whether this is `$`, the saved search result (RFC 5182): the empty set, which the
    /// wire syntax cannot write otherwise. The engine substitutes the saved messages before a
    /// store sees a search key.
    pub fn is_saved(&self) -> bool {
        self.0.is_empty()
    }

    /// Whether any explicit number exceeds `max` (an invalid message sequence number).
    pub fn exceeds(&self, max: u32) -> bool {
        self.0.iter().any(|&(a, b)| {
            matches!(a, SeqNum::Num(x) if x > max || x == 0)
                || matches!(b, SeqNum::Num(x) if x > max || x == 0)
        })
    }
}

impl fmt::Display for SeqSet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let n = |x: SeqNum| match x {
            SeqNum::Num(v) => v.to_string(),
            SeqNum::Star => "*".to_owned(),
        };
        if self.is_saved() {
            return f.write_str("$");
        }
        for (i, &(a, b)) in self.0.iter().enumerate() {
            if i > 0 {
                f.write_str(",")?;
            }
            if a == b {
                f.write_str(&n(a))?;
            } else {
                write!(f, "{}:{}", n(a), n(b))?;
            }
        }
        Ok(())
    }
}

/// Formats closed UID ranges as an IMAP sequence set (`1:3,7`).
pub(crate) fn format_ranges(r: &[(u32, u32)]) -> String {
    let mut s = String::new();
    for (i, &(a, b)) in r.iter().enumerate() {
        if i > 0 {
            s.push(',');
        }
        if a == b {
            s.push_str(&a.to_string());
        } else {
            s.push_str(&format!("{a}:{b}"));
        }
    }
    s
}

/// Search criteria. Dates are day numbers since 1970-01-01.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SearchKey {
    /// Every message.
    All,
    /// `\Answered`.
    Answered,
    /// `\Deleted`.
    Deleted,
    /// `\Draft`.
    Draft,
    /// `\Flagged`.
    Flagged,
    /// `\Seen`.
    Seen,
    /// Recent and unseen (session-relative; resolved by the engine).
    New,
    /// Not recent (session-relative).
    Old,
    /// Recent (session-relative).
    Recent,
    /// Arrived at least this many seconds ago (RFC 5032; resolved by the engine).
    Older(u64),
    /// Arrived at most this many seconds ago (RFC 5032; resolved by the engine).
    Younger(u64),
    /// Saved before this day (RFC 8514; resolved by the engine).
    SavedBefore(i64),
    /// Saved on this day (resolved by the engine).
    SavedOn(i64),
    /// Saved on or after this day (resolved by the engine).
    SavedSince(i64),
    /// Not `\Answered`.
    Unanswered,
    /// Not `\Deleted`.
    Undeleted,
    /// Not `\Draft`.
    Undraft,
    /// Not `\Flagged`.
    Unflagged,
    /// Not `\Seen`.
    Unseen,
    /// Has the keyword.
    Keyword(String),
    /// Lacks the keyword.
    Unkeyword(String),
    /// Bcc contains.
    Bcc(Vec<u8>),
    /// Cc contains.
    Cc(Vec<u8>),
    /// From contains.
    From(Vec<u8>),
    /// To contains.
    To(Vec<u8>),
    /// Subject contains.
    Subject(Vec<u8>),
    /// Body text contains.
    Body(Vec<u8>),
    /// Header or body contains.
    Text(Vec<u8>),
    /// Named header field contains (empty: the field exists).
    Header(String, Vec<u8>),
    /// Internal date before the day.
    Before(i64),
    /// Internal date on the day.
    On(i64),
    /// Internal date on or after the day.
    Since(i64),
    /// Date header before the day.
    SentBefore(i64),
    /// Date header on the day.
    SentOn(i64),
    /// Date header on or after the day.
    SentSince(i64),
    /// Larger than.
    Larger(u64),
    /// Smaller than.
    Smaller(u64),
    /// Modification sequence at least (CONDSTORE, RFC 7162).
    Modseq(u64),
    /// Message sequence numbers (session-relative).
    Seq(SeqSet),
    /// UID set as parsed (`*` is session-relative).
    UidSet(SeqSet),
    /// Resolved UID ranges.
    Uids(Vec<(u32, u32)>),
    /// Negation.
    Not(Box<SearchKey>),
    /// Either.
    Or(Box<SearchKey>, Box<SearchKey>),
    /// All of.
    And(Vec<SearchKey>),
}

impl SearchKey {
    /// The key with every string it searches for passed through `f`; `None` when `f`
    /// refuses one.
    pub(crate) fn map_strings(&self, f: &impl Fn(&[u8]) -> Option<Vec<u8>>) -> Option<Self> {
        Some(match self {
            Self::Bcc(v) => Self::Bcc(f(v)?),
            Self::Cc(v) => Self::Cc(f(v)?),
            Self::From(v) => Self::From(f(v)?),
            Self::To(v) => Self::To(f(v)?),
            Self::Subject(v) => Self::Subject(f(v)?),
            Self::Body(v) => Self::Body(f(v)?),
            Self::Text(v) => Self::Text(f(v)?),
            Self::Header(h, v) => Self::Header(h.clone(), f(v)?),
            Self::Not(k) => Self::Not(Box::new(k.map_strings(f)?)),
            Self::Or(a, b) => Self::Or(Box::new(a.map_strings(f)?), Box::new(b.map_strings(f)?)),
            Self::And(v) => Self::And(
                v.iter()
                    .map(|k| k.map_strings(f))
                    .collect::<Option<Vec<_>>>()?,
            ),
            other => other.clone(),
        })
    }

    /// Adds the keywords named by KEYWORD and UNKEYWORD to `out`, at most `max` of them.
    pub(crate) fn keywords(&self, out: &mut Vec<String>, max: usize) {
        match self {
            Self::Keyword(k) | Self::Unkeyword(k) => {
                // `KEYWORD \Seen` is parsed as the empty keyword, which names nothing.
                if out.len() < max && !k.is_empty() && !out.contains(k) {
                    out.push(k.clone());
                }
            }
            Self::Not(k) => k.keywords(out, max),
            Self::Or(a, b) => {
                a.keywords(out, max);
                b.keywords(out, max);
            }
            Self::And(v) => v.iter().for_each(|k| k.keywords(out, max)),
            _ => {}
        }
    }

    /// Whether evaluating the key scans message text.
    pub fn has_text_keys(&self) -> bool {
        match self {
            Self::Body(_) | Self::Text(_) => true,
            Self::Not(k) => k.has_text_keys(),
            Self::Or(a, b) => a.has_text_keys() || b.has_text_keys(),
            Self::And(v) => v.iter().any(Self::has_text_keys),
            _ => false,
        }
    }

    /// Whether `$` appears anywhere in the key.
    pub(crate) fn uses_saved(&self) -> bool {
        match self {
            Self::Seq(set) | Self::UidSet(set) => set.is_saved(),
            Self::Not(k) => k.uses_saved(),
            Self::Or(a, b) => a.uses_saved() || b.uses_saved(),
            Self::And(v) => v.iter().any(Self::uses_saved),
            _ => false,
        }
    }

    /// Whether the key itself is relative to a session and has to be resolved.
    pub(crate) fn relative(&self) -> bool {
        matches!(
            self,
            Self::Seq(_)
                | Self::UidSet(_)
                | Self::Recent
                | Self::New
                | Self::Old
                | Self::Older(_)
                | Self::Younger(_)
                | Self::SavedBefore(_)
                | Self::SavedOn(_)
                | Self::SavedSince(_)
        )
    }

    /// How many keys anywhere in this one are relative to a session.
    pub(crate) fn relative_keys(&self) -> u64 {
        match self {
            Self::Not(k) => k.relative_keys(),
            Self::Or(a, b) => a.relative_keys().saturating_add(b.relative_keys()),
            Self::And(v) => v.iter().fold(0, |n, k| n.saturating_add(k.relative_keys())),
            key => u64::from(key.relative()),
        }
    }

    /// UID ranges the key holds.
    pub(crate) fn range_count(&self) -> usize {
        match self {
            Self::Uids(r) => r.len(),
            Self::Not(k) => k.range_count(),
            Self::Or(a, b) => a.range_count().saturating_add(b.range_count()),
            Self::And(v) => v.iter().fold(0, |n, k| n.saturating_add(k.range_count())),
            _ => 0,
        }
    }

    /// The key with every list of UID ranges ascending and apart, so that it can be
    /// searched by halves.
    pub(crate) fn ordered(self) -> Self {
        match self {
            Self::Uids(mut r) => {
                r.sort_unstable();
                let mut merged: Vec<(u32, u32)> = Vec::with_capacity(r.len());
                for (a, b) in r {
                    match merged.last_mut() {
                        Some(last) if a <= last.1.saturating_add(1) => last.1 = last.1.max(b),
                        _ => merged.push((a, b)),
                    }
                }
                Self::Uids(merged)
            }
            Self::Not(k) => Self::Not(Box::new(k.ordered())),
            Self::Or(a, b) => Self::Or(Box::new(a.ordered()), Box::new(b.ordered())),
            Self::And(v) => Self::And(v.into_iter().map(Self::ordered).collect()),
            other => other,
        }
    }

    /// Replaces session-relative keys using `resolve`, which maps a key to resolved UID
    /// ranges (or returns `None` to keep it).
    pub fn map_relative(self, resolve: &dyn Fn(&SearchKey) -> Option<SearchKey>) -> SearchKey {
        if let Some(k) = resolve(&self) {
            return k;
        }
        match self {
            Self::Not(k) => Self::Not(Box::new(k.map_relative(resolve))),
            Self::Or(a, b) => Self::Or(
                Box::new(a.map_relative(resolve)),
                Box::new(b.map_relative(resolve)),
            ),
            Self::And(v) => Self::And(v.into_iter().map(|k| k.map_relative(resolve)).collect()),
            other => other,
        }
    }
}

fn day_text(days: i64) -> String {
    const M: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let (y, m, d) = civil_from_days(days);
    let mon = M
        .get(m.saturating_sub(1) as usize)
        .copied()
        .unwrap_or("Jan");
    format!("{d}-{mon}-{y}")
}

/// Civil date (year, month, day) of a day number.
pub(crate) fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = u32::try_from(doy - (153 * mp + 2) / 5 + 1).unwrap_or(1);
    let m = u32::try_from(if mp < 10 { mp + 3 } else { mp - 9 }).unwrap_or(1);
    (if m <= 2 { y + 1 } else { y }, m, d)
}

impl fmt::Display for SearchKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = |v: &[u8]| format!("{:?}", String::from_utf8_lossy(v));
        match self {
            Self::All => f.write_str("ALL"),
            Self::Answered => f.write_str("ANSWERED"),
            Self::Deleted => f.write_str("DELETED"),
            Self::Draft => f.write_str("DRAFT"),
            Self::Flagged => f.write_str("FLAGGED"),
            Self::Seen => f.write_str("SEEN"),
            Self::New => f.write_str("NEW"),
            Self::Old => f.write_str("OLD"),
            Self::Recent => f.write_str("RECENT"),
            Self::Older(n) => write!(f, "OLDER {n}"),
            Self::Younger(n) => write!(f, "YOUNGER {n}"),
            Self::SavedBefore(d) => write!(f, "SAVEDBEFORE {}", day_text(*d)),
            Self::SavedOn(d) => write!(f, "SAVEDON {}", day_text(*d)),
            Self::SavedSince(d) => write!(f, "SAVEDSINCE {}", day_text(*d)),
            Self::Unanswered => f.write_str("UNANSWERED"),
            Self::Undeleted => f.write_str("UNDELETED"),
            Self::Undraft => f.write_str("UNDRAFT"),
            Self::Unflagged => f.write_str("UNFLAGGED"),
            Self::Unseen => f.write_str("UNSEEN"),
            Self::Keyword(k) => write!(f, "KEYWORD {k}"),
            Self::Unkeyword(k) => write!(f, "UNKEYWORD {k}"),
            Self::Bcc(v) => write!(f, "BCC {}", s(v)),
            Self::Cc(v) => write!(f, "CC {}", s(v)),
            Self::From(v) => write!(f, "FROM {}", s(v)),
            Self::To(v) => write!(f, "TO {}", s(v)),
            Self::Subject(v) => write!(f, "SUBJECT {}", s(v)),
            Self::Body(v) => write!(f, "BODY {}", s(v)),
            Self::Text(v) => write!(f, "TEXT {}", s(v)),
            Self::Header(h, v) => write!(f, "HEADER {h} {}", s(v)),
            Self::Before(d) => write!(f, "BEFORE {}", day_text(*d)),
            Self::On(d) => write!(f, "ON {}", day_text(*d)),
            Self::Since(d) => write!(f, "SINCE {}", day_text(*d)),
            Self::SentBefore(d) => write!(f, "SENTBEFORE {}", day_text(*d)),
            Self::SentOn(d) => write!(f, "SENTON {}", day_text(*d)),
            Self::SentSince(d) => write!(f, "SENTSINCE {}", day_text(*d)),
            Self::Larger(n) => write!(f, "LARGER {n}"),
            Self::Smaller(n) => write!(f, "SMALLER {n}"),
            Self::Modseq(n) => write!(f, "MODSEQ {n}"),
            Self::Seq(set) => write!(f, "{set}"),
            Self::UidSet(set) => write!(f, "UID {set}"),
            Self::Uids(r) => write!(f, "UID {}", format_ranges(r)),
            Self::Not(k) => write!(f, "NOT {k}"),
            Self::Or(a, b) => write!(f, "OR {a} {b}"),
            Self::And(v) => {
                f.write_str("(")?;
                for (i, k) in v.iter().enumerate() {
                    if i > 0 {
                        f.write_str(" ")?;
                    }
                    write!(f, "{k}")?;
                }
                f.write_str(")")
            }
        }
    }
}

/// Trees of the messages parsed last which one search keeps.
const PARSED_KEPT: usize = 16;
/// What one key, flag aside, costs for one message.
const KEY_COST: u64 = 32;

/// What one search may still spend, and what it keeps between messages.
pub(crate) struct Meter {
    /// Message octets text keys may still scan.
    scan: u64,
    /// Units of work left: keys evaluated, flags compared, octets parsed and decoded.
    work: u64,
    /// Units spent in all, for the turns a caller gives.
    pub(crate) done: u64,
    /// One of the two ran out: the search stops.
    pub(crate) stopped: bool,
    /// Parsed messages by where their octets are: copies of a message share both.
    parsed: Vec<((usize, usize), Arc<Part>)>,
    /// The strings of the key, each made ready once, by where the key has them.
    needles: HashMap<(usize, usize), Arc<Needle>>,
}

impl Meter {
    pub(crate) fn new(limits: &SearchLimits) -> Self {
        Self {
            scan: limits.scan_bytes,
            work: limits.work,
            done: 0,
            stopped: false,
            parsed: Vec::new(),
            needles: HashMap::new(),
        }
    }

    /// Spends `n` units of work; false, and the search is over, when they are not there.
    fn spend(&mut self, n: u64) -> bool {
        self.done = self.done.saturating_add(n);
        match self.work.checked_sub(n) {
            Some(left) => {
                self.work = left;
                true
            }
            None => {
                self.work = 0;
                self.stopped = true;
                false
            }
        }
    }

    /// Charges `n` octets to be scanned, to both budgets.
    fn scan(&mut self, n: usize) -> bool {
        let n = n as u64;
        if self.scan < n {
            self.scan = 0;
            self.stopped = true;
            return false;
        }
        self.scan -= n;
        self.spend(n)
    }

    /// `text` of the key ready to be looked for, paid for when it is first met.
    fn needle(&mut self, text: &[u8]) -> Option<Arc<Needle>> {
        let at = (text.as_ptr() as usize, text.len());
        if let Some(ready) = self.needles.get(&at) {
            return Some(Arc::clone(ready));
        }
        if !self.spend(text.len() as u64) {
            return None;
        }
        let ready = Arc::new(Needle::new(text));
        self.needles.insert(at, Arc::clone(&ready));
        Some(ready)
    }

    /// Whether the scan budget is used up.
    pub(crate) fn scanned_out(&self) -> bool {
        self.scan == 0
    }

    /// The tree of `raw`, parsed once for all copies of it which are still remembered.
    fn tree(&mut self, raw: &[u8], limits: &SearchLimits) -> Option<Arc<Part>> {
        let at = (raw.as_ptr() as usize, raw.len());
        if let Some((_, part)) = self.parsed.iter().find(|(k, _)| *k == at) {
            return Some(Arc::clone(part));
        }
        let mime = mime::MimeLimits {
            depth: limits.mime_depth,
            parts: limits.mime_parts,
            keep_close_break: false,
            global_is_basic: false,
            header_ends_at_blank_line: false,
        };
        let part = Arc::new(mime::parse(raw, mime));
        if !self.spend(part.scanned()) {
            return None;
        }
        if self.parsed.len() >= PARSED_KEPT {
            self.parsed.remove(0);
        }
        self.parsed.push((at, Arc::clone(&part)));
        Some(part)
    }
}

/// A text part as `BODY` and `TEXT` read it.
struct Leaf {
    body: std::ops::Range<usize>,
    encoding: String,
    charset: Vec<u8>,
}

/// Longer than any transfer encoding or charset which is known.
const NAME_KEPT: usize = 64;

/// The transfer encoding a header value names, in lower case. It is compared again for every
/// key, so one too long to be any keeps nothing.
fn short_encoding(value: &[u8]) -> String {
    let value = String::from_utf8_lossy(value).to_ascii_lowercase();
    let name = value.trim();
    match name.len() <= NAME_KEPT {
        true => name.to_owned(),
        false => String::new(),
    }
}

/// A charset label which reads as `label` does and is short: it is looked up again for every
/// key, and blanks around a name do not count.
fn short_label(label: &[u8]) -> Vec<u8> {
    if label.len() <= NAME_KEPT {
        return label.to_vec();
    }
    let name = label.trim_ascii();
    match name.len() <= NAME_KEPT {
        // The blank keeps it apart from the names taken as written.
        true => [b" ", name].concat(),
        false => Vec::new(),
    }
}

struct Eval<'a> {
    meta: &'a MessageMeta,
    raw: &'a [u8],
    limits: &'a SearchLimits,
    meter: &'a mut Meter,
    /// The UID ranges of the key are ascending and apart.
    ordered: bool,
    tree: Option<Arc<Part>>,
    header: Option<Vec<mime::Field>>,
    leaves: Option<Arc<[Leaf]>>,
    headers: Option<Arc<[std::ops::Range<usize>]>>,
}

impl Eval<'_> {
    fn tree(&mut self) -> Option<Arc<Part>> {
        if self.tree.is_none() {
            self.tree = self.meter.tree(self.raw, self.limits);
        }
        self.tree.clone()
    }

    /// Reads the header of the message, which is all the header keys look at.
    fn read_header(&mut self) -> bool {
        if self.header.is_some() {
            return true;
        }
        let (range, fields) = mime::header(self.raw);
        if !self.meter.spend(range.len() as u64) {
            return false;
        }
        self.header = Some(fields);
        true
    }

    fn header_contains(&mut self, name: &str, text: &[u8]) -> bool {
        let raw = self.raw;
        let Some(needle) = self.meter.needle(text) else {
            return false;
        };
        if !self.read_header() {
            return false;
        }
        let mut found_field = false;
        for f in self.header.as_deref().unwrap_or(&[]) {
            if !self.meter.spend(4) {
                return false;
            }
            let Some(n) = raw.get(f.name.clone()) else {
                continue;
            };
            // Names of one length are compared octet by octet.
            if n.len() != name.len() {
                continue;
            }
            if !self.meter.spend(n.len() as u64) {
                return false;
            }
            if !n.eq_ignore_ascii_case(name.as_bytes()) {
                continue;
            }
            found_field = true;
            let value = raw.get(f.value.clone()).unwrap_or(&[]);
            if !self.meter.spend(KEY_COST) || !self.meter.scan(value.len()) {
                return false;
            }
            let v = mime::decode_words(&mime::unfold(value));
            if needle.is_in(&v) {
                return true;
            }
        }
        found_field && text.is_empty()
    }

    fn leaves(&mut self) -> Option<Arc<[Leaf]>> {
        if self.leaves.is_none() {
            let raw = self.raw;
            let tree = self.tree()?;
            let mut leaves: Vec<&Part> = Vec::new();
            collect_text_leaves(&tree, &mut leaves, 0);
            // The headers are read again for every copy of a message.
            let headers: u64 = leaves.iter().map(|l| l.header.len() as u64).sum();
            if !self.meter.spend(headers) {
                return None;
            }
            let leaves: Vec<Leaf> = leaves
                .iter()
                .map(|leaf| Leaf {
                    body: leaf.body.clone(),
                    encoding: leaf
                        .field(raw, "Content-Transfer-Encoding")
                        .map(|v| short_encoding(&mime::unfold(v)))
                        .unwrap_or_default(),
                    charset: short_label(leaf.ctype.param("charset").unwrap_or(b"")),
                })
                .collect();
            self.leaves = Some(leaves.into());
        }
        self.leaves.clone()
    }

    fn body_contains(&mut self, text: &[u8]) -> bool {
        let raw = self.raw;
        let Some(needle) = self.meter.needle(text) else {
            return false;
        };
        let Some(leaves) = self.leaves() else {
            return false;
        };
        for leaf in leaves.iter() {
            let body = raw.get(leaf.body.clone()).unwrap_or(&[]);
            if !self.meter.spend(KEY_COST) || !self.meter.scan(body.len()) {
                return false;
            }
            let decoded = match leaf.encoding.as_str() {
                "base64" => Cow::Owned(mime::decode_base64(body)),
                "quoted-printable" => Cow::Owned(mime::decode_qp(body)),
                _ => Cow::Borrowed(body),
            };
            if needle.is_in(&mime::utf8_lossy(&leaf.charset, &decoded)) {
                return true;
            }
        }
        false
    }

    /// Whether a header of the message, of one of its parts or of a message inside it holds
    /// `needle`.
    fn headers_contain(&mut self, text: &[u8]) -> bool {
        let raw = self.raw;
        let Some(needle) = self.meter.needle(text) else {
            return false;
        };
        if self.headers.is_none() {
            let Some(tree) = self.tree() else {
                return false;
            };
            let mut headers = Vec::new();
            collect_headers(&tree, &mut headers, 0);
            self.headers = Some(headers.into());
        }
        let Some(headers) = self.headers.clone() else {
            return false;
        };
        for range in headers.iter() {
            let h = raw.get(range.clone()).unwrap_or(&[]);
            if !self.meter.spend(KEY_COST) || !self.meter.scan(h.len()) {
                return false;
            }
            if needle.is_in(&mime::decode_words(h)) {
                return true;
            }
        }
        false
    }

    fn has_flag(&mut self, flag: &str) -> bool {
        self.meter.spend(4 * self.meta.flags.len() as u64) && self.meta.has_flag(flag)
    }

    fn eval(&mut self, key: &SearchKey) -> bool {
        // Whatever is left to evaluate costs nothing once the search is over.
        if self.meter.stopped || !self.meter.spend(KEY_COST) {
            return false;
        }
        let m = self.meta;
        let day = |unix: i64, off: i16| (unix + i64::from(off) * 60).div_euclid(86_400);
        match key {
            SearchKey::All => true,
            SearchKey::Answered => self.has_flag("\\Answered"),
            SearchKey::Deleted => self.has_flag("\\Deleted"),
            SearchKey::Draft => self.has_flag("\\Draft"),
            SearchKey::Flagged => self.has_flag("\\Flagged"),
            SearchKey::Seen => self.has_flag("\\Seen"),
            SearchKey::Unanswered => !self.has_flag("\\Answered"),
            SearchKey::Undeleted => !self.has_flag("\\Deleted"),
            SearchKey::Undraft => !self.has_flag("\\Draft"),
            SearchKey::Unflagged => !self.has_flag("\\Flagged"),
            SearchKey::Unseen => !self.has_flag("\\Seen"),
            // Session-relative keys reach a store only unresolved: nothing is recent there.
            SearchKey::New
            | SearchKey::Recent
            | SearchKey::Older(_)
            | SearchKey::Younger(_)
            | SearchKey::SavedBefore(_)
            | SearchKey::SavedOn(_)
            | SearchKey::SavedSince(_) => false,
            SearchKey::Old => true,
            SearchKey::Keyword(k) => self.has_flag(k),
            SearchKey::Unkeyword(k) => !self.has_flag(k),
            SearchKey::Bcc(v) => self.header_contains("Bcc", v),
            SearchKey::Cc(v) => self.header_contains("Cc", v),
            SearchKey::From(v) => self.header_contains("From", v),
            SearchKey::To(v) => self.header_contains("To", v),
            SearchKey::Subject(v) => self.header_contains("Subject", v),
            SearchKey::Header(h, v) => self.header_contains(h, v),
            SearchKey::Body(v) => self.body_contains(v),
            SearchKey::Text(v) => self.headers_contain(v) || self.body_contains(v),
            SearchKey::Before(d) => day(m.internal_date.unix, m.internal_date.offset_minutes) < *d,
            SearchKey::On(d) => day(m.internal_date.unix, m.internal_date.offset_minutes) == *d,
            SearchKey::Since(d) => day(m.internal_date.unix, m.internal_date.offset_minutes) >= *d,
            SearchKey::SentBefore(d) => self.sent_day().is_some_and(|x| x < *d),
            SearchKey::SentOn(d) => self.sent_day().is_some_and(|x| x == *d),
            SearchKey::SentSince(d) => self.sent_day().is_some_and(|x| x >= *d),
            SearchKey::Larger(n) => m.size > *n,
            SearchKey::Smaller(n) => m.size < *n,
            SearchKey::Modseq(n) => m.modseq >= *n,
            SearchKey::Seq(_) => false,
            SearchKey::UidSet(set) => {
                self.meter.spend(set.0.len() as u64) && set.contains(m.uid, u32::MAX)
            }
            SearchKey::Uids(r) if self.ordered => {
                let at = r.partition_point(|&(_, b)| b < m.uid);
                r.get(at).is_some_and(|&(a, b)| (a..=b).contains(&m.uid))
            }
            SearchKey::Uids(r) => {
                self.meter.spend(r.len() as u64) && r.iter().any(|&(a, b)| (a..=b).contains(&m.uid))
            }
            SearchKey::Not(k) => !self.eval(k),
            SearchKey::Or(a, b) => self.eval(a) || self.eval(b),
            SearchKey::And(v) => v.iter().all(|k| self.eval(k)),
        }
    }

    fn sent_day(&mut self) -> Option<i64> {
        let raw = self.raw;
        let undated = self.limits.dateless_sent_at_epoch.then_some(0);
        if !self.read_header() {
            return None;
        }
        // The field is looked for again for every key.
        let fields = self.header.as_deref().map_or(0, <[_]>::len);
        if !self.meter.spend(4 * fields as u64) {
            return None;
        }
        let date = self
            .header
            .as_deref()
            .unwrap_or(&[])
            .iter()
            .find(|f| {
                raw.get(f.name.clone())
                    .is_some_and(|n| n.eq_ignore_ascii_case(b"Date"))
            })
            .and_then(|f| raw.get(f.value.clone()));
        match date {
            Some(v) if self.meter.spend(v.len() as u64) => mime::header_date_days(v).or(undated),
            _ => undated,
        }
    }
}

fn collect_headers(p: &Part, out: &mut Vec<std::ops::Range<usize>>, depth: usize) {
    if depth > 64 {
        return;
    }
    out.push(p.header.clone());
    for c in &p.children {
        collect_headers(c, out, depth + 1);
    }
    if let Some(m) = &p.message {
        collect_headers(m, out, depth + 1);
    }
}

fn collect_text_leaves<'p>(p: &'p Part, out: &mut Vec<&'p Part>, depth: usize) {
    if depth > 64 {
        return;
    }
    if !p.children.is_empty() {
        for c in &p.children {
            collect_text_leaves(c, out, depth + 1);
        }
    } else if let Some(m) = &p.message {
        collect_text_leaves(m, out, depth + 1);
    } else if p.ctype.mtype.eq_ignore_ascii_case(b"text") {
        out.push(p);
    }
}

/// Evaluates `key` on one message, spending from the meter of the search. `ordered` says
/// that the UID ranges of the key are ascending and apart.
pub(crate) fn evaluate(
    key: &SearchKey,
    meta: &MessageMeta,
    raw: &[u8],
    meter: &mut Meter,
    limits: &SearchLimits,
    ordered: bool,
) -> bool {
    let mut e = Eval {
        meta,
        raw,
        limits,
        meter,
        ordered,
        tree: None,
        header: None,
        leaves: None,
        headers: None,
    };
    let matched = e.eval(key);
    // What was not evaluated to the end does not match, under NOT either.
    matched && !e.meter.stopped
}

/// Evaluates `key` on one message. `budget` is the remaining number of bytes text keys may
/// scan; it is shared across the messages of one search. `limits.work` bounds the work on
/// this message.
pub fn matches(
    key: &SearchKey,
    meta: &MessageMeta,
    raw: &[u8],
    budget: &mut u64,
    limits: &SearchLimits,
) -> bool {
    let mut meter = Meter::new(limits);
    meter.scan = *budget;
    let matched = evaluate(key, meta, raw, &mut meter, limits, false);
    *budget = meter.scan;
    matched
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::MailDate;

    fn meta(flags: &[&str], size: u64, unix: i64) -> MessageMeta {
        MessageMeta {
            saved: None,
            modseq: 1,
            uid: 7,
            flags: flags
                .iter()
                .map(|s| (*s).to_owned())
                .collect::<Vec<_>>()
                .into(),
            internal_date: MailDate {
                unix,
                offset_minutes: 0,
            },
            size,
            guid: "g".into(),
        }
    }

    const LIM: SearchLimits = SearchLimits {
        scan_bytes: 1 << 20,
        work: 1 << 30,
        mime_depth: 8,
        mime_parts: 64,
        dateless_sent_at_epoch: false,
    };

    #[test]
    fn seqset_resolution() {
        let s = SeqSet(vec![
            (SeqNum::Num(5), SeqNum::Num(3)),
            (SeqNum::Num(4), SeqNum::Star),
        ]);
        assert_eq!(s.resolve(10), vec![(3, 10)]);
        assert!(s.contains(9, 10));
        assert!(!s.contains(2, 10));
        assert_eq!(s.to_string(), "5:3,4:*");
        assert!(SeqSet(vec![(SeqNum::Num(11), SeqNum::Num(11))]).exceeds(10));
        assert!(
            SeqSet(vec![(SeqNum::Star, SeqNum::Star)])
                .resolve(0)
                .is_empty()
        );
    }

    #[test]
    fn flags_dates_and_text() {
        let raw = b"From: Alice <alice@example.test>\r\nSubject: =?utf-8?Q?Quarterly_r=C3=A9sults?=\r\nDate: Mon, 2 Mar 2026 10:00:00 +0100\r\nContent-Transfer-Encoding: base64\r\n\r\nc2VjcmV0IHBhc3N3b3JkIGluc2lkZQ==\r\n";
        let m = meta(&["\\Seen"], raw.len() as u64, 1_772_442_000);
        let mut b = 1 << 20;
        let t = |k: SearchKey, b: &mut u64| matches(&k, &m, raw, b, &LIM);
        assert!(t(SearchKey::Seen, &mut b));
        assert!(!t(SearchKey::Unseen, &mut b));
        assert!(t(SearchKey::From(b"ALICE".to_vec()), &mut b));
        assert!(t(SearchKey::Subject("résults".as_bytes().to_vec()), &mut b));
        assert!(t(SearchKey::Body(b"PASSWORD".to_vec()), &mut b));
        assert!(t(SearchKey::Text(b"quarterly".to_vec()), &mut b));
        assert!(!t(SearchKey::Body(b"absent".to_vec()), &mut b));
        let mar2 = mime::days_from_civil(2026, 3, 2);
        assert!(t(SearchKey::SentOn(mar2), &mut b));
        assert!(t(SearchKey::SentSince(mar2 - 1), &mut b));
        assert!(!t(SearchKey::SentBefore(mar2), &mut b));
        assert!(t(
            SearchKey::Or(
                Box::new(SearchKey::Deleted),
                Box::new(SearchKey::Larger(10))
            ),
            &mut b
        ));
        assert!(t(SearchKey::Header("date".into(), Vec::new()), &mut b));
        assert!(!t(SearchKey::Header("x-none".into(), Vec::new()), &mut b));
    }

    #[test]
    fn budget_stops_text_scans() {
        let raw = b"Subject: x\r\n\r\nneedle here\r\n";
        let m = meta(&[], raw.len() as u64, 0);
        let mut b = 3;
        assert!(!matches(
            &SearchKey::Body(b"needle".to_vec()),
            &m,
            raw,
            &mut b,
            &LIM
        ));
        assert_eq!(b, 0);
    }

    #[test]
    fn civil_round_trip() {
        for d in [-1000i64, 0, 1, 20_000, 20_514] {
            let (y, m, dd) = civil_from_days(d);
            assert_eq!(mime::days_from_civil(y, m, dd), d);
        }
        assert_eq!(SearchKey::On(0).to_string(), "ON 1-Jan-1970");
    }
}
