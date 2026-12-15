//! A tolerant, bounded parser for IMAP4rev1 commands.
//!
//! The input is one complete command as received: lines and literal data in order, literal
//! markers (`{n}`, `{n+}`) followed by CRLF (or LF) and `n` bytes. Every construct that
//! nests or repeats is bounded by [`ParseLimits`]. The parser never panics and never
//! allocates more than a small multiple of its input.

use std::ops::Range;

use crate::events::FlagOp;
use crate::mime::{days_from_civil, month_number};
use crate::persona::IMAP_VERBS;
use crate::search::{SearchKey, SeqNum, SeqSet};
use crate::store::MailDate;

/// Bounds applied while parsing.
#[derive(Clone, Copy, Debug)]
pub(crate) struct ParseLimits {
    pub nesting: usize,
    pub ranges: usize,
    pub search_keys: usize,
    pub fetch_items: usize,
    pub id_fields: usize,
    pub flags: usize,
    pub case_insensitive: bool,
}

/// Why a command was not parsed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum FailKind {
    /// No usable tag.
    BadTag,
    /// The verb is not one the engine implements.
    Unknown,
    /// Malformed arguments.
    Syntax(String),
    /// A bound was exceeded.
    Limit(String),
}

/// A failed parse, with whatever was recognised before the failure.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ParseFailure {
    pub tag: Option<Vec<u8>>,
    pub verb: Option<String>,
    pub kind: FailKind,
}

/// A section specification (`1.2.HEADER.FIELDS (From)`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Section {
    pub part: Vec<u32>,
    pub text: Option<SectionText>,
}

/// The textual part of a section.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum SectionText {
    Header,
    HeaderFields { not: bool, fields: Vec<Vec<u8>> },
    Text,
    Mime,
}

/// One FETCH data item.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum FetchItem {
    Envelope,
    Flags,
    InternalDate,
    Rfc822,
    Rfc822Header,
    Rfc822Size,
    Rfc822Text,
    /// Non-extensible body structure.
    Body,
    BodyStructure,
    Uid,
    Section {
        peek: bool,
        section: Section,
        partial: Option<(u32, u32)>,
    },
}

/// ID parameter pairs; `None` values are NIL.
pub(crate) type IdFields = Vec<(Vec<u8>, Option<Vec<u8>>)>;

/// Parsed arguments.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Args {
    None,
    Login {
        user: Vec<u8>,
        pass: Vec<u8>,
        /// Span of the password argument in the command bytes (for redaction).
        pass_span: Range<usize>,
    },
    Authenticate {
        mechanism: String,
        /// Initial response, still base64.
        initial: Option<Vec<u8>>,
        initial_span: Option<Range<usize>>,
    },
    Id(Option<IdFields>),
    Enable(Vec<String>),
    List {
        reference: Vec<u8>,
        pattern: Vec<u8>,
    },
    Mailbox(Vec<u8>),
    Rename(Vec<u8>, Vec<u8>),
    Status {
        mailbox: Vec<u8>,
        items: Vec<String>,
    },
    Search {
        charset: Option<String>,
        key: SearchKey,
        /// Span of the criteria in the command bytes.
        span: Range<usize>,
    },
    Fetch {
        set: SeqSet,
        items: Vec<FetchItem>,
    },
    Store {
        set: SeqSet,
        op: FlagOp,
        silent: bool,
        flags: Vec<String>,
    },
    Copy {
        set: SeqSet,
        mailbox: Vec<u8>,
    },
    UidExpunge(SeqSet),
}

/// A parsed command.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Command {
    pub tag: Vec<u8>,
    /// Upper-case verb; the sub-command for UID commands.
    pub verb: String,
    /// `UID` prefix.
    pub uid: bool,
    pub args: Args,
    /// The verb was not all upper case.
    pub lowercase: bool,
}

/// The beginning of an APPEND, up to and including its message literal marker.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct AppendStart {
    pub tag: Vec<u8>,
    pub mailbox: Vec<u8>,
    pub flags: Vec<String>,
    pub date: Option<(MailDate, String)>,
    pub size: u64,
    pub nonsync: bool,
}

type PResult<T> = Result<T, FailKind>;

fn syn<T>(msg: &str) -> PResult<T> {
    Err(FailKind::Syntax(msg.to_owned()))
}

fn is_atom_char(b: u8) -> bool {
    b.is_ascii_graphic() && !matches!(b, b'(' | b')' | b'{' | b'%' | b'*' | b'"' | b'\\' | b']')
}

fn is_astring_char(b: u8) -> bool {
    is_atom_char(b) || b == b']'
}

fn is_tag_char(b: u8) -> bool {
    is_astring_char(b) && b != b'+'
}

fn is_list_char(b: u8) -> bool {
    is_atom_char(b) || matches!(b, b'%' | b'*' | b']')
}

struct P<'a> {
    b: &'a [u8],
    pos: usize,
    lim: &'a ParseLimits,
    depth: usize,
    keys: usize,
}

impl<'a> P<'a> {
    fn peek(&self) -> Option<u8> {
        self.b.get(self.pos).copied()
    }

    fn at_end(&self) -> bool {
        self.pos >= self.b.len()
    }

    fn eat(&mut self, c: u8) -> bool {
        if self.peek() == Some(c) {
            self.pos += 1;
            true
        } else {
            false
        }
    }

    fn sp(&mut self) -> PResult<()> {
        if self.eat(b' ') {
            Ok(())
        } else {
            syn("expected a space")
        }
    }

    fn end(&self) -> PResult<()> {
        if self.at_end() {
            Ok(())
        } else {
            syn("unexpected characters at the end of the command")
        }
    }

    fn take_while(&mut self, f: impl Fn(u8) -> bool) -> &'a [u8] {
        let start = self.pos;
        while self.peek().is_some_and(&f) {
            self.pos += 1;
        }
        self.b.get(start..self.pos).unwrap_or(&[])
    }

    fn atom(&mut self) -> PResult<&'a [u8]> {
        let a = self.take_while(is_atom_char);
        if a.is_empty() {
            syn("expected an atom")
        } else {
            Ok(a)
        }
    }

    /// An atom compared as a keyword (upper-cased when case-insensitive).
    fn keyword(&mut self) -> PResult<String> {
        let a = self.atom()?;
        Ok(self.norm(a))
    }

    fn norm(&self, a: &[u8]) -> String {
        let s = String::from_utf8_lossy(a);
        if self.lim.case_insensitive {
            s.to_ascii_uppercase()
        } else {
            s.into_owned()
        }
    }

    fn number(&mut self) -> PResult<u32> {
        let d = self.take_while(|b| b.is_ascii_digit());
        if d.is_empty() || d.len() > 10 {
            return syn("expected a number");
        }
        std::str::from_utf8(d)
            .ok()
            .and_then(|s| s.parse::<u32>().ok())
            .map_or_else(|| syn("number out of range"), Ok)
    }

    fn number64(&mut self) -> PResult<u64> {
        let d = self.take_while(|b| b.is_ascii_digit());
        if d.is_empty() || d.len() > 20 {
            return syn("expected a number");
        }
        std::str::from_utf8(d)
            .ok()
            .and_then(|s| s.parse::<u64>().ok())
            .map_or_else(|| syn("number out of range"), Ok)
    }

    fn quoted(&mut self) -> PResult<Vec<u8>> {
        if !self.eat(b'"') {
            return syn("expected a quoted string");
        }
        let mut out = Vec::new();
        loop {
            match self.peek() {
                None => return syn("unterminated quoted string"),
                Some(b'"') => {
                    self.pos += 1;
                    return Ok(out);
                }
                Some(b'\\') => {
                    self.pos += 1;
                    match self.peek() {
                        Some(c @ (b'"' | b'\\')) => {
                            out.push(c);
                            self.pos += 1;
                        }
                        _ => return syn("bad escape in quoted string"),
                    }
                }
                Some(b'\r' | b'\n' | 0) => return syn("CR, LF or NUL in quoted string"),
                Some(c) => {
                    out.push(c);
                    self.pos += 1;
                }
            }
        }
    }

    fn literal(&mut self) -> PResult<&'a [u8]> {
        if !self.eat(b'{') {
            return syn("expected a literal");
        }
        let n = self.number64()?;
        self.eat(b'+');
        if !self.eat(b'}') {
            return syn("bad literal marker");
        }
        self.eat(b'\r');
        if !self.eat(b'\n') {
            return syn("literal marker not at the end of a line");
        }
        let n = usize::try_from(n).map_err(|_| FailKind::Syntax("literal too large".into()))?;
        let end = self
            .pos
            .checked_add(n)
            .filter(|e| *e <= self.b.len())
            .ok_or_else(|| FailKind::Syntax("literal shorter than announced".into()))?;
        let data = self.b.get(self.pos..end).unwrap_or(&[]);
        self.pos = end;
        Ok(data)
    }

    fn string(&mut self) -> PResult<Vec<u8>> {
        match self.peek() {
            Some(b'"') => self.quoted(),
            Some(b'{') => self.literal().map(<[u8]>::to_vec),
            _ => syn("expected a string"),
        }
    }

    fn astring(&mut self) -> PResult<Vec<u8>> {
        match self.peek() {
            Some(b'"' | b'{') => self.string(),
            _ => {
                let a = self.take_while(is_astring_char);
                if a.is_empty() {
                    syn("expected an astring")
                } else {
                    Ok(a.to_vec())
                }
            }
        }
    }

    fn nstring(&mut self) -> PResult<Option<Vec<u8>>> {
        if self.peek_ci(b"NIL") && !self.b.get(self.pos + 3).is_some_and(|c| is_atom_char(*c)) {
            self.pos += 3;
            return Ok(None);
        }
        self.string().map(Some)
    }

    fn peek_ci(&self, w: &[u8]) -> bool {
        self.b
            .get(self.pos..self.pos + w.len())
            .is_some_and(|s| s.eq_ignore_ascii_case(w))
    }

    fn list_mailbox(&mut self) -> PResult<Vec<u8>> {
        match self.peek() {
            Some(b'"' | b'{') => self.string(),
            _ => {
                let a = self.take_while(is_list_char);
                if a.is_empty() {
                    syn("expected a mailbox pattern")
                } else {
                    Ok(a.to_vec())
                }
            }
        }
    }

    fn enter(&mut self) -> PResult<()> {
        self.depth += 1;
        if self.depth > self.lim.nesting {
            Err(FailKind::Limit("parentheses nested too deeply".into()))
        } else {
            Ok(())
        }
    }

    fn leave(&mut self) {
        self.depth = self.depth.saturating_sub(1);
    }

    fn seq_num(&mut self) -> PResult<SeqNum> {
        if self.eat(b'*') {
            Ok(SeqNum::Star)
        } else {
            let n = self.number()?;
            if n == 0 {
                return syn("sequence numbers start at 1");
            }
            Ok(SeqNum::Num(n))
        }
    }

    fn seq_set(&mut self) -> PResult<SeqSet> {
        let mut out = Vec::new();
        loop {
            let a = self.seq_num()?;
            let b = if self.eat(b':') { self.seq_num()? } else { a };
            out.push((a, b));
            if out.len() > self.lim.ranges {
                return Err(FailKind::Limit("too many ranges in a sequence set".into()));
            }
            if !self.eat(b',') {
                break;
            }
        }
        Ok(SeqSet(out))
    }

    fn flag(&mut self) -> PResult<String> {
        if self.eat(b'\\') {
            if self.eat(b'*') {
                return Ok("\\*".into());
            }
            let a = self.atom()?;
            Ok(format!("\\{}", String::from_utf8_lossy(a)))
        } else {
            Ok(String::from_utf8_lossy(self.atom()?).into_owned())
        }
    }

    fn flag_list(&mut self) -> PResult<Vec<String>> {
        if !self.eat(b'(') {
            return syn("expected a flag list");
        }
        let mut out = Vec::new();
        if self.eat(b')') {
            return Ok(out);
        }
        loop {
            out.push(self.flag()?);
            if out.len() > self.lim.flags {
                return Err(FailKind::Limit("too many flags".into()));
            }
            if self.eat(b')') {
                return Ok(out);
            }
            self.sp()?;
        }
    }

    /// `d-Mon-yyyy`, optionally quoted, as a day number.
    fn date(&mut self) -> PResult<i64> {
        let q = self.eat(b'"');
        let day = self.number()?;
        if !self.eat(b'-') {
            return syn("bad date");
        }
        let mon = self.take_while(|b| b.is_ascii_alphabetic());
        if !self.eat(b'-') {
            return syn("bad date");
        }
        let year = self.number()?;
        if q && !self.eat(b'"') {
            return syn("bad date");
        }
        let month = month_number(mon).filter(|_| mon.len() == 3);
        match month {
            Some(m) if (1..=31).contains(&day) && (1..=9999).contains(&year) => {
                Ok(days_from_civil(i64::from(year), m, day))
            }
            _ => syn("bad date"),
        }
    }

    /// `"dd-Mon-yyyy hh:mm:ss +zzzz"`.
    fn date_time(&mut self) -> PResult<(MailDate, String)> {
        let start = self.pos;
        let s = self.quoted()?;
        let text = String::from_utf8_lossy(&s).into_owned();
        let parsed = parse_date_time(&text).ok_or_else(|| FailKind::Syntax("bad date-time".into()));
        let _ = start;
        parsed.map(|d| (d, text))
    }

    fn header_list(&mut self) -> PResult<Vec<Vec<u8>>> {
        if !self.eat(b'(') {
            return syn("expected a header list");
        }
        let mut out = Vec::new();
        loop {
            out.push(self.astring()?);
            if out.len() > self.lim.fetch_items.saturating_mul(4) {
                return Err(FailKind::Limit("too many header fields".into()));
            }
            if self.eat(b')') {
                return Ok(out);
            }
            self.sp()?;
        }
    }

    fn section(&mut self) -> PResult<Section> {
        if !self.eat(b'[') {
            return syn("expected a section");
        }
        let mut part = Vec::new();
        let mut text = None;
        if self.eat(b']') {
            return Ok(Section { part, text });
        }
        loop {
            if self.peek().is_some_and(|b| b.is_ascii_digit()) {
                let n = self.number()?;
                if n == 0 {
                    return syn("part numbers start at 1");
                }
                part.push(n);
                if part.len() > self.lim.nesting {
                    return Err(FailKind::Limit("section part too deep".into()));
                }
                if self.eat(b'.') {
                    continue;
                }
                break;
            }
            let kw = self.take_while(|b| b.is_ascii_alphabetic() || b == b'.');
            let kw = String::from_utf8_lossy(kw).to_ascii_uppercase();
            text = Some(match kw.as_str() {
                "HEADER" => SectionText::Header,
                "TEXT" => SectionText::Text,
                "MIME" if !part.is_empty() => SectionText::Mime,
                "HEADER.FIELDS" | "HEADER.FIELDS.NOT" => {
                    self.sp()?;
                    let fields = self.header_list()?;
                    SectionText::HeaderFields {
                        not: kw.ends_with(".NOT"),
                        fields,
                    }
                }
                _ => return syn("bad section"),
            });
            break;
        }
        if !self.eat(b']') {
            return syn("expected ']'");
        }
        Ok(Section { part, text })
    }

    fn fetch_att(&mut self) -> PResult<Vec<FetchItem>> {
        let kw = self.take_while(|b| b.is_ascii_alphanumeric() || b == b'.');
        let kw = self.norm(kw);
        Ok(match kw.as_str() {
            "ALL" => vec![
                FetchItem::Flags,
                FetchItem::InternalDate,
                FetchItem::Rfc822Size,
                FetchItem::Envelope,
            ],
            "FAST" => vec![
                FetchItem::Flags,
                FetchItem::InternalDate,
                FetchItem::Rfc822Size,
            ],
            "FULL" => vec![
                FetchItem::Flags,
                FetchItem::InternalDate,
                FetchItem::Rfc822Size,
                FetchItem::Envelope,
                FetchItem::Body,
            ],
            "ENVELOPE" => vec![FetchItem::Envelope],
            "FLAGS" => vec![FetchItem::Flags],
            "INTERNALDATE" => vec![FetchItem::InternalDate],
            "RFC822" => vec![FetchItem::Rfc822],
            "RFC822.HEADER" => vec![FetchItem::Rfc822Header],
            "RFC822.SIZE" => vec![FetchItem::Rfc822Size],
            "RFC822.TEXT" => vec![FetchItem::Rfc822Text],
            "BODYSTRUCTURE" => vec![FetchItem::BodyStructure],
            "UID" => vec![FetchItem::Uid],
            "BODY" | "BODY.PEEK" => {
                let peek = kw == "BODY.PEEK";
                if self.peek() != Some(b'[') {
                    if peek {
                        return syn("BODY.PEEK needs a section");
                    }
                    return Ok(vec![FetchItem::Body]);
                }
                let section = self.section()?;
                let partial = if self.eat(b'<') {
                    let start = self.number()?;
                    if !self.eat(b'.') {
                        return syn("bad partial");
                    }
                    let len = self.number()?;
                    if len == 0 || !self.eat(b'>') {
                        return syn("bad partial");
                    }
                    Some((start, len))
                } else {
                    None
                };
                vec![FetchItem::Section {
                    peek,
                    section,
                    partial,
                }]
            }
            _ => return syn("unknown fetch attribute"),
        })
    }

    fn fetch_items(&mut self) -> PResult<Vec<FetchItem>> {
        let mut items = Vec::new();
        if self.eat(b'(') {
            self.enter()?;
            loop {
                items.extend(self.fetch_att()?);
                if items.len() > self.lim.fetch_items {
                    return Err(FailKind::Limit("too many fetch items".into()));
                }
                if self.eat(b')') {
                    break;
                }
                self.sp()?;
            }
            self.leave();
        } else {
            items = self.fetch_att()?;
        }
        Ok(items)
    }

    fn search_key(&mut self) -> PResult<SearchKey> {
        self.keys += 1;
        if self.keys > self.lim.search_keys {
            return Err(FailKind::Limit("too many search keys".into()));
        }
        if self.eat(b'(') {
            self.enter()?;
            let mut v = Vec::new();
            loop {
                v.push(self.search_key()?);
                if self.eat(b')') {
                    break;
                }
                self.sp()?;
            }
            self.leave();
            return Ok(SearchKey::And(v));
        }
        if self.peek().is_some_and(|b| b.is_ascii_digit() || b == b'*') {
            return self.seq_set().map(SearchKey::Seq);
        }
        let kw = self.keyword()?;
        let s = |p: &mut Self| -> PResult<Vec<u8>> {
            p.sp()?;
            p.astring()
        };
        Ok(match kw.as_str() {
            "ALL" => SearchKey::All,
            "ANSWERED" => SearchKey::Answered,
            "DELETED" => SearchKey::Deleted,
            "DRAFT" => SearchKey::Draft,
            "FLAGGED" => SearchKey::Flagged,
            "SEEN" => SearchKey::Seen,
            "NEW" => SearchKey::New,
            "OLD" => SearchKey::Old,
            "RECENT" => SearchKey::Recent,
            "UNANSWERED" => SearchKey::Unanswered,
            "UNDELETED" => SearchKey::Undeleted,
            "UNDRAFT" => SearchKey::Undraft,
            "UNFLAGGED" => SearchKey::Unflagged,
            "UNSEEN" => SearchKey::Unseen,
            "KEYWORD" | "UNKEYWORD" => {
                self.sp()?;
                let k = String::from_utf8_lossy(self.atom()?).into_owned();
                if kw == "KEYWORD" {
                    SearchKey::Keyword(k)
                } else {
                    SearchKey::Unkeyword(k)
                }
            }
            "BCC" => SearchKey::Bcc(s(self)?),
            "CC" => SearchKey::Cc(s(self)?),
            "FROM" => SearchKey::From(s(self)?),
            "TO" => SearchKey::To(s(self)?),
            "SUBJECT" => SearchKey::Subject(s(self)?),
            "BODY" => SearchKey::Body(s(self)?),
            "TEXT" => SearchKey::Text(s(self)?),
            "HEADER" => {
                let h = s(self)?;
                let v = s(self)?;
                SearchKey::Header(String::from_utf8_lossy(&h).into_owned(), v)
            }
            "BEFORE" | "ON" | "SINCE" | "SENTBEFORE" | "SENTON" | "SENTSINCE" => {
                self.sp()?;
                let d = self.date()?;
                match kw.as_str() {
                    "BEFORE" => SearchKey::Before(d),
                    "ON" => SearchKey::On(d),
                    "SINCE" => SearchKey::Since(d),
                    "SENTBEFORE" => SearchKey::SentBefore(d),
                    "SENTON" => SearchKey::SentOn(d),
                    _ => SearchKey::SentSince(d),
                }
            }
            "LARGER" | "SMALLER" => {
                self.sp()?;
                let n = self.number64()?;
                if kw == "LARGER" {
                    SearchKey::Larger(n)
                } else {
                    SearchKey::Smaller(n)
                }
            }
            "UID" => {
                self.sp()?;
                SearchKey::UidSet(self.seq_set()?)
            }
            "NOT" => {
                self.sp()?;
                self.enter()?;
                let k = self.search_key()?;
                self.leave();
                SearchKey::Not(Box::new(k))
            }
            "OR" => {
                self.sp()?;
                self.enter()?;
                let a = self.search_key()?;
                self.sp()?;
                let b = self.search_key()?;
                self.leave();
                SearchKey::Or(Box::new(a), Box::new(b))
            }
            _ => return syn("unknown search key"),
        })
    }
}

/// Parses `dd-Mon-yyyy hh:mm:ss +zzzz` (day may be space-padded).
pub(crate) fn parse_date_time(s: &str) -> Option<MailDate> {
    let s = s.trim_start();
    let (date, rest) = s.split_once(' ')?;
    let (time, zone) = rest.trim_start().split_once(' ')?;
    let mut d = date.split('-');
    let day: u32 = d.next()?.trim().parse().ok()?;
    let month = month_number(d.next()?.as_bytes())?;
    let year: i64 = d.next()?.parse().ok()?;
    let mut t = time.split(':');
    let h: i64 = t.next()?.parse().ok()?;
    let m: i64 = t.next()?.parse().ok()?;
    let sec: i64 = t.next()?.parse().ok()?;
    if !(1..=31).contains(&day) || h > 23 || m > 59 || sec > 60 || !(1..=9999).contains(&year) {
        return None;
    }
    let zb = zone.as_bytes();
    if zb.len() != 5 || !matches!(zb.first(), Some(b'+' | b'-')) {
        return None;
    }
    let zh: i64 = zone.get(1..3)?.parse().ok()?;
    let zm: i64 = zone.get(3..5)?.parse().ok()?;
    let mut off = zh * 60 + zm;
    if zb.first() == Some(&b'-') {
        off = -off;
    }
    let days = days_from_civil(year, month, day);
    let local = days * 86_400 + h * 3600 + m * 60 + sec;
    Some(MailDate {
        unix: local - off * 60,
        offset_minutes: i16::try_from(off).ok()?,
    })
}

/// Reads the tag and verb. Returns (tag, verb as sent, position after the verb).
fn head(b: &[u8]) -> Result<(&[u8], &[u8], usize), ParseFailure> {
    let tag_len = b.iter().position(|&c| !is_tag_char(c)).unwrap_or(b.len());
    let tag = b.get(..tag_len).unwrap_or(&[]);
    if tag.is_empty() || b.get(tag_len) != Some(&b' ') {
        return Err(ParseFailure {
            tag: None,
            verb: None,
            kind: FailKind::BadTag,
        });
    }
    let vstart = tag_len + 1;
    let vlen = b
        .get(vstart..)
        .unwrap_or(&[])
        .iter()
        .position(|&c| !c.is_ascii_alphanumeric() && c != b'-' && c != b'_')
        .unwrap_or(b.len().saturating_sub(vstart));
    let verb = b.get(vstart..vstart + vlen).unwrap_or(&[]);
    if verb.is_empty() {
        return Err(ParseFailure {
            tag: Some(tag.to_vec()),
            verb: None,
            kind: FailKind::Syntax("missing command".into()),
        });
    }
    Ok((tag, verb, vstart + vlen))
}

/// The tag of a command, if one can be read.
pub(crate) fn tag_of(b: &[u8]) -> Option<Vec<u8>> {
    head(b).ok().map(|(t, _, _)| t.to_vec())
}

/// The verb of a command as sent, if one can be read.
pub(crate) fn raw_verb_of(b: &[u8]) -> Option<String> {
    head(b)
        .ok()
        .map(|(_, v, _)| String::from_utf8_lossy(v).into_owned())
}

/// A literal marker (`{n}` / `{n+}`) at the end of a line: (size, non-synchronising).
pub(crate) fn literal_marker(line: &[u8]) -> Option<(u64, bool)> {
    let inner = line.strip_suffix(b"}")?;
    let open = inner.iter().rposition(|&b| b == b'{')?;
    let mut num = inner.get(open + 1..)?;
    let nonsync = num.last() == Some(&b'+');
    if nonsync {
        num = num.get(..num.len() - 1)?;
    }
    if num.is_empty() || num.len() > 20 || !num.iter().all(u8::is_ascii_digit) {
        return None;
    }
    let n = std::str::from_utf8(num).ok()?.parse::<u64>().ok()?;
    Some((n, nonsync))
}

/// Recognises the beginning of an APPEND whose message literal marker ends `b`.
pub(crate) fn parse_append_start(b: &[u8], lim: &ParseLimits) -> Option<AppendStart> {
    let (tag, verb, after) = head(b).ok()?;
    let verb_norm = if lim.case_insensitive {
        String::from_utf8_lossy(verb).to_ascii_uppercase()
    } else {
        String::from_utf8_lossy(verb).into_owned()
    };
    if verb_norm != "APPEND" {
        return None;
    }
    let mut p = P {
        b,
        pos: after,
        lim,
        depth: 0,
        keys: 0,
    };
    p.sp().ok()?;
    let mailbox = p.astring().ok()?;
    p.sp().ok()?;
    let mut flags = Vec::new();
    if p.peek() == Some(b'(') {
        flags = p.flag_list().ok()?;
        p.sp().ok()?;
    }
    let mut date = None;
    if p.peek() == Some(b'"') {
        date = Some(p.date_time().ok()?);
        p.sp().ok()?;
    }
    let rest = b.get(p.pos..)?;
    let (size, nonsync) = literal_marker(rest)?;
    // The marker must be all that is left.
    if !rest.starts_with(b"{") {
        return None;
    }
    Some(AppendStart {
        tag: tag.to_vec(),
        mailbox,
        flags,
        date,
        size,
        nonsync,
    })
}

/// Parses one complete command.
pub(crate) fn parse_command(b: &[u8], lim: &ParseLimits) -> Result<Command, ParseFailure> {
    let (tag, verb_raw, after) = head(b)?;
    let lowercase = verb_raw.iter().any(u8::is_ascii_lowercase);
    let verb = if lim.case_insensitive {
        String::from_utf8_lossy(verb_raw).to_ascii_uppercase()
    } else {
        String::from_utf8_lossy(verb_raw).into_owned()
    };
    let fail = |verb: Option<String>, kind: FailKind| ParseFailure {
        tag: Some(tag.to_vec()),
        verb,
        kind,
    };
    if !IMAP_VERBS.contains(&verb.as_str()) {
        return Err(fail(Some(verb), FailKind::Unknown));
    }
    let mut p = P {
        b,
        pos: after,
        lim,
        depth: 0,
        keys: 0,
    };
    let mut uid = false;
    let mut verb = verb;
    if verb == "UID" {
        uid = true;
        if p.sp().is_err() {
            return Err(fail(
                Some(verb),
                FailKind::Syntax("UID needs a command".into()),
            ));
        }
        let sub = match p.atom() {
            Ok(a) => p.norm(a),
            Err(k) => return Err(fail(Some(verb), k)),
        };
        if !matches!(
            sub.as_str(),
            "FETCH" | "SEARCH" | "STORE" | "COPY" | "MOVE" | "EXPUNGE"
        ) {
            return Err(fail(
                Some(verb),
                FailKind::Syntax(format!("unknown UID command {sub}")),
            ));
        }
        verb = sub;
    }
    let args = parse_args(&mut p, &verb, uid).map_err(|k| fail(Some(verb.clone()), k))?;
    Ok(Command {
        tag: tag.to_vec(),
        verb,
        uid,
        args,
        lowercase,
    })
}

fn parse_args(p: &mut P<'_>, verb: &str, uid: bool) -> PResult<Args> {
    let args = match verb {
        "CAPABILITY" | "NOOP" | "LOGOUT" | "STARTTLS" | "NAMESPACE" | "CHECK" | "CLOSE"
        | "UNSELECT" | "IDLE" => Args::None,
        "EXPUNGE" if !uid => Args::None,
        "EXPUNGE" => {
            p.sp()?;
            Args::UidExpunge(p.seq_set()?)
        }
        "LOGIN" => {
            p.sp()?;
            let user = p.astring()?;
            p.sp()?;
            let start = p.pos;
            let pass = p.astring()?;
            Args::Login {
                user,
                pass,
                pass_span: start..p.pos,
            }
        }
        "AUTHENTICATE" => {
            p.sp()?;
            let mech = p.keyword()?.to_ascii_uppercase();
            let mut initial = None;
            let mut initial_span = None;
            if p.eat(b' ') {
                let start = p.pos;
                let ir =
                    p.take_while(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'='));
                if ir.is_empty() {
                    return syn("bad initial response");
                }
                initial = Some(ir.to_vec());
                initial_span = Some(start..p.pos);
            }
            Args::Authenticate {
                mechanism: mech,
                initial,
                initial_span,
            }
        }
        "ID" => {
            p.sp()?;
            if p.peek() == Some(b'(') {
                p.pos += 1;
                let mut fields = Vec::new();
                if !p.eat(b')') {
                    loop {
                        let k = p.string()?;
                        p.sp()?;
                        let v = p.nstring()?;
                        fields.push((k, v));
                        if fields.len() > p.lim.id_fields {
                            return Err(FailKind::Limit("too many ID fields".into()));
                        }
                        if p.eat(b')') {
                            break;
                        }
                        p.sp()?;
                    }
                }
                Args::Id(Some(fields))
            } else if p.nstring()?.is_none() {
                Args::Id(None)
            } else {
                return syn("ID expects a list or NIL");
            }
        }
        "ENABLE" => {
            let mut caps = Vec::new();
            while p.eat(b' ') {
                caps.push(String::from_utf8_lossy(p.atom()?).to_ascii_uppercase());
                if caps.len() > p.lim.flags {
                    return Err(FailKind::Limit("too many capabilities".into()));
                }
            }
            if caps.is_empty() {
                return syn("ENABLE needs a capability");
            }
            Args::Enable(caps)
        }
        "LIST" | "LSUB" => {
            p.sp()?;
            let reference = p.astring().or_else(|_| p.list_mailbox())?;
            p.sp()?;
            let pattern = p.list_mailbox()?;
            Args::List { reference, pattern }
        }
        "SELECT" | "EXAMINE" | "CREATE" | "DELETE" | "SUBSCRIBE" | "UNSUBSCRIBE" => {
            p.sp()?;
            Args::Mailbox(p.astring()?)
        }
        "RENAME" => {
            p.sp()?;
            let a = p.astring()?;
            p.sp()?;
            let b = p.astring()?;
            Args::Rename(a, b)
        }
        "STATUS" => {
            p.sp()?;
            let mailbox = p.astring()?;
            p.sp()?;
            if !p.eat(b'(') {
                return syn("STATUS needs an item list");
            }
            let mut items = Vec::new();
            loop {
                let k = p.keyword()?.to_ascii_uppercase();
                if !matches!(
                    k.as_str(),
                    "MESSAGES" | "RECENT" | "UIDNEXT" | "UIDVALIDITY" | "UNSEEN"
                ) {
                    return syn("unknown STATUS item");
                }
                items.push(k);
                if items.len() > 16 {
                    return Err(FailKind::Limit("too many STATUS items".into()));
                }
                if p.eat(b')') {
                    break;
                }
                p.sp()?;
            }
            Args::Status { mailbox, items }
        }
        "SEARCH" => {
            p.sp()?;
            let mut charset = None;
            if p.peek_ci(b"CHARSET ") {
                p.pos += 8;
                charset = Some(String::from_utf8_lossy(&p.astring()?).to_ascii_uppercase());
                p.sp()?;
            }
            let start = p.pos;
            let mut keys = vec![p.search_key()?];
            while p.eat(b' ') {
                keys.push(p.search_key()?);
            }
            let span = start..p.pos;
            let key = if keys.len() == 1 {
                keys.pop().unwrap_or(SearchKey::All)
            } else {
                SearchKey::And(keys)
            };
            Args::Search { charset, key, span }
        }
        "FETCH" => {
            p.sp()?;
            let set = p.seq_set()?;
            p.sp()?;
            let items = p.fetch_items()?;
            Args::Fetch { set, items }
        }
        "STORE" => {
            p.sp()?;
            let set = p.seq_set()?;
            p.sp()?;
            let op = if p.eat(b'+') {
                FlagOp::Add
            } else if p.eat(b'-') {
                FlagOp::Remove
            } else {
                FlagOp::Replace
            };
            let kw = p.take_while(|b| b.is_ascii_alphabetic() || b == b'.');
            let kw = String::from_utf8_lossy(kw).to_ascii_uppercase();
            let silent = match kw.as_str() {
                "FLAGS" => false,
                "FLAGS.SILENT" => true,
                _ => return syn("STORE expects FLAGS"),
            };
            p.sp()?;
            let flags = if p.peek() == Some(b'(') {
                p.flag_list()?
            } else {
                let mut v = vec![p.flag()?];
                while p.eat(b' ') {
                    v.push(p.flag()?);
                    if v.len() > p.lim.flags {
                        return Err(FailKind::Limit("too many flags".into()));
                    }
                }
                v
            };
            Args::Store {
                set,
                op,
                silent,
                flags,
            }
        }
        "COPY" | "MOVE" => {
            p.sp()?;
            let set = p.seq_set()?;
            p.sp()?;
            Args::Copy {
                set,
                mailbox: p.astring()?,
            }
        }
        // APPEND reaches here only without a literal (always malformed).
        _ => return syn("missing arguments"),
    };
    p.end()?;
    Ok(args)
}

#[cfg(test)]
mod tests {
    use super::*;

    const LIM: ParseLimits = ParseLimits {
        nesting: 8,
        ranges: 16,
        search_keys: 32,
        fetch_items: 16,
        id_fields: 8,
        flags: 8,
        case_insensitive: true,
    };

    fn parse(s: &[u8]) -> Result<Command, ParseFailure> {
        parse_command(s, &LIM)
    }

    #[test]
    fn simple_commands() {
        let c = parse(b"a1 capability").unwrap();
        assert_eq!(c.verb, "CAPABILITY");
        assert!(c.lowercase);
        assert_eq!(
            parse(b"a1 NOOP x").unwrap_err().kind,
            FailKind::Syntax("unexpected characters at the end of the command".into())
        );
        assert_eq!(parse(b"a1 FOO").unwrap_err().kind, FailKind::Unknown);
        assert_eq!(parse(b"(bad) NOOP").unwrap_err().kind, FailKind::BadTag);
        assert_eq!(parse(b"NOOP").unwrap_err().kind, FailKind::BadTag);
        assert_eq!(parse(b"a+ NOOP").unwrap_err().kind, FailKind::BadTag);
    }

    #[test]
    fn login_with_literals_in_every_position() {
        let c = parse(b"a LOGIN {5}\r\nalice {6+}\r\ns3cret").unwrap();
        match c.args {
            Args::Login {
                user,
                pass,
                pass_span,
            } => {
                assert_eq!(user, b"alice");
                assert_eq!(pass, b"s3cret");
                assert_eq!(
                    &b"a LOGIN {5}\r\nalice {6+}\r\ns3cret"[pass_span],
                    b"{6+}\r\ns3cret"
                );
            }
            other => panic!("{other:?}"),
        }
        let c = parse(b"a LOGIN \"al\\\"ice\" pw").unwrap();
        assert!(matches!(c.args, Args::Login { ref user, .. } if user == b"al\"ice"));
        assert!(parse(b"a LOGIN {9}\r\nshort").is_err());
        assert!(parse(b"a LOGIN \"open pw").is_err());
        let c = parse(b"a SELECT {5}\nINBOX").unwrap();
        assert_eq!(c.args, Args::Mailbox(b"INBOX".to_vec()));
        let c = parse(b"a RENAME {1}\r\na {1}\r\nb").unwrap();
        assert_eq!(c.args, Args::Rename(b"a".to_vec(), b"b".to_vec()));
        let c = parse(b"a ID (\"name\" {3}\r\nmua \"version\" NIL)").unwrap();
        assert_eq!(
            c.args,
            Args::Id(Some(vec![
                (b"name".to_vec(), Some(b"mua".to_vec())),
                (b"version".to_vec(), None)
            ]))
        );
        let c = parse(b"a SEARCH SUBJECT {4}\r\nx yz").unwrap();
        assert!(
            matches!(c.args, Args::Search { key: SearchKey::Subject(ref v), .. } if v == b"x yz")
        );
    }

    #[test]
    fn sequence_sets_and_limits() {
        let c = parse(b"a FETCH 1:3,5,7:* FLAGS").unwrap();
        match c.args {
            Args::Fetch { set, items } => {
                assert_eq!(set.0.len(), 3);
                assert_eq!(items, vec![FetchItem::Flags]);
            }
            other => panic!("{other:?}"),
        }
        assert!(parse(b"a FETCH 0 FLAGS").is_err());
        let many = format!("a FETCH {} FLAGS", vec!["1"; 17].join(","));
        assert!(matches!(
            parse(many.as_bytes()).unwrap_err().kind,
            FailKind::Limit(_)
        ));
        assert!(parse(b"a FETCH 99999999999 FLAGS").is_err());
    }

    #[test]
    fn fetch_items_and_sections() {
        let c = parse(b"a UID FETCH 1 (UID BODY.PEEK[1.2.HEADER.FIELDS (From To)]<0.100> BODY[] RFC822.SIZE BODYSTRUCTURE)").unwrap();
        assert!(c.uid);
        let Args::Fetch { items, .. } = c.args else {
            panic!()
        };
        assert_eq!(items.len(), 5);
        assert_eq!(
            items[1],
            FetchItem::Section {
                peek: true,
                section: Section {
                    part: vec![1, 2],
                    text: Some(SectionText::HeaderFields {
                        not: false,
                        fields: vec![b"From".to_vec(), b"To".to_vec()]
                    })
                },
                partial: Some((0, 100))
            }
        );
        let c = parse(b"a FETCH 1 full").unwrap();
        let Args::Fetch { items, .. } = c.args else {
            panic!()
        };
        assert_eq!(items.len(), 5);
        assert!(parse(b"a FETCH 1 BODY[MIME]").is_err());
        assert!(parse(b"a FETCH 1 BODY[1.MIME]").is_ok());
        assert!(parse(b"a FETCH 1 BODY.PEEK").is_err());
        assert!(parse(b"a FETCH 1 BODY[]<1.0>").is_err());
        assert!(parse(b"a FETCH 1 (FLAGS").is_err());
        assert!(parse(b"a FETCH 1 BINARY[1]").is_err());
    }

    #[test]
    fn search_keys() {
        let c =
            parse(b"a UID SEARCH CHARSET UTF-8 OR FROM alice (SINCE 1-Jan-2026 NOT SEEN) UID 1:*")
                .unwrap();
        let Args::Search { charset, key, .. } = c.args else {
            panic!()
        };
        assert_eq!(charset.as_deref(), Some("UTF-8"));
        let SearchKey::And(v) = key else { panic!() };
        assert_eq!(v.len(), 2);
        assert!(matches!(v[0], SearchKey::Or(..)));
        assert!(parse(b"a SEARCH SINCE 31-Foo-2026").is_err());
        assert!(parse(b"a SEARCH BOGUS").is_err());
        let deep = format!("a SEARCH {}ALL{}", "(".repeat(20), ")".repeat(20));
        assert!(matches!(
            parse(deep.as_bytes()).unwrap_err().kind,
            FailKind::Limit(_)
        ));
        let nots = format!("a SEARCH {}ALL", "NOT ".repeat(40));
        assert!(matches!(
            parse(nots.as_bytes()).unwrap_err().kind,
            FailKind::Limit(_)
        ));
    }

    #[test]
    fn store_and_status() {
        let c = parse(b"a STORE 1:2 +FLAGS.SILENT (\\Seen $Junk)").unwrap();
        assert_eq!(
            c.args,
            Args::Store {
                set: SeqSet(vec![(SeqNum::Num(1), SeqNum::Num(2))]),
                op: FlagOp::Add,
                silent: true,
                flags: vec!["\\Seen".into(), "$Junk".into()]
            }
        );
        let c = parse(b"a STORE 1 -FLAGS \\Deleted").unwrap();
        assert!(matches!(
            c.args,
            Args::Store {
                op: FlagOp::Remove,
                ..
            }
        ));
        let c = parse(b"a STATUS INBOX (UIDNEXT MESSAGES)").unwrap();
        assert!(
            matches!(c.args, Args::Status { ref items, .. } if items == &vec!["UIDNEXT".to_string(), "MESSAGES".to_string()])
        );
        assert!(parse(b"a STATUS INBOX (BOGUS)").is_err());
    }

    #[test]
    fn list_and_authenticate() {
        let c = parse(b"a LIST \"\" %").unwrap();
        assert_eq!(
            c.args,
            Args::List {
                reference: Vec::new(),
                pattern: b"%".to_vec()
            }
        );
        let c = parse(b"a LIST \"\" \"*\"").unwrap();
        assert!(matches!(c.args, Args::List { .. }));
        let c = parse(b"a AUTHENTICATE plain AGFsaWNlAHMzY3JldA==").unwrap();
        assert!(
            matches!(c.args, Args::Authenticate { ref mechanism, initial: Some(_), .. } if mechanism == "PLAIN")
        );
    }

    #[test]
    fn literal_table_for_every_astring_position() {
        // (command, expected arguments)
        let table: Vec<(&[u8], Args)> = vec![
            (b"a CREATE {3}\r\nfoo", Args::Mailbox(b"foo".to_vec())),
            (b"a DELETE {3+}\r\nfoo", Args::Mailbox(b"foo".to_vec())),
            (b"a SUBSCRIBE {3}\r\n(x)", Args::Mailbox(b"(x)".to_vec())),
            (
                b"a EXAMINE {6}\r\na\r\nb c",
                Args::Mailbox(b"a\r\nb c".to_vec()),
            ),
            (
                b"a LIST {0}\r\n {1}\r\n*",
                Args::List {
                    reference: Vec::new(),
                    pattern: b"*".to_vec(),
                },
            ),
            (
                b"a STATUS {5}\r\nINBOX (MESSAGES)",
                Args::Status {
                    mailbox: b"INBOX".to_vec(),
                    items: vec!["MESSAGES".into()],
                },
            ),
            (
                b"a COPY 1 {4}\r\nSent",
                Args::Copy {
                    set: SeqSet(vec![(SeqNum::Num(1), SeqNum::Num(1))]),
                    mailbox: b"Sent".to_vec(),
                },
            ),
            (
                b"a LOGIN {0}\r\n {0}\r\n",
                Args::Login {
                    user: Vec::new(),
                    pass: Vec::new(),
                    pass_span: 14..19,
                },
            ),
        ];
        for (raw, want) in table {
            let got =
                parse(raw).unwrap_or_else(|e| panic!("{:?}: {e:?}", String::from_utf8_lossy(raw)));
            assert_eq!(got.args, want, "{:?}", String::from_utf8_lossy(raw));
        }
        // Header names and search values as literals.
        let c = parse(b"a FETCH 1 BODY[HEADER.FIELDS ({7}\r\nSubject X-Y)]").unwrap();
        let Args::Fetch { items, .. } = c.args else {
            panic!()
        };
        assert!(
            matches!(&items[0], FetchItem::Section { section: Section { text: Some(SectionText::HeaderFields { fields, .. }), .. }, .. }
            if fields == &vec![b"Subject".to_vec(), b"X-Y".to_vec()])
        );
        let c = parse(b"a SEARCH HEADER {10}\r\nMessage-ID {3}\r\n<x>").unwrap();
        assert!(
            matches!(c.args, Args::Search { key: SearchKey::Header(ref f, ref v), .. } if f == "Message-ID" && v == b"<x>")
        );
        let c = parse(b"a SEARCH CHARSET {5}\r\nUTF-8 BODY {2}\r\n\xc3\xa9").unwrap();
        assert!(matches!(c.args, Args::Search { charset: Some(ref cs), .. } if cs == "UTF-8"));
        // Literals are refused where the grammar has atoms only.
        for raw in [
            &b"a FETCH {1}\r\n1 FLAGS"[..],
            b"a STORE 1 {6}\r\n+FLAGS (\\Seen)",
            b"a SEARCH {3}\r\nALL",
            b"{1}\r\na NOOP",
            b"a {4}\r\nNOOP",
        ] {
            assert!(parse(raw).is_err(), "{:?}", String::from_utf8_lossy(raw));
        }
        // A literal that claims more bytes than present, or a malformed length.
        for raw in [
            &b"a CREATE {4}\r\nfoo"[..],
            b"a CREATE {99999999999999999999}\r\n",
            b"a CREATE {-1}\r\nx",
            b"a CREATE {1}x",
        ] {
            assert!(parse(raw).is_err(), "{:?}", String::from_utf8_lossy(raw));
        }
    }

    #[test]
    fn hostile_nesting_in_every_list_position() {
        let deep = |open: &str, inner: &str, close: &str, n: usize| {
            format!("{}{inner}{}", open.repeat(n), close.repeat(n)).into_bytes()
        };
        let cases: Vec<Vec<u8>> = vec![
            [b"a SEARCH ".to_vec(), deep("(", "ALL", ")", 10_000)].concat(),
            [b"a SEARCH ".to_vec(), deep("NOT ", "ALL", "", 10_000)].concat(),
            [b"a SEARCH ".to_vec(), deep("OR ALL ", "ALL", "", 10_000)].concat(),
            [b"a FETCH 1 ".to_vec(), deep("(", "FLAGS", ")", 10_000)].concat(),
            [
                b"a STORE 1 FLAGS ".to_vec(),
                deep("(", "\\Seen", ")", 10_000),
            ]
            .concat(),
            [b"a ID ".to_vec(), deep("(", "\"a\" \"b\"", ")", 10_000)].concat(),
            [
                b"a STATUS INBOX ".to_vec(),
                deep("(", "MESSAGES", ")", 10_000),
            ]
            .concat(),
            [
                b"a FETCH 1 BODY[HEADER.FIELDS ".to_vec(),
                deep("(", "X", ")", 10_000),
                b"]".to_vec(),
            ]
            .concat(),
            [
                b"a FETCH 1 BODY[".to_vec(),
                "1.".repeat(10_000).into_bytes(),
                b"TEXT]".to_vec(),
            ]
            .concat(),
            [b"a SEARCH ".to_vec(), "(".repeat(100_000).into_bytes()].concat(),
            [b"a SEARCH ".to_vec(), ")".repeat(100_000).into_bytes()].concat(),
        ];
        for c in cases {
            let e = parse(&c).expect_err("hostile nesting is refused");
            assert!(
                matches!(e.kind, FailKind::Limit(_) | FailKind::Syntax(_)),
                "{:?}",
                e.kind
            );
        }
        // Within the limit, nesting is accepted.
        let ok = [b"a SEARCH ".to_vec(), deep("(", "ALL", ")", 7)].concat();
        assert!(parse(&ok).is_ok());
    }

    proptest::proptest! {
        #[test]
        fn parser_never_panics(input in proptest::collection::vec(proptest::prelude::any::<u8>(), 0..512)) {
            let _ = parse(&input);
            let _ = parse_append_start(&input, &LIM);
            let _ = literal_marker(&input);
        }

        #[test]
        fn parser_never_panics_on_command_shaped_input(
            verb in proptest::sample::select(vec![
                "LOGIN", "AUTHENTICATE", "ID", "ENABLE", "LIST", "LSUB", "STATUS", "SELECT",
                "SEARCH", "FETCH", "STORE", "COPY", "MOVE", "APPEND", "RENAME", "UID FETCH",
                "UID SEARCH", "UID EXPUNGE",
            ]),
            rest in proptest::collection::vec(proptest::sample::select(vec![
                " ", "(", ")", "[", "]", "<", ">", ".", "{3}\r\nabc", "{0+}\r\n", "\"", "\\",
                "*", ":", ",", "1", "4294967296", "BODY", "HEADER.FIELDS", "NOT", "OR", "NIL",
                "\r\n", "\u{0}", "\u{ff}",
            ]), 0..48),
        ) {
            let s = format!("t {verb} {}", rest.concat());
            let _ = parse(s.as_bytes());
        }
    }

    #[test]
    fn markers_and_append() {
        assert_eq!(literal_marker(b"a LOGIN {5}"), Some((5, false)));
        assert_eq!(literal_marker(b"a LOGIN {5+}"), Some((5, true)));
        assert_eq!(literal_marker(b"a LOGIN {}"), None);
        assert_eq!(literal_marker(b"a LOGIN {x}"), None);
        let a = parse_append_start(
            b"A3 APPEND Sent (\\Seen) \"14-Jul-2026 02:44:25 -0700\" {310}",
            &LIM,
        )
        .unwrap();
        assert_eq!(a.mailbox, b"Sent");
        assert_eq!(a.flags, vec!["\\Seen".to_string()]);
        assert_eq!(a.size, 310);
        let (d, _) = a.date.unwrap();
        assert_eq!(d.offset_minutes, -420);
        assert!(
            parse_append_start(b"A3 APPEND {4}\r\nSent {3+}", &LIM)
                .unwrap()
                .nonsync
        );
        assert!(parse_append_start(b"A3 LOGIN {3}", &LIM).is_none());
        assert!(parse_append_start(b"A3 APPEND Sent \"bad date\" {3}", &LIM).is_none());
        assert_eq!(
            parse_date_time(" 7-Jul-2026 00:00:00 +0000").map(|d| d.offset_minutes),
            Some(0)
        );
    }
}
