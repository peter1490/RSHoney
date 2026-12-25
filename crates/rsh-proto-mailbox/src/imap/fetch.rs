//! FETCH rendering: ENVELOPE, BODY/BODYSTRUCTURE and body sections, laid out as in RFC 3501
//! §7.4.2, computed from the tolerant MIME parser.

use std::borrow::Cow;
use std::collections::HashSet;
use std::ops::Range;

use super::parser::{Section, SectionText};
use super::wire::{self, StringStyle};
use crate::mime::{self, Address, Part};
use crate::persona::{BodyCase, FieldCase, Rfc2231Mode};
use crate::persona::{EnvelopeStyle, StructureStyle};
use crate::work;

/// Most fields of one name read for an ENVELOPE.
const MAX_DUPLICATES: usize = 16;

/// Layout choices of one persona.
#[derive(Clone, Debug)]
pub(crate) struct FetchStyle {
    pub case: BodyCase,
    pub field_case: FieldCase,
    /// A name the client quoted is quoted back.
    pub keep_quotes: bool,
    pub strings: StringStyle,
    pub rfc2231: Rfc2231Mode,
    /// Host of an ENVELOPE address without a domain.
    pub missing_host: String,
    pub envelope: EnvelopeStyle,
    pub structure: StructureStyle,
    pub header_blanks_kept: bool,
}

fn cased(s: &[u8], c: BodyCase) -> Vec<u8> {
    match c {
        BodyCase::Preserve => s.to_vec(),
        BodyCase::Upper => s.to_ascii_uppercase(),
        BodyCase::Lower => s.to_ascii_lowercase(),
    }
}

/// A header value as a text of ENVELOPE or BODYSTRUCTURE: unfolded and, unless the style
/// keeps them, without surrounding blanks.
fn header_text(v: &[u8], st: &FetchStyle) -> Vec<u8> {
    if !st.header_blanks_kept {
        return mime::unfold(v);
    }
    let start = v
        .iter()
        .position(|b| !matches!(b, b' ' | b'\t'))
        .unwrap_or(v.len());
    v.iter()
        .skip(start)
        .copied()
        .filter(|b| !matches!(b, b'\r' | b'\n'))
        .collect()
}

/// A header value, unfolded and trimmed; `None` when absent.
fn header_value(raw: &[u8], part: &Part, name: &str, st: &FetchStyle) -> Option<Vec<u8>> {
    part.field(raw, name).map(|v| header_text(v, st))
}

/// Subjects and display names: quoted as they are when nothing in them needs care, else
/// (with `collapse_text`) a literal with NUL replaced and white space collapsed.
fn text(out: &mut Vec<u8>, v: &[u8], st: &FetchStyle) {
    let is_space = |b: u8| matches!(b, b' ' | b'\t' | b'\r' | b'\n');
    let plain = !v
        .iter()
        .any(|&b| b >= 0x80 || matches!(b, 0 | b'\r' | b'\n' | b'\t' | b'"' | b'\\'))
        && v.first() != Some(&b' ')
        && v.last() != Some(&b' ')
        && !v.windows(2).any(|w| w == b"  ");
    if !st.envelope.collapse_text || plain {
        wire::string(out, v, st.strings);
        return;
    }
    let mut kept = Vec::with_capacity(v.len());
    for word in v.split(|&b| is_space(b)).filter(|w| !w.is_empty()) {
        if !kept.is_empty() {
            kept.push(b' ');
        }
        kept.extend(word.iter().map(|&b| if b == 0 { 0x80 } else { b }));
    }
    if kept.is_empty() {
        out.extend_from_slice(b"\"\"");
    } else {
        wire::literal(out, &kept);
    }
}

/// The addresses of the values of the fields of one name, up to as many as a list shows.
fn addresses(values: &[&[u8]]) -> Vec<Address> {
    values
        .iter()
        .flat_map(|v| mime::parse_addresses(v))
        .take(mime::MAX_ADDRESSES)
        .collect()
}

fn address_list(out: &mut Vec<u8>, list: &[Address], st: &FetchStyle) {
    if list.is_empty() {
        out.extend_from_slice(b"NIL");
        return;
    }
    let marks = &st.envelope;
    out.push(b'(');
    for a in list {
        out.push(b'(');
        match a {
            Address::Mailbox {
                name,
                route,
                local,
                domain,
                unreadable,
                bad_route,
            } => {
                match name {
                    Some(n) => text(out, n, st),
                    None => out.extend_from_slice(b"NIL"),
                }
                out.push(b' ');
                let route = match &marks.invalid_route {
                    Some(mark) if *bad_route => Some(mark.as_bytes()),
                    _ => route.as_deref(),
                };
                wire::nstring(out, route, st.strings);
                out.push(b' ');
                let missing = marks.missing_mailbox.as_deref().unwrap_or("");
                wire::string(
                    out,
                    local.as_deref().unwrap_or(missing.as_bytes()),
                    st.strings,
                );
                out.push(b' ');
                // A NIL host would read as group syntax; a string keeps the address.
                let host = match &marks.syntax_error_host {
                    Some(mark) if *unreadable => mark.as_bytes(),
                    _ => domain.as_deref().unwrap_or(st.missing_host.as_bytes()),
                };
                wire::string(out, host, st.strings);
            }
            Address::GroupStart(name) => {
                out.extend_from_slice(b"NIL NIL ");
                wire::string(out, name, st.strings);
                out.extend_from_slice(b" NIL");
            }
            Address::GroupEnd => out.extend_from_slice(b"NIL NIL NIL NIL"),
        }
        out.push(b')');
    }
    out.push(b')');
}

/// The ENVELOPE structure of the message entity `part`.
pub(crate) fn envelope(out: &mut Vec<u8>, raw: &[u8], part: &Part, st: &FetchStyle) {
    let combine = st.envelope.combine_duplicates;
    // Every field of a name (or the first), as written after its colon.
    let fields = |name: &str| -> Vec<&[u8]> {
        let all = part.fields.iter().filter_map(|f| {
            let n = raw.get(f.name.clone())?;
            n.eq_ignore_ascii_case(name.as_bytes())
                .then(|| raw.get(f.value.clone()))?
        });
        all.take(if combine { MAX_DUPLICATES } else { 1 }).collect()
    };
    let last = |name: &str| fields(name).pop();
    let string = |out: &mut Vec<u8>, name: &str| {
        let value = last(name).map(|v| header_text(v, st));
        wire::nstring(out, value.as_deref(), st.strings);
    };
    out.push(b'(');
    string(out, "Date");
    out.push(b' ');
    match last("Subject") {
        // Leading blanks belong to the header syntax, not to the text.
        Some(v) if st.envelope.collapse_text => {
            let start = v
                .iter()
                .position(|b| !matches!(b, b' ' | b'\t'))
                .unwrap_or(v.len());
            text(out, v.get(start..).unwrap_or(&[]), st);
        }
        v => wire::nstring(out, v.map(mime::unfold).as_deref(), st.strings),
    }
    // From is read once: its list also stands for a Sender or a Reply-To naming nobody.
    let mut from = Vec::new();
    address_list(&mut from, &addresses(&fields("From")), st);
    out.push(b' ');
    out.extend_from_slice(&from);
    for name in ["Sender", "Reply-To"] {
        out.push(b' ');
        let own = addresses(&fields(name));
        if own.is_empty() {
            out.extend_from_slice(&from);
        } else {
            address_list(out, &own, st);
        }
    }
    for name in ["To", "Cc", "Bcc"] {
        out.push(b' ');
        address_list(out, &addresses(&fields(name)), st);
    }
    out.push(b' ');
    string(out, "In-Reply-To");
    out.push(b' ');
    string(out, "Message-ID");
    out.push(b')');
}

fn params(out: &mut Vec<u8>, p: &[(Vec<u8>, Vec<u8>)], st: &FetchStyle) {
    let joined;
    let p = match st.rfc2231 {
        Rfc2231Mode::Raw => p,
        mode => {
            joined = mime::rfc2231(p, mode == Rfc2231Mode::Decode);
            &joined[..]
        }
    };
    if p.is_empty() {
        out.extend_from_slice(b"NIL");
        return;
    }
    out.push(b'(');
    for (i, (k, v)) in p.iter().enumerate() {
        if i > 0 {
            out.push(b' ');
        }
        wire::string(out, &cased(k, st.case), st.strings);
        out.push(b' ');
        wire::string(out, v, st.strings);
    }
    out.push(b')');
}

fn disposition(out: &mut Vec<u8>, raw: &[u8], part: &Part, st: &FetchStyle) {
    let parsed = part
        .field(raw, "Content-Disposition")
        .and_then(mime::parse_params_value);
    let Some((value, p)) = parsed else {
        out.extend_from_slice(b"NIL");
        return;
    };
    if value.is_empty() && !st.structure.empty_disposition_shown {
        out.extend_from_slice(b"NIL");
        return;
    }
    out.push(b'(');
    wire::string(out, &cased(&value, st.case), st.strings);
    out.push(b' ');
    params(out, &p, st);
    out.push(b')');
}

fn language(out: &mut Vec<u8>, raw: &[u8], part: &Part, st: &FetchStyle) {
    let langs = part
        .field(raw, "Content-Language")
        .map(|v| mime::atom_list(v, 32))
        .unwrap_or_default();
    match langs.as_slice() {
        [] => out.extend_from_slice(b"NIL"),
        [one] if !st.structure.language_list_always => wire::string(out, one, st.strings),
        many => {
            out.push(b'(');
            for (i, l) in many.iter().enumerate() {
                if i > 0 {
                    out.push(b' ');
                }
                wire::string(out, l, st.strings);
            }
            out.push(b')');
        }
    }
}

fn extension(out: &mut Vec<u8>, raw: &[u8], part: &Part, st: &FetchStyle) {
    out.push(b' ');
    disposition(out, raw, part, st);
    out.push(b' ');
    language(out, raw, part, st);
    out.push(b' ');
    let loc = header_value(raw, part, "Content-Location", st);
    wire::nstring(out, loc.as_deref(), st.strings);
}

/// Text lines of a body: LF count, plus (unless the style says otherwise) one for an
/// unterminated last line.
fn line_count(body: &[u8], st: &FetchStyle) -> usize {
    let lf = body.iter().filter(|&&b| b == b'\n').count();
    if !st.structure.unterminated_line_not_counted && body.last().is_some_and(|&b| b != b'\n') {
        lf.saturating_add(1)
    } else {
        lf
    }
}

/// BODY (`extended == false`) or BODYSTRUCTURE of `part`.
pub(crate) fn body_structure(
    out: &mut Vec<u8>,
    raw: &[u8],
    part: &Part,
    extended: bool,
    st: &FetchStyle,
) {
    out.push(b'(');
    if part.ctype.is_multipart() && !part.children.is_empty() {
        for c in &part.children {
            body_structure(out, raw, c, extended, st);
        }
        out.push(b' ');
        wire::string(out, &cased(&part.ctype.subtype, st.case), st.strings);
        if extended {
            out.push(b' ');
            params(out, &part.ctype.params, st);
            extension(out, raw, part, st);
        }
        out.push(b')');
        return;
    }
    let body = raw.get(part.body.clone()).unwrap_or(&[]);
    // A type which could not be read is shown as far as it goes, if the style says so.
    let broken = part
        .ctype
        .broken
        .as_deref()
        .filter(|_| st.structure.broken_type_shown);
    let (mtype, subtype) = match broken {
        Some(main) => (main, &[][..]),
        None => (part.ctype.mtype.as_slice(), part.ctype.subtype.as_slice()),
    };
    let is_text = mtype.eq_ignore_ascii_case(b"text");
    wire::string(out, &cased(mtype, st.case), st.strings);
    out.push(b' ');
    wire::string(out, &cased(subtype, st.case), st.strings);
    out.push(b' ');
    let mut type_params = match broken {
        Some(_) => Vec::new(),
        None => part.ctype.params.clone(),
    };
    if let Some(charset) = &st.structure.text_charset
        && is_text
        && !type_params
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case(b"charset"))
    {
        type_params.push((b"charset".to_vec(), charset.clone().into_bytes()));
    }
    params(out, &type_params, st);
    out.push(b' ');
    let id = header_value(raw, part, "Content-ID", st);
    wire::nstring(out, id.as_deref(), st.strings);
    out.push(b' ');
    let desc = header_value(raw, part, "Content-Description", st);
    wire::nstring(out, desc.as_deref(), st.strings);
    out.push(b' ');
    let enc = match &st.structure.default_encoding {
        Some(default) => part
            .field(raw, "Content-Transfer-Encoding")
            .and_then(mime::single_token)
            .map_or_else(|| default.clone().into_bytes(), |e| cased(e, st.case)),
        None => {
            let written =
                header_value(raw, part, "Content-Transfer-Encoding", st).filter(|e| !e.is_empty());
            match written {
                Some(e) => cased(&e, st.case),
                None if st.case == BodyCase::Lower => b"7bit".to_vec(),
                None => b"7BIT".to_vec(),
            }
        }
    };
    wire::string(out, &enc, st.strings);
    out.extend_from_slice(format!(" {}", body.len()).as_bytes());
    if broken.is_none()
        && let Some(m) = &part.message
    {
        out.push(b' ');
        envelope(out, raw, m, st);
        out.push(b' ');
        body_structure(out, raw, m, extended, st);
        out.extend_from_slice(format!(" {}", line_count(body, st)).as_bytes());
    } else if is_text {
        out.extend_from_slice(format!(" {}", line_count(body, st)).as_bytes());
    }
    if extended {
        out.push(b' ');
        let md5 = header_value(raw, part, "Content-MD5", st);
        wire::nstring(out, md5.as_deref(), st.strings);
        extension(out, raw, part, st);
    }
    out.push(b')');
}

/// The parts a message entity's part numbers index.
fn numbered(m: &Part) -> &[Part] {
    if m.ctype.is_multipart() && !m.children.is_empty() {
        &m.children
    } else {
        std::slice::from_ref(m)
    }
}

/// Resolves a part path (`1.2.3`) from the top-level message. `None`: no such part. With
/// `leaf_one`, a part of a multipart which holds no parts has itself as its part 1.
fn resolve<'p>(top: &'p Part, path: &[u32], leaf_one: bool) -> Option<&'p Part> {
    let mut parts = numbered(top);
    let mut cur: Option<&Part> = None;
    // Whether `parts` are those of a multipart.
    let mut of_multipart = top.ctype.is_multipart() && !top.children.is_empty();
    for (i, &n) in path.iter().enumerate() {
        let idx = usize::try_from(n).ok()?.checked_sub(1)?;
        let p = parts.get(idx)?;
        cur = Some(p);
        if i + 1 < path.len() {
            parts = if p.ctype.is_multipart() && !p.children.is_empty() {
                of_multipart = true;
                &p.children
            } else if let Some(m) = p.message.as_deref() {
                of_multipart = m.ctype.is_multipart() && !m.children.is_empty();
                numbered(m)
            } else if leaf_one && of_multipart && path.get(i + 1..) == Some(&[1][..]) {
                return Some(p);
            } else {
                return None;
            };
        }
    }
    cur
}

/// The octets of the address fields of `p`, which are read again as addresses once their
/// names have been found.
fn address_octets(raw: &[u8], p: &Part) -> u64 {
    const NAMES: [&[u8]; 6] = [b"From", b"Sender", b"Reply-To", b"To", b"Cc", b"Bcc"];
    p.fields
        .iter()
        .filter(|f| {
            raw.get(f.name.clone())
                .is_some_and(|n| NAMES.iter().any(|a| n.eq_ignore_ascii_case(a)))
        })
        .map(|f| f.value.len() as u64)
        .fold(0, u64::saturating_add)
}

/// What ENVELOPE reads of a message: its header, and the address fields in it.
pub(crate) fn envelope_cost(raw: &[u8], p: &Part) -> u64 {
    (p.header.len() as u64).saturating_add(address_octets(raw, p))
}

/// What BODY and BODYSTRUCTURE read of a message: every header, the bodies whose lines are
/// counted and the addresses of the envelopes of encapsulated messages.
pub(crate) fn structure_cost(raw: &[u8], p: &Part) -> u64 {
    let counted = if p.message.is_some() || p.ctype.mtype.eq_ignore_ascii_case(b"text") {
        p.body.len()
    } else {
        0
    };
    let own = work::ITEM + (p.header.len() + counted) as u64;
    let inner = p.message.as_deref().map_or(0, |m| {
        structure_cost(raw, m).saturating_add(address_octets(raw, m))
    });
    p.children.iter().fold(own.saturating_add(inner), |n, c| {
        n.saturating_add(structure_cost(raw, c))
    })
}

/// Octets BINARY reads of the part at `path`: its header, for the transfer encoding, and
/// its body, which it decodes.
pub(crate) fn part_len(top: &Part, path: &[u32], leaf_one: bool) -> u64 {
    let part = resolve(top, path, leaf_one);
    part.map_or(0, |p| (p.header.len() + p.body.len()) as u64)
}

/// The longest of the names asked for: no field with a longer name is one of them.
fn longest(fields: &[Vec<u8>]) -> usize {
    fields.iter().map(Vec::len).max().unwrap_or(0)
}

/// What HEADER.FIELDS reads of one message, apart from what it gives: the fields it looks
/// through, the names asked and the octets of the names it compares with them.
pub(crate) fn header_fields_cost(top: &Part, s: &Section, leaf_one: bool) -> u64 {
    let Some(SectionText::HeaderFields { fields, .. }) = &s.text else {
        return 0;
    };
    let entity = if s.part.is_empty() {
        Some(top)
    } else {
        resolve(top, &s.part, leaf_one).and_then(|p| p.message.as_deref())
    };
    let of_message = entity.map_or(&[][..], |m| &m.fields);
    let longest = longest(fields);
    let compared: usize = of_message
        .iter()
        .map(|f| f.name.len())
        .filter(|&n| n <= longest)
        .sum();
    work::ITEM * (of_message.len() + fields.len()) as u64 + compared as u64
}

/// The octets of a text which lie in what was asked for: `skip` are passed over, then at
/// most `take` are kept.
struct Window {
    skip: usize,
    take: usize,
    kept: Vec<u8>,
}

impl Window {
    fn push(&mut self, piece: &[u8]) {
        let passed = self.skip.min(piece.len());
        self.skip -= passed;
        let rest = piece.get(passed..).unwrap_or(&[]);
        let n = rest.len().min(self.take);
        self.kept.extend_from_slice(rest.get(..n).unwrap_or(&[]));
        self.take -= n;
    }
}

/// The octets of `window` (a first octet and a count) of the fields asked for. Nothing else
/// of the header is copied.
fn header_fields(
    raw: &[u8],
    m: &Part,
    not: bool,
    fields: &[Vec<u8>],
    window: (usize, usize),
) -> Vec<u8> {
    let mut out = Window {
        skip: window.0,
        take: window.1,
        kept: Vec::new(),
    };
    // Each field of the message is looked up once, however many names were asked.
    let asked: HashSet<Vec<u8>> = fields.iter().map(|w| w.to_ascii_lowercase()).collect();
    let longest = longest(fields);
    let mut lower = Vec::new();
    for f in &m.fields {
        if out.take == 0 {
            break;
        }
        let name = raw.get(f.name.clone()).unwrap_or(&[]);
        let hit = name.len() <= longest && {
            lower.clear();
            lower.extend(name.iter().map(u8::to_ascii_lowercase));
            asked.contains(lower.as_slice())
        };
        if hit != not {
            let line = raw.get(f.line.clone()).unwrap_or(&[]);
            out.push(line);
            if !line.ends_with(b"\n") {
                out.push(b"\r\n");
            }
        }
    }
    out.push(b"\r\n");
    out.kept
}

/// The octets of `data` which `partial` (`<first.count>`) asks for; all without one.
pub(crate) fn window_of(data: &[u8], partial: Option<(u32, u32)>) -> &[u8] {
    let Some((first, count)) = partial else {
        return data;
    };
    let s = (first as usize).min(data.len());
    let e = s.saturating_add(count as usize).min(data.len());
    data.get(s..e).unwrap_or(&[])
}

/// The bytes of a section, those of `partial` alone where one is given; `None` when the part
/// does not exist. What is not asked for is not copied.
pub(crate) fn section_bytes<'r>(
    raw: &'r [u8],
    top: &Part,
    s: &Section,
    leaf_one: bool,
    partial: Option<(u32, u32)>,
) -> Option<Cow<'r, [u8]>> {
    let slice =
        |r: std::ops::Range<usize>| Cow::Borrowed(window_of(raw.get(r).unwrap_or(&[]), partial));
    // The message entity HEADER/TEXT apply to.
    let (entity, part) = if s.part.is_empty() {
        (Some(top), None)
    } else {
        let p = resolve(top, &s.part, leaf_one)?;
        (p.message.as_deref(), Some(p))
    };
    Some(match &s.text {
        None => match part {
            None => Cow::Borrowed(window_of(raw, partial)),
            Some(p) => slice(p.body.clone()),
        },
        Some(SectionText::Mime) => match part {
            Some(p) => slice(p.header.clone()),
            None => Cow::Borrowed(&[][..]),
        },
        Some(SectionText::Header) => match entity {
            Some(m) => slice(m.header.clone()),
            None => Cow::Borrowed(&[][..]),
        },
        Some(SectionText::Text) => match entity {
            Some(m) => slice(m.body.clone()),
            None => Cow::Borrowed(&[][..]),
        },
        Some(SectionText::HeaderFields { not, fields, .. }) => match entity {
            Some(m) => {
                let window = partial.map_or((0, usize::MAX), |(a, n)| (a as usize, n as usize));
                Cow::Owned(header_fields(raw, m, *not, fields, window))
            }
            None => Cow::Borrowed(&[][..]),
        },
    })
}

/// The transfer encoding the header of `p` names, in lower case.
fn transfer_encoding(raw: &[u8], p: &Part) -> String {
    p.field(raw, "Content-Transfer-Encoding")
        .map(|v| {
            let v = crate::mime::unfold(v);
            String::from_utf8_lossy(&v).trim().to_ascii_lowercase()
        })
        .unwrap_or_default()
}

/// `range` of `raw`, which `entity` and the parts inside it make up, as BINARY gives it:
/// each encoded part in it is decoded, and its header says `binary` in its last line
/// (captured: `r4-args-binary-nested`). Borrowed where nothing in it is encoded.
fn converted<'r>(raw: &'r [u8], entity: &Part, range: Range<usize>) -> Cow<'r, [u8]> {
    /// The octets to put in place of others, in the order of the message.
    fn edits(raw: &[u8], p: &Part, out: &mut Vec<(Range<usize>, Vec<u8>)>) {
        if let Some(message) = p.message.as_deref() {
            return edits(raw, message, out);
        }
        if p.ctype.is_multipart() {
            p.children.iter().for_each(|c| edits(raw, c, out));
            return;
        }
        let decoded = match transfer_encoding(raw, p).as_str() {
            "base64" => crate::mime::decode_base64(raw.get(p.body.clone()).unwrap_or(&[])),
            "quoted-printable" => crate::mime::decode_qp(raw.get(p.body.clone()).unwrap_or(&[])),
            _ => return,
        };
        let header = p.fields.iter().find(|f| {
            raw.get(f.name.clone())
                .is_some_and(|n| n.eq_ignore_ascii_case(b"Content-Transfer-Encoding"))
        });
        if let Some(field) = header {
            // The line moves to the end of the header, before the blank line.
            let block = raw.get(p.header.clone()).unwrap_or(&[]);
            let blank = if block.ends_with(b"\n\r\n") {
                2
            } else {
                usize::from(block.ends_with(b"\n\n"))
            };
            let at = p.header.end.saturating_sub(blank).max(field.line.end);
            out.push((field.line.clone(), Vec::new()));
            out.push((at..at, b"Content-Transfer-Encoding: binary\r\n".to_vec()));
        }
        out.push((p.body.clone(), decoded));
    }
    let whole = raw.get(range.clone()).unwrap_or(&[]);
    let mut changes = Vec::new();
    edits(raw, entity, &mut changes);
    changes.retain(|(r, _)| r.start >= range.start && r.end <= range.end);
    if changes.is_empty() {
        return Cow::Borrowed(whole);
    }
    let mut out = Vec::with_capacity(whole.len());
    let mut at = range.start;
    for (replaced, with) in changes {
        out.extend_from_slice(raw.get(at..replaced.start).unwrap_or(&[]));
        out.extend_from_slice(&with);
        at = replaced.end;
    }
    out.extend_from_slice(raw.get(at..range.end).unwrap_or(&[]));
    Cow::Owned(out)
}

/// The content of a BINARY section (RFC 3516): `None` when the part does not exist,
/// `Some(None)` when its transfer encoding is not one the engine removes. An empty path is
/// the whole message. With `nested`, encoded parts inside a multipart or a message are
/// decoded too (`fetch.binary_sections`).
pub(crate) fn binary_bytes<'r>(
    raw: &'r [u8],
    top: &Part,
    path: &[u32],
    leaf_one: bool,
    nested: bool,
) -> Option<Option<Cow<'r, [u8]>>> {
    if path.is_empty() {
        return Some(Some(match nested {
            true => converted(raw, top, 0..raw.len()),
            false => Cow::Borrowed(raw),
        }));
    }
    let p = resolve(top, path, leaf_one)?;
    let body = raw.get(p.body.clone()).unwrap_or(&[]);
    Some(match transfer_encoding(raw, p).as_str() {
        "" | "7bit" | "8bit" | "binary" => Some(match nested {
            true => converted(raw, p, p.body.clone()),
            false => Cow::Borrowed(body),
        }),
        "base64" if !p.ctype.is_multipart() && p.message.is_none() => {
            Some(Cow::Owned(crate::mime::decode_base64(body)))
        }
        "quoted-printable" if !p.ctype.is_multipart() && p.message.is_none() => {
            Some(Cow::Owned(crate::mime::decode_qp(body)))
        }
        _ => None,
    })
}

/// `BINARY[section]` naming `HEADER`, `TEXT` or `MIME`: what `BODY[section]` gives, save that
/// the text of a message which is not a multipart has its transfer encoding removed. The
/// answer is as of [`binary_bytes`].
pub(crate) fn binary_section<'r>(
    raw: &'r [u8],
    top: &Part,
    s: &Section,
    leaf_one: bool,
) -> Option<Option<Cow<'r, [u8]>>> {
    if matches!(s.text, Some(SectionText::Text)) {
        if s.part.is_empty() {
            // The text of a message which is not a multipart is its one part.
            return match top.ctype.is_multipart() {
                true => Some(Some(converted(raw, top, top.body.clone()))),
                false => binary_bytes(raw, top, &[1], true, true),
            };
        }
        if let Some(m) = resolve(top, &s.part, leaf_one)?.message.as_deref() {
            return Some(Some(converted(raw, m, m.body.clone())));
        }
    }
    section_bytes(raw, top, s, leaf_one, None).map(Some)
}

/// The section as echoed in the response (`1.HEADER.FIELDS (FROM)`).
pub(crate) fn section_name(out: &mut Vec<u8>, s: &Section, st: &FetchStyle) {
    let mut first = true;
    for n in &s.part {
        if !first {
            out.push(b'.');
        }
        first = false;
        out.extend_from_slice(n.to_string().as_bytes());
    }
    let Some(t) = &s.text else { return };
    if !first {
        out.push(b'.');
    }
    match t {
        SectionText::Header => out.extend_from_slice(b"HEADER"),
        SectionText::Text => out.extend_from_slice(b"TEXT"),
        SectionText::Mime => out.extend_from_slice(b"MIME"),
        SectionText::HeaderFields {
            not,
            fields,
            quoted,
        } => {
            out.extend_from_slice(if *not {
                b"HEADER.FIELDS.NOT ("
            } else {
                b"HEADER.FIELDS ("
            });
            for (i, f) in fields.iter().enumerate() {
                if i > 0 {
                    out.push(b' ');
                }
                let f = match st.field_case {
                    FieldCase::AsRequested => f.clone(),
                    FieldCase::Upper => f.to_ascii_uppercase(),
                };
                if st.keep_quotes && quoted.get(i) == Some(&true) {
                    out.push(b'"');
                    for &b in &f {
                        if matches!(b, b'"' | b'\\') {
                            out.push(b'\\');
                        }
                        out.push(b);
                    }
                    out.push(b'"');
                } else {
                    wire::astring(out, &f, st.strings);
                }
            }
            out.push(b')');
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mime::MimeLimits;

    const LIM: MimeLimits = MimeLimits {
        keep_close_break: false,
        global_is_basic: false,
        header_ends_at_blank_line: false,
        depth: 16,
        parts: 256,
    };

    fn style(case: BodyCase) -> FetchStyle {
        FetchStyle {
            case,
            field_case: FieldCase::Upper,
            keep_quotes: false,
            strings: StringStyle {
                max_quoted: 1024,
                allow_8bit: false,
            },
            rfc2231: Rfc2231Mode::Raw,
            missing_host: String::new(),
            envelope: EnvelopeStyle::default(),
            structure: StructureStyle::default(),
            header_blanks_kept: false,
        }
    }

    #[test]
    fn address_fields_are_counted_as_read_again() {
        let inner = b"From: aaaa\r\nTo: bb\r\nX: y\r\n\r\nbody\r\n";
        let m = mime::parse(inner, LIM);
        let values: usize = [&m.fields[0], &m.fields[1]]
            .iter()
            .map(|f| f.value.len())
            .sum();
        assert_eq!(envelope_cost(inner, &m), (m.header.len() + values) as u64);
        let mut outer = b"Content-Type: message/rfc822\r\n\r\n".to_vec();
        outer.extend_from_slice(inner);
        let top = mime::parse(&outer, LIM);
        let nested = top.message.as_deref().expect("a message inside");
        let without = structure_cost(b"", &top);
        assert_eq!(
            structure_cost(&outer, &top) - without,
            envelope_cost(&outer, nested) - nested.header.len() as u64
        );
    }

    fn bs(raw: &[u8], ext: bool, case: BodyCase) -> String {
        let top = mime::parse(raw, LIM);
        let mut out = Vec::new();
        body_structure(&mut out, raw, &top, ext, &style(case));
        String::from_utf8_lossy(&out).into_owned()
    }

    fn sec(raw: &[u8], part: &[u32], text: Option<SectionText>) -> Option<String> {
        let top = mime::parse(raw, LIM);
        section_bytes(
            raw,
            &top,
            &Section {
                part: part.to_vec(),
                text,
            },
            false,
            None,
        )
        .map(|c| String::from_utf8_lossy(&c).into_owned())
    }

    #[test]
    fn simple_text() {
        let raw = b"Subject: hi\r\n\r\nline one\r\nline two\r\n";
        assert_eq!(
            bs(raw, false, BodyCase::Upper),
            "(\"TEXT\" \"PLAIN\" (\"CHARSET\" \"us-ascii\") NIL NIL \"7BIT\" 20 2)"
        );
        assert_eq!(
            bs(raw, true, BodyCase::Preserve),
            "(\"text\" \"plain\" (\"charset\" \"us-ascii\") NIL NIL \"7BIT\" 20 2 NIL NIL NIL NIL)"
        );
        assert_eq!(
            sec(raw, &[1], None).as_deref(),
            Some("line one\r\nline two\r\n")
        );
        assert_eq!(sec(raw, &[2], None), None);
        assert_eq!(
            sec(raw, &[], Some(SectionText::Header)).as_deref(),
            Some("Subject: hi\r\n\r\n")
        );
    }

    #[test]
    fn multipart_with_attachment_and_nested_message() {
        let raw = b"From: a@b.test\r\nContent-Type: multipart/mixed; boundary=XX\r\n\r\npre\r\n--XX\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\nh=C3=A9\r\n--XX\r\nContent-Type: application/pdf; name=\"r.pdf\"\r\nContent-Disposition: attachment; filename=\"r.pdf\"\r\nContent-Transfer-Encoding: base64\r\n\r\nJVBERg==\r\n--XX\r\nContent-Type: message/rfc822\r\n\r\nSubject: inner\r\nFrom: Inner <i@n.test>\r\n\r\nbody\r\n--XX--\r\n";
        let s = bs(raw, true, BodyCase::Upper);
        assert!(s.starts_with("((\"TEXT\" \"PLAIN\" (\"CHARSET\" \"utf-8\") NIL NIL \"QUOTED-PRINTABLE\" 7 1 NIL NIL NIL NIL)"), "{s}");
        assert!(s.contains("(\"APPLICATION\" \"PDF\" (\"NAME\" \"r.pdf\") NIL NIL \"BASE64\" 8 NIL (\"ATTACHMENT\" (\"FILENAME\" \"r.pdf\")) NIL NIL)"), "{s}");
        assert!(s.contains("(\"MESSAGE\" \"RFC822\" NIL NIL NIL \"7BIT\" 46 (NIL \"inner\" ((\"Inner\" NIL \"i\" \"n.test\"))"), "{s}");
        assert!(
            s.ends_with(" \"MIXED\" (\"BOUNDARY\" \"XX\") NIL NIL NIL)"),
            "{s}"
        );
        assert_eq!(sec(raw, &[2], None).as_deref(), Some("JVBERg=="));
        // The CRLF before a boundary belongs to the delimiter (RFC 2046 §5.1.1).
        assert_eq!(sec(raw, &[3, 1], None).as_deref(), Some("body"));
        assert_eq!(
            sec(raw, &[3], Some(SectionText::Header)).as_deref(),
            Some("Subject: inner\r\nFrom: Inner <i@n.test>\r\n\r\n")
        );
        assert_eq!(
            sec(raw, &[1], Some(SectionText::Header)).as_deref(),
            Some("")
        );
        assert_eq!(
            sec(raw, &[2], Some(SectionText::Mime)).as_deref(),
            Some(
                "Content-Type: application/pdf; name=\"r.pdf\"\r\nContent-Disposition: attachment; filename=\"r.pdf\"\r\nContent-Transfer-Encoding: base64\r\n\r\n"
            )
        );
        assert_eq!(
            sec(
                raw,
                &[],
                Some(SectionText::HeaderFields {
                    not: false,
                    fields: vec![b"from".to_vec()],
                    quoted: Vec::new(),
                })
            )
            .as_deref(),
            Some("From: a@b.test\r\n\r\n")
        );
        assert_eq!(sec(raw, &[1, 1], None), None);
    }

    #[test]
    fn envelope_defaults_and_groups() {
        let raw = b"Date: Mon, 2 Mar 2026 10:00:00 +0100\r\nSubject: =?utf-8?Q?r=C3=A9sum=C3=A9?=\r\nFrom: \"Doe, Jane\" <jane@corp.test>\r\nTo: undisclosed-recipients:;\r\nMessage-ID: <1@corp.test>\r\n\r\nx";
        let top = mime::parse(raw, LIM);
        let mut out = Vec::new();
        envelope(&mut out, raw, &top, &style(BodyCase::Upper));
        assert_eq!(
            String::from_utf8_lossy(&out),
            "(\"Mon, 2 Mar 2026 10:00:00 +0100\" \"=?utf-8?Q?r=C3=A9sum=C3=A9?=\" ((\"Doe, Jane\" NIL \"jane\" \"corp.test\")) ((\"Doe, Jane\" NIL \"jane\" \"corp.test\")) ((\"Doe, Jane\" NIL \"jane\" \"corp.test\")) ((NIL NIL \"undisclosed-recipients\" NIL)(NIL NIL NIL NIL)) NIL NIL NIL \"<1@corp.test>\")"
        );
    }

    #[test]
    fn malformed_messages_do_not_break_structure() {
        for raw in [
            &b""[..],
            b"no header at all",
            b"Content-Type: multipart/mixed\r\n\r\nno boundary",
            b"Content-Type: multipart/mixed; boundary=b\r\n\r\n--b\r\nunterminated",
            b"Content-Type: message/rfc822\r\n\r\n",
            b"Content-Type: text/\r\n\r\n",
        ] {
            let s = bs(raw, true, BodyCase::Upper);
            assert!(s.starts_with('(') && s.ends_with(')'), "{s}");
            assert_eq!(s.matches('(').count(), s.matches(')').count(), "{s}");
        }
    }

    /// The style with every lenient and reference-like choice taken.
    fn lenient_style() -> FetchStyle {
        FetchStyle {
            rfc2231: Rfc2231Mode::Decode,
            missing_host: "nowhere".into(),
            envelope: EnvelopeStyle {
                combine_duplicates: true,
                collapse_text: true,
                missing_mailbox: Some("nobody".into()),
                syntax_error_host: Some("broken".into()),
                invalid_route: Some("badroute".into()),
            },
            structure: StructureStyle {
                text_charset: Some("us-ascii".into()),
                default_encoding: Some("7bit".into()),
                unterminated_line_not_counted: true,
                language_list_always: true,
                broken_type_shown: true,
                empty_disposition_shown: true,
                closing_delimiter_line_break_kept: true,
                message_global_basic: false,
                leaf_part_one_is_itself: false,
                header_ends_at_blank_line: false,
            },
            header_blanks_kept: true,
            ..style(BodyCase::Preserve)
        }
    }

    fn render(raw: &[u8]) -> Vec<u8> {
        let top = mime::parse(
            raw,
            MimeLimits {
                keep_close_break: true,
                global_is_basic: false,
                header_ends_at_blank_line: false,
                ..LIM
            },
        );
        let st = lenient_style();
        let mut out = Vec::new();
        envelope(&mut out, raw, &top, &st);
        body_structure(&mut out, raw, &top, true, &st);
        out
    }

    /// Headers made to cost more than one pass, each of them a megabyte.
    #[test]
    fn hostile_headers_are_rendered_in_bounded_time() {
        let started = std::time::Instant::now();
        let n = 1 << 20;
        for (name, value) in [
            ("To", "a@b,".repeat(n / 4)),
            ("To", "(".repeat(n)),
            ("From", "\"a".repeat(n / 2)),
            ("Cc", "a ".repeat(n / 2)),
            ("Bcc", "<@a,".repeat(n / 4)),
            ("Sender", "g:".repeat(n / 2)),
            ("Content-Type", ";a=1".repeat(n / 4)),
            (
                "Content-Type",
                format!("a/b{}", ";a*0=1;a*2=1".repeat(n / 12)),
            ),
            ("Content-Disposition", ";\"".repeat(n / 2)),
            ("Content-Language", "en,".repeat(n / 3)),
            ("Subject", " \"".repeat(n / 2)),
        ] {
            let raw = format!("{name}: {value}\r\n\r\nx");
            let out = render(raw.as_bytes());
            assert!(out.len() < raw.len() * 8 + 4096, "{name}: {}", out.len());
        }
        let nested = "Content-Type: multipart/mixed; boundary=b\r\n\r\n--b\r\n".repeat(4096);
        assert!(!render(nested.as_bytes()).is_empty());
        // Far above what one pass takes in a debug build, far below a quadratic one.
        assert!(started.elapsed().as_secs() < 90, "{:?}", started.elapsed());
    }

    /// Pieces from which messages are glued: header syntax, delimiters, line breaks.
    fn fragment() -> impl proptest::strategy::Strategy<Value = Vec<u8>> {
        use proptest::prelude::*;
        prop_oneof![
            proptest::collection::vec(any::<u8>(), 0..8),
            prop_oneof![
                Just("Content-Type: "),
                Just("Content-Type: multipart/mixed; boundary=b\r\n"),
                Just("Content-Type: message/rfc822\r\n"),
                Just("Content-Disposition: "),
                Just("Content-Language: "),
                Just("Subject: "),
                Just("From: "),
                Just("To: "),
                Just("\r\n"),
                Just("\n"),
                Just("\r\n\r\n"),
                Just("--b\r\n"),
                Just("--b--\r\n"),
                Just("--b--"),
                Just("; name*0*=utf-8''%"),
                Just("; name*1="),
                Just("text/plain"),
                Just("\""),
                Just("\\"),
                Just("("),
                Just(")"),
                Just("<"),
                Just(">"),
                Just("@"),
                Just(":"),
                Just(";"),
                Just(","),
                Just("="),
                Just("."),
                Just("["),
                Just(" "),
                Just("a"),
                Just("é"),
            ]
            .prop_map(|s| s.as_bytes().to_vec()),
        ]
    }

    proptest::proptest! {
        #[test]
        fn any_message_is_rendered(parts in proptest::collection::vec(fragment(), 0..80)) {
            let raw = parts.concat();
            let out = render(&raw);
            proptest::prop_assert!(out.len() < raw.len() * 64 + 4096);
            proptest::prop_assert!(out.starts_with(b"("));
        }
    }

    #[test]
    fn section_names() {
        let s = Section {
            part: vec![1, 2],
            text: Some(SectionText::HeaderFields {
                not: true,
                fields: vec![b"From".to_vec(), b"X Y".to_vec()],
                quoted: Vec::new(),
            }),
        };
        let mut out = Vec::new();
        section_name(&mut out, &s, &style(BodyCase::Upper));
        assert_eq!(
            String::from_utf8_lossy(&out),
            "1.2.HEADER.FIELDS.NOT (FROM \"X Y\")"
        );
    }
}
