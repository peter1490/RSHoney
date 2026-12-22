//! A tolerant, bounded MIME parser: header fields, multipart bodies, encapsulated messages,
//! address lists, and the decoders text search needs.
//!
//! The parser never fails: malformed input yields a best-effort structure. It records byte
//! ranges into the original message instead of copying, so sections are served losslessly.
//! Depth and part count are bounded by [`MimeLimits`]; past the bounds, parts are treated as
//! opaque leaves.

use std::ops::Range;

/// Most header fields recorded per part.
const MAX_FIELDS: usize = 1024;
/// Deepest comment nesting followed in structured fields.
const MAX_COMMENT_DEPTH: usize = 16;
/// Most addresses parsed from one field.
pub(crate) const MAX_ADDRESSES: usize = 256;

/// Bounds of one parse.
#[derive(Clone, Copy, Debug)]
pub(crate) struct MimeLimits {
    /// Nesting depth (multipart and message/rfc822 levels).
    pub depth: usize,
    /// Parts in total.
    pub parts: usize,
}

/// One header field, as offsets into the message.
#[derive(Clone, Debug)]
pub(crate) struct Field {
    /// The field name.
    pub name: Range<usize>,
    /// The value after the colon, folding included, terminator excluded.
    pub value: Range<usize>,
    /// The whole field, terminator(s) included.
    pub line: Range<usize>,
}

/// A parsed `Content-Type`.
#[derive(Clone, Debug, Default)]
pub(crate) struct ContentType {
    pub mtype: String,
    pub subtype: String,
    pub params: Vec<(String, String)>,
    /// The header was present and parsable.
    #[allow(dead_code)]
    pub explicit: bool,
}

impl ContentType {
    pub fn is(&self, t: &str, s: &str) -> bool {
        self.mtype.eq_ignore_ascii_case(t) && self.subtype.eq_ignore_ascii_case(s)
    }
    pub fn is_multipart(&self) -> bool {
        self.mtype.eq_ignore_ascii_case("multipart")
    }
    pub fn is_message(&self) -> bool {
        self.is("message", "rfc822") || self.is("message", "global")
    }
    pub fn param(&self, name: &str) -> Option<&str> {
        self.params
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

/// One MIME entity.
#[derive(Clone, Debug)]
pub(crate) struct Part {
    /// Header block, the blank line that ends it included.
    pub header: Range<usize>,
    /// Body.
    pub body: Range<usize>,
    /// Header fields.
    pub fields: Vec<Field>,
    /// Content type (defaults applied when absent).
    pub ctype: ContentType,
    /// Children of a multipart.
    pub children: Vec<Part>,
    /// Encapsulated message of a message/rfc822 part.
    pub message: Option<Box<Part>>,
}

impl Part {
    /// The first field called `name` (case-insensitive), value bytes.
    pub fn field<'r>(&self, raw: &'r [u8], name: &str) -> Option<&'r [u8]> {
        self.fields.iter().find_map(|f| {
            let n = raw.get(f.name.clone())?;
            if n.eq_ignore_ascii_case(name.as_bytes()) {
                raw.get(f.value.clone())
            } else {
                None
            }
        })
    }
}

struct Ctx {
    limits: MimeLimits,
    parts: usize,
}

/// Parses the message `raw`.
pub(crate) fn parse(raw: &[u8], limits: MimeLimits) -> Part {
    let mut ctx = Ctx { limits, parts: 0 };
    parse_entity(raw, 0..raw.len(), 0, false, &mut ctx)
}

fn parse_entity(
    raw: &[u8],
    range: Range<usize>,
    depth: usize,
    digest: bool,
    ctx: &mut Ctx,
) -> Part {
    ctx.parts = ctx.parts.saturating_add(1);
    let (header, fields) = parse_header(raw, range.clone());
    let body = header.end..range.end.max(header.end);
    let mut part = Part {
        header,
        body: body.clone(),
        ctype: ContentType::default(),
        fields,
        children: Vec::new(),
        message: None,
    };
    let ct = part.field(raw, "Content-Type").and_then(parse_content_type);
    part.ctype = match ct {
        Some(c) => c,
        None if digest => ContentType {
            mtype: "message".into(),
            subtype: "rfc822".into(),
            params: Vec::new(),
            explicit: false,
        },
        None => ContentType {
            mtype: "text".into(),
            subtype: "plain".into(),
            params: vec![("charset".into(), "us-ascii".into())],
            explicit: false,
        },
    };
    let deeper = depth.saturating_add(1) < ctx.limits.depth && ctx.parts < ctx.limits.parts;
    if part.ctype.is_multipart() && deeper {
        if let Some(b) = part.ctype.param("boundary").map(str::to_owned)
            && !b.is_empty()
        {
            let is_digest = part.ctype.subtype.eq_ignore_ascii_case("digest");
            for r in split_multipart(raw, body.clone(), b.as_bytes()) {
                if ctx.parts >= ctx.limits.parts {
                    break;
                }
                let child = parse_entity(raw, r, depth.saturating_add(1), is_digest, ctx);
                part.children.push(child);
            }
        }
        if part.children.is_empty() {
            // A multipart without parts: RFC 3501 needs at least one; treat the body as an
            // empty text part.
            part.children.push(Part {
                header: body.start..body.start,
                body: body.start..body.start,
                fields: Vec::new(),
                ctype: ContentType {
                    mtype: "text".into(),
                    subtype: "plain".into(),
                    params: vec![("charset".into(), "us-ascii".into())],
                    explicit: false,
                },
                children: Vec::new(),
                message: None,
            });
        }
    } else if part.ctype.is_message() && deeper {
        let inner = parse_entity(raw, body, depth.saturating_add(1), false, ctx);
        part.message = Some(Box::new(inner));
    }
    part
}

/// Finds the header block in `range`: returns its range (blank line included) and fields.
fn parse_header(raw: &[u8], range: Range<usize>) -> (Range<usize>, Vec<Field>) {
    let start = range.start;
    let end = range.end.min(raw.len());
    let mut fields: Vec<Field> = Vec::new();
    let mut pos = start;
    while pos < end {
        let line_end = line_end(raw, pos, end);
        let line = raw.get(pos..line_end).unwrap_or(&[]);
        let content = trim_eol(line);
        if content.is_empty() {
            // Blank line: end of header, included in it.
            return (start..line_end, fields);
        }
        let first = content.first().copied().unwrap_or(b' ');
        if first == b' ' || first == b'\t' {
            if let Some(last) = fields.last_mut() {
                last.value.end = pos + content.len();
                last.line.end = line_end;
            }
            pos = line_end;
            continue;
        }
        match content.iter().position(|&b| b == b':') {
            Some(colon)
                if colon > 0
                    && content
                        .get(..colon)
                        .is_some_and(|n| n.iter().all(|b| b.is_ascii_graphic())) =>
            {
                if fields.len() < MAX_FIELDS {
                    let vstart = pos + colon + 1;
                    fields.push(Field {
                        name: pos..pos + colon,
                        value: vstart..pos + content.len(),
                        line: pos..line_end,
                    });
                }
                pos = line_end;
            }
            _ => {
                // Not a header line: the header ends here, without a blank line.
                return (start..pos, fields);
            }
        }
    }
    (start..end, fields)
}

/// Index just past the LF ending the line starting at `pos` (or `end`).
fn line_end(raw: &[u8], pos: usize, end: usize) -> usize {
    raw.get(pos..end)
        .and_then(|s| s.iter().position(|&b| b == b'\n'))
        .map_or(end, |i| pos + i + 1)
}

fn trim_eol(line: &[u8]) -> &[u8] {
    let l = line.strip_suffix(b"\n").unwrap_or(line);
    l.strip_suffix(b"\r").unwrap_or(l)
}

/// Body ranges of the parts of a multipart body.
fn split_multipart(raw: &[u8], body: Range<usize>, boundary: &[u8]) -> Vec<Range<usize>> {
    let end = body.end.min(raw.len());
    let mut delims: Vec<(usize, usize, bool)> = Vec::new(); // (line start, line end, closing)
    let mut pos = body.start;
    while pos < end {
        let le = line_end(raw, pos, end);
        let content = trim_eol(raw.get(pos..le).unwrap_or(&[]));
        if let Some(rest) = content.strip_prefix(b"--")
            && let Some(after) = rest.strip_prefix(boundary)
        {
            let closing = after.starts_with(b"--");
            let tail = if closing {
                after.get(2..).unwrap_or(&[])
            } else {
                after
            };
            if tail.iter().all(|b| *b == b' ' || *b == b'\t') {
                delims.push((pos, le, closing));
                if closing {
                    break;
                }
            }
        }
        pos = le;
    }
    let mut out = Vec::new();
    for w in 0..delims.len() {
        let Some(&(_, open_end, closing)) = delims.get(w) else {
            break;
        };
        if closing {
            break;
        }
        let part_end = match delims.get(w + 1) {
            Some(&(next_start, _, _)) => {
                // The line break before a delimiter belongs to the delimiter.
                let mut e = next_start;
                if e > open_end && raw.get(e - 1) == Some(&b'\n') {
                    e -= 1;
                    if e > open_end && raw.get(e - 1) == Some(&b'\r') {
                        e -= 1;
                    }
                }
                e
            }
            None => end,
        };
        out.push(open_end..part_end.max(open_end));
    }
    out
}

/// Removes CRLF/LF folding from a field value; trims surrounding whitespace.
pub(crate) fn unfold(v: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(v.len());
    let mut i = 0;
    while let Some(&b) = v.get(i) {
        if b == b'\r' && v.get(i + 1) == Some(&b'\n') {
            i += 2;
            continue;
        }
        if b == b'\n' {
            i += 1;
            continue;
        }
        out.push(b);
        i += 1;
    }
    let s = out
        .iter()
        .position(|b| !matches!(b, b' ' | b'\t'))
        .unwrap_or(out.len());
    let e = out
        .iter()
        .rposition(|b| !matches!(b, b' ' | b'\t'))
        .map_or(s, |p| p + 1);
    out.get(s..e).unwrap_or(&[]).to_vec()
}

/// Strips `(comments)` outside quoted strings.
fn strip_comments(v: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(v.len());
    let mut depth = 0usize;
    let mut in_quote = false;
    let mut i = 0;
    while let Some(&b) = v.get(i) {
        if in_quote {
            out.push(b);
            if b == b'\\' {
                if let Some(&n) = v.get(i + 1) {
                    out.push(n);
                    i += 1;
                }
            } else if b == b'"' {
                in_quote = false;
            }
        } else if depth > 0 {
            if b == b'\\' {
                i += 1;
            } else if b == b'(' {
                depth = depth.saturating_add(1).min(MAX_COMMENT_DEPTH);
            } else if b == b')' {
                depth -= 1;
            }
        } else if b == b'(' {
            depth = 1;
        } else {
            if b == b'"' {
                in_quote = true;
            }
            out.push(b);
        }
        i += 1;
    }
    out
}

/// Parses `type/subtype; k=v; k="v"`. `None` when the type is unusable.
pub(crate) fn parse_content_type(v: &[u8]) -> Option<ContentType> {
    let (main, params) = parse_params_value(v);
    let main = String::from_utf8_lossy(&main).into_owned();
    let (t, s) = main.split_once('/')?;
    let (t, s) = (t.trim(), s.trim());
    let token = |x: &str| {
        !x.is_empty()
            && x.bytes()
                .all(|b| b.is_ascii_graphic() && !b"()<>@,;:\\\"/[]?=".contains(&b))
    };
    if !token(t) || !token(s) {
        return None;
    }
    Some(ContentType {
        mtype: t.to_owned(),
        subtype: s.to_owned(),
        params,
        explicit: true,
    })
}

/// Splits a structured value `main; k=v; …` into the main token and its parameters.
pub(crate) fn parse_params_value(v: &[u8]) -> (Vec<u8>, Vec<(String, String)>) {
    let v = strip_comments(&unfold(v));
    let mut pieces: Vec<Vec<u8>> = Vec::new();
    let mut cur = Vec::new();
    let mut in_quote = false;
    let mut i = 0;
    while let Some(&b) = v.get(i) {
        if in_quote {
            cur.push(b);
            if b == b'\\' {
                if let Some(&n) = v.get(i + 1) {
                    cur.push(n);
                    i += 1;
                }
            } else if b == b'"' {
                in_quote = false;
            }
        } else if b == b';' {
            pieces.push(std::mem::take(&mut cur));
        } else {
            if b == b'"' {
                in_quote = true;
            }
            cur.push(b);
        }
        i += 1;
    }
    pieces.push(cur);
    let mut it = pieces.into_iter();
    let main = it.next().map(|m| trim(&m).to_vec()).unwrap_or_default();
    let mut params = Vec::new();
    for p in it.take(64) {
        let p = trim(&p);
        let Some(eq) = p.iter().position(|&b| b == b'=') else {
            continue;
        };
        let k = trim(p.get(..eq).unwrap_or(&[]));
        let val = trim(p.get(eq + 1..).unwrap_or(&[]));
        if k.is_empty() {
            continue;
        }
        let val = if val.first() == Some(&b'"') {
            unquote(val)
        } else {
            val.to_vec()
        };
        params.push((
            String::from_utf8_lossy(k).into_owned(),
            String::from_utf8_lossy(&val).into_owned(),
        ));
    }
    (main, params)
}

/// One segment of an RFC 2231 parameter.
struct Segment {
    index: u32,
    encoded: bool,
    value: String,
}

/// `name*N*`, `name*N`, `name*` → (base name, index, encoded); `None` for a plain name.
fn rfc2231_key(k: &str) -> Option<(&str, u32, bool)> {
    let (base, rest) = k.split_once('*')?;
    if base.is_empty() {
        return None;
    }
    if rest.is_empty() {
        return Some((base, 0, true));
    }
    let (num, encoded) = match rest.strip_suffix('*') {
        Some(n) => (n, true),
        None => (rest, false),
    };
    if num.is_empty() || num.len() > 3 || !num.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    if num.len() > 1 && num.starts_with('0') {
        return None;
    }
    Some((base, num.parse().ok()?, encoded))
}

/// Percent-encodes what an RFC 2231 extended value cannot carry as is.
fn pct_encode(v: &str, out: &mut String) {
    for b in v.bytes() {
        if b.is_ascii_alphanumeric() || b"!#$&+-.^_`|~".contains(&b) {
            out.push(char::from(b));
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
}

fn pct_decode(v: &str) -> Vec<u8> {
    let b = v.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0usize;
    while let Some(&c) = b.get(i) {
        if c == b'%'
            && let (Some(h), Some(l)) = (
                b.get(i + 1).copied().and_then(hexval),
                b.get(i + 2).copied().and_then(hexval),
            )
        {
            out.push(h << 4 | l);
            i += 3;
            continue;
        }
        out.push(c);
        i += 1;
    }
    out
}

/// Joins RFC 2231 continuations (`name*0`, `name*1*`…) into one parameter per name, in the
/// position of the first segment, and with `decode` turns an extended value
/// (`charset'language'%XX`) into text. Segments that do not start at 0 or leave a gap are
/// kept as they were.
pub(crate) fn rfc2231(params: &[(String, String)], decode: bool) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = Vec::with_capacity(params.len());
    // Groups by lower-case base name: (position in `out`, base as written, segments).
    let mut groups: Vec<(usize, String, Vec<Segment>)> = Vec::new();
    for (k, v) in params {
        match rfc2231_key(k) {
            None => out.push((k.clone(), v.clone())),
            Some((base, index, encoded)) => {
                let lower = base.to_ascii_lowercase();
                let seg = Segment {
                    index,
                    encoded,
                    value: v.clone(),
                };
                match groups.iter_mut().find(|g| g.1.eq_ignore_ascii_case(&lower)) {
                    Some(g) => g.2.push(seg),
                    None => {
                        out.push((String::new(), String::new()));
                        groups.push((out.len() - 1, base.to_owned(), vec![seg]));
                    }
                }
            }
        }
    }
    let mut extra: Vec<(usize, (String, String))> = Vec::new();
    for (slot, base, mut segs) in groups {
        segs.sort_by_key(|s| s.index);
        let usable = segs.iter().enumerate().all(|(i, s)| s.index as usize == i);
        let joined = usable.then(|| join_segments(&base, &segs, decode));
        match joined {
            Some(pair) => {
                if let Some(o) = out.get_mut(slot) {
                    *o = pair;
                }
            }
            None => {
                // Kept raw: the first segment takes the slot, the others follow it.
                let mut raw = segs.into_iter().map(|s| {
                    let star = if s.encoded { "*" } else { "" };
                    (format!("{base}*{}{star}", s.index), s.value)
                });
                if let (Some(o), Some(first)) = (out.get_mut(slot), raw.next()) {
                    *o = first;
                }
                extra.extend(raw.map(|r| (slot, r)));
            }
        }
    }
    // Insert the kept segments after their first one, last slot first.
    extra.sort_by_key(|(slot, _)| std::cmp::Reverse(*slot));
    for (slot, pair) in extra {
        let at = slot.saturating_add(1).min(out.len());
        out.insert(at, pair);
    }
    out.retain(|(k, _)| !k.is_empty());
    out
}

fn join_segments(base: &str, segs: &[Segment], decode: bool) -> (String, String) {
    let extended = segs.first().is_some_and(|s| s.encoded);
    if !extended {
        let v: String = segs.iter().map(|s| s.value.as_str()).collect();
        return (base.to_owned(), v);
    }
    // charset'language'value in the first segment.
    let first = segs.first().map_or("", |s| s.value.as_str());
    let mut it = first.splitn(3, '\'');
    let (charset, lang, v0) = match (it.next(), it.next(), it.next()) {
        (Some(c), Some(l), Some(v)) => (c, l, v),
        _ => ("", "", first),
    };
    let mut encoded = v0.to_owned();
    for s in segs.iter().skip(1) {
        if s.encoded {
            encoded.push_str(&s.value);
        } else {
            pct_encode(&s.value, &mut encoded);
        }
    }
    if decode {
        let bytes = pct_decode(&encoded);
        let cs = charset.to_ascii_lowercase();
        let text = match cs.as_str() {
            "utf-8" | "utf8" | "us-ascii" | "" => {
                Some(String::from_utf8_lossy(&bytes).into_owned())
            }
            "iso-8859-1" | "latin1" | "iso_8859-1" => {
                Some(bytes.iter().map(|&b| char::from(b)).collect())
            }
            _ => None,
        };
        if let Some(t) = text {
            return (base.to_owned(), t);
        }
    }
    (format!("{base}*"), format!("{charset}'{lang}'{encoded}"))
}

fn trim(v: &[u8]) -> &[u8] {
    let s = v
        .iter()
        .position(|b| !b.is_ascii_whitespace())
        .unwrap_or(v.len());
    let e = v
        .iter()
        .rposition(|b| !b.is_ascii_whitespace())
        .map_or(s, |p| p + 1);
    v.get(s..e).unwrap_or(&[])
}

/// Removes the quotes and backslash escapes of a quoted string (tolerating a missing end
/// quote).
fn unquote(v: &[u8]) -> Vec<u8> {
    let inner = v.strip_prefix(b"\"").unwrap_or(v);
    let inner = inner.strip_suffix(b"\"").unwrap_or(inner);
    let mut out = Vec::with_capacity(inner.len());
    let mut esc = false;
    for &b in inner {
        if esc {
            out.push(b);
            esc = false;
        } else if b == b'\\' {
            esc = true;
        } else {
            out.push(b);
        }
    }
    out
}

/// One element of an address list.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Address {
    /// A mailbox.
    Mailbox {
        name: Option<Vec<u8>>,
        route: Option<Vec<u8>>,
        local: Vec<u8>,
        domain: Option<Vec<u8>>,
    },
    /// Start of a group (`name:`).
    GroupStart(Vec<u8>),
    /// End of a group (`;`).
    GroupEnd,
}

#[derive(Default)]
struct AddrAcc {
    phrase: Vec<u8>,
    plain: Vec<u8>,
    angle: Option<Vec<u8>>,
    comment: Option<Vec<u8>>,
}

impl AddrAcc {
    fn flush(&mut self, out: &mut Vec<Address>) {
        let acc = std::mem::take(self);
        let (spec, name) = if let Some(a) = acc.angle {
            let n = collapse(&acc.phrase);
            (a, if n.is_empty() { None } else { Some(n) })
        } else {
            let p = collapse(&acc.plain);
            if p.is_empty() {
                return;
            }
            (p, acc.comment.filter(|c| !c.is_empty()))
        };
        let spec = trim(&spec).to_vec();
        // Obsolete source route: `@a,@b:user@host`.
        let (route, spec) = if spec.first() == Some(&b'@') {
            match spec.iter().position(|&b| b == b':') {
                Some(c) => (
                    Some(spec.get(..c).unwrap_or(&[]).to_vec()),
                    spec.get(c + 1..).unwrap_or(&[]).to_vec(),
                ),
                None => (None, spec),
            }
        } else {
            (None, spec)
        };
        let (local, domain) = match spec.iter().rposition(|&b| b == b'@') {
            Some(at) => (
                spec.get(..at).unwrap_or(&[]).to_vec(),
                Some(spec.get(at + 1..).unwrap_or(&[]).to_vec()),
            ),
            None => (spec, None),
        };
        if out.len() < MAX_ADDRESSES {
            out.push(Address::Mailbox {
                name,
                route,
                local: unquote_if_quoted(&local),
                domain,
            });
        }
    }
}

fn unquote_if_quoted(v: &[u8]) -> Vec<u8> {
    if v.len() >= 2 && v.first() == Some(&b'"') && v.last() == Some(&b'"') {
        unquote(v)
    } else {
        v.to_vec()
    }
}

/// Collapses runs of whitespace and trims.
fn collapse(v: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(v.len());
    let mut space = false;
    for &b in trim(v) {
        if b == b' ' || b == b'\t' {
            if !space {
                out.push(b' ');
            }
            space = true;
        } else {
            out.push(b);
            space = false;
        }
    }
    out
}

/// Parses an RFC 5322 address list (tolerantly) from an unfolded value.
pub(crate) fn parse_addresses(v: &[u8]) -> Vec<Address> {
    let mut out = Vec::new();
    let mut acc = AddrAcc::default();
    let mut in_group = false;
    let mut i = 0;
    while let Some(&b) = v.get(i) {
        if out.len() >= MAX_ADDRESSES {
            break;
        }
        match b {
            b'"' => {
                let start = i;
                i += 1;
                while let Some(&c) = v.get(i) {
                    if c == b'\\' {
                        i += 1;
                    } else if c == b'"' {
                        break;
                    }
                    i += 1;
                }
                let end = (i + 1).min(v.len());
                let q = v.get(start..end).unwrap_or(&[]);
                acc.phrase.extend_from_slice(&unquote(q));
                acc.plain.extend_from_slice(q);
            }
            b'(' => {
                let mut depth = 1usize;
                let start = i + 1;
                i += 1;
                while let Some(&c) = v.get(i) {
                    if c == b'\\' {
                        i += 1;
                    } else if c == b'(' {
                        depth = (depth + 1).min(MAX_COMMENT_DEPTH);
                    } else if c == b')' {
                        depth -= 1;
                        if depth == 0 {
                            break;
                        }
                    }
                    i += 1;
                }
                let c = v.get(start..i.min(v.len())).unwrap_or(&[]);
                if acc.comment.is_none() {
                    acc.comment = Some(collapse(c));
                }
            }
            b'<' => {
                let start = i + 1;
                while let Some(&c) = v.get(i) {
                    if c == b'>' {
                        break;
                    }
                    i += 1;
                }
                let a = v.get(start..i.min(v.len())).unwrap_or(&[]);
                acc.angle = Some(
                    a.iter()
                        .copied()
                        .filter(|b| !b.is_ascii_whitespace())
                        .collect(),
                );
            }
            b':' if !in_group && acc.angle.is_none() && !acc.plain.contains(&b'@') => {
                let name = collapse(&acc.phrase);
                acc = AddrAcc::default();
                in_group = true;
                out.push(Address::GroupStart(name));
            }
            b';' if in_group => {
                acc.flush(&mut out);
                out.push(Address::GroupEnd);
                in_group = false;
            }
            b',' => acc.flush(&mut out),
            _ => {
                acc.phrase.push(b);
                acc.plain.push(b);
            }
        }
        i += 1;
    }
    acc.flush(&mut out);
    if in_group && out.len() < MAX_ADDRESSES.saturating_add(1) {
        out.push(Address::GroupEnd);
    }
    out
}

/// Decodes RFC 2047 encoded words (B and Q) for search; UTF-8 and US-ASCII are kept,
/// ISO-8859-1 is converted to UTF-8, other charsets are kept as decoded bytes.
pub(crate) fn decode_words(v: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(v.len());
    let mut i = 0;
    let mut last_was_word = false;
    let mut pending_ws: Vec<u8> = Vec::new();
    while i < v.len() {
        if v.get(i..i + 2) == Some(b"=?")
            && let Some((decoded, len)) = decode_one_word(v.get(i..).unwrap_or(&[]))
        {
            // Whitespace between adjacent encoded words is dropped.
            if !last_was_word {
                out.append(&mut pending_ws);
            }
            pending_ws.clear();
            out.extend_from_slice(&decoded);
            i += len;
            last_was_word = true;
            continue;
        }
        let b = v.get(i).copied().unwrap_or(b' ');
        if b == b' ' || b == b'\t' {
            pending_ws.push(b);
        } else {
            out.append(&mut pending_ws);
            out.push(b);
            last_was_word = false;
        }
        i += 1;
    }
    out.append(&mut pending_ws);
    out
}

fn decode_one_word(v: &[u8]) -> Option<(Vec<u8>, usize)> {
    // =?charset?enc?text?=
    let body = v.get(2..)?;
    let q1 = body.iter().position(|&b| b == b'?')?;
    let charset = body.get(..q1)?;
    let enc = *body.get(q1 + 1)?;
    if body.get(q1 + 2) != Some(&b'?') {
        return None;
    }
    let text_start = q1 + 3;
    let rest = body.get(text_start..)?;
    let end = rest.windows(2).position(|w| w == b"?=")?;
    let text = rest.get(..end)?;
    if text.len() > 4096 {
        return None;
    }
    let raw = match enc.to_ascii_uppercase() {
        b'B' => decode_base64(text),
        b'Q' => {
            let t: Vec<u8> = text
                .iter()
                .map(|&b| if b == b'_' { b' ' } else { b })
                .collect();
            decode_qp(&t)
        }
        _ => return None,
    };
    let cs = String::from_utf8_lossy(charset).to_ascii_lowercase();
    let cs = cs.split('*').next().unwrap_or("").to_owned();
    let decoded = if cs == "iso-8859-1" || cs == "latin1" || cs == "windows-1252" {
        raw.iter()
            .map(|&b| char::from(b))
            .collect::<String>()
            .into_bytes()
    } else {
        raw
    };
    Some((decoded, 2 + text_start + end + 2))
}

/// Tolerant quoted-printable decoder.
pub(crate) fn decode_qp(v: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(v.len());
    let mut i = 0;
    while let Some(&b) = v.get(i) {
        if b == b'=' {
            match (v.get(i + 1), v.get(i + 2)) {
                (Some(b'\r'), Some(b'\n')) => {
                    i += 3;
                    continue;
                }
                (Some(b'\n'), _) => {
                    i += 2;
                    continue;
                }
                (Some(&h), Some(&l)) => {
                    if let (Some(h), Some(l)) = (hexval(h), hexval(l)) {
                        out.push(h << 4 | l);
                        i += 3;
                        continue;
                    }
                }
                _ => {}
            }
        }
        out.push(b);
        i += 1;
    }
    out
}

fn hexval(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Tolerant base64 decoder (ignores characters outside the alphabet).
pub(crate) fn decode_base64(v: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(v.len() / 4 * 3);
    let mut acc: u32 = 0;
    let mut bits = 0u32;
    for &b in v {
        let val = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            b'=' => break,
            _ => continue,
        };
        acc = (acc << 6) | u32::from(val);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((acc >> bits) & 0xff) as u8);
        }
        acc &= (1 << bits) - 1;
    }
    out
}

/// Days since 1970-01-01 of a civil date.
pub(crate) fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = (i64::from(m) + 9) % 12;
    let doy = (153 * mp + 2) / 5 + i64::from(d) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// Month number (1–12) of an English three-letter abbreviation.
pub(crate) fn month_number(m: &[u8]) -> Option<u32> {
    const MONTHS: [&[u8]; 12] = [
        b"jan", b"feb", b"mar", b"apr", b"may", b"jun", b"jul", b"aug", b"sep", b"oct", b"nov",
        b"dec",
    ];
    let m = m.get(..3)?;
    MONTHS
        .iter()
        .position(|x| x.eq_ignore_ascii_case(m))
        .and_then(|i| u32::try_from(i + 1).ok())
}

/// Day number of the date part of an RFC 5322 `Date:` value, ignoring time and zone.
pub(crate) fn header_date_days(v: &[u8]) -> Option<i64> {
    let s = strip_comments(&unfold(v));
    let s = String::from_utf8_lossy(&s).into_owned();
    let s = match s.split_once(',') {
        Some((_, r)) => r.to_owned(),
        None => s,
    };
    let mut it = s.split_whitespace();
    let day: u32 = it.next()?.parse().ok()?;
    let month = month_number(it.next()?.as_bytes())?;
    let year: i64 = it.next()?.parse().ok()?;
    let year = match year {
        0..=49 => year + 2000,
        50..=999 => year + 1900,
        _ => year,
    };
    if !(1..=31).contains(&day) {
        return None;
    }
    Some(days_from_civil(year, month, day))
}

/// Seconds since the epoch (UTC) of an RFC 5322 `Date:` value. An unreadable time counts as
/// 00:00:00 and an unreadable zone as UTC (RFC 5256 §2.2); `None` without a date.
pub(crate) fn header_date_unix(v: &[u8]) -> Option<i64> {
    let day = header_date_days(v)?;
    let s = strip_comments(&unfold(v));
    let s = String::from_utf8_lossy(&s).into_owned();
    let mut rest = s.split_whitespace().skip_while(|w| !w.contains(':'));
    let time = rest.next().and_then(|t| {
        let mut p = t.split(':').map(|x| x.parse::<u32>().ok());
        let hour = p.next()??;
        let minute = p.next()??;
        let second = match p.next() {
            Some(x) => x?,
            None => 0,
        };
        // 60 is a leap second.
        (hour < 24 && minute < 60 && second <= 60)
            .then(|| i64::from(hour * 3600 + minute * 60 + second))
    });
    let zone = rest.next().and_then(zone_offset).unwrap_or(0);
    let local = day.checked_mul(86_400)?.checked_add(time.unwrap_or(0))?;
    local.checked_sub(if time.is_some() { zone } else { 0 })
}

/// Seconds east of UTC of `+hhmm`, `-hhmm` or one of the RFC 5322 §4.3 zone names.
fn zone_offset(z: &str) -> Option<i64> {
    let digits = |d: &str| {
        let n: i64 = d.parse().ok().filter(|_| d.len() == 4)?;
        (n >= 0 && n % 100 < 60).then_some((n / 100) * 3600 + (n % 100) * 60)
    };
    if let Some(d) = z.strip_prefix('+') {
        return digits(d);
    }
    if let Some(d) = z.strip_prefix('-') {
        return digits(d).map(|o| -o);
    }
    let hours = match z.to_ascii_uppercase().as_str() {
        "UT" | "GMT" => 0,
        "EDT" => -4,
        "EST" | "CDT" => -5,
        "CST" | "MDT" => -6,
        "MST" | "PDT" => -7,
        "PST" => -8,
        _ => return None,
    };
    Some(hours * 3600)
}

/// Case-insensitive (ASCII) substring test.
pub(crate) fn contains_ci(hay: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() {
        return true;
    }
    if needle.len() > hay.len() {
        return false;
    }
    hay.windows(needle.len())
        .any(|w| w.eq_ignore_ascii_case(needle))
}

#[cfg(test)]
mod tests {
    use super::*;

    const L: MimeLimits = MimeLimits {
        depth: 8,
        parts: 64,
    };

    #[test]
    fn simple_message() {
        let raw = b"From: a@b\r\nSubject: hi\r\n there\r\n\r\nbody\r\n";
        let p = parse(raw, L);
        assert_eq!(
            &raw[p.header.clone()],
            b"From: a@b\r\nSubject: hi\r\n there\r\n\r\n"
        );
        assert_eq!(&raw[p.body.clone()], b"body\r\n");
        assert_eq!(unfold(p.field(raw, "subject").unwrap()), b"hi there");
        assert!(p.ctype.is("text", "plain"));
        assert!(!p.ctype.explicit);
    }

    #[test]
    fn multipart_ranges() {
        let raw = b"Content-Type: multipart/mixed; boundary=\"XX\"\r\n\r\npre\r\n--XX\r\n\r\none\r\n--XX\r\nContent-Type: text/html\r\n\r\n<b>two</b>\r\n--XX--\r\nepilogue\r\n";
        let p = parse(raw, L);
        assert_eq!(p.children.len(), 2);
        assert_eq!(&raw[p.children[0].body.clone()], b"one");
        assert_eq!(&raw[p.children[1].body.clone()], b"<b>two</b>");
        assert!(p.children[1].ctype.is("text", "html"));
    }

    #[test]
    fn nested_message_and_limits() {
        let inner = "Subject: inner\r\n\r\nhello\r\n";
        let raw = format!("Content-Type: message/rfc822\r\n\r\n{inner}");
        let p = parse(raw.as_bytes(), L);
        let m = p.message.as_ref().unwrap();
        assert_eq!(
            unfold(m.field(raw.as_bytes(), "Subject").unwrap()),
            b"inner"
        );
        let shallow = parse(
            raw.as_bytes(),
            MimeLimits {
                depth: 1,
                parts: 64,
            },
        );
        assert!(shallow.message.is_none());
    }

    #[test]
    fn missing_closing_boundary() {
        let raw = b"Content-Type: multipart/alternative; boundary=b\r\n\r\n--b\r\n\r\na\r\n--b\r\n\r\nb-tail";
        let p = parse(raw, L);
        assert_eq!(p.children.len(), 2);
        assert_eq!(&raw[p.children[1].body.clone()], b"b-tail");
    }

    #[test]
    fn content_type_params() {
        let c = parse_content_type(b" text/plain; charset=\"utf-8\" (c); format=flowed").unwrap();
        assert_eq!(c.param("CHARSET"), Some("utf-8"));
        assert_eq!(c.param("format"), Some("flowed"));
        assert!(parse_content_type(b"garbage").is_none());
    }

    #[test]
    fn addresses() {
        let a = parse_addresses(
            b"\"Doe, John\" <john@example.com>, jane@example.org (Jane), undisclosed-recipients:;",
        );
        assert_eq!(a.len(), 4);
        assert_eq!(
            a[0],
            Address::Mailbox {
                name: Some(b"Doe, John".to_vec()),
                route: None,
                local: b"john".to_vec(),
                domain: Some(b"example.com".to_vec())
            }
        );
        assert!(matches!(&a[1], Address::Mailbox { name: Some(n), .. } if n == b"Jane"));
        assert_eq!(
            a[2],
            Address::GroupStart(b"undisclosed-recipients".to_vec())
        );
        assert_eq!(a[3], Address::GroupEnd);
    }

    #[test]
    fn decoders() {
        assert_eq!(decode_qp(b"caf=C3=A9=\r\n!"), "café!".as_bytes());
        assert_eq!(decode_base64(b"aGVs\r\nbG8="), b"hello");
        assert_eq!(
            decode_words(b"=?utf-8?Q?caf=C3=A9?= =?UTF-8?B?IQ==?= x"),
            "café! x".as_bytes()
        );
        assert_eq!(decode_words(b"=?iso-8859-1?q?caf=E9?="), "café".as_bytes());
        assert_eq!(header_date_days(b"Thu, 1 Jan 1970 10:00:00 +0000"), Some(0));
        assert_eq!(header_date_days(b"2 Jan 70 00:00 GMT"), Some(1));
        assert!(contains_ci(b"Hello World", b"WORLD"));
    }
}
