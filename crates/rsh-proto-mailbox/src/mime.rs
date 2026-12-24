//! A tolerant, bounded MIME parser: header fields, multipart bodies, encapsulated messages,
//! address lists, and the decoders text search needs.
//!
//! The parser never fails: malformed input yields a best-effort structure. It records byte
//! ranges into the original message instead of copying, so sections are served losslessly.
//! Depth and part count are bounded by [`MimeLimits`]; past the bounds, parts are treated as
//! opaque leaves.

use std::borrow::Cow;
use std::ops::Range;

/// Most header fields recorded per part.
const MAX_FIELDS: usize = 1024;
/// Deepest comment nesting followed in structured fields.
const MAX_COMMENT_DEPTH: usize = 16;
/// Most parameters read of one header value.
const MAX_PARAMS: usize = 64;
/// Most addresses parsed from one field.
pub(crate) const MAX_ADDRESSES: usize = 256;

/// Bounds of one parse.
#[derive(Clone, Copy, Debug)]
pub(crate) struct MimeLimits {
    /// Nesting depth (multipart and message/rfc822 levels).
    pub depth: usize,
    /// Parts in total.
    pub parts: usize,
    /// A multipart closed right before an outer delimiter keeps the line break after its
    /// closing delimiter; by RFC 2046 it belongs to the outer one.
    pub keep_close_break: bool,
    /// Only `message/rfc822` holds a message to look into: `message/global` is a part like
    /// any other.
    pub global_is_basic: bool,
    /// A header ends at a blank line only: a line which is no field belongs to it. Else it
    /// ends before such a line too.
    pub header_ends_at_blank_line: bool,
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

/// Parameters of a structured header value: names and values as the bytes written.
pub(crate) type Params = Vec<(Vec<u8>, Vec<u8>)>;

/// A parsed `Content-Type`. Its texts are the bytes of the header, 8-bit ones included.
#[derive(Clone, Debug, Default)]
pub(crate) struct ContentType {
    pub mtype: Vec<u8>,
    pub subtype: Vec<u8>,
    pub params: Params,
    /// The header was present and parsable.
    #[allow(dead_code)]
    pub explicit: bool,
    /// The header was present and not parsable: what could be read of the type.
    pub broken: Option<Vec<u8>>,
}

impl ContentType {
    pub fn is(&self, t: &str, s: &str) -> bool {
        self.mtype.eq_ignore_ascii_case(t.as_bytes())
            && self.subtype.eq_ignore_ascii_case(s.as_bytes())
    }
    pub fn is_multipart(&self) -> bool {
        self.mtype.eq_ignore_ascii_case(b"multipart")
    }
    pub fn param(&self, name: &str) -> Option<&[u8]> {
        self.params
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name.as_bytes()))
            .map(|(_, v)| v.as_slice())
    }
    /// `text/plain; charset=us-ascii`, what a part without a usable type is.
    fn plain(broken: Option<Vec<u8>>) -> Self {
        Self {
            mtype: b"text".to_vec(),
            subtype: b"plain".to_vec(),
            params: vec![(b"charset".to_vec(), b"us-ascii".to_vec())],
            explicit: false,
            broken,
        }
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
    /// A multipart whose closing delimiter was found.
    closed: bool,
    /// The last line of the part is the closing delimiter of it or of a part inside it.
    ends_in_close: bool,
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

impl Part {
    /// Octets the parse of this tree read: every header, and every multipart body once for
    /// each level above its delimiters.
    pub fn scanned(&self) -> u64 {
        let body = if self.children.is_empty() {
            0
        } else {
            self.body.len()
        };
        let own = (self.header.len() + body) as u64;
        let inner = self.message.as_deref().map_or(0, Part::scanned);
        self.children
            .iter()
            .fold(own.saturating_add(inner), |n, c| {
                n.saturating_add(c.scanned())
            })
    }
}

/// The header of the message `raw` alone: its range and fields.
pub(crate) fn header(raw: &[u8]) -> (Range<usize>, Vec<Field>) {
    parse_header(raw, 0..raw.len(), false)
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
    let (header, fields) = parse_header(raw, range.clone(), ctx.limits.header_ends_at_blank_line);
    let body = header.end..range.end.max(header.end);
    let mut part = Part {
        header,
        body: body.clone(),
        ctype: ContentType::default(),
        fields,
        children: Vec::new(),
        message: None,
        closed: false,
        ends_in_close: false,
    };
    let ct = part.field(raw, "Content-Type").map(read_content_type);
    let (ct, broken) = match ct {
        Some(Ok(c)) => (Some(c), None),
        Some(Err(b)) => (None, Some(b)),
        None => (None, None),
    };
    part.ctype = match ct {
        Some(c) => c,
        None if digest => ContentType {
            mtype: b"message".to_vec(),
            subtype: b"rfc822".to_vec(),
            params: Vec::new(),
            explicit: false,
            broken,
        },
        None => ContentType::plain(broken),
    };
    let deeper = depth.saturating_add(1) < ctx.limits.depth && ctx.parts < ctx.limits.parts;
    if part.ctype.is_multipart() && deeper {
        if let Some(b) = part.ctype.param("boundary").map(<[u8]>::to_vec)
            && !b.is_empty()
        {
            let is_digest = part.ctype.subtype.eq_ignore_ascii_case(b"digest");
            let split = split_multipart(raw, body.clone(), &b);
            for (r, next_delimiter) in split.parts {
                if ctx.parts >= ctx.limits.parts {
                    break;
                }
                let mut child = parse_entity(raw, r, depth.saturating_add(1), is_digest, ctx);
                if ctx.limits.keep_close_break && child.ends_in_close {
                    extend(&mut child, next_delimiter);
                }
                part.children.push(child);
            }
            part.closed = split.closed_at.is_some();
            part.ends_in_close = match split.closed_at {
                Some(at) => at == range.end,
                None => part.children.last().is_some_and(|c| c.ends_in_close),
            };
        }
        if part.children.is_empty() {
            // A multipart without parts: RFC 3501 needs at least one; treat the body as an
            // empty text part.
            part.children.push(Part {
                header: body.start..body.start,
                body: body.start..body.start,
                fields: Vec::new(),
                ctype: ContentType::plain(None),
                children: Vec::new(),
                message: None,
                closed: false,
                ends_in_close: false,
            });
        }
    } else if (part.ctype.is("message", "rfc822")
        || !ctx.limits.global_is_basic && part.ctype.is("message", "global"))
        && deeper
    {
        let inner = parse_entity(raw, body, depth.saturating_add(1), false, ctx);
        part.ends_in_close = inner.ends_in_close;
        part.message = Some(Box::new(inner));
    }
    part
}

/// Moves the end of a part, and of what reaches its end, to `end`.
fn extend(part: &mut Part, end: usize) {
    part.body.end = end;
    if let Some(m) = &mut part.message {
        extend(m, end);
    } else if !part.closed
        && let Some(last) = part.children.last_mut()
    {
        extend(last, end);
    }
}

/// Finds the header block in `range`: returns its range (blank line included) and fields.
fn parse_header(
    raw: &[u8],
    range: Range<usize>,
    at_blank_line_only: bool,
) -> (Range<usize>, Vec<Field>) {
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
            Some(colon) if name_len(content, colon) > 0 => {
                if fields.len() < MAX_FIELDS {
                    let vstart = pos + colon + 1;
                    fields.push(Field {
                        name: pos..pos + name_len(content, colon),
                        value: vstart..pos + content.len(),
                        line: pos..line_end,
                    });
                }
                pos = line_end;
            }
            _ if at_blank_line_only => {
                // A field without a name, which no search for a field finds.
                if fields.len() < MAX_FIELDS {
                    fields.push(Field {
                        name: pos..pos,
                        value: pos..pos + content.len(),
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

/// Length of the field name before the colon at `colon` (blanks may precede the colon,
/// RFC 5322 §4.5); 0 when what is there is not a name.
fn name_len(line: &[u8], colon: usize) -> usize {
    let mut name = line.get(..colon).unwrap_or(&[]);
    while let Some(rest) = name.strip_suffix(b" ").or_else(|| name.strip_suffix(b"\t")) {
        name = rest;
    }
    if name.iter().all(|b| b.is_ascii_graphic()) {
        name.len()
    } else {
        0
    }
}

fn trim_eol(line: &[u8]) -> &[u8] {
    let l = line.strip_suffix(b"\n").unwrap_or(line);
    l.strip_suffix(b"\r").unwrap_or(l)
}

/// The parts of a multipart body.
struct Split {
    /// Body range of each part, and where the delimiter after it starts.
    parts: Vec<(Range<usize>, usize)>,
    /// Where the text of the closing delimiter line ends, if there is one.
    closed_at: Option<usize>,
}

fn split_multipart(raw: &[u8], body: Range<usize>, boundary: &[u8]) -> Split {
    let end = body.end.min(raw.len());
    let mut closed_at = None;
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
                    closed_at = Some(pos.saturating_add(content.len()));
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
        let part_end = part_end.max(open_end);
        let next = delims.get(w + 1).map_or(part_end, |d| d.0);
        out.push((open_end..part_end, next));
    }
    Split {
        parts: out,
        closed_at,
    }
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

/// Bytes a MIME token is made of (RFC 2045 §5.1: no space, control or `tspecials`).
fn is_token(b: u8) -> bool {
    b >= 0x80 || (b.is_ascii_graphic() && !b"()<>@,;:\\\"/[]?=".contains(&b))
}

/// Bytes an atom is made of (RFC 5322 §3.2.3; 8-bit ones are taken too).
fn is_atext(b: u8) -> bool {
    b >= 0x80 || (b.is_ascii_graphic() && !b"()<>@,;:\\\".[]".contains(&b))
}

/// A reader of a structured header value. It only moves forward, save for the bounded
/// retries of the address grammar.
struct Cursor<'a> {
    v: &'a [u8],
    i: usize,
    /// The text of the last comment passed.
    comment: Vec<u8>,
}

impl<'a> Cursor<'a> {
    fn new(v: &'a [u8]) -> Self {
        Self {
            v,
            i: 0,
            comment: Vec::new(),
        }
    }

    fn peek(&self) -> Option<u8> {
        self.v.get(self.i).copied()
    }

    fn at(&self, b: u8) -> bool {
        self.peek() == Some(b)
    }

    fn bump(&mut self) {
        self.i = self.i.saturating_add(1).min(self.v.len());
    }

    /// Passes folding white space and comments. `Some(true)` when something follows,
    /// `Some(false)` at the end, `None` for a comment which does not end.
    fn skip(&mut self) -> Option<bool> {
        while let Some(b) = self.peek() {
            match b {
                b' ' | b'\t' | b'\r' | b'\n' => self.bump(),
                b'(' => self.skip_comment()?,
                _ => return Some(true),
            }
        }
        Some(false)
    }

    fn skip_comment(&mut self) -> Option<()> {
        self.comment.clear();
        self.bump();
        let mut depth = 1usize;
        while let Some(b) = self.peek() {
            self.bump();
            match b {
                b'(' => depth = depth.saturating_add(1),
                b')' => {
                    depth -= 1;
                    if depth == 0 {
                        return Some(());
                    }
                }
                b'\\' => {
                    if let Some(n) = self.peek() {
                        self.comment.push(n);
                        self.bump();
                    }
                    continue;
                }
                b'\r' | b'\n' => continue,
                _ => {}
            }
            self.comment.push(b);
        }
        None
    }

    /// The run of bytes `class` accepts.
    fn run(&mut self, class: fn(u8) -> bool) -> &'a [u8] {
        let start = self.i;
        while self.peek().is_some_and(class) {
            self.bump();
        }
        self.v.get(start..self.i).unwrap_or(&[])
    }

    /// Appends the content of the quoted string starting here, and passes what follows it.
    /// `None` when it does not end.
    fn quoted(&mut self, out: &mut Vec<u8>) -> Option<bool> {
        self.bump();
        while let Some(b) = self.peek() {
            self.bump();
            match b {
                b'"' => return self.skip(),
                b'\\' => match self.peek() {
                    Some(b'\r' | b'\n') => {}
                    Some(n) => {
                        out.push(n);
                        self.bump();
                    }
                    None => return None,
                },
                b'\r' | b'\n' => {}
                _ => out.push(b),
            }
        }
        None
    }

    /// `;name=value` parameters up to the end. A piece which is not one is passed over, and
    /// of two parameters with one name the first is kept.
    fn params(&mut self) -> Params {
        let mut out: Params = Vec::new();
        while self.peek().is_some() && out.len() < MAX_PARAMS {
            match self.param() {
                Some((k, v)) => push_first(&mut out, k, v),
                None => self.bump(),
            }
        }
        out
    }

    fn param(&mut self) -> Option<(Vec<u8>, Vec<u8>)> {
        if !self.at(b';') {
            return None;
        }
        self.bump();
        if !self.skip()? {
            return None;
        }
        let key = self.run(is_token).to_vec();
        if !self.skip()? || !self.at(b'=') {
            return None;
        }
        self.bump();
        let mut value = Vec::new();
        if !self.skip()? {
            return Some((key, value));
        }
        match self.peek() {
            Some(b'"') => {
                self.quoted(&mut value)?;
            }
            // `name==?charset?…?=`, as some programs write it.
            Some(b'=') => value
                .extend_from_slice(self.run(|b| !matches!(b, b';' | b' ' | b'\t' | b'\r' | b'\n'))),
            _ => {
                value.extend_from_slice(self.run(is_token));
                self.skip()?;
            }
        }
        Some((key, value))
    }
}

/// Parses `type/subtype; k=v; k="v"`. The error holds what could be read of the type.
fn read_content_type(v: &[u8]) -> Result<ContentType, Vec<u8>> {
    let mut c = Cursor::new(v);
    if c.skip() != Some(true) {
        return Err(Vec::new());
    }
    let main = c.run(is_token);
    match c.skip() {
        // The value ends where the `/` should be.
        Some(false) | None => return Err(main.to_vec()),
        Some(true) if main.is_empty() || !c.at(b'/') => return Err(Vec::new()),
        Some(true) => c.bump(),
    }
    if c.skip() != Some(true) {
        return Err(Vec::new());
    }
    let sub = c.run(is_token);
    let more = c.skip().ok_or_else(Vec::new)?;
    if sub.is_empty() || (more && !c.at(b';')) {
        return Err(Vec::new());
    }
    Ok(ContentType {
        mtype: main.to_vec(),
        subtype: sub.to_vec(),
        params: c.params(),
        explicit: true,
        broken: None,
    })
}

/// Parses `type/subtype; …`. `None` when the type is unusable.
#[cfg(test)]
pub(crate) fn parse_content_type(v: &[u8]) -> Option<ContentType> {
    read_content_type(v).ok()
}

/// Splits a structured value `main; k=v; …` into the main token (which may be empty) and
/// its parameters. `None` when not even the token can be read.
pub(crate) fn parse_params_value(v: &[u8]) -> Option<(Vec<u8>, Params)> {
    let mut c = Cursor::new(v);
    c.skip()?;
    let main = c.run(is_token).to_vec();
    c.skip()?;
    Some((main, c.params()))
}

/// The value as one token, if it is one and nothing else.
pub(crate) fn single_token(v: &[u8]) -> Option<&[u8]> {
    let mut c = Cursor::new(v);
    c.skip()?;
    let token = c.run(is_token);
    (c.skip() == Some(false) && !token.is_empty()).then_some(token)
}

/// A comma-separated list of atoms, as far as it can be read (Content-Language).
pub(crate) fn atom_list(v: &[u8], max: usize) -> Vec<&[u8]> {
    let mut c = Cursor::new(v);
    let mut out = Vec::new();
    let mut more = c.skip() == Some(true);
    while more && out.len() < max {
        let atom = c.run(is_atext);
        if atom.is_empty() {
            break;
        }
        out.push(atom);
        if c.skip() != Some(true) || !c.at(b',') {
            break;
        }
        c.bump();
        more = c.skip() == Some(true);
    }
    out
}

/// One segment of an RFC 2231 parameter.
struct Segment {
    index: u32,
    encoded: bool,
    value: Vec<u8>,
}

/// `name*N*`, `name*N`, `name*` → (base name, index if numbered, encoded); `None` for a
/// plain name.
fn rfc2231_key(k: &[u8]) -> Option<(&[u8], Option<u32>, bool)> {
    let star = k.iter().position(|&b| b == b'*')?;
    let (base, rest) = (k.get(..star)?, k.get(star + 1..)?);
    if base.is_empty() {
        return None;
    }
    if rest.is_empty() {
        return Some((base, None, true));
    }
    let (num, encoded) = match rest.strip_suffix(b"*") {
        Some(n) => (n, true),
        None => (rest, false),
    };
    if num.is_empty() || num.len() > 3 || !num.iter().all(u8::is_ascii_digit) {
        return None;
    }
    if num.len() > 1 && num.starts_with(b"0") {
        return None;
    }
    let index = num
        .iter()
        .fold(0u32, |n, &d| n * 10 + u32::from(d.saturating_sub(b'0')));
    Some((base, Some(index), encoded))
}

/// Percent-encodes what an RFC 2231 extended value cannot carry as is.
fn pct_encode(v: &[u8], out: &mut Vec<u8>) {
    for &b in v {
        if b.is_ascii_alphanumeric() || b"!#$&+-.^_`|~".contains(&b) {
            out.push(b);
        } else {
            out.extend_from_slice(format!("%{b:02X}").as_bytes());
        }
    }
}

fn pct_decode(b: &[u8]) -> Vec<u8> {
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

/// Adds a parameter unless one of that name is already there.
fn push_first(out: &mut Params, name: Vec<u8>, value: Vec<u8>) {
    if !out.iter().any(|(k, _)| k.eq_ignore_ascii_case(&name)) {
        out.push((name, value));
    }
}

/// Joins RFC 2231 continuations (`name*0`, `name*1*`…) into one parameter per name, and
/// with `decode` turns an extended value (`charset'language'%XX`) into text. The joined
/// ones follow the others, in the order of their names; of two parameters with one name
/// the first is kept. Segments which do not start at 0 or leave a gap stay apart.
pub(crate) fn rfc2231(params: &[(Vec<u8>, Vec<u8>)], decode: bool) -> Params {
    let mut out: Params = Vec::with_capacity(params.len());
    let mut numbered: Vec<(&[u8], Segment)> = Vec::new();
    for (k, v) in params {
        match rfc2231_key(k) {
            Some((base, Some(index), encoded)) => numbered.push((
                base,
                Segment {
                    index,
                    encoded,
                    value: v.clone(),
                },
            )),
            Some((base, None, encoded)) if decode => {
                let one = Segment {
                    index: 0,
                    encoded,
                    value: v.clone(),
                };
                let (name, value) = join_segments(base, &[one], true);
                push_first(&mut out, name, value);
            }
            _ => push_first(&mut out, k.clone(), v.clone()),
        }
    }
    numbered.sort_by(|a, b| a.0.cmp(b.0).then(a.1.index.cmp(&b.1.index)));
    let mut rest = numbered.into_iter().peekable();
    while let Some((base, first)) = rest.next() {
        let mut segs = vec![first];
        while let Some((_, s)) = rest.next_if(|(b, _)| b.eq_ignore_ascii_case(base)) {
            segs.push(s);
        }
        if segs.iter().enumerate().all(|(i, s)| s.index as usize == i) {
            let (name, value) = join_segments(base, &segs, decode);
            push_first(&mut out, name, value);
            continue;
        }
        for s in segs {
            let mut name = base.to_vec();
            name.extend_from_slice(format!("*{}", s.index).as_bytes());
            if s.encoded && decode {
                let (_, value) = join_segments(base, &[s], true);
                push_first(&mut out, name, value);
            } else {
                if s.encoded {
                    name.push(b'*');
                }
                push_first(&mut out, name, s.value);
            }
        }
    }
    out
}

fn join_segments(base: &[u8], segs: &[Segment], decode: bool) -> (Vec<u8>, Vec<u8>) {
    let extended = segs.first().is_some_and(|s| s.encoded);
    if !extended {
        let v: Vec<u8> = segs.iter().flat_map(|s| s.value.iter().copied()).collect();
        return (base.to_vec(), v);
    }
    // charset'language'value in the first segment.
    let first = segs.first().map_or(&[][..], |s| &s.value);
    let mut it = first.splitn(3, |&b| b == b'\'');
    let (charset, lang, v0) = match (it.next(), it.next(), it.next()) {
        (Some(c), Some(l), Some(v)) => (c, l, v),
        _ => (&[][..], &[][..], first),
    };
    let mut encoded = v0.to_vec();
    for s in segs.iter().skip(1) {
        if s.encoded {
            encoded.extend_from_slice(&s.value);
        } else {
            pct_encode(&s.value, &mut encoded);
        }
    }
    if decode {
        let bytes = pct_decode(&encoded);
        let cs = charset.to_ascii_lowercase();
        let text = match cs.as_slice() {
            b"utf-8" | b"utf8" | b"us-ascii" | b"" => Some(bytes),
            b"iso-8859-1" | b"latin1" | b"iso_8859-1" => Some(
                bytes
                    .iter()
                    .map(|&b| char::from(b))
                    .collect::<String>()
                    .into_bytes(),
            ),
            _ => None,
        };
        if let Some(t) = text {
            return (base.to_vec(), t);
        }
    }
    let mut name = base.to_vec();
    name.push(b'*');
    let mut value = [charset, lang].join(&b'\'');
    value.push(b'\'');
    value.extend_from_slice(&encoded);
    (name, value)
}

/// One element of an address list.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Address {
    /// A mailbox. What the header does not say is `None`.
    Mailbox {
        name: Option<Vec<u8>>,
        route: Option<Vec<u8>>,
        local: Option<Vec<u8>>,
        domain: Option<Vec<u8>>,
        /// The `<…>` could not be read to its end.
        unreadable: bool,
        /// The source route could not be read.
        bad_route: bool,
    },
    /// Start of a group (`name:`).
    GroupStart(Vec<u8>),
    /// End of a group (`;`).
    GroupEnd,
}

/// What has been read of one mailbox.
#[derive(Default)]
struct Mailbox {
    name: Option<Vec<u8>>,
    route: Option<Vec<u8>>,
    local: Option<Vec<u8>>,
    domain: Option<Vec<u8>>,
    unreadable: bool,
    bad_route: bool,
}

/// The outcome of one step of the address grammar: `Some(true)` when something follows,
/// `Some(false)` at the end, `None` when it does not fit.
type Step = Option<bool>;

/// A phrase read where an element of the list begins. A group name, a display name and the
/// words of an address without `<…>` all start so: the phrase is read once for whichever
/// of them it turns out to be.
struct Phrase {
    step: Step,
    text: Vec<u8>,
    /// Where the reading stopped.
    end: usize,
    /// Where the second word begins, in the value and in `text`.
    second: Option<(usize, usize)>,
}

/// A tolerant reading of an RFC 5322 address list. What cannot be read ends the list, with
/// whatever was made of it.
struct Addresses<'a> {
    c: Cursor<'a>,
    out: Vec<Address>,
}

impl Addresses<'_> {
    fn push(&mut self, a: Address) {
        if self.out.len() < MAX_ADDRESSES {
            self.out.push(a);
        }
    }

    fn add(&mut self, m: Mailbox) {
        self.push(Address::Mailbox {
            name: m.name,
            route: m.route,
            local: m.local,
            domain: m.domain.filter(|d| !d.is_empty()),
            unreadable: m.unreadable,
            bad_route: m.bad_route,
        });
    }

    /// `word *(word / "." / CFWS)`, the words joined by single spaces. `second` is told
    /// where the word after the first one begins, in the value and in `out`.
    fn phrase(&mut self, out: &mut Vec<u8>, second: &mut Option<(usize, usize)>) -> Step {
        match self.c.peek() {
            None => return Some(false),
            Some(b'.') => return None,
            Some(_) => {}
        }
        loop {
            let more = if self.c.at(b'"') {
                self.c.quoted(out)?
            } else {
                out.extend_from_slice(self.c.run(|b| is_atext(b) || b == b'.'));
                self.c.skip()?
            };
            if !more {
                return Some(false);
            }
            if !self
                .c
                .peek()
                .is_some_and(|b| is_atext(b) || b == b'"' || b == b'.')
            {
                return self.c.skip();
            }
            out.push(b' ');
            second.get_or_insert((self.c.i, out.len()));
        }
    }

    fn read_phrase(&mut self) -> Phrase {
        let mut text = Vec::new();
        let mut second = None;
        let step = self.phrase(&mut text, &mut second);
        Phrase {
            step,
            text,
            end: self.c.i,
            second,
        }
    }

    /// Appends what `phrase` would read from here. Where `head` began its second word
    /// here, those words are taken from it instead of being read again.
    fn rest_of_phrase(&mut self, head: &Phrase, out: &mut Vec<u8>) {
        match head.second {
            // A phrase does not begin with a dot, though one goes on with it.
            Some((at, from)) if at == self.c.i && !self.c.at(b'.') => {
                out.extend_from_slice(head.text.get(from..).unwrap_or(&[]));
                self.c.i = head.end;
            }
            _ => {
                let _ = self.phrase(out, &mut None);
            }
        }
    }

    fn atom(&mut self, out: &mut Vec<u8>) -> Step {
        let atom = self.c.run(is_atext);
        if atom.is_empty() {
            return None;
        }
        out.extend_from_slice(atom);
        self.c.skip()
    }

    fn dot_atom(&mut self, out: &mut Vec<u8>) -> Step {
        loop {
            if !self.atom(out)? {
                return Some(false);
            }
            if !self.c.at(b'.') {
                return Some(true);
            }
            self.c.bump();
            out.push(b'.');
            if !self.c.skip()? {
                return None;
            }
        }
    }

    /// A local part, dots anywhere allowed.
    fn local_part(&mut self, out: &mut Vec<u8>) -> Step {
        if self.c.at(b'"') {
            return self.c.quoted(out);
        }
        let mut ret = None;
        loop {
            while self.c.at(b'.') {
                out.push(b'.');
                self.c.bump();
                if self.c.peek().is_none() {
                    return Some(false);
                }
                ret = Some(true);
            }
            if self.c.at(b'@') {
                return ret;
            }
            ret = self.atom(out);
            if ret != Some(true) || !self.c.at(b'.') {
                return ret;
            }
        }
    }

    /// The domain after the `@` which is here.
    fn domain(&mut self, out: &mut Vec<u8>) -> Step {
        self.c.bump();
        if !self.c.skip()? {
            return None;
        }
        if !self.c.at(b'[') {
            return self.dot_atom(out);
        }
        out.push(b'[');
        self.c.bump();
        while let Some(b) = self.c.peek() {
            self.c.bump();
            match b {
                b'[' => return None,
                b']' => {
                    out.push(b']');
                    return self.c.skip();
                }
                b'\r' | b'\n' => {}
                b'\\' => {
                    out.push(b);
                    if let Some(n) = self.c.peek() {
                        self.c.bump();
                        out.push(n);
                    }
                }
                _ => out.push(b),
            }
        }
        None
    }

    /// The obsolete `@a,@b` before the `:` of a route.
    fn route(&mut self, m: &mut Mailbox) -> Step {
        let mut route = Vec::new();
        loop {
            if self.c.peek().is_none() {
                return Some(false);
            }
            if !self.c.at(b'@') {
                break;
            }
            if !route.is_empty() {
                route.push(b',');
            }
            route.push(b'@');
            if !self.domain(&mut route)? {
                return Some(false);
            }
            while self.c.skip() == Some(true) && self.c.at(b',') {
                self.c.bump();
            }
        }
        m.route = Some(route);
        Some(true)
    }

    /// `<[route:]local@domain>`, the `<` being here.
    fn angle(&mut self, m: &mut Mailbox) -> Step {
        self.c.bump();
        if !self.c.skip()? {
            return None;
        }
        if self.c.at(b'@') {
            if self.route(m) == Some(true) && self.c.at(b':') {
                self.c.bump();
            } else {
                m.bad_route = true;
                self.c.peek()?;
            }
            if !self.c.skip()? {
                return None;
            }
        }
        if !self.c.at(b'>') {
            let mut local = Vec::new();
            let ret = self.local_part(&mut local);
            if ret.is_some() {
                m.local = Some(local);
            }
            if ret != Some(true) {
                return None;
            }
            if self.c.at(b'@') {
                let mut domain = Vec::new();
                let ret = self.domain(&mut domain);
                if ret.is_some() {
                    m.domain = Some(domain);
                }
                if ret != Some(true) {
                    return None;
                }
            }
        }
        if !self.c.at(b'>') {
            return None;
        }
        self.c.bump();
        self.c.skip()
    }

    /// `local@domain`, with the name of an old-style comment.
    fn addr_spec(&mut self, m: &mut Mailbox, head: &Phrase) -> Step {
        self.c.comment.clear();
        let quoted = self.c.at(b'"');
        let mut local = Vec::new();
        let mut ret = self.local_part(&mut local);
        if ret.is_some() {
            m.local = Some(local.clone());
        }
        let mut domain_read = false;
        if ret != Some(false) && self.c.at(b'@') {
            let mut domain = Vec::new();
            let r = self.domain(&mut domain);
            if r.is_some() {
                m.domain = Some(domain);
            }
            domain_read = true;
            if r != Some(true) {
                ret = r;
            }
        }
        if !self.c.comment.is_empty() {
            m.name = Some(std::mem::take(&mut self.c.comment));
        } else if !domain_read {
            // A word alone is a mailbox; followed by anything else it is a name.
            local.push(b' ');
            let before = local.len();
            self.rest_of_phrase(head, &mut local);
            if local.len() != before {
                m.local = None;
                m.name = Some(local);
            } else if !quoted {
                m.domain = Some(Vec::new());
            } else if m.name.is_none() {
                m.name = m.local.take();
            }
            return None;
        }
        ret
    }

    fn mailbox(&mut self) -> Step {
        let start = self.c.i;
        let head = self.read_phrase();
        self.mailbox_after(start, head)
    }

    /// The mailbox which begins at `start`, where `head` was read: `[phrase] <…>` or else
    /// an address on its own.
    fn mailbox_after(&mut self, start: usize, head: Phrase) -> Step {
        let mut m = Mailbox::default();
        let ret = if head.step == Some(true) && self.c.at(b'<') {
            m.name = Some(head.text).filter(|n| !n.is_empty());
            if self.angle(&mut m).is_none() {
                m.unreadable = true;
            }
            Some(self.c.peek().is_some())
        } else {
            self.c.i = start;
            self.addr_spec(&mut m, &head)
        };
        self.add(m);
        ret
    }

    /// `phrase ":" [mailboxes] ";"`, the name read and the `:` being here.
    fn group(&mut self, name: Vec<u8>) -> Step {
        self.c.bump();
        let mut ret = self.c.skip();
        self.push(Address::GroupStart(name));
        if ret == Some(true) && !self.c.at(b';') {
            while self.out.len() < MAX_ADDRESSES {
                let _ = self.mailbox();
                if !self.c.at(b',') {
                    break;
                }
                self.c.bump();
                if self.c.skip() != Some(true) {
                    ret = None;
                    break;
                }
            }
        }
        if ret.is_some() {
            if self.c.at(b';') {
                self.c.bump();
                ret = self.c.skip();
            } else {
                ret = None;
            }
        }
        // The end is told whether or not the list was full.
        if self.out.len() <= MAX_ADDRESSES {
            self.out.push(Address::GroupEnd);
        }
        ret
    }

    fn list(&mut self) {
        while self.out.len() < MAX_ADDRESSES {
            let start = self.c.i;
            let head = self.read_phrase();
            let ret = if head.step == Some(true) && self.c.at(b':') {
                self.group(head.text)
            } else {
                self.mailbox_after(start, head)
            };
            if ret == Some(false) || !self.c.at(b',') {
                break;
            }
            self.c.bump();
            match self.c.skip() {
                Some(true) => {}
                Some(false) => break,
                None => {
                    self.add(Mailbox::default());
                    break;
                }
            }
        }
    }
}

/// Parses an RFC 5322 address list, tolerantly, from a header value (folded or not).
pub(crate) fn parse_addresses(v: &[u8]) -> Vec<Address> {
    let mut a = Addresses {
        c: Cursor::new(v),
        out: Vec::new(),
    };
    if a.c.skip() == Some(true) {
        a.list();
    }
    a.out
}

/// Decodes RFC 2047 encoded words (B and Q) for search; UTF-8 and US-ASCII are kept,
/// ISO-8859-1 is converted to UTF-8, other charsets are kept as decoded bytes.
pub(crate) fn decode_words(v: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(v.len());
    let mut i = 0;
    let mut last_was_word = false;
    let mut pending_ws: Vec<u8> = Vec::new();
    let mut ends = WordEnds::default();
    while i < v.len() {
        if v.get(i..i + 2) == Some(b"=?")
            && let Some((decoded, len)) = decode_one_word(v, i, &mut ends)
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

/// Where the next `?=` is, remembered between words so that a value full of unfinished ones
/// is read once.
#[derive(Default)]
struct WordEnds {
    /// The first `?=` at or after the last place asked for; `len` when there is none.
    next: Option<usize>,
}

impl WordEnds {
    fn at_or_after(&mut self, v: &[u8], from: usize) -> Option<usize> {
        let at = match self.next {
            Some(at) if at >= from => at,
            _ => v
                .get(from..)?
                .windows(2)
                .position(|w| w == b"?=")
                .map_or(v.len(), |p| from + p),
        };
        self.next = Some(at);
        (at < v.len()).then_some(at)
    }
}

/// The word starting at `start`: what it stands for and its length.
fn decode_one_word(v: &[u8], start: usize, ends: &mut WordEnds) -> Option<(Vec<u8>, usize)> {
    // =?charset?enc?text?=
    let body = v.get(start + 2..)?;
    let q1 = body.iter().position(|&b| b == b'?')?;
    let charset = body.get(..q1)?;
    let enc = *body.get(q1 + 1)?;
    if body.get(q1 + 2) != Some(&b'?') {
        return None;
    }
    let text_start = q1 + 3;
    let rest = body.get(text_start..)?;
    let from = start + 2 + text_start;
    let end = ends.at_or_after(v, from)? - from;
    if end > 4096 {
        return None;
    }
    let text = rest.get(..end)?;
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
    let cs = charset.split(|&b| b == b'*').next().unwrap_or(b"");
    let decoded = utf8_lossy(cs, &raw).into_owned();
    Some((decoded, 2 + text_start + end + 2))
}

/// Text of the charset `label` as UTF-8, with what cannot be read replaced. Bytes of
/// US-ASCII, UTF-8 and of a charset which is not known stay as they are.
pub(crate) fn utf8_lossy<'a>(label: &[u8], bytes: &'a [u8]) -> Cow<'a, [u8]> {
    let as_is = [&b""[..], b"us-ascii", b"utf-8", b"utf8"];
    if as_is.iter().any(|a| label.eq_ignore_ascii_case(a)) {
        return Cow::Borrowed(bytes);
    }
    match encoding_rs::Encoding::for_label(label) {
        Some(e) => match e.decode_without_bom_handling(bytes).0 {
            Cow::Borrowed(s) => Cow::Borrowed(s.as_bytes()),
            Cow::Owned(s) => Cow::Owned(s.into_bytes()),
        },
        None => Cow::Borrowed(bytes),
    }
}

/// Text of the charset `label` as UTF-8; `None` when the charset is not known or the bytes
/// are not text of it.
pub(crate) fn utf8_strict(label: &[u8], bytes: &[u8]) -> Option<Vec<u8>> {
    let utf8 = [&b""[..], b"us-ascii", b"utf-8", b"utf8"];
    if utf8.iter().any(|a| label.eq_ignore_ascii_case(a)) {
        return std::str::from_utf8(bytes)
            .ok()
            .map(|s| s.as_bytes().to_vec());
    }
    match encoding_rs::Encoding::for_label(label) {
        Some(e) => e
            .decode_without_bom_handling_and_without_replacement(bytes)
            .map(|s| s.into_owned().into_bytes()),
        // A charset which is listed but cannot be converted: its ASCII is taken as it is.
        None => bytes.is_ascii().then(|| bytes.to_vec()),
    }
}

/// The lower-case form of a text, letters outside ASCII included.
fn lower_text(b: &[u8]) -> Vec<u8> {
    String::from_utf8_lossy(b).to_lowercase().into_bytes()
}

/// A text to look for, whatever the case of either side; letters outside ASCII are compared
/// by their lower-case forms. It is made ready once, however many texts it is looked for in.
pub(crate) struct Needle {
    text: Vec<u8>,
    /// It has letters outside ASCII, so that the texts are lowered as a whole too.
    unicode: bool,
}

impl Needle {
    pub(crate) fn new(needle: &[u8]) -> Self {
        let unicode = !needle.is_ascii();
        let text = if unicode {
            lower_text(needle)
        } else {
            needle.to_vec()
        };
        Self { text, unicode }
    }

    /// Whether `hay` holds it. A text too short for it is told apart without reading it.
    pub(crate) fn is_in(&self, hay: &[u8]) -> bool {
        if self.unicode {
            contains_ci(&lower_text(hay), &self.text)
        } else {
            contains_ci(hay, &self.text)
        }
    }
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

/// Case-insensitive (ASCII) substring test, in time linear in both arguments (the needle is
/// the client's and the text may be a whole message).
pub(crate) fn contains_ci(hay: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() {
        return true;
    }
    if needle.len() > hay.len() {
        return false;
    }
    let needle: Vec<u8> = needle.iter().map(u8::to_ascii_lowercase).collect();
    // For each prefix of the needle, the longest proper prefix which also ends it.
    let mut fail = vec![0usize; needle.len()];
    let mut k = 0usize;
    for i in 1..needle.len() {
        while k > 0 && needle.get(i) != needle.get(k) {
            k = fail.get(k - 1).copied().unwrap_or(0);
        }
        if needle.get(i) == needle.get(k) {
            k += 1;
        }
        if let Some(f) = fail.get_mut(i) {
            *f = k;
        }
    }
    let mut matched = 0usize;
    for b in hay {
        let b = b.to_ascii_lowercase();
        while matched > 0 && needle.get(matched) != Some(&b) {
            matched = fail.get(matched - 1).copied().unwrap_or(0);
        }
        if needle.get(matched) == Some(&b) {
            matched += 1;
        }
        if matched == needle.len() {
            return true;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    const L: MimeLimits = MimeLimits {
        keep_close_break: false,
        global_is_basic: false,
        header_ends_at_blank_line: false,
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
                keep_close_break: false,
                global_is_basic: false,
                header_ends_at_blank_line: false,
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
        assert_eq!(c.param("CHARSET"), Some(&b"utf-8"[..]));
        assert_eq!(c.param("format"), Some(&b"flowed"[..]));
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
                local: Some(b"john".to_vec()),
                domain: Some(b"example.com".to_vec()),
                unreadable: false,
                bad_route: false,
            }
        );
        assert!(matches!(&a[1], Address::Mailbox { name: Some(n), .. } if n == b"Jane"));
        assert_eq!(
            a[2],
            Address::GroupStart(b"undisclosed-recipients".to_vec())
        );
        assert_eq!(a[3], Address::GroupEnd);
    }

    /// The words after the first one are taken from the reading of the whole phrase.
    #[test]
    fn a_phrase_read_once_gives_the_words_of_each_production() {
        let name = |v: &str| match parse_addresses(v.as_bytes()).first() {
            Some(Address::Mailbox { name, local, .. }) => (name.clone(), local.clone()),
            Some(Address::GroupStart(n)) => (Some(n.clone()), None),
            other => panic!("{v}: {other:?}"),
        };
        for (value, expected) in [
            ("a b c", "a b c"),
            ("a b c <x@example.test>", "a b c"),
            ("a b c: x@example.test;", "a b c"),
            ("\"a\" b.c d", "a b.c d"),
            ("a.b c, d", "a.b c"),
            // A dot apart from its word is one more word to the phrase read from there.
            ("a . b", "a.  b"),
        ] {
            let (n, local) = name(value);
            assert_eq!(n.as_deref(), Some(expected.as_bytes()), "{value}");
            assert!(local.is_none() || value.contains('<'), "{value}");
        }
    }

    /// Values made to be read many times over: each takes one pass.
    #[test]
    fn hostile_values_are_read_once() {
        let started = std::time::Instant::now();
        let n = 1 << 20;
        let list = format!("{}@ {}", "a".repeat(n), ":".repeat(n));
        assert!(!parse_addresses(list.as_bytes()).is_empty());
        let words = "=?a?q?x ".repeat(n / 4);
        assert!(decode_words(words.as_bytes()) == words.as_bytes());
        let hay = "a".repeat(8 * n);
        let needle = format!("{}b", "a".repeat(8192));
        assert!(!contains_ci(hay.as_bytes(), needle.as_bytes()));
        // Far above what one pass takes in a debug build, far below a quadratic one.
        assert!(started.elapsed().as_secs() < 60, "{:?}", started.elapsed());
    }

    #[test]
    fn substrings_ignore_case() {
        for (hay, needle, found) in [
            ("Hello World", "WORLD", true),
            ("aaab", "AAB", true),
            ("abababc", "ababc", true),
            ("abc", "abcd", false),
            ("abc", "", true),
            ("abcabd", "abd", true),
            ("abcab", "abd", false),
        ] {
            assert_eq!(
                contains_ci(hay.as_bytes(), needle.as_bytes()),
                found,
                "{needle}"
            );
        }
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
