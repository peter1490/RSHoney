//! A bounded, lossless BER reader and a length-form-controlled BER writer, restricted to what
//! LDAP (RFC 4511 §5.1) needs.
//!
//! The reader never panics on hostile input: every length is checked against the buffer and
//! the configured limits, recursion is bounded by [`DecodeLimits::max_depth`], and the total
//! number of elements decoded per message is capped. Encodings that BER allows but LDAP's
//! restricted profile forbids (non-minimal lengths, indefinite lengths, high-tag form for small
//! tag numbers, non-minimal integers, non-canonical booleans, constructed strings, trailing
//! elements) are recorded as [`Deviation`]s and either tolerated or rejected according to a
//! [`Tolerance`] that comes from the persona.

use std::cell::Cell;
use std::fmt;

use serde::{Deserialize, Serialize};

/// Tag class.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Class {
    Universal,
    Application,
    Context,
    Private,
}

/// An identifier octet (or octets), decoded.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Tag {
    pub class: Class,
    pub constructed: bool,
    pub number: u32,
}

impl Tag {
    pub const BOOLEAN: Tag = Tag::universal(1, false);
    pub const INTEGER: Tag = Tag::universal(2, false);
    pub const OCTET_STRING: Tag = Tag::universal(4, false);
    pub const NULL: Tag = Tag::universal(5, false);
    pub const ENUMERATED: Tag = Tag::universal(10, false);
    pub const SEQUENCE: Tag = Tag::universal(16, true);
    pub const SET: Tag = Tag::universal(17, true);

    /// A universal tag.
    pub const fn universal(number: u32, constructed: bool) -> Tag {
        Tag {
            class: Class::Universal,
            constructed,
            number,
        }
    }

    /// An application tag.
    pub const fn app(number: u32, constructed: bool) -> Tag {
        Tag {
            class: Class::Application,
            constructed,
            number,
        }
    }

    /// A context-specific tag.
    pub const fn ctx(number: u32, constructed: bool) -> Tag {
        Tag {
            class: Class::Context,
            constructed,
            number,
        }
    }

    /// Same class and number, ignoring the constructed bit.
    pub fn same_slot(&self, other: &Tag) -> bool {
        self.class == other.class && self.number == other.number
    }
}

impl fmt::Display for Tag {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let c = match self.class {
            Class::Universal => "UNIV",
            Class::Application => "APP",
            Class::Context => "CTX",
            Class::Private => "PRIV",
        };
        write!(
            f,
            "[{c} {}{}]",
            self.number,
            if self.constructed { " C" } else { "" }
        )
    }
}

/// An encoding BER permits but LDAP's restricted profile does not.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum Deviation {
    /// Long-form length where the short form would do, or leading zero length octets.
    NonMinimalLength,
    /// Indefinite length (`0x80` … end-of-contents).
    IndefiniteLength,
    /// High-tag-number form used for a tag number below 31, or with a leading `0x80` octet.
    HighTagForm,
    /// INTEGER or ENUMERATED with redundant leading `0x00`/`0xFF` octets.
    NonMinimalInteger,
    /// BOOLEAN whose content is neither `0x00` nor `0xFF`.
    NonCanonicalBoolean,
    /// Constructed (segmented) OCTET STRING.
    ConstructedString,
    /// Elements after the last one the grammar defines, or bytes inside a primitive that
    /// should be empty.
    TrailingData,
    /// A negative message ID (RFC 4511 allows 0 to 2³¹−1).
    NegativeMessageId,
    /// A filter element that is not context-specific, kept as an unknown filter.
    NonContextFilter,
    /// A substrings filter with no substrings (RFC 4511 asks for at least one).
    EmptySubstrings,
    /// A scalar request field (INTEGER, ENUMERATED, BOOLEAN, OCTET STRING, or the name of an
    /// extended request) whose tag is not the one the grammar gives, read for its contents
    /// octets as they are (as OpenLDAP's liblber reads these fields). A constructed OCTET
    /// STRING counts as such when [`Deviation::ConstructedString`] is not tolerated: its
    /// contents (the segments' TLVs) become the value.
    WrongTag,
}

impl Deviation {
    const ALL: [Deviation; 11] = [
        Deviation::NonMinimalLength,
        Deviation::IndefiniteLength,
        Deviation::HighTagForm,
        Deviation::NonMinimalInteger,
        Deviation::NonCanonicalBoolean,
        Deviation::ConstructedString,
        Deviation::TrailingData,
        Deviation::NegativeMessageId,
        Deviation::NonContextFilter,
        Deviation::EmptySubstrings,
        Deviation::WrongTag,
    ];

    fn bit(self) -> u16 {
        1 << (self as u16)
    }
}

/// Which [`Deviation`]s are decoded anyway (and reported) rather than rejected. Persona data.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Tolerance {
    pub non_minimal_length: bool,
    pub indefinite_length: bool,
    pub high_tag_form: bool,
    pub non_minimal_integer: bool,
    pub non_canonical_boolean: bool,
    pub constructed_string: bool,
    pub trailing_data: bool,
    pub negative_message_id: bool,
    pub non_context_filter: bool,
    pub empty_substrings: bool,
    pub wrong_tag: bool,
    /// Not a tolerated deviation but a way of reading: a search request's filter and
    /// attribute selection (and the filter of an assertion control) are read as a position in
    /// one buffer, as OpenLDAP's liblber reads them, and what is wrong with them is answered
    /// by [`crate::positional::ParseFault`] rather than rejected by the grammar
    /// ([`crate::positional`]).
    pub positional_search: bool,
    /// A message that does not begin with a SEQUENCE is refused at its first octet, without
    /// waiting for the length it claims.
    pub sequence_only: bool,
    /// Not a tolerated deviation but a way of reading: a message ID is read into 32 bits, so
    /// what is above them is dropped and the request is answered with the signed number
    /// that is left.
    pub message_id_32_bits: bool,
    /// Of what follows the controls position only the first element is read: what comes
    /// after it need not be an element.
    #[serde(default)]
    pub first_trailing_only: bool,
}

impl Tolerance {
    /// Whether `d` is tolerated.
    pub fn allows(&self, d: Deviation) -> bool {
        match d {
            Deviation::NonMinimalLength => self.non_minimal_length,
            Deviation::IndefiniteLength => self.indefinite_length,
            Deviation::HighTagForm => self.high_tag_form,
            Deviation::NonMinimalInteger => self.non_minimal_integer,
            Deviation::NonCanonicalBoolean => self.non_canonical_boolean,
            Deviation::ConstructedString => self.constructed_string,
            Deviation::TrailingData => self.trailing_data,
            Deviation::NegativeMessageId => self.negative_message_id,
            Deviation::NonContextFilter => self.non_context_filter,
            Deviation::EmptySubstrings => self.empty_substrings,
            Deviation::WrongTag => self.wrong_tag,
        }
    }

    /// Tolerates everything (used by the property tests and by diagnostic tooling).
    pub fn lenient() -> Self {
        Self {
            non_minimal_length: true,
            indefinite_length: true,
            high_tag_form: true,
            non_minimal_integer: true,
            non_canonical_boolean: true,
            constructed_string: true,
            trailing_data: true,
            negative_message_id: true,
            non_context_filter: true,
            empty_substrings: true,
            wrong_tag: true,
            positional_search: false,
            sequence_only: false,
            message_id_32_bits: false,
            first_trailing_only: false,
        }
    }
}

/// Hard caps applied while decoding one message. Persona data.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DecodeLimits {
    /// Largest LDAPMessage accepted, header included.
    pub max_message_bytes: usize,
    /// Deepest nesting of constructed elements.
    pub max_depth: u16,
    /// Most BER elements in one message.
    pub max_elements: u32,
    /// Most items (leaves and operators) in one search filter.
    pub max_filter_items: u32,
    /// Deepest nesting of `and`/`or`/`not` in one filter.
    pub max_filter_depth: u16,
    /// Most attribute descriptions in a search request, or attributes in an add request.
    pub max_attributes: u32,
    /// Most values of one attribute in a request.
    pub max_values: u32,
    /// Most controls on one message.
    pub max_controls: u32,
    /// Most octets in the long-form length of the LDAPMessage itself (the value after
    /// `0x80 | n`); a longer one makes the stream unframeable. Lengths inside the message
    /// may use up to 8.
    #[serde(default = "default_message_length_octets")]
    pub max_message_length_octets: u8,
}

fn default_message_length_octets() -> u8 {
    8
}

impl Default for DecodeLimits {
    fn default() -> Self {
        Self {
            max_message_bytes: 256 * 1024,
            max_depth: 48,
            max_elements: 20_000,
            max_filter_items: 512,
            max_filter_depth: 24,
            max_attributes: 512,
            max_values: 2_048,
            max_controls: 16,
            max_message_length_octets: default_message_length_octets(),
        }
    }
}

/// Why a decode failed.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error, Serialize, Deserialize)]
#[serde(tag = "error", rename_all = "snake_case")]
pub enum BerError {
    /// More bytes are needed.
    #[error("incomplete element")]
    Incomplete,
    /// The declared size exceeds the limit.
    #[error("element of {declared} bytes exceeds the limit of {limit}")]
    TooLarge { declared: usize, limit: usize },
    /// Nesting deeper than allowed.
    #[error("nesting too deep")]
    TooDeep,
    /// More elements than allowed.
    #[error("too many elements")]
    TooManyElements,
    /// A grammar or encoding violation.
    #[error("malformed: {reason}")]
    Malformed { reason: String },
    /// A deviation the persona does not tolerate.
    #[error("rejected deviation: {deviation:?}")]
    Rejected { deviation: Deviation },
    /// A count limit (filter items, attributes, values, controls…) was reached.
    #[error("limit exceeded: {what}")]
    Limit { what: String },
}

impl BerError {
    pub(crate) fn malformed(reason: &str) -> Self {
        BerError::Malformed {
            reason: reason.to_owned(),
        }
    }

    pub(crate) fn limit(what: &str) -> Self {
        BerError::Limit {
            what: what.to_owned(),
        }
    }
}

/// Decoding context shared by the readers of one message: limits, tolerance, and the
/// counters and deviations accumulated so far.
#[derive(Debug)]
pub struct DecodeCtx {
    pub limits: DecodeLimits,
    pub tolerance: Tolerance,
    elements: Cell<u32>,
    deviations: Cell<u16>,
}

impl DecodeCtx {
    pub fn new(limits: DecodeLimits, tolerance: Tolerance) -> Self {
        Self {
            limits,
            tolerance,
            elements: Cell::new(0),
            deviations: Cell::new(0),
        }
    }

    /// Records `d`; fails if the persona does not tolerate it.
    pub fn deviate(&self, d: Deviation) -> Result<(), BerError> {
        self.deviations.set(self.deviations.get() | d.bit());
        if self.tolerance.allows(d) {
            Ok(())
        } else {
            Err(BerError::Rejected { deviation: d })
        }
    }

    /// Deviations seen so far, in a stable order.
    pub fn deviations(&self) -> Vec<Deviation> {
        let bits = self.deviations.get();
        Deviation::ALL
            .iter()
            .copied()
            .filter(|d| bits & d.bit() != 0)
            .collect()
    }

    fn count_element(&self) -> Result<(), BerError> {
        let n = self.elements.get().saturating_add(1);
        self.elements.set(n);
        if n > self.limits.max_elements {
            Err(BerError::TooManyElements)
        } else {
            Ok(())
        }
    }
}

/// One decoded element.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Tlv<'a> {
    pub tag: Tag,
    /// Contents (without end-of-contents octets for indefinite lengths).
    pub value: &'a [u8],
    /// The whole element as received.
    pub raw: &'a [u8],
}

enum Len {
    Definite(usize),
    Indefinite,
}

fn parse_tag(data: &[u8], pos: usize, ctx: &DecodeCtx) -> Result<(Tag, usize), BerError> {
    let first = *data.get(pos).ok_or(BerError::Incomplete)?;
    let class = match first >> 6 {
        0 => Class::Universal,
        1 => Class::Application,
        2 => Class::Context,
        _ => Class::Private,
    };
    let constructed = first & 0x20 != 0;
    let low = u32::from(first & 0x1f);
    if low != 0x1f {
        return Ok((
            Tag {
                class,
                constructed,
                number: low,
            },
            pos + 1,
        ));
    }
    // High-tag-number form: base-128, at most 4 continuation octets.
    let mut number: u32 = 0;
    let mut p = pos + 1;
    for i in 0..5 {
        let b = *data.get(p).ok_or(BerError::Incomplete)?;
        if i == 0 && b == 0x80 {
            ctx.deviate(Deviation::HighTagForm)?;
        }
        if i == 4 {
            return Err(BerError::malformed("tag number too long"));
        }
        number = number
            .checked_mul(128)
            .and_then(|n| n.checked_add(u32::from(b & 0x7f)))
            .ok_or_else(|| BerError::malformed("tag number overflow"))?;
        p += 1;
        if b & 0x80 == 0 {
            break;
        }
    }
    if number < 31 {
        ctx.deviate(Deviation::HighTagForm)?;
    }
    Ok((
        Tag {
            class,
            constructed,
            number,
        },
        p,
    ))
}

fn parse_len(data: &[u8], pos: usize, ctx: &DecodeCtx) -> Result<(Len, usize), BerError> {
    let first = *data.get(pos).ok_or(BerError::Incomplete)?;
    if first < 0x80 {
        return Ok((Len::Definite(usize::from(first)), pos + 1));
    }
    if first == 0x80 {
        return Ok((Len::Indefinite, pos + 1));
    }
    if first == 0xff {
        return Err(BerError::malformed("reserved length octet"));
    }
    let n = usize::from(first & 0x7f);
    if n > 8 {
        return Err(BerError::malformed("length of length too large"));
    }
    let bytes = data.get(pos + 1..pos + 1 + n).ok_or(BerError::Incomplete)?;
    let mut len: u64 = 0;
    for &b in bytes {
        len = (len << 8) | u64::from(b);
    }
    if bytes.first() == Some(&0) || len < 0x80 {
        ctx.deviate(Deviation::NonMinimalLength)?;
    }
    let len = usize::try_from(len).map_err(|_| BerError::TooLarge {
        declared: usize::MAX,
        limit: ctx.limits.max_message_bytes,
    })?;
    if len > ctx.limits.max_message_bytes {
        return Err(BerError::TooLarge {
            declared: len,
            limit: ctx.limits.max_message_bytes,
        });
    }
    Ok((Len::Definite(len), pos + 1 + n))
}

/// A cursor over a sequence of BER elements.
#[derive(Clone)]
pub struct Reader<'a, 'c> {
    data: &'a [u8],
    pos: usize,
    depth: u16,
    ctx: &'c DecodeCtx,
}

impl<'a, 'c> Reader<'a, 'c> {
    /// A top-level reader over `data`.
    pub fn new(data: &'a [u8], ctx: &'c DecodeCtx) -> Self {
        Self {
            data,
            pos: 0,
            depth: 0,
            ctx,
        }
    }

    /// The decoding context.
    pub fn ctx(&self) -> &'c DecodeCtx {
        self.ctx
    }

    /// Whether every element has been read.
    pub fn is_empty(&self) -> bool {
        self.pos >= self.data.len()
    }

    /// Bytes consumed so far.
    pub fn position(&self) -> usize {
        self.pos
    }

    /// Continues reading at `pos` bytes from the start.
    pub(crate) fn seek(&mut self, pos: usize) {
        self.pos = pos.min(self.data.len());
    }

    /// Peeks at the tag of the next element.
    pub fn peek_tag(&self) -> Option<Tag> {
        parse_tag(self.data, self.pos, self.ctx)
            .ok()
            .map(|(t, _)| t)
    }

    /// Reads the next element.
    pub fn read(&mut self) -> Result<Tlv<'a>, BerError> {
        let start = self.pos;
        let (tag, after_tag) = parse_tag(self.data, start, self.ctx)?;
        let (len, after_len) = parse_len(self.data, after_tag, self.ctx)?;
        self.ctx.count_element()?;
        match len {
            Len::Definite(n) => {
                let end = after_len
                    .checked_add(n)
                    .ok_or_else(|| BerError::malformed("length overflow"))?;
                let value = self.data.get(after_len..end).ok_or(BerError::Incomplete)?;
                let raw = self.data.get(start..end).ok_or(BerError::Incomplete)?;
                self.pos = end;
                Ok(Tlv { tag, value, raw })
            }
            Len::Indefinite => {
                if !tag.constructed {
                    return Err(BerError::malformed("indefinite length on a primitive"));
                }
                self.ctx.deviate(Deviation::IndefiniteLength)?;
                if self.depth.saturating_add(1) > self.ctx.limits.max_depth {
                    return Err(BerError::TooDeep);
                }
                let mut inner = Reader {
                    data: self.data,
                    pos: after_len,
                    depth: self.depth + 1,
                    ctx: self.ctx,
                };
                loop {
                    match (inner.data.get(inner.pos), inner.data.get(inner.pos + 1)) {
                        (Some(0), Some(0)) => break,
                        (None, _) | (Some(0), None) => return Err(BerError::Incomplete),
                        _ => {
                            inner.read()?;
                        }
                    }
                }
                let value = self
                    .data
                    .get(after_len..inner.pos)
                    .ok_or(BerError::Incomplete)?;
                let end = inner.pos + 2;
                let raw = self.data.get(start..end).ok_or(BerError::Incomplete)?;
                self.pos = end;
                Ok(Tlv { tag, value, raw })
            }
        }
    }

    /// Reads the next element and checks its tag.
    pub fn expect(&mut self, tag: Tag, what: &str) -> Result<Tlv<'a>, BerError> {
        let t = self.read()?;
        if t.tag != tag {
            return Err(BerError::Malformed {
                reason: format!("expected {what} {tag}, found {}", t.tag),
            });
        }
        Ok(t)
    }

    /// Reads the next element if its tag is in `tag`'s slot (class and number).
    pub fn read_if(&mut self, tag: Tag) -> Result<Option<Tlv<'a>>, BerError> {
        match self.peek_tag() {
            Some(t) if t.same_slot(&tag) => self.read().map(Some),
            _ => Ok(None),
        }
    }

    /// A reader over the contents of constructed element `tlv`.
    pub fn child(&self, tlv: &Tlv<'a>) -> Result<Reader<'a, 'c>, BerError> {
        if !tlv.tag.constructed {
            return Err(BerError::malformed("expected a constructed element"));
        }
        let depth = self.depth.saturating_add(1);
        if depth > self.ctx.limits.max_depth {
            return Err(BerError::TooDeep);
        }
        Ok(Reader {
            data: tlv.value,
            pos: 0,
            depth,
            ctx: self.ctx,
        })
    }

    /// Declares the end of a constructed element: remaining elements are a deviation.
    pub fn finish(&mut self) -> Result<(), BerError> {
        self.surplus().map(drop)
    }

    /// Like [`Reader::finish`], returning the remaining elements exactly as received.
    pub fn surplus(&mut self) -> Result<Vec<&'a [u8]>, BerError> {
        let mut rest = Vec::new();
        if !self.is_empty() {
            self.ctx.deviate(Deviation::TrailingData)?;
            // Walked one by one, so they are bounded and well-formed.
            while !self.is_empty() {
                rest.push(self.read()?.raw);
            }
        }
        Ok(rest)
    }

    /// Contents of an OCTET STRING-like element (any tag), reassembling a constructed string
    /// when tolerated.
    pub fn octets(&self, tlv: &Tlv<'a>) -> Result<Vec<u8>, BerError> {
        if !tlv.tag.constructed {
            return Ok(tlv.value.to_vec());
        }
        self.ctx.deviate(Deviation::ConstructedString)?;
        let mut out = Vec::new();
        let mut r = self.child(tlv)?;
        while !r.is_empty() {
            let seg = r.read()?;
            let part = r.octets(&seg)?;
            out.extend_from_slice(&part);
        }
        Ok(out)
    }

    /// Value of an INTEGER-like element (any tag).
    pub fn integer(&self, tlv: &Tlv<'a>) -> Result<i64, BerError> {
        integer_value(tlv.value, self.ctx)
    }

    /// Value of a BOOLEAN-like element (any tag).
    pub fn boolean(&self, tlv: &Tlv<'a>) -> Result<bool, BerError> {
        match tlv.value {
            [0x00] => Ok(false),
            [0xff] => Ok(true),
            [_] => {
                self.ctx.deviate(Deviation::NonCanonicalBoolean)?;
                Ok(true)
            }
            _ => Err(BerError::malformed("boolean length")),
        }
    }
}

/// Two's-complement INTEGER contents to `i64`.
pub fn integer_value(v: &[u8], ctx: &DecodeCtx) -> Result<i64, BerError> {
    match v {
        [] => return Err(BerError::malformed("empty integer")),
        [a, b, ..] if (*a == 0 && b & 0x80 == 0) || (*a == 0xff && b & 0x80 != 0) => {
            ctx.deviate(Deviation::NonMinimalInteger)?;
        }
        _ => {}
    }
    // Strip redundant sign octets so tolerated long encodings still fit.
    let mut s = v;
    while let [a, b, ..] = s {
        if (*a == 0 && b & 0x80 == 0) || (*a == 0xff && b & 0x80 != 0) {
            s = s.get(1..).unwrap_or_default();
        } else {
            break;
        }
    }
    if s.len() > 8 {
        return Err(BerError::malformed("integer too large"));
    }
    let negative = s.first().is_some_and(|b| b & 0x80 != 0);
    let mut acc: i64 = if negative { -1 } else { 0 };
    for &b in s {
        acc = (acc << 8) | i64::from(b);
    }
    Ok(acc)
}

/// Length of the first complete element in `buf`, `None` if more bytes are needed.
///
/// Used to frame LDAP messages on a stream. Fails as soon as the declared size exceeds
/// `ctx.limits.max_message_bytes`, so an attacker cannot make the caller buffer more.
pub fn frame_len(buf: &[u8], ctx: &DecodeCtx) -> Result<Option<usize>, BerError> {
    let max = ctx.limits.max_message_bytes;
    if ctx.tolerance.sequence_only && buf.first().is_some_and(|&b| b != 0x30) {
        return Err(BerError::malformed("message is not a sequence"));
    }
    if let Ok((_, p)) = parse_tag(buf, 0, ctx)
        && let Some(&first) = buf.get(p)
        && first > 0x80
        && first != 0xff
        && first & 0x7f > ctx.limits.max_message_length_octets
    {
        return Err(BerError::malformed(
            "message length of length above the limit",
        ));
    }
    let header = parse_tag(buf, 0, ctx).and_then(|(_, p)| parse_len(buf, p, ctx).map(|l| (l, p)));
    match header {
        Err(BerError::Incomplete) => {
            if buf.len() > 16 {
                Err(BerError::malformed("unterminated header"))
            } else {
                Ok(None)
            }
        }
        Err(e) => Err(e),
        Ok(((Len::Definite(n), after), _)) => {
            let total = after.saturating_add(n);
            if total > max {
                return Err(BerError::TooLarge {
                    declared: total,
                    limit: max,
                });
            }
            Ok((buf.len() >= total).then_some(total))
        }
        Ok(((Len::Indefinite, _), _)) => {
            let mut r = Reader::new(buf, ctx);
            match r.read() {
                Ok(_) => {
                    let total = r.position();
                    if total > max {
                        Err(BerError::TooLarge {
                            declared: total,
                            limit: max,
                        })
                    } else {
                        Ok(Some(total))
                    }
                }
                Err(BerError::Incomplete) if buf.len() <= max => Ok(None),
                Err(BerError::Incomplete) => Err(BerError::TooLarge {
                    declared: buf.len(),
                    limit: max,
                }),
                Err(e) => Err(e),
            }
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Writer
// ---------------------------------------------------------------------------------------------

/// How a length is written. Persona data (`encoding` section).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LengthForm {
    /// Short form below 128, otherwise the shortest long form.
    #[default]
    Minimal,
    /// Always long form with one length octet (when the length fits).
    Long1,
    /// Always long form with two length octets (when the length fits).
    Long2,
    /// Always long form with four length octets (when the length fits).
    Long4,
}

/// Appends a length in `form`.
pub fn push_len(out: &mut Vec<u8>, len: usize, form: LengthForm) {
    let fixed = match form {
        LengthForm::Minimal => 0usize,
        LengthForm::Long1 => 1,
        LengthForm::Long2 => 2,
        LengthForm::Long4 => 4,
    };
    let needed = {
        let mut n = 0usize;
        let mut v = len;
        while v > 0 {
            n += 1;
            v >>= 8;
        }
        n.max(1)
    };
    if fixed == 0 || needed > fixed {
        if len < 0x80 {
            out.push(len as u8);
            return;
        }
        out.push(0x80 | needed as u8);
        for i in (0..needed).rev() {
            out.push((len >> (8 * i)) as u8);
        }
        return;
    }
    out.push(0x80 | fixed as u8);
    for i in (0..fixed).rev() {
        out.push((len >> (8 * i)) as u8);
    }
}

/// Appends identifier octets.
pub fn push_tag(out: &mut Vec<u8>, tag: Tag) {
    let class: u8 = match tag.class {
        Class::Universal => 0x00,
        Class::Application => 0x40,
        Class::Context => 0x80,
        Class::Private => 0xc0,
    };
    let c = if tag.constructed { 0x20 } else { 0 };
    if tag.number < 31 {
        out.push(class | c | tag.number as u8);
        return;
    }
    out.push(class | c | 0x1f);
    let mut groups = Vec::with_capacity(5);
    let mut n = tag.number;
    loop {
        groups.push((n & 0x7f) as u8);
        n >>= 7;
        if n == 0 {
            break;
        }
    }
    for (i, g) in groups.iter().enumerate().rev() {
        out.push(if i == 0 { *g } else { g | 0x80 });
    }
}

/// Appends a complete element.
pub fn push_tlv(out: &mut Vec<u8>, tag: Tag, content: &[u8], form: LengthForm) {
    push_tag(out, tag);
    push_len(out, content.len(), form);
    out.extend_from_slice(content);
}

/// A complete element.
pub fn tlv(tag: Tag, content: &[u8], form: LengthForm) -> Vec<u8> {
    let mut out = Vec::with_capacity(content.len() + 6);
    push_tlv(&mut out, tag, content, form);
    out
}

/// Whether `raw` is exactly one complete element whose tag is `tag` and whose contents are
/// `content`, in any identifier and length form (high-tag-number form, non-minimal or
/// indefinite length).
///
/// Elements the codec keeps as received ([`crate::Filter::Unknown`],
/// [`crate::msg::BindAuth::Other`]) carry both their decoded fields and their raw bytes; the
/// encoder re-emits the raw bytes only while this holds, so a value edited in code is never
/// shadowed by stale bytes.
pub fn element_is(raw: &[u8], tag: Tag, content: &[u8]) -> bool {
    // Lenient and unbounded in size: `raw` already passed the decoder's checks, and only the
    // header is parsed here (no recursion into the contents).
    let ctx = DecodeCtx::new(
        DecodeLimits {
            max_message_bytes: usize::MAX,
            ..DecodeLimits::default()
        },
        Tolerance::lenient(),
    );
    let Ok((t, after_tag)) = parse_tag(raw, 0, &ctx) else {
        return false;
    };
    let Ok((len, after_len)) = parse_len(raw, after_tag, &ctx) else {
        return false;
    };
    if t != tag {
        return false;
    }
    match len {
        Len::Definite(n) => {
            after_len.checked_add(n) == Some(raw.len()) && raw.get(after_len..) == Some(content)
        }
        Len::Indefinite => {
            let Some(end) = raw.len().checked_sub(2) else {
                return false;
            };
            tag.constructed
                && end >= after_len
                && raw.get(end..) == Some(&[0u8, 0][..])
                && raw.get(after_len..end) == Some(content)
        }
    }
}

/// Contents of one definite-length element at the start of `el` (tag and length skipped),
/// `None` when the header does not parse or the contents are truncated.
pub fn content_of(el: &[u8]) -> Option<&[u8]> {
    let first = *el.first()?;
    let mut i = 1usize;
    if first & 0x1f == 0x1f {
        loop {
            let b = *el.get(i)?;
            i += 1;
            if b & 0x80 == 0 {
                break;
            }
            if i > 6 {
                return None;
            }
        }
    }
    let l = *el.get(i)?;
    i += 1;
    let len = if l & 0x80 == 0 {
        usize::from(l)
    } else {
        let n = usize::from(l & 0x7f);
        if n == 0 || n > 4 {
            return None;
        }
        let mut v = 0usize;
        for _ in 0..n {
            v = (v << 8) | usize::from(*el.get(i)?);
            i += 1;
        }
        v
    };
    el.get(i..i.checked_add(len)?)
}

/// Minimal two's-complement contents of an INTEGER.
pub fn int_content(v: i64) -> Vec<u8> {
    let bytes = v.to_be_bytes();
    let mut start = 0;
    while start < 7 {
        let (a, b) = (bytes[start], bytes[start + 1]);
        if (a == 0 && b & 0x80 == 0) || (a == 0xff && b & 0x80 != 0) {
            start += 1;
        } else {
            break;
        }
    }
    bytes[start..].to_vec()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ctx(t: Tolerance) -> DecodeCtx {
        DecodeCtx::new(DecodeLimits::default(), t)
    }

    #[test]
    fn integers_round_trip() {
        let c = ctx(Tolerance::default());
        for v in [
            0i64,
            1,
            127,
            128,
            255,
            256,
            -1,
            -128,
            -129,
            i64::MAX,
            i64::MIN,
            2_147_483_647,
        ] {
            assert_eq!(integer_value(&int_content(v), &c), Ok(v), "{v}");
        }
        assert_eq!(int_content(128), vec![0x00, 0x80]);
        assert_eq!(int_content(-129), vec![0xff, 0x7f]);
    }

    #[test]
    fn non_minimal_integer_is_a_deviation() {
        let strict = ctx(Tolerance::default());
        assert!(matches!(
            integer_value(&[0x00, 0x05], &strict),
            Err(BerError::Rejected { .. })
        ));
        let lax = ctx(Tolerance::lenient());
        assert_eq!(integer_value(&[0x00, 0x00, 0x05], &lax), Ok(5));
        assert_eq!(lax.deviations(), vec![Deviation::NonMinimalInteger]);
    }

    #[test]
    fn length_forms() {
        let mut v = Vec::new();
        push_len(&mut v, 5, LengthForm::Minimal);
        push_len(&mut v, 5, LengthForm::Long4);
        push_len(&mut v, 300, LengthForm::Minimal);
        push_len(&mut v, 300, LengthForm::Long1);
        assert_eq!(
            v,
            vec![0x05, 0x84, 0, 0, 0, 5, 0x82, 0x01, 0x2c, 0x82, 0x01, 0x2c]
        );
    }

    #[test]
    fn high_tags_round_trip() {
        for n in [31u32, 127, 128, 16_383, 2_000_000] {
            let mut out = Vec::new();
            push_tlv(&mut out, Tag::ctx(n, false), b"x", LengthForm::Minimal);
            let c = ctx(Tolerance::default());
            let mut r = Reader::new(&out, &c);
            let t = r.read().unwrap();
            assert_eq!(t.tag, Tag::ctx(n, false));
            assert_eq!(t.value, b"x");
        }
    }

    #[test]
    fn element_is_accepts_every_form_and_only_matching_fields() {
        let t = Tag::ctx(9, true);
        let short = [0xa9, 0x02, 0x04, 0x00];
        let long = [0xa9, 0x82, 0x00, 0x02, 0x04, 0x00];
        let high = [0xbf, 0x09, 0x02, 0x04, 0x00];
        let indef = [0xa9, 0x80, 0x04, 0x00, 0x00, 0x00];
        for raw in [&short[..], &long, &high, &indef] {
            assert!(element_is(raw, t, &[0x04, 0x00]), "{raw:02x?}");
            assert!(!element_is(raw, Tag::app(9, true), &[0x04, 0x00]));
            assert!(!element_is(raw, Tag::ctx(9, false), &[0x04, 0x00]));
            assert!(!element_is(raw, t, &[0x04, 0x01]));
        }
        // Truncated, extended, empty, indefinite on a primitive.
        assert!(!element_is(&short[..3], t, &[0x04]));
        assert!(!element_is(
            &[0xa9, 0x02, 0x04, 0x00, 0x00],
            t,
            &[0x04, 0x00]
        ));
        assert!(!element_is(&[], t, &[]));
        assert!(!element_is(
            &[0x89, 0x80, 0x00, 0x00],
            Tag::ctx(9, false),
            &[]
        ));
    }

    #[test]
    fn framing() {
        let c = ctx(Tolerance::default());
        assert_eq!(frame_len(&[0x30], &c), Ok(None));
        assert_eq!(frame_len(&[0x30, 0x03, 1, 2], &c), Ok(None));
        assert_eq!(frame_len(&[0x30, 0x03, 1, 2, 3, 9], &c), Ok(Some(5)));
        assert!(matches!(
            frame_len(&[0x30, 0x84, 0x7f, 0xff, 0xff, 0xff], &c),
            Err(BerError::TooLarge { .. })
        ));
        let lax = ctx(Tolerance::lenient());
        let indef = [0x30, 0x80, 0x02, 0x01, 0x05, 0x00, 0x00, 0xaa];
        assert_eq!(frame_len(&indef, &lax), Ok(Some(7)));
        assert_eq!(frame_len(&indef[..5], &lax), Ok(None));
        assert!(matches!(
            frame_len(&indef, &c),
            Err(BerError::Rejected {
                deviation: Deviation::IndefiniteLength
            })
        ));
    }
}
