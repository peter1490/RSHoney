//! Bounded, lossless ASN.1 reader and canonical DER writer.
//!
//! The reader accepts the BER forms real Kerberos implementations are known to tolerate
//! (long-form lengths that are not minimal, indefinite lengths, non-minimal integers, other
//! string tags…), but only when the persona says so: each such form is a [`Deviation`] that is
//! always reported as an anomaly and is either accepted or rejected according to the
//! persona's [`Tolerances`]. Every element keeps its raw bytes, and fields the typed decoders
//! do not know are preserved as [`RawField`]s.
//!
//! Every size, count and nesting depth is bounded by [`DecodeLimits`]; nothing here panics on
//! any input.

use serde::{Deserialize, Serialize};

/// Absolute ceilings no persona can raise.
pub mod caps {
    /// Deepest nesting the reader will ever follow.
    pub const MAX_DEPTH: u32 = 48;
    /// Most elements in one SEQUENCE or SEQUENCE OF.
    pub const MAX_ELEMENTS: usize = 65_536;
    /// Longest long-form length, in octets.
    pub const MAX_LENGTH_OCTETS: u8 = 4;
    /// Most anomalies recorded for one message.
    pub const MAX_ANOMALIES: usize = 256;
}

/// Class of an ASN.1 tag.
pub const CLASS_UNIVERSAL: u8 = 0;
/// Application class (Kerberos message types).
pub const CLASS_APPLICATION: u8 = 1;
/// Context-specific class (EXPLICIT field tags).
pub const CLASS_CONTEXT: u8 = 2;

/// An ASN.1 tag.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Tag {
    /// 0 universal, 1 application, 2 context-specific, 3 private.
    pub class: u8,
    /// Constructed (as opposed to primitive) encoding.
    pub constructed: bool,
    /// Tag number.
    pub number: u32,
}

impl Tag {
    /// A universal tag.
    pub const fn universal(number: u32, constructed: bool) -> Self {
        Self {
            class: CLASS_UNIVERSAL,
            constructed,
            number,
        }
    }

    /// A constructed context-specific tag `[number]`.
    pub const fn context(number: u32) -> Self {
        Self {
            class: CLASS_CONTEXT,
            constructed: true,
            number,
        }
    }

    /// A constructed application tag `[APPLICATION number]`.
    pub const fn application(number: u32) -> Self {
        Self {
            class: CLASS_APPLICATION,
            constructed: true,
            number,
        }
    }

    /// The tag of a single-octet identifier.
    pub const fn from_octet(b: u8) -> Self {
        Self {
            class: b >> 6,
            constructed: b & 0x20 != 0,
            number: (b & 0x1f) as u32,
        }
    }

    /// Appends the identifier octets.
    pub fn encode(&self, out: &mut Vec<u8>) {
        let lead = ((self.class & 3) << 6) | if self.constructed { 0x20 } else { 0 };
        if self.number < 31 {
            out.push(lead | (self.number as u8));
            return;
        }
        out.push(lead | 0x1f);
        let mut groups = [0u8; 5];
        let mut n = self.number;
        let mut count = 0usize;
        loop {
            if let Some(slot) = groups.get_mut(count) {
                *slot = (n & 0x7f) as u8;
            }
            count += 1;
            n >>= 7;
            if n == 0 || count >= groups.len() {
                break;
            }
        }
        for i in (0..count).rev() {
            let g = groups.get(i).copied().unwrap_or(0);
            out.push(if i == 0 { g } else { g | 0x80 });
        }
    }
}

/// INTEGER.
pub const INTEGER: Tag = Tag::universal(2, false);
/// BOOLEAN.
pub const BOOLEAN: Tag = Tag::universal(1, false);
/// BIT STRING.
pub const BIT_STRING: Tag = Tag::universal(3, false);
/// OCTET STRING.
pub const OCTET_STRING: Tag = Tag::universal(4, false);
/// SEQUENCE / SEQUENCE OF.
pub const SEQUENCE: Tag = Tag::universal(16, true);
/// GeneralizedTime.
pub const GENERALIZED_TIME: Tag = Tag::universal(24, false);
/// GeneralString, the encoding RFC 4120 prescribes for KerberosString.
pub const GENERAL_STRING: Tag = Tag::universal(27, false);

/// A form that strict DER or RFC 4120 does not allow but some implementations send.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Deviation {
    /// Long-form length where a shorter form would do.
    NonMinimalLength,
    /// BER indefinite length.
    IndefiniteLength,
    /// INTEGER with redundant leading octets.
    NonMinimalInteger,
    /// KerberosString with a tag other than GeneralString.
    StringTag,
    /// KerberosTime that is not `YYYYMMDDHHMMSSZ`.
    TimeFormat,
    /// KerberosFlags shorter than 32 bits.
    ShortBitString,
    /// A field tag the decoder does not know (preserved raw).
    UnknownField,
    /// Fields of a SEQUENCE out of tag order.
    FieldOrder,
    /// Bytes after a complete element.
    TrailingBytes,
    /// A UInt32 sent as a negative 32-bit value.
    NegativeUnsigned,
    /// Protocol version number other than 5.
    BadPvno,
    /// `msg-type` disagrees with the application tag.
    MsgTypeMismatch,
    /// A SEQUENCE OF that RFC 4120 says must not be empty, empty.
    EmptySequence,
    /// BOOLEAN true encoded with an octet other than 0xFF.
    BooleanEncoding,
    /// In a SEQUENCE read as extensible, an element that no remaining field matches (unknown,
    /// repeated or out of order): it and everything after it are ignored.
    SequenceExtension,
    /// A KerberosTime whose month, day, hour, minute or second is out of range, read by
    /// carrying the excess over (month 13 is January of the next year).
    TimeRange,
    /// Microseconds outside 0..=999999 (read as a signed 32-bit value).
    MicrosecondsRange,
    /// A nonce above 2³¹−1: the nonce is a signed 32-bit integer in some implementations.
    NonceRange,
}

/// Whether a deviation is accepted. Either way it is reported as an anomaly.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Tolerance {
    /// Decode as if the form were valid.
    Accept,
    /// Treat the message as malformed.
    #[default]
    Reject,
}

/// What the persona tolerates. Every field is required in a persona.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Tolerances {
    /// [`Deviation::NonMinimalLength`].
    pub non_minimal_length: Tolerance,
    /// [`Deviation::IndefiniteLength`].
    pub indefinite_length: Tolerance,
    /// [`Deviation::NonMinimalInteger`].
    pub non_minimal_integer: Tolerance,
    /// [`Deviation::StringTag`].
    pub string_tag: Tolerance,
    /// [`Deviation::TimeFormat`].
    pub time_format: Tolerance,
    /// [`Deviation::ShortBitString`].
    pub short_bit_string: Tolerance,
    /// [`Deviation::UnknownField`].
    pub unknown_field: Tolerance,
    /// [`Deviation::FieldOrder`].
    pub field_order: Tolerance,
    /// [`Deviation::TrailingBytes`].
    pub trailing_bytes: Tolerance,
    /// [`Deviation::NegativeUnsigned`].
    pub negative_unsigned: Tolerance,
    /// [`Deviation::BadPvno`].
    pub bad_pvno: Tolerance,
    /// [`Deviation::MsgTypeMismatch`].
    pub msg_type_mismatch: Tolerance,
    /// [`Deviation::EmptySequence`].
    pub empty_sequence: Tolerance,
    /// [`Deviation::BooleanEncoding`].
    pub boolean_encoding: Tolerance,
    /// [`Deviation::SequenceExtension`]. Accept: SEQUENCEs are read as extensible, which takes
    /// the place of `unknown_field` and `field_order` and of the duplicate-field refusal.
    /// Absent: reject.
    #[serde(default)]
    pub sequence_extension: Tolerance,
    /// [`Deviation::TimeRange`]. Absent: reject.
    #[serde(default)]
    pub time_range: Tolerance,
    /// [`Deviation::MicrosecondsRange`]. Absent: reject.
    #[serde(default)]
    pub microseconds_range: Tolerance,
    /// [`Deviation::NonceRange`]. Absent: accept.
    #[serde(default = "accept")]
    pub nonce_range: Tolerance,
}

fn accept() -> Tolerance {
    Tolerance::Accept
}

impl Tolerances {
    /// Rejects every deviation (strict DER). Useful for decoding our own output in tests.
    pub fn strict() -> Self {
        Self::all(Tolerance::Reject)
    }

    /// Accepts every deviation. SEQUENCEs are not read as extensible: unknown and
    /// out-of-order fields stay readable.
    pub fn lenient() -> Self {
        Self {
            sequence_extension: Tolerance::Reject,
            ..Self::all(Tolerance::Accept)
        }
    }

    fn all(t: Tolerance) -> Self {
        Self {
            non_minimal_length: t,
            indefinite_length: t,
            non_minimal_integer: t,
            string_tag: t,
            time_format: t,
            short_bit_string: t,
            unknown_field: t,
            field_order: t,
            trailing_bytes: t,
            negative_unsigned: t,
            bad_pvno: t,
            msg_type_mismatch: t,
            empty_sequence: t,
            boolean_encoding: t,
            sequence_extension: t,
            time_range: t,
            microseconds_range: t,
            nonce_range: t,
        }
    }

    /// The tolerance for one deviation.
    pub fn get(&self, d: Deviation) -> Tolerance {
        match d {
            Deviation::NonMinimalLength => self.non_minimal_length,
            Deviation::IndefiniteLength => self.indefinite_length,
            Deviation::NonMinimalInteger => self.non_minimal_integer,
            Deviation::StringTag => self.string_tag,
            Deviation::TimeFormat => self.time_format,
            Deviation::ShortBitString => self.short_bit_string,
            Deviation::UnknownField => self.unknown_field,
            Deviation::FieldOrder => self.field_order,
            Deviation::TrailingBytes => self.trailing_bytes,
            Deviation::NegativeUnsigned => self.negative_unsigned,
            Deviation::BadPvno => self.bad_pvno,
            Deviation::MsgTypeMismatch => self.msg_type_mismatch,
            Deviation::EmptySequence => self.empty_sequence,
            Deviation::BooleanEncoding => self.boolean_encoding,
            Deviation::SequenceExtension => self.sequence_extension,
            Deviation::TimeRange => self.time_range,
            Deviation::MicrosecondsRange => self.microseconds_range,
            Deviation::NonceRange => self.nonce_range,
        }
    }
}

/// Size and shape limits for decoding one message.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DecodeLimits {
    /// Deepest nesting of TLVs (capped at [`caps::MAX_DEPTH`]).
    pub max_depth: u32,
    /// Most elements in one SEQUENCE or SEQUENCE OF (capped at [`caps::MAX_ELEMENTS`]).
    pub max_elements: usize,
    /// Longest KerberosString, in octets.
    pub max_string_octets: usize,
    /// Longest OCTET STRING, in octets.
    pub max_octet_string: usize,
    /// Longest long-form length, in octets (capped at [`caps::MAX_LENGTH_OCTETS`]).
    pub max_length_octets: u8,
}

impl DecodeLimits {
    /// Generous limits, for tests and for decoding our own output.
    pub fn generous() -> Self {
        Self {
            max_depth: 32,
            max_elements: 256,
            max_string_octets: 4096,
            max_octet_string: 1 << 20,
            max_length_octets: 4,
        }
    }
}

/// Why decoding failed.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error, Serialize)]
#[serde(tag = "kind", content = "detail", rename_all = "snake_case")]
pub enum DecodeError {
    /// The input ended inside an element.
    #[error("truncated input")]
    Truncated,
    /// A length, string or count exceeds a limit.
    #[error("limit exceeded: {0}")]
    Limit(&'static str),
    /// Nesting exceeds the depth limit.
    #[error("nesting too deep")]
    TooDeep,
    /// The structure is not what the grammar requires.
    #[error("malformed: {0}")]
    Malformed(&'static str),
    /// A deviation the persona rejects.
    #[error("rejected deviation {0:?} in {1}")]
    Rejected(Deviation, &'static str),
    /// A required field is absent.
    #[error("missing field [{1}] in {0}")]
    Missing(&'static str, u32),
}

/// One deviation seen while decoding.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct DecodeAnomaly {
    /// What was seen.
    pub deviation: Deviation,
    /// Where (ASN.1 type and field).
    pub at: &'static str,
}

/// One TLV element, borrowed from the input.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Tlv<'a> {
    /// The tag.
    pub tag: Tag,
    /// The contents octets (without end-of-contents for indefinite lengths).
    pub value: &'a [u8],
    /// The whole element as received, header included.
    pub raw: &'a [u8],
}

/// A field preserved verbatim because the decoder does not know it.
#[derive(Clone, PartialEq, Eq, Serialize)]
pub struct RawField {
    /// Its tag.
    pub tag: Tag,
    /// The whole element as received, hex in serialised form.
    #[serde(with = "crate::serde_hex")]
    pub raw: Vec<u8>,
}

impl std::fmt::Debug for RawField {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "RawField({:?}, {})", self.tag, hex::encode(&self.raw))
    }
}

/// Decoding context: limits, tolerances and the anomalies seen so far.
#[derive(Debug)]
pub struct Decoder<'p> {
    limits: &'p DecodeLimits,
    tolerances: &'p Tolerances,
    anomalies: Vec<DecodeAnomaly>,
    dropped: usize,
}

impl<'p> Decoder<'p> {
    /// A decoder applying `limits` and `tolerances`.
    pub fn new(limits: &'p DecodeLimits, tolerances: &'p Tolerances) -> Self {
        Self {
            limits,
            tolerances,
            anomalies: Vec::new(),
            dropped: 0,
        }
    }

    /// Deviations seen so far (at most [`caps::MAX_ANOMALIES`]).
    pub fn anomalies(&self) -> &[DecodeAnomaly] {
        &self.anomalies
    }

    /// Takes the recorded anomalies, and how many were dropped beyond the cap.
    pub fn take_anomalies(&mut self) -> (Vec<DecodeAnomaly>, usize) {
        (
            std::mem::take(&mut self.anomalies),
            std::mem::take(&mut self.dropped),
        )
    }

    /// The limits in force.
    pub fn limits(&self) -> &DecodeLimits {
        self.limits
    }

    fn max_depth(&self) -> u32 {
        self.limits.max_depth.min(caps::MAX_DEPTH)
    }

    fn max_elements(&self) -> usize {
        self.limits.max_elements.min(caps::MAX_ELEMENTS)
    }

    /// Records a deviation; fails if the persona rejects it.
    pub fn deviation(&mut self, d: Deviation, at: &'static str) -> Result<(), DecodeError> {
        if self.anomalies.len() < caps::MAX_ANOMALIES {
            self.anomalies.push(DecodeAnomaly { deviation: d, at });
        } else {
            self.dropped = self.dropped.saturating_add(1);
        }
        match self.tolerances.get(d) {
            Tolerance::Accept => Ok(()),
            Tolerance::Reject => Err(DecodeError::Rejected(d, at)),
        }
    }

    /// Reads one TLV from the front of `input`; returns it and the rest.
    pub fn read_tlv<'a>(
        &mut self,
        input: &'a [u8],
        depth: u32,
        at: &'static str,
    ) -> Result<(Tlv<'a>, &'a [u8]), DecodeError> {
        if depth > self.max_depth() {
            return Err(DecodeError::TooDeep);
        }
        let (&first, mut rest) = input.split_first().ok_or(DecodeError::Truncated)?;
        let mut tag = Tag::from_octet(first);
        if first & 0x1f == 0x1f {
            let mut number: u32 = 0;
            let mut count = 0u8;
            loop {
                let (&b, r) = rest.split_first().ok_or(DecodeError::Truncated)?;
                rest = r;
                count = count.saturating_add(1);
                if count > 4 {
                    return Err(DecodeError::Malformed("tag number too long"));
                }
                number = (number << 7) | u32::from(b & 0x7f);
                if b & 0x80 == 0 {
                    break;
                }
            }
            if number < 31 {
                return Err(DecodeError::Malformed("high-tag-number form for a low tag"));
            }
            tag.number = number;
        }
        let (&lb, r) = rest.split_first().ok_or(DecodeError::Truncated)?;
        rest = r;
        let (value, after) = if lb < 0x80 {
            split(rest, usize::from(lb))?
        } else if lb == 0x80 {
            if !tag.constructed {
                return Err(DecodeError::Malformed("indefinite length on a primitive"));
            }
            self.deviation(Deviation::IndefiniteLength, at)?;
            let mut cur = rest;
            loop {
                if let [0, 0, tail @ ..] = cur {
                    let used = rest.len().saturating_sub(cur.len());
                    let value = rest.get(..used).ok_or(DecodeError::Truncated)?;
                    break (value, tail);
                }
                if cur.is_empty() {
                    return Err(DecodeError::Truncated);
                }
                let (_child, next) = self.read_tlv(cur, depth.saturating_add(1), at)?;
                cur = next;
            }
        } else {
            let n = lb & 0x7f;
            if n == 0x7f {
                return Err(DecodeError::Malformed("reserved length octet"));
            }
            if n > self.limits.max_length_octets.min(caps::MAX_LENGTH_OCTETS) {
                return Err(DecodeError::Limit("length octets"));
            }
            let (len_octets, r) = split(rest, usize::from(n))?;
            let mut len: u64 = 0;
            for &b in len_octets {
                len = (len << 8) | u64::from(b);
            }
            if len_octets.first() == Some(&0) || len < 0x80 {
                self.deviation(Deviation::NonMinimalLength, at)?;
            }
            let len = usize::try_from(len).map_err(|_| DecodeError::Limit("length"))?;
            split(r, len)?
        };
        let used = input.len().saturating_sub(after.len());
        let raw = input.get(..used).ok_or(DecodeError::Truncated)?;
        Ok((Tlv { tag, value, raw }, after))
    }

    /// Reads exactly one TLV filling `input`; trailing bytes are a deviation.
    pub fn single<'a>(
        &mut self,
        input: &'a [u8],
        depth: u32,
        at: &'static str,
    ) -> Result<Tlv<'a>, DecodeError> {
        let (tlv, rest) = self.read_tlv(input, depth, at)?;
        if !rest.is_empty() {
            self.deviation(Deviation::TrailingBytes, at)?;
        }
        Ok(tlv)
    }

    /// The single element inside an EXPLICIT wrapper.
    pub fn inner<'a>(
        &mut self,
        wrapper: &Tlv<'a>,
        depth: u32,
        at: &'static str,
    ) -> Result<Tlv<'a>, DecodeError> {
        if !wrapper.tag.constructed {
            return Err(DecodeError::Malformed("primitive explicit tag"));
        }
        self.single(wrapper.value, depth.saturating_add(1), at)
    }

    /// Every child of a constructed element, bounded by the element limit.
    pub fn children<'a>(
        &mut self,
        tlv: &Tlv<'a>,
        depth: u32,
        at: &'static str,
    ) -> Result<Vec<Tlv<'a>>, DecodeError> {
        if !tlv.tag.constructed {
            return Err(DecodeError::Malformed("expected a constructed element"));
        }
        let mut out = Vec::new();
        let mut cur = tlv.value;
        while !cur.is_empty() {
            if out.len() >= self.max_elements() {
                return Err(DecodeError::Limit("elements"));
            }
            let (child, next) = self.read_tlv(cur, depth.saturating_add(1), at)?;
            out.push(child);
            cur = next;
        }
        Ok(out)
    }

    /// Children of a SEQUENCE OF (checks the SEQUENCE tag).
    pub fn sequence_of<'a>(
        &mut self,
        tlv: &Tlv<'a>,
        depth: u32,
        at: &'static str,
    ) -> Result<Vec<Tlv<'a>>, DecodeError> {
        expect_tag(tlv, SEQUENCE)?;
        self.children(tlv, depth, at)
    }

    /// Splits a SEQUENCE of EXPLICIT context fields. Tags in `known` are returned for typed
    /// decoding; anything else is preserved raw and reported as [`Deviation::UnknownField`].
    pub fn fields<'a>(
        &mut self,
        tlv: &Tlv<'a>,
        depth: u32,
        at: &'static str,
        known: &[u32],
    ) -> Result<Fields<'a>, DecodeError> {
        expect_tag(tlv, SEQUENCE)?;
        let children = self.children(tlv, depth, at)?;
        let mut fields = Fields {
            at,
            items: Vec::with_capacity(children.len()),
            extra: Vec::new(),
        };
        let mut last: Option<u32> = None;
        let extensible = self.tolerances.sequence_extension == Tolerance::Accept;
        let mut ignored = false;
        for child in children {
            let is_known = child.tag.class == CLASS_CONTEXT && known.contains(&child.tag.number);
            if extensible {
                // Only a later field may follow: the first element that is none ends what is
                // read of the SEQUENCE.
                let matches =
                    is_known && child.tag.constructed && last.is_none_or(|l| child.tag.number > l);
                if ignored || !matches {
                    if !ignored {
                        self.deviation(Deviation::SequenceExtension, at)?;
                        ignored = true;
                    }
                    fields.extra.push(RawField {
                        tag: child.tag,
                        raw: child.raw.to_vec(),
                    });
                    continue;
                }
            }
            if !is_known {
                self.deviation(Deviation::UnknownField, at)?;
                fields.extra.push(RawField {
                    tag: child.tag,
                    raw: child.raw.to_vec(),
                });
                continue;
            }
            let n = child.tag.number;
            if fields.items.iter().any(|(m, _)| *m == n) {
                return Err(DecodeError::Malformed("duplicate field"));
            }
            if last.is_some_and(|l| n < l) {
                self.deviation(Deviation::FieldOrder, at)?;
            }
            last = Some(last.map_or(n, |l| l.max(n)));
            if !child.tag.constructed {
                return Err(DecodeError::Malformed("primitive explicit tag"));
            }
            let inner = self.single(child.value, depth.saturating_add(2), at)?;
            fields.items.push((n, inner));
        }
        Ok(fields)
    }

    /// INTEGER as `i64`.
    pub fn integer(&mut self, tlv: &Tlv<'_>, at: &'static str) -> Result<i64, DecodeError> {
        expect_tag(tlv, INTEGER)?;
        let mut v = tlv.value;
        if v.is_empty() {
            return Err(DecodeError::Malformed("empty integer"));
        }
        if let [a, b, ..] = v
            && ((*a == 0 && b & 0x80 == 0) || (*a == 0xff && b & 0x80 != 0))
        {
            self.deviation(Deviation::NonMinimalInteger, at)?;
            while let [a, b, ..] = v {
                if (*a == 0 && b & 0x80 == 0) || (*a == 0xff && b & 0x80 != 0) {
                    v = v.get(1..).unwrap_or_default();
                } else {
                    break;
                }
            }
        }
        if v.len() > 8 {
            return Err(DecodeError::Malformed("integer too large"));
        }
        let negative = v.first().is_some_and(|b| b & 0x80 != 0);
        let mut acc: i64 = if negative { -1 } else { 0 };
        for &b in v {
            acc = (acc << 8) | i64::from(b);
        }
        Ok(acc)
    }

    /// Int32.
    pub fn int32(&mut self, tlv: &Tlv<'_>, at: &'static str) -> Result<i32, DecodeError> {
        let v = self.integer(tlv, at)?;
        i32::try_from(v).map_err(|_| DecodeError::Malformed("Int32 out of range"))
    }

    /// UInt32. A negative 32-bit value is a [`Deviation::NegativeUnsigned`] and is read as its
    /// two's-complement reinterpretation.
    pub fn uint32(&mut self, tlv: &Tlv<'_>, at: &'static str) -> Result<u32, DecodeError> {
        let v = self.integer(tlv, at)?;
        if let Ok(u) = u32::try_from(v) {
            return Ok(u);
        }
        if let Ok(i) = i32::try_from(v) {
            self.deviation(Deviation::NegativeUnsigned, at)?;
            return Ok(u32::from_ne_bytes(i.to_ne_bytes()));
        }
        Err(DecodeError::Malformed("UInt32 out of range"))
    }

    /// Microseconds (0..=999999). Another signed 32-bit value is a
    /// [`Deviation::MicrosecondsRange`], read as its two's-complement reinterpretation.
    pub fn microseconds(&mut self, tlv: &Tlv<'_>, at: &'static str) -> Result<u32, DecodeError> {
        let v = self.integer(tlv, at)?;
        if let Ok(u) = u32::try_from(v)
            && u <= 999_999
        {
            return Ok(u);
        }
        let i =
            i32::try_from(v).map_err(|_| DecodeError::Malformed("Microseconds out of range"))?;
        self.deviation(Deviation::MicrosecondsRange, at)?;
        Ok(u32::from_ne_bytes(i.to_ne_bytes()))
    }

    /// A nonce: a UInt32, where a value above 2³¹−1 is also a [`Deviation::NonceRange`].
    pub fn nonce(&mut self, tlv: &Tlv<'_>, at: &'static str) -> Result<u32, DecodeError> {
        let v = self.integer(tlv, at)?;
        if u32::try_from(v).is_ok_and(|u| i32::try_from(u).is_err()) {
            self.deviation(Deviation::NonceRange, at)?;
        }
        self.uint32(tlv, at)
    }

    /// OCTET STRING contents.
    pub fn octets(&mut self, tlv: &Tlv<'_>, _at: &'static str) -> Result<Vec<u8>, DecodeError> {
        expect_tag(tlv, OCTET_STRING)?;
        if tlv.value.len() > self.limits.max_octet_string {
            return Err(DecodeError::Limit("octet string"));
        }
        Ok(tlv.value.to_vec())
    }

    /// BOOLEAN.
    pub fn boolean(&mut self, tlv: &Tlv<'_>, at: &'static str) -> Result<bool, DecodeError> {
        expect_tag(tlv, BOOLEAN)?;
        match tlv.value {
            [0] => Ok(false),
            [0xff] => Ok(true),
            [_] => {
                self.deviation(Deviation::BooleanEncoding, at)?;
                Ok(true)
            }
            _ => Err(DecodeError::Malformed("boolean length")),
        }
    }

    /// A string element: GeneralString, or another universal primitive string tag as a
    /// [`Deviation::StringTag`]. Returns the tag octet and the bytes.
    pub fn string(
        &mut self,
        tlv: &Tlv<'_>,
        at: &'static str,
    ) -> Result<(u8, Vec<u8>), DecodeError> {
        let t = tlv.tag;
        if t.class != CLASS_UNIVERSAL || t.constructed {
            return Err(DecodeError::Malformed("expected a string"));
        }
        let octet = match t.number {
            27 => 0x1b,
            // UTF8String, NumericString, PrintableString, IA5String, VisibleString, OCTET STRING
            12 | 18 | 19 | 22 | 26 | 4 => {
                self.deviation(Deviation::StringTag, at)?;
                t.number as u8
            }
            _ => return Err(DecodeError::Malformed("expected a string")),
        };
        if tlv.value.len() > self.limits.max_string_octets {
            return Err(DecodeError::Limit("string"));
        }
        Ok((octet, tlv.value.to_vec()))
    }

    /// BIT STRING: (unused bits, octets).
    pub fn bit_string(
        &mut self,
        tlv: &Tlv<'_>,
        _at: &'static str,
    ) -> Result<(u8, Vec<u8>), DecodeError> {
        expect_tag(tlv, BIT_STRING)?;
        let (&unused, bits) = tlv
            .value
            .split_first()
            .ok_or(DecodeError::Malformed("empty bit string"))?;
        if unused > 7 || (bits.is_empty() && unused != 0) {
            return Err(DecodeError::Malformed("bit string unused bits"));
        }
        if bits.len() > 64 {
            return Err(DecodeError::Limit("bit string"));
        }
        Ok((unused, bits.to_vec()))
    }
}

fn split(input: &[u8], len: usize) -> Result<(&[u8], &[u8]), DecodeError> {
    if len > input.len() {
        return Err(DecodeError::Truncated);
    }
    Ok(input.split_at(len))
}

/// Fails unless `tlv` has tag `tag`.
pub fn expect_tag(tlv: &Tlv<'_>, tag: Tag) -> Result<(), DecodeError> {
    if tlv.tag == tag {
        Ok(())
    } else {
        Err(DecodeError::Malformed("unexpected tag"))
    }
}

/// The EXPLICIT fields of one SEQUENCE, split by [`Decoder::fields`].
#[derive(Debug)]
pub struct Fields<'a> {
    at: &'static str,
    items: Vec<(u32, Tlv<'a>)>,
    /// Unknown fields, preserved verbatim.
    pub extra: Vec<RawField>,
}

impl<'a> Fields<'a> {
    /// The inner element of field `[n]`, if present.
    pub fn get(&self, n: u32) -> Option<Tlv<'a>> {
        self.items.iter().find(|(m, _)| *m == n).map(|(_, t)| *t)
    }

    /// The inner element of required field `[n]`.
    pub fn req(&self, n: u32) -> Result<Tlv<'a>, DecodeError> {
        self.get(n).ok_or(DecodeError::Missing(self.at, n))
    }

    /// Where these fields are (for errors).
    pub fn at(&self) -> &'static str {
        self.at
    }
}

// ---------------------------------------------------------------------------------------------
// Writer
// ---------------------------------------------------------------------------------------------

/// Appends a definite, minimal length.
pub fn encode_length(out: &mut Vec<u8>, len: usize) {
    if len < 0x80 {
        out.push(len as u8);
        return;
    }
    let bytes = (len as u64).to_be_bytes();
    let skip = bytes.iter().take_while(|b| **b == 0).count();
    let significant = bytes.get(skip..).unwrap_or_default();
    out.push(0x80 | significant.len() as u8);
    out.extend_from_slice(significant);
}

/// A complete TLV.
pub fn tlv(tag: Tag, content: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(content.len().saturating_add(6));
    tag.encode(&mut out);
    encode_length(&mut out, content.len());
    out.extend_from_slice(content);
    out
}

/// Minimal two's-complement INTEGER element.
pub fn integer(v: i64) -> Vec<u8> {
    let bytes = v.to_be_bytes();
    let mut start = 0usize;
    while start < 7 {
        let (Some(a), Some(b)) = (bytes.get(start), bytes.get(start + 1)) else {
            break;
        };
        if (*a == 0 && b & 0x80 == 0) || (*a == 0xff && b & 0x80 != 0) {
            start += 1;
        } else {
            break;
        }
    }
    tlv(INTEGER, bytes.get(start..).unwrap_or_default())
}

/// OCTET STRING element.
pub fn octet_string(v: &[u8]) -> Vec<u8> {
    tlv(OCTET_STRING, v)
}

/// BOOLEAN element (DER: 0xFF for true).
pub fn boolean(v: bool) -> Vec<u8> {
    tlv(BOOLEAN, &[if v { 0xff } else { 0 }])
}

/// String element with the given single-octet universal tag.
pub fn string(tag_octet: u8, v: &[u8]) -> Vec<u8> {
    tlv(Tag::from_octet(tag_octet), v)
}

/// BIT STRING element.
pub fn bit_string(unused: u8, bits: &[u8]) -> Vec<u8> {
    let mut content = Vec::with_capacity(bits.len().saturating_add(1));
    content.push(unused);
    content.extend_from_slice(bits);
    tlv(BIT_STRING, &content)
}

/// SEQUENCE OF from already-encoded elements.
pub fn sequence_of<I: IntoIterator<Item = Vec<u8>>>(items: I) -> Vec<u8> {
    let content: Vec<u8> = items.into_iter().flatten().collect();
    tlv(SEQUENCE, &content)
}

/// SEQUENCE of EXPLICIT fields `[n] inner`. Absent fields are skipped; `extra` raw fields
/// are merged in tag order so that a decoded message re-encodes losslessly.
pub fn explicit_sequence(fields: &[(u32, Option<Vec<u8>>)], extra: &[RawField]) -> Vec<u8> {
    let mut parts: Vec<(Tag, Vec<u8>)> = fields
        .iter()
        .filter_map(|(n, v)| {
            v.as_ref()
                .map(|v| (Tag::context(*n), tlv(Tag::context(*n), v)))
        })
        .collect();
    for e in extra {
        parts.push((e.tag, e.raw.clone()));
    }
    parts.sort_by_key(|(t, _)| (t.class != CLASS_CONTEXT, t.number));
    sequence_of(parts.into_iter().map(|(_, v)| v))
}

/// Wraps `inner` in `[APPLICATION n]`.
pub fn application(n: u32, inner: &[u8]) -> Vec<u8> {
    tlv(Tag::application(n), inner)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dec<'a>(l: &'a DecodeLimits, t: &'a Tolerances) -> Decoder<'a> {
        Decoder::new(l, t)
    }

    #[test]
    fn integer_round_trip_and_minimality() {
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
            4_294_967_295,
            i64::from(i32::MIN),
        ] {
            let e = integer(v);
            let (l, t) = (DecodeLimits::generous(), Tolerances::strict());
            let mut d = dec(&l, &t);
            let tlv = d.single(&e, 0, "t").unwrap_or_else(|e| panic!("{e}"));
            assert_eq!(d.integer(&tlv, "t"), Ok(v));
        }
        assert_eq!(integer(128), vec![2, 2, 0, 128]);
        assert_eq!(integer(-129), vec![2, 2, 0xff, 0x7f]);
    }

    #[test]
    fn non_minimal_integer_follows_tolerance() {
        let bytes = [2u8, 3, 0, 0, 5];
        let l = DecodeLimits::generous();
        let strict = Tolerances::strict();
        let mut d = dec(&l, &strict);
        let tlv = d.single(&bytes, 0, "t").unwrap_or_else(|e| panic!("{e}"));
        assert!(matches!(
            d.integer(&tlv, "t"),
            Err(DecodeError::Rejected(..))
        ));
        let lenient = Tolerances::lenient();
        let mut d = dec(&l, &lenient);
        let tlv = d.single(&bytes, 0, "t").unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(d.integer(&tlv, "t"), Ok(5));
        assert_eq!(d.anomalies().len(), 1);
    }

    #[test]
    fn lengths_and_indefinite() {
        let l = DecodeLimits::generous();
        let lenient = Tolerances::lenient();
        // long form for a short length
        let mut d = dec(&l, &lenient);
        let (t, rest) = d
            .read_tlv(&[4, 0x81, 1, 9, 7], 0, "t")
            .unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(t.value, &[9]);
        assert_eq!(rest, &[7]);
        assert_eq!(d.anomalies()[0].deviation, Deviation::NonMinimalLength);
        // indefinite sequence containing an integer
        let mut d = dec(&l, &lenient);
        let input = [0x30, 0x80, 2, 1, 5, 0, 0, 0xaa];
        let (t, rest) = d.read_tlv(&input, 0, "t").unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(t.value, &[2, 1, 5]);
        assert_eq!(t.raw.len(), 7);
        assert_eq!(rest, &[0xaa]);
        let strict = Tolerances::strict();
        let mut d = dec(&l, &strict);
        assert!(d.read_tlv(&input, 0, "t").is_err());
        // truncation and limits never panic
        for cut in 0..input.len() {
            let mut d = dec(&l, &lenient);
            let _ = d.read_tlv(&input[..cut], 0, "t");
        }
        let mut d = dec(&l, &lenient);
        assert_eq!(
            d.read_tlv(&[4, 0x85, 1, 1, 1, 1, 1], 0, "t").err(),
            Some(DecodeError::Limit("length octets"))
        );
    }

    #[test]
    fn depth_is_bounded() {
        let mut v = vec![2u8, 1, 0];
        for _ in 0..100 {
            v = tlv(SEQUENCE, &v);
        }
        let l = DecodeLimits::generous();
        let t = Tolerances::lenient();
        let mut d = dec(&l, &t);
        // Explicit walk down until the limit bites.
        let mut cur = d.single(&v, 0, "t").unwrap_or_else(|e| panic!("{e}"));
        let mut depth = 0;
        let err = loop {
            match d.children(&cur, depth, "t") {
                Ok(c) => {
                    cur = c[0];
                    depth += 1;
                }
                Err(e) => break e,
            }
        };
        assert_eq!(err, DecodeError::TooDeep);
    }

    #[test]
    fn high_tag_numbers_round_trip() {
        let t = Tag {
            class: CLASS_CONTEXT,
            constructed: true,
            number: 300,
        };
        let e = tlv(t, &[]);
        let l = DecodeLimits::generous();
        let tol = Tolerances::strict();
        let mut d = dec(&l, &tol);
        let got = d.single(&e, 0, "t").unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(got.tag, t);
    }

    #[test]
    fn long_lengths_encode_minimally() {
        let mut out = Vec::new();
        encode_length(&mut out, 300);
        assert_eq!(out, vec![0x82, 1, 44]);
    }
}
