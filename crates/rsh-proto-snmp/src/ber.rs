//! BER codec for the SNMP subset (X.690 as profiled by RFC 3417).
//!
//! Decoding works on absolute offsets into the original datagram, so every element can be
//! returned as the exact bytes it arrived as. Every deviation from strict DER-like SNMP
//! encoding is reported as an [`Anomaly`]; whether it is then tolerated or makes the
//! message unparseable is decided by [`DecodeOptions`], which come from the persona because
//! real agents differ. Indefinite lengths are always rejected (RFC 3417 §8: definite form
//! only).
//!
//! Encoding is byte-exact and controlled by data: [`LengthForm`], [`IntegerForm`],
//! [`UnsignedForm`] and [`OidForm`] say which of the legal (or common illegal) forms to emit.

use serde::{Deserialize, Serialize};

use crate::oid::Oid;

/// Universal and SNMP tag bytes (identifier octets).
pub mod tag {
    /// INTEGER.
    pub const INTEGER: u8 = 0x02;
    /// OCTET STRING.
    pub const OCTET_STRING: u8 = 0x04;
    /// NULL.
    pub const NULL: u8 = 0x05;
    /// OBJECT IDENTIFIER.
    pub const OID: u8 = 0x06;
    /// SEQUENCE (constructed).
    pub const SEQUENCE: u8 = 0x30;
    /// IpAddress (\[APPLICATION 0\]).
    pub const IP_ADDRESS: u8 = 0x40;
    /// Counter32 (\[APPLICATION 1\]).
    pub const COUNTER32: u8 = 0x41;
    /// Gauge32 / Unsigned32 (\[APPLICATION 2\]).
    pub const GAUGE32: u8 = 0x42;
    /// TimeTicks (\[APPLICATION 3\]).
    pub const TIMETICKS: u8 = 0x43;
    /// Opaque (\[APPLICATION 4\]).
    pub const OPAQUE: u8 = 0x44;
    /// NsapAddress (\[APPLICATION 5\], obsolete).
    pub const NSAP_ADDRESS: u8 = 0x45;
    /// Counter64 (\[APPLICATION 6\]).
    pub const COUNTER64: u8 = 0x46;
    /// UInteger32 (\[APPLICATION 7\], obsolete).
    pub const UINTEGER32: u8 = 0x47;
    /// noSuchObject exception (\[0\] IMPLICIT NULL).
    pub const NO_SUCH_OBJECT: u8 = 0x80;
    /// noSuchInstance exception (\[1\] IMPLICIT NULL).
    pub const NO_SUCH_INSTANCE: u8 = 0x81;
    /// endOfMibView exception (\[2\] IMPLICIT NULL).
    pub const END_OF_MIB_VIEW: u8 = 0x82;
}

/// Whether a deviation is tolerated.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Tolerance {
    /// Decode it anyway (the deviation is still reported as an anomaly).
    Accept,
    /// Treat the message as unparseable.
    Reject,
}

/// Decoder strictness, per persona. Each field names one deviation real agents disagree on.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DecodeOptions {
    /// Long-form lengths that could have been shorter (`81 05`, `82 00 10`).
    pub non_minimal_length: Tolerance,
    /// Largest number of length octets after `8x` that is decoded at all (1..=8).
    pub max_length_octets: u8,
    /// Integers with redundant leading `00` or `FF` octets.
    pub non_minimal_integer: Tolerance,
    /// Integers with no content octets (`02 00`), read as zero when accepted.
    pub zero_length_integer: Tolerance,
    /// Integers outside their type's range; accepted values wrap to the type's width.
    pub integer_overflow: Tolerance,
    /// Unsigned types whose two's-complement reading is negative (`41 04 FF FF FF FF`);
    /// accepted values are read as an unsigned magnitude.
    pub negative_unsigned: Tolerance,
    /// Object identifiers with no content octets (`06 00`), read as the empty identifier.
    pub zero_length_oid: Tolerance,
    /// Sub-identifiers starting with a `80` padding octet.
    pub non_minimal_subidentifier: Tolerance,
    /// Sub-identifiers above 2^32-1; accepted values keep their low 32 bits.
    pub subidentifier_overflow: Tolerance,
    /// NULL (and exception values) with content octets.
    pub null_with_content: Tolerance,
    /// Bytes after the end of the outer message SEQUENCE.
    pub trailing_bytes: Tolerance,
    /// Bytes after the last expected field inside a structure.
    pub inner_trailing_bytes: Tolerance,
    /// Largest number of sub-identifiers decoded in one identifier.
    pub max_oid_arcs: usize,
    /// Integers with more content octets than this are refused whatever
    /// `integer_overflow` says. `None`: up to 16 significant octets.
    #[serde(default)]
    pub max_integer_octets: Option<u8>,
    /// Further elements inside a variable binding. `None`: as `inner_trailing_bytes`.
    #[serde(default)]
    pub varbind_trailing_bytes: Option<Tolerance>,
    /// The declared length of a variable binding only bounds it: the next one begins where
    /// its value ends, whatever the length says (net-snmp).
    #[serde(default)]
    pub varbind_ends_with_value: bool,
    /// A value of a type SNMP does not define (kept as it came when accepted).
    #[serde(default = "accepted")]
    pub unknown_value_type: Tolerance,
    /// The types accepted besides those of RFC 3416, with the lengths they may have. When
    /// given, it replaces `unknown_value_type`: any other such type is refused.
    #[serde(default)]
    pub other_value_types: Option<Vec<ValueRule>>,
    /// An IpAddress that is not four octets. `None`: accepted.
    #[serde(default)]
    pub ip_address_length: Option<Tolerance>,
    /// Most content octets of an unsigned value; one that long must start with `00`. `None`:
    /// up to 16 significant octets.
    #[serde(default)]
    pub max_unsigned_octets: Option<u8>,
    /// A Counter64 with no content octets. `None`: as `zero_length_integer`.
    #[serde(default)]
    pub zero_length_counter64: Option<Tolerance>,
    /// Checks on SNMPv3 messages.
    #[serde(default)]
    pub v3: V3Decoding,
}

/// One value type a persona accepts although RFC 3416 does not define it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ValueRule {
    /// Identifier octet.
    pub tag: u8,
    /// Fewest content octets.
    #[serde(default)]
    pub min_octets: usize,
    /// Most content octets. `None`: no limit.
    #[serde(default)]
    pub max_octets: Option<usize>,
    /// The content is an unsigned number: one of `max_octets` octets must start with `00`.
    #[serde(default)]
    pub unsigned: bool,
}

/// Checks on SNMPv3 messages (msgGlobalData, USM security parameters, ScopedPDU) that agents
/// make differently. The default is lenient.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct V3Decoding {
    /// msgFlags must be exactly one octet.
    pub exact_msg_flags: bool,
    /// Nothing may follow msgSecurityModel in msgGlobalData.
    pub closed_header: bool,
    /// Longest msgAuthoritativeEngineID.
    pub max_engine_id: Option<usize>,
    /// Longest msgUserName.
    pub max_user_name: Option<usize>,
    /// Longest msgAuthenticationParameters.
    pub max_auth_params: Option<usize>,
    /// Longest msgPrivacyParameters.
    pub max_priv_params: Option<usize>,
    /// Longest contextEngineID.
    pub max_context_engine_id: Option<usize>,
    /// Longest contextName.
    pub max_context_name: Option<usize>,
    /// msgAuthoritativeEngineBoots and -Time are read as the low 32 bits of the integer, which
    /// must then be at most 2^31-1.
    pub unsigned31_boots_and_time: bool,
    /// Identifier octets accepted for contextEngineID and contextName besides OCTET STRING.
    pub context_string_tags: Vec<u8>,
    /// msgPrivacyParameters that is missing, of another type or too long is a decryption
    /// error rather than an unparseable message.
    pub bad_priv_params_are_decryption_errors: bool,
    /// The security checks come before the scoped data is parsed: data that cannot be read
    /// (anything after the security parameters, a missing, mistyped or damaged scopedPDU, an
    /// OCTET STRING without the privacy flag or a SEQUENCE with it) still gets the USM
    /// reports, and silence if it passes them.
    pub scoped_after_security: bool,
}

fn accepted() -> Tolerance {
    Tolerance::Accept
}

impl DecodeOptions {
    /// Every deviation rejected. A strict baseline for tools and tests; personas state their
    /// own options.
    pub fn strict() -> Self {
        Self {
            non_minimal_length: Tolerance::Reject,
            max_length_octets: 4,
            non_minimal_integer: Tolerance::Reject,
            zero_length_integer: Tolerance::Reject,
            integer_overflow: Tolerance::Reject,
            negative_unsigned: Tolerance::Reject,
            zero_length_oid: Tolerance::Reject,
            non_minimal_subidentifier: Tolerance::Reject,
            subidentifier_overflow: Tolerance::Reject,
            null_with_content: Tolerance::Reject,
            trailing_bytes: Tolerance::Reject,
            inner_trailing_bytes: Tolerance::Reject,
            max_oid_arcs: crate::oid::SNMP_MAX_ARCS,
            max_integer_octets: None,
            varbind_trailing_bytes: None,
            varbind_ends_with_value: false,
            unknown_value_type: Tolerance::Accept,
            other_value_types: None,
            ip_address_length: None,
            max_unsigned_octets: None,
            zero_length_counter64: None,
            v3: V3Decoding::default(),
        }
    }

    /// Every deviation accepted (still reported). Used by the walk importer and analysis.
    pub fn lenient() -> Self {
        Self {
            non_minimal_length: Tolerance::Accept,
            max_length_octets: 8,
            non_minimal_integer: Tolerance::Accept,
            zero_length_integer: Tolerance::Accept,
            integer_overflow: Tolerance::Accept,
            negative_unsigned: Tolerance::Accept,
            zero_length_oid: Tolerance::Accept,
            non_minimal_subidentifier: Tolerance::Accept,
            subidentifier_overflow: Tolerance::Accept,
            null_with_content: Tolerance::Accept,
            trailing_bytes: Tolerance::Accept,
            inner_trailing_bytes: Tolerance::Accept,
            max_oid_arcs: crate::oid::SNMP_MAX_ARCS,
            max_integer_octets: None,
            varbind_trailing_bytes: None,
            varbind_ends_with_value: false,
            unknown_value_type: Tolerance::Accept,
            other_value_types: None,
            ip_address_length: None,
            max_unsigned_octets: None,
            zero_length_counter64: None,
            v3: V3Decoding::default(),
        }
    }
}

/// A protocol or encoding deviation observed while decoding.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AnomalyKind {
    /// Long-form length that could have been shorter.
    NonMinimalLength,
    /// Integer with redundant leading octets.
    NonMinimalInteger,
    /// Integer with no content.
    ZeroLengthInteger,
    /// Integer outside its type's range.
    IntegerOverflow,
    /// Unsigned value encoded as a negative two's-complement integer.
    NegativeUnsigned,
    /// Object identifier with no content.
    ZeroLengthOid,
    /// Sub-identifier with a leading `80` octet.
    NonMinimalSubidentifier,
    /// Sub-identifier above 2^32-1.
    SubidentifierOverflow,
    /// NULL or exception with content octets.
    NullWithContent,
    /// Bytes after the outer message.
    TrailingBytes,
    /// Bytes after the last expected field of a structure.
    InnerTrailingBytes,
    /// Unknown or unexpected PDU type.
    UnexpectedPdu,
    /// msgFlags field malformed or with an invalid combination.
    InvalidMsgFlags,
    /// IpAddress value that is not four octets.
    IpAddressLength,
    /// A value type SNMP does not use in that position.
    UnexpectedValueType,
    /// get-bulk parameters out of range (negative or huge).
    BulkParameters,
    /// msgMaxSize below the RFC 3412 minimum of 484.
    MsgMaxSizeTooSmall,
}

/// One observed deviation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Anomaly {
    /// What.
    pub kind: AnomalyKind,
    /// Byte offset in the datagram where it was seen.
    pub offset: usize,
    /// Whether decoding continued past it.
    pub accepted: bool,
}

/// Why a datagram could not be decoded.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum BerError {
    /// The element extends past the end of its container.
    #[error("truncated element at offset {0}")]
    Truncated(usize),
    /// Indefinite length form (always rejected).
    #[error("indefinite length at offset {0}")]
    IndefiniteLength(usize),
    /// Reserved length octet `FF`, or more length octets than allowed.
    #[error("unsupported length form at offset {0}")]
    BadLength(usize),
    /// High-tag-number identifier, never used by SNMP.
    #[error("high tag number at offset {0}")]
    HighTagNumber(usize),
    /// A different element was expected.
    #[error("unexpected tag {found:#04x} at offset {offset}")]
    UnexpectedTag {
        /// Where.
        offset: usize,
        /// The identifier octet found.
        found: u8,
    },
    /// A deviation the persona does not tolerate.
    #[error("rejected {kind:?} at offset {offset}")]
    Rejected {
        /// Which deviation.
        kind: AnomalyKind,
        /// Where.
        offset: usize,
    },
    /// A value too large to represent at all.
    #[error("value too large at offset {0}")]
    TooLarge(usize),
    /// Structurally invalid content.
    #[error("invalid {what} at offset {offset}")]
    Invalid {
        /// Where.
        offset: usize,
        /// What was invalid.
        what: &'static str,
    },
}

/// Upper bound on anomalies kept per datagram (bounded memory); further ones are counted.
pub const MAX_ANOMALIES: usize = 32;

/// Decoding context: options and the anomalies seen so far.
#[derive(Debug)]
pub struct DecodeCtx<'o> {
    /// Strictness.
    pub opts: &'o DecodeOptions,
    /// Deviations seen, in order, at most [`MAX_ANOMALIES`].
    pub anomalies: Vec<Anomaly>,
    /// Deviations not kept because the list was full.
    pub dropped_anomalies: u32,
}

impl<'o> DecodeCtx<'o> {
    /// A fresh context.
    pub fn new(opts: &'o DecodeOptions) -> Self {
        Self {
            opts,
            anomalies: Vec::new(),
            dropped_anomalies: 0,
        }
    }

    /// Records a deviation and applies `tolerance`.
    pub fn note(
        &mut self,
        kind: AnomalyKind,
        offset: usize,
        tolerance: Tolerance,
    ) -> Result<(), BerError> {
        let accepted = tolerance == Tolerance::Accept;
        if self.anomalies.len() < MAX_ANOMALIES {
            self.anomalies.push(Anomaly {
                kind,
                offset,
                accepted,
            });
        } else {
            self.dropped_anomalies = self.dropped_anomalies.saturating_add(1);
        }
        if accepted {
            Ok(())
        } else {
            Err(BerError::Rejected { kind, offset })
        }
    }
}

/// One decoded tag-length-value element, as absolute offsets into the datagram.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Tlv {
    /// Identifier octet.
    pub tag: u8,
    /// Offset of the identifier octet.
    pub start: usize,
    /// Offset of the first content octet.
    pub content_start: usize,
    /// Offset just past the last content octet.
    pub end: usize,
}

impl Tlv {
    /// Content octets.
    pub fn content<'a>(&self, data: &'a [u8]) -> &'a [u8] {
        data.get(self.content_start..self.end).unwrap_or(&[])
    }

    /// The whole element as received.
    pub fn raw<'a>(&self, data: &'a [u8]) -> &'a [u8] {
        data.get(self.start..self.end).unwrap_or(&[])
    }

    /// Number of header (identifier and length) octets.
    pub fn header_len(&self) -> usize {
        self.content_start.saturating_sub(self.start)
    }

    /// Number of content octets.
    pub fn content_len(&self) -> usize {
        self.end.saturating_sub(self.content_start)
    }

    /// A cursor over the content of a constructed element.
    pub fn enter<'a>(&self, data: &'a [u8]) -> Cursor<'a> {
        Cursor {
            data,
            pos: self.content_start,
            end: self.end,
        }
    }
}

/// A position within a bounded region of the datagram.
#[derive(Clone, Debug)]
pub struct Cursor<'a> {
    data: &'a [u8],
    pos: usize,
    end: usize,
}

impl<'a> Cursor<'a> {
    /// A cursor over the whole buffer.
    pub fn new(data: &'a [u8]) -> Self {
        Self {
            data,
            pos: 0,
            end: data.len(),
        }
    }

    /// Current offset.
    pub fn pos(&self) -> usize {
        self.pos
    }

    /// End of the region.
    pub fn end(&self) -> usize {
        self.end
    }

    /// True when no bytes remain in the region.
    pub fn is_empty(&self) -> bool {
        self.pos >= self.end
    }

    /// The underlying datagram.
    pub fn data(&self) -> &'a [u8] {
        self.data
    }

    /// Identifier octet of the next element, without consuming it.
    pub fn peek_tag(&self) -> Option<u8> {
        if self.pos < self.end {
            self.data.get(self.pos).copied()
        } else {
            None
        }
    }

    fn byte(&mut self) -> Result<u8, BerError> {
        if self.pos >= self.end {
            return Err(BerError::Truncated(self.pos));
        }
        let b = *self
            .data
            .get(self.pos)
            .ok_or(BerError::Truncated(self.pos))?;
        self.pos += 1;
        Ok(b)
    }

    /// Reads one element and advances past it.
    pub fn read_tlv(&mut self, ctx: &mut DecodeCtx<'_>) -> Result<Tlv, BerError> {
        let start = self.pos;
        let tag = self.byte()?;
        if tag & 0x1F == 0x1F {
            return Err(BerError::HighTagNumber(start));
        }
        let len_off = self.pos;
        let first = self.byte()?;
        let len: usize = if first < 0x80 {
            usize::from(first)
        } else if first == 0x80 {
            return Err(BerError::IndefiniteLength(len_off));
        } else if first == 0xFF {
            return Err(BerError::BadLength(len_off));
        } else {
            let n = first & 0x7F;
            if n > ctx.opts.max_length_octets.min(8) {
                return Err(BerError::BadLength(len_off));
            }
            let mut v: u64 = 0;
            let mut leading_zero = false;
            for i in 0..n {
                let b = self.byte()?;
                if i == 0 && b == 0 {
                    leading_zero = true;
                }
                v = (v << 8) | u64::from(b);
            }
            if leading_zero || (n == 1 && v < 0x80) {
                ctx.note(
                    AnomalyKind::NonMinimalLength,
                    len_off,
                    ctx.opts.non_minimal_length,
                )?;
            }
            usize::try_from(v).map_err(|_| BerError::Truncated(len_off))?
        };
        let content_start = self.pos;
        let end = content_start
            .checked_add(len)
            .ok_or(BerError::Truncated(start))?;
        if end > self.end {
            return Err(BerError::Truncated(start));
        }
        self.pos = end;
        Ok(Tlv {
            tag,
            start,
            content_start,
            end,
        })
    }

    /// Reads one element that must carry `expected` as identifier.
    pub fn expect(&mut self, expected: u8, ctx: &mut DecodeCtx<'_>) -> Result<Tlv, BerError> {
        let tlv = self.read_tlv(ctx)?;
        if tlv.tag != expected {
            return Err(BerError::UnexpectedTag {
                offset: tlv.start,
                found: tlv.tag,
            });
        }
        Ok(tlv)
    }

    /// Continues from `pos`, which lies in the element just read (`Tlv::end` or earlier).
    pub(crate) fn resume_at(&mut self, pos: usize) {
        self.pos = pos.min(self.end);
    }

    /// Like [`Cursor::finish`] for the inside of a variable binding.
    pub fn finish_varbind(&self, ctx: &mut DecodeCtx<'_>) -> Result<(), BerError> {
        if self.pos < self.end {
            let tol = ctx
                .opts
                .varbind_trailing_bytes
                .unwrap_or(ctx.opts.inner_trailing_bytes);
            ctx.note(AnomalyKind::InnerTrailingBytes, self.pos, tol)?;
        }
        Ok(())
    }

    /// Checks that the region is exhausted; reports and applies the trailing-bytes rule
    /// otherwise.
    pub fn finish(&self, ctx: &mut DecodeCtx<'_>, outer: bool) -> Result<(), BerError> {
        if self.pos < self.end {
            let (kind, tol) = if outer {
                (AnomalyKind::TrailingBytes, ctx.opts.trailing_bytes)
            } else {
                (
                    AnomalyKind::InnerTrailingBytes,
                    ctx.opts.inner_trailing_bytes,
                )
            };
            ctx.note(kind, self.pos, tol)?;
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------------------------
// Integers
// ---------------------------------------------------------------------------------------------

/// Reads two's-complement integer content into an `i128`, reporting non-minimal and empty
/// encodings. Content longer than 16 significant octets is [`BerError::TooLarge`].
pub fn decode_integer(
    content: &[u8],
    offset: usize,
    ctx: &mut DecodeCtx<'_>,
) -> Result<i128, BerError> {
    let Some(&first) = content.first() else {
        ctx.note(
            AnomalyKind::ZeroLengthInteger,
            offset,
            ctx.opts.zero_length_integer,
        )?;
        return Ok(0);
    };
    if let Some(&second) = content.get(1)
        && ((first == 0x00 && second & 0x80 == 0) || (first == 0xFF && second & 0x80 != 0))
    {
        ctx.note(
            AnomalyKind::NonMinimalInteger,
            offset,
            ctx.opts.non_minimal_integer,
        )?;
    }
    if ctx
        .opts
        .max_integer_octets
        .is_some_and(|max| content.len() > usize::from(max))
    {
        return Err(BerError::TooLarge(offset));
    }
    // Strip redundant sign octets so that long padded encodings of small values still decode.
    let negative = first & 0x80 != 0;
    let sign = if negative { 0xFF } else { 0x00 };
    let mut sig = content;
    while sig.len() > 1 {
        match (sig.first(), sig.get(1)) {
            (Some(&a), Some(&b)) if a == sign && (b & 0x80 != 0) == negative => {
                sig = sig.get(1..).unwrap_or(&[]);
            }
            _ => break,
        }
    }
    if sig.len() > 16 {
        return Err(BerError::TooLarge(offset));
    }
    let mut v: i128 = if negative { -1 } else { 0 };
    for &b in sig {
        v = (v << 8) | i128::from(b);
    }
    Ok(v)
}

/// Decodes an Integer32 (wrapping when the persona tolerates overflow).
pub fn decode_i32(content: &[u8], offset: usize, ctx: &mut DecodeCtx<'_>) -> Result<i32, BerError> {
    let v = decode_integer(content, offset, ctx)?;
    match i32::try_from(v) {
        Ok(x) => Ok(x),
        Err(_) => {
            ctx.note(
                AnomalyKind::IntegerOverflow,
                offset,
                ctx.opts.integer_overflow,
            )?;
            Ok(v as i32)
        }
    }
}

/// Decodes an unsigned value of `bits` width (32 or 64).
///
/// Content with the high bit set is the common "missing sign octet" quirk: it is reported as
/// [`AnomalyKind::NegativeUnsigned`] and read as an unsigned magnitude. Minimality is judged
/// on that magnitude.
pub fn decode_unsigned(
    content: &[u8],
    offset: usize,
    bits: u32,
    ctx: &mut DecodeCtx<'_>,
) -> Result<u64, BerError> {
    let Some(&first) = content.first() else {
        let tolerance = match ctx.opts.zero_length_counter64 {
            Some(t) if bits >= 64 => t,
            _ => ctx.opts.zero_length_integer,
        };
        ctx.note(AnomalyKind::ZeroLengthInteger, offset, tolerance)?;
        return Ok(0);
    };
    if ctx.opts.max_unsigned_octets.is_some_and(|max| {
        content.len() > usize::from(max) || (content.len() == usize::from(max) && first != 0)
    }) {
        return Err(BerError::TooLarge(offset));
    }
    if first & 0x80 != 0 {
        ctx.note(
            AnomalyKind::NegativeUnsigned,
            offset,
            ctx.opts.negative_unsigned,
        )?;
    } else if let Some(&second) = content.get(1)
        && first == 0
        && second & 0x80 == 0
    {
        ctx.note(
            AnomalyKind::NonMinimalInteger,
            offset,
            ctx.opts.non_minimal_integer,
        )?;
    }
    let skip = content.iter().take_while(|&&b| b == 0).count();
    let sig = content.get(skip..).unwrap_or(&[]);
    if sig.len() > 16 {
        return Err(BerError::TooLarge(offset));
    }
    let mut v: u128 = 0;
    for &b in sig {
        v = (v << 8) | u128::from(b);
    }
    let max: u128 = if bits >= 64 {
        u128::from(u64::MAX)
    } else {
        (1u128 << bits) - 1
    };
    if v > max {
        ctx.note(
            AnomalyKind::IntegerOverflow,
            offset,
            ctx.opts.integer_overflow,
        )?;
    }
    Ok((v & max) as u64)
}

/// How integers are encoded.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IntegerForm {
    /// Fewest octets (X.690).
    Minimal,
    /// Sign-extended to at least this many octets (some agents always emit 4).
    MinOctets(u8),
}

/// How unsigned application types (Counter32, Gauge32, TimeTicks, Counter64) are encoded.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UnsignedForm {
    /// Emit the `00` octet that keeps values with the top bit set positive (correct BER).
    /// `false` reproduces agents that emit `FF FF FF FF` for 4294967295.
    pub leading_zero: bool,
    /// Zero-padded to at least this many octets (0 or 1 for minimal).
    pub min_octets: u8,
}

/// Encodes a signed integer's content octets.
pub fn encode_signed(v: i64, form: IntegerForm) -> Vec<u8> {
    let bytes = v.to_be_bytes();
    let negative = v < 0;
    let sign = if negative { 0xFF } else { 0x00 };
    let mut start = 0usize;
    while start < 7 {
        let (a, b) = (bytes[start], bytes[start + 1]);
        if a == sign && ((b & 0x80 != 0) == negative) {
            start += 1;
        } else {
            break;
        }
    }
    let mut out: Vec<u8> = bytes[start..].to_vec();
    if let IntegerForm::MinOctets(n) = form {
        let n = usize::from(n.min(16));
        while out.len() < n {
            out.insert(0, sign);
        }
    }
    out
}

/// Encodes an unsigned integer's content octets.
pub fn encode_unsigned(v: u64, form: UnsignedForm) -> Vec<u8> {
    let bytes = v.to_be_bytes();
    let start = bytes.iter().position(|&b| b != 0).unwrap_or(7);
    let mut out: Vec<u8> = bytes[start..].to_vec();
    if form.leading_zero && out.first().is_some_and(|&b| b & 0x80 != 0) {
        out.insert(0, 0);
    }
    let n = usize::from(form.min_octets.min(16));
    while out.len() < n {
        out.insert(0, 0);
    }
    out
}

// ---------------------------------------------------------------------------------------------
// Lengths and elements
// ---------------------------------------------------------------------------------------------

/// How length octets are encoded.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LengthForm {
    /// Short form below 128, fewest long-form octets above.
    Minimal,
    /// Short form below 128; long form with at least this many octets above (agents that
    /// reserve `82 xx xx`).
    AtLeast(u8),
    /// Always long form with at least this many octets, even for short lengths.
    Always(u8),
}

fn length_octets_needed(len: usize) -> usize {
    let mut n = 1usize;
    let mut v = len >> 8;
    while v > 0 {
        n += 1;
        v >>= 8;
    }
    n
}

/// Number of length octets `form` produces for `len`.
pub fn length_len(len: usize, form: LengthForm) -> usize {
    match form {
        LengthForm::Minimal => {
            if len < 0x80 {
                1
            } else {
                1 + length_octets_needed(len)
            }
        }
        LengthForm::AtLeast(n) => {
            if len < 0x80 {
                1
            } else {
                1 + length_octets_needed(len).max(usize::from(n.clamp(1, 4)))
            }
        }
        LengthForm::Always(n) => 1 + length_octets_needed(len).max(usize::from(n.clamp(1, 4))),
    }
}

/// Appends length octets.
pub fn push_length(out: &mut Vec<u8>, len: usize, form: LengthForm) {
    let total = length_len(len, form);
    if total == 1 {
        out.push(len as u8);
        return;
    }
    let n = total - 1;
    out.push(0x80 | n as u8);
    for i in (0..n).rev() {
        let shift = i * 8;
        let b = if shift >= usize::BITS as usize {
            0
        } else {
            (len >> shift) as u8
        };
        out.push(b);
    }
}

/// Size of a whole element with `content_len` content octets.
pub fn framed_len(content_len: usize, form: LengthForm) -> usize {
    1 + length_len(content_len, form) + content_len
}

/// Appends a whole element.
pub fn push_tlv(out: &mut Vec<u8>, tag: u8, content: &[u8], form: LengthForm) {
    out.push(tag);
    push_length(out, content.len(), form);
    out.extend_from_slice(content);
}

/// A whole element as a new buffer.
pub fn tlv(tag: u8, content: &[u8], form: LengthForm) -> Vec<u8> {
    let mut out = Vec::with_capacity(framed_len(content.len(), form));
    push_tlv(&mut out, tag, content, form);
    out
}

// ---------------------------------------------------------------------------------------------
// Object identifiers
// ---------------------------------------------------------------------------------------------

/// How an identifier with fewer than two sub-identifiers is encoded.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EmptyOidForm {
    /// `06 00`.
    ZeroLength,
    /// `06 01 00` (as if it were 0.0).
    ZeroDotZero,
}

/// How a one-arc identifier `x` is encoded.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SingleArcForm {
    /// As `x.0`, i.e. `40·x` (X.690 rule applied with a zero second arc).
    Times40,
    /// The arc value itself as the only sub-identifier.
    Raw,
}

/// Encoding of identifiers with fewer than two arcs (where agents differ).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OidForm {
    /// Zero arcs.
    pub empty: EmptyOidForm,
    /// One arc.
    pub single_arc: SingleArcForm,
}

/// Appends one sub-identifier in base 128.
pub fn push_subid(out: &mut Vec<u8>, v: u64) {
    let mut tmp = [0u8; 10];
    let mut i = tmp.len();
    let mut x = v;
    loop {
        i -= 1;
        tmp[i] = (x & 0x7F) as u8;
        x >>= 7;
        if x == 0 || i == 0 {
            break;
        }
    }
    let last = tmp.len() - 1;
    for (j, b) in tmp.iter().enumerate().skip(i) {
        out.push(if j == last { *b } else { *b | 0x80 });
    }
}

/// Encodes an identifier's content octets.
pub fn encode_oid_content(arcs: &[u32], form: OidForm) -> Vec<u8> {
    let mut out = Vec::with_capacity(arcs.len() + 4);
    match arcs {
        [] => {
            if form.empty == EmptyOidForm::ZeroDotZero {
                out.push(0);
            }
        }
        [x] => match form.single_arc {
            SingleArcForm::Times40 => push_subid(&mut out, u64::from(*x) * 40),
            SingleArcForm::Raw => push_subid(&mut out, u64::from(*x)),
        },
        [x, y, rest @ ..] => {
            push_subid(&mut out, u64::from(*x) * 40 + u64::from(*y));
            for a in rest {
                push_subid(&mut out, u64::from(*a));
            }
        }
    }
    out
}

/// Decodes an identifier's content octets (first-two-arcs rule of X.690 §8.19.4).
pub fn decode_oid(content: &[u8], offset: usize, ctx: &mut DecodeCtx<'_>) -> Result<Oid, BerError> {
    if content.is_empty() {
        ctx.note(AnomalyKind::ZeroLengthOid, offset, ctx.opts.zero_length_oid)?;
        return Ok(Oid::empty());
    }
    let mut arcs: Vec<u32> = Vec::with_capacity(content.len().min(ctx.opts.max_oid_arcs) + 1);
    let mut i = 0usize;
    let mut first = true;
    while i < content.len() {
        let sub_off = offset + i;
        let mut v: u64 = 0;
        let mut started = false;
        loop {
            let Some(&b) = content.get(i) else {
                return Err(BerError::Invalid {
                    offset: sub_off,
                    what: "unterminated sub-identifier",
                });
            };
            if !started && b == 0x80 {
                ctx.note(
                    AnomalyKind::NonMinimalSubidentifier,
                    sub_off,
                    ctx.opts.non_minimal_subidentifier,
                )?;
            }
            started = true;
            if v > (u64::MAX >> 7) {
                return Err(BerError::TooLarge(sub_off));
            }
            v = (v << 7) | u64::from(b & 0x7F);
            i += 1;
            if b & 0x80 == 0 {
                break;
            }
        }
        let mut push = |x: u64, ctx: &mut DecodeCtx<'_>| -> Result<(), BerError> {
            let a = match u32::try_from(x) {
                Ok(a) => a,
                Err(_) => {
                    ctx.note(
                        AnomalyKind::SubidentifierOverflow,
                        sub_off,
                        ctx.opts.subidentifier_overflow,
                    )?;
                    x as u32
                }
            };
            arcs.push(a);
            Ok(())
        };
        if first {
            first = false;
            let (x, y) = if v < 40 {
                (0, v)
            } else if v < 80 {
                (1, v - 40)
            } else {
                (2, v - 80)
            };
            push(x, ctx)?;
            push(y, ctx)?;
        } else {
            push(v, ctx)?;
        }
        if arcs.len() > ctx.opts.max_oid_arcs {
            return Err(BerError::Invalid {
                offset,
                what: "too many sub-identifiers",
            });
        }
    }
    Ok(Oid::from_arcs(arcs))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signed_minimal_and_padded() {
        assert_eq!(encode_signed(0, IntegerForm::Minimal), vec![0]);
        assert_eq!(encode_signed(127, IntegerForm::Minimal), vec![0x7F]);
        assert_eq!(encode_signed(128, IntegerForm::Minimal), vec![0x00, 0x80]);
        assert_eq!(encode_signed(-1, IntegerForm::Minimal), vec![0xFF]);
        assert_eq!(encode_signed(-129, IntegerForm::Minimal), vec![0xFF, 0x7F]);
        assert_eq!(
            encode_signed(1, IntegerForm::MinOctets(4)),
            vec![0, 0, 0, 1]
        );
        assert_eq!(
            encode_signed(-2, IntegerForm::MinOctets(4)),
            vec![0xFF, 0xFF, 0xFF, 0xFE]
        );
        assert_eq!(
            encode_signed(i64::MIN, IntegerForm::Minimal),
            vec![0x80, 0, 0, 0, 0, 0, 0, 0]
        );
    }

    #[test]
    fn unsigned_forms() {
        let ok = UnsignedForm {
            leading_zero: true,
            min_octets: 0,
        };
        let bad = UnsignedForm {
            leading_zero: false,
            min_octets: 0,
        };
        assert_eq!(encode_unsigned(0, ok), vec![0]);
        assert_eq!(
            encode_unsigned(u32::MAX.into(), ok),
            vec![0, 0xFF, 0xFF, 0xFF, 0xFF]
        );
        assert_eq!(
            encode_unsigned(u32::MAX.into(), bad),
            vec![0xFF, 0xFF, 0xFF, 0xFF]
        );
        assert_eq!(encode_unsigned(u64::MAX, ok).len(), 9);
    }

    #[test]
    fn lengths() {
        let mut v = Vec::new();
        push_length(&mut v, 5, LengthForm::Minimal);
        assert_eq!(v, [5]);
        v.clear();
        push_length(&mut v, 200, LengthForm::Minimal);
        assert_eq!(v, [0x81, 200]);
        v.clear();
        push_length(&mut v, 200, LengthForm::AtLeast(2));
        assert_eq!(v, [0x82, 0, 200]);
        v.clear();
        push_length(&mut v, 5, LengthForm::Always(1));
        assert_eq!(v, [0x81, 5]);
        v.clear();
        push_length(&mut v, 70000, LengthForm::Minimal);
        assert_eq!(v, [0x83, 0x01, 0x11, 0x70]);
        assert_eq!(length_len(70000, LengthForm::Minimal), 4);
    }
}
