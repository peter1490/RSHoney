//! SNMP messages: v1 and v2c community messages (RFC 1157, RFC 1901), v3 messages
//! (RFC 3412) with USM security parameters (RFC 3414), and all PDU types (RFC 3416, plus the
//! v1 Trap-PDU).
//!
//! Decoding keeps every element's original bytes (as slices of the datagram) so that the
//! agent can echo them verbatim when the persona says so, and so that USM can authenticate
//! the exact message received.

use std::ops::Range;

use bytes::Bytes;
use serde::{Deserialize, Serialize};

use crate::ber::{
    self, AnomalyKind, BerError, Cursor, DecodeCtx, DecodeOptions, IntegerForm, LengthForm, Tlv,
    tag,
};
use crate::oid::Oid;
use crate::value::Value;

/// Message version.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Version {
    /// SNMPv1 (version field 0).
    V1,
    /// SNMPv2c (version field 1).
    V2c,
    /// SNMPv3 (version field 3).
    V3,
}

impl Version {
    /// Value of the version field.
    pub fn wire(self) -> i64 {
        match self {
            Version::V1 => 0,
            Version::V2c => 1,
            Version::V3 => 3,
        }
    }

    /// Name for telemetry.
    pub fn name(self) -> &'static str {
        match self {
            Version::V1 => "v1",
            Version::V2c => "v2c",
            Version::V3 => "v3",
        }
    }
}

/// PDU types (context-specific constructed tags `A0`..`A8`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PduType {
    /// GetRequest-PDU.
    Get,
    /// GetNextRequest-PDU.
    GetNext,
    /// Response-PDU (GetResponse in v1).
    Response,
    /// SetRequest-PDU.
    Set,
    /// SNMPv1 Trap-PDU.
    TrapV1,
    /// GetBulkRequest-PDU.
    GetBulk,
    /// InformRequest-PDU.
    Inform,
    /// SNMPv2-Trap-PDU.
    TrapV2,
    /// Report-PDU.
    Report,
}

impl PduType {
    /// Identifier octet.
    pub fn tag(self) -> u8 {
        match self {
            PduType::Get => 0xA0,
            PduType::GetNext => 0xA1,
            PduType::Response => 0xA2,
            PduType::Set => 0xA3,
            PduType::TrapV1 => 0xA4,
            PduType::GetBulk => 0xA5,
            PduType::Inform => 0xA6,
            PduType::TrapV2 => 0xA7,
            PduType::Report => 0xA8,
        }
    }

    /// The type of an identifier octet.
    pub fn from_tag(t: u8) -> Option<Self> {
        Some(match t {
            0xA0 => PduType::Get,
            0xA1 => PduType::GetNext,
            0xA2 => PduType::Response,
            0xA3 => PduType::Set,
            0xA4 => PduType::TrapV1,
            0xA5 => PduType::GetBulk,
            0xA6 => PduType::Inform,
            0xA7 => PduType::TrapV2,
            0xA8 => PduType::Report,
            _ => return None,
        })
    }

    /// Index 0..9 for counters.
    pub fn index(self) -> usize {
        usize::from(self.tag() - 0xA0)
    }
}

/// A variable binding with its original encodings.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VarBind {
    /// Object name.
    pub name: Oid,
    /// Value.
    pub value: Value,
    /// The name element as received.
    pub name_raw: Bytes,
    /// The value element as received.
    pub value_raw: Bytes,
}

/// A request, response, inform, v2 trap or report PDU.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Pdu {
    /// Which PDU.
    pub pdu_type: PduType,
    /// request-id.
    pub request_id: i32,
    /// request-id element as received.
    pub request_id_raw: Bytes,
    /// error-status, or non-repeaters for get-bulk.
    pub error_status: i32,
    /// error-index, or max-repetitions for get-bulk.
    pub error_index: i32,
    /// Variable bindings.
    pub varbinds: Vec<VarBind>,
}

impl Pdu {
    /// non-repeaters of a get-bulk request.
    pub fn non_repeaters(&self) -> i32 {
        self.error_status
    }

    /// max-repetitions of a get-bulk request.
    pub fn max_repetitions(&self) -> i32 {
        self.error_index
    }
}

/// An SNMPv1 Trap-PDU.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TrapV1Pdu {
    /// enterprise.
    pub enterprise: Oid,
    /// agent-addr (normally four octets).
    pub agent_addr: Bytes,
    /// generic-trap.
    pub generic_trap: i32,
    /// specific-trap.
    pub specific_trap: i32,
    /// time-stamp.
    pub time_stamp: u32,
    /// Variable bindings.
    pub varbinds: Vec<VarBind>,
}

/// Any PDU.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AnyPdu {
    /// Everything but the v1 trap.
    Standard(Pdu),
    /// The v1 trap.
    TrapV1(TrapV1Pdu),
}

impl AnyPdu {
    /// The PDU type.
    pub fn pdu_type(&self) -> PduType {
        match self {
            AnyPdu::Standard(p) => p.pdu_type,
            AnyPdu::TrapV1(_) => PduType::TrapV1,
        }
    }

    /// The variable bindings.
    pub fn varbinds(&self) -> &[VarBind] {
        match self {
            AnyPdu::Standard(p) => &p.varbinds,
            AnyPdu::TrapV1(t) => &t.varbinds,
        }
    }
}

/// Wire features of a request that differ between client tools (raw material for tool
/// identification).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WireFeatures {
    /// Number of length octets of the outer message.
    pub message_length_octets: u8,
    /// Number of length octets of the PDU.
    pub pdu_length_octets: u8,
    /// Number of content octets of the request-id.
    pub request_id_octets: u8,
    /// Identifier octet of the first varbind value (normally NULL `05`).
    pub first_value_tag: Option<u8>,
    /// Whether any value in a read request was not NULL.
    pub non_null_read_values: bool,
}

/// A decoded v1 or v2c message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CommunityMessage {
    /// V1 or V2c.
    pub version: Version,
    /// Community string, byte for byte.
    pub community: Bytes,
    /// The PDU.
    pub pdu: AnyPdu,
    /// Wire features.
    pub features: WireFeatures,
}

/// USM security parameters (RFC 3414 §2.4).
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct UsmParams {
    /// msgAuthoritativeEngineID.
    pub engine_id: Bytes,
    /// msgAuthoritativeEngineBoots.
    pub boots: i32,
    /// msgAuthoritativeEngineTime.
    pub time: i32,
    /// msgUserName.
    pub user: Bytes,
    /// msgAuthenticationParameters.
    pub auth_params: Bytes,
    /// msgPrivacyParameters.
    pub priv_params: Bytes,
    /// Absolute offsets of msgAuthenticationParameters' content in the datagram.
    pub auth_params_range: Range<usize>,
}

/// msgFlags bits.
pub mod flags {
    /// authFlag.
    pub const AUTH: u8 = 0x01;
    /// privFlag.
    pub const PRIV: u8 = 0x02;
    /// reportableFlag.
    pub const REPORTABLE: u8 = 0x04;
}

/// The scoped PDU part of a v3 message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ScopedData {
    /// Plaintext ScopedPDU.
    Plain(ScopedPdu),
    /// encryptedPDU octets.
    Encrypted(Bytes),
    /// Data that is not where or what the message's security level asks for, or a damaged
    /// scopedPDU (with `decoding.v3.scoped_after_security`).
    Unreadable,
}

/// A ScopedPDU.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScopedPdu {
    /// contextEngineID.
    pub context_engine_id: Bytes,
    /// contextName.
    pub context_name: Bytes,
    /// The PDU.
    pub pdu: AnyPdu,
}

/// A decoded v3 message (header and security parameters; the scoped PDU may be encrypted).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct V3Message {
    /// msgID.
    pub msg_id: i32,
    /// msgID element as received.
    pub msg_id_raw: Bytes,
    /// msgMaxSize.
    pub msg_max_size: i32,
    /// msgFlags (first octet; 0 if absent).
    pub flags: u8,
    /// msgSecurityModel.
    pub security_model: i32,
    /// USM parameters, when the model is USM (3) and they decoded.
    pub usm: Option<UsmParams>,
    /// msgSecurityParameters content as received.
    pub security_params_raw: Bytes,
    /// The scoped PDU data.
    pub data: ScopedData,
    /// msgPrivacyParameters could not be read and the persona calls that a decryption error
    /// (`decoding.v3.bad_priv_params_are_decryption_errors`).
    pub bad_priv_params: bool,
    /// Wire features.
    pub features: WireFeatures,
    /// What was read of a scopedPDU that did not decode ([`ScopedData::Unreadable`]).
    pub unreadable: UnreadScoped,
}

/// The parts of a damaged scopedPDU that were read before the damage.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct UnreadScoped {
    /// PDU identifier octet.
    pub pdu_tag: Option<u8>,
    /// request-id and its element as received.
    pub request_id: Option<(i32, Bytes)>,
}

/// A decoded message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Message {
    /// v1 or v2c.
    Community(CommunityMessage),
    /// v3 (boxed: much larger than the community form).
    V3(Box<V3Message>),
}

/// What was learned from a datagram that failed to decode, for telemetry and for personas
/// that answer malformed requests.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Partial {
    /// Raw version field value, when decoded.
    pub version: Option<i64>,
    /// Community string, when decoded.
    pub community: Option<Bytes>,
    /// PDU identifier octet, when seen.
    pub pdu_tag: Option<u8>,
    /// request-id, when decoded.
    pub request_id: Option<i32>,
    /// request-id element as received.
    pub request_id_raw: Option<Bytes>,
}

/// Decoding failure.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DecodeError {
    /// Version field is not 0, 1 or 3.
    UnsupportedVersion(i64),
    /// Malformed.
    Malformed {
        /// The encoding error.
        error: BerError,
        /// What was decoded before it.
        partial: Partial,
    },
}

/// Result of decoding a datagram, with the anomalies seen either way.
#[derive(Clone, Debug)]
pub struct Decoded {
    /// The message or why not.
    pub result: Result<Message, DecodeError>,
    /// Deviations seen.
    pub anomalies: Vec<ber::Anomaly>,
}

fn len_octets(t: &Tlv) -> u8 {
    u8::try_from(t.header_len().saturating_sub(1)).unwrap_or(u8::MAX)
}

fn slice(data: &Bytes, r: Range<usize>) -> Bytes {
    if r.start <= r.end && r.end <= data.len() {
        data.slice(r)
    } else {
        Bytes::new()
    }
}

fn read_i32(cur: &mut Cursor<'_>, ctx: &mut DecodeCtx<'_>) -> Result<(i32, Tlv), BerError> {
    let t = cur.expect(tag::INTEGER, ctx)?;
    let v = ber::decode_i32(t.content(cur.data()), t.content_start, ctx)?;
    Ok((v, t))
}

fn decode_varbinds(
    list: &Tlv,
    data: &Bytes,
    ctx: &mut DecodeCtx<'_>,
    max_varbinds: usize,
) -> Result<Vec<VarBind>, BerError> {
    let mut cur = list.enter(data);
    let mut out = Vec::new();
    while !cur.is_empty() {
        if out.len() >= max_varbinds {
            return Err(BerError::Invalid {
                offset: cur.pos(),
                what: "too many variable bindings",
            });
        }
        let vb = cur.expect(tag::SEQUENCE, ctx)?;
        let mut inner = vb.enter(data);
        let name_t = inner.expect(tag::OID, ctx)?;
        let name = ber::decode_oid(name_t.content(data), name_t.content_start, ctx)?;
        let value_t = inner.read_tlv(ctx)?;
        let value = Value::decode(&value_t, data, ctx)?;
        if ctx.opts.varbind_ends_with_value {
            if value_t.end < vb.end {
                ctx.note(
                    AnomalyKind::InnerTrailingBytes,
                    value_t.end,
                    ber::Tolerance::Accept,
                )?;
                cur.resume_at(value_t.end);
            }
        } else {
            inner.finish_varbind(ctx)?;
        }
        out.push(VarBind {
            name,
            value,
            name_raw: slice(data, name_t.start..name_t.end),
            value_raw: slice(data, value_t.start..value_t.end),
        });
    }
    Ok(out)
}

/// Decodes a PDU element. `partial` is filled as fields decode.
pub fn decode_pdu(
    pdu_t: &Tlv,
    data: &Bytes,
    ctx: &mut DecodeCtx<'_>,
    max_varbinds: usize,
    partial: &mut Partial,
) -> Result<AnyPdu, BerError> {
    partial.pdu_tag = Some(pdu_t.tag);
    let Some(pdu_type) = PduType::from_tag(pdu_t.tag) else {
        ctx.note(
            AnomalyKind::UnexpectedPdu,
            pdu_t.start,
            ber::Tolerance::Reject,
        )?;
        return Err(BerError::UnexpectedTag {
            offset: pdu_t.start,
            found: pdu_t.tag,
        });
    };
    let mut cur = pdu_t.enter(data);
    if pdu_type == PduType::TrapV1 {
        let ent_t = cur.expect(tag::OID, ctx)?;
        let enterprise = ber::decode_oid(ent_t.content(data), ent_t.content_start, ctx)?;
        let addr_t = cur.expect(tag::IP_ADDRESS, ctx)?;
        if addr_t.content_len() != 4 {
            ctx.note(
                AnomalyKind::IpAddressLength,
                addr_t.start,
                ber::Tolerance::Accept,
            )?;
        }
        let (generic_trap, _) = read_i32(&mut cur, ctx)?;
        let (specific_trap, _) = read_i32(&mut cur, ctx)?;
        let ts_t = cur.expect(tag::TIMETICKS, ctx)?;
        let time_stamp = ber::decode_unsigned(ts_t.content(data), ts_t.content_start, 32, ctx)?;
        let list = cur.expect(tag::SEQUENCE, ctx)?;
        let varbinds = decode_varbinds(&list, data, ctx, max_varbinds)?;
        cur.finish(ctx, false)?;
        return Ok(AnyPdu::TrapV1(TrapV1Pdu {
            enterprise,
            agent_addr: slice(data, addr_t.content_start..addr_t.end),
            generic_trap,
            specific_trap,
            time_stamp: time_stamp as u32,
            varbinds,
        }));
    }
    let (request_id, rid_t) = read_i32(&mut cur, ctx)?;
    partial.request_id = Some(request_id);
    partial.request_id_raw = Some(slice(data, rid_t.start..rid_t.end));
    let (error_status, _) = read_i32(&mut cur, ctx)?;
    let (error_index, _) = read_i32(&mut cur, ctx)?;
    let list = cur.expect(tag::SEQUENCE, ctx)?;
    let varbinds = decode_varbinds(&list, data, ctx, max_varbinds)?;
    cur.finish(ctx, false)?;
    Ok(AnyPdu::Standard(Pdu {
        pdu_type,
        request_id,
        request_id_raw: slice(data, rid_t.start..rid_t.end),
        error_status,
        error_index,
        varbinds,
    }))
}

fn features_of(
    msg_t: &Tlv,
    pdu_t: Option<&Tlv>,
    pdu: Option<&AnyPdu>,
    data: &Bytes,
) -> WireFeatures {
    let mut f = WireFeatures {
        message_length_octets: len_octets(msg_t),
        ..Default::default()
    };
    if let Some(p) = pdu_t {
        f.pdu_length_octets = len_octets(p);
    }
    if let Some(AnyPdu::Standard(p)) = pdu {
        f.request_id_octets = u8::try_from(p.request_id_raw.len().saturating_sub(2)).unwrap_or(0);
        f.first_value_tag = p.varbinds.first().map(|v| v.value.tag());
        if matches!(
            p.pdu_type,
            PduType::Get | PduType::GetNext | PduType::GetBulk
        ) {
            f.non_null_read_values = p.varbinds.iter().any(|v| v.value != Value::Null);
        }
    }
    let _ = data;
    f
}

/// Decodes one datagram.
pub fn decode_message(data: &Bytes, opts: &DecodeOptions, max_varbinds: usize) -> Decoded {
    let mut ctx = DecodeCtx::new(opts);
    let mut partial = Partial::default();
    let result = decode_inner(data, &mut ctx, max_varbinds, &mut partial);
    let result = match result {
        Ok(m) => Ok(m),
        Err(Inner::Version(v)) => Err(DecodeError::UnsupportedVersion(v)),
        Err(Inner::Ber(error)) => Err(DecodeError::Malformed { error, partial }),
    };
    Decoded {
        result,
        anomalies: ctx.anomalies,
    }
}

enum Inner {
    Version(i64),
    Ber(BerError),
}

impl From<BerError> for Inner {
    fn from(e: BerError) -> Self {
        Inner::Ber(e)
    }
}

fn decode_inner(
    data: &Bytes,
    ctx: &mut DecodeCtx<'_>,
    max_varbinds: usize,
    partial: &mut Partial,
) -> Result<Message, Inner> {
    let mut top = Cursor::new(data);
    let msg_t = top.expect(tag::SEQUENCE, ctx)?;
    top.finish(ctx, true)?;
    let mut cur = msg_t.enter(data);
    let ver_t = cur.expect(tag::INTEGER, ctx)?;
    let version = ber::decode_integer(ver_t.content(data), ver_t.content_start, ctx)?;
    let version = i64::try_from(version).unwrap_or(i64::MAX);
    partial.version = Some(version);
    match version {
        0 | 1 => {
            let comm_t = cur.expect(tag::OCTET_STRING, ctx)?;
            let community = slice(data, comm_t.content_start..comm_t.end);
            partial.community = Some(community.clone());
            let pdu_t = cur.read_tlv(ctx)?;
            let pdu = decode_pdu(&pdu_t, data, ctx, max_varbinds, partial)?;
            cur.finish(ctx, false)?;
            let features = features_of(&msg_t, Some(&pdu_t), Some(&pdu), data);
            Ok(Message::Community(CommunityMessage {
                version: if version == 0 {
                    Version::V1
                } else {
                    Version::V2c
                },
                community,
                pdu,
                features,
            }))
        }
        3 => {
            let gd_t = cur.expect(tag::SEQUENCE, ctx)?;
            let mut gd = gd_t.enter(data);
            let (msg_id, mid_t) = read_i32(&mut gd, ctx)?;
            let (msg_max_size, mms_t) = read_i32(&mut gd, ctx)?;
            if msg_max_size < 484 {
                ctx.note(
                    AnomalyKind::MsgMaxSizeTooSmall,
                    mms_t.start,
                    ber::Tolerance::Accept,
                )?;
            }
            let strict = ctx.opts.v3.clone();
            let flags_t = gd.expect(tag::OCTET_STRING, ctx)?;
            let fl = flags_t.content(data);
            if fl.len() != 1 {
                let tolerance = if strict.exact_msg_flags {
                    ber::Tolerance::Reject
                } else {
                    ber::Tolerance::Accept
                };
                ctx.note(AnomalyKind::InvalidMsgFlags, flags_t.start, tolerance)?;
            }
            let flags = fl.first().copied().unwrap_or(0);
            let (security_model, _) = read_i32(&mut gd, ctx)?;
            if strict.closed_header && !gd.is_empty() {
                ctx.note(
                    AnomalyKind::InnerTrailingBytes,
                    gd.pos(),
                    ber::Tolerance::Reject,
                )?;
            }
            gd.finish(ctx, false)?;
            let sp_t = cur.expect(tag::OCTET_STRING, ctx)?;
            let usm = if security_model == 3 {
                Some(decode_usm(&sp_t, data, ctx)?)
            } else {
                None
            };
            let bad_priv_params = usm.as_ref().is_some_and(|u| u.bad_priv_params);
            let misplaced = usm.as_ref().is_some_and(|u| u.more_follows);
            let scoped = if strict.scoped_after_security {
                let private = flags & flags::PRIV != 0;
                let readable = if misplaced || bad_priv_params {
                    None
                } else {
                    cur.read_tlv(ctx).ok()
                };
                match readable {
                    Some(t) if t.tag == tag::OCTET_STRING && private => {
                        ScopedData::Encrypted(slice(data, t.content_start..t.end))
                    }
                    Some(t) if t.tag == tag::SEQUENCE && !private => {
                        match decode_scoped_inner(&t, data, ctx, max_varbinds, partial) {
                            Ok(s) => ScopedData::Plain(s),
                            Err(_) => ScopedData::Unreadable,
                        }
                    }
                    _ => ScopedData::Unreadable,
                }
            } else {
                let data_t = cur.read_tlv(ctx)?;
                match data_t.tag {
                    tag::OCTET_STRING => {
                        ScopedData::Encrypted(slice(data, data_t.content_start..data_t.end))
                    }
                    tag::SEQUENCE => ScopedData::Plain(decode_scoped_inner(
                        &data_t,
                        data,
                        ctx,
                        max_varbinds,
                        partial,
                    )?),
                    found => {
                        return Err(Inner::Ber(BerError::UnexpectedTag {
                            offset: data_t.start,
                            found,
                        }));
                    }
                }
            };
            if !matches!(scoped, ScopedData::Unreadable) {
                cur.finish(ctx, false)?;
            }
            let pdu = match &scoped {
                ScopedData::Plain(s) => Some(&s.pdu),
                ScopedData::Encrypted(_) | ScopedData::Unreadable => None,
            };
            let features = features_of(&msg_t, None, pdu, data);
            let unreadable = if matches!(scoped, ScopedData::Unreadable) {
                UnreadScoped {
                    pdu_tag: partial.pdu_tag,
                    request_id: partial.request_id.zip(partial.request_id_raw.clone()),
                }
            } else {
                UnreadScoped::default()
            };
            Ok(Message::V3(Box::new(V3Message {
                msg_id,
                msg_id_raw: slice(data, mid_t.start..mid_t.end),
                msg_max_size,
                flags,
                security_model,
                usm: usm.map(|u| u.params),
                bad_priv_params,
                security_params_raw: slice(data, sp_t.content_start..sp_t.end),
                data: scoped,
                features,
                unreadable,
            })))
        }
        other => Err(Inner::Version(other)),
    }
}

/// The security parameters and what was wrong with them without being fatal.
struct Usm {
    params: UsmParams,
    /// Something follows msgPrivacyParameters.
    more_follows: bool,
    /// msgPrivacyParameters could not be read.
    bad_priv_params: bool,
}

/// One OCTET STRING of the security parameters, of at most `max` octets.
fn usm_string(
    c: &mut Cursor<'_>,
    ctx: &mut DecodeCtx<'_>,
    max: Option<usize>,
) -> Result<Tlv, BerError> {
    let t = c.expect(tag::OCTET_STRING, ctx)?;
    if max.is_some_and(|max| t.content_len() > max) {
        return Err(BerError::Invalid {
            offset: t.start,
            what: "security parameter length",
        });
    }
    Ok(t)
}

/// msgAuthoritativeEngineBoots or -Time.
fn usm_integer(c: &mut Cursor<'_>, ctx: &mut DecodeCtx<'_>) -> Result<i32, BerError> {
    if !ctx.opts.v3.unsigned31_boots_and_time {
        return read_i32(c, ctx).map(|(v, _)| v);
    }
    let t = c.expect(tag::INTEGER, ctx)?;
    let v = ber::decode_integer(t.content(c.data()), t.content_start, ctx)?;
    // The low 32 bits, unsigned.
    let low = u32::try_from(v & 0xFFFF_FFFF).unwrap_or(u32::MAX);
    i32::try_from(low).map_err(|_| BerError::Invalid {
        offset: t.start,
        what: "engine boots or time",
    })
}

fn decode_usm(sp_t: &Tlv, data: &Bytes, ctx: &mut DecodeCtx<'_>) -> Result<Usm, BerError> {
    let strict = ctx.opts.v3.clone();
    let mut outer = sp_t.enter(data);
    let seq = outer.expect(tag::SEQUENCE, ctx)?;
    let mut more_follows = !outer.is_empty();
    outer.finish(ctx, false)?;
    let mut c = seq.enter(data);
    let eid = usm_string(&mut c, ctx, strict.max_engine_id)?;
    let boots = usm_integer(&mut c, ctx)?;
    let time = usm_integer(&mut c, ctx)?;
    let user = usm_string(&mut c, ctx, strict.max_user_name)?;
    let auth = usm_string(&mut c, ctx, strict.max_auth_params)?;
    let mut params = UsmParams {
        engine_id: slice(data, eid.content_start..eid.end),
        boots,
        time,
        user: slice(data, user.content_start..user.end),
        auth_params: slice(data, auth.content_start..auth.end),
        priv_params: Bytes::new(),
        auth_params_range: auth.content_start..auth.end,
    };
    let privp = match usm_string(&mut c, ctx, strict.max_priv_params) {
        Ok(t) => t,
        Err(_) if strict.bad_priv_params_are_decryption_errors => {
            return Ok(Usm {
                params,
                more_follows: false,
                bad_priv_params: true,
            });
        }
        Err(e) => return Err(e),
    };
    params.priv_params = slice(data, privp.content_start..privp.end);
    more_follows |= !c.is_empty();
    c.finish(ctx, false)?;
    Ok(Usm {
        params,
        more_follows,
        bad_priv_params: false,
    })
}

fn decode_scoped_inner(
    seq: &Tlv,
    data: &Bytes,
    ctx: &mut DecodeCtx<'_>,
    max_varbinds: usize,
    partial: &mut Partial,
) -> Result<ScopedPdu, BerError> {
    let strict = ctx.opts.v3.clone();
    let mut c = seq.enter(data);
    let ce = context_string(&mut c, ctx, &strict.context_string_tags)?;
    let cn = context_string(&mut c, ctx, &strict.context_string_tags)?;
    for (t, max) in [
        (&ce, strict.max_context_engine_id),
        (&cn, strict.max_context_name),
    ] {
        if max.is_some_and(|max| t.content_len() > max) {
            return Err(BerError::Invalid {
                offset: t.start,
                what: "context length",
            });
        }
    }
    let pdu_t = c.read_tlv(ctx)?;
    let pdu = decode_pdu(&pdu_t, data, ctx, max_varbinds, partial)?;
    c.finish(ctx, false)?;
    Ok(ScopedPdu {
        context_engine_id: slice(data, ce.content_start..ce.end),
        context_name: slice(data, cn.content_start..cn.end),
        pdu,
    })
}

/// contextEngineID or contextName: an OCTET STRING, or a type the persona also accepts.
fn context_string(
    c: &mut Cursor<'_>,
    ctx: &mut DecodeCtx<'_>,
    also: &[u8],
) -> Result<Tlv, BerError> {
    match c.peek_tag() {
        Some(t) if also.contains(&t) => c.read_tlv(ctx),
        _ => c.expect(tag::OCTET_STRING, ctx),
    }
}

/// Decodes a decrypted ScopedPDU. Decrypted plaintext may carry padding after the
/// SEQUENCE (DES block padding), which is not an anomaly.
pub fn decode_scoped_pdu(
    plaintext: &Bytes,
    opts: &DecodeOptions,
    max_varbinds: usize,
) -> (Result<ScopedPdu, BerError>, Vec<ber::Anomaly>, Partial) {
    let mut ctx = DecodeCtx::new(opts);
    let mut partial = Partial::default();
    let mut top = Cursor::new(plaintext);
    let r = top
        .expect(tag::SEQUENCE, &mut ctx)
        .and_then(|seq| decode_scoped_inner(&seq, plaintext, &mut ctx, max_varbinds, &mut partial));
    (r, ctx.anomalies, partial)
}

// ---------------------------------------------------------------------------------------------
// Encoding
// ---------------------------------------------------------------------------------------------

/// Length forms per structure level (persona data).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LengthRules {
    /// The outer message SEQUENCE.
    pub message: LengthForm,
    /// The PDU.
    pub pdu: LengthForm,
    /// The variable-bindings SEQUENCE.
    pub varbind_list: LengthForm,
    /// Each VarBind SEQUENCE.
    pub varbind: LengthForm,
    /// Header fields (version, community, request-id, error fields, names).
    pub field: LengthForm,
    /// v3 msgGlobalData SEQUENCE.
    pub v3_global_data: LengthForm,
    /// v3 msgSecurityParameters OCTET STRING and the USM SEQUENCE inside it.
    pub v3_security_parameters: LengthForm,
    /// v3 ScopedPDU SEQUENCE and the encryptedPDU OCTET STRING.
    pub v3_scoped_pdu: LengthForm,
}

/// Integer forms per field (persona data).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IntegerRules {
    /// msgVersion / version.
    pub version: IntegerForm,
    /// request-id when re-encoded.
    pub request_id: IntegerForm,
    /// error-status and error-index.
    pub error_fields: IntegerForm,
    /// v3 msgID, msgMaxSize, msgSecurityModel.
    pub v3_header: IntegerForm,
    /// USM engine boots and time.
    pub usm: IntegerForm,
}

/// Encodes an INTEGER element.
pub fn int_tlv(v: i64, form: IntegerForm, len: LengthForm) -> Vec<u8> {
    ber::tlv(tag::INTEGER, &ber::encode_signed(v, form), len)
}

/// Encodes a VarBind from already-encoded name and value elements.
pub fn varbind_tlv(name_tlv: &[u8], value_tlv: &[u8], form: LengthForm) -> Vec<u8> {
    let mut content = Vec::with_capacity(name_tlv.len() + value_tlv.len());
    content.extend_from_slice(name_tlv);
    content.extend_from_slice(value_tlv);
    ber::tlv(tag::SEQUENCE, &content, form)
}

/// Encodes a standard PDU from pre-encoded fields.
pub fn pdu_tlv(
    pdu_tag: u8,
    request_id_tlv: &[u8],
    error_status_tlv: &[u8],
    error_index_tlv: &[u8],
    varbinds: &[Vec<u8>],
    rules: &LengthRules,
) -> Vec<u8> {
    let vb_total: usize = varbinds.iter().map(Vec::len).sum();
    let mut list = Vec::with_capacity(vb_total);
    for v in varbinds {
        list.extend_from_slice(v);
    }
    let mut content = Vec::with_capacity(
        request_id_tlv.len() + error_status_tlv.len() + error_index_tlv.len() + vb_total + 8,
    );
    content.extend_from_slice(request_id_tlv);
    content.extend_from_slice(error_status_tlv);
    content.extend_from_slice(error_index_tlv);
    ber::push_tlv(&mut content, tag::SEQUENCE, &list, rules.varbind_list);
    ber::tlv(pdu_tag, &content, rules.pdu)
}

/// Size of a PDU built by [`pdu_tlv`] whose varbind elements total `vb_total` octets.
pub fn pdu_len(header_fields_len: usize, vb_total: usize, rules: &LengthRules) -> usize {
    let list = ber::framed_len(vb_total, rules.varbind_list);
    ber::framed_len(header_fields_len + list, rules.pdu)
}

/// Encodes a v1/v2c message.
pub fn community_message(
    version_tlv: &[u8],
    community: &[u8],
    pdu: &[u8],
    rules: &LengthRules,
) -> Vec<u8> {
    let mut content = Vec::with_capacity(version_tlv.len() + community.len() + pdu.len() + 4);
    content.extend_from_slice(version_tlv);
    ber::push_tlv(&mut content, tag::OCTET_STRING, community, rules.field);
    content.extend_from_slice(pdu);
    ber::tlv(tag::SEQUENCE, &content, rules.message)
}

/// Size of a v1/v2c message carrying a PDU of `pdu_len` octets.
pub fn community_message_len(
    version_tlv_len: usize,
    community_len: usize,
    pdu_len: usize,
    rules: &LengthRules,
) -> usize {
    ber::framed_len(
        version_tlv_len + ber::framed_len(community_len, rules.field) + pdu_len,
        rules.message,
    )
}

/// Encodes a USM security parameters SEQUENCE (without the outer OCTET STRING).
/// Returns the bytes and the offset of the authentication parameters' content within them.
pub fn usm_params_tlv(p: &UsmParams, ints: &IntegerRules, rules: &LengthRules) -> (Vec<u8>, usize) {
    let mut content = Vec::new();
    ber::push_tlv(&mut content, tag::OCTET_STRING, &p.engine_id, rules.field);
    content.extend_from_slice(&int_tlv(i64::from(p.boots), ints.usm, rules.field));
    content.extend_from_slice(&int_tlv(i64::from(p.time), ints.usm, rules.field));
    ber::push_tlv(&mut content, tag::OCTET_STRING, &p.user, rules.field);
    content.push(tag::OCTET_STRING);
    ber::push_length(&mut content, p.auth_params.len(), rules.field);
    let auth_off_in_content = content.len();
    content.extend_from_slice(&p.auth_params);
    ber::push_tlv(&mut content, tag::OCTET_STRING, &p.priv_params, rules.field);
    let mut out = Vec::with_capacity(content.len() + 4);
    out.push(tag::SEQUENCE);
    ber::push_length(&mut out, content.len(), rules.v3_security_parameters);
    let header = out.len();
    out.extend_from_slice(&content);
    (out, header + auth_off_in_content)
}

/// Parts of an outgoing v3 message.
#[derive(Clone, Debug)]
pub struct V3Out<'a> {
    /// msgID element (pre-encoded, so it can be echoed verbatim).
    pub msg_id_tlv: &'a [u8],
    /// msgMaxSize.
    pub msg_max_size: i64,
    /// msgFlags octet.
    pub flags: u8,
    /// USM parameters (auth params are written as given; the caller fills the digest later).
    pub usm: &'a UsmParams,
    /// Either a plaintext ScopedPDU element or encryptedPDU content.
    pub data: V3Data<'a>,
}

/// Scoped data of an outgoing v3 message.
#[derive(Clone, Debug)]
pub enum V3Data<'a> {
    /// A complete ScopedPDU element.
    Plain(&'a [u8]),
    /// Ciphertext (wrapped in an OCTET STRING).
    Encrypted(&'a [u8]),
}

/// Encodes a v3 message. Returns the bytes and the absolute offset of the authentication
/// parameters' content (for writing the digest).
pub fn v3_message(out: &V3Out<'_>, ints: &IntegerRules, rules: &LengthRules) -> (Vec<u8>, usize) {
    let mut gd = Vec::new();
    gd.extend_from_slice(out.msg_id_tlv);
    gd.extend_from_slice(&int_tlv(out.msg_max_size, ints.v3_header, rules.field));
    ber::push_tlv(&mut gd, tag::OCTET_STRING, &[out.flags], rules.field);
    gd.extend_from_slice(&int_tlv(3, ints.v3_header, rules.field));

    let (usm, auth_off_in_usm) = usm_params_tlv(out.usm, ints, rules);

    let mut content = Vec::new();
    content.extend_from_slice(&int_tlv(3, ints.version, rules.field));
    ber::push_tlv(&mut content, tag::SEQUENCE, &gd, rules.v3_global_data);
    content.push(tag::OCTET_STRING);
    ber::push_length(&mut content, usm.len(), rules.v3_security_parameters);
    let usm_off_in_content = content.len();
    content.extend_from_slice(&usm);
    match out.data {
        V3Data::Plain(b) => content.extend_from_slice(b),
        V3Data::Encrypted(b) => {
            ber::push_tlv(&mut content, tag::OCTET_STRING, b, rules.v3_scoped_pdu)
        }
    }
    let mut msg = Vec::with_capacity(content.len() + 4);
    msg.push(tag::SEQUENCE);
    ber::push_length(&mut msg, content.len(), rules.message);
    let header = msg.len();
    msg.extend_from_slice(&content);
    (msg, header + usm_off_in_content + auth_off_in_usm)
}

/// Encodes a ScopedPDU element.
pub fn scoped_pdu_tlv(
    context_engine_id: &[u8],
    context_name: &[u8],
    pdu: &[u8],
    rules: &LengthRules,
) -> Vec<u8> {
    let mut content =
        Vec::with_capacity(context_engine_id.len() + context_name.len() + pdu.len() + 6);
    ber::push_tlv(
        &mut content,
        tag::OCTET_STRING,
        context_engine_id,
        rules.field,
    );
    ber::push_tlv(&mut content, tag::OCTET_STRING, context_name, rules.field);
    content.extend_from_slice(pdu);
    ber::tlv(tag::SEQUENCE, &content, rules.v3_scoped_pdu)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A v2c GetRequest for sysDescr.0, community "public", request-id 1 (hand-assembled from
    /// RFC 3416/3417 structure).
    pub(crate) const GET_SYSDESCR: &[u8] = &[
        0x30, 0x26, 0x02, 0x01, 0x01, 0x04, 0x06, b'p', b'u', b'b', b'l', b'i', b'c', 0xA0, 0x19,
        0x02, 0x01, 0x01, 0x02, 0x01, 0x00, 0x02, 0x01, 0x00, 0x30, 0x0E, 0x30, 0x0C, 0x06, 0x08,
        0x2B, 0x06, 0x01, 0x02, 0x01, 0x01, 0x01, 0x00, 0x05, 0x00,
    ];

    #[test]
    fn decodes_v2c_get() {
        let data = Bytes::from_static(GET_SYSDESCR);
        let d = decode_message(&data, &DecodeOptions::strict(), 64);
        let Ok(Message::Community(m)) = d.result else {
            panic!("{:?}", d.result)
        };
        assert_eq!(m.version, Version::V2c);
        assert_eq!(&m.community[..], b"public");
        let AnyPdu::Standard(p) = m.pdu else { panic!() };
        assert_eq!(p.pdu_type, PduType::Get);
        assert_eq!(p.request_id, 1);
        assert_eq!(p.varbinds.len(), 1);
        assert_eq!(p.varbinds[0].name.to_string(), "1.3.6.1.2.1.1.1.0");
        assert_eq!(&p.varbinds[0].value_raw[..], &[0x05, 0x00]);
        assert!(d.anomalies.is_empty());
    }
}
