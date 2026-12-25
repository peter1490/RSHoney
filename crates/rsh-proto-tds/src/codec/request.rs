//! Client requests after login: SQL batch, remote procedure call, transaction manager
//! request, federated authentication token.

use serde::{Deserialize, Serialize};

use super::types::{
    RawValue, TypeInfo, ValueContext, encode_type_info, encode_value, parse_type_info, parse_value,
    render_value,
};
use super::{CodecError, Cursor, ucs2};

/// `ALL_HEADERS` header types.
pub mod header_type {
    /// Query notifications.
    pub const QUERY_NOTIFICATIONS: u16 = 0x0001;
    /// Transaction descriptor.
    pub const TRANSACTION_DESCRIPTOR: u16 = 0x0002;
    /// Trace activity.
    pub const TRACE_ACTIVITY: u16 = 0x0003;
}

/// Well-known procedure identifiers (used instead of a name).
pub fn proc_name_for_id(id: u16) -> Option<&'static str> {
    Some(match id {
        1 => "sp_cursor",
        2 => "sp_cursoropen",
        3 => "sp_cursorprepare",
        4 => "sp_cursorexecute",
        5 => "sp_cursorprepexec",
        6 => "sp_cursorunprepare",
        7 => "sp_cursorfetch",
        8 => "sp_cursoroption",
        9 => "sp_cursorclose",
        10 => "sp_executesql",
        11 => "sp_prepare",
        12 => "sp_execute",
        13 => "sp_prepexec",
        14 => "sp_prepexecrpc",
        15 => "sp_unprepare",
        _ => return None,
    })
}

/// One `ALL_HEADERS` entry.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StreamHeader {
    /// Header type.
    pub ty: u16,
    /// Header data.
    #[serde(with = "super::hex_bytes")]
    pub data: Vec<u8>,
}

/// The `ALL_HEADERS` prefix of requests from 7.2 on.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AllHeaders {
    /// Total length field.
    pub total_len: u32,
    /// Headers in order.
    pub headers: Vec<StreamHeader>,
}

impl AllHeaders {
    /// Transaction descriptor and outstanding request count.
    pub fn transaction(&self) -> Option<(u64, u32)> {
        let h = self
            .headers
            .iter()
            .find(|h| h.ty == header_type::TRANSACTION_DESCRIPTOR)?;
        let mut c = Cursor::new(&h.data);
        Some((c.u64_le().ok()?, c.u32_le().ok()?))
    }

    /// Encodes the headers.
    pub fn encode(headers: &[StreamHeader]) -> Vec<u8> {
        let mut body = Vec::new();
        for h in headers {
            let len = u32::try_from(h.data.len() + 6).unwrap_or(u32::MAX);
            body.extend_from_slice(&len.to_le_bytes());
            body.extend_from_slice(&h.ty.to_le_bytes());
            body.extend_from_slice(&h.data);
        }
        let total = u32::try_from(body.len() + 4).unwrap_or(u32::MAX);
        let mut out = total.to_le_bytes().to_vec();
        out.extend_from_slice(&body);
        out
    }

    /// A transaction-descriptor header.
    pub fn transaction_header(descriptor: u64, outstanding: u32) -> StreamHeader {
        let mut data = descriptor.to_le_bytes().to_vec();
        data.extend_from_slice(&outstanding.to_le_bytes());
        StreamHeader {
            ty: header_type::TRANSACTION_DESCRIPTOR,
            data,
        }
    }
}

/// Parses `ALL_HEADERS` with at most `max_headers` entries.
pub(crate) fn parse_all_headers(
    c: &mut Cursor<'_>,
    max_headers: usize,
) -> Result<AllHeaders, CodecError> {
    let at = c.pos();
    let total_len = c.u32_le()?;
    let body_len = usize::try_from(total_len)
        .ok()
        .and_then(|t| t.checked_sub(4))
        .ok_or_else(|| CodecError::invalid(at, format!("ALL_HEADERS length {total_len}")))?;
    let body = c.take(body_len)?;
    let mut b = Cursor::new(body);
    let mut headers = Vec::new();
    while !b.is_empty() {
        if headers.len() >= max_headers {
            return Err(CodecError::Limit(format!(
                "more than {max_headers} headers"
            )));
        }
        let hat = b.pos();
        let len = b.u32_le()?;
        let data_len = usize::try_from(len)
            .ok()
            .and_then(|l| l.checked_sub(6))
            .ok_or_else(|| CodecError::invalid(at + 4 + hat, format!("header length {len}")))?;
        let ty = b.u16_le()?;
        let data = b.take(data_len)?.to_vec();
        headers.push(StreamHeader { ty, data });
    }
    Ok(AllHeaders { total_len, headers })
}

/// A SQL batch.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SqlBatch {
    /// `ALL_HEADERS`, when the protocol version has them.
    pub headers: Option<AllHeaders>,
    /// The text as sent (UTF-16LE).
    #[serde(with = "super::hex_bytes")]
    pub text_raw: Vec<u8>,
    /// The text, lossily decoded.
    pub text: String,
}

/// Parses a SQL batch payload.
pub fn parse_sql_batch(
    payload: &[u8],
    with_headers: bool,
    max_headers: usize,
) -> Result<SqlBatch, CodecError> {
    let mut c = Cursor::new(payload);
    let headers = if with_headers {
        Some(parse_all_headers(&mut c, max_headers)?)
    } else {
        None
    };
    let text_raw = c.rest().to_vec();
    Ok(SqlBatch {
        headers,
        text: ucs2::decode_lossy(&text_raw),
        text_raw,
    })
}

/// Encodes a SQL batch payload.
pub fn encode_sql_batch(headers: Option<&[StreamHeader]>, text: &str) -> Vec<u8> {
    let mut out = headers.map(AllHeaders::encode).unwrap_or_default();
    out.extend_from_slice(&ucs2::encode(text));
    out
}

/// How a remote procedure call names its procedure.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "by", rename_all = "snake_case")]
pub enum ProcRef {
    /// By name.
    Name {
        /// Procedure name.
        name: String,
    },
    /// By well-known identifier.
    Id {
        /// Identifier.
        id: u16,
    },
}

impl ProcRef {
    /// Name of the procedure (well-known names for identifiers, `#<id>` otherwise).
    pub fn display_name(&self) -> String {
        match self {
            ProcRef::Name { name } => name.clone(),
            ProcRef::Id { id } => proc_name_for_id(*id)
                .map(str::to_owned)
                .unwrap_or_else(|| format!("#{id}")),
        }
    }
}

/// One parameter of a call.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RpcParam {
    /// Name (may be empty).
    pub name: String,
    /// Status flags (by-reference, default value, encrypted).
    pub status: u8,
    /// Type.
    pub type_info: TypeInfo,
    /// Value.
    pub value: RawValue,
}

impl RpcParam {
    /// Readable value (text decoded, integers printed, otherwise hexadecimal).
    pub fn rendered(&self) -> Option<String> {
        render_value(&self.type_info, &self.value)
    }
}

/// One procedure call in an RPC request.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RpcCall {
    /// Procedure.
    pub proc: ProcRef,
    /// Option flags.
    pub option_flags: u16,
    /// Parameters decoded.
    pub params: Vec<RpcParam>,
    /// All parameters were decoded (otherwise the rest is in [`RpcRequest::unparsed`]).
    pub complete: bool,
}

/// An RPC parameter of a data type the parser does not know.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnknownType {
    /// Its position in the call, counted from one.
    pub parameter: usize,
    /// Its name as sent.
    pub name: String,
    /// The data type byte.
    pub data_type: u8,
}

/// A remote procedure call request (possibly several calls).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RpcRequest {
    /// `ALL_HEADERS`.
    pub headers: Option<AllHeaders>,
    /// Calls in order.
    pub calls: Vec<RpcCall>,
    /// Bytes from the first item the codec could not decode.
    #[serde(with = "super::hex_bytes")]
    pub unparsed: Vec<u8>,
    /// Why decoding stopped early.
    pub stop_reason: Option<String>,
    /// The parameter whose data type the parser does not know, if that is why it stopped.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unknown_type: Option<UnknownType>,
}

/// Limits for RPC parsing.
#[derive(Clone, Copy, Debug)]
pub struct RpcLimits {
    /// Calls per request.
    pub max_calls: usize,
    /// Parameters per call.
    pub max_params: usize,
    /// Bytes per value.
    pub max_value: usize,
    /// `ALL_HEADERS` entries.
    pub max_headers: usize,
}

/// Reads the head of the parameter after the decoded ones again: its name and type byte.
fn unknown_type_at(payload: &[u8], call: &RpcCall, param_start: usize) -> Option<UnknownType> {
    let mut c = Cursor::new(payload.get(param_start..)?);
    let limits = RpcLimits {
        max_calls: 1,
        max_params: call.params.len(),
        max_headers: 0,
        max_value: payload.len(),
    };
    for _ in 0..limits.max_params {
        let n = usize::from(c.u8().ok()?);
        c.take(n * 2 + 1).ok()?;
        let type_info = parse_type_info(&mut c).ok()?;
        parse_value(&mut c, &type_info, ValueContext::Param, limits.max_value).ok()?;
    }
    let n = usize::from(c.u8().ok()?);
    let name = ucs2::decode_lossy(c.take(n * 2).ok()?);
    let _status = c.u8().ok()?;
    Some(UnknownType {
        parameter: call.params.len().checked_add(1)?,
        name,
        data_type: c.u8().ok()?,
    })
}

fn rpc_call(c: &mut Cursor<'_>, limits: RpcLimits, call: &mut RpcCall) -> Result<(), CodecError> {
    while let Some(b) = c.peek_u8() {
        if b == 0xFF || b == 0x80 || b == 0xFE {
            break;
        }
        if call.params.len() >= limits.max_params {
            return Err(CodecError::Limit(format!(
                "more than {} parameters",
                limits.max_params
            )));
        }
        let n = usize::from(c.u8()?);
        let name = ucs2::decode_lossy(c.take(n * 2)?);
        let status = c.u8()?;
        let type_info = parse_type_info(c)?;
        let value = parse_value(c, &type_info, ValueContext::Param, limits.max_value)?;
        call.params.push(RpcParam {
            name,
            status,
            type_info,
            value,
        });
    }
    Ok(())
}

/// Parses an RPC payload. Never fails on the body: what cannot be decoded is kept raw.
pub fn parse_rpc(
    payload: &[u8],
    with_headers: bool,
    limits: RpcLimits,
) -> Result<RpcRequest, CodecError> {
    let mut c = Cursor::new(payload);
    let headers = if with_headers {
        Some(parse_all_headers(&mut c, limits.max_headers)?)
    } else {
        None
    };
    let mut req = RpcRequest {
        headers,
        calls: Vec::new(),
        unparsed: Vec::new(),
        stop_reason: None,
        unknown_type: None,
    };
    while !c.is_empty() {
        if req.calls.len() >= limits.max_calls {
            req.stop_reason = Some(format!("more than {} calls", limits.max_calls));
            req.unparsed = c.rest().to_vec();
            break;
        }
        let start = c.pos();
        let head = (|| -> Result<(ProcRef, u16), CodecError> {
            let n = c.u16_le()?;
            let proc = if n == 0xFFFF {
                ProcRef::Id { id: c.u16_le()? }
            } else {
                ProcRef::Name {
                    name: ucs2::decode_lossy(c.take(usize::from(n) * 2)?),
                }
            };
            Ok((proc, c.u16_le()?))
        })();
        let (proc, option_flags) = match head {
            Ok(h) => h,
            Err(e) => {
                req.stop_reason = Some(e.to_string());
                req.unparsed = payload.get(start..).unwrap_or(&[]).to_vec();
                break;
            }
        };
        let mut call = RpcCall {
            proc,
            option_flags,
            params: Vec::new(),
            complete: true,
        };
        let param_start = c.pos();
        let mut probe = c.clone();
        match rpc_call(&mut probe, limits, &mut call) {
            Ok(()) => c = probe,
            Err(e) => {
                call.complete = false;
                if matches!(e, CodecError::Unsupported { .. }) {
                    req.unknown_type = unknown_type_at(payload, &call, param_start);
                }
                req.stop_reason = Some(e.to_string());
                // Keep what was decoded; the undecodable remainder stays raw.
                let decoded_up_to = param_start;
                let _ = decoded_up_to;
                req.unparsed = payload
                    .get(probe.pos().min(payload.len())..)
                    .unwrap_or(&[])
                    .to_vec();
                req.calls.push(call);
                break;
            }
        }
        req.calls.push(call);
        // Batch separator between calls.
        if let Some(b) = c.peek_u8()
            && (b == 0xFF || b == 0x80 || b == 0xFE)
        {
            let _ = c.u8();
        }
    }
    Ok(req)
}

/// Encodes one call (for tests and clients).
pub fn encode_rpc_call(
    proc: &ProcRef,
    option_flags: u16,
    params: &[RpcParam],
) -> Result<Vec<u8>, CodecError> {
    let mut out = Vec::new();
    match proc {
        ProcRef::Id { id } => {
            out.extend_from_slice(&0xFFFFu16.to_le_bytes());
            out.extend_from_slice(&id.to_le_bytes());
        }
        ProcRef::Name { name } => {
            let n = u16::try_from(ucs2::units(name))
                .ok()
                .filter(|&n| n != 0xFFFF)
                .ok_or_else(|| CodecError::Limit("procedure name too long".into()))?;
            out.extend_from_slice(&n.to_le_bytes());
            out.extend_from_slice(&ucs2::encode(name));
        }
    }
    out.extend_from_slice(&option_flags.to_le_bytes());
    for p in params {
        let n = u8::try_from(ucs2::units(&p.name))
            .map_err(|_| CodecError::Limit("parameter name too long".into()))?;
        out.push(n);
        out.extend_from_slice(&ucs2::encode(&p.name));
        out.push(p.status);
        encode_type_info(&p.type_info, &mut out)?;
        encode_value(&p.type_info, &p.value, ValueContext::Param, &mut out)?;
    }
    Ok(out)
}

/// Transaction manager request types.
pub mod tm {
    #![allow(missing_docs)]
    pub const GET_DTC_ADDRESS: u16 = 0;
    pub const PROPAGATE_XACT: u16 = 1;
    pub const BEGIN_XACT: u16 = 5;
    pub const PROMOTE_XACT: u16 = 6;
    pub const COMMIT_XACT: u16 = 7;
    pub const ROLLBACK_XACT: u16 = 8;
    pub const SAVE_XACT: u16 = 9;
}

/// A transaction manager request.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransactionManagerRequest {
    /// `ALL_HEADERS`.
    pub headers: Option<AllHeaders>,
    /// Request type ([`tm`]).
    pub request_type: u16,
    /// Request payload after the type.
    #[serde(with = "super::hex_bytes")]
    pub data: Vec<u8>,
}

/// Parses a transaction manager request.
pub fn parse_transaction_manager(
    payload: &[u8],
    with_headers: bool,
    max_headers: usize,
) -> Result<TransactionManagerRequest, CodecError> {
    let mut c = Cursor::new(payload);
    let headers = if with_headers {
        Some(parse_all_headers(&mut c, max_headers)?)
    } else {
        None
    };
    let request_type = c.u16_le()?;
    Ok(TransactionManagerRequest {
        headers,
        request_type,
        data: c.rest().to_vec(),
    })
}

/// A federated authentication token message.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FedAuthToken {
    /// The token bytes.
    #[serde(with = "super::hex_bytes")]
    pub token: Vec<u8>,
    /// Nonce after the token, if any.
    #[serde(with = "super::hex_bytes")]
    pub nonce: Vec<u8>,
}

/// Parses a federated authentication token message (data length, token length, token,
/// optional nonce).
pub fn parse_fed_auth_token(payload: &[u8]) -> Result<FedAuthToken, CodecError> {
    let mut c = Cursor::new(payload);
    let data_len = usize::try_from(c.u32_le()?).unwrap_or(usize::MAX);
    let body = c.take(data_len)?;
    let mut b = Cursor::new(body);
    let tlen = usize::try_from(b.u32_le()?).unwrap_or(usize::MAX);
    let token = b.take(tlen)?.to_vec();
    Ok(FedAuthToken {
        token,
        nonce: b.rest().to_vec(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::codec::types::code;

    fn limits() -> RpcLimits {
        RpcLimits {
            max_calls: 8,
            max_params: 16,
            max_value: 1 << 16,
            max_headers: 4,
        }
    }

    #[test]
    fn batch_with_transaction_header() {
        let h = AllHeaders::transaction_header(7, 1);
        let p = encode_sql_batch(Some(&[h]), "select 1");
        assert_eq!(&p[..4], &[22, 0, 0, 0]);
        let b = parse_sql_batch(&p, true, 4).expect("parses");
        assert_eq!(b.text, "select 1");
        assert_eq!(b.headers.and_then(|h| h.transaction()), Some((7, 1)));
        assert!(parse_sql_batch(&[3, 0, 0, 0], true, 4).is_err());
        assert!(parse_sql_batch(&[0xFF, 0, 0, 0], true, 4).is_err());
        let old = parse_sql_batch(&ucs2::encode("x"), false, 4).expect("parses");
        assert_eq!(old.text, "x");
    }

    #[test]
    fn rpc_round_trip_and_stops_on_unknown_type() {
        let nv = TypeInfo::ShortLen {
            ty: code::NVARCHAR,
            len: 8000,
            collation: Some([0; 5]),
        };
        let params = vec![
            RpcParam {
                name: String::new(),
                status: 0,
                type_info: nv.clone(),
                value: RawValue::new(ucs2::encode("SELECT @P1")),
            },
            RpcParam {
                name: "@P1".into(),
                status: 0,
                type_info: TypeInfo::ByteLen {
                    ty: code::INTN,
                    len: 4,
                },
                value: RawValue::new(vec![5, 0, 0, 0]),
            },
        ];
        let mut payload = AllHeaders::encode(&[AllHeaders::transaction_header(0, 1)]);
        payload.extend(encode_rpc_call(&ProcRef::Id { id: 10 }, 0, &params).expect("enc"));
        payload.push(0xFF);
        payload.extend(
            encode_rpc_call(
                &ProcRef::Name {
                    name: "sp_who".into(),
                },
                0,
                &[],
            )
            .expect("enc"),
        );
        let r = parse_rpc(&payload, true, limits()).expect("parses");
        assert_eq!(r.calls.len(), 2);
        assert_eq!(r.calls[0].proc.display_name(), "sp_executesql");
        assert_eq!(
            r.calls[0].params[0].rendered().as_deref(),
            Some("SELECT @P1")
        );
        assert_eq!(r.calls[0].params[1].rendered().as_deref(), Some("5"));
        assert_eq!(r.calls[1].proc.display_name(), "sp_who");
        assert!(r.unparsed.is_empty());

        let mut bad = encode_rpc_call(&ProcRef::Name { name: "p".into() }, 0, &[]).expect("enc");
        bad.extend_from_slice(&[0, 0, code::UDT, 1, 2, 3]);
        let r = parse_rpc(&bad, false, limits()).expect("tolerant");
        assert_eq!(r.calls.len(), 1);
        assert!(!r.calls[0].complete);
        assert!(r.stop_reason.is_some());
        assert!(!r.unparsed.is_empty());
    }

    #[test]
    fn fed_auth_token_message() {
        let mut p = 9u32.to_le_bytes().to_vec();
        p.extend_from_slice(&5u32.to_le_bytes());
        p.extend_from_slice(b"tokn!");
        let t = parse_fed_auth_token(&p).expect("parses");
        assert_eq!(t.token, b"tokn!");
        assert!(parse_fed_auth_token(&[1, 0, 0]).is_err());
    }
}
