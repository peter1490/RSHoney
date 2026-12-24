//! Response tokens: encoders for what the server sends, and a tolerant decoder.
//!
//! Field widths depend on the negotiated protocol version: from 7.2 the `DONE` row count is
//! eight bytes, message line numbers four bytes and column user types four bytes.

use serde::{Deserialize, Serialize};

use super::types::{
    ColumnDef, RawValue, TypeInfo, ValueContext, encode_column, encode_type_info, encode_value,
    parse_column, parse_type_info, parse_value,
};
use super::{CodecError, Cursor, ucs2};

/// Token identifiers.
pub mod tok {
    #![allow(missing_docs)]
    pub const ALTMETADATA: u8 = 0x88;
    pub const ALTROW: u8 = 0xD3;
    pub const COLINFO: u8 = 0xA5;
    pub const COLMETADATA: u8 = 0x81;
    pub const DATACLASSIFICATION: u8 = 0xA3;
    pub const DONE: u8 = 0xFD;
    pub const DONEPROC: u8 = 0xFE;
    pub const DONEINPROC: u8 = 0xFF;
    pub const ENVCHANGE: u8 = 0xE3;
    pub const ERROR: u8 = 0xAA;
    pub const FEATUREEXTACK: u8 = 0xAE;
    pub const FEDAUTHINFO: u8 = 0xEE;
    pub const INFO: u8 = 0xAB;
    pub const LOGINACK: u8 = 0xAD;
    pub const NBCROW: u8 = 0xD2;
    pub const ORDER: u8 = 0xA9;
    pub const RETURNSTATUS: u8 = 0x79;
    pub const RETURNVALUE: u8 = 0xAC;
    pub const ROW: u8 = 0xD1;
    pub const SESSIONSTATE: u8 = 0xE4;
    pub const SSPI: u8 = 0xED;
    pub const TABNAME: u8 = 0xA4;
}

/// `DONE` status bits.
pub mod done_status {
    #![allow(missing_docs)]
    pub const FINAL: u16 = 0x0000;
    pub const MORE: u16 = 0x0001;
    pub const ERROR: u16 = 0x0002;
    pub const INXACT: u16 = 0x0004;
    pub const COUNT: u16 = 0x0010;
    pub const ATTN: u16 = 0x0020;
    pub const SRVERROR: u16 = 0x0100;
}

/// Environment change types.
pub mod env {
    #![allow(missing_docs)]
    pub const DATABASE: u8 = 1;
    pub const LANGUAGE: u8 = 2;
    pub const CHARSET: u8 = 3;
    pub const PACKET_SIZE: u8 = 4;
    pub const SORT_LCID: u8 = 5;
    pub const SORT_FLAGS: u8 = 6;
    pub const COLLATION: u8 = 7;
    pub const BEGIN_TRAN: u8 = 8;
    pub const COMMIT_TRAN: u8 = 9;
    pub const ROLLBACK_TRAN: u8 = 10;
    pub const ENLIST_DTC: u8 = 11;
    pub const DEFECT_TRAN: u8 = 12;
    pub const MIRROR_PARTNER: u8 = 13;
    pub const PROMOTE_TRAN: u8 = 15;
    pub const TRAN_MANAGER_ADDRESS: u8 = 16;
    pub const TRAN_ENDED: u8 = 17;
    pub const RESET_ACK: u8 = 18;
    pub const USER_INSTANCE: u8 = 19;
    pub const ROUTING: u8 = 20;
}

/// Environment-change types whose values are byte strings rather than text.
pub fn env_is_binary(ty: u8) -> bool {
    matches!(ty, 7..=12 | 15..=18)
}

/// From 7.2 on, counts and user types are wide.
pub fn is_wide(tds_version: u32) -> bool {
    tds_version >= 0x7200_0000
}

/// Fields of an `INFO` or `ERROR` token.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MessageToken {
    /// Message number.
    pub number: i32,
    /// State.
    pub state: u8,
    /// Class (severity).
    pub class: u8,
    /// Text.
    pub message: String,
    /// Server name.
    pub server: String,
    /// Procedure name.
    pub procedure: String,
    /// Line number.
    pub line: i32,
}

fn len_u16(n: usize) -> Result<u16, CodecError> {
    u16::try_from(n).map_err(|_| CodecError::Limit("token longer than 65535 bytes".into()))
}

fn b_varchar(out: &mut Vec<u8>, s: &str) -> Result<(), CodecError> {
    let n = u8::try_from(ucs2::units(s))
        .map_err(|_| CodecError::Limit(format!("text over 255 characters: {:.40}", s)))?;
    out.push(n);
    out.extend_from_slice(&ucs2::encode(s));
    Ok(())
}

fn b_varbyte(out: &mut Vec<u8>, b: &[u8]) -> Result<(), CodecError> {
    out.push(u8::try_from(b.len()).map_err(|_| CodecError::Limit("byte value over 255".into()))?);
    out.extend_from_slice(b);
    Ok(())
}

/// Builds a token stream.
#[derive(Clone, Debug)]
pub struct TokenWriter {
    out: Vec<u8>,
    wide: bool,
}

impl TokenWriter {
    /// A writer for the given negotiated protocol version.
    pub fn new(tds_version: u32) -> Self {
        Self {
            out: Vec::new(),
            wide: is_wide(tds_version),
        }
    }

    /// The stream so far.
    pub fn into_bytes(self) -> Vec<u8> {
        self.out
    }

    /// Bytes written so far.
    pub fn len(&self) -> usize {
        self.out.len()
    }

    /// Nothing written yet.
    pub fn is_empty(&self) -> bool {
        self.out.is_empty()
    }

    /// Appends bytes as they are.
    pub fn raw(&mut self, b: &[u8]) {
        self.out.extend_from_slice(b);
    }

    /// `ENVCHANGE` with text values.
    pub fn env_change_text(&mut self, ty: u8, new: &str, old: &str) -> Result<(), CodecError> {
        let mut body = vec![ty];
        b_varchar(&mut body, new)?;
        b_varchar(&mut body, old)?;
        self.with_u16_len(tok::ENVCHANGE, &body)
    }

    /// `ENVCHANGE` with byte values.
    pub fn env_change_bytes(&mut self, ty: u8, new: &[u8], old: &[u8]) -> Result<(), CodecError> {
        let mut body = vec![ty];
        b_varbyte(&mut body, new)?;
        b_varbyte(&mut body, old)?;
        self.with_u16_len(tok::ENVCHANGE, &body)
    }

    fn with_u16_len(&mut self, token: u8, body: &[u8]) -> Result<(), CodecError> {
        self.out.push(token);
        self.out
            .extend_from_slice(&len_u16(body.len())?.to_le_bytes());
        self.out.extend_from_slice(body);
        Ok(())
    }

    /// `INFO` (`error == false`) or `ERROR`.
    pub fn message(&mut self, error: bool, m: &MessageToken) -> Result<(), CodecError> {
        let mut body = Vec::new();
        body.extend_from_slice(&m.number.to_le_bytes());
        body.push(m.state);
        body.push(m.class);
        let n = len_u16(ucs2::units(&m.message))?;
        body.extend_from_slice(&n.to_le_bytes());
        body.extend_from_slice(&ucs2::encode(&m.message));
        b_varchar(&mut body, &m.server)?;
        b_varchar(&mut body, &m.procedure)?;
        if self.wide {
            body.extend_from_slice(&m.line.to_le_bytes());
        } else {
            let l = u16::try_from(m.line).unwrap_or(0);
            body.extend_from_slice(&l.to_le_bytes());
        }
        self.with_u16_len(if error { tok::ERROR } else { tok::INFO }, &body)
    }

    /// `LOGINACK`. `tds_version` is written big-endian, as the protocol requires.
    pub fn login_ack(
        &mut self,
        interface: u8,
        tds_version: u32,
        prog_name: &str,
        prog_version: [u8; 4],
    ) -> Result<(), CodecError> {
        let mut body = vec![interface];
        body.extend_from_slice(&tds_version.to_be_bytes());
        b_varchar(&mut body, prog_name)?;
        body.extend_from_slice(&prog_version);
        self.with_u16_len(tok::LOGINACK, &body)
    }

    /// `DONE`, `DONEPROC` or `DONEINPROC`.
    pub fn done(&mut self, token: u8, status: u16, curcmd: u16, rowcount: u64) {
        self.out.push(token);
        self.out.extend_from_slice(&status.to_le_bytes());
        self.out.extend_from_slice(&curcmd.to_le_bytes());
        if self.wide {
            self.out.extend_from_slice(&rowcount.to_le_bytes());
        } else {
            let r = u32::try_from(rowcount).unwrap_or(u32::MAX);
            self.out.extend_from_slice(&r.to_le_bytes());
        }
    }

    /// `COLMETADATA`.
    pub fn col_metadata(&mut self, cols: &[ColumnDef]) -> Result<(), CodecError> {
        self.out.push(tok::COLMETADATA);
        let n = u16::try_from(cols.len())
            .ok()
            .filter(|&n| n != u16::MAX)
            .ok_or_else(|| CodecError::Limit("too many columns".into()))?;
        self.out.extend_from_slice(&n.to_le_bytes());
        for c in cols {
            encode_column(c, self.wide, &mut self.out)?;
        }
        Ok(())
    }

    /// `ROW` for the given columns.
    pub fn row(&mut self, cols: &[ColumnDef], values: &[RawValue]) -> Result<(), CodecError> {
        if cols.len() != values.len() {
            return Err(CodecError::Limit(format!(
                "{} values for {} columns",
                values.len(),
                cols.len()
            )));
        }
        self.out.push(tok::ROW);
        for (c, v) in cols.iter().zip(values) {
            encode_value(&c.type_info, v, ValueContext::Row, &mut self.out)?;
        }
        Ok(())
    }

    /// `RETURNSTATUS`.
    pub fn return_status(&mut self, value: i32) {
        self.out.push(tok::RETURNSTATUS);
        self.out.extend_from_slice(&value.to_le_bytes());
    }

    /// `RETURNVALUE` of an output parameter.
    pub fn return_value(
        &mut self,
        ordinal: u16,
        name: &str,
        status: u8,
        flags: u16,
        type_info: &TypeInfo,
        value: &RawValue,
    ) -> Result<(), CodecError> {
        self.out.push(tok::RETURNVALUE);
        self.out.extend_from_slice(&ordinal.to_le_bytes());
        b_varchar(&mut self.out, name)?;
        self.out.push(status);
        // The user type: two bytes before TDS 7.2.
        let width = if self.wide { 4 } else { 2 };
        self.out.extend(std::iter::repeat_n(0, width));
        self.out.extend_from_slice(&flags.to_le_bytes());
        encode_type_info(type_info, &mut self.out)?;
        encode_value(type_info, value, ValueContext::Param, &mut self.out)
    }

    /// `FEATUREEXTACK` with the given features, then the terminator.
    pub fn feature_ext_ack(&mut self, features: &[(u8, Vec<u8>)]) -> Result<(), CodecError> {
        self.out.push(tok::FEATUREEXTACK);
        for (id, data) in features {
            self.out.push(*id);
            let n = u32::try_from(data.len())
                .map_err(|_| CodecError::Limit("feature ack too long".into()))?;
            self.out.extend_from_slice(&n.to_le_bytes());
            self.out.extend_from_slice(data);
        }
        self.out.push(0xFF);
        Ok(())
    }

    /// `SSPI` carrying a server token.
    pub fn sspi(&mut self, token: &[u8]) -> Result<(), CodecError> {
        self.with_u16_len(tok::SSPI, token)
    }

    /// `FEDAUTHINFO` with an STS URL (identifier 1) and an SPN (identifier 2).
    pub fn fed_auth_info(&mut self, sts_url: &str, spn: &str) -> Result<(), CodecError> {
        let items = [(0x01u8, ucs2::encode(sts_url)), (0x02u8, ucs2::encode(spn))];
        let header_len = 4 + items.len() * 9;
        let mut body = Vec::new();
        body.extend_from_slice(&(items.len() as u32).to_le_bytes());
        let mut data = Vec::new();
        for (id, value) in &items {
            body.push(*id);
            let len = u32::try_from(value.len())
                .map_err(|_| CodecError::Limit("fedauth info too long".into()))?;
            let off = u32::try_from(header_len + data.len())
                .map_err(|_| CodecError::Limit("fedauth info too long".into()))?;
            body.extend_from_slice(&len.to_le_bytes());
            body.extend_from_slice(&off.to_le_bytes());
            data.extend_from_slice(value);
        }
        body.extend_from_slice(&data);
        self.out.push(tok::FEDAUTHINFO);
        let n = u32::try_from(body.len())
            .map_err(|_| CodecError::Limit("fedauth info too long".into()))?;
        self.out.extend_from_slice(&n.to_le_bytes());
        self.out.extend_from_slice(&body);
        Ok(())
    }
}

/// One decoded token.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Token {
    /// `ENVCHANGE`: values without their length prefix (UTF-16LE for text types).
    EnvChange {
        /// Change type.
        ty: u8,
        /// New value.
        #[serde(with = "super::hex_bytes")]
        new: Vec<u8>,
        /// Old value.
        #[serde(with = "super::hex_bytes")]
        old: Vec<u8>,
    },
    /// `INFO`.
    Info(MessageToken),
    /// `ERROR`.
    Error(MessageToken),
    /// `LOGINACK`.
    LoginAck {
        /// Interface.
        interface: u8,
        /// Protocol version.
        tds_version: u32,
        /// Program name.
        prog_name: String,
        /// Program version bytes.
        prog_version: [u8; 4],
    },
    /// `DONE`, `DONEPROC`, `DONEINPROC`.
    Done {
        /// Which of the three.
        token: u8,
        /// Status bits.
        status: u16,
        /// Current command.
        curcmd: u16,
        /// Row count.
        rowcount: u64,
    },
    /// `COLMETADATA` (`None` for the no-metadata marker).
    ColMetadata {
        /// Columns.
        columns: Option<Vec<ColumnDef>>,
    },
    /// `ROW` or `NBCROW`.
    Row {
        /// Token (`ROW` or `NBCROW`).
        token: u8,
        /// Values.
        values: Vec<RawValue>,
    },
    /// `RETURNSTATUS`.
    ReturnStatus {
        /// Value.
        value: i32,
    },
    /// `RETURNVALUE`.
    ReturnValue {
        /// Parameter ordinal.
        ordinal: u16,
        /// Parameter name.
        name: String,
        /// Status.
        status: u8,
        /// Type.
        type_info: TypeInfo,
        /// Value.
        value: RawValue,
    },
    /// `FEATUREEXTACK`.
    FeatureExtAck {
        /// Acknowledged features.
        features: Vec<(u8, Vec<u8>)>,
    },
    /// `SSPI`.
    Sspi {
        /// Server token.
        #[serde(with = "super::hex_bytes")]
        data: Vec<u8>,
    },
    /// `FEDAUTHINFO` (body kept raw).
    FedAuthInfo {
        /// Body after the length.
        #[serde(with = "super::hex_bytes")]
        data: Vec<u8>,
    },
    /// A token with a two-byte length this decoder does not model.
    Unknown {
        /// Token identifier.
        token: u8,
        /// Body after the length.
        #[serde(with = "super::hex_bytes")]
        data: Vec<u8>,
    },
}

impl Token {
    /// Text of a text-valued `ENVCHANGE` (new value).
    pub fn env_new_text(&self) -> Option<String> {
        match self {
            Token::EnvChange { ty, new, .. } if !env_is_binary(*ty) => {
                Some(ucs2::decode_lossy(new))
            }
            _ => None,
        }
    }
}

/// Result of decoding a token stream.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecodedStream {
    /// Tokens decoded, in order.
    pub tokens: Vec<Token>,
    /// Bytes that could not be decoded (from the first undecodable token on).
    #[serde(with = "super::hex_bytes")]
    pub rest: Vec<u8>,
    /// Why decoding stopped early.
    pub error: Option<String>,
}

fn read_message(c: &mut Cursor<'_>, wide: bool) -> Result<MessageToken, CodecError> {
    let number = c.i32_le()?;
    let state = c.u8()?;
    let class = c.u8()?;
    let n = usize::from(c.u16_le()?);
    let message = ucs2::decode_lossy(c.take(n * 2)?);
    let n = usize::from(c.u8()?);
    let server = ucs2::decode_lossy(c.take(n * 2)?);
    let n = usize::from(c.u8()?);
    let procedure = ucs2::decode_lossy(c.take(n * 2)?);
    let line = if wide {
        c.i32_le()?
    } else {
        i32::from(c.u16_le()?)
    };
    Ok(MessageToken {
        number,
        state,
        class,
        message,
        server,
        procedure,
        line,
    })
}

fn decode_one(
    c: &mut Cursor<'_>,
    wide: bool,
    columns: &mut Option<Vec<ColumnDef>>,
    max_value: usize,
) -> Result<Token, CodecError> {
    let at = c.pos();
    let t = c.u8()?;
    Ok(match t {
        tok::ENVCHANGE => {
            let n = usize::from(c.u16_le()?);
            let body = c.take(n)?;
            let mut b = Cursor::new(body);
            let ty = b.u8()?;
            let (new, old) = if ty == env::ROUTING {
                let n = usize::from(b.u16_le()?);
                let new = b.take(n)?.to_vec();
                let n = usize::from(b.u16_le()?);
                (new, b.take(n)?.to_vec())
            } else {
                let unit = if env_is_binary(ty) { 1 } else { 2 };
                let n = usize::from(b.u8()?) * unit;
                let new = b.take(n)?.to_vec();
                let n = usize::from(b.u8()?) * unit;
                (new, b.take(n)?.to_vec())
            };
            Token::EnvChange { ty, new, old }
        }
        tok::INFO | tok::ERROR => {
            let n = usize::from(c.u16_le()?);
            let body = c.take(n)?;
            let m = read_message(&mut Cursor::new(body), wide)?;
            if t == tok::INFO {
                Token::Info(m)
            } else {
                Token::Error(m)
            }
        }
        tok::LOGINACK => {
            let n = usize::from(c.u16_le()?);
            let body = c.take(n)?;
            let mut b = Cursor::new(body);
            let interface = b.u8()?;
            let tds_version = b.u32_be()?;
            let pn = usize::from(b.u8()?);
            let prog_name = ucs2::decode_lossy(b.take(pn * 2)?);
            let prog_version = b.array::<4>()?;
            Token::LoginAck {
                interface,
                tds_version,
                prog_name,
                prog_version,
            }
        }
        tok::DONE | tok::DONEPROC | tok::DONEINPROC => {
            let status = c.u16_le()?;
            let curcmd = c.u16_le()?;
            let rowcount = if wide {
                c.u64_le()?
            } else {
                u64::from(c.u32_le()?)
            };
            Token::Done {
                token: t,
                status,
                curcmd,
                rowcount,
            }
        }
        tok::COLMETADATA => {
            let n = c.u16_le()?;
            if n == u16::MAX {
                *columns = None;
                Token::ColMetadata { columns: None }
            } else {
                let mut cols = Vec::new();
                for _ in 0..n {
                    cols.push(parse_column(c, wide)?);
                }
                *columns = Some(cols.clone());
                Token::ColMetadata {
                    columns: Some(cols),
                }
            }
        }
        tok::ROW | tok::NBCROW => {
            let cols = columns
                .as_ref()
                .ok_or_else(|| CodecError::invalid(at, "row without column metadata"))?;
            let mut nulls = vec![false; cols.len()];
            if t == tok::NBCROW {
                let bitmap = c.take(cols.len().div_ceil(8))?;
                for (i, n) in nulls.iter_mut().enumerate() {
                    *n = bitmap.get(i / 8).is_some_and(|b| b & (1 << (i % 8)) != 0);
                }
            }
            let mut values = Vec::new();
            for (col, null) in cols.iter().zip(nulls) {
                if null {
                    values.push(RawValue::null());
                } else {
                    values.push(parse_value(
                        c,
                        &col.type_info,
                        ValueContext::Row,
                        max_value,
                    )?);
                }
            }
            Token::Row { token: t, values }
        }
        tok::RETURNSTATUS => Token::ReturnStatus { value: c.i32_le()? },
        tok::RETURNVALUE => {
            let ordinal = c.u16_le()?;
            let n = usize::from(c.u8()?);
            let name = ucs2::decode_lossy(c.take(n * 2)?);
            let status = c.u8()?;
            let _user_type = if wide {
                c.u32_le()?
            } else {
                u32::from(c.u16_le()?)
            };
            let _flags = c.u16_le()?;
            let type_info = parse_type_info(c)?;
            let value = parse_value(c, &type_info, ValueContext::Param, max_value)?;
            Token::ReturnValue {
                ordinal,
                name,
                status,
                type_info,
                value,
            }
        }
        tok::FEATUREEXTACK => {
            let mut features = Vec::new();
            loop {
                let id = c.u8()?;
                if id == 0xFF {
                    break;
                }
                if features.len() >= 64 {
                    return Err(CodecError::Limit(
                        "too many feature acknowledgements".into(),
                    ));
                }
                let n = usize::try_from(c.u32_le()?).unwrap_or(usize::MAX);
                features.push((id, c.take(n)?.to_vec()));
            }
            Token::FeatureExtAck { features }
        }
        tok::SSPI => {
            let n = usize::from(c.u16_le()?);
            Token::Sspi {
                data: c.take(n)?.to_vec(),
            }
        }
        tok::FEDAUTHINFO => {
            let n = usize::try_from(c.u32_le()?).unwrap_or(usize::MAX);
            Token::FedAuthInfo {
                data: c.take(n)?.to_vec(),
            }
        }
        other if other & 0x30 == 0x20 => {
            let n = usize::from(c.u16_le()?);
            Token::Unknown {
                token: other,
                data: c.take(n)?.to_vec(),
            }
        }
        other => {
            return Err(CodecError::Unsupported {
                offset: at,
                what: format!("token {other:#04x}"),
            });
        }
    })
}

/// Decodes a token stream token by token, handing each to `f`, without keeping them; stops at
/// the first token it cannot decode. Returns the bytes consumed and why it stopped early.
pub(crate) fn for_each_token(
    bytes: &[u8],
    tds_version: u32,
    max_value: usize,
    mut f: impl FnMut(Token),
) -> (usize, Option<String>) {
    let wide = is_wide(tds_version);
    let mut c = Cursor::new(bytes);
    let mut columns = None;
    while !c.is_empty() {
        let mut probe = c.clone();
        match decode_one(&mut probe, wide, &mut columns, max_value) {
            Ok(t) => {
                f(t);
                c = probe;
            }
            Err(e) => return (c.pos(), Some(e.to_string())),
        }
    }
    (c.pos(), None)
}

/// Each token of a stream with its byte range; `None` when the stream does not decode.
pub(crate) fn token_spans(
    bytes: &[u8],
    tds_version: u32,
) -> Option<Vec<(std::ops::Range<usize>, Token)>> {
    let wide = is_wide(tds_version);
    let mut c = Cursor::new(bytes);
    let mut columns = None;
    let mut out = Vec::new();
    while !c.is_empty() {
        let start = c.pos();
        let token = decode_one(&mut c, wide, &mut columns, usize::MAX).ok()?;
        out.push((start..c.pos(), token));
    }
    Some(out)
}

/// Decodes a token stream, stopping at the first token it cannot decode (kept in `rest`).
pub fn decode_stream(bytes: &[u8], tds_version: u32, max_tokens: usize) -> DecodedStream {
    let wide = is_wide(tds_version);
    let mut c = Cursor::new(bytes);
    let mut out = DecodedStream::default();
    let mut columns = None;
    while !c.is_empty() {
        if out.tokens.len() >= max_tokens {
            out.error = Some(format!("more than {max_tokens} tokens"));
            out.rest = c.rest().to_vec();
            break;
        }
        let start = c.pos();
        let mut probe = c.clone();
        match decode_one(&mut probe, wide, &mut columns, 64 << 20) {
            Ok(t) => {
                out.tokens.push(t);
                c = probe;
            }
            Err(e) => {
                out.error = Some(e.to_string());
                out.rest = bytes.get(start..).unwrap_or(&[]).to_vec();
                break;
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::codec::types::code;

    fn msg() -> MessageToken {
        MessageToken {
            number: 5701,
            state: 2,
            class: 0,
            message: "Changed database context to 'master'.".into(),
            server: "SRV".into(),
            procedure: String::new(),
            line: 1,
        }
    }

    #[test]
    fn known_answer_done_and_envchange() {
        let mut w = TokenWriter::new(0x7400_0004);
        w.done(tok::DONE, done_status::COUNT, 0xC1, 1);
        w.env_change_text(env::PACKET_SIZE, "4096", "4096")
            .expect("ok");
        let b = w.into_bytes();
        assert_eq!(
            &b[..13],
            &[0xFD, 0x10, 0x00, 0xC1, 0x00, 1, 0, 0, 0, 0, 0, 0, 0]
        );
        assert_eq!(&b[13..17], &[0xE3, 0x13, 0x00, 0x04]);
        let mut w = TokenWriter::new(0x7100_0001);
        w.done(tok::DONE, 0, 0, 1);
        assert_eq!(w.into_bytes().len(), 9);
    }

    #[test]
    fn round_trip_stream() {
        let cols = vec![
            ColumnDef {
                user_type: 0,
                flags: 1,
                type_info: TypeInfo::ShortLen {
                    ty: code::NVARCHAR,
                    len: 256,
                    collation: Some([9, 4, 0xD0, 0, 0x34]),
                },
                table_name: None,
                name: "name".into(),
            },
            ColumnDef {
                user_type: 0,
                flags: 0,
                type_info: TypeInfo::Fixed { ty: code::INT4 },
                table_name: None,
                name: String::new(),
            },
        ];
        for v in [0x7400_0004u32, 0x7100_0001] {
            let mut w = TokenWriter::new(v);
            w.env_change_text(env::DATABASE, "master", "").expect("ok");
            w.env_change_bytes(env::COLLATION, &[9, 4, 0xD0, 0, 0x34], &[])
                .expect("ok");
            w.message(false, &msg()).expect("ok");
            w.message(true, &msg()).expect("ok");
            w.login_ack(1, 0x7400_0004, "Prog", [15, 0, 0x08, 0x4C])
                .expect("ok");
            w.col_metadata(&cols).expect("ok");
            w.row(
                &cols,
                &[
                    RawValue::new(ucs2::encode("x")),
                    RawValue::new(vec![1, 0, 0, 0]),
                ],
            )
            .expect("ok");
            w.return_status(0);
            w.feature_ext_ack(&[(0x0A, vec![1])]).expect("ok");
            w.sspi(&[1, 2, 3]).expect("ok");
            w.fed_auth_info("https://sts.example.test/", "spn")
                .expect("ok");
            w.done(tok::DONE, 0x10, 0xC1, 1);
            let d = decode_stream(&w.into_bytes(), v, 100);
            assert_eq!(d.error, None);
            assert_eq!(d.tokens.len(), 12);
            assert_eq!(d.tokens[0].env_new_text().as_deref(), Some("master"));
            assert_eq!(d.tokens[2], Token::Info(msg()));
            match &d.tokens[4] {
                Token::LoginAck {
                    tds_version,
                    prog_name,
                    ..
                } => {
                    assert_eq!(*tds_version, 0x7400_0004);
                    assert_eq!(prog_name, "Prog");
                }
                other => panic!("{other:?}"),
            }
        }
    }

    #[test]
    fn unknown_and_truncated_tokens_are_kept() {
        let d = decode_stream(&[0xA4, 0x02, 0x00, 0xAA, 0xBB, 0x01, 0x02], 0x7400_0004, 10);
        assert_eq!(
            d.tokens,
            vec![Token::Unknown {
                token: 0xA4,
                data: vec![0xAA, 0xBB]
            }]
        );
        assert_eq!(d.rest, vec![0x01, 0x02]);
        assert!(d.error.is_some());
        let d = decode_stream(&[0xD1, 0x00], 0x7400_0004, 10);
        assert_eq!(d.rest, vec![0xD1, 0x00]);
    }
}
