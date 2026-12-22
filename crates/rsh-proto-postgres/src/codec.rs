//! PostgreSQL frontend/backend protocol (version 3) codec.
//!
//! Decoding is lossless and bounded: every frontend message becomes a [`Frontend`] value that
//! keeps the raw bytes of its strings, unknown message types are preserved as
//! [`Frontend::Unknown`], and every malformation is a typed [`CodecError`]. Encoding writes
//! backend messages exactly as given: the engine decides contents, this module only frames.

use bytes::{BufMut, BytesMut};
use serde::{Deserialize, Serialize};

/// Request code of `CancelRequest` (1234 << 16 | 5678).
pub const CANCEL_REQUEST_CODE: u32 = 80_877_102;
/// Request code of `SSLRequest` (1234 << 16 | 5679).
pub const SSL_REQUEST_CODE: u32 = 80_877_103;
/// Request code of `GSSENCRequest` (1234 << 16 | 5680).
pub const GSSENC_REQUEST_CODE: u32 = 80_877_104;

/// A malformed message.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CodecError {
    /// A field runs past the end of the message.
    InsufficientData,
    /// A string has no NUL terminator inside the message.
    InvalidString,
    /// Bytes are left after the last field, or a count or code is out of range.
    InvalidFormat,
    /// More fields than the engine limit (parameters, formats, startup options).
    TooManyFields,
    /// Startup packet options not terminated by an empty name.
    InvalidStartupLayout,
}

/// A cursor over a message body.
pub struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    /// Reads from `buf`.
    pub fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    /// Bytes not yet read.
    pub fn remaining(&self) -> usize {
        self.buf.len().saturating_sub(self.pos)
    }

    /// Reads `n` bytes.
    pub fn bytes(&mut self, n: usize) -> Result<&'a [u8], CodecError> {
        let end = self
            .pos
            .checked_add(n)
            .ok_or(CodecError::InsufficientData)?;
        let s = self
            .buf
            .get(self.pos..end)
            .ok_or(CodecError::InsufficientData)?;
        self.pos = end;
        Ok(s)
    }

    /// Reads one byte.
    pub fn u8(&mut self) -> Result<u8, CodecError> {
        Ok(*self.bytes(1)?.first().ok_or(CodecError::InsufficientData)?)
    }

    /// Reads a big-endian 16-bit integer.
    pub fn i16(&mut self) -> Result<i16, CodecError> {
        let b = self.bytes(2)?;
        Ok(i16::from_be_bytes([
            *b.first().unwrap_or(&0),
            *b.get(1).unwrap_or(&0),
        ]))
    }

    /// Reads a big-endian 32-bit integer.
    pub fn i32(&mut self) -> Result<i32, CodecError> {
        let b = self.bytes(4)?;
        let mut a = [0u8; 4];
        a.copy_from_slice(b);
        Ok(i32::from_be_bytes(a))
    }

    /// Reads a big-endian unsigned 32-bit integer.
    pub fn u32(&mut self) -> Result<u32, CodecError> {
        Ok(self.i32()? as u32)
    }

    /// Reads a NUL-terminated string (without the NUL).
    pub fn cstr(&mut self) -> Result<&'a [u8], CodecError> {
        let rest = self.buf.get(self.pos..).ok_or(CodecError::InvalidString)?;
        let n = rest
            .iter()
            .position(|&b| b == 0)
            .ok_or(CodecError::InvalidString)?;
        let s = rest.get(..n).ok_or(CodecError::InvalidString)?;
        self.pos += n + 1;
        Ok(s)
    }

    /// The rest of the message.
    pub fn rest(&mut self) -> &'a [u8] {
        let s = self.buf.get(self.pos..).unwrap_or_default();
        self.pos = self.buf.len();
        s
    }

    /// Fails if bytes remain.
    pub fn finish(&self) -> Result<(), CodecError> {
        if self.remaining() == 0 {
            Ok(())
        } else {
            Err(CodecError::InvalidFormat)
        }
    }
}

/// The first packet of a connection (no type byte).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StartupPacket {
    /// `SSLRequest`.
    Ssl,
    /// `GSSENCRequest`.
    GssEnc,
    /// `CancelRequest` with the process id and secret key (4 bytes in 3.0, up to 256 in 3.2).
    Cancel {
        /// Process id.
        pid: u32,
        /// Secret key bytes.
        secret: Vec<u8>,
    },
    /// `StartupMessage` (any protocol version; the caller checks it).
    Startup {
        /// Major version.
        major: u16,
        /// Minor version.
        minor: u16,
        /// Options in order, raw.
        params: Vec<(Vec<u8>, Vec<u8>)>,
    },
}

/// Parses a startup-phase packet body (after the length word).
pub fn parse_startup(body: &[u8], max_params: usize) -> Result<StartupPacket, CodecError> {
    let mut r = Reader::new(body);
    let code = r.u32()?;
    match code {
        SSL_REQUEST_CODE => {
            r.finish()?;
            Ok(StartupPacket::Ssl)
        }
        GSSENC_REQUEST_CODE => {
            r.finish()?;
            Ok(StartupPacket::GssEnc)
        }
        CANCEL_REQUEST_CODE => {
            let pid = r.u32()?;
            let secret = r.rest().to_vec();
            if secret.is_empty() || secret.len() > 256 {
                return Err(CodecError::InvalidFormat);
            }
            Ok(StartupPacket::Cancel { pid, secret })
        }
        _ => {
            let major = (code >> 16) as u16;
            let minor = (code & 0xffff) as u16;
            let mut params = Vec::new();
            loop {
                if r.remaining() == 0 {
                    return Err(CodecError::InvalidStartupLayout);
                }
                let name = r.cstr().map_err(|_| CodecError::InvalidStartupLayout)?;
                if name.is_empty() {
                    break;
                }
                let value = r.cstr().map_err(|_| CodecError::InvalidStartupLayout)?;
                if params.len() >= max_params {
                    return Err(CodecError::TooManyFields);
                }
                params.push((name.to_vec(), value.to_vec()));
            }
            if r.remaining() != 0 {
                return Err(CodecError::InvalidStartupLayout);
            }
            Ok(StartupPacket::Startup {
                major,
                minor,
                params,
            })
        }
    }
}

/// A message from the client after the startup packet.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Frontend {
    /// `Q`: simple query.
    Query(Vec<u8>),
    /// `P`: parse.
    Parse {
        /// Statement name (empty: unnamed).
        name: Vec<u8>,
        /// Query text.
        query: Vec<u8>,
        /// Parameter type OIDs given by the client (0: unspecified).
        param_types: Vec<u32>,
    },
    /// `B`: bind.
    Bind {
        /// Portal name.
        portal: Vec<u8>,
        /// Statement name.
        statement: Vec<u8>,
        /// Parameter format codes.
        param_formats: Vec<i16>,
        /// Parameter values (`None`: NULL).
        params: Vec<Option<Vec<u8>>>,
        /// Result-column format codes.
        result_formats: Vec<i16>,
    },
    /// `D`: describe a statement (`S`) or portal (`P`).
    Describe {
        /// `S` or `P`.
        kind: u8,
        /// Name.
        name: Vec<u8>,
    },
    /// `E`: execute a portal.
    Execute {
        /// Portal name.
        portal: Vec<u8>,
        /// Row limit (0: none).
        max_rows: i32,
    },
    /// `C`: close a statement (`S`) or portal (`P`).
    Close {
        /// `S` or `P`.
        kind: u8,
        /// Name.
        name: Vec<u8>,
    },
    /// `S`.
    Sync,
    /// `H`.
    Flush,
    /// `X`.
    Terminate,
    /// `F`: fast-path function call.
    FunctionCall {
        /// Function OID.
        oid: u32,
        /// Argument format codes.
        arg_formats: Vec<i16>,
        /// Arguments.
        args: Vec<Option<Vec<u8>>>,
        /// Result format code.
        result_format: i16,
    },
    /// `d`.
    CopyData(Vec<u8>),
    /// `c`.
    CopyDone,
    /// `f` with the client's error message.
    CopyFail(Vec<u8>),
    /// `p`: password, SASL or GSS response; interpreted by the authentication step.
    AuthData(Vec<u8>),
    /// Any other type byte, preserved.
    Unknown {
        /// Type byte.
        tag: u8,
        /// Body.
        body: Vec<u8>,
    },
}

impl Frontend {
    /// Name of the message for telemetry.
    pub fn name(&self) -> &'static str {
        match self {
            Frontend::Query(_) => "query",
            Frontend::Parse { .. } => "parse",
            Frontend::Bind { .. } => "bind",
            Frontend::Describe { .. } => "describe",
            Frontend::Execute { .. } => "execute",
            Frontend::Close { .. } => "close",
            Frontend::Sync => "sync",
            Frontend::Flush => "flush",
            Frontend::Terminate => "terminate",
            Frontend::FunctionCall { .. } => "function_call",
            Frontend::CopyData(_) => "copy_data",
            Frontend::CopyDone => "copy_done",
            Frontend::CopyFail(_) => "copy_fail",
            Frontend::AuthData(_) => "auth_data",
            Frontend::Unknown { .. } => "unknown",
        }
    }
}

fn count(r: &mut Reader<'_>, max: usize) -> Result<usize, CodecError> {
    let n = r.i16()?;
    let n = usize::try_from(n).map_err(|_| CodecError::InvalidFormat)?;
    if n > max {
        return Err(CodecError::TooManyFields);
    }
    Ok(n)
}

fn values(r: &mut Reader<'_>, n: usize) -> Result<Vec<Option<Vec<u8>>>, CodecError> {
    let mut v = Vec::with_capacity(n.min(1024));
    for _ in 0..n {
        let len = r.i32()?;
        if len == -1 {
            v.push(None);
        } else {
            let len = usize::try_from(len).map_err(|_| CodecError::InvalidFormat)?;
            v.push(Some(r.bytes(len)?.to_vec()));
        }
    }
    Ok(v)
}

fn formats(r: &mut Reader<'_>, max: usize) -> Result<Vec<i16>, CodecError> {
    let n = count(r, max)?;
    let mut v = Vec::with_capacity(n.min(1024));
    for _ in 0..n {
        v.push(r.i16()?);
    }
    Ok(v)
}

/// Parses a typed message body. `max_fields` bounds parameter and format counts.
pub fn parse_frontend(tag: u8, body: &[u8], max_fields: usize) -> Result<Frontend, CodecError> {
    let mut r = Reader::new(body);
    let m = match tag {
        b'Q' => {
            let q = r.cstr()?.to_vec();
            r.finish()?;
            Frontend::Query(q)
        }
        b'P' => {
            let name = r.cstr()?.to_vec();
            let query = r.cstr()?.to_vec();
            let n = count(&mut r, max_fields)?;
            let mut param_types = Vec::with_capacity(n.min(1024));
            for _ in 0..n {
                param_types.push(r.u32()?);
            }
            r.finish()?;
            Frontend::Parse {
                name,
                query,
                param_types,
            }
        }
        b'B' => {
            let portal = r.cstr()?.to_vec();
            let statement = r.cstr()?.to_vec();
            let param_formats = formats(&mut r, max_fields)?;
            let n = count(&mut r, max_fields)?;
            let params = values(&mut r, n)?;
            let result_formats = formats(&mut r, max_fields)?;
            r.finish()?;
            Frontend::Bind {
                portal,
                statement,
                param_formats,
                params,
                result_formats,
            }
        }
        b'D' | b'C' => {
            let kind = r.u8()?;
            let name = r.cstr()?.to_vec();
            r.finish()?;
            if tag == b'D' {
                Frontend::Describe { kind, name }
            } else {
                Frontend::Close { kind, name }
            }
        }
        b'E' => {
            let portal = r.cstr()?.to_vec();
            let max_rows = r.i32()?;
            r.finish()?;
            Frontend::Execute { portal, max_rows }
        }
        b'S' | b'H' | b'X' | b'c' => {
            // The server ignores trailing bytes in these (it does not check); keep them lossless
            // by treating a non-empty body as a format error only for telemetry callers.
            r.finish()?;
            match tag {
                b'S' => Frontend::Sync,
                b'H' => Frontend::Flush,
                b'X' => Frontend::Terminate,
                _ => Frontend::CopyDone,
            }
        }
        b'F' => {
            let oid = r.u32()?;
            let arg_formats = formats(&mut r, max_fields)?;
            let n = count(&mut r, max_fields)?;
            let args = values(&mut r, n)?;
            let result_format = r.i16()?;
            r.finish()?;
            Frontend::FunctionCall {
                oid,
                arg_formats,
                args,
                result_format,
            }
        }
        b'd' => Frontend::CopyData(r.rest().to_vec()),
        b'f' => {
            let m = r.cstr()?.to_vec();
            r.finish()?;
            Frontend::CopyFail(m)
        }
        b'p' => Frontend::AuthData(r.rest().to_vec()),
        _ => Frontend::Unknown {
            tag,
            body: body.to_vec(),
        },
    };
    Ok(m)
}

/// SASLInitialResponse body: mechanism name and initial data (`None`: length -1).
pub fn parse_sasl_initial(body: &[u8]) -> Result<(Vec<u8>, Option<Vec<u8>>), CodecError> {
    let mut r = Reader::new(body);
    let mech = r.cstr()?.to_vec();
    let len = r.i32()?;
    let data = if len == -1 {
        None
    } else {
        let len = usize::try_from(len).map_err(|_| CodecError::InvalidFormat)?;
        Some(r.bytes(len)?.to_vec())
    };
    r.finish()?;
    Ok((mech, data))
}

/// The `auth` value of an OAUTHBEARER initial client response (RFC 7628 section 3.1): a GS2
/// header, then `key=value` pairs, each ended by 0x01, and a final 0x01. An empty value asks
/// for the discovery document. `None` when the message does not have that shape.
pub fn parse_oauth_initial(data: &[u8]) -> Option<&[u8]> {
    const SEP: u8 = 0x01;
    let header_end = data.iter().position(|&b| b == SEP)?;
    let header = data.get(..header_end)?;
    // "n,," or "y,," or "p=…,,", possibly with an authorization identity before the last comma.
    if !matches!(header.first(), Some(b'n' | b'y' | b'p'))
        || header.last() != Some(&b',')
        || header.iter().filter(|&&b| b == b',').count() != 2
    {
        return None;
    }
    let mut pairs = data.get(header_end + 1..)?.strip_suffix(&[SEP])?;
    let mut auth = None;
    while !pairs.is_empty() {
        let end = pairs.iter().position(|&b| b == SEP)?;
        let pair = pairs.get(..end)?;
        if auth.is_none() {
            auth = pair.strip_prefix(b"auth=".as_slice());
        }
        pairs = pairs.get(end + 1..)?;
    }
    auth
}

// ---------------------------------------------------------------------------------------------
// Backend messages
// ---------------------------------------------------------------------------------------------

/// Field descriptor of `RowDescription`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FieldDesc {
    /// Column name.
    pub name: String,
    /// OID of the source table, or 0.
    #[serde(default, skip_serializing_if = "is_zero_u32")]
    pub table_oid: u32,
    /// Attribute number in the source table, or 0.
    #[serde(default, skip_serializing_if = "is_zero_i16")]
    pub column: i16,
    /// Data type OID.
    pub type_oid: u32,
    /// Data type size (negative: variable width).
    pub type_size: i16,
    /// Type modifier.
    #[serde(default = "minus_one", skip_serializing_if = "is_minus_one")]
    pub type_modifier: i32,
    /// Format code as recorded (0 text, 1 binary). Replaced by the requested format on the
    /// extended path.
    #[serde(default, skip_serializing_if = "is_zero_i16")]
    pub format: i16,
}

fn minus_one() -> i32 {
    -1
}

fn is_minus_one(v: &i32) -> bool {
    *v == -1
}

fn is_zero_u32(v: &u32) -> bool {
    *v == 0
}

fn is_zero_i16(v: &i16) -> bool {
    *v == 0
}

/// An output buffer of backend messages.
#[derive(Debug, Default)]
pub struct Out {
    /// Bytes to send.
    pub buf: BytesMut,
}

impl Out {
    /// An empty buffer.
    pub fn new() -> Self {
        Self::default()
    }

    /// Writes one framed message; the body is produced by `f`.
    pub fn msg(&mut self, tag: u8, f: impl FnOnce(&mut BytesMut)) {
        self.buf.put_u8(tag);
        let at = self.buf.len();
        self.buf.put_u32(0);
        f(&mut self.buf);
        let len = u32::try_from(self.buf.len() - at).unwrap_or(u32::MAX);
        if let Some(slot) = self.buf.get_mut(at..at + 4) {
            slot.copy_from_slice(&len.to_be_bytes());
        }
    }

    /// Raw bytes (single-byte answers, recorded escape hatches).
    pub fn raw(&mut self, b: &[u8]) {
        self.buf.extend_from_slice(b);
    }

    /// `R`: authentication request with code and data.
    pub fn auth(&mut self, code: u32, data: &[u8]) {
        self.msg(b'R', |b| {
            b.put_u32(code);
            b.extend_from_slice(data);
        });
    }

    /// `R` code 10: SASL mechanisms.
    pub fn auth_sasl(&mut self, mechanisms: &[&str]) {
        self.msg(b'R', |b| {
            b.put_u32(10);
            for m in mechanisms {
                put_cstr(b, m.as_bytes());
            }
            b.put_u8(0);
        });
    }

    /// `S`: parameter status.
    pub fn parameter_status(&mut self, name: &str, value: &str) {
        self.msg(b'S', |b| {
            put_cstr(b, name.as_bytes());
            put_cstr(b, value.as_bytes());
        });
    }

    /// `K`: backend key data.
    pub fn backend_key(&mut self, pid: u32, secret: &[u8]) {
        self.msg(b'K', |b| {
            b.put_u32(pid);
            b.extend_from_slice(secret);
        });
    }

    /// `Z`: ready for query.
    pub fn ready(&mut self, status: u8) {
        self.msg(b'Z', |b| b.put_u8(status));
    }

    /// `E` or `N`: error or notice fields in order.
    pub fn fields(&mut self, tag: u8, fields: &[(u8, String)]) {
        self.msg(tag, |b| {
            for (code, v) in fields {
                b.put_u8(*code);
                put_cstr(b, v.as_bytes());
            }
            b.put_u8(0);
        });
    }

    /// `v`: negotiate protocol version.
    pub fn negotiate(&mut self, newest_minor: u32, unrecognised: &[Vec<u8>]) {
        self.msg(b'v', |b| {
            b.put_u32(newest_minor);
            b.put_u32(u32::try_from(unrecognised.len()).unwrap_or(u32::MAX));
            for o in unrecognised {
                put_cstr(b, o);
            }
        });
    }

    /// `T`: row description, with the format codes given.
    pub fn row_description(&mut self, fields: &[FieldDesc], formats: &[i16]) {
        self.msg(b'T', |b| {
            b.put_u16(u16::try_from(fields.len()).unwrap_or(u16::MAX));
            for (i, f) in fields.iter().enumerate() {
                put_cstr(b, f.name.as_bytes());
                b.put_u32(f.table_oid);
                b.put_i16(f.column);
                b.put_u32(f.type_oid);
                b.put_i16(f.type_size);
                b.put_i32(f.type_modifier);
                b.put_i16(formats.get(i).copied().unwrap_or(f.format));
            }
        });
    }

    /// `D`: data row.
    pub fn data_row(&mut self, values: &[Option<Vec<u8>>]) {
        self.msg(b'D', |b| {
            b.put_u16(u16::try_from(values.len()).unwrap_or(u16::MAX));
            for v in values {
                match v {
                    None => b.put_i32(-1),
                    Some(v) => {
                        b.put_i32(i32::try_from(v.len()).unwrap_or(i32::MAX));
                        b.extend_from_slice(v);
                    }
                }
            }
        });
    }

    /// `C`: command complete.
    pub fn command_complete(&mut self, tag: &str) {
        self.msg(b'C', |b| put_cstr(b, tag.as_bytes()));
    }

    /// A message with an empty body (`I`, `1`, `2`, `3`, `n`, `s`, `c`).
    pub fn empty(&mut self, tag: u8) {
        self.msg(tag, |_| {});
    }

    /// `t`: parameter description.
    pub fn parameter_description(&mut self, oids: &[u32]) {
        self.msg(b't', |b| {
            b.put_u16(u16::try_from(oids.len()).unwrap_or(u16::MAX));
            for o in oids {
                b.put_u32(*o);
            }
        });
    }

    /// `G`, `H` or `W`: copy response.
    pub fn copy_response(&mut self, tag: u8, format: u8, columns: &[i16]) {
        self.msg(tag, |b| {
            b.put_u8(format);
            b.put_u16(u16::try_from(columns.len()).unwrap_or(u16::MAX));
            for c in columns {
                b.put_i16(*c);
            }
        });
    }

    /// `d`: copy data.
    pub fn copy_data(&mut self, data: &[u8]) {
        self.msg(b'd', |b| b.extend_from_slice(data));
    }

    /// `V`: function call response.
    pub fn function_result(&mut self, v: Option<&[u8]>) {
        self.msg(b'V', |b| match v {
            None => b.put_i32(-1),
            Some(v) => {
                b.put_i32(i32::try_from(v.len()).unwrap_or(i32::MAX));
                b.extend_from_slice(v);
            }
        });
    }
}

fn put_cstr(b: &mut BytesMut, s: &[u8]) {
    // A NUL inside a value would end it early on the wire; it is cut there, as C does.
    let end = s.iter().position(|&c| c == 0).unwrap_or(s.len());
    b.extend_from_slice(s.get(..end).unwrap_or_default());
    b.put_u8(0);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn startup_round_trip() {
        let body = b"\x00\x03\x00\x00user\x00bob\x00database\x00db\x00\x00";
        assert_eq!(
            parse_startup(body, 8),
            Ok(StartupPacket::Startup {
                major: 3,
                minor: 0,
                params: vec![
                    (b"user".to_vec(), b"bob".to_vec()),
                    (b"database".to_vec(), b"db".to_vec())
                ],
            })
        );
        assert_eq!(
            parse_startup(b"\x04\xd2\x16\x2f", 8),
            Ok(StartupPacket::Ssl)
        );
        assert_eq!(
            parse_startup(b"\x04\xd2\x16\x30", 8),
            Ok(StartupPacket::GssEnc)
        );
        assert_eq!(
            parse_startup(b"\x04\xd2\x16\x2e\x00\x00\x00\x07\x01\x02\x03\x04", 8),
            Ok(StartupPacket::Cancel {
                pid: 7,
                secret: vec![1, 2, 3, 4]
            })
        );
        assert_eq!(
            parse_startup(b"\x00\x03\x00\x00user\x00bob\x00", 8),
            Err(CodecError::InvalidStartupLayout)
        );
        assert_eq!(
            parse_startup(b"\x00\x03\x00\x00a\x00b\x00c\x00d\x00\x00", 1),
            Err(CodecError::TooManyFields)
        );
    }

    #[test]
    fn frontend_messages() {
        assert_eq!(
            parse_frontend(b'Q', b"select 1\0", 10),
            Ok(Frontend::Query(b"select 1".to_vec()))
        );
        assert_eq!(
            parse_frontend(b'Q', b"select 1", 10),
            Err(CodecError::InvalidString)
        );
        assert_eq!(
            parse_frontend(b'Q', b"a\0b", 10),
            Err(CodecError::InvalidFormat)
        );
        let bind =
            b"p\0s\0\x00\x01\x00\x01\x00\x02\x00\x00\x00\x02hi\xff\xff\xff\xff\x00\x01\x00\x01";
        assert_eq!(
            parse_frontend(b'B', bind, 10),
            Ok(Frontend::Bind {
                portal: b"p".to_vec(),
                statement: b"s".to_vec(),
                param_formats: vec![1],
                params: vec![Some(b"hi".to_vec()), None],
                result_formats: vec![1],
            })
        );
        assert_eq!(
            parse_frontend(b'B', b"p\0s\0\x00\x00\x00\x01\x00\x00\x00\x09hi", 10),
            Err(CodecError::InsufficientData)
        );
        assert_eq!(
            parse_frontend(b'P', b"\0q\0\xff\xff", 10),
            Err(CodecError::InvalidFormat)
        );
        assert_eq!(
            parse_frontend(b'?', b"xyz", 10),
            Ok(Frontend::Unknown {
                tag: b'?',
                body: b"xyz".to_vec()
            })
        );
        assert_eq!(
            parse_sasl_initial(b"SCRAM-SHA-256\0\x00\x00\x00\x03abc"),
            Ok((b"SCRAM-SHA-256".to_vec(), Some(b"abc".to_vec())))
        );
    }

    #[test]
    fn backend_encoding() {
        let mut o = Out::new();
        o.ready(b'I');
        o.parameter_status("a", "b");
        o.auth(5, &[1, 2, 3, 4]);
        o.fields(b'E', &[(b'S', "FATAL".into()), (b'C', "28P01".into())]);
        assert_eq!(
            &o.buf[..],
            b"Z\0\0\0\x05IS\0\0\0\x08a\0b\0R\0\0\0\x0c\0\0\0\x05\x01\x02\x03\x04E\0\0\0\x13SFATAL\0C28P01\0\0"
        );
        let mut o = Out::new();
        o.row_description(
            &[FieldDesc {
                name: "x".into(),
                table_oid: 0,
                column: 0,
                type_oid: 23,
                type_size: 4,
                type_modifier: -1,
                format: 0,
            }],
            &[1],
        );
        o.data_row(&[Some(b"1".to_vec()), None]);
        assert_eq!(
            &o.buf[..],
            b"T\0\0\0\x1a\0\x01x\0\0\0\0\0\0\0\0\0\0\x17\0\x04\xff\xff\xff\xff\0\x01D\0\0\0\x0f\0\x02\0\0\0\x011\xff\xff\xff\xff"
        );
    }
}
