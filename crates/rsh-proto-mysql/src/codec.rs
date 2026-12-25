//! Lossless, bounded codec for the MySQL client/server protocol (protocol 10 handshake,
//! 4.1 command phase). Parsing never panics; every malformation is a typed [`CodecError`].
//! Encoders write payloads; the session frames them into packets (see [`frame`]).

use serde::{Deserialize, Serialize};

/// Largest payload of one packet; longer payloads are split.
pub const MAX_PACKET_PAYLOAD: usize = 0xFF_FFFF;

/// Capability flags (protocol constants).
pub mod caps {
    /// New, longer passwords.
    pub const LONG_PASSWORD: u32 = 1;
    /// Found rows instead of affected rows.
    pub const FOUND_ROWS: u32 = 1 << 1;
    /// All column flags.
    pub const LONG_FLAG: u32 = 1 << 2;
    /// A database may be named in the handshake response.
    pub const CONNECT_WITH_DB: u32 = 1 << 3;
    /// `db.table.column` not allowed.
    pub const NO_SCHEMA: u32 = 1 << 4;
    /// Compressed protocol.
    pub const COMPRESS: u32 = 1 << 5;
    /// ODBC client.
    pub const ODBC: u32 = 1 << 6;
    /// `LOAD DATA LOCAL` may be used.
    pub const LOCAL_FILES: u32 = 1 << 7;
    /// Ignore spaces before `(`.
    pub const IGNORE_SPACE: u32 = 1 << 8;
    /// 4.1 protocol.
    pub const PROTOCOL_41: u32 = 1 << 9;
    /// Interactive client.
    pub const INTERACTIVE: u32 = 1 << 10;
    /// TLS.
    pub const SSL: u32 = 1 << 11;
    /// Ignore SIGPIPE (client side).
    pub const IGNORE_SIGPIPE: u32 = 1 << 12;
    /// Transaction status in OK packets.
    pub const TRANSACTIONS: u32 = 1 << 13;
    /// Reserved (old 4.1 flag).
    pub const RESERVED: u32 = 1 << 14;
    /// 4.1 authentication (length-prefixed auth response).
    pub const SECURE_CONNECTION: u32 = 1 << 15;
    /// Several statements per query.
    pub const MULTI_STATEMENTS: u32 = 1 << 16;
    /// Several result sets.
    pub const MULTI_RESULTS: u32 = 1 << 17;
    /// Several result sets from prepared statements.
    pub const PS_MULTI_RESULTS: u32 = 1 << 18;
    /// Authentication plugins.
    pub const PLUGIN_AUTH: u32 = 1 << 19;
    /// Connection attributes.
    pub const CONNECT_ATTRS: u32 = 1 << 20;
    /// Length-encoded auth response.
    pub const PLUGIN_AUTH_LENENC_CLIENT_DATA: u32 = 1 << 21;
    /// Expired passwords handled.
    pub const CAN_HANDLE_EXPIRED_PASSWORDS: u32 = 1 << 22;
    /// Session state tracking.
    pub const SESSION_TRACK: u32 = 1 << 23;
    /// OK instead of EOF.
    pub const DEPRECATE_EOF: u32 = 1 << 24;
    /// Optional result-set metadata.
    pub const OPTIONAL_RESULTSET_METADATA: u32 = 1 << 25;
    /// zstd compression.
    pub const ZSTD_COMPRESSION_ALGORITHM: u32 = 1 << 26;
    /// Query attributes.
    pub const QUERY_ATTRIBUTES: u32 = 1 << 27;
    /// Multi-factor authentication.
    pub const MULTI_FACTOR_AUTHENTICATION: u32 = 1 << 28;
    /// Verify the server certificate (client side).
    pub const SSL_VERIFY_SERVER_CERT: u32 = 1 << 30;
    /// Remember options (client side).
    pub const REMEMBER_OPTIONS: u32 = 1 << 31;

    /// Flag names, for personas and events.
    pub const NAMES: &[(&str, u32)] = &[
        ("long_password", LONG_PASSWORD),
        ("found_rows", FOUND_ROWS),
        ("long_flag", LONG_FLAG),
        ("connect_with_db", CONNECT_WITH_DB),
        ("no_schema", NO_SCHEMA),
        ("compress", COMPRESS),
        ("odbc", ODBC),
        ("local_files", LOCAL_FILES),
        ("ignore_space", IGNORE_SPACE),
        ("protocol_41", PROTOCOL_41),
        ("interactive", INTERACTIVE),
        ("ssl", SSL),
        ("ignore_sigpipe", IGNORE_SIGPIPE),
        ("transactions", TRANSACTIONS),
        ("reserved", RESERVED),
        ("secure_connection", SECURE_CONNECTION),
        ("multi_statements", MULTI_STATEMENTS),
        ("multi_results", MULTI_RESULTS),
        ("ps_multi_results", PS_MULTI_RESULTS),
        ("plugin_auth", PLUGIN_AUTH),
        ("connect_attrs", CONNECT_ATTRS),
        (
            "plugin_auth_lenenc_client_data",
            PLUGIN_AUTH_LENENC_CLIENT_DATA,
        ),
        ("can_handle_expired_passwords", CAN_HANDLE_EXPIRED_PASSWORDS),
        ("session_track", SESSION_TRACK),
        ("deprecate_eof", DEPRECATE_EOF),
        ("optional_resultset_metadata", OPTIONAL_RESULTSET_METADATA),
        ("zstd_compression_algorithm", ZSTD_COMPRESSION_ALGORITHM),
        ("query_attributes", QUERY_ATTRIBUTES),
        ("multi_factor_authentication", MULTI_FACTOR_AUTHENTICATION),
        ("ssl_verify_server_cert", SSL_VERIFY_SERVER_CERT),
        ("remember_options", REMEMBER_OPTIONS),
    ];

    /// Bit for a flag name.
    pub fn by_name(name: &str) -> Option<u32> {
        NAMES.iter().find(|(n, _)| *n == name).map(|(_, b)| *b)
    }
}

/// MariaDB extended capabilities: the third capability word (bits 32 and up of the 64-bit
/// set), present in the greeting and the handshake response when the server clears
/// `long_password` (`CLIENT_MYSQL`). Protocol constants from the MariaDB client/server
/// protocol documentation ("Connecting", capability table).
pub mod ext_caps {
    /// `MARIADB_CLIENT_PROGRESS` (1 << 32).
    pub const PROGRESS: u32 = 1;
    /// `MARIADB_CLIENT_COM_MULTI` (1 << 33, deprecated).
    pub const COM_MULTI: u32 = 1 << 1;
    /// `MARIADB_CLIENT_STMT_BULK_OPERATIONS` (1 << 34): `COM_STMT_BULK_EXECUTE`.
    pub const STMT_BULK_OPERATIONS: u32 = 1 << 2;
    /// `MARIADB_CLIENT_EXTENDED_METADATA` (1 << 35): extended column metadata.
    pub const EXTENDED_METADATA: u32 = 1 << 3;
    /// `MARIADB_CLIENT_CACHE_METADATA` (1 << 36): metadata may be skipped.
    pub const CACHE_METADATA: u32 = 1 << 4;
    /// `MARIADB_CLIENT_BULK_UNIT_RESULTS` (1 << 37): per-row bulk results.
    pub const BULK_UNIT_RESULTS: u32 = 1 << 5;

    /// Flag names, for personas.
    pub const NAMES: &[(&str, u32)] = &[
        ("progress", PROGRESS),
        ("com_multi", COM_MULTI),
        ("stmt_bulk_operations", STMT_BULK_OPERATIONS),
        ("extended_metadata", EXTENDED_METADATA),
        ("cache_metadata", CACHE_METADATA),
        ("bulk_unit_results", BULK_UNIT_RESULTS),
    ];
}

/// Server status flags (protocol constants).
pub mod status {
    /// A transaction is open.
    pub const IN_TRANS: u16 = 1;
    /// Autocommit is on.
    pub const AUTOCOMMIT: u16 = 1 << 1;
    /// More result sets follow.
    pub const MORE_RESULTS_EXISTS: u16 = 1 << 3;
    /// The query was answered without an index.
    pub const NO_INDEX_USED: u16 = 1 << 5;
    /// A server-side cursor is open for the statement.
    pub const CURSOR_EXISTS: u16 = 1 << 6;
    /// The fetch reached the end of the cursor.
    pub const LAST_ROW_SENT: u16 = 1 << 7;
    /// The open transaction is read only.
    pub const IN_TRANS_READONLY: u16 = 1 << 13;
    /// Session state changed (session tracking data follows in OK).
    pub const SESSION_STATE_CHANGED: u16 = 1 << 14;
}

/// Column flags used by the engine.
pub mod column_flags {
    /// Part of the primary key.
    pub const PRI_KEY: u16 = 2;
    /// Part of a key.
    pub const PART_KEY: u16 = 1 << 14;
    /// Unsigned integer.
    pub const UNSIGNED: u16 = 32;
    /// Binary data.
    pub const BINARY: u16 = 128;
}

/// A malformed message.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, thiserror::Error)]
#[serde(rename_all = "snake_case")]
pub enum CodecError {
    /// The message ended early.
    #[error("insufficient data")]
    InsufficientData,
    /// A value is out of range or a structure is inconsistent.
    #[error("invalid format")]
    InvalidFormat,
    /// More fields than the limit allows.
    #[error("too many fields")]
    TooManyFields,
    /// A value type the engine cannot decode.
    #[error("unsupported value type")]
    UnsupportedType,
}

/// Cursor over a payload.
#[derive(Debug)]
pub struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    /// Starts at the beginning of `buf`.
    pub fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    /// Bytes left.
    pub fn remaining(&self) -> usize {
        self.buf.len().saturating_sub(self.pos)
    }

    /// Takes `n` bytes.
    pub fn bytes(&mut self, n: usize) -> Result<&'a [u8], CodecError> {
        let end = self.pos.checked_add(n).ok_or(CodecError::InvalidFormat)?;
        let s = self
            .buf
            .get(self.pos..end)
            .ok_or(CodecError::InsufficientData)?;
        self.pos = end;
        Ok(s)
    }

    /// One byte.
    pub fn u8(&mut self) -> Result<u8, CodecError> {
        Ok(self.bytes(1)?.first().copied().unwrap_or(0))
    }

    /// Little-endian integer of `n` bytes (n ≤ 8).
    pub fn uint(&mut self, n: usize) -> Result<u64, CodecError> {
        let b = self.bytes(n)?;
        Ok(b.iter()
            .rev()
            .fold(0u64, |acc, &x| (acc << 8) | u64::from(x)))
    }

    /// Two bytes.
    pub fn u16(&mut self) -> Result<u16, CodecError> {
        Ok(u16::try_from(self.uint(2)?).unwrap_or(0))
    }

    /// Four bytes.
    pub fn u32(&mut self) -> Result<u32, CodecError> {
        Ok(u32::try_from(self.uint(4)?).unwrap_or(0))
    }

    /// Length-encoded integer. `None` for the NULL marker 0xFB.
    pub fn lenenc(&mut self) -> Result<Option<u64>, CodecError> {
        match self.u8()? {
            0xfb => Ok(None),
            0xfc => Ok(Some(self.uint(2)?)),
            0xfd => Ok(Some(self.uint(3)?)),
            0xfe => Ok(Some(self.uint(8)?)),
            0xff => Err(CodecError::InvalidFormat),
            b => Ok(Some(u64::from(b))),
        }
    }

    /// Length-encoded integer that must not be NULL.
    pub fn lenenc_int(&mut self) -> Result<u64, CodecError> {
        self.lenenc()?.ok_or(CodecError::InvalidFormat)
    }

    /// Length-encoded string.
    pub fn lenenc_bytes(&mut self) -> Result<&'a [u8], CodecError> {
        let n = self.lenenc_int()?;
        let n = usize::try_from(n).map_err(|_| CodecError::InvalidFormat)?;
        self.bytes(n)
    }

    /// NUL-terminated string (without the NUL).
    pub fn cstr(&mut self) -> Result<&'a [u8], CodecError> {
        let rest = self.buf.get(self.pos..).unwrap_or_default();
        let n = rest
            .iter()
            .position(|&b| b == 0)
            .ok_or(CodecError::InsufficientData)?;
        let s = rest.get(..n).unwrap_or_default();
        self.pos = self.pos.saturating_add(n).saturating_add(1);
        Ok(s)
    }

    /// NUL-terminated string, or the rest when no NUL is present.
    pub fn cstr_or_rest(&mut self) -> &'a [u8] {
        match self.cstr() {
            Ok(s) => s,
            Err(_) => self.rest(),
        }
    }

    /// Everything left.
    pub fn rest(&mut self) -> &'a [u8] {
        let s = self.buf.get(self.pos..).unwrap_or_default();
        self.pos = self.buf.len();
        s
    }
}

/// Appends a length-encoded integer.
pub fn put_lenenc(out: &mut Vec<u8>, v: u64) {
    if v < 251 {
        out.push(v as u8);
    } else if v < 1 << 16 {
        out.push(0xfc);
        out.extend_from_slice(&(v as u16).to_le_bytes());
    } else if v < 1 << 24 {
        out.push(0xfd);
        out.extend_from_slice(&(v as u32).to_le_bytes()[..3]);
    } else {
        out.push(0xfe);
        out.extend_from_slice(&v.to_le_bytes());
    }
}

/// Appends a length-encoded string.
pub fn put_lenenc_bytes(out: &mut Vec<u8>, b: &[u8]) {
    put_lenenc(out, b.len() as u64);
    out.extend_from_slice(b);
}

/// Frames a payload into packets starting at `*seq`, splitting at [`MAX_PACKET_PAYLOAD`]
/// (a payload that is a multiple of the maximum is followed by an empty packet).
pub fn frame(out: &mut Vec<u8>, seq: &mut u8, payload: &[u8]) {
    let mut rest = payload;
    loop {
        let n = rest.len().min(MAX_PACKET_PAYLOAD);
        let (chunk, tail) = rest.split_at(n);
        out.extend_from_slice(&(n as u32).to_le_bytes()[..3]);
        out.push(*seq);
        *seq = seq.wrapping_add(1);
        out.extend_from_slice(chunk);
        rest = tail;
        if n < MAX_PACKET_PAYLOAD {
            break;
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Handshake response
// ---------------------------------------------------------------------------------------------

/// The client's answer to the greeting.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ClientHello {
    /// `SSLRequest`: switch to TLS, then the full response follows.
    Ssl {
        /// Client capabilities.
        caps: u32,
        /// Maximum packet size.
        max_packet: u32,
        /// Character set.
        charset: u8,
    },
    /// `HandshakeResponse41` or `HandshakeResponse320`.
    Response(HandshakeResponse),
}

/// A parsed handshake response.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HandshakeResponse {
    /// Client capability flags as sent.
    pub caps: u32,
    /// Maximum packet size.
    pub max_packet: u32,
    /// Character set (4.1 only).
    pub charset: u8,
    /// Filler bytes were not all zero.
    pub filler_nonzero: bool,
    /// User name.
    pub user: Vec<u8>,
    /// Authentication response.
    pub auth: Vec<u8>,
    /// Database.
    pub database: Option<Vec<u8>>,
    /// Authentication plugin the response was computed for.
    pub plugin: Option<Vec<u8>>,
    /// Connection attributes in order.
    pub attrs: Vec<(Vec<u8>, Vec<u8>)>,
    /// zstd compression level.
    pub zstd_level: Option<u8>,
    /// Bytes after the last known field.
    pub trailing: usize,
    /// The last four filler bytes of a 4.1 response, read as MariaDB extended capabilities
    /// (meaningful only when the greeting cleared `long_password`; see [`ext_caps`]).
    pub ext_caps: u32,
}

/// Parses the client's answer to the greeting.
pub fn parse_client_hello(p: &[u8], max_attrs: usize) -> Result<ClientHello, CodecError> {
    parse_client_hello_with(p, max_attrs, None)
}

/// Parses the client's answer to the greeting; with `caps`, a 4.1 handshake response is
/// read with those capability flags (and reports them) instead of its own, as a server
/// does that keeps the flags of the SSL request.
pub fn parse_client_hello_with(
    p: &[u8],
    max_attrs: usize,
    caps: Option<u32>,
) -> Result<ClientHello, CodecError> {
    let forced = caps;
    let mut r = Reader::new(p);
    let low = r.u16()?;
    if u32::from(low) & caps::PROTOCOL_41 == 0 {
        // HandshakeResponse320.
        let max_packet = u32::try_from(r.uint(3)?).unwrap_or(0);
        let caps = u32::from(low);
        if caps & caps::SSL != 0 && r.remaining() == 0 {
            return Ok(ClientHello::Ssl {
                caps,
                max_packet,
                charset: 0,
            });
        }
        let user = r.cstr_or_rest().to_vec();
        let (auth, database) = if caps & caps::CONNECT_WITH_DB != 0 {
            let a = r.cstr_or_rest().to_vec();
            let d = r.cstr_or_rest().to_vec();
            (a, Some(d))
        } else {
            (r.cstr_or_rest().to_vec(), None)
        };
        return Ok(ClientHello::Response(HandshakeResponse {
            caps,
            max_packet,
            user,
            auth,
            database,
            ..HandshakeResponse::default()
        }));
    }
    let high = r.u16()?;
    let own = u32::from(low) | (u32::from(high) << 16);
    let caps = match forced {
        Some(c) if c & caps::PROTOCOL_41 != 0 => c,
        _ => own,
    };
    let max_packet = r.u32()?;
    let charset = r.u8()?;
    let filler = r.bytes(23)?;
    let filler_nonzero = filler.iter().any(|&b| b != 0);
    let ext_caps = match filler.get(19..23) {
        Some([a, b, c, d]) => u32::from_le_bytes([*a, *b, *c, *d]),
        _ => 0,
    };
    if r.remaining() == 0 {
        if own & caps::SSL != 0 {
            return Ok(ClientHello::Ssl {
                caps: own,
                max_packet,
                charset,
            });
        }
        return Err(CodecError::InsufficientData);
    }
    let user = r.cstr()?.to_vec();
    let auth = if caps & caps::PLUGIN_AUTH_LENENC_CLIENT_DATA != 0 {
        r.lenenc_bytes()?.to_vec()
    } else if caps & caps::SECURE_CONNECTION != 0 {
        let n = r.u8()?;
        r.bytes(usize::from(n))?.to_vec()
    } else {
        r.cstr()?.to_vec()
    };
    let mut h = HandshakeResponse {
        caps,
        max_packet,
        charset,
        filler_nonzero,
        user,
        auth,
        ext_caps,
        ..HandshakeResponse::default()
    };
    if caps & caps::CONNECT_WITH_DB != 0 && r.remaining() > 0 {
        h.database = Some(r.cstr_or_rest().to_vec());
    }
    if caps & caps::PLUGIN_AUTH != 0 && r.remaining() > 0 {
        h.plugin = Some(r.cstr_or_rest().to_vec());
    }
    if caps & caps::CONNECT_ATTRS != 0 && r.remaining() > 0 {
        let total = usize::try_from(r.lenenc_int()?).map_err(|_| CodecError::InvalidFormat)?;
        let block = r.bytes(total)?;
        let mut a = Reader::new(block);
        while a.remaining() > 0 {
            if h.attrs.len() >= max_attrs {
                return Err(CodecError::TooManyFields);
            }
            let k = a.lenenc_bytes()?.to_vec();
            let v = a.lenenc_bytes()?.to_vec();
            h.attrs.push((k, v));
        }
    }
    if caps & caps::ZSTD_COMPRESSION_ALGORITHM != 0 && r.remaining() > 0 {
        h.zstd_level = Some(r.u8()?);
    }
    h.trailing = r.remaining();
    Ok(ClientHello::Response(h))
}

// ---------------------------------------------------------------------------------------------
// Commands
// ---------------------------------------------------------------------------------------------

/// A typed parameter (query attribute or prepared-statement parameter).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BinParam {
    /// Attribute name (query attributes only).
    pub name: Option<String>,
    /// MySQL type code.
    pub type_code: u8,
    /// Unsigned flag.
    pub unsigned: bool,
    /// Raw value bytes (`None`: NULL).
    pub value: Option<Vec<u8>>,
    /// Display text.
    pub display: Option<String>,
}

/// `COM_CHANGE_USER`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ChangeUser {
    /// User.
    pub user: Vec<u8>,
    /// Auth response.
    pub auth: Vec<u8>,
    /// Database.
    pub database: Vec<u8>,
    /// Character set.
    pub charset: Option<u16>,
    /// Plugin.
    pub plugin: Option<Vec<u8>>,
    /// Attributes.
    pub attrs: Vec<(Vec<u8>, Vec<u8>)>,
}

/// A command-phase message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Command {
    /// `COM_QUIT`.
    Quit,
    /// `COM_INIT_DB`.
    InitDb(Vec<u8>),
    /// `COM_QUERY`, with query attributes when negotiated.
    Query {
        /// Attributes.
        attrs: Vec<BinParam>,
        /// Statement text.
        text: Vec<u8>,
    },
    /// `COM_FIELD_LIST`.
    FieldList {
        /// Table.
        table: Vec<u8>,
        /// Wildcard.
        wildcard: Vec<u8>,
    },
    /// `COM_STATISTICS`.
    Statistics,
    /// `COM_PROCESS_INFO`.
    ProcessInfo,
    /// `COM_PROCESS_KILL`.
    ProcessKill(u32),
    /// `COM_DEBUG`.
    Debug,
    /// `COM_PING`.
    Ping,
    /// `COM_CHANGE_USER`.
    ChangeUser(ChangeUser),
    /// `COM_STMT_PREPARE`.
    StmtPrepare(Vec<u8>),
    /// `COM_STMT_EXECUTE` (body parsed once the statement is known).
    StmtExecute {
        /// Statement id.
        stmt: u32,
        /// The whole payload after the command byte.
        body: Vec<u8>,
    },
    /// `COM_STMT_SEND_LONG_DATA`.
    StmtSendLongData {
        /// Statement id.
        stmt: u32,
        /// Parameter index.
        param: u16,
        /// Data chunk.
        data: Vec<u8>,
    },
    /// `COM_STMT_CLOSE`.
    StmtClose(u32),
    /// `COM_STMT_RESET`.
    StmtReset(u32),
    /// `COM_SET_OPTION`.
    SetOption(u16),
    /// `COM_STMT_FETCH`.
    StmtFetch {
        /// Statement id.
        stmt: u32,
        /// Rows.
        rows: u32,
    },
    /// `COM_RESET_CONNECTION`.
    ResetConnection,
    /// Anything else, kept raw.
    Other {
        /// Command byte.
        code: u8,
        /// Payload after the command byte.
        body: Vec<u8>,
    },
}

impl Command {
    /// Name for events.
    pub fn name(&self) -> String {
        match self {
            Command::Quit => "quit".into(),
            Command::InitDb(_) => "init_db".into(),
            Command::Query { .. } => "query".into(),
            Command::FieldList { .. } => "field_list".into(),
            Command::Statistics => "statistics".into(),
            Command::ProcessInfo => "process_info".into(),
            Command::ProcessKill(_) => "process_kill".into(),
            Command::Debug => "debug".into(),
            Command::Ping => "ping".into(),
            Command::ChangeUser(_) => "change_user".into(),
            Command::StmtPrepare(_) => "stmt_prepare".into(),
            Command::StmtExecute { .. } => "stmt_execute".into(),
            Command::StmtSendLongData { .. } => "stmt_send_long_data".into(),
            Command::StmtClose(_) => "stmt_close".into(),
            Command::StmtReset(_) => "stmt_reset".into(),
            Command::SetOption(_) => "set_option".into(),
            Command::StmtFetch { .. } => "stmt_fetch".into(),
            Command::ResetConnection => "reset_connection".into(),
            Command::Other { code, .. } => format!("command_0x{code:02x}"),
        }
    }
}

/// Parses a command payload. `caps` are the negotiated capabilities.
pub fn parse_command(p: &[u8], caps: u32, max_params: usize) -> Result<Command, CodecError> {
    let mut r = Reader::new(p);
    let code = r.u8()?;
    Ok(match code {
        0x01 => Command::Quit,
        0x02 => Command::InitDb(r.rest().to_vec()),
        0x03 => {
            let mut attrs = Vec::new();
            if caps & caps::QUERY_ATTRIBUTES != 0 {
                let count = r.lenenc_int()?;
                let _sets = r.lenenc_int()?;
                let count = usize::try_from(count).map_err(|_| CodecError::InvalidFormat)?;
                if count > max_params {
                    return Err(CodecError::TooManyFields);
                }
                if count > 0 {
                    attrs = read_params(&mut r, count, None, true, &[])?.0;
                }
            }
            Command::Query {
                attrs,
                text: r.rest().to_vec(),
            }
        }
        0x04 => {
            let table = r.cstr_or_rest().to_vec();
            Command::FieldList {
                table,
                wildcard: r.rest().to_vec(),
            }
        }
        0x09 => Command::Statistics,
        0x0a => Command::ProcessInfo,
        0x0c => Command::ProcessKill(r.u32()?),
        0x0d => Command::Debug,
        0x0e => Command::Ping,
        0x11 => {
            let mut c = ChangeUser {
                user: r.cstr()?.to_vec(),
                ..ChangeUser::default()
            };
            c.auth = if caps & caps::SECURE_CONNECTION != 0 {
                let n = r.u8()?;
                r.bytes(usize::from(n))?.to_vec()
            } else {
                r.cstr()?.to_vec()
            };
            c.database = r.cstr_or_rest().to_vec();
            if r.remaining() >= 2 {
                c.charset = Some(r.u16()?);
            }
            if caps & caps::PLUGIN_AUTH != 0 && r.remaining() > 0 {
                c.plugin = Some(r.cstr_or_rest().to_vec());
            }
            if caps & caps::CONNECT_ATTRS != 0 && r.remaining() > 0 {
                let total =
                    usize::try_from(r.lenenc_int()?).map_err(|_| CodecError::InvalidFormat)?;
                let mut a = Reader::new(r.bytes(total)?);
                while a.remaining() > 0 {
                    if c.attrs.len() >= max_params {
                        return Err(CodecError::TooManyFields);
                    }
                    let k = a.lenenc_bytes()?.to_vec();
                    let v = a.lenenc_bytes()?.to_vec();
                    c.attrs.push((k, v));
                }
            }
            Command::ChangeUser(c)
        }
        0x16 => Command::StmtPrepare(r.rest().to_vec()),
        0x17 => {
            let body = r.rest().to_vec();
            let stmt = Reader::new(&body).u32()?;
            Command::StmtExecute { stmt, body }
        }
        0x18 => Command::StmtSendLongData {
            stmt: r.u32()?,
            param: r.u16()?,
            data: r.rest().to_vec(),
        },
        0x19 => Command::StmtClose(r.u32()?),
        0x1a => Command::StmtReset(r.u32()?),
        0x1b => Command::SetOption(r.u16()?),
        0x1c => Command::StmtFetch {
            stmt: r.u32()?,
            rows: r.u32()?,
        },
        0x1f => Command::ResetConnection,
        other => Command::Other {
            code: other,
            body: r.rest().to_vec(),
        },
    })
}

/// A command a would-be replica sends (`COM_BINLOG_DUMP`, `COM_BINLOG_DUMP_GTID`,
/// `COM_REGISTER_SLAVE`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ReplicationCommand {
    /// `binlog_dump`, `binlog_dump_gtid` or `register_replica`.
    pub command: &'static str,
    /// Server id the replica gives.
    pub server_id: u32,
    /// Flags (dumps).
    pub flags: u16,
    /// Binary log file asked for (dumps).
    pub file: Option<Vec<u8>>,
    /// Position asked for (dumps).
    pub position: Option<u64>,
    /// Bytes of the GTID set (`binlog_dump_gtid`).
    pub gtid_bytes: Option<u32>,
    /// Host the replica reports (registration).
    pub host: Option<Vec<u8>>,
    /// User the replica reports (registration).
    pub user: Option<Vec<u8>>,
    /// Password the replica reports (registration).
    pub password: Option<Vec<u8>>,
    /// Port the replica reports (registration).
    pub port: Option<u16>,
}

/// Parses a replication command body (after the command byte); `None` for other commands
/// or a body that does not parse.
pub fn parse_replication(code: u8, body: &[u8]) -> Option<ReplicationCommand> {
    let mut r = Reader::new(body);
    let mut c = ReplicationCommand::default();
    match code {
        0x12 => {
            c.command = "binlog_dump";
            c.position = Some(u64::from(r.u32().ok()?));
            c.flags = r.u16().ok()?;
            c.server_id = r.u32().ok()?;
            c.file = Some(r.rest().to_vec());
        }
        0x1e => {
            c.command = "binlog_dump_gtid";
            c.flags = r.u16().ok()?;
            c.server_id = r.u32().ok()?;
            let n = usize::try_from(r.u32().ok()?).ok()?;
            c.file = Some(r.bytes(n).ok()?.to_vec());
            c.position = Some(r.uint(8).ok()?);
            // BINLOG_THROUGH_GTID: the GTID set follows, with its size.
            if c.flags & 0x04 != 0 {
                c.gtid_bytes = Some(r.u32().ok()?);
            }
        }
        0x15 => {
            c.command = "register_replica";
            c.server_id = r.u32().ok()?;
            let field = |r: &mut Reader<'_>| -> Option<Vec<u8>> {
                let n = usize::from(r.u8().ok()?);
                Some(r.bytes(n).ok()?.to_vec())
            };
            c.host = Some(field(&mut r)?);
            c.user = Some(field(&mut r)?);
            c.password = Some(field(&mut r)?);
            c.port = Some(r.u16().ok()?);
        }
        _ => return None,
    }
    Some(c)
}

/// A parsed `COM_STMT_EXECUTE`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Execute {
    /// Statement id.
    pub stmt: u32,
    /// Cursor flags.
    pub flags: u8,
    /// Iteration count.
    pub iterations: u32,
    /// Parameters (types re-used from the previous execution when not re-bound).
    pub params: Vec<BinParam>,
    /// Types were sent with this execution.
    pub new_types: bool,
}

/// Parses a `COM_STMT_EXECUTE` body for a statement with `param_count` placeholders.
/// `previous` are the types bound by an earlier execution; `long_data` the indices of
/// parameters whose value was sent with `COM_STMT_SEND_LONG_DATA` (absent from the body).
pub fn parse_execute(
    body: &[u8],
    param_count: usize,
    previous: Option<&[(u8, bool)]>,
    caps: u32,
    max_params: usize,
    long_data: &[usize],
) -> Result<Execute, CodecError> {
    let mut r = Reader::new(body);
    let stmt = r.u32()?;
    let flags = r.u8()?;
    let iterations = r.u32()?;
    let mut count = param_count;
    // With query attributes the count is present when the statement has placeholders, or
    // when PARAMETER_COUNT_AVAILABLE says so (the reference reads it for `SELECT ?` sent
    // with flags 0: captured-mysql-8.4.13, prepared-erp).
    if caps & caps::QUERY_ATTRIBUTES != 0 && (param_count > 0 || flags & 0x08 != 0) {
        count = usize::try_from(r.lenenc_int()?).map_err(|_| CodecError::InvalidFormat)?;
    }
    if count > max_params {
        return Err(CodecError::TooManyFields);
    }
    let mut ex = Execute {
        stmt,
        flags,
        iterations,
        params: Vec::new(),
        new_types: false,
    };
    if count > 0 {
        let named = caps & caps::QUERY_ATTRIBUTES != 0;
        let (params, bound) = read_params(&mut r, count, previous, named, long_data)?;
        ex.params = params;
        ex.new_types = bound;
    }
    Ok(ex)
}

/// `COM_STMT_BULK_EXECUTE` (MariaDB, command byte 0xFA) bulk flags.
pub mod bulk_flags {
    /// `SEND_UNIT_RESULTS`: per-row affected rows and insert ids as a result set.
    pub const SEND_UNIT_RESULTS: u16 = 64;
    /// `SEND_TYPES_TO_SERVER`: parameter types precede the rows.
    pub const SEND_TYPES_TO_SERVER: u16 = 128;
}

/// A parsed `COM_STMT_BULK_EXECUTE` (MariaDB protocol documentation,
/// "COM_STMT_BULK_EXECUTE").
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BulkExecute {
    /// Statement id.
    pub stmt: u32,
    /// Bulk flags (see [`bulk_flags`]).
    pub flags: u16,
    /// Parameter types (type code, unsigned), sent or re-used.
    pub types: Vec<(u8, bool)>,
    /// Types were sent with this command.
    pub new_types: bool,
    /// One parameter list per row. `DEFAULT` and `IGNORE` indicators give a value-less
    /// parameter whose display text names the indicator.
    pub rows: Vec<Vec<BinParam>>,
}

/// Parameter indicators of a bulk row.
const BULK_NONE: u8 = 0;
const BULK_NULL: u8 = 1;
const BULK_DEFAULT: u8 = 2;
const BULK_IGNORE: u8 = 3;

/// Parses a `COM_STMT_BULK_EXECUTE` body (after the command byte) for a statement with
/// `param_count` placeholders. `previous` are the types bound earlier (needed when the
/// command sends none). More than `max_rows` rows is `TooManyFields`; a statement without
/// placeholders, unknown indicators and missing types are `InvalidFormat`.
pub fn parse_bulk_execute(
    body: &[u8],
    param_count: usize,
    previous: Option<&[(u8, bool)]>,
    max_rows: usize,
) -> Result<BulkExecute, CodecError> {
    let mut r = Reader::new(body);
    let stmt = r.u32()?;
    let flags = r.u16()?;
    if param_count == 0 {
        return Err(CodecError::InvalidFormat);
    }
    let new_types = flags & bulk_flags::SEND_TYPES_TO_SERVER != 0;
    let types: Vec<(u8, bool)> = if new_types {
        let mut t = Vec::with_capacity(param_count.min(r.remaining() / 2));
        for _ in 0..param_count {
            let code = r.u8()?;
            let f = r.u8()?;
            t.push((code, f & 0x80 != 0));
        }
        t
    } else {
        let prev = previous.ok_or(CodecError::InvalidFormat)?;
        if prev.len() != param_count {
            return Err(CodecError::InvalidFormat);
        }
        prev.to_vec()
    };
    let mut rows = Vec::new();
    while r.remaining() > 0 {
        if rows.len() >= max_rows {
            return Err(CodecError::TooManyFields);
        }
        let mut row = Vec::with_capacity(types.len());
        for (t, unsigned) in &types {
            let indicator = r.u8()?;
            let (value, display) = match indicator {
                BULK_NONE if *t != types::NULL => {
                    let raw = read_binary_value(&mut r, *t)?;
                    (Some(raw.to_vec()), binary_display(*t, *unsigned, raw))
                }
                BULK_NONE | BULK_NULL => (None, None),
                BULK_DEFAULT => (None, Some("DEFAULT".to_owned())),
                BULK_IGNORE => (None, Some("IGNORE".to_owned())),
                _ => return Err(CodecError::InvalidFormat),
            };
            row.push(BinParam {
                name: None,
                type_code: *t,
                unsigned: *unsigned,
                value,
                display,
            });
        }
        rows.push(row);
    }
    // A command without a row is malformed (captured-mariadb-11.8, maria-bulk).
    if rows.is_empty() {
        return Err(CodecError::InvalidFormat);
    }
    Ok(BulkExecute {
        stmt,
        flags,
        types,
        new_types,
        rows,
    })
}

/// Null bitmap, bound flag, types (with names when `named`), values. Returns the parameters
/// and whether types were sent. Parameters listed in `long_data` have no value in the body.
fn read_params(
    r: &mut Reader<'_>,
    count: usize,
    previous: Option<&[(u8, bool)]>,
    named: bool,
    long_data: &[usize],
) -> Result<(Vec<BinParam>, bool), CodecError> {
    let bitmap = r.bytes(count.div_ceil(8))?.to_vec();
    let bound = r.u8()?;
    let mut types: Vec<(u8, bool, Option<String>)> = Vec::with_capacity(count);
    if bound == 1 {
        for _ in 0..count {
            let t = r.u8()?;
            let f = r.u8()?;
            let name = if named {
                Some(String::from_utf8_lossy(r.lenenc_bytes()?).into_owned())
            } else {
                None
            };
            types.push((t, f & 0x80 != 0, name));
        }
    } else {
        let prev = previous.ok_or(CodecError::InvalidFormat)?;
        if prev.len() != count {
            return Err(CodecError::InvalidFormat);
        }
        types.extend(prev.iter().map(|(t, u)| (*t, *u, None)));
    }
    let mut out = Vec::with_capacity(count);
    for (i, (t, unsigned, name)) in types.into_iter().enumerate() {
        let null = bitmap.get(i / 8).is_some_and(|b| b & (1 << (i % 8)) != 0);
        if null || t == types::NULL || long_data.contains(&i) {
            out.push(BinParam {
                name,
                type_code: t,
                unsigned,
                value: None,
                display: None,
            });
            continue;
        }
        let raw = read_binary_value(r, t)?;
        let display = binary_display(t, unsigned, raw);
        out.push(BinParam {
            name,
            type_code: t,
            unsigned,
            value: Some(raw.to_vec()),
            display,
        });
    }
    Ok((out, bound == 1))
}

/// Column / value type codes (protocol constants).
pub mod types {
    /// DECIMAL.
    pub const DECIMAL: u8 = 0;
    /// TINYINT.
    pub const TINY: u8 = 1;
    /// SMALLINT.
    pub const SHORT: u8 = 2;
    /// INT.
    pub const LONG: u8 = 3;
    /// FLOAT.
    pub const FLOAT: u8 = 4;
    /// DOUBLE.
    pub const DOUBLE: u8 = 5;
    /// NULL.
    pub const NULL: u8 = 6;
    /// TIMESTAMP.
    pub const TIMESTAMP: u8 = 7;
    /// BIGINT.
    pub const LONGLONG: u8 = 8;
    /// MEDIUMINT.
    pub const INT24: u8 = 9;
    /// DATE.
    pub const DATE: u8 = 10;
    /// TIME.
    pub const TIME: u8 = 11;
    /// DATETIME.
    pub const DATETIME: u8 = 12;
    /// YEAR.
    pub const YEAR: u8 = 13;
    /// NEWDATE.
    pub const NEWDATE: u8 = 14;
    /// VARCHAR.
    pub const VARCHAR: u8 = 15;
    /// BIT.
    pub const BIT: u8 = 16;
    /// TIMESTAMP2.
    pub const TIMESTAMP2: u8 = 17;
    /// DATETIME2.
    pub const DATETIME2: u8 = 18;
    /// TIME2.
    pub const TIME2: u8 = 19;
    /// JSON.
    pub const JSON: u8 = 245;
    /// DECIMAL (new).
    pub const NEWDECIMAL: u8 = 246;
    /// ENUM.
    pub const ENUM: u8 = 247;
    /// SET.
    pub const SET: u8 = 248;
    /// TINYBLOB.
    pub const TINY_BLOB: u8 = 249;
    /// MEDIUMBLOB.
    pub const MEDIUM_BLOB: u8 = 250;
    /// LONGBLOB.
    pub const LONG_BLOB: u8 = 251;
    /// BLOB.
    pub const BLOB: u8 = 252;
    /// VARCHAR / VARBINARY.
    pub const VAR_STRING: u8 = 253;
    /// CHAR / BINARY.
    pub const STRING: u8 = 254;
    /// GEOMETRY.
    pub const GEOMETRY: u8 = 255;

    /// Names usable in descriptors.
    pub const NAMES: &[(&str, u8)] = &[
        ("decimal", DECIMAL),
        ("tiny", TINY),
        ("short", SHORT),
        ("long", LONG),
        ("float", FLOAT),
        ("double", DOUBLE),
        ("null", NULL),
        ("timestamp", TIMESTAMP),
        ("longlong", LONGLONG),
        ("int24", INT24),
        ("date", DATE),
        ("time", TIME),
        ("datetime", DATETIME),
        ("year", YEAR),
        ("newdate", NEWDATE),
        ("varchar", VARCHAR),
        ("bit", BIT),
        ("json", JSON),
        ("newdecimal", NEWDECIMAL),
        ("enum", ENUM),
        ("set", SET),
        ("tiny_blob", TINY_BLOB),
        ("medium_blob", MEDIUM_BLOB),
        ("long_blob", LONG_BLOB),
        ("blob", BLOB),
        ("var_string", VAR_STRING),
        ("string", STRING),
        ("geometry", GEOMETRY),
    ];

    /// Code for a type name.
    pub fn by_name(name: &str) -> Option<u8> {
        NAMES.iter().find(|(n, _)| *n == name).map(|(_, c)| *c)
    }
}

/// Reads one binary-protocol value of type `t` and returns its raw bytes (including the
/// length prefix for temporal types, excluding it for strings).
pub fn read_binary_value<'a>(r: &mut Reader<'a>, t: u8) -> Result<&'a [u8], CodecError> {
    use types::*;
    match t {
        TINY => r.bytes(1),
        SHORT | YEAR => r.bytes(2),
        LONG | INT24 | FLOAT => r.bytes(4),
        LONGLONG | DOUBLE => r.bytes(8),
        DATE | DATETIME | TIMESTAMP | TIME | NEWDATE | TIMESTAMP2 | DATETIME2 | TIME2 => {
            let n = r.u8()?;
            r.bytes(usize::from(n))
        }
        NULL => Ok(&[]),
        DECIMAL | NEWDECIMAL | VARCHAR | BIT | JSON | ENUM | SET | TINY_BLOB | MEDIUM_BLOB
        | LONG_BLOB | BLOB | VAR_STRING | STRING | GEOMETRY => r.lenenc_bytes(),
        _ => Err(CodecError::UnsupportedType),
    }
}

/// Display text for a binary value.
pub fn binary_display(t: u8, unsigned: bool, v: &[u8]) -> Option<String> {
    use types::*;
    let le = |b: &[u8]| b.iter().rev().fold(0u64, |a, &x| (a << 8) | u64::from(x));
    let signed = |b: &[u8]| {
        let bits = b.len().saturating_mul(8);
        let u = le(b);
        if bits == 0 || bits >= 64 {
            u as i64
        } else {
            let shift = 64 - bits as u32;
            ((u << shift) as i64) >> shift
        }
    };
    Some(match t {
        TINY | SHORT | YEAR | LONG | INT24 | LONGLONG => {
            if unsigned {
                le(v).to_string()
            } else {
                signed(v).to_string()
            }
        }
        FLOAT => f32::from_le_bytes(v.try_into().ok()?).to_string(),
        DOUBLE => f64::from_le_bytes(v.try_into().ok()?).to_string(),
        DATE | DATETIME | TIMESTAMP | NEWDATE => {
            let mut r = Reader::new(v);
            if v.is_empty() {
                return Some("0000-00-00".into());
            }
            let y = r.u16().ok()?;
            let m = r.u8().ok()?;
            let d = r.u8().ok()?;
            if v.len() < 7 {
                format!("{y:04}-{m:02}-{d:02}")
            } else {
                let h = r.u8().ok()?;
                let mi = r.u8().ok()?;
                let s = r.u8().ok()?;
                if v.len() >= 11 {
                    let us = r.u32().ok()?;
                    format!("{y:04}-{m:02}-{d:02} {h:02}:{mi:02}:{s:02}.{us:06}")
                } else {
                    format!("{y:04}-{m:02}-{d:02} {h:02}:{mi:02}:{s:02}")
                }
            }
        }
        TIME => {
            if v.is_empty() {
                return Some("00:00:00".into());
            }
            let mut r = Reader::new(v);
            let neg = r.u8().ok()? == 1;
            let days = r.u32().ok()?;
            let h = u64::from(r.u8().ok()?) + u64::from(days) * 24;
            let mi = r.u8().ok()?;
            let s = r.u8().ok()?;
            let sign = if neg { "-" } else { "" };
            format!("{sign}{h:02}:{mi:02}:{s:02}")
        }
        _ => match std::str::from_utf8(v) {
            Ok(s) => s.to_owned(),
            Err(_) => format!("0x{}", hex::encode(v)),
        },
    })
}

/// Binary-protocol encoding of a value given as text, for a column of type `t`.
/// `None`: the text does not fit the type.
///
/// Numbers, dates and times get their binary forms; every other type (DECIMAL and NEWDECIMAL,
/// JSON, GEOMETRY, BIT, ENUM, SET, strings and blobs) is a length-encoded string in both
/// protocols, so its bytes pass unchanged, including bytes that are not UTF-8 (the WKB of a
/// geometry, a binary blob).
pub fn text_to_binary(t: u8, unsigned: bool, text: &[u8]) -> Option<Vec<u8>> {
    use types::*;
    if !matches!(
        t,
        TINY | SHORT
            | YEAR
            | LONG
            | INT24
            | LONGLONG
            | FLOAT
            | DOUBLE
            | DATE
            | DATETIME
            | TIMESTAMP
            | NEWDATE
            | TIME
    ) {
        let mut out = Vec::with_capacity(text.len().saturating_add(9));
        put_lenenc_bytes(&mut out, text);
        return Some(out);
    }
    let s = std::str::from_utf8(text).ok()?.trim();
    let int = |n: usize| -> Option<Vec<u8>> {
        let v: i128 = s.parse().ok()?;
        let bits = n * 8;
        let ok = if unsigned {
            v >= 0 && v < (1i128 << bits)
        } else {
            v >= -(1i128 << (bits - 1)) && v < (1i128 << (bits - 1))
        };
        if !ok {
            return None;
        }
        Some((v as i64).to_le_bytes().get(..n)?.to_vec())
    };
    let mut out = Vec::new();
    match t {
        TINY => return int(1),
        SHORT | YEAR => return int(2),
        LONG | INT24 => return int(4),
        LONGLONG => {
            if unsigned {
                return Some(s.parse::<u64>().ok()?.to_le_bytes().to_vec());
            }
            return Some(s.parse::<i64>().ok()?.to_le_bytes().to_vec());
        }
        FLOAT => return Some(s.parse::<f32>().ok()?.to_le_bytes().to_vec()),
        DOUBLE => return Some(s.parse::<f64>().ok()?.to_le_bytes().to_vec()),
        DATE | DATETIME | TIMESTAMP | NEWDATE => {
            let (date, time) = s.split_once(' ').unwrap_or((s, ""));
            let mut dp = date.split('-');
            let y: u16 = dp.next()?.parse().ok()?;
            let m: u8 = dp.next()?.parse().ok()?;
            let d: u8 = dp.next()?.parse().ok()?;
            if time.is_empty() {
                if y == 0 && m == 0 && d == 0 {
                    return Some(vec![0]);
                }
                out.push(4);
                out.extend_from_slice(&y.to_le_bytes());
                out.extend_from_slice(&[m, d]);
                return Some(out);
            }
            let (hms, frac) = time.split_once('.').unwrap_or((time, ""));
            let mut tp = hms.split(':');
            let h: u8 = tp.next()?.parse().ok()?;
            let mi: u8 = tp.next()?.parse().ok()?;
            let sec: u8 = tp.next()?.parse().ok()?;
            let us = micros(frac)?;
            out.push(if us > 0 { 11 } else { 7 });
            out.extend_from_slice(&y.to_le_bytes());
            out.extend_from_slice(&[m, d, h, mi, sec]);
            if us > 0 {
                out.extend_from_slice(&us.to_le_bytes());
            }
            return Some(out);
        }
        TIME => {
            let (neg, rest) = match s.strip_prefix('-') {
                Some(r) => (true, r),
                None => (false, s),
            };
            let (hms, frac) = rest.split_once('.').unwrap_or((rest, ""));
            let mut tp = hms.split(':');
            let h: u32 = tp.next()?.parse().ok()?;
            let mi: u8 = tp.next()?.parse().ok()?;
            let sec: u8 = tp.next()?.parse().ok()?;
            let us = micros(frac)?;
            if h == 0 && mi == 0 && sec == 0 && us == 0 {
                return Some(vec![0]);
            }
            out.push(if us > 0 { 12 } else { 8 });
            out.push(u8::from(neg));
            out.extend_from_slice(&(h / 24).to_le_bytes());
            out.extend_from_slice(&[u8::try_from(h % 24).ok()?, mi, sec]);
            if us > 0 {
                out.extend_from_slice(&us.to_le_bytes());
            }
            return Some(out);
        }
        _ => {}
    }
    put_lenenc_bytes(&mut out, text);
    Some(out)
}

fn micros(frac: &str) -> Option<u32> {
    if frac.is_empty() {
        return Some(0);
    }
    if frac.len() > 6 || !frac.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let padded = format!("{frac:0<6}");
    padded.parse().ok()
}

// ---------------------------------------------------------------------------------------------
// Encoders
// ---------------------------------------------------------------------------------------------

/// A column definition (`ColumnDefinition41`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ColumnDef {
    /// Catalog (normally `def`).
    pub catalog: String,
    /// Schema.
    pub schema: String,
    /// Table alias.
    pub table: String,
    /// Physical table.
    pub org_table: String,
    /// Column alias.
    pub name: String,
    /// Physical column.
    pub org_name: String,
    /// Character set number.
    pub charset: u16,
    /// Maximum length.
    pub length: u32,
    /// Type code.
    pub type_code: u8,
    /// Flags.
    pub flags: u16,
    /// Decimals.
    pub decimals: u8,
    /// MariaDB extended metadata: the type name (`json`, `point`), sent only when
    /// `extended_metadata` is negotiated.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub extended_type: Option<String>,
    /// MariaDB extended metadata: the format, sent only when `extended_metadata` is
    /// negotiated.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub extended_format: Option<String>,
}

/// Payload builders.
pub mod enc {
    use super::*;

    /// `ColumnDefinition41`; `default` is appended for `COM_FIELD_LIST`.
    pub fn column(c: &ColumnDef, default: Option<&[u8]>) -> Vec<u8> {
        column_ext(c, default, false)
    }

    /// `ColumnDefinition41`; with `extended` (MariaDB `extended_metadata` negotiated) the
    /// extended-metadata string follows the column name: entries of a type byte (0: type,
    /// 1: format) and a length-encoded value, the whole as one length-encoded string.
    pub fn column_ext(c: &ColumnDef, default: Option<&[u8]>, extended: bool) -> Vec<u8> {
        let mut p = Vec::new();
        for s in [
            &c.catalog,
            &c.schema,
            &c.table,
            &c.org_table,
            &c.name,
            &c.org_name,
        ] {
            put_lenenc_bytes(&mut p, s.as_bytes());
        }
        if extended {
            let mut x = Vec::new();
            for (kind, v) in [(0u8, &c.extended_type), (1u8, &c.extended_format)] {
                if let Some(v) = v {
                    x.push(kind);
                    put_lenenc_bytes(&mut x, v.as_bytes());
                }
            }
            put_lenenc_bytes(&mut p, &x);
        }
        put_lenenc(&mut p, 0x0c);
        p.extend_from_slice(&c.charset.to_le_bytes());
        p.extend_from_slice(&c.length.to_le_bytes());
        p.push(c.type_code);
        p.extend_from_slice(&c.flags.to_le_bytes());
        p.push(c.decimals);
        p.extend_from_slice(&[0, 0]);
        if let Some(d) = default {
            put_lenenc_bytes(&mut p, d);
        }
        p
    }

    /// Text row: length-encoded strings, NULL as 0xFB.
    pub fn text_row(cells: &[Option<Vec<u8>>]) -> Vec<u8> {
        let mut p = Vec::new();
        for c in cells {
            match c {
                None => p.push(0xfb),
                Some(v) => put_lenenc_bytes(&mut p, v),
            }
        }
        p
    }

    /// Binary row from already-encoded values (NULL bitmap with offset 2).
    pub fn binary_row(cells: &[Option<Vec<u8>>]) -> Vec<u8> {
        let mut p = vec![0u8];
        let mut bitmap = vec![0u8; (cells.len() + 7 + 2) / 8];
        for (i, c) in cells.iter().enumerate() {
            if c.is_none() {
                let bit = i + 2;
                if let Some(b) = bitmap.get_mut(bit / 8) {
                    *b |= 1 << (bit % 8);
                }
            }
        }
        p.extend_from_slice(&bitmap);
        for v in cells.iter().flatten() {
            p.extend_from_slice(v);
        }
        p
    }

    /// OK packet (header 0x00, or 0xFE when it replaces an EOF).
    #[allow(clippy::too_many_arguments)]
    pub fn ok(
        header: u8,
        affected: u64,
        last_id: u64,
        status: u16,
        warnings: u16,
        info: &[u8],
        session_state: Option<&[u8]>,
        caps_: u32,
    ) -> Vec<u8> {
        let mut p = vec![header];
        put_lenenc(&mut p, affected);
        put_lenenc(&mut p, last_id);
        if caps_ & caps::PROTOCOL_41 != 0 {
            p.extend_from_slice(&status.to_le_bytes());
            p.extend_from_slice(&warnings.to_le_bytes());
        } else if caps_ & caps::TRANSACTIONS != 0 {
            p.extend_from_slice(&status.to_le_bytes());
        }
        if caps_ & caps::SESSION_TRACK != 0 {
            if !info.is_empty() || session_state.is_some() {
                put_lenenc_bytes(&mut p, info);
            }
            if let Some(s) = session_state
                && status & status::SESSION_STATE_CHANGED != 0
            {
                put_lenenc_bytes(&mut p, s);
            }
        } else if !info.is_empty() {
            // Without session tracking both servers still write the information with its
            // length (MySQL 8.4.13 and MariaDB 11.8.10, read from the wire).
            put_lenenc_bytes(&mut p, info);
        }
        p
    }

    /// ERR packet; the SQL state is included only with the 4.1 protocol.
    pub fn err(code: u16, state: &str, message: &[u8], protocol41: bool) -> Vec<u8> {
        let mut p = vec![0xff];
        p.extend_from_slice(&code.to_le_bytes());
        if protocol41 {
            p.push(b'#');
            let mut st = state.as_bytes().to_vec();
            st.resize(5, b'0');
            p.extend_from_slice(&st);
        }
        p.extend_from_slice(message);
        p
    }

    /// EOF packet.
    pub fn eof(warnings: u16, status: u16, caps_: u32) -> Vec<u8> {
        let mut p = vec![0xfe];
        if caps_ & caps::PROTOCOL_41 != 0 {
            p.extend_from_slice(&warnings.to_le_bytes());
            p.extend_from_slice(&status.to_le_bytes());
        }
        p
    }

    /// `COM_STMT_PREPARE` OK.
    pub fn prepare_ok(stmt: u32, columns: u16, params: u16, warnings: u16) -> Vec<u8> {
        let mut p = vec![0u8];
        p.extend_from_slice(&stmt.to_le_bytes());
        p.extend_from_slice(&columns.to_le_bytes());
        p.extend_from_slice(&params.to_le_bytes());
        p.push(0);
        p.extend_from_slice(&warnings.to_le_bytes());
        p
    }

    /// `COM_STMT_PREPARE_OK` with the `metadata_follows` byte (`optional_resultset_metadata`).
    pub fn prepare_ok_metadata(
        stmt: u32,
        columns: u16,
        params: u16,
        warnings: u16,
        metadata_follows: u8,
    ) -> Vec<u8> {
        let mut p = prepare_ok(stmt, columns, params, warnings);
        p.push(metadata_follows);
        p
    }

    /// Session state change entry: type byte + length-encoded data.
    pub fn track_entry(out: &mut Vec<u8>, kind: u8, data: &[u8]) {
        out.push(kind);
        put_lenenc_bytes(out, data);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lenenc_round_trip() {
        for v in [
            0u64,
            250,
            251,
            65535,
            65536,
            0xff_ffff,
            0x100_0000,
            u64::MAX,
        ] {
            let mut b = Vec::new();
            put_lenenc(&mut b, v);
            assert_eq!(Reader::new(&b).lenenc_int(), Ok(v), "{v}");
        }
        assert_eq!(Reader::new(&[0xfb]).lenenc(), Ok(None));
        assert_eq!(
            Reader::new(&[0xff]).lenenc(),
            Err(CodecError::InvalidFormat)
        );
        assert_eq!(
            Reader::new(&[0xfd, 1]).lenenc(),
            Err(CodecError::InsufficientData)
        );
        let mut b = Vec::new();
        put_lenenc(&mut b, 300);
        assert_eq!(b, [0xfc, 0x2c, 0x01]);
    }

    #[test]
    fn framing_splits_at_max() {
        let mut out = Vec::new();
        let mut seq = 7;
        frame(&mut out, &mut seq, b"abc");
        assert_eq!(out, [3, 0, 0, 7, b'a', b'b', b'c']);
        assert_eq!(seq, 8);
        let big = vec![1u8; MAX_PACKET_PAYLOAD];
        let mut out = Vec::new();
        let mut seq = 0;
        frame(&mut out, &mut seq, &big);
        assert_eq!(out.len(), 4 + MAX_PACKET_PAYLOAD + 4);
        assert_eq!(&out[..4], &[0xff, 0xff, 0xff, 0]);
        assert_eq!(&out[out.len() - 4..], &[0, 0, 0, 1]);
        assert_eq!(seq, 2);
    }

    #[test]
    fn handshake_response_41() {
        let mut p = Vec::new();
        let c = caps::PROTOCOL_41
            | caps::SECURE_CONNECTION
            | caps::PLUGIN_AUTH
            | caps::CONNECT_WITH_DB
            | caps::CONNECT_ATTRS
            | caps::PLUGIN_AUTH_LENENC_CLIENT_DATA;
        p.extend_from_slice(&c.to_le_bytes());
        p.extend_from_slice(&16_777_216u32.to_le_bytes());
        p.push(45);
        p.extend_from_slice(&[0; 23]);
        p.extend_from_slice(b"root\0");
        p.extend_from_slice(&[3, 1, 2, 3]);
        p.extend_from_slice(b"shop\0");
        p.extend_from_slice(b"mysql_native_password\0");
        let mut attrs = Vec::new();
        put_lenenc_bytes(&mut attrs, b"_client_name");
        put_lenenc_bytes(&mut attrs, b"x");
        put_lenenc_bytes(&mut p, &attrs);
        let ClientHello::Response(h) = parse_client_hello(&p, 8).unwrap() else {
            panic!()
        };
        assert_eq!(h.user, b"root");
        assert_eq!(h.auth, [1, 2, 3]);
        assert_eq!(h.database.as_deref(), Some(&b"shop"[..]));
        assert_eq!(h.plugin.as_deref(), Some(&b"mysql_native_password"[..]));
        assert_eq!(h.attrs, [(b"_client_name".to_vec(), b"x".to_vec())]);
        assert_eq!(h.charset, 45);
        // SSL request: the first 32 bytes only.
        let mut s = Vec::new();
        s.extend_from_slice(&(c | caps::SSL).to_le_bytes());
        s.extend_from_slice(&[0, 0, 0, 1, 33]);
        s.extend_from_slice(&[0; 23]);
        assert!(matches!(
            parse_client_hello(&s, 8),
            Ok(ClientHello::Ssl { charset: 33, .. })
        ));
        assert_eq!(
            parse_client_hello(&s[..20], 8),
            Err(CodecError::InsufficientData)
        );
    }

    #[test]
    fn commands_and_execute() {
        assert_eq!(parse_command(&[0x0e], 0, 8), Ok(Command::Ping));
        assert_eq!(
            parse_command(b"\x03select 1", 0, 8),
            Ok(Command::Query {
                attrs: vec![],
                text: b"select 1".to_vec()
            })
        );
        // Query attributes: one VARCHAR attribute named "a" with value "b".
        let mut q = vec![0x03, 1, 1, 0, 1, types::VAR_STRING, 0, 1, b'a', 1, b'b'];
        q.extend_from_slice(b"select 2");
        let Command::Query { attrs, text } = parse_command(&q, caps::QUERY_ATTRIBUTES, 8).unwrap()
        else {
            panic!()
        };
        assert_eq!(text, b"select 2");
        assert_eq!(attrs[0].name.as_deref(), Some("a"));
        assert_eq!(attrs[0].display.as_deref(), Some("b"));
        // Execute: two params, LONG 5 and NULL.
        let mut e = vec![1, 0, 0, 0, 0, 1, 0, 0, 0];
        e.push(0b10); // second is NULL
        e.push(1);
        e.extend_from_slice(&[types::LONG, 0, types::VAR_STRING, 0]);
        e.extend_from_slice(&5i32.to_le_bytes());
        let ex = parse_execute(&e, 2, None, 0, 8, &[]).unwrap();
        assert_eq!(ex.params[0].display.as_deref(), Some("5"));
        assert_eq!(ex.params[1].value, None);
        // Re-execution without types needs earlier types.
        let mut e2 = vec![1, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0];
        e2.extend_from_slice(&7i32.to_le_bytes());
        e2.push(0);
        assert_eq!(
            parse_execute(&e2, 2, None, 0, 8, &[]),
            Err(CodecError::InvalidFormat)
        );
        assert_eq!(
            parse_command(&[0x17, 1], 0, 8),
            Err(CodecError::InsufficientData)
        );
    }

    #[test]
    fn binary_values() {
        assert_eq!(
            text_to_binary(types::LONG, false, b"-2"),
            Some((-2i32).to_le_bytes().to_vec())
        );
        assert_eq!(text_to_binary(types::TINY, false, b"300"), None);
        assert_eq!(text_to_binary(types::TINY, true, b"255"), Some(vec![255]));
        assert_eq!(
            text_to_binary(types::DATETIME, false, b"2026-01-02 03:04:05"),
            Some(vec![7, 0xea, 0x07, 1, 2, 3, 4, 5])
        );
        assert_eq!(
            text_to_binary(types::TIME, false, b"-25:00:01"),
            Some(vec![8, 1, 1, 0, 0, 0, 1, 0, 1])
        );
        assert_eq!(
            text_to_binary(types::VAR_STRING, false, b"ab"),
            Some(vec![2, b'a', b'b'])
        );
        assert_eq!(
            binary_display(types::TINY, false, &[0xff]).as_deref(),
            Some("-1")
        );
        assert_eq!(
            binary_display(types::TINY, true, &[0xff]).as_deref(),
            Some("255")
        );
        assert_eq!(
            binary_display(types::DATETIME, false, &[0xea, 0x07, 1, 2, 3, 4, 5]).as_deref(),
            Some("2026-01-02 03:04:05")
        );
        let row = enc::binary_row(&[Some(vec![1]), None, Some(vec![2])]);
        assert_eq!(row, [0, 0b1000, 1, 2]);
    }

    #[test]
    fn packets() {
        assert_eq!(
            enc::err(1045, "28000", b"no", true),
            [
                0xff, 0x15, 0x04, b'#', b'2', b'8', b'0', b'0', b'0', b'n', b'o'
            ]
        );
        assert_eq!(
            enc::err(1040, "08004", b"x", false),
            [0xff, 0x10, 0x04, b'x']
        );
        assert_eq!(enc::eof(0, 2, caps::PROTOCOL_41), [0xfe, 0, 0, 2, 0]);
        assert_eq!(
            enc::ok(0, 1, 0, 2, 0, b"", None, caps::PROTOCOL_41),
            [0, 1, 0, 2, 0, 0, 0]
        );
        let c = ColumnDef {
            catalog: "def".into(),
            name: "a".into(),
            charset: 63,
            length: 11,
            type_code: types::LONG,
            ..ColumnDef::default()
        };
        let p = enc::column(&c, None);
        assert_eq!(
            p,
            [
                3, b'd', b'e', b'f', 0, 0, 0, 1, b'a', 0, 0x0c, 63, 0, 11, 0, 0, 0, 3, 0, 0, 0, 0,
                0
            ]
        );
    }
}
