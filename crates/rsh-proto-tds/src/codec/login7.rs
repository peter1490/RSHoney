//! The `LOGIN7` record.
//!
//! A fixed part (94 bytes from protocol 7.2, 86 before) holds scalars and, for every
//! variable field, a little-endian offset and length (in characters for text, bytes for the
//! SSPI blob). Every offset and length is checked against the record; a field outside it is a
//! fatal error, irregularities that a tolerant server could accept are reported as
//! [`LoginIssue`]s. The password is obfuscated (nibble swap, then XOR `0xA5`) and is returned
//! in clear.

use serde::{Deserialize, Serialize};

use super::{CodecError, Cursor, ucs2};

/// Fixed part of a 7.2+ record.
pub const FIXED_LEN_72: usize = 94;
/// Fixed part of a 7.0 / 7.1 record.
pub const FIXED_LEN_70: usize = 86;
/// Longest name the protocol allows for most text fields, in characters.
pub const MAX_NAME_CHARS: usize = 128;

/// `OptionFlags2` bit: integrated (SSPI) authentication.
pub const FLAG2_INTEGRATED_SECURITY: u8 = 0x80;
/// `OptionFlags3` bit: the client asks to change the password.
pub const FLAG3_CHANGE_PASSWORD: u8 = 0x01;
/// `OptionFlags3` bit: the extension field points at feature extensions.
pub const FLAG3_EXTENSION: u8 = 0x10;

/// Feature extension identifiers.
pub mod feature {
    /// Session recovery.
    pub const SESSION_RECOVERY: u8 = 0x01;
    /// Federated authentication.
    pub const FEDAUTH: u8 = 0x02;
    /// Column encryption.
    pub const COLUMN_ENCRYPTION: u8 = 0x04;
    /// Global transactions.
    pub const GLOBAL_TRANSACTIONS: u8 = 0x05;
    /// Azure SQL support.
    pub const AZURE_SQL_SUPPORT: u8 = 0x08;
    /// Data classification.
    pub const DATA_CLASSIFICATION: u8 = 0x09;
    /// UTF-8 support.
    pub const UTF8_SUPPORT: u8 = 0x0A;
    /// Azure SQL DNS caching.
    pub const AZURE_SQL_DNS_CACHING: u8 = 0x0B;
    /// End of the feature list.
    pub const TERMINATOR: u8 = 0xFF;
}

/// Federated authentication libraries.
pub mod fedauth_library {
    /// A token passed in the login record.
    pub const SECURITY_TOKEN: u8 = 0x01;
    /// A token obtained by the client from an identity provider (ADAL / MSAL workflow).
    pub const MSAL: u8 = 0x02;
}

/// Obfuscates a UTF-16LE password the way clients do.
pub fn obfuscate(clear: &[u8]) -> Vec<u8> {
    clear.iter().map(|&b| b.rotate_right(4) ^ 0xA5).collect()
}

/// Reverses [`obfuscate`].
pub fn deobfuscate(wire: &[u8]) -> Vec<u8> {
    wire.iter().map(|&b| (b ^ 0xA5).rotate_right(4)).collect()
}

/// One feature extension.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Feature {
    /// Feature identifier ([`feature`]).
    pub id: u8,
    /// Raw feature data.
    #[serde(with = "super::hex_bytes")]
    pub data: Vec<u8>,
}

/// Federated authentication request decoded from a `FEDAUTH` feature.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FedAuthRequest {
    /// Library ([`fedauth_library`]).
    pub library: u8,
    /// The client asks the server to echo the nonce.
    pub echo: bool,
    /// Token carried in the record (security-token library).
    #[serde(with = "super::hex_bytes")]
    pub token: Vec<u8>,
    /// Nonce carried after the token.
    #[serde(with = "super::hex_bytes")]
    pub nonce: Vec<u8>,
    /// Workflow byte (MSAL library).
    pub workflow: Option<u8>,
}

impl Feature {
    /// Decodes a `FEDAUTH` feature.
    pub fn fed_auth(&self) -> Option<FedAuthRequest> {
        if self.id != feature::FEDAUTH {
            return None;
        }
        let mut c = Cursor::new(&self.data);
        let opts = c.u8().ok()?;
        let library = opts >> 1;
        let echo = opts & 1 == 1;
        let mut req = FedAuthRequest {
            library,
            echo,
            token: Vec::new(),
            nonce: Vec::new(),
            workflow: None,
        };
        match library {
            fedauth_library::SECURITY_TOKEN => {
                let len = c.u32_le().ok()?;
                req.token = c.take(usize::try_from(len).ok()?).ok()?.to_vec();
                req.nonce = c.rest().to_vec();
            }
            fedauth_library::MSAL => {
                req.workflow = c.u8().ok();
            }
            _ => {}
        }
        Some(req)
    }
}

/// Irregularities a tolerant parser accepts.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum LoginIssue {
    /// The length field differs from the message length.
    LengthMismatch {
        /// Declared length.
        declared: u32,
        /// Bytes received.
        actual: usize,
    },
    /// A non-empty field points inside the fixed part.
    OverlapsFixedPart {
        /// Field name.
        field: String,
    },
    /// A text field is longer than the protocol allows.
    FieldTooLong {
        /// Field name.
        field: String,
        /// Its length in characters.
        chars: usize,
    },
    /// A text field is not well-formed UTF-16.
    InvalidUtf16 {
        /// Field name.
        field: String,
    },
    /// The extension field is set without the extension flag, or the reverse.
    ExtensionMismatch,
    /// Feature extensions not terminated by `0xFF`.
    FeaturesUnterminated,
}

/// The `(offset, length)` pair of a variable field.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FieldRef {
    /// Offset from the start of the record.
    pub offset: u16,
    /// Length in characters (text) or bytes (binary).
    pub length: u16,
}

/// A validated `LOGIN7` record.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Login7 {
    /// Length field.
    pub declared_length: u32,
    /// Requested protocol version (as a little-endian integer, e.g. `0x74000004`).
    pub tds_version: u32,
    /// Requested packet size.
    pub packet_size: u32,
    /// Client program version.
    pub client_prog_ver: u32,
    /// Client process identifier.
    pub client_pid: u32,
    /// Connection identifier.
    pub connection_id: u32,
    /// `OptionFlags1`.
    pub option_flags1: u8,
    /// `OptionFlags2`.
    pub option_flags2: u8,
    /// `TypeFlags`.
    pub type_flags: u8,
    /// `OptionFlags3`.
    pub option_flags3: u8,
    /// Client time zone, minutes.
    pub client_time_zone: i32,
    /// Client locale identifier.
    pub client_lcid: u32,
    /// Client host name.
    pub hostname: String,
    /// Login name.
    pub username: String,
    /// Password in clear, as UTF-16LE.
    #[serde(with = "super::hex_bytes")]
    pub password: Vec<u8>,
    /// Application name.
    pub app_name: String,
    /// Server name the client thinks it is talking to.
    pub server_name: String,
    /// Client interface (library) name.
    pub client_interface: String,
    /// Initial language.
    pub language: String,
    /// Initial database.
    pub database: String,
    /// Client identifier (usually a MAC address).
    #[serde(with = "super::hex_bytes")]
    pub client_id: Vec<u8>,
    /// First SSPI token.
    #[serde(with = "super::hex_bytes")]
    pub sspi: Vec<u8>,
    /// Database file to attach.
    pub attach_db_file: String,
    /// New password in clear (UTF-16LE), when the client asks to change it.
    #[serde(with = "super::hex_bytes")]
    pub change_password: Vec<u8>,
    /// The raw extension (or unused) field reference.
    pub extension_ref: FieldRef,
    /// Feature extensions in wire order.
    pub features: Vec<Feature>,
    /// Size of the fixed part that was used.
    pub fixed_len: usize,
    /// Tolerated irregularities.
    pub issues: Vec<LoginIssue>,
}

/// Limits applied while parsing.
#[derive(Clone, Copy, Debug)]
pub struct LoginLimits {
    /// Most feature extensions accepted.
    pub max_features: usize,
}

impl Default for LoginLimits {
    fn default() -> Self {
        Self { max_features: 32 }
    }
}

struct Fields<'a> {
    record: &'a [u8],
    fixed_len: usize,
    issues: Vec<LoginIssue>,
}

impl Fields<'_> {
    fn bytes(&mut self, name: &str, r: FieldRef, unit: usize) -> Result<Vec<u8>, CodecError> {
        if r.length == 0 {
            return Ok(Vec::new());
        }
        let start = usize::from(r.offset);
        let len = usize::from(r.length) * unit;
        let end = start + len;
        let slice = self.record.get(start..end).ok_or_else(|| {
            CodecError::invalid(
                start,
                format!("field {name} ({start}..{end}) outside the record"),
            )
        })?;
        if start < self.fixed_len {
            self.issues
                .push(LoginIssue::OverlapsFixedPart { field: name.into() });
        }
        Ok(slice.to_vec())
    }

    fn text(&mut self, name: &str, r: FieldRef) -> Result<String, CodecError> {
        let raw = self.bytes(name, r, 2)?;
        if usize::from(r.length) > MAX_NAME_CHARS {
            self.issues.push(LoginIssue::FieldTooLong {
                field: name.into(),
                chars: usize::from(r.length),
            });
        }
        match ucs2::decode_strict(&raw) {
            Some(s) => Ok(s),
            None => {
                self.issues
                    .push(LoginIssue::InvalidUtf16 { field: name.into() });
                Ok(ucs2::decode_lossy(&raw))
            }
        }
    }
}

fn field_ref(c: &mut Cursor<'_>) -> Result<FieldRef, CodecError> {
    Ok(FieldRef {
        offset: c.u16_le()?,
        length: c.u16_le()?,
    })
}

/// Parses and validates a `LOGIN7` payload.
pub fn parse(payload: &[u8], limits: LoginLimits) -> Result<Login7, CodecError> {
    let mut c = Cursor::new(payload);
    let declared_length = c.u32_le()?;
    let tds_version = c.u32_le()?;
    let fixed_len = if tds_version >= 0x7200_0000 {
        FIXED_LEN_72
    } else {
        FIXED_LEN_70
    };
    if payload.len() < fixed_len {
        return Err(CodecError::Truncated {
            offset: payload.len(),
            needed: fixed_len - payload.len(),
        });
    }
    let declared = usize::try_from(declared_length).unwrap_or(usize::MAX);
    if declared < fixed_len {
        return Err(CodecError::invalid(
            0,
            format!("declared length {declared_length} shorter than the fixed part"),
        ));
    }
    if declared > payload.len() {
        return Err(CodecError::Truncated {
            offset: payload.len(),
            needed: declared - payload.len(),
        });
    }
    let mut issues = Vec::new();
    if declared != payload.len() {
        issues.push(LoginIssue::LengthMismatch {
            declared: declared_length,
            actual: payload.len(),
        });
    }
    let record = &payload[..declared];

    let packet_size = c.u32_le()?;
    let client_prog_ver = c.u32_le()?;
    let client_pid = c.u32_le()?;
    let connection_id = c.u32_le()?;
    let option_flags1 = c.u8()?;
    let option_flags2 = c.u8()?;
    let type_flags = c.u8()?;
    let option_flags3 = c.u8()?;
    let client_time_zone = c.i32_le()?;
    let client_lcid = c.u32_le()?;
    let host_ref = field_ref(&mut c)?;
    let user_ref = field_ref(&mut c)?;
    let pass_ref = field_ref(&mut c)?;
    let app_ref = field_ref(&mut c)?;
    let server_ref = field_ref(&mut c)?;
    let ext_ref = field_ref(&mut c)?;
    let intname_ref = field_ref(&mut c)?;
    let lang_ref = field_ref(&mut c)?;
    let db_ref = field_ref(&mut c)?;
    let client_id = c.take(6)?.to_vec();
    let sspi_ref = field_ref(&mut c)?;
    let attach_ref = field_ref(&mut c)?;
    let (change_ref, sspi_long) = if fixed_len == FIXED_LEN_72 {
        (field_ref(&mut c)?, c.u32_le()?)
    } else {
        (FieldRef::default(), 0)
    };

    let mut f = Fields {
        record,
        fixed_len,
        issues,
    };
    let hostname = f.text("hostname", host_ref)?;
    let username = f.text("username", user_ref)?;
    let password = deobfuscate(&f.bytes("password", pass_ref, 2)?);
    let app_name = f.text("app_name", app_ref)?;
    let server_name = f.text("server_name", server_ref)?;
    let client_interface = f.text("client_interface", intname_ref)?;
    let language = f.text("language", lang_ref)?;
    let database = f.text("database", db_ref)?;
    let attach_db_file = f.text("attach_db_file", attach_ref)?;
    let change_password = deobfuscate(&f.bytes("change_password", change_ref, 2)?);

    let sspi = if sspi_ref.length == u16::MAX && fixed_len == FIXED_LEN_72 {
        let start = usize::from(sspi_ref.offset);
        let len = usize::try_from(sspi_long).unwrap_or(usize::MAX);
        let end = start.saturating_add(len);
        record
            .get(start..end)
            .ok_or_else(|| CodecError::invalid(start, "long SSPI field outside the record"))?
            .to_vec()
    } else {
        f.bytes("sspi", sspi_ref, 1)?
    };

    let mut features = Vec::new();
    let wants_ext = option_flags3 & FLAG3_EXTENSION != 0;
    if wants_ext {
        if ext_ref.length < 4 {
            f.issues.push(LoginIssue::ExtensionMismatch);
        } else {
            let pointer = f.bytes("extension", ext_ref, 1)?;
            let off = u32::from_le_bytes([pointer[0], pointer[1], pointer[2], pointer[3]]);
            let off = usize::try_from(off).unwrap_or(usize::MAX);
            if off < fixed_len || off >= record.len() {
                return Err(CodecError::invalid(
                    usize::from(ext_ref.offset),
                    format!("feature extension offset {off} outside the record"),
                ));
            }
            let mut fc = Cursor::at(record, off);
            loop {
                let Some(id) = fc.peek_u8() else {
                    f.issues.push(LoginIssue::FeaturesUnterminated);
                    break;
                };
                fc.u8()?;
                if id == feature::TERMINATOR {
                    break;
                }
                if features.len() >= limits.max_features {
                    return Err(CodecError::Limit(format!(
                        "more than {} feature extensions",
                        limits.max_features
                    )));
                }
                let len = fc.u32_le()?;
                let data = fc.take(usize::try_from(len).unwrap_or(usize::MAX))?;
                features.push(Feature {
                    id,
                    data: data.to_vec(),
                });
            }
        }
    }

    Ok(Login7 {
        declared_length,
        tds_version,
        packet_size,
        client_prog_ver,
        client_pid,
        connection_id,
        option_flags1,
        option_flags2,
        type_flags,
        option_flags3,
        client_time_zone,
        client_lcid,
        hostname,
        username,
        password,
        app_name,
        server_name,
        client_interface,
        language,
        database,
        client_id,
        sspi,
        attach_db_file,
        change_password,
        extension_ref: ext_ref,
        features,
        fixed_len,
        issues: f.issues,
    })
}

impl Login7 {
    /// The client asks for integrated (SSPI) authentication.
    pub fn integrated_security(&self) -> bool {
        self.option_flags2 & FLAG2_INTEGRATED_SECURITY != 0
    }

    /// The first federated-authentication request, if any.
    pub fn fed_auth(&self) -> Option<FedAuthRequest> {
        self.features.iter().find_map(Feature::fed_auth)
    }

    /// Password as text, or the raw UTF-16LE bytes when not well formed.
    pub fn password_text(&self) -> Result<String, Vec<u8>> {
        ucs2::decode_strict(&self.password).ok_or_else(|| self.password.clone())
    }

    /// New password as text, if a change was requested.
    pub fn change_password_text(&self) -> Option<Result<String, Vec<u8>>> {
        if self.change_password.is_empty() {
            return None;
        }
        Some(ucs2::decode_strict(&self.change_password).ok_or_else(|| self.change_password.clone()))
    }
}

/// Builds `LOGIN7` records (for tests, clients and fuzzing).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Login7Builder {
    /// Protocol version.
    pub tds_version: u32,
    /// Requested packet size.
    pub packet_size: u32,
    /// Client program version.
    pub client_prog_ver: u32,
    /// Client process identifier.
    pub client_pid: u32,
    /// Connection identifier.
    pub connection_id: u32,
    /// `OptionFlags1`.
    pub option_flags1: u8,
    /// `OptionFlags2`.
    pub option_flags2: u8,
    /// `TypeFlags`.
    pub type_flags: u8,
    /// `OptionFlags3` (the extension bit is set automatically when features are given).
    pub option_flags3: u8,
    /// Time zone.
    pub client_time_zone: i32,
    /// Locale.
    pub client_lcid: u32,
    /// Host name.
    pub hostname: String,
    /// Login name.
    pub username: String,
    /// Password in clear.
    pub password: String,
    /// Application name.
    pub app_name: String,
    /// Server name.
    pub server_name: String,
    /// Client interface name.
    pub client_interface: String,
    /// Language.
    pub language: String,
    /// Database.
    pub database: String,
    /// Client identifier.
    pub client_id: [u8; 6],
    /// SSPI token.
    pub sspi: Vec<u8>,
    /// Database file to attach.
    pub attach_db_file: String,
    /// New password.
    pub change_password: String,
    /// Feature extensions.
    pub features: Vec<Feature>,
}

impl Default for Login7Builder {
    fn default() -> Self {
        Self {
            tds_version: 0x7400_0004,
            packet_size: 4096,
            client_prog_ver: 0x0700_0000,
            client_pid: 4242,
            connection_id: 0,
            option_flags1: 0xE0,
            option_flags2: 0x03,
            type_flags: 0,
            option_flags3: 0,
            client_time_zone: 0,
            client_lcid: 0x0409,
            hostname: "WS01".into(),
            username: "sa".into(),
            password: "Password1".into(),
            app_name: "test-client".into(),
            server_name: "db.example.test".into(),
            client_interface: "test-lib".into(),
            language: String::new(),
            database: String::new(),
            client_id: [0, 0x50, 0x56, 1, 2, 3],
            sspi: Vec::new(),
            attach_db_file: String::new(),
            change_password: String::new(),
            features: Vec::new(),
        }
    }
}

impl Login7Builder {
    /// Encodes the record.
    pub fn encode(&self) -> Vec<u8> {
        let fixed_len = if self.tds_version >= 0x7200_0000 {
            FIXED_LEN_72
        } else {
            FIXED_LEN_70
        };
        let mut data: Vec<u8> = Vec::new();
        let mut refs: Vec<(u16, u16)> = Vec::new();
        let push = |refs: &mut Vec<(u16, u16)>, data: &mut Vec<u8>, bytes: &[u8], len: usize| {
            let off = u16::try_from(fixed_len + data.len()).unwrap_or(u16::MAX);
            refs.push((off, u16::try_from(len).unwrap_or(u16::MAX)));
            data.extend_from_slice(bytes);
        };
        let text = |s: &str| (ucs2::encode(s), ucs2::units(s));
        let (b, n) = text(&self.hostname);
        push(&mut refs, &mut data, &b, n);
        let (b, n) = text(&self.username);
        push(&mut refs, &mut data, &b, n);
        let (b, n) = text(&self.password);
        push(&mut refs, &mut data, &obfuscate(&b), n);
        let (b, n) = text(&self.app_name);
        push(&mut refs, &mut data, &b, n);
        let (b, n) = text(&self.server_name);
        push(&mut refs, &mut data, &b, n);
        let ext_index = refs.len();
        if self.features.is_empty() {
            push(&mut refs, &mut data, &[], 0);
        } else {
            push(&mut refs, &mut data, &[0, 0, 0, 0], 4);
        }
        let (b, n) = text(&self.client_interface);
        push(&mut refs, &mut data, &b, n);
        let (b, n) = text(&self.language);
        push(&mut refs, &mut data, &b, n);
        let (b, n) = text(&self.database);
        push(&mut refs, &mut data, &b, n);
        let sspi_index = refs.len();
        push(&mut refs, &mut data, &self.sspi, self.sspi.len());
        let (b, n) = text(&self.attach_db_file);
        push(&mut refs, &mut data, &b, n);
        let (b, n) = text(&self.change_password);
        push(&mut refs, &mut data, &obfuscate(&b), n);
        if !self.features.is_empty() {
            let feat_off = u32::try_from(fixed_len + data.len()).unwrap_or(u32::MAX);
            let (ext_off, _) = refs[ext_index];
            let at = usize::from(ext_off) - fixed_len;
            data[at..at + 4].copy_from_slice(&feat_off.to_le_bytes());
            for f in &self.features {
                data.push(f.id);
                data.extend_from_slice(&u32::try_from(f.data.len()).unwrap_or(0).to_le_bytes());
                data.extend_from_slice(&f.data);
            }
            data.push(feature::TERMINATOR);
        }
        let total = fixed_len + data.len();
        let mut out = Vec::with_capacity(total);
        out.extend_from_slice(&u32::try_from(total).unwrap_or(u32::MAX).to_le_bytes());
        out.extend_from_slice(&self.tds_version.to_le_bytes());
        out.extend_from_slice(&self.packet_size.to_le_bytes());
        out.extend_from_slice(&self.client_prog_ver.to_le_bytes());
        out.extend_from_slice(&self.client_pid.to_le_bytes());
        out.extend_from_slice(&self.connection_id.to_le_bytes());
        out.push(self.option_flags1);
        out.push(self.option_flags2);
        out.push(self.type_flags);
        let flags3 = if self.features.is_empty() {
            self.option_flags3
        } else {
            self.option_flags3 | FLAG3_EXTENSION
        };
        out.push(flags3);
        out.extend_from_slice(&self.client_time_zone.to_le_bytes());
        out.extend_from_slice(&self.client_lcid.to_le_bytes());
        for (i, (off, len)) in refs.iter().enumerate() {
            if i == sspi_index {
                // The client identifier sits between the database and SSPI references.
                out.extend_from_slice(&self.client_id);
            }
            if i == refs.len() - 1 && fixed_len == FIXED_LEN_70 {
                // No change-password field before 7.2.
                break;
            }
            out.extend_from_slice(&off.to_le_bytes());
            out.extend_from_slice(&len.to_le_bytes());
        }
        if fixed_len == FIXED_LEN_72 {
            out.extend_from_slice(&0u32.to_le_bytes());
        }
        debug_assert_eq!(out.len(), fixed_len);
        out.extend_from_slice(&data);
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn obfuscation_known_answer() {
        // "a" = 0x61 0x00 -> nibble swap 0x16 0x00 -> xor 0xA5 -> 0xB3 0xA5.
        assert_eq!(obfuscate(&[0x61, 0x00]), vec![0xB3, 0xA5]);
        assert_eq!(deobfuscate(&[0xB3, 0xA5]), vec![0x61, 0x00]);
        for b in 0..=255u8 {
            assert_eq!(deobfuscate(&obfuscate(&[b])), vec![b]);
        }
    }

    #[test]
    fn builder_round_trip() {
        let b = Login7Builder {
            database: "AppDb".into(),
            change_password: "N3w!".into(),
            sspi: vec![1, 2, 3],
            features: vec![Feature {
                id: feature::UTF8_SUPPORT,
                data: vec![1],
            }],
            ..Login7Builder::default()
        };
        let bytes = b.encode();
        let l = parse(&bytes, LoginLimits::default()).expect("parses");
        assert_eq!(l.username, "sa");
        assert_eq!(l.password_text().ok().as_deref(), Some("Password1"));
        assert_eq!(l.database, "AppDb");
        assert_eq!(l.sspi, vec![1, 2, 3]);
        assert_eq!(l.change_password_text(), Some(Ok("N3w!".into())));
        assert_eq!(l.features.len(), 1);
        assert_eq!(l.client_id, vec![0, 0x50, 0x56, 1, 2, 3]);
        assert!(l.issues.is_empty(), "{:?}", l.issues);
    }

    #[test]
    fn old_version_record() {
        let b = Login7Builder {
            tds_version: 0x7100_0001,
            ..Login7Builder::default()
        };
        let bytes = b.encode();
        let l = parse(&bytes, LoginLimits::default()).expect("parses");
        assert_eq!(l.fixed_len, FIXED_LEN_70);
        assert_eq!(l.username, "sa");
        assert_eq!(l.app_name, "test-client");
    }

    #[test]
    fn rejects_out_of_bounds_fields() {
        let mut bytes = Login7Builder::default().encode();
        // Username length way past the end.
        bytes[42] = 0xFF;
        bytes[43] = 0x7F;
        assert!(parse(&bytes, LoginLimits::default()).is_err());
        let bytes = Login7Builder::default().encode();
        assert!(parse(&bytes[..50], LoginLimits::default()).is_err());
        let mut long = bytes.clone();
        long[0] = long[0].wrapping_add(10);
        assert!(parse(&long, LoginLimits::default()).is_err());
    }

    #[test]
    fn fedauth_feature_decodes() {
        let mut data = vec![(fedauth_library::SECURITY_TOKEN << 1) | 1];
        data.extend_from_slice(&4u32.to_le_bytes());
        data.extend_from_slice(b"abcd");
        let f = Feature {
            id: feature::FEDAUTH,
            data,
        };
        let r = f.fed_auth().expect("fedauth");
        assert!(r.echo);
        assert_eq!(r.token, b"abcd");
    }
}
