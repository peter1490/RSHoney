//! RDP-layer PDUs carried in MCS Send Data: security header, Client Info PDU
//! ([MS-RDPBCGR] 2.2.1.11), License Error PDU (2.2.1.12) and Set Error Info PDU (2.2.5.1).

use serde::{Deserialize, Serialize};

use super::reader::{DecodeError, PutExt, Reader, ascii_lossy, utf16le_lossy};

/// Security header flags.
pub mod sec {
    pub const EXCHANGE_PKT: u16 = 0x0001;
    pub const ENCRYPT: u16 = 0x0008;
    pub const INFO_PKT: u16 = 0x0040;
    pub const LICENSE_PKT: u16 = 0x0080;
    pub const LICENSE_ENCRYPT_CS: u16 = 0x0200;
    pub const SECURE_CHECKSUM: u16 = 0x0800;
    pub const FLAGSHI_VALID: u16 = 0x8000;
}

/// Length of the MAC signature of a non-FIPS security header.
pub const MAC_LEN: usize = 8;

/// A PDU protected by standard RDP security: the security header, the MAC and the
/// cipher text (`TS_SECURITY_HEADER1`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EncryptedPdu<'a> {
    pub header: SecurityHeader,
    pub mac: [u8; MAC_LEN],
    pub cipher: &'a [u8],
}

/// Splits the bytes after a basic security header whose flags contain `SEC_ENCRYPT`.
pub fn parse_encrypted_body(
    header: SecurityHeader,
    body: &[u8],
) -> Result<EncryptedPdu<'_>, DecodeError> {
    let mut r = Reader::new(body);
    let mac = r.array::<MAC_LEN>("security header dataSignature")?;
    Ok(EncryptedPdu {
        header,
        mac,
        cipher: r.take_rest(),
    })
}

/// `length` of the FIPS security header (`TS_SECURITY_HEADER2`).
pub const FIPS_HEADER_LEN: u16 = 0x0010;
/// `TSFIPS_VERSION1`.
pub const FIPS_VERSION: u8 = 1;

/// A PDU protected by FIPS standard security: what `TS_SECURITY_HEADER2` adds to the basic
/// header, and the cipher text.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FipsPdu<'a> {
    pub length: u16,
    pub version: u8,
    pub padlen: u8,
    pub mac: [u8; MAC_LEN],
    pub cipher: &'a [u8],
}

/// Splits the bytes after a basic security header, or after the fast-path header, of a FIPS
/// PDU.
pub fn parse_fips_body(body: &[u8]) -> Result<FipsPdu<'_>, DecodeError> {
    let mut r = Reader::new(body);
    Ok(FipsPdu {
        length: r.u16_le("FIPS security header length")?,
        version: r.u8("FIPS security header version")?,
        padlen: r.u8("FIPS security header padlen")?,
        mac: r.array::<MAC_LEN>("FIPS security header dataSignature")?,
        cipher: r.take_rest(),
    })
}

/// Appends a basic security header.
pub fn put_security_header(out: &mut Vec<u8>, flags: u16, flags_hi: u16) {
    out.put_u16_le(flags);
    out.put_u16_le(flags_hi);
}

/// A Security Exchange PDU (`TS_SECURITY_PACKET`, [MS-RDPBCGR] 2.2.1.10.1).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecurityExchange {
    /// Declared `length`.
    pub length: u32,
    /// `encryptedClientRandom` as sent, padding included.
    pub encrypted_client_random: Vec<u8>,
    /// Bytes after the declared length.
    pub trailing: usize,
}

/// Parses the body of a Security Exchange PDU (after the basic security header). At most
/// `max_len` bytes of encrypted random are accepted.
pub fn parse_security_exchange(
    body: &[u8],
    max_len: usize,
) -> Result<SecurityExchange, DecodeError> {
    let mut r = Reader::new(body);
    let length = r.u32_le("security exchange length")?;
    let n = usize::try_from(length).unwrap_or(usize::MAX);
    if n > max_len {
        return Err(r.invalid(
            "security exchange length",
            format!("{n} bytes exceed {max_len}"),
        ));
    }
    let encrypted_client_random = r
        .take(n, "security exchange encryptedClientRandom")?
        .to_vec();
    Ok(SecurityExchange {
        length,
        encrypted_client_random,
        trailing: r.remaining(),
    })
}

/// The client's auto-reconnect cookie (`ARC_CS_PRIVATE_PACKET`, [MS-RDPBCGR] 2.2.4.3): the
/// logon id of the session it wants back and the HMAC-MD5 verifier computed from the
/// server's cookie.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AutoReconnectCookie {
    /// `cbLen` (28 when well formed).
    pub cb_len: Option<u32>,
    /// `Version` (1 when well formed).
    pub version: Option<u32>,
    /// `LogonId`: the session the client was connected to.
    pub logon_id: Option<u32>,
    /// `SecurityVerifier` (16 bytes), hexadecimal.
    pub security_verifier: Option<String>,
    /// The cookie as sent, hexadecimal.
    pub raw: String,
}

impl AutoReconnectCookie {
    /// Decodes the cookie bytes; fields beyond the input are `None`.
    pub fn parse(bytes: &[u8]) -> Self {
        let mut r = Reader::new(bytes);
        let cb_len = r.u32_le("arc cbLen").ok();
        let version = r.u32_le("arc Version").ok();
        let logon_id = r.u32_le("arc LogonId").ok();
        let security_verifier = r.take(16, "arc SecurityVerifier").ok().map(hex::encode);
        Self {
            cb_len,
            version,
            logon_id,
            security_verifier,
            raw: hex::encode(bytes),
        }
    }
}

/// `TS_INFO_PACKET` flags used by the parser.
pub mod info {
    pub const AUTOLOGON: u32 = 0x0000_0008;
    pub const UNICODE: u32 = 0x0000_0010;
}

/// Size of `TS_TIME_ZONE_INFORMATION`.
const TIME_ZONE_LEN: usize = 172;

/// Basic security header (`TS_SECURITY_HEADER`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecurityHeader {
    pub flags: u16,
    pub flags_hi: u16,
}

/// Reads a basic security header and returns it with the rest of the PDU.
pub fn parse_security_header(data: &[u8]) -> Result<(SecurityHeader, &[u8]), DecodeError> {
    let mut r = Reader::new(data);
    let flags = r.u16_le("security header flags")?;
    let flags_hi = r.u16_le("security header flagsHi")?;
    Ok((SecurityHeader { flags, flags_hi }, r.take_rest()))
}

/// Client time zone (`TS_TIME_ZONE_INFORMATION`), names only.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TimeZoneInfo {
    pub bias: i32,
    pub standard_name: String,
    pub daylight_name: String,
    pub daylight_bias: i32,
}

/// `TS_EXTENDED_INFO_PACKET`; fields after the client directory are optional.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExtendedInfo {
    pub client_address_family: u16,
    pub client_address: String,
    pub client_dir: String,
    pub time_zone: Option<TimeZoneInfo>,
    pub client_session_id: Option<u32>,
    pub performance_flags: Option<u32>,
    pub auto_reconnect_cookie_len: Option<u16>,
    /// The auto-reconnect cookie, decoded.
    #[serde(default)]
    pub auto_reconnect_cookie: Option<AutoReconnectCookie>,
    pub dynamic_dst_time_zone_key_name: Option<String>,
    pub dynamic_daylight_time_disabled: Option<u16>,
}

/// A parsed Client Info PDU (`TS_INFO_PACKET`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClientInfo {
    pub code_page: u32,
    pub flags: u32,
    pub domain: String,
    pub user_name: String,
    /// Raw password bytes as sent (UTF-16LE when `INFO_UNICODE`), terminator excluded.
    #[serde(skip)]
    pub password: Vec<u8>,
    /// Whether a password was present.
    pub password_present: bool,
    pub alternate_shell: String,
    pub working_dir: String,
    pub extended: Option<ExtendedInfo>,
    pub oddities: Vec<String>,
}

impl ClientInfo {
    /// Strings are UTF-16LE.
    pub fn is_unicode(&self) -> bool {
        self.flags & info::UNICODE != 0
    }
}

struct InfoReader<'a, 'b> {
    r: &'b mut Reader<'a>,
    unicode: bool,
    oddities: &'b mut Vec<String>,
}

impl<'a> InfoReader<'a, '_> {
    fn terminator_len(&self) -> usize {
        if self.unicode { 2 } else { 1 }
    }

    /// A string of `cb` bytes followed by a mandatory terminator.
    fn field(&mut self, cb: u16, what: &'static str) -> Result<&'a [u8], DecodeError> {
        let data = self.r.take(usize::from(cb), what)?;
        let term = self.r.take(self.terminator_len(), what)?;
        if term.iter().any(|&b| b != 0) {
            self.oddities.push(format!("{what}: terminator is not NUL"));
        }
        Ok(data)
    }

    /// A string whose `cb` includes its terminator.
    fn counted(&mut self, cb: u16, what: &'static str) -> Result<&'a [u8], DecodeError> {
        self.r.take(usize::from(cb), what)
    }

    fn text(&self, bytes: &[u8]) -> String {
        if self.unicode {
            utf16le_lossy(bytes)
        } else {
            ascii_lossy(bytes)
        }
    }
}

/// Parses `TS_INFO_PACKET` up to the end of its five strings, ignoring what follows.
pub fn parse_client_info_strings(data: &[u8]) -> Result<ClientInfo, DecodeError> {
    parse_info(data, false)
}

/// Parses `TS_INFO_PACKET` (the bytes after the security header).
pub fn parse_client_info(data: &[u8]) -> Result<ClientInfo, DecodeError> {
    parse_info(data, true)
}

fn parse_info(data: &[u8], with_extended: bool) -> Result<ClientInfo, DecodeError> {
    let mut r = Reader::new(data);
    let code_page = r.u32_le("info codePage")?;
    let flags = r.u32_le("info flags")?;
    let cb_domain = r.u16_le("info cbDomain")?;
    let cb_user = r.u16_le("info cbUserName")?;
    let cb_password = r.u16_le("info cbPassword")?;
    let cb_shell = r.u16_le("info cbAlternateShell")?;
    let cb_dir = r.u16_le("info cbWorkingDir")?;
    let unicode = flags & info::UNICODE != 0;
    let mut oddities = Vec::new();
    if unicode
        && [cb_domain, cb_user, cb_password, cb_shell, cb_dir]
            .iter()
            .any(|c| c % 2 != 0)
    {
        oddities.push("odd byte count in a Unicode field".to_owned());
    }
    let mut ir = InfoReader {
        r: &mut r,
        unicode,
        oddities: &mut oddities,
    };
    let domain_raw = ir.field(cb_domain, "info Domain")?;
    let user_raw = ir.field(cb_user, "info UserName")?;
    let password = ir.field(cb_password, "info Password")?.to_vec();
    let shell_raw = ir.field(cb_shell, "info AlternateShell")?;
    let dir_raw = ir.field(cb_dir, "info WorkingDir")?;
    let domain = ir.text(domain_raw);
    let user_name = ir.text(user_raw);
    let alternate_shell = ir.text(shell_raw);
    let working_dir = ir.text(dir_raw);

    let extended = if with_extended && ir.r.remaining() >= 4 {
        Some(parse_extended(&mut ir)?)
    } else {
        None
    };
    if !r.is_empty() {
        oddities.push(format!("{} trailing bytes", r.remaining()));
    }
    Ok(ClientInfo {
        code_page,
        flags,
        domain,
        user_name,
        password_present: cb_password > 0,
        password,
        alternate_shell,
        working_dir,
        extended,
        oddities,
    })
}

fn parse_extended(ir: &mut InfoReader<'_, '_>) -> Result<ExtendedInfo, DecodeError> {
    let client_address_family = ir.r.u16_le("info clientAddressFamily")?;
    let cb_addr = ir.r.u16_le("info cbClientAddress")?;
    let addr = ir.counted(cb_addr, "info clientAddress")?;
    let client_address = ir.text(addr);
    let cb_dir = ir.r.u16_le("info cbClientDir")?;
    let dir = ir.counted(cb_dir, "info clientDir")?;
    let client_dir = ir.text(dir);
    let mut ext = ExtendedInfo {
        client_address_family,
        client_address,
        client_dir,
        ..ExtendedInfo::default()
    };
    if ir.r.remaining() < TIME_ZONE_LEN {
        return Ok(ext);
    }
    let mut tz = Reader::new(ir.r.take(TIME_ZONE_LEN, "info clientTimeZone")?);
    let bias = tz.u32_le("tz bias")? as i32;
    let standard_name = utf16le_lossy(tz.take(64, "tz standard name")?);
    tz.skip(16 + 4, "tz standard date and bias")?;
    let daylight_name = utf16le_lossy(tz.take(64, "tz daylight name")?);
    tz.skip(16, "tz daylight date")?;
    let daylight_bias = tz.u32_le("tz daylight bias")? as i32;
    ext.time_zone = Some(TimeZoneInfo {
        bias,
        standard_name,
        daylight_name,
        daylight_bias,
    });
    macro_rules! opt {
        ($size:expr, $body:block) => {
            if ir.r.remaining() < $size {
                return Ok(ext);
            }
            $body
        };
    }
    opt!(4, {
        ext.client_session_id = Some(ir.r.u32_le("info clientSessionId")?)
    });
    opt!(4, {
        ext.performance_flags = Some(ir.r.u32_le("info performanceFlags")?)
    });
    opt!(2, {
        let cb = ir.r.u16_le("info cbAutoReconnectCookie")?;
        let cookie = ir.r.take(usize::from(cb), "info autoReconnectCookie")?;
        ext.auto_reconnect_cookie_len = Some(cb);
        if !cookie.is_empty() {
            ext.auto_reconnect_cookie = Some(AutoReconnectCookie::parse(cookie));
        }
    });
    opt!(4, { ir.r.skip(4, "info reserved")? });
    opt!(2, {
        let cb = ir.r.u16_le("info cbDynamicDSTTimeZoneKeyName")?;
        let name =
            ir.r.take(usize::from(cb), "info dynamicDSTTimeZoneKeyName")?;
        ext.dynamic_dst_time_zone_key_name = Some(utf16le_lossy(name));
    });
    opt!(2, {
        ext.dynamic_daylight_time_disabled = Some(ir.r.u16_le("info dynamicDaylightTimeDisabled")?)
    });
    Ok(ext)
}

/// Contents of a License Error PDU.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LicenseErrorAlert {
    pub security_flags: u16,
    pub security_flags_hi: u16,
    pub preamble_flags: u8,
    pub error_code: u32,
    pub state_transition: u32,
    pub blob_type: u16,
}

/// Encodes a License Error PDU (security header, preamble, error message with an empty blob).
pub fn encode_license_error(p: &LicenseErrorAlert) -> Vec<u8> {
    let mut out = Vec::with_capacity(20);
    out.put_u16_le(p.security_flags);
    out.put_u16_le(p.security_flags_hi);
    out.extend_from_slice(&encode_license_error_body(p));
    out
}

/// The License Error PDU after its security header (preamble and error message).
pub fn encode_license_error_body(p: &LicenseErrorAlert) -> Vec<u8> {
    let mut out = Vec::with_capacity(16);
    out.put_u8(0xFF); // ERROR_ALERT
    out.put_u8(p.preamble_flags);
    out.put_u16_le(16);
    out.put_u32_le(p.error_code);
    out.put_u32_le(p.state_transition);
    out.put_u16_le(p.blob_type);
    out.put_u16_le(0);
    out
}

/// How `uncompressedLength` of a Share Data Header is computed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case", deny_unknown_fields)]
pub enum UncompressedLength {
    /// Same value as the Share Control Header `totalLength`: `{ mode: total_length }`.
    TotalLength,
    /// Bytes after the Share Data Header: `{ mode: payload }`.
    Payload,
    /// A constant: `{ mode: fixed, value: 0 }`.
    Fixed {
        /// The value.
        value: u16,
    },
}

/// Share Control and Share Data header fields of a server data PDU.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ShareDataHeader {
    pub share_id: u32,
    pub pdu_source: u16,
    pub pad1: u8,
    pub stream_id: u8,
    pub uncompressed_length: UncompressedLength,
}

/// `PDUTYPE2_SET_ERROR_INFO_PDU`.
pub const PDUTYPE2_SET_ERROR_INFO: u8 = 0x2F;

/// Encodes a Share Data PDU of type `pdu_type2` around `payload`.
pub fn encode_share_data(h: &ShareDataHeader, pdu_type2: u8, payload: &[u8]) -> Option<Vec<u8>> {
    let total = payload.len().checked_add(18)?;
    let total16 = u16::try_from(total).ok()?;
    let uncompressed = match h.uncompressed_length {
        UncompressedLength::TotalLength => total16,
        UncompressedLength::Payload => u16::try_from(payload.len()).ok()?,
        UncompressedLength::Fixed { value } => value,
    };
    let mut out = Vec::with_capacity(total);
    out.put_u16_le(total16);
    out.put_u16_le(0x0017); // TS_PROTOCOL_VERSION | PDUTYPE_DATAPDU
    out.put_u16_le(h.pdu_source);
    out.put_u32_le(h.share_id);
    out.put_u8(h.pad1);
    out.put_u8(h.stream_id);
    out.put_u16_le(uncompressed);
    out.put_u8(pdu_type2);
    out.put_u8(0);
    out.put_u16_le(0);
    out.extend_from_slice(payload);
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Decrypted `TS_INFO_PACKET` of [MS-RDPBCGR] 4.1.10.
    fn spec_info_packet() -> Vec<u8> {
        let hex = "\
            09040904b34300000a000c000000000000004e005400440045005600000065006c0074006f006e007300000000000000\
            000002001e003100350037002e00350039002e003200340032002e003100350036000000840043003a005c0064006500\
            70006f00740073005c00770032006b0033005f0031005c007400650072006d007300720076005c006e00650077006300\
            6c00690065006e0074005c006c00690062005c00770069006e00330032005c006f0062006a005c006900330038003600\
            5c006d007300740073006300610078002e0064006c006c000000e0010000500061006300690066006900630020005300\
            740061006e0064006100720064002000540069006d006500000000000000000000000000000000000000000000000000\
            0a0000000500020000000000000000000000500061006300690066006900630020004400610079006c00690067006800\
            74002000540069006d006500000000000000000000000000000000000000000000000000040000000100020000000000\
            0000c4ffffff00000000010000000000";
        hex::decode(hex).unwrap()
    }

    #[test]
    fn spec_client_info() {
        let data = spec_info_packet();
        let ci = parse_client_info(&data).unwrap();
        assert_eq!(ci.code_page, 0x0409_0409);
        assert_eq!(ci.flags, 0x43b3);
        assert!(ci.is_unicode());
        assert_eq!(ci.domain, "NTDEV");
        assert_eq!(ci.user_name, "eltons");
        assert!(!ci.password_present);
        assert_eq!(ci.alternate_shell, "");
        let ext = ci.extended.unwrap();
        assert_eq!(ext.client_address_family, 2);
        assert_eq!(ext.client_address, "157.59.242.156");
        assert_eq!(
            ext.client_dir,
            r"C:\depots\w2k3_1\termsrv\newclient\lib\win32\obj\i386\mstscax.dll"
        );
        let tz = ext.time_zone.unwrap();
        assert_eq!(tz.bias, 480);
        assert_eq!(tz.standard_name, "Pacific Standard Time");
        assert_eq!(tz.daylight_name, "Pacific Daylight Time");
        assert_eq!(tz.daylight_bias, -60);
        assert_eq!(ext.client_session_id, Some(0));
        assert_eq!(ext.performance_flags, Some(1));
        assert_eq!(ext.auto_reconnect_cookie_len, Some(0));
        assert!(ci.oddities.is_empty(), "{:?}", ci.oddities);
    }

    #[test]
    fn client_info_with_password() {
        let mut d = Vec::new();
        d.put_u32_le(0);
        d.put_u32_le(info::UNICODE | info::AUTOLOGON);
        for cb in [4u16, 2, 6, 0, 0] {
            d.put_u16_le(cb);
        }
        d.extend_from_slice(&[b'D', 0, b'M', 0, 0, 0]);
        d.extend_from_slice(&[b'u', 0, 0, 0]);
        d.extend_from_slice(&[b'p', 0, b'w', 0, b'!', 0, 0, 0]);
        d.extend_from_slice(&[0, 0, 0, 0]);
        let ci = parse_client_info(&d).unwrap();
        assert_eq!(ci.domain, "DM");
        assert_eq!(ci.user_name, "u");
        assert_eq!(ci.password, [b'p', 0, b'w', 0, b'!', 0]);
        assert!(ci.extended.is_none());
        // Truncated password.
        assert!(parse_client_info(d.get(..d.len() - 7).unwrap()).is_err());
    }

    #[test]
    fn spec_license_error_valid_client() {
        // [MS-RDPBCGR] 4.1.11, decrypted licensing packet, preceded by a TLS-style header.
        let out = encode_license_error(&LicenseErrorAlert {
            security_flags: sec::LICENSE_PKT,
            security_flags_hi: 0,
            preamble_flags: 3,
            error_code: 7,
            state_transition: 2,
            blob_type: 4,
        });
        assert_eq!(
            out,
            [
                0x80, 0x00, 0x00, 0x00, 0xff, 0x03, 0x10, 0x00, 0x07, 0x00, 0x00, 0x00, 0x02, 0x00,
                0x00, 0x00, 0x04, 0x00, 0x00, 0x00
            ]
        );
    }

    #[test]
    fn spec_share_data_header_layout() {
        // [MS-RDPBCGR] 4.1.19: Synchronize PDU headers, reproduced with this encoder.
        let h = ShareDataHeader {
            share_id: 0x0001_03ea,
            pdu_source: 1002,
            pad1: 0x14,
            stream_id: 0,
            uncompressed_length: UncompressedLength::TotalLength,
        };
        let out = encode_share_data(&h, 0x1f, &[0x01, 0x00, 0x63, 0x44]).unwrap();
        assert_eq!(
            out,
            [
                0x16, 0x00, 0x17, 0x00, 0xea, 0x03, 0xea, 0x03, 0x01, 0x00, 0x14, 0x00, 0x16, 0x00,
                0x1f, 0x00, 0x00, 0x00, 0x01, 0x00, 0x63, 0x44
            ]
        );
    }
}
