//! Privilege Attribute Certificate ([MS-PAC]) built from persona and directory data and signed
//! with the decoy's own keys.
//!
//! The PAC describes a directory principal of this decoy: its RIDs, groups and names come from
//! the directory descriptor ([`PacIdentity`]), the domain facts and the buffer list from the
//! persona ([`crate::persona::PacConfig`]). The server checksum is keyed with the ticket's key
//! (a planted service key or the decoy's ticket-granting key), the KDC checksum with the decoy's
//! ticket-granting key, so the PAC verifies only against this decoy, like its tickets.

use serde::{Deserialize, Serialize};

use crate::crypto::{self, CryptoError, Key};
use crate::msg::AuthDataEntry;
use crate::msg::types::{decode_auth_data, encode_auth_data};
use crate::persona::{PacBuffer, PacConfig};

/// `AD-IF-RELEVANT`.
pub const AD_IF_RELEVANT: i32 = 1;
/// `AD-WIN2K-PAC`.
pub const AD_WIN2K_PAC: i32 = 128;
/// Key usage of PAC signatures (`KERB_NON_KERB_CKSUM_SALT`).
pub const PAC_SIGNATURE_USAGE: u32 = 17;

/// PAC buffer types.
pub mod buffer_type {
    /// `KERB_VALIDATION_INFO`.
    pub const LOGON_INFO: u32 = 1;
    /// Server signature.
    pub const SERVER_CHECKSUM: u32 = 6;
    /// KDC signature.
    pub const PRIVSVR_CHECKSUM: u32 = 7;
    /// `PAC_CLIENT_INFO`.
    pub const CLIENT_INFO: u32 = 10;
    /// `UPN_DNS_INFO`.
    pub const UPN_DNS_INFO: u32 = 12;
    /// `PAC_ATTRIBUTES_INFO`.
    pub const ATTRIBUTES_INFO: u32 = 17;
    /// `PAC_REQUESTOR`.
    pub const REQUESTOR: u32 = 18;
    /// Ticket signature (service tickets only).
    pub const TICKET_CHECKSUM: u32 = 16;
    /// Full PAC signature (service tickets only).
    pub const FULL_CHECKSUM: u32 = 19;

    /// Whether `t` is one of the four signature buffers.
    pub(crate) fn is_signature(t: u32) -> bool {
        matches!(
            t,
            SERVER_CHECKSUM | PRIVSVR_CHECKSUM | TICKET_CHECKSUM | FULL_CHECKSUM
        )
    }
}

/// Most buffers accepted in a parsed PAC.
pub const MAX_PAC_BUFFERS: usize = 64;

/// `LOGON_EXTRA_SIDS` in `UserFlags`.
const LOGON_EXTRA_SIDS: u32 = 0x20;
/// `UPN_DNS_INFO` flag: the SAM name and SID follow.
const UPN_DNS_EXTENDED: u32 = 0x2;
/// `PAC_WAS_REQUESTED`.
const PAC_WAS_REQUESTED: u32 = 0x1;
/// `PAC_WAS_GIVEN_IMPLICITLY`.
const PAC_WAS_GIVEN_IMPLICITLY: u32 = 0x2;
/// Seconds between 1601-01-01 and 1970-01-01.
const FILETIME_EPOCH_OFFSET: i64 = 11_644_473_600;
/// Most sub-authorities in a SID.
const MAX_SUB_AUTHORITIES: usize = 15;

/// What the directory knows about a principal for its PAC.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PacIdentity {
    /// The account's RID (appended to the persona's domain SID).
    pub user_rid: u32,
    /// The primary group's RID.
    pub primary_group_rid: u32,
    /// Further group RIDs in the account domain.
    #[serde(default)]
    pub group_rids: Vec<u32>,
    /// SIDs outside the account domain (`S-1-…`), reported as extra SIDs.
    #[serde(default)]
    pub extra_sids: Vec<String>,
    /// `FullName`.
    #[serde(default)]
    pub full_name: Option<String>,
    /// The SAM account name. Absent: the first name component.
    #[serde(default)]
    pub sam_account_name: Option<String>,
    /// The UPN. Absent: `name@dns_domain_name`.
    #[serde(default)]
    pub upn: Option<String>,
    /// `LogonScript`, `ProfilePath`, `HomeDirectory`, `HomeDirectoryDrive`.
    #[serde(default)]
    pub logon_script: Option<String>,
    #[serde(default)]
    pub profile_path: Option<String>,
    #[serde(default)]
    pub home_directory: Option<String>,
    #[serde(default)]
    pub home_directory_drive: Option<String>,
    /// `UserAccountControl` (USER_* bits of [MS-PAC] 2.5).
    #[serde(default)]
    pub user_account_control: u32,
    /// `LogonCount`, `BadPasswordCount`.
    #[serde(default)]
    pub logon_count: u16,
    #[serde(default)]
    pub bad_password_count: u16,
    /// `PasswordLastSet`, Unix seconds (absent: zero).
    #[serde(default)]
    pub password_last_set: Option<i64>,
}

/// Why no PAC could be built.
#[derive(Debug, thiserror::Error)]
pub enum PacError {
    /// A SID in the persona or directory does not parse.
    #[error("invalid SID {0:?}")]
    BadSid(String),
    /// A field does not fit its length.
    #[error("PAC field too long: {0}")]
    TooLong(&'static str),
    /// A signature failed.
    #[error(transparent)]
    Crypto(#[from] CryptoError),
    /// Raw buffer hex does not decode.
    #[error("raw PAC buffer is not hex")]
    BadHex,
    /// The bytes are not a well-formed PACTYPE.
    #[error("malformed PAC: {0}")]
    Malformed(&'static str),
}

/// A parsed SID.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Sid {
    pub revision: u8,
    pub authority: [u8; 6],
    pub sub_authorities: Vec<u32>,
}

impl Sid {
    /// Parses `S-R-A-S1-S2…`.
    pub fn parse(text: &str) -> Result<Self, PacError> {
        let bad = || PacError::BadSid(text.to_owned());
        let mut parts = text.split('-');
        if !parts.next().is_some_and(|s| s.eq_ignore_ascii_case("S")) {
            return Err(bad());
        }
        let revision: u8 = parts.next().and_then(|s| s.parse().ok()).ok_or_else(bad)?;
        let auth: u64 = parts.next().and_then(|s| s.parse().ok()).ok_or_else(bad)?;
        if auth >= 1 << 48 {
            return Err(bad());
        }
        let mut authority = [0u8; 6];
        for (d, s) in authority.iter_mut().zip(auth.to_be_bytes().iter().skip(2)) {
            *d = *s;
        }
        let sub_authorities = parts
            .map(|s| s.parse::<u32>().map_err(|_| bad()))
            .collect::<Result<Vec<_>, _>>()?;
        if sub_authorities.len() > MAX_SUB_AUTHORITIES {
            return Err(bad());
        }
        Ok(Self {
            revision,
            authority,
            sub_authorities,
        })
    }

    /// This SID with `rid` appended.
    pub fn with_rid(&self, rid: u32) -> Result<Self, PacError> {
        if self.sub_authorities.len() >= MAX_SUB_AUTHORITIES {
            return Err(PacError::TooLong("SID sub-authorities"));
        }
        let mut s = self.clone();
        s.sub_authorities.push(rid);
        Ok(s)
    }

    fn count(&self) -> u8 {
        u8::try_from(self.sub_authorities.len()).unwrap_or(u8::MAX)
    }

    /// The binary SID ([MS-DTYP] 2.4.2.2).
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = vec![self.revision, self.count()];
        out.extend_from_slice(&self.authority);
        for s in &self.sub_authorities {
            out.extend_from_slice(&s.to_le_bytes());
        }
        out
    }
}

/// Unix seconds to a FILETIME.
pub fn filetime(unix: i64) -> u64 {
    let t = unix
        .saturating_add(FILETIME_EPOCH_OFFSET)
        .saturating_mul(10_000_000);
    u64::try_from(t).unwrap_or(0)
}

fn utf16(s: &str) -> Vec<u8> {
    s.encode_utf16().flat_map(u16::to_le_bytes).collect()
}

/// NDR (type serialization version 1, little endian, 32-bit pointers) writer.
struct Ndr {
    out: Vec<u8>,
    next_ref: u32,
}

impl Ndr {
    fn new() -> Self {
        Self {
            out: Vec::new(),
            next_ref: 0x0002_0000,
        }
    }
    fn align(&mut self, n: usize) {
        while !self.out.len().is_multiple_of(n) {
            self.out.push(0);
        }
    }
    fn u16(&mut self, v: u16) {
        self.align(2);
        self.out.extend_from_slice(&v.to_le_bytes());
    }
    fn u32(&mut self, v: u32) {
        self.align(4);
        self.out.extend_from_slice(&v.to_le_bytes());
    }
    fn filetime(&mut self, v: u64) {
        self.u32(u32::try_from(v & 0xFFFF_FFFF).unwrap_or(0));
        self.u32(u32::try_from(v >> 32).unwrap_or(0));
    }
    fn pointer(&mut self, present: bool) {
        if present {
            let r = self.next_ref;
            self.next_ref = self.next_ref.saturating_add(4);
            self.u32(r);
        } else {
            self.u32(0);
        }
    }
    /// `RPC_UNICODE_STRING` header (lengths and buffer pointer).
    fn string_header(&mut self, s: &[u8]) -> Result<(), PacError> {
        let n = u16::try_from(s.len()).map_err(|_| PacError::TooLong("unicode string"))?;
        self.u16(n);
        self.u16(n);
        self.pointer(true);
        Ok(())
    }
    /// The deferred conformant varying array of an `RPC_UNICODE_STRING`.
    fn string_body(&mut self, s: &[u8]) {
        let chars = u32::try_from(s.len() / 2).unwrap_or(u32::MAX);
        self.u32(chars);
        self.u32(0);
        self.u32(chars);
        self.out.extend_from_slice(s);
        self.align(4);
    }
    /// A deferred `RPC_SID` (conformance first).
    fn sid(&mut self, sid: &Sid) {
        self.u32(u32::from(sid.count()));
        self.out.push(sid.revision);
        self.out.push(sid.count());
        self.out.extend_from_slice(&sid.authority);
        for s in &sid.sub_authorities {
            self.u32(*s);
        }
    }
}

/// The principal-specific inputs of one PAC.
pub struct PacSubject<'a> {
    /// Directory identity.
    pub identity: &'a PacIdentity,
    /// Client name for `PAC_CLIENT_INFO` (name components joined with `/`, no realm).
    pub client_name: &'a str,
    /// The ticket's authtime (Unix seconds).
    pub authtime: i64,
    /// PA-PAC-REQUEST: `Some(include)` when the client sent one.
    pub requested: Option<bool>,
}

/// `KERB_VALIDATION_INFO`, NDR-serialised with its type serialization headers.
fn logon_info(cfg: &PacConfig, s: &PacSubject<'_>, domain: &Sid) -> Result<Vec<u8>, PacError> {
    let id = s.identity;
    let sam = id.sam_account_name.clone().unwrap_or_else(|| {
        s.client_name
            .split('/')
            .next()
            .unwrap_or_default()
            .to_owned()
    });
    let strings: [Vec<u8>; 6] = [
        utf16(&sam),
        utf16(id.full_name.as_deref().unwrap_or_default()),
        utf16(id.logon_script.as_deref().unwrap_or_default()),
        utf16(id.profile_path.as_deref().unwrap_or_default()),
        utf16(id.home_directory.as_deref().unwrap_or_default()),
        utf16(id.home_directory_drive.as_deref().unwrap_or_default()),
    ];
    let server = utf16(&cfg.logon_server);
    let domain_name = utf16(&cfg.logon_domain_name);
    let extra: Vec<Sid> = id
        .extra_sids
        .iter()
        .map(|t| Sid::parse(t))
        .collect::<Result<_, _>>()?;
    let group_count =
        u32::try_from(id.group_rids.len()).map_err(|_| PacError::TooLong("group count"))?;
    let sid_count = u32::try_from(extra.len()).map_err(|_| PacError::TooLong("extra SIDs"))?;
    let mut user_flags = cfg.logon.user_flags;
    if !extra.is_empty() {
        user_flags |= LOGON_EXTRA_SIDS;
    }
    let l = &cfg.logon;
    let pwd_set = id.password_last_set.map_or(0, filetime);
    let can_change = match (id.password_last_set, l.password_can_change_after_secs) {
        (Some(t), Some(d)) => filetime(t.saturating_add(i64::try_from(d).unwrap_or(i64::MAX))),
        _ => 0,
    };

    let mut n = Ndr::new();
    n.pointer(true); // the top-level unique pointer
    n.filetime(filetime(s.authtime)); // LogonTime
    n.filetime(l.logoff_time); // LogoffTime
    n.filetime(l.kickoff_time); // KickOffTime
    n.filetime(pwd_set); // PasswordLastSet
    n.filetime(can_change); // PasswordCanChange
    n.filetime(l.password_must_change); // PasswordMustChange
    for st in &strings {
        n.string_header(st)?;
    }
    n.u16(id.logon_count);
    n.u16(id.bad_password_count);
    n.u32(id.user_rid);
    n.u32(id.primary_group_rid);
    n.u32(group_count);
    n.pointer(!id.group_rids.is_empty());
    n.u32(user_flags);
    n.out.extend_from_slice(&[0u8; 16]); // UserSessionKey
    n.string_header(&server)?;
    n.string_header(&domain_name)?;
    n.pointer(true); // LogonDomainId
    n.u32(0); // Reserved1[0]
    n.u32(0); // Reserved1[1]
    n.u32(id.user_account_control);
    n.u32(0); // SubAuthStatus
    n.filetime(0); // LastSuccessfulILogon
    n.filetime(0); // LastFailedILogon
    n.u32(0); // FailedILogonCount
    n.u32(0); // Reserved3
    n.u32(sid_count);
    n.pointer(!extra.is_empty()); // ExtraSids
    n.pointer(false); // ResourceGroupDomainSid
    n.u32(0); // ResourceGroupCount
    n.pointer(false); // ResourceGroupIds

    // Deferred referents, in pointer order.
    for st in &strings {
        n.string_body(st);
    }
    if !id.group_rids.is_empty() {
        n.u32(group_count);
        for rid in &id.group_rids {
            n.u32(*rid);
            n.u32(l.group_attributes);
        }
    }
    n.string_body(&server);
    n.string_body(&domain_name);
    n.sid(domain);
    if !extra.is_empty() {
        n.u32(sid_count);
        for _ in &extra {
            n.pointer(true);
            n.u32(l.extra_sid_attributes);
        }
        for sid in &extra {
            n.sid(sid);
        }
    }
    n.align(8);
    let body = n.out;
    let body_len = u32::try_from(body.len()).map_err(|_| PacError::TooLong("logon info"))?;
    let mut out = Vec::with_capacity(body.len().saturating_add(16));
    // Common type header: version 1, little endian, header length 8, filler.
    out.extend_from_slice(&[0x01, 0x10, 0x08, 0x00, 0xCC, 0xCC, 0xCC, 0xCC]);
    // Private header: object buffer length, filler.
    out.extend_from_slice(&body_len.to_le_bytes());
    out.extend_from_slice(&[0u8; 4]);
    out.extend_from_slice(&body);
    Ok(out)
}

fn client_info(s: &PacSubject<'_>) -> Result<Vec<u8>, PacError> {
    let name = utf16(s.client_name);
    let len = u16::try_from(name.len()).map_err(|_| PacError::TooLong("client name"))?;
    let mut out = filetime(s.authtime).to_le_bytes().to_vec();
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(&name);
    Ok(out)
}

fn upn_dns_info(cfg: &PacConfig, s: &PacSubject<'_>, user_sid: &Sid) -> Result<Vec<u8>, PacError> {
    let id = s.identity;
    let sam = id.sam_account_name.clone().unwrap_or_else(|| {
        s.client_name
            .split('/')
            .next()
            .unwrap_or_default()
            .to_owned()
    });
    let upn = utf16(
        &id.upn
            .clone()
            .unwrap_or_else(|| format!("{sam}@{}", cfg.dns_domain_name)),
    );
    let dns = utf16(&cfg.dns_domain_name);
    let extended = cfg.upn_dns_flags & UPN_DNS_EXTENDED != 0;
    let sam16 = utf16(&sam);
    let sid = user_sid.to_bytes();
    let header_len: usize = if extended { 24 } else { 16 };
    let mut fields: Vec<&[u8]> = vec![&upn, &dns];
    if extended {
        fields.push(&sam16);
        fields.push(&sid);
    }
    let mut data = Vec::new();
    let mut entries = Vec::new();
    for f in &fields {
        while (header_len.saturating_add(data.len())) % 8 != 0 {
            data.push(0);
        }
        let off = u16::try_from(header_len.saturating_add(data.len()))
            .map_err(|_| PacError::TooLong("upn dns info"))?;
        let len = u16::try_from(f.len()).map_err(|_| PacError::TooLong("upn dns info"))?;
        entries.push((len, off));
        data.extend_from_slice(f);
    }
    let mut out = Vec::with_capacity(header_len.saturating_add(data.len()));
    let mut it = entries.iter();
    for _ in 0..2 {
        if let Some((len, off)) = it.next() {
            out.extend_from_slice(&len.to_le_bytes());
            out.extend_from_slice(&off.to_le_bytes());
        }
    }
    out.extend_from_slice(&cfg.upn_dns_flags.to_le_bytes());
    for (len, off) in it {
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(&off.to_le_bytes());
    }
    // The offsets above count from a header padded to eight octets.
    out.resize(header_len, 0);
    out.extend_from_slice(&data);
    Ok(out)
}

/// One buffer of a PAC being assembled.
struct Buf {
    ul_type: u32,
    data: Vec<u8>,
}

/// A zeroed `PAC_SIGNATURE_DATA` for `key`.
fn empty_signature(ul_type: u32, key: &Key) -> Buf {
    let mut data = key.etype().checksum_type().to_le_bytes().to_vec();
    data.resize(4usize.saturating_add(key.etype().mac_len()), 0);
    Buf { ul_type, data }
}

/// The signature buffer the persona entry asks for, when the ticket carries it: the ticket and
/// full signatures exist only in service tickets.
fn signature_buffer(
    b: &PacBuffer,
    server_key: &Key,
    kdc_key: &Key,
    service_ticket: bool,
) -> Option<Buf> {
    Some(match b {
        PacBuffer::ServerChecksum => empty_signature(buffer_type::SERVER_CHECKSUM, server_key),
        PacBuffer::KdcChecksum => empty_signature(buffer_type::PRIVSVR_CHECKSUM, kdc_key),
        PacBuffer::TicketChecksum if service_ticket => {
            empty_signature(buffer_type::TICKET_CHECKSUM, kdc_key)
        }
        PacBuffer::FullChecksum if service_ticket => {
            empty_signature(buffer_type::FULL_CHECKSUM, kdc_key)
        }
        _ => return None,
    })
}

/// Where each buffer's data is: type, offset, length.
type Places = Vec<(u32, usize, usize)>;

/// Lays out the PACTYPE header and the 8-aligned buffers. Returns the bytes and the places of
/// their data.
fn layout(version: u32, buffers: &[Buf]) -> Result<(Vec<u8>, Places), PacError> {
    let count = u32::try_from(buffers.len()).map_err(|_| PacError::TooLong("buffer count"))?;
    let mut offset = 8usize.saturating_add(buffers.len().saturating_mul(16));
    offset = offset.saturating_add(7) & !7;
    let mut header = Vec::new();
    header.extend_from_slice(&count.to_le_bytes());
    header.extend_from_slice(&version.to_le_bytes());
    let mut body = Vec::new();
    let mut places = Vec::with_capacity(buffers.len());
    for b in buffers {
        let size = u32::try_from(b.data.len()).map_err(|_| PacError::TooLong("buffer size"))?;
        let at = offset.saturating_add(body.len());
        header.extend_from_slice(&b.ul_type.to_le_bytes());
        header.extend_from_slice(&size.to_le_bytes());
        header.extend_from_slice(&u64::try_from(at).unwrap_or(0).to_le_bytes());
        places.push((b.ul_type, at, b.data.len()));
        body.extend_from_slice(&b.data);
        while body.len() % 8 != 0 {
            body.push(0);
        }
    }
    header.resize(offset, 0);
    header.extend_from_slice(&body);
    Ok((header, places))
}

/// The signature octets (after the signature type) of the buffer of type `ul_type`.
fn signature_range(places: &[(u32, usize, usize)], ul_type: u32) -> Option<std::ops::Range<usize>> {
    places
        .iter()
        .find(|(t, _, _)| *t == ul_type)
        .map(|(_, at, len)| at.saturating_add(4)..at.saturating_add(*len))
}

fn pac_checksum(key: &Key, data: &[u8]) -> Result<Vec<u8>, PacError> {
    Ok(crypto::checksum(
        key.etype().checksum_type(),
        key,
        PAC_SIGNATURE_USAGE,
        data,
    )?)
}

fn fill(pac: &mut [u8], range: std::ops::Range<usize>, value: &[u8]) {
    if let Some(dst) = pac.get_mut(range) {
        for (d, s) in dst.iter_mut().zip(value) {
            *d = *s;
        }
    }
}

/// Signs an assembled PAC in the order verifiers expect ([MS-PAC] 2.8): the ticket signature
/// over `enc_ticket_part`, the full signature over the whole PAC, the server signature (which
/// covers both) and the KDC signature over the server signature.
fn sign(
    version: u32,
    buffers: &[Buf],
    server_key: &Key,
    kdc_key: &Key,
    enc_ticket_part: Option<&[u8]>,
) -> Result<Vec<u8>, PacError> {
    let (mut pac, places) = layout(version, buffers)?;
    if let (Some(range), Some(ticket)) = (
        signature_range(&places, buffer_type::TICKET_CHECKSUM),
        enc_ticket_part,
    ) {
        let sum = pac_checksum(kdc_key, ticket)?;
        fill(&mut pac, range, &sum);
    }
    if let Some(range) = signature_range(&places, buffer_type::FULL_CHECKSUM) {
        let sum = pac_checksum(kdc_key, &pac)?;
        fill(&mut pac, range, &sum);
    }
    if let Some(range) = signature_range(&places, buffer_type::SERVER_CHECKSUM) {
        let sum = pac_checksum(server_key, &pac)?;
        fill(&mut pac, range.clone(), &sum);
        if let Some(kdc) = signature_range(&places, buffer_type::PRIVSVR_CHECKSUM) {
            let server = pac.get(range).unwrap_or_default().to_vec();
            let sum = pac_checksum(kdc_key, &server)?;
            fill(&mut pac, kdc, &sum);
        }
    }
    Ok(pac)
}

/// Builds and signs a PAC. `server_key` keys the server signature, `kdc_key` the KDC's.
///
/// `enc_ticket_part` is given for service tickets only: the DER of the EncTicketPart in which
/// the PAC is replaced by one zero octet. It is what the ticket signature covers, and without it
/// neither the ticket nor the full signature is written.
pub fn build_pac(
    cfg: &PacConfig,
    subject: &PacSubject<'_>,
    server_key: &Key,
    kdc_key: &Key,
    enc_ticket_part: Option<&[u8]>,
) -> Result<Vec<u8>, PacError> {
    let domain = Sid::parse(&cfg.domain_sid)?;
    let user_sid = domain.with_rid(subject.identity.user_rid)?;
    let mut buffers = Vec::with_capacity(cfg.buffers.len());
    for b in &cfg.buffers {
        if let Some(sig) = signature_buffer(b, server_key, kdc_key, enc_ticket_part.is_some()) {
            buffers.push(sig);
            continue;
        }
        let (ul_type, data) = match b {
            PacBuffer::LogonInfo => (buffer_type::LOGON_INFO, logon_info(cfg, subject, &domain)?),
            PacBuffer::ClientInfo => (buffer_type::CLIENT_INFO, client_info(subject)?),
            PacBuffer::UpnDnsInfo => (
                buffer_type::UPN_DNS_INFO,
                upn_dns_info(cfg, subject, &user_sid)?,
            ),
            PacBuffer::Attributes => {
                let flags = match subject.requested {
                    Some(_) => PAC_WAS_REQUESTED,
                    None => PAC_WAS_GIVEN_IMPLICITLY,
                };
                let mut d = 2u32.to_le_bytes().to_vec();
                d.extend_from_slice(&flags.to_le_bytes());
                (buffer_type::ATTRIBUTES_INFO, d)
            }
            PacBuffer::Requestor => (buffer_type::REQUESTOR, user_sid.to_bytes()),
            PacBuffer::Raw { ul_type, hex: h } => {
                (*ul_type, hex::decode(h).map_err(|_| PacError::BadHex)?)
            }
            // Signatures that this ticket does not carry.
            PacBuffer::ServerChecksum
            | PacBuffer::KdcChecksum
            | PacBuffer::TicketChecksum
            | PacBuffer::FullChecksum => continue,
        };
        buffers.push(Buf { ul_type, data });
    }
    sign(cfg.version, &buffers, server_key, kdc_key, enc_ticket_part)
}

/// The PAC of a new ticket made from the PAC of the presented ticket-granting ticket: every
/// information buffer is copied unchanged, in order, and the signatures the persona lists are
/// written after them with the new ticket's keys (as [`build_pac`] does).
pub fn resign_pac(
    cfg: &PacConfig,
    source: &[u8],
    server_key: &Key,
    kdc_key: &Key,
    enc_ticket_part: Option<&[u8]>,
) -> Result<Vec<u8>, PacError> {
    let parsed = parse_pac(source)?;
    let mut buffers: Vec<Buf> = parsed
        .buffers
        .iter()
        .filter(|b| !buffer_type::is_signature(b.ul_type))
        .map(|b| Buf {
            ul_type: b.ul_type,
            data: b.data.to_vec(),
        })
        .collect();
    buffers.extend(
        cfg.buffers
            .iter()
            .filter_map(|b| signature_buffer(b, server_key, kdc_key, enc_ticket_part.is_some())),
    );
    sign(
        parsed.version,
        &buffers,
        server_key,
        kdc_key,
        enc_ticket_part,
    )
}

/// One buffer of a parsed PAC.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PacEntry<'a> {
    /// `ulType`.
    pub ul_type: u32,
    /// Where the data starts in the PAC.
    pub offset: usize,
    /// The data.
    pub data: &'a [u8],
}

/// A PACTYPE split into its buffers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedPac<'a> {
    /// `Version`.
    pub version: u32,
    /// The buffers, in header order.
    pub buffers: Vec<PacEntry<'a>>,
}

impl<'a> ParsedPac<'a> {
    /// The first buffer of type `ul_type`.
    pub fn buffer(&self, ul_type: u32) -> Option<&'a [u8]> {
        self.buffers
            .iter()
            .find(|b| b.ul_type == ul_type)
            .map(|b| b.data)
    }
}

/// Splits a PAC. Bounded: at most [`MAX_PAC_BUFFERS`] buffers, each inside the input.
pub fn parse_pac(bytes: &[u8]) -> Result<ParsedPac<'_>, PacError> {
    let le32 = |at: usize| -> Option<u32> {
        bytes
            .get(at..at.checked_add(4)?)
            .and_then(|b| b.try_into().ok())
            .map(u32::from_le_bytes)
    };
    let le64 = |at: usize| -> Option<u64> {
        bytes
            .get(at..at.checked_add(8)?)
            .and_then(|b| b.try_into().ok())
            .map(u64::from_le_bytes)
    };
    let count = le32(0).ok_or(PacError::Malformed("short header"))?;
    let version = le32(4).ok_or(PacError::Malformed("short header"))?;
    let count = usize::try_from(count).map_err(|_| PacError::Malformed("buffer count"))?;
    if count > MAX_PAC_BUFFERS {
        return Err(PacError::Malformed("too many buffers"));
    }
    let data_start = 8usize.saturating_add(count.saturating_mul(16));
    let mut buffers = Vec::with_capacity(count);
    for i in 0..count {
        let at = 8usize.saturating_add(i.saturating_mul(16));
        let ul_type = le32(at).ok_or(PacError::Malformed("short buffer table"))?;
        let size = le32(at.saturating_add(4)).ok_or(PacError::Malformed("short buffer table"))?;
        let offset = le64(at.saturating_add(8)).ok_or(PacError::Malformed("short buffer table"))?;
        let offset = usize::try_from(offset).map_err(|_| PacError::Malformed("buffer offset"))?;
        let size = usize::try_from(size).map_err(|_| PacError::Malformed("buffer size"))?;
        if offset < data_start {
            return Err(PacError::Malformed("buffer overlaps the header"));
        }
        let data = offset
            .checked_add(size)
            .and_then(|end| bytes.get(offset..end))
            .ok_or(PacError::Malformed("buffer outside the PAC"))?;
        buffers.push(PacEntry {
            ul_type,
            offset,
            data,
        });
    }
    Ok(ParsedPac { version, buffers })
}

/// Whether the signatures of `pac` verify: the server and KDC signatures must be present, and
/// the full and ticket signatures must verify when present. A ticket signature can only be
/// checked with `enc_ticket_part` (see [`build_pac`]); without it, its presence fails.
pub fn verify_pac(
    pac: &[u8],
    server_key: &Key,
    kdc_key: &Key,
    enc_ticket_part: Option<&[u8]>,
) -> Result<bool, PacError> {
    let parsed = parse_pac(pac)?;
    let places: Places = parsed
        .buffers
        .iter()
        .map(|b| (b.ul_type, b.offset, b.data.len()))
        .collect();
    let (Some(server), Some(kdc)) = (
        signature_range(&places, buffer_type::SERVER_CHECKSUM),
        signature_range(&places, buffer_type::PRIVSVR_CHECKSUM),
    ) else {
        return Ok(false);
    };
    // Every signature buffer must name the checksum type of the key that signs it.
    for b in &parsed.buffers {
        let key = match b.ul_type {
            buffer_type::SERVER_CHECKSUM => server_key,
            t if buffer_type::is_signature(t) => kdc_key,
            _ => continue,
        };
        let declared = b
            .data
            .get(..4)
            .and_then(|d| d.try_into().ok())
            .map(i32::from_le_bytes);
        if declared != Some(key.etype().checksum_type()) {
            return Ok(false);
        }
    }
    let same = |range: std::ops::Range<usize>, sum: &[u8]| {
        pac.get(range).is_some_and(|got| crypto::ct_eq(got, sum))
    };
    let mut zeroed = pac.to_vec();
    let zero = vec![0u8; 64];
    fill(&mut zeroed, server.clone(), &zero);
    fill(&mut zeroed, kdc.clone(), &zero);
    if !same(server.clone(), &pac_checksum(server_key, &zeroed)?) {
        return Ok(false);
    }
    let server_bytes = pac.get(server).unwrap_or_default();
    if !same(kdc, &pac_checksum(kdc_key, server_bytes)?) {
        return Ok(false);
    }
    if let Some(full) = signature_range(&places, buffer_type::FULL_CHECKSUM) {
        fill(&mut zeroed, full.clone(), &zero);
        if !same(full, &pac_checksum(kdc_key, &zeroed)?) {
            return Ok(false);
        }
    }
    if let Some(ticket) = signature_range(&places, buffer_type::TICKET_CHECKSUM) {
        let Some(input) = enc_ticket_part else {
            return Ok(false);
        };
        if !same(ticket, &pac_checksum(kdc_key, input)?) {
            return Ok(false);
        }
    }
    Ok(true)
}

/// The PAC wrapped as ticket authorization data (`AD-IF-RELEVANT` holding `AD-WIN2K-PAC`).
pub fn pac_authorization_data(pac: Vec<u8>) -> AuthDataEntry {
    AuthDataEntry {
        ad_type: AD_IF_RELEVANT,
        ad_data: encode_auth_data(&[AuthDataEntry {
            ad_type: AD_WIN2K_PAC,
            ad_data: pac,
        }]),
    }
}

/// The PAC carried in ticket authorization data, if any.
pub fn find_pac(dec: &mut crate::der::Decoder<'_>, entries: &[AuthDataEntry]) -> Option<Vec<u8>> {
    for e in entries {
        if e.ad_type == AD_WIN2K_PAC {
            return Some(e.ad_data.clone());
        }
        if e.ad_type == AD_IF_RELEVANT {
            let inner = dec
                .single(&e.ad_data, 0, "AD-IF-RELEVANT")
                .ok()
                .and_then(|t| decode_auth_data(dec, &t, 1).ok());
            if let Some(found) =
                inner.and_then(|v| v.into_iter().find(|i| i.ad_type == AD_WIN2K_PAC))
            {
                return Some(found.ad_data);
            }
        }
    }
    None
}
