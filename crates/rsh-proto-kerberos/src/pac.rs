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
}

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
    out.extend_from_slice(&data);
    Ok(out)
}

fn signature_len(key: &Key) -> usize {
    key.etype().mac_len()
}

/// Builds and signs a PAC. `server_key` keys the server checksum, `kdc_key` the KDC checksum.
pub fn build_pac(
    cfg: &PacConfig,
    subject: &PacSubject<'_>,
    server_key: &Key,
    kdc_key: &Key,
) -> Result<Vec<u8>, PacError> {
    let domain = Sid::parse(&cfg.domain_sid)?;
    let user_sid = domain.with_rid(subject.identity.user_rid)?;
    // (type, data, signature key) per buffer.
    let mut buffers: Vec<(u32, Vec<u8>, Option<bool>)> = Vec::with_capacity(cfg.buffers.len());
    for b in &cfg.buffers {
        let entry = match b {
            PacBuffer::LogonInfo => (
                buffer_type::LOGON_INFO,
                logon_info(cfg, subject, &domain)?,
                None,
            ),
            PacBuffer::ClientInfo => (buffer_type::CLIENT_INFO, client_info(subject)?, None),
            PacBuffer::UpnDnsInfo => (
                buffer_type::UPN_DNS_INFO,
                upn_dns_info(cfg, subject, &user_sid)?,
                None,
            ),
            PacBuffer::Attributes => {
                let flags = match subject.requested {
                    Some(_) => PAC_WAS_REQUESTED,
                    None => PAC_WAS_GIVEN_IMPLICITLY,
                };
                let mut d = 2u32.to_le_bytes().to_vec();
                d.extend_from_slice(&flags.to_le_bytes());
                (buffer_type::ATTRIBUTES_INFO, d, None)
            }
            PacBuffer::Requestor => (buffer_type::REQUESTOR, user_sid.to_bytes(), None),
            PacBuffer::ServerChecksum => {
                let mut d = server_key.etype().checksum_type().to_le_bytes().to_vec();
                d.resize(4usize.saturating_add(signature_len(server_key)), 0);
                (buffer_type::SERVER_CHECKSUM, d, Some(true))
            }
            PacBuffer::KdcChecksum => {
                let mut d = kdc_key.etype().checksum_type().to_le_bytes().to_vec();
                d.resize(4usize.saturating_add(signature_len(kdc_key)), 0);
                (buffer_type::PRIVSVR_CHECKSUM, d, Some(false))
            }
            PacBuffer::Raw { ul_type, hex: h } => (
                *ul_type,
                hex::decode(h).map_err(|_| PacError::BadHex)?,
                None,
            ),
        };
        buffers.push(entry);
    }
    let count = u32::try_from(buffers.len()).map_err(|_| PacError::TooLong("buffer count"))?;
    let mut offset = 8usize.saturating_add(buffers.len().saturating_mul(16));
    offset = offset.saturating_add(7) & !7;
    let mut header = Vec::new();
    header.extend_from_slice(&count.to_le_bytes());
    header.extend_from_slice(&cfg.version.to_le_bytes());
    let mut body = Vec::new();
    // Positions (in the final PAC) of the server and KDC signature bytes.
    let mut server_sig = None;
    let mut kdc_sig = None;
    for (t, data, sig) in &buffers {
        let size = u32::try_from(data.len()).map_err(|_| PacError::TooLong("buffer size"))?;
        let at = offset.saturating_add(body.len());
        header.extend_from_slice(&t.to_le_bytes());
        header.extend_from_slice(&size.to_le_bytes());
        header.extend_from_slice(&u64::try_from(at).unwrap_or(0).to_le_bytes());
        match sig {
            Some(true) => server_sig = Some((at.saturating_add(4), data.len().saturating_sub(4))),
            Some(false) => kdc_sig = Some((at.saturating_add(4), data.len().saturating_sub(4))),
            None => {}
        }
        body.extend_from_slice(data);
        while body.len() % 8 != 0 {
            body.push(0);
        }
    }
    while header.len() < offset {
        header.push(0);
    }
    let mut pac = header;
    pac.extend_from_slice(&body);
    // Server checksum over the whole PAC with both signatures zero, then the KDC checksum
    // over the server signature.
    if let Some((at, len)) = server_sig {
        let sum = crypto::checksum(
            server_key.etype().checksum_type(),
            server_key,
            PAC_SIGNATURE_USAGE,
            &pac,
        )?;
        let end = at.saturating_add(len);
        if let Some(dst) = pac.get_mut(at..end) {
            for (d, s) in dst.iter_mut().zip(sum.iter()) {
                *d = *s;
            }
        }
        if let Some((kat, klen)) = kdc_sig {
            let server_bytes = pac.get(at..end).unwrap_or_default().to_vec();
            let ksum = crypto::checksum(
                kdc_key.etype().checksum_type(),
                kdc_key,
                PAC_SIGNATURE_USAGE,
                &server_bytes,
            )?;
            if let Some(dst) = pac.get_mut(kat..kat.saturating_add(klen)) {
                for (d, s) in dst.iter_mut().zip(ksum.iter()) {
                    *d = *s;
                }
            }
        }
    }
    Ok(pac)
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

/// Whether ticket authorization data carries a PAC.
pub fn has_pac(dec: &mut crate::der::Decoder<'_>, entries: &[AuthDataEntry]) -> bool {
    entries.iter().any(|e| {
        e.ad_type == AD_WIN2K_PAC
            || (e.ad_type == AD_IF_RELEVANT
                && dec
                    .single(&e.ad_data, 0, "AD-IF-RELEVANT")
                    .ok()
                    .and_then(|t| decode_auth_data(dec, &t, 1).ok())
                    .is_some_and(|inner| inner.iter().any(|i| i.ad_type == AD_WIN2K_PAC)))
    })
}
