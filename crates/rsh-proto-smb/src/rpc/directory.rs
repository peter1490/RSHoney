//! Native `lsarpc` (MS-LSAD, MS-LSAT) and `samr` (MS-SAMR) calls, NDR32, answered from
//! `rpc.directory`: the calls RID cycling, user, group and alias enumeration and membership,
//! and password-policy queries use. Every other operation number faults as the persona says.

mod accounts;

use super::{HANDLE_LEN, NdrIn, NdrOut, Outcome, RpcCaller, RpcPipe};
use crate::events::SessionKind;
use crate::persona::{
    AccountKind, DirectoryAccount, DirectoryPersona, RpcRefusal, Sid, UnmappedName,
};
use crate::wire::{Put, from_utf16le};

/// What a context handle stands for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum DirHandle {
    Policy,
    SamServer,
    Domain {
        builtin: bool,
    },
    User {
        builtin: bool,
        rid: u32,
    },
    Group {
        builtin: bool,
        rid: u32,
    },
    Alias {
        builtin: bool,
        rid: u32,
    },
    /// An LSA account: its position among `privileges.accounts`, if the server knows it.
    Account {
        known: Option<usize>,
    },
}

/// `SID_NAME_USE` values (MS-LSAT 2.2.13).
const SID_TYPE_USER: u16 = 1;
const SID_TYPE_GROUP: u16 = 2;
const SID_TYPE_DOMAIN: u16 = 3;
const SID_TYPE_ALIAS: u16 = 4;
const SID_TYPE_UNKNOWN: u16 = 8;

/// `USER_WORKSTATION_TRUST_ACCOUNT | USER_SERVER_TRUST_ACCOUNT` (MS-SAMR 2.2.1.12).
const MACHINE_ACCOUNT: u32 = 0x0000_0080 | 0x0000_0100;
/// `DOMAIN_USER_RID_GUEST` (MS-SAMR 2.2.1.14).
const GUEST_RID: u32 = 501;

/// `STATUS_NO_MORE_ENTRIES`.
const NO_MORE_ENTRIES: u32 = 0x8000_001A;
/// The `RelativeId` of a name that is a domain (MS-LSAT 3.1.4.7).
const NO_RID: u32 = u32::MAX;

/// Zeroed outputs of a call refused for its handle, before the status.
const Z_PTR: [u8; 4] = [0; 4];
const Z_PWINFO: [u8; 8] = [0; 8];
const Z_ENUM: [u8; 12] = [0; 12];
const Z_LOOKUP: [u8; 16] = [0; 16];
const Z_ARRAYS: [u8; 16] = [0; 16];
const Z_HANDLE: [u8; HANDLE_LEN] = [0; HANDLE_LEN];
const Z_SIDS: [u8; 8] = [0; 8];

/// Zeroed outputs of a refused `SamrQueryDisplayInformation`: sizes, `class`, empty buffer.
fn zero_display(class: u16) -> [u8; 20] {
    let mut z = [0u8; 20];
    z[8..10].copy_from_slice(&class.to_le_bytes());
    z
}

/// Longest string marshalled, in UTF-16 units (`RPC_UNICODE_STRING` lengths are 16-bit bytes).
const MAX_USTR_UNITS: usize = 32_767;
/// Most SIDs or names quoted in an event detail.
const DETAIL_ITEMS: usize = 4;

fn kind_type(k: AccountKind) -> u16 {
    match k {
        AccountKind::User => SID_TYPE_USER,
        AccountKind::Group => SID_TYPE_GROUP,
        AccountKind::Alias => SID_TYPE_ALIAS,
    }
}

fn units(s: &str) -> Vec<u16> {
    s.encode_utf16().take(MAX_USTR_UNITS).collect()
}

impl NdrIn<'_> {
    pub(super) fn u16(&mut self) -> Option<u16> {
        self.r.align(2)?;
        self.r.u16()
    }

    pub(super) fn handle(&mut self) -> Option<[u8; HANDLE_LEN]> {
        self.r.align(4)?;
        self.r.array::<HANDLE_LEN>()
    }

    /// Inline part of an `RPC_UNICODE_STRING`: whether its buffer pointer is non-NULL.
    fn ustr_head(&mut self) -> Option<bool> {
        self.r.align(4)?;
        let _len = self.r.u16()?;
        let _max = self.r.u16()?;
        Some(self.ptr()? != 0)
    }

    /// Deferred buffer of an `RPC_UNICODE_STRING` (conformant varying, no terminator).
    fn ustr_body(&mut self) -> Option<String> {
        let _max = self.u32()?;
        let offset = self.u32()?;
        let actual = self.u32()?;
        if offset != 0 || actual > 4096 {
            return None;
        }
        let b = self.r.take(usize::try_from(actual).ok()?.checked_mul(2)?)?;
        Some(from_utf16le(b))
    }

    /// An `RPC_UNICODE_STRING` with its buffer right after it (a top-level parameter).
    fn ustr(&mut self) -> Option<String> {
        if self.ustr_head()? {
            self.ustr_body()
        } else {
            Some(String::new())
        }
    }

    /// A conformant `RPC_SID`.
    fn sid(&mut self) -> Option<Sid> {
        let n = self.u32()?;
        let revision = self.r.u8()?;
        let count = self.r.u8()?;
        if u32::from(count) != n || count > 15 {
            return None;
        }
        let a = self.r.array::<6>()?;
        let authority = a.iter().fold(0u64, |acc, b| (acc << 8) | u64::from(*b));
        let mut sub_authorities = Vec::with_capacity(usize::from(count));
        for _ in 0..count {
            sub_authorities.push(self.u32()?);
        }
        Some(Sid {
            revision,
            authority,
            sub_authorities,
        })
    }
}

impl NdrOut {
    pub(super) fn u16(&mut self, v: u16) {
        self.b.pad_to(2);
        self.b.put_u16(v);
    }

    /// A 64-bit value with 4-byte alignment (`OLD_LARGE_INTEGER`, `NTTIME` as SAMR sends it).
    fn dlong(&mut self, v: u64) {
        let b = v.to_le_bytes();
        self.u32(u32::from_le_bytes([b[0], b[1], b[2], b[3]]));
        self.u32(u32::from_le_bytes([b[4], b[5], b[6], b[7]]));
    }

    fn hyper(&mut self, v: u64) {
        self.b.pad_to(8);
        self.b.put_u64(v);
    }

    pub(super) fn handle(&mut self, h: &[u8; HANDLE_LEN]) {
        self.b.pad_to(4);
        self.b.put_slice(h);
    }

    /// Inline part of an `RPC_UNICODE_STRING`; an empty string has a NULL buffer unless the
    /// writer gives empty strings buffers.
    fn ustr_head(&mut self, s: &str) {
        let n = units(s).len();
        let bytes = u16::try_from(n.saturating_mul(2)).unwrap_or(0);
        let max = bytes.saturating_add(if self.strings_count_nul { 2 } else { 0 });
        self.b.pad_to(4);
        self.b.put_u16(bytes);
        self.b.put_u16(max);
        if n == 0 && !self.empty_buffers {
            self.b.put_u32(0);
        } else {
            self.ptr();
        }
    }

    /// An `RPC_UNICODE_STRING` that is no string at all.
    fn ustr_null(&mut self) {
        self.b.pad_to(4);
        self.b.put_u32(0);
        self.b.put_u32(0);
    }

    /// Deferred buffer of an `RPC_UNICODE_STRING` written by [`NdrOut::ustr_head`].
    fn ustr_body(&mut self, s: &str) {
        let u = units(s);
        if u.is_empty() && !self.empty_buffers {
            return;
        }
        let n = u32::try_from(u.len()).unwrap_or(0);
        self.u32(n.saturating_add(u32::from(self.strings_count_nul)));
        self.u32(0);
        self.u32(n);
        for c in u {
            self.b.put_u16(c);
        }
    }

    /// Inline part of an `RPC_STRING` (OEM characters, one byte each).
    fn oem_head(&mut self, s: &str) {
        let bytes = u16::try_from(s.len().min(MAX_USTR_UNITS)).unwrap_or(0);
        self.b.pad_to(4);
        self.b.put_u16(bytes);
        self.b
            .put_u16(bytes.saturating_add(u16::from(self.strings_count_nul)));
        if bytes == 0 && !self.empty_buffers {
            self.b.put_u32(0);
        } else {
            self.ptr();
        }
    }

    /// Deferred buffer of an `RPC_STRING`.
    fn oem_body(&mut self, s: &str) {
        let b = s.as_bytes();
        let b = b.get(..b.len().min(MAX_USTR_UNITS)).unwrap_or_default();
        if b.is_empty() && !self.empty_buffers {
            return;
        }
        let n = u32::try_from(b.len()).unwrap_or(0);
        self.u32(n.saturating_add(u32::from(self.strings_count_nul)));
        self.u32(0);
        self.u32(n);
        self.b.put_slice(b);
    }

    /// Continues the referent ids after the `request_ptrs` pointers of the request, when
    /// the persona has them follow.
    fn follow(&mut self, caller: &RpcCaller<'_>, request_ptrs: u32) {
        self.next_ref = caller.ndr_out(request_ptrs).next_ref;
    }

    /// A conformant `RPC_SID`.
    fn sid(&mut self, s: &Sid) {
        let n = u8::try_from(s.sub_authorities.len()).unwrap_or(0).min(15);
        self.u32(u32::from(n));
        self.b.put_u8(s.revision);
        self.b.put_u8(n);
        let a = s.authority.to_be_bytes();
        self.b.put_slice(a.get(2..).unwrap_or(&[0; 6]));
        for sub in s.sub_authorities.iter().take(usize::from(n)) {
            self.b.put_u32(*sub);
        }
    }

    /// A unique pointer to a SID, the SID right after it.
    fn sid_ptr(&mut self, s: Option<&Sid>) {
        match s {
            Some(s) => {
                self.ptr();
                self.sid(s);
            }
            None => self.u32(0),
        }
    }

    /// A `SAMPR_ULONG_ARRAY` (count and unique pointer to a conformant array).
    fn ulong_array(&mut self, v: &[u32]) {
        let n = u32::try_from(v.len()).unwrap_or(0);
        self.u32(n);
        if v.is_empty() {
            self.u32(0);
            return;
        }
        self.ptr();
        self.u32(n);
        for x in v {
            self.u32(*x);
        }
    }
}

/// How LSA translates one SID or name.
#[derive(Clone, Debug)]
struct Translation {
    sid_type: u16,
    name: Option<String>,
    rid: u32,
    sid: Option<Sid>,
    /// Referenced domain: name and SID.
    domain: Option<(String, Sid)>,
}

impl Translation {
    fn unknown(domain: Option<(String, Sid)>) -> Self {
        Self {
            sid_type: SID_TYPE_UNKNOWN,
            name: None,
            rid: 0,
            sid: None,
            domain,
        }
    }

    fn mapped(&self) -> bool {
        self.sid_type != SID_TYPE_UNKNOWN
    }
}

/// The referenced domain list of an LSA lookup, in first-reference order.
#[derive(Default)]
struct RefDomains(Vec<(String, Sid)>);

impl RefDomains {
    fn index(&mut self, d: &Option<(String, Sid)>) -> u32 {
        let Some((name, sid)) = d else {
            return u32::MAX;
        };
        if let Some(i) = self.0.iter().position(|(_, s)| s == sid) {
            return u32::try_from(i).unwrap_or(u32::MAX);
        }
        self.0.push((name.clone(), sid.clone()));
        u32::try_from(self.0.len() - 1).unwrap_or(u32::MAX)
    }

    /// `[out] PLSAPR_REFERENCED_DOMAIN_LIST*`.
    fn put(&self, o: &mut NdrOut, d: &DirectoryPersona) {
        let max_entries = d.referenced_domains_max_entries;
        let n = u32::try_from(self.0.len()).unwrap_or(0);
        o.ptr();
        o.u32(n);
        if n == 0 {
            o.u32(0);
        } else {
            o.ptr();
        }
        o.u32(match max_entries {
            Some(_) if n == 0 && d.empty_domain_list_max_zero => 0,
            max => max.unwrap_or(n),
        });
        if n == 0 {
            return;
        }
        o.u32(n);
        o.strings_count_nul = d.strings_count_nul;
        for (name, _) in &self.0 {
            o.ustr_head(name);
            o.ptr();
        }
        for (name, sid) in &self.0 {
            o.ustr_body(name);
            o.sid(sid);
        }
        o.strings_count_nul = false;
    }
}

/// The domains a directory answers for, with their accounts: account, builtin, then the
/// primary domain when it is another domain with a SID (no accounts known).
fn domains(d: &DirectoryPersona) -> Vec<(&str, &Sid, &[DirectoryAccount])> {
    let mut v = Vec::with_capacity(3);
    if let Some(s) = &d.account_domain.sid {
        v.push((d.account_domain.name.as_str(), s, &d.accounts[..]));
    }
    if let Some(s) = &d.builtin_domain.sid {
        v.push((d.builtin_domain.name.as_str(), s, &d.builtin_aliases[..]));
    }
    if let Some(s) = &d.primary_domain.sid
        && !v.iter().any(|(_, x, _)| *x == s)
    {
        v.push((d.primary_domain.name.as_str(), s, &[][..]));
    }
    v
}

/// The name LSA gives a directory domain known to `samr` as `name`.
fn lsa_name<'a>(d: &'a DirectoryPersona, name: &'a str) -> &'a str {
    [&d.account_domain, &d.builtin_domain, &d.primary_domain]
        .into_iter()
        .find(|dom| dom.name == name)
        .and_then(|dom| dom.lsa_name.as_deref())
        .unwrap_or(name)
}

fn translate_sid(d: &DirectoryPersona, sid: &Sid) -> Translation {
    for (name, ds, accounts) in domains(d) {
        let dom = Some((lsa_name(d, name).to_owned(), ds.clone()));
        if sid == ds {
            let unnamed = d.account_domain_sid_unnamed && d.account_domain.sid.as_ref() == Some(ds);
            return Translation {
                sid_type: SID_TYPE_DOMAIN,
                name: Some(if unnamed {
                    String::new()
                } else {
                    lsa_name(d, name).to_owned()
                }),
                rid: 0,
                sid: Some(ds.clone()),
                domain: dom,
            };
        }
        if let Some((prefix, rid)) = sid.split_rid()
            && prefix == *ds
        {
            return match accounts.iter().find(|a| a.rid == rid) {
                Some(a) => Translation {
                    sid_type: kind_type(a.kind),
                    name: Some(a.name.clone()),
                    rid,
                    sid: Some(sid.clone()),
                    domain: dom,
                },
                None => Translation::unknown(dom),
            };
        }
    }
    match d.well_known.iter().find(|w| w.sid == *sid) {
        Some(w) => Translation {
            sid_type: w.sid_type,
            name: Some(w.name.clone()),
            rid: sid.sub_authorities.last().copied().unwrap_or(0),
            sid: Some(w.sid.clone()),
            domain: Some((w.domain.clone(), w.domain_sid.clone())),
        },
        None => match numbered(d, sid) {
            Some(t) => t,
            None if d.unmapped_sid_references_domain => {
                Translation::unknown(sid.split_rid().map(|(prefix, _)| (String::new(), prefix)))
            }
            None => Translation::unknown(None),
        },
    }
}

/// A SID of a domain that names every member by its number.
fn numbered(d: &DirectoryPersona, sid: &Sid) -> Option<Translation> {
    let (prefix, rid) = sid.split_rid()?;
    let domain = d.numbered_sid_domains.iter().find(|n| n.sid == prefix)?;
    Some(Translation {
        sid_type: domain.sid_type,
        name: Some(rid.to_string()),
        rid,
        sid: Some(sid.clone()),
        domain: Some((domain.name.clone(), prefix)),
    })
}

fn translate_name(d: &DirectoryPersona, full: &str) -> Translation {
    let (qualifier, name) = match full.split_once('\\') {
        Some((q, n)) => (Some(q), n),
        None => (None, full),
    };
    let fits = |dom: &str| qualifier.is_none_or(|q| q.eq_ignore_ascii_case(dom));
    for (dname, ds, _) in domains(d) {
        if qualifier.is_none() && name.eq_ignore_ascii_case(dname)
            || (qualifier.is_some_and(|q| q.eq_ignore_ascii_case(dname)) && name.is_empty())
        {
            return Translation {
                sid_type: SID_TYPE_DOMAIN,
                name: Some(lsa_name(d, dname).to_owned()),
                rid: NO_RID,
                sid: Some(ds.clone()),
                domain: Some((lsa_name(d, dname).to_owned(), ds.clone())),
            };
        }
    }
    for (dname, ds, accounts) in domains(d) {
        if !fits(dname) {
            continue;
        }
        if let Some(a) = accounts
            .iter()
            .find(|a| !a.unnamed && a.name.eq_ignore_ascii_case(name))
        {
            return Translation {
                sid_type: kind_type(a.kind),
                name: Some(a.name.clone()),
                rid: a.rid,
                sid: Some(with_rid(ds, a.rid)),
                domain: Some((lsa_name(d, dname).to_owned(), ds.clone())),
            };
        }
    }
    match d
        .well_known
        .iter()
        .find(|w| w.name.eq_ignore_ascii_case(name) && fits(&w.domain))
    {
        Some(w) => Translation {
            sid_type: w.sid_type,
            name: Some(w.name.clone()),
            rid: w.sid.sub_authorities.last().copied().unwrap_or(0),
            sid: Some(w.sid.clone()),
            domain: Some((
                w.name_lookup_domain.as_ref().unwrap_or(&w.domain).clone(),
                w.domain_sid.clone(),
            )),
        },
        // A name not found in a domain that is known still references the domain.
        None => Translation::unknown(
            domains(d)
                .into_iter()
                .find(|(dname, _, _)| qualifier.is_some_and(|q| q.eq_ignore_ascii_case(dname)))
                .map(|(dname, ds, _)| (dname.to_owned(), ds.clone())),
        ),
    }
}

fn with_rid(domain: &Sid, rid: u32) -> Sid {
    let mut s = domain.clone();
    s.sub_authorities.push(rid);
    s
}

/// An `LSAPR_SID_ENUM_BUFFER`, or `None` within it for more SIDs than `max`.
#[allow(clippy::option_option)]
fn parse_sids(n: &mut NdrIn<'_>, max: u32) -> Option<Option<Vec<Option<Sid>>>> {
    let entries = n.u32()?;
    if entries > max {
        return Some(None);
    }
    let mut sids = Vec::new();
    if n.ptr()? != 0 {
        if n.u32()? != entries {
            return None;
        }
        let mut ptrs = Vec::new();
        for _ in 0..entries {
            ptrs.push(n.ptr()?);
        }
        for p in ptrs {
            sids.push(if p == 0 { None } else { Some(n.sid()?) });
        }
    }
    Some(Some(sids))
}

/// `Count` and a conformant array of `RPC_UNICODE_STRING`, or `None` within it for more names
/// than `max`.
#[allow(clippy::option_option)]
fn parse_names(n: &mut NdrIn<'_>, max: u32) -> Option<Option<Vec<String>>> {
    let count = n.u32()?;
    if count > max {
        return Some(None);
    }
    if n.u32()? != count {
        return None;
    }
    let mut heads = Vec::new();
    for _ in 0..count {
        heads.push(n.ustr_head()?);
    }
    let mut names = Vec::with_capacity(heads.len());
    for has in heads {
        names.push(if has { n.ustr_body()? } else { String::new() });
    }
    Some(Some(names))
}

/// The user and domain `LsarGetUserName` reports for a session.
fn caller_name(d: &DirectoryPersona, caller: &RpcCaller<'_>) -> Option<(String, String)> {
    let account_domain = &d.account_domain.name;
    match caller.kind {
        SessionKind::Authenticated => {
            let presented = caller.user.as_deref()?;
            let name = d
                .accounts
                .iter()
                .find(|a| a.kind == AccountKind::User && a.name.eq_ignore_ascii_case(presented))
                .map_or(presented, |a| a.name.as_str());
            Some((name.to_owned(), account_domain.clone()))
        }
        SessionKind::Guest => d
            .accounts
            .iter()
            .find(|a| a.kind == AccountKind::User && a.rid == GUEST_RID)
            .map(|a| (a.name.clone(), account_domain.clone())),
        SessionKind::Anonymous => d
            .well_known
            .iter()
            // `NT AUTHORITY\ANONYMOUS LOGON`, S-1-5-7 (MS-DTYP 2.4.2.4).
            .find(|w| w.sid.authority == 5 && w.sid.sub_authorities == [7])
            .map(|w| (w.name.clone(), w.domain.clone())),
    }
}

/// A call this engine never serves, refused as the persona says; its outputs, `zero`, empty.
fn refuse(
    caller: &mut RpcCaller<'_>,
    how: RpcRefusal,
    operation: &'static str,
    detail: String,
    zero: &[u8],
) -> Outcome {
    match how {
        RpcRefusal::Fault { status } => Outcome::Fault {
            status,
            operation: Some(operation),
        },
        RpcRefusal::Status { status } => {
            let mut o = caller.ndr_out(0);
            o.b.put_slice(zero);
            o.u32(status);
            reply(o, operation, detail, status)
        }
    }
}

fn lookup_status(d: &DirectoryPersona, mapped: usize, total: usize) -> u32 {
    if mapped == total {
        0
    } else if mapped == 0 {
        d.status.none_mapped
    } else {
        d.status.some_not_mapped
    }
}

/// The status an open asking for `access` gets when only the rights in `grantable` may be
/// asked for; `None` when it may open.
fn refused_access(d: &DirectoryPersona, grantable: Option<u32>, access: u32) -> Option<u32> {
    const ACCESS_SYSTEM_SECURITY: u32 = 0x0100_0000;
    let grantable = grantable?;
    if access & ACCESS_SYSTEM_SECURITY != 0 {
        Some(d.status.privilege_not_held)
    } else if access & !grantable != 0 {
        Some(d.status.access_denied)
    } else {
        None
    }
}

fn allowed(d: &DirectoryPersona, kind: SessionKind) -> bool {
    match kind {
        SessionKind::Anonymous => d.allow_anonymous,
        SessionKind::Guest => d.allow_guest,
        SessionKind::Authenticated => true,
    }
}

/// Entries `[start, start + page)` of `all`, the next start, and whether more remain.
fn page<T>(all: &[T], start: u32, page: u32) -> (&[T], u32, bool) {
    let from = usize::try_from(start).unwrap_or(usize::MAX).min(all.len());
    let to = from
        .saturating_add(usize::try_from(page).unwrap_or(usize::MAX))
        .min(all.len());
    let next = u32::try_from(to).unwrap_or(u32::MAX);
    (all.get(from..to).unwrap_or(&[]), next, to < all.len())
}

fn reply(o: NdrOut, operation: &'static str, detail: String, status: u32) -> Outcome {
    Outcome::Reply {
        stub: o.b,
        operation,
        detail,
        werror: status,
    }
}

fn sids_detail(sids: &[Option<Sid>]) -> String {
    let shown: Vec<String> = sids
        .iter()
        .take(DETAIL_ITEMS)
        .map(|s| s.as_ref().map_or_else(|| "NULL".to_owned(), Sid::to_string))
        .collect();
    format!("count={} sids={}", sids.len(), shown.join(","))
}

fn names_detail(names: &[String]) -> String {
    let shown: Vec<&str> = names
        .iter()
        .take(DETAIL_ITEMS)
        .map(String::as_str)
        .collect();
    format!("count={} names={}", names.len(), shown.join(","))
}

impl RpcPipe {
    fn dir_new_handle(
        &mut self,
        h: DirHandle,
        caller: &mut RpcCaller<'_>,
        max: u32,
    ) -> [u8; HANDLE_LEN] {
        let mut b = [0u8; HANDLE_LEN];
        (caller.random)(&mut b[4..]);
        let max = usize::try_from(max).unwrap_or(usize::MAX).max(1);
        while self.dir_handles.len() >= max {
            self.dir_handles.pop_front();
        }
        self.dir_handles.push_back((b, h));
        b
    }

    fn dir_handle(&self, b: &[u8; HANDLE_LEN]) -> Option<DirHandle> {
        self.dir_handles
            .iter()
            .find(|(k, _)| k == b)
            .map(|(_, h)| *h)
    }

    /// Answers a call on an `lsarpc` (`samr` false) or `samr` pipe.
    pub(super) fn directory(
        &mut self,
        samr: bool,
        opnum: u16,
        stub: &[u8],
        caller: &mut RpcCaller<'_>,
    ) -> Outcome {
        let persona = caller.persona;
        let rp = &persona.rpc;
        let Some(d) = rp.directory.as_ref() else {
            return Outcome::Fault {
                status: rp.fault_unimplemented,
                operation: None,
            };
        };
        let (max, unimplemented) = if samr {
            (d.samr_max_opnum, &d.samr_unimplemented)
        } else {
            (d.lsarpc_max_opnum, &d.lsarpc_unimplemented)
        };
        if unimplemented.contains(&opnum) {
            return Outcome::Fault {
                status: rp.fault_unimplemented,
                operation: None,
            };
        }
        if opnum > max {
            return Outcome::Fault {
                status: rp.fault_op_range,
                operation: None,
            };
        }
        let answer = if samr {
            self.samr(d, opnum, stub, caller)
        } else if let Some(recorded) = self.lsa_recorded(d, opnum, stub) {
            Some(Ok(recorded))
        } else {
            self.lsa(d, opnum, stub, caller)
        };
        match answer {
            Some(Ok(o)) => o,
            Some(Err(operation)) => Outcome::Fault {
                status: d.bad_stub_fault.unwrap_or(rp.fault_bad_stub),
                operation: Some(operation),
            },
            None => Outcome::Fault {
                status: rp.fault_unimplemented,
                operation: None,
            },
        }
    }

    /// The persona's recorded answer to an `lsarpc` call made with a policy handle.
    fn lsa_recorded(&self, d: &DirectoryPersona, opnum: u16, stub: &[u8]) -> Option<Outcome> {
        if d.lsarpc_answers.is_empty() {
            return None;
        }
        let answer = if opnum == 7 {
            let level = crate::wire::le_u16(stub, HANDLE_LEN)?;
            d.lsarpc_answers.get(&format!("7/{level}"))
        } else {
            d.lsarpc_answers.get(&opnum.to_string())
        }?;
        let handle: [u8; HANDLE_LEN] = stub.get(..HANDLE_LEN)?.try_into().ok()?;
        if self.dir_handle(&handle) != Some(DirHandle::Policy) {
            return None;
        }
        let status = answer
            .0
            .len()
            .checked_sub(4)
            .and_then(|at| crate::wire::le_u32(&answer.0, at))
            .unwrap_or(0);
        Some(Outcome::Reply {
            stub: answer.0.clone(),
            operation: "lsarpc (recorded)",
            detail: format!("opnum={opnum}"),
            werror: status,
        })
    }

    /// A handle of the expected kind, or the persona's answer to a bad one: a fault, or the
    /// call's outputs zeroed (`zero`, a multiple of four bytes) and `status.invalid_handle`.
    fn expect_handle(
        &self,
        d: &DirectoryPersona,
        h: &[u8; HANDLE_LEN],
        ok: impl Fn(DirHandle) -> bool,
        operation: &'static str,
        zero: &[u8],
    ) -> Result<DirHandle, Outcome> {
        let known = self.dir_handle(h);
        match known {
            Some(k) if ok(k) => Ok(k),
            _ => Err(
                match d
                    .bad_handle_fault
                    .filter(|_| known.is_none() || !d.wrong_kind_handle_status)
                {
                    Some(status) => Outcome::Fault {
                        status,
                        operation: Some(operation),
                    },
                    None => {
                        let status = d.status.invalid_handle;
                        let mut o = NdrOut::new(0, 1);
                        o.b.put_slice(zero);
                        o.u32(status);
                        reply(o, operation, "invalid handle".into(), status)
                    }
                },
            ),
        }
    }

    /// `None`: an operation this engine does not implement. `Err`: an undecodable stub.
    fn lsa(
        &mut self,
        d: &DirectoryPersona,
        opnum: u16,
        stub: &[u8],
        caller: &mut RpcCaller<'_>,
    ) -> Option<Result<Outcome, &'static str>> {
        let mut n = NdrIn::new(stub);
        let mut o = caller.ndr_out(0);
        o.empty_buffers = d.empty_strings_have_buffers;
        Some(Ok(match opnum {
            // LsarClose
            0 => {
                let Some(h) = n.handle() else {
                    return Some(Err("LsarClose"));
                };
                let status = match self.dir_handles.iter().position(|(k, _)| *k == h) {
                    Some(i) => {
                        self.dir_handles.remove(i);
                        0
                    }
                    None => {
                        if let Some(f) = d.bad_handle_fault {
                            return Some(Ok(Outcome::Fault {
                                status: f,
                                operation: Some("LsarClose"),
                            }));
                        }
                        d.status.invalid_handle
                    }
                };
                o.handle(&[0; HANDLE_LEN]);
                o.u32(status);
                reply(o, "LsarClose", String::new(), status)
            }
            // LsarOpenPolicy, LsarOpenPolicy2
            6 | 44 => {
                let operation = if opnum == 6 {
                    "LsarOpenPolicy"
                } else {
                    "LsarOpenPolicy2"
                };
                let server = if opnum == 44 {
                    n.unique_wstr()
                } else {
                    n.ptr().and_then(|p| {
                        if p == 0 {
                            Some(None)
                        } else {
                            n.u16().map(|c| Some(String::from_utf16_lossy(&[c])))
                        }
                    })
                };
                let access = stub
                    .len()
                    .checked_sub(4)
                    .and_then(|i| crate::wire::le_u32(stub, i));
                let (Some(server), Some(access)) = (server, access) else {
                    return Some(Err(operation));
                };
                let refused = if allowed(d, caller.kind) {
                    refused_access(d, d.policy_access, access)
                } else {
                    Some(d.status.access_denied)
                };
                let status = match refused {
                    None => {
                        let h = self.dir_new_handle(DirHandle::Policy, caller, d.max_handles);
                        o.handle(&h);
                        0
                    }
                    Some(status) => {
                        o.handle(&[0; HANDLE_LEN]);
                        status
                    }
                };
                o.u32(status);
                let detail = format!(
                    "server={} access={access:#010x}",
                    server.unwrap_or_default()
                );
                reply(o, operation, detail, status)
            }
            // LsarEnumerateAccounts
            11 if d.lsa_accounts.is_some() => {
                let operation = "LsarEnumerateAccounts";
                let sids = d.lsa_accounts.as_deref().unwrap_or_default();
                let (Some(h), Some(from), Some(wanted)) = (n.handle(), n.u32(), n.u32()) else {
                    return Some(Err(operation));
                };
                // `[range(0, 8192)]` of the preferred maximum length.
                if wanted > 8192 {
                    return Some(Err(operation));
                }
                if let Err(e) =
                    self.expect_handle(d, &h, |k| k == DirHandle::Policy, operation, &Z_ENUM)
                {
                    return Some(Ok(e));
                }
                let (entries, next, _) = page(sids, from, d.enum_page);
                let count = u32::try_from(entries.len()).unwrap_or(0);
                let status = if entries.is_empty() {
                    NO_MORE_ENTRIES
                } else {
                    0
                };
                o.u32(next);
                o.u32(count);
                if entries.is_empty() {
                    o.u32(0);
                } else {
                    o.ptr();
                    o.u32(count);
                    for _ in entries {
                        o.ptr();
                    }
                    for s in entries {
                        o.sid(s);
                    }
                }
                o.u32(status);
                reply(o, operation, format!("context={from}"), status)
            }
            // LsarQueryInformationPolicy, LsarQueryInformationPolicy2
            7 | 46 => {
                let operation = if opnum == 7 {
                    "LsarQueryInformationPolicy"
                } else {
                    "LsarQueryInformationPolicy2"
                };
                let (Some(h), Some(level)) = (n.handle(), n.u16()) else {
                    return Some(Err(operation));
                };
                if let Err(e) =
                    self.expect_handle(d, &h, |k| k == DirHandle::Policy, operation, &Z_PTR)
                {
                    return Some(Ok(e));
                }
                o.strings_count_nul = d.strings_count_nul;
                let status = match level {
                    3 | 5 => {
                        let dom = if level == 3 {
                            &d.primary_domain
                        } else {
                            &d.account_domain
                        };
                        o.ptr();
                        o.u16(level);
                        o.ustr_head(&dom.name);
                        if dom.sid.is_some() {
                            o.ptr();
                        } else {
                            o.u32(0);
                        }
                        o.ustr_body(&dom.name);
                        if let Some(s) = &dom.sid {
                            o.sid(s);
                        }
                        0
                    }
                    12 if d.dns_domain.is_some() => {
                        let Some(dns) = &d.dns_domain else {
                            return Some(Err(operation));
                        };
                        o.ptr();
                        o.u16(level);
                        o.ustr_head(&dns.name);
                        o.ustr_head(&dns.dns_domain);
                        o.ustr_head(&dns.dns_forest);
                        o.b.pad_to(4);
                        o.b.put_slice(&dns.guid.to_bytes_le());
                        if dns.sid.is_some() {
                            o.ptr();
                        } else {
                            o.u32(0);
                        }
                        o.ustr_body(&dns.name);
                        o.ustr_body(&dns.dns_domain);
                        o.ustr_body(&dns.dns_forest);
                        if let Some(s) = &dns.sid {
                            o.sid(s);
                        }
                        0
                    }
                    _ => {
                        o.u32(0);
                        d.status.invalid_info_class
                    }
                };
                o.u32(status);
                reply(o, operation, format!("level={level}"), status)
            }
            // LsarLookupSids, LsarLookupSids2
            15 | 57 => {
                let operation = if opnum == 15 {
                    "LsarLookupSids"
                } else {
                    "LsarLookupSids2"
                };
                let parsed = (|| Some((n.handle()?, parse_sids(&mut n, d.max_lookup)?)))();
                let Some((h, sids)) = parsed else {
                    return Some(Err(operation));
                };
                o.follow(caller, n.ptrs);
                if let Err(e) =
                    self.expect_handle(d, &h, |k| k == DirHandle::Policy, operation, &Z_LOOKUP)
                {
                    return Some(Ok(e));
                }
                let Some(sids) = sids else {
                    o.u32(0);
                    o.u32(0);
                    o.u32(0);
                    o.u32(0);
                    o.u32(d.status.invalid_parameter);
                    let status = d.status.invalid_parameter;
                    return Some(Ok(reply(o, operation, "too many SIDs".into(), status)));
                };
                let mut refs = RefDomains::default();
                let mut rows = Vec::with_capacity(sids.len());
                let mut mapped = 0usize;
                for s in &sids {
                    let t = s
                        .as_ref()
                        .map_or_else(|| Translation::unknown(None), |s| translate_sid(d, s));
                    if t.mapped() {
                        mapped += 1;
                    }
                    let mut idx = refs.index(&t.domain);
                    if d.unmapped_sid_references_domain && !t.mapped() {
                        idx = u32::MAX;
                    }
                    let name = match (&t.name, d.unmapped_name, s) {
                        (Some(nm), _, _) => nm.clone(),
                        (None, UnmappedName::Rid, Some(s)) => s
                            .sub_authorities
                            .last()
                            .map_or_else(String::new, u32::to_string),
                        (None, UnmappedName::Sid, Some(s)) => s.to_string(),
                        _ => String::new(),
                    };
                    rows.push((t.sid_type, name, idx));
                }
                let status = lookup_status(d, mapped, sids.len());
                refs.put(&mut o, d);
                let count = u32::try_from(rows.len()).unwrap_or(0);
                o.u32(count);
                if rows.is_empty() {
                    o.u32(0);
                } else {
                    o.ptr();
                    o.u32(count);
                    // The account domain's own SID, when nameless, has no string at all.
                    let no_string = |t: u16, name: &str| {
                        d.account_domain_sid_unnamed && t == SID_TYPE_DOMAIN && name.is_empty()
                    };
                    for (t, name, idx) in &rows {
                        o.u16(*t);
                        if no_string(*t, name) {
                            o.ustr_null();
                        } else {
                            o.ustr_head(name);
                        }
                        o.u32(*idx);
                        if opnum == 57 {
                            o.u32(0);
                        }
                    }
                    for (t, name, _) in &rows {
                        if !no_string(*t, name) {
                            o.ustr_body(name);
                        }
                    }
                }
                o.u32(u32::try_from(mapped).unwrap_or(0));
                o.u32(status);
                reply(o, operation, sids_detail(&sids), status)
            }
            // LsarLookupNames, LsarLookupNames2, LsarLookupNames3
            14 | 58 | 68 if opnum != 68 || d.lookup_names3 => {
                let operation = match opnum {
                    14 => "LsarLookupNames",
                    58 => "LsarLookupNames2",
                    _ => "LsarLookupNames3",
                };
                let parsed = (|| Some((n.handle()?, parse_names(&mut n, d.max_lookup)?)))();
                let Some((h, names)) = parsed else {
                    return Some(Err(operation));
                };
                o.follow(caller, n.ptrs);
                if let Err(e) =
                    self.expect_handle(d, &h, |k| k == DirHandle::Policy, operation, &Z_LOOKUP)
                {
                    return Some(Ok(e));
                }
                let Some(names) = names else {
                    o.u32(0);
                    o.u32(0);
                    o.u32(0);
                    o.u32(0);
                    o.u32(d.status.invalid_parameter);
                    let status = d.status.invalid_parameter;
                    return Some(Ok(reply(o, operation, "too many names".into(), status)));
                };
                let mut refs = RefDomains::default();
                let mut rows = Vec::with_capacity(names.len());
                let mut mapped = 0usize;
                for name in &names {
                    let t = translate_name(d, name);
                    if t.mapped() {
                        mapped += 1;
                    }
                    let idx = refs.index(&t.domain);
                    let sid = match t.sid {
                        None if d.unmapped_name_zero_sid && !t.mapped() => Some(Sid {
                            revision: 0,
                            authority: 0,
                            sub_authorities: Vec::new(),
                        }),
                        sid => sid,
                    };
                    rows.push((t.sid_type, t.rid, sid, idx));
                }
                let status = lookup_status(d, mapped, names.len());
                refs.put(&mut o, d);
                let count = u32::try_from(rows.len()).unwrap_or(0);
                o.u32(count);
                if rows.is_empty() {
                    o.u32(0);
                } else {
                    o.ptr();
                    o.u32(count);
                    for (t, rid, sid, idx) in &rows {
                        // Every row starts on the alignment of its widest member.
                        o.b.pad_to(4);
                        o.u16(*t);
                        match (opnum, sid) {
                            (68, Some(_)) => o.ptr(),
                            (68, None) => o.u32(0),
                            _ => o.u32(*rid),
                        }
                        o.u32(*idx);
                        if opnum != 14 {
                            o.u32(0);
                        }
                    }
                    if opnum == 68 {
                        for sid in rows.iter().filter_map(|r| r.2.as_ref()) {
                            o.sid(sid);
                        }
                    }
                }
                o.u32(u32::try_from(mapped).unwrap_or(0));
                o.u32(status);
                reply(o, operation, names_detail(&names), status)
            }
            // LsarGetUserName
            45 if d.get_user_name => {
                let operation = "LsarGetUserName";
                let parsed = (|| {
                    let _system = n.unique_wstr()?;
                    // `UserName` is a pointer to a string pointer, `DomainName` a unique
                    // pointer to one; what they hold on input is ignored.
                    if n.ptr()? != 0 {
                        n.ustr()?;
                    }
                    let wants_domain = n.ptr()? != 0;
                    if wants_domain && n.ptr()? != 0 {
                        n.ustr()?;
                    }
                    Some(wants_domain)
                })();
                let Some(wants_domain) = parsed else {
                    return Some(Err(operation));
                };
                let who = caller_name(d, caller);
                let status = if let Some((user, domain)) = &who {
                    o.ptr();
                    o.ustr_head(user);
                    o.ustr_body(user);
                    if wants_domain {
                        o.ptr();
                        o.ptr();
                        o.ustr_head(domain);
                        o.ustr_body(domain);
                    } else {
                        o.u32(0);
                    }
                    0
                } else {
                    o.u32(0);
                    o.u32(0);
                    d.status.access_denied
                };
                o.u32(status);
                reply(o, operation, String::new(), status)
            }
            // LsarLookupSids3, LsarLookupNames4: they take a binding handle, not a policy
            76 | 77 => {
                let how = d.netlogon_lookups?;
                let (operation, detail) = if opnum == 76 {
                    (
                        "LsarLookupSids3",
                        parse_sids(&mut n, d.max_lookup)
                            .map(|s| s.map_or_else(|| "too many SIDs".into(), |s| sids_detail(&s))),
                    )
                } else {
                    (
                        "LsarLookupNames4",
                        parse_names(&mut n, d.max_lookup).map(|s| {
                            s.map_or_else(|| "too many names".into(), |s| names_detail(&s))
                        }),
                    )
                };
                let Some(detail) = detail else {
                    return Some(Err(operation));
                };
                refuse(caller, how, operation, detail, &Z_LOOKUP)
            }
            2 | 3 | 17 | 18 | 23 | 31 | 33 | 36 => {
                return self.lsa_accounts_call(d, opnum, n, o, caller);
            }
            _ => return None,
        }))
    }

    /// `None`: an operation this engine does not implement. `Err`: an undecodable stub.
    fn samr(
        &mut self,
        d: &DirectoryPersona,
        opnum: u16,
        stub: &[u8],
        caller: &mut RpcCaller<'_>,
    ) -> Option<Result<Outcome, &'static str>> {
        let mut n = NdrIn::new(stub);
        let mut o = caller.ndr_out(0);
        let is_domain = |k: DirHandle| matches!(k, DirHandle::Domain { .. });
        let builtin_of = |k: DirHandle| match k {
            DirHandle::Domain { builtin } | DirHandle::User { builtin, .. } => builtin,
            _ => false,
        };
        let accounts = |builtin: bool| {
            if builtin {
                &d.builtin_aliases[..]
            } else {
                &d.accounts[..]
            }
        };
        let domain_of = |builtin: bool| {
            if builtin {
                &d.builtin_domain
            } else {
                &d.account_domain
            }
        };
        let di = &d.domain_info;
        let modified = if di.modified_count_is_time {
            caller.now
        } else {
            di.modified_count
        };
        o.empty_buffers = d.empty_strings_have_buffers;
        Some(Ok(match opnum {
            // SamrConnect, SamrConnect2, SamrConnect4, SamrConnect5
            0 | 57 | 62 | 64 => {
                let operation = match opnum {
                    0 => "SamrConnect",
                    57 => "SamrConnect2",
                    62 => "SamrConnect4",
                    _ => "SamrConnect5",
                };
                let parsed = (|| {
                    let server = if opnum == 0 {
                        if n.ptr()? != 0 {
                            Some(String::from_utf16_lossy(&[n.u16()?]))
                        } else {
                            None
                        }
                    } else {
                        n.unique_wstr()?
                    };
                    if opnum == 62 {
                        let _client_revision = n.u32()?;
                    }
                    let access = n.u32()?;
                    Some((server, access))
                })();
                let Some((server, access)) = parsed else {
                    return Some(Err(operation));
                };
                let ok = allowed(d, caller.kind);
                if opnum == 64 {
                    o.u32(1);
                    o.u32(1);
                    o.u32(d.samr_revision);
                    o.u32(d.samr_supported_features);
                }
                let status = if ok {
                    let h = self.dir_new_handle(DirHandle::SamServer, caller, d.max_handles);
                    o.handle(&h);
                    0
                } else {
                    o.handle(&[0; HANDLE_LEN]);
                    d.status.access_denied
                };
                o.u32(status);
                let detail = format!(
                    "server={} access={access:#010x}",
                    server.unwrap_or_default()
                );
                reply(o, operation, detail, status)
            }
            // SamrClose
            1 => {
                let Some(h) = n.handle() else {
                    return Some(Err("SamrClose"));
                };
                let status = match self.dir_handles.iter().position(|(k, _)| *k == h) {
                    Some(i) => {
                        self.dir_handles.remove(i);
                        0
                    }
                    None => {
                        if let Some(f) = d.bad_handle_fault {
                            return Some(Ok(Outcome::Fault {
                                status: f,
                                operation: Some("SamrClose"),
                            }));
                        }
                        d.status.invalid_handle
                    }
                };
                o.handle(&[0; HANDLE_LEN]);
                o.u32(status);
                reply(o, "SamrClose", String::new(), status)
            }
            // SamrLookupDomainInSamServer
            5 => {
                let operation = "SamrLookupDomainInSamServer";
                let (Some(h), Some(name)) = (n.handle(), n.ustr()) else {
                    return Some(Err(operation));
                };
                o.follow(caller, n.ptrs);
                if let Err(e) =
                    self.expect_handle(d, &h, |k| k == DirHandle::SamServer, operation, &Z_PTR)
                {
                    return Some(Ok(e));
                }
                let found = [&d.account_domain, &d.builtin_domain]
                    .into_iter()
                    .find(|dom| dom.name.eq_ignore_ascii_case(&name))
                    .and_then(|dom| dom.sid.as_ref());
                if found.is_none() && d.domain_miss_empty_sid {
                    o.ptr();
                    o.sid(&Sid {
                        revision: 0,
                        authority: 0,
                        sub_authorities: Vec::new(),
                    });
                } else {
                    o.sid_ptr(found);
                }
                let status = if found.is_some() {
                    0
                } else {
                    d.status.no_such_domain
                };
                o.u32(status);
                reply(o, operation, format!("name={name}"), status)
            }
            // SamrEnumerateDomainsInSamServer
            6 => {
                let operation = "SamrEnumerateDomainsInSamServer";
                let (Some(h), Some(ctx)) = (n.handle(), n.u32()) else {
                    return Some(Err(operation));
                };
                if let Err(e) =
                    self.expect_handle(d, &h, |k| k == DirHandle::SamServer, operation, &Z_ENUM)
                {
                    return Some(Ok(e));
                }
                let second = u32::from(d.domain_enum_rids_are_indexes);
                let all = [
                    (0u32, d.account_domain.name.as_str()),
                    (second, d.builtin_domain.name.as_str()),
                ];
                let (entries, next, more) = page(&all, ctx, d.enum_page);
                let status = if more { d.status.more_entries } else { 0 };
                let next = if d.domain_enum_context_zero && !more {
                    0
                } else {
                    next
                };
                put_rid_enum(&mut o, next, entries, status);
                reply(o, operation, format!("context={ctx}"), status)
            }
            // SamrOpenDomain
            7 => {
                let operation = "SamrOpenDomain";
                let parsed = (|| Some((n.handle()?, n.u32()?, n.sid()?)))();
                let Some((h, access, sid)) = parsed else {
                    return Some(Err(operation));
                };
                if let Err(e) =
                    self.expect_handle(d, &h, |k| k == DirHandle::SamServer, operation, &Z_HANDLE)
                {
                    return Some(Ok(e));
                }
                let builtin = if d.account_domain.sid.as_ref() == Some(&sid) {
                    Some(false)
                } else if d.builtin_domain.sid.as_ref() == Some(&sid) {
                    Some(true)
                } else {
                    None
                };
                let status = match builtin {
                    Some(b) => {
                        let h = self.dir_new_handle(
                            DirHandle::Domain { builtin: b },
                            caller,
                            d.max_handles,
                        );
                        o.handle(&h);
                        0
                    }
                    None => {
                        o.handle(&[0; HANDLE_LEN]);
                        d.status.no_such_domain
                    }
                };
                o.u32(status);
                reply(
                    o,
                    operation,
                    format!("sid={sid} access={access:#010x}"),
                    status,
                )
            }
            // SamrQueryInformationDomain, SamrQueryInformationDomain2
            8 | 46 => {
                let operation = if opnum == 8 {
                    "SamrQueryInformationDomain"
                } else {
                    "SamrQueryInformationDomain2"
                };
                let (Some(h), Some(level)) = (n.handle(), n.u16()) else {
                    return Some(Err(operation));
                };
                let k = match self.expect_handle(d, &h, is_domain, operation, &Z_PTR) {
                    Ok(k) => k,
                    Err(e) => return Some(Ok(e)),
                };
                let builtin = builtin_of(k);
                let count = |kind: AccountKind| {
                    let listed = accounts(builtin).iter().filter(|a| !a.unlisted);
                    u32::try_from(listed.filter(|a| a.kind == kind).count()).unwrap_or(u32::MAX)
                };
                let status = match level {
                    1 => {
                        o.ptr();
                        o.u16(1);
                        o.b.pad_to(4);
                        o.u16(di.min_password_length);
                        o.u16(di.password_history_length);
                        o.u32(di.password_properties);
                        o.dlong(i64_bits(di.max_password_age));
                        o.dlong(i64_bits(di.min_password_age));
                        0
                    }
                    2 | 11 => {
                        let name = d
                            .general_domain_name
                            .as_ref()
                            .unwrap_or(&domain_of(builtin).name);
                        o.ptr();
                        o.u16(level);
                        o.dlong(i64_bits(di.force_logoff));
                        o.ustr_head(&di.oem_information);
                        o.ustr_head(name);
                        o.ustr_head(&di.replica_source);
                        o.dlong(modified);
                        o.u32(di.server_state);
                        o.u32(di.server_role);
                        o.b.put_u8(u8::from(di.uas_compatibility_required));
                        o.u32(count(AccountKind::User));
                        o.u32(count(AccountKind::Group));
                        o.u32(count(AccountKind::Alias));
                        if level == 11 {
                            o.hyper(i64_bits(di.lockout_duration));
                            o.hyper(i64_bits(di.lockout_observation_window));
                            o.u16(di.lockout_threshold);
                        }
                        o.ustr_body(&di.oem_information);
                        o.ustr_body(name);
                        o.ustr_body(&di.replica_source);
                        0
                    }
                    // OEM information, the domain's name and the replica source.
                    4..=6 => {
                        let text = match level {
                            4 => &di.oem_information,
                            5 => d
                                .name_info_domain_name
                                .as_ref()
                                .unwrap_or(&domain_of(builtin).name),
                            _ => &di.replica_source,
                        };
                        o.ptr();
                        o.u16(level);
                        o.ustr_head(text);
                        o.ustr_body(text);
                        0
                    }
                    // Server role and server state.
                    7 | 9 => {
                        o.ptr();
                        o.u16(level);
                        o.b.pad_to(4);
                        let v = if level == 7 {
                            di.server_role
                        } else {
                            di.server_state
                        };
                        o.u16(u16::try_from(v).unwrap_or(u16::MAX));
                        0
                    }
                    // Modification count and time (no creation time, no promotion).
                    8 | 13 => {
                        o.ptr();
                        o.u16(level);
                        o.dlong(modified);
                        o.dlong(0);
                        if level == 13 {
                            o.dlong(0);
                        }
                        0
                    }
                    3 => {
                        o.ptr();
                        o.u16(3);
                        o.dlong(i64_bits(di.force_logoff));
                        0
                    }
                    12 => {
                        o.ptr();
                        o.u16(12);
                        o.hyper(i64_bits(di.lockout_duration));
                        o.hyper(i64_bits(di.lockout_observation_window));
                        o.u16(di.lockout_threshold);
                        0
                    }
                    _ => {
                        o.u32(0);
                        d.status.invalid_info_class
                    }
                };
                o.u32(status);
                reply(o, operation, format!("level={level}"), status)
            }
            // SamrEnumerateGroupsInDomain, SamrEnumerateUsersInDomain,
            // SamrEnumerateAliasesInDomain
            11 | 13 | 15 => {
                let (operation, kind) = match opnum {
                    11 => ("SamrEnumerateGroupsInDomain", AccountKind::Group),
                    13 => ("SamrEnumerateUsersInDomain", AccountKind::User),
                    _ => ("SamrEnumerateAliasesInDomain", AccountKind::Alias),
                };
                let parsed = (|| {
                    let h = n.handle()?;
                    let ctx = n.u32()?;
                    let filter = if opnum == 13 { n.u32()? } else { 0 };
                    Some((h, ctx, filter))
                })();
                let Some((h, ctx, filter)) = parsed else {
                    return Some(Err(operation));
                };
                let k = match self.expect_handle(d, &h, is_domain, operation, &Z_ENUM) {
                    Ok(k) => k,
                    Err(e) => return Some(Ok(e)),
                };
                let all: Vec<(u32, &str)> = accounts(builtin_of(k))
                    .iter()
                    .filter(|a| a.kind == kind && !a.unlisted)
                    .filter(|a| filter == 0 || a.account_control & filter != 0)
                    .map(|a| (a.rid, a.name.as_str()))
                    .collect();
                let (entries, next, more) = page(&all, ctx, d.enum_page);
                let status = if more { d.status.more_entries } else { 0 };
                put_rid_enum(&mut o, next, entries, status);
                reply(
                    o,
                    operation,
                    format!("context={ctx} filter={filter:#x}"),
                    status,
                )
            }
            // SamrLookupNamesInDomain
            17 => {
                let operation = "SamrLookupNamesInDomain";
                let parsed = (|| {
                    let h = n.handle()?;
                    let count = n.u32()?;
                    if count > d.max_lookup {
                        return Some((h, None));
                    }
                    let _max = n.u32()?;
                    let offset = n.u32()?;
                    let actual = n.u32()?;
                    if offset != 0 || actual != count {
                        return None;
                    }
                    let mut heads = Vec::new();
                    for _ in 0..count {
                        heads.push(n.ustr_head()?);
                    }
                    let mut names = Vec::with_capacity(heads.len());
                    for has in heads {
                        names.push(if has { n.ustr_body()? } else { String::new() });
                    }
                    Some((h, Some(names)))
                })();
                let Some((h, names)) = parsed else {
                    return Some(Err(operation));
                };
                o.follow(caller, n.ptrs);
                let k = match self.expect_handle(d, &h, is_domain, operation, &Z_ARRAYS) {
                    Ok(k) => k,
                    Err(e) => return Some(Ok(e)),
                };
                let Some(names) = names else {
                    o.ulong_array(&[]);
                    o.ulong_array(&[]);
                    o.u32(d.status.invalid_parameter);
                    let status = d.status.invalid_parameter;
                    return Some(Ok(reply(o, operation, "too many names".into(), status)));
                };
                let list = accounts(builtin_of(k));
                let mut rids = Vec::with_capacity(names.len());
                let mut uses = Vec::with_capacity(names.len());
                for name in &names {
                    match list
                        .iter()
                        .find(|a| !a.unnamed && a.name.eq_ignore_ascii_case(name))
                    {
                        Some(a) => {
                            rids.push(a.rid);
                            uses.push(u32::from(kind_type(a.kind)));
                        }
                        None => {
                            rids.push(d.unmapped_rid);
                            uses.push(u32::from(SID_TYPE_UNKNOWN));
                        }
                    }
                }
                let mapped = rids
                    .iter()
                    .zip(&uses)
                    .filter(|(_, u)| **u != u32::from(SID_TYPE_UNKNOWN))
                    .count();
                let status = lookup_status(d, mapped, names.len());
                o.ulong_array(&rids);
                o.ulong_array(&uses);
                o.u32(status);
                reply(o, operation, names_detail(&names), status)
            }
            // SamrLookupIdsInDomain
            18 => {
                let operation = "SamrLookupIdsInDomain";
                let parsed = (|| {
                    let h = n.handle()?;
                    let count = n.u32()?;
                    if count > d.max_lookup {
                        return Some((h, None));
                    }
                    let _max = n.u32()?;
                    let offset = n.u32()?;
                    let actual = n.u32()?;
                    if offset != 0 || actual != count {
                        return None;
                    }
                    let mut rids = Vec::new();
                    for _ in 0..count {
                        rids.push(n.u32()?);
                    }
                    Some((h, Some(rids)))
                })();
                let Some((h, rids)) = parsed else {
                    return Some(Err(operation));
                };
                let k = match self.expect_handle(d, &h, is_domain, operation, &Z_ARRAYS) {
                    Ok(k) => k,
                    Err(e) => return Some(Ok(e)),
                };
                let Some(rids) = rids else {
                    o.u32(0);
                    o.u32(0);
                    o.ulong_array(&[]);
                    o.u32(d.status.invalid_parameter);
                    let status = d.status.invalid_parameter;
                    return Some(Ok(reply(o, operation, "too many RIDs".into(), status)));
                };
                let list = accounts(builtin_of(k));
                let found: Vec<Option<&DirectoryAccount>> = rids
                    .iter()
                    .map(|r| list.iter().find(|a| a.rid == *r))
                    .collect();
                let mapped = found.iter().filter(|f| f.is_some()).count();
                let status = lookup_status(d, mapped, rids.len());
                let count = u32::try_from(found.len()).unwrap_or(0);
                o.u32(count);
                if found.is_empty() {
                    o.u32(0);
                } else {
                    o.ptr();
                    o.u32(count);
                    for f in &found {
                        match f {
                            Some(a) => o.ustr_head(&a.name),
                            None => o.ustr_null(),
                        }
                    }
                    for a in found.iter().flatten() {
                        o.ustr_body(&a.name);
                    }
                }
                let uses: Vec<u32> = found
                    .iter()
                    .map(|f| u32::from(f.map_or(SID_TYPE_UNKNOWN, |a| kind_type(a.kind))))
                    .collect();
                o.ulong_array(&uses);
                o.u32(status);
                let shown: Vec<String> =
                    rids.iter().take(DETAIL_ITEMS).map(u32::to_string).collect();
                let detail = format!("count={} rids={}", rids.len(), shown.join(","));
                reply(o, operation, detail, status)
            }
            // SamrOpenUser
            34 => {
                let operation = "SamrOpenUser";
                let parsed = (|| Some((n.handle()?, n.u32()?, n.u32()?)))();
                let Some((h, access, rid)) = parsed else {
                    return Some(Err(operation));
                };
                let k = match self.expect_handle(d, &h, is_domain, operation, &Z_HANDLE) {
                    Ok(k) => k,
                    Err(e) => return Some(Ok(e)),
                };
                let builtin = builtin_of(k);
                let exists = accounts(builtin)
                    .iter()
                    .any(|a| a.rid == rid && a.kind == AccountKind::User && !a.unopenable);
                let status = if exists {
                    let h = self.dir_new_handle(
                        DirHandle::User { builtin, rid },
                        caller,
                        d.max_handles,
                    );
                    o.handle(&h);
                    0
                } else {
                    o.handle(&[0; HANDLE_LEN]);
                    d.status.no_such_user
                };
                o.u32(status);
                reply(
                    o,
                    operation,
                    format!("rid={rid} access={access:#010x}"),
                    status,
                )
            }
            // SamrQueryInformationUser, SamrQueryInformationUser2
            36 | 47 => {
                let operation = if opnum == 36 {
                    "SamrQueryInformationUser"
                } else {
                    "SamrQueryInformationUser2"
                };
                let (Some(h), Some(level)) = (n.handle(), n.u16()) else {
                    return Some(Err(operation));
                };
                let k = match self.expect_handle(
                    d,
                    &h,
                    |k| matches!(k, DirHandle::User { .. }),
                    operation,
                    &Z_PTR,
                ) {
                    Ok(k) => k,
                    Err(e) => return Some(Ok(e)),
                };
                let DirHandle::User { builtin, rid } = k else {
                    return Some(Err(operation));
                };
                let Some(a) = accounts(builtin).iter().find(|a| a.rid == rid) else {
                    o.u32(0);
                    o.u32(d.status.no_such_user);
                    let status = d.status.no_such_user;
                    return Some(Ok(reply(o, operation, format!("rid={rid}"), status)));
                };
                let primary = a.primary_group.unwrap_or(d.default_primary_group);
                let status = match level {
                    1 => {
                        o.ptr();
                        o.u16(1);
                        o.ustr_head(&a.name);
                        o.ustr_head(&a.full_name);
                        o.u32(primary);
                        o.ustr_head(&a.description);
                        o.ustr_head("");
                        o.ustr_body(&a.name);
                        o.ustr_body(&a.full_name);
                        o.ustr_body(&a.description);
                        o.ustr_body("");
                        0
                    }
                    21 => {
                        put_user_all(&mut o, d, a, primary);
                        0
                    }
                    _ => match user_fields(level, d, a, primary) {
                        Some(fields) => {
                            o.ptr();
                            o.u16(level);
                            put_fields(&mut o, d.logon_units_per_week, &fields);
                            0
                        }
                        None => {
                            o.u32(0);
                            d.status.invalid_info_class
                        }
                    },
                };
                o.u32(status);
                reply(o, operation, format!("rid={rid} level={level}"), status)
            }
            // SamrQueryDisplayInformation, 2 and 3
            40 | 48 | 51 => {
                let operation = match opnum {
                    40 => "SamrQueryDisplayInformation",
                    48 => "SamrQueryDisplayInformation2",
                    _ => "SamrQueryDisplayInformation3",
                };
                let parsed = (|| Some((n.handle()?, n.u16()?, n.u32()?, n.u32()?)))();
                let Some((h, class, index, wanted)) = parsed else {
                    return Some(Err(operation));
                };
                let k = match self.expect_handle(d, &h, is_domain, operation, &zero_display(class))
                {
                    Ok(k) => k,
                    Err(e) => return Some(Ok(e)),
                };
                let list = accounts(builtin_of(k));
                // Classes 4 and 5 are 1 and 3 by name only, in the OEM character set.
                let rows: Vec<&DirectoryAccount> = list
                    .iter()
                    .filter(|a| !a.unlisted)
                    .filter(|a| match class {
                        1 | 4 => {
                            a.kind == AccountKind::User && a.account_control & MACHINE_ACCOUNT == 0
                        }
                        2 => {
                            a.kind == AccountKind::User && a.account_control & MACHINE_ACCOUNT != 0
                        }
                        3 | 5 => a.kind == AccountKind::Group,
                        _ => false,
                    })
                    .collect();
                let shown = !page(&rows, index, wanted.min(d.enum_page)).0.is_empty();
                match d.display_sizes {
                    Some((available, returned)) if shown => {
                        o.u32(available);
                        o.u32(returned);
                    }
                    _ => {
                        o.u32(0);
                        o.u32(0);
                    }
                }
                o.u16(class);
                o.strings_count_nul = class >= 4 && d.strings_count_nul;
                let status = if matches!(class, 1..=5) {
                    let (entries, _, more) = page(&rows, index, wanted.min(d.enum_page));
                    let count = u32::try_from(entries.len()).unwrap_or(0);
                    o.u32(count);
                    if entries.is_empty() {
                        o.u32(0);
                    } else {
                        o.ptr();
                        o.u32(count);
                        for (i, a) in entries.iter().enumerate() {
                            let pos = u32::try_from(i)
                                .unwrap_or(0)
                                .saturating_add(index)
                                .saturating_add(1);
                            o.u32(pos);
                            if class >= 4 {
                                o.oem_head(&a.name);
                                continue;
                            }
                            o.u32(a.rid);
                            o.u32(a.account_control);
                            o.ustr_head(&a.name);
                            o.ustr_head(&a.description);
                            if class == 1 {
                                o.ustr_head(&a.full_name);
                            }
                        }
                        for a in entries {
                            if class >= 4 {
                                o.oem_body(&a.name);
                                continue;
                            }
                            o.ustr_body(&a.name);
                            o.ustr_body(&a.description);
                            if class == 1 {
                                o.ustr_body(&a.full_name);
                            }
                        }
                    }
                    if more { d.status.more_entries } else { 0 }
                } else {
                    o.u32(0);
                    o.u32(0);
                    d.status.invalid_info_class
                };
                o.u32(status);
                reply(
                    o,
                    operation,
                    format!("class={class} index={index} count={wanted}"),
                    status,
                )
            }
            // SamrOpenGroup, SamrOpenAlias
            19 | 27 if d.membership.is_some() => {
                let (operation, kind, missing) = if opnum == 19 {
                    ("SamrOpenGroup", AccountKind::Group, d.status.no_such_group)
                } else {
                    ("SamrOpenAlias", AccountKind::Alias, d.status.no_such_alias)
                };
                let parsed = (|| Some((n.handle()?, n.u32()?, n.u32()?)))();
                let Some((h, access, rid)) = parsed else {
                    return Some(Err(operation));
                };
                let k = match self.expect_handle(d, &h, is_domain, operation, &Z_HANDLE) {
                    Ok(k) => k,
                    Err(e) => return Some(Ok(e)),
                };
                let builtin = builtin_of(k);
                let exists = accounts(builtin)
                    .iter()
                    .any(|a| a.rid == rid && a.kind == kind && !a.unopenable);
                let status = if exists {
                    let object = if kind == AccountKind::Group {
                        DirHandle::Group { builtin, rid }
                    } else {
                        DirHandle::Alias { builtin, rid }
                    };
                    let h = self.dir_new_handle(object, caller, d.max_handles);
                    o.handle(&h);
                    0
                } else {
                    o.handle(&[0; HANDLE_LEN]);
                    missing
                };
                o.u32(status);
                reply(
                    o,
                    operation,
                    format!("rid={rid} access={access:#010x}"),
                    status,
                )
            }
            // SamrQueryInformationGroup
            20 if d.membership.is_some() => {
                let operation = "SamrQueryInformationGroup";
                let (Some(h), Some(level)) = (n.handle(), n.u16()) else {
                    return Some(Err(operation));
                };
                let is_group = |k| matches!(k, DirHandle::Group { .. });
                let k = match self.expect_handle(d, &h, is_group, operation, &Z_PTR) {
                    Ok(k) => k,
                    Err(e) => return Some(Ok(e)),
                };
                let DirHandle::Group { builtin, rid } = k else {
                    return Some(Err(operation));
                };
                let group = accounts(builtin)
                    .iter()
                    .find(|a| a.rid == rid && a.kind == AccountKind::Group);
                let status = match group {
                    Some(g) if matches!(level, 1..=4) => {
                        let members = u32::try_from(g.members.len()).unwrap_or(0);
                        let attributes = g.account_control;
                        o.ptr();
                        o.u16(level);
                        o.b.pad_to(4);
                        match level {
                            1 => {
                                o.ustr_head(&g.name);
                                o.u32(attributes);
                                o.u32(members);
                                o.ustr_head(&g.description);
                                o.ustr_body(&g.name);
                                o.ustr_body(&g.description);
                            }
                            3 => o.u32(attributes),
                            _ => {
                                let text = if level == 2 { &g.name } else { &g.description };
                                o.ustr_head(text);
                                o.ustr_body(text);
                            }
                        }
                        0
                    }
                    Some(_) => {
                        o.u32(0);
                        d.status.invalid_info_class
                    }
                    None => {
                        o.u32(0);
                        d.status.no_such_group
                    }
                };
                o.u32(status);
                reply(o, operation, format!("rid={rid} level={level}"), status)
            }
            // SamrRidToSid
            65 => {
                let operation = "SamrRidToSid";
                let (Some(h), Some(rid)) = (n.handle(), n.u32()) else {
                    return Some(Err(operation));
                };
                let k = match self.expect_handle(d, &h, is_domain, operation, &Z_PTR) {
                    Ok(k) => k,
                    Err(e) => return Some(Ok(e)),
                };
                let sid = domain_of(builtin_of(k))
                    .sid
                    .as_ref()
                    .map(|s| with_rid(s, rid));
                o.sid_ptr(sid.as_ref());
                o.u32(0);
                reply(o, operation, format!("rid={rid}"), 0)
            }
            // SamrGetMembersInGroup
            25 => {
                let attributes = d.membership?.group_attributes;
                let operation = "SamrGetMembersInGroup";
                let Some(h) = n.handle() else {
                    return Some(Err(operation));
                };
                let is_group = |k| matches!(k, DirHandle::Group { .. });
                let k = match self.expect_handle(d, &h, is_group, operation, &Z_PTR) {
                    Ok(k) => k,
                    Err(e) => return Some(Ok(e)),
                };
                let DirHandle::Group { builtin, rid } = k else {
                    return Some(Err(operation));
                };
                let members: &[u32] = accounts(builtin)
                    .iter()
                    .find(|a| a.rid == rid && a.kind == AccountKind::Group)
                    .map_or(&[], |a| &a.members);
                let count = u32::try_from(members.len()).unwrap_or(0);
                o.ptr();
                o.u32(count);
                if members.is_empty() {
                    o.u32(0);
                    o.u32(0);
                } else {
                    o.ptr();
                    o.ptr();
                    o.u32(count);
                    for m in members {
                        o.u32(*m);
                    }
                    o.u32(count);
                    for _ in members {
                        o.u32(attributes);
                    }
                }
                o.u32(0);
                reply(o, operation, format!("rid={rid}"), 0)
            }
            // SamrGetMembersInAlias
            33 if d.membership.is_some() => {
                let operation = "SamrGetMembersInAlias";
                let Some(h) = n.handle() else {
                    return Some(Err(operation));
                };
                let is_alias = |k| matches!(k, DirHandle::Alias { .. });
                let k = match self.expect_handle(d, &h, is_alias, operation, &Z_SIDS) {
                    Ok(k) => k,
                    Err(e) => return Some(Ok(e)),
                };
                let DirHandle::Alias { builtin, rid } = k else {
                    return Some(Err(operation));
                };
                let members: &[Sid] = accounts(builtin)
                    .iter()
                    .find(|a| a.rid == rid && a.kind == AccountKind::Alias)
                    .map_or(&[], |a| &a.member_sids);
                let count = u32::try_from(members.len()).unwrap_or(0);
                o.u32(count);
                if members.is_empty() {
                    o.u32(0);
                } else {
                    o.ptr();
                    o.u32(count);
                    for _ in members {
                        o.ptr();
                    }
                    for m in members {
                        o.sid(m);
                    }
                }
                o.u32(0);
                reply(o, operation, format!("rid={rid}"), 0)
            }
            // SamrGetGroupsForUser
            39 => {
                let attributes = d.membership?.group_attributes;
                let operation = "SamrGetGroupsForUser";
                let Some(h) = n.handle() else {
                    return Some(Err(operation));
                };
                let is_user = |k| matches!(k, DirHandle::User { .. });
                let k = match self.expect_handle(d, &h, is_user, operation, &Z_PTR) {
                    Ok(k) => k,
                    Err(e) => return Some(Ok(e)),
                };
                let DirHandle::User { builtin, rid } = k else {
                    return Some(Err(operation));
                };
                let list = accounts(builtin);
                let mut groups: Vec<u32> = list
                    .iter()
                    .filter(|a| a.kind == AccountKind::Group && a.members.contains(&rid))
                    .map(|a| a.rid)
                    .collect();
                let primary = list
                    .iter()
                    .find(|a| a.rid == rid)
                    .and_then(|a| a.primary_group)
                    .unwrap_or(d.default_primary_group);
                if !groups.contains(&primary) {
                    groups.push(primary);
                }
                let count = u32::try_from(groups.len()).unwrap_or(0);
                o.ptr();
                o.u32(count);
                o.ptr();
                o.u32(count);
                for g in &groups {
                    o.u32(*g);
                    o.u32(attributes);
                }
                o.u32(0);
                reply(o, operation, format!("rid={rid}"), 0)
            }
            // SamrGetAliasMembership
            16 if d.membership.is_some() => {
                let operation = "SamrGetAliasMembership";
                let parsed = (|| {
                    let h = n.handle()?;
                    let count = n.u32()?;
                    if count > d.max_lookup {
                        return Some((h, None));
                    }
                    let mut sids = Vec::new();
                    if n.ptr()? != 0 {
                        if n.u32()? != count {
                            return None;
                        }
                        let mut ptrs = Vec::new();
                        for _ in 0..count {
                            ptrs.push(n.ptr()?);
                        }
                        for p in ptrs {
                            sids.push(if p == 0 { None } else { Some(n.sid()?) });
                        }
                    }
                    Some((h, Some(sids)))
                })();
                let Some((h, sids)) = parsed else {
                    return Some(Err(operation));
                };
                let k = match self.expect_handle(d, &h, is_domain, operation, &Z_SIDS) {
                    Ok(k) => k,
                    Err(e) => return Some(Ok(e)),
                };
                let Some(sids) = sids else {
                    o.ulong_array(&[]);
                    let status = d.status.invalid_parameter;
                    o.u32(status);
                    return Some(Ok(reply(o, operation, "too many SIDs".into(), status)));
                };
                let asked: std::collections::HashSet<&Sid> = sids.iter().flatten().collect();
                let rids: Vec<u32> = accounts(builtin_of(k))
                    .iter()
                    .filter(|a| a.kind == AccountKind::Alias)
                    .filter(|a| a.member_sids.iter().any(|m| asked.contains(m)))
                    .map(|a| a.rid)
                    .collect();
                o.ulong_array(&rids);
                o.u32(0);
                reply(o, operation, sids_detail(&sids), 0)
            }
            // SamrGetUserDomainPasswordInformation
            44 => {
                let operation = "SamrGetUserDomainPasswordInformation";
                let Some(h) = n.handle() else {
                    return Some(Err(operation));
                };
                if let Err(e) = self.expect_handle(
                    d,
                    &h,
                    |k| matches!(k, DirHandle::User { .. }),
                    operation,
                    &Z_PWINFO,
                ) {
                    return Some(Ok(e));
                }
                o.u16(di.min_password_length);
                o.u32(di.password_properties);
                o.u32(0);
                reply(o, operation, String::new(), 0)
            }
            // SamrGetDomainPasswordInformation
            56 => {
                let operation = "SamrGetDomainPasswordInformation";
                let status = if allowed(d, caller.kind) {
                    o.u16(di.min_password_length);
                    o.u32(di.password_properties);
                    0
                } else {
                    o.u16(0);
                    o.u32(0);
                    d.status.access_denied
                };
                o.u32(status);
                reply(o, operation, String::new(), status)
            }
            50 | 58 => {
                return self.samr_write_call(d, opnum, n, o);
            }
            _ => return None,
        }))
    }
}

/// One member of a `SAMPR_USER_*_INFORMATION` structure.
enum UserField<'a> {
    Text(&'a str),
    /// A string that is no string at all (a null pointer).
    Null,
    Long(u32),
    Short(u16),
    /// `OLD_LARGE_INTEGER`.
    Large(u64),
    /// `SAMPR_LOGON_HOURS`, every hour allowed.
    Hours,
}

/// The account's home drive, a null pointer when the persona says it has none at all.
fn home_drive(a: &DirectoryAccount) -> Option<&str> {
    (!a.null_home_drive).then_some(a.home_drive.as_str())
}

/// The members of the user information levels other than 1 and 21 (MS-SAMR 2.2.6).
fn user_fields<'a>(
    level: u16,
    d: &DirectoryPersona,
    a: &'a DirectoryAccount,
    primary: u32,
) -> Option<Vec<UserField<'a>>> {
    use UserField::{Hours, Large, Long, Null, Short, Text};
    let drive = || home_drive(a).map_or(Null, Text);
    let _ = d;
    let t = &a.times;
    let identity = || {
        vec![
            Text(&a.name),
            Text(&a.full_name),
            Long(a.rid),
            Long(primary),
            Text(&a.home_directory),
            drive(),
            Text(&a.script_path),
            Text(&a.profile_path),
        ]
    };
    Some(match level {
        3 => {
            let mut f = identity();
            f.extend([
                Text(""),
                Large(t.last_logon),
                Large(t.last_logoff),
                Large(t.password_last_set),
                Large(t.password_can_change),
                Large(t.password_must_change),
                Hours,
                Short(a.bad_password_count),
                Short(a.logon_count),
                Long(a.account_control),
            ]);
            f
        }
        5 => {
            let mut f = identity();
            f.extend([
                Text(&a.description),
                Text(""),
                Large(t.last_logon),
                Large(t.last_logoff),
                Hours,
                Short(a.bad_password_count),
                Short(a.logon_count),
                Large(t.password_last_set),
                Large(t.account_expires),
                Long(a.account_control),
            ]);
            f
        }
        6 => vec![Text(&a.name), Text(&a.full_name)],
        7 => vec![Text(&a.name)],
        8 => vec![Text(&a.full_name)],
        9 => vec![Long(primary)],
        10 => vec![Text(&a.home_directory), drive()],
        11 => vec![Text(&a.script_path)],
        12 => vec![Text(&a.profile_path)],
        13 => vec![Text(&a.description)],
        // Workstations and parameters: none.
        14 | 20 => vec![Text("")],
        16 => vec![Long(a.account_control)],
        17 => vec![Large(t.account_expires)],
        _ => return None,
    })
}

/// Writes the inline members, then what their pointers point to.
fn put_fields(o: &mut NdrOut, units_per_week: u16, fields: &[UserField<'_>]) {
    o.b.pad_to(4);
    for f in fields {
        match f {
            UserField::Text(s) => o.ustr_head(s),
            UserField::Null => o.ustr_null(),
            UserField::Long(v) => o.u32(*v),
            UserField::Short(v) => o.u16(*v),
            UserField::Large(v) => o.dlong(*v),
            UserField::Hours => {
                o.b.pad_to(4);
                o.u16(units_per_week);
                o.b.pad_to(4);
                if units_per_week == 0 {
                    o.u32(0);
                } else {
                    o.ptr();
                }
            }
        }
    }
    for f in fields {
        match f {
            UserField::Text(s) => o.ustr_body(s),
            UserField::Hours => put_hours(o, units_per_week),
            _ => {}
        }
    }
}

/// The bit array of `SAMPR_LOGON_HOURS`: 1260 bytes declared, those in use sent.
fn put_hours(o: &mut NdrOut, units_per_week: u16) {
    if units_per_week == 0 {
        return;
    }
    let bytes = units_per_week.div_ceil(8);
    o.u32(1260);
    o.u32(0);
    o.u32(u32::from(bytes));
    for _ in 0..bytes {
        o.b.put_u8(0xFF);
    }
}

/// The two's-complement bits of a signed 64-bit wire value.
fn i64_bits(v: i64) -> u64 {
    u64::from_le_bytes(v.to_le_bytes())
}

/// `EnumerationContext`, `PSAMPR_ENUMERATION_BUFFER*`, `CountReturned` and the status.
fn put_rid_enum(o: &mut NdrOut, next: u32, entries: &[(u32, &str)], status: u32) {
    let n = u32::try_from(entries.len()).unwrap_or(0);
    o.u32(next);
    o.ptr();
    o.u32(n);
    if entries.is_empty() {
        o.u32(0);
    } else {
        o.ptr();
        o.u32(n);
        for (rid, name) in entries {
            o.u32(*rid);
            o.ustr_head(name);
        }
        for (_, name) in entries {
            o.ustr_body(name);
        }
    }
    o.u32(n);
    o.u32(status);
}

/// `SAMPR_USER_ALL_INFORMATION` (MS-SAMR 2.2.6.6) behind its union pointer and level.
fn put_user_all(o: &mut NdrOut, d: &DirectoryPersona, a: &DirectoryAccount, primary: u32) {
    let t = &a.times;
    o.ptr();
    o.u16(21);
    for v in [
        t.last_logon,
        t.last_logoff,
        t.password_last_set,
        t.account_expires,
        t.password_can_change,
        t.password_must_change,
    ] {
        o.dlong(v);
    }
    let strings: [Option<&str>; 10] = [
        Some(&a.name),
        Some(&a.full_name),
        Some(&a.home_directory),
        home_drive(a),
        Some(&a.script_path),
        Some(&a.profile_path),
        Some(&a.description),
        Some(""),
        Some(""),
        Some(""),
    ];
    for s in strings {
        match s {
            Some(s) => o.ustr_head(s),
            None => o.ustr_null(),
        }
    }
    // LmOwfPassword and NtOwfPassword: never disclosed.
    for _ in 0..2 {
        o.b.pad_to(4);
        o.b.put_u16(0);
        o.b.put_u16(0);
        o.b.put_u32(0);
    }
    // PrivateData: none.
    o.ustr_null();
    // SecurityDescriptor: none.
    o.u32(0);
    o.u32(0);
    o.u32(a.rid);
    o.u32(primary);
    o.u32(a.account_control);
    o.u32(d.user_all_which_fields);
    let units = d.logon_units_per_week;
    o.u16(units);
    if units == 0 {
        o.u32(0);
    } else {
        o.ptr();
    }
    o.u16(a.bad_password_count);
    o.u16(a.logon_count);
    o.u16(0);
    o.u16(0);
    o.b.put_u8(0);
    o.b.put_u8(0);
    // PasswordExpired: a password that must change at once (MS-SAMR: PasswordMustChange 0).
    o.b.put_u8(u8::from(t.password_must_change == 0));
    o.b.put_u8(0);
    for s in strings.into_iter().flatten() {
        o.ustr_body(s);
    }
    put_hours(o, units);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::persona::SmbPersona;
    use proptest::prelude::*;

    /// The base fixture with the directory of the directory overlay.
    fn persona() -> SmbPersona {
        let mut p: SmbPersona = serde_yaml_ng::from_str(include_str!(
            "../../tests/fixtures/illustrative-windows-file-server.yaml"
        ))
        .unwrap_or_else(|e| panic!("{e}"));
        let v: serde_yaml_ng::Value = serde_yaml_ng::from_str(include_str!(
            "../../tests/fixtures/illustrative-directory-overlay.yaml"
        ))
        .unwrap_or_else(|e| panic!("{e}"));
        p.rpc.directory = v
            .get("rpc")
            .and_then(|r| r.get("directory"))
            .map(|d| serde_yaml_ng::from_value(d.clone()).unwrap_or_else(|e| panic!("{e}")));
        assert!(p.rpc.directory.is_some());
        p
    }

    /// Runs one call with a handle of every kind open, `stub` following handle `lead` if any.
    fn call(
        persona: &SmbPersona,
        kind: SessionKind,
        samr: bool,
        opnum: u16,
        lead: Option<usize>,
        stub: &[u8],
    ) -> Outcome {
        let mut alloc = || 1u32;
        let mut n = 0u8;
        let mut rnd = |b: &mut [u8]| {
            n = n.wrapping_add(1);
            b.fill(n);
        };
        let mut caller = RpcCaller {
            persona,
            assoc_group: &mut alloc,
            random: &mut rnd,
            home: None,
            share_uses: Vec::new(),
            kind,
            user: Some("HONEY".into()),
            host: None,
            now: 0,
        };
        let mut pipe = RpcPipe::new(0);
        let handles: Vec<[u8; HANDLE_LEN]> = [
            DirHandle::Policy,
            DirHandle::SamServer,
            DirHandle::Domain { builtin: false },
            DirHandle::Domain { builtin: true },
            DirHandle::User {
                builtin: false,
                rid: 1001,
            },
            DirHandle::Group {
                builtin: false,
                rid: 513,
            },
            DirHandle::Alias {
                builtin: true,
                rid: 544,
            },
        ]
        .into_iter()
        .map(|h| pipe.dir_new_handle(h, &mut caller, 64))
        .collect();
        let mut bytes = lead
            .and_then(|i| handles.get(i % handles.len()))
            .map_or_else(Vec::new, |h| h.to_vec());
        bytes.extend_from_slice(stub);
        pipe.directory(samr, opnum, &bytes, &mut caller)
    }

    fn fault_of(o: &Outcome) -> Option<u32> {
        match o {
            Outcome::Fault { status, .. } => Some(*status),
            Outcome::Reply { .. } | Outcome::Start(_) => None,
        }
    }

    #[test]
    fn optional_operations_are_unimplemented_unless_the_persona_has_them() {
        let mut p = persona();
        if let Some(d) = p.rpc.directory.as_mut() {
            d.membership = None;
            d.get_user_name = false;
            d.lookup_names3 = false;
            d.netlogon_lookups = None;
        }
        let un = p.rpc.fault_unimplemented;
        let ops = [16u16, 19, 25, 27, 33, 39]
            .map(|o| (true, o))
            .into_iter()
            .chain([45u16, 68, 76, 77].map(|o| (false, o)));
        for (samr, opnum) in ops {
            for lead in [None, Some(0), Some(2), Some(4), Some(5), Some(6)] {
                let o = call(&p, SessionKind::Authenticated, samr, opnum, lead, &[0; 64]);
                assert_eq!(fault_of(&o), Some(un), "samr={samr} opnum={opnum}");
            }
        }
    }

    #[test]
    fn get_user_name_reports_each_session_kind() {
        let p = persona();
        // No server name, no user name on input, no domain wanted.
        let stub = [0u8; 12];
        for (kind, name) in [
            (SessionKind::Authenticated, Some("honey")),
            (SessionKind::Guest, Some("Guest")),
            (SessionKind::Anonymous, Some("ANONYMOUS LOGON")),
        ] {
            let Outcome::Reply { stub, werror, .. } = call(&p, kind, false, 45, None, &stub) else {
                panic!("fault");
            };
            assert_eq!(werror, 0);
            let wide: Vec<u8> = name
                .into_iter()
                .flat_map(|n| n.encode_utf16())
                .flat_map(u16::to_le_bytes)
                .collect();
            assert!(stub.windows(wide.len()).any(|w| w == wide), "{kind:?}");
        }
    }

    #[test]
    fn a_domain_has_no_rid_and_an_unknown_name_keeps_its_domain() {
        let p = persona();
        let Some(d) = p.rpc.directory.as_ref() else {
            panic!("directory");
        };
        let t = translate_name(d, "FS-EXAMPLE");
        assert_eq!((t.sid_type, t.rid), (SID_TYPE_DOMAIN, u32::MAX));
        let t = translate_name(d, "fs-example\\nosuch");
        assert!(!t.mapped());
        assert_eq!(
            t.domain.map(|(name, _)| name).as_deref(),
            Some("FS-EXAMPLE")
        );
        assert!(translate_name(d, "ELSEWHERE\\nosuch").domain.is_none());
        assert!(translate_name(d, "nosuch").domain.is_none());
    }

    /// Stubs made of small counts and pointers, which reach deeper than arbitrary bytes.
    fn words() -> impl Strategy<Value = Vec<u8>> {
        proptest::collection::vec(
            prop_oneof![4 => 0u32..6, 1 => Just(0x0002_0000), 1 => Just(1001), 1 => any::<u32>()],
            0..80,
        )
        .prop_map(|w| w.into_iter().flat_map(u32::to_le_bytes).collect())
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(2000))]

        #[test]
        fn hostile_directory_calls_never_panic(
            samr in any::<bool>(),
            opnum in 0u16..140,
            lead in proptest::option::of(0usize..7),
            stub in prop_oneof![words(), proptest::collection::vec(any::<u8>(), 0..600)],
        ) {
            let p = persona();
            let o = call(&p, SessionKind::Authenticated, samr, opnum, lead, &stub);
            if let Outcome::Reply { stub: out, .. } = o {
                prop_assert!(out.len() < 64 * 1024);
            }
        }
    }
}
