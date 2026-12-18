//! Native `lsarpc` (MS-LSAD, MS-LSAT) and `samr` (MS-SAMR) calls, NDR32, answered from
//! `rpc.directory`: the calls RID cycling, user and group enumeration and password-policy
//! queries use. Every other operation number faults as the persona says.

use super::{HANDLE_LEN, NdrIn, NdrOut, Outcome, RpcCaller, RpcPipe};
use crate::events::SessionKind;
use crate::persona::{AccountKind, DirectoryAccount, DirectoryPersona, Sid, UnmappedName};
use crate::wire::{Put, from_utf16le};

/// What a context handle stands for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum DirHandle {
    Policy,
    SamServer,
    Domain { builtin: bool },
    User { builtin: bool, rid: u32 },
}

/// `SID_NAME_USE` values (MS-LSAT 2.2.13).
const SID_TYPE_USER: u16 = 1;
const SID_TYPE_GROUP: u16 = 2;
const SID_TYPE_DOMAIN: u16 = 3;
const SID_TYPE_ALIAS: u16 = 4;
const SID_TYPE_UNKNOWN: u16 = 8;

/// `USER_WORKSTATION_TRUST_ACCOUNT | USER_SERVER_TRUST_ACCOUNT` (MS-SAMR 2.2.1.12).
const MACHINE_ACCOUNT: u32 = 0x0000_0080 | 0x0000_0100;

/// Zeroed outputs of a call refused for its handle, before the status.
const Z_PTR: [u8; 4] = [0; 4];
const Z_PWINFO: [u8; 8] = [0; 8];
const Z_ENUM: [u8; 12] = [0; 12];
const Z_LOOKUP: [u8; 16] = [0; 16];
const Z_ARRAYS: [u8; 16] = [0; 16];
const Z_HANDLE: [u8; HANDLE_LEN] = [0; HANDLE_LEN];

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
    fn u16(&mut self) -> Option<u16> {
        self.r.align(2)?;
        self.r.u16()
    }

    fn handle(&mut self) -> Option<[u8; HANDLE_LEN]> {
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
    fn u16(&mut self, v: u16) {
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

    fn handle(&mut self, h: &[u8; HANDLE_LEN]) {
        self.b.pad_to(4);
        self.b.put_slice(h);
    }

    /// Inline part of an `RPC_UNICODE_STRING`; an empty string has a NULL buffer.
    fn ustr_head(&mut self, s: &str) {
        let n = units(s).len();
        let bytes = u16::try_from(n.saturating_mul(2)).unwrap_or(0);
        self.b.pad_to(4);
        self.b.put_u16(bytes);
        self.b.put_u16(bytes);
        if n == 0 {
            self.b.put_u32(0);
        } else {
            self.ptr();
        }
    }

    /// Deferred buffer of an `RPC_UNICODE_STRING` written by [`NdrOut::ustr_head`].
    fn ustr_body(&mut self, s: &str) {
        let u = units(s);
        if u.is_empty() {
            return;
        }
        let n = u32::try_from(u.len()).unwrap_or(0);
        self.u32(n);
        self.u32(0);
        self.u32(n);
        for c in u {
            self.b.put_u16(c);
        }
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
    /// Referenced domain: name and SID.
    domain: Option<(String, Sid)>,
}

impl Translation {
    fn unknown(domain: Option<(String, Sid)>) -> Self {
        Self {
            sid_type: SID_TYPE_UNKNOWN,
            name: None,
            rid: 0,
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
    fn put(&self, o: &mut NdrOut, max_entries: Option<u32>) {
        let n = u32::try_from(self.0.len()).unwrap_or(0);
        o.ptr();
        o.u32(n);
        if n == 0 {
            o.u32(0);
        } else {
            o.ptr();
        }
        o.u32(max_entries.unwrap_or(n));
        if n == 0 {
            return;
        }
        o.u32(n);
        for (name, _) in &self.0 {
            o.ustr_head(name);
            o.ptr();
        }
        for (name, sid) in &self.0 {
            o.ustr_body(name);
            o.sid(sid);
        }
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

fn translate_sid(d: &DirectoryPersona, sid: &Sid) -> Translation {
    for (name, ds, accounts) in domains(d) {
        let dom = Some((name.to_owned(), ds.clone()));
        if sid == ds {
            return Translation {
                sid_type: SID_TYPE_DOMAIN,
                name: Some(name.to_owned()),
                rid: 0,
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
            domain: Some((w.domain.clone(), w.domain_sid.clone())),
        },
        None => Translation::unknown(None),
    }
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
                name: Some(dname.to_owned()),
                rid: 0,
                domain: Some((dname.to_owned(), ds.clone())),
            };
        }
    }
    for (dname, ds, accounts) in domains(d) {
        if !fits(dname) {
            continue;
        }
        if let Some(a) = accounts.iter().find(|a| a.name.eq_ignore_ascii_case(name)) {
            return Translation {
                sid_type: kind_type(a.kind),
                name: Some(a.name.clone()),
                rid: a.rid,
                domain: Some((dname.to_owned(), ds.clone())),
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
            domain: Some((w.domain.clone(), w.domain_sid.clone())),
        },
        None => Translation::unknown(None),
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
        let max = if samr {
            d.samr_max_opnum
        } else {
            d.lsarpc_max_opnum
        };
        if opnum > max {
            return Outcome::Fault {
                status: rp.fault_op_range,
                operation: None,
            };
        }
        let answer = if samr {
            self.samr(d, opnum, stub, caller)
        } else {
            self.lsa(d, opnum, stub, caller)
        };
        match answer {
            Some(Ok(o)) => o,
            Some(Err(operation)) => Outcome::Fault {
                status: rp.fault_bad_stub,
                operation: Some(operation),
            },
            None => Outcome::Fault {
                status: rp.fault_unimplemented,
                operation: None,
            },
        }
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
        match self.dir_handle(h) {
            Some(k) if ok(k) => Ok(k),
            _ => Err(match d.bad_handle_fault {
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
            }),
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
                let status = if allowed(d, caller.kind) {
                    let h = self.dir_new_handle(DirHandle::Policy, caller, d.max_handles);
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
                let parsed = (|| {
                    let h = n.handle()?;
                    let entries = n.u32()?;
                    if entries > d.max_lookup {
                        return Some((h, None));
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
                    Some((h, Some(sids)))
                })();
                let Some((h, sids)) = parsed else {
                    return Some(Err(operation));
                };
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
                    let idx = refs.index(&t.domain);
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
                refs.put(&mut o, d.referenced_domains_max_entries);
                let count = u32::try_from(rows.len()).unwrap_or(0);
                o.u32(count);
                if rows.is_empty() {
                    o.u32(0);
                } else {
                    o.ptr();
                    o.u32(count);
                    for (t, name, idx) in &rows {
                        o.u16(*t);
                        o.ustr_head(name);
                        o.u32(*idx);
                        if opnum == 57 {
                            o.u32(0);
                        }
                    }
                    for (_, name, _) in &rows {
                        o.ustr_body(name);
                    }
                }
                o.u32(u32::try_from(mapped).unwrap_or(0));
                o.u32(status);
                reply(o, operation, sids_detail(&sids), status)
            }
            // LsarLookupNames, LsarLookupNames2
            14 | 58 => {
                let operation = if opnum == 14 {
                    "LsarLookupNames"
                } else {
                    "LsarLookupNames2"
                };
                let parsed = (|| {
                    let h = n.handle()?;
                    let count = n.u32()?;
                    if count > d.max_lookup {
                        return Some((h, None));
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
                    Some((h, Some(names)))
                })();
                let Some((h, names)) = parsed else {
                    return Some(Err(operation));
                };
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
                    rows.push((t.sid_type, t.rid, idx));
                }
                let status = lookup_status(d, mapped, names.len());
                refs.put(&mut o, d.referenced_domains_max_entries);
                let count = u32::try_from(rows.len()).unwrap_or(0);
                o.u32(count);
                if rows.is_empty() {
                    o.u32(0);
                } else {
                    o.ptr();
                    o.u32(count);
                    for (t, rid, idx) in &rows {
                        o.u16(*t);
                        o.u32(*rid);
                        o.u32(*idx);
                        if opnum == 58 {
                            o.u32(0);
                        }
                    }
                }
                o.u32(u32::try_from(mapped).unwrap_or(0));
                o.u32(status);
                reply(o, operation, names_detail(&names), status)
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
                if let Err(e) =
                    self.expect_handle(d, &h, |k| k == DirHandle::SamServer, operation, &Z_PTR)
                {
                    return Some(Ok(e));
                }
                let found = [&d.account_domain, &d.builtin_domain]
                    .into_iter()
                    .find(|dom| dom.name.eq_ignore_ascii_case(&name))
                    .and_then(|dom| dom.sid.as_ref());
                o.sid_ptr(found);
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
                let all = [
                    (0u32, d.account_domain.name.as_str()),
                    (0u32, d.builtin_domain.name.as_str()),
                ];
                let (entries, next, more) = page(&all, ctx, d.enum_page);
                let status = if more { d.status.more_entries } else { 0 };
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
                    u32::try_from(accounts(builtin).iter().filter(|a| a.kind == kind).count())
                        .unwrap_or(u32::MAX)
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
                    2 => {
                        let name = &domain_of(builtin).name;
                        o.ptr();
                        o.u16(2);
                        o.dlong(i64_bits(di.force_logoff));
                        o.ustr_head(&di.oem_information);
                        o.ustr_head(name);
                        o.ustr_head(&di.replica_source);
                        o.dlong(di.modified_count);
                        o.u32(di.server_state);
                        o.u32(di.server_role);
                        o.b.put_u8(u8::from(di.uas_compatibility_required));
                        o.u32(count(AccountKind::User));
                        o.u32(count(AccountKind::Group));
                        o.u32(count(AccountKind::Alias));
                        o.ustr_body(&di.oem_information);
                        o.ustr_body(name);
                        o.ustr_body(&di.replica_source);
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
                    .filter(|a| a.kind == kind)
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
                    match list.iter().find(|a| a.name.eq_ignore_ascii_case(name)) {
                        Some(a) => {
                            rids.push(a.rid);
                            uses.push(u32::from(kind_type(a.kind)));
                        }
                        None => {
                            rids.push(0);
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
                        o.ustr_head(f.map_or("", |a| a.name.as_str()));
                    }
                    for f in &found {
                        o.ustr_body(f.map_or("", |a| a.name.as_str()));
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
                    .any(|a| a.rid == rid && a.kind == AccountKind::User);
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
                        0
                    }
                    21 => {
                        put_user_all(&mut o, d, a, primary);
                        0
                    }
                    _ => {
                        o.u32(0);
                        d.status.invalid_info_class
                    }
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
                let rows: Vec<&DirectoryAccount> = list
                    .iter()
                    .filter(|a| match class {
                        1 => {
                            a.kind == AccountKind::User && a.account_control & MACHINE_ACCOUNT == 0
                        }
                        2 => {
                            a.kind == AccountKind::User && a.account_control & MACHINE_ACCOUNT != 0
                        }
                        3 => a.kind == AccountKind::Group,
                        _ => false,
                    })
                    .collect();
                o.u32(0);
                o.u32(0);
                o.u16(class);
                let status = if matches!(class, 1..=3) {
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
                            o.u32(a.rid);
                            o.u32(a.account_control);
                            o.ustr_head(&a.name);
                            o.ustr_head(&a.description);
                            if class == 1 {
                                o.ustr_head(&a.full_name);
                            }
                        }
                        for a in entries {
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
            _ => return None,
        }))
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
    let strings: [&str; 10] = [
        &a.name,
        &a.full_name,
        &a.home_directory,
        &a.home_drive,
        &a.script_path,
        &a.profile_path,
        &a.description,
        "",
        "",
        "",
    ];
    for s in strings {
        o.ustr_head(s);
    }
    // LmOwfPassword and NtOwfPassword: never disclosed.
    for _ in 0..2 {
        o.b.pad_to(4);
        o.b.put_u16(0);
        o.b.put_u16(0);
        o.b.put_u32(0);
    }
    // PrivateData.
    o.ustr_head("");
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
    o.b.put_u8(0);
    o.b.put_u8(0);
    for s in strings {
        o.ustr_body(s);
    }
    if units != 0 {
        let bytes = units.div_ceil(8);
        o.u32(1260);
        o.u32(0);
        o.u32(u32::from(bytes));
        for _ in 0..bytes {
            o.b.put_u8(0xFF);
        }
    }
}
