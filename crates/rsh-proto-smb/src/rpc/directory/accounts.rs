//! The LSA privilege and account calls of `lsarpc` (MS-LSAD), and the `samr` writes the server
//! refuses (MS-SAMR). Every value answered comes from the persona.

use super::{
    DirHandle, NO_MORE_ENTRIES, NdrIn, NdrOut, Outcome, RpcCaller, RpcPipe, Z_ENUM, Z_HANDLE,
    Z_PTR, allowed, refused_access, reply,
};
use crate::persona::{DirectoryPersona, PolicySecurityPersona, PrivilegePersona, Sid};
use crate::secdesc;

/// Longest list `LsarEnumeratePrivilegesAccount` and `LsarEnumerateAccountRights` write.
const MAX_LISTED: usize = 256;

fn text(n: Option<usize>) -> u32 {
    u32::try_from(n.unwrap_or(0)).unwrap_or(u32::MAX)
}

/// The descriptor `LsarQuerySecurityObject` returns, `{domain}` being the account domain.
fn policy_descriptor(d: &DirectoryPersona, p: &PolicySecurityPersona) -> Option<Vec<u8>> {
    let domain = d
        .account_domain
        .sid
        .as_ref()
        .map_or_else(String::new, Sid::to_string);
    let sid = |s: &str| secdesc::Sid::parse_text(&s.replace("{domain}", &domain));
    let owner = sid(&p.owner)?;
    let aces = p
        .aces
        .iter()
        .take(MAX_LISTED)
        .map(|a| {
            Some(secdesc::Ace {
                kind: 0,
                flags: 0,
                mask: a.mask,
                sid: sid(&a.sid)?,
            })
        })
        .collect::<Option<Vec<_>>>()?;
    // Self-relative, DACL present; no group and no other flag, as smbd builds it.
    Some(secdesc::build_parts(&owner, None, &aces, 0x8004))
}

/// The privileges of the account at `known`, as positions in the list.
fn held(p: &PrivilegePersona, known: usize) -> Vec<usize> {
    let Some(account) = p.accounts.get(known) else {
        return Vec::new();
    };
    account
        .privileges
        .iter()
        .filter_map(|name| p.list.iter().position(|l| l.name == *name))
        .take(MAX_LISTED)
        .collect()
}

fn known_account(p: &PrivilegePersona, sid: &Sid) -> Option<usize> {
    p.accounts.iter().position(|a| a.sid == *sid)
}

/// `UserRights`: a count and a conformant array of strings.
fn right_names(o: &mut NdrOut, names: &[&str]) {
    let count = u32::try_from(names.len()).unwrap_or(0);
    o.u32(count);
    if names.is_empty() {
        o.u32(0);
        return;
    }
    o.ptr();
    o.u32(count);
    for name in names {
        o.ustr_head(name);
    }
    for name in names {
        o.ustr_body(name);
    }
}

impl RpcPipe {
    /// Opnums 2, 3, 17, 18, 23, 31, 33 and 36 of `lsarpc`, when the persona has privileges.
    /// `None`: not served. `Err`: an undecodable stub.
    pub(super) fn lsa_accounts_call(
        &mut self,
        d: &DirectoryPersona,
        opnum: u16,
        mut n: NdrIn<'_>,
        mut o: NdrOut,
        caller: &mut RpcCaller<'_>,
    ) -> Option<Result<Outcome, &'static str>> {
        let p = d.privileges.as_ref()?;
        let operation = match opnum {
            2 => "LsarEnumeratePrivileges",
            3 => "LsarQuerySecurityObject",
            17 => "LsarOpenAccount",
            18 => "LsarEnumeratePrivilegesAccount",
            23 => "LsarGetSystemAccessAccount",
            31 => "LsarLookupPrivilegeValue",
            33 => "LsarLookupPrivilegeDisplayName",
            36 => "LsarEnumerateAccountRights",
            _ => return None,
        };
        o.strings_count_nul = d.strings_count_nul;
        let Some(h) = n.handle() else {
            return Some(Err(operation));
        };
        // The account calls take an account handle, the rest a policy handle.
        let wants_account = matches!(opnum, 18 | 23);
        let fits = |k: DirHandle| match k {
            DirHandle::Account { .. } => wants_account,
            DirHandle::Policy => !wants_account,
            _ => false,
        };
        let zero: &[u8] = match opnum {
            2 => &Z_ENUM,
            17 => &Z_HANDLE,
            _ => &Z_PTR,
        };
        let kind = match self.expect_handle(d, &h, fits, operation, zero) {
            Ok(k) => k,
            Err(e) => return Some(Ok(e)),
        };
        let (status, detail) = match opnum {
            2 => {
                let (Some(from), Some(_preferred)) = (n.u32(), n.u32()) else {
                    return Some(Err(operation));
                };
                let listed = p.list.get(..p.enumerated.min(p.list.len()));
                let listed = listed.unwrap_or_default();
                let start = usize::try_from(from).unwrap_or(usize::MAX);
                if start >= listed.len() {
                    o.u32(from);
                    o.u32(0);
                    o.u32(0);
                    o.u32(NO_MORE_ENTRIES);
                    (NO_MORE_ENTRIES, format!("context={from}"))
                } else {
                    let count = text(Some(listed.len()));
                    o.u32(count);
                    o.u32(count);
                    o.ptr();
                    o.u32(count);
                    for (i, privilege) in listed.iter().enumerate() {
                        if i < start {
                            o.ustr_null();
                            o.u32(0);
                        } else {
                            o.ustr_head(&privilege.name);
                            o.u32(privilege.luid);
                        }
                        o.u32(0);
                    }
                    for privilege in listed.iter().skip(start) {
                        o.ustr_body(&privilege.name);
                    }
                    o.u32(0);
                    (0, format!("context={from}"))
                }
            }
            3 => {
                let Some(information) = n.u32() else {
                    return Some(Err(operation));
                };
                let sd = policy_descriptor(d, &p.policy_security).unwrap_or_default();
                let len = u32::try_from(sd.len()).unwrap_or(0);
                o.ptr();
                o.u32(len);
                o.ptr();
                o.u32(len);
                o.b.extend_from_slice(&sd);
                o.u32(0);
                (0, format!("information={information:#x}"))
            }
            17 => {
                let (Some(sid), Some(access)) = (n.sid(), n.u32()) else {
                    return Some(Err(operation));
                };
                let refused = if allowed(d, caller.kind) {
                    refused_access(d, p.account_access, access)
                } else {
                    Some(d.status.access_denied)
                };
                let status = match refused {
                    None => {
                        let known = known_account(p, &sid);
                        let h = self.dir_new_handle(
                            DirHandle::Account { known },
                            caller,
                            d.max_handles,
                        );
                        o.handle(&h);
                        0
                    }
                    Some(status) => {
                        o.handle(&Z_HANDLE);
                        status
                    }
                };
                o.u32(status);
                (status, format!("sid={sid} access={access:#010x}"))
            }
            18 => {
                let DirHandle::Account { known } = kind else {
                    return Some(Err(operation));
                };
                let status = match known {
                    Some(at) => {
                        let held = held(p, at);
                        let count = text(Some(held.len()));
                        o.ptr();
                        o.u32(count);
                        o.u32(count);
                        o.u32(0);
                        for l in held.iter().filter_map(|i| p.list.get(*i)) {
                            o.u32(l.luid);
                            o.u32(0);
                            o.u32(0);
                        }
                        0
                    }
                    None => {
                        o.u32(0);
                        d.status.object_name_not_found
                    }
                };
                o.u32(status);
                (status, String::new())
            }
            23 => {
                let DirHandle::Account { known } = kind else {
                    return Some(Err(operation));
                };
                let status = match known {
                    Some(_) => {
                        o.u32(p.system_access);
                        0
                    }
                    None => {
                        o.u32(0);
                        d.status.object_name_not_found
                    }
                };
                o.u32(status);
                (status, String::new())
            }
            31 => {
                let Some(name) = n.ustr() else {
                    return Some(Err(operation));
                };
                let found = p.list.iter().find(|l| l.name.eq_ignore_ascii_case(&name));
                let status = if found.is_some() {
                    0
                } else {
                    d.status.no_such_privilege
                };
                o.u32(found.map_or(0, |l| l.luid));
                o.u32(0);
                o.u32(status);
                (status, format!("privilege={name}"))
            }
            33 => {
                let (Some(name), Some(language), Some(_system)) = (n.ustr(), n.u16(), n.u16())
                else {
                    return Some(Err(operation));
                };
                // The answer's referent ids follow the request's.
                o.follow(caller, n.ptrs);
                let status = match p.list.iter().find(|l| l.name.eq_ignore_ascii_case(&name)) {
                    Some(l) => {
                        o.ptr();
                        o.ustr_head(&l.display_name);
                        o.ustr_body(&l.display_name);
                        o.u16(language);
                        0
                    }
                    None => {
                        o.u32(0);
                        o.u16(0);
                        d.status.no_such_privilege
                    }
                };
                o.u32(status);
                (status, format!("privilege={name} language={language:#x}"))
            }
            36 => {
                let Some(sid) = n.sid() else {
                    return Some(Err(operation));
                };
                let status = match known_account(p, &sid) {
                    Some(at) => {
                        let names: Vec<&str> = held(p, at)
                            .iter()
                            .filter_map(|i| p.list.get(*i))
                            .map(|l| l.name.as_str())
                            .collect();
                        right_names(&mut o, &names);
                        0
                    }
                    None => {
                        right_names(&mut o, &[]);
                        d.status.object_name_not_found
                    }
                };
                o.u32(status);
                (status, format!("sid={sid}"))
            }
            _ => return None,
        };
        Some(Ok(reply(o, operation, detail, status)))
    }

    /// `SamrCreateUser2InDomain` and `SamrSetInformationUser2`, refused with the persona's
    /// status; the account asked for is in the event.
    pub(super) fn samr_write_call(
        &mut self,
        d: &DirectoryPersona,
        opnum: u16,
        mut n: NdrIn<'_>,
        mut o: NdrOut,
    ) -> Option<Result<Outcome, &'static str>> {
        let status = d.samr_write_refusal?;
        let operation = match opnum {
            50 => "SamrCreateUser2InDomain",
            58 => "SamrSetInformationUser2",
            _ => return None,
        };
        let Some(h) = n.handle() else {
            return Some(Err(operation));
        };
        let (detail, zero): (String, &[u8]) = if opnum == 50 {
            let (Some(name), Some(kind), Some(access)) = (n.ustr(), n.u32(), n.u32()) else {
                return Some(Err(operation));
            };
            // The handle, the granted access and the RID.
            (
                format!("name={name} type={kind:#x} access={access:#010x}"),
                &[0; super::HANDLE_LEN + 8],
            )
        } else {
            let Some(level) = n.u16() else {
                return Some(Err(operation));
            };
            (format!("level={level}"), &[])
        };
        let fits = |k: DirHandle| match k {
            DirHandle::Domain { .. } => opnum == 50,
            DirHandle::User { .. } => opnum == 58,
            _ => false,
        };
        if let Err(e) = self.expect_handle(d, &h, fits, operation, zero) {
            return Some(Ok(e));
        }
        o.b.extend_from_slice(zero);
        o.u32(status);
        Some(Ok(reply(o, operation, detail, status)))
    }
}
