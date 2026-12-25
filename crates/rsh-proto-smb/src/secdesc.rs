//! Self-relative security descriptors (MS-DTYP 2.4.6) as a server that stores POSIX ACLs
//! takes them: parsed, mapped to owner, group, named entries and everyone, built back in the
//! order such a server lists them, and asked what a user may do.
//!
//! The mapping follows what the lab reference's `smbd` answered (`session2.json`, cases
//! `sd_*`; `session3.json`, cases `deny_*`); which names it applies to comes from
//! [`SecurityPersona`].

use bytes::BufMut;

use crate::persona::SecurityPersona;

/// `FILE_READ_DATA`, `FILE_READ_EA` and `GENERIC_READ`: any of them gives the read bit, in an
/// entry that allows and in one that denies. The attribute rights give nothing.
const READ_BITS: u32 = 0x8000_0009;
/// `FILE_WRITE_DATA`, `FILE_APPEND_DATA`, `FILE_WRITE_EA` and `GENERIC_WRITE`.
const WRITE_BITS: u32 = 0x4000_0016;
/// `FILE_EXECUTE` and `GENERIC_EXECUTE`.
const EXEC_BITS: u32 = 0x2000_0020;
const GENERIC_ALL: u32 = 0x1000_0000;

/// The mask a `r--`, `-w-` and `--x` permission gives.
const R_MASK: u32 = 0x0012_0089;
const W_MASK: u32 = 0x0012_0116;
const X_MASK: u32 = 0x0012_00A0;
const DELETE_CHILD: u32 = 0x0000_0040;
/// What `rwx` gives on a file and on a directory.
const FILE_ALL: u32 = 0x001E_01FF;
const DIR_ALL: u32 = 0x001F_01FF;

/// `SE_DACL_PRESENT`, `SE_DACL_PROTECTED` and `SE_SELF_RELATIVE`.
const CONTROL_BUILT: u16 = 0x9004;
const DACL_PRESENT: u16 = 0x0004;

/// Entries of an access list parsed; a buffer cannot hold more than these in 64 KiB.
const MAX_ACES: usize = 4096;

/// A security identifier in its binary form.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct Sid(Vec<u8>);

impl Sid {
    /// `S-1-<authority>-<sub>...`.
    pub(crate) fn parse_text(s: &str) -> Option<Sid> {
        let mut parts = s.strip_prefix("S-")?.split('-');
        let revision: u8 = parts.next()?.parse().ok()?;
        let authority: u64 = parts.next()?.parse().ok()?;
        let subs: Vec<u32> = parts.map(|p| p.parse().ok()).collect::<Option<_>>()?;
        let count = u8::try_from(subs.len()).ok().filter(|&c| c <= 15)?;
        let mut b = vec![revision, count];
        b.extend_from_slice(authority.to_be_bytes().get(2..)?);
        for s in subs {
            b.extend_from_slice(&s.to_le_bytes());
        }
        Some(Sid(b))
    }

    /// The SID at the start of `data`.
    fn read(data: &[u8]) -> Result<Sid, ParseError> {
        let count = *data.get(1).ok_or(ParseError::Short)?;
        if count > 15 {
            return Err(ParseError::Invalid);
        }
        let len = 8 + usize::from(count) * 4;
        data.get(..len)
            .map(|b| Sid(b.to_vec()))
            .ok_or(ParseError::Short)
    }

    fn bytes(&self) -> &[u8] {
        &self.0
    }

    /// Whether the SID is of a machine or domain (`S-1-5-21-*`).
    fn domain(&self) -> bool {
        self.0.get(2..12) == Some(&[0, 0, 0, 0, 0, 5, 21, 0, 0, 0])
    }

    /// The last sub-authority.
    fn id(&self) -> u32 {
        self.0
            .last_chunk::<4>()
            .map_or(0, |b| u32::from_le_bytes(*b))
    }

    /// Whether the SID names a Unix account (`S-1-22-1-*`) or group (`S-1-22-2-*`).
    fn unix(&self) -> Option<bool> {
        let authority = self.0.get(2..8)?;
        (authority == [0, 0, 0, 0, 0, 22]).then(|| self.0.get(8) == Some(&2))
    }
}

/// `S-1-1-0`.
fn everyone() -> Sid {
    Sid(vec![1, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0])
}

/// One entry of an access list.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Ace {
    /// 0 allows, 1 denies; other types are kept out of access checks.
    pub(crate) kind: u8,
    pub(crate) flags: u8,
    pub(crate) mask: u32,
    pub(crate) sid: Sid,
}

/// A parsed descriptor.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Descriptor {
    pub(crate) control: u16,
    pub(crate) owner: Option<Sid>,
    pub(crate) group: Option<Sid>,
    /// `None` when there is no list (a NULL DACL, when `SE_DACL_PRESENT` is set).
    pub(crate) dacl: Option<Vec<Ace>>,
}

/// Why a descriptor cannot be read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ParseError {
    /// It ends before what it says it holds.
    Short,
    /// It holds something that cannot be there.
    Invalid,
}

/// Parses a self-relative descriptor.
pub(crate) fn parse(data: &[u8]) -> Result<Descriptor, ParseError> {
    if data.is_empty() {
        return Err(ParseError::Invalid);
    }
    if data.len() < 20 {
        return Err(ParseError::Short);
    }
    let control = crate::wire::le_u16(data, 2).ok_or(ParseError::Short)?;
    let at = |off: usize| {
        crate::wire::le_u32(data, off)
            .map(|v| v as usize)
            .ok_or(ParseError::Short)
    };
    let sid = |off: usize| -> Result<Option<Sid>, ParseError> {
        match off {
            0 => Ok(None),
            o => Sid::read(data.get(o..).ok_or(ParseError::Short)?).map(Some),
        }
    };
    let owner = sid(at(4)?)?;
    let group = sid(at(8)?)?;
    let dacl = match at(16)? {
        0 => None,
        o => Some(parse_acl(data.get(o..).ok_or(ParseError::Short)?)?),
    };
    Ok(Descriptor {
        control,
        owner,
        group,
        dacl,
    })
}

fn parse_acl(data: &[u8]) -> Result<Vec<Ace>, ParseError> {
    let header = data.get(..8).ok_or(ParseError::Short)?;
    let size = usize::from(crate::wire::le_u16(header, 2).ok_or(ParseError::Short)?);
    let count = usize::from(crate::wire::le_u16(header, 4).ok_or(ParseError::Short)?);
    if size > data.len() {
        return Err(ParseError::Short);
    }
    if count > MAX_ACES {
        return Err(ParseError::Short);
    }
    let mut out = Vec::new();
    let mut at = 8usize;
    for _ in 0..count {
        let ace = data.get(at..).ok_or(ParseError::Short)?;
        let kind = *ace.first().ok_or(ParseError::Short)?;
        let flags = *ace.get(1).ok_or(ParseError::Short)?;
        let len = usize::from(crate::wire::le_u16(ace, 2).ok_or(ParseError::Short)?);
        if len < 4 || len > ace.len() {
            return Err(ParseError::Short);
        }
        let body = ace.get(..len).ok_or(ParseError::Short)?;
        // Object entries (types 5 to 8) are of directory services, not of files.
        if (5..=8).contains(&kind) {
            return Err(ParseError::Invalid);
        }
        if kind <= 1 {
            let mask = crate::wire::le_u32(body, 4).ok_or(ParseError::Short)?;
            let sid = Sid::read(body.get(8..).ok_or(ParseError::Short)?)?;
            out.push(Ace {
                kind,
                flags,
                mask,
                sid,
            });
        }
        at = at.checked_add(len).ok_or(ParseError::Short)?;
    }
    Ok(out)
}

/// `data`, a descriptor of an object of the account `from`, as it is for one of the account
/// `to`: the SIDs of the one and of its primary group become those of the other. `None` when
/// either account is not listed or the descriptor cannot be read.
pub(crate) fn reowned(data: &[u8], p: &SecurityPersona, from: &str, to: &str) -> Option<Vec<u8>> {
    let (from, to) = (token(p, Some(from)), token(p, Some(to)));
    let old = (from.user?, from.groups.first()?.clone());
    let new = (to.user?, to.groups.first()?.clone());
    let swapped = |sid: Sid| {
        if sid == old.0 {
            new.0.clone()
        } else if sid == old.1 {
            new.1.clone()
        } else {
            sid
        }
    };
    let d = parse(data).ok()?;
    let owner = swapped(d.owner?);
    let group = d.group.map(swapped);
    let aces: Vec<Ace> = d
        .dacl?
        .into_iter()
        .map(|a| Ace {
            sid: swapped(a.sid.clone()),
            ..a
        })
        .collect();
    Some(build_parts(&owner, group.as_ref(), &aces, d.control))
}

/// Builds a descriptor in the order header, owner, group, DACL.
pub(crate) fn build(owner: &Sid, group: &Sid, aces: &[Ace]) -> Vec<u8> {
    build_parts(owner, Some(group), aces, CONTROL_BUILT)
}

/// [`build`] for a descriptor that may name no group, with its control flags.
pub(crate) fn build_parts(owner: &Sid, group: Option<&Sid>, aces: &[Ace], control: u16) -> Vec<u8> {
    let owner_at = 20usize;
    let after_owner = owner_at + owner.bytes().len();
    let group_at = group.map_or(0, |_| after_owner);
    let dacl_at = after_owner + group.map_or(0, |g| g.bytes().len());
    let mut out = Vec::new();
    out.put_u8(1);
    out.put_u8(0);
    out.put_u16_le(control);
    for off in [owner_at, group_at, 0, dacl_at] {
        out.put_u32_le(u32::try_from(off).unwrap_or(0));
    }
    out.put_slice(owner.bytes());
    out.put_slice(group.map_or(&[][..], Sid::bytes));
    let size: usize = 8 + aces.iter().map(|a| 8 + a.sid.bytes().len()).sum::<usize>();
    out.put_u8(2);
    out.put_u8(0);
    out.put_u16_le(u16::try_from(size).unwrap_or(u16::MAX));
    out.put_u16_le(u16::try_from(aces.len()).unwrap_or(u16::MAX));
    out.put_u16_le(0);
    for a in aces {
        out.put_u8(a.kind);
        out.put_u8(a.flags);
        out.put_u16_le(u16::try_from(8 + a.sid.bytes().len()).unwrap_or(u16::MAX));
        out.put_u32_le(a.mask);
        out.put_slice(a.sid.bytes());
    }
    out
}

/// The identities a user acts with.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Token {
    pub(crate) user: Option<Sid>,
    pub(crate) groups: Vec<Sid>,
}

impl Token {
    fn has(&self, sid: &Sid) -> bool {
        self.user.as_ref() == Some(sid) || self.groups.contains(sid) || *sid == everyone()
    }
}

/// The token of `user` (folded), or of nobody in particular.
pub(crate) fn token(p: &SecurityPersona, user: Option<&str>) -> Token {
    let account = user.and_then(|u| {
        p.accounts
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(u))
            .map(|(_, a)| a)
    });
    let Some(a) = account else {
        return Token {
            user: None,
            groups: Vec::new(),
        };
    };
    Token {
        user: Sid::parse_text(&a.sid),
        groups: a.groups.iter().filter_map(|g| Sid::parse_text(g)).collect(),
    }
}

/// What the entries of a list allow `token`, entry by entry: a right denied first stays
/// denied, one allowed first stays allowed.
pub(crate) fn allowed(d: &Descriptor, token: &Token) -> u32 {
    let Some(dacl) = &d.dacl else {
        return if d.control & DACL_PRESENT != 0 {
            DIR_ALL
        } else {
            0
        };
    };
    let (mut yes, mut no) = (0u32, 0u32);
    // Entries that only pass on to children say nothing about this object.
    for a in dacl.iter().filter(|a| a.flags & 0x08 == 0) {
        if !token.has(&a.sid) {
            continue;
        }
        let mask = crate::server::map_generic(a.mask);
        match a.kind {
            0 => yes |= mask & !no,
            _ => no |= mask & !yes,
        }
    }
    yes
}

/// Whether `token` owns the object.
pub(crate) fn owns(d: &Descriptor, token: &Token) -> bool {
    d.owner.is_some() && d.owner == token.user
}

/// The permissions `rwx` of an access mask.
fn bits(mask: u32) -> u8 {
    if mask & GENERIC_ALL != 0 {
        return 7;
    }
    u8::from(mask & READ_BITS != 0) << 2
        | u8::from(mask & WRITE_BITS != 0) << 1
        | u8::from(mask & EXEC_BITS != 0)
}

/// The access mask that lists permissions `rwx`. Writing in a directory includes deleting
/// what is in it.
fn mask_of(perms: u8, directory: bool) -> u32 {
    if perms == 7 {
        return if directory { DIR_ALL } else { FILE_ALL };
    }
    let mut m = 0;
    for (bit, mask) in [(4, R_MASK), (2, W_MASK), (1, X_MASK)] {
        if perms & bit != 0 {
            m |= mask;
        }
    }
    if directory && perms & 2 != 0 {
        m |= DELETE_CHILD;
    }
    m
}

/// The access list a server that keeps POSIX ACLs stores.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PosixAcl {
    pub(crate) owner: Sid,
    pub(crate) group: Sid,
    owner_perms: u8,
    group_perms: u8,
    other_perms: u8,
    users: Vec<(Sid, u8)>,
    groups: Vec<(Sid, u8)>,
}

/// Why a list cannot be stored.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum StoreError {
    /// More named entries than are kept.
    TooMany,
}

impl PosixAcl {
    /// What the list reads as before anyone set it: the owner, group and other entries of the
    /// descriptor the object has.
    pub(crate) fn of(d: &Descriptor) -> Option<PosixAcl> {
        let owner = d.owner.clone()?;
        let group = d.group.clone()?;
        let perms = |sid: &Sid| {
            d.dacl
                .iter()
                .flatten()
                .filter(|a| a.kind == 0 && a.flags & 0x08 == 0 && a.sid == *sid)
                .fold(0, |p, a| p | bits(a.mask))
        };
        Some(PosixAcl {
            owner_perms: perms(&owner),
            group_perms: perms(&group),
            other_perms: perms(&everyone()),
            owner,
            group,
            users: Vec::new(),
            groups: Vec::new(),
        })
    }

    /// Replaces the list with what `dacl` says (`None`: a NULL DACL, everything for everyone).
    ///
    /// A list with an entry that denies after one that allows, or naming an identity of a
    /// domain that nothing knows, changes nothing. Other identities the server cannot map are
    /// dropped. What a deny entry takes away is taken out of the allow entries as the
    /// reference does it; the owner keeps what it had when no allow entry is left that names
    /// it, and can always read (a directory's owner can do everything).
    pub(crate) fn set(
        &mut self,
        p: &SecurityPersona,
        dacl: Option<&[Ace]>,
        directory: bool,
        limit: usize,
    ) -> Result<(), StoreError> {
        let Some(dacl) = dacl else {
            self.owner_perms = 7;
            self.group_perms = 7;
            self.other_perms = 7;
            self.users.clear();
            self.groups.clear();
            return Ok(());
        };
        if dacl.is_empty() && p.empty_dacl_keeps {
            return Ok(());
        }
        // An entry that names the Unix id of a known account speaks of the account.
        let dacl: Vec<Ace> = dacl
            .iter()
            .map(|a| Ace {
                sid: account_of(p, &a.sid).unwrap_or_else(|| a.sid.clone()),
                ..a.clone()
            })
            .collect();
        let dacl = dacl.as_slice();
        let all = everyone();
        let allow_first = dacl.iter().skip_while(|a| a.kind != 0).any(|a| a.kind != 0);
        let unknown_domain = dacl.iter().any(|a| {
            a.sid.domain() && a.sid != self.owner && a.sid != self.group && !mappable(p, &a.sid)
        });
        if allow_first || unknown_domain {
            return Ok(());
        }
        // Allowed and denied per mappable identity, in the order first seen.
        let mut seen: Vec<Entry> = Vec::new();
        for a in dacl {
            if a.sid != all && a.sid != self.owner && a.sid != self.group && !mappable(p, &a.sid) {
                continue;
            }
            let at = match seen.iter().position(|e| e.sid == a.sid) {
                Some(i) => i,
                None => {
                    if seen.len() >= limit {
                        return Err(StoreError::TooMany);
                    }
                    seen.push(Entry {
                        sid: a.sid.clone(),
                        allow: None,
                        deny: 0,
                    });
                    seen.len() - 1
                }
            };
            let Some(e) = seen.get_mut(at) else {
                continue;
            };
            if a.kind == 0 {
                e.allow = Some(e.allow.unwrap_or(0) | bits(a.mask));
            } else {
                e.deny |= bits(a.mask);
            }
        }
        resolve_denies(p, &mut seen);
        let entry = |sid: &Sid| seen.iter().find(|e| e.sid == *sid).and_then(|e| e.allow);
        let other = entry(&all).unwrap_or(0);
        let always = if directory { 7 } else { 4 };
        let owner = entry(&self.owner).unwrap_or(self.owner_perms) | always;
        let group = entry(&self.group).unwrap_or(other);
        let mut users = Vec::new();
        let mut groups = Vec::new();
        for e in &seen {
            let Some(perms) = e.allow else { continue };
            if e.sid == all || e.sid == self.owner || e.sid == self.group {
                continue;
            }
            if is_group(p, &e.sid) {
                groups.push((e.sid.clone(), perms));
            } else {
                users.push((e.sid.clone(), perms));
            }
        }
        groups.sort();
        self.owner_perms = owner;
        self.group_perms = group;
        self.other_perms = other;
        self.users = users;
        self.groups = groups;
        Ok(())
    }

    /// The descriptor the object then has, the entries in the order smbd lists them
    /// (`session3.json`, case `named_order`): the owner; then the list a POSIX ACL holds, read
    /// from its end — the named groups by falling gid with the owning group among them, the
    /// owning group again, the named users by falling uid with the owner among them — with
    /// every entry that gives nothing moved to the front; then everyone. The last
    /// sub-authority of a SID stands for its uid or gid.
    pub(crate) fn descriptor(&self, directory: bool) -> Vec<u8> {
        fn by_falling_id<'a>(named: &'a [(Sid, u8)], own: (&'a Sid, u8)) -> Vec<(&'a Sid, u8)> {
            let mut all: Vec<(&Sid, u8)> = named.iter().map(|(s, p)| (s, *p)).collect();
            all.push(own);
            all.sort_by_key(|(s, _)| std::cmp::Reverse(s.id()));
            all
        }
        let ace = |sid: &Sid, perms: u8| Ace {
            kind: 0,
            flags: 0,
            mask: mask_of(perms, directory),
            sid: sid.clone(),
        };
        let mut list = by_falling_id(&self.groups, (&self.group, self.group_perms));
        list.push((&self.group, self.group_perms));
        list.extend(by_falling_id(&self.users, (&self.owner, self.owner_perms)));
        let (mut nothing, something): (Vec<_>, Vec<_>) =
            list.into_iter().partition(|(_, p)| *p == 0);
        nothing.reverse();
        let mut aces = vec![ace(&self.owner, self.owner_perms)];
        aces.extend(nothing.into_iter().chain(something).map(|(s, p)| ace(s, p)));
        aces.push(ace(&everyone(), self.other_perms));
        build(&self.owner, &self.group, &aces)
    }

    /// What the entries of the listed descriptor allow `token`: all that any entry naming it
    /// gives, which may be more than the permissions below let it use.
    pub(crate) fn rights(&self, token: &Token, directory: bool) -> u32 {
        let own = [
            (&self.owner, self.owner_perms),
            (&self.group, self.group_perms),
        ];
        let named = self.users.iter().chain(&self.groups);
        let all = everyone();
        own.into_iter()
            .chain(named.map(|(s, p)| (s, *p)))
            .chain([(&all, self.other_perms)])
            .filter(|(s, _)| token.has(s))
            .fold(0, |m, (_, p)| m | mask_of(p, directory))
    }

    /// Whether the permissions let `token` write, by the POSIX rule: the owner entry, else a
    /// named user entry, else the groups that match, else other.
    pub(crate) fn may_write(&self, token: &Token) -> bool {
        let perms = if token.user.as_ref() == Some(&self.owner) {
            self.owner_perms
        } else if let Some((_, p)) = self
            .users
            .iter()
            .find(|(s, _)| token.user.as_ref() == Some(s))
        {
            *p
        } else {
            let mut matched = None;
            if token.groups.contains(&self.group) {
                matched = Some(self.group_perms);
            }
            for (s, p) in &self.groups {
                if token.groups.contains(s) {
                    matched = Some(matched.unwrap_or(0) | p);
                }
            }
            matched.unwrap_or(self.other_perms)
        };
        perms & 2 != 0
    }
}

/// The permissions a list sent by a client gives and takes from one identity.
struct Entry {
    sid: Sid,
    /// What entries that allow give; `None` when no entry that allows is left.
    allow: Option<u8>,
    /// What entries that deny take away (nothing: 0).
    deny: u8,
}

/// Takes the deny entries out of the allow entries (`session3.json`, cases `deny_*`).
fn resolve_denies(p: &SecurityPersona, seen: &mut [Entry]) {
    // Both for one identity: the allow entry loses the bits and the deny entry goes, unless
    // nothing is left, when the deny entry stays instead.
    for e in seen.iter_mut() {
        if e.deny != 0
            && let Some(allow) = e.allow
        {
            if allow & !e.deny != 0 {
                e.allow = Some(allow & !e.deny);
                e.deny = 0;
            } else {
                e.allow = None;
            }
        }
    }
    // Everyone's denial reaches every allow entry; a denial of all removes them.
    let all = everyone();
    if let Some(i) = seen.iter().position(|e| e.sid == all && e.deny != 0) {
        let deny = seen.get(i).map_or(0, |e| e.deny);
        for e in seen.iter_mut() {
            e.allow = e.allow.and_then(|a| (deny != 7).then_some(a & !deny));
        }
        if let Some(e) = seen.get_mut(i) {
            e.allow = Some(0);
            e.deny = 0;
        }
    }
    let everyone_has = seen.iter().find(|e| e.sid == all).and_then(|e| e.allow);
    // A user that is only denied gets what everyone and its groups are allowed, less that.
    for i in 0..seen.len() {
        let Some(e) = seen.get(i) else { continue };
        if e.deny == 0 || is_group(p, &e.sid) {
            continue;
        }
        let groups = groups_of(p, &e.sid);
        let gets = seen
            .iter()
            .filter(|g| groups.contains(&g.sid))
            .filter_map(|g| g.allow)
            .fold(everyone_has.unwrap_or(0), |a, b| a | b);
        if let Some(e) = seen.get_mut(i) {
            e.allow = Some(gets & !e.deny);
            e.deny = 0;
        }
    }
    // A group that is only denied gets what everyone is allowed, less that, and its members
    // lose those bits from the entries that name them.
    for i in 0..seen.len() {
        let Some((sid, deny)) = seen.get(i).map(|e| (e.sid.clone(), e.deny)) else {
            continue;
        };
        if deny == 0 {
            continue;
        }
        for e in seen.iter_mut() {
            if !is_group(p, &e.sid) && groups_of(p, &e.sid).contains(&sid) {
                e.allow = e.allow.map(|a| a & !deny);
            }
        }
        if let Some(e) = seen.get_mut(i) {
            e.allow = Some(everyone_has.unwrap_or(0) & !deny);
            e.deny = 0;
        }
    }
}

/// The groups the persona puts the account `sid` in.
fn groups_of(p: &SecurityPersona, sid: &Sid) -> Vec<Sid> {
    p.accounts
        .values()
        .filter(|a| Sid::parse_text(&a.sid).as_ref() == Some(sid))
        .flat_map(|a| a.groups.iter().filter_map(|g| Sid::parse_text(g)))
        .collect()
}

/// The SID of the account whose Unix id the `S-1-22-1-<uid>` `sid` names.
fn account_of(p: &SecurityPersona, sid: &Sid) -> Option<Sid> {
    if sid.unix() != Some(false) {
        return None;
    }
    let account = p.accounts.values().find(|a| a.uid == Some(sid.id()))?;
    Sid::parse_text(&account.sid)
}

fn mappable(p: &SecurityPersona, sid: &Sid) -> bool {
    sid.unix().is_some()
        || p.accounts.values().any(|a| {
            Sid::parse_text(&a.sid).as_ref() == Some(sid)
                || a.groups
                    .iter()
                    .any(|g| Sid::parse_text(g).as_ref() == Some(sid))
        })
}

fn is_group(p: &SecurityPersona, sid: &Sid) -> bool {
    sid.unix() == Some(true)
        || p.accounts.values().any(|a| {
            a.groups
                .iter()
                .any(|g| Sid::parse_text(g).as_ref() == Some(sid))
        })
}

/// What a change of owner or group of `current` to `new` is answered with: the owner of an
/// object cannot be changed by a user without privileges, and only to what it already is; the
/// group only within the groups the user is in.
pub(crate) enum Change {
    /// Nothing to change.
    Same,
    /// Another account or group, which a user without privileges may not give.
    Denied,
    /// Not an identity that could own or group an object.
    Invalid,
}

pub(crate) fn owner_change(p: &SecurityPersona, current: &Sid, new: &Sid) -> Change {
    if new == current {
        Change::Same
    } else if sid_is_account(p, new) {
        Change::Denied
    } else {
        Change::Invalid
    }
}

pub(crate) fn group_change(p: &SecurityPersona, current: &Sid, token: &Token, new: &Sid) -> Change {
    if new == current || token.groups.contains(new) {
        Change::Same
    } else if new.unix() == Some(true) || is_group(p, new) {
        Change::Denied
    } else {
        Change::Invalid
    }
}

fn sid_is_account(p: &SecurityPersona, sid: &Sid) -> bool {
    sid.unix() == Some(false)
        || p.accounts
            .values()
            .any(|a| Sid::parse_text(&a.sid).as_ref() == Some(sid))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::persona::SecurityAccount;
    use proptest::prelude::*;

    fn persona() -> SecurityPersona {
        let account = |rid: u32, group: u32| SecurityAccount {
            sid: format!("S-1-5-21-1-2-3-{rid}"),
            groups: vec![format!("S-1-22-2-{group}")],
            uid: Some(rid),
        };
        SecurityPersona {
            accounts: [
                ("jsmith".to_string(), account(1000, 1000)),
                ("mlopez".to_string(), account(1001, 1001)),
            ]
            .into(),
            create_descriptor_invalid_status: None,
            malformed_descriptor_status: 0xC000_0023,
            invalid_owner_status: 0xC000_005A,
            directory_read_attributes: true,
            read_only_share_strips: 0x0013_0156,
            read_only_attribute_strips: 0x0013_0116,
            empty_dacl_keeps: false,
        }
    }

    fn sid(s: &str) -> Sid {
        Sid::parse_text(s).unwrap()
    }

    fn allow(mask: u32, s: &Sid) -> Ace {
        Ace {
            kind: 0,
            flags: 0,
            mask,
            sid: s.clone(),
        }
    }

    fn start() -> (PosixAcl, Sid, Sid) {
        let owner = sid("S-1-5-21-1-2-3-1000");
        let group = sid("S-1-22-2-1000");
        let d = parse(&build(
            &owner,
            &group,
            &[
                allow(0x001E_01FF, &owner),
                allow(0x0012_0089, &group),
                allow(0x0012_0089, &everyone()),
            ],
        ))
        .unwrap();
        (PosixAcl::of(&d).unwrap(), owner, group)
    }

    fn masks(acl: &PosixAcl) -> Vec<(u32, Sid)> {
        parse(&acl.descriptor(false))
            .unwrap()
            .dacl
            .unwrap()
            .into_iter()
            .map(|a| (a.mask, a.sid))
            .collect()
    }

    #[test]
    fn an_empty_list_keeps_and_unix_ids_name_their_accounts() {
        let mut p = persona();
        let (mut acl, owner, _) = start();
        let before = masks(&acl);
        p.empty_dacl_keeps = true;
        acl.set(&p, Some(&[]), false, 64).unwrap();
        assert_eq!(masks(&acl), before);
        let other = allow(0x0012_00A9, &sid("S-1-22-1-1001"));
        acl.set(&p, Some(&[allow(FILE_ALL, &owner), other]), false, 64)
            .unwrap();
        let named = sid("S-1-5-21-1-2-3-1001");
        assert!(masks(&acl).iter().any(|(_, s)| *s == named));
        assert!(masks(&acl).iter().all(|(_, s)| s.unix() != Some(false)));
    }

    #[test]
    fn a_list_is_mapped_as_smbd_maps_it() {
        let p = persona();
        let (mut acl, owner, group) = start();
        acl.set(&p, Some(&[allow(FILE_ALL, &owner)]), false, 64)
            .unwrap();
        assert_eq!(
            masks(&acl),
            [
                (FILE_ALL, owner.clone()),
                (0, group.clone()),
                (0, group.clone()),
                (FILE_ALL, owner.clone()),
                (0, everyone()),
            ]
        );
        // Everyone alone: the owner keeps what it had, the group takes what everyone has.
        acl.set(&p, Some(&[allow(FILE_ALL, &everyone())]), false, 64)
            .unwrap();
        assert_eq!(masks(&acl).first(), Some(&(FILE_ALL, owner.clone())));
        assert_eq!(masks(&acl).last(), Some(&(FILE_ALL, everyone())));
        // An empty list leaves the owner reading.
        acl.set(&p, Some(&[]), false, 64).unwrap();
        assert_eq!(masks(&acl).first(), Some(&(FILE_ALL, owner.clone())));
        assert_eq!(masks(&acl).last(), Some(&(0, everyone())));
    }

    #[test]
    fn unknown_identities_are_dropped_and_named_ones_kept_in_order() {
        let p = persona();
        let (mut acl, owner, group) = start();
        let other = sid("S-1-5-21-1-2-3-1001");
        let stranger = sid("S-1-5-32-545");
        acl.set(
            &p,
            Some(&[
                allow(0x0012_0089, &stranger),
                allow(FILE_ALL, &other),
                allow(FILE_ALL, &owner),
            ]),
            false,
            64,
        )
        .unwrap();
        let sids: Vec<Sid> = masks(&acl).into_iter().map(|(_, s)| s).collect();
        assert_eq!(
            sids,
            [
                owner.clone(),
                group.clone(),
                group,
                other,
                owner,
                everyone()
            ]
        );
    }

    fn deny(mask: u32, s: &Sid) -> Ace {
        Ace {
            kind: 1,
            ..allow(mask, s)
        }
    }

    /// The permissions `rwx` of owner, group, everyone.
    fn perms(acl: &PosixAcl) -> [u8; 3] {
        [acl.owner_perms, acl.group_perms, acl.other_perms]
    }

    // Each row is a case of `session3.json` `deny_*`: what was sent over a list that gave
    // the owner everything, and what the reference then held.
    #[test]
    fn deny_entries_are_taken_out_of_the_allow_entries() {
        let p = persona();
        let (acl, owner, group) = start();
        let (o, g, e) = (owner, group, everyone());
        let other = sid("S-1-5-21-1-2-3-1001");
        let w = 0x0012_0116;
        let r = 0x0012_0089;
        let x = 0x0012_00A0;
        let f = 0x001F_01FF;
        for (name, list, want) in [
            // `smbcacls -a 'ACL:Everyone:DENIED/0x0/W'` does not lock the owner out.
            (
                "w_o_e",
                vec![deny(w, &e), allow(f, &o), allow(f, &e)],
                [7, 5, 5],
            ),
            // Attribute rights in a deny of read or execute do not take the other away.
            (
                "e_x_all",
                vec![deny(x, &e), allow(f, &o), allow(f, &g), allow(f, &e)],
                [7, 7, 6],
            ),
            ("e_r_e", vec![deny(r, &e), allow(f, &e)], [7, 3, 3]),
            (
                "e_all",
                vec![deny(f, &e), allow(f, &o), allow(f, &g), allow(f, &e)],
                [7, 0, 0],
            ),
            ("o_w_e_r", vec![deny(w, &o), allow(r, &e)], [4, 4, 4]),
            (
                "o_w_g_x_e",
                vec![deny(w, &o), deny(x, &g), allow(f, &e)],
                [4, 6, 7],
            ),
            ("g_w_e", vec![deny(w, &g), allow(f, &e)], [7, 5, 7]),
            (
                "g_all_g_all",
                vec![deny(f, &g), allow(f, &g), allow(f, &o)],
                [4, 0, 0],
            ),
            (
                "allow_first",
                vec![allow(f, &o), deny(w, &o), allow(f, &e)],
                [7, 4, 4],
            ),
            (
                "stranger",
                vec![deny(w, &sid("S-1-5-21-9-9-9-500")), allow(f, &e)],
                [7, 4, 4],
            ),
        ] {
            let mut acl = acl.clone();
            acl.set(&p, Some(&list), false, 64).unwrap();
            assert_eq!(perms(&acl), want, "{name}");
        }
        // A denied user is listed with what it would have had, less that.
        let mut named = acl.clone();
        named
            .set(
                &p,
                Some(&[deny(x, &other), allow(f, &g), allow(r, &e)]),
                false,
                64,
            )
            .unwrap();
        assert_eq!(named.users, [(other, 4)]);
    }

    // What the entries allow may be more than the permissions let a user write.
    #[test]
    fn writing_follows_the_permissions_and_the_maximal_access_the_entries() {
        let p = persona();
        let (mut acl, owner, _) = start();
        acl.set(
            &p,
            Some(&[allow(0x0012_00A9, &owner), allow(FILE_ALL, &everyone())]),
            false,
            64,
        )
        .unwrap();
        let t = token(&p, Some("jsmith"));
        assert_eq!(acl.rights(&t, false), FILE_ALL);
        assert!(!acl.may_write(&t));
    }

    #[test]
    fn descriptors_that_end_early_are_short_and_wrong_ones_invalid() {
        let (acl, ..) = start();
        let good = acl.descriptor(false);
        assert_eq!(parse(&[]), Err(ParseError::Invalid));
        for cut in [4, 19, 20, 24, good.len() - 1] {
            assert_eq!(parse(&good[..cut]), Err(ParseError::Short), "{cut}");
        }
        let mut bad_sid = good.clone();
        bad_sid[21] = 32;
        assert_eq!(parse(&bad_sid), Err(ParseError::Invalid));
    }

    #[test]
    fn the_owner_reads_what_the_entries_allow() {
        let p = persona();
        let (mut acl, owner, _) = start();
        acl.set(&p, Some(&[allow(0x0012_0089, &owner)]), false, 64)
            .unwrap();
        let t = token(&p, Some("JSmith"));
        assert_eq!(acl.rights(&t, false), R_MASK);
        assert_eq!(acl.rights(&token(&p, Some("nobody")), false), 0);
    }

    proptest! {
        #[test]
        fn parsing_never_panics(data in proptest::collection::vec(any::<u8>(), 0..200)) {
            if let Ok(d) = parse(&data) {
                let _ = allowed(&d, &token(&persona(), Some("jsmith")));
                if let Some(mut acl) = PosixAcl::of(&d) {
                    let _ = acl.set(&persona(), d.dacl.as_deref(), false, 16);
                    let _ = acl.rights(&token(&persona(), Some("jsmith")), false);
                    let _ = acl.descriptor(false);
                }
            }
        }
    }
}
