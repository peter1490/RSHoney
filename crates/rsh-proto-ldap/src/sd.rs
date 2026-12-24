//! Active Directory's SD flags control (1.2.840.113556.1.4.801): a self-relative security
//! descriptor (MS-DTYP 2.4.6) is cut to the parts the control's flags name.
//!
//! The layout of the answer (header, owner, group, SACL, DACL, and which control bits stay)
//! is the one the Samba AD DC 4.22 reference sends: see the captured fixtures. The parts are
//! copied as stored; nothing inside them is interpreted.

const OWNER: u32 = 1;
const GROUP: u32 = 2;
const DACL: u32 = 4;
const SACL: u32 = 8;

const SELF_RELATIVE: u16 = 0x8000;
/// Control bits that belong to the owner part.
const OWNER_BITS: u16 = 0x0001;
const GROUP_BITS: u16 = 0x0002;
/// DACL present, defaulted, inherit request, auto inherited, protected.
const DACL_BITS: u16 = 0x0004 | 0x0008 | 0x0100 | 0x0400 | 0x1000;
/// SACL present, defaulted, inherit request, auto inherited, protected.
const SACL_BITS: u16 = 0x0010 | 0x0020 | 0x0200 | 0x0800 | 0x2000;

const HEADER: usize = 20;

fn le16(b: &[u8], at: usize) -> Option<u16> {
    let v = b.get(at..at.checked_add(2)?)?;
    Some(u16::from_le_bytes(v.try_into().ok()?))
}

fn le32(b: &[u8], at: usize) -> Option<u32> {
    let v = b.get(at..at.checked_add(4)?)?;
    Some(u32::from_le_bytes(v.try_into().ok()?))
}

/// The SID at `at`, its length from its sub-authority count.
fn sid(sd: &[u8], at: usize) -> Option<&[u8]> {
    let count = usize::from(*sd.get(at.checked_add(1)?)?);
    sd.get(at..at.checked_add(8 + 4 * count)?)
}

/// The ACL at `at`, its length from its size field.
fn acl(sd: &[u8], at: usize) -> Option<&[u8]> {
    let size = usize::from(le16(sd, at.checked_add(2)?)?);
    sd.get(at..at.checked_add(size)?)
}

/// `sd` with the parts `flags` names (of which the SACL only for a `privileged` requester).
/// `None` when there is nothing to send: no part is named, the SACL is asked for without the
/// privilege, or `sd` is not a self-relative security descriptor.
pub(crate) fn select(sd: &[u8], flags: u32, privileged: bool) -> Option<Vec<u8>> {
    if flags & (OWNER | GROUP | DACL | SACL) == 0 || (flags & SACL != 0 && !privileged) {
        return None;
    }
    let control = le16(sd, 2)?;
    if *sd.first()? != 1 || control & SELF_RELATIVE == 0 {
        return None;
    }
    // Offset fields are owner, group, SACL, DACL; the parts follow the header in that order.
    let parts: [(u32, u16, usize); 4] = [
        (OWNER, OWNER_BITS, 4),
        (GROUP, GROUP_BITS, 8),
        (SACL, SACL_BITS, 12),
        (DACL, DACL_BITS, 16),
    ];
    let mut kept = SELF_RELATIVE;
    let mut offsets = [0u32; 4];
    let mut body = Vec::new();
    for (i, (flag, bits, field)) in parts.into_iter().enumerate() {
        if flags & flag == 0 {
            continue;
        }
        kept |= control & bits;
        let at = usize::try_from(le32(sd, field)?).ok()?;
        if at == 0 {
            continue;
        }
        let part = if flag == OWNER || flag == GROUP {
            sid(sd, at)?
        } else {
            acl(sd, at)?
        };
        *offsets.get_mut(i)? = u32::try_from(HEADER.checked_add(body.len())?).ok()?;
        body.extend_from_slice(part);
    }
    let mut out = Vec::with_capacity(HEADER + body.len());
    out.extend_from_slice(&[1, *sd.get(1)?]);
    out.extend_from_slice(&kept.to_le_bytes());
    for o in offsets {
        out.extend_from_slice(&o.to_le_bytes());
    }
    out.extend(body);
    Some(out)
}

/// The control bit that keeps a DACL from inheriting.
const DACL_PROTECTED: u16 = 0x1000;
/// The control bit of a DACL whose inherited entries the server computed.
const DACL_AUTO_INHERITED: u16 = 0x0400;
/// The ACE flag of an inherited entry.
const INHERITED_ACE: u8 = 0x10;

/// A self-relative descriptor taken apart; every part lies inside the input.
struct Parts<'a> {
    control: u16,
    owner: Option<&'a [u8]>,
    group: Option<&'a [u8]>,
    sacl: Option<&'a [u8]>,
    dacl: Option<&'a [u8]>,
}

/// The entries of an ACL, or `None` when one does not fit.
fn entries(acl: &[u8]) -> Option<Vec<&[u8]>> {
    let count = le16(acl, 4)?;
    let mut at = 8usize;
    let mut out = Vec::new();
    for _ in 0..count {
        let size = usize::from(le16(acl, at.checked_add(2)?)?);
        if size < 4 {
            return None;
        }
        let end = at.checked_add(size)?;
        out.push(acl.get(at..end)?);
        at = end;
    }
    Some(out)
}

fn parts(sd: &[u8]) -> Option<Parts<'_>> {
    let control = le16(sd, 2)?;
    if sd.len() < HEADER || *sd.first()? != 1 || control & SELF_RELATIVE == 0 {
        return None;
    }
    let part = |field: usize, list: bool| -> Option<Option<&[u8]>> {
        let at = usize::try_from(le32(sd, field)?).ok()?;
        if at == 0 {
            return Some(None);
        }
        if list {
            let found = acl(sd, at)?;
            entries(found)?;
            Some(Some(found))
        } else {
            sid(sd, at).map(Some)
        }
    };
    Some(Parts {
        control,
        owner: part(4, false)?,
        group: part(8, false)?,
        sacl: part(12, true)?,
        dacl: part(16, true)?,
    })
}

/// Whether `sd` is a self-relative security descriptor with all its parts inside it.
pub(crate) fn is_descriptor(sd: &[u8]) -> bool {
    parts(sd).is_some()
}

/// The ACL of `explicit`'s entries that are not inherited followed by the inherited entries
/// of `stored`.
fn inherit(explicit: &[u8], stored: Option<&[u8]>) -> Option<Vec<u8>> {
    let inherited = |a: &&[u8]| a.get(1).is_some_and(|f| f & INHERITED_ACE != 0);
    let mut aces: Vec<&[u8]> = entries(explicit)?;
    aces.retain(|a| !inherited(a));
    if let Some(stored) = stored {
        aces.extend(entries(stored)?.into_iter().filter(inherited));
    }
    let body: usize = aces.iter().map(|a| a.len()).sum();
    let size = u16::try_from(body.checked_add(8)?).ok()?;
    let count = u16::try_from(aces.len()).ok()?;
    let mut out = vec![*explicit.first()?, 0];
    out.extend_from_slice(&size.to_le_bytes());
    out.extend_from_slice(&count.to_le_bytes());
    out.extend_from_slice(&[0, 0]);
    for a in aces {
        out.extend_from_slice(a);
    }
    Some(out)
}

/// The descriptor held after `new` is written over `stored` with the parts `flags` names;
/// an unprotected DACL inherits the inherited entries of `parent_given` (what the object had
/// from the directory). `None` when `new` is not a descriptor or the result does not fit the
/// format.
pub(crate) fn written(
    stored: Option<&[u8]>,
    parent_given: Option<&[u8]>,
    new: &[u8],
    flags: u32,
) -> Option<Vec<u8>> {
    let given = parent_given.and_then(parts).and_then(|p| p.dacl);
    let new = parts(new)?;
    let old = stored.and_then(parts);
    let old = old.as_ref();
    let mut control = SELF_RELATIVE;
    let takes = |flag: u32, part: Option<&[u8]>| flags & flag != 0 && part.is_some();
    let mut plain = |flag: u32, bits: u16, sent: Option<&[u8]>, held: Option<&[u8]>| {
        if takes(flag, sent) {
            control |= new.control & bits;
            sent.map(<[u8]>::to_vec)
        } else {
            control |= old.map_or(0, |o| o.control & bits);
            held.map(<[u8]>::to_vec)
        }
    };
    let owner = plain(OWNER, OWNER_BITS, new.owner, old.and_then(|o| o.owner));
    let group = plain(GROUP, GROUP_BITS, new.group, old.and_then(|o| o.group));
    let sacl = plain(SACL, SACL_BITS, new.sacl, old.and_then(|o| o.sacl));
    let held = old.and_then(|o| o.dacl);
    let dacl = if takes(DACL, new.dacl) {
        control |= new.control & DACL_BITS;
        let sent = new.dacl?;
        if new.control & DACL_PROTECTED != 0 {
            Some(sent.to_vec())
        } else {
            control |= DACL_AUTO_INHERITED;
            Some(inherit(sent, given.or(held))?)
        }
    } else {
        control |= old.map_or(0, |o| o.control & DACL_BITS);
        held.map(<[u8]>::to_vec)
    };
    let mut offsets = [0u32; 4];
    let mut body = Vec::new();
    for (offset, part) in offsets.iter_mut().zip([owner, group, sacl, dacl]) {
        if let Some(part) = part {
            *offset = u32::try_from(HEADER.checked_add(body.len())?).ok()?;
            body.extend(part);
        }
    }
    let mut out = vec![1, 0];
    out.extend_from_slice(&control.to_le_bytes());
    for o in offsets {
        out.extend_from_slice(&o.to_le_bytes());
    }
    out.extend(body);
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    proptest! {
        #[test]
        fn any_bytes_are_cut_without_a_panic(
            mut b in proptest::collection::vec(any::<u8>(), 0..200),
            flags in any::<u32>(),
            privileged in any::<bool>(),
            header in any::<bool>(),
        ) {
            if header && b.len() >= 4 {
                b[0] = 1;
                b[3] |= 0x80;
            }
            if let Some(out) = select(&b, flags, privileged) {
                // Never more than the header and four parts of the input.
                prop_assert!(out.len() <= HEADER + 4 * b.len());
            }
            if let Some(out) = written(Some(&b), Some(&b), &b, flags) {
                prop_assert!(out.len() <= HEADER + 8 * b.len() + 8);
                prop_assert!(is_descriptor(&out));
            }
        }
    }
}
