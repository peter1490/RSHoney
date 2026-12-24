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
        }
    }
}
