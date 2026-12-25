//! File, directory and volume information classes (MS-FSCC section 2.4 and 2.5).

use crate::fs::{FileMeta, StreamInfo};
use crate::persona::{AlternateNamePersona, VolumePersona};
use crate::shortname::alternate_name;
use crate::wire::{Put, filetime_from_unix, utf16le};

/// File information classes served.
pub(crate) mod file_class {
    pub(crate) const DIRECTORY: u8 = 1;
    pub(crate) const FULL_DIRECTORY: u8 = 2;
    pub(crate) const BOTH_DIRECTORY: u8 = 3;
    pub(crate) const BASIC: u8 = 4;
    pub(crate) const STANDARD: u8 = 5;
    pub(crate) const INTERNAL: u8 = 6;
    pub(crate) const EA: u8 = 7;
    pub(crate) const ACCESS: u8 = 8;
    pub(crate) const NAME: u8 = 9;
    pub(crate) const RENAME: u8 = 10;
    pub(crate) const LINK: u8 = 11;
    pub(crate) const NAMES: u8 = 12;
    pub(crate) const DISPOSITION: u8 = 13;
    pub(crate) const POSITION: u8 = 14;
    pub(crate) const FULL_EA: u8 = 15;
    pub(crate) const MODE: u8 = 16;
    pub(crate) const ALIGNMENT: u8 = 17;
    pub(crate) const ALL: u8 = 18;
    pub(crate) const ALLOCATION: u8 = 19;
    pub(crate) const END_OF_FILE: u8 = 20;
    pub(crate) const ALTERNATE_NAME: u8 = 21;
    pub(crate) const STREAM: u8 = 22;
    pub(crate) const COMPRESSION: u8 = 28;
    pub(crate) const NETWORK_OPEN: u8 = 34;
    pub(crate) const ATTRIBUTE_TAG: u8 = 35;
    pub(crate) const ID_BOTH_DIRECTORY: u8 = 37;
    pub(crate) const ID_FULL_DIRECTORY: u8 = 38;
    pub(crate) const DISPOSITION_EX: u8 = 64;
    pub(crate) const RENAME_EX: u8 = 65;
}

/// File-system information classes served.
pub(crate) mod fs_class {
    pub(crate) const VOLUME: u8 = 1;
    pub(crate) const LABEL: u8 = 2;
    pub(crate) const SIZE: u8 = 3;
    pub(crate) const DEVICE: u8 = 4;
    pub(crate) const ATTRIBUTE: u8 = 5;
    pub(crate) const FULL_SIZE: u8 = 7;
    pub(crate) const OBJECT_ID: u8 = 8;
    pub(crate) const SECTOR_SIZE: u8 = 11;
}

/// Fixed length of an entry of each directory class, `None` when the class is not served.
pub(crate) fn dir_entry_fixed_len(class: u8) -> Option<usize> {
    match class {
        file_class::DIRECTORY => Some(64),
        file_class::FULL_DIRECTORY => Some(68),
        file_class::BOTH_DIRECTORY => Some(94),
        file_class::NAMES => Some(12),
        file_class::ID_BOTH_DIRECTORY => Some(104),
        file_class::ID_FULL_DIRECTORY => Some(80),
        _ => None,
    }
}

/// One directory entry of class `class`, without `NextEntryOffset` patching.
pub(crate) fn dir_entry(class: u8, m: &FileMeta, name: &str, file_index: u32) -> Vec<u8> {
    let name16 = utf16le(name);
    let name_len = u32::try_from(name16.len()).unwrap_or(0);
    let mut b = Vec::with_capacity(104 + name16.len());
    b.put_u32(0);
    b.put_u32(file_index);
    if class == file_class::NAMES {
        b.put_u32(name_len);
        b.put_slice(&name16);
        return b;
    }
    b.put_u64(m.creation_time);
    b.put_u64(m.last_access_time);
    b.put_u64(m.last_write_time);
    b.put_u64(m.change_time);
    b.put_u64(m.size);
    b.put_u64(m.allocation_size);
    b.put_u32(m.attributes);
    b.put_u32(name_len);
    match class {
        file_class::DIRECTORY => {}
        file_class::FULL_DIRECTORY => b.put_u32(m.ea_size),
        file_class::ID_FULL_DIRECTORY => {
            b.put_u32(m.ea_size);
            b.put_u32(0);
            b.put_u64(m.file_id);
        }
        file_class::BOTH_DIRECTORY | file_class::ID_BOTH_DIRECTORY => {
            b.put_u32(m.ea_size);
            let short = m.short_name.as_deref().map(utf16le).unwrap_or_default();
            let short = &short[..short.len().min(24)];
            b.put_u8(u8::try_from(short.len()).unwrap_or(0));
            b.put_u8(0);
            let mut field = [0u8; 24];
            field[..short.len()].copy_from_slice(short);
            b.put_slice(&field);
            if class == file_class::ID_BOTH_DIRECTORY {
                b.put_u16(0);
                b.put_u64(m.file_id);
            }
        }
        _ => {}
    }
    b.put_slice(&name16);
    b
}

/// Context for file information queries.
pub(crate) struct FileInfoCtx<'a> {
    pub(crate) meta: &'a FileMeta,
    /// Path from the share root with a leading backslash.
    pub(crate) full_name: &'a str,
    pub(crate) granted_access: u32,
    pub(crate) mode: u32,
    pub(crate) alignment: u32,
    pub(crate) stream_name: &'a str,
    /// Named alternate data streams, for `FILE_STREAM_INFORMATION`.
    pub(crate) streams: &'a [StreamInfo],
    pub(crate) delete_pending: bool,
    /// The number of names of the file.
    pub(crate) links: u32,
    /// Persona `files.alternate_name`.
    pub(crate) alternate_name: Option<&'a AlternateNamePersona>,
    /// The handle is the root directory of the share.
    pub(crate) is_root: bool,
    /// The open's file position.
    pub(crate) position: u64,
}

fn basic(b: &mut Vec<u8>, m: &FileMeta) {
    b.put_u64(m.creation_time);
    b.put_u64(m.last_access_time);
    b.put_u64(m.last_write_time);
    b.put_u64(m.change_time);
    b.put_u32(m.attributes);
    b.put_u32(0);
}

fn standard(b: &mut Vec<u8>, c: &FileInfoCtx<'_>) {
    let m = c.meta;
    b.put_u64(m.allocation_size);
    b.put_u64(m.size);
    b.put_u32(c.links);
    b.put_u8(u8::from(c.delete_pending));
    b.put_u8(u8::from(m.is_directory));
    b.put_u16(0);
}

/// Encoded file information of class `class`, with the shortest output buffer the class accepts
/// (a shorter one is `STATUS_INFO_LENGTH_MISMATCH`), or `None` when the class is not served.
///
/// The minimum is the size of the C structure, so it counts the first name character and the
/// padding to its 8-byte alignment (MS-FSA 2.1.5.12; Samba's `smb2.getinfo` buffer checks,
/// which it also runs against Windows).
pub(crate) fn file_info(class: u8, c: &FileInfoCtx<'_>) -> Option<(Vec<u8>, usize)> {
    let m = c.meta;
    let mut b = Vec::with_capacity(128);
    let fixed = match class {
        file_class::BASIC => {
            basic(&mut b, m);
            40
        }
        file_class::STANDARD => {
            standard(&mut b, c);
            24
        }
        file_class::INTERNAL => {
            b.put_u64(m.file_id);
            8
        }
        file_class::EA => {
            b.put_u32(m.ea_size);
            4
        }
        file_class::ACCESS => {
            b.put_u32(c.granted_access);
            4
        }
        file_class::NAME => {
            let n = utf16le(c.full_name);
            b.put_u32(u32::try_from(n.len()).unwrap_or(0));
            b.put_slice(&n);
            8
        }
        file_class::DISPOSITION => {
            b.put_u8(u8::from(c.delete_pending));
            1
        }
        file_class::ALLOCATION => {
            b.put_u64(m.allocation_size);
            8
        }
        file_class::END_OF_FILE => {
            b.put_u64(m.size);
            8
        }
        file_class::POSITION => {
            b.put_u64(c.position);
            8
        }
        file_class::MODE => {
            b.put_u32(c.mode);
            4
        }
        file_class::ALIGNMENT => {
            b.put_u32(c.alignment);
            4
        }
        file_class::ALL => {
            basic(&mut b, m);
            standard(&mut b, c);
            b.put_u64(m.file_id);
            b.put_u32(m.ea_size);
            b.put_u32(c.granted_access);
            b.put_u64(c.position);
            b.put_u32(c.mode);
            b.put_u32(c.alignment);
            let n = utf16le(c.full_name);
            b.put_u32(u32::try_from(n.len()).unwrap_or(0));
            b.put_slice(&n);
            104
        }
        file_class::ALTERNATE_NAME => {
            let n = match (m.short_name.as_deref(), c.alternate_name) {
                (Some(s), _) => utf16le(s),
                (None, Some(a)) => utf16le(&alternate_name(a, &m.name, c.is_root)),
                (None, None) => utf16le(&m.name),
            };
            b.put_u32(u32::try_from(n.len()).unwrap_or(0));
            b.put_slice(&n);
            8
        }
        file_class::STREAM => {
            // The unnamed stream (files only), then the named ones: entries 8 bytes aligned.
            let unnamed =
                (!m.is_directory).then(|| (utf16le(c.stream_name), m.size, m.allocation_size));
            let named = c.streams.iter().map(|s| {
                let name = utf16le(&format!(":{}:$DATA", s.name));
                (name, s.size, s.allocation_size)
            });
            let mut entries = unnamed.into_iter().chain(named).peekable();
            while let Some((name, size, allocation)) = entries.next() {
                let start = b.len();
                b.put_u32(0);
                b.put_u32(u32::try_from(name.len()).unwrap_or(0));
                b.put_u64(size);
                b.put_u64(allocation);
                b.put_slice(&name);
                if entries.peek().is_some() {
                    b.resize(b.len().next_multiple_of(8), 0);
                    let next = u32::try_from(b.len().saturating_sub(start)).unwrap_or(0);
                    if let Some(field) = b.get_mut(start..start.saturating_add(4)) {
                        field.copy_from_slice(&next.to_le_bytes());
                    }
                }
            }
            32
        }
        file_class::COMPRESSION => {
            b.put_u64(m.size);
            b.put_u16(0);
            b.put_u8(0);
            b.put_u8(0);
            b.put_u8(0);
            b.put_slice(&[0, 0, 0]);
            16
        }
        file_class::NETWORK_OPEN => {
            b.put_u64(m.creation_time);
            b.put_u64(m.last_access_time);
            b.put_u64(m.last_write_time);
            b.put_u64(m.change_time);
            b.put_u64(m.allocation_size);
            b.put_u64(m.size);
            b.put_u32(m.attributes);
            b.put_u32(0);
            56
        }
        file_class::ATTRIBUTE_TAG => {
            b.put_u32(m.attributes);
            b.put_u32(0);
            8
        }
        _ => return None,
    };
    Some((b, fixed))
}

/// Length of the whole entries of a `FILE_STREAM_INFORMATION` list that fit in `max` bytes.
/// The last entry kept still names the one after it, as the list was built.
pub(crate) fn whole_streams(list: &[u8], max: usize) -> usize {
    let mut kept = 0usize;
    let mut at = 0usize;
    loop {
        let (Some(next), Some(name)) = (
            crate::wire::le_u32(list, at),
            crate::wire::le_u32(list, at.saturating_add(4)),
        ) else {
            return kept;
        };
        let end = at.saturating_add(24).saturating_add(name as usize);
        if end > max {
            return kept;
        }
        kept = end;
        if next == 0 {
            return kept;
        }
        at = at.saturating_add(next as usize);
    }
}

/// Encoded file-system information of class `class`, with the shortest output buffer the class
/// accepts (see [`file_info`]), or `None` when the class is not served.
pub(crate) fn fs_info(class: u8, v: &VolumePersona, share: &str) -> Option<(Vec<u8>, usize)> {
    let mut b = Vec::with_capacity(64);
    let fixed = match class {
        fs_class::LABEL => {
            let label = v.label_for(share);
            b.put_u32(u32::try_from(label.len()).unwrap_or(0));
            b.put_slice(label.as_bytes());
            0
        }
        fs_class::VOLUME => {
            let label = utf16le(&v.label_for(share));
            b.put_u64(filetime_from_unix(v.creation_time_unix_secs));
            b.put_u32(v.serial_number);
            b.put_u32(u32::try_from(label.len()).unwrap_or(0));
            b.put_u8(u8::from(v.supports_objects));
            b.put_u8(0);
            b.put_slice(&label);
            24
        }
        fs_class::SIZE => {
            b.put_u64(v.total_allocation_units);
            b.put_u64(v.available_allocation_units);
            b.put_u32(v.sectors_per_allocation_unit);
            b.put_u32(v.bytes_per_sector);
            24
        }
        fs_class::DEVICE => {
            b.put_u32(v.device_type);
            b.put_u32(v.device_characteristics);
            8
        }
        fs_class::ATTRIBUTE => {
            let name = utf16le(&v.fs_name);
            b.put_u32(v.fs_attributes);
            b.put_u32(v.max_component_name_length);
            b.put_u32(u32::try_from(name.len()).unwrap_or(0));
            b.put_slice(&name);
            16
        }
        fs_class::FULL_SIZE => {
            b.put_u64(v.total_allocation_units);
            b.put_u64(v.available_allocation_units);
            b.put_u64(v.available_allocation_units);
            b.put_u32(v.sectors_per_allocation_unit);
            b.put_u32(v.bytes_per_sector);
            32
        }
        fs_class::OBJECT_ID => {
            if v.object_id.0.len() != 64 {
                return None;
            }
            b.put_slice(&v.object_id.0);
            64
        }
        fs_class::SECTOR_SIZE => {
            for x in v.sector_size_information {
                b.put_u32(x);
            }
            28
        }
        _ => return None,
    };
    Some((b, fixed))
}

/// `*_SECURITY_INFORMATION` bits of `AdditionalInformation` (MS-DTYP 2.4.7).
pub(crate) mod secinfo {
    pub(crate) const OWNER: u32 = 0x0000_0001;
    pub(crate) const GROUP: u32 = 0x0000_0002;
    pub(crate) const DACL: u32 = 0x0000_0004;
    pub(crate) const SACL: u32 = 0x0000_0008;
    pub(crate) const LABEL: u32 = 0x0000_0010;
}

/// `SECURITY_DESCRIPTOR_CONTROL` bits that describe each component (MS-DTYP 2.4.6).
const SE_OWNER_DEFAULTED: u16 = 0x0001;
const SE_GROUP_DEFAULTED: u16 = 0x0002;
const SE_DACL_BITS: u16 = 0x0004 | 0x0008 | 0x0100 | 0x0400 | 0x1000;
const SE_SACL_BITS: u16 = 0x0010 | 0x0020 | 0x0200 | 0x0800 | 0x2000;
const SE_SELF_RELATIVE: u16 = 0x8000;

/// The parts of a self-relative security descriptor that `info` asks for (owner, group, DACL,
/// SACL), as a new self-relative descriptor. Components keep the order they had in `sd`; the
/// control bits of components left out are cleared. `None` when `sd` is not a well-formed
/// self-relative descriptor.
pub(crate) fn filter_security_descriptor(sd: &[u8], info: u32) -> Option<Vec<u8>> {
    let mut r = crate::wire::Reader::new(sd);
    let revision = r.u8()?;
    let sbz1 = r.u8()?;
    let control = r.u16()?;
    if control & SE_SELF_RELATIVE == 0 {
        return None;
    }
    // Header order: owner, group, SACL, DACL.
    let offsets = [r.u32()?, r.u32()?, r.u32()?, r.u32()?];
    let wanted = [
        info & secinfo::OWNER != 0,
        info & secinfo::GROUP != 0,
        info & secinfo::SACL != 0,
        info & secinfo::DACL != 0,
    ];
    let mut parts: Vec<(usize, usize, usize)> = Vec::with_capacity(4);
    for (i, (&off, &want)) in offsets.iter().zip(wanted.iter()).enumerate() {
        let off = off as usize;
        if off == 0 || !want {
            continue;
        }
        let len = if i < 2 {
            // SID: 8 bytes, then 4 per sub-authority.
            8usize.checked_add(4usize.checked_mul(usize::from(*sd.get(off.checked_add(1)?)?))?)?
        } else {
            usize::from(crate::wire::le_u16(sd, off.checked_add(2)?)?)
        };
        if len < 8 {
            return None;
        }
        crate::wire::sub(sd, off, len)?;
        parts.push((i, off, len));
    }
    parts.sort_by_key(|p| p.1);
    let mut ctl = control;
    if !wanted[0] {
        ctl &= !SE_OWNER_DEFAULTED;
    }
    if !wanted[1] {
        ctl &= !SE_GROUP_DEFAULTED;
    }
    if !wanted[2] {
        ctl &= !SE_SACL_BITS;
    }
    if !wanted[3] {
        ctl &= !SE_DACL_BITS;
    }
    let mut out = Vec::with_capacity(sd.len());
    out.put_u8(revision);
    out.put_u8(sbz1);
    out.put_u16(ctl);
    out.put_slice(&[0u8; 16]);
    for (i, off, len) in parts {
        let at = u32::try_from(out.len()).ok()?;
        crate::wire::patch(&mut out, 4 + 4 * i, &at.to_le_bytes());
        out.put_slice(crate::wire::sub(sd, off, len)?);
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn meta() -> FileMeta {
        FileMeta {
            name: "a.txt".into(),
            is_directory: false,
            size: 5,
            allocation_size: 8,
            creation_time: 1,
            last_access_time: 2,
            last_write_time: 3,
            change_time: 4,
            attributes: 0x20,
            file_id: 0x99,
            short_name: Some("A.TXT".into()),
            ea_size: 0,
            security_descriptor: None,
        }
    }

    #[test]
    fn dir_entry_sizes_match_fscc() {
        let m = meta();
        for class in [1u8, 2, 3, 12, 37, 38] {
            let e = dir_entry(class, &m, "a.txt", 0);
            let fixed = dir_entry_fixed_len(class).unwrap_or(0);
            assert_eq!(e.len(), fixed + 10, "class {class}");
        }
        let e = dir_entry(37, &m, "a.txt", 0);
        // FileId at offset 96, short name length at 68.
        assert_eq!(e[68], 10);
        assert_eq!(&e[96..104], &0x99u64.to_le_bytes());
    }

    #[test]
    fn all_information_layout() {
        let m = meta();
        let c = FileInfoCtx {
            meta: &m,
            full_name: "\\a.txt",
            granted_access: 0x0012_0089,
            mode: 0,
            alignment: 0,
            links: 1,
            stream_name: "::$DATA",
            streams: &[],
            delete_pending: false,
            alternate_name: None,
            is_root: false,
            position: 0,
        };
        let (b, fixed) = file_info(file_class::ALL, &c).unwrap_or_default();
        // The smallest buffer accepted is sizeof(FILE_ALL_INFORMATION); the data itself has
        // 100 bytes before the name.
        assert_eq!(fixed, 104);
        assert_eq!(b.len(), 100 + 12);
        assert_eq!(&b[64..72], &0x99u64.to_le_bytes());
        assert_eq!(&b[96..100], &12u32.to_le_bytes());
        assert!(file_info(200, &c).is_none());
    }
}
