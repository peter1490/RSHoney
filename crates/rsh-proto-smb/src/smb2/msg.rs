//! Request parsers and response builders for each implemented SMB2 command.
//!
//! Parsers take the whole message (header included) because buffer offsets are relative to the
//! start of the header. They return `None` on any structural error.

use super::{FileId, HEADER_LEN};
use crate::wire::{Put, Reader, sub};

/// Body reader positioned after the header, checking `StructureSize`.
fn body(msg: &[u8], structure_size: u16) -> Option<Reader<'_>> {
    let mut r = Reader::new(msg);
    r.skip(HEADER_LEN)?;
    if r.u16()? != structure_size {
        return None;
    }
    Some(r)
}

/// Bytes at a header-relative offset; an empty buffer may carry any offset.
fn buffer(msg: &[u8], offset: usize, len: usize) -> Option<&[u8]> {
    if len == 0 {
        return Some(&[]);
    }
    if offset < HEADER_LEN {
        return None;
    }
    sub(msg, offset, len)
}

// ---------------------------------------------------------------------------------------------
// NEGOTIATE
// ---------------------------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct NegotiateReq {
    pub(crate) security_mode: u16,
    pub(crate) capabilities: u32,
    pub(crate) client_guid: [u8; 16],
    pub(crate) client_start_time: Option<u64>,
    pub(crate) dialects: Vec<u16>,
    pub(crate) contexts: Vec<(u16, Vec<u8>)>,
}

pub(crate) fn parse_negotiate(msg: &[u8], max_contexts: usize) -> Option<NegotiateReq> {
    let mut r = body(msg, 36)?;
    let dialect_count = usize::from(r.u16()?);
    let security_mode = r.u16()?;
    r.skip(2)?;
    let capabilities = r.u32()?;
    let client_guid = r.array::<16>()?;
    let tail = r.array::<8>()?;
    let mut dialects = Vec::with_capacity(dialect_count.min(64));
    for _ in 0..dialect_count {
        dialects.push(r.u16()?);
    }
    let mut contexts = Vec::new();
    let client_start_time;
    if dialects.contains(&0x0311) {
        client_start_time = None;
        let ctx_offset = u32::from_le_bytes([tail[0], tail[1], tail[2], tail[3]]) as usize;
        let ctx_count = usize::from(u16::from_le_bytes([tail[4], tail[5]]));
        let mut c = Reader::new(msg);
        if ctx_count > 0 {
            c.skip(ctx_offset)?;
        }
        for i in 0..ctx_count {
            if i > 0 {
                c.align(8)?;
            }
            let ctype = c.u16()?;
            let len = usize::from(c.u16()?);
            c.skip(4)?;
            let data = c.take(len)?;
            if contexts.len() < max_contexts {
                contexts.push((ctype, data.to_vec()));
            }
        }
    } else {
        client_start_time = Some(u64::from_le_bytes(tail));
    }
    Some(NegotiateReq {
        security_mode,
        capabilities,
        client_guid,
        client_start_time,
        dialects,
        contexts,
    })
}

/// Fields of a negotiate response.
pub(crate) struct NegotiateResp<'a> {
    pub(crate) security_mode: u16,
    pub(crate) dialect: u16,
    pub(crate) server_guid: [u8; 16],
    pub(crate) capabilities: u32,
    pub(crate) max_transact_size: u32,
    pub(crate) max_read_size: u32,
    pub(crate) max_write_size: u32,
    pub(crate) system_time: u64,
    pub(crate) server_start_time: u64,
    pub(crate) security_blob: &'a [u8],
    pub(crate) contexts: &'a [(u16, Vec<u8>)],
}

pub(crate) fn negotiate_response(p: &NegotiateResp<'_>) -> Vec<u8> {
    let mut b = Vec::with_capacity(128 + p.security_blob.len());
    b.put_u16(65);
    b.put_u16(p.security_mode);
    b.put_u16(p.dialect);
    b.put_u16(u16::try_from(p.contexts.len()).unwrap_or(0));
    b.put_slice(&p.server_guid);
    b.put_u32(p.capabilities);
    b.put_u32(p.max_transact_size);
    b.put_u32(p.max_read_size);
    b.put_u32(p.max_write_size);
    b.put_u64(p.system_time);
    b.put_u64(p.server_start_time);
    b.put_u16(0x80);
    b.put_u16(u16::try_from(p.security_blob.len()).unwrap_or(0));
    let ctx_offset_pos = b.len();
    b.put_u32(0);
    b.put_slice(p.security_blob);
    if !p.contexts.is_empty() {
        b.pad_to(8);
        let off = u32::try_from(HEADER_LEN + b.len()).unwrap_or(0);
        b[ctx_offset_pos..ctx_offset_pos + 4].copy_from_slice(&off.to_le_bytes());
        for (i, (ctype, data)) in p.contexts.iter().enumerate() {
            if i > 0 {
                b.pad_to(8);
            }
            b.put_u16(*ctype);
            b.put_u16(u16::try_from(data.len()).unwrap_or(0));
            b.put_u32(0);
            b.put_slice(data);
        }
    } else if p.security_blob.is_empty() {
        b.put_u8(0);
    }
    b
}

// ---------------------------------------------------------------------------------------------
// SESSION_SETUP
// ---------------------------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SessionSetupReq {
    pub(crate) flags: u8,
    pub(crate) security_mode: u8,
    pub(crate) capabilities: u32,
    pub(crate) previous_session_id: u64,
    pub(crate) token: Vec<u8>,
}

pub(crate) fn parse_session_setup(msg: &[u8]) -> Option<SessionSetupReq> {
    let mut r = body(msg, 25)?;
    let flags = r.u8()?;
    let security_mode = r.u8()?;
    let capabilities = r.u32()?;
    let _channel = r.u32()?;
    let off = usize::from(r.u16()?);
    let len = usize::from(r.u16()?);
    let previous_session_id = r.u64()?;
    let token = buffer(msg, off, len)?.to_vec();
    Some(SessionSetupReq {
        flags,
        security_mode,
        capabilities,
        previous_session_id,
        token,
    })
}

pub(crate) fn session_setup_response(session_flags: u16, token: &[u8]) -> Vec<u8> {
    let mut b = Vec::with_capacity(8 + token.len().max(1));
    b.put_u16(9);
    b.put_u16(session_flags);
    b.put_u16(if token.is_empty() { 0 } else { 0x48 });
    b.put_u16(u16::try_from(token.len()).unwrap_or(0));
    if token.is_empty() {
        b.put_u8(0);
    } else {
        b.put_slice(token);
    }
    b
}

// ---------------------------------------------------------------------------------------------
// TREE_CONNECT
// ---------------------------------------------------------------------------------------------

pub(crate) fn parse_tree_connect(msg: &[u8]) -> Option<(u16, Vec<u8>)> {
    let mut r = body(msg, 9)?;
    let flags = r.u16()?;
    let off = usize::from(r.u16()?);
    let len = usize::from(r.u16()?);
    Some((flags, buffer(msg, off, len)?.to_vec()))
}

pub(crate) fn tree_connect_response(
    share_type: u8,
    share_flags: u32,
    capabilities: u32,
    maximal_access: u32,
) -> Vec<u8> {
    let mut b = Vec::with_capacity(16);
    b.put_u16(16);
    b.put_u8(share_type);
    b.put_u8(0);
    b.put_u32(share_flags);
    b.put_u32(capabilities);
    b.put_u32(maximal_access);
    b
}

// ---------------------------------------------------------------------------------------------
// CREATE
// ---------------------------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct CreateReq {
    pub(crate) oplock_level: u8,
    pub(crate) impersonation_level: u32,
    pub(crate) desired_access: u32,
    pub(crate) file_attributes: u32,
    pub(crate) share_access: u32,
    pub(crate) disposition: u32,
    pub(crate) options: u32,
    pub(crate) name: Vec<u8>,
    pub(crate) contexts: Vec<(Vec<u8>, Vec<u8>)>,
}

pub(crate) fn parse_create(msg: &[u8], max_contexts: usize) -> Option<CreateReq> {
    let mut r = body(msg, 57)?;
    let _security_flags = r.u8()?;
    let oplock_level = r.u8()?;
    let impersonation_level = r.u32()?;
    r.skip(16)?;
    let desired_access = r.u32()?;
    let file_attributes = r.u32()?;
    let share_access = r.u32()?;
    let disposition = r.u32()?;
    let options = r.u32()?;
    let name_off = usize::from(r.u16()?);
    let name_len = usize::from(r.u16()?);
    let ctx_off = r.u32()? as usize;
    let ctx_len = r.u32()? as usize;
    let name = buffer(msg, name_off, name_len)?.to_vec();
    let mut contexts = Vec::new();
    if ctx_len > 0 {
        let area = buffer(msg, ctx_off, ctx_len)?;
        let mut pos = 0usize;
        loop {
            let entry = area.get(pos..)?;
            let mut c = Reader::new(entry);
            let next = c.u32()? as usize;
            let n_off = usize::from(c.u16()?);
            let n_len = usize::from(c.u16()?);
            c.skip(2)?;
            let d_off = usize::from(c.u16()?);
            let d_len = c.u32()? as usize;
            let cname = sub(entry, n_off, n_len)?.to_vec();
            let data = if d_len == 0 {
                Vec::new()
            } else {
                sub(entry, d_off, d_len)?.to_vec()
            };
            if contexts.len() < max_contexts {
                contexts.push((cname, data));
            }
            if next == 0 {
                break;
            }
            if !next.is_multiple_of(8) {
                return None;
            }
            pos = pos.checked_add(next)?;
        }
    }
    Some(CreateReq {
        oplock_level,
        impersonation_level,
        desired_access,
        file_attributes,
        share_access,
        disposition,
        options,
        name,
        contexts,
    })
}

/// Metadata fields shared by `CREATE` and `CLOSE` responses.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct OpenAttrs {
    pub(crate) creation_time: u64,
    pub(crate) last_access_time: u64,
    pub(crate) last_write_time: u64,
    pub(crate) change_time: u64,
    pub(crate) allocation_size: u64,
    pub(crate) end_of_file: u64,
    pub(crate) attributes: u32,
}

fn put_attrs(b: &mut Vec<u8>, a: &OpenAttrs) {
    b.put_u64(a.creation_time);
    b.put_u64(a.last_access_time);
    b.put_u64(a.last_write_time);
    b.put_u64(a.change_time);
    b.put_u64(a.allocation_size);
    b.put_u64(a.end_of_file);
    b.put_u32(a.attributes);
}

pub(crate) fn create_response(
    oplock_level: u8,
    action: u32,
    attrs: &OpenAttrs,
    file_id: FileId,
    contexts: &[(&[u8], Vec<u8>)],
    pad_empty: bool,
) -> Vec<u8> {
    let mut b = Vec::with_capacity(160);
    b.put_u16(89);
    b.put_u8(oplock_level);
    b.put_u8(0);
    b.put_u32(action);
    put_attrs(&mut b, attrs);
    b.put_u32(0);
    file_id.put(&mut b);
    let ctx_pos = b.len();
    b.put_u32(0);
    b.put_u32(0);
    if contexts.is_empty() {
        if pad_empty {
            b.put_u8(0);
        }
        return b;
    }
    let start = b.len();
    let mut last_next_pos = None;
    for (name, data) in contexts {
        b.pad_to(8);
        let entry_start = b.len();
        if let Some(p) = last_next_pos {
            let rel = u32::try_from(entry_start - p).unwrap_or(0);
            b[p..p + 4].copy_from_slice(&rel.to_le_bytes());
        }
        last_next_pos = Some(entry_start);
        b.put_u32(0);
        b.put_u16(16);
        b.put_u16(u16::try_from(name.len()).unwrap_or(0));
        b.put_u16(0);
        let data_off_pos = b.len();
        b.put_u16(0);
        b.put_u32(u32::try_from(data.len()).unwrap_or(0));
        b.put_slice(name);
        b.pad_to(8);
        let d_off = u16::try_from(b.len() - entry_start).unwrap_or(0);
        b[data_off_pos..data_off_pos + 2].copy_from_slice(&d_off.to_le_bytes());
        b.put_slice(data);
    }
    let off = u32::try_from(HEADER_LEN + start).unwrap_or(0);
    let len = u32::try_from(b.len() - start).unwrap_or(0);
    b[ctx_pos..ctx_pos + 4].copy_from_slice(&off.to_le_bytes());
    b[ctx_pos + 4..ctx_pos + 8].copy_from_slice(&len.to_le_bytes());
    b
}

// ---------------------------------------------------------------------------------------------
// CLOSE, FLUSH, READ, WRITE, LOCK
// ---------------------------------------------------------------------------------------------

pub(crate) fn parse_close(msg: &[u8]) -> Option<(u16, FileId)> {
    let mut r = body(msg, 24)?;
    let flags = r.u16()?;
    r.skip(4)?;
    Some((flags, FileId::read(&mut r)?))
}

pub(crate) fn close_response(flags: u16, attrs: &OpenAttrs) -> Vec<u8> {
    let mut b = Vec::with_capacity(60);
    b.put_u16(60);
    b.put_u16(flags);
    b.put_u32(0);
    put_attrs(&mut b, attrs);
    b
}

pub(crate) fn parse_flush(msg: &[u8]) -> Option<FileId> {
    let mut r = body(msg, 24)?;
    r.skip(6)?;
    FileId::read(&mut r)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ReadReq {
    pub(crate) length: u32,
    pub(crate) offset: u64,
    pub(crate) file_id: FileId,
    pub(crate) minimum_count: u32,
}

pub(crate) fn parse_read(msg: &[u8]) -> Option<ReadReq> {
    let mut r = body(msg, 49)?;
    let _padding = r.u8()?;
    let _flags = r.u8()?;
    let length = r.u32()?;
    let offset = r.u64()?;
    let file_id = FileId::read(&mut r)?;
    let minimum_count = r.u32()?;
    Some(ReadReq {
        length,
        offset,
        file_id,
        minimum_count,
    })
}

/// `pad_empty`: whether a response without data still carries one byte of buffer.
pub(crate) fn read_response(data: &[u8], pad_empty: bool) -> Vec<u8> {
    let mut b = Vec::with_capacity(16 + data.len().max(1));
    b.put_u16(17);
    b.put_u8(0x50);
    b.put_u8(0);
    b.put_u32(u32::try_from(data.len()).unwrap_or(0));
    b.put_u32(0);
    b.put_u32(0);
    if data.is_empty() && pad_empty {
        b.put_u8(0);
    } else {
        b.put_slice(data);
    }
    b
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct WriteReq {
    pub(crate) offset: u64,
    pub(crate) file_id: FileId,
    pub(crate) data: Vec<u8>,
}

pub(crate) fn parse_write(msg: &[u8]) -> Option<WriteReq> {
    let mut r = body(msg, 49)?;
    let data_off = usize::from(r.u16()?);
    let length = r.u32()? as usize;
    let offset = r.u64()?;
    let file_id = FileId::read(&mut r)?;
    let data = buffer(msg, data_off, length)?.to_vec();
    Some(WriteReq {
        offset,
        file_id,
        data,
    })
}

pub(crate) fn write_response(count: u32, pad_empty: bool) -> Vec<u8> {
    let mut b = Vec::with_capacity(17);
    b.put_u16(17);
    b.put_u16(0);
    b.put_u32(count);
    b.put_u32(0);
    b.put_u16(0);
    b.put_u16(0);
    if pad_empty {
        b.put_u8(0);
    }
    b
}

/// One lock element: (offset, length, flags).
pub(crate) type LockElement = (u64, u64, u32);

pub(crate) fn parse_lock(msg: &[u8]) -> Option<(FileId, Vec<LockElement>)> {
    let mut r = body(msg, 48)?;
    let count = usize::from(r.u16()?);
    r.skip(4)?;
    let file_id = FileId::read(&mut r)?;
    // Every element is taken, or the message is too short and the request is refused: the
    // message bounds their number.
    let mut locks = Vec::new();
    for _ in 0..count {
        let offset = r.u64()?;
        let length = r.u64()?;
        let flags = r.u32()?;
        r.skip(4)?;
        locks.push((offset, length, flags));
    }
    Some((file_id, locks))
}

// ---------------------------------------------------------------------------------------------
// QUERY_DIRECTORY, QUERY_INFO, SET_INFO, CHANGE_NOTIFY
// ---------------------------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct QueryDirectoryReq {
    pub(crate) info_class: u8,
    pub(crate) flags: u8,
    pub(crate) file_id: FileId,
    pub(crate) pattern: Vec<u8>,
    pub(crate) output_length: u32,
}

pub(crate) fn parse_query_directory(msg: &[u8]) -> Option<QueryDirectoryReq> {
    let mut r = body(msg, 33)?;
    let info_class = r.u8()?;
    let flags = r.u8()?;
    let _file_index = r.u32()?;
    let file_id = FileId::read(&mut r)?;
    let off = usize::from(r.u16()?);
    let len = usize::from(r.u16()?);
    let output_length = r.u32()?;
    Some(QueryDirectoryReq {
        info_class,
        flags,
        file_id,
        pattern: buffer(msg, off, len)?.to_vec(),
        output_length,
    })
}

/// Body shared by `QUERY_DIRECTORY`, `QUERY_INFO` and `CHANGE_NOTIFY` responses.
pub(crate) fn output_response(data: &[u8], pad_empty: bool) -> Vec<u8> {
    let mut b = Vec::with_capacity(8 + data.len().max(1));
    b.put_u16(9);
    // Samba names the offset of the buffer even when it holds nothing.
    b.put_u16(if data.is_empty() && pad_empty {
        0
    } else {
        0x48
    });
    b.put_u32(u32::try_from(data.len()).unwrap_or(0));
    if data.is_empty() {
        if pad_empty {
            b.put_u8(0);
        }
    } else {
        b.put_slice(data);
    }
    b
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct QueryInfoReq {
    pub(crate) info_type: u8,
    pub(crate) info_class: u8,
    pub(crate) output_length: u32,
    pub(crate) additional: u32,
    pub(crate) file_id: FileId,
}

pub(crate) fn parse_query_info(msg: &[u8]) -> Option<QueryInfoReq> {
    let mut r = body(msg, 41)?;
    let info_type = r.u8()?;
    let info_class = r.u8()?;
    let output_length = r.u32()?;
    let in_off = usize::from(r.u16()?);
    r.skip(2)?;
    let in_len = r.u32()? as usize;
    let additional = r.u32()?;
    let _flags = r.u32()?;
    let file_id = FileId::read(&mut r)?;
    buffer(msg, in_off, in_len)?;
    Some(QueryInfoReq {
        info_type,
        info_class,
        output_length,
        additional,
        file_id,
    })
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SetInfoReq {
    pub(crate) info_type: u8,
    pub(crate) info_class: u8,
    /// The parts of a security descriptor that are set.
    pub(crate) additional: u32,
    pub(crate) file_id: FileId,
    pub(crate) data: Vec<u8>,
}

pub(crate) fn parse_set_info(msg: &[u8]) -> Option<SetInfoReq> {
    let mut r = body(msg, 33)?;
    let info_type = r.u8()?;
    let info_class = r.u8()?;
    let len = r.u32()? as usize;
    let off = usize::from(r.u16()?);
    r.skip(2)?;
    let additional = r.u32()?;
    let file_id = FileId::read(&mut r)?;
    Some(SetInfoReq {
        info_type,
        info_class,
        additional,
        file_id,
        data: buffer(msg, off, len)?.to_vec(),
    })
}

pub(crate) fn set_info_response() -> Vec<u8> {
    vec![2, 0]
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ChangeNotifyReq {
    pub(crate) flags: u16,
    pub(crate) output_length: u32,
    pub(crate) file_id: FileId,
    pub(crate) filter: u32,
}

pub(crate) fn parse_change_notify(msg: &[u8]) -> Option<ChangeNotifyReq> {
    let mut r = body(msg, 32)?;
    let flags = r.u16()?;
    let output_length = r.u32()?;
    let file_id = FileId::read(&mut r)?;
    let filter = r.u32()?;
    Some(ChangeNotifyReq {
        flags,
        output_length,
        file_id,
        filter,
    })
}

// ---------------------------------------------------------------------------------------------
// IOCTL
// ---------------------------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct IoctlReq {
    pub(crate) ctl_code: u32,
    pub(crate) file_id: FileId,
    pub(crate) input: Vec<u8>,
    pub(crate) max_output: u32,
    pub(crate) flags: u32,
}

pub(crate) fn parse_ioctl(msg: &[u8]) -> Option<IoctlReq> {
    let mut r = body(msg, 57)?;
    r.skip(2)?;
    let ctl_code = r.u32()?;
    let file_id = FileId::read(&mut r)?;
    let in_off = r.u32()? as usize;
    let in_count = r.u32()? as usize;
    let _max_input = r.u32()?;
    let _out_off = r.u32()?;
    let _out_count = r.u32()?;
    let max_output = r.u32()?;
    let flags = r.u32()?;
    Some(IoctlReq {
        ctl_code,
        file_id,
        input: buffer(msg, in_off, in_count)?.to_vec(),
        max_output,
        flags,
    })
}

pub(crate) fn ioctl_response(ctl_code: u32, file_id: FileId, output: &[u8]) -> Vec<u8> {
    file_ioctl_response(ctl_code, file_id, output, true)
}

/// An `IOCTL` response; with `pad_empty` false an empty one has no byte behind its header,
/// and still names where the output would be.
pub(crate) fn file_ioctl_response(
    ctl_code: u32,
    file_id: FileId,
    output: &[u8],
    pad_empty: bool,
) -> Vec<u8> {
    let mut b = Vec::with_capacity(48 + output.len().max(1));
    b.put_u16(49);
    b.put_u16(0);
    b.put_u32(ctl_code);
    file_id.put(&mut b);
    b.put_u32(0x70);
    b.put_u32(0);
    b.put_u32(if output.is_empty() && pad_empty {
        0
    } else {
        0x70
    });
    b.put_u32(u32::try_from(output.len()).unwrap_or(0));
    b.put_u32(0);
    b.put_u32(0);
    if output.is_empty() && pad_empty {
        b.put_u8(0);
    } else {
        b.put_slice(output);
    }
    b
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::smb2::{Header, cmd};

    fn msg(command: u16, body: &[u8]) -> Vec<u8> {
        let h = Header {
            credit_charge: 0,
            status: 0,
            command,
            credits: 1,
            flags: 0,
            next_command: 0,
            message_id: 1,
            async_id: 0,
            process_id: 0,
            tree_id: 0,
            session_id: 0,
            signature: [0; 16],
        };
        let mut v = Vec::new();
        h.encode(&mut v);
        v.extend_from_slice(body);
        v
    }

    #[test]
    fn negotiate_with_contexts() {
        let mut b = Vec::new();
        b.put_u16(36);
        b.put_u16(2);
        b.put_u16(1);
        b.put_u16(0);
        b.put_u32(0x7f);
        b.put_slice(&[0xAB; 16]);
        b.put_u32(0); // context offset patched below
        b.put_u16(1);
        b.put_u16(0);
        b.put_u16(0x0302);
        b.put_u16(0x0311);
        b.pad_to(8); // 64 + 40 = 104, already aligned
        let off = (HEADER_LEN + b.len()) as u32;
        b[28..32].copy_from_slice(&off.to_le_bytes());
        b.put_u16(1);
        b.put_u16(6);
        b.put_u32(0);
        b.put_slice(&[1, 0, 0, 0, 1, 0]);
        let m = msg(cmd::NEGOTIATE, &b);
        let n = parse_negotiate(&m, 16).unwrap_or_else(|| panic!("parse"));
        assert_eq!(n.dialects, vec![0x0302, 0x0311]);
        assert_eq!(n.contexts, vec![(1, vec![1, 0, 0, 0, 1, 0])]);
        assert_eq!(n.client_start_time, None);
        // Truncated contexts are rejected.
        assert!(parse_negotiate(&m[..m.len() - 1], 16).is_none());
    }

    #[test]
    fn create_contexts_parse() {
        let mut b = Vec::new();
        b.put_u16(57);
        b.put_u8(0);
        b.put_u8(0);
        b.put_u32(2);
        b.put_slice(&[0; 16]);
        b.put_u32(0x0012_0089);
        b.put_u32(0);
        b.put_u32(7);
        b.put_u32(1);
        b.put_u32(0x40);
        b.put_u16(0x78);
        b.put_u16(4);
        b.put_u32(0x80);
        b.put_u32(24);
        b.put_slice(&[b'a', 0, b'b', 0]);
        b.pad_to(8);
        // One context "MxAc" without data.
        b.put_u32(0);
        b.put_u16(16);
        b.put_u16(4);
        b.put_u16(0);
        b.put_u16(0);
        b.put_u32(0);
        b.put_slice(b"MxAc");
        b.put_slice(&[0; 4]);
        let m = msg(cmd::CREATE, &b);
        let c = parse_create(&m, 8).unwrap_or_else(|| panic!("parse"));
        assert_eq!(c.name, vec![b'a', 0, b'b', 0]);
        assert_eq!(c.contexts, vec![(b"MxAc".to_vec(), Vec::new())]);
        assert_eq!(c.disposition, 1);
    }

    #[test]
    fn create_response_layout() {
        let attrs = OpenAttrs {
            end_of_file: 5,
            attributes: 0x20,
            ..OpenAttrs::default()
        };
        let fid = FileId {
            persistent: 1,
            volatile: 2,
        };
        let b = create_response(
            0,
            1,
            &attrs,
            fid,
            &[(b"MxAc", vec![0, 0, 0, 0, 0xff, 1, 0x1f, 0])],
            true,
        );
        assert_eq!(&b[0..2], &89u16.to_le_bytes());
        // Context offset is header-relative and 8-aligned.
        let off = u32::from_le_bytes([b[80], b[81], b[82], b[83]]) as usize;
        assert_eq!(off, HEADER_LEN + 88);
        assert_eq!(off % 8, 0);
        let len = u32::from_le_bytes([b[84], b[85], b[86], b[87]]) as usize;
        assert_eq!(len, 32);
        assert_eq!(&b[88 + 16..88 + 20], b"MxAc");
    }
}
