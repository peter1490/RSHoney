//! SMB2/3 wire format: header, request parsers and response builders (MS-SMB2 section 2).

pub(crate) mod compress;
pub(crate) mod info;
pub(crate) mod msg;

use crate::wire::{Put, Reader};

/// Length of the SMB2 header.
pub(crate) const HEADER_LEN: usize = 64;
/// `0xFE 'S' 'M' 'B'`.
pub(crate) const PROTO_SMB2: [u8; 4] = [0xFE, b'S', b'M', b'B'];
/// `0xFF 'S' 'M' 'B'`.
pub(crate) const PROTO_SMB1: [u8; 4] = [0xFF, b'S', b'M', b'B'];
/// `0xFD 'S' 'M' 'B'` (transform header).
pub(crate) const PROTO_TRANSFORM: [u8; 4] = [0xFD, b'S', b'M', b'B'];
/// `0xFC 'S' 'M' 'B'` (compression transform header).
pub(crate) const PROTO_COMPRESSED: [u8; 4] = [0xFC, b'S', b'M', b'B'];

/// Command codes.
pub(crate) mod cmd {
    pub(crate) const NEGOTIATE: u16 = 0x0000;
    pub(crate) const SESSION_SETUP: u16 = 0x0001;
    pub(crate) const LOGOFF: u16 = 0x0002;
    pub(crate) const TREE_CONNECT: u16 = 0x0003;
    pub(crate) const TREE_DISCONNECT: u16 = 0x0004;
    pub(crate) const CREATE: u16 = 0x0005;
    pub(crate) const CLOSE: u16 = 0x0006;
    pub(crate) const FLUSH: u16 = 0x0007;
    pub(crate) const READ: u16 = 0x0008;
    pub(crate) const WRITE: u16 = 0x0009;
    pub(crate) const LOCK: u16 = 0x000A;
    pub(crate) const IOCTL: u16 = 0x000B;
    pub(crate) const CANCEL: u16 = 0x000C;
    pub(crate) const ECHO: u16 = 0x000D;
    pub(crate) const QUERY_DIRECTORY: u16 = 0x000E;
    pub(crate) const CHANGE_NOTIFY: u16 = 0x000F;
    pub(crate) const QUERY_INFO: u16 = 0x0010;
    pub(crate) const SET_INFO: u16 = 0x0011;
    pub(crate) const OPLOCK_BREAK: u16 = 0x0012;
}

/// Name of a command code, for events.
pub(crate) fn command_name(c: u16) -> &'static str {
    match c {
        cmd::NEGOTIATE => "negotiate",
        cmd::SESSION_SETUP => "session_setup",
        cmd::LOGOFF => "logoff",
        cmd::TREE_CONNECT => "tree_connect",
        cmd::TREE_DISCONNECT => "tree_disconnect",
        cmd::CREATE => "create",
        cmd::CLOSE => "close",
        cmd::FLUSH => "flush",
        cmd::READ => "read",
        cmd::WRITE => "write",
        cmd::LOCK => "lock",
        cmd::IOCTL => "ioctl",
        cmd::CANCEL => "cancel",
        cmd::ECHO => "echo",
        cmd::QUERY_DIRECTORY => "query_directory",
        cmd::CHANGE_NOTIFY => "change_notify",
        cmd::QUERY_INFO => "query_info",
        cmd::SET_INFO => "set_info",
        cmd::OPLOCK_BREAK => "oplock_break",
        _ => "unknown",
    }
}

/// Header flags.
pub(crate) mod flags {
    pub(crate) const SERVER_TO_REDIR: u32 = 0x0000_0001;
    pub(crate) const ASYNC: u32 = 0x0000_0002;
    pub(crate) const RELATED: u32 = 0x0000_0004;
    pub(crate) const SIGNED: u32 = 0x0000_0008;
}

/// `SMB2_NEGOTIATE_SIGNING_REQUIRED`.
pub(crate) const SIGNING_REQUIRED: u16 = 0x0002;

/// `SMB2_GLOBAL_CAP_ENCRYPTION`.
pub(crate) const CAP_ENCRYPTION: u32 = 0x0000_0040;

/// `SMB2_SESSION_FLAG_IS_GUEST`.
pub(crate) const SESSION_FLAG_IS_GUEST: u16 = 0x0001;
/// `SMB2_SESSION_FLAG_ENCRYPT_DATA`.
pub(crate) const SESSION_FLAG_ENCRYPT_DATA: u16 = 0x0004;
/// `SMB2_SHAREFLAG_ENCRYPT_DATA`.
pub(crate) const SHAREFLAG_ENCRYPT_DATA: u32 = 0x0000_8000;
/// `SMB2_GLOBAL_CAP_LEASING`.
pub(crate) const CAP_LEASING: u32 = 0x0000_0002;
/// `SMB2_GLOBAL_CAP_DIRECTORY_LEASING`.
pub(crate) const CAP_DIRECTORY_LEASING: u32 = 0x0000_0020;

/// `SMB2_SESSION_FLAG_IS_NULL`.
pub(crate) const SESSION_FLAG_IS_NULL: u16 = 0x0002;

/// A parsed SMB2 header (sync or async form).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Header {
    pub(crate) credit_charge: u16,
    /// `Status` in responses, `ChannelSequence`/`Reserved` in requests.
    pub(crate) status: u32,
    pub(crate) command: u16,
    pub(crate) credits: u16,
    pub(crate) flags: u32,
    pub(crate) next_command: u32,
    pub(crate) message_id: u64,
    /// `AsyncId` when `ASYNC` is set.
    pub(crate) async_id: u64,
    pub(crate) process_id: u32,
    pub(crate) tree_id: u32,
    pub(crate) session_id: u64,
    pub(crate) signature: [u8; 16],
}

impl Header {
    /// Parses a header at the start of `buf`.
    pub(crate) fn parse(buf: &[u8]) -> Option<Header> {
        let mut r = Reader::new(buf);
        if r.array::<4>()? != PROTO_SMB2 {
            return None;
        }
        if r.u16()? != 64 {
            return None;
        }
        let credit_charge = r.u16()?;
        let status = r.u32()?;
        let command = r.u16()?;
        let credits = r.u16()?;
        let flags = r.u32()?;
        let next_command = r.u32()?;
        let message_id = r.u64()?;
        let (async_id, process_id, tree_id) = if flags & flags::ASYNC != 0 {
            (r.u64()?, 0, 0)
        } else {
            (0, r.u32()?, r.u32()?)
        };
        let session_id = r.u64()?;
        let signature = r.array::<16>()?;
        Some(Header {
            credit_charge,
            status,
            command,
            credits,
            flags,
            next_command,
            message_id,
            async_id,
            process_id,
            tree_id,
            session_id,
            signature,
        })
    }

    /// Serialises the header.
    pub(crate) fn encode(&self, out: &mut Vec<u8>) {
        out.put_slice(&PROTO_SMB2);
        out.put_u16(64);
        out.put_u16(self.credit_charge);
        out.put_u32(self.status);
        out.put_u16(self.command);
        out.put_u16(self.credits);
        out.put_u32(self.flags);
        out.put_u32(self.next_command);
        out.put_u64(self.message_id);
        if self.flags & flags::ASYNC != 0 {
            out.put_u64(self.async_id);
        } else {
            out.put_u32(self.process_id);
            out.put_u32(self.tree_id);
        }
        out.put_u64(self.session_id);
        out.put_slice(&self.signature);
    }
}

/// An SMB2 `FileId`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) struct FileId {
    pub(crate) persistent: u64,
    pub(crate) volatile: u64,
}

impl FileId {
    /// The all-ones id used by related compounds and some control codes.
    pub(crate) const ANY: FileId = FileId {
        persistent: u64::MAX,
        volatile: u64::MAX,
    };

    pub(crate) fn read(r: &mut Reader<'_>) -> Option<FileId> {
        Some(FileId {
            persistent: r.u64()?,
            volatile: r.u64()?,
        })
    }

    pub(crate) fn put(&self, out: &mut Vec<u8>) {
        out.put_u64(self.persistent);
        out.put_u64(self.volatile);
    }
}

/// Body of an error response (`SMB2 ERROR`), with `data` as `ErrorData`.
pub(crate) fn error_body(data: &[u8]) -> Vec<u8> {
    let mut b = Vec::with_capacity(9 + data.len());
    b.put_u16(9);
    b.put_u8(0);
    b.put_u8(0);
    b.put_u32(u32::try_from(data.len()).unwrap_or(0));
    if data.is_empty() {
        b.put_u8(0);
    } else {
        b.put_slice(data);
    }
    b
}

/// Body of the 4-byte responses (`LOGOFF`, `TREE_DISCONNECT`, `ECHO`, `FLUSH`, `LOCK`).
pub(crate) fn empty4_body() -> Vec<u8> {
    vec![4, 0, 0, 0]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn header_round_trip() {
        let h = Header {
            credit_charge: 1,
            status: 0xC000_0022,
            command: cmd::CREATE,
            credits: 31,
            flags: flags::SERVER_TO_REDIR,
            next_command: 0,
            message_id: 7,
            async_id: 0,
            process_id: 0xFEFF,
            tree_id: 5,
            session_id: 0x1122_3344_5566_7788,
            signature: [0; 16],
        };
        let mut v = Vec::new();
        h.encode(&mut v);
        assert_eq!(v.len(), HEADER_LEN);
        assert_eq!(Header::parse(&v), Some(h));
        assert_eq!(Header::parse(&v[..63]), None);
    }

    #[test]
    fn error_body_has_one_byte_when_empty() {
        assert_eq!(error_body(&[]), vec![9, 0, 0, 0, 0, 0, 0, 0, 0]);
    }
}
