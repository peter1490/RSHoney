//! SMB1 file and named-pipe commands of a legacy `NT LM 0.12` session: `NT_CREATE_ANDX`,
//! `READ_ANDX`, `WRITE_ANDX`, `CLOSE`, `TRANSACTION` (`TRANS_TRANSACT_NMPIPE`),
//! `TRANSACTION2` (`FIND_FIRST2`, `FIND_NEXT2`, `QUERY_FS_INFORMATION`,
//! `QUERY_PATH_INFORMATION`, `QUERY_FILE_INFORMATION`) and `FIND_CLOSE2`.
//!
//! Layouts follow MS-CIFS 2.2.4.5, 2.2.4.33, 2.2.4.42, 2.2.4.43, 2.2.4.46, 2.2.4.48, 2.2.4.64,
//! 2.2.5.6, 2.2.6.2–2.2.6.8 and 2.2.8, with the pass-through levels of MS-SMB 2.2.2.3.5.
//! Opens go through the SMB2 create path, so access rules, dispositions, filesystem statuses,
//! pipes, RPC services and events are those of SMB2; only what SMB1 alone has comes from
//! `smb1.fallback.legacy.files`.

mod paths;
mod trans;

use trans::Kind as TransKind;
pub(in crate::server) use trans::Pending;

use std::collections::HashMap;
use std::sync::Arc;

use super::{FLAGS2_UNICODE, error_reply, patch_andx_end, smb1_header};
use crate::events::{AnomalyKind, SessionPrincipal, SmbEvent};
use crate::fs::{FileMeta, SmbFilesystem, SmbPath, StreamInfo};
use crate::persona::{ShareKind, Smb1FilesPersona, Smb1Legacy};
use crate::server::file::{access, range_is_valid, stream_list};
use crate::server::path::{NameError, Pattern, parse_create_name, within};
use crate::server::{Conn, Request, Session, Target, name_key, nt};
use crate::smb2::info::{self, FileInfoCtx, file_class, fs_class};
use crate::smb2::{Header, cmd, msg};
use crate::wire::{Put, Reader, le_u16, le_u32, sub, utf16le};
use trans::TransReq;

const SMB1_CLOSE: u8 = 0x04;
const SMB1_TRANSACTION: u8 = 0x25;
const SMB1_READ_ANDX: u8 = 0x2E;
const SMB1_WRITE_ANDX: u8 = 0x2F;
const SMB1_TRANSACTION2: u8 = 0x32;
const SMB1_FIND_CLOSE2: u8 = 0x34;
const SMB1_NT_CREATE_ANDX: u8 = 0xA2;

const TRANS2_FIND_FIRST2: u16 = 0x0001;
const TRANS2_FIND_NEXT2: u16 = 0x0002;
const TRANS2_QUERY_FS_INFORMATION: u16 = 0x0003;
const TRANS2_QUERY_PATH_INFORMATION: u16 = 0x0005;
const TRANS2_QUERY_FILE_INFORMATION: u16 = 0x0007;
const TRANS2_SET_PATH_INFORMATION: u16 = 0x0006;
const TRANS2_SET_FILE_INFORMATION: u16 = 0x0008;

/// `TRANS2_FIND_FIRST2` / `FIND_NEXT2` flags.
const FIND_CLOSE_AFTER_REQUEST: u16 = 0x0001;
const FIND_CLOSE_AT_EOS: u16 = 0x0002;
/// `SMB_FIND_RETURN_RESUME_KEYS`.
const FIND_RETURN_RESUME_KEYS: u16 = 0x0004;
const FIND_CONTINUE_FROM_LAST: u16 = 0x0008;

/// `SMB_INFO_PASSTHROUGH` (MS-SMB 2.2.2.3.5): added to a native information class.
const SMB_INFO_PASSTHROUGH: u16 = 0x03E8;
/// `CAP_INFOLEVEL_PASSTHRU` in the negotiated capabilities.
const CAP_INFOLEVEL_PASSTHRU: u32 = 0x0000_2000;

/// Longest name read from a request, in characters.
const MAX_NAME_UNITS: usize = 1024;
/// Bytes of a response around read or transaction data (header, words, byte count, pads).
const RESPONSE_OVERHEAD: usize = 32 + 1 + 24 + 2 + 16;

/// A search left open by `TRANS2_FIND_FIRST2`.
pub(super) struct Search {
    sid: u16,
    tid: u16,
    path: SmbPath,
    pattern: String,
    entries: Vec<(String, FileMeta)>,
    cursor: usize,
}

/// What a command needs of the tree its `TID` names.
struct TreeRef {
    uid: u16,
    tid: u16,
    share: String,
    share_index: usize,
    kind: ShareKind,
    maximal: u32,
    fs: Option<Arc<dyn SmbFilesystem>>,
}

/// Common context of one `TRANSACTION2` subcommand.
struct T2<'a> {
    p: &'a [u8],
    f: &'a Smb1FilesPersona,
    t: &'a TreeRef,
    params: &'a [u8],
    data: &'a [u8],
    /// Largest data block of the response.
    budget: usize,
    unicode: bool,
    passthru: bool,
    /// Minutes local time is behind UTC.
    tz: i16,
}

/// How a query level is encoded.
#[derive(Clone, Copy)]
enum QueryLevel {
    /// The MS-FSCC information class (native levels whose layout is the FSCC one, and
    /// pass-through levels).
    Fscc(u8),
    /// `SMB_QUERY_FILE_STANDARD_INFO`: FSCC `FileStandardInformation` without its 2 reserved
    /// bytes (22 bytes).
    Standard,
    /// `SMB_QUERY_FILE_NAME_INFO` and pass-through `FileNameInformation`.
    Name,
    /// `SMB_QUERY_FILE_ALL_INFO` (MS-CIFS 2.2.8.3.10, not the FSCC layout).
    All,
    /// `SMB_QUERY_FILE_BASIC_INFO`, whose length the persona may cut.
    CifsBasic,
}

impl QueryLevel {
    /// The FSCC class reported in events.
    fn class(self) -> u8 {
        match self {
            QueryLevel::Fscc(c) => c,
            QueryLevel::Standard => file_class::STANDARD,
            QueryLevel::Name => FILE_NAME_INFORMATION,
            QueryLevel::All => file_class::ALL,
            QueryLevel::CifsBasic => file_class::BASIC,
        }
    }
}

/// FSCC `FileNameInformation`.
const FILE_NAME_INFORMATION: u8 = 9;

/// How a file-system level is encoded.
#[derive(Clone, Copy)]
enum FsLevel {
    Fscc(u8),
    /// `SMB_INFO_ALLOCATION` (MS-CIFS 2.2.8.2.1), derived from `FileFsSizeInformation`.
    Allocation,
    /// `SMB_INFO_VOLUME` (MS-CIFS 2.2.8.2.2), derived from `FileFsVolumeInformation`.
    VolumeLabel,
    /// `SMB_QUERY_CIFS_UNIX_INFO`: the persona's bytes.
    UnixInfo,
}

fn query_level(level: u16, passthru: bool, f: &Smb1FilesPersona) -> Option<QueryLevel> {
    match level {
        0x0101 => Some(QueryLevel::CifsBasic),
        0x0102 => Some(QueryLevel::Standard),
        0x0103 => Some(QueryLevel::Fscc(file_class::EA)),
        0x0104 => Some(QueryLevel::Name),
        0x0107 => Some(QueryLevel::All),
        0x0108 => Some(QueryLevel::Fscc(file_class::ALTERNATE_NAME)),
        0x0109 => Some(QueryLevel::Fscc(file_class::STREAM)),
        0x010B => Some(QueryLevel::Fscc(file_class::COMPRESSION)),
        l if passthru && l > SMB_INFO_PASSTHROUGH => {
            let class = u8::try_from(l - SMB_INFO_PASSTHROUGH).ok()?;
            if class == FILE_NAME_INFORMATION {
                Some(QueryLevel::Name)
            } else if class == file_class::ALL && f.passthrough_all_as_cifs {
                Some(QueryLevel::All)
            } else {
                Some(QueryLevel::Fscc(class))
            }
        }
        _ => None,
    }
}

fn fs_level(level: u16, passthru: bool, f: &Smb1FilesPersona) -> Option<FsLevel> {
    match level {
        0x0001 => Some(FsLevel::Allocation),
        0x0002 if f.volume_label_level => Some(FsLevel::VolumeLabel),
        0x0200 if f.unix_info.is_some() => Some(FsLevel::UnixInfo),
        0x0102 => Some(FsLevel::Fscc(fs_class::VOLUME)),
        0x0103 => Some(FsLevel::Fscc(fs_class::SIZE)),
        0x0104 => Some(FsLevel::Fscc(fs_class::DEVICE)),
        0x0105 => Some(FsLevel::Fscc(fs_class::ATTRIBUTE)),
        l if passthru && l > SMB_INFO_PASSTHROUGH => u8::try_from(l - SMB_INFO_PASSTHROUGH)
            .ok()
            .map(FsLevel::Fscc),
        _ => None,
    }
}

/// How the entries of a find response are laid out.
#[derive(Clone, Copy)]
enum FindFormat {
    /// An FSCC directory class (the NT levels share the FSCC layouts).
    Fscc(u8),
    /// `SMB_INFO_STANDARD` and `SMB_INFO_QUERY_EA_SIZE` (MS-CIFS 2.2.8.1.1 and 2.2.8.1.2),
    /// with local times `tz` minutes behind UTC.
    Dos {
        ea_size: bool,
        resume_key: bool,
        tz: i16,
    },
}

impl FindFormat {
    /// The FSCC class reported in events.
    fn class(self) -> u8 {
        match self {
            FindFormat::Fscc(c) => c,
            FindFormat::Dos { ea_size: false, .. } => file_class::DIRECTORY,
            FindFormat::Dos { .. } => file_class::FULL_DIRECTORY,
        }
    }
}

/// The layout of a find level.
fn find_format(
    level: u16,
    flags: u16,
    passthru: bool,
    tz: i16,
    f: &Smb1FilesPersona,
) -> Option<FindFormat> {
    let class = match level {
        0x0001 | 0x0002 if f.dos_find_levels => {
            return Some(FindFormat::Dos {
                ea_size: level == 0x0002,
                resume_key: flags & FIND_RETURN_RESUME_KEYS != 0,
                tz,
            });
        }
        0x0101 => file_class::DIRECTORY,
        0x0102 => file_class::FULL_DIRECTORY,
        0x0103 => file_class::NAMES,
        0x0104 => file_class::BOTH_DIRECTORY,
        0x0105 if f.id_find_levels => file_class::ID_FULL_DIRECTORY,
        0x0106 if f.id_find_levels => file_class::ID_BOTH_DIRECTORY,
        l if passthru && l > SMB_INFO_PASSTHROUGH => u8::try_from(l - SMB_INFO_PASSTHROUGH).ok()?,
        _ => return None,
    };
    info::dir_entry_fixed_len(class).map(|_| FindFormat::Fscc(class))
}

/// A FILETIME as an SMB1 date and time (MS-CIFS 2.2.1.4) in local time `tz` minutes behind
/// UTC; zeros before 1980.
fn dos_date_time(filetime: u64, tz: i16) -> (u16, u16) {
    let unix = i64::try_from(filetime / 10_000_000)
        .unwrap_or(i64::MAX)
        .saturating_sub(11_644_473_600)
        .saturating_sub(i64::from(tz).saturating_mul(60));
    let days = unix.div_euclid(86_400).clamp(-1_000_000, 10_000_000);
    let secs = unix.rem_euclid(86_400);
    // Civil date from days since 1970-01-01 (proleptic Gregorian).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    if !(1980..=2107).contains(&year) {
        return (0, 0);
    }
    let date = ((year - 1980) << 9) | (month << 5) | day;
    let time = ((secs / 3600) << 11) | (((secs / 60) % 60) << 5) | ((secs % 60) / 2);
    (
        u16::try_from(date).unwrap_or(0),
        u16::try_from(time).unwrap_or(0),
    )
}

/// One entry of the DOS-era find levels, to be placed at `at` of the data block.
fn dos_entry(format: FindFormat, meta: &FileMeta, name: &str, at: usize) -> Vec<u8> {
    let FindFormat::Dos {
        ea_size,
        resume_key,
        tz,
    } = format
    else {
        return Vec::new();
    };
    let name16 = utf16le(name);
    let mut b = Vec::with_capacity(32 + name16.len());
    if resume_key {
        b.put_u32(0);
    }
    for t in [
        meta.creation_time,
        meta.last_access_time,
        meta.last_write_time,
    ] {
        let (date, time) = dos_date_time(t, tz);
        b.put_u16(date);
        b.put_u16(time);
    }
    let size = if meta.is_directory { 0 } else { meta.size };
    b.put_u32(u32::try_from(size).unwrap_or(u32::MAX));
    b.put_u32(u32::try_from(meta.allocation_size).unwrap_or(u32::MAX));
    b.put_u16((meta.attributes & 0xFFFF) as u16);
    if ea_size {
        b.put_u32(meta.ea_size);
    }
    b.put_u8(u8::try_from(name16.len()).unwrap_or(u8::MAX));
    if !ea_size && at.saturating_add(b.len()) % 2 != 0 {
        b.put_u8(0);
    }
    b.put_slice(&name16);
    if ea_size {
        b.put_u8(0);
    } else {
        b.put_u16(0);
    }
    b
}

/// A null-terminated `SMB_STRING` (UTF-16LE when `unicode`), at most [`MAX_NAME_UNITS`].
fn smb_string(b: &[u8], unicode: bool) -> String {
    if unicode {
        let units: Vec<u16> = b
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .take_while(|u| *u != 0)
            .take(MAX_NAME_UNITS)
            .collect();
        String::from_utf16_lossy(&units)
    } else {
        let bytes: Vec<u8> = b
            .iter()
            .copied()
            .take_while(|c| *c != 0)
            .take(MAX_NAME_UNITS)
            .collect();
        String::from_utf8_lossy(&bytes).into_owned()
    }
}

/// An SMB1 path relative to the share root ("\dir\file" → "dir\file").
fn relative(name: &str) -> &str {
    name.trim_start_matches(['\\', '/'])
}

/// Packs directory entries from `start`: the data block, the entries packed and the offset of
/// the last entry's file name (`LastNameOffset`).
fn pack_entries(
    format: FindFormat,
    entries: &[(String, FileMeta)],
    start: usize,
    max_entries: usize,
    budget: usize,
    f: &Smb1FilesPersona,
) -> (Vec<u8>, usize, usize) {
    let align = usize::from(f.find_entry_alignment.max(1));
    let mut buf: Vec<u8> = Vec::new();
    let mut last: Option<usize> = None;
    let mut n = 0usize;
    for (name, m) in entries.iter().skip(start) {
        if n >= max_entries {
            break;
        }
        let class = match format {
            FindFormat::Fscc(class) => class,
            FindFormat::Dos { .. } => {
                // No alignment and no link to the next entry.
                let entry = dos_entry(format, m, name, buf.len());
                if buf.len().saturating_add(entry.len()) > budget {
                    break;
                }
                last = Some(buf.len());
                buf.extend_from_slice(&entry);
                n += 1;
                continue;
            }
        };
        let entry = info::dir_entry(class, m, name, 0);
        let pos = buf.len().div_ceil(align).saturating_mul(align);
        if pos.saturating_add(entry.len()) > budget {
            break;
        }
        buf.resize(pos, 0);
        if let Some(ls) = last {
            let rel = u32::try_from(pos.saturating_sub(ls)).unwrap_or(0);
            crate::wire::patch(&mut buf, ls, &rel.to_le_bytes());
        }
        last = Some(pos);
        buf.extend_from_slice(&entry);
        n += 1;
    }
    let fixed = match format {
        FindFormat::Fscc(class) => info::dir_entry_fixed_len(class).unwrap_or(0),
        FindFormat::Dos { .. } => 0,
    };
    if f.find_pad_last
        && matches!(format, FindFormat::Fscc(_))
        && let Some(ls) = last
    {
        let end = buf.len().div_ceil(align).saturating_mul(align);
        if end <= budget {
            buf.resize(end, 0);
            let rel = u32::try_from(end.saturating_sub(ls)).unwrap_or(0);
            crate::wire::patch(&mut buf, ls, &rel.to_le_bytes());
        }
    }
    let fixed = if f.find_last_name_is_entry { 0 } else { fixed };
    (buf, n, last.map_or(0, |ls| ls.saturating_add(fixed)))
}

/// A response as frames: none for an empty one (a request that gets no response yet).
fn frames_of(reply: Vec<u8>) -> super::FrameOutcome {
    if reply.is_empty() {
        super::FrameOutcome::default()
    } else {
        super::single(reply)
    }
}

/// A `TRANSACTION` / `TRANSACTION2` response with no setup words.
fn trans_response(
    p: &[u8],
    command: u8,
    status: u32,
    l: &Smb1Legacy,
    f: &Smb1FilesPersona,
    params: &[u8],
    data: &[u8],
) -> Vec<u8> {
    let uid = le_u16(p, 28).unwrap_or(0);
    let align = usize::from(f.transaction_alignment.max(1));
    let pc = u16::try_from(params.len()).unwrap_or(0);
    let dc = u16::try_from(data.len()).unwrap_or(0);
    let mut m = smb1_header(p, command, status, l.flags, l.flags2, uid);
    m.put_u8(10);
    m.put_u16(pc);
    m.put_u16(dc);
    m.put_u16(0);
    m.put_u16(pc);
    let po_pos = m.len();
    m.put_u16(0);
    m.put_u16(0);
    m.put_u16(dc);
    let do_pos = m.len();
    m.put_u16(0);
    m.put_u16(0);
    m.put_u8(0);
    m.put_u8(0);
    let bc_pos = m.len();
    m.put_u16(0);
    let start = m.len();
    m.pad_to(align);
    let po = u16::try_from(m.len()).unwrap_or(0);
    m.put_slice(params);
    let dof = if data.is_empty() && f.trim_empty_trans_data {
        0
    } else {
        m.pad_to(align);
        u16::try_from(m.len()).unwrap_or(0)
    };
    m.put_slice(data);
    crate::wire::patch(&mut m, po_pos, &po.to_le_bytes());
    crate::wire::patch(&mut m, do_pos, &dof.to_le_bytes());
    let bc = u16::try_from(m.len().saturating_sub(start)).unwrap_or(0);
    crate::wire::patch(&mut m, bc_pos, &bc.to_le_bytes());
    m
}

/// Fits encoded information into `budget`: the status and the bytes sent.
fn fit(encoded: (Vec<u8>, usize), budget: usize, too_small: u32) -> Result<(u32, Vec<u8>), u32> {
    let (mut data, fixed) = encoded;
    if budget < fixed {
        return Err(too_small);
    }
    if data.len() > budget {
        data.truncate(budget);
        return Ok((nt::BUFFER_OVERFLOW, data));
    }
    Ok((nt::SUCCESS, data))
}

impl Conn {
    /// Serves the file or pipe command whose `WordCount` is at `at`; `None` for any other
    /// command.
    pub(super) async fn legacy_file_command(
        &mut self,
        p: &[u8],
        at: usize,
        command: u8,
        l: &Smb1Legacy,
        f: &Smb1FilesPersona,
    ) -> Option<super::FrameOutcome> {
        // A secondary request only ever is a message of its own.
        let secondary =
            TransKind::of_secondary(command).filter(|_| at == 32 && f.max_transaction_bytes > 0);
        let served = matches!(
            command,
            SMB1_CLOSE
                | SMB1_TRANSACTION
                | SMB1_READ_ANDX
                | SMB1_WRITE_ANDX
                | SMB1_TRANSACTION2
                | SMB1_FIND_CLOSE2
                | SMB1_NT_CREATE_ANDX
                | paths::SMB1_CREATE_DIRECTORY
                | paths::SMB1_DELETE_DIRECTORY
                | paths::SMB1_FLUSH
                | paths::SMB1_DELETE
                | paths::SMB1_RENAME
                | paths::SMB1_QUERY_INFORMATION
                | paths::SMB1_CHECK_DIRECTORY
        ) || (command == trans::SMB1_NT_TRANSACT && f.nt_transact)
            || (command == trans::SMB1_LOCKING_ANDX && f.locking)
            || secondary.is_some();
        if !served {
            return None;
        }
        // Its tree is looked at when the transaction is whole.
        if let Some(kind) = secondary {
            let reply = self.legacy_secondary(kind, p, l, f).await;
            return Some(frames_of(reply));
        }
        let t = match self.legacy_tree_ref(p, l) {
            Ok(t) => t,
            Err(status) => return Some(super::single(error_reply(p, command, status, l))),
        };
        let reply = match (TransKind::of_primary(command), command) {
            (Some(kind), _) => self.legacy_primary(kind, p, at, l, f, &t).await,
            (None, SMB1_NT_CREATE_ANDX) => self.legacy_nt_create(p, at, l, f, &t).await,
            (None, SMB1_READ_ANDX) => self.legacy_read(p, at, l, f, &t).await,
            (None, SMB1_WRITE_ANDX) => self.legacy_write(p, at, l, f, &t).await,
            (None, SMB1_CLOSE) => self.legacy_close(p, at, l, f, &t).await,
            (None, SMB1_FIND_CLOSE2) => self.legacy_find_close(p, at, l, f, &t),
            (None, trans::SMB1_LOCKING_ANDX) => self.legacy_locking(p, at, l, f, &t),
            (None, _) => self.legacy_path_command(p, at, command, l, f, &t).await,
        };
        Some(frames_of(reply))
    }

    /// Makes the SMB1 session known to the shared open and pipe code (its principal decides
    /// RPC access and the home share). It is never valid for SMB2 requests.
    pub(super) fn legacy_register_session(
        &mut self,
        uid: u16,
        principal: &SessionPrincipal,
        app_key: Option<[u8; 16]>,
    ) {
        self.sessions.insert(
            u64::from(uid),
            Session {
                valid: false,
                kind: principal.kind,
                principal: principal.clone(),
                signing_key: None,
                zero_key: false,
                app_key,
                signing_required: false,
                cipher: None,
                encrypt_data: false,
                preauth: self.preauth,
                exchange: None,
                mechanism: "spnego",
                legs: 0,
                trees: HashMap::new(),
            },
        );
    }

    /// Drops the SMB1 opens and searches of tree `tid` (every tree when `None`) without
    /// filesystem side effects.
    pub(super) fn legacy_close_all(&mut self, tid: Option<u16>) {
        let Some(s) = self.smb1_legacy.as_mut() else {
            return;
        };
        match tid {
            Some(t) => {
                s.searches.retain(|x| x.tid != t);
                s.pending.retain(|x| x.tid() != t);
            }
            None => {
                s.searches.clear();
                s.pending.clear();
            }
        }
        let fids = std::mem::take(&mut s.fids);
        let (gone, kept): (Vec<_>, Vec<_>) = fids.into_iter().partition(|(_, v)| {
            tid.is_none_or(|t| self.opens.get(v).is_none_or(|o| o.tree_id == u32::from(t)))
        });
        if let Some(s) = self.smb1_legacy.as_mut() {
            s.fids = kept;
        }
        for (_, v) in gone {
            self.drop_open(v);
        }
    }

    fn legacy_tree_ref(&self, p: &[u8], l: &Smb1Legacy) -> Result<TreeRef, u32> {
        let Some(tp) = l.tree.as_ref() else {
            return Err(l.unsupported_status);
        };
        self.legacy_session(p, l, tp)?;
        let tid = le_u16(p, 24).unwrap_or(0);
        self.smb1_legacy
            .as_ref()
            .and_then(|s| s.trees.iter().find(|x| x.tid == tid))
            .map(|x| TreeRef {
                uid: l.uid,
                tid,
                share: x.share.clone(),
                share_index: x.share_index,
                kind: x.kind,
                maximal: x.maximal,
                fs: x.fs.clone(),
            })
            .ok_or(tp.bad_tid_file_status.unwrap_or(tp.bad_tid_status))
    }

    /// The open a `FID` names on tree `tid` for session `uid`.
    fn legacy_fid(&self, fid: u16, t: &TreeRef) -> Option<u64> {
        let v = self
            .smb1_legacy
            .as_ref()?
            .fids
            .iter()
            .find(|(x, _)| *x == fid)?
            .1;
        self.opens
            .get(&v)
            .filter(|o| o.tree_id == u32::from(t.tid) && o.session_id == u64::from(t.uid))
            .map(|_| v)
    }

    fn legacy_alloc_fid(&mut self, f: &Smb1FilesPersona, volatile: u64) -> Option<u16> {
        for _ in 0..64 {
            let random = self.random_u64();
            let s = self.smb1_legacy.as_mut()?;
            let n = s.fid_count;
            s.fid_count = n.wrapping_add(1);
            let fid = (f.fid.nth(n, random) & 0xFFFF) as u16;
            if fid != 0 && fid != 0xFFFF && !s.fids.iter().any(|(x, _)| *x == fid) {
                s.fids.push((fid, volatile));
                return Some(fid);
            }
        }
        None
    }

    fn legacy_alloc_sid(&mut self, f: &Smb1FilesPersona) -> Option<u16> {
        for _ in 0..64 {
            let random = self.random_u64();
            let s = self.smb1_legacy.as_mut()?;
            let n = s.sid_count;
            s.sid_count = n.wrapping_add(1);
            let sid = (f.sid.nth(n, random) & 0xFFFF) as u16;
            if sid != 0xFFFF && !s.searches.iter().any(|x| x.sid == sid) {
                return Some(sid);
            }
        }
        None
    }

    /// The SMB2-shaped request the shared create code records the open under.
    fn legacy_request(p: &[u8], t: &TreeRef) -> Request<'static> {
        Request {
            hdr: Header {
                credit_charge: 0,
                status: 0,
                command: cmd::CREATE,
                credits: 0,
                flags: 0,
                next_command: 0,
                message_id: u64::from(le_u16(p, 30).unwrap_or(0)),
                async_id: 0,
                process_id: u32::from(le_u16(p, 26).unwrap_or(0)),
                tree_id: u32::from(t.tid),
                session_id: u64::from(t.uid),
                signature: [0; 16],
            },
            msg: &[],
            session_id: u64::from(t.uid),
            tree_id: u32::from(t.tid),
            chain_file: None,
        }
    }

    fn name_status(&self, e: NameError) -> u32 {
        let st = self.persona.status;
        match e {
            NameError::InvalidParameter => st.invalid_parameter,
            NameError::NameInvalid => st.object_name_invalid,
            NameError::SyntaxBad => st.object_path_syntax_bad,
            NameError::PathNotFound => st.object_path_not_found,
            NameError::StreamNotFound => st.object_name_not_found,
        }
    }

    /// `NT_CREATE_ANDX` (MS-CIFS 2.2.4.64).
    async fn legacy_nt_create(
        &mut self,
        p: &[u8],
        at: usize,
        l: &Smb1Legacy,
        f: &Smb1FilesPersona,
        t: &TreeRef,
    ) -> Vec<u8> {
        let st = self.persona.status;
        let err = |status: u32| error_reply(p, SMB1_NT_CREATE_ANDX, status, l);
        let unicode = le_u16(p, 10).unwrap_or(0) & FLAGS2_UNICODE != 0;
        let mut r = Reader::new(p);
        let parsed = (|| {
            r.skip(at)?;
            if r.u8()? != 24 {
                return None;
            }
            let andx = r.u8()?;
            r.skip(1 + 2 + 1)?;
            let name_len = usize::from(r.u16()?);
            let _flags = r.u32()?;
            let root = r.u32()?;
            let desired_access = r.u32()?;
            let _allocation = r.u64()?;
            let file_attributes = r.u32()?;
            let share_access = r.u32()?;
            let disposition = r.u32()?;
            let options = r.u32()?;
            let impersonation_level = r.u32()?;
            let _security = r.u8()?;
            let _bc = r.u16()?;
            if unicode && r.pos() % 2 == 1 {
                r.skip(1)?;
            }
            let rest = r.rest();
            let name = smb_string(
                rest.get(..name_len.min(rest.len())).unwrap_or(rest),
                unicode,
            );
            let c = msg::CreateReq {
                oplock_level: 0,
                impersonation_level,
                desired_access,
                file_attributes,
                share_access,
                disposition,
                options,
                name: Vec::new(),
                contexts: Vec::new(),
            };
            Some((andx, root, name, c))
        })();
        let Some((andx, root, name, c)) = parsed else {
            self.anomaly(
                AnomalyKind::MalformedRequest,
                None,
                "SMB1 NT_CREATE_ANDX",
                p,
            );
            return err(st.invalid_parameter);
        };
        if andx != 0xFF && !l.andx_chains {
            self.anomaly(
                AnomalyKind::UnexpectedSmb1,
                None,
                format!("NT_CREATE_ANDX chained command {andx:#04x} not executed"),
                &[],
            );
        }
        let mut name = relative(&name).to_owned();
        if root != 0 {
            let base = u16::try_from(root)
                .ok()
                .and_then(|fid| self.legacy_fid(fid, t))
                .and_then(|v| match self.opens.get(&v).map(|o| &o.target) {
                    Some(Target::File { path, meta, .. }) if meta.is_directory => {
                        Some(path.components().join("\\"))
                    }
                    _ => None,
                });
            let Some(base) = base else {
                return err(f.bad_fid_status);
            };
            if !base.is_empty() {
                name = if name.is_empty() {
                    base
                } else {
                    format!("{base}\\{name}")
                };
            }
        }
        if self.opens.len() >= self.persona.limits.max_opens as usize {
            self.anomaly(AnomalyKind::LimitReached, None, "too many SMB1 opens", &[]);
            return err(st.insufficient_resources);
        }
        if c.desired_access & access::ACCESS_SYSTEM_SECURITY != 0 {
            return err(st.privilege_not_held);
        }
        let req = Self::legacy_request(p, t);
        let reply = match (t.kind, t.fs.clone()) {
            (ShareKind::Pipe, _) => self.create_pipe(&req, &name, &c, &t.share, t.share_index),
            (_, Some(fs)) => {
                self.create_file(&req, &name, &c, &t.share, t.share_index, t.maximal, fs)
                    .await
            }
            (_, None) => return err(st.not_supported),
        };
        if reply.status != nt::SUCCESS {
            return err(reply.status);
        }
        let Some(file_id) = reply.file_id else {
            return err(st.invalid_parameter);
        };
        let v = file_id.volatile;
        // CreateAction of the SMB2 create response (offset 4 of its body).
        let action = le_u32(&reply.body, 4).unwrap_or(1);
        let po = self.persona.files.pipe_open;
        let (times, attributes, alloc, eof, dir, pipe) = match self.opens.get_mut(&v) {
            Some(o) => {
                // SMB1 opens hold no oplock: breaks are SMB2 messages.
                o.oplock = 0;
                match &o.target {
                    Target::File { meta, .. } => (
                        [
                            meta.creation_time,
                            meta.last_access_time,
                            meta.last_write_time,
                            meta.change_time,
                        ],
                        meta.attributes,
                        if meta.is_directory {
                            0
                        } else {
                            meta.allocation_size
                        },
                        if meta.is_directory { 0 } else { meta.size },
                        meta.is_directory,
                        false,
                    ),
                    Target::Pipe { .. } => (
                        [f.pipe_time.unwrap_or(po.time); 4],
                        po.attributes,
                        po.allocation_size,
                        po.end_of_file,
                        false,
                        true,
                    ),
                }
            }
            None => return err(st.invalid_parameter),
        };
        let Some(fid) = self.legacy_alloc_fid(f, v) else {
            self.drop_open(v);
            self.anomaly(AnomalyKind::LimitReached, None, "no free SMB1 FID", &[]);
            return err(st.insufficient_resources);
        };
        let mut m = smb1_header(p, SMB1_NT_CREATE_ANDX, 0, l.flags, l.flags2, t.uid);
        m.put_u8(34);
        m.put_u8(0xFF);
        m.put_u8(0);
        let andx_pos = m.len();
        m.put_u16(0);
        m.put_u8(0);
        m.put_u16(fid);
        m.put_u32(action);
        for time in times {
            m.put_u64(time);
        }
        m.put_u32(attributes);
        m.put_u64(alloc);
        m.put_u64(eof);
        if pipe {
            m.put_u16(f.pipe_resource_type);
            m.put_u16(f.pipe_status);
        } else {
            m.put_u16(0);
            m.put_u16(0);
        }
        m.put_u8(u8::from(dir));
        m.put_u16(0);
        patch_andx_end(&mut m, andx_pos, l);
        m
    }

    /// `READ_ANDX` (MS-CIFS 2.2.4.42, 3.3.5.36). A read at or past the end of a file returns
    /// no bytes; a pipe message longer than the count is returned in part with
    /// `STATUS_BUFFER_OVERFLOW`.
    async fn legacy_read(
        &mut self,
        p: &[u8],
        at: usize,
        l: &Smb1Legacy,
        f: &Smb1FilesPersona,
        t: &TreeRef,
    ) -> Vec<u8> {
        let st = self.persona.status;
        let err = |status: u32| error_reply(p, SMB1_READ_ANDX, status, l);
        let mut r = Reader::new(p);
        let parsed = (|| {
            r.skip(at)?;
            let wc = r.u8()?;
            if wc != 10 && wc != 12 {
                return None;
            }
            r.skip(4)?;
            let fid = r.u16()?;
            let low = r.u32()?;
            let max = r.u16()?;
            r.skip(2 + 4 + 2)?;
            let high = if wc == 12 { r.u32()? } else { 0 };
            Some((fid, (u64::from(high) << 32) | u64::from(low), max))
        })();
        let Some((fid, offset, max)) = parsed else {
            self.anomaly(AnomalyKind::MalformedRequest, None, "SMB1 READ_ANDX", p);
            return err(st.invalid_parameter);
        };
        let Some(v) = self.legacy_fid(fid, t) else {
            return err(f.bad_fid_status);
        };
        let budget = (l.max_buffer_size as usize).saturating_sub(RESPONSE_OVERHEAD);
        let want = usize::from(max).min(budget);
        let Some(o) = self.opens.get(&v) else {
            return err(f.bad_fid_status);
        };
        if o.granted & (access::FILE_READ_DATA | access::FILE_EXECUTE) == 0 {
            return err(st.access_denied);
        }
        let (status, data, available) = match &o.target {
            Target::Pipe { .. } => match self.pipe_read(v, want) {
                Some((d, more)) => {
                    let left = match self.opens.get(&v).map(|o| &o.target) {
                        Some(Target::Pipe { rpc, .. }) => rpc.pending_bytes(),
                        _ => 0,
                    };
                    let status = if more {
                        nt::BUFFER_OVERFLOW
                    } else {
                        nt::SUCCESS
                    };
                    (status, d, u16::try_from(left).unwrap_or(u16::MAX))
                }
                None => match f.empty_pipe_read_status {
                    Some(s) => return err(s),
                    None => (nt::SUCCESS, Vec::new(), 0),
                },
            },
            Target::File {
                path,
                fs,
                meta,
                handle,
                ..
            } => {
                if meta.is_directory {
                    return err(st.invalid_device_request);
                }
                let open = handle.id;
                if !range_is_valid(offset, want) {
                    return err(st.invalid_parameter);
                }
                let (path, fs) = (path.clone(), fs.clone());
                let (session_id, share) = (o.session_id, o.share_name.clone());
                let length = u32::try_from(want).unwrap_or(u32::MAX);
                let d = match fs.read_open(open, &path, offset, length).await {
                    Ok(d) => d.get(..d.len().min(want)).unwrap_or(&[]).to_vec(),
                    Err(e) => return err(self.fs_status(&e)),
                };
                let n = d.len() as u64;
                self.emit(SmbEvent::FileRead {
                    open,
                    session_id,
                    share,
                    path: path.to_string(),
                    offset,
                    requested: u32::from(max),
                    returned: u32::try_from(d.len()).unwrap_or(u32::MAX),
                });
                if let Some(o) = self.opens.get_mut(&v) {
                    o.bytes_read = o.bytes_read.saturating_add(n);
                }
                self.summary.bytes_read = self.summary.bytes_read.saturating_add(n);
                (nt::SUCCESS, d, 0xFFFF)
            }
        };
        let mut m = smb1_header(p, SMB1_READ_ANDX, status, l.flags, l.flags2, t.uid);
        m.put_u8(12);
        m.put_u8(0xFF);
        m.put_u8(0);
        let andx_pos = m.len();
        m.put_u16(0);
        m.put_u16(available);
        m.put_u16(0);
        m.put_u16(0);
        m.put_u16(u16::try_from(data.len()).unwrap_or(0));
        let do_pos = m.len();
        m.put_u16(0);
        m.put_slice(&[0u8; 10]);
        let bc_pos = m.len();
        m.put_u16(0);
        let start = m.len();
        m.pad_to(usize::from(f.read_data_alignment.max(1)));
        let dof = u16::try_from(m.len()).unwrap_or(0);
        m.put_slice(&data);
        crate::wire::patch(&mut m, do_pos, &dof.to_le_bytes());
        let bc = u16::try_from(m.len().saturating_sub(start)).unwrap_or(0);
        crate::wire::patch(&mut m, bc_pos, &bc.to_le_bytes());
        patch_andx_end(&mut m, andx_pos, l);
        m
    }

    /// `WRITE_ANDX` (MS-CIFS 2.2.4.43): to a pipe (the RPC service answers), or to a file of
    /// a writable share.
    async fn legacy_write(
        &mut self,
        p: &[u8],
        at: usize,
        l: &Smb1Legacy,
        f: &Smb1FilesPersona,
        t: &TreeRef,
    ) -> Vec<u8> {
        let st = self.persona.status;
        let err = |status: u32| error_reply(p, SMB1_WRITE_ANDX, status, l);
        let mut r = Reader::new(p);
        let parsed = (|| {
            r.skip(at)?;
            let wc = r.u8()?;
            if wc != 12 && wc != 14 {
                return None;
            }
            r.skip(4)?;
            let fid = r.u16()?;
            let low = r.u32()?;
            r.skip(4 + 2 + 2 + 2)?;
            let len = usize::from(r.u16()?);
            let off = usize::from(r.u16()?);
            let high = if wc == 14 { r.u32()? } else { 0 };
            let data = if len == 0 { &[][..] } else { sub(p, off, len)? };
            Some((fid, (u64::from(high) << 32) | u64::from(low), data))
        })();
        let Some((fid, offset, data)) = parsed else {
            self.anomaly(AnomalyKind::MalformedRequest, None, "SMB1 WRITE_ANDX", p);
            return err(st.invalid_parameter);
        };
        let Some(v) = self.legacy_fid(fid, t) else {
            return err(f.bad_fid_status);
        };
        let Some(o) = self.opens.get(&v) else {
            return err(f.bad_fid_status);
        };
        let length = u32::try_from(data.len()).unwrap_or(u32::MAX);
        let available = match &o.target {
            Target::Pipe { .. } => {
                self.pipe_write(v, data).await;
                0
            }
            Target::File {
                path,
                fs,
                meta,
                handle,
                ..
            } => {
                let (path, fs, is_dir, open) =
                    (path.clone(), fs.clone(), meta.is_directory, handle.id);
                let (session_id, share, share_index, granted) =
                    (o.session_id, o.share_name.clone(), o.share_index, o.granted);
                let status = if is_dir {
                    st.invalid_device_request
                } else if granted & (access::FILE_WRITE_DATA | access::FILE_APPEND_DATA) == 0 {
                    st.access_denied
                } else if !range_is_valid(offset, data.len()) {
                    st.invalid_parameter
                } else if !self.share_writable(share_index, &fs) {
                    st.write_refused
                } else {
                    let now = self.now_filetime();
                    match fs.write_open(open, &path, offset, data, now).await {
                        Ok(_) => nt::SUCCESS,
                        Err(e) => self.fs_status(&e),
                    }
                };
                let bounded = self.bounded(data);
                self.emit(SmbEvent::FileWrite {
                    open,
                    session_id,
                    share,
                    path: path.to_string(),
                    offset,
                    length,
                    accepted: status == nt::SUCCESS,
                    status,
                    data: bounded,
                });
                if status != nt::SUCCESS {
                    return err(status);
                }
                if let Some(o) = self.opens.get_mut(&v) {
                    o.bytes_written = o.bytes_written.saturating_add(u64::from(length));
                }
                self.summary.bytes_written =
                    self.summary.bytes_written.saturating_add(u64::from(length));
                f.file_write_available.unwrap_or(0xFFFF)
            }
        };
        let mut m = smb1_header(p, SMB1_WRITE_ANDX, 0, l.flags, l.flags2, t.uid);
        m.put_u8(6);
        m.put_u8(0xFF);
        m.put_u8(0);
        let andx_pos = m.len();
        m.put_u16(0);
        m.put_u16(u16::try_from(data.len()).unwrap_or(0));
        m.put_u16(available);
        m.put_u32(0);
        m.put_u16(0);
        patch_andx_end(&mut m, andx_pos, l);
        m
    }

    /// `CLOSE` (MS-CIFS 2.2.4.5). `LastTimeModified` is not applied.
    async fn legacy_close(
        &mut self,
        p: &[u8],
        at: usize,
        l: &Smb1Legacy,
        f: &Smb1FilesPersona,
        t: &TreeRef,
    ) -> Vec<u8> {
        let st = self.persona.status;
        let fid = le_u16(p, at.saturating_add(1)).filter(|_| p.get(at) == Some(&3));
        let Some(fid) = fid else {
            self.anomaly(AnomalyKind::MalformedRequest, None, "SMB1 CLOSE", p);
            return error_reply(p, SMB1_CLOSE, st.invalid_parameter, l);
        };
        let Some(v) = self.legacy_fid(fid, t) else {
            return error_reply(p, SMB1_CLOSE, f.bad_fid_status, l);
        };
        if let Some(s) = self.smb1_legacy.as_mut() {
            s.fids.retain(|(x, _)| *x != fid);
        }
        let _ = self.close_open(v).await;
        error_reply(p, SMB1_CLOSE, nt::SUCCESS, l)
    }

    /// `FIND_CLOSE2` (MS-CIFS 2.2.4.48).
    fn legacy_find_close(
        &mut self,
        p: &[u8],
        at: usize,
        l: &Smb1Legacy,
        f: &Smb1FilesPersona,
        t: &TreeRef,
    ) -> Vec<u8> {
        let st = self.persona.status;
        let sid = le_u16(p, at.saturating_add(1)).filter(|_| p.get(at) == Some(&1));
        let Some(sid) = sid else {
            self.anomaly(AnomalyKind::MalformedRequest, None, "SMB1 FIND_CLOSE2", p);
            return error_reply(p, SMB1_FIND_CLOSE2, st.invalid_parameter, l);
        };
        let removed = self.smb1_legacy.as_mut().is_some_and(|s| {
            let before = s.searches.len();
            s.searches.retain(|x| !(x.sid == sid && x.tid == t.tid));
            s.searches.len() != before
        });
        let status = if removed || f.find_close_unknown_succeeds {
            nt::SUCCESS
        } else {
            f.bad_fid_status
        };
        error_reply(p, SMB1_FIND_CLOSE2, status, l)
    }

    /// `TRANSACTION2` subcommands.
    async fn legacy_trans2(
        &mut self,
        p: &[u8],
        tr: &TransReq<'_>,
        l: &Smb1Legacy,
        f: &Smb1FilesPersona,
        t: &TreeRef,
    ) -> Vec<u8> {
        let sub = tr.setup.first().copied().unwrap_or(0);
        if tr.setup.len() != 1 {
            self.anomaly(
                AnomalyKind::UnexpectedSmb1,
                None,
                format!("TRANSACTION2 {sub:#06x} with extra setup words"),
                p,
            );
            return error_reply(p, SMB1_TRANSACTION2, f.unsupported_transaction_status, l);
        }
        let c = T2 {
            p,
            f,
            t,
            params: tr.params,
            data: tr.data,
            budget: (l.max_buffer_size as usize)
                .saturating_sub(RESPONSE_OVERHEAD)
                .min(tr.max_data),
            unicode: le_u16(p, 10).unwrap_or(0) & FLAGS2_UNICODE != 0,
            passthru: l.capabilities & CAP_INFOLEVEL_PASSTHRU != 0,
            tz: l.server_time_zone,
        };
        let out = match sub {
            TRANS2_FIND_FIRST2 => self.t2_find_first(&c).await,
            TRANS2_FIND_NEXT2 => self.t2_find_next(&c),
            TRANS2_QUERY_FS_INFORMATION => self.t2_query_fs(&c),
            TRANS2_QUERY_PATH_INFORMATION => self.t2_query_path(&c).await,
            TRANS2_QUERY_FILE_INFORMATION => self.t2_query_file(&c).await,
            TRANS2_SET_PATH_INFORMATION => self.t2_set_path(&c).await,
            TRANS2_SET_FILE_INFORMATION => self.t2_set_file(&c).await,
            other => {
                self.anomaly(
                    AnomalyKind::UnexpectedSmb1,
                    None,
                    format!("TRANSACTION2 subcommand {other:#06x} not served"),
                    p,
                );
                Err(f.unsupported_transaction_status)
            }
        };
        match out {
            Ok((status, params, data)) => {
                trans_response(p, SMB1_TRANSACTION2, status, l, f, &params, &data)
            }
            Err(status) => error_reply(p, SMB1_TRANSACTION2, status, l),
        }
    }

    /// `TRANS2_FIND_FIRST2` (MS-CIFS 2.2.6.2): lists a directory into a new search.
    async fn t2_find_first(&mut self, c: &T2<'_>) -> Result<(u32, Vec<u8>, Vec<u8>), u32> {
        let p = self.persona.clone();
        let st = p.status;
        let mut r = Reader::new(c.params);
        let parsed = (|| {
            let attributes = r.u16()?;
            let count = r.u16()?;
            let flags = r.u16()?;
            let level = r.u16()?;
            let _storage = r.u32()?;
            let name = smb_string(r.rest(), c.unicode);
            Some((attributes, count, flags, level, name))
        })();
        let Some((search, count, flags, level, name)) = parsed else {
            self.anomaly(
                AnomalyKind::MalformedRequest,
                None,
                "FIND_FIRST2 parameters",
                c.p,
            );
            return Err(st.invalid_parameter);
        };
        let format =
            find_format(level, flags, c.passthru, c.tz, c.f).ok_or(c.f.invalid_level_status)?;
        let class = format.class();
        // Entry names are UTF-16 in every level served.
        if !c.unicode {
            return Err(c.f.invalid_level_status);
        }
        let fs = c.t.fs.clone().ok_or(st.not_supported)?;
        if c.t.maximal & access::FILE_READ_DATA == 0 {
            return Err(st.access_denied);
        }
        let open = self.smb1_legacy.as_ref().map_or(0, |s| s.searches.len());
        if open >= usize::from(c.f.max_searches) {
            self.anomaly(
                AnomalyKind::LimitReached,
                None,
                "too many SMB1 searches",
                &[],
            );
            return Err(st.insufficient_resources);
        }
        let name = relative(&name);
        let (dir, pattern) = match name.rsplit_once('\\') {
            Some((d, pat)) => (d, pat),
            None => ("", name),
        };
        let pattern = if pattern.is_empty() { "*" } else { pattern }.to_owned();
        let path = match within(parse_create_name(dir), self.persona.files.path_limits) {
            Ok(path) => path,
            Err(e) => {
                self.anomaly(
                    AnomalyKind::SuspiciousPath,
                    None,
                    format!("refused search {name:?}"),
                    &[],
                );
                return Err(self.name_status(e));
            }
        };
        let meta = match fs.stat(&path).await {
            Ok(m) if m.is_directory => m,
            Ok(_) => return Err(st.not_a_directory),
            Err(e) => return Err(self.fs_status(&e)),
        };
        let limit = p.limits.max_directory_entries as usize;
        let listed = fs
            .list(&path, limit)
            .await
            .map_err(|e| self.fs_status(&e))?;
        let mut entries = Vec::with_capacity(listed.len().saturating_add(2));
        if p.files.dot_entries && (!path.is_root() || p.files.dot_entries_at_root) {
            let parent = if path.is_root() {
                meta.clone()
            } else {
                fs.stat(&path.parent())
                    .await
                    .unwrap_or_else(|_| meta.clone())
            };
            entries.push((".".to_owned(), meta.clone()));
            entries.push(("..".to_owned(), parent));
        }
        entries.extend(listed.into_iter().map(|m| (m.name.clone(), m)));
        for (name, m) in &mut entries {
            if name != "." && name != ".." {
                self.dot_hidden(m);
            }
        }
        let wanted = Pattern::new(&pattern);
        entries.retain(|(n, m)| {
            wanted.matches(n)
                && (!c.f.find_search_attributes || paths::searched(m.attributes, search))
        });
        let max_entries = usize::from(count.min(c.f.max_search_entries));
        let (data, n, last_name) = pack_entries(format, &entries, 0, max_entries, c.budget, c.f);
        let end = n >= entries.len() && (!c.f.find_late_end || n < max_entries);
        let status = if entries.is_empty() {
            st.no_such_file
        } else if n == 0 {
            st.info_length_mismatch
        } else {
            nt::SUCCESS
        };
        self.emit(SmbEvent::DirectoryList {
            session_id: u64::from(c.t.uid),
            share: c.t.share.clone(),
            path: path.to_string(),
            pattern: pattern.clone(),
            info_class: class,
            entries: u32::try_from(n).unwrap_or(u32::MAX),
            status,
        });
        if status != nt::SUCCESS {
            return Err(status);
        }
        let Some(sid) = self.legacy_alloc_sid(c.f) else {
            return Err(st.insufficient_resources);
        };
        let close =
            flags & FIND_CLOSE_AFTER_REQUEST != 0 || (end && flags & FIND_CLOSE_AT_EOS != 0);
        if !close && let Some(s) = self.smb1_legacy.as_mut() {
            s.searches.push(Search {
                sid,
                tid: c.t.tid,
                path,
                pattern,
                entries,
                cursor: n,
            });
        }
        let mut params = Vec::with_capacity(10);
        params.put_u16(sid);
        params.put_u16(u16::try_from(n).unwrap_or(u16::MAX));
        params.put_u16(u16::from(end));
        params.put_u16(0);
        params.put_u16(u16::try_from(last_name).unwrap_or(0));
        Ok((nt::SUCCESS, params, data))
    }

    /// `TRANS2_FIND_NEXT2` (MS-CIFS 2.2.6.3): continues a search, after the entry named in
    /// the request unless `SMB_FIND_CONTINUE_FROM_LAST` is set.
    fn t2_find_next(&mut self, c: &T2<'_>) -> Result<(u32, Vec<u8>, Vec<u8>), u32> {
        let st = self.persona.status;
        let mut r = Reader::new(c.params);
        let parsed = (|| {
            let sid = r.u16()?;
            let count = r.u16()?;
            let level = r.u16()?;
            let _resume_key = r.u32()?;
            let flags = r.u16()?;
            Some((sid, count, level, flags, smb_string(r.rest(), c.unicode)))
        })();
        let Some((sid, count, level, flags, name)) = parsed else {
            self.anomaly(
                AnomalyKind::MalformedRequest,
                None,
                "FIND_NEXT2 parameters",
                c.p,
            );
            return Err(st.invalid_parameter);
        };
        let format =
            find_format(level, flags, c.passthru, c.tz, c.f).ok_or(c.f.invalid_level_status)?;
        let class = format.class();
        if !c.unicode {
            return Err(c.f.invalid_level_status);
        }
        let tid = c.t.tid;
        let unknown = c.f.find_next_unknown_status.unwrap_or(c.f.bad_fid_status);
        let Some(s) = self.smb1_legacy.as_mut() else {
            return Err(unknown);
        };
        let Some(i) = s.searches.iter().position(|x| x.sid == sid && x.tid == tid) else {
            return Err(unknown);
        };
        let Some(search) = s.searches.get_mut(i) else {
            return Err(unknown);
        };
        if flags & FIND_CONTINUE_FROM_LAST == 0
            && !name.is_empty()
            && let Some(pos) = search
                .entries
                .iter()
                .position(|(n, _)| n.eq_ignore_ascii_case(&name))
        {
            search.cursor = pos.saturating_add(1);
        }
        let max_entries = usize::from(count.min(c.f.max_search_entries));
        let (data, n, last_name) = pack_entries(
            format,
            &search.entries,
            search.cursor,
            max_entries,
            c.budget,
            c.f,
        );
        let remaining = search.entries.len().saturating_sub(search.cursor);
        search.cursor = search.cursor.saturating_add(n);
        let end = search.cursor >= search.entries.len() && (!c.f.find_late_end || n < max_entries);
        let status = if remaining == 0 && !c.f.find_late_end {
            st.no_more_files
        } else if n == 0 && remaining > 0 {
            st.info_length_mismatch
        } else {
            nt::SUCCESS
        };
        let (path, pattern) = (search.path.to_string(), search.pattern.clone());
        if status != nt::SUCCESS
            || flags & FIND_CLOSE_AFTER_REQUEST != 0
            || (end && flags & FIND_CLOSE_AT_EOS != 0)
        {
            s.searches.remove(i);
        }
        self.emit(SmbEvent::DirectoryList {
            session_id: u64::from(c.t.uid),
            share: c.t.share.clone(),
            path,
            pattern,
            info_class: class,
            entries: u32::try_from(n).unwrap_or(u32::MAX),
            status,
        });
        if status != nt::SUCCESS {
            return Err(status);
        }
        let mut params = Vec::with_capacity(8);
        params.put_u16(u16::try_from(n).unwrap_or(u16::MAX));
        params.put_u16(u16::from(end));
        params.put_u16(0);
        params.put_u16(u16::try_from(last_name).unwrap_or(0));
        Ok((nt::SUCCESS, params, data))
    }

    /// `TRANS2_QUERY_FS_INFORMATION` (MS-CIFS 2.2.6.4) from the share's `volume`.
    fn t2_query_fs(&mut self, c: &T2<'_>) -> Result<(u32, Vec<u8>, Vec<u8>), u32> {
        let st = self.persona.status;
        let Some(level) = le_u16(c.params, 0) else {
            self.anomaly(
                AnomalyKind::MalformedRequest,
                None,
                "QUERY_FS parameters",
                c.p,
            );
            return Err(st.invalid_parameter);
        };
        let level = fs_level(level, c.passthru, c.f).ok_or(c.f.invalid_level_status)?;
        let vol = self
            .share_at(c.t.share_index)
            .and_then(|s| s.volume.clone())
            .ok_or(st.invalid_device_request)?;
        let (class, encoded) = match level {
            FsLevel::Fscc(class) => (class, info::fs_info(class, &vol, &c.t.share)),
            FsLevel::UnixInfo => (0, c.f.unix_info.as_ref().map(|h| (h.0.clone(), h.0.len()))),
            FsLevel::VolumeLabel => (
                fs_class::VOLUME,
                info::fs_info(fs_class::VOLUME, &vol, &c.t.share).map(|(v, _)| {
                    let label = v.get(18..).unwrap_or_default();
                    let mut b = Vec::with_capacity(7 + label.len());
                    b.put_u32(le_u32(&v, 8).unwrap_or(0));
                    b.put_u8(u8::try_from(label.len().saturating_add(2)).unwrap_or(u8::MAX));
                    b.put_slice(label);
                    b.put_u16(0);
                    let len = b.len();
                    (b, len)
                }),
            ),
            FsLevel::Allocation => (
                fs_class::SIZE,
                info::fs_info(fs_class::SIZE, &vol, &c.t.share).map(|(s, _)| {
                    let u64_at = |o: usize| crate::wire::le_u64(&s, o).unwrap_or(0);
                    let u32_at = |o: usize| le_u32(&s, o).unwrap_or(0);
                    let mut b = Vec::with_capacity(18);
                    b.put_u32(c.f.allocation_file_system_id);
                    b.put_u32(u32_at(16));
                    b.put_u32(u32::try_from(u64_at(0)).unwrap_or(u32::MAX));
                    b.put_u32(u32::try_from(u64_at(8)).unwrap_or(u32::MAX));
                    b.put_u16(u16::try_from(u32_at(20)).unwrap_or(u16::MAX));
                    (b, 18)
                }),
            ),
        };
        let result = encoded
            .ok_or(c.f.invalid_level_status)
            .and_then(|(mut b, min)| match c.f.fs_overflow_status {
                Some(status) if b.len() > c.budget => {
                    b.truncate(c.budget);
                    Ok((status, b))
                }
                _ => fit((b, min), c.budget, st.info_length_mismatch),
            });
        self.emit(SmbEvent::QueryInfo {
            session_id: u64::from(c.t.uid),
            share: c.t.share.clone(),
            path: "\\".into(),
            info_type: 2,
            info_class: class,
            status: result.as_ref().map_or_else(|s| *s, |(s, _)| *s),
        });
        result.map(|(status, data)| (status, Vec::new(), data))
    }

    /// Encodes `level` for one file; the event reports the FSCC class.
    #[allow(clippy::too_many_arguments)]
    fn t2_file_info(
        &mut self,
        c: &T2<'_>,
        level: QueryLevel,
        meta: &FileMeta,
        path: &SmbPath,
        granted: u32,
        streams: &[StreamInfo],
        (delete_pending, links): (bool, u32),
    ) -> Result<(u32, Vec<u8>, Vec<u8>), u32> {
        let p = self.persona.clone();
        let st = p.status;
        let full = path.to_string();
        let ctx = FileInfoCtx {
            meta,
            full_name: &full,
            granted_access: granted,
            mode: p.files.mode,
            alignment: p.files.alignment_requirement,
            stream_name: &p.files.default_stream_name,
            streams,
            delete_pending,
            links,
            alternate_name: p.files.alternate_name.as_ref(),
            is_root: path.is_root(),
            position: 0,
        };
        let name_info = || {
            let n = utf16le(&full);
            let mut b = Vec::with_capacity(4 + n.len());
            b.put_u32(u32::try_from(n.len()).unwrap_or(0));
            b.put_slice(&n);
            (b, 4)
        };
        let encoded = match level {
            // Classes that SMB2 answers by persona rule are not passed through here.
            QueryLevel::Fscc(
                file_class::NAME
                | file_class::DISPOSITION
                | file_class::ALLOCATION
                | file_class::END_OF_FILE,
            ) => None,
            QueryLevel::Fscc(class) => info::file_info(class, &ctx),
            QueryLevel::Name => Some(name_info()),
            QueryLevel::Standard => {
                let length = usize::from(c.f.standard_info_bytes.unwrap_or(22));
                info::file_info(file_class::STANDARD, &ctx).map(|(mut b, _)| {
                    b.truncate(22);
                    b.resize(length, 0);
                    (b, length)
                })
            }
            QueryLevel::CifsBasic => {
                info::file_info(file_class::BASIC, &ctx).map(|(mut b, fixed)| {
                    match c.f.basic_info_bytes {
                        Some(length) => {
                            b.truncate(usize::from(length));
                            let len = b.len();
                            (b, len)
                        }
                        None => (b, fixed),
                    }
                })
            }
            QueryLevel::All => {
                let basic = info::file_info(file_class::BASIC, &ctx);
                let standard = info::file_info(file_class::STANDARD, &ctx);
                basic.zip(standard).map(|((mut b, _), (s, _))| {
                    b.put_slice(s.get(..22).unwrap_or(&s));
                    b.put_u16(0);
                    b.put_u32(meta.ea_size);
                    b.put_slice(&name_info().0);
                    (b, 72)
                })
            }
        };
        let result = encoded
            .ok_or(c.f.invalid_level_status)
            .and_then(|e| fit(e, c.budget, st.info_length_mismatch));
        self.emit(SmbEvent::QueryInfo {
            session_id: u64::from(c.t.uid),
            share: c.t.share.clone(),
            path: full,
            info_type: 1,
            info_class: level.class(),
            status: result.as_ref().map_or_else(|s| *s, |(s, _)| *s),
        });
        result.map(|(status, data)| (status, vec![0, 0], data))
    }

    /// `TRANS2_QUERY_PATH_INFORMATION` (MS-CIFS 2.2.6.6), with the tree's maximal access.
    async fn t2_query_path(&mut self, c: &T2<'_>) -> Result<(u32, Vec<u8>, Vec<u8>), u32> {
        let st = self.persona.status;
        let mut r = Reader::new(c.params);
        let parsed = (|| {
            let level = r.u16()?;
            let _reserved = r.u32()?;
            Some((level, smb_string(r.rest(), c.unicode)))
        })();
        let Some((level, name)) = parsed else {
            self.anomaly(
                AnomalyKind::MalformedRequest,
                None,
                "QUERY_PATH parameters",
                c.p,
            );
            return Err(st.invalid_parameter);
        };
        let level = query_level(level, c.passthru, c.f).ok_or(c.f.invalid_level_status)?;
        let fs = c.t.fs.clone().ok_or(st.invalid_device_request)?;
        if c.t.maximal & access::FILE_READ_ATTRIBUTES == 0 {
            return Err(st.access_denied);
        }
        let limits = self.persona.files.path_limits;
        let path = match within(parse_create_name(relative(&name)), limits) {
            Ok(path) => path,
            Err(e) => {
                self.anomaly(
                    AnomalyKind::SuspiciousPath,
                    None,
                    format!("refused query {name:?}"),
                    &[],
                );
                return Err(self.name_status(e));
            }
        };
        if let Some(status) = st.delete_pending
            && self.delete_pending(&name_key(&c.t.share, &path))
        {
            return Err(status);
        }
        let mut meta = fs.stat(&path).await.map_err(|e| self.fs_status(&e))?;
        self.dot_hidden(&mut meta);
        let mut streams = Vec::new();
        if level.class() == file_class::STREAM && fs.has_streams() {
            let limit = self.persona.limits.max_directory_entries as usize;
            let listed = stream_list(&fs, &path, limit).await;
            streams = listed.map_err(|e| self.fs_status(&e))?.1;
        }
        let links = self.link_count(&fs, &path, meta.is_directory, false).await;
        self.t2_file_info(
            c,
            level,
            &meta,
            &path,
            c.t.maximal,
            &streams,
            (false, links),
        )
    }

    /// `TRANS2_QUERY_FILE_INFORMATION` (MS-CIFS 2.2.6.8) on an open `FID`.
    async fn t2_query_file(&mut self, c: &T2<'_>) -> Result<(u32, Vec<u8>, Vec<u8>), u32> {
        let p = self.persona.clone();
        let st = p.status;
        let (Some(fid), Some(level)) = (le_u16(c.params, 0), le_u16(c.params, 2)) else {
            self.anomaly(
                AnomalyKind::MalformedRequest,
                None,
                "QUERY_FILE parameters",
                c.p,
            );
            return Err(st.invalid_parameter);
        };
        let level = query_level(level, c.passthru, c.f).ok_or(c.f.invalid_level_status)?;
        let v = self.legacy_fid(fid, c.t).ok_or(c.f.bad_fid_status)?;
        let Some(o) = self.opens.get(&v) else {
            return Err(c.f.bad_fid_status);
        };
        let granted = o.granted;
        let mut filesystem = None;
        let (path, meta) = match &o.target {
            Target::File {
                path,
                meta,
                fs,
                handle,
                ..
            } => {
                let (path, meta, fs) = (path.clone(), meta.clone(), fs.clone());
                let mut fresh = fs.stat_open(handle.id, &path).await.unwrap_or(meta);
                self.dot_hidden(&mut fresh);
                filesystem = Some(fs);
                (path, fresh)
            }
            Target::Pipe { name, .. } => {
                if let Some(status) = c.f.pipe_query_status {
                    return Err(status);
                }
                let po = p.files.pipe_open;
                (
                    SmbPath::parse(name),
                    FileMeta {
                        name: name.clone(),
                        is_directory: false,
                        size: po.end_of_file,
                        allocation_size: po.allocation_size,
                        creation_time: po.time,
                        last_access_time: po.time,
                        last_write_time: po.time,
                        change_time: po.time,
                        attributes: po.attributes,
                        file_id: 0,
                        short_name: None,
                        ea_size: 0,
                        security_descriptor: None,
                    },
                )
            }
        };
        let open_on = filesystem.clone();
        let mut unnamed = None;
        let mut streams = Vec::new();
        if level.class() == file_class::STREAM
            && let Some(fs) = filesystem.filter(|f| f.has_streams())
        {
            let limit = self.persona.limits.max_directory_entries as usize;
            let listed = stream_list(&fs, &path, limit).await;
            (unnamed, streams) = listed.map_err(|e| self.fs_status(&e))?;
        }
        let meta = unnamed.unwrap_or(meta);
        let mut pending = (false, 1);
        if let Some(fs) = &open_on {
            pending.0 = self.opens.get(&v).is_some_and(|o| o.disposed)
                || self.delete_pending(&name_key(&c.t.share, &path));
            pending.1 = self
                .link_count(fs, &path, meta.is_directory, pending.0)
                .await;
        }
        self.t2_file_info(c, level, &meta, &path, granted, &streams, pending)
    }
}
