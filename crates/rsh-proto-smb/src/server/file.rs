//! `CREATE`, `CLOSE`, `READ`, `WRITE`, `FLUSH`, `LOCK`, `QUERY_DIRECTORY`, `QUERY_INFO`,
//! `SET_INFO`, `CHANGE_NOTIFY` and `CANCEL`.

use std::sync::Arc;
use std::time::Duration;

use tokio::time::Instant;

use super::meta::Object;
use super::oplock::{Arbitration, Newcomer, parent_lease_key};
use super::path::{
    NameError, Pattern, names_stream, names_unnamed_stream, parse_create_name,
    parse_create_name_with, renamed_stream, resolve_create_name, within, without_stream,
};
use super::{
    Conn, Enumeration, FsOpen, Open, PendingNotify, PendingRead, Reply, Request, Target, file_key,
    name_key, nt,
};
use crate::events::{AnomalyKind, SessionKind, SessionPrincipal, SmbEvent};
use crate::fs::{
    ATTR_DIRECTORY, ATTR_READONLY, BasicInfo, FileMeta, FsError, OpenId, OpenIntent, SmbFilesystem,
    SmbPath, StreamInfo, is_below,
};
use crate::host::{Role, ServiceStart};
use crate::persona::{
    CreatePersona, PipePersona, PipeService, QueryPersona, SetInfoPersona, ShareKind, StatusTable,
    VolumePersona,
};
use crate::rpc::{HostCtx, RpcCaller, RpcNote, RpcPipe};
use crate::scope::Sharing;
use crate::smb2::info::{self, FileInfoCtx};
use crate::smb2::{self, FileId, Header, cmd, flags, msg};
use crate::wire::{Put, from_utf16le};

/// Access mask bits.
pub(crate) mod access {
    pub(crate) const FILE_READ_ATTRIBUTES: u32 = 0x0000_0080;
    pub(crate) const FILE_READ_DATA: u32 = 0x0000_0001;
    pub(crate) const FILE_WRITE_DATA: u32 = 0x0000_0002;
    pub(crate) const FILE_APPEND_DATA: u32 = 0x0000_0004;
    pub(crate) const FILE_EXECUTE: u32 = 0x0000_0020;
    pub(crate) const FILE_WRITE_EA: u32 = 0x0000_0010;
    pub(crate) const FILE_WRITE_ATTRIBUTES: u32 = 0x0000_0100;
    pub(crate) const DELETE: u32 = 0x0001_0000;
    pub(crate) const READ_CONTROL: u32 = 0x0002_0000;
    pub(crate) const ACCESS_SYSTEM_SECURITY: u32 = 0x0100_0000;
    pub(crate) const MAXIMUM_ALLOWED: u32 = 0x0200_0000;
    pub(crate) const GENERIC_ALL: u32 = 0x1000_0000;
    pub(crate) const GENERIC_EXECUTE: u32 = 0x2000_0000;
    pub(crate) const GENERIC_WRITE: u32 = 0x4000_0000;
    pub(crate) const GENERIC_READ: u32 = 0x8000_0000;
}

/// Create dispositions.
mod disposition {
    pub(super) const SUPERSEDE: u32 = 0;
    pub(super) const OPEN: u32 = 1;
    pub(super) const CREATE: u32 = 2;
    pub(super) const OVERWRITE: u32 = 4;
    pub(super) const OVERWRITE_IF: u32 = 5;
}

/// Create options.
const OPT_DIRECTORY_FILE: u32 = 0x0000_0001;
const OPT_NON_DIRECTORY_FILE: u32 = 0x0000_0040;
const OPT_DELETE_ON_CLOSE: u32 = 0x0000_1000;
const OPT_OPEN_BY_FILE_ID: u32 = 0x0000_2000;

/// Create actions.
const ACTION_SUPERSEDED: u32 = 0;
pub(super) const ACTION_OPENED: u32 = 1;
const ACTION_CREATED: u32 = 2;
const ACTION_OVERWRITTEN: u32 = 3;

/// `QUERY_DIRECTORY` flags.
const QD_RESTART_SCANS: u8 = 0x01;
const QD_RETURN_SINGLE_ENTRY: u8 = 0x02;
const QD_REOPEN: u8 = 0x10;

/// `CLOSE` flag `SMB2_CLOSE_FLAG_POSTQUERY_ATTRIB`.
const CLOSE_POSTQUERY_ATTRIB: u16 = 0x0001;

/// Whether a read or write of `length` bytes at `offset` stays inside the signed 64-bit range
/// of file positions (MS-FSA 2.1.5.2 and 2.1.5.3 refuse anything beyond it).
pub(crate) fn range_is_valid(offset: u64, length: usize) -> bool {
    let length = u64::try_from(length).unwrap_or(u64::MAX);
    offset
        .checked_add(length)
        .is_some_and(|end| i64::try_from(end).is_ok())
}

/// Info types.
const INFO_FILE: u8 = 1;
const INFO_FILESYSTEM: u8 = 2;
const INFO_SECURITY: u8 = 3;
const INFO_QUOTA: u8 = 4;
/// `SE_DACL_PROTECTED`, in the high byte of a descriptor's control word.
const SD_DACL_PROTECTED: u8 = 0x10;

/// Maps generic rights to specific file rights.
pub(crate) fn map_generic(a: u32) -> u32 {
    let mut m = a & !(access::GENERIC_ALL
        | access::GENERIC_EXECUTE
        | access::GENERIC_WRITE
        | access::GENERIC_READ);
    if a & access::GENERIC_READ != 0 {
        m |= 0x0012_0089;
    }
    if a & access::GENERIC_WRITE != 0 {
        m |= 0x0012_0116;
    }
    if a & access::GENERIC_EXECUTE != 0 {
        m |= 0x0012_00A0;
    }
    if a & access::GENERIC_ALL != 0 {
        m |= 0x001F_01FF;
    }
    m
}

/// The part of `full` that a query for the parts `wanted` returns to an open with `granted`
/// access, or the status that refuses the query (MS-FSA 2.1.5.13: READ_CONTROL for owner,
/// group, DACL and label; ACCESS_SYSTEM_SECURITY, never granted here, for the SACL).
pub(crate) fn security_reply(
    st: &StatusTable,
    full: Vec<u8>,
    wanted: u32,
    granted: u32,
) -> Result<Vec<u8>, u32> {
    let needs_read_control = wanted
        & (info::secinfo::OWNER
            | info::secinfo::GROUP
            | info::secinfo::DACL
            | info::secinfo::LABEL)
        != 0;
    if (wanted & info::secinfo::SACL != 0 && granted & access::ACCESS_SYSTEM_SECURITY == 0)
        || (needs_read_control && granted & access::READ_CONTROL == 0)
    {
        return Err(st.access_denied);
    }
    let sd = if full.is_empty() {
        full
    } else {
        info::filter_security_descriptor(&full, wanted).unwrap_or(full)
    };
    if sd.is_empty() {
        Err(st.not_supported)
    } else {
        Ok(sd)
    }
}

/// Why a `FileBasicInformation` buffer is refused.
pub(crate) enum BasicError {
    /// Shorter than the 40-byte structure.
    Length,
    /// Attributes that the object cannot carry.
    Invalid,
}

/// `FILE_ATTRIBUTE_VALID_SET_FLAGS` (MS-FSA): the attributes a client may set.
const ATTR_VALID_SET: u32 = 0x0000_31A7;
/// `FILE_ATTRIBUTE_TEMPORARY`.
const ATTR_TEMPORARY: u32 = 0x0000_0100;

/// Decodes `FileBasicInformation` (MS-FSCC 2.4.7) with the MS-FSA 2.1.5.14.2 rules: a time
/// of 0 or -1 (and -2) leaves the stored time unchanged; attributes 0 leave them unchanged.
pub(crate) fn parse_basic_info(
    data: &[u8],
    is_dir: bool,
    rules: Option<&SetInfoPersona>,
) -> Result<crate::fs::BasicInfo, BasicError> {
    let field = |off: usize| crate::wire::le_u64(data, off);
    let (Some(c), Some(a), Some(w), Some(ch)) = (field(0), field(8), field(16), field(24)) else {
        return Err(BasicError::Length);
    };
    let Some(attrs) = crate::wire::le_u32(data, 32).filter(|_| data.len() >= 40) else {
        return Err(BasicError::Length);
    };
    // 0, -1 and -2 leave the time alone; any other negative value is invalid.
    let latest = rules.is_some_and(|r| r.negative_times_are_latest);
    let time = |t: u64| match i64::from_le_bytes(t.to_le_bytes()) {
        -2..=0 => Ok(None),
        v if v < 0 && latest => Ok(Some(i64::MAX.unsigned_abs())),
        v if v < 0 => Err(BasicError::Invalid),
        _ => Ok(Some(t)),
    };
    let (c, a, w, ch) = (time(c)?, time(a)?, time(w)?, time(ch)?);
    let drops_directory = rules.is_some_and(|r| r.directory_bit_on_file_ignored);
    let attrs = if drops_directory && !is_dir {
        attrs & !crate::fs::ATTR_DIRECTORY
    } else {
        attrs
    };
    let attributes = if attrs == 0 {
        None
    } else {
        if attrs & crate::fs::ATTR_DIRECTORY != 0 && !is_dir {
            return Err(BasicError::Invalid);
        }
        if attrs & ATTR_TEMPORARY != 0 && is_dir {
            return Err(BasicError::Invalid);
        }
        let mut v = attrs & ATTR_VALID_SET & !crate::fs::ATTR_NORMAL;
        if is_dir {
            v |= crate::fs::ATTR_DIRECTORY;
        } else if v == 0 {
            v = crate::fs::ATTR_NORMAL;
        }
        Some(v)
    };
    Ok(crate::fs::BasicInfo {
        creation_time: c,
        last_access_time: a,
        last_write_time: w,
        change_time: ch,
        attributes,
    })
}

/// File information of class `class`, or the status that answers instead.
fn file_answer(
    st: &StatusTable,
    rules: Option<&QueryPersona>,
    class: u8,
    ctx: &FileInfoCtx<'_>,
) -> Result<(Vec<u8>, usize), u32> {
    use info::file_class as f;
    let mut minimum = None;
    let served = match rules {
        Some(r) => {
            if let Some(mask) = r.file_class_access.get(&class)
                && ctx.granted_access & mask == 0
            {
                return Err(st.access_denied);
            }
            if let Some(status) = r.file_class_status.get(&class) {
                return Err(*status);
            }
            minimum = r.file_class_minimum.get(&class).copied();
            match class {
                f::NAME => r.name_information,
                f::DISPOSITION | f::ALLOCATION | f::END_OF_FILE => r.set_classes_readable,
                _ => true,
            }
        }
        None => !matches!(
            class,
            f::NAME | f::DISPOSITION | f::ALLOCATION | f::END_OF_FILE
        ),
    };
    let (data, fixed) = served
        .then(|| info::file_info(class, ctx))
        .flatten()
        .ok_or(st.invalid_info_class)?;
    Ok((data, minimum.map_or(fixed, |m| m as usize)))
}

/// File-system information of class `class`, or the status that answers instead.
fn fs_answer(
    st: &StatusTable,
    rules: Option<&QueryPersona>,
    class: u8,
    volume: &VolumePersona,
    share: &str,
) -> Result<(Vec<u8>, usize), u32> {
    if let Some(status) = rules.and_then(|r| r.fs_class_status.get(&class)) {
        return Err(*status);
    }
    let served = class != info::fs_class::LABEL || rules.is_some_and(|r| r.label_information);
    let (data, fixed) = served
        .then(|| info::fs_info(class, volume, share))
        .flatten()
        .ok_or(st.invalid_info_class)?;
    let minimum = rules.and_then(|r| r.fs_class_minimum.get(&class));
    Ok((data, minimum.map_or(fixed, |m| *m as usize)))
}

/// `path` with its last component spelt as the filesystem keeps it.
fn on_disk(path: &SmbPath, name: &str) -> SmbPath {
    if path.name().eq_ignore_ascii_case(name) && !path.is_root() {
        path.parent().join(name)
    } else {
        path.clone()
    }
}

/// Whether the directory that would hold `path` is there.
async fn parent_exists(fs: &Arc<dyn SmbFilesystem>, path: &SmbPath) -> bool {
    path.components().len() <= 1 || fs.stat(&path.parent()).await.is_ok_and(|m| m.is_directory)
}

/// The status of a name that does not parse.
fn name_status(e: NameError, st: &StatusTable) -> u32 {
    match e {
        NameError::InvalidParameter => st.invalid_parameter,
        NameError::PathNotFound => st.object_path_not_found,
        NameError::NameInvalid => st.object_name_invalid,
        NameError::SyntaxBad => st.object_path_syntax_bad,
        NameError::StreamNotFound => st.object_name_not_found,
    }
}

/// Whether a `SET_INFO` buffer of file class `class` cannot hold what the class needs.
fn short_set_buffer(class: u8, data: &[u8], mode_bits: Option<u32>) -> bool {
    let needs = match class {
        info::file_class::DISPOSITION => 1,
        info::file_class::POSITION | info::file_class::END_OF_FILE => 8,
        info::file_class::ALLOCATION => 8,
        info::file_class::MODE => 4,
        _ => return false,
    };
    // FILE_WRITE_THROUGH, SEQUENTIAL_ONLY, NO_INTERMEDIATE_BUFFERING, both synchronous I/O
    // forms and DELETE_ON_CLOSE are the modes there are (MS-FSA 2.1.5.15.6).
    let modes = mode_bits.unwrap_or(0x103E);
    data.len() < needs
        || (class == info::file_class::MODE
            && crate::wire::le_u32(data, 0).is_some_and(|m| m & !modes != 0))
}

fn is_utf16(b: &[u8]) -> bool {
    let units = b.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]]));
    char::decode_utf16(units).all(|c| c.is_ok())
}

fn is_read_only_file(m: &FileMeta) -> bool {
    !m.is_directory && m.attributes & ATTR_READONLY != 0
}

/// Puts the response contexts in the persona's order, each name once. Without an order they
/// stay as the request had them.
fn order_contexts(contexts: &mut Vec<(&[u8], Vec<u8>)>, order: &[String]) {
    if order.is_empty() {
        return;
    }
    contexts.sort_by_key(|(name, _)| {
        let place = order.iter().position(|n| n.as_bytes() == *name);
        place.unwrap_or(order.len())
    });
    let mut seen: Vec<&[u8]> = Vec::new();
    contexts.retain(|(name, _)| {
        let new = !seen.contains(name);
        seen.push(name);
        new
    });
}

/// The status of a `CREATE` that is wrong whatever it names.
fn refused_request(r: &CreatePersona, c: &msg::CreateReq, invalid: u32) -> Option<u32> {
    let directory = c.options & OPT_DIRECTORY_FILE != 0;
    let replaces = matches!(
        c.disposition,
        disposition::SUPERSEDE | disposition::OVERWRITE | disposition::OVERWRITE_IF
    );
    let bad_context = r.strict_contexts
        && c.contexts.iter().any(|(name, data)| match name.as_slice() {
            n if n.len() < 4 => true,
            b"RqLs" => data.len() != 32 && data.len() != 52,
            b"DHnQ" | b"DHnC" => data.len() != 16,
            b"DH2Q" => data.len() != 32,
            b"DH2C" => data.len() != 36,
            b"AlSi" => data.len() != 8,
            b"MxAc" => !data.is_empty() && data.len() != 8,
            b"QFid" => !data.is_empty(),
            b"TWrp" => data.len() != 8,
            b"ExtA" => crate::ea::parse(data).map_or(true, |l| {
                l.is_empty() || l.iter().any(|e| e.name.is_empty())
            }),
            b"SecD" => data.is_empty(),
            _ => false,
        });
    if bad_context {
        Some(invalid)
    } else if c.impersonation_level > r.max_impersonation_level {
        Some(r.bad_impersonation_level)
    } else if c.options & r.refused_options != 0
        || c.disposition > disposition::OVERWRITE_IF
        || (r.refuse_directory_replace
            && directory
            && (c.options & OPT_NON_DIRECTORY_FILE != 0
                || (replaces && !r.share_access_after_lookup)))
        || (directory && c.file_attributes & r.directory_refused_attributes != 0)
    {
        Some(invalid)
    } else {
        None
    }
}

/// The status of a `CREATE` that the attributes of what it names refuse.
fn refused_on(
    r: &CreatePersona,
    meta: &FileMeta,
    c: &msg::CreateReq,
    explicit: u32,
    access_denied: u32,
) -> Option<u32> {
    let replaces = matches!(
        c.disposition,
        disposition::SUPERSEDE | disposition::OVERWRITE | disposition::OVERWRITE_IF
    );
    if is_read_only_file(meta) {
        if explicit & r.read_only_denies != 0 {
            return Some(access_denied);
        }
        if c.options & OPT_DELETE_ON_CLOSE != 0 {
            return Some(r.cannot_delete);
        }
    }
    let repeats =
        replaces && !(r.supersede_replaces_attributes && c.disposition == disposition::SUPERSEDE);
    (repeats && meta.attributes & r.replace_must_repeat & !c.file_attributes != 0)
        .then_some(access_denied)
}

/// The attributes of a file or directory that a `CREATE` asking for `requested` makes.
fn stored_attributes(r: &CreatePersona, requested: u32, directory: bool) -> u32 {
    let kept = requested & r.kept_attributes;
    if directory {
        kept | ATTR_DIRECTORY
    } else {
        kept | r.new_file_attributes
    }
}

pub(super) fn attrs_of(m: &FileMeta) -> msg::OpenAttrs {
    msg::OpenAttrs {
        creation_time: m.creation_time,
        last_access_time: m.last_access_time,
        last_write_time: m.last_write_time,
        change_time: m.change_time,
        allocation_size: if m.is_directory { 0 } else { m.allocation_size },
        end_of_file: if m.is_directory { 0 } else { m.size },
        attributes: m.attributes,
    }
}

/// Whether the open directory has an entry: such a directory cannot be marked for deletion.
pub(super) async fn holds_entries(
    fs: &Arc<dyn SmbFilesystem>,
    open: OpenId,
    path: &SmbPath,
) -> bool {
    matches!(fs.list_open(open, path, 1).await, Ok(l) if !l.is_empty())
}

impl Conn {
    pub(super) fn share_writable(&self, share_index: usize, fs: &Arc<dyn SmbFilesystem>) -> bool {
        self.share_at(share_index).is_some_and(|s| s.writable) && fs.writable()
    }

    /// Tells watchers the write time of the handles whose delay is over.
    pub(crate) fn expire_write_times(&mut self, now: Instant) {
        let (due, keep): (Vec<_>, Vec<_>) = std::mem::take(&mut self.write_times)
            .into_iter()
            .partition(|(_, at)| *at <= now);
        self.write_times = keep;
        for (volatile, _) in due {
            let Some(o) = self.opens.get_mut(&volatile) else {
                continue;
            };
            o.unreported_write = false;
            let Target::File { path, .. } = &o.target else {
                continue;
            };
            let (share, path) = (o.share_name.clone(), path.clone());
            self.report(&share, &path, None, |r| &r.file_written);
        }
    }

    /// Removes an open without filesystem side effects (logoff, connection teardown).
    pub(crate) fn drop_open(&mut self, volatile: u64) {
        if let Some(o) = self.opens.remove(&volatile) {
            self.scope_dirty = true;
            self.notifies.retain(|n| n.volatile != volatile);
            self.end_watch(volatile);
            self.pending_reads.retain(|r| r.volatile != volatile);
            self.write_times.retain(|(v, _)| *v != volatile);
            self.release_locks(volatile);
            self.release_lease(&o);
            if let Target::File { path, handle, .. } = &o.target {
                if o.unreported_write {
                    self.report(&o.share_name, path, None, |r| &r.file_write_closed);
                }
                self.emit(SmbEvent::FileClose {
                    open: handle.id,
                    session_id: o.session_id,
                    share: o.share_name.clone(),
                    path: path.to_string(),
                    bytes_read: o.bytes_read,
                    bytes_written: o.bytes_written,
                });
            }
        }
    }

    /// Closes an open: completes pending notifies, applies delete-on-close, emits the event.
    pub(crate) async fn close_open(&mut self, volatile: u64) -> Option<Open> {
        let o = self.opens.remove(&volatile)?;
        self.write_times.retain(|(v, _)| *v != volatile);
        self.scope_dirty = true;
        let pending: Vec<PendingNotify> = {
            let (mine, rest): (Vec<_>, Vec<_>) = self
                .notifies
                .drain(..)
                .partition(|n| n.volatile == volatile);
            self.notifies = rest;
            mine
        };
        for n in pending {
            self.complete_notify(&n, nt::NOTIFY_CLEANUP, None);
        }
        self.end_watch(volatile);
        let (reads, rest): (Vec<_>, Vec<_>) = std::mem::take(&mut self.pending_reads)
            .into_iter()
            .partition(|r| r.volatile == volatile);
        self.pending_reads = rest;
        let st = self.persona.status;
        for r in reads {
            self.complete_read(&r, st.pending_read_closed.unwrap_or(st.pipe_empty), &[]);
        }
        self.release_locks(volatile);
        self.release_lease(&o);
        let delete = self.delete_at_close(&o);
        if let Target::File {
            path,
            fs,
            handle,
            meta,
            ..
        } = &o.target
        {
            let mut deleted = false;
            if delete && self.share_writable(o.share_index, fs) {
                let last_name =
                    !fs.has_hard_links() || fs.link_count(path).await.is_ok_and(|n| n <= 1);
                let now = self.now_filetime();
                let status = match fs.delete_open(handle.id, path, now).await {
                    Ok(()) => nt::SUCCESS,
                    Err(e) => self.fs_status(&e),
                };
                self.emit(SmbEvent::FileModify {
                    session_id: o.session_id,
                    share: o.share_name.clone(),
                    path: path.to_string(),
                    operation: "delete".into(),
                    target: None,
                    offset: None,
                    length: None,
                    accepted: status == nt::SUCCESS,
                    status,
                    open: Some(handle.id),
                });
                if status == nt::SUCCESS {
                    deleted = true;
                    if last_name {
                        self.kept.forget(&o.share_name, meta.file_id);
                    }
                    self.break_directory_of(&o.share_name, path, o.parent_lease_key);
                    if meta.is_directory {
                        self.report_gone(&o.share_name, path);
                        self.report(&o.share_name, path, None, |r| &r.directory_deleted);
                    } else {
                        self.report(&o.share_name, path, None, |r| &r.file_deleted);
                    }
                }
            }
            if !deleted && o.unreported_write {
                self.report(&o.share_name, path, None, |r| &r.file_write_closed);
                self.break_directory_of(&o.share_name, path, o.parent_lease_key);
            }
            self.emit(SmbEvent::FileClose {
                open: handle.id,
                session_id: o.session_id,
                share: o.share_name.clone(),
                path: path.to_string(),
                bytes_read: o.bytes_read,
                bytes_written: o.bytes_written,
            });
        }
        Some(o)
    }

    /// The file `meta` of `share` that was at `from` is at `to` now, renamed through this
    /// connection: its opens here and on the other connections of the scope follow, and a
    /// mark for deletion set on the old name is gone.
    pub(crate) fn renamed(
        &mut self,
        share: &str,
        meta: &FileMeta,
        hard_links: bool,
        from: &SmbPath,
        to: &SmbPath,
    ) {
        let (old_name, new_name) = (name_key(share, from), name_key(share, to));
        let old_file = file_key(share, from, Some(meta), hard_links);
        let new_file = file_key(share, to, Some(meta), hard_links);
        self.follow_rename(&old_name, to);
        self.orphans.remove(&old_name);
        if let Some(scope) = &self.scope {
            let told = scope.renamed(&old_file, &old_name, &new_file, &new_name, to);
            self.delivering.extend(told);
        }
    }

    /// The opens of the name `name` are of the file at `to` now: so are their byte-range
    /// locks and the lease that caches them, which would otherwise be looked for, and
    /// broken, under the old one.
    pub(crate) fn follow_rename(&mut self, name: &str, to: &SmbPath) {
        let moved: Vec<u64> = self
            .opens
            .iter()
            .filter(|(_, o)| o.name_key().as_deref() == Some(name))
            .map(|(v, _)| *v)
            .collect();
        for volatile in moved {
            let Some(o) = self.opens.get_mut(&volatile) else {
                continue;
            };
            let from = o.file_key();
            o.disposed = false;
            let Target::File { path, .. } = &mut o.target else {
                continue;
            };
            *path = to.clone();
            let (file, key) = (o.file_key(), o.lease_key);
            if let (Some(from), Some(file)) = (&from, &file) {
                self.locks.rename(volatile, from, file);
            }
            let renamed = name_key(&o.share_name, to);
            if let (Some(file), Some(lease)) = (file, key.and_then(|k| self.leases.get_mut(&k))) {
                lease.file = file;
                lease.name = renamed;
            }
            self.scope_dirty = true;
        }
    }

    /// Whether closing `o`, which is no longer among the opens, deletes its file: it was
    /// asked for through it, or the open that asked has closed before. Where a file marked for
    /// deletion stays until its last open closes, one of the others does it.
    fn delete_at_close(&mut self, o: &Open) -> bool {
        let name = o.name_key();
        let wanted = o.delete_option || o.disposed;
        let (Some(name), Some(_)) = (name, self.persona.status.delete_pending) else {
            return wanted;
        };
        let others = self
            .opens
            .values()
            .any(|other| other.name_key().as_deref() == Some(&name))
            || self
                .scope
                .as_ref()
                .is_some_and(|s| s.name_open_elsewhere(&name));
        if others {
            if wanted {
                match &self.scope {
                    Some(scope) => scope.orphan(&name),
                    None => {
                        self.orphans.insert(name);
                    }
                }
                // Watches of a directory on its way out end now, not when it goes.
                if let Target::File { path, meta, .. } = &o.target
                    && meta.is_directory
                    && !o.disposed
                {
                    self.report_gone(&o.share_name, path);
                }
            }
            return false;
        }
        let left = match &self.scope {
            Some(scope) => scope.take_orphan(&name),
            None => self.orphans.remove(&name),
        };
        wanted || left
    }

    /// Clears the mark for deletion of the name `name` (an [`Open::name_key`]): on the opens
    /// of this connection, on those of the other connections of the scope, and where an open
    /// that has closed left it.
    pub(crate) fn unmark(&mut self, name: &str) {
        for o in self.opens.values_mut() {
            if o.disposed && o.name_key().as_deref() == Some(name) {
                o.disposed = false;
                self.scope_dirty = true;
            }
        }
        self.orphans.remove(name);
        if let Some(scope) = &self.scope {
            let told = scope.unmark(name);
            self.delivering.extend(told);
        }
    }

    /// Whether the name `name` (an [`Open::name_key`]) is marked for deletion.
    pub(crate) fn delete_pending(&self, name: &str) -> bool {
        self.opens
            .values()
            .any(|o| o.disposed && o.name_key().as_deref() == Some(name))
            || self.orphans.contains(name)
            || self.scope.as_ref().is_some_and(|s| s.delete_pending(name))
    }

    /// Closes the opens that asked for their file to be deleted when closed, and those of
    /// files left for their last close.
    pub(crate) async fn close_delete_on_close(&mut self) {
        let mut doomed: Vec<u64> = self
            .opens
            .iter()
            .filter(|(_, o)| {
                o.delete_option
                    || o.disposed
                    || o.name_key().is_some_and(|f| {
                        self.orphans.contains(&f)
                            || self.scope.as_ref().is_some_and(|s| s.orphaned(&f))
                    })
            })
            .map(|(k, _)| *k)
            .collect();
        doomed.sort_unstable();
        for v in doomed {
            self.close_open(v).await;
        }
    }

    pub(super) fn alloc_file_id(&mut self) -> FileId {
        let f = &self.persona.files;
        let (ps, vs) = (f.persistent_id, f.volatile_id);
        for _ in 0..64 {
            let n = self.counters.volatile;
            self.counters.volatile = n.wrapping_add(1);
            let volatile = vs.nth(n, self.random_u64());
            if volatile != u64::MAX && !self.opens.contains_key(&volatile) {
                let m = self.counters.persistent;
                self.counters.persistent = m.wrapping_add(1);
                let persistent = ps.nth(m, self.random_u64());
                return FileId {
                    persistent,
                    volatile,
                };
            }
        }
        let v = self.random_u64() & 0x7FFF_FFFF_FFFF_FFFF;
        FileId {
            persistent: v,
            volatile: v,
        }
    }

    pub(crate) async fn create(&mut self, req: &Request<'_>) -> Reply {
        let st = self.persona.status;
        let Some(c) = msg::parse_create(req.msg, 16) else {
            self.anomaly(
                AnomalyKind::MalformedRequest,
                Some(cmd::CREATE),
                "undecodable create",
                req.msg,
            );
            return Reply::err(st.invalid_parameter);
        };
        let odd = c.name.len() % 2 != 0;
        let name = from_utf16le(&c.name);
        let Some(tree) = self.tree(req) else {
            return Reply::err(st.network_name_deleted);
        };
        let (kind, share_name, share_index, maximal, fs) = (
            tree.kind,
            tree.share_name.clone(),
            tree.share_index,
            tree.maximal_access,
            tree.fs.clone(),
        );
        if self.opens.len() >= self.persona.limits.max_opens as usize {
            self.anomaly(
                AnomalyKind::LimitReached,
                Some(cmd::CREATE),
                "too many opens",
                &[],
            );
            return Reply::err(st.insufficient_resources);
        }
        if c.desired_access & access::ACCESS_SYSTEM_SECURITY != 0 {
            return Reply::err(st.privilege_not_held);
        }
        if kind != ShareKind::Pipe
            && let Some(rules) = self.persona.files.create
        {
            if odd || !is_utf16(&c.name) {
                return Reply::err(rules.illegal_character);
            }
        } else if odd {
            return Reply::err(st.invalid_parameter);
        }
        match (kind, fs) {
            (ShareKind::Pipe, _) => self.create_pipe(req, &name, &c, &share_name, share_index),
            (_, Some(fs)) => {
                self.create_file(req, &name, &c, &share_name, share_index, maximal, fs)
                    .await
            }
            (_, None) => Reply::err(st.not_supported),
        }
    }

    pub(super) fn create_pipe(
        &mut self,
        req: &Request<'_>,
        name: &str,
        c: &msg::CreateReq,
        share_name: &str,
        share_index: usize,
    ) -> Reply {
        let p = self.persona.clone();
        let st = p.status;
        if name.is_empty()
            && let Some(status) = st.empty_pipe_name
        {
            self.emit(SmbEvent::PipeOpen {
                session_id: req.session_id,
                name: String::new(),
                accepted: false,
            });
            return Reply::err(status);
        }
        let found = p.pipe(name).map(|(i, _)| i);
        self.emit(SmbEvent::PipeOpen {
            session_id: req.session_id,
            name: name.to_owned(),
            accepted: found.is_some(),
        });
        let Some(pipe_index) = found else {
            return Reply::err(st.object_name_not_found);
        };
        let granted = if c.desired_access & access::MAXIMUM_ALLOWED != 0 {
            p.files.pipe_maximal_access
        } else {
            map_generic(c.desired_access)
        };
        let file_id = self.alloc_file_id();
        self.scope_dirty = true;
        self.opens.insert(
            file_id.volatile,
            Open {
                file_id,
                session_id: req.session_id,
                tree_id: req.tree_id,
                share_name: share_name.to_owned(),
                share_index,
                granted,
                share: c.share_access,
                target: Target::Pipe {
                    name: name.to_owned(),
                    rpc: Box::new(RpcPipe::new(pipe_index)),
                },
                bytes_read: 0,
                bytes_written: 0,
                unreported_write: false,
                delete_option: false,
                create_guid: None,
                disposed: false,
                has_written: false,
                reserved: 0,
                oplock: 0,
                oplock_breaking_to: None,
                read_break_due: false,
                lease_key: None,
                parent_lease_key: None,
                durable: None,
                position: 0,
            },
        );
        let po = p.files.pipe_open;
        let attrs = msg::OpenAttrs {
            allocation_size: po.allocation_size,
            end_of_file: po.end_of_file,
            attributes: po.attributes,
            creation_time: po.time,
            last_access_time: po.time,
            last_write_time: po.time,
            change_time: po.time,
        };
        let body = msg::create_response(0, ACTION_OPENED, &attrs, file_id, &[], self.pads_empty());
        let mut r = Reply::ok(body);
        r.file_id = Some(file_id);
        r
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) async fn create_file(
        &mut self,
        req: &Request<'_>,
        name: &str,
        c: &msg::CreateReq,
        share_name: &str,
        share_index: usize,
        maximal: u32,
        fs: Arc<dyn SmbFilesystem>,
    ) -> Reply {
        // Another connection can make the file between the look and the attempt to make it:
        // the open then looks again.
        for _ in 0..2 {
            let reply =
                self.try_create_file(req, name, c, share_name, share_index, maximal, fs.clone());
            if let Some(reply) = reply.await {
                return reply;
            }
        }
        Reply::err(self.persona.status.object_name_collision)
    }

    /// `None` when the file appeared while it was being created.
    #[allow(clippy::too_many_arguments)]
    async fn try_create_file(
        &mut self,
        req: &Request<'_>,
        name: &str,
        c: &msg::CreateReq,
        share_name: &str,
        share_index: usize,
        maximal: u32,
        fs: Arc<dyn SmbFilesystem>,
    ) -> Option<Reply> {
        let p = self.persona.clone();
        let st = p.status;
        let id = self.next_open_id();
        let event =
            |status: u32, action: Option<u32>, path: String, directory: bool| SmbEvent::FileOpen {
                open: id,
                session_id: req.session_id,
                share: share_name.to_owned(),
                path,
                desired_access: c.desired_access,
                disposition: c.disposition,
                options: c.options,
                directory,
                action,
                status,
            };
        let rules = p.files.create;
        let refused = rules.and_then(|r| {
            // A name that ends in a separator is a directory's.
            let trailing = r
                .trailing_separator_status
                .filter(|_| name.ends_with('\\') && c.options & OPT_NON_DIRECTORY_FILE != 0);
            trailing.or_else(|| refused_request(&r, c, st.invalid_parameter))
        });
        if let Some(status) = refused {
            self.emit(event(status, None, name.to_owned(), false));
            return Some(Reply::err(status));
        }
        let parsed = if rules.is_some_and(|r| r.resolve_dot_names) {
            resolve_create_name(name, fs.has_streams())
        } else {
            parse_create_name_with(name, fs.has_streams())
        };
        let path = match within(parsed, p.files.path_limits) {
            Ok(p) => p,
            Err(e) => {
                let status = name_status(e, &st);
                self.anomaly(
                    AnomalyKind::SuspiciousPath,
                    Some(cmd::CREATE),
                    format!("refused name {name:?}"),
                    &[],
                );
                self.emit(event(status, None, name.to_owned(), false));
                return Some(Reply::err(status));
            }
        };
        let display = path.to_string();
        if c.options & OPT_OPEN_BY_FILE_ID != 0
            && let Some(status) = st.open_by_file_id
        {
            self.emit(event(status, None, display, false));
            return Some(Reply::err(status));
        }
        if let Err(status) = self.durable_precheck(&c.contexts) {
            self.emit(event(status, None, display, false));
            return Some(Reply::err(status));
        }
        if self.reconnects(&c.contexts) {
            let mut taken = None;
            let reply = self
                .reconnect(req, &c.contexts, share_name, share_index, &path, &mut taken)
                .await;
            let action = (reply.status == nt::SUCCESS).then_some(ACTION_OPENED);
            // An open taken up again keeps the number it was made with, and is reported
            // under the name it has.
            let mut opened = event(reply.status, action, display, false);
            if let Some((number, at)) = taken
                && let SmbEvent::FileOpen { open, path, .. } = &mut opened
            {
                *open = number;
                *path = at;
            }
            self.emit(opened);
            return Some(reply);
        }
        let explicit = map_generic(c.desired_access & !access::MAXIMUM_ALLOWED);
        let secured = self.token(req.session_id).is_some();
        let asks_maximum = c.desired_access & access::MAXIMUM_ALLOWED != 0;
        let mut maximal_of_object = None;
        let mut granted = if asks_maximum {
            maximal | explicit
        } else {
            map_generic(c.desired_access)
        };
        // Whether more is asked than the share gives, and whether that is said only once the
        // name has been looked for.
        let over = granted & !maximal != 0;
        let after_lookup = rules.is_some_and(|r| r.share_access_after_lookup);
        if over && !after_lookup {
            self.emit(event(st.access_denied, None, display, false));
            return Some(Reply::err(st.access_denied));
        }
        let dir_required = c.options & OPT_DIRECTORY_FILE != 0;
        let nondir_required = c.options & OPT_NON_DIRECTORY_FILE != 0;
        if c.options & OPT_DELETE_ON_CLOSE != 0 {
            let status = if granted & access::DELETE == 0 {
                Some(rules.map_or(st.access_denied, |r| r.delete_on_close_without_delete))
            } else if path.is_root() {
                rules.map(|r| r.root_delete_on_close)
            } else {
                None
            };
            if let Some(status) = status {
                self.emit(event(status, None, display, false));
                return Some(Reply::err(status));
            }
        }
        let writable = self.share_writable(share_index, &fs);
        let now = self.now_filetime();
        let intent = OpenIntent {
            access: granted,
            directory_required: dir_required,
            non_directory_required: nondir_required,
        };
        // Dropped, and so closed, unless the open is made.
        let handle = FsOpen { fs: fs.clone(), id };
        let opened = match fs.open_as(id, &path, intent).await {
            // A stream is not a directory.
            Ok(_) if dir_required && names_stream(&path) => Err(FsError::NotADirectory),
            other => other,
        };
        let replaces = matches!(
            c.disposition,
            disposition::SUPERSEDE | disposition::OVERWRITE | disposition::OVERWRITE_IF
        );
        // What a share that gives less than asked, and a directory asked for with a
        // disposition that replaces, are answered once the name has been looked for.
        let early = match &opened {
            Err(e) if !matches!(e, FsError::NotFound) => None,
            found if after_lookup && over => Some(match found {
                Ok(m) if c.disposition == disposition::CREATE && !dir_required => {
                    if !m.is_directory {
                        st.object_name_collision
                    } else if nondir_required {
                        st.file_is_a_directory
                    } else {
                        st.access_denied
                    }
                }
                Err(_)
                    if !dir_required
                        && matches!(c.disposition, disposition::OPEN | disposition::OVERWRITE) =>
                {
                    st.object_name_not_found
                }
                _ => st.access_denied,
            }),
            _ => (dir_required
                && replaces
                && after_lookup
                && rules.is_some_and(|r| r.refuse_directory_replace))
            .then_some(st.invalid_parameter),
        };
        if let Some(status) = early {
            self.emit(event(status, None, display, dir_required));
            return Some(Reply::err(status));
        }
        // What is there, held against what was asked, before anything is changed.
        let found: Result<Option<FileMeta>, u32> = match opened {
            Ok(mut meta) => {
                let unnamed = fs.has_streams() && names_unnamed_stream(name);
                if unnamed && meta.is_directory {
                    // A directory has no unnamed data stream.
                    Err(if dir_required {
                        st.not_a_directory
                    } else {
                        st.file_is_a_directory
                    })
                } else if c.disposition == disposition::CREATE {
                    let typed = rules.is_some_and(|r| r.type_before_collision);
                    Err(if typed && nondir_required && meta.is_directory {
                        st.file_is_a_directory
                    } else {
                        st.object_name_collision
                    })
                } else if dir_required && !meta.is_directory {
                    Err(st.not_a_directory)
                } else if replaces
                    && !nondir_required
                    && meta.is_directory
                    && rules.is_some_and(|r| r.refuse_directory_replace)
                {
                    Err(st.invalid_parameter)
                } else if (nondir_required || replaces) && meta.is_directory {
                    Err(st.file_is_a_directory)
                } else if let Some(status) = rules.and_then(|r| {
                    // Beside MAXIMUM_ALLOWED the entries alone decide what may be named.
                    let named = if asks_maximum && secured { 0 } else { explicit };
                    refused_on(&r, &meta, c, named, st.access_denied)
                }) {
                    Err(status)
                } else if replaces && !writable {
                    Err(st.write_refused)
                } else if c.disposition > disposition::OVERWRITE_IF {
                    Err(st.invalid_parameter)
                } else {
                    // What the name alone gives is not among what a replacing request has
                    // to repeat.
                    self.dot_hidden(&mut meta);
                    Ok(Some(meta))
                }
            }
            Err(FsError::NotFound) => {
                if matches!(c.disposition, disposition::OPEN | disposition::OVERWRITE) {
                    Err(st.object_name_not_found)
                } else if c.disposition > disposition::OVERWRITE_IF {
                    Err(st.invalid_parameter)
                } else if !writable {
                    Err(if after_lookup && !dir_required {
                        st.object_name_not_found
                    } else {
                        st.write_refused
                    })
                } else if dir_required && names_stream(&path) {
                    Err(st.not_a_directory)
                } else {
                    Ok(None)
                }
            }
            Err(e) => Err(self.fs_status(&e)),
        };
        let found = match found {
            Ok(found) => found,
            Err(status) => {
                self.emit(event(status, None, display, dir_required));
                return Some(Reply::err(status));
            }
        };
        if let (Some(r), Some(meta)) = (rules, &found)
            && !secured
            && is_read_only_file(meta)
        {
            // Only MAXIMUM_ALLOWED can still hold them here.
            granted &= !(r.read_only_denies & !explicit);
        }
        let create_guid = self.asked_create_guid(&c.contexts);
        if let Some(status) = create_guid.and_then(|g| self.create_guid_refused(g)) {
            self.emit(event(status, None, display, dir_required));
            return Some(Reply::err(status));
        }
        let name_key = name_key(share_name, &path);
        let hard_links = fs.has_hard_links();
        let found_key = file_key(share_name, &path, found.as_ref(), hard_links);
        if let Some(status) = st.delete_pending
            && found.is_some()
            && self.delete_pending(&name_key)
        {
            self.emit(event(status, None, display, dir_required));
            return Some(Reply::err(status));
        }
        // What the object's descriptor gives, where the persona decides access by it.
        if secured
            && let Some(meta) = &found
            && let Some(rights) = self
                .rights(
                    req.session_id,
                    &Object {
                        fs: &fs,
                        open: id,
                        path: &path,
                        share: share_name,
                        share_index,
                    },
                    meta,
                )
                .await
        {
            let allowed = if asks_maximum {
                explicit & !rights.entries == 0
            } else {
                rights.allows(granted)
            };
            if asks_maximum {
                granted = rights.maximal;
            }
            // Writing the data needs the permissions too, whatever the entries say.
            let truncates = matches!(
                c.disposition,
                disposition::SUPERSEDE | disposition::OVERWRITE | disposition::OVERWRITE_IF
            );
            let writes =
                truncates || granted & (access::FILE_WRITE_DATA | access::FILE_APPEND_DATA) != 0;
            if !allowed || (writes && !rights.writable) {
                self.emit(event(st.access_denied, None, display, dir_required));
                return Some(Reply::err(st.access_denied));
            }
            maximal_of_object = Some(rights.maximal);
        }
        // The attributes and the descriptor of a new file are checked before it is made.
        let applies = found.is_none() || (replaces && rules.is_some_and(|r| r.replace_applies_eas));
        let new_eas = self.new_eas(&c.contexts, applies);
        let (new_eas, new_descriptor) = match (new_eas, self.new_descriptor(&c.contexts)) {
            (Ok(eas), Ok(descriptor)) => (eas, descriptor),
            (Err(status), _) | (_, Err(status)) => {
                self.emit(event(status, None, display, dir_required));
                return Some(Reply::err(status));
            }
        };
        let may_wait = self.may_wait;
        self.may_wait = self.may_park(req);
        let arbitration = self.arbitrate(&Newcomer {
            name: &name_key,
            file: &found_key,
            requested: c.oplock_level,
            contexts: &c.contexts,
            sharing: Sharing {
                // Replacing the content needs what writing it needs (MS-FSA 2.1.5.1.2).
                access: if replaces && found.is_some() {
                    granted | access::FILE_WRITE_DATA
                } else {
                    granted
                },
                share: c.share_access,
            },
            truncating: replaces && found.is_some(),
            exists: found.is_some(),
        });
        self.may_wait = may_wait;
        let others = match arbitration {
            Arbitration::Open(others) => others,
            Arbitration::Refused(status) => {
                self.emit(event(status, None, display, dir_required));
                return Some(Reply::err(status));
            }
            Arbitration::Wait {
                file,
                lease_key,
                others,
            } => return Some(self.park(req, file, lease_key, others)),
        };
        let result: Result<(FileMeta, u32), u32> = match found {
            Some(meta) if replaces => match fs.set_len_open(id, &path, 0, now).await {
                Ok(()) => {
                    let m = fs.stat_open(id, &path).await.unwrap_or(meta);
                    let action = if c.disposition == disposition::SUPERSEDE {
                        ACTION_SUPERSEDED
                    } else {
                        ACTION_OVERWRITTEN
                    };
                    Ok((m, action))
                }
                Err(e) => Err(self.fs_status(&e)),
            },
            Some(meta) => Ok((meta, ACTION_OPENED)),
            None if dir_required && !self.temporary_name_fits(path.name()) => {
                Err(st.object_name_invalid)
            }
            None => match fs.create_as(id, &path, dir_required, now).await {
                Ok(m) => Ok((m, ACTION_CREATED)),
                Err(FsError::AlreadyExists) if c.disposition != disposition::CREATE => {
                    return None;
                }
                Err(e) => Err(self.fs_status(&e)),
            },
        };
        let (mut meta, action) = match result {
            Ok(v) => v,
            Err(status) => {
                self.emit(event(status, None, display, dir_required));
                return Some(Reply::err(status));
            }
        };
        let mut echoed = 0;
        if let Some(r) = rules
            && action != ACTION_OPENED
            && writable
        {
            let attributes = stored_attributes(&r, c.file_attributes, meta.is_directory);
            if attributes != meta.attributes {
                let info = BasicInfo {
                    attributes: Some(attributes),
                    ..BasicInfo::default()
                };
                // A filesystem that keeps no attributes answers with its own.
                if fs.set_basic_open(id, &path, info, now).await.is_ok() {
                    meta = fs.stat_open(id, &path).await.unwrap_or(meta);
                }
            }
            if action == ACTION_CREATED {
                echoed = c.file_attributes & r.echoed_attributes;
            }
        }
        if secured {
            let object = Object {
                fs: &fs,
                open: id,
                path: &path,
                share: share_name,
                share_index,
            };
            if action == ACTION_CREATED
                && let Some(descriptor) = &new_descriptor
            {
                // The file stays: only the descriptor and the handle are refused.
                let status = self.apply_new_descriptor(&object, &meta, descriptor);
                if status != nt::SUCCESS {
                    self.emit(event(status, None, display, dir_required));
                    return Some(Reply::err(status));
                }
            }
            if action == ACTION_CREATED
                && let Some(rights) = self.rights(req.session_id, &object, &meta).await
            {
                if asks_maximum {
                    granted = rights.maximal;
                }
                maximal_of_object = Some(rights.maximal);
            }
            if meta.is_directory
                && p.files
                    .security
                    .as_ref()
                    .is_some_and(|s| s.directory_read_attributes)
            {
                granted |= access::FILE_READ_ATTRIBUTES;
            }
        }
        if let Some(list) = &new_eas
            && action != ACTION_OPENED
            && !list.is_empty()
        {
            let Some(rules) = p.files.extended_attributes.clone() else {
                return Some(Reply::err(st.not_supported));
            };
            // The file stays: only the attributes and the handle are refused.
            let status = if granted & access::FILE_WRITE_EA == 0 {
                st.access_denied
            } else {
                self.keep_eas(&rules, share_name, meta.file_id, list)
            };
            if status != nt::SUCCESS {
                self.emit(event(status, None, display, dir_required));
                return Some(Reply::err(status));
            }
        }
        self.with_kept(share_name, &mut meta);
        // A file that has just been made or replaced is answered with what it was given.
        if action == ACTION_OPENED {
            self.dot_hidden(&mut meta);
        }
        // A file that has just been made has its identity now.
        let caching_key = file_key(share_name, &path, Some(&meta), hard_links);
        let grant = self.grant_caching(
            &caching_key,
            &name_key,
            meta.is_directory,
            c.oplock_level,
            &c.contexts,
            granted,
            req.session_id,
            req.tree_id,
            matches!(action, ACTION_OVERWRITTEN | ACTION_SUPERSEDED),
            others,
        );
        let named = on_disk(&path, &meta.name);
        let dialect = self.neg.as_ref().map_or(0, |n| n.dialect);
        let parent_key = parent_lease_key(c.oplock_level, &c.contexts, dialect);
        if action == ACTION_CREATED {
            self.break_directory_of(share_name, &named, parent_key);
        }
        match action {
            ACTION_CREATED if meta.is_directory => self.report_new_directory(share_name, &named),
            ACTION_CREATED => self.report(share_name, &named, None, |r| &r.file_created),
            ACTION_OVERWRITTEN | ACTION_SUPERSEDED => {
                self.report(share_name, &named, None, |r| &r.file_overwritten);
            }
            _ => {}
        }
        self.emit(event(nt::SUCCESS, Some(action), display, meta.is_directory));
        self.summary.files_opened = self.summary.files_opened.saturating_add(1);
        let file_id = self.alloc_file_id();
        let mut durable = None;
        let mut contexts: Vec<(&[u8], Vec<u8>)> = Vec::new();
        for (cname, cdata) in &c.contexts {
            if cname.as_slice() == b"RqLs" {
                if let Some(ctx) = &grant.lease_context {
                    contexts.push((b"RqLs", ctx.clone()));
                }
            } else if cname.as_slice() == b"DHnQ" || cname.as_slice() == b"DH2Q" {
                if !meta.is_directory
                    && let Some((d, info)) = self.durable_answer(cname, cdata, &grant)
                {
                    durable = Some(info);
                    let name: &[u8] = if cname.as_slice() == b"DHnQ" {
                        b"DHnQ"
                    } else {
                        b"DH2Q"
                    };
                    contexts.push((name, d));
                }
            } else if cname.as_slice() == b"MxAc" && p.files.answer_maximal_access_context {
                let mut d = Vec::new();
                d.put_u32(0);
                d.put_u32(maximal_of_object.unwrap_or(maximal));
                contexts.push((b"MxAc", d));
            } else if cname.as_slice() == b"QFid" && p.files.answer_query_on_disk_id_context {
                let volume_id = self
                    .share_at(share_index)
                    .and_then(|s| s.volume.as_ref().map(|v| v.volume_id))
                    .unwrap_or(0);
                let mut d = Vec::new();
                d.put_u64(meta.file_id);
                d.put_u64(volume_id);
                d.put_slice(&[0u8; 16]);
                contexts.push((b"QFid", d));
            }
        }
        order_contexts(&mut contexts, &p.files.create_context_order);
        // What was asked to be set aside for a file that is made or replaced.
        let reserved = c
            .contexts
            .iter()
            .find(|(n, _)| n.as_slice() == b"AlSi")
            .filter(|_| action != ACTION_OPENED && !meta.is_directory)
            .filter(|_| rules.is_some_and(|r| r.allocation_size_reported))
            .and_then(|(_, data)| crate::wire::le_u64(data, 0))
            .unwrap_or(0);
        let mut attrs = attrs_of(&meta);
        attrs.attributes |= echoed;
        attrs.allocation_size = attrs.allocation_size.max(reserved);
        let body = msg::create_response(
            grant.response_level,
            action,
            &attrs,
            file_id,
            &contexts,
            self.pads_empty(),
        );
        self.scope_dirty = true;
        self.opens.insert(
            file_id.volatile,
            Open {
                file_id,
                session_id: req.session_id,
                tree_id: req.tree_id,
                share_name: share_name.to_owned(),
                share_index,
                granted,
                share: c.share_access,
                target: Target::File {
                    handle,
                    path,
                    meta,
                    fs,
                    enumeration: None,
                },
                bytes_read: 0,
                bytes_written: 0,
                unreported_write: false,
                delete_option: c.options & OPT_DELETE_ON_CLOSE != 0,
                create_guid,
                disposed: false,
                has_written: false,
                reserved,
                oplock: grant.oplock,
                oplock_breaking_to: None,
                read_break_due: false,
                lease_key: grant.lease_key,
                parent_lease_key: parent_key,
                position: 0,
                durable,
            },
        );
        let mut r = Reply::ok(body);
        r.file_id = Some(file_id);
        Some(r)
    }

    pub(crate) async fn close(&mut self, req: &Request<'_>) -> Reply {
        let st = self.persona.status;
        let Some((cflags, id)) = msg::parse_close(req.msg) else {
            return Reply::err(st.invalid_parameter);
        };
        let Some(v) = self.open_for(req, id) else {
            return Reply::err(st.file_closed);
        };
        let Some(o) = self.close_open(v).await else {
            return Reply::err(st.file_closed);
        };
        let attrs = if cflags & CLOSE_POSTQUERY_ATTRIB != 0 {
            match &o.target {
                Target::File {
                    path,
                    meta,
                    fs,
                    handle,
                    ..
                } => {
                    let mut m = fs
                        .stat_open(handle.id, path)
                        .await
                        .unwrap_or_else(|_| meta.clone());
                    self.dot_hidden(&mut m);
                    let mut attrs = attrs_of(&m);
                    attrs.allocation_size = attrs.allocation_size.max(o.reserved);
                    attrs
                }
                Target::Pipe { .. } => msg::OpenAttrs::default(),
            }
        } else {
            msg::OpenAttrs::default()
        };
        let out_flags = cflags & CLOSE_POSTQUERY_ATTRIB;
        Reply::ok(msg::close_response(out_flags, &attrs))
    }

    pub(crate) fn flush(&mut self, req: &Request<'_>) -> Reply {
        let st = self.persona.status;
        let Some(id) = msg::parse_flush(req.msg) else {
            return Reply::err(st.invalid_parameter);
        };
        let Some(o) = self.open_for(req, id).and_then(|v| self.opens.get(&v)) else {
            return Reply::err(st.file_closed);
        };
        let files = &self.persona.files;
        let refused = match o.target {
            Target::Pipe { .. } => files.pipe_flush_status,
            Target::File { .. } => (files.flush_needs_write
                && o.granted & (access::FILE_WRITE_DATA | access::FILE_APPEND_DATA) == 0)
                .then_some(st.access_denied),
        };
        match refused {
            Some(status) => Reply::err(status),
            None => Reply::ok(smb2::empty4_body()),
        }
    }

    /// Reports RPC notes of a pipe as events.
    pub(crate) fn rpc_notes(&mut self, session_id: u64, pipe: &str, notes: Vec<RpcNote>) {
        for n in notes {
            match n {
                RpcNote::Bind {
                    interfaces,
                    accepted,
                } => self.emit(SmbEvent::RpcBind {
                    session_id,
                    pipe: pipe.to_owned(),
                    interfaces,
                    accepted,
                }),
                RpcNote::Call {
                    interface,
                    opnum,
                    operation,
                    detail,
                    result,
                } => self.emit(SmbEvent::RpcCall {
                    session_id,
                    pipe: pipe.to_owned(),
                    interface,
                    opnum,
                    operation: operation.map(str::to_owned),
                    detail,
                    result,
                }),
                RpcNote::Malformed(detail) => {
                    self.anomaly(AnomalyKind::RpcMalformed, None, detail, &[]);
                }
                RpcNote::Event(event) => self.emit(*event),
            }
        }
    }

    /// Writes to a pipe open and reports what happened.
    pub(crate) async fn pipe_write(&mut self, volatile: u64, data: &[u8]) {
        self.with_pipe(volatile, |rpc, pipe, caller| rpc.write(pipe, data, caller));
        if let Some(o) = self.opens.get_mut(&volatile)
            && matches!(o.target, Target::Pipe { .. })
        {
            o.bytes_written = o.bytes_written.saturating_add(data.len() as u64);
        }
        // A service start waits for the handler; what follows it is taken up afterwards.
        while let Some(start) = self.pending_start(volatile) {
            let (wait, late) = self.persona.rpc.services.as_ref().map_or((0, 0), |s| {
                (s.start.handler_wait_ms, s.codes.request_timeout)
            });
            let answer = tokio::time::timeout(
                Duration::from_millis(wait),
                self.handler.start_service(&self.conn, &start),
            )
            .await
            .unwrap_or(Some(late));
            self.with_pipe(volatile, |rpc, pipe, caller| {
                let mut notes = Vec::new();
                rpc.finish_start(answer, caller, &mut notes);
                notes.extend(rpc.write(pipe, &[], caller));
                notes
            });
        }
    }

    fn pending_start(&self, volatile: u64) -> Option<ServiceStart> {
        match &self.opens.get(&volatile)?.target {
            Target::Pipe { rpc, .. } => rpc.pending_start().cloned(),
            Target::File { .. } => None,
        }
    }

    /// Runs `run` on the RPC state of a pipe open, with what it may see of the caller, and
    /// reports what it noted.
    fn with_pipe(
        &mut self,
        volatile: u64,
        run: impl FnOnce(&mut RpcPipe, &PipePersona, &mut RpcCaller<'_>) -> Vec<RpcNote>,
    ) {
        let persona = self.persona.clone();
        let Some(o) = self.opens.get(&volatile) else {
            return;
        };
        let session_id = o.session_id;
        let Target::Pipe { name, rpc } = &o.target else {
            return;
        };
        let name = name.clone();
        let Some(pipe) = persona.pipes.get(rpc.pipe_index) else {
            return;
        };
        let home = self
            .sessions
            .get(&session_id)
            .and_then(|sess| self.home_share(&sess.principal));
        let mut share_uses: Vec<(String, u32)> = Vec::new();
        for t in self.sessions.values().flat_map(|s| s.trees.values()) {
            match share_uses.iter_mut().find(|(n, _)| *n == t.share_name) {
                Some((_, c)) => *c = c.saturating_add(1),
                None => share_uses.push((t.share_name.clone(), 1)),
            }
        }
        let host = matches!(pipe.service, PipeService::Svcctl | PipeService::Winreg)
            .then(|| self.host_ctx(session_id));
        let mut counter = self.counters.assoc;
        let random = self.random_u64();
        let scheme = persona.rpc.assoc_group_id;
        let mut alloc = || {
            let id = scheme.nth(counter, random);
            counter = counter.wrapping_add(1);
            (id & 0xFFFF_FFFF) as u32
        };
        let session = self.sessions.get(&session_id);
        let kind = session.map_or(SessionKind::Anonymous, |s| s.kind);
        let user = session.and_then(|s| s.principal.username.clone());
        let env = self.env.clone();
        let mut rnd = move |b: &mut [u8]| env.fill_random(b);
        let mut caller = RpcCaller {
            persona: &persona,
            assoc_group: &mut alloc,
            random: &mut rnd,
            home,
            share_uses,
            kind,
            user,
            host,
            now: rsh_base::unix_seconds(self.env.as_ref()),
        };
        let Some(Target::Pipe { rpc, .. }) = self.opens.get_mut(&volatile).map(|o| &mut o.target)
        else {
            return;
        };
        let notes = run(rpc, pipe, &mut caller);
        self.counters.assoc = counter;
        self.rpc_notes(session_id, &name, notes);
    }

    /// What `svcctl` and `winreg` know of the caller.
    fn host_ctx(&mut self, session_id: u64) -> HostCtx {
        let host = self.host();
        let uploads = self.all_uploads();
        let session = self.sessions.get(&session_id);
        let principal = session.map_or_else(
            || SessionPrincipal {
                kind: SessionKind::Anonymous,
                principal: None,
                username: None,
                domain: None,
            },
            |s| s.principal.clone(),
        );
        let administrator = principal.principal.as_ref().is_some_and(|p| {
            self.persona
                .rpc
                .administrators
                .iter()
                .any(|a| a.eq_ignore_ascii_case(p))
        });
        let role = match principal.kind {
            SessionKind::Authenticated if administrator => Role::Administrator,
            SessionKind::Authenticated => Role::User,
            SessionKind::Guest | SessionKind::Anonymous => Role::Anonymous,
        };
        HostCtx {
            session_id,
            role,
            app_key: session.and_then(|s| s.app_key),
            principal,
            host,
            uploads,
        }
    }

    /// Reads from a pipe open: data, and whether the message continues.
    pub(crate) fn pipe_read(&mut self, volatile: u64, max: usize) -> Option<(Vec<u8>, bool)> {
        let o = self.opens.get_mut(&volatile)?;
        let Target::Pipe { rpc, .. } = &mut o.target else {
            return None;
        };
        let r = rpc.read(max);
        if let Some((d, _)) = &r {
            o.bytes_read = o.bytes_read.saturating_add(d.len() as u64);
        }
        r
    }

    /// A read on an empty pipe: answered `status.pipe_empty` at once, or kept pending for
    /// `rpc.empty_read_wait_ms` behind an interim `STATUS_PENDING` response.
    fn pend_pipe_read(&mut self, req: &Request<'_>, volatile: u64, length: u32) -> Reply {
        let p = self.persona.clone();
        let wait = p.rpc.empty_read_wait_ms;
        if wait == 0 {
            return Reply::err(p.status.pipe_empty);
        }
        if self.pending_reads.len() >= p.limits.max_pending_reads as usize {
            self.anomaly(
                AnomalyKind::LimitReached,
                Some(cmd::READ),
                "too many pending pipe reads",
                &[],
            );
            return Reply::err(p.status.pipe_empty);
        }
        let now = Instant::now();
        let deadline = now
            .checked_add(std::time::Duration::from_millis(wait))
            .or_else(|| now.checked_add(std::time::Duration::from_secs(100 * 365 * 86_400)))
            .unwrap_or(now);
        self.counters.async_id = self.counters.async_id.wrapping_add(1);
        let async_id = self.counters.async_id;
        self.pending_reads.push(PendingRead {
            message_id: req.hdr.message_id,
            async_id,
            credit_charge: req.hdr.credit_charge,
            session_id: req.session_id,
            tree_id: req.tree_id,
            volatile,
            length,
            signed: req.signed(),
            encrypted: self.encrypt_for.is_some(),
            deadline,
        });
        let mut r = Reply::with_status(nt::PENDING, self.pending_body());
        r.async_id = Some(async_id);
        r.no_sign = true;
        r
    }

    pub(crate) async fn read(&mut self, req: &Request<'_>) -> Reply {
        let st = self.persona.status;
        let Some(r) = msg::parse_read(req.msg) else {
            return Reply::err(st.invalid_parameter);
        };
        let Some(v) = self.open_for(req, r.file_id) else {
            return Reply::err(st.file_closed);
        };
        let max_read = self
            .neg
            .as_ref()
            .map(|n| n.entry.max_read_size)
            .unwrap_or(0);
        if r.length > max_read {
            return Reply::err(st.invalid_parameter);
        }
        let Some(o) = self.opens.get(&v) else {
            return Reply::err(st.file_closed);
        };
        // Execute access reads too: images are paged in that way.
        let directory_first = self.persona.files.directory_write_status.is_some()
            && matches!(&o.target, Target::File { meta, .. } if meta.is_directory);
        if !directory_first && o.granted & (access::FILE_READ_DATA | access::FILE_EXECUTE) == 0 {
            return Reply::err(st.access_denied);
        }
        let (path, fs, is_dir, open) = match &o.target {
            Target::Pipe { .. } => {
                return match self.pipe_read(v, r.length as usize) {
                    Some((data, more)) => Reply::with_status(
                        if more {
                            nt::BUFFER_OVERFLOW
                        } else {
                            nt::SUCCESS
                        },
                        msg::read_response(&data, self.pads_empty()),
                    ),
                    None => self.pend_pipe_read(req, v, r.length),
                };
            }
            Target::File {
                path,
                fs,
                meta,
                handle,
                ..
            } => (path.clone(), fs.clone(), meta.is_directory, handle.id),
        };
        let (session_id, share) = (o.session_id, o.share_name.clone());
        if is_dir {
            return Reply::err(st.invalid_device_request);
        }
        if !range_is_valid(r.offset, r.length as usize) {
            return Reply::err(st.invalid_parameter);
        }
        if let Some(status) = self.lock_refuses(v, r.offset, r.length as usize, false) {
            return Reply::err(status);
        }
        let data = match fs.read_open(open, &path, r.offset, r.length).await {
            Ok(d) => d,
            Err(e) => return Reply::err(self.fs_status(&e)),
        };
        let n = data.len().min(r.length as usize);
        let data = data.get(..n).unwrap_or(&[]);
        self.emit(SmbEvent::FileRead {
            open,
            session_id,
            share,
            path: path.to_string(),
            offset: r.offset,
            requested: r.length,
            returned: u32::try_from(n).unwrap_or(u32::MAX),
        });
        if (n == 0 && r.length > 0) || (n as u64) < u64::from(r.minimum_count) {
            return Reply::err(st.end_of_file);
        }
        let keeps_position = self
            .persona
            .files
            .set_info
            .as_ref()
            .is_some_and(|r| r.keeps_position);
        if let Some(o) = self.opens.get_mut(&v) {
            o.bytes_read = o.bytes_read.saturating_add(n as u64);
            if keeps_position {
                o.position = r.offset.saturating_add(n as u64);
            }
        }
        self.summary.bytes_read = self.summary.bytes_read.saturating_add(n as u64);
        Reply::ok(msg::read_response(data, self.pads_empty()))
    }

    pub(crate) async fn write(&mut self, req: &Request<'_>) -> Reply {
        let st = self.persona.status;
        let Some(w) = msg::parse_write(req.msg) else {
            return Reply::err(st.invalid_parameter);
        };
        let Some(v) = self.open_for(req, w.file_id) else {
            return Reply::err(st.file_closed);
        };
        let max_write = self
            .neg
            .as_ref()
            .map(|n| n.entry.max_write_size)
            .unwrap_or(0);
        if w.data.len() > max_write as usize {
            return Reply::err(st.invalid_parameter);
        }
        let Some(o) = self.opens.get(&v) else {
            return Reply::err(st.file_closed);
        };
        let length = u32::try_from(w.data.len()).unwrap_or(u32::MAX);
        let (path, fs, is_dir, open) = match &o.target {
            Target::Pipe { .. } => {
                self.pipe_write(v, &w.data).await;
                self.feed_pending_reads(v);
                return Reply::ok(msg::write_response(length, self.pads_empty()));
            }
            Target::File {
                path,
                fs,
                meta,
                handle,
                ..
            } => (path.clone(), fs.clone(), meta.is_directory, handle.id),
        };
        let (session_id, share, share_index, granted) =
            (o.session_id, o.share_name.clone(), o.share_index, o.granted);
        let writes = granted & (access::FILE_WRITE_DATA | access::FILE_APPEND_DATA) != 0;
        let status = if is_dir {
            match self.persona.files.directory_write_status {
                Some(status) if writes => {
                    // smbd marks the directory written before it finds that it cannot be.
                    self.first_write(v, &path, &fs).await;
                    status
                }
                Some(_) => st.access_denied,
                None => st.invalid_device_request,
            }
        } else if !writes {
            st.access_denied
        } else if !range_is_valid(w.offset, w.data.len()) {
            st.invalid_parameter
        } else if !self.share_writable(share_index, &fs) {
            st.write_refused
        } else if let Some(status) = self.lock_refuses(v, w.offset, w.data.len(), true) {
            status
        } else {
            let now = self.now_filetime();
            match fs.write_open(open, &path, w.offset, &w.data, now).await {
                Ok(_) => nt::SUCCESS,
                Err(e) => self.fs_status(&e),
            }
        };
        let data = self.bounded(&w.data);
        self.emit(SmbEvent::FileWrite {
            open,
            session_id,
            share: share.clone(),
            path: path.to_string(),
            offset: w.offset,
            length,
            accepted: status == nt::SUCCESS,
            status,
            data,
        });
        if status != nt::SUCCESS {
            return Reply::err(status);
        }
        self.first_write(v, &path, &fs).await;
        self.break_readers(v);
        let delay = self
            .persona
            .files
            .notify
            .as_ref()
            .map(|n| n.delayed_write_ms);
        if let Some(o) = self.opens.get_mut(&v) {
            let first = o.bytes_written == 0;
            o.bytes_written = o.bytes_written.saturating_add(u64::from(length));
            o.unreported_write |= length > 0;
            if let Some(delay) = delay.filter(|d| *d > 0)
                && first
                && length > 0
            {
                let now = Instant::now();
                if let Some(at) = now.checked_add(Duration::from_millis(delay)) {
                    self.write_times.push((v, at));
                }
            }
        }
        if length > 0 {
            self.report(&share, &path, None, |r| &r.file_written);
        }
        self.summary.bytes_written = self.summary.bytes_written.saturating_add(u64::from(length));
        Reply::ok(msg::write_response(length, self.pads_empty()))
    }

    /// Adds to the file what the first `WRITE` of the open `v` gives it.
    async fn first_write(&mut self, v: u64, path: &SmbPath, fs: &Arc<dyn SmbFilesystem>) {
        let add = self
            .persona
            .files
            .set_info
            .as_ref()
            .map_or(0, |r| r.first_write_adds_attributes);
        let Some(o) = self.opens.get_mut(&v) else {
            return;
        };
        if std::mem::replace(&mut o.has_written, true) || add == 0 {
            return;
        }
        let Target::File { handle, .. } = &o.target else {
            return;
        };
        let open = handle.id;
        if let Ok(meta) = fs.stat_open(open, path).await {
            self.store_attributes(fs, open, path, &meta, meta.attributes | add)
                .await;
        }
    }

    /// Stores `attributes` for the file `meta` describes, if they are not what it has.
    pub(super) async fn store_attributes(
        &mut self,
        fs: &Arc<dyn SmbFilesystem>,
        open: OpenId,
        path: &SmbPath,
        meta: &FileMeta,
        attributes: u32,
    ) {
        let attributes = attributes & !crate::fs::ATTR_NORMAL;
        if attributes == meta.attributes {
            return;
        }
        let info = BasicInfo {
            attributes: Some(attributes),
            ..BasicInfo::default()
        };
        let now = self.now_filetime();
        // A filesystem that keeps no attributes goes on with its own.
        let _ = fs.set_basic_open(open, path, info, now).await;
    }

    pub(crate) async fn query_directory(&mut self, req: &Request<'_>) -> Reply {
        let p = self.persona.clone();
        let st = p.status;
        let Some(q) = msg::parse_query_directory(req.msg) else {
            return Reply::err(st.invalid_parameter);
        };
        let Some(v) = self.open_for(req, q.file_id) else {
            return Reply::err(st.file_closed);
        };
        let answer_rules = p.files.query.as_ref();
        let overhead = answer_rules.map_or(0, |r| r.directory_buffer_overhead);
        if overhead > 0 && q.output_length <= overhead {
            return Reply::err(st.invalid_parameter);
        }
        if let Some(status) = answer_rules.and_then(|r| r.directory_class_status.get(&q.info_class))
        {
            return Reply::err(*status);
        }
        if info::dir_entry_fixed_len(q.info_class).is_none() {
            return Reply::err(st.invalid_info_class);
        }
        let pattern = {
            let s = from_utf16le(&q.pattern);
            if !s.is_empty() {
                s
            } else if let Some(status) = st.empty_search_pattern {
                return Reply::err(status);
            } else {
                "*".to_owned()
            }
        };
        let rules = p.files.search;
        if let Some(status) = rules.and_then(|r| r.nul_status)
            && pattern.contains('\0')
        {
            return Reply::err(status);
        }
        if let Some(r) = rules
            && pattern.contains(['\\', '/'])
        {
            return Reply::err(r.separator_status);
        }
        // Whether each request filters what is left of the search by its own pattern.
        let per_request = rules.is_some_and(|r| r.pattern_per_request);
        let max_transact = self
            .neg
            .as_ref()
            .map(|n| n.entry.max_transact_size)
            .unwrap_or(0);
        let out_len = q.output_length.min(max_transact).saturating_sub(overhead) as usize;
        let limit = p.limits.max_directory_entries as usize;
        let Some(o) = self.opens.get(&v) else {
            return Reply::err(st.file_closed);
        };
        let (session_id, share) = (o.session_id, o.share_name.clone());
        let granted = o.granted;
        let Target::File {
            handle,
            path,
            meta,
            fs,
            enumeration,
        } = &o.target
        else {
            return Reply::err(st.invalid_parameter);
        };
        if !meta.is_directory {
            let status = p
                .files
                .query
                .as_ref()
                .map_or(st.invalid_parameter, |r| r.directory_query_on_file);
            return Reply::err(status);
        }
        if granted & access::FILE_READ_DATA == 0 {
            return Reply::err(st.access_denied);
        }
        let renews = match per_request {
            true => QD_REOPEN,
            false => QD_RESTART_SCANS | QD_REOPEN,
        };
        let creates = q.flags & renews != 0 || enumeration.is_none();
        let rewinds = !creates && q.flags & QD_RESTART_SCANS != 0;
        let (path, meta, fs, open) = (path.clone(), meta.clone(), fs.clone(), handle.id);
        // Whether the pattern of this request takes a name.
        let wanted = Pattern::with_star_dot_star(
            &pattern,
            rules.is_none_or(|r| r.star_dot_star_matches_all),
        );
        let nothing = rules.is_some_and(|r| r.dot_patterns_match_nothing)
            && matches!(pattern.as_str(), "." | "..");
        let dot_dot_as_dot = rules.is_some_and(|r| r.dot_dot_matches_as_dot);
        let short = p
            .files
            .alternate_name
            .as_ref()
            .filter(|_| rules.is_some_and(|r| r.short_names_match));
        let takes = |n: &str| {
            !nothing
                && (wanted.matches(if dot_dot_as_dot && n == ".." { "." } else { n })
                    || short.is_some_and(|a| {
                        let alternate = crate::shortname::alternate_name(a, n, false);
                        alternate != *n && wanted.matches(&alternate)
                    }))
        };
        if creates {
            let listed = match fs.list_open(open, &path, limit).await {
                Ok(l) => l,
                Err(e) => return Reply::err(self.fs_status(&e)),
            };
            let mut entries = Vec::with_capacity(listed.len() + 2);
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
            // A search for one name holds that name alone; a search with a wildcard holds
            // the directory, where each request filters it anew.
            if !per_request || !pattern.contains(['*', '?', '<', '>', '"']) {
                entries.retain(|(n, _)| takes(n));
            }
            if let Some(Open {
                target: Target::File { enumeration, .. },
                ..
            }) = self.opens.get_mut(&v)
            {
                *enumeration = Some(Enumeration {
                    entries,
                    cursor: 0,
                    returned_any: false,
                });
            }
        }
        let kept = self.kept.clone();
        let eas_kept = p
            .files
            .extended_attributes
            .as_ref()
            .map(|r| r.allocation_bytes);
        let Some(Open {
            target:
                Target::File {
                    enumeration: Some(en),
                    ..
                },
            ..
        }) = self.opens.get_mut(&v)
        else {
            return Reply::err(st.file_closed);
        };
        let mut buf: Vec<u8> = Vec::new();
        let mut last_start: Option<usize> = None;
        let mut count = 0u32;
        if rewinds {
            en.cursor = 0;
        }
        while let Some((name, m)) = en.entries.get(en.cursor) {
            if per_request && !takes(name) {
                en.cursor += 1;
                continue;
            }
            let mut m = m.clone();
            if p.files.create.is_some_and(|r| r.dot_files_hidden)
                && name.starts_with('.')
                && name != "."
                && name != ".."
            {
                super::meta::hide(&mut m);
            }
            if let Some(allocation) = eas_kept
                && let Some(kept) = kept.get(&share, m.file_id)
            {
                super::meta::with_eas(allocation, &kept, &mut m);
            }
            let entry = info::dir_entry(q.info_class, &m, name, 0);
            let start = buf.len().div_ceil(8) * 8;
            if start + entry.len() > out_len {
                break;
            }
            buf.resize(start, 0);
            if let Some(ls) = last_start {
                let rel = u32::try_from(start - ls).unwrap_or(0);
                crate::wire::patch(&mut buf, ls, &rel.to_le_bytes());
            }
            last_start = Some(start);
            buf.extend_from_slice(&entry);
            en.cursor += 1;
            count += 1;
            if q.flags & QD_RETURN_SINGLE_ENTRY != 0 {
                break;
            }
        }
        let status = if count > 0 {
            en.returned_any = true;
            nt::SUCCESS
        } else if en.cursor >= en.entries.len() {
            // "No such file" is for the first answer of a search alone (MS-FSA 2.1.5.6.3).
            if std::mem::replace(&mut en.returned_any, true) {
                st.no_more_files
            } else {
                st.no_such_file
            }
        } else {
            st.info_length_mismatch
        };
        self.emit(SmbEvent::DirectoryList {
            session_id,
            share,
            path: path.to_string(),
            pattern,
            info_class: q.info_class,
            entries: count,
            status,
        });
        if status == nt::SUCCESS {
            Reply::ok(msg::output_response(&buf, self.pads_empty()))
        } else {
            Reply::err(status)
        }
    }

    pub(crate) async fn query_info(&mut self, req: &Request<'_>) -> Reply {
        let p = self.persona.clone();
        let st = p.status;
        let Some(q) = msg::parse_query_info(req.msg) else {
            return Reply::err(st.invalid_parameter);
        };
        let Some(v) = self.open_for(req, q.file_id) else {
            return Reply::err(st.file_closed);
        };
        let Some(o) = self.opens.get(&v) else {
            return Reply::err(st.file_closed);
        };
        let (session_id, share, share_index, granted) =
            (o.session_id, o.share_name.clone(), o.share_index, o.granted);
        let mut filesystem = None;
        let (path, meta) = match &o.target {
            Target::File {
                path,
                meta,
                fs,
                handle,
                ..
            } => {
                filesystem = Some(fs.clone());
                let fresh = fs
                    .stat_open(handle.id, path)
                    .await
                    .unwrap_or_else(|_| meta.clone());
                (path.clone(), fresh)
            }
            Target::Pipe { name, .. } => {
                let po = p.files.pipe_open;
                (
                    SmbPath::parse(name),
                    FileMeta {
                        name: name.clone(),
                        is_directory: false,
                        size: po.end_of_file,
                        allocation_size: po.allocation_size,
                        creation_time: 0,
                        last_access_time: 0,
                        last_write_time: 0,
                        change_time: 0,
                        attributes: po.attributes,
                        file_id: 0,
                        short_name: None,
                        ea_size: 0,
                        security_descriptor: None,
                    },
                )
            }
        };
        // FILE_STREAM_INFORMATION is about the file, whichever of its streams is open.
        let mut unnamed = None;
        let mut streams = Vec::new();
        if q.info_type == INFO_FILE
            && q.info_class == info::file_class::STREAM
            && let Some(fs) = filesystem.as_ref().filter(|f| f.has_streams())
        {
            let limit = p.limits.max_directory_entries as usize;
            match stream_list(fs, &path, limit).await {
                Ok((file, list)) => (unnamed, streams) = (file, list),
                Err(e) => return Reply::err(self.fs_status(&e)),
            }
        }
        let mut meta = meta;
        let mut links = 1;
        // Asking for deletion with the `CREATE` marks nothing until the close.
        let mut delete_pending = self.opens.get(&v).is_some_and(|o| o.disposed);
        if let Some(Open {
            target: Target::File { fs, .. },
            ..
        }) = self.opens.get(&v)
        {
            let fs = fs.clone();
            self.with_kept(&share, &mut meta);
            self.dot_hidden(&mut meta);
            delete_pending |= self.delete_pending(&name_key(&share, &path));
            links = self
                .link_count(&fs, &path, meta.is_directory, delete_pending)
                .await;
        }
        let share_cow = self.share_at(share_index).map(|c| c.into_owned());
        let share_p = share_cow.as_ref();
        let rules = p.files.query.as_ref();
        let encoded: Result<(Vec<u8>, usize), u32> = match q.info_type {
            INFO_FILE
                if q.info_class == info::file_class::FULL_EA
                    && p.files.extended_attributes.is_some()
                    && filesystem.is_some() =>
            {
                self.full_eas(&share, &meta, granted).map(|list| (list, 0))
            }
            INFO_FILE
                if filesystem.is_none()
                    && let Some(status) =
                        rules.and_then(|r| r.pipe_class_status.get(&q.info_class)) =>
            {
                Err(*status)
            }
            INFO_FILE => {
                let full = path.to_string();
                let ctx = FileInfoCtx {
                    meta: unnamed.as_ref().unwrap_or(&meta),
                    streams: &streams,
                    full_name: &full,
                    granted_access: granted,
                    mode: p.files.mode,
                    alignment: p.files.alignment_requirement,
                    stream_name: &p.files.default_stream_name,
                    delete_pending,
                    links,
                    alternate_name: p.files.alternate_name.as_ref(),
                    is_root: path.is_root(),
                    position: self.opens.get(&v).map_or(0, |o| o.position),
                };
                let mode = if rules.is_some_and(|r| r.mode_is_attributes) {
                    ctx.meta.attributes
                } else {
                    ctx.mode
                };
                file_answer(&st, rules, q.info_class, &FileInfoCtx { mode, ..ctx })
            }
            INFO_FILESYSTEM => match share_p.and_then(|s| s.volume.as_ref()) {
                Some(vol) => fs_answer(&st, rules, q.info_class, vol, &share),
                None => Err(st.invalid_device_request),
            },
            INFO_SECURITY => {
                let full = if share_p.is_some() {
                    self.descriptor_of(&share, share_index, &path, &meta)
                } else {
                    meta.security_descriptor.clone().unwrap_or_default()
                };
                let protected = rules.is_some_and(|r| r.keep_dacl_protected)
                    && q.additional & (info::secinfo::OWNER | info::secinfo::GROUP) != 0
                    && full.get(3).is_some_and(|b| b & SD_DACL_PROTECTED != 0);
                let answer = security_reply(&st, full, q.additional, granted).map(|mut sd| {
                    if protected && let Some(control) = sd.get_mut(3) {
                        *control |= SD_DACL_PROTECTED;
                    }
                    sd
                });
                match answer {
                    Err(status) => Err(status),
                    Ok(sd) if (q.output_length as usize) < sd.len() => {
                        let needed = u32::try_from(sd.len()).unwrap_or(u32::MAX);
                        self.emit(SmbEvent::QueryInfo {
                            session_id,
                            share,
                            path: path.to_string(),
                            info_type: q.info_type,
                            info_class: q.info_class,
                            status: st.buffer_too_small,
                        });
                        let mut r = Reply::with_status(
                            st.buffer_too_small,
                            smb2::error_body(&needed.to_le_bytes()),
                        );
                        r.status = st.buffer_too_small;
                        return r;
                    }
                    Ok(sd) => {
                        let n = sd.len();
                        Ok((sd, n))
                    }
                }
            }
            other => Err(match rules {
                Some(r) if other == INFO_QUOTA => r.quota_info_type,
                Some(r) => r.unknown_info_type,
                None => st.not_supported,
            }),
        };
        // Streams are answered whole or not at all.
        let mut nothing_fits = false;
        let encoded = encoded.map(|(data, fixed)| {
            let max = q.output_length as usize;
            if q.info_type == INFO_FILE
                && q.info_class == info::file_class::STREAM
                && rules.is_some()
                && data.len() > max
                && max >= fixed
            {
                let cut = info::whole_streams(&data, max);
                nothing_fits = cut == 0;
                (data, fixed, Some(cut))
            } else {
                (data, fixed, None)
            }
        });
        let encoded = encoded.map(|(mut data, fixed, cut)| {
            if q.info_type == INFO_FILE
                && q.info_class == info::file_class::NAME
                && rules.is_some_and(|r| r.omit_unfitting_name)
                && data.len() > (q.output_length as usize).saturating_add(4)
            {
                data = vec![0; 4];
            }
            (data, fixed, cut)
        });
        let (status, body) = match encoded {
            Err(s) => (s, None),
            Ok((data, fixed, cut)) => {
                let max = q.output_length as usize;
                if max < fixed {
                    (st.info_length_mismatch, None)
                } else if data.len() > max {
                    (
                        nt::BUFFER_OVERFLOW,
                        Some(msg::output_response(
                            data.get(..cut.unwrap_or(max)).unwrap_or(&[]),
                            // smbd ends an answer without any stream as Windows does.
                            self.pads_empty() || nothing_fits,
                        )),
                    )
                } else {
                    (
                        nt::SUCCESS,
                        Some(msg::output_response(&data, self.pads_empty())),
                    )
                }
            }
        };
        self.emit(SmbEvent::QueryInfo {
            session_id,
            share,
            path: path.to_string(),
            info_type: q.info_type,
            info_class: q.info_class,
            status,
        });
        match body {
            Some(b) => Reply::with_status(status, b),
            None => Reply::err(status),
        }
    }

    /// A rename that replaces what `to` names where one of the two is a directory: an empty
    /// directory is replaced by a directory, and nothing else is.
    async fn replace_directory(
        &mut self,
        fs: &Arc<dyn SmbFilesystem>,
        path: &SmbPath,
        to: &SmbPath,
        replace: bool,
        directory: bool,
        now: u64,
    ) -> Result<(), u32> {
        let rules = self.persona.files.set_info.as_ref();
        let Some(rules) = rules.and_then(|r| r.rename_onto_directory) else {
            return Ok(());
        };
        // A change of the case of a name replaces nothing.
        let same = path.to_string().to_uppercase() == to.to_string().to_uppercase();
        if !replace || same {
            return Ok(());
        }
        let Ok(there) = fs.stat(to).await else {
            return Ok(());
        };
        if there.is_directory != directory {
            return Err(rules.kind_mismatch);
        }
        if !directory {
            return Ok(());
        }
        if !fs.list(to, 1).await.is_ok_and(|l| l.is_empty()) {
            return Err(rules.not_empty);
        }
        fs.delete_at(to, now).await.map_err(|e| self.fs_status(&e))
    }

    /// Tells the watches what a `FileBasicInformation` changed; `before` is what the object
    /// was reported to have.
    fn report_basic(
        &mut self,
        share: &str,
        path: &SmbPath,
        info: BasicInfo,
        before: Option<&FileMeta>,
    ) {
        let p = self.persona.clone();
        let Some(n) = &p.files.notify else {
            return;
        };
        let differs = |new: Option<u64>, old: fn(&FileMeta) -> u64| {
            new.is_some_and(|new| before.is_none_or(|m| old(m) != new))
        };
        let attributes = info.attributes.is_some_and(|new| {
            before.is_none_or(|m| {
                m.attributes & !crate::fs::ATTR_NORMAL != new & !crate::fs::ATTR_NORMAL
            })
        });
        let created = differs(info.creation_time, |m| m.creation_time);
        let accessed = differs(info.last_access_time, |m| m.last_access_time);
        let written = differs(info.last_write_time, |m| m.last_write_time);
        if n.unchanged_silent && !(attributes || created || accessed || written) {
            return;
        }
        let mut report = n.attributes_set.clone();
        if let Some(f) = n.basic_below {
            let changed = [
                (attributes, f.attributes),
                (created, f.creation_time),
                (accessed, f.last_access_time),
                (written, f.last_write_time),
            ];
            let filter = changed
                .iter()
                .filter(|(is, _)| *is)
                .fold(0, |all, (_, f)| all | f);
            for record in report.below.iter_mut().flatten() {
                record.1 = filter;
            }
        }
        if created {
            report.here.extend_from_slice(&n.creation_time_set.here);
            report.below.extend_from_slice(&n.creation_time_set.below);
        }
        self.publish_report(share, path, path, &report, false);
    }

    /// What refuses a rename before the filesystem is asked: a target that is open or another
    /// name of the file, and a directory with something open below it.
    async fn rename_over(
        &mut self,
        object: &Object<'_>,
        to: &SmbPath,
        replace: bool,
        directory: bool,
    ) -> Option<u32> {
        let st = self.persona.status;
        let key = name_key(object.share, object.path);
        let target = name_key(object.share, to);
        if directory && st.sharing_violation.is_some() {
            let below = format!("{key}\\");
            let open = self
                .opens
                .values()
                .any(|o| o.name_key().is_some_and(|k| k.starts_with(&below)))
                || self.scope.as_ref().is_some_and(|s| s.open_below(&key));
            if open {
                return Some(st.access_denied);
            }
        }
        if directory && is_below(to, object.path) {
            return Some(
                self.rename_into_itself(object.fs, object.path, to, replace)
                    .await,
            );
        }
        st.sharing_violation?;
        if !replace || key == target {
            return None;
        }
        let there = object.fs.stat(to).await.ok()?;
        let from = object.fs.stat_open(object.open, object.path).await.ok()?;
        if there.file_id == from.file_id
            && object.fs.has_hard_links()
            && let Some(links) = self.persona.files.hard_links
        {
            return Some(links.rename_onto_link_status);
        }
        let there = file_key(object.share, to, Some(&there), object.fs.has_hard_links());
        let open = self
            .opens
            .values()
            .any(|o| o.file_key().as_deref() == Some(&there))
            || self
                .scope
                .as_ref()
                .is_some_and(|s| s.open_elsewhere(&there));
        open.then_some(st.access_denied)
    }

    /// The status of renaming the directory `path` to the name `to` inside itself.
    pub(crate) async fn rename_into_itself(
        &mut self,
        fs: &Arc<dyn SmbFilesystem>,
        path: &SmbPath,
        to: &SmbPath,
        replace: bool,
    ) -> u32 {
        let st = self.persona.status;
        if !replace && fs.stat(to).await.is_ok() {
            return st.object_name_collision;
        }
        // A name directly in the directory is refused differently from one further down.
        let child = to.components().len() == path.components().len().saturating_add(1);
        match self.persona.files.rename_into_child_status {
            Some(status) if child => status,
            _ => st.access_denied,
        }
    }

    /// `FileLinkInformation`: gives the file of `object` the further name `name`.
    async fn link(
        &mut self,
        object: &Object<'_>,
        replace: bool,
        name: &str,
        writable: bool,
        parent_key: Option<[u8; 16]>,
    ) -> u32 {
        let p = self.persona.clone();
        let st = p.status;
        let Some(rules) = p.files.hard_links else {
            return st.not_supported;
        };
        let names_first = p
            .files
            .set_info
            .as_ref()
            .is_some_and(|r| r.rename_checks_names_first);
        if !writable && !names_first {
            return st.write_refused;
        }
        if name.is_empty() {
            return st.invalid_parameter;
        }
        let name = name.trim_start_matches('\\').trim_end_matches('\\');
        if name.split('\\').any(|c| c == "..") {
            return rules.dot_dot_status;
        }
        let parsed = if p.files.create.is_some_and(|r| r.resolve_dot_names) {
            within(resolve_create_name(name, false), p.files.path_limits)
        } else {
            within(parse_create_name(name), p.files.path_limits)
        };
        let to = match parsed {
            Ok(to) => to,
            Err(e) => return name_status(e, &st),
        };
        if !writable {
            if !parent_exists(object.fs, &to).await {
                return st.object_path_not_found;
            }
            return if !replace && object.fs.stat(&to).await.is_ok() {
                st.object_name_collision
            } else {
                st.write_refused
            };
        }
        let meta = match object.fs.stat_open(object.open, object.path).await {
            Ok(m) => m,
            Err(e) => return self.fs_status(&e),
        };
        if meta.is_directory {
            return rules.directory_status;
        }
        let mut replaced = None;
        match object.fs.stat(&to).await {
            Ok(there) => {
                if !replace {
                    return st.object_name_collision;
                }
                if there.is_directory {
                    return rules.directory_status;
                }
                if is_read_only_file(&there) {
                    return rules.read_only_target_status;
                }
                let open = self.opens.values().any(|o| {
                    o.share_name == object.share
                        && matches!(&o.target, Target::File { meta, .. }
                            if meta.file_id == there.file_id)
                }) || self.scope.as_ref().is_some_and(|s| {
                    s.open_elsewhere(&file_key(object.share, &to, Some(&there), true))
                });
                if open {
                    return rules.open_target_status;
                }
                if object.fs.link_count(&to).await.is_ok_and(|n| n <= 1) {
                    replaced = Some(there.file_id);
                }
            }
            Err(FsError::NotFound) => {}
            Err(e) => return self.link_status(&e),
        }
        let now = self.now_filetime();
        match object.fs.hard_link(object.path, &to, replace, now).await {
            Ok(()) => {
                if let Some(gone) = replaced {
                    self.kept.forget(object.share, gone);
                }
                self.report(object.share, &to, None, |r| &r.file_linked);
                self.break_directory_of(object.share, &to, parent_key);
                nt::SUCCESS
            }
            Err(e) => self.link_status(&e),
        }
    }

    pub(crate) async fn set_info(&mut self, req: &Request<'_>) -> Reply {
        let p = self.persona.clone();
        let st = p.status;
        let Some(s) = msg::parse_set_info(req.msg) else {
            return Reply::err(st.invalid_parameter);
        };
        let Some(v) = self.open_for(req, s.file_id) else {
            return Reply::err(st.file_closed);
        };
        let Some(o) = self.opens.get(&v) else {
            return Reply::err(st.file_closed);
        };
        let (session_id, share, share_index, granted) =
            (o.session_id, o.share_name.clone(), o.share_index, o.granted);
        let (lease_key, parent_key) = (o.lease_key, o.parent_lease_key);
        let Target::File {
            path,
            fs,
            meta,
            handle,
            ..
        } = &o.target
        else {
            return Reply::err(st.not_supported);
        };
        let (path, fs, is_dir, open) = (path.clone(), fs.clone(), meta.is_directory, handle.id);
        let (meta, hard_links) = (meta.clone(), fs.has_hard_links());
        let open_key = file_key(&share, &path, Some(&meta), hard_links);
        let writable = self.share_writable(share_index, &fs);
        let now = self.now_filetime();
        let mut target = None;
        let rules = p.files.set_info.as_ref();
        // A class the persona refuses is refused whatever it holds.
        let listed = (s.info_type == INFO_FILE)
            .then(|| rules.and_then(|r| r.file_class_status.get(&s.info_class).copied()))
            .flatten();
        let (operation, status) = match (s.info_type, s.info_class) {
            (INFO_FILE, _) if listed.is_some() => {
                ("set_info", listed.unwrap_or(st.invalid_info_class))
            }
            (INFO_FILE, class)
                if rules.is_some_and(|r| short_set_buffer(class, &s.data, r.mode_bits)) =>
            {
                (
                    "set_info",
                    rules.map_or(st.invalid_parameter, |r| r.bad_buffer_status),
                )
            }
            (INFO_FILE, info::file_class::DISPOSITION | info::file_class::DISPOSITION_EX) => {
                let delete = s.data.first().is_some_and(|b| b & 1 != 0);
                let marks_only = delete || !rules.is_some_and(|r| r.unmark_without_delete);
                let status = if marks_only && granted & access::DELETE == 0 {
                    st.access_denied
                } else if !writable {
                    st.write_refused
                } else if let Some(r) = p.files.create
                    && delete
                    && fs
                        .stat_open(open, &path)
                        .await
                        .is_ok_and(|m| is_read_only_file(&m))
                {
                    r.cannot_delete
                } else if delete && is_dir && holds_entries(&fs, open, &path).await {
                    st.directory_not_empty
                } else {
                    if delete && self.wait_for_handle_leases(req, &open_key, lease_key) {
                        return Reply::later();
                    }
                    if let Some(o) = self.opens.get_mut(&v) {
                        o.disposed = delete;
                        self.scope_dirty = true;
                    }
                    if !delete {
                        self.unmark(&name_key(&share, &path));
                    }
                    if delete && is_dir {
                        self.report_gone(&share, &path);
                    }
                    nt::SUCCESS
                };
                ("delete", status)
            }
            (INFO_FILE, info::file_class::RENAME | info::file_class::RENAME_EX) => {
                let mut r = crate::wire::Reader::new(&s.data);
                let parsed = (|| {
                    let replace = r.u8()? != 0;
                    r.skip(7)?;
                    let _root = r.u64()?;
                    let len = r.u32()? as usize;
                    let name = from_utf16le(r.take(len)?);
                    Some((replace, name))
                })();
                match parsed {
                    None => ("rename", st.invalid_parameter),
                    Some((replace, name)) => {
                        target = Some(name.clone());
                        let name = name.trim_start_matches('\\');
                        // A stream is renamed by `:newname`, anything else by a file name.
                        let to = if names_stream(&path) {
                            renamed_stream(&path, name).ok_or(st.invalid_parameter)
                        } else if let Some(r) = rules
                            && name.is_empty()
                        {
                            Err(r.bad_buffer_status)
                        } else if p.files.create.is_some_and(|r| r.resolve_dot_names) {
                            within(resolve_create_name(name, false), p.files.path_limits)
                                .map_err(|e| name_status(e, &st))
                        } else {
                            parse_create_name(name)
                                .map_err(|_| st.object_name_invalid)
                                .and_then(|to| {
                                    within(Ok(to), p.files.path_limits)
                                        .map_err(|e| name_status(e, &st))
                                })
                        };
                        // What the names alone decide, where the server looks at them before it
                        // looks at who asks: the same name, a directory that is missing, a
                        // name that is taken.
                        let by_name = match &to {
                            Ok(to) if rules.is_some_and(|r| r.rename_checks_names_first) => {
                                if *to == path {
                                    Some(nt::SUCCESS)
                                } else if !parent_exists(&fs, to).await {
                                    Some(st.object_path_not_found)
                                } else {
                                    let same = name_key(&share, to) == name_key(&share, &path);
                                    (!replace && !same && fs.stat(to).await.is_ok())
                                        .then_some(st.object_name_collision)
                                }
                            }
                            _ => None,
                        };
                        let read_only = rules.and_then(|r| r.read_only_rename_status);
                        match to {
                            Err(status) => ("rename", status),
                            Ok(_) if by_name.is_some() => {
                                ("rename", by_name.unwrap_or(nt::SUCCESS))
                            }
                            Ok(_) if !writable && read_only.is_some() => {
                                ("rename", read_only.unwrap_or(st.write_refused))
                            }
                            Ok(_) if granted & access::DELETE == 0 => ("rename", st.access_denied),
                            Ok(_) if !writable => ("rename", st.write_refused),
                            Ok(_) if self.wait_for_handle_leases(req, &open_key, lease_key) => {
                                return Reply::later();
                            }
                            Ok(to) => match self
                                .rename_over(
                                    &Object {
                                        fs: &fs,
                                        open,
                                        path: &path,
                                        share: &share,
                                        share_index,
                                    },
                                    &to,
                                    replace,
                                    is_dir,
                                )
                                .await
                            {
                                Some(status) => ("rename", status),
                                None => {
                                    let adds = rules
                                        .map_or(0, |r| r.rename_adds_attributes)
                                        .checked_mul(u32::from(!is_dir))
                                        .unwrap_or(0);
                                    // What the file is reported to have, under its old name.
                                    let mut before = None;
                                    if adds != 0
                                        && let Ok(mut m) = fs.stat_open(open, &path).await
                                    {
                                        self.dot_hidden(&mut m);
                                        before = Some(m.attributes);
                                    }
                                    let done = match self
                                        .replace_directory(&fs, &path, &to, replace, is_dir, now)
                                        .await
                                    {
                                        Err(status) => Err(status),
                                        Ok(()) => fs
                                            .rename_open(open, &path, &to, replace, now)
                                            .await
                                            .map_err(|e| self.fs_status(&e)),
                                    };
                                    match done {
                                        Ok(()) => {
                                            if let Some(before) = before
                                                && let Ok(m) = fs.stat_open(open, &to).await
                                            {
                                                let now_has = before | adds;
                                                self.store_attributes(&fs, open, &to, &m, now_has)
                                                    .await;
                                            }
                                            self.report_rename(&share, &path, &to, is_dir);
                                            self.break_directory_of(&share, &path, parent_key);
                                            if to.parent() != path.parent() {
                                                self.break_directory_of(&share, &to, parent_key);
                                            }
                                            self.renamed(&share, &meta, hard_links, &path, &to);
                                            ("rename", nt::SUCCESS)
                                        }
                                        Err(status) => ("rename", status),
                                    }
                                }
                            },
                        }
                    }
                }
            }
            (INFO_FILE, info::file_class::END_OF_FILE | info::file_class::ALLOCATION) => {
                let len = crate::wire::le_u64(&s.data, 0);
                let status = match len {
                    None => st.invalid_parameter,
                    Some(l) if !range_is_valid(l, 0) => st.invalid_parameter,
                    Some(_) if granted & access::FILE_WRITE_DATA == 0 => st.access_denied,
                    Some(_) if !writable => st.write_refused,
                    Some(l) if s.info_class == info::file_class::ALLOCATION => {
                        // An allocation below the end of the file cuts it (MS-FSA
                        // 2.1.5.14.1); one above it reserves what the filesystem will.
                        let size = fs.stat_open(open, &path).await.map(|m| m.size);
                        let shrinks = !is_dir && size.is_ok_and(|size| l < size);
                        let cut = match shrinks {
                            true => fs.set_len_open(open, &path, l, now).await,
                            false => Ok(()),
                        };
                        match cut {
                            Ok(()) => {
                                self.break_readers(v);
                                if shrinks {
                                    self.report(&share, &path, None, |r| &r.allocation_shrunk);
                                } else if !is_dir {
                                    self.report(&share, &path, None, |r| &r.allocation_set);
                                }
                                nt::SUCCESS
                            }
                            Err(e) => self.fs_status(&e),
                        }
                    }
                    // smbd takes an empty length on a directory, and there is nothing to do.
                    Some(0) if is_dir && rules.is_some() => nt::SUCCESS,
                    Some(l) => {
                        let silent = p.files.notify.as_ref().is_some_and(|n| n.unchanged_silent)
                            && fs.stat_open(open, &path).await.is_ok_and(|m| m.size == l);
                        match fs.set_len_open(open, &path, l, now).await {
                            Ok(()) => {
                                self.break_readers(v);
                                if !silent {
                                    self.report(&share, &path, None, |r| &r.file_truncated);
                                }
                                nt::SUCCESS
                            }
                            Err(e) => self.fs_status(&e),
                        }
                    }
                };
                ("set_end_of_file", status)
            }
            (INFO_FILE, info::file_class::BASIC) => {
                let status = if granted & access::FILE_WRITE_ATTRIBUTES == 0 {
                    st.access_denied
                } else if !writable {
                    st.write_refused
                } else {
                    match parse_basic_info(&s.data, is_dir, rules) {
                        Err(BasicError::Length) => {
                            rules.map_or(st.info_length_mismatch, |r| r.bad_buffer_status)
                        }
                        Err(BasicError::Invalid) => st.invalid_parameter,
                        Ok(b) => {
                            let mut before = fs.stat_open(open, &path).await.ok();
                            if let Some(m) = &mut before {
                                self.dot_hidden(m);
                            }
                            match fs.set_basic_open(open, &path, b, now).await {
                                Ok(()) => {
                                    self.report_basic(&share, &path, b, before.as_ref());
                                    self.break_directory_of(&share, &path, parent_key);
                                    nt::SUCCESS
                                }
                                Err(e) => self.fs_status(&e),
                            }
                        }
                    }
                };
                ("set_basic_info", status)
            }
            (INFO_FILE, info::file_class::POSITION | info::file_class::MODE) => {
                if s.info_class == info::file_class::POSITION
                    && rules.is_some_and(|r| r.keeps_position)
                    && let Some(position) = crate::wire::le_u64(&s.data, 0)
                    && let Some(o) = self.opens.get_mut(&v)
                {
                    o.position = position;
                }
                ("set_info", nt::SUCCESS)
            }
            (INFO_FILE, info::file_class::FULL_EA) if p.files.extended_attributes.is_some() => {
                let object = Object {
                    fs: &fs,
                    open,
                    path: &path,
                    share: &share,
                    share_index,
                };
                (
                    "set_ea",
                    self.set_eas(&object, granted, writable, &s.data).await,
                )
            }
            (INFO_FILE, info::file_class::LINK)
                if p.files.hard_links.is_some() && fs.has_hard_links() =>
            {
                match Self::parse_link(&s.data) {
                    None => ("link", st.invalid_parameter),
                    Some((replace, name)) => {
                        target = Some(name.clone());
                        let object = Object {
                            fs: &fs,
                            open,
                            path: &path,
                            share: &share,
                            share_index,
                        };
                        let status = self
                            .link(&object, replace, &name, writable, parent_key)
                            .await;
                        ("link", status)
                    }
                }
            }
            (INFO_FILE, info::file_class::FULL_EA) => ("set_info", st.write_refused),
            (INFO_FILE, class) => (
                "set_info",
                rules
                    .and_then(|r| r.file_class_status.get(&class).copied())
                    .unwrap_or(st.invalid_info_class),
            ),
            (INFO_SECURITY, _) => {
                let object = Object {
                    fs: &fs,
                    open,
                    path: &path,
                    share: &share,
                    share_index,
                };
                (
                    "set_security",
                    self.set_security(
                        session_id,
                        &object,
                        granted,
                        writable,
                        s.additional,
                        &s.data,
                    )
                    .await,
                )
            }
            (INFO_FILESYSTEM, _) => (
                "set_info",
                rules.map_or(st.not_supported, |r| r.file_system_status),
            ),
            _ => (
                "set_info",
                rules.map_or(st.not_supported, |r| r.other_type_status),
            ),
        };
        self.emit(SmbEvent::FileModify {
            open: Some(open),
            session_id,
            share,
            path: path.to_string(),
            operation: operation.into(),
            target,
            offset: None,
            length: None,
            accepted: status == nt::SUCCESS,
            status,
        });
        if status == nt::SUCCESS {
            Reply::ok(msg::set_info_response())
        } else {
            Reply::err(status)
        }
    }

    /// Queues the final asynchronous response of a pending pipe `READ`: `data` with `status`
    /// (success or buffer overflow), or an error status with no data.
    pub(crate) fn complete_read(&mut self, r: &PendingRead, status: u32, data: &[u8]) {
        let h = Header {
            credit_charge: r.credit_charge,
            status,
            command: cmd::READ,
            credits: 0,
            flags: flags::SERVER_TO_REDIR | flags::ASYNC,
            next_command: 0,
            message_id: r.message_id,
            async_id: r.async_id,
            process_id: 0,
            tree_id: r.tree_id,
            session_id: r.session_id,
            signature: [0; 16],
        };
        let mut m = Vec::new();
        h.encode(&mut m);
        if status == nt::SUCCESS || status == nt::BUFFER_OVERFLOW {
            m.extend_from_slice(&msg::read_response(data, self.pads_empty()));
        } else {
            m.extend_from_slice(&smb2::error_body(&[]));
        }
        let seal = self.seal_for_open(r.session_id, r.tree_id, r.encrypted);
        let sign = self.response_key(r.session_id, r.signed);
        let m = self.finish_out_of_band(m, seal, sign);
        self.async_out.push(m);
    }

    /// Completes the reads pending on pipe open `volatile` while it has data, oldest first.
    pub(crate) fn feed_pending_reads(&mut self, volatile: u64) {
        while let Some(i) = self
            .pending_reads
            .iter()
            .position(|r| r.volatile == volatile)
        {
            let len = self.pending_reads.get(i).map_or(0, |r| r.length as usize);
            let Some((data, more)) = self.pipe_read(volatile, len) else {
                return;
            };
            let r = self.pending_reads.remove(i);
            let status = if more {
                nt::BUFFER_OVERFLOW
            } else {
                nt::SUCCESS
            };
            self.complete_read(&r, status, &data);
        }
    }

    pub(crate) fn cancel(&mut self, req: &Request<'_>) -> Reply {
        let by_async = req.hdr.flags & flags::ASYNC != 0;
        let pos = if by_async {
            self.notifies
                .iter()
                .position(|n| n.async_id == req.hdr.async_id)
        } else {
            self.notifies
                .iter()
                .position(|n| n.message_id == req.hdr.message_id)
        };
        if let Some(i) = pos {
            let n = self.notifies.remove(i);
            self.complete_notify(&n, nt::CANCELLED, None);
        } else if self.pending_locks.iter().any(|p| {
            if by_async {
                p.async_id == req.hdr.async_id
            } else {
                p.message_id == req.hdr.message_id
            }
        }) {
            let (by_id, async_id) = (req.hdr.message_id, req.hdr.async_id);
            self.end_locks(
                |p| {
                    if by_async {
                        p.async_id == async_id
                    } else {
                        p.message_id == by_id
                    }
                },
                nt::CANCELLED,
            );
        } else {
            let pos = self.pending_reads.iter().position(|r| {
                if by_async {
                    r.async_id == req.hdr.async_id
                } else {
                    r.message_id == req.hdr.message_id
                }
            });
            if let Some(i) = pos {
                let r = self.pending_reads.remove(i);
                self.complete_read(&r, nt::CANCELLED, &[]);
            } else if let Some(i) = self.parked.iter().position(|p| {
                if by_async {
                    p.async_id == req.hdr.async_id
                } else {
                    p.hdr.message_id == req.hdr.message_id
                }
            }) {
                let p = self.parked.remove(i);
                self.abandon_create(&p, nt::CANCELLED);
            }
        }
        let mut r = Reply::ok(Vec::new());
        r.suppress = true;
        r
    }
}

/// What `FILE_STREAM_INFORMATION` lists for the file `path` is or names a stream of: the
/// metadata of its unnamed stream (when `path` names another) and at most `limit` named streams.
pub(super) async fn stream_list(
    fs: &Arc<dyn SmbFilesystem>,
    path: &SmbPath,
    limit: usize,
) -> Result<(Option<FileMeta>, Vec<StreamInfo>), FsError> {
    let file = without_stream(path);
    let unnamed = match names_stream(path) {
        true => Some(fs.stat(&file).await?),
        false => None,
    };
    let mut streams = fs.streams(&file).await?;
    streams.truncate(limit);
    Ok((unnamed, streams))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generic_mapping() {
        assert_eq!(map_generic(access::GENERIC_READ), 0x0012_0089);
        assert_eq!(map_generic(access::GENERIC_ALL), 0x001F_01FF);
        assert_eq!(map_generic(0x0000_0080), 0x0000_0080);
    }
}
