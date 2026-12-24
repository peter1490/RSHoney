//! The SMB1 commands that act on a name or set information: `CREATE_DIRECTORY`,
//! `DELETE_DIRECTORY`, `DELETE`, `RENAME`, `CHECK_DIRECTORY`, `QUERY_INFORMATION`, `FLUSH`,
//! `TRANS2_SET_PATH_INFORMATION` and `TRANS2_SET_FILE_INFORMATION` (MS-CIFS 2.2.4 and 2.2.6,
//! with the pass-through levels of MS-SMB 2.2.2.3.5).

use std::sync::Arc;

use super::{FLAGS2_UNICODE, SMB_INFO_PASSTHROUGH, T2, TreeRef, relative, smb_string};
use crate::events::{AnomalyKind, SmbEvent};
use crate::fs::{
    ATTR_DIRECTORY, ATTR_HIDDEN, ATTR_READONLY, ATTR_SYSTEM, OpenId, SmbFilesystem, SmbPath,
    is_below,
};
use crate::persona::{Smb1FilesPersona, Smb1Legacy};
use crate::server::file::{BasicError, access, holds_entries, parse_basic_info, range_is_valid};
use crate::server::path::{Pattern, names_stream, parse_create_name, within};
use crate::server::smb1::{error_reply, smb1_header};
use crate::server::{Conn, Target, file_key, name_key, nt};
use crate::smb2::info::file_class;
use crate::wire::{Put, Reader, filetime_from_unix, le_u16, le_u64};

pub(super) const SMB1_CREATE_DIRECTORY: u8 = 0x00;
pub(super) const SMB1_DELETE_DIRECTORY: u8 = 0x01;
pub(super) const SMB1_FLUSH: u8 = 0x05;
pub(super) const SMB1_DELETE: u8 = 0x06;
pub(super) const SMB1_RENAME: u8 = 0x07;
pub(super) const SMB1_QUERY_INFORMATION: u8 = 0x08;
pub(super) const SMB1_CHECK_DIRECTORY: u8 = 0x10;

/// `BufferFormat` of a name.
const NAME_FORMAT: u8 = 0x04;

/// `SMB_FILE_ATTRIBUTE_HIDDEN` and `SMB_FILE_ATTRIBUTE_SYSTEM` of `SearchAttributes`.
const SEARCH_HIDDEN: u16 = 0x0002;
const SEARCH_SYSTEM: u16 = 0x0004;
const SEARCH_DIRECTORY: u16 = 0x0010;

/// Set-information levels (MS-CIFS 2.2.8.4).
const SET_BASIC: u16 = 0x0101;
const SET_DISPOSITION: u16 = 0x0102;
const SET_ALLOCATION: u16 = 0x0103;
const SET_END_OF_FILE: u16 = 0x0104;

/// Whether `SearchAttributes` ask for a name with these file attributes (MS-CIFS 2.2.1.2.4).
pub(super) fn searched(attributes: u32, search: u16) -> bool {
    (attributes & ATTR_HIDDEN == 0 || search & SEARCH_HIDDEN != 0)
        && (attributes & ATTR_SYSTEM == 0 || search & SEARCH_SYSTEM != 0)
        && (attributes & ATTR_DIRECTORY == 0 || search & SEARCH_DIRECTORY != 0)
}

fn has_wildcard(name: &str) -> bool {
    name.contains(['*', '?', '<', '>', '"'])
}

/// The words of the request whose `WordCount` is at `at`, and the names in its bytes, each
/// after its format byte.
fn names_of(p: &[u8], at: usize, words: u8, count: usize) -> Option<(Vec<u16>, Vec<String>)> {
    let unicode = le_u16(p, 10)? & FLAGS2_UNICODE != 0;
    let mut r = Reader::new(p);
    r.skip(at)?;
    if r.u8()? != words {
        return None;
    }
    let mut w = Vec::with_capacity(usize::from(words));
    for _ in 0..words {
        w.push(r.u16()?);
    }
    let _byte_count = r.u16()?;
    let mut names = Vec::with_capacity(count);
    for _ in 0..count {
        if r.u8()? != NAME_FORMAT {
            return None;
        }
        // A Unicode name starts on an even offset from the header.
        if unicode && r.pos() % 2 == 1 {
            r.skip(1)?;
        }
        let rest = p.get(r.pos()..)?;
        let name = smb_string(rest, unicode);
        let used = if unicode {
            let units = rest.chunks_exact(2);
            let n = units.take_while(|c| c != &[0, 0]).count();
            n.saturating_add(1).saturating_mul(2)
        } else {
            rest.iter()
                .take_while(|c| **c != 0)
                .count()
                .saturating_add(1)
        };
        r.skip(used.min(rest.len()))?;
        names.push(name);
    }
    Some((w, names))
}

/// What a name command came to: the operation, the path, a rename target and the status.
struct Change {
    operation: &'static str,
    path: String,
    target: Option<String>,
    status: u32,
}

impl Conn {
    /// Serves one of the commands of this module; the response message.
    pub(super) async fn legacy_path_command(
        &mut self,
        p: &[u8],
        at: usize,
        command: u8,
        l: &Smb1Legacy,
        f: &Smb1FilesPersona,
        t: &TreeRef,
    ) -> Vec<u8> {
        let st = self.persona.status;
        if command == SMB1_FLUSH {
            let fid = le_u16(p, at.saturating_add(1)).filter(|_| p.get(at) == Some(&1));
            let status = match fid {
                None => st.invalid_parameter,
                // Every file of the process.
                Some(0xFFFF) => nt::SUCCESS,
                Some(fid) if self.legacy_fid(fid, t).is_some() => nt::SUCCESS,
                Some(_) => f.bad_fid_status,
            };
            return error_reply(p, command, status, l);
        }
        let (words, count) = match command {
            SMB1_DELETE => (1, 1),
            SMB1_RENAME => (1, 2),
            _ => (0, 1),
        };
        let Some((w, names)) = names_of(p, at, words, count) else {
            self.anomaly(AnomalyKind::MalformedRequest, None, "SMB1 name command", p);
            return error_reply(p, command, st.invalid_parameter, l);
        };
        let Some(fs) = t.fs.clone() else {
            return error_reply(p, command, st.not_supported, l);
        };
        let first = relative(names.first().map_or("", String::as_str)).to_owned();
        let search = w.first().copied().unwrap_or(0);
        // DELETE may name its files by a pattern in the last component.
        let (checked, pattern) = match command {
            SMB1_DELETE => {
                let (dir, last) = first.rsplit_once('\\').unwrap_or(("", first.as_str()));
                if has_wildcard(last) {
                    (dir.to_owned(), Some(last.to_owned()))
                } else {
                    (first.clone(), None)
                }
            }
            _ => (first.clone(), None),
        };
        let limits = self.persona.files.path_limits;
        let path = match within(parse_create_name(&checked), limits) {
            Ok(path) => path,
            Err(e) => {
                self.anomaly(
                    AnomalyKind::SuspiciousPath,
                    None,
                    format!("refused name {first:?}"),
                    &[],
                );
                return error_reply(p, command, self.name_status(e), l);
            }
        };
        if command == SMB1_DELETE
            && pattern.is_some()
            && let Some(status) = f.delete_wildcard_status
        {
            return error_reply(p, command, status, l);
        }
        let change = match command {
            SMB1_QUERY_INFORMATION => return self.legacy_query_information(p, l, &fs, &path).await,
            SMB1_CHECK_DIRECTORY => {
                let status = match fs.stat(&path).await {
                    Ok(m) if m.is_directory => nt::SUCCESS,
                    Ok(_) => f
                        .check_directory_file_status
                        .unwrap_or(st.object_path_not_found),
                    Err(e) => self.fs_status(&e),
                };
                return error_reply(p, command, status, l);
            }
            SMB1_CREATE_DIRECTORY => Change {
                operation: "create_directory",
                path: path.to_string(),
                target: None,
                status: self.legacy_mkdir(&fs, &path, t).await,
            },
            SMB1_DELETE_DIRECTORY => Change {
                operation: "delete",
                path: path.to_string(),
                target: None,
                status: self.legacy_rmdir(&fs, &path, t).await,
            },
            SMB1_DELETE => {
                let share = f.delete_share_access.unwrap_or(0x7);
                let status = self
                    .legacy_delete(&fs, &path, pattern.as_deref(), (search, share), t)
                    .await;
                Change {
                    operation: "delete",
                    path: match &pattern {
                        Some(x) => path.join(x).to_string(),
                        None => path.to_string(),
                    },
                    target: None,
                    status,
                }
            }
            _ => {
                let second = relative(names.get(1).map_or("", String::as_str)).to_owned();
                let status = match within(parse_create_name(&second), limits) {
                    // Renaming by pattern is not served.
                    _ if has_wildcard(&first) || has_wildcard(&second) => st.object_name_invalid,
                    Err(e) => self.name_status(e),
                    Ok(_) if !self.legacy_may_change(&fs, t, access::DELETE) => {
                        self.legacy_refusal(&fs, t)
                    }
                    Ok(to) if path.is_root() || to.is_root() => st.access_denied,
                    Ok(to) => self.legacy_rename(&fs, t, &path, &to).await,
                };
                Change {
                    operation: "rename",
                    path: path.to_string(),
                    target: Some(second),
                    status,
                }
            }
        };
        self.emit(SmbEvent::FileModify {
            open: None,
            session_id: u64::from(t.uid),
            share: t.share.clone(),
            path: change.path,
            operation: change.operation.into(),
            target: change.target,
            offset: None,
            length: None,
            accepted: change.status == nt::SUCCESS,
            status: change.status,
        });
        error_reply(p, command, change.status, l)
    }

    /// Whether the tree and its share allow a change that needs `right`.
    fn legacy_may_change(&self, fs: &Arc<dyn SmbFilesystem>, t: &TreeRef, right: u32) -> bool {
        t.maximal & right != 0 && self.share_writable(t.share_index, fs)
    }

    /// The status of a change the tree or the share does not allow.
    fn legacy_refusal(&self, fs: &Arc<dyn SmbFilesystem>, t: &TreeRef) -> u32 {
        let st = self.persona.status;
        if self.share_writable(t.share_index, fs) {
            st.access_denied
        } else {
            st.write_refused
        }
    }

    async fn legacy_mkdir(
        &mut self,
        fs: &Arc<dyn SmbFilesystem>,
        path: &SmbPath,
        t: &TreeRef,
    ) -> u32 {
        // FILE_ADD_SUBDIRECTORY shares its bit with FILE_APPEND_DATA.
        if !self.legacy_may_change(fs, t, access::FILE_APPEND_DATA) {
            return self.legacy_refusal(fs, t);
        }
        if fs.stat(path).await.is_ok() {
            return self.persona.status.object_name_collision;
        }
        let now = self.now_filetime();
        match fs.create(path, true, now).await {
            Ok(_) => nt::SUCCESS,
            Err(e) => self.fs_status(&e),
        }
    }

    async fn legacy_rmdir(
        &mut self,
        fs: &Arc<dyn SmbFilesystem>,
        path: &SmbPath,
        t: &TreeRef,
    ) -> u32 {
        let st = self.persona.status;
        if !self.legacy_may_change(fs, t, access::DELETE) {
            return self.legacy_refusal(fs, t);
        }
        if path.is_root() {
            return st.access_denied;
        }
        match fs.stat(path).await {
            Ok(m) if !m.is_directory => st.not_a_directory,
            Ok(_) => {
                if let Some(status) = self.legacy_pinned(fs, &t.share, path, 0x7).await {
                    return status;
                }
                let now = self.now_filetime();
                match fs.delete_at(path, now).await {
                    Ok(()) => nt::SUCCESS,
                    Err(e) => self.fs_status(&e),
                }
            }
            Err(e) => self.fs_status(&e),
        }
    }

    /// The refusal of a deletion or rename of the name `path` while an open does not share it.
    async fn legacy_pinned(
        &mut self,
        fs: &Arc<dyn SmbFilesystem>,
        share: &str,
        path: &SmbPath,
        sharing: u32,
    ) -> Option<u32> {
        if let Some(status) = self.persona.status.delete_pending
            && self.delete_pending(&name_key(share, path))
        {
            return Some(status);
        }
        let meta = fs.stat(path).await.ok()?;
        let file = file_key(share, path, Some(&meta), fs.has_hard_links());
        self.pinned(&file, sharing)
    }

    /// `RENAME` of a name that exists to one that does not.
    async fn legacy_rename(
        &mut self,
        fs: &Arc<dyn SmbFilesystem>,
        t: &TreeRef,
        path: &SmbPath,
        to: &SmbPath,
    ) -> u32 {
        // Renaming shares everything with the other opens: they must have shared deletion.
        if let Some(status) = self.legacy_pinned(fs, &t.share, path, 0x7).await {
            return status;
        }
        let meta = match fs.stat(path).await {
            Ok(m) => m,
            Err(e) => return self.fs_status(&e),
        };
        if meta.is_directory && is_below(to, path) {
            // SMB1 says access denied at any depth (smb1_2.json rename_into_itself).
            return match fs.stat(to).await {
                Ok(_) => self.persona.status.object_name_collision,
                Err(_) => self.persona.status.access_denied,
            };
        }
        let now = self.now_filetime();
        match fs.rename_at(path, to, false, now).await {
            Ok(()) => {
                self.renamed(&t.share, &meta, fs.has_hard_links(), path, to);
                nt::SUCCESS
            }
            Err(e) => self.fs_status(&e),
        }
    }

    /// `DELETE` of a file, or of the files of directory `path` that match `pattern`
    /// (MS-CIFS 3.3.5.9): no directories, no read-only files, hidden and system files only
    /// when `search` asks for them.
    async fn legacy_delete(
        &mut self,
        fs: &Arc<dyn SmbFilesystem>,
        path: &SmbPath,
        pattern: Option<&str>,
        (search, sharing): (u16, u32),
        t: &TreeRef,
    ) -> u32 {
        let st = self.persona.status;
        let read_only = self
            .persona
            .files
            .create
            .map_or(st.access_denied, |r| r.cannot_delete);
        if !self.legacy_may_change(fs, t, access::DELETE) {
            return self.legacy_refusal(fs, t);
        }
        // Directories are never deleted here, whatever `SearchAttributes` say.
        let selected = |attributes: u32| searched(attributes, search | SEARCH_DIRECTORY);
        let targets = match pattern {
            None => match fs.stat(path).await {
                Ok(m) if m.is_directory => return st.file_is_a_directory,
                Ok(m) if !selected(m.attributes) => return st.no_such_file,
                Ok(m) if m.attributes & ATTR_READONLY != 0 => return read_only,
                Ok(_) => vec![path.clone()],
                Err(e) => return self.fs_status(&e),
            },
            Some(pattern) => {
                let limit = self.persona.limits.max_directory_entries as usize;
                let listed = match fs.list(path, limit).await {
                    Ok(x) => x,
                    Err(e) => return self.fs_status(&e),
                };
                let wanted = Pattern::new(pattern);
                listed
                    .into_iter()
                    .filter(|m| {
                        m.attributes & (ATTR_DIRECTORY | ATTR_READONLY) == 0
                            && !m.is_directory
                            && selected(m.attributes)
                            && wanted.matches(&m.name)
                    })
                    .map(|m| path.join(&m.name))
                    .collect()
            }
        };
        if targets.is_empty() {
            return st.no_such_file;
        }
        for target in targets {
            if let Some(status) = self.legacy_pinned(fs, &t.share, &target, sharing).await {
                return status;
            }
            let now = self.now_filetime();
            if let Err(e) = fs.delete_at(&target, now).await {
                return self.fs_status(&e);
            }
        }
        nt::SUCCESS
    }

    /// `QUERY_INFORMATION` (MS-CIFS 2.2.4.9): attributes, write time and size of a name.
    async fn legacy_query_information(
        &mut self,
        p: &[u8],
        l: &Smb1Legacy,
        fs: &Arc<dyn SmbFilesystem>,
        path: &SmbPath,
    ) -> Vec<u8> {
        let mut meta = match fs.stat(path).await {
            Ok(m) => m,
            Err(e) => return error_reply(p, SMB1_QUERY_INFORMATION, self.fs_status(&e), l),
        };
        self.dot_hidden(&mut meta);
        // UTIME: seconds since 1970 in the server's local time.
        let unix = meta.last_write_time.saturating_sub(filetime_from_unix(0)) / 10_000_000;
        let local = i64::try_from(unix)
            .unwrap_or(i64::MAX)
            .saturating_sub(i64::from(l.server_time_zone).saturating_mul(60));
        let uid = le_u16(p, 28).unwrap_or(0);
        let mut m = smb1_header(
            p,
            SMB1_QUERY_INFORMATION,
            nt::SUCCESS,
            l.flags,
            l.flags2,
            uid,
        );
        m.put_u8(10);
        m.put_u16((meta.attributes & 0xFFFF) as u16);
        m.put_u32(u32::try_from(local).unwrap_or(0));
        m.put_u32(if meta.is_directory {
            0
        } else {
            u32::try_from(meta.size).unwrap_or(u32::MAX)
        });
        m.put_slice(&[0u8; 10]);
        m.put_u16(0);
        m
    }

    /// `TRANS2_SET_FILE_INFORMATION` (MS-CIFS 2.2.6.9).
    pub(super) async fn t2_set_file(&mut self, c: &T2<'_>) -> Result<(u32, Vec<u8>, Vec<u8>), u32> {
        let st = self.persona.status;
        let (Some(fid), Some(level)) = (le_u16(c.params, 0), le_u16(c.params, 2)) else {
            self.anomaly(
                AnomalyKind::MalformedRequest,
                None,
                "SET_FILE parameters",
                c.p,
            );
            return Err(st.invalid_parameter);
        };
        let v = self.legacy_fid(fid, c.t).ok_or(c.f.bad_fid_status)?;
        let Some(o) = self.opens.get(&v) else {
            return Err(c.f.bad_fid_status);
        };
        let (granted, session_id, share) = (o.granted, o.session_id, o.share_name.clone());
        let Target::File {
            path,
            fs,
            meta,
            handle,
            ..
        } = &o.target
        else {
            return Err(st.not_supported);
        };
        let (path, fs, is_dir, open) = (path.clone(), fs.clone(), meta.is_directory, handle.id);
        let meta = meta.clone();
        let class = self.set_class(c, level)?;
        let writable = self.share_writable(c.t.share_index, &fs);
        let mut target = None;
        let (operation, status) = match class {
            file_class::DISPOSITION => {
                let delete = c.data.first().is_some_and(|b| b & 1 != 0);
                let status = if granted & access::DELETE == 0 {
                    st.access_denied
                } else if !writable {
                    st.write_refused
                } else if let Some(r) = self.persona.files.create
                    && delete
                    && fs
                        .stat_open(open, &path)
                        .await
                        .is_ok_and(|m| !m.is_directory && m.attributes & ATTR_READONLY != 0)
                {
                    r.cannot_delete
                } else if delete && is_dir && holds_entries(&fs, open, &path).await {
                    st.directory_not_empty
                } else {
                    if let Some(o) = self.opens.get_mut(&v) {
                        // Pending for every open of the name, as after SMB2's SET_INFO.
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
            file_class::RENAME => {
                // ReplaceIfExists, 3 reserved, RootDirectory, FileNameLength, FileName.
                let mut r = Reader::new(c.data);
                let parsed = (|| {
                    let replace = r.u8()? != 0;
                    r.skip(3 + 4)?;
                    let len = r.u32()? as usize;
                    Some((replace, crate::wire::from_utf16le(r.take(len)?)))
                })();
                let status = match parsed {
                    None => st.invalid_parameter,
                    Some((replace, name)) => {
                        target = Some(name.clone());
                        let limits = self.persona.files.path_limits;
                        match within(parse_create_name(relative(&name)), limits) {
                            Err(e) => self.name_status(e),
                            Ok(_) if granted & access::DELETE == 0 => st.access_denied,
                            Ok(_) if !writable => st.write_refused,
                            // Renaming a stream is not served.
                            Ok(_) if names_stream(&path) => st.invalid_parameter,
                            Ok(to) => {
                                let now = self.now_filetime();
                                match fs.rename_open(open, &path, &to, replace, now).await {
                                    Ok(()) => {
                                        let hard_links = fs.has_hard_links();
                                        self.renamed(&share, &meta, hard_links, &path, &to);
                                        nt::SUCCESS
                                    }
                                    Err(e) => self.fs_status(&e),
                                }
                            }
                        }
                    }
                };
                ("rename", status)
            }
            file_class::BASIC => {
                let status = if granted & access::FILE_WRITE_ATTRIBUTES == 0 {
                    st.access_denied
                } else if !writable {
                    st.write_refused
                } else {
                    self.set_basic_of(&fs, Some(open), &path, c.data, is_dir)
                        .await
                };
                ("set_basic_info", status)
            }
            _ => {
                let status = if granted & access::FILE_WRITE_DATA == 0 {
                    st.access_denied
                } else if !writable {
                    st.write_refused
                } else {
                    self.set_length_of(&fs, Some(open), &path, c.data, class)
                        .await
                };
                ("set_end_of_file", status)
            }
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
        set_reply(status)
    }

    /// `TRANS2_SET_PATH_INFORMATION` (MS-CIFS 2.2.6.7): times, attributes and length.
    pub(super) async fn t2_set_path(&mut self, c: &T2<'_>) -> Result<(u32, Vec<u8>, Vec<u8>), u32> {
        let st = self.persona.status;
        let Some(level) = le_u16(c.params, 0) else {
            self.anomaly(
                AnomalyKind::MalformedRequest,
                None,
                "SET_PATH parameters",
                c.p,
            );
            return Err(st.invalid_parameter);
        };
        let name = smb_string(c.params.get(6..).unwrap_or(&[]), c.unicode);
        let limits = self.persona.files.path_limits;
        let path = match within(parse_create_name(relative(&name)), limits) {
            Ok(path) => path,
            Err(e) => return Err(self.name_status(e)),
        };
        let fs = c.t.fs.clone().ok_or(st.not_supported)?;
        let class = self.set_class(c, level)?;
        let meta = fs.stat(&path).await.map_err(|e| self.fs_status(&e))?;
        let (operation, right) = match class {
            file_class::BASIC => ("set_basic_info", access::FILE_WRITE_ATTRIBUTES),
            file_class::END_OF_FILE | file_class::ALLOCATION => {
                ("set_end_of_file", access::FILE_WRITE_DATA)
            }
            // Deletion and renaming need a handle.
            _ => return Err(c.f.invalid_level_status),
        };
        let status = if !self.legacy_may_change(&fs, c.t, right) {
            self.legacy_refusal(&fs, c.t)
        } else if class == file_class::BASIC {
            self.set_basic_of(&fs, None, &path, c.data, meta.is_directory)
                .await
        } else {
            self.set_length_of(&fs, None, &path, c.data, class).await
        };
        self.emit(SmbEvent::FileModify {
            open: None,
            session_id: u64::from(c.t.uid),
            share: c.t.share.clone(),
            path: path.to_string(),
            operation: operation.into(),
            target: None,
            offset: None,
            length: None,
            accepted: status == nt::SUCCESS,
            status,
        });
        set_reply(status)
    }

    /// The FSCC class of a set-information level.
    fn set_class(&self, c: &T2<'_>, level: u16) -> Result<u8, u32> {
        let class = match level {
            SET_BASIC => Some(file_class::BASIC),
            SET_DISPOSITION => Some(file_class::DISPOSITION),
            SET_ALLOCATION => Some(file_class::ALLOCATION),
            SET_END_OF_FILE => Some(file_class::END_OF_FILE),
            x if c.passthru && x > SMB_INFO_PASSTHROUGH => {
                u8::try_from(x - SMB_INFO_PASSTHROUGH).ok()
            }
            _ => None,
        };
        class
            .filter(|x| {
                matches!(
                    *x,
                    file_class::BASIC
                        | file_class::RENAME
                        | file_class::DISPOSITION
                        | file_class::ALLOCATION
                        | file_class::END_OF_FILE
                )
            })
            .ok_or(c.f.invalid_level_status)
    }

    async fn set_basic_of(
        &mut self,
        fs: &Arc<dyn SmbFilesystem>,
        open: Option<OpenId>,
        path: &SmbPath,
        data: &[u8],
        is_dir: bool,
    ) -> u32 {
        let st = self.persona.status;
        match parse_basic_info(data, is_dir, self.persona.files.set_info.as_ref()) {
            Err(BasicError::Length) => st.info_length_mismatch,
            Err(BasicError::Invalid) => st.invalid_parameter,
            Ok(b) => {
                let now = self.now_filetime();
                let done = match open {
                    Some(id) => fs.set_basic_open(id, path, b, now).await,
                    None => fs.set_basic(path, b, now).await,
                };
                match done {
                    Ok(()) => nt::SUCCESS,
                    Err(e) => self.fs_status(&e),
                }
            }
        }
    }

    /// Sets the end of file; an allocation size is accepted and changes nothing.
    async fn set_length_of(
        &mut self,
        fs: &Arc<dyn SmbFilesystem>,
        open: Option<OpenId>,
        path: &SmbPath,
        data: &[u8],
        class: u8,
    ) -> u32 {
        let st = self.persona.status;
        match le_u64(data, 0) {
            None => st.invalid_parameter,
            Some(len) if !range_is_valid(len, 0) => st.invalid_parameter,
            Some(_) if class == file_class::ALLOCATION => nt::SUCCESS,
            Some(len) => {
                let now = self.now_filetime();
                let done = match open {
                    Some(id) => fs.set_len_open(id, path, len, now).await,
                    None => fs.set_len(path, len, now).await,
                };
                match done {
                    Ok(()) => nt::SUCCESS,
                    Err(e) => self.fs_status(&e),
                }
            }
        }
    }
}

/// The answer to a set-information subcommand: `EaErrorOffset` 0.
fn set_reply(status: u32) -> Result<(u32, Vec<u8>, Vec<u8>), u32> {
    if status == nt::SUCCESS {
        Ok((status, vec![0, 0], Vec::new()))
    } else {
        Err(status)
    }
}
