//! `CREATE`, `CLOSE`, `READ`, `WRITE`, `FLUSH`, `LOCK`, `QUERY_DIRECTORY`, `QUERY_INFO`,
//! `SET_INFO`, `CHANGE_NOTIFY` and `CANCEL`.

use std::sync::Arc;

use super::path::{NameError, parse_create_name, wildcard_match};
use super::{Conn, Enumeration, Open, PendingNotify, PendingRead, Reply, Request, Target, nt};
use crate::events::{AnomalyKind, SessionKind, SmbEvent};
use crate::fs::{FileMeta, FsError, OpenIntent, SmbFilesystem, SmbPath};
use crate::persona::ShareKind;
use crate::rpc::{RpcCaller, RpcNote, RpcPipe};
use crate::smb2::info::{self, FileInfoCtx};
use crate::smb2::{self, FileId, Header, cmd, flags, msg};
use crate::wire::{Put, from_utf16le};

/// Access mask bits.
pub(crate) mod access {
    pub(crate) const FILE_READ_ATTRIBUTES: u32 = 0x0000_0080;
    pub(crate) const FILE_READ_DATA: u32 = 0x0000_0001;
    pub(crate) const FILE_WRITE_DATA: u32 = 0x0000_0002;
    pub(crate) const FILE_APPEND_DATA: u32 = 0x0000_0004;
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

/// Create actions.
const ACTION_SUPERSEDED: u32 = 0;
const ACTION_OPENED: u32 = 1;
const ACTION_CREATED: u32 = 2;
const ACTION_OVERWRITTEN: u32 = 3;

/// `QUERY_DIRECTORY` flags.
const QD_RESTART_SCANS: u8 = 0x01;
const QD_RETURN_SINGLE_ENTRY: u8 = 0x02;
const QD_REOPEN: u8 = 0x10;

/// `CLOSE` flag `SMB2_CLOSE_FLAG_POSTQUERY_ATTRIB`.
const CLOSE_POSTQUERY_ATTRIB: u16 = 0x0001;

/// Info types.
const INFO_FILE: u8 = 1;
const INFO_FILESYSTEM: u8 = 2;
const INFO_SECURITY: u8 = 3;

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

/// Why a `FileBasicInformation` buffer is refused.
enum BasicError {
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
fn parse_basic_info(data: &[u8], is_dir: bool) -> Result<crate::fs::BasicInfo, BasicError> {
    let field = |off: usize| crate::wire::le_u64(data, off);
    let (Some(c), Some(a), Some(w), Some(ch)) = (field(0), field(8), field(16), field(24)) else {
        return Err(BasicError::Length);
    };
    let Some(attrs) = crate::wire::le_u32(data, 32).filter(|_| data.len() >= 40) else {
        return Err(BasicError::Length);
    };
    // 0, -1 and -2 leave the time alone; any other negative value is invalid.
    let time = |t: u64| match i64::from_le_bytes(t.to_le_bytes()) {
        0 | -1 | -2 => Ok(None),
        v if v < 0 => Err(BasicError::Invalid),
        _ => Ok(Some(t)),
    };
    let (c, a, w, ch) = (time(c)?, time(a)?, time(w)?, time(ch)?);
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

fn attrs_of(m: &FileMeta) -> msg::OpenAttrs {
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

impl Conn {
    pub(super) fn share_writable(&self, share_index: usize, fs: &Arc<dyn SmbFilesystem>) -> bool {
        self.share_at(share_index).is_some_and(|s| s.writable) && fs.writable()
    }

    /// Removes an open without filesystem side effects (logoff, connection teardown).
    pub(crate) fn drop_open(&mut self, volatile: u64) {
        if let Some(o) = self.opens.remove(&volatile) {
            self.notifies.retain(|n| n.volatile != volatile);
            self.pending_reads.retain(|r| r.volatile != volatile);
            self.release_lease(&o);
            if let Target::File { path, .. } = &o.target {
                self.emit(SmbEvent::FileClose {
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
        let pending: Vec<PendingNotify> = {
            let (mine, rest): (Vec<_>, Vec<_>) = self
                .notifies
                .drain(..)
                .partition(|n| n.volatile == volatile);
            self.notifies = rest;
            mine
        };
        for n in pending {
            self.complete_notify(&n, nt::NOTIFY_CLEANUP);
        }
        let (reads, rest): (Vec<_>, Vec<_>) = std::mem::take(&mut self.pending_reads)
            .into_iter()
            .partition(|r| r.volatile == volatile);
        self.pending_reads = rest;
        let st = self.persona.status;
        for r in reads {
            self.complete_read(&r, st.pending_read_closed.unwrap_or(st.pipe_empty), &[]);
        }
        self.release_lease(&o);
        if let Target::File { path, fs, .. } = &o.target {
            if o.delete_on_close && self.share_writable(o.share_index, fs) {
                let now = self.now_filetime();
                let status = match fs.delete_at(path, now).await {
                    Ok(()) => nt::SUCCESS,
                    Err(e) => self.fs_status(&e),
                };
                self.emit(SmbEvent::FileModify {
                    session_id: o.session_id,
                    share: o.share_name.clone(),
                    path: path.to_string(),
                    operation: "delete".into(),
                    target: None,
                    accepted: status == nt::SUCCESS,
                    status,
                });
            }
            self.emit(SmbEvent::FileClose {
                session_id: o.session_id,
                share: o.share_name.clone(),
                path: path.to_string(),
                bytes_read: o.bytes_read,
                bytes_written: o.bytes_written,
            });
        }
        Some(o)
    }

    fn alloc_file_id(&mut self) -> FileId {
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
        if c.name.len() % 2 != 0 {
            return Reply::err(st.invalid_parameter);
        }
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
        self.opens.insert(
            file_id.volatile,
            Open {
                file_id,
                session_id: req.session_id,
                tree_id: req.tree_id,
                share_name: share_name.to_owned(),
                share_index,
                granted,
                target: Target::Pipe {
                    name: name.to_owned(),
                    rpc: Box::new(RpcPipe::new(pipe_index)),
                },
                bytes_read: 0,
                bytes_written: 0,
                delete_on_close: false,
                oplock: 0,
                oplock_breaking_to: None,
                lease_key: None,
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
        let mut r = Reply::ok(msg::create_response(0, ACTION_OPENED, &attrs, file_id, &[]));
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
        let p = self.persona.clone();
        let st = p.status;
        let event =
            |status: u32, action: Option<u32>, path: String, directory: bool| SmbEvent::FileOpen {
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
        let path = match parse_create_name(name) {
            Ok(p) => p,
            Err(e) => {
                let status = match e {
                    NameError::InvalidParameter => st.invalid_parameter,
                    NameError::NameInvalid => st.object_name_invalid,
                    NameError::SyntaxBad => st.object_path_syntax_bad,
                    NameError::StreamNotFound => st.object_name_not_found,
                };
                self.anomaly(
                    AnomalyKind::SuspiciousPath,
                    Some(cmd::CREATE),
                    format!("refused name {name:?}"),
                    &[],
                );
                self.emit(event(status, None, name.to_owned(), false));
                return Reply::err(status);
            }
        };
        let display = path.to_string();
        if let Err(status) = self.durable_precheck(&c.contexts) {
            self.emit(event(status, None, display, false));
            return Reply::err(status);
        }
        let granted = if c.desired_access & access::MAXIMUM_ALLOWED != 0 {
            maximal | map_generic(c.desired_access & !access::MAXIMUM_ALLOWED)
        } else {
            map_generic(c.desired_access)
        };
        if granted & !maximal != 0 {
            self.emit(event(st.access_denied, None, display, false));
            return Reply::err(st.access_denied);
        }
        let dir_required = c.options & OPT_DIRECTORY_FILE != 0;
        let nondir_required = c.options & OPT_NON_DIRECTORY_FILE != 0;
        if c.options & OPT_DELETE_ON_CLOSE != 0 && granted & access::DELETE == 0 {
            self.emit(event(st.access_denied, None, display, false));
            return Reply::err(st.access_denied);
        }
        let writable = self.share_writable(share_index, &fs);
        let now = self.now_filetime();
        let intent = OpenIntent {
            access: granted,
            directory_required: dir_required,
            non_directory_required: nondir_required,
        };
        let opened = fs.open(&path, intent).await;
        let result: Result<(FileMeta, u32), u32> = match opened {
            Ok(meta) => {
                if c.disposition == disposition::CREATE {
                    Err(st.object_name_collision)
                } else if dir_required && !meta.is_directory {
                    Err(st.not_a_directory)
                } else if nondir_required && meta.is_directory {
                    Err(st.file_is_a_directory)
                } else if matches!(
                    c.disposition,
                    disposition::SUPERSEDE | disposition::OVERWRITE | disposition::OVERWRITE_IF
                ) {
                    if meta.is_directory {
                        Err(st.file_is_a_directory)
                    } else if !writable {
                        Err(st.write_refused)
                    } else {
                        match fs.set_len(&path, 0, now).await {
                            Ok(()) => {
                                let m = fs.stat(&path).await.unwrap_or(meta);
                                let action = if c.disposition == disposition::SUPERSEDE {
                                    ACTION_SUPERSEDED
                                } else {
                                    ACTION_OVERWRITTEN
                                };
                                Ok((m, action))
                            }
                            Err(e) => Err(self.fs_status(&e)),
                        }
                    }
                } else if c.disposition > disposition::OVERWRITE_IF {
                    Err(st.invalid_parameter)
                } else {
                    Ok((meta, ACTION_OPENED))
                }
            }
            Err(FsError::NotFound) => {
                if matches!(c.disposition, disposition::OPEN | disposition::OVERWRITE) {
                    Err(st.object_name_not_found)
                } else if c.disposition > disposition::OVERWRITE_IF {
                    Err(st.invalid_parameter)
                } else if !writable {
                    Err(st.write_refused)
                } else {
                    match fs.create(&path, dir_required, now).await {
                        Ok(m) => Ok((m, ACTION_CREATED)),
                        Err(e) => Err(self.fs_status(&e)),
                    }
                }
            }
            Err(e) => Err(self.fs_status(&e)),
        };
        let (meta, action) = match result {
            Ok(v) => v,
            Err(status) => {
                self.emit(event(status, None, display, dir_required));
                return Reply::err(status);
            }
        };
        let file_key = format!("{}{}", share_name.to_uppercase(), display.to_uppercase());
        let grant = match self.grant_caching(
            &file_key,
            meta.is_directory,
            c.oplock_level,
            &c.contexts,
            req.session_id,
            req.tree_id,
        ) {
            Ok(g) => g,
            Err(status) => {
                self.emit(event(status, None, display, meta.is_directory));
                return Reply::err(status);
            }
        };
        self.emit(event(nt::SUCCESS, Some(action), display, meta.is_directory));
        self.summary.files_opened = self.summary.files_opened.saturating_add(1);
        let file_id = self.alloc_file_id();
        let mut contexts: Vec<(&[u8], Vec<u8>)> = Vec::new();
        for (cname, cdata) in &c.contexts {
            if cname.as_slice() == b"RqLs" {
                if let Some(ctx) = &grant.lease_context {
                    contexts.push((b"RqLs", ctx.clone()));
                }
            } else if cname.as_slice() == b"DHnQ" || cname.as_slice() == b"DH2Q" {
                if let Some(d) = self.durable_answer(cname, cdata, &grant) {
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
                d.put_u32(maximal);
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
        let body = msg::create_response(
            grant.response_level,
            action,
            &attrs_of(&meta),
            file_id,
            &contexts,
        );
        self.opens.insert(
            file_id.volatile,
            Open {
                file_id,
                session_id: req.session_id,
                tree_id: req.tree_id,
                share_name: share_name.to_owned(),
                share_index,
                granted,
                target: Target::File {
                    path,
                    meta,
                    fs,
                    enumeration: None,
                },
                bytes_read: 0,
                bytes_written: 0,
                delete_on_close: c.options & OPT_DELETE_ON_CLOSE != 0,
                oplock: grant.oplock,
                oplock_breaking_to: None,
                lease_key: grant.lease_key,
            },
        );
        let mut r = Reply::ok(body);
        r.file_id = Some(file_id);
        r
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
                Target::File { path, meta, fs, .. } => {
                    let m = fs.stat(path).await.unwrap_or_else(|_| meta.clone());
                    attrs_of(&m)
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
        if self.open_for(req, id).is_none() {
            return Reply::err(st.file_closed);
        }
        Reply::ok(smb2::empty4_body())
    }

    pub(crate) fn lock(&mut self, req: &Request<'_>) -> Reply {
        let st = self.persona.status;
        let Some((id, _locks)) = msg::parse_lock(req.msg) else {
            return Reply::err(st.invalid_parameter);
        };
        if self.open_for(req, id).is_none() {
            return Reply::err(st.file_closed);
        }
        Reply::ok(smb2::empty4_body())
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
            }
        }
    }

    /// Writes to a pipe open and reports what happened.
    pub(crate) fn pipe_write(&mut self, volatile: u64, data: &[u8]) {
        let home = self
            .opens
            .get(&volatile)
            .and_then(|o| self.sessions.get(&o.session_id))
            .and_then(|sess| self.home_share(&sess.principal));
        let mut share_uses: Vec<(String, u32)> = Vec::new();
        for t in self.sessions.values().flat_map(|s| s.trees.values()) {
            match share_uses.iter_mut().find(|(n, _)| *n == t.share_name) {
                Some((_, c)) => *c = c.saturating_add(1),
                None => share_uses.push((t.share_name.clone(), 1)),
            }
        }
        let persona = self.persona.clone();
        let mut counter = self.counters.assoc;
        let random = self.random_u64();
        let scheme = persona.rpc.assoc_group_id;
        let mut alloc = || {
            let id = scheme.nth(counter, random);
            counter = counter.wrapping_add(1);
            (id & 0xFFFF_FFFF) as u32
        };
        let Some(o) = self.opens.get_mut(&volatile) else {
            return;
        };
        let session_id = o.session_id;
        let Target::Pipe { name, rpc } = &mut o.target else {
            return;
        };
        let kind = self
            .sessions
            .get(&session_id)
            .map_or(SessionKind::Anonymous, |s| s.kind);
        let Some(pipe) = persona.pipes.get(rpc.pipe_index) else {
            return;
        };
        let env = self.env.clone();
        let mut rnd = move |b: &mut [u8]| env.fill_random(b);

        let mut caller = RpcCaller {
            persona: &persona,
            assoc_group: &mut alloc,
            random: &mut rnd,
            home,
            share_uses,
            kind,
        };
        let notes = rpc.write(pipe, data, &mut caller);
        let name = name.clone();
        o.bytes_written = o.bytes_written.saturating_add(data.len() as u64);
        self.counters.assoc = counter;
        self.rpc_notes(session_id, &name, notes);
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
        let now = tokio::time::Instant::now();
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
        let mut r = Reply::with_status(nt::PENDING, smb2::error_body(&[]));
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
        if o.granted & access::FILE_READ_DATA == 0 {
            return Reply::err(st.access_denied);
        }
        let (path, fs, is_dir) = match &o.target {
            Target::Pipe { .. } => {
                return match self.pipe_read(v, r.length as usize) {
                    Some((data, more)) => Reply::with_status(
                        if more {
                            nt::BUFFER_OVERFLOW
                        } else {
                            nt::SUCCESS
                        },
                        msg::read_response(&data),
                    ),
                    None => self.pend_pipe_read(req, v, r.length),
                };
            }
            Target::File { path, fs, meta, .. } => (path.clone(), fs.clone(), meta.is_directory),
        };
        let (session_id, share) = (o.session_id, o.share_name.clone());
        if is_dir {
            return Reply::err(st.invalid_device_request);
        }
        let data = match fs.read(&path, r.offset, r.length).await {
            Ok(d) => d,
            Err(e) => return Reply::err(self.fs_status(&e)),
        };
        let n = data.len().min(r.length as usize);
        let data = data.get(..n).unwrap_or(&[]);
        self.emit(SmbEvent::FileRead {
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
        if let Some(o) = self.opens.get_mut(&v) {
            o.bytes_read = o.bytes_read.saturating_add(n as u64);
        }
        self.summary.bytes_read = self.summary.bytes_read.saturating_add(n as u64);
        Reply::ok(msg::read_response(data))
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
        let (path, fs, is_dir) = match &o.target {
            Target::Pipe { .. } => {
                self.pipe_write(v, &w.data);
                self.feed_pending_reads(v);
                return Reply::ok(msg::write_response(length));
            }
            Target::File { path, fs, meta, .. } => (path.clone(), fs.clone(), meta.is_directory),
        };
        let (session_id, share, share_index, granted) =
            (o.session_id, o.share_name.clone(), o.share_index, o.granted);
        let status = if is_dir {
            st.invalid_device_request
        } else if granted & (access::FILE_WRITE_DATA | access::FILE_APPEND_DATA) == 0 {
            st.access_denied
        } else if !self.share_writable(share_index, &fs) {
            st.write_refused
        } else {
            let now = self.now_filetime();
            match fs.write(&path, w.offset, &w.data, now).await {
                Ok(_) => nt::SUCCESS,
                Err(e) => self.fs_status(&e),
            }
        };
        let data = self.bounded(&w.data);
        self.emit(SmbEvent::FileWrite {
            session_id,
            share,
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
        self.break_readers(v);
        if let Some(o) = self.opens.get_mut(&v) {
            o.bytes_written = o.bytes_written.saturating_add(u64::from(length));
        }
        self.summary.bytes_written = self.summary.bytes_written.saturating_add(u64::from(length));
        Reply::ok(msg::write_response(length))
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
        let Some(fixed) = info::dir_entry_fixed_len(q.info_class) else {
            return Reply::err(st.invalid_info_class);
        };
        let _ = fixed;
        let pattern = {
            let s = from_utf16le(&q.pattern);
            if s.is_empty() { "*".to_owned() } else { s }
        };
        let max_transact = self
            .neg
            .as_ref()
            .map(|n| n.entry.max_transact_size)
            .unwrap_or(0);
        let out_len = q.output_length.min(max_transact) as usize;
        let limit = p.limits.max_directory_entries as usize;
        let Some(o) = self.opens.get(&v) else {
            return Reply::err(st.file_closed);
        };
        let (session_id, share) = (o.session_id, o.share_name.clone());
        let granted = o.granted;
        let Target::File {
            path,
            meta,
            fs,
            enumeration,
        } = &o.target
        else {
            return Reply::err(st.invalid_parameter);
        };
        if !meta.is_directory {
            return Reply::err(st.invalid_parameter);
        }
        if granted & access::FILE_READ_DATA == 0 {
            return Reply::err(st.access_denied);
        }
        let restart = q.flags & (QD_RESTART_SCANS | QD_REOPEN) != 0 || enumeration.is_none();
        let (path, meta, fs) = (path.clone(), meta.clone(), fs.clone());
        if restart {
            let listed = match fs.list(&path, limit).await {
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
            entries.retain(|(n, _)| wildcard_match(&pattern, n));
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
        while let Some((name, m)) = en.entries.get(en.cursor) {
            let entry = info::dir_entry(q.info_class, m, name, 0);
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
            if en.returned_any {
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
            Reply::ok(msg::output_response(&buf))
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
        let (path, meta) = match &o.target {
            Target::File { path, meta, fs, .. } => {
                let fresh = fs.stat(path).await.unwrap_or_else(|_| meta.clone());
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
        let share_cow = self.share_at(share_index).map(|c| c.into_owned());
        let share_p = share_cow.as_ref();
        let encoded: Result<(Vec<u8>, usize), u32> = match q.info_type {
            INFO_FILE => {
                let full = path.to_string();
                let ctx = FileInfoCtx {
                    meta: &meta,
                    full_name: &full,
                    granted_access: granted,
                    mode: p.files.mode,
                    alignment: p.files.alignment_requirement,
                    stream_name: &p.files.default_stream_name,
                    delete_pending: false,
                };
                info::file_info(q.info_class, &ctx).ok_or(st.invalid_info_class)
            }
            INFO_FILESYSTEM => match share_p.and_then(|s| s.volume.as_ref()) {
                Some(vol) => info::fs_info(q.info_class, vol).ok_or(st.invalid_info_class),
                None => Err(st.invalid_device_request),
            },
            INFO_SECURITY => {
                let full = meta
                    .security_descriptor
                    .clone()
                    .or_else(|| share_p.map(|s| s.security_descriptor.0.clone()))
                    .unwrap_or_default();
                let si = q.additional;
                let needs_read_control = si
                    & (info::secinfo::OWNER
                        | info::secinfo::GROUP
                        | info::secinfo::DACL
                        | info::secinfo::LABEL)
                    != 0;
                // MS-FSA 2.1.5.13: READ_CONTROL for owner, group, DACL and label;
                // ACCESS_SYSTEM_SECURITY (never granted here) for the SACL.
                let denied = (si & info::secinfo::SACL != 0
                    && granted & access::ACCESS_SYSTEM_SECURITY == 0)
                    || (needs_read_control && granted & access::READ_CONTROL == 0);
                let sd = if full.is_empty() {
                    full
                } else {
                    info::filter_security_descriptor(&full, si).unwrap_or(full)
                };
                if denied {
                    Err(st.access_denied)
                } else if sd.is_empty() {
                    Err(st.not_supported)
                } else if (q.output_length as usize) < sd.len() {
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
                } else {
                    let n = sd.len();
                    Ok((sd, n))
                }
            }
            _ => Err(st.not_supported),
        };
        let (status, body) = match encoded {
            Err(s) => (s, None),
            Ok((data, fixed)) => {
                let max = q.output_length as usize;
                if max < fixed {
                    (st.info_length_mismatch, None)
                } else if data.len() > max {
                    (
                        nt::BUFFER_OVERFLOW,
                        Some(msg::output_response(data.get(..max).unwrap_or(&[]))),
                    )
                } else {
                    (nt::SUCCESS, Some(msg::output_response(&data)))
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
        let Target::File { path, fs, meta, .. } = &o.target else {
            return Reply::err(st.not_supported);
        };
        let (path, fs, is_dir) = (path.clone(), fs.clone(), meta.is_directory);
        let writable = self.share_writable(share_index, &fs);
        let now = self.now_filetime();
        let mut target = None;
        let (operation, status) = match (s.info_type, s.info_class) {
            (INFO_FILE, info::file_class::DISPOSITION | info::file_class::DISPOSITION_EX) => {
                let delete = s.data.first().is_some_and(|b| b & 1 != 0);
                let status = if granted & access::DELETE == 0 {
                    st.access_denied
                } else if !writable {
                    st.write_refused
                } else {
                    if let Some(o) = self.opens.get_mut(&v) {
                        o.delete_on_close = delete;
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
                        match parse_create_name(name) {
                            Err(_) => ("rename", st.object_name_invalid),
                            Ok(to) if granted & access::DELETE == 0 => {
                                let _ = to;
                                ("rename", st.access_denied)
                            }
                            Ok(_) if !writable => ("rename", st.write_refused),
                            Ok(to) => match fs.rename_at(&path, &to, replace, now).await {
                                Ok(()) => {
                                    if let Some(Open {
                                        target: Target::File { path, .. },
                                        ..
                                    }) = self.opens.get_mut(&v)
                                    {
                                        *path = to;
                                    }
                                    ("rename", nt::SUCCESS)
                                }
                                Err(e) => ("rename", self.fs_status(&e)),
                            },
                        }
                    }
                }
            }
            (INFO_FILE, info::file_class::END_OF_FILE | info::file_class::ALLOCATION) => {
                let len = crate::wire::le_u64(&s.data, 0);
                let status = match len {
                    None => st.invalid_parameter,
                    Some(_) if granted & access::FILE_WRITE_DATA == 0 => st.access_denied,
                    Some(_) if !writable => st.write_refused,
                    Some(_) if s.info_class == info::file_class::ALLOCATION => nt::SUCCESS,
                    Some(l) => match fs.set_len(&path, l, now).await {
                        Ok(()) => {
                            self.break_readers(v);
                            nt::SUCCESS
                        }
                        Err(e) => self.fs_status(&e),
                    },
                };
                ("set_end_of_file", status)
            }
            (INFO_FILE, info::file_class::BASIC) => {
                let status = if granted & access::FILE_WRITE_ATTRIBUTES == 0 {
                    st.access_denied
                } else if !writable {
                    st.write_refused
                } else {
                    match parse_basic_info(&s.data, is_dir) {
                        Err(BasicError::Length) => st.info_length_mismatch,
                        Err(BasicError::Invalid) => st.invalid_parameter,
                        Ok(b) => match fs.set_basic(&path, b, now).await {
                            Ok(()) => nt::SUCCESS,
                            Err(e) => self.fs_status(&e),
                        },
                    }
                };
                ("set_basic_info", status)
            }
            (INFO_FILE, info::file_class::POSITION | info::file_class::MODE) => {
                ("set_info", nt::SUCCESS)
            }
            (INFO_FILE, info::file_class::FULL_EA) => ("set_info", st.write_refused),
            (INFO_FILE, _) => ("set_info", st.invalid_info_class),
            (INFO_SECURITY, _) => ("set_security", st.access_denied),
            _ => ("set_info", st.not_supported),
        };
        self.emit(SmbEvent::FileModify {
            session_id,
            share,
            path: path.to_string(),
            operation: operation.into(),
            target,
            accepted: status == nt::SUCCESS,
            status,
        });
        if status == nt::SUCCESS {
            Reply::ok(msg::set_info_response())
        } else {
            Reply::err(status)
        }
    }

    pub(crate) fn change_notify(&mut self, req: &Request<'_>) -> Reply {
        let st = self.persona.status;
        let Some(id) = msg::parse_change_notify(req.msg) else {
            return Reply::err(st.invalid_parameter);
        };
        let Some(v) = self.open_for(req, id) else {
            return Reply::err(st.file_closed);
        };
        let is_dir = matches!(
            self.opens.get(&v).map(|o| &o.target),
            Some(Target::File { meta, .. }) if meta.is_directory
        );
        if !is_dir {
            return Reply::err(st.invalid_parameter);
        }
        if self.notifies.len() >= self.persona.limits.max_pending_notifies as usize {
            return Reply::err(st.insufficient_resources);
        }
        self.counters.async_id = self.counters.async_id.wrapping_add(1);
        let async_id = self.counters.async_id;
        self.notifies.push(PendingNotify {
            message_id: req.hdr.message_id,
            async_id,
            session_id: req.session_id,
            tree_id: req.tree_id,
            volatile: v,
            encrypted: self.encrypt_for.is_some(),
        });
        let mut r = Reply::with_status(nt::PENDING, smb2::error_body(&[]));
        r.async_id = Some(async_id);
        r.no_sign = true;
        r
    }

    /// Queues the final asynchronous response of a pending `CHANGE_NOTIFY`.
    pub(crate) fn complete_notify(&mut self, n: &PendingNotify, status: u32) {
        let h = Header {
            credit_charge: 0,
            status,
            command: cmd::CHANGE_NOTIFY,
            credits: 0,
            flags: flags::SERVER_TO_REDIR | flags::ASYNC,
            next_command: 0,
            message_id: n.message_id,
            async_id: n.async_id,
            process_id: 0,
            tree_id: 0,
            session_id: n.session_id,
            signature: [0; 16],
        };
        let mut m = Vec::new();
        h.encode(&mut m);
        m.extend_from_slice(&smb2::error_body(&[]));
        let seal = self.seal_for_open(n.session_id, n.tree_id, n.encrypted);
        let sign = self.response_key(n.session_id, false);
        let m = self.finish_out_of_band(m, seal, sign);
        self.async_out.push(m);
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
            m.extend_from_slice(&msg::read_response(data));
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
            self.complete_notify(&n, nt::CANCELLED);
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
            }
        }
        let mut r = Reply::ok(Vec::new());
        r.suppress = true;
        r
    }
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
