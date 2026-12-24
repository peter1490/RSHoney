//! Control codes on files (persona `ioctl.files`) and the network interface query.

use super::file::{access, range_is_valid};
use super::{Conn, Reply, Request, Target, nt};
use crate::events::SmbEvent;
use crate::fs::{BasicInfo, FileMeta, FsError, OpenId, SmbFilesystem, SmbPath};
use crate::smb2::{FileId, msg};
use crate::wire::{Put, Reader};
use std::net::IpAddr;
use std::sync::Arc;

pub(crate) const FSCTL_NETWORK_INTERFACE_INFO: u32 = 0x0014_01FC;
const FSCTL_OBJECT_ID: u32 = 0x0009_00C0;
const FSCTL_SET_SPARSE: u32 = 0x0009_00C4;
const FSCTL_QUERY_ALLOCATED_RANGES: u32 = 0x0009_40CF;
const FSCTL_SET_ZERO_DATA: u32 = 0x0009_80C8;
const FSCTL_GET_COMPRESSION: u32 = 0x0009_003C;
const FSCTL_RESUME_KEY: u32 = 0x0014_0078;
const FSCTL_COPYCHUNK: u32 = 0x0014_40F2;
const FSCTL_COPYCHUNK_WRITE: u32 = 0x0014_80F2;
const ATTRIBUTE_SPARSE: u32 = 0x0000_0200;
const ATTRIBUTE_NORMAL: u32 = 0x0000_0080;
const FSCTL_SET_COMPRESSION: u32 = 0x0009_C040;
const FSCTL_SET_REPARSE_POINT: u32 = 0x0009_00A4;
const FSCTL_GET_REPARSE_POINT: u32 = 0x0009_00A8;
const FSCTL_DELETE_REPARSE_POINT: u32 = 0x0009_00AC;
/// The longest reparse data (MS-FSCC 2.1.2).
const MAX_REPARSE: usize = 16 * 1024;
/// Bytes moved between the filesystem and memory at a time.
const PIECE: u64 = 64 * 1024;
/// Bytes of one resume key, and the fixed part before the chunks of a copy.
const KEY: usize = 24;
const COPY_HEADER: usize = 32;
const CHUNK: usize = 24;
/// Bytes of one `NETWORK_INTERFACE_INFO`.
const INTERFACE: usize = 152;

/// The tag of well-formed reparse data: a header of eight bytes, a tag that is not reserved
/// and the data length it names.
fn reparse_tag(data: &[u8]) -> Option<u32> {
    let mut r = Reader::new(data);
    let tag = r.u32()?;
    let length = usize::from(r.u16()?);
    let _reserved = r.u16()?;
    let whole = data.len() <= MAX_REPARSE && data.len() == length.checked_add(8)?;
    (tag > 1 && whole).then_some(tag)
}

/// What a server-side copy has done so far.
#[derive(Default)]
struct Copied {
    /// Where the first read and the first write were.
    read_at: Option<u64>,
    write_at: Option<u64>,
    /// Bytes asked of the source, got from it, and taken by the target.
    asked: u64,
    returned: u64,
    written: u64,
    /// Bytes of a write the filesystem refused.
    refused: u64,
    /// The first bytes handed to the target, within the event limit.
    head: Vec<u8>,
}

/// The open an `IOCTL` acts on.
struct FileOpen {
    volatile: u64,
    session_id: u64,
    share: String,
    share_index: usize,
    granted: u32,
    path: SmbPath,
    fs: Arc<dyn SmbFilesystem>,
    open: OpenId,
    directory: bool,
}

impl FileOpen {
    async fn meta(&self) -> Result<FileMeta, FsError> {
        self.fs.stat_open(self.open, &self.path).await
    }
}

impl Conn {
    /// Serves `code` on the open `file_id` names, or says that the persona does not: `None`.
    pub(crate) async fn file_code(
        &mut self,
        req: &Request<'_>,
        file_id: FileId,
        code: u32,
        input: &[u8],
        max_output: u32,
    ) -> Option<(Reply, Option<String>)> {
        let served = self.persona.ioctl.files.as_ref()?;
        let wanted = match code {
            FSCTL_OBJECT_ID => served.object_id_device.is_some(),
            FSCTL_SET_SPARSE => served.sparse,
            FSCTL_QUERY_ALLOCATED_RANGES => served.allocated_ranges,
            FSCTL_SET_ZERO_DATA => served.zero_data,
            FSCTL_GET_COMPRESSION => served.compression,
            FSCTL_SET_COMPRESSION => served.set_compression,
            FSCTL_SET_REPARSE_POINT | FSCTL_GET_REPARSE_POINT | FSCTL_DELETE_REPARSE_POINT => {
                served.reparse_points
            }
            FSCTL_RESUME_KEY | FSCTL_COPYCHUNK | FSCTL_COPYCHUNK_WRITE => {
                served.copy_chunk.is_some()
            }
            _ => false,
        };
        if !wanted {
            return None;
        }
        let access_first = served.access_checked_first;
        if let Some(reply) = self.pipe_code(req, file_id, code, max_output) {
            return Some(reply);
        }
        let at = self.file_open(req, file_id)?;
        let path = at.path.to_string();
        let st = self.persona.status;
        // Codes that change the file look at the access of the open before they look at what
        // they were given.
        let denied = match code {
            FSCTL_SET_COMPRESSION => Some(access::FILE_WRITE_DATA),
            FSCTL_SET_REPARSE_POINT | FSCTL_DELETE_REPARSE_POINT => {
                Some(access::FILE_WRITE_DATA | access::FILE_WRITE_ATTRIBUTES)
            }
            _ => None,
        }
        .filter(|wanted| access_first && at.granted & wanted == 0)
        .map(|_| st.access_denied);
        if let Some(status) = denied {
            self.modified(&at, "fsctl", None, status);
            return Some((Reply::err(status), Some(path)));
        }
        let reply = match code {
            FSCTL_OBJECT_ID => self.object_id(&at, file_id, max_output).await,
            FSCTL_SET_SPARSE => self.set_sparse(&at, file_id, input).await,
            FSCTL_QUERY_ALLOCATED_RANGES => {
                self.allocated_ranges(&at, file_id, input, max_output).await
            }
            FSCTL_SET_ZERO_DATA => self.zero_data(&at, file_id, input).await,
            FSCTL_GET_COMPRESSION => {
                if max_output < 2 {
                    Reply::err(nt::BUFFER_TOO_SMALL)
                } else {
                    self.ioctl_ok(code, file_id, &[0, 0])
                }
            }
            FSCTL_RESUME_KEY => self.resume_key(file_id, max_output),
            FSCTL_SET_COMPRESSION if !input.is_empty() && !at.directory => {
                self.set_compression(&at, file_id, input)
            }
            FSCTL_SET_REPARSE_POINT if !at.directory && reparse_tag(input).is_some() => {
                self.set_reparse(&at, file_id, input).await
            }
            FSCTL_GET_REPARSE_POINT if !at.directory => {
                self.get_reparse(&at, file_id, max_output).await?
            }
            FSCTL_DELETE_REPARSE_POINT if !at.directory => {
                self.delete_reparse(&at, file_id, input).await?
            }
            FSCTL_SET_COMPRESSION
            | FSCTL_SET_REPARSE_POINT
            | FSCTL_GET_REPARSE_POINT
            | FSCTL_DELETE_REPARSE_POINT => return None,
            _ if at.directory => Reply::err(st.invalid_parameter),
            _ => {
                self.copy_chunks(req, &at, file_id, code, input, max_output)
                    .await
            }
        };
        Some((reply, Some(path)))
    }

    /// The codes a named pipe is answered too; `None` for any other target or code.
    fn pipe_code(
        &mut self,
        req: &Request<'_>,
        file_id: FileId,
        code: u32,
        max_output: u32,
    ) -> Option<(Reply, Option<String>)> {
        let volume = self.persona.ioctl.files.as_ref()?.on_pipes.clone()?;
        let volatile = self.open_for(req, file_id)?;
        let Target::Pipe { name, .. } = &self.opens.get(&volatile)?.target else {
            return None;
        };
        let name = name.clone();
        let reply = match code {
            FSCTL_GET_COMPRESSION => self.ioctl_ok(code, file_id, &[0, 0]),
            FSCTL_RESUME_KEY => self.resume_key(file_id, max_output),
            FSCTL_OBJECT_ID => {
                let mut out = vec![0; 16];
                out.extend(volume.0.iter().copied().chain([0; 16]).take(16));
                out.resize(64, 0);
                out.truncate(max_output as usize);
                self.ioctl_ok(code, file_id, &out)
            }
            _ => return None,
        };
        Some((reply, Some(name)))
    }

    fn set_compression(&mut self, at: &FileOpen, file_id: FileId, input: &[u8]) -> Reply {
        let st = self.persona.status;
        let format = input.get(..2).map(|b| u16::from_le_bytes([b[0], b[1]]));
        let status = match format {
            None => st.invalid_parameter,
            Some(0) => self
                .change_refused(at, access::FILE_WRITE_DATA)
                .unwrap_or(nt::SUCCESS),
            Some(_) => st.not_supported,
        };
        self.modified(at, "set_compression", None, status);
        if status != nt::SUCCESS {
            return Reply::err(status);
        }
        self.ioctl_ok(FSCTL_SET_COMPRESSION, file_id, &[])
    }

    /// What is kept of a reparse point of the file, and the file's index.
    async fn reparse_of(&mut self, at: &FileOpen) -> Result<(u64, Option<Vec<u8>>), FsError> {
        let meta = at.meta().await?;
        let kept = self.kept.get(&at.share, meta.file_id);
        Ok((meta.file_id, kept.and_then(|k| k.reparse)))
    }

    async fn set_reparse(&mut self, at: &FileOpen, file_id: FileId, input: &[u8]) -> Reply {
        let st = self.persona.status;
        let (index, held) = match self.reparse_of(at).await {
            Ok(v) => v,
            Err(e) => return Reply::err(self.fs_status(&e)),
        };
        let other = held.is_some_and(|h| reparse_tag(&h) != reparse_tag(input));
        let status = if let Some(status) =
            self.change_refused(at, access::FILE_WRITE_DATA | access::FILE_WRITE_ATTRIBUTES)
        {
            status
        } else if other {
            nt::IO_REPARSE_TAG_MISMATCH
        } else {
            let max = self.persona.limits.max_kept_files;
            let data = input.to_vec();
            match self.kept.update(&at.share, index, max, |k| {
                k.reparse = Some(data);
                Ok::<(), ()>(())
            }) {
                Ok(_) => nt::SUCCESS,
                Err(crate::kept::Full) => st.insufficient_resources,
            }
        };
        self.modified(at, "set_reparse_point", None, status);
        if status != nt::SUCCESS {
            return Reply::err(status);
        }
        self.ioctl_ok(FSCTL_SET_REPARSE_POINT, file_id, &[])
    }

    /// `None` when the file has no reparse point: the persona's status answers.
    async fn get_reparse(
        &mut self,
        at: &FileOpen,
        file_id: FileId,
        max_output: u32,
    ) -> Option<Reply> {
        let (_, held) = match self.reparse_of(at).await {
            Ok(v) => v,
            Err(e) => return Some(Reply::err(self.fs_status(&e))),
        };
        let data = held?;
        if (max_output as usize) < data.len() {
            return Some(Reply::err(nt::BUFFER_TOO_SMALL));
        }
        Some(self.ioctl_ok(FSCTL_GET_REPARSE_POINT, file_id, &data))
    }

    /// `None` when the file has no reparse point, or the input names none.
    async fn delete_reparse(
        &mut self,
        at: &FileOpen,
        file_id: FileId,
        input: &[u8],
    ) -> Option<Reply> {
        let tag = input.get(..4)?;
        let (index, held) = match self.reparse_of(at).await {
            Ok(v) => v,
            Err(e) => return Some(Reply::err(self.fs_status(&e))),
        };
        let held = held?;
        let status = if let Some(status) =
            self.change_refused(at, access::FILE_WRITE_DATA | access::FILE_WRITE_ATTRIBUTES)
        {
            status
        } else if held.get(..4) != Some(tag) {
            nt::IO_REPARSE_TAG_MISMATCH
        } else {
            let max = self.persona.limits.max_kept_files;
            let _ = self.kept.update(&at.share, index, max, |k| {
                k.reparse = None;
                Ok::<(), ()>(())
            });
            nt::SUCCESS
        };
        self.modified(at, "delete_reparse_point", None, status);
        Some(if status == nt::SUCCESS {
            self.ioctl_ok(FSCTL_DELETE_REPARSE_POINT, file_id, &[])
        } else {
            Reply::err(status)
        })
    }

    fn file_open(&self, req: &Request<'_>, file_id: FileId) -> Option<FileOpen> {
        let volatile = self.open_for(req, file_id)?;
        let o = self.opens.get(&volatile)?;
        let Target::File {
            path,
            fs,
            meta,
            handle,
            ..
        } = &o.target
        else {
            return None;
        };
        Some(FileOpen {
            volatile,
            session_id: o.session_id,
            share: o.share_name.clone(),
            share_index: o.share_index,
            granted: o.granted,
            path: path.clone(),
            fs: fs.clone(),
            open: handle.id,
            directory: meta.is_directory,
        })
    }

    fn ioctl_ok(&self, code: u32, file_id: FileId, output: &[u8]) -> Reply {
        Reply::ok(msg::file_ioctl_response(
            code,
            file_id,
            output,
            self.pads_empty(),
        ))
    }

    /// Why `at` may not be changed: the access it was opened with, then the share.
    fn change_refused(&self, at: &FileOpen, wanted: u32) -> Option<u32> {
        let st = self.persona.status;
        if at.granted & wanted == 0 {
            Some(st.access_denied)
        } else if !self.share_writable(at.share_index, &at.fs) {
            Some(st.write_refused)
        } else {
            None
        }
    }

    /// Reports `operation`, on the `(offset, length)` it names when it works on a range.
    fn modified(&mut self, at: &FileOpen, operation: &str, range: Option<(u64, u64)>, status: u32) {
        self.emit(SmbEvent::FileModify {
            open: Some(at.open),
            session_id: at.session_id,
            share: at.share.clone(),
            path: at.path.to_string(),
            operation: operation.into(),
            target: None,
            offset: range.map(|r| r.0),
            length: range.map(|r| r.1),
            accepted: status == nt::SUCCESS,
            status,
        });
    }

    async fn object_id(&mut self, at: &FileOpen, file_id: FileId, max_output: u32) -> Reply {
        let Some(device) = self
            .persona
            .ioctl
            .files
            .as_ref()
            .and_then(|f| f.object_id_device)
        else {
            return Reply::err(self.persona.ioctl.default_status);
        };
        let meta = match at.meta().await {
            Ok(m) => m,
            Err(e) => return Reply::err(self.fs_status(&e)),
        };
        let volume = self
            .persona
            .shares
            .get(at.share_index)
            .and_then(|s| s.volume.as_ref())
            .and_then(|v| v.object_id.0.get(..16))
            .map_or([0; 16], |b| <[u8; 16]>::try_from(b).unwrap_or([0; 16]));
        let mut own = Vec::with_capacity(16);
        own.put_u64(device);
        own.put_u64(meta.file_id);
        let mut out = Vec::with_capacity(64);
        out.put_slice(&own);
        out.put_slice(&volume);
        out.put_slice(&own);
        out.put_slice(&[0; 16]);
        out.truncate(max_output as usize);
        self.ioctl_ok(FSCTL_OBJECT_ID, file_id, &out)
    }

    async fn set_sparse(&mut self, at: &FileOpen, file_id: FileId, input: &[u8]) -> Reply {
        let st = self.persona.status;
        if at.directory {
            return Reply::err(st.invalid_parameter);
        }
        // On a share nobody may write to, this can be said whatever the access.
        let read_only = self
            .persona
            .ioctl
            .files
            .as_ref()
            .and_then(|f| f.read_only_sparse_status)
            .filter(|_| !self.share_writable(at.share_index, &at.fs));
        let status = match read_only.or_else(|| {
            self.change_refused(at, access::FILE_WRITE_DATA | access::FILE_WRITE_ATTRIBUTES)
        }) {
            Some(status) => status,
            None => {
                let meta = match at.meta().await {
                    Ok(m) => m,
                    Err(e) => return Reply::err(self.fs_status(&e)),
                };
                // No input means "set".
                let set = input.first().is_none_or(|b| *b != 0);
                let attributes = if set {
                    (meta.attributes & !ATTRIBUTE_NORMAL) | ATTRIBUTE_SPARSE
                } else {
                    match meta.attributes & !ATTRIBUTE_SPARSE {
                        0 => ATTRIBUTE_NORMAL,
                        a => a,
                    }
                };
                let info = BasicInfo {
                    creation_time: None,
                    last_access_time: None,
                    last_write_time: None,
                    change_time: None,
                    attributes: Some(attributes),
                };
                let now = self.now_filetime();
                match at.fs.set_basic_open(at.open, &at.path, info, now).await {
                    Ok(()) => {
                        if (meta.attributes ^ attributes) & ATTRIBUTE_SPARSE != 0 {
                            self.report(&at.share, &at.path, None, |n| &n.sparse_changed);
                        }
                        nt::SUCCESS
                    }
                    Err(e) => self.fs_status(&e),
                }
            }
        };
        self.modified(at, "set_sparse", None, status);
        if status != nt::SUCCESS {
            return Reply::err(status);
        }
        self.ioctl_ok(FSCTL_SET_SPARSE, file_id, &[])
    }

    async fn allocated_ranges(
        &mut self,
        at: &FileOpen,
        file_id: FileId,
        input: &[u8],
        max_output: u32,
    ) -> Reply {
        let st = self.persona.status;
        let mut r = Reader::new(input);
        let (Some(offset), Some(length)) = (r.u64(), r.u64()) else {
            return Reply::err(st.invalid_parameter);
        };
        let answers_empty = self
            .persona
            .ioctl
            .files
            .as_ref()
            .is_some_and(|f| f.ranges_answer_empty);
        if at.directory && !answers_empty {
            return Reply::err(st.invalid_parameter);
        }
        if at.granted & access::FILE_READ_DATA == 0 {
            return Reply::err(st.access_denied);
        }
        // Nothing is allocated in a directory, or before the start of a file.
        if answers_empty && (at.directory || offset > i64::MAX.unsigned_abs()) {
            return self.ioctl_ok(FSCTL_QUERY_ALLOCATED_RANGES, file_id, &[]);
        }
        let Some(end) = offset.checked_add(length) else {
            return Reply::err(st.invalid_parameter);
        };
        let meta = match at.meta().await {
            Ok(m) => m,
            Err(e) => return Reply::err(self.fs_status(&e)),
        };
        let end = end.min(meta.size);
        let mut out = Vec::new();
        if offset < end {
            if max_output < 16 {
                return Reply::err(nt::BUFFER_TOO_SMALL);
            }
            out.put_u64(offset);
            out.put_u64(end - offset);
        }
        self.ioctl_ok(FSCTL_QUERY_ALLOCATED_RANGES, file_id, &out)
    }

    async fn zero_data(&mut self, at: &FileOpen, file_id: FileId, input: &[u8]) -> Reply {
        let st = self.persona.status;
        let mut r = Reader::new(input);
        let (Some(from), Some(beyond)) = (r.u64(), r.u64()) else {
            return Reply::err(st.invalid_parameter);
        };
        if at.directory || from > beyond || !range_is_valid(beyond, 0) {
            return Reply::err(st.invalid_parameter);
        }
        // A lock anywhere in the range the client names refuses the request, past the end of
        // the file too.
        let length = usize::try_from(beyond - from).unwrap_or(usize::MAX);
        let status = match self.change_refused(at, access::FILE_WRITE_DATA) {
            Some(status) => status,
            None => match self.lock_refuses(at.volatile, from, length, true) {
                Some(status) => status,
                None => self.zero_range(at, from, beyond).await,
            },
        };
        // The range as the client gave it, not as far as the file goes.
        self.modified(at, "set_zero_data", Some((from, beyond - from)), status);
        if status != nt::SUCCESS {
            return Reply::err(status);
        }
        self.ioctl_ok(FSCTL_SET_ZERO_DATA, file_id, &[])
    }

    /// Writes zeros over `from..beyond` as far as the file goes, and no further.
    async fn zero_range(&mut self, at: &FileOpen, from: u64, beyond: u64) -> u32 {
        let st = self.persona.status;
        let size = match at.meta().await {
            Ok(m) => m.size,
            Err(e) => return self.fs_status(&e),
        };
        let end = beyond.min(size);
        if from >= end {
            return nt::SUCCESS;
        }
        // Zeros cost the server work and the client none, and a filesystem may hold files
        // that take no memory: the work of one request is bounded.
        if end - from > self.persona.limits.max_zero_bytes {
            return st.insufficient_resources;
        }
        let zeros = vec![0u8; usize::try_from((end - from).min(PIECE)).unwrap_or(0)];
        let now = self.now_filetime();
        let mut offset = from;
        while offset < end {
            let take = usize::try_from((end - offset).min(PIECE)).unwrap_or(0);
            let piece = zeros.get(..take).unwrap_or_default();
            if let Err(e) = at
                .fs
                .write_open(at.open, &at.path, offset, piece, now)
                .await
            {
                return self.fs_status(&e);
            }
            offset = offset.saturating_add(PIECE);
        }
        self.wrote(at, end - from);
        nt::SUCCESS
    }

    /// What follows a change of the data of `at` by a control code.
    fn wrote(&mut self, at: &FileOpen, bytes: u64) {
        self.break_readers(at.volatile);
        if let Some(o) = self.opens.get_mut(&at.volatile) {
            o.bytes_written = o.bytes_written.saturating_add(bytes);
        }
        if bytes > 0 {
            self.report(&at.share, &at.path, None, |r| &r.file_written);
        }
    }

    fn resume_key(&mut self, file_id: FileId, max_output: u32) -> Reply {
        if max_output < 32 {
            return Reply::err(nt::BUFFER_TOO_SMALL);
        }
        // Samba's form: the file id and the control code. The context that follows is empty.
        let mut out = Vec::with_capacity(32);
        file_id.put(&mut out);
        out.put_u32(FSCTL_RESUME_KEY);
        out.put_u32(0);
        out.put_u32(0);
        out.put_u32(0);
        self.ioctl_ok(FSCTL_RESUME_KEY, file_id, &out)
    }

    async fn copy_chunks(
        &mut self,
        req: &Request<'_>,
        at: &FileOpen,
        file_id: FileId,
        code: u32,
        input: &[u8],
        max_output: u32,
    ) -> Reply {
        let st = self.persona.status;
        let Some(limits) = self.persona.ioctl.files.as_ref().and_then(|f| f.copy_chunk) else {
            return Reply::err(self.persona.ioctl.default_status);
        };
        let mut r = Reader::new(input);
        let (Some(key), Some(count), Some(_)) = (r.take(KEY), r.u32(), r.u32()) else {
            return Reply::err(st.invalid_parameter);
        };
        if max_output < 12 {
            return Reply::err(st.invalid_parameter);
        }
        let answer = |status: u32, chunks: u32, chunk: u32, total: u32, pad: bool| {
            let mut out = Vec::with_capacity(12);
            out.put_u32(chunks);
            out.put_u32(chunk);
            out.put_u32(total);
            Reply::with_status(status, msg::file_ioctl_response(code, file_id, &out, pad))
        };
        let pad = self.pads_empty();
        // What a client that asks for too much is told: the limits.
        let too_much = || {
            answer(
                st.invalid_parameter,
                limits.max_chunks,
                limits.max_chunk_bytes,
                limits.max_total_bytes,
                pad,
            )
        };
        if count > limits.max_chunks {
            return too_much();
        }
        // Nothing to copy: the source is not looked at.
        if count == 0 {
            return answer(nt::SUCCESS, 0, 0, 0, pad);
        }
        let listed = COPY_HEADER.saturating_add(CHUNK.saturating_mul(count as usize));
        if input.len() < listed {
            return Reply::err(st.invalid_parameter);
        }
        let mut chunks = Vec::with_capacity(count as usize);
        let mut total = 0u64;
        for _ in 0..count {
            let (Some(from), Some(to), Some(length), Some(_)) =
                (r.u64(), r.u64(), r.u32(), r.u32())
            else {
                return Reply::err(st.invalid_parameter);
            };
            total = total.saturating_add(u64::from(length));
            if length == 0 || length > limits.max_chunk_bytes {
                return too_much();
            }
            chunks.push((from, to, length));
        }
        if total > u64::from(limits.max_total_bytes) {
            return too_much();
        }
        let source = self.copy_source(req, key);
        let Some(source) = source else {
            return answer(st.object_name_not_found, 0, 0, 0, pad);
        };
        if at.granted & (access::FILE_WRITE_DATA | access::FILE_APPEND_DATA) == 0
            || (code == FSCTL_COPYCHUNK && at.granted & access::FILE_READ_DATA == 0)
            || source.granted & access::FILE_READ_DATA == 0
            || source.directory
        {
            return answer(st.access_denied, 0, 0, 0, pad);
        }
        if !self.share_writable(at.share_index, &at.fs) {
            return answer(st.write_refused, 0, 0, 0, pad);
        }
        let (mut written, mut bytes) = (0u32, 0u32);
        let mut status = nt::SUCCESS;
        let mut copied = Copied::default();
        for (from, to, length) in chunks {
            status = self
                .copy_one(&source, at, from, to, length, &mut copied)
                .await;
            if status != nt::SUCCESS {
                break;
            }
            written = written.saturating_add(1);
            bytes = bytes.saturating_add(length);
        }
        self.report_copy(&source, at, copied, status);
        self.wrote(at, u64::from(bytes));
        answer(status, written, 0, bytes, pad)
    }

    /// The open a resume key names: one of this session.
    fn copy_source(&self, req: &Request<'_>, key: &[u8]) -> Option<FileOpen> {
        let mut r = Reader::new(key);
        let id = FileId {
            persistent: r.u64()?,
            volatile: r.u64()?,
        };
        if r.u32()? != FSCTL_RESUME_KEY || r.u32()? != 0 {
            return None;
        }
        let o = self.opens.get(&id.volatile)?;
        if o.file_id != id || o.session_id != req.session_id {
            return None;
        }
        let Target::File {
            path,
            fs,
            meta,
            handle,
            ..
        } = &o.target
        else {
            return None;
        };
        Some(FileOpen {
            volatile: id.volatile,
            session_id: o.session_id,
            share: o.share_name.clone(),
            share_index: o.share_index,
            granted: o.granted,
            path: path.clone(),
            fs: fs.clone(),
            open: handle.id,
            directory: meta.is_directory,
        })
    }

    /// Copies one chunk; the status that stops the copy.
    async fn copy_one(
        &mut self,
        source: &FileOpen,
        target: &FileOpen,
        from: u64,
        to: u64,
        length: u32,
        copied: &mut Copied,
    ) -> u32 {
        let st = self.persona.status;
        let size = match source.meta().await {
            Ok(m) => m.size,
            Err(e) => return self.fs_status(&e),
        };
        if from.checked_add(u64::from(length)).is_none_or(|e| e > size) {
            return nt::INVALID_VIEW_SIZE;
        }
        if !range_is_valid(to, length as usize) {
            return st.invalid_parameter;
        }
        let bytes = length as usize;
        if let Some(status) = self
            .lock_refuses(source.volatile, from, bytes, false)
            .or_else(|| self.lock_refuses(target.volatile, to, bytes, true))
        {
            return status;
        }
        let now = self.now_filetime();
        let mut done = 0u64;
        while done < u64::from(length) {
            let take = u32::try_from((u64::from(length) - done).min(PIECE)).unwrap_or(0);
            let at = from.saturating_add(done);
            let read = source
                .fs
                .read_open(source.open, &source.path, at, take)
                .await;
            let data = match read {
                Ok(d) => d,
                Err(e) => return self.fs_status(&e),
            };
            copied.read_at.get_or_insert(at);
            copied.asked = copied.asked.saturating_add(u64::from(take));
            copied.returned = copied.returned.saturating_add(data.len() as u64);
            if data.is_empty() {
                return nt::INVALID_VIEW_SIZE;
            }
            let offset = to.saturating_add(done);
            let room =
                (self.persona.limits.max_event_bytes as usize).saturating_sub(copied.head.len());
            copied
                .head
                .extend_from_slice(data.get(..room.min(data.len())).unwrap_or_default());
            copied.write_at.get_or_insert(offset);
            let written = target
                .fs
                .write_open(target.open, &target.path, offset, &data, now)
                .await;
            match written {
                Ok(_) => copied.written = copied.written.saturating_add(data.len() as u64),
                Err(e) => {
                    copied.refused = data.len() as u64;
                    return self.fs_status(&e);
                }
            }
            done = done.saturating_add(data.len() as u64);
        }
        nt::SUCCESS
    }

    /// One read and one write event for a whole copy: a request names up to thousands of
    /// pieces, which as events of their own would crowd everything else out of a queue.
    fn report_copy(&mut self, source: &FileOpen, target: &FileOpen, copied: Copied, status: u32) {
        let short = |n: u64| u32::try_from(n).unwrap_or(u32::MAX);
        if let Some(offset) = copied.read_at {
            self.emit(SmbEvent::FileRead {
                open: source.open,
                session_id: source.session_id,
                share: source.share.clone(),
                path: source.path.to_string(),
                offset,
                requested: short(copied.asked),
                returned: short(copied.returned),
            });
        }
        if let Some(offset) = copied.write_at {
            let accepted = copied.written > 0;
            self.emit(SmbEvent::FileWrite {
                open: target.open,
                session_id: target.session_id,
                share: target.share.clone(),
                path: target.path.to_string(),
                offset,
                length: short(if accepted {
                    copied.written
                } else {
                    copied.refused
                }),
                accepted,
                status,
                data: copied.head,
            });
        }
    }

    /// `FSCTL_QUERY_NETWORK_INTERFACE_INFO`: one interface, with the address the client
    /// reached.
    pub(crate) fn network_interfaces(&self, file_id: FileId, max_output: u32) -> Option<Reply> {
        let interface = self.persona.ioctl.network_interface?;
        if file_id != FileId::ANY {
            return None;
        }
        if (max_output as usize) < INTERFACE {
            return Some(Reply::err(nt::BUFFER_TOO_SMALL));
        }
        let mut out = Vec::with_capacity(INTERFACE);
        out.put_u32(0);
        out.put_u32(interface.interface_index);
        out.put_u32(interface.capability);
        out.put_u32(0);
        out.put_u64(interface.link_speed);
        match self.conn.local.ip().to_canonical() {
            IpAddr::V4(ip) => {
                out.put_u16(2);
                out.put_u16(0);
                out.put_slice(&ip.octets());
            }
            IpAddr::V6(ip) => {
                out.put_u16(23);
                out.put_u16(0);
                out.put_u32(0);
                out.put_slice(&ip.octets());
            }
        }
        out.resize(INTERFACE, 0);
        Some(self.ioctl_ok(FSCTL_NETWORK_INTERFACE_INFO, file_id, &out))
    }
}
