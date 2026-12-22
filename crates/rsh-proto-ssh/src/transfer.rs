//! Pieces shared by the SFTP and SCP servers: the caller's file services bundled for one
//! channel, the upload capture buffer, and long-listing / time rendering from persona
//! templates.

use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use rsh_base::{BoxFuture, Env};
use sha2::{Digest, Sha256};

use crate::SshHandler;
use crate::budget::Allowance;
use crate::files::{
    FileAttributes, FileContext, FileEvent, FileSink, FsError, SshFileSystem, UploadedFile, mode,
};
use crate::persona::LongnameFormat;
use crate::{UploadBudget, UploadReservation};

/// The caller's file system, sink and telemetry for one channel.
pub(crate) struct FileService {
    pub fs: Arc<dyn SshFileSystem>,
    pub sink: Option<Arc<dyn FileSink>>,
    pub handler: Arc<dyn SshHandler>,
    pub ctx: FileContext,
    pub env: Arc<dyn Env>,
    /// Bound on every file-system call.
    pub timeout: Duration,
    /// What the connection may hold of its uploads.
    pub uploads: UploadBudget,
    /// And of directory listings not yet sent.
    pub listings: UploadBudget,
    /// What it may still have filled or copied without having sent it.
    pub allowance: Allowance,
}

/// The most that is filled, copied or hashed before the connection's other work gets a turn.
pub(crate) const SLICE: usize = 1 << 20;

/// Bytes worked through since the last turn given to the rest of the connection.
#[derive(Default)]
pub(crate) struct Work(usize);

impl Work {
    /// Counts `bytes` of work, and yields once a slice of it has been done.
    pub(crate) async fn spent(&mut self, bytes: usize) {
        self.0 = self.0.saturating_add(bytes);
        if self.0 >= SLICE {
            self.0 = 0;
            tokio::task::yield_now().await;
        }
    }
}

/// An upload on its way to the sink. Dropping it records it: a session stopped while its
/// upload is being hashed loses nothing, the rest is hashed there and then (at most what the
/// connection holds, `limits.max_buffered_uploads`).
struct Recording<'a> {
    svc: &'a FileService,
    upload: Option<Upload>,
    hashed: Option<String>,
}

/// An upload as it was left.
pub(crate) struct Upload {
    pub capture: Capture,
    pub protocol: crate::files::FileProtocol,
    pub complete: bool,
    pub unlinked: bool,
}

impl Drop for Recording<'_> {
    fn drop(&mut self) {
        let Some(u) = self.upload.take() else {
            return;
        };
        let sha256 = self
            .hashed
            .take()
            .unwrap_or_else(|| hex(&Sha256::digest(&u.capture.data)));
        let mut file = u.capture.finish_hashed(u.protocol, u.complete, sha256);
        file.unlinked = u.unlinked;
        self.svc.store(&file);
    }
}

impl FileService {
    pub(crate) fn emit(&self, event: FileEvent) {
        self.handler.file_event(&self.ctx.conn, event);
    }

    /// Runs a file-system call within the time bound (a late answer is a failure).
    pub(crate) async fn call<T>(&self, f: BoxFuture<'_, Result<T, FsError>>) -> Result<T, FsError> {
        match tokio::time::timeout(self.timeout, f).await {
            Ok(r) => r,
            Err(_) => Err(FsError::Failure),
        }
    }

    /// The user's home directory, normalised.
    pub(crate) async fn home(&self, max_path: usize) -> String {
        let home = tokio::time::timeout(self.timeout, self.fs.home(&self.ctx))
            .await
            .unwrap_or_else(|_| "/".to_owned());
        crate::files::resolve_named("/", &home, max_path).unwrap_or_else(|| "/".to_owned())
    }

    /// Hands an upload to the sink and reports it.
    pub(crate) fn store(&self, file: &UploadedFile) {
        if let Some(sink) = &self.sink {
            sink.store(&self.ctx, file);
        }
        self.emit(FileEvent::Upload {
            channel: self.ctx.channel,
            protocol: file.protocol,
            path: file.path.clone(),
            size: file.size,
            captured: u64::try_from(file.data.len()).unwrap_or(u64::MAX),
            truncated: file.truncated,
            sha256: file.sha256.clone(),
            complete: file.complete,
        });
    }

    /// Records an upload where no turn can be given: hashed in one go.
    pub(crate) fn record_now(&self, upload: Upload) {
        drop(Recording {
            svc: self,
            upload: Some(upload),
            hashed: None,
        });
    }

    /// Hashes an upload a slice at a time and records it.
    pub(crate) async fn record(&self, upload: Upload, work: &mut Work) {
        let mut recording = Recording {
            svc: self,
            upload: Some(upload),
            hashed: None,
        };
        let mut hash = Sha256::new();
        let slices = recording
            .upload
            .as_ref()
            .map(|u| u.capture.data.chunks(SLICE));
        for slice in slices.into_iter().flatten() {
            hash.update(slice);
            work.spent(slice.len()).await;
        }
        recording.hashed = Some(hex(&hash.finalize()));
    }

    pub(crate) fn operation(
        &self,
        operation: impl Into<String>,
        path: &str,
        target: Option<&str>,
        error: Option<FsError>,
        status: Option<u32>,
    ) {
        self.emit(FileEvent::Operation {
            channel: self.ctx.channel,
            protocol: self.ctx.protocol,
            operation: operation.into(),
            path: path.to_owned(),
            target: target.map(str::to_owned),
            error,
            status,
        });
    }

    pub(crate) fn protocol_error(&self, detail: impl Into<String>) {
        self.emit(FileEvent::ProtocolError {
            channel: self.ctx.channel,
            protocol: self.ctx.protocol,
            detail: detail.into(),
        });
    }
}

/// Ranges kept per upload; the last ones are joined beyond it.
const MAX_RANGES: usize = 4096;

/// An upload being received: bytes at their offsets, up to a capture limit.
pub(crate) struct Capture {
    pub path: String,
    data: Vec<u8>,
    /// The parts of `data` the client wrote, ascending and apart from each other.
    written: Vec<(usize, usize)>,
    /// Bytes of the content the file had when it was opened that it still has.
    kept: u64,
    /// Whether the client changed the file's size on the open handle.
    resized: bool,
    /// Offsets count from the end of what was there.
    append: bool,
    limit: usize,
    /// This upload's share of the connection's budget.
    share: Option<UploadReservation>,
    pub size: u64,
    bytes_written: u64,
    truncated: bool,
    pub mode: Option<u32>,
    pub mtime: Option<u32>,
    /// Permission bits set while the file is open.
    pub chmod: Option<u32>,
}

impl Capture {
    pub(crate) fn new(path: String, limit: usize, mode: Option<u32>) -> Self {
        Self {
            path,
            data: Vec::new(),
            written: Vec::new(),
            kept: 0,
            resized: false,
            append: false,
            limit,
            share: None,
            size: 0,
            bytes_written: 0,
            truncated: false,
            mode,
            mtime: None,
            chmod: None,
        }
    }

    /// The same, holding no more than the connection's `budget` leaves it.
    pub(crate) fn within(mut self, budget: &UploadBudget) -> Self {
        self.share = Some(budget.reservation());
        self
    }

    /// The same for a file that already holds `kept` bytes and keeps them.
    pub(crate) fn onto(mut self, kept: u64, append: bool) -> Self {
        self.kept = kept;
        self.append = append;
        self
    }

    /// Length of the file as the client sees it now.
    pub(crate) fn length(&self) -> u64 {
        if self.append {
            self.kept.saturating_add(self.size)
        } else {
            self.kept.max(self.size)
        }
    }

    /// How much of the original content is still part of the file.
    pub(crate) fn kept(&self) -> u64 {
        self.kept
    }

    /// The client set the file's size. Not modelled for a file opened to append.
    pub(crate) fn set_size(&mut self, size: u64) {
        if self.append {
            return;
        }
        self.resized = true;
        self.kept = self.kept.min(size);
        self.size = size;
        let held = usize::try_from(size).unwrap_or(usize::MAX);
        if held < self.data.len() {
            self.data.truncate(held);
            // Not for every byte taken off: giving memory back may copy what is left.
            if held <= self.data.capacity() / 2 {
                self.data.shrink_to_fit();
            }
            if let Some(share) = self.share.as_mut() {
                share.shrink_to(held);
            }
        }
        self.written.retain(|(start, _)| *start < held);
        if let Some((_, stop)) = self.written.last_mut() {
            *stop = (*stop).min(held);
        }
    }

    /// Notes that `[start, stop)` was written.
    fn mark(&mut self, start: usize, stop: usize) {
        // Every range that touches the new one becomes part of it.
        let from = self.written.partition_point(|(_, end)| *end < start);
        let to = self.written.partition_point(|(begin, _)| *begin <= stop);
        let touched = self.written.get(from..to).unwrap_or(&[]);
        let begin = touched.first().map_or(start, |r| r.0.min(start));
        let end = touched.last().map_or(stop, |r| r.1.max(stop));
        self.written.splice(from..to.max(from), [(begin, end)]);
        if self.written.len() > MAX_RANGES
            && let Some((_, end)) = self.written.pop()
            && let Some(last) = self.written.last_mut()
        {
            last.1 = end;
        }
    }

    /// Bytes this capture holds in memory.
    pub(crate) fn held(&self) -> usize {
        self.data.len()
    }

    /// Records `bytes` written at `offset`.
    pub(crate) fn write_at(&mut self, offset: u64, bytes: &[u8]) {
        self.write_within(offset, bytes, self.limit);
    }

    /// Makes what is held reach `offset`, where a write of `len` bytes is about to go: the
    /// zeros in between are bytes nobody sent, taken from the connection's `allowance` and
    /// filled a slice at a time. Without them that write is left out of the capture.
    pub(crate) async fn fill_to(
        &mut self,
        offset: u64,
        len: usize,
        ceiling: usize,
        allowance: &Allowance,
        work: &mut Work,
    ) {
        let cap = self.limit.min(ceiling.max(self.data.len()));
        let Ok(start) = usize::try_from(offset) else {
            return;
        };
        if len == 0 || start >= cap || start <= self.data.len() {
            return;
        }
        // The room for the whole write first, so that no gap is filled for nothing.
        let stop = start.saturating_add(len).min(cap);
        if let Some(share) = self.share.as_mut()
            && share.grow_to(stop) <= start
        {
            share.shrink_to(self.data.len());
            return;
        }
        let gap = start.saturating_sub(self.data.len());
        if !allowance.take(gap) {
            if let Some(share) = self.share.as_mut() {
                share.shrink_to(self.data.len());
            }
            return;
        }
        self.data
            .reserve_exact(stop.saturating_sub(self.data.len()));
        while self.data.len() < start {
            let step = start.saturating_sub(self.data.len()).min(SLICE);
            self.data.resize(self.data.len().saturating_add(step), 0);
            work.spent(step).await;
        }
    }

    /// Counts a write of `len` bytes at `offset` that is not captured at all.
    pub(crate) fn skip(&mut self, offset: u64, len: u64) {
        if len == 0 {
            return;
        }
        self.size = self.size.max(offset.saturating_add(len));
        self.bytes_written = self.bytes_written.saturating_add(len);
        self.truncated = true;
    }

    /// The same, holding no more than `ceiling` bytes.
    pub(crate) fn write_within(&mut self, offset: u64, bytes: &[u8], ceiling: usize) {
        if bytes.is_empty() {
            // Writing nothing does not extend a file.
            return;
        }
        let cap = self.limit.min(ceiling.max(self.data.len()));
        let len = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
        let end = offset.saturating_add(len);
        self.size = self.size.max(end);
        self.bytes_written = self.bytes_written.saturating_add(len);
        let limit = u64::try_from(cap).unwrap_or(u64::MAX);
        if end > limit {
            self.truncated = true;
        }
        let Ok(start) = usize::try_from(offset) else {
            return;
        };
        if start >= cap {
            return;
        }
        // Past the end of what is held: see [`Capture::fill_to`].
        if start > self.data.len() {
            self.truncated = true;
            return;
        }
        let room = cap.saturating_sub(start);
        let mut take = bytes.len().min(room);
        let mut stop = start.saturating_add(take);
        if self.data.len() < stop {
            if let Some(share) = self.share.as_mut() {
                let granted = share.grow_to(stop).max(self.data.len());
                if granted < stop {
                    self.truncated = true;
                    if granted <= start {
                        return;
                    }
                    stop = granted;
                    take = stop.saturating_sub(start);
                }
            }
            self.data.resize(stop, 0);
        }
        if let (Some(dst), Some(src)) = (self.data.get_mut(start..stop), bytes.get(..take)) {
            dst.copy_from_slice(src);
        }
        self.mark(start, stop);
    }

    /// Appends at the current end.
    pub(crate) fn append(&mut self, bytes: &[u8]) {
        let at = self.size;
        self.write_at(at, bytes);
    }

    /// What the file holds in `[offset, offset + len)`, `old` being the original content from
    /// `offset` on. Bytes that were written but not captured read as zeros.
    pub(crate) fn read_at(&self, offset: u64, len: u32, old: &[u8]) -> Bytes {
        let left = self.length().saturating_sub(offset).min(u64::from(len));
        let mut out = vec![0u8; usize::try_from(left).unwrap_or(0)];
        let old_left = usize::try_from(self.kept.saturating_sub(offset)).unwrap_or(usize::MAX);
        for (dst, src) in out.iter_mut().zip(old.iter().take(old_left)) {
            *dst = *src;
        }
        // Where the captured bytes begin in the file.
        let base = if self.append { self.kept } else { 0 };
        let place = |at: usize| {
            let at = base.saturating_add(u64::try_from(at).unwrap_or(u64::MAX));
            usize::try_from(at.saturating_sub(offset))
                .unwrap_or(usize::MAX)
                .min(out.len())
        };
        let skipped = usize::try_from(offset.saturating_sub(base)).unwrap_or(usize::MAX);
        let parts: Vec<(usize, usize, usize)> = self
            .written
            .iter()
            .map(|(start, stop)| ((*start).max(skipped), *stop))
            .filter(|(start, stop)| start < stop)
            .map(|(start, stop)| (start, place(start), place(stop)))
            .collect();
        for (start, from, to) in parts {
            let n = to.saturating_sub(from);
            let src = self.data.get(start..start.saturating_add(n));
            if let (Some(dst), Some(src)) = (out.get_mut(from..to), src) {
                dst.copy_from_slice(src);
            }
        }
        Bytes::from(out)
    }

    /// The upload as the sink gets it, hashed in one go: for one that holds little.
    pub(crate) fn finish(
        self,
        protocol: crate::files::FileProtocol,
        complete: bool,
    ) -> UploadedFile {
        let sha256 = hex(&Sha256::digest(&self.data));
        self.finish_hashed(protocol, complete, sha256)
    }

    fn finish_hashed(
        self,
        protocol: crate::files::FileProtocol,
        complete: bool,
        sha256: String,
    ) -> UploadedFile {
        let wide = |n: usize| u64::try_from(n).unwrap_or(u64::MAX);
        UploadedFile {
            written: self
                .written
                .iter()
                .map(|(start, stop)| (wide(*start), wide(*stop)))
                .collect(),
            kept: self.resized.then_some(self.kept),
            path: self.path,
            protocol,
            data: Bytes::from(self.data),
            size: self.size,
            bytes_written: self.bytes_written,
            truncated: self.truncated,
            sha256,
            mode: self.mode,
            mtime: self.mtime,
            complete,
            unlinked: false,
        }
    }
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    let mut s = String::with_capacity(bytes.len().saturating_mul(2));
    for b in bytes {
        let _ = write!(s, "{b:02x}");
    }
    s
}

/// `ls -l` style permission string (`drwxr-xr-x`).
pub(crate) fn perm_string(mode_bits: u32) -> String {
    let kind = match mode_bits & mode::S_IFMT {
        mode::S_IFDIR => 'd',
        mode::S_IFLNK => 'l',
        mode::S_IFCHR => 'c',
        mode::S_IFBLK => 'b',
        mode::S_IFIFO => 'p',
        mode::S_IFSOCK => 's',
        _ => '-',
    };
    let mut s = String::with_capacity(10);
    s.push(kind);
    let bit = |m: u32, c: char| if mode_bits & m != 0 { c } else { '-' };
    let special = |exec: u32, sp: u32, on: char, off: char| match (
        mode_bits & exec != 0,
        mode_bits & sp != 0,
    ) {
        (true, true) => on,
        (false, true) => off,
        (true, false) => 'x',
        (false, false) => '-',
    };
    s.push(bit(0o400, 'r'));
    s.push(bit(0o200, 'w'));
    s.push(special(0o100, 0o4000, 's', 'S'));
    s.push(bit(0o040, 'r'));
    s.push(bit(0o020, 'w'));
    s.push(special(0o010, 0o2000, 's', 'S'));
    s.push(bit(0o004, 'r'));
    s.push(bit(0o002, 'w'));
    s.push(special(0o001, 0o1000, 't', 'T'));
    s
}

const MONTHS: [&str; 12] = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
];

/// Civil date from days since 1970-01-01 (proleptic Gregorian).
fn civil(days: i64) -> (i64, u32, u32) {
    let z = days.saturating_add(719_468);
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    (
        y,
        u32::try_from(m).unwrap_or(1),
        u32::try_from(d).unwrap_or(1),
    )
}

/// Formats `secs` (UTC plus `offset_minutes`) with a `strftime` subset: `%Y %y %m %d %e %H
/// %M %S %b %h %%`. Other `%x` pairs are copied as they are.
pub(crate) fn format_time(fmt: &str, secs: i64, offset_minutes: i32) -> String {
    let t = secs.saturating_add(i64::from(offset_minutes).saturating_mul(60));
    let days = t.div_euclid(86_400);
    let rem = t.rem_euclid(86_400);
    let (y, m, d) = civil(days);
    let (hh, mm, ss) = (rem / 3600, (rem % 3600) / 60, rem % 60);
    let month = MONTHS
        .get(usize::try_from(m.saturating_sub(1)).unwrap_or(0))
        .copied()
        .unwrap_or("Jan");
    let mut out = String::with_capacity(fmt.len().saturating_add(8));
    let mut chars = fmt.chars();
    while let Some(c) = chars.next() {
        if c != '%' {
            out.push(c);
            continue;
        }
        match chars.next() {
            Some('Y') => out.push_str(&y.to_string()),
            Some('y') => out.push_str(&format!("{:02}", y.rem_euclid(100))),
            Some('m') => out.push_str(&format!("{m:02}")),
            Some('d') => out.push_str(&format!("{d:02}")),
            Some('e') => out.push_str(&format!("{d:>2}")),
            Some('H') => out.push_str(&format!("{hh:02}")),
            Some('M') => out.push_str(&format!("{mm:02}")),
            Some('S') => out.push_str(&format!("{ss:02}")),
            Some('b') | Some('h') => out.push_str(month),
            Some('%') => out.push('%'),
            Some(other) => {
                out.push('%');
                out.push(other);
            }
            None => out.push('%'),
        }
    }
    out
}

/// Expands `{name}`, `{name:<N}` and `{name:>N}` (left / right aligned in N columns, N at most
/// 64) with `value`. Unknown names are kept as written.
pub(crate) fn expand(template: &str, value: &dyn Fn(&str) -> Option<String>) -> String {
    let mut out = String::with_capacity(template.len().saturating_add(32));
    let mut rest = template;
    while let Some(open) = rest.find('{') {
        let (head, tail) = rest.split_at(open);
        out.push_str(head);
        let Some(close) = tail.find('}') else {
            out.push_str(tail);
            return out;
        };
        let inner = tail.get(1..close).unwrap_or("");
        let (name, spec) = inner.split_once(':').unwrap_or((inner, ""));
        match value(name) {
            Some(v) => {
                let width = spec
                    .get(1..)
                    .and_then(|w| w.parse::<usize>().ok())
                    .unwrap_or(0)
                    .min(64);
                let pad = width.saturating_sub(v.chars().count());
                let fill = " ".repeat(pad);
                if spec.starts_with('>') {
                    out.push_str(&fill);
                    out.push_str(&v);
                } else {
                    out.push_str(&v);
                    if spec.starts_with('<') {
                        out.push_str(&fill);
                    }
                }
            }
            None => out.push_str(tail.get(..=close).unwrap_or("")),
        }
        rest = tail.get(close.saturating_add(1)..).unwrap_or("");
    }
    out.push_str(rest);
    out
}

/// The long-listing line of one entry, from the persona's template.
pub(crate) fn longname(f: &LongnameFormat, name: &str, a: &FileAttributes, now: i64) -> String {
    let mtime = i64::from(a.mtime.unwrap_or(0));
    let recent = f.recent_seconds > 0
        && now.saturating_sub(mtime).unsigned_abs() < f.recent_seconds
        && (mtime <= now || !f.future_is_old);
    let time_fmt = if recent { &f.recent_time } else { &f.old_time };
    let value = |key: &str| -> Option<String> {
        Some(match key {
            "perms" => perm_string(a.permissions.unwrap_or(0)),
            "nlink" => a.nlink.unwrap_or(1).to_string(),
            "owner" => a
                .owner
                .clone()
                .unwrap_or_else(|| a.uid.unwrap_or(0).to_string()),
            "group" => a
                .group
                .clone()
                .unwrap_or_else(|| a.gid.unwrap_or(0).to_string()),
            "uid" => a.uid.unwrap_or(0).to_string(),
            "gid" => a.gid.unwrap_or(0).to_string(),
            "size" => a.size.unwrap_or(0).to_string(),
            "mtime" => format_time(time_fmt, mtime, f.utc_offset_minutes),
            "name" => name.to_owned(),
            _ => return None,
        })
    };
    expand(&f.template, &value)
}
