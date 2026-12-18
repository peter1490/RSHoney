//! Pieces shared by the SFTP and SCP servers: the caller's file services bundled for one
//! channel, the upload capture buffer, and long-listing / time rendering from persona
//! templates.

use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use rsh_base::{BoxFuture, Env};
use sha2::{Digest, Sha256};

use crate::SshHandler;
use crate::files::{
    FileAttributes, FileContext, FileEvent, FileSink, FsError, SshFileSystem, UploadedFile, mode,
};
use crate::persona::LongnameFormat;

/// The caller's file system, sink and telemetry for one channel.
pub(crate) struct FileService {
    pub fs: Arc<dyn SshFileSystem>,
    pub sink: Option<Arc<dyn FileSink>>,
    pub handler: Arc<dyn SshHandler>,
    pub ctx: FileContext,
    pub env: Arc<dyn Env>,
    /// Bound on every file-system call.
    pub timeout: Duration,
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
        crate::files::resolve_path("/", &home, max_path).unwrap_or_else(|| "/".to_owned())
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

/// An upload being received: bytes at their offsets, up to a capture limit.
pub(crate) struct Capture {
    pub path: String,
    data: Vec<u8>,
    limit: usize,
    pub size: u64,
    bytes_written: u64,
    truncated: bool,
    pub mode: Option<u32>,
    pub mtime: Option<u32>,
}

impl Capture {
    pub(crate) fn new(path: String, limit: usize, mode: Option<u32>) -> Self {
        Self {
            path,
            data: Vec::new(),
            limit,
            size: 0,
            bytes_written: 0,
            truncated: false,
            mode,
            mtime: None,
        }
    }

    /// Records `bytes` written at `offset`.
    pub(crate) fn write_at(&mut self, offset: u64, bytes: &[u8]) {
        let len = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
        let end = offset.saturating_add(len);
        self.size = self.size.max(end);
        self.bytes_written = self.bytes_written.saturating_add(len);
        let limit = u64::try_from(self.limit).unwrap_or(u64::MAX);
        if end > limit {
            self.truncated = true;
        }
        let Ok(start) = usize::try_from(offset) else {
            return;
        };
        if start >= self.limit {
            return;
        }
        let room = self.limit.saturating_sub(start);
        let take = bytes.len().min(room);
        let stop = start.saturating_add(take);
        if self.data.len() < stop {
            self.data.resize(stop, 0);
        }
        if let (Some(dst), Some(src)) = (self.data.get_mut(start..stop), bytes.get(..take)) {
            dst.copy_from_slice(src);
        }
    }

    /// Appends at the current end.
    pub(crate) fn append(&mut self, bytes: &[u8]) {
        let at = self.size;
        self.write_at(at, bytes);
    }

    /// Bytes captured in `[offset, offset + len)`.
    pub(crate) fn read_at(&self, offset: u64, len: u32) -> Bytes {
        let Ok(start) = usize::try_from(offset) else {
            return Bytes::new();
        };
        let len = usize::try_from(len).unwrap_or(0);
        let stop = start.saturating_add(len).min(self.data.len());
        Bytes::copy_from_slice(self.data.get(start..stop).unwrap_or(&[]))
    }

    pub(crate) fn finish(
        self,
        protocol: crate::files::FileProtocol,
        complete: bool,
    ) -> UploadedFile {
        let sha256 = hex(&Sha256::digest(&self.data));
        UploadedFile {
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
