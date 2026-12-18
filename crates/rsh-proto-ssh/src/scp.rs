//! Legacy SCP (`scp -t` sink, `scp -f` source) served by the engine over an `exec` channel,
//! against the caller's file system. Uploads are captured (bounded) and handed to the file
//! sink; downloads are read from the file system. Texts, exit codes and limits come from the
//! [`ScpPersona`].

use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt, BufReader};

use crate::backend::{ChannelReader, ChannelWriter, ExitStatus, SessionIo};
use crate::files::{
    DirEntry, FileAttributes, FileEvent, FileProtocol, FsError, OpenFlags, ScpMode, file_name,
    resolve_path,
};
use crate::persona::{ScpPersona, wildcard_match};
use crate::transfer::{Capture, FileService, expand};

/// A parsed SCP command line.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ScpCommand {
    pub program: String,
    pub mode: ScpMode,
    pub recursive: bool,
    pub preserve: bool,
    pub target_is_dir: bool,
    pub paths: Vec<String>,
}

/// Longest command handled.
const MAX_COMMAND: usize = 8192;
/// Options of the remote `scp` that take an argument.
const OPTIONS_WITH_ARGUMENT: &str = "cDFiJlMoPSX";

/// Splits a command into words the way a POSIX shell would for a simple command: quotes and
/// backslashes. `None` when the line holds anything else (operators, expansions, a second
/// command): it is then not a plain SCP invocation.
fn words(command: &str) -> Option<Vec<String>> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut in_word = false;
    let mut chars = command.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            ' ' | '\t' => {
                if in_word {
                    out.push(std::mem::take(&mut cur));
                    in_word = false;
                }
            }
            '\'' => {
                in_word = true;
                loop {
                    match chars.next() {
                        Some('\'') => break,
                        Some(x) => cur.push(x),
                        None => return None,
                    }
                }
            }
            '"' => {
                in_word = true;
                loop {
                    match chars.next() {
                        Some('"') => break,
                        Some('\\') => match chars.next() {
                            Some(x @ ('"' | '\\' | '$' | '`')) => cur.push(x),
                            Some(x) => {
                                cur.push('\\');
                                cur.push(x);
                            }
                            None => return None,
                        },
                        Some('$' | '`') => return None,
                        Some(x) => cur.push(x),
                        None => return None,
                    }
                }
            }
            '\\' => {
                in_word = true;
                match chars.next() {
                    Some(x) => cur.push(x),
                    None => return None,
                }
            }
            ';' | '|' | '&' | '<' | '>' | '`' | '$' | '(' | ')' | '\n' | '\r' => return None,
            other => {
                in_word = true;
                cur.push(other);
            }
        }
    }
    if in_word {
        out.push(cur);
    }
    Some(out)
}

/// Recognises an SCP server invocation. `None`: not SCP (the backend runs it). `Some(Err)`:
/// SCP, but not a server mode the engine can serve.
pub(crate) fn parse_command(command: &[u8], programs: &[String]) -> Option<Result<ScpCommand, ()>> {
    if command.len() > MAX_COMMAND {
        return None;
    }
    let text = std::str::from_utf8(command).ok()?;
    let words = words(text)?;
    let first = words.first()?;
    let base = first.rsplit('/').next().unwrap_or(first);
    let program = programs.iter().find(|p| p.as_str() == base)?.clone();
    let mut cmd = ScpCommand {
        program,
        mode: ScpMode::Sink,
        recursive: false,
        preserve: false,
        target_is_dir: false,
        paths: Vec::new(),
    };
    let (mut sink, mut source) = (false, false);
    let mut i = 1usize;
    while let Some(w) = words.get(i) {
        if w == "--" {
            i = i.saturating_add(1);
            break;
        }
        let Some(opts) = w.strip_prefix('-').filter(|o| !o.is_empty()) else {
            break;
        };
        let mut chars = opts.chars();
        while let Some(c) = chars.next() {
            match c {
                't' => sink = true,
                'f' => source = true,
                'r' => cmd.recursive = true,
                'p' => cmd.preserve = true,
                'd' => cmd.target_is_dir = true,
                'v' | 'q' | 'T' | 'O' | '1' | '2' | '3' | '4' | '6' | 'A' | 'B' | 'C' | 'R'
                | 's' => {}
                c if OPTIONS_WITH_ARGUMENT.contains(c) => {
                    if chars.as_str().is_empty() {
                        i = i.saturating_add(1);
                    }
                    break;
                }
                _ => return Some(Err(())),
            }
        }
        i = i.saturating_add(1);
    }
    cmd.paths = words.get(i..).unwrap_or(&[]).to_vec();
    match (sink, source) {
        (true, false) if cmd.paths.len() == 1 => cmd.mode = ScpMode::Sink,
        (false, true) if !cmd.paths.is_empty() => cmd.mode = ScpMode::Source,
        _ => return Some(Err(())),
    }
    Some(Ok(cmd))
}

/// Why a transfer stops.
enum Stop {
    /// The client went away or the stream failed.
    Gone,
    /// A fatal error was reported.
    Fatal,
}

struct Scp {
    p: ScpPersona,
    svc: Arc<FileService>,
    cmd: ScpCommand,
    home: String,
    input: BufReader<ChannelReader>,
    out: ChannelWriter,
    errors: bool,
    files: u32,
    /// Upload in progress (finalised as incomplete if the transfer is cut off).
    current: Option<Capture>,
}

impl Drop for Scp {
    fn drop(&mut self) {
        if let Some(c) = self.current.take() {
            self.svc.store(&c.finish(FileProtocol::Scp, false));
        }
    }
}

/// Serves one SCP command.
pub(crate) async fn serve(
    persona: ScpPersona,
    svc: Arc<FileService>,
    command: Result<ScpCommand, ()>,
    raw: &[u8],
    io: SessionIo,
) -> ExitStatus {
    let SessionIo {
        stdin,
        stdout,
        mut stderr,
        ..
    } = io;
    let cmd = match command {
        Ok(c) => c,
        Err(()) => {
            svc.protocol_error(format!(
                "unsupported scp invocation: {}",
                String::from_utf8_lossy(raw)
            ));
            if !persona.usage.is_empty() {
                let mut text = persona.usage.clone().into_bytes();
                text.push(b'\n');
                let _ = stderr.write_all(&text).await;
            }
            let _ = stderr.shutdown().await;
            return ExitStatus::Code {
                code: persona.exit_failure,
            };
        }
    };
    svc.emit(FileEvent::ScpStarted {
        channel: svc.ctx.channel,
        mode: cmd.mode,
        recursive: cmd.recursive,
        preserve: cmd.preserve,
        target_is_dir: cmd.target_is_dir,
        paths: cmd.paths.clone(),
        command: String::from_utf8_lossy(raw).into_owned(),
    });
    let home = svc.home(persona.limits.max_path).await;
    let mut s = Scp {
        p: persona,
        svc,
        cmd,
        home,
        input: BufReader::new(stdin),
        out: stdout,
        errors: false,
        files: 0,
        current: None,
    };
    let _ = match s.cmd.mode {
        ScpMode::Sink => s.sink().await,
        ScpMode::Source => s.source().await,
    };
    let _ = s.out.shutdown().await;
    let _ = stderr.shutdown().await;
    ExitStatus::Code {
        code: if s.errors {
            s.p.exit_failure
        } else {
            s.p.exit_success
        },
    }
}

impl Scp {
    fn timeout(&self) -> Duration {
        Duration::from_millis(self.p.limits.timeout_ms)
    }

    fn reason(&self, e: FsError) -> String {
        self.p
            .reasons
            .get(&e)
            .cloned()
            .unwrap_or_else(|| e.neutral_text().to_owned())
    }

    fn render(&self, template: &str, path: &str, reason: &str, detail: &str) -> String {
        let value = |k: &str| -> Option<String> {
            Some(match k {
                "program" => self.cmd.program.clone(),
                "path" => path.to_owned(),
                "reason" => reason.to_owned(),
                "detail" => detail.to_owned(),
                _ => return None,
            })
        };
        expand(template, &value)
    }

    async fn send(&mut self, bytes: &[u8]) -> Result<(), Stop> {
        match tokio::time::timeout(self.timeout(), self.out.write_all(bytes)).await {
            Ok(Ok(())) => Ok(()),
            _ => Err(Stop::Gone),
        }
    }

    /// A per-file error: `\x01` and the persona's text.
    async fn warn(&mut self, path: &str, reason: String) -> Result<(), Stop> {
        self.errors = true;
        let template = self.p.error_template.clone();
        let mut line = vec![1u8];
        line.extend_from_slice(self.render(&template, path, &reason, "").as_bytes());
        line.push(b'\n');
        self.send(&line).await
    }

    /// A fatal protocol error: `\x02` and the persona's text; the transfer ends.
    async fn fatal(&mut self, detail: &str) -> Stop {
        self.errors = true;
        self.svc.protocol_error(detail.to_owned());
        let template = self.p.protocol_error.clone();
        let mut line = vec![2u8];
        line.extend_from_slice(self.render(&template, "", "", detail).as_bytes());
        line.push(b'\n');
        let _ = self.send(&line).await;
        Stop::Fatal
    }

    async fn byte(&mut self) -> Result<Option<u8>, Stop> {
        match tokio::time::timeout(self.timeout(), self.input.read_u8()).await {
            Ok(Ok(b)) => Ok(Some(b)),
            Ok(Err(e)) if e.kind() == std::io::ErrorKind::UnexpectedEof => Ok(None),
            _ => Err(Stop::Gone),
        }
    }

    /// The rest of a control line (newline excluded), bounded by `limits.max_line`.
    async fn line(&mut self) -> Result<Vec<u8>, Stop> {
        let mut out = Vec::new();
        loop {
            match self.byte().await? {
                Some(b'\n') => return Ok(out),
                Some(b) => {
                    if out.len() >= self.p.limits.max_line {
                        return Err(self.fatal("control line too long").await);
                    }
                    out.push(b);
                }
                None => return Err(Stop::Gone),
            }
        }
    }

    /// Waits for the client's acknowledgement: `Ok(true)` for `\0`, `Ok(false)` after a
    /// warning.
    async fn ack(&mut self) -> Result<bool, Stop> {
        match self.byte().await? {
            Some(0) => Ok(true),
            Some(kind @ (1 | 2)) => {
                let text = self.line().await?;
                self.svc.emit(FileEvent::ClientMessage {
                    channel: self.svc.ctx.channel,
                    fatal: kind == 2,
                    text: String::from_utf8_lossy(&text).into_owned(),
                });
                if kind == 2 {
                    Err(Stop::Fatal)
                } else {
                    Ok(false)
                }
            }
            Some(other) => Err(self
                .fatal(&format!("unexpected acknowledgement {other}"))
                .await),
            None => Err(Stop::Gone),
        }
    }

    async fn stat(&self, path: &str) -> Result<FileAttributes, FsError> {
        self.svc
            .call(self.svc.fs.stat(&self.svc.ctx, path, true))
            .await
    }

    // ---------------------------------------------------------------------------------------
    // Sink: the client uploads
    // ---------------------------------------------------------------------------------------

    async fn sink(&mut self) -> Result<(), Stop> {
        let raw_target = self.cmd.paths.first().cloned().unwrap_or_default();
        let Some(target) = resolve_path(&self.home, &raw_target, self.p.limits.max_path) else {
            self.warn(&raw_target, self.reason(FsError::InvalidPath))
                .await?;
            return Ok(());
        };
        let target_is_dir = self.stat(&target).await.is_ok_and(|a| a.is_dir());
        if self.cmd.target_is_dir && !target_is_dir {
            let reason = self.reason(FsError::NotADirectory);
            self.svc.operation(
                "scp:target",
                &target,
                None,
                Some(FsError::NotADirectory),
                None,
            );
            self.warn(&target, reason).await?;
            return Ok(());
        }
        self.send(&[0]).await?;
        // Directories entered with `D`; the first is the target when it is a directory.
        let mut dirs: Vec<String> = Vec::new();
        let mut times: Option<(u32, u32)> = None;
        loop {
            let Some(kind) = self.byte().await? else {
                return Ok(());
            };
            match kind {
                1 | 2 => {
                    let text = self.line().await?;
                    self.svc.emit(FileEvent::ClientMessage {
                        channel: self.svc.ctx.channel,
                        fatal: kind == 2,
                        text: String::from_utf8_lossy(&text).into_owned(),
                    });
                    if kind == 2 {
                        self.errors = true;
                        return Ok(());
                    }
                }
                b'E' => {
                    let _ = self.line().await?;
                    if dirs.pop().is_none() {
                        return Err(self.fatal("E without D").await);
                    }
                    self.svc.operation("scp:E", "", None, None, None);
                    self.send(&[0]).await?;
                }
                b'T' => {
                    let line = self.line().await?;
                    let Some(t) = parse_times(&line) else {
                        return Err(self.fatal("bad T line").await);
                    };
                    times = Some(t);
                    self.send(&[0]).await?;
                }
                b'C' | b'D' => {
                    let line = self.line().await?;
                    let Some((mode, size, name)) = parse_entry(&line) else {
                        return Err(self.fatal("bad C/D line").await);
                    };
                    let parent = dirs.last().cloned();
                    let dest = match (&parent, target_is_dir) {
                        (Some(d), _) => format!("{}/{name}", d.trim_end_matches('/')),
                        (None, true) => format!("{}/{name}", target.trim_end_matches('/')),
                        (None, false) => target.clone(),
                    };
                    let Some(dest) = resolve_path("/", &dest, self.p.limits.max_path) else {
                        return Err(self.fatal("path too long").await);
                    };
                    let t = times.take();
                    if kind == b'D' {
                        self.receive_dir(&dest, mode, &mut dirs).await?;
                    } else {
                        self.receive_file(&dest, mode, size, t).await?;
                    }
                }
                other => {
                    return Err(self
                        .fatal(&format!("unexpected message {other:#04x}"))
                        .await);
                }
            }
        }
    }

    async fn receive_dir(
        &mut self,
        dest: &str,
        mode: u32,
        dirs: &mut Vec<String>,
    ) -> Result<(), Stop> {
        if !self.cmd.recursive {
            let reason = self
                .p
                .directory_without_recursive
                .clone()
                .unwrap_or_else(|| self.reason(FsError::IsADirectory));
            self.svc
                .operation("scp:D", dest, None, Some(FsError::IsADirectory), None);
            self.warn(dest, reason).await?;
            return Err(Stop::Fatal);
        }
        if u32::try_from(dirs.len()).unwrap_or(u32::MAX) >= self.p.limits.max_depth {
            return Err(self.fatal("directory depth").await);
        }
        let exists = self.stat(dest).await;
        let made = match exists {
            Ok(a) if a.is_dir() => Ok(()),
            Ok(_) => Err(FsError::NotADirectory),
            Err(FsError::NotFound) => {
                let attrs = FileAttributes {
                    permissions: Some(mode | crate::files::mode::S_IFDIR),
                    ..FileAttributes::default()
                };
                self.svc
                    .call(self.svc.fs.make_dir(&self.svc.ctx, dest, &attrs))
                    .await
            }
            Err(e) => Err(e),
        };
        match made {
            Ok(()) => {
                self.svc.operation("scp:D", dest, None, None, None);
                dirs.push(dest.to_owned());
                self.send(&[0]).await
            }
            Err(e) => {
                self.svc.operation("scp:D", dest, None, Some(e), None);
                let reason = self.reason(e);
                self.warn(dest, reason).await?;
                Err(Stop::Fatal)
            }
        }
    }

    async fn receive_file(
        &mut self,
        dest: &str,
        mode: u32,
        size: u64,
        times: Option<(u32, u32)>,
    ) -> Result<(), Stop> {
        if size > self.p.limits.max_file_size {
            return Err(self.fatal("file size").await);
        }
        self.files = self.files.saturating_add(1);
        if self.files > self.p.limits.max_files {
            return Err(self.fatal("too many files").await);
        }
        let attrs = FileAttributes {
            permissions: Some(mode),
            ..FileAttributes::default()
        };
        let flags = OpenFlags {
            create: true,
            truncate: true,
            ..OpenFlags::default()
        };
        let allowed = self
            .svc
            .call(self.svc.fs.create(&self.svc.ctx, dest, flags, &attrs))
            .await;
        if let Err(e) = allowed {
            self.svc.operation("scp:C", dest, None, Some(e), None);
            let reason = self.reason(e);
            return self.warn(dest, reason).await;
        }
        self.svc.operation("scp:C", dest, None, None, None);
        self.send(&[0]).await?;
        let mut capture = Capture::new(dest.to_owned(), self.p.limits.max_file_capture, Some(mode));
        capture.mtime = times.map(|(m, _)| m);
        self.current = Some(capture);
        let mut left = size;
        let mut buf = vec![0u8; 16_384];
        while left > 0 {
            let want = usize::try_from(left.min(16_384)).unwrap_or(16_384);
            let Some(chunk) = buf.get_mut(..want) else {
                break;
            };
            let n = match tokio::time::timeout(self.timeout(), self.input.read(chunk)).await {
                Ok(Ok(0)) | Ok(Err(_)) | Err(_) => return Err(Stop::Gone),
                Ok(Ok(n)) => n,
            };
            if let (Some(c), Some(data)) = (self.current.as_mut(), buf.get(..n)) {
                c.append(data);
            }
            left = left.saturating_sub(u64::try_from(n).unwrap_or(u64::MAX));
        }
        let ok = self.ack().await;
        if let Some(c) = self.current.take() {
            self.svc
                .store(&c.finish(FileProtocol::Scp, matches!(ok, Ok(true))));
        }
        ok?;
        self.send(&[0]).await
    }

    // ---------------------------------------------------------------------------------------
    // Source: the client downloads
    // ---------------------------------------------------------------------------------------

    async fn source(&mut self) -> Result<(), Stop> {
        if !self.ack().await? {
            return Ok(());
        }
        for raw in self.cmd.paths.clone() {
            let Some(path) = resolve_path(&self.home, &raw, self.p.limits.max_path) else {
                self.warn(&raw, self.reason(FsError::InvalidPath)).await?;
                continue;
            };
            let name = file_name(&path);
            if name.contains(['*', '?', '[']) {
                let parent = crate::files::parent_of(&path);
                let pattern = name.to_owned();
                let entries = self
                    .svc
                    .call(self.svc.fs.read_dir(&self.svc.ctx, &parent))
                    .await
                    .unwrap_or_default();
                let mut matched: Vec<String> = entries
                    .into_iter()
                    .filter(|e| !e.name.starts_with('.') && wildcard_match(&pattern, &e.name))
                    .map(|e| format!("{}/{}", parent.trim_end_matches('/'), e.name))
                    .collect();
                matched.sort();
                if matched.is_empty() {
                    let reason = self.reason(FsError::NotFound);
                    self.warn(&path, reason).await?;
                }
                for m in matched {
                    Box::pin(self.send_entry(m, 0)).await?;
                }
            } else {
                Box::pin(self.send_entry(path, 0)).await?;
            }
        }
        Ok(())
    }

    async fn send_entry(&mut self, path: String, depth: u32) -> Result<(), Stop> {
        let attrs = match self.stat(&path).await {
            Ok(a) => a,
            Err(e) => {
                self.svc.operation("scp:send", &path, None, Some(e), None);
                let reason = self.reason(e);
                return self.warn(&path, reason).await;
            }
        };
        let name = file_name(&path).to_owned();
        let perm = attrs.permissions.unwrap_or(0) & 0o7777;
        if attrs.is_dir() {
            if !self.cmd.recursive {
                let reason = self
                    .p
                    .not_regular_file
                    .clone()
                    .unwrap_or_else(|| self.reason(FsError::IsADirectory));
                self.svc
                    .operation("scp:send", &path, None, Some(FsError::IsADirectory), None);
                return self.warn(&path, reason).await;
            }
            if depth >= self.p.limits.max_depth {
                return Err(self.fatal("directory depth").await);
            }
            if self.cmd.preserve && !self.send_times(&attrs).await? {
                return Ok(());
            }
            self.send(format!("D{perm:04o} 0 {name}\n").as_bytes())
                .await?;
            if !self.ack().await? {
                return Ok(());
            }
            let entries: Vec<DirEntry> = match self
                .svc
                .call(self.svc.fs.read_dir(&self.svc.ctx, &path))
                .await
            {
                Ok(e) => e,
                Err(e) => {
                    let reason = self.reason(e);
                    self.warn(&path, reason).await?;
                    Vec::new()
                }
            };
            self.svc.operation("scp:D", &path, None, None, None);
            for e in entries {
                if e.name.is_empty() || e.name == "." || e.name == ".." || e.name.contains('/') {
                    continue;
                }
                let child = format!("{}/{}", path.trim_end_matches('/'), e.name);
                Box::pin(self.send_entry(child, depth.saturating_add(1))).await?;
            }
            self.send(b"E\n").await?;
            self.ack().await?;
            return Ok(());
        }
        if !attrs.is_regular() {
            let reason = self
                .p
                .not_regular_file
                .clone()
                .unwrap_or_else(|| self.reason(FsError::Failure));
            return self.warn(&path, reason).await;
        }
        self.files = self.files.saturating_add(1);
        if self.files > self.p.limits.max_files {
            return Err(self.fatal("too many files").await);
        }
        let size = attrs.size.unwrap_or(0);
        if self.cmd.preserve && !self.send_times(&attrs).await? {
            return Ok(());
        }
        self.send(format!("C{perm:04o} {size} {name}\n").as_bytes())
            .await?;
        if !self.ack().await? {
            return Ok(());
        }
        let mut sent = 0u64;
        let mut short = false;
        while sent < size {
            let want = u32::try_from(
                size.saturating_sub(sent)
                    .min(u64::from(self.p.limits.read_chunk)),
            )
            .unwrap_or(self.p.limits.read_chunk);
            let data = if short {
                bytes::Bytes::new()
            } else {
                self.svc
                    .call(self.svc.fs.read(&self.svc.ctx, &path, sent, want))
                    .await
                    .unwrap_or_default()
            };
            let chunk = if data.is_empty() {
                // The file is shorter than announced: pad so the stream stays in step.
                short = true;
                bytes::Bytes::from(vec![0u8; usize::try_from(want).unwrap_or(0)])
            } else {
                data.slice(..data.len().min(usize::try_from(want).unwrap_or(usize::MAX)))
            };
            self.send(&chunk).await?;
            sent = sent.saturating_add(u64::try_from(chunk.len()).unwrap_or(u64::MAX));
        }
        if short {
            let reason = self.reason(FsError::Failure);
            self.warn(&path, reason).await?;
        } else {
            self.send(&[0]).await?;
        }
        self.svc.emit(FileEvent::Download {
            channel: self.svc.ctx.channel,
            protocol: FileProtocol::Scp,
            path: path.clone(),
            bytes: sent,
        });
        self.ack().await?;
        Ok(())
    }

    async fn send_times(&mut self, a: &FileAttributes) -> Result<bool, Stop> {
        let m = a.mtime.unwrap_or(0);
        let at = a.atime.unwrap_or(m);
        self.send(format!("T{m} 0 {at} 0\n").as_bytes()).await?;
        self.ack().await
    }
}

/// `T<mtime> 0 <atime> 0` (the leading `T` already consumed).
fn parse_times(line: &[u8]) -> Option<(u32, u32)> {
    let text = std::str::from_utf8(line).ok()?;
    let mut it = text.split(' ');
    let m = it.next()?.parse::<u32>().ok()?;
    let _ = it.next()?.parse::<u32>().ok()?;
    let a = it.next()?.parse::<u32>().ok()?;
    let _ = it.next()?.parse::<u32>().ok()?;
    Some((m, a))
}

/// `<mode> <size> <name>` (the leading `C`/`D` already consumed): an octal mode, a decimal
/// size and a name without `/` that is neither `.` nor `..`.
fn parse_entry(line: &[u8]) -> Option<(u32, u64, String)> {
    let text = std::str::from_utf8(line).ok()?;
    let (mode, rest) = text.split_once(' ')?;
    let (size, name) = rest.split_once(' ')?;
    if mode.is_empty() || mode.len() > 6 || !mode.bytes().all(|b| (b'0'..=b'7').contains(&b)) {
        return None;
    }
    let mode = u32::from_str_radix(mode, 8).ok()? & 0o7777;
    if size.is_empty() || !size.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let size = size.parse::<u64>().ok()?;
    if name.is_empty() || name == "." || name == ".." || name.contains('/') {
        return None;
    }
    Some((mode, size, name.to_owned()))
}
