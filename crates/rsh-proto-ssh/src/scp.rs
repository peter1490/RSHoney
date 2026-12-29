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
    name_from_wire, name_to_wire, parent_of, resolve_named,
};
use crate::glob::{self, Pattern, Quotable, braces};
use crate::persona::{ScpPersona, ScpProtocolError};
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
    /// For each path: what it is matched with, its quoted wildcards made literal.
    pub patterns: Vec<String>,
    /// For each path: it holds a wildcard the shell would expand.
    pub expand: Vec<bool>,
    /// For each path: it starts with an unquoted `~/` (or is `~`).
    pub from_home: Vec<bool>,
    /// Characters read and written to expand the braces.
    pub brace_work: u64,
}

/// Longest command handled.
const MAX_COMMAND: usize = 8192;
/// Options of the remote `scp` that take an argument.
const OPTIONS_WITH_ARGUMENT: &str = "cDFiJlMoPSX";

/// Characters read, matched or written that make one step of `limits.max_expansion_steps`.
const WORK_PER_STEP: u64 = 32;

/// Steps of wildcard expansion between two yields to the runtime's other tasks.
const STEPS_PER_YIELD: u64 = 256;

/// `word` followed by the path components `parts`.
fn joined<S: AsRef<str>>(word: &str, parts: &[S]) -> String {
    let mut out = word.to_owned();
    for part in parts {
        if !out.is_empty() && !out.ends_with('/') {
            out.push('/');
        }
        out.push_str(part.as_ref());
    }
    out
}

/// A word of the command line.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct Word {
    /// Its characters once the quotes are removed.
    chars: Vec<Quotable>,
    /// Quotes or a backslash were part of it, if only around nothing.
    quoted: bool,
    /// It holds a `{` that was not quoted.
    brace: bool,
    /// It holds an unquoted `~` where a path may start: first, or in braces.
    tilde: bool,
}

fn text(chars: &[Quotable]) -> String {
    chars.iter().map(|(c, _)| *c).collect()
}

/// A wildcard the shell would expand.
fn wildcard(&(c, quoted): &Quotable) -> bool {
    !quoted && matches!(c, '*' | '?' | '[')
}

/// The pattern of a word, as a shell hands it to its matcher: a quoted character that could
/// mean something there has a backslash before it, and stands for itself.
fn pattern(chars: &[Quotable]) -> String {
    let mut out = String::with_capacity(chars.len());
    for &(c, quoted) in chars {
        if quoted && glob::special(c) {
            out.push('\\');
        }
        out.push(c);
    }
    out
}

/// Splits a command into words the way a POSIX shell would for a simple command: quotes and
/// backslashes. `None` when the line holds anything else (operators, expansions, a second
/// command): it is then not a plain SCP invocation.
fn words(command: &str) -> Option<Vec<Word>> {
    let mut out = Vec::new();
    let mut word = Word::default();
    let mut in_word = false;
    let mut chars = command.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            ' ' | '\t' => {
                if in_word {
                    out.push(std::mem::take(&mut word));
                    in_word = false;
                }
            }
            '\'' => {
                in_word = true;
                word.quoted = true;
                loop {
                    match chars.next() {
                        Some('\'') => break,
                        Some(x) => word.chars.push((x, true)),
                        None => return None,
                    }
                }
            }
            '"' => {
                in_word = true;
                word.quoted = true;
                loop {
                    match chars.next() {
                        Some('"') => break,
                        Some('\\') => match chars.next() {
                            Some(x @ ('"' | '\\' | '$' | '`')) => word.chars.push((x, true)),
                            Some(x) => word.chars.extend([('\\', true), (x, true)]),
                            None => return None,
                        },
                        Some('$' | '`') => return None,
                        Some(x) => word.chars.push((x, true)),
                        None => return None,
                    }
                }
            }
            '\\' => {
                in_word = true;
                word.quoted = true;
                // At the very end of the line the shell keeps it.
                word.chars.push((chars.next().unwrap_or('\\'), true));
            }
            ';' | '|' | '&' | '<' | '>' | '`' | '$' | '(' | ')' | '\n' | '\r' => return None,
            other => {
                word.tilde |= other == '~'
                    && (!in_word || matches!(word.chars.last(), Some(('{' | ',', false))));
                in_word = true;
                word.brace |= other == '{';
                word.chars.push((other, false));
            }
        }
    }
    if in_word {
        out.push(word);
    }
    Some(out)
}

/// Why an SCP command cannot be served.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Unserved {
    /// Not a server invocation, or an option that is not one.
    Usage,
    /// An upload naming more than one target.
    AmbiguousTarget,
}

/// Recognises an SCP server invocation. `None`: not SCP (the backend runs it). `Some(Err)`:
/// SCP, but not a server mode the engine can serve.
pub(crate) fn parse_command(
    command: &[u8],
    persona: &ScpPersona,
) -> Option<Result<ScpCommand, Unserved>> {
    if command.len() > MAX_COMMAND {
        return None;
    }
    let words = words(&name_from_wire(command))?;
    let first = text(&words.first()?.chars);
    let base = first.rsplit('/').next().unwrap_or(&first);
    let program = persona.programs.iter().find(|p| *p == base)?.clone();
    let mut cmd = ScpCommand {
        program,
        mode: ScpMode::Sink,
        recursive: false,
        preserve: false,
        target_is_dir: false,
        paths: Vec::new(),
        patterns: Vec::new(),
        expand: Vec::new(),
        from_home: Vec::new(),
        brace_work: 0,
    };
    let (mut sink, mut source) = (false, false);
    let mut i = 1usize;
    while let Some(w) = words.get(i).map(|w| text(&w.chars)) {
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
                _ => return Some(Err(Unserved::Usage)),
            }
        }
        i = i.saturating_add(1);
    }
    let (mut room, mut work) = (
        persona.limits.max_brace_words,
        persona.limits.max_brace_work,
    );
    for word in words.get(i..).unwrap_or(&[]) {
        // A word the braces of which are past the bounds stands as it was written.
        let expanded = (word.brace && persona.shell_expansion)
            .then(|| braces(&word.chars, room, &mut work))
            .flatten();
        if let Some(made) = expanded.as_ref().filter(|made| made.len() > 1) {
            room = room.saturating_sub(made.len());
        }
        let braced = expanded.is_some();
        for chars in expanded.unwrap_or_else(|| vec![word.chars.clone()]) {
            // The shell drops a word braces left empty, unless quotes were part of it.
            if braced && chars.is_empty() && !word.quoted {
                continue;
            }
            let path = text(&chars);
            let wild = chars.iter().any(wildcard);
            let home = word.tilde
                && chars.iter().take(2).all(|(_, quoted)| !quoted)
                && (path == "~" || path.starts_with("~/"));
            cmd.patterns.push(if wild && persona.shell_expansion {
                pattern(&chars)
            } else {
                path.clone()
            });
            cmd.from_home.push(home && persona.shell_expansion);
            cmd.expand.push(wild);
            cmd.paths.push(path);
        }
    }
    cmd.brace_work = persona.limits.max_brace_work.saturating_sub(work);
    match (sink, source) {
        (true, false) if cmd.paths.len() == 1 => cmd.mode = ScpMode::Sink,
        (false, true) if !cmd.paths.is_empty() => cmd.mode = ScpMode::Source,
        (true, false) if cmd.paths.len() > 1 => return Some(Err(Unserved::AmbiguousTarget)),
        _ => return Some(Err(Unserved::Usage)),
    }
    Some(Ok(cmd))
}

/// Why a transfer stops.
enum Stop {
    /// The client went away or the stream failed.
    Gone,
    /// The input ended where an acknowledgement or a file's data was awaited.
    Lost,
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
    /// Messages of an upload read so far.
    records: u64,
    /// Upload in progress (finalised as incomplete if the transfer is cut off).
    current: Option<Capture>,
    /// What is left of `limits.max_expansion_steps`, and the steps since the last yield.
    steps_left: u64,
    unyielded: u64,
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
    command: Result<ScpCommand, Unserved>,
    raw: &[u8],
    io: SessionIo,
) -> ExitStatus {
    let SessionIo {
        stdin,
        mut stdout,
        mut stderr,
        ..
    } = io;
    let cmd = match command {
        Ok(c) => c,
        Err(why) => {
            svc.protocol_error(format!(
                "unsupported scp invocation: {}",
                String::from_utf8_lossy(raw)
            ));
            let line = match why {
                Unserved::AmbiguousTarget => persona
                    .protocol_error_lines
                    .get(&ScpProtocolError::AmbiguousTarget),
                Unserved::Usage => None,
            };
            if let Some(template) = line {
                let program = persona.programs.first().cloned().unwrap_or_default();
                let text = expand(template, &|k| (k == "program").then(|| program.clone()));
                let mut bytes = vec![persona.error_code()];
                bytes.extend_from_slice(text.as_bytes());
                bytes.push(b'\n');
                let _ = stdout.write_all(&bytes).await;
                let _ = stdout.shutdown().await;
            } else if !persona.usage.is_empty() {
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
    // The braces have had their share of what the command may spend.
    let steps_left = persona
        .limits
        .max_expansion_steps
        .saturating_sub(cmd.brace_work / WORK_PER_STEP);
    let mut s = Scp {
        p: persona,
        svc,
        cmd,
        home,
        input: BufReader::new(stdin),
        out: stdout,
        errors: false,
        files: 0,
        records: 0,
        current: None,
        steps_left,
        unyielded: 0,
    };
    let ended = match s.cmd.mode {
        ScpMode::Sink => s.sink().await,
        ScpMode::Source => s.source().await,
    };
    let lost = matches!(ended, Err(Stop::Lost)) && s.p.lost_connection.is_some();
    let _ = s.out.shutdown().await;
    let _ = stderr.shutdown().await;
    ExitStatus::Code {
        code: if s.errors || lost {
            s.p.exit_failure
        } else {
            s.p.exit_success
        },
    }
}

impl Scp {
    /// The command's path number `i` after the shell put the home directory in.
    fn named(&self, i: usize) -> String {
        self.in_home(i, &self.cmd.paths)
    }

    fn in_home(&self, i: usize, words: &[String]) -> String {
        let raw = words.get(i).cloned().unwrap_or_default();
        match (self.cmd.from_home.get(i), raw.strip_prefix('~')) {
            (Some(true), Some(rest)) => format!("{}{rest}", self.home),
            _ => raw,
        }
    }

    /// [`Scp::in_home`] for a pattern: what the shell puts in for `~` is not matched as one.
    fn in_home_pattern(&self, i: usize) -> String {
        let raw = self.cmd.patterns.get(i).cloned().unwrap_or_default();
        match (self.cmd.from_home.get(i), raw.strip_prefix('~')) {
            (Some(true), Some(rest)) => {
                let home: Vec<Quotable> = self.home.chars().map(|c| (c, true)).collect();
                format!("{}{rest}", pattern(&home))
            }
            _ => raw,
        }
    }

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

    /// How a message names `resolved`, which the command wrote as `given`.
    fn shown(&self, resolved: &str, given: &str) -> String {
        if self.p.report_paths_as_given {
            given.to_owned()
        } else {
            resolved.to_owned()
        }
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
        // A download has nowhere to go once the client is done with the channel.
        if matches!(self.cmd.mode, ScpMode::Source) && self.out.is_closing() {
            // It had this to write all the same.
            self.out.note_discarded();
            return Err(Stop::Gone);
        }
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
        line.extend_from_slice(&name_to_wire(&self.render(&template, path, &reason, "")));
        line.push(b'\n');
        self.send(&line).await
    }

    /// A fatal protocol error in the engine's words; the transfer ends.
    async fn fatal(&mut self, detail: &str) -> Stop {
        self.report(self.p.protocol_error.clone(), detail, "").await
    }

    /// A malformed message: the persona's line for its kind, else as [`Scp::fatal`].
    async fn fault(&mut self, kind: ScpProtocolError, detail: &str, record: &str) -> Stop {
        let template = self.p.protocol_error_lines.get(&kind);
        let template = template.unwrap_or(&self.p.protocol_error).clone();
        self.report(template, detail, record).await
    }

    async fn report(&mut self, template: String, detail: &str, record: &str) -> Stop {
        self.errors = true;
        self.svc.protocol_error(detail.to_owned());
        // The record goes in last: it is the client's and may hold placeholders.
        let text = self.render(&template, "", "", detail);
        let mut line = vec![self.p.error_code()];
        line.extend_from_slice(&name_to_wire(&text.replace("{line}", record)));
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
                self.errors = true;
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
            None => Err(Stop::Lost),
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
        let raw_target = self.named(0);
        let Some(target) = resolve_named(&self.home, &raw_target, self.p.limits.max_path) else {
            self.warn(&raw_target, self.reason(FsError::InvalidPath))
                .await?;
            return Ok(());
        };
        let found = self.stat(&target).await;
        let target_is_dir = found.as_ref().is_ok_and(|a| a.is_dir());
        if self.cmd.target_is_dir && !target_is_dir {
            let error = found.err().unwrap_or(FsError::NotADirectory);
            let reason = self.reason(error);
            self.svc
                .operation("scp:target", &target, None, Some(error), None);
            let path = self.shown(&target, &raw_target);
            self.warn(&path, reason).await?;
            return Ok(());
        }
        self.send(&[0]).await?;
        // Directories entered with `D`, resolved and as messages name them.
        let mut dirs: Vec<(String, String)> = Vec::new();
        let mut times: Option<(u32, u32)> = None;
        loop {
            let Some(kind) = self.byte().await? else {
                return Ok(());
            };
            let first = self.records == 0;
            self.records = self.records.saturating_add(1);
            match kind {
                1 | 2 => {
                    let text = self.line().await?;
                    self.svc.emit(FileEvent::ClientMessage {
                        channel: self.svc.ctx.channel,
                        fatal: kind == 2,
                        text: String::from_utf8_lossy(&text).into_owned(),
                    });
                    self.errors = true;
                    if kind == 2 {
                        return Ok(());
                    }
                }
                b'E' => {
                    let _ = self.line().await?;
                    if dirs.pop().is_none() {
                        if self.p.end_without_directory_ends {
                            return self.send(&[0]).await;
                        }
                        return Err(self.fatal("E without D").await);
                    }
                    self.svc.operation("scp:E", "", None, None, None);
                    self.send(&[0]).await?;
                }
                b'T' => {
                    let line = self.line().await?;
                    let t = match parse_times(&line) {
                        Ok(t) => t,
                        Err(kind) => return Err(self.fault(kind, "bad T line", "").await),
                    };
                    times = Some(t);
                    self.send(&[0]).await?;
                }
                b'C' | b'D' => {
                    let line = self.line().await?;
                    let (mode, size, name) = match parse_entry(&line, self.p.four_digit_modes) {
                        Ok(entry) => entry,
                        Err((kind, name)) => {
                            return Err(self.fault(kind, "bad C/D line", &name).await);
                        }
                    };
                    let below = |d: &str| format!("{}/{name}", d.trim_end_matches('/'));
                    let (dest, shown) = match (dirs.last(), target_is_dir) {
                        (Some((d, s)), _) => (below(d), below(s)),
                        (None, true) => (below(&target), below(&raw_target)),
                        (None, false) => (target.clone(), raw_target.clone()),
                    };
                    let Some(dest) = resolve_named("/", &dest, self.p.limits.max_path) else {
                        return Err(self.fatal("path too long").await);
                    };
                    let t = times.take();
                    let shown = self.shown(&dest, &shown);
                    if kind == b'D' {
                        self.receive_dir(&dest, &shown, mode, &mut dirs).await?;
                    } else if self.p.posix_paths && shown.ends_with('/') {
                        // `open(2)` looks the holding directory up before it refuses.
                        let error = match self.stat(&parent_of(&dest)).await {
                            Ok(a) if a.is_dir() => FsError::IsADirectory,
                            Ok(_) => FsError::NotADirectory,
                            Err(e) => e,
                        };
                        self.svc.operation("scp:C", &dest, None, Some(error), None);
                        self.warn(&shown, self.reason(error)).await?;
                    } else {
                        self.receive_file(&dest, &shown, mode, size, t).await?;
                    }
                }
                other => {
                    let detail = format!("unexpected message {other:#04x}");
                    let kind = match other {
                        b'\n' => ScpProtocolError::EmptyLine,
                        _ if first => ScpProtocolError::UnrecognisedFirstRecord,
                        _ => ScpProtocolError::ExpectedControlRecord,
                    };
                    // A persona that words this answers once the line is complete.
                    let mut record = String::new();
                    if other != b'\n' && self.p.protocol_error_lines.contains_key(&kind) {
                        let mut line = vec![other];
                        line.extend(self.line().await?);
                        record = name_from_wire(&line);
                    }
                    return Err(self.fault(kind, &detail, &record).await);
                }
            }
        }
    }

    async fn receive_dir(
        &mut self,
        dest: &str,
        shown: &str,
        mode: u32,
        dirs: &mut Vec<(String, String)>,
    ) -> Result<(), Stop> {
        if !self.cmd.recursive {
            self.svc
                .operation("scp:D", dest, None, Some(FsError::IsADirectory), None);
            let kind = ScpProtocolError::DirectoryWithoutRecursive;
            if self.p.protocol_error_lines.contains_key(&kind) {
                return Err(self.fault(kind, "directory without -r", "").await);
            }
            let reason = self
                .p
                .directory_without_recursive
                .clone()
                .unwrap_or_else(|| self.reason(FsError::IsADirectory));
            self.warn(shown, reason).await?;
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
                dirs.push((dest.to_owned(), shown.to_owned()));
                self.send(&[0]).await
            }
            Err(e) => {
                self.svc.operation("scp:D", dest, None, Some(e), None);
                let reason = self.reason(e);
                self.warn(shown, reason).await?;
                Err(Stop::Fatal)
            }
        }
    }

    async fn receive_file(
        &mut self,
        dest: &str,
        shown: &str,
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
            return self.warn(shown, reason).await;
        }
        self.svc.operation("scp:C", dest, None, None, None);
        self.send(&[0]).await?;
        let mut capture = Capture::new(dest.to_owned(), self.p.limits.max_file_capture, Some(mode))
            .within(&self.svc.uploads);
        capture.mtime = times.map(|(m, _)| m);
        self.current = Some(capture);
        let mut left = size;
        let mut buf = vec![0u8; 16_384];
        // The first write the file system refused: the rest is still read, as `scp -t`
        // reads it, and the error is its answer to the file.
        let mut refused = None;
        while left > 0 {
            let want = usize::try_from(left.min(16_384)).unwrap_or(16_384);
            let Some(chunk) = buf.get_mut(..want) else {
                break;
            };
            let n = match tokio::time::timeout(self.timeout(), self.input.read(chunk)).await {
                Ok(Ok(0)) => return Err(self.file_cut().await),
                Ok(Err(_)) | Err(_) => return Err(Stop::Gone),
                Ok(Ok(n)) => n,
            };
            if let (Some(c), Some(data)) = (self.current.as_mut(), buf.get(..n)) {
                c.append(data);
                if refused.is_none() {
                    let offset = size.saturating_sub(left);
                    let write = self.svc.fs.write(&self.svc.ctx, dest, offset, data);
                    refused = self.svc.call(write).await.err();
                }
            }
            left = left.saturating_sub(u64::try_from(n).unwrap_or(u64::MAX));
        }
        let ok = self.ack().await;
        if let Some(c) = self.current.take() {
            self.svc
                .store(&c.finish(FileProtocol::Scp, matches!(ok, Ok(true))));
        }
        ok?;
        if let Some(e) = refused {
            self.svc.operation("scp:C", dest, None, Some(e), None);
            let reason = self.reason(e);
            return self.warn(shown, reason).await;
        }
        self.send(&[0]).await
    }

    /// The input ended inside a file's data: what the persona has `scp` say of it.
    async fn file_cut(&mut self) -> Stop {
        let said = self.p.lost_connection.as_ref().map(|l| l.file_cut.clone());
        if let Some(template) = said.filter(|t| !t.is_empty()) {
            let text = self.render(&template, "", "", "");
            let mut line = vec![1u8];
            line.extend_from_slice(&name_to_wire(&text));
            line.push(b'\n');
            let _ = self.send(&line).await;
        }
        Stop::Lost
    }

    // ---------------------------------------------------------------------------------------
    // Source: the client downloads
    // ---------------------------------------------------------------------------------------

    async fn source(&mut self) -> Result<(), Stop> {
        if !self.ack().await? {
            return Ok(());
        }
        for (i, expand) in self.cmd.expand.clone().into_iter().enumerate() {
            let raw = self.named(i);
            let Some(path) = resolve_named(&self.home, &raw, self.p.limits.max_path) else {
                self.warn(&raw, self.reason(FsError::InvalidPath)).await?;
                continue;
            };
            if expand && raw.contains(['*', '?', '[']) {
                let pattern = self.in_home_pattern(i);
                let Some(matched) = self.expanded(&pattern).await else {
                    self.svc.operation(
                        "scp:expansion-limit",
                        &path,
                        None,
                        Some(FsError::Failure),
                        None,
                    );
                    let reason = self.reason(self.p.expansion_limit_error);
                    let shown = self.shown(&path, &raw);
                    self.warn(&shown, reason).await?;
                    continue;
                };
                if matched.is_empty() {
                    let reason = self.reason(FsError::NotFound);
                    let shown = self.shown(&path, &raw);
                    self.warn(&shown, reason).await?;
                }
                for word in matched {
                    let max = self.p.limits.max_path;
                    if let Some(m) = resolve_named(&self.home, &word, max) {
                        let shown = self.shown(&m, &word);
                        Box::pin(self.send_entry(m, shown, 0)).await?;
                    }
                }
            } else {
                let shown = self.shown(&path, &raw);
                Box::pin(self.send_entry(path, shown, 0)).await?;
            }
        }
        Ok(())
    }

    /// Takes `cost` steps of what the command may put into its wildcards; `false` when
    /// there are not that many left. Lets other tasks run now and then: a file system that
    /// answers at once would otherwise hold the runtime's thread.
    async fn step(&mut self, cost: u64) -> bool {
        let Some(left) = self.steps_left.checked_sub(cost) else {
            self.steps_left = 0;
            return false;
        };
        self.steps_left = left;
        self.unyielded = self.unyielded.saturating_add(cost);
        if self.unyielded >= STEPS_PER_YIELD {
            self.unyielded = 0;
            tokio::task::yield_now().await;
        }
        true
    }

    /// One step for something done (a listing, a name, a lookup) over `characters` of
    /// reading, matching or writing: one more for each [`WORK_PER_STEP`] of them.
    async fn charge(&mut self, characters: usize) -> bool {
        let characters = u64::try_from(characters).unwrap_or(u64::MAX);
        self.step((characters / WORK_PER_STEP).saturating_add(1))
            .await
    }

    /// What the shell makes of a word with wildcards, written as the client wrote the word:
    /// each component that holds one is matched against the names in its directory. Sorted;
    /// empty when nothing matches. No more than `limits.max_files` words are made. `None`:
    /// the command's `limits.max_expansion_steps` are used up.
    async fn expanded(&mut self, word: &str) -> Option<Vec<String>> {
        let most = usize::try_from(self.p.limits.max_files).unwrap_or(usize::MAX);
        let max_path = self.p.limits.max_path;
        let absolute = word.starts_with('/');
        let mut words = vec![String::from(if absolute { "/" } else { "" })];
        // Plain components since the last wildcard: written on the words only when they
        // are used, so that a long tail is not copied once for each of its components.
        let mut plain = Vec::new();
        let escapes = self.p.shell_expansion;
        for part in word.split('/').skip(usize::from(absolute)) {
            if !glob::has_wildcard(part, escapes) {
                plain.push(glob::unescaped(part, escapes));
                continue;
            }
            if !self.charge(part.len()).await {
                return None;
            }
            let pattern = Pattern::new(part, self.p.shell_expansion);
            // A leading dot must be matched by a dot.
            let dotted = glob::unescaped(part, escapes).starts_with('.');
            let mut next = Vec::new();
            for word in &words {
                if next.len() >= most {
                    break;
                }
                let dir = joined(word, &plain);
                if !self.charge(dir.len()).await {
                    return None;
                }
                let Some(path) = resolve_named(&self.home, &dir, max_path) else {
                    continue;
                };
                let listing = self.svc.fs.read_dir(&self.svc.ctx, &path);
                let entries = self.svc.call(listing).await.unwrap_or_default();
                // A listing costs what it holds, read to the end here or not.
                if !self.charge(entries.len()).await {
                    return None;
                }
                for e in entries {
                    if next.len() >= most {
                        break;
                    }
                    let name: Vec<char> = e.name.chars().collect();
                    let allowed = self.steps_left.saturating_mul(WORK_PER_STEP);
                    let mut left = allowed;
                    // `None`: the match alone is past what is left, and so is its charge.
                    let taken = if dotted || !e.name.starts_with('.') {
                        pattern.matches(&name, &mut left)
                    } else {
                        Some(false)
                    };
                    let matched = usize::try_from(allowed.saturating_sub(left));
                    let characters = matched.unwrap_or(usize::MAX).saturating_add(name.len());
                    if !self.charge(characters).await {
                        return None;
                    }
                    if taken? {
                        let made = joined(&dir, &[&e.name]);
                        if !self.charge(made.len()).await {
                            return None;
                        }
                        next.push(made);
                    }
                }
            }
            words = next;
            plain.clear();
        }
        // A plain component after the last wildcard: the result must be looked up.
        if !plain.is_empty() {
            let mut present = Vec::new();
            for word in words {
                let w = joined(&word, &plain);
                if !self.charge(w.len()).await {
                    return None;
                }
                let Some(path) = resolve_named(&self.home, &w, max_path) else {
                    continue;
                };
                let looked = self.svc.fs.stat(&self.svc.ctx, &path, false);
                if let Ok(a) = self.svc.call(looked).await
                    && (!w.ends_with('/') || a.is_dir())
                {
                    present.push(w);
                }
            }
            words = present;
        }
        words.sort();
        Some(words)
    }

    async fn send_entry(&mut self, path: String, shown: String, depth: u32) -> Result<(), Stop> {
        let attrs = match self.stat(&path).await {
            Ok(a) => a,
            Err(e) => {
                self.svc.operation("scp:send", &path, None, Some(e), None);
                let reason = self.reason(e);
                return self.warn(&shown, reason).await;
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
                return self.warn(&shown, reason).await;
            }
            if depth >= self.p.limits.max_depth {
                return Err(self.fatal("directory depth").await);
            }
            if self.cmd.preserve && !self.send_times(&attrs).await? {
                return Ok(());
            }
            self.send(&name_to_wire(&format!("D{perm:04o} 0 {name}\n")))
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
                    self.warn(&shown, reason).await?;
                    Vec::new()
                }
            };
            self.svc.operation("scp:D", &path, None, None, None);
            for e in entries {
                if e.name.is_empty() || e.name == "." || e.name == ".." || e.name.contains('/') {
                    continue;
                }
                let child = format!("{}/{}", path.trim_end_matches('/'), e.name);
                let named = format!("{}/{}", shown.trim_end_matches('/'), e.name);
                let named = self.shown(&child, &named);
                Box::pin(self.send_entry(child, named, depth.saturating_add(1))).await?;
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
            return self.warn(&shown, reason).await;
        }
        self.files = self.files.saturating_add(1);
        if self.files > self.p.limits.max_files {
            return Err(self.fatal("too many files").await);
        }
        // Opened before anything is announced: an unreadable file gets its reason instead.
        let readable = self
            .svc
            .call(self.svc.fs.read(&self.svc.ctx, &path, 0, 0))
            .await;
        if let Err(e) = readable {
            let reason = self.reason(e);
            return self.warn(&shown, reason).await;
        }
        let size = attrs.size.unwrap_or(0);
        if self.cmd.preserve && !self.send_times(&attrs).await? {
            return Ok(());
        }
        self.send(&name_to_wire(&format!("C{perm:04o} {size} {name}\n")))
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
            self.warn(&shown, reason).await?;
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

/// A decimal number and what follows it; `None` without a digit.
fn number(text: &[u8]) -> Option<(Option<u64>, &[u8])> {
    let digits = text.iter().take_while(|b| b.is_ascii_digit()).count();
    let (head, rest) = text.split_at_checked(digits)?;
    let value = head.iter().try_fold(0u64, |n, b| {
        n.checked_mul(10)?
            .checked_add(u64::from(b.wrapping_sub(b'0')))
    });
    (digits > 0).then_some((value, rest))
}

/// `<mtime> <usec> <atime> <usec>` (the leading `T` already consumed), checked field by field.
fn parse_times(line: &[u8]) -> Result<(u32, u32), ScpProtocolError> {
    use ScpProtocolError as E;
    let seconds = |v: Option<u64>| v.and_then(|v| u32::try_from(v).ok()).unwrap_or(u32::MAX);
    let micro = |text, wrong| match number(text) {
        Some((Some(v), rest)) if v <= 999_999 => Ok(rest),
        _ => Err(wrong),
    };
    let (mtime, rest) = number(line).ok_or(E::MtimeNotPresent)?;
    let rest = rest.strip_prefix(b" ").ok_or(E::MtimeNotDelimited)?;
    let rest = micro(rest, E::MtimeMicrosecondsNotDelimited)?;
    let rest = rest
        .strip_prefix(b" ")
        .ok_or(E::MtimeMicrosecondsNotDelimited)?;
    let (atime, rest) = number(rest).ok_or(E::AtimeNotPresent)?;
    let rest = rest.strip_prefix(b" ").ok_or(E::AtimeNotDelimited)?;
    if !micro(rest, E::AtimeMicrosecondsNotDelimited)?.is_empty() {
        return Err(E::AtimeMicrosecondsNotDelimited);
    }
    Ok((seconds(mtime), seconds(atime)))
}

/// `<mode> <size> <name>` (the leading `C`/`D` already consumed): an octal mode, a decimal
/// size and a name without `/` that is neither `.` nor `..`. An error comes with the refused
/// name, when the name is what is wrong.
fn parse_entry(
    line: &[u8],
    four_digits: bool,
) -> Result<(u32, u64, String), (ScpProtocolError, String)> {
    use ScpProtocolError as E;
    let fail = |kind| (kind, String::new());
    let octal = line
        .iter()
        .take(if four_digits { 4 } else { 6 })
        .take_while(|b| (b'0'..=b'7').contains(b))
        .count();
    if octal == 0 || (four_digits && octal < 4) {
        return Err(fail(E::BadMode));
    }
    let (mode, rest) = line.split_at_checked(octal).ok_or(fail(E::BadMode))?;
    let mode = mode
        .iter()
        .fold(0u32, |n, b| (n << 3) | u32::from(b.wrapping_sub(b'0')))
        & 0o7777;
    let rest = rest.strip_prefix(b" ").ok_or(fail(E::ModeNotDelimited))?;
    let (size, rest) = number(rest).ok_or(fail(E::SizeNotPresent))?;
    let name = rest.strip_prefix(b" ").ok_or(fail(E::SizeNotDelimited))?;
    let size = size
        .filter(|s| i64::try_from(*s).is_ok())
        .ok_or(fail(E::SizeOutOfRange))?;
    let shown = name_from_wire(name);
    match name {
        b"" | b"." | b".." => Err((E::UnexpectedFilename, shown)),
        n if n.contains(&b'/') => Err((E::UnexpectedFilename, shown)),
        _ => Ok((mode, size, shown)),
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    fn persona(shell_expansion: bool) -> ScpPersona {
        let text = format!("shell_expansion: {shell_expansion}");
        serde_yaml_ng::from_str(&text).expect("persona")
    }

    /// Expected values: what bash 5.2 makes of the same words.
    #[test]
    fn the_shell_expands_braces_and_the_home_directory() {
        let line =
            br#"scp -f {a,b}.log x{1,{2,3}}y {a} {a,b '{a,b}' ~/f '~/f' a~/f ~ ~u/f {~/a,b}"#;
        let cmd = parse_command(line, &persona(true))
            .and_then(Result::ok)
            .unwrap();
        let paths: Vec<(&str, bool)> = cmd
            .paths
            .iter()
            .map(String::as_str)
            .zip(cmd.from_home.iter().copied())
            .collect();
        assert_eq!(
            paths,
            [
                ("a.log", false),
                ("b.log", false),
                ("x1y", false),
                ("x2y", false),
                ("x3y", false),
                ("{a}", false),
                ("{a,b", false),
                ("{a,b}", false),
                ("~/f", true),
                ("~/f", false),
                ("a~/f", false),
                ("~", true),
                ("~u/f", false),
                ("~/a", true),
                ("b", false),
            ]
        );
        // Off, every word stands for itself.
        let cmd = parse_command(line, &persona(false))
            .and_then(Result::ok)
            .unwrap();
        assert_eq!(cmd.paths.first().map(String::as_str), Some("{a,b}.log"));
        assert!(!cmd.from_home.contains(&true));
        // More than the engine lists: the word is left alone.
        let many = format!("scp -f {}", "{a,b}".repeat(9));
        let cmd = parse_command(many.as_bytes(), &persona(true)).and_then(Result::ok);
        assert_eq!(cmd.unwrap().paths.len(), 1);
    }

    /// The bound on the words braces make is one for the command, not one for each word.
    #[test]
    fn braces_make_no_more_words_for_a_command_however_they_are_spread() {
        let eight = "{a,b}".repeat(8);
        let line = format!("scp -f {eight} {eight}");
        let cmd = parse_command(line.as_bytes(), &persona(true))
            .and_then(Result::ok)
            .unwrap();
        assert_eq!(cmd.paths.len(), 257);
        assert_eq!(cmd.paths.last(), Some(&eight));
    }

    /// Expected values: the words bash 5.2 passes on.
    #[test]
    fn braces_and_quotes_make_the_words_the_shell_makes() {
        let paths = |line: &str| {
            let command = format!("scp -f {line}");
            let cmd = parse_command(command.as_bytes(), &persona(true)).expect("scp");
            cmd.map(|c| c.paths)
        };
        for (line, want) in [
            // A word braces leave empty is dropped, unless quotes are part of it.
            ("{nope,}", vec!["nope"]),
            ("x{nope,}", vec!["xnope", "x"]),
            ("{,a,}", vec!["a"]),
            (r#"""{a,}"#, vec!["a", ""]),
            (r#"{a,}"""#, vec!["a", ""]),
            ("{x}y,z}", vec!["x}y", "z"]),
            (r"{a\,b}", vec!["{a,b}"]),
            (r"{a,'{b,c}'}", vec!["a", "{b,c}"]),
            // An escaped backslash is one, and one at the very end of the line stays.
            (r"zz\\", vec![r"zz\"]),
            (r"zz\", vec![r"zz\"]),
        ] {
            let want: Vec<String> = want.iter().map(|w| (*w).to_owned()).collect();
            let got = paths(line).unwrap_or_else(|why| panic!("{line}: {why:?}"));
            assert_eq!(got, want, "{line}");
        }
        // Nothing left to name.
        assert_eq!(paths("{,}"), Err(Unserved::Usage));

        // A quoted wildcard is one character like any other, also in a word that has
        // another one; what the word is called stays as it was written.
        for (line, path, matched, not) in [
            (r"a\**", "a**", ["a*", "a**", "a*x"], "ab"),
            (r#""a*"*"#, "a**", ["a*", "a**", "a*x"], "ab"),
            (r"a\[b]*", "a[b]*", ["a[b]", "a[b]x", "a[b]*"], "ab"),
            (r#""["a]*"#, "[a]*", ["[a]", "[a]x", "[a]]"], "a"),
        ] {
            let command = format!("scp -f {line}");
            let cmd = parse_command(command.as_bytes(), &persona(true))
                .and_then(Result::ok)
                .unwrap();
            assert_eq!(cmd.paths, [path], "{line}");
            assert_eq!(cmd.expand, [true], "{line}");
            let pattern = Pattern::new(&cmd.patterns[0], true);
            let is = |name: &str| {
                let name: Vec<char> = name.chars().collect();
                pattern.matches(&name, &mut u64::MAX.clone()) == Some(true)
            };
            for name in matched {
                assert!(is(name), "{line}: {name}");
            }
            assert!(!is(not), "{line}: {not}");
        }
    }

    #[test]
    fn only_unquoted_wildcards_are_expanded() {
        let persona = persona(false);
        let line = br#"scp -f a*.log 'b*.log' c\?.log "d[1]" e[1] plain"#;
        let parsed = parse_command(line, &persona).and_then(Result::ok);
        let expanded = parsed.map(|c| (c.paths, c.expand));
        let paths = ["a*.log", "b*.log", "c?.log", "d[1]", "e[1]", "plain"];
        assert_eq!(
            expanded,
            Some((
                paths.iter().map(|p| (*p).to_owned()).collect(),
                vec![true, false, false, false, true, false]
            ))
        );
    }

    proptest! {
        #[test]
        fn command_lines_never_panic(line in proptest::collection::vec(any::<u8>(), 0..128)) {
            let mut command = b"scp ".to_vec();
            command.extend_from_slice(&line);
            for shell in [false, true] {
                if let Some(Ok(cmd)) = parse_command(&command, &persona(shell)) {
                    prop_assert_eq!(cmd.paths.len(), cmd.expand.len());
                    prop_assert_eq!(cmd.paths.len(), cmd.patterns.len());
                    prop_assert_eq!(cmd.paths.len(), cmd.from_home.len());
                }
            }
        }

        #[test]
        fn records_never_panic(
            line in proptest::collection::vec(any::<u8>(), 0..96),
            digits in "[0-9 ]{0,48}",
            four in any::<bool>(),
        ) {
            for line in [line.as_slice(), digits.as_bytes()] {
                let _ = parse_times(line);
                if let Ok((mode, _, name)) = parse_entry(line, four) {
                    prop_assert!(mode <= 0o7777);
                    prop_assert!(!name.is_empty() && !name.contains('/'));
                    prop_assert!(name != "." && name != "..");
                }
            }
        }

        #[test]
        fn a_well_formed_record_is_read_back(
            mode in 0u32..=0o7777,
            size in 0u64..=i64::MAX as u64,
            name in "[a-zA-Z0-9_ -][a-zA-Z0-9_ .-]{0,40}",
            mtime in any::<u32>(),
            atime in any::<u32>(),
        ) {
            let entry = format!("{mode:04o} {size} {name}");
            prop_assert_eq!(parse_entry(entry.as_bytes(), true), Ok((mode, size, name)));
            let times = format!("{mtime} 0 {atime} 999999");
            prop_assert_eq!(parse_times(times.as_bytes()), Ok((mtime, atime)));
        }
    }
}
