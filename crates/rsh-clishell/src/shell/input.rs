//! Standard input of a command that is not typed at a prompt (SSH `exec`), and the child
//! shell that reads its script from it.
//!
//! Without a terminal the bytes are taken from the client as commands ask for them, in the
//! blocks they arrive in, the way a process reads a pipe: `cat` reads to the end, `read` one
//! line, `head` the blocks that hold what it shows, and `sh` a block of its script at a time
//! (or a line, as `bash` does: `<name>.script_input: line`). What a reader takes is charged to
//! the line's and the session's memory budget, so an input without end is not read without end.

use std::collections::VecDeque;

use md5::Md5;
use sha1::Sha1;
use sha2::{Digest, Sha224, Sha256, Sha384, Sha512};

use crate::engine::{Interaction, Response};
use crate::event::ShellEvent;
use crate::hooks::InputAllowance;

use super::engine::{Flow, Outcome, ShellEngine};
use super::syntax;
use super::text::{WcCounter, WcCounts};

/// What a command not typed at a prompt reads from.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum StdinKind {
    /// Nothing: a command finds its input at its end.
    #[default]
    Closed,
    /// The bytes of [`Interaction::read_bytes`], as they arrive.
    Stream,
    /// Lines typed at a pseudo-terminal ([`Interaction::read_input`]).
    Terminal,
}

/// The input of the command being run.
#[derive(Debug, Default)]
pub(super) struct Stdin {
    pub(super) kind: StdinKind,
    /// Received and not read yet.
    buf: VecDeque<u8>,
    eof: bool,
}

/// Whether `path` names the standard input of the process opening it (the reference's links
/// `/dev/stdin` and `/dev/fd` lead to `/proc/self/fd`).
pub(super) fn is_stdin_path(path: &str) -> bool {
    matches!(path, "/dev/stdin" | "/dev/fd/0" | "/proc/self/fd/0")
}

/// What a tool that only measures its input keeps of a stream.
#[derive(Clone, Debug)]
pub(super) enum Measured {
    /// `wc`.
    Counts(WcCounts),
    /// `md5sum` and the like: the digest in hex.
    Digest(String),
}

/// Whether `imp` invoked with `args` only measures what it reads, and reads it once, so
/// that it can do so as the bytes arrive.
pub(super) fn measures_stream(imp: &str, args: &[String]) -> bool {
    let known = |a: &str| match imp {
        "wc" => {
            matches!(a, "--lines" | "--words" | "--bytes" | "--chars")
                || a.strip_prefix('-')
                    .is_some_and(|f| !f.is_empty() && f.bytes().all(|b| b"lwcm".contains(&b)))
        }
        "md5sum" | "sha1sum" | "sha224sum" | "sha256sum" | "sha384sum" | "sha512sum" => {
            matches!(a, "-b" | "--binary" | "-t" | "--text")
        }
        _ => false,
    };
    let input = |a: &str| a == "-" || is_stdin_path(a);
    matches!(
        imp,
        "wc" | "md5sum" | "sha1sum" | "sha224sum" | "sha256sum" | "sha384sum" | "sha512sum"
    ) && args.iter().filter(|a| input(a)).count() <= 1
        && args.iter().all(|a| input(a) || known(a))
}

/// How much of its input a command reads.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Want {
    /// To the end.
    All,
    /// The blocks that hold this many lines (`head -n`).
    Lines(u64),
    /// This many bytes (`head -c`).
    Bytes(u64),
}

/// How much of the client's input a filter invoked with `args` reads: `head` stops at what
/// it shows (`lines` of them unless told otherwise), the others read to the end.
pub(super) fn want_of(imp: &str, args: &[String], lines: u64) -> Want {
    if imp != "head" {
        return Want::All;
    }
    let mut want = Want::Lines(lines);
    let mut args = args.iter().map(String::as_str);
    while let Some(a) = args.next() {
        let (bytes, value) = if let Some(v) = a.strip_prefix("--lines=") {
            (false, Some(v))
        } else if let Some(v) = a.strip_prefix("--bytes=") {
            (true, Some(v))
        } else if a == "-n" || a == "-c" {
            (a == "-c", args.next())
        } else if let Some(v) = a.strip_prefix("-n") {
            (false, Some(v))
        } else if let Some(v) = a.strip_prefix("-c") {
            (true, Some(v))
        } else if let Some(v) = a.strip_prefix('-')
            && !v.is_empty()
            && v.bytes().all(|b| b.is_ascii_digit())
        {
            (false, Some(v))
        } else {
            continue;
        };
        // `-n -2` (all but the last two) and suffixes need the whole input.
        want = match value.and_then(|v| v.parse().ok()) {
            Some(n) if bytes => Want::Bytes(n),
            Some(n) => Want::Lines(n),
            None => Want::All,
        };
    }
    want
}

/// The script received and not run yet. Each byte is looked at once for the ends of its
/// lines, however it arrives.
#[derive(Debug, Default)]
struct ScriptText {
    text: Vec<u8>,
    /// Where the last whole line ends; one ending in a backslash is not whole.
    complete: usize,
    /// Where the line being received starts, and how far it was searched.
    line: usize,
    searched: usize,
    /// What an unfinished command waits for: its reason, and a here-document's delimiter.
    awaited: Option<(&'static str, String)>,
    /// Whether a line has arrived that may finish the command.
    may_be_complete: bool,
}

impl ScriptText {
    fn push(&mut self, piece: &[u8]) {
        self.text.extend_from_slice(piece);
        self.search();
    }

    fn search(&mut self) {
        while let Some(n) = self
            .text
            .get(self.searched..)
            .and_then(|rest| rest.iter().position(|b| *b == b'\n'))
        {
            let at = self.searched.saturating_add(n);
            let line = self.text.get(self.line..at).unwrap_or_default();
            // An odd number of backslashes joins this line to the next.
            let joined = line.iter().rev().take_while(|b| **b == b'\\').count() % 2 == 1;
            self.may_be_complete |= self
                .awaited
                .as_ref()
                .is_none_or(|(reason, delimiter)| may_finish(reason, delimiter, line));
            if !joined {
                self.complete = at.saturating_add(1);
            }
            self.line = at.saturating_add(1);
            self.searched = self.line;
        }
        self.searched = self.text.len();
    }

    /// The command read from the text so far is unfinished for `reason` (`None`: it is not).
    fn wait_for(&mut self, reason: Option<&'static str>, delimiter: Option<&String>) {
        self.awaited = reason.map(|r| (r, delimiter.cloned().unwrap_or_default()));
        self.may_be_complete = false;
    }

    /// Takes the first `n` bytes, which are about to run.
    fn take(&mut self, n: usize) -> Vec<u8> {
        let taken: Vec<u8> = self.text.drain(..n.min(self.text.len())).collect();
        let less = |at: usize| at.saturating_sub(taken.len());
        self.complete = less(self.complete);
        self.line = less(self.line);
        self.searched = less(self.searched);
        // What is left has not been read as a command yet.
        self.may_be_complete = self.complete > 0 && self.awaited.is_none();
        taken
    }
}

/// Whether `line` can end a command unfinished for `reason`. Reading the whole command
/// again for every line of a long one would cost the square of its size.
fn may_finish(reason: &str, delimiter: &str, line: &[u8]) -> bool {
    let has = |what: &[u8]| line.windows(what.len().max(1)).any(|w| w == what);
    match reason {
        "here-document" => {
            let tabs = line.iter().take_while(|b| **b == b'\t').count();
            let bare = line.get(tabs..).unwrap_or_default();
            delimiter.is_empty() || String::from_utf8_lossy(bare) == delimiter
        }
        "single quote" => has(b"'"),
        "double quote" => has(b"\""),
        "backquote" => has(b"`"),
        "parameter expansion" => has(b"}"),
        "command substitution" | "arithmetic expansion" | "((" | ")" => has(b")"),
        "fi" | "done" | "esac" | "}" => has(reason.as_bytes()),
        _ => true,
    }
}

impl ShellEngine {
    /// Accounts for the input held from now on in `allowance`.
    pub(crate) fn allow_input(&mut self, allowance: Box<dyn InputAllowance>) {
        self.allowance = Some(allowance);
    }

    /// Takes `more` bytes of the client's input into account before they are held; past what
    /// the caller allows, the line is killed.
    pub(super) fn hold(&mut self, more: usize) -> bool {
        let allowed = self.allowance.as_mut().is_none_or(|a| a.hold(more));
        if !allowed {
            self.ctx.meter.overrun();
        }
        allowed
    }

    /// Where the commands of the next line read from. Input received and not read is dropped.
    pub fn set_stdin(&mut self, kind: StdinKind) {
        self.stdin = Stdin {
            kind,
            ..Stdin::default()
        };
    }

    /// Whether a command without input of its own reads the client's bytes.
    pub(super) fn input_open(&self) -> bool {
        self.stdin.kind == StdinKind::Stream && self.stdin_stack.is_empty() && self.bg_depth == 0
    }

    /// Whether lines can be read at a terminal.
    pub(super) fn reads_terminal(&self) -> bool {
        self.interactive || self.stdin.kind == StdinKind::Terminal
    }

    /// The terminal of an `exec` went away: the command that was reading keeps what it got,
    /// and nothing after it runs.
    pub(super) fn after_terminal_end(&mut self, io: &mut dyn Interaction) {
        if self.stdin.kind == StdinKind::Terminal && io.hung_up() {
            self.logout = true;
            self.traps.shift_remove("EXIT");
        }
    }

    /// Waits until there are bytes to read; `false` at the end of input. What arrives is
    /// charged to the budget once, and past it the input is at its end.
    async fn fill(&mut self, io: &mut dyn Interaction) -> bool {
        while self.stdin.buf.is_empty() && !self.stdin.eof {
            match io.read_bytes().await {
                Some(b) if self.ctx.meter.build(b.len()) => self.stdin.buf = b.into(),
                _ => self.stdin.eof = true,
            }
        }
        !self.stdin.buf.is_empty()
    }

    /// Takes the bytes received and not read yet, or the next block to arrive; `None` at the
    /// end of input.
    pub(super) async fn next_block(&mut self, io: &mut dyn Interaction) -> Option<Vec<u8>> {
        self.fill(io)
            .await
            .then(|| std::mem::take(&mut self.stdin.buf).into())
    }

    /// The next line without its terminator, and whether it had one.
    pub(super) async fn next_line(&mut self, io: &mut dyn Interaction) -> Option<(Vec<u8>, bool)> {
        let max = self.ctx.limits.max_plain_line_bytes;
        let mut line = Vec::new();
        while self.fill(io).await {
            let end = self.stdin.buf.iter().position(|b| *b == b'\n');
            let room = max.saturating_sub(line.len());
            let taken = end.unwrap_or(self.stdin.buf.len());
            line.extend(self.stdin.buf.drain(..taken).take(room));
            if end.is_some() {
                self.stdin.buf.pop_front();
                return Some((line, true));
            }
        }
        (!line.is_empty()).then_some((line, false))
    }

    /// Reads the client's input to its end for a tool that only measures it (see
    /// [`measures_stream`]), holding one block at a time.
    pub(super) async fn measure(&mut self, imp: &str, io: &mut dyn Interaction) -> Measured {
        enum State {
            Wc(WcCounter),
            Md5(Md5),
            Sha1(Sha1),
            Sha256(Sha256),
            Sha224(Sha224),
            Sha384(Sha384),
            Sha512(Sha512),
        }
        let mut state = match imp {
            "md5sum" => State::Md5(Md5::new()),
            "sha1sum" => State::Sha1(Sha1::new()),
            "sha256sum" => State::Sha256(Sha256::new()),
            "sha224sum" => State::Sha224(Sha224::new()),
            "sha384sum" => State::Sha384(Sha384::new()),
            "sha512sum" => State::Sha512(Sha512::new()),
            _ => State::Wc(WcCounter::default()),
        };
        while let Some(block) = self.next_block(io).await {
            if !self.ctx.meter.work(64 + block.len() as u64 / 8) {
                break;
            }
            match &mut state {
                State::Wc(c) => c.feed(&block),
                State::Md5(h) => h.update(&block),
                State::Sha1(h) => h.update(&block),
                State::Sha256(h) => h.update(&block),
                State::Sha224(h) => h.update(&block),
                State::Sha384(h) => h.update(&block),
                State::Sha512(h) => h.update(&block),
            }
            self.ctx.meter.give_turn().await;
        }
        // Cut short by a budget, the line ends killed and nothing of this is shown.
        match state {
            State::Wc(c) => Measured::Counts(c.counts),
            State::Md5(h) => Measured::Digest(hex::encode(h.finalize())),
            State::Sha1(h) => Measured::Digest(hex::encode(h.finalize())),
            State::Sha256(h) => Measured::Digest(hex::encode(h.finalize())),
            State::Sha224(h) => Measured::Digest(hex::encode(h.finalize())),
            State::Sha384(h) => Measured::Digest(hex::encode(h.finalize())),
            State::Sha512(h) => Measured::Digest(hex::encode(h.finalize())),
        }
    }

    /// Reads from the stream as much as `want` says, keeping no more than one byte over
    /// `max_file_bytes`: a file cannot be written from a longer input.
    pub(super) async fn take_input(&mut self, want: Want, io: &mut dyn Interaction) -> Vec<u8> {
        let max = self.ctx.limits.max_file_bytes.saturating_add(1);
        let mut data = Vec::new();
        let mut lines = 0u64;
        while data.len() < max {
            let done = match want {
                Want::All => false,
                Want::Lines(n) => lines >= n,
                Want::Bytes(n) => data.len() as u64 >= n,
            };
            if done {
                break;
            }
            let Some(block) = self.next_block(io).await else {
                break;
            };
            lines = lines.saturating_add(block.iter().filter(|b| **b == b'\n').count() as u64);
            let room = max.saturating_sub(data.len()).min(block.len());
            if !self.hold(room) {
                break;
            }
            data.extend_from_slice(block.get(..room).unwrap_or_default());
        }
        if let Want::Bytes(n) = want
            && let Ok(n) = usize::try_from(n)
            && data.len() > n
        {
            // The rest of the block stays in the pipe.
            let mut rest = VecDeque::from(data.split_off(n));
            rest.append(&mut self.stdin.buf);
            self.stdin.buf = rest;
        }
        data
    }

    /// The next piece of a script: a line, or what has arrived.
    async fn next_script_piece(
        &mut self,
        by_line: bool,
        io: &mut dyn Interaction,
    ) -> Option<Vec<u8>> {
        if !by_line {
            return self.next_block(io).await;
        }
        if self.stdin.kind == StdinKind::Terminal {
            return match io.read_input(Vec::new(), true).await {
                crate::engine::InputLine::Line(mut l) => {
                    l.push(b'\n');
                    Some(l)
                }
                _ => None,
            };
        }
        let (mut line, ended) = self.next_line(io).await?;
        if ended {
            line.push(b'\n');
        }
        Some(line)
    }

    /// A child shell reading its script from the input (`sh`, `sh -s -- a b`): each command
    /// runs as soon as it is complete, and commands read what follows it. With `through`,
    /// output goes to the session as it is produced; else it is the outcome's.
    pub(super) async fn stdin_script(
        &mut self,
        name: &str,
        argv: Vec<String>,
        args: Vec<String>,
        arg0: String,
        out: &mut Response,
        io: &mut dyn Interaction,
    ) -> Outcome {
        let mut o = Outcome::default();
        if self.depth >= self.ctx.limits.max_nesting {
            return self.nesting_refused("script");
        }
        let through = self.stdout_through;
        let by_line = self.stdin.kind == StdinKind::Terminal
            || self.d.option(name, "script_input").and_then(|v| v.as_str()) == Some("line");
        self.next_is_piped = self.stdin.kind != StdinKind::Terminal;
        let saved = self.enter_child_shell(args, Some(arg0), name);
        let mut sub = Response::default();
        if !through {
            self.capture += 1;
        }
        let mut pending = ScriptText::default();
        let mut hash = Sha256::new();
        let mut read = 0u64;
        loop {
            let target: &mut Response = if through { &mut *out } else { &mut sub };
            if through && self.flush_out(target, io).await {
                break;
            }
            let piece = self.next_script_piece(by_line, io).await;
            let eof = piece.is_none();
            // Input cut by a budget is not the end of the script: what is unfinished of it
            // is not run.
            if eof && self.exhausted() {
                break;
            }
            let mut new = 0;
            if let Some(p) = piece {
                if !self.hold(p.len()) {
                    break;
                }
                hash.update(&p);
                read = read.saturating_add(p.len() as u64);
                new = p.len();
                pending.push(&p);
            }
            if pending.text.is_empty() {
                break;
            }
            // A command still being received is not run, however long it gets: past what
            // can be held, the shell is killed.
            let end = if eof {
                pending.text.len()
            } else if pending.may_be_complete {
                pending.complete
            } else {
                0
            };
            if !eof && end == 0 {
                if pending.text.len() > self.ctx.limits.max_file_bytes {
                    self.ctx.meter.overrun();
                }
                if !self.ctx.meter.work(64 + new as u64) {
                    break;
                }
                self.ctx.meter.give_turn().await;
                continue;
            }
            if !self.ctx.meter.work(64 + end as u64) {
                break;
            }
            let src = pending.text.get(..end).unwrap_or_default();
            let mut program =
                syntax::parse_program(src, self.script_limits(), &self.parse_options());
            let unfinished = program.incomplete.filter(|_| !eof);
            pending.wait_for(unfinished, program.heredoc_eof.last());
            // The commands before an unfinished one run now.
            let run = if unfinished.is_none() {
                end
            } else if program.error.is_some() && program.rest > 0 {
                program.error = None;
                program.rest
            } else if program.error.is_none() && program.heredoc_line > 0 {
                let above = pending.text.get(..program.heredoc_line).unwrap_or_default();
                if !self.ctx.meter.work(above.len() as u64) {
                    break;
                }
                let opened = program.heredoc_line;
                program = syntax::parse_program(above, self.script_limits(), &self.parse_options());
                // Not when the here-document stands inside a command begun above it.
                if program.incomplete.is_some() || program.error.is_some() {
                    continue;
                }
                opened
            } else {
                continue;
            };
            let failed = program.error.is_some();
            self.report_heredoc_eof(&program.heredoc_eof, target);
            let src = pending.take(run);
            let target: &mut Response = if through { &mut *out } else { &mut sub };
            if let Some(e) = self.run_parsed(&program, &src, target, io).await {
                self.status = e.status;
                self.emit_out(target, &e.stdout);
                self.emit_err(target, &e.stderr);
            }
            let returned = self.flow == Flow::Return;
            self.flow = Flow::None;
            // A shell reading a script stops at a syntax error.
            if eof
                || failed
                || returned
                || self.logout
                || self.interrupted
                || self.budget == 0
                || self.exhausted()
            {
                break;
            }
        }
        if read > 0 {
            self.ctx.emit(ShellEvent::ExecutionAttempt {
                path: "-".into(),
                argv,
                sha256: Some(hex::encode(hash.finalize())),
                kind: "script".into(),
                detail: Some(name.to_owned()),
                outcome: "interpreted".into(),
            });
        }
        let target: &mut Response = if through { out } else { &mut sub };
        self.leave_child_shell(saved, target, io).await;
        if !through {
            self.capture -= 1;
            o.stdout = sub.stdout();
            o.stderr = sub.stderr();
            o.delay_ms = sub.total_delay_ms();
            self.note_cut(&sub);
        }
        o.status = self.status;
        o
    }
}
