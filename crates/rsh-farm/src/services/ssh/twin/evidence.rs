//! What a channel on a twin shows, turned into the events the emulator's command line gives,
//! so that the console, alerting and attribution read one kind of command whatever answered.
//! A secret typed at a prompt is a credential there, and here too: never a command.
//!
//! Nothing here is asynchronous: the notes pile up and the caller delivers them.

use rsh_base::{CapturedCredential, CapturedSecret};
use rsh_clishell::event::{ParsedCommand, ParsedLine};
use rsh_clishell::raw::RawText;
use rsh_clishell::shell::syntax::{self, Assign, ParseLimits, Redir, Script, Word};
use rsh_clishell::{EventRecord, ResponseSource, ShellEvent};
use rsh_proto_ssh::backend::ExitStatus;
use serde_json::{Map, Value, json};

use super::lines::{Line, LineLimits, LineReader};
use crate::services::ssh::telemetry::Note;

/// Words and commands of one line that are parsed for its event.
const PARSE: ParseLimits = ParseLimits {
    max_tokens: 4096,
    max_commands: 256,
};

/// Bounds of one channel's evidence.
#[derive(Clone, Copy, Debug)]
pub(super) struct EvidenceLimits {
    /// Most output kept with one command.
    pub output_bytes: usize,
    /// Most bytes of one command line.
    pub line_bytes: usize,
    /// Most command lines reported.
    pub commands: usize,
    /// Most typed bytes kept: the last ones.
    pub typed_bytes: usize,
    /// Work a terminal's reader starts with and can save up, and what each byte adds.
    pub reader_work: u64,
    pub reader_work_per_byte: u64,
}

/// Everything typed on a shell channel.
#[derive(Debug, Default)]
struct Typed {
    data: Vec<u8>,
    bytes: u64,
}

impl Typed {
    fn add(&mut self, data: &[u8], most: usize) {
        self.bytes = self
            .bytes
            .saturating_add(u64::try_from(data.len()).unwrap_or(u64::MAX));
        self.data.extend_from_slice(data);
        // Trimmed in steps, not at every byte.
        if self.data.len() > most.saturating_mul(2) {
            let cut = self.data.len().saturating_sub(most);
            self.data.drain(..cut);
        }
    }

    fn take(&mut self, most: usize) -> (Vec<u8>, u64) {
        let cut = self.data.len().saturating_sub(most);
        self.data.drain(..cut);
        (std::mem::take(&mut self.data), self.bytes)
    }
}

/// Command lines and what became of them.
struct Commands {
    channel: u32,
    decoy_id: String,
    session_id: String,
    seq: u64,
    /// Secrets reported; they count against the same bound as commands.
    secrets: u64,
    left_out: u64,
    limits: EvidenceLimits,
    notes: Vec<Note>,
    /// The account the twin was logged in to.
    account: String,
    /// Lines to come that a command reads as secrets (a shell without a terminal), and the
    /// command.
    asked: Option<(&'static str, u8)>,
}

/// The words the event gives for a line, from the shell's grammar.
fn parsed(line: &[u8]) -> ParsedLine {
    let (commands, error) = match syntax::parse(line, PARSE) {
        Ok(script) => (summary(&script), None),
        Err(e) => {
            // What does not parse is split at blanks.
            let words = String::from_utf8_lossy(line)
                .split_whitespace()
                .take(PARSE.max_tokens)
                .map(str::to_owned)
                .collect();
            let command = ParsedCommand {
                words,
                redirections: Vec::new(),
                then: String::new(),
            };
            (vec![command], Some(e.to_string()))
        }
    };
    ParsedLine::Shell { commands, error }
}

/// The simple commands of a script, those inside compound ones left in their source form.
fn summary(script: &Script) -> Vec<ParsedCommand> {
    let mut out = Vec::new();
    for (list, background) in &script.items {
        let pipelines = std::iter::once(&list.first).chain(list.rest.iter().map(|(_, p)| p));
        let after = list
            .rest
            .iter()
            .map(|(logic, _)| match logic {
                syntax::Logic::And => "&&",
                syntax::Logic::Or => "||",
            })
            .chain(std::iter::once(if *background { "&" } else { ";" }));
        for (pipeline, after) in pipelines.zip(after) {
            let last = pipeline.cmds.len().saturating_sub(1);
            for (i, command) in pipeline.cmds.iter().enumerate() {
                if out.len() >= PARSE.max_commands {
                    return out;
                }
                let mut words: Vec<String> = command.assigns.iter().map(Assign::display).collect();
                words.extend(command.words.iter().map(Word::display));
                out.push(ParsedCommand {
                    words,
                    redirections: command.redirs.iter().map(Redir::display).collect(),
                    then: if i < last { "|" } else { after }.to_owned(),
                });
            }
        }
    }
    out
}

/// One command line to report.
struct Report<'a> {
    line: &'a [u8],
    output: &'a [u8],
    output_truncated: bool,
    exit_code: Option<i64>,
    extra: Map<String, Value>,
}

impl Commands {
    fn record(&self, event: ShellEvent) -> Note {
        Note::Shell {
            channel: self.channel,
            record: Box::new(EventRecord {
                decoy_id: self.decoy_id.clone(),
                session_id: self.session_id.clone(),
                seq: self.seq,
                at_ms: 0,
                event,
            }),
        }
    }

    /// Whether another command or secret may be reported; else it is counted as left out.
    fn room(&mut self) -> bool {
        let reported = self.seq.saturating_add(self.secrets);
        let room = reported < u64::try_from(self.limits.commands).unwrap_or(u64::MAX);
        if !room {
            self.left_out = self.left_out.saturating_add(1);
        }
        room
    }

    /// A secret typed at `context`, a prompt or the command that reads it: a credential, as
    /// the emulator's command line reports one. Whether the machine took it is not known.
    fn secret(&mut self, context: &str, text: &[u8]) {
        if !self.room() {
            return;
        }
        self.secrets = self.secrets.saturating_add(1);
        let text = text.get(..self.limits.line_bytes).unwrap_or(text);
        let secret = match std::str::from_utf8(text) {
            Ok(password) => CapturedSecret::Plaintext {
                password: password.to_owned(),
            },
            Err(_) => CapturedSecret::PlaintextBytes {
                password: text.to_vec(),
            },
        };
        // Whose secret it is, only when the prompt says it (`[sudo] password for admin:`).
        let named = !self.account.is_empty() && context.contains(&self.account);
        self.notes.push(Note::TwinSecret {
            channel: self.channel,
            context: context.to_owned(),
            credential: Box::new(CapturedCredential {
                mechanism: "password".to_owned(),
                username: named.then(|| self.account.clone()),
                domain: None,
                workstation: None,
                secret,
            }),
        });
    }

    fn report(&mut self, report: Report<'_>) {
        if !self.room() {
            return;
        }
        let Report {
            line,
            output,
            output_truncated,
            exit_code,
            mut extra,
        } = report;
        let kept = line.get(..self.limits.line_bytes).unwrap_or(line);
        if kept.len() < line.len() {
            extra.insert("line_truncated".into(), json!(true));
        }
        let seq = self.seq;
        let parsed = parsed(kept);
        let command = self.record(ShellEvent::CommandLine {
            seq,
            raw: RawText::from_bytes(kept),
            parsed,
            context: String::new(),
        });
        self.notes.push(command);
        if !output.is_empty() {
            let answer = self.record(ShellEvent::Output {
                seq,
                chunk: 0,
                delay_ms: 0,
                source: ResponseSource::Real,
                stream: "stdout".into(),
                text: RawText::from_bytes(output),
            });
            self.notes.push(answer);
        }
        extra.insert("twin".into(), json!(true));
        if output_truncated {
            extra.insert("output_truncated".into(), json!(true));
        }
        self.notes.push(Note::CommandExtra {
            channel: self.channel,
            extra: Box::new(extra),
        });
        self.notes.push(Note::Flush {
            channel: self.channel,
            exit_code,
        });
        self.seq = self.seq.saturating_add(1);
    }

    /// A line read off the terminal.
    fn terminal_line(&mut self, line: &Line) {
        if let Some(prompt) = &line.secret {
            self.secret(prompt, &line.text);
            return;
        }
        let mut extra = Map::new();
        let read = if line.from_screen { "screen" } else { "typed" };
        extra.insert("read".into(), json!(read));
        if let Some(shown) = &line.shown {
            extra.insert("shown".into(), json!(String::from_utf8_lossy(shown)));
            extra.insert("disagrees".into(), json!(true));
        }
        if line.cut {
            extra.insert("line_truncated".into(), json!(true));
        }
        self.report(Report {
            line: &line.text,
            output: &line.output,
            output_truncated: line.output_cut,
            exit_code: None,
            extra,
        });
    }
}

enum Kind {
    Exec {
        command: Vec<u8>,
        output: Vec<u8>,
        output_truncated: bool,
        reported: bool,
    },
    Terminal {
        reader: Box<LineReader>,
        typed: Typed,
    },
    /// A shell without a terminal: each line of its input is a command.
    Lines {
        line: Vec<u8>,
        cut: bool,
        typed: Typed,
    },
}

/// One channel's evidence.
pub(super) struct Evidence {
    commands: Commands,
    kind: Kind,
}

impl std::fmt::Debug for Evidence {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Evidence")
            .field("channel", &self.commands.channel)
            .finish_non_exhaustive()
    }
}

/// Which channel the evidence is of.
#[derive(Clone, Debug)]
pub(super) struct Origin {
    pub channel: u32,
    pub decoy_id: String,
    pub session_id: String,
    /// The account on the twin.
    pub account: String,
}

impl Evidence {
    fn new(origin: Origin, limits: EvidenceLimits, kind: Kind) -> Self {
        Self {
            commands: Commands {
                channel: origin.channel,
                decoy_id: origin.decoy_id,
                session_id: origin.session_id,
                seq: 0,
                secrets: 0,
                left_out: 0,
                limits,
                notes: Vec::new(),
                account: origin.account,
                asked: None,
            },
            kind,
        }
    }

    /// An `exec` request.
    pub fn exec(origin: Origin, limits: EvidenceLimits, command: Vec<u8>) -> Self {
        let kind = Kind::Exec {
            command,
            output: Vec::new(),
            output_truncated: false,
            reported: false,
        };
        Self::new(origin, limits, kind)
    }

    /// A shell on a terminal of this size.
    pub fn terminal(origin: Origin, limits: EvidenceLimits, cols: u16, rows: u16) -> Self {
        let reader = LineReader::new(
            cols,
            rows,
            LineLimits {
                line_bytes: limits.line_bytes,
                output_bytes: limits.output_bytes,
                work: limits.reader_work,
                work_per_byte: limits.reader_work_per_byte,
            },
        );
        let kind = Kind::Terminal {
            reader: Box::new(reader),
            typed: Typed::default(),
        };
        Self::new(origin, limits, kind)
    }

    /// A shell without a terminal.
    pub fn lines(origin: Origin, limits: EvidenceLimits) -> Self {
        let kind = Kind::Lines {
            line: Vec::new(),
            cut: false,
            typed: Typed::default(),
        };
        Self::new(origin, limits, kind)
    }

    /// What the client sent.
    pub fn input(&mut self, data: &[u8]) {
        let limits = self.commands.limits;
        match &mut self.kind {
            Kind::Exec { .. } => {}
            Kind::Terminal { reader, typed } => {
                typed.add(data, limits.typed_bytes);
                reader.input(data);
                for line in reader.take() {
                    self.commands.terminal_line(&line);
                }
            }
            Kind::Lines { line, cut, typed } => {
                typed.add(data, limits.typed_bytes);
                for &b in data {
                    if b == b'\n' {
                        report_line(&mut self.commands, line, std::mem::take(cut));
                        line.clear();
                    } else if line.len() < limits.line_bytes {
                        line.push(b);
                    } else {
                        *cut = true;
                    }
                }
            }
        }
        self.stopped();
    }

    /// Says, once, that a terminal is no longer read.
    fn stopped(&mut self) {
        let Kind::Terminal { reader, .. } = &mut self.kind else {
            return;
        };
        if !reader.take_stopped() {
            return;
        }
        for line in reader.take() {
            self.commands.terminal_line(&line);
        }
        let detail = format!(
            "channel {}: the terminal asked for more work than its bytes allow ({} cells and \
             bytes touched); its command lines are no longer read, what is typed is still kept",
            self.commands.channel,
            reader.work_done()
        );
        self.commands.notes.push(Note::Anomaly {
            protocol: "service",
            code: "twin_line_reader_stopped".into(),
            detail,
        });
    }

    /// What the twin sent.
    pub fn output(&mut self, data: &[u8]) {
        let limits = self.commands.limits;
        match &mut self.kind {
            Kind::Exec {
                output,
                output_truncated,
                ..
            } => {
                let room = limits.output_bytes.saturating_sub(output.len());
                *output_truncated |= data.len() > room;
                output.extend_from_slice(data.get(..room).unwrap_or(data));
            }
            Kind::Terminal { reader, .. } => {
                reader.output(data);
                for line in reader.take() {
                    self.commands.terminal_line(&line);
                }
            }
            Kind::Lines { .. } => {}
        }
        self.stopped();
    }

    /// The terminal's new size.
    pub fn resize(&mut self, cols: u16, rows: u16) {
        if let Kind::Terminal { reader, .. } = &mut self.kind {
            reader.resize(cols, rows);
        }
        self.stopped();
    }

    /// Whether a command is read and not reported: [`Evidence::quiet`] would report it.
    pub fn has_open(&self) -> bool {
        matches!(&self.kind, Kind::Terminal { reader, .. } if reader.has_open())
    }

    /// The terminal has said nothing for a while: the command it answered is complete.
    pub fn quiet(&mut self) {
        if let Kind::Terminal { reader, .. } = &mut self.kind {
            for line in reader.quiet() {
                self.commands.terminal_line(&line);
            }
        }
    }

    /// The channel is over, ended by the twin with `status`, or `None` when it did not say.
    /// Everything left is reported; a second call adds nothing.
    pub fn finish(&mut self, status: Option<&ExitStatus>) {
        let limits = self.commands.limits;
        let typed = match &mut self.kind {
            Kind::Exec {
                command,
                output,
                output_truncated,
                reported,
            } => {
                if !std::mem::replace(reported, true) {
                    let mut extra = Map::new();
                    let exit_code = match status {
                        Some(ExitStatus::Code { code }) => Some(i64::from(*code)),
                        Some(ExitStatus::Signal { name, .. }) => {
                            extra.insert("exit_signal".into(), json!(name));
                            None
                        }
                        _ => None,
                    };
                    self.commands.report(Report {
                        line: command,
                        output,
                        output_truncated: *output_truncated,
                        exit_code,
                        extra,
                    });
                }
                None
            }
            Kind::Terminal { reader, typed } => {
                for line in reader.flush() {
                    self.commands.terminal_line(&line);
                }
                Some(typed.take(limits.typed_bytes))
            }
            Kind::Lines { line, cut, typed } => {
                // A last line without its end is still given to the shell.
                report_line(&mut self.commands, line, std::mem::take(cut));
                line.clear();
                Some(typed.take(limits.typed_bytes))
            }
        };
        if let Some((data, bytes)) = typed
            && !data.is_empty()
        {
            self.commands.notes.push(Note::TwinTyped {
                channel: self.commands.channel,
                data,
                bytes,
            });
        }
        let left_out = std::mem::take(&mut self.commands.left_out);
        if left_out > 0 {
            let channel = self.commands.channel;
            self.commands.notes.push(Note::Anomaly {
                protocol: "service",
                code: "twin_commands_not_reported".into(),
                detail: format!("channel {channel}: {left_out} command lines past the bound"),
            });
        }
    }

    /// The notes to deliver, in order.
    pub fn take(&mut self) -> Vec<Note> {
        std::mem::take(&mut self.commands.notes)
    }
}

/// The command of `line` that reads secrets from the lines that follow, without a terminal
/// to prompt on, and how many.
fn reads_secret(line: &[u8]) -> Option<(&'static str, u8)> {
    let text = String::from_utf8_lossy(line);
    let mut words = text.split_ascii_whitespace();
    match words.next()?.rsplit('/').next()? {
        "su" => Some(("su", 1)),
        "passwd" => Some(("passwd", 2)),
        "sudo" => {
            let mut takes_value = false;
            for word in words {
                match word.strip_prefix('-') {
                    Some(long) if long.starts_with('-') => {
                        if long == "-stdin" {
                            return Some(("sudo -S", 1));
                        }
                    }
                    Some(short) => {
                        if short.contains('S') {
                            return Some(("sudo -S", 1));
                        }
                        takes_value =
                            matches!(short, "p" | "u" | "g" | "C" | "h" | "r" | "t" | "U");
                    }
                    None if takes_value => takes_value = false,
                    // The command sudo runs: its options are its own.
                    None => break,
                }
            }
            None
        }
        _ => None,
    }
}

fn report_line(commands: &mut Commands, line: &[u8], cut: bool) {
    let line = line.strip_suffix(b"\r").unwrap_or(line);
    let asked = commands.asked.take();
    if let Some((what, more)) = asked {
        if more > 1 {
            commands.asked = Some((what, more.saturating_sub(1)));
        }
        if !line.is_empty() {
            commands.secret(what, line);
        }
        return;
    }
    if line.iter().all(u8::is_ascii_whitespace) {
        return;
    }
    commands.asked = reads_secret(line);
    let mut extra = Map::new();
    extra.insert("read".into(), json!("typed"));
    if cut {
        extra.insert("line_truncated".into(), json!(true));
    }
    commands.report(Report {
        line,
        output: &[],
        output_truncated: false,
        exit_code: None,
        extra,
    });
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    const LIMITS: EvidenceLimits = EvidenceLimits {
        output_bytes: 16,
        line_bytes: 32,
        commands: 3,
        typed_bytes: 24,
        reader_work: 8 << 20,
        reader_work_per_byte: 512,
    };

    fn origin() -> Origin {
        Origin {
            channel: 4,
            decoy_id: "dec".into(),
            session_id: "ses".into(),
            account: "admin".into(),
        }
    }

    /// The command events of the notes: line, output bytes, extra, exit code.
    fn commands(notes: &[Note]) -> Vec<(String, Vec<u8>, Value, Option<i64>)> {
        let mut out: Vec<(String, Vec<u8>, Value, Option<i64>)> = Vec::new();
        for note in notes {
            match note {
                Note::Shell { record, .. } => match &record.event {
                    ShellEvent::CommandLine { raw, .. } => {
                        out.push((raw.text.clone(), Vec::new(), Value::Null, None));
                    }
                    ShellEvent::Output { text, .. } => {
                        out.last_mut().unwrap().1 = text.to_bytes();
                    }
                    _ => {}
                },
                Note::CommandExtra { extra, .. } => {
                    out.last_mut().unwrap().2 = Value::Object((**extra).clone());
                }
                Note::Flush { exit_code, .. } => out.last_mut().unwrap().3 = *exit_code,
                _ => {}
            }
        }
        out
    }

    #[test]
    fn an_exec_is_one_command_with_its_code_and_a_bounded_answer() {
        let mut e = Evidence::exec(origin(), LIMITS, b"cat /etc/passwd | head".to_vec());
        e.output(b"0123456789");
        e.output(b"abcdefghij");
        e.finish(Some(&ExitStatus::Code { code: 3 }));
        e.finish(None);
        let got = commands(&e.take());
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].0, "cat /etc/passwd | head");
        assert_eq!(got[0].1, b"0123456789abcdef");
        assert_eq!(got[0].2["twin"], true);
        assert_eq!(got[0].2["output_truncated"], true);
        assert_eq!(got[0].3, Some(3));
    }

    #[test]
    fn a_shell_without_a_terminal_gives_one_command_a_line() {
        let mut e = Evidence::lines(origin(), LIMITS);
        e.input(b"id\n\nuname -a\r\nwho");
        e.input(b"ami\n");
        e.input(b"one too many\n");
        e.finish(None);
        let notes = e.take();
        let lines: Vec<String> = commands(&notes).into_iter().map(|c| c.0).collect();
        assert_eq!(lines, ["id", "uname -a", "whoami"]);
        let typed = notes.iter().find_map(|n| match n {
            Note::TwinTyped { data, bytes, .. } => Some((data.len(), *bytes)),
            _ => None,
        });
        assert_eq!(
            typed,
            Some((24, 34)),
            "the last of it, and how much there was"
        );
        assert!(notes.iter().any(|n| matches!(n,
            Note::Anomaly { code, .. } if code == "twin_commands_not_reported")));
    }

    #[test]
    fn a_terminal_no_longer_read_says_so_once_and_keeps_what_is_typed() {
        let limits = EvidenceLimits {
            reader_work: 4096,
            reader_work_per_byte: 1,
            ..LIMITS
        };
        let mut e = Evidence::terminal(origin(), limits, 80, 24);
        e.input(b"id\r");
        e.output(&b"\x1b[2J".repeat(64));
        e.input(b"whoami\r");
        e.output(b"root\r\n");
        e.finish(None);
        let notes = e.take();
        let said = |n: &&Note| matches!(n, Note::Anomaly { code, .. } if code == "twin_line_reader_stopped");
        assert_eq!(notes.iter().filter(said).count(), 1);
        assert!(commands(&notes).is_empty());
        assert!(notes.iter().any(|n| matches!(n,
            Note::TwinTyped { data, .. } if data == b"id\rwhoami\r")));
    }

    fn secrets(notes: &[Note]) -> Vec<(String, Option<String>, String)> {
        notes
            .iter()
            .filter_map(|n| match n {
                Note::TwinSecret {
                    context,
                    credential,
                    ..
                } => match &credential.secret {
                    CapturedSecret::Plaintext { password } => Some((
                        context.clone(),
                        credential.username.clone(),
                        password.clone(),
                    )),
                    _ => None,
                },
                _ => None,
            })
            .collect()
    }

    #[test]
    fn what_a_prompt_hid_is_a_credential_and_no_command() {
        let limits = EvidenceLimits {
            line_bytes: 256,
            output_bytes: 256,
            ..LIMITS
        };
        let mut e = Evidence::terminal(origin(), limits, 80, 24);
        e.output(b"$ ");
        e.input(b"sudo id\r");
        e.output(b"sudo id\r\n[sudo] password for admin: ");
        e.input(b"hunter2\r");
        e.output(b"\r\nuid=0\r\n$ ");
        e.finish(None);
        let notes = e.take();
        assert_eq!(
            secrets(&notes),
            [(
                "[sudo] password for admin:".into(),
                Some("admin".into()),
                "hunter2".into()
            )]
        );
        let lines: Vec<String> = commands(&notes).into_iter().map(|c| c.0).collect();
        assert_eq!(lines, ["sudo id"]);
    }

    #[test]
    fn a_shell_without_a_terminal_reads_a_password_after_sudo_s() {
        let limits = EvidenceLimits {
            line_bytes: 256,
            commands: 16,
            ..LIMITS
        };
        let mut e = Evidence::lines(origin(), limits);
        e.input(
            b"sudo -p '' -S id\nhunter2\nsu -\ntoor\npasswd\nnew1\nnew1\nsudo -u www -s\nwho\n",
        );
        e.finish(None);
        let notes = e.take();
        let lines: Vec<String> = commands(&notes).into_iter().map(|c| c.0).collect();
        assert_eq!(
            lines,
            [
                "sudo -p '' -S id",
                "su -",
                "passwd",
                "sudo -u www -s",
                "who"
            ]
        );
        let read: Vec<String> = secrets(&notes).into_iter().map(|s| s.2).collect();
        assert_eq!(read, ["hunter2", "toor", "new1", "new1"]);
    }

    #[test]
    fn a_line_that_does_not_parse_is_still_split() {
        let ParsedLine::Shell { commands, error } = parsed(b"echo 'open") else {
            unreachable!("a shell line");
        };
        assert_eq!(commands[0].words, ["echo", "'open"]);
        assert!(error.is_some());
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(128))]

        #[test]
        fn any_bytes_are_survived(
            chunks in proptest::collection::vec(
                (any::<bool>(), proptest::collection::vec(any::<u8>(), 0..64)), 0..24),
            kind in 0u8..3,
        ) {
            let mut e = match kind {
                0 => Evidence::exec(origin(), LIMITS, chunks.first().map(|c| c.1.clone()).unwrap_or_default()),
                1 => Evidence::terminal(origin(), LIMITS, 80, 24),
                _ => Evidence::lines(origin(), LIMITS),
            };
            for (input, data) in &chunks {
                if *input { e.input(data) } else { e.output(data) }
                if e.has_open() { e.quiet() }
            }
            e.finish(None);
            prop_assert!(commands(&e.take()).len() <= LIMITS.commands);
        }
    }
}
