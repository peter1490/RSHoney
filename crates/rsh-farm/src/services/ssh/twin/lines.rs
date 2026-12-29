//! The command lines of a shell on another machine, read off its terminal.
//!
//! The bytes the client types and the bytes the shell draws are followed together. For each
//! Enter, the line the shell had is read off the screen model when the cursor leaves it, so
//! that completion, history and editing are already resolved. What was typed is kept beside
//! it, and is what is reported when the screen cannot tell: the report says which of the two
//! it is, and whether the typing was echoed at all. A line that was not echoed, or that
//! answered a password prompt, is a secret and no command line.
//!
//! On the alternate screen (an editor, a pager, but also `tmux`, `screen`, or any program that
//! asks for it) there is no line to follow: a line entered there is reported as typed, and
//! marked so. Text typed into an editor appears that way too.
//!
//! How the start of a line is told from the prompt: the cursor's column when the first key
//! of the line was typed. A key typed before the shell drew its prompt (a paste of several
//! lines, typing while a command runs) has no such column; the line is then the one that
//! ends with what was typed, or what follows the last prompt seen.
//!
//! Both sides are hostile: the client types what it likes, and the twin, where the intruder
//! may be root, draws what it likes. What is remembered is bounded, and so is the work: each
//! byte earns a share of it, and a reader whose bytes ask for more than they earn stops.

use std::collections::VecDeque;

use vte::{Params, Parser, Perform};

use super::screen::{LogicalLine, Position, Screen};

/// Bounds of a reader.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct LineLimits {
    /// Most bytes of one line, typed or read.
    pub line_bytes: usize,
    /// Most output kept with one line.
    pub output_bytes: usize,
    /// Work the reader starts with, in cells and bytes touched, and the most it can save up.
    pub work: u64,
    /// What each byte typed or drawn adds to it.
    pub work_per_byte: u64,
}

/// One line the shell was given.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) struct Line {
    /// The line: as the screen showed it, or what was typed.
    pub text: Vec<u8>,
    /// Whether `text` was read off the terminal; else it is what was typed, editing keys
    /// left out.
    pub from_screen: bool,
    /// `false` when the terminal showed nothing of what was typed (a password prompt).
    pub echoed: bool,
    /// The bytes typed for the line, as they came.
    pub typed: Vec<u8>,
    /// The line or what was typed for it was longer than the bound.
    pub cut: bool,
    /// What the terminal showed afterwards, up to the next prompt.
    pub output: Vec<u8>,
    /// More was shown than is kept.
    pub output_cut: bool,
    /// `Some`: the terminal showed this where `text`, typed without any editing key, was
    /// echoed. The twin disagrees with what it was sent.
    pub shown: Option<Vec<u8>>,
    /// Entered while the alternate screen was shown: `text` is what was typed.
    pub alternate: bool,
    /// The line was longer than the screen: `text` is what the screen still showed of it,
    /// its start gone.
    pub start_missing: bool,
    /// `Some`: a secret, not a command: typed and not shown, or typed at a password prompt.
    /// The prompt, as far as the terminal showed one. It has no output: what follows belongs
    /// to the command that asked.
    pub secret: Option<String>,
}

#[derive(Clone, Debug)]
struct Anchor {
    at: Position,
    /// What stood before the cursor: the prompt.
    prompt: String,
    /// The shell had said it was not reading a line: the prompt is a program's, or that of
    /// a shell run by the shell.
    loose: bool,
}

#[derive(Clone, Debug, Default)]
struct Typing {
    typed: Vec<u8>,
    /// What the line holds if only printable keys and erasures were used.
    plain: Vec<u8>,
    /// A key that moves, recalls or completes was used: only the screen knows the line.
    edited: bool,
    cut: bool,
    anchor: Option<Anchor>,
    /// Started on the alternate screen.
    alternate: bool,
}

/// Where the typed bytes are inside an escape sequence.
#[derive(Clone, Debug, Default)]
enum KeyState {
    #[default]
    Ground,
    Escape,
    /// `ESC [` or `ESC O`, with the digits so far.
    Sequence(Vec<u8>),
}

/// Most lines waiting to be read off the terminal (typed ahead of the shell), and most
/// bytes held for them together. Past either, the oldest is given as typed.
const MAX_WAITING: usize = 32;
const MAX_WAITING_BYTES: usize = 64 * 1024;
/// Waiting lines, oldest first, that a line of the terminal is compared with.
const COMPARED: usize = 4;
/// Lines of output a line typed ahead waits through before it is given up.
const MAX_LEAVES: u32 = 4096;
/// Most characters of a prompt that are remembered: its end.
const MAX_PROMPT: usize = 256;
/// What a change of the terminal's size earns: about what its request takes on the wire.
const RESIZE_BYTES: u64 = 32;

struct Waiting {
    typing: Typing,
    /// What was typed as text, without the blanks that end it: compared at every line the
    /// terminal leaves, so made once.
    said: String,
    leaves: u32,
    /// The line ends in what was typed for it.
    breaks: usize,
    /// The rows read so far of a line with line ends in it, pasted whole.
    shown: Vec<String>,
    shown_bytes: usize,
}

/// What a waiting line holds.
fn held(typing: &Typing) -> usize {
    typing.typed.len().saturating_add(typing.plain.len())
}

/// The screen and what it is compared with.
struct Terminal {
    screen: Screen,
    waiting: VecDeque<Waiting>,
    /// The line read last, whose output is being collected.
    open: Option<Line>,
    done: Vec<Line>,
    /// The last prompt a first key was typed after.
    prompt: String,
    /// The shell has used bracketed paste (`?2004h`), and so says when it reads a line.
    announces: bool,
    reading: bool,
    limits: LineLimits,
    /// Bytes compared and copied since it was last asked; the screen counts its own.
    work: u64,
}

/// Follows one terminal.
pub(super) struct LineReader {
    parser: Parser,
    terminal: Terminal,
    current: Option<Typing>,
    key: KeyState,
    /// Between the client's paste markers: line ends are part of the line.
    pasting: bool,
    /// The last byte typed was a carriage return, so a line feed after it is part of it.
    after_return: bool,
    /// Calls to [`LineReader::input`] so far: what came in one of them came together.
    packet: u64,
    /// A command entered on the alternate screen reads a secret next: the packet it came in.
    asked_in: Option<u64>,
    /// The work that may still be done.
    budget: u64,
    /// All the work done.
    done_work: u64,
    state: State,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum State {
    #[default]
    Reading,
    /// Out of work: nothing is read any more.
    Stopped,
    /// Stopped, and the caller has been told.
    Told,
}

impl std::fmt::Debug for LineReader {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LineReader").finish_non_exhaustive()
    }
}

/// Whether the terminal's line is what was typed, after a prompt or by itself.
fn shows(whole: &str, typed: &str) -> bool {
    let typed = typed.trim_end();
    let Some(before) = whole.strip_suffix(typed) else {
        return false;
    };
    !typed.is_empty()
        && (before.is_empty()
            || before.ends_with(['$', '#', '>', ':', '?'])
            || before.ends_with(' '))
}

impl Terminal {
    fn touch(&mut self, bytes: usize) {
        self.work = self
            .work
            .saturating_add(u64::try_from(bytes).unwrap_or(u64::MAX));
    }

    fn leave(&mut self, line: &LogicalLine) {
        let most = self.limits.line_bytes;
        self.touch(line.text.len());
        if let Some(w) = self.waiting.front_mut()
            && !w.shown.is_empty()
        {
            w.shown_bytes = w.shown_bytes.saturating_add(line.text.len());
            w.shown.push(line.text.clone());
            // More rows than a line may be long are not worth joining.
            let whole = w.shown.len() > w.breaks || w.shown_bytes > most;
            if whole && let Some(w) = self.waiting.pop_front() {
                let text = w.shown.join("\n").trim_end().to_owned();
                self.touch(text.len().saturating_add(w.said.len()));
                let same = (text.lines().map(str::trim_end)).eq(w.said.lines().map(str::trim_end));
                if same || w.typing.edited {
                    self.finish(w.typing, text.into_bytes(), true, true, None);
                } else {
                    let typed = w.typing.plain.clone();
                    self.finish(w.typing, typed, false, true, Some(text));
                }
            }
            return;
        }
        // A password asked of a line typed ahead (in one packet with its command): the row
        // that is left is the prompt, and what was typed for it was not shown.
        if self.waiting.front().is_some_and(|w| {
            w.typing.anchor.is_none() && !w.said.is_empty() && !shows(&line.text, &w.said)
        }) && asks_secret(&line.text)
            && let Some(w) = self.waiting.pop_front()
        {
            self.secret(w.typing, line.text.clone());
            return;
        }
        // The first line waiting that this line of the terminal can be.
        self.touch(line.text.len().saturating_mul(COMPARED));
        let waiting = self.waiting.iter().take(COMPARED).enumerate();
        let found = waiting.into_iter().find_map(|(at, w)| {
            let typing = &w.typing;
            let from_prompt = typing.anchor.as_ref().and_then(|a| {
                line.text_from(a.at.row, a.at.col).or_else(|| {
                    // The line was drawn again elsewhere (a listing, a cleared screen).
                    line.text
                        .strip_prefix(&a.prompt)
                        .filter(|_| !a.prompt.is_empty())
                        .map(str::to_owned)
                })
            });
            if typing.anchor.is_some() && at == 0 {
                return Some((at, from_prompt));
            }
            if !typing.edited && shows(&line.text, &w.said) {
                return Some((at, from_prompt));
            }
            if typing.edited && !self.prompt.is_empty() {
                return line
                    .text
                    .strip_prefix(&self.prompt)
                    .map(|rest| (at, Some(rest.to_owned())));
            }
            None
        });
        let Some((at, shown)) = found else {
            if let Some(w) = self.waiting.front_mut() {
                w.leaves = w.leaves.saturating_add(1);
                if w.leaves > MAX_LEAVES
                    && let Some(w) = self.waiting.pop_front()
                {
                    self.finish_typed(w.typing);
                }
            }
            return;
        };
        // Those typed before it never showed.
        for _ in 0..at {
            if let Some(w) = self.waiting.pop_front() {
                self.finish_typed(w.typing);
            }
        }
        let Some(mut w) = self.waiting.pop_front() else {
            return;
        };
        // A shell redraws a pasted line of several rows: the rows below follow.
        if w.breaks > 0
            && let Some(first) = &shown
        {
            w.shown_bytes = first.len();
            w.shown.push(first.clone());
            self.waiting.push_front(w);
            return;
        }
        self.decide(w.typing, &w.said, line, shown);
    }

    /// The line `typing` was for, from what the terminal shows.
    fn decide(&mut self, typing: Typing, said: &str, whole: &LogicalLine, shown: Option<String>) {
        let shown = shown.map(|s| s.trim_end().to_owned());
        let simple = !typing.edited;
        let loose = typing.anchor.as_ref().is_some_and(|a| a.loose);
        let mut other = None;
        let mut start_missing = false;
        let (text, from_screen, echoed) = if simple && said.is_empty() {
            return;
        } else if simple && shows(&whole.text, said) {
            (typing.plain.clone(), true, true)
        } else if simple {
            // No key moved or completed anything: what was typed is the line, whatever the
            // terminal (which the twin draws) has there.
            let program = typing.anchor.as_ref().is_some_and(|a| asks(&a.prompt));
            let echoed = match shown {
                None => true,
                // Where a program ran: echoed, with what it wrote after.
                Some(s) if loose && s.starts_with(said) => true,
                // Nothing, or a program's answer where its question stood.
                Some(s) if s.is_empty() || program => false,
                Some(s) => {
                    other = (!typing.cut).then_some(s);
                    true
                }
            };
            (typing.plain.clone(), false, echoed)
        } else {
            match shown {
                Some(s) if !s.is_empty() => (s.into_bytes(), true, true),
                Some(_) if said.is_empty() => return,
                Some(_) => (typing.plain.clone(), false, false),
                // A line recalled from history that is longer than the screen: where it
                // began has scrolled away. What is still shown is what is known of it.
                None if typing.plain.is_empty() && !whole.text.is_empty() => {
                    start_missing = true;
                    (whole.text.clone().into_bytes(), true, true)
                }
                None => (typing.plain.clone(), false, true),
            }
        };
        self.finish(typing, text, from_screen, echoed, other);
        if start_missing && let Some(line) = &mut self.open {
            line.start_missing = true;
        }
    }

    /// A line the terminal never showed.
    fn finish_typed(&mut self, typing: Typing) {
        if typing.plain.iter().all(u8::is_ascii_whitespace) {
            return;
        }
        let text = typing.plain.clone();
        self.finish(typing, text, false, true, None);
    }

    /// A line that was not shown, or that answered a password prompt: no command line. The
    /// command that asked for it stays open, as what follows is its output.
    fn secret(&mut self, typing: Typing, prompt: String) {
        if typing.plain.is_empty() {
            return;
        }
        self.done.push(Line {
            text: typing.plain,
            typed: typing.typed,
            cut: typing.cut,
            secret: Some(prompt_end(prompt.trim().to_owned())),
            ..Line::default()
        });
    }

    fn finish(
        &mut self,
        typing: Typing,
        mut text: Vec<u8>,
        from_screen: bool,
        echoed: bool,
        other: Option<String>,
    ) {
        let prompt = typing.anchor.as_ref().map(|a| a.prompt.as_str());
        if !echoed || prompt.is_some_and(asks_secret) {
            let prompt = prompt.unwrap_or_default().to_owned();
            self.secret(typing, prompt);
            return;
        }
        self.close();
        let mut cut = typing.cut;
        if text.len() > self.limits.line_bytes {
            text.truncate(self.limits.line_bytes);
            cut = true;
        }
        self.open = Some(Line {
            text,
            from_screen,
            echoed,
            typed: typing.typed,
            cut,
            shown: other.map(|s| {
                let mut shown = s.into_bytes();
                shown.truncate(self.limits.line_bytes);
                shown
            }),
            ..Line::default()
        });
    }

    /// No more output belongs to the line read last.
    fn close(&mut self) {
        // A shell that does not say when it reads a line leaves its next prompt at the end
        // of what it showed.
        self.close_at(!self.announces);
    }

    fn close_at(&mut self, prompt_shown: bool) {
        if let Some(mut line) = self.open.take() {
            self.touch(line.output.len());
            if prompt_shown {
                strip_prompt(&mut line.output, self.prompt.as_bytes());
            }
            // What bash says as it starts to run a line is not the line's output.
            if line.output.starts_with(RUNS) {
                line.output.drain(..RUNS.len());
            }
            self.done.push(line);
        }
    }

    fn output(&mut self, byte: u8) {
        let room = self.limits.output_bytes;
        if let Some(line) = &mut self.open {
            if line.output.len() < room {
                line.output.push(byte);
            } else {
                line.output_cut = true;
            }
        }
    }

    /// Runs a movement of the cursor, reading the line it leaves.
    fn moving(&mut self, movement: impl FnOnce(&mut Screen)) {
        if self.waiting.is_empty() || self.screen.alternate() {
            movement(&mut self.screen);
            return;
        }
        let before = self.screen.logical_line();
        let (row, scrolled) = (self.screen.cursor_row(), self.screen.scrolled());
        movement(&mut self.screen);
        let after = self.screen.cursor();
        let down = self.screen.cursor_row() > row || self.screen.scrolled() > scrolled;
        if down && !before.rows.contains(&after.row) {
            self.leave(&before);
        }
    }

    /// The end of an announced line: the prompt that follows is not the line's output.
    fn prompt_begins(&mut self) {
        if let Some(line) = &mut self.open {
            let searched = line.output.len();
            if let Some(at) = find_last(&line.output, b"\x1b[?2004h") {
                line.output.truncate(at);
            }
            self.touch(searched);
            self.close();
        }
    }

    /// A line that waited too long to be read: it is given as typed, with no output, and
    /// none is taken from the line being collected for it.
    fn give_up(&mut self, typing: Typing) {
        self.close();
        self.finish_typed(typing);
        self.close_at(false);
    }
}

/// Bracketed paste off, as readline writes it when a line has been entered.
const RUNS: &[u8] = b"\x1b[?2004l\r";

/// Whether what stands before the cursor asks for a secret: a colon after a word for one. Only
/// used where the screen cannot tell by itself that nothing was echoed.
fn asks_secret(prompt: &str) -> bool {
    const WORDS: [&str; 7] = [
        "password",
        "passphrase",
        "passcode",
        "verification code",
        "mot de passe",
        "passwort",
        "contrase",
    ];
    let Some(before) = prompt.trim_end().strip_suffix(':') else {
        return false;
    };
    let from = (before.char_indices().rev().nth(MAX_PROMPT)).map_or(0, |(at, _)| at);
    let before = before.get(from..).unwrap_or(before).to_lowercase();
    WORDS.iter().any(|w| before.contains(w))
}

/// The command of `line` that reads secrets from the lines that follow, without a terminal
/// to prompt on, and how many.
pub(super) fn reads_secret(line: &[u8]) -> Option<(&'static str, u8)> {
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

/// Whether what stands before the cursor is a program's question.
fn asks(prompt: &str) -> bool {
    prompt.trim_end().ends_with([':', '?', ']'])
}

/// Whether what stands before the cursor looks like a shell's prompt.
fn shell_prompt(prompt: &str) -> bool {
    prompt.trim_end().ends_with(['$', '#', '>', '%'])
}

fn find_last(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() {
        return None;
    }
    haystack.windows(needle.len()).rposition(|w| w == needle)
}

/// Cuts a prompt that ends `output`, with the blank after it.
fn strip_prompt(output: &mut Vec<u8>, prompt: &[u8]) {
    // Only a prompt at the very end counts, with at most two bytes after it.
    let from = output.len().saturating_sub(prompt.len().saturating_add(2));
    if let Some(found) = output.get(from..).and_then(|end| find_last(end, prompt)) {
        output.truncate(from.saturating_add(found));
    }
}

/// The last [`MAX_PROMPT`] characters.
fn prompt_end(text: String) -> String {
    match text.char_indices().rev().nth(MAX_PROMPT.saturating_sub(1)) {
        Some((at, _)) if at > 0 => text.get(at..).unwrap_or_default().to_owned(),
        _ => text,
    }
}

/// The first value of the parameter at `index`, or `default` when it is absent or zero.
fn param(params: &Params, index: usize, default: u16) -> u16 {
    params
        .iter()
        .nth(index)
        .and_then(|p| p.first().copied())
        .filter(|n| *n != 0)
        .unwrap_or(default)
}

impl Perform for Terminal {
    fn print(&mut self, c: char) {
        // Autowrap stays within the logical line.
        self.screen.print(c);
    }

    fn execute(&mut self, byte: u8) {
        match byte {
            0x08 => self.screen.backspace(),
            0x09 => self.screen.tab(),
            0x0a..=0x0c => self.moving(Screen::line_feed),
            0x0d => self.screen.carriage_return(),
            _ => {}
        }
    }

    fn csi_dispatch(&mut self, params: &Params, intermediates: &[u8], ignore: bool, action: char) {
        if ignore {
            return;
        }
        let n = param(params, 0, 1);
        match (intermediates, action) {
            ([], 'A') => self.screen.up(n),
            ([], 'B' | 'e') => self.moving(|s| s.down(n)),
            ([], 'C' | 'a') => self.screen.right(n),
            ([], 'D') => self.screen.left(n),
            ([], 'E') => self.moving(|s| {
                s.down(n);
                s.carriage_return();
            }),
            ([], 'F') => {
                self.screen.up(n);
                self.screen.carriage_return();
            }
            ([], 'G' | '`') => self.screen.column(n),
            ([], 'd') => self.moving(|s| s.line(n)),
            ([], 'H' | 'f') => {
                let column = param(params, 1, 1);
                self.moving(|s| {
                    s.line(n);
                    s.column(column);
                });
            }
            ([], 'J') => {
                let mode = param(params, 0, 0);
                if self.screen.erase_display(mode) {
                    // The lines that stood where lines were typed are gone.
                    if let Some(w) = self.waiting.front_mut()
                        && let Some(a) = &mut w.typing.anchor
                    {
                        a.at.row = 0;
                    }
                }
            }
            ([], 'K') => self.screen.erase_line(param(params, 0, 0)),
            ([], '@') => self.screen.insert_chars(n),
            ([], 'P') => self.screen.delete_chars(n),
            ([], 'X') => self.screen.erase_chars(n),
            ([], 'L') => self.screen.insert_lines(n),
            ([], 'M') => self.screen.delete_lines(n),
            ([], 'S') => self.screen.pan_up(n),
            ([], 'T') => self.screen.pan_down(n),
            ([], 'b') => self.screen.repeat(n),
            ([], 'r') => {
                let top = param(params, 0, 1);
                let bottom = param(params, 1, 0);
                self.screen.region(top, bottom);
            }
            ([], 's') => self.screen.save(),
            ([], 'u') => self.screen.restore(),
            ([b'?'], 'h' | 'l') => {
                let on = action == 'h';
                for mode in params.iter().filter_map(|p| p.first().copied()) {
                    match mode {
                        47 | 1047 | 1049 => {
                            if on {
                                self.close();
                                self.waiting.clear();
                            }
                            self.screen.show_alternate(on);
                        }
                        2004 => {
                            self.announces = true;
                            self.reading = on;
                            if on {
                                self.prompt_begins();
                            }
                        }
                        _ => {}
                    }
                }
            }
            _ => {}
        }
    }

    fn esc_dispatch(&mut self, intermediates: &[u8], ignore: bool, byte: u8) {
        if ignore || !intermediates.is_empty() {
            return;
        }
        match byte {
            b'D' => self.moving(Screen::line_feed),
            b'E' => self.moving(|s| {
                s.carriage_return();
                s.line_feed();
            }),
            b'M' => self.screen.reverse_line_feed(),
            b'7' => self.screen.save(),
            b'8' => self.screen.restore(),
            b'c' => self.screen.reset(),
            _ => {}
        }
    }
}

/// The size a line editor takes a terminal to have. One that says it has none (`ssh -tt`
/// without a terminal of its own asks for 0x0) is taken for 80 by 24.
fn size(cols: u16, rows: u16) -> (u16, u16) {
    let or = |n: u16, default| if n == 0 { default } else { n };
    (or(cols, 80), or(rows, 24))
}

impl LineReader {
    pub fn new(cols: u16, rows: u16, limits: LineLimits) -> Self {
        let (cols, rows) = size(cols, rows);
        Self {
            parser: Parser::new(),
            terminal: Terminal {
                screen: Screen::new(cols, rows),
                waiting: VecDeque::new(),
                open: None,
                done: Vec::new(),
                prompt: String::new(),
                announces: false,
                reading: false,
                limits,
                work: 0,
            },
            current: None,
            key: KeyState::Ground,
            pasting: false,
            after_return: false,
            packet: 0,
            asked_in: None,
            budget: limits.work,
            done_work: 0,
            state: State::Reading,
        }
    }

    /// Adds what `bytes` typed or drawn earn.
    fn earn(&mut self, bytes: u64) {
        let limits = self.terminal.limits;
        self.budget = self
            .budget
            .saturating_add(bytes.saturating_mul(limits.work_per_byte))
            .min(limits.work);
    }

    /// Takes what was just done off the budget; `false` when there is not that much.
    fn charge(&mut self) -> bool {
        let work = self
            .terminal
            .screen
            .take_work()
            .saturating_add(std::mem::take(&mut self.terminal.work));
        self.done_work = self.done_work.saturating_add(work);
        match self.budget.checked_sub(work) {
            Some(left) => {
                self.budget = left;
                true
            }
            None => {
                self.stop();
                false
            }
        }
    }

    /// Nothing more is read. The line being collected is kept as it is; those not yet read
    /// are only in the typed bytes, which the caller keeps.
    fn stop(&mut self) {
        self.budget = 0;
        self.current = None;
        self.terminal.waiting.clear();
        self.terminal.close_at(false);
        self.state = State::Stopped;
    }

    /// All the work done so far, in cells and bytes touched.
    pub fn work_done(&self) -> u64 {
        self.done_work
    }

    /// Whether the reader has stopped since the last call.
    pub fn take_stopped(&mut self) -> bool {
        let stopped = self.state == State::Stopped;
        if stopped {
            self.state = State::Told;
        }
        stopped
    }

    pub fn resize(&mut self, cols: u16, rows: u16) {
        if self.state != State::Reading {
            return;
        }
        let (cols, rows) = size(cols, rows);
        self.earn(RESIZE_BYTES);
        self.terminal.screen.resize(cols, rows);
        self.charge();
    }

    /// What the terminal is sent by the shell.
    pub fn output(&mut self, bytes: &[u8]) {
        for byte in bytes {
            if self.state != State::Reading {
                return;
            }
            self.earn(1);
            // The byte that ends a line is not its output; a byte of the sequence that
            // starts the next prompt is, until the sequence is whole.
            let before = self.terminal.open.as_ref().map(|l| l.output.len());
            if before.is_some() {
                self.terminal.output(*byte);
            }
            let alternate = self.terminal.screen.alternate();
            self.parser
                .advance(&mut self.terminal, std::slice::from_ref(byte));
            if alternate && !self.terminal.screen.alternate() {
                self.left_alternate();
            }
            self.charge();
        }
    }

    /// Starts the line the next key belongs to.
    fn start(&mut self) -> &mut Typing {
        if self.current.is_none() {
            let terminal = &mut self.terminal;
            if terminal.screen.alternate() {
                // Only what stands before the cursor matters here: a password prompt.
                let at = terminal.screen.cursor();
                let line = terminal.screen.logical_line();
                let prompt = prompt_end(line.text_to(at.row, at.col).unwrap_or_default());
                return self.current.insert(Typing {
                    anchor: Some(Anchor {
                        at,
                        prompt,
                        loose: false,
                    }),
                    alternate: true,
                    ..Typing::default()
                });
            }
            // A line typed behind one not yet read has no place on the screen yet.
            let ahead = !terminal.waiting.is_empty();
            let loose = terminal.announces && !terminal.reading;
            let at = terminal.screen.cursor();
            let line = terminal.screen.logical_line();
            let anchor = (!ahead && at.col > 0).then(|| Anchor {
                at,
                prompt: prompt_end(line.text_to(at.row, at.col).unwrap_or_default()),
                loose,
            });
            if let Some(a) = &anchor {
                let shell = shell_prompt(&a.prompt);
                if shell || (!loose && !asks_secret(&a.prompt)) {
                    terminal.prompt.clone_from(&a.prompt);
                }
                // What the previous line showed ends where the new one is typed, unless it
                // is a program that asks: its command still runs.
                if (!terminal.announces && !asks(&a.prompt)) || (loose && shell) {
                    terminal.close_at(true);
                }
            }
            self.current = Some(Typing {
                anchor,
                ..Typing::default()
            });
        }
        self.current.get_or_insert_with(Typing::default)
    }

    /// Records a key of the current line. `plain`: the character it adds, if it adds one.
    fn key(&mut self, bytes: &[u8], plain: Option<u8>, edits: bool) {
        let most = self.terminal.limits.line_bytes;
        let typing = self.start();
        if typing.typed.len().saturating_add(bytes.len()) <= most {
            typing.typed.extend_from_slice(bytes);
        } else {
            typing.cut = true;
        }
        if let Some(b) = plain {
            if typing.plain.len() < most {
                typing.plain.push(b);
            } else {
                typing.cut = true;
            }
        }
        typing.edited |= edits;
    }

    /// A line entered on the alternate screen: it is what was typed.
    fn entered_alternate(&mut self, typing: Typing) {
        let said = String::from_utf8_lossy(&typing.plain).trim_end().to_owned();
        let asked = self.asked_in.take();
        if said.is_empty() {
            return;
        }
        let prompt = (typing.anchor.as_ref()).map_or("", |a| a.prompt.as_str());
        // A password prompt on the screen, or the line after `sudo -S` or `su` in one
        // packet: the prompt is not drawn yet.
        if asks_secret(prompt) || asked == Some(self.packet) {
            let prompt = prompt.to_owned();
            self.terminal.secret(typing, prompt);
            return;
        }
        self.asked_in = reads_secret(said.as_bytes()).map(|_| self.packet);
        self.terminal.done.push(Line {
            text: typing.plain,
            echoed: true,
            typed: typing.typed,
            cut: typing.cut,
            alternate: true,
            ..Line::default()
        });
    }

    /// The alternate screen is gone. What was typed there and not entered is left behind,
    /// but for a line long enough to be more than the keys that quit a pager.
    fn left_alternate(&mut self) {
        if let Some(typing) = self.current.take_if(|t| t.alternate)
            && typing.plain.len() > 2
        {
            self.entered_alternate(typing);
        }
    }

    fn enter(&mut self) {
        if self.terminal.screen.alternate() {
            if let Some(typing) = self.current.take() {
                self.entered_alternate(typing);
            }
            return;
        }
        let typing = match self.current.take() {
            Some(t) => t,
            None => {
                self.start();
                let t = self.current.take().unwrap_or_default();
                // An empty line at a prompt is still one the cursor will leave.
                if t.anchor.is_none() {
                    return;
                }
                t
            }
        };
        let terminal = &mut self.terminal;
        let mut bytes: usize = terminal.waiting.iter().map(|w| held(&w.typing)).sum();
        while terminal.waiting.len() >= MAX_WAITING
            || bytes.saturating_add(held(&typing)) > MAX_WAITING_BYTES
        {
            let Some(w) = terminal.waiting.pop_front() else {
                break;
            };
            bytes = bytes.saturating_sub(held(&w.typing));
            terminal.give_up(w.typing);
        }
        let breaks = typing.plain.iter().filter(|b| **b == b'\n').count();
        let said = String::from_utf8_lossy(&typing.plain).trim_end().to_owned();
        terminal.touch(said.len());
        terminal.waiting.push_back(Waiting {
            typing,
            said,
            leaves: 0,
            breaks,
            shown: Vec::new(),
            shown_bytes: 0,
        });
    }

    /// What the client typed, on its way to the shell.
    pub fn input(&mut self, bytes: &[u8]) {
        if self.state != State::Reading {
            return;
        }
        self.packet = self.packet.saturating_add(1);
        for &b in bytes {
            // What the byte before did is paid for first.
            if !self.charge() {
                return;
            }
            self.earn(1);
            let after_return = std::mem::replace(&mut self.after_return, false);
            match std::mem::take(&mut self.key) {
                KeyState::Ground => match b {
                    0x1b => self.key = KeyState::Escape,
                    b'\r' | b'\n' if self.pasting => {
                        self.key(&[b], Some(b'\n'), false);
                    }
                    b'\r' => {
                        self.after_return = true;
                        self.enter();
                    }
                    b'\n' if after_return => {}
                    b'\n' => self.enter(),
                    // Interrupted: the line is gone.
                    0x03 => {
                        self.current = None;
                        self.terminal.waiting.clear();
                    }
                    0x7f | 0x08 => {
                        if let Some(t) = &mut self.current {
                            pop_char(&mut t.plain);
                            t.typed.push(b);
                            t.typed.truncate(self.terminal.limits.line_bytes);
                        }
                    }
                    // Kill the line.
                    0x15 => {
                        if let Some(t) = &mut self.current {
                            t.plain.clear();
                            t.typed.push(b);
                            t.typed.truncate(self.terminal.limits.line_bytes);
                        }
                    }
                    // End of input on an empty line is not part of one.
                    0x04 if self.current.as_ref().is_none_or(|t| t.plain.is_empty()) => {}
                    // Clear the screen: the line stays.
                    0x0c => self.key(&[b], None, true),
                    0x00..=0x1f => self.key(&[b], None, true),
                    _ => self.key(&[b], Some(b), false),
                },
                KeyState::Escape => match b {
                    b'[' | b'O' => self.key = KeyState::Sequence(vec![b]),
                    // A meta key.
                    _ => self.key(&[0x1b, b], None, true),
                },
                KeyState::Sequence(mut seq) => {
                    if seq.len() < 32 {
                        seq.push(b);
                    }
                    // Ended by a byte of 0x40..=0x7e.
                    if !(0x40..=0x7e).contains(&b) && seq.len() < 32 {
                        self.key = KeyState::Sequence(seq);
                        continue;
                    }
                    match seq.get(1..) {
                        Some(b"200~") => self.pasting = true,
                        Some(b"201~") => self.pasting = false,
                        // Answers of a terminal to the program, not keys.
                        Some(rest) if rest.ends_with(b"R") || rest.ends_with(b"c") => {}
                        Some(b"I" | b"O") => {}
                        _ => {
                            let mut key = vec![0x1b];
                            key.extend_from_slice(&seq);
                            self.key(&key, None, true);
                        }
                    }
                }
            }
        }
        self.charge();
    }

    /// The lines whose output is complete.
    pub fn take(&mut self) -> Vec<Line> {
        std::mem::take(&mut self.terminal.done)
    }

    /// Whether a line is read whose output is still being collected.
    pub fn has_open(&self) -> bool {
        self.terminal.open.is_some()
    }

    /// The terminal has been quiet: the output of the line read last is complete. Lines
    /// typed behind it stay: they show when the shell gets to them.
    pub fn quiet(&mut self) -> Vec<Line> {
        self.terminal.close();
        self.take()
    }

    /// Everything is complete, and what never showed is given as typed.
    fn settle(&mut self) -> Vec<Line> {
        while let Some(w) = self.terminal.waiting.pop_front() {
            self.terminal.finish_typed(w.typing);
        }
        self.terminal.close();
        self.take()
    }

    /// The channel is over: a line typed and not entered was never run, and is left out.
    pub fn flush(&mut self) -> Vec<Line> {
        self.current = None;
        self.settle()
    }
}

/// Removes the last character of UTF-8 text (or the last byte of anything else).
fn pop_char(bytes: &mut Vec<u8>) {
    while let Some(b) = bytes.pop() {
        if b & 0xc0 != 0x80 {
            break;
        }
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    const LIMITS: LineLimits = LineLimits {
        line_bytes: 4096,
        output_bytes: 4096,
        work: 8 << 20,
        work_per_byte: 512,
    };

    fn reader() -> LineReader {
        LineReader::new(80, 24, LIMITS)
    }

    fn text(lines: &[Line]) -> Vec<String> {
        lines
            .iter()
            .map(|l| String::from_utf8_lossy(&l.text).into_owned())
            .collect()
    }

    /// A shell that echoes each key and answers Enter with `after` and a prompt.
    fn typed(r: &mut LineReader, line: &str, after: &str) {
        for b in line.bytes() {
            r.input(&[b]);
            r.output(&[b]);
        }
        r.input(b"\r");
        r.output(b"\r\n");
        r.output(after.as_bytes());
        r.output(b"$ ");
    }

    /// Plays a session recorded from OpenSSH and a real shell (PROVENANCE.md) as the
    /// bridge sees it.
    fn replay(session: &str) -> Vec<Line> {
        #[derive(serde::Deserialize)]
        struct Session {
            cols: u16,
            rows: u16,
            events: Vec<(String, String)>,
        }
        let session: Session = serde_json::from_str(session).unwrap();
        let mut r = LineReader::new(session.cols, session.rows, LIMITS);
        let mut lines = Vec::new();
        for (way, text) in &session.events {
            // Bytes, written as Latin-1.
            let bytes: Vec<u8> = text.chars().filter_map(|c| u8::try_from(c).ok()).collect();
            if way == "i" {
                r.input(&bytes);
            } else {
                r.output(&bytes);
            }
            lines.extend(r.take());
        }
        lines.extend(r.flush());
        lines
    }

    macro_rules! session {
        ($name:literal) => {
            replay(include_str!(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/tests/fixtures/twin/sessions/",
                $name,
                ".json"
            )))
        };
    }

    /// The lines of a captured session that were read off the screen, all of them.
    fn read(lines: &[Line]) -> Vec<String> {
        assert!(
            lines.iter().all(|l| l.from_screen && l.echoed && !l.cut),
            "{lines:?}"
        );
        text(lines)
    }

    /// The output of the first line that reads `line`.
    fn output_of(lines: &[Line], line: &str) -> String {
        lines
            .iter()
            .find(|l| l.text == line.as_bytes())
            .map(|l| String::from_utf8_lossy(&l.output).into_owned())
            .unwrap_or_else(|| panic!("no line {line:?}"))
    }

    #[test]
    fn a_captured_bash_session_is_read() {
        let lines = session!("bash-basics");
        assert_eq!(
            read(&lines),
            [
                "id",
                "pwd",
                "echo \"hello  world\"",
                "uname -s -m",
                "false; echo $?",
                "exit"
            ]
        );
        assert_eq!(output_of(&lines, "pwd"), "/home/admin\r\n");
        assert_eq!(output_of(&lines, "false; echo $?"), "1\r\n");
    }

    #[test]
    fn captured_completion_history_and_editing_are_read_as_bash_had_them() {
        let lines = session!("bash-completion-history");
        assert_eq!(
            read(&lines),
            [
                // Completed with Tab, then recalled from the history.
                "cat /etc/hostname",
                "echo one two",
                "cat /etc/hostname",
                // Recalled and edited.
                "echo one name",
                "echo world end",
                "echo hoge",
                // Ctrl-C, Ctrl-U and Ctrl-W left no trace.
                "echo after interrupt",
                "echo cleared",
                "echo keep this",
                // Ctrl-R.
                "cat /etc/hostname",
                // Completion, and completion after a listing of the choices.
                "ls /etc/ssh/ssh_config",
                "ls /etc/ssh/sshd_config",
                // Bash shows what it expanded `!!` to after the line was entered.
                "echo !!",
                "echo back",
                "exit"
            ]
        );
        assert_eq!(
            output_of(&lines, "ls /etc/ssh/sshd_config"),
            "/etc/ssh/sshd_config\r\n"
        );
    }

    #[test]
    fn captured_wrapped_lines_are_joined() {
        let lines = session!("bash-wrapped");
        let long = format!("echo {}END", "abcdefghij ".repeat(14));
        let digits = "0123456789".repeat(9);
        let edited = format!("echo {}X{}", &digits[..5], &digits[5..]);
        let printf = format!("printf '%s\\n' {}", "w".repeat(75));
        assert_eq!(
            read(&lines),
            [
                long.as_str(),
                edited.as_str(),
                edited.as_str(),
                printf.as_str(),
                "exit"
            ]
        );
    }

    #[test]
    fn captured_pastes_are_read_line_by_line() {
        let lines = session!("bash-paste");
        assert_eq!(
            read(&lines),
            [
                "echo first",
                "echo second",
                "echo third",
                "sleep 1; echo slept",
                "echo typed-ahead",
                // Between paste markers, bash takes both as one command.
                "echo bracket-one\necho bracket-two",
                // A here-document and a loop, typed at the second prompt.
                "cat > /tmp/here <<EOF",
                "line one",
                "line two",
                "EOF",
                "cat /tmp/here",
                "for i in 1 2; do",
                "echo $i",
                "done",
                "exit"
            ]
        );
        assert_eq!(output_of(&lines, "echo second"), "second\r\n");
        assert_eq!(output_of(&lines, "done"), "1\r\n2\r\n");
    }

    #[test]
    fn captured_pagers_and_editors_hold_no_command_lines() {
        let lines = session!("bash-fullscreen");
        // Nothing typed in `less` or `vi` is read off the screen as a command.
        let (editor, lines): (Vec<Line>, Vec<Line>) = lines.into_iter().partition(|l| l.alternate);
        assert!(
            editor.iter().all(|l| !l.from_screen && l.output.is_empty()),
            "{editor:?}"
        );
        // What was written to the note is there as typed, editor keys and all.
        assert!(
            text(&editor).iter().any(|t| t.starts_with("rm -rf /")),
            "{editor:?}"
        );
        assert_eq!(
            read(&lines),
            [
                "seq 1 100 > /tmp/n",
                "less /tmp/n",
                "echo after less",
                "vi /tmp/note",
                "cat /tmp/note",
                "exit"
            ]
        );
        assert_eq!(
            output_of(&lines, "cat /tmp/note"),
            "secret note\r\nrm -rf /\r\n"
        );
    }

    #[test]
    fn captured_typing_that_was_not_echoed_is_marked() {
        let lines = session!("bash-no-echo");
        let got: Vec<(String, bool, bool)> = lines
            .iter()
            .map(|l| {
                (
                    String::from_utf8_lossy(&l.text).into_owned(),
                    l.from_screen,
                    l.echoed,
                )
            })
            .collect();
        let shown = |t: &str| (t.to_owned(), true, true);
        let hidden = |t: &str| (t.to_owned(), false, false);
        // A secret comes before the command that asked for it, which goes on.
        assert_eq!(
            got,
            [
                hidden("hunter2"),
                shown("read -s -p \"Password: \" x; echo; echo ok"),
                hidden("toor"),
                shown("su root"),
                shown("read -p \"Name: \" n; echo \"[$n]\""),
                shown("bob"),
                shown("echo done"),
                shown("exit"),
            ]
        );
    }

    #[test]
    fn a_captured_dash_inside_bash_is_read() {
        let lines = session!("dash-basics");
        assert_eq!(
            read(&lines),
            [
                "sh",
                "echo hi",
                "echo mistake",
                "echo p1",
                "echo p2",
                "cd /tmp && pwd",
                "exit",
                "exit"
            ]
        );
        assert_eq!(output_of(&lines, "echo hi"), "hi\r\n");
        assert_eq!(output_of(&lines, "cd /tmp && pwd"), "/tmp\r\n");
    }

    #[test]
    fn a_terminal_without_a_size_is_taken_for_80_by_24() {
        let mut r = LineReader::new(0, 0, LIMITS);
        r.output(b"admin@host:~$ ");
        for keys in [&b"cat /etc/hostn"[..], b"\t", b"\r"] {
            r.input(keys);
        }
        r.output(b"cat /etc/hostname \r\nhost\r\n");
        let lines = r.flush();
        assert_eq!(text(&lines), ["cat /etc/hostname"]);
        assert!(lines[0].from_screen);
    }

    #[test]
    fn a_silent_read_followed_by_output_on_its_line_is_not_echoed() {
        let mut r = reader();
        r.output(b"\x1b[?2004h$ ");
        r.input(b"read -s -p 'Secret: ' s; echo ok\r");
        r.output(b"read -s -p 'Secret: ' s; echo ok\r\n\x1b[?2004l\rSecret: ");
        r.input(b"hunter2\r");
        r.output(b"ok\r\n\x1b[?2004h$ ");
        let lines = r.flush();
        assert_eq!(
            text(&lines),
            ["hunter2", "read -s -p 'Secret: ' s; echo ok"]
        );
        assert_eq!(lines[0].secret.as_deref(), Some("Secret:"), "{lines:?}");
        assert_eq!(lines[1].output, b"Secret: ok\r\n");
    }

    #[test]
    fn a_terminal_that_shows_another_line_than_was_typed_is_not_believed() {
        // A shell that announces its lines, and one that does not (dash).
        for announce in ["\x1b[?2004h", ""] {
            let mut r = reader();
            r.output(format!("{announce}$ ").as_bytes());
            r.input(b"wget http://192.0.2.7/x\r");
            r.output(b"ls -la\r\n$ ");
            let lines = r.flush();
            assert_eq!(text(&lines), ["wget http://192.0.2.7/x"], "{lines:?}");
            assert_eq!(lines[0].shown.as_deref(), Some(&b"ls -la"[..]));
            assert!(!lines[0].from_screen && lines[0].secret.is_none());
        }
        // A program run by the shell, or a shell inside it, with a shell's prompt.
        let mut r = reader();
        r.output(b"\x1b[?2004h$ \x1b[?2004l\r$ ");
        r.input(b"rm -rf /tmp/x\r");
        r.output(b"echo hi\r\n$ ");
        let lines = r.flush();
        assert_eq!(text(&lines), ["rm -rf /tmp/x"]);
        assert_eq!(lines[0].shown.as_deref(), Some(&b"echo hi"[..]));
        // With an editing key, only the screen knows the line.
        let mut r = reader();
        r.output(b"$ ");
        r.input(b"\x1b[A\r");
        r.output(b"ls -la\r\n$ ");
        let lines = r.flush();
        assert_eq!(text(&lines), ["ls -la"]);
        assert!(lines[0].shown.is_none() && lines[0].from_screen);
    }

    #[test]
    fn a_password_typed_ahead_with_its_command_is_a_secret() {
        let mut r = reader();
        r.output(b"\x1b[?2004h$ ");
        // One packet: the command and the answer to the prompt it has not shown yet.
        r.input(b"sudo id\rhunter2\r");
        r.output(b"sudo id\r\n\x1b[?2004l\r[sudo] password for admin: ");
        r.output(b"\r\nuid=0(root)\r\n\x1b[?2004h$ ");
        let lines = r.flush();
        assert_eq!(text(&lines), ["hunter2", "sudo id"]);
        assert_eq!(
            lines[0].secret.as_deref(),
            Some("[sudo] password for admin:")
        );
        assert!(lines[1].secret.is_none());
        assert!(String::from_utf8_lossy(&lines[1].output).contains("uid=0(root)"));
    }

    #[test]
    fn what_follows_a_password_is_the_output_of_the_command_that_asked() {
        // A shell that says nothing of when it reads (dash).
        let mut r = reader();
        r.output(b"$ ");
        r.input(b"sudo cat /etc/shadow\r");
        r.output(b"sudo cat /etc/shadow\r\n[sudo] password for admin: ");
        r.input(b"hunter2\r");
        r.output(b"\r\nroot:!:19000\r\n$ ");
        let lines = r.flush();
        assert_eq!(text(&lines), ["hunter2", "sudo cat /etc/shadow"]);
        assert!(lines[0].secret.is_some() && lines[0].output.is_empty());
        assert!(String::from_utf8_lossy(&lines[1].output).contains("root:!:19000"));
    }

    #[test]
    fn a_password_the_terminal_never_answered_is_still_a_secret() {
        let mut r = reader();
        r.output(b"Password: ");
        r.input(b"toor\r");
        let lines = r.flush();
        assert_eq!(text(&lines), ["toor"]);
        assert!(lines[0].secret.is_some(), "{lines:?}");
    }

    #[test]
    fn a_typed_line_is_read_off_the_terminal_with_its_output() {
        let mut r = reader();
        r.output(b"$ ");
        typed(&mut r, "id", "uid=0(root)\r\n");
        typed(&mut r, "pwd", "/root\r\n");
        let lines = r.settle();
        assert_eq!(text(&lines), ["id", "pwd"]);
        assert!(lines.iter().all(|l| l.from_screen && l.echoed));
        // What was shown up to the next prompt.
        assert_eq!(lines[0].output, b"uid=0(root)\r\n", "{lines:?}");
        assert_eq!(lines[1].output, b"/root\r\n", "{lines:?}");
        assert_eq!(lines[0].typed, b"id");
    }

    #[test]
    fn completion_and_history_are_read_as_the_shell_had_them() {
        let mut r = reader();
        r.output(b"$ ");
        // Tab completes `cat /etc/host` to `/etc/hostname`.
        for b in b"cat /etc/hostn" {
            r.input(&[*b]);
            r.output(&[*b]);
        }
        r.input(b"\t");
        r.output(b"ame ");
        r.input(b"\r");
        r.output(b"\r\nbox\r\n$ ");
        // Arrow up recalls it.
        r.input(b"\x1b[A");
        r.output(b"cat /etc/hostname ");
        r.input(b"\r");
        r.output(b"\r\nbox\r\n$ ");
        // Ctrl-R finds it and redraws the line with the prompt.
        r.input(b"\x12");
        r.output(b"\r(reverse-i-search)`': ");
        r.input(b"host");
        r.output(b"\x08\x08\x08host': cat /etc/hostname ");
        r.input(b"\r");
        r.output(b"\r\x1b[K$ cat /etc/hostname \r\nbox\r\n$ ");
        let lines = r.settle();
        assert_eq!(text(&lines), ["cat /etc/hostname"; 3]);
        assert!(lines.iter().all(|l| l.from_screen), "{lines:?}");
    }

    #[test]
    fn a_recalled_command_longer_than_the_screen_is_not_reported_empty() {
        let mut r = reader();
        r.output(b"$ ");
        // Arrow up: thirty rows of a command on a screen of twenty-four.
        let command = format!("echo {}; wget http://x/y", "A".repeat(2400));
        r.input(b"\x1b[A");
        r.output(command.as_bytes());
        r.input(b"\r");
        r.output(b"\r\nfetched\r\n$ ");
        let lines = r.settle();
        assert_eq!(lines.len(), 1, "{lines:?}");
        let line = lines.first().unwrap_or_else(|| panic!("no line"));
        assert!(line.text.ends_with(b"; wget http://x/y"), "{line:?}");
        assert!(line.start_missing && line.from_screen, "{line:?}");
        assert!(line.output.starts_with(b"fetched"), "{line:?}");
    }

    #[test]
    fn an_edited_line_is_what_the_screen_shows() {
        let mut r = reader();
        r.output(b"$ ");
        r.input(b"echo ac");
        r.output(b"echo ac");
        // Left, insert `b`.
        r.input(b"\x1b[D");
        r.output(b"\x08");
        r.input(b"b");
        r.output(b"\x1b[1@b");
        r.input(b"\r");
        r.output(b"\r\nabc\r\n$ ");
        assert_eq!(text(&r.settle()), ["echo abc"]);
    }

    #[test]
    fn an_interrupted_line_is_not_a_command() {
        let mut r = reader();
        r.output(b"$ ");
        r.input(b"rm -rf /");
        r.output(b"rm -rf /");
        r.input(b"\x03");
        r.output(b"^C\r\n$ ");
        typed(&mut r, "ls", "");
        assert_eq!(text(&r.settle()), ["ls"]);
    }

    #[test]
    fn a_password_is_reported_as_not_echoed() {
        let mut r = reader();
        r.output(b"$ ");
        typed(&mut r, "sudo -i", "[sudo] password for admin: ");
        r.input(b"hunter2\r");
        r.output(b"\r\n# ");
        let lines = r.settle();
        assert_eq!(text(&lines), ["sudo -i", "hunter2"]);
        assert!(!lines[1].echoed && !lines[1].from_screen);
    }

    #[test]
    fn pasted_lines_are_each_read_once() {
        let mut r = reader();
        r.output(b"$ ");
        r.input(b"whoami\nid\nuname -a\n");
        r.output(b"whoami\r\nadmin\r\n$ id\r\nuid=1000\r\n$ uname -a\r\nLinux\r\n$ ");
        let lines = r.settle();
        assert_eq!(text(&lines), ["whoami", "id", "uname -a"]);
        assert!(lines.iter().all(|l| l.echoed), "{lines:?}");
    }

    #[test]
    fn a_line_typed_while_a_command_runs_is_read_once() {
        let mut r = reader();
        r.output(b"$ ");
        typed_without_prompt(&mut r, "sleep 5");
        // The terminal echoes it at once; the shell draws it again after its prompt.
        r.input(b"ls\r");
        r.output(b"ls\r\n$ ls\r\nfile\r\n$ ");
        let lines = r.settle();
        assert_eq!(text(&lines), ["sleep 5", "ls"]);
    }

    fn typed_without_prompt(r: &mut LineReader, line: &str) {
        r.input(line.as_bytes());
        r.output(line.as_bytes());
        r.input(b"\r");
        r.output(b"\r\n");
    }

    #[test]
    fn a_wrapped_line_is_joined() {
        let mut r = LineReader::new(10, 5, LIMITS);
        r.output(b"$ ");
        typed(&mut r, "echo 0123456789abcdef", "");
        assert_eq!(text(&r.settle()), ["echo 0123456789abcdef"]);
    }

    #[test]
    fn what_is_entered_on_the_alternate_screen_is_reported_as_typed() {
        let mut r = reader();
        r.output(b"$ ");
        typed_without_prompt(&mut r, "vi x");
        r.output(b"\x1b[?1049h\x1b[H\x1b[2J~\r\n~\r\n");
        r.input(b"ihello\rworld\x1b:wq\r");
        // The keys that quit a pager are no part of the next line.
        r.output(b"\x1b[?1049l$ \x1b[?1049h(END)");
        r.input(b"q");
        r.output(b"\x1b[?1049l\r\n$ ");
        typed(&mut r, "ls", "");
        let lines = r.settle();
        assert_eq!(text(&lines), ["vi x", "ihello", "worldwq", "ls"]);
        let alternate: Vec<bool> = lines.iter().map(|l| l.alternate).collect();
        assert_eq!(alternate, [false, true, true, false]);
        assert!(!lines[1].from_screen && lines[1].secret.is_none());
    }

    #[test]
    fn commands_in_tmux_are_reported_and_its_passwords_are_secrets() {
        let mut r = reader();
        r.output(b"\x1b[?1049h\x1b[H\x1b[2J$ ");
        r.input(b"id\r");
        r.output(b"id\r\nuid=0\r\n$ ");
        r.input(b"sudo id\r");
        r.output(b"sudo id\r\n[sudo] password for admin: ");
        r.input(b"hunter2\r");
        r.output(b"\r\nuid=0\r\n$ ");
        // The answer in one packet with its command: no prompt is drawn yet.
        r.input(b"su\rtoor\r");
        let lines = r.flush();
        let read: Vec<(&[u8], bool)> = (lines.iter())
            .map(|l| (l.text.as_slice(), l.secret.is_some()))
            .collect();
        assert_eq!(
            read,
            [
                (&b"id"[..], false),
                (b"sudo id", false),
                (b"hunter2", true),
                (b"su", false),
                (b"toor", true)
            ]
        );
    }

    #[test]
    fn an_announced_prompt_ends_the_output_and_keys_before_it_wait() {
        let mut r = reader();
        r.output(b"\x1b[?2004h$ ");
        r.input(b"true\r");
        r.output(b"true\r\n\x1b[?2004l\r\x1b[?2004h$ ");
        let lines = r.take();
        assert_eq!(text(&lines), ["true"]);
        assert_eq!(lines[0].output, b"");
    }

    #[test]
    fn a_terminal_that_asks_for_more_work_than_its_bytes_earn_is_no_longer_read() {
        let mut r = LineReader::new(500, 200, LIMITS);
        typed(&mut r, "id", "uid=0\r\n");
        assert!(!r.take_stopped());
        // 100 000 cells erased for four bytes, again and again.
        let flood = b"\x1b[2J".repeat(256);
        r.output(&flood);
        assert!(r.take_stopped());
        assert!(!r.take_stopped(), "said once");
        let bytes = u64::try_from(flood.len()).unwrap() + 64;
        assert!(r.work_done() <= LIMITS.work + LIMITS.work_per_byte * bytes + MOST_AT_ONCE);
        assert_eq!(text(&r.take()), ["id"], "what was read is kept");
        let done = r.work_done();
        typed(&mut r, "whoami", "root\r\n");
        r.output(&flood);
        assert!(r.flush().is_empty());
        assert_eq!(r.work_done(), done, "nothing more is done");
    }

    /// The most one byte can set off before it is paid for: a screen erased or drawn anew,
    /// or a line compared with those waiting.
    const MOST_AT_ONCE: u64 = 1 << 20;

    #[test]
    fn lines_typed_ahead_are_held_only_so_far() {
        let mut r = reader();
        for n in 0..100 {
            r.input(format!("echo {n}\r").as_bytes());
        }
        let given = r.take();
        assert_eq!(given.len(), 100 - MAX_WAITING);
        assert!(given.iter().all(|l| !l.from_screen && l.output.is_empty()));
        assert_eq!(text(&given[..2]), ["echo 0", "echo 1"]);

        let long = LineLimits {
            line_bytes: 8192,
            ..LIMITS
        };
        let mut r = LineReader::new(80, 24, long);
        let line = [b"a".repeat(8000), b"\r".to_vec()].concat();
        for _ in 0..20 {
            r.input(&line);
        }
        let held = 20 - r.take().len();
        assert!(held * 16_000 <= MAX_WAITING_BYTES, "{held}");
    }

    #[test]
    fn a_line_of_the_terminal_is_compared_with_the_oldest_waiting_ones_only() {
        let mut r = reader();
        for n in 0..10 {
            r.input(format!("echo {n}\r").as_bytes());
        }
        r.output(b"echo 9\r\n");
        assert!(r.take().is_empty(), "the tenth is not looked at yet");
        r.output(b"echo 2\r\n");
        assert_eq!(text(&r.take()), ["echo 0", "echo 1"], "the third is");
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(256))]

        #[test]
        fn any_bytes_both_ways_are_followed_within_bounds(
            steps in proptest::collection::vec(
                (any::<bool>(), proptest::collection::vec(any::<u8>(), 0..200)), 0..40),
            cols in any::<u16>(),
            rows in any::<u16>(),
        ) {
            let limits = LineLimits { line_bytes: 64, output_bytes: 128, ..LIMITS };
            let mut r = LineReader::new(cols, rows, limits);
            let mut lines = Vec::new();
            for (typed, bytes) in &steps {
                if *typed {
                    r.input(bytes);
                } else {
                    r.output(bytes);
                }
                lines.extend(r.take());
            }
            r.resize(rows, cols);
            lines.extend(r.flush());
            for l in &lines {
                prop_assert!(l.text.len() <= 64 && l.typed.len() <= 64 && l.output.len() <= 128);
            }
        }

        #[test]
        fn the_work_done_is_bounded_by_the_bytes_given(
            steps in proptest::collection::vec(
                (0u8..3, prop_oneof![
                    Just("\r\n".to_owned()), Just("\n".to_owned()), Just("a".to_owned()),
                    Just("x\r".to_owned()), Just("$ ".to_owned()),
                    Just("\x1b[2J".to_owned()), Just("\x1b[65535b".to_owned()),
                    Just("\x1b[65535@".to_owned()), Just("\x1b[65535L".to_owned()),
                    Just("\x1b[65535M".to_owned()), Just("\x1b[65535S".to_owned()),
                    Just("\x1b[?1049h".to_owned()), Just("\x1b[?1049l".to_owned()),
                    Just("\x1b[200;500H".to_owned()), Just("\x1b[?2004h".to_owned()),
                ], 1usize..200),
                0..60),
            cols in any::<u16>(),
            rows in any::<u16>(),
        ) {
            let limits = LineLimits { work: 1 << 16, work_per_byte: 16, ..LIMITS };
            let mut r = LineReader::new(cols, rows, limits);
            let mut bytes = 0u64;
            for (way, part, times) in &steps {
                let data = part.repeat(*times);
                match way {
                    0 => r.input(data.as_bytes()),
                    1 => r.output(data.as_bytes()),
                    _ => r.resize(rows.wrapping_add(u16::try_from(*times).unwrap()), cols),
                }
                bytes += if *way < 2 { u64::try_from(data.len()).unwrap() } else { RESIZE_BYTES };
                prop_assert!(
                    r.work_done() <= limits.work + limits.work_per_byte * bytes + MOST_AT_ONCE,
                    "{} units for {bytes} bytes", r.work_done()
                );
            }
        }

        #[test]
        fn escape_sequences_of_any_shape_are_survived(
            parts in proptest::collection::vec(
                ("[\\x1b\\x07\\r\\n\\x08a-zA-Z0-9;?\\[\\]@ $#]{0,12}", any::<bool>()), 0..60),
        ) {
            let mut r = LineReader::new(20, 4, LIMITS);
            for (part, typed) in &parts {
                if *typed {
                    r.input(part.as_bytes());
                } else {
                    r.output(part.as_bytes());
                }
            }
            let _ = r.flush();
        }
    }
}
