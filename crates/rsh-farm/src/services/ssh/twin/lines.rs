//! The command lines of a shell on another machine, read off its terminal.
//!
//! The bytes the client types and the bytes the shell draws are followed together. For each
//! Enter, the line the shell had is read off the screen model when the cursor leaves it, so
//! that completion, history and editing are already resolved. What was typed is kept beside
//! it, and is what is reported when the screen cannot tell: the report says which of the two
//! it is, and whether the typing was echoed at all. Nothing is reported while the alternate
//! screen (an editor, a pager) is shown.
//!
//! How the start of a line is told from the prompt: the cursor's column when the first key
//! of the line was typed. A key typed before the shell drew its prompt (a paste of several
//! lines, typing while a command runs) has no such column; the line is then the one that
//! ends with what was typed, or what follows the last prompt seen.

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
}

#[derive(Clone, Debug)]
struct Anchor {
    at: Position,
    /// What stood before the cursor: the prompt.
    prompt: String,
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

/// Most lines waiting to be read off the terminal (typed ahead of the shell).
const MAX_WAITING: usize = 1024;
/// Lines of output a line typed ahead waits through before it is given up.
const MAX_LEAVES: u32 = 4096;

struct Waiting {
    typing: Typing,
    leaves: u32,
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
    fn leave(&mut self, line: &LogicalLine) {
        // The first line waiting that this line of the terminal can be.
        let found = self.waiting.iter().enumerate().find_map(|(at, w)| {
            let typing = &w.typing;
            let plain = String::from_utf8_lossy(&typing.plain);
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
            if !typing.edited && shows(&line.text, &plain) {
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
        let Some(w) = self.waiting.pop_front() else {
            return;
        };
        self.decide(w.typing, line, shown);
    }

    /// The line `typing` was for, from what the terminal shows.
    fn decide(&mut self, typing: Typing, whole: &LogicalLine, shown: Option<String>) {
        let plain = String::from_utf8_lossy(&typing.plain).into_owned();
        let shown = shown.map(|s| s.trim_end().to_owned());
        let simple = !typing.edited;
        let (text, from_screen, echoed) = if simple && plain.trim().is_empty() {
            return;
        } else if simple && shows(&whole.text, &plain) {
            (typing.plain.clone(), true, true)
        } else {
            match shown {
                Some(s) if !s.is_empty() => (s.into_bytes(), true, true),
                Some(_) if plain.trim().is_empty() => return,
                Some(_) => (typing.plain.clone(), false, false),
                None => (typing.plain.clone(), false, true),
            }
        };
        self.finish(typing, text, from_screen, echoed);
    }

    /// A line the terminal never showed.
    fn finish_typed(&mut self, typing: Typing) {
        if typing.plain.iter().all(u8::is_ascii_whitespace) {
            return;
        }
        let text = typing.plain.clone();
        self.finish(typing, text, false, true);
    }

    fn finish(&mut self, typing: Typing, mut text: Vec<u8>, from_screen: bool, echoed: bool) {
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
            ..Line::default()
        });
    }

    /// No more output belongs to the line read last.
    fn close(&mut self) {
        if let Some(mut line) = self.open.take() {
            // A shell that does not say when it reads a line leaves its next prompt at the
            // end of what it showed.
            if !self.announces {
                strip_prompt(&mut line.output, self.prompt.as_bytes());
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
            if let Some(at) = find_last(&line.output, b"\x1b[?2004h") {
                line.output.truncate(at);
            }
            self.close();
        }
    }
}

fn find_last(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() {
        return None;
    }
    haystack.windows(needle.len()).rposition(|w| w == needle)
}

/// Cuts a prompt that ends `output`, with the blank after it.
fn strip_prompt(output: &mut Vec<u8>, prompt: &[u8]) {
    if let Some(found) = find_last(output, prompt)
        && found.saturating_add(prompt.len()).saturating_add(2) >= output.len()
    {
        output.truncate(found);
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

impl LineReader {
    pub fn new(cols: u16, rows: u16, limits: LineLimits) -> Self {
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
            },
            current: None,
            key: KeyState::Ground,
            pasting: false,
            after_return: false,
        }
    }

    pub fn resize(&mut self, cols: u16, rows: u16) {
        self.terminal.screen.resize(cols, rows);
    }

    /// What the terminal is sent by the shell.
    pub fn output(&mut self, bytes: &[u8]) {
        for byte in bytes {
            // The byte that ends a line is not its output; a byte of the sequence that
            // starts the next prompt is, until the sequence is whole.
            let before = self.terminal.open.as_ref().map(|l| l.output.len());
            if before.is_some() {
                self.terminal.output(*byte);
            }
            self.parser
                .advance(&mut self.terminal, std::slice::from_ref(byte));
        }
    }

    /// Starts the line the next key belongs to.
    fn start(&mut self) -> &mut Typing {
        if self.current.is_none() {
            let terminal = &mut self.terminal;
            // A line typed before the shell reads it has no place on the screen yet.
            let ahead = !terminal.waiting.is_empty() || (terminal.announces && !terminal.reading);
            let at = terminal.screen.cursor();
            let line = terminal.screen.logical_line();
            let before: String = line
                .text_from(at.row, 0)
                .map(|_| {
                    let whole = line.text.clone();
                    let tail = line.text_from(at.row, at.col).unwrap_or_default();
                    whole
                        .strip_suffix(&tail)
                        .map(str::to_owned)
                        .unwrap_or(whole)
                })
                .unwrap_or_default();
            // The line as it stands holds only the prompt, its trailing blank cut off.
            let anchor = (!ahead && at.col > 0).then(|| {
                let prompt = if before.is_empty() {
                    line.text.clone()
                } else {
                    before
                };
                Anchor { at, prompt }
            });
            if let Some(a) = &anchor {
                terminal.prompt.clone_from(&a.prompt);
                // What the previous line showed ends where the new one is typed.
                if !terminal.announces {
                    terminal.close();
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

    fn enter(&mut self) {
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
        if self.terminal.waiting.len() >= MAX_WAITING
            && let Some(w) = self.terminal.waiting.pop_front()
        {
            self.terminal.finish_typed(w.typing);
        }
        self.terminal
            .waiting
            .push_back(Waiting { typing, leaves: 0 });
    }

    /// What the client typed, on its way to the shell.
    pub fn input(&mut self, bytes: &[u8]) {
        if self.terminal.screen.alternate() {
            // Keys for an editor or a pager, not a command line.
            self.current = None;
            self.key = KeyState::Ground;
            self.pasting = false;
            self.after_return = false;
            return;
        }
        for &b in bytes {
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
    fn nothing_is_read_in_an_editor() {
        let mut r = reader();
        r.output(b"$ ");
        typed_without_prompt(&mut r, "vi x");
        r.output(b"\x1b[?1049h\x1b[H\x1b[2J~\r\n~\r\n");
        r.input(b"ihello\rworld\x1b:wq\r");
        r.output(b"hello\r\nworld\r\n\x1b[?1049l$ ");
        typed(&mut r, "ls", "");
        assert_eq!(text(&r.settle()), ["vi x", "ls"]);
    }

    #[test]
    fn an_announced_prompt_ends_the_output_and_keys_before_it_wait() {
        let mut r = reader();
        r.output(b"\x1b[?2004h$ ");
        r.input(b"true\r");
        r.output(b"true\r\n\x1b[?2004l\r\x1b[?2004h$ ");
        let lines = r.take();
        assert_eq!(text(&lines), ["true"]);
        assert_eq!(lines[0].output, b"\x1b[?2004l\r");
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
            let limits = LineLimits { line_bytes: 64, output_bytes: 128 };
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
