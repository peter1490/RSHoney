//! The command lines of a shell on another machine, read off its terminal.
//!
//! The bytes the client types and the bytes the shell draws are followed together. For each
//! Enter, the line the shell had is read off the screen model when the cursor leaves it, so
//! that completion, history and editing are already resolved. What was typed is kept beside
//! it.
//!
//! **The echo decides what is a command.** A line is one only if the terminal showed what was
//! typed: where it was typed, or behind a prompt that drew it again. Else it is hidden input,
//! whatever the words around it: a secret, never a command line, with what stood before the
//! cursor when it was typed. A prompt that asks for a password is a second reason to hide a
//! line, never a condition for it. A line typed with editing keys is only ever what the screen
//! shows. Where nothing tells (lines given up unread) the text is withheld.
//!
//! On the alternate screen (an editor, a pager, but also `tmux`, `screen`, or any program that
//! asks for it) the same holds for its grid; hidden input with nothing before the cursor (the
//! keys of an editor) is only counted.
//!
//! How the start of a line is told from the prompt: the cursor's place when the first key of
//! the line was typed. A key typed before the line before it was read (a paste of several
//! lines, typing while a command runs) has no such place; the line is then the one that ends
//! with what was typed, after a prompt or by itself.
//!
//! Both sides are hostile: the client types what it likes, and the twin, where the intruder
//! may be root, draws what it likes. What is remembered is bounded, and so is the work: each
//! byte earns a share of it, and a reader whose bytes ask for more than they earn stops.

use std::collections::VecDeque;

use unicode_width::UnicodeWidthChar;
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
    /// Whether the terminal showed what was typed.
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
    /// What stood before the cursor, empty when nothing did. It has no output: what follows
    /// belongs to the command that asked.
    pub secret: Option<String>,
    /// The command line read before a secret: the one that was running, as far as known.
    pub asked_by: Option<String>,
    /// A line that is only counted: nothing tells whether it was shown, or it was not and
    /// nothing stood before the cursor on an alternate screen. It has no text.
    pub withheld: bool,
}

/// Where the first key of a line was typed.
#[derive(Clone, Debug)]
struct Anchor {
    at: Position,
    /// What stood before the cursor: the prompt, empty at the first column.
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
    /// The prompts the shell had announced when the first key was typed, and when Enter was.
    prompts: u64,
    entered: u64,
    /// The calls to [`LineReader::input`] and [`LineReader::output`] so far, then.
    first_input: u64,
    heard: u64,
    /// Typed in several pieces at a program's prompt, at none or behind a line not yet read,
    /// and the terminal said nothing at all until the line was entered: the echo is off,
    /// whatever is drawn there later.
    mute: bool,
    /// The line before, not yet read, was entered at a shell's prompt: it is a command.
    follows_command: bool,
    /// A word was erased (Ctrl-W), as the terminal driver and a line editor both do.
    word_erased: bool,
    /// The length of `plain` when the first key that only a line editor takes was typed.
    stem: usize,
    /// An edited line typed at the first column, where no line editor was reading: what the
    /// terminal driver shows of its keys.
    driver: Option<String>,
    /// It showed that.
    driver_showed: bool,
    /// An edited answer to a program's question, and nothing was drawn while it was typed:
    /// what is drawn there later is the program's unless it starts with what was typed.
    doubted: bool,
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
const MAX_WAITING: usize = 512;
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

/// How a waiting line shows on a line of the terminal.
enum Seen {
    /// After where it was typed or after a prompt: what stands there, when that says more
    /// than what was typed.
    Here(Option<String>),
    /// As the end of a line that fills the screen, its start gone.
    Tail,
    /// As the terminal driver shows keys: a shell will draw what it makes of them, a program
    /// takes them as they are.
    Keys,
}

/// What a terminal draws of typed text: what takes no cell is dropped.
fn drawn(text: &str) -> String {
    text.chars()
        .filter(|c| c.width().is_some_and(|w| w > 0))
        .collect()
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
    /// The prompts the shell has announced.
    prompts: u64,
    /// The command line read last.
    last_command: Option<String>,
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
    /// Calls to [`LineReader::input`] and [`LineReader::output`] so far.
    inputs: u64,
    outputs: u64,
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

    /// Whether `text` starts with the shell's prompt: what is drawn where something was typed
    /// is then the shell's next prompt, not an echo.
    fn next_prompt(&self, text: &str) -> bool {
        let prompt = self.prompt.trim_end();
        shell_prompt(prompt) && text.starts_with(prompt)
    }

    /// How `line` shows what was typed for the line waiting at `at`; `None`: it does not,
    /// and nothing says the terminal echoed it. `hidden`: where a line before it was typed
    /// and showed nothing.
    fn seen(&self, at: usize, line: &LogicalLine, hidden: Option<Position>) -> Option<Seen> {
        let waiting = self.waiting.get(at)?;
        let typing = &waiting.typing;
        let spot = typing.anchor.as_ref().map(|a| a.at);
        let after = spot.and_then(|at| line.text_from(at.row, at.col));
        // Where the echo was off, what stands there is what a program wrote.
        let echo = after.as_ref().filter(|_| !typing.mute);
        let fills = line.rows.len() >= self.screen.height();
        if typing.edited {
            return self
                .seen_edited(at, line, hidden, echo.map(String::as_str))
                .or_else(|| {
                    let tail =
                        after.is_none() && fills && !typing.alternate && !line.text.is_empty();
                    tail.then_some(Seen::Tail)
                });
        }
        let said = drawn(waiting.said.lines().next().unwrap_or_default());
        if said.is_empty() {
            return None;
        }
        // At the first column nothing else is on the line but the echo.
        if let Some(after) = echo
            && after.starts_with(&said)
            && (*after == said || spot.is_some_and(|at| at.col > 0))
            && (!self.next_prompt(after) || self.next_prompt(&said))
        {
            return Some(Seen::Here((*after != said).then(|| after.clone())));
        }
        if let Some(before) = line.text.strip_suffix(said.as_str()) {
            // Before the shell's next prompt, what was typed ahead is echoed wherever the
            // cursor is. Later only that prompt draws it again. With the echo off, what stands
            // on a row by itself is taken only for a line a program was reading (a paste cut
            // within a line): nothing waits before it, and no command did when it was typed.
            let echoed = !typing.mute || (at == 0 && !typing.follows_command);
            let ahead = spot.is_none() && echoed && typing.prompts == self.prompts;
            let behind = if ahead {
                before.is_empty() || before.ends_with(['$', '#', '>', ':', '?', ' '])
            } else {
                shell_prompt(before) || (echoed && !before.is_empty() && before == self.prompt)
            };
            if behind {
                return Some(Seen::Here(None));
            }
        }
        let tail = after.is_none() && fills && !line.text.is_empty() && said.ends_with(&line.text);
        tail.then_some(Seen::Tail)
    }

    /// [`Self::seen`] for an edited line: what was typed says nothing of it, only the screen
    /// has it, where it was typed (`echo`) or behind a prompt.
    fn seen_edited(
        &self,
        at: usize,
        line: &LogicalLine,
        hidden: Option<Position>,
        echo: Option<&str>,
    ) -> Option<Seen> {
        let typing = &self.waiting.get(at)?.typing;
        // A prompt announced since the line was entered, with nothing after it, is not it.
        let here = |rest: &str| {
            let next = self.announces && self.prompts > typing.entered && prompt_alone(rest);
            (!next).then(|| Seen::Here(Some(rest.to_owned())))
        };
        if let Some(after) = echo
            && !typing.alternate
            && !after.is_empty()
            && !self.next_prompt(after)
        {
            // Where the key was typed before the prompt was whole, the prompt is no part of
            // the line.
            let from = line.text.len().saturating_sub(after.len());
            let drawn_since = from > 0 || !self.announces || self.prompts > typing.prompts;
            match prompt_length(&line.text).filter(|end| drawn_since && *end > from) {
                None if typing.driver.is_some() => {
                    if let Some(seen) = self.seen_ahead(typing, after) {
                        return Some(seen);
                    }
                }
                None if typing.doubted && !starts_as_typed(typing, after) => {}
                None => return here(after),
                Some(end) => {
                    let rest = line.text.get(end..).filter(|r| !r.is_empty());
                    if let Some(rest) = rest.filter(|r| !self.of_a_later_line(at, r)) {
                        return here(rest);
                    }
                }
            }
        }
        // Drawn again after a prompt: the one before this line, or another one, as a shell's
        // changes with its directory and its user.
        let own = (typing.anchor.as_ref().map(|a| a.prompt.as_str()))
            .filter(|p| !p.is_empty() && !typing.alternate);
        let prompt = own.unwrap_or(&self.prompt);
        let behind = hidden.and_then(|at| line.text_from(at.row, at.col));
        let known = (!prompt.is_empty() && (!typing.alternate || shell_prompt(prompt)))
            .then(|| {
                let whole = line.text.strip_prefix(prompt);
                whole.or_else(|| behind.as_deref()?.strip_prefix(prompt))
            })
            .flatten()
            .filter(|rest| own.is_none() || !typing.doubted || starts_as_typed(typing, rest));
        // Another one only where the shell reads a line, as far as it says.
        let another = !typing.alternate && (!self.announces || self.reading);
        let rest = known.or_else(|| {
            [Some(line.text.as_str()), behind.as_deref()]
                .into_iter()
                .flatten()
                .filter(|_| another)
                .find_map(|text| prompt_length(text).and_then(|end| text.get(end..)))
        });
        rest.filter(|r| !r.is_empty() && !self.of_a_later_line(at, r))
            .and_then(here)
    }

    /// An edited line typed at the first column, `row` being what stands there: its keys as the
    /// terminal driver shows them, or these and then the shell's prompt with what it made of
    /// them. Anything else a program wrote.
    fn seen_ahead(&self, typing: &Typing, row: &str) -> Option<Seen> {
        let keys = typing.driver.as_deref()?;
        if row == keys.trim_end() {
            return Some(Seen::Keys);
        }
        let prompt = Some(self.prompt.as_str()).filter(|p| shell_prompt(p))?;
        let (before, rest) = row.split_once(prompt)?;
        (keys.starts_with(before) && !rest.is_empty()).then(|| Seen::Here(Some(rest.to_owned())))
    }

    /// Whether a prompt drawn since the line at `at` was entered is that of a line waiting
    /// behind it, `rest` being what stands after that prompt. Such a line is not read there:
    /// a hidden answer with an editing key in it would take the next command's text.
    fn of_a_later_line(&self, at: usize, rest: &str) -> bool {
        let (Some(waiting), Some(newest)) = (self.waiting.get(at), self.waiting.back()) else {
            return false;
        };
        let mut later = (self.waiting.iter().skip(at.saturating_add(1)))
            .take(COMPARED)
            .peekable();
        later.peek().is_some()
            // Its echo was off.
            && (waiting.typing.mute
                // A line was typed once that prompt was there.
                || newest.typing.prompts > waiting.typing.entered
                // What stands there is what a later line holds.
                || later.any(|l| !l.said.is_empty() && rest.starts_with(&l.said)))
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
                self.collected(w);
            }
            return;
        }
        // A password asked of a line typed ahead (in one packet with its command): the row
        // that is left is the prompt, and what was typed for it was not shown.
        if let Some(w) = self.waiting.front()
            && w.typing.anchor.is_none()
            && !w.said.is_empty()
            && asks_secret(&line.text)
            && self.seen(0, line, None).is_none()
            && let Some(w) = self.waiting.pop_front()
        {
            self.secret(w.typing, line.text.clone());
            return;
        }
        // The line that was entered on this very row, behind a prompt.
        let here = (self.waiting.front())
            .and_then(|w| w.typing.anchor.as_ref())
            .map(|a| a.at)
            .filter(|at| at.col > 0 && line.rows.contains(&at.row));
        // The first line waiting that this line of the terminal shows: one of the oldest or,
        // behind a shell's prompt, the newest, when many hidden answers came before it.
        self.touch(line.text.len().saturating_mul(COMPARED));
        let newest = (self.waiting.len() > COMPARED && self.next_prompt(&line.text))
            .then(|| self.waiting.len().saturating_sub(1));
        let mut found: Option<(usize, Seen)> = None;
        for at in (0..self.waiting.len().min(COMPARED)).chain(newest) {
            let Some(w) = self.waiting.get(at) else { break };
            let hidden = here.filter(|_| at > 0);
            // A later line that ends in an earlier one's text is the better reading of it.
            let better = found.as_ref().is_none_or(|(first, seen)| {
                matches!(seen, Seen::Here(None))
                    && self
                        .waiting
                        .get(*first)
                        .is_some_and(|f| w.said.len() > f.said.len() && w.said.ends_with(&f.said))
            });
            if better && let Some(seen) = self.seen(at, line, hidden) {
                found = Some((at, seen));
            }
        }
        let Some((at, seen)) = found else {
            if here.is_some() {
                // Entered on this row, and nothing of it is here.
                if let Some(w) = self.waiting.pop_front() {
                    self.hidden(w.typing);
                }
            } else if let Some(w) = self.waiting.front_mut() {
                w.leaves = w.leaves.saturating_add(1);
                if w.leaves > MAX_LEAVES
                    && let Some(w) = self.waiting.pop_front()
                {
                    self.hidden(w.typing);
                }
            }
            return;
        };
        if matches!(seen, Seen::Keys) {
            // The shell's prompt, or the next line, says what became of it.
            if let Some(w) = self.waiting.get_mut(at) {
                w.typing.driver_showed = true;
            }
            return;
        }
        // Those typed before it never showed.
        for _ in 0..at {
            if let Some(w) = self.waiting.pop_front() {
                self.hidden(w.typing);
            }
        }
        let Some(mut w) = self.waiting.pop_front() else {
            return;
        };
        // A shell redraws a pasted line of several rows: the rows below follow.
        if w.breaks > 0
            && let Seen::Here(after) = &seen
        {
            let first = after
                .clone()
                .unwrap_or_else(|| drawn(w.said.lines().next().unwrap_or_default()));
            w.shown_bytes = first.len();
            w.shown.push(first);
            self.waiting.push_front(w);
            return;
        }
        self.decide(w.typing, &w.said, line, seen);
    }

    /// A line of several rows, as far as the terminal showed it: never what was only typed.
    fn collected(&mut self, waiting: Waiting) {
        let text = waiting.shown.join("\n").trim_end().to_owned();
        self.touch(text.len());
        self.finish(waiting.typing, text.into_bytes(), true, None);
    }

    /// The command line `typing` was for, which the terminal showed.
    fn decide(&mut self, typing: Typing, said: &str, whole: &LogicalLine, seen: Seen) {
        let loose = typing.anchor.as_ref().is_some_and(|a| a.loose);
        match seen {
            Seen::Here(after) if typing.edited => {
                let after = after.unwrap_or_default();
                self.finish(typing, after.trim_end().as_bytes().to_vec(), true, None);
            }
            Seen::Here(after) => {
                let from_screen = shows(&whole.text, said);
                // Shown with more behind it, by a program that wrote there.
                let other = after.filter(|_| !from_screen && !loose && !typing.cut);
                let text = typing.plain.clone();
                self.finish(typing, text, from_screen, other);
            }
            // A line recalled from history that is longer than the screen: where it began
            // has scrolled away. What is still shown is what is known of it.
            Seen::Tail if typing.edited => {
                let text = whole.text.clone().into_bytes();
                self.finish(typing, text, true, None);
                if let Some(line) = &mut self.open {
                    line.start_missing = true;
                }
            }
            Seen::Tail => {
                let text = typing.plain.clone();
                self.finish(typing, text, false, None);
            }
            Seen::Keys => self.hidden(typing),
        }
    }

    /// A line whose characters the terminal never showed: hidden input, and no command. Keys
    /// that it did show, and that no shell drew again, were a program's to read.
    fn hidden(&mut self, mut typing: Typing) {
        if let Some(keys) = typing.driver.take_if(|_| typing.driver_showed) {
            let text = keys.trim_end().as_bytes().to_vec();
            self.finish(typing, text, true, None);
            return;
        }
        let context = typing.anchor.as_ref().map(|a| a.prompt.clone());
        let context = context.unwrap_or_default();
        if typing.alternate && context.trim().is_empty() {
            self.withhold(&typing);
        } else {
            self.secret(typing, context);
        }
    }

    /// A line that is only counted. One with editing keys was given to the shell whether or
    /// not anything of it is known: only an empty line is left out.
    fn withhold(&mut self, typing: &Typing) {
        if typing.plain.is_empty() && !typing.edited {
            return;
        }
        self.done.push(Line {
            alternate: typing.alternate,
            withheld: true,
            ..Line::default()
        });
    }

    /// A secret: no command line. The command that asked for it stays open, as what follows
    /// is its output.
    fn secret(&mut self, typing: Typing, prompt: String) {
        if typing.plain.is_empty() {
            self.withhold(&typing);
            return;
        }
        self.done.push(Line {
            text: typing.plain,
            typed: typing.typed,
            cut: typing.cut,
            alternate: typing.alternate,
            secret: Some(prompt_end(prompt.trim().to_owned())),
            asked_by: self.last_command.clone(),
            ..Line::default()
        });
    }

    /// Reports a command line: one the terminal showed.
    fn finish(
        &mut self,
        typing: Typing,
        mut text: Vec<u8>,
        from_screen: bool,
        other: Option<String>,
    ) {
        let prompt = typing.anchor.as_ref().map(|a| a.prompt.as_str());
        if prompt.is_some_and(asks_secret) {
            let prompt = prompt.unwrap_or_default().to_owned();
            self.secret(typing, prompt);
            return;
        }
        let typing_prompt = prompt.map(str::to_owned);
        let mut cut = typing.cut;
        if text.len() > self.limits.line_bytes {
            text.truncate(self.limits.line_bytes);
            cut = true;
        }
        if text.is_empty() {
            if typing.edited {
                self.withhold(&typing);
            }
            return;
        }
        let line = Line {
            text,
            from_screen,
            echoed: true,
            typed: typing.typed,
            cut,
            shown: other.map(|s| {
                let mut shown = s.into_bytes();
                shown.truncate(self.limits.line_bytes);
                shown
            }),
            alternate: typing.alternate,
            ..Line::default()
        };
        if typing_prompt.is_none_or(|p| shell_prompt(&p)) {
            self.last_command = Some(prompt_end(String::from_utf8_lossy(&line.text).into_owned()));
        }
        // What the alternate screen shows is not followed as a line's output.
        if line.alternate {
            self.done.push(Line {
                from_screen: false,
                ..line
            });
        } else {
            self.close();
            self.open = Some(line);
        }
    }

    /// Lines given up unread (an interrupt, a program that takes the screen over): one typed
    /// before the shell's latest prompt had its chance to show and is hidden input; of the
    /// others nothing is known.
    fn abandon(&mut self) {
        while let Some(w) = self.waiting.pop_front() {
            let had_its_chance = w.typing.prompts < self.prompts || w.typing.driver_showed;
            if had_its_chance && w.shown.is_empty() {
                self.hidden(w.typing);
            } else {
                self.withhold(&w.typing);
            }
        }
    }

    /// Nothing more will be shown: what never was is hidden input.
    fn hide_waiting(&mut self) {
        while let Some(w) = self.waiting.pop_front() {
            if w.shown.is_empty() {
                self.hidden(w.typing);
            } else {
                // Its first row was shown; the rest did not come.
                self.collected(w);
            }
        }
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
        if self.waiting.is_empty() {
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

/// Where the shell prompt that starts `text` ends, for the common ways of writing one, each
/// with a blank after it: `user@host:~$ `, `[user@host dir]# `, `bash-5.2$ `, `> `.
fn prompt_length(text: &str) -> Option<usize> {
    // What a tool puts before it: `(venv) `.
    let from = (text.strip_prefix('('))
        .and_then(|t| t.find(") "))
        .map_or(0, |at| at.saturating_add(3));
    let rest = text.get(from..)?;
    let end = if rest.starts_with('[') {
        let marks = ["]$ ", "]# "].into_iter();
        marks
            .filter_map(|m| rest.find(m).map(|at| at.saturating_add(m.len())))
            .min()?
    } else {
        let blank = rest.find(' ')?;
        rest.get(..blank).filter(|word| shell_prompt(word))?;
        blank.saturating_add(1)
    };
    let end = from.saturating_add(end);
    (end <= MAX_PROMPT).then_some(end)
}

/// Whether `text`, without the blanks that end it, is a shell prompt and nothing more.
fn prompt_alone(text: &str) -> bool {
    shell_prompt(text) && (!text.contains(' ') || text.ends_with("]$") || text.ends_with("]#"))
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
                                self.abandon();
                            } else if self.screen.alternate() {
                                if !self.waiting.is_empty() {
                                    let line = self.screen.logical_line();
                                    self.leave(&line);
                                }
                                self.hide_waiting();
                            }
                            self.screen.show_alternate(on);
                        }
                        2004 => {
                            self.announces = true;
                            self.reading = on;
                            if on {
                                self.prompts = self.prompts.saturating_add(1);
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
                prompts: 0,
                last_command: None,
                announces: false,
                reading: false,
                limits,
                work: 0,
            },
            current: None,
            key: KeyState::Ground,
            pasting: false,
            after_return: false,
            inputs: 0,
            outputs: 0,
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
        if !bytes.is_empty() {
            self.outputs = self.outputs.saturating_add(1);
        }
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
        let (first_input, heard) = (self.inputs, self.outputs);
        if self.current.is_none() {
            let terminal = &mut self.terminal;
            let alternate = terminal.screen.alternate();
            // A line typed behind one not yet read has no place on the screen yet.
            let ahead = !terminal.waiting.is_empty();
            let loose = terminal.announces && !terminal.reading;
            let at = terminal.screen.cursor();
            let line = terminal.screen.logical_line();
            let anchor = (!ahead).then(|| {
                let before = (at.col > 0).then(|| line.text_to(at.row, at.col));
                Anchor {
                    at,
                    prompt: prompt_end(before.flatten().unwrap_or_default()),
                    loose,
                }
            });
            if let Some(a) = anchor.as_ref().filter(|a| a.at.col > 0) {
                let shell = shell_prompt(&a.prompt);
                if shell || (!alternate && !loose && !asks_secret(&a.prompt)) {
                    terminal.prompt.clone_from(&a.prompt);
                }
                // What the previous line showed ends where the new one is typed, unless it
                // is a program that asks: its command still runs.
                if !alternate && ((!terminal.announces && !asks(&a.prompt)) || (loose && shell)) {
                    terminal.close_at(true);
                }
            }
            self.current = Some(Typing {
                anchor,
                alternate,
                prompts: terminal.prompts,
                first_input,
                heard,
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
        if edits && !typing.edited {
            typing.edited = true;
            typing.stem = typing.plain.len();
        }
    }

    /// The alternate screen is gone. What was typed there and not entered is left behind,
    /// and counted when it is more than the keys that quit a pager.
    fn left_alternate(&mut self) {
        if let Some(typing) = self.current.take_if(|t| t.alternate)
            && typing.plain.len() > 2
        {
            self.terminal.withhold(&typing);
        }
    }

    fn enter(&mut self) {
        let typing = match self.current.take() {
            Some(t) => t,
            None => {
                if self.terminal.screen.alternate() {
                    return;
                }
                self.start();
                let t = self.current.take().unwrap_or_default();
                // An empty line at a prompt is still one the cursor will leave.
                if t.anchor.as_ref().is_none_or(|a| a.at.col == 0) {
                    return;
                }
                t
            }
        };
        let mut typing = typing;
        let terminal = &mut self.terminal;
        let before = terminal.waiting.back().map(|w| &w.typing);
        let program = (typing.anchor.as_ref()).is_none_or(|a| a.at.col == 0 || asks(&a.prompt));
        // Sent whole, it tells nothing by itself: the echo is still off when it was for the
        // line before and nothing has been drawn since.
        let still =
            typing.anchor.is_none() && before.is_some_and(|b| b.mute && b.heard == self.outputs);
        let silent = program && typing.heard == self.outputs;
        typing.mute = silent && (typing.first_input != self.inputs || still);
        typing.follows_command = before
            .and_then(|b| b.anchor.as_ref())
            .is_some_and(|a| a.at.col > 0 && shell_prompt(&a.prompt));
        // Where no line editor reads, the terminal driver erases the word, and what is left is
        // known. Elsewhere only the screen has the line.
        let place = typing.anchor.as_ref().filter(|_| program);
        typing.edited |= typing.word_erased && place.is_none();
        if typing.edited && place.is_some_and(|a| a.at.col == 0) {
            typing.driver = Some(driver_echo(&typing.typed));
            terminal.touch(typing.typed.len());
        }
        typing.doubted = typing.edited && silent;
        typing.entered = terminal.prompts;
        let mut bytes: usize = terminal.waiting.iter().map(|w| held(&w.typing)).sum();
        while terminal.waiting.len() >= MAX_WAITING
            || bytes.saturating_add(held(&typing)) > MAX_WAITING_BYTES
        {
            let Some(w) = terminal.waiting.pop_front() else {
                break;
            };
            bytes = bytes.saturating_sub(held(&w.typing));
            terminal.withhold(&w.typing);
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
        self.inputs = self.inputs.saturating_add(1);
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
                        self.terminal.abandon();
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
                    0x17 => {
                        self.key(&[b], None, false);
                        if let Some(t) = &mut self.current {
                            t.word_erased = true;
                            erase_word(&mut t.plain);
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

    /// Everything is complete, and what never showed is hidden input.
    fn settle(&mut self) -> Vec<Line> {
        // A line entered and echoed, whose line end did not come.
        if !self.terminal.waiting.is_empty() {
            let line = self.terminal.screen.logical_line();
            self.terminal.leave(&line);
        }
        self.terminal.hide_waiting();
        self.terminal.close();
        self.take()
    }

    /// The channel is over: a line typed and not entered was never run, and is left out.
    pub fn flush(&mut self) -> Vec<Line> {
        self.current = None;
        self.settle()
    }
}

/// Whether `shown` starts with what was typed before the first key for a line editor.
fn starts_as_typed(typing: &Typing, shown: &str) -> bool {
    let stem = typing.plain.get(..typing.stem).unwrap_or(&typing.plain);
    shown.as_bytes().starts_with(stem)
}

/// What the terminal driver shows of `typed` from the first column, with its echo on: a control
/// character as `^X`, a tab as blanks, and nothing of what was erased.
fn driver_echo(typed: &[u8]) -> String {
    let mut kept: Vec<u8> = Vec::new();
    for &b in typed {
        match b {
            0x7f | 0x08 => pop_char(&mut kept),
            0x15 => kept.clear(),
            0x17 => erase_word(&mut kept),
            _ => kept.push(b),
        }
    }
    let mut shown = String::new();
    let mut column = 0_usize;
    for c in String::from_utf8_lossy(&kept).chars() {
        let mut put = |c: char| {
            shown.push(c);
            column = column.saturating_add(c.width().unwrap_or(0));
        };
        match c {
            '\t' => {
                put(' ');
                while !column.is_multiple_of(8) {
                    shown.push(' ');
                    column = column.saturating_add(1);
                }
            }
            '\0'..='\x1f' => {
                put('^');
                put(char::from(u8::try_from(u32::from(c)).unwrap_or(0) | 0x40));
            }
            _ if c.width().is_some_and(|w| w > 0) => put(c),
            _ => {}
        }
    }
    shown
}

/// The terminal driver's word erase: the blanks and marks that end the line, then the word.
fn erase_word(bytes: &mut Vec<u8>) {
    let mut in_word = false;
    while let Some(&b) = bytes.last() {
        if !b.is_ascii() || b.is_ascii_alphanumeric() || b == b'_' {
            in_word = true;
        } else if in_word {
            break;
        }
        pop_char(bytes);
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
        // Nothing typed in `less` or `vi` is a command: their keys are not echoed as typed.
        let (editor, lines): (Vec<Line>, Vec<Line>) = lines.into_iter().partition(|l| l.alternate);
        assert!(!editor.is_empty());
        assert!(
            editor
                .iter()
                .all(|l| (l.withheld || l.secret.is_some()) && l.output.is_empty()),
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

    /// Every secret of the recordings with hidden input holds this.
    const MARK: &str = "Zq7";

    /// The secrets of `lines`, each with what stood before the cursor, after checking that no
    /// other field of anything holds one.
    fn secrets(lines: &[Line]) -> Vec<(String, String)> {
        let holds = |bytes: &[u8]| String::from_utf8_lossy(bytes).contains(MARK);
        for l in lines {
            let other = [
                l.secret.as_deref().unwrap_or_default().as_bytes(),
                l.asked_by.as_deref().unwrap_or_default().as_bytes(),
                l.shown.as_deref().unwrap_or_default(),
                &l.output,
            ];
            assert!(!other.into_iter().any(holds), "{l:?}");
            assert!(l.secret.is_some() || !holds(&l.text), "{l:?}");
            assert!(!l.withheld || l.text.is_empty(), "{l:?}");
        }
        lines
            .iter()
            .filter_map(|l| {
                let context = l.secret.clone()?;
                Some((String::from_utf8_lossy(&l.text).into_owned(), context))
            })
            .collect()
    }

    /// The command lines of `lines`.
    fn commands(lines: &[Line]) -> Vec<String> {
        lines
            .iter()
            .filter(|l| l.secret.is_none() && !l.withheld)
            .map(|l| String::from_utf8_lossy(&l.text).into_owned())
            .collect()
    }

    #[test]
    fn captured_hidden_input_is_a_secret_and_never_a_command() {
        let lines = session!("bash-hidden-input");
        let secret = |text: &str, context: &str| (format!("{MARK}-{text}"), context.to_owned());
        assert_eq!(
            secrets(&lines),
            [
                secret("bare", ""),
                secret("semi", ""),
                // The words stand on the line above: nothing is before the cursor.
                secret("echoed-prompt", ""),
                secret("printf", ""),
                secret("pin", "PIN:"),
                secret("pin-nl", "PIN:"),
                secret("stty", ""),
                secret("getpass", ""),
                // Pasted with the command: `read` turned the echo off and dropped it, so
                // that what was typed next is the secret it read.
                secret("pasted-prompt", ""),
                ("id -un".to_owned(), String::new()),
                secret("pasted-bare", ""),
                ("id -un".to_owned(), String::new()),
                secret("backspace", "PIN:"),
                secret("loop-one", ""),
                secret("loop-two", ""),
                secret("cat", ""),
                secret("last", ""),
            ]
        );
        let commands = commands(&lines);
        assert_eq!(
            commands.iter().filter(|c| *c == "id -un").count(),
            10,
            "{commands:?}"
        );
        assert_eq!(
            commands
                .iter()
                .filter(|c| *c != "id -un")
                .collect::<Vec<_>>(),
            [
                "read -s PW",
                "read -s PW; echo ok",
                "echo Password:; read -s PW",
                "printf 'Password:\\n'; read -s PW",
                "read -sp 'PIN: ' PW",
                "echo pin-done",
                "read -sp 'PIN: ' PW; echo",
                "echo pin-done",
                "stty -echo; read PW; stty echo",
                "python3 -c \"import getpass; getpass.getpass('')\"",
                "read -sp 'Password: ' PW",
                "read -s PW",
                "read -sp 'PIN: ' PW",
                "for i in 1 2; do read -s PW; done",
                "stty -echo; cat > /tmp/hidden; stty echo",
                "read -s PW",
                "read -s PW",
            ]
        );
        // The command that was running is told with the secret.
        let asked: Vec<&str> = lines
            .iter()
            .filter(|l| l.secret.is_some())
            .filter_map(|l| l.asked_by.as_deref())
            .collect();
        assert_eq!(asked.len(), 17, "{lines:?}");
        assert_eq!(asked[0], "read -s PW");
        assert_eq!(asked[14], "for i in 1 2; do read -s PW; done");
    }

    #[test]
    fn captured_echoed_input_stays_a_command() {
        let lines = session!("bash-echoed-input");
        assert_eq!(secrets(&lines), []);
        assert!(lines.iter().all(|l| l.echoed && !l.withheld), "{lines:?}");
        let long = format!("echo {}END", "abcdefghij ".repeat(9));
        assert_eq!(
            commands(&lines),
            [
                // Typed ahead of the shell, key by key and pasted.
                "sleep 2",
                "echo ahead-typed",
                "sleep 2",
                "echo ahead-pasted",
                // Typed at the first column, and at prompts without a blank.
                "cat > /tmp/typed",
                "typed at column zero",
                "mysql>no-space",
                "python3 -c \"input('db>'); input('db>')\"",
                "show tables;",
                "quit",
                "read ANSWER",
                "visible-answer",
                "printf 'name: '; read N",
                "bob",
                // Recalled, completed, edited, wider than the screen.
                "printf 'name: '; read N",
                "carol",
                "cat /etc/hostname",
                "echo world",
                long.as_str(),
                "exit"
            ]
        );
    }

    #[test]
    fn captured_corrections_are_read_as_the_program_or_the_shell_got_them() {
        let lines = session!("bash-corrected-input");
        let secret = |text: &str, context: &str| (format!("{MARK}-{text}"), context.to_owned());
        assert_eq!(
            secrets(&lines),
            [
                secret("whole", ""),
                secret("keyed", ""),
                // A tab and an arrow are left out.
                secret("tab", ""),
                secret("left", ""),
                secret("prompted", "PIN:"),
                secret("qx", "PIN:"),
                secret("first", ""),
                secret("second", ""),
            ]
        );
        let reads = "read -s PW; echo is-${#PW}";
        let asks = "read -sp 'PIN: ' PW; echo is-${#PW}";
        let two = "read -s A; read -s B; echo ${#A}-${#B}";
        let commands = commands(&lines);
        let commands: Vec<&str> = commands.iter().map(String::as_str).collect();
        assert_eq!(
            commands,
            [
                reads,
                "id -un",
                reads,
                "id -un",
                reads,
                "id -un",
                reads,
                "id -un", // Hidden.
                asks,
                "id -un",
                asks,
                "id -un",
                two,
                "id -un",
                // Echoed: what is left of the word, on the row where it was typed.
                "read A; echo it-is-$A",
                "shown-whole",
                "read A; echo it-is-$A",
                "shown-keyed",
                // A program that takes the keys as they are.
                "cat > /tmp/edited",
                "one     two",
                "three",
                "fo^[[Dur",
                // A question with a line editor.
                "read -e -p 'file: ' F",
                "/etc/hostname",
                "read -e -p 'file: ' F",
                "/etc/hostname",
                "read -e -p 'name: ' N",
                "bxo",
                // Typed ahead of the shell: what it made of the keys.
                "sleep 2",
                "read -e -p 'name: ' N",
                "sleep 2",
                "cat /etc/hostname",
                "sleep 2",
                "cat /etc/hostname",
                "sleep 2",
                "echo not-this",
                "cd /tmp",
                "echo not-this",
                "exit",
            ]
        );
        assert!(lines.iter().all(|l| !l.withheld), "{lines:?}");
    }

    #[test]
    fn captured_hidden_input_on_the_alternate_screen_is_no_command() {
        let lines = session!("bash-alternate-input");
        let secrets = secrets(&lines);
        // Behind a prompt: a credential.
        assert_eq!(
            secrets.first(),
            Some(&(format!("{MARK}-screen-pin"), "PIN:".to_owned()))
        );
        // With nothing before the cursor: counted, and its text withheld.
        for hidden in ["screen-bare", "screen-echoed"] {
            let all = lines.iter().map(|l| String::from_utf8_lossy(&l.text));
            assert!(all.into_iter().all(|t| !t.contains(hidden)), "{lines:?}");
        }
        assert!(
            lines.iter().filter(|l| l.withheld).count() >= 2,
            "{lines:?}"
        );
        let commands = commands(&lines);
        assert_eq!(
            commands,
            [
                "screen -q bash -i",
                "read -sp 'PIN: ' PW",
                "id -un",
                "read -s PW",
                "echo visible",
                "echo Password:; read -s PW",
                "id -un",
                "exit",
                "vi /tmp/note",
                "exit"
            ]
        );
        // What the editor's normal mode took is nowhere a command.
        assert!(
            !commands
                .iter()
                .any(|c| c.contains("jjkk") || c.contains(":wq"))
        );
    }

    #[test]
    fn what_is_typed_at_the_first_column_is_told_by_the_echo() {
        // The words of a prompt play no part: nothing is shown, so nothing is a command,
        // also when the shell's next prompt starts like the secret.
        let mut r = reader();
        r.output(b"\x1b[?2004hadmin$ ");
        r.input(b"read -s X\r");
        r.output(b"read -s X\r\n\x1b[?2004l\r");
        r.input(b"admin\r");
        r.output(b"\x1b[?2004hadmin$ ");
        r.input(b"ls\r");
        r.output(b"ls\r\nadmin\r\n\x1b[?2004l\r\x1b[?2004hadmin$ ");
        let lines = r.flush();
        // The prompt after `read` ends its output; the secret is told when the next line is.
        assert_eq!(text(&lines), ["read -s X", "admin", "ls"], "{lines:?}");
        assert_eq!(lines[1].secret.as_deref(), Some(""));
        assert!(lines[0].secret.is_none() && lines[2].secret.is_none());
    }

    #[test]
    fn a_hidden_answer_that_a_program_then_writes_stays_hidden() {
        for (command, shown) in [
            ("read -s X; whoami", ""),
            ("read -sp 'PIN: ' X; whoami", "PIN: "),
        ] {
            let mut r = reader();
            r.output(b"\x1b[?2004h$ ");
            r.input(format!("{command}\r").as_bytes());
            r.output(format!("{command}\r\n\x1b[?2004l\r{shown}").as_bytes());
            // Key by key, and the terminal says nothing until the line is in.
            for key in [&b"a"[..], b"d", b"m", b"i", b"n", b"\r"] {
                r.input(key);
            }
            r.output(b"admin\r\n\x1b[?2004h$ ");
            let lines = r.flush();
            let got: Vec<(String, bool)> = lines
                .iter()
                .map(|l| {
                    let text = String::from_utf8_lossy(&l.text).into_owned();
                    (text, l.secret.is_some())
                })
                .collect();
            assert!(got.contains(&("admin".to_owned(), true)), "{got:?}");
            assert!(!got.contains(&("admin".to_owned(), false)), "{got:?}");
        }
    }

    #[test]
    fn many_hidden_answers_do_not_hide_what_follows() {
        let mut r = reader();
        r.output(b"\x1b[?2004h$ ");
        r.input(b"for i in 1 2 3 4 5 6; do read -s X; done\r");
        r.output(b"for i in 1 2 3 4 5 6; do read -s X; done\r\n\x1b[?2004l\r");
        for n in 0..6 {
            r.input(format!("Zq7-{n}\r").as_bytes());
        }
        r.output(b"\x1b[?2004h$ ");
        r.input(b"whoami\r");
        r.output(b"whoami\r\nadmin\r\n\x1b[?2004l\r\x1b[?2004h$ ");
        let lines = r.take();
        assert_eq!(secrets(&lines).len(), 6, "{lines:?}");
        let mut lines = lines;
        lines.extend(r.flush());
        assert_eq!(
            commands(&lines),
            ["for i in 1 2 3 4 5 6; do read -s X; done", "whoami"]
        );
    }

    #[test]
    fn a_long_paste_stays_commands() {
        let mut r = reader();
        r.output(b"$ ");
        let script: String = (0..100).map(|n| format!("echo {n}\r")).collect();
        r.input(script.as_bytes());
        for n in 0..100 {
            r.output(format!("echo {n}\r\n{n}\r\n$ ").as_bytes());
        }
        let lines = r.flush();
        assert_eq!(secrets(&lines), []);
        assert_eq!(commands(&lines).len(), 100);
    }

    /// A bash that announces its lines: its prompt, and what it writes as it runs one.
    const PROMPT: &str = "\x1b[?2004huser@host:~$ ";
    const RAN: &str = "\r\n\x1b[?2004l\r";

    /// Each key echoed as it is typed, then Enter and what bash writes as it runs the line.
    fn entered(r: &mut LineReader, line: &str) {
        for b in line.bytes() {
            r.input(&[b]);
            r.output(&[b]);
        }
        r.input(b"\r");
        r.output(RAN.as_bytes());
    }

    /// Keys typed one at a time, which the terminal does not answer.
    fn keyed(r: &mut LineReader, keys: &str) {
        for b in keys.bytes() {
            r.input(&[b]);
        }
    }

    /// Answers typed behind one another with the echo off, and a program that then writes the
    /// last of them: none is a command, however many and however the later ones are sent.
    #[test]
    fn several_hidden_answers_in_a_row_are_secrets() {
        for answers in [
            &["first-one", "hunter2"][..],
            &["first-one", "second-one", "hunter2"],
        ] {
            for last_is_pasted in [false, true] {
                let reads = "read -s X; ".repeat(answers.len()) + "echo $X";
                let mut r = reader();
                r.output(PROMPT.as_bytes());
                entered(&mut r, &reads);
                for (n, answer) in answers.iter().enumerate() {
                    if last_is_pasted && n + 1 == answers.len() {
                        r.input(format!("{answer}\r").as_bytes());
                    } else {
                        keyed(&mut r, answer);
                        r.input(b"\r");
                    }
                }
                r.output(format!("hunter2\r\n{PROMPT}").as_bytes());
                entered(&mut r, "id");
                r.output(PROMPT.as_bytes());
                let lines = r.flush();
                let hidden: Vec<(String, String)> = answers
                    .iter()
                    .map(|a| ((*a).to_owned(), String::new()))
                    .collect();
                assert_eq!(secrets(&lines), hidden, "{last_is_pasted}: {lines:?}");
                assert_eq!(commands(&lines), [reads.as_str(), "id"], "{lines:?}");
            }
        }
    }

    /// Typed ahead of the shell, with each key echoed or all of them sent before the echo
    /// came: the shell draws the line again, and it is a command.
    #[test]
    fn a_command_typed_ahead_key_by_key_stays_a_command() {
        for outran in [false, true] {
            let mut r = reader();
            r.output(PROMPT.as_bytes());
            entered(&mut r, "sleep 3");
            for line in ["ls", "id"] {
                if outran {
                    keyed(&mut r, line);
                    r.input(b"\r");
                } else {
                    for b in line.bytes() {
                        r.input(&[b]);
                        r.output(&[b]);
                    }
                    r.input(b"\r");
                    r.output(b"\r\n");
                }
            }
            if outran {
                r.output(b"ls\r\nid\r\n");
            }
            r.output(format!("{PROMPT}ls{RAN}file\r\n{PROMPT}id{RAN}uid=0\r\n{PROMPT}").as_bytes());
            let lines = r.flush();
            assert_eq!(secrets(&lines), [], "{outran}: {lines:?}");
            assert_eq!(commands(&lines), ["sleep 3", "ls", "id"], "{lines:?}");
        }
        // A paste that a program reads, cut within a line before its echo came.
        let mut r = reader();
        r.output(PROMPT.as_bytes());
        entered(&mut r, "cat > x");
        r.input(b"first\rsec");
        r.input(b"ond\r");
        r.output(b"first\r\nsecond\r\n");
        let lines = r.flush();
        assert_eq!(secrets(&lines), [], "{lines:?}");
        assert_eq!(commands(&lines), ["cat > x", "first", "second"]);
    }

    /// A recalled or completed line drawn behind a prompt that is not the one before it: it is
    /// read, and the prompt is no part of it.
    #[test]
    fn an_edited_line_behind_a_changed_prompt_is_read_without_it() {
        let tmp = "\x1b[?2004huser@host:/tmp$ ";
        // Recalled, typed ahead in one packet with `cd`.
        let mut r = reader();
        r.output(PROMPT.as_bytes());
        r.input(b"cd /tmp\r\x1b[A\x1b[A\r");
        r.output(format!("cd /tmp{RAN}{tmp}ls -la{RAN}total 0\r\n{tmp}").as_bytes());
        let lines = r.flush();
        assert_eq!(commands(&lines), ["cd /tmp", "ls -la"], "{lines:?}");
        assert_eq!(secrets(&lines), []);
        // Completed: the typed text is no credential.
        let mut r = reader();
        r.output(PROMPT.as_bytes());
        r.input(b"cd /tmp\rcat /etc/pass\twd\r");
        r.output(format!("cd /tmp{RAN}{tmp}cat /etc/passwd {RAN}root:x\r\n{tmp}").as_bytes());
        let lines = r.flush();
        assert_eq!(
            commands(&lines),
            ["cd /tmp", "cat /etc/passwd"],
            "{lines:?}"
        );
        assert_eq!(secrets(&lines), []);
        // Recalled before the prompt of another user is drawn.
        let root = "\x1b[?2004hroot@host:~# ";
        let mut r = reader();
        r.output(PROMPT.as_bytes());
        entered(&mut r, "sudo -i");
        r.input(b"\x1b[A\r");
        r.output(format!("{root}cat /etc/shadow{RAN}x\r\n{root}").as_bytes());
        entered(&mut r, "id");
        r.output(root.as_bytes());
        let lines = r.flush();
        assert_eq!(
            commands(&lines),
            ["sudo -i", "cat /etc/shadow", "id"],
            "{lines:?}"
        );
    }

    /// An edited line of which nothing is read is counted, whatever became of it.
    #[test]
    fn an_edited_line_that_is_never_read_is_counted() {
        let withheld = |lines: &[Line]| lines.iter().filter(|l| l.withheld).count();
        // Drawn nowhere: the history held nothing.
        let mut r = reader();
        r.output(PROMPT.as_bytes());
        r.input(b"cd /tmp\r\x1b[A\x1b[A\r");
        r.output(format!("cd /tmp{RAN}{PROMPT}{RAN}{PROMPT}").as_bytes());
        let lines = r.flush();
        assert_eq!(commands(&lines), ["cd /tmp"], "{lines:?}");
        assert_eq!(withheld(&lines), 1, "{lines:?}");
        // Given up at an interrupt, and at the end of the session.
        for interrupt in [true, false] {
            let mut r = reader();
            r.output(PROMPT.as_bytes());
            r.input(b"\x1b[A\r");
            if interrupt {
                r.input(b"\x03");
            }
            let lines = r.flush();
            assert_eq!(withheld(&lines), 1, "{interrupt}: {lines:?}");
        }
        // Given up because too many wait.
        let mut r = reader();
        for _ in 0..MAX_WAITING + 3 {
            r.input(b"\x1b[A\r");
        }
        assert_eq!(withheld(&r.take()), 3);
        // An empty line is not one.
        let mut r = reader();
        r.output(PROMPT.as_bytes());
        r.input(b"\r");
        r.output(format!("{RAN}{PROMPT}").as_bytes());
        assert!(r.flush().is_empty());
    }

    /// The keys the terminal driver itself takes, in an answer it does not echo: what the
    /// program was given is the credential, and the lines behind keep their own text.
    #[test]
    fn the_drivers_keys_in_a_hidden_answer_move_no_evidence() {
        for (keys, given) in [
            ("wrong\x17Zq7-hunter2", "Zq7-hunter2"),
            ("Zq7-hunter2 wrong_2 \x17", "Zq7-hunter2 "),
            ("Zq7-hunter2/wrong\x17", "Zq7-hunter2/"),
            ("wrong\x15Zq7-hunter2", "Zq7-hunter2"),
            ("Zq7-huntr\x7fer2", "Zq7-hunter2"),
            ("Zq7-huntr\x08er2", "Zq7-hunter2"),
            // A key that is the program's to read.
            ("Zq7-hun\tter2", "Zq7-hunter2"),
        ] {
            // Key by key; sent whole; and sent whole with the next command behind it.
            for way in 0..3 {
                let mut r = reader();
                r.output(PROMPT.as_bytes());
                entered(&mut r, "read -s PW");
                match way {
                    0 => {
                        keyed(&mut r, keys);
                        r.input(b"\r");
                    }
                    1 => r.input(format!("{keys}\r").as_bytes()),
                    _ => r.input(format!("{keys}\rls\r").as_bytes()),
                }
                r.output(PROMPT.as_bytes());
                if way < 2 {
                    entered(&mut r, "ls");
                } else {
                    r.output(format!("ls{RAN}").as_bytes());
                }
                r.output(PROMPT.as_bytes());
                let lines = r.flush();
                assert_eq!(
                    secrets(&lines),
                    [(given.to_owned(), String::new())],
                    "{keys:?} {way}: {lines:?}"
                );
                assert_eq!(
                    commands(&lines),
                    ["read -s PW", "ls"],
                    "{keys:?} {way}: {lines:?}"
                );
            }
        }
    }

    #[test]
    fn a_password_corrected_at_its_prompt_is_what_the_program_was_given() {
        let mut r = reader();
        r.output(PROMPT.as_bytes());
        entered(&mut r, "sudo id");
        r.output(b"[sudo] password for user: ");
        keyed(&mut r, "wrong\x17hunter2");
        r.input(b"\r");
        r.output(format!("\r\nuid=0\r\n{PROMPT}").as_bytes());
        entered(&mut r, "id");
        r.output(PROMPT.as_bytes());
        let lines = r.flush();
        let asked = "[sudo] password for user:".to_owned();
        assert_eq!(
            secrets(&lines),
            [("hunter2".to_owned(), asked)],
            "{lines:?}"
        );
        assert_eq!(commands(&lines), ["sudo id", "id"], "{lines:?}");
    }

    /// The shell's next prompt, drawn on the row of a hidden answer with an editing key and
    /// followed by nothing: it is neither a command nor any part of one.
    #[test]
    fn a_prompt_alone_is_not_what_an_edited_line_was() {
        for next in [
            PROMPT,
            "\x1b[?2004huser@host:/tmp$ ",
            "\x1b[?2004h[user@host tmp]$ ",
        ] {
            for whole in [false, true] {
                let mut r = reader();
                r.output(PROMPT.as_bytes());
                entered(&mut r, "read -sp 'PIN: ' PW");
                r.output(b"PIN: ");
                if whole {
                    r.input(b"wrong\x17Zq7-hunter2\r");
                } else {
                    keyed(&mut r, "wrong\x17Zq7-hunter2");
                    r.input(b"\r");
                }
                r.output(next.as_bytes());
                let lines = r.flush();
                let asked = "PIN:".to_owned();
                assert_eq!(
                    secrets(&lines),
                    [("Zq7-hunter2".to_owned(), asked)],
                    "{next:?} {whole}: {lines:?}"
                );
                assert_eq!(commands(&lines), ["read -sp 'PIN: ' PW"], "{lines:?}");
            }
        }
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

    /// What was typed never appeared: whatever stands there, the line was not echoed.
    #[test]
    fn a_line_the_terminal_shows_otherwise_than_typed_is_hidden_input() {
        // A shell that announces its lines, and one that does not (dash).
        for announce in ["\x1b[?2004h", ""] {
            let mut r = reader();
            r.output(format!("{announce}$ ").as_bytes());
            r.input(b"wget http://192.0.2.7/x\r");
            r.output(b"ls -la\r\n$ ");
            let lines = r.flush();
            assert_eq!(text(&lines), ["wget http://192.0.2.7/x"], "{lines:?}");
            assert_eq!(lines[0].secret.as_deref(), Some("$"), "{lines:?}");
            // Masked, as a program that asks for a secret may.
            let mut r = reader();
            r.output(format!("{announce}key> ").as_bytes());
            r.input(b"s3cr3t\r");
            r.output(b"******\r\n");
            let lines = r.flush();
            assert_eq!(lines[0].secret.as_deref(), Some("key>"), "{lines:?}");
        }
        // A program run by the shell, or a shell inside it, with a shell's prompt.
        let mut r = reader();
        r.output(b"\x1b[?2004h$ \x1b[?2004l\r$ ");
        r.input(b"rm -rf /tmp/x\r");
        r.output(b"echo hi\r\n$ ");
        let lines = r.flush();
        assert_eq!(text(&lines), ["rm -rf /tmp/x"]);
        assert!(lines[0].secret.is_some(), "{lines:?}");
        // Echoed, with what another program wrote on the line.
        let mut r = reader();
        r.output(b"$ ");
        r.input(b"ls\r");
        r.output(b"ls[1]+ Done\r\n$ ");
        let lines = r.flush();
        assert_eq!(text(&lines), ["ls"]);
        assert_eq!(lines[0].shown.as_deref(), Some(&b"ls[1]+ Done"[..]));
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
    fn what_the_alternate_screen_echoes_is_reported_as_typed() {
        let mut r = reader();
        r.output(b"$ ");
        typed_without_prompt(&mut r, "vi x");
        r.output(b"\x1b[?1049h\x1b[H\x1b[2J~\r\n~\r\n\x1b[H");
        // Text typed into an editor shows; its command keys do not.
        for (keys, shown) in [
            (&b"i"[..], &b""[..]),
            (b"hello", b"hello"),
            (b"\r", b"\r\n"),
            (b"world", b"world"),
            (b"\r", b"\r\n"),
            (b"jjk\r", b"\x1b[H"),
        ] {
            r.input(keys);
            r.output(shown);
        }
        // The keys that quit a pager are no part of the next line.
        r.output(b"\x1b[?1049l$ \x1b[?1049h(END)");
        r.input(b"q");
        r.output(b"\x1b[?1049l\r\n$ ");
        typed(&mut r, "ls", "");
        let lines = r.settle();
        assert_eq!(commands(&lines), ["vi x", "world", "ls"], "{lines:?}");
        let alternate: Vec<(bool, bool)> =
            lines.iter().map(|l| (l.alternate, l.withheld)).collect();
        // `ihello` was not shown as typed, and nothing stood before the cursor; nor for `jjk`.
        assert_eq!(
            alternate,
            [
                (false, false),
                (true, true),
                (true, false),
                (true, true),
                (false, false)
            ],
            "{lines:?}"
        );
        assert!(lines.iter().all(|l| l.secret.is_none()), "{lines:?}");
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
        r.output(b"su\r\nPassword: ");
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
        for n in 0..MAX_WAITING + 68 {
            r.input(format!("echo {n}\r").as_bytes());
        }
        // Given up before anything could show them: counted, their text withheld.
        let given = r.take();
        assert_eq!(given.len(), 68);
        assert!(given.iter().all(|l| l.withheld && l.text.is_empty()));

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
