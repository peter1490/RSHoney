//! Byte-at-a-time line editor.

use std::collections::VecDeque;

use super::spec::{EditAction, EofOnEmpty, EofOnNonEmpty, TerminalSpec, UnknownKey};
use super::translate_newlines;

/// Result of asking the engine to complete the word before the cursor.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CompletionResult {
    /// Bytes before the cursor to erase first (a completion that replaces the word).
    pub erase: usize,
    /// Bytes to insert at the cursor.
    pub insert: Vec<u8>,
    /// Text to print on its own lines before the prompt and line are redrawn.
    pub listing: Option<Vec<u8>>,
    /// Ring the bell.
    pub bell: bool,
}

/// What the engine contributes to editing: completion and inline help.
pub trait LineAssist {
    /// Completes `before_cursor`.
    fn complete(&self, before_cursor: &[u8]) -> CompletionResult;
    /// Inline help for `before_cursor`, or `None` to insert the help key literally.
    fn help(&self, before_cursor: &[u8]) -> Option<Vec<u8>>;
}

/// No completion, no help.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoAssist;

impl LineAssist for NoAssist {
    fn complete(&self, _before_cursor: &[u8]) -> CompletionResult {
        CompletionResult::default()
    }
    fn help(&self, _before_cursor: &[u8]) -> Option<Vec<u8>> {
        None
    }
}

/// What a key produced.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EditOutcome {
    /// A complete line (without its terminator).
    Line(Vec<u8>),
    Interrupt,
    Eof,
    Suspend,
}

/// The line editor of one session.
#[derive(Debug)]
pub struct LineEditor {
    keymap: Vec<(Vec<u8>, EditAction)>,
    spec: TerminalSpec,
    max_line: usize,
    max_history: usize,
    buf: Vec<u8>,
    cursor: usize,
    prompt: Vec<u8>,
    pending: Vec<u8>,
    swallow: bool,
    secret: bool,
    /// A line read by a running command: no history, `^D` on an empty line ends input.
    input: bool,
    history: VecDeque<Vec<u8>>,
    hist_pos: Option<usize>,
    saved: Vec<u8>,
    requeued: Vec<u8>,
}

const MAX_PENDING_SEQ: usize = 16;

impl LineEditor {
    /// An editor for `spec`. `max_line` and `max_history` are the session limits; the
    /// product's own `max_line` applies if smaller.
    pub fn new(spec: &TerminalSpec, max_line: usize, max_history: usize) -> Self {
        let max_line = spec.max_line.map_or(max_line, |m| m.min(max_line));
        Self {
            keymap: spec.compiled_keymap(),
            spec: spec.clone(),
            max_line,
            max_history,
            buf: Vec::new(),
            cursor: 0,
            prompt: Vec::new(),
            pending: Vec::new(),
            swallow: false,
            secret: false,
            input: false,
            history: VecDeque::new(),
            hist_pos: None,
            saved: Vec::new(),
            requeued: Vec::new(),
        }
    }

    /// Starts a new line after `prompt` has been written.
    pub fn begin(&mut self, prompt: &[u8]) {
        self.begin_inner(prompt, false);
    }

    /// Starts a secret line (no echo, no history, no completion or help).
    pub fn begin_secret(&mut self, prompt: &[u8]) {
        self.begin_inner(prompt, true);
    }

    /// Starts a line read by a running command (`cat`, `read`): echoed unless `echo` is
    /// false, kept out of the history, ended by `^D` on an empty line.
    pub fn begin_input(&mut self, prompt: &[u8], echo: bool) {
        self.begin_inner(prompt, !echo);
        self.input = true;
    }

    fn begin_inner(&mut self, prompt: &[u8], secret: bool) {
        self.input = false;
        self.prompt = prompt.to_vec();
        self.buf.clear();
        self.cursor = 0;
        self.pending.clear();
        self.secret = secret;
        self.hist_pos = None;
        self.saved.clear();
    }

    /// The line as typed so far.
    pub fn buffer(&self) -> &[u8] {
        &self.buf
    }

    /// Cursor position in bytes.
    pub fn cursor(&self) -> usize {
        self.cursor
    }

    /// Replaces the stored history (oldest first) and returns the previous one; used for
    /// per-mode histories.
    pub fn swap_history(&mut self, history: VecDeque<Vec<u8>>) -> VecDeque<Vec<u8>> {
        self.hist_pos = None;
        std::mem::replace(&mut self.history, history)
    }

    /// Whether the terminal keeps one history per mode.
    pub fn per_mode_history(&self) -> bool {
        self.spec.history.per_mode
    }

    /// Stored history, oldest first.
    pub fn history(&self) -> impl Iterator<Item = &[u8]> {
        self.history.iter().map(Vec::as_slice)
    }

    fn echo_on(&self) -> bool {
        self.spec.echo && !self.secret
    }

    /// Feeds one input byte. Bytes to send back to the terminal are appended to `out`.
    pub fn feed(
        &mut self,
        byte: u8,
        assist: &dyn LineAssist,
        out: &mut Vec<u8>,
    ) -> Option<EditOutcome> {
        if self.swallow {
            self.swallow = false;
            if self.spec.swallow_after_cr.contains(&byte) {
                return None;
            }
        }
        self.pending.push(byte);
        loop {
            if self.pending.is_empty() {
                return None;
            }
            let exact = self
                .keymap
                .iter()
                .find(|(seq, _)| *seq == self.pending)
                .map(|(_, a)| *a);
            let longer = self
                .keymap
                .iter()
                .any(|(seq, _)| seq.len() > self.pending.len() && seq.starts_with(&self.pending));
            if longer && self.pending.len() < MAX_PENDING_SEQ {
                return None;
            }
            if let Some(action) = exact {
                let seq = std::mem::take(&mut self.pending);
                return self.act(action, &seq, assist, out);
            }
            // Not a complete binding: the longest bound prefix, if any, acts first.
            let best = self
                .keymap
                .iter()
                .filter(|(seq, _)| self.pending.starts_with(seq))
                .max_by_key(|(seq, _)| seq.len())
                .map(|(seq, a)| (seq.len(), *a));
            if let Some((n, action)) = best {
                let rest = self.pending.split_off(n);
                let seq = std::mem::replace(&mut self.pending, rest);
                if let Some(o) = self.act(action, &seq, assist, out) {
                    // Remaining bytes are type-ahead for the next line.
                    let rest = std::mem::take(&mut self.pending);
                    self.requeue(rest);
                    return Some(o);
                }
                continue;
            }
            let first = self.pending.first().copied().unwrap_or(0);
            if first == 0x1b {
                if !escape_complete(&self.pending) && self.pending.len() < MAX_PENDING_SEQ {
                    return None;
                }
                let seq = std::mem::take(&mut self.pending);
                self.unknown(&seq, out);
                return None;
            }
            // A single unbound byte.
            let rest = self.pending.split_off(1);
            self.pending.clear();
            if first < 0x20 || first == 0x7f {
                match self.spec.unknown_key {
                    UnknownKey::Insert => self.insert(&[first], out),
                    UnknownKey::Bell => self.bell(out),
                    UnknownKey::Drop => {}
                }
            } else {
                self.insert(&[first], out);
            }
            self.pending = rest;
        }
    }

    /// Bytes that arrived after a submitted line inside one escape lookahead. They are
    /// replayed into the next line by the caller via [`LineEditor::take_requeued`].
    fn requeue(&mut self, rest: Vec<u8>) {
        self.requeued.extend(rest);
    }

    /// Input bytes that followed the key that ended the last line; the caller feeds them
    /// again after the next [`LineEditor::begin`].
    pub fn take_requeued(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.requeued)
    }

    fn unknown(&mut self, seq: &[u8], out: &mut Vec<u8>) {
        match self.spec.unknown_key {
            UnknownKey::Insert => self.insert(seq, out),
            UnknownKey::Bell => self.bell(out),
            UnknownKey::Drop => {}
        }
    }

    fn bell(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(self.spec.texts.bell.as_bytes());
    }

    fn left_n(&self, n: usize, out: &mut Vec<u8>) {
        if self.echo_on() {
            for _ in 0..n {
                out.extend_from_slice(self.spec.texts.left.as_bytes());
            }
        }
    }

    fn insert(&mut self, bytes: &[u8], out: &mut Vec<u8>) {
        for &b in bytes {
            if self.buf.len() >= self.max_line {
                self.bell(out);
                return;
            }
            let at = self.cursor.min(self.buf.len());
            self.buf.insert(at, b);
            self.cursor = at + 1;
            if self.echo_on() {
                out.extend_from_slice(self.buf.get(at..).unwrap_or_default());
                let tail = self.buf.len() - self.cursor;
                self.left_n(tail, out);
            }
        }
    }

    fn erase_back(&mut self, out: &mut Vec<u8>) -> bool {
        if self.cursor == 0 {
            if self.spec.bell_at_edges {
                self.bell(out);
            }
            return false;
        }
        self.cursor -= 1;
        self.buf.remove(self.cursor);
        if self.echo_on() {
            if self.cursor == self.buf.len() {
                out.extend_from_slice(self.spec.texts.erase.as_bytes());
            } else {
                out.extend_from_slice(self.spec.texts.left.as_bytes());
                out.extend_from_slice(self.buf.get(self.cursor..).unwrap_or_default());
                out.push(b' ');
                let tail = self.buf.len() - self.cursor + 1;
                self.left_n(tail, out);
            }
        }
        true
    }

    fn delete_forward(&mut self, out: &mut Vec<u8>) {
        if self.cursor >= self.buf.len() {
            if self.spec.bell_at_edges {
                self.bell(out);
            }
            return;
        }
        self.buf.remove(self.cursor);
        if self.echo_on() {
            out.extend_from_slice(self.buf.get(self.cursor..).unwrap_or_default());
            out.push(b' ');
            let tail = self.buf.len() - self.cursor + 1;
            self.left_n(tail, out);
        }
    }

    fn clear_line(&mut self, out: &mut Vec<u8>) {
        if self.echo_on() {
            out.extend_from_slice(self.buf.get(self.cursor..).unwrap_or_default());
            for _ in 0..self.buf.len() {
                out.extend_from_slice(self.spec.texts.erase.as_bytes());
            }
        }
        self.buf.clear();
        self.cursor = 0;
    }

    fn replace_line(&mut self, new: Vec<u8>, out: &mut Vec<u8>) {
        self.clear_line(out);
        let new: Vec<u8> = new.into_iter().take(self.max_line).collect();
        if self.echo_on() {
            out.extend_from_slice(&new);
        }
        self.cursor = new.len();
        self.buf = new;
    }

    fn redraw(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.prompt);
        if self.echo_on() {
            out.extend_from_slice(&self.buf);
            let tail = self.buf.len() - self.cursor.min(self.buf.len());
            self.left_n(tail, out);
        }
    }

    fn newline(&self) -> &[u8] {
        self.spec.newline.as_bytes()
    }

    fn act(
        &mut self,
        action: EditAction,
        seq: &[u8],
        assist: &dyn LineAssist,
        out: &mut Vec<u8>,
    ) -> Option<EditOutcome> {
        // In a secret line only submission, erasure and control keys are active.
        let action = if self.secret {
            match action {
                EditAction::Submit
                | EditAction::Erase
                | EditAction::KillLine
                | EditAction::Interrupt
                | EditAction::Eof
                | EditAction::Suspend
                | EditAction::Ignore
                | EditAction::Bell => action,
                _ => EditAction::Insert,
            }
        } else {
            action
        };
        match action {
            EditAction::Insert => self.insert(seq, out),
            EditAction::Submit => {
                out.extend_from_slice(self.spec.submit_echo.as_bytes());
                self.swallow = seq.last() == Some(&b'\r');
                let line = std::mem::take(&mut self.buf);
                self.cursor = 0;
                if !self.secret && !self.input {
                    self.remember(&line);
                }
                return Some(EditOutcome::Line(line));
            }
            EditAction::Erase => {
                self.erase_back(out);
            }
            EditAction::DeleteForward => self.delete_forward(out),
            EditAction::KillLine => self.clear_line(out),
            EditAction::KillToEnd => {
                let tail = self.buf.len().saturating_sub(self.cursor);
                if self.echo_on() {
                    out.extend(std::iter::repeat_n(b' ', tail));
                }
                self.left_n(tail, out);
                self.buf.truncate(self.cursor);
            }
            EditAction::KillWord => {
                while self.cursor > 0 && self.buf.get(self.cursor - 1).is_some_and(|b| *b == b' ') {
                    self.erase_back(out);
                }
                while self.cursor > 0 && self.buf.get(self.cursor - 1).is_some_and(|b| *b != b' ') {
                    self.erase_back(out);
                }
            }
            EditAction::Left => {
                if self.cursor > 0 {
                    self.cursor -= 1;
                    self.left_n(1, out);
                } else if self.spec.bell_at_edges {
                    self.bell(out);
                }
            }
            EditAction::Right => {
                if let Some(b) = self.buf.get(self.cursor) {
                    if self.echo_on() {
                        out.push(*b);
                    }
                    self.cursor += 1;
                } else if self.spec.bell_at_edges {
                    self.bell(out);
                }
            }
            EditAction::Home => {
                self.left_n(self.cursor, out);
                self.cursor = 0;
            }
            EditAction::End => {
                if self.echo_on() {
                    out.extend_from_slice(self.buf.get(self.cursor..).unwrap_or_default());
                }
                self.cursor = self.buf.len();
            }
            EditAction::HistoryPrev => {
                let len = self.history.len();
                let next = match self.hist_pos {
                    None if len > 0 => Some(len - 1),
                    Some(p) if p > 0 => Some(p - 1),
                    _ => None,
                };
                match next {
                    Some(p) => {
                        if self.hist_pos.is_none() {
                            self.saved = self.buf.clone();
                        }
                        self.hist_pos = Some(p);
                        let line = self.history.get(p).cloned().unwrap_or_default();
                        self.replace_line(line, out);
                    }
                    None => {
                        if self.spec.bell_at_edges {
                            self.bell(out);
                        }
                    }
                }
            }
            EditAction::HistoryNext => match self.hist_pos {
                Some(p) if p + 1 < self.history.len() => {
                    self.hist_pos = Some(p + 1);
                    let line = self.history.get(p + 1).cloned().unwrap_or_default();
                    self.replace_line(line, out);
                }
                Some(_) => {
                    self.hist_pos = None;
                    let saved = std::mem::take(&mut self.saved);
                    self.replace_line(saved, out);
                }
                None => {
                    if self.spec.bell_at_edges {
                        self.bell(out);
                    }
                }
            },
            EditAction::Complete => {
                let before = self.buf.get(..self.cursor).unwrap_or_default().to_vec();
                let r = assist.complete(&before);
                for _ in 0..r.erase.min(self.cursor) {
                    self.erase_back(out);
                }
                self.insert(&r.insert, out);
                if r.bell {
                    self.bell(out);
                }
                if let Some(listing) = r.listing {
                    out.extend_from_slice(self.newline());
                    let nl = self.newline().to_vec();
                    out.extend_from_slice(&translate_newlines(&listing, &nl));
                    self.redraw(out);
                }
            }
            EditAction::Help => {
                let before = self.buf.get(..self.cursor).unwrap_or_default().to_vec();
                match assist.help(&before) {
                    Some(text) => {
                        out.extend_from_slice(self.spec.texts.help.as_bytes());
                        let nl = self.newline().to_vec();
                        out.extend_from_slice(&translate_newlines(&text, &nl));
                        self.redraw(out);
                    }
                    None => self.insert(seq, out),
                }
            }
            EditAction::Redraw => {
                out.extend_from_slice(self.spec.texts.redraw.as_bytes());
                self.redraw(out);
            }
            EditAction::Interrupt => {
                out.extend_from_slice(self.spec.texts.interrupt.as_bytes());
                self.buf.clear();
                self.cursor = 0;
                return Some(EditOutcome::Interrupt);
            }
            EditAction::Eof => {
                if self.buf.is_empty() && self.input {
                    return Some(EditOutcome::Eof);
                }
                if self.buf.is_empty() {
                    match self.spec.eof_on_empty {
                        EofOnEmpty::Logout => {
                            out.extend_from_slice(self.spec.texts.eof.as_bytes());
                            return Some(EditOutcome::Eof);
                        }
                        EofOnEmpty::Ignore => {}
                        EofOnEmpty::Bell => self.bell(out),
                    }
                } else {
                    match self.spec.eof_on_non_empty {
                        EofOnNonEmpty::DeleteForward => self.delete_forward(out),
                        EofOnNonEmpty::Ignore => {}
                        EofOnNonEmpty::Bell => self.bell(out),
                    }
                }
            }
            EditAction::Suspend => {
                out.extend_from_slice(self.spec.texts.suspend.as_bytes());
                self.buf.clear();
                self.cursor = 0;
                return Some(EditOutcome::Suspend);
            }
            EditAction::Ignore => {}
            EditAction::Bell => self.bell(out),
        }
        None
    }

    fn remember(&mut self, line: &[u8]) {
        if !self.spec.history.enabled || line.is_empty() || self.max_history == 0 {
            return;
        }
        if self.spec.history.skip_space_prefixed && line.first() == Some(&b' ') {
            return;
        }
        if self.spec.history.skip_duplicates && self.history.back().is_some_and(|l| l == line) {
            return;
        }
        if self.history.len() >= self.max_history {
            self.history.pop_front();
        }
        self.history.push_back(line.to_vec());
    }
}

/// Whether an escape sequence starting with ESC is complete (ECMA-48 CSI / SS3 / two-byte).
fn escape_complete(seq: &[u8]) -> bool {
    match seq.get(1) {
        None => false,
        Some(b'[') => seq.iter().skip(2).any(|b| (0x40..=0x7e).contains(b)),
        Some(b'O') => seq.len() >= 3,
        Some(_) => true,
    }
}
