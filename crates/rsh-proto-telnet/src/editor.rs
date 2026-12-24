//! The line editor: terminators, erase and kill keys, echo, the line limit and keystroke
//! timing. Runs on clean data (after `IAC` decoding).

use std::collections::VecDeque;

use crate::events::{LineEnd, LineFate};
use crate::persona::{Echo, InputRules, NonPrintable, OverLong, Terminator, TtyRules};

/// Settings the editor needs, borrowed from the persona.
#[derive(Clone, Copy)]
pub(crate) struct EditorConfig<'a> {
    pub input: &'a InputRules,
    /// Terminators in force (`line_endings`, or `binary_line_endings` in binary mode).
    pub endings: &'a [Terminator],
    pub line_max: usize,
    pub over_long: &'a OverLong,
    pub max_gaps: usize,
    /// Whether the newline is echoed when nothing else is.
    pub newline_without_echo: bool,
    /// The client performs `BINARY`.
    pub binary: bool,
    /// The program has put the stripping of the eighth bit back, whatever `binary` says.
    pub strip_restored: bool,
    /// Bytes of reprinted text produced per connection; past it only the key and the newline.
    pub reprint_max: u64,
}

impl EditorConfig<'_> {
    fn accepts(&self, t: Terminator) -> bool {
        self.endings.contains(&t)
    }

    fn tty(&self) -> Option<&TtyRules> {
        self.input.tty.as_ref()
    }

    fn echo_control(&self) -> bool {
        self.tty().is_some_and(|t| t.echo_control)
    }

    /// The byte as the terminal takes it.
    fn seen(&self, raw: u8) -> u8 {
        if self.input.strip_high_bit_unless_binary && (!self.binary || self.strip_restored) {
            raw & 0x7f
        } else {
            raw
        }
    }

    /// Whether `data` holds a signal key that makes the terminal flush its input. `literal`
    /// carries a pending literal-next from one piece to the next.
    pub fn flushes(&self, data: &[u8], literal: &mut bool) -> bool {
        let Some(tty) = self.tty().filter(|t| !t.no_flush) else {
            return false;
        };
        for &raw in data {
            if std::mem::take(literal) {
                continue;
            }
            let b = self.seen(raw);
            if tty.start.contains(&b) || tty.stop.contains(&b) {
                continue;
            }
            if tty.signals.iter().any(|s| s.byte == b) {
                return true;
            }
            *literal = tty.literal_next.contains(&b);
        }
        false
    }
}

/// A finished line.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Completed {
    pub raw: Vec<u8>,
    pub raw_dropped: usize,
    pub edited: Vec<u8>,
    pub end: LineEnd,
    pub fate: LineFate,
    pub keystrokes: u32,
    pub arrivals: u32,
    pub gaps_ms: Vec<u32>,
    pub duration_ms: u64,
    pub binary: bool,
}

/// What a call to [`LineEditor::feed`] stopped on.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Stop {
    /// A line ended.
    Line(Completed),
    /// The line limit was hit with `over_long: disconnect`.
    Overflow,
    /// A signal character: the pending line was thrown away.
    Signal(u8),
    /// An end-of-file character; `empty` when nothing was typed (since the last one held).
    Eof { empty: bool, after_hold: bool },
}

/// What the terminal's echo buffer holds of the reprints of one read.
struct Ring {
    /// Where in the output the first reprint began.
    from: usize,
    /// Up to where `ops` counts.
    counted: usize,
    /// Buffer operations since `from`: one per byte, the `CR` added to a newline excepted.
    ops: usize,
    /// Positions of the second byte of each `^X` written by a reprint.
    pairs: Vec<usize>,
    /// The newest operations, at most as many as are replayed, and how many they are.
    newest: VecDeque<(u8, Op)>,
    newest_ops: usize,
    /// The buffer has been overrun.
    overrun: bool,
}

/// What a byte of the echo buffer's output is.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Op {
    /// One operation.
    Whole,
    /// The second byte of a `^X`: a buffer is not read from the middle of one.
    Second,
    /// The `CR` output processing puts before a newline: no operation of the buffer.
    Added,
}

impl Ring {
    fn new(start: usize) -> Self {
        Self {
            from: start,
            counted: start,
            ops: 0,
            pairs: Vec::new(),
            newest: VecDeque::new(),
            newest_ops: 0,
            overrun: false,
        }
    }

    /// Remembers the newest `replay` operations of what was added.
    fn remember(&mut self, at: usize, byte: u8, added: bool, replay: usize) {
        let op = if added {
            Op::Added
        } else if self.pairs.binary_search(&at).is_ok() {
            Op::Second
        } else {
            Op::Whole
        };
        self.newest.push_back((byte, op));
        if op != Op::Added {
            self.newest_ops = self.newest_ops.saturating_add(1);
        }
        while self.newest_ops > replay {
            match self.newest.pop_front() {
                Some((_, Op::Added)) => {}
                Some(_) => self.newest_ops = self.newest_ops.saturating_sub(1),
                None => break,
            }
        }
    }

    /// What is written again after the buffer was overrun.
    fn replayed(self) -> Vec<u8> {
        self.newest
            .into_iter()
            .skip_while(|(_, op)| *op == Op::Second)
            .map(|(b, _)| b)
            .collect()
    }
}

/// Output of the programs on the terminal held while it is stopped is cut here.
const HELD_PROGRAM_MAX: usize = 1 << 20;

#[derive(Default)]
pub(crate) struct LineEditor {
    /// Columns the echo of each byte of `buf` used.
    widths: Vec<u8>,
    /// Their sum.
    columns: u32,
    /// Bytes at the start of `buf` that an end-of-file character has handed to the program:
    /// the terminal can no longer erase or reprint them.
    committed: usize,
    /// What the terminal's echo buffer will write again after it was overrun, and where in
    /// the output of the running [`Self::feed`] the key that overran it ended.
    stale: Vec<u8>,
    stale_at: Option<usize>,
    /// Output column at which the pending line's echo starts (after the prompt).
    column: u32,
    /// Columns of the pending line that earlier reads had typed, and so already echoed.
    earlier_columns: u32,
    literal: bool,
    stopped: bool,
    held_echo: Vec<u8>,
    /// What programs wrote while the terminal was stopped.
    held_program: Vec<u8>,
    /// In the output of the running [`Self::feed`]: where its own echo began, and where the
    /// output released by a start character ended.
    feed_from: usize,
    released_to: Option<usize>,
    ring: Option<Ring>,
    /// Reprinted bytes of this connection.
    reprinted: u64,
    held_eof: bool,
    typed_since_eof: bool,
    swallow_read: u64,
    buf: Vec<u8>,
    raw: Vec<u8>,
    raw_dropped: usize,
    pending_cr: bool,
    swallow: bool,
    over_long: bool,
    binary: bool,
    keystrokes: u32,
    arrivals: u32,
    gaps: Vec<u32>,
    first_ms: Option<u64>,
    last_ms: u64,
    last_read: u64,
}

fn printable(b: u8, high_printable: bool) -> bool {
    (b >= 0x20 && b != 0x7f && (b < 0x80 || high_printable)) || b == b'\t'
}

impl LineEditor {
    /// Whether anything of a line has been typed.
    pub fn started(&self) -> bool {
        self.first_ms.is_some()
    }

    /// Columns the echo of the pending line uses.
    fn line_columns(&self) -> u32 {
        self.columns
    }

    /// Empties the line.
    fn clear_line(&mut self) {
        self.buf.clear();
        self.widths.clear();
        self.columns = 0;
        self.committed = 0;
    }

    /// Where the cursor is: the column the line started at plus its echo.
    pub fn cursor_column(&self) -> u32 {
        self.column.wrapping_add(self.line_columns())
    }

    /// Echo outside the line was taken back.
    pub fn retreat_column(&mut self, columns: u32) {
        self.column = self.column.saturating_sub(columns);
    }

    /// Whether an `LF` or `NUL` of a `CR` ending is still to be swallowed.
    pub fn swallow_pending(&self) -> bool {
        self.swallow
    }

    /// Restarts a stopped terminal and writes what it held.
    pub fn start_output(&mut self, out: &mut Vec<u8>) {
        self.stopped = false;
        out.append(&mut self.held_echo);
        out.append(&mut self.held_program);
    }

    /// The column the next line starts at: a prompt was written.
    pub fn set_column(&mut self, column: u32) {
        self.column = column;
    }

    /// Text echoed outside the line moved the cursor.
    pub fn advance_column(&mut self, columns: u32) {
        self.column = self.column.wrapping_add(columns);
    }

    /// A signal throws the line away, with what of its echo has not been written: the next
    /// line starts after what earlier reads had echoed.
    fn flush_signal(&mut self) {
        let kept = self.earlier_columns.min(self.line_columns());
        self.advance_column(kept);
        self.reset();
        // A signal character also restarts stopped output, without the echo that waited.
        self.stopped = false;
        self.held_echo.clear();
        self.stale.clear();
    }

    /// Whether the terminal's output is stopped.
    pub fn is_stopped(&self) -> bool {
        self.stopped
    }

    /// Whether a program is blocked writing to the stopped terminal.
    pub fn program_blocked(&self) -> bool {
        self.stopped && !self.held_program.is_empty()
    }

    /// Bytes of program output waiting for the start character.
    pub fn held_program_len(&self) -> usize {
        self.held_program.len()
    }

    /// Output of a program on the terminal: written, or held while the terminal is stopped.
    pub fn write_program(&mut self, bytes: &[u8], out: &mut Vec<u8>) {
        if !self.stopped {
            out.append(&mut self.stale);
        }
        if self.stopped {
            let room = HELD_PROGRAM_MAX.saturating_sub(self.held_program.len());
            self.held_program
                .extend_from_slice(bytes.get(..bytes.len().min(room)).unwrap_or_default());
        } else {
            self.release_program(out);
            out.extend_from_slice(bytes);
        }
    }

    /// Writes what programs had held, once the terminal runs again.
    pub fn release_program(&mut self, out: &mut Vec<u8>) {
        if !self.stopped {
            out.append(&mut self.held_program);
        }
    }

    /// Where the output released during the last [`Self::feed`] ends, if it released any.
    pub fn take_released(&mut self) -> Option<usize> {
        self.released_to.take()
    }

    /// An `IAC` sequence came between a `CR` ending and what follows it.
    pub fn cancel_swallow(&mut self) {
        self.swallow = false;
    }

    /// The program throws away what was typed and not read: the line, which is returned, but
    /// not the terminal's pending literal-next.
    pub fn flush_input(&mut self, over: &OverLong) -> Option<Completed> {
        let (literal, swallow, swallow_read) = (self.literal, self.swallow, self.swallow_read);
        let line = self.take_unterminated(over);
        self.reset();
        self.literal = literal;
        self.swallow = swallow;
        self.swallow_read = swallow_read;
        line
    }

    fn note_byte(&mut self, b: u8, read: u64, now_ms: u64, cfg: &EditorConfig<'_>) {
        match self.first_ms {
            None => {
                self.earlier_columns = 0;
                self.first_ms = Some(now_ms);
                self.arrivals = 1;
                self.last_read = read;
            }
            Some(_) if read != self.last_read => {
                self.earlier_columns = self.line_columns();
                self.arrivals = self.arrivals.saturating_add(1);
                if self.gaps.len() < cfg.max_gaps {
                    let gap = now_ms.saturating_sub(self.last_ms);
                    self.gaps.push(u32::try_from(gap).unwrap_or(u32::MAX));
                }
                self.last_read = read;
            }
            Some(_) => {}
        }
        self.last_ms = now_ms;
        self.keystrokes = self.keystrokes.saturating_add(1);
        if self.raw.len() < cfg.line_max.saturating_mul(2) {
            self.raw.push(b);
        } else {
            self.raw_dropped = self.raw_dropped.saturating_add(1);
        }
    }

    fn finish(&mut self, end: LineEnd, over: &OverLong) -> Completed {
        let fate = match (self.over_long, over) {
            (false, _) => LineFate::Used,
            (true, OverLong::Discard) => LineFate::Discarded,
            (true, _) => LineFate::Truncated,
        };
        let edited = std::mem::take(&mut self.buf);
        self.clear_line();
        self.column = 0;
        self.literal = false;
        self.held_eof = false;
        let binary = self.binary || std::str::from_utf8(&edited).is_err();
        let c = Completed {
            raw: std::mem::take(&mut self.raw),
            raw_dropped: self.raw_dropped,
            edited,
            end,
            fate,
            keystrokes: self.keystrokes,
            arrivals: self.arrivals,
            gaps_ms: std::mem::take(&mut self.gaps),
            duration_ms: self
                .last_ms
                .saturating_sub(self.first_ms.unwrap_or(self.last_ms)),
            binary,
        };
        self.raw_dropped = 0;
        self.pending_cr = false;
        self.over_long = false;
        self.binary = false;
        self.keystrokes = 0;
        self.arrivals = 0;
        self.first_ms = None;
        c
    }

    /// The line so far, for a connection that ended mid-line.
    pub fn take_unterminated(&mut self, over: &OverLong) -> Option<Completed> {
        if !self.started() {
            return None;
        }
        Some(self.finish(LineEnd::Unterminated, over))
    }

    /// Discards the current line (an interrupt).
    pub fn reset(&mut self) {
        self.clear_line();
        self.literal = false;
        self.held_eof = false;
        self.raw.clear();
        self.raw_dropped = 0;
        self.pending_cr = false;
        self.swallow = false;
        self.over_long = false;
        self.binary = false;
        self.keystrokes = 0;
        self.arrivals = 0;
        self.gaps.clear();
        self.first_ms = None;
    }

    /// Columns the echo of `b` uses when it follows what is in the line.
    fn width_of(&self, b: u8, cfg: &EditorConfig<'_>) -> u8 {
        Self::width_at(b, self.column.wrapping_add(self.line_columns()), cfg)
    }

    /// Columns the echo of `b` uses at output column `column`.
    fn width_at(b: u8, column: u32, cfg: &EditorConfig<'_>) -> u8 {
        if cfg.tty().is_none() {
            return 1;
        }
        let control = b < 0x20 || b == 0x7f;
        match b {
            b'\t' => u8::try_from(8 - column % 8).unwrap_or(8),
            _ if control => {
                if cfg.echo_control() {
                    2
                } else {
                    0
                }
            }
            _ => 1,
        }
    }

    /// Writes the echo of one byte of the line, which uses `width` columns.
    fn echo_byte(b: u8, width: u8, echo: Echo, cfg: &EditorConfig<'_>, out: &mut Vec<u8>) {
        if b == b'\t' && echo == Echo::Chars && cfg.tty().is_some_and(|t| t.expand_tabs) {
            out.extend(std::iter::repeat_n(b' ', usize::from(width)));
            return;
        }
        let is_printable = printable(b, cfg.input.high_bytes_printable);
        match echo {
            Echo::None => {}
            Echo::Asterisks => {
                if is_printable {
                    out.push(b'*');
                }
            }
            Echo::Chars => {
                if is_printable {
                    out.push(b);
                } else if cfg.echo_control() && (b < 0x20 || b == 0x7f) {
                    out.extend_from_slice(&[b'^', b ^ 0x40]);
                }
            }
        }
    }

    /// Takes back the columns of the last byte of the line.
    fn pop_char(&mut self, echo: Echo, cfg: &EditorConfig<'_>, out: &mut Vec<u8>) -> bool {
        if self.buf.len() <= self.committed {
            return false;
        }
        let Some(b) = self.buf.pop() else {
            return false;
        };
        let w = self.widths.pop().unwrap_or(1);
        self.columns = self.columns.saturating_sub(u32::from(w));
        if echo != Echo::None {
            for _ in 0..w {
                if b == b'\t' && cfg.tty().is_some() {
                    out.push(8);
                } else {
                    out.extend_from_slice(&cfg.input.erase_echo.0);
                }
            }
        }
        true
    }

    /// Removes the last character, echoing its columns when echo is on.
    pub fn erase_char(&mut self, echo: Echo, cfg: &EditorConfig<'_>, out: &mut Vec<u8>) {
        self.pop_char(echo, cfg, out);
    }

    /// Empties the line, echoing `kill_echo` or one `erase_echo` per column.
    pub fn kill_line(&mut self, echo: Echo, cfg: &EditorConfig<'_>, out: &mut Vec<u8>) {
        if echo != Echo::None
            && self.buf.len() > self.committed
            && let Some(once) = &cfg.input.kill_echo
        {
            out.extend_from_slice(&once.0);
            self.buf.truncate(self.committed);
            self.widths.truncate(self.committed);
            self.columns = self.widths.iter().map(|w| u32::from(*w)).sum();
            return;
        }
        let start = out.len();
        while self.pop_char(echo, cfg, out) {}
        self.through_echo_buffer(start, cfg, out);
    }

    /// What one key produced from `start` on passes the terminal's echo buffer: beyond its
    /// size the oldest is lost.
    fn through_echo_buffer(&mut self, start: usize, cfg: &EditorConfig<'_>, out: &mut Vec<u8>) {
        let Some(tty) = cfg.tty() else {
            return;
        };
        let ring = self.ring.get_or_insert_with(|| Ring::new(start));
        Self::overwrite(ring, tty, out);
        if ring.overrun {
            self.stale_at = Some(out.len());
        }
    }

    /// The keys of this call are through the echo buffer: after an overrun its newest
    /// content waits to be written again.
    fn end_ring(&mut self) {
        if let Some(ring) = self.ring.take()
            && ring.overrun
        {
            self.stale = ring.replayed();
        }
    }

    /// `VWERASE`: trailing non-word characters, then the word.
    fn erase_word(&mut self, echo: Echo, cfg: &EditorConfig<'_>, out: &mut Vec<u8>) {
        let latin1 = cfg.tty().is_some_and(|t| t.latin1_words);
        let start = out.len();
        let mut in_word = false;
        while let Some(&c) = self.buf.last() {
            let word = c.is_ascii_alphanumeric()
                || c == b'_'
                || (latin1 && matches!(c, 0xc0..=0xd6 | 0xd8..=0xf6 | 0xf8..=0xff));
            if word {
                in_word = true;
            } else if in_word {
                break;
            }
            if !self.pop_char(echo, cfg, out) {
                break;
            }
        }
        self.through_echo_buffer(start, cfg, out);
    }

    /// `VREPRINT`: the character, a newline, then the line.
    fn reprint(&mut self, key: u8, echo: Echo, cfg: &EditorConfig<'_>, out: &mut Vec<u8>) {
        if echo == Echo::None {
            return;
        }
        let start = out.len();
        let ring = self.ring.get_or_insert_with(|| Ring::new(start));
        let caret = |b: u8, out: &Vec<u8>, pairs: &mut Vec<usize>| {
            if (b < 0x20 || b == 0x7f) && b != b'\t' && cfg.echo_control() {
                pairs.push(out.len().saturating_sub(1));
            }
        };
        Self::echo_byte(key, 1, echo, cfg, out);
        caret(key, out, &mut ring.pairs);
        out.extend_from_slice(&cfg.input.echo_newline.0);
        // The line starts again at the left margin.
        self.column = 0;
        if self.reprinted < cfg.reprint_max {
            let mut column = 0u32;
            for (i, (&b, width)) in self.buf.iter().zip(self.widths.iter_mut()).enumerate() {
                if i < self.committed {
                    *width = 0;
                    continue;
                }
                *width = Self::width_at(b, column, cfg);
                column = column.wrapping_add(u32::from(*width));
                Self::echo_byte(b, *width, echo, cfg, out);
                caret(b, out, &mut ring.pairs);
            }
            self.columns = column;
        }
        self.reprinted = self
            .reprinted
            .saturating_add(out.len().saturating_sub(start) as u64);
        if let Some(tty) = cfg.tty() {
            Self::overwrite(ring, tty, out);
            if ring.overrun {
                self.stale_at = Some(out.len());
            }
        }
    }

    /// A terminal's echo buffer of `echo_buffer` operations: once more than that waits, the
    /// oldest are overwritten and only the last `total mod size` are written out. The newest
    /// `echo_replay` are kept in `stale`, to be written again.
    fn overwrite(ring: &mut Ring, tty: &TtyRules, out: &mut Vec<u8>) {
        let size = tty.echo_buffer.max(64);
        let is_cr = |out: &[u8], at: usize| {
            out.get(at) == Some(&b'\r') && out.get(at.saturating_add(1)) == Some(&b'\n')
        };
        let replay = tty.echo_replay.min(size.saturating_sub(1));
        let mut new = 0usize;
        for (at, &b) in out.iter().enumerate().skip(ring.counted) {
            let added = is_cr(out, at);
            if !added {
                new = new.saturating_add(1);
            }
            ring.remember(at, b, added, replay);
        }
        ring.ops = ring.ops.saturating_add(new);
        ring.counted = out.len();
        if ring.ops < size {
            return;
        }
        ring.overrun = true;
        let lost = ring.ops - ring.ops % size;
        let (mut at, mut skipped) = (ring.from, 0usize);
        while skipped < lost && at < out.len() {
            if !is_cr(out, at) {
                skipped = skipped.saturating_add(1);
            }
            at = at.saturating_add(1);
        }
        // Half of a `^X` left at the front is the control byte itself.
        if ring.pairs.binary_search(&at).is_ok()
            && let Some(b) = out.get_mut(at)
        {
            *b ^= 0x40;
        }
        let cut = at.saturating_sub(ring.from);
        if at <= out.len() && ring.from <= at {
            out.drain(ring.from..at);
        }
        ring.ops = ring.ops.saturating_sub(skipped);
        ring.counted = ring.counted.saturating_sub(cut);
        ring.pairs.retain(|p| *p > at);
        for p in &mut ring.pairs {
            *p = p.saturating_sub(cut);
        }
    }

    fn add_char(
        &mut self,
        b: u8,
        echo: Echo,
        cfg: &EditorConfig<'_>,
        out: &mut Vec<u8>,
    ) -> Option<Stop> {
        self.typed_since_eof = true;
        let is_printable = printable(b, cfg.input.high_bytes_printable);
        if !is_printable {
            // An escape on its own is what a line-editing key sends, unless the product says
            // it marks the input as binary.
            if b != 0x1b || cfg.input.escape_marks_binary {
                self.binary = true;
            }
            if cfg.input.non_printable == NonPrintable::Drop {
                return None;
            }
        }
        if self.buf.len() >= cfg.line_max {
            self.over_long = true;
            if matches!(cfg.over_long, OverLong::Disconnect { .. }) {
                return Some(Stop::Overflow);
            }
            if cfg.input.echo_beyond_limit {
                let w = self.width_of(b, cfg);
                Self::echo_byte(b, w, echo, cfg, out);
            }
            return None;
        }
        let w = self.width_of(b, cfg);
        self.widths.push(w);
        self.columns = self.columns.wrapping_add(u32::from(w));
        self.buf.push(b);
        Self::echo_byte(b, w, echo, cfg, out);
        None
    }

    fn end_line(
        &mut self,
        end: LineEnd,
        echo: Echo,
        cfg: &EditorConfig<'_>,
        out: &mut Vec<u8>,
    ) -> Stop {
        if echo != Echo::None || cfg.newline_without_echo {
            out.extend_from_slice(&cfg.input.echo_newline.0);
        }
        Stop::Line(self.finish(end, cfg.over_long))
    }

    /// Ends the line at an end-of-file character, as at Enter.
    pub fn end_by_eof(&mut self, echo: Echo, cfg: &EditorConfig<'_>, out: &mut Vec<u8>) -> Stop {
        self.end_line(LineEnd::Unterminated, echo, cfg, out)
    }

    /// Keeps the line, remembering that an end-of-file character was seen.
    pub fn hold_eof(&mut self) {
        self.committed = self.buf.len();
        self.held_eof = true;
        self.typed_since_eof = false;
    }

    /// The newline a program writes when it stops reading a line that was not ended.
    pub fn newline(&mut self, echo: Echo, cfg: &EditorConfig<'_>, out: &mut Vec<u8>) {
        if echo != Echo::None || cfg.newline_without_echo {
            out.extend_from_slice(&cfg.input.echo_newline.0);
        }
    }

    /// Feeds bytes of one read; stops after the first byte that completes a line.
    ///
    /// Returns how many bytes were consumed and what stopped the editor.
    pub fn feed(
        &mut self,
        data: &[u8],
        read: u64,
        now_ms: u64,
        echo: Echo,
        cfg: &EditorConfig<'_>,
        out: &mut Vec<u8>,
    ) -> (usize, Option<Stop>) {
        self.feed_from = out.len();
        self.released_to = None;
        self.ring = None;
        self.stale_at = None;
        if echo != Echo::None {
            out.append(&mut self.stale);
        }
        let r = self.feed_inner(data, read, now_ms, echo, cfg, out);
        self.end_ring();
        // Echo that followed the overrun in this very read comes behind what is replayed.
        if let Some(at) = self.stale_at.take()
            && out.len() > at
            && echo != Echo::None
        {
            out.splice(at..at, std::mem::take(&mut self.stale));
        }
        if self.stopped {
            // Output is stopped: what this call echoed waits for the start character.
            let room = cfg
                .line_max
                .saturating_mul(4)
                .saturating_sub(self.held_echo.len());
            let from = self.released_to.unwrap_or(self.feed_from).min(out.len());
            let new = out.get(from..).unwrap_or_default();
            self.held_echo
                .extend_from_slice(new.get(..new.len().min(room)).unwrap_or_default());
            out.truncate(from);
        }
        r
    }

    fn feed_inner(
        &mut self,
        data: &[u8],
        read: u64,
        now_ms: u64,
        echo: Echo,
        cfg: &EditorConfig<'_>,
        out: &mut Vec<u8>,
    ) -> (usize, Option<Stop>) {
        for (i, &raw) in data.iter().enumerate() {
            let used = i.saturating_add(1);
            let b = cfg.seen(raw);
            if self.swallow {
                self.swallow = false;
                let together = !cfg.input.cr_swallow_same_read_only || read == self.swallow_read;
                if together && (b == b'\n' || b == 0) {
                    continue;
                }
            }
            if self.pending_cr {
                self.pending_cr = false;
                if b == b'\n' && cfg.accepts(Terminator::Crlf) {
                    self.note_byte(raw, read, now_ms, cfg);
                    return (used, Some(self.end_line(LineEnd::Crlf, echo, cfg, out)));
                }
                if b == 0 && cfg.accepts(Terminator::CrNul) {
                    self.note_byte(raw, read, now_ms, cfg);
                    return (used, Some(self.end_line(LineEnd::CrNul, echo, cfg, out)));
                }
                if let Some(s) = self.add_char(b'\r', echo, cfg, out) {
                    return (used, Some(s));
                }
            }
            self.note_byte(raw, read, now_ms, cfg);
            if std::mem::take(&mut self.literal) {
                if let Some(s) = self.add_char(b, echo, cfg, out) {
                    return (used, Some(s));
                }
                if b == b'\r' {
                    // The `LF` or `NUL` behind it belongs to the `CR` all the same.
                    self.swallow = !(cfg.input.binary_cr_keeps_next && cfg.binary);
                    self.swallow_read = read;
                }
                continue;
            }
            if let Some(tty) = cfg.tty() {
                if tty.start.contains(&b) {
                    if std::mem::take(&mut self.stopped) {
                        // The echo that waited goes before this read's; then the programs'.
                        let at = self.released_to.unwrap_or(self.feed_from).min(out.len());
                        out.splice(at..at, std::mem::take(&mut self.held_echo));
                        out.append(&mut self.held_program);
                        self.released_to = Some(out.len());
                        self.ring = None;
                    }
                    continue;
                }
                if tty.stop.contains(&b) {
                    self.stopped = true;
                    continue;
                }
                if tty.signals.iter().any(|s| s.byte == b) {
                    self.flush_signal();
                    return (used, Some(Stop::Signal(b)));
                }
                if tty.eof.contains(&b) {
                    let after_hold = self.held_eof && !self.typed_since_eof;
                    let empty = self.buf.is_empty() || after_hold;
                    return (used, Some(Stop::Eof { empty, after_hold }));
                }
                if tty.literal_next.contains(&b) {
                    self.literal = true;
                    if echo == Echo::Chars && tty.echo_control {
                        out.extend_from_slice(b"^\x08");
                    }
                    continue;
                }
            }
            if b == b'\r' {
                if cfg.accepts(Terminator::Cr) {
                    self.swallow = !(cfg.input.binary_cr_keeps_next && cfg.binary);
                    self.swallow_read = read;
                    return (used, Some(self.end_line(LineEnd::Cr, echo, cfg, out)));
                }
                if cfg.accepts(Terminator::Crlf) || cfg.accepts(Terminator::CrNul) {
                    self.pending_cr = true;
                    continue;
                }
            } else if b == b'\n' && cfg.accepts(Terminator::Lf) {
                return (used, Some(self.end_line(LineEnd::Lf, echo, cfg, out)));
            } else if cfg.input.erase.contains(&b) {
                self.erase_char(echo, cfg, out);
                continue;
            } else if cfg.input.kill.contains(&b) {
                self.kill_line(echo, cfg, out);
                continue;
            } else if cfg.tty().is_some_and(|t| t.word_erase.contains(&b)) {
                self.erase_word(echo, cfg, out);
                continue;
            } else if cfg.tty().is_some_and(|t| t.reprint.contains(&b)) {
                self.reprint(b, echo, cfg, out);
                continue;
            }
            if let Some(s) = self.add_char(b, echo, cfg, out) {
                return (used, Some(s));
            }
        }
        (data.len(), None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::persona::HexBytes;

    fn rules(endings: Vec<Terminator>) -> InputRules {
        InputRules {
            line_endings: endings,
            erase: vec![0x08, 0x7f],
            erase_echo: HexBytes(vec![8, b' ', 8]),
            kill: vec![0x15],
            non_printable: NonPrintable::Keep,
            echo_newline: HexBytes(b"\r\n".to_vec()),
            echo_newline_without_echo: false,
            kill_echo: None,
            high_bytes_printable: true,
            escape_marks_binary: false,
            binary_line_endings: None,
            tty: None,
            strip_high_bit_unless_binary: false,
            cr_swallow_same_read_only: false,
            binary_cr_keeps_next: false,
            echo_beyond_limit: false,
            drop_trailing_nul_per_read: false,
            command_ends_cr_swallow: false,
        }
    }

    fn run(
        rules: &InputRules,
        over: &OverLong,
        max: usize,
        chunks: &[&[u8]],
        echo: Echo,
    ) -> (Vec<Stop>, Vec<u8>) {
        let cfg = EditorConfig {
            input: rules,
            endings: &rules.line_endings,
            line_max: max,
            over_long: over,
            max_gaps: 4,
            newline_without_echo: rules.echo_newline_without_echo,
            binary: false,
            strip_restored: false,
            reprint_max: 1 << 20,
        };
        let mut e = LineEditor::default();
        let mut out = Vec::new();
        let mut stops = Vec::new();
        for (n, c) in chunks.iter().enumerate() {
            let mut rest: &[u8] = c;
            loop {
                let (used, s) = e.feed(rest, n as u64, n as u64 * 100, echo, &cfg, &mut out);
                rest = rest.get(used..).unwrap_or(&[]);
                match s {
                    Some(s) => stops.push(s),
                    None => break,
                }
                if rest.is_empty() {
                    break;
                }
            }
        }
        (stops, out)
    }

    fn line(s: &Stop) -> &Completed {
        match s {
            Stop::Line(c) => c,
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn terminators() {
        let all = rules(vec![Terminator::Cr, Terminator::Lf]);
        let (s, _) = run(
            &all,
            &OverLong::Truncate,
            64,
            &[b"ab\r\ncd\rx\n"],
            Echo::None,
        );
        assert_eq!(s.len(), 3);
        assert_eq!(line(&s[0]).edited, b"ab");
        assert_eq!(line(&s[0]).end, LineEnd::Cr);
        assert_eq!(line(&s[1]).edited, b"cd");
        assert_eq!(line(&s[2]).edited, b"x");
        assert_eq!(line(&s[2]).end, LineEnd::Lf);

        let strict = rules(vec![Terminator::Crlf, Terminator::CrNul]);
        let (s, _) = run(
            &strict,
            &OverLong::Truncate,
            64,
            &[b"a\nb\rc\r", b"\n", b"d\r\0"],
            Echo::None,
        );
        assert_eq!(s.len(), 2);
        assert_eq!(line(&s[0]).edited, b"a\nb\rc");
        assert_eq!(line(&s[0]).end, LineEnd::Crlf);
        assert_eq!(line(&s[0]).arrivals, 2);
        assert_eq!(line(&s[0]).gaps_ms, vec![100]);
        assert!(line(&s[0]).binary);
        assert_eq!(line(&s[1]).edited, b"d");
        assert_eq!(line(&s[1]).end, LineEnd::CrNul);
    }

    #[test]
    fn editing_and_echo() {
        let r = rules(vec![Terminator::Crlf]);
        let (s, out) = run(
            &r,
            &OverLong::Truncate,
            64,
            &[b"abc\x08d\x15xy\x7fz\r\n"],
            Echo::Chars,
        );
        assert_eq!(line(&s[0]).edited, b"xz");
        assert_eq!(
            out,
            b"abc\x08 \x08d\x08 \x08\x08 \x08\x08 \x08xy\x08 \x08z\r\n"
        );
        let (_, out) = run(
            &r,
            &OverLong::Truncate,
            64,
            &[b"pw\x08x\r\n"],
            Echo::Asterisks,
        );
        assert_eq!(out, b"**\x08 \x08*\r\n");
        let (s, out) = run(&r, &OverLong::Truncate, 64, &[b"secret\r\n"], Echo::None);
        assert!(out.is_empty());
        assert_eq!(line(&s[0]).keystrokes, 8);
    }

    #[test]
    fn over_long() {
        let r = rules(vec![Terminator::Lf]);
        let (s, out) = run(&r, &OverLong::Truncate, 8, &[b"0123456789\n"], Echo::Chars);
        assert_eq!(line(&s[0]).edited, b"01234567");
        assert_eq!(line(&s[0]).fate, LineFate::Truncated);
        assert_eq!(out, b"01234567\r\n");
        let (s, _) = run(&r, &OverLong::Discard, 8, &[b"0123456789\n"], Echo::Chars);
        assert_eq!(line(&s[0]).fate, LineFate::Discarded);
        let (s, _) = run(
            &r,
            &OverLong::Disconnect { text: None },
            8,
            &[b"0123456789\n"],
            Echo::Chars,
        );
        assert_eq!(s[0], Stop::Overflow);
    }

    fn tty_rules() -> InputRules {
        use crate::persona::{SignalChar, TtyRules};
        InputRules {
            line_endings: vec![Terminator::Cr, Terminator::Lf],
            erase: vec![0x7f],
            tty: Some(TtyRules {
                echo_control: true,
                word_erase: vec![0x17],
                reprint: vec![0x12],
                literal_next: vec![0x16],
                stop: vec![0x13],
                start: vec![0x11],
                eof: vec![0x04],
                signals: vec![SignalChar {
                    byte: 0x03,
                    echo: HexBytes(b"^C".to_vec()),
                }],
                flush_mark: HexBytes::default(),
                no_flush: false,
                echo_buffer: 4096,
                expand_tabs: false,
                echo_replay: 3807,
                latin1_words: false,
            }),
            ..rules(vec![])
        }
    }

    fn feed_at(
        e: &mut LineEditor,
        rules: &InputRules,
        column: Option<u32>,
        read: u64,
        data: &[u8],
    ) -> (Option<Stop>, Vec<u8>) {
        let cfg = EditorConfig {
            input: rules,
            endings: &rules.line_endings,
            line_max: 64,
            over_long: &OverLong::Truncate,
            max_gaps: 4,
            newline_without_echo: false,
            binary: false,
            strip_restored: false,
            reprint_max: 1 << 20,
        };
        if let Some(column) = column {
            e.set_column(column);
        }
        let mut out = Vec::new();
        let (_, stop) = e.feed(data, read, read * 10, Echo::Chars, &cfg, &mut out);
        (stop, out)
    }

    /// A tab is erased by as many backspaces as it moved, counted from the column after the
    /// prompt.
    #[test]
    fn tab_erase_counts_from_the_prompt() {
        let r = tty_rules();
        for (typed, backspaces) in [(&b"\t"[..], 6), (b"a\t", 5), (b"ab\t", 4), (b"a\tb\t", 7)] {
            let mut e = LineEditor::default();
            feed_at(&mut e, &r, Some(18), 1, typed);
            let (_, out) = feed_at(&mut e, &r, None, 2, b"\x7f");
            assert_eq!(out, vec![8u8; backspaces], "{typed:?}");
        }
    }

    /// After a signal the next line starts after what earlier reads had echoed, and after the
    /// signal's own echo.
    #[test]
    fn signals_move_the_column_by_what_was_written() {
        let r = tty_rules();
        let mut e = LineEditor::default();
        feed_at(&mut e, &r, Some(18), 1, b"ab");
        let (stop, _) = feed_at(&mut e, &r, None, 2, b"cd\x03");
        assert_eq!(stop, Some(Stop::Signal(3)));
        e.advance_column(2);
        feed_at(&mut e, &r, None, 3, b"\t");
        let (_, out) = feed_at(&mut e, &r, None, 4, b"\x7f");
        assert_eq!(out, vec![8u8; 2]);
    }

    #[test]
    fn terminal_keys() {
        let r = tty_rules();
        let mut e = LineEditor::default();
        let (_, out) = feed_at(&mut e, &r, Some(0), 1, b"ab\x16\x03\x7f");
        assert_eq!(out, b"ab^\x08^C\x08 \x08\x08 \x08");
        let (_, out) = feed_at(&mut e, &r, None, 2, b"\x17");
        assert_eq!(out, b"\x08 \x08\x08 \x08");
        // Stopped output is held until the start character.
        let (_, out) = feed_at(&mut e, &r, None, 3, b"\x13cd");
        assert!(out.is_empty());
        let (_, out) = feed_at(&mut e, &r, None, 4, b"\x11e");
        assert_eq!(out, b"cde");
        let (_, out) = feed_at(&mut e, &r, None, 5, b"\x12");
        assert_eq!(out, b"^R\r\ncde");
        let (stop, _) = feed_at(&mut e, &r, None, 6, b"\x04");
        assert_eq!(
            stop,
            Some(Stop::Eof {
                empty: false,
                after_hold: false
            })
        );
    }
}
