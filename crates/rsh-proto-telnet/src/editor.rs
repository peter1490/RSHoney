//! The line editor: terminators, erase and kill keys, echo, the line limit and keystroke
//! timing. Runs on clean data (after `IAC` decoding).

use crate::events::{LineEnd, LineFate};
use crate::persona::{Echo, InputRules, NonPrintable, OverLong, Terminator};

/// Settings the editor needs, borrowed from the persona.
#[derive(Clone, Copy)]
pub(crate) struct EditorConfig<'a> {
    pub input: &'a InputRules,
    /// Terminators in force (`line_endings`, or `binary_line_endings` in binary mode).
    pub endings: &'a [Terminator],
    pub line_max: usize,
    pub over_long: &'a OverLong,
    pub max_gaps: usize,
}

impl EditorConfig<'_> {
    fn accepts(&self, t: Terminator) -> bool {
        self.endings.contains(&t)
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
}

#[derive(Default)]
pub(crate) struct LineEditor {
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

    fn note_byte(&mut self, b: u8, read: u64, now_ms: u64, cfg: &EditorConfig<'_>) {
        match self.first_ms {
            None => {
                self.first_ms = Some(now_ms);
                self.arrivals = 1;
                self.last_read = read;
            }
            Some(_) if read != self.last_read => {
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
        self.buf.clear();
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

    /// Erases the last character (an erase key or `IAC EC`).
    pub fn erase_char(&mut self, echo: Echo, cfg: &EditorConfig<'_>, out: &mut Vec<u8>) {
        if self.buf.pop().is_some() && echo != Echo::None {
            out.extend_from_slice(&cfg.input.erase_echo.0);
        }
    }

    /// Erases the whole line (a kill key or `IAC EL`).
    pub fn kill_line(&mut self, echo: Echo, cfg: &EditorConfig<'_>, out: &mut Vec<u8>) {
        let n = self.buf.len();
        self.buf.clear();
        if echo != Echo::None && n > 0 {
            match &cfg.input.kill_echo {
                Some(once) => out.extend_from_slice(&once.0),
                None => {
                    for _ in 0..n {
                        out.extend_from_slice(&cfg.input.erase_echo.0);
                    }
                }
            }
        }
    }

    fn add_char(
        &mut self,
        b: u8,
        echo: Echo,
        cfg: &EditorConfig<'_>,
        out: &mut Vec<u8>,
    ) -> Option<Stop> {
        let is_printable = printable(b, cfg.input.high_bytes_printable);
        if !is_printable {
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
            return None;
        }
        self.buf.push(b);
        if is_printable {
            match echo {
                Echo::Chars => out.push(b),
                Echo::Asterisks => out.push(b'*'),
                Echo::None => {}
            }
        }
        None
    }

    fn end_line(
        &mut self,
        end: LineEnd,
        echo: Echo,
        cfg: &EditorConfig<'_>,
        out: &mut Vec<u8>,
    ) -> Stop {
        if echo != Echo::None || cfg.input.echo_newline_without_echo {
            out.extend_from_slice(&cfg.input.echo_newline.0);
        }
        Stop::Line(self.finish(end, cfg.over_long))
    }

    /// Feeds data from read number `read` (arrival timing) received at `now_ms`. Returns the
    /// bytes consumed and what stopped the feed, if anything; echo goes to `out` (unescaped).
    pub fn feed(
        &mut self,
        data: &[u8],
        read: u64,
        now_ms: u64,
        echo: Echo,
        cfg: &EditorConfig<'_>,
        out: &mut Vec<u8>,
    ) -> (usize, Option<Stop>) {
        for (i, &b) in data.iter().enumerate() {
            let used = i.saturating_add(1);
            if self.swallow {
                self.swallow = false;
                if b == b'\n' || b == 0 {
                    continue;
                }
            }
            if self.pending_cr {
                self.pending_cr = false;
                if b == b'\n' && cfg.accepts(Terminator::Crlf) {
                    self.note_byte(b, read, now_ms, cfg);
                    return (used, Some(self.end_line(LineEnd::Crlf, echo, cfg, out)));
                }
                if b == 0 && cfg.accepts(Terminator::CrNul) {
                    self.note_byte(b, read, now_ms, cfg);
                    return (used, Some(self.end_line(LineEnd::CrNul, echo, cfg, out)));
                }
                // The CR was not a terminator: it is an ordinary control character.
                if let Some(s) = self.add_char(b'\r', echo, cfg, out) {
                    return (used, Some(s));
                }
            }
            self.note_byte(b, read, now_ms, cfg);
            if b == b'\r' {
                if cfg.accepts(Terminator::Cr) {
                    self.swallow = true;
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
            Stop::Overflow => panic!("overflow"),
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
}
