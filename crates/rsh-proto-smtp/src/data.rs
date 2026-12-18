//! Streaming DATA decoder: end-of-data detection and dot-unstuffing in constant memory.
//!
//! Line endings are preserved as sent, so the stored message is the client's bytes minus the
//! stuffing dots and the terminating `.` line. Whether a `.` line ended by a bare LF ends the
//! message is persona data ([`crate::persona::EndOfData`]); when it does not, the sequence is
//! kept as content and flagged, because it is how SMTP smuggling is probed.

/// Decoder state between two input chunks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum St {
    /// At the start of a line.
    LineStart,
    /// Saw `.` at the start of a line.
    Dot,
    /// Saw `.` CR at the start of a line.
    DotCr,
    /// Inside a line.
    InLine,
    /// Saw CR inside a line (not yet written).
    Cr,
    /// Strict mode: just after a bare LF (not a line start).
    BareLf,
    /// Strict mode: bare LF then `.` (the `.` not yet written).
    BareLfDot,
    /// End of data seen.
    Done,
}

/// Result of one [`DotDecoder::feed`] call.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Feed {
    /// Input bytes consumed. Less than the input only when `done`.
    pub consumed: usize,
    /// The end-of-data line was seen.
    pub done: bool,
}

/// Decodes DATA input.
#[derive(Clone, Debug)]
pub(crate) struct DotDecoder {
    state: St,
    any_line_ending: bool,
    /// A LF not preceded by CR was seen.
    pub saw_bare_lf: bool,
    /// A CR not followed by LF was seen.
    pub saw_bare_cr: bool,
    /// A byte above 0x7F was seen.
    pub saw_8bit: bool,
    /// A `.` line ended by something other than CRLF was seen and not treated as the end.
    pub saw_nonstandard_terminator: bool,
    /// The message ended with a non-CRLF terminator that the persona accepts.
    pub ended_nonstandard: bool,
}

impl DotDecoder {
    pub fn new(any_line_ending: bool) -> Self {
        Self {
            state: St::LineStart,
            any_line_ending,
            saw_bare_lf: false,
            saw_bare_cr: false,
            saw_8bit: false,
            saw_nonstandard_terminator: false,
            ended_nonstandard: false,
        }
    }

    /// Feeds `input`, appending decoded message bytes to `out` (at most `input.len() + 1`
    /// bytes per call).
    pub fn feed(&mut self, input: &[u8], out: &mut Vec<u8>) -> Feed {
        for (i, &b) in input.iter().enumerate() {
            self.step(b, out);
            if self.state == St::Done {
                return Feed {
                    consumed: i + 1,
                    done: true,
                };
            }
        }
        Feed {
            consumed: input.len(),
            done: self.state == St::Done,
        }
    }

    fn step(&mut self, b: u8, out: &mut Vec<u8>) {
        match self.state {
            St::Done => {}
            St::LineStart => {
                if b == b'.' {
                    self.state = St::Dot;
                } else {
                    self.in_line(b, out);
                }
            }
            St::Dot => match b {
                b'\r' => self.state = St::DotCr,
                b'\n' => {
                    self.saw_bare_lf = true;
                    if self.any_line_ending {
                        self.ended_nonstandard = true;
                        self.state = St::Done;
                    } else {
                        // `.` LF: stuffing dot removed, the LF is content.
                        self.saw_nonstandard_terminator = true;
                        out.push(b'\n');
                        self.state = St::BareLf;
                    }
                }
                _ => {
                    // Stuffed line: drop the leading dot.
                    self.in_line(b, out);
                }
            },
            St::DotCr => {
                if b == b'\n' {
                    self.state = St::Done;
                } else {
                    // `.` CR x: the CR is content.
                    self.state = St::Cr;
                    self.step(b, out);
                }
            }
            St::InLine => self.in_line(b, out),
            St::Cr => match b {
                b'\n' => {
                    out.extend_from_slice(b"\r\n");
                    self.state = St::LineStart;
                }
                b'\r' => {
                    self.saw_bare_cr = true;
                    out.push(b'\r');
                }
                _ => {
                    self.saw_bare_cr = true;
                    out.push(b'\r');
                    self.state = St::InLine;
                    self.in_line(b, out);
                }
            },
            St::BareLf => {
                if b == b'.' {
                    self.state = St::BareLfDot;
                } else {
                    self.state = St::InLine;
                    self.in_line(b, out);
                }
            }
            St::BareLfDot => {
                if b == b'\r' || b == b'\n' {
                    self.saw_nonstandard_terminator = true;
                }
                out.push(b'.');
                self.state = St::InLine;
                self.in_line(b, out);
            }
        }
    }

    fn in_line(&mut self, b: u8, out: &mut Vec<u8>) {
        match b {
            b'\r' => self.state = St::Cr,
            b'\n' => {
                self.saw_bare_lf = true;
                out.push(b'\n');
                self.state = if self.any_line_ending {
                    St::LineStart
                } else {
                    St::BareLf
                };
            }
            _ => {
                if b >= 0x80 {
                    self.saw_8bit = true;
                }
                out.push(b);
                self.state = St::InLine;
            }
        }
    }
}

/// Dot-stuffs `msg` and appends the end-of-data line. `msg` must use CRLF line endings.
#[cfg(test)]
pub(crate) fn stuff(msg: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(msg.len() + 8);
    let mut at_start = true;
    for &b in msg {
        if at_start && b == b'.' {
            out.push(b'.');
        }
        out.push(b);
        at_start = b == b'\n';
    }
    if !at_start {
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(b".\r\n");
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn decode(input: &[u8], any: bool) -> (Vec<u8>, Feed, DotDecoder) {
        let mut d = DotDecoder::new(any);
        let mut out = Vec::new();
        let f = d.feed(input, &mut out);
        (out, f, d)
    }

    #[test]
    fn unstuffs_and_stops() {
        let (out, f, _) = decode(b"a\r\n..b\r\n.\r\nQUIT\r\n", false);
        assert_eq!(out, b"a\r\n.b\r\n");
        assert!(f.done);
        assert_eq!(f.consumed, 11);
    }

    #[test]
    fn empty_message() {
        let (out, f, _) = decode(b".\r\n", false);
        assert!(out.is_empty());
        assert!(f.done);
    }

    #[test]
    fn strict_mode_keeps_lf_dot_lf_as_content() {
        let (out, f, d) = decode(b"a\n.\nb\r\n.\r\n", false);
        assert!(f.done);
        assert_eq!(out, b"a\n.\nb\r\n");
        assert!(d.saw_nonstandard_terminator);
        assert!(d.saw_bare_lf);
    }

    #[test]
    fn tolerant_mode_ends_on_lf_dot_lf() {
        let (out, f, d) = decode(b"a\n.\nb\r\n.\r\n", true);
        assert!(f.done);
        assert_eq!(out, b"a\n");
        assert_eq!(f.consumed, 4);
        assert!(d.ended_nonstandard);
    }

    #[test]
    fn dot_cr_x_is_content() {
        let (out, f, d) = decode(b".\rx\r\n.\r\n", false);
        assert!(f.done);
        assert_eq!(out, b"\rx\r\n");
        assert!(d.saw_bare_cr);
    }

    #[test]
    fn split_across_chunks() {
        let input = b"hello\r\n..x\r\n.\r\n";
        for cut in 0..input.len() {
            let mut d = DotDecoder::new(false);
            let mut out = Vec::new();
            let f1 = d.feed(&input[..cut], &mut out);
            assert!(!f1.done);
            let f2 = d.feed(&input[cut..], &mut out);
            assert!(f2.done, "cut {cut}");
            assert_eq!(out, b"hello\r\n.x\r\n", "cut {cut}");
        }
    }

    proptest! {
        #[test]
        fn arbitrary_input_never_panics(input in proptest::collection::vec(any::<u8>(), 0..2048), any_end in any::<bool>()) {
            let mut d = DotDecoder::new(any_end);
            let mut out = Vec::new();
            let f = d.feed(&input, &mut out);
            prop_assert!(f.consumed <= input.len());
            prop_assert!(out.len() <= f.consumed + 1);
        }

        #[test]
        fn stuffing_round_trips(lines in proptest::collection::vec(
            proptest::collection::vec(any::<u8>().prop_filter("no CR/LF", |b| *b != b'\r' && *b != b'\n'), 0..40), 0..20)) {
            let mut msg = Vec::new();
            for l in &lines {
                msg.extend_from_slice(l);
                msg.extend_from_slice(b"\r\n");
            }
            let wire = stuff(&msg);
            let mut d = DotDecoder::new(false);
            let mut out = Vec::new();
            let f = d.feed(&wire, &mut out);
            prop_assert!(f.done);
            prop_assert_eq!(f.consumed, wire.len());
            prop_assert_eq!(out, msg);
        }
    }
}
