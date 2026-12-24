//! The Telnet byte layer: a bounded, resumable decoder for `IAC` sequences and an escaper for
//! output.

use crate::option::{IAC, SB, SE, Verb};
use crate::persona::{SimpleFraming, SubnegIac};

/// `START_TLS` option number and its `FOLLOWS` sub-command.
const START_TLS: u8 = 46;
const FOLLOWS: u8 = 1;

/// One decoded unit of client input.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Token {
    /// Data bytes (with `IAC IAC` already unescaped).
    Data(Vec<u8>),
    /// A two-byte command (`IAC x` other than negotiation and `SB`).
    Command(u8),
    /// `IAC WILL|WONT|DO|DONT option`.
    Negotiate(Verb, u8),
    /// `IAC SB option ... IAC SE`.
    Subneg {
        option: u8,
        /// Payload (unescaped), at most the configured size.
        data: Vec<u8>,
        /// Payload bytes beyond the cap (dropped).
        dropped: usize,
        /// The subnegotiation was ended by `IAC <other>` instead of `IAC SE`.
        malformed: bool,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum State {
    Data,
    Iac,
    Neg(Verb),
    SbOption,
    /// `IAC` where the option byte of a subnegotiation belongs.
    SbOptionIac,
    SbData,
    SbIac,
    /// Simple framing: the third byte of a three-byte sequence.
    Third(u8),
    /// Simple framing: `IAC SB` seen, the option byte next.
    SimpleSb,
    /// Simple framing: the window size bytes still to come.
    Naws(u8),
}

/// Resumable decoder. Memory is bounded by `sb_max` plus one input chunk.
pub(crate) struct Decoder {
    state: State,
    sb_option: u8,
    sb_buf: Vec<u8>,
    sb_dropped: usize,
    sb_max: usize,
    sb_malformed: bool,
    iac_mode: SubnegIac,
    framing: Option<SimpleFraming>,
    /// Stop decoding right after `IAC SB START_TLS FOLLOWS IAC SE` (TLS follows).
    pub stop_on_tls_follows: bool,
}

impl Decoder {
    pub fn new(sb_max: usize) -> Self {
        Self {
            state: State::Data,
            sb_option: 0,
            sb_buf: Vec::new(),
            sb_dropped: 0,
            sb_max,
            sb_malformed: false,
            iac_mode: SubnegIac::EndAndProcess,
            framing: None,
            stop_on_tls_follows: false,
        }
    }

    /// Sets the treatment of `IAC x` inside a subnegotiation.
    pub fn with_iac_mode(mut self, mode: SubnegIac) -> Self {
        self.iac_mode = mode;
        self
    }

    /// Sets a simpler framing than RFC 854's.
    pub fn with_framing(mut self, framing: Option<SimpleFraming>) -> Self {
        self.framing = framing;
        self
    }

    /// Forgets a command of which only part has arrived (not a subnegotiation).
    pub fn abandon_command(&mut self) {
        if matches!(self.state, State::Iac | State::Neg(_) | State::Third(_)) {
            self.state = State::Data;
        }
    }

    /// Forgets whatever part of a command or subnegotiation has arrived, except an `IAC`
    /// alone (simple framing that works on one network read at a time).
    pub fn abandon_partial(&mut self) {
        if matches!(
            self.state,
            State::Neg(_) | State::Third(_) | State::SimpleSb | State::Naws(_)
        ) {
            self.state = State::Data;
            self.sb_buf.clear();
            self.sb_dropped = 0;
        }
    }

    /// Whether the decoder is inside a subnegotiation (for end-of-stream reporting).
    pub fn in_subneg(&self) -> bool {
        matches!(
            self.state,
            State::SbOption
                | State::SbOptionIac
                | State::SbData
                | State::SbIac
                | State::SimpleSb
                | State::Naws(_)
        )
    }

    /// Bytes of an unterminated subnegotiation held so far.
    pub fn pending_subneg(&self) -> (u8, usize) {
        (
            self.sb_option,
            self.sb_buf.len().saturating_add(self.sb_dropped),
        )
    }

    fn sb_push(&mut self, b: u8) {
        if self.sb_buf.len() < self.sb_max {
            self.sb_buf.push(b);
        } else {
            self.sb_dropped = self.sb_dropped.saturating_add(1);
        }
    }

    fn sb_end(&mut self, malformed: bool, out: &mut Vec<Token>) {
        let malformed = malformed || std::mem::take(&mut self.sb_malformed);
        out.push(Token::Subneg {
            option: self.sb_option,
            data: std::mem::take(&mut self.sb_buf),
            dropped: std::mem::take(&mut self.sb_dropped),
            malformed,
        });
    }

    /// `IAC x` (`x` neither `IAC` nor `SE`) inside a subnegotiation.
    fn iac_in_subneg(&mut self, b: u8, out: &mut Vec<Token>) {
        match self.iac_mode {
            SubnegIac::Keep => {
                self.sb_push(IAC);
                self.sb_push(b);
                self.sb_malformed = true;
                self.state = State::SbData;
            }
            SubnegIac::EndAndDrop => {
                self.sb_end(true, out);
                self.state = State::Data;
            }
            SubnegIac::EndAndProcess => {
                // `IAC x` ends the subnegotiation; `x` is then processed as a command.
                self.sb_end(true, out);
                match Verb::from_byte(b) {
                    Some(v) => self.state = State::Neg(v),
                    None if b == SB => self.state = State::SbOption,
                    None => {
                        self.state = State::Data;
                        out.push(Token::Command(b));
                    }
                }
            }
        }
    }

    /// Decodes `input`, appending tokens to `out`. Consecutive data bytes are merged. Returns
    /// the bytes consumed: all of them, unless `stop_on_tls_follows` stopped the decoding
    /// after the client's `START_TLS FOLLOWS` (the rest is TLS).
    pub fn feed(&mut self, input: &[u8], out: &mut Vec<Token>) -> usize {
        let mut data: Vec<u8> = Vec::new();
        let flush = |data: &mut Vec<u8>, out: &mut Vec<Token>| {
            if !data.is_empty() {
                out.push(Token::Data(std::mem::take(data)));
            }
        };
        for (i, &b) in input.iter().enumerate() {
            match self.state {
                State::Data => {
                    if b == IAC {
                        self.state = State::Iac;
                    } else {
                        data.push(b);
                    }
                }
                State::Iac => {
                    self.state = State::Data;
                    if b == IAC {
                        data.push(IAC);
                    } else if let Some(f) = &self.framing {
                        if f.two_byte_commands.contains(&b) {
                            flush(&mut data, out);
                            out.push(Token::Command(b));
                        } else if b == SB {
                            self.state = State::SimpleSb;
                        } else {
                            self.state = State::Third(b);
                        }
                    } else if let Some(v) = Verb::from_byte(b) {
                        self.state = State::Neg(v);
                    } else if b == SB {
                        self.state = State::SbOption;
                    } else {
                        flush(&mut data, out);
                        out.push(Token::Command(b));
                    }
                }
                State::Third(cmd) => {
                    flush(&mut data, out);
                    if let Some(v) = Verb::from_byte(cmd) {
                        out.push(Token::Negotiate(v, b));
                    }
                    self.state = State::Data;
                }
                State::SimpleSb => {
                    flush(&mut data, out);
                    self.sb_option = b;
                    self.sb_buf.clear();
                    self.sb_dropped = 0;
                    let naws = self.framing.as_ref().map_or(0, |f| f.naws_payload);
                    if b == crate::option::TelnetOption::NAWS.0 && naws > 0 {
                        self.state = State::Naws(naws);
                    } else {
                        // The rest of the subnegotiation is plain input.
                        self.state = State::Data;
                    }
                }
                State::Naws(left) => {
                    self.sb_push(b);
                    if left <= 1 {
                        self.sb_end(false, out);
                        self.state = State::Data;
                    } else {
                        self.state = State::Naws(left.saturating_sub(1));
                    }
                }
                State::Neg(v) => {
                    flush(&mut data, out);
                    out.push(Token::Negotiate(v, b));
                    self.state = State::Data;
                }
                State::SbOption => {
                    flush(&mut data, out);
                    self.sb_buf.clear();
                    self.sb_dropped = 0;
                    if b == IAC {
                        self.sb_option = IAC;
                        self.state = State::SbOptionIac;
                    } else {
                        self.sb_option = b;
                        self.state = State::SbData;
                    }
                }
                // Telnet servers treat an `IAC` here as inside the payload: `IAC IAC` is the
                // option 255, `IAC SE` ends a subnegotiation without an option.
                State::SbOptionIac => {
                    if b == IAC {
                        self.state = State::SbData;
                    } else if b == SE {
                        self.sb_end(true, out);
                        self.state = State::Data;
                    } else {
                        self.iac_in_subneg(b, out);
                    }
                }
                State::SbData => {
                    if b == IAC {
                        self.state = State::SbIac;
                    } else {
                        self.sb_push(b);
                    }
                }
                State::SbIac => {
                    if b == SE {
                        let follows = self.stop_on_tls_follows
                            && self.sb_option == START_TLS
                            && self.sb_buf == [FOLLOWS]
                            && self.sb_dropped == 0;
                        self.sb_end(false, out);
                        self.state = State::Data;
                        if follows {
                            flush(&mut data, out);
                            return i.saturating_add(1);
                        }
                    } else if b == IAC {
                        self.sb_push(IAC);
                        self.state = State::SbData;
                    } else {
                        self.iac_in_subneg(b, out);
                    }
                }
            }
        }
        flush(&mut data, out);
        input.len()
    }
}

/// Doubles every `IAC` byte of data sent to the client.
pub(crate) fn escape_into(data: &[u8], out: &mut Vec<u8>) {
    for &b in data {
        out.push(b);
        if b == IAC {
            out.push(IAC);
        }
    }
}

/// `IAC SB option <escaped data> IAC SE`.
pub(crate) fn subneg_bytes(option: u8, data: &[u8], out: &mut Vec<u8>) {
    out.extend_from_slice(&[IAC, SB, option]);
    escape_into(data, out);
    out.extend_from_slice(&[IAC, SE]);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::option::*;

    fn decode(chunks: &[&[u8]], max: usize) -> Vec<Token> {
        let mut d = Decoder::new(max);
        let mut out = Vec::new();
        for c in chunks {
            let _ = d.feed(c, &mut out);
        }
        out
    }

    #[test]
    fn data_commands_and_negotiation() {
        let t = decode(&[b"ab\xff\xffc\xff\xfb\x18d\xff\xf4"], 64);
        assert_eq!(
            t,
            vec![
                Token::Data(b"ab\xffc".to_vec()),
                Token::Negotiate(Verb::Will, 24),
                Token::Data(b"d".to_vec()),
                Token::Command(IP),
            ]
        );
    }

    #[test]
    fn split_across_chunks() {
        let t = decode(
            &[
                b"\xff",
                b"\xfa\x18",
                b"\x00xterm\xff",
                b"\xff\xff",
                b"\xf0x",
            ],
            64,
        );
        assert_eq!(
            t,
            vec![
                Token::Subneg {
                    option: 24,
                    data: b"\x00xterm\xff".to_vec(),
                    dropped: 0,
                    malformed: false
                },
                Token::Data(b"x".to_vec()),
            ]
        );
    }

    #[test]
    fn subneg_is_bounded_and_malformed_end_is_reported() {
        let mut input = vec![IAC, SB, 39];
        input.extend(std::iter::repeat_n(b'A', 100));
        input.extend_from_slice(&[IAC, DO, 1]);
        let t = decode(&[&input], 10);
        assert_eq!(
            t,
            vec![
                Token::Subneg {
                    option: 39,
                    data: vec![b'A'; 10],
                    dropped: 90,
                    malformed: true
                },
                Token::Negotiate(Verb::Do, 1),
            ]
        );
    }

    /// An `IAC` where the option belongs does not become the option, as observed on a real
    /// server: the subnegotiation ends at once and what follows is input.
    #[test]
    fn iac_at_the_option_byte() {
        let empty = |malformed| Token::Subneg {
            option: IAC,
            data: Vec::new(),
            dropped: 0,
            malformed,
        };
        let t = decode(&[b"ab\xff\xfa\xff\xf0cd"], 64);
        assert_eq!(
            t,
            vec![
                Token::Data(b"ab".to_vec()),
                empty(true),
                Token::Data(b"cd".to_vec()),
            ]
        );
        // `IAC IAC` is the option 255, and its payload is not data.
        let t = decode(&[b"ab\xff\xfa\xff", b"\xffzz\xff\xf0cd"], 64);
        assert_eq!(
            t,
            vec![
                Token::Data(b"ab".to_vec()),
                Token::Subneg {
                    option: IAC,
                    data: b"zz".to_vec(),
                    dropped: 0,
                    malformed: false
                },
                Token::Data(b"cd".to_vec()),
            ]
        );
        // Any other command ends it and is obeyed.
        let t = decode(&[b"ab\xff\xfa\xff\xf6cd"], 64);
        assert_eq!(
            t,
            vec![
                Token::Data(b"ab".to_vec()),
                empty(true),
                Token::Command(246),
                Token::Data(b"cd".to_vec()),
            ]
        );
    }

    #[test]
    fn partial_sequences_can_be_dropped_at_the_end_of_a_read() {
        use crate::persona::SimpleFraming;
        let mut d = Decoder::new(64).with_framing(Some(SimpleFraming {
            two_byte_commands: (240..=249).collect(),
            naws_payload: 4,
            drop_partial_at_read_end: true,
        }));
        let mut data = Vec::new();
        for c in [
            &b"ab\xff\xfb"[..],
            b"xcd",
            b"\xff\xfa\x1f\x00",
            b"P",
            b"\xff",
            b"\xf9e",
        ] {
            let mut out = Vec::new();
            d.feed(c, &mut out);
            d.abandon_partial();
            for t in out {
                if let Token::Data(x) = t {
                    data.extend(x);
                }
            }
        }
        // The `IAC` alone waited for its command.
        assert_eq!(data, b"abxcdPe");
    }

    #[test]
    fn escaping() {
        let mut out = Vec::new();
        escape_into(b"a\xffb", &mut out);
        assert_eq!(out, b"a\xff\xffb");
        let mut out = Vec::new();
        subneg_bytes(24, &[1], &mut out);
        assert_eq!(out, [IAC, SB, 24, 1, IAC, SE]);
    }

    /// The framing of BusyBox telnetd: three bytes for any command it does not know, seven for
    /// a window size, two for `0xF0` to `0xF9`.
    #[test]
    fn simple_framing() {
        use crate::persona::SimpleFraming;
        let framing = SimpleFraming {
            two_byte_commands: (240..=249).collect(),
            naws_payload: 4,
            drop_partial_at_read_end: false,
        };
        let mut d = Decoder::new(64).with_framing(Some(framing));
        let mut out = Vec::new();
        for c in [
            &b"a\xff\xffb\xff\xf6c\xff\xfd\x01d"[..],
            b"\xff\xfa\x1f\x00P\x00\x18e",
            b"\xff\xfa\x18vt\xff\xfb",
        ] {
            let mut at = 0;
            while at < c.len() {
                at += d.feed(&c[at..], &mut out).max(1);
            }
        }
        let data: Vec<u8> = out
            .iter()
            .filter_map(|t| match t {
                Token::Data(d) => Some(d.clone()),
                _ => None,
            })
            .flatten()
            .collect();
        // The other subnegotiation's payload is data: only its three bytes are consumed.
        assert_eq!(data, b"a\xffbcdevt");
        assert!(out.contains(&Token::Command(246)));
        // What is left of a command at the end of a read can be forgotten.
        d.abandon_command();
        let mut out = Vec::new();
        d.feed(b"x", &mut out);
        assert_eq!(out, vec![Token::Data(b"x".to_vec())]);
    }

    proptest::proptest! {
        /// Any split of any bytes, in either framing: no panic, and the data never grows.
        #[test]
        fn any_split_is_safe(
            chunks in proptest::collection::vec(proptest::collection::vec(proptest::num::u8::ANY, 0..80), 0..6),
            simple in proptest::bool::ANY,
        ) {
            use crate::persona::SimpleFraming;
            let framing = simple.then(|| SimpleFraming {
                two_byte_commands: (240..=249).collect(),
                naws_payload: 4,
                drop_partial_at_read_end: false,
            });
            let mut d = Decoder::new(16).with_framing(framing);
            let total: usize = chunks.iter().map(Vec::len).sum();
            let mut data = 0;
            for c in &chunks {
                let mut at = 0;
                while at < c.len() {
                    let mut out = Vec::new();
                    at += d.feed(&c[at..], &mut out).max(1);
                    for t in out {
                        if let Token::Data(x) = t {
                            data += x.len();
                        }
                    }
                }
            }
            proptest::prop_assert!(data <= total);
        }
    }
}
