//! Data as sent in the representations of RFC 959 other than the plain stream of a file:
//! EBCDIC (3.1.1.2), record structure (3.1.2.2) and block and compressed modes (3.4.2,
//! 3.4.3). The engine offers them only where the persona does.

/// Code page 037 (IBM EBCDIC): the byte for each of the 256 Latin-1 bytes.
const CP037: [u8; 256] = [
    0x00, 0x01, 0x02, 0x03, 0x37, 0x2D, 0x2E, 0x2F, 0x16, 0x05, 0x25, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F,
    0x10, 0x11, 0x12, 0x13, 0x3C, 0x3D, 0x32, 0x26, 0x18, 0x19, 0x3F, 0x27, 0x1C, 0x1D, 0x1E, 0x1F,
    0x40, 0x5A, 0x7F, 0x7B, 0x5B, 0x6C, 0x50, 0x7D, 0x4D, 0x5D, 0x5C, 0x4E, 0x6B, 0x60, 0x4B, 0x61,
    0xF0, 0xF1, 0xF2, 0xF3, 0xF4, 0xF5, 0xF6, 0xF7, 0xF8, 0xF9, 0x7A, 0x5E, 0x4C, 0x7E, 0x6E, 0x6F,
    0x7C, 0xC1, 0xC2, 0xC3, 0xC4, 0xC5, 0xC6, 0xC7, 0xC8, 0xC9, 0xD1, 0xD2, 0xD3, 0xD4, 0xD5, 0xD6,
    0xD7, 0xD8, 0xD9, 0xE2, 0xE3, 0xE4, 0xE5, 0xE6, 0xE7, 0xE8, 0xE9, 0xBA, 0xE0, 0xBB, 0xB0, 0x6D,
    0x79, 0x81, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87, 0x88, 0x89, 0x91, 0x92, 0x93, 0x94, 0x95, 0x96,
    0x97, 0x98, 0x99, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6, 0xA7, 0xA8, 0xA9, 0xC0, 0x4F, 0xD0, 0xA1, 0x07,
    0x20, 0x21, 0x22, 0x23, 0x24, 0x15, 0x06, 0x17, 0x28, 0x29, 0x2A, 0x2B, 0x2C, 0x09, 0x0A, 0x1B,
    0x30, 0x31, 0x1A, 0x33, 0x34, 0x35, 0x36, 0x08, 0x38, 0x39, 0x3A, 0x3B, 0x04, 0x14, 0x3E, 0xFF,
    0x41, 0xAA, 0x4A, 0xB1, 0x9F, 0xB2, 0x6A, 0xB5, 0xBD, 0xB4, 0x9A, 0x8A, 0x5F, 0xCA, 0xAF, 0xBC,
    0x90, 0x8F, 0xEA, 0xFA, 0xBE, 0xA0, 0xB6, 0xB3, 0x9D, 0xDA, 0x9B, 0x8B, 0xB7, 0xB8, 0xB9, 0xAB,
    0x64, 0x65, 0x62, 0x66, 0x63, 0x67, 0x9E, 0x68, 0x74, 0x71, 0x72, 0x73, 0x78, 0x75, 0x76, 0x77,
    0xAC, 0x69, 0xED, 0xEE, 0xEB, 0xEF, 0xEC, 0xBF, 0x80, 0xFD, 0xFE, 0xFB, 0xFC, 0xAD, 0xAE, 0x59,
    0x44, 0x45, 0x42, 0x46, 0x43, 0x47, 0x9C, 0x48, 0x54, 0x51, 0x52, 0x53, 0x58, 0x55, 0x56, 0x57,
    0x8C, 0x49, 0xCD, 0xCE, 0xCB, 0xCF, 0xCC, 0xE1, 0x70, 0xDD, 0xDE, 0xDB, 0xDC, 0x8D, 0x8E, 0xDF,
];

/// Descriptor bits of block and compressed modes.
const EOR: u8 = 0x80;
const EOF: u8 = 0x40;
const RESTART: u8 = 0x10;
/// Longest literal or repeated string of compressed mode.
const LITERAL_MAX: usize = 127;

/// The transmission mode (`MODE`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum Mode {
    #[default]
    Stream,
    Block,
    Compressed,
}

/// How data travels on the data connection.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Form {
    pub mode: Mode,
    /// `STRU R`.
    pub record: bool,
    /// `TYPE E`: the byte that ends a line of text.
    pub ebcdic: Option<u8>,
    /// A text type (`A` or `E`): lines are what record structure and EBCDIC line ends go by.
    pub text: bool,
}

impl Form {
    /// The bytes on the wire are the file's.
    pub fn is_plain(&self) -> bool {
        self.mode == Mode::Stream && !self.record && self.ebcdic.is_none()
    }

    fn lines(&self) -> bool {
        self.text && (self.record || self.ebcdic.is_some())
    }
}

/// Encodes what the server sends, piece by piece.
#[derive(Debug)]
pub(crate) struct Encoder {
    form: Form,
    /// A carriage return held back until the next byte says whether it ends a line.
    cr: bool,
    /// Bytes were sent since the last end of record.
    open: bool,
}

impl Encoder {
    pub fn new(form: Form) -> Self {
        Self {
            form,
            cr: false,
            open: false,
        }
    }

    /// The wire form of the next piece.
    pub fn push(&mut self, data: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(data.len().saturating_add(16));
        if !self.form.lines() {
            self.data(data, &mut out);
            return out;
        }
        let mut run = Vec::with_capacity(data.len());
        for &b in data {
            if self.cr && b != b'\n' {
                run.push(b'\r');
            }
            self.cr = b == b'\r';
            match b {
                b'\r' => {}
                b'\n' => {
                    self.data(&run, &mut out);
                    run.clear();
                    self.line_end(&mut out);
                }
                _ => run.push(b),
            }
        }
        self.data(&run, &mut out);
        out
    }

    /// What ends the file.
    pub fn finish(&mut self) -> Vec<u8> {
        let mut out = Vec::new();
        if std::mem::take(&mut self.cr) {
            self.data(b"\r", &mut out);
        }
        let descriptor = if self.form.record && std::mem::take(&mut self.open) {
            EOR | EOF
        } else {
            EOF
        };
        match self.form.mode {
            Mode::Stream if self.form.record => {
                out.extend_from_slice(&[0xFF, if descriptor & EOR != 0 { 3 } else { 2 }]);
            }
            Mode::Stream => {}
            Mode::Block => out.extend_from_slice(&[descriptor, 0, 0]),
            Mode::Compressed => out.extend_from_slice(&[0, descriptor]),
        }
        out
    }

    fn line_end(&mut self, out: &mut Vec<u8>) {
        if !self.form.record {
            // EBCDIC without records: the line end is a byte of the file.
            let newline = self.form.ebcdic.unwrap_or(b'\n');
            self.frame(&[newline], out);
            return;
        }
        self.open = false;
        match self.form.mode {
            Mode::Stream => out.extend_from_slice(&[0xFF, 1]),
            Mode::Block => out.extend_from_slice(&[EOR, 0, 0]),
            Mode::Compressed => out.extend_from_slice(&[0, EOR]),
        }
    }

    fn data(&mut self, data: &[u8], out: &mut Vec<u8>) {
        if data.is_empty() {
            return;
        }
        self.open = true;
        if self.form.ebcdic.is_some() {
            let coded: Vec<u8> = data.iter().map(|&b| to_ebcdic(b)).collect();
            self.frame(&coded, out);
        } else {
            self.frame(data, out);
        }
    }

    fn frame(&self, data: &[u8], out: &mut Vec<u8>) {
        match self.form.mode {
            Mode::Stream if self.form.record => {
                for &b in data {
                    if b == 0xFF {
                        out.push(0xFF);
                    }
                    out.push(b);
                }
            }
            Mode::Stream => out.extend_from_slice(data),
            Mode::Block => {
                for block in data.chunks(usize::from(u16::MAX)) {
                    let n = u16::try_from(block.len()).unwrap_or(u16::MAX);
                    out.push(0);
                    out.extend_from_slice(&n.to_be_bytes());
                    out.extend_from_slice(block);
                }
            }
            Mode::Compressed => {
                for piece in data.chunks(LITERAL_MAX) {
                    out.push(u8::try_from(piece.len()).unwrap_or(0));
                    out.extend_from_slice(piece);
                }
            }
        }
    }
}

fn to_ebcdic(b: u8) -> u8 {
    CP037.get(usize::from(b)).copied().unwrap_or(b)
}

fn from_ebcdic(b: u8) -> u8 {
    // The table is a permutation: every byte is found.
    CP037
        .iter()
        .position(|&e| e == b)
        .and_then(|i| u8::try_from(i).ok())
        .unwrap_or(b)
}

/// The input is not what the mode and structure say.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Malformed;

#[derive(Clone, Copy, Debug)]
enum State {
    /// Plain bytes, or the start of the next item of the mode.
    Start,
    /// Record structure in stream mode: after `0xFF`.
    Escaped,
    /// Block mode: header bytes read so far.
    Header([u8; 3], u8),
    /// Block mode: data bytes left, and the descriptor.
    Block(u16, u8),
    /// Compressed mode: literal bytes left.
    Literal(u8),
    /// Compressed mode: how often the next byte is repeated.
    Repeat(u8),
    /// Compressed mode: a descriptor follows.
    Descriptor,
    /// The end of the file was marked.
    Done,
}

/// Decodes what the client sends. Output is at most 63 times the input.
#[derive(Debug)]
pub(crate) struct Decoder {
    form: Form,
    state: State,
    /// `from_ebcdic` as a table.
    back: Box<[u8; 256]>,
}

impl Decoder {
    pub fn new(form: Form) -> Self {
        let mut back = Box::new([0u8; 256]);
        if form.ebcdic.is_some() {
            for (b, slot) in (0..=u8::MAX).zip(back.iter_mut()) {
                *slot = from_ebcdic(b);
            }
        }
        Self {
            form,
            state: State::Start,
            back,
        }
    }

    /// Whether the end of the file has been seen (never in stream mode with file structure,
    /// where the close of the connection is the end).
    pub fn done(&self) -> bool {
        matches!(self.state, State::Done)
    }

    /// Whether the close of the connection may end the file here.
    pub fn may_end(&self) -> bool {
        self.done() || (self.form.mode == Mode::Stream && !self.form.record)
    }

    /// Appends the file bytes of `input` to `out`. What follows the end mark is ignored.
    pub fn push(&mut self, input: &[u8], out: &mut Vec<u8>) -> Result<(), Malformed> {
        for &b in input {
            self.state = match self.state {
                State::Done => return Ok(()),
                State::Start => match self.form.mode {
                    Mode::Stream if self.form.record && b == 0xFF => State::Escaped,
                    Mode::Stream => {
                        self.byte(b, out);
                        State::Start
                    }
                    Mode::Block => State::Header([b, 0, 0], 1),
                    Mode::Compressed => match b >> 6 {
                        0 | 1 if b == 0 => State::Descriptor,
                        0 | 1 => State::Literal(b),
                        2 => State::Repeat(b & 0x3F),
                        _ => {
                            let filler = match (self.form.ebcdic, self.form.text) {
                                (Some(_), _) => to_ebcdic(b' '),
                                (None, true) => b' ',
                                (None, false) => 0,
                            };
                            for _ in 0..(b & 0x3F) {
                                self.byte(filler, out);
                            }
                            State::Start
                        }
                    },
                },
                State::Escaped => match b {
                    0xFF => {
                        self.byte(0xFF, out);
                        State::Start
                    }
                    1 => {
                        self.record_end(out);
                        State::Start
                    }
                    2 => State::Done,
                    3 => {
                        self.record_end(out);
                        State::Done
                    }
                    _ => return Err(Malformed),
                },
                State::Header(mut head, have) => {
                    if let Some(slot) = head.get_mut(usize::from(have)) {
                        *slot = b;
                    }
                    if have < 2 {
                        State::Header(head, have.saturating_add(1))
                    } else {
                        let [descriptor, hi, lo] = head;
                        match u16::from_be_bytes([hi, lo]) {
                            0 => self.block_end(descriptor, out),
                            n => State::Block(n, descriptor),
                        }
                    }
                }
                State::Block(left, descriptor) => {
                    // The data of a restart marker block is not part of the file.
                    if descriptor & RESTART == 0 {
                        self.byte(b, out);
                    }
                    match left.saturating_sub(1) {
                        0 => self.block_end(descriptor, out),
                        n => State::Block(n, descriptor),
                    }
                }
                State::Literal(left) => {
                    self.byte(b, out);
                    match left.saturating_sub(1) {
                        0 => State::Start,
                        n => State::Literal(n),
                    }
                }
                State::Repeat(times) => {
                    for _ in 0..times {
                        self.byte(b, out);
                    }
                    State::Start
                }
                State::Descriptor => self.block_end(b, out),
            };
        }
        Ok(())
    }

    fn block_end(&self, descriptor: u8, out: &mut Vec<u8>) -> State {
        if descriptor & EOR != 0 {
            self.record_end(out);
        }
        if descriptor & EOF != 0 {
            State::Done
        } else {
            State::Start
        }
    }

    fn record_end(&self, out: &mut Vec<u8>) {
        if self.form.record && self.form.text {
            out.push(b'\n');
        }
    }

    fn byte(&self, b: u8, out: &mut Vec<u8>) {
        match self.form.ebcdic {
            Some(newline) if b == newline => out.push(b'\n'),
            Some(_) => out.push(self.back.get(usize::from(b)).copied().unwrap_or(b)),
            None => out.push(b),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn form(mode: Mode, record: bool, ebcdic: Option<u8>, text: bool) -> Form {
        Form {
            mode,
            record,
            ebcdic,
            text,
        }
    }

    fn encode(f: Form, pieces: &[&[u8]]) -> Vec<u8> {
        let mut e = Encoder::new(f);
        let mut out: Vec<u8> = pieces.iter().flat_map(|p| e.push(p)).collect();
        out.extend(e.finish());
        out
    }

    fn decode(f: Form, wire: &[u8]) -> (Vec<u8>, bool) {
        let mut d = Decoder::new(f);
        let mut out = Vec::new();
        d.push(wire, &mut out).expect("well formed");
        (out, d.may_end())
    }

    #[test]
    fn the_table_is_code_page_037() {
        // Letters, digits and space, as RFC 959's EBCDIC (and every code page chart) has them.
        for (latin, ebcdic) in [
            (b'A', 0xC1),
            (b'I', 0xC9),
            (b'J', 0xD1),
            (b'S', 0xE2),
            (b'Z', 0xE9),
            (b'a', 0x81),
            (b'z', 0xA9),
            (b'0', 0xF0),
            (b'9', 0xF9),
            (b' ', 0x40),
            (b'\n', 0x25),
            (b'\r', 0x0D),
        ] {
            assert_eq!(to_ebcdic(latin), ebcdic);
            assert_eq!(from_ebcdic(ebcdic), latin);
        }
        let mut seen = [false; 256];
        for &e in &CP037 {
            assert!(!std::mem::replace(&mut seen[usize::from(e)], true));
        }
    }

    #[test]
    fn record_structure_in_stream_mode_marks_records_with_two_bytes() {
        // RFC 959 3.4.1: EOR is 0xFF 0x01, EOF 0xFF 0x02, both 0xFF 0x03, and a data 0xFF
        // is doubled.
        let f = form(Mode::Stream, true, None, true);
        assert_eq!(
            encode(f, &[b"ab\r\n", b"c\xff\n"]),
            b"ab\xff\x01c\xff\xff\xff\x01\xff\x02"
        );
        assert_eq!(encode(f, &[b"ab\r\nz"]), b"ab\xff\x01z\xff\x03");
        assert_eq!(
            decode(f, b"ab\xff\x01z\xff\x03after"),
            (b"ab\nz\n".to_vec(), true)
        );
        assert!(!decode(f, b"ab\xff\x01").1, "no end of file yet");
        assert_eq!(
            Decoder::new(f).push(b"\xff\x09", &mut Vec::new()),
            Err(Malformed)
        );
    }

    #[test]
    fn block_mode_counts_its_data() {
        // RFC 959 3.4.2: a descriptor, a two-byte count, the data; EOF is 64, EOR 128.
        let f = form(Mode::Block, false, None, false);
        assert_eq!(encode(f, &[b"hello"]), b"\x00\x00\x05hello\x40\x00\x00");
        assert_eq!(
            decode(f, b"\x00\x00\x02he\x10\x00\x04mark\x40\x00\x03llo"),
            (b"hello".to_vec(), true)
        );
        let big = vec![7u8; 70_000];
        let wire = encode(f, &[&big]);
        assert_eq!(&wire[..3], b"\x00\xff\xff");
        assert_eq!(decode(f, &wire), (big, true));
        let records = form(Mode::Block, true, None, true);
        assert_eq!(
            encode(records, &[b"a\nb"]),
            b"\x00\x00\x01a\x80\x00\x00\x00\x00\x01b\xc0\x00\x00"
        );
    }

    #[test]
    fn compressed_mode_has_literals_repeats_and_filler() {
        // RFC 959 3.4.3: 0nnnnnnn literal, 10nnnnnn repeat, 11nnnnnn filler (space for text,
        // zero for image), and 0x00 escapes a descriptor.
        let image = form(Mode::Compressed, false, None, false);
        assert_eq!(encode(image, &[b"abc"]), b"\x03abc\x00\x40");
        assert_eq!(
            decode(image, b"\x02hi\x83x\xc2\x00\x40"),
            (b"hixxx\0\0".to_vec(), true)
        );
        let text = form(Mode::Compressed, false, None, true);
        assert_eq!(decode(text, b"\xc3\x00\x40"), (b"   ".to_vec(), true));
        assert!(!decode(text, b"\x05ab").1);
    }

    #[test]
    fn ebcdic_ends_lines_with_the_newline_byte() {
        let f = form(Mode::Stream, false, Some(0x15), true);
        assert_eq!(
            encode(f, &[b"A a\r", b"\n0\r\n"]),
            [0xC1, 0x40, 0x81, 0x15, 0xF0, 0x15]
        );
        assert_eq!(
            decode(f, &[0xC1, 0x40, 0x81, 0x15, 0xF0]),
            (b"A a\n0".to_vec(), true)
        );
    }

    fn any_form() -> impl Strategy<Value = Form> {
        (
            prop_oneof![
                Just(Mode::Stream),
                Just(Mode::Block),
                Just(Mode::Compressed)
            ],
            any::<bool>(),
            proptest::option::of(prop_oneof![Just(0x15u8), Just(0x25u8)]),
            any::<bool>(),
        )
            .prop_map(|(mode, record, ebcdic, text)| form(mode, record, ebcdic, text))
    }

    proptest! {
        #[test]
        fn arbitrary_input_never_panics(
            f in any_form(),
            pieces in proptest::collection::vec(
                proptest::collection::vec(any::<u8>(), 0..200), 0..8),
        ) {
            let mut d = Decoder::new(f);
            let mut e = Encoder::new(f);
            let mut out = Vec::new();
            let mut fed = 0usize;
            for p in &pieces {
                fed += p.len();
                let _ = e.push(p);
                if d.push(p, &mut out).is_err() {
                    break;
                }
                prop_assert!(out.len() <= fed * 63);
            }
            let _ = e.finish();
        }

        #[test]
        fn what_is_encoded_decodes_to_the_same_file(
            f in any_form(),
            file in proptest::collection::vec(any::<u8>(), 0..600),
            cut in 0usize..600,
        ) {
            // Text types with line structure keep LF ends; a CR before one is not kept.
            let file: Vec<u8> = if f.lines() {
                file.iter().copied().filter(|&b| b != b'\r').collect()
            } else {
                file
            };
            // In EBCDIC the chosen newline byte must not also stand for another character.
            let file: Vec<u8> = match f.ebcdic {
                Some(n) => file.into_iter().filter(|&b| b == b'\n' || to_ebcdic(b) != n).collect(),
                None => file,
            };
            let cut = cut.min(file.len());
            let wire = encode(f, &[&file[..cut], &file[cut..]]);
            let (got, ended) = decode(f, &wire);
            prop_assert!(ended);
            let mut expected = file;
            if f.record && f.text && !expected.is_empty() && expected.last() != Some(&b'\n') {
                // The last record is closed, so the decoded text ends its line.
                expected.push(b'\n');
            }
            prop_assert_eq!(got, expected);
        }
    }
}
