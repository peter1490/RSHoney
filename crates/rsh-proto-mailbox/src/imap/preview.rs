//! The `PREVIEW` FETCH item (RFC 8970): a short text of a message body, taken from one of
//! its text parts with white space collapsed and quoted lines left out. HTML is reduced to text
//! the way the reference reduces it (`<blockquote>` becomes quoted lines, `script`, `style`
//! and comments are dropped, a tag ends a word).
//!
//! The work is bounded for any input: one forward pass, at most `scan_max` bytes of each
//! part, and nothing more once the preview is full.

use std::borrow::Cow;

use encoding_rs::{Encoding, UTF_8, UTF_16BE, UTF_16LE, WINDOWS_874, WINDOWS_1254};

use super::entities::ENTITIES;
use crate::mime::Part;

/// Most characters of a preview.
const PREVIEW_CHARS: usize = 200;
/// Longest character reference read, without its `&` and `;`.
const ENTITY_MAX: usize = 9;

/// The preview text of the message `raw` parsed as `top`; empty when it has no text. At most
/// `scan_max` bytes of the chosen part's body are read.
pub(crate) fn preview(raw: &[u8], top: &Part, scan_max: usize) -> String {
    let mut s = Snippet::new();
    if let Some(part) = text_part(raw, top) {
        let text = decoded(raw, part, scan_max);
        if part.ctype.is("text", "html") {
            Html::default().run(&text, &mut s);
        } else {
            for c in text.chars() {
                if s.full() {
                    break;
                }
                s.push(c);
            }
        }
    }
    s.finish()
}

/// The part a preview is made from, chosen as the reference chooses it: the message itself
/// when it is text; of a `multipart/alternative` the first `text/plain` child, else the last
/// `text/html` one, else the last other text child; of another multipart the first child
/// which has one. An attached message is not looked into, but a part of a `multipart/digest`
/// which names no type is read as text, header lines and all. (The recursion is as deep as
/// the MIME parser's limit at most.)
fn text_part<'p>(raw: &[u8], part: &'p Part) -> Option<&'p Part> {
    // Only the default type of a digest makes a message of a part without a Content-Type.
    if part.message.is_some() && part.field(raw, "Content-Type").is_none() {
        return Some(part);
    }
    // Of a type which cannot be read, what could be read decides.
    let is_text = |p: &Part| {
        p.ctype
            .broken
            .as_deref()
            .unwrap_or(&p.ctype.mtype)
            .eq_ignore_ascii_case(b"text")
    };
    if is_text(part) {
        return Some(part);
    }
    if !part.ctype.is_multipart() {
        return None;
    }
    if part.ctype.subtype.eq_ignore_ascii_case(b"alternative") {
        let (mut html, mut other) = (None, None);
        for c in part.children.iter().filter(|c| is_text(c)) {
            if c.ctype.subtype.eq_ignore_ascii_case(b"plain") {
                return Some(c);
            }
            if c.ctype.subtype.eq_ignore_ascii_case(b"html") {
                html = Some(c);
            } else {
                other = Some(c);
            }
        }
        return html.or(other);
    }
    part.children.iter().find_map(|c| text_part(raw, c))
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Line {
    Start,
    Text,
    Quoted,
}

struct Snippet {
    out: String,
    left: usize,
    quoted: String,
    quoted_left: usize,
    line: Line,
    space: bool,
}

impl Snippet {
    fn new() -> Self {
        Self {
            out: String::new(),
            left: PREVIEW_CHARS,
            quoted: String::new(),
            // One character less, for the `>` put in front.
            quoted_left: PREVIEW_CHARS - 1,
            line: Line::Start,
            space: false,
        }
    }

    /// Whether nothing more fits.
    fn full(&self) -> bool {
        self.left == 0
    }

    /// Takes the next character of the text.
    fn push(&mut self, c: char) {
        if self.line == Line::Start {
            if c == '>' {
                self.line = Line::Quoted;
                return;
            }
            self.line = Line::Text;
        }
        if c == '\0' || c == '\u{feff}' {
            return;
        }
        let quoted = self.line == Line::Quoted;
        let empty = if quoted {
            self.quoted.is_empty()
        } else {
            self.out.is_empty()
        };
        if c.is_ascii_whitespace() || c == '\u{b}' {
            if !empty {
                self.space = true;
            }
            if c == '\n' {
                self.line = Line::Start;
            }
            return;
        }
        let (out, left) = if quoted {
            (&mut self.quoted, &mut self.quoted_left)
        } else {
            (&mut self.out, &mut self.left)
        };
        if *left == 0 {
            return;
        }
        *left -= 1;
        if self.space {
            // No trailing white space.
            if *left == 0 {
                return;
            }
            out.push(' ');
            self.space = false;
            *left -= 1;
        }
        out.push(c);
    }

    fn finish(self) -> String {
        if !self.out.is_empty() {
            self.out.trim_start().to_owned()
        } else if !self.quoted.is_empty() {
            format!(">{}", self.quoted.trim_start())
        } else {
            String::new()
        }
    }
}

/// The body of a part as text: transfer encoding removed, then the charset converted. Only
/// the first `scan_max` bytes of the body are read.
fn decoded(raw: &[u8], part: &Part, scan_max: usize) -> String {
    let body = raw.get(part.body.clone()).unwrap_or(&[]);
    let body = body.get(..scan_max).unwrap_or(body);
    let cte = part
        .field(raw, "Content-Transfer-Encoding")
        .map(|v| {
            String::from_utf8_lossy(&crate::mime::unfold(v))
                .trim()
                .to_ascii_lowercase()
        })
        .unwrap_or_default();
    let bytes: Cow<'_, [u8]> = match cte.as_str() {
        "base64" => Cow::Owned(crate::mime::decode_base64(body)),
        "quoted-printable" => Cow::Owned(crate::mime::decode_qp(body)),
        _ => Cow::Borrowed(body),
    };
    text_of(part.ctype.param("charset").unwrap_or(b""), &bytes)
}

/// Names of ISO-8859-1, which the Encoding Standard reads as windows-1252.
const LATIN_1: [&str; 10] = [
    "iso-8859-1",
    "iso8859-1",
    "iso88591",
    "iso_8859-1",
    "iso_8859-1:1987",
    "latin1",
    "l1",
    "cp819",
    "ibm819",
    "iso-ir-100",
];
/// Names of ISO-8859-11, which the Encoding Standard reads as windows-874.
const LATIN_THAI: [&str; 3] = ["iso-8859-11", "iso8859-11", "iso885911"];
/// Names of ISO-8859-9, which the Encoding Standard reads as windows-1254.
const LATIN_5: [&str; 7] = [
    "iso-8859-9",
    "iso8859-9",
    "iso_8859-9",
    "latin5",
    "l5",
    "iso-ir-148",
    "iso_8859-9:1989",
];

/// `bytes` of the charset `label` as the reference converts them (captured: `r4-preview-*`).
/// The labels are those of the Encoding Standard, which `SEARCH` takes too, read as the
/// reference's converter reads them where the two differ: ISO-8859-1, -9 and -11 keep
/// their control characters, a byte a windows code page does not define is unreadable, and
/// `UTF-16` without a byte order mark is little-endian. A name nothing knows is read as
/// UTF-8. Unreadable bytes which follow each other make one U+FFFD.
fn text_of(label: &[u8], bytes: &[u8]) -> String {
    let label = String::from_utf8_lossy(label).trim().to_ascii_lowercase();
    let label = label.as_str();
    if LATIN_1.contains(&label) {
        return bytes.iter().map(|&b| char::from(b)).collect();
    }
    let (encoding, bytes) = match label {
        // ASCII is read as UTF-8, as is a text which names nothing.
        "" | "us-ascii" | "ascii" | "ansi_x3.4-1968" => (UTF_8, bytes),
        "utf-16" => match bytes {
            [0xfe, 0xff, rest @ ..] => (UTF_16BE, rest),
            [0xff, 0xfe, rest @ ..] => (UTF_16LE, rest),
            _ => (UTF_16LE, bytes),
        },
        _ => (
            Encoding::for_label(label.as_bytes()).unwrap_or(UTF_8),
            bytes,
        ),
    };
    // The single-byte sets whose C1 controls stay, and the page read for the other bytes.
    let keeps_c1 = if LATIN_5.contains(&label) {
        Some(WINDOWS_1254)
    } else if LATIN_THAI.contains(&label) {
        Some(WINDOWS_874)
    } else {
        None
    };
    // Where a control character of the C1 range can only stand for a byte nothing defines.
    let undefined = encoding != UTF_8
        && encoding != UTF_16LE
        && encoding != UTF_16BE
        && !encoding.name().starts_with("ISO-8859");
    let text = if let Some(page) = keeps_c1 {
        let decode = |b: u8| match b {
            0x80..=0x9f => char::from(b),
            _ => page
                .decode_without_bom_handling(&[b])
                .0
                .chars()
                .next()
                .unwrap_or(char::REPLACEMENT_CHARACTER),
        };
        return bytes.iter().map(|&b| decode(b)).collect();
    } else if label == "tis-620" && encoding == WINDOWS_874 {
        // TIS-620 has nothing below 0xA0 but ASCII.
        let marked: Vec<u8> = bytes
            .iter()
            .map(|&b| if (0x80..=0x9f).contains(&b) { 0xff } else { b })
            .collect();
        encoding.decode_without_bom_handling(&marked).0.into_owned()
    } else {
        encoding.decode_without_bom_handling(bytes).0.into_owned()
    };
    let mut out = String::with_capacity(text.len());
    let mut unreadable = false;
    for c in text.chars() {
        let bad =
            c == char::REPLACEMENT_CHARACTER || undefined && ('\u{80}'..='\u{9f}').contains(&c);
        if !bad {
            out.push(c);
        } else if !unreadable {
            out.push(char::REPLACEMENT_CHARACTER);
        }
        unreadable = bad;
    }
    out
}

/// Where the reducer is in an HTML document.
#[derive(Clone, Copy, PartialEq, Eq, Default)]
enum State {
    #[default]
    Text,
    Tag,
    DoubleQuoted,
    SingleQuoted,
    Comment,
    CommentEnd,
    Script,
    Style,
    Cdata,
}

#[derive(Default)]
struct Html {
    state: State,
    quote_level: u32,
    add_newline: bool,
    last: Option<char>,
}

fn starts_ci(data: &[u8], word: &[u8]) -> bool {
    data.get(..word.len())
        .is_some_and(|d| d.eq_ignore_ascii_case(word))
}

fn html_space(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\r' | b'\n')
}

/// `name` followed by white space or `>`.
fn tag_is(data: &[u8], name: &[u8]) -> bool {
    starts_ci(data, name)
        && data
            .get(name.len())
            .is_some_and(|&b| html_space(b) || b == b'>')
}

impl Html {
    fn emit(&mut self, c: char, out: &mut Snippet) {
        self.last = Some(c);
        out.push(c);
    }

    fn space(&mut self, out: &mut Snippet) {
        if self.last.is_some_and(|c| c != ' ' && c != '\n') {
            self.emit(' ', out);
        }
    }

    /// The `<` of a tag: the bytes consumed, or `None` when the text ends before the name.
    fn open(&mut self, data: &[u8]) -> Option<usize> {
        if starts_ci(data, b"!--") {
            self.state = State::Comment;
            return Some(4);
        }
        if tag_is(data, b"script") {
            self.state = State::Script;
            return Some(8);
        }
        if tag_is(data, b"style") {
            self.state = State::Style;
            return Some(7);
        }
        if starts_ci(data, b"![CDATA[") {
            self.state = State::Cdata;
            return Some(9);
        }
        if tag_is(data, b"blockquote") {
            self.quote_level = self.quote_level.saturating_add(1);
        } else if self.quote_level > 0 && starts_ci(data, b"/blockquote>") {
            self.quote_level -= 1;
            self.add_newline = true;
        } else if data.len() < 12 && !data.iter().any(|&b| html_space(b) || b == b'>') {
            return None;
        }
        self.state = State::Tag;
        Some(1)
    }

    /// The `&` of a character reference: the bytes consumed, or `None` when the text ends
    /// inside it.
    fn entity(&mut self, data: &[u8], out: &mut Snippet) -> Option<usize> {
        for (i, &b) in data.iter().enumerate() {
            if html_space(b) || i > ENTITY_MAX {
                return Some(1);
            }
            if b == b';' {
                let name = std::str::from_utf8(data.get(..i)?).unwrap_or("");
                if let Some(c) = character(name) {
                    self.emit(c, out);
                }
                return Some(i + 2);
            }
        }
        None
    }

    /// Reduces `text` into `out`, stopping when `out` is full. One pass.
    fn run(mut self, text: &str, out: &mut Snippet) {
        let data = text.as_bytes();
        let mut i = 0usize;
        while !out.full() {
            let Some(&b) = data.get(i) else { return };
            let rest = data.get(i + 1..).unwrap_or(&[]);
            match self.state {
                State::Text => match b {
                    b'<' => {
                        let Some(n) = self.open(rest) else { return };
                        i += n;
                        continue;
                    }
                    b'&' => {
                        let Some(n) = self.entity(rest, out) else {
                            return;
                        };
                        i += n;
                        continue;
                    }
                    _ => {
                        let Some(c) = text.get(i..).and_then(|s| s.chars().next()) else {
                            return;
                        };
                        self.emit(c, out);
                        i += c.len_utf8();
                        continue;
                    }
                },
                State::Tag => match b {
                    b'"' => self.state = State::DoubleQuoted,
                    b'\'' => self.state = State::SingleQuoted,
                    b'>' => {
                        self.state = State::Text;
                        if self.quote_level > 0 {
                            self.emit('\n', out);
                            self.emit('>', out);
                        } else if self.add_newline {
                            self.emit('\n', out);
                        }
                        self.add_newline = false;
                        self.space(out);
                    }
                    _ => {}
                },
                State::DoubleQuoted | State::SingleQuoted => {
                    let quote = if self.state == State::DoubleQuoted {
                        b'"'
                    } else {
                        b'\''
                    };
                    if b == quote {
                        self.state = State::Tag;
                    } else if b == b'\\' {
                        i += 1;
                    }
                }
                State::Comment => {
                    if b == b'-' {
                        match rest.first() {
                            None => return,
                            Some(b'-') => {
                                self.state = State::CommentEnd;
                                i += 1;
                            }
                            Some(_) => {}
                        }
                    }
                }
                State::CommentEnd => {
                    if b == b'>' {
                        self.state = State::Text;
                    } else if !html_space(b) {
                        self.state = State::Comment;
                    }
                }
                State::Script | State::Style => {
                    let close: &[u8] = if self.state == State::Script {
                        b"</script>"
                    } else {
                        b"</style>"
                    };
                    if b == b'<' && data.get(i..).is_some_and(|d| starts_ci(d, close)) {
                        self.space(out);
                        self.state = State::Text;
                        i += close.len();
                        continue;
                    }
                }
                State::Cdata => {
                    if b == b']' && data.get(i..).is_some_and(|d| d.starts_with(b"]]>")) {
                        self.state = State::Text;
                        i += 3;
                        continue;
                    }
                    let Some(c) = text.get(i..).and_then(|s| s.chars().next()) else {
                        return;
                    };
                    self.emit(c, out);
                    i += c.len_utf8();
                    continue;
                }
            }
            i += 1;
        }
    }
}

/// The character a reference name stands for (`amp`, `#65`, `#x41`).
fn character(name: &str) -> Option<char> {
    if let Ok(at) = ENTITIES.binary_search_by(|(n, _)| (*n).cmp(name)) {
        return ENTITIES.get(at).and_then(|&(_, c)| char::from_u32(c));
    }
    let number = name.strip_prefix('#')?;
    let digits = |d: &str, radix: u32| {
        (!d.is_empty() && d.chars().all(|c| c.is_digit(radix)))
            .then(|| u32::from_str_radix(d, radix).ok())
            .flatten()
    };
    let value = match number.strip_prefix('x') {
        Some(hex) => digits(hex, 16),
        None => digits(number, 10),
    }?;
    char::from_u32(value)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mime::{MimeLimits, parse};

    const LIM: MimeLimits = MimeLimits {
        keep_close_break: false,
        global_is_basic: false,
        header_ends_at_blank_line: false,
        depth: 8,
        parts: 64,
    };

    fn of(raw: &str) -> String {
        preview(raw.as_bytes(), &parse(raw.as_bytes(), LIM), 1 << 20)
    }

    fn html(body: &str) -> String {
        of(&format!("Content-Type: text/html\r\n\r\n{body}"))
    }

    #[test]
    fn collapses_space_and_leaves_quoted_lines_out() {
        let m = "Subject: a\r\n\r\nHi  John,\r\n\r\n> old\r\nsecond\tline\r\n";
        assert_eq!(of(m), "Hi John, second line");
        assert_eq!(of("\r\n> only quoted\r\n"), ">only quoted");
    }

    #[test]
    fn takes_the_first_text_part_and_at_most_200_characters() {
        let m = "Content-Type: multipart/mixed; boundary=b\r\n\r\n--b\r\nContent-Type: \
                 application/pdf\r\n\r\nPDF\r\n--b\r\nContent-Type: text/html\r\n\r\n<style>x\
                 </style><p>one &amp; two</p>three\r\n--b--\r\n";
        assert_eq!(of(m), "one & two three");
        let long = format!("\r\n{}", "word ".repeat(100));
        assert!(of(&long).chars().count() <= 200);
    }

    /// The part the reference takes (captured: `fix-preview`).
    #[test]
    fn chooses_the_part_the_reference_chooses() {
        let multi = |kind: &str, parts: &[(&str, &str)]| {
            let mut m = format!("Content-Type: multipart/{kind}; boundary=b\r\n\r\n");
            for (ctype, body) in parts {
                m.push_str(&format!("--b\r\nContent-Type: {ctype}\r\n\r\n{body}\r\n"));
            }
            m.push_str("--b--\r\n");
            of(&m)
        };
        let both = [("text/html", "<p>rich</p>"), ("text/plain", "bare")];
        assert_eq!(multi("alternative", &both), "bare");
        assert_eq!(multi("mixed", &both), "rich");
        assert_eq!(
            multi("alternative", &[("text/html", "a"), ("text/html", "b")]),
            "b"
        );
        // The first text part is the one, even when nothing comes out of it.
        let empty = [("text/html", "<style>x</style>"), ("text/plain", "later")];
        assert_eq!(multi("mixed", &empty), "");
        assert_eq!(
            of("Content-Type: application/xhtml+xml\r\n\r\n<p>x</p>"),
            ""
        );
    }

    #[test]
    fn html_tags_end_words_and_blockquotes_are_quoted() {
        assert_eq!(
            html(
                "<html><head><title>T</title></head><body><h1>Big   sale</h1><p>line&nbsp;one\
                 <br>line two</p><script>x()</script><blockquote>quoted</blockquote></body></html>"
            ),
            "T Big sale line\u{a0}one line two"
        );
        assert_eq!(html("<blockquote>only this</blockquote>"), ">only this");
        assert_eq!(
            html("a<!-- no --> b &#65;&#x42; &bogus; & c <a title='>'>d</a>"),
            "a b AB c d"
        );
    }

    #[test]
    fn unfinished_constructs_end_the_text() {
        assert_eq!(html("text <scr"), "text");
        assert_eq!(html("text &am"), "text");
        assert_eq!(html("text <!-- never closed -- x"), "text");
        assert_eq!(html("text <style> never closed </sty"), "text");
    }

    /// A message made to be expensive: megabytes of elements that hold no text.
    #[test]
    fn hostile_html_is_reduced_in_one_pass() {
        let started = std::time::Instant::now();
        for unit in [
            "<style></style>",
            "<script></script>",
            "<style>",
            "<!--",
            "<",
            "&",
            "<blockquote>",
            "<a title=\"",
            "&amp;",
        ] {
            let body = unit.repeat((4 << 20) / unit.len());
            let raw = format!("Content-Type: text/html\r\n\r\n{body}");
            let top = parse(raw.as_bytes(), LIM);
            let _ = preview(raw.as_bytes(), &top, 1 << 22);
        }
        // Far above what one pass over these 36 MiB takes, far below a quadratic one.
        assert!(started.elapsed().as_secs() < 60, "{:?}", started.elapsed());
    }

    #[test]
    fn reads_no_more_of_a_part_than_the_limit() {
        let raw = format!("\r\n{}tail", " ".repeat(100));
        let top = parse(raw.as_bytes(), LIM);
        assert_eq!(preview(raw.as_bytes(), &top, 50), "");
        assert_eq!(preview(raw.as_bytes(), &top, 1000), "tail");
    }

    /// Text of other charsets than UTF-8 is converted (captured: `r4-preview-*`).
    #[test]
    fn converts_the_charset_of_the_part() {
        let of_charset = |charset: &str, body: &[u8]| {
            let mut m = format!("Content-Type: text/plain; charset={charset}\r\n\r\n").into_bytes();
            m.extend_from_slice(body);
            preview(&m, &parse(&m, LIM), 1 << 20)
        };
        assert_eq!(
            of_charset("windows-1251", b"\xcf\xf0\xe8\xe2\xe5\xf2 \xec\xe8\xf0"),
            "\u{41f}\u{440}\u{438}\u{432}\u{435}\u{442} \u{43c}\u{438}\u{440}"
        );
        assert_eq!(
            of_charset("windows-1252", b"5 \x80 \x93ok\x94"),
            "5 \u{20ac} \u{201c}ok\u{201d}"
        );
        assert_eq!(of_charset("iso-8859-15", b"\xa4"), "\u{20ac}");
        assert_eq!(of_charset("iso-8859-1", b"a\x80b"), "a\u{80}b");
        assert_eq!(of_charset("iso-8859-11", b"a\x80\xa1"), "a\u{80}\u{e01}");
        assert_eq!(
            of_charset("ANSI_X3.4-1968", b"a \xff\xfe b"),
            "a \u{fffd} b"
        );
        assert_eq!(of_charset("utf-16", b"h\0i\0"), "hi");
        assert_eq!(of_charset("no-such-charset", b"a\xc3\xa9"), "a\u{e9}");
    }

    #[test]
    fn entity_names_are_sorted() {
        assert!(ENTITIES.windows(2).all(|w| w[0].0 < w[1].0));
    }

    proptest::proptest! {
        #[test]
        fn any_bytes_are_previewed_within_the_bound(
            raw in proptest::collection::vec(proptest::prelude::any::<u8>(), 0..2048),
            html in proptest::prelude::any::<bool>(),
        ) {
            let mut m = if html {
                b"Content-Type: text/html\r\n\r\n".to_vec()
            } else {
                b"\r\n".to_vec()
            };
            m.extend_from_slice(&raw);
            let got = preview(&m, &parse(&m, LIM), 1024);
            proptest::prop_assert!(got.chars().count() <= 201);
        }

        #[test]
        fn markup_soup_is_previewed_within_the_bound(
            raw in "[<>!/\\-&#;x\\[\\]\"'a-z blockquote\n]{0,400}",
        ) {
            proptest::prop_assert!(html(&raw).chars().count() <= 201);
        }
    }
}
