//! Parameters carried in `multipart/form-data` and JSON request bodies.
//!
//! Both readers take attacker bytes, work in one pass and keep a bounded number of pairs. They
//! are more forgiving than a strict parser on purpose: whatever a server might still accept
//! (deep nesting, a number out of range, a lone surrogate, a byte order mark, many other
//! parameters in front) must not hide what follows it. Everything that was not read, or that
//! a strict parser would refuse, is recorded in [`Problems`], so that hiding shows.

use std::borrow::Cow;
use std::collections::BTreeSet;

/// Parsed `(name, value)` pairs.
pub(crate) type Params = Vec<(Vec<u8>, Vec<u8>)>;

/// Longest dotted path of a JSON value.
const MAX_PATH: usize = 1024;
/// Deepest JSON object or array whose member names are followed into the path.
const MAX_DEPTH: usize = 1024;
/// Nesting that strict JSON parsers commonly refuse; deeper than this is reported.
const COMMON_DEPTH: usize = 128;
/// Longest multipart boundary accepted (RFC 2046 allows 70).
const MAX_BOUNDARY: usize = 200;
/// Most `name`, `filename` and `boundary` parameters read from one header value, and most
/// file names kept for one part.
const MAX_HEADER_PARAMS: usize = 16;

/// Why the parameters of a request may not be all a server would see in it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Problems(u8);

impl Problems {
    /// More parameters than are kept.
    pub const LIMIT: Self = Self(1);
    /// The body is longer than what was read.
    pub const BODY_LIMIT: Self = Self(2);
    /// Broken or cut off: something had to be guessed or was left out.
    pub const MALFORMED: Self = Self(4);
    /// Accepted here, refused by strict parsers.
    pub const IRREGULAR: Self = Self(8);
    /// A name or value longer than is kept.
    pub const VALUE_CUT: Self = Self(16);

    const NAMES: [(Self, &'static str); 5] = [
        (Self::LIMIT, "limit"),
        (Self::BODY_LIMIT, "body_limit"),
        (Self::MALFORMED, "malformed"),
        (Self::IRREGULAR, "irregular"),
        (Self::VALUE_CUT, "value_cut"),
    ];

    pub fn add(&mut self, other: Self) {
        self.0 |= other.0;
    }

    pub fn is_empty(self) -> bool {
        self.0 == 0
    }

    /// The reasons, as rules and notes name them.
    pub fn names(self) -> impl Iterator<Item = &'static str> {
        Self::NAMES
            .into_iter()
            .filter(move |(flag, _)| self.0 & flag.0 != 0)
            .map(|(_, name)| name)
    }
}

/// Where parameters go, and how much is kept.
pub(crate) struct Sink<'a> {
    pub out: &'a mut Params,
    /// Longest name or value kept.
    pub cap: usize,
    /// Most parameters kept whatever their name.
    pub max: usize,
    /// Names that rules ask for: these are kept past `max`, up to as many again, so that
    /// padding in front of them does not hide them.
    pub wanted: &'a BTreeSet<Vec<u8>>,
    pub problems: Problems,
}

impl Sink<'_> {
    pub fn push(&mut self, name: &[u8], value: &[u8]) {
        if self.out.len() >= self.max {
            self.problems.add(Problems::LIMIT);
            if self.out.len() >= self.max.saturating_mul(2) || !self.wanted.contains(name) {
                return;
            }
        }
        if name.len() > self.cap || value.len() > self.cap {
            self.problems.add(Problems::VALUE_CUT);
        }
        let cut = |s: &[u8]| s.get(..s.len().min(self.cap)).unwrap_or_default().to_vec();
        let pair = (cut(name), cut(value));
        self.out.push(pair);
    }
}

// ---------------------------------------------------------------------------------------------
// JSON
// ---------------------------------------------------------------------------------------------

/// Every scalar of a JSON document, named by the dotted path of its object keys. Array
/// elements share the name of the array, like a repeated query parameter. Numbers are given
/// as written.
pub(crate) fn json(body: &[u8], sink: &mut Sink<'_>) {
    let body = body.strip_prefix(b"\xef\xbb\xbf").unwrap_or(body);
    // One invalid byte must not hide the whole document.
    let text = String::from_utf8_lossy(body);
    if matches!(text, Cow::Owned(_)) {
        sink.problems.add(Problems::MALFORMED);
    }
    let b = text.as_bytes();
    // The closing byte expected and the path length, of every object and array entered.
    let mut open: Vec<(u8, usize)> = Vec::new();
    // Nesting beyond `MAX_DEPTH`, only counted.
    let mut over = 0usize;
    let mut path = Vec::new();
    let mut i = 0usize;
    while let Some(&c) = b.get(i) {
        match c {
            b' ' | b'\t' | b'\r' | b'\n' | b':' => i += 1,
            b'{' | b'[' => {
                if open.len() < MAX_DEPTH {
                    let closer = if c == b'{' { b'}' } else { b']' };
                    open.push((closer, path.len()));
                } else {
                    over = over.saturating_add(1);
                }
                if open.len().saturating_add(over) > COMMON_DEPTH {
                    sink.problems.add(Problems::IRREGULAR);
                }
                i += 1;
            }
            b'}' | b']' => {
                if over > 0 {
                    over -= 1;
                } else if let Some((closer, len)) = open.pop() {
                    if closer != c {
                        sink.problems.add(Problems::MALFORMED);
                    }
                    path.truncate(len);
                } else {
                    sink.problems.add(Problems::MALFORMED);
                }
                i += 1;
            }
            b',' => {
                path.truncate(open.last().map_or(0, |o| o.1));
                i += 1;
            }
            b'"' => {
                let Some((text, after)) = json_string(b, i + 1, &mut sink.problems) else {
                    sink.problems.add(Problems::MALFORMED);
                    return;
                };
                i = after;
                let mut next = after;
                while matches!(b.get(next), Some(b' ' | b'\t' | b'\r' | b'\n')) {
                    next += 1;
                }
                // A string before a colon is a name, any other one is a value.
                if b.get(next) == Some(&b':') {
                    path.truncate(open.last().map_or(0, |o| o.1));
                    if !path.is_empty() && path.len() < MAX_PATH {
                        path.push(b'.');
                    }
                    let room = MAX_PATH.saturating_sub(path.len());
                    if text.len() > room {
                        sink.problems.add(Problems::VALUE_CUT);
                    }
                    path.extend_from_slice(text.get(..text.len().min(room)).unwrap_or_default());
                    i = next + 1;
                } else {
                    sink.push(&path, &text);
                }
            }
            _ => {
                let rest = b.get(i..).unwrap_or_default();
                let len = rest
                    .iter()
                    .position(|c| b" \t\r\n,:{}[]\"".contains(c))
                    .unwrap_or(rest.len())
                    .max(1);
                let token = rest.get(..len).unwrap_or_default();
                check_token(token, &mut sink.problems);
                sink.push(&path, token);
                i += len;
            }
        }
    }
    if !open.is_empty() || over > 0 {
        sink.problems.add(Problems::MALFORMED);
    }
}

/// A value written without quotes: `true`, `false`, `null` or a number.
fn check_token(token: &[u8], problems: &mut Problems) {
    if matches!(token, b"true" | b"false" | b"null") {
        return;
    }
    let number = token
        .first()
        .is_some_and(|c| *c == b'-' || c.is_ascii_digit())
        .then(|| std::str::from_utf8(token).ok()?.parse::<f64>().ok())
        .flatten();
    match number {
        Some(n) if n.is_finite() => {}
        Some(_) => problems.add(Problems::IRREGULAR),
        None => problems.add(Problems::MALFORMED),
    }
}

/// Reads a string from just after its opening quote: its bytes, and the position after the
/// closing quote. `None` when the body ends first.
fn json_string(b: &[u8], mut i: usize, problems: &mut Problems) -> Option<(Vec<u8>, usize)> {
    let mut out = Vec::new();
    loop {
        let rest = b.get(i..)?;
        let n = memchr::memchr2(b'"', b'\\', rest)?;
        let run = rest.get(..n)?;
        if run.iter().any(|c| *c < 0x20) {
            problems.add(Problems::IRREGULAR);
        }
        out.extend_from_slice(run);
        i += n;
        if b.get(i) == Some(&b'"') {
            return Some((out, i + 1));
        }
        let escape = *b.get(i + 1)?;
        i += 2;
        match escape {
            b'"' | b'\\' | b'/' => out.push(escape),
            b'b' => out.push(0x08),
            b'f' => out.push(0x0c),
            b'n' => out.push(b'\n'),
            b'r' => out.push(b'\r'),
            b't' => out.push(b'\t'),
            b'u' => {
                let Some(unit) = hex4(b, i) else {
                    problems.add(Problems::MALFORMED);
                    out.extend_from_slice(b"\\u");
                    continue;
                };
                i += 4;
                let low = (b.get(i..i + 2) == Some(b"\\u"))
                    .then(|| hex4(b, i + 2))
                    .flatten();
                let c = match (unit, low) {
                    (0xd800..=0xdbff, Some(low @ 0xdc00..=0xdfff)) => {
                        i += 6;
                        char::from_u32(0x1_0000 + ((unit - 0xd800) << 10) + (low - 0xdc00))
                    }
                    _ => char::from_u32(unit),
                };
                // Half a surrogate pair is no character.
                if c.is_none() {
                    problems.add(Problems::IRREGULAR);
                }
                let mut buf = [0u8; 4];
                let c = c.unwrap_or(char::REPLACEMENT_CHARACTER);
                out.extend_from_slice(c.encode_utf8(&mut buf).as_bytes());
            }
            other => {
                problems.add(Problems::MALFORMED);
                out.extend_from_slice(&[b'\\', other]);
            }
        }
    }
}

/// Four hexadecimal digits at `at`.
fn hex4(b: &[u8], at: usize) -> Option<u32> {
    let digits = b.get(at..at.checked_add(4)?)?;
    digits
        .iter()
        .try_fold(0u32, |n, c| Some(n * 16 + char::from(*c).to_digit(16)?))
}

// ---------------------------------------------------------------------------------------------
// multipart/form-data
// ---------------------------------------------------------------------------------------------

/// The `boundary` parameter of a `multipart/form-data` content type.
pub(crate) fn boundary(content_type: &[u8]) -> Option<Vec<u8>> {
    let b = header_params(content_type, &[b"boundary"])
        .into_iter()
        .next()?
        .1;
    (!b.is_empty() && b.len() <= MAX_BOUNDARY).then_some(b)
}

/// One parameter per named part; a part with a file name also yields `<name>.filename`.
pub(crate) fn multipart(body: &[u8], boundary: &[u8], sink: &mut Sink<'_>) {
    let mut delimiter = b"--".to_vec();
    delimiter.extend_from_slice(boundary);
    let finder = memchr::memmem::Finder::new(&delimiter);
    // Delimiters count at the start of a line only.
    let mut at = finder
        .find_iter(body)
        .filter(|&i| i.checked_sub(1).is_none_or(|p| body.get(p) == Some(&b'\n')));
    let mut current = at.next();
    while let Some(start) = current {
        let rest = body
            .get(start.saturating_add(delimiter.len())..)
            .unwrap_or_default();
        if rest.starts_with(b"--") {
            return;
        }
        let Some(eol) = memchr::memchr(b'\n', rest) else {
            break;
        };
        let from = body.len() - rest.len() + eol + 1;
        let next = at.next();
        let to = next.unwrap_or(body.len()).max(from);
        let mut part = body.get(from..to).unwrap_or_default();
        if next.is_some() {
            part = part.strip_suffix(b"\n").unwrap_or(part);
            part = part.strip_suffix(b"\r").unwrap_or(part);
        }
        one_part(part, sink);
        current = next;
    }
    // The closing delimiter was never seen: cut off, or not this boundary at all.
    if !body.is_empty() {
        sink.problems.add(Problems::MALFORMED);
    }
}

fn one_part(part: &[u8], sink: &mut Sink<'_>) {
    let mut rest = part;
    let mut name = None;
    let mut files = Vec::new();
    // Every header line is read: padding the headers must not hide the name.
    while !rest.is_empty() {
        let (line, after) = match memchr::memchr(b'\n', rest) {
            Some(i) => (
                rest.get(..i).unwrap_or_default(),
                rest.get(i + 1..).unwrap_or_default(),
            ),
            None => (rest, &[][..]),
        };
        rest = after;
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        if line.is_empty() {
            break;
        }
        let Some(colon) = memchr::memchr(b':', line) else {
            continue;
        };
        let header = line.get(..colon).unwrap_or_default();
        if !header
            .trim_ascii()
            .eq_ignore_ascii_case(b"content-disposition")
        {
            continue;
        }
        let value = line.get(colon + 1..).unwrap_or_default();
        for (k, v) in header_params(value, &[b"name", b"filename", b"filename*"]) {
            if k.eq_ignore_ascii_case(b"name") {
                name.get_or_insert(v);
                continue;
            }
            if files.len() >= MAX_HEADER_PARAMS {
                sink.problems.add(Problems::LIMIT);
            } else if k.eq_ignore_ascii_case(b"filename") {
                files.push(v);
            } else {
                // RFC 5987: charset'language'percent-encoded
                let encoded = v.splitn(3, |b| *b == b'\'').nth(2).unwrap_or(&v);
                files.push(crate::transform::url_decode(encoded, sink.cap));
            }
        }
    }
    let Some(name) = name else {
        return;
    };
    sink.push(&name, rest);
    if !files.is_empty() {
        let mut key = name;
        key.extend_from_slice(b".filename");
        for f in files {
            sink.push(&key, &f);
        }
    }
}

/// The `;key=value` parameters of a header value whose key is in `keys`; values may be
/// quoted. The whole value is read, so that other parameters in front hide nothing.
fn header_params(value: &[u8], keys: &[&[u8]]) -> Vec<(Vec<u8>, Vec<u8>)> {
    let mut out = Vec::new();
    let Some(first) = memchr::memchr(b';', value) else {
        return out;
    };
    let mut bytes = value.iter().copied().skip(first + 1).peekable();
    while out.len() < MAX_HEADER_PARAMS && bytes.peek().is_some() {
        let mut key = Vec::new();
        let mut has_value = false;
        for b in bytes.by_ref() {
            match b {
                b';' => break,
                b'=' => {
                    has_value = true;
                    break;
                }
                _ => key.push(b),
            }
        }
        let mut val = Vec::new();
        if has_value {
            while bytes.next_if(u8::is_ascii_whitespace).is_some() {}
            if bytes.next_if_eq(&b'"').is_some() {
                while let Some(b) = bytes.next() {
                    match b {
                        b'"' => break,
                        // A backslash escapes a quote or a backslash; elsewhere it is part
                        // of the value (Windows paths).
                        b'\\' => val.push(
                            bytes
                                .next_if(|n| matches!(n, b'"' | b'\\'))
                                .unwrap_or(b'\\'),
                        ),
                        _ => val.push(b),
                    }
                }
                for b in bytes.by_ref() {
                    if b == b';' {
                        break;
                    }
                }
            } else {
                for b in bytes.by_ref() {
                    if b == b';' {
                        break;
                    }
                    val.push(b);
                }
                val.truncate(val.trim_ascii_end().len());
            }
        }
        let key = key.trim_ascii();
        if keys.iter().any(|k| key.eq_ignore_ascii_case(k)) {
            out.push((key.to_vec(), val));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    fn read(
        cap: usize,
        max: usize,
        wanted: &[&str],
        f: impl FnOnce(&mut Sink<'_>),
    ) -> (Vec<(String, String)>, Vec<&'static str>) {
        let mut out = Params::new();
        let wanted = wanted.iter().map(|w| w.as_bytes().to_vec()).collect();
        let mut sink = Sink {
            out: &mut out,
            cap,
            max,
            wanted: &wanted,
            problems: Problems::default(),
        };
        f(&mut sink);
        let problems = sink.problems.names().collect();
        let pairs = out
            .iter()
            .map(|(k, v)| {
                (
                    String::from_utf8_lossy(k).into_owned(),
                    String::from_utf8_lossy(v).into_owned(),
                )
            })
            .collect();
        (pairs, problems)
    }

    fn run(cap: usize, max: usize, f: impl FnOnce(&mut Sink<'_>)) -> Vec<(String, String)> {
        read(cap, max, &[], f).0
    }

    fn problems(body: &[u8]) -> Vec<&'static str> {
        read(1000, 100, &[], |s| json(body, s)).1
    }

    fn pairs(list: &[(&str, &str)]) -> Vec<(String, String)> {
        list.iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect()
    }

    #[test]
    fn json_leaves_are_named_by_path() {
        let body = br#"{"user":{"name":"a\u0064min","ids":[1,-2,2.5]},"on":true,"x":null,"l":[{"k":"1"},{"k":"2"}]}"#;
        assert_eq!(
            run(100, 100, |s| json(body, s)),
            pairs(&[
                ("user.name", "admin"),
                ("user.ids", "1"),
                ("user.ids", "-2"),
                ("user.ids", "2.5"),
                ("on", "true"),
                ("x", "null"),
                ("l.k", "1"),
                ("l.k", "2"),
            ])
        );
        assert_eq!(
            run(100, 100, |s| json(b"\"top\"", s)),
            pairs(&[("", "top")])
        );
    }

    #[test]
    fn json_keeps_what_precedes_a_cut_an_error_or_a_limit() {
        let cut = br#"{"a":"1","b":{"c":"2"},"d":"unterminat"#;
        assert_eq!(
            run(100, 100, |s| json(cut, s)),
            pairs(&[("a", "1"), ("b.c", "2")])
        );
        assert_eq!(
            run(100, 2, |s| json(br#"[1,2,3,4]"#, s)),
            pairs(&[("", "1"), ("", "2")])
        );
        assert_eq!(
            run(2, 100, |s| json(br#"{"abc":"xyz"}"#, s)),
            pairs(&[("ab", "xy")])
        );
        assert_eq!(
            run(100, 100, |s| json(b"{\"a\":\"\xff\",\"b\":\"2\"}", s)),
            pairs(&[("a", "\u{fffd}"), ("b", "2")])
        );
        // Deeper than the parser allows: no stack overflow, earlier values kept.
        let mut deep = br#"{"a":"1","b":"#.to_vec();
        deep.extend(std::iter::repeat_n(b'[', 100_000));
        assert_eq!(run(100, 100, |s| json(&deep, s)), pairs(&[("a", "1")]));
    }

    const FORM: &[u8] = b"preamble\r\n--XY\r\nContent-Disposition: form-data; name=\"cmd\"\r\n\r\nid; uname\r\n--XY\r\nContent-Type: text/plain\r\ncontent-disposition: form-data; filename=\"a\\\"b;c.jsp\"; name=up\r\n\r\nline1\r\n--XY-not-a-delimiter? x--XY\r\n--XY--\r\n";

    #[test]
    fn multipart_parts_and_file_names() {
        let got = run(1000, 100, |s| multipart(FORM, b"XY", s));
        // A line starting with the delimiter ends the part, whatever follows it.
        assert_eq!(got.first(), pairs(&[("cmd", "id; uname")]).first());
        assert_eq!(got.get(1), pairs(&[("up", "line1")]).first());
        assert_eq!(got.get(2), pairs(&[("up.filename", "a\"b;c.jsp")]).first());
        assert_eq!(got.len(), 3);
        assert_eq!(
            boundary(b"multipart/form-data; charset=x; Boundary=\"XY\""),
            Some(b"XY".to_vec())
        );
        assert_eq!(boundary(b"multipart/form-data"), None);
    }

    #[test]
    fn multipart_cut_off_bare_newlines_and_extended_file_name() {
        let body = b"--b\nContent-Disposition: form-data; name=\"f\"; filename*=UTF-8''%73hell.php\n\n<?php";
        assert_eq!(
            run(1000, 100, |s| multipart(body, b"b", s)),
            pairs(&[("f", "<?php"), ("f.filename", "shell.php")])
        );
        assert!(run(1000, 100, |s| multipart(b"--b", b"b", s)).is_empty());
        assert!(run(1000, 100, |s| multipart(b"no delimiter", b"b", s)).is_empty());
        assert_eq!(run(1000, 1, |s| multipart(FORM, b"XY", s)).len(), 1);
    }

    /// Each of these hid every parameter after it from a strict parser.
    #[test]
    fn what_a_strict_parser_refuses_is_read_and_reported() {
        let deep = |n: usize| {
            format!(
                "{{\"z\":{}1{},\"cmd\":\"x\"}}",
                "[".repeat(n),
                "]".repeat(n)
            )
        };
        for (body, why) in [
            (deep(130), "irregular"),
            (deep(MAX_DEPTH + 5), "irregular"),
            (r#"{"z":1e400,"cmd":"x"}"#.to_owned(), "irregular"),
            (r#"{"z":"\ud800","cmd":"x"}"#.to_owned(), "irregular"),
            ("{\"z\":\"a\nb\",\"cmd\":\"x\"}".to_owned(), "irregular"),
            (r#"{"z":NaN,"cmd":"x"}"#.to_owned(), "malformed"),
            (r#"{"z":"\q","cmd":"x"}"#.to_owned(), "malformed"),
            (r#"{"z":[1},"cmd":"x"}"#.to_owned(), "malformed"),
            (r#"}{"cmd":"x"}"#.to_owned(), "malformed"),
        ] {
            let (got, problems) = read(1000, 100, &[], |s| json(body.as_bytes(), s));
            assert!(got.contains(&("cmd".into(), "x".into())), "{body}: {got:?}");
            assert_eq!(problems, [why], "{body}");
        }
        for body in [
            deep(100),
            r#"{"a":[-1.5e3,true,null,"\ud83d\ude00"]}"#.to_owned(),
        ] {
            assert_eq!(problems(body.as_bytes()), [""; 0], "{body}");
        }
        assert_eq!(
            run(100, 100, |s| json(br#"["\ud83d\ude00\u00e9\/"]"#, s)),
            pairs(&[("", "\u{1f600}\u{e9}/")])
        );
        for cut in [&br#"{"a":1"#[..], br#"{"a":"1"#, br#"["#] {
            assert_eq!(problems(cut), ["malformed"]);
        }
    }

    #[test]
    fn a_wanted_name_is_kept_behind_more_parameters_than_the_limit() {
        let body = br#"{"a":1,"b":2,"c":3,"cmd":"x","d":4,"cmd":"y","cmd":"z","cmd":"w"}"#;
        let (got, problems) = read(100, 2, &["cmd"], |s| json(body, s));
        // As many again, at most.
        assert_eq!(
            got,
            pairs(&[("a", "1"), ("b", "2"), ("cmd", "x"), ("cmd", "y")])
        );
        assert_eq!(problems, ["limit"]);
    }

    #[test]
    fn a_delimiter_inside_a_line_is_part_of_the_value() {
        let body = b"--b\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nx--b-- y\r\n--b\r\nContent-Disposition: form-data; name=\"cmd\"\r\n\r\nid\r\n--b--\r\n";
        let (got, problems) = read(1000, 100, &[], |s| multipart(body, b"b", s));
        assert_eq!(got, pairs(&[("a", "x--b-- y"), ("cmd", "id")]));
        assert_eq!(problems, [""; 0]);
    }

    #[test]
    fn padding_multipart_headers_hides_nothing() {
        let mut body = b"--b\r\n".to_vec();
        body.extend_from_slice(&b"X-Pad: 1\r\n".repeat(100));
        body.extend_from_slice(b"Content-Disposition: form-data; ");
        body.extend_from_slice(&b"p=1; ".repeat(100));
        body.extend_from_slice(b"name=\"cmd\"\r\n\r\nid\r\n--b--\r\n");
        let (got, problems) = read(1000, 100, &[], |s| multipart(&body, b"b", s));
        assert_eq!(got, pairs(&[("cmd", "id")]));
        assert_eq!(problems, [""; 0]);
        // Without its closing delimiter the body was cut off.
        let (_, problems) = read(1000, 100, &[], |s| {
            multipart(&body[..body.len() - 8], b"b", s)
        });
        assert_eq!(problems, ["malformed"]);
    }

    fn fragments() -> impl Strategy<Value = Vec<u8>> {
        let piece = prop_oneof![
            prop::sample::select(vec![
                "--b",
                "--",
                "\r\n",
                "\n",
                "Content-Disposition:",
                ";",
                "=",
                "\"",
                "\\",
                "name",
                "filename*",
                "'",
                "%",
                "{",
                "}",
                "[",
                "]",
                ":",
                ",",
                "1e9",
                "\\u00",
            ])
            .prop_map(|s| s.as_bytes().to_vec()),
            prop::collection::vec(any::<u8>(), 0..8),
        ];
        prop::collection::vec(piece, 0..60).prop_map(|v| v.concat())
    }

    proptest! {
        #[test]
        fn hostile_bodies_stay_within_the_limits(
            body in fragments(), cap in 0usize..20, max in 0usize..6,
        ) {
            for got in [
                run(cap, max, |s| json(&body, s)),
                run(cap, max, |s| multipart(&body, b"b", s)),
            ] {
                prop_assert!(got.len() <= max);
            }
            let _ = boundary(&body);
        }
    }
}
