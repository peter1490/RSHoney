//! The small part of the template expression language that can be evaluated without running
//! anything: string literals, known variables, `+` and a few pure helper functions.
//!
//! A template placeholder `{{…}}` in a request is usually a context value (`{{BaseURL}}`), a
//! variable, or a helper call such as `base64('admin:admin')`. Calls whose arguments are all
//! constants give a literal, which makes the request shape more distinctive; anything else
//! (random values, out-of-band hosts, unknown functions) gives `None`, and the caller turns
//! the placeholder into a wildcard. Evaluation is bounded in depth, length and arguments:
//! template files are operator-supplied but are parsed defensively.
//!
//! What the helpers return is what nuclei 3.11.1 sent for templates of our own, which
//! `tests/captured_reader.rs` replays (`tests/fixtures/captured-nuclei-3.11.1-reader`): a
//! backslash in a quoted string only escapes the next character, `url_encode` leaves
//! `A-Z a-z 0-9 - _ . ! ~ * ' ( )` and writes a space as `%20`, `reverse` reverses
//! characters, not bytes, and an expression of literals alone (`{{'a'}}`, `{{1+2}}`) is not
//! evaluated at all.

use std::collections::BTreeMap;

use md5::{Digest as _, Md5};

use crate::transform::url_decode;

/// Longest value an expression may produce, and longest input read.
pub(crate) const MAX_LEN: usize = 64 * 1024;
/// Deepest nesting of calls, and of variables that refer to variables.
const MAX_DEPTH: usize = 8;
/// Most arguments of one call.
const MAX_ARGS: usize = 8;

/// Variables an expression may refer to: the template's `variables`, already evaluated.
pub(crate) type Vars = BTreeMap<String, Vec<u8>>;

/// Evaluates `expr` (the text between `{{` and `}}`), or `None` when it depends on anything
/// that is not a constant.
pub(crate) fn eval(expr: &str, vars: &Vars) -> Option<Vec<u8>> {
    if expr.len() > MAX_LEN {
        return None;
    }
    let mut p = Parser {
        s: expr.as_bytes(),
        i: 0,
        vars,
        refers: false,
    };
    let v = p.expr(0)?;
    p.ws();
    // An expression that calls nothing and names no variable is left as written
    // (`names_nothing`).
    (p.i == p.s.len() && p.refers).then_some(v)
}

/// Whether `expr` calls nothing and names no variable (`7*7`, `'a'+'b'`): nuclei sends such
/// a placeholder as written, braces and all.
pub(crate) fn names_nothing(expr: &str) -> bool {
    let mut quote: Option<u8> = None;
    let mut escaped = false;
    for &c in expr.as_bytes() {
        match quote {
            Some(_) if escaped => escaped = false,
            Some(_) if c == b'\\' => escaped = true,
            Some(q) if c == q => quote = None,
            Some(_) => {}
            None if c == b'\'' || c == b'"' => quote = Some(c),
            None if c.is_ascii_alphabetic() || c == b'_' => return false,
            None => {}
        }
    }
    true
}

/// The position of the `}}` that closes a placeholder opened just before `text`: braces
/// inside quoted strings do not count.
pub(crate) fn closing(text: &str) -> Option<usize> {
    let b = text.as_bytes();
    let mut quote: Option<u8> = None;
    let mut i = 0usize;
    while let Some(&c) = b.get(i) {
        match quote {
            Some(q) => {
                if c == b'\\' {
                    i += 1;
                } else if c == q {
                    quote = None;
                }
            }
            None => {
                if c == b'\'' || c == b'"' {
                    quote = Some(c);
                } else if c == b'}' && b.get(i + 1) == Some(&b'}') {
                    return Some(i);
                }
            }
        }
        i += 1;
    }
    // An unbalanced quote: fall back to the first closing braces.
    text.find("}}")
}

struct Parser<'a> {
    s: &'a [u8],
    i: usize,
    vars: &'a Vars,
    /// Whether a function was called or a variable used.
    refers: bool,
}

impl Parser<'_> {
    fn ws(&mut self) {
        while self.s.get(self.i).is_some_and(u8::is_ascii_whitespace) {
            self.i += 1;
        }
    }

    fn eat(&mut self, c: u8) -> bool {
        self.ws();
        if self.s.get(self.i) == Some(&c) {
            self.i += 1;
            true
        } else {
            false
        }
    }

    fn expr(&mut self, depth: usize) -> Option<Vec<u8>> {
        if depth > MAX_DEPTH {
            return None;
        }
        let mut out = self.term(depth)?;
        while self.eat(b'+') {
            let next = self.term(depth)?;
            if out.len().saturating_add(next.len()) > MAX_LEN {
                return None;
            }
            out.extend_from_slice(&next);
        }
        Some(out)
    }

    fn term(&mut self, depth: usize) -> Option<Vec<u8>> {
        self.ws();
        let c = *self.s.get(self.i)?;
        if c == b'\'' || c == b'"' {
            return self.string(c);
        }
        if c.is_ascii_digit() {
            let start = self.i;
            while self.s.get(self.i).is_some_and(u8::is_ascii_digit) {
                self.i += 1;
            }
            return Some(self.s.get(start..self.i)?.to_vec());
        }
        let start = self.i;
        while self
            .s
            .get(self.i)
            .is_some_and(|c| c.is_ascii_alphanumeric() || *c == b'_' || *c == b'-')
        {
            self.i += 1;
        }
        if start == self.i {
            return None;
        }
        let name = std::str::from_utf8(self.s.get(start..self.i)?).ok()?;
        if self.eat(b'(') {
            let mut args = Vec::new();
            if !self.eat(b')') {
                loop {
                    if args.len() >= MAX_ARGS {
                        return None;
                    }
                    args.push(self.expr(depth + 1)?);
                    if self.eat(b')') {
                        break;
                    }
                    if !self.eat(b',') {
                        return None;
                    }
                }
            }
            self.refers = true;
            return call(name, &args);
        }
        self.refers = true;
        self.vars.get(name).cloned()
    }

    /// A quoted string. A backslash keeps the next character and is itself dropped: `\n` is
    /// the letter `n`, `\'` a quote, `\\` a backslash.
    fn string(&mut self, quote: u8) -> Option<Vec<u8>> {
        self.i += 1;
        let mut out = Vec::new();
        loop {
            let c = *self.s.get(self.i)?;
            self.i += 1;
            if c == quote {
                return Some(out);
            }
            if c != b'\\' {
                out.push(c);
                continue;
            }
            out.push(*self.s.get(self.i)?);
            self.i += 1;
        }
    }
}

fn call(name: &str, args: &[Vec<u8>]) -> Option<Vec<u8>> {
    let one = || match args {
        [a] => Some(a.as_slice()),
        _ => None,
    };
    let out = match name {
        "base64" => base64(one()?),
        "base64_decode" => base64_decode(one()?)?,
        "url_encode" | "urlencode" => percent_encode(one()?),
        "url_decode" | "urldecode" => url_decode(one()?, MAX_LEN),
        "hex_encode" => hex(one()?),
        "hex_decode" => unhex(one()?)?,
        "md5" => hex(&Md5::digest(one()?)),
        "to_lower" | "tolower" => change_case(one()?, false),
        "to_upper" | "toupper" => change_case(one()?, true),
        "trim_space" => one()?.trim_ascii().to_vec(),
        "reverse" => match std::str::from_utf8(one()?) {
            Ok(text) => text.chars().rev().collect::<String>().into_bytes(),
            Err(_) => one()?.iter().rev().copied().collect(),
        },
        "concat" => {
            let total: usize = args.iter().map(Vec::len).sum();
            if total > MAX_LEN {
                return None;
            }
            args.concat()
        }
        "replace" => match args {
            [s, old, new] => replace(s, old, new)?,
            _ => return None,
        },
        "repeat" => match args {
            [s, n] => {
                let n: usize = std::str::from_utf8(n).ok()?.parse().ok()?;
                if s.len().saturating_mul(n) > MAX_LEN {
                    return None;
                }
                s.repeat(n)
            }
            _ => return None,
        },
        _ => return None,
    };
    (out.len() <= MAX_LEN).then_some(out)
}

fn base64(data: &[u8]) -> Vec<u8> {
    use base64::Engine as _;
    base64::engine::general_purpose::STANDARD
        .encode(data)
        .into_bytes()
}

fn base64_decode(data: &[u8]) -> Option<Vec<u8>> {
    use base64::Engine as _;
    base64::engine::general_purpose::STANDARD
        .decode(data.trim_ascii())
        .ok()
}

/// Upper or lower case, character for character (a letter whose other case is longer than
/// one character stays); bytes that are not UTF-8 change only ASCII letters.
fn change_case(data: &[u8], upper: bool) -> Vec<u8> {
    let Ok(text) = std::str::from_utf8(data) else {
        return if upper {
            data.to_ascii_uppercase()
        } else {
            data.to_ascii_lowercase()
        };
    };
    let one = |c: char, mut to: Vec<char>| if to.len() == 1 { to.remove(0) } else { c };
    text.chars()
        .map(|c| {
            if upper {
                one(c, c.to_uppercase().collect())
            } else {
                one(c, c.to_lowercase().collect())
            }
        })
        .collect::<String>()
        .into_bytes()
}

/// Percent-encoding as `url_encode` does it: letters, digits and `-_.!~*'()` stay,
/// everything else, a space included, becomes `%HH`.
fn percent_encode(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len());
    for &b in data {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' => out.push(b),
            b'-' | b'_' | b'.' | b'!' | b'~' | b'*' | b'\'' | b'(' | b')' => out.push(b),
            other => out.extend_from_slice(format!("%{other:02X}").as_bytes()),
        }
    }
    out
}

pub(crate) fn hex(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len().saturating_mul(2));
    for b in data {
        out.extend_from_slice(format!("{b:02x}").as_bytes());
    }
    out
}

/// Hex pairs, white space ignored.
pub(crate) fn unhex(data: &[u8]) -> Option<Vec<u8>> {
    let digits: Vec<u8> = data
        .iter()
        .copied()
        .filter(|c| !c.is_ascii_whitespace())
        .collect();
    if !digits.len().is_multiple_of(2) {
        return None;
    }
    digits
        .chunks_exact(2)
        .map(|p| {
            std::str::from_utf8(p)
                .ok()
                .and_then(|s| u8::from_str_radix(s, 16).ok())
        })
        .collect()
}

fn replace(s: &[u8], old: &[u8], new: &[u8]) -> Option<Vec<u8>> {
    if old.is_empty() {
        return Some(s.to_vec());
    }
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < s.len() {
        let rest = s.get(i..)?;
        if rest.starts_with(old) {
            out.extend_from_slice(new);
            i += old.len();
        } else {
            out.push(*rest.first()?);
            i += 1;
        }
        if out.len() > MAX_LEN {
            return None;
        }
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn e(s: &str) -> Option<String> {
        let mut vars = Vars::new();
        vars.insert("user".into(), b"admin".to_vec());
        eval(s, &vars).map(|v| String::from_utf8_lossy(&v).into_owned())
    }

    // Every expected value here is what nuclei 3.11.1 sent for the same expression, with a
    // template of our own (`tests/fixtures/captured-nuclei-3.11.1-reader`).
    #[test]
    fn constants_variables_and_functions() {
        assert_eq!(e("user"), Some("admin".into()));
        assert_eq!(e("user+'x'"), Some("adminx".into()));
        assert_eq!(e("base64(user + ':' + 'x')"), Some("YWRtaW46eA==".into()));
        assert_eq!(e("base64_decode('QUJD')"), Some("ABC".into()));
        assert_eq!(e("url_encode('a b(c)*!')"), Some("a%20b(c)*!".into()));
        assert_eq!(e("url_encode('é/ü')"), Some("%C3%A9%2F%C3%BC".into()));
        assert_eq!(e("urlencode('a b+c')"), Some("a%20b%2Bc".into()));
        assert_eq!(e("url_encode('{a}|b')"), Some("%7Ba%7D%7Cb".into()));
        assert_eq!(e("url_encode(\"a'b\")"), Some("a'b".into()));
        assert_eq!(e("urldecode('a%2Bb+c')"), Some("a+b+c".into()));
        assert_eq!(e("hex_decode('414243')"), Some("ABC".into()));
        assert_eq!(
            e("md5('abc')"),
            Some("900150983cd24fb0d6963f7d28e17f72".into())
        );
        assert_eq!(e("to_upper(to_lower('AbC'))"), Some("ABC".into()));
        assert_eq!(e("to_upper('é')"), Some("É".into()));
        assert_eq!(e("concat('a', 1, user)"), Some("a1admin".into()));
        assert_eq!(e("replace('a.b.c', '.', '-')"), Some("a-b-c".into()));
        assert_eq!(e("repeat('../', 2)"), Some("../../".into()));
        assert_eq!(e("reverse('aéb')"), Some("béa".into()));
        assert_eq!(
            e("base64('a\\nb\\rc\\td\\x41e\\\\f')"),
            Some("YW5icmN0ZHg0MWVcZg==".into())
        );
        assert_eq!(
            e("hex_encode(\"a\\nb\\tc\\x41d\\\"e\")"),
            Some("616e627463783431642265".into())
        );
    }

    #[test]
    fn expressions_of_literals_alone_are_not_evaluated() {
        for s in ["'a'", "\"abc\"", "1+2", "'lit'+'eral'", "7"] {
            assert_eq!(e(s), None, "{s}");
        }
    }

    #[test]
    fn unknown_things_give_nothing() {
        for s in [
            "rand_text_alpha(10)",
            "interactsh-url",
            "base64(rand_int(1, 2))",
            "unknown_var",
            "base64('a'",
            "base64('a'))",
            "",
            "repeat('aaaaaaaaaa', 99999999)",
        ] {
            assert_eq!(e(s), None, "{s}");
        }
        assert_eq!(e(&"md5(".repeat(64)), None);
    }

    #[test]
    fn closing_braces_skip_quoted_strings() {
        assert_eq!(closing("url_encode('}}')}}x"), Some(16));
        assert_eq!(closing("a}}b}}"), Some(1));
        assert_eq!(closing("'unbalanced}}"), Some(11));
        assert_eq!(closing("none"), None);
    }
}
