//! The small part of the template expression language that can be evaluated without running
//! anything: string literals, known variables, `+` and a few pure helper functions.
//!
//! A template placeholder `{{…}}` in a request is usually a context value (`{{BaseURL}}`), a
//! variable, or a helper call such as `base64('admin:admin')`. Calls whose arguments are all
//! constants give a literal, which makes the request shape more distinctive; anything else
//! (random values, out-of-band hosts, unknown functions) gives `None`, and the caller turns
//! the placeholder into a wildcard. Evaluation is bounded in depth, length and arguments:
//! template files are operator-supplied but are parsed defensively.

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
    };
    let v = p.expr(0)?;
    p.ws();
    (p.i == p.s.len()).then_some(v)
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
            return call(name, &args);
        }
        self.vars.get(name).cloned()
    }

    /// A quoted string with the usual backslash escapes (`\r`, `\n`, `\t`, `\0`, `\xHH`).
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
            let e = *self.s.get(self.i)?;
            self.i += 1;
            match e {
                b'r' => out.push(b'\r'),
                b'n' => out.push(b'\n'),
                b't' => out.push(b'\t'),
                b'0' => out.push(0),
                b'x' => {
                    let hex = std::str::from_utf8(self.s.get(self.i..self.i + 2)?).ok()?;
                    out.push(u8::from_str_radix(hex, 16).ok()?);
                    self.i += 2;
                }
                other => out.push(other),
            }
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
        "to_lower" | "tolower" => one()?.to_ascii_lowercase(),
        "to_upper" | "toupper" => one()?.to_ascii_uppercase(),
        "trim_space" => one()?.trim_ascii().to_vec(),
        "reverse" => one()?.iter().rev().copied().collect(),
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

/// Query escaping as Go's `url.QueryEscape` does it: unreserved characters stay, space
/// becomes `+`, everything else `%HH`.
fn percent_encode(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len());
    for &b in data {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => out.push(b),
            b' ' => out.push(b'+'),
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

    #[test]
    fn constants_variables_and_functions() {
        assert_eq!(e("'a b'"), Some("a b".into()));
        assert_eq!(e("user"), Some("admin".into()));
        assert_eq!(e("base64(user + ':' + 'x')"), Some("YWRtaW46eA==".into()));
        assert_eq!(e("base64_decode('YWRtaW4=')"), Some("admin".into()));
        assert_eq!(e("url_encode('a b&c=%')"), Some("a+b%26c%3D%25".into()));
        assert_eq!(e("url_decode('%2e%2e')"), Some("..".into()));
        assert_eq!(e("hex_encode('AB')"), Some("4142".into()));
        assert_eq!(e("hex_decode('41 42')"), Some("AB".into()));
        assert_eq!(
            e("md5('')"),
            Some("d41d8cd98f00b204e9800998ecf8427e".into())
        );
        assert_eq!(e("to_upper(to_lower('AbC'))"), Some("ABC".into()));
        assert_eq!(e("concat('a', 1, user)"), Some("a1admin".into()));
        assert_eq!(e("replace('a.b.c', '.', '/')"), Some("a/b/c".into()));
        assert_eq!(e("repeat('../', 3)"), Some("../../../".into()));
        assert_eq!(e("'\\r\\n\\x41'"), Some("\r\nA".into()));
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
