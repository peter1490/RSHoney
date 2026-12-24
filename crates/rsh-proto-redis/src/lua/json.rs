//! The part of `cjson` that has one possible answer: what decodes, and what encodes without
//! walking a hash table of several keys. Anything else is not run.

use super::interp::{Fail, Interp, Run};
use super::value::{Table, Val, format_g};

const MAX_DEPTH: u32 = 32;

fn quote(s: &[u8], out: &mut Vec<u8>) {
    out.push(b'"');
    for &c in s {
        match c {
            b'"' | b'\\' | b'/' => out.extend_from_slice(&[b'\\', c]),
            8 => out.extend_from_slice(b"\\b"),
            12 => out.extend_from_slice(b"\\f"),
            b'\n' => out.extend_from_slice(b"\\n"),
            b'\r' => out.extend_from_slice(b"\\r"),
            b'\t' => out.extend_from_slice(b"\\t"),
            c if c < 0x20 || c == 0x7f => {
                out.extend_from_slice(format!("\\u{c:04x}").as_bytes());
            }
            c => out.push(c),
        }
    }
    out.push(b'"');
}

pub(super) fn encode(it: &mut Interp<'_>, v: &Val, out: &mut Vec<u8>, depth: u32) -> Run<()> {
    it.step(1)?;
    if depth > MAX_DEPTH || out.len() > it.room() {
        return Err(Fail::Unsupported);
    }
    match v {
        Val::Nil | Val::Null => out.extend_from_slice(b"null"),
        Val::Bool(b) => out.extend_from_slice(if *b { b"true" } else { b"false" }),
        Val::Num(n) if n.is_finite() => out.extend_from_slice(format_g(*n, 14).as_bytes()),
        Val::Str(s) => quote(s, out),
        Val::Table(t) => {
            let table = it.get_table(*t)?;
            let array = table.array.iter().all(|v| !matches!(v, Val::Nil));
            // The pairs outside the array part.
            let mut rest = Vec::new();
            let mut key = Val::Nil;
            if let Some(last) = table.array.len().checked_sub(1) {
                #[allow(clippy::cast_precision_loss)]
                let n = (last + 1) as f64;
                key = Val::Num(n);
            }
            while rest.len() < 2 {
                match table.next(&key) {
                    Ok(Some((k, v))) => {
                        key = k.clone();
                        rest.push((k, v));
                    }
                    _ => break,
                }
            }
            let items = table.array.clone();
            match (items.is_empty(), rest.as_slice()) {
                (true, []) => out.extend_from_slice(b"{}"),
                (false, []) if array => {
                    out.push(b'[');
                    for (i, v) in items.iter().enumerate() {
                        if i > 0 {
                            out.push(b',');
                        }
                        encode(it, v, out, depth + 1)?;
                    }
                    out.push(b']');
                }
                (true, [(Val::Str(k), v)]) => {
                    out.push(b'{');
                    quote(k, out);
                    out.push(b':');
                    encode(it, v, out, depth + 1)?;
                    out.push(b'}');
                }
                _ => return Err(Fail::Unsupported),
            }
        }
        _ => return Err(Fail::Unsupported),
    }
    Ok(())
}

struct Reader<'a> {
    s: &'a [u8],
    at: usize,
}

impl Reader<'_> {
    fn peek(&mut self) -> Option<u8> {
        while matches!(self.s.get(self.at), Some(b' ' | b'\t' | b'\r' | b'\n')) {
            self.at += 1;
        }
        self.s.get(self.at).copied()
    }

    fn take(&mut self, c: u8) -> bool {
        let yes = self.peek() == Some(c);
        if yes {
            self.at += 1;
        }
        yes
    }

    fn word(&mut self, w: &[u8]) -> bool {
        let yes = self.s.get(self.at..).is_some_and(|r| r.starts_with(w));
        if yes {
            self.at += w.len();
        }
        yes
    }

    fn hex4(&mut self) -> Option<u32> {
        let t = self.s.get(self.at..self.at + 4)?;
        self.at += 4;
        t.iter()
            .try_fold(0u32, |v, &c| Some(v * 16 + char::from(c).to_digit(16)?))
    }

    fn string(&mut self) -> Option<Vec<u8>> {
        if !self.take(b'"') {
            return None;
        }
        let mut out = Vec::new();
        loop {
            let c = *self.s.get(self.at)?;
            self.at += 1;
            match c {
                b'"' => return Some(out),
                b'\\' => {
                    let e = *self.s.get(self.at)?;
                    self.at += 1;
                    match e {
                        b'"' | b'\\' | b'/' => out.push(e),
                        b'b' => out.push(8),
                        b'f' => out.push(12),
                        b'n' => out.push(b'\n'),
                        b'r' => out.push(b'\r'),
                        b't' => out.push(b'\t'),
                        b'u' => {
                            let mut code = self.hex4()?;
                            if (0xd800..0xdc00).contains(&code) {
                                if !self.word(b"\\u") {
                                    return None;
                                }
                                let low = self.hex4()?;
                                if !(0xdc00..0xe000).contains(&low) {
                                    return None;
                                }
                                code = 0x10000 + ((code - 0xd800) << 10) + (low - 0xdc00);
                            }
                            let c = char::from_u32(code)?;
                            out.extend_from_slice(c.encode_utf8(&mut [0; 4]).as_bytes());
                        }
                        _ => return None,
                    }
                }
                c => out.push(c),
            }
        }
    }
}

fn value(it: &mut Interp<'_>, r: &mut Reader<'_>, depth: u32) -> Run<Val> {
    it.step(1)?;
    if depth > MAX_DEPTH {
        return Err(Fail::Unsupported);
    }
    match r.peek() {
        Some(b'"') => {
            let s = r.string().ok_or(Fail::Unsupported)?;
            it.string(&s)
        }
        Some(b'{') => {
            r.at += 1;
            let id = it.table(Table::default())?;
            if r.take(b'}') {
                return Ok(Val::Table(id));
            }
            loop {
                let k = r.string().ok_or(Fail::Unsupported)?;
                if !r.take(b':') {
                    return Err(Fail::Unsupported);
                }
                let k = it.string(&k)?;
                let v = value(it, r, depth + 1)?;
                it.set_raw(id, &k, v)?;
                if r.take(b'}') {
                    return Ok(Val::Table(id));
                }
                if !r.take(b',') {
                    return Err(Fail::Unsupported);
                }
            }
        }
        Some(b'[') => {
            r.at += 1;
            let mut items = Vec::new();
            if r.take(b']') {
                return it.list(items);
            }
            loop {
                items.push(value(it, r, depth + 1)?);
                it.charge(16)?;
                if r.take(b']') {
                    return it.list(items);
                }
                if !r.take(b',') {
                    return Err(Fail::Unsupported);
                }
            }
        }
        Some(b'-' | b'0'..=b'9') => {
            let start = r.at;
            r.at += 1;
            while r
                .s
                .get(r.at)
                .is_some_and(|&c| c.is_ascii_digit() || b".eE+-".contains(&c))
            {
                r.at += 1;
            }
            let text = r.s.get(start..r.at).unwrap_or(&[]);
            std::str::from_utf8(text)
                .ok()
                .and_then(|t| t.parse().ok())
                .map(Val::Num)
                .ok_or(Fail::Unsupported)
        }
        _ if r.word(b"true") => Ok(Val::Bool(true)),
        _ if r.word(b"false") => Ok(Val::Bool(false)),
        _ if r.word(b"null") => Ok(Val::Null),
        _ => Err(Fail::Unsupported),
    }
}

/// What a JSON text decodes to; a text the reference would refuse is not answered.
pub(super) fn decode(it: &mut Interp<'_>, text: &[u8]) -> Run<Val> {
    let mut r = Reader { s: text, at: 0 };
    let v = value(it, &mut r, 0)?;
    if r.peek().is_some() {
        return Err(Fail::Unsupported);
    }
    Ok(v)
}
