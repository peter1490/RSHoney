//! Brace expansion (`{a,b}`, `{1..10..2}`, `{a..e}`) over parsed words, before any other
//! expansion. Only unquoted literal braces, commas and `..` take part; quoted text,
//! parameters and substitutions are carried through untouched (`{$a,$b}` gives two words
//! that are then expanded as usual). The number of words produced is bounded.

use super::syntax::{Part, Word};

#[derive(Clone, Debug)]
enum Atom {
    /// One unquoted literal byte.
    Byte(u8),
    /// Anything else, kept as is.
    Part(Part),
}

fn atoms(w: &Word) -> Vec<Atom> {
    let mut v = Vec::new();
    for p in &w.parts {
        match p {
            Part::Lit {
                bytes,
                quoted: false,
            } => v.extend(bytes.iter().map(|b| Atom::Byte(*b))),
            other => v.push(Atom::Part(other.clone())),
        }
    }
    v
}

fn rebuild(atoms: &[Atom], raw: &[u8]) -> Word {
    let mut parts = Vec::new();
    let mut lit = Vec::new();
    for a in atoms {
        match a {
            Atom::Byte(b) => lit.push(*b),
            Atom::Part(p) => {
                if !lit.is_empty() {
                    parts.push(Part::Lit {
                        bytes: std::mem::take(&mut lit),
                        quoted: false,
                    });
                }
                parts.push(p.clone());
            }
        }
    }
    if !lit.is_empty() {
        parts.push(Part::Lit {
            bytes: lit,
            quoted: false,
        });
    }
    if parts.is_empty() {
        parts.push(Part::Lit {
            bytes: Vec::new(),
            quoted: true,
        });
    }
    Word {
        parts,
        raw: raw.to_vec(),
    }
}

fn is_byte(a: Option<&Atom>, b: u8) -> bool {
    matches!(a, Some(Atom::Byte(x)) if *x == b)
}

/// Finds the first expandable brace pair: returns (open, close, comma positions) or a
/// sequence when the body is `x..y[..z]`.
enum Found {
    List {
        open: usize,
        close: usize,
        commas: Vec<usize>,
    },
    Seq {
        open: usize,
        close: usize,
        items: Vec<String>,
    },
}

fn find(a: &[Atom], max_items: usize) -> Option<Found> {
    let mut start = 0usize;
    while start < a.len() {
        let open = (start..a.len())
            .find(|i| is_byte(a.get(*i), b'{') && !(*i > 0 && is_byte(a.get(i - 1), b'$')))?;
        // Match the closing brace at the same depth.
        let mut depth = 0usize;
        let mut commas = Vec::new();
        let mut close = None;
        for i in open + 1..a.len() {
            match a.get(i) {
                Some(Atom::Byte(b'{')) => depth += 1,
                Some(Atom::Byte(b'}')) => {
                    if depth == 0 {
                        close = Some(i);
                        break;
                    }
                    depth -= 1;
                }
                Some(Atom::Byte(b',')) if depth == 0 => commas.push(i),
                _ => {}
            }
        }
        let Some(close) = close else {
            start = open + 1;
            continue;
        };
        if !commas.is_empty() {
            return Some(Found::List {
                open,
                close,
                commas,
            });
        }
        // A sequence body consists of literal bytes only.
        let body: Option<Vec<u8>> = a
            .get(open + 1..close)
            .unwrap_or_default()
            .iter()
            .map(|x| match x {
                Atom::Byte(b) => Some(*b),
                Atom::Part(_) => None,
            })
            .collect();
        if let Some(items) = body.and_then(|b| sequence(&b, max_items)) {
            return Some(Found::Seq { open, close, items });
        }
        start = open + 1;
    }
    None
}

/// Items of `x..y[..incr]` (integers with optional zero padding, or single letters).
fn sequence(body: &[u8], max_items: usize) -> Option<Vec<String>> {
    let s = std::str::from_utf8(body).ok()?;
    let parts: Vec<&str> = s.split("..").collect();
    let (a, b, step) = match parts.as_slice() {
        [a, b] => (*a, *b, None),
        [a, b, c] => (*a, *b, Some(*c)),
        _ => return None,
    };
    let step: i64 = match step {
        Some(c) => c.parse::<i64>().ok()?.checked_abs()?,
        None => 1,
    };
    let step = step.max(1);
    let mut out = Vec::new();
    if let (Ok(x), Ok(y)) = (a.parse::<i64>(), b.parse::<i64>()) {
        let pad = |t: &str| {
            let t = t.strip_prefix('-').unwrap_or(t);
            t.len() > 1 && t.starts_with('0')
        };
        let width = if pad(a) || pad(b) {
            a.len().max(b.len())
        } else {
            0
        };
        let mut v = x;
        loop {
            if out.len() >= max_items {
                break;
            }
            out.push(if width > 0 {
                if v < 0 {
                    format!("-{:0>w$}", v.unsigned_abs(), w = width.saturating_sub(1))
                } else {
                    format!("{v:0>width$}")
                }
            } else {
                v.to_string()
            });
            if v == y {
                break;
            }
            let next = if x <= y {
                v.checked_add(step)
            } else {
                v.checked_sub(step)
            };
            match next {
                Some(n) if (x <= y && n <= y) || (x > y && n >= y) => v = n,
                _ => break,
            }
        }
        return Some(out);
    }
    let (ca, cb) = (single_char(a)?, single_char(b)?);
    let (x, y) = (u32::from(ca), u32::from(cb));
    let step = u32::try_from(step).unwrap_or(u32::MAX);
    let mut v = x;
    loop {
        if out.len() >= max_items {
            break;
        }
        if let Some(c) = char::from_u32(v) {
            out.push(c.to_string());
        }
        if v == y {
            break;
        }
        let next = if x <= y {
            v.checked_add(step)
        } else {
            v.checked_sub(step)
        };
        match next {
            Some(n) if (x <= y && n <= y) || (x > y && n >= y) => v = n,
            _ => break,
        }
    }
    Some(out)
}

fn single_char(s: &str) -> Option<char> {
    let mut it = s.chars();
    let c = it.next()?;
    (it.next().is_none() && c.is_ascii_alphabetic()).then_some(c)
}

const MAX_DEPTH: usize = 256;
const MAX_ATOMS: usize = 8192;

fn expand_atoms(
    a: Vec<Atom>,
    max: usize,
    out: &mut Vec<Vec<Atom>>,
    budget: &mut usize,
    depth: usize,
) {
    if out.len() >= max || *budget == 0 {
        return;
    }
    *budget -= 1;
    if depth >= MAX_DEPTH || a.len() > MAX_ATOMS {
        out.push(a);
        return;
    }
    let Some(found) = find(&a, max) else {
        out.push(a);
        return;
    };
    let (open, close, alts): (usize, usize, Vec<Vec<Atom>>) = match found {
        Found::List {
            open,
            close,
            commas,
        } => {
            let mut alts = Vec::new();
            let mut from = open + 1;
            for c in commas.into_iter().chain(std::iter::once(close)) {
                alts.push(a.get(from..c).unwrap_or_default().to_vec());
                from = c + 1;
            }
            (open, close, alts)
        }
        Found::Seq { open, close, items } => (
            open,
            close,
            items
                .into_iter()
                .map(|s| s.bytes().map(Atom::Byte).collect())
                .collect(),
        ),
    };
    let prefix = a.get(..open).unwrap_or_default();
    let suffix = a.get(close + 1..).unwrap_or_default();
    for alt in alts {
        if out.len() >= max || *budget == 0 {
            return;
        }
        let mut w = prefix.to_vec();
        w.extend(alt);
        w.extend_from_slice(suffix);
        expand_atoms(w, max, out, budget, depth + 1);
    }
}

/// Expands the braces of `w` into at most `max` words. Returns `None` when there is nothing
/// to expand, and `Some((words, truncated))` otherwise.
pub fn expand(w: &Word, max: usize) -> Option<(Vec<Word>, bool)> {
    if !w
        .parts
        .iter()
        .any(|p| matches!(p, Part::Lit { bytes, quoted: false } if bytes.contains(&b'{')))
    {
        return None;
    }
    let a = atoms(w);
    if a.len() > MAX_ATOMS {
        return None;
    }
    find(&a, max.max(1))?;
    let mut out = Vec::new();
    let mut budget = max.saturating_mul(4).max(16);
    expand_atoms(a, max.max(1), &mut out, &mut budget, 0);
    let truncated = out.len() >= max || budget == 0;
    Some((out.iter().map(|x| rebuild(x, &w.raw)).collect(), truncated))
}
