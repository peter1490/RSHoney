//! Lua patterns, as `lstrlib.c` matches them, within a budget of steps.
//!
//! A step is one item of the pattern tried once. An item as long as a `[…]` class of many
//! characters is walked each time it is tried, so it costs a step more for every
//! [`ITEM_BYTES`] of it.

/// Why a match cannot be answered: a malformed pattern, or the budget.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Refused {
    Malformed(Fault),
    Budget,
}

/// What is wrong with a pattern.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Fault {
    EndsWithEscape,
    MissingBracket,
    TooManyCaptures,
    InvalidCapture,
    Unbalanced,
    Frontier,
    CaptureIndex,
    Unfinished,
}

const MAX_CAPTURES: usize = 32;
const MAX_DEPTH: u32 = 100;
/// Bytes of one pattern item that cost a step more.
const ITEM_BYTES: usize = 16;

#[derive(Clone, Copy, Debug)]
enum Capture {
    Open(usize),
    Position(usize),
    Closed(usize, usize),
}

/// What a match captured.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Piece<'a> {
    Text(&'a [u8]),
    /// The `()` capture: a position counted from 1.
    Position(usize),
}

pub(super) struct Matcher<'a> {
    src: &'a [u8],
    pat: &'a [u8],
    captures: Vec<Capture>,
    pub steps: u64,
    depth: u32,
}

fn class(c: u8, cl: u8) -> bool {
    let res = match cl.to_ascii_lowercase() {
        b'a' => c.is_ascii_alphabetic(),
        b'c' => c.is_ascii_control(),
        b'd' => c.is_ascii_digit(),
        b'l' => c.is_ascii_lowercase(),
        b'p' => c.is_ascii_punctuation(),
        b's' => matches!(c, b' ' | b'\t' | b'\n' | b'\r' | 0x0b | 0x0c),
        b'u' => c.is_ascii_uppercase(),
        b'w' => c.is_ascii_alphanumeric(),
        b'x' => c.is_ascii_hexdigit(),
        b'z' => c == 0,
        _ => return cl == c,
    };
    res != cl.is_ascii_uppercase()
}

impl<'a> Matcher<'a> {
    pub(super) fn new(src: &'a [u8], pat: &'a [u8], budget: u64) -> Self {
        Matcher {
            src,
            pat,
            captures: Vec::new(),
            steps: budget,
            depth: 0,
        }
    }

    fn pay(&mut self, steps: usize) -> Result<(), Refused> {
        let cost = u64::try_from(steps).unwrap_or(u64::MAX);
        self.steps = self.steps.checked_sub(cost).ok_or(Refused::Budget)?;
        Ok(())
    }

    /// One try.
    fn spend(&mut self) -> Result<(), Refused> {
        self.pay(1)
    }

    /// What walking `length` bytes of one item costs on top.
    fn walk(&mut self, length: usize) -> Result<(), Refused> {
        self.pay(length / ITEM_BYTES)
    }

    /// Whether the item from `p` to `ep` takes the byte at `s`.
    fn one(&mut self, s: usize, p: usize, ep: usize) -> Result<bool, Refused> {
        self.walk(ep.saturating_sub(p))?;
        Ok(self.single(s, p, ep))
    }

    /// The end of the pattern item that starts at `p`.
    fn item_end(&self, p: usize) -> Result<usize, Refused> {
        let at = |i: usize| self.pat.get(i).copied();
        let c = at(p).ok_or(Refused::Malformed(Fault::EndsWithEscape))?;
        let mut p = p + 1;
        match c {
            b'%' => at(p)
                .map(|_| p + 1)
                .ok_or(Refused::Malformed(Fault::EndsWithEscape)),
            b'[' => {
                if at(p) == Some(b'^') {
                    p += 1;
                }
                loop {
                    let c = at(p).ok_or(Refused::Malformed(Fault::MissingBracket))?;
                    p += 1;
                    if c == b'%' && p < self.pat.len() {
                        p += 1;
                    }
                    if at(p) == Some(b']') {
                        return Ok(p + 1);
                    }
                }
            }
            _ => Ok(p),
        }
    }

    fn set(&self, c: u8, mut p: usize, end: usize) -> bool {
        let at = |i: usize| self.pat.get(i).copied().unwrap_or(0);
        let mut found = true;
        if at(p + 1) == b'^' {
            found = false;
            p += 1;
        }
        loop {
            p += 1;
            if p >= end {
                return !found;
            }
            if at(p) == b'%' {
                p += 1;
                if class(c, at(p)) {
                    return found;
                }
            } else if at(p + 1) == b'-' && p + 2 < end {
                p += 2;
                if at(p - 2) <= c && c <= at(p) {
                    return found;
                }
            } else if at(p) == c {
                return found;
            }
        }
    }

    fn single(&self, s: usize, p: usize, ep: usize) -> bool {
        let Some(&c) = self.src.get(s) else {
            return false;
        };
        match self.pat.get(p) {
            Some(b'.') => true,
            Some(b'%') => self.pat.get(p + 1).is_some_and(|&cl| class(c, cl)),
            Some(b'[') => self.set(c, p, ep - 1),
            other => other == Some(&c),
        }
    }

    fn go(&mut self, s: usize, p: usize) -> Result<Option<usize>, Refused> {
        self.depth += 1;
        if self.depth > MAX_DEPTH {
            return Err(Refused::Budget);
        }
        let r = self.matching(s, p);
        self.depth -= 1;
        r
    }

    fn matching(&mut self, mut s: usize, mut p: usize) -> Result<Option<usize>, Refused> {
        loop {
            self.spend()?;
            let Some(&c) = self.pat.get(p) else {
                return Ok(Some(s));
            };
            match c {
                b'(' => {
                    if self.captures.len() >= MAX_CAPTURES {
                        return Err(Refused::Malformed(Fault::TooManyCaptures));
                    }
                    let (capture, next) = if self.pat.get(p + 1) == Some(&b')') {
                        (Capture::Position(s), p + 2)
                    } else {
                        (Capture::Open(s), p + 1)
                    };
                    self.captures.push(capture);
                    let r = self.go(s, next)?;
                    if r.is_none() {
                        self.captures.pop();
                    }
                    return Ok(r);
                }
                b')' => {
                    let (i, start) = self
                        .captures
                        .iter()
                        .enumerate()
                        .rev()
                        .find_map(|(i, c)| match c {
                            Capture::Open(start) => Some((i, *start)),
                            _ => None,
                        })
                        .ok_or(Refused::Malformed(Fault::InvalidCapture))?;
                    if let Some(c) = self.captures.get_mut(i) {
                        *c = Capture::Closed(start, s);
                    }
                    let r = self.go(s, p + 1)?;
                    if r.is_none()
                        && let Some(c) = self.captures.get_mut(i)
                    {
                        *c = Capture::Open(start);
                    }
                    return Ok(r);
                }
                b'$' if p + 1 == self.pat.len() => {
                    return Ok((s == self.src.len()).then_some(s));
                }
                b'%' if self.pat.get(p + 1) == Some(&b'b') => {
                    let (Some(&open), Some(&close)) = (self.pat.get(p + 2), self.pat.get(p + 3))
                    else {
                        return Err(Refused::Malformed(Fault::Unbalanced));
                    };
                    if self.src.get(s) != Some(&open) {
                        return Ok(None);
                    }
                    let mut depth = 1usize;
                    let mut i = s + 1;
                    loop {
                        self.spend()?;
                        let Some(&c) = self.src.get(i) else {
                            return Ok(None);
                        };
                        if c == close {
                            depth -= 1;
                            if depth == 0 {
                                break;
                            }
                        } else if c == open {
                            depth += 1;
                        }
                        i += 1;
                    }
                    s = i + 1;
                    p += 4;
                    continue;
                }
                b'%' if self.pat.get(p + 1) == Some(&b'f') => {
                    if self.pat.get(p + 2) != Some(&b'[') {
                        return Err(Refused::Malformed(Fault::Frontier));
                    }
                    let ep = self.item_end(p + 2)?;
                    // Its end is looked for, and the set is walked twice.
                    self.walk(ep.saturating_sub(p).saturating_mul(3))?;
                    let before = s
                        .checked_sub(1)
                        .and_then(|i| self.src.get(i))
                        .copied()
                        .unwrap_or(0);
                    let here = self.src.get(s).copied().unwrap_or(0);
                    if self.set(before, p + 2, ep - 1) || !self.set(here, p + 2, ep - 1) {
                        return Ok(None);
                    }
                    p = ep;
                    continue;
                }
                b'%' if self.pat.get(p + 1).is_some_and(u8::is_ascii_digit) => {
                    let n = usize::from(self.pat.get(p + 1).map_or(0, |d| d - b'0'));
                    let Some(Capture::Closed(from, to)) =
                        n.checked_sub(1).and_then(|i| self.captures.get(i)).copied()
                    else {
                        return Err(Refused::Malformed(Fault::CaptureIndex));
                    };
                    let want = self.src.get(from..to).unwrap_or(&[]);
                    let end = s.saturating_add(want.len());
                    self.steps = self
                        .steps
                        .checked_sub(u64::try_from(want.len()).unwrap_or(u64::MAX))
                        .ok_or(Refused::Budget)?;
                    if self.src.get(s..end) != Some(want) {
                        return Ok(None);
                    }
                    s = end;
                    p += 2;
                    continue;
                }
                _ => {}
            }
            let ep = self.item_end(p)?;
            // Finding the end of a long item walks it as well.
            self.walk(ep.saturating_sub(p))?;
            let first = self.one(s, p, ep)?;
            match self.pat.get(ep) {
                Some(b'?') => {
                    if first && let Some(end) = self.go(s + 1, ep + 1)? {
                        return Ok(Some(end));
                    }
                    p = ep + 1;
                }
                Some(b'*') => return self.longest(s, p, ep),
                Some(b'+') => {
                    return if first {
                        self.longest(s + 1, p, ep)
                    } else {
                        Ok(None)
                    };
                }
                Some(b'-') => {
                    let mut s = s;
                    loop {
                        if let Some(end) = self.go(s, ep + 1)? {
                            return Ok(Some(end));
                        }
                        if !self.one(s, p, ep)? {
                            return Ok(None);
                        }
                        s += 1;
                    }
                }
                _ => {
                    if !first {
                        return Ok(None);
                    }
                    s += 1;
                    p = ep;
                }
            }
        }
    }

    fn longest(&mut self, s: usize, p: usize, ep: usize) -> Result<Option<usize>, Refused> {
        let mut n = 0usize;
        while self.one(s + n, p, ep)? {
            self.spend()?;
            n += 1;
        }
        loop {
            if let Some(end) = self.go(s + n, ep + 1)? {
                return Ok(Some(end));
            }
            let Some(less) = n.checked_sub(1) else {
                return Ok(None);
            };
            n = less;
        }
    }

    /// The end of a match that starts at `s` of the pattern from byte `from`.
    pub(super) fn at(&mut self, s: usize, from: usize) -> Result<Option<usize>, Refused> {
        self.captures.clear();
        self.depth = 0;
        self.go(s, from)
    }

    /// The captures of the last match, `whole` when the pattern has none.
    pub(super) fn pieces(&self, whole: Option<(usize, usize)>) -> Result<Vec<Piece<'a>>, Refused> {
        if self.captures.is_empty() {
            return Ok(whole
                .map(|(a, b)| vec![Piece::Text(self.src.get(a..b).unwrap_or(&[]))])
                .unwrap_or_default());
        }
        self.captures
            .iter()
            .map(|c| match c {
                Capture::Open(_) => Err(Refused::Malformed(Fault::Unfinished)),
                Capture::Position(p) => Ok(Piece::Position(p + 1)),
                Capture::Closed(a, b) => Ok(Piece::Text(self.src.get(*a..*b).unwrap_or(&[]))),
            })
            .collect()
    }
}
