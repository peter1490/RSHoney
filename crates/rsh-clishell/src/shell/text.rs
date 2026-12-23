//! Text utilities used in one-liners, as pure functions over bytes.

use regex::bytes::{Regex, RegexBuilder};

/// Splits into lines without terminators. A final line without `\n` is kept; the empty
/// remainder after a final `\n` is not.
pub fn lines(input: &[u8]) -> Vec<&[u8]> {
    each_line(input).collect()
}

/// The lines of [`lines`] one at a time, without a list of them in memory.
fn each_line(input: &[u8]) -> impl Iterator<Item = &[u8]> {
    let body = input.strip_suffix(b"\n").unwrap_or(input);
    (!input.is_empty())
        .then(|| body.split(|b| *b == b'\n'))
        .into_iter()
        .flatten()
}

/// How many lines [`lines`] would return.
pub(crate) fn line_count(input: &[u8]) -> usize {
    each_line(input).count()
}

/// The instructions a regular expression expands to, roughly: repetition counts multiply
/// what they repeat.
fn expanded_size(pattern: &str) -> u64 {
    fn add(groups: &mut [u64], n: u64) {
        if let Some(g) = groups.last_mut() {
            *g = g.saturating_add(n);
        }
    }
    let b = pattern.as_bytes();
    // The size of each open group, outermost first, and of what a quantifier would repeat.
    let mut groups = vec![0u64];
    let mut atom = 0u64;
    let mut i = 0usize;
    while let Some(&c) = b.get(i) {
        i += 1;
        match c {
            b'(' => {
                groups.push(0);
                atom = 0;
                continue;
            }
            b')' if groups.len() > 1 => {
                atom = groups.pop().unwrap_or_default().max(1);
                add(&mut groups, atom);
                continue;
            }
            b'{' => {
                let rest = b.get(i..).unwrap_or_default();
                let inner = rest
                    .iter()
                    .position(|c| !c.is_ascii_digit() && *c != b',')
                    .filter(|n| rest.get(*n) == Some(&b'}'))
                    .and_then(|n| rest.get(..n));
                if let Some(inner) = inner {
                    let times = inner
                        .split(|c| *c == b',')
                        .filter_map(|d| std::str::from_utf8(d).ok()?.parse::<u64>().ok())
                        .max()
                        .unwrap_or(1);
                    add(&mut groups, atom.saturating_mul(times.saturating_sub(1)));
                    atom = atom.saturating_mul(times.max(1));
                    i += inner.len() + 1;
                    continue;
                }
            }
            b'*' | b'+' | b'?' | b'|' => {
                add(&mut groups, 1);
                continue;
            }
            b'\\' => i += 1,
            b'[' => {
                // A `]` right after the opening is a member.
                if b.get(i) == Some(&b'^') {
                    i += 1;
                }
                if b.get(i) == Some(&b']') {
                    i += 1;
                }
                while let Some(&d) = b.get(i) {
                    i += 1;
                    match d {
                        b'\\' => i += 1,
                        b']' => break,
                        _ => {}
                    }
                }
            }
            _ => {}
        }
        atom = 1;
        add(&mut groups, 1);
    }
    groups.iter().fold(0, |a, g| a.saturating_add(*g))
}

/// What matching `pattern` over `subject` bytes costs in the line's work units. A large
/// pattern costs in proportion to its size, since the matcher may have to follow every one
/// of its states at every byte.
pub(crate) fn match_cost(pattern: &str, subject: usize) -> u64 {
    let size = expanded_size(pattern);
    let subject = subject as u64;
    let mut cost = subject / 64 + 1;
    if size > 128 {
        cost = cost.saturating_add(subject.saturating_mul(size) / 512);
    }
    cost
}

fn join_lines(ls: &[&[u8]]) -> Vec<u8> {
    let mut out = Vec::with_capacity(ls.iter().map(|l| l.len() + 1).sum());
    for l in ls {
        out.extend_from_slice(l);
        out.push(b'\n');
    }
    out
}

/// `head`/`tail` amount.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Amount {
    Lines(usize),
    Bytes(usize),
    /// `tail -n +N`: from line N (1-based).
    FromLine(usize),
}

/// `head`.
pub fn head(input: &[u8], a: Amount) -> Vec<u8> {
    match a {
        Amount::Bytes(n) => input.get(..n.min(input.len())).unwrap_or_default().to_vec(),
        Amount::Lines(n) | Amount::FromLine(n) => {
            let mut count = 0;
            for (i, b) in input.iter().enumerate() {
                if *b == b'\n' {
                    count += 1;
                    if count == n {
                        return input.get(..=i).unwrap_or_default().to_vec();
                    }
                }
            }
            if n == 0 { Vec::new() } else { input.to_vec() }
        }
    }
}

/// `tail`.
pub fn tail(input: &[u8], a: Amount) -> Vec<u8> {
    match a {
        Amount::Bytes(n) => input
            .get(input.len().saturating_sub(n)..)
            .unwrap_or_default()
            .to_vec(),
        Amount::Lines(n) => {
            let body = input.strip_suffix(b"\n").unwrap_or(input);
            if n == 0 {
                return Vec::new();
            }
            let mut count = 0;
            for (i, b) in body.iter().enumerate().rev() {
                if *b == b'\n' {
                    count += 1;
                    if count == n {
                        return input.get(i + 1..).unwrap_or_default().to_vec();
                    }
                }
            }
            input.to_vec()
        }
        Amount::FromLine(n) => {
            if n <= 1 {
                return input.to_vec();
            }
            let mut count = 1;
            for (i, b) in input.iter().enumerate() {
                if *b == b'\n' {
                    count += 1;
                    if count == n {
                        return input.get(i + 1..).unwrap_or_default().to_vec();
                    }
                }
            }
            Vec::new()
        }
    }
}

/// Counts of `wc`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize)]
pub struct WcCounts {
    pub lines: u64,
    pub words: u64,
    pub bytes: u64,
    pub chars: u64,
}

/// `wc`.
pub fn wc(input: &[u8]) -> WcCounts {
    let mut counter = WcCounter::default();
    counter.feed(input);
    counter.counts
}

/// [`wc`] over an input that arrives in pieces.
#[derive(Clone, Copy, Debug, Default)]
pub struct WcCounter {
    /// What has been counted.
    pub counts: WcCounts,
    in_word: bool,
}

impl WcCounter {
    /// Counts the next piece.
    pub fn feed(&mut self, input: &[u8]) {
        let c = &mut self.counts;
        c.bytes = c.bytes.saturating_add(input.len() as u64);
        for b in input {
            if *b == b'\n' {
                c.lines = c.lines.saturating_add(1);
            }
            if (*b & 0xc0) != 0x80 {
                c.chars = c.chars.saturating_add(1);
            }
            if b.is_ascii_whitespace() {
                self.in_word = false;
            } else if !self.in_word {
                self.in_word = true;
                c.words = c.words.saturating_add(1);
            }
        }
    }
}

/// Converts a POSIX basic regular expression to the `regex` crate's syntax (approximation:
/// back-references and bracket-expression corner cases are not translated).
pub fn bre_to_ere(p: &str) -> String {
    let mut out = String::with_capacity(p.len() + 8);
    let mut chars = p.chars().peekable();
    let mut in_bracket = false;
    while let Some(c) = chars.next() {
        if in_bracket {
            if c == ']' {
                in_bracket = false;
            }
            if c == '\\' {
                out.push_str("\\\\");
            } else {
                out.push(c);
            }
            continue;
        }
        match c {
            '[' => {
                in_bracket = true;
                out.push('[');
                if chars.peek() == Some(&'^') {
                    out.push('^');
                    chars.next();
                }
                if chars.peek() == Some(&']') {
                    out.push_str("\\]");
                    chars.next();
                }
            }
            '\\' => match chars.next() {
                Some(n @ ('(' | ')' | '{' | '}' | '|' | '+' | '?')) => out.push(n),
                Some(n) => {
                    out.push('\\');
                    out.push(n);
                }
                None => out.push_str("\\\\"),
            },
            '(' | ')' | '{' | '}' | '|' | '+' | '?' => {
                out.push('\\');
                out.push(c);
            }
            other => out.push(other),
        }
    }
    out
}

/// Builds a matcher. `fixed` = `-F`, `extended` = `-E`.
pub fn matcher(
    pattern: &str,
    fixed: bool,
    extended: bool,
    icase: bool,
    word: bool,
) -> Result<Regex, String> {
    let core = if fixed {
        regex::escape(pattern)
    } else if extended {
        pattern.to_owned()
    } else {
        bre_to_ere(pattern)
    };
    let core = if word {
        format!(r"\b(?:{core})\b")
    } else {
        core
    };
    RegexBuilder::new(&core)
        .case_insensitive(icase)
        .unicode(false)
        .size_limit(1 << 20)
        .dfa_size_limit(1 << 20)
        .build()
        .map_err(|e| e.to_string())
}

/// `grep` options.
#[derive(Clone, Copy, Debug, Default)]
pub struct GrepOpts {
    pub invert: bool,
    pub count: bool,
    pub line_numbers: bool,
    pub only_matching: bool,
    pub quiet: bool,
}

/// Runs grep over one input. Returns output and number of selected lines.
pub fn grep(input: &[u8], re: &Regex, o: GrepOpts, prefix: Option<&[u8]>) -> (Vec<u8>, u64) {
    grep_bounded(input, re, o, prefix, usize::MAX)
}

/// [`grep`] whose output stops growing at `max` bytes (a long prefix on many short lines
/// would multiply the input).
pub fn grep_bounded(
    input: &[u8],
    re: &Regex,
    o: GrepOpts,
    prefix: Option<&[u8]>,
    max: usize,
) -> (Vec<u8>, u64) {
    let mut out = Vec::new();
    let mut n = 0u64;
    for (i, l) in each_line(input).enumerate() {
        let hit = re.is_match(l) != o.invert;
        if !hit {
            continue;
        }
        n += 1;
        if o.count || o.quiet {
            continue;
        }
        let mut emit = |text: &[u8]| {
            if out.len() > max {
                return;
            }
            if let Some(p) = prefix {
                out.extend_from_slice(p);
                out.push(b':');
            }
            if o.line_numbers {
                out.extend_from_slice(format!("{}:", i + 1).as_bytes());
            }
            out.extend_from_slice(text);
            out.push(b'\n');
        };
        if o.only_matching && !o.invert {
            for m in re.find_iter(l) {
                if !m.as_bytes().is_empty() {
                    emit(m.as_bytes());
                }
            }
        } else {
            emit(l);
        }
    }
    if o.count && !o.quiet {
        if let Some(p) = prefix {
            out.extend_from_slice(p);
            out.push(b':');
        }
        out.extend_from_slice(format!("{n}\n").as_bytes());
    }
    (out, n)
}

/// `sort` options.
#[derive(Clone, Copy, Debug, Default)]
pub struct SortOpts {
    pub reverse: bool,
    pub numeric: bool,
    pub unique: bool,
}

fn leading_number(l: &[u8]) -> f64 {
    let s = String::from_utf8_lossy(l);
    let t = s.trim_start();
    let end = t
        .char_indices()
        .take_while(|(i, c)| c.is_ascii_digit() || *c == '.' || (*i == 0 && *c == '-'))
        .map(|(i, c)| i + c.len_utf8())
        .last()
        .unwrap_or(0);
    t.get(..end).and_then(|n| n.parse().ok()).unwrap_or(0.0)
}

/// `sort` (byte order, or numeric).
pub fn sort(input: &[u8], o: SortOpts) -> Vec<u8> {
    let mut ls = lines(input);
    if o.numeric {
        ls.sort_by(|a, b| {
            leading_number(a)
                .partial_cmp(&leading_number(b))
                .unwrap_or(std::cmp::Ordering::Equal)
                .then_with(|| a.cmp(b))
        });
    } else {
        ls.sort();
    }
    if o.reverse {
        ls.reverse();
    }
    if o.unique {
        ls.dedup_by(|a, b| {
            if o.numeric {
                leading_number(a) == leading_number(b)
            } else {
                a == b
            }
        });
    }
    join_lines(&ls)
}

/// `uniq`: runs of equal adjacent lines.
pub fn uniq_runs(input: &[u8]) -> Vec<(u64, &[u8])> {
    let mut out: Vec<(u64, &[u8])> = Vec::new();
    for l in lines(input) {
        match out.last_mut() {
            Some((n, last)) if *last == l => *n += 1,
            _ => out.push((1, l)),
        }
    }
    out
}

/// A `cut` list (`1,3-5,7-`), 1-based, as inclusive ranges.
pub fn parse_list(spec: &str) -> Option<Vec<(usize, usize)>> {
    let mut v = Vec::new();
    for part in spec.split(',') {
        let (a, b) = match part.split_once('-') {
            Some((a, b)) => (
                if a.is_empty() { 1 } else { a.parse().ok()? },
                if b.is_empty() {
                    usize::MAX
                } else {
                    b.parse().ok()?
                },
            ),
            None => {
                let n = part.parse().ok()?;
                (n, n)
            }
        };
        if a == 0 || a > b {
            return None;
        }
        v.push((a, b));
    }
    (!v.is_empty()).then_some(v)
}

/// The ranges of a `cut` list, ordered and without overlaps.
fn merged(list: &[(usize, usize)]) -> Vec<(usize, usize)> {
    let mut sorted = list.to_vec();
    sorted.sort_unstable();
    let mut out: Vec<(usize, usize)> = Vec::with_capacity(sorted.len());
    for (a, b) in sorted {
        match out.last_mut() {
            Some(last) if a <= last.1.saturating_add(1) => last.1 = last.1.max(b),
            _ => out.push((a, b)),
        }
    }
    out
}

/// Whether position `i` is in a [`merged`] list: a search, however long the list.
fn selected(i: usize, list: &[(usize, usize)]) -> bool {
    let after = list.partition_point(|(a, _)| *a <= i);
    after
        .checked_sub(1)
        .and_then(|k| list.get(k))
        .is_some_and(|(_, b)| i <= *b)
}

/// `cut -f` (with `delim`) or `cut -c`/`-b` (when `delim` is `None`).
pub fn cut(input: &[u8], list: &[(usize, usize)], delim: Option<u8>) -> Vec<u8> {
    let list = &merged(list);
    let mut out = Vec::new();
    for l in each_line(input) {
        match delim {
            Some(d) => {
                if !l.contains(&d) {
                    out.extend_from_slice(l);
                } else {
                    let fields = l
                        .split(|b| *b == d)
                        .enumerate()
                        .filter(|(i, _)| selected(i + 1, list));
                    for (k, (_, field)) in fields.enumerate() {
                        if k > 0 {
                            out.push(d);
                        }
                        out.extend_from_slice(field);
                    }
                }
            }
            None => {
                for (i, b) in l.iter().enumerate() {
                    if selected(i + 1, list) {
                        out.push(*b);
                    }
                }
            }
        }
        out.push(b'\n');
    }
    out
}

/// Expands a `tr` set (`a-z`, escapes, `[:class:]`).
pub fn tr_set(s: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut i = 0;
    let class = |name: &[u8]| -> Option<Vec<u8>> {
        let f: fn(&u8) -> bool = match name {
            b"lower" => u8::is_ascii_lowercase,
            b"upper" => u8::is_ascii_uppercase,
            b"digit" => u8::is_ascii_digit,
            b"alpha" => u8::is_ascii_alphabetic,
            b"alnum" => u8::is_ascii_alphanumeric,
            b"space" => u8::is_ascii_whitespace,
            b"punct" => u8::is_ascii_punctuation,
            _ => return None,
        };
        Some((0u8..=127).filter(f).collect())
    };
    let mut prev: Option<u8> = None;
    while let Some(&c) = s.get(i) {
        if c == b'['
            && s.get(i + 1) == Some(&b':')
            && let Some(end) = s
                .get(i + 2..)
                .and_then(|r| r.windows(2).position(|w| w == b":]"))
            && let Some(set) = s.get(i + 2..i + 2 + end).and_then(class)
        {
            out.extend(set);
            i += end + 4;
            prev = None;
            continue;
        }
        let (b, adv) = if c == b'\\' {
            match s.get(i + 1) {
                Some(b'n') => (b'\n', 2),
                Some(b't') => (b'\t', 2),
                Some(b'r') => (b'\r', 2),
                Some(b'\\') => (b'\\', 2),
                Some(o @ b'0'..=b'7') => {
                    let mut v = u32::from(o - b'0');
                    let mut k = 2;
                    while k < 4 {
                        match s.get(i + k) {
                            Some(d @ b'0'..=b'7') => {
                                v = v * 8 + u32::from(d - b'0');
                                k += 1;
                            }
                            _ => break,
                        }
                    }
                    (u8::try_from(v & 0xff).unwrap_or(0), k)
                }
                Some(other) => (*other, 2),
                None => (b'\\', 1),
            }
        } else {
            (c, 1)
        };
        if b == b'-'
            && adv == 1
            && let (Some(lo), Some(&hi)) = (prev, s.get(i + 1))
            && hi >= lo
        {
            out.extend(lo.saturating_add(1)..=hi);
            i += 2;
            prev = None;
            continue;
        }
        out.push(b);
        prev = Some(b);
        i += adv;
        if out.len() > 4096 {
            break;
        }
    }
    out
}

/// The set `tr -c` works on: every byte not in `s`, in order, written as a set.
pub fn tr_complement(s: &[u8]) -> Vec<u8> {
    let mut member = [false; 256];
    for b in tr_set(s) {
        member[usize::from(b)] = true;
    }
    (0u8..=255)
        .filter(|b| !member[usize::from(*b)])
        .flat_map(|b| format!("\\{b:03o}").into_bytes())
        .collect()
}

/// `tr SET1 SET2` / `tr -d SET1`.
pub fn tr(input: &[u8], set1: &[u8], set2: Option<&[u8]>, delete: bool) -> Vec<u8> {
    let s1 = tr_set(set1);
    if delete {
        let mut member = [false; 256];
        for b in &s1 {
            member[usize::from(*b)] = true;
        }
        return input
            .iter()
            .copied()
            .filter(|b| !member[usize::from(*b)])
            .collect();
    }
    let s2 = set2.map(tr_set).unwrap_or_default();
    let mut map = [0u16; 256];
    for (i, m) in map.iter_mut().enumerate() {
        *m = u16::try_from(i).unwrap_or(0);
    }
    for (i, a) in s1.iter().enumerate() {
        if let Some(b) = s2.get(i).or(s2.last()) {
            map[usize::from(*a)] = u16::from(*b);
        }
    }
    input
        .iter()
        .map(|b| u8::try_from(map[usize::from(*b)]).unwrap_or(*b))
        .collect()
}

/// A field reference in an `awk '{print …}'` program.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AwkItem {
    Field(usize),
    LastField,
    Lit(String),
}

/// Parses the only awk programs supported: `{ print a, b … }` with `$N`, `$NF`, `$0` and
/// string literals. `None` means unsupported.
pub fn parse_awk_print(prog: &str) -> Option<Vec<Vec<AwkItem>>> {
    let p = prog.trim();
    let inner = p
        .strip_prefix('{')?
        .strip_suffix('}')?
        .trim()
        .trim_end_matches(';')
        .trim();
    let rest = inner.strip_prefix("print")?;
    if !rest.is_empty() && !rest.starts_with([' ', '\t', '$', '"']) {
        return None;
    }
    let rest = rest.trim();
    if rest.is_empty() {
        return Some(vec![vec![AwkItem::Field(0)]]);
    }
    let mut groups = Vec::new();
    for g in rest.split(',') {
        let mut items = Vec::new();
        let mut s = g.trim();
        while !s.is_empty() {
            if let Some(r) = s.strip_prefix("$NF") {
                items.push(AwkItem::LastField);
                s = r.trim_start();
            } else if let Some(r) = s.strip_prefix('$') {
                let end = r.find(|c: char| !c.is_ascii_digit()).unwrap_or(r.len());
                items.push(AwkItem::Field(r.get(..end)?.parse().ok()?));
                s = r.get(end..)?.trim_start();
            } else {
                let r = s.strip_prefix('"')?;
                let end = r.find('"')?;
                items.push(AwkItem::Lit(r.get(..end)?.to_owned()));
                s = r.get(end + 1..)?.trim_start();
            }
        }
        groups.push(items);
    }
    Some(groups)
}

/// Runs a parsed `print` program. `sep` is `-F` (default: runs of blanks).
pub fn awk_print(input: &[u8], groups: &[Vec<AwkItem>], sep: Option<&[u8]>) -> Vec<u8> {
    let mut out = Vec::new();
    for l in lines(input) {
        let fields: Vec<&[u8]> = match sep {
            Some(s) if s.len() == 1 => l.split(|b| Some(b) == s.first()).collect(),
            Some(s) if !s.is_empty() => {
                let mut v = Vec::new();
                let mut rest = l;
                while let Some(pos) = rest.windows(s.len()).position(|w| w == s) {
                    v.push(rest.get(..pos).unwrap_or_default());
                    rest = rest.get(pos + s.len()..).unwrap_or_default();
                }
                v.push(rest);
                v
            }
            _ => l
                .split(|b| *b == b' ' || *b == b'\t')
                .filter(|f| !f.is_empty())
                .collect(),
        };
        for (gi, g) in groups.iter().enumerate() {
            if gi > 0 {
                out.push(b' ');
            }
            for it in g {
                match it {
                    AwkItem::Field(0) => out.extend_from_slice(l),
                    AwkItem::Field(n) => {
                        out.extend_from_slice(fields.get(n - 1).copied().unwrap_or_default())
                    }
                    AwkItem::LastField => {
                        out.extend_from_slice(fields.last().copied().unwrap_or_default())
                    }
                    AwkItem::Lit(s) => out.extend_from_slice(s.as_bytes()),
                }
            }
        }
        out.push(b'\n');
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn head_tail() {
        let t = b"1\n2\n3\n4\n";
        assert_eq!(head(t, Amount::Lines(2)), b"1\n2\n");
        assert_eq!(tail(t, Amount::Lines(2)), b"3\n4\n");
        assert_eq!(tail(t, Amount::FromLine(3)), b"3\n4\n");
        assert_eq!(head(t, Amount::Bytes(3)), b"1\n2");
        assert_eq!(tail(b"a\nb", Amount::Lines(1)), b"b");
        assert_eq!(head(t, Amount::Lines(0)), b"");
    }

    #[test]
    fn wc_grep_sort_uniq() {
        assert_eq!(wc(b"a b\nc\n").words, 3);
        let re = matcher("ro\\(o\\)t", false, false, false, false).unwrap();
        let (out, n) = grep(b"root:x\nuser\nroot2\n", &re, GrepOpts::default(), None);
        assert_eq!((out.as_slice(), n), (&b"root:x\nroot2\n"[..], 2));
        let re = matcher("a+", false, false, false, false).unwrap();
        assert!(re.is_match(b"a+") && !re.is_match(b"aa"));
        assert_eq!(
            sort(
                b"b\na\nc\na\n",
                SortOpts {
                    unique: true,
                    ..Default::default()
                }
            ),
            b"a\nb\nc\n"
        );
        assert_eq!(
            sort(
                b"10\n9\n",
                SortOpts {
                    numeric: true,
                    ..Default::default()
                }
            ),
            b"9\n10\n"
        );
        assert_eq!(
            uniq_runs(b"a\na\nb\n"),
            vec![(2, &b"a"[..]), (1, &b"b"[..])]
        );
    }

    #[test]
    fn matching_costs_grow_with_what_a_pattern_expands_to() {
        assert!(expanded_size("[0-9]{1,3}\\.[0-9]{1,3}") < 16);
        assert!(expanded_size(".{10000}x") >= 10_000);
        assert!(expanded_size("(a{100}){100}") >= 10_000);
        assert_eq!(expanded_size("[]{9}]"), 1);
        assert!(match_cost(".{10000}x", 1 << 16) > 1_000_000);
        assert!(match_cost("needle", 1 << 16) < 2_000);
    }

    proptest::proptest! {
        #[test]
        fn any_pattern_has_a_cost(pattern in "[a-z\\\\\\[\\](){},0-9*+?|^.]{0,80}|.{0,40}", n in 0usize..1 << 24) {
            let _ = match_cost(&pattern, n);
        }
    }

    #[test]
    fn cut_lists_overlap_and_repeat() {
        let l = parse_list("3,1-2,2,9-,3").unwrap();
        assert_eq!(merged(&l), vec![(1, 3), (9, usize::MAX)]);
        assert_eq!(cut(b"abcdefghij\n", &l, None), b"abcij\n");
    }

    #[test]
    fn cut_tr_awk() {
        let l = parse_list("1,3").unwrap();
        assert_eq!(cut(b"a:b:c\n", &l, Some(b':')), b"a:c\n");
        assert_eq!(tr(b"Hello", b"a-z", Some(b"A-Z"), false), b"HELLO");
        assert_eq!(tr(b"a\nb", b"\\n", Some(b" "), false), b"a b");
        assert_eq!(tr(b"abc123", b"[:digit:]", None, true), b"abc");
        let p = parse_awk_print("{print $2,$NF}").unwrap();
        assert_eq!(awk_print(b"a b c\n", &p, None), b"b c\n");
        assert_eq!(
            awk_print(
                b"a:b\n",
                &parse_awk_print("{ print $1 }").unwrap(),
                Some(b":")
            ),
            b"a\n"
        );
        assert!(parse_awk_print("{ x = 1 }").is_none());
    }
}
