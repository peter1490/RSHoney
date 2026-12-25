//! The shell's brace expansion and wildcard patterns, for the words of a command line the
//! client wrote. Braces and brackets are matched once, in one pass. Matching a name takes
//! work that follows the length of the name, not of the pattern. Both count what they do,
//! in characters looked at, so that the caller can bound it.

/// Takes `n` from what is left in `work`; `false` when there is not that much.
fn take(work: &mut u64, n: usize) -> bool {
    let n = u64::try_from(n).unwrap_or(u64::MAX);
    let left = work.checked_sub(n);
    *work = left.unwrap_or(0);
    left.is_some()
}

/// A `{…}` with a comma of its own.
struct Group {
    /// Where its `{` is.
    open: usize,
    /// Where each alternative starts.
    starts: Vec<usize>,
    /// What follows its `}`.
    after: usize,
}

/// A character of a command-line word, and whether it was quoted or escaped there.
pub(crate) type Quotable = (char, bool);

/// Every word `word` stands for once its braces are expanded, in the shell's order: `None`
/// when that is more than `room` words, or more than what is left in `work`. A quoted brace
/// or comma is a character like any other.
///
/// As bash has it: a `}` does not close a `{` that has no comma of its own yet (`{x}y,z}` is
/// `x}y` and `z`), and `{}` at the start of the word, or of what follows a group, is left as
/// it is. `{a}` and an unmatched brace stand for themselves. Sequences (`{1..3}`) are not
/// expanded.
pub(crate) fn braces(word: &[Quotable], room: usize, work: &mut u64) -> Option<Vec<Vec<Quotable>>> {
    if !take(work, word.len()) {
        return None;
    }
    let unquoted = |i: usize| word.get(i).filter(|(_, quoted)| !quoted).map(|(c, _)| *c);
    // One pass: which group each `{`, `,` and `}` is part of.
    let mut groups: Vec<Group> = Vec::new();
    let mut marks: Vec<Option<usize>> = vec![None; word.len()];
    let mut unclosed: Vec<(usize, Vec<usize>)> = Vec::new();
    // Where the word starts anew: after a group that nothing encloses.
    let mut start = 0usize;
    let mut i = 0usize;
    while i < word.len() {
        match unquoted(i) {
            Some('{')
                if unclosed.is_empty()
                    && i == start
                    && unquoted(i.saturating_add(1)) == Some('}') =>
            {
                i = i.saturating_add(1);
            }
            Some('{') => unclosed.push((i, Vec::new())),
            Some(',') => {
                if let Some((_, commas)) = unclosed.last_mut() {
                    commas.push(i);
                }
            }
            Some('}') => {
                if unclosed.last().is_some_and(|(_, commas)| commas.is_empty()) {
                    // The outermost goes on looking for its comma; one inside it is done.
                    if unclosed.len() > 1 {
                        unclosed.pop();
                    }
                } else if let Some((open, commas)) = unclosed.pop() {
                    for at in [open, i].into_iter().chain(commas.iter().copied()) {
                        if let Some(mark) = marks.get_mut(at) {
                            *mark = Some(groups.len());
                        }
                    }
                    groups.push(Group {
                        open,
                        starts: std::iter::once(open)
                            .chain(commas)
                            .map(|at| at.saturating_add(1))
                            .collect(),
                        after: i.saturating_add(1),
                    });
                    if unclosed.is_empty() {
                        start = i.saturating_add(1);
                    }
                }
            }
            _ => {}
        }
        i = i.saturating_add(1);
    }
    if groups.is_empty() {
        return Some(vec![word.to_vec()]);
    }
    // One walk along the word for each result, with the alternative taken of each group the
    // walk meets: the last one met changes fastest.
    let mut picks: Vec<(usize, usize)> = Vec::new();
    let mut out = Vec::new();
    loop {
        if out.len() >= room {
            return None;
        }
        let mut made = Vec::new();
        let (mut i, mut met, mut walked) = (0usize, 0usize, 0usize);
        while let Some(&c) = word.get(i) {
            walked = walked.saturating_add(1);
            let mark = marks.get(i).copied().flatten();
            match mark.and_then(|id| Some((id, groups.get(id)?))) {
                Some((id, group)) if i == group.open => {
                    if met == picks.len() {
                        picks.push((id, 0));
                    }
                    let taken = picks.get(met).map_or(0, |(_, alternative)| *alternative);
                    met = met.saturating_add(1);
                    i = group.starts.get(taken).copied().unwrap_or(group.after);
                }
                // The alternative taken ends here.
                Some((_, group)) => i = group.after,
                None => {
                    made.push(c);
                    i = i.saturating_add(1);
                }
            }
        }
        if !take(work, walked) {
            return None;
        }
        out.push(made);
        loop {
            let Some((id, taken)) = picks.pop() else {
                return Some(out);
            };
            let next = taken.saturating_add(1);
            if groups.get(id).is_some_and(|g| next < g.starts.len()) {
                picks.push((id, next));
                break;
            }
        }
    }
}

/// Whether a quoted `c` needs a backslash in a pattern: it would mean something there.
pub(crate) fn special(c: char) -> bool {
    matches!(
        c,
        '*' | '?' | '[' | ']' | '-' | '!' | '^' | ':' | '=' | '.' | '\\'
    )
}

/// The characters of a pattern, each with whether a backslash made it stand for itself
/// (`escapes`: the pattern is written so).
fn read_escapes(pattern: &str, escapes: bool) -> Vec<Quotable> {
    let mut out = Vec::with_capacity(pattern.len());
    let mut chars = pattern.chars();
    while let Some(c) = chars.next() {
        match c {
            '\\' if escapes => out.push(chars.next().map_or((c, false), |n| (n, true))),
            _ => out.push((c, false)),
        }
    }
    out
}

/// Whether part of a path holds a wildcard that is not escaped.
pub(crate) fn has_wildcard(part: &str, escapes: bool) -> bool {
    read_escapes(part, escapes)
        .iter()
        .any(|&(c, quoted)| !quoted && matches!(c, '*' | '?' | '['))
}

/// Part of a path without its escapes: the name it stands for.
pub(crate) fn unescaped(part: &str, escapes: bool) -> String {
    read_escapes(part, escapes)
        .iter()
        .map(|(c, _)| *c)
        .collect()
}

/// One element of a pattern.
#[derive(Clone, Debug)]
enum Token {
    /// `*`
    Star,
    /// `?`
    Any,
    /// A character that stands for itself.
    One(char),
    /// `[…]`: ascending ranges apart from each other.
    Class {
        negated: bool,
        ranges: Vec<(char, char)>,
    },
}

/// A wildcard pattern, read once.
#[derive(Clone, Debug)]
pub(crate) struct Pattern {
    /// Adjacent `*` are one.
    tokens: Vec<Token>,
    /// Characters a name has at least when it matches.
    least: usize,
    /// It holds a `*`; without one a name has exactly `least` characters.
    open_ended: bool,
}

/// One element of a `[…]`.
enum Item {
    /// The characters from the first to the second.
    Range(char, char),
    /// `[=c=]`.
    Equivalent(char),
    /// `[:name:]`, the name between these places.
    Class(usize, usize),
    /// Stands for no character: a reversed range, a collating symbol nobody knows, or the
    /// `[` of a `[:` that nothing closes.
    Nothing,
}

/// A pattern read for its `[…]`. Where each construct ends is found once for the whole
/// pattern, so that a `[` that nothing closes costs no second look. A character that was
/// quoted is never part of the syntax.
struct Brackets<'a> {
    p: &'a [Quotable],
    /// For each place: where the next `:]`, and the next `.]`, starts at or after it.
    colon: Vec<Option<usize>>,
    dot: Vec<Option<usize>>,
    /// For each place an element could start: where the `]` that closes the set is.
    close: Vec<Option<usize>>,
}

/// Whether `p[i]` is `c` as part of the syntax.
fn is(p: &[Quotable], i: usize, c: char) -> bool {
    p.get(i) == Some(&(c, false))
}

/// For each place of `p`, the next place at or after it where `mark` is followed by `]`.
fn closers(p: &[Quotable], mark: char) -> Vec<Option<usize>> {
    let mut out = vec![None; p.len()];
    let mut next = None;
    for (i, slot) in out.iter_mut().enumerate().rev() {
        if is(p, i, mark) && is(p, i.saturating_add(1), ']') {
            next = Some(i);
        }
        *slot = next;
    }
    out
}

impl<'a> Brackets<'a> {
    fn new(p: &'a [Quotable]) -> Self {
        let mut brackets = Self {
            p,
            colon: closers(p, ':'),
            dot: closers(p, '.'),
            close: vec![None; p.len()],
        };
        for i in (0..p.len()).rev() {
            let end = if is(p, i, ']') {
                Some(i)
            } else {
                brackets
                    .element(i)
                    .and_then(|(_, next)| brackets.close.get(next).copied().flatten())
            };
            if let Some(slot) = brackets.close.get_mut(i) {
                *slot = end;
            }
        }
        brackets
    }

    /// A character, or the collating symbol `[.name.]` that stands for one, and what follows.
    /// `None` also for a `[.` that nothing closes: what holds it is then no set.
    fn symbol(&self, i: usize) -> Option<(Option<char>, usize)> {
        let (c, _) = *self.p.get(i)?;
        let inner = i.saturating_add(2);
        if is(self.p, i, '[') && is(self.p, i.saturating_add(1), '.') {
            let end = self.dot.get(inner).copied().flatten()?;
            let name: Vec<char> = self.p.get(inner..end)?.iter().map(|(c, _)| *c).collect();
            return Some((collating_symbol(&name), end.saturating_add(2)));
        }
        Some((Some(c), i.saturating_add(1)))
    }

    /// The element that starts at `i`, and where the next one does; `None` when the pattern
    /// ends inside it.
    fn element(&self, i: usize) -> Option<(Item, usize)> {
        let at = |k: usize| i.saturating_add(k);
        self.p.get(i)?;
        if is(self.p, i, '[') {
            // `[=c=]`, one character only; no locale here makes two equivalent.
            if is(self.p, at(1), '=') && is(self.p, at(3), '=') && is(self.p, at(4), ']') {
                let (c, _) = *self.p.get(at(2))?;
                return Some((Item::Equivalent(c), at(5)));
            }
            if is(self.p, at(1), ':') {
                let name = at(2);
                return Some(match self.colon.get(name).copied().flatten() {
                    Some(end) => (Item::Class(name, end), end.saturating_add(2)),
                    None => (Item::Nothing, at(1)),
                });
            }
        }
        let (low, next) = self.symbol(i)?;
        // A range, unless the `-` is the last character of the set.
        let high_at = next.saturating_add(1);
        if is(self.p, next, '-') && self.p.get(high_at).is_some() && !is(self.p, high_at, ']') {
            let (high, after) = self.symbol(high_at)?;
            return Some(match (low, high) {
                (Some(low), Some(high)) if low <= high => (Item::Range(low, high), after),
                _ => (Item::Nothing, after),
            });
        }
        Some((low.map_or(Item::Nothing, |c| Item::Range(c, c)), next))
    }

    /// The `[…]` that starts at `p[open]`, and what follows it; `None` when it is not
    /// closed.
    fn set(&self, open: usize) -> Option<(Token, usize)> {
        let after_open = open.saturating_add(1);
        let negated = is(self.p, after_open, '!') || is(self.p, after_open, '^');
        let first = after_open.saturating_add(usize::from(negated));
        // The first element may be `]` itself.
        let (mut item, mut next) = self.element(first)?;
        let end = self.close.get(next).copied().flatten()?;
        let mut ranges = Vec::new();
        let ends_on_equivalence = loop {
            let equivalence = matches!(item, Item::Equivalent(_));
            match item {
                Item::Range(low, high) => ranges.push((low, high)),
                Item::Equivalent(c) => ranges.push((c, c)),
                Item::Class(from, to) => {
                    let name: Vec<char> = self.p.get(from..to)?.iter().map(|(c, _)| *c).collect();
                    ranges.extend_from_slice(named_class(&name));
                }
                Item::Nothing => {}
            }
            if next >= end {
                break equivalence;
            }
            (item, next) = self.element(next)?;
        };
        // bash matches nothing with a negated set whose last element is an equivalence
        // class, whatever it holds: that is the empty set.
        if negated && ends_on_equivalence {
            let nothing = Token::Class {
                negated: false,
                ranges: Vec::new(),
            };
            return Some((nothing, end.saturating_add(1)));
        }
        ranges.sort_unstable();
        ranges.dedup_by(|next, kept| {
            let touches = u32::from(next.0) <= u32::from(kept.1).saturating_add(1);
            if touches {
                kept.1 = kept.1.max(next.1);
            }
            touches
        });
        Some((Token::Class { negated, ranges }, end.saturating_add(1)))
    }
}

/// The characters of the class `name` in the POSIX locale; none for a name that is no class.
fn named_class(name: &[char]) -> &'static [(char, char)] {
    const CLASSES: &[(&str, &[(char, char)])] = &[
        ("alnum", &[('0', '9'), ('A', 'Z'), ('a', 'z')]),
        ("alpha", &[('A', 'Z'), ('a', 'z')]),
        ("ascii", &[('\0', '\x7f')]),
        ("blank", &[('\t', '\t'), (' ', ' ')]),
        ("cntrl", &[('\0', '\x1f'), ('\x7f', '\x7f')]),
        ("digit", &[('0', '9')]),
        ("graph", &[('!', '~')]),
        ("lower", &[('a', 'z')]),
        ("print", &[(' ', '~')]),
        ("punct", &[('!', '/'), (':', '@'), ('[', '`'), ('{', '~')]),
        ("space", &[('\t', '\r'), (' ', ' ')]),
        ("upper", &[('A', 'Z')]),
        ("word", &[('0', '9'), ('A', 'Z'), ('_', '_'), ('a', 'z')]),
        ("xdigit", &[('0', '9'), ('A', 'F'), ('a', 'f')]),
    ];
    CLASSES
        .iter()
        .find(|(known, _)| known.chars().eq(name.iter().copied()))
        .map_or(&[], |(_, ranges)| ranges)
}

/// The character a collating symbol stands for: itself, or its name in the POSIX portable
/// character set.
fn collating_symbol(name: &[char]) -> Option<char> {
    const NAMES: &[(&str, char)] = &[
        ("NUL", '\0'),
        ("alert", '\x07'),
        ("backspace", '\x08'),
        ("tab", '\t'),
        ("newline", '\n'),
        ("vertical-tab", '\x0b'),
        ("form-feed", '\x0c'),
        ("carriage-return", '\r'),
        ("space", ' '),
        ("exclamation-mark", '!'),
        ("quotation-mark", '"'),
        ("number-sign", '#'),
        ("dollar-sign", '$'),
        ("percent-sign", '%'),
        ("ampersand", '&'),
        ("apostrophe", '\''),
        ("left-parenthesis", '('),
        ("right-parenthesis", ')'),
        ("asterisk", '*'),
        ("plus-sign", '+'),
        ("comma", ','),
        ("hyphen", '-'),
        ("hyphen-minus", '-'),
        ("period", '.'),
        ("full-stop", '.'),
        ("slash", '/'),
        ("solidus", '/'),
        ("zero", '0'),
        ("one", '1'),
        ("two", '2'),
        ("three", '3'),
        ("four", '4'),
        ("five", '5'),
        ("six", '6'),
        ("seven", '7'),
        ("eight", '8'),
        ("nine", '9'),
        ("colon", ':'),
        ("semicolon", ';'),
        ("less-than-sign", '<'),
        ("equals-sign", '='),
        ("greater-than-sign", '>'),
        ("question-mark", '?'),
        ("commercial-at", '@'),
        ("left-square-bracket", '['),
        ("backslash", '\\'),
        ("reverse-solidus", '\\'),
        ("right-square-bracket", ']'),
        ("circumflex", '^'),
        ("circumflex-accent", '^'),
        ("underscore", '_'),
        ("low-line", '_'),
        ("grave-accent", '`'),
        ("left-brace", '{'),
        ("left-curly-bracket", '{'),
        ("vertical-line", '|'),
        ("right-brace", '}'),
        ("right-curly-bracket", '}'),
        ("tilde", '~'),
        ("DEL", '\x7f'),
    ];
    if let [c] = name {
        return Some(*c);
    }
    NAMES
        .iter()
        .find(|(known, _)| known.chars().eq(name.iter().copied()))
        .map(|(_, c)| *c)
}

impl Pattern {
    /// `classes`: the pattern is the shell's, where `[…]` is a set of characters and a
    /// backslash makes the next one stand for itself; otherwise both stand for themselves.
    pub(crate) fn new(pattern: &str, classes: bool) -> Self {
        let p = read_escapes(pattern, classes);
        let brackets = (classes && p.contains(&('[', false))).then(|| Brackets::new(&p));
        let mut tokens = Vec::new();
        let (mut least, mut open_ended) = (0usize, false);
        let mut i = 0usize;
        while let Some(&(c, quoted)) = p.get(i) {
            let mut after = i.saturating_add(1);
            let token = match c {
                _ if quoted => Token::One(c),
                '*' => Token::Star,
                '?' => Token::Any,
                '[' if classes => match brackets.as_ref().and_then(|b| b.set(i)) {
                    Some((token, end)) => {
                        after = end;
                        token
                    }
                    None => Token::One('['),
                },
                other => Token::One(other),
            };
            if matches!(token, Token::Star) {
                open_ended = true;
                if !matches!(tokens.last(), Some(Token::Star)) {
                    tokens.push(token);
                }
            } else {
                least = least.saturating_add(1);
                tokens.push(token);
            }
            i = after;
        }
        Self {
            tokens,
            least,
            open_ended,
        }
    }

    /// Whether `name` matches; `None` when finding out takes more than is left in `work`.
    ///
    /// A name that is too short, or too long for a pattern without `*`, is turned down at
    /// once, so the pattern that is walked is no more than twice as long as the name.
    pub(crate) fn matches(&self, name: &[char], work: &mut u64) -> Option<bool> {
        if !take(work, 1) {
            return None;
        }
        if name.len() < self.least || (!self.open_ended && name.len() != self.least) {
            return Some(false);
        }
        let (mut pi, mut ni) = (0usize, 0usize);
        // The last `*` met, and how much of the name it has swallowed.
        let mut star: Option<(usize, usize)> = None;
        while let Some(&c) = name.get(ni) {
            let mut cost = 1usize;
            let taken = match self.tokens.get(pi) {
                Some(Token::Star) => {
                    if !take(work, cost) {
                        return None;
                    }
                    star = Some((pi, ni));
                    pi = pi.saturating_add(1);
                    continue;
                }
                Some(Token::Any) => true,
                Some(Token::One(x)) => *x == c,
                Some(Token::Class { negated, ranges }) => {
                    let halvings = ranges.len().checked_ilog2().unwrap_or(0);
                    cost = cost.saturating_add(usize::try_from(halvings).unwrap_or(0));
                    let after = ranges.partition_point(|(low, _)| *low <= c);
                    let inside = after
                        .checked_sub(1)
                        .and_then(|i| ranges.get(i))
                        .is_some_and(|(_, high)| c <= *high);
                    inside != *negated
                }
                None => false,
            };
            if !take(work, cost) {
                return None;
            }
            match (taken, star) {
                (true, _) => {
                    pi = pi.saturating_add(1);
                    ni = ni.saturating_add(1);
                }
                (false, Some((at, from))) => {
                    pi = at.saturating_add(1);
                    ni = from.saturating_add(1);
                    star = Some((at, ni));
                }
                (false, None) => return Some(false),
            }
        }
        let rest = self.tokens.get(pi..).unwrap_or(&[]);
        Some(rest.iter().all(|t| matches!(t, Token::Star)))
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    fn chars(s: &str) -> Vec<char> {
        s.chars().collect()
    }

    fn matched(pattern: &str, name: &str) -> bool {
        let mut work = u64::MAX;
        Pattern::new(pattern, true)
            .matches(&chars(name), &mut work)
            .unwrap()
    }

    /// Characters of work `pattern` takes on `name`.
    fn cost(pattern: &str, name: &str) -> u64 {
        let mut work = u64::MAX;
        Pattern::new(pattern, true).matches(&chars(name), &mut work);
        u64::MAX - work
    }

    /// The word with nothing quoted.
    fn unquoted(s: &str) -> Vec<Quotable> {
        s.chars().map(|c| (c, false)).collect()
    }

    fn expanded(word: &str, room: usize, work: &mut u64) -> Option<Vec<String>> {
        let made = braces(&unquoted(word), room, work)?;
        Some(
            made.iter()
                .map(|w| w.iter().map(|(c, _)| *c).collect())
                .collect(),
        )
    }

    /// Expected values: what bash 5.2 makes of the same words.
    #[test]
    fn shell_patterns() {
        for (pattern, name, want) in [
            ("[ab]1.log", "a1.log", true),
            ("[ab]1.log", "c1.log", false),
            ("[!b]*.log", "a1.log", true),
            ("[!b]*.log", "b1.log", false),
            ("[^b]x", "bx", false),
            ("[a-c]?", "b9", true),
            ("[a-c]?", "d9", false),
            ("[]x]", "]", true),
            ("[x-]", "-", true),
            ("[z-a]", "m", false),
            ("[a-mc-z]", "n", true),
            ("[ab", "[ab", true),
            ("[]", "[]", true),
            ("[[:digit:]]", "7", true),
            ("[![:alpha:]]", "7", true),
            ("[[:bogus:]]", "b", false),
            ("[[:alpha]", "a", true),
            ("[[:alpha]", "[", false),
            ("[[:alpha:]", "[a", true),
            ("[[=a=]]", "a", true),
            ("[[.hyphen.]]", "-", true),
            ("[a-[.c.]]", "b", true),
            ("[[:digit:]-z]", "z", true),
            ("[[:digit:]-z]", "y", false),
            ("[^][.]", "=", false),
            ("[[:digit:]-z]", "-", true),
            ("[a-[:digit:]]", "d]", true),
            ("[a-[:digit:]]", "d", false),
            ("[[=ab=]]", "a]", true),
            // A quoted character is never part of the syntax.
            ("[a\\-z]", "-", true),
            ("[a\\-z]", "b", false),
            ("[\\!a]", "!", true),
            ("[a\\]]", "]", true),
            ("[\\^a]", "a", true),
            ("[[\\:digit:]]", "7", false),
            ("[a-\\z]", "c", true),
            ("[\\--z]", ":", true),
            ("\\*", "*", true),
            ("\\*", "a", false),
            // A negated set that ends in an equivalence class matches nothing.
            ("[![=a=]]", "b", false),
            ("[^:[=a=]]", "b", false),
            ("[!b[=a=]]", "c", false),
            ("[![=a=][=b=]]", "c", false),
            ("[![=a=]b]", "c", true),
            ("[![=a=]b]", "a", false),
            ("[![=a=]-z]", "c", true),
            ("[![=a=][:digit:]]", "c", true),
            ("[![:digit:][=a=]]", "c", false),
            ("*[0-9].l*g", "a1b2.long", true),
            ("**a**", "a", true),
            ("*", "", true),
            ("a*b", "acd", false),
            ("a?", "a", false),
        ] {
            assert_eq!(matched(pattern, name), want, "{pattern} {name}");
        }
    }

    #[test]
    fn braces_expand_as_the_shell_does() {
        let expand = |word: &str| {
            let mut work = u64::MAX;
            expanded(word, 256, &mut work).unwrap()
        };
        for (word, want) in [
            ("{a,b}.log", "a.log b.log"),
            ("x{1,{2,3}}y", "x1y x2y x3y"),
            ("{a,b}{1,2}", "a1 a2 b1 b2"),
            ("{{a,b}}", "{a} {b}"),
            ("{a,b{c,d}", "{a,bc {a,bd"),
            ("{a,{b}", "{a,{b}"),
            // A `}` does not close a group that has no comma of its own yet.
            ("{x}y,z}", "x}y z"),
            ("{x}y}z,w}", "x}y}z w"),
            ("{a}b,c}", "a}b c"),
            ("a{b}c,d}e", "ab}ce ade"),
            ("{x}{a,b}", "{x}a {x}b"),
            ("{x}{y,z}", "{x}y {x}z"),
            ("{x}y,{a,b}}", "x}y a b"),
            ("{a}{b}c,d}", "a}{b}c d"),
            ("{a,b}}", "a} b}"),
            ("{{a,b}", "{a {b"),
            ("{x,y}z}", "xz} yz}"),
            ("{a,b{c}d,e}", "a b{c}d e"),
            ("{a{},b}", "a{} b"),
            // `{}` is left alone where a word starts, and only there.
            ("{},a}", "{},a}"),
            ("{}{a,b}", "{}a {}b"),
            ("{a,b}{},c}", "a{},c} b{},c}"),
            ("a{}b,c}", "a}b ac"),
            ("}{a,b}", "}a }b"),
            ("a{,}b", "ab ab"),
            ("{a}", "{a}"),
            ("},{", "},{"),
        ] {
            assert_eq!(expand(word).join(" "), want, "{word}");
        }
        let mut work = u64::MAX;
        assert_eq!(expanded("{a,b,c}", 2, &mut work), None);
        // Nesting takes no stack.
        let deep = format!("{}{}", "{,".repeat(2000), "}".repeat(2000));
        assert_eq!(
            expanded(&deep, 4000, &mut work).map(|w| w.len()),
            Some(2001)
        );
        // A quoted comma or brace is a character like any other.
        let quoted: Vec<Quotable> = vec![
            ('{', false),
            ('a', false),
            (',', true),
            ('b', false),
            ('}', false),
        ];
        assert_eq!(braces(&quoted, 8, &mut work), Some(vec![quoted.clone()]));
    }

    /// Unmatched braces and brackets are read once, however many there are.
    #[test]
    fn what_is_not_closed_is_read_once() {
        let open = "{".repeat(8000);
        let mut work = 1 << 30;
        assert_eq!(expanded(&open, 256, &mut work), Some(vec![open.clone()]));
        assert_eq!((1 << 30) - work, 8000);
        // Eight groups in front of them: each of the 256 results is one walk, and the work
        // is what is written, not the square of it.
        let word = format!("{}{}", "{a,b}".repeat(8), "{".repeat(800));
        let mut work = 1 << 30;
        assert_eq!(expanded(&word, 256, &mut work).map(|w| w.len()), Some(256));
        let walked = (1 << 30) - work;
        assert!(walked < 257 * 900, "{walked}");
        // Past what there is to spend, the word is given up.
        let mut work = 100_000;
        assert_eq!(expanded(&word, 256, &mut work), None);
        assert_eq!(work, 0);
    }

    /// A name costs what its own length calls for, however long the pattern is.
    #[test]
    fn a_long_pattern_does_not_make_a_name_dearer() {
        let name = "[".repeat(252);
        // Far too many `[` for the name: turned down at once.
        assert_eq!(cost(&format!("*{}", "[".repeat(3900)), &name), 1);
        // A class of thousands of characters is searched, not walked.
        let set = format!("*[{}]", "ab".repeat(2000));
        assert!(cost(&set, &name) < 3 * 252, "{}", cost(&set, &name));
        let stars = "*".repeat(4000);
        assert!(cost(&stars, &name) <= 254, "{}", cost(&stars, &name));
        // Backtracking is what it is, and is counted: here about 30 tries at each of the
        // name's characters.
        let slow = format!("*{}b", "a".repeat(30));
        let spent = cost(&slow, &"a".repeat(255));
        assert!((4000..12_000).contains(&spent), "{spent}");
        // It stops where the work runs out.
        let mut work = 1000;
        let name = chars(&"a".repeat(255));
        assert_eq!(Pattern::new(&slow, true).matches(&name, &mut work), None);
        assert_eq!(work, 0);
    }

    /// Whether `p` matches `n`, by trying every way.
    fn slowly(p: &[char], n: &[char]) -> bool {
        match p.first() {
            None => n.is_empty(),
            Some('*') => (0..=n.len()).any(|skip| slowly(&p[1..], &n[skip..])),
            Some('[') => match slow_class(p, n.first().copied()) {
                Some((taken, len)) => taken && slowly(&p[len..], &n[1..]),
                None => n.first() == Some(&'[') && slowly(&p[1..], &n[1..]),
            },
            Some(&c) => n.first().is_some_and(|&x| c == '?' || c == x) && slowly(&p[1..], &n[1..]),
        }
    }

    fn slow_class(p: &[char], c: Option<char>) -> Option<(bool, usize)> {
        let negated = matches!(p.get(1), Some('!' | '^'));
        let first = if negated { 2 } else { 1 };
        let (mut i, mut found) = (first, false);
        loop {
            let low = *p.get(i)?;
            if low == ']' && i > first {
                return Some((c.is_some() && found != negated, i + 1));
            }
            match (p.get(i + 1), p.get(i + 2)) {
                (Some('-'), Some(&high)) if high != ']' => {
                    found |= c.is_some_and(|c| (low..=high).contains(&c));
                    i += 3;
                }
                _ => {
                    found |= c == Some(low);
                    i += 1;
                }
            }
        }
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(2000))]

        #[test]
        fn matching_agrees_with_trying_every_way(
            pattern in "[a-c*?!^\\[\\]-]{0,10}",
            name in "[a-c\\[\\]!-]{0,8}",
        ) {
            prop_assert_eq!(matched(&pattern, &name), slowly(&chars(&pattern), &chars(&name)));
        }

        /// The work for a name is bounded by the square of its length, whatever the pattern.
        #[test]
        fn a_name_bounds_the_work(pattern in "[ab*?\\[\\]-]{0,200}", name in "[ab]{0,16}") {
            let n = u64::try_from(name.len()).unwrap();
            prop_assert!(cost(&pattern, &name) <= 8 * (n + 1) * (n + 1));
        }

        #[test]
        fn words_never_panic(word in "[a{},.:=!\\[\\]*?-]{0,64}", room in 0usize..64, budget in 0u64..4096) {
            let mut work = budget;
            if let Some(words) = expanded(&word, room, &mut work) {
                prop_assert!(words.len() <= room.max(1));
            }
            prop_assert!(work <= budget);
            let mut work = budget;
            let _ = Pattern::new(&word, true).matches(&chars(&word), &mut work);
        }
    }
}
