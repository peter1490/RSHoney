//! `sed`: a parser and an interpreter of the whole command set of GNU sed, with the parts
//! BusyBox lacks switched off by the dialect. Pure functions over bytes: files are read
//! before the script runs and written after it, so nothing here touches the shell.

use super::text;
use crate::meter::Meter;
use regex::bytes::Regex;
use std::collections::BTreeMap;

/// Commands one script may hold.
const MAX_COMMANDS: usize = 512;
/// Nesting of `{` in one script.
const MAX_DEPTH: usize = 32;
/// Files a script may name in `r`, `R`, `w` and `W`.
const MAX_FILES: usize = 16;
/// Regular expressions one script may hold; each compiles to a matcher of up to a megabyte.
const MAX_REGEXES: usize = 64;

/// Which `sed` is emulated.
#[derive(Clone, Copy, Debug)]
pub(super) struct Flavor {
    /// The GNU extensions: `\U`, `first~step`, `0,/re/`, `q 5`, `F`, `R`, `Q`, `z` and the
    /// others BusyBox refuses.
    pub gnu: bool,
    /// BusyBox lets pass what GNU refuses: stray braces, an empty label, address 0, `a`
    /// without text, a reference to a group that is not there.
    pub lenient: bool,
}

/// Why a script does not parse or run: the dialect key, the character it stopped at (from 1),
/// the number of the `-e` expression and the text the message quotes.
#[derive(Debug)]
pub(super) struct Error {
    pub key: &'static str,
    pub at: usize,
    pub expression: usize,
    pub command: String,
}

enum Address {
    Line(u64),
    Last,
    /// `first~step`.
    Step {
        first: u64,
        step: u64,
    },
    /// An index into [`Script::regexes`]; `None` is the empty pattern: the last one used.
    Regex(Option<usize>),
    /// `addr,+N`.
    Plus(u64),
    /// `addr,~N`.
    Multiple(u64),
}

enum Piece {
    Text(Vec<u8>),
    Group(usize),
    Upper,
    Lower,
    UpperOne,
    LowerOne,
    End,
}

struct Subst {
    regex: Option<usize>,
    pieces: Vec<Piece>,
    global: bool,
    nth: u64,
    print: bool,
    write: Option<String>,
    /// The highest group the replacement names.
    groups: usize,
}

enum Op {
    /// `{`: jump past the matching `}` when not selected.
    Block {
        end: usize,
    },
    EndBlock,
    Label,
    Branch(Option<usize>),
    BranchIf(Option<usize>),
    BranchUnless(Option<usize>),
    Substitute(Box<Subst>),
    Translate(Vec<(char, char)>),
    Delete,
    DeleteFirst,
    Print,
    PrintFirst,
    Next,
    NextAppend,
    Get,
    GetAppend,
    Hold,
    HoldAppend,
    Exchange,
    Number,
    Append(Vec<u8>),
    Insert(Vec<u8>),
    Change(Vec<u8>),
    ReadFile(String),
    ReadLine(String),
    Write(String),
    WriteFirst(String),
    Quit(u8),
    QuitSilent(u8),
    List(usize),
    Zap,
    FileName,
}

struct Command {
    from: Option<Address>,
    to: Option<Address>,
    negate: bool,
    op: Op,
}

/// A parsed script.
pub(super) struct Script {
    commands: Vec<Command>,
    regexes: Vec<(Regex, String)>,
    flavor: Flavor,
}

/// What a script names that has to be read before it runs or written after.
#[derive(Default)]
pub(super) struct Files {
    pub read: Vec<String>,
    pub write: Vec<String>,
}

/// What a run gave.
#[derive(Default)]
pub(super) struct Run {
    pub out: Vec<u8>,
    pub err: Vec<u8>,
    /// The files `w` and `W` name, in the order the script names them.
    pub written: Vec<(String, Vec<u8>)>,
    /// The status of `q` and `Q`.
    pub status: Option<u8>,
    pub failed: Option<Error>,
    pub truncated: bool,
    /// The most the pattern space, the hold space and the text waiting for the end of a
    /// cycle held together.
    pub peak: usize,
}

/// One line of input.
pub(super) struct Line<'a> {
    pub text: &'a [u8],
    /// Whether the delimiter followed it.
    pub ended: bool,
    /// Index into [`Input::names`].
    pub file: usize,
}

/// What a script runs over.
pub(super) struct Input<'a> {
    pub lines: Vec<Line<'a>>,
    pub names: Vec<String>,
}

impl<'a> Input<'a> {
    pub(super) fn new() -> Self {
        Self {
            lines: Vec::new(),
            names: Vec::new(),
        }
    }

    pub(super) fn push(&mut self, name: &str, data: &'a [u8], delimiter: u8) {
        let file = self.names.len();
        self.names.push(name.to_owned());
        for chunk in data.split_inclusive(|c| *c == delimiter) {
            let (text, ended) = match chunk.strip_suffix(&[delimiter]) {
                Some(t) => (t, true),
                None => (chunk, false),
            };
            self.lines.push(Line { text, ended, file });
        }
    }
}

struct Parser<'a> {
    s: &'a [u8],
    i: usize,
    extended: bool,
    flavor: Flavor,
    /// Where each `-e` expression starts.
    starts: &'a [usize],
    regexes: Vec<(Regex, String)>,
}

impl Script {
    /// Parses the expressions of `-e` (or the one operand) as one script.
    pub(super) fn parse(
        expressions: &[Vec<u8>],
        extended: bool,
        flavor: Flavor,
    ) -> Result<Self, Error> {
        let mut s = Vec::new();
        let mut starts = Vec::new();
        for e in expressions {
            starts.push(s.len());
            s.extend_from_slice(e);
            s.push(b'\n');
        }
        s.pop();
        let parser = Parser {
            s: &s,
            i: 0,
            extended,
            flavor,
            starts: &starts,
            regexes: Vec::new(),
        };
        parser.script()
    }

    /// The files the script names.
    pub(super) fn files(&self) -> Files {
        let mut f = Files::default();
        let add = |list: &mut Vec<String>, name: &String| {
            if !list.contains(name) {
                list.push(name.clone());
            }
        };
        for c in &self.commands {
            match &c.op {
                Op::ReadFile(n) | Op::ReadLine(n) => add(&mut f.read, n),
                Op::Write(n) | Op::WriteFirst(n) => add(&mut f.write, n),
                Op::Substitute(s) => {
                    if let Some(n) = &s.write {
                        add(&mut f.write, n);
                    }
                }
                _ => {}
            }
        }
        f
    }
}

impl Parser<'_> {
    fn error(&self, key: &'static str, command: &[u8]) -> Error {
        let end = self.i.min(self.s.len());
        let expression = self.starts.iter().rposition(|s| *s <= end).unwrap_or(0);
        let start = self.starts.get(expression).copied().unwrap_or(0);
        Error {
            key,
            at: end.saturating_sub(start),
            expression: expression + 1,
            command: String::from_utf8_lossy(command).into_owned(),
        }
    }

    fn peek(&self) -> Option<u8> {
        self.s.get(self.i).copied()
    }

    fn next(&mut self) -> Option<u8> {
        let c = self.peek();
        self.i += usize::from(c.is_some());
        c
    }

    fn skip(&mut self, set: &[u8]) {
        while self.peek().is_some_and(|c| set.contains(&c)) {
            self.i += 1;
        }
    }

    /// Text up to an unescaped `end`, which is consumed; `\end` stands for `end`, other
    /// escapes stay as written.
    fn until(&mut self, end: u8, newline_ok: bool) -> Option<Vec<u8>> {
        let mut out = Vec::new();
        loop {
            match self.next()? {
                c if c == end => return Some(out),
                b'\\' => {
                    let c = self.next()?;
                    if c != end {
                        out.push(b'\\');
                    }
                    out.push(c);
                }
                b'\n' if !newline_ok => {
                    self.i -= 1;
                    return None;
                }
                c => out.push(c),
            }
        }
    }

    fn number(&mut self) -> u64 {
        let mut n = 0u64;
        while let Some(d) = self.peek().filter(u8::is_ascii_digit) {
            n = n.saturating_mul(10).saturating_add(u64::from(d - b'0'));
            self.i += 1;
        }
        n
    }

    /// Compiles a pattern; the empty one stands for the last used.
    fn regex(&mut self, pattern: &[u8], icase: bool) -> Result<Option<usize>, Error> {
        if pattern.is_empty() {
            return Ok(None);
        }
        if self.regexes.len() >= MAX_REGEXES {
            return Err(self.error("bad_regex", b""));
        }
        let pattern = String::from_utf8_lossy(pattern).into_owned();
        match text::matcher(&pattern, false, self.extended, icase, false) {
            Ok(re) => {
                self.regexes.push((re, pattern));
                Ok(Some(self.regexes.len() - 1))
            }
            Err(_) => Err(self.error("bad_regex", b"")),
        }
    }

    fn address(&mut self) -> Result<Option<Address>, Error> {
        match self.peek() {
            Some(b'$') => {
                self.i += 1;
                Ok(Some(Address::Last))
            }
            Some(c) if c.is_ascii_digit() => {
                let n = self.number();
                if self.flavor.gnu && self.peek() == Some(b'~') {
                    self.i += 1;
                    let step = self.number();
                    return Ok(Some(Address::Step { first: n, step }));
                }
                Ok(Some(Address::Line(n)))
            }
            Some(c @ (b'/' | b'\\')) => {
                self.i += 1;
                let end = if c == b'/' {
                    b'/'
                } else {
                    self.next().unwrap_or(b'/')
                };
                let Some(pattern) = self.until(end, false) else {
                    return Err(self.error("unterminated_address", b""));
                };
                let mut icase = false;
                while matches!(self.peek(), Some(b'I' | b'M')) {
                    icase |= self.next() == Some(b'I');
                }
                Ok(Some(Address::Regex(self.regex(&pattern, icase)?)))
            }
            _ => Ok(None),
        }
    }

    /// The second address of a range, which may also be `+N` or `~N`.
    fn second_address(&mut self) -> Result<Option<Address>, Error> {
        self.skip(b" \t");
        match self.peek() {
            Some(b'+') => {
                self.i += 1;
                Ok(Some(Address::Plus(self.number())))
            }
            Some(b'~') if self.flavor.gnu => {
                self.i += 1;
                Ok(Some(Address::Multiple(self.number())))
            }
            _ => self.address(),
        }
    }

    /// The rest of the line: a file name.
    fn file_name(&mut self) -> Result<String, Error> {
        self.skip(b" \t");
        let mut out = Vec::new();
        while let Some(c) = self.peek().filter(|c| *c != b'\n') {
            out.push(c);
            self.i += 1;
        }
        if out.is_empty() {
            return Err(self.error("no_filename", b""));
        }
        Ok(super::octets::decode(&out))
    }

    fn substitute(&mut self) -> Result<Op, Error> {
        let Some(end) = self.next().filter(|c| *c != b'\\' && *c != b'\n') else {
            return Err(self.error("unterminated_command", b"s"));
        };
        let Some(pattern) = self.until(end, false) else {
            return Err(self.error("unterminated_command", b"s"));
        };
        let Some(with) = self.until(end, false) else {
            return Err(self.error("unterminated_command", b"s"));
        };
        let (mut global, mut print, mut icase, mut nth) = (false, false, false, 0u64);
        let mut write = None;
        while let Some(c) = self.peek() {
            match c {
                b'g' => global = true,
                b'p' => print = true,
                b'i' | b'I' => icase = true,
                b'm' | b'M' if self.flavor.gnu => {}
                b'0'..=b'9' => nth = self.number(),
                // `e` runs the pattern space as a command: not emulated.
                b'e' if self.flavor.gnu => return Err(self.error("unknown_command", b"e")),
                b'w' => {
                    self.i += 1;
                    write = Some(self.file_name()?);
                    break;
                }
                b';' | b'\n' | b' ' | b'\t' | b'}' | b'#' => break,
                _ => {
                    self.i += 1;
                    return Err(self.error("bad_flag", &[c]));
                }
            }
            if c.is_ascii_digit() {
                continue;
            }
            self.i += 1;
        }
        // BusyBox takes `3g` as `g`.
        if self.flavor.lenient && global {
            nth = 0;
        }
        let regex = self.regex(&pattern, icase)?;
        let (pieces, groups) = self.replacement(&with);
        if let Some(i) = regex {
            let have = self.regexes.get(i).map_or(1, |r| r.0.captures_len());
            if groups >= have && !self.flavor.lenient {
                return Err(self.error("bad_reference", groups.to_string().as_bytes()));
            }
        }
        Ok(Op::Substitute(Box::new(Subst {
            regex,
            pieces,
            global,
            nth,
            print,
            write,
            groups,
        })))
    }

    fn replacement(&self, with: &[u8]) -> (Vec<Piece>, usize) {
        let mut pieces = Vec::new();
        let mut plain = Vec::new();
        let mut groups = 0;
        let mut it = with.iter().copied();
        let push = |pieces: &mut Vec<Piece>, plain: &mut Vec<u8>, piece: Piece| {
            if !plain.is_empty() {
                pieces.push(Piece::Text(std::mem::take(plain)));
            }
            pieces.push(piece);
        };
        while let Some(c) = it.next() {
            match c {
                b'&' => push(&mut pieces, &mut plain, Piece::Group(0)),
                b'\\' => match it.next() {
                    Some(d @ b'0'..=b'9') => {
                        let g = usize::from(d - b'0');
                        groups = groups.max(g);
                        push(&mut pieces, &mut plain, Piece::Group(g));
                    }
                    Some(b'n') => plain.push(b'\n'),
                    Some(b't') => plain.push(b'\t'),
                    Some(b'r') => plain.push(b'\r'),
                    Some(b'U') if self.flavor.gnu => push(&mut pieces, &mut plain, Piece::Upper),
                    Some(b'L') if self.flavor.gnu => push(&mut pieces, &mut plain, Piece::Lower),
                    Some(b'E') if self.flavor.gnu => push(&mut pieces, &mut plain, Piece::End),
                    Some(b'u') if self.flavor.gnu => {
                        push(&mut pieces, &mut plain, Piece::UpperOne);
                    }
                    Some(b'l') if self.flavor.gnu => {
                        push(&mut pieces, &mut plain, Piece::LowerOne);
                    }
                    Some(d) => plain.push(d),
                    None => plain.push(b'\\'),
                },
                c => plain.push(c),
            }
        }
        if !plain.is_empty() {
            pieces.push(Piece::Text(plain));
        }
        (pieces, groups)
    }

    /// `y/abc/xyz/`.
    fn translate(&mut self) -> Result<Op, Error> {
        let Some(end) = self.next().filter(|c| *c != b'\\' && *c != b'\n') else {
            return Err(self.error("unterminated_y", b"y"));
        };
        let (Some(a), Some(b)) = (self.until(end, true), self.until(end, true)) else {
            return Err(self.error("unterminated_y", b"y"));
        };
        let unescape = |raw: &[u8]| {
            let text = super::octets::decode(raw);
            let mut out = Vec::new();
            let mut it = text.chars();
            while let Some(c) = it.next() {
                if c != '\\' {
                    out.push(c);
                    continue;
                }
                match it.next() {
                    Some('n') => out.push('\n'),
                    Some('t') => out.push('\t'),
                    Some(d) => out.push(d),
                    None => out.push('\\'),
                }
            }
            out
        };
        let (a, b) = (unescape(&a), unescape(&b));
        if a.len() != b.len() && !self.flavor.lenient {
            return Err(self.error("y_length", b"y"));
        }
        Ok(Op::Translate(a.into_iter().zip(b).collect()))
    }

    /// The text of `a`, `i` and `c`, in the one-line form or after `\`.
    fn text(&mut self) -> Result<Vec<u8>, Error> {
        self.skip(b" \t");
        let mut continued = false;
        if self.peek() == Some(b'\\') {
            self.i += 1;
            continued = true;
            if self.peek() == Some(b'\n') {
                self.i += 1;
            }
        }
        if !continued && matches!(self.peek(), None | Some(b'\n')) {
            if !self.flavor.lenient {
                return Err(self.error("expected_backslash", b""));
            }
            return Ok(b"\n".to_vec());
        }
        let mut out = Vec::new();
        while let Some(c) = self.next() {
            match c {
                b'\n' => break,
                b'\\' => match self.next() {
                    Some(b'n') => out.push(b'\n'),
                    Some(b't') => out.push(b'\t'),
                    Some(d) => out.push(d),
                    None => {}
                },
                c => out.push(c),
            }
        }
        out.push(b'\n');
        Ok(out)
    }

    fn label(&mut self) -> Vec<u8> {
        self.skip(b" \t");
        let mut out = Vec::new();
        while let Some(c) = self.peek().filter(|c| !matches!(c, b'\n' | b';')) {
            out.push(c);
            self.i += 1;
        }
        while out.last().is_some_and(|c| *c == b' ' || *c == b'\t') {
            out.pop();
        }
        out
    }

    fn script(mut self) -> Result<Script, Error> {
        let mut commands: Vec<Command> = Vec::new();
        // Open `{`, and the jumps still to be given a place.
        let mut open: Vec<usize> = Vec::new();
        let mut labels: BTreeMap<Vec<u8>, usize> = BTreeMap::new();
        let mut jumps: Vec<(usize, Vec<u8>)> = Vec::new();
        let mut files = 0usize;
        loop {
            self.skip(b" \t\n;");
            if self.peek().is_none() {
                break;
            }
            if commands.len() >= MAX_COMMANDS {
                return Err(self.error("unknown_command", b""));
            }
            if self.peek() == Some(b'#') {
                while self.next().is_some_and(|c| c != b'\n') {}
                continue;
            }
            let from = self.address()?;
            let mut to = None;
            if from.is_some() && self.peek() == Some(b',') {
                self.i += 1;
                to = self.second_address()?;
                if to.is_none() {
                    return Err(self.error("unexpected_comma", b","));
                }
            }
            self.skip(b" \t");
            if matches!(from, Some(Address::Line(0)))
                && !matches!(to, Some(Address::Regex(_)) if self.flavor.gnu)
                && !self.flavor.lenient
            {
                return Err(self.error("address_zero", b""));
            }
            let mut negate = false;
            while self.peek() == Some(b'!') {
                self.i += 1;
                if negate && !self.flavor.lenient {
                    return Err(self.error("multiple_negation", b"!"));
                }
                if negate {
                    return Err(self.error("unknown_command", b"!"));
                }
                negate = true;
                self.skip(b" \t");
            }
            let Some(c) = self.next() else {
                return Err(self.error("missing_command", b""));
            };
            let gnu_only = matches!(c, b'F' | b'R' | b'Q' | b'W' | b'z' | b'e' | b'v');
            if gnu_only && !self.flavor.gnu {
                return Err(self.error("unknown_command", &[c]));
            }
            let mut ends_itself = true;
            let op = match c {
                b'{' => {
                    if open.len() >= MAX_DEPTH {
                        return Err(self.error("unmatched_brace", b"{"));
                    }
                    open.push(commands.len());
                    ends_itself = false;
                    Op::Block { end: usize::MAX }
                }
                b'}' => {
                    match open.pop() {
                        Some(at) => {
                            let end = commands.len() + 1;
                            if let Some(Command {
                                op: Op::Block { end: slot },
                                ..
                            }) = commands.get_mut(at)
                            {
                                *slot = end;
                            }
                        }
                        None if self.flavor.lenient => {}
                        None => return Err(self.error("unexpected_brace", b"}")),
                    }
                    Op::EndBlock
                }
                b':' => {
                    if from.is_some() && !self.flavor.lenient {
                        return Err(self.error("label_address", b":"));
                    }
                    let name = self.label();
                    if name.is_empty() && !self.flavor.lenient {
                        return Err(self.error("lacks_label", b":"));
                    }
                    labels.insert(name, commands.len());
                    Op::Label
                }
                b'b' | b't' | b'T' => {
                    let name = self.label();
                    if !name.is_empty() {
                        jumps.push((commands.len(), name));
                    }
                    match c {
                        b'b' => Op::Branch(None),
                        b't' => Op::BranchIf(None),
                        _ => Op::BranchUnless(None),
                    }
                }
                b's' => self.substitute()?,
                b'y' => self.translate()?,
                b'd' => Op::Delete,
                b'D' => Op::DeleteFirst,
                b'p' => Op::Print,
                b'P' => Op::PrintFirst,
                b'n' => Op::Next,
                b'N' => Op::NextAppend,
                b'g' => Op::Get,
                b'G' => Op::GetAppend,
                b'h' => Op::Hold,
                b'H' => Op::HoldAppend,
                b'x' => Op::Exchange,
                b'=' => Op::Number,
                b'v' => {
                    let _ = self.label();
                    Op::Label
                }
                b'z' => Op::Zap,
                b'F' => Op::FileName,
                b'a' | b'i' | b'c' => {
                    ends_itself = false;
                    let text = self.text()?;
                    match c {
                        b'a' => Op::Append(text),
                        b'i' => Op::Insert(text),
                        _ => Op::Change(text),
                    }
                }
                b'r' | b'R' | b'w' | b'W' => {
                    ends_itself = false;
                    files += 1;
                    if files > MAX_FILES {
                        return Err(self.error("unknown_command", &[c]));
                    }
                    let name = self.file_name()?;
                    match c {
                        b'r' => Op::ReadFile(name),
                        b'R' => Op::ReadLine(name),
                        b'w' => Op::Write(name),
                        _ => Op::WriteFirst(name),
                    }
                }
                b'q' | b'Q' | b'l' => {
                    self.skip(b" \t");
                    let with_number =
                        self.flavor.gnu && self.peek().is_some_and(|d| d.is_ascii_digit());
                    let n = if with_number { self.number() } else { 0 };
                    let status = u8::try_from(n % 256).unwrap_or(0);
                    match c {
                        b'q' => Op::Quit(status),
                        b'Q' => Op::QuitSilent(status),
                        _ => Op::List(if with_number {
                            usize::try_from(n).unwrap_or(70)
                        } else {
                            70
                        }),
                    }
                }
                other => return Err(self.error("unknown_command", &[other])),
            };
            if ends_itself {
                self.skip(b" \t");
                if !matches!(self.peek(), None | Some(b';' | b'\n' | b'#' | b'}')) {
                    self.i += 1;
                    return Err(self.error("extra_characters", &[c]));
                }
            }
            commands.push(Command {
                from,
                to,
                negate,
                op,
            });
        }
        if !open.is_empty() && !self.flavor.lenient {
            // GNU reports this at character 0.
            self.i = 0;
            return Err(self.error("unmatched_brace", b"{"));
        }
        let end = commands.len();
        for at in open {
            if let Some(Command {
                op: Op::Block { end: slot },
                ..
            }) = commands.get_mut(at)
            {
                *slot = end;
            }
        }
        for (at, name) in jumps {
            let Some(target) = labels.get(&name).copied() else {
                return Err(self.error("no_label", &name));
            };
            if let Some(c) = commands.get_mut(at) {
                match &mut c.op {
                    Op::Branch(t) | Op::BranchIf(t) | Op::BranchUnless(t) => *t = Some(target),
                    _ => {}
                }
            }
        }
        Ok(Script {
            commands,
            regexes: self.regexes,
            flavor: self.flavor,
        })
    }
}

/// The state of a run.
struct Machine<'a, 'b> {
    script: &'a Script,
    input: &'a Input<'b>,
    meter: &'a Meter,
    reads: &'a BTreeMap<String, Vec<u8>>,
    /// Where each file of `R` has got to.
    read_at: BTreeMap<String, usize>,
    quiet: bool,
    delimiter: u8,
    max: usize,
    next: usize,
    number: u64,
    space: Vec<u8>,
    ended: bool,
    hold: Vec<u8>,
    hold_ended: bool,
    /// What `a`, `r` and `R` leave for the end of the cycle.
    pending: Vec<u8>,
    open: Vec<bool>,
    until: Vec<u64>,
    last_regex: Option<usize>,
    substituted: bool,
    /// Whether the last output lacked its delimiter.
    missing: bool,
    run: Run,
}

/// What ends a cycle.
enum Flow {
    /// The end of the script, or `d`.
    End {
        print: bool,
    },
    /// `D`: the next cycle reads nothing.
    Restart,
    Quit {
        print: bool,
        status: u8,
    },
}

impl Script {
    /// Runs the script. `reads` holds the files of `r` and `R`.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn run(
        &self,
        input: &Input<'_>,
        reads: &BTreeMap<String, Vec<u8>>,
        quiet: bool,
        delimiter: u8,
        max: usize,
        meter: &Meter,
    ) -> Run {
        let files = self.files();
        let mut machine = Machine {
            script: self,
            input,
            meter,
            reads,
            read_at: BTreeMap::new(),
            quiet,
            delimiter,
            max,
            next: 0,
            number: 0,
            space: Vec::new(),
            ended: true,
            hold: Vec::new(),
            hold_ended: true,
            pending: Vec::new(),
            open: vec![false; self.commands.len()],
            until: vec![0; self.commands.len()],
            last_regex: None,
            substituted: false,
            missing: false,
            run: Run::default(),
        };
        machine.run.written = files.write.into_iter().map(|n| (n, Vec::new())).collect();
        machine.go();
        machine.run
    }
}

impl Machine<'_, '_> {
    /// Makes room for `n` bytes more in the pattern space, the hold space or the text that
    /// waits for the end of the cycle, of which the one they go to keeps `have`. None grows
    /// past `max`; the line pays for the most the three held together, and for the copying.
    /// `false`: they must not be added, and the line ends as one that ran out of memory.
    fn room(&mut self, have: usize, n: usize) -> bool {
        if have.saturating_add(n) > self.max {
            self.meter.overrun();
            return false;
        }
        let held = self
            .space
            .len()
            .saturating_add(self.hold.len())
            .saturating_add(self.pending.len())
            .saturating_add(n);
        if held > self.run.peak {
            if !self.meter.build(held - self.run.peak) {
                return false;
            }
            self.run.peak = held;
        }
        self.meter.work(n as u64 / 16)
    }

    fn emit(&mut self, text: &[u8], ended: bool) {
        if self.run.out.len() > self.max {
            return;
        }
        if self.missing {
            self.run.out.push(self.delimiter);
            self.missing = false;
        }
        self.run.out.extend_from_slice(text);
        if ended {
            self.run.out.push(self.delimiter);
        } else {
            self.missing = true;
        }
    }

    fn emit_space(&mut self) {
        let space = std::mem::take(&mut self.space);
        let ended = self.ended;
        self.emit(&space, ended);
        self.space = space;
    }

    fn write_to(&mut self, name: &str, text: &[u8]) {
        match name {
            "/dev/stdout" => self.emit(text, true),
            "/dev/stderr" => {
                if self.run.err.len() <= self.max && self.meter.build(text.len() + 1) {
                    self.run.err.extend_from_slice(text);
                    self.run.err.push(self.delimiter);
                }
            }
            _ => {
                if let Some((_, data)) = self.run.written.iter_mut().find(|w| w.0 == name)
                    && data.len() <= self.max
                    && self.meter.build(text.len() + 1)
                {
                    data.extend_from_slice(text);
                    data.push(self.delimiter);
                }
            }
        }
    }

    fn flush(&mut self) {
        if self.pending.is_empty() {
            return;
        }
        if self.missing {
            self.run.out.push(self.delimiter);
            self.missing = false;
        }
        let pending = std::mem::take(&mut self.pending);
        if self.run.out.len() <= self.max {
            self.run.out.extend_from_slice(&pending);
        }
    }

    /// Reads the next line into the pattern space; `false` when there is none.
    fn advance(&mut self, append: bool) -> bool {
        let Some(line) = self.input.lines.get(self.next) else {
            return false;
        };
        self.next += 1;
        self.number += 1;
        if append {
            self.space.push(b'\n');
            self.space.extend_from_slice(line.text);
        } else {
            self.space.clear();
            self.space.extend_from_slice(line.text);
        }
        self.ended = line.ended;
        true
    }

    fn go(&mut self) {
        let mut restart = false;
        loop {
            if !restart {
                if !self.advance(false) {
                    break;
                }
                self.substituted = false;
            }
            restart = false;
            if !self.meter.work(64) || !self.meter.build(self.space.len()) {
                break;
            }
            match self.cycle() {
                Flow::End { print } => {
                    if print && !self.quiet {
                        self.emit_space();
                    }
                    self.flush();
                }
                Flow::Restart => {
                    self.flush();
                    restart = true;
                }
                Flow::Quit { print, status } => {
                    if print && !self.quiet {
                        self.emit_space();
                    }
                    self.flush();
                    self.run.status = Some(status);
                    break;
                }
            }
            if self.run.failed.is_some() {
                break;
            }
            if self.run.out.len() > self.max {
                self.run.out.truncate(self.max);
                self.run.truncated = true;
                break;
            }
            if self.meter.exhausted().is_some() {
                break;
            }
        }
    }

    fn matches(&mut self, index: Option<usize>) -> bool {
        let index = index.or(self.last_regex);
        let Some((re, pattern)) = index.and_then(|i| self.script.regexes.get(i)) else {
            self.run.failed.get_or_insert(Error {
                key: "no_previous_regex",
                at: 0,
                expression: 1,
                command: String::new(),
            });
            return false;
        };
        self.last_regex = index;
        self.meter.work(text::match_cost(pattern, self.space.len())) && re.is_match(&self.space)
    }

    fn address(&mut self, address: &Address) -> bool {
        match address {
            Address::Line(n) => *n == self.number,
            Address::Last => self.next >= self.input.lines.len(),
            Address::Step { first, step } => {
                if *step == 0 {
                    self.number == *first
                } else {
                    self.number >= *first && (self.number - first).is_multiple_of(*step)
                }
            }
            Address::Regex(i) => self.matches(*i),
            Address::Plus(_) | Address::Multiple(_) => false,
        }
    }

    /// Whether command `at` applies, and whether this line ends its range.
    fn selected(&mut self, at: usize) -> (bool, bool) {
        let script = self.script;
        let Some(command) = script.commands.get(at) else {
            return (false, false);
        };
        let (Some(from), to) = (&command.from, &command.to) else {
            return (true, false);
        };
        let Some(to) = to else {
            return (self.address(from), false);
        };
        let number = self.number;
        if self.open.get(at).copied().unwrap_or(false) {
            let end = match to {
                Address::Line(n) => number >= *n,
                Address::Plus(_) | Address::Multiple(_) => {
                    number >= self.until.get(at).copied().unwrap_or(0)
                }
                other => self.address(other),
            };
            if end && let Some(o) = self.open.get_mut(at) {
                *o = false;
            }
            return (true, end);
        }
        // `0,/re/` is open before the first line, so that the first line may end it.
        if matches!(from, Address::Line(0)) && script.flavor.gnu {
            if number == 1 {
                let end = self.address(to);
                if let Some(o) = self.open.get_mut(at) {
                    *o = !end;
                }
                return (true, end);
            }
            return (false, false);
        }
        if !self.address(from) {
            return (false, false);
        }
        let end_at = match to {
            Address::Line(n) => Some(*n),
            Address::Plus(n) => Some(number.saturating_add(*n)),
            Address::Multiple(n) => Some(match *n {
                0 => number,
                n => number.div_ceil(n).saturating_mul(n),
            }),
            _ => None,
        };
        let one = end_at.is_some_and(|e| e <= number);
        if !one {
            if let Some(o) = self.open.get_mut(at) {
                *o = true;
            }
            if let (Some(slot), Some(e)) = (self.until.get_mut(at), end_at) {
                *slot = e;
            }
        }
        (true, one)
    }

    fn cycle(&mut self) -> Flow {
        let script = self.script;
        let mut pc = 0usize;
        while let Some(command) = script.commands.get(pc) {
            if !self.meter.work(8) {
                break;
            }
            let (hit, ends_range) = self.selected(pc);
            if self.run.failed.is_some() {
                return Flow::End { print: false };
            }
            if hit == command.negate {
                pc = match command.op {
                    Op::Block { end } => end,
                    _ => pc + 1,
                };
                continue;
            }
            pc += 1;
            match &command.op {
                Op::Block { .. } | Op::EndBlock | Op::Label => {}
                Op::Branch(t) => pc = t.unwrap_or(script.commands.len()),
                Op::BranchIf(t) => {
                    if self.substituted {
                        self.substituted = false;
                        pc = t.unwrap_or(script.commands.len());
                    }
                }
                Op::BranchUnless(t) => {
                    if self.substituted {
                        self.substituted = false;
                    } else {
                        pc = t.unwrap_or(script.commands.len());
                    }
                }
                Op::Substitute(s) => self.substitute(s),
                Op::Translate(map) => {
                    let pairs = map.len() as u64 / 8 + 1;
                    if !self
                        .meter
                        .work((self.space.len() as u64).saturating_mul(pairs))
                    {
                        break;
                    }
                    let text = super::octets::decode(&self.space);
                    let new: String = text
                        .chars()
                        .map(|c| map.iter().find(|m| m.0 == c).map_or(c, |m| m.1))
                        .collect();
                    let new = super::octets::encode(&new).into_owned();
                    if !self.room(0, new.len()) {
                        break;
                    }
                    self.space = new;
                }
                Op::Delete => return Flow::End { print: false },
                Op::DeleteFirst => match self.space.iter().position(|c| *c == b'\n') {
                    Some(i) => {
                        self.space.drain(..=i);
                        return Flow::Restart;
                    }
                    None => return Flow::End { print: false },
                },
                Op::Print => self.emit_space(),
                Op::PrintFirst => {
                    let space = std::mem::take(&mut self.space);
                    let end = space.iter().position(|c| *c == b'\n');
                    let ended = end.is_some() || self.ended;
                    self.emit(&space[..end.unwrap_or(space.len())], ended);
                    self.space = space;
                }
                Op::Next => {
                    if self.next >= self.input.lines.len() {
                        return Flow::Quit {
                            print: true,
                            status: 0,
                        };
                    }
                    if !self.quiet {
                        self.emit_space();
                    }
                    self.flush();
                    self.advance(false);
                }
                Op::NextAppend => {
                    let Some(line) = self.input.lines.get(self.next) else {
                        return Flow::Quit {
                            print: true,
                            status: 0,
                        };
                    };
                    if !self.room(self.space.len(), line.text.len() + 1) {
                        break;
                    }
                    self.advance(true);
                }
                Op::Get => {
                    if !self.room(0, self.hold.len()) {
                        break;
                    }
                    self.space.clone_from(&self.hold);
                    self.ended = self.hold_ended;
                }
                Op::GetAppend => {
                    if !self.room(self.space.len(), self.hold.len() + 1) {
                        break;
                    }
                    self.space.push(b'\n');
                    self.space.extend_from_slice(&self.hold);
                }
                Op::Hold => {
                    if !self.room(0, self.space.len()) {
                        break;
                    }
                    self.hold.clone_from(&self.space);
                    self.hold_ended = self.ended;
                }
                Op::HoldAppend => {
                    if !self.room(self.hold.len(), self.space.len() + 1) {
                        break;
                    }
                    self.hold.push(b'\n');
                    self.hold.extend_from_slice(&self.space);
                }
                Op::Exchange => {
                    std::mem::swap(&mut self.space, &mut self.hold);
                    std::mem::swap(&mut self.ended, &mut self.hold_ended);
                }
                Op::Number => {
                    let text = self.number.to_string();
                    self.emit(text.as_bytes(), true);
                }
                Op::Append(t) => {
                    if !self.room(self.pending.len(), t.len()) {
                        break;
                    }
                    self.pending.extend_from_slice(t);
                }
                Op::Insert(t) => {
                    let t = t.strip_suffix(b"\n").unwrap_or(t);
                    self.emit(t, true);
                }
                Op::Change(t) => {
                    // Once for a range, where it ends.
                    if command.to.is_none() || command.negate || ends_range {
                        let t = t.strip_suffix(b"\n").unwrap_or(t);
                        self.emit(t, true);
                    }
                    return Flow::End { print: false };
                }
                Op::ReadFile(name) => {
                    let reads = self.reads;
                    if let Some(data) = reads.get(name) {
                        if !self.room(self.pending.len(), data.len() + 1) {
                            break;
                        }
                        self.pending.extend_from_slice(data);
                        if !data.ends_with(b"\n") && !data.is_empty() {
                            self.pending.push(b'\n');
                        }
                    }
                }
                Op::ReadLine(name) => {
                    let reads = self.reads;
                    if let Some(data) = reads.get(name) {
                        let at = self.read_at.get(name).copied().unwrap_or(0);
                        let rest = data.get(at..).unwrap_or_default();
                        if !rest.is_empty() {
                            let end = rest.iter().position(|c| *c == b'\n');
                            let take = end.map_or(rest.len(), |e| e + 1);
                            if !self.room(self.pending.len(), take + 1) {
                                break;
                            }
                            self.pending
                                .extend_from_slice(rest.get(..take).unwrap_or_default());
                            if end.is_none() {
                                self.pending.push(b'\n');
                            }
                            self.read_at.insert(name.clone(), at + take);
                        }
                    }
                }
                Op::Write(name) => {
                    let space = std::mem::take(&mut self.space);
                    self.write_to(name, &space);
                    self.space = space;
                }
                Op::WriteFirst(name) => {
                    let space = std::mem::take(&mut self.space);
                    let end = space
                        .iter()
                        .position(|c| *c == b'\n')
                        .unwrap_or(space.len());
                    self.write_to(name, &space[..end]);
                    self.space = space;
                }
                Op::Quit(status) => {
                    return Flow::Quit {
                        print: true,
                        status: *status,
                    };
                }
                Op::QuitSilent(status) => {
                    return Flow::Quit {
                        print: false,
                        status: *status,
                    };
                }
                Op::List(width) => {
                    if !self.meter.work(self.space.len().min(1 << 16) as u64) {
                        break;
                    }
                    if script.flavor.gnu {
                        let shown = unambiguous(&self.space, *width);
                        self.emit(&shown, true);
                    }
                }
                Op::Zap => self.space.clear(),
                Op::FileName => {
                    let file = self
                        .input
                        .lines
                        .get(self.next.saturating_sub(1))
                        .and_then(|l| self.input.names.get(l.file))
                        .cloned()
                        .unwrap_or_default();
                    self.emit(&super::octets::encode(&file), true);
                }
            }
            if self.run.out.len() > self.max || self.meter.exhausted().is_some() {
                break;
            }
        }
        // A script cut short by a budget prints nothing more.
        Flow::End {
            print: self.meter.exhausted().is_none(),
        }
    }

    fn substitute(&mut self, s: &Subst) {
        let index = s.regex.or(self.last_regex);
        let Some((re, pattern)) = index.and_then(|i| self.script.regexes.get(i)) else {
            self.run.failed.get_or_insert(Error {
                key: "no_previous_regex",
                at: 0,
                expression: 1,
                command: String::new(),
            });
            return;
        };
        self.last_regex = index;
        if s.groups >= re.captures_len() && !self.script.flavor.lenient {
            self.run.failed.get_or_insert(Error {
                key: "bad_reference",
                at: 0,
                expression: 1,
                command: s.groups.to_string(),
            });
            return;
        }
        if !self.meter.work(text::match_cost(pattern, self.space.len())) {
            return;
        }
        let (new, changed) = replace(re, &self.space, s, self.max);
        if !changed {
            return;
        }
        if !self.meter.build(new.len()) || !self.meter.work(new.len() as u64 / 16) {
            return;
        }
        if new.len() > self.max {
            self.meter.overrun();
            return;
        }
        self.space = new;
        self.substituted = true;
        if s.print {
            self.emit_space();
        }
        if let Some(name) = &s.write {
            let space = std::mem::take(&mut self.space);
            self.write_to(name, &space);
            self.space = space;
        }
    }
}

/// `s///` on one pattern space: the new space and whether anything matched. Stops past `max`.
fn replace(re: &Regex, line: &[u8], s: &Subst, max: usize) -> (Vec<u8>, bool) {
    let first = s.nth.max(1);
    let mut out = Vec::new();
    let mut copied = 0usize;
    let mut changed = false;
    let mut seen = 0u64;
    for found in re.captures_iter(line) {
        seen += 1;
        if seen < first {
            continue;
        }
        let Some(all) = found.get(0) else { break };
        out.extend_from_slice(line.get(copied..all.start()).unwrap_or_default());
        // `\U` and `\L` hold until `\E`; `\u` and `\l` take one character.
        let mut case: Option<bool> = None;
        let mut one: Option<bool> = None;
        for piece in &s.pieces {
            let part: &[u8] = match piece {
                Piece::Text(t) => t,
                Piece::Group(g) => found.get(*g).map_or(&[][..], |m| m.as_bytes()),
                Piece::Upper => {
                    case = Some(true);
                    continue;
                }
                Piece::Lower => {
                    case = Some(false);
                    continue;
                }
                Piece::End => {
                    case = None;
                    one = None;
                    continue;
                }
                Piece::UpperOne => {
                    one = Some(true);
                    continue;
                }
                Piece::LowerOne => {
                    one = Some(false);
                    continue;
                }
            };
            let start = out.len();
            out.extend_from_slice(part);
            if let Some(added) = out.get_mut(start..) {
                for (i, c) in added.iter_mut().enumerate() {
                    let up = if i == 0 { one.or(case) } else { case };
                    match up {
                        Some(true) => *c = c.to_ascii_uppercase(),
                        Some(false) => *c = c.to_ascii_lowercase(),
                        None => {}
                    }
                }
                if !added.is_empty() {
                    one = None;
                }
            }
            if out.len() > max {
                break;
            }
        }
        copied = all.end();
        changed = true;
        if !s.global || out.len() > max {
            break;
        }
    }
    out.extend_from_slice(line.get(copied..).unwrap_or_default());
    out.truncate(max.saturating_add(1));
    (out, changed)
}

/// The output of `l`: escapes for what does not print, lines wrapped at `width`.
fn unambiguous(data: &[u8], width: usize) -> Vec<u8> {
    let mut out = Vec::new();
    let mut column = 0usize;
    for &c in data.iter().take(1 << 16) {
        let part: Vec<u8> = match c {
            b'\\' => b"\\\\".to_vec(),
            7 => b"\\a".to_vec(),
            8 => b"\\b".to_vec(),
            12 => b"\\f".to_vec(),
            b'\n' => b"\\n".to_vec(),
            b'\r' => b"\\r".to_vec(),
            b'\t' => b"\\t".to_vec(),
            11 => b"\\v".to_vec(),
            32..=126 => vec![c],
            _ => format!("\\{c:03o}").into_bytes(),
        };
        if width > 1 && column + part.len() >= width {
            out.extend_from_slice(b"\\\n");
            column = 0;
        }
        column += part.len();
        out.extend(part);
    }
    out.push(b'$');
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    const GNU: Flavor = Flavor {
        gnu: true,
        lenient: false,
    };
    const BUSYBOX: Flavor = Flavor {
        gnu: false,
        lenient: true,
    };

    fn meter() -> Meter {
        Meter::new(&crate::Limits::default())
    }

    fn sed(script: &str, input: &str) -> String {
        let parsed = Script::parse(&[script.as_bytes().to_vec()], false, GNU)
            .unwrap_or_else(|e| panic!("{script}: {}", e.key));
        let mut lines = Input::new();
        lines.push("-", input.as_bytes(), b'\n');
        let run = parsed.run(&lines, &BTreeMap::new(), false, b'\n', 1 << 20, &meter());
        String::from_utf8_lossy(&run.out).into_owned()
    }

    #[test]
    fn hold_space_and_branches() {
        assert_eq!(sed(":a;N;$!ba;s/\\n/,/g", "a\nb\nc\n"), "a,b,c\n");
        assert_eq!(sed("1!G;h;$!d", "a\nb\nc\n"), "c\nb\na\n");
        assert_eq!(sed("$!N;s/\\n/ /", "a\nb\nc\n"), "a b\nc\n");
        assert_eq!(sed("N;P;D", "a\nb\nc\n"), "a\nb\nc\n");
        assert_eq!(sed(":x;s/a/b/;t x", "aaa\n"), "bbb\n");
    }

    #[test]
    fn an_endless_loop_stops_at_the_meter() {
        let meter = meter();
        let parsed = Script::parse(&[b":a;ba".to_vec()], false, GNU);
        let Ok(parsed) = parsed else {
            panic!("the script parses");
        };
        let mut lines = Input::new();
        lines.push("-", b"x\n", b'\n');
        parsed.run(&lines, &BTreeMap::new(), false, b'\n', 1 << 20, &meter);
        assert!(meter.exhausted().is_some());
    }

    /// Lines that once grew the pattern space, the hold space or the waiting text until the
    /// process could not allocate and aborted.
    #[test]
    fn buffers_that_only_grow_end_the_line() {
        let long = "A".repeat(3000);
        for script in [
            ":a;H;G;h;ba".to_owned(),
            ":a;G;h;ba".to_owned(),
            ":a;h;G;ba".to_owned(),
            ":a;H;ba".to_owned(),
            ":a;x;H;x;ba".to_owned(),
            format!(":a\na {long}\nba"),
        ] {
            let meter = meter();
            let parsed = Script::parse(&[script.as_bytes().to_vec()], false, GNU)
                .unwrap_or_else(|e| panic!("{script}: {}", e.key));
            let mut lines = Input::new();
            lines.push("-", b"web01\n", b'\n');
            let run = parsed.run(&lines, &BTreeMap::new(), false, b'\n', 1 << 16, &meter);
            assert!(meter.exhausted().is_some(), "{script}");
            assert!(run.peak <= 4 << 16, "{script}: held {}", run.peak);
            assert!(run.out.len() <= 2 << 16, "{script}: {}", run.out.len());
        }
    }

    /// The buffers are charged for the most they hold, so that reversing a file with the
    /// hold space, which copies it once per line, stays within a line's memory.
    #[test]
    fn reversing_a_file_through_the_hold_space_is_affordable() {
        let input: String = (0..2000)
            .map(|i| format!("line {i:05} of the file\n"))
            .collect();
        let meter = meter();
        let parsed = Script::parse(&[b"1!G;h;$!d".to_vec()], false, GNU);
        let Ok(parsed) = parsed else {
            panic!("the script parses");
        };
        let mut lines = Input::new();
        lines.push("-", input.as_bytes(), b'\n');
        let run = parsed.run(&lines, &BTreeMap::new(), false, b'\n', 1 << 20, &meter);
        assert_eq!(meter.exhausted(), None);
        assert!(run.out.starts_with(b"line 01999 of the file\n"));
        assert_eq!(run.out.len(), input.len());
    }

    #[test]
    fn busybox_lets_pass_what_gnu_refuses() {
        for script in ["{p", "p}", ":", "0p", "s/a/\\1/"] {
            assert!(Script::parse(&[script.as_bytes().to_vec()], false, BUSYBOX).is_ok());
            assert!(Script::parse(&[script.as_bytes().to_vec()], false, GNU).is_err());
        }
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(512))]

        #[test]
        fn any_script_over_any_input_ends(
            script in proptest::collection::vec(any::<u8>(), 0..48),
            sedish in "([0-9$,!~+]{0,4}[sydpPnNgGhHxq=acirwbt:{}l;DzQW ]{0,3}[/a-z0-9\\\\.*\\n;]{0,6}){0,6}",
            input in proptest::collection::vec(any::<u8>(), 0..128),
            extended in any::<bool>(),
        ) {
            for source in [script, sedish.into_bytes()] {
                for flavor in [GNU, BUSYBOX] {
                    let Ok(parsed) = Script::parse(std::slice::from_ref(&source), extended, flavor)
                    else {
                        continue;
                    };
                    let mut lines = Input::new();
                    lines.push("-", &input, b'\n');
                    let meter = meter();
                    let run = parsed.run(&lines, &BTreeMap::new(), false, b'\n', 4096, &meter);
                    prop_assert!(run.out.len() <= 4096 * 2 + 512);
                    prop_assert!(run.peak <= 4096 * 4);
                }
            }
        }

        /// Loops over every command that grows or copies a buffer.
        #[test]
        fn a_loop_over_the_buffers_stays_within_bounds(
            body in proptest::collection::vec(
                prop::sample::select(vec![
                    "G", "H", "g", "h", "x", "N", "D", "p", "P", "s/.*/&&/", "s/$/yy/",
                    "a tttttttttttttttt", "w /dev/stderr", "w /tmp/w", "y/ab/ba/", "l",
                ]),
                1..6,
            ),
            input in "[ab\n]{0,64}",
        ) {
            let script = format!(":a\n{}\nba", body.join("\n"));
            let Ok(parsed) = Script::parse(&[script.clone().into_bytes()], false, GNU) else {
                return Ok(());
            };
            let mut lines = Input::new();
            lines.push("-", input.as_bytes(), b'\n');
            // Less work than a line has, so that each case ends soon.
            let meter = Meter::new(&crate::Limits {
                max_line_work: 1 << 20,
                ..crate::Limits::default()
            });
            let run = parsed.run(&lines, &BTreeMap::new(), false, b'\n', 4096, &meter);
            prop_assert!(run.peak <= 4096 * 4, "{script:?}: held {}", run.peak);
            prop_assert!(run.out.len() <= 4096 * 3, "{script:?}: {}", run.out.len());
            prop_assert!(run.err.len() <= 4096 * 3, "{script:?}: {}", run.err.len());
            for (_, data) in &run.written {
                prop_assert!(data.len() <= 4096 * 3, "{script:?}: {}", data.len());
            }
        }
    }
}
