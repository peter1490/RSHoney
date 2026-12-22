//! Names from MIB files (SMIv1 and SMIv2), for the walk importer.
//!
//! [`parse_mibs`] reads the definitions that give a name an object identifier and returns a
//! [`NameMap`] for [`import_walk_with_names`](crate::import::import_walk_with_names). It is
//! not a MIB compiler: types, syntax and conformance clauses are skipped, not checked.
//!
//! Read: `OBJECT IDENTIFIER` assignments, the macros that end in `::= { … }`
//! (`OBJECT-TYPE`, `MODULE-IDENTITY`, `OBJECT-IDENTITY`, `NOTIFICATION-TYPE`, the group,
//! compliance and capability macros), `TRAP-TYPE` (as `enterprise.0.n`, RFC 3584 §3) and
//! `IMPORTS`. The names RFC 2578 §2 registers are known without their module.
//!
//! The files are untrusted: every size is bounded by [`MibLimits`] and the work is linear in
//! the input.

use std::collections::{BTreeMap, HashMap};

use serde::Serialize;

use crate::import::NameMap;
use crate::oid::Oid;

/// Bounds of a parse.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MibLimits {
    /// Files read.
    pub max_files: usize,
    /// Octets of one file (a larger one is skipped).
    pub max_file_bytes: usize,
    /// Octets of all files together.
    pub max_total_bytes: usize,
    /// Tokens of one file.
    pub max_tokens: usize,
    /// Definitions of all files together.
    pub max_definitions: usize,
    /// Octets of a name (RFC 2578 §3.1 recommends at most 64).
    pub max_name_len: usize,
    /// Sub-identifiers of an identifier (RFC 2578 §3.5: 128).
    pub max_arcs: usize,
    /// Problems kept in the report.
    pub max_problems: usize,
}

impl Default for MibLimits {
    fn default() -> Self {
        MibLimits {
            max_files: 512,
            max_file_bytes: 4 << 20,
            max_total_bytes: 32 << 20,
            max_tokens: 1_000_000,
            max_definitions: 100_000,
            max_name_len: 128,
            max_arcs: 128,
            max_problems: 1_000,
        }
    }
}

/// Something that could not be read or resolved.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct MibProblem {
    /// Label of the file.
    pub source: String,
    /// Line, from 1 (0: the whole file).
    pub line: u32,
    /// What happened.
    pub message: String,
}

/// What a parse found.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct MibReport {
    /// Modules read, in order.
    pub modules: Vec<String>,
    /// Definitions with a resolved identifier.
    pub resolved: usize,
    /// Problems, at most [`MibLimits::max_problems`].
    pub problems: Vec<MibProblem>,
    /// Problems beyond that.
    pub problems_dropped: usize,
}

/// RFC 2578 §2 (module SNMPv2-SMI) and `zeroDotZero`.
const BUILTIN: &[(&str, &[u32])] = &[
    ("ccitt", &[0]),
    ("iso", &[1]),
    ("joint-iso-ccitt", &[2]),
    ("org", &[1, 3]),
    ("dod", &[1, 3, 6]),
    ("internet", &[1, 3, 6, 1]),
    ("directory", &[1, 3, 6, 1, 1]),
    ("mgmt", &[1, 3, 6, 1, 2]),
    ("mib-2", &[1, 3, 6, 1, 2, 1]),
    ("transmission", &[1, 3, 6, 1, 2, 1, 10]),
    ("experimental", &[1, 3, 6, 1, 3]),
    ("private", &[1, 3, 6, 1, 4]),
    ("enterprises", &[1, 3, 6, 1, 4, 1]),
    ("security", &[1, 3, 6, 1, 5]),
    ("snmpV2", &[1, 3, 6, 1, 6]),
    ("snmpDomains", &[1, 3, 6, 1, 6, 1]),
    ("snmpProxys", &[1, 3, 6, 1, 6, 2]),
    ("snmpModules", &[1, 3, 6, 1, 6, 3]),
    ("zeroDotZero", &[0, 0]),
];
const BUILTIN_MODULE: &str = "SNMPv2-SMI";

/// Macros whose invocation ends in an identifier value.
const MACROS: &[&[u8]] = &[
    b"OBJECT-TYPE",
    b"MODULE-IDENTITY",
    b"OBJECT-IDENTITY",
    b"NOTIFICATION-TYPE",
    b"OBJECT-GROUP",
    b"NOTIFICATION-GROUP",
    b"MODULE-COMPLIANCE",
    b"AGENT-CAPABILITIES",
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Token<'a> {
    Word(&'a [u8]),
    Number(&'a [u8]),
    /// `::=`
    Assign,
    Punct(u8),
    /// A quoted string or anything else.
    Other,
}

struct Tokens<'a> {
    list: Vec<(Token<'a>, u32)>,
}

impl<'a> Tokens<'a> {
    fn at(&self, i: usize) -> Token<'a> {
        self.list.get(i).map_or(Token::Other, |t| t.0)
    }

    fn word(&self, i: usize) -> Option<&'a [u8]> {
        match self.at(i) {
            Token::Word(w) => Some(w),
            _ => None,
        }
    }

    fn is(&self, i: usize, word: &[u8]) -> bool {
        self.word(i) == Some(word)
    }

    fn line(&self, i: usize) -> u32 {
        self.list.get(i).or(self.list.last()).map_or(0, |t| t.1)
    }

    fn len(&self) -> usize {
        self.list.len()
    }

    /// The first index from `from` where `stop` holds, or the end.
    fn find(&self, from: usize, stop: impl Fn(Token<'a>) -> bool) -> usize {
        let mut i = from;
        while i < self.len() && !stop(self.at(i)) {
            i += 1;
        }
        i
    }

    /// The index after the `}` that closes the `{` at `open`.
    fn after_braces(&self, open: usize) -> usize {
        let mut depth = 0usize;
        let mut i = open;
        while i < self.len() {
            match self.at(i) {
                Token::Punct(b'{') => depth += 1,
                Token::Punct(b'}') => {
                    depth = depth.saturating_sub(1);
                    if depth == 0 {
                        return i + 1;
                    }
                }
                _ => {}
            }
            i += 1;
        }
        i
    }
}

/// Splits a file. Returns the tokens and whether the limit cut them short.
fn tokenize(data: &[u8], limit: usize) -> (Tokens<'_>, bool) {
    let mut list = Vec::new();
    let mut line = 1u32;
    let mut i = 0usize;
    let at = |i: usize| data.get(i).copied().unwrap_or(0);
    let slice = |a: usize, b: usize| data.get(a..b).unwrap_or(&[]);
    while i < data.len() {
        if list.len() >= limit {
            return (Tokens { list }, true);
        }
        let c = at(i);
        let start = i;
        let start_line = line;
        let token = match c {
            b'\n' => {
                line = line.saturating_add(1);
                i += 1;
                continue;
            }
            c if c.is_ascii_whitespace() => {
                i += 1;
                continue;
            }
            // A comment ends at the line's end or at the next `--` (X.680 §12.6).
            b'-' if at(i + 1) == b'-' => {
                i += 2;
                while i < data.len() && at(i) != b'\n' {
                    if at(i) == b'-' && at(i + 1) == b'-' {
                        i += 2;
                        break;
                    }
                    i += 1;
                }
                continue;
            }
            b'"' | b'\'' => {
                i += 1;
                while i < data.len() && at(i) != c {
                    if at(i) == b'\n' {
                        line = line.saturating_add(1);
                    }
                    i += 1;
                }
                i += 1;
                Token::Other
            }
            b':' if at(i + 1) == b':' && at(i + 2) == b'=' => {
                i += 3;
                Token::Assign
            }
            b'{' | b'}' | b'(' | b')' | b',' | b';' | b'.' => {
                i += 1;
                Token::Punct(c)
            }
            c if c.is_ascii_alphabetic() => {
                while at(i).is_ascii_alphanumeric()
                    || at(i) == b'_'
                    || (at(i) == b'-' && at(i + 1) != b'-')
                {
                    i += 1;
                }
                Token::Word(slice(start, i))
            }
            c if c.is_ascii_digit() => {
                while at(i).is_ascii_digit() {
                    i += 1;
                }
                Token::Number(slice(start, i))
            }
            _ => {
                i += 1;
                Token::Other
            }
        };
        list.push((token, start_line));
    }
    (Tokens { list }, false)
}

struct Definition {
    module: usize,
    name: String,
    /// The named parent, with its module when written `Module.name`.
    parent: Option<(Option<String>, String)>,
    arcs: Vec<u32>,
    source: usize,
    line: u32,
}

#[derive(Default)]
struct Module {
    name: String,
    imports: HashMap<String, String>,
}

struct Parser<'l> {
    limits: &'l MibLimits,
    sources: Vec<String>,
    modules: Vec<Module>,
    definitions: Vec<Definition>,
    full: bool,
    report: MibReport,
}

impl Parser<'_> {
    fn problem(&mut self, source: usize, line: u32, message: impl Into<String>) {
        if self.report.problems.len() >= self.limits.max_problems {
            self.report.problems_dropped += 1;
            return;
        }
        let source = self.sources.get(source).cloned().unwrap_or_default();
        self.report.problems.push(MibProblem {
            source,
            line,
            message: message.into(),
        });
    }

    /// A word usable as a name.
    fn name(&self, word: &[u8]) -> Option<String> {
        if word.len() > self.limits.max_name_len {
            return None;
        }
        std::str::from_utf8(word).ok().map(str::to_owned)
    }

    fn define(&mut self, d: Definition) {
        if self.definitions.len() < self.limits.max_definitions {
            self.definitions.push(d);
        } else if !self.full {
            self.full = true;
            self.problem(
                d.source,
                d.line,
                "too many definitions; the rest is ignored",
            );
        }
    }

    fn file(&mut self, source: usize, data: &[u8]) {
        let (t, cut) = tokenize(data, self.limits.max_tokens);
        if cut {
            self.problem(source, 0, "too many tokens; the rest is ignored");
        }
        let mut i = 0;
        while i < t.len() {
            // `Name [{ … }] DEFINITIONS … ::= BEGIN`
            let Some(word) = t.word(i) else {
                i += 1;
                continue;
            };
            let after = if t.at(i + 1) == Token::Punct(b'{') {
                t.after_braces(i + 1)
            } else {
                i + 1
            };
            if !t.is(after, b"DEFINITIONS") {
                i = after.max(i + 1);
                continue;
            }
            let begin = t.find(after, |x| x == Token::Word(b"BEGIN"));
            let Some(name) = self.name(word) else {
                self.problem(source, t.line(i), "module name too long");
                i = begin + 1;
                continue;
            };
            self.report.modules.push(name.clone());
            self.modules.push(Module {
                name,
                imports: HashMap::new(),
            });
            i = self.module(source, &t, begin + 1);
        }
    }

    /// Reads a module body from `i`; returns the index after its `END`.
    fn module(&mut self, source: usize, t: &Tokens<'_>, mut i: usize) -> usize {
        let module = self.modules.len().saturating_sub(1);
        while i < t.len() {
            let Some(word) = t.word(i) else {
                i += 1;
                continue;
            };
            if word == b"END" {
                return i + 1;
            }
            if word == b"IMPORTS" {
                i = self.imports(t, i + 1);
                continue;
            }
            if t.is(i + 1, b"MACRO") {
                i = t.find(i + 2, |x| x == Token::Word(b"END")) + 1;
                continue;
            }
            // Value names begin with a lower-case letter (X.680 §12.4).
            if !word.first().is_some_and(u8::is_ascii_lowercase) {
                i += 1;
                continue;
            }
            let next = t.word(i + 1);
            let plain = next == Some(b"OBJECT")
                && t.is(i + 2, b"IDENTIFIER")
                && t.at(i + 3) == Token::Assign;
            let is_macro = next.is_some_and(|w| MACROS.contains(&w));
            let trap = next == Some(b"TRAP-TYPE");
            if !(plain || is_macro || trap) {
                i += 1;
                continue;
            }
            let line = t.line(i);
            let Some(name) = self.name(word) else {
                self.problem(source, line, "name too long");
                i += 2;
                continue;
            };
            let assign = t.find(i + 2, |x| x == Token::Assign);
            let value = assign + 1;
            if trap {
                self.trap(source, t, module, name, i + 2, assign);
                i = value + 1;
                continue;
            }
            if t.at(value) != Token::Punct(b'{') {
                self.problem(source, line, format!("{name}: no identifier value"));
                i = value;
                continue;
            }
            match self.value(t, value) {
                Some((parent, arcs, intermediates)) => {
                    for (inner, length) in intermediates {
                        let head = arcs.get(..length).unwrap_or(&[]).to_vec();
                        self.define(Definition {
                            module,
                            name: inner,
                            parent: parent.clone(),
                            arcs: head,
                            source,
                            line,
                        });
                    }
                    self.define(Definition {
                        module,
                        name,
                        parent,
                        arcs,
                        source,
                        line,
                    });
                }
                None => self.problem(source, line, format!("{name}: unreadable value")),
            }
            i = t.after_braces(value);
        }
        self.problem(source, t.line(i), "module without END");
        i
    }

    /// `IMPORTS a, b FROM M c FROM N;`
    fn imports(&mut self, t: &Tokens<'_>, mut i: usize) -> usize {
        let mut pending = Vec::new();
        while i < t.len() {
            match t.at(i) {
                Token::Punct(b';') => return i + 1,
                Token::Punct(b'{') => {
                    i = t.after_braces(i);
                    continue;
                }
                Token::Word(b"FROM") => {
                    let from = t.word(i + 1).and_then(|w| self.name(w));
                    if let (Some(from), Some(module)) = (from, self.modules.last_mut()) {
                        for name in pending.drain(..) {
                            module.imports.insert(name, from.clone());
                        }
                    }
                    pending.clear();
                    i += 2;
                    continue;
                }
                Token::Word(w) => {
                    if pending.len() < self.limits.max_definitions
                        && let Some(name) = self.name(w)
                    {
                        pending.push(name);
                    }
                }
                _ => {}
            }
            i += 1;
        }
        i
    }

    /// `{ parent name(2) 3 }` from the `{` at `open`: the named parent, the sub-identifiers
    /// after it, and the names given to prefixes of them.
    #[allow(clippy::type_complexity)]
    fn value(
        &self,
        t: &Tokens<'_>,
        open: usize,
    ) -> Option<(
        Option<(Option<String>, String)>,
        Vec<u32>,
        Vec<(String, usize)>,
    )> {
        let mut parent = None;
        let mut arcs = Vec::new();
        let mut intermediates = Vec::new();
        let mut i = open + 1;
        let mut first = true;
        loop {
            match t.at(i) {
                Token::Punct(b'}') => break,
                Token::Number(n) => {
                    arcs.push(number(n)?);
                    i += 1;
                }
                Token::Word(w) => {
                    let mut name = self.name(w)?;
                    let mut module = None;
                    i += 1;
                    if t.at(i) == Token::Punct(b'.') {
                        module = Some(name);
                        name = self.name(t.word(i + 1)?)?;
                        i += 2;
                    }
                    if t.at(i) == Token::Punct(b'(') {
                        let Token::Number(n) = t.at(i + 1) else {
                            return None;
                        };
                        if t.at(i + 2) != Token::Punct(b')') {
                            return None;
                        }
                        arcs.push(number(n)?);
                        intermediates.push((name, arcs.len()));
                        i += 3;
                    } else if first {
                        parent = Some((module, name));
                    } else {
                        return None;
                    }
                }
                _ => return None,
            }
            first = false;
            if arcs.len() > self.limits.max_arcs {
                return None;
            }
        }
        // The definition itself names the whole value.
        intermediates.retain(|(_, length)| *length < arcs.len());
        if parent.is_none() && arcs.is_empty() {
            return None;
        }
        Some((parent, arcs, intermediates))
    }

    /// `name TRAP-TYPE ENTERPRISE e … ::= n`, between `from` and the `::=` at `assign`.
    fn trap(
        &mut self,
        source: usize,
        t: &Tokens<'_>,
        module: usize,
        name: String,
        from: usize,
        assign: usize,
    ) {
        let line = t.line(from);
        let enterprise = (from..assign).find(|&i| t.is(i, b"ENTERPRISE"));
        let value = enterprise.and_then(|e| {
            if t.at(e + 1) == Token::Punct(b'{') {
                self.value(t, e + 1).map(|(p, a, _)| (p, a))
            } else {
                let parent = self.name(t.word(e + 1)?)?;
                Some((Some((None, parent)), Vec::new()))
            }
        });
        let specific = match t.at(assign + 1) {
            Token::Number(n) => number(n),
            _ => None,
        };
        match (value, specific) {
            (Some((parent, mut arcs)), Some(n)) => {
                arcs.extend([0, n]);
                self.define(Definition {
                    module,
                    name,
                    parent,
                    arcs,
                    source,
                    line,
                });
            }
            _ => self.problem(source, line, format!("{name}: unreadable TRAP-TYPE")),
        }
    }

    /// Resolves every definition against its parents and fills the map.
    fn resolve(mut self) -> (NameMap, MibReport) {
        let mut local: HashMap<(usize, &str), usize> = HashMap::new();
        let mut global: HashMap<&str, Vec<usize>> = HashMap::new();
        let mut by_name: HashMap<&str, usize> = HashMap::new();
        for (i, m) in self.modules.iter().enumerate() {
            by_name.entry(m.name.as_str()).or_insert(i);
        }
        for (i, d) in self.definitions.iter().enumerate() {
            local.entry((d.module, d.name.as_str())).or_insert(i);
            let same = global.entry(d.name.as_str()).or_default();
            // Enough to tell that a name is defined more than once.
            if same.len() < 2 {
                same.push(i);
            }
        }
        enum Target<'b> {
            Definition(usize),
            Builtin(&'b [u32]),
        }
        let target = |d: &Definition| -> Option<Target<'static>> {
            let (qualifier, name) = d.parent.as_ref()?;
            let module = self.modules.get(d.module)?;
            let from = qualifier.as_ref().or_else(|| module.imports.get(name));
            let named = from.and_then(|m| by_name.get(m.as_str()));
            if qualifier.is_none()
                && let Some(&j) = local.get(&(d.module, name.as_str()))
            {
                return Some(Target::Definition(j));
            }
            if let Some(&j) = named.and_then(|&m| local.get(&(m, name.as_str()))) {
                return Some(Target::Definition(j));
            }
            if let Some((_, arcs)) = BUILTIN.iter().find(|(n, _)| n == name) {
                return Some(Target::Builtin(arcs));
            }
            match global.get(name.as_str()).map(Vec::as_slice) {
                Some([only]) => Some(Target::Definition(*only)),
                _ => None,
            }
        };

        #[derive(Clone)]
        enum State {
            New,
            Visiting,
            Done(Option<Vec<u32>>),
        }
        let mut state = vec![State::New; self.definitions.len()];
        let mut failures: Vec<(usize, &'static str)> = Vec::new();
        for start in 0..self.definitions.len() {
            let mut chain = Vec::new();
            let mut current = start;
            // Walk up to a root or something already known.
            let mut base: Option<Vec<u32>> = loop {
                match state.get(current) {
                    Some(State::Done(arcs)) => break arcs.clone(),
                    Some(State::Visiting) => {
                        failures.push((current, "definitions form a cycle"));
                        break None;
                    }
                    _ => {}
                }
                let Some(d) = self.definitions.get(current) else {
                    break None;
                };
                if let Some(s) = state.get_mut(current) {
                    *s = State::Visiting;
                }
                chain.push(current);
                if d.parent.is_none() {
                    break Some(Vec::new());
                }
                match target(d) {
                    Some(Target::Definition(j)) => current = j,
                    Some(Target::Builtin(arcs)) => break Some(arcs.to_vec()),
                    None => {
                        failures.push((current, "unknown or ambiguous parent"));
                        break None;
                    }
                }
            };
            while let Some(i) = chain.pop() {
                base = base.and_then(|mut arcs| {
                    let d = self.definitions.get(i)?;
                    if arcs.len() + d.arcs.len() > self.limits.max_arcs {
                        failures.push((i, "identifier too long"));
                        return None;
                    }
                    arcs.extend_from_slice(&d.arcs);
                    Some(arcs)
                });
                if let Some(s) = state.get_mut(i) {
                    *s = State::Done(base.clone());
                }
            }
        }

        let mut map = NameMap::new();
        // Bare names: only those with one meaning.
        let mut bare: BTreeMap<String, Option<Oid>> = BTreeMap::new();
        for (d, s) in self.definitions.iter().zip(&state) {
            let State::Done(Some(arcs)) = s else {
                continue;
            };
            let oid = Oid::from_arcs(arcs.clone());
            if let Some(m) = self.modules.get(d.module) {
                map.insert(&format!("{}::{}", m.name, d.name), oid.clone());
            }
            self.report.resolved += 1;
            bare.entry(d.name.clone())
                .and_modify(|seen| {
                    if seen.as_ref() != Some(&oid) {
                        *seen = None;
                    }
                })
                .or_insert(Some(oid));
        }
        for (name, arcs) in BUILTIN {
            let oid = Oid::from_arcs(arcs.to_vec());
            map.insert(&format!("{BUILTIN_MODULE}::{name}"), oid.clone());
            bare.entry((*name).to_owned()).or_insert(Some(oid));
        }
        let mut ambiguous = Vec::new();
        for (name, oid) in bare {
            match oid {
                Some(oid) => map.insert(&name, oid),
                None => ambiguous.push(name),
            }
        }
        let problems: Vec<(usize, u32, String)> = failures
            .iter()
            .filter_map(|(i, what)| {
                let d = self.definitions.get(*i)?;
                Some((d.source, d.line, format!("{}: {what}", d.name)))
            })
            .collect();
        for (source, line, message) in problems {
            self.problem(source, line, message);
        }
        for name in ambiguous {
            let message = format!("{name}: defined differently by several modules");
            self.problem(usize::MAX, 0, message);
        }
        (map, self.report)
    }
}

fn number(digits: &[u8]) -> Option<u32> {
    std::str::from_utf8(digits).ok()?.parse().ok()
}

/// Reads MIB files, given as (label, content), and returns the names they define: each as
/// `Module::name`, and as `name` when only one identifier has it.
pub fn parse_mibs<'a>(
    files: impl IntoIterator<Item = (&'a str, &'a [u8])>,
    limits: &MibLimits,
) -> (NameMap, MibReport) {
    let mut parser = Parser {
        limits,
        sources: Vec::new(),
        modules: Vec::new(),
        definitions: Vec::new(),
        full: false,
        report: MibReport::default(),
    };
    let mut total = 0usize;
    for (label, data) in files {
        let source = parser.sources.len();
        if source >= limits.max_files {
            parser.problem(usize::MAX, 0, "too many files; the rest is ignored");
            break;
        }
        parser.sources.push(label.to_owned());
        if data.len() > limits.max_file_bytes {
            parser.problem(source, 0, "file too large; skipped");
            continue;
        }
        total = total.saturating_add(data.len());
        if total > limits.max_total_bytes {
            parser.problem(source, 0, "files too large together; the rest is ignored");
            break;
        }
        parser.file(source, data);
    }
    parser.resolve()
}
