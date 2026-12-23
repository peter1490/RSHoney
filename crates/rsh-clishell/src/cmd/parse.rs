//! `cmd.exe` command-line syntax: percent and delayed expansion, then a parse into
//! `&`-separated lists of `&&`/`||` chains of pipelines of commands, groups, `if` and `for`.
//!
//! Quoting follows `cmd`: a double quote toggles quoting and stays in the text; outside
//! quotes `^` escapes the next character and is removed. Commands keep their raw argument
//! text: each built-in splits it as the real command would.

/// Expands `%NAME%` (or `!NAME!` for delayed expansion) with `lookup`, including the
/// `:~start,len` substring and `:old=new` substitution forms. As on the interactive command
/// line, an undefined variable is left as written. The result is cut at `max` bytes.
pub fn expand(
    line: &str,
    delim: char,
    lookup: &dyn Fn(&str) -> Option<String>,
    max: usize,
) -> String {
    let mut out = String::with_capacity(line.len());
    let mut rest = line;
    while let Some(pos) = rest.find(delim) {
        out.push_str(rest.get(..pos).unwrap_or_default());
        let after = rest.get(pos + delim.len_utf8()..).unwrap_or_default();
        let Some(end) = after.find(delim) else {
            out.push(delim);
            rest = after;
            continue;
        };
        let spec = after.get(..end).unwrap_or_default();
        let (name, modifier) = match spec.split_once(':') {
            Some((n, m)) => (n, Some(m)),
            None => (spec, None),
        };
        let value = if name.is_empty() { None } else { lookup(name) };
        match value {
            Some(v) => {
                let v = match modifier {
                    None => Some(v),
                    Some(m) => apply_modifier(&v, m, max),
                };
                match v {
                    Some(v) => {
                        out.push_str(&v);
                        rest = after.get(end + delim.len_utf8()..).unwrap_or_default();
                    }
                    None => {
                        out.push(delim);
                        rest = after;
                    }
                }
            }
            None => {
                out.push(delim);
                rest = after;
            }
        }
        if out.len() > max {
            break;
        }
    }
    if out.len() <= max {
        out.push_str(rest);
    }
    truncate_utf8(&mut out, max);
    out
}

/// The parameter modifiers of `%~…N` and `%%~…v`.
pub const MODIFIERS: &str = "fdpnxsatz";

/// Percent expansion as a batch file does it: `%%` → `%`, `%N`, `%*`, `%~modifiersN`,
/// `%NAME%` (with modifiers); an undefined variable and a lone `%` disappear.
/// `param(None, "")` is `%*`; `param(Some(n), letters)` is `%~lettersN` (`letters` empty
/// and `tilde` false for a plain `%N`).
pub fn expand_batch(
    line: &str,
    lookup: &dyn Fn(&str) -> Option<String>,
    param: &dyn Fn(Option<usize>, Option<&str>) -> String,
    max: usize,
) -> String {
    let c: Vec<char> = line.chars().collect();
    let mut out = String::new();
    let mut i = 0usize;
    while let Some(&ch) = c.get(i) {
        if out.len() > max {
            break;
        }
        if ch != '%' {
            out.push(ch);
            i += 1;
            continue;
        }
        match c.get(i + 1).copied() {
            Some('%') => {
                out.push('%');
                i += 2;
            }
            Some('*') => {
                out.push_str(&param(None, None));
                i += 2;
            }
            Some(d) if d.is_ascii_digit() => {
                let n = d.to_digit(10).and_then(|n| usize::try_from(n).ok());
                out.push_str(&param(n, None));
                i += 2;
            }
            Some('~') => {
                let mut j = i + 2;
                while c
                    .get(j)
                    .is_some_and(|m| MODIFIERS.contains(m.to_ascii_lowercase()))
                {
                    j += 1;
                }
                match c.get(j).and_then(|d| d.to_digit(10)) {
                    Some(n) => {
                        let letters: String = c.get(i + 2..j).unwrap_or_default().iter().collect();
                        let letters = letters.to_ascii_lowercase();
                        out.push_str(&param(usize::try_from(n).ok(), Some(&letters)));
                        i = j + 1;
                    }
                    None => {
                        out.push('%');
                        i += 1;
                    }
                }
            }
            _ => {
                let start = i + 1;
                let end = c
                    .get(start..)
                    .unwrap_or_default()
                    .iter()
                    .position(|x| *x == '%')
                    .map(|p| start + p);
                let Some(end) = end else {
                    i += 1;
                    continue;
                };
                let spec: String = c.get(start..end).unwrap_or_default().iter().collect();
                let (name, modifier) = match spec.split_once(':') {
                    Some((n, m)) => (n, Some(m)),
                    None => (spec.as_str(), None),
                };
                if let Some(v) = lookup(name) {
                    match modifier {
                        None => out.push_str(&v),
                        Some(m) => out.push_str(&apply_modifier(&v, m, max).unwrap_or(v)),
                    }
                }
                i = end + 1;
            }
        }
    }
    truncate_utf8(&mut out, max);
    out
}

fn truncate_utf8(s: &mut String, max: usize) {
    if s.len() > max {
        let mut cut = max;
        while cut > 0 && !s.is_char_boundary(cut) {
            cut -= 1;
        }
        s.truncate(cut);
    }
}

/// `~start[,len]` (negative values count from the end) or `old=new` (`*old` replaces up to
/// the first match). `None` when the modifier is malformed. A replacement stops growing past
/// `max` bytes: the caller cuts it there.
fn apply_modifier(v: &str, m: &str, max: usize) -> Option<String> {
    let chars: Vec<char> = v.chars().collect();
    let n = i64::try_from(chars.len()).unwrap_or(i64::MAX);
    if let Some(sub) = m.strip_prefix('~') {
        let (a, b) = match sub.split_once(',') {
            Some((a, b)) => (a, Some(b)),
            None => (sub, None),
        };
        let a: i64 = if a.trim().is_empty() {
            0
        } else {
            a.trim().parse().ok()?
        };
        let start = if a < 0 {
            n.saturating_add(a).max(0)
        } else {
            a.min(n)
        };
        let end = match b {
            None => n,
            Some(b) => {
                let b: i64 = b.trim().parse().ok()?;
                if b < 0 {
                    n.saturating_add(b).max(start)
                } else {
                    start.saturating_add(b).min(n)
                }
            }
        };
        let (s, e) = (usize::try_from(start).ok()?, usize::try_from(end).ok()?);
        return Some(chars.get(s..e.max(s)).unwrap_or_default().iter().collect());
    }
    let (old, new) = m.split_once('=')?;
    if old.is_empty() {
        return None;
    }
    let lower = v.to_ascii_lowercase();
    if let Some(o) = old.strip_prefix('*') {
        if o.is_empty() {
            return Some(new.to_owned());
        }
        return Some(match lower.find(&o.to_ascii_lowercase()) {
            Some(p) => format!("{new}{}", v.get(p + o.len()..).unwrap_or_default()),
            None => v.to_owned(),
        });
    }
    let ol = old.to_ascii_lowercase();
    let mut out = String::new();
    let mut i = 0usize;
    while let Some(p) = lower.get(i..).and_then(|r| r.find(&ol)) {
        out.push_str(v.get(i..i + p).unwrap_or_default());
        out.push_str(new);
        i += p + ol.len();
        if out.len() > max {
            return Some(out);
        }
    }
    out.push_str(v.get(i..).unwrap_or_default());
    Some(out)
}

/// What a redirection points at.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Target {
    Path(String),
    /// `>&N`.
    Fd(u8),
}

/// One redirection.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Redir {
    /// 0 for `<`, 1 or 2 for output.
    pub fd: u8,
    pub append: bool,
    pub target: Target,
}

impl Redir {
    /// As written (for telemetry).
    pub fn display(&self) -> String {
        let op = match (self.fd, self.append) {
            (0, _) => "<".to_owned(),
            (1, false) => ">".to_owned(),
            (1, true) => ">>".to_owned(),
            (fd, false) => format!("{fd}>"),
            (fd, true) => format!("{fd}>>"),
        };
        match &self.target {
            Target::Path(p) => format!("{op}{p}"),
            Target::Fd(n) => format!("{op}&{n}"),
        }
    }
}

/// Comparison of `if a OP b`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CmpOp {
    /// `==`: exact string comparison.
    Same,
    Equ,
    Neq,
    Lss,
    Leq,
    Gtr,
    Geq,
}

/// Condition of an `if`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Cond {
    Exist(String),
    Defined(String),
    ErrorLevel(String),
    Cmp(String, CmpOp, String),
}

/// `if [/i] [not] COND THEN [else ELSE]`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IfCmd {
    pub icase: bool,
    pub not: bool,
    pub cond: Cond,
    pub then: Node,
    pub els: Option<Node>,
}

/// Kind of a `for`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ForKind {
    Plain,
    /// `/d`: wildcards match directories.
    Dirs,
    /// `/r [root]`: every directory below root.
    Recursive(Option<String>),
    /// `/l`: `(start,step,end)`.
    Range,
    /// `/f ["options"]`: lines of files, a string or a command's output.
    Lines(String),
}

/// `for [kind] %v in (set) do body`. The body is parsed once, with the line: `cmd`
/// substitutes the variable after it has found redirections and `&` (the documented order
/// of its phases, never compared with a real `cmd` here), so a value holding `&`, `>` or a
/// digit before `>` stays part of the argument it was put into.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ForCmd {
    pub kind: ForKind,
    pub var: char,
    pub set: String,
    /// The body as written, for reports.
    pub body: String,
    /// The body as parsed; each iteration substitutes into its words.
    pub node: Node,
}

/// A command.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Cmd {
    /// A simple command: raw text (quotes kept, escapes removed) and redirections.
    Simple {
        text: String,
        redirs: Vec<Redir>,
    },
    Group(Box<Node>, Vec<Redir>),
    If(Box<IfCmd>),
    For(Box<ForCmd>),
    /// `rem`, an empty command, a lone `@`.
    Empty,
}

/// Connector before a pipeline in a chain.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Join {
    First,
    And,
    Or,
}

/// `a | b | c`.
pub type Pipeline = Vec<Cmd>;

/// `p1 && p2 || p3`.
pub type Chain = Vec<(Join, Pipeline)>;

/// `chain & chain & …`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Node(pub Vec<Chain>);

/// Why a line did not parse.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ParseError {
    /// The text of the dialect's error, by key (`syntax_error`…), with the token.
    Syntax { key: &'static str, token: String },
    /// Nesting or size beyond the limits.
    Limit,
}

impl std::fmt::Display for ParseError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Syntax { key, token } => write!(f, "{key}: {token:?}"),
            Self::Limit => f.write_str("limit"),
        }
    }
}

struct Parser<'a> {
    c: &'a [char],
    pos: usize,
    /// Open parentheses (a `)` ends a command only inside one).
    parens: usize,
    nest: usize,
    max_nest: usize,
    commands: usize,
    max_commands: usize,
}

type PResult<T> = Result<T, ParseError>;

fn is_space(c: char) -> bool {
    matches!(c, ' ' | '\t' | '\r' | '\n' | '\x0b' | '\x0c')
}

impl Parser<'_> {
    fn peek(&self) -> Option<char> {
        self.c.get(self.pos).copied()
    }

    fn at(&self, n: usize) -> Option<char> {
        self.c.get(self.pos.saturating_add(n)).copied()
    }

    /// Skips blanks, not line ends (which separate the commands of a batch block).
    fn skip_spaces(&mut self) {
        while self.peek().is_some_and(|c| is_space(c) && c != '\n') {
            self.pos += 1;
        }
    }

    /// Skips blanks and line ends.
    fn skip_lines(&mut self) {
        while self.peek().is_some_and(is_space) {
            self.pos += 1;
        }
    }

    fn text(&self, from: usize, to: usize) -> String {
        self.c.get(from..to).unwrap_or_default().iter().collect()
    }

    /// The word at the cursor, lower case, if it is followed by a delimiter or `stop`.
    fn keyword(&self, word: &str, stop: &[char]) -> bool {
        let n = word.chars().count();
        let w: String = self
            .c
            .get(self.pos..self.pos + n)
            .unwrap_or_default()
            .iter()
            .collect();
        w.eq_ignore_ascii_case(word) && self.at(n).is_none_or(|c| is_space(c) || stop.contains(&c))
    }

    fn enter(&mut self) -> PResult<()> {
        self.nest += 1;
        if self.nest > self.max_nest {
            return Err(ParseError::Limit);
        }
        Ok(())
    }

    fn count(&mut self) -> PResult<()> {
        self.commands += 1;
        if self.commands > self.max_commands {
            return Err(ParseError::Limit);
        }
        Ok(())
    }

    fn list(&mut self) -> PResult<Node> {
        self.enter()?;
        let mut chains = Vec::new();
        loop {
            chains.push(self.chain()?);
            self.skip_spaces();
            let line_end = self.peek() == Some('\n');
            if line_end || (self.peek() == Some('&') && self.at(1) != Some('&')) {
                self.pos += 1;
                if line_end {
                    self.skip_lines();
                } else {
                    self.skip_spaces();
                }
                if self.peek().is_none() || (self.peek() == Some(')') && self.parens > 0) {
                    break;
                }
                continue;
            }
            break;
        }
        self.nest -= 1;
        Ok(Node(chains))
    }

    fn chain(&mut self) -> PResult<Chain> {
        let mut v = vec![(Join::First, self.pipeline()?)];
        loop {
            self.skip_spaces();
            let join = match (self.peek(), self.at(1)) {
                (Some('&'), Some('&')) => Join::And,
                (Some('|'), Some('|')) => Join::Or,
                _ => break,
            };
            self.pos += 2;
            self.skip_spaces();
            if self.peek().is_none() {
                return Err(ParseError::Syntax {
                    key: "unexpected_token",
                    token: if join == Join::And { "&&" } else { "||" }.into(),
                });
            }
            v.push((join, self.pipeline()?));
        }
        Ok(v)
    }

    fn pipeline(&mut self) -> PResult<Pipeline> {
        let mut v = vec![self.command()?];
        loop {
            self.skip_spaces();
            if self.peek() == Some('|') && self.at(1) != Some('|') {
                self.pos += 1;
                self.skip_spaces();
                if self.peek().is_none() {
                    return Err(ParseError::Syntax {
                        key: "unexpected_token",
                        token: "|".into(),
                    });
                }
                v.push(self.command()?);
                continue;
            }
            break;
        }
        Ok(v)
    }

    fn command(&mut self) -> PResult<Cmd> {
        self.count()?;
        while matches!(self.peek(), Some(c) if is_space(c) || c == '@') {
            self.pos += 1;
        }
        match self.peek() {
            None => return Ok(Cmd::Empty),
            Some('(') => {
                self.pos += 1;
                self.parens += 1;
                let node = self.list()?;
                self.skip_lines();
                if self.peek() != Some(')') {
                    return Err(ParseError::Syntax {
                        key: "unbalanced_parenthesis",
                        token: "(".into(),
                    });
                }
                self.pos += 1;
                self.parens -= 1;
                let redirs = self.trailing_redirs()?;
                return Ok(Cmd::Group(Box::new(node), redirs));
            }
            Some(')') if self.parens == 0 => {
                return Err(ParseError::Syntax {
                    key: "unexpected_token",
                    token: ")".into(),
                });
            }
            Some('&' | '|') => {
                let t = self.peek().map(String::from).unwrap_or_default();
                return Err(ParseError::Syntax {
                    key: "unexpected_token",
                    token: t,
                });
            }
            _ => {}
        }
        if self.keyword("if", &[]) {
            self.pos += 2;
            return self.if_cmd();
        }
        if self.keyword("for", &['/']) {
            self.pos += 3;
            return self.for_cmd();
        }
        if self.keyword("rem", &['/']) {
            // The rest of the line is a comment, operators included.
            while self.peek().is_some_and(|c| c != '\n') {
                self.pos += 1;
            }
            return Ok(Cmd::Empty);
        }
        self.simple()
    }

    /// Redirections after a `)`.
    fn trailing_redirs(&mut self) -> PResult<Vec<Redir>> {
        let mut v = Vec::new();
        loop {
            let save = self.pos;
            self.skip_spaces();
            match (self.peek(), self.at(1)) {
                (Some('<' | '>'), _) => v.push(self.redir(None)?),
                (Some(d @ ('0'..='9')), Some('>')) => {
                    self.pos += 1;
                    v.push(self.redir(d.to_digit(10).and_then(|n| u8::try_from(n).ok()))?);
                }
                _ => {
                    self.pos = save;
                    return Ok(v);
                }
            }
        }
    }

    fn simple(&mut self) -> PResult<Cmd> {
        let mut text = String::new();
        let mut redirs = Vec::new();
        let mut quoted = false;
        while let Some(c) = self.peek() {
            if c == '\n' {
                break;
            }
            if quoted {
                text.push(c);
                self.pos += 1;
                if c == '"' {
                    quoted = false;
                }
                continue;
            }
            match c {
                '"' => {
                    quoted = true;
                    text.push(c);
                    self.pos += 1;
                }
                '^' => {
                    self.pos += 1;
                    if let Some(n) = self.peek() {
                        text.push(n);
                        self.pos += 1;
                    }
                }
                '&' | '|' => break,
                ')' if self.parens > 0 => break,
                '<' | '>' => redirs.push(self.redir(None)?),
                d @ '0'..='9'
                    if self.at(1) == Some('>') && text.chars().last().is_none_or(is_space) =>
                {
                    self.pos += 1;
                    redirs.push(self.redir(d.to_digit(10).and_then(|n| u8::try_from(n).ok()))?);
                }
                _ => {
                    text.push(c);
                    self.pos += 1;
                }
            }
        }
        if text.trim().is_empty() && redirs.is_empty() {
            return Ok(Cmd::Empty);
        }
        Ok(Cmd::Simple { text, redirs })
    }

    /// A redirection at the cursor (`<`, `>`, `>>`, after an optional descriptor).
    fn redir(&mut self, fd: Option<u8>) -> PResult<Redir> {
        let input = self.peek() == Some('<');
        self.pos += 1;
        let append = !input && self.peek() == Some('>');
        if append {
            self.pos += 1;
        }
        let fd = if input { 0 } else { fd.unwrap_or(1) };
        if self.peek() == Some('&')
            && let Some(n) = self.at(1).and_then(|c| c.to_digit(10))
        {
            self.pos += 2;
            return Ok(Redir {
                fd,
                append,
                target: Target::Fd(u8::try_from(n).unwrap_or(1)),
            });
        }
        self.skip_spaces();
        let word = self.word(&['&', '|', '<', '>']);
        if word.is_empty() {
            return Err(ParseError::Syntax {
                key: "unexpected_token",
                token: self.peek().map(String::from).unwrap_or_default(),
            });
        }
        Ok(Redir {
            fd,
            append,
            target: Target::Path(word),
        })
    }

    /// A word: a quoted string (quotes kept) or characters up to a space or `stop`.
    fn word(&mut self, stop: &[char]) -> String {
        let mut quoted = false;
        let mut w = String::new();
        while let Some(c) = self.peek() {
            if c == '\n' {
                break;
            }
            if quoted {
                w.push(c);
                self.pos += 1;
                if c == '"' {
                    quoted = false;
                }
                continue;
            }
            if is_space(c) || stop.contains(&c) || (c == ')' && self.parens > 0) {
                break;
            }
            if c == '^' {
                self.pos += 1;
                if let Some(n) = self.peek() {
                    w.push(n);
                    self.pos += 1;
                }
                continue;
            }
            if c == '"' {
                quoted = true;
            }
            w.push(c);
            self.pos += 1;
        }
        w
    }

    fn if_cmd(&mut self) -> PResult<Cmd> {
        self.enter()?;
        let mut icase = false;
        let mut not = false;
        loop {
            self.skip_spaces();
            if self.keyword("/i", &[]) {
                self.pos += 2;
                icase = true;
            } else if self.keyword("not", &[]) {
                self.pos += 3;
                not = true;
            } else {
                break;
            }
        }
        let syntax = || ParseError::Syntax {
            key: "syntax_incorrect",
            token: "if".into(),
        };
        let cond = if self.keyword("exist", &[]) {
            self.pos += 5;
            self.skip_spaces();
            Cond::Exist(self.word(&['&', '|']))
        } else if self.keyword("defined", &[]) {
            self.pos += 7;
            self.skip_spaces();
            Cond::Defined(self.word(&['&', '|']))
        } else if self.keyword("errorlevel", &[]) {
            self.pos += 10;
            self.skip_spaces();
            Cond::ErrorLevel(self.word(&['&', '|']))
        } else {
            let a = self.cmp_operand();
            if a.is_empty() {
                return Err(syntax());
            }
            self.skip_spaces();
            let op = if self.peek() == Some('=') && self.at(1) == Some('=') {
                self.pos += 2;
                CmpOp::Same
            } else {
                let w = self.word(&[]).to_ascii_lowercase();
                match w.as_str() {
                    "equ" => CmpOp::Equ,
                    "neq" => CmpOp::Neq,
                    "lss" => CmpOp::Lss,
                    "leq" => CmpOp::Leq,
                    "gtr" => CmpOp::Gtr,
                    "geq" => CmpOp::Geq,
                    _ => return Err(syntax()),
                }
            };
            self.skip_spaces();
            let b = self.cmp_operand();
            if b.is_empty() {
                return Err(syntax());
            }
            Cond::Cmp(a, op, b)
        };
        self.skip_spaces();
        if self.peek().is_none() {
            return Err(syntax());
        }
        let (then, grouped) = self.body()?;
        let mut els = None;
        if grouped {
            let save = self.pos;
            self.skip_spaces();
            if self.keyword("else", &['(']) {
                self.pos += 4;
                self.skip_spaces();
                els = Some(self.body()?.0);
            } else {
                self.pos = save;
            }
        }
        self.nest -= 1;
        Ok(Cmd::If(Box::new(IfCmd {
            icase,
            not,
            cond,
            then,
            els,
        })))
    }

    /// An operand of `if a==b`: a word that also stops at `==`.
    fn cmp_operand(&mut self) -> String {
        let mut quoted = false;
        let mut w = String::new();
        while let Some(c) = self.peek() {
            if c == '\n' {
                break;
            }
            if quoted {
                w.push(c);
                self.pos += 1;
                if c == '"' {
                    quoted = false;
                }
                continue;
            }
            if is_space(c)
                || matches!(c, '&' | '|')
                || (c == '=' && self.at(1) == Some('='))
                || (c == ')' && self.parens > 0)
            {
                break;
            }
            if c == '"' {
                quoted = true;
            }
            w.push(c);
            self.pos += 1;
        }
        w
    }

    /// Body of `if`/`else`/`for`: a group, or the rest of the line. Returns whether it was a
    /// group (only then can `else` follow).
    fn body(&mut self) -> PResult<(Node, bool)> {
        if self.peek() == Some('(') {
            let cmd = self.command()?;
            Ok((Node(vec![vec![(Join::First, vec![cmd])]]), true))
        } else {
            Ok((self.list()?, false))
        }
    }

    fn for_cmd(&mut self) -> PResult<Cmd> {
        self.enter()?;
        let syntax = |t: &str| ParseError::Syntax {
            key: "unexpected_token",
            token: t.to_owned(),
        };
        self.skip_spaces();
        let mut kind = ForKind::Plain;
        if self.peek() == Some('/') {
            let flag = self.word(&[]).to_ascii_lowercase();
            self.skip_spaces();
            kind = match flag.as_str() {
                "/d" => ForKind::Dirs,
                "/l" => ForKind::Range,
                "/r" => {
                    if self.peek() == Some('%') {
                        ForKind::Recursive(None)
                    } else {
                        let root = self.word(&[]);
                        self.skip_spaces();
                        ForKind::Recursive(Some(root))
                    }
                }
                "/f" => {
                    if self.peek() == Some('"') {
                        let o = self.word(&[]);
                        self.skip_spaces();
                        ForKind::Lines(o.trim_matches('"').to_owned())
                    } else {
                        ForKind::Lines(String::new())
                    }
                }
                _ => return Err(syntax(&flag)),
            };
        }
        if self.peek() != Some('%') {
            return Err(syntax(&self.word(&[])));
        }
        self.pos += 1;
        if self.peek() == Some('%') {
            self.pos += 1;
        }
        let var = match self.peek() {
            Some(c) if !is_space(c) => c,
            _ => return Err(syntax("%")),
        };
        self.pos += 1;
        self.skip_spaces();
        if !self.keyword("in", &['(']) {
            return Err(syntax(&self.word(&[])));
        }
        self.pos += 2;
        self.skip_spaces();
        if self.peek() != Some('(') {
            return Err(syntax(&self.word(&[])));
        }
        self.pos += 1;
        let lines = matches!(kind, ForKind::Lines(_));
        let start = self.pos;
        let mut depth = 0usize;
        let mut quote: Option<char> = None;
        loop {
            let Some(c) = self.peek() else {
                return Err(ParseError::Syntax {
                    key: "unbalanced_parenthesis",
                    token: "(".into(),
                });
            };
            match (quote, c) {
                (Some(q), c) if c == q => quote = None,
                (Some(_), _) => {}
                (None, '"') => quote = Some(c),
                // Command and string quotes of `for /f` only.
                (None, '\'' | '`') if lines => quote = Some(c),
                (None, '(') => depth += 1,
                (None, ')') if depth == 0 => break,
                (None, ')') => depth -= 1,
                _ => {}
            }
            self.pos += 1;
        }
        let set = self.text(start, self.pos);
        self.pos += 1;
        self.skip_spaces();
        if !self.keyword("do", &['(']) {
            return Err(syntax(&self.word(&[])));
        }
        self.pos += 2;
        self.skip_spaces();
        if self.peek().is_none() {
            return Err(syntax("do"));
        }
        let body_start = self.pos;
        let (node, _) = self.body()?;
        let body = self.text(body_start, self.pos);
        self.nest -= 1;
        Ok(Cmd::For(Box::new(ForCmd {
            kind,
            var,
            set,
            body,
            node,
        })))
    }
}

/// Parses one (already percent-expanded) line.
pub fn parse(line: &str, max_nest: usize, max_commands: usize) -> Result<Node, ParseError> {
    let chars: Vec<char> = line.chars().collect();
    let mut p = Parser {
        c: &chars,
        pos: 0,
        parens: 0,
        nest: 0,
        max_nest: max_nest.max(2),
        commands: 0,
        max_commands: max_commands.max(1),
    };
    let node = p.list()?;
    p.skip_spaces();
    if let Some(c) = p.peek() {
        return Err(ParseError::Syntax {
            key: "unexpected_token",
            token: c.to_string(),
        });
    }
    Ok(node)
}

/// Splits argument text into words: blanks (and `,` `;` `=` when `cmd_delims`) separate,
/// double quotes group and are removed.
pub fn split_args(text: &str, cmd_delims: bool) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut quoted = false;
    let mut any = false;
    for c in text.chars() {
        if c == '"' {
            quoted = !quoted;
            any = true;
            continue;
        }
        if !quoted && (is_space(c) || (cmd_delims && matches!(c, ',' | ';' | '='))) {
            if any {
                out.push(std::mem::take(&mut cur));
                any = false;
            }
            continue;
        }
        cur.push(c);
        any = true;
    }
    if any {
        out.push(cur);
    }
    out
}

/// Splits a command's text into its name and the rest. The name ends at a blank or at one
/// of `/ \ . ( + , ; = :` when what precedes is a known command (`dir/w`, `cd..`, `echo.`).
pub fn split_name(text: &str, known: &dyn Fn(&str) -> bool) -> (String, String) {
    let t = text.trim_start_matches(|c: char| is_space(c) || matches!(c, ',' | ';' | '='));
    let mut quoted = false;
    let mut end = t.len();
    for (i, c) in t.char_indices() {
        if c == '"' {
            quoted = !quoted;
            continue;
        }
        if !quoted && is_space(c) {
            end = i;
            break;
        }
    }
    let first = t.get(..end).unwrap_or_default();
    if !known(&first.replace('"', "")) {
        for (i, c) in first.char_indices() {
            if i > 0
                && matches!(
                    c,
                    '/' | '.' | '(' | '+' | ',' | ';' | '=' | '\\' | ':' | '['
                )
            {
                let head = first.get(..i).unwrap_or_default();
                if known(head) {
                    return (head.to_owned(), t.get(i..).unwrap_or_default().to_owned());
                }
            }
        }
    }
    (
        first.to_owned(),
        t.get(end..).unwrap_or_default().to_owned(),
    )
}
