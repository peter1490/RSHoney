//! Shell command-line lexer and parser (POSIX `sh` plus optional bash extensions), over raw
//! bytes.
//!
//! Always supported: words with single quotes, double quotes and backslash escapes; `$name`,
//! `${name}`, `$?`, `$$`, `$#`, `$0`–`$9`, `$@`, `$*`; command substitution `$(…)` and
//! `` `…` ``; tilde; comments; `;`, `&`, newline, `&&`, `||`, `|`, `!`; redirections
//! `<`, `>`, `>>`, `>|`, `N>`, `N>>`, `N>&M`, `&>`, `&>>`; assignments before a command.
//!
//! With [`Grammar::posix`]: compound commands (`if`, `while`, `until`, `for`, `case`,
//! `{ …; }`, `( … )`), function definitions `name() …`, here-documents `<<` and `<<-`,
//! arithmetic expansion `$((…))`, the `${name<op>word}` operators (`:-`, `:=`, `:?`, `:+`,
//! with or without the colon, `#`, `##`, `%`, `%%`, `${#name}`), `<&N`, `N>&-`, `<>`.
//! Bash extensions have their own switches in [`Grammar`] (among them `[[ … ]]`, arrays and
//! process substitution). Everything that is not enabled, or not implemented (`select`,
//! `coproc`, `|&`), is
//! reported as [`ParseError::Unsupported`] so the caller can treat it as a miss rather than
//! guess. Nesting is bounded by [`ParseOptions::max_depth`].

use serde::{Deserialize, Serialize};

/// A piece of a word.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Part {
    /// Literal bytes; `quoted` disables field splitting and globbing.
    Lit { bytes: Vec<u8>, quoted: bool },
    /// Parameter expansion.
    Param { name: String, quoted: bool },
    /// Command substitution (source text).
    Subst { src: Vec<u8>, quoted: bool },
    /// `~` or `~user` at the start of a word.
    Tilde { user: String },
    /// Arithmetic expansion `$((…))`: the expression, whose parameters and substitutions
    /// are expanded before it is evaluated.
    Arith { expr: Word, quoted: bool },
    /// `<(command)` (`input`) or `>(command)` (bash): a path that reads or feeds it.
    ProcSubst { src: Vec<u8>, input: bool },
    /// `${name<op>arg}`. `arg2` is the replacement of `${name/pat/rep}` or the length of
    /// `${name:off:len}`; `index` is the subscript of `${name[…]}` (bash).
    Expand {
        name: String,
        index: Option<Box<Subscript>>,
        op: ParamOp,
        arg: Option<Word>,
        arg2: Option<Word>,
        quoted: bool,
    },
}

/// Operators of `${name<op>word}`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ParamOp {
    /// `${#name}`
    Length,
    /// `${name:-word}` (`colon`) or `${name-word}`.
    Default { colon: bool },
    /// `${name:=word}` or `${name=word}`.
    Assign { colon: bool },
    /// `${name:?word}` or `${name?word}`.
    Error { colon: bool },
    /// `${name:+word}` or `${name+word}`.
    Alternate { colon: bool },
    /// `${name#pat}` or `${name##pat}` (`longest`).
    TrimPrefix { longest: bool },
    /// `${name%pat}` or `${name%%pat}` (`longest`).
    TrimSuffix { longest: bool },
    /// `${name/pat/rep}`, `${name//pat/rep}` (`all`), `${name/#pat/rep}`, `${name/%pat/rep}`
    /// (bash).
    Replace { all: bool, anchor: Anchor },
    /// `${name:offset}` or `${name:offset:length}` (bash).
    Substring,
    /// `${name^}`, `${name^^}`, `${name,}`, `${name,,}` (bash).
    Case { upper: bool, all: bool },
    /// `${!name}` (bash).
    Indirect,
    /// `${name[sub]}`: no operator.
    Value,
    /// `${!name[@]}` (bash).
    Keys,
    /// An operator this shell does not have: a bad substitution when it is reached.
    Invalid,
}

/// The subscript of `${name[…]}`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Subscript {
    /// `[@]`
    All,
    /// `[*]`
    Star,
    /// `[expression]` (indexed array) or `[key]` (associative).
    At(Word),
}

/// `name=value`, `name+=value`, `name[sub]=value` or `name=(…)`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Assign {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub index: Option<Word>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub append: bool,
    pub value: AssignValue,
}

/// The right-hand side of an assignment.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum AssignValue {
    Word(Word),
    Array(Vec<ArrayItem>),
}

/// One element of `name=(…)`: `word` or `[sub]=word`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArrayItem {
    pub index: Option<Word>,
    pub value: Word,
}

impl Assign {
    /// Source form, for events and job reports.
    pub fn display(&self) -> String {
        let index = self
            .index
            .as_ref()
            .map(|w| format!("[{}]", w.display()))
            .unwrap_or_default();
        let op = if self.append { "+=" } else { "=" };
        let value = match &self.value {
            AssignValue::Word(w) => w.display(),
            AssignValue::Array(items) => {
                let items: Vec<String> = items
                    .iter()
                    .map(|i| match &i.index {
                        Some(k) => format!("[{}]={}", k.display(), i.value.display()),
                        None => i.value.display(),
                    })
                    .collect();
                format!("({})", items.join(" "))
            }
        };
        format!("{}{index}{op}{value}", self.name)
    }
}

/// The expression of `[[ … ]]` (bash).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Cond {
    Not(Box<Cond>),
    And(Box<Cond>, Box<Cond>),
    Or(Box<Cond>, Box<Cond>),
    /// `-f word` and the other one-operand tests.
    Unary(String, Word),
    /// `word op word`.
    Binary(Word, String, Word),
    /// A word on its own: true when not empty.
    Word(Word),
}

/// Where the pattern of `${name/pat/rep}` must match.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Anchor {
    Anywhere,
    Start,
    End,
}

/// A word: parts plus its source text.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Word {
    pub parts: Vec<Part>,
    pub raw: Vec<u8>,
}

impl Word {
    /// The word as plain unquoted literal text, if it is one.
    pub fn plain(&self) -> Option<&[u8]> {
        match self.parts.as_slice() {
            [
                Part::Lit {
                    bytes,
                    quoted: false,
                },
            ] => Some(bytes),
            _ => None,
        }
    }

    /// Source text, lossy.
    pub fn display(&self) -> String {
        String::from_utf8_lossy(&self.raw).into_owned()
    }

    /// An unquoted literal word.
    pub fn literal_unquoted(bytes: &[u8]) -> Word {
        Word {
            parts: vec![Part::Lit {
                bytes: bytes.to_vec(),
                quoted: false,
            }],
            raw: bytes.to_vec(),
        }
    }

    /// A quoted literal word.
    pub fn literal(bytes: &[u8]) -> Word {
        Word {
            parts: vec![Part::Lit {
                bytes: bytes.to_vec(),
                quoted: true,
            }],
            raw: bytes.to_vec(),
        }
    }
}

/// Redirection operators.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum RedirOp {
    /// `[n]<file`
    In,
    /// `[n]>file`
    Out,
    /// `[n]>>file`
    Append,
    /// `[n]>&m`
    Dup(u8),
    /// `&>file`
    Both,
    /// `&>>file`
    BothAppend,
    /// `[n]<<word` or `[n]<<-word` (`strip_tabs`). The target is the delimiter as written,
    /// [`Redir::body`] the document; `expand` is false when the delimiter was quoted.
    HereDoc { strip_tabs: bool, expand: bool },
    /// `[n]<<<word` (bash).
    HereString,
    /// `[n]<&m`
    DupIn(u8),
    /// `[n]>&-` or `[n]<&-`
    Close,
    /// `[n]<>file`
    ReadWrite,
}

/// A redirection.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Redir {
    pub fd: u8,
    pub op: RedirOp,
    pub target: Option<Word>,
    /// Body of a here-document.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body: Option<Word>,
}

impl Redir {
    /// Source form, for events.
    pub fn display(&self) -> String {
        let t = self.target.as_ref().map(Word::display).unwrap_or_default();
        match self.op {
            RedirOp::In => format!("{}<{t}", fd_prefix(self.fd, 0)),
            RedirOp::Out => format!("{}>{t}", fd_prefix(self.fd, 1)),
            RedirOp::Append => format!("{}>>{t}", fd_prefix(self.fd, 1)),
            RedirOp::Dup(m) => format!("{}>&{m}", fd_prefix(self.fd, 1)),
            RedirOp::Both => format!("&>{t}"),
            RedirOp::BothAppend => format!("&>>{t}"),
            RedirOp::HereDoc { strip_tabs, .. } => format!(
                "{}<<{}{t}",
                fd_prefix(self.fd, 0),
                if strip_tabs { "-" } else { "" }
            ),
            RedirOp::HereString => format!("{}<<<{t}", fd_prefix(self.fd, 0)),
            RedirOp::DupIn(m) => format!("{}<&{m}", fd_prefix(self.fd, 0)),
            RedirOp::Close => format!("{}>&-", fd_prefix(self.fd, 1)),
            RedirOp::ReadWrite => format!("{}<>{t}", fd_prefix(self.fd, 0)),
        }
    }
}

fn fd_prefix(fd: u8, default: u8) -> String {
    if fd == default {
        String::new()
    } else {
        fd.to_string()
    }
}

/// A simple command, or a compound command with its redirections.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SimpleCmd {
    pub assigns: Vec<Assign>,
    pub words: Vec<Word>,
    pub redirs: Vec<Redir>,
    /// Set for compound commands and function definitions; `assigns` and `words` are then
    /// empty and `redirs` apply to the whole compound.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compound: Option<Box<Compound>>,
    /// The line of the source the command starts on, from 2 on; 0 on the first line.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub line: u32,
}

#[allow(clippy::trivially_copy_pass_by_ref)]
fn is_zero(n: &u32) -> bool {
    *n == 0
}

/// Compound commands.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Compound {
    /// `{ list; }`
    Group(Script),
    /// `( list )`
    Subshell(Script),
    /// `if c; then b; [elif c; then b;]… [else b;] fi`
    If {
        branches: Vec<(Script, Script)>,
        otherwise: Option<Script>,
    },
    /// `while c; do b; done`, or `until` when `until`.
    Loop {
        until: bool,
        cond: Script,
        body: Script,
    },
    /// `for var [in words]; do b; done` (`words` absent: the positional parameters).
    For {
        var: String,
        words: Option<Vec<Word>>,
        body: Script,
    },
    /// `for ((init; cond; step)); do b; done` (bash).
    ArithFor {
        init: Word,
        cond: Word,
        step: Word,
        body: Script,
    },
    /// `select var [in words]; do b; done` (bash).
    Select {
        var: String,
        words: Option<Vec<Word>>,
        body: Script,
    },
    /// `case word in pat|pat) list;; … esac`
    Case { word: Word, arms: Vec<CaseArm> },
    /// `name() compound-command`
    Function { name: String, body: Box<SimpleCmd> },
    /// `(( expression ))` (bash).
    Arith(Word),
    /// `[[ expression ]]` (bash).
    Cond(Box<Cond>),
}

/// One arm of a `case`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CaseArm {
    pub patterns: Vec<Word>,
    pub body: Script,
    pub end: CaseEnd,
}

/// How a `case` arm ends.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum CaseEnd {
    /// `;;`
    Break,
    /// `;&`: run the next arm's body too (bash).
    FallThrough,
    /// `;;&`: keep testing the following patterns (bash).
    Continue,
}

/// Commands joined by `|`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Pipeline {
    pub negate: bool,
    pub cmds: Vec<SimpleCmd>,
}

/// `&&` / `||`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Logic {
    And,
    Or,
}

/// Pipelines joined by `&&` and `||`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AndOr {
    pub first: Pipeline,
    pub rest: Vec<(Logic, Pipeline)>,
}

/// A whole command line or script: and-or lists, each optionally backgrounded.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Script {
    pub items: Vec<(AndOr, bool)>,
}

/// Why a line did not parse.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum ParseError {
    /// Quote or substitution not closed. Context: what is open.
    #[error("unterminated {0}")]
    Unterminated(&'static str),
    /// An operator where a command was expected. Context: the token.
    #[error("syntax error near unexpected token `{0}'")]
    Unexpected(String),
    /// A construct the emulator does not implement.
    #[error("unsupported construct {0}")]
    Unsupported(String),
    /// Too many words or commands.
    #[error("line too complex")]
    TooComplex,
    /// The input ended inside a compound command. Context: the word that would close it.
    #[error("syntax error: unexpected end of file (expecting \"{expecting}\")")]
    UnexpectedEof { expecting: String },
}

/// Which constructs the parser accepts beyond simple commands. All off by default: the
/// default grammar accepts exactly what earlier versions accepted.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Grammar {
    /// POSIX `sh` grammar: compound commands, functions, here-documents, `$((…))`, the
    /// `${name<op>word}` family, `<&`, `>&-`, `<>`.
    pub posix: bool,
    /// `{a,b}` and `{1..9}` brace expansion (bash, some ash builds).
    pub brace_expansion: bool,
    /// `<<<word` (bash).
    pub here_strings: bool,
    /// `(( expression ))` and `for ((…))` (bash).
    pub arith_command: bool,
    /// `function name { … }` (bash).
    pub function_keyword: bool,
    /// `${name/pat/rep}`, `${name:off:len}`, `${name^^}`, `${!name}` (bash).
    pub bash_parameter_ops: bool,
    /// The shell has those but not the case changes `${name^^}` and `${name,,}` (ash).
    pub no_case_ops: bool,
    /// `;&` and `;;&` in `case` (bash).
    pub case_fallthrough: bool,
    /// `$'…'` quoting (bash, ash).
    pub ansi_c_quotes: bool,
    /// Interpreter switch: `cmd &` runs as a background job with job-control reporting
    /// (`[1] 1234`, `jobs`, `wait`, `$!`) instead of in the foreground.
    pub background_jobs: bool,
    /// `[[ … ]]` conditional commands (bash).
    pub double_bracket: bool,
    /// Indexed and associative arrays: `a=(…)`, `a[i]=v`, `${a[@]}`, `declare -a` (bash).
    pub arrays: bool,
    /// `<(command)` and `>(command)` (bash).
    pub process_substitution: bool,
    /// `select` menus (bash).
    pub select: bool,
    /// `&>file`, `&>>file` and `>&file` (bash, some ash builds). Without it `&>` is `&`
    /// followed by `>`, as in dash.
    pub amp_redirect: bool,
}

/// Parser options besides the size limits.
#[derive(Clone, Copy, Debug)]
pub struct ParseOptions {
    pub grammar: Grammar,
    /// Maximum nesting of compound commands and of words inside `${…}`.
    pub max_depth: usize,
}

impl Default for ParseOptions {
    fn default() -> Self {
        Self {
            grammar: Grammar::default(),
            max_depth: 64,
        }
    }
}

/// Result of [`parse_report`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Parsed {
    pub result: Result<Script, ParseError>,
    /// Set when the input ends inside something an interactive shell would continue on a
    /// further line (open quote, compound command, here-document, trailing `&&`, `|` or
    /// backslash): what is open.
    pub incomplete: Option<&'static str>,
    /// Delimiters of here-documents ended by the end of the input rather than by their
    /// delimiter line.
    pub heredoc_eof: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Tok {
    Word(Word),
    Semi,
    Amp,
    Newline,
    AndIf,
    OrIf,
    /// `|&` (bash): the error output goes into the pipe too.
    PipeBoth,
    Pipe,
    Redir(u8, RedirOp),
    HereDoc {
        fd: u8,
        strip: bool,
        expand: bool,
        delim: Word,
        index: usize,
    },
    LParen,
    RParen,
    DSemi,
    SemiAmp,
    DSemiAmp,
    ArithCmd(Vec<u8>),
    /// `[[ … ]]`, already parsed.
    Cond(Box<Cond>),
    /// `name=(…)`.
    ArrayAssign(Box<Assign>),
}

impl Tok {
    fn display(&self) -> String {
        match self {
            Tok::Word(w) => w.display(),
            Tok::Semi => ";".into(),
            Tok::Amp => "&".into(),
            Tok::Newline => "newline".into(),
            Tok::AndIf => "&&".into(),
            Tok::OrIf => "||".into(),
            Tok::Pipe => "|".into(),
            Tok::PipeBoth => "|&".into(),
            Tok::Redir(fd, op) => Redir {
                fd: *fd,
                op: *op,
                target: None,
                body: None,
            }
            .display(),
            Tok::HereDoc { strip, .. } => if *strip { "<<-" } else { "<<" }.into(),
            Tok::LParen => "(".into(),
            Tok::RParen => ")".into(),
            Tok::DSemi => ";;".into(),
            Tok::SemiAmp => ";&".into(),
            Tok::DSemiAmp => ";;&".into(),
            Tok::ArithCmd(_) => "((".into(),
            Tok::Cond(_) => "[[".into(),
            Tok::ArrayAssign(a) => a.display(),
        }
    }
}

const RESERVED: &[&str] = &[
    "if", "then", "else", "elif", "fi", "for", "while", "until", "do", "done", "case", "esac",
    "function", "select", "{", "}", "[[", "]]",
];

/// Reserved words that stay unsupported even with the POSIX grammar.
const NEVER: &[&str] = &["[[", "]]"];

/// Limits for parsing.
#[derive(Clone, Copy, Debug)]
pub struct ParseLimits {
    pub max_tokens: usize,
    pub max_commands: usize,
}

fn is_name_start(b: u8) -> bool {
    b.is_ascii_alphabetic() || b == b'_'
}

fn is_name(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

/// Whether `s` is a valid variable name.
pub fn valid_name(s: &[u8]) -> bool {
    s.first().is_some_and(|c| is_name_start(*c)) && s.iter().all(|c| is_name(*c))
}

fn is_meta(b: u8) -> bool {
    matches!(
        b,
        b' ' | b'\t' | b'\n' | b';' | b'&' | b'|' | b'<' | b'>' | b'(' | b')'
    )
}

fn lossy(b: &[u8]) -> String {
    String::from_utf8_lossy(b).into_owned()
}

/// Shell quote removal on the source text of a word (here-document delimiters).
fn unquote(raw: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut i = 0usize;
    while let Some(&c) = raw.get(i) {
        i += 1;
        match c {
            b'\\' => {
                if let Some(&n) = raw.get(i) {
                    out.push(n);
                    i += 1;
                }
            }
            b'\'' => {
                while let Some(&n) = raw.get(i) {
                    i += 1;
                    if n == b'\'' {
                        break;
                    }
                    out.push(n);
                }
            }
            b'"' => {
                while let Some(&n) = raw.get(i) {
                    i += 1;
                    match n {
                        b'"' => break,
                        b'\\' if raw.get(i).is_some_and(|x| b"$`\"\\".contains(x)) => {
                            if let Some(&x) = raw.get(i) {
                                out.push(x);
                            }
                            i += 1;
                        }
                        _ => out.push(n),
                    }
                }
            }
            _ => out.push(c),
        }
    }
    out
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    /// The argument of `${name<op>word}` outside double quotes, and patterns: quotes work,
    /// blanks are literal.
    Unquoted,
    /// The argument of `${name<op>word}` inside double quotes.
    Quoted,
    /// An expanding here-document body.
    HereDoc,
    /// An arithmetic expression.
    Arith,
}

struct PendingDoc {
    index: usize,
    /// Where the line of its operator begins.
    line: usize,
    delim: Vec<u8>,
    strip: bool,
    expand: bool,
}

struct Lexer<'a> {
    s: &'a [u8],
    i: usize,
    g: Grammar,
    depth: usize,
    max_depth: usize,
    /// Blanks and operators are literal (sub-words).
    literal_meta: bool,
    /// Lexing the right-hand side of `=~`: `|` and balanced parentheses belong to the word.
    regex_word: bool,
    pending: Vec<PendingDoc>,
    bodies: Vec<Option<Word>>,
    eof: Option<&'static str>,
    heredoc_eof: Vec<String>,
    /// Where the line begins that opened the first here-document left unfinished.
    open_line: Option<usize>,
    /// The newline bytes before [`Self::lines_at`].
    lines_counted: u32,
    lines_at: usize,
    /// For each newline token, the line of the source that follows it.
    newline_lines: Vec<u32>,
    /// Where each line after the first begins.
    line_starts: Vec<usize>,
}

fn sub_word(
    src: &[u8],
    mode: Mode,
    g: Grammar,
    depth: usize,
    max_depth: usize,
) -> Result<Word, ParseError> {
    if depth > max_depth {
        return Err(ParseError::TooComplex);
    }
    let mut lx = Lexer::new(src, g, max_depth);
    lx.depth = depth;
    match mode {
        Mode::Unquoted => {
            lx.literal_meta = true;
            lx.word()
        }
        m => lx.quoted_body(m),
    }
}

fn command_position(out: &[Tok]) -> bool {
    match out.last() {
        None
        | Some(
            Tok::Semi
            | Tok::Newline
            | Tok::Amp
            | Tok::AndIf
            | Tok::OrIf
            | Tok::Pipe
            | Tok::PipeBoth
            | Tok::LParen
            | Tok::DSemi
            | Tok::SemiAmp
            | Tok::DSemiAmp,
        ) => true,
        Some(Tok::Word(w)) => matches!(
            w.plain(),
            Some(
                b"do"
                    | b"then"
                    | b"else"
                    | b"elif"
                    | b"{"
                    | b"!"
                    | b"for"
                    | b"if"
                    | b"while"
                    | b"until"
            )
        ),
        _ => false,
    }
}

impl<'a> Lexer<'a> {
    fn new(s: &'a [u8], g: Grammar, max_depth: usize) -> Self {
        Self {
            s,
            i: 0,
            g,
            depth: 0,
            max_depth,
            literal_meta: false,
            regex_word: false,
            pending: Vec::new(),
            bodies: Vec::new(),
            eof: None,
            heredoc_eof: Vec::new(),
            open_line: None,
            line_starts: Vec::new(),
            lines_counted: 0,
            lines_at: 0,
            newline_lines: Vec::new(),
        }
    }

    fn peek(&self) -> Option<u8> {
        self.s.get(self.i).copied()
    }

    fn peek_at(&self, k: usize) -> Option<u8> {
        self.s.get(self.i + k).copied()
    }

    fn at_eof(&mut self, what: &'static str) {
        if self.eof.is_none() {
            self.eof = Some(what);
        }
    }

    /// Reads the tokens into `out`, which on an error holds those read before it.
    fn tokens(&mut self, max: usize, out: &mut Vec<Tok>) -> Result<(), ParseError> {
        loop {
            if out.len() > max {
                return Err(ParseError::TooComplex);
            }
            let Some(b) = self.peek() else {
                if !self.pending.is_empty() {
                    self.read_heredocs()?;
                }
                return Ok(());
            };
            match b {
                b' ' | b'\t' | b'\r' => self.i += 1,
                b'\\' if self.peek_at(1) == Some(b'\n') => self.i += 2,
                b'#' => {
                    while let Some(c) = self.peek() {
                        if c == b'\n' {
                            break;
                        }
                        self.i += 1;
                    }
                }
                b'\n' => {
                    self.i += 1;
                    out.push(Tok::Newline);
                    if !self.pending.is_empty() {
                        self.read_heredocs()?;
                    }
                    self.line_starts.push(self.i);
                    let passed = self.s.get(self.lines_at..self.i).unwrap_or_default();
                    let more = passed.iter().filter(|c| **c == b'\n').count();
                    self.lines_counted = self
                        .lines_counted
                        .saturating_add(u32::try_from(more).unwrap_or(u32::MAX));
                    self.lines_at = self.i;
                    self.newline_lines
                        .push(self.lines_counted.saturating_add(1));
                }
                b';' => {
                    if self.peek_at(1) == Some(b';') {
                        if !self.g.posix {
                            return Err(ParseError::Unsupported(";;".into()));
                        }
                        if self.g.case_fallthrough && self.peek_at(2) == Some(b'&') {
                            self.i += 3;
                            out.push(Tok::DSemiAmp);
                        } else {
                            self.i += 2;
                            out.push(Tok::DSemi);
                        }
                    } else if self.g.posix
                        && self.g.case_fallthrough
                        && self.peek_at(1) == Some(b'&')
                    {
                        self.i += 2;
                        out.push(Tok::SemiAmp);
                    } else {
                        self.i += 1;
                        out.push(Tok::Semi);
                    }
                }
                b'&' => match self.peek_at(1) {
                    Some(b'&') => {
                        self.i += 2;
                        out.push(Tok::AndIf);
                    }
                    Some(b'>') if self.g.amp_redirect => {
                        self.i += 2;
                        let op = if self.peek() == Some(b'>') {
                            self.i += 1;
                            RedirOp::BothAppend
                        } else {
                            RedirOp::Both
                        };
                        out.push(Tok::Redir(1, op));
                    }
                    _ => {
                        self.i += 1;
                        out.push(Tok::Amp);
                    }
                },
                b'|' => match self.peek_at(1) {
                    Some(b'|') => {
                        self.i += 2;
                        out.push(Tok::OrIf);
                    }
                    Some(b'&') if self.g.amp_redirect => {
                        self.i += 2;
                        out.push(Tok::PipeBoth);
                    }
                    Some(b'&') => return Err(ParseError::Unsupported("|&".into())),
                    _ => {
                        self.i += 1;
                        out.push(Tok::Pipe);
                    }
                },
                b'(' | b')' if !self.g.posix => {
                    return Err(ParseError::Unsupported((b as char).to_string()));
                }
                b'(' => {
                    if self.i > 0
                        && self.s.get(self.i - 1) == Some(&b'=')
                        && self.prev_is_word_char()
                    {
                        if !self.g.arrays {
                            return Err(if self.g.posix {
                                ParseError::Unexpected("(".into())
                            } else {
                                ParseError::Unsupported("array assignment".into())
                            });
                        }
                        let target = match out.last() {
                            Some(Tok::Word(w)) => array_target(w),
                            _ => None,
                        };
                        if let Some((name, index, append)) = target {
                            if index.is_some() {
                                return Err(ParseError::Unexpected("(".into()));
                            }
                            out.pop();
                            let items = self.array_items(max)?;
                            out.push(Tok::ArrayAssign(Box::new(Assign {
                                name,
                                index: None,
                                append,
                                value: AssignValue::Array(items),
                            })));
                            continue;
                        }
                    }
                    if self.peek_at(1) == Some(b'(')
                        && self.g.arith_command
                        && command_position(out)
                    {
                        match self.arith_end(self.i + 2) {
                            Ok(Some(end)) => {
                                let src = self.s.get(self.i + 2..end).unwrap_or_default().to_vec();
                                self.i = end + 2;
                                out.push(Tok::ArithCmd(src));
                                continue;
                            }
                            Ok(None) => {}
                            Err(()) => {
                                self.at_eof("((");
                                return Err(ParseError::Unterminated("arithmetic command"));
                            }
                        }
                    }
                    self.i += 1;
                    out.push(Tok::LParen);
                }
                b')' => {
                    self.i += 1;
                    out.push(Tok::RParen);
                }
                b'<' | b'>' if self.g.process_substitution && self.peek_at(1) == Some(b'(') => {
                    out.push(Tok::Word(self.word()?));
                }
                b'<' | b'>' => out.push(self.redir(None)?),
                b'0'..=b'9'
                    if matches!(self.peek_at(1), Some(b'<' | b'>'))
                        && !self.prev_is_word_char() =>
                {
                    self.i += 1;
                    out.push(self.redir(Some(b - b'0'))?);
                }
                b'[' if self.g.double_bracket
                    && self.peek_at(1) == Some(b'[')
                    && matches!(self.peek_at(2), None | Some(b' ' | b'\t' | b'\r' | b'\n'))
                    && command_position(out) =>
                {
                    self.i += 2;
                    let cond = self.conditional(max)?;
                    out.push(Tok::Cond(Box::new(cond)));
                }
                _ => out.push(Tok::Word(self.word()?)),
            }
        }
    }

    /// The items of `name=(…)`, from the `(`.
    fn array_items(&mut self, max: usize) -> Result<Vec<ArrayItem>, ParseError> {
        self.i += 1;
        let mut items = Vec::new();
        loop {
            if items.len() > max {
                return Err(ParseError::TooComplex);
            }
            match self.peek() {
                None => {
                    self.at_eof(")");
                    return Err(ParseError::UnexpectedEof {
                        expecting: ")".into(),
                    });
                }
                Some(b' ' | b'\t' | b'\r' | b'\n') => self.i += 1,
                Some(b'#') => {
                    while self.peek().is_some_and(|c| c != b'\n') {
                        self.i += 1;
                    }
                }
                Some(b')') => {
                    self.i += 1;
                    return Ok(items);
                }
                Some(b'<' | b'>')
                    if self.g.process_substitution && self.peek_at(1) == Some(b'(') =>
                {
                    let value = self.word()?;
                    items.push(ArrayItem { index: None, value });
                }
                Some(c) if is_meta(c) => {
                    return Err(ParseError::Unexpected((c as char).to_string()));
                }
                Some(_) => {
                    let w = self.word()?;
                    items.push(match split_index(&w) {
                        Some((index, false, value)) => ArrayItem {
                            index: Some(index),
                            value,
                        },
                        _ => ArrayItem {
                            index: None,
                            value: w,
                        },
                    });
                }
            }
        }
    }

    /// The expression of `[[ … ]]`, after the `[[`.
    fn conditional(&mut self, max: usize) -> Result<Cond, ParseError> {
        let mut toks: Vec<CondTok> = Vec::new();
        loop {
            if toks.len() > max {
                return Err(ParseError::TooComplex);
            }
            let regex = matches!(
                toks.last(),
                Some(CondTok::Word(w)) if w.plain() == Some(b"=~".as_slice())
            );
            match self.peek() {
                None => {
                    self.at_eof("]]");
                    return Err(ParseError::UnexpectedEof {
                        expecting: "]]".into(),
                    });
                }
                Some(b' ' | b'\t' | b'\r' | b'\n') => self.i += 1,
                Some(b']')
                    if self.peek_at(1) == Some(b']')
                        && self.peek_at(2).is_none_or(|c| is_meta(c) || c == b'\r') =>
                {
                    self.i += 2;
                    break;
                }
                Some(_) if regex => {
                    self.regex_word = true;
                    let w = self.word();
                    self.regex_word = false;
                    toks.push(CondTok::Word(w?));
                }
                Some(b'&') if self.peek_at(1) == Some(b'&') => {
                    self.i += 2;
                    toks.push(CondTok::And);
                }
                Some(b'|') if self.peek_at(1) == Some(b'|') => {
                    self.i += 2;
                    toks.push(CondTok::Or);
                }
                Some(b'(') => {
                    self.i += 1;
                    toks.push(CondTok::Open);
                }
                Some(b')') => {
                    self.i += 1;
                    toks.push(CondTok::Close);
                }
                Some(c @ (b'<' | b'>')) if self.peek_at(1) != Some(b'(') => {
                    self.i += 1;
                    toks.push(CondTok::Word(Word::literal_unquoted(&[c])));
                }
                Some(c @ (b';' | b'&' | b'|')) => {
                    return Err(ParseError::Unexpected((c as char).to_string()));
                }
                Some(_) => toks.push(CondTok::Word(self.word()?)),
            }
        }
        let mut p = CondParser {
            toks,
            i: 0,
            depth: 0,
            max_depth: self.max_depth,
        };
        let (c, _) = p.or()?;
        match p.toks.get(p.i) {
            None => Ok(c),
            Some(t) => Err(ParseError::Unexpected(t.display())),
        }
    }

    /// The command text of `$(`, `<(` or `>(`, from just past the `(`, up to its `)`.
    fn paren_body(&mut self) -> Result<Vec<u8>, ParseError> {
        match substitution_end(self.s, self.i) {
            Some(end) => {
                let src = self.s.get(self.i..end).unwrap_or_default().to_vec();
                self.i = end + 1;
                Ok(src)
            }
            None => {
                self.i = self.s.len();
                self.at_eof("command substitution");
                Err(ParseError::Unterminated("command substitution"))
            }
        }
    }

    fn prev_is_word_char(&self) -> bool {
        self.i > 0
            && self
                .s
                .get(self.i - 1)
                .is_some_and(|c| !is_meta(*c) && *c != b'\r')
    }

    fn redir(&mut self, fd: Option<u8>) -> Result<Tok, ParseError> {
        let c = self.peek().unwrap_or(b'>');
        self.i += 1;
        let posix = self.g.posix;
        if c == b'<' {
            let fd = fd.unwrap_or(0);
            return match self.peek() {
                Some(b'<') if !posix => Err(ParseError::Unsupported("here-document".into())),
                Some(b'<') => {
                    self.i += 1;
                    if self.peek() == Some(b'<') {
                        // A POSIX shell without here-strings reads `<<` and then a
                        // redirection where the delimiter should be.
                        if !self.g.here_strings {
                            return Err(ParseError::Unexpected("<<<".into()));
                        }
                        self.i += 1;
                        return Ok(Tok::Redir(fd, RedirOp::HereString));
                    }
                    let strip = if self.peek() == Some(b'-') {
                        self.i += 1;
                        true
                    } else {
                        false
                    };
                    self.heredoc(fd, strip)
                }
                Some(b'>') if !posix => Err(ParseError::Unsupported("<>".into())),
                Some(b'>') => {
                    self.i += 1;
                    Ok(Tok::Redir(fd, RedirOp::ReadWrite))
                }
                Some(b'&') if !posix => Err(ParseError::Unsupported("<&".into())),
                Some(b'&') => {
                    self.i += 1;
                    match self.peek() {
                        Some(d @ b'0'..=b'9') => {
                            self.i += 1;
                            Ok(Tok::Redir(fd, RedirOp::DupIn(d - b'0')))
                        }
                        Some(b'-') => {
                            self.i += 1;
                            Ok(Tok::Redir(fd, RedirOp::Close))
                        }
                        _ => Err(ParseError::Unsupported("<&".into())),
                    }
                }
                Some(b'(') if posix => Err(ParseError::Unsupported("<(".into())),
                _ => Ok(Tok::Redir(fd, RedirOp::In)),
            };
        }
        let fd = fd.unwrap_or(1);
        match self.peek() {
            Some(b'>') => {
                self.i += 1;
                Ok(Tok::Redir(fd, RedirOp::Append))
            }
            Some(b'|') => {
                self.i += 1;
                Ok(Tok::Redir(fd, RedirOp::Out))
            }
            Some(b'(') if posix => Err(ParseError::Unsupported(">(".into())),
            Some(b'&') => {
                self.i += 1;
                match self.peek() {
                    Some(d @ b'0'..=b'9') => {
                        self.i += 1;
                        Ok(Tok::Redir(fd, RedirOp::Dup(d - b'0')))
                    }
                    Some(b'-') if posix => {
                        self.i += 1;
                        Ok(Tok::Redir(fd, RedirOp::Close))
                    }
                    Some(b'-') => Err(ParseError::Unsupported(">&-".into())),
                    // `>&file` is `&>file` in bash.
                    _ if self.g.amp_redirect => Ok(Tok::Redir(fd, RedirOp::Both)),
                    _ => Err(ParseError::Unsupported(">&".into())),
                }
            }
            _ => Ok(Tok::Redir(fd, RedirOp::Out)),
        }
    }

    fn heredoc(&mut self, fd: u8, strip: bool) -> Result<Tok, ParseError> {
        while matches!(self.peek(), Some(b' ' | b'\t')) {
            self.i += 1;
        }
        match self.peek() {
            None | Some(b'\n') => return Err(ParseError::Unexpected("newline".into())),
            Some(c) if is_meta(c) => return Err(ParseError::Unexpected((c as char).to_string())),
            _ => {}
        }
        let delim = self.word()?;
        let quoted = delim.raw.iter().any(|c| matches!(c, b'\'' | b'"' | b'\\'));
        let index = self.bodies.len();
        self.bodies.push(None);
        self.pending.push(PendingDoc {
            index,
            line: self.line_starts.last().copied().unwrap_or(0),
            delim: unquote(&delim.raw),
            strip,
            expand: !quoted,
        });
        Ok(Tok::HereDoc {
            fd,
            strip,
            expand: !quoted,
            delim,
            index,
        })
    }

    /// Reads the bodies of the pending here-documents, starting at the current position
    /// (the beginning of a line).
    fn read_heredocs(&mut self) -> Result<(), ParseError> {
        let pending = std::mem::take(&mut self.pending);
        for d in pending {
            let mut body = Vec::new();
            let mut closed = false;
            while self.i < self.s.len() {
                let rest = self.s.get(self.i..).unwrap_or_default();
                let (line, next) = match rest.iter().position(|c| *c == b'\n') {
                    Some(n) => (rest.get(..n).unwrap_or_default(), self.i + n + 1),
                    None => (rest, self.s.len()),
                };
                self.i = next;
                let line = if d.strip {
                    let skip = line.iter().take_while(|c| **c == b'\t').count();
                    line.get(skip..).unwrap_or_default()
                } else {
                    line
                };
                if line == d.delim.as_slice() {
                    closed = true;
                    break;
                }
                body.extend_from_slice(line);
                body.push(b'\n');
            }
            if !closed {
                self.at_eof("here-document");
                self.open_line.get_or_insert(d.line);
                self.heredoc_eof.push(lossy(&d.delim));
            }
            let word = if d.expand {
                sub_word(&body, Mode::HereDoc, self.g, self.depth + 1, self.max_depth)?
            } else {
                Word::literal(&body)
            };
            if let Some(slot) = self.bodies.get_mut(d.index) {
                *slot = Some(word);
            }
        }
        Ok(())
    }

    fn word(&mut self) -> Result<Word, ParseError> {
        let start = self.i;
        let mut parts: Vec<Part> = Vec::new();
        let mut lit: Vec<u8> = Vec::new();
        let flush = |lit: &mut Vec<u8>, parts: &mut Vec<Part>, quoted: bool| {
            if !lit.is_empty() {
                parts.push(Part::Lit {
                    bytes: std::mem::take(lit),
                    quoted,
                });
            }
        };
        // Tilde prefix.
        if self.peek() == Some(b'~') {
            let mut j = self.i + 1;
            while self
                .s
                .get(j)
                .is_some_and(|c| is_name(*c) || *c == b'-' || *c == b'.')
            {
                j += 1;
            }
            if self
                .s
                .get(j)
                .is_none_or(|c| *c == b'/' || (!self.literal_meta && is_meta(*c)))
            {
                let user = lossy(self.s.get(self.i + 1..j).unwrap_or_default());
                parts.push(Part::Tilde { user });
                self.i = j;
            }
        }
        if self.g.process_substitution
            && matches!(self.peek(), Some(b'<' | b'>'))
            && self.peek_at(1) == Some(b'(')
        {
            let input = self.peek() == Some(b'<');
            self.i += 2;
            let src = self.paren_body()?;
            parts.push(Part::ProcSubst { src, input });
        }
        let mut open = 0usize;
        while let Some(b) = self.peek() {
            if self.regex_word && (matches!(b, b'|' | b'(') || (open > 0 && b != b')')) {
                if b == b'(' {
                    open += 1;
                }
                if matches!(b, b'|' | b'(') || is_meta(b) {
                    lit.push(b);
                    self.i += 1;
                    continue;
                }
            } else if self.regex_word && b == b')' && open > 0 {
                open -= 1;
                lit.push(b);
                self.i += 1;
                continue;
            } else if !self.literal_meta && (is_meta(b) || b == b'\r') {
                break;
            }
            match b {
                b'\'' => {
                    flush(&mut lit, &mut parts, false);
                    self.i += 1;
                    let mut q = Vec::new();
                    loop {
                        match self.peek() {
                            None => {
                                self.at_eof("single quote");
                                return Err(ParseError::Unterminated("single quote"));
                            }
                            Some(b'\'') => {
                                self.i += 1;
                                break;
                            }
                            Some(c) => {
                                q.push(c);
                                self.i += 1;
                            }
                        }
                    }
                    parts.push(Part::Lit {
                        bytes: q,
                        quoted: true,
                    });
                }
                b'"' => {
                    flush(&mut lit, &mut parts, false);
                    self.i += 1;
                    self.double_quoted(&mut parts)?;
                }
                b'\\' => {
                    self.i += 1;
                    match self.peek() {
                        Some(b'\n') => self.i += 1,
                        Some(c) => {
                            flush(&mut lit, &mut parts, false);
                            parts.push(Part::Lit {
                                bytes: vec![c],
                                quoted: true,
                            });
                            self.i += 1;
                        }
                        None => self.at_eof("backslash"),
                    }
                }
                b'$' => {
                    flush(&mut lit, &mut parts, false);
                    self.dollar(&mut parts, false)?;
                }
                b'`' => {
                    flush(&mut lit, &mut parts, false);
                    let src = self.backquote(false)?;
                    parts.push(Part::Subst { src, quoted: false });
                }
                _ => {
                    lit.push(b);
                    self.i += 1;
                }
            }
        }
        flush(&mut lit, &mut parts, false);
        if parts.is_empty() {
            // Only possible for an empty quoted string handled above; keep an empty literal.
            parts.push(Part::Lit {
                bytes: Vec::new(),
                quoted: true,
            });
        }
        Ok(Word {
            parts,
            raw: self.s.get(start..self.i).unwrap_or_default().to_vec(),
        })
    }

    /// Body of a quoted context that runs to the end of the input (here-document, the
    /// argument of `${…}` inside double quotes, an arithmetic expression).
    fn quoted_body(&mut self, mode: Mode) -> Result<Word, ParseError> {
        let start = self.i;
        let mut parts = Vec::new();
        let mut lit = Vec::new();
        let flush = |lit: &mut Vec<u8>, parts: &mut Vec<Part>| {
            if !lit.is_empty() {
                parts.push(Part::Lit {
                    bytes: std::mem::take(lit),
                    quoted: true,
                });
            }
        };
        while let Some(c) = self.peek() {
            match c {
                b'\\' => {
                    self.i += 1;
                    let escapable: &[u8] = match mode {
                        Mode::Quoted => b"$`\"\\}",
                        _ => b"$`\\",
                    };
                    match self.peek() {
                        Some(n) if escapable.contains(&n) => {
                            lit.push(n);
                            self.i += 1;
                        }
                        Some(b'\n') => self.i += 1,
                        _ => lit.push(b'\\'),
                    }
                }
                b'$' => {
                    flush(&mut lit, &mut parts);
                    self.dollar(&mut parts, true)?;
                }
                b'`' => {
                    flush(&mut lit, &mut parts);
                    let src = self.backquote(mode == Mode::Quoted)?;
                    parts.push(Part::Subst { src, quoted: true });
                }
                b'"' if mode == Mode::Arith => self.i += 1,
                b'"' if mode == Mode::Quoted => {
                    flush(&mut lit, &mut parts);
                    self.i += 1;
                    self.double_quoted(&mut parts)?;
                }
                _ => {
                    lit.push(c);
                    self.i += 1;
                }
            }
        }
        flush(&mut lit, &mut parts);
        if parts.is_empty() {
            parts.push(Part::Lit {
                bytes: Vec::new(),
                quoted: true,
            });
        }
        Ok(Word {
            parts,
            raw: self.s.get(start..self.i).unwrap_or_default().to_vec(),
        })
    }

    fn double_quoted(&mut self, parts: &mut Vec<Part>) -> Result<(), ParseError> {
        let mut lit = Vec::new();
        let mut any = false;
        loop {
            match self.peek() {
                None => {
                    self.at_eof("double quote");
                    return Err(ParseError::Unterminated("double quote"));
                }
                Some(b'"') => {
                    self.i += 1;
                    break;
                }
                Some(b'\\') => {
                    self.i += 1;
                    match self.peek() {
                        Some(c @ (b'$' | b'`' | b'"' | b'\\')) => {
                            lit.push(c);
                            self.i += 1;
                        }
                        Some(b'\n') => self.i += 1,
                        Some(_) | None => lit.push(b'\\'),
                    }
                }
                Some(b'$') => {
                    if !lit.is_empty() {
                        parts.push(Part::Lit {
                            bytes: std::mem::take(&mut lit),
                            quoted: true,
                        });
                    }
                    self.dollar(parts, true)?;
                    any = true;
                }
                Some(b'`') => {
                    if !lit.is_empty() {
                        parts.push(Part::Lit {
                            bytes: std::mem::take(&mut lit),
                            quoted: true,
                        });
                    }
                    let src = self.backquote(true)?;
                    parts.push(Part::Subst { src, quoted: true });
                    any = true;
                }
                Some(c) => {
                    lit.push(c);
                    self.i += 1;
                }
            }
        }
        if !lit.is_empty() || !any {
            parts.push(Part::Lit {
                bytes: lit,
                quoted: true,
            });
        }
        Ok(())
    }

    fn backquote(&mut self, in_double_quotes: bool) -> Result<Vec<u8>, ParseError> {
        self.i += 1;
        let mut src = Vec::new();
        loop {
            match self.peek() {
                None => {
                    self.at_eof("backquote");
                    return Err(ParseError::Unterminated("backquote"));
                }
                Some(b'`') => {
                    self.i += 1;
                    return Ok(src);
                }
                Some(b'\\') => {
                    self.i += 1;
                    if let Some(c) = self.peek() {
                        if !(matches!(c, b'$' | b'`' | b'\\') || in_double_quotes && c == b'"') {
                            src.push(b'\\');
                        }
                        src.push(c);
                        self.i += 1;
                    }
                }
                Some(c) => {
                    src.push(c);
                    self.i += 1;
                }
            }
        }
    }

    /// Position of the `))` closing an arithmetic expression whose body starts at `from`:
    /// `Ok(None)` when the parentheses close in a way that is not arithmetic, `Err` at the end
    /// of the input.
    fn arith_end(&self, from: usize) -> Result<Option<usize>, ()> {
        let mut depth = 0usize;
        let mut j = from;
        while let Some(&c) = self.s.get(j) {
            match c {
                b'\\' => j += 1,
                b'(' => depth += 1,
                b')' => {
                    if depth == 0 {
                        return Ok((self.s.get(j + 1) == Some(&b')')).then_some(j));
                    }
                    depth -= 1;
                }
                _ => {}
            }
            j += 1;
        }
        Err(())
    }

    /// Position of the `}` closing a `${` whose body starts at `from`.
    fn brace_end(&self, from: usize, quoted: bool) -> Option<usize> {
        let mut depth = 0usize;
        let mut j = from;
        while let Some(&c) = self.s.get(j) {
            match c {
                b'\\' => j += 1,
                b'\'' if !quoted => {
                    j += 1;
                    while self.s.get(j).is_some_and(|x| *x != b'\'') {
                        j += 1;
                    }
                }
                b'"' => j = dquote_end(self.s, j + 1, 0)?,
                b'`' => {
                    j += 1;
                    while let Some(&x) = self.s.get(j) {
                        if x == b'\\' {
                            j += 1;
                        } else if x == b'`' {
                            break;
                        }
                        j += 1;
                    }
                }
                b'$' if self.s.get(j + 1) == Some(&b'{') => {
                    depth += 1;
                    j += 1;
                }
                b'$' if self.s.get(j + 1) == Some(&b'(') => {
                    j = substitution_end(self.s, j + 2)?;
                }
                b'}' => {
                    if depth == 0 {
                        return Some(j);
                    }
                    depth -= 1;
                }
                _ => {}
            }
            j += 1;
        }
        None
    }

    fn dollar(&mut self, parts: &mut Vec<Part>, quoted: bool) -> Result<(), ParseError> {
        self.i += 1; // '$'
        match self.peek() {
            Some(b'(') => {
                if self.peek_at(1) == Some(b'(') {
                    if !self.g.posix {
                        return Err(ParseError::Unsupported("$((".into()));
                    }
                    match self.arith_end(self.i + 2) {
                        Ok(Some(end)) => {
                            let src = self.s.get(self.i + 2..end).unwrap_or_default();
                            let expr =
                                sub_word(src, Mode::Arith, self.g, self.depth + 1, self.max_depth)?;
                            self.i = end + 2;
                            parts.push(Part::Arith { expr, quoted });
                            return Ok(());
                        }
                        Ok(None) => {}
                        Err(()) => {
                            self.at_eof("arithmetic expansion");
                            return Err(ParseError::Unterminated("arithmetic expansion"));
                        }
                    }
                }
                self.i += 1;
                let src = self.paren_body()?;
                parts.push(Part::Subst { src, quoted });
                Ok(())
            }
            Some(b'{') if self.g.posix => {
                self.i += 1;
                self.param_expansion(parts, quoted)
            }
            Some(b'{') => {
                self.i += 1;
                let start = self.i;
                while let Some(c) = self.peek() {
                    if c == b'}' {
                        let name = self.s.get(start..self.i).unwrap_or_default();
                        self.i += 1;
                        let valid = name.first().is_some_and(|c| is_name_start(*c))
                            && name.iter().all(|c| is_name(*c))
                            || (name.len() == 1
                                && name.first().is_some_and(|c| b"?$#@*0123456789".contains(c)));
                        if !valid {
                            return Err(ParseError::Unsupported(format!(
                                "${{{}}}",
                                String::from_utf8_lossy(name)
                            )));
                        }
                        parts.push(Part::Param {
                            name: lossy(name),
                            quoted,
                        });
                        return Ok(());
                    }
                    self.i += 1;
                }
                self.at_eof("parameter expansion");
                Err(ParseError::Unterminated("parameter expansion"))
            }
            Some(c) if b"?$#@*!-0123456789".contains(&c) => {
                self.i += 1;
                parts.push(Part::Param {
                    name: (c as char).to_string(),
                    quoted,
                });
                Ok(())
            }
            Some(c) if is_name_start(c) => {
                let start = self.i;
                while self.peek().is_some_and(is_name) {
                    self.i += 1;
                }
                parts.push(Part::Param {
                    name: lossy(self.s.get(start..self.i).unwrap_or_default()),
                    quoted,
                });
                Ok(())
            }
            Some(b'\'') if !quoted && self.g.ansi_c_quotes => {
                self.i += 1;
                let bytes = self.ansi_c()?;
                parts.push(Part::Lit {
                    bytes,
                    quoted: true,
                });
                Ok(())
            }
            Some(b'\'') if !quoted => Err(ParseError::Unsupported("$'".into())),
            _ => {
                parts.push(Part::Lit {
                    bytes: vec![b'$'],
                    quoted,
                });
                Ok(())
            }
        }
    }

    /// Body of `$'…'`, after the opening quote.
    fn ansi_c(&mut self) -> Result<Vec<u8>, ParseError> {
        let mut out = Vec::new();
        loop {
            let Some(c) = self.peek() else {
                self.at_eof("single quote");
                return Err(ParseError::Unterminated("single quote"));
            };
            self.i += 1;
            match c {
                b'\'' => return Ok(out),
                b'\\' => {
                    let Some(e) = self.peek() else {
                        continue;
                    };
                    self.i += 1;
                    match e {
                        b'n' => out.push(b'\n'),
                        b't' => out.push(b'\t'),
                        b'r' => out.push(b'\r'),
                        b'a' => out.push(0x07),
                        b'b' => out.push(0x08),
                        b'e' | b'E' => out.push(0x1b),
                        b'f' => out.push(0x0c),
                        b'v' => out.push(0x0b),
                        b'\\' | b'\'' | b'"' | b'?' => out.push(e),
                        b'0'..=b'7' => {
                            let mut v = u32::from(e - b'0');
                            for _ in 0..2 {
                                match self.peek() {
                                    Some(d @ b'0'..=b'7') => {
                                        v = v * 8 + u32::from(d - b'0');
                                        self.i += 1;
                                    }
                                    _ => break,
                                }
                            }
                            out.push((v & 0xff) as u8);
                        }
                        b'x' | b'u' | b'U' => {
                            let max = match e {
                                b'x' => 2,
                                b'u' => 4,
                                _ => 8,
                            };
                            let mut v: u32 = 0;
                            let mut n = 0;
                            while n < max {
                                match self.peek().and_then(|d| (d as char).to_digit(16)) {
                                    Some(d) => {
                                        v = v.wrapping_mul(16).wrapping_add(d);
                                        self.i += 1;
                                        n += 1;
                                    }
                                    None => break,
                                }
                            }
                            if n == 0 {
                                out.push(b'\\');
                                out.push(e);
                            } else if e == b'x' {
                                out.push((v & 0xff) as u8);
                            } else {
                                let ch = char::from_u32(v).unwrap_or('\u{fffd}');
                                let mut buf = [0u8; 4];
                                out.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
                            }
                        }
                        b'c' => {
                            if let Some(x) = self.peek() {
                                self.i += 1;
                                out.push(x & 0x1f);
                            }
                        }
                        other => {
                            out.push(b'\\');
                            out.push(other);
                        }
                    }
                }
                other => out.push(other),
            }
        }
    }

    /// `${…}` with the POSIX grammar, after the `${`.
    fn param_expansion(&mut self, parts: &mut Vec<Part>, quoted: bool) -> Result<(), ParseError> {
        let start = self.i;
        let Some(end) = self.brace_end(start, quoted) else {
            self.i = self.s.len();
            self.at_eof("parameter expansion");
            return Err(ParseError::Unterminated("parameter expansion"));
        };
        let body = self.s.get(start..end).unwrap_or_default();
        self.i = end + 1;
        let unsupported = || ParseError::Unsupported(format!("${{{}}}", lossy(body)));
        let depth = self.depth + 1;
        if depth > self.max_depth {
            return Err(ParseError::TooComplex);
        }
        let (g, max_depth) = (self.g, self.max_depth);
        let word = |src: &[u8], mode: Mode| sub_word(src, mode, g, depth, max_depth);
        // `[subscript]` after a name: the subscript and what follows it.
        let arrays = self.g.arrays;
        let subscript = |after: &[u8]| -> Result<Option<(Subscript, usize)>, ParseError> {
            if !arrays || after.first() != Some(&b'[') {
                return Ok(None);
            }
            let Some(close) = subscript_end(after) else {
                return Err(unsupported());
            };
            let inner = after.get(1..close).unwrap_or_default();
            let sub = match inner {
                b"@" => Subscript::All,
                b"*" => Subscript::Star,
                b"" => return Err(unsupported()),
                _ => Subscript::At(word(inner, Mode::Quoted)?),
            };
            Ok(Some((sub, close + 1)))
        };
        let expand = |name: String,
                      index: Option<Subscript>,
                      op: ParamOp,
                      arg: Option<Word>,
                      arg2: Option<Word>| Part::Expand {
            name,
            index: index.map(Box::new),
            op,
            arg,
            arg2,
            quoted,
        };
        if let [b'#', n @ ..] = body
            && !n.is_empty()
        {
            let len = param_name_len(n);
            let tail = n.get(len..).unwrap_or_default();
            let name = lossy(n.get(..len).unwrap_or_default());
            if len > 0 && tail.is_empty() {
                parts.push(expand(name, None, ParamOp::Length, None, None));
                return Ok(());
            }
            if len > 0
                && let Some((sub, used)) = subscript(tail)?
                && used == tail.len()
            {
                parts.push(expand(name, Some(sub), ParamOp::Length, None, None));
                return Ok(());
            }
        }
        if let [b'!', n @ ..] = body
            && !n.is_empty()
        {
            if self.g.bash_parameter_ops && valid_name(n) {
                parts.push(expand(lossy(n), None, ParamOp::Indirect, None, None));
                return Ok(());
            }
            let len = param_name_len(n);
            let tail = n.get(len..).unwrap_or_default();
            if len > 0
                && let Some((sub @ (Subscript::All | Subscript::Star), used)) = subscript(tail)?
                && used == tail.len()
            {
                let name = lossy(n.get(..len).unwrap_or_default());
                parts.push(expand(name, Some(sub), ParamOp::Keys, None, None));
                return Ok(());
            }
            return Err(unsupported());
        }
        let name_len = param_name_len(body);
        if name_len == 0 {
            return Err(unsupported());
        }
        let name = lossy(body.get(..name_len).unwrap_or_default());
        let mut rest = body.get(name_len..).unwrap_or_default();
        let mut index = None;
        if valid_name(name.as_bytes())
            && let Some((sub, used)) = subscript(rest)?
        {
            index = Some(sub);
            rest = rest.get(used..).unwrap_or_default();
        }
        if rest.is_empty() {
            parts.push(match index {
                None => Part::Param { name, quoted },
                Some(sub) => expand(name, Some(sub), ParamOp::Value, None, None),
            });
            return Ok(());
        }
        let arg_mode = if quoted { Mode::Quoted } else { Mode::Unquoted };
        let simple = |colon: bool, c: u8| match c {
            b'-' => Some(ParamOp::Default { colon }),
            b'=' => Some(ParamOp::Assign { colon }),
            b'?' => Some(ParamOp::Error { colon }),
            b'+' => Some(ParamOp::Alternate { colon }),
            _ => None,
        };
        let bash = self.g.bash_parameter_ops;
        let part = match rest {
            [b':', c, tail @ ..] if simple(true, *c).is_some() => {
                let op = simple(true, *c).ok_or_else(unsupported)?;
                expand(name, index, op, Some(word(tail, arg_mode)?), None)
            }
            [c, tail @ ..] if simple(false, *c).is_some() => {
                let op = simple(false, *c).ok_or_else(unsupported)?;
                expand(name, index, op, Some(word(tail, arg_mode)?), None)
            }
            [b'#', b'#', tail @ ..] => expand(
                name,
                index,
                ParamOp::TrimPrefix { longest: true },
                Some(word(tail, Mode::Unquoted)?),
                None,
            ),
            [b'#', tail @ ..] => expand(
                name,
                index,
                ParamOp::TrimPrefix { longest: false },
                Some(word(tail, Mode::Unquoted)?),
                None,
            ),
            [b'%', b'%', tail @ ..] => expand(
                name,
                index,
                ParamOp::TrimSuffix { longest: true },
                Some(word(tail, Mode::Unquoted)?),
                None,
            ),
            [b'%', tail @ ..] => expand(
                name,
                index,
                ParamOp::TrimSuffix { longest: false },
                Some(word(tail, Mode::Unquoted)?),
                None,
            ),
            [b'/', tail @ ..] if bash => {
                let (all, anchor, tail) = match tail {
                    [b'/', t @ ..] => (true, Anchor::Anywhere, t),
                    [b'#', t @ ..] => (false, Anchor::Start, t),
                    [b'%', t @ ..] => (false, Anchor::End, t),
                    t => (false, Anchor::Anywhere, t),
                };
                let split = split_unquoted(tail, b'/');
                let (pat, rep) = match split {
                    Some(k) => (
                        tail.get(..k).unwrap_or_default(),
                        Some(tail.get(k + 1..).unwrap_or_default()),
                    ),
                    None => (tail, None),
                };
                let rep = match rep {
                    Some(r) => Some(word(r, arg_mode)?),
                    None => None,
                };
                expand(
                    name,
                    index,
                    ParamOp::Replace { all, anchor },
                    Some(word(pat, Mode::Unquoted)?),
                    rep,
                )
            }
            [b':', tail @ ..] if bash => {
                let (off, len) = match split_unquoted(tail, b':') {
                    Some(k) => (
                        tail.get(..k).unwrap_or_default(),
                        Some(tail.get(k + 1..).unwrap_or_default()),
                    ),
                    None => (tail, None),
                };
                let len = match len {
                    Some(l) => Some(word(l, Mode::Arith)?),
                    None => None,
                };
                expand(
                    name,
                    index,
                    ParamOp::Substring,
                    Some(word(off, Mode::Arith)?),
                    len,
                )
            }
            [b'^' | b',', ..] if bash && self.g.no_case_ops => {
                expand(name, index, ParamOp::Invalid, None, None)
            }
            [b'^', b'^', tail @ ..] | [b',', b',', tail @ ..] if bash => expand(
                name,
                index,
                ParamOp::Case {
                    upper: rest.first() == Some(&b'^'),
                    all: true,
                },
                (!tail.is_empty())
                    .then(|| word(tail, Mode::Unquoted))
                    .transpose()?,
                None,
            ),
            [c @ (b'^' | b','), tail @ ..] if bash => expand(
                name,
                index,
                ParamOp::Case {
                    upper: *c == b'^',
                    all: false,
                },
                (!tail.is_empty())
                    .then(|| word(tail, Mode::Unquoted))
                    .transpose()?,
                None,
            ),
            [b'^' | b',' | b'/' | b':', ..] if !bash => {
                expand(name, index, ParamOp::Invalid, None, None)
            }
            // A subscript where there are no arrays.
            [b'[', ..] if !self.g.arrays => expand(name, index, ParamOp::Invalid, None, None),
            _ => return Err(unsupported()),
        };
        parts.push(part);
        Ok(())
    }
}

/// Length of the parameter name at the start of a `${…}` body.
fn param_name_len(body: &[u8]) -> usize {
    match body.first() {
        Some(c) if is_name_start(*c) => body.iter().take_while(|c| is_name(**c)).count(),
        Some(c) if c.is_ascii_digit() => body.iter().take_while(|c| c.is_ascii_digit()).count(),
        Some(c) if b"?$#@*!-".contains(c) => 1,
        _ => 0,
    }
}

/// First `sep` not inside quotes, a backslash escape or a nested `${…}`/`$(…)`.
fn split_unquoted(s: &[u8], sep: u8) -> Option<usize> {
    let mut depth = 0usize;
    let mut j = 0usize;
    let mut sq = false;
    let mut dq = false;
    while let Some(&c) = s.get(j) {
        match c {
            b'\\' if !sq => j += 1,
            b'\'' if !dq => sq = !sq,
            b'"' if !sq => dq = !dq,
            b'{' | b'(' if !sq && !dq && j > 0 && s.get(j - 1) == Some(&b'$') => depth += 1,
            b'(' if !sq && !dq && depth > 0 => depth += 1,
            b'}' | b')' if !sq && !dq && depth > 0 => depth -= 1,
            c if c == sep && !sq && !dq && depth == 0 => return Some(j),
            _ => {}
        }
        j += 1;
    }
    None
}

/// Keywords the parser recognises in command position or inside compounds.
const KEYWORDS: &[&str] = &[
    "if", "then", "else", "elif", "fi", "for", "in", "while", "until", "do", "done", "case",
    "esac", "{", "}", "function", "select",
];

#[derive(Clone, Copy)]
enum Head {
    If,
    While,
    Until,
    For,
    Case,
    Group,
    Subshell,
    FunctionKw,
    FunctionDef,
    Select,
    Arith,
    Cond,
    Simple,
}

struct Parser {
    toks: Vec<Tok>,
    /// The line of each token from the second line on; empty where none is kept.
    lines_of: Vec<u32>,
    bodies: Vec<Option<Word>>,
    i: usize,
    commands: usize,
    max_commands: usize,
    depth: usize,
    max_depth: usize,
    g: Grammar,
    eof: Option<&'static str>,
}

impl Parser {
    fn peek(&self) -> Option<&Tok> {
        self.toks.get(self.i)
    }

    fn peek_kw(&self) -> Option<&'static str> {
        match self.peek() {
            Some(Tok::Word(w)) => {
                let p = w.plain()?;
                KEYWORDS.iter().copied().find(|k| k.as_bytes() == p)
            }
            _ => None,
        }
    }

    fn mark_eof(&mut self, what: &'static str) {
        if self.eof.is_none() {
            self.eof = Some(what);
        }
    }

    fn skip_newlines(&mut self) {
        while self.peek() == Some(&Tok::Newline) {
            self.i += 1;
        }
    }

    fn count(&mut self) -> Result<(), ParseError> {
        self.commands += 1;
        if self.commands > self.max_commands {
            return Err(ParseError::TooComplex);
        }
        Ok(())
    }

    fn enter(&mut self) -> Result<(), ParseError> {
        self.depth += 1;
        if self.depth > self.max_depth {
            return Err(ParseError::TooComplex);
        }
        Ok(())
    }

    fn leave(&mut self) {
        self.depth = self.depth.saturating_sub(1);
    }

    fn eof_error(&mut self, expecting: &'static str) -> ParseError {
        self.mark_eof(expecting);
        ParseError::UnexpectedEof {
            expecting: expecting.to_owned(),
        }
    }

    fn unexpected_here(&mut self, expecting: &'static str) -> ParseError {
        match self.peek() {
            Some(t) => ParseError::Unexpected(t.display()),
            None => self.eof_error(expecting),
        }
    }

    fn expect(&mut self, kw: &'static str) -> Result<(), ParseError> {
        if self.peek_kw() == Some(kw) {
            self.i += 1;
            Ok(())
        } else {
            Err(self.unexpected_here(kw))
        }
    }

    /// The and-or lists of the whole input. With an error: those of the lines read whole
    /// before the failing one, and how many tokens those lines took.
    fn script(&mut self) -> (Script, usize, Option<ParseError>) {
        let mut done = Vec::new();
        let mut line = Vec::new();
        let mut committed = 0;
        let error = loop {
            match self.peek() {
                Some(Tok::Newline) => {
                    self.i += 1;
                    done.append(&mut line);
                    committed = self.i;
                    continue;
                }
                Some(Tok::Semi) if line.is_empty() => break ParseError::Unexpected(";".into()),
                Some(Tok::Semi) => {
                    self.i += 1;
                    continue;
                }
                None => {
                    done.append(&mut line);
                    return (Script { items: done }, self.i, None);
                }
                Some(_) => {}
            }
            let ao = match self.and_or() {
                Ok(ao) => ao,
                Err(e) => break e,
            };
            let newline = self.peek() == Some(&Tok::Newline);
            let bg = match self.separator(&[]) {
                Ok(bg) => bg,
                Err(e) => break e,
            };
            line.push((ao, bg));
            if newline {
                done.append(&mut line);
                committed = self.i;
            }
        };
        (Script { items: done }, committed, Some(error))
    }

    fn at_terminator(&self, terms: &[&str]) -> bool {
        match self.peek() {
            Some(Tok::Word(_)) => self.peek_kw().is_some_and(|k| terms.contains(&k)),
            Some(Tok::RParen) => terms.contains(&")"),
            Some(Tok::DSemi | Tok::SemiAmp | Tok::DSemiAmp) => terms.contains(&";;"),
            _ => false,
        }
    }

    fn separator(&mut self, terms: &[&str]) -> Result<bool, ParseError> {
        match self.peek() {
            Some(Tok::Amp) => {
                self.i += 1;
                Ok(true)
            }
            Some(Tok::Semi | Tok::Newline) => {
                self.i += 1;
                Ok(false)
            }
            None => Ok(false),
            Some(_) if self.at_terminator(terms) => Ok(false),
            Some(t) => Err(ParseError::Unexpected(t.display())),
        }
    }

    /// A list ending before one of `terms` (left unconsumed).
    fn list(
        &mut self,
        terms: &[&'static str],
        expecting: &'static str,
        allow_empty: bool,
    ) -> Result<Script, ParseError> {
        let mut items = Vec::new();
        loop {
            while self.peek() == Some(&Tok::Newline)
                || (self.peek() == Some(&Tok::Semi) && !items.is_empty())
            {
                self.i += 1;
            }
            if self.at_terminator(terms) {
                break;
            }
            if self.peek().is_none() {
                return Err(self.eof_error(expecting));
            }
            let ao = self.and_or()?;
            let bg = self.separator(terms)?;
            items.push((ao, bg));
        }
        if items.is_empty() && !allow_empty {
            return Err(self.unexpected_here(expecting));
        }
        Ok(Script { items })
    }

    fn and_or(&mut self) -> Result<AndOr, ParseError> {
        let first = self.pipeline()?;
        let mut rest = Vec::new();
        loop {
            let logic = match self.peek() {
                Some(Tok::AndIf) => Logic::And,
                Some(Tok::OrIf) => Logic::Or,
                _ => return Ok(AndOr { first, rest }),
            };
            self.i += 1;
            self.skip_newlines();
            if self.peek().is_none() {
                let what = if logic == Logic::And { "&&" } else { "||" };
                self.mark_eof(what);
                return Err(ParseError::UnexpectedEof {
                    expecting: String::new(),
                });
            }
            rest.push((logic, self.pipeline()?));
        }
    }

    fn pipeline(&mut self) -> Result<Pipeline, ParseError> {
        let mut negate = false;
        if let Some(Tok::Word(w)) = self.peek()
            && w.plain() == Some(b"!")
        {
            negate = true;
            self.i += 1;
        }
        let mut cmds = vec![self.command()?];
        while matches!(self.peek(), Some(Tok::Pipe | Tok::PipeBoth)) {
            // `a |& b` is `a 2>&1 | b`, the redirection coming after `a`'s own.
            if self.peek() == Some(&Tok::PipeBoth)
                && let Some(c) = cmds.last_mut()
            {
                c.redirs.push(Redir {
                    fd: 2,
                    op: RedirOp::Dup(1),
                    target: None,
                    body: None,
                });
            }
            self.i += 1;
            self.skip_newlines();
            if self.peek().is_none() {
                self.mark_eof("|");
                return Err(ParseError::UnexpectedEof {
                    expecting: String::new(),
                });
            }
            cmds.push(self.command()?);
        }
        Ok(Pipeline { negate, cmds })
    }

    fn head(&self) -> Head {
        if !self.g.posix {
            return Head::Simple;
        }
        match self.peek() {
            Some(Tok::LParen) => Head::Subshell,
            Some(Tok::ArithCmd(_)) => Head::Arith,
            Some(Tok::Cond(_)) => Head::Cond,
            Some(Tok::Word(w)) => match self.peek_kw() {
                Some("if") => Head::If,
                Some("while") => Head::While,
                Some("until") => Head::Until,
                Some("for") => Head::For,
                Some("select") if self.g.select => Head::Select,
                Some("case") => Head::Case,
                Some("{") => Head::Group,
                Some("function") if self.g.function_keyword => Head::FunctionKw,
                Some(_) => Head::Simple,
                None => {
                    let name_ok = w
                        .plain()
                        .is_some_and(|p| !p.is_empty() && !p.contains(&b'=') && !p.contains(&b'/'));
                    if name_ok
                        && self.toks.get(self.i + 1) == Some(&Tok::LParen)
                        && self.toks.get(self.i + 2) == Some(&Tok::RParen)
                    {
                        Head::FunctionDef
                    } else {
                        Head::Simple
                    }
                }
            },
            _ => Head::Simple,
        }
    }

    fn command(&mut self) -> Result<SimpleCmd, ParseError> {
        let head = self.head();
        if matches!(head, Head::Simple) {
            return self.simple();
        }
        self.count()?;
        self.enter()?;
        let c = match head {
            Head::If => self.if_clause()?,
            Head::While => self.loop_clause(false)?,
            Head::Until => self.loop_clause(true)?,
            Head::For => self.for_clause()?,
            Head::Select => self.select_clause()?,
            Head::Case => self.case_clause()?,
            Head::Group => {
                self.i += 1;
                let body = self.list(&["}"], "}", false)?;
                self.expect("}")?;
                Compound::Group(body)
            }
            Head::Subshell => {
                self.i += 1;
                let body = self.list(&[")"], ")", false)?;
                if self.peek() == Some(&Tok::RParen) {
                    self.i += 1;
                } else {
                    return Err(self.unexpected_here(")"));
                }
                Compound::Subshell(body)
            }
            Head::FunctionDef => {
                let name = self.word_text();
                self.i += 3;
                self.function_body(name)?
            }
            Head::FunctionKw => {
                self.i += 1;
                let name = match self.peek() {
                    Some(Tok::Word(w)) if w.plain().is_some() => self.word_text(),
                    _ => return Err(self.unexpected_here("{")),
                };
                self.i += 1;
                if self.peek() == Some(&Tok::LParen)
                    && self.toks.get(self.i + 1) == Some(&Tok::RParen)
                {
                    self.i += 2;
                }
                self.function_body(name)?
            }
            Head::Arith => {
                let src = match self.peek() {
                    Some(Tok::ArithCmd(s)) => s.clone(),
                    _ => Vec::new(),
                };
                self.i += 1;
                Compound::Arith(sub_word(
                    &src,
                    Mode::Arith,
                    self.g,
                    self.depth,
                    self.max_depth,
                )?)
            }
            Head::Cond => {
                let c = match self.peek() {
                    Some(Tok::Cond(c)) => c.clone(),
                    _ => return Err(self.unexpected_here("]]")),
                };
                self.i += 1;
                Compound::Cond(c)
            }
            Head::Simple => return self.simple(),
        };
        self.leave();
        let mut cmd = SimpleCmd {
            compound: Some(Box::new(c)),
            ..SimpleCmd::default()
        };
        while matches!(self.peek(), Some(Tok::Redir(..) | Tok::HereDoc { .. })) {
            self.redirection(&mut cmd)?;
        }
        Ok(cmd)
    }

    fn word_text(&self) -> String {
        match self.peek() {
            Some(Tok::Word(w)) => w.display(),
            _ => String::new(),
        }
    }

    fn function_body(&mut self, name: String) -> Result<Compound, ParseError> {
        self.skip_newlines();
        if self.peek().is_none() {
            return Err(self.eof_error("{"));
        }
        let body = self.command()?;
        if body.compound.is_none() {
            return Err(ParseError::Unexpected(
                body.words.first().map(Word::display).unwrap_or_default(),
            ));
        }
        Ok(Compound::Function {
            name,
            body: Box::new(body),
        })
    }

    fn if_clause(&mut self) -> Result<Compound, ParseError> {
        self.i += 1;
        let mut branches = Vec::new();
        let mut otherwise = None;
        let cond = self.list(&["then"], "then", false)?;
        self.expect("then")?;
        let body = self.list(&["elif", "else", "fi"], "fi", false)?;
        branches.push((cond, body));
        loop {
            match self.peek_kw() {
                Some("elif") => {
                    self.i += 1;
                    let c = self.list(&["then"], "then", false)?;
                    self.expect("then")?;
                    let b = self.list(&["elif", "else", "fi"], "fi", false)?;
                    branches.push((c, b));
                }
                Some("else") => {
                    self.i += 1;
                    otherwise = Some(self.list(&["fi"], "fi", false)?);
                    self.expect("fi")?;
                    break;
                }
                _ => {
                    self.expect("fi")?;
                    break;
                }
            }
        }
        Ok(Compound::If {
            branches,
            otherwise,
        })
    }

    fn do_group(&mut self) -> Result<Script, ParseError> {
        self.expect("do")?;
        let body = self.list(&["done"], "done", false)?;
        self.expect("done")?;
        Ok(body)
    }

    fn loop_clause(&mut self, until: bool) -> Result<Compound, ParseError> {
        self.i += 1;
        let cond = self.list(&["do"], "do", false)?;
        let body = self.do_group()?;
        Ok(Compound::Loop { until, cond, body })
    }

    fn for_clause(&mut self) -> Result<Compound, ParseError> {
        self.i += 1;
        if let Some(Tok::ArithCmd(src)) = self.peek().cloned() {
            self.i += 1;
            let mut pieces = Vec::new();
            let mut from = 0usize;
            let mut depth = 0usize;
            for (k, c) in src.iter().enumerate() {
                match c {
                    b'(' => depth += 1,
                    b')' => depth = depth.saturating_sub(1),
                    b';' if depth == 0 => {
                        pieces.push(src.get(from..k).unwrap_or_default());
                        from = k + 1;
                    }
                    _ => {}
                }
            }
            pieces.push(src.get(from..).unwrap_or_default());
            let (init, cond, step) = match pieces.as_slice() {
                [a, b, c] => (*a, *b, *c),
                _ => return Err(ParseError::Unexpected("((".into())),
            };
            let w = |s: &[u8]| sub_word(s, Mode::Arith, self.g, self.depth, self.max_depth);
            let (init, cond, step) = (w(init)?, w(cond)?, w(step)?);
            if self.peek() == Some(&Tok::Semi) {
                self.i += 1;
            }
            self.skip_newlines();
            let body = self.do_group()?;
            return Ok(Compound::ArithFor {
                init,
                cond,
                step,
                body,
            });
        }
        let var = match self.peek() {
            Some(Tok::Word(w)) if w.plain().is_some_and(valid_name) => w.display(),
            _ => return Err(self.unexpected_here("do")),
        };
        self.i += 1;
        self.skip_newlines();
        let words = if self.peek_kw() == Some("in") {
            self.i += 1;
            let mut ws = Vec::new();
            while let Some(Tok::Word(w)) = self.peek() {
                ws.push(w.clone());
                self.i += 1;
            }
            match self.peek() {
                Some(Tok::Semi | Tok::Newline) => self.i += 1,
                _ => return Err(self.unexpected_here("do")),
            }
            Some(ws)
        } else {
            if self.peek() == Some(&Tok::Semi) {
                self.i += 1;
            }
            None
        };
        self.skip_newlines();
        let body = self.do_group()?;
        Ok(Compound::For { var, words, body })
    }

    /// `select` is written like `for var in words`.
    fn select_clause(&mut self) -> Result<Compound, ParseError> {
        match self.for_clause()? {
            Compound::For { var, words, body } => Ok(Compound::Select { var, words, body }),
            _ => Err(ParseError::Unexpected("select".into())),
        }
    }

    fn case_clause(&mut self) -> Result<Compound, ParseError> {
        self.i += 1;
        let word = match self.peek() {
            Some(Tok::Word(w)) => w.clone(),
            _ => return Err(self.unexpected_here("in")),
        };
        self.i += 1;
        self.skip_newlines();
        self.expect("in")?;
        let mut arms = Vec::new();
        loop {
            self.skip_newlines();
            if self.peek_kw() == Some("esac") {
                self.i += 1;
                break;
            }
            if self.peek() == Some(&Tok::LParen) {
                self.i += 1;
            }
            let mut patterns = Vec::new();
            loop {
                match self.peek() {
                    Some(Tok::Word(w)) => {
                        patterns.push(w.clone());
                        self.i += 1;
                    }
                    _ => return Err(self.unexpected_here("esac")),
                }
                match self.peek() {
                    Some(Tok::Pipe) => self.i += 1,
                    Some(Tok::RParen) => {
                        self.i += 1;
                        break;
                    }
                    _ => return Err(self.unexpected_here("esac")),
                }
            }
            let body = self.list(&["esac", ";;"], "esac", true)?;
            let end = match self.peek() {
                Some(Tok::DSemi) => CaseEnd::Break,
                Some(Tok::SemiAmp) => CaseEnd::FallThrough,
                Some(Tok::DSemiAmp) => CaseEnd::Continue,
                _ => {
                    arms.push(CaseArm {
                        patterns,
                        body,
                        end: CaseEnd::Break,
                    });
                    continue;
                }
            };
            self.i += 1;
            arms.push(CaseArm {
                patterns,
                body,
                end,
            });
        }
        Ok(Compound::Case { word, arms })
    }

    fn redirection(&mut self, cmd: &mut SimpleCmd) -> Result<(), ParseError> {
        match self.peek().cloned() {
            Some(Tok::Redir(fd, op)) => {
                self.i += 1;
                let target = if matches!(op, RedirOp::Dup(_) | RedirOp::DupIn(_) | RedirOp::Close) {
                    None
                } else {
                    match self.peek().cloned() {
                        Some(Tok::Word(t)) => {
                            self.i += 1;
                            Some(t)
                        }
                        Some(t) => return Err(ParseError::Unexpected(t.display())),
                        None => return Err(ParseError::Unexpected("newline".into())),
                    }
                };
                cmd.redirs.push(Redir {
                    fd,
                    op,
                    target,
                    body: None,
                });
            }
            Some(Tok::HereDoc {
                fd,
                strip,
                expand,
                delim,
                index,
            }) => {
                self.i += 1;
                let body = self
                    .bodies
                    .get_mut(index)
                    .and_then(Option::take)
                    .unwrap_or_else(|| Word::literal(b""));
                cmd.redirs.push(Redir {
                    fd,
                    op: RedirOp::HereDoc {
                        strip_tabs: strip,
                        expand,
                    },
                    target: Some(delim),
                    body: Some(body),
                });
            }
            _ => {}
        }
        Ok(())
    }

    fn simple(&mut self) -> Result<SimpleCmd, ParseError> {
        self.count()?;
        let mut cmd = SimpleCmd {
            line: self.lines_of.get(self.i).copied().unwrap_or(0),
            ..SimpleCmd::default()
        };
        loop {
            match self.peek().cloned() {
                Some(Tok::Word(w)) => {
                    if cmd.words.is_empty() {
                        if let Some(p) = w.plain()
                            && let Ok(s) = std::str::from_utf8(p)
                            && RESERVED.contains(&s)
                            // A POSIX shell without `[[` looks for a command of that name.
                            && !(s == "[[" && self.g.posix && !self.g.double_bracket)
                        {
                            if !self.g.posix
                                || NEVER.contains(&s)
                                || (s == "function" && !self.g.function_keyword)
                                || (s == "select" && !self.g.select)
                            {
                                return Err(ParseError::Unsupported(s.to_owned()));
                            }
                            return Err(ParseError::Unexpected(s.to_owned()));
                        }
                        if let Some(a) = split_assignment(&w, self.g.arrays) {
                            cmd.assigns.push(a);
                            self.i += 1;
                            continue;
                        }
                    }
                    cmd.words.push(w);
                    self.i += 1;
                }
                Some(Tok::ArrayAssign(a)) => {
                    // Before the command, or among the arguments of a declaration.
                    let declaration = cmd.words.first().is_some_and(|w| {
                        matches!(
                            w.plain(),
                            Some(b"declare" | b"typeset" | b"local" | b"export" | b"readonly")
                        )
                    });
                    if declaration {
                        cmd.words.push(Word::literal_unquoted(a.name.as_bytes()));
                    } else if !cmd.words.is_empty() {
                        return Err(ParseError::Unexpected("(".into()));
                    }
                    cmd.assigns.push(*a);
                    self.i += 1;
                }
                Some(Tok::Redir(..) | Tok::HereDoc { .. }) => self.redirection(&mut cmd)?,
                Some(t) => {
                    if cmd.words.is_empty() && cmd.assigns.is_empty() && cmd.redirs.is_empty() {
                        return Err(ParseError::Unexpected(t.display()));
                    }
                    return Ok(cmd);
                }
                None => {
                    if cmd.words.is_empty() && cmd.assigns.is_empty() && cmd.redirs.is_empty() {
                        return Err(ParseError::Unexpected("newline".into()));
                    }
                    return Ok(cmd);
                }
            }
        }
    }
}

/// The leading unquoted literal of a word.
fn head_literal(w: &Word) -> Option<&[u8]> {
    match w.parts.first()? {
        Part::Lit {
            bytes,
            quoted: false,
        } => Some(bytes),
        _ => None,
    }
}

/// The word without its first `n` literal bytes (`n` within the leading literal).
fn without_prefix(w: &Word, bytes: &[u8], n: usize, raw_skip: usize) -> Word {
    let mut parts = Vec::new();
    let rest = bytes.get(n..).unwrap_or_default();
    if !rest.is_empty() {
        parts.push(Part::Lit {
            bytes: rest.to_vec(),
            quoted: false,
        });
    }
    parts.extend(w.parts.iter().skip(1).cloned());
    Word {
        parts,
        raw: w.raw.get(raw_skip..).unwrap_or_default().to_vec(),
    }
}

/// Splits `[sub]=value` or `[sub]+=value` into subscript, append and value. The subscript
/// may hold expansions.
fn split_index(w: &Word) -> Option<(Word, bool, Word)> {
    let first = head_literal(w)?;
    if first.first() != Some(&b'[') {
        return None;
    }
    let mut depth = 0usize;
    let mut sub: Vec<Part> = Vec::new();
    for (k, part) in w.parts.iter().enumerate() {
        let Part::Lit {
            bytes,
            quoted: false,
        } = part
        else {
            sub.push(part.clone());
            continue;
        };
        let from = usize::from(k == 0);
        for (i, c) in bytes.iter().enumerate().skip(from) {
            match c {
                b'[' => depth += 1,
                b']' if depth > 0 => depth -= 1,
                b']' => {
                    let after = bytes.get(i + 1..).unwrap_or_default();
                    let (append, skip) = if after.starts_with(b"+=") {
                        (true, 2)
                    } else if after.starts_with(b"=") {
                        (false, 1)
                    } else {
                        return None;
                    };
                    if i > from {
                        sub.push(Part::Lit {
                            bytes: bytes.get(from..i).unwrap_or_default().to_vec(),
                            quoted: false,
                        });
                    }
                    let mut value = Vec::new();
                    let tail = bytes.get(i + 1 + skip..).unwrap_or_default();
                    if !tail.is_empty() {
                        value.push(Part::Lit {
                            bytes: tail.to_vec(),
                            quoted: false,
                        });
                    }
                    value.extend(w.parts.iter().skip(k + 1).cloned());
                    let close = subscript_end(&w.raw).unwrap_or(0);
                    let sub_raw = w.raw.get(1..close).unwrap_or_default().to_vec();
                    let value_raw = w.raw.get(close + 1 + skip..).unwrap_or_default().to_vec();
                    return Some((
                        Word {
                            parts: sub,
                            raw: sub_raw,
                        },
                        append,
                        Word {
                            parts: value,
                            raw: value_raw,
                        },
                    ));
                }
                _ => {}
            }
        }
        if from < bytes.len() {
            sub.push(Part::Lit {
                bytes: bytes.get(from..).unwrap_or_default().to_vec(),
                quoted: false,
            });
        }
    }
    None
}

/// `NAME=value`, `NAME+=value` and, with arrays, `NAME[sub]=value`.
fn split_assignment(w: &Word, arrays: bool) -> Option<Assign> {
    let bytes = head_literal(w)?;
    let len = bytes.iter().take_while(|c| is_name(**c)).count();
    if len == 0 || !bytes.first().is_some_and(|c| is_name_start(*c)) {
        return None;
    }
    let name = lossy(bytes.get(..len).unwrap_or_default());
    let rest = bytes.get(len..).unwrap_or_default();
    let (append, skip) = match rest {
        [b'=', ..] => (false, 1),
        [b'+', b'=', ..] if arrays => (true, 2),
        [b'[', ..] if arrays => {
            let tail = without_prefix(w, bytes, len, len);
            let (index, append, value) = split_index(&tail)?;
            return Some(Assign {
                name,
                index: Some(index),
                append,
                value: AssignValue::Word(value),
            });
        }
        _ => return None,
    };
    Some(Assign {
        name,
        index: None,
        append,
        value: AssignValue::Word(without_prefix(w, bytes, len + skip, len + skip)),
    })
}

/// A word ending in `name=` or `name+=` with nothing else: the target of `name=(…)`.
fn array_target(w: &Word) -> Option<(String, Option<Word>, bool)> {
    let a = split_assignment(w, true)?;
    match &a.value {
        AssignValue::Word(v) if v.parts.is_empty() => Some((a.name, a.index, a.append)),
        _ => None,
    }
}

/// Offset of the `]` closing the `[` at the start of `s`.
fn subscript_end(s: &[u8]) -> Option<usize> {
    let mut depth = 0usize;
    let mut sq = false;
    let mut dq = false;
    let mut i = 0usize;
    while let Some(&c) = s.get(i) {
        match c {
            b'\\' if !sq => i += 1,
            b'\'' if !dq => sq = !sq,
            b'"' if !sq => dq = !dq,
            b'[' if !sq && !dq => depth += 1,
            b']' if !sq && !dq => {
                depth = depth.checked_sub(1)?;
                if depth == 0 {
                    return Some(i);
                }
            }
            _ => {}
        }
        i += 1;
    }
    None
}

/// Substitutions within double quotes within substitutions that are told apart.
const MAX_QUOTE_NESTING: usize = 8;

/// Offset of the `"` that closes a string whose text starts at `from`. A `$(…)` in it has
/// quotes of its own.
fn dquote_end(s: &[u8], from: usize, depth: usize) -> Option<usize> {
    let mut i = from;
    loop {
        match *s.get(i)? {
            b'"' => return Some(i),
            b'\\' => i += 1,
            b'$' if s.get(i + 1) == Some(&b'(') && depth < MAX_QUOTE_NESTING => {
                i = substitution_end_at(s, i + 2, depth + 1)?;
            }
            _ => {}
        }
        i += 1;
    }
}

/// Offset of the `)` that closes a command substitution whose text starts at `from`: quotes,
/// comments, nested parentheses and the pattern parentheses of `case` are skipped. One pass,
/// so the cost is linear in the input.
fn substitution_end(s: &[u8], from: usize) -> Option<usize> {
    substitution_end_at(s, from, 0)
}

fn substitution_end_at(s: &[u8], from: usize, depth: usize) -> Option<usize> {
    #[derive(PartialEq)]
    enum Open {
        Paren,
        /// `case`, before its `in`.
        Case,
        /// Among the patterns of a `case` arm.
        Pattern,
        /// In the commands of a `case` arm.
        Arm,
    }
    let mut stack: Vec<Open> = Vec::new();
    let mut word: Vec<u8> = Vec::new();
    // Whether the next word would be in command position.
    let mut command = true;
    let mut i = from;
    loop {
        let c = s.get(i).copied();
        let ends_word = c.is_none_or(|c| is_meta(c) || c == b'\r');
        if ends_word && !word.is_empty() {
            match word.as_slice() {
                b"case" if command => stack.push(Open::Case),
                b"in" if stack.last() == Some(&Open::Case) => {
                    stack.pop();
                    stack.push(Open::Pattern);
                }
                b"esac"
                    if matches!(stack.last(), Some(Open::Pattern))
                        || command && stack.last() == Some(&Open::Arm) =>
                {
                    stack.pop();
                }
                _ => {}
            }
            command = matches!(
                word.as_slice(),
                b"then" | b"do" | b"else" | b"elif" | b"if" | b"while" | b"until" | b"{" | b"!"
            );
            word.clear();
        }
        match c? {
            b'\\' => {
                i += 1;
                word.push(b'\\');
            }
            b'\'' => {
                i += 1;
                while *s.get(i)? != b'\'' {
                    i += 1;
                }
                word.push(b'\'');
            }
            b'"' => {
                i = dquote_end(s, i + 1, depth)?;
                word.push(b'"');
            }
            b'#' if word.is_empty() => {
                while s.get(i + 1).is_some_and(|c| *c != b'\n') {
                    i += 1;
                }
            }
            b'(' => {
                if stack.last() != Some(&Open::Pattern) {
                    stack.push(Open::Paren);
                }
                command = true;
            }
            b')' => match stack.last() {
                None => return Some(i),
                Some(Open::Pattern) => {
                    stack.pop();
                    stack.push(Open::Arm);
                    command = true;
                }
                Some(Open::Paren) => {
                    stack.pop();
                    command = false;
                }
                Some(Open::Case | Open::Arm) => return None,
            },
            b';' => {
                command = true;
                if stack.last() == Some(&Open::Arm) && matches!(s.get(i + 1), Some(b';' | b'&')) {
                    stack.pop();
                    stack.push(Open::Pattern);
                    i += 1;
                    if s.get(i + 1) == Some(&b'&') {
                        i += 1;
                    }
                }
            }
            b'&' | b'\n' => command = true,
            // Between patterns `|` separates alternatives; elsewhere it starts a command.
            b'|' => command = stack.last() != Some(&Open::Pattern),
            b' ' | b'\t' | b'\r' | b'<' | b'>' => {}
            other => word.push(other),
        }
        i += 1;
    }
}

/// Tokens inside `[[ … ]]`.
enum CondTok {
    Word(Word),
    And,
    Or,
    Open,
    Close,
}

impl CondTok {
    fn display(&self) -> String {
        match self {
            Self::Word(w) => w.display(),
            Self::And => "&&".into(),
            Self::Or => "||".into(),
            Self::Open => "(".into(),
            Self::Close => ")".into(),
        }
    }
}

struct CondParser {
    toks: Vec<CondTok>,
    i: usize,
    depth: usize,
    max_depth: usize,
}

/// A condition and the height of its tree.
type Sized = (Cond, usize);

impl CondParser {
    fn or(&mut self) -> Result<Sized, ParseError> {
        let mut c = self.and()?;
        while matches!(self.toks.get(self.i), Some(CondTok::Or)) {
            self.i += 1;
            let r = self.and()?;
            c = self.node(Cond::Or(Box::new(c.0), Box::new(r.0)), c.1.max(r.1))?;
        }
        Ok(c)
    }

    fn and(&mut self) -> Result<Sized, ParseError> {
        let mut c = self.not()?;
        while matches!(self.toks.get(self.i), Some(CondTok::And)) {
            self.i += 1;
            let r = self.not()?;
            c = self.node(Cond::And(Box::new(c.0), Box::new(r.0)), c.1.max(r.1))?;
        }
        Ok(c)
    }

    /// A node over children of height `below`. The height of the whole tree is bounded,
    /// however its levels come about, and with it every walk over the tree: copies and
    /// drops are recursive.
    fn node(&self, c: Cond, below: usize) -> Result<Sized, ParseError> {
        if below >= self.max_depth.saturating_mul(4) {
            return Err(ParseError::TooComplex);
        }
        Ok((c, below + 1))
    }

    fn not(&mut self) -> Result<Sized, ParseError> {
        self.depth += 1;
        if self.depth > self.max_depth {
            return Err(ParseError::TooComplex);
        }
        let negate = matches!(
            self.toks.get(self.i),
            Some(CondTok::Word(w)) if w.plain() == Some(b"!".as_slice())
        );
        let c = if negate {
            self.i += 1;
            let (inner, height) = self.not()?;
            self.node(Cond::Not(Box::new(inner)), height)?
        } else {
            self.primary()?
        };
        self.depth -= 1;
        Ok(c)
    }

    fn word_at(&self, i: usize) -> Option<&Word> {
        match self.toks.get(i) {
            Some(CondTok::Word(w)) => Some(w),
            _ => None,
        }
    }

    fn primary(&mut self) -> Result<Sized, ParseError> {
        const UNARY: &[&str] = &[
            "-a", "-b", "-c", "-d", "-e", "-f", "-g", "-h", "-k", "-p", "-r", "-s", "-t", "-u",
            "-w", "-x", "-G", "-L", "-N", "-O", "-S", "-o", "-v", "-R", "-z", "-n",
        ];
        const BINARY: &[&str] = &[
            "=", "==", "!=", "<", ">", "=~", "-nt", "-ot", "-ef", "-eq", "-ne", "-lt", "-le",
            "-gt", "-ge",
        ];
        match self.toks.get(self.i) {
            Some(CondTok::Open) => {
                self.i += 1;
                let c = self.or()?;
                match self.toks.get(self.i) {
                    Some(CondTok::Close) => {
                        self.i += 1;
                        Ok(c)
                    }
                    _ => Err(ParseError::Unexpected("]]".into())),
                }
            }
            Some(CondTok::Word(w)) => {
                let w = w.clone();
                let binary = self
                    .word_at(self.i + 1)
                    .and_then(Word::plain)
                    .and_then(|op| BINARY.iter().find(|b| b.as_bytes() == op));
                if let Some(op) = binary {
                    let rhs = self
                        .word_at(self.i + 2)
                        .cloned()
                        .ok_or_else(|| ParseError::Unexpected("]]".into()))?;
                    self.i += 3;
                    return Ok((Cond::Binary(w, (*op).to_owned(), rhs), 1));
                }
                if let Some(op) = w
                    .plain()
                    .and_then(|p| UNARY.iter().find(|u| u.as_bytes() == p))
                    && let Some(arg) = self.word_at(self.i + 1).cloned()
                {
                    self.i += 2;
                    return Ok((Cond::Unary((*op).to_owned(), arg), 1));
                }
                self.i += 1;
                Ok((Cond::Word(w), 1))
            }
            Some(t) => Err(ParseError::Unexpected(t.display())),
            None => Err(ParseError::Unexpected("]]".into())),
        }
    }
}

/// Parses a command line or script with the default grammar (simple commands only).
pub fn parse(src: &[u8], limits: ParseLimits) -> Result<Script, ParseError> {
    parse_report(src, limits, &ParseOptions::default()).result
}

/// Parses a command line or script with the given grammar.
pub fn parse_with(
    src: &[u8],
    limits: ParseLimits,
    opts: &ParseOptions,
) -> Result<Script, ParseError> {
    parse_report(src, limits, opts).result
}

/// A script read as far as it can be: what a shell that reads one complete command at a
/// time gets to run.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Program {
    /// The commands of every line read whole.
    pub script: Script,
    /// Why reading stopped before the end.
    pub error: Option<ParseError>,
    /// See [`Parsed::incomplete`].
    pub incomplete: Option<&'static str>,
    /// See [`Parsed::heredoc_eof`].
    pub heredoc_eof: Vec<String>,
    /// Offset in the source of the first line that is not in `script`.
    pub rest: usize,
    /// Where the line begins that opened a here-document still unfinished (0: none, or the
    /// first line).
    pub heredoc_line: usize,
}

/// Parses a script line by line: an error keeps the commands of the lines before it.
pub fn parse_program(src: &[u8], limits: ParseLimits, opts: &ParseOptions) -> Program {
    let mut lx = Lexer::new(src, opts.grammar, opts.max_depth);
    let mut toks = Vec::new();
    let lexed = lx.tokens(limits.max_tokens, &mut toks);
    let heredoc_eof = std::mem::take(&mut lx.heredoc_eof);
    if lexed.is_err() {
        // The line that could not be read is not parsed at all.
        let end = toks
            .iter()
            .rposition(|t| *t == Tok::Newline)
            .map_or(0, |n| n + 1);
        toks.truncate(end);
    }
    // The line each token is on, for the errors of a script.
    let mut newlines = lx.newline_lines.iter();
    let mut line = 0;
    let lines_of = toks
        .iter()
        .map(|t| {
            let at = line;
            if *t == Tok::Newline {
                line = newlines.next().copied().unwrap_or(line);
            }
            at
        })
        .collect();
    let mut p = Parser {
        lines_of,
        toks,
        bodies: std::mem::take(&mut lx.bodies),
        i: 0,
        commands: 0,
        max_commands: limits.max_commands,
        depth: 0,
        max_depth: opts.max_depth,
        g: opts.grammar,
        eof: None,
    };
    let (script, committed, parse_error) = p.script();
    let lines = p
        .toks
        .iter()
        .take(committed)
        .filter(|t| **t == Tok::Newline)
        .count();
    let rest = match (&parse_error, &lexed) {
        (None, Ok(())) => src.len(),
        _ => lines
            .checked_sub(1)
            .and_then(|n| lx.line_starts.get(n))
            .copied()
            .unwrap_or(0),
    };
    let (error, incomplete) = match (lexed, parse_error) {
        // A compound command cut off by the unreadable line fails for that line's reason.
        (Err(e), None | Some(ParseError::UnexpectedEof { .. })) => (Some(e), lx.eof),
        (Err(_), Some(e)) => (Some(e), None),
        (Ok(()), Some(e)) => (Some(e), lx.eof.or(p.eof)),
        // A here-document still open makes the line incomplete even if it parsed.
        (Ok(()), None) => (
            None,
            lx.eof
                .filter(|w| *w == "here-document" || *w == "backslash"),
        ),
    };
    Program {
        script,
        error,
        incomplete,
        heredoc_eof,
        rest,
        heredoc_line: lx.open_line.unwrap_or(0),
    }
}

/// Parses and also reports whether the input is an unfinished prefix (for continuation
/// lines) and which here-documents ran to the end of the input.
pub fn parse_report(src: &[u8], limits: ParseLimits, opts: &ParseOptions) -> Parsed {
    let p = parse_program(src, limits, opts);
    Parsed {
        result: match p.error {
            None => Ok(p.script),
            Some(e) => Err(e),
        },
        incomplete: p.incomplete,
        heredoc_eof: p.heredoc_eof,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const L: ParseLimits = ParseLimits {
        max_tokens: 512,
        max_commands: 64,
    };

    fn words(s: &Script) -> Vec<Vec<String>> {
        let mut out = Vec::new();
        for (ao, _) in &s.items {
            for p in std::iter::once(&ao.first).chain(ao.rest.iter().map(|(_, p)| p)) {
                for c in &p.cmds {
                    out.push(c.words.iter().map(Word::display).collect());
                }
            }
        }
        out
    }

    #[test]
    fn lists_pipelines_and_redirections() {
        let s = parse(
            b"cd /tmp; wget http://x/a -O- | sh && echo ok || echo no 2>/dev/null &",
            L,
        )
        .unwrap();
        assert_eq!(s.items.len(), 2);
        assert!(s.items[1].1);
        assert_eq!(
            words(&s),
            vec![
                vec!["cd", "/tmp"],
                vec!["wget", "http://x/a", "-O-"],
                vec!["sh"],
                vec!["echo", "ok"],
                vec!["echo", "no"]
            ]
        );
        let last = &s.items[1].0.rest[1].1.cmds[0];
        assert_eq!(last.redirs[0].fd, 2);
        assert_eq!(last.redirs[0].op, RedirOp::Out);
    }

    #[test]
    fn quoting() {
        let s = parse(br#"echo 'a b' "c $HOME d" e\ f "\$x" '' x=1"#, L).unwrap();
        let c = &s.items[0].0.first.cmds[0];
        assert_eq!(c.words.len(), 7);
        assert_eq!(
            c.words[1].parts,
            vec![Part::Lit {
                bytes: b"a b".to_vec(),
                quoted: true
            }]
        );
        assert!(
            matches!(&c.words[2].parts[1], Part::Param { name, quoted: true } if name == "HOME")
        );
        assert_eq!(
            c.words[5].parts,
            vec![Part::Lit {
                bytes: vec![],
                quoted: true
            }]
        );
    }

    #[test]
    fn substitution_and_assignments() {
        let s = parse(b"A=1 B=\"x y\" cmd $(echo \"(\" `id`) ${X}y", L).unwrap();
        let c = &s.items[0].0.first.cmds[0];
        assert_eq!(c.assigns.len(), 2);
        assert_eq!(c.assigns[0].name, "A");
        assert!(
            matches!(&c.words[1].parts[0], Part::Subst { src, .. } if src == b"echo \"(\" `id`")
        );
        assert!(matches!(&c.words[2].parts[0], Part::Param { name, .. } if name == "X"));
    }

    #[test]
    fn errors() {
        assert_eq!(
            parse(b"echo 'abc", L),
            Err(ParseError::Unterminated("single quote"))
        );
        assert_eq!(parse(b"| ls", L), Err(ParseError::Unexpected("|".into())));
        // As captured: bash, dash and BusyBox ash report the end of the file here.
        assert_eq!(
            parse(b"ls &&", L),
            Err(ParseError::UnexpectedEof {
                expecting: String::new()
            })
        );
        assert!(matches!(
            parse(b"for i in 1 2; do echo $i; done", L),
            Err(ParseError::Unsupported(_))
        ));
        assert!(matches!(
            parse(b"cat <<EOF", L),
            Err(ParseError::Unsupported(_))
        ));
        assert!(matches!(parse(b"(ls)", L), Err(ParseError::Unsupported(_))));
        assert!(
            parse(
                b"a;b;c;d",
                ParseLimits {
                    max_tokens: 512,
                    max_commands: 3
                }
            )
            .is_err()
        );
    }

    #[test]
    fn fd_redirections_and_comments() {
        let s = parse(b"cmd 2>&1 >>log # comment ; rm -rf /\necho a1>b", L).unwrap();
        let c = &s.items[0].0.first.cmds[0];
        assert_eq!(c.redirs[0].op, RedirOp::Dup(1));
        assert_eq!(c.redirs[0].fd, 2);
        assert_eq!(c.redirs[1].op, RedirOp::Append);
        assert_eq!(s.items.len(), 2);
        // `a1>b`: the digit belongs to the word.
        let c2 = &s.items[1].0.first.cmds[0];
        assert_eq!(c2.words[1].display(), "a1");
        assert_eq!(c2.redirs[0].fd, 1);
    }
}
