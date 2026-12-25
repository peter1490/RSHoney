//! A bounded awk interpreter for one-liners: `BEGIN`/`END`, patterns and ranges, fields and
//! the special variables (`NF`, `NR`, `FNR`, `FS`, `OFS`, `ORS`, `RS`, `FILENAME`, `SUBSEP`,
//! `RSTART`, `RLENGTH`, `CONVFMT`, `OFMT`, `ENVIRON`, `ARGC`, `ARGV`), scalars and
//! associative arrays, arithmetic, string, comparison, match and `in` operators, `if`,
//! `while`, `do`, `for`, `for … in`, `break`, `continue`, `next`, `exit`, `delete`, `print`,
//! `printf`, user functions (`function`, `return`; scalars by value, arrays by reference),
//! `getline` from the input, a file or a command, output redirection to files and pipes,
//! `system`, `close`, `nextfile` and the common built-in functions.
//!
//! The interpreter runs no command and writes no file itself: `system`, `|` and
//! `cmd | getline` ask a [`CommandRunner`] for what a command gave, and redirected output is
//! returned in [`AwkRun::files`] for the caller to write.
//!
//! Everything is bounded: a step budget covers every statement, expression and record;
//! strings, arrays, fields, output and recursion have explicit limits. Input is bytes (the
//! `C` locale): `length`, `substr` and `index` count bytes, case mapping is ASCII.

use std::collections::{HashMap, VecDeque};

use indexmap::IndexMap;
use regex::bytes::{Regex, RegexBuilder};

/// Bounds of one run.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AwkLimits {
    /// Statements, expressions and records evaluated.
    pub max_steps: u64,
    /// Bytes of one string value.
    pub max_string: usize,
    /// Bytes of output.
    pub max_output: usize,
    /// Elements of one array, and fields of one record.
    pub max_array_entries: usize,
    /// Nesting of the program (parsing and evaluation).
    pub max_depth: usize,
    /// Bytes held in variables, arrays and the current record (each array element also
    /// costs a fixed overhead).
    pub max_memory: usize,
    /// Stack the run may reach, counted from the start of the shell's execution, before
    /// its recursion is refused. 0: not checked.
    pub max_stack: usize,
}

/// Why a program could not be run to the end.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AwkError {
    /// Syntax the interpreter does not implement, or invalid syntax.
    Unsupported(String),
    /// A division or modulo by zero (real awk stops with a fatal error).
    DivisionByZero,
    /// A limit was reached.
    Limit(&'static str),
    /// A scalar used as an array or the reverse, a negative field…
    Runtime(String),
    /// An input file could not be read; `key` is the filesystem error key.
    Unreadable { name: String, key: &'static str },
    /// The program needs what a command gives before it can go on; the caller runs it and
    /// starts the program again.
    NeedCommand(AwkCommand),
}

/// A command `system`, `print | "cmd"` or `"cmd" | getline` asks for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AwkCommand {
    pub line: Vec<u8>,
    /// What was printed into the pipe.
    pub stdin: Option<Vec<u8>>,
}

/// What a command gave.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AwkResult {
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub status: i32,
}

/// Gives the result of a command, or `None` when it has not been run yet.
pub type CommandRunner<'a> = dyn FnMut(&AwkCommand) -> Option<AwkResult> + 'a;

/// Output redirected to a file, in the order the files were opened.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AwkFile {
    pub name: Vec<u8>,
    pub data: Vec<u8>,
    /// Opened with `>>`.
    pub append: bool,
}

/// One command-line operand after the program.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AwkSource {
    /// `var=value`, applied when reached.
    Assign(String, Vec<u8>),
    /// Input (`None`: standard input).
    Input { name: Option<String>, data: Vec<u8> },
    /// A file that could not be read.
    Unreadable { name: String, key: &'static str },
}

/// What a run produced.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AwkRun {
    pub stdout: Vec<u8>,
    pub status: i32,
    /// Steps spent, out of [`AwkLimits::max_steps`].
    pub steps: u64,
    /// Set when the run stopped early; `stdout` holds the output until then.
    pub error: Option<AwkError>,
    /// What the commands and `/dev/stderr` gave.
    pub stderr: Vec<u8>,
    /// What was printed into files.
    pub files: Vec<AwkFile>,
}

/// Everything a run needs besides the program.
#[derive(Clone, Debug, Default)]
pub struct AwkEnv {
    /// `ARGV` (`ARGV[0]` is the command name).
    pub argv: Vec<String>,
    /// `ENVIRON`.
    pub environ: Vec<(String, String)>,
    /// `-v` assignments, before `BEGIN`.
    pub assigns: Vec<(String, Vec<u8>)>,
    /// `-F` value, as given.
    pub field_sep: Option<Vec<u8>>,
    /// Division by zero gives an infinity (mawk) instead of stopping the program.
    pub ieee_division: bool,
    /// Seconds since the epoch (`srand()` without argument).
    pub now: i64,
    /// Which `awk` answers, where they differ.
    pub style: AwkStyle,
}

/// Where the implementations differ: a `substr` that starts below 1, a number of arguments
/// that is no whole number, and an `exit` status out of range.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum AwkStyle {
    /// As POSIX words it.
    #[default]
    Posix,
    /// mawk: a start below 1 lengthens what is taken by as much.
    Mawk,
    /// BusyBox: a start below 1 is 1, and the length stays.
    Busybox,
}

// ---------------------------------------------------------------------------------------------
// Lexer
// ---------------------------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kw {
    Begin,
    End,
    If,
    Else,
    While,
    For,
    Do,
    Break,
    Continue,
    Next,
    Exit,
    Delete,
    In,
    Print,
    Printf,
    Function,
    Return,
    Getline,
    NextFile,
}

#[derive(Clone, Debug, PartialEq)]
enum Tok {
    Num(f64),
    Str(Vec<u8>),
    Ere(String),
    Name(String),
    /// A name immediately followed by `(` (a user function call).
    Call(String),
    Builtin(Builtin),
    Kw(Kw),
    Newline,
    Semi,
    Comma,
    LBrace,
    RBrace,
    LParen,
    RParen,
    LBracket,
    RBracket,
    Op(&'static str),
    Eof,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Builtin {
    Length,
    Substr,
    Index,
    Split,
    Sub,
    Gsub,
    Match,
    Sprintf,
    Sin,
    Cos,
    Atan2,
    Exp,
    Log,
    Sqrt,
    Int,
    Rand,
    Srand,
    Tolower,
    Toupper,
    Fflush,
    Close,
    System,
}

fn builtin(name: &str) -> Option<Builtin> {
    Some(match name {
        "length" => Builtin::Length,
        "substr" => Builtin::Substr,
        "index" => Builtin::Index,
        "split" => Builtin::Split,
        "sub" => Builtin::Sub,
        "gsub" => Builtin::Gsub,
        "match" => Builtin::Match,
        "sprintf" => Builtin::Sprintf,
        "sin" => Builtin::Sin,
        "cos" => Builtin::Cos,
        "atan2" => Builtin::Atan2,
        "exp" => Builtin::Exp,
        "log" => Builtin::Log,
        "sqrt" => Builtin::Sqrt,
        "int" => Builtin::Int,
        "rand" => Builtin::Rand,
        "srand" => Builtin::Srand,
        "tolower" => Builtin::Tolower,
        "toupper" => Builtin::Toupper,
        "fflush" => Builtin::Fflush,
        "close" => Builtin::Close,
        "system" => Builtin::System,
        _ => return None,
    })
}

fn keyword(name: &str) -> Option<Kw> {
    Some(match name {
        "BEGIN" => Kw::Begin,
        "END" => Kw::End,
        "if" => Kw::If,
        "else" => Kw::Else,
        "while" => Kw::While,
        "for" => Kw::For,
        "do" => Kw::Do,
        "break" => Kw::Break,
        "continue" => Kw::Continue,
        "next" => Kw::Next,
        "exit" => Kw::Exit,
        "delete" => Kw::Delete,
        "in" => Kw::In,
        "print" => Kw::Print,
        "printf" => Kw::Printf,
        "function" | "func" => Kw::Function,
        "return" => Kw::Return,
        "getline" => Kw::Getline,
        "nextfile" => Kw::NextFile,
        _ => return None,
    })
}

const OPS: &[&str] = &[
    "**=", "&&", "||", "==", "<=", ">=", "!=", "++", "--", "+=", "-=", "*=", "/=", "%=", "^=",
    "!~", ">>", "**", "+", "-", "*", "/", "%", "^", "!", "<", ">", "|", "?", ":", "~", "$", "=",
];

fn unsupported<T>(what: impl Into<String>) -> Result<T, AwkError> {
    Err(AwkError::Unsupported(what.into()))
}

/// Interprets the escapes of a string constant (and of `-v` values).
pub fn unescape(s: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(s.len());
    let mut i = 0usize;
    while let Some(&c) = s.get(i) {
        i = i.saturating_add(1);
        if c != b'\\' {
            out.push(c);
            continue;
        }
        let Some(&n) = s.get(i) else {
            out.push(b'\\');
            break;
        };
        i = i.saturating_add(1);
        match n {
            b'n' => out.push(b'\n'),
            b't' => out.push(b'\t'),
            b'r' => out.push(b'\r'),
            b'a' => out.push(0x07),
            b'b' => out.push(0x08),
            b'f' => out.push(0x0c),
            b'v' => out.push(0x0b),
            b'/' => out.push(b'/'),
            b'"' => out.push(b'"'),
            b'\\' => out.push(b'\\'),
            b'0'..=b'7' => {
                let mut v = u32::from(n - b'0');
                for _ in 0..2 {
                    match s.get(i) {
                        Some(d @ b'0'..=b'7') => {
                            v = v * 8 + u32::from(d - b'0');
                            i = i.saturating_add(1);
                        }
                        _ => break,
                    }
                }
                out.push(u8::try_from(v & 0xff).unwrap_or(0));
            }
            other => out.push(other),
        }
    }
    out
}

fn lex(src: &str) -> Result<Vec<Tok>, AwkError> {
    let b = src.as_bytes();
    let mut toks: Vec<Tok> = Vec::new();
    let mut i = 0usize;
    let operand_before = |toks: &[Tok]| {
        matches!(
            toks.last(),
            Some(
                Tok::Num(_)
                    | Tok::Str(_)
                    | Tok::Ere(_)
                    | Tok::Name(_)
                    | Tok::Builtin(_)
                    | Tok::RParen
                    | Tok::RBracket
                    | Tok::Op("++")
                    | Tok::Op("--")
            )
        )
    };
    while let Some(&c) = b.get(i) {
        match c {
            b' ' | b'\t' | b'\r' => i += 1,
            b'\\' if b.get(i + 1) == Some(&b'\n') => i += 2,
            b'\\' if b.get(i + 1) == Some(&b'\r') && b.get(i + 2) == Some(&b'\n') => i += 3,
            b'#' => {
                while b.get(i).is_some_and(|&c| c != b'\n') {
                    i += 1;
                }
            }
            b'\n' => {
                toks.push(Tok::Newline);
                i += 1;
            }
            b';' => {
                toks.push(Tok::Semi);
                i += 1;
            }
            b',' => {
                toks.push(Tok::Comma);
                i += 1;
            }
            b'{' => {
                toks.push(Tok::LBrace);
                i += 1;
            }
            b'}' => {
                toks.push(Tok::RBrace);
                i += 1;
            }
            b'(' => {
                toks.push(Tok::LParen);
                i += 1;
            }
            b')' => {
                toks.push(Tok::RParen);
                i += 1;
            }
            b'[' => {
                toks.push(Tok::LBracket);
                i += 1;
            }
            b']' => {
                toks.push(Tok::RBracket);
                i += 1;
            }
            b'"' => {
                i += 1;
                let start = i;
                loop {
                    match b.get(i) {
                        None | Some(b'\n') => return unsupported("unterminated string"),
                        Some(b'\\') => i += 2,
                        Some(b'"') => break,
                        Some(_) => i += 1,
                    }
                }
                toks.push(Tok::Str(unescape(b.get(start..i).unwrap_or_default())));
                i += 1;
            }
            b'/' if !operand_before(&toks) => {
                i += 1;
                let mut re = String::new();
                let mut in_class = false;
                loop {
                    let Some(&c) = b.get(i) else {
                        return unsupported("unterminated regex");
                    };
                    match c {
                        b'\n' => return unsupported("unterminated regex"),
                        b'\\' => {
                            let Some(&n) = b.get(i + 1) else {
                                return unsupported("unterminated regex");
                            };
                            if n == b'/' {
                                re.push('/');
                            } else {
                                re.push('\\');
                                re.push(char::from(n));
                            }
                            i += 2;
                            continue;
                        }
                        b'[' => in_class = true,
                        b']' => in_class = false,
                        b'/' if !in_class => break,
                        _ => {}
                    }
                    // Multi-byte UTF-8 sequences are copied whole.
                    let len = utf8_len(c);
                    let piece = src.get(i..i.saturating_add(len)).unwrap_or("");
                    if piece.is_empty() {
                        return unsupported("invalid regex bytes");
                    }
                    re.push_str(piece);
                    i += len;
                }
                toks.push(Tok::Ere(re));
                i += 1;
            }
            b'0'..=b'9' | b'.' if c != b'.' || b.get(i + 1).is_some_and(u8::is_ascii_digit) => {
                let (v, used) = parse_number_prefix(b.get(i..).unwrap_or_default());
                if used == 0 {
                    return unsupported("bad number");
                }
                toks.push(Tok::Num(v));
                i += used;
            }
            c if c.is_ascii_alphabetic() || c == b'_' => {
                let start = i;
                while b
                    .get(i)
                    .is_some_and(|c| c.is_ascii_alphanumeric() || *c == b'_')
                {
                    i += 1;
                }
                let name = src.get(start..i).unwrap_or_default();
                if let Some(k) = keyword(name) {
                    toks.push(Tok::Kw(k));
                } else if let Some(f) = builtin(name) {
                    toks.push(Tok::Builtin(f));
                } else if b.get(i) == Some(&b'(') {
                    toks.push(Tok::Call(name.to_owned()));
                } else {
                    toks.push(Tok::Name(name.to_owned()));
                }
            }
            _ => {
                let rest = b.get(i..).unwrap_or_default();
                let Some(op) = OPS.iter().find(|op| rest.starts_with(op.as_bytes())) else {
                    return unsupported(format!("character {:?}", char::from(c)));
                };
                toks.push(Tok::Op(op));
                i += op.len();
            }
        }
        if toks.len() > 100_000 {
            return Err(AwkError::Limit("program size"));
        }
    }
    toks.push(Tok::Eof);
    Ok(toks)
}

fn utf8_len(first: u8) -> usize {
    match first {
        0xc0..=0xdf => 2,
        0xe0..=0xef => 3,
        0xf0..=0xf7 => 4,
        _ => 1,
    }
}

/// Leading number of `s` as awk reads it (`strtod` without hex, infinities or NaN), and the
/// bytes it used.
fn parse_number_prefix(s: &[u8]) -> (f64, usize) {
    let mut i = 0usize;
    if matches!(s.first(), Some(b'+' | b'-')) {
        i += 1;
    }
    let int_start = i;
    while s.get(i).is_some_and(u8::is_ascii_digit) {
        i += 1;
    }
    let mut digits = i > int_start;
    if s.get(i) == Some(&b'.') {
        let frac_start = i + 1;
        let mut j = frac_start;
        while s.get(j).is_some_and(u8::is_ascii_digit) {
            j += 1;
        }
        if j > frac_start || digits {
            digits = true;
            i = j;
        }
    }
    if !digits {
        return (0.0, 0);
    }
    if matches!(s.get(i), Some(b'e' | b'E')) {
        let mut j = i + 1;
        if matches!(s.get(j), Some(b'+' | b'-')) {
            j += 1;
        }
        let exp_start = j;
        while s.get(j).is_some_and(u8::is_ascii_digit) {
            j += 1;
        }
        if j > exp_start {
            i = j;
        }
    }
    let text = std::str::from_utf8(s.get(..i).unwrap_or_default()).unwrap_or("0");
    (text.parse::<f64>().unwrap_or(0.0), i)
}

/// Number value of a string (leading blanks, then the longest numeric prefix).
fn str_to_num(s: &[u8]) -> f64 {
    let start = s
        .iter()
        .position(|c| !matches!(c, b' ' | b'\t' | b'\n' | b'\r' | b'\x0b' | b'\x0c'))
        .unwrap_or(s.len());
    parse_number_prefix(s.get(start..).unwrap_or_default()).0
}

/// Whether input text looks like a number (it then compares numerically).
fn looks_numeric(s: &[u8]) -> bool {
    let blank = |c: &u8| matches!(c, b' ' | b'\t' | b'\n' | b'\r');
    let start = s.iter().position(|c| !blank(c)).unwrap_or(s.len());
    let end = s.iter().rposition(|c| !blank(c)).map_or(0, |e| e + 1);
    if start >= end {
        return false;
    }
    let t = s.get(start..end).unwrap_or_default();
    let (_, used) = parse_number_prefix(t);
    used == t.len()
}

// ---------------------------------------------------------------------------------------------
// Syntax tree
// ---------------------------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum BinOp {
    Add,
    Sub,
    Mul,
    Div,
    Mod,
    Pow,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CmpOp {
    Lt,
    Le,
    Gt,
    Ge,
    Eq,
    Ne,
}

#[derive(Clone, Debug)]
enum LValue {
    Var(String),
    Field(Box<Expr>),
    Index(String, Vec<Expr>),
}

#[derive(Clone, Debug)]
enum Expr {
    Num(f64),
    Str(Vec<u8>),
    /// A regular expression literal (index into the program's regexes).
    Regex(usize),
    Lv(LValue),
    Assign(LValue, Option<BinOp>, Box<Expr>),
    Cond(Box<Expr>, Box<Expr>, Box<Expr>),
    And(Box<Expr>, Box<Expr>),
    Or(Box<Expr>, Box<Expr>),
    In(Vec<Expr>, String),
    Match(bool, Box<Expr>, Box<Expr>),
    Cmp(CmpOp, Box<Expr>, Box<Expr>),
    Concat(Box<Expr>, Box<Expr>),
    Bin(BinOp, Box<Expr>, Box<Expr>),
    Neg(Box<Expr>),
    Plus(Box<Expr>),
    Not(Box<Expr>),
    /// `++x` / `--x` (delta, prefix).
    Incr(LValue, f64, bool),
    Call(Builtin, Vec<Expr>),
    /// A call of a user function (index into the program's functions).
    User(usize, Vec<Expr>),
    /// `getline [var] [< file]`.
    Getline(Option<LValue>, Option<Box<Expr>>),
    /// `cmd | getline [var]`.
    PipeGetline(Box<Expr>, Option<LValue>),
    /// `(a, b)` outside `in` and `print`: invalid unless consumed.
    Group(Vec<Expr>),
}

/// Where `print` sends its output besides the standard one.
#[derive(Clone, Debug)]
struct Redirect {
    to: To,
    name: Expr,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum To {
    Truncate,
    Append,
    Pipe,
}

#[derive(Clone, Debug)]
enum Stmt {
    Expr(Expr),
    Print(Vec<Expr>, Option<Box<Redirect>>),
    Printf(Vec<Expr>, Option<Box<Redirect>>),
    If(Expr, Box<Stmt>, Option<Box<Stmt>>),
    While(Expr, Box<Stmt>),
    Do(Box<Stmt>, Expr),
    For(
        Option<Box<Stmt>>,
        Option<Expr>,
        Option<Box<Stmt>>,
        Box<Stmt>,
    ),
    ForIn(String, String, Box<Stmt>),
    Block(Vec<Stmt>),
    Next,
    NextFile,
    Exit(Option<Expr>),
    Return(Option<Expr>),
    Break,
    Continue,
    Delete(String, Option<Vec<Expr>>),
}

#[derive(Clone, Debug)]
enum Pattern {
    Begin,
    End,
    All,
    Expr(Expr),
    Range(Expr, Expr),
}

#[derive(Clone, Debug)]
struct Rule {
    pattern: Pattern,
    /// `None`: print the record.
    action: Option<Vec<Stmt>>,
}

#[derive(Clone, Debug)]
struct Function {
    params: Vec<String>,
    body: Vec<Stmt>,
}

/// A parsed program.
#[derive(Clone, Debug)]
pub struct Program {
    rules: Vec<Rule>,
    regexes: Vec<Regex>,
    functions: Vec<Function>,
}

/// Functions of one program, and parameters of one function.
const MAX_FUNCTIONS: usize = 256;
const MAX_PARAMS: usize = 64;

/// Compiles an awk ERE (as written) for byte input.
fn compile_regex(re: &str) -> Option<Regex> {
    RegexBuilder::new(re)
        .unicode(false)
        .size_limit(1 << 18)
        .dfa_size_limit(1 << 18)
        .build()
        .ok()
}

// ---------------------------------------------------------------------------------------------
// Parser
// ---------------------------------------------------------------------------------------------

struct Parser {
    toks: Vec<Tok>,
    pos: usize,
    /// Depth of the syntax tree being built (recursion plus operator chains).
    depth: usize,
    /// Recursion of the parser itself.
    nest: usize,
    max_depth: usize,
    regexes: Vec<Regex>,
    /// Inside `print` arguments: a bare `>` is a redirection, not a comparison.
    no_gt: bool,
    /// Inside the parenthesised head of `for`: `in` is not an operator there.
    no_in: bool,
    /// The functions named so far, defined or only called, by index.
    functions: Vec<(String, Option<Function>)>,
    /// Inside the body of a function.
    in_function: bool,
    max_stack: usize,
}

type PResult<T> = Result<T, AwkError>;

impl Parser {
    fn peek(&self) -> &Tok {
        self.toks.get(self.pos).unwrap_or(&Tok::Eof)
    }

    fn peek_at(&self, n: usize) -> &Tok {
        self.toks
            .get(self.pos.saturating_add(n))
            .unwrap_or(&Tok::Eof)
    }

    fn bump(&mut self) -> Tok {
        let t = self.peek().clone();
        if self.pos < self.toks.len() {
            self.pos += 1;
        }
        t
    }

    fn eat(&mut self, t: &Tok) -> bool {
        if self.peek() == t {
            self.bump();
            true
        } else {
            false
        }
    }

    fn expect(&mut self, t: &Tok) -> PResult<()> {
        if self.eat(t) {
            Ok(())
        } else {
            unsupported(format!("expected {t:?}, found {:?}", self.peek()))
        }
    }

    fn is_op(&self, op: &str) -> bool {
        matches!(self.peek(), Tok::Op(o) if *o == op)
    }

    /// Enters a recursive production.
    fn enter(&mut self) -> PResult<()> {
        self.nest = self.nest.saturating_add(1);
        if self.nest > self.max_depth || too_deep(self.max_stack) {
            return Err(AwkError::Limit("nesting"));
        }
        self.link()
    }

    fn leave(&mut self) {
        self.nest = self.nest.saturating_sub(1);
        self.depth = self.depth.saturating_sub(1);
    }

    /// One more level of tree built by a loop (left-associative operators), so that the
    /// tree evaluated and dropped recursively stays within [`tree_depth`].
    fn link(&mut self) -> PResult<()> {
        self.depth = self.depth.saturating_add(1);
        if self.depth > tree_depth(self.max_depth) {
            return Err(AwkError::Limit("nesting"));
        }
        Ok(())
    }

    fn unlink(&mut self, n: usize) {
        self.depth = self.depth.saturating_sub(n);
    }

    fn skip_newlines(&mut self) {
        while self.eat(&Tok::Newline) {}
    }

    fn skip_terminators(&mut self) {
        while matches!(self.peek(), Tok::Newline | Tok::Semi) {
            self.bump();
        }
    }

    fn program(&mut self) -> PResult<Vec<Rule>> {
        let mut rules = Vec::new();
        self.skip_terminators();
        while *self.peek() != Tok::Eof {
            if self.eat(&Tok::Kw(Kw::Function)) {
                self.function()?;
            } else {
                rules.push(self.rule()?);
            }
            self.skip_terminators();
        }
        Ok(rules)
    }

    /// The index of the function `name`, which may be defined later in the program.
    fn function_index(&mut self, name: &str) -> PResult<usize> {
        if let Some(i) = self.functions.iter().position(|(n, _)| n == name) {
            return Ok(i);
        }
        if self.functions.len() >= MAX_FUNCTIONS {
            return Err(AwkError::Limit("functions"));
        }
        self.functions.push((name.to_owned(), None));
        Ok(self.functions.len() - 1)
    }

    /// `name(params) { body }`, after the keyword.
    fn function(&mut self) -> PResult<()> {
        let (Tok::Name(name) | Tok::Call(name)) = self.bump() else {
            return unsupported("function needs a name");
        };
        let index = self.function_index(&name)?;
        self.expect(&Tok::LParen)?;
        let mut params: Vec<String> = Vec::new();
        self.skip_newlines();
        while !self.eat(&Tok::RParen) {
            let Tok::Name(p) = self.bump() else {
                return unsupported("parameter name");
            };
            if p == name || params.contains(&p) || params.len() >= MAX_PARAMS {
                return unsupported("parameter list");
            }
            params.push(p);
            self.skip_newlines();
            if !self.eat(&Tok::Comma) {
                self.expect(&Tok::RParen)?;
                break;
            }
            self.skip_newlines();
        }
        self.skip_newlines();
        self.in_function = true;
        let body = self.block();
        self.in_function = false;
        let body = body?;
        match self.functions.get_mut(index) {
            Some((_, slot @ None)) => *slot = Some(Function { params, body }),
            _ => return unsupported("function defined twice"),
        }
        Ok(())
    }

    /// `getline`'s target, when one follows.
    fn getline(&mut self) -> PResult<Expr> {
        let target = match self.peek() {
            Tok::Name(_) | Tok::Op("$") => match self.primary()? {
                Expr::Lv(lv) => Some(lv),
                _ => return unsupported("getline needs a variable"),
            },
            _ => None,
        };
        let from = if self.is_op("<") {
            self.bump();
            self.enter()?;
            let e = self.additive()?;
            self.leave();
            Some(Box::new(e))
        } else {
            None
        };
        Ok(Expr::Getline(target, from))
    }

    fn rule(&mut self) -> PResult<Rule> {
        let pattern = match self.peek() {
            Tok::Kw(Kw::Begin) => {
                self.bump();
                Pattern::Begin
            }
            Tok::Kw(Kw::End) => {
                self.bump();
                Pattern::End
            }
            Tok::LBrace => Pattern::All,
            _ => {
                let a = self.expr()?;
                if self.eat(&Tok::Comma) {
                    self.skip_newlines();
                    let b = self.expr()?;
                    Pattern::Range(a, b)
                } else {
                    Pattern::Expr(a)
                }
            }
        };
        let action = if *self.peek() == Tok::LBrace {
            Some(self.block()?)
        } else {
            if matches!(pattern, Pattern::Begin | Pattern::End) {
                return unsupported("BEGIN and END need an action");
            }
            None
        };
        Ok(Rule { pattern, action })
    }

    fn block(&mut self) -> PResult<Vec<Stmt>> {
        self.enter()?;
        self.expect(&Tok::LBrace)?;
        let mut v = Vec::new();
        loop {
            self.skip_terminators();
            if self.eat(&Tok::RBrace) {
                break;
            }
            if *self.peek() == Tok::Eof {
                return unsupported("unterminated block");
            }
            v.push(self.stmt()?);
        }
        self.leave();
        Ok(v)
    }

    /// End of a simple statement: `;`, newline, or before `}`.
    fn end_simple(&mut self) -> PResult<()> {
        match self.peek() {
            Tok::Semi | Tok::Newline => {
                self.bump();
                Ok(())
            }
            Tok::RBrace | Tok::Eof => Ok(()),
            t => unsupported(format!("unexpected {t:?}")),
        }
    }

    /// A statement after optional newlines (bodies of `if`, `while`…).
    fn body(&mut self) -> PResult<Stmt> {
        self.skip_newlines();
        if self.eat(&Tok::Semi) {
            return Ok(Stmt::Block(Vec::new()));
        }
        self.stmt()
    }

    fn stmt(&mut self) -> PResult<Stmt> {
        self.enter()?;
        let s = self.stmt_inner()?;
        self.leave();
        Ok(s)
    }

    fn stmt_inner(&mut self) -> PResult<Stmt> {
        match self.peek().clone() {
            Tok::LBrace => Ok(Stmt::Block(self.block()?)),
            Tok::Kw(Kw::If) => {
                self.bump();
                self.expect(&Tok::LParen)?;
                let c = self.expr()?;
                self.expect(&Tok::RParen)?;
                let then = self.body()?;
                // `else` may follow after terminators.
                let save = self.pos;
                self.skip_terminators();
                if self.eat(&Tok::Kw(Kw::Else)) {
                    let e = self.body()?;
                    Ok(Stmt::If(c, Box::new(then), Some(Box::new(e))))
                } else {
                    self.pos = save;
                    Ok(Stmt::If(c, Box::new(then), None))
                }
            }
            Tok::Kw(Kw::While) => {
                self.bump();
                self.expect(&Tok::LParen)?;
                let c = self.expr()?;
                self.expect(&Tok::RParen)?;
                if matches!(self.peek(), Tok::Semi) {
                    self.bump();
                    return Ok(Stmt::While(c, Box::new(Stmt::Block(Vec::new()))));
                }
                let b = self.body()?;
                Ok(Stmt::While(c, Box::new(b)))
            }
            Tok::Kw(Kw::Do) => {
                self.bump();
                let b = self.body()?;
                self.skip_terminators();
                self.expect(&Tok::Kw(Kw::While))?;
                self.expect(&Tok::LParen)?;
                let c = self.expr()?;
                self.expect(&Tok::RParen)?;
                self.end_simple()?;
                Ok(Stmt::Do(Box::new(b), c))
            }
            Tok::Kw(Kw::For) => {
                self.bump();
                self.expect(&Tok::LParen)?;
                if let (Tok::Name(v), Tok::Kw(Kw::In), Tok::Name(a), Tok::RParen) = (
                    self.peek().clone(),
                    self.peek_at(1).clone(),
                    self.peek_at(2).clone(),
                    self.peek_at(3).clone(),
                ) {
                    self.pos += 4;
                    let b = self.body()?;
                    return Ok(Stmt::ForIn(v, a, Box::new(b)));
                }
                let init = if *self.peek() == Tok::Semi {
                    None
                } else {
                    Some(Box::new(self.simple_stmt()?))
                };
                self.expect(&Tok::Semi)?;
                self.skip_newlines();
                let cond = if *self.peek() == Tok::Semi {
                    None
                } else {
                    Some(self.expr()?)
                };
                self.expect(&Tok::Semi)?;
                self.skip_newlines();
                let incr = if *self.peek() == Tok::RParen {
                    None
                } else {
                    Some(Box::new(self.simple_stmt()?))
                };
                self.expect(&Tok::RParen)?;
                if matches!(self.peek(), Tok::Semi) {
                    self.bump();
                    return Ok(Stmt::For(
                        init,
                        cond,
                        incr,
                        Box::new(Stmt::Block(Vec::new())),
                    ));
                }
                let b = self.body()?;
                Ok(Stmt::For(init, cond, incr, Box::new(b)))
            }
            Tok::Semi => {
                self.bump();
                Ok(Stmt::Block(Vec::new()))
            }
            _ => {
                let s = self.simple_stmt()?;
                self.end_simple()?;
                Ok(s)
            }
        }
    }

    fn simple_stmt(&mut self) -> PResult<Stmt> {
        match self.peek().clone() {
            Tok::Kw(Kw::Print) => {
                self.bump();
                let args = self.print_args()?;
                let redirect = self.redirect()?;
                Ok(Stmt::Print(args, redirect))
            }
            Tok::Kw(Kw::Printf) => {
                self.bump();
                let args = self.print_args()?;
                if args.is_empty() {
                    return unsupported("printf without format");
                }
                let redirect = self.redirect()?;
                Ok(Stmt::Printf(args, redirect))
            }
            Tok::Kw(Kw::Next) => {
                self.bump();
                Ok(Stmt::Next)
            }
            Tok::Kw(Kw::NextFile) => {
                self.bump();
                Ok(Stmt::NextFile)
            }
            Tok::Kw(Kw::Return) => {
                if !self.in_function {
                    return unsupported("return outside a function");
                }
                self.bump();
                if matches!(
                    self.peek(),
                    Tok::Semi | Tok::Newline | Tok::RBrace | Tok::Eof
                ) {
                    Ok(Stmt::Return(None))
                } else {
                    Ok(Stmt::Return(Some(self.expr()?)))
                }
            }
            Tok::Kw(Kw::Break) => {
                self.bump();
                Ok(Stmt::Break)
            }
            Tok::Kw(Kw::Continue) => {
                self.bump();
                Ok(Stmt::Continue)
            }
            Tok::Kw(Kw::Exit) => {
                self.bump();
                if matches!(
                    self.peek(),
                    Tok::Semi | Tok::Newline | Tok::RBrace | Tok::Eof
                ) {
                    Ok(Stmt::Exit(None))
                } else {
                    Ok(Stmt::Exit(Some(self.expr()?)))
                }
            }
            Tok::Kw(Kw::Delete) => {
                self.bump();
                let Tok::Name(n) = self.bump() else {
                    return unsupported("delete needs an array");
                };
                if self.eat(&Tok::LBracket) {
                    let idx = self.expr_list(&Tok::RBracket)?;
                    Ok(Stmt::Delete(n, Some(idx)))
                } else {
                    Ok(Stmt::Delete(n, None))
                }
            }
            _ => Ok(Stmt::Expr(self.expr()?)),
        }
    }

    /// Arguments of `print`/`printf`, refusing output redirections.
    fn print_args(&mut self) -> PResult<Vec<Expr>> {
        let ends = |t: &Tok| matches!(t, Tok::Semi | Tok::Newline | Tok::RBrace | Tok::Eof);
        if ends(self.peek()) {
            return Ok(Vec::new());
        }
        // `print (a, b)`: a parenthesised list, when nothing follows it.
        if *self.peek() == Tok::LParen {
            let save = self.pos;
            self.bump();
            let saved_gt = self.no_gt;
            self.no_gt = false;
            let list = self.expr_list(&Tok::RParen);
            self.no_gt = saved_gt;
            if let Ok(list) = list
                && (ends(self.peek()) || matches!(self.peek(), Tok::Op(">" | ">>" | "|")))
            {
                return Ok(list);
            }
            self.pos = save;
        }
        let saved = self.no_gt;
        self.no_gt = true;
        let mut v = vec![self.expr()?];
        while self.eat(&Tok::Comma) {
            self.skip_newlines();
            v.push(self.expr()?);
        }
        self.no_gt = saved;
        Ok(v)
    }

    /// `> file`, `>> file` or `| cmd` after the arguments of `print`.
    fn redirect(&mut self) -> PResult<Option<Box<Redirect>>> {
        let to = match self.peek() {
            Tok::Op(">") => To::Truncate,
            Tok::Op(">>") => To::Append,
            Tok::Op("|") => To::Pipe,
            _ => return Ok(None),
        };
        self.bump();
        self.enter()?;
        let name = self.ternary()?;
        self.leave();
        Ok(Some(Box::new(Redirect { to, name })))
    }

    /// Expressions separated by commas up to `close` (consumed).
    fn expr_list(&mut self, close: &Tok) -> PResult<Vec<Expr>> {
        let mut v = Vec::new();
        self.skip_newlines();
        if self.eat(close) {
            return Ok(v);
        }
        loop {
            v.push(self.expr()?);
            self.skip_newlines();
            if self.eat(close) {
                return Ok(v);
            }
            self.expect(&Tok::Comma)?;
            self.skip_newlines();
        }
    }

    fn expr(&mut self) -> PResult<Expr> {
        self.enter()?;
        let mut e = self.assignment()?;
        self.leave();
        if let Expr::Group(_) = e {
            return unsupported("grouping list outside `in` or print");
        }
        e = self.pipe_getlines(e)?;
        Ok(e)
    }

    /// `cmd | getline [var]`, as often as it follows.
    fn pipe_getlines(&mut self, mut e: Expr) -> PResult<Expr> {
        while self.is_op("|") && matches!(self.peek_at(1), Tok::Kw(Kw::Getline)) {
            self.bump();
            self.bump();
            self.link()?;
            let target = match self.peek() {
                Tok::Name(_) | Tok::Op("$") => match self.primary()? {
                    Expr::Lv(lv) => Some(lv),
                    _ => return unsupported("getline needs a variable"),
                },
                _ => None,
            };
            e = Expr::PipeGetline(Box::new(e), target);
        }
        Ok(e)
    }

    fn assignment(&mut self) -> PResult<Expr> {
        let lhs = self.ternary()?;
        let op = match self.peek() {
            Tok::Op("=") => None,
            Tok::Op("+=") => Some(BinOp::Add),
            Tok::Op("-=") => Some(BinOp::Sub),
            Tok::Op("*=") => Some(BinOp::Mul),
            Tok::Op("/=") => Some(BinOp::Div),
            Tok::Op("%=") => Some(BinOp::Mod),
            Tok::Op("^=" | "**=") => Some(BinOp::Pow),
            _ => return Ok(lhs),
        };
        let Expr::Lv(lv) = lhs else {
            return unsupported("assignment to a non-variable");
        };
        self.bump();
        self.skip_newlines();
        self.enter()?;
        let rhs = self.assignment()?;
        self.leave();
        Ok(Expr::Assign(lv, op, Box::new(rhs)))
    }

    fn ternary(&mut self) -> PResult<Expr> {
        let c = self.or()?;
        if !self.is_op("?") {
            return Ok(c);
        }
        self.bump();
        self.skip_newlines();
        self.enter()?;
        let a = self.assignment()?;
        self.skip_newlines();
        if !self.is_op(":") {
            return unsupported("expected `:`");
        }
        self.bump();
        self.skip_newlines();
        let b = self.assignment()?;
        self.leave();
        Ok(Expr::Cond(Box::new(c), Box::new(a), Box::new(b)))
    }

    fn or(&mut self) -> PResult<Expr> {
        let mut l = self.and()?;
        let mut links = 0usize;
        while self.is_op("||") {
            self.bump();
            self.skip_newlines();
            self.link()?;
            links += 1;
            let r = self.and()?;
            l = Expr::Or(Box::new(l), Box::new(r));
        }
        self.unlink(links);
        Ok(l)
    }

    fn and(&mut self) -> PResult<Expr> {
        let mut l = self.in_expr()?;
        let mut links = 0usize;
        while self.is_op("&&") {
            self.bump();
            self.skip_newlines();
            self.link()?;
            links += 1;
            let r = self.in_expr()?;
            l = Expr::And(Box::new(l), Box::new(r));
        }
        self.unlink(links);
        Ok(l)
    }

    fn in_expr(&mut self) -> PResult<Expr> {
        let mut l = self.matching()?;
        let mut links = 0usize;
        while !self.no_in && *self.peek() == Tok::Kw(Kw::In) {
            self.bump();
            self.link()?;
            links += 1;
            let Tok::Name(a) = self.bump() else {
                return unsupported("`in` needs an array");
            };
            let keys = match l {
                Expr::Group(v) => v,
                other => vec![other],
            };
            l = Expr::In(keys, a);
        }
        self.unlink(links);
        Ok(l)
    }

    fn matching(&mut self) -> PResult<Expr> {
        let mut l = self.comparison()?;
        let mut links = 0usize;
        loop {
            let neg = match self.peek() {
                Tok::Op("~") => false,
                Tok::Op("!~") => true,
                _ => break,
            };
            self.bump();
            self.link()?;
            links += 1;
            let r = self.comparison()?;
            l = Expr::Match(neg, Box::new(l), Box::new(r));
        }
        self.unlink(links);
        Ok(l)
    }

    fn comparison(&mut self) -> PResult<Expr> {
        let l = self.concat()?;
        let op = match self.peek() {
            Tok::Op("<") => CmpOp::Lt,
            Tok::Op("<=") => CmpOp::Le,
            Tok::Op(">") if !self.no_gt => CmpOp::Gt,
            Tok::Op(">=") => CmpOp::Ge,
            Tok::Op("==") => CmpOp::Eq,
            Tok::Op("!=") => CmpOp::Ne,
            _ => return Ok(l),
        };
        self.bump();
        let r = self.concat()?;
        Ok(Expr::Cmp(op, Box::new(l), Box::new(r)))
    }

    fn starts_operand(&self) -> bool {
        match self.peek() {
            Tok::Num(_)
            | Tok::Str(_)
            | Tok::Ere(_)
            | Tok::Name(_)
            | Tok::Call(_)
            | Tok::Builtin(_)
            | Tok::Kw(Kw::Getline)
            | Tok::LParen => true,
            Tok::Op(o) => matches!(*o, "$" | "!" | "++" | "--"),
            _ => false,
        }
    }

    fn concat(&mut self) -> PResult<Expr> {
        let mut l = self.additive()?;
        let mut links = 0usize;
        while self.starts_operand() && !self.is_op("!") {
            self.link()?;
            links += 1;
            let r = self.additive()?;
            l = Expr::Concat(Box::new(l), Box::new(r));
        }
        self.unlink(links);
        Ok(l)
    }

    fn additive(&mut self) -> PResult<Expr> {
        let mut l = self.multiplicative()?;
        let mut links = 0usize;
        loop {
            let op = match self.peek() {
                Tok::Op("+") => BinOp::Add,
                Tok::Op("-") => BinOp::Sub,
                _ => break,
            };
            self.bump();
            self.link()?;
            links += 1;
            let r = self.multiplicative()?;
            l = Expr::Bin(op, Box::new(l), Box::new(r));
        }
        self.unlink(links);
        Ok(l)
    }

    fn multiplicative(&mut self) -> PResult<Expr> {
        let mut l = self.unary()?;
        let mut links = 0usize;
        loop {
            let op = match self.peek() {
                Tok::Op("*") => BinOp::Mul,
                Tok::Op("/") => BinOp::Div,
                Tok::Op("%") => BinOp::Mod,
                _ => break,
            };
            self.bump();
            self.link()?;
            links += 1;
            let r = self.unary()?;
            l = Expr::Bin(op, Box::new(l), Box::new(r));
        }
        self.unlink(links);
        Ok(l)
    }

    fn unary(&mut self) -> PResult<Expr> {
        let wrap: fn(Box<Expr>) -> Expr = match self.peek() {
            Tok::Op("!") => Expr::Not,
            Tok::Op("-") => Expr::Neg,
            Tok::Op("+") => Expr::Plus,
            _ => return self.power(),
        };
        self.bump();
        self.enter()?;
        let e = self.unary()?;
        self.leave();
        Ok(wrap(Box::new(e)))
    }

    fn power(&mut self) -> PResult<Expr> {
        let base = self.postfix()?;
        if !self.is_op("^") && !self.is_op("**") {
            return Ok(base);
        }
        self.bump();
        self.enter()?;
        // Right-associative; the exponent may carry a unary sign.
        let exp = match self.peek() {
            Tok::Op("-") => {
                self.bump();
                Expr::Neg(Box::new(self.power()?))
            }
            Tok::Op("+") => {
                self.bump();
                self.power()?
            }
            _ => self.power()?,
        };
        self.leave();
        Ok(Expr::Bin(BinOp::Pow, Box::new(base), Box::new(exp)))
    }

    fn postfix(&mut self) -> PResult<Expr> {
        match self.peek() {
            Tok::Op("++") | Tok::Op("--") => {
                let delta = if self.is_op("++") { 1.0 } else { -1.0 };
                self.bump();
                let Expr::Lv(lv) = self.primary()? else {
                    return unsupported("increment of a non-variable");
                };
                return Ok(Expr::Incr(lv, delta, true));
            }
            _ => {}
        }
        let e = self.primary()?;
        if let Expr::Lv(lv) = &e
            && (self.is_op("++") || self.is_op("--"))
        {
            let delta = if self.is_op("++") { 1.0 } else { -1.0 };
            self.bump();
            return Ok(Expr::Incr(lv.clone(), delta, false));
        }
        Ok(e)
    }

    fn primary(&mut self) -> PResult<Expr> {
        self.enter()?;
        let e = self.primary_inner()?;
        self.leave();
        Ok(e)
    }

    fn primary_inner(&mut self) -> PResult<Expr> {
        match self.bump() {
            Tok::Num(v) => Ok(Expr::Num(v)),
            Tok::Str(s) => Ok(Expr::Str(s)),
            Tok::Ere(re) => {
                let Some(r) = compile_regex(&re) else {
                    return unsupported(format!("regex {re:?}"));
                };
                if self.regexes.len() >= 256 {
                    return Err(AwkError::Limit("regexes"));
                }
                self.regexes.push(r);
                Ok(Expr::Regex(self.regexes.len() - 1))
            }
            Tok::Op("$") => {
                // `$` binds tighter than everything but grouping and increments.
                let inner = match self.peek() {
                    Tok::Op("++") | Tok::Op("--") => self.postfix()?,
                    Tok::Op("-") => {
                        self.bump();
                        Expr::Neg(Box::new(self.primary()?))
                    }
                    _ => self.primary()?,
                };
                Ok(Expr::Lv(LValue::Field(Box::new(inner))))
            }
            Tok::LParen => {
                let saved = (self.no_gt, self.no_in);
                self.no_gt = false;
                self.no_in = false;
                let list = self.expr_list_group()?;
                (self.no_gt, self.no_in) = saved;
                Ok(list)
            }
            Tok::Name(n) => {
                if self.eat(&Tok::LBracket) {
                    let idx = self.expr_list(&Tok::RBracket)?;
                    if idx.is_empty() {
                        return unsupported("empty subscript");
                    }
                    Ok(Expr::Lv(LValue::Index(n, idx)))
                } else {
                    Ok(Expr::Lv(LValue::Var(n)))
                }
            }
            Tok::Call(n) => {
                let index = self.function_index(&n)?;
                self.expect(&Tok::LParen)?;
                let saved = (self.no_gt, self.no_in);
                self.no_gt = false;
                self.no_in = false;
                let args = self.expr_list(&Tok::RParen);
                (self.no_gt, self.no_in) = saved;
                Ok(Expr::User(index, args?))
            }
            Tok::Kw(Kw::Getline) => self.getline(),
            Tok::Builtin(f) => {
                if *self.peek() == Tok::LParen {
                    self.bump();
                    let saved = (self.no_gt, self.no_in);
                    self.no_gt = false;
                    self.no_in = false;
                    let args = self.expr_list(&Tok::RParen);
                    (self.no_gt, self.no_in) = saved;
                    Ok(Expr::Call(f, args?))
                } else if f == Builtin::Length {
                    Ok(Expr::Call(f, Vec::new()))
                } else {
                    unsupported("built-in without arguments")
                }
            }
            Tok::Op("-") => Ok(Expr::Neg(Box::new(self.unary()?))),
            Tok::Op("+") => Ok(Expr::Plus(Box::new(self.unary()?))),
            Tok::Op("!") => Ok(Expr::Not(Box::new(self.unary()?))),
            t => unsupported(format!("unexpected {t:?}")),
        }
    }

    /// After `(`: one expression, or a list for `(a, b) in arr` / `print (a, b)`.
    fn expr_list_group(&mut self) -> PResult<Expr> {
        self.skip_newlines();
        let first = self.assignment()?;
        // `("cmd" | getline line) > 0`
        let first = self.pipe_getlines(first)?;
        self.skip_newlines();
        if self.eat(&Tok::RParen) {
            return Ok(first);
        }
        let mut v = vec![first];
        while self.eat(&Tok::Comma) {
            self.skip_newlines();
            v.push(self.assignment()?);
            self.skip_newlines();
        }
        self.expect(&Tok::RParen)?;
        Ok(Expr::Group(v))
    }
}

/// Bound on the depth of the syntax tree (and of evaluation) for a nesting limit.
fn tree_depth(max_depth: usize) -> usize {
    max_depth.max(4).saturating_mul(4)
}

fn too_deep(max_stack: usize) -> bool {
    max_stack > 0 && super::stack::used() > max_stack
}

/// Parses an awk program.
pub fn parse(src: &str, max_depth: usize) -> Result<Program, AwkError> {
    parse_within(src, max_depth, 0)
}

/// [`parse`], with the bound on the stack of [`AwkLimits::max_stack`].
pub(super) fn parse_within(
    src: &str,
    max_depth: usize,
    max_stack: usize,
) -> Result<Program, AwkError> {
    let toks = lex(src)?;
    let mut p = Parser {
        toks,
        pos: 0,
        depth: 0,
        nest: 0,
        max_depth: max_depth.max(4),
        regexes: Vec::new(),
        no_gt: false,
        no_in: false,
        functions: Vec::new(),
        in_function: false,
        max_stack,
    };
    let rules = p.program()?;
    let mut functions = Vec::new();
    for (name, f) in p.functions {
        let Some(f) = f else {
            return unsupported(format!("function {name} not defined"));
        };
        functions.push(f);
    }
    Ok(Program {
        rules,
        regexes: p.regexes,
        functions,
    })
}

// ---------------------------------------------------------------------------------------------
// Values
// ---------------------------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq)]
enum Val {
    Uninit,
    Num(f64),
    Str(Vec<u8>),
    /// Text from input that looks numeric: compares as a number, prints as written.
    StrNum(Vec<u8>),
}

impl Val {
    fn input(b: Vec<u8>) -> Val {
        if looks_numeric(&b) {
            Val::StrNum(b)
        } else {
            Val::Str(b)
        }
    }

    fn num(&self) -> f64 {
        match self {
            Val::Uninit => 0.0,
            Val::Num(n) => *n,
            Val::Str(s) | Val::StrNum(s) => str_to_num(s),
        }
    }

    fn truthy(&self) -> bool {
        match self {
            Val::Uninit => false,
            Val::Num(n) => *n != 0.0,
            Val::Str(s) => !s.is_empty(),
            Val::StrNum(s) => str_to_num(s) != 0.0,
        }
    }

    fn is_string(&self) -> bool {
        matches!(self, Val::Str(_))
    }
}

#[derive(Clone, Debug)]
enum Cell {
    Scalar(Val),
    /// An index into the interpreter's arrays, so that a function shares its caller's.
    Array(usize),
}

/// Formats a number as awk converts it to text (`fmt` is `CONVFMT` or `OFMT`).
fn num_to_str(n: f64, fmt: &[u8]) -> Vec<u8> {
    if n.is_nan() {
        return if n.is_sign_negative() {
            b"-nan".to_vec()
        } else {
            b"nan".to_vec()
        };
    }
    if n.is_infinite() {
        return if n < 0.0 {
            b"-inf".to_vec()
        } else {
            b"inf".to_vec()
        };
    }
    if n.fract() == 0.0 && n.abs() < 1e16 {
        return format!("{}", n as i64).into_bytes();
    }
    format_values(fmt, &[Val::Num(n)], 4096).unwrap_or_default()
}

/// C-style exponent form of `v` with `prec` decimals (`1.500000e+02`).
pub(super) fn fmt_exp(v: f64, prec: usize, upper: bool) -> String {
    let s = format!("{v:.prec$e}");
    let (mant, exp) = s.split_once('e').unwrap_or((&s, "0"));
    let exp: i64 = exp.parse().unwrap_or(0);
    let sign = if exp < 0 { '-' } else { '+' };
    let e = if upper { 'E' } else { 'e' };
    format!("{mant}{e}{sign}{:02}", exp.unsigned_abs())
}

fn strip_zeros(s: &str) -> String {
    if !s.contains('.') {
        return s.to_owned();
    }
    s.trim_end_matches('0').trim_end_matches('.').to_owned()
}

/// `%g` of `v`.
pub(super) fn fmt_general(v: f64, prec: usize, alt: bool, upper: bool) -> String {
    let p = prec.max(1);
    if v == 0.0 {
        let s = format!("{v:.prec$}", prec = p.saturating_sub(1));
        return if alt { s } else { strip_zeros(&s) };
    }
    let e = fmt_exp(v, p.saturating_sub(1), upper);
    let x: i64 = e
        .rsplit(['e', 'E'])
        .next()
        .and_then(|t| t.parse().ok())
        .unwrap_or(0);
    let p_i = i64::try_from(p).unwrap_or(i64::MAX);
    if x < -4 || x >= p_i {
        if alt {
            return e;
        }
        let (m, rest) = e.split_once(['e', 'E']).unwrap_or((&e, ""));
        let ec = if upper { 'E' } else { 'e' };
        return format!("{}{ec}{rest}", strip_zeros(m));
    }
    let decimals = usize::try_from(p_i.saturating_sub(1).saturating_sub(x)).unwrap_or(0);
    let s = format!("{v:.decimals$}");
    if alt { s } else { strip_zeros(&s) }
}

fn pad(body: String, sign: &str, width: usize, left: bool, zero: bool) -> String {
    let len = body.len().saturating_add(sign.len());
    if len >= width {
        return format!("{sign}{body}");
    }
    let fill = width - len;
    if left {
        format!("{sign}{body}{}", " ".repeat(fill))
    } else if zero {
        format!("{sign}{}{body}", "0".repeat(fill))
    } else {
        format!("{}{sign}{body}", " ".repeat(fill))
    }
}

/// Decimal places beyond which a double's expansion is all zeros.
const MAX_EXACT_DIGITS: usize = 1100;

/// `sprintf`. `max` bounds the result.
fn format_values(fmt: &[u8], args: &[Val], max: usize) -> Result<Vec<u8>, AwkError> {
    let convfmt = b"%.6g";
    let mut out: Vec<u8> = Vec::new();
    let mut args = args.iter();
    let mut i = 0usize;
    let cap = max.min(1 << 24);
    while let Some(&c) = fmt.get(i) {
        i += 1;
        if c != b'%' {
            out.push(c);
            continue;
        }
        if fmt.get(i) == Some(&b'%') {
            out.push(b'%');
            i += 1;
            continue;
        }
        let start = i.saturating_sub(1);
        let (mut left, mut plus, mut space, mut alt, mut zero) =
            (false, false, false, false, false);
        while let Some(&f) = fmt.get(i) {
            match f {
                b'-' => left = true,
                b'+' => plus = true,
                b' ' => space = true,
                b'#' => alt = true,
                b'0' => zero = true,
                _ => break,
            }
            i += 1;
        }
        let mut num_arg = |i: &mut usize| -> usize {
            if fmt.get(*i) == Some(&b'*') {
                *i += 1;
                let v = args.next().map_or(0.0, Val::num);
                return if v.is_finite() && v > 0.0 {
                    (v as usize).min(cap)
                } else {
                    0
                };
            }
            let mut n = 0usize;
            while let Some(d @ b'0'..=b'9') = fmt.get(*i) {
                n = n.saturating_mul(10).saturating_add(usize::from(d - b'0'));
                *i += 1;
            }
            n.min(cap)
        };
        let width = num_arg(&mut i);
        let prec = if fmt.get(i) == Some(&b'.') {
            i += 1;
            Some(num_arg(&mut i))
        } else {
            None
        };
        if width > cap || prec.is_some_and(|p| p > cap) {
            return Err(AwkError::Limit("format width"));
        }
        let Some(&conv) = fmt.get(i) else {
            out.extend_from_slice(fmt.get(start..).unwrap_or_default());
            break;
        };
        i += 1;
        let sign_of = |neg: bool| {
            if neg {
                "-"
            } else if plus {
                "+"
            } else if space {
                " "
            } else {
                ""
            }
        };
        let piece: String = match conv {
            b'd' | b'i' => {
                let v = args.next().map_or(0.0, Val::num);
                if !v.is_finite() {
                    pad(num_to_str_plain(v), "", width, left, false)
                } else {
                    let n = v.trunc();
                    let digits = format!("{}", n.abs() as u64);
                    let digits = match prec {
                        Some(0) if n == 0.0 => String::new(),
                        Some(p) if digits.len() < p => {
                            format!("{}{digits}", "0".repeat(p - digits.len()))
                        }
                        _ => digits,
                    };
                    pad(
                        digits,
                        sign_of(n < 0.0),
                        width,
                        left,
                        zero && prec.is_none(),
                    )
                }
            }
            b'o' | b'x' | b'X' | b'u' => {
                let v = args.next().map_or(0.0, Val::num);
                let n = if v.is_finite() {
                    v.trunc() as i64 as u64
                } else {
                    0
                };
                let mut digits = match conv {
                    b'o' => format!("{n:o}"),
                    b'x' => format!("{n:x}"),
                    b'X' => format!("{n:X}"),
                    _ => format!("{n}"),
                };
                if let Some(p) = prec
                    && digits.len() < p
                {
                    digits = format!("{}{digits}", "0".repeat(p - digits.len()));
                }
                let prefix = match conv {
                    b'o' if alt && !digits.starts_with('0') => "0",
                    b'x' if alt && n != 0 => "0x",
                    b'X' if alt && n != 0 => "0X",
                    _ => "",
                };
                pad(digits, prefix, width, left, zero && prec.is_none())
            }
            b'e' | b'E' | b'f' | b'F' | b'g' | b'G' => {
                let v = args.next().map_or(0.0, Val::num);
                let p = prec.unwrap_or(6);
                let upper = conv.is_ascii_uppercase();
                let body = if !v.is_finite() {
                    let t = num_to_str_plain(v.abs());
                    if upper { t.to_uppercase() } else { t }
                } else {
                    // A double has no non-zero decimal beyond ~1100 places: format that
                    // many exactly and pad, so a huge precision costs linear time.
                    let pe = p.min(MAX_EXACT_DIGITS);
                    let zeros = "0".repeat(p - pe);
                    match conv {
                        b'e' | b'E' => {
                            let mut t = fmt_exp(v.abs(), pe, upper);
                            if let Some(pos) = t.find(['e', 'E']) {
                                t.insert_str(pos, &zeros);
                            }
                            t
                        }
                        b'f' | b'F' => format!("{:.pe$}{zeros}", v.abs()),
                        _ => fmt_general(v.abs(), pe, alt, upper),
                    }
                };
                let neg = v.is_sign_negative() && !(v == 0.0 && !v.is_sign_negative());
                let neg = neg && !v.is_nan();
                pad(body, sign_of(neg), width, left, zero && v.is_finite())
            }
            b'c' => {
                let bytes: Vec<u8> = match args.next() {
                    Some(Val::Num(n)) => {
                        let code = if n.is_finite() && *n >= 0.0 {
                            *n as u32
                        } else {
                            0
                        };
                        if code < 256 {
                            vec![u8::try_from(code).unwrap_or(0)]
                        } else {
                            char::from_u32(code)
                                .map(|c| c.to_string().into_bytes())
                                .unwrap_or_default()
                        }
                    }
                    Some(v) => to_bytes(v, convfmt).into_iter().take(1).collect(),
                    None => Vec::new(),
                };
                let w = width.saturating_sub(bytes.len());
                let mut b = Vec::new();
                if !left {
                    b.extend(std::iter::repeat_n(b' ', w));
                }
                b.extend_from_slice(&bytes);
                if left {
                    b.extend(std::iter::repeat_n(b' ', w));
                }
                out.extend_from_slice(&b);
                if out.len() > cap {
                    return Err(AwkError::Limit("string size"));
                }
                continue;
            }
            b's' => {
                let mut bytes = args
                    .next()
                    .map(|v| to_bytes(v, convfmt))
                    .unwrap_or_default();
                if let Some(p) = prec {
                    bytes.truncate(p);
                }
                let w = width.saturating_sub(bytes.len());
                if !left {
                    out.extend(std::iter::repeat_n(b' ', w));
                }
                out.extend_from_slice(&bytes);
                if left {
                    out.extend(std::iter::repeat_n(b' ', w));
                }
                if out.len() > cap {
                    return Err(AwkError::Limit("string size"));
                }
                continue;
            }
            _ => {
                // Unknown conversion: copied as written.
                out.extend_from_slice(fmt.get(start..i).unwrap_or_default());
                continue;
            }
        };
        out.extend_from_slice(piece.as_bytes());
        if out.len() > cap {
            return Err(AwkError::Limit("string size"));
        }
    }
    Ok(out)
}

fn num_to_str_plain(v: f64) -> String {
    if v.is_nan() {
        "nan".into()
    } else if v.is_infinite() {
        if v < 0.0 { "-inf".into() } else { "inf".into() }
    } else {
        format!("{v}")
    }
}

fn to_bytes(v: &Val, convfmt: &[u8]) -> Vec<u8> {
    match v {
        Val::Uninit => Vec::new(),
        Val::Num(n) => num_to_str(*n, convfmt),
        Val::Str(s) | Val::StrNum(s) => s.clone(),
    }
}

// ---------------------------------------------------------------------------------------------
// Interpreter
// ---------------------------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Flow {
    Normal,
    Next,
    Exit,
    Break,
    Continue,
    Return,
    NextFile,
}

type RResult<T> = Result<T, AwkError>;

struct Interp<'p> {
    prog: &'p Program,
    lim: AwkLimits,
    steps: u64,
    out: Vec<u8>,
    vars: HashMap<String, Cell>,
    /// The parameters of the function running; they hide the variables of the same name.
    locals: HashMap<String, Cell>,
    arrays: Vec<IndexMap<Vec<u8>, Val>>,
    /// Arrays of functions that returned, to be used again.
    free_arrays: Vec<usize>,
    /// `next` or `exit` met inside a function: every statement above it ends there.
    unwind: Option<Flow>,
    /// What `return` gave.
    returned: Val,
    /// Operands not read yet, and the input being read.
    sources: VecDeque<AwkSource>,
    input: Option<(Vec<u8>, usize)>,
    /// Files `getline <` has open, with the position in each.
    streams: HashMap<Vec<u8>, (Vec<u8>, usize)>,
    /// What `cmd | getline` reads, by command.
    pipes: HashMap<Vec<u8>, (Vec<u8>, usize)>,
    /// Files and commands `print` has open, in the order opened.
    writers: IndexMap<(bool, Vec<u8>), (To, Vec<u8>)>,
    finished: Vec<AwkFile>,
    stderr: Vec<u8>,
    reader: &'p mut FileReader<'p>,
    runner: &'p mut CommandRunner<'p>,
    record: Vec<u8>,
    fields: Vec<Vec<u8>>,
    /// `$0` must be rebuilt from the fields (a field or `NF` was assigned).
    record_stale: bool,
    dyn_regex: HashMap<Vec<u8>, Regex>,
    range_on: Vec<bool>,
    seed: f64,
    rng: u64,
    depth: usize,
    status: i32,
    now: i64,
    ieee_division: bool,
    style: AwkStyle,
    in_end: bool,
    /// Bytes charged against `max_memory`.
    held: usize,
    /// Part of `held` for the fields of the current record.
    fields_bytes: usize,
}

/// Memory charged per variable, array element or field besides its bytes.
const ENTRY_COST: usize = 64;
/// Memory charged per field besides its bytes.
const FIELD_COST: usize = 24;

fn val_len(v: &Val) -> usize {
    match v {
        Val::Str(s) | Val::StrNum(s) => s.len(),
        _ => 0,
    }
}

fn fields_cost(fields: &[Vec<u8>]) -> usize {
    fields.iter().fold(0usize, |a, f| {
        a.saturating_add(f.len()).saturating_add(FIELD_COST)
    })
}

/// Files `getline <` may have open at once.
const MAX_STREAMS: usize = 16;

/// Reads the file `getline <` names; `None` when it cannot be read.
pub type FileReader<'a> = dyn FnMut(&str) -> Option<Vec<u8>> + 'a;

const SPECIALS: &[(&str, &[u8])] = &[
    ("FS", b" "),
    ("OFS", b" "),
    ("ORS", b"\n"),
    ("RS", b"\n"),
    ("SUBSEP", b"\x1c"),
    ("CONVFMT", b"%.6g"),
    ("OFMT", b"%.6g"),
    ("FILENAME", b""),
];

impl<'p> Interp<'p> {
    fn tick(&mut self) -> RResult<()> {
        self.steps = self.steps.saturating_add(1);
        if self.steps > self.lim.max_steps {
            return Err(AwkError::Limit("steps"));
        }
        Ok(())
    }

    /// Charges work proportional to bytes copied or scanned against the step budget.
    fn work(&mut self, bytes: usize) -> RResult<()> {
        self.steps = self
            .steps
            .saturating_add(u64::try_from(bytes / 512).unwrap_or(u64::MAX));
        if self.steps > self.lim.max_steps {
            return Err(AwkError::Limit("steps"));
        }
        Ok(())
    }

    /// Charges a match of `re` over `subject` bytes against the step budget: a large pattern
    /// costs in proportion to its size.
    fn matching(&mut self, re: &Regex, subject: usize) -> RResult<()> {
        let cost = crate::shell::text::match_cost(re.as_str(), subject) / 4;
        self.steps = self.steps.saturating_add(cost);
        if self.steps > self.lim.max_steps {
            return Err(AwkError::Limit("steps"));
        }
        Ok(())
    }

    /// Adjusts the memory held by `add - sub` bytes.
    fn charge(&mut self, add: usize, sub: usize) -> RResult<()> {
        self.held = self.held.saturating_sub(sub).saturating_add(add);
        if self.held > self.lim.max_memory {
            return Err(AwkError::Limit("memory"));
        }
        Ok(())
    }

    /// The variable `name` as seen from where the program is.
    fn cell(&self, name: &str) -> Option<&Cell> {
        self.locals.get(name).or_else(|| self.vars.get(name))
    }

    fn array(&self, id: usize) -> Option<&IndexMap<Vec<u8>, Val>> {
        self.arrays.get(id)
    }

    fn new_array(&mut self, map: IndexMap<Vec<u8>, Val>) -> RResult<usize> {
        if let Some(id) = self.free_arrays.pop()
            && let Some(slot) = self.arrays.get_mut(id)
        {
            *slot = map;
            return Ok(id);
        }
        if self.arrays.len() >= self.lim.max_array_entries {
            return Err(AwkError::Limit("variables"));
        }
        self.arrays.push(map);
        Ok(self.arrays.len() - 1)
    }

    fn free_array(&mut self, id: usize) {
        if let Some(a) = self.arrays.get_mut(id) {
            let freed = std::mem::take(a).iter().fold(0usize, |t, (k, v)| {
                t.saturating_add(k.len())
                    .saturating_add(val_len(v))
                    .saturating_add(ENTRY_COST)
            });
            self.held = self.held.saturating_sub(freed);
            self.free_arrays.push(id);
        }
    }

    fn scalar(&self, name: &str) -> Val {
        match self.cell(name) {
            Some(Cell::Scalar(v)) => v.clone(),
            _ => Val::Uninit,
        }
    }

    /// A special variable as text, charging the copy.
    fn str_var(&mut self, name: &str) -> RResult<Vec<u8>> {
        let v = match self.cell(name) {
            Some(Cell::Scalar(v)) => self.to_str(v),
            _ => Vec::new(),
        };
        self.work(v.len())?;
        Ok(v)
    }

    /// Text of a value (numbers through `CONVFMT`).
    fn to_str(&self, v: &Val) -> Vec<u8> {
        match v {
            Val::Num(n) => match self.cell("CONVFMT") {
                Some(Cell::Scalar(Val::Str(f) | Val::StrNum(f))) => num_to_str(*n, f),
                _ => num_to_str(*n, b"%.6g"),
            },
            other => to_bytes(other, b""),
        }
    }

    /// Text of a value for output (numbers through `OFMT`).
    fn to_out_str(&self, v: &Val) -> Vec<u8> {
        match v {
            Val::Num(n) => match self.cell("OFMT") {
                Some(Cell::Scalar(Val::Str(f) | Val::StrNum(f))) => num_to_str(*n, f),
                _ => num_to_str(*n, b"%.6g"),
            },
            other => to_bytes(other, b""),
        }
    }

    fn check_len(&self, s: &[u8]) -> RResult<()> {
        if s.len() > self.lim.max_string {
            return Err(AwkError::Limit("string size"));
        }
        Ok(())
    }

    fn set_scalar(&mut self, name: &str, v: Val) -> RResult<()> {
        if name == "NF" {
            return self.set_nf(v.num());
        }
        let add = val_len(&v);
        let cell = match self.locals.get_mut(name) {
            Some(c) => Some(c),
            None => self.vars.get_mut(name),
        };
        let old = match cell {
            Some(Cell::Array(_)) => {
                return Err(AwkError::Runtime(format!("{name} is an array")));
            }
            Some(Cell::Scalar(s)) => {
                let old = val_len(s);
                *s = v;
                old
            }
            None => {
                if self.vars.len() >= self.lim.max_array_entries {
                    return Err(AwkError::Limit("variables"));
                }
                self.vars.insert(name.to_owned(), Cell::Scalar(v));
                return self.charge(add.saturating_add(name.len()).saturating_add(ENTRY_COST), 0);
            }
        };
        self.charge(add, old)
    }

    fn array_mut(&mut self, name: &str) -> RResult<&mut IndexMap<Vec<u8>, Val>> {
        let id = match self.cell(name) {
            Some(Cell::Array(id)) => *id,
            None | Some(Cell::Scalar(Val::Uninit)) => {
                if self.cell(name).is_none() {
                    if self.vars.len() >= self.lim.max_array_entries {
                        return Err(AwkError::Limit("variables"));
                    }
                    self.charge(name.len().saturating_add(ENTRY_COST), 0)?;
                }
                let id = self.new_array(IndexMap::new())?;
                match self.locals.get_mut(name) {
                    Some(c) => *c = Cell::Array(id),
                    None => {
                        self.vars.insert(name.to_owned(), Cell::Array(id));
                    }
                }
                id
            }
            Some(Cell::Scalar(_)) => {
                return Err(AwkError::Runtime(format!("{name} is a scalar")));
            }
        };
        self.arrays
            .get_mut(id)
            .ok_or_else(|| AwkError::Runtime(format!("{name} is no array")))
    }

    // --- records and fields ------------------------------------------------------------

    fn nf(&self) -> usize {
        self.fields.len()
    }

    fn set_record(&mut self, rec: Vec<u8>) -> RResult<()> {
        self.check_len(&rec)?;
        self.work(rec.len())?;
        let fs = self.str_var("FS")?;
        let paragraph = self.str_var("RS")?.is_empty();
        let fields = self.split_with(&rec, &fs, paragraph)?;
        let new_fb = fields_cost(&fields);
        let old = self.record.len().saturating_add(self.fields_bytes);
        self.record = rec;
        self.record_stale = false;
        self.fields = fields;
        self.fields_bytes = new_fb;
        self.charge(self.record.len().saturating_add(new_fb), old)
    }

    /// Splits `s` by a field separator as awk does (`" "`: runs of blanks).
    fn split_with(&mut self, s: &[u8], fs: &[u8], paragraph: bool) -> RResult<Vec<Vec<u8>>> {
        let mut out: Vec<Vec<u8>> = Vec::new();
        if s.is_empty() {
            return Ok(out);
        }
        let push = |out: &mut Vec<Vec<u8>>, piece: &[u8], lim: &AwkLimits| -> RResult<()> {
            if out.len() >= lim.max_array_entries {
                return Err(AwkError::Limit("fields"));
            }
            out.push(piece.to_vec());
            Ok(())
        };
        if fs == b" " {
            for piece in s
                .split(|c| matches!(c, b' ' | b'\t' | b'\n'))
                .filter(|p| !p.is_empty())
            {
                push(&mut out, piece, &self.lim)?;
            }
        } else if fs.is_empty() {
            for b in s {
                push(&mut out, std::slice::from_ref(b), &self.lim)?;
            }
        } else if fs.len() == 1 && fs != b"\\" && !paragraph {
            for piece in s.split(|c| Some(c) == fs.first()) {
                push(&mut out, piece, &self.lim)?;
            }
        } else {
            let mut pat = if fs.len() == 1 {
                regex::escape(&String::from_utf8_lossy(fs))
            } else {
                String::from_utf8_lossy(fs).into_owned()
            };
            if paragraph {
                pat = format!("(?:{pat})|\n");
            }
            let re = self.regex_for(pat.as_bytes())?;
            self.matching(&re, s.len())?;
            let mut last = 0usize;
            for m in re.find_iter(s) {
                if m.end() == m.start() {
                    continue;
                }
                push(
                    &mut out,
                    s.get(last..m.start()).unwrap_or_default(),
                    &self.lim,
                )?;
                last = m.end();
            }
            push(&mut out, s.get(last..).unwrap_or_default(), &self.lim)?;
        }
        self.work(s.len().saturating_add(out.len().saturating_mul(32)))?;
        Ok(out)
    }

    /// `$0`, rebuilt from the fields with `OFS` when a field or `NF` was assigned.
    fn record(&mut self) -> RResult<Vec<u8>> {
        if self.record_stale {
            let ofs = self.str_var("OFS")?;
            let n = self.fields.len();
            let data = self
                .fields_bytes
                .saturating_sub(n.saturating_mul(FIELD_COST));
            let size = data.saturating_add(ofs.len().saturating_mul(n.saturating_sub(1)));
            if size > self.lim.max_string {
                return Err(AwkError::Limit("string size"));
            }
            let mut r = Vec::with_capacity(size);
            for (i, f) in self.fields.iter().enumerate() {
                if i > 0 {
                    r.extend_from_slice(&ofs);
                }
                r.extend_from_slice(f);
            }
            let old = self.record.len();
            self.record = r;
            self.record_stale = false;
            self.charge(size, old)?;
        }
        self.work(self.record.len())?;
        Ok(self.record.clone())
    }

    fn field_index(&self, v: &Val) -> RResult<usize> {
        let n = v.num();
        if n.is_nan() || n < 0.0 {
            return Err(AwkError::Runtime("negative field index".into()));
        }
        let i = n.trunc();
        if i > self.lim.max_array_entries as f64 {
            return Err(AwkError::Limit("fields"));
        }
        Ok(i as usize)
    }

    fn get_field(&mut self, i: usize) -> RResult<Val> {
        if i == 0 {
            return Ok(Val::input(self.record()?));
        }
        let f = match i.checked_sub(1).and_then(|k| self.fields.get(k)) {
            Some(f) => f.clone(),
            None => return Ok(Val::Uninit),
        };
        self.work(f.len())?;
        Ok(Val::input(f))
    }

    fn set_field(&mut self, i: usize, v: Vec<u8>) -> RResult<()> {
        self.check_len(&v)?;
        let Some(k) = i.checked_sub(1) else {
            return self.set_record(v);
        };
        if i > self.lim.max_array_entries {
            return Err(AwkError::Limit("fields"));
        }
        self.work(v.len())?;
        let mut add = v.len();
        if self.fields.len() < i {
            add = add.saturating_add((i - self.fields.len()).saturating_mul(FIELD_COST));
            self.fields.resize(i, Vec::new());
        }
        let mut sub = 0usize;
        if let Some(f) = self.fields.get_mut(k) {
            sub = f.len();
            *f = v;
        }
        self.fields_bytes = self.fields_bytes.saturating_sub(sub).saturating_add(add);
        self.record_stale = true;
        self.charge(add, sub)
    }

    fn set_nf(&mut self, n: f64) -> RResult<()> {
        if n.is_nan() || n < 0.0 {
            return Err(AwkError::Runtime("negative NF".into()));
        }
        if n > self.lim.max_array_entries as f64 {
            return Err(AwkError::Limit("fields"));
        }
        let n = n as usize;
        let (add, sub) = if n >= self.fields.len() {
            ((n - self.fields.len()).saturating_mul(FIELD_COST), 0)
        } else {
            (0, fields_cost(self.fields.get(n..).unwrap_or_default()))
        };
        self.fields.resize(n, Vec::new());
        self.fields_bytes = self.fields_bytes.saturating_sub(sub).saturating_add(add);
        self.record_stale = true;
        self.charge(add, sub)
    }

    // --- regular expressions --------------------------------------------------------------

    fn regex_for(&mut self, pat: &[u8]) -> RResult<Regex> {
        if let Some(r) = self.dyn_regex.get(pat) {
            return Ok(r.clone());
        }
        let text = String::from_utf8_lossy(pat);
        let Some(r) = compile_regex(&text) else {
            return Err(AwkError::Unsupported(format!("regex {text:?}")));
        };
        if self.dyn_regex.len() >= 16 {
            self.dyn_regex.clear();
        }
        self.dyn_regex.insert(pat.to_vec(), r.clone());
        self.steps = self.steps.saturating_add(16);
        Ok(r)
    }

    /// The regex an operand denotes: a literal, or a string used as a dynamic regex.
    fn regex_of(&mut self, e: &Expr) -> RResult<Regex> {
        if let Expr::Regex(i) = e {
            return self
                .prog
                .regexes
                .get(*i)
                .cloned()
                .ok_or_else(|| AwkError::Runtime("regex".into()));
        }
        let v = self.eval(e)?;
        let s = self.to_str(&v);
        self.work(s.len())?;
        self.regex_for(&s)
    }

    // --- lvalues ------------------------------------------------------------------------------

    fn subscript(&mut self, idx: &[Expr]) -> RResult<Vec<u8>> {
        let subsep = if idx.len() > 1 {
            self.str_var("SUBSEP")?
        } else {
            Vec::new()
        };
        let mut key = Vec::new();
        for (n, e) in idx.iter().enumerate() {
            if n > 0 {
                key.extend_from_slice(&subsep);
            }
            let v = self.eval(e)?;
            key.extend_from_slice(&self.to_str(&v));
            self.check_len(&key)?;
        }
        self.work(key.len())?;
        Ok(key)
    }

    fn get_lv(&mut self, lv: &LValue) -> RResult<Val> {
        match lv {
            LValue::Var(n) if n == "NF" => Ok(Val::Num(self.nf() as f64)),
            LValue::Var(n) => {
                let v = match self.cell(n) {
                    Some(Cell::Array(_)) => {
                        return Err(AwkError::Runtime(format!("{n} is an array")));
                    }
                    Some(Cell::Scalar(v)) => v.clone(),
                    None => Val::Uninit,
                };
                self.work(val_len(&v))?;
                Ok(v)
            }
            LValue::Field(e) => {
                let v = self.eval(e)?;
                let i = self.field_index(&v)?;
                self.get_field(i)
            }
            LValue::Index(n, idx) => {
                let key = self.subscript(idx)?;
                let max = self.lim.max_array_entries;
                let a = self.array_mut(n)?;
                if let Some(v) = a.get(&key) {
                    let v = v.clone();
                    self.work(val_len(&v))?;
                    return Ok(v);
                }
                // Referencing an element creates it.
                if a.len() >= max {
                    return Err(AwkError::Limit("array size"));
                }
                let klen = key.len();
                a.insert(key, Val::Uninit);
                self.charge(klen.saturating_add(ENTRY_COST), 0)?;
                Ok(Val::Uninit)
            }
        }
    }

    /// Where an assignment goes, with subscripts evaluated once.
    fn resolve_lv(&mut self, lv: &LValue) -> RResult<Place> {
        Ok(match lv {
            LValue::Var(n) => Place::Var(n.clone()),
            LValue::Field(e) => {
                let v = self.eval(e)?;
                Place::Field(self.field_index(&v)?)
            }
            LValue::Index(n, idx) => Place::Elem(n.clone(), self.subscript(idx)?),
        })
    }

    fn get_place(&mut self, p: &Place) -> RResult<Val> {
        match p {
            Place::Var(n) => self.get_lv(&LValue::Var(n.clone())),
            Place::Field(i) => self.get_field(*i),
            Place::Elem(n, k) => {
                let a = self.array_mut(n)?;
                let v = a.get(k).cloned().unwrap_or(Val::Uninit);
                self.work(val_len(&v))?;
                Ok(v)
            }
        }
    }

    fn set_place(&mut self, p: &Place, v: Val) -> RResult<()> {
        if let Val::Str(s) | Val::StrNum(s) = &v {
            self.check_len(s)?;
        }
        match p {
            Place::Var(n) => self.set_scalar(n, v),
            Place::Field(i) => {
                let b = self.to_str(&v);
                self.set_field(*i, b)
            }
            Place::Elem(n, k) => {
                let max = self.lim.max_array_entries;
                let add = val_len(&v);
                self.work(add)?;
                let a = self.array_mut(n)?;
                let (sub, new) = match a.get(k) {
                    Some(old) => (val_len(old), false),
                    None if a.len() >= max => return Err(AwkError::Limit("array size")),
                    None => (0, true),
                };
                a.insert(k.clone(), v);
                let add = if new {
                    add.saturating_add(k.len()).saturating_add(ENTRY_COST)
                } else {
                    add
                };
                self.charge(add, sub)
            }
        }
    }

    // --- expressions ------------------------------------------------------------------------

    fn eval(&mut self, e: &Expr) -> RResult<Val> {
        self.tick()?;
        self.depth = self.depth.saturating_add(1);
        if self.depth > tree_depth(self.lim.max_depth).saturating_add(8)
            || too_deep(self.lim.max_stack)
        {
            self.depth = self.depth.saturating_sub(1);
            return Err(AwkError::Limit("nesting"));
        }
        let r = self.eval_inner(e);
        self.depth = self.depth.saturating_sub(1);
        r
    }

    fn eval_inner(&mut self, e: &Expr) -> RResult<Val> {
        match e {
            Expr::Num(n) => Ok(Val::Num(*n)),
            Expr::Str(s) => {
                self.work(s.len())?;
                Ok(Val::Str(s.clone()))
            }
            Expr::Regex(_) => {
                let re = self.regex_of(e)?;
                let rec = self.record()?;
                self.matching(&re, rec.len())?;
                Ok(Val::Num(f64::from(u8::from(re.is_match(&rec)))))
            }
            Expr::Group(v) => match v.as_slice() {
                [one] => self.eval(one),
                _ => Err(AwkError::Unsupported("grouping list".into())),
            },
            Expr::Lv(lv) => self.get_lv(lv),
            Expr::Assign(lv, op, rhs) => {
                let place = self.resolve_lv(lv)?;
                let r = self.eval(rhs)?;
                let v = match op {
                    None => match r {
                        Val::Uninit => Val::Uninit,
                        other => other,
                    },
                    Some(op) => {
                        let cur = self.get_place(&place)?;
                        Val::Num(arith(*op, cur.num(), r.num(), self.ieee_division)?)
                    }
                };
                self.set_place(&place, v.clone())?;
                Ok(v)
            }
            Expr::Cond(c, a, b) => {
                if self.eval(c)?.truthy() {
                    self.eval(a)
                } else {
                    self.eval(b)
                }
            }
            Expr::And(a, b) => {
                let r = self.eval(a)?.truthy() && self.eval(b)?.truthy();
                Ok(Val::Num(f64::from(u8::from(r))))
            }
            Expr::Or(a, b) => {
                let r = self.eval(a)?.truthy() || self.eval(b)?.truthy();
                Ok(Val::Num(f64::from(u8::from(r))))
            }
            Expr::In(idx, arr) => {
                let key = self.subscript(idx)?;
                let r = match self.cell(arr) {
                    Some(Cell::Array(a)) => self.array(*a).is_some_and(|a| a.contains_key(&key)),
                    Some(Cell::Scalar(Val::Uninit)) | None => false,
                    Some(Cell::Scalar(_)) => {
                        return Err(AwkError::Runtime(format!("{arr} is a scalar")));
                    }
                };
                Ok(Val::Num(f64::from(u8::from(r))))
            }
            Expr::Match(neg, l, r) => {
                let lv = self.eval(l)?;
                let s = self.to_str(&lv);
                let re = self.regex_of(r)?;
                self.matching(&re, s.len())?;
                let m = re.is_match(&s) != *neg;
                Ok(Val::Num(f64::from(u8::from(m))))
            }
            Expr::Cmp(op, l, r) => {
                let a = self.eval(l)?;
                let b = self.eval(r)?;
                let ord = if a.is_string() || b.is_string() {
                    let (x, y) = (self.to_str(&a), self.to_str(&b));
                    self.work(x.len().saturating_add(y.len()))?;
                    x.cmp(&y)
                } else {
                    let (x, y) = (a.num(), b.num());
                    match x.partial_cmp(&y) {
                        Some(o) => o,
                        // NaN: only `!=` holds.
                        None => return Ok(Val::Num(f64::from(u8::from(*op == CmpOp::Ne)))),
                    }
                };
                use std::cmp::Ordering::*;
                let r = match op {
                    CmpOp::Lt => ord == Less,
                    CmpOp::Le => ord != Greater,
                    CmpOp::Gt => ord == Greater,
                    CmpOp::Ge => ord != Less,
                    CmpOp::Eq => ord == Equal,
                    CmpOp::Ne => ord != Equal,
                };
                Ok(Val::Num(f64::from(u8::from(r))))
            }
            Expr::Concat(a, b) => {
                let x = self.eval(a)?;
                let y = self.eval(b)?;
                let (mut s, t) = (self.to_str(&x), self.to_str(&y));
                if s.len().saturating_add(t.len()) > self.lim.max_string {
                    return Err(AwkError::Limit("string size"));
                }
                self.work(s.len().saturating_add(t.len()))?;
                s.extend_from_slice(&t);
                Ok(Val::Str(s))
            }
            Expr::Bin(op, a, b) => {
                let x = self.eval(a)?.num();
                let y = self.eval(b)?.num();
                Ok(Val::Num(arith(*op, x, y, self.ieee_division)?))
            }
            Expr::Neg(a) => Ok(Val::Num(-self.eval(a)?.num())),
            Expr::Plus(a) => Ok(Val::Num(self.eval(a)?.num())),
            Expr::Not(a) => Ok(Val::Num(f64::from(u8::from(!self.eval(a)?.truthy())))),
            Expr::Incr(lv, delta, prefix) => {
                let place = self.resolve_lv(lv)?;
                let old = self.get_place(&place)?.num();
                let new = old + delta;
                self.set_place(&place, Val::Num(new))?;
                Ok(Val::Num(if *prefix { new } else { old }))
            }
            Expr::Call(f, args) => self.call(*f, args),
            Expr::User(f, args) => self.call_user(*f, args),
            Expr::Getline(target, from) => self.getline(target.as_ref(), from.as_deref()),
            Expr::PipeGetline(command, target) => self.pipe_getline(command, target.as_ref()),
        }
    }

    /// Runs a user function: scalars are passed by value, arrays by reference, and a
    /// variable not used yet becomes an array of the caller's when the function makes it one.
    fn call_user(&mut self, index: usize, args: &[Expr]) -> RResult<Val> {
        let prog = self.prog;
        let Some(function) = prog.functions.get(index) else {
            return Err(AwkError::Runtime("no such function".into()));
        };
        if args.len() > function.params.len() {
            return Err(AwkError::Runtime("too many arguments".into()));
        }
        let mut frame = HashMap::new();
        // Parameters that borrow an array, and variables that may receive one.
        let mut borrowed = Vec::new();
        let mut untyped = Vec::new();
        for (i, p) in function.params.iter().enumerate() {
            let cell = match args.get(i) {
                Some(Expr::Lv(LValue::Var(n))) if n != "NF" => match self.cell(n) {
                    Some(Cell::Array(id)) => {
                        borrowed.push(p);
                        Cell::Array(*id)
                    }
                    Some(Cell::Scalar(Val::Uninit)) | None => {
                        untyped.push((p, n));
                        Cell::Scalar(Val::Uninit)
                    }
                    Some(Cell::Scalar(v)) => {
                        let v = v.clone();
                        self.work(val_len(&v))?;
                        Cell::Scalar(v)
                    }
                },
                Some(e) => Cell::Scalar(self.eval(e)?),
                None => Cell::Scalar(Val::Uninit),
            };
            let held = match &cell {
                Cell::Scalar(v) => val_len(v),
                Cell::Array(_) => 0,
            };
            self.charge(held.saturating_add(p.len()).saturating_add(ENTRY_COST), 0)?;
            frame.insert(p.clone(), cell);
        }
        let caller = std::mem::replace(&mut self.locals, frame);
        let flow = self.exec_block(&function.body);
        let mut frame = std::mem::replace(&mut self.locals, caller);
        let flow = flow?;
        for (p, n) in untyped {
            if let Some(Cell::Array(id)) = frame.get(p)
                && matches!(self.cell(n), None | Some(Cell::Scalar(Val::Uninit)))
            {
                let id = *id;
                match self.locals.get_mut(n) {
                    Some(c) => *c = Cell::Array(id),
                    None => {
                        if !self.vars.contains_key(n) {
                            self.charge(n.len().saturating_add(ENTRY_COST), 0)?;
                        }
                        self.vars.insert(n.clone(), Cell::Array(id));
                    }
                }
                frame.remove(p);
                self.held = self.held.saturating_sub(p.len().saturating_add(ENTRY_COST));
            }
        }
        for (p, cell) in frame {
            let held = match cell {
                Cell::Scalar(v) => val_len(&v),
                Cell::Array(id) => {
                    if !borrowed.contains(&&p) {
                        self.free_array(id);
                    }
                    0
                }
            };
            self.held = self
                .held
                .saturating_sub(held.saturating_add(p.len()).saturating_add(ENTRY_COST));
        }
        match flow {
            Flow::Next | Flow::NextFile | Flow::Exit => {
                self.unwind = Some(flow);
                Ok(Val::Uninit)
            }
            Flow::Return => Ok(std::mem::replace(&mut self.returned, Val::Uninit)),
            Flow::Normal | Flow::Break | Flow::Continue => Ok(Val::Uninit),
        }
    }

    /// The next record of the operands, applying the assignments between them.
    fn main_record(&mut self) -> RResult<Option<Vec<u8>>> {
        loop {
            self.tick()?;
            if let Some((data, mut pos)) = self.input.take() {
                if let Some(rec) = self.next_record(&data, &mut pos)? {
                    self.input = Some((data, pos));
                    return Ok(Some(rec));
                }
                continue;
            }
            match self.sources.pop_front() {
                None => return Ok(None),
                Some(AwkSource::Assign(k, v)) => self.set_scalar(&k, Val::input(v))?,
                Some(AwkSource::Unreadable { name, key }) => {
                    return Err(AwkError::Unreadable { name, key });
                }
                Some(AwkSource::Input { name, data }) => {
                    self.set_scalar(
                        "FILENAME",
                        Val::Str(name.map(String::into_bytes).unwrap_or_default()),
                    )?;
                    self.set_scalar("FNR", Val::Num(0.0))?;
                    self.input = Some((data, 0));
                }
            }
        }
    }

    /// The next record of the file `name`: `Err` in the inner result when it cannot be read.
    fn file_record(&mut self, name: Vec<u8>) -> RResult<Result<Option<Vec<u8>>, ()>> {
        if !self.streams.contains_key(&name) {
            if self.streams.len() >= MAX_STREAMS {
                return Err(AwkError::Limit("open files"));
            }
            let Some(data) = (self.reader)(&crate::shell::octets::decode(&name)) else {
                return Ok(Err(()));
            };
            self.work(data.len())?;
            self.charge(
                data.len()
                    .saturating_add(name.len())
                    .saturating_add(ENTRY_COST),
                0,
            )?;
            self.streams.insert(name.clone(), (data, 0));
        }
        let Some((data, mut pos)) = self.streams.remove(&name) else {
            return Ok(Err(()));
        };
        let rec = self.next_record(&data, &mut pos)?;
        self.streams.insert(name, (data, pos));
        Ok(Ok(rec))
    }

    /// Runs a command, or stops the program for the caller to run it.
    fn command(&mut self, line: &[u8], stdin: Option<Vec<u8>>) -> RResult<AwkResult> {
        let command = AwkCommand {
            line: line.to_vec(),
            stdin,
        };
        self.work(line.len().saturating_add(1 << 12))?;
        let Some(result) = (self.runner)(&command) else {
            return Err(AwkError::NeedCommand(command));
        };
        self.work(result.stdout.len().saturating_add(result.stderr.len()))?;
        if self.stderr.len().saturating_add(result.stderr.len()) <= self.lim.max_output {
            self.stderr.extend_from_slice(&result.stderr);
        }
        Ok(result)
    }

    fn pipe_getline(&mut self, command: &Expr, target: Option<&LValue>) -> RResult<Val> {
        let v = self.eval(command)?;
        let line = self.to_str(&v);
        if !self.pipes.contains_key(&line) {
            if self.pipes.len() >= MAX_STREAMS {
                return Err(AwkError::Limit("open files"));
            }
            let data = self.command(&line, None)?.stdout;
            self.charge(
                data.len()
                    .saturating_add(line.len())
                    .saturating_add(ENTRY_COST),
                0,
            )?;
            self.pipes.insert(line.clone(), (data, 0));
        }
        let Some((data, mut pos)) = self.pipes.remove(&line) else {
            return Ok(Val::Num(-1.0));
        };
        let rec = self.next_record(&data, &mut pos)?;
        self.pipes.insert(line, (data, pos));
        let Some(rec) = rec else {
            return Ok(Val::Num(0.0));
        };
        self.check_len(&rec)?;
        match target {
            None => self.set_record(rec)?,
            Some(lv) => {
                let place = self.resolve_lv(lv)?;
                self.set_place(&place, Val::input(rec))?;
                self.incr_var("NR")?;
            }
        }
        Ok(Val::Num(1.0))
    }

    /// `print` and `printf` to where the statement names.
    fn output(&mut self, redirect: Option<&Redirect>, data: &[u8]) -> RResult<()> {
        let Some(redirect) = redirect else {
            return self.emit(data);
        };
        let v = self.eval(&redirect.name)?;
        let name = self.to_str(&v);
        if redirect.to != To::Pipe {
            match name.as_slice() {
                b"/dev/stdout" | b"-" => return self.emit(data),
                b"/dev/stderr" => {
                    if self.stderr.len().saturating_add(data.len()) > self.lim.max_output {
                        return Err(AwkError::Limit("output size"));
                    }
                    self.stderr.extend_from_slice(data);
                    return Ok(());
                }
                b"/dev/null" => return Ok(()),
                _ => {}
            }
        }
        let key = (redirect.to == To::Pipe, name);
        if !self.writers.contains_key(&key) && self.writers.len() >= MAX_STREAMS {
            return Err(AwkError::Limit("open files"));
        }
        self.work(data.len())?;
        self.charge(data.len().saturating_add(ENTRY_COST), 0)?;
        let writer = self
            .writers
            .entry(key)
            .or_insert_with(|| (redirect.to, Vec::new()));
        writer.1.extend_from_slice(data);
        Ok(())
    }

    /// Closes the writer `name`: a pipe's command runs now.
    fn close_writer(&mut self, pipe: bool, name: &[u8]) -> RResult<Option<i32>> {
        let Some((to, data)) = self.writers.shift_remove(&(pipe, name.to_vec())) else {
            return Ok(None);
        };
        if pipe {
            let result = self.command(name, Some(data))?;
            self.emit(&result.stdout)?;
            return Ok(Some(result.status));
        }
        self.finished.push(AwkFile {
            name: name.to_vec(),
            data,
            append: to == To::Append,
        });
        Ok(Some(0))
    }

    fn close_all(&mut self) -> RResult<()> {
        let open: Vec<(bool, Vec<u8>)> = self.writers.keys().cloned().collect();
        for (pipe, name) in open {
            self.close_writer(pipe, &name)?;
        }
        Ok(())
    }

    /// Keeps what was printed to files when the program stops early.
    fn finish_files(&mut self) {
        for ((pipe, name), (to, data)) in std::mem::take(&mut self.writers) {
            if !pipe {
                self.finished.push(AwkFile {
                    name,
                    data,
                    append: to == To::Append,
                });
            }
        }
    }

    fn getline(&mut self, target: Option<&LValue>, from: Option<&Expr>) -> RResult<Val> {
        let rec = match from {
            Some(e) => {
                let v = self.eval(e)?;
                let name = self.to_str(&v);
                match self.file_record(name)? {
                    Ok(rec) => rec,
                    Err(()) => return Ok(Val::Num(-1.0)),
                }
            }
            None => {
                let rec = self.main_record()?;
                if rec.is_some() {
                    self.incr_var("NR")?;
                    self.incr_var("FNR")?;
                }
                rec
            }
        };
        let Some(rec) = rec else {
            return Ok(Val::Num(0.0));
        };
        self.check_len(&rec)?;
        match target {
            None => self.set_record(rec)?,
            Some(lv) => {
                let place = self.resolve_lv(lv)?;
                self.set_place(&place, Val::input(rec))?;
            }
        }
        Ok(Val::Num(1.0))
    }

    fn arg_num(&mut self, args: &[Expr], i: usize) -> RResult<Option<f64>> {
        match args.get(i) {
            Some(e) => Ok(Some(self.eval(e)?.num())),
            None => Ok(None),
        }
    }

    fn arg_str(&mut self, args: &[Expr], i: usize) -> RResult<Option<Vec<u8>>> {
        match args.get(i) {
            Some(e) => {
                let v = self.eval(e)?;
                Ok(Some(self.to_str(&v)))
            }
            None => Ok(None),
        }
    }

    fn call(&mut self, f: Builtin, args: &[Expr]) -> RResult<Val> {
        let arity = |min: usize, max: usize| -> RResult<()> {
            if args.len() < min || args.len() > max {
                return Err(AwkError::Unsupported("wrong number of arguments".into()));
            }
            Ok(())
        };
        match f {
            Builtin::Length => {
                arity(0, 1)?;
                if let Some(Expr::Lv(LValue::Var(n))) = args.first()
                    && let Some(Cell::Array(a)) = self.cell(n)
                    && let Some(a) = self.array(*a)
                {
                    return Ok(Val::Num(a.len() as f64));
                }
                let s = match self.arg_str(args, 0)? {
                    Some(s) => s,
                    None => self.record()?,
                };
                Ok(Val::Num(s.len() as f64))
            }
            Builtin::Substr => {
                arity(2, 3)?;
                let s = self.arg_str(args, 0)?.unwrap_or_default();
                let m = self.arg_num(args, 1)?.unwrap_or(0.0);
                let n = self.arg_num(args, 2)?;
                let (m, n) = match self.style {
                    AwkStyle::Posix => (m, n),
                    // Both take whole numbers by cutting the fraction off.
                    AwkStyle::Mawk if m.trunc() < 1.0 => (1.0, n.map(|n| n.trunc() - m.trunc())),
                    AwkStyle::Busybox if m.trunc() < 1.0 => (1.0, n.map(f64::trunc)),
                    AwkStyle::Mawk | AwkStyle::Busybox => (m.trunc(), n.map(f64::trunc)),
                };
                let r = substr(&s, m, n);
                self.work(r.len())?;
                Ok(Val::Str(r))
            }
            Builtin::Index => {
                arity(2, 2)?;
                let s = self.arg_str(args, 0)?.unwrap_or_default();
                let t = self.arg_str(args, 1)?.unwrap_or_default();
                // The naive search costs up to |s|·|t| comparisons: charge them first.
                self.work(s.len().saturating_mul(t.len().max(1)))?;
                let pos = if t.is_empty() {
                    0
                } else {
                    s.windows(t.len())
                        .position(|w| w == t.as_slice())
                        .map_or(0, |p| p + 1)
                };
                Ok(Val::Num(pos as f64))
            }
            Builtin::Split => {
                arity(2, 3)?;
                let s = self.arg_str(args, 0)?.unwrap_or_default();
                let Some(Expr::Lv(LValue::Var(arr))) = args.get(1) else {
                    return Err(AwkError::Unsupported("split needs an array".into()));
                };
                let pieces = match args.get(2) {
                    Some(Expr::Regex(_)) => {
                        let re = self.regex_of(args.get(2).unwrap_or(&Expr::Num(0.0)))?;
                        self.matching(&re, s.len())?;
                        let mut v = Vec::new();
                        if !s.is_empty() {
                            let mut last = 0usize;
                            for m in re.find_iter(&s) {
                                if m.start() == m.end() {
                                    continue;
                                }
                                v.push(s.get(last..m.start()).unwrap_or_default().to_vec());
                                last = m.end();
                                if v.len() >= self.lim.max_array_entries {
                                    return Err(AwkError::Limit("array size"));
                                }
                            }
                            v.push(s.get(last..).unwrap_or_default().to_vec());
                        }
                        v
                    }
                    Some(e) => {
                        let fv = self.eval(e)?;
                        let fs = self.to_str(&fv);
                        self.split_with(&s, &fs, false)?
                    }
                    None => {
                        let fs = self.str_var("FS")?;
                        self.split_with(&s, &fs, false)?
                    }
                };
                self.work(s.len())?;
                let n = pieces.len();
                let a = self.array_mut(arr)?;
                let freed = a.iter().fold(0usize, |t, (k, v)| {
                    t.saturating_add(k.len())
                        .saturating_add(val_len(v))
                        .saturating_add(ENTRY_COST)
                });
                a.clear();
                let mut added = 0usize;
                for (i, p) in pieces.into_iter().enumerate() {
                    let key = format!("{}", i.saturating_add(1)).into_bytes();
                    added = added
                        .saturating_add(key.len())
                        .saturating_add(p.len())
                        .saturating_add(ENTRY_COST);
                    a.insert(key, Val::input(p));
                }
                self.charge(added, freed)?;
                Ok(Val::Num(n as f64))
            }
            Builtin::Sub | Builtin::Gsub => {
                arity(2, 3)?;
                let re = self.regex_of(args.first().unwrap_or(&Expr::Num(0.0)))?;
                let repl = self.arg_str(args, 1)?.unwrap_or_default();
                let place = match args.get(2) {
                    None => Some(Place::Field(0)),
                    Some(Expr::Lv(lv)) => Some(self.resolve_lv(lv)?),
                    Some(_) => None,
                };
                let target = match (&place, args.get(2)) {
                    (Some(p), _) => {
                        let v = self.get_place(p)?;
                        self.to_str(&v)
                    }
                    (None, Some(e)) => {
                        let v = self.eval(e)?;
                        self.to_str(&v)
                    }
                    (None, None) => Vec::new(),
                };
                let global = f == Builtin::Gsub;
                self.work(target.len())?;
                self.matching(&re, target.len())?;
                let (result, count) = substitute(&re, &repl, &target, global, self.lim.max_string)?;
                self.work(result.len())?;
                self.steps = self.steps.saturating_add(count as u64);
                if count > 0
                    && let Some(p) = place
                {
                    self.set_place(&p, Val::Str(result))?;
                }
                Ok(Val::Num(count as f64))
            }
            Builtin::Match => {
                arity(2, 2)?;
                let s = self.arg_str(args, 0)?.unwrap_or_default();
                let re = self.regex_of(args.get(1).unwrap_or(&Expr::Num(0.0)))?;
                self.work(s.len())?;
                self.matching(&re, s.len())?;
                let (start, len) = match re.find(&s) {
                    Some(m) => ((m.start() + 1) as f64, (m.end() - m.start()) as f64),
                    None => (0.0, -1.0),
                };
                self.set_scalar("RSTART", Val::Num(start))?;
                self.set_scalar("RLENGTH", Val::Num(len))?;
                Ok(Val::Num(start))
            }
            Builtin::Sprintf => {
                if args.is_empty() {
                    return Err(AwkError::Unsupported("sprintf without format".into()));
                }
                let fmt = self.arg_str(args, 0)?.unwrap_or_default();
                let mut vals = Vec::new();
                for a in args.get(1..).unwrap_or_default() {
                    vals.push(self.eval(a)?);
                }
                let s = format_values(&fmt, &vals, self.lim.max_string)?;
                self.work(s.len().saturating_add(fmt.len()))?;
                Ok(Val::Str(s))
            }
            Builtin::Sin
            | Builtin::Cos
            | Builtin::Exp
            | Builtin::Log
            | Builtin::Sqrt
            | Builtin::Int => {
                arity(1, 1)?;
                let x = self.arg_num(args, 0)?.unwrap_or(0.0);
                Ok(Val::Num(match f {
                    Builtin::Sin => x.sin(),
                    Builtin::Cos => x.cos(),
                    Builtin::Exp => x.exp(),
                    Builtin::Log => x.ln(),
                    Builtin::Sqrt => x.sqrt(),
                    _ => x.trunc(),
                }))
            }
            Builtin::Atan2 => {
                arity(2, 2)?;
                let y = self.arg_num(args, 0)?.unwrap_or(0.0);
                let x = self.arg_num(args, 1)?.unwrap_or(0.0);
                Ok(Val::Num(y.atan2(x)))
            }
            Builtin::Rand => {
                arity(0, 0)?;
                // A fixed linear congruential sequence from the seed (deterministic, as
                // awk's default seed is).
                self.rng = self
                    .rng
                    .wrapping_mul(6_364_136_223_846_793_005)
                    .wrapping_add(1_442_695_040_888_963_407);
                Ok(Val::Num((self.rng >> 11) as f64 / (1u64 << 53) as f64))
            }
            Builtin::Srand => {
                arity(0, 1)?;
                let new = match self.arg_num(args, 0)? {
                    Some(x) => x,
                    None => self.now as f64,
                };
                let prev = std::mem::replace(&mut self.seed, new);
                self.rng = new.to_bits();
                Ok(Val::Num(prev))
            }
            Builtin::Tolower | Builtin::Toupper => {
                arity(1, 1)?;
                let mut s = self.arg_str(args, 0)?.unwrap_or_default();
                self.work(s.len())?;
                if f == Builtin::Tolower {
                    s.make_ascii_lowercase();
                } else {
                    s.make_ascii_uppercase();
                }
                Ok(Val::Str(s))
            }
            Builtin::Close => {
                arity(1, 1)?;
                let name = self.arg_str(args, 0)?.unwrap_or_default();
                if let Some(status) = self.close_writer(true, &name)? {
                    return Ok(Val::Num(f64::from(status)));
                }
                if self.close_writer(false, &name)?.is_some() {
                    return Ok(Val::Num(0.0));
                }
                if self.pipes.remove(&name).is_some() {
                    return Ok(Val::Num(0.0));
                }
                Ok(Val::Num(match self.streams.remove(&name) {
                    Some((data, _)) => {
                        let freed = data
                            .len()
                            .saturating_add(name.len())
                            .saturating_add(ENTRY_COST);
                        self.held = self.held.saturating_sub(freed);
                        0.0
                    }
                    None => -1.0,
                }))
            }
            Builtin::Fflush => {
                arity(0, 1)?;
                for a in args {
                    self.eval(a)?;
                }
                Ok(Val::Num(0.0))
            }
            Builtin::System => {
                arity(1, 1)?;
                let line = self.arg_str(args, 0)?.unwrap_or_default();
                let result = self.command(&line, None)?;
                self.emit(&result.stdout)?;
                Ok(Val::Num(f64::from(result.status)))
            }
        }
    }

    // --- statements -------------------------------------------------------------------------

    fn emit(&mut self, b: &[u8]) -> RResult<()> {
        if self.unwind.is_some() {
            return Ok(());
        }
        self.work(b.len())?;
        if self.out.len().saturating_add(b.len()) > self.lim.max_output {
            let room = self.lim.max_output.saturating_sub(self.out.len());
            self.out
                .extend_from_slice(b.get(..room).unwrap_or_default());
            return Err(AwkError::Limit("output size"));
        }
        self.out.extend_from_slice(b);
        Ok(())
    }

    fn exec_block(&mut self, stmts: &[Stmt]) -> RResult<Flow> {
        for s in stmts {
            let f = self.exec(s)?;
            if f != Flow::Normal {
                return Ok(f);
            }
        }
        Ok(Flow::Normal)
    }

    fn exec(&mut self, s: &Stmt) -> RResult<Flow> {
        self.tick()?;
        self.depth = self.depth.saturating_add(1);
        if self.depth > tree_depth(self.lim.max_depth).saturating_add(8)
            || too_deep(self.lim.max_stack)
        {
            self.depth = self.depth.saturating_sub(1);
            return Err(AwkError::Limit("nesting"));
        }
        let r = self.exec_inner(s);
        self.depth = self.depth.saturating_sub(1);
        Ok(self.unwind.unwrap_or(r?))
    }

    fn exec_inner(&mut self, s: &Stmt) -> RResult<Flow> {
        match s {
            Stmt::Expr(e) => {
                self.eval(e)?;
                Ok(Flow::Normal)
            }
            Stmt::Print(args, redirect) => {
                let mut line = Vec::new();
                if args.is_empty() {
                    line = self.record()?;
                } else {
                    let ofs = self.str_var("OFS")?;
                    for (i, a) in args.iter().enumerate() {
                        if i > 0 {
                            line.extend_from_slice(&ofs);
                        }
                        let v = self.eval(a)?;
                        let b = self.to_out_str(&v);
                        line.extend_from_slice(&b);
                        self.check_len(&line)?;
                    }
                }
                line.extend_from_slice(&self.str_var("ORS")?);
                self.output(redirect.as_deref(), &line)?;
                Ok(Flow::Normal)
            }
            Stmt::Printf(args, redirect) => {
                let mut vals = Vec::new();
                for a in args {
                    vals.push(self.eval(a)?);
                }
                let fmt = vals.first().map(|v| self.to_str(v)).unwrap_or_default();
                let s =
                    format_values(&fmt, vals.get(1..).unwrap_or_default(), self.lim.max_string)?;
                self.work(s.len().saturating_add(fmt.len()))?;
                self.output(redirect.as_deref(), &s)?;
                Ok(Flow::Normal)
            }
            Stmt::If(c, a, b) => {
                if self.eval(c)?.truthy() {
                    self.exec(a)
                } else if let Some(b) = b {
                    self.exec(b)
                } else {
                    Ok(Flow::Normal)
                }
            }
            Stmt::While(c, body) => {
                while self.eval(c)?.truthy() {
                    match self.exec(body)? {
                        Flow::Break => break,
                        Flow::Normal | Flow::Continue => {}
                        other => return Ok(other),
                    }
                }
                Ok(Flow::Normal)
            }
            Stmt::Do(body, c) => {
                loop {
                    match self.exec(body)? {
                        Flow::Break => break,
                        Flow::Normal | Flow::Continue => {}
                        other => return Ok(other),
                    }
                    if !self.eval(c)?.truthy() {
                        break;
                    }
                }
                Ok(Flow::Normal)
            }
            Stmt::For(init, cond, incr, body) => {
                if let Some(i) = init {
                    self.exec(i)?;
                }
                loop {
                    if let Some(c) = cond
                        && !self.eval(c)?.truthy()
                    {
                        break;
                    }
                    match self.exec(body)? {
                        Flow::Break => break,
                        Flow::Normal | Flow::Continue => {}
                        other => return Ok(other),
                    }
                    if let Some(i) = incr {
                        self.exec(i)?;
                    }
                }
                Ok(Flow::Normal)
            }
            Stmt::ForIn(var, arr, body) => {
                let keys: Vec<Vec<u8>> = match self.cell(arr) {
                    Some(Cell::Array(a)) => self
                        .array(*a)
                        .map(|a| a.keys().cloned().collect())
                        .unwrap_or_default(),
                    Some(Cell::Scalar(Val::Uninit)) | None => Vec::new(),
                    Some(Cell::Scalar(_)) => {
                        return Err(AwkError::Runtime(format!("{arr} is a scalar")));
                    }
                };
                for k in keys {
                    self.set_scalar(var, Val::input(k))?;
                    match self.exec(body)? {
                        Flow::Break => break,
                        Flow::Normal | Flow::Continue => {}
                        other => return Ok(other),
                    }
                }
                Ok(Flow::Normal)
            }
            Stmt::Block(v) => self.exec_block(v),
            Stmt::Next => {
                if self.in_end {
                    return Err(AwkError::Unsupported("next in END".into()));
                }
                Ok(Flow::Next)
            }
            Stmt::NextFile => {
                if self.in_end {
                    return Err(AwkError::Unsupported("nextfile in END".into()));
                }
                Ok(Flow::NextFile)
            }
            Stmt::Return(e) => {
                self.returned = match e {
                    Some(e) => self.eval(e)?,
                    None => Val::Uninit,
                };
                Ok(Flow::Return)
            }
            Stmt::Exit(e) => {
                if let Some(e) = e {
                    let n = self.eval(e)?.num();
                    // The status a process leaves is its low byte.
                    let whole = if n.is_finite() { n } else { 0.0 };
                    self.status = match self.style {
                        AwkStyle::Busybox if whole.abs() > f64::from(i32::MAX) => 0,
                        _ => i32::from(whole as i32 as u8),
                    };
                }
                Ok(Flow::Exit)
            }
            Stmt::Break => Ok(Flow::Break),
            Stmt::Continue => Ok(Flow::Continue),
            Stmt::Delete(arr, idx) => {
                let key = match idx {
                    Some(idx) => Some(self.subscript(idx)?),
                    None => None,
                };
                let a = self.array_mut(arr)?;
                let entry = |k: &[u8], v: &Val| {
                    k.len()
                        .saturating_add(val_len(v))
                        .saturating_add(ENTRY_COST)
                };
                let freed = match key {
                    Some(k) => a.shift_remove(&k).map_or(0, |v| entry(&k, &v)),
                    None => {
                        let t = a
                            .iter()
                            .fold(0usize, |t, (k, v)| t.saturating_add(entry(k, v)));
                        a.clear();
                        t
                    }
                };
                self.charge(0, freed)?;
                Ok(Flow::Normal)
            }
        }
    }

    /// Runs the rules of one kind; for main rules, against the current record.
    fn run_rules(&mut self, main: bool, end: bool) -> RResult<Flow> {
        let prog = self.prog;
        for (i, rule) in prog.rules.iter().enumerate() {
            let selected = match (&rule.pattern, main, end) {
                (Pattern::Begin, false, false) => true,
                (Pattern::End, false, true) => true,
                (Pattern::All, true, _) => true,
                (Pattern::Expr(e), true, _) => self.eval(e)?.truthy(),
                (Pattern::Range(a, b), true, _) => {
                    let on = self.range_on.get(i).copied().unwrap_or(false);
                    if on {
                        if self.eval(b)?.truthy()
                            && let Some(r) = self.range_on.get_mut(i)
                        {
                            *r = false;
                        }
                        true
                    } else if self.eval(a)?.truthy() {
                        let ends = self.eval(b)?.truthy();
                        if !ends && let Some(r) = self.range_on.get_mut(i) {
                            *r = true;
                        }
                        true
                    } else {
                        false
                    }
                }
                _ => false,
            };
            // A function in the pattern may have said `next` or `exit`.
            if let Some(flow) = self.unwind.take() {
                return Ok(flow);
            }
            if !selected {
                continue;
            }
            let flow = match &rule.action {
                Some(stmts) => self.exec_block(stmts)?,
                None => {
                    let mut line = self.record()?;
                    line.extend_from_slice(&self.str_var("ORS")?);
                    self.emit(&line)?;
                    Flow::Normal
                }
            };
            // `break`/`continue` outside a loop end the action.
            if let flow @ (Flow::Next | Flow::NextFile | Flow::Exit) =
                self.unwind.take().unwrap_or(flow)
            {
                return Ok(flow);
            }
        }
        Ok(Flow::Normal)
    }

    /// The next record of `data` from `pos` under the current `RS`.
    fn next_record(&mut self, data: &[u8], pos: &mut usize) -> RResult<Option<Vec<u8>>> {
        let rs = self.str_var("RS")?;
        let rest = data.get(*pos..).unwrap_or_default();
        if rest.is_empty() {
            return Ok(None);
        }
        if rs.is_empty() {
            // Paragraph mode: records separated by blank lines.
            let skip = rest.iter().take_while(|c| **c == b'\n').count();
            let body = rest.get(skip..).unwrap_or_default();
            if body.is_empty() {
                *pos = data.len();
                return Ok(None);
            }
            let end = body.windows(2).position(|w| w == b"\n\n");
            return Ok(Some(match end {
                Some(e) => {
                    let after = body.get(e..).unwrap_or_default();
                    let nl = after.iter().take_while(|c| **c == b'\n').count();
                    *pos = pos
                        .saturating_add(skip)
                        .saturating_add(e)
                        .saturating_add(nl);
                    body.get(..e).unwrap_or_default().to_vec()
                }
                None => {
                    *pos = data.len();
                    let mut b = body.to_vec();
                    while b.last() == Some(&b'\n') {
                        b.pop();
                    }
                    b
                }
            }));
        }
        if rs.len() == 1 {
            let sep = rs.first().copied().unwrap_or(b'\n');
            return Ok(Some(match rest.iter().position(|c| *c == sep) {
                Some(e) => {
                    *pos = pos.saturating_add(e).saturating_add(1);
                    rest.get(..e).unwrap_or_default().to_vec()
                }
                None => {
                    *pos = data.len();
                    rest.to_vec()
                }
            }));
        }
        let re = self.regex_for(&rs)?;
        Ok(Some(match re.find(rest) {
            Some(m) if m.end() > m.start() => {
                *pos = pos.saturating_add(m.end());
                rest.get(..m.start()).unwrap_or_default().to_vec()
            }
            _ => {
                *pos = data.len();
                rest.to_vec()
            }
        }))
    }

    fn incr_var(&mut self, name: &str) -> RResult<()> {
        let n = self.scalar(name).num() + 1.0;
        self.set_scalar(name, Val::Num(n))
    }
}

/// Where an assignment goes.
#[derive(Clone, Debug)]
enum Place {
    Var(String),
    Field(usize),
    Elem(String, Vec<u8>),
}

fn arith(op: BinOp, x: f64, y: f64, ieee: bool) -> RResult<f64> {
    Ok(match op {
        BinOp::Add => x + y,
        BinOp::Sub => x - y,
        BinOp::Mul => x * y,
        BinOp::Div => {
            if y == 0.0 && !ieee {
                return Err(AwkError::DivisionByZero);
            }
            x / y
        }
        BinOp::Mod => {
            if y == 0.0 && !ieee {
                return Err(AwkError::DivisionByZero);
            }
            x % y
        }
        BinOp::Pow => x.powf(y),
    })
}

/// `substr(s, m, n)` with awk's rounding and clamping.
fn substr(s: &[u8], m: f64, n: Option<f64>) -> Vec<u8> {
    if m.is_nan() || n.is_some_and(f64::is_nan) {
        return Vec::new();
    }
    let len = s.len() as f64;
    let start = m.round();
    let end = match n {
        Some(n) => start + n.round(),
        None => f64::INFINITY,
    };
    let start = start.max(1.0);
    let end = end.min(len + 1.0);
    if end <= start {
        return Vec::new();
    }
    let a = (start as usize).saturating_sub(1);
    let b = (end as usize).saturating_sub(1);
    s.get(a..b.min(s.len())).unwrap_or_default().to_vec()
}

/// `sub`/`gsub` over `target`: the result and the number of replacements. In `repl`, `&` is
/// the match and `\&` a literal `&`.
fn substitute(
    re: &Regex,
    repl: &[u8],
    target: &[u8],
    global: bool,
    max: usize,
) -> RResult<(Vec<u8>, usize)> {
    let mut out = Vec::new();
    let mut last = 0usize;
    let mut count = 0usize;
    for m in re.find_iter(target) {
        out.extend_from_slice(target.get(last..m.start()).unwrap_or_default());
        let mut i = 0usize;
        while let Some(&c) = repl.get(i) {
            match c {
                b'\\' if matches!(repl.get(i + 1), Some(b'&' | b'\\')) => {
                    out.push(repl.get(i + 1).copied().unwrap_or(b'\\'));
                    i += 2;
                }
                b'&' => {
                    out.extend_from_slice(m.as_bytes());
                    i += 1;
                }
                _ => {
                    out.push(c);
                    i += 1;
                }
            }
        }
        last = m.end();
        count += 1;
        if out.len() > max {
            return Err(AwkError::Limit("string size"));
        }
        if !global {
            break;
        }
    }
    out.extend_from_slice(target.get(last..).unwrap_or_default());
    if out.len() > max {
        return Err(AwkError::Limit("string size"));
    }
    Ok((out, count))
}

/// Whether an operand is a `var=value` assignment rather than a file.
pub fn is_assignment(arg: &str) -> Option<(String, Vec<u8>)> {
    let (name, value) = arg.split_once('=')?;
    let mut chars = name.chars();
    let first = chars.next()?;
    if !(first.is_ascii_alphabetic() || first == '_')
        || !chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
    {
        return None;
    }
    Some((name.to_owned(), unescape(value.as_bytes())))
}

/// Runs `prog` over `sources`; `getline < file` finds no file.
pub fn run(prog: &Program, sources: Vec<AwkSource>, env: &AwkEnv, lim: AwkLimits) -> AwkRun {
    run_with_reader(prog, sources, env, lim, &mut |_| None)
}

/// Runs `prog` over `sources`, reading the files `getline <` names through `reader`. A
/// program that needs a command stops with [`AwkError::NeedCommand`].
pub fn run_with_reader<'p>(
    prog: &'p Program,
    sources: Vec<AwkSource>,
    env: &AwkEnv,
    lim: AwkLimits,
    reader: &'p mut FileReader<'p>,
) -> AwkRun {
    // Nothing is ever run.
    let none: &'p mut CommandRunner<'p> = Box::leak(Box::new(|_: &AwkCommand| None));
    run_with(prog, sources, env, lim, reader, none)
}

/// [`run_with_reader`] with the results of commands.
pub fn run_with<'p>(
    prog: &'p Program,
    sources: Vec<AwkSource>,
    env: &AwkEnv,
    lim: AwkLimits,
    reader: &'p mut FileReader<'p>,
    runner: &'p mut CommandRunner<'p>,
) -> AwkRun {
    let mut it = Interp {
        prog,
        lim,
        steps: 0,
        out: Vec::new(),
        vars: HashMap::new(),
        locals: HashMap::new(),
        arrays: Vec::new(),
        free_arrays: Vec::new(),
        unwind: None,
        returned: Val::Uninit,
        sources: VecDeque::from(sources),
        input: None,
        streams: HashMap::new(),
        pipes: HashMap::new(),
        writers: IndexMap::new(),
        finished: Vec::new(),
        stderr: Vec::new(),
        reader,
        runner,
        record: Vec::new(),
        fields: Vec::new(),
        record_stale: false,
        dyn_regex: HashMap::new(),
        range_on: vec![false; prog.rules.len()],
        seed: 0.0,
        rng: 0,
        depth: 0,
        status: 0,
        now: env.now,
        ieee_division: env.ieee_division,
        style: env.style,
        in_end: false,
        held: 0,
        fields_bytes: 0,
    };
    let mut error = run_inner(&mut it, env).err();
    // What is still open is closed, pipes first run.
    if error.is_none() {
        error = it.close_all().err();
    } else {
        it.finish_files();
    }
    AwkRun {
        stdout: it.out,
        status: it.status,
        steps: it.steps,
        error,
        stderr: it.stderr,
        files: it.finished,
    }
}

fn run_inner(it: &mut Interp<'_>, env: &AwkEnv) -> RResult<()> {
    for (k, v) in SPECIALS {
        it.vars
            .insert((*k).to_owned(), Cell::Scalar(Val::Str(v.to_vec())));
    }
    for k in ["NR", "FNR", "RSTART"] {
        it.vars.insert(k.to_owned(), Cell::Scalar(Val::Num(0.0)));
    }
    it.vars
        .insert("RLENGTH".into(), Cell::Scalar(Val::Num(-1.0)));
    let mut environ = IndexMap::new();
    let mut held = 0usize;
    for (k, v) in env.environ.iter().take(it.lim.max_array_entries) {
        held = held
            .saturating_add(k.len())
            .saturating_add(v.len())
            .saturating_add(ENTRY_COST);
        environ.insert(k.clone().into_bytes(), Val::input(v.clone().into_bytes()));
    }
    let environ = it.new_array(environ)?;
    it.vars.insert("ENVIRON".into(), Cell::Array(environ));
    let mut argv = IndexMap::new();
    for (i, a) in env.argv.iter().take(it.lim.max_array_entries).enumerate() {
        held = held.saturating_add(a.len()).saturating_add(ENTRY_COST);
        argv.insert(
            format!("{i}").into_bytes(),
            Val::input(a.clone().into_bytes()),
        );
    }
    it.charge(held, 0)?;
    it.vars
        .insert("ARGC".into(), Cell::Scalar(Val::Num(argv.len() as f64)));
    let argv = it.new_array(argv)?;
    it.vars.insert("ARGV".into(), Cell::Array(argv));
    if let Some(fs) = &env.field_sep {
        // `-Ft` means a tab (POSIX).
        let fs = if fs.as_slice() == b"t" {
            b"\t".to_vec()
        } else {
            unescape(fs)
        };
        it.set_scalar("FS", Val::Str(fs))?;
    }
    for (k, v) in &env.assigns {
        it.set_scalar(k, Val::input(v.clone()))?;
    }
    let has_main = it
        .prog
        .rules
        .iter()
        .any(|r| !matches!(r.pattern, Pattern::Begin | Pattern::End));
    let has_end = it
        .prog
        .rules
        .iter()
        .any(|r| matches!(r.pattern, Pattern::End));
    let exited = it.run_rules(false, false)? == Flow::Exit;
    if !exited && (has_main || has_end) {
        while let Some(rec) = it.main_record()? {
            it.check_len(&rec)?;
            it.incr_var("NR")?;
            it.incr_var("FNR")?;
            it.set_record(rec)?;
            if has_main {
                match it.run_rules(true, false)? {
                    Flow::Exit => break,
                    Flow::NextFile => it.input = None,
                    _ => {}
                }
            }
        }
    }
    it.in_end = true;
    it.run_rules(false, true)?;
    Ok(())
}
