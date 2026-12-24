//! The Lua 5.1 parser: the grammar of `lparser.c`, with its refusals in the order it gives
//! them, building the tree the evaluator walks.

use std::rc::Rc;

use super::lex::{Lexer, Tok};

/// `LUAI_MAXCCALLS`: the deepest nesting of blocks and expressions the parser takes.
const MAX_LEVELS: u32 = 200;
/// `LUAI_MAXVARS`: the most local variables of a function that are in scope.
const MAX_LOCALS: usize = 200;
/// Deepest expression the evaluator walks; a deeper one is not run.
const MAX_HEIGHT: u16 = 200;

/// Why a script does not compile.
#[derive(Clone, Debug, PartialEq)]
pub(crate) enum Kind {
    Expected(&'static str),
    /// `what` closing `who`, opened at `line`.
    ExpectedToClose {
        what: &'static str,
        who: &'static str,
        line: u32,
    },
    UnexpectedSymbol,
    Syntax,
    NameOrDots,
    Ambiguous,
    Arguments,
    NoLoop,
    Vararg,
    EqualsOrIn,
    Levels,
    /// More locals than a function takes; `line` is where the function starts, 0 the script.
    Locals {
        line: u32,
    },
    UnfinishedString,
    UnfinishedLongString,
    UnfinishedLongComment,
    MalformedNumber,
    EscapeTooLarge,
    LongDelimiter,
}

/// A refused script.
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct Fault {
    pub line: u32,
    pub kind: Kind,
    /// The token the message is about, when it names one.
    pub near: Option<Vec<u8>>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Binary {
    Add,
    Sub,
    Mul,
    Div,
    Mod,
    Pow,
    Concat,
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
    And,
    Or,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Unary {
    Not,
    Neg,
    Len,
}

pub(super) type Name = Rc<[u8]>;

#[derive(Debug)]
pub(super) enum Expr {
    Nil,
    True,
    False,
    Vararg,
    Num(f64),
    Str(Rc<[u8]>),
    Name(Name),
    Index(Box<Node>, Box<Node>),
    Call(Box<Node>, Vec<Node>),
    Method(Box<Node>, Name, Vec<Node>),
    Function(Rc<Body>),
    Table(Vec<Field>),
    Binary(Binary, Box<Node>, Box<Node>),
    Unary(Unary, Box<Node>),
    /// In parentheses: one value.
    Paren(Box<Node>),
}

#[derive(Debug)]
pub(super) struct Node {
    pub e: Expr,
    pub line: u32,
    height: u16,
}

#[derive(Debug)]
pub(super) enum Field {
    Item(Node),
    Keyed(Node, Node),
}

#[derive(Debug)]
pub(super) enum Stat {
    Local(Vec<Name>, Vec<Node>),
    Assign(Vec<Node>, Vec<Node>),
    Call(Node),
    Do(Block),
    While(Node, Block),
    Repeat(Block, Node),
    If(Vec<(Node, Block)>, Option<Block>),
    Numeric(Box<Numeric>),
    Generic(Box<Generic>),
    LocalFunction(Name, Rc<Body>),
    Function(Node, Rc<Body>),
    Return(Vec<Node>),
    Break,
}

/// `for var = start, stop, step do`.
#[derive(Debug)]
pub(super) struct Numeric {
    pub var: Name,
    pub start: Node,
    pub stop: Node,
    pub step: Option<Node>,
    pub body: Block,
}

/// `for vars in exprs do`.
#[derive(Debug)]
pub(super) struct Generic {
    pub vars: Vec<Name>,
    pub exprs: Vec<Node>,
    pub body: Block,
}

#[derive(Debug, Default)]
pub(super) struct Block(pub Vec<(u32, Stat)>);

#[derive(Debug)]
pub(super) struct Body {
    pub params: Vec<Name>,
    pub vararg: bool,
    pub block: Block,
}

/// A compiled script.
#[derive(Debug)]
pub(crate) struct Chunk {
    pub(super) block: Block,
    /// Some expression is deeper than the evaluator walks.
    pub(super) too_deep: bool,
}

/// Boxed, so that the frames of the recursion stay small.
type Parsed<T> = Result<T, Box<Fault>>;

struct Function {
    /// Line the function starts at; 0 for the script.
    line: u32,
    vararg: bool,
    /// Locals in scope.
    locals: usize,
    loops: u32,
}

struct Parser<'a> {
    lex: Lexer<'a>,
    tok: Tok,
    ahead: Option<(Tok, u32)>,
    /// Line of the current token, and of the one before it.
    line: u32,
    last_line: u32,
    levels: u32,
    f: Function,
    too_deep: bool,
}

/// Compiles `src`, whose first line is `first_line`.
pub(crate) fn compile(src: &[u8], first_line: u32) -> Result<Chunk, Fault> {
    chunk_of(src, first_line).map_err(|fault| *fault)
}

fn chunk_of(src: &[u8], first_line: u32) -> Parsed<Chunk> {
    let mut lex = Lexer::new(src, first_line);
    let tok = lex.token()?;
    let line = lex.line;
    let mut p = Parser {
        lex,
        tok,
        ahead: None,
        line,
        last_line: first_line,
        levels: 0,
        f: Function {
            line: 0,
            vararg: true,
            locals: 0,
            loops: 0,
        },
        too_deep: false,
    };
    let block = p.chunk()?;
    if p.tok != Tok::Eof {
        return Err(p.near(Kind::Expected("<eof>")));
    }
    Ok(Chunk {
        block,
        too_deep: p.too_deep,
    })
}

/// How the lexer's token is quoted in a message.
fn quoted(tok: &Tok) -> Vec<u8> {
    match tok {
        Tok::Name(n) => n.to_vec(),
        Tok::Str(_, raw) | Tok::Num(_, raw) => crate::persona::before_zero(raw).to_vec(),
        Tok::Sym(s) => s.as_bytes().to_vec(),
        Tok::Char(c) if c.is_ascii_control() => format!("char({c})").into_bytes(),
        Tok::Char(c) => vec![*c],
        Tok::Eof => b"<eof>".to_vec(),
    }
}

fn binary(tok: &Tok) -> Option<(Binary, u8, u8)> {
    let Tok::Sym(s) = tok else {
        return None;
    };
    // The priorities to the left and to the right.
    Some(match *s {
        "+" => (Binary::Add, 6, 6),
        "-" => (Binary::Sub, 6, 6),
        "*" => (Binary::Mul, 7, 7),
        "/" => (Binary::Div, 7, 7),
        "%" => (Binary::Mod, 7, 7),
        "^" => (Binary::Pow, 10, 9),
        ".." => (Binary::Concat, 5, 4),
        "~=" => (Binary::Ne, 3, 3),
        "==" => (Binary::Eq, 3, 3),
        "<" => (Binary::Lt, 3, 3),
        "<=" => (Binary::Le, 3, 3),
        ">" => (Binary::Gt, 3, 3),
        ">=" => (Binary::Ge, 3, 3),
        "and" => (Binary::And, 2, 2),
        "or" => (Binary::Or, 1, 1),
        _ => return None,
    })
}

const UNARY_PRIORITY: u8 = 8;

impl Parser<'_> {
    fn near(&self, kind: Kind) -> Box<Fault> {
        Box::new(Fault {
            line: self.lex.line,
            kind,
            // The token of a NUL byte has the number of "no token".
            near: (self.tok != Tok::Char(0)).then(|| quoted(&self.tok)),
        })
    }

    fn advance(&mut self) -> Parsed<()> {
        self.last_line = self.line;
        match self.ahead.take() {
            Some((t, line)) => {
                self.tok = t;
                self.line = line;
            }
            None => {
                self.tok = self.lex.token()?;
                self.line = self.lex.line;
            }
        }
        Ok(())
    }

    /// The token after the current one.
    fn peek(&mut self) -> Parsed<&Tok> {
        if self.ahead.is_none() {
            let t = self.lex.token()?;
            self.ahead = Some((t, self.lex.line));
        }
        Ok(self.ahead.as_ref().map_or(&Tok::Eof, |(t, _)| t))
    }

    fn is(&self, s: &str) -> bool {
        matches!(&self.tok, Tok::Sym(t) if *t == s)
    }

    fn test(&mut self, s: &str) -> Parsed<bool> {
        let yes = self.is(s);
        if yes {
            self.advance()?;
        }
        Ok(yes)
    }

    fn expect(&mut self, s: &'static str) -> Parsed<()> {
        if self.test(s)? {
            Ok(())
        } else {
            Err(self.near(Kind::Expected(s)))
        }
    }

    fn close(&mut self, what: &'static str, who: &'static str, line: u32) -> Parsed<()> {
        if self.test(what)? {
            return Ok(());
        }
        Err(self.near(if line == self.lex.line {
            Kind::Expected(what)
        } else {
            Kind::ExpectedToClose { what, who, line }
        }))
    }

    fn name(&mut self) -> Parsed<Name> {
        let Tok::Name(n) = &self.tok else {
            return Err(self.near(Kind::Expected("<name>")));
        };
        let n = Rc::clone(n);
        self.advance()?;
        Ok(n)
    }

    fn enter(&mut self) -> Parsed<()> {
        self.levels = self.levels.saturating_add(1);
        if self.levels > MAX_LEVELS {
            return Err(Box::new(Fault {
                line: self.lex.line,
                kind: Kind::Levels,
                near: None,
            }));
        }
        Ok(())
    }

    fn leave(&mut self) {
        self.levels = self.levels.saturating_sub(1);
    }

    fn declare(&mut self, n: usize) -> Parsed<()> {
        self.f.locals = self.f.locals.saturating_add(n);
        if self.f.locals > MAX_LOCALS {
            return Err(Box::new(Fault {
                line: self.lex.line,
                kind: Kind::Locals { line: self.f.line },
                near: None,
            }));
        }
        Ok(())
    }

    fn node(&mut self, e: Expr, line: u32, height: u16) -> Node {
        if height > MAX_HEIGHT {
            self.too_deep = true;
            return Node {
                e: Expr::Nil,
                line,
                height: 1,
            };
        }
        Node { e, line, height }
    }

    fn leaf(line: u32, e: Expr) -> Node {
        Node { e, line, height: 1 }
    }

    fn follows_block(&self) -> bool {
        self.tok == Tok::Eof
            || self.is("else")
            || self.is("elseif")
            || self.is("end")
            || self.is("until")
    }

    fn chunk(&mut self) -> Parsed<Block> {
        self.enter()?;
        let mut out = Vec::new();
        let mut last = false;
        while !last && !self.follows_block() {
            let line = self.line;
            let (stat, is_last) = self.statement()?;
            out.push((line, stat));
            last = is_last;
            self.test(";")?;
        }
        self.leave();
        Ok(Block(out))
    }

    /// A block with its own scope.
    fn block(&mut self) -> Parsed<Block> {
        let locals = self.f.locals;
        let block = self.chunk()?;
        self.f.locals = locals;
        Ok(block)
    }

    fn loop_block(&mut self) -> Parsed<Block> {
        self.f.loops = self.f.loops.saturating_add(1);
        let block = self.block();
        self.f.loops = self.f.loops.saturating_sub(1);
        block
    }

    fn statement(&mut self) -> Parsed<(Stat, bool)> {
        let line = self.line;
        let Tok::Sym(word) = self.tok else {
            return Ok((self.expression_statement()?, false));
        };
        let stat = match word {
            "if" => self.if_statement(line)?,
            "while" => self.while_statement(line)?,
            "do" => self.do_statement(line)?,
            "for" => self.for_statement(line)?,
            "repeat" => self.repeat_statement(line)?,
            "function" => self.function_statement(line)?,
            "local" => self.local_statement()?,
            "return" => return Ok((self.return_statement()?, true)),
            "break" => return Ok((self.break_statement()?, true)),
            _ => self.expression_statement()?,
        };
        Ok((stat, false))
    }

    fn while_statement(&mut self, line: u32) -> Parsed<Stat> {
        self.advance()?;
        let cond = self.expr()?;
        self.expect("do")?;
        let body = self.loop_block()?;
        self.close("end", "while", line)?;
        Ok(Stat::While(cond, body))
    }

    fn do_statement(&mut self, line: u32) -> Parsed<Stat> {
        self.advance()?;
        let body = self.block()?;
        self.close("end", "do", line)?;
        Ok(Stat::Do(body))
    }

    fn repeat_statement(&mut self, line: u32) -> Parsed<Stat> {
        self.advance()?;
        // The condition sees the locals of the block.
        let locals = self.f.locals;
        self.f.loops = self.f.loops.saturating_add(1);
        let body = self.chunk();
        self.f.loops = self.f.loops.saturating_sub(1);
        let body = body?;
        self.close("until", "repeat", line)?;
        let cond = self.expr()?;
        self.f.locals = locals;
        Ok(Stat::Repeat(body, cond))
    }

    fn function_statement(&mut self, line: u32) -> Parsed<Stat> {
        self.advance()?;
        let first = self.name()?;
        let mut target = Self::leaf(line, Expr::Name(first));
        let mut method;
        loop {
            let dot = self.is(".");
            method = self.is(":");
            if !dot && !method {
                break;
            }
            self.advance()?;
            let key_line = self.line;
            let key = self.name()?;
            let key = Self::leaf(key_line, Expr::Str(key));
            let height = target.height.saturating_add(1);
            let e = Expr::Index(Box::new(target), Box::new(key));
            target = self.node(e, key_line, height);
            if method {
                break;
            }
        }
        let body = self.body(method, line)?;
        Ok(Stat::Function(target, body))
    }

    fn local_statement(&mut self) -> Parsed<Stat> {
        self.advance()?;
        if self.test("function")? {
            let name = self.name()?;
            self.declare(1)?;
            let body = self.body(false, self.line)?;
            return Ok(Stat::LocalFunction(name, body));
        }
        let mut names = vec![self.name()?];
        self.declare(1)?;
        while self.test(",")? {
            names.push(self.name()?);
            self.declare(1)?;
        }
        let values = if self.test("=")? {
            self.expr_list()?
        } else {
            Vec::new()
        };
        Ok(Stat::Local(names, values))
    }

    fn return_statement(&mut self) -> Parsed<Stat> {
        self.advance()?;
        let values = if self.follows_block() || self.is(";") {
            Vec::new()
        } else {
            self.expr_list()?
        };
        Ok(Stat::Return(values))
    }

    fn break_statement(&mut self) -> Parsed<Stat> {
        self.advance()?;
        if self.f.loops == 0 {
            return Err(self.near(Kind::NoLoop));
        }
        Ok(Stat::Break)
    }

    fn test_then(&mut self) -> Parsed<(Node, Block)> {
        self.advance()?;
        let cond = self.expr()?;
        self.expect("then")?;
        let body = self.block()?;
        Ok((cond, body))
    }

    fn if_statement(&mut self, line: u32) -> Parsed<Stat> {
        let mut arms = vec![self.test_then()?];
        while self.is("elseif") {
            arms.push(self.test_then()?);
        }
        let otherwise = if self.test("else")? {
            Some(self.block()?)
        } else {
            None
        };
        self.close("end", "if", line)?;
        Ok(Stat::If(arms, otherwise))
    }

    fn for_statement(&mut self, line: u32) -> Parsed<Stat> {
        self.advance()?;
        let first = self.name()?;
        let locals = self.f.locals;
        let stat = if self.test("=")? {
            let start = self.expr()?;
            self.expect(",")?;
            let stop = self.expr()?;
            let step = if self.test(",")? {
                Some(self.expr()?)
            } else {
                None
            };
            self.expect("do")?;
            // The loop's own variables count too.
            self.declare(4)?;
            let body = self.loop_block()?;
            Stat::Numeric(Box::new(Numeric {
                var: first,
                start,
                stop,
                step,
                body,
            }))
        } else if self.is(",") || self.is("in") {
            let mut vars = vec![first];
            while self.test(",")? {
                vars.push(self.name()?);
                if vars.len() > MAX_LOCALS {
                    break;
                }
            }
            self.expect("in")?;
            let exprs = self.expr_list()?;
            self.expect("do")?;
            self.declare(vars.len().saturating_add(3))?;
            let body = self.loop_block()?;
            Stat::Generic(Box::new(Generic { vars, exprs, body }))
        } else {
            return Err(self.near(Kind::EqualsOrIn));
        };
        self.f.locals = locals;
        self.close("end", "for", line)?;
        Ok(stat)
    }

    fn body(&mut self, method: bool, line: u32) -> Parsed<Rc<Body>> {
        self.expect("(")?;
        let mut params: Vec<Name> = Vec::new();
        if method {
            params.push(self.lex.intern(b"self"));
        }
        let mut vararg = false;
        if !self.is(")") {
            loop {
                match &self.tok {
                    Tok::Name(n) => {
                        params.push(Rc::clone(n));
                        self.advance()?;
                    }
                    Tok::Sym("...") => {
                        vararg = true;
                        self.advance()?;
                    }
                    _ => return Err(self.near(Kind::NameOrDots)),
                }
                if vararg || params.len() > MAX_LOCALS || !self.test(",")? {
                    break;
                }
            }
        }
        let outer = std::mem::replace(
            &mut self.f,
            Function {
                line,
                vararg,
                locals: 0,
                loops: 0,
            },
        );
        self.declare(params.len())?;
        self.expect(")")?;
        let block = self.chunk();
        self.f = outer;
        let block = block?;
        self.close("end", "function", line)?;
        Ok(Rc::new(Body {
            params,
            vararg,
            block,
        }))
    }

    fn expression_statement(&mut self) -> Parsed<Stat> {
        let first = self.primary()?;
        if matches!(first.e, Expr::Call(..) | Expr::Method(..)) {
            return Ok(Stat::Call(first));
        }
        let mut targets = Vec::new();
        let mut next = first;
        loop {
            if !matches!(next.e, Expr::Name(_) | Expr::Index(..)) {
                return Err(self.near(Kind::Syntax));
            }
            targets.push(next);
            if targets.len() > MAX_LOCALS || !self.test(",")? {
                break;
            }
            next = self.primary()?;
        }
        self.expect("=")?;
        let values = self.expr_list()?;
        Ok(Stat::Assign(targets, values))
    }

    fn expr_list(&mut self) -> Parsed<Vec<Node>> {
        let mut out = vec![self.expr()?];
        while self.test(",")? {
            out.push(self.expr()?);
        }
        Ok(out)
    }

    fn expr(&mut self) -> Parsed<Node> {
        self.sub_expr(0)
    }

    fn sub_expr(&mut self, limit: u8) -> Parsed<Node> {
        self.enter()?;
        let line = self.line;
        let unary = match self.tok {
            Tok::Sym("not") => Some(Unary::Not),
            Tok::Sym("-") => Some(Unary::Neg),
            Tok::Sym("#") => Some(Unary::Len),
            _ => None,
        };
        let mut left = match unary {
            Some(op) => {
                self.advance()?;
                let v = self.sub_expr(UNARY_PRIORITY)?;
                let height = v.height.saturating_add(1);
                self.node(Expr::Unary(op, Box::new(v)), line, height)
            }
            None => self.simple()?,
        };
        while let Some((op, lp, rp)) = binary(&self.tok) {
            if lp <= limit {
                break;
            }
            let line = self.line;
            self.advance()?;
            let right = self.sub_expr(rp)?;
            let height = left.height.max(right.height).saturating_add(1);
            let e = Expr::Binary(op, Box::new(left), Box::new(right));
            left = self.node(e, line, height);
        }
        self.leave();
        Ok(left)
    }

    fn simple(&mut self) -> Parsed<Node> {
        let line = self.line;
        let e = match &self.tok {
            Tok::Num(n, _) => Expr::Num(*n),
            Tok::Str(s, _) => Expr::Str(Rc::clone(s)),
            Tok::Sym("nil") => Expr::Nil,
            Tok::Sym("true") => Expr::True,
            Tok::Sym("false") => Expr::False,
            Tok::Sym("...") => {
                if !self.f.vararg {
                    return Err(self.near(Kind::Vararg));
                }
                Expr::Vararg
            }
            Tok::Sym("{") => return self.constructor(),
            Tok::Sym("function") => {
                self.advance()?;
                let body = self.body(false, line)?;
                return Ok(Self::leaf(line, Expr::Function(body)));
            }
            _ => return self.primary(),
        };
        self.advance()?;
        Ok(Self::leaf(line, e))
    }

    fn primary(&mut self) -> Parsed<Node> {
        let line = self.line;
        let mut v = match &self.tok {
            Tok::Name(n) => {
                let n = Rc::clone(n);
                self.advance()?;
                Self::leaf(line, Expr::Name(n))
            }
            Tok::Sym("(") => {
                self.advance()?;
                let inner = self.expr()?;
                self.close(")", "(", line)?;
                let height = inner.height.saturating_add(1);
                self.node(Expr::Paren(Box::new(inner)), line, height)
            }
            _ => return Err(self.near(Kind::UnexpectedSymbol)),
        };
        loop {
            let line = self.line;
            match &self.tok {
                Tok::Sym(".") => {
                    self.advance()?;
                    let key_line = self.line;
                    let key = self.name()?;
                    let key = Self::leaf(key_line, Expr::Str(key));
                    let height = v.height.saturating_add(1);
                    v = self.node(Expr::Index(Box::new(v), Box::new(key)), key_line, height);
                }
                Tok::Sym("[") => {
                    self.advance()?;
                    let key = self.expr()?;
                    self.expect("]")?;
                    let height = v.height.max(key.height).saturating_add(1);
                    v = self.node(Expr::Index(Box::new(v), Box::new(key)), line, height);
                }
                Tok::Sym(":") => {
                    self.advance()?;
                    let name = self.name()?;
                    let line = self.line;
                    let args = self.arguments()?;
                    let height = Self::tallest(&args).max(v.height).saturating_add(1);
                    v = self.node(Expr::Method(Box::new(v), name, args), line, height);
                }
                Tok::Sym("(") | Tok::Sym("{") | Tok::Str(..) => {
                    let args = self.arguments()?;
                    let height = Self::tallest(&args).max(v.height).saturating_add(1);
                    v = self.node(Expr::Call(Box::new(v), args), line, height);
                }
                _ => return Ok(v),
            }
        }
    }

    fn tallest(nodes: &[Node]) -> u16 {
        nodes.iter().map(|n| n.height).max().unwrap_or(0)
    }

    fn arguments(&mut self) -> Parsed<Vec<Node>> {
        let line = self.line;
        match &self.tok {
            Tok::Sym("(") => {
                if line != self.last_line {
                    return Err(self.near(Kind::Ambiguous));
                }
                self.advance()?;
                let args = if self.is(")") {
                    Vec::new()
                } else {
                    self.expr_list()?
                };
                self.close(")", "(", line)?;
                Ok(args)
            }
            Tok::Sym("{") => Ok(vec![self.constructor()?]),
            Tok::Str(s, _) => {
                let s = Rc::clone(s);
                self.advance()?;
                Ok(vec![Self::leaf(line, Expr::Str(s))])
            }
            _ => Err(self.near(Kind::Arguments)),
        }
    }

    fn constructor(&mut self) -> Parsed<Node> {
        let line = self.line;
        self.expect("{")?;
        let mut fields = Vec::new();
        let mut height = 0u16;
        loop {
            if self.is("}") {
                break;
            }
            let keyed_name =
                matches!(self.tok, Tok::Name(_)) && matches!(self.peek()?, Tok::Sym("="));
            if keyed_name {
                let key_line = self.line;
                let key = self.name()?;
                self.expect("=")?;
                let value = self.expr()?;
                height = height.max(value.height);
                let key = Self::leaf(key_line, Expr::Str(key));
                fields.push(Field::Keyed(key, value));
            } else if self.is("[") {
                self.advance()?;
                let key = self.expr()?;
                self.expect("]")?;
                self.expect("=")?;
                let value = self.expr()?;
                height = height.max(value.height).max(key.height);
                fields.push(Field::Keyed(key, value));
            } else {
                let value = self.expr()?;
                height = height.max(value.height);
                fields.push(Field::Item(value));
            }
            if !self.test(",")? && !self.test(";")? {
                break;
            }
        }
        self.close("}", "{", line)?;
        Ok(self.node(Expr::Table(fields), line, height.saturating_add(1)))
    }
}
