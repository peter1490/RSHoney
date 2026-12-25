//! Shell arithmetic: `$((…))`, `((…))`, `let`, `for ((…))` and the offsets of `${v:o:l}`.
//!
//! A direct-evaluating recursive-descent parser over signed 64-bit integers with wrapping
//! arithmetic, C precedence and short-circuit operators (the unevaluated branch is parsed
//! with side effects suppressed). Left-associative chains are evaluated in loops, so the
//! recursion depth is the nesting of parentheses, unary operators, assignments and
//! conditionals only, and is bounded by `max_depth`. Variable values that are not plain
//! integers are evaluated as expressions themselves, within the same depth bound.

/// Why an expression could not be evaluated. `token` is the rest of the expression from the
/// offending token, as shells report it.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum ArithError {
    #[error("syntax error (error token is \"{token}\")")]
    Syntax { token: String },
    #[error("division by 0 (error token is \"{token}\")")]
    DivisionByZero { token: String },
    #[error("expression recursion level exceeded")]
    TooDeep,
    /// An unset variable where [`ArithEnv::require_set`] says it is an error.
    #[error("{name}: unbound variable")]
    Unbound { name: String },
    /// [`ArithEnv::charge`] refused: the evaluation ends without a message of its own.
    #[error("evaluation abandoned")]
    Exhausted,
}

impl ArithError {
    /// Dialect text key (`arith.<key>`).
    pub fn key(&self) -> &'static str {
        match self {
            Self::Syntax { .. } => "syntax_error",
            Self::DivisionByZero { .. } => "division_by_zero",
            Self::TooDeep => "recursion_limit",
            Self::Unbound { .. } => "unbound",
            Self::Exhausted => "exhausted",
        }
    }

    /// The offending part of the expression.
    pub fn token(&self) -> &str {
        match self {
            Self::Syntax { token } | Self::DivisionByZero { token } => token,
            Self::TooDeep | Self::Exhausted => "",
            Self::Unbound { name } => name,
        }
    }
}

/// Variables seen by an expression.
pub trait ArithEnv {
    /// Value of a variable (`None` when unset).
    fn get_var(&mut self, name: &str) -> Option<String>;
    /// Assigns a variable.
    fn set_var(&mut self, name: &str, value: i64);
    /// Whether `name[…]` takes its subscript as a string.
    fn is_assoc(&mut self, _name: &str) -> bool {
        false
    }
    /// Value of `name[key]`.
    fn get_element(&mut self, _name: &str, _key: &str) -> Option<String> {
        None
    }
    /// Assigns `name[key]`.
    fn set_element(&mut self, _name: &str, _key: &str, _value: i64) {}
    /// Whether reading an unset variable is an error (`set -u`).
    fn require_set(&self) -> bool {
        false
    }
    /// Told of `n` units of work before it is done; `false` stops the evaluation.
    fn charge(&mut self, _n: u64) -> bool {
        true
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum T {
    Num(i64),
    /// A variable, with the text of its subscript.
    Name(String, Option<String>),
    Op(&'static str),
}

#[derive(Clone, Debug)]
struct Tok {
    t: T,
    at: usize,
}

const OPS: &[&str] = &[
    "<<=", ">>=", "**", "++", "--", "<<", ">>", "<=", ">=", "==", "!=", "&&", "||", "+=", "-=",
    "*=", "/=", "%=", "&=", "^=", "|=", "+", "-", "*", "/", "%", "<", ">", "=", "&", "^", "|", "!",
    "~", "?", ":", "(", ")", ",",
];

/// Parses an integer constant: decimal, `0x` hex, leading-zero octal, or `base#digits`.
pub fn parse_number(s: &str) -> Option<i64> {
    let s = s.trim();
    if s.is_empty() {
        return None;
    }
    let (neg, body) = match s.strip_prefix('-') {
        Some(r) => (true, r),
        None => (false, s.strip_prefix('+').unwrap_or(s)),
    };
    let v = if let Some((base, digits)) = body.split_once('#') {
        let base: u32 = base.parse().ok().filter(|b| (2..=64).contains(b))?;
        digits_in_base(digits, base)?
    } else if let Some(h) = body.strip_prefix("0x").or_else(|| body.strip_prefix("0X")) {
        digits_in_base(h, 16)?
    } else if body.len() > 1 && body.starts_with('0') {
        digits_in_base(body.get(1..)?, 8)?
    } else {
        digits_in_base(body, 10)?
    };
    Some(if neg { v.wrapping_neg() } else { v })
}

fn digits_in_base(d: &str, base: u32) -> Option<i64> {
    if d.is_empty() {
        return None;
    }
    let mut v: i64 = 0;
    for c in d.chars() {
        let x = match c {
            '0'..='9' => u32::from(c) - u32::from('0'),
            'a'..='z' => u32::from(c) - u32::from('a') + 10,
            'A'..='Z' if base <= 36 => u32::from(c) - u32::from('A') + 10,
            'A'..='Z' => u32::from(c) - u32::from('A') + 36,
            '@' => 62,
            '_' => 63,
            _ => return None,
        };
        if x >= base {
            return None;
        }
        v = v.wrapping_mul(i64::from(base)).wrapping_add(i64::from(x));
    }
    Some(v)
}

fn lex(src: &str) -> Result<Vec<Tok>, ArithError> {
    let b = src.as_bytes();
    let mut out = Vec::new();
    let mut i = 0usize;
    while let Some(&c) = b.get(i) {
        if c.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        let rest = src.get(i..).unwrap_or_default();
        if c.is_ascii_digit() {
            let mut j = i;
            while b.get(j).is_some_and(|x| {
                x.is_ascii_alphanumeric() || *x == b'#' || *x == b'@' || *x == b'_'
            }) {
                j += 1;
            }
            let lit = src.get(i..j).unwrap_or_default();
            let v = parse_number(lit).ok_or_else(|| ArithError::Syntax {
                token: rest.to_owned(),
            })?;
            out.push(Tok {
                t: T::Num(v),
                at: i,
            });
            i = j;
            continue;
        }
        if c.is_ascii_alphabetic() || c == b'_' {
            let mut j = i;
            while b
                .get(j)
                .is_some_and(|x| x.is_ascii_alphanumeric() || *x == b'_')
            {
                j += 1;
            }
            let name = src.get(i..j).unwrap_or_default().to_owned();
            let mut sub = None;
            if b.get(j) == Some(&b'[') {
                let mut depth = 0usize;
                let close = b.iter().enumerate().skip(j).find(|(_, c)| {
                    match c {
                        b'[' => depth += 1,
                        b']' => depth = depth.saturating_sub(1),
                        _ => {}
                    }
                    depth == 0
                });
                let Some((close, _)) = close else {
                    return Err(ArithError::Syntax {
                        token: rest.to_owned(),
                    });
                };
                sub = Some(src.get(j + 1..close).unwrap_or_default().to_owned());
                j = close + 1;
            }
            out.push(Tok {
                t: T::Name(name, sub),
                at: i,
            });
            i = j;
            continue;
        }
        match OPS.iter().find(|op| rest.starts_with(**op)) {
            Some(op) => {
                out.push(Tok {
                    t: T::Op(op),
                    at: i,
                });
                i += op.len();
            }
            None => {
                return Err(ArithError::Syntax {
                    token: rest.to_owned(),
                });
            }
        }
    }
    Ok(out)
}

struct P<'a, 's> {
    src: &'s str,
    toks: Vec<Tok>,
    i: usize,
    env: &'a mut dyn ArithEnv,
    depth: usize,
    max_depth: usize,
    noeval: u32,
}

type R = Result<i64, ArithError>;

impl P<'_, '_> {
    fn err_here(&self) -> ArithError {
        ArithError::Syntax {
            token: self.token_from(self.i),
        }
    }

    fn peek_op(&self) -> Option<&'static str> {
        match self.toks.get(self.i) {
            Some(Tok { t: T::Op(o), .. }) => Some(o),
            _ => None,
        }
    }

    fn eat(&mut self, op: &str) -> bool {
        if self.peek_op() == Some(op) {
            self.i += 1;
            true
        } else {
            false
        }
    }

    fn enter(&mut self) -> Result<(), ArithError> {
        self.depth += 1;
        if self.depth > self.max_depth {
            return Err(ArithError::TooDeep);
        }
        Ok(())
    }

    fn leave(&mut self) {
        self.depth = self.depth.saturating_sub(1);
    }

    /// Turns the subscript of `name[…]` into the element's key, once per use.
    fn key(&mut self, name: &str, sub: Option<&str>) -> Result<Option<String>, ArithError> {
        let Some(sub) = sub else {
            return Ok(None);
        };
        if self.noeval > 0 || self.env.is_assoc(name) {
            return Ok(Some(sub.to_owned()));
        }
        self.enter()?;
        let r = eval_inner(sub, &mut *self.env, self.max_depth, self.depth);
        self.leave();
        Ok(Some(r?.to_string()))
    }

    fn var_value(&mut self, name: &str, key: Option<&str>) -> R {
        if self.noeval > 0 {
            return Ok(0);
        }
        let v = match key {
            None => self.env.get_var(name),
            Some(k) => self.env.get_element(name, k),
        };
        let Some(v) = v else {
            if self.env.require_set() {
                return Err(ArithError::Unbound {
                    name: name.to_owned(),
                });
            }
            return Ok(0);
        };
        if v.trim().is_empty() {
            return Ok(0);
        }
        if let Some(n) = parse_number(&v) {
            return Ok(n);
        }
        // The value is itself an expression.
        self.enter()?;
        let r = eval_inner(&v, &mut *self.env, self.max_depth, self.depth);
        self.leave();
        r
    }

    fn set(&mut self, name: &str, key: Option<&str>, v: i64) {
        if self.noeval == 0 {
            match key {
                None => self.env.set_var(name, v),
                Some(k) => self.env.set_element(name, k, v),
            }
        }
    }

    fn comma(&mut self) -> R {
        let mut v = self.assign()?;
        while self.eat(",") {
            v = self.assign()?;
        }
        Ok(v)
    }

    fn assign(&mut self) -> R {
        self.enter()?;
        let r = self.assign_inner();
        self.leave();
        r
    }

    fn assign_inner(&mut self) -> R {
        if let (
            Some(Tok {
                t: T::Name(n, sub), ..
            }),
            Some(Tok { t: T::Op(op), .. }),
        ) = (self.toks.get(self.i), self.toks.get(self.i + 1))
        {
            let op: &'static str = op;
            let compound = match op {
                "=" => Some(None),
                "+=" => Some(Some("+")),
                "-=" => Some(Some("-")),
                "*=" => Some(Some("*")),
                "/=" => Some(Some("/")),
                "%=" => Some(Some("%")),
                "<<=" => Some(Some("<<")),
                ">>=" => Some(Some(">>")),
                "&=" => Some(Some("&")),
                "^=" => Some(Some("^")),
                "|=" => Some(Some("|")),
                _ => None,
            };
            if let Some(bin) = compound {
                let (name, sub) = (n.clone(), sub.clone());
                let op_at = self.i + 1;
                self.i += 2;
                let rhs = self.assign()?;
                let key = self.key(&name, sub.as_deref())?;
                let v = match bin {
                    None => rhs,
                    Some(b) => {
                        let cur = self.var_value(&name, key.as_deref())?;
                        self.binop(b, cur, rhs, op_at)?
                    }
                };
                self.set(&name, key.as_deref(), v);
                return Ok(v);
            }
        }
        self.ternary()
    }

    fn ternary(&mut self) -> R {
        let c = self.lor()?;
        if !self.eat("?") {
            return Ok(c);
        }
        self.enter()?;
        if c == 0 {
            self.noeval += 1;
        }
        let a = self.comma();
        if c == 0 {
            self.noeval -= 1;
        }
        let a = a?;
        if !self.eat(":") {
            return Err(self.err_here());
        }
        if c != 0 {
            self.noeval += 1;
        }
        let b = self.ternary();
        if c != 0 {
            self.noeval -= 1;
        }
        let b = b?;
        self.leave();
        Ok(if c != 0 { a } else { b })
    }

    fn lor(&mut self) -> R {
        let mut v = self.land()?;
        while self.eat("||") {
            if v != 0 {
                self.noeval += 1;
                let r = self.land();
                self.noeval -= 1;
                r?;
                v = 1;
            } else {
                v = i64::from(self.land()? != 0);
            }
        }
        Ok(v)
    }

    fn land(&mut self) -> R {
        let mut v = self.level(0)?;
        while self.eat("&&") {
            if v == 0 {
                self.noeval += 1;
                let r = self.level(0);
                self.noeval -= 1;
                r?;
            } else {
                v = i64::from(self.level(0)? != 0);
            }
        }
        Ok(v)
    }

    /// Binary levels from loosest to tightest.
    const LEVELS: &'static [&'static [&'static str]] = &[
        &["|"],
        &["^"],
        &["&"],
        &["==", "!="],
        &["<", "<=", ">", ">="],
        &["<<", ">>"],
        &["+", "-"],
        &["*", "/", "%"],
    ];

    fn level(&mut self, n: usize) -> R {
        let Some(ops) = Self::LEVELS.get(n) else {
            return self.power();
        };
        let mut v = self.level(n + 1)?;
        loop {
            let Some(op) = self.peek_op().filter(|o| ops.contains(o)) else {
                return Ok(v);
            };
            let at = self.i;
            self.i += 1;
            let rhs = self.level(n + 1)?;
            v = self.binop(op, v, rhs, at)?;
        }
    }

    fn power(&mut self) -> R {
        let base = self.unary()?;
        if !self.eat("**") {
            return Ok(base);
        }
        let at = self.i.saturating_sub(1);
        self.enter()?;
        let exp = self.power();
        self.leave();
        let exp = exp?;
        if exp < 0 {
            if self.noeval > 0 {
                return Ok(0);
            }
            return Err(ArithError::Syntax {
                token: self.token_from(at),
            });
        }
        Ok(ipow(base, exp))
    }

    fn token_from(&self, i: usize) -> String {
        // Past the end, the last token read is the one in error.
        let at = self
            .toks
            .get(i)
            .or_else(|| self.toks.last())
            .map_or(self.src.len(), |t| t.at);
        self.src.get(at..).unwrap_or_default().to_owned()
    }

    fn binop(&mut self, op: &str, a: i64, b: i64, at: usize) -> R {
        Ok(match op {
            "+" => a.wrapping_add(b),
            "-" => a.wrapping_sub(b),
            "*" => a.wrapping_mul(b),
            "/" | "%" => {
                if b == 0 {
                    if self.noeval > 0 {
                        return Ok(0);
                    }
                    return Err(ArithError::DivisionByZero {
                        token: self.token_from(at.saturating_add(1)),
                    });
                }
                if op == "/" {
                    a.wrapping_div(b)
                } else {
                    a.wrapping_rem(b)
                }
            }
            "<<" => a.wrapping_shl(u32::try_from(b & 63).unwrap_or(0)),
            ">>" => a.wrapping_shr(u32::try_from(b & 63).unwrap_or(0)),
            "<" => i64::from(a < b),
            "<=" => i64::from(a <= b),
            ">" => i64::from(a > b),
            ">=" => i64::from(a >= b),
            "==" => i64::from(a == b),
            "!=" => i64::from(a != b),
            "&" => a & b,
            "^" => a ^ b,
            "|" => a | b,
            _ => return Err(self.err_here()),
        })
    }

    fn unary(&mut self) -> R {
        self.enter()?;
        let r = self.unary_inner();
        self.leave();
        r
    }

    fn unary_inner(&mut self) -> R {
        match self.peek_op() {
            Some("+") => {
                self.i += 1;
                self.unary()
            }
            Some("-") => {
                self.i += 1;
                Ok(self.unary()?.wrapping_neg())
            }
            Some("!") => {
                self.i += 1;
                Ok(i64::from(self.unary()? == 0))
            }
            Some("~") => {
                self.i += 1;
                Ok(!self.unary()?)
            }
            Some(op @ ("++" | "--")) => {
                self.i += 1;
                let Some(Tok {
                    t: T::Name(n, sub), ..
                }) = self.toks.get(self.i)
                else {
                    return Err(self.err_here());
                };
                let (n, sub) = (n.clone(), sub.clone());
                self.i += 1;
                let key = self.key(&n, sub.as_deref())?;
                let cur = self.var_value(&n, key.as_deref())?;
                let v = if op == "++" {
                    cur.wrapping_add(1)
                } else {
                    cur.wrapping_sub(1)
                };
                self.set(&n, key.as_deref(), v);
                Ok(v)
            }
            _ => self.postfix(),
        }
    }

    fn postfix(&mut self) -> R {
        match self.toks.get(self.i).cloned() {
            Some(Tok { t: T::Num(n), .. }) => {
                self.i += 1;
                Ok(n)
            }
            Some(Tok {
                t: T::Name(n, sub), ..
            }) => {
                self.i += 1;
                let key = self.key(&n, sub.as_deref())?;
                let cur = self.var_value(&n, key.as_deref())?;
                match self.peek_op() {
                    Some("++") => {
                        self.i += 1;
                        self.set(&n, key.as_deref(), cur.wrapping_add(1));
                    }
                    Some("--") => {
                        self.i += 1;
                        self.set(&n, key.as_deref(), cur.wrapping_sub(1));
                    }
                    _ => {}
                }
                Ok(cur)
            }
            Some(Tok { t: T::Op("("), .. }) => {
                self.i += 1;
                let v = self.comma()?;
                if !self.eat(")") {
                    return Err(self.err_here());
                }
                Ok(v)
            }
            _ => Err(self.err_here()),
        }
    }
}

fn ipow(mut base: i64, mut exp: i64) -> i64 {
    let mut acc: i64 = 1;
    while exp > 0 {
        if exp & 1 == 1 {
            acc = acc.wrapping_mul(base);
        }
        base = base.wrapping_mul(base);
        exp >>= 1;
    }
    acc
}

fn eval_inner(src: &str, env: &mut dyn ArithEnv, max_depth: usize, depth: usize) -> R {
    if depth > max_depth {
        return Err(ArithError::TooDeep);
    }
    // A variable's value is evaluated wherever it is named, so the same text can be read
    // very many times over.
    if !env.charge((src.len() as u64).saturating_mul(2).saturating_add(64)) {
        return Err(ArithError::Exhausted);
    }
    let toks = lex(src)?;
    if toks.is_empty() {
        return Ok(0);
    }
    let mut p = P {
        src,
        toks,
        i: 0,
        env,
        depth,
        max_depth,
        noeval: 0,
    };
    let v = p.comma()?;
    if p.i < p.toks.len() {
        return Err(p.err_here());
    }
    Ok(v)
}

/// Evaluates `src` (already expanded: parameters and substitutions replaced). An empty
/// expression is 0.
pub fn eval(src: &str, env: &mut dyn ArithEnv, max_depth: usize) -> Result<i64, ArithError> {
    eval_inner(src, env, max_depth.max(1), 0)
}
