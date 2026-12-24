//! Tolerant SQL tokenizer: splits statements, normalises them and feeds the classifier.
//!
//! This is **not** a parser and nothing here is executed. It never fails: every byte of input
//! ends up in some token (bytes it does not understand become [`TokenKind::Other`]), and work
//! is bounded by the token limit given by the caller. The same file is used by the MySQL and
//! PostgreSQL engines; the differences between the two languages are expressed by [`Dialect`].

use std::ops::Range;

/// Lexical differences between SQL dialects.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Dialect {
    /// `#` starts a comment to end of line (MySQL).
    pub hash_comments: bool,
    /// `--` starts a comment only when followed by whitespace or a control character (MySQL).
    pub dash_comment_needs_space: bool,
    /// `/* /* */ */` nests (PostgreSQL).
    pub nested_block_comments: bool,
    /// `` `x` `` quotes an identifier (MySQL).
    pub backtick_identifiers: bool,
    /// `"x"` is a string (MySQL without `ANSI_QUOTES`); otherwise it quotes an identifier.
    pub double_quote_strings: bool,
    /// Backslash escapes in ordinary strings (MySQL default; PostgreSQL only in `E''`).
    pub backslash_escapes: bool,
    /// `$tag$ … $tag$` strings and `$1` parameters (PostgreSQL).
    pub dollar_quoting: bool,
    /// `E'…'` strings with backslash escapes (PostgreSQL).
    pub e_strings: bool,
    /// `0xABCD` hexadecimal literals (MySQL).
    pub hex_0x: bool,
    /// `@x` and `@@x` variables (MySQL).
    pub at_variables: bool,
    /// `/*! … */` comments whose content is code (MySQL).
    pub executable_comments: bool,
    /// `BEGIN … END` compound statements inside `CREATE` bodies (MySQL stored programs).
    pub compound_bodies: bool,
    /// `?` is a positional parameter (MySQL); otherwise it is an operator character.
    pub question_params: bool,
    /// A longer operator does not end in `+` or `-` unless it also holds one of
    /// `~ ! @ # ^ & | ` ? %`, so `=-1` is `=` and `-1` (PostgreSQL).
    pub split_trailing_sign: bool,
    /// Two strings with only white space and a line break between them are one string.
    pub join_continued_strings: bool,
    /// Character used to re-quote identifiers in normalised text.
    pub identifier_quote: char,
}

impl Dialect {
    /// PostgreSQL lexical rules (standard-conforming strings on).
    pub const POSTGRES: Dialect = Dialect {
        hash_comments: false,
        dash_comment_needs_space: false,
        nested_block_comments: true,
        backtick_identifiers: false,
        double_quote_strings: false,
        backslash_escapes: false,
        dollar_quoting: true,
        e_strings: true,
        hex_0x: false,
        at_variables: false,
        executable_comments: false,
        compound_bodies: false,
        question_params: false,
        split_trailing_sign: true,
        join_continued_strings: true,
        identifier_quote: '"',
    };

    /// MySQL / MariaDB lexical rules (default SQL mode).
    pub const MYSQL: Dialect = Dialect {
        hash_comments: true,
        dash_comment_needs_space: true,
        nested_block_comments: false,
        backtick_identifiers: true,
        double_quote_strings: true,
        backslash_escapes: true,
        dollar_quoting: false,
        e_strings: false,
        hex_0x: true,
        at_variables: true,
        executable_comments: true,
        compound_bodies: true,
        question_params: true,
        split_trailing_sign: false,
        join_continued_strings: false,
        identifier_quote: '`',
    };
}

/// Kind of a token.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum TokenKind {
    /// Unquoted identifier or keyword. `value` is lower case.
    Word,
    /// Quoted identifier. `value` is the unescaped content, case preserved.
    QuotedIdent,
    /// String literal of any quoting style. `value` is the unescaped content (lossy UTF-8).
    String,
    /// Numeric literal.
    Number,
    /// Hexadecimal literal (`0xAB`, `X'AB'`). `value` holds the hex digits, lower case.
    Hex,
    /// Bit literal (`b'01'`, `B'01'`). `value` holds the digits.
    Bits,
    /// Positional parameter (`$1`, `?`).
    Param,
    /// Session or user variable (`@x`, `@@x`). `value` is lower case, with the `@`s.
    Variable,
    /// Single punctuation character: `( ) , ; . [ ] { }`.
    Punct,
    /// Run of operator characters (`=`, `::`, `<>`, `||`, `*`).
    Operator,
    /// Anything else (one byte, or a run of non-ASCII bytes).
    Other,
}

/// One token.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Token {
    /// What it is.
    pub kind: TokenKind,
    /// Byte range in the input.
    pub span: Range<usize>,
    /// Canonical value (see [`TokenKind`]).
    pub value: String,
}

impl Token {
    /// The token is the word `w` (lower case).
    pub fn is_word(&self, w: &str) -> bool {
        self.kind == TokenKind::Word && self.value == w
    }

    /// The token is the punctuation or operator `p`.
    pub fn is_punct(&self, p: &str) -> bool {
        matches!(self.kind, TokenKind::Punct | TokenKind::Operator) && self.value == p
    }

    /// Word or quoted identifier, compared case-insensitively.
    pub fn ident_eq(&self, w: &str) -> bool {
        matches!(self.kind, TokenKind::Word | TokenKind::QuotedIdent)
            && self.value.eq_ignore_ascii_case(w)
    }

    /// Is a literal (string, number, hex, bits) or a parameter.
    pub fn is_literal_or_param(&self) -> bool {
        matches!(
            self.kind,
            TokenKind::String
                | TokenKind::Number
                | TokenKind::Hex
                | TokenKind::Bits
                | TokenKind::Param
        )
    }
}

/// Result of tokenising one input.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Tokens {
    /// Tokens in input order.
    pub tokens: Vec<Token>,
    /// Number of comments skipped.
    pub comments: usize,
    /// The token limit was reached; the rest of the input was not tokenised.
    pub truncated: bool,
    /// A string, quoted identifier or comment was still open at end of input.
    pub unterminated: bool,
}

const OPERATOR_CHARS: &[u8] = b"+-*/<>=~!@#%^&|`?:";

fn is_ident_start(b: u8) -> bool {
    b.is_ascii_alphabetic() || b == b'_' || b >= 0x80
}

fn is_ident_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'$' || b >= 0x80
}

/// Splits `input` into tokens. At most `max_tokens` tokens are produced.
pub fn tokenize(input: &[u8], dialect: &Dialect, max_tokens: usize) -> Tokens {
    let mut out = Tokens::default();
    let mut lx = Lexer {
        input,
        pos: 0,
        dialect,
        out: &mut out,
        max_tokens,
    };
    lx.run(input.len());
    out
}

struct Lexer<'a, 'o> {
    input: &'a [u8],
    pos: usize,
    dialect: &'a Dialect,
    out: &'o mut Tokens,
    max_tokens: usize,
}

impl Lexer<'_, '_> {
    fn at(&self, i: usize) -> Option<u8> {
        self.input.get(i).copied()
    }

    fn push(&mut self, kind: TokenKind, start: usize, value: String) -> bool {
        if self.out.tokens.len() >= self.max_tokens {
            self.out.truncated = true;
            return false;
        }
        self.out.tokens.push(Token {
            kind,
            span: start..self.pos,
            value,
        });
        true
    }

    fn lossy(&self, r: Range<usize>) -> String {
        String::from_utf8_lossy(self.input.get(r).unwrap_or_default()).into_owned()
    }

    /// Tokenises up to `end` (exclusive).
    fn run(&mut self, end: usize) {
        while self.pos < end {
            let Some(b) = self.at(self.pos) else { break };
            let start = self.pos;
            if b.is_ascii_whitespace() {
                self.pos += 1;
                continue;
            }
            // Comments.
            if b == b'-' && self.at(start + 1) == Some(b'-') {
                let ok = !self.dialect.dash_comment_needs_space
                    || self
                        .at(start + 2)
                        .is_none_or(|c| c.is_ascii_whitespace() || c.is_ascii_control());
                if ok {
                    self.skip_line(end);
                    continue;
                }
            }
            if b == b'#' && self.dialect.hash_comments {
                self.skip_line(end);
                continue;
            }
            if b == b'/' && self.at(start + 1) == Some(b'*') {
                if self.dialect.executable_comments && self.at(start + 2) == Some(b'!') {
                    if !self.executable_comment(end) {
                        return;
                    }
                    continue;
                }
                self.skip_block_comment(end);
                continue;
            }
            let more = match b {
                b'\'' => self.quoted(
                    start,
                    b'\'',
                    TokenKind::String,
                    self.dialect.backslash_escapes,
                    end,
                ),
                b'"' if self.dialect.double_quote_strings => self.quoted(
                    start,
                    b'"',
                    TokenKind::String,
                    self.dialect.backslash_escapes,
                    end,
                ),
                b'"' => self.quoted(start, b'"', TokenKind::QuotedIdent, false, end),
                b'`' if self.dialect.backtick_identifiers => {
                    self.quoted(start, b'`', TokenKind::QuotedIdent, false, end)
                }
                b'$' if self.dialect.dollar_quoting => self.dollar(start, end),
                b'@' if self.dialect.at_variables => self.variable(start, end),
                b'?' if self.dialect.question_params => {
                    self.pos += 1;
                    self.push(TokenKind::Param, start, "?".into())
                }
                b'(' | b')' | b',' | b';' | b'[' | b']' | b'{' | b'}' => {
                    self.pos += 1;
                    self.push(TokenKind::Punct, start, char::from(b).to_string())
                }
                b'.' if !self.at(start + 1).is_some_and(|c| c.is_ascii_digit()) => {
                    self.pos += 1;
                    self.push(TokenKind::Punct, start, ".".into())
                }
                b'0'..=b'9' | b'.' => self.number(start, end),
                _ if is_ident_start(b) => self.word(start, end),
                _ if OPERATOR_CHARS.contains(&b) => {
                    while self.pos < end
                        && self
                            .at(self.pos)
                            .is_some_and(|c| OPERATOR_CHARS.contains(&c))
                        && !(self.pos > start && self.comment_starts_at(self.pos))
                        && !(self.dialect.question_params && self.at(self.pos) == Some(b'?'))
                    {
                        self.pos += 1;
                    }
                    if self.pos == start {
                        self.pos += 1;
                    }
                    self.operator_run(start)
                }
                _ => {
                    self.pos += 1;
                    let v = self.lossy(start..self.pos);
                    self.push(TokenKind::Other, start, v)
                }
            };
            if !more {
                return;
            }
        }
    }

    /// Pushes the operators of the run of operator characters `start..self.pos`. Where
    /// trailing signs are split off ([`Dialect::split_trailing_sign`]), the signs behind the
    /// first operator are one token each. They are all pushed here, so that a run is read once
    /// however long it is. Returns false when the token limit was hit.
    fn operator_run(&mut self, start: usize) -> bool {
        let end = self.pos;
        if self.dialect.split_trailing_sign {
            self.pos = self.without_trailing_sign(start, end);
        }
        let first_end = self.pos;
        let v = self.lossy(start..first_end);
        if !self.push(TokenKind::Operator, start, v) {
            return false;
        }
        for at in first_end..end {
            self.pos = at + 1;
            let v = self.lossy(at..self.pos);
            if !self.push(TokenKind::Operator, at, v) {
                return false;
            }
        }
        true
    }

    /// Where the first operator of `start..end` ends: trailing `+` and `-` are left for the next
    /// tokens unless an earlier character can only belong to an operator.
    fn without_trailing_sign(&self, start: usize, end: usize) -> usize {
        let sign = |i: usize| matches!(self.at(i), Some(b'+' | b'-'));
        if end <= start + 1 || !sign(end - 1) {
            return end;
        }
        let special = |i: usize| self.at(i).is_some_and(|c| b"~!@#^&|`?%".contains(&c));
        if (start..end - 1).any(special) {
            return end;
        }
        let mut end = end;
        while end > start + 1 && sign(end - 1) {
            end -= 1;
        }
        end
    }

    fn comment_starts_at(&self, i: usize) -> bool {
        match (self.at(i), self.at(i + 1)) {
            (Some(b'-'), Some(b'-')) => {
                !self.dialect.dash_comment_needs_space
                    || self
                        .at(i + 2)
                        .is_none_or(|c| c.is_ascii_whitespace() || c.is_ascii_control())
            }
            (Some(b'/'), Some(b'*')) => true,
            (Some(b'#'), _) => self.dialect.hash_comments,
            _ => false,
        }
    }

    fn skip_line(&mut self, end: usize) {
        while self.pos < end && self.at(self.pos) != Some(b'\n') {
            self.pos += 1;
        }
        self.out.comments += 1;
    }

    fn skip_block_comment(&mut self, end: usize) {
        self.pos += 2;
        let mut depth = 1usize;
        while self.pos < end {
            if self.at(self.pos) == Some(b'*') && self.at(self.pos + 1) == Some(b'/') {
                self.pos += 2;
                depth -= 1;
                if depth == 0 {
                    self.out.comments += 1;
                    return;
                }
                continue;
            }
            if self.dialect.nested_block_comments
                && self.at(self.pos) == Some(b'/')
                && self.at(self.pos + 1) == Some(b'*')
            {
                self.pos += 2;
                depth = depth.saturating_add(1);
                continue;
            }
            self.pos += 1;
        }
        self.out.comments += 1;
        self.out.unterminated = true;
    }

    /// `/*!50001 code */`: the content is tokenised as code. Returns false when the token
    /// limit was hit.
    fn executable_comment(&mut self, end: usize) -> bool {
        self.pos += 3;
        // Optional version number (5 or 6 digits).
        let digits_start = self.pos;
        while self.pos < end && self.at(self.pos).is_some_and(|c| c.is_ascii_digit()) {
            self.pos += 1;
        }
        if self.pos - digits_start > 6 {
            self.pos = digits_start;
        }
        let mut close = self.pos;
        let mut found = false;
        while close + 1 < end {
            if self.at(close) == Some(b'*') && self.at(close + 1) == Some(b'/') {
                found = true;
                break;
            }
            close += 1;
        }
        let inner_end = if found { close } else { end };
        self.out.comments += 1;
        self.run(inner_end);
        if self.out.truncated {
            return false;
        }
        if found {
            self.pos = close + 2;
        } else {
            self.pos = end;
            self.out.unterminated = true;
        }
        true
    }

    fn quoted(
        &mut self,
        start: usize,
        q: u8,
        kind: TokenKind,
        backslash: bool,
        end: usize,
    ) -> bool {
        self.pos += 1;
        let mut content: Vec<u8> = Vec::new();
        let mut closed = false;
        while self.pos < end {
            let Some(c) = self.at(self.pos) else { break };
            if backslash && c == b'\\' {
                if self.dialect.e_strings {
                    let rest = self.input.get(self.pos + 1..end).unwrap_or_default();
                    match e_escape(rest, &mut content) {
                        Ok(taken) => self.pos += 1 + taken,
                        // The server refuses it ([`crate::scan`]); the text is kept.
                        Err(_) => {
                            content.push(c);
                            self.pos += 1;
                        }
                    }
                    continue;
                }
                if let Some(n) = self.at(self.pos + 1).filter(|_| self.pos + 1 < end) {
                    content.push(unescape_byte(n));
                    self.pos += 2;
                    continue;
                }
                self.pos += 1;
                continue;
            }
            if c == q {
                if self.at(self.pos + 1) == Some(q) && self.pos + 1 < end {
                    content.push(q);
                    self.pos += 2;
                    continue;
                }
                self.pos += 1;
                closed = true;
                break;
            }
            content.push(c);
            self.pos += 1;
        }
        if !closed {
            self.out.unterminated = true;
        }
        let v = String::from_utf8_lossy(&content).into_owned();
        self.push(kind, start, v)
    }

    fn dollar(&mut self, start: usize, end: usize) -> bool {
        // $1 parameter.
        if self.at(start + 1).is_some_and(|c| c.is_ascii_digit()) {
            self.pos += 1;
            while self.pos < end && self.at(self.pos).is_some_and(|c| c.is_ascii_digit()) {
                self.pos += 1;
            }
            let v = self.lossy(start..self.pos);
            return self.push(TokenKind::Param, start, v);
        }
        // $tag$ … $tag$.
        let mut t = start + 1;
        while t < end
            && self
                .at(t)
                .is_some_and(|c| c.is_ascii_alphanumeric() || c == b'_')
        {
            t += 1;
        }
        if self.at(t) != Some(b'$') || t >= end {
            self.pos += 1;
            return self.push(TokenKind::Operator, start, "$".into());
        }
        let tag = self.input.get(start..=t).unwrap_or_default().to_vec();
        let body_start = t + 1;
        let mut i = body_start;
        while i < end {
            if self.input.get(i..i + tag.len()) == Some(tag.as_slice()) && i + tag.len() <= end {
                let v = self.lossy(body_start..i);
                self.pos = i + tag.len();
                return self.push(TokenKind::String, start, v);
            }
            i += 1;
        }
        self.out.unterminated = true;
        let v = self.lossy(body_start..end);
        self.pos = end;
        self.push(TokenKind::String, start, v)
    }

    fn variable(&mut self, start: usize, end: usize) -> bool {
        self.pos += 1;
        if self.at(self.pos) == Some(b'@') {
            self.pos += 1;
        }
        if let Some(q @ (b'\'' | b'"' | b'`')) = self.at(self.pos) {
            // @'quoted name'
            let qs = self.pos;
            let ok = self.quoted(qs, q, TokenKind::Variable, false, end);
            if let Some(last) = self.out.tokens.last_mut()
                && last.span.start == qs
            {
                let prefix = self.input.get(start..qs).unwrap_or_default();
                last.value = format!("{}{}", String::from_utf8_lossy(prefix), last.value)
                    .to_ascii_lowercase();
                last.span.start = start;
            }
            return ok;
        }
        while self.pos < end
            && self.at(self.pos).is_some_and(|c| {
                c.is_ascii_alphanumeric() || c == b'_' || c == b'$' || c == b'.' || c >= 0x80
            })
        {
            self.pos += 1;
        }
        let v = self.lossy(start..self.pos).to_ascii_lowercase();
        self.push(TokenKind::Variable, start, v)
    }

    fn number(&mut self, start: usize, end: usize) -> bool {
        if self.dialect.hex_0x
            && self.at(start) == Some(b'0')
            && matches!(self.at(start + 1), Some(b'x' | b'X'))
            && self.at(start + 2).is_some_and(|c| c.is_ascii_hexdigit())
        {
            self.pos += 2;
            while self.pos < end && self.at(self.pos).is_some_and(|c| c.is_ascii_hexdigit()) {
                self.pos += 1;
            }
            let v = self.lossy(start + 2..self.pos).to_ascii_lowercase();
            return self.push(TokenKind::Hex, start, v);
        }
        if self.dialect.hex_0x
            && self.at(start) == Some(b'0')
            && matches!(self.at(start + 1), Some(b'b'))
            && self.at(start + 2).is_some_and(|c| c == b'0' || c == b'1')
        {
            self.pos += 2;
            while self.pos < end && matches!(self.at(self.pos), Some(b'0' | b'1')) {
                self.pos += 1;
            }
            let v = self.lossy(start + 2..self.pos);
            return self.push(TokenKind::Bits, start, v);
        }
        let mut seen_dot = false;
        let mut seen_exp = false;
        while self.pos < end {
            let Some(c) = self.at(self.pos) else { break };
            if c.is_ascii_digit() || c == b'_' {
                self.pos += 1;
            } else if c == b'.' && !seen_dot && !seen_exp {
                // `1..2` is not a number followed by a number.
                if self.at(self.pos + 1) == Some(b'.') {
                    break;
                }
                seen_dot = true;
                self.pos += 1;
            } else if (c == b'e' || c == b'E') && !seen_exp {
                let next = self.at(self.pos + 1);
                let after = self.at(self.pos + 2);
                if next.is_some_and(|n| n.is_ascii_digit())
                    || (matches!(next, Some(b'+' | b'-'))
                        && after.is_some_and(|a| a.is_ascii_digit()))
                {
                    seen_exp = true;
                    self.pos += 2;
                } else {
                    break;
                }
            } else {
                break;
            }
        }
        if self.pos == start {
            self.pos += 1;
        }
        let v = self.lossy(start..self.pos).to_ascii_lowercase();
        self.push(TokenKind::Number, start, v)
    }

    fn word(&mut self, start: usize, end: usize) -> bool {
        let b = self.at(start).unwrap_or(0);
        let next = self.at(start + 1);
        // Prefixed strings: E'…', X'…', B'…', N'…', _charset'…'.
        if next == Some(b'\'') && start + 1 < end {
            match b {
                b'e' | b'E' if self.dialect.e_strings => {
                    self.pos += 1;
                    return self.quoted_as(start, TokenKind::String, true, end);
                }
                b'x' | b'X' => {
                    self.pos += 1;
                    return self.quoted_as(start, TokenKind::Hex, false, end);
                }
                b'b' | b'B' => {
                    self.pos += 1;
                    return self.quoted_as(start, TokenKind::Bits, false, end);
                }
                b'n' | b'N' => {
                    self.pos += 1;
                    return self.quoted_as(
                        start,
                        TokenKind::String,
                        self.dialect.backslash_escapes,
                        end,
                    );
                }
                _ => {}
            }
        }
        while self.pos < end && self.at(self.pos).is_some_and(is_ident_char) {
            self.pos += 1;
        }
        let v = self.lossy(start..self.pos).to_ascii_lowercase();
        self.push(TokenKind::Word, start, v)
    }

    fn quoted_as(&mut self, start: usize, kind: TokenKind, backslash: bool, end: usize) -> bool {
        let qs = self.pos;
        if !self.quoted(qs, b'\'', kind, backslash, end) {
            return false;
        }
        if let Some(last) = self.out.tokens.last_mut()
            && last.span.start == qs
        {
            last.span.start = start;
            if matches!(kind, TokenKind::Hex) {
                last.value = last.value.to_ascii_lowercase();
            }
        }
        true
    }
}

/// Why an escape of a PostgreSQL `E''` string is refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum EscapeFault {
    /// `\u` or `\U` without its four or eight hex digits, or past the last code point.
    Unicode,
    /// A surrogate without its other half: the offset of where it is missed, in the bytes
    /// after the backslash.
    Surrogate(usize),
}

/// Reads one backslash escape of a PostgreSQL `E''` string. `rest` is what follows the
/// backslash. Appends the bytes it stands for and returns how many bytes of `rest` it took:
/// `\b \f \n \r \t`, up to three octal digits, `\x` with up to two hex digits, `\uXXXX`,
/// `\UXXXXXXXX` (surrogate pairs joined), any other character for itself.
pub(crate) fn e_escape(rest: &[u8], out: &mut Vec<u8>) -> Result<usize, EscapeFault> {
    // The number of up to `max` digits at `rest[from..]`, and how many there are.
    let digits = |from: usize, max: usize, radix: u32| {
        let mut value = 0u32;
        let mut count = 0;
        for &b in rest.iter().skip(from).take(max) {
            let Some(d) = char::from(b).to_digit(radix) else {
                break;
            };
            value = value.wrapping_mul(radix).wrapping_add(d);
            count += 1;
        }
        (value, count)
    };
    // A `uXXXX` or `UXXXXXXXX` at `rest[from..]`: (code point, bytes taken).
    let code_point = |from: usize| {
        let width = match rest.get(from) {
            Some(b'u') => 4,
            Some(b'U') => 8,
            _ => return None,
        };
        let (value, count) = digits(from + 1, width, 16);
        (count == width).then_some((value, 1 + width))
    };
    let Some(&first) = rest.first() else {
        return Ok(0);
    };
    let byte = match first {
        b'b' => 0x08,
        b'f' => 0x0c,
        b'n' => b'\n',
        b'r' => b'\r',
        b't' => b'\t',
        b'0'..=b'7' => {
            let (value, count) = digits(0, 3, 8);
            out.push(value.to_le_bytes()[0]);
            return Ok(count);
        }
        b'x' => {
            let (value, count) = digits(1, 2, 16);
            if count == 0 {
                out.push(first);
            } else {
                out.push(value.to_le_bytes()[0]);
            }
            return Ok(1 + count);
        }
        b'u' | b'U' => {
            let (mut value, mut taken) = code_point(0).ok_or(EscapeFault::Unicode)?;
            if (0xd800..0xdc00).contains(&value) {
                let low = rest
                    .get(taken)
                    .filter(|b| **b == b'\\')
                    .and_then(|_| code_point(taken + 1))
                    .filter(|(low, _)| (0xdc00..0xe000).contains(low));
                let Some((low, more)) = low else {
                    return Err(EscapeFault::Surrogate(taken));
                };
                value = 0x1_0000 + ((value - 0xd800) << 10) + (low - 0xdc00);
                taken += 1 + more;
            } else if (0xdc00..0xe000).contains(&value) {
                return Err(EscapeFault::Surrogate(0));
            }
            let c = char::from_u32(value).ok_or(EscapeFault::Unicode)?;
            out.extend_from_slice(c.encode_utf8(&mut [0; 4]).as_bytes());
            return Ok(taken);
        }
        other => other,
    };
    out.push(byte);
    Ok(1)
}

pub(crate) fn unescape_byte(n: u8) -> u8 {
    match n {
        b'n' => b'\n',
        b't' => b'\t',
        b'r' => b'\r',
        b'0' => 0,
        b'b' => 0x08,
        b'Z' => 0x1a,
        other => other,
    }
}

/// One statement found by [`split_statements`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StatementSpan {
    /// Byte range of the statement text, trimmed of surrounding whitespace, without the `;`.
    pub text: Range<usize>,
    /// Token index range.
    pub tokens: Range<usize>,
}

/// Splits tokenised input into statements at top-level `;`. Empty statements are dropped.
///
/// With [`Dialect::compound_bodies`], `;` inside `BEGIN … END` of a `CREATE` statement does not
/// split (a heuristic for stored programs).
pub fn split_statements(input: &[u8], toks: &Tokens, dialect: &Dialect) -> Vec<StatementSpan> {
    let mut out = Vec::new();
    let mut first = 0usize;
    let mut text_start = 0usize;
    let mut depth = 0usize;
    let tokens = &toks.tokens;
    let mut i = 0usize;
    while i < tokens.len() {
        let Some(t) = tokens.get(i) else { break };
        if dialect.compound_bodies && t.kind == TokenKind::Word {
            let starts_create = tokens.get(first).is_some_and(|f| f.is_word("create"));
            if starts_create && t.value == "begin" {
                let next_is_semi = tokens.get(i + 1).is_none_or(|n| n.is_punct(";"));
                if !next_is_semi || depth > 0 {
                    depth = depth.saturating_add(1);
                }
            } else if depth > 0 && t.value == "end" {
                let closes_other = tokens.get(i + 1).is_some_and(|n| {
                    n.kind == TokenKind::Word
                        && matches!(
                            n.value.as_str(),
                            "if" | "loop" | "while" | "case" | "repeat"
                        )
                });
                if !closes_other {
                    depth -= 1;
                }
            }
        }
        if t.is_punct(";") && depth == 0 {
            let text_end = t.span.start.min(input.len());
            push_span(input, text_start..text_end, first..i, &mut out);
            first = i + 1;
            text_start = t.span.end.min(input.len());
        }
        i += 1;
    }
    let end = if toks.truncated {
        // Past the token limit: stop the text where tokenisation stopped.
        tokens
            .last()
            .map_or(input.len(), |t| t.span.end.min(input.len()))
    } else {
        input.len()
    };
    push_span(input, text_start..end, first..tokens.len(), &mut out);
    out
}

/// Adds a statement whose text runs from the previous separator to the next one (comments
/// kept, surrounding whitespace trimmed). Pieces without tokens are dropped.
fn push_span(input: &[u8], text: Range<usize>, r: Range<usize>, out: &mut Vec<StatementSpan>) {
    if r.start >= r.end || text.start >= text.end {
        return;
    }
    let Some(slice) = input.get(text.clone()) else {
        return;
    };
    let lead = slice.iter().take_while(|b| b.is_ascii_whitespace()).count();
    let trail = slice
        .iter()
        .rev()
        .take_while(|b| b.is_ascii_whitespace())
        .count();
    let start = text.start.saturating_add(lead);
    let end = text.end.saturating_sub(trail).max(start);
    out.push(StatementSpan {
        text: start..end,
        tokens: r,
    });
}

/// Normalised form of a token sequence: comments removed, whitespace collapsed, keywords and
/// unquoted identifiers in lower case, strings re-quoted canonically, and a trailing `;`
/// dropped. With `literals`, every literal and parameter becomes `?`.
pub fn normalize(tokens: &[Token], dialect: &Dialect, literals: bool) -> String {
    let mut out = String::new();
    let toks: &[Token] = match tokens.last() {
        Some(t) if t.is_punct(";") => tokens.get(..tokens.len() - 1).unwrap_or_default(),
        _ => tokens,
    };
    let mut prev_no_space_after = true;
    let mut prev_word = false;
    for t in toks {
        let punct = matches!(t.kind, TokenKind::Punct | TokenKind::Operator);
        let no_space_before = punct
            && (matches!(t.value.as_str(), "," | ")" | "." | ";" | "]" | "::")
                || (t.value == "(" && prev_word));
        prev_word = matches!(t.kind, TokenKind::Word | TokenKind::QuotedIdent);
        if !out.is_empty() && !no_space_before && !prev_no_space_after {
            out.push(' ');
        }
        prev_no_space_after = matches!(t.kind, TokenKind::Punct | TokenKind::Operator)
            && matches!(t.value.as_str(), "(" | "." | "[" | "::");
        if literals && t.is_literal_or_param() {
            out.push('?');
            continue;
        }
        match t.kind {
            TokenKind::String => {
                out.push('\'');
                out.push_str(&t.value.replace('\'', "''"));
                out.push('\'');
            }
            TokenKind::QuotedIdent => {
                let q = dialect.identifier_quote;
                out.push(q);
                out.push_str(&t.value.replace(q, &format!("{q}{q}")));
                out.push(q);
            }
            TokenKind::Hex => {
                out.push_str("x'");
                out.push_str(&t.value);
                out.push('\'');
            }
            TokenKind::Bits => {
                out.push_str("b'");
                out.push_str(&t.value);
                out.push('\'');
            }
            _ => out.push_str(&t.value),
        }
    }
    out
}

/// Tokenises and normalises `text` in one step.
pub fn normalize_text(text: &str, dialect: &Dialect, literals: bool, max_tokens: usize) -> String {
    let mut toks = tokenize(text.as_bytes(), dialect, max_tokens);
    join_continued(text.as_bytes(), &mut toks.tokens, dialect);
    normalize(&toks.tokens, dialect, literals)
}

/// Makes one token of the string literals the product reads as one: a quoted string followed
/// by a plain one behind white space (and `--` comments) that holds a line break. Only for
/// dialects that continue strings so ([`Dialect::join_continued_strings`]).
pub fn join_continued(input: &[u8], tokens: &mut Vec<Token>, dialect: &Dialect) {
    if !dialect.join_continued_strings {
        return;
    }
    let quoted = |t: &Token| {
        t.kind == TokenKind::String && input.get(t.span.start).is_some_and(|c| *c != b'$')
    };
    let mut out: Vec<Token> = Vec::with_capacity(tokens.len());
    for t in tokens.drain(..) {
        if let Some(last) = out.last_mut()
            && quoted(last)
            && t.kind == TokenKind::String
            && input.get(t.span.start) == Some(&b'\'')
            && input
                .get(last.span.end..t.span.start)
                .is_some_and(joins_lines)
        {
            last.value.push_str(&t.value);
            last.span.end = t.span.end;
            continue;
        }
        out.push(t);
    }
    *tokens = out;
}

/// Whether PostgreSQL joins two strings with only `gap` between them: blanks and `--`
/// comments, with a new line among them.
pub(crate) fn joins_lines(mut gap: &[u8]) -> bool {
    let mut line = false;
    loop {
        gap = match gap {
            [] => return line,
            [b'\n' | b'\r', rest @ ..] => {
                line = true;
                rest
            }
            [b' ' | b'\t' | 0x0b | 0x0c, rest @ ..] => rest,
            [b'-', b'-', rest @ ..] => {
                let end = rest.iter().position(|c| matches!(c, b'\n' | b'\r'));
                rest.get(end.unwrap_or(rest.len())..).unwrap_or_default()
            }
            _ => return false,
        };
    }
}

/// Decodes hexadecimal digits (odd length: a leading `0` is assumed, as MySQL does for `0x`).
pub fn decode_hex(digits: &str) -> Option<Vec<u8>> {
    let d = digits.as_bytes();
    let mut out = Vec::with_capacity(d.len() / 2 + 1);
    let mut i = 0;
    if d.len() % 2 == 1 {
        out.push(hex_val(*d.first()?)?);
        i = 1;
    }
    while i < d.len() {
        let hi = hex_val(*d.get(i)?)?;
        let lo = hex_val(*d.get(i + 1)?)?;
        out.push((hi << 4) | lo);
        i += 2;
    }
    Some(out)
}

fn hex_val(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn kinds(s: &str, d: &Dialect) -> Vec<(TokenKind, String)> {
        tokenize(s.as_bytes(), d, 1000)
            .tokens
            .into_iter()
            .map(|t| (t.kind, t.value))
            .collect()
    }

    #[test]
    fn postgres_tokens() {
        let k = kinds(
            "SELECT \"Name\", E'a\\nb', $$x;y$$, $1::int FROM t -- c\n/* a /* b */ c */;",
            &Dialect::POSTGRES,
        );
        assert_eq!(
            k,
            vec![
                (TokenKind::Word, "select".into()),
                (TokenKind::QuotedIdent, "Name".into()),
                (TokenKind::Punct, ",".into()),
                (TokenKind::String, "a\nb".into()),
                (TokenKind::Punct, ",".into()),
                (TokenKind::String, "x;y".into()),
                (TokenKind::Punct, ",".into()),
                (TokenKind::Param, "$1".into()),
                (TokenKind::Operator, "::".into()),
                (TokenKind::Word, "int".into()),
                (TokenKind::Word, "from".into()),
                (TokenKind::Word, "t".into()),
                (TokenKind::Punct, ";".into()),
            ]
        );
    }

    #[test]
    fn mysql_tokens() {
        let k = kinds(
            "select `a`, \"s\\'q\", 0xCAFE, x'00', @@version, @v #c\n/*!40101 SET x=1*/ --x",
            &Dialect::MYSQL,
        );
        assert_eq!(
            k,
            vec![
                (TokenKind::Word, "select".into()),
                (TokenKind::QuotedIdent, "a".into()),
                (TokenKind::Punct, ",".into()),
                (TokenKind::String, "s'q".into()),
                (TokenKind::Punct, ",".into()),
                (TokenKind::Hex, "cafe".into()),
                (TokenKind::Punct, ",".into()),
                (TokenKind::Hex, "00".into()),
                (TokenKind::Punct, ",".into()),
                (TokenKind::Variable, "@@version".into()),
                (TokenKind::Punct, ",".into()),
                (TokenKind::Variable, "@v".into()),
                (TokenKind::Word, "set".into()),
                (TokenKind::Word, "x".into()),
                (TokenKind::Operator, "=".into()),
                (TokenKind::Number, "1".into()),
                (TokenKind::Operator, "--".into()),
                (TokenKind::Word, "x".into()),
            ]
        );
    }

    #[test]
    fn split_and_normalize() {
        let s = b"  select 1 ;; SELECT  'a''b' ,2 ; ";
        let t = tokenize(s, &Dialect::POSTGRES, 100);
        let spans = split_statements(s, &t, &Dialect::POSTGRES);
        assert_eq!(spans.len(), 2);
        assert_eq!(&s[spans[0].text.clone()], b"select 1");
        assert_eq!(&s[spans[1].text.clone()], b"SELECT  'a''b' ,2");
        let toks = &t.tokens[spans[1].tokens.clone()];
        assert_eq!(
            normalize(toks, &Dialect::POSTGRES, false),
            "select 'a''b', 2"
        );
        assert_eq!(normalize(toks, &Dialect::POSTGRES, true), "select ?, ?");
        assert_eq!(
            normalize_text(
                "SELECT * FROM pg_catalog.pg_user WHERE f(x) = 1;",
                &Dialect::POSTGRES,
                false,
                100
            ),
            "select * from pg_catalog.pg_user where f(x) = 1"
        );
        // Comments around a statement stay in its text.
        let s = b"/* tool */ select 1 -- tail\n; select 2 ";
        let t = tokenize(s, &Dialect::POSTGRES, 100);
        let spans = split_statements(s, &t, &Dialect::POSTGRES);
        assert_eq!(&s[spans[0].text.clone()], b"/* tool */ select 1 -- tail");
        assert_eq!(&s[spans[1].text.clone()], b"select 2");
    }

    #[test]
    fn compound_body_not_split() {
        let s = b"CREATE PROCEDURE p() BEGIN SELECT 1; IF x THEN SELECT 2; END IF; END; SELECT 3";
        let t = tokenize(s, &Dialect::MYSQL, 100);
        let spans = split_statements(s, &t, &Dialect::MYSQL);
        assert_eq!(spans.len(), 2);
        assert_eq!(&s[spans[1].text.clone()], b"SELECT 3");
        let s2 = b"BEGIN; SELECT 1";
        let t2 = tokenize(s2, &Dialect::MYSQL, 100);
        assert_eq!(split_statements(s2, &t2, &Dialect::MYSQL).len(), 2);
    }

    #[test]
    fn limits_and_unterminated() {
        let t = tokenize(b"select 'abc", &Dialect::POSTGRES, 100);
        assert!(t.unterminated);
        let t = tokenize(b"a b c d e", &Dialect::POSTGRES, 3);
        assert!(t.truncated);
        assert_eq!(t.tokens.len(), 3);
    }

    /// The split of `scan.l`, one operator at a time over the whole rest of the run. Quadratic:
    /// only for comparing small inputs.
    fn operators_one_at_a_time(mut run: &[u8]) -> Vec<String> {
        let sign = |c: &u8| matches!(c, b'+' | b'-');
        let special = |c: &u8| b"~!@#^&|`?%".contains(c);
        let mut out = Vec::new();
        while !run.is_empty() {
            let mut n = run.len();
            if n > 1 && sign(&run[n - 1]) && !run[..n - 1].iter().any(special) {
                n -= 1;
                while n > 1 && sign(&run[n - 1]) {
                    n -= 1;
                }
            }
            out.push(String::from_utf8_lossy(&run[..n]).into_owned());
            run = &run[n..];
        }
        out
    }

    #[test]
    fn escape_strings_are_decoded() {
        let value = |sql: &str| {
            tokenize(sql.as_bytes(), &Dialect::POSTGRES, 100).tokens[0]
                .value
                .clone()
        };
        assert_eq!(value(r"E'p\x61s\163w\u0064\U00000021'"), "passwd!");
        assert_eq!(value(r"E'\b\f\n\r\t\\\'\q\x|'"), "\x08\x0c\n\r\t\\'qx|");
        assert_eq!(value(r"E'\303\251\uD83D\uDE00'"), "\u{e9}\u{1f600}");
        // Refused escapes keep their text, and an ordinary string has none.
        assert_eq!(value(r"E'\u00'"), r"\u00");
        assert_eq!(value(r"'\x61'"), r"\x61");
        let mut out = Vec::new();
        assert_eq!(
            e_escape(b"uD800'", &mut out),
            Err(EscapeFault::Surrogate(5))
        );
        assert_eq!(e_escape(b"U00110000", &mut out), Err(EscapeFault::Unicode));
    }

    /// Runs of operator characters are read in one pass: a quadratic reading takes minutes on
    /// these, a linear one well under a second.
    #[test]
    fn long_operator_runs_are_read_once() {
        for unit in ["+-", "+", "-+", "*+-", "=-+", "<+", "~-+", "@"] {
            let text = unit.repeat(32 * 1024 / unit.len());
            let start = std::time::Instant::now();
            let t = tokenize(text.as_bytes(), &Dialect::POSTGRES, 1 << 16);
            assert!(!t.truncated);
            assert_eq!(
                t.tokens.iter().map(|t| t.value.len()).sum::<usize>(),
                text.len(),
                "{unit}"
            );
            assert!(
                start.elapsed() < std::time::Duration::from_secs(10),
                "{unit}: {:?}",
                start.elapsed()
            );
        }
        // The token limit holds inside a run of signs.
        let t = tokenize(&b"+".repeat(100), &Dialect::POSTGRES, 7);
        assert!(t.truncated);
        assert_eq!(t.tokens.len(), 7);
    }

    proptest::proptest! {
        #[test]
        fn no_escape_reads_past_its_input(rest in "[\\\\0-9a-fA-FuUxq' é]{0,24}") {
            let mut out = Vec::new();
            if let Ok(n) = e_escape(rest.as_bytes(), &mut out) {
                proptest::prop_assert!(n <= rest.len());
                proptest::prop_assert!(out.len() <= 4);
            }
        }

        /// The operators of a run are those `scan.l` finds one at a time.
        #[test]
        fn operator_runs_split_as_one_at_a_time(run in "[-+*<>=~!@#%^&|`?]{1,24}") {
            // A comment start ends the run: none in these.
            proptest::prop_assume!(!run.contains("--"));
            let found: Vec<String> = tokenize(run.as_bytes(), &Dialect::POSTGRES, 100)
                .tokens
                .into_iter()
                .map(|t| t.value)
                .collect();
            proptest::prop_assert_eq!(found, operators_one_at_a_time(run.as_bytes()));
        }
    }

    #[test]
    fn hex_decode() {
        assert_eq!(decode_hex("cafe"), Some(vec![0xca, 0xfe]));
        assert_eq!(decode_hex("abc"), Some(vec![0x0a, 0xbc]));
        assert_eq!(decode_hex("zz"), None);
        assert_eq!(decode_hex(""), Some(vec![]));
    }
}
