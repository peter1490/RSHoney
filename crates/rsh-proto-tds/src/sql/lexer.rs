//! A tolerant T-SQL tokenizer. It never fails: unterminated strings, identifiers and comments
//! run to the end of the input. Nothing is ever executed or evaluated.

use serde::{Deserialize, Serialize};

/// Token kinds.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    /// Keyword or bare identifier (including `#temp` names).
    Word,
    /// `[identifier]` or `"identifier"`.
    Delimited,
    /// `'string'` or `N'string'`.
    String,
    /// Number.
    Number,
    /// `0x…` binary literal.
    Binary,
    /// `@variable`.
    Variable,
    /// `@@system_variable`.
    SystemVariable,
    /// Punctuation or operator character.
    Punct,
}

/// One token.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Token {
    /// Kind.
    pub kind: Kind,
    /// Text as written.
    pub raw: String,
    /// Value: upper-cased name for words, variables and delimited identifiers; unescaped
    /// content for strings.
    pub value: String,
    /// `N'…'` string.
    pub national: bool,
}

impl Token {
    /// A word with this (upper-case) value.
    pub fn is_word(&self, w: &str) -> bool {
        self.kind == Kind::Word && self.value == w
    }

    /// A punctuation token.
    pub fn is_punct(&self, c: char) -> bool {
        self.kind == Kind::Punct && self.raw.len() == c.len_utf8() && self.raw.starts_with(c)
    }

    /// An identifier-like token (word or delimited).
    pub fn is_name(&self) -> bool {
        matches!(self.kind, Kind::Word | Kind::Delimited)
    }
}

/// Result of tokenizing.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Lexed {
    /// Tokens (comments and whitespace dropped).
    pub tokens: Vec<Token>,
    /// The token limit was reached; the rest was not tokenized.
    pub truncated: bool,
    /// An unterminated string, identifier or comment ran to the end.
    pub unterminated: bool,
    /// It was a comment, of which no token is left.
    pub open_comment: bool,
}

fn is_word_start(c: char) -> bool {
    c.is_alphabetic() || c == '_' || c == '#'
}

fn is_word_char(c: char) -> bool {
    c.is_alphanumeric() || matches!(c, '_' | '#' | '$' | '@')
}

/// Tokenizes `sql`, keeping at most `max_tokens` tokens.
pub fn lex(sql: &str, max_tokens: usize) -> Lexed {
    let chars: Vec<char> = sql.chars().collect();
    let mut out = Lexed::default();
    let mut i = 0usize;
    let n = chars.len();
    let at = |k: usize| chars.get(k).copied();
    while i < n {
        if out.tokens.len() >= max_tokens {
            out.truncated = true;
            break;
        }
        let c = chars[i];
        if c.is_whitespace() {
            i += 1;
            continue;
        }
        if c == '-' && at(i + 1) == Some('-') {
            while i < n && chars[i] != '\n' {
                i += 1;
            }
            continue;
        }
        if c == '/' && at(i + 1) == Some('*') {
            let mut depth = 0usize;
            let mut closed = false;
            while i < n {
                if chars[i] == '/' && at(i + 1) == Some('*') {
                    depth += 1;
                    i += 2;
                } else if chars[i] == '*' && at(i + 1) == Some('/') {
                    depth = depth.saturating_sub(1);
                    i += 2;
                    if depth == 0 {
                        closed = true;
                        break;
                    }
                } else {
                    i += 1;
                }
            }
            if !closed {
                out.unterminated = true;
                out.open_comment = true;
            }
            continue;
        }
        let start = i;
        let national = (c == 'N' || c == 'n') && at(i + 1) == Some('\'');
        if c == '\'' || national {
            if national {
                i += 1;
            }
            i += 1;
            let mut value = String::new();
            let mut closed = false;
            while i < n {
                if chars[i] == '\'' {
                    if at(i + 1) == Some('\'') {
                        value.push('\'');
                        i += 2;
                        continue;
                    }
                    i += 1;
                    closed = true;
                    break;
                }
                value.push(chars[i]);
                i += 1;
            }
            out.unterminated |= !closed;
            out.tokens.push(Token {
                kind: Kind::String,
                raw: chars[start..i].iter().collect(),
                value,
                national,
            });
            continue;
        }
        if c == '[' || c == '"' {
            let close = if c == '[' { ']' } else { '"' };
            i += 1;
            let mut value = String::new();
            let mut closed = false;
            while i < n {
                if chars[i] == close {
                    if at(i + 1) == Some(close) {
                        value.push(close);
                        i += 2;
                        continue;
                    }
                    i += 1;
                    closed = true;
                    break;
                }
                value.push(chars[i]);
                i += 1;
            }
            out.unterminated |= !closed;
            out.tokens.push(Token {
                kind: Kind::Delimited,
                raw: chars[start..i].iter().collect(),
                value: value.to_uppercase(),
                national: false,
            });
            continue;
        }
        if c == '0' && matches!(at(i + 1), Some('x' | 'X')) {
            i += 2;
            while i < n && chars[i].is_ascii_hexdigit() {
                i += 1;
            }
            let raw: String = chars[start..i].iter().collect();
            out.tokens.push(Token {
                kind: Kind::Binary,
                value: raw.to_lowercase(),
                raw,
                national: false,
            });
            continue;
        }
        if c.is_ascii_digit() || (c == '.' && at(i + 1).is_some_and(|d| d.is_ascii_digit())) {
            while i < n && (chars[i].is_ascii_digit() || chars[i] == '.') {
                i += 1;
            }
            if i < n && matches!(chars[i], 'e' | 'E') {
                i += 1;
                if i < n && matches!(chars[i], '+' | '-') {
                    i += 1;
                }
                while i < n && chars[i].is_ascii_digit() {
                    i += 1;
                }
            }
            let raw: String = chars[start..i].iter().collect();
            out.tokens.push(Token {
                kind: Kind::Number,
                value: raw.clone(),
                raw,
                national: false,
            });
            continue;
        }
        if c == '@' {
            let system = at(i + 1) == Some('@');
            i += if system { 2 } else { 1 };
            while i < n && is_word_char(chars[i]) {
                i += 1;
            }
            let raw: String = chars[start..i].iter().collect();
            out.tokens.push(Token {
                kind: if system {
                    Kind::SystemVariable
                } else {
                    Kind::Variable
                },
                value: raw.to_uppercase(),
                raw,
                national: false,
            });
            continue;
        }
        if is_word_start(c) {
            while i < n && is_word_char(chars[i]) {
                i += 1;
            }
            let raw: String = chars[start..i].iter().collect();
            out.tokens.push(Token {
                kind: Kind::Word,
                value: raw.to_uppercase(),
                raw,
                national: false,
            });
            continue;
        }
        i += 1;
        out.tokens.push(Token {
            kind: Kind::Punct,
            raw: c.to_string(),
            value: c.to_string(),
            national: false,
        });
    }
    out
}

fn simple_identifier(s: &str) -> bool {
    let mut chars = s.chars();
    chars.next().is_some_and(is_word_start) && chars.all(is_word_char)
}

/// Whether a quoted token was closed; `raw` still starts with its opening quote.
fn closed(t: &Token, close: char) -> bool {
    let mut chars = t.raw.chars().skip(1 + usize::from(t.national)).peekable();
    while let Some(c) = chars.next() {
        if c == close && chars.next_if_eq(&close).is_none() {
            return true;
        }
    }
    false
}

/// The canonical text of a lexed batch. A comment that is never closed leaves its opening,
/// so that the text never reads like one without it.
pub fn normalize_lexed(lexed: &Lexed) -> String {
    let mut out = normalize(&lexed.tokens);
    if lexed.open_comment {
        if !out.is_empty() {
            out.push(' ');
        }
        out.push_str("/*");
    }
    out
}

/// Canonical text of a batch for matching: comments dropped, whitespace collapsed, names and
/// keywords upper-cased, simple delimited identifiers unwrapped, literals kept verbatim,
/// trailing semicolons removed. A quote that is never closed is kept as written, so that the
/// text never reads like the closed one.
pub fn normalize(tokens: &[Token]) -> String {
    let mut parts: Vec<String> = tokens
        .iter()
        .map(|t| match t.kind {
            Kind::Word | Kind::Variable | Kind::SystemVariable | Kind::Number | Kind::Punct => {
                t.value.clone()
            }
            Kind::Binary => t.value.clone(),
            Kind::Delimited => {
                if !closed(t, if t.raw.starts_with('[') { ']' } else { '"' }) {
                    t.raw.to_uppercase()
                } else if simple_identifier(&t.value) {
                    t.value.clone()
                } else {
                    format!("[{}]", t.value.replace(']', "]]"))
                }
            }
            Kind::String if !closed(t, '\'') => t.raw.clone(),
            Kind::String => format!(
                "{}'{}'",
                if t.national { "N" } else { "" },
                t.value.replace('\'', "''")
            ),
        })
        .collect();
    while parts.last().is_some_and(|p| p == ";") {
        parts.pop();
    }
    let mut out = String::new();
    let mut prev: Option<&str> = None;
    for p in &parts {
        let no_space = match prev {
            None => true,
            Some(pv) => {
                matches!(p.as_str(), "," | "(" | ")" | "." | ";") || matches!(pv, "(" | ".")
            }
        };
        if !no_space {
            out.push(' ');
        }
        out.push_str(p);
        prev = Some(p);
    }
    out
}

/// The names given with `AS`, as written (delimiters taken off), in order.
pub fn aliases(tokens: &[Token]) -> Vec<&str> {
    tokens
        .windows(2)
        .filter_map(|w| match w {
            [word, name] if word.is_word("AS") && name.kind == Kind::Word => Some(&*name.raw),
            [word, name] if word.is_word("AS") && name.kind == Kind::Delimited => {
                let close = if name.raw.starts_with('[') { ']' } else { '"' };
                name.raw.get(1..)?.strip_suffix(close)
            }
            _ => None,
        })
        .collect()
}

/// Splits tokens into statements at `;`.
pub fn split_semicolons(tokens: &[Token]) -> Vec<&[Token]> {
    tokens
        .split(|t| t.is_punct(';'))
        .filter(|s| !s.is_empty())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tokenizes_tsql() {
        let l = lex(
            "EXEC master..xp_cmdshell N'whoami /all'; -- c\n/* x /* y */ */ SELECT [a b], @@VERSION, 0xFF, 1.5e3, @v, 'it''s'",
            1000,
        );
        assert!(!l.unterminated);
        let kinds: Vec<Kind> = l.tokens.iter().map(|t| t.kind).collect();
        assert_eq!(
            kinds[..6],
            [
                Kind::Word,
                Kind::Word,
                Kind::Punct,
                Kind::Punct,
                Kind::Word,
                Kind::String
            ]
        );
        assert_eq!(l.tokens[5].value, "whoami /all");
        assert!(l.tokens[5].national);
        assert!(
            l.tokens
                .iter()
                .any(|t| t.kind == Kind::SystemVariable && t.value == "@@VERSION")
        );
        assert!(
            l.tokens
                .iter()
                .any(|t| t.kind == Kind::String && t.value == "it's")
        );
        assert!(
            l.tokens
                .iter()
                .any(|t| t.kind == Kind::Delimited && t.value == "A B")
        );
    }

    #[test]
    fn normalizes() {
        let a = normalize(&lex("select  @@version ;", 100).tokens);
        let b = normalize(&lex("SELECT\n\t@@VERSION -- hi", 100).tokens);
        assert_eq!(a, "SELECT @@VERSION");
        assert_eq!(a, b);
        assert_eq!(
            normalize(
                &lex(
                    "select name from [master].sys.databases where x = N'A''b'",
                    100
                )
                .tokens
            ),
            "SELECT NAME FROM MASTER.SYS.DATABASES WHERE X = N'A''b'"
        );
        assert_eq!(
            normalize(&lex("exec sp_who( 1 , 2 )", 100).tokens),
            "EXEC SP_WHO(1, 2)"
        );
    }

    #[test]
    fn unterminated_quotes_do_not_read_like_closed_ones() {
        let n = |text: &str| normalize(&lex(text, 100).tokens);
        for (open, closed) in [
            ("SELECT 'abc", "SELECT 'abc'"),
            ("SELECT N'abc", "SELECT N'abc'"),
            ("SELECT 'it''", "SELECT 'it'''"),
            ("SELECT [abc", "SELECT [abc]"),
            ("SELECT \"abc", "SELECT \"abc\""),
        ] {
            assert_ne!(n(open), n(closed), "{open}");
        }
        assert_eq!(n("SELECT 'it'''"), "SELECT 'it'''");
        assert_eq!(n("select 'abc"), "SELECT 'abc");
    }

    #[test]
    fn tolerant_of_garbage() {
        let l = lex("'unterminated", 10);
        assert!(l.unterminated);
        let l = lex("/* open", 10);
        assert!(l.unterminated);
        assert!(l.tokens.is_empty());
        let l = lex(&"a ".repeat(100), 10);
        assert!(l.truncated);
        assert_eq!(l.tokens.len(), 10);
    }
}
