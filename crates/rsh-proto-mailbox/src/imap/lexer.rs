//! The check of a command line as far as it has arrived, for personas with
//! `syntax.streaming_checks`: a server that reads its input as it comes refuses a byte that
//! cannot be where it is before the line has ended.
//!
//! Only what no later byte can put right is reported; an unfinished line that may still
//! become a command yields nothing. The bytes are those of one line without its LF (the
//! trailing CR may be present in an unfinished one), or of a whole command with its
//! literals.

/// Why a line is refused. [`LexError::reason`] is the key of `errors.argument_errors`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum LexError {
    /// A byte no tag may hold.
    Tag,
    /// A control or 8-bit byte in the command name.
    Name,
    /// A byte no atom may hold.
    AtomByte,
    /// An 8-bit byte in an atom.
    Atom8Bit,
    /// NUL in a quoted string.
    NulInString,
    /// CR that is not followed by LF.
    BareCr,
    /// `)` that closes nothing.
    UnexpectedParen,
    /// `{` not followed by a number and `}`.
    LiteralSize,
    /// Bytes between a literal marker and the end of the line; `sync`: the marker asked for
    /// a continuation.
    LiteralEnd { sync: bool },
}

impl LexError {
    pub(crate) fn reason(self) -> &'static str {
        match self {
            Self::Tag => "missing_tag",
            Self::Name => "missing_command",
            Self::AtomByte => "invalid_atom_byte",
            Self::Atom8Bit => "atom_8bit",
            Self::NulInString => "nul_in_string",
            Self::BareCr => "bare_cr",
            Self::UnexpectedParen => "unexpected_paren",
            Self::LiteralSize => "invalid_literal_size",
            Self::LiteralEnd { .. } => "missing_lf_after_literal",
        }
    }
}

/// Commands that read no arguments once the client is authenticated.
const NO_ARGUMENTS: &[&str] = &[
    "CAPABILITY",
    "CHECK",
    "CLOSE",
    "EXPUNGE",
    "IDLE",
    "LOGOUT",
    "NAMESPACE",
    "NOOP",
    "STARTTLS",
    "UNSELECT",
];

/// What the check of a line depends on.
pub(crate) struct Context<'a> {
    pub pre_login: bool,
    /// 8-bit atoms are accepted.
    pub utf8: bool,
    /// The verbs of the current state.
    pub commands: &'a [String],
    pub case_insensitive: bool,
}

/// The error of a line, whole or as far as it has arrived. Before login the arguments of
/// every command are read; after it, those of a command that the state takes and that has
/// some.
pub(crate) fn check(line: &[u8], cx: &Context<'_>) -> Option<LexError> {
    if let Some(e) = head(line) {
        return Some(e);
    }
    let (_, name, from) = split(line);
    if !cx.pre_login {
        let mut name = String::from_utf8_lossy(name).into_owned();
        if cx.case_insensitive {
            name.make_ascii_uppercase();
        }
        if NO_ARGUMENTS.contains(&name.as_str()) || !cx.commands.contains(&name) {
            return None;
        }
    }
    arguments(line, from, cx.utf8)
}

fn is_tag_byte(b: u8) -> bool {
    b.is_ascii_graphic() && !matches!(b, b'(' | b')' | b'{' | b'%' | b'*' | b'"' | b'\\' | b'+')
}

/// The tag (empty when the line does not start with one), the command name and where the
/// arguments start.
pub(crate) fn split(line: &[u8]) -> (&[u8], &[u8], usize) {
    let tag_end = line
        .iter()
        .position(|&b| !is_tag_byte(b))
        .unwrap_or(line.len());
    let tag = line.get(..tag_end).unwrap_or(&[]);
    if line.get(tag_end) != Some(&b' ') {
        return (tag, &[], tag_end);
    }
    let start = tag_end.saturating_add(1);
    let rest = line.get(start..).unwrap_or(&[]);
    let len = rest
        .iter()
        .position(|&b| matches!(b, b' ' | b'\r' | b'\n'))
        .unwrap_or(rest.len());
    let name = rest.get(..len).unwrap_or(&[]);
    (tag, name, start.saturating_add(len))
}

/// Errors of the tag and the command name.
pub(crate) fn head(line: &[u8]) -> Option<LexError> {
    let tag_end = line.iter().position(|&b| !is_tag_byte(b))?;
    match line.get(tag_end) {
        Some(b' ') => {}
        Some(b'\r' | b'\n') | None => return None,
        Some(_) => return Some(LexError::Tag),
    }
    let (_, name, _) = split(line);
    name.iter()
        .any(|&b| !(0x20..0x7F).contains(&b))
        .then_some(LexError::Name)
}

/// The first lexical error of the arguments that start at `from`. `utf8`: 8-bit atoms are
/// accepted.
pub(crate) fn arguments(line: &[u8], from: usize, utf8: bool) -> Option<LexError> {
    let mut i = from;
    let mut depth = 0u32;
    let mut in_atom = false;
    let mut in_quoted = false;
    let mut in_section = false;
    while let Some(&c) = line.get(i) {
        i = i.saturating_add(1);
        if in_quoted {
            match c {
                0 => return Some(LexError::NulInString),
                b'\\' => i = i.saturating_add(1),
                b'"' => in_quoted = false,
                b'\n' => return None,
                _ => {}
            }
            continue;
        }
        match c {
            b' ' => in_atom = false,
            b'\n' => return None,
            b'\r' => match line.get(i) {
                None => return None,
                Some(b'\n') => return None,
                Some(_) => return Some(LexError::BareCr),
            },
            // Parentheses and quotes inside `BODY[HEADER.FIELDS (…)]` belong to the atom.
            b'[' if in_atom => in_section = true,
            b']' if in_section => in_section = false,
            b'(' | b')' | b'"' if in_section => {}
            b'(' if in_atom => return Some(LexError::AtomByte),
            b'(' => depth = depth.saturating_add(1),
            b')' => {
                let Some(d) = depth.checked_sub(1) else {
                    return Some(LexError::UnexpectedParen);
                };
                depth = d;
                in_atom = false;
            }
            b'"' if in_atom => return Some(LexError::AtomByte),
            b'"' => in_quoted = true,
            // `~{n}` is the literal8 of BINARY.
            b'{' if !in_atom || line.get(i.wrapping_sub(2)) == Some(&b'~') => {
                match literal(line, i) {
                    Ok(Some(next)) => i = next,
                    Ok(None) => return None,
                    Err(e) => return Some(e),
                }
                in_atom = false;
            }
            b'{' => return Some(LexError::AtomByte),
            0..0x20 | 0x7F => return Some(LexError::AtomByte),
            0x80.. if !utf8 => return Some(LexError::Atom8Bit),
            _ => in_atom = true,
        }
    }
    None
}

/// The literal marker whose `{` ends before `from`: where reading goes on (past the data),
/// or `None` when the line or the data has not all arrived.
fn literal(line: &[u8], from: usize) -> Result<Option<usize>, LexError> {
    let digits = line
        .get(from..)
        .unwrap_or(&[])
        .iter()
        .take_while(|b| b.is_ascii_digit())
        .count();
    let mut i = from.saturating_add(digits);
    let size = line
        .get(from..i)
        .and_then(|d| std::str::from_utf8(d).ok())
        .map(|d| d.parse::<usize>().unwrap_or(usize::MAX));
    let Some(&next) = line.get(i) else {
        return Ok(None);
    };
    if digits == 0 {
        return Err(LexError::LiteralSize);
    }
    let sync = next != b'+';
    if !sync {
        i = i.saturating_add(1);
    }
    match line.get(i) {
        None => return Ok(None),
        Some(b'}') => i = i.saturating_add(1),
        Some(_) => return Err(LexError::LiteralSize),
    }
    if line.get(i) == Some(&b'\r') {
        i = i.saturating_add(1);
    }
    match line.get(i) {
        None => Ok(None),
        Some(b'\n') => Ok(i
            .saturating_add(1)
            .checked_add(size.unwrap_or(usize::MAX))
            .filter(|&end| end <= line.len())),
        Some(_) => Err(LexError::LiteralEnd { sync }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn of(line: &[u8]) -> Option<LexError> {
        head(line).or_else(|| {
            let (_, _, from) = split(line);
            arguments(line, from, false)
        })
    }

    #[test]
    fn the_refusals_of_the_reference() {
        use LexError::*;
        for (line, want) in [
            (&b"\x01"[..], Some(Tag)),
            (b"\x16\x03\x01", Some(Tag)),
            (b"a\x80", Some(Tag)),
            (b"(", Some(Tag)),
            (b"*", Some(Tag)),
            (b"] NOOP", None),
            (b"a1 /", None),
            (b"a1 NO\x01", Some(Name)),
            (b"a1 NO\x80", Some(Name)),
            (b"a1 NOOP\t", Some(Name)),
            (b"a1 LOGIN a\"b c", Some(AtomByte)),
            (b"a1 LOGIN a(b c", Some(AtomByte)),
            (b"a1 LOGIN a{b c", Some(AtomByte)),
            (b"a1 LOGIN a\x00", Some(AtomByte)),
            (b"a1 LOGIN a\x7f c", Some(AtomByte)),
            (b"a1 NOOP \x02", Some(AtomByte)),
            (b"a1 LOGIN a\x80 c", Some(Atom8Bit)),
            (b"a1 LOGIN \"\xc3\xa9\" c", None),
            (b"a1 LOGIN \"a\x00", Some(NulInString)),
            (b"a1 NOOP )", Some(UnexpectedParen)),
            (b"a1 NO\rOP", Some(BareCr)),
            (b"a1 NOOP\r", None),
            (b"a1 LOGIN {x}", Some(LiteralSize)),
            (b"a1 LOGIN {3}x", Some(LiteralEnd { sync: true })),
            (b"a1 LOGIN {3+}x", Some(LiteralEnd { sync: false })),
            (b"a1 LOGIN {3}", None),
            (b"a1 LOGIN {3}\r\nabc {2}\r\n\x00\x01", None),
            (b"a1 APPEND x ~{2}\r\n\x00\x01", None),
        ] {
            assert_eq!(of(line), want, "{:?}", String::from_utf8_lossy(line));
        }
    }

    #[test]
    fn ordinary_commands_pass() {
        for line in [
            &b"a1 LIST \"\" *"[..],
            b"a1 LIST (SPECIAL-USE) \"\" % RETURN (STATUS (MESSAGES))",
            b"a1 STORE 1:* +FLAGS.SILENT (\\Seen $Label1)",
            b"a1 UID FETCH 1:* (BODY.PEEK[HEADER.FIELDS (From \"X\")]<0.20> BINARY[1]) (CHANGEDSINCE 1)",
            b"a1 AUTHENTICATE PLAIN AGpzbWl0aAB+/w==",
            b"a1 SEARCH OR (SINCE 1-Jan-2026) NOT SUBJECT \"a)b(\"",
            b"a1 ID (\"name\" \"x\" \"version\" NIL)",
        ] {
            assert_eq!(of(line), None, "{:?}", String::from_utf8_lossy(line));
        }
    }

    proptest! {
        #[test]
        fn any_bytes_are_scanned(line in proptest::collection::vec(any::<u8>(), 0..200), utf8: bool) {
            let (_, _, from) = split(&line);
            let _ = head(&line);
            let _ = arguments(&line, from, utf8);
        }

        /// What a whole line is refused for does not change as more of it arrives.
        #[test]
        fn a_refusal_of_a_part_holds(line in "[ a1NOP(){}\"\\\\+~\\[\\]\r\n\u{1}\u{80}0-9]{0,40}", cut in 0usize..40) {
            let line = line.as_bytes();
            let part = line.get(..cut.min(line.len())).unwrap_or(&[]);
            if let Some(e) = head(part) {
                prop_assert_eq!(head(line), Some(e));
            }
        }
    }
}
