//! Envelope addresses read as RFC 822 tokens, and ESMTP parameters read as words: the
//! `syntax.envelope: tokens` form. Comments and blanks are dropped, a quoted string or a `\x`
//! pair stands for its text, `,` and `;` separate addresses, a bracketed address may follow a
//! phrase, and the domain must be a host name or an address literal. Works on raw bytes;
//! never panics.

use std::net::{Ipv4Addr, Ipv6Addr};

/// Longest host name.
const MAX_HOSTNAME: usize = 255;
/// Longest label of a host name.
const MAX_LABEL: usize = 63;

/// A mailbox, in its internal form.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(crate) struct Mailbox {
    /// Words and operators without blanks, quoting and comments. Control characters show as
    /// spaces. Empty for the null path.
    pub address: String,
    /// The domain holds non-ASCII characters.
    pub domain_non_ascii: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Token {
    /// An atom, a quoted string or a `[...]` literal.
    Word(Vec<u8>),
    /// `.`, `@` or `:`.
    Operator(u8),
    /// `,` or `;`.
    Separator,
    Open,
    Close,
}

fn is_blank(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\r' | b'\n' | 0x0b | 0x0c)
}

/// A dotted quad whose parts may have leading zeros (`127.000.000.001`), as the decimal
/// numbers they spell.
pub(crate) fn ipv4(text: &str) -> Option<Ipv4Addr> {
    let mut parts = text.split('.');
    let mut out = [0u8; 4];
    for slot in &mut out {
        let part = parts.next()?;
        if part.is_empty() || part.len() > 16 || !part.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let digits = part.trim_start_matches('0');
        *slot = if digits.is_empty() {
            0
        } else {
            digits.parse().ok()?
        };
    }
    parts.next().is_none().then(|| Ipv4Addr::from(out))
}

/// A dotted quad as the C library reads it (`inet_aton`): a part with a leading `0` is octal,
/// so `010` is 8 and `008` is no address at all.
pub(crate) fn ipv4_of_c(text: &str) -> Option<Ipv4Addr> {
    let mut parts = text.split('.');
    let mut out = [0u8; 4];
    for slot in &mut out {
        let part = parts.next()?;
        if part.is_empty() || part.len() > 16 || !part.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let radix = if part.len() > 1 && part.starts_with('0') {
            8
        } else {
            10
        };
        *slot = u8::from_str_radix(part, radix).ok()?;
    }
    parts.next().is_none().then(|| Ipv4Addr::from(out))
}

/// Splits `text` at blanks that are outside quotes and angle brackets (the first word of the
/// result is `text` up to there). `\x` never splits.
pub(crate) fn word_end(text: &[u8]) -> usize {
    let mut quoted = false;
    let mut depth = 0i64;
    let mut i = 0usize;
    while let Some(&b) = text.get(i) {
        match b {
            b'\\' => i = i.saturating_add(1),
            b'"' => quoted = !quoted,
            b'<' if !quoted => depth = depth.saturating_add(1),
            b'>' if !quoted => depth = depth.saturating_sub(1),
            _ if is_blank(b) && !quoted && depth <= 0 => return i,
            _ => {}
        }
        i = i.saturating_add(1);
    }
    text.len()
}

/// The words of `text`, at most `max` of them; `None` when there are more.
pub(crate) fn words(mut text: &[u8], max: usize) -> Option<Vec<&[u8]>> {
    let mut out = Vec::new();
    loop {
        while let [first, rest @ ..] = text {
            if !is_blank(*first) {
                break;
            }
            text = rest;
        }
        if text.is_empty() {
            return Some(out);
        }
        if out.len() >= max {
            return None;
        }
        let (word, rest) = text.split_at_checked(word_end(text).max(1))?;
        out.push(word);
        text = rest;
    }
}

fn tokenise(text: &[u8]) -> Result<Vec<Token>, ()> {
    let mut out = Vec::new();
    let mut atom: Vec<u8> = Vec::new();
    let mut i = 0usize;
    while let Some(&b) = text.get(i) {
        i = i.saturating_add(1);
        let token = match b {
            b'\\' => {
                // A quoted pair is part of the atom around it.
                atom.push(*text.get(i).ok_or(())?);
                i = i.saturating_add(1);
                continue;
            }
            b'(' => {
                skip_comment(text, &mut i);
                None
            }
            b'"' => Some(Token::Word(delimited(text, &mut i, b'"').ok_or(())?)),
            b'[' => {
                // An unterminated literal is closed at the end.
                let mut word = vec![b'['];
                while let Some(&c) = text.get(i) {
                    i = i.saturating_add(1);
                    match c {
                        b']' => break,
                        b'\\' => {
                            if let Some(&n) = text.get(i) {
                                word.push(n);
                                i = i.saturating_add(1);
                            }
                        }
                        _ => word.push(c),
                    }
                }
                word.push(b']');
                Some(Token::Word(word))
            }
            b'.' | b'@' | b':' => Some(Token::Operator(b)),
            b',' | b';' => Some(Token::Separator),
            b'<' => Some(Token::Open),
            b'>' => Some(Token::Close),
            _ if is_blank(b) => None,
            _ => {
                atom.push(b);
                continue;
            }
        };
        if !atom.is_empty() {
            out.push(Token::Word(std::mem::take(&mut atom)));
        }
        out.extend(token);
    }
    if !atom.is_empty() {
        out.push(Token::Word(atom));
    }
    Ok(out)
}

/// Skips a comment, nested ones included; an unterminated one runs to the end.
fn skip_comment(text: &[u8], i: &mut usize) {
    let mut depth = 1usize;
    while let Some(&b) = text.get(*i) {
        *i = i.saturating_add(1);
        match b {
            b'\\' => *i = i.saturating_add(1),
            b'(' => depth = depth.saturating_add(1),
            b')' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return;
                }
            }
            _ => {}
        }
    }
}

/// The content of a quoted string; `None` when it is not terminated.
fn delimited(text: &[u8], i: &mut usize, end: u8) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    while let Some(&b) = text.get(*i) {
        *i = i.saturating_add(1);
        if b == end {
            return Some(out);
        }
        if b == b'\\' {
            out.push(*text.get(*i)?);
            *i = i.saturating_add(1);
        } else {
            out.push(b);
        }
    }
    None
}

/// The one address among the tokens: the bracketed one of a phrase, or the whole of an
/// address without brackets. More than one non-empty address is an error.
fn single_address(tokens: Vec<Token>) -> Result<Vec<Token>, ()> {
    let mut addresses: Vec<Vec<Token>> = Vec::new();
    let mut current = Vec::new();
    let mut open = false;
    for token in tokens {
        match token {
            Token::Open if open => return Err(()),
            Token::Open => {
                // What stood before is a phrase.
                open = true;
                current.clear();
            }
            Token::Close => {
                open = false;
                addresses.push(std::mem::take(&mut current));
            }
            Token::Separator => addresses.push(std::mem::take(&mut current)),
            other => current.push(other),
        }
    }
    if open {
        return Err(());
    }
    addresses.push(current);
    let mut found = addresses.into_iter().filter(|a| !a.is_empty());
    let first = found.next().unwrap_or_default();
    match found.next() {
        Some(_) => Err(()),
        None => Ok(first),
    }
}

/// Whether `byte` is one of the operators that route an address inside its local part.
fn routes(byte: Option<&u8>) -> bool {
    matches!(byte, Some(b'%' | b'!'))
}

/// Reads a path: `token` is the whole word after `FROM:` or `TO:`, or the VRFY argument.
/// Outer brackets and a source route are removed. An empty address is returned as such.
pub(crate) fn read_mailbox(token: &[u8]) -> Result<Mailbox, ()> {
    let mut text = token;
    if let Some(inner) = token.strip_prefix(b"<").and_then(|t| t.strip_suffix(b">")) {
        text = inner;
    }
    // A route is removed only when the path itself starts with it: not after a blank, a
    // comment or a phrase.
    if text.first() == Some(&b'@')
        && let Some(colon) = text.iter().position(|&b| b == b':')
    {
        text = text.get(colon.saturating_add(1)..).unwrap_or(&[]);
    }
    let address = single_address(tokenise(text)?)?;
    let mut joined = Vec::new();
    let mut after_word = false;
    for token in address {
        match token {
            Token::Word(w) => {
                // A literal and the routing operator next to it make one word
                // (`user%[192.0.2.1]`, `[192.0.2.1]!user`).
                if after_word && !(routes(joined.last()) || routes(w.first())) {
                    return Err(());
                }
                after_word = true;
                joined.extend_from_slice(&w);
            }
            Token::Operator(o) => {
                after_word = false;
                joined.push(o);
            }
            Token::Separator | Token::Open | Token::Close => return Err(()),
        }
    }
    let joined = String::from_utf8(joined).map_err(|_| ())?;
    let joined: String = joined
        .chars()
        .map(|c| if c.is_ascii_control() { ' ' } else { c })
        .collect();
    if joined.is_empty() {
        return Ok(Mailbox::default());
    }
    // Trailing `@`s are dropped; what is left must still name a domain.
    let rest = joined.trim_end_matches('@');
    if rest.len() < joined.len() && !rest.contains('@') {
        return Err(());
    }
    // A second route that ends the address leaves nothing to check (`<@a:@b:>`).
    let checked = rest
        .strip_prefix('@')
        .and_then(|a| a.split_once(':'))
        .map_or(rest, |(_, after)| after);
    let mut domain_non_ascii = false;
    if let Some((_, domain)) = checked.rsplit_once('@') {
        domain_non_ascii = !domain.is_ascii();
        if !valid_domain(domain) {
            return Err(());
        }
    }
    Ok(Mailbox {
        address: joined,
        domain_non_ascii,
    })
}

/// A host name (labels of letters, digits, `-` and `_`, or non-ASCII; not all digits and
/// dots) or an `[IPv4]` or `[IPv6:...]` literal, either with a final dot.
fn valid_domain(domain: &str) -> bool {
    let domain = domain.strip_suffix('.').unwrap_or(domain);
    if let Some(literal) = domain.strip_prefix('[').and_then(|d| d.strip_suffix(']')) {
        return match literal.split_at_checked(5) {
            Some((tag, rest)) if tag.eq_ignore_ascii_case("IPv6:") => {
                rest.parse::<Ipv6Addr>().is_ok()
            }
            _ => ipv4(literal).is_some(),
        };
    }
    !domain.is_empty()
        && domain.len() <= MAX_HOSTNAME
        && !domain.bytes().all(|b| b.is_ascii_digit() || b == b'.')
        && domain.split('.').all(|label| {
            (1..=MAX_LABEL).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_' || !c.is_ascii())
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read(path: &str) -> Option<String> {
        read_mailbox(path.as_bytes()).ok().map(|m| m.address)
    }

    #[test]
    fn comments_blanks_and_quoting_are_read_through() {
        for (path, address) in [
            ("<a . b@c>", "a.b@c"),
            ("<a(x)@b>", "a@b"),
            ("<a@b(c) >", "a@b"),
            ("< ab@example.org>", "ab@example.org"),
            ("<\"a b\"@example.org>", "a b@example.org"),
            ("<\"a\\\"b\"@example.org>", "a\"b@example.org"),
            ("<\"a\".\"b\"@c>", "a.b@c"),
            ("<a\\ b@c>", "a b@c"),
            ("<a\\@b>", "a@b"),
            ("<ab@ex\\ample.org>", "ab@example.org"),
            ("<a\u{1}@b>", "a @b"),
            ("<a\u{d}@b>", "a@b"),
            ("<a(b@example.org>", "a"),
            ("<a@[1.2.3.4>", "a@[1.2.3.4]"),
            ("<a)b]c@example.org>", "a)b]c@example.org"),
        ] {
            assert_eq!(read(path).as_deref(), Some(address), "{path:?}");
        }
    }

    #[test]
    fn brackets_routes_and_separators() {
        for (path, address) in [
            ("<@a:b@c>", "b@c"),
            ("@a:b@c", "b@c"),
            ("<@x:@y:a@b>", "@y:a@b"),
            ("<(c)@x:a@b>", "@x:a@b"),
            ("< @x:a@b>", "@x:a@b"),
            ("<@a,@b:c@d>", "c@d"),
            ("<@a>", "@a"),
            ("<@a:>", ""),
            ("<@a:@b:>", "@b:"),
            ("<>", ""),
            ("<(a)>", ""),
            ("<,>", ""),
            ("<a,>", "a"),
            ("<;a@b;>", "a@b"),
            ("<a@b,()>", "a@b"),
            ("<phrase<jsmith>>", "jsmith"),
            ("<J S Mith <jsmith>>", "jsmith"),
            ("<<a@b>>", "a@b"),
            ("<a@b>>", "a@b"),
            ("a@b>", "a@b"),
            ("<a@b@>", "a@b@"),
        ] {
            assert_eq!(read(path).as_deref(), Some(address), "{path:?}");
        }
    }

    #[test]
    fn refused_forms() {
        for path in [
            "<a b@example.org>",
            "<a\tb@example.org>",
            "<a(x)b@c>",
            "<a\"x\"@b>",
            "<a[x]@b>",
            "<a@b c>",
            "<a,b@example.org>",
            "<a@b,c@d>",
            "<a@b>,c@d",
            "<a@b>x",
            "<a@b>c>",
            "<<a@b>c>",
            "<<a@b>",
            "<<<a@b>>>",
            "<a@b",
            "<\"ab@example.org>",
            "<a@b\\>",
            "<a@>",
            "<@>",
            "<a@@>",
            "<a@.>",
            "<a@.b>",
            "<a@b..c>",
            "<a@-b>",
            "<a@b->",
            "<a@123>",
            "<a@1.2.3.4>",
            "<a@[1.2.3]>",
            "<a@[999.1.1.1]>",
            "<a@[IPv6:]>",
            "<a@[2001:db8::1]>",
            "<a@b+c>",
        ] {
            assert_eq!(read(path), None, "{path:?}");
        }
        for path in ["<a@b.>", "<a@b.123>", "<a@_b>", "<a@[IPv6:::1]>"] {
            assert!(read(path).is_some(), "{path:?}");
        }
    }

    #[test]
    fn words_keep_quotes_and_brackets_together() {
        let w = words(b"  SIZE=1\t\"x y\" <a b> =z", 8).expect("few");
        assert_eq!(w, [&b"SIZE=1"[..], b"\"x y\"", b"<a b>", b"=z"]);
        assert_eq!(words(b"a b c", 2), None);
        assert_eq!(word_end(b"<a@b> x"), 5);
        assert_eq!(word_end(b"a@b> x"), 4);
    }

    proptest::proptest! {
        #[test]
        fn never_panics(bytes in proptest::collection::vec(proptest::num::u8::ANY, 0..200)) {
            let _ = read_mailbox(&bytes);
            let _ = words(&bytes, 16);
        }
    }
}
