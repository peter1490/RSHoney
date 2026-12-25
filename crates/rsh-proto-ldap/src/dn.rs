//! Distinguished names (RFC 4514): parsing, normalisation and hierarchy helpers.
//!
//! Normalised form: attribute types lower-cased (and mapped to their canonical schema name by
//! the caller's function), values unescaped, trimmed and lower-cased, multi-valued RDNs
//! sorted, then re-escaped and joined with `,`. Two DNs name the same entry when their
//! normalised forms are equal. Value comparison inside DNs is therefore case-insensitive.

use crate::persona::DnEscapes;
use std::fmt::Write as _;

/// Maximum number of RDNs accepted in one DN.
pub const MAX_RDNS: usize = 64;
/// Maximum length of a DN string accepted for parsing.
pub const MAX_DN_BYTES: usize = 16 * 1024;

/// A DN that does not parse.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("invalid DN: {0}")]
pub struct DnError(pub String);

/// One attribute–value assertion of an RDN.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ava {
    /// Attribute type as written.
    pub attr: String,
    /// Unescaped value bytes (for `#hex` values: the `#` and hex text, lower-cased).
    pub value: Vec<u8>,
}

/// A parsed DN, most specific RDN first.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct Dn {
    pub rdns: Vec<Vec<Ava>>,
}

fn is_type_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'-' || b == b'.' || b == b'_'
}

impl Dn {
    /// Parses a DN string. The empty string is the root (zero RDNs).
    pub fn parse(s: &[u8]) -> Result<Dn, DnError> {
        Self::parse_with(s, false)
    }

    /// As [`Dn::parse`]; with `options`, a named attribute type (not a numeric OID) may carry
    /// attribute options (`cn;lang-fr=x`), which are dropped.
    pub fn parse_with(s: &[u8], options: bool) -> Result<Dn, DnError> {
        Self::parse_reading(s, options, false)
    }

    /// As [`Dn::parse_with`]; with `strict_values`, attribute values are read as RFC 4514
    /// §3 writes them and no further: `=` needs no escape, a backslash escapes only a
    /// character the grammar names, and no value is empty (OpenLDAP).
    pub fn parse_reading(s: &[u8], options: bool, strict_values: bool) -> Result<Dn, DnError> {
        if s.len() > MAX_DN_BYTES {
            return Err(DnError("too long".into()));
        }
        let mut rdns = Vec::new();
        let mut pos = 0usize;
        let skip_ws = |pos: &mut usize| {
            while s.get(*pos) == Some(&b' ') {
                *pos += 1;
            }
        };
        skip_ws(&mut pos);
        if pos == s.len() {
            return Ok(Dn { rdns });
        }
        loop {
            let mut rdn = Vec::new();
            loop {
                skip_ws(&mut pos);
                let start = pos;
                while s.get(pos).copied().is_some_and(is_type_char) {
                    pos += 1;
                }
                if pos == start {
                    return Err(DnError(format!("missing attribute type at {pos}")));
                }
                let attr =
                    String::from_utf8_lossy(s.get(start..pos).unwrap_or_default()).into_owned();
                if options
                    && s.get(start).is_some_and(u8::is_ascii_alphabetic)
                    && s.get(pos) == Some(&b';')
                {
                    while s
                        .get(pos)
                        .is_some_and(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b';'))
                    {
                        pos += 1;
                    }
                }
                skip_ws(&mut pos);
                if s.get(pos) != Some(&b'=') {
                    return Err(DnError(format!("expected '=' at {pos}")));
                }
                pos += 1;
                skip_ws(&mut pos);
                let value = if s.get(pos) == Some(&b'#') {
                    let vs = pos;
                    pos += 1;
                    while s.get(pos).is_some_and(u8::is_ascii_hexdigit) {
                        pos += 1;
                    }
                    let v = s.get(vs..pos).unwrap_or_default().to_ascii_lowercase();
                    if v.len() < 3 || v.len() % 2 == 0 {
                        return Err(DnError("bad hex value".into()));
                    }
                    skip_ws(&mut pos);
                    v
                } else {
                    let mut v = Vec::new();
                    let mut trailing_unescaped_spaces = 0usize;
                    let mut quoted = false;
                    if s.get(pos) == Some(&b'"') {
                        // LDAPv2-style quoted value.
                        quoted = true;
                        pos += 1;
                        loop {
                            match s.get(pos) {
                                None => return Err(DnError("unterminated quote".into())),
                                Some(b'"') => {
                                    pos += 1;
                                    break;
                                }
                                Some(b'\\') => {
                                    let c = *s
                                        .get(pos + 1)
                                        .ok_or_else(|| DnError("truncated escape".into()))?;
                                    v.push(c);
                                    pos += 2;
                                }
                                Some(&c) => {
                                    v.push(c);
                                    pos += 1;
                                }
                            }
                        }
                        skip_ws(&mut pos);
                    }
                    loop {
                        if quoted {
                            break;
                        }
                        match s.get(pos) {
                            None | Some(b',') | Some(b'+') | Some(b';') => break,
                            Some(b'\\') => {
                                let a = *s
                                    .get(pos + 1)
                                    .ok_or_else(|| DnError("truncated escape".into()))?;
                                if a.is_ascii_hexdigit() {
                                    let pair = s
                                        .get(pos + 1..pos + 3)
                                        .ok_or_else(|| DnError("truncated hex escape".into()))?;
                                    let t = std::str::from_utf8(pair)
                                        .map_err(|_| DnError("bad hex escape".into()))?;
                                    let b = u8::from_str_radix(t, 16)
                                        .map_err(|_| DnError("bad hex escape".into()))?;
                                    v.push(b);
                                    pos += 3;
                                } else if strict_values && !b" \"#+,;<=>\\".contains(&a) {
                                    return Err(DnError(format!("unknown escape at {pos}")));
                                } else {
                                    v.push(a);
                                    pos += 2;
                                }
                                trailing_unescaped_spaces = 0;
                            }
                            Some(b'=') if strict_values => {
                                v.push(b'=');
                                trailing_unescaped_spaces = 0;
                                pos += 1;
                            }
                            Some(b'"') | Some(b'<') | Some(b'>') | Some(b'=') => {
                                return Err(DnError(format!("unescaped special at {pos}")));
                            }
                            Some(&c) => {
                                v.push(c);
                                if c == b' ' {
                                    trailing_unescaped_spaces += 1;
                                } else {
                                    trailing_unescaped_spaces = 0;
                                }
                                pos += 1;
                            }
                        }
                    }
                    if !quoted {
                        v.truncate(v.len().saturating_sub(trailing_unescaped_spaces));
                    }
                    if strict_values && v.is_empty() {
                        return Err(DnError("empty value".into()));
                    }
                    v
                };
                rdn.push(Ava { attr, value });
                if rdn.len() > MAX_RDNS {
                    return Err(DnError("too many AVAs".into()));
                }
                if s.get(pos) == Some(&b'+') {
                    pos += 1;
                    continue;
                }
                break;
            }
            rdns.push(rdn);
            if rdns.len() > MAX_RDNS {
                return Err(DnError("too many RDNs".into()));
            }
            match s.get(pos) {
                None => break,
                Some(b',') | Some(b';') => {
                    pos += 1;
                }
                Some(_) => return Err(DnError(format!("unexpected character at {pos}"))),
            }
        }
        Ok(Dn { rdns })
    }

    /// Whether this is the root DN.
    pub fn is_root(&self) -> bool {
        self.rdns.is_empty()
    }

    /// The parent DN (the root's parent is the root).
    pub fn parent(&self) -> Dn {
        Dn {
            rdns: self.rdns.iter().skip(1).cloned().collect(),
        }
    }

    /// Normalised form, mapping attribute types through `canon` (which receives the type
    /// lower-cased).
    pub fn norm_with(&self, canon: &dyn Fn(&str) -> String) -> String {
        let mut out = String::new();
        for (i, rdn) in self.rdns.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            let mut parts: Vec<String> = rdn
                .iter()
                .map(|a| {
                    let mut p = canon(&a.attr.to_ascii_lowercase());
                    p.push('=');
                    escape_norm_value(&mut p, &a.value);
                    p
                })
                .collect();
            parts.sort();
            out.push_str(&parts.join("+"));
        }
        out
    }

    /// Normalised form with attribute types only lower-cased.
    pub fn norm(&self) -> String {
        self.norm_with(&|t| t.to_owned())
    }
}

fn escape_norm_value(out: &mut String, v: &[u8]) {
    if v.first() == Some(&b'#') {
        out.push_str(&String::from_utf8_lossy(v));
        return;
    }
    match std::str::from_utf8(v) {
        Ok(s) => {
            let folded = s.trim().to_lowercase();
            let n = folded.chars().count();
            for (i, ch) in folded.chars().enumerate() {
                let special = matches!(ch, ',' | '+' | '"' | '\\' | '<' | '>' | ';' | '=')
                    || (i == 0 && (ch == ' ' || ch == '#'))
                    || (i + 1 == n && ch == ' ');
                if ch == '\0' {
                    out.push_str("\\00");
                } else if special {
                    out.push('\\');
                    out.push(ch);
                } else {
                    out.push(ch);
                }
            }
        }
        Err(_) => {
            for b in v.to_ascii_lowercase() {
                if b.is_ascii_alphanumeric() {
                    out.push(char::from(b));
                } else {
                    let _ = write!(out, "\\{b:02x}");
                }
            }
        }
    }
}

/// The DN `s` as a directory writes it back: attribute types as `name` gives them, no spaces
/// around separators, the AVAs of one RDN ordered by type, special characters as `\XX`.
/// Values keep their case.
pub fn pretty_with(s: &[u8], name: &dyn Fn(&str) -> String) -> Result<String, DnError> {
    Ok(write_back(&Dn::parse(s)?, name, None))
}

/// Whether `s` is a DN of the plain form: each RDN one `name=value`, the name a letter
/// followed by letters, digits and hyphens with no space before `=`, RDNs separated by
/// `,` only. Spaces may pad the rest, and a value may be quoted.
pub(crate) fn is_basic_syntax(s: &[u8]) -> bool {
    let mut i = 0usize;
    let at = |i: usize| s.get(i).copied();
    let spaces = |i: &mut usize| {
        while at(*i) == Some(b' ') {
            *i += 1;
        }
    };
    spaces(&mut i);
    if i >= s.len() {
        return true;
    }
    loop {
        spaces(&mut i);
        if !at(i).is_some_and(|b| b.is_ascii_alphabetic()) {
            return false;
        }
        while at(i).is_some_and(|b| b.is_ascii_alphanumeric() || b == b'-') {
            i += 1;
        }
        if at(i) != Some(b'=') {
            return false;
        }
        i += 1;
        spaces(&mut i);
        if at(i) == Some(b'"') {
            i += 1;
            loop {
                match at(i) {
                    None => return false,
                    Some(b'\\') => i = i.saturating_add(2),
                    Some(b'"') => break,
                    Some(_) => i += 1,
                }
            }
            i += 1;
            spaces(&mut i);
        } else {
            loop {
                match at(i) {
                    None | Some(b',') => break,
                    Some(b'\\') => i = i.saturating_add(2),
                    Some(b'+' | b';') => return false,
                    Some(_) => i += 1,
                }
            }
        }
        match at(i) {
            None => return true,
            Some(b',') => i += 1,
            Some(_) => return false,
        }
    }
}

/// [`pretty_with`] of a parsed DN, special characters written as `escapes` says.
pub(crate) fn write_back(
    dn: &Dn,
    name: &dyn Fn(&str) -> String,
    escapes: Option<&DnEscapes>,
) -> String {
    let mut out = String::new();
    for (i, rdn) in dn.rdns.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        let mut parts: Vec<(String, String)> = rdn
            .iter()
            .map(|a| {
                let mut value = String::new();
                match escapes {
                    Some(e) if std::str::from_utf8(&a.value).is_ok() => {
                        escape_listed_value(&mut value, &a.value, e);
                    }
                    _ => escape_hex_value(&mut value, &a.value),
                }
                (name(&a.attr), value)
            })
            .collect();
        parts.sort_by_key(|(n, _)| n.to_ascii_lowercase());
        for (j, (n, v)) in parts.iter().enumerate() {
            if j > 0 {
                out.push('+');
            }
            out.push_str(n);
            out.push('=');
            out.push_str(v);
        }
    }
    out
}

fn escape_listed_value(out: &mut String, v: &[u8], escapes: &DnEscapes) {
    let s = String::from_utf8_lossy(v);
    let n = s.chars().count();
    for (i, ch) in s.chars().enumerate() {
        let outer = i == 0 || i + 1 == n;
        if escapes.plain.contains(ch) && (ch != ' ' || outer) {
            out.push('\\');
            out.push(ch);
        } else if ch == '\0' || escapes.hex.contains(ch) {
            let _ = write!(out, "\\{:02X}", u32::from(ch));
        } else {
            out.push(ch);
        }
    }
}

fn escape_hex_value(out: &mut String, v: &[u8]) {
    let Ok(s) = std::str::from_utf8(v) else {
        for b in v {
            if b.is_ascii_alphanumeric() {
                out.push(char::from(*b));
            } else {
                let _ = write!(out, "\\{b:02X}");
            }
        }
        return;
    };
    // A `#hex` value is kept as it is.
    if s.starts_with('#') && s.len() > 1 && s.bytes().skip(1).all(|b| b.is_ascii_hexdigit()) {
        out.push_str(s);
        return;
    }
    let n = s.chars().count();
    for (i, ch) in s.chars().enumerate() {
        let special = matches!(ch, ',' | '+' | '"' | '\\' | '<' | '>' | ';' | '\0')
            || (i == 0 && (ch == ' ' || ch == '#'))
            || (i + 1 == n && ch == ' ');
        if special {
            let _ = write!(out, "\\{:02X}", u32::from(ch));
        } else {
            out.push(ch);
        }
    }
}

/// Normalises `s`, mapping types through `canon`.
pub fn normalize_with(s: &[u8], canon: &dyn Fn(&str) -> String) -> Result<String, DnError> {
    Dn::parse(s).map(|d| d.norm_with(canon))
}

/// Normalises `s` with types only lower-cased.
pub fn normalize(s: &[u8]) -> Result<String, DnError> {
    Dn::parse(s).map(|d| d.norm())
}

/// Whether normalised `dn` equals `base` or lies below it.
pub fn is_under(dn: &str, base: &str) -> bool {
    if base.is_empty() {
        return true;
    }
    if dn == base {
        return true;
    }
    dn.len() > base.len() + 1
        && dn.ends_with(base)
        && dn.as_bytes().get(dn.len() - base.len() - 1) == Some(&b',')
        && !is_escaped_at(dn, dn.len() - base.len() - 1)
}

fn is_escaped_at(s: &str, idx: usize) -> bool {
    let bytes = s.as_bytes();
    let mut n = 0usize;
    let mut i = idx;
    while i > 0 && bytes.get(i - 1) == Some(&b'\\') {
        n += 1;
        i -= 1;
    }
    n % 2 == 1
}

/// Splits a normalised DN into its first RDN and the parent DN.
pub fn split_first(ndn: &str) -> (&str, &str) {
    let bytes = ndn.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        match bytes.get(i) {
            Some(b'\\') => i += 2,
            Some(b',') => {
                return (
                    ndn.get(..i).unwrap_or_default(),
                    ndn.get(i + 1..).unwrap_or_default(),
                );
            }
            _ => i += 1,
        }
    }
    (ndn, "")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalises() {
        let n = |s: &str| normalize(s.as_bytes()).unwrap();
        assert_eq!(
            n("CN=John Smith, OU=Users,DC=Corp,DC=Example"),
            "cn=john smith,ou=users,dc=corp,dc=example"
        );
        assert_eq!(n("cn=a\\,b,dc=x"), "cn=a\\,b,dc=x");
        assert_eq!(n("cn=a\\2cb,dc=x"), "cn=a\\,b,dc=x");
        assert_eq!(n("uid=b+cn=a,dc=x"), "cn=a+uid=b,dc=x");
        assert_eq!(n(""), "");
        assert_eq!(n("cn=Émile,dc=x"), "cn=émile,dc=x");
        assert_eq!(n("cn=\"Smith, J\",dc=x"), "cn=smith\\, j,dc=x");
        assert_eq!(n("cn=#04024869,dc=x"), "cn=#04024869,dc=x");
    }

    #[test]
    fn rejects() {
        for s in ["cn", "=x", "cn=a,", "cn=a\\", "cn=a=b", "cn=\"x"] {
            assert!(Dn::parse(s.as_bytes()).is_err(), "{s}");
        }
    }

    #[test]
    fn hierarchy() {
        assert!(is_under("cn=a,dc=x", "dc=x"));
        assert!(is_under("dc=x", "dc=x"));
        assert!(!is_under("cn=a,dc=xx", "dc=x"));
        assert!(!is_under("cn=a\\,dc=x", "dc=x"));
        assert!(is_under("anything", ""));
        assert_eq!(split_first("cn=a\\,b,dc=x"), ("cn=a\\,b", "dc=x"));
        assert_eq!(split_first("dc=x"), ("dc=x", ""));
    }
}
