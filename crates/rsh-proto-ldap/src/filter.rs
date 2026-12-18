//! Search filters (RFC 4511 §4.5.1.7): BER decoding with complexity bounds, BER encoding,
//! and the RFC 4515 string representation in both directions.

use std::fmt::{self, Write as _};

use serde::{Deserialize, Serialize};

use crate::ber::{self, BerError, Class, LengthForm, Reader, Tag, Tlv};
use crate::octets::Octets;

/// An attribute value assertion.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Ava {
    pub attribute: Octets,
    pub value: Octets,
}

/// One component of a substrings filter, in the order received.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SubstringPart {
    Initial(Octets),
    Any(Octets),
    Final(Octets),
}

/// A substrings filter.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Substrings {
    pub attribute: Octets,
    pub parts: Vec<SubstringPart>,
}

/// An extensible match (MatchingRuleAssertion).
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Extensible {
    pub rule: Option<Octets>,
    pub attribute: Option<Octets>,
    pub value: Octets,
    pub dn_attributes: bool,
}

/// A search filter.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Filter {
    And(Vec<Filter>),
    Or(Vec<Filter>),
    Not(Box<Filter>),
    Equality(Ava),
    Substrings(Substrings),
    GreaterOrEqual(Ava),
    LessOrEqual(Ava),
    Present(Octets),
    Approx(Ava),
    Extensible(Extensible),
    /// A filter choice this codec does not know, preserved as received. Evaluates to
    /// Undefined.
    ///
    /// Encodes back to `raw` while `raw` is one element holding exactly the other fields
    /// ([`ber::element_is`]), so the identifier, length form and contents go back on the wire
    /// as they arrived; otherwise (a value built or edited in code) from the fields, with the
    /// encoder's length form.
    Unknown {
        /// Tag number.
        tag: u32,
        constructed: bool,
        /// Contents octets (without end-of-contents octets for an indefinite length).
        content: Octets,
        /// Tag class: `context` for a choice number this codec does not know; any other
        /// class is the [`ber::Deviation::NonContextFilter`] deviation. Records written
        /// before this field existed read as `context`.
        #[serde(default = "context_class")]
        class: Class,
        /// The whole element as received (identifier, length and contents octets); empty
        /// when the value was not decoded.
        #[serde(default)]
        raw: Octets,
    },
}

fn context_class() -> Class {
    Class::Context
}

impl Filter {
    /// An unknown filter element, kept as received.
    fn unknown(tlv: &Tlv<'_>) -> Filter {
        Filter::Unknown {
            tag: tlv.tag.number,
            constructed: tlv.tag.constructed,
            content: Octets(tlv.value.to_vec()),
            class: tlv.tag.class,
            raw: Octets(tlv.raw.to_vec()),
        }
    }
}

/// Bounds applied while decoding or parsing a filter.
#[derive(Clone, Copy, Debug)]
pub struct FilterLimits {
    pub max_items: u32,
    pub max_depth: u16,
}

struct Budget {
    limits: FilterLimits,
    items: u32,
}

impl Budget {
    fn take(&mut self, depth: u16) -> Result<(), BerError> {
        self.items = self.items.saturating_add(1);
        if self.items > self.limits.max_items {
            return Err(BerError::limit("filter items"));
        }
        if depth > self.limits.max_depth {
            return Err(BerError::limit("filter depth"));
        }
        Ok(())
    }
}

fn read_octets(r: &mut Reader<'_, '_>, what: &str) -> Result<Octets, BerError> {
    let t = r.read()?;
    if !t.tag.same_slot(&Tag::OCTET_STRING) {
        return Err(BerError::Malformed {
            reason: format!("expected OCTET STRING for {what}, found {}", t.tag),
        });
    }
    r.octets(&t).map(Octets)
}

fn read_ava(r: &Reader<'_, '_>, tlv: &Tlv<'_>) -> Result<Ava, BerError> {
    let mut c = r.child(tlv)?;
    let attribute = read_octets(&mut c, "attribute description")?;
    let value = read_octets(&mut c, "assertion value")?;
    c.finish()?;
    Ok(Ava { attribute, value })
}

/// Decodes a filter element.
pub fn decode_filter(
    r: &Reader<'_, '_>,
    tlv: &Tlv<'_>,
    limits: FilterLimits,
) -> Result<Filter, BerError> {
    let mut budget = Budget { limits, items: 0 };
    decode_inner(r, tlv, 0, &mut budget)
}

fn decode_inner(
    r: &Reader<'_, '_>,
    tlv: &Tlv<'_>,
    depth: u16,
    budget: &mut Budget,
) -> Result<Filter, BerError> {
    budget.take(depth)?;
    let tag = tlv.tag;
    if tag.class != Class::Context {
        if r.ctx().deviate(ber::Deviation::NonContextFilter).is_err() {
            return Err(BerError::malformed("filter choice is not context-specific"));
        }
        return Ok(Filter::unknown(tlv));
    }
    let f = match (tag.number, tag.constructed) {
        (0 | 1, true) => {
            let mut c = r.child(tlv)?;
            let mut items = Vec::new();
            while !c.is_empty() {
                let t = c.read()?;
                items.push(decode_inner(&c, &t, depth + 1, budget)?);
            }
            if tag.number == 0 {
                Filter::And(items)
            } else {
                Filter::Or(items)
            }
        }
        (2, true) => {
            let mut c = r.child(tlv)?;
            let t = c.read()?;
            let inner = decode_inner(&c, &t, depth + 1, budget)?;
            c.finish()?;
            Filter::Not(Box::new(inner))
        }
        (3, true) => Filter::Equality(read_ava(r, tlv)?),
        (5, true) => Filter::GreaterOrEqual(read_ava(r, tlv)?),
        (6, true) => Filter::LessOrEqual(read_ava(r, tlv)?),
        (8, true) => Filter::Approx(read_ava(r, tlv)?),
        (4, true) => {
            let mut c = r.child(tlv)?;
            let attribute = read_octets(&mut c, "attribute description")?;
            let seq = c.expect(Tag::SEQUENCE, "substrings")?;
            let mut s = c.child(&seq)?;
            let mut parts = Vec::new();
            while !s.is_empty() {
                let p = s.read()?;
                if p.tag.class != ber::Class::Context {
                    return Err(BerError::malformed("substring choice"));
                }
                let v = Octets(s.octets(&p)?);
                budget.take(depth + 1)?;
                parts.push(match p.tag.number {
                    0 => SubstringPart::Initial(v),
                    1 => SubstringPart::Any(v),
                    2 => SubstringPart::Final(v),
                    _ => return Err(BerError::malformed("substring choice")),
                });
            }
            if parts.is_empty() {
                return Err(BerError::malformed("empty substrings"));
            }
            c.finish()?;
            Filter::Substrings(Substrings { attribute, parts })
        }
        (7, false) => Filter::Present(Octets(tlv.value.to_vec())),
        (9, true) => {
            let mut c = r.child(tlv)?;
            let mut rule = None;
            let mut attribute = None;
            if let Some(t) = c.read_if(Tag::ctx(1, false))? {
                rule = Some(Octets(c.octets(&t)?));
            }
            if let Some(t) = c.read_if(Tag::ctx(2, false))? {
                attribute = Some(Octets(c.octets(&t)?));
            }
            let v = c.read()?;
            if !v.tag.same_slot(&Tag::ctx(3, false)) {
                return Err(BerError::malformed("extensible match value"));
            }
            let value = Octets(c.octets(&v)?);
            let mut dn_attributes = false;
            if let Some(t) = c.read_if(Tag::ctx(4, false))? {
                dn_attributes = c.boolean(&t)?;
            }
            c.finish()?;
            if rule.is_none() && attribute.is_none() {
                return Err(BerError::malformed("extensible match without rule or type"));
            }
            Filter::Extensible(Extensible {
                rule,
                attribute,
                value,
                dn_attributes,
            })
        }
        _ => Filter::unknown(tlv),
    };
    Ok(f)
}

fn push_ava(out: &mut Vec<u8>, n: u32, ava: &Ava, form: LengthForm) {
    let mut c = Vec::new();
    ber::push_tlv(&mut c, Tag::OCTET_STRING, &ava.attribute, form);
    ber::push_tlv(&mut c, Tag::OCTET_STRING, &ava.value, form);
    ber::push_tlv(out, Tag::ctx(n, true), &c, form);
}

/// Appends the BER encoding of `f`.
pub fn encode_filter(out: &mut Vec<u8>, f: &Filter, form: LengthForm) {
    match f {
        Filter::And(items) | Filter::Or(items) => {
            let mut c = Vec::new();
            for i in items {
                encode_filter(&mut c, i, form);
            }
            let n = if matches!(f, Filter::And(_)) { 0 } else { 1 };
            ber::push_tlv(out, Tag::ctx(n, true), &c, form);
        }
        Filter::Not(inner) => {
            let mut c = Vec::new();
            encode_filter(&mut c, inner, form);
            ber::push_tlv(out, Tag::ctx(2, true), &c, form);
        }
        Filter::Equality(a) => push_ava(out, 3, a, form),
        Filter::GreaterOrEqual(a) => push_ava(out, 5, a, form),
        Filter::LessOrEqual(a) => push_ava(out, 6, a, form),
        Filter::Approx(a) => push_ava(out, 8, a, form),
        Filter::Substrings(s) => {
            let mut parts = Vec::new();
            for p in &s.parts {
                let (n, v) = match p {
                    SubstringPart::Initial(v) => (0, v),
                    SubstringPart::Any(v) => (1, v),
                    SubstringPart::Final(v) => (2, v),
                };
                ber::push_tlv(&mut parts, Tag::ctx(n, false), v, form);
            }
            let mut c = Vec::new();
            ber::push_tlv(&mut c, Tag::OCTET_STRING, &s.attribute, form);
            ber::push_tlv(&mut c, Tag::SEQUENCE, &parts, form);
            ber::push_tlv(out, Tag::ctx(4, true), &c, form);
        }
        Filter::Present(a) => ber::push_tlv(out, Tag::ctx(7, false), a, form),
        Filter::Extensible(e) => {
            let mut c = Vec::new();
            if let Some(r) = &e.rule {
                ber::push_tlv(&mut c, Tag::ctx(1, false), r, form);
            }
            if let Some(a) = &e.attribute {
                ber::push_tlv(&mut c, Tag::ctx(2, false), a, form);
            }
            ber::push_tlv(&mut c, Tag::ctx(3, false), &e.value, form);
            if e.dn_attributes {
                ber::push_tlv(&mut c, Tag::ctx(4, false), &[0xff], form);
            }
            ber::push_tlv(out, Tag::ctx(9, true), &c, form);
        }
        Filter::Unknown {
            tag,
            constructed,
            content,
            class,
            raw,
        } => {
            let t = Tag {
                class: *class,
                constructed: *constructed,
                number: *tag,
            };
            if ber::element_is(raw, t, content) {
                out.extend_from_slice(raw);
            } else {
                ber::push_tlv(out, t, content, form);
            }
        }
    }
}

// ---------------------------------------------------------------------------------------------
// RFC 4515 string form
// ---------------------------------------------------------------------------------------------

fn escape_value(out: &mut String, v: &[u8]) {
    match std::str::from_utf8(v) {
        Ok(s) => {
            for ch in s.chars() {
                match ch {
                    '*' | '(' | ')' | '\\' | '\0' => {
                        let _ = write!(out, "\\{:02x}", ch as u32);
                    }
                    c if c.is_control() => {
                        let mut buf = [0u8; 4];
                        for b in c.encode_utf8(&mut buf).bytes() {
                            let _ = write!(out, "\\{b:02x}");
                        }
                    }
                    c => out.push(c),
                }
            }
        }
        Err(_) => {
            for b in v {
                let _ = write!(out, "\\{b:02x}");
            }
        }
    }
}

fn attr_text(out: &mut String, a: &[u8]) {
    // Attribute descriptions are ASCII by grammar; anything else is escaped so the rendering
    // stays unambiguous.
    for &b in a {
        if b.is_ascii_alphanumeric() || b == b'-' || b == b';' || b == b'.' || b == b'_' {
            out.push(char::from(b));
        } else {
            let _ = write!(out, "\\{b:02x}");
        }
    }
}

impl Filter {
    /// Writes the RFC 4515 representation.
    pub fn write_to(&self, out: &mut String) {
        out.push('(');
        match self {
            Filter::And(items) | Filter::Or(items) => {
                out.push(if matches!(self, Filter::And(_)) {
                    '&'
                } else {
                    '|'
                });
                for i in items {
                    i.write_to(out);
                }
            }
            Filter::Not(inner) => {
                out.push('!');
                inner.write_to(out);
            }
            Filter::Equality(a) => {
                attr_text(out, &a.attribute);
                out.push('=');
                escape_value(out, &a.value);
            }
            Filter::GreaterOrEqual(a) => {
                attr_text(out, &a.attribute);
                out.push_str(">=");
                escape_value(out, &a.value);
            }
            Filter::LessOrEqual(a) => {
                attr_text(out, &a.attribute);
                out.push_str("<=");
                escape_value(out, &a.value);
            }
            Filter::Approx(a) => {
                attr_text(out, &a.attribute);
                out.push_str("~=");
                escape_value(out, &a.value);
            }
            Filter::Present(a) => {
                attr_text(out, a);
                out.push_str("=*");
            }
            Filter::Substrings(s) => {
                attr_text(out, &s.attribute);
                out.push('=');
                for p in &s.parts {
                    match p {
                        SubstringPart::Initial(v) => escape_value(out, v),
                        SubstringPart::Any(v) | SubstringPart::Final(v) => {
                            out.push('*');
                            escape_value(out, v);
                        }
                    }
                }
                if !matches!(s.parts.last(), Some(SubstringPart::Final(_))) {
                    out.push('*');
                }
            }
            Filter::Extensible(e) => {
                if let Some(a) = &e.attribute {
                    attr_text(out, a);
                }
                if e.dn_attributes {
                    out.push_str(":dn");
                }
                if let Some(r) = &e.rule {
                    out.push(':');
                    attr_text(out, r);
                }
                out.push_str(":=");
                escape_value(out, &e.value);
            }
            Filter::Unknown {
                tag,
                content,
                class,
                ..
            } => {
                // Not RFC 4515 (which has no form for it): `?` then the tag number, prefixed
                // by the class when it is not context-specific, then the contents in hex.
                let class = match class {
                    Class::Context => "",
                    Class::Universal => "univ-",
                    Class::Application => "app-",
                    Class::Private => "priv-",
                };
                let _ = write!(out, "?{class}{tag}:{}", hex::encode(content.as_bytes()));
            }
        }
        out.push(')');
    }

    /// Parses the RFC 4515 representation, within `limits`.
    pub fn parse(s: &str, limits: FilterLimits) -> Result<Filter, FilterParseError> {
        let mut p = Parser {
            s: s.as_bytes(),
            pos: 0,
            budget: Budget { limits, items: 0 },
        };
        let f = p.filter(0)?;
        if p.pos != p.s.len() {
            return Err(p.err("trailing characters"));
        }
        Ok(f)
    }

    /// Parses with generous default limits (persona and descriptor data).
    pub fn parse_str(s: &str) -> Result<Filter, FilterParseError> {
        Self::parse(
            s,
            FilterLimits {
                max_items: 4_096,
                max_depth: 64,
            },
        )
    }

    /// Number of nodes in the filter.
    pub fn size(&self) -> usize {
        match self {
            Filter::And(i) | Filter::Or(i) => 1 + i.iter().map(Filter::size).sum::<usize>(),
            Filter::Not(i) => 1 + i.size(),
            _ => 1,
        }
    }

    /// Visits every leaf (non-`and`/`or`/`not` node).
    pub fn for_each_leaf<'a>(&'a self, f: &mut dyn FnMut(&'a Filter)) {
        match self {
            Filter::And(i) | Filter::Or(i) => i.iter().for_each(|x| x.for_each_leaf(f)),
            Filter::Not(i) => i.for_each_leaf(f),
            leaf => f(leaf),
        }
    }
}

impl fmt::Display for Filter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut s = String::new();
        self.write_to(&mut s);
        f.write_str(&s)
    }
}

/// A filter string that does not parse.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("filter syntax error at {position}: {reason}")]
pub struct FilterParseError {
    pub position: usize,
    pub reason: String,
}

struct Parser<'a> {
    s: &'a [u8],
    pos: usize,
    budget: Budget,
}

impl Parser<'_> {
    fn err(&self, reason: &str) -> FilterParseError {
        FilterParseError {
            position: self.pos,
            reason: reason.to_owned(),
        }
    }

    fn peek(&self) -> Option<u8> {
        self.s.get(self.pos).copied()
    }

    fn eat(&mut self, b: u8) -> Result<(), FilterParseError> {
        if self.peek() == Some(b) {
            self.pos += 1;
            Ok(())
        } else {
            Err(self.err(&format!("expected '{}'", char::from(b))))
        }
    }

    fn filter(&mut self, depth: u16) -> Result<Filter, FilterParseError> {
        self.budget
            .take(depth)
            .map_err(|e| self.err(&e.to_string()))?;
        self.eat(b'(')?;
        let f = match self.peek() {
            Some(b'&') | Some(b'|') => {
                let and = self.peek() == Some(b'&');
                self.pos += 1;
                let mut items = Vec::new();
                while self.peek() == Some(b'(') {
                    items.push(self.filter(depth + 1)?);
                }
                if and {
                    Filter::And(items)
                } else {
                    Filter::Or(items)
                }
            }
            Some(b'!') => {
                self.pos += 1;
                Filter::Not(Box::new(self.filter(depth + 1)?))
            }
            _ => self.item()?,
        };
        self.eat(b')')?;
        Ok(f)
    }

    fn attr(&mut self) -> Octets {
        let start = self.pos;
        while let Some(b) = self.peek() {
            if b.is_ascii_alphanumeric() || b == b'-' || b == b';' || b == b'.' || b == b'_' {
                self.pos += 1;
            } else {
                break;
            }
        }
        Octets(self.s.get(start..self.pos).unwrap_or_default().to_vec())
    }

    /// Reads an assertion value up to `)`; `*` splits it into pieces when `stars`.
    fn value_pieces(&mut self, stars: bool) -> Result<Vec<Vec<u8>>, FilterParseError> {
        let mut pieces = vec![Vec::new()];
        loop {
            match self.peek() {
                None => return Err(self.err("unterminated value")),
                Some(b')') => break,
                Some(b'(') => return Err(self.err("unescaped '('")),
                Some(b'*') if stars => {
                    self.pos += 1;
                    pieces.push(Vec::new());
                }
                Some(b'\\') => {
                    let hex = self
                        .s
                        .get(self.pos + 1..self.pos + 3)
                        .ok_or_else(|| self.err("truncated escape"))?;
                    let text = std::str::from_utf8(hex).map_err(|_| self.err("bad escape"))?;
                    let b = u8::from_str_radix(text, 16).map_err(|_| self.err("bad escape"))?;
                    if let Some(last) = pieces.last_mut() {
                        last.push(b);
                    }
                    self.pos += 3;
                }
                Some(b) => {
                    if let Some(last) = pieces.last_mut() {
                        last.push(b);
                    }
                    self.pos += 1;
                }
            }
        }
        Ok(pieces)
    }

    fn item(&mut self) -> Result<Filter, FilterParseError> {
        let attribute = self.attr();
        // Extensible match: attr[:dn][:rule]:=value  or  [:dn]:rule:=value
        if self.peek() == Some(b':') {
            let mut dn_attributes = false;
            let mut rule = None;
            while self.peek() == Some(b':') {
                self.pos += 1;
                if self.peek() == Some(b'=') {
                    self.pos += 1;
                    let v = self.value_pieces(false)?.concat();
                    if attribute.is_empty() && rule.is_none() {
                        return Err(self.err("extensible match without rule or type"));
                    }
                    return Ok(Filter::Extensible(Extensible {
                        rule,
                        attribute: (!attribute.is_empty()).then_some(attribute),
                        value: Octets(v),
                        dn_attributes,
                    }));
                }
                let word = self.attr();
                if word.eq_ignore_ascii_case(b"dn") && rule.is_none() && !dn_attributes {
                    dn_attributes = true;
                } else if word.is_empty() {
                    return Err(self.err("empty matching rule"));
                } else {
                    rule = Some(word);
                }
            }
            return Err(self.err("expected ':='"));
        }
        if attribute.is_empty() {
            return Err(self.err("missing attribute description"));
        }
        let op = match (self.peek(), self.s.get(self.pos + 1).copied()) {
            (Some(b'~'), Some(b'=')) => 1,
            (Some(b'>'), Some(b'=')) => 2,
            (Some(b'<'), Some(b'=')) => 3,
            (Some(b'='), _) => 0,
            _ => return Err(self.err("expected a filter type")),
        };
        self.pos += if op == 0 { 1 } else { 2 };
        if op != 0 {
            let v = Octets(self.value_pieces(false)?.concat());
            let ava = Ava {
                attribute,
                value: v,
            };
            return Ok(match op {
                1 => Filter::Approx(ava),
                2 => Filter::GreaterOrEqual(ava),
                _ => Filter::LessOrEqual(ava),
            });
        }
        let pieces = self.value_pieces(true)?;
        if pieces.len() == 1 {
            let value = Octets(pieces.into_iter().next().unwrap_or_default());
            return Ok(Filter::Equality(Ava { attribute, value }));
        }
        if pieces.len() == 2 && pieces.iter().all(Vec::is_empty) {
            return Ok(Filter::Present(attribute));
        }
        let n = pieces.len();
        let mut parts = Vec::new();
        for (i, p) in pieces.into_iter().enumerate() {
            if p.is_empty() {
                if i != 0 && i != n - 1 {
                    return Err(self.err("empty substring between stars"));
                }
                continue;
            }
            parts.push(if i == 0 {
                SubstringPart::Initial(Octets(p))
            } else if i == n - 1 {
                SubstringPart::Final(Octets(p))
            } else {
                SubstringPart::Any(Octets(p))
            });
        }
        Ok(Filter::Substrings(Substrings { attribute, parts }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rt(s: &str) {
        let f = Filter::parse_str(s).unwrap_or_else(|e| panic!("{s}: {e}"));
        assert_eq!(f.to_string(), s, "{f:?}");
    }

    #[test]
    fn string_round_trips() {
        for s in [
            "(objectClass=*)",
            "(&(objectClass=user)(sAMAccountName=jdoe))",
            "(|(cn=a*)(cn=*b)(cn=*c*)(cn=a*b*c))",
            "(!(cn=x))",
            "(uid>=10)",
            "(uid<=10)",
            "(cn~=smith)",
            "(userAccountControl:1.2.3.4:=2)",
            "(cn:dn:2.5.13.5:=Fred)",
            "(:1.2.3:=x)",
            "(cn=a\\2ab)",
            "(&)",
            "(|)",
        ] {
            rt(s);
        }
    }

    #[test]
    fn rejects_bad_strings() {
        for s in [
            "",
            "(",
            "(cn=a",
            "cn=a",
            "(=a)",
            "(cn=a\\zz)",
            "(cn=a**b)",
            "(:=x)",
            "(:dn:=x)",
        ] {
            assert!(Filter::parse_str(s).is_err(), "{s}");
        }
    }

    #[test]
    fn parse_is_bounded() {
        let deep = "(!".repeat(100) + "(a=b)" + &")".repeat(100);
        assert!(
            Filter::parse(
                &deep,
                FilterLimits {
                    max_items: 1000,
                    max_depth: 10
                }
            )
            .is_err()
        );
    }
}
