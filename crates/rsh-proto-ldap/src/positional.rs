//! Reading a search filter and the attribute selection as a *position in one buffer*, the way
//! a server built on a stream-style BER library (OpenLDAP's liblber) reads them.
//!
//! Such a server has one read position and one end: the end of the whole LDAPMessage. An
//! element is bounded by that end alone, not by the element that holds it; what an inner
//! reader does not consume is what the next reader sees; and what is wrong decides the
//! answer by where the reading stood when it noticed. A persona selects this reading with
//! [`crate::ber::Tolerance::positional_search`]; without it the tree decoder of
//! [`crate::filter`] applies, which rejects the same bytes outright.
//!
//! Nothing here allocates beyond what it returns, recurses, or panics on any input.

use serde::{Deserialize, Serialize};

use crate::ber::{BerError, Class, DecodeCtx, Deviation};
use crate::filter::{Ava, Extensible, Filter, SubstringPart, Substrings};
use crate::octets::Octets;

/// Why a positional reading stopped with a notice of disconnection. Each variant is one
/// diagnostic text the persona may give ([`crate::persona::Situation`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ParseFault {
    /// The filter is nested more deeply than the limit.
    FilterTooDeep,
    /// The element where a filter should stand cannot be read.
    FilterUndecodable,
    /// An attribute value assertion that does not give two strings.
    AssertionUndecodable,
    /// A matching rule assertion whose next tag cannot be read.
    MatchingRuleUndecodable,
    /// A matching rule assertion with no value where one is due.
    MatchingValueMissing,
    /// The dnAttributes flag of a matching rule assertion does not read as a boolean.
    MatchingDnAttributesUndecodable,
    /// The attribute selection does not read.
    Attributes,
}

/// A filter read from a position, and where the reading stopped.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PositionalFilter {
    /// The filter; a part the server computes as Undefined is [`Filter::Unknown`].
    pub filter: Filter,
    /// Where the next element starts.
    pub end: usize,
}

/// The identifier and length of the element at a position.
#[derive(Clone, Copy, Debug)]
struct Head {
    /// The identifier octets, concatenated (liblber's `ber_tag_t`).
    tag: u64,
    /// The first identifier octet.
    first: u8,
    /// Where the contents start.
    content: usize,
    len: usize,
}

impl Head {
    fn end(&self) -> usize {
        self.content.saturating_add(self.len)
    }

    fn number(&self) -> u32 {
        let low = u32::from(self.first & 0x1f);
        if low != 0x1f {
            return low;
        }
        // High-tag form: the base-128 digits that followed the first octet.
        let mut n: u32 = 0;
        let bytes = self.tag.to_be_bytes();
        let skip = bytes.iter().position(|b| *b != 0).unwrap_or(bytes.len());
        for b in bytes.iter().skip(skip.saturating_add(1)) {
            n = n.saturating_mul(128).saturating_add(u32::from(b & 0x7f));
        }
        n
    }

    fn class(&self) -> Class {
        match self.first >> 6 {
            0 => Class::Universal,
            1 => Class::Application,
            2 => Class::Context,
            _ => Class::Private,
        }
    }

    fn constructed(&self) -> bool {
        self.first & 0x20 != 0
    }
}

/// An element header that does not read, and where the position stands after the attempt to
/// enter it.
#[derive(Clone, Copy, Debug)]
struct Unreadable {
    after: usize,
}

/// The read position.
pub(crate) struct Position<'a, 'c> {
    buf: &'a [u8],
    pos: usize,
    ctx: &'c DecodeCtx,
    /// Filter nodes and substring parts read so far.
    items: u32,
}

/// An AND, OR or NOT whose operands are still being read.
enum Open {
    List {
        and: bool,
        /// Where its contents end as declared: no operand starts at or after it.
        last: usize,
        operands: Vec<Filter>,
    },
    Not {
        /// Where its contents end as declared.
        last: usize,
    },
}

enum Stop {
    Fault(ParseFault),
    Limit(BerError),
}

impl From<ParseFault> for Stop {
    fn from(f: ParseFault) -> Self {
        Stop::Fault(f)
    }
}

/// What a positional reading can end with, apart from a filter.
#[derive(Debug)]
pub(crate) enum ReadFailure {
    /// The server disconnects with this fault.
    Fault(ParseFault),
    /// An engine limit was exceeded.
    Limit(BerError),
}

impl From<Stop> for ReadFailure {
    fn from(s: Stop) -> Self {
        match s {
            Stop::Fault(f) => ReadFailure::Fault(f),
            Stop::Limit(e) => ReadFailure::Limit(e),
        }
    }
}

impl<'a, 'c> Position<'a, 'c> {
    /// A position at `pos` of `buf`, whose end bounds every element.
    pub(crate) fn new(buf: &'a [u8], pos: usize, ctx: &'c DecodeCtx) -> Self {
        Self {
            buf,
            pos: pos.min(buf.len()),
            ctx,
            items: 0,
        }
    }

    fn byte(&self, at: usize) -> Option<u8> {
        self.buf.get(at).copied()
    }

    fn head(&self) -> Result<Head, Unreadable> {
        let mut at = self.pos;
        let Some(first) = self.byte(at) else {
            return Err(Unreadable { after: at });
        };
        at = at.saturating_add(1);
        let mut tag = u64::from(first);
        if first & 0x1f == 0x1f {
            loop {
                let Some(b) = self.byte(at) else {
                    return Err(Unreadable { after: at });
                };
                if tag > u64::MAX / 256 {
                    return Err(Unreadable { after: at });
                }
                tag = (tag << 8) | u64::from(b);
                at = at.saturating_add(1);
                if b & 0x80 == 0 {
                    break;
                }
            }
        }
        let Some(l) = self.byte(at) else {
            return Err(Unreadable { after: at });
        };
        at = at.saturating_add(1);
        let rest = self.buf.len().saturating_sub(at);
        let len = if l & 0x80 == 0 {
            usize::from(l)
        } else {
            let n = usize::from(l & 0x7f);
            if n == 0 || n > 8 || rest < n {
                return Err(Unreadable { after: at });
            }
            let mut len: u64 = 0;
            for _ in 0..n {
                let b = self.byte(at).unwrap_or_default();
                len = (len << 8) | u64::from(b);
                at = at.saturating_add(1);
            }
            let short = usize::try_from(len).unwrap_or(usize::MAX);
            if short < 0x80 || self.buf.get(at.saturating_sub(n)) == Some(&0) {
                let _ = self.ctx.deviate(Deviation::NonMinimalLength);
            }
            short
        };
        if len > self.buf.len().saturating_sub(at) {
            return Err(Unreadable { after: at });
        }
        Ok(Head {
            tag,
            first,
            content: at,
            len,
        })
    }

    /// Reads the next element whole (liblber's `m`, `x`).
    fn take(&mut self) -> Option<(Head, &'a [u8])> {
        let h = self.head().ok()?;
        let content = self.buf.get(h.content..h.end())?;
        self.pos = h.end();
        Some((h, content))
    }

    /// Enters the next element (liblber's `{`). On failure the position moves as far as the
    /// header was read.
    fn enter(&mut self) -> Option<Head> {
        match self.head() {
            Ok(h) => {
                self.pos = h.content;
                Some(h)
            }
            Err(u) => {
                self.pos = u.after.min(self.buf.len());
                None
            }
        }
    }

    fn string(&mut self) -> Option<Vec<u8>> {
        let (h, content) = self.take()?;
        if h.tag != 0x04 {
            let _ = self.ctx.deviate(if h.tag == 0x24 {
                Deviation::ConstructedString
            } else {
                Deviation::WrongTag
            });
        }
        Some(content.to_vec())
    }

    fn count(&mut self) -> Result<(), Stop> {
        self.items = self.items.saturating_add(1);
        if self.items > self.ctx.limits.max_filter_items {
            return Err(Stop::Limit(BerError::limit("filter items")));
        }
        Ok(())
    }

    /// Notes that reading an element did not end where the element does.
    fn ends_at(&self, declared: usize) {
        if self.pos != declared {
            let _ = self.ctx.deviate(Deviation::TrailingData);
        }
    }

    /// The filter at the position.
    pub(crate) fn filter(&mut self) -> Result<PositionalFilter, ReadFailure> {
        let filter = self.tree()?;
        Ok(PositionalFilter {
            filter,
            end: self.pos,
        })
    }

    fn tree(&mut self) -> Result<Filter, Stop> {
        let mut open: Vec<Open> = Vec::new();
        loop {
            // One filter element, as `get_filter0` reads it.
            if open.len() > usize::from(self.ctx.limits.max_filter_depth) {
                return Err(ParseFault::FilterTooDeep.into());
            }
            let start = self.pos;
            let Ok(h) = self.head() else {
                return Err(ParseFault::FilterUndecodable.into());
            };
            self.count()?;
            let mut done = match h.tag {
                0xa0 | 0xa1 => {
                    let and = h.tag == 0xa0;
                    self.pos = h.content;
                    let last = h.end();
                    if h.len > 0 && self.head().is_ok() {
                        open.push(Open::List {
                            and,
                            last,
                            operands: Vec::new(),
                        });
                        continue;
                    }
                    self.ends_at(last);
                    list(and, Vec::new())
                }
                0xa2 => {
                    self.pos = h.content;
                    open.push(Open::Not { last: h.end() });
                    continue;
                }
                _ => self.leaf(start, h)?,
            };
            // Close every operator this element completes.
            loop {
                match open.pop() {
                    None => return Ok(done),
                    Some(Open::Not { last }) => {
                        self.ends_at(last);
                        done = Filter::Not(Box::new(done));
                    }
                    Some(Open::List {
                        and,
                        last,
                        mut operands,
                    }) => {
                        operands.push(done);
                        if self.pos < last && self.head().is_ok() {
                            open.push(Open::List {
                                and,
                                last,
                                operands,
                            });
                            break;
                        }
                        self.ends_at(last);
                        done = list(and, operands);
                    }
                }
            }
        }
    }

    /// A filter element that holds no filters. `start` is where it begins, `h` its header.
    fn leaf(&mut self, start: usize, h: Head) -> Result<Filter, Stop> {
        let f = match h.tag {
            0xa3 | 0xa5 | 0xa6 | 0xa8 => {
                let ava = self.ava(h)?;
                match h.tag {
                    0xa3 => Filter::Equality(ava),
                    0xa5 => Filter::GreaterOrEqual(ava),
                    0xa6 => Filter::LessOrEqual(ava),
                    _ => Filter::Approx(ava),
                }
            }
            0xa4 => self.substrings(start, h)?,
            0x87 => {
                let Some((_, content)) = self.take() else {
                    return Err(ParseFault::FilterUndecodable.into());
                };
                Filter::Present(Octets(content.to_vec()))
            }
            0xa9 => self.extensible(start, h)?,
            _ => {
                if self.take().is_none() {
                    return Err(ParseFault::FilterUndecodable.into());
                }
                if h.class() != Class::Context {
                    let _ = self.ctx.deviate(Deviation::NonContextFilter);
                }
                self.undefined(start, h)
            }
        };
        Ok(f)
    }

    /// A filter computed as Undefined: the bytes from `start` to the position are kept.
    fn undefined(&self, start: usize, h: Head) -> Filter {
        let raw = self.buf.get(start..self.pos).unwrap_or_default();
        let content = self.buf.get(h.content..self.pos).unwrap_or_default();
        Filter::Unknown {
            tag: h.number(),
            constructed: h.constructed(),
            content: Octets(content.to_vec()),
            class: h.class(),
            raw: Octets(raw.to_vec()),
        }
    }

    /// `{mm}` as a compare request's assertion is read: `None` when it does not give two
    /// strings.
    pub(crate) fn pair(&mut self) -> Option<(Octets, Octets)> {
        let h = self.enter()?;
        if h.tag != 0x30 {
            let _ = self.ctx.deviate(Deviation::WrongTag);
        }
        let attribute = self.string()?;
        let value = self.string()?;
        self.ends_at(h.end());
        Some((Octets(attribute), Octets(value)))
    }

    /// `{mm}`: whatever follows the second string is left where it is.
    fn ava(&mut self, h: Head) -> Result<Ava, Stop> {
        self.pos = h.content;
        let attribute = self.string();
        let value = attribute.as_ref().and_then(|_| self.string());
        let (Some(attribute), Some(value)) = (attribute, value) else {
            return Err(ParseFault::AssertionUndecodable.into());
        };
        self.ends_at(h.end());
        Ok(Ava {
            attribute: Octets(attribute),
            value: Octets(value),
        })
    }

    fn substrings(&mut self, start: usize, h: Head) -> Result<Filter, Stop> {
        self.pos = h.content;
        let Some(attribute) = self.string() else {
            return Err(ParseFault::FilterUndecodable.into());
        };
        let mut parts: Vec<SubstringPart> = Vec::new();
        // `ber_first_element`: enter whatever follows and look at what is in it.
        let entered = self.enter();
        let last = entered.map(|s| s.end());
        let mut more = entered.is_some_and(|s| s.len > 0) && self.head().is_ok();
        let mut undefined = false;
        while more {
            let Ok(p) = self.head() else {
                break;
            };
            self.count()?;
            let Some((_, content)) = self.take() else {
                break;
            };
            // What the server refuses ends the reading here, with the rest unread.
            if content.is_empty() {
                undefined = true;
                break;
            }
            let value = Octets(content.to_vec());
            let has_initial = parts.iter().any(|p| matches!(p, SubstringPart::Initial(_)));
            let has_final = parts.iter().any(|p| matches!(p, SubstringPart::Final(_)));
            let part = match p.tag {
                0x80 if !has_initial && parts.is_empty() => SubstringPart::Initial(value),
                0x81 if !has_final => SubstringPart::Any(value),
                0x82 if !has_final => SubstringPart::Final(value),
                _ => {
                    undefined = true;
                    break;
                }
            };
            parts.push(part);
            more = last.is_some_and(|l| self.pos < l) && self.head().is_ok();
        }
        if parts.is_empty() {
            undefined = true;
        }
        if undefined {
            return Ok(self.undefined(start, h));
        }
        self.ends_at(last.unwrap_or(self.pos));
        self.ends_at(h.end());
        Ok(Filter::Substrings(Substrings {
            attribute: Octets(attribute),
            parts,
        }))
    }

    fn extensible(&mut self, start: usize, h: Head) -> Result<Filter, Stop> {
        const UNREADABLE: ParseFault = ParseFault::MatchingRuleUndecodable;
        self.pos = h.content;
        let mut rule = None;
        let mut attribute = None;
        let mut next = self.head().map_err(|_| UNREADABLE)?;
        if next.tag == 0x81 {
            let (_, content) = self.take().ok_or(UNREADABLE)?;
            rule = Some(Octets(content.to_vec()));
            next = self.head().map_err(|_| UNREADABLE)?;
        }
        if next.tag == 0x82 {
            let (_, content) = self.take().ok_or(UNREADABLE)?;
            attribute = Some(Octets(content.to_vec()));
            next = self.head().map_err(|_| UNREADABLE)?;
        }
        if next.tag != 0x83 {
            return Err(ParseFault::MatchingValueMissing.into());
        }
        let (_, content) = self.take().ok_or(UNREADABLE)?;
        let value = Octets(content.to_vec());
        let mut dn_attributes = None;
        if self.head().is_ok_and(|n| n.tag == 0x84) {
            // `b`: an integer of at most four octets.
            let (_, flag) = self.take().ok_or(UNREADABLE)?;
            if flag.len() > 4 {
                return Err(ParseFault::MatchingDnAttributesUndecodable.into());
            }
            dn_attributes = Some(flag.iter().any(|b| *b != 0));
        }
        self.ends_at(h.end());
        if rule.is_none() && attribute.is_none() {
            return Ok(self.undefined(start, h));
        }
        Ok(Filter::Extensible(Extensible {
            rule,
            attribute,
            value,
            dn_attributes,
        }))
    }

    /// `{M}}`: the attribute selection, whatever its tag. Every element in it must end where
    /// it does.
    pub(crate) fn attributes(&mut self) -> Result<Vec<Octets>, ReadFailure> {
        const BAD: ReadFailure = ReadFailure::Fault(ParseFault::Attributes);
        let Some(seq) = self.enter() else {
            return Err(BAD);
        };
        if seq.tag != 0x30 {
            let _ = self.ctx.deviate(Deviation::WrongTag);
        }
        let last = seq.end();
        let mut out = Vec::new();
        while self.pos < last {
            if out.len() >= self.ctx.limits.max_attributes as usize {
                return Err(ReadFailure::Limit(BerError::limit("requested attributes")));
            }
            let Some(name) = self.string() else {
                return Err(BAD);
            };
            out.push(Octets(name));
        }
        if self.pos != last {
            return Err(BAD);
        }
        Ok(out)
    }

    /// Where the position stands.
    pub(crate) fn offset(&self) -> usize {
        self.pos
    }
}

fn list(and: bool, operands: Vec<Filter>) -> Filter {
    if and {
        Filter::And(operands)
    } else {
        Filter::Or(operands)
    }
}

/// The tag a positionally read [`Filter::Unknown`] has when it stands for a substrings
/// filter the server gave up on (as opposed to a filter choice it does not know).
pub(crate) fn is_abandoned_substrings(f: &Filter) -> bool {
    matches!(
        f,
        Filter::Unknown {
            tag: 4,
            constructed: true,
            class: Class::Context,
            ..
        }
    )
}

/// The filter a control value holds, read positionally: bytes after it are ignored.
pub(crate) fn filter_of_value(value: &[u8], ctx: &DecodeCtx) -> Result<Filter, ReadFailure> {
    Position::new(value, 0, ctx).filter().map(|f| {
        if f.end != value.len() {
            let _ = ctx.deviate(Deviation::TrailingData);
        }
        f.filter
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ber::{DecodeLimits, LengthForm, Tag, Tolerance};
    use crate::filter::{FilterLimits, decode_filter, encode_filter};

    fn ctx() -> DecodeCtx {
        DecodeCtx::new(DecodeLimits::default(), Tolerance::default())
    }

    fn read(bytes: &[u8]) -> Result<PositionalFilter, ReadFailure> {
        Position::new(bytes, 0, &ctx()).filter()
    }

    #[test]
    fn well_formed_filters_read_as_the_tree_decoder_reads_them() {
        for text in [
            "(uid=jsmith)",
            "(&(objectClass=person)(|(uid=a)(sn>=b)(sn<=c)(sn~=d))(!(cn=*)))",
            "(cn=a*b*c)",
            "(cn=*x*)",
            "(member:1.2.840.113556.1.4.1941:=cn=x,dc=y)",
            "(sn:dn:caseExactMatch:=Smith)",
            "(&)",
            "(|)",
        ] {
            let f = Filter::parse_str(text).unwrap();
            let mut bytes = Vec::new();
            encode_filter(&mut bytes, &f, LengthForm::Minimal);
            let got = read(&bytes).unwrap();
            assert_eq!(got.filter, f, "{text}");
            assert_eq!(got.end, bytes.len(), "{text}");
            let c = ctx();
            let mut r = crate::ber::Reader::new(&bytes, &c);
            let t = r.read().unwrap();
            let limits = FilterLimits {
                max_items: 100,
                max_depth: 20,
            };
            assert_eq!(decode_filter(&r, &t, limits).unwrap(), got.filter, "{text}");
            assert!(ctx().deviations().is_empty());
        }
    }

    #[test]
    fn a_position_is_bounded_by_the_buffer_only() {
        // AND declaring four bytes holds an equality that declares five: the inner element is
        // read from what follows the AND.
        let got = read(&[0xa0, 0x04, 0xa3, 0x05, 0x04, 0x01, b'a', 0x04, 0x00]).unwrap();
        assert_eq!(got.end, 9);
        assert!(matches!(got.filter, Filter::And(ref i) if i.len() == 1));
    }

    #[test]
    fn faults_are_named_where_the_reading_stops() {
        let fault = |b: &[u8]| match read(b) {
            Err(ReadFailure::Fault(f)) => f,
            other => panic!("{other:?}"),
        };
        assert_eq!(fault(&[]), ParseFault::FilterUndecodable);
        assert_eq!(fault(&[0xa3, 0x00]), ParseFault::AssertionUndecodable);
        assert_eq!(fault(&[0xa9, 0x00]), ParseFault::MatchingRuleUndecodable);
        assert_eq!(
            fault(&[0xa9, 0x02, 0x84, 0x00]),
            ParseFault::MatchingValueMissing
        );
        assert_eq!(
            fault(&[0xa9, 0x08, 0x83, 0x00, 0x84, 0x05, 0, 0, 0, 0, 0]),
            ParseFault::MatchingDnAttributesUndecodable
        );
    }

    #[test]
    fn depth_is_bounded_without_recursion() {
        let limits = DecodeLimits {
            max_filter_depth: 1000,
            max_filter_items: 100_000,
            ..DecodeLimits::default()
        };
        let c = DecodeCtx::new(limits, Tolerance::default());
        let mut bytes = vec![0x87, 0x01, b'a'];
        for _ in 0..50_000 {
            bytes = crate::ber::tlv(Tag::ctx(2, true), &bytes, LengthForm::Minimal);
        }
        assert!(matches!(
            Position::new(&bytes, 0, &c).filter(),
            Err(ReadFailure::Fault(ParseFault::FilterTooDeep))
        ));
    }

    #[test]
    fn a_wrong_tag_is_a_deviation_and_not_a_fault() {
        let c = ctx();
        let got = Position::new(&[0xa3, 0x06, 0x02, 0x01, b'a', 0x04, 0x01, b'b'], 0, &c)
            .filter()
            .unwrap();
        assert!(matches!(got.filter, Filter::Equality(_)));
        assert_eq!(c.deviations(), vec![Deviation::WrongTag]);
    }
}
