//! Search: root entry, scoped iteration in store order with index planning, filter
//! evaluation under the work budget, access rules, attribute selection (special selectors,
//! types-only, range retrieval), paging, server-side sort, size and time limits, abandon,
//! continuation references, and the telemetry that says what the client learnt.

use std::borrow::Cow;
use std::cmp::Ordering;
use std::collections::hash_map::DefaultHasher;
use std::collections::{BTreeSet, HashSet};
use std::hash::{Hash, Hasher};
use std::sync::Arc;
use std::time::Duration;

use indexmap::IndexMap;

use rsh_base::random_array;

use super::control::{self, Gate, ValuesFault, ValuesFilter};
use super::order::Estimates;
use super::persist::{self, PersistMode, Persistent, SyncParams, SyncRequest};
use super::plan::plan;
use super::{Conn, Interrupt, PageState, Tpl, class_index, lossy};
use crate::ber::{self, DecodeCtx, LengthForm, Reader, Tag};
use crate::dn;
use crate::eval::{AttributeOptions, EntryView, Evaluator, Tri, YIELD_STEPS};
use crate::events::{AnomalyKind, EndReason, IdentityClass, LdapEvent, SearchEvent};
use crate::filter::{Filter, encode_filter};
use crate::idforms::{self, BaseForm};
use crate::msg::{Control, PartialAttribute, ProtocolOp, SearchRequest, SearchResultEntry};
use crate::octets::Octets;
use crate::overlay::{OverlayEntry, PrincipalView};
use crate::persona::{
    AliasMatched, AliasPolicy, AttributeOrder, ComputedPlace, ControlKind, ControlOp, CookieFormat,
    DeclaredResponse, Diagnostic, NameCase, ObjectIdentifiers, Outcome, OutsideMode, SearchField,
    Situation, TemplateInput, Visibility,
};
use crate::positional::{ParseFault, ReadFailure};
use crate::schema::{self, DescriptionKind, RuleKind, Schema, Syntax};
use crate::store::{Attribute, DirectoryStore, Entry, EntryId};

/// A candidate entry: in the store, or added to the principal's overlay.
#[derive(Clone, Debug)]
pub(crate) enum Cand {
    Store(EntryId),
    Added(String),
}

/// A search gives way to other work after this many entries examined, or this many filter
/// steps ([`YIELD_STEPS`]), whichever comes first.
const YIELD_ENTRIES: u64 = 256;
/// The most work of a matched values filter on one entry, its `weight` times the values, a
/// value counting once and once more for every [`VALUE_PAIR_OCTETS`] of it: they are picked
/// while the entry is written out, which nothing interrupts.
const MAX_VALUE_PAIRS: u64 = 65_536;
const VALUE_PAIR_OCTETS: usize = 256;

/// One requested attribute description.
#[derive(Clone, Debug)]
struct Requested {
    base_raw: String,
    range: Option<(usize, Option<usize>)>,
}

#[derive(Clone, Debug, Default)]
pub(super) struct Selection {
    all_user: bool,
    all_op: bool,
    /// By key, in request order; the first description of a key counts.
    explicit: IndexMap<String, Requested>,
    /// What the SD flags control asked for; without it the descriptor attribute is not sent.
    sd: Option<SdRequest>,
    /// The extended DN control was sent: DNs carry identifiers, as text when `true`.
    extended_dn: Option<bool>,
}

/// Which parts of security descriptors one search is sent.
#[derive(Clone, Copy, Debug)]
pub(super) struct SdRequest {
    flags: u32,
    /// Whether the SACL may be read.
    privileged: bool,
    /// Without the SD flags control the descriptor is sent only where it is named: `*`
    /// does not bring it.
    named_only: bool,
}

/// All four parts of a descriptor: what flags of zero, or no control at all, ask for.
const SD_ALL_PARTS: u32 = 0xf;

impl Selection {
    fn find(&self, key: &str) -> Option<&Requested> {
        self.explicit.get(key)
    }

    /// Whether a requested description names the attribute `key`.
    fn names(&self, schema: &Schema, key: &str) -> bool {
        // Only a tagged variant needs a walk of what was asked.
        self.explicit.contains_key(key)
            || if key.contains(';') {
                self.explicit.keys().any(|k| schema.names(k, key))
            } else {
                schema
                    .supertypes(key)
                    .iter()
                    .any(|k| self.explicit.contains_key(k))
            }
    }
}

/// The number C's `%u` reads at the start of `s` and what follows it.
fn scan_unsigned(s: &str) -> Option<(u32, &str)> {
    let s = s.trim_start_matches([' ', '\t', '\n', '\r', '\x0b', '\x0c']);
    let (negative, s) = match s.strip_prefix('-') {
        Some(rest) => (true, rest),
        None => (false, s.strip_prefix('+').unwrap_or(s)),
    };
    let digits = s.bytes().take_while(u8::is_ascii_digit).count();
    let (number, rest) = s.split_at_checked(digits)?;
    if number.is_empty() {
        return None;
    }
    let value = number.bytes().fold(0u32, |n, d| {
        n.wrapping_mul(10)
            .wrapping_add(u32::from(d.saturating_sub(b'0')))
    });
    let value = if negative {
        value.wrapping_neg()
    } else {
        value
    };
    Some((value, rest))
}

/// A `range=` option: the first value asked and the last, open when `None`.
fn parse_range(opt: &str, scanf: bool) -> Option<(usize, Option<usize>)> {
    if scanf {
        let (lo, rest) = scan_unsigned(opt.strip_prefix("range=")?)?;
        let hi = rest.strip_prefix('-').and_then(scan_unsigned);
        return Some((lo as usize, hi.map(|(h, _)| h as usize)));
    }
    let rest = opt.strip_prefix("range=").or_else(|| {
        opt.to_ascii_lowercase()
            .starts_with("range=")
            .then(|| opt.get(6..).unwrap_or_default())
    })?;
    let (lo, hi) = rest.split_once('-')?;
    let lo: usize = lo.trim().parse().ok()?;
    let hi = if hi.trim() == "*" {
        None
    } else {
        let h: usize = hi.trim().parse().ok()?;
        if h < lo {
            return None;
        }
        Some(h)
    };
    Some((lo, hi))
}

/// Sort key from a server-side sort control.
#[derive(Clone, Debug)]
struct SortKey {
    key: String,
    rule: Option<String>,
    reverse: bool,
}

/// The elements of the SEQUENCE that `v` is, with nothing after them.
fn elements(v: &[u8], ctx: &DecodeCtx) -> Option<Vec<(Tag, Vec<u8>)>> {
    let mut r = Reader::new(v, ctx);
    let seq = r.expect(Tag::SEQUENCE, "control value").ok()?;
    let mut c = r.child(&seq).ok()?;
    let mut out = Vec::new();
    while !c.is_empty() {
        let t = c.read().ok()?;
        let tag = t.tag;
        // Sixteen are more than any of these values has.
        if out.len() >= 16 {
            return None;
        }
        out.push((tag, c.octets(&t).ok()?));
    }
    r.is_empty().then_some(out)
}

fn parse_paged(v: &[u8], ctx: &DecodeCtx) -> Option<(i64, Vec<u8>)> {
    let mut r = Reader::new(v, ctx);
    let seq = r.expect(Tag::SEQUENCE, "paged").ok()?;
    let mut c = r.child(&seq).ok()?;
    let size_t = c.expect(Tag::INTEGER, "size").ok()?;
    let size = c.integer(&size_t).ok()?;
    let cookie_t = c.read().ok()?;
    if !cookie_t.tag.same_slot(&Tag::OCTET_STRING) {
        return None;
    }
    let cookie = c.octets(&cookie_t).ok()?;
    Some((size, cookie))
}

/// The flags of an SD flags control: SEQUENCE { Flags INTEGER } (MS-ADTS 3.1.1.3.4.1.11).
pub(super) fn parse_sd_flags(v: &[u8], ctx: &DecodeCtx) -> Option<u32> {
    let mut r = Reader::new(v, ctx);
    let seq = r.expect(Tag::SEQUENCE, "sd flags").ok()?;
    let mut c = r.child(&seq).ok()?;
    let flags = c.expect(Tag::INTEGER, "flags").ok()?;
    let flags = c.integer(&flags).ok()?;
    // A 32-bit value: clients send the high bit as a negative or a large integer.
    u32::try_from(flags)
        .ok()
        .or_else(|| i32::try_from(flags).ok().map(|f| f as u32))
}

/// The format of an extended DN control value: `SEQUENCE { INTEGER }`.
fn parse_extended_dn(v: &[u8], ctx: &DecodeCtx) -> Option<i64> {
    let mut r = Reader::new(v, ctx);
    let seq = r.expect(Tag::SEQUENCE, "extended dn").ok()?;
    let mut c = r.child(&seq).ok()?;
    let format = c.expect(Tag::INTEGER, "format").ok()?;
    c.integer(&format).ok()
}

/// The source attribute of an attribute scoped query: `SEQUENCE { OCTET STRING }`.
fn parse_asq(v: &[u8], ctx: &DecodeCtx) -> Option<String> {
    match elements(v, ctx)?.as_slice() {
        [(tag, name)] if tag.same_slot(&Tag::OCTET_STRING) => Some(lossy(name)),
        _ => None,
    }
}

/// The flags of a DirSync request: `SEQUENCE { INTEGER, INTEGER, OCTET STRING }`.
fn parse_dirsync(v: &[u8], ctx: &DecodeCtx) -> Option<i64> {
    let parts = elements(v, ctx)?;
    let [(a, flags), (b, _), (c, _)] = parts.as_slice() else {
        return None;
    };
    let shaped =
        a.same_slot(&Tag::INTEGER) && b.same_slot(&Tag::INTEGER) && c.same_slot(&Tag::OCTET_STRING);
    (shaped && flags.len() <= 8).then(|| {
        let negative = flags.first().is_some_and(|x| x & 0x80 != 0);
        flags
            .iter()
            .fold(if negative { -1 } else { 0 }, |n: i64, x| {
                n.wrapping_shl(8) | i64::from(*x)
            })
    })
}

/// Whether `filter` has an approximate match anywhere.
fn has_approx(filter: &Filter) -> bool {
    let mut left = vec![filter];
    while let Some(f) = left.pop() {
        match f {
            Filter::Approx(_) => return true,
            Filter::And(items) | Filter::Or(items) => left.extend(items),
            Filter::Not(inner) => left.push(inner),
            _ => {}
        }
    }
    false
}

fn encode_paged(size: i64, cookie: &[u8]) -> Vec<u8> {
    let mut c = Vec::new();
    ber::push_tlv(
        &mut c,
        Tag::INTEGER,
        &ber::int_content(size),
        ber::LengthForm::Minimal,
    );
    ber::push_tlv(&mut c, Tag::OCTET_STRING, cookie, ber::LengthForm::Minimal);
    ber::tlv(Tag::SEQUENCE, &c, ber::LengthForm::Minimal)
}

fn parse_sort(v: &[u8], ctx: &DecodeCtx, schema: &Schema) -> Option<Vec<SortKey>> {
    let mut r = Reader::new(v, ctx);
    let seq = r.expect(Tag::SEQUENCE, "sort keys").ok()?;
    let mut c = r.child(&seq).ok()?;
    let mut out = Vec::new();
    while !c.is_empty() {
        let k = c.expect(Tag::SEQUENCE, "sort key").ok()?;
        let mut kr = c.child(&k).ok()?;
        let at = kr.read().ok()?;
        if !at.tag.same_slot(&Tag::OCTET_STRING) {
            return None;
        }
        let attr = lossy(&kr.octets(&at).ok()?);
        let mut rule = None;
        let mut reverse = false;
        if let Some(t) = kr.read_if(Tag::ctx(0, false)).ok()? {
            rule = Some(lossy(&kr.octets(&t).ok()?));
        }
        if let Some(t) = kr.read_if(Tag::ctx(1, false)).ok()? {
            reverse = kr.boolean(&t).ok()?;
        }
        out.push(SortKey {
            key: schema.canonical(&attr),
            rule,
            reverse,
        });
        if out.len() > 16 {
            return None;
        }
    }
    Some(out)
}

/// The attribute scoped query response: `SEQUENCE { ENUMERATED }`.
fn encode_scoped(code: i64) -> Vec<u8> {
    let m = ber::LengthForm::Minimal;
    let mut c = Vec::new();
    ber::push_tlv(&mut c, Tag::ENUMERATED, &ber::int_content(code), m);
    ber::tlv(Tag::SEQUENCE, &c, m)
}

fn encode_sort_result(code: i64, attr: Option<&str>) -> Vec<u8> {
    let mut c = Vec::new();
    ber::push_tlv(
        &mut c,
        Tag::ENUMERATED,
        &ber::int_content(code),
        ber::LengthForm::Minimal,
    );
    if let Some(a) = attr {
        ber::push_tlv(
            &mut c,
            Tag::ctx(0, false),
            a.as_bytes(),
            ber::LengthForm::Minimal,
        );
    }
    ber::tlv(Tag::SEQUENCE, &c, ber::LengthForm::Minimal)
}

/// A persistent search request.
struct PsearchReq {
    types: i64,
    changes_only: bool,
    return_ecs: bool,
    ecn_oid: Option<String>,
    max: u32,
}

/// Target of a virtual list view request.
#[derive(Clone, Debug)]
enum VlvTarget {
    Offset { offset: i64, content_count: i64 },
    Value(Vec<u8>),
}

/// A virtual list view request.
#[derive(Clone, Debug)]
struct VlvRequest {
    before: i64,
    after: i64,
    target: VlvTarget,
    context: Option<Vec<u8>>,
}

/// The persona's VLV parameters.
struct VlvSpec {
    response_oid: String,
    max_window: u32,
    too_large_result: i64,
    offset_range_result: i64,
    sort_missing_result: i64,
    sort_missing_bare: bool,
    unchecked_window: bool,
    assigns_context: bool,
    paged_refusal: Option<Diagnostic>,
}

fn parse_vlv(v: &[u8], ctx: &DecodeCtx) -> Option<VlvRequest> {
    let mut r = Reader::new(v, ctx);
    let seq = r.expect(Tag::SEQUENCE, "vlv").ok()?;
    let mut c = r.child(&seq).ok()?;
    let b = c.expect(Tag::INTEGER, "beforeCount").ok()?;
    let before = c.integer(&b).ok()?;
    let a = c.expect(Tag::INTEGER, "afterCount").ok()?;
    let after = c.integer(&a).ok()?;
    let t = c.read().ok()?;
    let target = if t.tag == Tag::ctx(0, true) {
        let mut o = c.child(&t).ok()?;
        let off = o.expect(Tag::INTEGER, "offset").ok()?;
        let offset = o.integer(&off).ok()?;
        let cc = o.expect(Tag::INTEGER, "contentCount").ok()?;
        let content_count = o.integer(&cc).ok()?;
        VlvTarget::Offset {
            offset,
            content_count,
        }
    } else if t.tag.same_slot(&Tag::ctx(1, false)) {
        VlvTarget::Value(c.octets(&t).ok()?)
    } else {
        return None;
    };
    let mut context = None;
    if let Some(x) = c.read_if(Tag::OCTET_STRING).ok()? {
        context = Some(c.octets(&x).ok()?);
    }
    Some(VlvRequest {
        before,
        after,
        target,
        context,
    })
}

fn encode_vlv(target: i64, count: i64, result: i64, context: Option<&[u8]>) -> Vec<u8> {
    let m = ber::LengthForm::Minimal;
    let mut c = Vec::new();
    ber::push_tlv(&mut c, Tag::INTEGER, &ber::int_content(target), m);
    ber::push_tlv(&mut c, Tag::INTEGER, &ber::int_content(count), m);
    ber::push_tlv(&mut c, Tag::ENUMERATED, &ber::int_content(result), m);
    if let Some(x) = context {
        ber::push_tlv(&mut c, Tag::OCTET_STRING, x, m);
    }
    ber::tlv(Tag::SEQUENCE, &c, m)
}

/// Why an assertion control gives no filter.
pub(super) enum AssertionFault {
    /// No value, or an empty one.
    Missing(Situation),
    Undecodable,
    /// Read positionally, it stops the server.
    Read(ParseFault),
}

/// The filter carried by an assertion control value. Bytes after it are accepted where
/// trailing data is tolerated.
pub(super) fn parse_assertion(
    value: Option<&[u8]>,
    ctx: &DecodeCtx,
) -> Result<Filter, AssertionFault> {
    let v = value.ok_or(AssertionFault::Missing(Situation::AssertionValueAbsent))?;
    if v.is_empty() {
        return Err(AssertionFault::Missing(Situation::AssertionValueEmpty));
    }
    if ctx.tolerance.positional_search {
        return crate::positional::filter_of_value(v, ctx).map_err(|e| match e {
            ReadFailure::Fault(f) => AssertionFault::Read(f),
            ReadFailure::Limit(_) => AssertionFault::Undecodable,
        });
    }
    let mut r = Reader::new(v, ctx);
    let t = r.read().map_err(|_| AssertionFault::Undecodable)?;
    let f = crate::filter::decode_filter(
        &r,
        &t,
        crate::filter::FilterLimits {
            max_items: ctx.limits.max_filter_items,
            max_depth: ctx.limits.max_filter_depth,
        },
    )
    .map_err(|_| AssertionFault::Undecodable)?;
    if !r.is_empty() && !ctx.tolerance.trailing_data {
        return Err(AssertionFault::Undecodable);
    }
    Ok(f)
}

/// A BOOLEAN control value.
fn parse_boolean(v: &[u8], ctx: &DecodeCtx) -> Option<bool> {
    let mut r = Reader::new(v, ctx);
    let t = r.read().ok()?;
    if t.tag != Tag::BOOLEAN || !r.is_empty() {
        return None;
    }
    r.boolean(&t).ok()
}

/// Whether the subentries control (`(object class, visible)`) leaves `e` out.
fn subentry_skip(rule: Option<&(String, bool)>, e: &Entry) -> bool {
    let Some((oc, visible)) = rule else {
        return false;
    };
    let is_sub = e.get("objectclass").is_some_and(|a| {
        a.values
            .iter()
            .any(|v| v.bytes.eq_ignore_ascii_case(oc.as_bytes()))
    });
    is_sub != *visible
}

/// Why an alias could not be followed.
struct AliasFault {
    outcome: Outcome,
    matched: String,
    situation: Option<Situation>,
}

/// Whether `e` is an alias entry.
fn is_alias(e: &Entry, ap: &AliasPolicy) -> bool {
    e.get("objectclass").is_some_and(|a| {
        a.values
            .iter()
            .any(|v| v.bytes.eq_ignore_ascii_case(ap.object_class.as_bytes()))
    })
}

/// What is wrong with the first attribute description of `f` that is not one (RFC 4512
/// §2.5). The filter's depth is bounded by the decoding limits.
fn description_fault(f: &Filter) -> Option<Situation> {
    let text = |d: &[u8]| {
        if d.is_empty() {
            Some(Situation::FilterAttributeEmpty)
        } else if d
            .iter()
            .any(|b| !b.is_ascii_alphanumeric() && !b"-;.=*".contains(b))
        {
            Some(Situation::FilterAttributeInvalid)
        } else {
            None
        }
    };
    match f {
        Filter::And(items) | Filter::Or(items) => items.iter().find_map(description_fault),
        Filter::Not(inner) => description_fault(inner),
        Filter::Equality(a)
        | Filter::GreaterOrEqual(a)
        | Filter::LessOrEqual(a)
        | Filter::Approx(a) => text(&a.attribute),
        // A presence assertion is computed false for such a description, without a message.
        Filter::Present(_) => None,
        Filter::Substrings(s) => text(&s.attribute),
        Filter::Extensible(e) => e.attribute.as_deref().and_then(text),
        Filter::Unknown { .. } => None,
    }
}

/// The text a server that reads a filter once, left to right, is left holding: every part of
/// the filter may write or clear one message, and the last one to do so wins. Bounded by the
/// decoding limits like [`description_fault`].
fn hold_description_fault(f: &Filter, schema: &Schema, held: &mut Option<Situation>) {
    fn text(d: &[u8]) -> Option<Situation> {
        if d.is_empty() {
            Some(Situation::FilterAttributeEmpty)
        } else if !d.first().is_some_and(u8::is_ascii_alphanumeric)
            || d.iter()
                .any(|b| !b.is_ascii_alphanumeric() && !b"-;.".contains(b))
        {
            Some(Situation::FilterAttributeInvalid)
        } else {
            None
        }
    }
    fn known<'a>(schema: &Schema, d: &'a [u8]) -> Option<&'a str> {
        std::str::from_utf8(d).ok().filter(|d| schema.is_known(d))
    }
    // Pre-order, which is the order the parts were read in.
    let mut next = vec![f];
    while let Some(f) = next.pop() {
        match f {
            Filter::And(items) | Filter::Or(items) => next.extend(items.iter().rev()),
            Filter::Not(inner) => next.push(inner),
            Filter::Equality(a)
            | Filter::GreaterOrEqual(a)
            | Filter::LessOrEqual(a)
            | Filter::Approx(a) => {
                let invalid = text(&a.attribute);
                match known(schema, &a.attribute) {
                    // A value the attribute cannot hold clears what was held.
                    Some(d) if invalid.is_none() => {
                        if schema
                            .normalize_value_of(&schema.canonical(d), schema.syntax(d), &a.value)
                            .is_none()
                            || (schema.canonical(d) == schema::OBJECT_CLASS_KEY
                                && schema.class_key(&a.value).is_none())
                        {
                            *held = None;
                        }
                    }
                    _ => *held = invalid,
                }
            }
            Filter::Present(d) => {
                if known(schema, d).is_none() {
                    *held = None;
                }
            }
            Filter::Substrings(_) => *held = None,
            // A rule or a type the server does not have, or a rule of another syntax than
            // the attribute's, is an error that clears what was held.
            Filter::Extensible(e) => {
                let rule = e
                    .rule
                    .as_ref()
                    .map(|r| std::str::from_utf8(r).ok().and_then(|r| schema.rule(r)));
                let attribute = e.attribute.as_deref().map(|a| known(schema, a));
                let text = |s: schema::Syntax| {
                    matches!(s, schema::Syntax::CaseIgnore | schema::Syntax::CaseExact)
                };
                let cleared = matches!(rule, Some(None))
                    || matches!(attribute, Some(None))
                    || matches!(
                        (rule, attribute),
                        (Some(Some(RuleKind::Equality(want))), Some(Some(a)))
                            if want != schema.syntax(a) && !(text(want) && text(schema.syntax(a)))
                    );
                if cleared {
                    *held = None;
                }
            }
            Filter::Unknown { .. } => {
                if crate::positional::is_abandoned_substrings(f) {
                    *held = None;
                }
            }
        }
    }
}

/// The position number of a candidate: 1-based load order for stored entries, then the
/// principal's added entries in write order.
fn cand_number(c: &Cand, view: Option<&PrincipalView>, store_len: u64) -> u64 {
    match c {
        Cand::Store(i) => u64::from(*i).saturating_add(1),
        Cand::Added(n) => {
            let pos = view.and_then(|v| v.entries.get_index_of(n)).unwrap_or(0) as u64;
            store_len.saturating_add(1).saturating_add(pos)
        }
    }
}

/// The number an entry-id cookie carries.
fn cookie_number(cookie: &[u8], little_endian: bool) -> u64 {
    let mut b = [0u8; 8];
    let n = cookie.len().min(8);
    if little_endian {
        if let (Some(dst), Some(src)) = (b.get_mut(..n), cookie.get(..n)) {
            dst.copy_from_slice(src);
        }
        u64::from_le_bytes(b)
    } else {
        if let (Some(dst), Some(src)) = (b.get_mut(8 - n..), cookie.get(cookie.len() - n..)) {
            dst.copy_from_slice(src);
        }
        u64::from_be_bytes(b)
    }
}

fn encode_number_cookie(n: u64, length: u8, little_endian: bool) -> Vec<u8> {
    let len = usize::from(length).min(8);
    if little_endian {
        n.to_le_bytes().get(..len).unwrap_or_default().to_vec()
    } else {
        n.to_be_bytes().get(8 - len..).unwrap_or_default().to_vec()
    }
}

/// Where an attribute's values come from.
pub(super) enum Src<'e> {
    Stored(&'e Attribute),
    Constructed(usize),
    Root(usize),
    Computed(Vec<Vec<u8>>),
}

pub(super) struct AttrRef<'e> {
    name: Cow<'e, str>,
    key: String,
    operational: bool,
    src: Src<'e>,
}

/// What rendering one entry revealed.
#[derive(Default)]
pub(super) struct Revealed {
    pub(super) tokens: Vec<(String, Option<String>)>,
    pub(super) sensitive: Vec<String>,
}

impl Conn {
    /// Under which key of the write overlay this connection reads and writes, if it reads
    /// one at all.
    pub(crate) fn overlay_key(&self) -> Option<String> {
        match self.p.writes.visibility {
            Visibility::Principal => self.identity.principal().map(str::to_owned),
            Visibility::Actor => Some(self.h.author(&self.conn)),
            Visibility::Shared => Some(String::new()),
        }
    }

    /// Under which key the passwords written through the overlay are kept and looked up.
    pub(crate) fn password_key(&self) -> String {
        match self.p.writes.visibility {
            Visibility::Shared => String::new(),
            Visibility::Principal | Visibility::Actor => self.h.author(&self.conn),
        }
    }

    pub(crate) fn overlay_view(&self) -> Option<PrincipalView> {
        let key = self.overlay_key()?;
        let h = Arc::clone(&self.h);
        let view = h.overlay()?.view(&key);
        (!view.entries.is_empty()).then_some(view)
    }

    /// Entry `ndn` as the current principal sees it.
    pub(crate) fn lookup_view<'s>(
        store: &'s dyn DirectoryStore,
        view: Option<&'s PrincipalView>,
        ndn: &str,
    ) -> Option<(Cow<'s, Entry>, Option<EntryId>)> {
        let id = store.lookup(ndn);
        if let Some(v) = view {
            match v.get(ndn) {
                Some(OverlayEntry::Deleted) => return None,
                Some(OverlayEntry::Present(e)) => return Some((Cow::Borrowed(e), id)),
                None => {}
            }
        }
        let id = id?;
        store.entry(id).map(|e| (Cow::Borrowed(e), Some(id)))
    }

    /// Display DN of the closest existing ancestor of `ndn`.
    pub(crate) fn closest(
        store: &dyn DirectoryStore,
        view: Option<&PrincipalView>,
        ndn: &str,
    ) -> String {
        let mut cur = ndn;
        loop {
            let (_, parent) = dn::split_first(cur);
            if parent.is_empty() {
                return String::new();
            }
            if let Some((e, _)) = Self::lookup_view(store, view, parent) {
                return e.dn.to_string();
            }
            cur = parent;
        }
    }

    pub(crate) fn entry_hidden(&self, entry: &Entry, id: Option<EntryId>) -> bool {
        match self
            .cp
            .hidden_entries
            .get(class_index(self.identity.class()))
            .and_then(Option::as_ref)
        {
            Some(f) => self.eval_plain(f, entry, id),
            None => false,
        }
    }

    /// The normalised DNs of the partitions of a phantom root search.
    fn partitions(&self) -> Vec<String> {
        let schema = self.h.directory().schema();
        self.operation
            .phantom
            .iter()
            .flatten()
            .filter_map(|p| schema.normalize_dn(p.as_bytes()).ok())
            .collect()
    }

    /// The partitions strictly below `base` of a phantom root search.
    fn phantom_roots(&self, base: &str) -> Vec<String> {
        self.partitions()
            .into_iter()
            .filter(|p| p != base && dn::is_under(p, base))
            .collect()
    }

    /// Puts `cands` of a phantom root search partition by partition, each in the order it
    /// already has.
    fn by_partition(&self, cands: &mut [Cand], store: &dyn DirectoryStore) {
        let partitions = self.partitions();
        if partitions.is_empty() {
            return;
        }
        cands.sort_by_cached_key(|c| {
            let ndn = match c {
                Cand::Store(i) => store.entry(*i).map(|e| &*e.ndn),
                Cand::Added(k) => Some(k.as_str()),
            };
            // The innermost partition holding the entry.
            partitions
                .iter()
                .enumerate()
                .filter(|(_, p)| ndn.is_some_and(|n| dn::is_under(n, p)))
                .max_by_key(|(_, p)| p.len())
                .map_or(partitions.len(), |(i, _)| i)
        });
    }

    /// The identifiers to write into DNs, and whether as text.
    fn extended_dn(&self, sel: &Selection) -> Option<(&ObjectIdentifiers, bool)> {
        Some((self.p.search.object_identifiers.as_ref()?, sel.extended_dn?))
    }

    pub(super) fn selection(&self, attrs: &[Octets], schema: &Schema) -> Selection {
        let sel = &self.p.search.selectors;
        let mut s = Selection::default();
        if attrs.is_empty() {
            s.all_user = true;
            return s;
        }
        let mut only_none = true;
        for a in attrs {
            let text = lossy(a);
            if text == sel.no_attributes {
                continue;
            }
            only_none = false;
            if text == sel.all_user {
                s.all_user = true;
            } else if sel.all_operational.as_deref() == Some(text.as_str()) {
                s.all_op = true;
            } else if let Some(class) = sel
                .object_class_prefix
                .as_deref()
                .and_then(|prefix| text.strip_prefix(prefix))
                .filter(|class| schema.object_class(class).is_some())
            {
                // The attributes the class and its superclasses require or allow.
                let requirements = schema.requirements(&[class.as_bytes()]);
                s.all_user |= requirements.open;
                for key in requirements.may {
                    let base_raw = schema
                        .attr(&key)
                        .map_or_else(|| key.clone(), |a| a.name.clone());
                    s.explicit.entry(key).or_insert(Requested {
                        base_raw,
                        range: None,
                    });
                }
            } else {
                if self.selects_nothing(&text, schema) {
                    continue;
                }
                let mut parts = text.split(';');
                let base_raw = parts.next().unwrap_or_default().to_owned();
                let scanf = self.p.search.range.is_some_and(|r| r.scanf);
                let range = parts.find_map(|o| parse_range(o, scanf));
                let key = if self.p.matching.attribute_options == AttributeOptions::Distinct {
                    schema.variant_key(&text)
                } else {
                    schema.canonical(&base_raw)
                };
                let asked = s.explicit.entry(key).or_insert(Requested {
                    base_raw,
                    range: None,
                });
                // `member` and `member;range=0-0` together are answered with the range.
                asked.range = asked.range.or(range);
            }
        }
        let _ = only_none;
        s
    }

    /// Whether a requested description is one the server does not recognise. A range option
    /// the persona serves does not count.
    fn selects_nothing(&self, text: &str, schema: &Schema) -> bool {
        let matching = &self.p.matching;
        if matching.attribute_options != AttributeOptions::Distinct {
            return false;
        }
        let Some(known) = &matching.known_options else {
            return false;
        };
        let ranged = self.p.search.range;
        let kept: Vec<&str> = text
            .split(';')
            .enumerate()
            .filter(|(i, o)| {
                *i == 0
                    || !ranged.is_some_and(|r| match r.scanf {
                        // In another case the option is no range, and is ignored.
                        true => o.get(..6).is_some_and(|p| p.eq_ignore_ascii_case("range=")),
                        false => parse_range(o, false).is_some(),
                    })
            })
            .map(|(_, o)| o)
            .collect();
        schema.description_kind(&kept.join(";"), known) == DescriptionKind::Unrecognised
    }

    /// Whether the value of control `c`, of this kind, can be read
    /// (`encoding.undecodable_control_as_unknown`).
    pub(super) fn readable(&self, kind: &ControlKind, c: &Control) -> bool {
        let ctx = DecodeCtx::new(self.p.limits.decode, self.p.tolerance);
        let value = c.value.as_ref().map(|v| v.0.as_slice());
        let given = value.unwrap_or_default();
        // A SEQUENCE of one INTEGER, and nothing else.
        let one_integer = |v: &[u8]| {
            matches!(elements(v, &ctx).as_deref(), Some([(t, n)])
                if t.same_slot(&Tag::INTEGER) && !n.is_empty())
        };
        match kind {
            ControlKind::PagedResults => {
                let negative = self
                    .p
                    .paging
                    .as_ref()
                    .is_some_and(|p| p.negative_size_is_largest);
                elements(given, &ctx).is_some_and(|e| e.len() == 2)
                    && parse_paged(given, &ctx).is_some_and(|(size, _)| size >= 0 || negative)
            }
            ControlKind::VerifyName => matches!(
                elements(given, &ctx).as_deref(),
                Some([(flags, _), (name, _)])
                    if flags.same_slot(&Tag::INTEGER) && name.same_slot(&Tag::OCTET_STRING)
            ),
            // An empty list of keys is read; the sort refuses it.
            ControlKind::ServerSort { .. } => {
                parse_sort(given, &ctx, self.h.directory().schema()).is_some()
            }
            ControlKind::SdFlags { .. } => one_integer(given),
            ControlKind::SearchOptions { .. } => one_integer(given),
            ControlKind::ExtendedDn { .. } => given.is_empty() || one_integer(given),
            ControlKind::AttributeScopedQuery { .. } => parse_asq(given, &ctx).is_some(),
            ControlKind::DirSync { .. } => parse_dirsync(given, &ctx).is_some(),
            ControlKind::Vlv { .. } => parse_vlv(given, &ctx).is_some(),
            _ => true,
        }
    }

    /// What the result says about the last matched values item that names something the
    /// server does not know.
    fn values_note(&self, items: &[Filter], unknown_rule: Option<Diagnostic>) -> Option<String> {
        let schema_rules = self.h.directory().schema();
        items.iter().rev().find_map(|f| {
            // Of a substrings item nothing is said.
            if !matches!(f, Filter::Substrings(_))
                && let Some(s) = description_fault(f)
                && let Some(d) = self.p.diagnostics.get(&s)
            {
                return Some(d.message.clone());
            }
            match f {
                Filter::Extensible(x) => {
                    let rule = x.rule.as_ref()?;
                    schema_rules
                        .rule(&lossy(&rule.0))
                        .is_none()
                        .then(|| unknown_rule.clone().map(|d| d.message))
                        .flatten()
                }
                _ => None,
            }
        })
    }

    /// Attributes of an entry (stored, then constructed) with their keys.
    pub(super) fn attr_refs<'e>(
        &self,
        store: &'e dyn DirectoryStore,
        entry: &'e Entry,
    ) -> Vec<AttrRef<'e>> {
        let schema = store.schema();
        let mut out: Vec<AttrRef<'e>> = entry
            .attributes
            .iter()
            .map(|a| AttrRef {
                name: Cow::Borrowed(&*a.name),
                key: a.key.to_string(),
                operational: schema.is_operational(&a.key),
                src: Src::Stored(a),
            })
            .collect();
        {
            for (ri, r) in store.constructed_rules().iter().enumerate() {
                let key = schema.canonical(r.attribute());
                if out.iter().any(|x| x.key == key) {
                    continue;
                }
                out.push(AttrRef {
                    name: Cow::Owned(
                        schema
                            .attr(r.attribute())
                            .map(|d| d.name.clone())
                            .unwrap_or_else(|| r.attribute().to_owned()),
                    ),
                    key,
                    operational: r.operational(),
                    src: Src::Constructed(ri),
                });
            }
        }
        out
    }

    /// Whether value `v` of `r` satisfies one of the matched values items. Approximate
    /// match never does.
    fn value_matches(
        &self,
        store: &dyn DirectoryStore,
        filter: &ValuesFilter,
        r: &AttrRef<'_>,
        v: &[u8],
        // The search's budget, which this work counts against.
        budget: Option<&Evaluator<'_>>,
    ) -> bool {
        if budget.is_some_and(|b| b.within_budget().is_err()) {
            return false;
        }
        let entry = Entry {
            dn: "".into(),
            ndn: "".into(),
            attributes: vec![Attribute {
                name: Arc::from(&*r.name),
                key: Arc::from(r.key.as_str()),
                values: vec![crate::store::Value::new(v.to_vec())],
            }],
            token: None,
        };
        let none = |_: &str| false;
        let evaluator = Evaluator::new(
            store,
            &self.p.matching,
            &none,
            self.env.now(),
            self.p.limits.max_filter_steps,
        );
        let view = EntryView {
            entry: &entry,
            id: None,
        };
        let schema = store.schema();
        let mut looked_at = 0u64;
        let found = filter.items.iter().any(|f| {
            looked_at = looked_at.saturating_add(1);
            match f {
                // Every entry has an object class: presence names the attribute itself here.
                Filter::Present(a) => schema.names(&schema.variant_key(&lossy(a)), &r.key),
                Filter::Approx(_) | Filter::And(_) | Filter::Or(_) | Filter::Not(_) => false,
                _ => matches!(evaluator.eval(f, view), Ok(Tri::True)),
            }
        });
        if let Some(b) = budget {
            b.charge(looked_at.saturating_add(evaluator.steps()));
        }
        found
    }

    /// Renders an entry with the selection, access rules and range options.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn render(
        &self,
        store: &dyn DirectoryStore,
        dn_text: &str,
        ndn: &str,
        refs: Vec<AttrRef<'_>>,
        // The entry rendered (with its stored id), and the principal's writes; `None` for
        // the root entry, which has no constructed attributes.
        source: Option<(&Entry, Option<EntryId>)>,
        // What computes constructed values, and whose budget they are charged to: once it
        // is exhausted the entry is incomplete and must not be sent.
        seen: Option<&Evaluator<'_>>,
        sel: &Selection,
        types_only: bool,
        root_values: &[Vec<(Vec<u8>, Option<String>)>],
    ) -> (SearchResultEntry, Revealed) {
        let mut rev = Revealed::default();
        let schema = store.schema();
        let descriptor = self.p.controls.iter().find_map(|c| match &c.kind {
            ControlKind::SdFlags { attribute } => Some(schema.canonical(attribute)),
            _ => None,
        });
        let bare = source.is_some_and(|(e, _)| self.is_bare(e));
        let selected = |r: &AttrRef<'_>| -> bool {
            // Internal marks (who added an entry) are never returned.
            if bare || r.key.starts_with('\0') || self.hidden_attr_on(&r.key, ndn) {
                return false;
            }
            if descriptor.as_deref() == Some(&*r.key)
                && sel
                    .sd
                    .is_none_or(|sd| sd.named_only && !sel.names(schema, &r.key))
            {
                return false;
            }
            if sel.names(schema, &r.key) {
                return true;
            }
            if r.operational {
                sel.all_op
            } else {
                sel.all_user
            }
        };
        // Worked out for this reader, and only where the selection names them.
        let computed: Vec<(ComputedPlace, AttrRef<'_>)> = match source {
            Some((entry, _)) if !bare => self
                .computed_order(schema, entry, |k| sel.explicit.get_index_of(k))
                .into_iter()
                .filter_map(|(place, _, c)| {
                    let key = schema.canonical(&c.name);
                    if self.hidden_attr_on(&key, ndn) {
                        return None;
                    }
                    let values = self.computed_values(store, c, entry)?;
                    Some((
                        place,
                        AttrRef {
                            name: Cow::Borrowed(c.name.as_str()),
                            key,
                            operational: true,
                            src: Src::Computed(values),
                        },
                    ))
                })
                .collect(),
            _ => Vec::new(),
        };
        let mut chosen: Vec<&AttrRef<'_>> = refs
            .iter()
            .filter(|r| selected(r) && !computed.iter().any(|(_, c)| c.key == r.key))
            .collect();
        if self.p.search.attribute_order == AttributeOrder::Request {
            // A variant takes the place of its type.
            let pos = |r: &AttrRef<'_>| {
                sel.explicit
                    .get_index_of(&r.key)
                    .or_else(|| {
                        let (kind, _) = r.key.split_once(';')?;
                        sel.explicit.get_index_of(kind)
                    })
                    .unwrap_or(usize::MAX)
            };
            chosen.sort_by_key(|r| pos(r));
        }
        let leading = |p: &(ComputedPlace, AttrRef<'_>)| p.0 == ComputedPlace::Leading;
        chosen.splice(0..0, computed.iter().filter(|p| leading(p)).map(|p| &p.1));
        chosen.extend(computed.iter().filter(|p| !leading(p)).map(|p| &p.1));
        let mut attrs = Vec::new();
        let mut value_pairs = 0u64;
        for r in chosen {
            let values: Vec<(Vec<u8>, Option<String>)> = match &r.src {
                Src::Stored(a) => a
                    .values
                    .iter()
                    .map(|v| (v.bytes.to_vec(), v.token.as_deref().map(str::to_owned)))
                    .collect(),
                Src::Constructed(ri) => match (source, seen) {
                    (Some((entry, id)), Some(seen)) => seen
                        .constructed(entry, id, *ri)
                        .into_iter()
                        .map(|v| (v, None))
                        .collect(),
                    _ => Vec::new(),
                },
                Src::Root(i) => root_values.get(*i).cloned().unwrap_or_default(),
                Src::Computed(values) => values.iter().map(|v| (v.clone(), None)).collect(),
            };
            let values = match sel.sd {
                Some(sd) if descriptor.as_deref() == Some(&*r.key) => values
                    .into_iter()
                    .filter_map(|(v, t)| {
                        crate::sd::select(&v, sd.flags, sd.privileged).map(|v| (v, t))
                    })
                    .collect(),
                _ => values,
            };
            if values.is_empty() && !matches!(r.src, Src::Computed(_)) {
                continue;
            }
            // The root entry's DNs are not typed by the schema: any value naming an entry.
            let values = match self.extended_dn(sel) {
                Some((ids, text)) if source.is_none() || schema.syntax(&r.key) == Syntax::Dn => {
                    values
                        .into_iter()
                        .map(|(v, t)| (idforms::extended_dn(store, ids, &v, text).unwrap_or(v), t))
                        .collect()
                }
                _ => values,
            };
            let req = sel.find(&r.key);
            let base_name = match (self.p.search.attribute_names, req) {
                (NameCase::AsRequested, Some(q)) if !r.key.contains(';') => q.base_raw.clone(),
                _ => r.name.to_string(),
            };
            let mut values = values;
            if let Some(filter) = self.operation.values_filter.as_ref()
                && !types_only
            {
                let units = values.iter().fold(0u64, |n, (v, _)| {
                    n.saturating_add(1 + (v.len() / VALUE_PAIR_OCTETS) as u64)
                });
                value_pairs = value_pairs.saturating_add(filter.weight.saturating_mul(units));
                if value_pairs > MAX_VALUE_PAIRS {
                    // Too much to pick from in one go: the request is over its budget.
                    if let Some(seen) = seen {
                        seen.charge(u64::MAX);
                    }
                    values.clear();
                }
                values.retain(|(v, _)| self.value_matches(store, filter, r, v, seen));
                if values.is_empty() {
                    if filter.computed.contains(&r.key) {
                        attrs.push(PartialAttribute {
                            name: Octets::from(base_name),
                            values: Vec::new(),
                        });
                    }
                    continue;
                }
            }
            let n = values.len();
            if n == 0 {
                // A computed list with nothing in it is returned without values.
                attrs.push(PartialAttribute {
                    name: Octets::from(base_name),
                    values: Vec::new(),
                });
                continue;
            }
            let range_policy = self.p.search.range;
            let (lo, hi, ranged) = match (req.and_then(|q| q.range), range_policy) {
                (Some((lo, hi)), rp) => {
                    if lo >= n {
                        if rp.is_some_and(|rp| rp.beyond_empty) {
                            attrs.push(PartialAttribute {
                                name: Octets::from(format!("{base_name};range={lo}-*")),
                                values: Vec::new(),
                            });
                        }
                        continue;
                    }
                    let mut h = hi.unwrap_or(n - 1).min(n - 1);
                    if let Some(rp) = rp {
                        h = h.min(lo + rp.max_values as usize - 1);
                    }
                    (lo, h, true)
                }
                (None, Some(rp)) if rp.automatic && n > rp.max_values as usize => {
                    (0, rp.max_values as usize - 1, true)
                }
                _ => (0, n - 1, false),
            };
            let name = if ranged {
                if hi + 1 == n {
                    format!("{base_name};range={lo}-*")
                } else {
                    format!("{base_name};range={lo}-{hi}")
                }
            } else {
                base_name
            };
            let slice = values.get(lo..=hi).unwrap_or_default();
            let mut out_vals = Vec::new();
            if !types_only {
                for (v, tok) in slice {
                    if let Some(t) = tok {
                        rev.tokens.push((t.clone(), Some(r.name.to_string())));
                    }
                    out_vals.push(Octets(v.clone()));
                }
                if schema.is_sensitive(&r.key) {
                    rev.sensitive.push(r.name.to_string());
                }
            }
            attrs.push(PartialAttribute {
                name: Octets::from(name),
                values: out_vals,
            });
        }
        let dn = self
            .extended_dn(sel)
            .and_then(|(ids, text)| idforms::extended_dn(store, ids, dn_text.as_bytes(), text))
            .map_or_else(|| Octets::from(dn_text), Octets);
        (
            SearchResultEntry {
                dn,
                attributes: attrs,
            },
            rev,
        )
    }

    #[allow(clippy::too_many_arguments)]
    async fn search_done(
        &mut self,
        id: i64,
        outcome: Outcome,
        tpl: &Tpl,
        mut ev: SearchEvent,
        controls: Option<Vec<Control>>,
        t0: Duration,
        referral: Option<Vec<Octets>>,
    ) -> Result<(), EndReason> {
        let mut res = self.result(outcome, tpl);
        if referral.is_some() {
            res.referral = referral;
        }
        ev.outcome = outcome;
        ev.result_code = res.code;
        self.summary.shapes.extend(ev.shapes.iter().cloned());
        self.summary
            .honeytokens
            .extend(ev.honeytokens.iter().cloned());
        self.emit(LdapEvent::Search(Box::new(ev)));
        self.pace(self.p.pacing.search, t0).await;
        self.send_msg(id, ProtocolOp::SearchResultDone(res), controls)
            .await
    }

    fn new_cookie(&mut self) -> Vec<u8> {
        match self.p.paging.as_ref().map(|p| p.cookie) {
            Some(CookieFormat::Handle { start }) => {
                let n = start.wrapping_add(self.cookie_counter);
                self.cookie_counter = self.cookie_counter.wrapping_add(1);
                let mut v = n.to_string().into_bytes();
                v.push(0);
                v
            }
            Some(CookieFormat::Random { length }) => {
                let mut v = vec![0u8; usize::from(length)];
                self.env.fill_random(&mut v);
                v
            }
            Some(CookieFormat::Counter { length, start }) => {
                let n = start.wrapping_add(self.cookie_counter);
                self.cookie_counter = self.cookie_counter.wrapping_add(1);
                let bytes = n.to_be_bytes();
                let len = usize::from(length);
                if len <= 8 {
                    bytes.get(8 - len..).unwrap_or_default().to_vec()
                } else {
                    let mut v = vec![0u8; len - 8];
                    v.extend_from_slice(&bytes);
                    v
                }
            }
            Some(CookieFormat::EntryId { length, .. }) => {
                // Without a last entry (nothing sent yet), the counter stands in.
                self.cookie_counter = self.cookie_counter.wrapping_add(1);
                encode_number_cookie(self.cookie_counter, length, true)
            }
            None => random_array::<8>(self.env.as_ref()).to_vec(),
        }
    }

    fn signature(req: &SearchRequest, filter_raw: &[u8]) -> u64 {
        let mut h = DefaultHasher::new();
        req.base.hash(&mut h);
        req.scope.hash(&mut h);
        req.deref.hash(&mut h);
        req.types_only.hash(&mut h);
        filter_raw.hash(&mut h);
        req.attributes.hash(&mut h);
        h.finish()
    }

    /// The outcome for an invalid request field: its own when the persona defines it, else
    /// `search.bad_scope`.
    fn or_bad_scope(&self, o: Outcome) -> Outcome {
        if self.p.defines(o) {
            o
        } else {
            self.p.search.bad_scope
        }
    }

    /// The event of a search, before it has found anything.
    /// The event of a search. A password its filter or a control of it asserts goes into
    /// a credential event of its own.
    fn search_event(
        &mut self,
        id: i64,
        req: &SearchRequest,
        controls: Vec<Control>,
        filter_raw: Vec<u8>,
    ) -> SearchEvent {
        let mut filter = req.filter.clone();
        let mut filter_raw = filter_raw;
        if self.take_asserted(id, &req.base, &mut filter) {
            // The bytes as sent hold the password: those of the filter as recorded do not.
            filter_raw.clear();
            encode_filter(&mut filter_raw, &filter, LengthForm::Minimal);
        }
        let mut controls = controls;
        self.take_control_passwords(id, &req.base, &mut controls);
        SearchEvent {
            message_id: id,
            base: req.base.clone(),
            scope: req.scope,
            deref: req.deref,
            size_limit: req.size_limit,
            time_limit: req.time_limit,
            types_only: req.types_only,
            filter: filter.to_string(),
            filter_raw: Octets(filter_raw),
            filter_parsed: filter,
            attributes: req.attributes.clone(),
            controls,
            identity: self.identity.class(),
            principal: self.identity.principal().map(str::to_owned),
            outcome: Outcome::Success,
            result_code: 0,
            root_dse: false,
            entries: 0,
            references: 0,
            object_classes: Default::default(),
            sensitive_attributes: Default::default(),
            honeytokens: Default::default(),
            shapes: self.h.shapes().map(|s| s.classify(req)).unwrap_or_default(),
            page_size: None,
            more_pages: false,
            examined: 0,
            abandoned: false,
        }
    }

    /// Records a search that meets a reaction instead of being served.
    pub(super) fn record_search(
        &mut self,
        id: i64,
        req: &SearchRequest,
        controls: Vec<Control>,
        filter_raw: Vec<u8>,
        outcome: Outcome,
    ) {
        self.summary.searches = self.summary.searches.saturating_add(1);
        let mut ev = self.search_event(id, req, controls, filter_raw);
        ev.outcome = outcome;
        ev.result_code = self.result(outcome, &Tpl::default()).code;
        self.search_opened(ev);
    }

    /// Records a search that stays open (no SearchResultDone yet).
    fn search_opened(&mut self, ev: SearchEvent) {
        self.summary.shapes.extend(ev.shapes.iter().cloned());
        self.summary
            .honeytokens
            .extend(ev.honeytokens.iter().cloned());
        self.emit(LdapEvent::Search(Box::new(ev)));
    }

    /// A response control built from a persona template.
    fn declared_control(&mut self, r: &DeclaredResponse, request: Option<&Octets>) -> Control {
        let env = Arc::clone(&self.env);
        let mut random = |b: &mut [u8]| env.fill_random(b);
        let mut counter = self.template_counter;
        let value = r.value.as_ref().map(|t| {
            Octets(t.encode(&mut TemplateInput {
                random: &mut random,
                counter: &mut counter,
                request_value: request.map(|v| v.0.as_slice()).unwrap_or_default(),
            }))
        });
        self.template_counter = counter;
        Control {
            oid: Octets::from(r.oid.as_str()),
            criticality: r.criticality,
            value,
        }
    }

    /// Follows aliases from `entry` (RFC 4512 §2.6) within the persona's hop limit.
    #[allow(clippy::type_complexity)]
    fn follow_alias<'s>(
        &self,
        store: &'s dyn DirectoryStore,
        view: Option<&'s PrincipalView>,
        start: (Cow<'s, Entry>, Option<EntryId>),
        ap: &AliasPolicy,
    ) -> Result<(Cow<'s, Entry>, Option<EntryId>), AliasFault> {
        let schema = store.schema();
        let target_key = schema.canonical(&ap.target_attribute);
        let problem_matched = |e: &Entry, closest: String| match ap.problem_matched {
            AliasMatched::Closest => closest,
            AliasMatched::Alias => e.dn.to_string(),
        };
        let mut cur = start;
        let mut visited: Vec<String> = Vec::new();
        loop {
            if !is_alias(&cur.0, ap) {
                return Ok(cur);
            }
            if visited.len() >= ap.max_hops as usize || visited.iter().any(|v| **v == *cur.0.ndn) {
                return Err(AliasFault {
                    outcome: Outcome::AliasDereferencingProblem,
                    matched: problem_matched(&cur.0, String::new()),
                    situation: Some(Situation::AliasLoop),
                });
            }
            visited.push(cur.0.ndn.to_string());
            let dangling = |e: &Entry, closest: String| AliasFault {
                outcome: Outcome::AliasProblem,
                matched: problem_matched(e, closest),
                situation: Some(Situation::AliasDangling),
            };
            let Some(target) = cur.0.get(&target_key).and_then(|a| a.values.first()) else {
                return Err(dangling(&cur.0, String::new()));
            };
            let Ok(tndn) = schema.normalize_dn(&target.bytes) else {
                return Err(dangling(&cur.0, String::new()));
            };
            match Self::lookup_view(store, view, &tndn) {
                Some((e, eid)) if !self.entry_hidden(&e, eid) => cur = (e, eid),
                _ => {
                    return Err(dangling(&cur.0, Self::closest(store, view, &tndn)));
                }
            }
        }
    }

    /// For a DN naming nothing, the DN with an alias above it replaced by what it names
    /// (RFC 4512 §2.6), if that leads to an entry.
    fn rewrite_aliased(
        &self,
        store: &dyn DirectoryStore,
        view: Option<&PrincipalView>,
        ndn: &str,
        ap: &AliasPolicy,
    ) -> Option<String> {
        let mut ndn = ndn.to_owned();
        for _ in 0..ap.max_hops {
            if Self::lookup_view(store, view, &ndn).is_some() {
                return Some(ndn);
            }
            // The closest existing ancestor, and what of the DN lies below it.
            let mut cur = ndn.as_str();
            let (e, eid, below) = loop {
                let (_, parent) = dn::split_first(cur);
                if parent.is_empty() {
                    return None;
                }
                if let Some((e, eid)) = Self::lookup_view(store, view, parent) {
                    let below = ndn.get(..ndn.len().checked_sub(parent.len())?)?;
                    break (e, eid, below.to_owned());
                }
                cur = parent;
            };
            if !is_alias(&e, ap) || self.entry_hidden(&e, eid) {
                return None;
            }
            let (target, _) = self.follow_alias(store, view, (e, eid), ap).ok()?;
            ndn = format!("{below}{}", target.ndn);
        }
        None
    }

    /// Takes the alias entries out of `cands` and adds what they name: the entries outside
    /// the scope searched, in store order, each with its subtree for a subtree search.
    fn deref_candidates(
        &self,
        store: &dyn DirectoryStore,
        view: Option<&PrincipalView>,
        cands: Vec<Cand>,
        (base_ndn, scope, estimates, paged, created_order): (&str, i64, &Estimates, bool, bool),
        ap: &AliasPolicy,
    ) -> Result<Vec<Cand>, Outcome> {
        let mut out: Vec<Cand> = Vec::with_capacity(cands.len());
        let mut aliases: Vec<Cand> = Vec::new();
        for c in cands {
            match self.resolve(store, view, &c) {
                Some((e, _)) if is_alias(&e, ap) => aliases.push(c),
                Some(_) => out.push(c),
                None => {}
            }
        }
        // Targets still to add, and every target met.
        let mut queue: BTreeSet<(u64, String)> = BTreeSet::new();
        let mut met: HashSet<String> = HashSet::new();
        let mut derefs: u32 = 0;
        let limit = self.p.limits.max_examined_entries as usize;
        loop {
            for c in aliases.drain(..) {
                derefs = derefs.saturating_add(1);
                if derefs > ap.max_dereferenced {
                    return Err(Outcome::AliasDereferencingProblem);
                }
                let Some(entry) = self.resolve(store, view, &c) else {
                    continue;
                };
                // Dangling or looping aliases are skipped while searching.
                let Ok((te, tid)) = self.follow_alias(store, view, entry, ap) else {
                    continue;
                };
                let ndn = te.ndn.to_string();
                if !Self::in_scope(&ndn, base_ndn, scope) && met.insert(ndn.clone()) {
                    queue.insert((tid.map_or(u64::MAX, u64::from), ndn));
                }
            }
            let Some((_, target)) = queue.pop_first() else {
                break;
            };
            let target: &str = &target;
            let id = store.lookup(target);
            if scope < 2 {
                out.push(id.map_or_else(|| Cand::Added(target.to_owned()), Cand::Store));
                continue;
            }
            let mut under = Vec::new();
            if let Some(t) = id {
                let mut ids = Vec::new();
                store.subtree(t, &mut ids);
                under.extend(ids.into_iter().map(Cand::Store));
            }
            if let Some(v) = view {
                under.extend(
                    v.entries
                        .iter()
                        .filter(|(k, e)| {
                            matches!(e, OverlayEntry::Present(_))
                                && store.lookup(k).is_none()
                                && dn::is_under(k, target)
                        })
                        .map(|(k, _)| Cand::Added(k.clone())),
                );
            }
            if out.len().saturating_add(under.len()) > limit {
                return Err(self.p.search.work_exhausted);
            }
            let mut kept = Vec::with_capacity(under.len());
            for c in under {
                match self.resolve(store, view, &c) {
                    Some((e, _)) if is_alias(&e, ap) => aliases.push(c),
                    Some(_) => kept.push(c),
                    None => {}
                }
            }
            super::order::order(
                &mut kept,
                store,
                view,
                target,
                scope,
                paged,
                &self.p.search.entry_order,
                estimates,
            );
            out.extend(kept);
        }
        if created_order {
            out.sort_by_cached_key(|c| super::order::position(c, view));
            out.dedup_by_key(|c| super::order::position(c, view));
        }
        Ok(out)
    }

    /// What is wrong with the request's scalar fields and base DN, in the persona's order.
    pub(super) fn search_field_fault(&self, req: &SearchRequest) -> Option<Outcome> {
        let p = &self.p;
        let store = self.h.directory();
        let scope_ok = (0..=2).contains(&req.scope) || (req.scope == 3 && p.search.children_scope);
        p.search.field_order.iter().find_map(|field| match field {
            SearchField::Scope => (!scope_ok).then_some(p.search.bad_scope),
            SearchField::Deref => {
                (!(0..=3).contains(&req.deref)).then(|| self.or_bad_scope(Outcome::SearchBadDeref))
            }
            SearchField::SizeLimit => {
                (req.size_limit < 0).then(|| self.or_bad_scope(Outcome::SearchBadSizeLimit))
            }
            SearchField::TimeLimit => {
                (req.time_limit < 0).then(|| self.or_bad_scope(Outcome::SearchBadTimeLimit))
            }
            SearchField::BaseDn => (!req.base.is_empty()
                && !(p.search.object_identifiers.is_some() && idforms::is_angle_form(&req.base))
                && store.schema().normalize_dn(&req.base).is_err())
            .then_some(Outcome::InvalidDnSyntax),
        })
    }

    pub(crate) async fn search(
        &mut self,
        id: i64,
        req: SearchRequest,
        controls: Vec<Control>,
        filter_raw: Vec<u8>,
    ) -> Result<(), EndReason> {
        let t0 = self.env.monotonic();
        self.summary.searches = self.summary.searches.saturating_add(1);
        let h = Arc::clone(&self.h);
        let p = Arc::clone(&self.p);
        let store = h.directory();
        let schema = store.schema();
        let mut ev = self.search_event(id, &req, controls.clone(), filter_raw.clone());
        let mut tpl = Tpl {
            dn: lossy(&req.base),
            ..Tpl::default()
        };
        // Request fields.
        if let Some(o) = self.search_field_fault(&req) {
            return self.search_done(id, o, &tpl, ev, None, t0, None).await;
        }
        // A `range=` option without a number fails the whole request, whatever it names.
        if p.search.range.is_some_and(|r| r.scanf)
            && req.attributes.iter().any(|a| {
                let text = lossy(a);
                text.split(';')
                    .skip(1)
                    .any(|o| o.starts_with("range=") && parse_range(o, true).is_none())
            })
        {
            tpl.situation = Some(Situation::RangeMalformed);
            let o = Outcome::UnwillingToPerform;
            return self.search_done(id, o, &tpl, ev, None, t0, None).await;
        }
        let mut req = req;
        if p.search.ignore_client_size_limit {
            req.size_limit = 0;
        }
        if p.search.ignore_types_only {
            req.types_only = false;
        }
        // Values in text forms and ambiguous names (the record keeps what was sent).
        let approx = p.search.refuse_approx && has_approx(&req.filter);
        // `<GUID=...>` and `<SID=...>` in a DN-valued assertion name the entry they name as a
        // search base.
        let resolve = |name: &str, value: &[u8]| -> Option<Vec<u8>> {
            let ids = p.search.object_identifiers.as_ref()?;
            if schema.syntax(name) != Syntax::Dn {
                return None;
            }
            match idforms::resolve_base(store, ids, value) {
                idforms::BaseForm::Entry(ndn) => Some(ndn.into_bytes()),
                _ => None,
            }
        };
        if let Some(f) = crate::rewrite::rewrite(
            &req.filter,
            schema,
            p.matching.ambiguous_name.as_ref(),
            &resolve,
        ) {
            req.filter = f;
        }
        // Controls.
        let ctx = DecodeCtx::new(p.limits.decode, p.tolerance);
        let mut paged: Option<(i64, Vec<u8>, String)> = None;
        let mut sort: Option<(Vec<SortKey>, ControlKind, String, bool)> = None;
        let mut manage = false;
        let mut assertion: Option<Filter> = None;
        let mut psearch: Option<PsearchReq> = None;
        let mut sync: Option<(SyncRequest, SyncParams, u32)> = None;
        let mut vlv: Option<(VlvRequest, VlvSpec)> = None;
        let mut declared: Vec<Control> = Vec::new();
        // The source attribute of a scoped query and its spec's two results.
        let mut scoped: Option<(String, i64, i64, String)> = None;
        // A DirSync request's flags and what the persona says of them.
        let mut dirsync: Option<(i64, ControlKind, bool)> = None;
        let mut subentries: Option<(String, bool)> = None;
        let mut sd_flags: Option<u32> = None;
        let mut show_deleted = false;
        let mut extended_dn: Option<bool> = None;
        for (i, c) in controls.iter().enumerate() {
            let oid = lossy(&c.oid);
            let value = c.value.as_ref().map(|v| v.0.as_slice());
            let mut fail: Option<Outcome> = None;
            let earlier = controls.get(..i).unwrap_or_default();
            let kind = match self.gate(id, c, earlier, ControlOp::Search, &mut tpl) {
                Gate::Skip => continue,
                Gate::Fail(o) => {
                    return self.search_done(id, o, &tpl, ev, None, t0, None).await;
                }
                Gate::Apply(kind) => kind,
            };
            match kind {
                ControlKind::PagedResults => {
                    if paged.is_some() && self.enforces(Situation::PagedRepeated) {
                        tpl.situation = Some(Situation::PagedRepeated);
                        fail = Some(Outcome::ProtocolError);
                    } else {
                        let largest = p
                            .paging
                            .as_ref()
                            .filter(|x| x.negative_size_is_largest)
                            .map(|x| i64::from(x.max_page_size));
                        match value.and_then(|v| parse_paged(v, &ctx)).map(|(size, cookie)| {
                            (largest.filter(|_| size < 0).unwrap_or(size), cookie)
                        }) {
                            Some((size, cookie)) if size >= 0 => {
                                paged = Some((size, cookie, oid.clone()))
                            }
                            other => {
                                tpl.situation = match other {
                                    Some(_) => Some(Situation::PagedSizeInvalid),
                                    None if value.is_none() => Some(Situation::PagedValueAbsent),
                                    None if value.is_some_and(<[u8]>::is_empty) => {
                                        Some(Situation::PagedValueEmpty)
                                    }
                                    None => None,
                                };
                                fail = Some(Outcome::PagingBadValue);
                            }
                        }
                    }
                }
                k @ ControlKind::ServerSort { .. } => {
                    match value.and_then(|v| parse_sort(v, &ctx, schema)) {
                        Some(keys) if !keys.is_empty() => {
                            sort = Some((keys, k, oid.clone(), c.critical()));
                        }
                        read => {
                            let empty =
                                read.is_some() && self.enforces(Situation::SortEmptyList);
                            tpl.situation = Some(match empty {
                                true => Situation::SortEmptyList,
                                false => Situation::SortUndecodable,
                            });
                            fail = Some(Outcome::ProtocolError);
                        }
                    }
                }
                ControlKind::SdFlags { .. } => {
                    match value.and_then(|v| parse_sd_flags(v, &ctx)) {
                        Some(flags) => sd_flags = Some(flags),
                        None => fail = Some(Outcome::UnavailableCriticalExtension),
                    }
                }
                ControlKind::ManageDsaIt => match self.manage_dsa_it_fault(c, manage) {
                    Some(situation) => {
                        tpl.situation = Some(situation);
                        fail = Some(Outcome::ProtocolError);
                    }
                    None => manage = true,
                },
                ControlKind::ShowDeleted { .. } => show_deleted = true,
                ControlKind::ExtendedDn { other_format } => {
                    // There an empty value says what no value says.
                    let lenient = p.encoding.undecodable_control_as_unknown;
                    let value = value.filter(|v| !(lenient && v.is_empty()));
                    match value.map(|v| parse_extended_dn(v, &ctx)) {
                        None => extended_dn = Some(false),
                        Some(Some(0)) => extended_dn = Some(false),
                        Some(Some(1)) => extended_dn = Some(true),
                        Some(Some(_)) => {
                            return self
                                .react(other_format, Some(id), None, &tpl, EndReason::Malformed)
                                .await;
                        }
                        Some(None) => fail = Some(Outcome::UnavailableCriticalExtension),
                    }
                }
                ControlKind::Notification { max_per_connection } => {
                    // Every change under the base, and nothing that is there already.
                    psearch = Some(PsearchReq {
                        types: 15,
                        changes_only: true,
                        return_ecs: false,
                        ecn_oid: None,
                        max: max_per_connection,
                    })
                }
                ControlKind::Subentries { object_class } => {
                    match value.and_then(|v| parse_boolean(v, &ctx)) {
                        Some(b) => subentries = Some((object_class, b)),
                        None => fail = Some(Outcome::ProtocolError),
                    }
                }
                ControlKind::Assertion => match parse_assertion(value, &ctx) {
                    Ok(f) => assertion = Some(f),
                    Err(AssertionFault::Undecodable) => {
                        if let Some(r) = p.malformed.assertion_value {
                            return self
                                .react(r, Some(id), None, &tpl, EndReason::Malformed)
                                .await;
                        }
                        fail = Some(Outcome::ProtocolError);
                    }
                    Err(AssertionFault::Missing(situation)) => {
                        tpl.situation = Some(situation);
                        fail = Some(Outcome::ProtocolError);
                    }
                    Err(AssertionFault::Read(fault)) => {
                        tpl.situation = Situation::of_fault(fault);
                        if let Some(r) = p.malformed.assertion_value {
                            return self
                                .react(r, Some(id), None, &tpl, EndReason::Malformed)
                                .await;
                        }
                        fail = Some(Outcome::ProtocolError);
                    }
                },
                ControlKind::AttributeScopedQuery {
                    not_dn_result,
                    scope_result,
                } => match value.and_then(|v| parse_asq(v, &ctx)) {
                    Some(source) => {
                        scoped = Some((source, not_dn_result, scope_result, oid.clone()));
                    }
                    None => fail = Some(Outcome::ProtocolError),
                },
                k @ ControlKind::DirSync { .. } => {
                    match value.and_then(|v| parse_dirsync(v, &ctx)) {
                        Some(flags) => dirsync = Some((flags, k, c.critical())),
                        None => fail = Some(Outcome::ProtocolError),
                    }
                }
                ControlKind::NoOperation
                | ControlKind::Ignore
                | ControlKind::VerifyName
                | ControlKind::TreeDelete
                | ControlKind::Unregistered { .. }
                // Never search controls: `gate` passes them only where the persona says so.
                | ControlKind::PreRead
                | ControlKind::PostRead => {}
                ControlKind::MatchedValues {
                    computed,
                    not_sequence,
                    notice_and_continue,
                    lenient_items,
                    item_undecodable,
                    unknown_rule,
                } => match control::parse_values_filter(
                    value.unwrap_or_default(),
                    &ctx,
                    lenient_items,
                ) {
                    Ok(read) if !read.any => {}
                    Ok(read) => {
                        if read.broken && notice_and_continue {
                            tpl.fault = item_undecodable.clone().map(Box::new);
                            self.send_notice_with(Outcome::ProtocolError, &tpl).await?;
                            tpl.fault = None;
                            self.operation.note = item_undecodable.map(|d| d.message);
                        }
                        if lenient_items
                            && let Some(note) = self.values_note(&read.items, unknown_rule)
                        {
                            self.operation.note = Some(note);
                        }
                        let size = value.map_or(0, <[u8]>::len) as u64;
                        self.operation.values_filter = Some(ValuesFilter {
                            weight: (read.items.len() as u64).saturating_add(size / 64),
                            items: read.items,
                            computed: computed.iter().map(|a| schema.canonical(a)).collect(),
                        });
                    }
                    Err(fault) => {
                        let text = match fault {
                            ValuesFault::NotSequence => not_sequence.or(self.undecodable(c)),
                            ValuesFault::Undecodable => self.undecodable(c),
                        };
                        tpl.fault = text.clone().map(Box::new);
                        if notice_and_continue {
                            self.send_notice_with(Outcome::ProtocolError, &tpl).await?;
                            tpl.fault = None;
                            self.operation.note = text.map(|d| d.message);
                        } else {
                            fail = Some(Outcome::ProtocolError);
                        }
                    }
                },
                k @ (ControlKind::ProxiedAuthorization { .. }
                | ControlKind::SearchOptions { .. }
                | ControlKind::SessionTracking { .. }
                | ControlKind::PermissiveModify { .. }
                | ControlKind::RelaxRules) => {
                    let undecodable = self.undecodable(c);
                    fail = self.apply_control(&k, c, undecodable.as_ref(), &mut tpl);
                }
                ControlKind::PersistentSearch {
                    ecn_oid,
                    max_per_connection,
                } => match value.and_then(|v| persist::parse_psearch(v, &ctx)) {
                    Some((types, changes_only, return_ecs)) => {
                        psearch = Some(PsearchReq {
                            types,
                            changes_only,
                            return_ecs,
                            ecn_oid,
                            max: max_per_connection,
                        })
                    }
                    None => fail = Some(Outcome::ProtocolError),
                },
                ControlKind::ContentSync {
                    state_oid,
                    done_oid,
                    info_name,
                    uuid_attribute,
                    cookie_template,
                    max_per_connection,
                    refresh_deletes,
                } => match value.and_then(|v| persist::parse_sync_request(v, &ctx)) {
                    Some(r) => {
                        sync = Some((
                            r,
                            SyncParams {
                                state_oid,
                                done_oid,
                                info_name,
                                refresh_deletes,
                                uuid_attribute,
                                cookie_template,
                            },
                            max_per_connection,
                        ))
                    }
                    None => fail = Some(Outcome::ProtocolError),
                },
                ControlKind::Vlv {
                    response_oid,
                    max_window,
                    too_large_result,
                    offset_range_result,
                    sort_missing_result,
                    sort_missing_bare,
                    unchecked_window,
                    assigns_context,
                    paged_refusal,
                } => match value.and_then(|v| parse_vlv(v, &ctx)) {
                    Some(r) => {
                        vlv = Some((
                            r,
                            VlvSpec {
                                response_oid,
                                max_window,
                                too_large_result,
                                offset_range_result,
                                sort_missing_result,
                                sort_missing_bare,
                                unchecked_window,
                                assigns_context,
                                paged_refusal,
                            },
                        ))
                    }
                    None => fail = Some(Outcome::ProtocolError),
                },
                ControlKind::Declared {
                    privileged_only,
                    response,
                } => {
                    if privileged_only && self.identity.class() != IdentityClass::Privileged {
                        if c.critical() {
                            tpl.oid = oid.clone();
                            fail = Some(Outcome::ControlDenied);
                        }
                    } else if let Some(r) = response {
                        let ctl = self.declared_control(&r, c.value.as_ref());
                        declared.push(ctl);
                    }
                }
            }
            if let Some(o) = fail {
                return self.search_done(id, o, &tpl, ev, None, t0, None).await;
            }
        }
        // RFC 3672 §3: without the control, a server that has subentries shows them to
        // base-object searches only.
        if subentries.is_none() && req.scope != 0 {
            subentries = p.controls.iter().find_map(|s| match &s.kind {
                ControlKind::Subentries { object_class } => Some((object_class.clone(), false)),
                _ => None,
            });
        }
        let mut sel = self.selection(&req.attributes, schema);
        // Without the control all parts are asked for, which the SACL among them leaves
        // only to a privileged reader to have.
        let privileged = self.identity.class() == IdentityClass::Privileged;
        let sd_control = p
            .controls
            .iter()
            .any(|s| matches!(s.kind, ControlKind::SdFlags { .. }));
        sel.sd = (sd_flags.is_some() || (privileged && sd_control)).then(|| SdRequest {
            flags: match sd_flags {
                Some(flags) if flags & SD_ALL_PARTS != 0 => flags,
                _ => SD_ALL_PARTS,
            },
            privileged,
            named_only: sd_flags.is_none(),
        });
        sel.extended_dn = extended_dn;
        // A phantom root may search from the empty base.
        if req.base.is_empty()
            && req.scope == 2
            && let Some(last) = self.operation.phantom.as_ref().and_then(|o| o.last())
        {
            req.base = Octets::from(last.clone());
        }
        // Root entry.
        if req.base.is_empty() {
            if req.scope != 0 {
                let policy = self.class_policy();
                let o = if p.root_dse.access_checked_first && !policy.search {
                    policy.denied
                } else {
                    Outcome::RootDseNonBase
                };
                return self.search_done(id, o, &tpl, ev, None, t0, None).await;
            }
            return self.root_dse(id, &req, &sel, &tpl, ev, t0).await;
        }
        let policy = self.class_policy().clone();
        if !policy.search {
            return self
                .search_done(id, policy.denied, &tpl, ev, None, t0, None)
                .await;
        }
        let named = p
            .search
            .object_identifiers
            .as_ref()
            .filter(|_| idforms::is_angle_form(&req.base))
            .map(|ids| (ids, idforms::resolve_base(store, ids, &req.base)));
        let base_ndn = match named {
            Some((_, BaseForm::Entry(ndn))) => ndn,
            Some((ids, form)) => {
                let (outcome, diagnostic) = match form {
                    BaseForm::Malformed => (Outcome::InvalidDnSyntax, &ids.malformed),
                    BaseForm::UnknownForm => (Outcome::InvalidDnSyntax, &ids.unknown_form),
                    BaseForm::NoContainer(container) => {
                        tpl.other = container;
                        (Outcome::NoSuchObject, &ids.no_container)
                    }
                    _ => (Outcome::NoSuchObject, &ids.unknown),
                };
                tpl.fault = Some(Box::new(diagnostic.clone()));
                return self
                    .search_done(id, outcome, &tpl, ev, None, t0, None)
                    .await;
            }
            None => match schema.normalize_dn(&req.base) {
                Ok(ndn) => ndn,
                Err(_) => {
                    return self
                        .search_done(id, Outcome::InvalidDnSyntax, &tpl, ev, None, t0, None)
                        .await;
                }
            },
        };
        if self.enforces(Situation::SearchBaseEmptyValue)
            && dn::Dn::parse(&req.base)
                .is_ok_and(|d| d.rdns.iter().flatten().any(|a| a.value.is_empty()))
        {
            tpl.situation = Some(Situation::SearchBaseEmptyValue);
            return self
                .search_done(id, Outcome::InvalidDnSyntax, &tpl, ev, None, t0, None)
                .await;
        }
        if !store
            .naming_contexts()
            .iter()
            .any(|nc| dn::is_under(&base_ndn, nc))
        {
            return match &p.referrals.outside {
                OutsideMode::NoSuchObject => {
                    self.search_done(id, Outcome::OutsideNamingContexts, &tpl, ev, None, t0, None)
                        .await
                }
                OutsideMode::Referral { urls } => {
                    let dn_text = tpl.dn.clone();
                    let refs = urls
                        .iter()
                        .map(|u| {
                            Octets::from(crate::persona::expand_template(u, &|n| {
                                (n == "dn").then(|| dn_text.clone())
                            }))
                        })
                        .collect();
                    self.search_done(id, Outcome::Referral, &tpl, ev, None, t0, Some(refs))
                        .await
                }
            };
        }
        if req.scope != 0
            && p.search
                .base_only_entries
                .iter()
                .any(|d| schema.normalize_dn(d.as_bytes()).ok().as_deref() == Some(&*base_ndn))
        {
            return self
                .search_done(id, Outcome::RootDseNonBase, &tpl, ev, None, t0, None)
                .await;
        }
        let view = self.overlay_view();
        // Aliases in the DN of the base.
        let base_ndn = match &p.aliases {
            Some(ap) if matches!(req.deref, 2 | 3) => self
                .rewrite_aliased(store, view.as_ref(), &base_ndn, ap)
                .unwrap_or(base_ndn),
            _ => base_ndn,
        };
        let base = match Self::lookup_view(store, view.as_ref(), &base_ndn) {
            Some((e, bid)) if !self.entry_hidden(&e, bid) => (e, bid),
            _ => {
                tpl.matched = Self::closest(store, view.as_ref(), &base_ndn);
                return self
                    .search_done(id, Outcome::NoSuchObject, &tpl, ev, None, t0, None)
                    .await;
            }
        };
        // Aliases: the base, then (later) the entries searched.
        let aliases = p.aliases.clone();
        let deref_base = matches!(req.deref, 2 | 3);
        let deref_searching = matches!(req.deref, 1 | 3) && aliases.is_some();
        let base = match (&aliases, deref_base) {
            (Some(ap), true) => match self.follow_alias(store, view.as_ref(), base, ap) {
                Ok(b) => b,
                Err(fault) => {
                    tpl.matched = fault.matched;
                    tpl.situation = fault.situation;
                    let o = fault.outcome;
                    return self.search_done(id, o, &tpl, ev, None, t0, None).await;
                }
            },
            _ => base,
        };
        let base_ndn = base.0.ndn.to_string();
        let base_id = base.1;
        if let Some((
            flags,
            ControlKind::DirSync {
                object_security_flag,
                response,
                denied,
                not_naming_context,
            },
            _,
        )) = &dirsync
        {
            let whole = store.naming_contexts().contains(&base_ndn);
            let privileged = self.identity.class() == IdentityClass::Privileged;
            if !whole || (flags & object_security_flag == 0 && !privileged) {
                let text = if whole { denied } else { not_naming_context };
                tpl.fault = Some(Box::new(text.clone()));
                return self
                    .search_done(id, Outcome::InsufficientAccess, &tpl, ev, None, t0, None)
                    .await;
            }
            declared.push(self.declared_control(response, None));
        }
        let base_added = base_id.is_none()
            || view
                .as_ref()
                .is_some_and(|v| v.get(&base_ndn).is_some() && store.lookup(&base_ndn).is_none());
        if approx {
            return self
                .search_done(id, Outcome::ApproxRefused, &tpl, ev, None, t0, None)
                .await;
        }
        // Access-aware evaluator.
        let hidden_fn = self.hidden_keys();
        let entry_rule = self.entry_rule();
        let absent_rule = self.absent_rule();
        let mut evaluator = Evaluator::new(
            store,
            &p.matching,
            &*hidden_fn,
            self.env.now(),
            p.limits.max_filter_steps,
        )
        .with_entry_hidden(&*entry_rule)
        .with_entry_absent(&*absent_rule)
        .with_present_anyway(self.present_anyway())
        .with_overlay(view.as_ref());
        // What a server that reads the request once holds as its diagnostic text: the search
        // filter is read first, then the assertion control's.
        let held = p.tolerance.positional_search.then(|| {
            let mut held = None;
            for f in std::iter::once(&req.filter).chain(assertion.as_ref()) {
                hold_description_fault(f, schema, &mut held);
            }
            held
        });
        if let Some(f) = &assertion
            && !matches!(
                evaluator
                    .eval_giving_way(
                        f,
                        EntryView {
                            entry: &base.0,
                            id: base_id
                        }
                    )
                    .await,
                Ok(Tri::True)
            )
        {
            tpl.situation = held.flatten().filter(|s| self.enforces(*s));
            return self
                .search_done(id, Outcome::AssertionFailed, &tpl, ev, None, t0, None)
                .await;
        }
        drop(base);
        // Searches that stay open.
        let open_max = psearch
            .as_ref()
            .map(|x| x.max)
            .or(sync.as_ref().map(|x| x.2));
        if let Some(max) = open_max
            && self.persist.len() >= max as usize
        {
            return self
                .search_done(id, Outcome::SearchEnded, &tpl, ev, None, t0, None)
                .await;
        }
        let current_seq = self.overlay_seq();
        let open_entry = |mode: PersistMode| Persistent {
            message_id: id,
            mode,
            base_ndn: base_ndn.clone(),
            scope: req.scope,
            filter: req.filter.clone(),
            attributes: req.attributes.clone(),
            types_only: req.types_only,
            seen: current_seq,
        };
        if let Some((sr, sp, _)) = &sync
            && let Some(cookie) = &sr.cookie
            // A cookie that cannot be used, with reloadHint: the full content below.
            && let usable = persist::parse_cookie(&sp.cookie_template, cookie)
                .filter(|s| self.sync_cookie_usable(*s))
            && (usable.is_some() || !sr.reload_hint)
        {
            let Some(since) = usable else {
                return self
                    .search_done(id, Outcome::SyncRefreshRequired, &tpl, ev, None, t0, None)
                    .await;
            };
            let ps = open_entry(PersistMode::Sync(sp.clone()));
            let n = self.sync_incremental(&ps, since).await?;
            ev.entries = n;
            let cookie_now = persist::render_cookie(&sp.cookie_template, current_seq);
            if sr.mode == 1 {
                let mut resp = declared;
                resp.push(Control {
                    oid: Octets::from(sp.done_oid.as_str()),
                    criticality: None,
                    value: Some(Octets(persist::sync_done(&cookie_now, true))),
                });
                return self
                    .search_done(id, Outcome::Success, &tpl, ev, Some(resp), t0, None)
                    .await;
            }
            self.send_msg(
                id,
                ProtocolOp::IntermediateResponse {
                    name: sp.info_name.as_deref().map(Octets::from),
                    // Changes since the cookie are a delete phase.
                    value: Some(Octets(persist::sync_info_refresh_done(&cookie_now, true))),
                },
                None,
            )
            .await?;
            self.persist.push(ps);
            self.search_opened(ev);
            return Ok(());
        }
        // Paging state.
        let sig = Self::signature(&req, &filter_raw);
        let mut offset = 0usize;
        let mut resume_after: Option<u64> = None;
        let mut page_size: Option<usize> = None;
        // The cookie of the page resumed, which a handle keeps.
        let mut resumed: Option<Vec<u8>> = None;
        let entry_id_cookie = match p.paging.as_ref().map(|pp| pp.cookie) {
            Some(CookieFormat::EntryId {
                length,
                little_endian,
            }) => Some((length, little_endian)),
            _ => None,
        };
        if let Some((size, cookie, oid)) = &paged {
            let paging = p.paging.clone();
            let resp_ctl = |cookie: Vec<u8>, total: i64| Control {
                oid: Octets::from(oid.as_str()),
                criticality: p.encoding.explicit_false_criticality.then_some(false),
                value: Some(Octets(encode_paged(total, &cookie))),
            };
            let zero_cookie = paging
                .as_ref()
                .and_then(|pp| pp.zero_size_cookie.as_deref())
                .and_then(|h| hex::decode(h).ok());
            // Where cookies are entry numbers, the one for a page size of 0 is a
            // cookie like any other until this connection has been given it.
            let signed = paging.as_ref().is_some_and(|pp| pp.signed_entry_cookie);
            if let Some(z) = &zero_cookie
                && ((*size == 0 && cookie.is_empty())
                    || (z == cookie && (!signed || self.zero_cookie_given)))
            {
                self.zero_cookie_given = true;
                return self
                    .search_done(
                        id,
                        Outcome::Success,
                        &tpl,
                        ev,
                        Some(vec![resp_ctl(z.clone(), 0)]),
                        t0,
                        None,
                    )
                    .await;
            }
            // A cookie that carries an entry number: zero starts the search and a number
            // with the top bit set is none.
            let mut starts = cookie.is_empty();
            let mut refused = false;
            if let Some((length, le)) = entry_id_cookie
                && paging.as_ref().is_some_and(|pp| pp.signed_entry_cookie)
                && cookie.len() == usize::from(length)
            {
                let number = cookie_number(cookie, le);
                let top = u32::from(length.clamp(1, 8)) * 8 - 1;
                starts = number == 0;
                refused = (number >> top) & 1 == 1;
            }
            if refused {
                return self
                    .search_done(id, Outcome::PagingInvalidCookie, &tpl, ev, None, t0, None)
                    .await;
            }
            if !starts {
                match self.pages.iter().position(|s| s.cookie == *cookie) {
                    None => {
                        let old = entry_id_cookie.is_some_and(|(_, le)| {
                            let n = cookie_number(cookie, le);
                            self.pages.iter().any(|s| cookie_number(&s.cookie, le) > n)
                        });
                        let o = if old {
                            Outcome::PagingOldCookie
                        } else {
                            Outcome::PagingInvalidCookie
                        };
                        return self.search_done(id, o, &tpl, ev, None, t0, None).await;
                    }
                    Some(i) => {
                        let st = self.pages.remove(i);
                        if matches!(
                            paging.as_ref().map(|pp| pp.cookie),
                            Some(CookieFormat::Handle { .. })
                        ) {
                            resumed = Some(st.cookie.clone());
                        }
                        if paging.as_ref().is_some_and(|pp| pp.strict_cookie) && st.signature != sig
                        {
                            return self
                                .search_done(
                                    id,
                                    Outcome::PagingCookieMismatch,
                                    &tpl,
                                    ev,
                                    None,
                                    t0,
                                    None,
                                )
                                .await;
                        }
                        offset = st.offset;
                        resume_after = st.last_id;
                        if *size == 0 && paging.as_ref().is_some_and(|pp| pp.zero_size_abandon) {
                            return self
                                .search_done(id, Outcome::PagingAbandoned, &tpl, ev, None, t0, None)
                                .await;
                        }
                    }
                }
            }
            if *size == 0
                && cookie.is_empty()
                && let Some(refusal) = paging.as_ref().and_then(|pp| pp.zero_size_refusal.clone())
            {
                tpl.fault = Some(Box::new(refusal));
                return self
                    .search_done(id, Outcome::ProtocolError, &tpl, ev, None, t0, None)
                    .await;
            }
            if *size == 0 {
                return self
                    .search_done(
                        id,
                        Outcome::Success,
                        &tpl,
                        ev,
                        Some(vec![resp_ctl(Vec::new(), 0)]),
                        t0,
                        None,
                    )
                    .await;
            }
            let max = paging
                .as_ref()
                .map(|pp| pp.max_page_size)
                .unwrap_or(u32::MAX);
            let ps = usize::try_from(*size)
                .unwrap_or(usize::MAX)
                .min(max as usize);
            page_size = Some(ps);
            ev.page_size = Some(ps as u32);
        }
        // Candidates.
        let mut cands: Vec<Cand> = Vec::new();
        match req.scope {
            0 => cands.push(match base_id {
                Some(b) if !base_added => Cand::Store(b),
                _ => Cand::Added(base_ndn.clone()),
            }),
            1 => {
                if let Some(b) = base_id.filter(|_| !base_added) {
                    cands.extend(store.children(b).into_iter().map(Cand::Store));
                }
                // A phantom root takes each partition below the base from its own root.
                for root in self.phantom_roots(&base_ndn) {
                    if let Some(id) = store.lookup(&root) {
                        cands.extend(store.children(id).into_iter().map(Cand::Store));
                    }
                }
            }
            _ => {
                let planned = if deref_searching {
                    None
                } else {
                    plan(&req.filter, store)
                };
                match planned {
                    Some(mut ids) => {
                        if let Some(v) = &view {
                            ids.extend(v.entries.keys().filter_map(|k| store.lookup(k)));
                            ids.sort_unstable();
                            ids.dedup();
                        }
                        cands.extend(
                            ids.into_iter()
                                .filter(|&i| {
                                    store.entry(i).is_some_and(|e| {
                                        Self::in_scope(&e.ndn, &base_ndn, req.scope)
                                    })
                                })
                                .map(Cand::Store),
                        );
                    }
                    None => {
                        if let Some(b) = base_id.filter(|_| !base_added) {
                            let mut ids = Vec::new();
                            store.subtree(b, &mut ids);
                            // The partitions below the base have trees of their own.
                            for root in self.phantom_roots(&base_ndn) {
                                if let Some(id) = store.lookup(&root) {
                                    store.subtree(id, &mut ids);
                                }
                            }
                            cands.extend(
                                ids.into_iter()
                                    .filter(|&i| req.scope != 3 || i != b)
                                    .map(Cand::Store),
                            );
                        }
                    }
                }
            }
        }
        if req.scope != 0
            && let Some(v) = &view
        {
            for (k, e) in &v.entries {
                if let OverlayEntry::Present(_) = e
                    && store.lookup(k).is_none()
                    && Self::in_scope(k, &base_ndn, req.scope)
                {
                    cands.push(Cand::Added(k.clone()));
                }
            }
        }
        // A scoped query searches what the base's attribute names instead.
        if let Some((source, not_dn_result, scope_result, oid)) = &scoped {
            let key = schema.canonical(source);
            let code = if req.scope != 0 {
                *scope_result
            } else if schema.is_known(source) && schema.syntax(&key) != Syntax::Dn {
                *not_dn_result
            } else {
                0
            };
            cands.clear();
            if code == 0
                && let Some((e, _)) = Self::lookup_view(store, view.as_ref(), &base_ndn)
                && let Some(named) = e.get(&key)
            {
                cands.extend(named.values.iter().filter_map(|v| {
                    let ndn = schema.normalize_dn(&v.bytes).ok()?;
                    match store.lookup(&ndn) {
                        Some(id) => Some(Cand::Store(id)),
                        None => Some(Cand::Added(ndn)),
                    }
                }));
            }
            declared.push(Control {
                oid: Octets::from(oid.as_str()),
                criticality: None,
                value: Some(Octets(encode_scoped(code))),
            });
        }
        // What is below a continuation point under the base is in another partition: it is
        // referred to, not returned.
        if req.scope != 0
            && !p.referrals.continuations.is_empty()
            && self.operation.phantom.is_none()
        {
            let behind: Vec<String> = p
                .referrals
                .continuations
                .iter()
                .filter_map(|c| schema.normalize_dn(c.at.as_bytes()).ok())
                .filter(|at| *at != base_ndn && dn::is_under(at, &base_ndn))
                .collect();
            if !behind.is_empty() {
                cands.retain(|c| {
                    let ndn = match c {
                        Cand::Store(i) => store.entry(*i).map(|e| &*e.ndn),
                        Cand::Added(k) => Some(k.as_str()),
                    };
                    ndn.is_none_or(|n| !behind.iter().any(|at| dn::is_under(n, at)))
                });
            }
        }
        // Deleted entries are returned only with the control that asks for them.
        if !show_deleted {
            for s in &p.controls {
                let ControlKind::ShowDeleted { attribute } = &s.kind else {
                    continue;
                };
                let key = schema.canonical(attribute);
                cands.retain(|c| {
                    let entry = match c {
                        Cand::Store(i) => store.entry(*i),
                        Cand::Added(_) => None,
                    };
                    !entry.and_then(|e| e.get(&key)).is_some_and(|a| {
                        a.values
                            .iter()
                            .any(|v| v.bytes.eq_ignore_ascii_case(b"TRUE"))
                    })
                });
            }
        }
        // Entry order (persona `search.entry_order`).
        let mut created_order = false;
        let mut estimates = super::order::Estimates::default();
        if req.scope != 0 {
            // Aliases may lead into another naming context than the base's.
            let contexts: Vec<&str> = store
                .naming_contexts()
                .iter()
                .filter(|nc| deref_searching || crate::dn::is_under(&base_ndn, nc))
                .map(|nc| &**nc)
                .collect();
            let budget = p.limits.max_filter_steps.saturating_sub(evaluator.steps());
            let mut work = super::order::Work::new(budget);
            estimates = super::order::estimate(
                &req.filter,
                store,
                view.as_ref(),
                &contexts,
                page_size.is_some(),
                &p.search.entry_order,
                &mut work,
            )
            .await;
            evaluator.charge(work.spent());
            created_order = super::order::order(
                &mut cands,
                store,
                view.as_ref(),
                &base_ndn,
                req.scope,
                page_size.is_some(),
                &p.search.entry_order,
                &estimates,
            );
            super::order::by_index(
                &mut cands,
                store,
                view.as_ref(),
                &req.filter,
                req.scope,
                &p.search.entry_order,
            );
            self.by_partition(&mut cands, store);
        }
        if deref_searching
            && req.scope != 0
            && let Some(ap) = &aliases
        {
            let paged = page_size.is_some();
            let within = (
                base_ndn.as_str(),
                req.scope,
                &estimates,
                paged,
                created_order,
            );
            match self.deref_candidates(store, view.as_ref(), cands, within, ap) {
                Ok(c) => cands = c,
                Err(o) => return self.search_done(id, o, &tpl, ev, None, t0, None).await,
            }
        }
        // Limits.
        let mut size_limit: Option<u64> = (req.size_limit > 0).then_some(req.size_limit as u64);
        let bypass = paged.is_some() && p.paging.as_ref().is_some_and(|pp| pp.bypasses_size_limit);
        if policy.size_limit > 0 && !bypass {
            let s = u64::from(policy.size_limit);
            size_limit = Some(size_limit.map_or(s, |c| c.min(s)));
        }
        let mut time_limit: Option<Duration> =
            (req.time_limit > 0).then(|| Duration::from_secs(req.time_limit as u64));
        if policy.time_limit_secs > 0 {
            let t = Duration::from_secs(u64::from(policy.time_limit_secs));
            time_limit = Some(time_limit.map_or(t, |c| c.min(t)));
        }
        let mut examined: u64 = 0;
        let mut outcome = Outcome::Success;
        // VLV needs a server-side sort and excludes paging.
        let vlv_ctl =
            |spec: &VlvSpec, target: i64, count: i64, result: i64, ctxid: Option<&[u8]>| Control {
                oid: Octets::from(spec.response_oid.as_str()),
                criticality: None,
                value: Some(Octets(encode_vlv(target, count, result, ctxid))),
            };
        if let Some((_, spec)) = &vlv
            && sort.is_some()
            && paged.is_some()
        {
            tpl.fault = spec.paged_refusal.clone().map(Box::new);
            return self
                .search_done(id, Outcome::UnwillingToPerform, &tpl, ev, None, t0, None)
                .await;
        }
        if let Some((vr, spec)) = &vlv {
            let problem = if sort.is_none() {
                Some(spec.sort_missing_result)
            } else if !spec.unchecked_window
                && (vr.before.saturating_add(vr.after) > i64::from(spec.max_window)
                    || vr.before < 0
                    || vr.after < 0)
            {
                Some(spec.too_large_result)
            } else {
                None
            };
            if let Some(code) = problem {
                let o = if sort.is_none() {
                    Outcome::VlvSortMissing
                } else {
                    Outcome::VlvError
                };
                let ctl = vlv_ctl(spec, 0, 0, code, vr.context.as_deref());
                let bare = sort.is_none() && spec.sort_missing_bare;
                return self
                    .search_done(id, o, &tpl, ev, (!bare).then(|| vec![ctl]), t0, None)
                    .await;
            }
        }
        // Server-side sort: materialise the matches first.
        let mut pre_evaluated = false;
        let mut sort_ctl: Option<Control> = None;
        let mut first_keys: Vec<Option<Vec<u8>>> = Vec::new();
        if let Some((
            keys,
            ControlKind::ServerSort {
                response_oid,
                max_entries,
                too_many_result,
                bad_key_result,
                omit_response,
            },
            _oid,
            critical,
        )) = &sort
        {
            let mut matched = Vec::new();
            let mut too_many = false;
            let mut next_yield = YIELD_STEPS;
            for c in &cands {
                examined += 1;
                if examined.is_multiple_of(YIELD_ENTRIES) || evaluator.steps() >= next_yield {
                    next_yield = evaluator.steps().saturating_add(YIELD_STEPS);
                    tokio::task::yield_now().await;
                }
                let Some((e, eid)) = self.resolve(store, view.as_ref(), c) else {
                    continue;
                };
                if self.entry_hidden(&e, eid) || subentry_skip(subentries.as_ref(), &e) {
                    continue;
                }
                let view_of = EntryView { entry: &e, id: eid };
                match evaluator.eval_giving_way(&req.filter, view_of).await {
                    Ok(Tri::True) => matched.push(c.clone()),
                    Ok(_) => {}
                    Err(_) => {
                        outcome = p.search.work_exhausted;
                        break;
                    }
                }
                if evaluator.faulted() {
                    tpl.situation = Some(Situation::BitRuleValue);
                    outcome = Outcome::UnwillingToPerform;
                    matched.clear();
                    break;
                }
                if matched.len() > *max_entries as usize {
                    too_many = true;
                    break;
                }
            }
            // A server that refuses the request for a key it cannot sort by.
            let refusal = keys.iter().find_map(|k| {
                if !schema.is_known(&k.key) {
                    Some(Situation::SortAttributeUnknown)
                } else if k.rule.is_none() && !schema.has_ordering(&k.key) {
                    Some(Situation::SortNoOrdering)
                } else {
                    None
                }
            });
            if let Some(situation) = refusal.filter(|s| self.enforces(*s)) {
                tpl.situation = Some(situation);
                return self
                    .search_done(
                        id,
                        Outcome::UnavailableCriticalExtension,
                        &tpl,
                        ev,
                        None,
                        t0,
                        None,
                    )
                    .await;
            }
            let mut code = 0i64;
            let mut bad_attr = None;
            for k in keys {
                let unusable = match &k.rule {
                    Some(r) => schema.rule(r).is_none(),
                    None => !schema.has_ordering(&k.key),
                };
                if unusable {
                    code = *bad_key_result;
                    bad_attr = Some(k.key.clone());
                }
            }
            if too_many {
                code = *too_many_result;
            }
            if code != 0 && (*critical || vlv.is_some()) {
                let ctl = Control {
                    oid: Octets::from(response_oid.as_str()),
                    criticality: None,
                    value: Some(Octets(encode_sort_result(code, bad_attr.as_deref()))),
                };
                let o = if vlv.is_some() {
                    Outcome::VlvError
                } else {
                    Outcome::UnavailableCriticalExtension
                };
                return self
                    .search_done(id, o, &tpl, ev, Some(vec![ctl]), t0, None)
                    .await;
            }
            if code == 0 && outcome == Outcome::Success {
                let mut keyed: Vec<(Vec<Option<Vec<u8>>>, Cand)> = matched
                    .into_iter()
                    .map(|c| {
                        let ks = keys
                            .iter()
                            .map(|k| {
                                self.resolve(store, view.as_ref(), &c).and_then(|(e, eid)| {
                                    let syntax =
                                        match k.rule.as_deref().and_then(|r| schema.rule(r)) {
                                            Some(RuleKind::Ordering(s) | RuleKind::Equality(s)) => {
                                                s
                                            }
                                            _ => schema.syntax(&k.key),
                                        };
                                    evaluator
                                        .values(EntryView { entry: &e, id: eid }, &k.key)
                                        .into_iter()
                                        .filter_map(|v| schema.normalize_syntax(syntax, &v))
                                        .min()
                                })
                            })
                            .collect();
                        (ks, c)
                    })
                    .collect();
                keyed.sort_by(|a, b| {
                    for (i, k) in keys.iter().enumerate() {
                        let syntax = schema.syntax(&k.key);
                        let o = match (a.0.get(i).cloned().flatten(), b.0.get(i).cloned().flatten())
                        {
                            (Some(x), Some(y)) => schema::compare_normalized(syntax, &x, &y)
                                .unwrap_or(Ordering::Equal),
                            (Some(_), None) => Ordering::Less,
                            (None, Some(_)) => Ordering::Greater,
                            (None, None) => Ordering::Equal,
                        };
                        let o = if k.reverse { o.reverse() } else { o };
                        if o != Ordering::Equal {
                            return o;
                        }
                    }
                    Ordering::Equal
                });
                first_keys = keyed
                    .iter()
                    .map(|(ks, _)| ks.first().cloned().flatten())
                    .collect();
                cands = keyed.into_iter().map(|(_, c)| c).collect();
                pre_evaluated = true;
            }
            sort_ctl = (!*omit_response).then(|| Control {
                oid: Octets::from(response_oid.as_str()),
                criticality: None,
                value: Some(Octets(encode_sort_result(code, bad_attr.as_deref()))),
            });
        }
        // Virtual list view: the window around the target position.
        let mut vlv_resp: Option<Control> = None;
        if let Some((vr, spec)) = &vlv {
            let n = cands.len();
            let n_i = i64::try_from(n).unwrap_or(i64::MAX);
            let target: i64 = match &vr.target {
                VlvTarget::Offset {
                    offset,
                    content_count,
                } => {
                    // Out of range: negative, or past the end of the list as the
                    // client counts it (as this server counts it, when it sent no count).
                    let end = if *content_count == 0 {
                        n_i.max(1)
                    } else {
                        *content_count
                    };
                    let lenient = spec.unchecked_window;
                    let outside =
                        *offset > end || (lenient && (*offset == 0 || *content_count < 0));
                    if !lenient && (*offset < 0 || *content_count < 0 || outside) {
                        let ctl = vlv_ctl(
                            spec,
                            0,
                            n_i,
                            spec.offset_range_result,
                            vr.context.as_deref(),
                        );
                        return self
                            .search_done(id, Outcome::VlvError, &tpl, ev, Some(vec![ctl]), t0, None)
                            .await;
                    }
                    // The client's position scaled to this list: Si = Sc * (Ci / Cc),
                    // its last position being the last entry.
                    let t = if lenient && *content_count == 1 && *offset != 1 {
                        1
                    } else if *offset == *content_count || outside {
                        n_i
                    } else if *content_count == 0 || *offset <= 1 {
                        *offset
                    } else {
                        let scaled =
                            i128::from(n_i) * i128::from(*offset) / i128::from(*content_count);
                        i64::try_from(scaled).unwrap_or(i64::MAX)
                    };
                    match lenient {
                        true => t.min(n_i),
                        false => t.clamp(1, n_i.max(1)),
                    }
                }
                VlvTarget::Value(v) => {
                    let key = sort
                        .as_ref()
                        .and_then(|(keys, ..)| keys.first())
                        .map(|k| (k.key.clone(), k.reverse));
                    let mut pos = n_i + 1;
                    if let Some((k, reverse)) = key {
                        let syntax = schema.syntax(&k);
                        if let Some(want) = schema.normalize_syntax(syntax, v) {
                            for (i, fk) in first_keys.iter().enumerate() {
                                // An entry without the attribute sorts above every
                                // value (RFC 2891 §2.2).
                                let past = match fk {
                                    Some(x) => {
                                        let o = schema::compare_normalized(syntax, x, &want)
                                            .unwrap_or(Ordering::Less);
                                        if reverse { o.is_le() } else { o.is_ge() }
                                    }
                                    None => !reverse,
                                };
                                if past {
                                    pos = i64::try_from(i).unwrap_or(i64::MAX) + 1;
                                    break;
                                }
                            }
                        }
                    }
                    pos
                }
            };
            let lo = target.saturating_sub(vr.before).max(1);
            let mut hi = target.saturating_add(vr.after);
            // Counted from zero it would end before the list: there it runs to the end.
            if spec.unchecked_window && hi < 1 {
                hi = n_i;
            }
            let hi = hi.min(n_i);
            let target = target.max(0);
            let window: Vec<Cand> = if lo <= hi {
                let a = usize::try_from(lo - 1).unwrap_or(usize::MAX);
                let b = usize::try_from(hi).unwrap_or(usize::MAX);
                cands.get(a..b).map(<[Cand]>::to_vec).unwrap_or_default()
            } else {
                Vec::new()
            };
            cands = window;
            let own = spec.assigns_context.then(|| {
                self.vlv_contexts = self.vlv_contexts.wrapping_add(1);
                self.vlv_contexts.to_le_bytes()
            });
            let context = own.as_ref().map(|c| c.as_slice()).or(vr.context.as_deref());
            vlv_resp = Some(vlv_ctl(spec, target, n_i, 0, context));
        }
        // Where a paged search resumes.
        if let (Some(after), Some(_)) = (resume_after, entry_id_cookie) {
            let len = store.len() as u64;
            offset = cands
                .iter()
                .position(|c| cand_number(c, view.as_ref(), len) > after)
                .unwrap_or(cands.len());
        }
        // Stream.
        let stream = !psearch.as_ref().is_some_and(|x| x.changes_only);
        let mut sent: u64 = 0;
        let mut next_offset: Option<usize> = None;
        let mut last_number: Option<u64> = None;
        let mut stopped = false;
        let start = offset.min(cands.len());
        let mut matched_total: u64 = 0;
        if outcome == Outcome::Success && stream {
            let mut idx = start;
            let mut next_yield = YIELD_STEPS;
            while let Some(c) = cands.get(idx) {
                // Given up by what the client sent after it, or nobody left to send to:
                // nothing more is examined.
                if self.muted || self.gone() {
                    ev.abandoned = true;
                    stopped = true;
                    break;
                }
                let c = c.clone();
                idx += 1;
                examined += 1;
                // A scan that sends nothing still lets other connections run, and still
                // sees an abandon.
                if examined.is_multiple_of(YIELD_ENTRIES) || evaluator.steps() >= next_yield {
                    next_yield = evaluator.steps().saturating_add(YIELD_STEPS);
                    tokio::task::yield_now().await;
                    match self.poll_interrupt(id).await {
                        Interrupt::None => {}
                        Interrupt::Abandoned => {
                            ev.abandoned = true;
                            stopped = true;
                            break;
                        }
                        Interrupt::Stop => {
                            stopped = true;
                            break;
                        }
                    }
                }
                if examined > p.limits.max_examined_entries {
                    outcome = p.search.work_exhausted;
                    self.anomaly(
                        AnomalyKind::WorkExhausted,
                        Some(id),
                        "entries examined",
                        Vec::new(),
                        &[],
                    );
                    break;
                }
                if let Some(tl) = time_limit
                    && examined.is_multiple_of(64)
                    && self.env.monotonic().saturating_sub(t0) > tl
                {
                    outcome = Outcome::TimeLimitExceeded;
                    break;
                }
                let Some((e, eid)) = self.resolve(store, view.as_ref(), &c) else {
                    continue;
                };
                if self.entry_hidden(&e, eid) || subentry_skip(subentries.as_ref(), &e) {
                    continue;
                }
                if !pre_evaluated {
                    let view_of = EntryView { entry: &e, id: eid };
                    let verdict = evaluator.eval_giving_way(&req.filter, view_of).await;
                    if evaluator.faulted() {
                        tpl.situation = Some(Situation::BitRuleValue);
                        outcome = Outcome::UnwillingToPerform;
                        break;
                    }
                    match verdict {
                        Ok(Tri::True) => {}
                        Ok(_) => continue,
                        Err(_) => {
                            outcome = p.search.work_exhausted;
                            self.anomaly(
                                AnomalyKind::WorkExhausted,
                                Some(id),
                                "filter steps",
                                Vec::new(),
                                &[],
                            );
                            break;
                        }
                    }
                }
                matched_total += 1;
                if size_limit.is_some_and(|l| sent >= l) {
                    outcome = Outcome::SizeLimitExceeded;
                    break;
                }
                if page_size.is_some_and(|ps| sent as usize >= ps) {
                    next_offset = Some(idx - 1);
                    break;
                }
                let refs = self.attr_refs(store, &e);
                let (entry_msg, rev) = self.render(
                    store,
                    &e.dn,
                    &e.ndn,
                    refs,
                    Some((&e, eid)),
                    Some(&evaluator),
                    &sel,
                    req.types_only,
                    &[],
                );
                if evaluator.within_budget().is_err() {
                    outcome = p.search.work_exhausted;
                    self.anomaly(
                        AnomalyKind::WorkExhausted,
                        Some(id),
                        "filter steps",
                        Vec::new(),
                        &[],
                    );
                    break;
                }
                // Facts.
                if let Some(oc) = e.get("objectclass") {
                    for v in &oc.values {
                        *ev.object_classes
                            .entry(lossy(&v.bytes).to_lowercase())
                            .or_insert(0) += 1;
                    }
                }
                let mut tokens = rev.tokens;
                if let Some(t) = &e.token {
                    tokens.push((t.to_string(), None));
                }
                for (tok, attr) in tokens {
                    ev.honeytokens.insert(tok.clone());
                    self.emit(LdapEvent::HoneytokenRead {
                        message_id: id,
                        token: tok,
                        dn: e.dn.to_string(),
                        attribute: attr,
                        via: "search".into(),
                    });
                }
                ev.sensitive_attributes.extend(rev.sensitive);
                let entry_ctls = sync.as_ref().map(|(_, sp, _)| {
                    let uuid = persist::entry_uuid(&e, sp.uuid_attribute.as_deref());
                    vec![Control {
                        oid: Octets::from(sp.state_oid.as_str()),
                        criticality: None,
                        value: Some(Octets(persist::sync_state(1, &uuid, None))),
                    }]
                });
                last_number = Some(cand_number(&c, view.as_ref(), store.len() as u64));
                drop(e);
                self.send_msg(id, ProtocolOp::SearchResultEntry(entry_msg), entry_ctls)
                    .await?;
                if self.gone() {
                    ev.abandoned = true;
                    stopped = true;
                    break;
                }
                sent += 1;
                ev.entries = sent;
                self.summary.entries_returned = self.summary.entries_returned.saturating_add(1);
                if sent.is_multiple_of(16) {
                    match self.poll_interrupt(id).await {
                        Interrupt::None => {}
                        Interrupt::Abandoned => {
                            ev.abandoned = true;
                            stopped = true;
                            break;
                        }
                        Interrupt::Stop => {
                            stopped = true;
                            break;
                        }
                    }
                }
            }
        }
        ev.examined = examined;
        if stopped {
            // Abandoned operations get no response (RFC 4511 §4.11).
            self.search_opened(ev);
            return Ok(());
        }
        // Persistent search: stays open after the initial results.
        if let Some(ps) = &psearch
            && outcome == Outcome::Success
            && !self.muted
            && !self.gone()
        {
            let entry = open_entry(PersistMode::Psearch {
                change_types: ps.types,
                return_ecs: ps.return_ecs,
                ecn_oid: ps.ecn_oid.clone(),
            });
            self.persist.push(entry);
            self.search_opened(ev);
            return Ok(());
        }
        // Continuation references.
        let due = if p.referrals.with_first_page {
            offset == 0
        } else {
            next_offset.is_none()
        };
        if outcome == Outcome::Success
            && due
            && !manage
            && !self.operation.no_references
            && req.scope != 0
        {
            let ats: Vec<Option<String>> = p
                .referrals
                .continuations
                .iter()
                .map(|c| schema.normalize_dn(c.at.as_bytes()).ok())
                .collect();
            let scheme = if self.implicit_tls { "ldaps" } else { "ldap" };
            for (c, at) in p.referrals.continuations.iter().zip(&ats) {
                let Some(at) = at else {
                    continue;
                };
                let (_, parent) = dn::split_first(at);
                let include = match req.scope {
                    1 => parent == base_ndn,
                    _ => dn::is_under(parent, &base_ndn),
                };
                // What is below another reference of the scope is behind it.
                let behind = || {
                    ats.iter().flatten().any(|d| {
                        d != at
                            && d != &base_ndn
                            && dn::is_under(at, d)
                            && dn::is_under(d, &base_ndn)
                    })
                };
                if include && !behind() {
                    let suffix = match req.scope {
                        1 => p.referrals.one_level_suffix.as_str(),
                        _ => "",
                    };
                    let uris = c
                        .urls
                        .iter()
                        .map(|u| Octets::from(format!("{}{suffix}", u.replace("{scheme}", scheme))))
                        .collect();
                    self.send_msg(id, ProtocolOp::SearchResultReference(uris), None)
                        .await?;
                    ev.references += 1;
                }
            }
        }
        // Response controls.
        let mut resp: Vec<Control> = Vec::new();
        let paged_control = outcome != Outcome::SizeLimitExceeded
            || p.paging.as_ref().is_none_or(|pp| pp.control_on_size_limit);
        if let Some((_, _, oid)) = &paged
            && paged_control
        {
            let cookie = match next_offset {
                Some(off) => {
                    let cookie = match (entry_id_cookie, last_number, resumed.take()) {
                        (Some((len, le)), Some(n), _) => encode_number_cookie(n, len, le),
                        (_, _, Some(handle)) => handle,
                        _ => self.new_cookie(),
                    };
                    self.pages.push(PageState {
                        cookie: cookie.clone(),
                        signature: sig,
                        offset: off,
                        last_id: last_number,
                    });
                    let max = p.paging.as_ref().map_or(1, |pp| pp.max_concurrent as usize);
                    while self.pages.len() > max {
                        self.pages.remove(0);
                    }
                    ev.more_pages = true;
                    cookie
                }
                None => Vec::new(),
            };
            let report = p.paging.as_ref().is_some_and(|pp| {
                pp.report_total && !(pp.total_zero_on_last_page && next_offset.is_none())
            });
            let total = if report {
                let mut n = start as u64 + matched_total;
                if next_offset.is_some() {
                    n = if pre_evaluated {
                        cands.len() as u64
                    } else {
                        self.count_matches(
                            store,
                            view.as_ref(),
                            &cands,
                            &req.filter,
                            &mut evaluator,
                            subentries.as_ref(),
                        )
                        .await
                    };
                }
                i64::try_from(n).unwrap_or(i64::MAX)
            } else {
                0
            };
            resp.push(Control {
                oid: Octets::from(oid.as_str()),
                criticality: p.encoding.explicit_false_criticality.then_some(false),
                value: Some(Octets(encode_paged(total, &cookie))),
            });
        }
        if let Some(c) = sort_ctl {
            resp.push(c);
        }
        if let Some(c) = vlv_resp {
            resp.push(c);
        }
        resp.extend(declared);
        // Content synchronisation, full refresh.
        if let Some((sr, sp, _)) = &sync
            && outcome == Outcome::Success
        {
            let cookie_now = persist::render_cookie(&sp.cookie_template, current_seq);
            if sr.mode == 3 {
                self.send_msg(
                    id,
                    ProtocolOp::IntermediateResponse {
                        name: sp.info_name.as_deref().map(Octets::from),
                        value: Some(Octets(persist::sync_info_refresh_done(
                            &cookie_now,
                            sp.refresh_deletes,
                        ))),
                    },
                    None,
                )
                .await?;
                let entry = open_entry(PersistMode::Sync(sp.clone()));
                self.persist.push(entry);
                self.search_opened(ev);
                return Ok(());
            }
            resp.push(Control {
                oid: Octets::from(sp.done_oid.as_str()),
                criticality: None,
                value: Some(Octets(persist::sync_done(&cookie_now, sp.refresh_deletes))),
            });
        }
        let resp = (!resp.is_empty()).then_some(resp);
        // A description no attribute can have matches nothing, which some servers say.
        if outcome == Outcome::Success {
            let described = match held {
                Some(held) => held,
                None => description_fault(&req.filter),
            };
            tpl.situation = described.filter(|s| self.enforces(*s));
        }
        self.search_done(id, outcome, &tpl, ev, resp, t0, None)
            .await
    }

    async fn count_matches(
        &mut self,
        store: &dyn DirectoryStore,
        view: Option<&PrincipalView>,
        cands: &[Cand],
        filter: &Filter,
        ev: &mut Evaluator<'_>,
        subentries: Option<&(String, bool)>,
    ) -> u64 {
        let mut n = 0;
        let mut next_yield = ev.steps().saturating_add(YIELD_STEPS);
        let most = self.p.limits.max_examined_entries as usize;
        for (examined, c) in (1u64..).zip(cands.iter().take(most)) {
            if examined.is_multiple_of(YIELD_ENTRIES) || ev.steps() >= next_yield {
                next_yield = ev.steps().saturating_add(YIELD_STEPS);
                tokio::task::yield_now().await;
            }
            if let Some((e, eid)) = self.resolve(store, view, c)
                && !self.entry_hidden(&e, eid)
                && !subentry_skip(subentries, &e)
                && matches!(
                    ev.eval_giving_way(filter, EntryView { entry: &e, id: eid })
                        .await,
                    Ok(Tri::True)
                )
            {
                n += 1;
            }
        }
        n
    }

    pub(super) fn resolve<'s>(
        &self,
        store: &'s dyn DirectoryStore,
        view: Option<&'s PrincipalView>,
        c: &Cand,
    ) -> Option<(Cow<'s, Entry>, Option<EntryId>)> {
        match c {
            Cand::Store(id) => {
                let e = store.entry(*id)?;
                if let Some(v) = view {
                    match v.get(&e.ndn) {
                        Some(OverlayEntry::Deleted) => return None,
                        Some(OverlayEntry::Present(x)) => {
                            return Some((Cow::Borrowed(x), Some(*id)));
                        }
                        None => {}
                    }
                }
                Some((Cow::Borrowed(e), Some(*id)))
            }
            Cand::Added(ndn) => match view?.get(ndn)? {
                OverlayEntry::Present(e) => Some((Cow::Borrowed(e), None)),
                OverlayEntry::Deleted => None,
            },
        }
    }

    async fn root_dse(
        &mut self,
        id: i64,
        req: &SearchRequest,
        sel: &Selection,
        tpl: &Tpl,
        mut ev: SearchEvent,
        t0: Duration,
    ) -> Result<(), EndReason> {
        ev.root_dse = true;
        let p = Arc::clone(&self.p);
        if self.identity.class() == IdentityClass::Anonymous && !p.root_dse.anonymous_readable {
            let o = p.access.anonymous.denied;
            return self.search_done(id, o, tpl, ev, None, t0, None).await;
        }
        let h = Arc::clone(&self.h);
        let store = h.directory();
        let schema = store.schema();
        let now = self.env.now();
        // Build the root entry as stored data for filter evaluation.
        let mut values: Vec<Vec<(Vec<u8>, Option<String>)>> = Vec::new();
        let mut attrs = Vec::new();
        for a in &p.root_dse.attributes {
            let vals: Vec<(Vec<u8>, Option<String>)> = a
                .values
                .iter()
                .map(|v| (v.render(now), v.honeytoken().map(str::to_owned)))
                .collect();
            attrs.push(crate::store::Attribute {
                name: Arc::from(a.name.as_str()),
                key: Arc::from(schema.canonical(&a.name).as_str()),
                values: vals
                    .iter()
                    .map(|(v, t)| crate::store::Value {
                        bytes: v.clone().into_boxed_slice(),
                        token: t.as_deref().map(Into::into),
                    })
                    .collect(),
            });
            values.push(vals);
        }
        let entry = Entry {
            dn: "".into(),
            ndn: "".into(),
            attributes: attrs,
            token: None,
        };
        let none = |_: &str| false;
        let mut evaluator =
            Evaluator::new(store, &p.matching, &none, now, p.limits.max_filter_steps);
        // A domain controller's ping is answered over a stream as over a datagram (MS-ADTS
        // 6.3.3): a search naming the netlogon attribute gets the record, and no entry at all
        // when its filter is no ping the persona answers.
        let netlogon = p
            .cldap
            .as_ref()
            .and_then(|c| c.netlogon.as_ref())
            .filter(|n| sel.names(schema, &schema.canonical(&n.attribute)));
        let record = netlogon.and_then(|n| n.answer(&req.filter, store));
        let matched = match netlogon {
            Some(_) => record.is_some(),
            None => {
                p.root_dse.ignore_filter
                    || matches!(
                        evaluator
                            .eval_giving_way(
                                &req.filter,
                                EntryView {
                                    entry: &entry,
                                    id: None
                                }
                            )
                            .await,
                        Ok(Tri::True)
                    )
            }
        };
        if matched {
            let mut refs: Vec<AttrRef<'_>> = p
                .root_dse
                .attributes
                .iter()
                .enumerate()
                .map(|(i, a)| AttrRef {
                    name: Cow::Borrowed(a.name.as_str()),
                    key: schema.canonical(&a.name),
                    operational: a.on_request_only,
                    src: Src::Root(i),
                })
                .collect();
            if let (Some(n), Some(record)) = (netlogon, record) {
                refs.push(AttrRef {
                    name: Cow::Borrowed(n.attribute.as_str()),
                    key: schema.canonical(&n.attribute),
                    operational: true,
                    src: Src::Root(values.len()),
                });
                values.push(vec![(record, None)]);
            }
            let (msg, rev) = self.render(
                store,
                "",
                "",
                refs,
                None,
                None,
                sel,
                req.types_only && !p.search.ignore_types_only,
                &values,
            );
            for (tok, attr) in rev.tokens {
                ev.honeytokens.insert(tok.clone());
                self.emit(LdapEvent::HoneytokenRead {
                    message_id: id,
                    token: tok,
                    dn: String::new(),
                    attribute: attr,
                    via: "search".into(),
                });
            }
            self.send_msg(id, ProtocolOp::SearchResultEntry(msg), None)
                .await?;
            ev.abandoned = self.gone();
            if !ev.abandoned {
                ev.entries = 1;
                self.summary.entries_returned = self.summary.entries_returned.saturating_add(1);
            }
        }
        self.search_done(id, Outcome::Success, tpl, ev, None, t0, None)
            .await
    }
}
