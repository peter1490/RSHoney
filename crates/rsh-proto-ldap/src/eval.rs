//! Filter evaluation over directory entries, with RFC 4511 three-valued logic, per-syntax
//! matching from the schema, the persona's rules for unknown attributes and unsupported
//! matching rules, and a work budget so pathological filters cannot burn CPU.

use crate::dn;
use std::borrow::Cow;
use std::cell::Cell;
use std::collections::HashSet;
use std::time::SystemTime;

use serde::{Deserialize, Serialize};

use crate::filter::{Ava, Extensible, Filter, SubstringPart, Substrings};
use crate::overlay::{OverlayEntry, PrincipalView, Sight, ViewCache, constructed_in_view};
use crate::phonetic;
use crate::schema::{
    self, DescriptionKind, OBJECT_CLASS_KEY, RuleKind, Schema, Syntax, ValueForm, base_name,
};
use crate::store::{DirectoryStore, Entry, EntryId};

/// Three-valued filter result.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Tri {
    True,
    False,
    Undefined,
}

impl Tri {
    fn not(self) -> Tri {
        match self {
            Tri::True => Tri::False,
            Tri::False => Tri::True,
            Tri::Undefined => Tri::Undefined,
        }
    }
}

/// How an assertion on an attribute the schema does not know evaluates.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UnknownEval {
    Undefined,
    False,
    /// Compare under the schema's default syntax, as for a known attribute.
    #[default]
    Evaluate,
}

/// Attribute description options. The directory does not store them.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AttributeOptions {
    /// Ignored: the description names the attribute.
    #[default]
    Ignored,
    /// A description with options names no values (filters, compare, attribute lists).
    Distinct,
}

/// How `~=` compares.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApproxAlgorithm {
    /// As equality.
    #[default]
    Equality,
    /// On case-ignore and case-exact attributes, word by word by sound: every word of the
    /// assertion, reduced to a Metaphone code of four characters, is among the value's words
    /// in order (OpenLDAP). Other syntaxes compare as equality.
    MetaphoneWords,
}

/// Ambiguous name resolution: an assertion on `attribute` is one on each of `attributes`
/// (a prefix match, or an equality match for a value beginning `=`), and a value of two
/// words also a match of `first` and `last`, either way round.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AmbiguousName {
    /// The attribute standing for the names (`anr`).
    pub attribute: String,
    /// The naming attributes it is resolved against.
    pub attributes: Vec<String>,
    /// The given-name attribute.
    pub first: String,
    /// The surname attribute.
    pub last: String,
}

/// Matching behaviour as data. Persona section `matching`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MatchingPolicy {
    /// Assertions on attributes the schema does not list.
    pub unknown_attribute: UnknownEval,
    /// Extensible matches naming a rule the schema does not list.
    pub unsupported_rule: UnknownEval,
    /// Approximate matches: `evaluate` compares as equality.
    pub approx: UnknownEval,
    /// `(objectClass=*)` is true for every entry, even one without the attribute.
    pub objectclass_always_present: bool,
    /// Assertions on attributes hidden from the requester evaluate to Undefined (otherwise
    /// they are evaluated, which leaks their values).
    pub hidden_is_undefined: bool,
    /// Maximum hops for in-chain matches.
    pub max_chain_depth: u32,
    /// Maximum entries visited by one in-chain match.
    pub max_chain_nodes: u32,
    /// Equality assertions on objectClass naming a class the schema does not define (only
    /// where the schema defines classes). Undefined stays Undefined under NOT.
    #[serde(default)]
    pub unknown_object_class: UnknownEval,
    /// What an attribute description with options (`cn;lang-en`) names.
    #[serde(default)]
    pub attribute_options: AttributeOptions,
    /// With `attribute_options: distinct`, the tagging options the server knows, by prefix
    /// (`lang-`). A description with any other option (`;binary` on a type not transferred
    /// in binary included) is unrecognised: assertions on it are Undefined, compare answers
    /// undefinedAttributeType and it selects nothing. Absent: every option but `binary` and
    /// `range=` tags.
    #[serde(default)]
    pub known_options: Option<Vec<String>>,
    /// An empty assertion value on an attribute that is not of octet syntax is invalid, so
    /// Undefined, rather than compared.
    #[serde(default)]
    pub empty_assertion_undefined: bool,
    /// A compare's assertion (description and value) is judged before the entry is looked
    /// for, and the empty value is one of a DN and of an IA5 string.
    #[serde(default)]
    pub compare_assertion_first: bool,
    /// An operational attribute takes no attribute option: a filter item naming one with
    /// an option is undefined.
    #[serde(default)]
    pub options_undefined_on_operational: bool,
    /// What an evaluated approximate match compares (`approx: evaluate`).
    #[serde(default)]
    pub approx_algorithm: ApproxAlgorithm,
    /// Presence assertions on attributes the schema does not list: `evaluate` (the default)
    /// finds no such attribute, so False and True under NOT; `undefined` stays Undefined
    /// under NOT.
    #[serde(default)]
    pub unknown_present: UnknownEval,
    /// An attribute that stands for several names (`anr`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ambiguous_name: Option<AmbiguousName>,
    /// The `:dn:` flag of an extensible match is ignored: only the entry's attributes are
    /// matched.
    #[serde(default)]
    pub ignore_dn_attributes: bool,
    /// Attributes no filter matches, though they can be read (computed ones a directory
    /// keeps in its entries for reading only).
    #[serde(default)]
    pub unmatched_attributes: Vec<String>,
    /// How integer assertion values are read.
    #[serde(default)]
    pub integer_form: IntegerForm,
    /// An ordering assertion on a time whose value is not one compares as earlier than
    /// every time, instead of being Undefined.
    #[serde(default)]
    pub invalid_time_is_earliest: bool,
    /// A substring assertion one of whose pieces is made of spaces only matches nothing.
    #[serde(default)]
    pub blank_substrings_unmatched: bool,
    /// Substring assertions on DN-valued attributes match nothing.
    #[serde(default)]
    pub dn_substrings_unmatched: bool,
    /// A filter naming an attribute by its numeric OID matches nothing.
    #[serde(default)]
    pub numeric_descriptions_unmatched: bool,
    /// An extensible match naming a rule but no attribute matches nothing.
    #[serde(default)]
    pub unattributed_rule_unmatched: bool,
    /// The bit rules want numbers: an entry whose attribute, or an assertion whose value,
    /// is not one ends the search in the `bit_rule_value` diagnostic.
    #[serde(default)]
    pub bit_rule_needs_numbers: bool,
    /// What an assertion on a description whose option the server does not recognise
    /// evaluates to (`attribute_options: distinct`).
    #[serde(default = "undefined")]
    pub unrecognised_option: UnknownEval,
}

fn undefined() -> UnknownEval {
    UnknownEval::Undefined
}

/// How an integer assertion value is read.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IntegerForm {
    /// A decimal number, anything else being invalid.
    #[default]
    Decimal,
    /// As the C library's `strtoll` with base 0 reads it: `0x` hexadecimal, a leading `0`
    /// octal, what follows the digits ignored, no digits zero. A value from 2^31 to
    /// 2^32-1 also stands for the 32-bit integer with the same bits.
    CLiteral,
}

/// `v` as `strtoll(v, &end, 0)` reads it, and whether that read all of a non-empty `v`.
pub(crate) fn c_integer(v: &[u8]) -> (i64, bool) {
    let mut rest = v;
    while let [c, tail @ ..] = rest {
        if !(c.is_ascii_whitespace() || *c == 0x0b) {
            break;
        }
        rest = tail;
    }
    let negative = rest.first() == Some(&b'-');
    if matches!(rest.first(), Some(b'+' | b'-')) {
        rest = rest.get(1..).unwrap_or_default();
    }
    let hexadecimal = matches!(rest, [b'0', b'x' | b'X', d, ..] if d.is_ascii_hexdigit());
    let base: u32 = if hexadecimal {
        rest = rest.get(2..).unwrap_or_default();
        16
    } else if rest.first() == Some(&b'0') {
        8
    } else {
        10
    };
    let mut n: i64 = 0;
    let mut digits = 0usize;
    for c in rest {
        let Some(d) = char::from(*c).to_digit(base) else {
            break;
        };
        // Saturates, as `strtoll` does.
        n = n.saturating_mul(i64::from(base));
        n = if negative {
            n.saturating_sub(i64::from(d))
        } else {
            n.saturating_add(i64::from(d))
        };
        digits += 1;
    }
    (n, digits > 0 && digits == rest.len())
}

/// The 32-bit integer with the same bits as `n`, where `n` is from 2^31 to 2^32-1.
fn wrapped(n: i64) -> Option<i64> {
    let bits = u32::try_from(n).ok()?;
    (bits > i32::MAX as u32).then(|| i64::from(bits as i32))
}

/// The work budget ran out.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Exhausted;

/// Steps after which a long evaluation or scan lets other tasks run.
pub(crate) const YIELD_STEPS: u64 = 16_384;

/// Where the evaluation of one filter on one entry stands, so that it can stop between the
/// items of its `and`s and `or`s and go on later.
struct Walk<'f> {
    /// The open `and`, `or` and `not`, outermost first.
    open: Vec<Open<'f>>,
    /// The item to evaluate next.
    next: Option<&'f Filter>,
}

/// A composite item whose verdict is not known yet: its remaining items and the verdict
/// of those evaluated.
enum Open<'f> {
    And(std::slice::Iter<'f, Filter>, Tri),
    Or(std::slice::Iter<'f, Filter>, Tri),
    Not,
}

impl<'f> Walk<'f> {
    fn new(f: &'f Filter) -> Self {
        Self {
            open: Vec::new(),
            next: Some(f),
        }
    }

    /// Takes the verdict of the item just finished (`None`: a composite was opened and has
    /// none yet) up to the first open item with another item to try, which becomes the next
    /// one. Returns the verdict of the whole filter once nothing is open.
    fn ascend(&mut self, mut done: Option<Tri>) -> Option<Tri> {
        loop {
            let Some(top) = self.open.last_mut() else {
                return done;
            };
            let (rest, acc, decides) = match top {
                Open::And(rest, acc) => (rest, acc, Tri::False),
                Open::Or(rest, acc) => (rest, acc, Tri::True),
                Open::Not => {
                    done = done.map(Tri::not);
                    self.open.pop();
                    continue;
                }
            };
            match done.take() {
                Some(t) if t == decides => {
                    done = Some(t);
                    self.open.pop();
                    continue;
                }
                Some(Tri::Undefined) => *acc = Tri::Undefined,
                _ => {}
            }
            if let Some(item) = rest.next() {
                self.next = Some(item);
                return None;
            }
            done = Some(*acc);
            self.open.pop();
        }
    }
}

/// The work done for one request, against its step budget. Once over it, it stays over.
#[derive(Debug)]
pub(crate) struct Meter {
    used: Cell<u64>,
    max: u64,
}

impl Meter {
    pub(crate) fn new(max: u64) -> Self {
        Self {
            used: Cell::new(0),
            max,
        }
    }

    pub(crate) fn charge(&self, n: u64) -> Result<(), Exhausted> {
        let used = self.used.get().saturating_add(n);
        self.used.set(used);
        if used > self.max {
            Err(Exhausted)
        } else {
            Ok(())
        }
    }

    /// Charges the handling of one value: a step, and one more for every 256 bytes of it.
    pub(crate) fn value(&self, v: &[u8]) -> Result<(), Exhausted> {
        self.charge(1 + v.len() as u64 / 256)
    }

    pub(crate) fn used(&self) -> u64 {
        self.used.get()
    }
}

/// An entry as seen by the evaluator: a stored entry (with id, so constructed attributes
/// apply) or an overlay/root entry without one.
#[derive(Clone, Copy, Debug)]
pub struct EntryView<'a> {
    pub entry: &'a Entry,
    pub id: Option<EntryId>,
}

/// Predicate hiding a canonical key on a given entry.
type EntryHiddenFn<'a> = dyn Fn(&str, &Entry) -> bool + Sync + 'a;

/// Evaluation context.
pub struct Evaluator<'a> {
    pub store: &'a dyn DirectoryStore,
    pub policy: &'a MatchingPolicy,
    /// Canonical keys hidden from the requester.
    pub hidden: &'a (dyn Fn(&str) -> bool + Sync),
    /// Canonical keys hidden from the requester on a given entry (self-only attributes).
    pub entry_hidden: Option<&'a EntryHiddenFn<'a>>,
    /// Canonical keys a given entry does not have as far as the requester can tell: an
    /// assertion on them is false, not Undefined.
    pub entry_absent: Option<&'a EntryHiddenFn<'a>>,
    pub now: SystemTime,
    /// Canonical keys a presence assertion finds even where `entry_absent` withholds them.
    present_anyway: Vec<String>,
    /// Set once an entry has met a rule that cannot be applied to it.
    faulted: Cell<bool>,
    overlay: Option<&'a PrincipalView>,
    cache: ViewCache,
    meter: Meter,
}

impl<'a> Evaluator<'a> {
    pub fn new(
        store: &'a dyn DirectoryStore,
        policy: &'a MatchingPolicy,
        hidden: &'a (dyn Fn(&str) -> bool + Sync),
        now: SystemTime,
        max_steps: u64,
    ) -> Self {
        Self {
            store,
            policy,
            hidden,
            entry_hidden: None,
            entry_absent: None,
            present_anyway: Vec::new(),
            faulted: Cell::new(false),
            overlay: None,
            now,
            cache: ViewCache::default(),
            meter: Meter::new(max_steps),
        }
    }

    /// Matches as the principal with this write overlay sees the directory: constructed
    /// values follow its writes.
    pub fn with_overlay(mut self, view: Option<&'a PrincipalView>) -> Self {
        self.overlay = view;
        self.cache = ViewCache::default();
        self
    }

    /// Adds a per-entry hiding rule.
    pub fn with_entry_hidden(mut self, f: &'a (dyn Fn(&str, &Entry) -> bool + Sync)) -> Self {
        self.entry_hidden = Some(f);
        self
    }

    /// Adds a per-entry rule for attributes the requester is not told exist.
    pub fn with_entry_absent(mut self, f: &'a (dyn Fn(&str, &Entry) -> bool + Sync)) -> Self {
        self.entry_absent = Some(f);
        self
    }

    /// Attributes whose presence is found on an entry although their values are not.
    pub(crate) fn with_present_anyway(mut self, keys: Vec<String>) -> Self {
        self.present_anyway = keys;
        self
    }

    fn is_hidden(&self, key: &str, view: EntryView<'_>) -> bool {
        // Access rules are about types, their variants included.
        let key = key.split(';').next().unwrap_or_default();
        (self.hidden)(key) || self.entry_hidden.is_some_and(|f| f(key, view.entry))
    }

    /// Steps used so far.
    pub fn steps(&self) -> u64 {
        self.meter.used()
    }

    fn schema(&self) -> &Schema {
        self.store.schema()
    }

    fn step(&self, n: u64) -> Result<(), Exhausted> {
        self.meter.charge(n)
    }

    /// The values of constructed rule `rule` for an entry, as the requester's view has
    /// them, charged to this evaluation's budget (see [`Evaluator::within_budget`]).
    pub(crate) fn constructed(
        &self,
        entry: &Entry,
        id: Option<EntryId>,
        rule: usize,
    ) -> Vec<Vec<u8>> {
        constructed_in_view(
            &Sight {
                store: self.store,
                view: self.overlay,
                cache: &self.cache,
                meter: &self.meter,
                now: self.now,
            },
            entry,
            id,
            rule,
        )
    }

    /// Charges work done for this evaluation elsewhere.
    pub(crate) fn charge(&self, steps: u64) {
        // Over budget shows in `within_budget`.
        let _ = self.meter.charge(steps);
    }

    /// Whether an evaluation has met a value a bit rule cannot take
    /// (`bit_rule_needs_numbers`).
    pub fn faulted(&self) -> bool {
        self.faulted.get()
    }

    /// Whether the budget still holds. [`Evaluator::values`] returns less than everything
    /// once it does not.
    pub fn within_budget(&self) -> Result<(), Exhausted> {
        self.meter.charge(0)
    }

    fn unmatched(&self, key: &str) -> bool {
        let list = &self.policy.unmatched_attributes;
        !list.is_empty() && list.iter().any(|a| self.schema().canonical(a) == key)
    }

    /// All values of canonical `key` on `view`: stored values, then constructed ones.
    pub fn values<'v>(&self, view: EntryView<'v>, key: &str) -> Vec<Cow<'v, [u8]>> {
        let mut out: Vec<Cow<'v, [u8]>> = Vec::new();
        if self.entry_absent.is_some_and(|f| f(key, view.entry))
            || self.unmatched(key)
            || key.starts_with('\0')
        {
            return out;
        }
        if let Some(a) = view.entry.get(key) {
            out.extend(a.values.iter().map(|v| Cow::Borrowed(&*v.bytes)));
        }
        let schema = self.schema();
        // A description stands for the variants holding its options too.
        for a in view.entry.attributes.iter().filter(|a| a.key.contains(';')) {
            let _ = self.meter.charge(1 + a.key.len() as u64 / 64);
            if *a.key != *key && schema.names(key, &a.key) && !self.is_hidden(&a.key, view) {
                out.extend(a.values.iter().map(|v| Cow::Borrowed(&*v.bytes)));
            }
        }
        // A type stands for its subtypes too.
        let subtypes = schema.subtypes(key);
        if !subtypes.is_empty() {
            // Over budget shows in `within_budget`.
            let _ = self.meter.charge(subtypes.len() as u64);
            for sub in subtypes {
                if !self.is_hidden(sub, view)
                    && let Some(a) = view.entry.get(sub)
                {
                    out.extend(a.values.iter().map(|v| Cow::Borrowed(&*v.bytes)));
                }
            }
        }
        // An entry has the superclasses of its classes, listed or not.
        if key == OBJECT_CLASS_KEY && schema.has_object_classes() {
            let listed: Vec<&[u8]> = out.iter().map(|v| &**v).collect();
            let implied: Vec<Vec<u8>> = schema
                .implied_classes(&listed)
                .into_iter()
                .map(|c| c.as_bytes().to_vec())
                .collect();
            out.extend(implied.into_iter().map(Cow::Owned));
        }
        if view.id.is_some() || self.overlay.is_some() {
            for (ri, r) in self.store.constructed_rules().iter().enumerate() {
                if schema.canonical(r.attribute()) == key {
                    out.extend(
                        self.constructed(view.entry, view.id, ri)
                            .into_iter()
                            .map(Cow::Owned),
                    );
                }
            }
        }
        out
    }

    /// Evaluates `f` on `view` in one go. Where the filter is a client's and the caller can
    /// wait, the server uses `eval_giving_way`.
    pub fn eval(&self, f: &Filter, view: EntryView<'_>) -> Result<Tri, Exhausted> {
        let mut walk = Walk::new(f);
        loop {
            if let Some(t) = self.resume(&mut walk, view, u64::MAX)? {
                return Ok(t);
            }
        }
    }

    /// As [`Evaluator::eval`], letting other tasks run every [`YIELD_STEPS`] steps: a filter
    /// of many items on an entry of many values is seconds of work. (`&mut`: the evaluator
    /// is held across the wait, and can be moved between threads but not shared.)
    pub(crate) async fn eval_giving_way(
        &mut self,
        f: &Filter,
        view: EntryView<'_>,
    ) -> Result<Tri, Exhausted> {
        let mut walk = Walk::new(f);
        loop {
            let pause_at = self.meter.used().saturating_add(YIELD_STEPS);
            if let Some(t) = self.resume(&mut walk, view, pause_at)? {
                return Ok(t);
            }
            tokio::task::yield_now().await;
        }
    }

    /// Goes on with `walk` until the filter has its verdict, or until the steps used reach
    /// `pause_at` between two items (`None`: call again).
    fn resume(
        &self,
        walk: &mut Walk<'_>,
        view: EntryView<'_>,
        pause_at: u64,
    ) -> Result<Option<Tri>, Exhausted> {
        while let Some(f) = walk.next.take() {
            self.step(1 + named_octets(f) / 256)?;
            let done = match f {
                Filter::And(items) => {
                    walk.open.push(Open::And(items.iter(), Tri::True));
                    None
                }
                Filter::Or(items) => {
                    walk.open.push(Open::Or(items.iter(), Tri::False));
                    None
                }
                Filter::Not(i) => {
                    walk.open.push(Open::Not);
                    walk.next = Some(i);
                    continue;
                }
                _ => Some(self.item(f, view)?),
            };
            self.within_budget()?;
            if let Some(t) = walk.ascend(done) {
                return Ok(Some(t));
            }
            if self.meter.used() >= pause_at {
                return Ok(None);
            }
        }
        // Only a walk that has already given its verdict has nothing to go on with.
        Ok(Some(Tri::Undefined))
    }

    /// The verdict of one item that holds no other.
    fn item(&self, f: &Filter, view: EntryView<'_>) -> Result<Tri, Exhausted> {
        Ok(match f {
            // Composites are walked by `resume`.
            Filter::And(_) | Filter::Or(_) | Filter::Not(_) => Tri::Undefined,
            Filter::Equality(a) => self.equality(a, view)?,
            Filter::Approx(a) => match self.policy.approx {
                // A syntax that is no text has no approximate rule: equality stands in.
                UnknownEval::Evaluate if self.has_no_text(&a.attribute) => {
                    self.equality(a, view)?
                }
                UnknownEval::Evaluate => match self.policy.approx_algorithm {
                    ApproxAlgorithm::Equality => self.equality(a, view)?,
                    ApproxAlgorithm::MetaphoneWords => self.sounds_like(a, view)?,
                },
                UnknownEval::False => Tri::False,
                UnknownEval::Undefined => Tri::Undefined,
            },
            Filter::GreaterOrEqual(a) => self.ordering(a, view, true)?,
            Filter::LessOrEqual(a) => self.ordering(a, view, false)?,
            Filter::Present(a) => self.present(a, view),
            Filter::Substrings(s) => self.substrings(s, view)?,
            Filter::Extensible(e) => self.extensible(e, view)?,
            Filter::Unknown { .. } => Tri::Undefined,
        })
    }

    /// Charges one comparison against an entry's `values`: `each` steps per value, and one
    /// for every 256 bytes of them. Whoever handles the assertion charges that before.
    fn compared(&self, values: &[Cow<'_, [u8]>], each: u64) -> Result<(), Exhausted> {
        let bytes: u64 = values.iter().map(|v| v.len() as u64 / 256).sum();
        self.step(
            (values.len() as u64)
                .saturating_mul(each)
                .saturating_add(bytes),
        )
    }

    /// Resolves an attribute description to its key, or the early result when the
    /// attribute is hidden or unknown.
    /// Whether the values of the type `desc` names are no text (`value_form`).
    fn has_no_text(&self, desc: &[u8]) -> bool {
        self.schema()
            .attr(&String::from_utf8_lossy(desc))
            .and_then(|a| a.value_form)
            .is_some_and(|f| f != ValueForm::Ia5)
    }

    fn key_for(&self, desc: &[u8], view: EntryView<'_>) -> Result<String, Tri> {
        let text = String::from_utf8_lossy(desc);
        if self.numeric_unmatched(&text) {
            return Err(Tri::False);
        }
        let key = self.description_key(&text);
        if self.policy.hidden_is_undefined && self.is_hidden(&key, view) {
            return Err(Tri::Undefined);
        }
        if !self.names_an_attribute(&text) {
            match self.policy.unknown_attribute {
                UnknownEval::Undefined => return Err(Tri::Undefined),
                UnknownEval::False => return Err(Tri::False),
                UnknownEval::Evaluate => {}
            }
        }
        if let Some(t) = self.options_verdict(&text, view) {
            return Err(t);
        }
        Ok(key)
    }

    fn numeric_unmatched(&self, desc: &str) -> bool {
        self.policy.numeric_descriptions_unmatched && desc.starts_with(|c: char| c.is_ascii_digit())
    }

    /// Whether the schema lists `desc` or the directory constructs it.
    fn names_an_attribute(&self, desc: &str) -> bool {
        let schema = self.schema();
        schema.is_known(desc)
            || self
                .store
                .constructed_rules()
                .iter()
                .any(|r| schema.canonical(r.attribute()) == schema.canonical(desc))
    }

    /// The key `desc` is looked up by. Its options are the client's, so reading them is
    /// charged.
    fn description_key(&self, desc: &str) -> String {
        // Over budget shows in `within_budget`.
        let _ = self.meter.charge(desc.len() as u64 / 64);
        if self.policy.attribute_options == AttributeOptions::Distinct {
            self.schema().variant_key(desc)
        } else {
            self.schema().canonical(desc)
        }
    }

    /// What the options of `desc` make of an assertion on it, when they settle it: false
    /// for a tagged variant the entry does not hold, Undefined for a description the server
    /// does not recognise.
    fn options_verdict(&self, desc: &str, view: EntryView<'_>) -> Option<Tri> {
        if self.policy.attribute_options != AttributeOptions::Distinct {
            return None;
        }
        let variant = match &self.policy.known_options {
            None => schema::has_tagging_option(desc),
            Some(known) => match self.schema().description_kind(desc, known) {
                DescriptionKind::Attribute => false,
                DescriptionKind::Variant => true,
                DescriptionKind::Unrecognised => {
                    return Some(match self.policy.unrecognised_option {
                        UnknownEval::False => Tri::False,
                        _ => Tri::Undefined,
                    });
                }
            },
        };
        if !variant {
            return None;
        }
        let key = self.schema().variant_key(desc);
        // Some types take no options at all: the description is none.
        if self.policy.options_undefined_on_operational
            && self
                .schema()
                .is_operational(desc.split(';').next().unwrap_or_default())
        {
            return Some(Tri::Undefined);
        }
        // Each of the entry's attributes may be compared with the name, once per filter
        // item: over budget shows in `within_budget`.
        let mut compared = 0u64;
        let held = view.entry.attributes.iter().any(|a| {
            compared = compared.saturating_add(1);
            self.schema().names(&key, &a.key)
        });
        let _ = self.meter.charge(compared + desc.len() as u64 / 64);
        (!held).then_some(Tri::False)
    }

    fn present(&self, desc: &[u8], view: EntryView<'_>) -> Tri {
        let text = String::from_utf8_lossy(desc);
        if self.numeric_unmatched(&text) {
            return Tri::False;
        }
        if let Some(t) = self.options_verdict(&text, view) {
            return t;
        }
        let key = self.description_key(&text);
        if key == OBJECT_CLASS_KEY && self.policy.objectclass_always_present {
            return Tri::True;
        }
        if self.policy.unknown_present != UnknownEval::Evaluate && !self.names_an_attribute(&text) {
            return match self.policy.unknown_present {
                UnknownEval::False => Tri::False,
                _ => Tri::Undefined,
            };
        }
        if self.policy.hidden_is_undefined && self.is_hidden(&key, view) {
            return Tri::Undefined;
        }
        if self.present_anyway.contains(&key) && view.entry.get(&key).is_some() {
            return Tri::True;
        }
        let values = self.values(view, &key);
        // Listing them costs their number, though none is compared.
        self.charge(values.len() as u64 / 16);
        if values.is_empty() {
            Tri::False
        } else {
            Tri::True
        }
    }

    /// An approximate match by sound where the attribute holds text, else equality.
    fn sounds_like(&self, a: &Ava, view: EntryView<'_>) -> Result<Tri, Exhausted> {
        let key = match self.key_for(&a.attribute, view) {
            Ok(k) => k,
            Err(t) => return Ok(t),
        };
        let syntax = self.schema().syntax(&key);
        if key == OBJECT_CLASS_KEY
            || !matches!(syntax, Syntax::CaseIgnore | Syntax::CaseExact)
            || !self.schema().has_equality(&key)
        {
            return self.equality(a, view);
        }
        if self.policy.empty_assertion_undefined && a.value.is_empty() {
            return Ok(Tri::Undefined);
        }
        let values = self.values(view, &key);
        let words = a.value.iter().filter(|b| **b == b' ').count() as u64 + 1;
        self.compared(&values, words)?;
        // Once for all the values: reading the assertion costs its length.
        self.step(a.value.len() as u64 / 256)?;
        let wanted = phonetic::asserted(&a.value);
        for v in values {
            self.step(v.len() as u64 / 16)?;
            let codes: Vec<Vec<u8>> = phonetic::words(&v).collect();
            if phonetic::matches(&codes, &wanted) {
                return Ok(Tri::True);
            }
        }
        Ok(Tri::False)
    }

    fn equality(&self, a: &Ava, view: EntryView<'_>) -> Result<Tri, Exhausted> {
        let key = match self.key_for(&a.attribute, view) {
            Ok(k) => k,
            Err(t) => return Ok(t),
        };
        if !self.schema().has_equality(&key) {
            return Ok(Tri::Undefined);
        }
        if key == OBJECT_CLASS_KEY && self.schema().has_object_classes() {
            self.step(a.value.len() as u64 / 256)?;
        }
        if key == OBJECT_CLASS_KEY
            && self.schema().has_object_classes()
            && self.schema().class_key(&a.value).is_none()
        {
            match self.policy.unknown_object_class {
                UnknownEval::Undefined => return Ok(Tri::Undefined),
                UnknownEval::False => return Ok(Tri::False),
                UnknownEval::Evaluate => {}
            }
        }
        if self.schema().attr(&key).is_some_and(|a| a.subclasses_match) {
            return self.class_or_below(&key, &a.value, view);
        }
        let syntax = self.schema().syntax(&key);
        // An integer read as C reads it has a value when empty: zero.
        let read_as_zero =
            syntax == Syntax::Integer && self.policy.integer_form == IntegerForm::CLiteral;
        if self.policy.empty_assertion_undefined
            && a.value.is_empty()
            && syntax != Syntax::Octet
            && !read_as_zero
        {
            return Ok(Tri::Undefined);
        }
        self.match_syntax(syntax, &key, &a.value, view)
    }

    /// Equality on an attribute whose class values also answer for their superclasses.
    fn class_or_below(
        &self,
        key: &str,
        assertion: &[u8],
        view: EntryView<'_>,
    ) -> Result<Tri, Exhausted> {
        self.step(assertion.len() as u64 / 256)?;
        if self.schema().class_key(assertion).is_none() {
            return Ok(Tri::Undefined);
        }
        let values = self.values(view, key);
        self.compared(&values, 1)?;
        let found = values
            .iter()
            .any(|v| self.schema().is_class_or_below(v, assertion));
        Ok(if found { Tri::True } else { Tri::False })
    }

    fn match_syntax(
        &self,
        syntax: Syntax,
        key: &str,
        assertion: &[u8],
        view: EntryView<'_>,
    ) -> Result<Tri, Exhausted> {
        self.step(assertion.len() as u64 / 256)?;
        let mut also = None;
        let read = (syntax == Syntax::Integer && self.policy.integer_form == IntegerForm::CLiteral)
            .then(|| c_integer(assertion).0);
        let text = read.map(|n| {
            also = wrapped(n).map(|w| w.to_string().into_bytes());
            n.to_string().into_bytes()
        });
        let assertion = text.as_deref().unwrap_or(assertion);
        let Some(want) = self.schema().normalize_value_of(key, syntax, assertion) else {
            return Ok(Tri::Undefined);
        };
        if self.schema().attr(key).is_some_and(|a| a.presence_only) {
            return Ok(Tri::False);
        }
        let values = self.values(view, key);
        self.compared(&values, 1)?;
        let mut acc = Tri::False;
        for v in values {
            match self.schema().normalize_value_of(key, syntax, &v) {
                Some(n) if n == want || Some(&n) == also.as_ref() => return Ok(Tri::True),
                Some(_) => {}
                None => acc = Tri::Undefined,
            }
        }
        Ok(acc)
    }

    fn ordering(&self, a: &Ava, view: EntryView<'_>, ge: bool) -> Result<Tri, Exhausted> {
        // Without a rule the type alone makes the item undefined, whatever the entry has.
        if !self
            .schema()
            .has_ordering(&String::from_utf8_lossy(&a.attribute))
        {
            return Ok(Tri::Undefined);
        }
        let key = match self.key_for(&a.attribute, view) {
            Ok(k) => k,
            Err(t) => return Ok(t),
        };
        if !self.schema().has_ordering(&key) {
            return Ok(Tri::Undefined);
        }
        let syntax = self.schema().syntax(&key);
        self.order_values(syntax, &key, &a.value, view, ge)
    }

    fn order_values(
        &self,
        syntax: Syntax,
        key: &str,
        assertion: &[u8],
        view: EntryView<'_>,
        ge: bool,
    ) -> Result<Tri, Exhausted> {
        self.step(assertion.len() as u64 / 256)?;
        let read = (syntax == Syntax::Integer && self.policy.integer_form == IntegerForm::CLiteral)
            .then(|| {
                let n = c_integer(assertion).0;
                wrapped(n).unwrap_or(n).to_string().into_bytes()
            });
        let assertion = read.as_deref().unwrap_or(assertion);
        if !self.schema().well_formed(key, assertion) {
            return Ok(Tri::Undefined);
        }
        let want = match self.schema().normalize_syntax(syntax, assertion) {
            Some(want) => want,
            // Sorts before every time, which starts with a digit.
            None if syntax == Syntax::GeneralizedTime && self.policy.invalid_time_is_earliest => {
                Vec::new()
            }
            None => return Ok(Tri::Undefined),
        };
        let values = self.values(view, key);
        self.compared(&values, 1)?;
        let mut acc = Tri::False;
        for v in values {
            let Some(n) = self.schema().normalize_syntax(syntax, &v) else {
                acc = Tri::Undefined;
                continue;
            };
            match schema::compare_normalized(syntax, &n, &want) {
                Some(o) if (ge && o.is_ge()) || (!ge && o.is_le()) => return Ok(Tri::True),
                Some(_) => {}
                None => acc = Tri::Undefined,
            }
        }
        Ok(acc)
    }

    fn substrings(&self, s: &Substrings, view: EntryView<'_>) -> Result<Tri, Exhausted> {
        let key = match self.key_for(&s.attribute, view) {
            Ok(k) => k,
            Err(t) => return Ok(t),
        };
        if !self.schema().has_substrings(&key) {
            return Ok(Tri::Undefined);
        }
        let syntax = self.schema().syntax(&key);
        if self.policy.dn_substrings_unmatched && syntax == Syntax::Dn {
            return Ok(Tri::False);
        }
        let blank = |p: &SubstringPart| {
            let v = match p {
                SubstringPart::Initial(v) | SubstringPart::Any(v) | SubstringPart::Final(v) => v,
            };
            !v.is_empty() && v.iter().all(|b| *b == b' ')
        };
        if self.policy.blank_substrings_unmatched && s.parts.iter().any(blank) {
            return Ok(Tri::False);
        }
        // No substrings at all (tolerated by some servers) asserts nothing.
        if !schema::supports_substrings(syntax) || s.parts.is_empty() {
            return Ok(Tri::Undefined);
        }
        // Validate ordering: initial first, final last, at most one each.
        let n = s.parts.len();
        let mut initial = None;
        let mut any = Vec::new();
        let mut fin = None;
        for (i, p) in s.parts.iter().enumerate() {
            match p {
                SubstringPart::Initial(v) if i == 0 => initial = Some(v),
                SubstringPart::Final(v) if i + 1 == n => fin = Some(v),
                SubstringPart::Any(v) => any.push(v),
                _ => return Ok(Tri::Undefined),
            }
        }
        // Substring components are normalised like values but without trimming meaning
        // across boundaries; case folding is what matters for case-ignore syntaxes.
        let norm_part = |v: &[u8]| -> Option<Vec<u8>> {
            match syntax {
                Syntax::Dn => Some(v.to_ascii_lowercase()),
                _ => self.schema().normalize_syntax(syntax, v),
            }
        };
        let init = match initial.map(|v| norm_part(v)) {
            Some(None) => return Ok(Tri::Undefined),
            Some(Some(x)) => Some(x),
            None => None,
        };
        let fin = match fin.map(|v| norm_part(v)) {
            Some(None) => return Ok(Tri::Undefined),
            Some(Some(x)) => Some(x),
            None => None,
        };
        let mut anys = Vec::new();
        for a in any {
            match norm_part(a) {
                Some(x) => anys.push(x),
                None => return Ok(Tri::Undefined),
            }
        }
        let values = self.values(view, &key);
        self.compared(&values, anys.len() as u64 + 1)?;
        for v in values {
            let Some(nv) = self.schema().normalize_syntax(syntax, &v) else {
                continue;
            };
            let mut pos = 0usize;
            let mut end = nv.len();
            if let Some(i) = &init {
                if !nv.starts_with(i) {
                    continue;
                }
                pos = i.len();
            }
            if let Some(f) = &fin {
                if !nv.ends_with(f) || nv.len() < pos + f.len() {
                    continue;
                }
                end = nv.len() - f.len();
            }
            let mut ok = true;
            for a in &anys {
                let hay = nv.get(pos..end).unwrap_or_default();
                // A piece longer than what is left is not searched for: preparing the
                // search costs the piece's length, once per value.
                let at = (a.len() <= hay.len()).then(|| memchr::memmem::find(hay, a));
                match at.flatten() {
                    Some(at) => pos += at + a.len(),
                    None => {
                        ok = false;
                        break;
                    }
                }
            }
            if ok {
                return Ok(Tri::True);
            }
        }
        Ok(Tri::False)
    }

    fn extensible(&self, e: &Extensible, view: EntryView<'_>) -> Result<Tri, Exhausted> {
        let rule = match &e.rule {
            Some(r) => match self.schema().rule(&String::from_utf8_lossy(r)) {
                Some(k) => Some(k),
                None => {
                    return Ok(match self.policy.unsupported_rule {
                        UnknownEval::False => Tri::False,
                        _ => Tri::Undefined,
                    });
                }
            },
            None => None,
        };
        // The empty value is no string: the assertion is undefined whatever it is tried on.
        if self.policy.empty_assertion_undefined
            && e.value.is_empty()
            && matches!(
                rule,
                Some(RuleKind::Equality(Syntax::CaseIgnore | Syntax::CaseExact))
            )
        {
            return Ok(Tri::Undefined);
        }
        let mut acc = Tri::False;
        let mut merge = |t: Tri| -> bool {
            match t {
                Tri::True => return true,
                Tri::Undefined => acc = Tri::Undefined,
                Tri::False => {}
            }
            false
        };
        match &e.attribute {
            Some(desc) => {
                let key = match self.key_for(desc, view) {
                    Ok(k) => k,
                    Err(t) => return Ok(t),
                };
                let t = self.apply_rule(rule, &key, &e.value, view)?;
                if merge(t) {
                    return Ok(Tri::True);
                }
            }
            None if self.policy.unattributed_rule_unmatched => {}
            None => {
                // A string rule is not one of object identifiers, identifiers or change
                // numbers.
                let ia5 = e
                    .rule
                    .as_ref()
                    .and_then(|r| self.schema().rule_ia5(&String::from_utf8_lossy(r)));
                let dn_rule = matches!(
                    rule,
                    Some(
                        RuleKind::DnSubtree
                            | RuleKind::DnOneLevel
                            | RuleKind::DnSubordinate
                            | RuleKind::DnSuperior
                    )
                );
                let text_rule = matches!(
                    rule,
                    Some(RuleKind::Equality(Syntax::CaseIgnore | Syntax::CaseExact))
                );
                // Each item sorts through the entry's attributes.
                self.step(view.entry.attributes.len() as u64 / 4)?;
                let keys: Vec<String> = view
                    .entry
                    .attributes
                    .iter()
                    .map(|a| a.key.to_string())
                    .filter(|k| !self.is_hidden(k, view))
                    .filter(|k| !dn_rule || self.schema().syntax(k) == Syntax::Dn)
                    .filter(|k| {
                        ia5.is_none_or(|wanted| {
                            let form = self.schema().attr(k).and_then(|a| a.value_form);
                            (form == Some(ValueForm::Ia5)) == wanted
                        })
                    })
                    .filter(|k| {
                        !(text_rule
                            && (self.has_no_text(k.as_bytes())
                                || k == OBJECT_CLASS_KEY && self.schema().has_object_classes()))
                    })
                    .collect();
                for k in keys {
                    let t = self.apply_rule(rule, &k, &e.value, view)?;
                    if merge(t) {
                        return Ok(Tri::True);
                    }
                }
            }
        }
        if e.dn_attributes == Some(true)
            && !self.policy.ignore_dn_attributes
            && let Ok(dn) = self.schema().parse_dn(view.entry.dn.as_bytes())
        {
            let want_key = e
                .attribute
                .as_ref()
                .map(|a| self.schema().canonical(&String::from_utf8_lossy(a)));
            for rdn in &dn.rdns {
                for ava in rdn {
                    let k = self.schema().canonical(&ava.attr);
                    if want_key.as_ref().is_some_and(|w| *w != k) {
                        continue;
                    }
                    let syntax = match rule {
                        Some(RuleKind::Equality(s)) => s,
                        _ => self.schema().syntax(&k),
                    };
                    self.step(1 + (ava.value.len() as u64 + e.value.len() as u64) / 256)?;
                    if let (Some(a), Some(b)) = (
                        self.schema().normalize_syntax(syntax, &ava.value),
                        self.schema().normalize_syntax(syntax, &e.value),
                    ) && a == b
                    {
                        return Ok(Tri::True);
                    }
                }
            }
        }
        Ok(acc)
    }

    fn apply_rule(
        &self,
        rule: Option<RuleKind>,
        key: &str,
        assertion: &[u8],
        view: EntryView<'_>,
    ) -> Result<Tri, Exhausted> {
        match rule {
            None => {
                let syntax = self.schema().syntax(key);
                self.match_syntax(syntax, key, assertion, view)
            }
            Some(RuleKind::Equality(s)) => self.match_syntax(s, key, assertion, view),
            Some(RuleKind::Ordering(s)) => self.order_values(s, key, assertion, view, true),
            Some(RuleKind::BitAnd) | Some(RuleKind::BitOr) => {
                self.step(assertion.len() as u64 / 256)?;
                let strict = self.policy.bit_rule_needs_numbers;
                let read = |v: &[u8]| {
                    if strict {
                        let (n, whole) = c_integer(v);
                        whole.then_some(i128::from(n))
                    } else {
                        schema::parse_int(v)
                    }
                };
                let Some(want) = read(assertion) else {
                    if !strict {
                        return Ok(Tri::Undefined);
                    }
                    // Only an entry that has the attribute gets as far as the value.
                    if self.values(view, key).is_empty() {
                        return Ok(Tri::False);
                    }
                    self.faulted.set(true);
                    return Ok(Tri::Undefined);
                };
                let values = self.values(view, key);
                self.compared(&values, 1)?;
                let mut acc = Tri::False;
                for v in values {
                    let Some(n) = read(&v) else {
                        if strict {
                            self.faulted.set(true);
                        }
                        acc = Tri::Undefined;
                        continue;
                    };
                    let hit = if rule == Some(RuleKind::BitAnd) {
                        n & want == want
                    } else {
                        n & want != 0
                    };
                    if hit {
                        return Ok(Tri::True);
                    }
                }
                Ok(acc)
            }
            Some(RuleKind::InChain) => self.in_chain(key, assertion, view),
            Some(
                kind @ (RuleKind::DnSubtree
                | RuleKind::DnOneLevel
                | RuleKind::DnSubordinate
                | RuleKind::DnSuperior),
            ) => self.dn_scope(kind, key, assertion, view),
        }
    }

    /// A matching rule on where a DN value lies relative to the asserted one.
    fn dn_scope(
        &self,
        kind: RuleKind,
        key: &str,
        assertion: &[u8],
        view: EntryView<'_>,
    ) -> Result<Tri, Exhausted> {
        self.step(assertion.len() as u64 / 256)?;
        let normal = |v: &[u8]| {
            let n = self.schema().normalize_syntax(Syntax::Dn, v)?;
            String::from_utf8(n).ok()
        };
        let Some(want) = normal(assertion).filter(|_| self.schema().syntax(key) == Syntax::Dn)
        else {
            return Ok(Tri::Undefined);
        };
        let values = self.values(view, key);
        self.compared(&values, 1)?;
        let mut acc = Tri::False;
        for v in values {
            let Some(value) = normal(&v) else {
                acc = Tri::Undefined;
                continue;
            };
            let found = match kind {
                RuleKind::DnSubtree => dn::is_under(&value, &want),
                RuleKind::DnOneLevel => !value.is_empty() && dn::split_first(&value).1 == want,
                RuleKind::DnSubordinate => value != want && dn::is_under(&value, &want),
                _ => value != want && dn::is_under(&want, &value),
            };
            if found {
                return Ok(Tri::True);
            }
        }
        Ok(acc)
    }

    /// The entry `ndn` as the requester's view has it: added and modified entries as
    /// written, deleted ones gone.
    fn entry_in_view(&self, ndn: &str) -> Option<EntryView<'a>> {
        let id = self.store.lookup(ndn);
        let entry = match self.overlay.and_then(|v| v.get(ndn)) {
            Some(OverlayEntry::Deleted) => return None,
            Some(OverlayEntry::Present(e)) => e,
            None => self.store.entry(id?)?,
        };
        Some(EntryView { entry, id })
    }

    fn in_chain(&self, key: &str, assertion: &[u8], view: EntryView<'_>) -> Result<Tri, Exhausted> {
        let schema = self.schema();
        self.step(assertion.len() as u64 / 256)?;
        let Ok(target) = schema.normalize_dn(assertion) else {
            return Ok(Tri::Undefined);
        };
        let mut seen: HashSet<String> = HashSet::new();
        let own = self.values(view, key);
        // The values are copied before the first is looked at.
        self.compared(&own, 1)?;
        let mut frontier: Vec<Vec<u8>> = own.into_iter().map(Cow::into_owned).collect();
        let mut depth = 0u32;
        while !frontier.is_empty() && depth < self.policy.max_chain_depth.max(1) {
            let mut next = Vec::new();
            for v in frontier {
                self.step(1)?;
                let Ok(n) = schema.normalize_dn(&v) else {
                    continue;
                };
                if n == target {
                    return Ok(Tri::True);
                }
                if seen.len() >= self.policy.max_chain_nodes as usize || !seen.insert(n.clone()) {
                    continue;
                }
                if let Some(child) = self.entry_in_view(&n) {
                    next.extend(self.values(child, key).into_iter().map(Cow::into_owned));
                }
            }
            frontier = next;
            depth += 1;
        }
        Ok(Tri::False)
    }
}

/// The octets of the attribute descriptions, matching rule and substrings `f` itself holds:
/// they are handled again for every entry.
fn named_octets(f: &Filter) -> u64 {
    let n = match f {
        Filter::Equality(a)
        | Filter::Approx(a)
        | Filter::GreaterOrEqual(a)
        | Filter::LessOrEqual(a) => a.attribute.len(),
        Filter::Present(a) => a.len(),
        Filter::Substrings(s) => s.parts.iter().fold(s.attribute.len(), |n, p| match p {
            SubstringPart::Initial(v) | SubstringPart::Any(v) | SubstringPart::Final(v) => {
                n.saturating_add(v.len())
            }
        }),
        Filter::Extensible(e) => {
            let len = |o: &Option<crate::octets::Octets>| o.as_ref().map_or(0, |v| v.len());
            len(&e.rule).saturating_add(len(&e.attribute))
        }
        Filter::And(_) | Filter::Or(_) | Filter::Not(_) | Filter::Unknown { .. } => 0,
    };
    n as u64
}

/// Canonical key of an attribute description (options removed).
pub fn key_of(schema: &Schema, desc: &[u8]) -> String {
    schema.canonical(&base_name(&String::from_utf8_lossy(desc)))
}
