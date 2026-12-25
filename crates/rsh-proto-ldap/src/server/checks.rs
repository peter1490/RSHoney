//! `writes.checks`: refusals of a write for the attribute it writes or the form of a value,
//! as a directory service words them.

use std::borrow::Cow;
use std::collections::{HashMap, HashSet};

use crate::dn;
use crate::msg::PartialAttribute;
use crate::overlay::{OverlayEntry, PrincipalView};
use crate::persona::{ControlOp, ValueTest, WriteCheck};
use crate::schema::{Schema, Syntax, parse_int};
use crate::store::{DirectoryStore, Entry, IndexQuery};

use super::computed::AttributeValues;
use super::{Conn, lossy};

/// A change of a request: the modify operation (0 add, 1 delete, 2 replace; an add request
/// is all 0) and the attribute with its values.
pub(super) type RequestChange<'a> = (i64, &'a PartialAttribute);

/// What one of `writes.checks` found.
pub(super) struct Failed<'p> {
    pub check: &'p WriteCheck,
    /// The schema's name of the attribute, or the one sent.
    pub attribute: String,
    pub value: String,
    /// What the test found besides the value: the GUID of the entry a value names (text),
    /// the base of a subtree, a count, or a class name.
    pub other: String,
}

/// The request being checked.
pub(super) struct Checked<'a> {
    pub store: &'a dyn DirectoryStore,
    pub view: Option<&'a PrincipalView>,
    /// The entry written, as it is now (for an add, as it would be).
    pub entry: &'a Entry,
    pub operation: ControlOp,
}

/// What one request has worked out about itself and the values it is compared with, so that
/// each scan, replay and normalisation is done once however many changes and values the
/// request holds.
#[derive(Default)]
struct Seen {
    /// Per attribute of the request: whether a change deletes, and whether one does not.
    operations: Option<HashMap<String, (bool, bool)>>,
    /// The change of structural class the request's changes make, if any.
    structural: Option<Option<(String, String)>>,
    /// The attributes the request gives a value or names the entry by.
    supplied: Option<HashSet<String>>,
    /// The attributes the classes of the entry written allow, lower-cased.
    allowed: Option<HashSet<String>>,
    /// The classes of the entry written, lower-cased.
    classes: Option<HashSet<Vec<u8>>>,
    /// Per attribute: the number the first value of the entry written reads as.
    numbers: HashMap<String, Option<Option<i64>>>,
    /// Per membership and SID attribute: the last numbers of the SIDs of the entries named.
    rids: HashMap<(String, String), HashSet<u32>>,
    /// Per attribute: the normalised values the entry written holds.
    own: HashMap<String, HashSet<Option<Vec<u8>>>>,
    /// Per attribute: the normalised values of the other entries the writer added or
    /// changed, and of the stored ones they left alone (`None` there: the index answers).
    others: HashMap<String, Held>,
}

/// The values of one attribute other entries hold: those of the writer's own added and
/// changed entries, and of the stored ones (`None`: the store's index answers).
type Held = (HashSet<Vec<u8>>, Option<HashSet<Vec<u8>>>);

fn first_value<'e>(entry: &'e Entry, key: &str) -> Option<&'e [u8]> {
    let value = entry.get(key)?.values.first()?;
    Some(&*value.bytes)
}

impl Seen {
    /// `None` when `entry` holds no value of `key`, else the number the first one reads as.
    fn number(&mut self, entry: &Entry, key: &str) -> Option<Option<i64>> {
        if let Some(known) = self.numbers.get(key) {
            return *known;
        }
        let read = first_value(entry, key).map(database_int);
        self.numbers.insert(key.to_owned(), read);
        read
    }
}

/// Where the DN starts in a `B:<count>:<hex>:<DN>` value.
fn dn_binary(v: &[u8]) -> Option<&[u8]> {
    let mut parts = v.splitn(4, |b| *b == b':');
    let (tag, count, hex, dn) = (parts.next()?, parts.next()?, parts.next()?, parts.next()?);
    let count = usize::try_from(parse_int(count)?).ok()?;
    (tag == b"B" && hex.len() == count && hex.iter().all(u8::is_ascii_hexdigit)).then_some(dn)
}

fn is_dn(schema: &Schema, v: &[u8]) -> bool {
    schema.parse_dn(v).is_ok_and(|d| !d.rdns.is_empty())
}

/// The UTF-16LE characters between the quotes of a password value (`unicodePwd`).
fn quoted_length(v: &[u8]) -> Option<usize> {
    let quote = [b'"', 0];
    let inner = v.strip_prefix(&quote)?.strip_suffix(&quote)?;
    (inner.len() % 2 == 0).then_some(inner.len() / 2)
}

/// An integer as the server's database reads one: blanks and a sign may come first, nothing
/// may come after the digits, and it fits 64 bits.
pub(super) fn database_int(v: &[u8]) -> Option<i64> {
    let text = std::str::from_utf8(v).ok()?;
    let text = text.trim_start_matches([' ', '\t', '\n', '\r', '\x0b', '\x0c']);
    (text.len() <= 40).then(|| text.parse().ok())?
}

/// A flags value: a number of 32 bits. The server reads anything else as none.
fn flags(v: &[u8]) -> Option<i64> {
    database_int(v).filter(|n| i32::try_from(*n).is_ok())
}

/// Whether `v` is a time of the form `YYYYMMDDHHMMSS.fZ` or `YYMMDDHHMMSSZ`.
fn is_time(v: &[u8]) -> bool {
    let Some(body) = v.strip_suffix(b"Z") else {
        return false;
    };
    let digits = |d: &[u8]| !d.is_empty() && d.iter().all(u8::is_ascii_digit);
    match body.iter().position(|b| *b == b'.') {
        Some(at) => {
            let (date, fraction) = body.split_at(at);
            date.len() == 14 && digits(date) && fraction.get(1..).is_some_and(digits)
        }
        None => body.len() == 12 && digits(body),
    }
}

/// Whether a value and one of a rule's are the same number, or the same text but for case.
fn same_listed(value: &[u8], listed: &[String]) -> bool {
    same_as_listed(database_int(value), value, listed)
}

/// [`same_listed`] for a value already read as a `number`.
fn same_as_listed(number: Option<i64>, value: &[u8], listed: &[String]) -> bool {
    listed.iter().any(|x| {
        number.is_some_and(|n| database_int(x.as_bytes()) == Some(n))
            || value.eq_ignore_ascii_case(x.as_bytes())
    })
}

/// The kinds of character a password holds: upper case, lower case, digits, others.
fn character_kinds(v: &[u8]) -> Option<usize> {
    let quote = [b'"', 0];
    let inner = v.strip_prefix(&quote)?.strip_suffix(&quote)?;
    let units = inner
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]));
    let mut seen = [false; 4];
    for c in char::decode_utf16(units).map(|c| c.unwrap_or('\u{fffd}')) {
        let kind = if c.is_uppercase() {
            0
        } else if c.is_lowercase() {
            1
        } else if c.is_numeric() {
            2
        } else {
            3
        };
        seen[kind] = true;
    }
    Some(seen.iter().filter(|s| **s).count())
}

/// The last number of a binary SID.
fn last_rid(sid: &[u8]) -> Option<u32> {
    let tail = sid.len().checked_sub(4).and_then(|at| sid.get(at..))?;
    (sid.len() >= 12).then(|| tail.try_into().ok().map(u32::from_le_bytes))?
}

/// A GUID's 16 bytes as text (the first three groups are little-endian).
pub(super) fn guid_text(b: &[u8]) -> String {
    let Ok(b) = <[u8; 16]>::try_from(b) else {
        return String::new();
    };
    let [a0, a1, a2, a3, b0, b1, c0, c1, rest @ ..] = b;
    let [d0, d1, e @ ..] = rest;
    format!(
        "{}-{}-{}-{}-{}",
        hex::encode([a3, a2, a1, a0]),
        hex::encode([b1, b0]),
        hex::encode([c1, c0]),
        hex::encode([d0, d1]),
        hex::encode(e)
    )
}

impl Conn {
    /// The first of `writes.checks` (those judged before the access rules, or the others)
    /// that a change of the request fails.
    pub(super) fn check_writes(
        &self,
        on: &Checked<'_>,
        changes: &[RequestChange<'_>],
        before_access: bool,
    ) -> Option<Failed<'_>> {
        let p = &self.p;
        let schema = on.store.schema();
        let mut seen = Seen::default();
        for (op, attribute) in changes {
            let name = lossy(&attribute.name);
            let key = schema.canonical(&name);
            // What the schema partition says of the attribute, looked up once per change.
            let definition = self
                .class_table()
                .values(key.split(';').next().unwrap_or_default());
            for check in &p.writes.checks {
                if check.before_access != before_access
                    || !(check.operations.is_empty() || check.operations.contains(&on.operation))
                {
                    continue;
                }
                let listed = check.attributes.iter().any(|a| schema.canonical(a) == key);
                // Without a list, the DN form is that of the schema, and a test about the
                // schema itself is about every attribute.
                let applies = if check.attributes.is_empty() {
                    match check.test {
                        ValueTest::NotDn => schema.syntax(&key) == Syntax::Dn,
                        ValueTest::NoSuchEntry => schema.syntax(&key) == Syntax::Dn,
                        ValueTest::Undefined
                        | ValueTest::NotInClass
                        | ValueTest::Empty
                        | ValueTest::BadSyntax { .. }
                        | ValueTest::OutsideSchemaRange
                        | ValueTest::EntryUnder { .. } => true,
                        _ => false,
                    }
                } else {
                    listed
                };
                if !applies {
                    continue;
                }
                let found = |value: &[u8], other: String| Failed {
                    check,
                    attribute: schema
                        .attr(&name)
                        .map_or_else(|| name.clone(), |d| d.name.clone()),
                    value: lossy(value),
                    other,
                };
                match &check.test {
                    ValueTest::Always => return Some(found(b"", String::new())),
                    ValueTest::Undefined => {
                        if !schema.is_known(&name) {
                            return Some(found(b"", String::new()));
                        }
                    }
                    ValueTest::NotInClass => {
                        if *op != 1
                            && schema.is_known(&name)
                            && !self.class_allows(on.entry, &mut seen, &name)
                        {
                            return Some(found(b"", String::new()));
                        }
                    }
                    ValueTest::Deleted => {
                        if *op == 1 || (*op == 2 && attribute.values.is_empty()) {
                            return Some(found(b"", String::new()));
                        }
                    }
                    ValueTest::AddWithoutDelete => {
                        if *op == 0 && !Self::operations(schema, &mut seen, changes, &key).0 {
                            return Some(found(b"", String::new()));
                        }
                    }
                    ValueTest::DeleteWithoutAdd => {
                        if *op == 1 && !Self::operations(schema, &mut seen, changes, &key).1 {
                            return Some(found(b"", String::new()));
                        }
                    }
                    ValueTest::EntryUnder { base } => {
                        if let Ok(base_ndn) = schema.normalize_dn(base.as_bytes())
                            && dn::is_under(&on.entry.ndn, &base_ndn)
                        {
                            return Some(found(b"", base.clone()));
                        }
                    }
                    ValueTest::StructuralChange => {
                        let changed = seen
                            .structural
                            .get_or_insert_with(|| self.structural_change(on, changes));
                        if let Some((value, other)) = changed {
                            return Some(found(value.as_bytes(), other.clone()));
                        }
                    }
                    ValueTest::NoStructuralClass
                    | ValueTest::UnrelatedClasses
                    | ValueTest::MissingMandatory { .. } => {
                        if let Some((value, other)) =
                            self.classes_fail(on, &mut seen, &check.test, attribute, changes)
                        {
                            let mut failed = found(value.as_bytes(), other);
                            if matches!(check.test, ValueTest::MissingMandatory { .. }) {
                                failed.attribute.clone_from(&failed.value);
                            }
                            return Some(failed);
                        }
                    }
                    ValueTest::AlreadyPresent | ValueTest::NotPresent => {
                        let adding = check.test == ValueTest::AlreadyPresent;
                        if *op != i64::from(!adding) {
                            continue;
                        }
                        let held = seen.own.entry(key.clone()).or_insert_with(|| {
                            on.entry.get(&key).map_or_else(HashSet::new, |a| {
                                a.values
                                    .iter()
                                    .map(|x| schema.normalize(&key, &x.bytes))
                                    .collect()
                            })
                        });
                        for v in &attribute.values {
                            let has = held.contains(&schema.normalize(&key, &v.0));
                            if has == adding {
                                return Some(found(&v.0, self.guid_of(on, &v.0)));
                            }
                        }
                    }
                    test => {
                        // The other tests are about the values a change writes.
                        if *op == 1 {
                            continue;
                        }
                        for v in &attribute.values {
                            if let Some((value, other)) =
                                self.value_fails(on, &mut seen, &key, definition, test, &v.0)
                            {
                                return Some(found(&value, other));
                            }
                        }
                    }
                }
            }
        }
        None
    }

    /// The first of `writes.checks` that the names of a request fail: an RDN of more than
    /// one value (`name`: the DN added, or the new RDN of a rename), or a delete or rename
    /// of an entry (`ndn`) below a protected one.
    pub(super) fn check_names(
        &self,
        schema: &Schema,
        operation: ControlOp,
        name: &[u8],
        ndn: &str,
        before_access: bool,
    ) -> Option<Failed<'_>> {
        for check in &self.p.writes.checks {
            if check.before_access != before_access || !check.operations.contains(&operation) {
                continue;
            }
            let other = match &check.test {
                ValueTest::MultiValuedRdn => schema
                    .parse_dn(name)
                    .ok()
                    .and_then(|d| d.rdns.first().map(|r| r.len() > 1))
                    .unwrap_or_default()
                    .then(String::new),
                // Adds and modifies are judged with their attributes (`check_writes`).
                ValueTest::EntryUnder { base }
                    if matches!(operation, ControlOp::Delete | ControlOp::Rename) =>
                {
                    schema
                        .normalize_dn(base.as_bytes())
                        .is_ok_and(|b| dn::is_under(ndn, &b))
                        .then(|| base.clone())
                }
                _ => None,
            };
            if let Some(other) = other {
                return Some(Failed {
                    check,
                    attribute: String::new(),
                    value: String::new(),
                    other,
                });
            }
        }
        None
    }

    /// The structural class of an entry with these classes: the one with the longest chain
    /// of superclasses, the first of equals.
    fn deepest<'n>(&'n self, names: &[String]) -> Option<&'n str> {
        let table = self.class_table();
        let mut winner: Option<(&str, usize)> = None;
        for c in table.structural(names.iter().map(String::as_str)) {
            let depth = table.superclasses(c).len();
            if winner.is_none_or(|(_, d)| depth > d) {
                winner = Some((c, depth));
            }
        }
        winner.map(|(c, _)| c)
    }

    /// Whether the request deletes values of `key`, and whether it also does anything else
    /// with it.
    fn operations(
        schema: &Schema,
        seen: &mut Seen,
        changes: &[RequestChange<'_>],
        key: &str,
    ) -> (bool, bool) {
        let all = seen.operations.get_or_insert_with(|| {
            let mut all: HashMap<String, (bool, bool)> = HashMap::new();
            for (op, attribute) in changes {
                let of = all
                    .entry(schema.canonical(&lossy(&attribute.name)))
                    .or_default();
                of.0 |= *op == 1;
                of.1 |= *op != 1;
            }
            all
        });
        all.get(key).copied().unwrap_or_default()
    }

    /// The classes before and after a modify, when the structural one differs: the new one
    /// and the old one.
    fn structural_change(
        &self,
        on: &Checked<'_>,
        changes: &[RequestChange<'_>],
    ) -> Option<(String, String)> {
        let schema = on.store.schema();
        let before: Vec<String> = on
            .entry
            .get(crate::schema::OBJECT_CLASS_KEY)
            .map(|a| a.values.iter().map(|v| lossy(&v.bytes)).collect())
            .unwrap_or_default();
        // The classes in the order they were gathered, a deleted one left empty, and where
        // each name stands: a delete costs what it names, not what was gathered.
        let mut after: Vec<Option<String>> = Vec::new();
        let mut places: HashMap<String, Vec<usize>> = HashMap::new();
        let gather =
            |after: &mut Vec<Option<String>>, places: &mut HashMap<_, Vec<_>>, c: String| {
                places
                    .entry(c.to_ascii_lowercase())
                    .or_default()
                    .push(after.len());
                after.push(Some(c));
            };
        for c in &before {
            gather(&mut after, &mut places, c.clone());
        }
        for (op, attribute) in changes {
            if schema.canonical(&lossy(&attribute.name)) != crate::schema::OBJECT_CLASS_KEY {
                continue;
            }
            let values = attribute.values.iter().map(|v| lossy(&v.0));
            if *op == 2 || (*op == 1 && attribute.values.is_empty()) {
                after.clear();
                places.clear();
            }
            match op {
                0 | 2 => values.for_each(|c| gather(&mut after, &mut places, c)),
                1 => {
                    for c in values {
                        for at in places.remove(&c.to_ascii_lowercase()).unwrap_or_default() {
                            if let Some(place) = after.get_mut(at) {
                                *place = None;
                            }
                        }
                    }
                }
                _ => {}
            }
        }
        let after: Vec<String> = after.into_iter().flatten().collect();
        let (old, new) = (self.deepest(&before)?, self.deepest(&after)?);
        (!old.eq_ignore_ascii_case(new)).then(|| (new.to_owned(), old.to_owned()))
    }

    /// What a test of the object classes an add lists finds: the value and `{other}` of its
    /// message.
    fn classes_fail(
        &self,
        on: &Checked<'_>,
        seen: &mut Seen,
        test: &ValueTest,
        attribute: &PartialAttribute,
        changes: &[RequestChange<'_>],
    ) -> Option<(String, String)> {
        let schema = on.store.schema();
        let table = self.class_table();
        let named: Vec<String> = attribute.values.iter().map(|v| lossy(&v.0)).collect();
        // A class the schema does not list is another test's.
        if named.iter().any(|c| !table.knows(c)) {
            return None;
        }
        let structural = table.structural(named.iter().map(String::as_str));
        match test {
            ValueTest::NoStructuralClass => structural
                .is_empty()
                .then(|| (String::new(), String::new())),
            ValueTest::UnrelatedClasses => {
                let winner = self.deepest(&named)?;
                structural
                    .iter()
                    .find(|c| !table.is_superclass(c, winner))
                    .map(|c| ((*c).to_owned(), winner.to_owned()))
            }
            ValueTest::MissingMandatory { supplied } => {
                let present = seen.supplied.get_or_insert_with(|| {
                    let mut present: HashSet<String> = changes
                        .iter()
                        .filter(|(_, a)| !a.values.is_empty())
                        .map(|(_, a)| schema.canonical(&lossy(&a.name)))
                        .collect();
                    if let Ok(parsed) = schema.parse_dn(on.entry.dn.as_bytes())
                        && let Some(first) = parsed.rdns.first()
                    {
                        present.extend(first.iter().map(|a| schema.canonical(&a.attr)));
                    }
                    present
                });
                let supplied: HashSet<String> =
                    supplied.iter().map(|a| schema.canonical(a)).collect();
                table
                    .required(&named)
                    .into_iter()
                    .find(|a| {
                        let key = schema.canonical(a);
                        !present.contains(&key) && !supplied.contains(&key)
                    })
                    .map(|a| (a.to_owned(), String::new()))
            }
            _ => None,
        }
    }

    /// Whether a written value fails `test`: the value and `{other}` of the message.
    fn value_fails(
        &self,
        on: &Checked<'_>,
        seen: &mut Seen,
        key: &str,
        definition: Option<AttributeValues>,
        test: &ValueTest,
        v: &[u8],
    ) -> Option<(Vec<u8>, String)> {
        let schema = on.store.schema();
        let mut shown = v.to_vec();
        let mut other = String::new();
        let fails = match test {
            ValueTest::NotDn => !is_dn(schema, v),
            ValueTest::NotDnBinary => !dn_binary(v).is_some_and(|d| is_dn(schema, d)),
            ValueTest::NotInteger => parse_int(v).is_none(),
            ValueTest::LengthOutside { min, max } => {
                let n = String::from_utf8_lossy(v).chars().count();
                n < *min || n > *max
            }
            ValueTest::NotQuotedUtf16 => quoted_length(v).is_none(),
            ValueTest::QuotedShorterThan { min } => quoted_length(v).is_some_and(|n| n < *min),
            ValueTest::TooSimple { categories } => {
                character_kinds(v).is_some_and(|n| n < *categories)
            }
            ValueTest::NoSuchEntry => schema
                .normalize_dn(v)
                .is_ok_and(|ndn| Self::lookup_view(on.store, on.view, &ndn).is_none()),
            ValueTest::InUse => Self::value_in_use(on, seen, key, v),
            ValueTest::UnknownClass => !self.class_table().knows(&lossy(v)),
            ValueTest::Empty => v.is_empty(),
            ValueTest::BadSyntax { except } => {
                !except.iter().any(|a| schema.canonical(a) == key)
                    && definition.is_some_and(|d| match d.syntax {
                        1 => !matches!(v, b"TRUE" | b"FALSE"),
                        2 | 10 | 65 => database_int(v).is_none(),
                        23 | 24 => !is_time(v),
                        _ => false,
                    })
            }
            ValueTest::NumberUnread {
                unless_held,
                unless_set,
            } => {
                flags(v).is_none()
                    && seen
                        .number(on.entry, key)
                        .is_none_or(|n| n != Some(*unless_held))
                    && seen
                        .number(on.entry, &schema.canonical(unless_set))
                        .is_none_or(|n| n == Some(0))
            }
            ValueTest::OutsideSchemaRange => definition.is_some_and(|d| {
                let size = match d.syntax {
                    // A number of the 32-bit syntaxes is cut to 32 bits as it is stored.
                    2 | 10 => database_int(v).map(|n| i128::from(n as i32)),
                    65 => database_int(v).map(i128::from),
                    // Strings are measured in characters.
                    18 | 19 | 20 | 22 | 64 => {
                        i128::try_from(String::from_utf8_lossy(v).chars().count()).ok()
                    }
                    4 | 66 => i128::try_from(v.len()).ok(),
                    _ => None,
                };
                size.is_some_and(|n| {
                    d.lower.is_some_and(|l| n < l) || d.upper.is_some_and(|u| n > u)
                })
            }),
            ValueTest::OneOf { values } => same_listed(v, values),
            ValueTest::NotOneOf { values } => !same_listed(v, values),
            ValueTest::Transition { from, to } => {
                same_listed(v, to)
                    && seen.number(on.entry, key).is_some_and(|n| {
                        first_value(on.entry, key).is_some_and(|h| same_as_listed(n, h, from))
                    })
            }
            ValueTest::FlagsSet { bits, without } => {
                flags(v).is_some_and(|n| n & bits != 0 && n & without == 0)
            }
            ValueTest::FlagsWithoutClass { bits, class } => {
                flags(v).is_some_and(|n| n & bits != 0)
                    && !seen
                        .classes
                        .get_or_insert_with(|| {
                            on.entry.get(crate::schema::OBJECT_CLASS_KEY).map_or_else(
                                HashSet::new,
                                |a| {
                                    a.values
                                        .iter()
                                        .map(|c| c.bytes.to_ascii_lowercase())
                                        .collect()
                                },
                            )
                        })
                        .contains(&class.as_bytes().to_ascii_lowercase())
            }
            ValueTest::ForbiddenCharacters { characters } => {
                let text = String::from_utf8_lossy(v);
                match text.chars().find(|c| characters.contains(*c)) {
                    Some(c) => {
                        shown = c.to_string().into_bytes();
                        true
                    }
                    None => false,
                }
            }
            ValueTest::EndsWith { suffix } => v.ends_with(suffix.as_bytes()),
            ValueTest::ComponentsOutside {
                separator,
                min,
                max,
                cap,
            } => {
                let n = String::from_utf8_lossy(v)
                    .split(*separator)
                    .take(*cap)
                    .count();
                other = n.to_string();
                n < *min || n > *max
            }
            ValueTest::NotGroupRid { membership, sid } => {
                let number = database_int(v);
                seen.number(on.entry, key).is_none_or(|n| n != number)
                    && !number
                        .and_then(|n| u32::try_from(n).ok())
                        .is_some_and(|rid| {
                            seen.rids
                                .entry((membership.clone(), sid.clone()))
                                .or_insert_with(|| self.group_rids(on, membership, sid))
                                .contains(&rid)
                        })
            }
            // Judged with the change, or with the names of the request.
            ValueTest::Always
            | ValueTest::Undefined
            | ValueTest::NotInClass
            | ValueTest::Deleted
            | ValueTest::AlreadyPresent
            | ValueTest::NotPresent
            | ValueTest::AddWithoutDelete
            | ValueTest::DeleteWithoutAdd
            | ValueTest::StructuralChange
            | ValueTest::NoStructuralClass
            | ValueTest::UnrelatedClasses
            | ValueTest::MissingMandatory { .. }
            | ValueTest::EntryUnder { .. }
            | ValueTest::MultiValuedRdn => false,
        };
        fails.then_some((shown, other))
    }

    /// The last numbers of the `sid`s of the entries that `membership` of the entry written
    /// names.
    fn group_rids(&self, on: &Checked<'_>, membership: &str, sid: &str) -> HashSet<u32> {
        let schema = on.store.schema();
        let sid = schema.canonical(sid);
        let groups = on.entry.get(&schema.canonical(membership));
        groups
            .into_iter()
            .flat_map(|g| &g.values)
            .filter_map(|g| {
                let ndn = schema.normalize_dn(&g.bytes).ok()?;
                let (e, _) = Self::lookup_view(on.store, on.view, &ndn)?;
                last_rid(&e.get(&sid)?.values.first()?.bytes)
            })
            .collect()
    }

    /// Whether another entry holds `v` in `key`.
    fn value_in_use(on: &Checked<'_>, seen: &mut Seen, key: &str, v: &[u8]) -> bool {
        let schema = on.store.schema();
        let Some(wanted) = schema.normalize(key, v) else {
            return false;
        };
        // An entry the principal has since written or deleted no longer counts as stored.
        let other = |e: &Entry| *e.ndn != *on.entry.ndn;
        let shadowed = |e: &Entry| on.view.is_some_and(|w| w.entries.contains_key(&*e.ndn));
        let values = |e: &Entry, into: &mut HashSet<Vec<u8>>| {
            if let Some(a) = e.get(key) {
                into.extend(
                    a.values
                        .iter()
                        .filter_map(|x| schema.normalize(key, &x.bytes)),
                );
            }
        };
        let gather = || {
            let mut written = HashSet::new();
            for state in on.view.iter().flat_map(|w| w.entries.values()) {
                if let OverlayEntry::Present(e) = state
                    && other(e)
                {
                    values(e, &mut written);
                }
            }
            // Without an index every stored entry is read, once for the request.
            let indexed = on.store.index_lookup(key, IndexQuery::Equal(&[])).is_some();
            let stored = (!indexed).then(|| {
                let mut ids = Vec::new();
                for nc in on.store.naming_contexts() {
                    if let Some(root) = on.store.lookup(nc) {
                        on.store.subtree(root, &mut ids);
                    }
                }
                let mut stored = HashSet::new();
                for e in ids.into_iter().filter_map(|i| on.store.entry(i)) {
                    if other(e) && !shadowed(e) {
                        values(e, &mut stored);
                    }
                }
                stored
            });
            (written, stored)
        };
        if !seen.others.contains_key(key) {
            let held = gather();
            seen.others.insert(key.to_owned(), held);
        }
        let Some((written, stored)) = seen.others.get(key) else {
            return false;
        };
        if written.contains(&wanted) {
            return true;
        }
        match stored {
            Some(stored) => stored.contains(&wanted),
            None => on
                .store
                .index_lookup(key, IndexQuery::Equal(&wanted))
                .is_some_and(|ids| {
                    ids.into_iter()
                        .filter_map(|i| on.store.entry(i))
                        .any(|e| other(e) && !shadowed(e))
                }),
        }
    }

    /// Whether a class of the entry allows the attribute (anything, without a class table).
    fn class_allows(&self, entry: &Entry, seen: &mut Seen, name: &str) -> bool {
        let allowed = seen.allowed.get_or_insert_with(|| {
            let classes: Vec<String> = entry
                .get(crate::schema::OBJECT_CLASS_KEY)
                .map(|a| a.values.iter().map(|v| lossy(&v.bytes)).collect())
                .unwrap_or_default();
            let attributes = self.class_table().attributes(&classes);
            attributes
                .into_iter()
                .map(str::to_ascii_lowercase)
                .collect()
        });
        allowed.is_empty() || allowed.contains(&name.to_ascii_lowercase())
    }

    /// The GUID of the entry `dn` names, as text.
    fn guid_of(&self, on: &Checked<'_>, dn: &[u8]) -> String {
        let schema = on.store.schema();
        let Some(objects) = &self.p.writes.objects else {
            return String::new();
        };
        let entry = schema
            .normalize_dn(dn)
            .ok()
            .and_then(|ndn| Self::lookup_view(on.store, on.view, &ndn).map(|(e, _)| e));
        let guid: Option<Cow<'_, [u8]>> = entry.and_then(|e| {
            let a = e.get(&schema.canonical(&objects.guid_attribute))?;
            a.values.first().map(|v| Cow::Owned(v.bytes.to_vec()))
        });
        guid.map(|g| guid_text(&g)).unwrap_or_default()
    }
}
