//! `writes.checks`: refusals of a write for the attribute it writes or the form of a value,
//! as a directory service words them.

use std::borrow::Cow;

use crate::msg::PartialAttribute;
use crate::overlay::{OverlayEntry, PrincipalView};
use crate::persona::{ControlOp, ValueTest, WriteCheck};
use crate::schema::{Schema, Syntax, parse_int};
use crate::store::{DirectoryStore, Entry, IndexQuery};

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
    /// The GUID of the entry the value names, in text form.
    pub guid: String,
}

/// The request being checked.
pub(super) struct Checked<'a> {
    pub store: &'a dyn DirectoryStore,
    pub view: Option<&'a PrincipalView>,
    /// The entry written, as it is now (for an add, as it would be).
    pub entry: &'a Entry,
    pub operation: ControlOp,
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
        for (op, attribute) in changes {
            let name = lossy(&attribute.name);
            let key = schema.canonical(&name);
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
                        ValueTest::Undefined | ValueTest::NotInClass => true,
                        _ => false,
                    }
                } else {
                    listed
                };
                if !applies {
                    continue;
                }
                let found = |value: &[u8], guid: String| Failed {
                    check,
                    attribute: schema
                        .attr(&name)
                        .map_or_else(|| name.clone(), |d| d.name.clone()),
                    value: lossy(value),
                    guid,
                };
                match check.test {
                    ValueTest::Always => return Some(found(b"", String::new())),
                    ValueTest::Undefined => {
                        if !schema.is_known(&name) {
                            return Some(found(b"", String::new()));
                        }
                    }
                    ValueTest::NotInClass => {
                        if *op != 1 && schema.is_known(&name) && !self.class_allows(on.entry, &name)
                        {
                            return Some(found(b"", String::new()));
                        }
                    }
                    ValueTest::AlreadyPresent | ValueTest::NotPresent => {
                        let adding = check.test == ValueTest::AlreadyPresent;
                        if *op != i64::from(!adding) {
                            continue;
                        }
                        for v in &attribute.values {
                            let has = on.entry.get(&key).is_some_and(|a| {
                                a.values.iter().any(|x| {
                                    schema.normalize(&key, &x.bytes) == schema.normalize(&key, &v.0)
                                })
                            });
                            if has == adding {
                                return Some(found(&v.0, self.guid_of(on, &v.0)));
                            }
                        }
                    }
                    _ => {
                        // The other tests are about the values a change writes.
                        if *op == 1 {
                            continue;
                        }
                        for v in &attribute.values {
                            if self.value_fails(on, &key, &check.test, &v.0) {
                                return Some(found(&v.0, String::new()));
                            }
                        }
                    }
                }
            }
        }
        None
    }

    fn value_fails(&self, on: &Checked<'_>, key: &str, test: &ValueTest, v: &[u8]) -> bool {
        let schema = on.store.schema();
        match test {
            ValueTest::NotDn => !is_dn(schema, v),
            ValueTest::NotDnBinary => !dn_binary(v).is_some_and(|d| is_dn(schema, d)),
            ValueTest::NotInteger => parse_int(v).is_none(),
            ValueTest::LengthOutside { min, max } => {
                let n = String::from_utf8_lossy(v).chars().count();
                n < *min || n > *max
            }
            ValueTest::NotQuotedUtf16 => quoted_length(v).is_none(),
            ValueTest::QuotedShorterThan { min } => quoted_length(v).is_some_and(|n| n < *min),
            ValueTest::NoSuchEntry => schema
                .normalize_dn(v)
                .is_ok_and(|ndn| Self::lookup_view(on.store, on.view, &ndn).is_none()),
            ValueTest::InUse => self.value_in_use(on, key, v),
            ValueTest::UnknownClass => !self.class_table().knows(&lossy(v)),
            ValueTest::Always
            | ValueTest::Undefined
            | ValueTest::NotInClass
            | ValueTest::AlreadyPresent
            | ValueTest::NotPresent => false,
        }
    }

    /// Whether another entry holds `v` in `key`.
    fn value_in_use(&self, on: &Checked<'_>, key: &str, v: &[u8]) -> bool {
        let schema = on.store.schema();
        let wanted = schema.normalize(key, v);
        let holds = |e: &Entry| {
            *e.ndn != *on.entry.ndn
                && e.get(key).is_some_and(|a| {
                    a.values
                        .iter()
                        .any(|x| schema.normalize(key, &x.bytes) == wanted)
                })
        };
        let written = on.view.is_some_and(|w| {
            w.entries
                .values()
                .any(|s| matches!(s, OverlayEntry::Present(e) if holds(e)))
        });
        if written {
            return true;
        }
        // An entry the principal has since written or deleted no longer counts as stored.
        let shadowed = |e: &Entry| on.view.is_some_and(|w| w.entries.contains_key(&*e.ndn));
        let stored = |e: &Entry| holds(e) && !shadowed(e);
        match on.store.index_lookup(key, IndexQuery::Equal(v)) {
            Some(ids) => ids
                .into_iter()
                .filter_map(|i| on.store.entry(i))
                .any(stored),
            None => {
                let mut ids = Vec::new();
                for nc in on.store.naming_contexts() {
                    if let Some(root) = on.store.lookup(nc) {
                        on.store.subtree(root, &mut ids);
                    }
                }
                ids.into_iter()
                    .filter_map(|i| on.store.entry(i))
                    .any(stored)
            }
        }
    }

    /// Whether a class of the entry allows the attribute (anything, without a class table).
    fn class_allows(&self, entry: &Entry, name: &str) -> bool {
        let classes: Vec<String> = entry
            .get(crate::schema::OBJECT_CLASS_KEY)
            .map(|a| a.values.iter().map(|v| lossy(&v.bytes)).collect())
            .unwrap_or_default();
        let allowed = self.class_table().attributes(&classes);
        allowed.is_empty() || allowed.iter().any(|a| a.eq_ignore_ascii_case(name))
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
