//! `writes.objects`: what a directory service gives the entries it creates, keeps in step
//! when they change (names, sequence numbers, linked attributes), and refuses for their
//! classes.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use crate::dn;
use crate::msg::{Change, PartialAttribute};
use crate::overlay::{OverlayEntry, PrincipalView};
use crate::persona::{ObjectPolicy, ObjectTemplate, Outcome, Situation};
use crate::schema::{OBJECT_CLASS_KEY, Schema, Syntax, parse_int};
use crate::store::{Attribute, DirectoryStore, Entry, Value};

use super::checks::database_int;
use super::ops::Refusal;
use super::{Conn, lossy};

/// Key of the attribute that records who added an entry. No schema or request names it (a
/// description cannot hold a NUL); it is never returned and no filter reads it.
pub(crate) const CREATOR_KEY: &str = "\0creator";

/// Key of the attribute that records where the stored directory holds an entry the author
/// renamed, so that a bind can still be judged as the account it is. Never returned.
pub(crate) const ORIGIN_KEY: &str = "\0origin";

/// Records that the entry now holding `e` was stored at `from`, unless it was moved before.
pub(super) fn mark_origin(store: &dyn DirectoryStore, e: &mut Entry, from: &str) {
    if e.get(ORIGIN_KEY).is_none() && store.lookup(from).is_some() {
        e.attributes.push(Attribute {
            name: Arc::from(ORIGIN_KEY),
            key: Arc::from(ORIGIN_KEY),
            values: vec![Value::new(from.as_bytes().to_vec())],
        });
    }
}

/// Most entries whose links one request updates.
const MAX_LINKED: usize = 64;

/// What a write makes of `writes.objects.password_time`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Stamp {
    /// Nothing: the attribute stays as it is.
    Leave,
    Never,
    Now,
    /// The current time where it was never set, else nothing.
    NowIfNever,
}

fn values_of(e: &Entry, schema: &Schema, name: &str) -> Vec<Vec<u8>> {
    e.get(&schema.canonical(name))
        .map(|a| a.values.iter().map(|v| v.bytes.to_vec()).collect())
        .unwrap_or_default()
}

/// Replaces the values of `name` (removes the attribute without any).
pub(super) fn put(e: &mut Entry, schema: &Schema, name: &str, values: Vec<Vec<u8>>) {
    let key = schema.canonical(name);
    let values: Vec<Value> = values.into_iter().map(Value::new).collect();
    match e.attributes.iter().position(|a| *a.key == *key) {
        Some(i) if values.is_empty() => {
            e.attributes.remove(i);
        }
        Some(i) => {
            if let Some(a) = e.attributes.get_mut(i) {
                if let Some(d) = schema.attr(name) {
                    a.name = Arc::from(d.name.as_str());
                }
                a.values = values;
            }
        }
        None if values.is_empty() => {}
        None => e.attributes.push(Attribute {
            name: Arc::from(
                schema
                    .attr(name)
                    .map_or_else(|| name.to_owned(), |d| d.name.clone())
                    .as_str(),
            ),
            key: Arc::from(key.as_str()),
            values,
        }),
    }
}

/// Rewrites the values of `attributes` that name a renamed entry, hands `other` the
/// normalised names of the rest, and says whether anything changed.
fn relink(
    e: &mut Entry,
    schema: &Schema,
    attributes: &[&str],
    renames: &HashMap<String, String>,
    mut other: impl FnMut(String),
) -> bool {
    let mut changed = false;
    for name in attributes {
        let mut values = values_of(e, schema, name);
        let mut rewritten = false;
        for v in &mut values {
            let Ok(ndn) = schema.normalize_dn(v) else {
                continue;
            };
            match renames.get(&ndn) {
                Some(new) => {
                    rewritten |= new.as_bytes() != v.as_slice();
                    *v = new.clone().into_bytes();
                }
                None => other(ndn),
            }
        }
        if rewritten {
            put(e, schema, name, values);
            changed = true;
        }
    }
    changed
}

/// Moves an attribute to the end of the entry.
fn move_last(e: &mut Entry, schema: &Schema, name: &str) {
    let key = schema.canonical(name);
    if let Some(i) = e.attributes.iter().position(|a| *a.key == *key) {
        let a = e.attributes.remove(i);
        e.attributes.push(a);
    }
}

fn set(e: &mut Entry, schema: &Schema, name: &str, value: impl Into<Vec<u8>>) {
    put(e, schema, name, vec![value.into()]);
}

/// The first RDN of a DN as sent, its type in capitals, and the rest.
fn split_text(dn_text: &str) -> (String, &str) {
    let bytes = dn_text.as_bytes();
    let mut i = 0;
    while let Some(b) = bytes.get(i) {
        match b {
            b'\\' => i += 2,
            b',' => break,
            _ => i += 1,
        }
    }
    let at = i.min(dn_text.len());
    let (rdn, rest) = dn_text.split_at_checked(at).unwrap_or((dn_text, ""));
    let rest = rest.strip_prefix(',').unwrap_or(rest);
    let rdn = match rdn.split_once('=') {
        Some((t, v)) => format!("{}={v}", t.trim().to_ascii_uppercase()),
        None => rdn.to_owned(),
    };
    (rdn, rest)
}

impl Conn {
    fn objects(&self) -> Option<&ObjectPolicy> {
        self.p.writes.objects.as_ref()
    }

    /// The next sequence number as the writer sees them.
    fn next_usn(&self, view: Option<&PrincipalView>) -> u64 {
        let Some(o) = self.objects() else {
            return 0;
        };
        let start = self
            .p
            .root_dse
            .attributes
            .iter()
            .find(|a| a.name.eq_ignore_ascii_case(&o.usn_root_attribute))
            .and_then(|a| a.values.first())
            .and_then(|v| parse_int(&v.render(self.env.now())))
            .and_then(|v| u64::try_from(v).ok())
            .unwrap_or_default();
        let writes = view.map_or(0, |v| v.entries.len()) as u64;
        start.saturating_add(writes).saturating_add(1)
    }

    /// Completes an entry being added: class chain, names, identifiers, defaults. The
    /// parent is the entry it goes under.
    pub(super) fn complete_add(
        &self,
        store: &dyn DirectoryStore,
        view: Option<&PrincipalView>,
        parent: &Entry,
        request_dn: &str,
        // The entry as the request listed it, without the RDN's values.
        asked: &Entry,
        e: &mut Entry,
    ) -> Result<(), Refusal> {
        let Some(o) = self.objects() else {
            return Ok(());
        };
        let schema = store.schema();
        let table = self.class_table();
        let classes: Vec<String> = values_of(e, schema, "objectClass")
            .iter()
            .map(|v| lossy(v))
            .collect();
        // The most derived class named decides the chain.
        let chain: Vec<String> = classes
            .iter()
            .map(|c| table.superclasses(c))
            .max_by_key(Vec::len)
            .unwrap_or_default()
            .into_iter()
            .map(str::to_owned)
            .collect();
        let Some(structural) = chain.last().cloned() else {
            return Ok(());
        };
        let (first, _) = split_text(request_dn);
        let (kind, _) = first.split_once('=').unwrap_or(("", ""));
        let rdn_value: Vec<u8> = schema
            .parse_dn(request_dn.as_bytes())
            .ok()
            .and_then(|d| {
                d.rdns
                    .first()
                    .and_then(|r| r.first())
                    .map(|a| a.value.clone())
            })
            .unwrap_or_default();
        let rdn_attribute = table.rdn_attribute(&structural).unwrap_or("cn").to_owned();
        let primary = kind.eq_ignore_ascii_case(&rdn_attribute);
        if !primary && !o.any_class_rdn.iter().any(|a| a.eq_ignore_ascii_case(kind)) {
            return Err(
                Refusal::new(Outcome::ConstraintViolation, Situation::RdnAttributeInvalid)
                    .attribute(kind)
                    .class_name(structural),
            );
        }
        let given = match primary {
            true => values_of(asked, schema, &rdn_attribute),
            false => Vec::new(),
        };
        let same = |v: &Vec<u8>| {
            let key = schema.canonical(&rdn_attribute);
            schema.normalize(&key, v) == schema.normalize(&key, &rdn_value)
        };
        if !given.is_empty() && !given.iter().any(same) {
            return Err(
                Refusal::new(Outcome::InvalidDnSyntax, Situation::RdnValueMismatch)
                    .attribute(kind)
                    .value(lossy(&rdn_value))
                    .other(
                        given
                            .iter()
                            .map(|v| lossy(v))
                            .collect::<Vec<_>>()
                            .join(", "),
                    ),
            );
        }
        e.dn = format!("{first},{}", parent.dn).into();
        put(
            e,
            schema,
            "objectClass",
            chain.iter().map(|c| c.clone().into_bytes()).collect(),
        );
        // The naming value as sent, under the schema's attribute name.
        let naming = match primary {
            true => rdn_attribute,
            false => kind.to_ascii_lowercase(),
        };
        set(e, schema, &naming, rdn_value.clone());
        set(e, schema, &o.name_attribute, rdn_value);
        let dn_text = e.dn.to_string();
        set(e, schema, &o.dn_attribute, dn_text);
        let usn = self.next_usn(view).to_string();
        set(e, schema, &o.usn_created_attribute, usn.clone());
        set(e, schema, &o.usn_changed_attribute, usn);
        let guid: [u8; 16] = rsh_base::random_array(self.env.as_ref());
        set(e, schema, &o.guid_attribute, guid.to_vec());
        if let Some(category) = table.category(&structural) {
            set(e, schema, "objectCategory", category.to_owned());
        }
        if let Some(hidden) = &o.hidden_attribute
            && table.hidden_by_default(&structural)
        {
            set(e, schema, hidden, "TRUE");
        }
        self.apply_templates(store, o, view, &chain, e);
        let listed: Vec<String> = asked
            .attributes
            .iter()
            .map(|a| a.name.to_string())
            .collect();
        self.resolve_references(store, view, &listed, e);
        if !o.order.is_empty() {
            let unlisted = o.order.iter().position(|n| n == "*").unwrap_or_default();
            let rank = |a: &Attribute| {
                o.order
                    .iter()
                    .position(|n| *schema.canonical(n) == *a.key)
                    .unwrap_or(unlisted)
            };
            e.attributes.sort_by_key(rank);
        }
        Ok(())
    }

    fn apply_templates(
        &self,
        store: &dyn DirectoryStore,
        o: &ObjectPolicy,
        view: Option<&PrincipalView>,
        chain: &[String],
        e: &mut Entry,
    ) {
        let schema = store.schema();
        let templates: Vec<&ObjectTemplate> = chain
            .iter()
            .filter_map(|c| o.classes.iter().find(|t| t.class.eq_ignore_ascii_case(c)))
            .collect();
        // A subclass's values come before its superclass's.
        let defaults = templates
            .iter()
            .rev()
            .flat_map(|t| &t.values)
            .chain(&o.values);
        for (name, value) in defaults {
            if values_of(e, schema, name).is_empty() {
                set(e, schema, name, value.clone().into_bytes());
            }
        }
        if let Some(flags) = &o.account_flags
            && let Some(value) = values_of(e, schema, &flags.attribute).first()
        {
            let number = database_int(value)
                .and_then(|n| i32::try_from(n).ok())
                .map_or(0, i128::from);
            let mut settled = number & !i128::from(flags.cleared);
            if settled & i128::from(flags.types) == 0 {
                settled |= i128::from(flags.default);
            }
            if settled.to_string().as_bytes() != value.as_slice() {
                set(
                    e,
                    schema,
                    &flags.attribute,
                    settled.to_string().into_bytes(),
                );
            }
        }
        let listed: Vec<String> = o.derived.iter().map(|d| d.attribute.clone()).collect();
        self.settle_written(schema, &listed, e, false);
        if templates.iter().any(|t| t.sid)
            && let Some(sid) = self.new_sid(store, o, view)
        {
            set(e, schema, &o.sid_attribute, sid);
        }
        for name in templates.iter().filter_map(|t| t.generated_name.as_ref()) {
            if values_of(e, schema, name).is_empty() {
                let random: [u8; 10] = rsh_base::random_array(self.env.as_ref());
                let text = hex::encode_upper(random);
                let (a, b) = text.split_at_checked(8).unwrap_or((&text, ""));
                set(e, schema, name, format!("${a}-{b}").into_bytes());
            }
        }
    }

    /// The domain's SID with one more sub-authority.
    fn new_sid(
        &self,
        store: &dyn DirectoryStore,
        o: &ObjectPolicy,
        view: Option<&PrincipalView>,
    ) -> Option<Vec<u8>> {
        let schema = store.schema();
        let ndn = schema.normalize_dn(o.domain.as_bytes()).ok()?;
        let domain = store.entry(store.lookup(&ndn)?)?;
        let mut sid = values_of(domain, schema, &o.sid_attribute)
            .into_iter()
            .next()?;
        let count = sid.get_mut(1)?;
        *count = count.checked_add(1)?;
        let written = view.map_or(0, |v| v.entries.len());
        let rid = o
            .first_rid
            .saturating_add(u32::try_from(written).unwrap_or(u32::MAX));
        sid.extend_from_slice(&rid.to_le_bytes());
        Some(sid)
    }

    /// Keeps the DN values a write gave `e` in the form of the entries they name.
    pub(super) fn resolve_references(
        &self,
        store: &dyn DirectoryStore,
        view: Option<&PrincipalView>,
        attributes: &[String],
        e: &mut Entry,
    ) {
        if !self.makes_objects() {
            return;
        }
        let schema = store.schema();
        // Each attribute once, however many changes name it: all its values are read.
        let mut resolved: HashSet<String> = HashSet::new();
        for name in attributes {
            if schema.syntax(name) != Syntax::Dn || !resolved.insert(schema.canonical(name)) {
                continue;
            }
            let values: Vec<Vec<u8>> = values_of(e, schema, name)
                .into_iter()
                .map(|v| {
                    schema
                        .normalize_dn(&v)
                        .ok()
                        .and_then(|ndn| Self::lookup_view(store, view, &ndn))
                        .map_or(v, |(target, _)| target.dn.as_bytes().to_vec())
                })
                .collect();
            if !values.is_empty() {
                put(e, schema, name, values);
            }
        }
    }

    /// Marks a changed entry: its sequence number.
    pub(super) fn touch(&self, schema: &Schema, view: Option<&PrincipalView>, e: &mut Entry) {
        if let Some(o) = self.objects() {
            let usn = self.next_usn(view).to_string();
            set(e, schema, &o.usn_changed_attribute, usn.into_bytes());
            move_last(e, schema, &o.usn_changed_attribute);
            // The DN ends an entry, after what the write added.
            move_last(e, schema, &o.dn_attribute);
        }
    }

    /// The names of a renamed entry. `request_rdn` is the new RDN as sent, `parent` the
    /// entry it is under.
    pub(super) fn complete_rename(
        &self,
        schema: &Schema,
        view: Option<&PrincipalView>,
        parent: Option<&Entry>,
        request_rdn: &str,
        e: &mut Entry,
    ) {
        let Some(o) = self.objects() else {
            return;
        };
        let (first, _) = split_text(request_rdn);
        if let Some(parent) = parent {
            e.dn = format!("{first},{}", parent.dn).into();
        }
        if let Some(ava) = schema
            .parse_dn(request_rdn.as_bytes())
            .ok()
            .and_then(|d| d.rdns.into_iter().next())
            .and_then(|r| r.into_iter().next())
        {
            set(e, schema, &ava.attr, ava.value.clone());
            set(e, schema, &o.name_attribute, ava.value);
        }
        let dn_text = e.dn.to_string();
        set(e, schema, &o.dn_attribute, dn_text.into_bytes());
        // The names, then the change marks, then the DN end the entry.
        if let Some(ava) = schema
            .parse_dn(request_rdn.as_bytes())
            .ok()
            .and_then(|d| d.rdns.into_iter().next().and_then(|r| r.into_iter().next()))
        {
            move_last(e, schema, &ava.attr);
        }
        move_last(e, schema, &o.name_attribute);
        let changed: Vec<String> = self
            .p
            .writes
            .operational
            .iter()
            .flat_map(|w| &w.on_modify)
            .map(|a| a.name.clone())
            .collect();
        for name in changed {
            move_last(e, schema, &name);
        }
        self.touch(schema, view, e);
        move_last(e, schema, &o.dn_attribute);
    }

    /// The other entries a change of `before` into `after` has to update: the back links of
    /// values added to or removed from a forward link, and, for an entry that is gone or
    /// renamed, the links that named it.
    pub(super) fn linked(
        &self,
        store: &dyn DirectoryStore,
        view: Option<&PrincipalView>,
        before: Option<&Entry>,
        after: Option<&Entry>,
    ) -> Vec<(String, OverlayEntry)> {
        let Some(o) = self.objects() else {
            return Vec::new();
        };
        let schema = store.schema();
        let own = before.or(after).map(|e| e.ndn.clone());
        let mut changed: Vec<Entry> = Vec::new();
        // The updates made: a value that names the same entry again (spelled otherwise)
        // does not read that entry's values again.
        let mut made: HashSet<(String, String, bool, bool)> = HashSet::new();
        // Changes the entry named by `dn`: `attribute` loses `old` and gains `new`.
        let mut update = |dn_text: &[u8], attribute: &str, old: Option<&str>, new: Option<&str>| {
            let Ok(ndn) = schema.normalize_dn(dn_text) else {
                return;
            };
            if own.as_deref() == Some(ndn.as_str()) {
                return;
            }
            let at = match changed.iter().position(|e| *e.ndn == *ndn) {
                Some(i) => i,
                None => {
                    if changed.len() >= MAX_LINKED {
                        return;
                    }
                    let Some((e, _)) = Self::lookup_view(store, view, &ndn) else {
                        return;
                    };
                    changed.push(e.into_owned());
                    changed.len() - 1
                }
            };
            let Some(e) = changed.get_mut(at) else {
                return;
            };
            if !made.insert((ndn, attribute.to_owned(), old.is_some(), new.is_some())) {
                return;
            }
            let normal = |v: &[u8]| schema.normalize_dn(v).ok();
            let gone = old.and_then(|d| normal(d.as_bytes()));
            let mut values = values_of(e, schema, attribute);
            values.retain(|v| gone.is_none() || normal(v) != gone);
            if let Some(n) = new
                && !values.iter().any(|v| normal(v) == normal(n.as_bytes()))
            {
                values.push(n.as_bytes().to_vec());
            }
            put(e, schema, attribute, values);
        };
        for link in &o.links {
            let had = |e: Option<&Entry>, name: &str| {
                e.map_or_else(Vec::new, |e| values_of(e, schema, name))
            };
            let renamed = matches!((before, after), (Some(b), Some(a)) if b.ndn != a.ndn);
            let old_dn = before.map(|e| e.dn.to_string());
            let new_dn = after.map(|e| e.dn.to_string());
            if let (Some(b), Some(a)) = (before, after)
                && !renamed
            {
                let (was, is) = (had(Some(b), &link.forward), had(Some(a), &link.forward));
                let before: HashSet<&Vec<u8>> = was.iter().collect();
                let after: HashSet<&Vec<u8>> = is.iter().collect();
                for v in was.iter().filter(|v| !after.contains(v)) {
                    update(v, &link.back, old_dn.as_deref(), None);
                }
                for v in is.iter().filter(|v| !before.contains(v)) {
                    update(v, &link.back, None, new_dn.as_deref());
                }
                continue;
            }
            if before.is_none() {
                for v in had(after, &link.forward) {
                    update(&v, &link.back, None, new_dn.as_deref());
                }
                continue;
            }
            // Gone or renamed: what it linked to, and what linked to it.
            for v in had(before, &link.forward) {
                update(&v, &link.back, old_dn.as_deref(), new_dn.as_deref());
            }
            for v in had(before, &link.back) {
                update(&v, &link.forward, old_dn.as_deref(), new_dn.as_deref());
            }
        }
        changed
            .into_iter()
            .map(|mut e| {
                // The DN ends an entry, after a link the write added.
                move_last(&mut e, schema, &o.dn_attribute);
                (e.ndn.to_string(), OverlayEntry::Present(e))
            })
            .collect()
    }

    /// The links of a rename of one entry or a subtree. `moved` holds the entries under
    /// their new names with their old link values, `renames` the new DN of each old
    /// normalised one. Values naming a moved entry are rewritten in `moved`; the other
    /// entries that name one are returned.
    pub(super) fn relink_moved(
        &self,
        store: &dyn DirectoryStore,
        view: Option<&PrincipalView>,
        moved: &mut [Entry],
        renames: &HashMap<String, String>,
    ) -> Vec<(String, OverlayEntry)> {
        let Some(o) = self.objects() else {
            return Vec::new();
        };
        let schema = store.schema();
        let attributes: Vec<&str> = o
            .links
            .iter()
            .flat_map(|l| [l.forward.as_str(), l.back.as_str()])
            .collect();
        let mut outside: Vec<String> = Vec::new();
        let mut seen: HashSet<String> = HashSet::new();
        for e in moved.iter_mut() {
            // An entry below a renamed one shows its new DN too.
            if !values_of(e, schema, &o.dn_attribute).is_empty() {
                let dn = e.dn.to_string();
                set(e, schema, &o.dn_attribute, dn.into_bytes());
            }
            relink(e, schema, &attributes, renames, |ndn| {
                if outside.len() < MAX_LINKED && seen.insert(ndn.clone()) {
                    outside.push(ndn);
                }
            });
            move_last(e, schema, &o.dn_attribute);
        }
        outside
            .into_iter()
            .filter_map(|ndn| {
                let mut e = Self::lookup_view(store, view, &ndn)?.0.into_owned();
                relink(&mut e, schema, &attributes, renames, |_| {})
                    .then_some((ndn, OverlayEntry::Present(e)))
            })
            .collect()
    }

    /// The entry above the normalised DN, as the writer sees it.
    pub(super) fn parent_entry(
        &self,
        store: &dyn DirectoryStore,
        view: Option<&PrincipalView>,
        ndn: &str,
    ) -> Option<Entry> {
        let (_, parent) = dn::split_first(ndn);
        Self::lookup_view(store, view, parent).map(|(e, _)| e.into_owned())
    }

    /// Whether the object policy makes entries of the request's classes.
    pub(super) fn makes_objects(&self) -> bool {
        self.objects().is_some()
    }

    /// The class of `e`, when `attribute` cannot name an entry of it.
    pub(super) fn misnamed(&self, e: &Entry, attribute: &str) -> Option<String> {
        let o = self.objects()?;
        let class = self.structural_class(e)?;
        let named = self.class_table().rdn_attribute(&class).unwrap_or("cn");
        let fine = named.eq_ignore_ascii_case(attribute)
            || o.any_class_rdn
                .iter()
                .any(|a| a.eq_ignore_ascii_case(attribute));
        (!fine).then_some(class)
    }

    /// `writes.objects.canonical_values`: a written value of `name` as the server keeps it.
    pub(super) fn canonical_value(&self, name: &str, value: &[u8]) -> Option<Vec<u8>> {
        self.objects().filter(|o| o.canonical_values)?;
        let kind = name.split(';').next().unwrap_or_default();
        let text = match self.class_table().values(kind)?.syntax {
            #[allow(clippy::cast_possible_truncation)]
            2 | 10 => (database_int(value)? as i32).to_string(),
            65 => database_int(value)?.to_string(),
            24 => crate::values::canonical_time(value)?,
            _ => return None,
        };
        Some(text.into_bytes())
    }

    /// `account_flags` and `derived` after a write of the attributes `written`.
    /// `replaced`: a modify, whose changed attributes go to the end of the entry.
    pub(super) fn settle_written(
        &self,
        schema: &Schema,
        written: &[String],
        e: &mut Entry,
        replaced: bool,
    ) {
        let Some(o) = self.objects() else {
            return;
        };
        let wrote = |name: &str| {
            let key = schema.canonical(name);
            written.iter().any(|w| schema.canonical(w) == key)
        };
        let number = |e: &Entry, name: &str| {
            values_of(e, schema, name)
                .first()
                .and_then(|v| database_int(v))
        };
        if let Some(flags) = o.account_flags.as_ref().filter(|f| wrote(&f.attribute))
            && let Some(held) = values_of(e, schema, &flags.attribute).first()
        {
            // What the server cannot read as a number counts as no flag at all.
            let value = database_int(held).and_then(|n| i32::try_from(n).ok());
            let value = value.map_or(0, i64::from);
            let mut settled = value & !flags.cleared;
            if settled & flags.types == 0 {
                settled |= flags.default;
            }
            if settled.to_string().as_bytes() != held.as_slice() {
                set(
                    e,
                    schema,
                    &flags.attribute,
                    settled.to_string().into_bytes(),
                );
            }
        }
        for d in o.derived.iter().filter(|d| wrote(&d.attribute)) {
            let Some(value) = number(e, &d.attribute) else {
                continue;
            };
            let follows = d
                .values
                .iter()
                .find(|(k, _)| database_int(k.as_bytes()) == Some(value));
            if let Some((_, follows)) = follows {
                set(e, schema, &d.sets, follows.clone().into_bytes());
                if replaced && self.p.writes.replaced_attribute_last {
                    move_last(e, schema, &d.sets);
                }
            }
        }
    }

    /// `writes.objects.single_value_first`: the single-valued attribute an add of `changes`
    /// gives a second value.
    pub(super) fn added_beside(
        &self,
        schema: &Schema,
        before: &Entry,
        changes: &[Change],
    ) -> Option<String> {
        self.objects().filter(|o| o.single_value_first)?;
        changes
            .iter()
            .filter(|c| c.operation == 0 && !c.modification.values.is_empty())
            .find_map(|c| {
                let name = lossy(&c.modification.name);
                if self.is_password(schema, &name) || self.is_stamp(schema, name.as_bytes()) {
                    return None;
                }
                let def = schema.attr(&name).filter(|d| d.single_valued)?;
                let held = before.get(&schema.canonical(&name));
                held.is_some_and(|a| !a.values.is_empty())
                    .then(|| def.name.clone())
            })
    }

    /// Whether `name` is one of the password attributes of `writes.objects.password_time`.
    pub(super) fn is_password(&self, schema: &Schema, name: &str) -> bool {
        self.objects()
            .and_then(|o| o.password_time.as_ref())
            .is_some_and(|r| {
                let key = schema.canonical(name);
                r.passwords.iter().any(|p| schema.canonical(p) == key)
            })
    }

    /// The most derived of the classes an entry lists, superclasses counted.
    fn structural_class(&self, e: &Entry) -> Option<String> {
        let table = self.class_table();
        e.get(OBJECT_CLASS_KEY)?
            .values
            .iter()
            .map(|v| table.superclasses(&lossy(&v.bytes)))
            .max_by_key(Vec::len)?
            .last()
            .map(|c| (*c).to_owned())
    }

    /// Whether `writes.objects.undeletable` keeps `e`.
    pub(super) fn is_undeletable(&self, e: &Entry) -> bool {
        let Some(u) = self
            .p
            .writes
            .objects
            .as_ref()
            .and_then(|o| o.undeletable.as_ref())
        else {
            return false;
        };
        let schema = self.h.directory().schema();
        values_of(e, schema, &u.attribute)
            .first()
            .and_then(|v| parse_int(v))
            .is_some_and(|flags| flags & i128::from(u.bits) != 0)
    }

    /// The attribute of `changes` that `writes.objects.single_valued` would see with two
    /// values on `before`: a value added where one is, or two written at once.
    pub(super) fn second_value(&self, before: &Entry, changes: &[Change]) -> Option<String> {
        let rule = self
            .p
            .writes
            .objects
            .as_ref()
            .and_then(|o| o.single_valued.as_ref())?;
        let classes = before.get(OBJECT_CLASS_KEY)?;
        classes
            .values
            .iter()
            .any(|v| {
                rule.classes
                    .iter()
                    .any(|c| v.bytes.eq_ignore_ascii_case(c.as_bytes()))
            })
            .then_some(())?;
        let schema = self.h.directory().schema();
        changes
            .iter()
            .filter(|c| c.operation == 0 || c.operation == 2)
            .find_map(|c| {
                let name = lossy(&c.modification.name);
                let listed = rule
                    .attributes
                    .iter()
                    .find(|a| a.eq_ignore_ascii_case(&name))?;
                let held = c.operation == 0 && !values_of(before, schema, &name).is_empty();
                (held || c.modification.values.len() > 1).then(|| listed.clone())
            })
    }

    /// Whether `name` is the attribute of `writes.objects.password_time`.
    pub(super) fn is_stamp(&self, schema: &Schema, name: &[u8]) -> bool {
        self.objects()
            .and_then(|o| o.password_time.as_ref())
            .is_some_and(|r| schema.canonical(&lossy(name)) == schema.canonical(&r.attribute))
    }

    /// What the changes of a write do to the password time: what they write to it, or the
    /// password they write. `operation` is the modify operation (an add request: all 0).
    pub(super) fn password_stamp(
        &self,
        schema: &Schema,
        changes: &[(i64, &PartialAttribute)],
    ) -> Result<Stamp, Refusal> {
        let Some(rule) = self.objects().and_then(|o| o.password_time.as_ref()) else {
            return Ok(Stamp::Leave);
        };
        let passwords: Vec<String> = rule.passwords.iter().map(|p| schema.canonical(p)).collect();
        let mut asked = None;
        let mut password = false;
        for (operation, attribute) in changes {
            let key = schema.canonical(&lossy(&attribute.name));
            if passwords.contains(&key) {
                password |= *operation != 1 && !attribute.values.is_empty();
            }
            if !self.is_stamp(schema, &attribute.name) {
                continue;
            }
            if *operation == 1 {
                return Err(Refusal::worded(
                    Outcome::UnwillingToPerform,
                    &rule.undeletable,
                ));
            }
            for value in &attribute.values {
                asked = if *value.0 == *rule.now.as_bytes() {
                    Some(Stamp::NowIfNever)
                } else if *value.0 == *rule.never.as_bytes() {
                    Some(Stamp::Never)
                } else {
                    return Err(Refusal::worded(Outcome::ConstraintViolation, &rule.invalid));
                };
            }
        }
        Ok(match (asked, password) {
            (Some(Stamp::Never), _) => Stamp::Never,
            (_, true) => Stamp::Now,
            (Some(s), false) => s,
            (None, false) => Stamp::Leave,
        })
    }

    /// Stamps the password time of `e`; `before` is the entry it was (none: it is added).
    pub(super) fn apply_stamp(
        &self,
        schema: &Schema,
        stamp: Stamp,
        before: Option<&Entry>,
        e: &mut Entry,
    ) {
        let Some(rule) = self.objects().and_then(|o| o.password_time.as_ref()) else {
            return;
        };
        let held = |e: &Entry| values_of(e, schema, &rule.attribute);
        let value = match stamp {
            Stamp::Leave => return,
            Stamp::Never => rule.never.clone().into_bytes(),
            Stamp::NowIfNever => {
                let was = before.map(held).unwrap_or_default();
                if before.is_some() && was.first().is_none_or(|v| *v != rule.never.as_bytes()) {
                    put(e, schema, &rule.attribute, was);
                    return;
                }
                crate::values::filetime(self.env.now())
                    .to_string()
                    .into_bytes()
            }
            Stamp::Now => crate::values::filetime(self.env.now())
                .to_string()
                .into_bytes(),
        };
        set(e, schema, &rule.attribute, value);
        if before.is_some() && self.p.writes.replaced_attribute_last {
            move_last(e, schema, &rule.attribute);
        }
    }

    /// Keeps the class rules for an entry added or moved under `parent`.
    pub(super) fn may_hold(
        &self,
        parent: &Entry,
        child: &Entry,
        rename: bool,
    ) -> Result<(), Refusal> {
        if !self.makes_objects() {
            return Ok(());
        }
        let Some(class) = self.structural_class(child) else {
            return Ok(());
        };
        let parent_classes: Vec<String> = parent
            .get(OBJECT_CLASS_KEY)
            .map(|a| a.values.iter().map(|v| lossy(&v.bytes)).collect())
            .unwrap_or_default();
        let held = self
            .class_table()
            .children(&parent_classes)
            .iter()
            .any(|c| c.eq_ignore_ascii_case(&class));
        if held {
            return Ok(());
        }
        let situation = if rename && self.enforces(Situation::RenameChildClassNotAllowed) {
            Situation::RenameChildClassNotAllowed
        } else {
            Situation::ChildClassNotAllowed
        };
        Err(Refusal::new(Outcome::ConstraintViolation, situation)
            .class_name(class)
            .other(parent.dn.to_string()))
    }

    /// Whether `writes.access.created` lets any bound identity add `entry` under `parent`,
    /// and so change and delete it afterwards.
    pub(super) fn creatable(&self, parent: &Entry, entry: &Entry) -> bool {
        let Some(access) = &self.p.writes.access else {
            return false;
        };
        let has = |e: &Entry, class: &str| {
            e.get(OBJECT_CLASS_KEY).is_some_and(|a| {
                a.values
                    .iter()
                    .any(|v| v.bytes.eq_ignore_ascii_case(class.as_bytes()))
            })
        };
        access
            .created
            .iter()
            .any(|r| has(entry, &r.class) && has(parent, &r.parent_class))
    }

    /// Records the bound identity as the creator of `entry`.
    pub(super) fn mark_created(&self, entry: &mut Entry) {
        if let Some(who) = &self.bound_ndn {
            entry.attributes.push(Attribute {
                name: Arc::from(CREATOR_KEY),
                key: Arc::from(CREATOR_KEY),
                values: vec![Value::new(who.as_bytes().to_vec())],
            });
        }
    }

    /// Whether the bound identity added `entry` itself, as `writes.access.created` lets it,
    /// and may therefore change it.
    pub(super) fn created_it(&self, entry: &Entry) -> bool {
        let creator = entry.get(CREATOR_KEY).and_then(|a| a.values.first());
        creator.is_some_and(|c| {
            self.bound_ndn
                .as_deref()
                .is_some_and(|b| b.as_bytes() == &*c.bytes)
        })
    }
}
