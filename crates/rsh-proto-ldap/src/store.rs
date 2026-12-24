//! The directory behind a decoy: the [`DirectoryStore`] trait the engine reads, and
//! [`MemDirectory`], a complete in-memory implementation loaded from a
//! [`DirectoryDescriptor`] (YAML or JSON) or from LDIF.
//!
//! Entries keep the attribute order and value order they were loaded with; the engine
//! returns them in that order, so the directory data decides what the wire shows. Entry
//! identifiers grow in load order, which is the store's order for one-level and subtree
//! iteration. Equality and prefix lookups on indexed attributes avoid full scans.

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::sync::Arc;
use std::time::SystemTime;

use indexmap::IndexMap;
use serde::{Deserialize, Serialize};

use crate::dn;
use crate::schema::{OBJECT_CLASS_KEY, Schema, SchemaDescriptor, SchemaError, Syntax};
use crate::values::ValueSpec;

/// Identifier of an entry inside one store (load order).
pub type EntryId = u32;

/// Most entries a [`MemDirectory`] accepts.
pub const MAX_ENTRIES: usize = 2_000_000;
/// Most nodes visited when computing one transitive constructed attribute.
pub(crate) const MAX_TRANSITIVE_NODES: usize = 10_000;

/// One attribute value, optionally marked as a honeytoken.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Value {
    pub bytes: Box<[u8]>,
    pub token: Option<Box<str>>,
}

impl Value {
    /// An unmarked value.
    pub fn new(bytes: impl Into<Vec<u8>>) -> Self {
        Self {
            bytes: bytes.into().into_boxed_slice(),
            token: None,
        }
    }
}

/// One attribute of an entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Attribute {
    /// Name as stored (returned on the wire unless the persona echoes the request).
    pub name: Arc<str>,
    /// Canonical key (schema primary name, lower-cased).
    pub key: Arc<str>,
    pub values: Vec<Value>,
}

impl Attribute {
    /// Its part of [`Entry::approx_bytes`].
    pub(crate) fn approx_bytes(&self) -> usize {
        let values: usize = self.values.iter().map(|v| v.bytes.len() + 32).sum();
        self.name.len() + 48 + values
    }
}

/// A directory entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    /// DN as stored (returned on the wire).
    pub dn: Box<str>,
    /// Normalised DN.
    pub ndn: Box<str>,
    pub attributes: Vec<Attribute>,
    /// Honeytoken id of the entry as a whole.
    pub token: Option<Box<str>>,
}

impl Entry {
    /// Attribute by canonical key.
    pub fn get(&self, key: &str) -> Option<&Attribute> {
        self.attributes.iter().find(|a| &*a.key == key)
    }

    /// Mutable attribute by canonical key.
    pub fn get_mut(&mut self, key: &str) -> Option<&mut Attribute> {
        self.attributes.iter_mut().find(|a| &*a.key == key)
    }

    /// Approximate heap footprint, for overlay accounting.
    pub fn approx_bytes(&self) -> usize {
        let attributes: usize = self.attributes.iter().map(Attribute::approx_bytes).sum();
        self.dn.len() + self.ndn.len() + 64 + attributes
    }
}

/// A constructed (computed) attribute.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum ConstructedRule {
    /// DNs of entries whose `forward` attribute names this entry (group membership
    /// back-links).
    BackLink {
        attribute: String,
        forward: String,
        #[serde(default)]
        operational: bool,
    },
    /// Values of `collect` gathered from every entry reachable through `via` (a DN-valued
    /// attribute, stored or back-link), breadth first, at most `max_depth` hops.
    Transitive {
        attribute: String,
        via: String,
        collect: String,
        max_depth: u32,
        #[serde(default)]
        include_self: bool,
        #[serde(default)]
        operational: bool,
    },
    /// A value rule (time-derived or literal), optionally only on entries with a given
    /// `objectClass` value.
    Value {
        attribute: String,
        value: ValueSpec,
        #[serde(default)]
        object_class: Option<String>,
        #[serde(default)]
        operational: bool,
    },
    /// The entry's own DN.
    Dn {
        attribute: String,
        #[serde(default)]
        operational: bool,
    },
    /// Whether the entry has children.
    HasSubordinates {
        attribute: String,
        true_value: String,
        false_value: String,
        #[serde(default)]
        operational: bool,
        /// Entries with this objectClass value get no value (subentries, for example).
        #[serde(default)]
        except_object_class: Option<String>,
    },
}

impl ConstructedRule {
    /// Name of the attribute the rule produces.
    pub fn attribute(&self) -> &str {
        match self {
            ConstructedRule::BackLink { attribute, .. }
            | ConstructedRule::Transitive { attribute, .. }
            | ConstructedRule::Value { attribute, .. }
            | ConstructedRule::Dn { attribute, .. }
            | ConstructedRule::HasSubordinates { attribute, .. } => attribute,
        }
    }

    /// Whether the attribute is returned only on explicit request.
    pub fn operational(&self) -> bool {
        match self {
            ConstructedRule::BackLink { operational, .. }
            | ConstructedRule::Transitive { operational, .. }
            | ConstructedRule::Value { operational, .. }
            | ConstructedRule::Dn { operational, .. }
            | ConstructedRule::HasSubordinates { operational, .. } => *operational,
        }
    }
}

/// An index lookup with a normalised key.
#[derive(Clone, Copy, Debug)]
pub enum IndexQuery<'a> {
    Equal(&'a [u8]),
    Prefix(&'a [u8]),
}

/// The directory the engine serves. Implementations must be cheap to read concurrently.
pub trait DirectoryStore: Send + Sync + 'static {
    /// The schema (syntaxes, matching rules).
    fn schema(&self) -> &Schema;
    /// Normalised DNs of the naming contexts served.
    fn naming_contexts(&self) -> &[String];
    /// Entry by normalised DN.
    fn lookup(&self, ndn: &str) -> Option<EntryId>;
    /// Entry by identifier.
    fn entry(&self, id: EntryId) -> Option<&Entry>;
    /// Parent of an entry (`None` for naming-context roots).
    fn parent(&self, id: EntryId) -> Option<EntryId>;
    /// Children, in store order.
    fn children(&self, id: EntryId) -> Vec<EntryId>;
    /// Appends `id` and all its descendants, in store order.
    fn subtree(&self, id: EntryId, out: &mut Vec<EntryId>);
    /// Entries whose `key` attribute has a value matching `query` (normalised), in store
    /// order; `None` when the attribute is not indexed.
    fn index_lookup(&self, key: &str, query: IndexQuery<'_>) -> Option<Vec<EntryId>>;
    /// Constructed attribute rules.
    fn constructed_rules(&self) -> &[ConstructedRule];
    /// Values of constructed rule `rule` for entry `id` at `now`.
    fn constructed_values(&self, id: EntryId, rule: usize, now: SystemTime) -> Vec<Vec<u8>>;
    /// Number of entries.
    fn len(&self) -> usize;
    /// Whether the store is empty.
    fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// A store loading problem.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum StoreError {
    #[error(transparent)]
    Schema(#[from] SchemaError),
    #[error("entry {dn:?}: {reason}")]
    Entry { dn: String, reason: String },
    #[error("descriptor: {0}")]
    Descriptor(String),
    #[error("LDIF line {line}: {reason}")]
    Ldif { line: usize, reason: String },
}

fn entry_err(dn: &str, reason: impl Into<String>) -> StoreError {
    StoreError::Entry {
        dn: dn.to_owned(),
        reason: reason.into(),
    }
}

/// Values of one descriptor attribute: one value or a list.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum OneOrMany {
    One(ValueSpec),
    Many(Vec<ValueSpec>),
}

/// One entry of a descriptor.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EntryDescriptor {
    pub dn: String,
    #[serde(default)]
    pub honeytoken: Option<String>,
    /// Attributes in wire order; values in wire order.
    pub attributes: IndexMap<String, OneOrMany>,
}

/// A directory, as data.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DirectoryDescriptor {
    pub schema: SchemaDescriptor,
    /// DNs of the subtrees served. Every entry must lie under one of them; each must exist
    /// as an entry.
    pub naming_contexts: Vec<String>,
    /// Attributes with equality and prefix indexes.
    #[serde(default)]
    pub indexes: Vec<String>,
    #[serde(default)]
    pub constructed: Vec<ConstructedRule>,
    #[serde(default)]
    pub entries: Vec<EntryDescriptor>,
    /// Additional entries as LDIF text, loaded after `entries`.
    #[serde(default)]
    pub ldif: Option<String>,
    /// Entries may come before their parent. The order of the entries is the order the
    /// server returns them in, which need not be the order of the tree.
    #[serde(default)]
    pub any_order: bool,
}

/// Builds a [`MemDirectory`] entry by entry.
pub struct MemDirectoryBuilder {
    schema: Schema,
    naming_contexts: Vec<String>,
    entries: Vec<Entry>,
    parent: Vec<u32>,
    by_ndn: HashMap<Box<str>, u32>,
    interner: HashMap<String, Arc<str>>,
    constructed: Vec<ConstructedRule>,
    index_keys: Vec<String>,
    /// Whether an entry may come before its parent.
    any_order: bool,
    /// Entries waiting for their parent, and its DN.
    pending: Vec<(u32, String)>,
}

const NO_PARENT: u32 = u32::MAX;

impl MemDirectoryBuilder {
    /// Starts an empty directory serving `naming_contexts`.
    pub fn new(schema: Schema, naming_contexts: &[String]) -> Result<Self, StoreError> {
        let mut ncs = Vec::new();
        for nc in naming_contexts {
            let n = schema
                .normalize_dn(nc.as_bytes())
                .map_err(|e| StoreError::Descriptor(format!("naming context {nc:?}: {e}")))?;
            if n.is_empty() {
                return Err(StoreError::Descriptor(
                    "the root DN cannot be a naming context".into(),
                ));
            }
            ncs.push(n);
        }
        Ok(Self {
            schema,
            naming_contexts: ncs,
            entries: Vec::new(),
            parent: Vec::new(),
            by_ndn: HashMap::new(),
            interner: HashMap::new(),
            constructed: Vec::new(),
            index_keys: Vec::new(),
            any_order: false,
            pending: Vec::new(),
        })
    }

    /// Lets entries come before their parent; [`build`](Self::build) checks that every
    /// parent is there.
    pub fn any_order(&mut self) {
        self.any_order = true;
    }

    /// The schema.
    pub fn schema(&self) -> &Schema {
        &self.schema
    }

    fn intern(&mut self, s: &str) -> Arc<str> {
        if let Some(a) = self.interner.get(s) {
            return a.clone();
        }
        let a: Arc<str> = Arc::from(s);
        self.interner.insert(s.to_owned(), a.clone());
        a
    }

    /// Adds an entry. Unless it is a naming context, its parent must already exist (or,
    /// after [`any_order`](Self::any_order), be added later).
    pub fn add_entry(
        &mut self,
        dn_text: &str,
        attributes: Vec<(String, Vec<Value>)>,
        token: Option<String>,
    ) -> Result<EntryId, StoreError> {
        if self.entries.len() >= MAX_ENTRIES {
            return Err(entry_err(dn_text, "too many entries"));
        }
        let ndn = self
            .schema
            .normalize_dn(dn_text.as_bytes())
            .map_err(|e| entry_err(dn_text, e.to_string()))?;
        if ndn.is_empty() {
            return Err(entry_err(dn_text, "the root DSE comes from the persona"));
        }
        if self.by_ndn.contains_key(ndn.as_str()) {
            return Err(entry_err(dn_text, "duplicate DN"));
        }
        if !self.naming_contexts.iter().any(|nc| dn::is_under(&ndn, nc)) {
            return Err(entry_err(dn_text, "outside every naming context"));
        }
        let mut waits = None;
        let parent = if self.naming_contexts.contains(&ndn) {
            NO_PARENT
        } else {
            let (_, p) = dn::split_first(&ndn);
            match self.by_ndn.get(p) {
                Some(&id) => id,
                None if self.any_order => {
                    waits = Some(p.to_owned());
                    NO_PARENT
                }
                None => return Err(entry_err(dn_text, "parent entry missing")),
            }
        };
        let mut attrs: Vec<Attribute> = Vec::with_capacity(attributes.len());
        for (name, values) in attributes {
            // A type, then its options (`description;lang-fr`): the variant is an
            // attribute of its own.
            let well_formed = name.split(';').all(|part| {
                !part.is_empty()
                    && part
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"-._".contains(&b))
            });
            if !well_formed {
                return Err(entry_err(dn_text, format!("bad attribute name {name:?}")));
            }
            let key = self.schema.variant_key(&name);
            if let Some(existing) = attrs.iter_mut().find(|a| *a.key == *key) {
                existing.values.extend(values);
                continue;
            }
            let name = self.intern(&name);
            let key = self.intern(&key);
            attrs.push(Attribute { name, key, values });
        }
        let id = u32::try_from(self.entries.len()).map_err(|_| entry_err(dn_text, "id"))?;
        self.entries.push(Entry {
            dn: dn_text.into(),
            ndn: ndn.clone().into(),
            attributes: attrs,
            token: token.map(Into::into),
        });
        self.parent.push(parent);
        self.by_ndn.insert(ndn.into(), id);
        if let Some(p) = waits {
            self.pending.push((id, p));
        }
        Ok(id)
    }

    /// Adds an entry with unmarked byte values.
    pub fn add(
        &mut self,
        dn_text: &str,
        attributes: Vec<(&str, Vec<&[u8]>)>,
    ) -> Result<EntryId, StoreError> {
        let attrs = attributes
            .into_iter()
            .map(|(n, vs)| (n.to_owned(), vs.into_iter().map(Value::new).collect()))
            .collect();
        self.add_entry(dn_text, attrs, None)
    }

    /// Marks values of `attribute` on entry `dn_text` as honeytoken `token` (all values when
    /// `value` is `None`).
    pub fn mark_value_token(
        &mut self,
        dn_text: &str,
        attribute: &str,
        value: Option<&[u8]>,
        token: &str,
    ) -> Result<(), StoreError> {
        let ndn = self
            .schema
            .normalize_dn(dn_text.as_bytes())
            .map_err(|e| entry_err(dn_text, e.to_string()))?;
        let key = self.schema.variant_key(attribute);
        let id = *self
            .by_ndn
            .get(ndn.as_str())
            .ok_or_else(|| entry_err(dn_text, "no such entry"))?;
        let e = self
            .entries
            .get_mut(id as usize)
            .ok_or_else(|| entry_err(dn_text, "no such entry"))?;
        let a = e
            .get_mut(&key)
            .ok_or_else(|| entry_err(dn_text, format!("no attribute {attribute}")))?;
        let mut marked = false;
        for v in &mut a.values {
            if value.is_none_or(|x| *x == *v.bytes) {
                v.token = Some(token.into());
                marked = true;
            }
        }
        if marked {
            Ok(())
        } else {
            Err(entry_err(dn_text, "no matching value"))
        }
    }

    /// Declares a constructed attribute.
    pub fn constructed(&mut self, rule: ConstructedRule) {
        self.constructed.push(rule);
    }

    /// Declares an equality/prefix index on `attribute`.
    pub fn index(&mut self, attribute: &str) {
        let k = self.schema.canonical(attribute);
        if !self.index_keys.contains(&k) {
            self.index_keys.push(k);
        }
    }

    /// Finishes the directory: builds child lists, back-links and indexes.
    pub fn build(mut self) -> Result<MemDirectory, StoreError> {
        for (id, p) in std::mem::take(&mut self.pending) {
            let parent = self.by_ndn.get(p.as_str()).copied().ok_or_else(|| {
                let dn = self
                    .entries
                    .get(id as usize)
                    .map(|e| e.dn.to_string())
                    .unwrap_or_default();
                entry_err(&dn, "parent entry missing")
            })?;
            if let Some(slot) = self.parent.get_mut(id as usize) {
                *slot = parent;
            }
        }
        for nc in &self.naming_contexts {
            if !self.by_ndn.contains_key(nc.as_str()) {
                return Err(StoreError::Descriptor(format!(
                    "naming context {nc} has no entry"
                )));
            }
        }
        for r in &self.constructed {
            if let ConstructedRule::Value { value, .. } = r {
                value
                    .validate()
                    .map_err(|e| StoreError::Descriptor(e.to_string()))?;
            }
            if let ConstructedRule::Transitive { max_depth, .. } = r
                && *max_depth > 64
            {
                return Err(StoreError::Descriptor(
                    "transitive max_depth above 64".into(),
                ));
            }
        }
        let n = self.entries.len();
        let mut children: Vec<Vec<u32>> = vec![Vec::new(); n];
        let mut roots = Vec::new();
        for (i, &p) in self.parent.iter().enumerate() {
            let id = i as u32;
            if p == NO_PARENT {
                roots.push(id);
            } else if let Some(c) = children.get_mut(p as usize) {
                c.push(id);
            }
        }
        let mut dir = MemDirectory {
            schema: self.schema,
            naming_contexts: self.naming_contexts,
            entries: self.entries,
            parent: self.parent,
            children,
            roots,
            by_ndn: self.by_ndn,
            constructed: self.constructed,
            backlinks: HashMap::new(),
            indexes: HashMap::new(),
        };
        // Back-links.
        for (ri, rule) in dir.constructed.iter().enumerate() {
            if let ConstructedRule::BackLink { forward, .. } = rule {
                let fkey = dir.schema.canonical(forward);
                let mut map: HashMap<u32, Vec<u32>> = HashMap::new();
                for (i, e) in dir.entries.iter().enumerate() {
                    if let Some(a) = e.get(&fkey) {
                        for v in &a.values {
                            if let Ok(t) = dir.schema.normalize_dn(&v.bytes)
                                && let Some(&tid) = dir.by_ndn.get(t.as_str())
                            {
                                let list = map.entry(tid).or_default();
                                if list.last() != Some(&(i as u32)) {
                                    list.push(i as u32);
                                }
                            }
                        }
                    }
                }
                dir.backlinks.insert(ri, map);
            }
        }
        // Indexes. They hold what an entry stores, and an index may only narrow a search: an
        // attribute that has constructed values as well is not indexed.
        for key in self.index_keys {
            if dir
                .constructed
                .iter()
                .any(|r| dir.schema.canonical(r.attribute()) == key)
            {
                continue;
            }
            let mut idx: BTreeMap<Vec<u8>, Vec<u32>> = BTreeMap::new();
            for (i, e) in dir.entries.iter().enumerate() {
                // A type is looked for in the variants holding its options as well.
                let of_type = |a: &&Attribute| {
                    a.key
                        .strip_prefix(key.as_str())
                        .is_some_and(|rest| rest.is_empty() || rest.starts_with(';'))
                };
                for a in e.attributes.iter().filter(of_type) {
                    let listed: Vec<&[u8]> = a.values.iter().map(|v| &*v.bytes).collect();
                    // An entry has the superclasses of its classes, listed or not.
                    let implied = if key == OBJECT_CLASS_KEY {
                        dir.schema.implied_classes(&listed)
                    } else {
                        Vec::new()
                    };
                    for v in listed
                        .into_iter()
                        .chain(implied.iter().map(|c| c.as_bytes()))
                    {
                        if let Some(nv) = dir.schema.normalize(&key, v) {
                            let list = idx.entry(nv).or_default();
                            if list.last() != Some(&(i as u32)) {
                                list.push(i as u32);
                            }
                        }
                    }
                }
            }
            dir.indexes.insert(key, idx);
        }
        Ok(dir)
    }
}

/// An in-memory [`DirectoryStore`].
#[derive(Debug)]
pub struct MemDirectory {
    schema: Schema,
    naming_contexts: Vec<String>,
    entries: Vec<Entry>,
    parent: Vec<u32>,
    children: Vec<Vec<u32>>,
    roots: Vec<u32>,
    by_ndn: HashMap<Box<str>, u32>,
    constructed: Vec<ConstructedRule>,
    backlinks: HashMap<usize, HashMap<u32, Vec<u32>>>,
    indexes: HashMap<String, BTreeMap<Vec<u8>, Vec<u32>>>,
}

fn spec_values(dn_text: &str, v: &OneOrMany) -> Result<Vec<Value>, StoreError> {
    let list: Vec<&ValueSpec> = match v {
        OneOrMany::One(x) => vec![x],
        OneOrMany::Many(xs) => xs.iter().collect(),
    };
    let mut out = Vec::with_capacity(list.len());
    for s in list {
        s.validate()
            .map_err(|e| entry_err(dn_text, e.to_string()))?;
        if s.is_dynamic() {
            return Err(entry_err(
                dn_text,
                "dynamic values belong in constructed rules",
            ));
        }
        out.push(Value {
            bytes: s.render(SystemTime::UNIX_EPOCH).into_boxed_slice(),
            token: s.honeytoken().map(Into::into),
        });
    }
    Ok(out)
}

impl MemDirectory {
    /// Loads a descriptor.
    pub fn from_descriptor(d: &DirectoryDescriptor) -> Result<MemDirectory, StoreError> {
        let schema = Schema::from_descriptor(&d.schema)?;
        let mut b = MemDirectoryBuilder::new(schema, &d.naming_contexts)?;
        if d.any_order {
            b.any_order();
        }
        for r in &d.constructed {
            b.constructed(r.clone());
        }
        for k in &d.indexes {
            b.index(k);
        }
        for e in &d.entries {
            let mut attrs = Vec::with_capacity(e.attributes.len());
            for (name, vals) in &e.attributes {
                attrs.push((name.clone(), spec_values(&e.dn, vals)?));
            }
            b.add_entry(&e.dn, attrs, e.honeytoken.clone())?;
        }
        if let Some(text) = &d.ldif {
            crate::ldif::load_into(&mut b, text)?;
        }
        b.build()
    }

    /// Loads a YAML (or JSON) descriptor.
    pub fn from_yaml(text: &str) -> Result<MemDirectory, StoreError> {
        let d: DirectoryDescriptor =
            crate::yaml::from_str(text).map_err(|e| StoreError::Descriptor(e.to_string()))?;
        Self::from_descriptor(&d)
    }

    /// Loads LDIF content under `schema` and `naming_contexts`, with `constructed` rules and
    /// `indexes`.
    pub fn from_ldif(
        schema: &SchemaDescriptor,
        naming_contexts: &[String],
        constructed: &[ConstructedRule],
        indexes: &[String],
        text: &str,
    ) -> Result<MemDirectory, StoreError> {
        let mut b = MemDirectoryBuilder::new(Schema::from_descriptor(schema)?, naming_contexts)?;
        for r in constructed {
            b.constructed(r.clone());
        }
        for k in indexes {
            b.index(k);
        }
        crate::ldif::load_into(&mut b, text)?;
        b.build()
    }

    /// Values (stored, then non-transitive constructed) of `key` on entry `id`.
    fn values_for_chain(&self, id: EntryId, key: &str, now: SystemTime) -> Vec<Vec<u8>> {
        let mut out: Vec<Vec<u8>> = self
            .entries
            .get(id as usize)
            .and_then(|e| e.get(key))
            .map(|a| a.values.iter().map(|v| v.bytes.to_vec()).collect())
            .unwrap_or_default();
        for (ri, r) in self.constructed.iter().enumerate() {
            if !matches!(r, ConstructedRule::Transitive { .. })
                && self.schema.canonical(r.attribute()) == key
            {
                out.extend(self.constructed_values(id, ri, now));
            }
        }
        out
    }

    /// Rough heap size of the loaded entries (for capacity planning and tests).
    pub fn approx_bytes(&self) -> usize {
        self.entries.iter().map(Entry::approx_bytes).sum::<usize>()
            + self.by_ndn.keys().map(|k| k.len() + 48).sum::<usize>()
            + self
                .indexes
                .values()
                .flat_map(|m| m.iter())
                .map(|(k, v)| k.len() + v.len() * 4 + 64)
                .sum::<usize>()
    }
}

impl DirectoryStore for MemDirectory {
    fn schema(&self) -> &Schema {
        &self.schema
    }

    fn naming_contexts(&self) -> &[String] {
        &self.naming_contexts
    }

    fn lookup(&self, ndn: &str) -> Option<EntryId> {
        self.by_ndn.get(ndn).copied()
    }

    fn entry(&self, id: EntryId) -> Option<&Entry> {
        self.entries.get(id as usize)
    }

    fn parent(&self, id: EntryId) -> Option<EntryId> {
        self.parent
            .get(id as usize)
            .copied()
            .filter(|&p| p != NO_PARENT)
    }

    fn children(&self, id: EntryId) -> Vec<EntryId> {
        self.children.get(id as usize).cloned().unwrap_or_default()
    }

    fn subtree(&self, id: EntryId, out: &mut Vec<EntryId>) {
        if self.entries.get(id as usize).is_none() {
            return;
        }
        let start = out.len();
        if self.roots.len() == 1 && self.roots.first() == Some(&id) {
            // The whole store is this subtree: ids are already in order.
            out.extend(0..self.entries.len() as u32);
            return;
        }
        let mut stack = vec![id];
        while let Some(x) = stack.pop() {
            out.push(x);
            if let Some(c) = self.children.get(x as usize) {
                stack.extend(c.iter().rev());
            }
        }
        if let Some(slice) = out.get_mut(start..) {
            slice.sort_unstable();
        }
    }

    fn index_lookup(&self, key: &str, query: IndexQuery<'_>) -> Option<Vec<EntryId>> {
        let idx = self.indexes.get(key)?;
        Some(match query {
            IndexQuery::Equal(v) => idx.get(v).cloned().unwrap_or_default(),
            IndexQuery::Prefix(p) => {
                let mut out = Vec::new();
                for (k, ids) in idx.range(p.to_vec()..) {
                    if !k.starts_with(p) {
                        break;
                    }
                    out.extend_from_slice(ids);
                }
                out.sort_unstable();
                out.dedup();
                out
            }
        })
    }

    fn constructed_rules(&self) -> &[ConstructedRule] {
        &self.constructed
    }

    fn constructed_values(&self, id: EntryId, rule: usize, now: SystemTime) -> Vec<Vec<u8>> {
        let (Some(r), Some(e)) = (self.constructed.get(rule), self.entries.get(id as usize)) else {
            return Vec::new();
        };
        match r {
            ConstructedRule::BackLink { .. } => self
                .backlinks
                .get(&rule)
                .and_then(|m| m.get(&id))
                .map(|ids| {
                    ids.iter()
                        .filter_map(|&s| self.entries.get(s as usize))
                        .map(|s| s.dn.as_bytes().to_vec())
                        .collect()
                })
                .unwrap_or_default(),
            ConstructedRule::Transitive {
                via,
                collect,
                max_depth,
                include_self,
                ..
            } => {
                let via_key = self.schema.canonical(via);
                let collect_key = self.schema.canonical(collect);
                let mut seen: HashSet<u32> = HashSet::new();
                let mut queue = VecDeque::new();
                let mut out = Vec::new();
                seen.insert(id);
                queue.push_back((id, 0u32));
                while let Some((x, depth)) = queue.pop_front() {
                    if x != id || *include_self {
                        out.extend(self.values_for_chain(x, &collect_key, now));
                    }
                    if depth >= *max_depth || seen.len() >= MAX_TRANSITIVE_NODES {
                        continue;
                    }
                    for v in self.values_for_chain(x, &via_key, now) {
                        if let Ok(t) = self.schema.normalize_dn(&v)
                            && let Some(&tid) = self.by_ndn.get(t.as_str())
                            && seen.len() < MAX_TRANSITIVE_NODES
                            && seen.insert(tid)
                        {
                            queue.push_back((tid, depth + 1));
                        }
                    }
                }
                out
            }
            ConstructedRule::Value {
                value,
                object_class,
                ..
            } => {
                if let Some(oc) = object_class {
                    let has = e.get("objectclass").is_some_and(|a| {
                        a.values
                            .iter()
                            .any(|v| v.bytes.eq_ignore_ascii_case(oc.as_bytes()))
                    });
                    if !has {
                        return Vec::new();
                    }
                }
                vec![value.render(now)]
            }
            ConstructedRule::Dn { .. } => vec![e.dn.as_bytes().to_vec()],
            ConstructedRule::HasSubordinates {
                true_value,
                false_value,
                except_object_class,
                ..
            } => {
                if let Some(oc) = except_object_class
                    && e.get("objectclass").is_some_and(|a| {
                        a.values
                            .iter()
                            .any(|v| v.bytes.eq_ignore_ascii_case(oc.as_bytes()))
                    })
                {
                    return Vec::new();
                }
                let has = self
                    .children
                    .get(id as usize)
                    .is_some_and(|c| !c.is_empty());
                vec![
                    if has { true_value } else { false_value }
                        .as_bytes()
                        .to_vec(),
                ]
            }
        }
    }

    fn len(&self) -> usize {
        self.entries.len()
    }
}

/// Whether `syntax` values are DNs (used to validate in-chain rules).
pub fn is_dn_syntax(s: Syntax) -> bool {
    s == Syntax::Dn
}
