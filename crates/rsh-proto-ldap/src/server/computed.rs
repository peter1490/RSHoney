//! Attributes a directory service works out for each reader instead of storing them, such
//! as the constructed attributes of Active Directory. The persona declares them in
//! `search.computed`; a search returns one only when its selection names it, the filter
//! never matches one, and a stored attribute of the same name is returned as stored.
//!
//! Those about classes (`class_attributes`, `writable_attributes`, `child_classes`) are
//! read from the class and attribute definitions under `search.class_schema`, the schema
//! partition of the persona's own directory.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use crate::dn;
use crate::events::IdentityClass;
use crate::persona::{ComputedAttribute, ComputedPlace, ComputedSource};
use crate::schema::{Schema, parse_int};
use crate::store::{DirectoryStore, Entry};

use super::{Conn, lossy};

/// Most definitions read from a schema partition.
const MAX_DEFINITIONS: usize = 20_000;

#[derive(Default)]
struct ClassDef {
    name: String,
    sup: String,
    aux: Vec<String>,
    attributes: Vec<String>,
    superiors: Vec<String>,
    structural: bool,
    system_only: bool,
    rdn: Option<String>,
    category: Option<String>,
    hidden: bool,
    /// The mandatory attributes the class itself adds.
    required: Vec<String>,
    /// The auxiliary classes every entry of the class has (`systemAuxiliaryClass`).
    always_aux: Vec<String>,
}

/// What the schema partition says about an attribute's values.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct AttributeValues {
    /// `oMSyntax`.
    pub syntax: i128,
    pub lower: Option<i128>,
    pub upper: Option<i128>,
}

/// The classes and attribute definitions of a schema partition; names are matched without
/// regard to case.
#[derive(Default)]
pub(crate) struct ClassTable {
    classes: HashMap<String, ClassDef>,
    /// Attributes no client writes: system only, constructed, or a back link.
    unwritable: HashSet<String>,
    values: HashMap<String, AttributeValues>,
}

fn texts(e: &Entry, schema: &Schema, name: &str) -> Vec<String> {
    e.get(&schema.canonical(name))
        .map(|a| a.values.iter().map(|v| lossy(&v.bytes)).collect())
        .unwrap_or_default()
}

fn text(e: &Entry, schema: &Schema, name: &str) -> Option<String> {
    texts(e, schema, name).into_iter().next()
}

impl ClassTable {
    pub(crate) fn build(store: &dyn DirectoryStore, base: &str) -> Self {
        let schema = store.schema();
        let mut out = Self::default();
        let Ok(ndn) = schema.normalize_dn(base.as_bytes()) else {
            return out;
        };
        let Some(root) = store.lookup(&ndn) else {
            return out;
        };
        let mut ids = Vec::new();
        store.subtree(root, &mut ids);
        for e in ids
            .into_iter()
            .take(MAX_DEFINITIONS)
            .filter_map(|i| store.entry(i))
        {
            let Some(name) = text(e, schema, "lDAPDisplayName") else {
                continue;
            };
            let is = |class: &str| {
                texts(e, schema, "objectClass")
                    .iter()
                    .any(|c| c.eq_ignore_ascii_case(class))
            };
            let flag = |a: &str| text(e, schema, a).is_some_and(|v| v.eq_ignore_ascii_case("TRUE"));
            if is("classSchema") {
                let many = |names: &[&str]| -> Vec<String> {
                    names.iter().flat_map(|n| texts(e, schema, n)).collect()
                };
                // objectClassCategory: 0 (88 class) and 1 (structural) can be created.
                let category =
                    text(e, schema, "objectClassCategory").and_then(|v| parse_int(v.as_bytes()));
                out.classes.insert(
                    name.to_ascii_lowercase(),
                    ClassDef {
                        sup: text(e, schema, "subClassOf")
                            .unwrap_or_default()
                            .to_ascii_lowercase(),
                        aux: many(&["auxiliaryClass", "systemAuxiliaryClass"]),
                        attributes: many(&[
                            "mustContain",
                            "mayContain",
                            "systemMustContain",
                            "systemMayContain",
                        ]),
                        superiors: many(&["possSuperiors", "systemPossSuperiors"]),
                        structural: matches!(category, Some(0 | 1)),
                        system_only: flag("systemOnly"),
                        rdn: text(e, schema, "rDNAttID"),
                        category: text(e, schema, "defaultObjectCategory"),
                        hidden: flag("defaultHidingValue"),
                        required: many(&["mustContain", "systemMustContain"]),
                        always_aux: many(&["systemAuxiliaryClass"]),
                        name,
                    },
                );
            } else if is("attributeSchema") {
                let bound = |a: &str| text(e, schema, a).and_then(|v| parse_int(v.as_bytes()));
                let number = |a: &str| bound(a).unwrap_or(0);
                out.values.insert(
                    name.to_ascii_lowercase(),
                    AttributeValues {
                        syntax: number("oMSyntax"),
                        lower: bound("rangeLower"),
                        upper: bound("rangeUpper"),
                    },
                );
                // systemFlags 4: constructed; an odd linkID: a back link.
                if flag("systemOnly") || number("systemFlags") & 4 != 0 || number("linkID") & 1 == 1
                {
                    out.unwritable.insert(name.to_ascii_lowercase());
                }
            }
        }
        out
    }

    /// `names` and every superclass of them.
    fn chain<'n>(&self, names: impl IntoIterator<Item = &'n str>) -> Vec<&ClassDef> {
        self.closure(names, false)
    }

    fn closure<'n>(
        &self,
        names: impl IntoIterator<Item = &'n str>,
        auxiliaries: bool,
    ) -> Vec<&ClassDef> {
        let mut seen: HashSet<String> = HashSet::new();
        let mut queue: Vec<String> = names.into_iter().map(str::to_ascii_lowercase).collect();
        let mut out = Vec::new();
        while let Some(n) = queue.pop() {
            if !seen.insert(n.clone()) {
                continue;
            }
            if let Some(c) = self.classes.get(&n) {
                out.push(c);
                queue.push(c.sup.clone());
                if auxiliaries {
                    queue.extend(c.aux.iter().map(|a| a.to_ascii_lowercase()));
                }
            }
        }
        out
    }

    /// Every attribute the classes (their superclasses and auxiliary classes included) may
    /// or must hold, in alphabetical order without regard to case.
    pub(crate) fn attributes(&self, classes: &[String]) -> Vec<&str> {
        let all: BTreeMap<String, &str> = self
            .closure(classes.iter().map(String::as_str), true)
            .into_iter()
            .flat_map(|c| &c.attributes)
            .map(|a| (a.to_lowercase(), a.as_str()))
            .collect();
        all.into_values().collect()
    }

    fn class(&self, name: &str) -> Option<&ClassDef> {
        self.classes.get(&name.to_ascii_lowercase())
    }

    /// The attribute an entry of the class is named by (inherited).
    pub(crate) fn rdn_attribute(&self, class: &str) -> Option<&str> {
        self.superclasses(class)
            .into_iter()
            .rev()
            .find_map(|c| self.class(c)?.rdn.as_deref())
    }

    /// The `objectCategory` of a new entry of the class.
    pub(crate) fn category(&self, class: &str) -> Option<&str> {
        self.class(class)?.category.as_deref()
    }

    pub(crate) fn hidden_by_default(&self, class: &str) -> bool {
        self.class(class).is_some_and(|c| c.hidden)
    }

    /// Whether the table lists `class` (anything, without a table).
    pub(crate) fn knows(&self, class: &str) -> bool {
        self.classes.is_empty() || self.class(class).is_some()
    }

    pub(crate) fn values(&self, attribute: &str) -> Option<AttributeValues> {
        self.values.get(&attribute.to_ascii_lowercase()).copied()
    }

    /// The listed classes among `names` that can name an entry (categories 0 and 1).
    pub(crate) fn structural<'n>(&self, names: impl IntoIterator<Item = &'n str>) -> Vec<&str> {
        names
            .into_iter()
            .filter_map(|n| self.class(n))
            .filter(|c| c.structural)
            .map(|c| c.name.as_str())
            .collect()
    }

    /// Whether `class` is `of` or one of its superclasses.
    pub(crate) fn is_superclass(&self, class: &str, of: &str) -> bool {
        self.superclasses(of)
            .iter()
            .any(|c| c.eq_ignore_ascii_case(class))
    }

    /// The attributes an entry of these classes must hold: those of the classes, their
    /// superclasses and system auxiliary classes, in alphabetical order without regard to
    /// case.
    pub(crate) fn required(&self, classes: &[String]) -> Vec<&str> {
        let mut seen: HashSet<String> = HashSet::new();
        let mut queue: Vec<String> = classes.iter().map(|c| c.to_ascii_lowercase()).collect();
        let mut all: BTreeMap<String, &str> = BTreeMap::new();
        while let Some(n) = queue.pop() {
            if !seen.insert(n.clone()) {
                continue;
            }
            if let Some(c) = self.classes.get(&n) {
                all.extend(c.required.iter().map(|a| (a.to_lowercase(), a.as_str())));
                queue.push(c.sup.clone());
                queue.extend(c.always_aux.iter().map(|a| a.to_ascii_lowercase()));
            }
        }
        all.into_values().collect()
    }

    pub(crate) fn writable(&self, attribute: &str) -> bool {
        !self.unwritable.contains(&attribute.to_ascii_lowercase())
    }

    /// The classes an entry of these classes can have children of.
    pub(crate) fn children(&self, classes: &[String]) -> Vec<&str> {
        let parents: HashSet<String> = self
            .chain(classes.iter().map(String::as_str))
            .into_iter()
            .map(|c| c.name.to_ascii_lowercase())
            .collect();
        let found: BTreeSet<&str> = self
            .classes
            .values()
            .filter(|c| c.structural && !c.system_only)
            .filter(|c| {
                self.chain([c.name.as_str()]).iter().any(|s| {
                    s.superiors
                        .iter()
                        .any(|p| parents.contains(&p.to_ascii_lowercase()))
                })
            })
            .map(|c| c.name.as_str())
            .collect();
        found.into_iter().collect()
    }

    /// Superclasses first, down to `class`.
    pub(crate) fn superclasses(&self, class: &str) -> Vec<&str> {
        let mut out = Vec::new();
        let mut at = class.to_ascii_lowercase();
        while let Some(c) = self.classes.get(&at) {
            out.push(c.name.as_str());
            if c.sup == at || out.len() > 32 {
                break;
            }
            at.clone_from(&c.sup);
        }
        out.reverse();
        out
    }
}

/// The DNS-like path of a DN: the trailing domain components joined with dots, then the
/// other RDN values from the root down, separated by slashes.
fn canonical_name(schema: &Schema, dn_text: &str) -> Option<String> {
    let parsed = schema.parse_dn(dn_text.as_bytes()).ok()?;
    let mut values = Vec::new();
    for rdn in &parsed.rdns {
        let ava = rdn.first()?;
        let dc = ava.attr.eq_ignore_ascii_case("dc");
        values.push((dc, lossy(&ava.value).replace('/', "\\/")));
    }
    let domain_at = values.iter().rposition(|(dc, _)| !dc).map_or(0, |i| i + 1);
    let join = |v: &[(bool, String)], sep: &str| -> String {
        v.iter()
            .map(|(_, s)| s.as_str())
            .collect::<Vec<_>>()
            .join(sep)
    };
    let (path, domain) = values.split_at_mut(domain_at);
    path.reverse();
    Some(format!("{}/{}", join(domain, "."), join(path, "/")))
}

impl Conn {
    pub(super) fn class_table(&self) -> &ClassTable {
        self.classes
            .get_or_init(|| match &self.p.search.class_schema {
                Some(base) => ClassTable::build(self.h.directory(), base),
                None => ClassTable::default(),
            })
    }

    /// The values of computed attribute `c` for `e`, as the bound identity sees them;
    /// `None` where it is not returned (a child class list can be returned empty).
    pub(super) fn computed_values(
        &self,
        store: &dyn DirectoryStore,
        c: &ComputedAttribute,
        e: &Entry,
    ) -> Option<Vec<Vec<u8>>> {
        let stored = e.get(&store.schema().canonical(&c.name));
        if let Some(a) = stored {
            return Some(a.values.iter().map(|v| v.bytes.to_vec()).collect());
        }
        let values = self.derived_values(store, c, e);
        // An entry nothing can be a child of lists no classes, and still has the attribute.
        let listed = matches!(
            c.source,
            ComputedSource::ChildClasses {
                privileged_only: false
            }
        );
        (listed || !values.is_empty()).then_some(values)
    }

    fn derived_values(
        &self,
        store: &dyn DirectoryStore,
        c: &ComputedAttribute,
        e: &Entry,
    ) -> Vec<Vec<u8>> {
        let schema = store.schema();
        let classes = || texts(e, schema, "objectClass");
        let privileged = self.identity.class() == IdentityClass::Privileged;
        let owned = |v: Vec<&str>| -> Vec<Vec<u8>> {
            v.into_iter().map(|s| s.as_bytes().to_vec()).collect()
        };
        let is_class = |class: &str| classes().iter().any(|c| c.eq_ignore_ascii_case(class));
        let stored = |name: &str| -> Vec<Vec<u8>> {
            e.get(&schema.canonical(name))
                .map(|a| a.values.iter().map(|v| v.bytes.to_vec()).collect())
                .unwrap_or_default()
        };
        match &c.source {
            ComputedSource::ClassAttributes => owned(self.class_table().attributes(&classes())),
            ComputedSource::WritableAttributes => {
                let own = self.bound_ndn.as_deref() == Some(&*e.ndn);
                let created = self.created_it(e);
                if !privileged && !own && !created {
                    return Vec::new();
                }
                let table = self.class_table();
                owned(
                    table
                        .attributes(&classes())
                        .into_iter()
                        .filter(|a| {
                            table.writable(a)
                                && (created
                                    || self.may_write(schema, &e.ndn, Some(&schema.canonical(a))))
                        })
                        .collect(),
                )
            }
            ComputedSource::ChildClasses { privileged_only } => {
                if *privileged_only && !privileged {
                    return Vec::new();
                }
                owned(self.class_table().children(&classes()))
            }
            ComputedSource::ByReader {
                privileged: yes,
                other,
                creator,
            } => {
                let value = match creator {
                    _ if privileged => yes,
                    Some(c) if self.created_it(e) => c,
                    _ => other,
                };
                vec![value.clone().into_bytes()]
            }
            ComputedSource::Rid {
                attribute,
                object_class,
            } => {
                if !is_class(object_class) {
                    return Vec::new();
                }
                // A SID: revision, count, authority, then 32-bit sub-authorities; the
                // last one is the relative identifier.
                stored(attribute)
                    .first()
                    .filter(|v| v.len() >= 12)
                    .and_then(|v| v.last_chunk::<4>())
                    .map(|b| vec![u32::from_le_bytes(*b).to_string().into_bytes()])
                    .unwrap_or_default()
            }
            ComputedSource::ParentValue { attribute } => {
                if store.naming_contexts().iter().any(|nc| *nc == *e.ndn) {
                    return Vec::new();
                }
                let (_, parent) = dn::split_first(&e.ndn);
                store
                    .lookup(parent)
                    .and_then(|id| store.entry(id))
                    .and_then(|p| p.get(&schema.canonical(attribute)))
                    .map(|a| a.values.iter().map(|v| v.bytes.to_vec()).collect())
                    .unwrap_or_default()
            }
            ComputedSource::Groups {
                of,
                identifier,
                type_attribute,
                any_bits,
            } => stored(of)
                .into_iter()
                .filter(|sid| {
                    let Some(bits) = any_bits else {
                        return true;
                    };
                    let key = schema.canonical(identifier);
                    let found = store.index_lookup(&key, crate::store::IndexQuery::Equal(sid));
                    found.unwrap_or_default().into_iter().any(|id| {
                        store
                            .entry(id)
                            .and_then(|g| text(g, schema, type_attribute))
                            .and_then(|v| parse_int(v.as_bytes()))
                            .is_some_and(|t| t & i128::from(*bits) != 0)
                    })
                })
                .collect(),
            ComputedSource::Copy { of } => stored(of),
            ComputedSource::ClassChain => classes()
                .last()
                .map(|c| owned(self.class_table().superclasses(c)))
                .unwrap_or_default(),
            ComputedSource::CanonicalName => canonical_name(schema, &e.dn)
                .map(|n| vec![n.into_bytes()])
                .unwrap_or_default(),
            ComputedSource::Constant { value } => vec![value.clone().into_bytes()],
        }
    }

    /// The persona's computed attributes that the selection names, in the order they are
    /// returned: the leading ones, then (after the stored ones) the trailing, the requested
    /// ones in the order asked, and the final ones. A stored attribute keeps its place
    /// unless it is listed as a requested one.
    pub(super) fn computed_order<'p>(
        &'p self,
        schema: &Schema,
        e: &Entry,
        position: impl Fn(&str) -> Option<usize>,
    ) -> Vec<(ComputedPlace, usize, &'p ComputedAttribute)> {
        let mut out: Vec<(ComputedPlace, usize, &ComputedAttribute)> = self
            .p
            .search
            .computed
            .iter()
            .enumerate()
            .filter_map(|(i, c)| {
                let key = schema.canonical(&c.name);
                let at = position(&key)?;
                if c.place != ComputedPlace::Requested && e.get(&key).is_some() {
                    return None;
                }
                let order = if c.place == ComputedPlace::Requested {
                    at
                } else {
                    i
                };
                Some((c.place, order, c))
            })
            .collect();
        out.sort_by_key(|(place, order, _)| (*place, *order));
        out
    }
}
