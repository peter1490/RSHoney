//! The directory entries of a world in a decoy's LDAP directory.
//!
//! A world's entries use neutral attribute keys (`account`, `display_name`, `member_of`…) and
//! kinds (`user`, `group`…). The attribute names, object classes and time format are the
//! directory product's, so the descriptor gives them ([`WorldDirectory`]). DNs under the
//! world's domain are rewritten to the naming context of the descriptor's own directory;
//! entries the descriptor's directory already has keep priority.

use std::collections::{BTreeMap, BTreeSet};

use rsh_proto_ldap::schema::Schema;
use rsh_proto_ldap::store::{DirectoryDescriptor, DirectoryStore, MemDirectory};
use rsh_world::model::{AttrValue, DirectoryEntry, DirectoryKind};
use serde::{Deserialize, Serialize};
use serde_yaml_ng::{Mapping, Value};

use super::logs::format_time;
use super::{Collection, DecoyWorld};

/// Most entries a world adds to a directory.
pub const MAX_WORLD_ENTRIES: usize = 100_000;
/// Seconds between 1601-01-01 and 1970-01-01.
const FILETIME_EPOCH: i64 = 11_644_473_600;

/// What a directory takes from the world.
#[derive(Clone, Debug, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct WorldDirectory {
    /// Roots: `directory`.
    pub roots: Vec<String>,
    /// Which attribute each neutral key becomes, in wire order. Keys not listed are left
    /// out.
    pub attributes: Vec<AttributeRule>,
    /// Object classes by entry kind (`domain`, `organizational_unit`, `user`, `group`,
    /// `computer`, `service_account`). A kind without classes is left out.
    pub classes: BTreeMap<String, Vec<String>>,
    /// Name of the object class attribute.
    #[serde(default = "object_class")]
    pub object_class: String,
    /// Format of times (`%Y %m %d %H %M %S`, UTC), or `filetime` (100 ns units since 1601).
    #[serde(default)]
    pub time: Option<String>,
    /// How true and false are written.
    #[serde(default = "booleans")]
    pub booleans: [String; 2],
}

/// One attribute mapping.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AttributeRule {
    /// Neutral key of the world.
    pub from: String,
    /// Attribute name.
    pub to: String,
}

fn object_class() -> String {
    "objectClass".into()
}

fn booleans() -> [String; 2] {
    ["TRUE".into(), "FALSE".into()]
}

fn kind_name(k: DirectoryKind) -> &'static str {
    match k {
        DirectoryKind::Domain => "domain",
        DirectoryKind::OrganizationalUnit => "organizational_unit",
        DirectoryKind::User => "user",
        DirectoryKind::Group => "group",
        DirectoryKind::Computer => "computer",
        DirectoryKind::ServiceAccount => "service_account",
    }
}

/// Byte index of the first unescaped `c` in a DN string.
fn unescaped(text: &str, c: u8) -> Option<usize> {
    let mut escaped = false;
    for (i, b) in text.bytes().enumerate() {
        if escaped {
            escaped = false;
        } else if b == b'\\' {
            escaped = true;
        } else if b == c {
            return Some(i);
        }
    }
    None
}

/// Number of unescaped commas.
fn depth(dn: &str) -> usize {
    let mut n = 0;
    let mut rest = dn;
    while let Some(i) = unescaped(rest, b',') {
        n += 1;
        rest = rest.get(i.saturating_add(1)..).unwrap_or_default();
    }
    n
}

/// The attribute type and the unescaped value of the first RDN.
fn first_rdn(dn: &str) -> Option<(String, String)> {
    let rdn = dn.get(..unescaped(dn, b',').unwrap_or(dn.len()))?;
    let eq = unescaped(rdn, b'=')?;
    let name = rdn.get(..eq)?.trim().to_ascii_lowercase();
    let raw = rdn.get(eq.saturating_add(1)..)?;
    let mut value = String::with_capacity(raw.len());
    let mut chars = raw.chars();
    while let Some(c) = chars.next() {
        match c {
            '\\' => {
                if let Some(n) = chars.next() {
                    value.push(n);
                }
            }
            c => value.push(c),
        }
    }
    Some((name, value))
}

/// The domain part of the world's DNs.
fn world_base(view: &DecoyWorld) -> String {
    view.world()
        .content
        .directory
        .iter()
        .find(|e| e.kind == DirectoryKind::Domain)
        .map(|e| e.dn.clone())
        .unwrap_or_else(|| {
            view.world()
                .domains
                .forest
                .split('.')
                .map(|l| format!("DC={l}"))
                .collect::<Vec<_>>()
                .join(",")
        })
}

/// `dn` with the world's domain replaced by the naming context.
fn rebase(dn: &str, base: &str, context: &str) -> String {
    let Some(cut) = dn.len().checked_sub(base.len()) else {
        return dn.to_owned();
    };
    match (dn.get(..cut), dn.get(cut..)) {
        (Some(head), Some(tail))
            if tail.eq_ignore_ascii_case(base) && (head.is_empty() || head.ends_with(',')) =>
        {
            format!("{head}{context}")
        }
        _ => dn.to_owned(),
    }
}

fn render_time(format: Option<&str>, unix: i64) -> Result<String, String> {
    match format {
        None => Err("world.time is needed: it says how times are written".into()),
        Some("filetime") => Ok(unix
            .saturating_add(FILETIME_EPOCH)
            .max(0)
            .saturating_mul(10_000_000)
            .to_string()),
        Some(f) => Ok(format_time(f, unix, 0)),
    }
}

fn text_value(view: &DecoyWorld, text: String) -> Result<Value, String> {
    view.check_filled(&text, "a directory entry")?;
    match view.planted_in(&text) {
        None => Ok(Value::String(text)),
        Some(p) => {
            let mut m = Mapping::new();
            m.insert("rule".into(), "text".into());
            m.insert("text".into(), text.into());
            m.insert("honeytoken".into(), p.id.clone().into());
            Ok(Value::Mapping(m))
        }
    }
}

/// One world entry as descriptor data.
fn entry_value(
    view: &DecoyWorld,
    spec: &WorldDirectory,
    entry: &DirectoryEntry,
    classes: &[String],
    base: &str,
    context: &str,
) -> Result<(String, Value), String> {
    let dn = rebase(&entry.dn, base, context);
    let mut attributes = Mapping::new();
    attributes.insert(
        spec.object_class.clone().into(),
        Value::Sequence(classes.iter().map(|c| Value::String(c.clone())).collect()),
    );
    // The naming attribute must be in the entry.
    if let Some((name, value)) = first_rdn(&dn)
        && !spec
            .attributes
            .iter()
            .any(|r| r.to.eq_ignore_ascii_case(&name) && entry.attributes.contains_key(&r.from))
    {
        attributes.insert(name.into(), text_value(view, value)?);
    }
    for rule in &spec.attributes {
        let Some(values) = entry.attributes.get(&rule.from) else {
            continue;
        };
        let mut out = Vec::with_capacity(values.len());
        for v in values {
            let value = match v {
                AttrValue::Text(t) => text_value(view, t.clone())?,
                AttrValue::Time(t) => render_time(spec.time.as_deref(), t.unix_seconds())?.into(),
                AttrValue::Int(i) => i.to_string().into(),
                AttrValue::Bool(b) => {
                    let [yes, no] = &spec.booleans;
                    if *b { yes.clone() } else { no.clone() }.into()
                }
                AttrValue::Dn(d) => rebase(d, base, context).into(),
            };
            out.push(value);
        }
        if out.is_empty() {
            continue;
        }
        let key: Value = rule.to.clone().into();
        match attributes.get_mut(&key) {
            Some(Value::Sequence(existing)) => existing.extend(out),
            _ => {
                attributes.insert(key, Value::Sequence(out));
            }
        }
    }
    let mut m = Mapping::new();
    m.insert("dn".into(), dn.clone().into());
    m.insert("attributes".into(), Value::Mapping(attributes));
    Ok((dn, Value::Mapping(m)))
}

/// Adds the world's entries to `descriptor`, keeping the descriptor's own.
pub fn merge(
    view: &DecoyWorld,
    spec: &WorldDirectory,
    descriptor: &mut DirectoryDescriptor,
) -> Result<usize, String> {
    let selection = view.select(&spec.roots, &[Collection::Directory])?;
    if !selection.directory {
        return Err("world.roots does not take `directory`".into());
    }
    let schema = Schema::from_descriptor(&descriptor.schema).map_err(|e| e.to_string())?;
    let normalize = |dn: &str| {
        schema
            .normalize_dn(dn.as_bytes())
            .map_err(|e| format!("DN {dn:?}: {e}"))
    };
    let base = world_base(view);
    let base_key = normalize(&base)?;
    let mut context = None;
    for nc in &descriptor.naming_contexts {
        if normalize(nc)? == base_key {
            context = Some(nc.clone());
        }
    }
    let context = context.ok_or_else(|| {
        format!(
            "the world's domain `{base}` is no naming context of the directory ({}): use the \
             world's domain for the persona, or a directory of it",
            descriptor.naming_contexts.join("; ")
        )
    })?;

    // The descriptor's own entries (LDIF included), to know what it already has. A
    // descriptor that needs world parents does not load alone: then its `entries` decide.
    let have = MemDirectory::from_descriptor(descriptor).ok();
    let own_dns: BTreeSet<String> = descriptor
        .entries
        .iter()
        .map(|e| normalize(&e.dn))
        .collect::<Result<_, _>>()?;

    let mut world_entries: Vec<&DirectoryEntry> = view.world().content.directory.iter().collect();
    if world_entries.len() > MAX_WORLD_ENTRIES {
        return Err(format!(
            "the world's directory has more than {MAX_WORLD_ENTRIES} entries"
        ));
    }
    world_entries.sort_by_cached_key(|e| (depth(&e.dn), e.dn.to_lowercase()));
    let mut added = Vec::new();
    let mut present = own_dns.clone();
    for entry in world_entries {
        let Some(classes) = spec.classes.get(kind_name(entry.kind)) else {
            continue;
        };
        let (dn, value) = entry_value(view, spec, entry, classes, &base, &context)?;
        let key = normalize(&dn)?;
        if present.contains(&key) || have.as_ref().is_some_and(|d| d.lookup(&key).is_some()) {
            continue;
        }
        if key != base_key {
            let parent = dn
                .get(unescaped(&dn, b',').map_or(dn.len(), |i| i.saturating_add(1))..)
                .unwrap_or_default();
            let parent_key = normalize(parent)?;
            if !present.contains(&parent_key)
                && !have
                    .as_ref()
                    .is_some_and(|d| d.lookup(&parent_key).is_some())
            {
                return Err(format!(
                    "world entry `{dn}` has no parent in the directory: give classes for every \
                     kind above it"
                ));
            }
        }
        present.insert(key);
        let parsed =
            serde_yaml_ng::from_value(value).map_err(|e| format!("world entry `{dn}`: {e}"))?;
        added.push(parsed);
    }
    let count = added.len();

    // The descriptor's entries in their order, those waiting for a world parent after the
    // world's.
    let mut known: BTreeSet<String> = BTreeSet::new();
    let mut first = Vec::new();
    let mut later = Vec::new();
    for e in std::mem::take(&mut descriptor.entries) {
        let key = normalize(&e.dn)?;
        let parent =
            e.dn.get(unescaped(&e.dn, b',').map_or(e.dn.len(), |i| i.saturating_add(1))..)
                .unwrap_or_default();
        let parent_key = normalize(parent)?;
        if key == base_key || parent_key.is_empty() || known.contains(&parent_key) {
            known.insert(key);
            first.push(e);
        } else {
            later.push(e);
        }
    }
    descriptor.entries = first;
    descriptor.entries.extend(added);
    descriptor.entries.extend(later);
    Ok(count)
}
