//! Names for directory objects other than their DN, as Active Directory accepts and writes
//! them: a base of `<GUID=...>`, `<SID=...>` or `<WKGUID=...,dn>`, and DNs written
//! `<GUID=...>;<SID=...>;dn` when the extended-DN control asks for it.
//!
//! Which attributes hold the identifiers, and what a name that stands for nothing is
//! answered, come from the persona ([`ObjectIdentifiers`](crate::persona::ObjectIdentifiers)).

use crate::persona::ObjectIdentifiers;
use crate::store::{DirectoryStore, Entry, EntryId};

/// What a base written in angle brackets stands for.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum BaseForm {
    /// The normalised DN of the entry it names.
    Entry(String),
    /// A well-formed identifier of no entry.
    Unknown,
    /// A GUID, SID or well-known GUID that does not read.
    Malformed,
    /// Another word than `GUID`, `SID` or `WKGUID`.
    UnknownForm,
    /// The well-known form names a container that does not exist.
    NoContainer(String),
}

/// Whether `base` is written in angle brackets.
pub(crate) fn is_angle_form(base: &[u8]) -> bool {
    base.first() == Some(&b'<') && base.last() == Some(&b'>')
}

/// The entry a bracketed base names.
pub(crate) fn resolve_base(
    store: &dyn DirectoryStore,
    ids: &ObjectIdentifiers,
    base: &[u8],
) -> BaseForm {
    let Some(inner) = base
        .strip_prefix(b"<")
        .and_then(|b| b.strip_suffix(b">"))
        .and_then(|b| std::str::from_utf8(b).ok())
    else {
        return BaseForm::UnknownForm;
    };
    let Some((word, rest)) = inner.split_once('=') else {
        return BaseForm::UnknownForm;
    };
    if word.eq_ignore_ascii_case("GUID") {
        let Some(raw) = parse_guid(rest) else {
            return BaseForm::Malformed;
        };
        find_by(store, &ids.guid_attribute, &raw)
    } else if word.eq_ignore_ascii_case("SID") {
        let Some(raw) = crate::schema::TextForm::Sid.decode(rest.as_bytes()) else {
            return BaseForm::Malformed;
        };
        find_by(store, &ids.sid_attribute, &raw)
    } else if word.eq_ignore_ascii_case("WKGUID") {
        well_known(store, ids, rest)
    } else {
        BaseForm::UnknownForm
    }
}

/// A GUID in its dashed form, or the 32 hex digits of its octets.
fn parse_guid(text: &str) -> Option<Vec<u8>> {
    if text.len() == 32 {
        return hex::decode(text).ok();
    }
    crate::schema::TextForm::Guid.decode(text.as_bytes())
}

/// Every entry of the directory, partition by partition.
fn all_entries(store: &dyn DirectoryStore) -> Vec<EntryId> {
    let mut ids = Vec::new();
    for nc in store.naming_contexts() {
        if let Some(root) = store.lookup(nc) {
            store.subtree(root, &mut ids);
        }
    }
    ids
}

/// The first value of `attribute` in `entry`.
fn first_value<'a>(
    store: &dyn DirectoryStore,
    entry: &'a Entry,
    attribute: &str,
) -> Option<&'a [u8]> {
    let key = store.schema().canonical(attribute);
    entry
        .get(&key)
        .and_then(|a| a.values.first())
        .map(|v| &*v.bytes)
}

fn find_by(store: &dyn DirectoryStore, attribute: &str, raw: &[u8]) -> BaseForm {
    all_entries(store)
        .into_iter()
        .filter_map(|id| store.entry(id))
        .find(|e| first_value(store, e, attribute) == Some(raw))
        .map_or(BaseForm::Unknown, |e| BaseForm::Entry(e.ndn.to_string()))
}

/// `<hex>,<container dn>`: the object the container lists under that well-known GUID.
fn well_known(store: &dyn DirectoryStore, ids: &ObjectIdentifiers, rest: &str) -> BaseForm {
    let Some((guid, container)) = rest.split_once(',') else {
        return BaseForm::Malformed;
    };
    if guid.len() != 32 || !guid.bytes().all(|b| b.is_ascii_hexdigit()) {
        return BaseForm::Malformed;
    }
    let schema = store.schema();
    let entry = schema
        .normalize_dn(container.as_bytes())
        .ok()
        .and_then(|n| store.lookup(&n))
        .and_then(|id| store.entry(id));
    let Some(entry) = entry else {
        return BaseForm::NoContainer(container.to_owned());
    };
    let key = schema.canonical(&ids.well_known_attribute);
    let prefix = format!("B:32:{}:", guid.to_ascii_uppercase());
    let target = entry.get(&key).and_then(|a| {
        a.values.iter().find_map(|v| {
            let text = std::str::from_utf8(&v.bytes).ok()?;
            let head = text.get(..prefix.len())?;
            head.eq_ignore_ascii_case(&prefix)
                .then(|| text.get(prefix.len()..))
                .flatten()
        })
    });
    match target.and_then(|t| schema.normalize_dn(t.as_bytes()).ok()) {
        Some(n) if store.lookup(&n).is_some() => BaseForm::Entry(n),
        _ => BaseForm::Unknown,
    }
}

/// The dashed text of a 16-octet GUID.
pub(crate) fn guid_text(raw: &[u8]) -> Option<String> {
    if raw.len() != 16 {
        return None;
    }
    let group = |range: std::ops::Range<usize>, little: bool| -> Option<String> {
        let mut bytes = raw.get(range)?.to_vec();
        if little {
            bytes.reverse();
        }
        Some(hex::encode(bytes))
    };
    Some(format!(
        "{}-{}-{}-{}-{}",
        group(0..4, true)?,
        group(4..6, true)?,
        group(6..8, true)?,
        group(8..10, false)?,
        group(10..16, false)?
    ))
}

/// The text of a binary SID.
pub(crate) fn sid_text(raw: &[u8]) -> Option<String> {
    let revision = *raw.first()?;
    let count = usize::from(*raw.get(1)?);
    let authority = raw
        .get(2..8)?
        .iter()
        .fold(0u64, |a, &b| (a << 8) | u64::from(b));
    let subs = raw.get(8..)?;
    if count > 15 || subs.len() != count.checked_mul(4)? {
        return None;
    }
    let mut out = format!("S-{revision}-{authority}");
    for sub in subs.chunks_exact(4) {
        let value = u32::from_le_bytes(sub.try_into().ok()?);
        out.push('-');
        out.push_str(&value.to_string());
    }
    Some(out)
}

/// `dn` with the identifiers of the entry it names in front, or `None` when it names no
/// entry or the entry has no GUID. `text` selects the string forms over hex.
pub(crate) fn extended_dn(
    store: &dyn DirectoryStore,
    ids: &ObjectIdentifiers,
    dn: &[u8],
    text: bool,
) -> Option<Vec<u8>> {
    let ndn = store.schema().normalize_dn(dn).ok()?;
    let entry = store.entry(store.lookup(&ndn)?)?;
    let guid = first_value(store, entry, &ids.guid_attribute)?;
    let guid = if text {
        guid_text(guid)?
    } else {
        hex::encode(guid)
    };
    let mut out = format!("<GUID={guid}>;").into_bytes();
    if let Some(sid) = first_value(store, entry, &ids.sid_attribute) {
        let sid = if text {
            sid_text(sid)?
        } else {
            hex::encode(sid)
        };
        out.extend_from_slice(format!("<SID={sid}>;").as_bytes());
    }
    out.extend_from_slice(dn);
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn guid_and_sid_text_round_trip() {
        let guid = "cbb80def-03d7-45cb-a9da-0aa0ecd83c0a";
        let raw = parse_guid(guid).unwrap();
        assert_eq!(hex::encode(&raw), "ef0db8cbd703cb45a9da0aa0ecd83c0a");
        assert_eq!(guid_text(&raw).as_deref(), Some(guid));
        assert_eq!(parse_guid("ef0db8cbd703cb45a9da0aa0ecd83c0a"), Some(raw));
        let sid = "S-1-5-21-1513571244-279055495-914368045-1103";
        let raw = crate::schema::TextForm::Sid.decode(sid.as_bytes()).unwrap();
        assert_eq!(sid_text(&raw).as_deref(), Some(sid));
    }

    #[test]
    fn angle_forms_are_recognised() {
        assert!(is_angle_form(b"<GUID=x>"));
        assert!(!is_angle_form(b"dc=a"));
        assert!(!is_angle_form(b"<"));
    }

    proptest! {
        #[test]
        fn readers_never_panic(bytes in proptest::collection::vec(any::<u8>(), 0..64), text in ".{0,48}") {
            let _ = guid_text(&bytes);
            let _ = sid_text(&bytes);
            let _ = parse_guid(&text);
            let _ = is_angle_form(&bytes);
        }
    }
}
