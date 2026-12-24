//! Annotations of the server and of mailboxes: GETMETADATA and SETMETADATA (RFC 5464).

use std::collections::{BTreeMap, BTreeSet};
use std::ops::Bound;
use std::sync::Arc;

use bytes::Bytes;

use super::{R, Session, lossy, wire};
use crate::events::AnomalyKind;
use crate::persona::ImapMetadata;
use crate::store::{Annotations, StoreError};
use crate::template::Values;

/// How far below the named entries GETMETADATA looks (§4.2.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub(crate) enum Depth {
    #[default]
    Zero,
    One,
    Infinity,
}

/// An entry name as stored: names are case-insensitive (§3.2). `None` when it is not a valid
/// name under `/shared` or `/private`, or is longer than `max`.
pub(crate) fn entry_name(raw: &[u8], max: usize) -> Option<String> {
    if raw.len() > max
        || !raw.iter().all(|&b| (0x20..0x7f).contains(&b))
        || raw.iter().any(|&b| b == b'*' || b == b'%')
        || raw.ends_with(b"/")
        || raw.windows(2).any(|w| w == b"//")
    {
        return None;
    }
    let name = lossy(raw).to_ascii_lowercase();
    let mut parts = name.strip_prefix('/')?.split('/');
    if !matches!(parts.next(), Some("shared" | "private")) {
        return None;
    }
    let rest: Vec<&str> = parts.collect();
    // A vendor entry names the vendor and something of its own (§3.2).
    match rest.first() {
        None => None,
        Some(&"vendor") if rest.len() < 3 => None,
        Some(_) => Some(name),
    }
}

/// Whether `name` is `asked` or lies within `depth` levels below it.
fn covered(asked: &str, depth: Depth, name: &str) -> bool {
    if name == asked {
        return true;
    }
    let Some(below) = name
        .strip_prefix(asked)
        .and_then(|rest| rest.strip_prefix('/'))
    else {
        return false;
    };
    match depth {
        Depth::Zero => false,
        Depth::One => !below.contains('/'),
        Depth::Infinity => true,
    }
}

/// What a GETMETADATA returns: entries in the order asked for, each once, and the size of the
/// largest value left out because of MAXSIZE.
fn select(
    meta: &ImapMetadata,
    have: &Annotations,
    asked: &[String],
    depth: Depth,
    max_size: Option<u64>,
) -> (Vec<(String, Option<Bytes>)>, Option<u64>) {
    let mut out: Vec<(String, Option<Bytes>)> = Vec::new();
    let mut seen: BTreeSet<&str> = BTreeSet::new();
    let mut longest: Option<u64> = None;
    // An entry asked for again adds nothing; each is looked up, with what begins like it,
    // not sought among all the entries held.
    let mut done: BTreeSet<&str> = BTreeSet::new();
    for a in asked {
        if !done.insert(a) {
            continue;
        }
        let mut found = false;
        let beneath = have
            .range::<str, _>((Bound::Included(a.as_str()), Bound::Unbounded))
            .take_while(|(n, _)| n.starts_with(a.as_str()));
        for (name, value) in beneath.filter(|(n, _)| covered(a, depth, n)) {
            found |= name == a;
            if !seen.insert(name) {
                continue;
            }
            let len = value.len() as u64;
            if max_size.is_some_and(|m| len > m) {
                longest = longest.max(Some(len));
            } else {
                out.push((name.clone(), Some(value.clone())));
            }
        }
        if !found && meta.absent_as_nil && seen.insert(a) {
            out.push((a.clone(), None));
        }
    }
    (out, longest)
}

impl Session {
    fn server_annotations(meta: &ImapMetadata, stored: Annotations) -> Annotations {
        let mut all: Annotations = meta
            .server_entries
            .iter()
            .map(|(k, v)| (k.to_ascii_lowercase(), Bytes::from(v.clone().into_bytes())))
            .collect();
        all.extend(stored);
        all
    }

    /// The mailbox of a METADATA command: `None` for the server (empty name). Answers and
    /// returns `Err` text when the command may not proceed.
    async fn metadata_target(
        &mut self,
        tag: &str,
        raw: &[u8],
        meta: &ImapMetadata,
    ) -> R<Option<Option<String>>> {
        if raw.is_empty() {
            return Ok(Some(None));
        }
        let p = Arc::clone(&self.p);
        let shown = lossy(raw);
        if !self.has_cap("METADATA") {
            // METADATA-SERVER offers no mailbox annotations (§1).
            self.send_mb(&meta.denied, tag, &shown).await?;
            return Ok(None);
        }
        let Some(name) = self.decode_name(raw) else {
            self.send_mb(&p.errors.no_such_mailbox, tag, &shown).await?;
            return Ok(None);
        };
        let handler = Arc::clone(&self.handler);
        let principal = self.principal();
        if let Err(e) = handler.mail_store().status(&principal, &name).await
            && e != StoreError::NotSelectable
        {
            self.send_mb(Self::store_reply(&p, &e), tag, &shown).await?;
            return Ok(None);
        }
        // §3.3: with ACL, `l` and one of `r`, `s`, `w`, `i`, `p`.
        let rights = self.rights_on(&name).await;
        if !(rights.has('l') && rights.any("rswip")) {
            self.send_mb(Self::denial(&p, rights), tag, &shown).await?;
            return Ok(None);
        }
        Ok(Some(Some(name)))
    }

    pub(super) async fn cmd_getmetadata(
        &mut self,
        tag: &str,
        raw: &[u8],
        entries: &[Vec<u8>],
        depth: Depth,
        max_size: Option<u64>,
    ) -> R {
        let p = Arc::clone(&self.p);
        let Some(meta) = p.metadata.as_ref() else {
            return self
                .send(&p.errors.unknown_command, tag, Values::default())
                .await;
        };
        let max = p.limits.metadata_entry_max;
        let Some(asked) = entries
            .iter()
            .map(|e| entry_name(e, max))
            .collect::<Option<Vec<_>>>()
        else {
            return self.send(&meta.bad_entry, tag, Values::default()).await;
        };
        let Some(folder) = self.metadata_target(tag, raw, meta).await? else {
            return Ok(());
        };
        let handler = Arc::clone(&self.handler);
        let principal = self.principal();
        let stored = handler
            .mail_store()
            .metadata(&principal, folder.as_deref())
            .await
            .unwrap_or_default();
        let have = match folder {
            None => Self::server_annotations(meta, stored),
            Some(_) => stored,
        };
        let (found, longest) = select(meta, &have, &asked, depth, max_size);
        if !found.is_empty() {
            let st = self.string_style();
            let mut out = b"* METADATA ".to_vec();
            let mailbox = folder
                .as_deref()
                .map(|f| self.wire_name(f))
                .unwrap_or_default();
            wire::mailbox(&mut out, &mailbox, p.syntax.mailbox_quoting, st);
            out.extend_from_slice(b" (");
            for (i, (name, value)) in found.iter().enumerate() {
                if i > 0 {
                    out.push(b' ');
                }
                wire::astring(&mut out, name.as_bytes(), st);
                out.push(b' ');
                match value {
                    None => out.extend_from_slice(b"NIL"),
                    Some(v) if v.contains(&0) => wire::literal8(&mut out, v),
                    Some(v) => wire::string(&mut out, v, st),
                }
            }
            out.extend_from_slice(b")\r\n");
            self.queue(&out).await?;
        }
        match longest {
            Some(n) => {
                let v = Values {
                    limit: Some(n),
                    ..Values::default()
                };
                self.send(&meta.get_longentries, tag, v).await
            }
            None => self.send(&meta.get_ok, tag, Values::default()).await,
        }
    }

    pub(super) async fn cmd_setmetadata(
        &mut self,
        tag: &str,
        raw: &[u8],
        changes: Vec<(Vec<u8>, Option<Vec<u8>>)>,
    ) -> R {
        let p = Arc::clone(&self.p);
        let Some(meta) = p.metadata.as_ref() else {
            return self
                .send(&p.errors.unknown_command, tag, Values::default())
                .await;
        };
        let detail: Vec<String> = changes
            .iter()
            .take(8)
            .map(|(e, v)| {
                let size = v.as_ref().map_or("NIL".to_owned(), |v| v.len().to_string());
                format!("{} {size}", lossy(e.get(..e.len().min(128)).unwrap_or(&[])))
            })
            .collect();
        self.anomaly(
            AnomalyKind::MetadataChange,
            format!("SETMETADATA {:?}: {}", lossy(raw), detail.join(", ")),
            None,
        );
        let max = p.limits.metadata_entry_max;
        let mut wanted: BTreeMap<String, Option<Bytes>> = BTreeMap::new();
        for (e, v) in changes {
            let Some(name) = entry_name(&e, max) else {
                return self.send(&meta.bad_entry, tag, Values::default()).await;
            };
            wanted.insert(name, v.map(Bytes::from));
        }
        let Some(folder) = self.metadata_target(tag, raw, meta).await? else {
            return Ok(());
        };
        // Nothing changes unless every entry can (§4.3).
        if !meta.private && wanted.keys().any(|n| n.starts_with("/private/")) {
            return self.send(&meta.no_private, tag, Values::default()).await;
        }
        let read_only = wanted
            .keys()
            .any(|n| meta.read_only.iter().any(|r| r.eq_ignore_ascii_case(n)));
        if read_only || folder.is_none() && !meta.server_writable {
            return self.send(&meta.denied, tag, Values::default()).await;
        }
        if wanted
            .values()
            .flatten()
            .any(|v| v.len() as u64 > meta.max_value)
        {
            let v = Values {
                limit: Some(meta.max_value),
                ..Values::default()
            };
            return self.send(&meta.too_big, tag, v).await;
        }
        let handler = Arc::clone(&self.handler);
        let principal = self.principal();
        let store = handler.mail_store();
        let mut after: BTreeSet<String> = store
            .metadata(&principal, folder.as_deref())
            .await
            .unwrap_or_default()
            .into_keys()
            .collect();
        for (name, value) in &wanted {
            if value.is_some() {
                after.insert(name.clone());
            } else {
                after.remove(name);
            }
        }
        let adds = wanted.values().any(Option::is_some);
        if adds && after.len() > meta.max_entries {
            return self.send(&meta.too_many, tag, Values::default()).await;
        }
        let changes: Vec<(String, Option<Bytes>)> = wanted.into_iter().collect();
        match store
            .set_metadata(&principal, folder.as_deref(), changes)
            .await
        {
            Ok(()) => self.send(&meta.set_ok, tag, Values::default()).await,
            Err(_) => self.send(&meta.refused, tag, Values::default()).await,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn entry_names_of_rfc_5464() {
        assert_eq!(
            entry_name(b"/Shared/Comment", 64).as_deref(),
            Some("/shared/comment")
        );
        assert!(entry_name(b"/private/vendor/acme/x", 64).is_some());
        assert!(entry_name(b"/private/filters/values/small", 64).is_some());
        for bad in [
            &b""[..],
            b"/",
            b"/shared",
            b"/shared/",
            b"shared/comment",
            b"/other/comment",
            b"/shared//comment",
            b"/shared/comm*nt",
            b"/shared/comm%nt",
            b"/shared/vendor/acme",
            b"/shared/\x01",
            b"/shared/\xc3\xa9",
        ] {
            assert!(entry_name(bad, 64).is_none(), "{bad:?}");
        }
        assert!(entry_name(b"/shared/comment", 8).is_none());
    }

    #[test]
    fn depth_matches_as_in_rfc_5464() {
        assert!(covered("/shared/a", Depth::Zero, "/shared/a"));
        assert!(!covered("/shared/a", Depth::Zero, "/shared/a/b"));
        assert!(covered("/shared/a", Depth::One, "/shared/a/b"));
        assert!(!covered("/shared/a", Depth::One, "/shared/a/b/c"));
        assert!(covered("/shared/a", Depth::Infinity, "/shared/a/b/c"));
        assert!(!covered("/shared/a", Depth::Infinity, "/shared/ab"));
    }

    #[test]
    fn many_entries_asked_for_are_each_looked_up() {
        let meta: ImapMetadata = serde_yaml_ng::from_str(
            "{ server_writable: false, private: true, absent_as_nil: true, max_value: 8, \
             max_entries: 1024, get_ok: OK, get_longentries: OK, set_ok: OK, bad_entry: NO, \
             denied: NO, too_big: NO, too_many: NO, no_private: NO, refused: NO }",
        )
        .expect("metadata parses");
        let have: Annotations = (0..1024)
            .map(|i| (format!("/shared/vendor/x/{i:04}"), Bytes::from_static(b"v")))
            .collect();
        // Entries which are and are not held, over and over, and what holds them all.
        let asked: Vec<String> = (0..100_000)
            .map(|i| format!("/shared/vendor/x/{:04}", i % 50_000))
            .chain((0..1000).map(|_| "/shared".to_owned()))
            .collect();
        let start = std::time::Instant::now();
        let (found, longest) = select(&meta, &have, &asked, Depth::Infinity, None);
        assert!(start.elapsed().as_secs() < 3, "{:?}", start.elapsed());
        // Every value held once, every name not held once, and `/shared` itself.
        assert_eq!(longest, None);
        assert_eq!(found.iter().filter(|(_, v)| v.is_some()).count(), 1024);
        assert_eq!(
            found.iter().filter(|(_, v)| v.is_none()).count(),
            48_976 + 1
        );
    }

    proptest! {
        #[test]
        fn arbitrary_names_never_panic(raw in proptest::collection::vec(any::<u8>(), 0..64)) {
            if let Some(n) = entry_name(&raw, 32) {
                prop_assert!(n.starts_with("/shared/") || n.starts_with("/private/"));
                prop_assert!(n.len() <= 32 && !n.ends_with('/') && !n.contains("//"));
                prop_assert_eq!(entry_name(n.as_bytes(), 32), Some(n.clone()));
            }
        }
    }
}
