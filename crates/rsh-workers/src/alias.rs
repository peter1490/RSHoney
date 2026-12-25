//! Aliases from a cluster identifier that stopped being used to the one that took it in.
//!
//! When rsh-cluster merges actors or campaigns, the absorbed identifier never comes back by
//! itself, but records, links, bookmarks and exported reports still name it. The cluster stage
//! emits one [`AliasNote`] per identifier whose meaning changed (record kind
//! [`ALIAS_RECORD_KIND`], whatever finding types the descriptor lists); the store sink keeps
//! the latest of each as an [`Alias`] and follows it when a late record names the old
//! identifier.
//!
//! # Stored shape (read by other crates)
//!
//! In rsh-store's keyed documents (`actor_state`, a `CasActorStateStore`):
//!
//! * namespace `rsh-workers/alias/<kind>/<shard>`: `<kind>` is `actor` or `campaign`,
//!   `<shard>` the first two hexadecimal digits of SHA-256 of the identifier
//!   ([`alias_namespace`]);
//! * key: the absorbed identifier itself (`act_000002`, `cmp_000007`);
//! * value: JSON [`Alias`]:
//!   `{"format": "rsh-workers/alias/1", "kind": "actor", "from": "act_000002",
//!     "to": "act_000001", "at": 1798000000000, "seq": 42}`.
//!
//! `to: null` says the identifier is its own again (an actor revived, a campaign split out
//! again): it replaces the alias rather than deleting it, so that a replayed older change
//! cannot bring the alias back. A newer `(at, seq)` replaces an older one; the same or an
//! older one is ignored. A reader follows `to` until a document is missing or says `null`
//! ([`resolve_alias`]: at most [`ALIAS_MAX_HOPS`] hops, a loop stops where it closes).
//! Documents expire with the sink's retention of kind `alias` (400 days by default).

use std::collections::BTreeSet;
use std::time::Duration;

use rsh_store::StoreError;
use rsh_store::actor_state::{CasActorStateStore, CasOutcome};
use serde::{Deserialize, Serialize};
use sha2::Digest as _;

/// `kind` of the `custom` derived record the cluster stage emits for one alias.
pub const ALIAS_RECORD_KIND: &str = "cluster_alias";

/// Format marker of a stored alias.
pub const ALIAS_FORMAT: &str = "rsh-workers/alias/1";

/// Most aliases followed from one identifier.
pub const ALIAS_MAX_HOPS: usize = 32;

/// Longest identifier an alias is kept for, bytes.
const MAX_ID: usize = 128;

/// Compare-and-set attempts before a write reports contention (retryable).
const CAS_ATTEMPTS: usize = 16;

/// What the identifier names.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AliasKind {
    /// An actor (`act_…`).
    Actor,
    /// A campaign (`cmp_…`).
    Campaign,
}

impl AliasKind {
    /// Namespace segment.
    pub fn as_str(self) -> &'static str {
        match self {
            AliasKind::Actor => "actor",
            AliasKind::Campaign => "campaign",
        }
    }
}

/// What one cluster change says of one identifier: the body of a [`ALIAS_RECORD_KIND`]
/// record.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AliasNote {
    /// What is named.
    pub kind: AliasKind,
    /// The identifier.
    pub from: String,
    /// What took it in; `None`: it is its own again.
    pub to: Option<String>,
    /// When the change happened, Unix milliseconds.
    pub at: u64,
    /// The cluster engine's sequence number of the change.
    pub seq: u64,
}

/// A stored alias.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Alias {
    /// [`ALIAS_FORMAT`].
    pub format: String,
    /// The latest note about the identifier.
    #[serde(flatten)]
    pub note: AliasNote,
}

/// What [`store_alias`] did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AliasWrite {
    /// Written: it is the latest word on the identifier.
    Applied,
    /// The same change was already stored (a replay).
    Same,
    /// A later change is stored: ignored.
    Stale,
    /// Not an identifier an alias can be kept for.
    Ignored,
}

fn usable(id: &str) -> bool {
    !id.is_empty() && id.len() <= MAX_ID && id.bytes().all(|b| b.is_ascii_graphic())
}

/// The namespace of the alias of `from`.
pub fn alias_namespace(kind: AliasKind, from: &str) -> String {
    let digest = sha2::Sha256::digest(from.as_bytes());
    let shard = digest.first().copied().unwrap_or(0);
    format!("rsh-workers/alias/{}/{shard:02x}", kind.as_str())
}

/// The stored alias of `from`, if any (a document of another format reads as none).
pub async fn read_alias(
    store: &dyn CasActorStateStore,
    kind: AliasKind,
    from: &str,
) -> Result<Option<Alias>, StoreError> {
    if !usable(from) {
        return Ok(None);
    }
    let entry = store.get_entry(&alias_namespace(kind, from), from).await?;
    Ok(entry
        .and_then(|e| serde_json::from_slice::<Alias>(&e.value).ok())
        .filter(|a| a.format == ALIAS_FORMAT))
}

/// Keeps `note` unless a later one is stored.
pub async fn store_alias(
    store: &dyn CasActorStateStore,
    note: &AliasNote,
    ttl: Option<Duration>,
) -> Result<AliasWrite, StoreError> {
    let to_usable = note.to.as_deref().is_none_or(usable);
    if !usable(&note.from) || !to_usable || note.to.as_deref() == Some(note.from.as_str()) {
        return Ok(AliasWrite::Ignored);
    }
    let namespace = alias_namespace(note.kind, &note.from);
    let value = serde_json::to_vec(&Alias {
        format: ALIAS_FORMAT.to_owned(),
        note: note.clone(),
    })
    .map_err(|e| StoreError::Rejected(format!("alias: {e}")))?;
    let value = bytes::Bytes::from(value);
    for _ in 0..CAS_ATTEMPTS {
        let current = store.get_entry(&namespace, &note.from).await?;
        let expected = match &current {
            None => None,
            Some(e) => {
                if let Ok(a) = serde_json::from_slice::<Alias>(&e.value) {
                    let stored = (a.note.at, a.note.seq);
                    if stored > (note.at, note.seq) {
                        return Ok(AliasWrite::Stale);
                    }
                    if stored == (note.at, note.seq) && a.note.to == note.to {
                        return Ok(AliasWrite::Same);
                    }
                }
                Some(e.revision)
            }
        };
        match store
            .compare_and_set(&namespace, &note.from, expected, value.clone(), ttl)
            .await?
        {
            CasOutcome::Applied { .. } => return Ok(AliasWrite::Applied),
            CasOutcome::Conflict { .. } => continue,
        }
    }
    Err(StoreError::Unavailable("an alias kept changing".into()))
}

/// The identifier `id` stands for now (itself when nothing took it in).
pub async fn resolve_alias(
    store: &dyn CasActorStateStore,
    kind: AliasKind,
    id: &str,
) -> Result<String, StoreError> {
    let mut seen = BTreeSet::new();
    let mut current = id.to_owned();
    for _ in 0..ALIAS_MAX_HOPS {
        seen.insert(current.clone());
        match read_alias(store, kind, &current)
            .await?
            .and_then(|a| a.note.to)
        {
            Some(next) if !seen.contains(&next) => current = next,
            _ => break,
        }
    }
    Ok(current)
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use proptest::prelude::*;
    use rsh_base::TestEnv;
    use rsh_core::ports::ActorStateStore as _;
    use rsh_store::actor_state::MemoryCasActorStateStore;

    use super::*;

    fn store() -> MemoryCasActorStateStore {
        MemoryCasActorStateStore::new(Arc::new(TestEnv::new(1_800_000_000, 1)))
    }

    fn note(from: &str, to: Option<&str>, at: u64, seq: u64) -> AliasNote {
        AliasNote {
            kind: AliasKind::Actor,
            from: from.into(),
            to: to.map(str::to_owned),
            at,
            seq,
        }
    }

    async fn resolve(s: &MemoryCasActorStateStore, id: &str) -> String {
        resolve_alias(s, AliasKind::Actor, id).await.unwrap()
    }

    #[tokio::test]
    async fn a_chain_is_followed_and_a_later_revival_ends_it() {
        let s = store();
        let w = |n: AliasNote| {
            let s = &s;
            async move { store_alias(s, &n, None).await.unwrap() }
        };
        assert_eq!(
            w(note("act_2", Some("act_1"), 10, 1)).await,
            AliasWrite::Applied
        );
        assert_eq!(
            w(note("act_1", Some("act_0"), 20, 2)).await,
            AliasWrite::Applied
        );
        assert_eq!(resolve(&s, "act_2").await, "act_0");
        assert_eq!(resolve(&s, "act_9").await, "act_9");
        // Campaign identifiers are another space.
        assert_eq!(
            resolve_alias(&s, AliasKind::Campaign, "act_2")
                .await
                .unwrap(),
            "act_2"
        );
        // A replay changes nothing; the revival wins over it, however often it comes.
        assert_eq!(
            w(note("act_2", Some("act_1"), 10, 1)).await,
            AliasWrite::Same
        );
        assert_eq!(w(note("act_2", None, 30, 3)).await, AliasWrite::Applied);
        assert_eq!(
            w(note("act_2", Some("act_1"), 10, 1)).await,
            AliasWrite::Stale
        );
        assert_eq!(resolve(&s, "act_2").await, "act_2");
        // Within one instant the engine's sequence decides.
        assert_eq!(
            w(note("act_2", Some("act_1"), 30, 4)).await,
            AliasWrite::Applied
        );
        assert_eq!(resolve(&s, "act_2").await, "act_0");
    }

    #[tokio::test]
    async fn loops_and_long_chains_stop() {
        let s = store();
        for (from, to) in [("a", "b"), ("b", "c"), ("c", "a")] {
            store_alias(&s, &note(from, Some(to), 1, 1), None)
                .await
                .unwrap();
        }
        assert_eq!(resolve(&s, "a").await, "c");
        for i in 0..100 {
            let (from, to) = (format!("n{i}"), format!("n{}", i + 1));
            store_alias(&s, &note(&from, Some(&to), 1, 1), None)
                .await
                .unwrap();
        }
        assert_eq!(resolve(&s, "n0").await, format!("n{ALIAS_MAX_HOPS}"));
    }

    #[tokio::test]
    async fn what_is_not_an_identifier_is_not_kept() {
        let s = store();
        for n in [
            note("", Some("b"), 1, 1),
            note("a a", Some("b"), 1, 1),
            note("a", Some(""), 1, 1),
            note("a", Some("a"), 1, 1),
            note(&"x".repeat(MAX_ID + 1), Some("b"), 1, 1),
        ] {
            assert_eq!(
                store_alias(&s, &n, None).await.unwrap(),
                AliasWrite::Ignored,
                "{n:?}"
            );
        }
    }

    #[tokio::test]
    async fn the_stored_shape_is_the_documented_one() {
        let s = store();
        store_alias(&s, &note("act_2", Some("act_1"), 10, 1), None)
            .await
            .unwrap();
        // sha256("act_2") starts with these two digits.
        let digest = hex::encode(sha2::Sha256::digest(b"act_2"));
        let ns = format!("rsh-workers/alias/actor/{}", &digest[..2]);
        let raw = s.get(&ns, "act_2").await.unwrap().unwrap();
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&raw).unwrap(),
            serde_json::json!({"format": "rsh-workers/alias/1", "kind": "actor",
                               "from": "act_2", "to": "act_1", "at": 10, "seq": 1})
        );
    }

    proptest! {
        #[test]
        fn any_stored_bytes_resolve_without_panic(bytes in proptest::collection::vec(any::<u8>(), 0..300)) {
            tokio::runtime::Builder::new_current_thread().build().unwrap().block_on(async {
                let s = store();
                s.put(&alias_namespace(AliasKind::Actor, "a"), "a", bytes.into(), None).await.unwrap();
                let _ = resolve_alias(&s, AliasKind::Actor, "a").await.unwrap();
                let _ = store_alias(&s, &note("a", Some("b"), 1, 1), None).await.unwrap();
            });
        }
    }
}
