//! Conformance of [`CasActorStateStore`] implementations.
//!
//! Every namespace used carries a random nonce from the environment, so the suite can run
//! repeatedly against the same database. The entry-limit check runs when the store's
//! `max_entries` is at most 64 (construct the store under test with a small limit).

use std::time::Duration;

use bytes::Bytes;
use rsh_base::Env;
use rsh_core::ports::{ActorStateStore, PortError, SwapOutcome};

use super::{Clock, Failure, Outcome, ctx, ensure};
use crate::actor_state::{CasActorStateStore, CasOutcome};
use crate::error::StoreError;

/// Strings an attacker could make a decoy use as keys.
const HOSTILE_KEYS: &[&str] = &[
    "plain",
    "",
    "'; DROP TABLE actor_state; --",
    "%",
    "_",
    "a%b_c",
    "\\",
    "\"quoted\"",
    "tab\tnew\nline",
    "\u{202e}rtl",
    "日本語",
    "emoji 🐝",
    "{p0:String}",
    "$1",
    "/etc/passwd",
    "..",
];

/// Runs every check.
pub async fn run(store: &dyn CasActorStateStore, env: &dyn Env, clock: Clock<'_>) -> Outcome {
    let nonce: [u8; 8] = rsh_base::random_array(env);
    let ns = format!("conformance-{}", hex::encode(nonce));
    basics(store, &ns).await?;
    hostile(store, &ns).await?;
    expiry(store, &ns, clock).await?;
    cas(store, &ns, clock).await?;
    concurrent_cas(store, &ns).await?;
    port_revisions(store, &ns, clock).await?;
    paging(store, &ns, clock).await?;
    scanning(store, &ns, clock).await?;
    limits(store, &ns).await?;
    Ok(())
}

async fn basics(store: &dyn CasActorStateStore, ns: &str) -> Outcome {
    let ns = &format!("{ns}-basics");
    ensure!(
        store.get(ns, "k").await.map_err(ctx("get"))?.is_none(),
        "absent key"
    );
    store
        .put(ns, "k", Bytes::from_static(b"v1"), None)
        .await
        .map_err(ctx("put"))?;
    ensure!(
        store.get(ns, "k").await.map_err(ctx("get"))? == Some(Bytes::from_static(b"v1")),
        "read back"
    );
    store
        .put(ns, "k", Bytes::from_static(b"v2"), None)
        .await
        .map_err(ctx("overwrite"))?;
    ensure!(
        store.get(ns, "k").await.map_err(ctx("get"))? == Some(Bytes::from_static(b"v2")),
        "overwritten"
    );
    store
        .put(ns, "empty", Bytes::new(), None)
        .await
        .map_err(ctx("put empty"))?;
    ensure!(
        store.get(ns, "empty").await.map_err(ctx("get"))? == Some(Bytes::new()),
        "empty value is a value"
    );
    let binary: Vec<u8> = (0..=255u8).collect();
    store
        .put(ns, "bin", Bytes::from(binary.clone()), None)
        .await
        .map_err(ctx("put binary"))?;
    ensure!(
        store.get(ns, "bin").await.map_err(ctx("get"))?.as_deref() == Some(&binary[..]),
        "binary value"
    );
    ensure!(
        store
            .get(&format!("{ns}-other"), "k")
            .await
            .map_err(ctx("get"))?
            .is_none(),
        "namespaces are separate"
    );
    ensure!(
        store.delete(ns, "k").await.map_err(ctx("delete"))?,
        "delete existing"
    );
    ensure!(
        !store.delete(ns, "k").await.map_err(ctx("delete"))?,
        "delete absent"
    );
    ensure!(
        store.get(ns, "k").await.map_err(ctx("get"))?.is_none(),
        "gone"
    );
    Ok(())
}

async fn hostile(store: &dyn CasActorStateStore, ns: &str) -> Outcome {
    let ns_a = format!("{ns}-h%");
    let ns_b = format!("{ns}-h_");
    for (i, k) in HOSTILE_KEYS.iter().enumerate() {
        store
            .put(&ns_a, k, Bytes::from(format!("a{i}")), None)
            .await
            .map_err(ctx("put hostile"))?;
    }
    store
        .put(&ns_b, "%", Bytes::from_static(b"b"), None)
        .await
        .map_err(ctx("put"))?;
    for (i, k) in HOSTILE_KEYS.iter().enumerate() {
        let v = store.get(&ns_a, k).await.map_err(ctx("get hostile"))?;
        ensure!(
            v == Some(Bytes::from(format!("a{i}"))),
            "hostile key {k:?} round trip: {v:?}"
        );
    }
    let mut expected: Vec<String> = HOSTILE_KEYS.iter().map(|s| (*s).to_owned()).collect();
    expected.sort();
    let keys = store.keys(&ns_a, 1000).await.map_err(ctx("keys"))?;
    ensure!(
        keys == expected,
        "keys sorted bytewise, wildcards literal: {keys:?}"
    );
    let first = store.keys(&ns_a, 3).await.map_err(ctx("keys limit"))?;
    ensure!(
        first.as_slice() == expected.get(..3).unwrap_or_default(),
        "keys limit"
    );
    let b = store.keys(&ns_b, 10).await.map_err(ctx("keys b"))?;
    ensure!(
        b == vec!["%".to_owned()],
        "LIKE wildcards do not leak: {b:?}"
    );
    for k in HOSTILE_KEYS {
        store.delete(&ns_a, k).await.map_err(ctx("delete"))?;
    }
    store.delete(&ns_b, "%").await.map_err(ctx("delete"))?;
    let e = store.put(ns, "nul\0key", Bytes::new(), None).await;
    ensure!(matches!(e, Err(PortError::Invalid(_))), "NUL in key: {e:?}");
    let e = store.put("", "k", Bytes::new(), None).await;
    ensure!(
        matches!(e, Err(PortError::Invalid(_))),
        "empty namespace: {e:?}"
    );
    Ok(())
}

async fn expiry(store: &dyn CasActorStateStore, ns: &str, clock: Clock<'_>) -> Outcome {
    let ns = &format!("{ns}-ttl");
    store
        .put(
            ns,
            "short",
            Bytes::from_static(b"s"),
            Some(Duration::from_secs(10)),
        )
        .await
        .map_err(ctx("put ttl"))?;
    store
        .put(ns, "forever", Bytes::from_static(b"f"), None)
        .await
        .map_err(ctx("put"))?;
    let e = store
        .get_entry(ns, "short")
        .await
        .map_err(ctx("entry"))?
        .ok_or_else(|| super::Failure("short-lived entry missing".into()))?;
    ensure!(e.expires_at.is_some(), "expiry reported");
    ensure!(
        store.get(ns, "short").await.map_err(ctx("get"))?.is_some(),
        "live before expiry"
    );
    clock(Duration::from_secs(11));
    ensure!(
        store.get(ns, "short").await.map_err(ctx("get"))?.is_none(),
        "expired"
    );
    ensure!(
        store
            .get(ns, "forever")
            .await
            .map_err(ctx("get"))?
            .is_some(),
        "no ttl stays"
    );
    let keys = store.keys(ns, 10).await.map_err(ctx("keys"))?;
    ensure!(
        keys == vec!["forever".to_owned()],
        "keys skip expired: {keys:?}"
    );
    ensure!(
        !store.delete(ns, "short").await.map_err(ctx("delete"))?,
        "deleting an expired entry reports absent"
    );
    // Purge.
    for i in 0..3 {
        store
            .put(
                ns,
                &format!("p{i}"),
                Bytes::new(),
                Some(Duration::from_secs(1)),
            )
            .await
            .map_err(ctx("put"))?;
    }
    clock(Duration::from_secs(2));
    let n = store.purge_expired(10_000).await.map_err(ctx("purge"))?;
    ensure!(n >= 3, "purged {n}");
    let n = store
        .purge_expired(10_000)
        .await
        .map_err(ctx("purge again"))?;
    ensure!(n == 0, "second purge removed {n}");
    store.delete(ns, "forever").await.map_err(ctx("delete"))?;
    Ok(())
}

async fn cas(store: &dyn CasActorStateStore, ns: &str, clock: Clock<'_>) -> Outcome {
    let ns = &format!("{ns}-cas");
    let v = |s: &'static str| Bytes::from_static(s.as_bytes());
    let r1 = match store
        .compare_and_set(ns, "k", None, v("1"), None)
        .await
        .map_err(ctx("cas create"))?
    {
        CasOutcome::Applied { revision } => revision,
        other => return Err(super::Failure(format!("create on absent: {other:?}"))),
    };
    let o = store
        .compare_and_set(ns, "k", None, v("x"), None)
        .await
        .map_err(ctx("cas"))?;
    ensure!(
        o == CasOutcome::Conflict { current: Some(r1) },
        "create on existing: {o:?}"
    );
    let r2 = match store
        .compare_and_set(ns, "k", Some(r1), v("2"), None)
        .await
        .map_err(ctx("cas update"))?
    {
        CasOutcome::Applied { revision } => revision,
        other => return Err(super::Failure(format!("update: {other:?}"))),
    };
    ensure!(r2 > r1, "revisions increase");
    let e = store.get_entry(ns, "k").await.map_err(ctx("entry"))?;
    ensure!(
        e.map(|e| (e.revision, e.value)) == Some((r2, v("2"))),
        "entry carries the revision"
    );
    let o = store
        .compare_and_set(ns, "k", Some(r1), v("stale"), None)
        .await
        .map_err(ctx("cas stale"))?;
    ensure!(
        o == CasOutcome::Conflict { current: Some(r2) },
        "stale update: {o:?}"
    );
    store
        .put(ns, "k", v("3"), None)
        .await
        .map_err(ctx("unconditional put"))?;
    let r3 = store
        .get_entry(ns, "k")
        .await
        .map_err(ctx("entry"))?
        .map(|e| e.revision)
        .unwrap_or(0);
    ensure!(r3 > r2, "unconditional put bumps the revision");
    let o = store
        .compare_and_delete(ns, "k", r2)
        .await
        .map_err(ctx("cas delete stale"))?;
    ensure!(
        o == CasOutcome::Conflict { current: Some(r3) },
        "stale delete: {o:?}"
    );
    let o = store
        .compare_and_delete(ns, "k", r3)
        .await
        .map_err(ctx("cas delete"))?;
    ensure!(o == CasOutcome::Applied { revision: r3 }, "delete: {o:?}");
    let o = store
        .compare_and_delete(ns, "k", r3)
        .await
        .map_err(ctx("cas delete absent"))?;
    ensure!(
        o == CasOutcome::Conflict { current: None },
        "delete absent: {o:?}"
    );
    // Re-created keys never reuse a revision.
    match store
        .compare_and_set(ns, "k", None, v("4"), None)
        .await
        .map_err(ctx("recreate"))?
    {
        CasOutcome::Applied { revision } => ensure!(revision > r3, "no ABA: {revision} <= {r3}"),
        other => return Err(super::Failure(format!("recreate: {other:?}"))),
    }
    // An expired entry counts as absent.
    store
        .put(ns, "t", v("t"), Some(Duration::from_secs(1)))
        .await
        .map_err(ctx("put ttl"))?;
    clock(Duration::from_secs(2));
    let o = store
        .compare_and_set(ns, "t", None, v("t2"), Some(Duration::from_secs(60)))
        .await
        .map_err(ctx("cas over expired"))?;
    ensure!(o.is_applied(), "create over expired entry: {o:?}");
    for k in ["k", "t"] {
        store.delete(ns, k).await.map_err(ctx("cleanup"))?;
    }
    Ok(())
}

async fn concurrent_cas(store: &dyn CasActorStateStore, ns: &str) -> Outcome {
    let ns = &format!("{ns}-race");
    store
        .put(ns, "counter", Bytes::from_static(b"0"), None)
        .await
        .map_err(ctx("put"))?;
    let rev = store
        .get_entry(ns, "counter")
        .await
        .map_err(ctx("entry"))?
        .map(|e| e.revision)
        .unwrap_or(0);
    let attempts = (0..10).map(|i| {
        store.compare_and_set(ns, "counter", Some(rev), Bytes::from(format!("{i}")), None)
    });
    let results = futures::future::join_all(attempts).await;
    let mut applied = 0;
    for r in results {
        match r.map_err(ctx("concurrent cas"))? {
            CasOutcome::Applied { .. } => applied += 1,
            CasOutcome::Conflict { current } => {
                ensure!(
                    current.is_some_and(|c| c > rev),
                    "conflict reports the winner"
                )
            }
        }
    }
    ensure!(applied == 1, "{applied} of 10 concurrent writers won");
    store.delete(ns, "counter").await.map_err(ctx("cleanup"))?;
    Ok(())
}

/// The revision methods of the port itself, which is what rsh-api and the workers call.
async fn port_revisions(store: &dyn CasActorStateStore, ns: &str, clock: Clock<'_>) -> Outcome {
    let store: &dyn ActorStateStore = store;
    let ns = &format!("{ns}-port");
    let v = |s: &'static str| Bytes::from_static(s.as_bytes());
    ensure!(store.supports_revisions(), "revisions supported");
    let got = store.get_revisioned(ns, "k").await.map_err(ctx("absent"))?;
    ensure!(got.is_none(), "absent key: {got:?}");
    let first = store
        .compare_and_swap(ns, "k", None, v("one"), None)
        .await
        .map_err(ctx("create"))?;
    let SwapOutcome::Applied { revision: r1 } = first else {
        return Err(Failure(format!("create: {first:?}")));
    };
    let again = store
        .compare_and_swap(ns, "k", None, v("two"), None)
        .await
        .map_err(ctx("create twice"))?;
    ensure!(
        again == SwapOutcome::Conflict { current: Some(r1) },
        "create over a live key: {again:?}"
    );
    // A revision nothing carries, including one no signed column can hold.
    for wrong in [r1.saturating_add(1_000_000), 0, u64::MAX] {
        let o = store
            .compare_and_swap(ns, "k", Some(wrong), v("two"), None)
            .await
            .map_err(ctx("wrong revision"))?;
        ensure!(
            o == SwapOutcome::Conflict { current: Some(r1) },
            "swap expecting {wrong}: {o:?}"
        );
        let o = store
            .delete_if_revision(ns, "k", wrong)
            .await
            .map_err(ctx("wrong delete"))?;
        ensure!(
            o == SwapOutcome::Conflict { current: Some(r1) },
            "delete expecting {wrong}: {o:?}"
        );
    }
    let got = store.get_revisioned(ns, "k").await.map_err(ctx("read"))?;
    ensure!(
        got.as_ref()
            .is_some_and(|g| g.revision == r1 && g.value == v("one")),
        "a refused write changes nothing: {got:?}"
    );
    let second = store
        .compare_and_swap(ns, "k", Some(r1), v("two"), None)
        .await
        .map_err(ctx("swap"))?;
    let SwapOutcome::Applied { revision: r2 } = second else {
        return Err(Failure(format!("swap: {second:?}")));
    };
    ensure!(r2 > r1, "revisions increase: {r1} then {r2}");
    // An unconditional write moves the revision too: a swap on the older read loses.
    store
        .put(ns, "k", v("three"), None)
        .await
        .map_err(ctx("put"))?;
    let stale = store
        .compare_and_swap(ns, "k", Some(r2), v("lost"), None)
        .await
        .map_err(ctx("stale"))?;
    let current = store
        .get_revisioned(ns, "k")
        .await
        .map_err(ctx("read"))?
        .ok_or_else(|| Failure("the key is gone".into()))?;
    ensure!(
        current.revision > r2 && current.value == v("three"),
        "after put: {current:?}"
    );
    ensure!(
        stale
            == SwapOutcome::Conflict {
                current: Some(current.revision)
            },
        "stale swap: {stale:?}"
    );
    let gone = store
        .delete_if_revision(ns, "k", current.revision)
        .await
        .map_err(ctx("delete"))?;
    ensure!(
        gone == SwapOutcome::Applied {
            revision: current.revision
        },
        "delete: {gone:?}"
    );
    let o = store
        .delete_if_revision(ns, "k", current.revision)
        .await
        .map_err(ctx("delete twice"))?;
    ensure!(o == SwapOutcome::Conflict { current: None }, "{o:?}");
    let o = store
        .compare_and_swap(ns, "k", Some(current.revision), v("four"), None)
        .await
        .map_err(ctx("swap deleted"))?;
    ensure!(o == SwapOutcome::Conflict { current: None }, "{o:?}");
    // Written again, the key never carries an old revision; expired, it is absent.
    let o = store
        .compare_and_swap(ns, "k", None, v("five"), Some(Duration::from_secs(1)))
        .await
        .map_err(ctx("recreate"))?;
    let SwapOutcome::Applied { revision: r5 } = o else {
        return Err(Failure(format!("recreate: {o:?}")));
    };
    ensure!(r5 > current.revision, "revision reused: {r5}");
    clock(Duration::from_secs(2));
    let got = store
        .get_revisioned(ns, "k")
        .await
        .map_err(ctx("expired"))?;
    ensure!(got.is_none(), "expired: {got:?}");
    let o = store
        .compare_and_swap(ns, "k", Some(r5), v("six"), None)
        .await
        .map_err(ctx("swap expired"))?;
    ensure!(o == SwapOutcome::Conflict { current: None }, "{o:?}");
    let o = store
        .compare_and_swap(ns, "k", None, v("six"), None)
        .await
        .map_err(ctx("create over expired"))?;
    ensure!(o.is_applied(), "create over an expired key: {o:?}");
    let big = Bytes::from(vec![0u8; 1 + (1 << 20)]);
    let e = store.compare_and_swap(ns, "big", None, big, None).await;
    ensure!(
        matches!(e, Err(PortError::LimitExceeded { .. })),
        "oversized value: {e:?}"
    );
    store.delete(ns, "k").await.map_err(ctx("cleanup"))?;
    Ok(())
}

/// Walks `ns` with `keys_after` in pages of `size`.
async fn walk(
    store: &dyn CasActorStateStore,
    ns: &str,
    size: usize,
) -> Result<Vec<String>, Failure> {
    let mut out: Vec<String> = Vec::new();
    loop {
        let page = store
            .keys_after(ns, out.last().map(String::as_str), size)
            .await
            .map_err(ctx("keys_after"))?;
        ensure!(page.len() <= size, "page of {} for {size}", page.len());
        let last = page.len() < size.min(store.limits().max_entries);
        out.extend(page);
        ensure!(out.len() <= 1000, "the walk does not end: {out:?}");
        if last {
            return Ok(out);
        }
    }
}

async fn paging(store: &dyn CasActorStateStore, ns: &str, clock: Clock<'_>) -> Outcome {
    let ns = &format!("{ns}-paging");
    // Byte order: upper case before lower case, ASCII before the rest, whatever the
    // database's collation is. Kept under the entry limit of a small store.
    let ordered = ["B", "a", "a b", "a-b", "ab", "z", "~", "é"];
    let ordered = &ordered[..ordered.len().min(store.limits().max_entries)];
    for k in ordered.iter().rev() {
        store
            .put(ns, k, Bytes::new(), None)
            .await
            .map_err(ctx("put"))?;
    }
    for size in [1, 3, ordered.len(), 1000] {
        let got = walk(store, ns, size).await?;
        ensure!(got == ordered, "pages of {size}: {got:?}");
    }
    let got = store.keys(ns, 1000).await.map_err(ctx("keys"))?;
    ensure!(got == ordered, "keys: {got:?}");
    let got = store.keys_after(ns, None, 0).await.map_err(ctx("none"))?;
    ensure!(got.is_empty(), "limit 0: {got:?}");
    let got = store
        .keys_after(ns, ordered.last().copied(), 10)
        .await
        .map_err(ctx("end"))?;
    ensure!(got.is_empty(), "after the last: {got:?}");
    // The cursor is a position, not a key that has to exist.
    let got = store
        .keys_after(ns, Some("a b!"), 2)
        .await
        .map_err(ctx("between"))?;
    ensure!(got == ["a-b", "ab"], "between two keys: {got:?}");
    store.delete(ns, "a").await.map_err(ctx("delete"))?;
    let got = store
        .keys_after(ns, Some("a"), 2)
        .await
        .map_err(ctx("deleted cursor"))?;
    ensure!(got == ["a b", "a-b"], "after a deleted key: {got:?}");
    let e = store.keys_after(ns, Some("a\0"), 2).await;
    ensure!(
        matches!(e, Err(StoreError::Invalid(_))),
        "NUL in the cursor: {e:?}"
    );
    // Expired keys take no place in a page.
    store
        .put(ns, "a-b", Bytes::new(), Some(Duration::from_secs(1)))
        .await
        .map_err(ctx("short-lived"))?;
    clock(Duration::from_secs(2));
    let got = store
        .keys_after(ns, Some("a b"), 2)
        .await
        .map_err(ctx("expired"))?;
    ensure!(got == ["ab", "z"], "expired key listed: {got:?}");
    for k in ordered {
        store.delete(ns, k).await.map_err(ctx("cleanup"))?;
    }
    Ok(())
}

/// A walk of the whole store: everything there is read exactly once, whatever the page size,
/// what has expired is not, and a cursor is a position.
async fn scanning(store: &dyn CasActorStateStore, ns: &str, clock: Clock<'_>) -> Outcome {
    let spaces = [
        format!("{ns}-scan-a"),
        format!("{ns}-scan-a b%'\\"),
        format!("{ns}-scan-B"),
    ];
    let most = store.limits().max_entries.min(4);
    let mut put = Vec::new();
    for space in &spaces {
        for key in ["", "A", "a", "é"].into_iter().take(most) {
            store
                .put(space, key, Bytes::from(format!("{space}/{key}")), None)
                .await
                .map_err(ctx("put"))?;
            put.push((space.clone(), key.to_owned()));
        }
    }
    put.sort();
    let gone = format!("{ns}-scan-gone");
    store
        .put(&gone, "k", Bytes::new(), Some(Duration::from_secs(1)))
        .await
        .map_err(ctx("short-lived"))?;
    clock(Duration::from_secs(2));
    let mine = format!("{ns}-scan-");
    for size in [1, 3, 1000] {
        let mut after: Option<(String, String)> = None;
        let mut got = Vec::new();
        for turn in 0.. {
            ensure!(turn < 100_000, "the walk does not end");
            let cursor = after.as_ref().map(|(n, k)| (n.as_str(), k.as_str()));
            let page = store.scan_after(cursor, size).await.map_err(ctx("scan"))?;
            ensure!(page.len() <= size, "page of {} for {size}", page.len());
            let last = page.len() < size;
            after = page.last().map(|e| (e.namespace.clone(), e.key.clone()));
            for e in page {
                if e.namespace.starts_with(&mine) {
                    ensure!(
                        e.entry.value == format!("{}/{}", e.namespace, e.key).as_bytes(),
                        "value of {} {}: {:?}",
                        e.namespace,
                        e.key,
                        e.entry.value
                    );
                    got.push((e.namespace, e.key));
                }
            }
            if last {
                break;
            }
        }
        got.sort();
        ensure!(got == put, "pages of {size}: {got:?}");
    }
    let none = store.scan_after(None, 0).await.map_err(ctx("none"))?;
    ensure!(none.is_empty(), "limit 0: {}", none.len());
    for (space, key) in &put {
        store.delete(space, key).await.map_err(ctx("cleanup"))?;
    }
    Ok(())
}

async fn limits(store: &dyn CasActorStateStore, ns: &str) -> Outcome {
    let l = store.limits();
    let ns = &format!("{ns}-limits");
    let big = Bytes::from(vec![0u8; l.max_value_bytes.saturating_add(1)]);
    let e = store.put(ns, "big", big.clone(), None).await;
    ensure!(
        matches!(e, Err(PortError::LimitExceeded { .. })),
        "oversized value: {e:?}"
    );
    let e = store.compare_and_set(ns, "big", None, big, None).await;
    ensure!(
        matches!(e, Err(StoreError::LimitExceeded { .. })),
        "oversized value through cas: {e:?}"
    );
    let long_key = "k".repeat(l.max_key_bytes.saturating_add(1));
    let e = store.put(ns, &long_key, Bytes::new(), None).await;
    ensure!(
        matches!(e, Err(PortError::LimitExceeded { .. })),
        "long key: {e:?}"
    );
    let long_ns = "n".repeat(l.max_namespace_bytes.saturating_add(1));
    let e = store.get(&long_ns, "k").await;
    ensure!(
        matches!(e, Err(PortError::LimitExceeded { .. })),
        "long namespace: {e:?}"
    );
    if l.max_entries <= 64 {
        for i in 0..l.max_entries {
            store
                .put(ns, &format!("e{i:03}"), Bytes::new(), None)
                .await
                .map_err(ctx("fill"))?;
        }
        let e = store.put(ns, "one-too-many", Bytes::new(), None).await;
        ensure!(
            matches!(e, Err(PortError::LimitExceeded { .. })),
            "entry limit: {e:?}"
        );
        // Overwriting an existing key is not a new entry.
        store
            .put(ns, "e000", Bytes::from_static(b"again"), None)
            .await
            .map_err(ctx("overwrite at limit"))?;
        // Another namespace has its own budget.
        store
            .put(&format!("{ns}-2"), "x", Bytes::new(), None)
            .await
            .map_err(ctx("other namespace"))?;
        for i in 0..l.max_entries {
            store
                .delete(ns, &format!("e{i:03}"))
                .await
                .map_err(ctx("cleanup"))?;
        }
        store
            .delete(&format!("{ns}-2"), "x")
            .await
            .map_err(ctx("cleanup"))?;
    }
    Ok(())
}
