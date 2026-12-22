//! Export and import of sorted sets and streams: what the engine made through its commands
//! comes back exactly in another store, and every reply about it is the same. Bounds and
//! refused values, and arbitrary values through `proptest`.

mod common;

use std::sync::Arc;

use bytes::Bytes;
use common::*;
use proptest::prelude::*;
use rsh_proto_redis::RedisPersona;
use rsh_proto_redis::keyspace::{
    Collection, CollectionEntry, ImportError, Store, StoreLimits, StreamData, StreamId, unix_ms,
};

fn captured() -> Arc<RedisPersona> {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/captured-redis-8.12.2/persona.yaml"
    );
    let text = std::fs::read_to_string(path).expect("persona");
    Arc::new(RedisPersona::from_yaml(&text).expect("persona"))
}

fn view_key() -> String {
    format!("peer:{}", remote().peer.ip())
}

/// Every sorted set and stream of database 0.
fn collections(h: &Harness) -> Vec<(Bytes, CollectionEntry)> {
    h.store.with_view(&view_key(), unix_ms(h.env_now()), |v| {
        v.keys(0)
            .into_iter()
            .filter_map(|k| {
                let c = v.export(0, &k, usize::MAX).expect("within bounds")?;
                Some((k, c))
            })
            .collect()
    })
}

trait Now {
    fn env_now(&self) -> std::time::SystemTime;
}

impl Now for Harness {
    fn env_now(&self) -> std::time::SystemTime {
        rsh_base::Env::now(self.env.as_ref())
    }
}

const SETUP: &[&[&str]] = &[
    &[
        "ZADD", "z", "1", "b", "1", "a", "-inf", "low", "+inf", "high",
    ],
    &[
        "ZADD", "z", "-0", "negzero", "0", "zero", "0.1", "tenth", "1e300", "huge",
    ],
    &["ZADD", "gone", "1", "x"],
    &["ZREM", "gone", "x"],
    &["XADD", "s", "5-1", "k", "v", "k", "again"],
    &["XADD", "s", "5-2", "empty", ""],
    &["XADD", "s", "7-0", "a", "1"],
    &["XDEL", "s", "7-0"],
    &["XADD", "emptied", "3-3", "f", "v"],
    &["XDEL", "emptied", "3-3"],
    &["XADD", "auto", "*", "f", "v"],
    &["EXPIRE", "z", "1000"],
];

const QUERIES: &[&[&str]] = &[
    &["TYPE", "z"],
    &["TYPE", "s"],
    &["TYPE", "emptied"],
    &["TTL", "z"],
    &["ZCARD", "z"],
    &["ZRANGE", "z", "0", "-1", "WITHSCORES"],
    &["ZRANK", "z", "tenth"],
    &["ZSCORE", "z", "huge"],
    &["EXISTS", "gone"],
    &["XLEN", "s"],
    &["XLEN", "emptied"],
    &["XRANGE", "s", "-", "+"],
    &["XRANGE", "auto", "-", "+"],
    // At or below the last identifier, deleted entries included: refused both times.
    &["XADD", "s", "6-0", "x", "y"],
    &["XADD", "emptied", "3-3", "x", "y"],
];

async fn replies(h: &Harness, commands: &[&[&str]]) -> Vec<String> {
    let (mut c, server) = connect(h, captured(), remote());
    let mut out = Vec::new();
    for command in commands {
        out.push(String::from_utf8_lossy(&c.call(command).await).into_owned());
    }
    drop(c);
    server.await.expect("join").expect("served");
    out
}

#[tokio::test]
async fn what_the_engine_made_comes_back_exactly() {
    let first = harness();
    for reply in replies(&first, SETUP).await {
        assert!(!reply.starts_with('-'), "{reply}");
    }
    let saved = collections(&first);
    let names: Vec<&[u8]> = saved.iter().map(|(k, _)| &k[..]).collect();
    assert_eq!(names, [&b"auto"[..], b"emptied", b"s", b"z"]);

    let second = harness();
    second
        .store
        .with_view(&view_key(), unix_ms(second.env_now()), |v| {
            for (key, entry) in &saved {
                v.import(0, key, entry.clone()).expect("imported");
            }
        });
    assert_eq!(collections(&second), saved);
    assert_eq!(
        replies(&second, QUERIES).await,
        replies(&first, QUERIES).await
    );
}

fn empty_store(max_keys: usize, max_bytes: usize) -> Store {
    Store::empty(
        StoreLimits {
            max_principals: 2,
            max_keys,
            max_bytes,
        },
        std::time::SystemTime::UNIX_EPOCH,
    )
}

fn sorted_set(members: &[(&str, f64)]) -> CollectionEntry {
    CollectionEntry {
        value: Collection::SortedSet(
            members
                .iter()
                .map(|(m, s)| (Bytes::copy_from_slice(m.as_bytes()), *s))
                .collect(),
        ),
        expire_at_ms: None,
    }
}

fn id(ms: u64, seq: u64) -> StreamId {
    StreamId { ms, seq }
}

fn field() -> Vec<(Bytes, Bytes)> {
    vec![(Bytes::from_static(b"f"), Bytes::from_static(b"v"))]
}

fn stream(data: StreamData) -> CollectionEntry {
    CollectionEntry {
        value: Collection::Stream(data),
        expire_at_ms: None,
    }
}

#[test]
fn values_the_engine_cannot_hold_are_refused_and_nothing_is_written() {
    let good = StreamData {
        entries: vec![(id(1, 1), field()), (id(2, 0), field())],
        last_id: id(2, 0),
        entries_added: 2,
        max_deleted: id(0, 0),
        groups: vec![(Bytes::from_static(b"g"), id(1, 1))],
    };
    let bad = [
        sorted_set(&[]),
        sorted_set(&[("a", f64::NAN)]),
        sorted_set(&[("a", 1.0), ("a", 2.0)]),
        stream(StreamData {
            entries: vec![(id(0, 0), field())],
            last_id: id(1, 0),
            ..StreamData::default()
        }),
        stream(StreamData {
            entries: vec![(id(2, 0), field()), (id(1, 1), field())],
            ..good.clone()
        }),
        stream(StreamData {
            last_id: id(1, 1),
            ..good.clone()
        }),
        stream(StreamData {
            entries: vec![(id(1, 1), Vec::new())],
            ..good.clone()
        }),
        stream(StreamData {
            groups: vec![
                (Bytes::from_static(b"g"), id(1, 1)),
                (Bytes::from_static(b"g"), id(2, 0)),
            ],
            ..good.clone()
        }),
    ];
    let store = empty_store(4, 4096);
    store.with_view("p", 0, |v| {
        for entry in bad {
            assert_eq!(
                v.import(0, b"k", entry.clone()),
                Err(ImportError::Invalid),
                "{entry:?}"
            );
        }
        assert!(v.keys(0).is_empty());
        v.import(0, b"k", stream(good.clone())).expect("valid");
        assert_eq!(
            v.export(0, b"k", 4096).expect("bounded"),
            Some(stream(good.clone()))
        );
    });
}

#[test]
fn both_directions_are_bounded() {
    let store = empty_store(1, 200);
    store.with_view("p", 0, |v| {
        let big = "m".repeat(400);
        assert_eq!(
            v.import(0, b"big", sorted_set(&[(&big, 1.0)])),
            Err(ImportError::Full)
        );
        v.import(0, b"z", sorted_set(&[("member", 1.0)]))
            .expect("fits");
        assert_eq!(
            v.import(0, b"y", sorted_set(&[("m", 1.0)])),
            Err(ImportError::Full),
            "max_keys"
        );
        let over = v.export(0, b"z", 3).expect_err("over the bound");
        assert_eq!(over.bytes, "member".len() + 16);
        assert!(v.export(0, b"z", over.bytes).expect("fits").is_some());
        assert_eq!(v.export(0, b"absent", 0), Ok(None));
    });
}

#[test]
fn other_types_are_not_collections() {
    let store = empty_store(4, 4096);
    store.with_view("p", 0, |v| {
        v.set(
            0,
            b"s",
            rsh_proto_redis::keyspace::Entry {
                data: rsh_proto_redis::keyspace::Data::Str(Bytes::from_static(b"x")),
                expire_at_ms: None,
            },
        )
        .expect("fits");
        assert_eq!(v.export(0, b"s", usize::MAX), Ok(None));
    });
}

fn bytes() -> impl Strategy<Value = Bytes> {
    proptest::collection::vec(any::<u8>(), 0..12).prop_map(Bytes::from)
}

fn stream_id() -> impl Strategy<Value = StreamId> {
    prop_oneof![
        (0u64..4, 0u64..4).prop_map(|(ms, seq)| StreamId { ms, seq }),
        (any::<u64>(), any::<u64>()).prop_map(|(ms, seq)| StreamId { ms, seq }),
    ]
}

fn collection() -> impl Strategy<Value = Collection> {
    let score = prop_oneof![
        any::<f64>(),
        Just(f64::INFINITY),
        Just(f64::NEG_INFINITY),
        Just(-0.0),
        Just(f64::NAN),
    ];
    let zset = proptest::collection::vec((bytes(), score), 0..8).prop_map(Collection::SortedSet);
    let entries = proptest::collection::vec(
        (
            stream_id(),
            proptest::collection::vec((bytes(), bytes()), 0..3),
        ),
        0..6,
    );
    let groups = proptest::collection::vec((bytes(), stream_id()), 0..3);
    let stream = (
        entries,
        stream_id(),
        any::<u64>(),
        stream_id(),
        groups,
        any::<bool>(),
    )
        .prop_map(
            |(mut entries, mut last_id, entries_added, max_deleted, groups, tidy)| {
                if tidy {
                    // A stream as the engine keeps one.
                    entries.sort_by_key(|(id, _)| *id);
                    entries.dedup_by_key(|(id, _)| *id);
                    entries.retain(|(id, fields)| *id > StreamId::default() && !fields.is_empty());
                    if let Some((id, _)) = entries.last() {
                        last_id = last_id.max(*id);
                    }
                }
                Collection::Stream(StreamData {
                    entries,
                    last_id,
                    entries_added,
                    max_deleted,
                    groups,
                })
            },
        );
    prop_oneof![zset, stream]
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    #[test]
    fn an_imported_value_is_exported_as_it_was(value in collection(), expire in any::<Option<u64>>()) {
        let store = empty_store(4, 1 << 20);
        store.with_view("p", 0, |v| {
            let entry = CollectionEntry { value, expire_at_ms: expire };
            let live = expire.is_none_or(|t| t > 0);
            match v.import(0, b"k", entry.clone()) {
                Ok(()) => {
                    let got = v.export(0, b"k", usize::MAX).expect("unbounded");
                    let Some(got) = got else {
                        prop_assert!(!live, "lost: {entry:?}");
                        return Ok(());
                    };
                    // What comes out goes in again and comes out the same.
                    v.import(0, b"again", got.clone()).expect("round trip");
                    prop_assert_eq!(v.export(0, b"again", usize::MAX), Ok(Some(got.clone())));
                    match (&got.value, &entry.value) {
                        (Collection::Stream(a), Collection::Stream(b)) => prop_assert_eq!(a, b),
                        (Collection::SortedSet(a), Collection::SortedSet(b)) => {
                            prop_assert_eq!(a.len(), b.len());
                            for (m, s) in b {
                                prop_assert!(a.iter().any(|(n, t)| n == m && t.to_bits() == s.to_bits()));
                            }
                            prop_assert!(a.windows(2).all(|w| w[0].1 <= w[1].1));
                        }
                        _ => prop_assert!(false, "type changed"),
                    }
                }
                Err(ImportError::Invalid) => prop_assert!(v.keys(0).is_empty()),
                Err(ImportError::Full) => prop_assert!(false, "bounds are ample"),
            }
            Ok(())
        })?;
    }
}
