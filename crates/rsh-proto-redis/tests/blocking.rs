//! Blocked commands: a real server serves the one that has waited longest, key by key, as
//! part of the command that writes. Redis 8.12.2 did so in 12 of 12 attempts.

mod common;

use std::collections::VecDeque;
use std::sync::Arc;
use std::time::Duration;

use common::*;
use proptest::prelude::*;
use rsh_proto_redis::RedisPersona;

fn captured() -> Arc<RedisPersona> {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/captured-redis-8.12.2/persona.yaml"
    );
    let text = std::fs::read_to_string(path).expect("persona");
    Arc::new(RedisPersona::from_yaml(&text).expect("persona"))
}

/// One attacker: connections from one address share the view of the keys.
fn join(h: &Harness, persona: &Arc<RedisPersona>) -> (Client, Server) {
    connect(h, Arc::clone(persona), peer("192.0.2.1"))
}

/// Lets every connection run until it waits for something.
async fn settle() {
    tokio::time::sleep(Duration::from_millis(50)).await;
}

/// What a connection has been sent, without waiting for more.
async fn sent(c: &mut Client) -> Option<Vec<u8>> {
    tokio::time::timeout(Duration::from_millis(5), c.try_raw())
        .await
        .ok()
        .flatten()
}

fn bulk_array(items: &[&str]) -> String {
    let mut out = format!("*{}\r\n", items.len());
    for i in items {
        out.push_str(&format!("${}\r\n{i}\r\n", i.len()));
    }
    out
}

const KEYS: [&str; 3] = ["a", "b", "c"];

/// The timeout of a client that does not wait for ever: more than all the pauses of one run
/// add up to (24 steps of [`settle`] and one [`sent`] per waiting client, about 4 s), so that
/// it passes in a [`Act::Tick`] only.
const SHORT_SECS: u64 = 30;

#[derive(Clone, Debug)]
enum Act {
    /// `BLPOP` on these keys, with a timeout ([`SHORT_SECS`]) or none.
    Block(Vec<usize>, bool),
    /// `RPUSH` of so many values.
    Push(usize, usize),
    /// A waiting client disconnects.
    Drop(usize),
    /// The short timeouts pass.
    Tick,
}

fn act() -> impl Strategy<Value = Act> {
    let keys = Just(vec![0usize, 1, 2]).prop_shuffle();
    prop_oneof![
        4 => (keys, 1usize..=3, any::<bool>())
            .prop_map(|(k, n, short)| Act::Block(k[..n].to_vec(), short)),
        4 => (0usize..3, 1usize..=4).prop_map(|(k, n)| Act::Push(k, n)),
        1 => (0usize..8).prop_map(Act::Drop),
        1 => Just(Act::Tick),
    ]
}

/// Waiting clients in the order they blocked, and the lists they leave behind.
struct Waiting {
    keys: Vec<usize>,
    short: bool,
    client: Client,
    task: Server,
}

async fn run(acts: Vec<Act>) {
    let h = harness();
    let p = captured();
    let (mut push, _t) = join(&h, &p);
    let mut waiting: Vec<Waiting> = Vec::new();
    let mut lists: [VecDeque<String>; 3] = Default::default();
    let mut next = 0;
    for act in acts {
        match act {
            Act::Block(keys, short) => {
                let (mut client, task) = join(&h, &p);
                let mut cmd = vec!["BLPOP"];
                cmd.extend(keys.iter().map(|&k| KEYS[k]));
                let timeout = if short { SHORT_SECS } else { 0 }.to_string();
                cmd.push(&timeout);
                client.put(&cmd).await;
                // Served at once from the first key that holds something.
                if let Some(&k) = keys.iter().find(|&&k| !lists[k].is_empty()) {
                    let v = lists[k].pop_front().expect("not empty");
                    assert_eq!(s(&client.raw().await), bulk_array(&[KEYS[k], &v]));
                } else {
                    settle().await;
                    waiting.push(Waiting {
                        keys,
                        short,
                        client,
                        task,
                    });
                }
            }
            Act::Push(k, n) => {
                let values: Vec<String> = (next..next + n).map(|i| format!("v{i}")).collect();
                next += n;
                let mut cmd = vec!["RPUSH", KEYS[k]];
                cmd.extend(values.iter().map(String::as_str));
                let len = lists[k].len() + n;
                assert_eq!(s(&push.call(&cmd).await), format!(":{len}\r\n"));
                lists[k].extend(values);
                // The longest waiting first, one value each.
                while !lists[k].is_empty()
                    && let Some(at) = waiting.iter().position(|w| w.keys.contains(&k))
                {
                    let v = lists[k].pop_front().expect("not empty");
                    let mut w = waiting.remove(at);
                    assert_eq!(s(&w.client.raw().await), bulk_array(&[KEYS[k], &v]));
                }
                // Served as part of the push: the next command sees what is left.
                let left = format!(":{}\r\n", lists[k].len());
                assert_eq!(s(&push.call(&["LLEN", KEYS[k]]).await), left);
            }
            Act::Drop(i) => {
                if !waiting.is_empty() {
                    let w = waiting.remove(i % waiting.len());
                    drop(w.client);
                    w.task.await.expect("task").expect("session");
                }
            }
            Act::Tick => {
                tokio::time::sleep(Duration::from_secs(SHORT_SECS + 1)).await;
                let mut i = 0;
                while i < waiting.len() {
                    if waiting[i].short {
                        let mut w = waiting.remove(i);
                        assert_eq!(s(&w.client.raw().await), "*-1\r\n");
                    } else {
                        i += 1;
                    }
                }
            }
        }
        for w in &mut waiting {
            assert_eq!(sent(&mut w.client).await, None);
        }
    }
    // Nothing of those who left stays queued: what is pushed now stays.
    for w in waiting.drain(..) {
        drop(w.client);
        w.task.await.expect("task").expect("session");
    }
    for (k, list) in lists.iter().enumerate() {
        push.call(&["RPUSH", KEYS[k], "last"]).await;
        settle().await;
        let want = format!(":{}\r\n", list.len() + 1);
        assert_eq!(s(&push.call(&["LLEN", KEYS[k]]).await), want);
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    #[test]
    fn blocked_clients_are_served_first_come_first_served(
        acts in proptest::collection::vec(act(), 1..24),
    ) {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .start_paused(true)
            .build()
            .expect("runtime")
            .block_on(run(acts));
    }
}

/// The run that once failed: the pauses for a long queue passed for the short timeout.
#[tokio::test(start_paused = true)]
async fn a_long_queue_does_not_use_up_a_timeout() {
    run((0..14).map(|i| Act::Block(vec![0], i == 2)).collect()).await;
}

/// A transaction serves those waiting when it is done, not between its commands.
#[tokio::test(start_paused = true)]
async fn a_transaction_serves_after_it_has_run() {
    let h = harness();
    let p = captured();
    let (mut push, _t) = join(&h, &p);
    let (mut waiter, _w) = join(&h, &p);
    waiter.put(&["BLPOP", "k", "0"]).await;
    settle().await;
    push.call(&["MULTI"]).await;
    push.call(&["RPUSH", "k", "x"]).await;
    push.call(&["LLEN", "k"]).await;
    assert_eq!(s(&push.call(&["EXEC"]).await), "*2\r\n:1\r\n:1\r\n");
    assert_eq!(s(&waiter.raw().await), bulk_array(&["k", "x"]));
}

/// A move serves those waiting at its destination; a waiter of the wrong kind is passed
/// over; every reader of a stream is served.
#[tokio::test(start_paused = true)]
async fn moves_types_and_streams() {
    let h = harness();
    let p = captured();
    let (mut push, _t) = join(&h, &p);
    let mut clients = Vec::new();
    for cmd in [
        &["BZPOPMIN", "src", "0"][..],
        &["BLMOVE", "src", "dst", "LEFT", "RIGHT", "0"],
        &["BLPOP", "dst", "0"],
        &["XREAD", "BLOCK", "0", "STREAMS", "s", "$"],
        &["XREAD", "BLOCK", "0", "STREAMS", "s", "$"],
    ] {
        let (mut c, t) = join(&h, &p);
        c.put(cmd).await;
        settle().await;
        clients.push((c, t));
    }
    push.call(&["RPUSH", "src", "job"]).await;
    assert_eq!(s(&clients[1].0.raw().await), "$3\r\njob\r\n");
    assert_eq!(s(&clients[2].0.raw().await), bulk_array(&["dst", "job"]));
    assert_eq!(
        sent(&mut clients[0].0).await,
        None,
        "waits for a sorted set"
    );
    push.call(&["ZADD", "src", "1", "m"]).await;
    assert!(s(&clients[0].0.raw().await).starts_with("*3\r\n$3\r\nsrc\r\n$1\r\nm\r\n"));
    push.call(&["XADD", "s", "1-1", "f", "v"]).await;
    for i in [3, 4] {
        let r = s(&clients[i].0.raw().await);
        assert!(r.contains("1-1"), "{r}");
    }
}
