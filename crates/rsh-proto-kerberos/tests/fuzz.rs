//! Property tests: arbitrary and mutated input on both transports never panics, replies stay
//! within their bounds, and every stream connection ends.

mod common;

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use common::*;
use proptest::prelude::*;
use rsh_base::{ConnInfo, Env};
use rsh_proto_kerberos::crypto::Etype;
use rsh_proto_kerberos::der::{DecodeLimits, Decoder, Tolerances};
use rsh_proto_kerberos::msg::decode_message;
use rsh_proto_kerberos::{KdcDatagram, serve_connection, serve_kpasswd_connection};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

struct World {
    a: Decoy,
    b: Decoy,
    kp_a: KdcDatagram,
    seeds: Vec<Vec<u8>>,
    clock: AtomicU64,
}

fn rt() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .unwrap_or_else(|e| panic!("{e}"))
}

fn world() -> &'static World {
    static W: OnceLock<World> = OnceLock::new();
    W.get_or_init(|| {
        let a = Decoy::new(persona_a());
        let b = Decoy::new(persona_b());
        let env: Arc<dyn Env> = a.env.clone();
        let kp_a = KdcDatagram::kpasswd(a.persona.clone(), a.handler.clone(), env, "dcy")
            .unwrap_or_else(|e| panic!("{e}"));
        let seeds = rt().block_on(async {
            let key = user_key(Etype::Aes256Sha1, HONEY_PW, &salt_of(HONEY_USER));
            let mut as_req = Req::as_req(HONEY_USER, &[18, 23], a.now());
            as_req.padata.push(enc_ts(&key, a.now(), a.env.as_ref()));
            let tgt = honey_tgt(&a, &[18]).await;
            let tgs = tgs_req(
                &tgt,
                spn(),
                &[23, 18],
                a.now(),
                a.env.as_ref(),
                TgsOpts::default(),
            );
            vec![
                as_req.encode(),
                tgs.encode(),
                Req::as_req("nobody", &[23], a.now()).encode(),
            ]
        });
        World {
            a,
            b,
            kp_a,
            seeds,
            clock: AtomicU64::new(10_000),
        }
    })
}

/// A fresh monotonic time and source per case, so rate budgets do not mask the engine.
fn tick(w: &World) -> (Duration, SocketAddr) {
    let n = w.clock.fetch_add(1, Ordering::Relaxed);
    let ip = IpAddr::V4(Ipv4Addr::from(0x6440_0000u32 + (n as u32 % 1_000_000)));
    (Duration::from_secs(n), SocketAddr::new(ip, 4000))
}

fn check_datagram(bytes: &[u8]) {
    let w = world();
    rt().block_on(async {
        for (d, pct) in [(&w.a, None), (&w.b, Some(300usize))] {
            let (now, peer) = tick(w);
            let acts = d.udp.handle_datagram(now, peer, local(), bytes).await;
            assert!(acts.len() <= 1);
            for rsh_proto_kerberos::DatagramAction::Send { bytes: r, .. } in acts {
                assert!(r.len() <= d.persona.transport.datagram.max_reply_bytes);
                if let Some(p) = pct {
                    assert!(r.len() * 100 <= bytes.len() * p);
                }
                // Every reply is strict DER of a Kerberos message.
                let limits = DecodeLimits::generous();
                let tol = Tolerances::strict();
                assert!(decode_message(&mut Decoder::new(&limits, &tol), &r).is_ok());
            }
        }
        let (now, peer) = tick(w);
        let acts = w.kp_a.handle_datagram(now, peer, local(), bytes).await;
        assert!(acts.len() <= 1);
    });
}

fn check_stream(bytes: &[u8], kpasswd: bool) {
    let w = world();
    rt().block_on(async {
        let d = &w.a;
        let (mut client, server) = tokio::io::duplex(1 << 16);
        let env: Arc<dyn Env> = d.env.clone();
        let task = tokio::spawn({
            let p = d.persona.clone();
            let h = d.handler.clone();
            async move {
                if kpasswd {
                    serve_kpasswd_connection(server, ConnInfo::for_test(), p, h, env).await
                } else {
                    serve_connection(server, ConnInfo::for_test(), p, h, env).await
                }
            }
        });
        let _ = client.write_all(bytes).await;
        let _ = client.shutdown().await;
        let mut out = Vec::new();
        let read =
            tokio::time::timeout(Duration::from_secs(10), client.read_to_end(&mut out)).await;
        assert!(read.is_ok(), "connection did not end");
        let summary = tokio::time::timeout(Duration::from_secs(10), task).await;
        assert!(
            matches!(summary, Ok(Ok(Ok(_)))),
            "connection did not end cleanly"
        );
        // Output is a sequence of well-framed records.
        let mut rest = out.as_slice();
        while let Some((len, tail)) = rest.split_first_chunk::<4>() {
            let n = u32::from_be_bytes(*len) as usize;
            assert!(n <= tail.len());
            rest = tail.get(n..).unwrap_or_default();
        }
        assert!(rest.is_empty());
    });
}

fn frame(b: &[u8]) -> Vec<u8> {
    let mut v = (b.len() as u32).to_be_bytes().to_vec();
    v.extend_from_slice(b);
    v
}

#[derive(Debug, Clone)]
enum Mutation {
    Flip(usize, u8),
    Truncate(usize),
    Insert(usize, Vec<u8>),
    Delete(usize, usize),
}

fn mutate(seed: &[u8], muts: &[Mutation]) -> Vec<u8> {
    let mut v = seed.to_vec();
    for m in muts {
        match m {
            Mutation::Flip(i, x) => {
                if !v.is_empty() {
                    let i = i % v.len();
                    if let Some(b) = v.get_mut(i) {
                        *b ^= x | 1;
                    }
                }
            }
            Mutation::Truncate(n) => {
                let n = n % (v.len() + 1);
                v.truncate(n);
            }
            Mutation::Insert(i, bytes) => {
                let i = i % (v.len() + 1);
                v.splice(i..i, bytes.iter().copied());
            }
            Mutation::Delete(i, n) => {
                if !v.is_empty() {
                    let i = i % v.len();
                    let end = (i + n % 8).min(v.len());
                    v.drain(i..end);
                }
            }
        }
    }
    v
}

fn mutation() -> impl Strategy<Value = Mutation> {
    prop_oneof![
        (any::<usize>(), any::<u8>()).prop_map(|(i, x)| Mutation::Flip(i, x)),
        any::<usize>().prop_map(Mutation::Truncate),
        (any::<usize>(), proptest::collection::vec(any::<u8>(), 1..6))
            .prop_map(|(i, b)| Mutation::Insert(i, b)),
        (any::<usize>(), any::<usize>()).prop_map(|(i, n)| Mutation::Delete(i, n)),
    ]
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 192, ..ProptestConfig::default() })]

    #[test]
    fn arbitrary_datagrams(bytes in proptest::collection::vec(any::<u8>(), 0..1500)) {
        check_datagram(&bytes);
    }

    #[test]
    fn mutated_datagrams(which in 0usize..3, muts in proptest::collection::vec(mutation(), 1..6)) {
        let w = world();
        let seed = w.seeds.get(which).cloned().unwrap_or_default();
        check_datagram(&mutate(&seed, &muts));
    }

    #[test]
    fn arbitrary_streams(bytes in proptest::collection::vec(any::<u8>(), 0..3000), kpasswd in any::<bool>()) {
        check_stream(&bytes, kpasswd);
    }

    #[test]
    fn mutated_streams(which in 0usize..3, muts in proptest::collection::vec(mutation(), 1..6), twice in any::<bool>()) {
        let w = world();
        let seed = w.seeds.get(which).cloned().unwrap_or_default();
        let m = mutate(&seed, &muts);
        let mut input = frame(&m);
        if twice {
            input.extend(frame(&seed));
        }
        check_stream(&input, false);
        check_stream(&mutate(&frame(&seed), &muts), false);
    }
}
