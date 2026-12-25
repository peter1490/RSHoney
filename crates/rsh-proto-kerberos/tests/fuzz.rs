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
use rsh_proto_kerberos::msg::fast as msg_fast;
use rsh_proto_kerberos::msg::{
    AuthDataEntry, Checksum, EncryptedData, KerberosFlags, PaData, decode_message, kpasswd, padata,
};
use rsh_proto_kerberos::pac::{
    MAX_PAC_BUFFERS, PacSubject, build_pac, find_pac, parse_pac, verify_pac,
};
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

// ---------------------------------------------------------------------------------------------
// The parsers of the armored structures, the PAC, PKINIT and password change, on their own.
// Those behind encryption are unreachable from random datagrams.
// ---------------------------------------------------------------------------------------------

fn parse_all(bytes: &[u8]) {
    let limits = world().a.persona.decoding.limits.clone();
    let tol = world().a.persona.decoding.tolerances.clone();
    let dec = || Decoder::new(&limits, &tol);
    let _ = msg_fast::decode_fast_request(&mut dec(), bytes).map(|r| r.armor_ap_req(&mut dec()));
    let _ = msg_fast::decode_fast_reply(&mut dec(), bytes);
    let _ = msg_fast::FastReq::decode(&mut dec(), bytes);
    let _ = msg_fast::FastResponse::decode(&mut dec(), bytes);
    let _ = msg_fast::decode_pk_as_req(&mut dec(), bytes);
    let _ = padata::PaForUser::decode(&mut dec(), bytes);
    let _ = padata::decodes_as_s4u_x509_user(&mut dec(), bytes);
    let _ = kpasswd::parse(bytes);
    if let Ok(p) = parse_pac(bytes) {
        assert!(p.buffers.len() <= MAX_PAC_BUFFERS);
        assert!(
            p.buffers
                .iter()
                .all(|b| b.offset + b.data.len() <= bytes.len())
        );
    }
    let key = user_key(Etype::Aes128Sha1, "k", b"s");
    let _ = verify_pac(bytes, &key, &key, Some(bytes));
    let _ = find_pac(
        &mut dec(),
        &[AuthDataEntry {
            ad_type: 1,
            ad_data: bytes.to_vec(),
        }],
    );
}

/// One well-formed encoding of every structure above.
fn well_formed() -> &'static [Vec<u8>] {
    static W: OnceLock<Vec<Vec<u8>>> = OnceLock::new();
    W.get_or_init(|| {
        let w = world();
        let sealed = EncryptedData {
            etype: 18,
            kvno: Some(3),
            cipher: vec![7; 48],
            extra: Vec::new(),
        };
        let checksum = Checksum {
            cksumtype: 16,
            checksum: vec![9; 12],
            extra: Vec::new(),
        };
        let armored = msg_fast::FastArmoredReq {
            armor: Some(msg_fast::FastArmor {
                armor_type: 1,
                armor_value: w.seeds.get(1).cloned().unwrap_or_default(),
            }),
            req_checksum: checksum,
            enc_fast_req: sealed.clone(),
        };
        let padata = vec![PaData::new(149, vec![1, 2, 3])];
        let request = msg_fast::FastReq {
            options: KerberosFlags::from_u32(0),
            padata: padata.clone(),
            body: Req::as_req(HONEY_USER, &[18], w.a.now()).body(),
        };
        let response = msg_fast::FastResponse {
            padata,
            strengthen_key: None,
            finished: None,
            nonce: 7,
        };
        let identity = yaml("{ user_rid: 1105, primary_group_rid: 513 }");
        let key = user_key(Etype::Aes128Sha1, "k", b"s");
        let pac = build_pac(
            &pac_config(),
            &PacSubject {
                identity: &identity,
                client_name: HONEY_USER,
                authtime: 0,
                requested: None,
            },
            &key,
            &key,
            Some(b"ticket"),
        )
        .unwrap_or_else(|e| panic!("{e}"));
        vec![
            armored.encode(),
            msg_fast::encode_fast_reply(&sealed),
            request.encode(),
            response.encode(),
            kpasswd::frame_request(1, &[0x6e, 0x00], &[0x75, 0x00]).unwrap_or_default(),
            pac,
        ]
    })
}

#[test]
fn well_formed_structures_parse() {
    let w = well_formed();
    let limits = DecodeLimits::generous();
    let tol = Tolerances::strict();
    let dec = || Decoder::new(&limits, &tol);
    assert!(msg_fast::decode_fast_request(&mut dec(), &w[0]).is_ok());
    assert!(msg_fast::decode_fast_reply(&mut dec(), &w[1]).is_ok());
    assert!(msg_fast::FastReq::decode(&mut dec(), &w[2]).is_ok());
    assert!(msg_fast::FastResponse::decode(&mut dec(), &w[3]).is_ok());
    assert!(kpasswd::parse(&w[4]).is_ok());
    assert!(parse_pac(&w[5]).is_ok());
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 512, ..ProptestConfig::default() })]

    #[test]
    fn inner_parsers_take_arbitrary_bytes(bytes in proptest::collection::vec(any::<u8>(), 0..2000)) {
        parse_all(&bytes);
    }

    #[test]
    fn inner_parsers_take_mutated_structures(which in 0usize..6, muts in proptest::collection::vec(mutation(), 1..6)) {
        let seed = well_formed().get(which).cloned().unwrap_or_default();
        parse_all(&mutate(&seed, &muts));
    }
}
