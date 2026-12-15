//! Property tests: arbitrary and mutated datagrams never panic, the codec is lossless, the
//! responder's actions and state stay bounded.

mod support;

use std::sync::Arc;
use std::time::Duration;

use proptest::collection::vec;
use proptest::prelude::*;
use rsh_proto_ike::codec::{self, CodecLimits};
use rsh_proto_ike::crypto::{EncrAlg, HashAlg};
use rsh_proto_ike::responder::Rate;
use rsh_proto_ike::{Limits, ResponderConfig};
use support::*;

fn limits() -> Limits {
    Limits {
        max_half_open: 8,
        max_half_open_per_source: 3,
        max_tracked_sources: 6,
        source_rate: Rate {
            burst: 1_000,
            per_second: 1_000,
        },
        expensive_rate: Rate {
            burst: 6,
            per_second: 2,
        },
        max_pending_sends: 4,
        max_reassembly_bytes: 4_096,
        ..Limits::default()
    }
}

fn harness(name: &str, seed: u64) -> Harness {
    let cfg = ResponderConfig {
        limits: limits(),
        ..config()
    };
    Harness::with(persona(name), cfg, seed, Arc::new(TestAuth::default()))
}

fn check_bounds(h: &Harness) -> Result<(), TestCaseError> {
    let s = h.r.state_sizes();
    let l = limits();
    prop_assert!(s.half_open <= l.max_half_open, "{s:?}");
    prop_assert!(s.tracked_sources <= l.max_tracked_sources, "{s:?}");
    prop_assert!(s.pending_sends <= l.max_pending_sends, "{s:?}");
    prop_assert!(
        s.timers <= 2 * (2 * l.max_half_open + l.max_pending_sends + 64) + 2,
        "{s:?}"
    );
    Ok(())
}

/// A header with a plausible version, then arbitrary bytes; the length is sometimes right.
fn ike_like() -> impl Strategy<Value = Vec<u8>> {
    (
        prop_oneof![Just(0x10u8), Just(0x20u8), any::<u8>()],
        any::<u8>(),
        any::<u8>(),
        any::<u8>(),
        any::<[u8; 16]>(),
        vec(any::<u8>(), 0..300),
        any::<bool>(),
    )
        .prop_map(|(version, next, exch, flags, spis, body, fix_len)| {
            let mut b = spis.to_vec();
            b.extend_from_slice(&[next, version, exch, flags, 0, 0, 0, 0]);
            let len = if fix_len { 28 + body.len() } else { body.len() };
            b.extend_from_slice(&(len as u32).to_be_bytes());
            b.extend_from_slice(&body);
            b
        })
}

#[derive(Clone, Debug)]
enum Mutation {
    Flip(usize, u8),
    Truncate(usize),
    Append(Vec<u8>),
    Insert(usize, u8),
}

fn mutations() -> impl Strategy<Value = Vec<Mutation>> {
    vec(
        prop_oneof![
            4 => (any::<usize>(), 1u8..=255).prop_map(|(i, x)| Mutation::Flip(i, x)),
            1 => any::<usize>().prop_map(Mutation::Truncate),
            1 => vec(any::<u8>(), 1..16).prop_map(Mutation::Append),
            1 => (any::<usize>(), any::<u8>()).prop_map(|(i, x)| Mutation::Insert(i, x)),
        ],
        1..4,
    )
}

fn mutate(mut b: Vec<u8>, ms: &[Mutation]) -> Vec<u8> {
    for m in ms {
        match m {
            Mutation::Flip(i, x) if !b.is_empty() => {
                let n = b.len();
                b[i % n] ^= x;
            }
            Mutation::Truncate(i) if !b.is_empty() => {
                let n = b.len();
                b.truncate(i % n);
            }
            Mutation::Append(extra) => b.extend_from_slice(extra),
            Mutation::Insert(i, x) => {
                let n = b.len() + 1;
                b.insert(i % n, *x);
            }
            _ => {}
        }
    }
    b
}

const PEERS: [&str; 4] = [
    "192.0.2.10:500",
    "192.0.2.10:4500",
    "192.0.2.11:500",
    "[2001:db8::1]:500",
];
const LOCALS: [&str; 2] = [LOCAL, LOCAL_NATT];

proptest! {
    #![proptest_config(ProptestConfig { cases: 512, ..ProptestConfig::default() })]

    #[test]
    fn codec_is_lossless_on_arbitrary_input(bytes in prop_oneof![vec(any::<u8>(), 0..400), ike_like()]) {
        if let Ok(p) = codec::parse(&bytes, &CodecLimits::default()) {
            prop_assert_eq!(p.message.encode().unwrap(), bytes);
        }
    }

    #[test]
    fn port_4500_classifier_never_panics(bytes in vec(any::<u8>(), 0..64)) {
        let _ = codec::classify_port4500(&bytes);
    }
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 128, ..ProptestConfig::default() })]

    #[test]
    fn responder_survives_arbitrary_datagrams(
        persona_b in any::<bool>(),
        datagrams in vec(
            (0usize..4, 0usize..2, prop_oneof![vec(any::<u8>(), 0..200), ike_like()], 0u64..3_000),
            1..24,
        ),
    ) {
        let mut h = harness(if persona_b { "gateway-b" } else { "gateway-a" }, 1);
        for (peer, local, bytes, wait) in datagrams {
            let actions = h.send(PEERS[peer], LOCALS[local], &bytes);
            prop_assert!(actions.len() <= 2, "{actions:?}");
            for d in sends(&actions) {
                prop_assert!(d.bytes.len() as f64 <= h.r.persona().max_amplification * bytes.len() as f64);
            }
            h.advance(Duration::from_millis(wait));
            check_bounds(&h)?;
        }
        h.advance(Duration::from_secs(120));
        prop_assert_eq!(h.r.state_sizes().half_open, 0);
    }

    #[test]
    fn mutated_first_messages(persona_b in any::<bool>(), which in 0usize..3, ms in mutations(), seed in 0u64..4) {
        let mut h = harness(if persona_b { "gateway-b" } else { "gateway-a" }, seed);
        let base = match which {
            0 => V1Client::new(seed, &[V1_AES128_SHA1_PSK_G2]).mm1(),
            1 => V1Client::new(seed, &[V1_AES128_SHA1_PSK_G2]).am1(),
            _ => V2Client::new(seed, v2_sa(vec![v2_cbc_proposal(19)]), 19).sa_init(),
        };
        let bytes = mutate(base, &ms);
        let actions = h.send(PEER, LOCAL, &bytes);
        prop_assert!(actions.len() <= 2);
        check_bounds(&h)?;
        h.advance(Duration::from_secs(60));
        check_bounds(&h)?;
    }

    #[test]
    fn mutated_ike_auth(ms in mutations(), seed in 0u64..4, fragmented in any::<bool>()) {
        let mut h = harness("gateway-a", seed);
        let mut c = V2Client::new(seed, v2_sa(vec![v2_cbc_proposal(19)]), 19);
        let r = one_send(&h.send(PEER, LOCAL, &c.sa_init()));
        let mut s = c.session(&r);
        let inner = s.auth_payloads(&V2Session::idi(3, b"alice@example.test"), b"k");
        let messages = if fragmented { s.fragmented(35, inner, 48) } else { vec![s.sealed(35, inner)] };
        for (i, m) in messages.into_iter().enumerate() {
            let bytes = if i == 0 { mutate(m, &ms) } else { m };
            let actions = h.send(PEER, LOCAL, &bytes);
            prop_assert!(actions.len() <= 2);
            check_bounds(&h)?;
        }
    }

    #[test]
    fn mutated_main_mode_tail(ms in mutations(), seed in 0u64..4, at_mm3 in any::<bool>()) {
        let mut h = harness("gateway-a", seed);
        let mut c = V1Client::new(seed, &[V1_AES128_SHA1_PSK_G2]);
        let mm2 = one_send(&h.send(PEER, LOCAL, &c.mm1()));
        let mm3 = c.mm3(&mm2, None);
        if at_mm3 {
            let actions = h.send(PEER, LOCAL, &mutate(mm3, &ms));
            prop_assert!(actions.len() <= 2);
        } else {
            let mm4 = one_send(&h.send(PEER, LOCAL, &mm3));
            c.read_mm4(&mm4);
            let mm5 = c.mm5(HashAlg::Sha1, EncrAlg::AesCbc { key_bits: 128 }, b"illustrative-a-main-key");
            let actions = h.send(PEER, LOCAL, &mutate(mm5, &ms));
            prop_assert!(actions.len() <= 2);
        }
        check_bounds(&h)?;
    }
}
