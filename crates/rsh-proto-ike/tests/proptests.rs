//! Property tests: arbitrary and mutated datagrams never panic, the codec is lossless, the
//! responder's actions and state stay bounded.

mod support;

use std::sync::Arc;
use std::time::Duration;

use proptest::collection::vec;
use proptest::prelude::*;
use rsh_proto_ike::codec::{self, Body, CodecLimits, FragmentV1, Payload, pt};
use rsh_proto_ike::crypto::{EncrAlg, HashAlg, cipher, ikev1};
use rsh_proto_ike::persona::{V1Fragmentation, V1Payload};
use rsh_proto_ike::responder::Rate;
use rsh_proto_ike::{IkePersona, Limits, ResponderConfig};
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

/// Persona A with everything that is off by default switched on: IKEv1 fragmentation (from
/// any initiator) and XAUTH with mode-config.
fn everything_on() -> IkePersona {
    let mut p = xauth_persona("illustrative-a-main-key");
    let v1 = p.ikev1.as_mut().unwrap();
    v1.fragmentation = Some(V1Fragmentation {
        client_vendor_ids: vec![],
        max_fragments: 6,
        fragment_responses_over: None,
        payload_header_byte: 0,
        first_fragment_id: None,
    });
    for t in &mut v1.main_sa_response.payloads {
        assert!(!matches!(t.payload, V1Payload::CertRequest { .. }));
    }
    p.validate().unwrap();
    p
}

fn full_harness(seed: u64) -> Harness {
    let cfg = ResponderConfig {
        limits: limits(),
        ..config()
    };
    Harness::with(
        everything_on(),
        cfg,
        seed,
        Arc::new(TestAuth {
            accept: true,
            ..TestAuth::default()
        }),
    )
}

/// The initiator's side of an XAUTH exchange up to the responder's request: the harness, the
/// client, its keys and the last ciphertext block of phase 1.
struct Phase1Done {
    h: Harness,
    client: V1Client,
    keys: ikev1::V1Keys,
    last_block: Vec<u8>,
    request_id: u32,
    /// The reply to the request chains on its last ciphertext block.
    request_last_block: Vec<u8>,
}

fn xauth_started(seed: u64) -> Phase1Done {
    let mut h = full_harness(seed);
    let mut client = V1Client::new(
        seed,
        &[V1Offer {
            auth: 65001,
            ..V1_AES128_SHA1_PSK_G2
        }],
    );
    let mm2 = one_send(&h.send(PEER, LOCAL, &client.mm1()));
    let mm3 = client.mm3(&mm2, None);
    let mm4 = one_send(&h.send(PEER, LOCAL, &mm3));
    client.read_mm4(&mm4);
    let (_, keys) = client.keys(
        HashAlg::Sha1,
        EncrAlg::AesCbc { key_bits: 128 },
        b"illustrative-a-main-key",
    );
    let mm5 = client.mm5(
        HashAlg::Sha1,
        EncrAlg::AesCbc { key_bits: 128 },
        b"illustrative-a-main-key",
    );
    let actions = h.send(PEER, LOCAL, &mm5);
    let request = authorizations(&actions).pop().expect("policy asked");
    let actions = h.decide(&request, true);
    let sent = sends(&actions);
    let last_block = sent[0].bytes[sent[0].bytes.len() - 16..].to_vec();
    let request_id = parse(&sent[1].bytes).header.message_id;
    let request_last_block = sent[1].bytes[sent[1].bytes.len() - 16..].to_vec();
    Phase1Done {
        h,
        client,
        keys,
        last_block,
        request_id,
        request_last_block,
    }
}

impl Phase1Done {
    /// An encrypted transaction message whose plaintext is `chain` (first payload type
    /// `first`), IV and padding made as the protocol says.
    fn transaction(&self, msg_id: u32, first: u8, chain: &[u8]) -> Vec<u8> {
        let iv = if msg_id == self.request_id {
            self.request_last_block.clone()
        } else {
            HashAlg::Sha1.digest(&[&self.last_block, &msg_id.to_be_bytes()])[..16].to_vec()
        };
        let mut plain = chain.to_vec();
        plain.resize(plain.len().div_ceil(16).max(1) * 16, 0);
        cipher::cbc_encrypt(
            EncrAlg::AesCbc { key_bits: 128 },
            &self.keys.enc_key,
            &iv,
            &mut plain,
        )
        .unwrap();
        let mut header = v1_header(self.client.i_spi, self.client.r_spi, 6, 1, msg_id);
        header.next_payload = first;
        header.length = u32::try_from(28 + plain.len()).unwrap();
        let mut out = header_bytes(&header);
        out.extend_from_slice(&plain);
        out
    }

    /// `HASH(1), ATTR` with a correct hash over `attr_payload`.
    fn hashed(&self, msg_id: u32, attr_body: &[u8]) -> Vec<u8> {
        let mut attr = vec![0, 0];
        attr.extend_from_slice(&u16::try_from(attr_body.len() + 4).unwrap().to_be_bytes());
        attr.extend_from_slice(attr_body);
        let hash = ikev1::informational_hash(HashAlg::Sha1, &self.keys.skeyid_a, msg_id, &attr);
        let mut chain = vec![pt::V1_ATTR, 0];
        chain.extend_from_slice(&u16::try_from(hash.len() + 4).unwrap().to_be_bytes());
        chain.extend_from_slice(&hash);
        chain.extend_from_slice(&attr);
        chain
    }
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 128, ..ProptestConfig::default() })]

    /// Fragment payloads of any content, numbering and order: no panic, bounded state.
    #[test]
    fn arbitrary_fragments_are_bounded(
        frags in vec(
            (any::<u16>(), 0u8..12, any::<bool>(), vec(any::<u8>(), 0..300), any::<bool>()),
            1..24,
        ),
        seed in 0u64..4,
    ) {
        let mut h = full_harness(seed);
        let mut client = V1Client::new(seed, &[V1_AES128_SHA1_PSK_G2]);
        let mm2 = one_send(&h.send(PEER, LOCAL, &client.mm1()));
        let _ = client.mm3(&mm2, None);
        for (id, number, last, data, encrypted) in frags {
            let frag = Payload::new(
                pt::V1_FRAG,
                0,
                Body::FragV1(FragmentV1 {
                    id: id % 3,
                    number,
                    flags: u8::from(last),
                    data,
                }),
            );
            let bytes = message(
                v1_header(client.i_spi, client.r_spi, 2, u8::from(encrypted), 0),
                vec![frag],
            );
            let actions = h.send(PEER, LOCAL, &bytes);
            prop_assert!(actions.len() <= 3, "{actions:?}");
            check_bounds(&h)?;
        }
        h.advance(Duration::from_secs(120));
        prop_assert_eq!(h.r.state_sizes().half_open, 0);
    }

    /// Transaction messages that decrypt to anything, hashed correctly or not.
    #[test]
    fn arbitrary_transaction_messages_after_phase_1(
        messages in vec(
            (any::<bool>(), 1u32..5, any::<u8>(), vec(any::<u8>(), 0..200), mutations()),
            1..8,
        ),
        seed in 0u64..3,
    ) {
        let mut done = xauth_started(seed);
        for (hashed, id, first, body, ms) in messages {
            let msg_id = if id == 1 { done.request_id } else { id };
            let bytes = if hashed {
                // A correct HASH(1) over an arbitrary attribute payload.
                let chain = done.hashed(msg_id, &body);
                done.transaction(msg_id, pt::V1_HASH, &mutate(chain, &ms[..1]))
            } else {
                done.transaction(msg_id, first, &body)
            };
            let actions = done.h.send(PEER, LOCAL, &bytes);
            prop_assert!(actions.len() <= 4, "{actions:?}");
            if let Some(request) = authorizations(&actions).pop() {
                let _ = done.h.decide(&request, seed % 2 == 0);
            }
            check_bounds(&done.h)?;
        }
        done.h.advance(Duration::from_secs(120));
        prop_assert_eq!(done.h.r.state_sizes().half_open, 0);
    }
}

/// The helpers above really drive XAUTH: a correct reply is captured.
#[test]
fn the_transaction_helpers_produce_a_reply_the_responder_accepts() {
    let mut done = xauth_started(1);
    // CFG_REPLY with a user name and a password.
    let mut attr = vec![2, 0, 0, 1];
    for (t, v) in [(16521u16, b"bob".as_slice()), (16522, b"pw")] {
        attr.extend_from_slice(&t.to_be_bytes());
        attr.extend_from_slice(&u16::try_from(v.len()).unwrap().to_be_bytes());
        attr.extend_from_slice(v);
    }
    let msg_id = done.request_id;
    let chain = done.hashed(msg_id, &attr);
    let bytes = done.transaction(msg_id, pt::V1_HASH, &chain);
    let actions = done.h.send(PEER, LOCAL, &bytes);
    assert_eq!(authorizations(&actions).len(), 1, "{:?}", done.h.events());
    let users: Vec<_> = credentials(&done.h.events())
        .into_iter()
        .filter(|c| c.credential.mechanism == "ike-xauth")
        .map(|c| c.credential.username)
        .collect();
    assert_eq!(users, [Some("bob".to_owned())]);
}
