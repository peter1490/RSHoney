//! IKEv2 responder behaviour against an in-test initiator, for the two illustrative personas.

mod support;

use std::sync::Arc;
use std::time::Duration;

use rsh_base::CapturedSecret;
use rsh_proto_ike::codec::{
    Body, CpAttribute, CpPayload, Delete, KeV2, Notify, Payload, ProposalV2, SaV2, TransformV2, pt,
};
use rsh_proto_ike::crypto::ikev2;
use rsh_proto_ike::event::{IdentitySource, ProtocolAnomaly};
use rsh_proto_ike::{DropReason, IkeEvent};
use support::*;

fn a_client(seed: u64) -> V2Client {
    V2Client::new(seed, v2_sa(vec![v2_cbc_proposal(19)]), 19)
}

fn establish_a(h: &mut Harness, c: &mut V2Client) -> V2Session {
    let m1 = c.sa_init();
    let r = one_send(&h.send(PEER, LOCAL, &m1));
    c.session(&r)
}

/// Persona B always demands a cookie and delays its IKE_SA_INIT answer by 40 ms.
fn establish_b(h: &mut Harness, c: &mut V2Client) -> V2Session {
    let m1 = c.sa_init();
    let cookie = first_notify(&parse(&one_send(&h.send(PEER, LOCAL, &m1)))).data;
    let m1b = c.sa_init_with_cookie(Some(cookie));
    assert!(
        sends(&h.send(PEER, LOCAL, &m1b)).is_empty(),
        "answer is delayed"
    );
    let r = one_send(&h.advance(Duration::from_millis(40)));
    c.session(&r)
}

fn notify(t: u16, data: Vec<u8>) -> Payload {
    Payload::new(
        pt::V2_N,
        0,
        Body::Notify(Notify {
            doi: None,
            protocol_id: 0,
            notify_type: t,
            spi: Vec::new(),
            data,
        }),
    )
}

fn last_tf(t: TransformV2) -> TransformV2 {
    TransformV2 { last: 0, ..t }
}

#[test]
fn persona_a_sa_init_response_is_byte_exact() {
    let mut h = Harness::new("gateway-a", 7);
    let mut c = a_client(100)
        .with_natd(addr(PEER), addr(LOCAL))
        .notify(16430, Vec::new());
    let m1 = c.sa_init();
    let r = one_send(&h.send(PEER, LOCAL, &m1));
    let m = parse(&r);
    let r_spi = m.header.responder_spi;
    assert_eq!(r_spi[0], 0xa1, "fixed SPI prefix");
    let ke = m
        .payloads
        .iter()
        .find_map(|p| match &p.body {
            Body::KeV2(k) => Some(k.data.clone()),
            _ => None,
        })
        .unwrap();
    let nr = data_of(&m, pt::V2_NONCE);
    assert_eq!(ke.len(), 64);
    assert_eq!(nr.len(), 32);
    let sa = SaV2 {
        proposals: vec![ProposalV2 {
            last: 0,
            reserved: 0,
            number: 1,
            protocol_id: 1,
            spi: Vec::new(),
            declared_transforms: 4,
            transforms: vec![
                tf(1, 12, Some(128)),
                tf(2, 5, None),
                tf(3, 12, None),
                last_tf(tf(4, 19, None)),
            ],
        }],
    };
    let expected = message(
        v2_header(c.spi, r_spi, 34, 0x20, 0),
        vec![
            Payload::new(pt::V2_SA, 0, Body::SaV2(sa)),
            Payload::new(
                pt::V2_KE,
                0,
                Body::KeV2(KeV2 {
                    group: 19,
                    reserved: 0,
                    data: ke,
                }),
            ),
            Payload::new(pt::V2_NONCE, 0, Body::Nonce { data: nr }),
            notify(16388, natd_v2(&c.spi, &r_spi, addr(LOCAL))),
            notify(16389, natd_v2(&c.spi, &r_spi, addr(PEER))),
            notify(16430, Vec::new()),
            Payload::new(
                pt::V2_V,
                0,
                Body::VendorId {
                    data: hex::decode("a6b0ec4271dc31432abe2e2339ad105b").unwrap(),
                },
            ),
        ],
    );
    assert_eq!(hex::encode(&r), hex::encode(&expected));
    // The responder's keys agree with the initiator's: the session opens later messages.
    let _ = c.session(&r);
    // Telemetry: the client offer, in wire order, with its fingerprint.
    let events = h.events();
    let offer = events
        .iter()
        .find_map(|e| match e {
            IkeEvent::ClientOffer(o) => Some(o.clone()),
            _ => None,
        })
        .expect("client offer");
    assert_eq!(offer.payload_order, vec![33, 34, 40, 41, 41, 41]);
    assert_eq!(offer.notify_types, vec![16388, 16389, 16430]);
    assert_eq!(offer.ke_group, Some(19));
    assert_eq!(offer.fingerprint.hash.len(), 24);
    assert!(
        events
            .iter()
            .any(|e| matches!(e, IkeEvent::Exchange(x) if x.outcome == "sa_init_sent"))
    );
}

#[test]
fn persona_b_demands_a_cookie_then_answers_in_its_own_layout() {
    let mut h = Harness::new("gateway-b", 7);
    let mut c = a_client(100);
    let m1 = c.sa_init();
    let r = one_send(&h.send(PEER, LOCAL, &m1));
    let m = parse(&r);
    let cookie = first_notify(&m).data;
    assert_eq!(cookie.len(), 16);
    let expected = message(
        v2_header(c.spi, [0; 8], 34, 0x20, 0),
        vec![notify(16390, cookie.clone())],
    );
    assert_eq!(r, expected, "cookie demand is byte-exact");
    assert_eq!(h.r.state_sizes().half_open, 0, "no state before the cookie");

    let m1b = c.sa_init_with_cookie(Some(cookie));
    assert!(sends(&h.send(PEER, LOCAL, &m1b)).is_empty());
    assert!(sends(&h.advance(Duration::from_millis(39))).is_empty());
    let r = one_send(&h.advance(Duration::from_millis(1)));
    let m = parse(&r);
    let r_spi = m.header.responder_spi;
    assert_eq!(&r_spi[..2], &[0xb2, 0xb2]);
    let types: Vec<u8> = m.payloads.iter().map(|p| p.payload_type).collect();
    assert_eq!(types, vec![33, 40, 34, 43, 38, 41, 41]);
    let ke = m
        .payloads
        .iter()
        .find_map(|p| match &p.body {
            Body::KeV2(k) => Some(k.data.clone()),
            _ => None,
        })
        .unwrap();
    let nr = data_of(&m, pt::V2_NONCE);
    assert_eq!(nr.len(), 48);
    // Fixed transform order 1, 3, 2, 4; proposal SPI empty; reserved zero; short key length.
    let sa = SaV2 {
        proposals: vec![ProposalV2 {
            last: 0,
            reserved: 0,
            number: 1,
            protocol_id: 1,
            spi: Vec::new(),
            declared_transforms: 4,
            transforms: vec![
                tf(1, 12, Some(128)),
                tf(3, 12, None),
                tf(2, 5, None),
                last_tf(tf(4, 19, None)),
            ],
        }],
    };
    let expected = message(
        v2_header(c.spi, r_spi, 34, 0x20, 0),
        vec![
            Payload::new(pt::V2_SA, 0, Body::SaV2(sa)),
            Payload::new(pt::V2_NONCE, 0, Body::Nonce { data: nr }),
            Payload::new(
                pt::V2_KE,
                0,
                Body::KeV2(KeV2 {
                    group: 19,
                    reserved: 0,
                    data: ke,
                }),
            ),
            Payload::new(
                pt::V2_V,
                0,
                Body::VendorId {
                    data: hex::decode("6ea286dbce6ffd1c1f241b2b97dcabd5").unwrap(),
                },
            ),
            Payload::new(
                pt::V2_CERTREQ,
                0,
                Body::CertReq(rsh_proto_ike::codec::CertLike {
                    encoding: 4,
                    data: Vec::new(),
                }),
            ),
            notify(16388, natd_v2(&c.spi, &r_spi, addr(LOCAL))),
            notify(16389, natd_v2(&c.spi, &r_spi, addr(PEER))),
        ],
    );
    assert_eq!(hex::encode(&r), hex::encode(&expected));
}

#[test]
fn responses_are_deterministic_per_seed_and_differ_between_personas() {
    let run = |name: &str, seed: u64| {
        let mut h = Harness::new(name, seed);
        let mut c = a_client(5);
        one_send(&h.send(PEER, LOCAL, &c.sa_init()))
    };
    assert_eq!(run("gateway-a", 1), run("gateway-a", 1));
    assert_ne!(run("gateway-a", 1), run("gateway-a", 2));
    assert_ne!(run("gateway-a", 1), run("gateway-b", 1));
}

#[test]
fn invalid_ke_payload_names_the_preferred_group() {
    // A: the client offers only group 31 but sends a group-19 key exchange.
    let mut h = Harness::new("gateway-a", 1);
    let sa = v2_sa(vec![vec![
        tf(1, 12, Some(128)),
        tf(2, 5, None),
        tf(3, 12, None),
        tf(4, 31, None),
    ]]);
    let mut c = V2Client::new(3, sa, 19);
    let r = one_send(&h.send(PEER, LOCAL, &c.sa_init()));
    let expected = message(
        v2_header(c.spi, [0; 8], 34, 0x20, 0),
        vec![notify(17, vec![0, 31])],
    );
    assert_eq!(r, expected);
    assert_eq!(h.r.state_sizes().half_open, 0);

    // B prefers its own group order even though the client's key exchange is acceptable;
    // its reaction carries a generated SPI and a critical-bit header byte.
    let mut h = Harness::new("gateway-b", 1);
    let sa = v2_sa(vec![vec![
        tf(1, 20, Some(128)),
        tf(2, 5, None),
        tf(4, 31, None),
        tf(4, 19, None),
    ]]);
    let mut c = V2Client::new(3, sa, 19);
    let cookie = first_notify(&parse(&one_send(&h.send(PEER, LOCAL, &c.sa_init())))).data;
    let r = one_send(&h.send(PEER, LOCAL, &c.sa_init_with_cookie(Some(cookie))));
    let m = parse(&r);
    assert_eq!(&m.header.responder_spi[..2], &[0xb2, 0xb2]);
    assert_eq!(m.payloads[0].flags, 0x80);
    assert_eq!(first_notify(&m).notify_type, 17);
    assert_eq!(first_notify(&m).data, vec![0, 31]);
}

#[test]
fn no_proposal_chosen_per_persona() {
    let sa = v2_sa(vec![vec![
        tf(1, 3, None),
        tf(2, 1, None),
        tf(3, 1, None),
        tf(4, 2, None),
    ]]);
    let mut h = Harness::new("gateway-a", 1);
    let mut c = V2Client::new(4, sa.clone(), 2);
    let r = one_send(&h.send(PEER, LOCAL, &c.sa_init()));
    assert_eq!(
        r,
        message(
            v2_header(c.spi, [0; 8], 34, 0x20, 0),
            vec![notify(14, Vec::new())]
        )
    );
    let mut h = Harness::new("gateway-b", 1);
    let cookie = first_notify(&parse(&one_send(&h.send(PEER, LOCAL, &c.sa_init())))).data;
    assert!(
        sends(&h.send(PEER, LOCAL, &c.sa_init_with_cookie(Some(cookie)))).is_empty(),
        "B is silent"
    );
    assert!(outcomes(&h.events()).contains(&"reaction:no_proposal_chosen:silence".to_owned()));
}

#[test]
fn unsupported_critical_payload_and_invalid_syntax() {
    let mut h = Harness::new("gateway-a", 1);
    let mut c = a_client(9);
    c.sa_init();
    let mut m = parse(&c.msg1);
    m.payloads.push(Payload::new(
        99,
        0x80,
        Body::Raw {
            data: vec![1, 2, 3],
        },
    ));
    m.finalize().unwrap();
    let bytes = m.encode().unwrap();
    let r = one_send(&h.send(PEER, LOCAL, &bytes));
    assert_eq!(
        r,
        message(
            v2_header(c.spi, [0; 8], 34, 0x20, 0),
            vec![notify(1, vec![99])]
        )
    );
    // A non-critical unknown payload is ignored.
    let mut m = parse(&c.msg1);
    m.payloads.push(Payload::new(
        99,
        0,
        Body::Raw {
            data: vec![1, 2, 3],
        },
    ));
    m.finalize().unwrap();
    let r = one_send(&h.send(PEER, LOCAL, &m.encode().unwrap()));
    assert_eq!(parse(&r).payloads[0].payload_type, pt::V2_SA);

    // Missing nonce: INVALID_SYNTAX.
    let mut h = Harness::new("gateway-a", 1);
    let mut m = parse(&c.msg1);
    m.payloads.retain(|p| p.payload_type != pt::V2_NONCE);
    m.finalize().unwrap();
    let r = one_send(&h.send(PEER, LOCAL, &m.encode().unwrap()));
    assert_eq!(first_notify(&parse(&r)).notify_type, 7);
    assert!(h.events().iter().any(|e| matches!(
        e,
        IkeEvent::Anomaly(a) if format!("{:?}", a.detail).contains("MissingPayload")
    )));
}

#[test]
fn invalid_spi_and_unknown_major_version() {
    let mut c = a_client(11);
    let bogus = message(
        v2_header(c.spi, [9; 8], 35, 0x08, 1),
        vec![Payload::new(pt::V2_SK, 0, Body::Sk { data: vec![0; 48] })],
    );
    let mut h = Harness::new("gateway-a", 1);
    assert!(sends(&h.send(PEER, LOCAL, &bogus)).is_empty());
    let mut h = Harness::new("gateway-b", 1);
    let r = one_send(&h.send(PEER, LOCAL, &bogus));
    let mut expected_payload = notify(4, Vec::new());
    if let Body::Notify(n) = &mut expected_payload.body {
        n.protocol_id = 1;
    }
    assert_eq!(
        r,
        message(
            v2_header(c.spi, [9; 8], 37, 0x20, 0),
            vec![expected_payload]
        )
    );
    assert_eq!(h.r.counters().dropped(DropReason::UnknownSa), 1);

    // Major version 3.
    let mut m = parse(&c.sa_init());
    m.header.version = 0x30;
    let bytes = m.encode().unwrap();
    let mut h = Harness::new("gateway-a", 1);
    assert!(sends(&h.send(PEER, LOCAL, &bytes)).is_empty());
    let mut h = Harness::new("gateway-b", 1);
    let r = parse(&one_send(&h.send(PEER, LOCAL, &bytes)));
    assert_eq!(first_notify(&r).notify_type, 5);
    assert_eq!(r.header.version, 0x20);
}

#[test]
fn version_not_supported_reaction() {
    let mut p = persona("gateway-a");
    p.ikev1 = None;
    p.reactions.v1_not_supported = p.reactions.v1.no_proposal_chosen.clone();
    let mut h = Harness::with(p, config(), 1, Arc::new(TestAuth::default()));
    let c = V1Client::new(1, &[V1_AES128_SHA1_PSK_G2]);
    let r = parse(&one_send(&h.send(PEER, LOCAL, &c.mm1())));
    assert_eq!(first_notify(&r).notify_type, 14);
    assert_eq!(r.header.exchange_type, 5);
}

#[test]
fn psk_authentication_is_captured_and_refused() {
    let mut h = Harness::new("gateway-a", 3);
    let mut c = a_client(21);
    let mut s = establish_a(&mut h, &mut c);
    h.events();
    let idi = V2Session::idi(3, b"alice@example.test");
    let mut inner = s.auth_payloads(&idi, b"illustrative-a-v2-key");
    inner.push(Payload::new(
        pt::V2_CP,
        0,
        Body::Cp(CpPayload {
            cfg_type: 1,
            reserved: vec![0; 3],
            attributes: vec![CpAttribute {
                reserved_bit: false,
                attr_type: 1,
                value: Vec::new(),
            }],
        }),
    ));
    let actions = h.send(PEER, LOCAL, &s.sealed(35, inner));
    assert!(
        sends(&actions).is_empty(),
        "nothing is sent before the verdict"
    );
    let auth = authorizations(&actions);
    assert_eq!(auth.len(), 1);
    assert_eq!(auth[0].credential.mechanism, "ikev2-psk");
    let events = h.events();
    let ids = identities(&events);
    assert_eq!(ids[0].source, IdentitySource::V2Initiator);
    assert_eq!(ids[0].value, "alice@example.test");
    assert!(
        events
            .iter()
            .any(|e| matches!(e, IkeEvent::ConfigRequest(_)))
    );
    let cred = &credentials(&events)[0];
    assert_eq!(cred.matches_persona_key, Some(true));
    let line = crackable(cred);
    assert!(line.starts_with("$ikev2-psk$sha256$"));
    assert_eq!(
        ikev2::check_psk_line(&line, b"illustrative-a-v2-key"),
        Some(true)
    );
    assert_eq!(ikev2::check_psk_line(&line, b"wrong"), Some(false));

    // The farm rejects: AUTHENTICATION_FAILED, encrypted, in response to message 1.
    let r = one_send(&h.decide(&auth[0], false));
    let (hdr, payloads) = s.open(&r);
    assert_eq!(
        (hdr.exchange_type, hdr.flags, hdr.message_id),
        (35, 0x20, 1)
    );
    assert_eq!(notify_types(&payloads), vec![24]);
    assert_eq!(h.r.state_sizes().half_open, 0, "state discarded");
    // A late duplicate decision is stale.
    assert!(h.decide(&auth[0], true).is_empty());
    assert_eq!(h.r.counters().dropped(DropReason::StaleAuthorization), 1);
}

#[test]
fn wrong_key_is_still_captured() {
    let mut h = Harness::new("gateway-a", 3);
    let mut c = a_client(22);
    let mut s = establish_a(&mut h, &mut c);
    let idi = V2Session::idi(3, b"alice@example.test");
    let inner = s.auth_payloads(&idi, b"guess-1");
    let actions = h.send(PEER, LOCAL, &s.sealed(35, inner));
    assert_eq!(authorizations(&actions).len(), 1);
    let cred = &credentials(&h.events())[0];
    assert_eq!(cred.matches_persona_key, Some(false));
    assert_eq!(
        ikev2::check_psk_line(&crackable(cred), b"guess-1"),
        Some(true)
    );
}

#[test]
fn accepted_attempt_still_gets_the_persona_refusal() {
    let mut h = Harness::new("gateway-b", 3);
    let mut c = a_client(23);
    let mut s = establish_b(&mut h, &mut c);
    let idi = V2Session::idi(2, b"anyone.example.test");
    let inner = s.auth_payloads(&idi, b"illustrative-b-v2-key");
    let actions = h.send(PEER, LOCAL, &s.sealed(35, inner));
    let auth = authorizations(&actions);
    let cred = &credentials(&h.events())[0];
    assert_eq!(cred.matches_persona_key, Some(true), "default key");
    let r = one_send(&h.decide(&auth[0], true));
    let (_, payloads) = s.open(&r);
    assert_eq!(notify_types(&payloads), vec![43]);
    assert_eq!(h.r.state_sizes().half_open, 0);
    // Padding per persona B: one extra block, incrementing fill.
    let sk = parse(&r);
    let Body::Sk { data } = &sk.payloads[0].body else {
        panic!()
    };
    assert!(data.len() > 8 + 16 + 8);
}

#[test]
fn eap_flow_captures_the_eap_identity() {
    let mut h = Harness::new("gateway-a", 4);
    let mut c = a_client(24);
    let mut s = establish_a(&mut h, &mut c);
    let idi = V2Session::idi(3, b"alice@example.test");
    let mut inner = vec![Payload::new(pt::V2_IDI, 0, Body::IdV2(idi.clone()))];
    inner.extend(child_payloads());
    let r = one_send(&h.send(PEER, LOCAL, &s.sealed(35, inner)));
    let (hdr, payloads) = s.open(&r);
    assert_eq!(hdr.message_id, 1);
    let types: Vec<u8> = payloads.iter().map(|p| p.payload_type).collect();
    assert_eq!(types, vec![pt::V2_IDR, pt::V2_AUTH, pt::V2_EAP]);
    // The responder's AUTH is computed with the persona's key for this identity.
    let idr_b = payloads[0].encode_body().unwrap();
    let Body::AuthV2(auth_r) = &payloads[1].body else {
        panic!()
    };
    let signed = ikev2::signed_octets(s.suite.prf, &s.msg2, &s.ni, &s.keys.sk_pr, &idr_b);
    assert_eq!(
        auth_r.data,
        ikev2::psk_auth(s.suite.prf, b"illustrative-a-v2-key", &signed)
    );
    let Body::Eap(eap) = &payloads[2].body else {
        panic!()
    };
    assert_eq!((eap.code, eap.eap_type), (1, Some(1)));
    let actions = h.send(
        PEER,
        LOCAL,
        &s.sealed(35, vec![eap_response_identity(eap.identifier, b"alice")]),
    );
    let auth = authorizations(&actions);
    assert_eq!(auth[0].credential.mechanism, "eap-identity");
    assert_eq!(auth[0].credential.username.as_deref(), Some("alice"));
    let ids = identities(&h.events());
    assert!(
        ids.iter()
            .any(|i| i.source == IdentitySource::Eap && i.value == "alice")
    );
    let r = one_send(&h.decide(&auth[0], false));
    let (hdr, payloads) = s.open(&r);
    assert_eq!(hdr.message_id, 2);
    assert_eq!(notify_types(&payloads), vec![24]);
}

#[test]
fn fragmented_auth_is_reassembled() {
    let mut h = Harness::new("gateway-a", 5);
    let mut c = a_client(25);
    let mut s = establish_a(&mut h, &mut c);
    let idi = V2Session::idi(3, b"alice@example.test");
    let inner = s.auth_payloads(&idi, b"illustrative-a-v2-key");
    let frags = s.fragmented(35, inner, 40);
    assert!(frags.len() >= 3);
    let n = frags.len();
    for (i, f) in frags.iter().enumerate() {
        let actions = h.send(PEER, LOCAL, f);
        if i + 1 < n {
            assert!(actions.is_empty(), "fragment {i} is stored");
        } else {
            assert_eq!(authorizations(&actions).len(), 1);
        }
    }
    let cred = &credentials(&h.events())[0];
    assert_eq!(cred.matches_persona_key, Some(true));

    // Persona B does not accept fragments.
    let mut h = Harness::new("gateway-b", 5);
    let mut c = a_client(26);
    let mut s = establish_b(&mut h, &mut c);
    let inner = s.auth_payloads(&idi, b"x");
    let frags = s.fragmented(35, inner, 40);
    assert!(h.send(PEER, LOCAL, &frags[0]).is_empty());
    assert_eq!(h.r.counters().dropped(DropReason::Fragment), 1);
}

#[test]
fn reassembly_memory_is_bounded() {
    let mut cfg = config();
    cfg.limits.max_reassembly_bytes = 64;
    let mut h = Harness::with(persona("gateway-a"), cfg, 5, Arc::new(TestAuth::default()));
    let mut c = a_client(27);
    let mut s = establish_a(&mut h, &mut c);
    let idi = V2Session::idi(3, b"alice@example.test");
    let frags = s.fragmented(35, s.auth_payloads(&idi, b"k"), 40);
    for f in &frags {
        h.send(PEER, LOCAL, f);
    }
    assert!(h.r.counters().dropped(DropReason::Fragment) >= 1);
    assert!(credentials(&h.events()).is_empty());
}

#[test]
fn integrity_failure_is_silent_for_a_and_keeps_the_sa() {
    let mut h = Harness::new("gateway-a", 6);
    let mut c = a_client(28);
    let mut s = establish_a(&mut h, &mut c);
    let idi = V2Session::idi(3, b"alice@example.test");
    let mut bytes = s.sealed(35, s.auth_payloads(&idi, b"k"));
    let n = bytes.len();
    bytes[n - 20] ^= 1;
    assert!(h.send(PEER, LOCAL, &bytes).is_empty());
    assert_eq!(h.r.counters().dropped(DropReason::Integrity), 1);
    assert!(h.events().iter().any(|e| matches!(
        e,
        IkeEvent::Anomaly(a) if format!("{:?}", a.detail).contains("IntegrityFailed")
    )));
    // The initiator retransmits a good copy with the same message ID.
    s.next_id = 1;
    let good = s.sealed(35, s.auth_payloads(&idi, b"k"));
    assert_eq!(authorizations(&h.send(PEER, LOCAL, &good)).len(), 1);
}

#[test]
fn nat_t_port_float_per_persona() {
    let mut h = Harness::new("gateway-a", 8);
    let mut c = a_client(29).with_natd(addr("10.0.0.2:500"), addr(LOCAL));
    let mut s = establish_a(&mut h, &mut c);
    let idi = V2Session::idi(3, b"alice@example.test");
    let mut wire = vec![0, 0, 0, 0];
    wire.extend(s.sealed(35, s.auth_payloads(&idi, b"k")));
    let actions = h.send(PEER_FLOAT, LOCAL_NATT, &wire);
    let auth = authorizations(&actions);
    assert_eq!(auth.len(), 1);
    assert_eq!(auth[0].conn.peer, addr(PEER_FLOAT));
    let out = sends(&h.decide(&auth[0], false));
    assert_eq!(out.len(), 1);
    assert_eq!(out[0].peer, addr(PEER_FLOAT));
    assert_eq!(out[0].local, addr(LOCAL_NATT));
    assert_eq!(&out[0].bytes[..4], &[0, 0, 0, 0], "non-ESP marker");
    let (_, payloads) = s.open(&out[0].bytes[4..]);
    assert_eq!(notify_types(&payloads), vec![24]);

    // Keepalives and ESP on 4500 are counted, never answered.
    assert!(h.send(PEER_FLOAT, LOCAL_NATT, &[0xff]).is_empty());
    assert!(
        h.send(PEER_FLOAT, LOCAL_NATT, &[1, 2, 3, 4, 5, 6, 7, 8, 9])
            .is_empty()
    );
    assert_eq!(h.r.counters().keepalives, 1);
    assert_eq!(h.r.counters().dropped(DropReason::Esp), 1);

    // B does not follow a port change: INVALID_IKE_SPI from its reaction table.
    let mut h = Harness::new("gateway-b", 8);
    let mut c = a_client(30);
    let mut s = establish_b(&mut h, &mut c);
    let mut wire = vec![0, 0, 0, 0];
    wire.extend(s.sealed(35, s.auth_payloads(&idi, b"k")));
    let r = sends(&h.send(PEER_FLOAT, LOCAL_NATT, &wire));
    assert_eq!(r.len(), 1);
    assert_eq!(first_notify(&parse(&r[0].bytes[4..])).notify_type, 4);
    assert_eq!(h.r.state_sizes().half_open, 1);
}

#[test]
fn informational_delete_closes_the_sa() {
    let mut h = Harness::new("gateway-a", 9);
    let mut c = a_client(31);
    let mut s = establish_a(&mut h, &mut c);
    let del = Payload::new(
        pt::V2_D,
        0,
        Body::Delete(Delete {
            doi: None,
            protocol_id: 1,
            spi_size: 0,
            spis: Vec::new(),
        }),
    );
    let r = one_send(&h.send(PEER, LOCAL, &s.sealed(37, vec![del])));
    let (hdr, payloads) = s.open(&r);
    assert_eq!(hdr.exchange_type, 37);
    assert!(payloads.is_empty());
    assert_eq!(h.r.state_sizes().half_open, 0);
}

#[test]
fn unsupported_exchange_inside_the_sa() {
    // A is silent; B answers with an encrypted INVALID_SYNTAX.
    let mut h = Harness::new("gateway-a", 10);
    let mut c = a_client(32);
    let mut s = establish_a(&mut h, &mut c);
    assert!(
        h.send(PEER, LOCAL, &s.sealed(36, child_payloads()))
            .is_empty()
    );

    let mut h = Harness::new("gateway-b", 10);
    let mut c = a_client(33);
    let mut s = establish_b(&mut h, &mut c);
    let r = one_send(&h.send(PEER, LOCAL, &s.sealed(36, child_payloads())));
    let (hdr, payloads) = s.open(&r);
    assert_eq!(hdr.exchange_type, 36);
    assert_eq!(notify_types(&payloads), vec![7]);
}

#[test]
fn duplicates_follow_the_persona() {
    let mut h = Harness::new("gateway-a", 11);
    let mut c = a_client(34);
    let m1 = c.sa_init();
    let r1 = one_send(&h.send(PEER, LOCAL, &m1));
    let r2 = one_send(&h.send(PEER, LOCAL, &m1));
    assert_eq!(r1, r2, "A resends its last response");
    assert_eq!(h.r.state_sizes().half_open, 1);

    let mut h = Harness::new("gateway-b", 11);
    let mut c = a_client(35);
    let _ = establish_b(&mut h, &mut c);
    let m1 = c.msg1.clone();
    assert!(h.send(PEER, LOCAL, &m1).is_empty(), "B ignores duplicates");
    assert_eq!(h.r.counters().dropped(DropReason::Duplicate), 1);
}

#[test]
fn responses_and_out_of_sequence_messages_are_dropped() {
    let mut h = Harness::new("gateway-a", 12);
    let mut c = a_client(36);
    let mut m = parse(&c.sa_init());
    m.header.flags = 0x20;
    assert!(h.send(PEER, LOCAL, &m.encode().unwrap()).is_empty());
    assert_eq!(h.r.counters().dropped(DropReason::UnexpectedResponse), 1);

    let mut s = establish_a(&mut h, &mut c);
    s.next_id = 5;
    let idi = V2Session::idi(3, b"alice@example.test");
    assert!(
        h.send(PEER, LOCAL, &s.sealed(35, s.auth_payloads(&idi, b"k")))
            .is_empty()
    );
    assert_eq!(h.r.counters().dropped(DropReason::OutOfSequence), 1);
    assert!(h.events().iter().any(|e| matches!(
        e,
        IkeEvent::Anomaly(a) if format!("{:?}", a.detail).contains(&format!("{:?}", ProtocolAnomaly::OutOfSequence))
    )));
}

#[test]
fn cookie_flow_with_bad_and_rotated_cookies() {
    // Persona A demands cookies only above 64 half-open exchanges; lower it for the test.
    let mut p = persona("gateway-a");
    if let Some(v2) = p.ikev2.as_mut() {
        v2.cookies.demand = rsh_proto_ike::persona::CookieDemand::HalfOpenAtLeast(1);
    }
    let mut h = Harness::with(p, config(), 13, Arc::new(TestAuth::default()));
    let mut first = a_client(40);
    let _ = establish_a(&mut h, &mut first);
    let mut c = a_client(41);
    let m1 = c.sa_init();
    let cookie = first_notify(&parse(&one_send(&h.send(PEER, LOCAL, &m1)))).data;
    assert_eq!(cookie.len(), 20);
    assert_eq!(&cookie[..4], &[0, 0, 0, 0], "secret version");
    // A forged cookie is silently dropped by A.
    let mut bad = cookie.clone();
    bad[10] ^= 0xff;
    assert!(
        h.send(PEER, LOCAL, &c.sa_init_with_cookie(Some(bad)))
            .is_empty()
    );
    assert!(h.events().iter().any(|e| matches!(
        e,
        IkeEvent::Anomaly(a) if format!("{:?}", a.detail).contains("BadCookie")
    )));
    // After one rotation the previous secret is still accepted (persona A).
    h.env.advance(Duration::from_secs(301));
    let r = one_send(&h.send(PEER, LOCAL, &c.sa_init_with_cookie(Some(cookie.clone()))));
    assert_eq!(parse(&r).payloads[0].payload_type, pt::V2_SA);

    // B: a wrong cookie gets a fresh cookie back; previous secrets are not accepted.
    let mut h = Harness::new("gateway-b", 13);
    let mut c = a_client(42);
    let cookie = first_notify(&parse(&one_send(&h.send(PEER, LOCAL, &c.sa_init())))).data;
    h.env.advance(Duration::from_secs(61));
    let r = parse(&one_send(&h.send(
        PEER,
        LOCAL,
        &c.sa_init_with_cookie(Some(cookie.clone())),
    )));
    let fresh = first_notify(&r);
    assert_eq!(fresh.notify_type, 16390);
    assert_ne!(fresh.data, cookie);
}

#[test]
fn signature_authentication_is_recorded_without_a_crackable_line() {
    let mut h = Harness::new("gateway-a", 14);
    let mut c = a_client(43);
    let mut s = establish_a(&mut h, &mut c);
    let idi = V2Session::idi(9, b"CN=client");
    let mut inner = s.auth_payloads(&idi, b"x");
    for p in &mut inner {
        if let Body::AuthV2(a) = &mut p.body {
            a.method = 1;
            a.data = vec![0xaa; 64];
        }
    }
    inner.insert(
        1,
        Payload::new(
            pt::V2_CERT,
            0,
            Body::Cert(rsh_proto_ike::codec::CertLike {
                encoding: 4,
                data: vec![0x30, 0x82, 0, 1],
            }),
        ),
    );
    let actions = h.send(PEER, LOCAL, &s.sealed(35, inner));
    assert_eq!(authorizations(&actions).len(), 1);
    let cred = &credentials(&h.events())[0];
    assert_eq!(cred.credential.mechanism, "ikev2-signature");
    assert_eq!(cred.certificates.len(), 1);
    match &cred.credential.secret {
        CapturedSecret::ChallengeResponse {
            scheme, crackable, ..
        } => {
            assert_eq!(scheme, "ikev2-auth-method-1");
            assert!(crackable.is_none());
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn farm_known_password_takes_precedence() {
    let mut auth = TestAuth::default();
    auth.known
        .insert("bob@example.test".into(), "farm-secret".into());
    let mut h = Harness::with(persona("gateway-a"), config(), 15, Arc::new(auth));
    let mut c = a_client(44);
    let mut s = establish_a(&mut h, &mut c);
    let idi = V2Session::idi(3, b"bob@example.test");
    let actions = h.send(
        PEER,
        LOCAL,
        &s.sealed(35, s.auth_payloads(&idi, b"farm-secret")),
    );
    assert_eq!(authorizations(&actions).len(), 1);
    assert_eq!(credentials(&h.events())[0].matches_persona_key, Some(true));
}
