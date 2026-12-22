//! IKEv1 responder behaviour against an in-test initiator, for the two illustrative personas.

mod support;

use std::sync::Arc;
use std::time::Duration;

use rsh_proto_ike::codec::{
    AttrValue, Attribute, Body, Delete, FragmentV1, IdV1, IkeVersion, Notify, Payload, pt,
};
use rsh_proto_ike::crypto::{EncrAlg, HashAlg, cipher, ikev1};
use rsh_proto_ike::event::{IdentitySource, ScannerBehaviour};
use rsh_proto_ike::persona::V1Fragmentation;
use rsh_proto_ike::{DropReason, IkeEvent};
use support::*;

const RFC3947_VID: &str = "4a131c81070358455c5728f20e95452f";
const DRAFT_VID: &str = "1c82e958192f6ea2aca6d795018ab71e";
const AES128: EncrAlg = EncrAlg::AesCbc { key_bits: 128 };

fn vid(h: &str) -> Payload {
    Payload::new(
        pt::V1_VID,
        0,
        Body::VendorId {
            data: hex::decode(h).unwrap(),
        },
    )
}

fn v1_notify_payload(t: u16, spi: Vec<u8>) -> Payload {
    Payload::new(
        pt::V1_N,
        0,
        Body::Notify(Notify {
            doi: Some(1),
            protocol_id: 1,
            notify_type: t,
            spi,
            data: Vec::new(),
        }),
    )
}

/// Decrypts a phase-1 protected informational message sent by the responder.
fn open_informational(c: &V1Client, psk: &[u8], last_block: &[u8], bytes: &[u8]) -> Vec<Payload> {
    let m = parse(bytes);
    assert_eq!(m.header.flags & 1, 1, "encrypted");
    assert_eq!(m.header.exchange_type, 5);
    let (_, keys) = c.keys(HashAlg::Sha1, AES128, psk);
    let iv = ikev1::informational_iv(HashAlg::Sha1, last_block, m.header.message_id, 16);
    let mut body = m.encrypted_v1.clone().expect("ciphertext");
    cipher::cbc_decrypt(AES128, &keys.enc_key, &iv, &mut body).expect("decrypt");
    let chain = rsh_proto_ike::codec::parse_chain(
        IkeVersion::V1,
        m.header.next_payload,
        &body,
        28,
        &Default::default(),
    );
    // HASH(1) = prf(SKEYID_a, M-ID | N)
    let n = chain.payloads[1].clone();
    let (_, n_bytes) = chain_bytes(vec![n]);
    let Body::Hash { data } = &chain.payloads[0].body else {
        panic!("HASH(1) first: {:?}", chain.payloads)
    };
    assert_eq!(
        *data,
        ikev1::informational_hash(HashAlg::Sha1, &keys.skeyid_a, m.header.message_id, &n_bytes)
    );
    chain.payloads
}

#[test]
fn persona_a_main_mode_echoes_the_selected_transform() {
    let mut h = Harness::new("gateway-a", 1);
    let mut c = V1Client::new(1, &[V1_AES128_SHA1_PSK_G2]);
    c.vids = vec![hex::decode(RFC3947_VID).unwrap()];
    let r = one_send(&h.send(PEER, LOCAL, &c.mm1()));
    let m = parse(&r);
    let r_spi = m.header.responder_spi;
    assert_eq!(r_spi[0], 0xa1);
    let expected = message(
        v1_header(c.i_spi, r_spi, 2, 0, 0),
        vec![
            Payload::new(pt::V1_SA, 0, Body::SaV1(c.sa.clone())),
            vid("a6b0ec4271dc31432abe2e2339ad105b"),
            vid(RFC3947_VID),
        ],
    );
    assert_eq!(hex::encode(&r), hex::encode(&expected));
    let offer = h
        .events()
        .into_iter()
        .find_map(|e| match e {
            IkeEvent::ClientOffer(o) => Some(o),
            _ => None,
        })
        .unwrap();
    assert_eq!(
        offer.vendor_ids[0].label.as_deref(),
        Some("NAT-T (RFC 3947)")
    );
}

#[test]
fn persona_b_main_mode_rebuilds_the_transform() {
    let mut h = Harness::new("gateway-b", 1);
    let mut c = V1Client::new(1, &[V1_AES128_SHA1_PSK_G2]);
    // Client order: lifetime first, short-form duration, a reserved byte set.
    {
        let t = &mut c.sa.proposals[0].transforms[0];
        t.attributes.rotate_left(5);
        t.attributes[1].value = AttrValue::Short(28800);
        t.reserved2 = 7;
        t.number = 9;
    }
    c.sai_b = Payload::new(pt::V1_SA, 0, Body::SaV1(c.sa.clone()))
        .encode_body()
        .unwrap();
    let r = one_send(&h.send(PEER, LOCAL, &c.mm1()));
    let m = parse(&r);
    let r_spi = m.header.responder_spi;
    assert_eq!(&r_spi[..2], &[0xb2, 0xb2]);
    let mut sa = c.sa.clone();
    let t = &mut sa.proposals[0].transforms[0];
    t.number = 1;
    t.reserved2 = 0;
    let short = |ty: u16, v: u16| Attribute {
        attr_type: ty,
        value: AttrValue::Short(v),
    };
    t.attributes = vec![
        short(1, 7),
        short(14, 128),
        short(2, 2),
        short(3, 1),
        short(4, 2),
        short(11, 1),
        Attribute {
            attr_type: 12,
            value: AttrValue::Long(vec![0, 0, 0x70, 0x80]),
        },
    ];
    let expected = message(
        v1_header(c.i_spi, r_spi, 2, 0, 0),
        vec![
            Payload::new(pt::V1_SA, 0, Body::SaV1(sa)),
            vid("6ea286dbce6ffd1c1f241b2b97dcabd5"),
            vid("57f4bc8a5852a1a1817b9bd239a6c09f"),
        ],
    );
    assert_eq!(hex::encode(&r), hex::encode(&expected));
}

#[test]
fn main_mode_identity_and_hash_are_captured() {
    let mut h = Harness::new("gateway-a", 2);
    let mut c = V1Client::new(2, &[V1_AES128_SHA1_PSK_G2]);
    let mm2 = one_send(&h.send(PEER, LOCAL, &c.mm1()));
    let mm3 = c.mm3(&mm2, None);
    let mm4 = one_send(&h.send(PEER, LOCAL, &mm3));
    let m4 = parse(&mm4);
    let types: Vec<u8> = m4.payloads.iter().map(|p| p.payload_type).collect();
    assert_eq!(types, vec![pt::V1_KE, pt::V1_NONCE]);
    c.read_mm4(&mm4);
    assert_eq!(c.nr.len(), 20);
    let key = b"illustrative-a-main-key";
    let mm5 = c.mm5(HashAlg::Sha1, AES128, key);
    let actions = h.send(PEER, LOCAL, &mm5);
    assert!(sends(&actions).is_empty());
    let auth = authorizations(&actions);
    assert_eq!(auth.len(), 1);
    let events = h.events();
    let ids = identities(&events);
    assert_eq!(ids[0].source, IdentitySource::V1Main);
    assert_eq!(ids[0].value, "vpn-a.example.test");
    let cred = &credentials(&events)[0];
    assert_eq!(cred.credential.mechanism, "ike-main-psk");
    assert_eq!(cred.matches_persona_key, Some(true));
    let line = crackable(cred);
    assert_eq!(line.split(':').count(), 9);
    assert_eq!(
        ikev1::check_psk_crack_line(&line, HashAlg::Sha1, key),
        Some(true)
    );
    assert_eq!(
        ikev1::check_psk_crack_line(&line, HashAlg::Sha1, b"nope"),
        Some(false)
    );

    // Reject: encrypted INFORMATIONAL with HASH(1) and AUTHENTICATION-FAILED.
    let r = one_send(&h.decide(&auth[0], false));
    let ct = parse(&mm5).encrypted_v1.unwrap();
    let last = &ct[ct.len() - 16..];
    let payloads = open_informational(&c, key, last, &r);
    let Body::Notify(n) = &payloads[1].body else {
        panic!()
    };
    assert_eq!(n.notify_type, 24);
    assert_eq!(n.spi, [c.i_spi, c.r_spi].concat());
    assert_eq!(h.r.state_sizes().half_open, 0);
}

#[test]
fn main_mode_with_the_wrong_key_keeps_audit_material() {
    let mut h = Harness::new("gateway-a", 3);
    let mut c = V1Client::new(3, &[V1_AES128_SHA1_PSK_G2]);
    let mm2 = one_send(&h.send(PEER, LOCAL, &c.mm1()));
    let mm3 = c.mm3(&mm2, None);
    let mm4 = one_send(&h.send(PEER, LOCAL, &mm3));
    c.read_mm4(&mm4);
    let mm5 = c.mm5(HashAlg::Sha1, AES128, b"a wrong guess");
    let r = one_send(&h.send(PEER, LOCAL, &mm5));
    let m = parse(&r);
    assert_eq!((m.header.exchange_type, m.header.flags), (5, 1));
    let cred = &credentials(&h.events())[0];
    assert_eq!(cred.credential.mechanism, "ike-main-mode");
    assert_eq!(cred.matches_persona_key, Some(false));
    assert_eq!(h.r.state_sizes().half_open, 0);
}

#[test]
fn aggressive_mode_hash_r_is_real_and_auditable() {
    let mut h = Harness::new("gateway-a", 4);
    let mut c = V1Client::new(4, &[V1_AES128_SHA1_PSK_G2]);
    let key = b"illustrative-a-key";
    let am2 = one_send(&h.send(PEER, LOCAL, &c.am1()));
    let m = c.read_am2(&am2);
    // Layout: SA (echo), KE, nonce, ID (local address), HASH_R, vendor ID.
    let idir = IdV1 {
        id_type: 1,
        protocol: 17,
        port: 500,
        data: vec![198, 51, 100, 1],
    };
    let hash_r = data_of(&m, pt::V1_HASH);
    let expected = message(
        v1_header(c.i_spi, c.r_spi, 4, 0, 0),
        vec![
            Payload::new(pt::V1_SA, 0, Body::SaV1(c.sa.clone())),
            Payload::new(
                pt::V1_KE,
                0,
                Body::KeV1 {
                    data: c.g_xr.clone(),
                },
            ),
            Payload::new(pt::V1_NONCE, 0, Body::Nonce { data: c.nr.clone() }),
            Payload::new(pt::V1_ID, 0, Body::IdV1(idir.clone())),
            Payload::new(
                pt::V1_HASH,
                0,
                Body::Hash {
                    data: hash_r.clone(),
                },
            ),
            vid("a6b0ec4271dc31432abe2e2339ad105b"),
        ],
    );
    assert_eq!(hex::encode(&am2), hex::encode(&expected));
    // HASH_R recomputed with the known key.
    let skeyid = ikev1::skeyid_psk(HashAlg::Sha1, key, &c.ni, &c.nr);
    let g_xi = c.g_xi();
    let idir_b = Payload::new(pt::V1_ID, 0, Body::IdV1(idir))
        .encode_body()
        .unwrap();
    let phase1 = ikev1::Phase1 {
        g_xi: &g_xi,
        g_xr: &c.g_xr,
        cky_i: &c.i_spi,
        cky_r: &c.r_spi,
        sai_b: &c.sai_b,
    };
    assert_eq!(
        hash_r,
        ikev1::hash_r(HashAlg::Sha1, &skeyid, &phase1, &idir_b)
    );
    let events = h.events();
    let cred = &credentials(&events)[0];
    assert_eq!(cred.credential.mechanism, "ike-aggressive-psk");
    assert_eq!(
        cred.credential.username.as_deref(),
        Some("vpn-a.example.test")
    );
    let line = crackable(cred);
    assert_eq!(
        ikev1::check_psk_crack_line(&line, HashAlg::Sha1, key),
        Some(true)
    );
    assert_eq!(
        ikev1::check_psk_crack_line(&line, HashAlg::Sha1, b"other"),
        Some(false)
    );
    assert_eq!(identities(&events)[0].source, IdentitySource::V1Aggressive);

    // Message 3 with HASH_I: captured, checked, then refused after an accept.
    let (skeyid, keys) = c.keys(HashAlg::Sha1, AES128, key);
    let hash_i = c.hash_i(HashAlg::Sha1, &skeyid);
    let am3 = c.encrypted(
        4,
        0,
        AES128,
        &keys.enc_key,
        &keys.iv,
        vec![Payload::new(pt::V1_HASH, 0, Body::Hash { data: hash_i })],
    );
    let actions = h.send(PEER, LOCAL, &am3);
    let auth = authorizations(&actions);
    assert_eq!(auth.len(), 1);
    let cred = &credentials(&h.events())[0];
    assert_eq!(cred.matches_persona_key, Some(true));
    assert_eq!(
        ikev1::check_psk_crack_line(&crackable(cred), HashAlg::Sha1, key),
        Some(true)
    );
    let r = one_send(&h.decide(&auth[0], true));
    let ct = parse(&am3).encrypted_v1.unwrap();
    let payloads = open_informational(&c, key, &ct[ct.len() - 16..], &r);
    let Body::Notify(n) = &payloads[1].body else {
        panic!()
    };
    assert_eq!(n.notify_type, 24);
}

#[test]
fn aggressive_mode_unknown_identity_gets_a_random_key_answer() {
    let mut h = Harness::new("gateway-a", 5);
    let mut c = V1Client::new(5, &[V1_AES128_SHA1_PSK_G2]);
    c.idii.data = b"nobody.example.test".to_vec();
    let am2 = one_send(&h.send(PEER, LOCAL, &c.am1()));
    let m = c.read_am2(&am2);
    assert_eq!(m.payloads.len(), 6, "same layout as for a known identity");
    assert!(outcomes(&h.events()).contains(&"aggressive_sent:random_key".to_owned()));
}

#[test]
fn identity_enumeration_is_reported() {
    let mut h = Harness::new("gateway-a", 6);
    for (i, id) in ["a.example.test", "b.example.test", "c.example.test"]
        .iter()
        .enumerate()
    {
        let mut c = V1Client::new(10 + i as u64, &[V1_AES128_SHA1_PSK_G2]);
        c.idii.data = id.as_bytes().to_vec();
        one_send(&h.send(PEER, LOCAL, &c.am1()));
    }
    assert!(h.events().iter().any(|e| matches!(
        e,
        IkeEvent::Scanner(s) if s.behaviour == ScannerBehaviour::IdentityEnumeration && s.count == 3
    )));
}

#[test]
fn transform_enumeration_and_version_probing_are_reported() {
    let mut h = Harness::new("gateway-a", 7);
    for (i, enc) in [(7u16, Some(128u16)), (7, Some(256)), (5, None)]
        .iter()
        .enumerate()
    {
        let c = V1Client::new(
            20 + i as u64,
            &[V1Offer {
                enc: enc.0,
                key_len: enc.1,
                ..V1_AES128_SHA1_PSK_G2
            }],
        );
        h.send(PEER, LOCAL, &c.mm1());
    }
    let mut v2 = V2Client::new(30, v2_sa(vec![v2_cbc_proposal(19)]), 19);
    h.send(PEER, LOCAL, &v2.sa_init());
    let events = h.events();
    assert!(events.iter().any(|e| matches!(
        e,
        IkeEvent::Scanner(s) if s.behaviour == ScannerBehaviour::TransformEnumeration
    )));
    assert!(events.iter().any(|e| matches!(
        e,
        IkeEvent::Scanner(s) if s.behaviour == ScannerBehaviour::VersionProbing
    )));
}

#[test]
fn reaction_table_per_persona() {
    // No proposal chosen: A answers (zero responder SPI), B is silent.
    let c = V1Client::new(
        40,
        &[V1Offer {
            enc: 1,
            key_len: None,
            hash: 1,
            auth: 1,
            group: 1,
        }],
    );
    let mut a = Harness::new("gateway-a", 8);
    let r = one_send(&a.send(PEER, LOCAL, &c.mm1()));
    assert_eq!(
        r,
        message(
            v1_header(c.i_spi, [0; 8], 5, 0, 0),
            vec![v1_notify_payload(14, [c.i_spi, [0; 8]].concat())]
        )
    );
    let mut b = Harness::new("gateway-b", 8);
    assert!(b.send(PEER, LOCAL, &c.mm1()).is_empty());

    // Aggressive mode is disabled on B: INVALID-EXCHANGE-TYPE with a generated SPI.
    let mut c = V1Client::new(41, &[V1_AES128_SHA1_PSK_G2]);
    let m = parse(&one_send(&b.send(PEER, LOCAL, &c.am1())));
    assert_eq!(&m.header.responder_spi[..2], &[0xb2, 0xb2]);
    let n = first_notify(&m);
    assert_eq!(n.notify_type, 7);
    assert_eq!(n.spi, [c.i_spi, m.header.responder_spi].concat());

    // Quick mode before phase 1: A silent, B INVALID-EXCHANGE-TYPE.
    let qm = message(
        v1_header(c.i_spi, [0; 8], 32, 0, 1),
        vec![Payload::new(
            pt::V1_HASH,
            0,
            Body::Hash { data: vec![0; 20] },
        )],
    );
    assert!(a.send(PEER, LOCAL, &qm).is_empty());
    assert_eq!(
        first_notify(&parse(&one_send(&b.send(PEER, LOCAL, &qm)))).notify_type,
        7
    );

    // Unknown responder cookie: A silent, B INVALID-COOKIE echoing the SPI.
    let stray = message(
        v1_header(c.i_spi, [7; 8], 2, 0, 0),
        vec![Payload::new(
            pt::V1_NONCE,
            0,
            Body::Nonce { data: vec![1; 16] },
        )],
    );
    assert!(a.send(PEER, LOCAL, &stray).is_empty());
    let m = parse(&one_send(&b.send(PEER, LOCAL, &stray)));
    assert_eq!(m.header.responder_spi, [7; 8]);
    assert_eq!(first_notify(&m).notify_type, 4);

    // Malformed aggressive mode (no nonce): A PAYLOAD-MALFORMED.
    let am1 = c.am1();
    let mut m = parse(&am1);
    m.payloads.retain(|p| p.payload_type != pt::V1_NONCE);
    m.finalize().unwrap();
    let r = parse(&one_send(&a.send(PEER, LOCAL, &m.encode().unwrap())));
    assert_eq!(first_notify(&r).notify_type, 16);

    // Wrong key exchange length in main mode message 3: A INVALID-KEY-INFORMATION with the
    // responder SPI echoed; the exchange stays open.
    let mut c = V1Client::new(42, &[V1_AES128_SHA1_PSK_G2]);
    let mm2 = one_send(&a.send(PEER, LOCAL, &c.mm1()));
    let mut mm3 = parse(&c.mm3(&mm2, None));
    if let Body::KeV1 { data } = &mut mm3.payloads[0].body {
        data.truncate(10);
    }
    mm3.finalize().unwrap();
    let r = parse(&one_send(&a.send(PEER, LOCAL, &mm3.encode().unwrap())));
    assert_eq!(r.header.responder_spi, c.r_spi);
    assert_eq!(first_notify(&r).notify_type, 17);
}

#[test]
fn nat_traversal_variants_and_port_float() {
    let mut h = Harness::new("gateway-a", 9);
    let mut c = V1Client::new(50, &[V1_AES128_SHA1_PSK_G2]);
    c.vids = vec![
        hex::decode(DRAFT_VID).unwrap(),
        hex::decode(RFC3947_VID).unwrap(),
    ];
    // A prefers RFC 3947 (responder order) even though the draft identifier came first.
    let mm2 = one_send(&h.send(PEER, LOCAL, &c.mm1()));
    assert_eq!(data_of(&parse(&mm2), pt::V1_VID).len(), 16);
    let vids: Vec<Vec<u8>> = parse(&mm2)
        .payloads
        .iter()
        .filter_map(|p| match &p.body {
            Body::VendorId { data } => Some(data.clone()),
            _ => None,
        })
        .collect();
    assert_eq!(vids[1], hex::decode(RFC3947_VID).unwrap());
    let mm3 = c.mm3(&mm2, Some((20, addr(LOCAL), addr("10.0.0.2:500"))));
    let mm4 = one_send(&h.send(PEER, LOCAL, &mm3));
    let m4 = parse(&mm4);
    let natd: Vec<(u8, Vec<u8>)> = m4
        .payloads
        .iter()
        .filter_map(|p| match &p.body {
            Body::NatD { data } => Some((p.payload_type, data.clone())),
            _ => None,
        })
        .collect();
    assert_eq!(
        natd,
        vec![
            (20, natd_v1(HashAlg::Sha1, &c.i_spi, &c.r_spi, addr(PEER))),
            (20, natd_v1(HashAlg::Sha1, &c.i_spi, &c.r_spi, addr(LOCAL))),
        ]
    );
    c.read_mm4(&mm4);
    let mut wire = vec![0, 0, 0, 0];
    wire.extend(c.mm5(HashAlg::Sha1, AES128, b"illustrative-a-main-key"));
    let actions = h.send(PEER_FLOAT, LOCAL_NATT, &wire);
    let auth = authorizations(&actions);
    assert_eq!(auth.len(), 1);
    let out = sends(&h.decide(&auth[0], false));
    assert_eq!(out[0].peer, addr(PEER_FLOAT));
    assert_eq!(&out[0].bytes[..4], &[0, 0, 0, 0]);

    // The draft variant alone selects NAT-D payload type 130.
    let mut c = V1Client::new(51, &[V1_AES128_SHA1_PSK_G2]);
    c.vids = vec![hex::decode(DRAFT_VID).unwrap()];
    let mm2 = one_send(&h.send(PEER, LOCAL, &c.mm1()));
    let mm4 = one_send(&h.send(PEER, LOCAL, &c.mm3(&mm2, None)));
    assert!(parse(&mm4).payloads.iter().any(|p| p.payload_type == 130));

    // B does not float: INVALID-COOKIE on the new port.
    let mut h = Harness::new("gateway-b", 9);
    let mut c = V1Client::new(52, &[V1_AES128_SHA1_PSK_G2]);
    c.vids = vec![hex::decode(RFC3947_VID).unwrap()];
    let mm2 = one_send(&h.send(PEER, LOCAL, &c.mm1()));
    let mm4 = one_send(&h.send(PEER, LOCAL, &c.mm3(&mm2, None)));
    c.read_mm4(&mm4);
    let mut wire = vec![0, 0, 0, 0];
    wire.extend(c.mm5(
        HashAlg::Sha1,
        AES128,
        &hex::decode("00112233445566778899aabbccddeeff").unwrap(),
    ));
    let r = sends(&h.send(PEER_FLOAT, LOCAL_NATT, &wire));
    assert_eq!(first_notify(&parse(&r[0].bytes[4..])).notify_type, 4);
}

#[test]
fn signature_main_mode_is_recorded() {
    let mut h = Harness::new("gateway-b", 10);
    let mut c = V1Client::new(
        60,
        &[V1Offer {
            auth: 3,
            ..V1_AES128_SHA1_PSK_G2
        }],
    );
    let mm2 = one_send(&h.send(PEER, LOCAL, &c.mm1()));
    let mm4 = one_send(&h.send(PEER, LOCAL, &c.mm3(&mm2, None)));
    c.read_mm4(&mm4);
    let skeyid = ikev1::skeyid_sig(HashAlg::Sha1, &c.ni, &c.nr, &c.shared);
    let g_xi = c.g_xi();
    let keys = ikev1::derive(
        HashAlg::Sha1,
        &skeyid,
        &c.shared,
        &ikev1::Phase1 {
            g_xi: &g_xi,
            g_xr: &c.g_xr,
            cky_i: &c.i_spi,
            cky_r: &c.r_spi,
            sai_b: &c.sai_b,
        },
        AES128,
    )
    .unwrap();
    let mm5 = c.encrypted(
        2,
        0,
        AES128,
        &keys.enc_key,
        &keys.iv,
        vec![
            Payload::new(pt::V1_ID, 0, Body::IdV1(c.idii.clone())),
            Payload::new(
                pt::V1_CERT,
                0,
                Body::Cert(rsh_proto_ike::codec::CertLike {
                    encoding: 4,
                    data: vec![0x30, 1, 2],
                }),
            ),
            Payload::new(
                pt::V1_SIG,
                0,
                Body::Sig {
                    data: vec![0x55; 64],
                },
            ),
        ],
    );
    let actions = h.send(PEER, LOCAL, &mm5);
    assert_eq!(authorizations(&actions).len(), 1);
    let cred = &credentials(&h.events())[0];
    assert_eq!(cred.credential.mechanism, "ike-main-signature");
    assert_eq!(cred.certificates.len(), 1);
    // B rejects with a plain notification.
    let r = parse(&one_send(&h.decide(&authorizations(&actions)[0], false)));
    assert_eq!(first_notify(&r).notify_type, 24);
}

#[test]
fn informational_delete_closes_the_exchange() {
    let mut h = Harness::new("gateway-a", 11);
    let c = V1Client::new(70, &[V1_AES128_SHA1_PSK_G2]);
    let mm2 = one_send(&h.send(PEER, LOCAL, &c.mm1()));
    let r_spi = parse(&mm2).header.responder_spi;
    let del = message(
        v1_header(c.i_spi, r_spi, 5, 0, 0x1234),
        vec![Payload::new(
            pt::V1_D,
            0,
            Body::Delete(Delete {
                doi: Some(1),
                protocol_id: 1,
                spi_size: 16,
                spis: vec![[c.i_spi, r_spi].concat()],
            }),
        )],
    );
    assert!(h.send(PEER, LOCAL, &del).is_empty());
    assert_eq!(h.r.state_sizes().half_open, 0);
    assert!(
        h.events()
            .iter()
            .any(|e| matches!(e, IkeEvent::SaClosed(_)))
    );
}

#[test]
fn psk_by_farm_policy_for_aggressive_mode() {
    let mut auth = TestAuth::default();
    auth.known
        .insert("carol.example.test".into(), "from-the-farm".into());
    let mut h = Harness::with(persona("gateway-a"), config(), 12, Arc::new(auth));
    let mut c = V1Client::new(80, &[V1_AES128_SHA1_PSK_G2]);
    c.idii.data = b"carol.example.test".to_vec();
    one_send(&h.send(PEER, LOCAL, &c.am1()));
    let line = crackable(&credentials(&h.events())[0]);
    assert_eq!(
        ikev1::check_psk_crack_line(&line, HashAlg::Sha1, b"from-the-farm"),
        Some(true)
    );
}

#[test]
fn retransmission_follows_the_persona_schedule() {
    // A: 5 s, 5 s, 10 s, then nothing until expiry at 30 s.
    let mut h = Harness::new("gateway-a", 13);
    let c = V1Client::new(90, &[V1_AES128_SHA1_PSK_G2]);
    let first = one_send(&h.send(PEER, LOCAL, &c.mm1()));
    let mut times = Vec::new();
    let mut elapsed = 0u64;
    while elapsed < 40_000 {
        elapsed += 500;
        for d in sends(&h.advance(Duration::from_millis(500))) {
            assert_eq!(d.bytes, first);
            times.push(elapsed);
        }
    }
    assert_eq!(times, vec![5_000, 10_000, 20_000]);
    assert_eq!(h.r.state_sizes().half_open, 0, "expired");
    assert_eq!(h.r.counters().exchanges_expired, 1);
    let events = h.events();
    assert!(events.iter().any(|e| matches!(
        e,
        IkeEvent::Scanner(s) if s.behaviour == ScannerBehaviour::SingleProbe
    )));
    assert_eq!(
        events
            .iter()
            .filter(|e| matches!(e, IkeEvent::Retransmission(_)))
            .count(),
        3
    );

    // B: exponential 1 s then 3 s, expiry at 10 s. With B's 4x amplification budget the
    // second retransmission would exceed four times the request and is withheld.
    let run_b = |max_amplification: f64| {
        let mut p = persona("gateway-b");
        p.max_amplification = max_amplification;
        let mut h = Harness::with(p, config(), 13, Arc::new(TestAuth::default()));
        let request = c.mm1();
        let first = one_send(&h.send(PEER, LOCAL, &request));
        let mut times = Vec::new();
        let mut elapsed = 0u64;
        while elapsed < 12_000 {
            elapsed += 250;
            for d in sends(&h.advance(Duration::from_millis(250))) {
                assert_eq!(d.bytes, first);
                times.push(elapsed);
            }
        }
        assert_eq!(h.r.state_sizes().half_open, 0);
        let sent = first.len() * (times.len() + 1);
        assert!(sent as f64 <= max_amplification * request.len() as f64);
        (
            times,
            h.events(),
            h.r.counters().dropped(DropReason::Amplification),
        )
    };
    let (times, events, dropped) = run_b(4.0);
    assert_eq!(times, vec![1_000]);
    assert_eq!(dropped, 1);
    assert!(
        events
            .iter()
            .any(|e| matches!(e, IkeEvent::Amplification(_)))
    );
    let (times, _, dropped) = run_b(20.0);
    assert_eq!(times, vec![1_000, 4_000]);
    assert_eq!(dropped, 0);
}

/// `after_rejected_phase_1` is for an initiator that holds the group key. Without it the
/// initiator could not read an XAUTH request, and no gateway would send one.
#[test]
fn xauth_after_a_rejection_needs_the_group_key() {
    for (key, answered) in [
        ("illustrative-a-key", "xauth_request_sent"),
        ("another-key", "reaction:auth_rejected"),
    ] {
        let mut p = xauth_persona("unused");
        let v1 = p.ikev1.as_mut().unwrap();
        v1.xauth.as_mut().unwrap().after_rejected_phase_1 = true;
        let mut h = Harness::with(p, config(), 3, Arc::new(TestAuth::default()));
        let mut offer = V1_AES128_SHA1_PSK_G2;
        offer.auth = 65001;
        let mut c = V1Client::new(3, &[offer]);
        let second = one_send(&h.send(PEER, LOCAL, &c.am1()));
        c.read_am2(&second);
        let aes = EncrAlg::AesCbc { key_bits: 128 };
        let (skeyid, _) = c.keys(HashAlg::Sha1, aes, key.as_bytes());
        let third = message(
            v1_header(c.i_spi, c.r_spi, 4, 0, 0),
            vec![Payload::new(
                pt::V1_HASH,
                0,
                Body::Hash {
                    data: c.hash_i(HashAlg::Sha1, &skeyid),
                },
            )],
        );
        let request = authorizations(&h.send(PEER, LOCAL, &third)).remove(0);
        let proof = credentials(&h.events()).last().unwrap().matches_persona_key;
        assert_eq!(proof, Some(answered == "xauth_request_sent"), "{key}");
        h.decide(&request, false);
        assert_eq!(outcomes(&h.events()), [answered], "{key}");
    }
}

/// The numbered parts of `whole` as fragment messages with the identifier `id`.
fn in_fragments(c: &V1Client, whole: &[u8], id: u16, numbers: &[u8]) -> Vec<Vec<u8>> {
    let parts: Vec<&[u8]> = whole.chunks(whole.len().div_ceil(numbers.len())).collect();
    numbers
        .iter()
        .zip(&parts)
        .enumerate()
        .map(|(i, (number, data))| {
            let body = Body::FragV1(FragmentV1 {
                id,
                number: *number,
                flags: u8::from(i + 1 == parts.len()),
                data: data.to_vec(),
            });
            let header = v1_header(c.i_spi, c.r_spi, 2, 0, 0);
            message(header, vec![Payload::new(pt::V1_FRAG, 0, body)])
        })
        .collect()
}

/// A message in fragments is answered as the whole one would be, in any order of arrival, and
/// not when a fragment is numbered from 0 or the parts exceed the reassembly limit.
#[test]
fn fragments_are_put_together_within_their_limits() {
    let mut p = persona("gateway-a");
    p.ikev1.as_mut().unwrap().fragmentation = Some(V1Fragmentation {
        client_vendor_ids: vec![],
        max_fragments: 4,
        fragment_responses_over: None,
        payload_header_byte: 0,
        first_fragment_id: None,
    });
    for (max_bytes, numbers, order, answered) in [
        (65_536, [1u8, 2, 3], [0usize, 1, 2], true),
        (65_536, [1, 2, 3], [2, 0, 1], true),
        (65_536, [0, 1, 3], [0, 1, 2], false),
        (65_536, [1, 2, 5], [0, 1, 2], false),
        (100, [1, 2, 3], [0, 1, 2], false),
    ] {
        let mut cfg = config();
        cfg.limits.max_reassembly_bytes = max_bytes;
        let mut h = Harness::with(p.clone(), cfg, 5, Arc::new(TestAuth::default()));
        let mut c = V1Client::new(5, &[V1_AES128_SHA1_PSK_G2]);
        let mm2 = one_send(&h.send(PEER, LOCAL, &c.mm1()));
        let mm3 = c.mm3(&mm2, None);
        assert!(mm3.len() > 100);
        let frags = in_fragments(&c, &mm3, 7, &numbers);
        let mut sent = Vec::new();
        for i in order {
            sent.extend(sends(&h.send(PEER, LOCAL, &frags[i])));
        }
        assert_eq!(sent.len(), usize::from(answered), "{numbers:?} {order:?}");
        let refused = h.r.counters().dropped(DropReason::Fragment);
        assert_eq!(refused > 0, !answered, "{numbers:?} {max_bytes}");
    }
}
