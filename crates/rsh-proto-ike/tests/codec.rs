//! Codec: hand-assembled messages in RFC layout, lossless round trips, every payload type, and
//! malformed input kept with typed anomalies.

use rsh_proto_ike::codec::{
    self, AnomalyKind, AttrValue, Attribute, AuthV2, Body, CertLike, CodecLimits, CpAttribute,
    CpPayload, Delete, EapMessage, Fragment, Header, IdV1, IdV2, IkeVersion, KeV2, Message, Notify,
    Payload, Port4500, TrafficSelector, TsPayload, pt,
};

fn h(s: &str) -> Vec<u8> {
    hex::decode(s.split_whitespace().collect::<String>()).unwrap()
}

fn round_trip(bytes: &[u8]) -> codec::Parsed {
    let p = codec::parse(bytes, &CodecLimits::default()).unwrap();
    assert_eq!(hex::encode(p.message.encode().unwrap()), hex::encode(bytes));
    p
}

/// IKE_SA_INIT request laid out per RFC 7296 §3.1-3.9, byte by byte.
const SA_INIT: &str = "
    0102030405060708 0000000000000000 21 20 22 08 00000000 000000a8
    22 00 0030
       00 00 002c 01 01 00 04
          03 00 000c 01 00 000c 800e0080
          03 00 0008 02 00 0005
          03 00 0008 03 00 000c
          00 00 0008 04 00 0013
    28 00 0048 0013 0000
       1111111111111111111111111111111111111111111111111111111111111111
       1111111111111111111111111111111111111111111111111111111111111111
    00 00 0014 22222222222222222222222222222222";

/// Main mode message 1 laid out per RFC 2408 §3.1-3.6 and RFC 2409 Appendix A.
const MAIN_MODE_1: &str = "
    1122334455667788 0000000000000000 01 10 02 00 00000000 0000006c
    0d 00 003c 00000001 00000001
       00 00 0030 01 01 00 01
          00 00 0028 01 01 0000
             80010007 800e0080 80020002 80030001 80040002 800b0001 000c0004 00007080
    00 00 0014 4a131c81070358455c5728f20e95452f";

#[test]
fn ikev2_sa_init_in_rfc_layout() {
    let p = round_trip(&h(SA_INIT));
    assert!(p.is_clean(), "{:?}", p.anomalies);
    let m = &p.message;
    assert_eq!(m.header.ike_version(), Some(IkeVersion::V2));
    assert_eq!(m.header.exchange_type, 34);
    assert_eq!(m.header.flags, 0x08);
    let types: Vec<u8> = m.payloads.iter().map(|p| p.payload_type).collect();
    assert_eq!(types, vec![pt::V2_SA, pt::V2_KE, pt::V2_NONCE]);
    let Body::SaV2(sa) = &m.payloads[0].body else {
        panic!()
    };
    let t = &sa.proposals[0].transforms;
    assert_eq!(t.len(), 4);
    assert_eq!((t[0].transform_type, t[0].transform_id), (1, 12));
    assert_eq!(t[0].key_length(), Some(128));
    assert_eq!((t[3].transform_type, t[3].transform_id), (4, 19));
    let Body::KeV2(ke) = &m.payloads[1].body else {
        panic!()
    };
    assert_eq!((ke.group, ke.data.len()), (19, 64));
}

#[test]
fn ikev1_main_mode_in_rfc_layout() {
    let p = round_trip(&h(MAIN_MODE_1));
    assert!(p.is_clean(), "{:?}", p.anomalies);
    let Body::SaV1(sa) = &p.message.payloads[0].body else {
        panic!()
    };
    assert_eq!(sa.doi, 1);
    assert_eq!(sa.situation, vec![0, 0, 0, 1]);
    let t = &sa.proposals[0].transforms[0];
    assert_eq!(t.transform_id, 1);
    assert_eq!(t.attributes.len(), 7);
    assert!(t.attributes[0].is_short());
    assert_eq!(
        t.attributes[6],
        Attribute {
            attr_type: 12,
            value: AttrValue::Long(vec![0, 0, 0x70, 0x80])
        }
    );
    assert_eq!(t.attributes[6].as_u64(), Some(28800));
    let Body::VendorId { data } = &p.message.payloads[1].body else {
        panic!()
    };
    assert_eq!(data.len(), 16);
}

#[test]
fn rebuilt_message_matches_the_hand_assembled_one() {
    let p = codec::parse(&h(SA_INIT), &CodecLimits::default()).unwrap();
    let mut m = Message::new(Header {
        length: 0,
        next_payload: 0,
        ..p.message.header.clone()
    });
    m.payloads = p
        .message
        .payloads
        .iter()
        .map(|x| Payload::new(x.payload_type, x.flags, x.body.clone()))
        .collect();
    m.finalize().unwrap();
    assert_eq!(m.encode().unwrap(), h(SA_INIT));
}

fn header(version: u8, exch: u8) -> Header {
    Header {
        initiator_spi: [1; 8],
        responder_spi: [2; 8],
        next_payload: 0,
        version,
        exchange_type: exch,
        flags: 0,
        message_id: 7,
        length: 0,
    }
}

#[test]
fn every_ikev2_payload_type_round_trips() {
    let ts = TsPayload {
        reserved: vec![0; 3],
        selectors: vec![
            TrafficSelector {
                ts_type: 7,
                ip_protocol: 6,
                start_port: 1,
                end_port: 2,
                start_address: vec![10, 0, 0, 1],
                end_address: vec![10, 0, 0, 9],
            },
            TrafficSelector {
                ts_type: 8,
                ip_protocol: 0,
                start_port: 0,
                end_port: 65535,
                start_address: vec![0; 16],
                end_address: vec![0xff; 16],
            },
        ],
    };
    let mut m = Message::new(header(0x20, 35));
    m.payloads = vec![
        Payload::new(
            pt::V2_KE,
            0,
            Body::KeV2(KeV2 {
                group: 31,
                reserved: 0x1234,
                data: vec![5; 32],
            }),
        ),
        Payload::new(
            pt::V2_IDI,
            0,
            Body::IdV2(IdV2 {
                id_type: 3,
                reserved: vec![1, 2, 3],
                data: b"a@b".to_vec(),
            }),
        ),
        Payload::new(
            pt::V2_IDR,
            0,
            Body::IdV2(IdV2 {
                id_type: 2,
                reserved: vec![0; 3],
                data: b"gw".to_vec(),
            }),
        ),
        Payload::new(
            pt::V2_CERT,
            0,
            Body::Cert(CertLike {
                encoding: 4,
                data: vec![0x30, 0],
            }),
        ),
        Payload::new(
            pt::V2_CERTREQ,
            0,
            Body::CertReq(CertLike {
                encoding: 4,
                data: vec![1; 20],
            }),
        ),
        Payload::new(
            pt::V2_AUTH,
            0,
            Body::AuthV2(AuthV2 {
                method: 2,
                reserved: vec![0; 3],
                data: vec![9; 32],
            }),
        ),
        Payload::new(pt::V2_NONCE, 0, Body::Nonce { data: vec![3; 16] }),
        Payload::new(
            pt::V2_N,
            0,
            Body::Notify(Notify {
                doi: None,
                protocol_id: 3,
                notify_type: 16384,
                spi: vec![1, 2, 3, 4],
                data: vec![],
            }),
        ),
        Payload::new(
            pt::V2_D,
            0,
            Body::Delete(Delete {
                doi: None,
                protocol_id: 3,
                spi_size: 4,
                spis: vec![vec![1, 2, 3, 4], vec![5, 6, 7, 8]],
            }),
        ),
        Payload::new(pt::V2_V, 0, Body::VendorId { data: vec![7; 16] }),
        Payload::new(pt::V2_TSI, 0, Body::Ts(ts.clone())),
        Payload::new(pt::V2_TSR, 0, Body::Ts(ts)),
        Payload::new(
            pt::V2_CP,
            0,
            Body::Cp(CpPayload {
                cfg_type: 1,
                reserved: vec![0; 3],
                attributes: vec![
                    CpAttribute {
                        reserved_bit: false,
                        attr_type: 1,
                        value: vec![],
                    },
                    CpAttribute {
                        reserved_bit: false,
                        attr_type: 3,
                        value: vec![8, 8, 8, 8],
                    },
                ],
            }),
        ),
        Payload::new(
            pt::V2_EAP,
            0,
            Body::Eap(EapMessage {
                code: 2,
                identifier: 9,
                eap_type: Some(1),
                data: b"user".to_vec(),
            }),
        ),
        Payload::new(
            pt::V2_EAP,
            0,
            Body::Eap(EapMessage {
                code: 3,
                identifier: 9,
                eap_type: None,
                data: vec![],
            }),
        ),
        Payload::new(99, 0, Body::Raw { data: vec![1, 2] }),
    ];
    m.finalize().unwrap();
    let bytes = m.encode().unwrap();
    let p = codec::parse(&bytes, &CodecLimits::default()).unwrap();
    assert_eq!(
        p.anomalies
            .iter()
            .map(|a| a.kind.clone())
            .collect::<Vec<_>>(),
        vec![AnomalyKind::UnknownPayloadType {
            payload_type: 99,
            critical: false
        }]
    );
    assert_eq!(p.message, m);
    assert_eq!(p.message.encode().unwrap(), bytes);
}

#[test]
fn every_ikev1_payload_type_round_trips() {
    let mut m = Message::new(header(0x10, 5));
    m.payloads = vec![
        Payload::new(pt::V1_KE, 0, Body::KeV1 { data: vec![1; 128] }),
        Payload::new(
            pt::V1_ID,
            0,
            Body::IdV1(IdV1 {
                id_type: 1,
                protocol: 17,
                port: 500,
                data: vec![192, 0, 2, 1],
            }),
        ),
        Payload::new(
            pt::V1_CERT,
            0,
            Body::Cert(CertLike {
                encoding: 4,
                data: vec![0x30],
            }),
        ),
        Payload::new(
            pt::V1_CR,
            0,
            Body::CertReq(CertLike {
                encoding: 4,
                data: vec![],
            }),
        ),
        Payload::new(pt::V1_HASH, 0, Body::Hash { data: vec![2; 20] }),
        Payload::new(pt::V1_SIG, 0, Body::Sig { data: vec![3; 64] }),
        Payload::new(pt::V1_NONCE, 0, Body::Nonce { data: vec![4; 16] }),
        Payload::new(
            pt::V1_N,
            0,
            Body::Notify(Notify {
                doi: Some(1),
                protocol_id: 1,
                notify_type: 24578,
                spi: vec![1; 16],
                data: vec![0, 0, 0x0e, 0x10],
            }),
        ),
        Payload::new(
            pt::V1_D,
            0,
            Body::Delete(Delete {
                doi: Some(1),
                protocol_id: 1,
                spi_size: 16,
                spis: vec![vec![5; 16]],
            }),
        ),
        Payload::new(pt::V1_VID, 0, Body::VendorId { data: vec![6; 16] }),
        Payload::new(pt::V1_NATD, 0, Body::NatD { data: vec![7; 20] }),
        Payload::new(pt::V1_NATD_DRAFT, 0, Body::NatD { data: vec![8; 20] }),
    ];
    m.finalize().unwrap();
    let bytes = m.encode().unwrap();
    let p = codec::parse(&bytes, &CodecLimits::default()).unwrap();
    assert!(p.is_clean(), "{:?}", p.anomalies);
    assert_eq!(p.message, m);
}

#[test]
fn encrypted_bodies_and_fragments_are_kept_raw() {
    // IKEv1 with the encryption flag: the body is not interpreted.
    let mut m = Message::new(Header {
        flags: 1,
        next_payload: pt::V1_ID,
        ..header(0x10, 2)
    });
    m.encrypted_v1 = Some(vec![0xab; 48]);
    m.finalize().unwrap();
    let p = round_trip(&m.encode().unwrap());
    assert_eq!(p.message.encrypted_v1.as_deref(), Some(&[0xab; 48][..]));
    assert_eq!(p.message.header.next_payload, pt::V1_ID);

    // IKEv2 SKF: fragment numbers and the opaque data.
    let mut m = Message::new(header(0x20, 35));
    let mut skf = Payload::new(
        pt::V2_SKF,
        0,
        Body::Skf(Fragment {
            number: 2,
            total: 3,
            data: vec![1; 40],
        }),
    );
    skf.next_payload = 0;
    m.payloads = vec![skf];
    m.finalize().unwrap();
    let p = round_trip(&m.encode().unwrap());
    assert!(p.is_clean());
    // Anything after an encrypted payload is reported and kept.
    let mut bytes = m.encode().unwrap();
    bytes.extend_from_slice(&[0, 0, 0, 4]);
    let p = codec::parse(&bytes, &CodecLimits::default()).unwrap();
    assert!(
        p.anomalies
            .iter()
            .any(|a| matches!(a.kind, AnomalyKind::LengthMismatch { .. }))
    );
    assert_eq!(p.message.encode().unwrap(), bytes);
}

#[test]
fn malformed_input_is_typed_and_lossless() {
    let good = h(SA_INIT);
    // Too short for a header.
    let e = codec::parse(&good[..20], &CodecLimits::default()).unwrap_err();
    assert_eq!(e.kind, AnomalyKind::TooShort { len: 20 });
    // Too long for the limits.
    let limits = CodecLimits {
        max_message_len: 100,
        ..CodecLimits::default()
    };
    assert!(matches!(
        codec::parse(&good, &limits).unwrap_err().kind,
        AnomalyKind::TooLong { .. }
    ));
    // Truncated: the length field promises more; the parsed prefix is kept.
    let cut = &good[..120];
    let p = round_trip(cut);
    assert!(
        p.anomalies
            .iter()
            .any(|a| matches!(a.kind, AnomalyKind::LengthMismatch { .. }))
    );
    assert!(
        p.anomalies
            .iter()
            .any(|a| matches!(a.kind, AnomalyKind::PayloadTruncated { payload_type: 34 }))
    );
    assert_eq!(p.message.payloads.len(), 1, "SA parsed before the cut");
    // A known payload with a body that does not parse is kept raw.
    let mut bad = good.clone();
    bad[28 + 4 + 2] = 0x00; // proposal length 0x002c -> 0x0000
    bad[28 + 4 + 3] = 0x05;
    let p = round_trip(&bad);
    assert!(
        p.anomalies
            .iter()
            .any(|a| a.kind == AnomalyKind::MalformedPayload { payload_type: 33 })
    );
    assert!(matches!(p.message.payloads[0].body, Body::Raw { .. }));
    // Unknown major version: header kept, rest raw.
    let mut v3 = good.clone();
    v3[17] = 0x30;
    let p = round_trip(&v3);
    assert_eq!(
        p.anomalies[0].kind,
        AnomalyKind::UnknownMajorVersion { version: 0x30 }
    );
    // Too many payloads.
    let limits = CodecLimits {
        max_payloads: 2,
        ..CodecLimits::default()
    };
    let p = codec::parse(&good, &limits).unwrap();
    assert!(
        p.anomalies
            .iter()
            .any(|a| a.kind == AnomalyKind::TooManyPayloads)
    );
    assert_eq!(p.message.encode().unwrap(), good);
}

#[test]
fn attribute_forms_are_preserved() {
    let mut bytes = h(MAIN_MODE_1);
    // Rewrite the key-length attribute in long form with a 2-byte value: 000e 0002 0080.
    let pos = bytes
        .windows(4)
        .position(|w| w == [0x80, 0x0e, 0x00, 0x80])
        .unwrap();
    bytes.splice(pos..pos + 4, [0x00, 0x0e, 0x00, 0x02, 0x00, 0x80]);
    // Fix the three enclosing lengths (+2) and the message length.
    for (off, base) in [(28 + 2, 0x3c), (28 + 12 + 2, 0x30), (28 + 20 + 2, 0x28)] {
        bytes[off + 1] = base + 2;
    }
    bytes[27] = 0x6e;
    let p = round_trip(&bytes);
    assert!(p.is_clean(), "{:?}", p.anomalies);
    let Body::SaV1(sa) = &p.message.payloads[0].body else {
        panic!()
    };
    let a = &sa.proposals[0].transforms[0].attributes[1];
    assert_eq!(a.value, AttrValue::Long(vec![0, 0x80]));
    assert_eq!(a.as_u64(), Some(128));
}

#[test]
fn port_4500_classification() {
    assert_eq!(codec::classify_port4500(&[0xff]), Port4500::Keepalive);
    assert_eq!(
        codec::classify_port4500(&[0, 0, 0, 0, 9]),
        Port4500::Ike(&[9])
    );
    assert_eq!(codec::classify_port4500(&[0, 0, 1, 0, 9]), Port4500::Esp);
    assert_eq!(codec::classify_port4500(&[0, 0]), Port4500::Malformed);
    assert_eq!(codec::classify_port4500(&[]), Port4500::Malformed);
}

#[test]
fn critical_bit_of_unknown_payload_is_reported() {
    let mut m = Message::new(header(0x20, 34));
    m.payloads = vec![Payload::new(200, 0x80, Body::Raw { data: vec![] })];
    m.finalize().unwrap();
    let p = round_trip(&m.encode().unwrap());
    assert_eq!(
        p.anomalies[0].kind,
        AnomalyKind::UnknownPayloadType {
            payload_type: 200,
            critical: true
        }
    );
    assert!(p.message.payloads[0].critical());
}
