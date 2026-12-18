//! Persona deserialisation is strict and `validate()` rejects what the engine cannot honour.

mod support;

use rsh_proto_ike::IkePersona;
use rsh_proto_ike::persona::{
    CookieDemand, NotifyData, Reaction, TransformOrder, V1Cipher, V2Cipher, V2Payload,
};
use support::*;

fn yaml(name: &str) -> String {
    fixture_text(&format!("illustrative-{name}.yaml"))
}

fn invalid(p: &IkePersona) -> String {
    p.validate().expect_err("persona should be invalid").path
}

#[test]
fn fixtures_parse_validate_and_survive_json() {
    for name in ["gateway-a", "gateway-b"] {
        let text = yaml(name);
        assert!(text.starts_with("# UNVERIFIED — not captured from a reference system"));
        let p = persona(name);
        let json = serde_json::to_string(&p).unwrap();
        let back: IkePersona = serde_json::from_str(&json).unwrap();
        assert_eq!(back, p);
    }
    let vids = fixture_text("illustrative-vendor-ids.yaml");
    assert!(vids.starts_with("# UNVERIFIED — not captured from a reference system"));
    let table = vendor_table();
    assert_eq!(
        table.label(&hex::decode("4a131c81070358455c5728f20e95452f").unwrap()),
        Some("NAT-T (RFC 3947)")
    );
    assert_eq!(
        table.label(&hex::decode("deadbeef0102").unwrap()),
        Some("illustrative versioned family")
    );
    assert_eq!(table.label(&[1, 2, 3]), None);
}

#[test]
fn unknown_and_missing_fields_are_rejected() {
    let text = yaml("gateway-a");
    let unknown = text.replace(
        "max_amplification: 6.0",
        "max_amplification: 6.0\nsurprise: 1",
    );
    assert!(serde_yaml_ng::from_str::<IkePersona>(&unknown).is_err());
    // A field whose absence would hide a choice must be written, even as null.
    let missing = text.replace(
        "    default: null\n    per_identity:\n      - identity: \"vpn-a",
        "    per_identity:\n      - identity: \"vpn-a",
    );
    assert_ne!(missing, text);
    assert!(serde_yaml_ng::from_str::<IkePersona>(&missing).is_err());
    let no_v1 = text.replacen("ikev1:\n", "ikev1_disabled:\n", 1);
    assert!(serde_yaml_ng::from_str::<IkePersona>(&no_v1).is_err());
    let key_len_missing = text.replace("{ id: 5, key_length: null }", "{ id: 5 }");
    assert!(serde_yaml_ng::from_str::<IkePersona>(&key_len_missing).is_err());
}

#[test]
fn validate_rejects_what_cannot_be_computed() {
    let base = persona("gateway-a");

    // Groups 22 (RFC 5114 MODP) and 30 (Brainpool 512, README "Known gaps") have no
    // implementation.
    for group in [22, 30] {
        let mut p = base.clone();
        p.ikev2.as_mut().unwrap().proposals[0].dh.push(group);
        assert_eq!(invalid(&p), "ikev2.proposals[0]", "group {group}");
    }

    // Camellia-CBC (23) is not implemented; AES-CTR (13, RFC 5930) is, but only with a valid
    // AES key length; ChaCha20-Poly1305 (28) takes no key-length attribute (RFC 7634 §4).
    for cipher in [
        V2Cipher {
            id: 23,
            key_length: Some(128),
        },
        V2Cipher {
            id: 13,
            key_length: Some(100),
        },
        V2Cipher {
            id: 13,
            key_length: None,
        },
    ] {
        let mut p = base.clone();
        p.ikev2.as_mut().unwrap().proposals[0].encr.push(cipher);
        assert_eq!(invalid(&p), "ikev2.proposals[0]", "{cipher:?}");
    }
    let mut p = base.clone();
    p.ikev2.as_mut().unwrap().proposals[1].encr.push(V2Cipher {
        id: 28,
        key_length: Some(256),
    });
    assert_eq!(invalid(&p), "ikev2.proposals[1]");

    let mut p = base.clone();
    p.ikev2.as_mut().unwrap().proposals[1].integ.push(12);
    assert_eq!(invalid(&p), "ikev2.proposals[1]");

    // PRF_HMAC_TIGER (3) is not implemented.
    let mut p = base.clone();
    p.ikev2.as_mut().unwrap().proposals[0].prf.push(3);
    assert_eq!(invalid(&p), "ikev2.proposals[0]");

    // What the engine now computes is accepted: AES-CTR-128 (RFC 5930), AES-XCBC-PRF-128
    // (RFC 4434), AES-CMAC-PRF-128 (RFC 4615) and Brainpool P256r1 (group 28, RFC 6954).
    let mut p = base.clone();
    let v2 = p.ikev2.as_mut().unwrap();
    v2.proposals[0].encr.push(V2Cipher {
        id: 13,
        key_length: Some(128),
    });
    v2.proposals[0].prf.extend([4, 8]);
    v2.proposals[0].dh.push(28);
    p.validate().unwrap();

    let mut p = base.clone();
    p.ikev1.as_mut().unwrap().transforms[0].group.push(31);
    assert_eq!(
        invalid(&p),
        "ikev1.transforms[0]",
        "Curve25519 is not an IKEv1 group"
    );

    let mut p = base.clone();
    p.ikev1.as_mut().unwrap().transforms[0]
        .encryption
        .push(V1Cipher {
            id: 7,
            key_length: Some(100),
        });
    assert_eq!(invalid(&p), "ikev1.transforms[0]");

    let mut p = base.clone();
    p.ikev1.as_mut().unwrap().transforms[0].auth_method.push(3);
    assert_eq!(
        invalid(&p),
        "ikev1.transforms[0]",
        "aggressive mode cannot sign as responder"
    );
}

#[test]
fn validate_rejects_inconsistent_behaviour() {
    let base = persona("gateway-a");

    let mut p = base.clone();
    p.max_amplification = 0.0;
    assert_eq!(invalid(&p), "max_amplification");

    let mut p = base.clone();
    p.half_open_lifetime_ms = 0;
    assert_eq!(invalid(&p), "half_open_lifetime_ms");

    let mut p = base.clone();
    p.responder_spi.fixed_prefix = vec![0; 8];
    assert_eq!(invalid(&p), "responder_spi.fixed_prefix");

    let mut p = base.clone();
    p.ikev2.as_mut().unwrap().nonce_len = 8;
    assert_eq!(invalid(&p), "ikev2.nonce_len");

    let mut p = base.clone();
    p.ikev2.as_mut().unwrap().sa_response.transform_order = TransformOrder::Fixed(vec![1, 2, 3]);
    assert_eq!(invalid(&p), "ikev2.sa_response.transform_order");

    let mut p = base.clone();
    p.ikev2
        .as_mut()
        .unwrap()
        .sa_init_response
        .payloads
        .retain(|e| e.payload != V2Payload::KeyExchange);
    assert_eq!(invalid(&p), "ikev2.sa_init_response");

    let mut p = base.clone();
    p.ikev2.as_mut().unwrap().cookies.length = 100;
    assert_eq!(invalid(&p), "ikev2.cookies.length");

    let mut p = base.clone();
    p.ikev2.as_mut().unwrap().cookies.demand = CookieDemand::Always;
    p.ikev2.as_mut().unwrap().cookies.response = Reaction::Silence;
    p.validate().unwrap();

    // Notify data only available in some contexts.
    let mut p = base.clone();
    if let Reaction::NotifyV2(n) = &mut p.reactions.v2.no_proposal_chosen {
        n.data = NotifyData::Cookie;
    }
    assert_eq!(invalid(&p), "reactions.v2.no_proposal_chosen");

    // Encryption needs keys: not before the key exchange.
    let mut p = base.clone();
    if let Reaction::NotifyV1(n) = &mut p.reactions.v1.no_proposal_chosen {
        n.encrypted = true;
    }
    assert_eq!(invalid(&p), "reactions.v1.no_proposal_chosen");

    let mut p = base.clone();
    p.nat_traversal.v1_variants[0].natd_payload_type = 21;
    assert_eq!(invalid(&p), "nat_traversal.v1_variants[0]");

    let mut p = base.clone();
    p.ikev1 = None;
    p.ikev2 = None;
    assert_eq!(invalid(&p), "ikev1/ikev2");
}
