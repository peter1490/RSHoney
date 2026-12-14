//! The generated CHALLENGE follows two different illustrative personas exactly: flags, target
//! name and type, AV pairs and their order, version, payload order, alignment, reserved bytes
//! and padding.

mod common;

use std::time::{Duration, UNIX_EPOCH};

use common::persona;
use rsh_proto_ntlm::crypto::filetime;
use rsh_proto_ntlm::messages::av_id;
use rsh_proto_ntlm::wire::{FieldRef, hex, to_utf16le};
use rsh_proto_ntlm::{Limits, NegotiateFlags, build_challenge, parse_challenge};

const CHAL: [u8; 8] = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
/// A typical modern client NEGOTIATE flag set (Unicode, ESS, key exchange, version...).
const MODERN_CLIENT: u32 = 0xe208_8297;

fn ids(c: &rsh_proto_ntlm::ChallengeMessage) -> Vec<u16> {
    c.target_info.pairs.iter().map(|p| p.id).collect()
}

#[test]
fn domain_member_persona() {
    let p = persona("illustrative-domain-member.yaml");
    let now = UNIX_EPOCH + Duration::from_secs(1_767_225_600);
    let built = build_challenge(&p, NegotiateFlags(MODERN_CLIENT), CHAL, now).unwrap();

    // echo ∩ client = 0xe2088097; | always (NTLM, TARGET_INFO) = 0xe2888297;
    // Unicode clears OEM, ESS clears LM_KEY = 0xe2888215; target type domain = 0xe2898215.
    assert_eq!(built.flags.bits(), 0xe289_8215);

    let c = parse_challenge(&built.bytes, &Limits::default()).unwrap();
    assert!(c.anomalies.is_empty(), "{:?}", c.anomalies);
    assert_eq!(c.flags.bits(), 0xe289_8215);
    assert_eq!(c.server_challenge, CHAL);
    assert_eq!(c.reserved, [0; 8]);
    assert_eq!(c.header_len, 56);
    assert_eq!(
        c.version.map(|v| v.to_bytes()),
        Some([10, 0, 0x63, 0x45, 0, 0, 0, 15])
    );
    assert_eq!(c.target_name.text, "CORP");
    assert_eq!(
        c.target_name_field,
        FieldRef {
            len: 8,
            max_len: 8,
            offset: 56
        }
    );
    assert_eq!(
        c.target_info_field,
        Some(FieldRef {
            len: 166,
            max_len: 166,
            offset: 64
        })
    );
    assert_eq!(
        ids(&c),
        vec![
            av_id::NB_DOMAIN_NAME,
            av_id::NB_COMPUTER_NAME,
            av_id::DNS_DOMAIN_NAME,
            av_id::DNS_COMPUTER_NAME,
            av_id::DNS_TREE_NAME,
            av_id::TIMESTAMP
        ]
    );
    let ti = &c.target_info;
    assert!(ti.terminated);
    assert!(ti.trailing.is_empty());
    assert_eq!(
        ti.get_string(av_id::NB_DOMAIN_NAME).as_deref(),
        Some("CORP")
    );
    assert_eq!(
        ti.get_string(av_id::NB_COMPUTER_NAME).as_deref(),
        Some("EXCH01")
    );
    assert_eq!(
        ti.get_string(av_id::DNS_COMPUTER_NAME).as_deref(),
        Some("exch01.corp.example.com")
    );
    assert_eq!(ti.timestamp(), Some(filetime(now)));
    assert_eq!(built.bytes.len(), 230);

    // A client without VERSION: the field stays (when_negotiated) but is zero.
    let old = build_challenge(&p, NegotiateFlags(0x0000_8207), CHAL, now).unwrap();
    let c = parse_challenge(&old.bytes, &Limits::default()).unwrap();
    assert!(!old.flags.contains(NegotiateFlags::NEGOTIATE_VERSION));
    assert_eq!(c.header_len, 56);
    assert_eq!(c.version.map(|v| v.to_bytes()), Some([0; 8]));
    // UNICODE|OEM|REQUEST_TARGET|ALWAYS_SIGN echoed, OEM cleared, NTLM|TARGET_INFO|domain.
    assert_eq!(old.flags.bits(), 0x0081_8205);
}

#[test]
fn standalone_server_persona() {
    let p = persona("illustrative-standalone-server.yaml");
    assert_eq!(p.limits.max_legs, 4);
    let now = UNIX_EPOCH;

    // Unicode client asking for a target.
    let built = build_challenge(&p, NegotiateFlags(MODERN_CLIENT), CHAL, now).unwrap();
    // echo ∩ client = 0xe0088017; | NTLM|TARGET_INFO|VERSION = 0xe2888217; server = 0xe28a8217.
    assert_eq!(built.flags.bits(), 0xe28a_8217);
    let c = parse_challenge(&built.bytes, &Limits::default()).unwrap();
    assert!(c.anomalies.is_empty(), "{:?}", c.anomalies);
    assert_eq!(c.reserved, [1, 2, 3, 4, 5, 6, 7, 8]);
    assert_eq!(
        c.version.map(|v| v.to_bytes()),
        Some([6, 1, 0xb1, 0x1d, 0, 0, 0, 15])
    );
    // Target info first, at 56; 18 + 22 + 18 + 8 + 4 = 70 bytes, no DNS domain pair.
    assert_eq!(
        c.target_info_field,
        Some(FieldRef {
            len: 70,
            max_len: 70,
            offset: 56
        })
    );
    assert_eq!(
        ids(&c),
        vec![
            av_id::NB_COMPUTER_NAME,
            av_id::NB_DOMAIN_NAME,
            av_id::DNS_COMPUTER_NAME,
            av_id::FLAGS
        ]
    );
    assert_eq!(c.target_info.flags(), Some(0));
    // Target name second, aligned to 8: 126 → 128, then 2 bytes of trailing padding.
    assert_eq!(
        c.target_name_field,
        FieldRef {
            len: 14,
            max_len: 14,
            offset: 128
        }
    );
    assert_eq!(c.target_name.text, "FILESRV");
    assert_eq!(&built.bytes[126..128], &[0, 0]);
    assert_eq!(built.bytes.len(), 128 + 14 + 2);
    assert_eq!(&built.bytes[142..], &[0, 0]);

    // OEM client: OEM target name, still aligned.
    let oem = build_challenge(&p, NegotiateFlags(0x0000_8206), CHAL, now).unwrap();
    assert_eq!(oem.flags.bits(), 0x0282_8206);
    let c = parse_challenge(&oem.bytes, &Limits::default()).unwrap();
    assert_eq!(c.target_name.raw, b"FILESRV");
    assert_eq!(c.target_name_field.offset, 128);
    // AV pairs are always Unicode.
    assert_eq!(
        c.target_info.get(av_id::NB_COMPUTER_NAME),
        Some(to_utf16le("FILESRV").as_slice())
    );

    // No REQUEST_TARGET: no target name, no target type, empty field at offset 0.
    let quiet = build_challenge(&p, NegotiateFlags(0x0000_0201), CHAL, now).unwrap();
    assert_eq!(quiet.flags.bits(), 0x0280_0201);
    let c = parse_challenge(&quiet.bytes, &Limits::default()).unwrap();
    assert_eq!(c.target_name_field, FieldRef::default());
    assert!(c.target_name.is_empty());
    assert_eq!(hex(&quiet.bytes[12..20]), "0000000000000000");
}

#[test]
fn personas_round_trip_through_serde() {
    for name in [
        "illustrative-domain-member.yaml",
        "illustrative-standalone-server.yaml",
    ] {
        let p = persona(name);
        let json = serde_json::to_string(&p).unwrap();
        let back: rsh_proto_ntlm::NtlmPersona = serde_json::from_str(&json).unwrap();
        assert_eq!(back, p);
    }
}

#[test]
fn invalid_personas_are_refused() {
    let mut p = persona("illustrative-standalone-server.yaml");
    p.layout.alignment = 3;
    assert!(p.validate().is_err());
    let mut p = persona("illustrative-standalone-server.yaml");
    p.layout.payload_order.pop();
    assert!(p.validate().is_err());
    let mut p = persona("illustrative-standalone-server.yaml");
    p.spnego.hint_mechs.push("not an oid".into());
    assert!(p.validate().is_err());
    let unknown = common::fixture("illustrative-standalone-server.yaml")
        .replace("alignment: 8", "alignment: 8\n  surprise: 1");
    assert!(serde_yaml_ng::from_str::<rsh_proto_ntlm::NtlmPersona>(&unknown).is_err());
}
