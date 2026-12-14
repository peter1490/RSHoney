//! SPNEGO wrap / unwrap vectors (RFC 4178, MS-SPNG). DER structures are protocol-defined;
//! the Windows-like hint comes from the illustrative (UNVERIFIED) persona fixture.

mod common;

use common::{h, persona};
use rsh_proto_ntlm::spnego::{
    encode_mech_type_list, encode_neg_token_init, encode_neg_token_resp, neg_token_init2_hint,
    oids, parse_token,
};
use rsh_proto_ntlm::wire::hex;
use rsh_proto_ntlm::{AnomalyKind, NegTokenResp, NegotiationToken, Oid};

const NTLM_OID_TLV: &str = "060a2b06010401823702020a";
const NEGOTIATE_40: &str =
    "4e544c4d5353500001000000978208e2000000002800000000000000280000000a00654a0000000f";

fn oid(s: &str) -> Oid {
    Oid::from_dotted(s).unwrap()
}

#[test]
fn neg_token_init2_hint_of_domain_member_persona() {
    let p = persona("illustrative-domain-member.yaml");
    let hint = neg_token_init2_hint(&p.spnego).unwrap();
    let expected = format!(
        "6076 06062b0601050502 a06c 306a a03c 303a \
         060a2b06010401823702021e 06092a864882f712010202 06092a864886f712010202 \
         060a2a864886f71201020203 {NTLM_OID_TLV} a32a 3028 a026 1b24 {}",
        hex(b"not_defined_in_RFC4178@please_ignore")
    );
    assert_eq!(hex(&hint), expected.replace(' ', ""));

    let NegotiationToken::Init(init) = parse_token(&hint, 32, &mut Vec::new()).unwrap() else {
        panic!()
    };
    assert!(init.gss_wrapped);
    let dotted: Vec<String> = init.mech_types.iter().filter_map(Oid::to_dotted).collect();
    assert_eq!(dotted, p.spnego.hint_mechs);
    assert_eq!(
        init.neg_hints.unwrap().hint_name.as_deref(),
        Some("not_defined_in_RFC4178@please_ignore")
    );
    assert_eq!(init.mech_list_mic, None);
}

#[test]
fn neg_token_init2_hint_of_standalone_persona() {
    let p = persona("illustrative-standalone-server.yaml");
    let hint = neg_token_init2_hint(&p.spnego).unwrap();
    assert_eq!(
        hex(&hint),
        format!("601c06062b0601050502a0123010a00e300c{NTLM_OID_TLV}")
    );
}

#[test]
fn client_neg_token_init_with_ntlm_negotiate() {
    let neg = h(NEGOTIATE_40);
    let token = encode_neg_token_init(&[oid(oids::NTLMSSP)], Some(&neg), None);
    assert_eq!(
        hex(&token),
        format!("604806062b0601050502a03e303ca00e300c{NTLM_OID_TLV}a22a0428{NEGOTIATE_40}")
    );
    let mut an = Vec::new();
    let NegotiationToken::Init(init) = parse_token(&token, 32, &mut an).unwrap() else {
        panic!()
    };
    assert!(an.is_empty());
    assert_eq!(init.mech_types, vec![oid(oids::NTLMSSP)]);
    assert_eq!(init.mech_token, Some(neg));
    assert_eq!(hex(&init.mech_types_raw), format!("300c{NTLM_OID_TLV}"));
    assert_eq!(
        init.mech_types_raw,
        encode_mech_type_list(&[oid(oids::NTLMSSP)])
    );
}

#[test]
fn neg_token_resp_vectors() {
    let reject = NegTokenResp {
        neg_state: Some(2),
        ..NegTokenResp::default()
    };
    assert_eq!(hex(&encode_neg_token_resp(&reject)), "a1073005a0030a0102");

    let mic = [0x01, 0, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8, 0, 0, 0, 0];
    let done = NegTokenResp {
        neg_state: Some(0),
        mech_list_mic: Some(mic.to_vec()),
        ..NegTokenResp::default()
    };
    let enc = encode_neg_token_resp(&done);
    assert_eq!(
        hex(&enc),
        format!("a11b3019a0030a0100a3120410{}", hex(&mic))
    );
    let NegotiationToken::Resp(back) = parse_token(&enc, 32, &mut Vec::new()).unwrap() else {
        panic!()
    };
    assert_eq!(back, done);

    // First response with a 230-byte CHALLENGE: long-form lengths.
    let chal = vec![0x4e; 230];
    let first = NegTokenResp {
        neg_state: Some(1),
        supported_mech: Some(oid(oids::NTLMSSP)),
        response_token: Some(chal.clone()),
        mech_list_mic: None,
    };
    let enc = encode_neg_token_resp(&first);
    assert_eq!(
        hex(&enc[..34]),
        format!("a182010230 81ff a0030a0101 a10c{NTLM_OID_TLV} a281e9 0481e6 4e4e")
            .replace(' ', "")
    );
    assert_eq!(enc.len(), 262);
    let NegotiationToken::Resp(back) = parse_token(&enc, 32, &mut Vec::new()).unwrap() else {
        panic!()
    };
    assert_eq!(back, first);
}

#[test]
fn tolerant_and_strict_decoding() {
    // Bare (unwrapped) NegTokenInit with an unknown field [5] and a mechListMIC [3].
    let body = format!("a00e300c{NTLM_OID_TLV}a3030401aa a5020500").replace(' ', "");
    let body = h(&body);
    let mut seq = vec![0x30, body.len() as u8];
    seq.extend_from_slice(&body);
    let mut tok = vec![0xa0, seq.len() as u8];
    tok.extend_from_slice(&seq);
    let mut an = Vec::new();
    let NegotiationToken::Init(init) = parse_token(&tok, 32, &mut an).unwrap() else {
        panic!()
    };
    assert!(!init.gss_wrapped);
    assert_eq!(init.mech_list_mic, Some(vec![0xaa]));
    assert_eq!(an.len(), 1);
    assert_eq!(an[0].kind, AnomalyKind::UnknownSpnegoField);

    // Mechanism-count limit.
    let many: Vec<Oid> = (0..10).map(|_| oid(oids::KRB5)).collect();
    let mut an = Vec::new();
    let NegotiationToken::Init(init) =
        parse_token(&encode_neg_token_init(&many, None, None), 3, &mut an).unwrap()
    else {
        panic!()
    };
    assert_eq!(init.mech_types.len(), 3);
    assert_eq!(an.len(), 1);

    // Errors: trailing bytes, indefinite length, wrong GSS OID, truncated, unknown tag.
    let mut trailing = h("a1073005a0030a0102");
    trailing.push(0);
    for bad in [
        trailing,
        h("a180"),
        h("600d06062b0601050503a0033001"),
        h("a1073005a0030a01"),
        h("0400"),
        h("a1053003a00100"),
    ] {
        assert!(
            parse_token(&bad, 32, &mut Vec::new()).is_err(),
            "{}",
            hex(&bad)
        );
    }
}
