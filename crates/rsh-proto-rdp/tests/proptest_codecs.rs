//! Decoders never panic on arbitrary or mutated input; encoders round-trip.

mod common;

use common::*;
use proptest::prelude::*;
use rsh_proto_rdp::codec::credssp::{self, TsRequest};
use rsh_proto_rdp::codec::{gcc, mcs, rdp, tpkt, x224};
use rsh_proto_rdp::{NtlmSealOptions, NtlmSessionSecurity, Role, SessionSecurity};

fn bytes(max: usize) -> impl Strategy<Value = Vec<u8>> {
    prop::collection::vec(any::<u8>(), 0..max)
}

fn edits() -> impl Strategy<Value = Vec<(usize, u8)>> {
    prop::collection::vec((any::<usize>(), any::<u8>()), 0..6)
}

/// Every decoder in the crate, fed the same bytes.
fn decode_everything(b: &[u8]) {
    if let Ok(h) = <[u8; 4]>::try_from(b.get(..4).unwrap_or(&[])) {
        let _ = tpkt::parse_header(h);
    }
    let _ = x224::tpdu_code(b);
    let _ = x224::parse_connection_request(b);
    let _ = x224::parse_data(b);
    if let Ok(ci) = mcs::parse_connect_initial(b) {
        let _ = gcc::parse_conference_create_request(&ci.user_data);
    }
    if let Ok(req) = gcc::parse_conference_create_request(b) {
        let _ = gcc::parse_client_data(req.user_data);
    }
    let _ = gcc::parse_client_data(b);
    let _ = mcs::parse_domain_pdu(b);
    if let Ok((_, body)) = rdp::parse_security_header(b) {
        let _ = rdp::parse_client_info(body);
    }
    let _ = rdp::parse_client_info(b);
    let _ = credssp::decode_ts_request(b);
    if let Ok(c) = credssp::decode_ts_credentials(b) {
        let _ = credssp::decode_password_creds(&c.credentials);
    }
    let _ = credssp::decode_password_creds(b);
    let _ = credssp::decode_smartcard_creds(b);
    let _ = credssp::decode_remote_guard_creds(b);
    let mut s = NtlmSessionSecurity::new(&SESSION_KEY, Role::Server, NtlmSealOptions::CREDSSP);
    let _ = s.unwrap(b);
}

fn spec_connect_initial_user_data() -> Vec<u8> {
    // TPKT (4) and X.224 Data (3) precede the MCS PDU.
    hex::decode(SPEC_CONNECT_INITIAL).unwrap()[7..].to_vec()
}

fn sample_ts_request() -> Vec<u8> {
    ts_request_bytes(&TsRequest {
        version: 6,
        nego_tokens: vec![b"NTLMSSP\0\x03abc".to_vec()],
        auth_info: Some(vec![1, 2, 3]),
        pub_key_auth: Some(vec![4; 40]),
        error_code: Some(0xC000_006D),
        client_nonce: Some(vec![9; 32]),
        unknown_fields: Vec::new(),
    })
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 512, .. ProptestConfig::default() })]

    #[test]
    fn arbitrary_bytes_never_panic(b in bytes(1024)) {
        decode_everything(&b);
    }

    #[test]
    fn mutated_connection_request(e in edits(), cut in any::<Option<usize>>()) {
        let mut cr = connection_request(Some("eltons"), Some(0x0b))[4..].to_vec();
        cr[6] = 0;
        cr.extend_from_slice(&[0x06, 0x00, 0x24, 0x00]);
        cr.extend_from_slice(&[0x11; 32]);
        decode_everything(&mutate(&cr, &e, cut));
    }

    #[test]
    fn mutated_connect_initial(e in edits(), cut in any::<Option<usize>>()) {
        let ci = mutate(&spec_connect_initial_user_data(), &e, cut);
        decode_everything(&ci);
        if let Ok(ci) = mcs::parse_connect_initial(&ci)
            && let Ok(req) = gcc::parse_conference_create_request(&ci.user_data)
        {
            let _ = gcc::parse_client_data(req.user_data);
        }
    }

    #[test]
    fn mutated_client_info(e in edits(), cut in any::<Option<usize>>()) {
        let info = mutate(&client_info_pdu("CORP", "alice", "pw"), &e, cut);
        decode_everything(&info);
    }

    #[test]
    fn mutated_ts_request(e in edits(), cut in any::<Option<usize>>()) {
        decode_everything(&mutate(&sample_ts_request(), &e, cut));
        decode_everything(&mutate(&password_ts_credentials("D", "u", "p"), &e, cut));
    }

    #[test]
    fn ts_request_round_trip(
        version in 1u32..=6,
        tokens in prop::collection::vec(bytes(300), 0..3),
        auth_info in prop::option::of(bytes(300)),
        pub_key_auth in prop::option::of(bytes(300)),
        error_code in prop::option::of(any::<u32>()),
        client_nonce in prop::option::of(bytes(40)),
    ) {
        let req = TsRequest {
            version,
            nego_tokens: tokens,
            auth_info,
            pub_key_auth,
            error_code,
            client_nonce,
            unknown_fields: Vec::new(),
        };
        let der = ts_request_bytes(&req);
        prop_assert_eq!(credssp::decode_ts_request(&der).unwrap(), req);
    }

    #[test]
    fn sealing_round_trip(messages in prop::collection::vec(bytes(512), 1..4)) {
        let mut client =
            NtlmSessionSecurity::new(&SESSION_KEY, Role::Client, NtlmSealOptions::CREDSSP);
        let mut server =
            NtlmSessionSecurity::new(&SESSION_KEY, Role::Server, NtlmSealOptions::CREDSSP);
        for m in &messages {
            let sealed = client.wrap(m);
            prop_assert_eq!(&server.unwrap(&sealed).unwrap(), m);
            let back = server.wrap(m);
            prop_assert_eq!(&client.unwrap(&back).unwrap(), m);
        }
    }
}
