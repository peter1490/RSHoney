//! Property tests: arbitrary and mutated tokens never panic, and decoded output stays
//! bounded by the input.

mod common;

use std::sync::Arc;

use common::{FixedEnv, HoneyPolicy, persona};
use proptest::prelude::*;
use rsh_base::{ConnInfo, Mechanism, TokenExchangeFactory, TokenStep};
use rsh_proto_ntlm::client::{ClientMode, NtlmClient};
use rsh_proto_ntlm::messages::AvPairs;
use rsh_proto_ntlm::spnego::{encode_neg_token_init, encode_neg_token_resp, oids, parse_token};
use rsh_proto_ntlm::{
    Limits, NegTokenResp, NegotiateFlags, NtlmFactory, NtlmIdentity, Oid, build_challenge,
    parse_authenticate, parse_authorization, parse_challenge, parse_negotiate,
};

fn factory() -> NtlmFactory {
    NtlmFactory::new(
        Arc::new(persona("illustrative-domain-member.yaml")),
        Arc::new(HoneyPolicy::new(&[("alice", "S3cret!")], true)),
        Arc::new(FixedEnv::new(&[7, 1, 9, 3], 1_767_225_600)),
    )
    .unwrap()
}

/// A valid transcript: NEGOTIATE, the server's CHALLENGE, AUTHENTICATE (with MIC), and their
/// SPNEGO-wrapped forms.
fn valid_tokens() -> Vec<Vec<u8>> {
    let f = factory();
    let mut c = NtlmClient::new(
        "alice",
        "CORP",
        "S3cret!",
        ClientMode::NtlmV2,
        NegotiateFlags(0xe208_8297),
    );
    c.send_mic = true;
    c.target_spn = Some("cifs/exch01".into());
    let neg = c.negotiate();
    let mut ex = f.start(Mechanism::Ntlm, "smb", &ConnInfo::for_test());
    let TokenStep::Continue(chal) = ex.step(&neg) else {
        panic!()
    };
    let auth = c.authenticate(&chal).unwrap();
    let ntlm = Oid::from_dotted(oids::NTLMSSP).unwrap();
    let init = encode_neg_token_init(&[ntlm], Some(&neg), None);
    let resp = encode_neg_token_resp(&NegTokenResp {
        response_token: Some(auth.clone()),
        mech_list_mic: Some(vec![1; 16]),
        ..NegTokenResp::default()
    });
    vec![neg, chal, auth, init, resp]
}

#[derive(Debug, Clone)]
enum Mutation {
    Flip(usize, u8),
    Truncate(usize),
    Insert(usize, Vec<u8>),
    SetU16(usize, u16),
}

fn mutation() -> impl Strategy<Value = Mutation> {
    prop_oneof![
        (any::<usize>(), any::<u8>()).prop_map(|(i, b)| Mutation::Flip(i, b)),
        any::<usize>().prop_map(Mutation::Truncate),
        (
            any::<usize>(),
            proptest::collection::vec(any::<u8>(), 0..16)
        )
            .prop_map(|(i, v)| Mutation::Insert(i, v)),
        (any::<usize>(), any::<u16>()).prop_map(|(i, v)| Mutation::SetU16(i, v)),
    ]
}

fn apply(mut t: Vec<u8>, ms: &[Mutation]) -> Vec<u8> {
    for m in ms {
        if t.is_empty() {
            break;
        }
        let n = t.len();
        match m {
            Mutation::Flip(i, b) => t[i % n] ^= b | 1,
            Mutation::Truncate(i) => t.truncate(i % n),
            Mutation::Insert(i, v) => {
                let at = i % (n + 1);
                t.splice(at..at, v.iter().copied());
            }
            Mutation::SetU16(i, v) => {
                let at = i % n;
                for (k, b) in v.to_le_bytes().iter().enumerate() {
                    if let Some(x) = t.get_mut(at + k) {
                        *x = *b;
                    }
                }
            }
        }
    }
    t
}

fn ntlmssp_prefixed() -> impl Strategy<Value = Vec<u8>> {
    (0u32..5, proptest::collection::vec(any::<u8>(), 0..400)).prop_map(|(ty, rest)| {
        let mut v = b"NTLMSSP\0".to_vec();
        v.extend_from_slice(&ty.to_le_bytes());
        v.extend_from_slice(&rest);
        v
    })
}

fn any_token() -> impl Strategy<Value = Vec<u8>> {
    prop_oneof![
        proptest::collection::vec(any::<u8>(), 0..600),
        ntlmssp_prefixed(),
    ]
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 512, ..ProptestConfig::default() })]

    #[test]
    fn parsers_never_panic_and_stay_bounded(t in any_token()) {
        let limits = Limits::default();
        if let Ok(n) = parse_negotiate(&t) {
            let total = n.domain.map_or(0, |d| d.raw.len()) + n.workstation.map_or(0, |w| w.raw.len());
            prop_assert!(total <= 2 * t.len());
        }
        if let Ok(c) = parse_challenge(&t, &limits) {
            prop_assert!(c.target_info_raw.len() <= t.len());
            prop_assert!(c.target_info.pairs.len() <= limits.max_av_pairs);
        }
        if let Ok(a) = parse_authenticate(&t, NegotiateFlags(0xffff_ffff), &limits) {
            for f in [&a.lm_response, &a.nt_response, &a.user.raw, &a.domain.raw, &a.workstation.raw, &a.encrypted_random_session_key] {
                prop_assert!(f.len() <= t.len());
            }
            let _ = rsh_proto_ntlm::verify::classify(&a);
            let _ = rsh_proto_ntlm::verify_response("pw", &a, &[0; 8], None);
            let s = rsh_proto_ntlm::verify::classify(&a);
            let _ = rsh_proto_ntlm::captured_credential(&a, s, &[0; 8]);
        }
        let mut an = Vec::new();
        let p = AvPairs::parse(&t, 8, &mut an);
        prop_assert!(p.pairs.len() <= 8);
        let _ = parse_token(&t, 8, &mut an);
        let _ = parse_authorization(&t, 4096);
    }

    #[test]
    fn exchanges_never_panic_on_arbitrary_sequences(
        tokens in proptest::collection::vec(any_token(), 1..6),
        spnego in any::<bool>(),
    ) {
        let f = factory();
        let mech = if spnego { Mechanism::Spnego } else { Mechanism::Ntlm };
        let mut ex = f.start(mech, "http", &ConnInfo::for_test());
        for t in &tokens {
            let _ = ex.step(t);
        }
    }

    #[test]
    fn mutated_valid_tokens_never_panic(
        which in 0usize..5,
        ms in proptest::collection::vec(mutation(), 1..4),
    ) {
        let tokens = valid_tokens();
        let mutated = apply(tokens[which].clone(), &ms);
        let f = factory();
        // Raw NTLM: the NEGOTIATE (possibly mutated) then the AUTHENTICATE (possibly mutated).
        let mut ex = f.start(Mechanism::Ntlm, "smb", &ConnInfo::for_test());
        match which {
            0 => { let _ = ex.step(&mutated); let _ = ex.step(&tokens[2]); }
            2 => { let _ = ex.step(&tokens[0]); let _ = ex.step(&mutated); }
            _ => { let _ = ex.step(&mutated); }
        }
        // SPNEGO: the NegTokenInit then the NegTokenResp.
        let mut ex = f.start(Mechanism::Spnego, "smb", &ConnInfo::for_test());
        match which {
            3 => { let _ = ex.step(&mutated); let _ = ex.step(&tokens[4]); }
            4 => { let _ = ex.step(&tokens[3]); let _ = ex.step(&mutated); }
            _ => { let _ = ex.step(&mutated); }
        }
        let _ = parse_authenticate(&mutated, NegotiateFlags::EMPTY, &Limits::default());
        let _ = parse_token(&mutated, 32, &mut Vec::new());
    }

    #[test]
    fn challenge_round_trips_identity(
        nb in "[A-Z0-9-]{0,15}",
        dns in "[a-z0-9.\u{e9}\u{4e2d}]{0,40}",
        chal in any::<[u8; 8]>(),
        client in any::<u32>(),
    ) {
        let mut p = persona("illustrative-domain-member.yaml");
        p.identity = NtlmIdentity {
            nb_computer_name: Some(nb.clone()),
            dns_domain_name: Some(dns.clone()),
            ..p.identity
        };
        let built = build_challenge(&p, NegotiateFlags(client), chal, std::time::UNIX_EPOCH).unwrap();
        let c = parse_challenge(&built.bytes, &Limits::default()).unwrap();
        prop_assert_eq!(c.server_challenge, chal);
        prop_assert_eq!(c.flags, built.flags);
        prop_assert!(c.anomalies.is_empty());
        prop_assert_eq!(c.target_info.get_string(1), Some(nb));
        prop_assert_eq!(c.target_info.get_string(4), Some(dns));
    }
}
