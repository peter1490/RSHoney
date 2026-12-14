//! Round trip against an independent NTLM client implementation (`ntlmclient`, CC0): it
//! parses our CHALLENGE and computes its own NTLMv2 response; we verify it.
//!
//! `ntlmclient` 0.2's NTLMv1 functions panic inside their own DES helper (7-byte keys handed
//! to an 8-byte-key cipher), so NTLMv1 and NTLMv1-ESS are covered by the specification
//! known-answer tests in `kat_msnlmp.rs` instead.

mod common;

use std::sync::Arc;

use common::{FixedEnv, HoneyPolicy, persona};
use ntlmclient::{
    Credentials, Flags, Message, NegotiateMessage, get_ntlm_time, respond_challenge_ntlm_v2,
};
use rsh_base::{
    AuthDecision, CapturedSecret, ConnInfo, Mechanism, TokenExchangeFactory, TokenStep,
};
use rsh_proto_ntlm::NtlmFactory;

fn run(password: &str, persona_name: &str) -> (TokenStep, Vec<u8>) {
    let policy = Arc::new(HoneyPolicy::new(&[("bob", "Winter2026!")], true));
    let f = NtlmFactory::new(
        Arc::new(persona(persona_name)),
        policy,
        Arc::new(FixedEnv::new(&[0x42, 0x17, 0x99], 1_767_225_600)),
    )
    .unwrap();
    let mut ex = f.start(Mechanism::Ntlm, "http", &ConnInfo::for_test());

    let flags = Flags::NEGOTIATE_UNICODE
        | Flags::REQUEST_TARGET
        | Flags::NEGOTIATE_NTLM
        | Flags::NEGOTIATE_ALWAYS_SIGN
        | Flags::NEGOTIATE_WORKSTATION_SUPPLIED
        | Flags::NEGOTIATE_NTLM2_KEY;
    let nego = Message::Negotiate(NegotiateMessage {
        flags,
        supplied_domain: String::new(),
        supplied_workstation: "KALI".to_owned(),
        os_version: Default::default(),
    })
    .to_bytes()
    .unwrap();
    let TokenStep::Continue(chal_bytes) = ex.step(&nego) else {
        panic!("expected a challenge");
    };
    let Message::Challenge(chal) = Message::try_from(chal_bytes.as_slice()).unwrap() else {
        panic!("independent client did not see a CHALLENGE");
    };
    let creds = Credentials {
        username: "bob".to_owned(),
        password: password.to_owned(),
        domain: "CORP".to_owned(),
    };
    let ti: Vec<u8> = chal
        .target_information
        .iter()
        .flat_map(|e| e.to_bytes())
        .collect();
    let resp = respond_challenge_ntlm_v2(chal.challenge, &ti, get_ntlm_time(), &creds);
    let auth = resp.to_message(&creds, "KALI", flags).to_bytes().unwrap();
    (ex.step(&auth), resp.session_key)
}

#[test]
fn independent_client_parses_our_challenge() {
    for p in [
        "illustrative-domain-member.yaml",
        "illustrative-standalone-server.yaml",
    ] {
        let policy = Arc::new(HoneyPolicy::new(&[], true));
        let f = NtlmFactory::new(
            Arc::new(persona(p)),
            policy,
            Arc::new(FixedEnv::new(&[1, 2, 3, 4, 5, 6, 7, 8], 1_767_225_600)),
        )
        .unwrap();
        let mut ex = f.start(Mechanism::Ntlm, "http", &ConnInfo::for_test());
        let nego = Message::Negotiate(NegotiateMessage {
            flags: Flags::NEGOTIATE_UNICODE | Flags::REQUEST_TARGET | Flags::NEGOTIATE_NTLM,
            supplied_domain: String::new(),
            supplied_workstation: String::new(),
            os_version: Default::default(),
        })
        .to_bytes()
        .unwrap();
        let TokenStep::Continue(chal) = ex.step(&nego) else {
            panic!()
        };
        let Message::Challenge(c) = Message::try_from(chal.as_slice()).unwrap() else {
            panic!()
        };
        assert_eq!(c.challenge, [1, 2, 3, 4, 5, 6, 7, 8]);
        assert!(!c.target_name.is_empty(), "{p}");
        assert!(!c.target_information.is_empty(), "{p}");
    }
}

#[test]
fn independent_client_authenticates_to_honey_account() {
    for p in [
        "illustrative-domain-member.yaml",
        "illustrative-standalone-server.yaml",
    ] {
        let (step, client_key) = run("Winter2026!", p);
        let TokenStep::Complete {
            decision,
            session_key,
            credential,
            ..
        } = step
        else {
            panic!("{p}: expected completion, got {step:?}");
        };
        assert_eq!(
            decision,
            AuthDecision::Accept {
                principal: "bob".into()
            },
            "{p}"
        );
        // Without key exchange the exported key is the NTLMv2 session base key, which
        // ntlmclient reports as its session key.
        assert_eq!(session_key, Some(client_key), "{p}");
        let CapturedSecret::ChallengeResponse {
            scheme, crackable, ..
        } = credential.secret
        else {
            panic!()
        };
        assert_eq!(scheme, "ntlmv2");
        assert!(crackable.unwrap().starts_with("bob::CORP:"));
    }
}

#[test]
fn independent_client_with_wrong_password_is_rejected() {
    for p in [
        "illustrative-domain-member.yaml",
        "illustrative-standalone-server.yaml",
    ] {
        let (step, _) = run("Summer2026!", p);
        let TokenStep::Complete {
            decision,
            session_key,
            ..
        } = step
        else {
            panic!("{p}");
        };
        assert_eq!(decision, AuthDecision::Reject, "{p}");
        assert_eq!(session_key, None);
    }
}
