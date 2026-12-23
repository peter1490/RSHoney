//! End-to-end exchanges through `NtlmFactory`: honey-account acceptance, wrong-password
//! rejection, MIC, SPNEGO with mechListMIC, raw passthrough, hints, sequencing errors and
//! telemetry.

mod common;

use std::sync::{Arc, Mutex};

use common::{FixedEnv, HoneyPolicy, h, persona};
use rsh_base::{
    AuthDecision, CapturedSecret, ConnInfo, Mechanism, TokenExchangeFactory, TokenStep,
};
use rsh_proto_ntlm::client::{ClientMode, NtlmClient};
use rsh_proto_ntlm::spnego::{
    encode_mech_type_list, encode_neg_token_init, encode_neg_token_resp, oids, parse_token,
};
use rsh_proto_ntlm::{
    Limits, NegTokenResp, NegotiateFlags, NegotiationToken, NtlmEvent, NtlmFactory, NtlmObserver,
    NtlmPersona, NtlmVersion, Oid, ResponseScheme, Verification, parse_authenticate,
    verify_response, www_authenticate,
};
use serde_json::Value;

const MODERN_CLIENT: u32 = 0xe208_8297;
const RANDOM: [u8; 8] = [0x10, 0x32, 0x54, 0x76, 0x98, 0xba, 0xdc, 0xfe];

#[derive(Default)]
struct Recorder(Mutex<Vec<NtlmEvent>>);

impl NtlmObserver for Recorder {
    fn on_event(&self, _conn: &ConnInfo, service: &str, event: &NtlmEvent) {
        assert_eq!(service, "http");
        self.0.lock().unwrap().push(event.clone());
    }
}

fn factory(p: NtlmPersona, policy: Arc<HoneyPolicy>) -> NtlmFactory {
    NtlmFactory::new(
        Arc::new(p),
        policy,
        Arc::new(FixedEnv::new(&RANDOM, 1_767_225_600)),
    )
    .unwrap()
}

fn client(mode: ClientMode, password: &str) -> NtlmClient {
    let mut c = NtlmClient::new(
        "alice",
        "CORP",
        password,
        mode,
        NegotiateFlags(MODERN_CLIENT),
    );
    c.version = Some(NtlmVersion {
        major: 10,
        minor: 0,
        build: 19045,
        reserved: [0; 3],
        revision: 15,
    });
    c.workstation = "ATTACKER-PC".into();
    c
}

fn run_raw(f: &NtlmFactory, c: &mut NtlmClient) -> TokenStep {
    let mut ex = f.start(Mechanism::Ntlm, "http", &ConnInfo::for_test());
    let TokenStep::Continue(chal) = ex.step(&c.negotiate()) else {
        panic!("expected a challenge");
    };
    let auth = c.authenticate(&chal).unwrap();
    ex.step(&auth)
}

#[test]
fn honey_account_ntlmv2_with_mic_is_accepted_with_session_key() {
    let policy = Arc::new(HoneyPolicy::new(&[("alice", "S3cret!")], true));
    let rec = Arc::new(Recorder::default());
    let f = factory(persona("illustrative-domain-member.yaml"), policy.clone())
        .with_observer(rec.clone());
    let mut c = client(ClientMode::NtlmV2, "S3cret!");
    c.send_mic = true;
    c.target_spn = Some("HTTP/exch01.corp.example.com".into());
    let TokenStep::Complete {
        output,
        credential,
        decision,
        session_key,
    } = run_raw(&f, &mut c)
    else {
        panic!("expected completion");
    };
    assert_eq!(output, None);
    assert_eq!(
        decision,
        AuthDecision::Accept {
            principal: "alice".into()
        }
    );
    assert_eq!(session_key, c.exported_session_key().map(|k| k.to_vec()));
    assert_eq!(session_key, Some(vec![0x55; 16]));
    assert_eq!(credential.mechanism, "ntlm");
    assert_eq!(credential.username.as_deref(), Some("alice"));
    assert_eq!(credential.domain.as_deref(), Some("CORP"));
    assert_eq!(credential.workstation.as_deref(), Some("ATTACKER-PC"));
    let CapturedSecret::ChallengeResponse {
        scheme,
        challenge,
        crackable,
        ..
    } = &credential.secret
    else {
        panic!("challenge response expected");
    };
    assert_eq!(scheme, "ntlmv2");
    assert_eq!(challenge, &RANDOM.to_vec());
    assert!(
        crackable
            .as_ref()
            .unwrap()
            .starts_with("alice::CORP:1032547698badcfe:")
    );
    assert_eq!(policy.checked.lock().unwrap().len(), 1);

    let events = rec.0.lock().unwrap();
    let kinds: Vec<&str> = events
        .iter()
        .map(|e| match e {
            NtlmEvent::Negotiate { .. } => "negotiate",
            NtlmEvent::ChallengeSent { .. } => "challenge",
            NtlmEvent::Authenticate { .. } => "authenticate",
            NtlmEvent::ClientTimestamp { .. } => "client_timestamp",
            NtlmEvent::ChannelBinding { .. } => "channel_binding",
            NtlmEvent::Verification { .. } => "verification",
            _ => "other",
        })
        .collect();
    // The persona's authenticate checks report on every NTLMv2 response (README
    // "Telemetry"); this client sends no MsvAvSingleHost, so there is no single_host event.
    assert_eq!(
        kinds,
        [
            "negotiate",
            "challenge",
            "authenticate",
            "client_timestamp",
            "channel_binding",
            "verification"
        ]
    );
    // The client reuses the server's MsvAvTimestamp, which is the decoy's own clock.
    let NtlmEvent::ClientTimestamp { report } = &events[3] else {
        unreachable!()
    };
    assert_eq!(
        *report,
        rsh_proto_ntlm::TimestampReport {
            client_filetime: report.server_filetime,
            server_filetime: (1_767_225_600 + 11_644_473_600) * 10_000_000,
            skew_secs: 0,
            echoes_server_timestamp: true,
            within_window: true,
        }
    );
    // No channel-binding source is configured: nothing to compare with, nothing enforced.
    let NtlmEvent::ChannelBinding { report } = &events[4] else {
        unreachable!()
    };
    assert_eq!(
        *report,
        rsh_proto_ntlm::ChannelBindingReport {
            status: rsh_proto_ntlm::ChannelBindingStatus::NotChecked,
            client_value: None,
            expected: None,
        }
    );
    let NtlmEvent::Authenticate { message, scheme } = &events[2] else {
        unreachable!()
    };
    assert_eq!(*scheme, ResponseScheme::NtlmV2);
    let v2 = message.ntlmv2.as_ref().unwrap();
    assert_eq!(
        v2.av_pairs.get_string(9).as_deref(),
        Some("HTTP/exch01.corp.example.com")
    );
    assert!(message.mic_announced());
    assert!(matches!(
        events[5],
        NtlmEvent::Verification {
            verification: Verification::Verified {
                mic: rsh_proto_ntlm::MicStatus::Valid
            }
        }
    ));
    // Events are serialisable telemetry.
    for e in events.iter() {
        serde_json::to_string(e).unwrap();
    }
}

#[test]
fn wrong_password_is_rejected_without_consulting_the_policy() {
    let policy = Arc::new(HoneyPolicy::new(&[("alice", "S3cret!")], true));
    let f = factory(persona("illustrative-domain-member.yaml"), policy.clone());
    for mode in [
        ClientMode::NtlmV2,
        ClientMode::NtlmV1,
        ClientMode::NtlmV1Ess,
    ] {
        let mut c = client(mode, "guess123");
        let TokenStep::Complete {
            decision,
            session_key,
            credential,
            ..
        } = run_raw(&f, &mut c)
        else {
            panic!("expected completion");
        };
        assert_eq!(decision, AuthDecision::Reject, "{mode:?}");
        assert_eq!(session_key, None);
        // The attempt is still captured.
        assert!(matches!(
            credential.secret,
            CapturedSecret::ChallengeResponse { .. }
        ));
    }
    assert!(policy.checked.lock().unwrap().is_empty());
}

#[test]
fn ntlmv1_variants_are_verified_with_key_exchange() {
    let policy = Arc::new(HoneyPolicy::new(&[("alice", "S3cret!")], true));
    let f = factory(persona("illustrative-domain-member.yaml"), policy);
    for (mode, label) in [
        (ClientMode::NtlmV1, "ntlmv1"),
        (ClientMode::NtlmV1Ess, "ntlmv1-ess"),
    ] {
        let mut c = client(mode, "S3cret!");
        let TokenStep::Complete {
            decision,
            session_key,
            credential,
            ..
        } = run_raw(&f, &mut c)
        else {
            panic!("expected completion");
        };
        assert!(matches!(decision, AuthDecision::Accept { .. }), "{mode:?}");
        assert_eq!(session_key, Some(vec![0x55; 16]));
        let CapturedSecret::ChallengeResponse {
            scheme,
            response,
            crackable,
            ..
        } = credential.secret
        else {
            panic!()
        };
        assert_eq!(scheme, label);
        assert_eq!(response.len(), 48);
        assert!(crackable.unwrap().ends_with(":1032547698badcfe"));
    }
}

#[test]
fn unknown_account_goes_to_the_policy_without_session_key() {
    let policy = Arc::new(HoneyPolicy::new(&[], true));
    let f = factory(persona("illustrative-domain-member.yaml"), policy.clone());
    let mut c = client(ClientMode::NtlmV2, "whatever");
    let TokenStep::Complete {
        decision,
        session_key,
        ..
    } = run_raw(&f, &mut c)
    else {
        panic!()
    };
    assert_eq!(decision, AuthDecision::Reject);
    assert_eq!(session_key, None);
    assert_eq!(policy.checked.lock().unwrap().len(), 1);
}

#[test]
fn honey_account_rejected_by_policy_gets_no_session_key() {
    let policy = Arc::new(HoneyPolicy::new(&[("alice", "S3cret!")], false));
    let f = factory(persona("illustrative-domain-member.yaml"), policy);
    let mut c = client(ClientMode::NtlmV2, "S3cret!");
    let TokenStep::Complete {
        decision,
        session_key,
        ..
    } = run_raw(&f, &mut c)
    else {
        panic!()
    };
    assert_eq!(decision, AuthDecision::Reject);
    assert_eq!(session_key, None);
}

#[test]
fn tampered_mic_is_rejected() {
    let policy = Arc::new(HoneyPolicy::new(&[("alice", "S3cret!")], true));
    let f = factory(persona("illustrative-domain-member.yaml"), policy.clone());
    let mut c = client(ClientMode::NtlmV2, "S3cret!");
    c.send_mic = true;
    let mut ex = f.start(Mechanism::Ntlm, "http", &ConnInfo::for_test());
    let TokenStep::Continue(chal) = ex.step(&c.negotiate()) else {
        panic!()
    };
    let mut auth = c.authenticate(&chal).unwrap();
    auth[80] ^= 1;
    let TokenStep::Complete { decision, .. } = ex.step(&auth) else {
        panic!()
    };
    assert_eq!(decision, AuthDecision::Reject);
    assert!(policy.checked.lock().unwrap().is_empty());
}

#[test]
fn independent_mic_vector_verifies() {
    let v: Value = serde_json::from_str(&common::fixture("mic-vector.json")).unwrap();
    let s = |k: &str| h(v[k].as_str().unwrap());
    let neg = s("negotiate");
    let chal = s("challenge");
    let auth = s("authenticate");
    let server_challenge: [u8; 8] = s("server_challenge").try_into().unwrap();
    let msg = parse_authenticate(&auth, NegotiateFlags::EMPTY, &Limits::default()).unwrap();
    assert!(msg.anomalies.is_empty(), "{:?}", msg.anomalies);
    assert!(msg.mic_announced());
    assert_eq!(msg.mic.map(|m| m.to_vec()), Some(s("mic")));
    let transcript = rsh_proto_ntlm::verify::Transcript {
        negotiate: &neg,
        challenge: &chal,
        authenticate: &auth,
    };
    let (keys, mic) =
        verify_response("Password", &msg, &server_challenge, Some(&transcript)).unwrap();
    assert_eq!(mic, rsh_proto_ntlm::MicStatus::Valid);
    assert_eq!(keys.session_base_key.to_vec(), s("session_base_key"));
    assert_eq!(
        keys.exported_session_key.to_vec(),
        s("exported_session_key")
    );
    assert_eq!(
        rsh_proto_ntlm::verify::compute_mic(&keys.exported_session_key, &neg, &chal, &auth)
            .map(|m| m.to_vec()),
        Some(s("mic"))
    );
    // Any change to the transcript breaks the MIC.
    let mut chal2 = chal.clone();
    chal2[30] ^= 0x80;
    let t2 = rsh_proto_ntlm::verify::Transcript {
        negotiate: &neg,
        challenge: &chal2,
        authenticate: &auth,
    };
    assert_eq!(
        verify_response("Password", &msg, &server_challenge, Some(&t2)).unwrap_err(),
        rsh_proto_ntlm::VerifyFailure::MicMismatch
    );
}

fn ntlm_oid() -> Oid {
    Oid::from_dotted(oids::NTLMSSP).unwrap()
}

fn resp_of(token: &[u8]) -> NegTokenResp {
    match parse_token(token, 32, &mut Vec::new()).unwrap() {
        NegotiationToken::Resp(r) => r,
        other => panic!("expected NegTokenResp, got {other:?}"),
    }
}

#[test]
fn spnego_ntlm_with_mech_list_mic() {
    let policy = Arc::new(HoneyPolicy::new(&[("alice", "S3cret!")], true));
    let f = factory(persona("illustrative-domain-member.yaml"), policy);
    let mut ex = f.start(Mechanism::Spnego, "http", &ConnInfo::for_test());
    let mut c = client(ClientMode::NtlmV2, "S3cret!");
    c.send_mic = true;
    let init = encode_neg_token_init(&[ntlm_oid()], Some(&c.negotiate()), None);
    let TokenStep::Continue(r1) = ex.step(&init) else {
        panic!()
    };
    let r1 = resp_of(&r1);
    assert_eq!(r1.neg_state, Some(1));
    assert_eq!(r1.supported_mech, Some(ntlm_oid()));
    let auth = c.authenticate(&r1.response_token.unwrap()).unwrap();
    let mech_list = encode_mech_type_list(&[ntlm_oid()]);
    let mut csec = c.session_security().unwrap();
    let mic = csec.sign(&mech_list);
    let r2 = encode_neg_token_resp(&NegTokenResp {
        response_token: Some(auth),
        mech_list_mic: Some(mic.to_vec()),
        ..NegTokenResp::default()
    });
    let TokenStep::Complete {
        output,
        decision,
        session_key,
        ..
    } = ex.step(&r2)
    else {
        panic!()
    };
    assert!(matches!(decision, AuthDecision::Accept { .. }));
    assert_eq!(session_key, Some(vec![0x55; 16]));
    let fin = resp_of(&output.unwrap());
    assert_eq!(fin.neg_state, Some(0));
    assert_eq!(fin.supported_mech, None);
    let smic = fin.mech_list_mic.expect("server mechListMIC");
    csec.verify(&mech_list, &smic)
        .expect("server mechListMIC verifies");
    // Finished exchanges refuse further tokens.
    assert!(matches!(ex.step(&r2), TokenStep::Failed { .. }));
}

#[test]
fn spnego_bad_mech_list_mic_is_rejected() {
    let policy = Arc::new(HoneyPolicy::new(&[("alice", "S3cret!")], true));
    let f = factory(persona("illustrative-domain-member.yaml"), policy);
    let mut ex = f.start(Mechanism::Spnego, "http", &ConnInfo::for_test());
    let mut c = client(ClientMode::NtlmV2, "S3cret!");
    let init = encode_neg_token_init(&[ntlm_oid()], Some(&c.negotiate()), None);
    let TokenStep::Continue(r1) = ex.step(&init) else {
        panic!()
    };
    let auth = c
        .authenticate(&resp_of(&r1).response_token.unwrap())
        .unwrap();
    let r2 = encode_neg_token_resp(&NegTokenResp {
        response_token: Some(auth),
        mech_list_mic: Some(vec![1; 16]),
        ..NegTokenResp::default()
    });
    let TokenStep::Complete {
        output, decision, ..
    } = ex.step(&r2)
    else {
        panic!()
    };
    assert_eq!(decision, AuthDecision::Reject);
    assert_eq!(output, Some(h("a1073005a0030a0102")));
}

#[test]
fn spnego_wrong_password_returns_reject_token() {
    let policy = Arc::new(HoneyPolicy::new(&[("alice", "S3cret!")], true));
    let f = factory(persona("illustrative-domain-member.yaml"), policy);
    let mut ex = f.start(Mechanism::Spnego, "http", &ConnInfo::for_test());
    let mut c = client(ClientMode::NtlmV2, "nope");
    let init = encode_neg_token_init(&[ntlm_oid()], Some(&c.negotiate()), None);
    let TokenStep::Continue(r1) = ex.step(&init) else {
        panic!()
    };
    let auth = c
        .authenticate(&resp_of(&r1).response_token.unwrap())
        .unwrap();
    let r2 = encode_neg_token_resp(&NegTokenResp {
        response_token: Some(auth),
        ..NegTokenResp::default()
    });
    let TokenStep::Complete {
        output,
        decision,
        session_key,
        ..
    } = ex.step(&r2)
    else {
        panic!()
    };
    assert_eq!(decision, AuthDecision::Reject);
    assert_eq!(session_key, None);
    assert_eq!(output, Some(h("a1073005a0030a0102")));
}

#[test]
fn spnego_kerberos_preferred_falls_back_to_ntlm() {
    let policy = Arc::new(HoneyPolicy::new(&[("alice", "S3cret!")], true));
    let rec = Arc::new(Recorder::default());
    let f = factory(persona("illustrative-domain-member.yaml"), policy).with_observer(rec.clone());
    let mut ex = f.start(Mechanism::Spnego, "http", &ConnInfo::for_test());
    let mechs = [
        Oid::from_dotted(oids::MS_KRB5).unwrap(),
        Oid::from_dotted(oids::KRB5).unwrap(),
        ntlm_oid(),
    ];
    let init = encode_neg_token_init(&mechs, Some(b"\x60\x03\x02\x01\x00"), None);
    let TokenStep::Continue(r0) = ex.step(&init) else {
        panic!()
    };
    let r0 = resp_of(&r0);
    assert_eq!(r0.neg_state, Some(1));
    assert_eq!(r0.supported_mech, Some(ntlm_oid()));
    assert_eq!(r0.response_token, None);

    let mut c = client(ClientMode::NtlmV2, "S3cret!");
    let neg = encode_neg_token_resp(&NegTokenResp {
        response_token: Some(c.negotiate()),
        ..NegTokenResp::default()
    });
    let TokenStep::Continue(r1) = ex.step(&neg) else {
        panic!()
    };
    let r1 = resp_of(&r1);
    assert_eq!(
        r1.supported_mech, None,
        "supportedMech only in the first response"
    );
    let auth = c.authenticate(&r1.response_token.unwrap()).unwrap();
    let mech_list = encode_mech_type_list(&mechs);
    let mut csec = c.session_security().unwrap();
    let r2 = encode_neg_token_resp(&NegTokenResp {
        response_token: Some(auth),
        mech_list_mic: Some(csec.sign(&mech_list).to_vec()),
        ..NegTokenResp::default()
    });
    let TokenStep::Complete {
        output, decision, ..
    } = ex.step(&r2)
    else {
        panic!()
    };
    assert!(matches!(decision, AuthDecision::Accept { .. }));
    let fin = resp_of(&output.unwrap());
    csec.verify(&mech_list, &fin.mech_list_mic.unwrap())
        .unwrap();
    let events = rec.0.lock().unwrap();
    assert!(events.iter().any(|e| matches!(
        e,
        NtlmEvent::Anomaly { anomaly } if anomaly.kind == rsh_proto_ntlm::AnomalyKind::OptimisticTokenIgnored
    )));
    assert!(events.iter().any(|e| matches!(
        e,
        NtlmEvent::SpnegoInit { token, .. } if token.mech_types.len() == 3
    )));
}

#[test]
fn standalone_persona_spnego_behaviour() {
    let policy = Arc::new(HoneyPolicy::new(&[("alice", "S3cret!")], true));
    let f = factory(persona("illustrative-standalone-server.yaml"), policy);

    // Raw NTLM on Negotiate is refused by this persona.
    let mut ex = f.start(Mechanism::Spnego, "smb", &ConnInfo::for_test());
    let mut c = client(ClientMode::NtlmV2, "S3cret!");
    assert!(matches!(
        ex.step(&c.negotiate()),
        TokenStep::Failed { output: None, .. }
    ));

    // NTLM not preferred: negState request-mic, no supportedMech in any response.
    let mut ex = f.start(Mechanism::Spnego, "smb", &ConnInfo::for_test());
    let mechs = [Oid::from_dotted(oids::KRB5).unwrap(), ntlm_oid()];
    let TokenStep::Continue(r0) = ex.step(&encode_neg_token_init(&mechs, None, None)) else {
        panic!()
    };
    let r0 = resp_of(&r0);
    assert_eq!(r0.neg_state, Some(3));
    assert_eq!(r0.supported_mech, None);
    let TokenStep::Continue(r1) = ex.step(&encode_neg_token_resp(&NegTokenResp {
        response_token: Some(c.negotiate()),
        ..NegTokenResp::default()
    })) else {
        panic!()
    };
    let auth = c
        .authenticate(&resp_of(&r1).response_token.unwrap())
        .unwrap();
    // No client mechListMIC, but this persona always sends one.
    let TokenStep::Complete { output, .. } = ex.step(&encode_neg_token_resp(&NegTokenResp {
        response_token: Some(auth),
        ..NegTokenResp::default()
    })) else {
        panic!()
    };
    let fin = resp_of(&output.unwrap());
    let mut csec = c.session_security().unwrap();
    csec.verify(&encode_mech_type_list(&mechs), &fin.mech_list_mic.unwrap())
        .unwrap();

    // Failure: no reject token with this persona.
    let mut ex = f.start(Mechanism::Spnego, "smb", &ConnInfo::for_test());
    let mut bad = client(ClientMode::NtlmV2, "wrong");
    let TokenStep::Continue(r1) = ex.step(&encode_neg_token_init(
        &[ntlm_oid()],
        Some(&bad.negotiate()),
        None,
    )) else {
        panic!()
    };
    let auth = bad
        .authenticate(&resp_of(&r1).response_token.unwrap())
        .unwrap();
    let TokenStep::Complete {
        output, decision, ..
    } = ex.step(&encode_neg_token_resp(&NegTokenResp {
        response_token: Some(auth),
        ..NegTokenResp::default()
    }))
    else {
        panic!()
    };
    assert_eq!(decision, AuthDecision::Reject);
    assert_eq!(output, None);

    // Leg limit of this persona (4).
    let mut ex = f.start(Mechanism::Ntlm, "smb", &ConnInfo::for_test());
    let neg = c.negotiate();
    for _ in 0..4 {
        assert!(matches!(ex.step(&neg), TokenStep::Continue(_)));
    }
    assert!(matches!(ex.step(&neg), TokenStep::Failed { .. }));
}

#[test]
fn raw_ntlm_passthrough_on_negotiate() {
    let policy = Arc::new(HoneyPolicy::new(&[("alice", "S3cret!")], true));
    let f = factory(persona("illustrative-domain-member.yaml"), policy);
    let mut ex = f.start(Mechanism::Spnego, "http", &ConnInfo::for_test());
    let mut c = client(ClientMode::NtlmV2, "S3cret!");
    let TokenStep::Continue(chal) = ex.step(&c.negotiate()) else {
        panic!()
    };
    assert!(chal.starts_with(b"NTLMSSP\0"));
    let TokenStep::Complete {
        output, decision, ..
    } = ex.step(&c.authenticate(&chal).unwrap())
    else {
        panic!()
    };
    assert_eq!(output, None);
    assert!(matches!(decision, AuthDecision::Accept { .. }));
}

#[test]
fn hint_and_unacceptable_mechanisms() {
    let policy = Arc::new(HoneyPolicy::new(&[], true));
    let f = factory(persona("illustrative-domain-member.yaml"), policy);
    let mut ex = f.start(Mechanism::Spnego, "smb", &ConnInfo::for_test());
    let TokenStep::Continue(hint) = ex.step(&[]) else {
        panic!()
    };
    assert_eq!(hint, f.negotiate_hint().unwrap());
    // The hint does not consume the exchange; a Kerberos-only client is refused.
    let krb_only = encode_neg_token_init(&[Oid::from_dotted(oids::KRB5).unwrap()], None, None);
    let TokenStep::Failed { output, .. } = ex.step(&krb_only) else {
        panic!()
    };
    assert_eq!(output, Some(h("a1073005a0030a0102")));
}

#[test]
fn sequencing_errors() {
    let policy = Arc::new(HoneyPolicy::new(&[], true));
    let f = factory(persona("illustrative-domain-member.yaml"), policy);
    // AUTHENTICATE first.
    let mut c = client(ClientMode::NtlmV2, "x");
    let mut ex = f.start(Mechanism::Ntlm, "http", &ConnInfo::for_test());
    let mut other = f.start(Mechanism::Ntlm, "http", &ConnInfo::for_test());
    let TokenStep::Continue(chal) = other.step(&c.negotiate()) else {
        panic!()
    };
    let auth = c.authenticate(&chal).unwrap();
    assert!(matches!(ex.step(&auth), TokenStep::Failed { .. }));
    assert!(matches!(ex.step(&auth), TokenStep::Failed { .. }));
    // Garbage, empty and CHALLENGE-typed tokens.
    for bad in [&b""[..], b"hello", &chal] {
        let mut ex = f.start(Mechanism::Ntlm, "http", &ConnInfo::for_test());
        assert!(matches!(ex.step(bad), TokenStep::Failed { .. }));
    }
    // Unsupported mechanism.
    let mut ex = f.start(
        Mechanism::Other("kerberos".into()),
        "http",
        &ConnInfo::for_test(),
    );
    assert!(matches!(ex.step(b"x"), TokenStep::Failed { .. }));
    // NegTokenResp as first SPNEGO token.
    let mut ex = f.start(Mechanism::Spnego, "http", &ConnInfo::for_test());
    assert!(matches!(
        ex.step(&h("a1073005a0030a0102")),
        TokenStep::Failed { .. }
    ));
}

#[test]
fn anonymous_authentication_is_captured_as_no_secret() {
    let policy = Arc::new(HoneyPolicy::new(&[], true));
    let f = factory(persona("illustrative-domain-member.yaml"), policy.clone());
    let mut ex = f.start(Mechanism::Ntlm, "smb", &ConnInfo::for_test());
    let mut c = client(ClientMode::NtlmV2, "");
    let TokenStep::Continue(_) = ex.step(&c.negotiate()) else {
        panic!()
    };
    // Hand-built anonymous AUTHENTICATE: empty user/domain/workstation, LM = 0x00, no NT.
    let mut m = b"NTLMSSP\0".to_vec();
    m.extend_from_slice(&3u32.to_le_bytes());
    let fields: [(u16, u32); 6] = [(1, 72), (0, 73), (0, 73), (0, 73), (0, 73), (0, 73)];
    for (len, off) in fields {
        m.extend_from_slice(&len.to_le_bytes());
        m.extend_from_slice(&len.to_le_bytes());
        m.extend_from_slice(&off.to_le_bytes());
    }
    m.extend_from_slice(&(0x0000_0a05u32 | 0x0200_0000).to_le_bytes());
    m.extend_from_slice(&[0u8; 8]);
    m.push(0);
    let TokenStep::Complete { credential, .. } = ex.step(&m) else {
        panic!()
    };
    assert_eq!(credential.secret, CapturedSecret::None);
    assert_eq!(credential.username, None);
    assert_eq!(policy.checked.lock().unwrap().len(), 1);
}

#[test]
fn http_helpers_drive_an_exchange() {
    let policy = Arc::new(HoneyPolicy::new(&[("alice", "S3cret!")], true));
    let f = factory(persona("illustrative-domain-member.yaml"), policy);
    let mut c = client(ClientMode::NtlmV2, "S3cret!");
    let header = www_authenticate("NTLM", &c.negotiate());
    let a = rsh_proto_ntlm::parse_authorization(header.as_bytes(), 65536)
        .unwrap()
        .unwrap();
    let mut ex = f.start(a.scheme.mechanism(), "http", &ConnInfo::for_test());
    let TokenStep::Continue(chal) = ex.step(&a.token) else {
        panic!()
    };
    let challenge_header = www_authenticate("NTLM", &chal);
    assert!(challenge_header.starts_with("NTLM TlRMTVNTUAACAAAA"));
}

/// The message protection after an accepted exchange talks to a peer that negotiated the same:
/// both directions, several messages, sealed or only signed, and nothing when the client asked
/// for neither.
#[test]
fn the_security_context_protects_what_follows_the_exchange() {
    use rsh_base::{MessageProtection, SecurityContext};
    use rsh_proto_ntlm::Protection;
    const SIGN: u32 = 0x10;
    const SEAL: u32 = 0x20;
    let cases = [
        (MODERN_CLIENT | SEAL, Some(MessageProtection::Seal)),
        (MODERN_CLIENT, Some(MessageProtection::Sign)),
        (MODERN_CLIENT & !(SIGN | SEAL), None),
    ];
    for ((flags, expected), spnego) in cases.into_iter().flat_map(|c| [(c, false), (c, true)]) {
        let mechanism = if spnego {
            Mechanism::Spnego
        } else {
            Mechanism::Ntlm
        };
        let policy = Arc::new(HoneyPolicy::new(&[("alice", "S3cret!")], true));
        let f = factory(persona("illustrative-domain-member.yaml"), policy);
        let mut ex = f.start(mechanism, "http", &ConnInfo::for_test());
        let mut c = client(ClientMode::NtlmV2, "S3cret!");
        c.flags = NegotiateFlags(flags);
        assert!(ex.security_context().is_none(), "before success");
        let mics = match spnego {
            true => {
                c.send_mic = true;
                let init = encode_neg_token_init(&[ntlm_oid()], Some(&c.negotiate()), None);
                let TokenStep::Continue(r1) = ex.step(&init) else {
                    panic!()
                };
                let auth = c
                    .authenticate(&resp_of(&r1).response_token.unwrap())
                    .unwrap();
                let mic = c
                    .session_security()
                    .unwrap()
                    .sign(&encode_mech_type_list(&[ntlm_oid()]));
                let step = ex.step(&encode_neg_token_resp(&NegTokenResp {
                    response_token: Some(auth),
                    mech_list_mic: Some(mic.to_vec()),
                    ..NegTokenResp::default()
                }));
                assert!(matches!(step, TokenStep::Complete { .. }), "{step:?}");
                1
            }
            false => {
                let TokenStep::Continue(challenge) = ex.step(&c.negotiate()) else {
                    panic!()
                };
                let auth = c.authenticate(&challenge).unwrap();
                let step = ex.step(&auth);
                assert!(matches!(step, TokenStep::Complete { .. }), "{step:?}");
                0
            }
        };
        let context = ex.security_context();
        assert_eq!(context.as_ref().map(|s| s.protection()), expected);
        let Some(mut server) = context else {
            continue;
        };
        assert!(ex.security_context().is_none(), "handed over once");
        let mine = c.session_security().unwrap().after(mics, mics);
        let mut mine = Protection::negotiated(mine).unwrap();
        for i in 0..3u8 {
            let message = vec![i; 40 + usize::from(i)];
            let token = mine.wrap(&message).unwrap();
            assert_eq!(token.len(), message.len() + 16);
            assert_eq!(
                token.ends_with(&message),
                expected == Some(MessageProtection::Sign)
            );
            assert_eq!(server.unwrap(&token), Some(message.clone()));
            let answer = server.wrap(&message).unwrap();
            assert_eq!(mine.unwrap(&answer), Some(message));
        }
        // Altered, truncated, replayed.
        let token = mine.wrap(b"once").unwrap();
        let mut altered = token.clone();
        *altered.last_mut().unwrap() ^= 1;
        assert_eq!(server.unwrap(&altered), None);
        assert_eq!(server.unwrap(&token[..15]), None);
        assert_eq!(server.unwrap(&token), None, "out of sequence by now");
    }
}
