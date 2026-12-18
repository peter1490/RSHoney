//! CredSSP / NLA round trips with a token-exchange double and a plain-duplex TLS stand-in.

mod common;

use common::*;
use rsh_base::{AuthDecision, CapturedSecret};
use rsh_proto_rdp::codec::credssp::TsRequest;
use rsh_proto_rdp::{
    BindingScheme, CredentialSource, DisconnectReason, NtlmSealOptions, NtlmSessionSecurity,
    RdpEvent, Role, SessionSecurity, Stage, client_binding, server_binding,
};

const NEGOTIATE: &[u8] = b"NTLMSSP\0\x01\0\0\0\x97\x82\x08\xe2";

fn authenticate(user: &str, password: &str) -> Vec<u8> {
    [
        b"NTLMSSP\0\x03".as_slice(),
        format!("{user}|{password}").as_bytes(),
    ]
    .concat()
}

fn client_security() -> NtlmSessionSecurity {
    NtlmSessionSecurity::new(&SESSION_KEY, Role::Client, NtlmSealOptions::CREDSSP)
}

/// Runs X.224 (asking for `requested`) and the first CredSSP leg; returns the selected protocol
/// bytes of the confirm.
async fn negotiate_and_first_leg(c: &mut Client, requested: u32, version: u32) -> [u8; 4] {
    c.send(&connection_request(Some("alice"), Some(requested)))
        .await;
    let cc = c.read_tpkt().await;
    assert_eq!(cc[11], 0x02, "negotiation response");
    let selected = [cc[15], cc[16], cc[17], cc[18]];
    c.send_ts_request(&TsRequest {
        version,
        nego_tokens: vec![NEGOTIATE.to_vec()],
        ..TsRequest::default()
    })
    .await;
    let challenge = c.read_ts_request().await;
    assert_eq!(challenge.version, 6);
    assert_eq!(challenge.nego_tokens, vec![CHALLENGE_TOKEN.to_vec()]);
    assert!(challenge.pub_key_auth.is_none());
    selected
}

#[tokio::test(start_paused = true)]
async fn nla_v6_round_trip_captures_tscredentials_and_finishes() {
    let rec = Recorder::new();
    let (mut c, server) = start(persona("illustrative-windows-server-nla"), rec.clone());
    let selected = negotiate_and_first_leg(&mut c, 0x03, 6).await;
    assert_eq!(selected, [0x02, 0, 0, 0]);

    let mut sec = client_security();
    let nonce = [0xa5u8; 32];
    let pk = test_public_key();
    c.send_ts_request(&TsRequest {
        version: 6,
        nego_tokens: vec![authenticate(HONEY_USER, HONEY_PASSWORD)],
        pub_key_auth: Some(sec.wrap(&client_binding(6, &nonce, &pk))),
        client_nonce: Some(nonce.to_vec()),
        ..TsRequest::default()
    })
    .await;
    let answer = c.read_ts_request().await;
    assert_eq!(answer.version, 6);
    assert!(answer.nego_tokens.is_empty());
    let server_value = sec.unwrap(&answer.pub_key_auth.unwrap()).unwrap();
    assert_eq!(server_value, server_binding(6, &nonce, &pk));

    let creds = password_ts_credentials("CORP", HONEY_USER, HONEY_PASSWORD);
    c.send_ts_request(&TsRequest {
        version: 6,
        auth_info: Some(sec.wrap(&creds)),
        ..TsRequest::default()
    })
    .await;

    mcs_through_ending(&mut c, 0x03, 2, HONEY_USER, "", 9).await;
    let s = server.await.unwrap().unwrap();
    assert_eq!(s.disconnect, DisconnectReason::SessionEnded);
    assert_eq!(s.stage, Stage::Finished);
    assert_eq!(s.authenticated_principal.as_deref(), Some(HONEY_USER));
    assert_eq!(s.credssp_client_version, Some(6));
    assert_eq!(s.client_name.as_deref(), Some("ELTONS-DEV2"));
    assert_eq!(s.client_build, Some(3790));

    let creds = rec.credentials();
    let sources: Vec<_> = creds.iter().map(|(s, _, _)| *s).collect();
    assert_eq!(
        sources,
        [
            CredentialSource::CookieHint,
            CredentialSource::NlaTokenExchange,
            CredentialSource::CredsspTsCredentials,
            CredentialSource::ClientInfo
        ]
    );
    let (_, ts, decision) = &creds[2];
    assert_eq!(ts.username.as_deref(), Some(HONEY_USER));
    assert_eq!(ts.domain.as_deref(), Some("CORP"));
    assert_eq!(
        ts.secret,
        CapturedSecret::Plaintext {
            password: HONEY_PASSWORD.to_owned()
        }
    );
    assert!(matches!(decision, Some(AuthDecision::Accept { .. })));
    // Client Info after NLA is informational: no decision.
    assert_eq!(creds[3].2, None);
    assert_eq!(creds[3].1.workstation.as_deref(), Some("ELTONS-DEV2"));

    let events = rec.events();
    assert!(events.iter().any(|e| matches!(
        e,
        RdpEvent::PublicKeyBinding {
            scheme: BindingScheme::NonceHash,
            effective_version: 6,
            verified: Some(true)
        }
    )));
    assert!(
        events
            .iter()
            .any(|e| matches!(e, RdpEvent::TlsEstablished { .. }))
    );
    assert!(matches!(
        events.last(),
        Some(RdpEvent::Disconnect {
            reason: DisconnectReason::SessionEnded,
            ..
        })
    ));
}

#[tokio::test(start_paused = true)]
async fn nla_v2_uses_legacy_public_key_binding() {
    let rec = Recorder::new();
    let (mut c, server) = start(persona("illustrative-windows-server-nla"), rec.clone());
    negotiate_and_first_leg(&mut c, 0x03, 2).await;
    let mut sec = client_security();
    let pk = test_public_key();
    c.send_ts_request(&TsRequest {
        version: 2,
        nego_tokens: vec![authenticate(HONEY_USER, HONEY_PASSWORD)],
        pub_key_auth: Some(sec.wrap(&pk)),
        ..TsRequest::default()
    })
    .await;
    let answer = c.read_ts_request().await;
    let server_value = sec.unwrap(&answer.pub_key_auth.unwrap()).unwrap();
    let mut expected = pk.clone();
    expected[0] += 1;
    assert_eq!(server_value, expected);
    c.send_ts_request(&TsRequest {
        version: 2,
        auth_info: Some(sec.wrap(&password_ts_credentials("", HONEY_USER, HONEY_PASSWORD))),
        ..TsRequest::default()
    })
    .await;
    drop(c);
    let s = server.await.unwrap().unwrap();
    // Authentication succeeded; the client went away before MCS.
    assert_eq!(s.authenticated_principal.as_deref(), Some(HONEY_USER));
    assert_eq!(s.stage, Stage::McsConnect);
    assert!(rec.events().iter().any(|e| matches!(
        e,
        RdpEvent::PublicKeyBinding {
            scheme: BindingScheme::LegacyPublicKey,
            effective_version: 2,
            verified: Some(true)
        }
    )));
    let ts = &rec.credentials()[2].1;
    assert_eq!(ts.domain, None);
}

#[tokio::test(start_paused = true)]
async fn rejected_account_fails_per_client_version() {
    // The fixture sends errorCode only to clients speaking versions 3, 4 and 6.
    for (version, expect_error) in [(6u32, true), (3, true), (5, false), (2, false)] {
        let rec = Recorder::new();
        let (mut c, server) = start(persona("illustrative-windows-server-nla"), rec.clone());
        negotiate_and_first_leg(&mut c, 0x03, version).await;
        c.send_ts_request(&TsRequest {
            version,
            nego_tokens: vec![authenticate("administrator", "P@ssw0rd")],
            ..TsRequest::default()
        })
        .await;
        let rest = c.read_to_end().await;
        if expect_error {
            let reply = rsh_proto_rdp::codec::credssp::decode_ts_request(&rest).unwrap();
            assert_eq!(reply.error_code, Some(0xC000_006D), "v{version}");
            assert_eq!(reply.version, 6);
        } else {
            assert!(rest.is_empty(), "v{version}: {rest:02x?}");
        }
        let s = server.await.unwrap().unwrap();
        assert_eq!(s.disconnect, DisconnectReason::AuthenticationFailed);
        assert_eq!(s.authenticated_principal, None);
        let creds = rec.credentials();
        assert_eq!(creds.len(), 2);
        assert_eq!(creds[1].0, CredentialSource::NlaTokenExchange);
        assert_eq!(creds[1].1.username.as_deref(), Some("administrator"));
        assert_eq!(creds[1].2, Some(AuthDecision::Reject));
    }
}

#[tokio::test(start_paused = true)]
async fn hybrid_ex_sends_early_user_authorization_result() {
    let rec = Recorder::new();
    let (mut c, server) = start(persona("illustrative-windows-server-nla"), rec.clone());
    let selected = negotiate_and_first_leg(&mut c, 0x0b, 6).await;
    assert_eq!(selected, [0x08, 0, 0, 0]);
    let mut sec = client_security();
    let nonce = [7u8; 32];
    let pk = test_public_key();
    c.send_ts_request(&TsRequest {
        version: 6,
        nego_tokens: vec![authenticate(HONEY_USER, HONEY_PASSWORD)],
        pub_key_auth: Some(sec.wrap(&client_binding(6, &nonce, &pk))),
        client_nonce: Some(nonce.to_vec()),
        ..TsRequest::default()
    })
    .await;
    let answer = c.read_ts_request().await;
    assert_eq!(
        sec.unwrap(&answer.pub_key_auth.unwrap()).unwrap(),
        server_binding(6, &nonce, &pk)
    );
    c.send_ts_request(&TsRequest {
        version: 6,
        auth_info: Some(sec.wrap(&password_ts_credentials("CORP", HONEY_USER, HONEY_PASSWORD))),
        ..TsRequest::default()
    })
    .await;
    // Early User Authorization Result: AUTHZ_SUCCESS.
    assert_eq!(c.read_exact(4).await, [0, 0, 0, 0]);
    mcs_through_ending(&mut c, 0x0b, 8, HONEY_USER, "", 9).await;
    let s = server.await.unwrap().unwrap();
    assert_eq!(s.disconnect, DisconnectReason::SessionEnded);
    assert!(
        rec.events()
            .iter()
            .any(|e| matches!(e, RdpEvent::EarlyUserAuthorization { result: 0 }))
    );
}

#[tokio::test(start_paused = true)]
async fn binding_mismatch_is_reported_and_refused() {
    let rec = Recorder::new();
    let (mut c, server) = start(persona("illustrative-windows-server-nla"), rec.clone());
    negotiate_and_first_leg(&mut c, 0x03, 6).await;
    let mut sec = client_security();
    let nonce = [1u8; 32];
    // A man in the middle would hash its own key.
    let other_key = vec![0x30, 0x03, 0x02, 0x01, 0x01];
    c.send_ts_request(&TsRequest {
        version: 6,
        nego_tokens: vec![authenticate(HONEY_USER, HONEY_PASSWORD)],
        pub_key_auth: Some(sec.wrap(&client_binding(6, &nonce, &other_key))),
        client_nonce: Some(nonce.to_vec()),
        ..TsRequest::default()
    })
    .await;
    // on_binding_failure has no error code in the fixture: silent close.
    assert!(c.read_to_end().await.is_empty());
    let s = server.await.unwrap().unwrap();
    assert_eq!(s.disconnect, DisconnectReason::AuthenticationFailed);
    assert_eq!(s.authenticated_principal, None);
    let events = rec.events();
    assert!(events.iter().any(|e| matches!(
        e,
        RdpEvent::PublicKeyBinding {
            verified: Some(false),
            ..
        }
    )));
    assert!(
        events
            .iter()
            .any(|e| matches!(e, RdpEvent::Anomaly { kind, .. } if kind == "credssp_binding"))
    );
}

#[tokio::test(start_paused = true)]
async fn tampered_auth_info_is_an_anomaly() {
    let rec = Recorder::new();
    let (mut c, server) = start(persona("illustrative-windows-server-nla"), rec.clone());
    negotiate_and_first_leg(&mut c, 0x03, 6).await;
    let mut sec = client_security();
    let nonce = [2u8; 32];
    let pk = test_public_key();
    c.send_ts_request(&TsRequest {
        version: 6,
        nego_tokens: vec![authenticate(HONEY_USER, HONEY_PASSWORD)],
        pub_key_auth: Some(sec.wrap(&client_binding(6, &nonce, &pk))),
        client_nonce: Some(nonce.to_vec()),
        ..TsRequest::default()
    })
    .await;
    c.read_ts_request().await;
    let mut sealed = sec.wrap(&password_ts_credentials("CORP", HONEY_USER, HONEY_PASSWORD));
    let last = sealed.len() - 1;
    sealed[last] ^= 0xff;
    c.send_ts_request(&TsRequest {
        version: 6,
        auth_info: Some(sealed),
        ..TsRequest::default()
    })
    .await;
    assert!(c.read_to_end().await.is_empty());
    let s = server.await.unwrap().unwrap();
    assert_eq!(s.disconnect, DisconnectReason::AuthenticationFailed);
    assert!(
        rec.events()
            .iter()
            .any(|e| matches!(e, RdpEvent::Anomaly { kind, .. } if kind == "credssp_credentials"))
    );
}

#[tokio::test(start_paused = true)]
async fn client_error_code_and_unknown_mechanism() {
    // The client gives up with an errorCode.
    let (mut c, server) = start(persona("illustrative-windows-server-nla"), Recorder::new());
    negotiate_and_first_leg(&mut c, 0x03, 6).await;
    c.send_ts_request(&TsRequest {
        version: 6,
        error_code: Some(0x8009_0322),
        ..TsRequest::default()
    })
    .await;
    assert_eq!(
        server.await.unwrap().unwrap().disconnect,
        DisconnectReason::ClientAborted { code: 0x8009_0322 }
    );

    // First token neither NTLM nor SPNEGO.
    let rec = Recorder::new();
    let (mut c, server) = start(persona("illustrative-windows-server-nla"), rec.clone());
    c.send(&connection_request(None, Some(3))).await;
    c.read_tpkt().await;
    c.send_ts_request(&TsRequest {
        version: 6,
        nego_tokens: vec![b"KRB5".to_vec()],
        ..TsRequest::default()
    })
    .await;
    assert!(c.read_to_end().await.is_empty());
    assert_eq!(
        server.await.unwrap().unwrap().disconnect,
        DisconnectReason::AuthenticationFailed
    );
    assert!(
        rec.events()
            .iter()
            .any(|e| matches!(e, RdpEvent::Anomaly { kind, .. } if kind == "credssp_mechanism"))
    );

    // Client below the persona's minimum version gets STATUS_NOT_SUPPORTED (v3 is in the list).
    let mut p = persona("illustrative-windows-server-nla");
    p.credssp.min_client_version = 4;
    let (mut c, server) = start(p, Recorder::new());
    c.send(&connection_request(None, Some(3))).await;
    c.read_tpkt().await;
    c.send_ts_request(&TsRequest {
        version: 3,
        nego_tokens: vec![NEGOTIATE.to_vec()],
        ..TsRequest::default()
    })
    .await;
    let reply = rsh_proto_rdp::codec::credssp::decode_ts_request(&c.read_to_end().await).unwrap();
    assert_eq!(reply.error_code, Some(0xC000_00BB));
    server.await.unwrap().unwrap();
}

#[tokio::test(start_paused = true)]
async fn credssp_round_limit_and_garbage() {
    // Not a DER SEQUENCE after TLS.
    let (mut c, server) = start(persona("illustrative-windows-server-nla"), Recorder::new());
    c.send(&connection_request(None, Some(3))).await;
    c.read_tpkt().await;
    c.send(b"GET / HTTP/1.1\r\n\r\n").await;
    assert!(c.read_to_end().await.is_empty());
    assert_eq!(
        server.await.unwrap().unwrap().disconnect,
        DisconnectReason::ProtocolViolation {
            violation: rsh_proto_rdp::persona::ViolationKind::BadCredsspMessage
        }
    );

    // Oversized TSRequest length.
    let (mut c, server) = start(persona("illustrative-windows-server-nla"), Recorder::new());
    c.send(&connection_request(None, Some(3))).await;
    c.read_tpkt().await;
    c.send(&[0x30, 0x84, 0x7f, 0xff, 0xff, 0xff]).await;
    assert_eq!(
        server.await.unwrap().unwrap().disconnect,
        DisconnectReason::ProtocolViolation {
            violation: rsh_proto_rdp::persona::ViolationKind::LimitExceeded
        }
    );
}

#[test]
fn serve_connection_future_is_send() {
    fn assert_send<T: Send>(_: T) {}
    let (_a, b) = tokio::io::duplex(16);
    let fut = rsh_proto_rdp::serve_connection(
        b,
        rsh_base::ConnInfo::for_test(),
        std::sync::Arc::new(persona("illustrative-windows-server-nla")),
        Recorder::new(),
        std::sync::Arc::new(rsh_base::TestEnv::default()),
    );
    assert_send(fut);
}
