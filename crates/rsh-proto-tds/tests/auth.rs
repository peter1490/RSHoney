//! Integrated (SSPI) authentication through a scripted token exchange, and federated
//! authentication tokens captured raw.

mod common;

use std::sync::Arc;

use common::*;
use rsh_base::{AuthDecision, CapturedSecret, Mechanism};
use rsh_proto_tds::codec::login7::{FLAG2_INTEGRATED_SECURITY, Feature, Login7Builder, feature};
use rsh_proto_tds::codec::packet::ptype;
use rsh_proto_tds::codec::prelogin::encrypt;
use rsh_proto_tds::codec::token::Token;
use rsh_proto_tds::codec::ucs2;
use rsh_proto_tds::{EndReason, FailureReason, TdsEventKind};

const V74: u32 = 0x7400_0004;

fn integrated(token: &[u8]) -> Login7Builder {
    Login7Builder {
        username: String::new(),
        password: String::new(),
        option_flags2: 0x03 | FLAG2_INTEGRATED_SECURITY,
        sspi: token.to_vec(),
        ..Login7Builder::default()
    }
}

#[tokio::test]
async fn integrated_login_runs_the_token_exchange() {
    let tokens = FakeTokens {
        final_token: Some(b"FINAL".to_vec()),
        ..FakeTokens::default()
    };
    let (s, log) = services();
    let s = s.with_token_exchange(Arc::new(tokens.clone()));
    let (mut c, h) = spawn(beta(), s);
    let _ = c.prelogin(encrypt::NOT_SUP).await;
    let t = c
        .login(&integrated(b"NTLMSSP\0\x01\x00\x00\x00negotiate"))
        .await
        .tokens(V74);
    assert!(matches!(&t[..], [Token::Sspi { data }] if data == b"CHALLENGE"));
    c.send(ptype::SSPI, b"AUTH:alice:good").await;
    let t = c.expect().await.tokens(V74);
    assert!(matches!(&t[0], Token::Sspi { data } if data == b"FINAL"));
    assert!(t.iter().any(|t| matches!(t, Token::LoginAck { .. })));
    // {user} now names the account from the exchange.
    assert!(
        t.iter()
            .any(|t| matches!(t, Token::Info(m) if m.message.contains("for alice on")))
    );
    c.close().await;
    let summary = h.await.unwrap().unwrap();
    assert_eq!(summary.principal.as_deref(), Some("CORP\\alice"));
    assert_eq!(
        tokens.started.lock().unwrap().as_slice(),
        &[Mechanism::Ntlm]
    );
    let ev = kinds(&log);
    let legs = ev
        .iter()
        .filter(|k| matches!(k, TdsEventKind::SspiLeg { .. }))
        .count();
    assert_eq!(legs, 2);
    assert!(ev.iter().any(|k| matches!(k, TdsEventKind::Credential { credential, decision: AuthDecision::Accept { .. } }
        if credential.mechanism == "ntlm" && credential.username.as_deref() == Some("alice"))));
}

#[tokio::test]
async fn integrated_rejection_unavailability_and_spnego_detection() {
    // Rejected.
    let tokens = FakeTokens::default();
    let (s, log) = services();
    let (mut c, h) = spawn(beta(), s.with_token_exchange(Arc::new(tokens.clone())));
    let _ = c.prelogin(encrypt::NOT_SUP).await;
    let _ = c.login(&integrated(&[0x60, 0x28, 0x06, 0x06])).await;
    c.send(ptype::SSPI, b"AUTH:alice:bad").await;
    let t = c.expect().await.tokens(V74);
    assert!(matches!(&t[0], Token::Error(m) if m.number == 70202));
    assert!(c.expect_closed().await);
    assert_eq!(h.await.unwrap().unwrap().end_reason, EndReason::LoginFailed);
    assert_eq!(
        tokens.started.lock().unwrap().as_slice(),
        &[Mechanism::Spnego]
    );
    assert!(kinds(&log).iter().any(|k| matches!(
        k,
        TdsEventKind::LoginResult {
            reason: Some(FailureReason::IntegratedRejected),
            ..
        }
    )));

    // A packet other than SSPI in the middle of the exchange.
    let (s, _) = services();
    let (mut c, _h) = spawn(
        beta(),
        s.with_token_exchange(Arc::new(FakeTokens::default())),
    );
    let _ = c.prelogin(encrypt::NOT_SUP).await;
    let _ = c.login(&integrated(b"NTLMSSP\0x")).await;
    c.send(ptype::SQL_BATCH, b"nope").await;
    let t = c.expect().await.tokens(V74);
    assert!(matches!(&t[0], Token::Error(m) if m.number == 70202));

    // Persona without integrated authentication.
    let (s, _) = services();
    let (mut c, _h) = spawn(
        alpha(),
        s.with_token_exchange(Arc::new(FakeTokens::default())),
    );
    let _ = c.prelogin(encrypt::NOT_SUP).await;
    let t = c.login(&integrated(b"NTLMSSP\0x")).await.tokens(V74);
    assert!(matches!(&t[0], Token::Error(m) if m.number == 60101));

    // No token exchange service.
    let (s, _) = services();
    let (mut c, _h) = spawn(beta(), s);
    let _ = c.prelogin(encrypt::NOT_SUP).await;
    let t = c.login(&integrated(b"NTLMSSP\0x")).await.tokens(V74);
    assert!(matches!(&t[0], Token::Error(m) if m.number == 70203));
}

fn security_token_login(token: &str) -> Login7Builder {
    let tok = ucs2::encode(token);
    let mut data = vec![1 << 1]; // library: security token, no echo
    data.extend(u32::try_from(tok.len()).unwrap().to_le_bytes());
    data.extend(&tok);
    Login7Builder {
        username: String::new(),
        password: String::new(),
        features: vec![Feature {
            id: feature::FEDAUTH,
            data,
        }],
        ..Login7Builder::default()
    }
}

#[tokio::test]
async fn federated_security_token_is_captured_and_acknowledged() {
    let (s, log) = services();
    let (mut c, h) = spawn(beta(), s);
    c.send(ptype::PRELOGIN, &prelogin_payload(encrypt::NOT_SUP, true))
        .await;
    let _ = c.expect().await;
    let t = c
        .login(&security_token_login("good-token"))
        .await
        .tokens(V74);
    assert!(t.iter().any(
        |t| matches!(t, Token::FeatureExtAck { features } if features == &vec![(2u8, Vec::new())])
    ));
    c.close().await;
    assert_eq!(
        h.await.unwrap().unwrap().principal.as_deref(),
        Some("token-user")
    );
    let ev = kinds(&log);
    assert!(ev.iter().any(|k| matches!(k, TdsEventKind::Credential { credential, .. }
        if credential.secret == CapturedSecret::Hash { scheme: "fedauth-security-token".into(), value: "good-token".into() })));
    assert!(
        ev.iter()
            .any(|k| matches!(k, TdsEventKind::FedAuth { token_len: 20, .. }))
    );

    // A bad token is refused with the persona's text.
    let (s, _) = services();
    let (mut c, _h) = spawn(beta(), s);
    let _ = c.prelogin(encrypt::NOT_SUP).await;
    let t = c.login(&security_token_login("forged")).await.tokens(V74);
    assert!(matches!(&t[0], Token::Error(m) if m.number == 70204));

    // Alpha has no federated authentication.
    let (s, _) = services();
    let (mut c, _h) = spawn(alpha(), s);
    let _ = c.prelogin(encrypt::NOT_SUP).await;
    let t = c
        .login(&security_token_login("good-token"))
        .await
        .tokens(V74);
    assert!(matches!(&t[0], Token::Error(m) if m.number == 60102));
}

#[tokio::test]
async fn federated_msal_flow_requests_then_captures_the_token() {
    let (s, log) = services();
    let (mut c, h) = spawn(beta(), s);
    let _ = c.prelogin(encrypt::NOT_SUP).await;
    let b = Login7Builder {
        username: String::new(),
        password: String::new(),
        features: vec![Feature {
            id: feature::FEDAUTH,
            data: vec![2 << 1, 0x01], // MSAL library, workflow 1
        }],
        ..Login7Builder::default()
    };
    let t = c.login(&b).await.tokens(V74);
    match &t[..] {
        [Token::FedAuthInfo { data }] => {
            let text = String::from_utf16_lossy(
                &data
                    .chunks_exact(2)
                    .map(|p| u16::from_le_bytes([p[0], p[1]]))
                    .collect::<Vec<_>>(),
            );
            assert!(text.contains("https://sts.beta.invalid/tenant"));
            assert!(text.contains("https://db.beta.invalid/"));
        }
        other => panic!("{other:?}"),
    }
    let tok = ucs2::encode("good-token");
    let mut body = u32::try_from(tok.len()).unwrap().to_le_bytes().to_vec();
    body.extend(&tok);
    let mut msg = u32::try_from(body.len()).unwrap().to_le_bytes().to_vec();
    msg.extend(&body);
    c.send(ptype::FEDAUTH_TOKEN, &msg).await;
    let t = c.expect().await.tokens(V74);
    assert!(t.iter().any(|t| matches!(t, Token::LoginAck { .. })));
    c.close().await;
    h.await.unwrap().unwrap();
    assert!(kinds(&log).iter().any(|k| matches!(k, TdsEventKind::Credential { credential, .. }
        if matches!(&credential.secret, CapturedSecret::Hash { scheme, .. } if scheme == "fedauth-msal"))));
}

#[tokio::test]
async fn empty_user_name_is_its_own_failure() {
    let (s, log) = services();
    let (mut c, _h) = spawn(beta(), s);
    let _ = c.prelogin(encrypt::NOT_SUP).await;
    let t = c.login(&login_as("", "whatever", "")).await.tokens(V74);
    assert!(matches!(&t[0], Token::Error(m) if m.number == 70201));
    let ev = kinds(&log);
    assert!(ev.iter().any(|k| matches!(
        k,
        TdsEventKind::LoginResult {
            reason: Some(FailureReason::EmptyUser),
            ..
        }
    )));
    // The password is still captured.
    assert!(
        ev.iter()
            .any(|k| matches!(k, TdsEventKind::Credential { credential, .. }
        if credential.secret == CapturedSecret::Plaintext { password: "whatever".into() }))
    );
}
