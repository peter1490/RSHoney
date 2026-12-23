//! AUTH mechanisms: PLAIN, LOGIN (initial-response and challenge forms), CRAM-MD5 and a
//! token exchange standing in for NTLM / GSSAPI. Each with accept and reject.

mod common;

use common::*;
use hmac::{Hmac, KeyInit, Mac};
use md5::Md5;
use rsh_base::{AuthDecision, CapturedSecret, Mechanism};
use rsh_proto_smtp::{AnomalyKind, SmtpEventKind};

/// Postfix-like session after EHLO, STARTTLS and EHLO again.
async fn postfix_tls() -> Harness {
    let mut h = start(postfix());
    let c = &mut h.client;
    c.expect(POSTFIX_BANNER).await;
    c.send("EHLO c.test\r\n").await;
    c.expect(POSTFIX_EHLO_PLAIN).await;
    c.send("STARTTLS\r\n").await;
    c.expect("220 2.0.0 Ready to start TLS\r\n").await;
    c.send("EHLO c.test\r\n").await;
    c.expect(POSTFIX_EHLO_TLS).await;
    h
}

fn credentials(
    events: &[rsh_proto_smtp::SmtpEvent],
) -> Vec<(rsh_base::CapturedCredential, Option<String>, AuthDecision)> {
    events
        .iter()
        .filter_map(|e| match &e.kind {
            SmtpEventKind::Credential {
                credential,
                authzid,
                decision,
            } => Some((credential.clone(), authzid.clone(), decision.clone())),
            _ => None,
        })
        .collect()
}

#[tokio::test]
async fn plain_initial_response_accept_and_reject() {
    let mut h = postfix_tls().await;
    let c = &mut h.client;
    c.send(&format!("AUTH PLAIN {}\r\n", b64(b"\0alice\0wrong")))
        .await;
    c.expect("535 5.7.8 Error: authentication failed: authentication failure\r\n")
        .await;
    c.send(&format!("AUTH PLAIN {}\r\n", b64(b"admin\0alice\0s3cret")))
        .await;
    c.expect("235 2.7.0 Authentication successful\r\n").await;
    c.send(&format!("AUTH PLAIN {}\r\n", b64(b"\0alice\0s3cret")))
        .await;
    c.expect("503 5.5.1 Error: already authenticated\r\n").await;
    c.send("QUIT\r\n").await;
    c.expect("221 2.0.0 Bye\r\n").await;
    let (summary, events, _) = h.finish().await;
    assert_eq!(summary.authenticated_as.as_deref(), Some("alice"));
    // The third was refused because the session was logged in already.
    assert_eq!(summary.credentials, 3);
    let creds = credentials(&events);
    assert_eq!(creds[2].2, AuthDecision::Reject);
    assert_eq!(creds[0].0.mechanism, "plain");
    assert_eq!(creds[0].0.username.as_deref(), Some("alice"));
    assert_eq!(creds[0].0.workstation.as_deref(), Some("c.test"));
    assert_eq!(
        creds[0].0.secret,
        CapturedSecret::Plaintext {
            password: "wrong".into()
        }
    );
    assert_eq!(creds[0].2, AuthDecision::Reject);
    assert_eq!(creds[1].1.as_deref(), Some("admin"));
    assert_eq!(
        creds[1].2,
        AuthDecision::Accept {
            principal: "alice".into()
        }
    );
}

#[tokio::test]
async fn plain_challenge_form() {
    let mut h = postfix_tls().await;
    let c = &mut h.client;
    c.send("AUTH PLAIN\r\n").await;
    c.expect("334 \r\n").await;
    c.send(&format!("{}\r\n", b64(b"\0alice\0s3cret"))).await;
    c.expect("235 2.7.0 Authentication successful\r\n").await;
    c.send("QUIT\r\n").await;
    c.expect("221 2.0.0 Bye\r\n").await;
    h.finish().await;
}

#[tokio::test]
async fn plain_with_non_utf8_password_is_kept_as_bytes() {
    let mut h = postfix_tls().await;
    let c = &mut h.client;
    c.send(&format!("AUTH PLAIN {}\r\n", b64(b"\0bob\0\xff\xfe")))
        .await;
    c.expect("535 5.7.8 Error: authentication failed: authentication failure\r\n")
        .await;
    c.send("QUIT\r\n").await;
    c.expect("221 2.0.0 Bye\r\n").await;
    let (_, events, _) = h.finish().await;
    assert_eq!(
        credentials(&events)[0].0.secret,
        CapturedSecret::PlaintextBytes {
            password: vec![0xff, 0xfe]
        }
    );
}

#[tokio::test]
async fn login_challenge_and_initial_response_forms() {
    let mut h = postfix_tls().await;
    let c = &mut h.client;
    c.send("AUTH LOGIN\r\n").await;
    c.expect("334 VXNlcm5hbWU6\r\n").await;
    c.send("YWxpY2U=\r\n").await;
    c.expect("334 UGFzc3dvcmQ6\r\n").await;
    c.send(&format!("{}\r\n", b64(b"nope"))).await;
    c.expect("535 5.7.8 Error: authentication failed: authentication failure\r\n")
        .await;
    c.send("AUTH LOGIN YWxpY2U=\r\n").await;
    c.expect("334 UGFzc3dvcmQ6\r\n").await;
    c.send("czNjcmV0\r\n").await;
    c.expect("235 2.7.0 Authentication successful\r\n").await;
    c.send("QUIT\r\n").await;
    c.expect("221 2.0.0 Bye\r\n").await;
    let (summary, events, _) = h.finish().await;
    assert_eq!(summary.authenticated_as.as_deref(), Some("alice"));
    let creds = credentials(&events);
    assert_eq!(creds.len(), 2);
    assert!(creds.iter().all(|c| c.0.mechanism == "login"));
}

#[tokio::test]
async fn cancel_and_bad_base64() {
    let mut h = postfix_tls().await;
    let c = &mut h.client;
    c.send("AUTH LOGIN\r\n").await;
    c.expect("334 VXNlcm5hbWU6\r\n").await;
    c.send("Ym9i\r\n").await;
    c.expect("334 UGFzc3dvcmQ6\r\n").await;
    c.send("*\r\n").await;
    c.expect("501 5.7.0 Authentication aborted\r\n").await;
    c.send("AUTH PLAIN !!!notbase64\r\n").await;
    c.expect("501 5.5.2 Cannot decode response\r\n").await;
    c.send("AUTH\r\n").await;
    c.expect("501 5.5.4 Syntax: AUTH mechanism\r\n").await;
    c.send("AUTH XOAUTH2\r\n").await;
    c.expect("535 5.7.8 Error: authentication failed: Invalid authentication mechanism\r\n")
        .await;
    c.send("MAIL FROM:<a@ext.test>\r\n").await;
    c.expect("250 2.1.0 Ok\r\n").await;
    c.send("AUTH PLAIN\r\n").await;
    c.expect("503 5.5.1 Error: MAIL transaction in progress\r\n")
        .await;
    c.send("QUIT\r\n").await;
    c.expect("221 2.0.0 Bye\r\n").await;
    let (summary, events, _) = h.finish().await;
    // A response that is not base64 is kept as sent; it was never offered to the policy.
    assert_eq!(summary.credentials, 1);
    let creds = credentials(&events);
    assert_eq!(creds[0].0.mechanism, "plain");
    assert_eq!(
        creds[0].0.secret,
        CapturedSecret::PlaintextBytes {
            password: b"!!!notbase64".to_vec()
        }
    );
    assert_eq!(creds[0].2, AuthDecision::Reject);
    assert_eq!(
        kinds(&events, |k| matches!(k, SmtpEventKind::AuthAborted { .. })),
        vec![SmtpEventKind::AuthAborted {
            mechanism: "LOGIN".into(),
            username: Some("bob".into())
        }]
    );
    // The anomaly says how long it was, not what it was.
    let malformed = kinds(&events, |k| {
        matches!(
            k,
            SmtpEventKind::Anomaly {
                kind: AnomalyKind::MalformedSasl,
                ..
            }
        )
    });
    assert!(
        matches!(&malformed[..], [SmtpEventKind::Anomaly { raw: None, detail, .. }]
            if detail == "initial response is not base64 (12 bytes withheld)"),
        "{malformed:?}"
    );
}

fn cram_response(user: &str, password: &str, challenge: &[u8]) -> String {
    let mut mac = <Hmac<Md5> as KeyInit>::new_from_slice(password.as_bytes()).unwrap();
    mac.update(challenge);
    let digest = hex::encode(mac.finalize().into_bytes());
    b64(format!("{user} {digest}").as_bytes())
}

async fn cram_round(c: &mut Client, user: &str, password: &str) -> (Vec<u8>, String) {
    c.send("AUTH CRAM-MD5\r\n").await;
    let line = c.read_reply().await;
    let b = line
        .strip_prefix("334 ")
        .and_then(|r| r.strip_suffix("\r\n"))
        .expect("334 challenge");
    let challenge = unb64(b);
    c.send(&format!(
        "{}\r\n",
        cram_response(user, password, &challenge)
    ))
    .await;
    (challenge, c.read_reply().await)
}

#[tokio::test]
async fn cram_md5_verifies_digest_against_known_password() {
    let mut h = postfix_tls().await;
    let c = &mut h.client;
    let (challenge, reply) = cram_round(c, "alice", "wrong").await;
    assert_eq!(
        reply,
        "535 5.7.8 Error: authentication failed: authentication failure\r\n"
    );
    let s = String::from_utf8(challenge.clone()).unwrap();
    let inner = s
        .strip_prefix('<')
        .and_then(|x| x.strip_suffix("@mx.example.test>"))
        .unwrap();
    let (digits, time) = inner.split_once('.').unwrap();
    assert_eq!(digits.len(), 10);
    assert!(digits.bytes().all(|b| b.is_ascii_digit()));
    assert_eq!(time, "1767225600", "time comes from TestEnv");
    let (_, reply) = cram_round(c, "alice", "s3cret").await;
    assert_eq!(reply, "235 2.7.0 Authentication successful\r\n");
    c.send("QUIT\r\n").await;
    c.expect("221 2.0.0 Bye\r\n").await;
    let (summary, events, _) = h.finish().await;
    assert_eq!(summary.authenticated_as.as_deref(), Some("alice"));
    let creds = credentials(&events);
    assert_eq!(creds[0].2, AuthDecision::Reject);
    match &creds[0].0.secret {
        CapturedSecret::ChallengeResponse {
            scheme,
            challenge: ch,
            crackable,
            ..
        } => {
            assert_eq!(scheme, "cram-md5");
            assert_eq!(ch, &challenge);
            assert!(crackable.as_deref().unwrap().starts_with("$cram_md5$"));
        }
        other => panic!("unexpected {other:?}"),
    }
}

#[tokio::test]
async fn mechanism_offered_only_under_tls_needs_encryption() {
    let mut h = start(postfix());
    let c = &mut h.client;
    c.expect(POSTFIX_BANNER).await;
    c.send("EHLO c.test\r\n").await;
    c.expect(POSTFIX_EHLO_PLAIN).await;
    c.send("AUTH LOGIN\r\n").await;
    c.expect("538 5.7.11 Encryption required for requested authentication mechanism\r\n")
        .await;
    c.send("AUTH FOO\r\n").await;
    c.expect("503 5.5.1 Error: authentication not enabled\r\n")
        .await;
    c.send("QUIT\r\n").await;
    c.expect("221 2.0.0 Bye\r\n").await;
    h.finish().await;
}

#[tokio::test]
async fn ntlm_challenge_form_through_token_exchange() {
    let mut h = start(exchange());
    let c = &mut h.client;
    c.expect(EXCHANGE_BANNER).await;
    c.send("EHLO c.test\r\n").await;
    c.expect(EXCHANGE_EHLO_PLAIN).await;
    c.send("AUTH NTLM\r\n").await;
    c.expect("334 NTLM supported\r\n").await;
    c.send(&format!("{}\r\n", b64(b"NEGOTIATE"))).await;
    c.expect(&format!("334 {}\r\n", b64(b"CHALLENGE"))).await;
    c.send(&format!("{}\r\n", b64(b"AUTHENTICATE:jdoe:good")))
        .await;
    c.expect("235 2.7.0 Authentication successful\r\n").await;
    c.send("QUIT\r\n").await;
    c.expect("221 2.0.0 Service closing transmission channel\r\n")
        .await;
    let tokens = h.tokens.clone().unwrap();
    let (summary, events, _) = h.finish().await;
    assert_eq!(summary.authenticated_as.as_deref(), Some("CORP\\jdoe"));
    assert_eq!(*tokens.started.lock().unwrap(), vec![Mechanism::Ntlm]);
    let creds = credentials(&events);
    assert_eq!(creds[0].0.mechanism, "ntlm");
    assert_eq!(creds[0].0.domain.as_deref(), Some("CORP"));
}

#[tokio::test]
async fn ntlm_initial_response_reject_and_malformed() {
    let mut h = start(exchange());
    let c = &mut h.client;
    c.expect(EXCHANGE_BANNER).await;
    c.send("EHLO c.test\r\n").await;
    c.expect(EXCHANGE_EHLO_PLAIN).await;
    c.send(&format!("AUTH NTLM {}\r\n", b64(b"NEGOTIATE")))
        .await;
    c.expect(&format!("334 {}\r\n", b64(b"CHALLENGE"))).await;
    c.send(&format!("{}\r\n", b64(b"AUTHENTICATE:jdoe:bad")))
        .await;
    c.expect("535 5.7.3 Authentication unsuccessful\r\n").await;
    c.send(&format!("AUTH NTLM {}\r\n", b64(b"GARBAGE"))).await;
    c.expect("535 5.7.3 Authentication unsuccessful\r\n").await;
    // LOGIN is only advertised under TLS and this persona has no encryption-required reply.
    c.send("AUTH LOGIN\r\n").await;
    c.expect("504 5.7.4 Unrecognized authentication type\r\n")
        .await;
    c.send("QUIT\r\n").await;
    c.expect("221 2.0.0 Service closing transmission channel\r\n")
        .await;
    let (summary, events, _) = h.finish().await;
    assert_eq!(summary.authenticated_as, None);
    assert_eq!(credentials(&events)[0].2, AuthDecision::Reject);
    assert!(
        !kinds(&events, |k| matches!(
            k,
            SmtpEventKind::Anomaly {
                kind: AnomalyKind::TokenExchangeFailed,
                ..
            }
        ))
        .is_empty()
    );
}

#[tokio::test]
async fn gssapi_maps_to_spnego_and_final_token_is_sent_when_persona_says_so() {
    let mut p = exchange();
    p.auth.final_token = rsh_proto_smtp::FinalToken::Challenge;
    let mut o = Options::new(p);
    o.tokens = Some(FakeTokens {
        final_token: Some(b"MIC".to_vec()),
        ..FakeTokens::default()
    });
    let mut h = start_with(o);
    let c = &mut h.client;
    c.expect(EXCHANGE_BANNER).await;
    c.send("EHLO c.test\r\nSTARTTLS\r\n").await;
    c.expect(EXCHANGE_EHLO_PLAIN).await;
    c.expect("220 2.0.0 SMTP server ready\r\n").await;
    c.send("EHLO c.test\r\n").await;
    c.expect(EXCHANGE_EHLO_TLS).await;
    c.send(&format!("AUTH GSSAPI {}\r\n", b64(b"NEGOTIATE")))
        .await;
    c.expect(&format!("334 {}\r\n", b64(b"CHALLENGE"))).await;
    c.send(&format!("{}\r\n", b64(b"AUTHENTICATE:jdoe:good")))
        .await;
    c.expect(&format!("334 {}\r\n", b64(b"MIC"))).await;
    c.send("\r\n").await;
    c.expect("235 2.7.0 Authentication successful\r\n").await;
    // After AUTH, the TLS + authenticated list applies.
    c.send("EHLO c.test\r\n").await;
    c.expect(
        "250-mail.corp.example Hello [203.0.113.57]\r\n250-SIZE 37748736\r\n250-PIPELINING\r\n\
         250-DSN\r\n250-ENHANCEDSTATUSCODES\r\n250-8BITMIME\r\n250-BINARYMIME\r\n250-CHUNKING\r\n\
         250 SMTPUTF8\r\n",
    )
    .await;
    c.send("QUIT\r\n").await;
    c.expect("221 2.0.0 Service closing transmission channel\r\n")
        .await;
    let tokens = h.tokens.clone().unwrap();
    h.finish().await;
    assert_eq!(*tokens.started.lock().unwrap(), vec![Mechanism::Spnego]);
}

#[tokio::test]
async fn token_mechanism_without_factory_is_unsupported() {
    let mut o = Options::new(exchange());
    o.tokens = None;
    let mut h = start_with(o);
    let c = &mut h.client;
    c.expect(EXCHANGE_BANNER).await;
    c.send("EHLO c.test\r\n").await;
    c.expect(EXCHANGE_EHLO_PLAIN).await;
    c.send("AUTH NTLM\r\n").await;
    c.expect("504 5.7.4 Unrecognized authentication type\r\n")
        .await;
    c.send("QUIT\r\n").await;
    c.expect("221 2.0.0 Service closing transmission channel\r\n")
        .await;
    h.finish().await;
}

#[tokio::test]
async fn auth_required_for_mail_on_submission_persona() {
    let mut p = postfix();
    p.auth.required_for_mail = true;
    let mut h = start(p);
    let c = &mut h.client;
    c.expect(POSTFIX_BANNER).await;
    c.send("EHLO c.test\r\n").await;
    c.expect(POSTFIX_EHLO_PLAIN).await;
    c.send("MAIL FROM:<a@ext.test>\r\n").await;
    c.expect("530 5.7.0 Authentication required\r\n").await;
    c.send("QUIT\r\n").await;
    c.expect("221 2.0.0 Bye\r\n").await;
    h.finish().await;
}
