//! Authentication flows: clear-text, MD5 and SCRAM-SHA-256 accepted and rejected, rule
//! selection, negotiation failures. The SCRAM client here is written independently of the
//! crate (HMAC/SHA-256 from RustCrypto, RFC 5802 steps).

mod common;

use std::sync::Arc;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use common::*;
use md5::Digest;
use rsh_base::{AuthDecision, CapturedSecret};
use rsh_proto_postgres::{
    Admission, AnomalyKind, EndReason, Method, PgEventKind, PgServices, scram::user_salt,
};
async fn scram_login(h: &mut Harness, c: &ScramClient, db: &str) -> (String, Vec<Msg>, String) {
    scram_login_on(&mut h.client, c, db, &["SCRAM-SHA-256"]).await
}

fn credential(
    ev: &[rsh_proto_postgres::PgEvent],
) -> (rsh_base::CapturedCredential, AuthDecision, Option<bool>) {
    ev.iter()
        .find_map(|e| match &e.kind {
            PgEventKind::Credential {
                credential,
                decision,
                verified,
            } => Some((credential.clone(), decision.clone(), *verified)),
            _ => None,
        })
        .expect("credential event")
}

#[tokio::test]
async fn scram_accepts_honey_account() {
    let mut h = start(Opts::new(alpha()));
    let c = ScramClient::new("admin", "s3cret");
    let (server_first, msgs, v) = scram_login(&mut h, &c, "appdb").await;
    // Mock salt is derived from the persona seed and the user name, stable across sessions.
    let salt = user_salt(
        &hex::decode("5a1e5eed00112233445566778899aabbccddeeff").unwrap(),
        "admin",
        16,
    );
    assert!(server_first.contains(&format!(",s={},i=4096", B64.encode(&salt))));
    assert_eq!(msgs[0].auth_code(), Some(12));
    assert_eq!(
        String::from_utf8_lossy(&msgs[0].body[4..]),
        format!("v={v}")
    );
    assert_eq!(msgs[1].auth_code(), Some(0));
    assert_eq!(msgs.last().unwrap().tag, b'Z');
    let (s, ev) = finish(h).await;
    assert_eq!(s.authenticated_as.as_deref(), Some("admin"));
    let (cred, decision, verified) = credential(&ev);
    assert_eq!(cred.mechanism, "scram-sha-256");
    assert_eq!(cred.username.as_deref(), Some("admin"));
    assert_eq!(verified, Some(true));
    assert!(matches!(decision, AuthDecision::Accept { .. }));
    match cred.secret {
        CapturedSecret::ChallengeResponse {
            scheme,
            challenge,
            crackable,
            ..
        } => {
            assert_eq!(scheme, "scram-sha-256");
            assert!(
                String::from_utf8(challenge)
                    .unwrap()
                    .starts_with("n=admin,r=")
            );
            assert_eq!(crackable, None);
        }
        other => panic!("{other:?}"),
    }
    assert!(ev.iter().any(|e| matches!(
        &e.kind,
        PgEventKind::SaslNegotiation { chosen, scram_username: Some(u), .. }
            if chosen == "SCRAM-SHA-256" && u == "admin"
    )));
}

#[tokio::test]
async fn scram_wrong_password_is_rejected_after_proof() {
    let mut h = start(Opts::new(alpha()));
    let c = ScramClient::new("admin", "guess");
    let (_, msgs, _) = scram_login(&mut h, &c, "appdb").await;
    assert_eq!(msgs.len(), 1);
    assert_eq!(msgs[0].tag, b'E');
    assert_eq!(msgs[0].field(b'C').as_deref(), Some("28P01"));
    assert_eq!(msgs[0].field(b'R').as_deref(), Some("example_auth_failed"));
    let (s, ev) = finish(h).await;
    assert_eq!(s.end_reason, EndReason::AuthFailed);
    let (_, decision, verified) = credential(&ev);
    assert_eq!(decision, AuthDecision::Reject);
    assert_eq!(verified, Some(false));
}

#[tokio::test]
async fn scram_unknown_user_gets_stable_mock_salt() {
    let mut salts = Vec::new();
    for user in ["nobody", "nobody", "other"] {
        let mut h = start(Opts::new(alpha()));
        let c = ScramClient::new(user, "pw");
        let (server_first, msgs, _) = scram_login(&mut h, &c, "appdb").await;
        assert_eq!(msgs[0].field(b'C').as_deref(), Some("28P01"));
        salts.push(server_first.split(",s=").nth(1).unwrap().to_owned());
        let (_, ev) = finish(h).await;
        assert_eq!(
            credential(&ev).2,
            None,
            "unknown user: nothing to verify against"
        );
    }
    assert_eq!(salts[0], salts[1]);
    assert_ne!(salts[0], salts[2]);
}

#[tokio::test]
async fn scram_invalid_mechanism() {
    let mut h = start(Opts::new(alpha()));
    let mut c = ScramClient::new("admin", "s3cret");
    c.mech = "SCRAM-SHA-1".into();
    send(
        &mut h.client,
        &startup(&[("user", "admin"), ("database", "appdb")]),
    )
    .await;
    let _ = read_msg(&mut h.client).await.unwrap();
    send(&mut h.client, &c.initial()).await;
    let m = read_msg(&mut h.client).await.unwrap();
    assert_eq!(
        m.field(b'M').as_deref(),
        Some("example: mechanism not offered")
    );
    finish(h).await;
}

#[tokio::test]
async fn scram_plus_requested_without_tls_is_a_negotiation_error() {
    let mut h = start(Opts::new(alpha()));
    let mut c = ScramClient::new("admin", "s3cret");
    c.gs2 = "p=tls-server-end-point,,".into();
    send(
        &mut h.client,
        &startup(&[("user", "admin"), ("database", "appdb")]),
    )
    .await;
    let _ = read_msg(&mut h.client).await.unwrap();
    send(&mut h.client, &c.initial()).await;
    let m = read_msg(&mut h.client).await.unwrap();
    assert_eq!(
        m.field(b'M').as_deref(),
        Some("example: channel binding negotiation")
    );
    let (_, ev) = finish(h).await;
    assert!(ev.iter().any(|e| matches!(
        e.kind,
        PgEventKind::Anomaly {
            kind: AnomalyKind::ScramViolation { .. }
        }
    )));
}

#[tokio::test]
async fn scram_authzid_and_nonce_violations() {
    // authzid: falls back to `scram_malformed` (alpha defines no `scram_authzid`).
    let mut h = start(Opts::new(alpha()));
    let mut c = ScramClient::new("admin", "s3cret");
    c.gs2 = "n,a=root,".into();
    send(
        &mut h.client,
        &startup(&[("user", "admin"), ("database", "appdb")]),
    )
    .await;
    let _ = read_msg(&mut h.client).await.unwrap();
    send(&mut h.client, &c.initial()).await;
    let m = read_msg(&mut h.client).await.unwrap();
    assert_eq!(m.field(b'M').as_deref(), Some("example: bad scram message"));
    finish(h).await;

    // Final message with a different nonce.
    let mut h = start(Opts::new(alpha()));
    let c = ScramClient::new("admin", "s3cret");
    send(
        &mut h.client,
        &startup(&[("user", "admin"), ("database", "appdb")]),
    )
    .await;
    let _ = read_msg(&mut h.client).await.unwrap();
    send(&mut h.client, &c.initial()).await;
    let _ = read_msg(&mut h.client).await.unwrap();
    send(&mut h.client, &msg(b'p', b"c=biws,r=other,p=AAAA")).await;
    let m = read_msg(&mut h.client).await.unwrap();
    assert_eq!(m.field(b'M').as_deref(), Some("example: bad scram message"));
    finish(h).await;
}

#[tokio::test]
async fn cleartext_wrong_password() {
    let mut h = start(Opts::new(alpha()));
    send(
        &mut h.client,
        &startup(&[("user", "clearuser"), ("database", "appdb")]),
    )
    .await;
    let _ = read_msg(&mut h.client).await.unwrap();
    send(&mut h.client, &password("nope")).await;
    let m = read_msg(&mut h.client).await.unwrap();
    assert_eq!(
        m.field(b'M').as_deref(),
        Some("example: login refused for role \"clearuser\"")
    );
    let (s, ev) = finish(h).await;
    assert_eq!(s.end_reason, EndReason::AuthFailed);
    assert_eq!(s.credentials, 1);
    let (cred, decision, _) = credential(&ev);
    assert_eq!(decision, AuthDecision::Reject);
    assert_eq!(
        cred.secret,
        CapturedSecret::Plaintext {
            password: "nope".into()
        }
    );
    assert_eq!(cred.domain.as_deref(), Some("appdb"));
}

#[tokio::test]
async fn md5_wrong_password_and_unknown_user() {
    for (user, pw, verified) in [("legacy", "bad", Some(false)), ("stranger", "x", None)] {
        let mut p = beta();
        p.databases.push(user.into());
        let mut h = start(Opts::new(p));
        send(&mut h.client, &startup(&[("user", user)])).await;
        let m = read_msg(&mut h.client).await.unwrap();
        assert_eq!(m.auth_code(), Some(5));
        let salt = &m.body[4..8];
        let inner = hex::encode(md5::Md5::digest(format!("{pw}{user}")));
        let mut outer = inner.into_bytes();
        outer.extend_from_slice(salt);
        let resp = format!("md5{}", hex::encode(md5::Md5::digest(&outer)));
        send(&mut h.client, &password(&resp)).await;
        let m = read_msg(&mut h.client).await.unwrap();
        assert_eq!(m.tag, b'E');
        let (_, ev) = finish(h).await;
        let (_, decision, v) = credential(&ev);
        assert_eq!(decision, AuthDecision::Reject);
        assert_eq!(v, verified);
    }
}

#[tokio::test]
async fn md5_malformed_response_is_an_anomaly() {
    let mut h = start(Opts::new(beta()));
    send(
        &mut h.client,
        &startup(&[("user", "legacy"), ("database", "main")]),
    )
    .await;
    let _ = read_msg(&mut h.client).await.unwrap();
    send(&mut h.client, &password("plaintext-instead")).await;
    let _ = read_msg(&mut h.client).await.unwrap();
    let (_, ev) = finish(h).await;
    assert!(ev.iter().any(|e| matches!(
        e.kind,
        PgEventKind::Anomaly {
            kind: AnomalyKind::MalformedAuthResponse
        }
    )));
    match credential(&ev).0.secret {
        CapturedSecret::ChallengeResponse {
            crackable,
            response,
            ..
        } => {
            assert_eq!(crackable, None);
            assert_eq!(response, b"plaintext-instead");
        }
        other => panic!("{other:?}"),
    }
}

#[tokio::test]
async fn rules_reject_and_tls_only() {
    let mut h = start(Opts::new(alpha()));
    send(
        &mut h.client,
        &startup(&[("user", "admin"), ("database", "forbidden")]),
    )
    .await;
    let m = read_msg(&mut h.client).await.unwrap();
    assert_eq!(
        m.field(b'M').as_deref(),
        Some("example: access rule rejects \"admin\"")
    );
    let (s, ev) = finish(h).await;
    assert_eq!(s.end_reason, EndReason::AuthFailed);
    assert!(ev.iter().any(|e| matches!(
        e.kind,
        PgEventKind::AuthMethod {
            method: Method::Reject,
            rule: Some(0)
        }
    )));

    let mut h = start(Opts::new(alpha()));
    send(
        &mut h.client,
        &startup(&[("user", "tlsonly"), ("database", "appdb")]),
    )
    .await;
    let m = read_msg(&mut h.client).await.unwrap();
    assert_eq!(
        m.field(b'M').as_deref(),
        Some("example: role \"tlsonly\" must use tls")
    );
    finish(h).await;
}

#[tokio::test]
async fn no_matching_rule() {
    let mut p = alpha();
    p.auth.rules.pop();
    let mut h = start(Opts::new(p));
    send(
        &mut h.client,
        &startup(&[("user", "admin"), ("database", "appdb")]),
    )
    .await;
    let m = read_msg(&mut h.client).await.unwrap();
    assert_eq!(
        m.field(b'M').as_deref(),
        Some("example: no access rule for 203.0.113.57, role \"admin\", db \"appdb\", plain")
    );
    let (_, ev) = finish(h).await;
    assert!(
        ev.iter()
            .any(|e| matches!(e.kind, PgEventKind::AuthMethod { rule: None, .. }))
    );
}

#[tokio::test]
async fn trust_rule_logs_in_without_password() {
    let mut p = alpha();
    p.auth.rules.insert(
        0,
        serde_yaml_ng::from_str("{ connection: any, users: [ops], method: trust }").unwrap(),
    );
    let mut h = start(Opts::new(p));
    send(
        &mut h.client,
        &startup(&[("user", "ops"), ("database", "postgres")]),
    )
    .await;
    let msgs = until_ready(&mut h.client).await;
    assert_eq!(msgs[0].auth_code(), Some(0));
    let (s, ev) = finish(h).await;
    assert_eq!(s.authenticated_as.as_deref(), Some("ops"));
    assert_eq!(credential(&ev).0.secret, CapturedSecret::None);
}

#[tokio::test]
async fn missing_user_unknown_database_and_unknown_option() {
    let mut h = start(Opts::new(alpha()));
    send(&mut h.client, &startup(&[("database", "appdb")])).await;
    let m = read_msg(&mut h.client).await.unwrap();
    assert_eq!(
        m.field(b'M').as_deref(),
        Some("example: startup without a role name")
    );
    finish(h).await;

    // Unknown database: reported after a successful login, as the persona's error.
    let mut h = start(Opts::new(alpha()));
    send(
        &mut h.client,
        &startup(&[("user", "clearuser"), ("database", "nosuch")]),
    )
    .await;
    let _ = read_msg(&mut h.client).await.unwrap();
    send(&mut h.client, &password("clearpw")).await;
    let ms = until_ready(&mut h.client).await;
    assert_eq!(ms[0].auth_code(), Some(0));
    assert_eq!(
        ms[1].field(b'M').as_deref(),
        Some("example: no database named \"nosuch\"")
    );
    finish(h).await;

    // Unknown startup option.
    let mut h = start(Opts::new(alpha()));
    send(
        &mut h.client,
        &startup(&[
            ("user", "clearuser"),
            ("database", "appdb"),
            ("bogus_opt", "1"),
        ]),
    )
    .await;
    let _ = read_msg(&mut h.client).await.unwrap();
    send(&mut h.client, &password("clearpw")).await;
    let ms = until_ready(&mut h.client).await;
    assert_eq!(
        ms[1].field(b'M').as_deref(),
        Some("example: no setting \"bogus_opt\"")
    );
    finish(h).await;
}

#[tokio::test]
async fn startup_options_set_settings() {
    let mut h = start(Opts::new(alpha()));
    send(
        &mut h.client,
        &startup(&[
            ("user", "clearuser"),
            ("database", "appdb"),
            ("options", "-c search_path=evil --statement_timeout=5"),
        ]),
    )
    .await;
    let _ = read_msg(&mut h.client).await.unwrap();
    send(&mut h.client, &password("clearpw")).await;
    until_ready(&mut h.client).await;
    send(&mut h.client, &query("SHOW search_path")).await;
    let ms = until_ready(&mut h.client).await;
    assert_eq!(tags(&ms), "TDCZ");
    assert_eq!(ms[1].text_row(), [Some("evil".to_owned())]);
    send(&mut h.client, &query("show statement_timeout")).await;
    let ms = until_ready(&mut h.client).await;
    assert_eq!(ms[1].text_row(), [Some("5".to_owned())]);
    finish(h).await;
}

#[tokio::test]
async fn too_many_connections() {
    let mut opts = Opts::new(alpha());
    opts.services =
        Some(PgServices::new(Arc::new(responder())).with_admission(Admission::TooManyConnections));
    let mut h = start(opts);
    send(
        &mut h.client,
        &startup(&[("user", "admin"), ("database", "appdb")]),
    )
    .await;
    let m = read_msg(&mut h.client).await.unwrap();
    assert_eq!(m.field(b'C').as_deref(), Some("53300"));
    finish(h).await;
}

#[tokio::test]
async fn non_password_message_during_auth_is_a_violation() {
    let mut h = start(Opts::new(alpha()));
    send(
        &mut h.client,
        &startup(&[("user", "clearuser"), ("database", "appdb")]),
    )
    .await;
    let _ = read_msg(&mut h.client).await.unwrap();
    send(&mut h.client, &query("select 1")).await;
    let m = read_msg(&mut h.client).await.unwrap();
    assert_eq!(
        m.field(b'M').as_deref(),
        Some("example: bad frontend message 81")
    );
    let rest = until_close(&mut h.client).await;
    assert!(rest.is_empty());
    finish(h).await;
}
