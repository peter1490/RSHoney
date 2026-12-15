//! Byte-exact pre-login and login for two differing personas; SQL authentication accepted and
//! rejected; lockout; database, version and packet-size rules.

mod common;

use std::sync::Arc;

use common::*;
use rsh_base::{AuthDecision, CapturedSecret};
use rsh_proto_tds::codec::login7::Login7Builder;
use rsh_proto_tds::codec::packet::ptype;
use rsh_proto_tds::codec::prelogin::encrypt;
use rsh_proto_tds::codec::token::Token;
use rsh_proto_tds::codec::ucs2;
use rsh_proto_tds::{EndReason, FailureReason, MemoryLoginTracker, TdsEventKind};

// --- an encoder independent of the engine, for expected bytes -------------------------------

fn b_varchar(s: &str) -> Vec<u8> {
    let mut v = vec![u8::try_from(s.encode_utf16().count()).unwrap()];
    v.extend(ucs2::encode(s));
    v
}

fn us_varchar(s: &str) -> Vec<u8> {
    let mut v = u16::try_from(s.encode_utf16().count())
        .unwrap()
        .to_le_bytes()
        .to_vec();
    v.extend(ucs2::encode(s));
    v
}

fn token(t: u8, body: &[u8]) -> Vec<u8> {
    let mut v = vec![t];
    v.extend(u16::try_from(body.len()).unwrap().to_le_bytes());
    v.extend_from_slice(body);
    v
}

fn env_text(ty: u8, new: &str, old: &str) -> Vec<u8> {
    let mut b = vec![ty];
    b.extend(b_varchar(new));
    b.extend(b_varchar(old));
    token(0xE3, &b)
}

fn info(number: i32, state: u8, class: u8, msg: &str, server: &str, line: i32) -> Vec<u8> {
    let mut b = number.to_le_bytes().to_vec();
    b.push(state);
    b.push(class);
    b.extend(us_varchar(msg));
    b.extend(b_varchar(server));
    b.extend(b_varchar(""));
    b.extend(line.to_le_bytes());
    token(0xAB, &b)
}

fn done(status: u16) -> Vec<u8> {
    let mut v = vec![0xFD];
    v.extend(status.to_le_bytes());
    v.extend(0u16.to_le_bytes());
    v.extend(0u64.to_le_bytes());
    v
}

fn header(ty: u8, len: usize, spid: u16, id: u8) -> Vec<u8> {
    let mut h = vec![ty, 0x01];
    h.extend(u16::try_from(len + 8).unwrap().to_be_bytes());
    h.extend(spid.to_be_bytes());
    h.extend([id, 0]);
    h
}

fn spid_of(log: &rsh_proto_tds::EventLog) -> u16 {
    kinds(log)
        .into_iter()
        .find_map(|k| match k {
            TdsEventKind::SessionStart { spid, .. } => Some(spid),
            _ => None,
        })
        .expect("session start")
}

// --- pre-login ---------------------------------------------------------------------------------

#[tokio::test]
async fn alpha_prelogin_is_byte_exact() {
    let (s, log) = services();
    let (mut c, h) = spawn(alpha(), s);
    let r = c.prelogin(encrypt::NOT_SUP).await;
    let mut expected = header(0x04, 35, 0, 1);
    expected.extend([
        0x00, 0x00, 0x1A, 0x00, 0x06, // version
        0x01, 0x00, 0x20, 0x00, 0x01, // encryption
        0x02, 0x00, 0x21, 0x00, 0x01, // instance
        0x03, 0x00, 0x22, 0x00, 0x00, // thread id (empty)
        0x04, 0x00, 0x22, 0x00, 0x01, // MARS
        0xFF, //
        0x09, 0x09, 0x09, 0x09, 0x00, 0x00, // version value
        0x02, // encryption: not supported
        0x00, // instance
        0x00, // MARS
    ]);
    assert_eq!(hex::encode(&r.raw), hex::encode(&expected));
    c.close().await;
    let summary = h.await.unwrap().unwrap();
    assert_eq!(summary.end_reason, EndReason::ClientClosed);
    let ev = kinds(&log);
    assert!(ev.iter().any(|k| matches!(
        k,
        TdsEventKind::PreLogin {
            encryption: Some(2),
            thread_id: Some(1234),
            ..
        }
    )));
    assert!(ev.iter().any(|k| matches!(
        k,
        TdsEventKind::EncryptionNegotiated {
            client: Some(2),
            answer: 2,
            ..
        }
    )));
}

#[tokio::test]
async fn beta_prelogin_differs_in_order_values_and_header() {
    let (s, log) = services();
    let (mut c, h) = spawn(beta(), s);
    let r = c.prelogin(encrypt::NOT_SUP).await;
    let spid = spid_of(&log);
    assert!((70..=79).contains(&spid));
    let mut expected = header(0x04, 43, spid, 1);
    expected.extend([
        0x00, 0x00, 0x1A, 0x00, 0x06, // version
        0x01, 0x00, 0x20, 0x00, 0x01, // encryption
        0x02, 0x00, 0x21, 0x00, 0x05, // instance
        0x03, 0x00, 0x26, 0x00, 0x04, // thread id: sent because the client sent one
        0x04, 0x00, 0x2A, 0x00, 0x01, // MARS (no FEDAUTHREQUIRED: the client did not send it)
        0xFF, //
        0x07, 0x07, 0x07, 0x07, 0x00, 0x01, // version value
        0x02, // encryption
        b'B', b'E', b'T', b'A', 0x00, // instance
        0xEE, 0xEE, 0xEE, 0xEE, // thread id: random, masked below
        0x00, // MARS
    ]);
    let mut got = r.raw.clone();
    got[8 + 38..8 + 42].copy_from_slice(&[0xEE; 4]);
    assert_eq!(hex::encode(&got), hex::encode(&expected));

    // The federated-authentication option is answered only when the client sends it.
    c.close().await;
    h.await.unwrap().unwrap();
    let (s, _log) = services();
    let (mut c, _h) = spawn(beta(), s);
    c.send(ptype::PRELOGIN, &prelogin_payload(encrypt::NOT_SUP, true))
        .await;
    let r = c.expect().await;
    assert_eq!(r.payload[25], 0x06, "sixth table entry is FEDAUTHREQUIRED");
}

#[tokio::test]
async fn unknown_encryption_value_follows_otherwise_rule() {
    // beta: otherwise → answer 2 and close.
    let (s, log) = services();
    let (mut c, h) = spawn(beta(), s);
    let r = c.prelogin(0x42).await;
    assert_eq!(r.payload[32], 0x02);
    assert!(c.expect_closed().await);
    assert_eq!(h.await.unwrap().unwrap().end_reason, EndReason::PolicyClose);
    assert!(kinds(&log).iter().any(|k| matches!(
        k,
        TdsEventKind::EncryptionNegotiated {
            client: Some(0x42),
            answer: 2,
            ..
        }
    )));
}

#[tokio::test]
async fn alpha_masks_client_certificate_bit_beta_does_not() {
    let (s, _) = services();
    let (mut c, _h) = spawn(alpha(), s);
    let r = c.prelogin(encrypt::NOT_SUP | encrypt::CLIENT_CERT).await;
    assert_eq!(r.payload[32], 0x02, "0x82 masked to 0x02 → not supported");
}

// --- login -------------------------------------------------------------------------------------

#[tokio::test]
async fn alpha_login_success_is_byte_exact() {
    let (s, log) = services();
    let (mut c, h) = spawn(alpha(), s);
    let r = logged_in(&mut c, "sa", "alpha-pass").await;

    let mut ack = vec![0x01, 0x74, 0x00, 0x00, 0x04];
    ack.extend(b_varchar("Alpha Illustrative Server"));
    ack.extend([9, 9, 9, 9]);
    let mut collation = vec![0x07, 0x05, 0x09, 0x04, 0xD0, 0x00, 0x34, 0x00];
    let mut payload = env_text(1, "alphadb", "");
    payload.extend(info(
        60001,
        1,
        0,
        "Alpha: database context is now 'alphadb'.",
        "ALPHA-DB",
        1,
    ));
    payload.extend(token(0xE3, &collation.split_off(0)));
    payload.extend(env_text(2, "alpha_english", ""));
    payload.extend(info(
        60002,
        1,
        0,
        "Alpha: language is now alpha_english.",
        "ALPHA-DB",
        1,
    ));
    payload.extend(token(0xAD, &ack));
    payload.extend(env_text(4, "4096", "4096"));
    payload.extend(done(0));
    let mut expected = header(0x04, payload.len(), 0, 1);
    expected.extend(&payload);
    assert_eq!(hex::encode(&r.raw), hex::encode(&expected));

    // After login, packets carry the session SPID.
    let r = c.batch("SET NOCOUNT ON").await;
    assert_eq!(r.headers[0].spid, 51);
    c.close().await;
    let summary = h.await.unwrap().unwrap();
    assert!(summary.authenticated);
    assert_eq!(summary.principal.as_deref(), Some("sa"));
    assert_eq!(summary.tds_version, Some(0x7400_0004));
    let ev = kinds(&log);
    let cred = ev
        .iter()
        .find_map(|k| match k {
            TdsEventKind::Credential {
                credential,
                decision,
            } => Some((credential.clone(), decision.clone())),
            _ => None,
        })
        .expect("credential event");
    assert_eq!(cred.0.mechanism, "sql-login");
    assert_eq!(cred.0.username.as_deref(), Some("sa"));
    assert_eq!(cred.0.workstation.as_deref(), Some("WS01"));
    assert_eq!(
        cred.0.secret,
        CapturedSecret::Plaintext {
            password: "alpha-pass".into()
        }
    );
    assert!(matches!(cred.1, AuthDecision::Accept { .. }));
    // The login event never carries the password, in clear or obfuscated.
    let login = ev
        .iter()
        .find_map(|k| match k {
            TdsEventKind::Login {
                login,
                raw_redacted,
            } => Some((login.clone(), raw_redacted.clone())),
            _ => None,
        })
        .unwrap();
    assert!(login.0.password.is_empty());
    let obf = rsh_proto_tds::codec::login7::obfuscate(&ucs2::encode("alpha-pass"));
    assert!(!login.1.windows(obf.len()).any(|w| w == obf.as_slice()));
}

#[tokio::test]
async fn beta_login_success_sequence_differs() {
    let (s, log) = services();
    let (mut c, h) = spawn(beta(), s);
    let r = logged_in(&mut c, "beta_user", "beta-pass").await;
    let spid = spid_of(&log);
    // per-connection packet ids: pre-login used id 1, so the login reply starts at 2.
    assert_eq!(r.headers[0].packet_id, 2);
    assert_eq!(r.headers[0].spid, spid);
    let t = r.tokens(0x7400_0004);
    let shape: Vec<String> = t
        .iter()
        .map(|t| match t {
            Token::EnvChange { ty, .. } => format!("env{ty}"),
            Token::Info(m) => format!("info{}", m.number),
            Token::LoginAck { .. } => "ack".into(),
            Token::Done { status, .. } => format!("done{status}"),
            other => format!("{other:?}"),
        })
        .collect();
    assert_eq!(
        shape,
        ["env1", "env7", "env2", "info70100", "ack", "env4", "done0"]
    );
    match &t[3] {
        Token::Info(m) => {
            assert_eq!(m.message, "Beta: session for beta_user on betadb ready.");
            assert_eq!(m.server, "BETA-SRV\\BETA");
        }
        other => panic!("{other:?}"),
    }
    match &t[4] {
        Token::LoginAck {
            prog_name,
            prog_version,
            ..
        } => {
            assert_eq!(prog_name, "Beta Example DB");
            assert_eq!(prog_version, &[7, 7, 7, 7]);
        }
        other => panic!("{other:?}"),
    }
    c.close().await;
    h.await.unwrap().unwrap();
}

#[tokio::test]
async fn wrong_password_and_unknown_user_are_told_apart_in_events_only() {
    for (user, reason, state) in [
        ("sa", FailureReason::WrongPassword, 8u8),
        ("ghost", FailureReason::UnknownUser, 5u8),
    ] {
        let (s, log) = services();
        let (mut c, h) = spawn(alpha(), s);
        let r = logged_in(&mut c, user, "nope").await;
        let t = r.tokens(0x7400_0004);
        match &t[0] {
            Token::Error(m) => {
                assert_eq!(m.number, 60100);
                assert_eq!(m.state, 1, "the client sees the same state either way");
                assert_eq!(m.message, format!("Alpha: login refused for '{user}'."));
            }
            other => panic!("{other:?}"),
        }
        assert!(matches!(t[1], Token::Done { status: 2, .. }));
        assert!(c.expect_closed().await);
        let summary = h.await.unwrap().unwrap();
        assert_eq!(summary.end_reason, EndReason::LoginFailed);
        assert!(!summary.authenticated);
        let result = kinds(&log)
            .into_iter()
            .find_map(|k| match k {
                TdsEventKind::LoginResult {
                    accepted,
                    reason,
                    logged_state,
                    ..
                } => Some((accepted, reason, logged_state)),
                _ => None,
            })
            .unwrap();
        assert_eq!(result, (false, Some(reason), Some(state)));
    }
}

#[tokio::test(start_paused = true)]
async fn beta_allows_retry_then_locks_out() {
    let tracker = Arc::new(MemoryLoginTracker::new(100, 16));
    let mk = || {
        let (s, log) = services();
        (s.with_login_tracker(tracker.clone()), log)
    };
    // Two failures on one connection (beta keeps it open), one on another.
    let (s, _log) = mk();
    let (mut c, _h) = spawn(beta(), s);
    let _ = c.prelogin(encrypt::NOT_SUP).await;
    for _ in 0..2 {
        let started = tokio::time::Instant::now();
        let r = c.login(&login_as("beta_user", "bad", "")).await;
        assert!(
            started.elapsed() >= std::time::Duration::from_millis(100),
            "failure delay applied"
        );
        assert!(matches!(&r.tokens(0x7400_0004)[0], Token::Error(m) if m.number == 70200));
    }
    let (s, _log) = mk();
    let (mut c2, _h2) = spawn(beta(), s);
    let r = logged_in(&mut c2, "BETA_USER", "bad").await;
    assert!(matches!(&r.tokens(0x7400_0004)[0], Token::Error(m) if m.number == 70200));

    // Now even the right password is refused with the lockout failure.
    let (s, log) = mk();
    let (mut c3, h3) = spawn(beta(), s);
    let r = logged_in(&mut c3, "beta_user", "beta-pass").await;
    assert!(matches!(&r.tokens(0x7400_0004)[0], Token::Error(m) if m.number == 70220));
    assert!(c3.expect_closed().await);
    assert_eq!(
        h3.await.unwrap().unwrap().end_reason,
        EndReason::LoginFailed
    );
    let ev = kinds(&log);
    assert!(ev.iter().any(|k| matches!(
        k,
        TdsEventKind::LoginResult {
            reason: Some(FailureReason::LockedOut),
            logged_state: Some(9),
            ..
        }
    )));
    // The credential is still captured, with a reject decision.
    assert!(ev.iter().any(|k| matches!(
        k,
        TdsEventKind::Credential {
            decision: AuthDecision::Reject,
            ..
        }
    )));

    // Another account is unaffected.
    let (s, _log) = mk();
    let (mut c4, _h4) = spawn(beta(), s);
    let r = logged_in(&mut c4, "someone", "x").await;
    assert!(matches!(&r.tokens(0x7400_0004)[0], Token::Error(m) if m.number == 70200));
}

#[tokio::test]
async fn unknown_database_version_and_packet_size_rules() {
    // Unknown database.
    let (s, log) = services();
    let (mut c, _h) = spawn(alpha(), s);
    let _ = c.prelogin(encrypt::NOT_SUP).await;
    let r = c.login(&login_as("sa", "alpha-pass", "nosuch")).await;
    assert!(
        matches!(&r.tokens(0x7400_0004)[0], Token::Error(m) if m.number == 60110 && m.message.contains("'nosuch'"))
    );
    assert!(kinds(&log).iter().any(|k| matches!(
        k,
        TdsEventKind::LoginResult {
            reason: Some(FailureReason::UnknownDatabase),
            ..
        }
    )));

    // Case-insensitive database names on alpha resolve to the canonical name.
    let (s, _) = services();
    let (mut c, _h) = spawn(alpha(), s);
    let _ = c.prelogin(encrypt::NOT_SUP).await;
    let r = c.login(&login_as("sa", "alpha-pass", "APPDB")).await;
    assert_eq!(
        r.tokens(0x7400_0004)[0].env_new_text().as_deref(),
        Some("appdb")
    );

    // Unsupported version.
    let (s, _) = services();
    let (mut c, _h) = spawn(alpha(), s);
    let _ = c.prelogin(encrypt::NOT_SUP).await;
    let b = Login7Builder {
        tds_version: 0x7100_0001,
        ..login_as("sa", "alpha-pass", "")
    };
    let r = c.login(&b).await;
    assert!(matches!(&r.tokens(0x7100_0001)[0], Token::Error(m) if m.number == 60111));

    // Alpha clamps the packet size; beta refuses it.
    let (s, _) = services();
    let (mut c, _h) = spawn(alpha(), s);
    let _ = c.prelogin(encrypt::NOT_SUP).await;
    let b = Login7Builder {
        packet_size: 60_000,
        ..login_as("sa", "alpha-pass", "")
    };
    let t = c.login(&b).await.tokens(0x7400_0004);
    let ps = t
        .iter()
        .find_map(|t| match t {
            Token::EnvChange { ty: 4, .. } => t.env_new_text(),
            _ => None,
        })
        .unwrap();
    assert_eq!(ps, "32767");

    let (s, _) = services();
    let (mut c, _h) = spawn(beta(), s);
    let _ = c.prelogin(encrypt::NOT_SUP).await;
    let b = Login7Builder {
        packet_size: 512,
        ..login_as("beta_user", "beta-pass", "")
    };
    let t = c.login(&b).await.tokens(0x7400_0004);
    assert!(matches!(&t[0], Token::Error(m) if m.number == 70212));
}

#[tokio::test]
async fn negotiated_packet_size_frames_large_replies() {
    let (s, _) = services();
    let (mut c, h) = spawn(alpha(), s);
    let _ = c.prelogin(encrypt::NOT_SUP).await;
    let b = Login7Builder {
        packet_size: 512,
        ..login_as("sa", "alpha-pass", "")
    };
    let _ = c.login(&b).await;
    // A miss reply is ~150 bytes; a long unknown statement reply stays small, so use the
    // version exchange with a 512-byte packet size and check every packet respects it.
    let r = c.batch("select @@version").await;
    assert!(r.headers.iter().all(|h| usize::from(h.length) <= 512));
    c.close().await;
    h.await.unwrap().unwrap();
}

#[tokio::test]
async fn password_change_is_captured_as_a_second_credential() {
    let (s, log) = services();
    let (mut c, _h) = spawn(alpha(), s);
    let _ = c.prelogin(encrypt::NOT_SUP).await;
    let b = Login7Builder {
        change_password: "N3w-pass".into(),
        option_flags3: rsh_proto_tds::codec::login7::FLAG3_CHANGE_PASSWORD,
        ..login_as("sa", "alpha-pass", "")
    };
    let _ = c.login(&b).await;
    let creds: Vec<_> = kinds(&log)
        .into_iter()
        .filter_map(|k| match k {
            TdsEventKind::Credential { credential, .. } => Some(credential),
            _ => None,
        })
        .collect();
    assert_eq!(creds.len(), 2);
    assert_eq!(creds[1].mechanism, "sql-login-new-password");
    assert_eq!(
        creds[1].secret,
        CapturedSecret::Plaintext {
            password: "N3w-pass".into()
        }
    );
}

#[tokio::test]
async fn login_without_prelogin_and_legacy_login() {
    // Alpha has no `without_prelogin` reaction: a direct LOGIN7 is processed (and reported).
    let (s, log) = services();
    let (mut c, _h) = spawn(alpha(), s);
    let r = c.login(&login_as("sa", "alpha-pass", "")).await;
    assert!(
        r.tokens(0x7400_0004)
            .iter()
            .any(|t| matches!(t, Token::LoginAck { .. }))
    );
    assert!(kinds(&log).iter().any(|k| matches!(
        k,
        TdsEventKind::Anomaly {
            kind: rsh_proto_tds::AnomalyKind::LoginWithoutPrelogin,
            ..
        }
    )));

    // Beta closes.
    let (s, _) = services();
    let (mut c, h) = spawn(beta(), s);
    c.send(ptype::LOGIN7, &login_as("sa", "x", "").encode())
        .await;
    assert!(c.expect_closed().await);
    assert_eq!(h.await.unwrap().unwrap().end_reason, EndReason::PolicyClose);

    // Legacy (pre-7.0) login.
    let (s, log) = services();
    let (mut c, h) = spawn(alpha(), s);
    c.send(ptype::PRE_TDS7_LOGIN, &[0u8; 64]).await;
    assert!(c.expect_closed().await);
    h.await.unwrap().unwrap();
    assert!(kinds(&log).iter().any(|k| matches!(
        k,
        TdsEventKind::Anomaly {
            kind: rsh_proto_tds::AnomalyKind::LegacyLogin,
            ..
        }
    )));
}
