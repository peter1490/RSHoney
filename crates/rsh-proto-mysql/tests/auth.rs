//! Authentication flows per plugin. Expected scramble responses come from the tests' own
//! implementation (`common::native`, `common::sha2_scramble`) whose known answers are checked
//! here against vectors computed independently with Python's `hashlib`.

mod common;

use std::time::Duration;

use common::*;
use rsh_base::{AuthDecision, CapturedSecret};
use rsh_proto_mysql::{
    AnomalyKind, EndReason, MyEvent, MyEventKind, PasswordPath, Plugin, RsaPadding,
};

struct Cred {
    mechanism: String,
    secret: CapturedSecret,
    decision: AuthDecision,
    verified: Option<bool>,
    path: Option<PasswordPath>,
    /// Mechanism, secret and verdict of what was sent before a plugin switch.
    initial: Option<(String, CapturedSecret, Option<bool>)>,
}

fn creds(ev: &[MyEvent]) -> Vec<Cred> {
    ev.iter()
        .filter_map(|e| match &e.kind {
            MyEventKind::Credential {
                credential,
                decision,
                verified,
                path,
                initial,
            } => Some(Cred {
                mechanism: credential.mechanism.clone(),
                secret: credential.secret.clone(),
                decision: decision.clone(),
                verified: *verified,
                path: *path,
                initial: initial.as_ref().map(|i| {
                    (
                        i.credential.mechanism.clone(),
                        i.credential.secret.clone(),
                        i.verified,
                    )
                }),
            }),
            _ => None,
        })
        .collect()
}

fn accepted(c: &Cred) -> bool {
    matches!(c.decision, AuthDecision::Accept { .. })
}

#[test]
fn test_client_known_answers() {
    // hashlib: scramble "abcdefghijklmnopqrst", password "secret".
    let s = b"abcdefghijklmnopqrst";
    assert_eq!(
        hex::encode(native("secret", s)),
        "8817c50fa779daef010ee7577825b0847df9842e"
    );
    assert_eq!(
        hex::encode(sha2_scramble("secret", s)),
        "c76e2898612a4cf042c77fa8c4702c4c64c0c2c557c53c4d75595aaa6abae809"
    );
}

#[tokio::test]
async fn caching_sha2_fast_auth_for_verified_honey_account() {
    let mut h = start(Opts::new(alpha()));
    let mut raw = Raw::new(&mut h.client);
    let (_, g) = raw.read().await.unwrap();
    let g = parse_greeting(&g);
    let hello = Hello {
        caps: cap::BASE,
        user: "admin",
        auth: sha2_scramble("s3cret", &g.scramble),
        db: None,
        plugin: Some("caching_sha2_password"),
        attrs: vec![],
    };
    raw.write(&handshake_response(&hello)).await;
    assert_eq!(raw.read().await.unwrap(), (2, vec![0x01, 0x03]));
    let (seq, ok) = raw.read().await.unwrap();
    assert_eq!(seq, 3);
    assert_eq!(ok[0], 0);
    let (s, ev) = finish(h).await;
    assert_eq!(s.authenticated_as.as_deref(), Some("admin"));
    let c = creds(&ev);
    assert_eq!(c.len(), 1);
    assert!(accepted(&c[0]));
    assert_eq!(c[0].verified, Some(true));
    match &c[0].secret {
        CapturedSecret::ChallengeResponse {
            scheme,
            challenge,
            crackable,
            ..
        } => {
            assert_eq!(scheme, "caching_sha2_password");
            assert_eq!(challenge, &g.scramble);
            assert_eq!(crackable, &None);
        }
        other => panic!("{other:?}"),
    }
}

/// Without TLS and without leave to ask for the public key, a client ends the login when it is
/// asked for the password: its scramble response is recorded all the same, once.
#[tokio::test]
async fn caching_sha2_client_that_leaves_at_full_auth_is_captured() {
    for asks_for_key in [false, true] {
        let mut h = start(Opts::new(alpha()));
        let mut raw = Raw::new(&mut h.client);
        let g = parse_greeting(&raw.read_payload().await);
        let auth = sha2_scramble("guess", &g.scramble);
        raw.write(&handshake_response(&Hello {
            caps: cap::BASE,
            user: "admin",
            auth: auth.clone(),
            db: Some("shop"),
            plugin: Some("caching_sha2_password"),
            attrs: vec![],
        }))
        .await;
        assert_eq!(raw.read_payload().await, [1, 4], "asked for the password");
        if asks_for_key {
            raw.write(&[2]).await;
            assert_eq!(raw.read_payload().await.first(), Some(&1), "public key");
        }
        let (_, ev) = finish(h).await;
        let creds = creds(&ev);
        assert_eq!(creds.len(), 1, "asks_for_key {asks_for_key}");
        assert!(!accepted(&creds[0]));
        assert_eq!(creds[0].verified, Some(false));
        match &creds[0].secret {
            CapturedSecret::ChallengeResponse {
                challenge,
                response,
                ..
            } => assert_eq!((challenge, response), (&g.scramble, &auth)),
            other => panic!("{other:?}"),
        }
    }
}

#[tokio::test]
async fn caching_sha2_wrong_password_goes_full_auth_and_captures_clear_text_over_rsa() {
    let persona = alpha();
    let pem = persona.auth.key_pair.clone().unwrap().public_key_pem;
    let mut h = start(Opts::new(persona));
    let mut raw = Raw::new(&mut h.client);
    let (_, g) = raw.read().await.unwrap();
    let g = parse_greeting(&g);
    let hello = Hello {
        caps: cap::BASE,
        user: "admin",
        auth: sha2_scramble("guess1", &g.scramble),
        db: None,
        plugin: Some("caching_sha2_password"),
        attrs: vec![],
    };
    raw.write(&handshake_response(&hello)).await;
    assert_eq!(raw.read_payload().await, vec![0x01, 0x04]);
    raw.write(&[0x02]).await;
    let key = raw.read_payload().await;
    assert_eq!(key[0], 0x01);
    assert_eq!(
        &key[1..],
        pem.as_bytes(),
        "the persona public key, verbatim"
    );
    raw.write(&rsa_encrypt(&pem, "guess1", &g.scramble, true))
        .await;
    let e = parse_err(&raw.read_payload().await);
    assert_eq!(
        e.err_message(),
        "Illustrative refusal for 'admin'@'203.0.113.57' (password supplied: YES)"
    );
    raw.until_close(Duration::from_secs(5)).await;
    let (s, ev) = finish(h).await;
    assert_eq!(s.end_reason, EndReason::AuthFailed);
    let c = creds(&ev);
    assert_eq!(c.len(), 1);
    assert_eq!(
        c[0].secret,
        CapturedSecret::Plaintext {
            password: "guess1".into()
        }
    );
    assert_eq!(
        c[0].path,
        Some(PasswordPath::Rsa {
            padding: RsaPadding::OaepSha1
        })
    );
    assert_eq!(c[0].verified, Some(false));
    assert!(!accepted(&c[0]));
    assert!(ev.iter().any(|e| matches!(
        &e.kind,
        MyEventKind::PublicKeyRequest {
            plugin: Plugin::CachingSha2,
            sent: true
        }
    )));
}

#[tokio::test]
async fn caching_sha2_full_auth_accepts_pkcs1_v15_and_new_switch_scramble() {
    // Beta: native by default, `modern` needs caching_sha2 (switch with a fresh scramble) and
    // fast authentication is never used.
    let persona = beta();
    let pem = persona.auth.key_pair.clone().unwrap().public_key_pem;
    let mut h = start(Opts::new(persona));
    let mut raw = Raw::new(&mut h.client);
    let (_, g) = raw.read().await.unwrap();
    let g = parse_greeting(&g);
    let hello = Hello {
        caps: cap::BASE,
        user: "modern",
        auth: native("m0dern", &g.scramble),
        db: Some("inventory"),
        plugin: Some("mysql_native_password"),
        attrs: vec![],
    };
    raw.write(&handshake_response(&hello)).await;
    let sw = raw.read_payload().await;
    assert_eq!(sw[0], 0xfe);
    let name_end = 1 + sw[1..].iter().position(|&b| b == 0).unwrap();
    assert_eq!(&sw[1..name_end], b"caching_sha2_password");
    let new_scramble = sw[name_end + 1..sw.len() - 1].to_vec();
    assert_eq!(new_scramble.len(), 20);
    assert_ne!(
        new_scramble, g.scramble,
        "beta switches with a new scramble"
    );
    raw.write(&sha2_scramble("m0dern", &new_scramble)).await;
    assert_eq!(
        raw.read_payload().await,
        vec![0x01, 0x04],
        "fast auth never"
    );
    raw.write(&[0x02]).await;
    let key = raw.read_payload().await;
    assert_eq!(&key[1..], pem.as_bytes());
    raw.write(&rsa_encrypt(&pem, "m0dern", &new_scramble, false))
        .await;
    let ok = raw.read_payload().await;
    assert_eq!(ok[0], 0, "{ok:?}");
    let (s, ev) = finish(h).await;
    assert_eq!(s.authenticated_as.as_deref(), Some("modern"));
    let c = creds(&ev);
    // One login is one credential event; the native response for the greeting scramble is
    // carried on it.
    assert_eq!(c.len(), 1);
    assert_eq!(
        c[0].secret,
        CapturedSecret::Plaintext {
            password: "m0dern".into()
        }
    );
    assert_eq!(
        c[0].path,
        Some(PasswordPath::Rsa {
            padding: RsaPadding::Pkcs1V15
        })
    );
    assert!(accepted(&c[0]));
    let (mechanism, secret, verified) = c[0].initial.as_ref().unwrap();
    assert_eq!(mechanism, "mysql_native_password");
    assert_eq!(*verified, Some(true));
    assert!(matches!(secret, CapturedSecret::ChallengeResponse { .. }));
}

#[tokio::test]
async fn native_switch_with_same_scramble_and_crackable_capture() {
    let mut h = start(Opts::new(alpha()));
    let mut raw = Raw::new(&mut h.client);
    let (_, g) = raw.read().await.unwrap();
    let g = parse_greeting(&g);
    let hello = Hello {
        caps: cap::BASE,
        user: "legacy",
        auth: sha2_scramble("oldpass", &g.scramble),
        db: None,
        plugin: Some("caching_sha2_password"),
        attrs: vec![],
    };
    raw.write(&handshake_response(&hello)).await;
    let (seq, sw) = raw.read().await.unwrap();
    assert_eq!(seq, 2);
    let mut want = vec![0xfe];
    want.extend_from_slice(b"mysql_native_password\0");
    want.extend_from_slice(&g.scramble);
    want.push(0);
    assert_eq!(sw, want);
    let resp = native("oldpass", &g.scramble);
    raw.write(&resp).await;
    let (seq, ok) = raw.read().await.unwrap();
    assert_eq!((seq, ok[0]), (4, 0));
    let (_, ev) = finish(h).await;
    let c = creds(&ev);
    assert_eq!(c.len(), 1);
    assert!(accepted(&c[0]));
    assert_eq!(c[0].verified, Some(true));
    assert_eq!(
        c[0].initial.as_ref().map(|i| i.0.as_str()),
        Some("caching_sha2_password")
    );
    let want = format!(
        "$mysqlna${}*{}",
        hex::encode(&g.scramble),
        hex::encode(&resp)
    );
    match &c[0].secret {
        CapturedSecret::ChallengeResponse { crackable, .. } => {
            assert_eq!(crackable.as_deref(), Some(want.as_str()));
        }
        other => panic!("{other:?}"),
    }
    assert!(ev.iter().any(|e| matches!(
        &e.kind,
        MyEventKind::AuthPlugin {
            plugin: Plugin::Native,
            rule: Some(1),
            switched: true,
            ..
        }
    )));
}

#[tokio::test]
async fn native_wrong_password_is_rejected_with_persona_text() {
    let mut h = start(Opts::new(beta()));
    let mut raw = Raw::new(&mut h.client);
    let (_, last) = login(&mut raw, cap::BASE, "legacy", "nope", None).await;
    assert_eq!(
        parse_err(&last),
        Reply::Err {
            code: 9045,
            state: "28000".into(),
            message: "Beta denies legacy from 203.0.113.57 (using password: YES)".into()
        }
    );
    let (s, ev) = finish(h).await;
    assert_eq!(s.end_reason, EndReason::AuthFailed);
    let c = creds(&ev);
    assert_eq!(c[0].verified, Some(false));
    assert!(!accepted(&c[0]));
}

#[tokio::test]
async fn unknown_user_challenge_response_is_captured_and_rejected() {
    let mut h = start(Opts::new(beta()));
    let mut raw = Raw::new(&mut h.client);
    let (_, last) = login(&mut raw, cap::BASE, "root", "toor", None).await;
    assert_eq!(last[0], 0xff);
    let (_, ev) = finish(h).await;
    let c = creds(&ev);
    assert_eq!(c.len(), 1);
    assert_eq!(c[0].verified, None);
    assert!(!accepted(&c[0]));
    assert!(matches!(
        &c[0].secret,
        CapturedSecret::ChallengeResponse { crackable: Some(s), .. } if s.starts_with("$mysqlna$")
    ));
}

#[tokio::test]
async fn sha256_password_over_rsa_key_request() {
    let persona = alpha();
    let pem = persona.auth.key_pair.clone().unwrap().public_key_pem;
    let mut h = start(Opts::new(persona));
    let mut raw = Raw::new(&mut h.client);
    let (_, g) = raw.read().await.unwrap();
    let g = parse_greeting(&g);
    let hello = Hello {
        caps: cap::BASE,
        user: "shauser",
        auth: sha2_scramble("sha-pw", &g.scramble),
        db: None,
        plugin: Some("caching_sha2_password"),
        attrs: vec![],
    };
    raw.write(&handshake_response(&hello)).await;
    let sw = raw.read_payload().await;
    assert!(sw.starts_with(b"\xfesha256_password\0"));
    raw.write(&[0x01]).await;
    let key = raw.read_payload().await;
    assert_eq!(&key[1..], pem.as_bytes());
    raw.write(&rsa_encrypt(&pem, "sha-pw", &g.scramble, true))
        .await;
    assert_eq!(raw.read_payload().await[0], 0);
    let (_, ev) = finish(h).await;
    let c = creds(&ev);
    let last = c.last().unwrap();
    assert_eq!(last.mechanism, "sha256_password");
    assert_eq!(
        last.secret,
        CapturedSecret::Plaintext {
            password: "sha-pw".into()
        }
    );
    assert!(accepted(last));
}

#[tokio::test]
async fn clear_password_switch_has_no_scramble() {
    let mut h = start(Opts::new(alpha()));
    let mut raw = Raw::new(&mut h.client);
    let (_, g) = raw.read().await.unwrap();
    let g = parse_greeting(&g);
    let hello = Hello {
        caps: cap::BASE,
        user: "clearuser",
        auth: Vec::new(),
        db: None,
        plugin: Some("caching_sha2_password"),
        attrs: vec![],
    };
    raw.write(&handshake_response(&hello)).await;
    assert_eq!(
        raw.read_payload().await,
        b"\xfemysql_clear_password\0".to_vec()
    );
    raw.write(b"clearpw\0").await;
    assert_eq!(raw.read_payload().await[0], 0);
    let (_, ev) = finish(h).await;
    let c = creds(&ev);
    assert_eq!(c.len(), 1, "empty initial data is not a credential");
    assert_eq!(c[0].path, Some(PasswordPath::Plain));
    assert!(accepted(&c[0]));
    let _ = g;
}

#[tokio::test]
async fn empty_password_account() {
    let mut h = start(Opts::new(alpha()));
    let mut raw = Raw::new(&mut h.client);
    let (_, last) = login(&mut raw, cap::BASE, "nopw", "", None).await;
    assert_eq!(last[0], 0);
    let (s, ev) = finish(h).await;
    assert_eq!(s.authenticated_as.as_deref(), Some("nopw"));
    assert_eq!(
        creds(&ev)[0].secret,
        CapturedSecret::Plaintext {
            password: String::new()
        }
    );
}

/// A client that sends a response for another plugin and leaves when asked to switch: what
/// it sent is the attempt's only event.
#[tokio::test]
async fn a_client_that_leaves_at_the_switch_is_captured_once() {
    let mut h = start(Opts::new(alpha()));
    let mut raw = Raw::new(&mut h.client);
    let (_, g) = raw.read().await.unwrap();
    let g = parse_greeting(&g);
    let hello = Hello {
        caps: cap::BASE,
        user: "legacy",
        auth: sha2_scramble("oldpass", &g.scramble),
        db: None,
        plugin: Some("caching_sha2_password"),
        attrs: vec![],
    };
    raw.write(&handshake_response(&hello)).await;
    assert_eq!(raw.read_payload().await[0], 0xfe, "asked to switch");
    let (_, ev) = finish(h).await;
    let c = creds(&ev);
    assert_eq!(c.len(), 1);
    assert_eq!(c[0].mechanism, "caching_sha2_password");
    assert!(!accepted(&c[0]));
    assert!(c[0].initial.is_none());
}

/// A clear-text password sent for another plugin is cut from later records, as the one
/// that judges the attempt is.
#[tokio::test]
async fn a_password_sent_before_the_switch_is_on_the_one_event() {
    let mut h = start(Opts::new(alpha()));
    let mut raw = Raw::new(&mut h.client);
    let (_, g) = raw.read().await.unwrap();
    let _ = parse_greeting(&g);
    let hello = Hello {
        caps: cap::BASE,
        user: "legacy",
        auth: b"not-the-password\0".to_vec(),
        db: None,
        plugin: Some("mysql_clear_password"),
        attrs: vec![],
    };
    raw.write(&handshake_response(&hello)).await;
    let sw = raw.read_payload().await;
    assert_eq!(sw[0], 0xfe);
    raw.write(&[0u8; 20]).await;
    let last = raw.read_payload().await;
    assert_eq!(last[0], 0xff);
    let (_, ev) = finish(h).await;
    let c = creds(&ev);
    assert_eq!(c.len(), 1, "one login is one attempt");
    assert_eq!(c[0].mechanism, "mysql_native_password");
    assert_eq!(
        c[0].initial.as_ref().map(|i| (i.0.as_str(), &i.1)),
        Some((
            "mysql_clear_password",
            &CapturedSecret::Plaintext {
                password: "not-the-password".into()
            }
        ))
    );
}

#[tokio::test]
async fn reject_rule_captures_initial_material() {
    let mut h = start(Opts::new(alpha()));
    let mut raw = Raw::new(&mut h.client);
    let (_, last) = login(&mut raw, cap::BASE, "plainonly", "pw", None).await;
    assert_eq!(
        parse_err(&last).err_message(),
        "Illustrative: plain connections are refused for 'plainonly'"
    );
    let (_, ev) = finish(h).await;
    let c = creds(&ev);
    assert_eq!(c.len(), 1);
    assert_eq!(c[0].mechanism, "caching_sha2_password");
}

#[tokio::test]
async fn client_without_plugin_auth_cannot_be_downgraded() {
    let mut h = start(Opts::new(alpha()));
    let mut raw = Raw::new(&mut h.client);
    let (_, g) = raw.read().await.unwrap();
    let g = parse_greeting(&g);
    let hello = Hello {
        caps: cap::BASE & !cap::PLUGIN_AUTH,
        user: "admin",
        auth: native("s3cret", &g.scramble),
        db: None,
        plugin: None,
        attrs: vec![],
    };
    raw.write(&handshake_response(&hello)).await;
    assert_eq!(raw.read_payload().await[0], 0xff);
    let (s, ev) = finish(h).await;
    assert_eq!(s.end_reason, EndReason::AuthFailed);
    let c = creds(&ev);
    assert_eq!(c[0].mechanism, "mysql_native_password");
    assert_eq!(
        c[0].verified,
        Some(true),
        "material kept even though refused"
    );
}

#[tokio::test]
async fn clear_text_outside_tls_for_sha2_plugin_is_never_accepted() {
    let mut h = start(Opts::new(alpha()));
    let mut raw = Raw::new(&mut h.client);
    let (_, g) = raw.read().await.unwrap();
    let g = parse_greeting(&g);
    let hello = Hello {
        caps: cap::BASE,
        user: "admin",
        auth: sha2_scramble("wrong", &g.scramble),
        db: None,
        plugin: Some("caching_sha2_password"),
        attrs: vec![],
    };
    raw.write(&handshake_response(&hello)).await;
    assert_eq!(raw.read_payload().await, vec![0x01, 0x04]);
    raw.write(b"s3cret\0").await;
    assert_eq!(raw.read_payload().await[0], 0xff);
    let (_, ev) = finish(h).await;
    let c = creds(&ev);
    assert_eq!(c[0].path, Some(PasswordPath::Plain));
    assert_eq!(c[0].verified, Some(true));
    assert!(!accepted(&c[0]), "weaker than the persona's plugin");
}

#[tokio::test]
async fn missing_key_pair_uses_persona_error() {
    let mut p = alpha();
    p.auth.key_pair = None;
    let mut h = start(Opts::new(p));
    let mut raw = Raw::new(&mut h.client);
    let (_, g) = raw.read().await.unwrap();
    let g = parse_greeting(&g);
    let hello = Hello {
        caps: cap::BASE,
        user: "admin",
        auth: sha2_scramble("x", &g.scramble),
        db: None,
        plugin: Some("caching_sha2_password"),
        attrs: vec![],
    };
    raw.write(&handshake_response(&hello)).await;
    assert_eq!(raw.read_payload().await, vec![0x01, 0x04]);
    raw.write(&[0x02]).await;
    assert_eq!(
        parse_err(&raw.read_payload().await).err_message(),
        "Illustrative: no key for password exchange"
    );
    let (s, ev) = finish(h).await;
    assert_eq!(
        s.end_reason,
        EndReason::FatalError {
            error: "public_key_unavailable".into()
        }
    );
    assert!(
        ev.iter()
            .any(|e| matches!(&e.kind, MyEventKind::PublicKeyRequest { sent: false, .. }))
    );
}

#[tokio::test]
async fn auth_round_limit() {
    let mut p = alpha();
    p.limits.max_auth_rounds = 1;
    let mut h = start(Opts::new(p));
    let mut raw = Raw::new(&mut h.client);
    let (_, g) = raw.read().await.unwrap();
    let g = parse_greeting(&g);
    let hello = Hello {
        caps: cap::BASE,
        user: "admin",
        auth: sha2_scramble("x", &g.scramble),
        db: None,
        plugin: Some("caching_sha2_password"),
        attrs: vec![],
    };
    raw.write(&handshake_response(&hello)).await;
    raw.read_payload().await;
    raw.write(&[0x02]).await;
    assert_eq!(raw.read_payload().await[0], 0x01, "the key");
    // The next read would be a second round: refused at once.
    assert_eq!(raw.read_payload().await[0], 0xff);
    let (_, ev) = finish(h).await;
    assert!(ev.iter().any(|e| matches!(
        &e.kind,
        MyEventKind::Anomaly {
            kind: AnomalyKind::TooManyAuthRounds
        }
    )));
}

#[tokio::test]
async fn undecryptable_rsa_is_an_anomaly() {
    let mut h = start(Opts::new(alpha()));
    let mut raw = Raw::new(&mut h.client);
    let (_, g) = raw.read().await.unwrap();
    let g = parse_greeting(&g);
    let hello = Hello {
        caps: cap::BASE,
        user: "admin",
        auth: sha2_scramble("x", &g.scramble),
        db: None,
        plugin: Some("caching_sha2_password"),
        attrs: vec![],
    };
    raw.write(&handshake_response(&hello)).await;
    raw.read_payload().await;
    raw.write(&[0x02]).await;
    raw.read_payload().await;
    raw.write(&[0x42u8; 128]).await;
    assert_eq!(raw.read_payload().await[0], 0xff);
    let (_, ev) = finish(h).await;
    assert!(ev.iter().any(|e| matches!(
        &e.kind,
        MyEventKind::Anomaly {
            kind: AnomalyKind::RsaDecryptFailed { length: 128 }
        }
    )));
    // The scramble response is still recorded.
    let c = creds(&ev);
    assert_eq!(c.len(), 1);
    assert!(matches!(
        c[0].secret,
        CapturedSecret::ChallengeResponse { .. }
    ));
}
