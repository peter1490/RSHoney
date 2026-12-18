//! Bind: the outcome table for every account state, name forms, SASL multi-leg exchanges,
//! PLAIN, refused mechanisms, vendor choices, security rules, and byte-exact answers of two
//! differing personas.

mod common;

use common::*;
use rsh_base::{AuthDecision, CapturedSecret, TlsSummary};
use rsh_proto_ldap::msg::{BindAuth, BindRequest, LdapResult};
use rsh_proto_ldap::{EndReason, LdapEvent, Octets, Outcome, ProtocolOp};

fn msg(r: &LdapResult) -> String {
    String::from_utf8_lossy(&r.message).into_owned()
}

#[tokio::test]
async fn alpha_bind_outcome_table() {
    let s = Setup::new("alpha");
    let (mut c, task) = s.start();
    let p = |n: &str| format!("uid={n},ou=people,dc=corp,dc=example");
    // (name, password, code, message prefix, outcome)
    let table: Vec<(String, &str, i64, &str, Outcome)> = vec![
        (p("alice"), "Alice-Pass-1", 0, "", Outcome::BindSuccess),
        (
            p("alice"),
            "nope",
            49,
            "alpha-err 0x32",
            Outcome::BindWrongPassword,
        ),
        (
            p("nobody"),
            "x",
            49,
            "alpha-err 0x31",
            Outcome::BindNoSuchUser,
        ),
        (
            p("bob"),
            "Bob-Pass-1",
            49,
            "alpha-err 0x33",
            Outcome::BindAccountDisabled,
        ),
        (
            p("bob"),
            "wrong",
            49,
            "alpha-err 0x32",
            Outcome::BindWrongPassword,
        ),
        (
            p("carol"),
            "wrong",
            49,
            "alpha-err 0x36",
            Outcome::BindLockedOut,
        ),
        (
            p("carol"),
            "Carol-Pass-1",
            49,
            "alpha-err 0x36",
            Outcome::BindLockedOut,
        ),
        (
            p("dave"),
            "Dave-Pass-1",
            49,
            "alpha-err 0x34",
            Outcome::BindAccountExpired,
        ),
        (
            p("erin"),
            "Erin-Pass-1",
            49,
            "alpha-err 0x35",
            Outcome::BindPasswordExpired,
        ),
        (
            p("frank"),
            "Frank-Pass-1",
            49,
            "alpha-err 0x37",
            Outcome::BindMustChangePassword,
        ),
        (
            p("grace"),
            "Grace-Pass-1",
            49,
            "alpha-err 0x38",
            Outcome::BindRestricted,
        ),
        (
            "CORP\\alice".into(),
            "Alice-Pass-1",
            0,
            "",
            Outcome::BindSuccess,
        ),
        (
            "alice@corp.example".into(),
            "Alice-Pass-1",
            0,
            "",
            Outcome::BindSuccess,
        ),
        ("alice".into(), "Alice-Pass-1", 0, "", Outcome::BindSuccess),
        (
            "OTHER\\nobody".into(),
            "x",
            49,
            "alpha-err 0x31",
            Outcome::BindNoSuchUser,
        ),
        (
            "uid=alice,=broken".into(),
            "x",
            34,
            "alpha: invalid bind name",
            Outcome::BindInvalidDn,
        ),
        (String::new(), "", 0, "", Outcome::BindSuccess),
        (
            p("alice"),
            "",
            53,
            "alpha: unauthenticated",
            Outcome::BindUnauthenticatedRefused,
        ),
    ];
    for (name, pw, code, text, _) in &table {
        let r = c.bind(name, pw).await;
        assert_eq!(r.code, *code, "{name}/{pw}: {}", msg(&r));
        assert!(msg(&r).starts_with(text), "{name}: {:?}", msg(&r));
    }
    // The diagnostic template expands the bind name.
    let r = c.bind(&p("nobody"), "x").await;
    assert_eq!(
        msg(&r),
        "alpha-err 0x31: no account uid=nobody,ou=people,dc=corp,dc=example"
    );
    // Version 2 is refused, and its credential still captured.
    let r = c
        .request(
            ProtocolOp::BindRequest(BindRequest {
                version: 2,
                name: Octets::from(ALICE),
                auth: BindAuth::Simple(Octets::from("v2-secret")),
            }),
            None,
        )
        .await;
    assert!(matches!(&r[0].op, ProtocolOp::BindResponse { result, .. } if result.code == 2));
    drop(c);
    let summary = task.await.unwrap();
    assert_eq!(summary.end, EndReason::ClientClosed);
    let binds = s.recorder.binds();
    assert_eq!(binds.len(), table.len() + 2);
    for (b, (name, pw, code, _, outcome)) in binds.iter().zip(&table) {
        assert_eq!(&b.outcome, outcome, "{name}");
        assert_eq!(b.result_code, *code);
        let cred = b.credential.as_ref().expect("credential captured");
        assert_eq!(cred.mechanism, "simple-bind");
        if pw.is_empty() {
            assert_eq!(cred.secret, CapturedSecret::None);
        } else {
            assert_eq!(
                cred.secret,
                CapturedSecret::Plaintext {
                    password: (*pw).to_owned()
                }
            );
        }
    }
    // The down-level name is split into user and domain.
    let dl = &binds[11];
    let cred = dl.credential.as_ref().unwrap();
    assert_eq!(cred.username.as_deref(), Some("alice"));
    assert_eq!(cred.domain.as_deref(), Some("CORP"));
    assert_eq!(dl.entry_dn.as_deref(), Some(ALICE));
    assert!(matches!(dl.decision, Some(AuthDecision::Accept { .. })));
    let v2 = binds.last().unwrap();
    assert_eq!(v2.outcome, Outcome::BindVersionUnsupported);
    assert_eq!(
        v2.credential.as_ref().unwrap().secret,
        CapturedSecret::Plaintext {
            password: "v2-secret".into()
        }
    );
    assert_eq!(summary.binds as usize, table.len() + 2);
}

#[tokio::test]
async fn beta_refuses_clear_simple_binds_and_hides_user_existence() {
    // In clear: the security rule answers before the password is checked.
    let s = Setup::new("beta");
    let (mut c, task) = s.start();
    let r = c.bind(ALICE, "Alice-Pass-1").await;
    assert_eq!((r.code, msg(&r).as_str()), (13, "BETA[0013] use TLS"));
    // Anonymous and unauthenticated binds are allowed by beta.
    assert_eq!(c.bind("", "").await.code, 0);
    assert_eq!(c.bind(ALICE, "").await.code, 0);
    drop(c);
    task.await.unwrap();
    let b = s.recorder.binds();
    assert_eq!(b[0].outcome, Outcome::ConfidentialityRequired);
    assert!(b[0].credential.is_some(), "captured even when refused");

    // Over an already-protected transport (LDAPS), the table applies.
    let mut s = Setup::new("beta");
    s.conn.tls = Some(TlsSummary {
        version: "TLSv1_3".into(),
        cipher_suite: "TLS13_AES_128_GCM_SHA256".into(),
        sni: None,
        alpn: None,
    });
    let (mut c, task) = s.start();
    let wrong = c.bind(ALICE, "nope").await;
    let none = c.bind("uid=nobody,ou=people,dc=corp,dc=example", "x").await;
    assert_eq!((wrong.code, msg(&wrong)), (none.code, msg(&none)));
    assert_eq!(msg(&wrong), "BETA[0049] invalid credentials");
    // Beta reveals the disabled state even without the password.
    let r = c
        .bind("uid=bob,ou=people,dc=corp,dc=example", "wrong")
        .await;
    assert_eq!(
        (r.code, msg(&r).as_str()),
        (53, "BETA[0053] account inactive")
    );
    // Locked only shows with the right password.
    let r = c
        .bind("uid=carol,ou=people,dc=corp,dc=example", "wrong")
        .await;
    assert_eq!(r.code, 49);
    let r = c
        .bind("uid=carol,ou=people,dc=corp,dc=example", "Carol-Pass-1")
        .await;
    assert_eq!(
        (r.code, msg(&r).as_str()),
        (19, "BETA[0019] too many failures")
    );
    assert_eq!(c.bind("carol", "Carol-Pass-1").await.code, 19);
    drop(c);
    task.await.unwrap();
}

#[tokio::test]
async fn byte_exact_bind_responses_differ_by_persona() {
    let name = "uid=nobody,ou=people,dc=corp,dc=example";
    // alpha: minimal lengths everywhere.
    let s = Setup::new("alpha");
    let (mut c, _t) = s.start();
    c.send(simple_bind(name, "x"), None).await;
    let got = c.recv_raw().await.unwrap();
    let text = format!("alpha-err 0x31: no account {name}");
    let body = cat(&[
        &tlv(0x0a, &[49]),
        &tlv(0x04, b""),
        &tlv(0x04, text.as_bytes()),
    ]);
    let want = tlv(0x30, &cat(&[&tlv(0x02, &[1]), &tlv(0x61, &body)]));
    assert_eq!(got, want);

    // beta (over TLS so the table applies): four-octet lengths on the envelope and the
    // protocolOp, minimal inside; same text for a wrong password and an unknown user.
    let mut s = Setup::new("beta");
    s.conn.tls = Some(TlsSummary {
        version: "TLSv1_3".into(),
        cipher_suite: "x".into(),
        sni: None,
        alpn: None,
    });
    let (mut c, _t) = s.start();
    c.send(simple_bind(name, "x"), None).await;
    let got = c.recv_raw().await.unwrap();
    let body = cat(&[
        &tlv(0x0a, &[49]),
        &tlv(0x04, b""),
        &tlv(0x04, b"BETA[0049] invalid credentials"),
    ]);
    let want = tlv4(0x30, &cat(&[&tlv(0x02, &[1]), &tlv4(0x61, &body)]));
    assert_eq!(got, want);
}

#[tokio::test]
async fn sasl_exchange_multi_leg_success_and_failures() {
    let s = Setup::new("alpha");
    let (mut c, task) = s.start();
    // Leg 1: negotiate → in progress with the challenge in serverSaslCreds.
    let r = c
        .request(sasl_bind("GSS-SPNEGO", Some(b"NEGOTIATE")), None)
        .await;
    match &r[0].op {
        ProtocolOp::BindResponse {
            result,
            server_sasl_creds,
        } => {
            assert_eq!(result.code, 14);
            assert_eq!(server_sasl_creds.as_deref(), Some(&b"SRV-CHALLENGE"[..]));
        }
        o => panic!("{o:?}"),
    }
    // Leg 2: good response → success with the final token, bound as CORP\alice.
    let r = c
        .request(sasl_bind("GSS-SPNEGO", Some(b"GOOD")), None)
        .await;
    match &r[0].op {
        ProtocolOp::BindResponse {
            result,
            server_sasl_creds,
        } => {
            assert_eq!(result.code, 0);
            assert_eq!(server_sasl_creds.as_deref(), Some(&b"SRV-FINAL"[..]));
        }
        o => panic!("{o:?}"),
    }
    // Who am I reflects the bound identity's entry.
    let r = c
        .request(
            ProtocolOp::ExtendedRequest {
                name: Octets::from(WHOAMI_OID),
                value: None,
            },
            None,
        )
        .await;
    match &r[0].op {
        ProtocolOp::ExtendedResponse { result, value, .. } => {
            assert_eq!(result.code, 0);
            assert_eq!(value.as_deref(), Some(format!("dn:{ALICE}").as_bytes()));
        }
        o => panic!("{o:?}"),
    }
    // A rejected exchange: wrong password table entry.
    c.request(sasl_bind("X-ILLUSTRATIVE-NTLM", Some(b"N")), None)
        .await;
    let r = c
        .request(sasl_bind("X-ILLUSTRATIVE-NTLM", Some(b"WRONG")), None)
        .await;
    assert!(matches!(&r[0].op, ProtocolOp::BindResponse { result, .. }
        if result.code == 49 && result.message.starts_with(b"alpha-err 0x32")));
    // A malformed token.
    c.request(sasl_bind("X-ILLUSTRATIVE-NTLM", Some(b"N")), None)
        .await;
    let r = c
        .request(sasl_bind("X-ILLUSTRATIVE-NTLM", Some(b"BAD")), None)
        .await;
    assert!(matches!(&r[0].op, ProtocolOp::BindResponse { result, .. }
        if result.code == 49 && &result.message[..] == b"alpha: token exchange failed"));
    // Too many legs: the exchange keeps asking for more until max_legs (4) is exceeded.
    let mut last = 0;
    for _ in 0..5 {
        let r = c
            .request(sasl_bind("X-ILLUSTRATIVE-NTLM", Some(b"MORE")), None)
            .await;
        if let ProtocolOp::BindResponse { result, .. } = &r[0].op {
            last = result.code;
        }
    }
    assert_eq!(last, 49);
    drop(c);
    let summary = task.await.unwrap();
    assert_eq!(summary.successful_binds, 1);
    let binds = s.recorder.binds();
    assert_eq!(binds[0].leg, 1);
    assert_eq!(binds[1].leg, 2);
    assert_eq!(binds[1].principal.as_deref(), Some("CORP\\alice"));
    assert!(matches!(
        binds[1].credential.as_ref().unwrap().secret,
        CapturedSecret::ChallengeResponse { .. }
    ));
    assert!(s.recorder.events().iter().any(|e| matches!(
        e,
        LdapEvent::Anomaly {
            kind: rsh_proto_ldap::AnomalyKind::AuthTokenMalformed,
            ..
        }
    )));
}

#[tokio::test]
async fn sasl_plain_refused_unknown_and_interrupted() {
    let s = Setup::new("alpha");
    let (mut c, task) = s.start();
    // PLAIN: authzid NUL authcid NUL password, decided like a simple bind.
    let r = c
        .request(sasl_bind("PLAIN", Some(b"\0alice\0Alice-Pass-1")), None)
        .await;
    assert!(
        matches!(&r[0].op, ProtocolOp::BindResponse { result, server_sasl_creds }
        if result.code == 0 && server_sasl_creds.is_none())
    );
    let r = c
        .request(sasl_bind("PLAIN", Some(b"\0alice\0bad")), None)
        .await;
    assert!(matches!(&r[0].op, ProtocolOp::BindResponse { result, .. } if result.code == 49));
    // A mechanism the persona refuses (credentials still captured).
    let r = c
        .request(sasl_bind("X-ILLUSTRATIVE-REFUSED", Some(b"opaque")), None)
        .await;
    assert!(matches!(&r[0].op, ProtocolOp::BindResponse { result, .. }
        if result.code == 7 && &result.message[..] == b"alpha: mechanism X-ILLUSTRATIVE-REFUSED not supported"));
    // An unknown mechanism.
    let r = c.request(sasl_bind("X-NOPE", Some(b"zz")), None).await;
    assert!(matches!(&r[0].op, ProtocolOp::BindResponse { result, .. } if result.code == 7));
    // A search in the middle of a multi-leg bind abandons the exchange.
    c.request(sasl_bind("GSS-SPNEGO", Some(b"N")), None).await;
    let out = c
        .search(search("", 0, "(objectClass=*)", &["1.1"]), None)
        .await;
    assert_eq!(out.code(), 0);
    let r = c
        .request(sasl_bind("GSS-SPNEGO", Some(b"GOOD")), None)
        .await;
    // The exchange restarted: this is leg 1 again.
    assert!(matches!(&r[0].op, ProtocolOp::BindResponse { result, .. } if result.code == 14));
    drop(c);
    task.await.unwrap();
    let binds = s.recorder.binds();
    let plain = binds[0].credential.as_ref().unwrap();
    assert_eq!(plain.mechanism, "sasl-plain");
    assert_eq!(plain.username.as_deref(), Some("alice"));
    let refused = binds[2].credential.as_ref().unwrap();
    assert!(
        matches!(&refused.secret, CapturedSecret::ChallengeResponse { response, .. } if response == b"opaque")
    );
    assert!(s.recorder.events().iter().any(|e| matches!(
        e,
        LdapEvent::Anomaly {
            kind: rsh_proto_ldap::AnomalyKind::BindInterrupted,
            ..
        }
    )));
}

#[tokio::test]
async fn vendor_authentication_choices() {
    let s = Setup::new("alpha");
    let (mut c, task) = s.start();
    let other = |tag: u32, content: &[u8]| {
        ProtocolOp::BindRequest(BindRequest {
            version: 3,
            name: Octets::from("CORP\\alice"),
            auth: BindAuth::Other {
                tag,
                constructed: false,
                content: Octets(content.to_vec()),
                raw: Octets::default(),
            },
        })
    };
    // Discovery: the package list in matchedDN.
    let r = c.request(other(9, b""), None).await;
    assert!(matches!(&r[0].op, ProtocolOp::BindResponse { result, .. }
        if result.code == 0 && &result.matched_dn[..] == b"X-PKG-A;X-PKG-B"));
    // Negotiate: challenge in matchedDN, then the response completes.
    let r = c.request(other(10, b"NEG"), None).await;
    assert!(matches!(&r[0].op, ProtocolOp::BindResponse { result, .. }
        if result.code == 0 && &result.matched_dn[..] == b"SRV-CHALLENGE"));
    let r = c.request(other(11, b"GOOD"), None).await;
    assert!(matches!(&r[0].op, ProtocolOp::BindResponse { result, .. } if result.code == 0));
    // An unlisted choice.
    let r = c.request(other(12, b"?"), None).await;
    assert!(matches!(&r[0].op, ProtocolOp::BindResponse { result, .. } if result.code == 7));
    drop(c);
    let summary = task.await.unwrap();
    assert_eq!(summary.successful_binds, 1);
    assert_eq!(summary.principal.as_deref(), Some("CORP\\alice"));
}

#[tokio::test]
async fn wrapped_traffic_after_layer_capable_bind_is_refused() {
    let s = Setup::new("alpha");
    let (mut c, task) = s.start();
    c.request(sasl_bind("GSS-SPNEGO", Some(b"N")), None).await;
    c.request(sasl_bind("GSS-SPNEGO", Some(b"GOOD")), None)
        .await;
    // A security-layer frame: 4-byte length then opaque bytes.
    c.send_raw(&[0, 0, 0, 4, 0xde, 0xad, 0xbe, 0xef]).await;
    assert!(c.drain().await.is_empty(), "persona closes silently");
    let summary = task.await.unwrap();
    assert_eq!(summary.end, EndReason::SaslLayer);
}
