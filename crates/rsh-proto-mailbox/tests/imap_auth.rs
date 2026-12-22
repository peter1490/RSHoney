//! IMAP LOGIN and AUTHENTICATE: every mechanism accepted and rejected, cancellation, bad
//! base64, unsupported mechanisms, the failure limit, and secret redaction.

mod common;

use std::sync::Arc;

use common::*;
use rsh_base::{AuthDecision, CapturedSecret, ConnInfo, Mechanism, TlsUpgrader};
use rsh_proto_mailbox::{EndReason, MailboxEventKind};

const A_OK: &str = "OK [CAPABILITY IMAP4rev1 SASL-IR ID ENABLE IDLE LITERAL+ NAMESPACE UNSELECT UIDPLUS MOVE CHILDREN SPECIAL-USE] Logged in\r\n";
const A_NO: &str = "NO [AUTHENTICATIONFAILED] Authentication failed.\r\n";

fn tls() -> Option<Arc<dyn TlsUpgrader>> {
    Some(Arc::new(PassThroughTls))
}

/// No command event may carry a secret, in any encoding.
fn assert_redacted(rig: &Rig, secrets: &[&str]) {
    let has = |hay: &[u8], needle: &[u8]| hay.windows(needle.len()).any(|w| w == needle);
    for k in rig.kinds() {
        if let MailboxEventKind::Command { raw, .. } = &k {
            for s in secrets {
                let shown = String::from_utf8_lossy(raw);
                assert!(
                    !has(raw, s.as_bytes()),
                    "secret {s:?} leaked into {shown:?}"
                );
                assert!(
                    !has(raw, b64(s.as_bytes()).as_bytes()),
                    "encoded secret leaked into {shown:?}"
                );
            }
        }
    }
}

fn authed(rig: &Rig) -> Vec<String> {
    credentials(rig)
        .into_iter()
        .filter_map(|(_, d)| match d {
            AuthDecision::Accept { principal } => Some(principal),
            AuthDecision::Reject => None,
        })
        .collect()
}

#[tokio::test(start_paused = true)]
async fn plain_with_and_without_initial_response() {
    let rig = Rig::new();
    let (mut c, done) = start_imap(imap_a(), &rig, tls(), ConnInfo::for_test());
    c.line().await;
    let ir = b64(b"\0alice\0wrong-pass");
    c.send(format!("a1 AUTHENTICATE PLAIN {ir}\r\n")).await;
    let t = tokio::time::Instant::now();
    c.expect(&format!("a1 {A_NO}")).await;
    assert!(
        t.elapsed() >= std::time::Duration::from_millis(1000),
        "persona delay applies"
    );
    c.send("a2 authenticate plain\r\n").await;
    c.expect("+ \r\n").await;
    c.send(format!("{}\r\n", b64(b"admin\0alice\0s3cret")))
        .await;
    c.expect(&format!("a2 {A_OK}")).await;
    c.send("a3 LOGOUT\r\n").await;
    c.until_tag("a3").await;
    let s = done.await.unwrap();
    assert_eq!(s.authenticated_as.as_deref(), Some("alice"));
    assert_eq!(s.credentials, 2);

    let creds = credentials(&rig);
    assert_eq!(creds.len(), 2);
    assert_eq!(creds[0].0.mechanism, "plain");
    assert_eq!(creds[0].0.username.as_deref(), Some("alice"));
    assert_eq!(
        creds[0].0.secret,
        CapturedSecret::Plaintext {
            password: "wrong-pass".into()
        }
    );
    assert_eq!(creds[0].1, AuthDecision::Reject);
    assert!(rig.kinds().iter().any(|k| matches!(k,
        MailboxEventKind::Credential { authzid: Some(z), decision: AuthDecision::Accept { .. }, .. } if z == "admin")));
    assert_redacted(&rig, &["s3cret", "wrong-pass"]);
}

#[tokio::test(start_paused = true)]
async fn plain_requires_sasl_ir_for_an_initial_response() {
    // Persona B before TLS: AUTH=PLAIN and SASL-IR are not offered.
    let rig = Rig::new();
    let (mut c, done) = start_imap(imap_b(), &rig, tls(), ConnInfo::for_test());
    c.line().await;
    c.send(format!(
        "b1 AUTHENTICATE PLAIN {}\r\n",
        b64(b"\0alice\0s3cret")
    ))
    .await;
    c.expect("b1 NO The specified authentication mechanism is not supported.\r\n")
        .await;
    c.send("b2 STARTTLS\r\n").await;
    c.expect("b2 OK Begin TLS negotiation now.\r\n").await;
    c.send(format!(
        "b3 AUTHENTICATE PLAIN {}\r\n",
        b64(b"\0alice\0s3cret")
    ))
    .await;
    c.expect(
        "* CAPABILITY IMAP4 IMAP4rev1 LITERAL- AUTH=PLAIN AUTH=NTLM SASL-IR UIDPLUS MOVE ID UNSELECT CHILDREN IDLE NAMESPACE\r\n\
         b3 OK AUTHENTICATE completed.\r\n",
    )
    .await;
    drop(c);
    assert_eq!(
        done.await.unwrap().authenticated_as.as_deref(),
        Some("alice")
    );
    let creds = credentials(&rig);
    assert_eq!(creds.len(), 2, "the refused attempt is recorded too");
    assert_eq!(
        creds[0].1,
        AuthDecision::Reject,
        "without asking the policy"
    );
}

#[tokio::test(start_paused = true)]
async fn login_mechanism_prompts_and_initial_response() {
    let rig = Rig::new();
    let (mut c, _done) = start_imap(imap_a(), &rig, tls(), ConnInfo::for_test());
    c.line().await;
    c.send("a1 AUTHENTICATE LOGIN\r\n").await;
    c.expect("+ VXNlcm5hbWU6\r\n").await;
    c.send(format!("{}\r\n", b64(b"bob"))).await;
    c.expect("+ UGFzc3dvcmQ6\r\n").await;
    c.send(format!("{}\r\n", b64(b"letmein"))).await;
    c.expect(&format!("a1 {A_NO}")).await;
    c.send(format!("a2 AUTHENTICATE LOGIN {}\r\n", b64(b"alice")))
        .await;
    c.expect("+ UGFzc3dvcmQ6\r\n").await;
    c.send(format!("{}\r\n", b64(b"s3cret"))).await;
    c.expect(&format!("a2 {A_OK}")).await;
    let creds = credentials(&rig);
    assert_eq!(creds[0].0.mechanism, "login");
    assert_eq!(creds[0].0.username.as_deref(), Some("bob"));
    assert_eq!(authed(&rig), vec!["alice".to_owned()]);
    assert_redacted(&rig, &["s3cret", "letmein"]);
}

#[tokio::test(start_paused = true)]
async fn cram_md5_verified_against_the_known_password() {
    for (pw, ok) in [("s3cret", true), ("guess", false)] {
        let rig = Rig::new();
        let (mut c, _done) = start_imap(imap_a(), &rig, tls(), ConnInfo::for_test());
        c.line().await;
        c.send("c1 AUTHENTICATE CRAM-MD5\r\n").await;
        let l = c.line().await;
        let challenge = unb64(l.strip_prefix("+ ").expect("continuation"));
        let text = String::from_utf8(challenge.clone()).unwrap();
        // `<{rand_digits:10}.{unix_time}@{hostname}>` from the persona.
        assert!(
            text.starts_with('<') && text.ends_with(".1772442000@mail.example.test>"),
            "{text}"
        );
        assert_eq!(
            text.len(),
            "<0123456789.1772442000@mail.example.test>".len()
        );

        use hmac::{Hmac, KeyInit, Mac};
        let mut mac = <Hmac<md5::Md5> as KeyInit>::new_from_slice(pw.as_bytes()).unwrap();
        mac.update(&challenge);
        let digest = hex::encode(mac.finalize().into_bytes());
        let resp = format!("alice {digest}");
        c.send(format!("{}\r\n", b64(resp.as_bytes()))).await;
        if ok {
            c.expect(&format!("c1 {A_OK}")).await;
        } else {
            // The policy accepts any challenge–response for a known user; the engine
            // verifies the digest itself and refuses.
            c.expect(&format!("c1 {A_NO}")).await;
        }
        let creds = credentials(&rig);
        assert_eq!(creds.len(), 1);
        let CapturedSecret::ChallengeResponse {
            scheme,
            challenge: ch,
            response,
            crackable,
        } = &creds[0].0.secret
        else {
            panic!("challenge–response expected");
        };
        assert_eq!(scheme, "cram-md5");
        assert_eq!(ch, &challenge);
        assert_eq!(response, digest.as_bytes());
        assert_eq!(
            crackable.as_deref(),
            Some(format!("$cram_md5${}${}", b64(&challenge), b64(resp.as_bytes())).as_str())
        );
        assert_eq!(authed(&rig).len(), usize::from(ok));
    }
}

#[tokio::test(start_paused = true)]
async fn xoauth2_and_oauthbearer() {
    let rig = Rig::new();
    let (mut c, _done) = start_imap(imap_a(), &rig, tls(), ConnInfo::for_test());
    c.line().await;
    // Rejected XOAUTH2: the persona's JSON error, acknowledged by an empty response.
    let bad = b64(b"user=alice\x01auth=Bearer stolen-token\x01\x01");
    c.send(format!("x1 AUTHENTICATE XOAUTH2 {bad}\r\n")).await;
    let l = c.line().await;
    assert_eq!(
        unb64(l.strip_prefix("+ ").unwrap()),
        br#"{"status":"401","schemes":"bearer"}"#
    );
    c.send("\r\n").await;
    c.expect(&format!("x1 {A_NO}")).await;
    // Accepted OAUTHBEARER without an initial response.
    c.send("x2 AUTHENTICATE OAUTHBEARER\r\n").await;
    c.expect("+ \r\n").await;
    let good = b64(b"n,a=alice@example.test,\x01host=mail.example.test\x01port=143\x01auth=Bearer good-token\x01\x01");
    c.send(format!("{good}\r\n")).await;
    c.expect(&format!("x2 {A_OK}")).await;

    let creds = credentials(&rig);
    assert_eq!(creds[0].0.mechanism, "xoauth2");
    assert_eq!(creds[0].0.username.as_deref(), Some("alice"));
    assert_eq!(
        creds[0].0.secret,
        CapturedSecret::Plaintext {
            password: "stolen-token".into()
        }
    );
    assert_eq!(creds[1].0.mechanism, "oauthbearer");
    assert_eq!(creds[1].0.username.as_deref(), Some("alice@example.test"));
    assert_eq!(authed(&rig), vec!["alice".to_owned()]);
    assert_redacted(&rig, &["stolen-token", "good-token"]);

    // XOAUTH2 with a valid token is accepted too; a payload without a token is malformed.
    let rig = Rig::new();
    let (mut c, _done) = start_imap(imap_a(), &rig, tls(), ConnInfo::for_test());
    c.line().await;
    c.send(format!(
        "y1 AUTHENTICATE XOAUTH2 {}\r\n",
        b64(b"user=alice\x01\x01")
    ))
    .await;
    c.expect(&format!("y1 {A_NO}")).await;
    c.send(format!(
        "y2 AUTHENTICATE XOAUTH2 {}\r\n",
        b64(b"user=alice\x01auth=Bearer good-token\x01\x01")
    ))
    .await;
    c.expect(&format!("y2 {A_OK}")).await;
    assert!(rig.kinds().iter().any(|k| matches!(
        k,
        MailboxEventKind::Anomaly {
            kind: rsh_proto_mailbox::AnomalyKind::MalformedSasl,
            ..
        }
    )));
}

#[tokio::test(start_paused = true)]
async fn ntlm_through_the_token_exchange() {
    // Persona A omits a final server token.
    let mut rig = Rig::new();
    rig.tokens.final_token = Some(b"FINAL".to_vec());
    let (mut c, _done) = start_imap(imap_a(), &rig, tls(), ConnInfo::for_test());
    c.line().await;
    c.send("n1 AUTHENTICATE NTLM\r\n").await;
    c.expect("+ \r\n").await;
    c.send(format!("{}\r\n", b64(b"NEGOTIATE"))).await;
    c.expect(&format!("+ {}\r\n", b64(b"CHALLENGE"))).await;
    c.send(format!("{}\r\n", b64(b"alice:wrong"))).await;
    c.expect(&format!("n1 {A_NO}")).await;
    c.send(format!("n2 AUTHENTICATE NTLM {}\r\n", b64(b"NEGOTIATE")))
        .await;
    c.expect(&format!("+ {}\r\n", b64(b"CHALLENGE"))).await;
    c.send(format!("{}\r\n", b64(b"alice:s3cret"))).await;
    c.expect(&format!("n2 {A_OK}")).await;
    assert_eq!(
        *rig.tokens.started.lock().unwrap(),
        vec![Mechanism::Ntlm, Mechanism::Ntlm]
    );
    let creds = credentials(&rig);
    assert_eq!(creds.len(), 2);
    assert_eq!(creds[1].0.mechanism, "ntlm");
    assert_eq!(creds[1].0.domain.as_deref(), Some("CORP"));
    assert_eq!(authed(&rig), vec!["alice".to_owned()]);

    // Persona B sends the final token as a challenge and waits for an empty answer.
    let mut rig = Rig::new();
    rig.tokens.final_token = Some(b"FINAL".to_vec());
    let (mut c, _done) = start_imap(imap_b(), &rig, tls(), ConnInfo::for_test());
    c.line().await;
    c.send("n1 AUTHENTICATE NTLM\r\n").await;
    c.expect("+ \r\n").await;
    c.send(format!("{}\r\n", b64(b"NEGOTIATE"))).await;
    c.expect(&format!("+ {}\r\n", b64(b"CHALLENGE"))).await;
    c.send(format!("{}\r\n", b64(b"bob:hunter2"))).await;
    c.expect(&format!("+ {}\r\n", b64(b"FINAL"))).await;
    c.send("\r\n").await;
    c.expect(
        "* CAPABILITY IMAP4 IMAP4rev1 LITERAL- AUTH=PLAIN AUTH=NTLM SASL-IR UIDPLUS MOVE ID UNSELECT CHILDREN IDLE NAMESPACE\r\n\
         n1 OK AUTHENTICATE completed.\r\n",
    )
    .await;
    assert_eq!(authed(&rig), vec!["bob".to_owned()]);

    // A failing exchange is a failure without a credential.
    let rig = Rig::new();
    let (mut c, _done) = start_imap(imap_a(), &rig, tls(), ConnInfo::for_test());
    c.line().await;
    c.send(format!("f1 AUTHENTICATE NTLM {}\r\n", b64(b"NEGOTIATE")))
        .await;
    c.line().await;
    c.send(format!("{}\r\n", b64(b"no-colon"))).await;
    c.expect(&format!("f1 {A_NO}")).await;
    assert!(credentials(&rig).is_empty());
    assert!(rig.kinds().iter().any(|k| matches!(
        k,
        MailboxEventKind::Anomaly {
            kind: rsh_proto_mailbox::AnomalyKind::TokenExchangeFailed,
            ..
        }
    )));
}

#[tokio::test(start_paused = true)]
async fn cancel_bad_base64_and_unsupported() {
    let rig = Rig::new();
    let (mut c, done) = start_imap(imap_a(), &rig, tls(), ConnInfo::for_test());
    c.line().await;
    script(
        &mut c,
        &[
            ("a1 AUTHENTICATE PLAIN\r\n", "+ \r\n"),
            ("*\r\n", "a1 BAD Authentication aborted by client.\r\n"),
            ("a2 AUTHENTICATE LOGIN\r\n", "+ VXNlcm5hbWU6\r\n"),
            (&format!("{}\r\n", b64(b"alice")), "+ UGFzc3dvcmQ6\r\n"),
            ("*\r\n", "a2 BAD Authentication aborted by client.\r\n"),
            ("a3 AUTHENTICATE PLAIN\r\n", "+ \r\n"),
            ("%%%not-base64\r\n", "a3 BAD Invalid base64 data.\r\n"),
            (
                "a4 AUTHENTICATE PLAIN abcde\r\n",
                "a4 BAD Invalid base64 data.\r\n",
            ),
            (
                "a5 AUTHENTICATE GSSAPI\r\n",
                "a5 NO Unsupported authentication mechanism.\r\n",
            ),
            (
                "a6 AUTHENTICATE\r\n",
                "a6 BAD Malformed AUTHENTICATE arguments.\r\n",
            ),
            (
                "a7 AUTHENTICATE PLAIN !!!\r\n",
                "a7 BAD Malformed AUTHENTICATE arguments.\r\n",
            ),
        ],
    )
    .await;
    let aborted: Vec<_> = rig
        .kinds()
        .into_iter()
        .filter_map(|k| match k {
            MailboxEventKind::AuthAborted {
                mechanism,
                username,
            } => Some((mechanism, username)),
            _ => None,
        })
        .collect();
    assert_eq!(
        aborted,
        vec![
            ("PLAIN".to_owned(), None),
            ("LOGIN".to_owned(), Some("alice".to_owned()))
        ]
    );
    // None of these count as authentication failures: three more are still possible.
    c.send("a8 LOGOUT\r\n").await;
    c.until_tag("a8").await;
    let s = done.await.unwrap();
    assert_eq!(s.credentials, 0);
    assert_eq!(s.end_reason, EndReason::Logout);
}

#[tokio::test(start_paused = true)]
async fn login_command_literal_password_and_failure_limit() {
    let rig = Rig::new();
    let (mut c, done) = start_imap(imap_a(), &rig, tls(), ConnInfo::for_test());
    c.line().await;
    c.send("l1 LOGIN alice wrong1\r\n").await;
    c.expect(&format!("l1 {A_NO}")).await;
    c.send("l2 LOGIN \"bob\" {7}\r\n").await;
    c.expect("+ OK\r\n").await;
    c.send("wrong 2\r\n").await;
    c.expect(&format!("l2 {A_NO}")).await;
    c.send("l3 LOGIN {5+}\r\nalice {6+}\r\nwrong3\r\n").await;
    c.expect(&format!(
        "l3 {A_NO}* BYE Too many authentication failures.\r\n"
    ))
    .await;
    assert!(c.closed().await);
    let s = done.await.unwrap();
    assert_eq!(s.end_reason, EndReason::AuthFailureLimit);
    assert_eq!(s.credentials, 3);
    let creds = credentials(&rig);
    assert_eq!(creds[0].0.mechanism, "imap-login");
    assert_eq!(
        creds[1].0.secret,
        CapturedSecret::Plaintext {
            password: "wrong 2".into()
        }
    );
    assert_eq!(creds[2].0.username.as_deref(), Some("alice"));
    let raws: Vec<String> = rig
        .kinds()
        .into_iter()
        .filter_map(|k| match k {
            MailboxEventKind::Command { raw, verb, .. } if verb == "LOGIN" => {
                Some(String::from_utf8_lossy(&raw).into_owned())
            }
            _ => None,
        })
        .collect();
    assert_eq!(raws[0], "l1 LOGIN alice ***");
    assert_redacted(&rig, &["wrong1", "wrong 2", "wrong3"]);

    // A successful literal LOGIN.
    let rig = Rig::new();
    let (mut c, done) = start_imap(imap_a(), &rig, tls(), ConnInfo::for_test());
    c.line().await;
    c.send("l1 LOGIN alice {6}\r\n").await;
    c.expect("+ OK\r\n").await;
    c.send("s3cret\r\n").await;
    c.expect(&format!("l1 {A_OK}")).await;
    c.send("l2 LOGIN alice s3cret\r\n").await;
    c.expect("l2 BAD Already logged in.\r\n").await;
    drop(c);
    assert_eq!(
        done.await.unwrap().authenticated_as.as_deref(),
        Some("alice")
    );
    assert_redacted(&rig, &["s3cret"]);
}

#[tokio::test(start_paused = true)]
async fn logindisabled_records_the_credential_and_tls_enables_login() {
    let rig = Rig::new();
    let (mut c, done) = start_imap(imap_b(), &rig, tls(), ConnInfo::for_test());
    c.line().await;
    c.send("b1 LOGIN alice s3cret\r\n").await;
    c.expect("b1 BAD Command received in Invalid state.\r\n")
        .await;
    c.send("b2 STARTTLS\r\n").await;
    c.expect("b2 OK Begin TLS negotiation now.\r\n").await;
    c.send("b3 CAPABILITY\r\n").await;
    c.expect("* CAPABILITY IMAP4 IMAP4rev1 LITERAL- AUTH=PLAIN AUTH=NTLM SASL-IR ID\r\n")
        .await;
    c.until_tag("b3").await;
    c.send("b4 LOGIN alice s3cret\r\n").await;
    c.expect(
        "* CAPABILITY IMAP4 IMAP4rev1 LITERAL- AUTH=PLAIN AUTH=NTLM SASL-IR UIDPLUS MOVE ID UNSELECT CHILDREN IDLE NAMESPACE\r\n\
         b4 OK LOGIN completed.\r\n",
    )
    .await;
    drop(c);
    let s = done.await.unwrap();
    assert_eq!(s.authenticated_as.as_deref(), Some("alice"));
    assert!(s.tls.is_some());
    let creds = credentials(&rig);
    assert_eq!(creds.len(), 2);
    assert_eq!(
        creds[0].1,
        AuthDecision::Reject,
        "LOGINDISABLED never asks the policy"
    );
    assert!(matches!(creds[1].1, AuthDecision::Accept { .. }));
    assert_redacted(&rig, &["s3cret"]);
}

async fn script(c: &mut Client<tokio::io::DuplexStream>, steps: &[(&str, &str)]) {
    for (send, expect) in steps {
        c.send(send).await;
        c.expect(expect).await;
    }
}
