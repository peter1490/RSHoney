//! POP3: byte-exact transcripts for two personas, STLS (real TLS and pipelined bytes), every
//! authentication path, maildrop commands, errors, limits and timers.

mod common;

use std::sync::Arc;
use std::time::Duration;

use common::*;
use rsh_base::{AuthDecision, CapturedSecret, ConnInfo, TlsUpgrader};
use rsh_proto_mailbox::{AnomalyKind, EndReason, MailboxEventKind, StartTlsOutcome};
use tokio::io::DuplexStream;

fn tls() -> Option<Arc<dyn TlsUpgrader>> {
    Some(Arc::new(PassThroughTls))
}

const MSG1_HEADER: &str = "Return-Path: <ops@example.test>\r\n\
Date: Mon, 2 Mar 2026 10:00:00 +0100\r\n\
From: Ops Team <ops@example.test>\r\n\
To: Alice Martin <alice@example.test>\r\n\
Subject: VPN maintenance window\r\n\
Message-ID: <20260302100000.1@example.test>\r\n\
MIME-Version: 1.0\r\n\
Content-Type: text/plain; charset=us-ascii\r\n\
\r\n";

const MSG1_BODY_STUFFED: &str = "Hi Alice,\r\n\
\r\n\
The VPN gateway will be restarted on Saturday at 06:00.\r\n\
..Lines starting with a dot must be stuffed in POP3.\r\n\
\r\n\
Ops\r\n";

const A_CAPA: &str = "+OK\r\nCAPA\r\nTOP\r\nUIDL\r\nRESP-CODES\r\nPIPELINING\r\nAUTH-RESP-CODE\r\nSTLS\r\nUSER\r\nSASL PLAIN LOGIN CRAM-MD5 XOAUTH2\r\n.\r\n";

async fn script(c: &mut Client<DuplexStream>, steps: &[(&str, &str)]) {
    for (send, expect) in steps {
        c.send(send).await;
        c.expect(expect).await;
    }
}

/// Reads persona A's greeting and returns the APOP timestamp.
async fn greeting_a(c: &mut Client<DuplexStream>) -> String {
    let g = c.line().await;
    let ts = g
        .strip_prefix("+OK Mailhost A POP3 ready. ")
        .and_then(|r| r.strip_suffix("\r\n"))
        .expect("greeting")
        .to_owned();
    assert!(
        ts.starts_with('<') && ts.ends_with(".1772442000@mail.example.test>"),
        "{ts}"
    );
    assert_eq!(ts.len(), "<01234.1772442000@mail.example.test>".len());
    ts
}

fn apop(ts: &str, pw: &str) -> String {
    use md5::Digest as _;
    let mut h = md5::Md5::new();
    h.update(ts.as_bytes());
    h.update(pw.as_bytes());
    hex::encode(h.finalize())
}

#[tokio::test(start_paused = true)]
async fn persona_a_transcript() {
    let rig = Rig::new();
    let (mut c, done) = start_pop3(pop3_a(), &rig, tls(), ConnInfo::for_test());
    let ts = greeting_a(&mut c).await;
    script(
        &mut c,
        &[
            ("CAPA\r\n", A_CAPA),
            ("USER alice\r\n", "+OK\r\n"),
            ("PASS wrong\r\n", "-ERR [AUTH] Authentication failed.\r\n"),
            ("PASS s3cret\r\n", "-ERR No username given.\r\n"),
            (&format!("apop alice {}\r\n", apop(&ts, "s3cret")), "+OK Logged in.\r\n"),
            ("STAT\r\n", "+OK 4 2405\r\n"),
            ("LIST\r\n", "+OK 4 messages:\r\n1 418\r\n2 665\r\n3 758\r\n4 564\r\n.\r\n"),
            ("LIST 2\r\n", "+OK 2 665\r\n"),
            ("LIST 9\r\n", "-ERR There's no message 9.\r\n"),
            ("LIST x\r\n", "-ERR Invalid message number: x\r\n"),
            (
                "UIDL\r\n",
                "+OK\r\n1 6629908100000001\r\n2 6629908100000002\r\n3 6629908100000004\r\n4 6629908100000005\r\n.\r\n",
            ),
            ("UIDL 3\r\n", "+OK 3 6629908100000004\r\n"),
            (
                "RETR 1\r\n",
                &format!("+OK 418 octets\r\n{MSG1_HEADER}{MSG1_BODY_STUFFED}.\r\n"),
            ),
            ("TOP 1 0\r\n", &format!("+OK\r\n{MSG1_HEADER}.\r\n")),
            ("TOP 1 2\r\n", &format!("+OK\r\n{MSG1_HEADER}Hi Alice,\r\n\r\n.\r\n")),
            ("TOP 1\r\n", "-ERR Invalid arguments.\r\n"),
            ("DELE 2\r\n", "+OK Marked to be deleted.\r\n"),
            ("DELE 2\r\n", "-ERR Message is deleted.\r\n"),
            ("RETR 2\r\n", "-ERR Message is deleted.\r\n"),
            ("LIST 2\r\n", "-ERR Message is deleted.\r\n"),
            ("STAT\r\n", "+OK 3 1740\r\n"),
            ("RSET\r\n", "+OK\r\n"),
            ("STAT\r\n", "+OK 4 2405\r\n"),
            ("DELE 1\r\n", "+OK Marked to be deleted.\r\n"),
            ("NOOP\r\n", "+OK\r\n"),
            ("USER bob\r\n", "-ERR Unknown command.\r\n"),
            (
                "CAPA\r\n",
                "+OK\r\nCAPA\r\nTOP\r\nUIDL\r\nRESP-CODES\r\nPIPELINING\r\nEXPIRE NEVER\r\n.\r\n",
            ),
            ("QUIT\r\n", "+OK Logging out.\r\n"),
        ],
    )
    .await;
    assert!(c.closed().await);
    let s = done.await.unwrap();
    assert_eq!(s.end_reason, EndReason::Logout);
    assert_eq!(s.authenticated_as.as_deref(), Some("alice"));
    // RETR 1, TOP 1 0 and TOP 1 2.
    assert_eq!(s.messages_read, 3);

    let creds = credentials(&rig);
    // The second is `PASS` without a new `USER`: refused, and recorded.
    assert_eq!(creds.len(), 3);
    for c in &creds[..2] {
        assert_eq!(c.0.mechanism, "pop3-user");
        assert_eq!(c.0.username.as_deref(), Some("alice"));
        assert_eq!(c.1, AuthDecision::Reject);
    }
    assert_eq!(creds[2].0.mechanism, "apop");
    let CapturedSecret::ChallengeResponse {
        scheme, crackable, ..
    } = &creds[2].0.secret
    else {
        panic!("APOP is a challenge–response");
    };
    assert_eq!(scheme, "apop");
    assert_eq!(
        crackable.as_deref(),
        Some(format!("{}:{ts}", apop(&ts, "s3cret")).as_str())
    );
    for k in rig.kinds() {
        if let MailboxEventKind::Command { raw, .. } = k {
            let raw = String::from_utf8_lossy(&raw).into_owned();
            assert!(
                !raw.contains("s3cret")
                    && !raw.contains("wrong")
                    && !raw.contains(&apop(&ts, "s3cret")),
                "{raw}"
            );
        }
    }

    // The deletion was committed at QUIT: the next session sees three messages.
    let (mut c, _done) = start_pop3(pop3_a(), &rig, tls(), ConnInfo::for_test());
    greeting_a(&mut c).await;
    script(
        &mut c,
        &[
            ("USER alice\r\nPASS s3cret\r\n", "+OK\r\n+OK Logged in.\r\n"),
            ("STAT\r\n", "+OK 3 1987\r\n"),
            ("UIDL 1\r\n", "+OK 1 6629908100000002\r\n"),
            ("RETR 2\r\n", "+OK 758 octets\r\n"),
        ],
    )
    .await;
    c.multiline().await;
    c.send("QUIT\r\n").await;
    c.expect("+OK Logging out.\r\n").await;

    // RETR set \Seen (retr_marks_seen): visible over IMAP for the same principal.
    let (mut i, _done) = start_imap(imap_a(), &rig, tls(), ConnInfo::for_test());
    i.line().await;
    i.send("a LOGIN alice s3cret\r\nb SELECT INBOX\r\nc UID SEARCH UNSEEN\r\n")
        .await;
    let out = i.until_tag("c").await;
    assert!(out.contains("* SEARCH 5\r\n"), "{out}");
}

#[tokio::test(start_paused = true)]
async fn persona_b_transcript() {
    let rig = Rig::new();
    // The transcript makes more mistakes than persona B tolerates (5); the limit has its own test.
    let mut p = pop3_b();
    p.errors.bad_limit = None;
    let (mut c, done) = start_pop3(p, &rig, tls(), ConnInfo::for_test());
    c.expect("+OK The groupware POP3 service is ready.\r\n")
        .await;
    script(
        &mut c,
        &[
            ("CAPA\r\n", "+OK\r\nTOP\r\nUIDL\r\nSTLS\r\nSASL NTLM\r\nIMPLEMENTATION Groupware POP3\r\n.\r\n"),
            ("USER alice\r\n", "-ERR Command is not valid in this state.\r\n"),
            ("APOP alice 0123\r\n", "-ERR Protocol error. 14\r\n"),
            ("AUTH PLAIN\r\n", "-ERR Unrecognized authentication type.\r\n"),
            ("STAT\r\n", "-ERR Command is not valid in this state.\r\n"),
            ("STLS\r\n", "+OK Begin TLS negotiation\r\n"),
            (
                "CAPA\r\n",
                "+OK\r\nTOP\r\nUIDL\r\nUSER\r\nSASL PLAIN NTLM\r\nIMPLEMENTATION Groupware POP3\r\n.\r\n",
            ),
            ("USER alice\r\n", "+OK\r\n"),
            ("PASS s3cret\r\n", "+OK User successfully logged on.\r\n"),
            ("STAT\r\n", "+OK 4 2405\r\n"),
            ("LIST\r\n", "+OK 4 2405\r\n1 418\r\n2 665\r\n3 758\r\n4 564\r\n.\r\n"),
            ("LIST 7\r\n", "-ERR The specified message is out of range.\r\n"),
            ("DELE 4\r\n", "+OK\r\n"),
            ("RETR 4\r\n", "-ERR The message has been deleted.\r\n"),
            ("TOP 2 0\r\n", "+OK\r\n"),
        ],
    )
    .await;
    let top = c.multiline().await;
    assert!(
        top.starts_with("Date: Tue, 3 Mar 2026 14:22:30 +0100\r\n")
            && top.ends_with("\r\n\r\n.\r\n"),
        "{top}"
    );
    c.send("UIDL 1\r\n").await;
    let u = c.line().await;
    let id = u
        .strip_prefix("+OK 1 ")
        .and_then(|r| r.strip_suffix("\r\n"))
        .expect("uidl line");
    assert!(
        !id.is_empty() && id.len() <= 70 && id.bytes().all(|b| (0x21..=0x7e).contains(&b)),
        "{id}"
    );
    c.send("QUIT\r\n").await;
    c.expect("+OK\r\n").await;
    assert!(c.closed().await);
    let s = done.await.unwrap();
    assert_eq!(s.end_reason, EndReason::Logout);
    assert!(s.tls.is_some());

    // DELE committed, RETR did not mark \Seen (retr_marks_seen: false).
    let (mut c, _done) = start_pop3(pop3_b(), &rig, tls(), ConnInfo::for_test());
    c.line().await;
    script(
        &mut c,
        &[
            ("STLS\r\n", "+OK Begin TLS negotiation\r\n"),
            ("USER alice\r\n", "+OK\r\n"),
            ("PASS s3cret\r\n", "+OK User successfully logged on.\r\n"),
            ("STAT\r\n", "+OK 3 1841\r\n"),
        ],
    )
    .await;
}

#[tokio::test(start_paused = true)]
async fn stls_with_real_tls() {
    let rig = Rig::new();
    let up: Arc<dyn TlsUpgrader> = Arc::new(RustlsTls::new());
    let (mut c, done) = start_pop3(pop3_a(), &rig, Some(up), ConnInfo::for_test());
    greeting_a(&mut c).await;
    c.send("STLS\r\n").await;
    c.expect("+OK Begin TLS negotiation now.\r\n").await;
    let io = tls_connect(c.into_inner()).await;
    let mut t = Client::new(io);
    t.send("CAPA\r\n").await;
    t.expect("+OK\r\nCAPA\r\nTOP\r\nUIDL\r\nRESP-CODES\r\nPIPELINING\r\nAUTH-RESP-CODE\r\nUSER\r\nSASL PLAIN LOGIN CRAM-MD5 XOAUTH2\r\n.\r\n").await;
    t.send("STLS\r\n").await;
    t.expect("-ERR TLS is already active.\r\n").await;
    t.send("USER alice\r\nPASS s3cret\r\nSTAT\r\nQUIT\r\n")
        .await;
    t.expect("+OK\r\n+OK Logged in.\r\n+OK 4 2405\r\n+OK Logging out.\r\n")
        .await;
    let s = done.await.unwrap();
    assert_eq!(s.end_reason, EndReason::Logout);
    let tls = s.tls.expect("tls recorded");
    assert!(
        tls.version.contains("1_3") || tls.version.contains("1_2"),
        "{tls:?}"
    );
}

#[tokio::test(start_paused = true)]
async fn stls_pipelined_bytes_and_unavailable() {
    // Persona A discards bytes pipelined after STLS: the USER is never processed.
    let rig = Rig::new();
    let (mut c, _done) = start_pop3(pop3_a(), &rig, tls(), ConnInfo::for_test());
    greeting_a(&mut c).await;
    c.send("STLS\r\nUSER alice\r\n").await;
    c.expect("+OK Begin TLS negotiation now.\r\n").await;
    c.send("PASS s3cret\r\n").await;
    c.expect("-ERR No username given.\r\n").await;
    let kinds = rig.kinds();
    assert!(kinds.iter().any(|k| matches!(
        k,
        MailboxEventKind::StartTls(StartTlsOutcome::Upgraded {
            discarded_bytes: 12,
            ..
        })
    )));
    assert!(kinds.iter().any(|k| matches!(
        k,
        MailboxEventKind::Anomaly {
            kind: AnomalyKind::StartTlsInjection,
            ..
        }
    )));

    // Persona B refuses and closes.
    let rig = Rig::new();
    let (mut c, done) = start_pop3(pop3_b(), &rig, tls(), ConnInfo::for_test());
    c.line().await;
    c.send("STLS\r\nCAPA\r\n").await;
    c.expect("-ERR Protocol error.\r\n").await;
    assert!(c.closed().await);
    assert_eq!(done.await.unwrap().end_reason, EndReason::PolicyClose);

    // Without an upgrader, STLS is refused with the persona's text.
    let rig = Rig::new();
    let (mut c, _done) = start_pop3(pop3_a(), &rig, None, ConnInfo::for_test());
    greeting_a(&mut c).await;
    c.send("STLS\r\n").await;
    c.expect("-ERR TLS support isn't enabled.\r\n").await;
}

#[tokio::test(start_paused = true)]
async fn sasl_mechanisms() {
    let rig = Rig::new();
    let (mut c, _done) = start_pop3(pop3_a(), &rig, tls(), ConnInfo::for_test());
    greeting_a(&mut c).await;
    script(
        &mut c,
        &[
            (
                "AUTH\r\n",
                "+OK\r\nPLAIN\r\nLOGIN\r\nCRAM-MD5\r\nXOAUTH2\r\n.\r\n",
            ),
            (
                "AUTH NTLM\r\n",
                "-ERR Unsupported authentication mechanism.\r\n",
            ),
            ("AUTH PLAIN\r\n", "+ \r\n"),
            ("*\r\n", "-ERR Authentication aborted by client.\r\n"),
            (
                "AUTH PLAIN %%%\r\n",
                "-ERR Invalid base64 data in continued response\r\n",
            ),
            ("AUTH LOGIN\r\n", "+ VXNlcm5hbWU6\r\n"),
            (&format!("{}\r\n", b64(b"alice")), "+ UGFzc3dvcmQ6\r\n"),
            (
                &format!("{}\r\n", b64(b"nope")),
                "-ERR [AUTH] Authentication failed.\r\n",
            ),
            (
                &format!(
                    "AUTH XOAUTH2 {}\r\n",
                    b64(b"user=alice\x01auth=Bearer bad\x01\x01")
                ),
                "-ERR [AUTH] Authentication failed.\r\n",
            ),
        ],
    )
    .await;
    c.send("AUTH CRAM-MD5\r\n").await;
    let l = c.line().await;
    let challenge = unb64(l.strip_prefix("+ ").expect("challenge"));
    use hmac::{Hmac, KeyInit, Mac};
    let mut mac = <Hmac<md5::Md5> as KeyInit>::new_from_slice(b"s3cret").unwrap();
    mac.update(&challenge);
    let resp = format!("alice {}", hex::encode(mac.finalize().into_bytes()));
    c.send(format!("{}\r\n", b64(resp.as_bytes()))).await;
    c.expect("+OK Logged in.\r\n").await;
    let creds = credentials(&rig);
    let mechs: Vec<_> = creds.iter().map(|(c, _)| c.mechanism.clone()).collect();
    assert_eq!(mechs, ["login", "xoauth2", "cram-md5"]);
    assert!(matches!(creds[2].1, AuthDecision::Accept { .. }));

    // PLAIN with an initial response, and NTLM on persona B after STLS.
    let mut rig = Rig::new();
    rig.tokens.final_token = Some(b"FINAL".to_vec());
    let (mut c, done) = start_pop3(pop3_b(), &rig, tls(), ConnInfo::for_test());
    c.line().await;
    script(
        &mut c,
        &[
            ("STLS\r\n", "+OK Begin TLS negotiation\r\n"),
            (
                &format!("AUTH PLAIN {}\r\n", b64(b"\0bob\0bad")),
                "-ERR Logon failure: unknown user name or bad password.\r\n",
            ),
            ("AUTH NTLM\r\n", "+ \r\n"),
            (
                &format!("{}\r\n", b64(b"NEGOTIATE")),
                &format!("+ {}\r\n", b64(b"CHALLENGE")),
            ),
            (
                &format!("{}\r\n", b64(b"bob:hunter2")),
                "+OK User successfully logged on.\r\n",
            ),
        ],
    )
    .await;
    drop(c);
    assert_eq!(done.await.unwrap().authenticated_as.as_deref(), Some("bob"));
}

#[tokio::test(start_paused = true)]
async fn failures_errors_and_limits() {
    // Three failed logins end the session.
    let rig = Rig::new();
    let (mut c, done) = start_pop3(pop3_a(), &rig, tls(), ConnInfo::for_test());
    greeting_a(&mut c).await;
    c.send("USER a\r\nPASS 1\r\nUSER b\r\nPASS 2\r\nAPOP alice 00\r\n")
        .await;
    let rest = c.rest().await;
    assert_eq!(
        rest,
        "+OK\r\n-ERR [AUTH] Authentication failed.\r\n+OK\r\n-ERR [AUTH] Authentication failed.\r\n\
         -ERR [AUTH] Authentication failed.\r\n-ERR Too many authentication failures.\r\n"
    );
    assert_eq!(done.await.unwrap().end_reason, EndReason::AuthFailureLimit);
    assert_eq!(credentials(&rig).len(), 3);

    // The -ERR limit of persona B.
    let rig = Rig::new();
    let (mut c, done) = start_pop3(pop3_b(), &rig, tls(), ConnInfo::for_test());
    c.line().await;
    script(
        &mut c,
        &[
            ("FOO\r\n", "-ERR Protocol error. 14\r\n"),
            ("\r\n", "-ERR Protocol error. 14\r\n"),
            ("RETR 1\r\n", "-ERR Command is not valid in this state.\r\n"),
            ("PASS x\r\n", "-ERR Command is not valid in this state.\r\n"),
        ],
    )
    .await;
    c.send("BAR\r\n").await;
    assert_eq!(
        c.rest().await,
        "-ERR Protocol error. 14\r\n-ERR Connection is closed. 13\r\n"
    );
    assert_eq!(done.await.unwrap().end_reason, EndReason::ErrorLimit);

    // Over-long lines: persona A answers and continues, persona B closes.
    let rig = Rig::new();
    let (mut c, _done) = start_pop3(pop3_a(), &rig, tls(), ConnInfo::for_test());
    greeting_a(&mut c).await;
    c.send(format!("NOOP {}\r\nNOOP\r\n", "x".repeat(5000)))
        .await;
    c.expect("-ERR Line too long.\r\n+OK\r\n").await;
    let rig = Rig::new();
    let (mut c, done) = start_pop3(pop3_b(), &rig, tls(), ConnInfo::for_test());
    c.line().await;
    c.send(format!("NOOP {}\r\n", "x".repeat(5000))).await;
    assert_eq!(c.rest().await, "-ERR Protocol error.\r\n");
    let s = done.await.unwrap();
    assert_eq!(s.end_reason, EndReason::PolicyClose);
    assert!(
        s.peak_buffered <= 8192,
        "bounded buffer: {}",
        s.peak_buffered
    );
}

#[tokio::test(start_paused = true)]
async fn timers_and_pipelining() {
    let rig = Rig::new();
    let (mut c, done) = start_pop3(pop3_a(), &rig, tls(), ConnInfo::for_test());
    c.wait = Duration::from_secs(3600);
    greeting_a(&mut c).await;
    let t = tokio::time::Instant::now();
    assert_eq!(c.rest().await, "-ERR Disconnected for inactivity.\r\n");
    assert!(t.elapsed() >= Duration::from_secs(60));
    assert_eq!(
        done.await.unwrap().end_reason,
        EndReason::Timeout {
            state: "authorization".into()
        }
    );

    // The transaction timer is longer.
    let rig = Rig::new();
    let (mut c, done) = start_pop3(pop3_b(), &rig, tls(), ConnInfo::for_test());
    c.wait = Duration::from_secs(3600);
    c.line().await;
    c.send("STLS\r\n").await;
    c.line().await;
    c.send("USER alice\r\n").await;
    c.line().await;
    c.send("PASS s3cret\r\n").await;
    c.line().await;
    let t = tokio::time::Instant::now();
    assert_eq!(c.rest().await, "-ERR Connection timed out.\r\n");
    assert!(t.elapsed() >= Duration::from_secs(300));
    assert_eq!(
        done.await.unwrap().end_reason,
        EndReason::Timeout {
            state: "transaction".into()
        }
    );

    // Pipelined commands are answered in order; persona B does not advertise PIPELINING and
    // records the anomaly.
    for (persona_b, anomaly) in [(false, false), (true, true)] {
        let rig = Rig::new();
        let (mut c, _done) = if persona_b {
            start_pop3(pop3_b(), &rig, tls(), ConnInfo::for_test())
        } else {
            start_pop3(pop3_a(), &rig, tls(), ConnInfo::for_test())
        };
        c.line().await;
        c.send("NOOP\r\nNOOP\r\nNOOP\r\n").await;
        c.expect("+OK\r\n+OK\r\n+OK\r\n").await;
        let seen = rig.kinds().iter().any(|k| {
            matches!(
                k,
                MailboxEventKind::Anomaly {
                    kind: AnomalyKind::Pipelining,
                    ..
                }
            )
        });
        assert_eq!(seen, anomaly);
    }

    // Shutdown.
    let rig = Rig::new();
    let (mut c, done) = start_pop3(pop3_a(), &rig, tls(), ConnInfo::for_test());
    greeting_a(&mut c).await;
    rig.shutdown.cancel();
    assert_eq!(c.rest().await, "-ERR Server shutting down.\r\n");
    assert_eq!(done.await.unwrap().end_reason, EndReason::Shutdown);
}
