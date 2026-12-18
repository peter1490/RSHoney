//! Byte-exact IMAP conversations for two illustrative personas, STARTTLS (real TLS with a
//! throw-away certificate) including pipelined input, state violations, literals, limits and
//! timers.

mod common;

use std::sync::Arc;
use std::time::Duration;

use common::*;
use rsh_base::{ConnInfo, TlsUpgrader};
use rsh_proto_mailbox::{
    AnomalyKind, EndReason, ImapReply, MailboxEventKind, StartTlsOutcome, StartTlsPipelined,
    ViolationAction,
};
use tokio::io::{AsyncRead, AsyncWrite};

async fn script<S: AsyncRead + AsyncWrite + Unpin>(c: &mut Client<S>, steps: &[(&str, &str)]) {
    for (send, expect) in steps {
        c.send(send).await;
        c.expect(expect).await;
    }
}

fn anomalies(rig: &Rig) -> Vec<AnomalyKind> {
    rig.kinds()
        .into_iter()
        .filter_map(|k| match k {
            MailboxEventKind::Anomaly { kind, .. } => Some(kind),
            _ => None,
        })
        .collect()
}

fn tls() -> Option<Arc<dyn TlsUpgrader>> {
    Some(Arc::new(PassThroughTls))
}

const A_GREETING: &str = "* OK [CAPABILITY IMAP4rev1 SASL-IR ID ENABLE IDLE LITERAL+ STARTTLS AUTH=PLAIN AUTH=LOGIN AUTH=CRAM-MD5 AUTH=XOAUTH2 AUTH=OAUTHBEARER AUTH=NTLM] Mailhost A ready.\r\n";
const A_AUTH_CAPS: &str = "IMAP4rev1 SASL-IR ID ENABLE IDLE LITERAL+ NAMESPACE UNSELECT UIDPLUS MOVE CHILDREN SPECIAL-USE";

#[tokio::test(start_paused = true)]
async fn persona_a_transcript() {
    let rig = Rig::new();
    let (mut c, done) = start_imap(imap_a(), &rig, tls(), ConnInfo::for_test());
    c.expect(A_GREETING).await;
    script(
        &mut c,
        &[
            (
                "a1 CAPABILITY\r\n",
                "* CAPABILITY IMAP4rev1 SASL-IR ID ENABLE IDLE LITERAL+ STARTTLS AUTH=PLAIN AUTH=LOGIN AUTH=CRAM-MD5 AUTH=XOAUTH2 AUTH=OAUTHBEARER AUTH=NTLM\r\na1 OK Capability completed.\r\n",
            ),
            ("a2 LOGIN alice wrong\r\n", "a2 NO [AUTHENTICATIONFAILED] Authentication failed.\r\n"),
            ("a3 login alice s3cret\r\n", &format!("a3 OK [CAPABILITY {A_AUTH_CAPS}] Logged in\r\n")),
            (
                "a4 LIST \"\" \"%\"\r\n",
                "* LIST (\\HasNoChildren) \"/\" INBOX\r\n\
                 * LIST (\\HasNoChildren \\Sent) \"/\" Sent\r\n\
                 * LIST (\\HasNoChildren \\Drafts) \"/\" Drafts\r\n\
                 * LIST (\\HasNoChildren \\Trash) \"/\" Trash\r\n\
                 * LIST (\\Noselect \\HasChildren) \"/\" Archive\r\n\
                 * LIST (\\HasNoChildren) \"/\" &AMk-quipe\r\n\
                 a4 OK List completed.\r\n",
            ),
            ("a5 LIST \"\" \"\"\r\n", "* LIST (\\Noselect) \"/\" \"\"\r\na5 OK List completed.\r\n"),
            (
                "a6 SELECT inbox\r\n",
                "* FLAGS (\\Answered \\Flagged \\Deleted \\Seen \\Draft $Forwarded)\r\n\
                 * OK [PERMANENTFLAGS (\\Answered \\Flagged \\Deleted \\Seen \\Draft $Forwarded \\*)] Flags permitted.\r\n\
                 * 4 EXISTS\r\n\
                 * 2 RECENT\r\n\
                 * OK [UNSEEN 3] First unseen.\r\n\
                 * OK [UIDVALIDITY 1714000001] UIDs valid\r\n\
                 * OK [UIDNEXT 6] Predicted next UID\r\n\
                 a6 OK [READ-WRITE] Select completed.\r\n",
            ),
            (
                "a7 UID FETCH 1:* (FLAGS RFC822.SIZE INTERNALDATE)\r\n",
                "* 1 FETCH (UID 1 FLAGS (\\Seen) RFC822.SIZE 418 INTERNALDATE \"02-Mar-2026 10:00:05 +0100\")\r\n\
                 * 2 FETCH (UID 2 FLAGS (\\Seen \\Answered) RFC822.SIZE 665 INTERNALDATE \"03-Mar-2026 14:22:41 +0100\")\r\n\
                 * 3 FETCH (UID 4 FLAGS (\\Recent) RFC822.SIZE 758 INTERNALDATE \"04-Mar-2026 09:12:00 +0100\")\r\n\
                 * 4 FETCH (UID 5 FLAGS ($Forwarded \\Recent) RFC822.SIZE 564 INTERNALDATE \"05-Mar-2026 18:40:10 +0100\")\r\n\
                 a7 OK Fetch completed.\r\n",
            ),
            (
                "a8 FETCH 3 (BODY.PEEK[HEADER.FIELDS (subject)] BODY[1]<0.7>)\r\n",
                "* 3 FETCH (BODY[HEADER.FIELDS (SUBJECT)] {38}\r\nSubject: Q1 figures (confidential)\r\n\r\n BODY[1]<0> {7}\r\nFigures FLAGS (\\Seen \\Recent))\r\n\
                 a8 OK Fetch completed.\r\n",
            ),
            ("a9 SEARCH UNSEEN\r\n", "* SEARCH 4\r\na9 OK Search completed.\r\n"),
            ("a10 STORE 1:2 +FLAGS (\\Deleted)\r\n", "* 1 FETCH (FLAGS (\\Seen \\Deleted))\r\n* 2 FETCH (FLAGS (\\Seen \\Answered \\Deleted))\r\na10 OK Store completed.\r\n"),
            ("a11 EXPUNGE\r\n", "* 1 EXPUNGE\r\n* 1 EXPUNGE\r\na11 OK Expunge completed.\r\n"),
            ("a12 NOOP\r\n", "a12 OK NOOP completed.\r\n"),
            ("a13 LOGOUT\r\n", "* BYE Logging out\r\na13 OK Logout completed.\r\n"),
        ],
    )
    .await;
    assert!(c.closed().await);
    let s = done.await.unwrap();
    assert_eq!(s.end_reason, EndReason::Logout);
    assert_eq!(s.authenticated_as.as_deref(), Some("alice"));
    assert_eq!(s.credentials, 2);
    let creds = credentials(&rig);
    assert_eq!(creds[0].0.mechanism, "imap-login");
    assert_eq!(creds[0].1, rsh_base::AuthDecision::Reject);
    // Secrets never appear in command events.
    for k in rig.kinds() {
        if let MailboxEventKind::Command {
            raw,
            verb,
            redacted,
            ..
        } = k
        {
            let raw = String::from_utf8_lossy(&raw).into_owned();
            assert!(!raw.contains("s3cret") && !raw.contains("wrong"), "{raw}");
            if verb == "LOGIN" {
                assert!(redacted);
            }
        }
    }
}

#[tokio::test(start_paused = true)]
async fn persona_b_transcript() {
    let rig = Rig::new();
    let (mut c, done) = start_imap(imap_b(), &rig, tls(), ConnInfo::for_test());
    c.expect("* OK The groupware IMAP4 service is ready.\r\n")
        .await;
    script(
        &mut c,
        &[
            (
                "b1 CAPABILITY\r\n",
                "* CAPABILITY IMAP4 IMAP4rev1 LITERAL- STARTTLS LOGINDISABLED AUTH=NTLM ID\r\nb1 OK CAPABILITY completed.\r\n",
            ),
            ("b2 LOGIN alice s3cret\r\n", "b2 BAD Command received in Invalid state.\r\n"),
            ("\r\n", "* BAD Command Error.\r\n"),
            ("b3 ID NIL\r\n", "* ID NIL\r\nb3 OK ID completed.\r\n"),
            ("b4 STARTTLS\r\n", "b4 OK Begin TLS negotiation now.\r\n"),
            (
                "b5 CAPABILITY\r\n",
                "* CAPABILITY IMAP4 IMAP4rev1 LITERAL- AUTH=PLAIN AUTH=NTLM SASL-IR ID\r\nb5 OK CAPABILITY completed.\r\n",
            ),
            (
                "b6 LOGIN alice s3cret\r\n",
                "* CAPABILITY IMAP4 IMAP4rev1 LITERAL- AUTH=PLAIN AUTH=NTLM SASL-IR UIDPLUS MOVE ID UNSELECT CHILDREN IDLE NAMESPACE\r\nb6 OK LOGIN completed.\r\n",
            ),
            (
                "b7 LIST \"\" %\r\n",
                "* LIST (\\HasNoChildren) \"/\" \"INBOX\"\r\n\
                 * LIST (\\Sent \\HasNoChildren) \"/\" \"Sent\"\r\n\
                 * LIST (\\Drafts \\HasNoChildren) \"/\" \"Drafts\"\r\n\
                 * LIST (\\Trash \\HasNoChildren) \"/\" \"Trash\"\r\n\
                 * LIST (\\Noselect \\HasChildren) \"/\" \"Archive\"\r\n\
                 * LIST (\\HasNoChildren) \"/\" \"&AMk-quipe\"\r\n\
                 b7 OK LIST completed.\r\n",
            ),
            (
                "b8 EXAMINE INBOX\r\n",
                "* 4 EXISTS\r\n\
                 * 2 RECENT\r\n\
                 * FLAGS (\\Seen \\Answered \\Flagged \\Deleted \\Draft $MDNSent $Forwarded)\r\n\
                 * OK [PERMANENTFLAGS (\\Seen \\Answered \\Flagged \\Deleted \\Draft $MDNSent)] Permanent flags\r\n\
                 * OK [UNSEEN 3] Is the first unseen message\r\n\
                 * OK [UIDVALIDITY 1714000001] UIDVALIDITY value\r\n\
                 * OK [UIDNEXT 6] The next unique identifier value\r\n\
                 b8 OK [READ-ONLY] EXAMINE completed.\r\n",
            ),
            (
                "b9 UID FETCH 1:2 (FLAGS INTERNALDATE)\r\n",
                "* 1 FETCH (FLAGS (\\Seen) INTERNALDATE \" 2-Mar-2026 10:00:05 +0100\" UID 1)\r\n\
                 * 2 FETCH (FLAGS (\\Seen \\Answered) INTERNALDATE \" 3-Mar-2026 14:22:41 +0100\" UID 2)\r\n\
                 b9 OK FETCH completed.\r\n",
            ),
            (
                "b10 FETCH 1 BODY[HEADER.FIELDS (Subject)]\r\n",
                "* 1 FETCH (BODY[HEADER.FIELDS (Subject)] {35}\r\nSubject: VPN maintenance window\r\n\r\n)\r\nb10 OK FETCH completed.\r\n",
            ),
            ("b11 SEARCH SUBJECT nomatch\r\n", "* SEARCH \r\nb11 OK SEARCH completed.\r\n"),
            ("b12 STORE 1 +FLAGS (\\Flagged)\r\n", "b12 NO Command received in Invalid state.\r\n"),
            ("b13 LOGOUT\r\n", "* BYE Session ended.\r\nb13 OK LOGOUT completed.\r\n"),
        ],
    )
    .await;
    let s = done.await.unwrap();
    assert_eq!(s.end_reason, EndReason::Logout);
    assert!(s.tls.is_some());
}

#[tokio::test]
async fn starttls_with_real_tls_then_login() {
    let rig = Rig::new();
    let (mut c, done) = start_imap(
        imap_a(),
        &rig,
        Some(Arc::new(RustlsTls::new())),
        ConnInfo::for_test(),
    );
    c.expect(A_GREETING).await;
    script(
        &mut c,
        &[("s1 STARTTLS\r\n", "s1 OK Begin TLS negotiation now.\r\n")],
    )
    .await;
    let io = c.into_inner();
    let mut c = Client::new(tls_connect(io).await);
    script(
        &mut c,
        &[
            (
                "s2 CAPABILITY\r\n",
                "* CAPABILITY IMAP4rev1 SASL-IR ID ENABLE IDLE LITERAL+ AUTH=PLAIN AUTH=LOGIN AUTH=CRAM-MD5 AUTH=XOAUTH2 AUTH=OAUTHBEARER AUTH=NTLM\r\ns2 OK Capability completed.\r\n",
            ),
            ("s3 STARTTLS\r\n", "s3 BAD TLS already active.\r\n"),
            ("s4 LOGIN alice s3cret\r\n", &format!("s4 OK [CAPABILITY {A_AUTH_CAPS}] Logged in\r\n")),
            ("s5 LOGOUT\r\n", "* BYE Logging out\r\ns5 OK Logout completed.\r\n"),
        ],
    )
    .await;
    let s = done.await.unwrap();
    let tls = s.tls.expect("tls summary");
    assert!(tls.version.contains("TLS"), "{tls:?}");
    assert!(rig.kinds().iter().any(|k| matches!(
        k,
        MailboxEventKind::StartTls(StartTlsOutcome::Upgraded {
            discarded_bytes: 0,
            carried_bytes: 0,
            ..
        })
    )));
}

#[tokio::test]
async fn starttls_pipelined_bytes_are_discarded() {
    let rig = Rig::new();
    let (mut c, done) = start_imap(
        imap_a(),
        &rig,
        Some(Arc::new(RustlsTls::new())),
        ConnInfo::for_test(),
    );
    c.expect(A_GREETING).await;
    c.send("s1 STARTTLS\r\ns2 LOGIN alice s3cret\r\n").await;
    c.expect("s1 OK Begin TLS negotiation now.\r\n").await;
    let mut c = Client::new(tls_connect(c.into_inner()).await);
    script(
        &mut c,
        &[
            ("s3 NOOP\r\n", "s3 OK NOOP completed.\r\n"),
            (
                "s4 LOGOUT\r\n",
                "* BYE Logging out\r\ns4 OK Logout completed.\r\n",
            ),
        ],
    )
    .await;
    let s = done.await.unwrap();
    assert_eq!(s.authenticated_as, None, "the injected LOGIN must not run");
    assert!(anomalies(&rig).contains(&AnomalyKind::StartTlsInjection));
    assert!(rig.kinds().iter().any(|k| matches!(
        k,
        MailboxEventKind::StartTls(StartTlsOutcome::Upgraded {
            discarded_bytes: 23,
            carried_bytes: 0,
            ..
        })
    )));
}

#[tokio::test]
async fn starttls_pipelined_bytes_processed_when_persona_says_so() {
    let mut p = imap_a();
    p.starttls.pipelined_input = StartTlsPipelined::Process;
    let rig = Rig::new();
    let (mut c, done) = start_imap(
        p,
        &rig,
        Some(Arc::new(RustlsTls::new())),
        ConnInfo::for_test(),
    );
    c.expect(A_GREETING).await;
    c.send("s1 STARTTLS\r\ns2 NOOP\r\n").await;
    c.expect("s1 OK Begin TLS negotiation now.\r\n").await;
    let mut c = Client::new(tls_connect(c.into_inner()).await);
    // The injected command is answered inside TLS.
    c.expect("s2 OK NOOP completed.\r\n").await;
    script(
        &mut c,
        &[(
            "s3 LOGOUT\r\n",
            "* BYE Logging out\r\ns3 OK Logout completed.\r\n",
        )],
    )
    .await;
    done.await.unwrap();
    assert!(rig.kinds().iter().any(|k| matches!(
        k,
        MailboxEventKind::StartTls(StartTlsOutcome::Upgraded {
            carried_bytes: 9,
            ..
        })
    )));
}

#[tokio::test(start_paused = true)]
async fn starttls_pipelined_bytes_rejected_by_persona_b() {
    let rig = Rig::new();
    let (mut c, done) = start_imap(imap_b(), &rig, tls(), ConnInfo::for_test());
    c.line().await;
    c.send("b1 STARTTLS\r\nb2 NOOP\r\n").await;
    c.expect("b1 BAD Command Error.\r\n").await;
    assert!(c.closed().await);
    assert_eq!(done.await.unwrap().end_reason, EndReason::PolicyClose);
}

#[tokio::test(start_paused = true)]
async fn starttls_unavailable_without_upgrader_and_tls_failure() {
    let rig = Rig::new();
    let (mut c, done) = start_imap(imap_a(), &rig, None, ConnInfo::for_test());
    c.line().await;
    script(
        &mut c,
        &[
            ("s1 STARTTLS\r\n", "s1 BAD TLS not available.\r\n"),
            (
                "s2 LOGOUT\r\n",
                "* BYE Logging out\r\ns2 OK Logout completed.\r\n",
            ),
        ],
    )
    .await;
    done.await.unwrap();

    // A client that sends garbage instead of a ClientHello.
    let rig = Rig::new();
    let (mut c, done) = start_imap(
        imap_a(),
        &rig,
        Some(Arc::new(RustlsTls::new())),
        ConnInfo::for_test(),
    );
    c.line().await;
    script(
        &mut c,
        &[("s1 STARTTLS\r\n", "s1 OK Begin TLS negotiation now.\r\n")],
    )
    .await;
    c.send("this is not tls\r\n").await;
    let s = done.await.unwrap();
    assert!(
        matches!(s.end_reason, EndReason::TlsFailed { .. }),
        "{:?}",
        s.end_reason
    );
}

#[tokio::test(start_paused = true)]
async fn state_violations_follow_the_persona() {
    let mut p = imap_a();
    p.errors.bad_limit = None;
    let rig = Rig::new();
    let (mut c, done) = start_imap(p, &rig, tls(), ConnInfo::for_test());
    c.line().await;
    script(
        &mut c,
        &[
            ("v1 SELECT INBOX\r\n", "v1 BAD Log in first.\r\n"),
            ("v2 UID FETCH 1 FLAGS\r\n", "v2 BAD Log in first.\r\n"),
            ("v3 IDLE\r\n", "v3 BAD Log in first.\r\n"),
            ("v4 NAMESPACE\r\n", "v4 BAD Log in first.\r\n"),
            ("v5 FOO bar\r\n", "v5 BAD Unknown command FOO.\r\n"),
            ("NOOP\r\n", "* BAD Missing tag.\r\n"),
            (
                "v6 LOGIN alice\r\n",
                "v6 BAD Malformed LOGIN arguments.\r\n",
            ),
            ("\r\n", ""),
            (
                "v7 LOGIN alice s3cret\r\n",
                &format!("v7 OK [CAPABILITY {A_AUTH_CAPS}] Logged in\r\n"),
            ),
            ("v8 FETCH 1 FLAGS\r\n", "v8 BAD Select a mailbox first.\r\n"),
            ("v9 LOGIN alice s3cret\r\n", "v9 BAD Already logged in.\r\n"),
            ("v10 STARTTLS\r\n", "v10 BAD Already logged in.\r\n"),
            (
                "v11 SELECT Nope\r\n",
                "v11 NO [NONEXISTENT] Mailbox does not exist: Nope\r\n",
            ),
            ("v12 EXAMINE INBOX\r\n", ""),
        ],
    )
    .await;
    c.until_tag("v12").await;
    script(
        &mut c,
        &[
            ("v13 EXPUNGE\r\n", "v13 NO Mailbox is read-only.\r\n"),
            (
                "v14 FETCH 9 FLAGS\r\n",
                "v14 BAD Invalid message number.\r\n",
            ),
            (
                "v15 FETCH 1 BINARY[1]\r\n",
                "v15 BAD Malformed FETCH arguments.\r\n",
            ),
            ("v16 UID FETCH 99 FLAGS\r\n", "v16 OK Fetch completed.\r\n"),
            ("v17 CLOSE\r\n", "v17 OK Close completed.\r\n"),
            (
                "v18 FETCH 1 FLAGS\r\n",
                "v18 BAD Select a mailbox first.\r\n",
            ),
            (
                "v19 LOGOUT\r\n",
                "* BYE Logging out\r\nv19 OK Logout completed.\r\n",
            ),
        ],
    )
    .await;
    done.await.unwrap();
    let a = anomalies(&rig);
    assert!(a.contains(&AnomalyKind::InvalidTag));
    assert!(a.contains(&AnomalyKind::SyntaxError));
}

#[tokio::test(start_paused = true)]
async fn extension_verbs_disabled_when_not_advertised() {
    let mut p = imap_a();
    p.capabilities
        .authenticated
        .retain(|c| c != "IDLE" && c != "MOVE" && c != "UIDPLUS");
    let rig = Rig::new();
    let (mut c, done) = start_imap(p, &rig, tls(), ConnInfo::for_test());
    c.line().await;
    c.send("e1 LOGIN alice s3cret\r\n").await;
    c.until_tag("e1").await;
    c.send("e2 SELECT INBOX\r\n").await;
    c.until_tag("e2").await;
    script(
        &mut c,
        &[
            ("e3 IDLE\r\n", "e3 BAD Unknown command IDLE.\r\n"),
            ("e4 MOVE 1 Trash\r\n", "e4 BAD Unknown command MOVE.\r\n"),
            (
                "e5 UID MOVE 1 Trash\r\n",
                "e5 BAD Unknown command UID MOVE.\r\n",
            ),
            (
                "e6 UID EXPUNGE 1\r\n",
                "e6 BAD Unknown command UID EXPUNGE.\r\n",
            ),
            ("e7 COPY 1 Trash\r\n", "e7 OK Copy completed.\r\n"),
        ],
    )
    .await;
    drop(c);
    done.await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn literals_sync_nonsync_and_limits() {
    let rig = Rig::new();
    let (mut c, done) = start_imap(imap_a(), &rig, tls(), ConnInfo::for_test());
    c.line().await;
    script(
        &mut c,
        &[
            ("l1 LOGIN {5}\r\n", "+ OK\r\n"),
            ("alice {6}\r\n", "+ OK\r\n"),
            (
                "s3cret\r\n",
                &format!("l1 OK [CAPABILITY {A_AUTH_CAPS}] Logged in\r\n"),
            ),
            // LITERAL+: no continuation.
            ("l2 SELECT {5+}\r\nINBOX\r\n", ""),
        ],
    )
    .await;
    c.until_tag("l2").await;
    // Oversized synchronising literal: refused without a continuation.
    script(
        &mut c,
        &[(
            "l3 SEARCH SUBJECT {20000}\r\n",
            "l3 NO [TOOBIG] Literal larger than 16384 bytes.\r\n",
        )],
    )
    .await;
    // Oversized non-synchronising literal: data read and dropped, then refused.
    let mut big = b"l4 SEARCH SUBJECT {20000+}\r\n".to_vec();
    big.extend(std::iter::repeat_n(b'x', 20000));
    big.extend_from_slice(b"\r\n");
    c.send(&big).await;
    c.expect("l4 NO [TOOBIG] Literal larger than 16384 bytes.\r\n")
        .await;
    script(&mut c, &[("l5 NOOP\r\n", "l5 OK NOOP completed.\r\n")]).await;
    drop(c);
    done.await.unwrap();
    for k in rig.kinds() {
        if let MailboxEventKind::Command {
            verb,
            raw,
            literals,
            ..
        } = k
            && verb == "LOGIN"
        {
            assert_eq!(literals, 2);
            assert!(!String::from_utf8_lossy(&raw).contains("s3cret"));
        }
    }
    assert!(anomalies(&rig).contains(&AnomalyKind::OversizedLiteral));
}

#[tokio::test(start_paused = true)]
async fn literal_minus_rules_of_persona_b() {
    let rig = Rig::new();
    let (mut c, done) = start_imap(imap_b(), &rig, tls(), ConnInfo::for_test());
    c.line().await;
    c.send("t STARTTLS\r\n").await;
    c.line().await;
    // Small non-synchronising literal accepted under LITERAL-.
    c.send("b1 LOGIN {5+}\r\nalice {6+}\r\ns3cret\r\n").await;
    let r = c.until_tag("b1").await;
    assert!(r.ends_with("b1 OK LOGIN completed.\r\n"), "{r}");
    // Above 4096: rejected after reading the data.
    let mut m = b"b2 SEARCH SUBJECT {5000+}\r\n".to_vec();
    m.extend(std::iter::repeat_n(b'y', 5000));
    m.extend_from_slice(b"\r\n");
    c.send(&m).await;
    c.expect("b2 BAD Command Argument Error.\r\n").await;
    // Synchronising literal: the persona's continuation text.
    script(
        &mut c,
        &[(
            "b3 SELECT {5}\r\n",
            "+ Ready for additional command text.\r\n",
        )],
    )
    .await;
    c.send("INBOX\r\n").await;
    c.until_tag("b3").await;
    // Above literal_max as non-synchronising: the persona disconnects.
    c.send("b4 SEARCH SUBJECT {9000+}\r\n").await;
    c.expect("b4 BAD Command Argument Error.\r\n").await;
    assert!(c.closed().await);
    assert_eq!(done.await.unwrap().end_reason, EndReason::PolicyClose);
    assert!(anomalies(&rig).contains(&AnomalyKind::UnadvertisedNonSyncLiteral));
}

#[tokio::test(start_paused = true)]
async fn over_long_lines() {
    let rig = Rig::new();
    let (mut c, done) = start_imap(imap_a(), &rig, tls(), ConnInfo::for_test());
    c.line().await;
    let mut l = b"x1 NOOP ".to_vec();
    l.extend(std::iter::repeat_n(b'a', 9000));
    l.extend_from_slice(b"\r\n");
    c.send(&l).await;
    c.expect("* BAD Line too long.\r\n").await;
    script(&mut c, &[("x2 NOOP\r\n", "x2 OK NOOP completed.\r\n")]).await;
    drop(c);
    let s = done.await.unwrap();
    assert!(s.peak_buffered < 64 * 1024, "peak {}", s.peak_buffered);

    let rig = Rig::new();
    let (mut c, done) = start_imap(imap_b(), &rig, tls(), ConnInfo::for_test());
    c.line().await;
    let mut l = b"t1 NOOP ".to_vec();
    l.extend(std::iter::repeat_n(b'a', 5000));
    l.extend_from_slice(b"\r\n");
    c.send(&l).await;
    c.expect("t1 BAD Command Argument Error.\r\n").await;
    drop(c);
    done.await.unwrap();
    assert!(anomalies(&rig).contains(&AnomalyKind::OverLongLine));
}

#[tokio::test(start_paused = true)]
async fn bad_limit_closes() {
    let rig = Rig::new();
    let (mut c, done) = start_imap(imap_b(), &rig, tls(), ConnInfo::for_test());
    c.line().await;
    for i in 1..5 {
        c.send(format!("z{i} BOGUS\r\n")).await;
        c.expect(&format!("z{i} BAD Command Error.\r\n")).await;
    }
    c.send("z5 BOGUS\r\n").await;
    c.expect("z5 BAD Command Error.\r\n* BYE Connection is closed.\r\n")
        .await;
    assert!(c.closed().await);
    assert_eq!(done.await.unwrap().end_reason, EndReason::ErrorLimit);
}

#[tokio::test(start_paused = true)]
async fn command_too_large_closes() {
    let rig = Rig::new();
    let (mut c, done) = start_imap(imap_a(), &rig, tls(), ConnInfo::for_test());
    c.line().await;
    let mut m = b"c1 LOGIN".to_vec();
    for _ in 0..5 {
        m.extend_from_slice(b" {16000+}\r\n");
        m.extend(std::iter::repeat_n(b'q', 16000));
    }
    m.extend_from_slice(b"\r\n");
    c.send(&m).await;
    let rest = c.rest().await;
    assert!(rest.ends_with("* BYE Command too large.\r\n"), "{rest:?}");
    assert_eq!(done.await.unwrap().end_reason, EndReason::PolicyClose);
    assert!(anomalies(&rig).contains(&AnomalyKind::CommandTooLarge));
}

#[tokio::test(start_paused = true)]
async fn hostile_nesting_is_bounded() {
    let rig = Rig::new();
    let (mut c, done) = start_imap(imap_a(), &rig, tls(), ConnInfo::for_test());
    c.line().await;
    c.send("n1 LOGIN alice s3cret\r\nn2 SELECT INBOX\r\n").await;
    c.until_tag("n2").await;
    let deep = format!("n3 SEARCH {}ALL{}\r\n", "(".repeat(200), ")".repeat(200));
    c.send(deep).await;
    c.expect("* BYE Command too large.\r\n").await;
    assert!(c.closed().await);
    done.await.unwrap();
    assert!(anomalies(&rig).contains(&AnomalyKind::NestingTooDeep));
}

#[tokio::test(start_paused = true)]
async fn autologout_timer_and_session_limit() {
    let rig = Rig::new();
    let (mut c, done) = start_imap(imap_a(), &rig, tls(), ConnInfo::for_test());
    c.wait = Duration::from_secs(3600);
    c.line().await;
    let start = tokio::time::Instant::now();
    c.expect("* BYE Disconnected for inactivity.\r\n").await;
    assert!(c.closed().await);
    assert!(start.elapsed() >= Duration::from_secs(60));
    assert_eq!(
        done.await.unwrap().end_reason,
        EndReason::Timeout {
            state: "not_authenticated".into()
        }
    );

    let mut p = imap_a();
    p.limits.session.max_secs = 5;
    let rig = Rig::new();
    let (mut c, done) = start_imap(p, &rig, tls(), ConnInfo::for_test());
    c.line().await;
    let start = tokio::time::Instant::now();
    for i in 0..2 {
        tokio::time::sleep(Duration::from_secs(2)).await;
        c.send(format!("k{i} NOOP\r\n")).await;
        c.line().await;
    }
    // Activity keeps the idle timer fresh, but the session cap still ends it.
    let rest = c.rest().await;
    assert!(start.elapsed() <= Duration::from_secs(6));
    assert!(
        rest.ends_with("* BYE Disconnected for inactivity.\r\n"),
        "{rest:?}"
    );
    assert_eq!(done.await.unwrap().end_reason, EndReason::SessionLimit);
}

#[tokio::test(start_paused = true)]
async fn early_talker_rejected_and_shutdown() {
    let mut p = imap_a();
    p.greeting.delay_ms = 500;
    p.greeting.early_talker = ViolationAction::Reject {
        reply: serde_yaml_ng::from_str::<ImapReply>(
            "{ line: \"BYE Protocol violation.\", close: true }",
        )
        .unwrap(),
    };
    let rig = Rig::new();
    let (mut c, done) = start_imap(p, &rig, tls(), ConnInfo::for_test());
    c.send("a1 CAPABILITY\r\n").await;
    c.expect("* BYE Protocol violation.\r\n").await;
    assert!(c.closed().await);
    assert_eq!(done.await.unwrap().end_reason, EndReason::PolicyClose);
    assert!(anomalies(&rig).contains(&AnomalyKind::EarlyTalker));

    let rig = Rig::new();
    let (mut c, done) = start_imap(imap_a(), &rig, tls(), ConnInfo::for_test());
    c.line().await;
    rig.shutdown.cancel();
    c.expect("* BYE Server shutting down.\r\n").await;
    assert_eq!(done.await.unwrap().end_reason, EndReason::Shutdown);
}

#[tokio::test(start_paused = true)]
async fn bare_lf_is_accepted_or_not_per_persona() {
    let rig = Rig::new();
    let (mut c, done) = start_imap(imap_a(), &rig, tls(), ConnInfo::for_test());
    c.line().await;
    script(&mut c, &[("f1 NOOP\n", "f1 OK NOOP completed.\r\n")]).await;
    drop(c);
    done.await.unwrap();
    assert!(anomalies(&rig).contains(&AnomalyKind::BareLfLineEnding));

    // CRLF only: the LF is part of the line, which ends at the next CRLF.
    let rig = Rig::new();
    let (mut c, done) = start_imap(imap_b(), &rig, tls(), ConnInfo::for_test());
    c.line().await;
    script(
        &mut c,
        &[("f1 NOOP\nf2 NOOP\r\n", "f1 BAD Command Argument Error.\r\n")],
    )
    .await;
    drop(c);
    done.await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn every_connection_ends_with_profile_and_end_events() {
    let rig = Rig::new();
    let (mut c, done) = start_imap(imap_a(), &rig, tls(), ConnInfo::for_test());
    c.line().await;
    c.send("p1 ID (\"name\" \"probe\" \"version\" NIL)\r\np2 capability\r\n")
        .await;
    c.until_tag("p2").await;
    drop(c);
    let s = done.await.unwrap();
    assert_eq!(s.end_reason, EndReason::ClientClosed);
    let kinds = rig.kinds();
    let n = kinds.len();
    let MailboxEventKind::ClientProfile(p) = &kinds[n - 2] else {
        panic!("{:?}", kinds[n - 2])
    };
    assert_eq!(
        p.pre_auth_verbs,
        vec!["ID".to_string(), "CAPABILITY".to_string()]
    );
    assert!(p.lowercase_verbs);
    assert_eq!(
        p.id.as_ref().unwrap()[0],
        ("name".to_string(), Some("probe".to_string()))
    );
    assert!(matches!(
        kinds[n - 1],
        MailboxEventKind::SessionEnd(EndReason::ClientClosed)
    ));
}
