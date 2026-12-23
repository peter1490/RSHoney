//! A client that sends everything and leaves, or that the server stops serving: what it had
//! sent is recorded, not answered and not run.

mod common;

use common::*;
use rsh_base::{AuthDecision, CapturedSecret, ConnInfo};
use rsh_proto_mailbox::{
    AnomalyKind, EndReason, ImapPersona, MailStore, MailboxEventKind, MailboxSummary, Pop3Persona,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// `script` is sent in one write and the client leaves without waiting for anything, so that
/// the greeting already finds it gone.
async fn leave_pop3(persona: Pop3Persona, script: &[u8]) -> (Rig, MailboxSummary) {
    let rig = Rig::new();
    let (mut c, task) = start_pop3(persona, &rig, None, ConnInfo::for_test());
    c.io.write_all(script).await.expect("client write");
    drop(c);
    (rig, task.await.expect("session"))
}

async fn leave_imap(persona: ImapPersona, script: &[u8]) -> (Rig, MailboxSummary) {
    let rig = Rig::new();
    let (mut c, task) = start_imap(persona, &rig, None, ConnInfo::for_test());
    c.io.write_all(script).await.expect("client write");
    drop(c);
    (rig, task.await.expect("session"))
}

/// The raw bytes of each command event.
fn commands(rig: &Rig) -> Vec<String> {
    rig.kinds()
        .iter()
        .filter_map(|k| match k {
            MailboxEventKind::Command { raw, .. } => {
                Some(String::from_utf8_lossy(raw).into_owned())
            }
            _ => None,
        })
        .collect()
}

/// Each captured password: user, password, and what was decided.
fn passwords(rig: &Rig) -> Vec<(String, String, AuthDecision)> {
    credentials(rig)
        .into_iter()
        .filter_map(|(c, d)| match c.secret {
            CapturedSecret::Plaintext { password } => {
                Some((c.username.unwrap_or_default(), password, d))
            }
            _ => None,
        })
        .collect()
}

/// Everything behind the first command that could not be answered is after the marker.
fn index_of_marker(rig: &Rig) -> usize {
    rig.kinds()
        .iter()
        .position(|k| matches!(k, MailboxEventKind::Unanswered { .. }))
        .expect("an Unanswered event")
}

fn assert_no_secret_outside_credentials(rig: &Rig, secrets: &[&str]) {
    for kind in rig.kinds() {
        if matches!(kind, MailboxEventKind::Credential { .. }) {
            continue;
        }
        let text = serde_json::to_string(&kind).expect("serialises");
        for secret in secrets {
            assert!(!text.contains(secret), "{secret} in {text}");
        }
    }
}

const POP3_SCRIPT: &[u8] = b"USER alice\r\nPASS wonderland\r\nSTAT\r\nDELE 1\r\nQUIT\r\n\
                             USER eve\r\nPASS second-secret\r\nNOOP\r\n";

#[tokio::test]
async fn every_pop3_line_of_a_client_that_left_is_recorded_and_not_run() {
    let (rig, summary) = leave_pop3(pop3_a(), POP3_SCRIPT).await;
    assert_eq!(
        commands(&rig),
        [
            "USER alice",
            "PASS ***",
            "STAT",
            "DELE 1",
            "QUIT",
            "USER eve",
            "PASS ***",
            "NOOP"
        ]
    );
    // The greeting found the client gone: no password is put to the policy.
    assert_eq!(
        passwords(&rig),
        [
            (
                "alice".to_owned(),
                "wonderland".to_owned(),
                AuthDecision::Reject
            ),
            (
                "eve".to_owned(),
                "second-secret".to_owned(),
                AuthDecision::Reject
            ),
        ]
    );
    assert_eq!(summary.authenticated_as, None);
    assert_eq!(summary.commands, 8);
    assert_eq!(summary.credentials, 2);
    assert!(
        matches!(summary.end_reason, EndReason::Io { .. }),
        "{:?}",
        summary.end_reason
    );
    let marker = index_of_marker(&rig);
    let first_credential = rig
        .kinds()
        .iter()
        .position(|k| matches!(k, MailboxEventKind::Credential { .. }))
        .expect("a credential");
    assert!(marker < first_credential);
    assert_no_secret_outside_credentials(&rig, &["wonderland", "second-secret"]);
}

#[tokio::test]
async fn pop3_sasl_responses_a_client_sent_before_leaving_are_credentials() {
    let script = format!(
        "AUTH PLAIN\r\n{}\r\nAUTH LOGIN\r\n{}\r\n{}\r\nAUTH PLAIN {}\r\nNOOP\r\n",
        b64(b"\0alice\0wonderland"),
        b64(b"bob"),
        b64(b"second-secret"),
        b64(b"\0carol\0third-secret"),
    );
    let (rig, summary) = leave_pop3(pop3_a(), script.as_bytes()).await;
    let got: Vec<(String, String)> = passwords(&rig)
        .into_iter()
        .map(|(u, p, _)| (u, p))
        .collect();
    assert_eq!(
        got,
        [
            ("alice".to_owned(), "wonderland".to_owned()),
            ("bob".to_owned(), "second-secret".to_owned()),
            ("carol".to_owned(), "third-secret".to_owned()),
        ]
    );
    // A response line is not a command.
    assert_eq!(
        commands(&rig),
        ["AUTH PLAIN", "AUTH LOGIN", "AUTH PLAIN ***", "NOOP"]
    );
    assert_eq!(summary.credentials, 3);
    assert_no_secret_outside_credentials(
        &rig,
        &[
            "wonderland",
            "second-secret",
            "third-secret",
            &b64(b"\0carol\0third-secret"),
        ],
    );
}

#[tokio::test]
async fn a_pop3_password_cut_off_by_the_close_is_a_credential_and_not_quoted() {
    let (rig, _) = leave_pop3(pop3_a(), b"USER alice\r\nPASS half-a-sec").await;
    assert_eq!(
        passwords(&rig),
        [(
            "alice".to_owned(),
            "half-a-sec".to_owned(),
            AuthDecision::Reject
        )]
    );
    assert_no_secret_outside_credentials(&rig, &["half-a-sec"]);
}

#[tokio::test]
async fn pop3_lines_behind_the_one_that_ends_the_session_are_recorded() {
    let mut persona = pop3_a();
    persona.auth.max_failures = Some(1);
    let rig = Rig::new();
    let (mut c, task) = start_pop3(persona, &rig, None, ConnInfo::for_test());
    c.line().await;
    c.send(b"USER alice\r\nPASS wrong\r\nUSER eve\r\nPASS second-secret\r\n")
        .await;
    let answers = c.rest().await;
    assert_eq!(answers.matches("\r\n").count(), 3, "{answers}");
    let summary = task.await.expect("session");
    assert_eq!(summary.end_reason, EndReason::AuthFailureLimit);
    assert_eq!(
        passwords(&rig)
            .into_iter()
            .map(|(u, p, _)| (u, p))
            .collect::<Vec<_>>(),
        [
            ("alice".to_owned(), "wrong".to_owned()),
            ("eve".to_owned(), "second-secret".to_owned()),
        ]
    );
    assert!(rig.kinds().iter().any(|k| matches!(
        k,
        MailboxEventKind::Unanswered {
            reason: EndReason::AuthFailureLimit
        }
    )));
}

#[tokio::test]
async fn a_flood_behind_the_error_limit_is_counted_not_recorded_line_by_line() {
    let mut persona = imap_a();
    persona.errors.bad_limit = Some(3);
    let rig = Rig::new();
    let (mut c, task) = start_imap(persona, &rig, None, ConnInfo::for_test());
    c.line().await;
    let mut script = Vec::new();
    for i in 0..200 {
        script.extend_from_slice(format!("x{i} BOGUS\r\n").as_bytes());
    }
    script.extend_from_slice(b"y LOGIN alice wonderland\r\nz NOOP");
    c.send(&script).await;
    c.rest().await;
    let summary = task.await.expect("session");
    assert_eq!(summary.end_reason, EndReason::ErrorLimit);
    assert_eq!(summary.commands, 201);
    assert_eq!(commands(&rig).len(), 3);
    assert_eq!(passwords(&rig).len(), 1);
    let details: Vec<String> = rig
        .kinds()
        .iter()
        .filter_map(|k| match k {
            MailboxEventKind::Anomaly {
                kind: AnomalyKind::UnrecordedCommands,
                detail,
                ..
            } => Some(detail.clone()),
            _ => None,
        })
        .collect();
    assert_eq!(
        details,
        ["198 more commands received after the session ended"]
    );
    assert!(rig.events().len() < 20, "{}", rig.events().len());
}

#[tokio::test]
async fn a_half_closed_pop3_client_still_gets_its_answers() {
    let rig = Rig::new();
    let (mut c, task) = start_pop3(pop3_a(), &rig, None, ConnInfo::for_test());
    c.line().await;
    c.io.write_all(b"USER alice\r\nPASS s3cret\r\nSTAT\r\n")
        .await
        .expect("client write");
    c.io.shutdown().await.expect("half close");
    let answers = c.rest().await;
    assert_eq!(answers.matches("+OK").count(), 3, "{answers}");
    let summary = task.await.expect("session");
    assert_eq!(summary.end_reason, EndReason::ClientClosed);
    assert!(
        !rig.kinds()
            .iter()
            .any(|k| matches!(k, MailboxEventKind::Unanswered { .. }))
    );
}

#[tokio::test]
async fn every_imap_command_of_a_client_that_left_is_recorded_and_not_run() {
    let script = b"a LOGIN alice wonderland\r\nb SELECT INBOX\r\nc STORE 1 +FLAGS (\\Deleted)\r\n\
                   d EXPUNGE\r\ne CREATE Stolen\r\nf LOGIN eve second-secret\r\n\
                   g LOGIN {3}\r\nmal {12}\r\nthird-secret\r\nh UID FETCH 1 BODY[]\r\ni LOGOUT\r\n";
    let (rig, summary) = leave_imap(imap_a(), script).await;
    let lines = commands(&rig);
    assert_eq!(lines.len(), 9, "{lines:?}");
    assert_eq!(lines[0], "a LOGIN alice ***");
    assert_eq!(lines[5], "f LOGIN eve ***");
    assert_eq!(lines[6], "g LOGIN {3}\r\nmal ***");
    assert_eq!(lines[8], "i LOGOUT");
    let got = passwords(&rig);
    assert_eq!(
        got.iter()
            .map(|(u, p, _)| (u.as_str(), p.as_str()))
            .collect::<Vec<_>>(),
        [
            ("alice", "wonderland"),
            ("eve", "second-secret"),
            ("mal", "third-secret")
        ]
    );
    assert!(got.iter().all(|(_, _, d)| *d == AuthDecision::Reject));
    assert!(!rig.kinds().iter().any(|k| matches!(
        k,
        MailboxEventKind::FolderChanged { .. } | MailboxEventKind::FolderSelected { .. }
    )));
    assert!(
        rig.store
            .status("alice@example.test", "Stolen")
            .await
            .is_err()
    );
    assert_eq!(summary.commands, 9);
    assert_eq!(summary.authenticated_as, None);
    assert!(
        matches!(summary.end_reason, EndReason::Io { .. }),
        "{:?}",
        summary.end_reason
    );
    assert_no_secret_outside_credentials(&rig, &["wonderland", "second-secret", "third-secret"]);
}

#[tokio::test]
async fn what_was_served_before_the_client_was_seen_to_leave_stays_served() {
    // More than one read of input: the replies of the first are written, and fail, only when
    // the rest is asked for.
    let mut script = b"a LOGIN alice s3cret\r\n".to_vec();
    for _ in 0..1_500 {
        script.extend_from_slice(b"z NOOP\r\n");
    }
    script.extend_from_slice(b"b LOGIN eve second-secret\r\nc CREATE Stolen\r\n");
    let rig = Rig::new();
    let (mut c, task) = start_imap(imap_a(), &rig, None, ConnInfo::for_test());
    c.line().await;
    c.io.write_all(&script).await.expect("client write");
    drop(c);
    let summary = task.await.expect("session");
    let got = passwords(&rig);
    assert_eq!(got.len(), 2);
    assert!(matches!(got[0].2, AuthDecision::Accept { .. }));
    assert_eq!(got[1].2, AuthDecision::Reject);
    assert_eq!(summary.authenticated_as.as_deref(), Some("alice"));
    assert_eq!(summary.commands, 1_503);
    assert!(rig.store.status("alice", "Stolen").await.is_err());
    let lines = commands(&rig);
    assert_eq!(lines.last().map(String::as_str), Some("c CREATE Stolen"));
}

#[tokio::test]
async fn imap_sasl_responses_a_client_sent_before_leaving_are_credentials() {
    let script = format!(
        "a AUTHENTICATE PLAIN\r\n{}\r\nb AUTHENTICATE LOGIN\r\n{}\r\n{}\r\nc NOOP\r\n",
        b64(b"\0alice\0wonderland"),
        b64(b"bob"),
        b64(b"second-secret"),
    );
    let (rig, _) = leave_imap(imap_a(), script.as_bytes()).await;
    assert_eq!(
        passwords(&rig)
            .into_iter()
            .map(|(u, p, _)| (u, p))
            .collect::<Vec<_>>(),
        [
            ("alice".to_owned(), "wonderland".to_owned()),
            ("bob".to_owned(), "second-secret".to_owned()),
        ]
    );
    assert_eq!(
        commands(&rig),
        ["a AUTHENTICATE PLAIN", "b AUTHENTICATE LOGIN", "c NOOP"]
    );
    assert_no_secret_outside_credentials(&rig, &["wonderland", "second-secret"]);
}

#[tokio::test]
async fn an_imap_message_uploaded_by_a_client_that_left_reaches_the_sink_only() {
    let message = b"Subject: invoice\r\n\r\nplease pay\r\n";
    let mut script = b"a LOGIN alice s3cret\r\nb NOOP\r\n".to_vec();
    script.extend_from_slice(format!("c APPEND INBOX {{{}}}\r\n", message.len()).as_bytes());
    script.extend_from_slice(message);
    script.extend_from_slice(b"\r\nd NOOP\r\n");
    let (rig, _) = leave_imap(imap_a(), &script).await;
    let appended: Vec<(u64, bool)> = rig
        .kinds()
        .iter()
        .filter_map(|k| match k {
            MailboxEventKind::Appended {
                received, stored, ..
            } => Some((*received, *stored)),
            _ => None,
        })
        .collect();
    assert_eq!(appended, [(message.len() as u64, false)]);
    let kept = rig.sink.messages();
    assert_eq!(kept.len(), 1);
    assert_eq!(kept[0].data, message);
    let lines = commands(&rig);
    assert_eq!(lines.len(), 4, "{lines:?}");
    assert_eq!(lines[3], "d NOOP");
    assert_eq!(
        rig.store
            .status("alice", "INBOX")
            .await
            .expect("inbox")
            .messages,
        Rig::new()
            .store
            .status("alice", "INBOX")
            .await
            .expect("inbox")
            .messages
    );
}

#[tokio::test]
async fn an_imap_password_cut_off_by_the_close_is_a_credential_and_not_quoted() {
    let (rig, _) = leave_imap(imap_a(), b"a LOGIN alice half-a-sec").await;
    assert_eq!(
        passwords(&rig),
        [(
            "alice".to_owned(),
            "half-a-sec".to_owned(),
            AuthDecision::Reject
        )]
    );
    assert_no_secret_outside_credentials(&rig, &["half-a-sec"]);
}

#[tokio::test]
async fn a_client_that_left_is_read_within_the_close_limits() {
    let mut persona = pop3_a();
    persona.limits.session.close_grace_bytes = 64;
    let mut script = b"USER alice\r\n".to_vec();
    for _ in 0..5_000 {
        script.extend_from_slice(b"NOOP\r\n");
    }
    let (rig, summary) = leave_pop3(persona, &script).await;
    // What one read had brought, and the limit beyond it.
    assert!(commands(&rig).len() < 1_500, "{}", commands(&rig).len());
    assert!(summary.bytes_in <= 8192 + 64, "{}", summary.bytes_in);

    // A client that keeps sending without reading is left after the grace time.
    let mut persona = imap_a();
    persona.limits.session.close_grace_ms = 200;
    persona.limits.session.write_timeout_secs = 1;
    let rig = Rig::new();
    let (a, b) = tokio::io::duplex(64);
    let handler = std::sync::Arc::new(rig.services(None));
    let task = tokio::spawn(async move {
        rsh_proto_mailbox::imap::serve_connection(
            b,
            ConnInfo::for_test(),
            std::sync::Arc::new(persona),
            handler,
            env(),
        )
        .await
        .expect("valid persona")
    });
    let (mut r, mut w) = tokio::io::split(a);
    let mut greeting = [0u8; 8];
    r.read_exact(&mut greeting).await.expect("greeting");
    let writer = tokio::spawn(async move {
        while w.write_all(b"a NOOP\r\n").await.is_ok() {
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
    });
    let summary = tokio::time::timeout(std::time::Duration::from_secs(20), task)
        .await
        .expect("the session ends")
        .expect("session");
    writer.abort();
    assert!(
        matches!(summary.end_reason, EndReason::Io { .. }),
        "{:?}",
        summary.end_reason
    );
}
