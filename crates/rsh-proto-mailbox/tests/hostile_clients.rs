//! IMAP and POP3: the session limit holds against a client that sends a byte now and then and
//! one that always has bytes ready. Credentials of refused or cut attempts are recorded.

mod common;
#[path = "common/ready.rs"]
mod ready;

use std::sync::Arc;
use std::time::Duration;

use common::*;
use ready::{ReadyIo, must_end};
use rsh_base::{AuthDecision, CapturedSecret, ConnInfo};
use rsh_proto_mailbox::{
    EndReason, EventLog, ImapPersona, MailboxEventKind, Pop3Persona, imap, pop3,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
use tokio::time::Instant;

enum Side {
    Imap(Box<ImapPersona>),
    Pop3(Box<Pop3Persona>),
}

impl Side {
    fn limit(&mut self, secs: u64, idle: u64) {
        let l = match self {
            Self::Imap(p) => {
                p.timeouts.not_authenticated_secs = idle;
                &mut p.limits.session
            }
            Self::Pop3(p) => {
                p.timeouts.authorization_secs = idle;
                &mut p.limits.session
            }
        };
        l.max_secs = secs;
        l.max_input_bytes = u64::MAX;
    }

    async fn serve(self, io: impl rsh_base::Io, conn: ConnInfo, rig: &Rig) -> EndReason {
        let h = Arc::new(rig.services(None));
        match self {
            Self::Imap(p) => {
                imap::serve_connection(io, conn, Arc::new(*p), h, env())
                    .await
                    .expect("session")
                    .end_reason
            }
            Self::Pop3(p) => {
                pop3::serve_connection(io, conn, Arc::new(*p), h, env())
                    .await
                    .expect("session")
                    .end_reason
            }
        }
    }
}

fn imap(p: ImapPersona) -> Side {
    Side::Imap(Box::new(p))
}

fn pop3(p: Pop3Persona) -> Side {
    Side::Pop3(Box::new(p))
}

#[test]
fn a_client_with_bytes_always_ready_meets_the_session_limit() {
    for (is_imap, first, pattern) in [
        (true, b"".as_slice(), b"a NOOP\r\n".as_slice()),
        (true, b"", b"AAAAAAAAAAAA"),
        (
            true,
            b"a LOGIN alice s3cret\r\na SELECT INBOX\r\na IDLE\r\n",
            b"xxxxx",
        ),
        (false, b"USER alice\r\nPASS s3cret\r\n", b"NOOP\r\n"),
        (false, b"", b"AAAAAAAAAA"),
    ] {
        let end = must_end(move || async move {
            let mut side = if is_imap {
                imap(imap_ext())
            } else {
                pop3(pop3_a())
            };
            side.limit(1, 30);
            let mut rig = Rig::new();
            rig.log = EventLog::new(10);
            side.serve(ReadyIo::new(first, pattern), ConnInfo::for_test(), &rig)
                .await
        });
        assert_eq!(end, EndReason::SessionLimit, "{pattern:?}");
    }
}

#[tokio::test(start_paused = true)]
async fn a_byte_now_and_then_does_not_extend_the_session() {
    for mut side in [imap(imap_a()), pop3(pop3_a())] {
        side.limit(60, 30);
        let (mut c, s) = tokio::io::duplex(1 << 16);
        let t0 = Instant::now();
        let task =
            tokio::spawn(async move { side.serve(s, ConnInfo::for_test(), &Rig::new()).await });
        while !task.is_finished() && t0.elapsed() < Duration::from_secs(200) {
            let _ = c.write_all(b"N").await;
            tokio::time::sleep(Duration::from_secs(5)).await;
        }
        let took = t0.elapsed().as_secs();
        assert!((60..=65).contains(&took), "{took} s, limit 60");
        assert_eq!(task.await.expect("task"), EndReason::SessionLimit);
    }
}

/// Sends `script` line by line, closes, and returns what was recorded.
async fn record(side: Side, tls: bool, script: &str) -> Rig {
    let rig = Rig::new();
    let mut conn = ConnInfo::for_test();
    conn.tls = tls.then(tls_summary);
    let (mut c, s): (DuplexStream, _) = tokio::io::duplex(1 << 16);
    let client = async {
        for line in script.split_inclusive('\n') {
            tokio::time::sleep(Duration::from_secs(8)).await;
            let _ = c.write_all(line.as_bytes()).await;
        }
        tokio::time::sleep(Duration::from_secs(8)).await;
        let _ = c.shutdown().await;
        let _ = c.read_to_end(&mut Vec::new()).await;
    };
    tokio::join!(client, side.serve(s, conn, &rig));
    rig
}

#[tokio::test(start_paused = true)]
async fn credentials_of_refused_and_cut_attempts_are_recorded() {
    let ir = b64(b"\0bob\0S3kretX");
    let xo = b64(b"user=bob\x01auth=Bearer S3kretX\x01\x01");
    let ok = "a LOGIN alice s3cret\r\n";
    for (name, side, tls, script, user) in [
        (
            "IMAP LOGIN after login",
            imap(imap_a()),
            true,
            format!("{ok}a LOGIN bob S3kretX\r\n"),
            Some("bob"),
        ),
        (
            "IMAP PLAIN not offered",
            imap(imap_b()),
            false,
            format!("a AUTHENTICATE PLAIN {ir}\r\n"),
            Some("bob"),
        ),
        (
            "IMAP XOAUTH2 without the acknowledgement",
            imap(imap_a()),
            true,
            format!("a AUTHENTICATE XOAUTH2 {xo}\r\n"),
            Some("bob"),
        ),
        (
            "POP3 PASS without USER",
            pop3(pop3_a()),
            true,
            "PASS S3kretX\r\n".to_owned(),
            None,
        ),
        (
            "POP3 second PASS",
            pop3(pop3_a()),
            true,
            "USER bob\r\nPASS x\r\nPASS S3kretX\r\n".to_owned(),
            Some("bob"),
        ),
        (
            "POP3 PASS before STLS",
            pop3(pop3_b()),
            false,
            "USER bob\r\nPASS S3kretX\r\n".to_owned(),
            Some("bob"),
        ),
        (
            "POP3 PLAIN not offered",
            pop3(pop3_b()),
            false,
            format!("AUTH PLAIN {ir}\r\n"),
            Some("bob"),
        ),
    ] {
        let rig = record(side, tls, &script).await;
        let all = credentials(&rig);
        let (credential, decision) = all.last().unwrap_or_else(|| panic!("{name}: lost"));
        assert_eq!(credential.username.as_deref(), user, "{name}");
        let want = CapturedSecret::Plaintext {
            password: "S3kretX".into(),
        };
        assert_eq!(credential.secret, want, "{name}");
        assert_eq!(*decision, AuthDecision::Reject, "{name}");
    }
}

/// A response that is no credential is kept with its anomaly.
#[tokio::test(start_paused = true)]
async fn malformed_responses_are_kept() {
    let user = b64(b"bob");
    let two = b64(b"bob\0S3kretX");
    for (side, script, raw) in [
        (
            imap(imap_a()),
            format!("a AUTHENTICATE PLAIN\r\n{two}\r\n"),
            b"bob\0S3kretX".as_slice(),
        ),
        (
            imap(imap_a()),
            format!("a AUTHENTICATE LOGIN\r\n{user}\r\nS3kretX!\r\n"),
            b"S3kretX!",
        ),
        (
            pop3(pop3_a()),
            format!("AUTH LOGIN\r\n{user}\r\nS3kretX!\r\n"),
            b"S3kretX!",
        ),
    ] {
        let rig = record(side, true, &script).await;
        let kept = rig
            .kinds()
            .iter()
            .any(|k| matches!(k, MailboxEventKind::Anomaly { raw: Some(r), .. } if r == raw));
        assert!(kept, "{script:?}");
    }
}

/// A client that leaves after the user name still leaves the name.
#[tokio::test(start_paused = true)]
async fn a_user_name_without_a_password_is_recorded() {
    let script = format!("a AUTHENTICATE LOGIN\r\n{}\r\n", b64(b"bob"));
    let rig = record(imap(imap_a()), true, &script).await;
    let seen = rig.kinds().iter().any(
        |k| matches!(k, MailboxEventKind::AuthAborted { username: Some(u), .. } if u == "bob"),
    );
    assert!(seen);
}

/// IDLE looks for changes every few seconds. A line longer than the limit that pauses across
/// such a look is still one line: its end is not read as `DONE`.
#[tokio::test(start_paused = true)]
async fn an_over_long_line_in_idle_stays_one_line() {
    let mut p = imap_a();
    p.idle.poll_secs = 2;
    let long = "x".repeat(p.limits.line_max + 100);
    let (mut c, s) = tokio::io::duplex(1 << 20);
    let rig = Rig::new();
    let mut conn = ConnInfo::for_test();
    conn.tls = Some(tls_summary());
    let client = async {
        for part in [
            "a LOGIN alice s3cret\r\n",
            "a SELECT INBOX\r\n",
            "a IDLE\r\n",
            long.as_str(),
            "DONE\r\n",
            "a LOGOUT\r\n",
        ] {
            c.write_all(part.as_bytes()).await.expect("write");
            tokio::time::sleep(Duration::from_secs(9)).await;
        }
        let _ = c.read_to_end(&mut Vec::new()).await;
    };
    tokio::join!(client, imap(p).serve(s, conn, &rig));
    let ended = rig.kinds().into_iter().find_map(|k| match k {
        MailboxEventKind::Idle { ended_by, .. } => Some(ended_by),
        _ => None,
    });
    assert_eq!(ended.as_deref(), Some("other"));
}

/// A message that arrived in full is reported, whether the client leaves before the end of the
/// command, during the next message, or finishes it.
#[tokio::test(start_paused = true)]
async fn received_messages_are_reported_when_the_command_is_cut() {
    for (sent, want) in [
        ("a APPEND INBOX {5+}\r\nhello", vec![5]),
        ("a APPEND INBOX {5+}\r\nhello {9+}\r\nabc", vec![3, 5]),
        ("a APPEND INBOX {5+}\r\nhello\r\n", vec![5]),
    ] {
        let rig = Rig::new();
        let (mut c, done) = start_imap(imap_ext(), &rig, None, ConnInfo::for_test());
        c.line().await;
        c.send("l LOGIN alice s3cret\r\n").await;
        c.until_tag("l").await;
        c.send(sent).await;
        tokio::time::sleep(Duration::from_secs(1)).await;
        drop(c);
        done.await.expect("no panic");
        let mut got: Vec<u64> = rig
            .kinds()
            .into_iter()
            .filter_map(|k| match k {
                MailboxEventKind::Appended { received, .. } => Some(received),
                _ => None,
            })
            .collect();
        got.sort_unstable();
        assert_eq!(got, want, "{sent:?}");
    }
}

/// What COPY and MOVE add to the selected mailbox is announced and can be used at once.
#[tokio::test(start_paused = true)]
async fn copies_into_the_selected_mailbox_are_announced() {
    let rig = Rig::new();
    let (mut c, _done) = start_imap(imap_ext(), &rig, None, ConnInfo::for_test());
    c.line().await;
    for (cmd, want) in [
        ("LOGIN alice s3cret", "a OK "),
        ("CREATE T", "a OK "),
        ("APPEND T {5+}\r\nhello", "a OK "),
        ("SELECT T", "* 1 EXISTS\r\n"),
        ("COPY 1 T", "* 2 EXISTS\r\n"),
        ("SEARCH ALL", "* SEARCH 1 2\r\n"),
        ("MOVE 1 T", "* 1 EXPUNGE\r\n"),
        ("SEARCH ALL", "* SEARCH 1 2\r\n"),
    ] {
        c.send(format!("a {cmd}\r\n")).await;
        let r = c.until_tag("a").await;
        assert!(r.contains(want), "{cmd}: {r}");
        assert!(r.contains("a OK "), "{cmd}: {r}");
    }
}
