//! A client that sends everything and leaves, or that the server stops serving: what it had
//! sent is recorded, not answered and not run.

mod common;

use std::sync::Arc;
use std::time::Duration;

use common::*;
use rsh_base::{CapturedSecret, ConnInfo};
use rsh_proto_ftp::{AnomalyKind, EndReason, FtpEventKind, FtpPersona, FtpSummary};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// The greeting is read, `script` is sent in one write, and the client leaves.
async fn leave(persona: Arc<FtpPersona>, script: &[u8]) -> (Vec<FtpEventKind>, FtpSummary) {
    let (svc, probes) = services("kestrel");
    let (mut c, task) = start(persona, svc, ConnInfo::for_test(), env());
    c.reply().await;
    c.io.write_all(script).await.expect("client write");
    drop(c);
    let summary = task.await.expect("task").expect("session");
    (probes.kinds(), summary)
}

/// Each command: its line and whether it was served.
fn commands(events: &[FtpEventKind]) -> Vec<(String, bool)> {
    events
        .iter()
        .filter_map(|e| match e {
            FtpEventKind::Command { raw, served, .. } => {
                Some((String::from_utf8_lossy(raw).into_owned(), *served))
            }
            _ => None,
        })
        .collect()
}

/// Each password, and whether its line was served.
fn passwords(events: &[FtpEventKind]) -> Vec<(String, bool)> {
    events
        .iter()
        .filter_map(|e| match e {
            FtpEventKind::Credential {
                credential, served, ..
            } => match &credential.secret {
                CapturedSecret::Plaintext { password } => Some((password.clone(), *served)),
                _ => None,
            },
            _ => None,
        })
        .collect()
}

fn fs_changes(events: &[FtpEventKind]) -> usize {
    events
        .iter()
        .filter(|e| matches!(e, FtpEventKind::FsChange { .. }))
        .count()
}

#[tokio::test]
async fn every_line_of_a_client_that_left_is_recorded_and_not_run() {
    let script = b"USER alice\r\nPASS wonderland\r\nMKD one\r\nDELE notes.txt\r\n\
                   USER eve\r\nPASS second-secret\r\nPWD\r\n";
    let (events, summary) = leave(kestrel(), script).await;

    let lines = commands(&events);
    assert_eq!(
        lines.iter().map(|(l, _)| l.as_str()).collect::<Vec<_>>(),
        [
            "USER alice",
            "PASS ",
            "MKD one",
            "DELE notes.txt",
            "USER eve",
            "PASS ",
            "PWD"
        ]
    );
    // The reply to the first command finds the client gone: nothing behind it is run.
    assert!(lines.iter().skip(1).all(|(_, served)| !served), "{lines:?}");
    assert_eq!(fs_changes(&events), 0);
    assert_eq!(
        passwords(&events),
        [
            ("wonderland".to_owned(), false),
            ("second-secret".to_owned(), false)
        ]
    );
    let users: Vec<_> = events
        .iter()
        .filter_map(|e| match e {
            FtpEventKind::Credential { credential, .. } => credential.username.clone(),
            _ => None,
        })
        .collect();
    assert_eq!(users, ["alice", "eve"]);
    assert_eq!(summary.commands, 7);
    assert_eq!(summary.credentials, 2);
    assert!(
        matches!(summary.end_reason, EndReason::Io { .. }),
        "{:?}",
        summary.end_reason
    );
}

#[tokio::test]
async fn a_password_cut_off_by_the_close_is_a_credential_and_not_quoted() {
    let (events, _) = leave(kestrel(), b"USER alice\r\nPASS half-a-sec").await;
    assert_eq!(passwords(&events), [("half-a-sec".to_owned(), false)]);
    for event in &events {
        if let FtpEventKind::Anomaly { raw: Some(raw), .. } = event {
            assert!(!raw.windows(6).any(|w| w == b"half-a"), "{event:?}");
        }
    }
}

/// The stream ends inside a `PASS` while the server waits for it: the policy is not asked,
/// and the credential does not say it was served.
#[tokio::test]
async fn a_password_cut_off_while_the_server_waits_was_not_served() {
    let (svc, probes) = services("kestrel");
    let (mut c, task) = start(kestrel(), svc, ConnInfo::for_test(), env());
    c.reply().await;
    c.cmd("USER alice").await;
    c.send(b"PASS half-a-sec").await;
    drop(c);
    let _ = task.await.unwrap().unwrap();
    assert_eq!(
        passwords(&probes.kinds()),
        [("half-a-sec".to_owned(), false)]
    );
}

#[tokio::test]
async fn with_no_grace_only_what_was_received_is_recorded() {
    let mut p = persona("kestrel");
    p.limits.close_grace_ms = 0;
    // More than one read's worth of lines.
    let script = b"NOOP\r\n".repeat(2000);
    let (events, _) = leave(Arc::new(p), &script).await;
    let n = commands(&events).len();
    assert!((1..2000).contains(&n), "{n}");
}

#[tokio::test]
async fn reading_a_client_that_left_stops_at_the_byte_bound() {
    let mut p = persona("kestrel");
    p.limits.close_grace_bytes = 4096;
    let script = b"NOOP\r\n".repeat(8000);
    let (events, _) = leave(Arc::new(p), &script).await;
    let n = commands(&events).len();
    assert!((600..3000).contains(&n), "{n}");
}

#[tokio::test]
async fn an_endless_line_from_a_client_that_left_is_bounded() {
    let mut script = b"NOOP\r\nPASS ".to_vec();
    script.extend(std::iter::repeat_n(b'A', 60_000));
    let (events, _) = leave(kestrel(), &script).await;
    for (password, _) in passwords(&events) {
        assert!(password.len() <= 4096, "{}", password.len());
    }
}

#[tokio::test]
async fn lines_behind_quit_are_recorded_as_not_served() {
    let (svc, probes) = services("kestrel");
    let (mut c, task) = start(kestrel(), svc, ConnInfo::for_test(), env());
    c.reply().await;
    c.io.write_all(b"QUIT\r\nUSER alice\r\nPASS after-quit\r\n")
        .await
        .expect("client write");
    let mut rest = Vec::new();
    c.io.read_to_end(&mut rest).await.expect("client read");
    let summary = task.await.expect("task").expect("session");
    let events = probes.kinds();

    assert_eq!(summary.end_reason, EndReason::Quit);
    let lines = commands(&events);
    assert_eq!(
        lines,
        [
            ("QUIT".to_owned(), true),
            ("USER alice".to_owned(), false),
            ("PASS ".to_owned(), false)
        ]
    );
    assert_eq!(passwords(&events), [("after-quit".to_owned(), false)]);
}

proptest::proptest! {
    #![proptest_config(proptest::prelude::ProptestConfig::with_cases(64))]

    #[test]
    fn whatever_a_client_that_left_had_sent_is_handled(
        script in proptest::collection::vec(proptest::prelude::any::<u8>(), 0..2048),
    ) {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime");
        let (events, summary) = runtime.block_on(leave(kestrel(), &script));
        let seen = events
            .iter()
            .filter(|e| matches!(e, FtpEventKind::Command { .. }))
            .count();
        proptest::prop_assert_eq!(seen as u32, summary.commands);
    }
}

/// vsftpd goes on waiting for the data connection of a client that has closed its control
/// connection, and serves it (probed on the reference). The departure is reported when it
/// happens.
#[tokio::test]
async fn a_client_that_leaves_while_data_is_awaited_is_reported_at_once_and_still_served() {
    let (svc, probes) = services("kestrel");
    let (addr, _server) = serve_tcp(kestrel(), svc).await;
    let mut c = Client::new(tokio::net::TcpStream::connect(addr).await.expect("connect"));
    c.reply().await;
    login_alice(&mut c).await;
    let port = pasv_port(&c.cmd("PASV").await);
    c.send(b"LIST\r\nPWD\r\n").await;
    tokio::time::sleep(Duration::from_millis(50)).await;
    drop(c);
    let seen = |wanted: fn(&FtpEventKind) -> bool| {
        let probes = &probes;
        async move {
            for _ in 0..500 {
                if probes.kinds().iter().any(wanted) {
                    return true;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            false
        }
    };
    let left = |k: &FtpEventKind| {
        matches!(
            k,
            FtpEventKind::Anomaly {
                kind: AnomalyKind::LeftAwaitingData,
                ..
            }
        )
    };
    assert!(
        seen(left).await,
        "not reported while the data connection is awaited"
    );
    let listing = read_all(data_connect(port).await).await;
    assert!(!listing.is_empty());
    let ended = |k: &FtpEventKind| matches!(k, FtpEventKind::SessionEnd(_));
    assert!(seen(ended).await, "the session did not end");
    let lines = commands(&probes.kinds());
    assert!(lines.iter().any(|(l, _)| l == "PWD"), "{lines:?}");
}
