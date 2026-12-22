//! The session limit holds against a client that sends a byte now and then, one that always
//! has bytes ready, and one that never stops uploading. Refused passwords are recorded.

mod common;
#[path = "common/ready.rs"]
mod ready;

use std::sync::Arc;
use std::time::Duration;

use common::*;
use ready::{ReadyIo, must_end};
use rsh_base::{AuthDecision, CapturedSecret, ConnInfo};
use rsh_proto_ftp::{EndReason, EventLog, FtpEventKind, FtpPersona, OverCap, serve_connection};
use tokio::io::AsyncWriteExt;
use tokio::time::Instant;

fn one_second() -> FtpPersona {
    let mut p = persona("kestrel");
    p.limits.max_session_secs = 1;
    p.limits.max_session_input_bytes = u64::MAX;
    p
}

#[test]
fn a_client_with_bytes_always_ready_meets_the_session_limit() {
    let login = b"USER alice\r\nPASS wonderland\r\n".as_slice();
    for (first, pattern) in [
        (b"".as_slice(), b"NOOP\r\n".as_slice()),
        (b"", b"AAAAAAAAAAAAAAAA"),
        (login, b"PWD\r\n"),
    ] {
        let end = must_end(move || async move {
            let (svc, _) = services("kestrel");
            let svc = svc.with_observer(Arc::new(EventLog::new(10)));
            let io = ReadyIo::new(first, pattern);
            let p = Arc::new(one_second());
            serve_connection(io, ConnInfo::for_test(), p, Arc::new(svc), env())
                .await
                .expect("session")
                .end_reason
        });
        assert_eq!(end, EndReason::SessionLimit, "{pattern:?}");
    }
}

#[tokio::test(start_paused = true)]
async fn a_byte_now_and_then_does_not_extend_the_session() {
    for (login_secs, want) in [(None, 60), (Some(20), 20)] {
        let mut p = persona("kestrel");
        p.limits.max_session_secs = 60;
        p.timeouts.idle_secs = 30;
        p.timeouts.login_secs = login_secs;
        let (svc, _) = services("kestrel");
        let (mut c, task) = start(Arc::new(p), svc, loopback_conn(), env());
        c.reply().await;
        let t0 = Instant::now();
        while !task.is_finished() && t0.elapsed() < Duration::from_secs(200) {
            c.send(b"N").await;
            tokio::time::sleep(Duration::from_secs(5)).await;
        }
        let took = t0.elapsed().as_secs();
        assert!((want..=want + 5).contains(&took), "{took} s, limit {want}");
    }
}

#[tokio::test]
async fn an_endless_upload_meets_the_session_limit() {
    let mut p = one_second();
    p.limits.max_session_secs = 3;
    p.transfer.over_cap = OverCap::Truncate;
    let (svc, probes) = services("kestrel");
    let (mut c, task) = start(Arc::new(p), svc, loopback_conn(), env());
    c.reply().await;
    login_alice(&mut c).await;
    c.cmd("TYPE I").await;
    let mut data = data_connect(pasv_port(&c.cmd("PASV").await)).await;
    assert!(c.cmd("STOR endless.bin").await.starts_with("150 "));
    let feed = tokio::spawn(async move { while data.write_all(&[7; 65536]).await.is_ok() {} });
    let summary = tokio::time::timeout(Duration::from_secs(20), task)
        .await
        .expect("the upload outlived the session limit")
        .expect("task")
        .expect("session");
    assert_eq!(summary.end_reason, EndReason::SessionLimit);
    feed.await.expect("feeder");
    let complete = probes.kinds().into_iter().find_map(|k| match k {
        FtpEventKind::Upload { outcome, .. } => Some(outcome.complete),
        _ => None,
    });
    assert_eq!(complete, Some(false), "the cut upload is still reported");
}

#[tokio::test]
async fn refused_passwords_are_recorded() {
    let tls_first = {
        let mut p = persona("kestrel");
        p.tls.as_mut().expect("tls").require_before_login = true;
        p
    };
    for (persona, script, user) in [
        (persona("kestrel"), "PASS S3kretX\r\n", None),
        (
            persona("kestrel"),
            "USER bob\r\nPASS a\r\nPASS S3kretX\r\n",
            Some("bob"),
        ),
        (
            persona("kestrel"),
            "USER alice\r\nPASS wonderland\r\nPASS S3kretX\r\n",
            Some("alice"),
        ),
        (tls_first, "USER bob\r\nPASS S3kretX\r\n", Some("bob")),
    ] {
        let (svc, probes) = services("kestrel");
        let (mut c, task) = start(Arc::new(persona), svc, loopback_conn(), env());
        c.reply().await;
        for line in script.split_inclusive('\n') {
            c.cmd(line.trim_end()).await;
        }
        drop(c);
        let summary = task.await.expect("task").expect("session");
        let last = probes
            .kinds()
            .into_iter()
            .filter_map(|k| match k {
                FtpEventKind::Credential {
                    credential,
                    decision,
                    ..
                } => Some((credential, decision)),
                _ => None,
            })
            .collect::<Vec<_>>();
        assert_eq!(summary.credentials as usize, last.len(), "{script:?}");
        let (credential, decision) = last.last().expect("credential event");
        assert_eq!(credential.username.as_deref(), user, "{script:?}");
        assert_eq!(*decision, AuthDecision::Reject);
        let want = CapturedSecret::Plaintext {
            password: "S3kretX".into(),
        };
        assert_eq!(credential.secret, want, "{script:?}");
    }
}

/// Seen on vsftpd 3.0.5 with `write_enable=YES`: `REST 20` before `STOR` on a file of 11 bytes
/// gives a file of 21 bytes with a hole, and `RMD .` fails.
#[tokio::test]
async fn an_upload_past_the_end_leaves_a_hole_and_the_working_directory_stays() {
    let (svc, _) = services("kestrel");
    let (mut c, task) = start(Arc::new(persona("kestrel")), svc, loopback_conn(), env());
    c.reply().await;
    login_alice(&mut c).await;
    c.cmd("TYPE I").await;
    for (rest, bytes) in [(0, b"0123456789a".as_slice()), (20, b"Z")] {
        c.cmd(&format!("REST {rest}")).await;
        let mut data = data_connect(pasv_port(&c.cmd("PASV").await)).await;
        c.cmd("STOR hole.bin").await;
        data.write_all(bytes).await.expect("data");
        drop(data);
        assert!(c.reply().await.starts_with("226 "));
    }
    let data = data_connect(pasv_port(&c.cmd("PASV").await)).await;
    c.cmd("RETR hole.bin").await;
    assert_eq!(read_all(data).await, b"0123456789a\0\0\0\0\0\0\0\0\0Z");
    c.reply().await;
    c.cmd("MKD d").await;
    c.cmd("CWD d").await;
    assert!(c.cmd("RMD .").await.starts_with('5'));
    assert!(c.cmd("RMD ../d").await.starts_with("250 "));
    c.cmd("QUIT").await;
    let _ = task.await;
}
