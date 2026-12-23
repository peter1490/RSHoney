//! The session backend: output conversion, escaping, notifications, raw mode, back-pressure.

mod common;

use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use common::*;
use rsh_base::BoxFuture;
use rsh_proto_telnet::{
    BackendContext, BackendExit, BackendExitReason, BackendInput, BackendIo, EndReason, InputMode,
    RefusingBackend, ScriptedBackend, SessionBackend, Stage, TelnetEventKind,
};

async fn login_heron(h: &mut Harness) {
    h.client.read_until(b"heron login: ").await;
    h.client.send(b"admin\rhunter2\r").await;
}

#[tokio::test(start_paused = true)]
async fn output_is_converted_and_escaped_per_persona() {
    // Heron: bare LF -> CR LF, bare CR as is; 0xFF doubled.
    let mut h = start(quick_heron());
    login_heron(&mut h).await;
    h.client.read_until(b"$ ").await;
    h.client.send(b"bin\r").await;
    assert_eq!(
        show(&h.client.read_until(b"$ ").await),
        show(b"\xff\xff\x01\rX\r\n$ ")
    );
    h.finish().await;

    // Wren: bare CR -> CR NUL as well.
    let mut h = start(wren());
    h.client.read_until(b"User Name: ").await;
    h.client.send(b"admin\r\nhunter2\r\nen-secret\r\n").await;
    h.client.read_until(b"$ ").await;
    h.client.send(b"bin\r\n").await;
    let got = h.client.read_until(b"$ ").await;
    assert_eq!(show(&got), show(b"bin\r\n\xff\xff\x01\r\0X\r\n$ "));
    let (summary, _) = h.finish().await;
    assert!(summary.backend_bytes_out > 0);
}

#[tokio::test(start_paused = true)]
async fn refusing_backend() {
    let refuse = Arc::new(RefusingBackend {
        message: Bytes::from_static(b"no shell for you\n"),
    });
    let mut h = start_with(quick_heron(), shell(), Some(refuse));
    login_heron(&mut h).await;
    let (summary, events, out) = h.wait_end().await;
    assert!(
        out.ends_with(b"Welcome to HeronOS, admin.\r\nno shell for you\r\n\r\nsigned off\r\n"),
        "{}",
        show(&out)
    );
    assert_eq!(
        summary.end_reason,
        EndReason::BackendExit(BackendExitReason::Refused)
    );
    assert!(events.iter().any(|e| matches!(
        &e.kind,
        TelnetEventKind::BackendExit {
            reason: BackendExitReason::Refused,
            bytes_out: 17,
            ..
        }
    )));
}

#[tokio::test(start_paused = true)]
async fn terminal_notifications_and_interrupts_reach_the_backend() {
    let mut h = start(quick_heron());
    login_heron(&mut h).await;
    h.client.read_until(b"$ ").await;
    let mut b = vec![IAC, WILL, 31, IAC, SB, 31, 0, 120, 0, 50, IAC, SE];
    b.extend_from_slice(&[IAC, WILL, 24]);
    h.client.send(&b).await;
    h.client.read_until(&[IAC, SB, 24, 1, IAC, SE]).await;
    h.client
        .send(&[IAC, SB, 24, 0, b'V', b'T', b'2', b'2', b'0', IAC, SE])
        .await;
    h.client.send(&[IAC, 244, IAC, 243, IAC, 236]).await; // IP, BRK, EOF
    h.client.send(b"exit\r").await;
    let backend = h.backend.clone();
    let (summary, _, _) = h.wait_end().await;
    assert_eq!(
        summary.end_reason,
        EndReason::BackendExit(BackendExitReason::Closed)
    );
    let rec = backend.recorded.lock().unwrap().clone();
    assert_eq!(
        rec,
        [
            BackendInput::WindowSize {
                cols: 120,
                rows: 50
            },
            BackendInput::TerminalType("VT220".into()),
            BackendInput::Interrupt,
            BackendInput::Break,
            BackendInput::EndOfFile,
            BackendInput::Line(Bytes::from_static(b"exit")),
        ]
    );
}

#[tokio::test(start_paused = true)]
async fn raw_mode_hands_bytes_to_the_backend_and_still_records_lines() {
    let mut p = quick_heron();
    p.session.input_mode = InputMode::Raw;
    let backend = ScriptedBackend {
        echo_raw: true,
        ..shell()
    };
    let mut h = start_with(p, backend.clone(), None);
    login_heron(&mut h).await;
    h.client.read_until(b"$ ").await;
    h.client.send(b"i").await;
    tokio::time::sleep(Duration::from_millis(10)).await;
    h.client.send(b"d\r").await;
    let got = h.client.read_until(b"$ ").await;
    // The backend echoes; the engine does not.
    assert_eq!(show(&got), show(b"id\ruid=0(root) gid=0(root)\r\n$ "));
    let (_, events) = h.finish().await;
    let rec = backend.recorded.lock().unwrap().clone();
    assert_eq!(
        rec,
        [
            BackendInput::Data(Bytes::from_static(b"i")),
            BackendInput::Data(Bytes::from_static(b"d\r")),
            // The client closed: the backend is told and given the time to finish.
            BackendInput::Eof,
        ]
    );
    let session_line = events.iter().find_map(|e| match &e.kind {
        TelnetEventKind::Line {
            stage: Stage::Session,
            edited,
            arrivals,
            ..
        } => Some((edited.clone(), *arrivals)),
        _ => None,
    });
    assert_eq!(session_line, Some((b"id".to_vec(), 2)));
}

/// A backend that never reads its input.
struct Stuck;

impl SessionBackend for Stuck {
    fn run(&self, _ctx: BackendContext, io: BackendIo) -> BoxFuture<'static, BackendExit> {
        Box::pin(async move {
            let _keep = io;
            std::future::pending::<()>().await;
            BackendExit::Closed
        })
    }
}

#[tokio::test(start_paused = true)]
async fn back_pressure_stops_reading_when_the_backend_lags() {
    let mut h = start_with(quick_heron(), shell(), Some(Arc::new(Stuck)));
    login_heron(&mut h).await;
    h.client.read_until(b"admin.\r\n").await;
    let total = 200_000usize;
    let line = b"ls -la /tmp\r";
    let mut flood = Vec::with_capacity(total);
    while flood.len() < total {
        flood.extend_from_slice(line);
    }
    let (mut rd, mut wr) = tokio::io::split(h.client.io);
    let writer = tokio::spawn(async move {
        use tokio::io::AsyncWriteExt;
        let _ = wr.write_all(&flood).await;
        wr
    });
    tokio::time::sleep(Duration::from_secs(5)).await;
    assert!(!writer.is_finished(), "the engine must stop reading");
    h.shutdown.cancel();
    let summary = h.task.await.unwrap().unwrap();
    assert_eq!(summary.end_reason, EndReason::Shutdown);
    // Bounded: the pipe (64 KiB) plus what the engine held, far less than what was sent.
    assert!(summary.bytes_in < 120_000, "read {}", summary.bytes_in);
    let mut sink = Vec::new();
    use tokio::io::AsyncReadExt;
    let _ = rd.read_to_end(&mut sink).await;
    writer.abort();
}
