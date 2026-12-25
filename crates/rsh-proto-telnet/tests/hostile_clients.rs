//! The session limit holds against a client that always has bytes ready, and a password typed
//! without its line end stays in the events.

mod common;
#[path = "common/ready.rs"]
mod ready;

use std::sync::Arc;

use common::*;
use ready::{ReadyIo, must_end};
use rsh_base::ConnInfo;
use rsh_proto_telnet::{EndReason, EventLog, TelnetEventKind, TelnetServices, serve_connection};

#[test]
fn a_client_with_bytes_always_ready_meets_the_session_limit() {
    for (first, pattern) in [
        (b"".as_slice(), b"AAAAAAAAAAAAAAAA".as_slice()),
        (b"", b"\xff\xf1"),
        (b"\xff\xfa\x18", b"AAAA"),
        (b"", b"\xff\xfb\x63\xff\xfc\x63"),
        (b"admin\r\nhunter2\r\n", b"help\r\n"),
    ] {
        for persona in [quick_heron, wren] {
            let end = must_end(move || async move {
                let mut p = persona();
                p.limits.session_secs = 1;
                p.limits.max_input_bytes = u64::MAX;
                let svc = TelnetServices::new()
                    .with_observer(Arc::new(EventLog::new(10)))
                    .with_auth_policy(Arc::new(TestAuth::default()))
                    .with_backend(Arc::new(shell()));
                let io = ReadyIo::new(first, pattern);
                let env = Arc::new(TokioEnv::new());
                serve_connection(io, ConnInfo::for_test(), Arc::new(p), Arc::new(svc), env)
                    .await
                    .expect("session")
                    .end_reason
            });
            assert!(
                matches!(end, EndReason::SessionLimit | EndReason::OverLongLine),
                "{pattern:?}: {end:?}"
            );
        }
    }
}

#[tokio::test]
async fn a_password_without_its_line_end_is_not_lost() {
    let mut h = start(quick_heron());
    h.client.read_until(b"ogin: ").await;
    h.client.send(b"bob\r\n").await;
    h.client.read_until(b"assword: ").await;
    h.client.send(b"S3kretX").await;
    h.client.read_for(50).await;
    let (_, events) = h.finish().await;
    // At a password prompt it is a credential, and no line event shows it.
    let creds = credentials(&events);
    assert_eq!(creds.len(), 1, "{events:?}");
    assert_eq!(password(&creds[0].0), "S3kretX");
    let seen = events.iter().any(|e| {
        matches!(&e.kind, TelnetEventKind::Line { raw, redacted: false, .. } if raw == b"S3kretX")
    });
    assert!(!seen, "{events:?}");
}

/// The grace bounds what is read once the client is found gone: time, then bytes.
#[tokio::test]
async fn the_grace_bounds_what_is_read_from_a_client_that_left() {
    let mut sent = b"admin\r\n".to_vec();
    for _ in 0..300 {
        sent.extend_from_slice(&[b'x'; 150]);
        sent.extend_from_slice(b"\r\n");
    }
    let kept = |edit: fn(&mut rsh_proto_telnet::TelnetPersona)| {
        let sent = sent.clone();
        async move {
            let mut p = quick_heron();
            p.limits.read_buffer = 512;
            edit(&mut p);
            let mut h = start(p);
            h.client.read_until(b"ogin: ").await;
            h.client.send(&sent).await;
            let (_, events) = h.finish().await;
            events
                .iter()
                .filter(|e| matches!(e.kind, TelnetEventKind::Line { .. }))
                .count()
        }
    };
    let all = kept(|_| ()).await;
    let no_time = kept(|p| p.limits.close_grace_ms = 0).await;
    let few_bytes = kept(|p| p.limits.close_grace_bytes = 4096).await;
    assert!(no_time < all, "{no_time} of {all}");
    assert!(few_bytes < all, "{few_bytes} of {all}");
}

/// Server side of a connection that notes the largest single write: the engine writes its
/// whole queue at once, so this is how much output it had buffered.
struct Measured {
    io: tokio::io::DuplexStream,
    largest: Arc<std::sync::atomic::AtomicUsize>,
}

impl tokio::io::AsyncRead for Measured {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.io).poll_read(cx, buf)
    }
}

impl tokio::io::AsyncWrite for Measured {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        self.largest
            .fetch_max(buf.len(), std::sync::atomic::Ordering::Relaxed);
        std::pin::Pin::new(&mut self.io).poll_write(cx, buf)
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.io).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.io).poll_shutdown(cx)
    }
}

/// Sends `chunks` to a captured persona, one write each, and returns the bytes the engine
/// wrote in all and at once.
async fn flood(
    dir: &str,
    edit: fn(&mut rsh_proto_telnet::TelnetPersona),
    chunks: Vec<Vec<u8>>,
) -> (u64, usize) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let path = format!(
        "{}/tests/fixtures/{dir}/persona.yaml",
        env!("CARGO_MANIFEST_DIR")
    );
    let text = std::fs::read_to_string(path).expect("persona readable");
    let mut p: rsh_proto_telnet::TelnetPersona =
        serde_yaml_ng::from_str(&text).expect("persona parses");
    edit(&mut p);
    p.validate().expect("persona validates");
    let (client, server) = tokio::io::duplex(1 << 16);
    let largest = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let io = Measured {
        io: server,
        largest: largest.clone(),
    };
    let svc = TelnetServices::new()
        .with_auth_policy(Arc::new(TestAuth::default()))
        .with_backend(Arc::new(shell()));
    let task = tokio::spawn(serve_connection(
        io,
        ConnInfo::for_test(),
        Arc::new(p),
        Arc::new(svc),
        Arc::new(TokioEnv::new()),
    ));
    let (mut rd, mut wr) = tokio::io::split(client);
    let reader = tokio::spawn(async move {
        let mut buf = [0u8; 4096];
        while matches!(rd.read(&mut buf).await, Ok(n) if n > 0) {}
    });
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    for c in chunks {
        wr.write_all(&c).await.expect("written");
        tokio::time::sleep(std::time::Duration::from_millis(1)).await;
    }
    tokio::time::sleep(std::time::Duration::from_secs(1)).await;
    wr.shutdown().await.expect("closed");
    let summary = task.await.expect("no panic").expect("session");
    reader.await.expect("reader");
    (
        summary.bytes_out,
        largest.load(std::sync::atomic::Ordering::Relaxed),
    )
}

/// A long line of control characters and then the reprint character over and over must not
/// turn a few kilobytes of input into megabytes of output, before the first prompt, at it,
/// or one read at a time.
#[tokio::test(start_paused = true)]
async fn a_reprint_flood_is_bounded() {
    let mut line = vec![0x01u8; 4095];
    line.extend(std::iter::repeat_n(0x12u8, 30_000));
    // At the prompt (BusyBox needs no negotiation; inetutils below answers it first).
    let (all, at_once) = flood(
        "captured-busybox-telnetd-1.37.0",
        |_| {},
        vec![[vec![IAC, DO, 1], line.clone()].concat()],
    )
    .await;
    // The line itself was echoed: the flood did reach the terminal.
    assert!((8_000..200_000).contains(&all), "{all} bytes written");
    assert!(at_once < 64_000, "{at_once} bytes in one write");

    // Typed before the negotiation is over: echoed when the prompt is shown.
    let refuse =
        |options: &[u8]| -> Vec<u8> { options.iter().flat_map(|o| [IAC, WONT, *o]).collect() };
    let first = [
        vec![IAC, DO, 1, IAC, DONT, 38],
        refuse(&[24, 32, 35, 39, 36]),
    ]
    .concat();
    let (all, at_once) = flood(
        "captured-inetutils-telnetd-2.6",
        |_| {},
        // The answers to what the server asks next.
        vec![line.clone(), first, refuse(&[1, 31])],
    )
    .await;
    assert!((8_000..200_000).contains(&all), "{all} bytes written");
    assert!(at_once < 64_000, "{at_once} bytes in one write");

    // Each reprint in a read of its own is what a real terminal writes in full; the engine
    // stops after `limits.reprint_max_bytes`.
    let mut chunks = vec![[vec![IAC, DO, 1], vec![b'a'; 2000]].concat()];
    chunks.extend(std::iter::repeat_n(vec![0x12u8], 300));
    let (all, at_once) = flood(
        "captured-busybox-telnetd-1.37.0",
        |p| p.limits.reprint_max_bytes = 100_000,
        chunks,
    )
    .await;
    assert!((90_000..150_000).contains(&all), "{all} bytes written");
    assert!(at_once < 64_000, "{at_once} bytes in one write");
}
