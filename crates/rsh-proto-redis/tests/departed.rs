//! A client that sends everything and leaves: a reply that cannot be written loses no command
//! and no credential that was already sent.

mod common;

use std::io::{Cursor, Read as _};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use common::*;
use rsh_proto_redis::{EndReason, RedisEventKind, RedisHandler, RedisSummary, serve_connection};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// A client whose writes are all received, and that takes no reply: every write fails, or,
/// with `hang`, never completes.
struct Gone {
    sent: Cursor<Vec<u8>>,
    hang: bool,
}

impl AsyncRead for Gone {
    fn poll_read(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let n = self.sent.read(buf.initialize_unfilled())?;
        buf.advance(n);
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for Gone {
    fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        _buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        if self.hang {
            Poll::Pending
        } else {
            Poll::Ready(Err(std::io::ErrorKind::BrokenPipe.into()))
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

/// `n` rounds of a write, a read and a password guess.
fn flood(n: usize) -> Vec<u8> {
    let mut out = encode(&[b"AUTH", b"alpha-pass"]);
    for i in 0..n {
        let key = format!("k{i}");
        out.extend(encode(&[b"SET", key.as_bytes(), b"value"]));
        out.extend(encode(&[b"GET", key.as_bytes()]));
        let guess = format!("guess-{i}");
        out.extend(encode(&[b"AUTH", guess.as_bytes()]));
    }
    out
}

async fn served(h: &Harness, sent: Vec<u8>, hang: bool) -> RedisSummary {
    let services: Arc<dyn RedisHandler> = h.services.clone();
    let env = h.env.clone();
    serve_connection(
        Gone {
            sent: Cursor::new(sent),
            hang,
        },
        remote(),
        alpha(),
        services,
        env,
    )
    .await
    .expect("served")
}

fn writes_seen(h: &Harness) -> usize {
    h.log
        .events()
        .iter()
        .filter(|e| {
            matches!(&e.kind, RedisEventKind::Command { name, .. } if name.text.as_deref() == Some("SET"))
        })
        .count()
}

// The clock is paused: the persona's delay after each refused guess costs no time.
#[tokio::test(start_paused = true)]
async fn a_client_that_has_gone_loses_nothing_it_sent() {
    let h = harness();
    let summary = served(&h, flood(3000), false).await;
    assert_eq!(summary.commands, 9001);
    assert_eq!(summary.credentials, 3001);
    assert_eq!(writes_seen(&h), 3000);
    assert_eq!(summary.end_reason, EndReason::ClientClosed);
    assert_eq!(summary.bytes_out, 0);
}

#[tokio::test(start_paused = true)]
async fn what_a_client_sent_is_run_when_it_reads_no_reply() {
    let h = harness();
    // Small enough to arrive in one read: nothing more is read from such a client.
    let summary = served(&h, flood(100), true).await;
    assert_eq!(summary.commands, 301);
    assert_eq!(summary.credentials, 101);
    assert_eq!(summary.end_reason, EndReason::WriteTimeout);
}
