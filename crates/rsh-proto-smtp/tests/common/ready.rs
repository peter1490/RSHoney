//! A client that always has bytes ready, so that its reads never wait and timers starve.
#![allow(dead_code)]

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// Sends `first`, then `pattern` over and over; accepts every write.
pub struct ReadyIo {
    first: Vec<u8>,
    pattern: Vec<u8>,
    at: usize,
}

impl ReadyIo {
    pub fn new(first: &[u8], pattern: &[u8]) -> Self {
        Self {
            first: first.to_vec(),
            pattern: pattern.to_vec(),
            at: 0,
        }
    }
}

impl AsyncRead for ReadyIo {
    fn poll_read(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        for _ in 0..buf.remaining().min(1024) {
            let at = self.at;
            let b = match at.checked_sub(self.first.len()) {
                None => self.first[at],
                Some(n) => self.pattern[n % self.pattern.len()],
            };
            buf.put_slice(&[b]);
            self.at += 1;
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for ReadyIo {
    fn poll_write(self: Pin<&mut Self>, _: &mut Context<'_>, b: &[u8]) -> Poll<io::Result<usize>> {
        Poll::Ready(Ok(b.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

/// Runs `f` on a runtime of its own with one thread; panics when it has not ended after 20 s
/// (the session limit of these tests is 1 s).
pub fn must_end<T, F>(f: impl FnOnce() -> F + Send + 'static) -> T
where
    T: Send + 'static,
    F: Future<Output = T>,
{
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime");
        let _ = tx.send(rt.block_on(f()));
    });
    rx.recv_timeout(Duration::from_secs(20))
        .expect("the session outlived its limit")
}
