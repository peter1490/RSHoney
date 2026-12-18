//! Stream adapters: replay of sniffed bytes, byte counting, and a bounded line reader.

use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::{Buf, Bytes, BytesMut};
use rsh_base::BoxedIo;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

/// A stream that first yields `prefix`, then reads from `inner`. Writes go to `inner`.
#[derive(Debug)]
pub struct Prefixed<IO> {
    prefix: Bytes,
    inner: IO,
}

impl<IO> Prefixed<IO> {
    /// Wraps `inner`, replaying `prefix` first.
    pub fn new(prefix: impl Into<Bytes>, inner: IO) -> Self {
        Self {
            prefix: prefix.into(),
            inner,
        }
    }
}

impl<IO: AsyncRead + Unpin> AsyncRead for Prefixed<IO> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if !self.prefix.is_empty() {
            let n = self.prefix.len().min(buf.remaining());
            let chunk = self.prefix.split_to(n);
            buf.put_slice(&chunk);
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<IO: AsyncWrite + Unpin> AsyncWrite for Prefixed<IO> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Shared byte counters of a connection.
#[derive(Clone, Debug, Default)]
pub struct Counters {
    inbound: Arc<AtomicU64>,
    outbound: Arc<AtomicU64>,
}

impl Counters {
    /// Bytes read from the client so far.
    pub fn inbound(&self) -> u64 {
        self.inbound.load(Ordering::Relaxed)
    }

    /// Bytes written to the client so far.
    pub fn outbound(&self) -> u64 {
        self.outbound.load(Ordering::Relaxed)
    }
}

/// Counts bytes in both directions.
#[derive(Debug)]
pub struct Counted<IO> {
    inner: IO,
    counters: Counters,
}

impl<IO> Counted<IO> {
    /// Wraps `inner`, counting into `counters`.
    pub fn new(inner: IO, counters: Counters) -> Self {
        Self { inner, counters }
    }
}

impl<IO: AsyncRead + Unpin> AsyncRead for Counted<IO> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        let res = Pin::new(&mut self.inner).poll_read(cx, buf);
        let n = buf.filled().len().saturating_sub(before);
        self.counters.inbound.fetch_add(n as u64, Ordering::Relaxed);
        res
    }
}

impl<IO: AsyncWrite + Unpin> AsyncWrite for Counted<IO> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let res = Pin::new(&mut self.inner).poll_write(cx, buf);
        if let Poll::Ready(Ok(n)) = &res {
            self.counters
                .outbound
                .fetch_add(*n as u64, Ordering::Relaxed);
        }
        res
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Result of reading one line.
#[derive(Debug, PartialEq, Eq)]
pub enum Line {
    /// A complete line, terminator stripped (`\r\n` or bare `\n`).
    Complete(Vec<u8>),
    /// The line exceeded the limit; the first `max` bytes are returned and the rest of the
    /// line was discarded.
    TooLong(Vec<u8>),
    /// The client closed the stream; any partial line is returned.
    Eof(Vec<u8>),
}

/// Result of reading a message head.
#[derive(Debug, PartialEq, Eq)]
pub enum Head {
    /// The head, terminator included.
    Complete(Vec<u8>),
    /// No terminator within the limit; the first bytes are returned.
    TooLarge(Vec<u8>),
    /// The client closed the stream before the terminator.
    Eof(Vec<u8>),
}

/// End offset (exclusive) of the first empty-line terminator in `buf`.
fn head_end(buf: &[u8]) -> Option<usize> {
    let mut i = 0usize;
    while i < buf.len() {
        if buf.get(i) == Some(&b'\n') {
            match (buf.get(i + 1), buf.get(i + 2)) {
                (Some(b'\n'), _) => return Some(i + 2),
                (Some(b'\r'), Some(b'\n')) => return Some(i + 3),
                _ => {}
            }
        }
        i += 1;
    }
    None
}

/// A buffered reader over a boxed stream with bounded lines and an idle timeout.
pub struct LineIo {
    io: BoxedIo,
    buf: BytesMut,
    idle: Duration,
}

impl LineIo {
    /// Wraps `io`; reads time out after `idle` without data.
    pub fn new(io: BoxedIo, idle: Duration) -> Self {
        Self {
            io,
            buf: BytesMut::with_capacity(1024),
            idle,
        }
    }

    /// Returns the stream and any bytes read but not consumed.
    pub fn into_parts(self) -> (BoxedIo, BytesMut) {
        (self.io, self.buf)
    }

    /// Bytes read from the stream but not consumed yet.
    pub fn buffered(&self) -> usize {
        self.buf.len()
    }

    async fn fill(&mut self) -> io::Result<usize> {
        let mut chunk = [0u8; 4096];
        let n = tokio::time::timeout(self.idle, self.io.read(&mut chunk))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "idle timeout"))??;
        self.buf
            .extend_from_slice(chunk.get(..n).unwrap_or_default());
        Ok(n)
    }

    /// Reads one line of at most `max` bytes (terminator excluded).
    pub async fn read_line(&mut self, max: usize) -> io::Result<Line> {
        let mut overflow: Option<Vec<u8>> = None;
        loop {
            if let Some(pos) = self.buf.iter().position(|&b| b == b'\n') {
                let mut line = self.buf.split_to(pos.saturating_add(1)).to_vec();
                line.pop();
                if line.last() == Some(&b'\r') {
                    line.pop();
                }
                return Ok(match overflow {
                    Some(head) => Line::TooLong(head),
                    None if line.len() > max => {
                        line.truncate(max);
                        Line::TooLong(line)
                    }
                    None => Line::Complete(line),
                });
            }
            if self.buf.len() > max {
                // Keep the head for the record, drop the rest of the over-long line.
                if overflow.is_none() {
                    overflow = Some(self.buf.get(..max).unwrap_or_default().to_vec());
                }
                self.buf.clear();
            }
            if self.fill().await? == 0 {
                let rest = self.buf.split().to_vec();
                return Ok(Line::Eof(overflow.unwrap_or(rest)));
            }
        }
    }

    /// Reads a message head terminated by an empty line (`\r\n\r\n` or `\n\n`), at most `max`
    /// bytes including the terminator.
    pub async fn read_head(&mut self, max: usize) -> io::Result<Head> {
        loop {
            if let Some(end) = head_end(&self.buf) {
                return Ok(Head::Complete(self.buf.split_to(end).to_vec()));
            }
            if self.buf.len() >= max {
                let head = self.buf.get(..max).unwrap_or_default().to_vec();
                self.buf.clear();
                return Ok(Head::TooLarge(head));
            }
            if self.fill().await? == 0 {
                return Ok(Head::Eof(self.buf.split().to_vec()));
            }
        }
    }

    /// Reads exactly `n` bytes, or fewer if the client closes first.
    pub async fn read_up_to(&mut self, n: usize) -> io::Result<Vec<u8>> {
        let mut out = Vec::with_capacity(n.min(64 * 1024));
        while out.len() < n {
            if self.buf.is_empty() && self.fill().await? == 0 {
                break;
            }
            let take = self.buf.len().min(n.saturating_sub(out.len()));
            out.extend_from_slice(&self.buf.split_to(take));
        }
        Ok(out)
    }

    /// Reads up to `n` bytes that are already buffered or arrive next.
    pub async fn read_some(&mut self, n: usize) -> io::Result<Vec<u8>> {
        if self.buf.is_empty() && self.fill().await? == 0 {
            return Ok(Vec::new());
        }
        let take = self.buf.len().min(n);
        Ok(self.buf.split_to(take).to_vec())
    }

    /// Discards `n` buffered bytes.
    pub fn consume(&mut self, n: usize) {
        let n = n.min(self.buf.len());
        self.buf.advance(n);
    }

    /// Writes all of `data` and flushes.
    pub async fn write_all(&mut self, data: &[u8]) -> io::Result<()> {
        self.io.write_all(data).await?;
        self.io.flush().await
    }

    /// Replaces the underlying stream (after a TLS upgrade); buffered bytes are discarded and
    /// their count returned.
    pub fn replace_io(&mut self, io: BoxedIo) -> usize {
        let dropped = self.buf.len();
        self.buf.clear();
        self.io = io;
        dropped
    }

    /// Takes the stream out for an upgrade, leaving a closed placeholder.
    pub fn take_io(&mut self) -> BoxedIo {
        let (placeholder, _) = tokio::io::duplex(1);
        std::mem::replace(&mut self.io, Box::new(placeholder))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn prefixed_replays_then_reads() {
        let (a, mut b) = tokio::io::duplex(64);
        b.write_all(b" world").await.unwrap();
        drop(b);
        let mut p = Prefixed::new(&b"hello"[..], a);
        let mut out = String::new();
        p.read_to_string(&mut out).await.unwrap();
        assert_eq!(out, "hello world");
    }

    #[tokio::test]
    async fn counted_counts() {
        let (a, mut b) = tokio::io::duplex(64);
        let counters = Counters::default();
        let mut c = Counted::new(a, counters.clone());
        b.write_all(b"abc").await.unwrap();
        let mut buf = [0u8; 3];
        c.read_exact(&mut buf).await.unwrap();
        c.write_all(b"12345").await.unwrap();
        assert_eq!(counters.inbound(), 3);
        assert_eq!(counters.outbound(), 5);
    }

    #[tokio::test]
    async fn line_reader_bounds() {
        let (a, mut b) = tokio::io::duplex(1 << 16);
        b.write_all(b"one\r\ntwo\n").await.unwrap();
        b.write_all(&[b'x'; 5000]).await.unwrap();
        b.write_all(b"\r\nlast").await.unwrap();
        drop(b);
        let mut r = LineIo::new(Box::new(a), Duration::from_secs(1));
        assert_eq!(
            r.read_line(100).await.unwrap(),
            Line::Complete(b"one".to_vec())
        );
        assert_eq!(
            r.read_line(100).await.unwrap(),
            Line::Complete(b"two".to_vec())
        );
        match r.read_line(100).await.unwrap() {
            Line::TooLong(head) => assert_eq!(head.len(), 100),
            other => panic!("{other:?}"),
        }
        assert_eq!(r.read_line(100).await.unwrap(), Line::Eof(b"last".to_vec()));
    }
}
