//! Buffered connection: bounded line reads, bounded chunk reads, held writes, and the hand-off
//! of the raw stream for STARTTLS.

use std::sync::Arc;
use std::time::Duration;

use bytes::{BufMut, BytesMut};
use rsh_base::BoxedIo;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::Instant;

use crate::events::LineEndingSeen;
use crate::handler::SmtpHandler;
use crate::persona::LineEnding;

/// Bytes requested from the transport per read.
pub(crate) const READ_CHUNK: usize = 8192;
/// Longest excerpt of client bytes copied into an event.
pub(crate) const EXCERPT: usize = 512;

/// Why a read or write did not produce data.
#[derive(Clone, Debug)]
pub(crate) enum StreamError {
    /// Nothing arrived within the timeout.
    Timeout,
    /// A write did not complete within the write timeout.
    WriteTimeout,
    /// The client closed; `partial` holds an unterminated line (capped), if any.
    Eof { partial: Vec<u8> },
    /// Transport error.
    Io(String),
    /// The session input limit was reached.
    InputLimit,
    /// The caller asked the engine to stop.
    Shutdown,
}

/// One command or SASL line.
#[derive(Debug, Clone)]
pub(crate) struct Line {
    /// Content without terminator; at most `max` bytes when `too_long`.
    pub content: Vec<u8>,
    /// Terminator.
    pub ending: LineEndingSeen,
    /// The line was longer than the limit.
    pub too_long: bool,
    /// Full content length, including discarded bytes.
    pub length: usize,
    /// This is a piece of a split line: the rest follows.
    pub more: bool,
    /// The bytes past the limit that are still at hand: those of a piece of a split line.
    pub rest: Vec<u8>,
}

/// A client that no longer takes replies. What it had already sent is still read, so that it
/// is recorded, within these bounds.
struct Gone {
    /// The write that failed.
    error: StreamError,
    until: Instant,
    /// Bytes that may still be read.
    left: u64,
}

pub(crate) struct Stream {
    io: Option<BoxedIo>,
    buf: BytesMut,
    out: Vec<u8>,
    handler: Arc<dyn SmtpHandler>,
    max_input: u64,
    write_timeout: Duration,
    /// When the session ends, whatever the client does.
    deadline: Instant,
    eof: bool,
    grace: Duration,
    grace_bytes: u64,
    gone: Option<Gone>,
    pub bytes_in: u64,
    pub bytes_out: u64,
    pub peak: usize,
}

impl Stream {
    pub fn new(
        io: BoxedIo,
        handler: Arc<dyn SmtpHandler>,
        max_input: u64,
        write_timeout: Duration,
        deadline: Instant,
        (grace, grace_bytes): (Duration, u64),
    ) -> Self {
        Self {
            io: Some(io),
            buf: BytesMut::with_capacity(READ_CHUNK),
            out: Vec::new(),
            handler,
            max_input,
            write_timeout,
            deadline,
            eof: false,
            grace,
            grace_bytes,
            gone: None,
            bytes_in: 0,
            bytes_out: 0,
            peak: 0,
        }
    }

    /// Bytes received and not yet consumed.
    pub fn buffered(&self) -> usize {
        self.buf.len()
    }

    /// The unconsumed bytes.
    pub fn buffered_slice(&self) -> &[u8] {
        &self.buf
    }

    /// A capped copy of the unconsumed bytes.
    pub fn excerpt(&self) -> Vec<u8> {
        self.buf
            .get(..self.buf.len().min(EXCERPT))
            .unwrap_or(&[])
            .to_vec()
    }

    /// Drops `n` unconsumed bytes (fewer if fewer are buffered).
    pub fn consume(&mut self, n: usize) {
        let n = n.min(self.buf.len());
        let _ = self.buf.split_to(n);
    }

    /// Takes up to `n` unconsumed bytes.
    pub fn take(&mut self, n: usize) -> BytesMut {
        let n = n.min(self.buf.len());
        self.buf.split_to(n)
    }

    /// Drops every unconsumed byte and returns how many there were.
    pub fn discard_buffer(&mut self) -> usize {
        let n = self.buf.len();
        self.buf.clear();
        n
    }

    /// The client no longer takes replies: nothing more is written to it.
    pub fn gone(&self) -> bool {
        self.gone.is_some()
    }

    /// The time a gone client's input is still processed is over.
    pub fn grace_over(&self) -> bool {
        self.grace_left().is_some_and(|d| d.is_zero())
    }

    /// What is left of that time, once the client is gone.
    pub fn grace_left(&self) -> Option<Duration> {
        self.gone
            .as_ref()
            .map(|g| g.until.saturating_duration_since(Instant::now()))
    }

    /// The write failure that made the client [`gone`](Self::gone).
    pub fn gone_error(&self) -> Option<StreamError> {
        self.gone.as_ref().map(|g| g.error.clone())
    }

    /// Queues reply bytes.
    pub fn queue(&mut self, bytes: &[u8]) {
        if self.gone.is_none() {
            self.out.extend_from_slice(bytes);
        }
    }

    /// Writes queued bytes. A write that fails is not an error here: the client is then
    /// [`gone`](Self::gone), and what it had sent is still read.
    pub async fn flush(&mut self) -> Result<(), StreamError> {
        if self.gone.is_some() {
            self.out.clear();
            return Ok(());
        }
        if self.out.is_empty() {
            return Ok(());
        }
        let data = std::mem::take(&mut self.out);
        let Some(io) = self.io.as_mut() else {
            return Err(StreamError::Io("stream unavailable".into()));
        };
        let write = async {
            io.write_all(&data).await?;
            io.flush().await
        };
        let error = match tokio::time::timeout(self.write_timeout, write).await {
            Err(_) => StreamError::WriteTimeout,
            Ok(Err(e)) => StreamError::Io(e.to_string()),
            Ok(Ok(())) => {
                self.bytes_out = self.bytes_out.saturating_add(data.len() as u64);
                return Ok(());
            }
        };
        let now = Instant::now();
        self.gone = Some(Gone {
            error,
            until: now.checked_add(self.grace).unwrap_or(now),
            left: self.grace_bytes,
        });
        Ok(())
    }

    /// Flushes, then reads once (at most [`READ_CHUNK`] bytes) into the buffer.
    pub async fn fill(&mut self, timeout: Duration) -> Result<(), StreamError> {
        self.fill_within(Some(timeout)).await
    }

    /// Takes input that has already arrived, without waiting for any: a timeout error means
    /// there is none.
    pub async fn fill_arrived(&mut self) -> Result<(), StreamError> {
        // One turn of the runtime, so that a socket's readiness has been picked up.
        tokio::task::yield_now().await;
        self.fill_within(None).await
    }

    async fn fill_within(&mut self, timeout: Option<Duration>) -> Result<(), StreamError> {
        self.flush().await?;
        // The state timer starts again with every read, and a client that always has bytes ready
        // never lets a timer fire: the session limit is checked here, on every read.
        tokio::task::coop::consume_budget().await;
        let now = Instant::now();
        let left = self.deadline.saturating_duration_since(now);
        if left.is_zero() {
            return Err(StreamError::Timeout);
        }
        let mut timeout = timeout.map(|t| t.min(left));
        let mut remaining = self.max_input.saturating_sub(self.bytes_in);
        // A client that is gone is read for a short while and a few bytes more, no longer.
        if let Some(g) = &self.gone {
            let grace = g.until.saturating_duration_since(now);
            if grace.is_zero() || g.left == 0 {
                self.eof = true;
            }
            timeout = timeout.map(|t| t.min(grace));
            remaining = remaining.min(g.left.max(1));
        }
        if self.eof {
            return Err(StreamError::Eof {
                partial: Vec::new(),
            });
        }
        if remaining == 0 {
            return Err(StreamError::InputLimit);
        }
        let want = usize::try_from(remaining)
            .unwrap_or(READ_CHUNK)
            .min(READ_CHUNK);
        self.buf.reserve(want);
        let Some(io) = self.io.as_mut() else {
            return Err(StreamError::Io("stream unavailable".into()));
        };
        let mut limited = (&mut self.buf).limit(want);
        let arrival = async {
            match timeout {
                Some(t) => tokio::time::timeout(t, io.read_buf(&mut limited))
                    .await
                    .ok(),
                // One poll of the read, and no other.
                None => tokio::select! {
                    biased;
                    r = io.read_buf(&mut limited) => Some(r),
                    () = std::future::ready(()) => None,
                },
            }
        };
        let read = tokio::select! {
            biased;
            () = self.handler.shutdown_signal() => return Err(StreamError::Shutdown),
            r = arrival => r,
        };
        match read {
            // Nothing came within the grace a gone client is given: that is the end of it.
            None if self.gone.is_some() => Err(StreamError::Eof {
                partial: Vec::new(),
            }),
            None => Err(StreamError::Timeout),
            Some(Err(e)) => Err(StreamError::Io(e.to_string())),
            Some(Ok(0)) => {
                self.eof = true;
                Err(StreamError::Eof {
                    partial: Vec::new(),
                })
            }
            Some(Ok(n)) => {
                if let Some(g) = self.gone.as_mut() {
                    g.left = g.left.saturating_sub(n as u64);
                }
                self.bytes_in = self.bytes_in.saturating_add(n as u64);
                self.peak = self.peak.max(self.buf.len());
                Ok(())
            }
        }
    }

    /// Reads one line of at most `max` content bytes. Longer lines are consumed to their end
    /// in bounded memory and returned truncated with `too_long` set. With `split`, a line
    /// of more than that many bytes (terminator included) is instead cut there: the piece
    /// comes back with `more` set and the next call reads on from the cut.
    pub async fn read_line(
        &mut self,
        max: usize,
        timeout: Duration,
        mode: LineEnding,
        split: Option<usize>,
    ) -> Result<Line, StreamError> {
        let mut scanned = 0usize;
        let mut discarding = false;
        let mut kept: Vec<u8> = Vec::new();
        let mut dropped_total = 0usize;
        loop {
            // Lines already in hand are not processed past the grace a gone client is given.
            if self.grace_over() {
                return Err(StreamError::Eof {
                    partial: Vec::new(),
                });
            }
            let eol = find_eol(&self.buf, scanned, mode);
            if let Some(n) = split
                && self.buf.len() >= n
                && eol.is_none_or(|end| end >= n)
            {
                let piece = self.buf.split_to(n);
                return Ok(Line {
                    content: piece.get(..max.min(n)).unwrap_or(&[]).to_vec(),
                    ending: LineEndingSeen::None,
                    too_long: n > max,
                    length: n,
                    more: true,
                    rest: piece.get(max..).unwrap_or(&[]).to_vec(),
                });
            }
            if let Some(end) = eol {
                let raw = self.buf.split_to(end.saturating_add(1));
                let (content_len, ending) = classify(&raw);
                let content = raw.get(..content_len).unwrap_or(&[]);
                if discarding {
                    return Ok(Line {
                        content: kept,
                        ending,
                        too_long: true,
                        length: dropped_total.saturating_add(content_len),
                        more: false,
                        rest: Vec::new(),
                    });
                }
                if content_len > max {
                    return Ok(Line {
                        content: content.get(..max).unwrap_or(&[]).to_vec(),
                        ending,
                        too_long: true,
                        length: content_len,
                        more: false,
                        rest: content.get(max..).unwrap_or(&[]).to_vec(),
                    });
                }
                return Ok(Line {
                    content: content.to_vec(),
                    ending,
                    too_long: false,
                    length: content_len,
                    more: false,
                    rest: Vec::new(),
                });
            }
            scanned = self.buf.len();
            // With a split the buffer is bounded by it instead.
            if split.is_none() && self.buf.len() > max.saturating_add(1) {
                // Over-long: keep a prefix for the event, drop the rest, but keep a final CR
                // that may start the CRLF.
                let keep_tail = self.buf.last() == Some(&b'\r');
                let cut = self.buf.len().saturating_sub(usize::from(keep_tail));
                let dropped = self.buf.split_to(cut);
                if !discarding {
                    kept = dropped
                        .get(..max.min(dropped.len()))
                        .unwrap_or(&[])
                        .to_vec();
                    discarding = true;
                }
                dropped_total = dropped_total.saturating_add(dropped.len());
                scanned = 0;
            }
            match self.fill(timeout).await {
                Ok(()) => {}
                Err(StreamError::Eof { .. }) => {
                    // The whole of it: it may be all there is of a password. The buffer is
                    // bounded by the line limit.
                    let mut partial = if discarding { kept } else { self.buf.to_vec() };
                    if partial.is_empty() {
                        partial = self.buf.to_vec();
                    }
                    self.buf.clear();
                    return Err(StreamError::Eof { partial });
                }
                Err(e) => return Err(e),
            }
        }
    }

    /// Takes the transport for an in-band upgrade. Unconsumed bytes stay in the buffer.
    pub fn take_io(&mut self) -> Option<BoxedIo> {
        self.io.take()
    }

    /// Puts back the (upgraded) transport.
    pub fn set_io(&mut self, io: BoxedIo) {
        self.io = Some(io);
        self.eof = false;
    }

    /// Flushes and shuts the write side, best effort.
    pub async fn close(&mut self) {
        let _ = self.flush().await;
        if let Some(io) = self.io.as_mut() {
            let _ = tokio::time::timeout(self.write_timeout, io.shutdown()).await;
        }
    }
}

/// Index of the LF ending the first complete line at or after `from`.
fn find_eol(buf: &[u8], from: usize, mode: LineEnding) -> Option<usize> {
    let tail = buf.get(from..)?;
    match mode {
        LineEnding::LfAccepted => tail.iter().position(|&b| b == b'\n').map(|p| p + from),
        LineEnding::CrlfOnly => (from..)
            .zip(tail.iter())
            .find(|&(i, &b)| b == b'\n' && i > 0 && buf.get(i - 1) == Some(&b'\r'))
            .map(|(i, _)| i),
    }
}

/// Content length and terminator of a line that ends with LF.
fn classify(raw: &[u8]) -> (usize, LineEndingSeen) {
    let len = raw.len();
    if len >= 2 && raw.get(len - 2) == Some(&b'\r') {
        (len - 2, LineEndingSeen::Crlf)
    } else {
        (len.saturating_sub(1), LineEndingSeen::Lf)
    }
}

/// A transport that first gives back bytes already read from it (the start of a TLS hello
/// that was looked at before the upgrade).
pub(crate) struct Prefixed {
    pub prefix: BytesMut,
    pub inner: BoxedIo,
}

impl tokio::io::AsyncRead for Prefixed {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        if !self.prefix.is_empty() {
            let n = self.prefix.len().min(buf.remaining());
            let head = self.prefix.split_to(n);
            buf.put_slice(&head);
            return std::task::Poll::Ready(Ok(()));
        }
        std::pin::Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl tokio::io::AsyncWrite for Prefixed {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        data: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.inner).poll_write(cx, data)
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_crlf_only_when_required() {
        assert_eq!(find_eol(b"ab\ncd\r\n", 0, LineEnding::CrlfOnly), Some(6));
        assert_eq!(find_eol(b"ab\ncd\r\n", 0, LineEnding::LfAccepted), Some(2));
        assert_eq!(find_eol(b"\r", 0, LineEnding::CrlfOnly), None);
        assert_eq!(find_eol(b"\r\n", 1, LineEnding::CrlfOnly), Some(1));
    }

    #[test]
    fn classifies_endings() {
        assert_eq!(classify(b"ab\r\n"), (2, LineEndingSeen::Crlf));
        assert_eq!(classify(b"ab\n"), (2, LineEndingSeen::Lf));
        assert_eq!(classify(b"\n"), (0, LineEndingSeen::Lf));
    }
}
