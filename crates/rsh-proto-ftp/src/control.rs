//! The control connection: bounded line reads, cancel-safe single reads (for watching `ABOR`
//! during a transfer), held writes, and the hand-off of the raw stream for `AUTH TLS`.

use std::sync::Arc;
use std::time::Duration;

use bytes::{BufMut, BytesMut};
use rsh_base::BoxedIo;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::Instant;

use crate::events::LineEndingSeen;
use crate::handler::FtpHandler;
use crate::persona::LineEnding;

/// Bytes requested from the transport per read.
pub(crate) const READ_CHUNK: usize = 4096;
/// Longest excerpt of client bytes copied into an event.
pub(crate) const EXCERPT: usize = 512;

/// Why a read or write did not produce data.
#[derive(Debug)]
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

/// How long a command line may be.
#[derive(Debug, Clone, Copy)]
pub(crate) struct LineLimit {
    /// Longest line.
    pub max: usize,
    /// `max` counts the terminator too.
    pub with_terminator: bool,
    /// An over-long line is returned as soon as the limit is exceeded (its unread rest stays
    /// unread), instead of after its end.
    pub immediate: bool,
}

/// One command line.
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
}

pub(crate) struct Control {
    io: Option<BoxedIo>,
    buf: BytesMut,
    out: Vec<u8>,
    handler: Arc<dyn FtpHandler>,
    max_input: u64,
    write_timeout: Duration,
    /// When reading ends, whatever the client does.
    deadline: Instant,
    eof: bool,
    pub bytes_in: u64,
    pub bytes_out: u64,
    pub peak: usize,
}

impl Control {
    pub fn new(
        io: BoxedIo,
        handler: Arc<dyn FtpHandler>,
        max_input: u64,
        write_timeout: Duration,
        deadline: Instant,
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
            bytes_in: 0,
            bytes_out: 0,
            peak: 0,
        }
    }

    /// Moves the time when reading ends (after login the login limit is over).
    pub fn set_deadline(&mut self, deadline: Instant) {
        self.deadline = deadline;
    }

    /// Bytes received and not yet consumed.
    pub fn buffered(&self) -> usize {
        self.buf.len()
    }

    /// Drops what is queued for a client that will not take it.
    pub fn discard_output(&mut self) {
        self.out.clear();
    }

    /// Reads nothing more from the transport: [`Self::read_line`] gives what is buffered, then
    /// the end of the input.
    pub fn stop_reading(&mut self) {
        self.eof = true;
    }

    /// Lets reading go on until `until` at the latest, and for `bytes` more bytes at most.
    pub fn read_on(&mut self, until: Instant, bytes: u64) {
        self.deadline = until;
        self.max_input = self.max_input.min(self.bytes_in.saturating_add(bytes));
    }

    /// Takes what is buffered behind the last whole line (at most [`EXCERPT`] bytes of it).
    pub fn take_partial(&mut self) -> Vec<u8> {
        let partial = self
            .buf
            .get(..self.buf.len().min(EXCERPT))
            .unwrap_or(&[])
            .to_vec();
        self.buf.clear();
        partial
    }

    /// The next whole line already buffered. Nothing is read.
    pub fn buffered_line(&mut self, limit: LineLimit, mode: LineEnding) -> Option<Line> {
        let end = find_eol(&self.buf, 0, mode)?;
        let raw = self.buf.split_to(end.saturating_add(1));
        let (length, ending) = classify(&raw);
        let measured = if limit.with_terminator {
            raw.len()
        } else {
            length
        };
        Some(Line {
            content: raw.get(..length.min(limit.max)).unwrap_or(&[]).to_vec(),
            ending,
            too_long: measured > limit.max,
            length,
        })
    }

    /// Queues reply bytes.
    pub fn queue(&mut self, bytes: &[u8]) {
        self.out.extend_from_slice(bytes);
    }

    /// Writes queued bytes.
    pub async fn flush(&mut self) -> Result<(), StreamError> {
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
        match tokio::time::timeout(self.write_timeout, write).await {
            Err(_) => Err(StreamError::WriteTimeout),
            Ok(Err(e)) => Err(StreamError::Io(e.to_string())),
            Ok(Ok(())) => {
                self.bytes_out = self.bytes_out.saturating_add(data.len() as u64);
                Ok(())
            }
        }
    }

    /// Reads once (at most [`READ_CHUNK`] bytes) into the buffer, without flushing. Cancel-safe:
    /// the only await point is the transport read.
    pub async fn read_once(&mut self) -> Result<(), StreamError> {
        if self.eof {
            return Err(StreamError::Eof {
                partial: Vec::new(),
            });
        }
        let remaining = self.max_input.saturating_sub(self.bytes_in);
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
        match io.read_buf(&mut limited).await {
            Err(e) => Err(StreamError::Io(e.to_string())),
            Ok(0) => {
                self.eof = true;
                Err(StreamError::Eof {
                    partial: Vec::new(),
                })
            }
            Ok(n) => {
                self.bytes_in = self.bytes_in.saturating_add(n as u64);
                self.peak = self.peak.max(self.buf.len());
                Ok(())
            }
        }
    }

    /// Flushes, then reads once with a timeout and the shutdown signal.
    pub async fn fill(&mut self, timeout: Duration) -> Result<(), StreamError> {
        self.flush().await?;
        // The state timer starts again with every read, and a client that always has bytes ready
        // never lets a timer fire: the session limit is checked here, on every read.
        tokio::task::coop::consume_budget().await;
        let left = self.deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(StreamError::Timeout);
        }
        let timeout = timeout.min(left);
        let handler = Arc::clone(&self.handler);
        tokio::select! {
            biased;
            () = handler.shutdown_signal() => Err(StreamError::Shutdown),
            r = tokio::time::timeout(timeout, self.read_once()) => match r {
                Err(_) => Err(StreamError::Timeout),
                Ok(r) => r,
            },
        }
    }

    /// The first complete line in the buffer, without consuming it: its content (capped at
    /// `max`) and its total length including the terminator.
    pub fn peek_line(&self, max: usize, mode: LineEnding) -> Option<(Vec<u8>, usize)> {
        let end = find_eol(&self.buf, 0, mode)?;
        let raw = self.buf.get(..=end)?;
        let (len, _) = classify(raw);
        Some((raw.get(..len.min(max))?.to_vec(), end.saturating_add(1)))
    }

    /// Takes the next line if a whole one of at most `max` bytes is buffered.
    pub fn take_buffered_line(&mut self, max: usize, mode: LineEnding) -> Option<Line> {
        let end = find_eol(&self.buf, 0, mode)?;
        let (len, ending) = classify(self.buf.get(..=end)?);
        if len > max {
            return None;
        }
        let raw = self.buf.split_to(end.saturating_add(1));
        Some(Line {
            content: raw.get(..len).unwrap_or(&[]).to_vec(),
            ending,
            too_long: false,
            length: len,
        })
    }

    /// Drops `n` unconsumed bytes.
    pub fn consume(&mut self, n: usize) {
        let n = n.min(self.buf.len());
        let _ = self.buf.split_to(n);
    }

    /// Reads one line within `limit`. Longer lines are consumed to their end in bounded
    /// memory (or cut at once with `limit.immediate`) and returned truncated with `too_long`
    /// set.
    pub async fn read_line(
        &mut self,
        limit: LineLimit,
        timeout: Duration,
        mode: LineEnding,
    ) -> Result<Line, StreamError> {
        let max = limit.max;
        // Buffered bytes without a terminator that prove the line too long.
        let over = if limit.with_terminator {
            max
        } else {
            max.saturating_add(2)
        };
        let mut scanned = 0usize;
        let mut discarding = false;
        let mut kept: Vec<u8> = Vec::new();
        let mut dropped_total = 0usize;
        loop {
            if let Some(end) = find_eol(&self.buf, scanned, mode) {
                let raw = self.buf.split_to(end.saturating_add(1));
                let (content_len, ending) = classify(&raw);
                let content = raw.get(..content_len).unwrap_or(&[]);
                if discarding {
                    return Ok(Line {
                        content: kept,
                        ending,
                        too_long: true,
                        length: dropped_total.saturating_add(content_len),
                    });
                }
                let too_long = if limit.with_terminator {
                    raw.len() > max
                } else {
                    content_len > max
                };
                if too_long {
                    return Ok(Line {
                        content: content.get(..max).unwrap_or(&[]).to_vec(),
                        ending,
                        too_long: true,
                        length: content_len,
                    });
                }
                return Ok(Line {
                    content: content.to_vec(),
                    ending,
                    too_long: false,
                    length: content_len,
                });
            }
            scanned = self.buf.len();
            if limit.immediate && !discarding && self.buf.len() >= over {
                let length = self.buf.len();
                let content = self.buf.get(..max.min(length)).unwrap_or(&[]).to_vec();
                self.buf.clear();
                return Ok(Line {
                    content,
                    ending: LineEndingSeen::Crlf,
                    too_long: true,
                    length,
                });
            }
            if self.buf.len() >= over {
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
                    let mut partial = if discarding { kept } else { Vec::new() };
                    if partial.is_empty() && !self.buf.is_empty() {
                        partial = self
                            .buf
                            .get(..self.buf.len().min(EXCERPT))
                            .unwrap_or(&[])
                            .to_vec();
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

    /// Flushes and drops the transport without shutting it down, so a TLS stream ends
    /// without `close_notify` (the socket still closes).
    pub async fn close_without_shutdown(&mut self) {
        let _ = self.flush().await;
        self.io = None;
    }

    /// Ends the sending side only (`close_notify` under TLS, then the FIN) and discards what
    /// the client still sends until it closes, stops for `idle`, or the session limits end
    /// the read.
    pub async fn shut_write_and_drain(&mut self, idle: Duration) {
        let _ = self.flush().await;
        if let Some(io) = self.io.as_mut() {
            let _ = tokio::time::timeout(self.write_timeout, io.shutdown()).await;
        }
        let handler = Arc::clone(&self.handler);
        while !self.eof && self.bytes_in < self.max_input {
            self.buf.clear();
            let left = self.deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                break;
            }
            tokio::select! {
                biased;
                () = handler.shutdown_signal() => break,
                r = tokio::time::timeout(idle.min(left), self.read_once()) => {
                    if !matches!(r, Ok(Ok(()))) {
                        break;
                    }
                }
            }
        }
        self.buf.clear();
    }

    /// Flushes and shuts the write side, best effort, then holds the transport for `release`
    /// before dropping it (the gap between the FIN and the reset the OS sends when input is
    /// left unread).
    pub async fn close(&mut self, release: Duration) {
        let _ = self.flush().await;
        if let Some(io) = self.io.as_mut() {
            let _ = tokio::time::timeout(self.write_timeout, io.shutdown()).await;
            if !release.is_zero() {
                tokio::time::sleep(release).await;
            }
        }
        self.io = None;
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
