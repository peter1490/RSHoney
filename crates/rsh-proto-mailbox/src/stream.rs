//! Buffered connection shared by both engines: bounded line reads, bounded chunk reads,
//! queued writes, and the hand-off of the raw stream for STARTTLS/STLS.
//!
//! A transport failure loses the client, not what it sent: after a failed write or read the
//! stream drops later writes and keeps reading, within the close grace of the persona, so that
//! the engines can record the rest.

use std::sync::Arc;
use std::time::Duration;

use bytes::{BufMut, BytesMut};
use rsh_base::BoxedIo;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::Instant;

use crate::events::LineEndingSeen;
use crate::handler::MailboxHandler;
use crate::persona::LineEnding;

/// Bytes requested from the transport per read.
pub(crate) const READ_CHUNK: usize = 8192;
/// Longest excerpt of client bytes copied into an event.
pub(crate) const EXCERPT: usize = 512;
/// Longest unfinished line kept when the session ends.
const PARTIAL_MAX: usize = 64 * 1024;
/// Queued output above which the queue is written before more is added.
const OUT_HIGH_WATER: usize = 64 * 1024;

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

/// Says whether a line that has not ended yet is to be returned as it stands.
pub(crate) type EarlyLine<'a> = &'a (dyn Fn(&[u8]) -> bool + Send + Sync);

/// One line.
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

pub(crate) struct Stream {
    io: Option<BoxedIo>,
    buf: BytesMut,
    out: Vec<u8>,
    handler: Arc<dyn MailboxHandler>,
    max_input: u64,
    write_timeout: Duration,
    /// When the session ends, whatever the client does.
    deadline: Instant,
    eof: bool,
    /// The kept prefix of an over-long line whose end has not come yet, and how many of its
    /// bytes were dropped. It outlives a timeout: IDLE and NOTIFY read on after one.
    over_long: Option<(Vec<u8>, usize)>,
    /// A line was returned before its end had come: what is left of it is dropped.
    skip_line: bool,
    /// Time and bytes spent reading on once the client is lost.
    close_grace: (Duration, u64),
    /// The write or read failure that lost the client, and when reading stops.
    lost: Option<(StreamError, Instant)>,
    /// Nothing more is written: the client is lost, or the server ended the session.
    silent: bool,
    pub bytes_in: u64,
    pub bytes_out: u64,
    pub peak: usize,
}

impl Stream {
    pub fn new(
        io: BoxedIo,
        handler: Arc<dyn MailboxHandler>,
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
            over_long: None,
            skip_line: false,
            close_grace: (Duration::ZERO, 0),
            lost: None,
            silent: false,
            bytes_in: 0,
            bytes_out: 0,
            peak: 0,
        }
    }

    /// How long and how much is read once the client is lost; zero reads nothing more.
    pub fn set_close_grace(&mut self, time: Duration, bytes: u64) {
        self.close_grace = (time, bytes);
    }

    /// The failure that lost the client.
    pub fn lost(&self) -> Option<&StreamError> {
        self.lost.as_ref().map(|(e, _)| e)
    }

    /// Whether writes are dropped: what is read now is not answered.
    pub fn silent(&self) -> bool {
        self.silent
    }

    /// Stops writing and reading: only what is already buffered is left.
    pub fn silence(&mut self) {
        self.silent = true;
        self.eof = true;
        self.out.clear();
    }

    /// The client cannot be answered any more. Reading goes on for the close grace.
    fn lose(&mut self, error: &StreamError) {
        if self.lost.is_some() {
            return;
        }
        let (time, bytes) = self.close_grace;
        let now = Instant::now();
        let until = now.checked_add(time).unwrap_or(now);
        self.lost = Some((error.clone(), until));
        self.silent = true;
        self.out.clear();
        self.max_input = self.max_input.min(self.bytes_in.saturating_add(bytes));
        if time.is_zero() || bytes == 0 {
            self.eof = true;
        }
    }

    /// Takes what is left of an unfinished line.
    pub fn take_partial(&mut self) -> Vec<u8> {
        if std::mem::take(&mut self.skip_line) {
            // The line it belongs to has been returned already.
            self.buf.clear();
            return Vec::new();
        }
        let kept = self.over_long.take().map(|(kept, _)| kept);
        let partial = kept.unwrap_or_else(|| self.excerpt_up_to(PARTIAL_MAX));
        self.buf.clear();
        partial
    }

    fn excerpt_up_to(&self, max: usize) -> Vec<u8> {
        self.buf
            .get(..self.buf.len().min(max))
            .unwrap_or(&[])
            .to_vec()
    }

    /// Bytes received and not yet consumed.
    pub fn buffered(&self) -> usize {
        self.buf.len()
    }

    /// A capped copy of the unconsumed bytes.
    pub fn excerpt(&self) -> Vec<u8> {
        self.buf
            .get(..self.buf.len().min(EXCERPT))
            .unwrap_or(&[])
            .to_vec()
    }

    /// Drops every unconsumed byte and returns how many there were.
    pub fn discard_buffer(&mut self) -> usize {
        let n = self.buf.len();
        self.buf.clear();
        self.over_long = None;
        self.skip_line = false;
        n
    }

    /// Queues response bytes.
    pub async fn queue(&mut self, bytes: &[u8]) -> Result<(), StreamError> {
        if self.silent {
            return Ok(());
        }
        if self.out.len().saturating_add(bytes.len()) > OUT_HIGH_WATER {
            self.flush().await?;
            if bytes.len() > OUT_HIGH_WATER {
                return self.write_now(bytes).await;
            }
        }
        self.out.extend_from_slice(bytes);
        Ok(())
    }

    async fn write_now(&mut self, data: &[u8]) -> Result<(), StreamError> {
        let Some(io) = self.io.as_mut() else {
            return Err(StreamError::Io("stream unavailable".into()));
        };
        let write = async {
            io.write_all(data).await?;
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
        self.lose(&error);
        Err(error)
    }

    /// Writes queued bytes.
    pub async fn flush(&mut self) -> Result<(), StreamError> {
        if self.silent {
            self.out.clear();
        }
        if self.out.is_empty() {
            return Ok(());
        }
        let data = std::mem::take(&mut self.out);
        let r = self.write_now(&data).await;
        // Keep the allocation for the next responses.
        let mut data = data;
        data.clear();
        if self.out.is_empty() && data.capacity() <= OUT_HIGH_WATER * 2 {
            self.out = data;
        }
        r
    }

    /// Flushes, then reads once (at most [`READ_CHUNK`] bytes) into the buffer. A failed
    /// flush loses the client and does not stop the reading.
    pub async fn fill(&mut self, timeout: Duration) -> Result<(), StreamError> {
        let _ = self.flush().await;
        // The state timer starts again with every read, and a client that always has bytes ready
        // never lets a timer fire: the session limit is checked here, on every read.
        tokio::task::coop::consume_budget().await;
        loop {
            let now = Instant::now();
            let mut left = self.deadline.saturating_duration_since(now);
            if let Some((_, until)) = &self.lost {
                left = left.min(until.saturating_duration_since(now));
            }
            if left.is_zero() {
                return Err(StreamError::Timeout);
            }
            let timeout = timeout.min(left);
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
            let read = tokio::select! {
                biased;
                () = self.handler.shutdown_signal() => return Err(StreamError::Shutdown),
                r = tokio::time::timeout(timeout, io.read_buf(&mut limited)) => r,
            };
            return match read {
                Err(_) => Err(StreamError::Timeout),
                Ok(Err(e)) => {
                    let error = StreamError::Io(e.to_string());
                    // A reset is reported once, ahead of what had already arrived.
                    if self.lost.is_none() {
                        self.lose(&error);
                        continue;
                    }
                    Err(error)
                }
                Ok(Ok(0)) => {
                    self.eof = true;
                    Err(StreamError::Eof {
                        partial: Vec::new(),
                    })
                }
                Ok(Ok(n)) => {
                    self.bytes_in = self.bytes_in.saturating_add(n as u64);
                    self.peak = self.peak.max(self.buf.len());
                    Ok(())
                }
            };
        }
    }

    /// Reads one line of at most `max` content bytes. Longer lines are consumed to their end
    /// in bounded memory and returned truncated with `too_long` set.
    pub async fn read_line(
        &mut self,
        max: usize,
        timeout: Duration,
        mode: LineEnding,
    ) -> Result<Line, StreamError> {
        self.read_line_early(max, timeout, mode, None).await
    }

    /// Like [`Self::read_line`]. With `early`, a line is also returned before its end has
    /// come: as it stands when `early` holds for it, or as too long once it is over `max`.
    /// The rest of such a line is dropped by the next read.
    pub async fn read_line_early(
        &mut self,
        max: usize,
        timeout: Duration,
        mode: LineEnding,
        early: Option<EarlyLine<'_>>,
    ) -> Result<Line, StreamError> {
        let mut scanned = 0usize;
        while self.skip_line {
            if let Some(end) = find_eol(&self.buf, 0, mode) {
                drop(self.buf.split_to(end.saturating_add(1)));
                self.skip_line = false;
            } else {
                // Keep a final CR that may start the CRLF.
                let keep_tail = self.buf.last() == Some(&b'\r');
                let cut = self.buf.len().saturating_sub(usize::from(keep_tail));
                drop(self.buf.split_to(cut));
                self.fill(timeout).await?;
            }
        }
        loop {
            if let Some(end) = find_eol(&self.buf, scanned, mode) {
                let raw = self.buf.split_to(end.saturating_add(1));
                let (content_len, ending) = classify(&raw);
                let content = raw.get(..content_len).unwrap_or(&[]);
                if let Some((kept, dropped_total)) = self.over_long.take() {
                    return Ok(Line {
                        content: kept,
                        ending,
                        too_long: true,
                        length: dropped_total.saturating_add(content_len),
                    });
                }
                if content_len > max {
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
            if let Some(early) = early.filter(|_| !self.buf.is_empty() && self.over_long.is_none())
            {
                let too_long = self.buf.len() > max.saturating_add(1);
                if too_long || early(&self.buf) {
                    self.skip_line = true;
                    let mut content = self.buf.split().to_vec();
                    let length = content.len();
                    content.truncate(if too_long { max } else { length });
                    return Ok(Line {
                        content,
                        ending: LineEndingSeen::Crlf,
                        too_long,
                        length,
                    });
                }
            }
            if self.buf.len() > max.saturating_add(1) {
                // Over-long: keep a prefix for the event, drop the rest, but keep a final CR
                // that may start the CRLF.
                let keep_tail = self.buf.last() == Some(&b'\r');
                let cut = self.buf.len().saturating_sub(usize::from(keep_tail));
                let dropped = self.buf.split_to(cut);
                let (_, total) = self.over_long.get_or_insert_with(|| {
                    let kept = dropped.get(..max.min(dropped.len())).unwrap_or(&[]);
                    (kept.to_vec(), 0)
                });
                *total = total.saturating_add(dropped.len());
                scanned = 0;
            }
            match self.fill(timeout).await {
                Ok(()) => {}
                Err(StreamError::Eof { .. }) => {
                    let mut partial = match self.over_long.take() {
                        Some((kept, _)) => kept,
                        None => self.excerpt(),
                    };
                    if partial.is_empty() && !self.buf.is_empty() {
                        partial = self.excerpt();
                    }
                    self.buf.clear();
                    return Err(StreamError::Eof { partial });
                }
                Err(e) => return Err(e),
            }
        }
    }

    /// Returns up to `max` unconsumed bytes, reading first when none are buffered.
    pub async fn read_chunk(
        &mut self,
        max: usize,
        timeout: Duration,
    ) -> Result<BytesMut, StreamError> {
        if self.buf.is_empty() {
            self.fill(timeout).await?;
        }
        let n = max.min(self.buf.len());
        Ok(self.buf.split_to(n))
    }

    /// Takes the unconsumed bytes, to pass them through a new transport layer (DEFLATE).
    pub fn take_buffer(&mut self) -> Vec<u8> {
        self.buf.split().to_vec()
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
        LineEnding::LfAccepted => tail
            .iter()
            .position(|&b| b == b'\n')
            .and_then(|p| p.checked_add(from)),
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
