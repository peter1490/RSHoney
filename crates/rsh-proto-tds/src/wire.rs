//! Packet I/O with deadlines, a shutdown signal and input bounds.

use std::time::Duration;

use bytes::BytesMut;
use rsh_base::{BoxFuture, BoxedIo};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::Instant;

use crate::codec::packet::{FramingError, HEADER_LEN, PacketHeader};
use crate::codec::smp::{self, SmpHeader};

/// Why a read or write did not complete.
#[derive(Debug)]
pub(crate) enum WireError {
    /// The client closed the connection.
    Closed,
    /// The deadline passed.
    Timeout,
    /// The write timeout passed.
    WriteTimeout,
    /// Transport error.
    Io(String),
    /// Bad packet header.
    Framing(FramingError),
    /// Input limit reached.
    InputLimit,
    /// Shutdown requested.
    Shutdown,
    /// Bad SMP header.
    Smp(String),
}

const CHUNK: u64 = 16 * 1024;

pub(crate) struct Wire {
    io: Option<BoxedIo>,
    buf: BytesMut,
    pub(crate) bytes_in: u64,
    pub(crate) bytes_out: u64,
    pub(crate) peak: usize,
    write_timeout: Duration,
    max_input: u64,
}

impl Wire {
    pub(crate) fn new(io: BoxedIo, write_timeout: Duration, max_input: u64) -> Self {
        Self {
            io: Some(io),
            buf: BytesMut::new(),
            bytes_in: 0,
            bytes_out: 0,
            peak: 0,
            write_timeout,
            max_input,
        }
    }

    /// From now on, at most `more` further bytes are read.
    pub(crate) fn allow_only(&mut self, more: u64) {
        self.max_input = self.max_input.min(self.bytes_in.saturating_add(more));
    }

    /// Replaces the transport (TLS upgrade or downgrade).
    pub(crate) fn set_io(&mut self, io: BoxedIo) {
        self.io = Some(io);
    }

    /// Bytes read but not consumed.
    pub(crate) fn take_buffered(&mut self) -> Vec<u8> {
        self.buf.split().to_vec()
    }

    async fn fill(
        &mut self,
        deadline: Instant,
        shutdown: BoxFuture<'_, ()>,
    ) -> Result<(), WireError> {
        if self.bytes_in >= self.max_input {
            return Err(WireError::InputLimit);
        }
        let io = self.io.as_mut().ok_or(WireError::Closed)?;
        let room = CHUNK.min(self.max_input - self.bytes_in);
        let read = async {
            let mut limited = io.take(room);
            limited.read_buf(&mut self.buf).await
        };
        let n = tokio::select! {
            biased;
            () = shutdown => return Err(WireError::Shutdown),
            r = tokio::time::timeout_at(deadline, read) => match r {
                Err(_) => return Err(WireError::Timeout),
                // A TLS peer that closes without close_notify has still closed.
                Ok(Err(e)) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Err(WireError::Closed),
                Ok(Err(e)) => return Err(WireError::Io(e.to_string())),
                Ok(Ok(n)) => n,
            },
        };
        if n == 0 {
            return Err(WireError::Closed);
        }
        self.bytes_in = self.bytes_in.saturating_add(n as u64);
        self.peak = self.peak.max(self.buf.len());
        Ok(())
    }

    /// Waits for at least one byte and returns it without consuming it.
    pub(crate) async fn peek(
        &mut self,
        deadline: Instant,
        shutdown: impl Fn() -> BoxFuture<'static, ()>,
    ) -> Result<u8, WireError> {
        loop {
            if let Some(b) = self.buf.first() {
                return Ok(*b);
            }
            self.fill(deadline, shutdown()).await?;
        }
    }

    /// Reads one packet of at most `max_len` bytes (header included).
    pub(crate) async fn read_packet(
        &mut self,
        deadline: Instant,
        max_len: usize,
        shutdown: impl Fn() -> BoxFuture<'static, ()>,
    ) -> Result<(PacketHeader, Vec<u8>), WireError> {
        loop {
            if let Some(h) = PacketHeader::parse(&self.buf) {
                let len = usize::from(h.length);
                if len < HEADER_LEN {
                    return Err(WireError::Framing(FramingError::ShortLength {
                        length: h.length,
                    }));
                }
                if len > max_len {
                    return Err(WireError::Framing(FramingError::PacketTooLong {
                        length: h.length,
                        max: max_len,
                    }));
                }
                if self.buf.len() >= len {
                    let pkt = self.buf.split_to(len);
                    return Ok((h, pkt.get(HEADER_LEN..).unwrap_or(&[]).to_vec()));
                }
            }
            self.fill(deadline, shutdown()).await?;
        }
    }

    /// Reads one SMP packet of at most `max_len` bytes (header included).
    pub(crate) async fn read_smp(
        &mut self,
        deadline: Instant,
        max_len: usize,
        shutdown: impl Fn() -> BoxFuture<'static, ()>,
    ) -> Result<(SmpHeader, Vec<u8>), WireError> {
        loop {
            if self.buf.len() >= smp::HEADER_LEN {
                let Some(h) = SmpHeader::parse(&self.buf) else {
                    let first = self.buf.first().copied().unwrap_or(0);
                    return Err(WireError::Smp(format!(
                        "byte {first:#04x} where an SMP header was expected"
                    )));
                };
                let len = usize::try_from(h.length).unwrap_or(usize::MAX);
                if len < smp::HEADER_LEN || len > max_len {
                    return Err(WireError::Smp(format!(
                        "SMP length {} outside {}..={max_len}",
                        h.length,
                        smp::HEADER_LEN
                    )));
                }
                if self.buf.len() >= len {
                    let pkt = self.buf.split_to(len);
                    return Ok((h, pkt.get(smp::HEADER_LEN..).unwrap_or(&[]).to_vec()));
                }
            }
            self.fill(deadline, shutdown()).await?;
        }
    }

    /// Writes and flushes.
    pub(crate) async fn write_all(&mut self, bytes: &[u8]) -> Result<(), WireError> {
        let io = self.io.as_mut().ok_or(WireError::Closed)?;
        let w = async {
            io.write_all(bytes).await?;
            io.flush().await
        };
        match tokio::time::timeout(self.write_timeout, w).await {
            Err(_) => Err(WireError::WriteTimeout),
            Ok(Err(e)) => Err(WireError::Io(e.to_string())),
            Ok(Ok(())) => {
                self.bytes_out = self.bytes_out.saturating_add(bytes.len() as u64);
                Ok(())
            }
        }
    }

    /// Shuts the transport down, best effort.
    pub(crate) async fn close(&mut self) {
        if let Some(mut io) = self.io.take() {
            let _ = tokio::time::timeout(self.write_timeout, io.shutdown()).await;
        }
    }
}
