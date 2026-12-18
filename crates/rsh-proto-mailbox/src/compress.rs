//! Raw DEFLATE (RFC 1951) in both directions of a transport, for IMAP COMPRESS=DEFLATE
//! (RFC 4978).
//!
//! Reads inflate the client's stream; inflated output per read is bounded by the caller's
//! buffer, so a decompression bomb costs no more memory than ordinary input, and the session
//! input limit counts inflated bytes. Writes are compressed into a buffer; a flush ends the
//! compressed block with a sync flush, so every batch of responses reaches the client whole.

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, ready};

use miniz_oxide::deflate::core::{
    CompressorOxide, TDEFLFlush, TDEFLStatus, compress, create_comp_flags_from_zip_params,
};
use miniz_oxide::inflate::stream::{InflateState, inflate};
use miniz_oxide::{DataFormat, MZError, MZFlush, MZStatus};
use rsh_base::BoxedIo;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// Compressed bytes read from the transport at once.
const IN_CHUNK: usize = 16 * 1024;
/// Compressed bytes kept waiting for the transport before writes wait too.
const OUT_HIGH_WATER: usize = 256 * 1024;
/// Compression level (zlib scale).
const LEVEL: i32 = 6;

/// A transport with DEFLATE applied in both directions.
pub(crate) struct DeflateIo {
    inner: BoxedIo,
    inflater: Box<InflateState>,
    in_buf: Vec<u8>,
    in_pos: usize,
    in_eof: bool,
    /// The last inflate call filled the output: more output may be pending without input.
    out_full: bool,
    /// The client's stream ended (final block) or is corrupt.
    done: bool,
    deflater: Box<CompressorOxide>,
    out_buf: Vec<u8>,
    out_pos: usize,
    /// Data was compressed since the last sync flush.
    dirty: bool,
}

impl DeflateIo {
    /// Wraps `inner`; `pending` are compressed bytes already read from it.
    pub(crate) fn new(inner: BoxedIo, pending: &[u8]) -> Self {
        let flags = create_comp_flags_from_zip_params(LEVEL, -15, 0);
        Self {
            inner,
            inflater: InflateState::new_boxed(DataFormat::Raw),
            in_buf: pending.to_vec(),
            in_pos: 0,
            in_eof: false,
            out_full: false,
            done: false,
            deflater: Box::new(CompressorOxide::new(flags)),
            out_buf: Vec::new(),
            out_pos: 0,
            dirty: false,
        }
    }

    /// Compresses `data` (all of it) into the output buffer with `flush`.
    fn deflate_into(&mut self, mut data: &[u8], flush: TDEFLFlush) -> io::Result<()> {
        loop {
            let start = self.out_buf.len();
            let room = data.len().saturating_add(64).clamp(1024, 64 * 1024);
            self.out_buf.resize(start.saturating_add(room), 0);
            let out = self.out_buf.get_mut(start..).unwrap_or(&mut []);
            let (status, used, written) = compress(&mut self.deflater, data, out, flush);
            self.out_buf.truncate(start.saturating_add(written));
            data = data.get(used..).unwrap_or(&[]);
            match status {
                TDEFLStatus::Okay | TDEFLStatus::Done => {}
                TDEFLStatus::BadParam | TDEFLStatus::PutBufFailed => {
                    return Err(io::Error::other("deflate failed"));
                }
            }
            // Done when the input is used and the output did not fill the room given.
            if data.is_empty() && written < room {
                return Ok(());
            }
        }
    }

    /// Writes buffered compressed bytes to the transport.
    fn poll_drain(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.out_pos < self.out_buf.len() {
            let pending = self.out_buf.get(self.out_pos..).unwrap_or(&[]);
            let n = ready!(Pin::new(&mut self.inner).poll_write(cx, pending))?;
            if n == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            self.out_pos = self.out_pos.saturating_add(n);
        }
        self.out_buf.clear();
        self.out_pos = 0;
        Poll::Ready(Ok(()))
    }
}

impl AsyncRead for DeflateIo {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        loop {
            if this.done {
                return Poll::Ready(Ok(()));
            }
            if this.in_pos < this.in_buf.len() || this.out_full {
                let input = this.in_buf.get(this.in_pos..).unwrap_or(&[]);
                let out = buf.initialize_unfilled();
                let room = out.len();
                let r = inflate(&mut this.inflater, input, out, MZFlush::None);
                this.in_pos = this.in_pos.saturating_add(r.bytes_consumed);
                this.out_full = r.bytes_written == room;
                buf.advance(r.bytes_written);
                match r.status {
                    Ok(MZStatus::StreamEnd) => this.done = true,
                    Ok(_) | Err(MZError::Buf) => {}
                    Err(_) => {
                        this.done = true;
                        if r.bytes_written == 0 {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "corrupt DEFLATE stream",
                            )));
                        }
                    }
                }
                if r.bytes_written > 0 {
                    return Poll::Ready(Ok(()));
                }
                if this.in_pos < this.in_buf.len() && r.bytes_consumed > 0 {
                    continue;
                }
            }
            if this.in_eof {
                return Poll::Ready(Ok(()));
            }
            // More compressed input is needed; unconsumed bytes are kept in front.
            let tail = this.in_buf.split_off(this.in_pos.min(this.in_buf.len()));
            this.in_buf = tail;
            this.in_pos = 0;
            let keep = this.in_buf.len();
            if keep > 4 * IN_CHUNK {
                this.done = true;
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "DEFLATE stream makes no progress",
                )));
            }
            this.in_buf.resize(keep.saturating_add(IN_CHUNK), 0);
            let mut rb = ReadBuf::new(this.in_buf.get_mut(keep..).unwrap_or(&mut []));
            let res = Pin::new(&mut this.inner).poll_read(cx, &mut rb);
            let n = rb.filled().len();
            match res {
                Poll::Pending => {
                    this.in_buf.truncate(keep);
                    return Poll::Pending;
                }
                Poll::Ready(Err(e)) => {
                    this.in_buf.truncate(keep);
                    return Poll::Ready(Err(e));
                }
                Poll::Ready(Ok(())) => {
                    this.in_buf.truncate(keep.saturating_add(n));
                    if n == 0 {
                        this.in_eof = true;
                    }
                }
            }
        }
    }
}

impl AsyncWrite for DeflateIo {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if this.out_buf.len().saturating_sub(this.out_pos) > OUT_HIGH_WATER {
            ready!(this.poll_drain(cx))?;
        }
        if data.is_empty() {
            return Poll::Ready(Ok(0));
        }
        this.deflate_into(data, TDEFLFlush::None)?;
        this.dirty = true;
        Poll::Ready(Ok(data.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.dirty {
            this.deflate_into(&[], TDEFLFlush::Sync)?;
            this.dirty = false;
        }
        ready!(this.poll_drain(cx))?;
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.dirty {
            this.deflate_into(&[], TDEFLFlush::Sync)?;
            this.dirty = false;
        }
        ready!(this.poll_drain(cx))?;
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}
