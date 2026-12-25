//! Driving a generic [`rsh_base::TlsUpgrader`] through the TDS framing.
//!
//! In protocol 7.x the TLS handshake travels inside pre-login packets: the client wraps its
//! records in packets of type `0x12`, the server answers in packets of the persona's type.
//! [`PacketTlsIo`] strips and adds those headers while the handshake runs; once the engine
//! calls [`TlsControl::finish_handshake`], it passes bytes straight through, so TLS records
//! flow directly on the connection as the protocol requires.
//!
//! When encryption covers the login record only, the engine must read the record through TLS
//! and then continue in clear on the same socket. [`SharedIo`] lets the engine keep a handle
//! on the raw stream underneath the upgrader's TLS stream for that purpose.

use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{Context, Poll, ready};

use rsh_base::BoxedIo;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::codec::packet::{HEADER_LEN, PacketHeader, frame, ptype, set_packet_ids};

/// A raw stream shared between the engine and the TLS stack.
#[derive(Clone)]
pub(crate) struct SharedIo(Arc<Mutex<BoxedIo>>);

impl SharedIo {
    pub(crate) fn new(io: BoxedIo) -> Self {
        Self(Arc::new(Mutex::new(io)))
    }
}

impl AsyncRead for SharedIo {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let mut g = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        Pin::new(&mut **g).poll_read(cx, buf)
    }
}

impl AsyncWrite for SharedIo {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let mut g = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        Pin::new(&mut **g).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut g = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        Pin::new(&mut **g).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut g = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        Pin::new(&mut **g).poll_shutdown(cx)
    }
}

/// A stream that first yields bytes already read from the connection.
pub(crate) struct PrefixedIo<S> {
    prefix: Vec<u8>,
    pos: usize,
    inner: S,
}

impl<S> PrefixedIo<S> {
    pub(crate) fn new(prefix: Vec<u8>, inner: S) -> Self {
        Self {
            prefix,
            pos: 0,
            inner,
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for PrefixedIo<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.pos < self.prefix.len() {
            let n = (self.prefix.len() - self.pos).min(buf.remaining());
            let start = self.pos;
            buf.put_slice(&self.prefix[start..start + n]);
            self.pos += n;
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for PrefixedIo<S> {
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

/// Switches a [`PacketTlsIo`] from framed handshake to pass-through.
#[derive(Debug, Default)]
pub(crate) struct TlsControl {
    passthrough: AtomicBool,
}

impl TlsControl {
    /// The handshake is over: stop framing.
    pub(crate) fn finish_handshake(&self) {
        self.passthrough.store(true, Ordering::SeqCst);
    }

    fn is_passthrough(&self) -> bool {
        self.passthrough.load(Ordering::SeqCst)
    }
}

/// Most handshake bytes buffered for writing.
const MAX_STAGED: usize = 1 << 20;

/// Carries TLS records inside pre-login packets during the handshake.
pub(crate) struct PacketTlsIo<S> {
    inner: S,
    ctl: Arc<TlsControl>,
    accept_raw: bool,
    raw: bool,
    replay: Vec<u8>,
    out_type: u8,
    out_size: usize,
    next_id: u8,
    /// Every handshake packet carries the first identifier.
    constant_id: bool,
    max_in: usize,
    hdr: [u8; HEADER_LEN],
    hdr_len: usize,
    remaining: usize,
    scratch: Vec<u8>,
    staged: Vec<u8>,
    framed: Vec<u8>,
    framed_pos: usize,
}

impl<S> PacketTlsIo<S> {
    pub(crate) fn new(
        inner: S,
        ctl: Arc<TlsControl>,
        out_type: u8,
        out_size: usize,
        first_id: u8,
        max_in: usize,
        accept_raw: bool,
    ) -> Self {
        Self {
            inner,
            ctl,
            accept_raw,
            raw: false,
            replay: Vec::new(),
            out_type,
            out_size,
            next_id: first_id,
            constant_id: false,
            max_in,
            hdr: [0; HEADER_LEN],
            hdr_len: 0,
            remaining: 0,
            scratch: vec![0; 16 * 1024],
            staged: Vec::new(),
            framed: Vec::new(),
            framed_pos: 0,
        }
    }
}

impl<S> PacketTlsIo<S> {
    /// Whether every handshake packet carries the same identifier.
    pub(crate) fn constant_packet_id(mut self, constant: bool) -> Self {
        self.constant_id = constant;
        self
    }
}

fn invalid(msg: String) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg)
}

impl<S: AsyncWrite + Unpin> PacketTlsIo<S> {
    /// Frames staged handshake bytes and writes everything framed.
    fn poll_drain(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if !self.staged.is_empty() {
            let (mut bytes, next) = frame(
                self.out_type,
                0,
                &self.staged,
                self.out_size,
                0,
                self.next_id,
            );
            if self.constant_id {
                set_packet_ids(&mut bytes, self.next_id);
            } else {
                self.next_id = next;
            }
            self.staged.clear();
            if self.framed_pos == self.framed.len() {
                self.framed.clear();
                self.framed_pos = 0;
            }
            self.framed.extend_from_slice(&bytes);
        }
        while self.framed_pos < self.framed.len() {
            let n =
                ready!(Pin::new(&mut self.inner).poll_write(cx, &self.framed[self.framed_pos..]))?;
            if n == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            self.framed_pos += n;
        }
        self.framed.clear();
        self.framed_pos = 0;
        Poll::Ready(Ok(()))
    }

    fn has_pending(&self) -> bool {
        !self.staged.is_empty() || self.framed_pos < self.framed.len()
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for PacketTlsIo<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        // The TLS stack waits for the peer: make sure our last flight went out.
        if this.has_pending()
            && let Poll::Ready(Err(e)) = this.poll_drain(cx)
        {
            return Poll::Ready(Err(e));
        }
        if !this.replay.is_empty() {
            let n = this.replay.len().min(buf.remaining());
            buf.put_slice(&this.replay[..n]);
            this.replay.drain(..n);
            return Poll::Ready(Ok(()));
        }
        if this.raw || (this.ctl.is_passthrough() && this.remaining == 0 && this.hdr_len == 0) {
            return Pin::new(&mut this.inner).poll_read(cx, buf);
        }
        loop {
            if this.remaining == 0 {
                while this.hdr_len < HEADER_LEN {
                    let mut rb = ReadBuf::new(&mut this.hdr[this.hdr_len..]);
                    ready!(Pin::new(&mut this.inner).poll_read(cx, &mut rb))?;
                    let n = rb.filled().len();
                    if n == 0 {
                        return Poll::Ready(Ok(()));
                    }
                    this.hdr_len += n;
                }
                this.hdr_len = 0;
                // A TLS record header (content type 20..=23, major version 3) where a packet
                // header was expected: the client stopped wrapping. TDS defines no packet
                // types in that range, so the two cannot be confused.
                if this.accept_raw && (0x14..=0x17).contains(&this.hdr[0]) && this.hdr[1] == 0x03 {
                    this.raw = true;
                    let n = HEADER_LEN.min(buf.remaining());
                    buf.put_slice(&this.hdr[..n]);
                    this.replay = this.hdr[n..].to_vec();
                    return Poll::Ready(Ok(()));
                }
                let h =
                    PacketHeader::parse(&this.hdr).ok_or_else(|| invalid("short header".into()))?;
                if h.ptype != ptype::PRELOGIN {
                    return Poll::Ready(Err(invalid(format!(
                        "packet type {:#04x} during the TLS handshake",
                        h.ptype
                    ))));
                }
                let len = h
                    .payload_len()
                    .filter(|_| usize::from(h.length) <= this.max_in)
                    .ok_or_else(|| invalid(format!("handshake packet length {}", h.length)))?;
                this.remaining = len;
                if len == 0 {
                    continue;
                }
            }
            let want = this.remaining.min(buf.remaining()).min(this.scratch.len());
            if want == 0 {
                return Poll::Ready(Ok(()));
            }
            let mut rb = ReadBuf::new(&mut this.scratch[..want]);
            ready!(Pin::new(&mut this.inner).poll_read(cx, &mut rb))?;
            let n = rb.filled().len();
            if n == 0 {
                return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
            }
            buf.put_slice(&this.scratch[..n]);
            this.remaining -= n;
            return Poll::Ready(Ok(()));
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for PacketTlsIo<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        // Once the client has switched to raw records, so does the server (TLS 1.3 sends
        // session tickets after the handshake).
        if this.ctl.is_passthrough() || this.raw {
            if this.has_pending() {
                ready!(this.poll_drain(cx))?;
            }
            return Pin::new(&mut this.inner).poll_write(cx, buf);
        }
        if this.staged.len().saturating_add(buf.len()) > MAX_STAGED {
            return Poll::Ready(Err(invalid("handshake flight too large".into())));
        }
        this.staged.extend_from_slice(buf);
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.poll_drain(cx))?;
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.poll_drain(cx))?;
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn frames_handshake_then_passes_through() {
        let (a, mut b) = tokio::io::duplex(4096);
        let ctl = Arc::new(TlsControl::default());
        let mut io = PacketTlsIo::new(a, ctl.clone(), 0x12, 512, 1, 4096, false);
        // Server writes a flight: framed on flush.
        io.write_all(&[0x16; 600]).await.expect("write");
        io.flush().await.expect("flush");
        let mut got = vec![0u8; 600 + 16];
        b.read_exact(&mut got).await.expect("read");
        assert_eq!(&got[..2], &[0x12, 0x00]);
        assert_eq!(u16::from_be_bytes([got[2], got[3]]), 512);
        assert_eq!(got[512 + 1], 0x01);
        // Client sends a framed record: unframed on read.
        let mut pkt = vec![0x12, 0x01, 0x00, 0x0B, 0, 0, 1, 0];
        pkt.extend_from_slice(&[1, 2, 3]);
        b.write_all(&pkt).await.expect("client write");
        let mut three = [0u8; 3];
        io.read_exact(&mut three).await.expect("read");
        assert_eq!(three, [1, 2, 3]);
        // Wrong packet type during the handshake.
        b.write_all(&[0x10, 0x01, 0x00, 0x08, 0, 0, 1, 0])
            .await
            .expect("w");
        assert!(io.read(&mut three).await.is_err());
        // After the handshake: raw bytes.
        ctl.finish_handshake();
        b.write_all(&[7, 7]).await.expect("w");
        let mut two = [0u8; 2];
        io.read_exact(&mut two).await.expect("read");
        assert_eq!(two, [7, 7]);
        io.write_all(&[5]).await.expect("w");
        io.flush().await.expect("f");
        let mut one = [0u8; 1];
        b.read_exact(&mut one).await.expect("read");
        assert_eq!(one, [5]);
    }

    #[tokio::test]
    async fn unwrapped_records_are_accepted_only_when_allowed() {
        for accept in [false, true] {
            let (a, mut b) = tokio::io::duplex(4096);
            let mut io = PacketTlsIo::new(
                a,
                Arc::new(TlsControl::default()),
                0x12,
                512,
                1,
                4096,
                accept,
            );
            let record = [0x17, 0x03, 0x03, 0x00, 0x05, 1, 2, 3, 4, 5];
            b.write_all(&record).await.expect("w");
            let mut got = [0u8; 10];
            let r = io.read_exact(&mut got).await;
            if accept {
                r.expect("passes through");
                assert_eq!(got, record);
            } else {
                assert!(r.is_err());
            }
        }
    }

    #[tokio::test]
    async fn prefixed_io_replays_prefix() {
        let (a, mut b) = tokio::io::duplex(64);
        let mut p = PrefixedIo::new(vec![1, 2], a);
        b.write_all(&[3]).await.expect("w");
        let mut got = [0u8; 3];
        p.read_exact(&mut got).await.expect("r");
        assert_eq!(got, [1, 2, 3]);
    }
}
