//! The first bytes a client sends after `AUTH` was accepted: whether they can be a TLS record
//! at all. A TLS library looks at a record header before it says anything, and a product
//! tells a client that sent something else in plain text (`tls.bad_hello`).

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use rsh_base::BoxedIo;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};

/// Bytes read before anything is judged: a record header.
pub(crate) const HEADER: usize = 5;

/// What the first bytes are.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum FirstBytes {
    /// May be a TLS record, so the handshake judges it.
    Tls,
    /// The start of an HTTP request.
    Http,
    /// The start of an HTTP proxy request.
    Proxy,
    /// Anything else.
    Other,
}

/// Sorts a record header, in the order OpenSSL does.
pub(crate) fn classify(head: &[u8; HEADER]) -> FirstBytes {
    let [kind, major, third, ..] = *head;
    // A version 3 record, or a hello in the SSL 2 format.
    if major == 3 || (kind & 0x80 != 0 && third == 1) {
        FirstBytes::Tls
    } else if [&b"GET "[..], b"POST ", b"HEAD ", b"PUT "]
        .iter()
        .any(|m| head.starts_with(m))
    {
        FirstBytes::Http
    } else if head.starts_with(b"CONNE") {
        FirstBytes::Proxy
    } else {
        FirstBytes::Other
    }
}

/// Reads a record header.
pub(crate) async fn read_header(io: &mut BoxedIo) -> io::Result<[u8; HEADER]> {
    let mut head = [0; HEADER];
    io.read_exact(&mut head).await?;
    Ok(head)
}

/// A stream that gives back the header already read before anything new.
pub(crate) struct Replay {
    head: [u8; HEADER],
    given: usize,
    inner: BoxedIo,
}

impl Replay {
    pub(crate) fn new(head: [u8; HEADER], inner: BoxedIo) -> Self {
        Self {
            head,
            given: 0,
            inner,
        }
    }
}

impl AsyncRead for Replay {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let left = self.head.get(self.given..).unwrap_or_default();
        if left.is_empty() {
            return Pin::new(&mut self.inner).poll_read(cx, buf);
        }
        let n = left.len().min(buf.remaining());
        buf.put_slice(left.get(..n).unwrap_or_default());
        self.given = self.given.saturating_add(n);
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for Replay {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn first_bytes_are_sorted_as_openssl_sorts_them() {
        for (head, want) in [
            (&[0x16, 0x03, 0x01, 0x00, 0xf5], FirstBytes::Tls),
            (&[0x15, 0x03, 0x03, 0x00, 0x02], FirstBytes::Tls),
            (&[0x80, 0x2e, 0x01, 0x00, 0x02], FirstBytes::Tls),
            (&[0x16, 0x02, 0x00, 0x00, 0x05], FirstBytes::Other),
            (b"PBSZ ", FirstBytes::Other),
            (b"GET /", FirstBytes::Http),
            (b"POST ", FirstBytes::Http),
            (b"CONNE", FirstBytes::Proxy),
        ] {
            assert_eq!(classify(head), want, "{head:02x?}");
        }
    }
}
