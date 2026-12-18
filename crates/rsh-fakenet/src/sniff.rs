//! Classifies the first bytes of a client-first TCP stream.

use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt};

use crate::util::starts_with_ignore_case;

/// What the first bytes look like.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Sniffed {
    /// A TLS (or SSLv2-compatible) ClientHello.
    Tls,
    /// An HTTP/1.x request line, or the HTTP/2 connection preface.
    Http,
    /// An SMTP client speaking first (`EHLO`/`HELO`).
    Smtp,
    /// IRC client registration (`NICK`, `USER`, `PASS`, `CAP`).
    Irc,
    /// An SSH identification string.
    Ssh,
    /// Anything else.
    Unknown,
}

/// Result of examining a prefix.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SniffState {
    Decided(Sniffed),
    /// The prefix is consistent with a known protocol but too short to tell.
    NeedMore,
}

const HTTP_METHODS: [&[u8]; 16] = [
    b"GET ",
    b"POST ",
    b"HEAD ",
    b"PUT ",
    b"DELETE ",
    b"OPTIONS ",
    b"PATCH ",
    b"CONNECT ",
    b"TRACE ",
    b"PROPFIND ",
    b"PROPPATCH ",
    b"MKCOL ",
    b"COPY ",
    b"MOVE ",
    b"LOCK ",
    b"UNLOCK ",
];

const H2_PREFACE: &[u8] = b"PRI * HTTP/2.0";

const TOKENS: [(&[u8], Sniffed); 7] = [
    (b"EHLO ", Sniffed::Smtp),
    (b"HELO ", Sniffed::Smtp),
    (b"NICK ", Sniffed::Irc),
    (b"USER ", Sniffed::Irc),
    (b"PASS ", Sniffed::Irc),
    (b"CAP ", Sniffed::Irc),
    (b"SSH-", Sniffed::Ssh),
];

/// Classifies `buf`. Never panics; examines at most a few dozen bytes.
pub fn sniff(buf: &[u8]) -> SniffState {
    let Some(&first) = buf.first() else {
        return SniffState::NeedMore;
    };
    if first == 0x16 {
        return match (buf.get(1), buf.get(2)) {
            (Some(0x03), Some(minor)) if *minor <= 0x04 => SniffState::Decided(Sniffed::Tls),
            (Some(0x03), None) | (None, _) => SniffState::NeedMore,
            _ => SniffState::Decided(Sniffed::Unknown),
        };
    }
    // SSLv2-compatible ClientHello: 2-byte length with the high bit set, then msg type 1.
    if first & 0x80 != 0 {
        return match (buf.get(2), buf.get(3)) {
            (Some(0x01), Some(0x03 | 0x02)) => SniffState::Decided(Sniffed::Tls),
            (Some(0x01), None) | (None, _) => SniffState::NeedMore,
            _ => SniffState::Decided(Sniffed::Unknown),
        };
    }
    let mut need_more = false;
    for m in HTTP_METHODS.iter().chain(std::iter::once(&H2_PREFACE)) {
        if buf.starts_with(m) {
            return SniffState::Decided(Sniffed::Http);
        }
        if m.starts_with(buf) {
            need_more = true;
        }
    }
    for (token, kind) in TOKENS {
        if starts_with_ignore_case(buf, token) {
            return SniffState::Decided(kind);
        }
        if buf.len() < token.len() && starts_with_ignore_case(token, buf) {
            need_more = true;
        }
    }
    if need_more {
        SniffState::NeedMore
    } else {
        SniffState::Decided(Sniffed::Unknown)
    }
}

/// Outcome of reading the first bytes of a stream.
#[derive(Debug)]
pub struct Sniff {
    /// Bytes consumed from the stream (must be replayed to the handler).
    pub bytes: Vec<u8>,
    /// `None` when the client sent nothing before the timeout or closed.
    pub kind: Option<Sniffed>,
    /// The client closed the stream.
    pub eof: bool,
}

/// Reads from `io` until the prefix is classified, `max` bytes were read, the client closes,
/// or `timeout` elapses.
pub async fn read_and_sniff<R: AsyncRead + Unpin>(
    io: &mut R,
    max: usize,
    timeout: Duration,
) -> std::io::Result<Sniff> {
    let max = max.max(8);
    let mut bytes = Vec::with_capacity(max);
    let deadline = tokio::time::Instant::now() + timeout;
    let mut chunk = vec![0u8; max];
    loop {
        let remaining = max.saturating_sub(bytes.len());
        if remaining == 0 {
            let kind = match sniff(&bytes) {
                SniffState::Decided(k) => k,
                SniffState::NeedMore => Sniffed::Unknown,
            };
            return Ok(Sniff {
                bytes,
                kind: Some(kind),
                eof: false,
            });
        }
        let buf = chunk.get_mut(..remaining).unwrap_or_default();
        let read = tokio::time::timeout_at(deadline, io.read(buf)).await;
        match read {
            Err(_elapsed) => {
                let kind = if bytes.is_empty() {
                    None
                } else {
                    Some(match sniff(&bytes) {
                        SniffState::Decided(k) => k,
                        SniffState::NeedMore => Sniffed::Unknown,
                    })
                };
                return Ok(Sniff {
                    bytes,
                    kind,
                    eof: false,
                });
            }
            Ok(Err(e)) => return Err(e),
            Ok(Ok(0)) => {
                let kind = if bytes.is_empty() {
                    None
                } else {
                    Some(match sniff(&bytes) {
                        SniffState::Decided(k) => k,
                        SniffState::NeedMore => Sniffed::Unknown,
                    })
                };
                return Ok(Sniff {
                    bytes,
                    kind,
                    eof: true,
                });
            }
            Ok(Ok(n)) => {
                bytes.extend_from_slice(buf.get(..n).unwrap_or_default());
                if let SniffState::Decided(k) = sniff(&bytes) {
                    return Ok(Sniff {
                        bytes,
                        kind: Some(k),
                        eof: false,
                    });
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies() {
        use SniffState::*;
        assert_eq!(sniff(b""), NeedMore);
        assert_eq!(sniff(&[0x16]), NeedMore);
        assert_eq!(sniff(&[0x16, 0x03]), NeedMore);
        assert_eq!(sniff(&[0x16, 0x03, 0x01, 0x02]), Decided(Sniffed::Tls));
        assert_eq!(sniff(&[0x16, 0x05, 0x01]), Decided(Sniffed::Unknown));
        assert_eq!(sniff(&[0x80, 0x2e, 0x01, 0x03]), Decided(Sniffed::Tls));
        assert_eq!(sniff(b"GE"), NeedMore);
        assert_eq!(sniff(b"GET / HTTP/1.1"), Decided(Sniffed::Http));
        assert_eq!(sniff(b"PRI * HTTP/2.0\r\n"), Decided(Sniffed::Http));
        assert_eq!(sniff(b"ehlo x\r\n"), Decided(Sniffed::Smtp));
        assert_eq!(sniff(b"NICK bot\r\n"), Decided(Sniffed::Irc));
        assert_eq!(sniff(b"SSH-2.0-x\r\n"), Decided(Sniffed::Ssh));
        assert_eq!(sniff(b"\x00\x01binary"), Decided(Sniffed::Unknown));
        assert_eq!(sniff(b"get / http/1.1"), Decided(Sniffed::Unknown));
    }

    #[tokio::test]
    async fn silent_client_times_out() {
        let (mut a, _b) = tokio::io::duplex(64);
        let s = read_and_sniff(&mut a, 64, Duration::from_millis(20))
            .await
            .unwrap();
        assert!(s.kind.is_none() && s.bytes.is_empty() && !s.eof);
    }

    #[tokio::test]
    async fn reads_until_decided() {
        use tokio::io::AsyncWriteExt;
        let (mut a, mut b) = tokio::io::duplex(64);
        b.write_all(b"PO").await.unwrap();
        let task = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(10)).await;
            b.write_all(b"ST /x HTTP/1.1\r\n").await.unwrap();
            b
        });
        let s = read_and_sniff(&mut a, 64, Duration::from_secs(2))
            .await
            .unwrap();
        assert_eq!(s.kind, Some(Sniffed::Http));
        assert!(s.bytes.starts_with(b"POST "));
        drop(task.await.unwrap());
    }
}
