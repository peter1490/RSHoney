//! The clients of the detector checks: one connection, some bytes, what came back. Everything
//! read is bounded, and nothing read is trusted.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use rustls::ClientConfig;
use rustls::pki_types::{CertificateDer, ServerName};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

use crate::capture::model::TlsClientProfile;
use crate::capture::tls::{client_config, server_name};
use crate::error::LabError;

/// Most bytes kept of one answer.
pub const MAX_ANSWER: usize = 4 << 20;
/// Longest wait for a connection.
const CONNECT: Duration = Duration::from_secs(5);

/// How to speak TLS to a server: any certificate is accepted.
#[derive(Clone)]
pub struct Tls {
    config: Arc<ClientConfig>,
    name: ServerName<'static>,
}

impl Tls {
    /// TLS with server name `sni`, offering the application protocols `alpn`.
    pub fn new(sni: &str, alpn: &[&str], addr: SocketAddr) -> Result<Self, LabError> {
        let profile = TlsClientProfile {
            alpn: alpn.iter().map(|a| (*a).to_owned()).collect(),
            ..TlsClientProfile::default()
        };
        Ok(Self {
            config: client_config(&profile)?,
            name: server_name(Some(sni), addr.ip()),
        })
    }
}

/// What a server did with one connection.
#[derive(Clone, Debug, Default)]
pub struct Answer {
    /// The bytes received (inside TLS when it was asked for), at most [`MAX_ANSWER`].
    pub data: Vec<u8>,
    /// The connection was made (and the TLS handshake done, when asked for).
    pub connected: bool,
    /// The server ended the connection, cleanly or not, before the wait was over.
    pub closed: bool,
    /// Time from the end of the write to the first byte.
    pub first_byte: Option<Duration>,
    /// Time from the end of the write until the server ended the connection.
    pub closed_after: Option<Duration>,
    /// The protocol ALPN agreed on.
    pub alpn: Option<String>,
    /// The certificates the server presented, leaf first.
    pub chain: Vec<Vec<u8>>,
}

/// How long to read.
#[derive(Clone, Copy, Debug)]
pub struct Wait {
    /// Longest wait altogether.
    pub total: Duration,
    /// Quiet time after a byte that ends the read; `total` to read until the server closes.
    pub idle: Duration,
}

impl Wait {
    /// Reads until the server has been quiet for 500 ms, for at most 5 s.
    pub const SHORT: Wait = Wait {
        total: Duration::from_secs(5),
        idle: Duration::from_millis(500),
    };
}

trait Stream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Stream for T {}

/// An open connection.
pub struct Conn {
    stream: Box<dyn Stream>,
    /// The protocol ALPN agreed on.
    pub alpn: Option<String>,
    /// The certificates the server presented, leaf first.
    pub chain: Vec<Vec<u8>>,
}

impl Conn {
    /// Connects to `addr`, with a TLS handshake when `tls` is given.
    pub async fn open(addr: SocketAddr, tls: Option<&Tls>) -> Option<Conn> {
        let tcp = tokio::time::timeout(CONNECT, TcpStream::connect(addr))
            .await
            .ok()?
            .ok()?;
        let _ = tcp.set_nodelay(true);
        let Some(tls) = tls else {
            return Some(Conn {
                stream: Box::new(tcp),
                alpn: None,
                chain: Vec::new(),
            });
        };
        let connector = TlsConnector::from(tls.config.clone());
        let stream = tokio::time::timeout(CONNECT, connector.connect(tls.name.clone(), tcp))
            .await
            .ok()?
            .ok()?;
        let session = stream.get_ref().1;
        let alpn = session
            .alpn_protocol()
            .map(|p| String::from_utf8_lossy(p).into_owned());
        let chain = session
            .peer_certificates()
            .map(|c| {
                c.iter()
                    .map(|d: &CertificateDer<'_>| d.as_ref().to_vec())
                    .collect()
            })
            .unwrap_or_default();
        Some(Conn {
            stream: Box::new(stream),
            alpn,
            chain,
        })
    }

    /// Writes all of `bytes`; `false` when the server did not take them.
    pub async fn send(&mut self, bytes: &[u8]) -> bool {
        let write = async {
            self.stream.write_all(bytes).await?;
            self.stream.flush().await
        };
        matches!(tokio::time::timeout(CONNECT, write).await, Ok(Ok(())))
    }

    /// Reads as `wait` says, appending to what `answer` holds.
    pub async fn read(&mut self, wait: Wait, answer: &mut Answer) {
        let start = Instant::now();
        let mut buf = vec![0u8; 16 * 1024];
        let mut heard = false;
        loop {
            let left = wait.total.saturating_sub(start.elapsed());
            if left.is_zero() {
                break;
            }
            let limit = if heard { wait.idle.min(left) } else { left };
            match tokio::time::timeout(limit, self.stream.read(&mut buf)).await {
                Err(_) => break,
                Ok(Ok(0)) | Ok(Err(_)) => {
                    answer.closed = true;
                    answer.closed_after = Some(start.elapsed());
                    break;
                }
                Ok(Ok(n)) => {
                    answer.first_byte.get_or_insert_with(|| start.elapsed());
                    heard = true;
                    let room = MAX_ANSWER.saturating_sub(answer.data.len());
                    answer
                        .data
                        .extend_from_slice(buf.get(..n.min(room)).unwrap_or(&[]));
                    if room == 0 {
                        break;
                    }
                }
            }
        }
    }
}

/// Connects, sends `bytes` and reads.
pub async fn exchange(addr: SocketAddr, tls: Option<&Tls>, bytes: &[u8], wait: Wait) -> Answer {
    let mut answer = Answer::default();
    let Some(mut conn) = Conn::open(addr, tls).await else {
        return answer;
    };
    answer.connected = true;
    answer.alpn = conn.alpn.clone();
    answer.chain = conn.chain.clone();
    // A server may answer and close while the rest of an oversized request is still being
    // written: what it said is read either way.
    if !bytes.is_empty() {
        let _ = conn.send(bytes).await;
    }
    conn.read(wait, &mut answer).await;
    answer
}

/// One HTTP/1 response.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HttpAnswer {
    pub status: u16,
    /// The status line.
    pub line: String,
    /// Header names and values, in order, as sent.
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl HttpAnswer {
    /// The first value of the header `name` (ASCII case insensitive).
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() {
        return None;
    }
    hay.windows(needle.len()).position(|w| w == needle)
}

/// Most responses read from one answer.
const MAX_RESPONSES: usize = 4096;

/// Parses one response from the start of `data`; returns it and the bytes it took. A body with
/// neither length nor chunking runs to the end. `head` says the request was HEAD.
fn parse_one(data: &[u8], head: bool) -> Option<(HttpAnswer, usize)> {
    if !data.starts_with(b"HTTP/") {
        return None;
    }
    let end = find(data, b"\r\n\r\n")?;
    let block = String::from_utf8_lossy(data.get(..end)?).into_owned();
    let mut lines = block.split("\r\n");
    let line = lines.next()?.to_owned();
    let status: u16 = line.split(' ').nth(1)?.parse().ok()?;
    let headers: Vec<(String, String)> = lines
        .filter_map(|l| l.split_once(':'))
        .map(|(n, v)| (n.to_owned(), v.trim().to_owned()))
        .collect();
    let mut answer = HttpAnswer {
        status,
        line,
        headers,
        body: Vec::new(),
    };
    let start = end.saturating_add(4);
    let rest = data.get(start..)?;
    if head || status < 200 || status == 204 || status == 304 {
        return Some((answer, start));
    }
    if answer
        .header("transfer-encoding")
        .is_some_and(|v| v.to_ascii_lowercase().contains("chunked"))
    {
        let (body, used) = dechunk(rest);
        answer.body = body;
        return Some((answer, start.saturating_add(used)));
    }
    let length = answer
        .header("content-length")
        .and_then(|v| v.parse::<usize>().ok());
    let take = length.map_or(rest.len(), |l| l.min(rest.len()));
    answer.body = rest.get(..take)?.to_vec();
    Some((answer, start.saturating_add(take)))
}

fn dechunk(mut data: &[u8]) -> (Vec<u8>, usize) {
    let total = data.len();
    let mut body = Vec::new();
    while let Some(end) = find(data, b"\r\n") {
        let size = data
            .get(..end)
            .and_then(|l| std::str::from_utf8(l).ok())
            .and_then(|l| usize::from_str_radix(l.split(';').next()?.trim(), 16).ok());
        let Some(size) = size else {
            break;
        };
        let from = end.saturating_add(2);
        if size == 0 {
            // The trailer section ends with an empty line.
            let tail = data.get(end..).unwrap_or_default();
            let used = find(tail, b"\r\n\r\n").map_or(data.len(), |p| end.saturating_add(p + 4));
            data = data.get(used..).unwrap_or_default();
            break;
        }
        let to = from.saturating_add(size);
        let Some(chunk) = data.get(from..to) else {
            break;
        };
        body.extend_from_slice(chunk);
        data = data.get(to.saturating_add(2)..).unwrap_or_default();
    }
    (body, total.saturating_sub(data.len()))
}

/// The responses in `data`, in order. `head` says the requests were HEAD.
pub fn responses(data: &[u8], head: bool) -> Vec<HttpAnswer> {
    let mut out = Vec::new();
    let mut at = 0usize;
    while out.len() < MAX_RESPONSES {
        let Some(rest) = data.get(at..) else {
            break;
        };
        let Some((answer, used)) = parse_one(rest, head) else {
            break;
        };
        if used == 0 {
            break;
        }
        out.push(answer);
        at = at.saturating_add(used);
    }
    out
}

/// The first response in `data`.
pub fn response(data: &[u8]) -> Option<HttpAnswer> {
    parse_one(data, false).map(|(a, _)| a)
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn responses_are_split_by_length_and_by_chunks() {
        let data = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhiHTTP/1.1 404 Not Found\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\nHTTP/1.1 204 No Content\r\n\r\n";
        let r = responses(data, false);
        assert_eq!(
            r.iter()
                .map(|a| (a.status, a.body.clone()))
                .collect::<Vec<_>>(),
            vec![
                (200, b"hi".to_vec()),
                (404, b"abc".to_vec()),
                (204, Vec::new())
            ]
        );
    }

    proptest! {
        #[test]
        fn any_bytes_parse_without_panic(data in proptest::collection::vec(any::<u8>(), 0..600), head in any::<bool>()) {
            let _ = responses(&data, head);
            let mut http = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec();
            http.extend_from_slice(&data);
            let _ = responses(&http, head);
        }
    }
}
