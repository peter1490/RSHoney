//! Hand-built ClientHellos, one exchange per connection, and what came back.
//!
//! The server's bytes are hostile input (they may come from anything listening on the port):
//! everything is bounded and every length is checked.

use std::io;
use std::net::SocketAddr;
use std::time::Duration;

use rsh_base::Env;
use rsh_tls::describe::ServerHelloSummary;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use super::StartTls;

use crate::error::LabError;

/// Most bytes read from the server in one exchange.
const MAX_EXCHANGE: usize = 256 << 10;
/// Most bytes of a non-TLS answer kept whole (what a persona's `respond` reaction takes).
const MAX_ANSWER: usize = 16_384;
/// Most records and handshake messages looked at.
const MAX_ITEMS: usize = 256;
/// Longest text after an alert kept.
const MAX_TRAILER: usize = 1024;

/// Record content types.
pub(crate) const CCS: u8 = 20;
pub(crate) const ALERT: u8 = 21;
pub(crate) const HANDSHAKE: u8 = 22;
pub(crate) const APPLICATION_DATA: u8 = 23;

/// How the server answered one hello.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "kind")]
pub enum Reply {
    /// A ServerHello for this version (`tls1.0` … `tls1.3`).
    Hello { version: String },
    /// A HelloRetryRequest naming this group.
    Retry { group: u16 },
    /// An alert and no ServerHello.
    Alert { level: u8, description: u8 },
    /// The connection was closed or reset without a byte.
    Closed,
    /// Nothing arrived within the timeout and the connection stayed open.
    Silent,
    /// Bytes that are not a TLS answer (for instance an HTTP response), first 64 kept in
    /// `start`; `data` holds all of them, in hexadecimal, when the server closed after them
    /// and they are at most [`rsh_tls`]'s largest `respond` answer.
    Other {
        start: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        data: Option<String>,
    },
}

/// One ClientHello, field by field.
#[derive(Clone, Debug)]
pub(crate) struct Hello {
    pub record_version: u16,
    pub legacy_version: u16,
    pub session_id_len: usize,
    pub suites: Vec<u16>,
    pub compression: Vec<u8>,
    pub extensions: Vec<(u16, Vec<u8>)>,
}

fn be16(v: usize) -> [u8; 2] {
    u16::try_from(v).unwrap_or(u16::MAX).to_be_bytes()
}

/// `bytes` behind a two-byte length.
pub(crate) fn vec16(bytes: &[u8]) -> Vec<u8> {
    let mut out = be16(bytes.len()).to_vec();
    out.extend_from_slice(bytes);
    out
}

fn vec8(bytes: &[u8]) -> Vec<u8> {
    let mut out = vec![u8::try_from(bytes.len()).unwrap_or(u8::MAX)];
    out.extend_from_slice(bytes);
    out
}

/// A list of code points behind a two-byte length.
pub(crate) fn list16(values: &[u16]) -> Vec<u8> {
    let flat: Vec<u8> = values.iter().flat_map(|v| v.to_be_bytes()).collect();
    vec16(&flat)
}

/// The server_name extension body.
pub(crate) fn sni_body(name: &str) -> Vec<u8> {
    let mut entry = vec![0u8];
    entry.extend_from_slice(&vec16(name.as_bytes()));
    vec16(&entry)
}

/// The ALPN extension body.
pub(crate) fn alpn_body(protocols: &[&str]) -> Vec<u8> {
    let flat: Vec<u8> = protocols.iter().flat_map(|p| vec8(p.as_bytes())).collect();
    vec16(&flat)
}

impl Hello {
    /// The handshake message.
    pub fn message(&self, env: &dyn Env) -> Vec<u8> {
        self.encode(env, true)
    }

    /// The handshake message with no extensions block at all, not even an empty one.
    pub fn message_without_block(&self, env: &dyn Env) -> Vec<u8> {
        self.encode(env, false)
    }

    fn encode(&self, env: &dyn Env, block: bool) -> Vec<u8> {
        let mut body = self.legacy_version.to_be_bytes().to_vec();
        let mut random = [0u8; 32];
        env.fill_random(&mut random);
        body.extend_from_slice(&random);
        let mut session = vec![0u8; self.session_id_len.min(32)];
        env.fill_random(&mut session);
        body.extend_from_slice(&vec8(&session));
        body.extend_from_slice(&list16(&self.suites));
        body.extend_from_slice(&vec8(&self.compression));
        let exts: Vec<u8> = self
            .extensions
            .iter()
            .flat_map(|(t, data)| {
                let mut e = t.to_be_bytes().to_vec();
                e.extend_from_slice(&vec16(data));
                e
            })
            .collect();
        if block {
            body.extend_from_slice(&vec16(&exts));
        }
        let mut msg = vec![1u8];
        let len = u32::try_from(body.len()).unwrap_or(u32::MAX).to_be_bytes();
        msg.extend_from_slice(len.get(1..).unwrap_or(&[]));
        msg.extend_from_slice(&body);
        msg
    }

    /// The hello in one record.
    pub fn record(&self, env: &dyn Env) -> Vec<u8> {
        record(HANDSHAKE, self.record_version, &self.message(env))
    }

    pub fn set(&mut self, ext: u16, data: Vec<u8>) {
        match self.extensions.iter_mut().find(|(t, _)| *t == ext) {
            Some(e) => e.1 = data,
            None => self.extensions.push((ext, data)),
        }
    }

    /// Adds the ALPN extension offering `protocols`, when there are any.
    pub fn with_alpn(mut self, protocols: &[String]) -> Self {
        if !protocols.is_empty() {
            let names: Vec<&str> = protocols.iter().map(String::as_str).collect();
            // Before the extensions numbered above it, where clients put it.
            let at = self
                .extensions
                .iter()
                .position(|(t, _)| *t > 16)
                .unwrap_or(self.extensions.len());
            self.extensions.insert(at, (16, alpn_body(&names)));
        }
        self
    }

    pub fn remove(&mut self, ext: u16) {
        self.extensions.retain(|(t, _)| *t != ext);
    }
}

/// One record.
pub(crate) fn record(kind: u8, version: u16, body: &[u8]) -> Vec<u8> {
    let mut out = vec![kind];
    out.extend_from_slice(&version.to_be_bytes());
    out.extend_from_slice(&vec16(body));
    out
}

/// What one connection saw.
#[derive(Clone, Debug, Default)]
pub(crate) struct Exchange {
    pub data: Vec<u8>,
    /// The server closed or reset the connection.
    pub closed: bool,
    /// Number of reads that returned bytes.
    pub reads: usize,
}

/// How long to wait for the server.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Waits {
    /// Connect and first byte.
    pub timeout: Duration,
    /// Silence after which the flight is taken to be over.
    pub idle: Duration,
    /// What to ask for in plaintext before the handshake.
    pub start: Option<StartTls>,
}

/// Longest plaintext reply read before the handshake.
const MAX_PREAMBLE: usize = 16 << 10;
/// An LDAP StartTLS request, message id 1 (RFC 4511 §4.14.1).
const LDAP_START_TLS: &[u8] = b"\x30\x1d\x02\x01\x01\x77\x18\x80\x161.3.6.1.4.1.1466.20037";
/// PostgreSQL's SSLRequest: length 8, code 80877103.
const POSTGRES_SSL_REQUEST: &[u8] = &[0, 0, 0, 8, 0x04, 0xd2, 0x16, 0x2f];

fn refused() -> io::Error {
    io::Error::other("the server did not agree to start TLS")
}

/// Reads one reply of an SMTP or FTP server (all lines of a multi-line one), a byte at a
/// time so that nothing after it is consumed, and checks its code.
async fn reply_code<S: AsyncRead + Unpin>(s: &mut S, code: &[u8]) -> io::Result<()> {
    let mut line = Vec::new();
    for _ in 0..MAX_PREAMBLE {
        let byte = s.read_u8().await?;
        if byte != b'\n' {
            line.push(byte);
            continue;
        }
        if line.get(3) != Some(&b'-') && line.first().is_some_and(u8::is_ascii_digit) {
            return if line.starts_with(code) {
                Ok(())
            } else {
                Err(refused())
            };
        }
        line.clear();
    }
    Err(refused())
}

/// Reads a BER length.
async fn ber_length<S: AsyncRead + Unpin>(s: &mut S) -> io::Result<usize> {
    let first = s.read_u8().await?;
    if first < 0x80 {
        return Ok(usize::from(first));
    }
    let mut n = 0usize;
    for _ in 0..(first & 0x7f).min(4) {
        n = n
            .saturating_mul(256)
            .saturating_add(usize::from(s.read_u8().await?));
    }
    Ok(n)
}

/// Asks for TLS on a fresh connection; on return the next byte either way is the handshake's.
pub(crate) async fn upgrade<S>(s: &mut S, protocol: StartTls) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    match protocol {
        StartTls::Smtp => {
            reply_code(s, b"220").await?;
            s.write_all(b"EHLO client.invalid\r\n").await?;
            reply_code(s, b"250").await?;
            s.write_all(b"STARTTLS\r\n").await?;
            reply_code(s, b"220").await
        }
        StartTls::Ftp => {
            reply_code(s, b"220").await?;
            s.write_all(b"AUTH TLS\r\n").await?;
            reply_code(s, b"234").await
        }
        StartTls::Ldap => {
            s.write_all(LDAP_START_TLS).await?;
            if s.read_u8().await? != 0x30 {
                return Err(refused());
            }
            let len = ber_length(s).await?;
            if len > MAX_PREAMBLE {
                return Err(refused());
            }
            let mut body = vec![0; len];
            s.read_exact(&mut body).await?;
            // messageID 1, extendedResp, resultCode success.
            let mut rest = body.strip_prefix(&[2, 1, 1, 0x78]).ok_or_else(refused)?;
            ber_length(&mut rest).await?;
            if rest.starts_with(&[0x0a, 1, 0]) {
                Ok(())
            } else {
                Err(refused())
            }
        }
        StartTls::Postgres => {
            s.write_all(POSTGRES_SSL_REQUEST).await?;
            if s.read_u8().await? == b'S' {
                Ok(())
            } else {
                Err(refused())
            }
        }
    }
}

/// Connects and brings the connection to where the handshake starts.
pub(crate) async fn connect(addr: SocketAddr, waits: Waits) -> Result<TcpStream, LabError> {
    let open = async {
        let mut s = TcpStream::connect(addr).await?;
        if let Some(protocol) = waits.start {
            upgrade(&mut s, protocol).await?;
        }
        io::Result::Ok(s)
    };
    match tokio::time::timeout(waits.timeout, open).await {
        Ok(Ok(s)) => Ok(s),
        Ok(Err(e)) => Err(LabError::Invalid(format!("connect {addr}: {e}"))),
        Err(_) => Err(LabError::Invalid(format!("connect {addr}: timed out"))),
    }
}

/// Sends `bytes` on a new connection and reads what comes back.
pub(crate) async fn exchange(
    addr: SocketAddr,
    bytes: &[u8],
    waits: Waits,
) -> Result<Exchange, LabError> {
    let mut stream = connect(addr, waits).await?;
    Ok(send_and_read(&mut stream, bytes, waits).await)
}

/// Sends `first` on a new connection, reads the answer, sends `second` and returns what came
/// after it. `None` when `first` drew nothing, or the connection was closed with it.
pub(crate) async fn exchange_after(
    addr: SocketAddr,
    first: &[u8],
    second: &[u8],
    waits: Waits,
) -> Result<Option<Exchange>, LabError> {
    exchange_if(addr, first, |_| true, second, waits).await
}

/// [`exchange_after`], sending `second` only when the answer to `first` satisfies `expected`.
pub(crate) async fn exchange_if(
    addr: SocketAddr,
    first: &[u8],
    expected: impl FnOnce(&Exchange) -> bool,
    second: &[u8],
    waits: Waits,
) -> Result<Option<Exchange>, LabError> {
    let mut stream = connect(addr, waits).await?;
    let flight = send_and_read(&mut stream, first, waits).await;
    if flight.data.is_empty() || flight.closed || !expected(&flight) {
        return Ok(None);
    }
    Ok(Some(send_and_read(&mut stream, second, waits).await))
}

/// How long a server waited on a handshake it was not given, and what it said then.
pub(crate) struct Waited {
    /// Time until the server closed. `None`: still open at the end.
    pub closed_after: Option<Duration>,
    pub answer: Exchange,
}

/// Connects, sends `prefix` and then one byte of `drip` every `every`, and waits up to `wait`
/// for the server to close. Never completes a handshake.
pub(crate) async fn patience(
    addr: SocketAddr,
    prefix: &[u8],
    drip: &[u8],
    every: Duration,
    wait: Duration,
    waits: Waits,
) -> Result<Waited, LabError> {
    let stream = connect(addr, waits).await?;
    let start = tokio::time::Instant::now();
    let (mut reader, mut writer) = tokio::io::split(stream);
    let (prefix, drip) = (prefix.to_vec(), drip.to_vec());
    let sending = tokio::spawn(async move {
        if writer.write_all(&prefix).await.is_ok() {
            for byte in drip {
                tokio::time::sleep(every).await;
                if writer.write_all(&[byte]).await.is_err() {
                    break;
                }
            }
        }
        // The client stays: only the server ends the connection.
        std::future::pending::<()>().await;
    });
    let mut out = Exchange::default();
    let mut buf = vec![0u8; 4096];
    let deadline = start + wait;
    let mut closed_after = None;
    while out.data.len() < MAX_ANSWER {
        match tokio::time::timeout_at(deadline, reader.read(&mut buf)).await {
            Err(_) => break,
            Ok(Ok(0)) | Ok(Err(_)) => {
                out.closed = true;
                closed_after = Some(start.elapsed());
                break;
            }
            Ok(Ok(n)) => {
                out.reads = out.reads.saturating_add(1);
                out.data.extend_from_slice(buf.get(..n).unwrap_or_default());
            }
        }
    }
    sending.abort();
    Ok(Waited {
        closed_after,
        answer: out,
    })
}

/// The text a server writes in the clear after its alert record, up to the first line end
/// (later lines come from a second process in some servers, in some connections only).
pub(crate) fn trailer(x: &Exchange) -> Option<String> {
    let mut end = 0usize;
    let mut alerted = false;
    for (kind, _, body) in records(&x.data) {
        end = end.saturating_add(5).saturating_add(body.len());
        if kind == ALERT {
            alerted = true;
            break;
        }
    }
    let rest = x.data.get(end..).filter(|_| alerted)?;
    if rest.is_empty() || matches!(rest, [20..=24, 3, ..]) {
        return None;
    }
    let line = rest
        .iter()
        .position(|&b| b == b'\n')
        .and_then(|i| rest.get(..=i))
        .unwrap_or(rest);
    std::str::from_utf8(line)
        .ok()
        .filter(|l| l.len() <= MAX_TRAILER)
        .map(str::to_owned)
}

async fn send_and_read(stream: &mut TcpStream, bytes: &[u8], waits: Waits) -> Exchange {
    let mut out = Exchange::default();
    if stream.write_all(bytes).await.is_err() {
        out.closed = true;
    }
    let mut buf = vec![0u8; 16 << 10];
    let deadline = tokio::time::Instant::now() + waits.timeout;
    while out.data.len() < MAX_EXCHANGE {
        let wait = if out.data.is_empty() {
            deadline
        } else {
            deadline.min(tokio::time::Instant::now() + waits.idle)
        };
        match tokio::time::timeout_at(wait, stream.read(&mut buf)).await {
            Err(_) => break,
            Ok(Ok(0)) | Ok(Err(_)) => {
                out.closed = true;
                break;
            }
            Ok(Ok(n)) => {
                out.reads = out.reads.saturating_add(1);
                out.data.extend_from_slice(buf.get(..n).unwrap_or_default());
            }
        }
    }
    out
}

/// The plaintext part of the server's answer.
#[derive(Clone, Debug, Default)]
pub(crate) struct Flight {
    /// `(content type, record version, length)` of every complete record.
    pub records: Vec<(u8, u16, usize)>,
    /// Plaintext handshake messages `(type, body)`.
    pub messages: Vec<(u8, Vec<u8>)>,
    pub alerts: Vec<(u8, u8)>,
    /// The first ServerHello or HelloRetryRequest.
    pub server_hello: Option<ServerHelloSummary>,
    /// A ChangeCipherSpec record was seen.
    pub ccs: bool,
}

/// Splits complete records off `data`: `(type, version, body)`.
pub(crate) fn records(data: &[u8]) -> Vec<(u8, u16, &[u8])> {
    let mut out = Vec::new();
    let mut at = 0usize;
    while out.len() < MAX_ITEMS {
        let Some(h) = data.get(at..at.saturating_add(5)) else {
            break;
        };
        let [kind, v0, v1, l0, l1] = *h else { break };
        let len = usize::from(u16::from_be_bytes([l0, l1]));
        let start = at.saturating_add(5);
        let Some(body) = data.get(start..start.saturating_add(len)) else {
            break;
        };
        out.push((kind, u16::from_be_bytes([v0, v1]), body));
        at = start.saturating_add(len);
    }
    out
}

/// Takes complete handshake messages off the front of `buf`.
pub(crate) fn take_messages(buf: &mut Vec<u8>, out: &mut Vec<(u8, Vec<u8>)>) {
    while out.len() < MAX_ITEMS {
        let Some(&[kind, a, b, c]) = buf.get(..4) else {
            break;
        };
        let len = usize::from(a) << 16 | usize::from(b) << 8 | usize::from(c);
        let Some(body) = buf.get(4..4usize.saturating_add(len)) else {
            break;
        };
        out.push((kind, body.to_vec()));
        buf.drain(..4usize.saturating_add(len));
    }
}

/// Reads the answer up to the first encrypted record.
pub(crate) fn flight(data: &[u8]) -> Flight {
    let mut f = Flight::default();
    let mut hs = Vec::new();
    let mut encrypted = false;
    for (kind, version, body) in records(data) {
        f.records.push((kind, version, body.len()));
        if kind == CCS {
            f.ccs = true;
            // After a TLS 1.2 ChangeCipherSpec everything is encrypted; a TLS 1.3 one is a
            // compatibility record and the encrypted part is in application_data anyway.
            encrypted = true;
        }
        if encrypted {
            continue;
        }
        match kind {
            ALERT => {
                if let [level, description] = *body {
                    f.alerts.push((level, description));
                }
            }
            HANDSHAKE => {
                hs.extend_from_slice(body);
                take_messages(&mut hs, &mut f.messages);
                if f.server_hello.is_none() {
                    f.server_hello = f
                        .messages
                        .iter()
                        .find(|(t, _)| *t == 2)
                        .and_then(|(_, b)| ServerHelloSummary::parse(b));
                }
            }
            APPLICATION_DATA => encrypted = true,
            _ => {}
        }
    }
    f
}

/// The name of a protocol version, as this module writes it (a persona reads it).
pub(crate) fn version_name(v: u16) -> String {
    match v {
        0x0300 => "ssl3.0".to_owned(),
        0x0301..=0x0304 => format!("tls1.{}", v - 0x0301),
        other => format!("0x{other:04x}"),
    }
}

/// What a server's first flight has in common between two handshakes of the same server:
/// record types and versions, ServerHello fields except the random values, certificate
/// shapes, key exchange parameters and alerts. `None` when `data` does not start like a TLS
/// record. Used to compare the answer to a hand-built ClientHello, whose random values and
/// certificate differ between any two servers.
pub(crate) fn flight_shape(data: &[u8]) -> Option<String> {
    use rsh_fingerprint::x509::{parse_certificate, x509_shape_fingerprint};

    if !matches!(data, [ALERT | HANDSHAKE, 3, ..]) {
        return None;
    }
    let f = flight(data);
    let mut out = String::new();
    for (kind, version, _) in &f.records {
        out.push_str(&format!("record {kind} {version:04x};"));
    }
    for (level, description) in &f.alerts {
        out.push_str(&format!("alert {level} {description};"));
    }
    for (kind, body) in &f.messages {
        out.push_str(&format!("message {kind}"));
        match *kind {
            // ServerHello: everything but the random, the session id's value and the key
            // share's public key.
            2 => match ServerHelloSummary::parse(body) {
                Some(sh) => {
                    out.push_str(&format!(
                        " version {:04x}/{:04x} suite {:04x} compression {} session_id {} \
                         downgrade {:?} extensions",
                        sh.legacy_version.0,
                        sh.selected_version.0,
                        sh.cipher_suite.0,
                        sh.compression,
                        sh.session_id.len(),
                        sh.downgrade_sentinel,
                    ));
                    for e in &sh.extensions {
                        if e.ext_type.0 == 51 {
                            out.push_str(&format!(" 51:{}", e.data.len()));
                        } else {
                            out.push_str(&format!(" {}={}", e.ext_type.0, hex::encode(&e.data)));
                        }
                    }
                }
                None => out.push_str(" unreadable"),
            },
            // Certificate: the shape of each certificate.
            11 => {
                let mut list = body.get(3..).unwrap_or_default();
                for _ in 0..MAX_ITEMS {
                    let Some(&[a, b, c]) = list.get(..3) else {
                        break;
                    };
                    let len = usize::from(a) << 16 | usize::from(b) << 8 | usize::from(c);
                    let Some(der) = list.get(3..3usize.saturating_add(len)) else {
                        break;
                    };
                    match parse_certificate(der) {
                        Ok(c) => out.push_str(&format!(" {}", x509_shape_fingerprint(&c).value)),
                        Err(_) => out.push_str(" unreadable"),
                    }
                    list = list.get(3usize.saturating_add(len)..).unwrap_or_default();
                }
            }
            // ServerKeyExchange (ECDHE): curve, point length, signature scheme and length.
            12 => {
                if let [curve_type, hi, lo, point_len, rest @ ..] = body.as_slice() {
                    let after = rest.get(usize::from(*point_len)..).unwrap_or_default();
                    out.push_str(&format!(" {curve_type} {hi:02x}{lo:02x} {point_len}"));
                    if let [s0, s1, l0, l1, ..] = after {
                        out.push_str(&format!(
                            " {s0:02x}{s1:02x} {}",
                            u16::from_be_bytes([*l0, *l1])
                        ));
                    }
                } else {
                    out.push_str(" unreadable");
                }
            }
            _ => out.push_str(&format!(" {}", body.len())),
        }
        out.push(';');
    }
    Some(out)
}

/// What an exchange amounts to.
pub(crate) fn reply(x: &Exchange) -> Reply {
    let f = flight(&x.data);
    if let Some(sh) = &f.server_hello {
        if sh.hello_retry_request {
            return Reply::Retry {
                group: sh.key_share_group.map_or(0, |g| g.0),
            };
        }
        return Reply::Hello {
            version: version_name(sh.selected_version.0),
        };
    }
    if let Some(&(level, description)) = f.alerts.first() {
        return Reply::Alert { level, description };
    }
    if x.data.is_empty() {
        return if x.closed {
            Reply::Closed
        } else {
            Reply::Silent
        };
    }
    let head = x.data.get(..x.data.len().min(64)).unwrap_or_default();
    Reply::Other {
        start: head.escape_ascii().to_string(),
        data: (x.closed && x.data.len() <= MAX_ANSWER).then(|| hex::encode(&x.data)),
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    #[test]
    fn replies_are_classified() {
        let x = Exchange {
            data: record(ALERT, 0x0303, &[2, 40]),
            closed: true,
            reads: 1,
        };
        assert_eq!(
            reply(&x),
            Reply::Alert {
                level: 2,
                description: 40
            }
        );
        let mut x = Exchange::default();
        assert_eq!(reply(&x), Reply::Silent);
        x.closed = true;
        assert_eq!(reply(&x), Reply::Closed);
        x.data = b"HTTP/1.1 400 Bad Request\r\n".to_vec();
        assert!(matches!(reply(&x), Reply::Other { .. }));
    }

    /// The bytes vsftpd 3.0.5 sent after `AUTH TLS` to a hello naming no suite it has, and
    /// a second line as one connection in several had.
    #[test]
    fn the_text_after_an_alert_is_read_to_its_first_line_end() {
        let mut data = record(ALERT, 0x0303, &[2, 40]);
        data.extend_from_slice(b"500 OOPS: error:0A0000C1:SSL routines::no shared cipher\r\n");
        data.extend_from_slice(b"500 OOPS: priv_sock_get_cmd\r\n");
        let x = Exchange {
            data,
            closed: true,
            reads: 1,
        };
        assert_eq!(
            trailer(&x).as_deref(),
            Some("500 OOPS: error:0A0000C1:SSL routines::no shared cipher\r\n")
        );
        for data in [
            record(ALERT, 0x0303, &[2, 40]),
            [
                record(ALERT, 0x0303, &[1, 0]),
                record(ALERT, 0x0303, &[2, 40]),
            ]
            .concat(),
            b"500 OOPS: no alert\r\n".to_vec(),
            record(HANDSHAKE, 0x0303, &[14, 0, 0, 0]),
        ] {
            let x = Exchange {
                data,
                closed: true,
                reads: 1,
            };
            assert_eq!(trailer(&x), None);
        }
    }

    proptest! {
        #[test]
        fn never_panics(data in prop::collection::vec(any::<u8>(), 0..512)) {
            let _ = trailer(&Exchange { data: data.clone(), closed: false, reads: 0 });
            let _ = reply(&Exchange { data: data.clone(), closed: false, reads: 0 });
            let mut records_like = record(HANDSHAKE, 0x0303, &data);
            records_like.extend_from_slice(&data);
            let _ = flight(&records_like);
            let _ = flight_shape(&records_like);
            let _ = flight_shape(&data);
        }
    }
}

#[cfg(test)]
mod starttls_tests {
    use super::*;

    /// Runs the client side against a server that sends `answers`, and returns what the
    /// client sent and whether it went on.
    async fn run(protocol: StartTls, answers: &[u8]) -> (Vec<u8>, bool) {
        let (mut client, mut server) = tokio::io::duplex(1 << 16);
        server.write_all(answers).await.unwrap();
        server.write_all(b"\x16NEXT").await.unwrap();
        let ok = upgrade(&mut client, protocol).await.is_ok();
        if ok {
            // Nothing of the handshake was taken.
            let mut rest = [0u8; 5];
            client.read_exact(&mut rest).await.unwrap();
            assert_eq!(&rest, b"\x16NEXT");
        }
        drop(client);
        let mut sent = Vec::new();
        server.read_to_end(&mut sent).await.unwrap();
        (sent, ok)
    }

    #[tokio::test]
    async fn each_protocol_asks_and_reads_its_answer() {
        let smtp = b"220 mx\r\n250-mx\r\n250-STARTTLS\r\n250 OK\r\n220 go\r\n";
        let (sent, ok) = run(StartTls::Smtp, smtp).await;
        assert!(ok);
        assert_eq!(sent, b"EHLO client.invalid\r\nSTARTTLS\r\n");
        let (sent, ok) = run(StartTls::Ftp, b"220-hi\r\n220 there\r\n234 go\r\n").await;
        assert!(ok);
        assert_eq!(sent, b"AUTH TLS\r\n");
        assert!(!run(StartTls::Ftp, b"220 hi\r\n530 no\r\n").await.1);
        let success = b"\x30\x0c\x02\x01\x01\x78\x07\x0a\x01\x00\x04\x00\x04\x00";
        let (sent, ok) = run(StartTls::Ldap, success).await;
        assert!(ok);
        assert_eq!(sent, LDAP_START_TLS);
        assert_eq!(usize::from(sent[1]), sent.len() - 2);
        let refusal = b"\x30\x0c\x02\x01\x01\x78\x07\x0a\x01\x02\x04\x00\x04\x00";
        assert!(!run(StartTls::Ldap, refusal).await.1);
        let (sent, ok) = run(StartTls::Postgres, b"S").await;
        assert!(ok);
        assert_eq!(sent, POSTGRES_SSL_REQUEST);
        assert!(!run(StartTls::Postgres, b"N").await.1);
    }

    proptest::proptest! {
        #[test]
        fn any_preamble_is_read_without_a_panic(
            bytes in proptest::collection::vec(proptest::num::u8::ANY, 0..512),
            which in 0usize..4,
        ) {
            let protocol = [StartTls::Smtp, StartTls::Ftp, StartTls::Ldap, StartTls::Postgres][which];
            let rt = tokio::runtime::Builder::new_current_thread().build().unwrap();
            rt.block_on(async {
                let (mut client, mut server) = tokio::io::duplex(1 << 16);
                server.write_all(&bytes).await.unwrap();
                server.shutdown().await.unwrap();
                let _ = upgrade(&mut client, protocol).await;
            });
        }
    }
}
