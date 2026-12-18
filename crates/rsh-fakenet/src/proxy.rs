//! PROXY protocol (version 1 text and version 2 binary) for connections relayed by twin
//! gateways.
//!
//! A twin gateway terminates the twin's outbound TCP connection, recovers its original
//! destination, and opens a new connection to the fake internet that starts with a PROXY
//! header carrying the twin's address and the original destination. The header is the only
//! thing trusted on such a connection, and only when it arrives from a configured gateway
//! peer (`listen.gateway[].trusted_peers`).
//!
//! The parser is sans-IO, bounded and never panics. [`read_header`] drives it over a stream
//! with a size and time limit; [`encode_v2`] builds a header (used by tests and by relays
//! written in Rust).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use rsh_base::Transport;
use tokio::io::{AsyncRead, AsyncReadExt};

/// The 12-byte signature that starts a version 2 header.
pub const V2_SIGNATURE: [u8; 12] = *b"\r\n\r\n\0\r\nQUIT\n";

/// TLV type of an application-defined unique connection identifier (`PP2_TYPE_UNIQUE_ID`).
/// Twin gateways put the twin identifier here.
pub const TLV_UNIQUE_ID: u8 = 0x05;

/// TLV type of the authority (`PP2_TYPE_AUTHORITY`, usually the TLS SNI).
pub const TLV_AUTHORITY: u8 = 0x02;

/// Longest version 1 header, terminator included (spec section 2.1).
const V1_MAX: usize = 107;

/// Version 2 fixed part: signature, version and command, family, length.
const V2_FIXED: usize = 16;

/// Most TLVs kept from one header.
const MAX_TLVS: usize = 32;

/// What the sender asks for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProxyCommand {
    /// The connection was made by the proxy itself (health check): addresses are absent.
    Local,
    /// A relayed connection: addresses describe the original one.
    Proxy,
}

/// A parsed header.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProxyHeader {
    /// 1 or 2.
    pub version: u8,
    pub command: ProxyCommand,
    /// Transport of the original connection, when the header names one.
    pub transport: Option<Transport>,
    /// The original client (the twin).
    pub source: Option<SocketAddr>,
    /// The original destination.
    pub destination: Option<SocketAddr>,
    /// Version 2 type-length-value extensions, in order.
    pub tlvs: Vec<(u8, Vec<u8>)>,
}

impl ProxyHeader {
    /// Value of the first TLV of type `kind`.
    pub fn tlv(&self, kind: u8) -> Option<&[u8]> {
        self.tlvs
            .iter()
            .find(|(t, _)| *t == kind)
            .map(|(_, v)| v.as_slice())
    }

    /// The unique-id TLV as text, when it is short printable ASCII (the twin gateway puts the
    /// twin identifier there). Anything else is ignored.
    pub fn unique_id(&self) -> Option<String> {
        let v = self.tlv(TLV_UNIQUE_ID)?;
        (!v.is_empty() && v.len() <= 128 && v.iter().all(|b| b.is_ascii_graphic()))
            .then(|| String::from_utf8_lossy(v).into_owned())
    }
}

/// Result of feeding bytes to [`parse`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ProxyParse {
    /// A complete header occupying the first `consumed` bytes.
    Complete {
        header: ProxyHeader,
        consumed: usize,
    },
    /// The bytes so far are a valid prefix.
    NeedMore,
    /// Not a PROXY header, or a malformed one.
    Invalid(String),
}

fn be16(buf: &[u8], at: usize) -> Option<u16> {
    let b = buf.get(at..at.checked_add(2)?)?;
    Some(u16::from_be_bytes([*b.first()?, *b.get(1)?]))
}

fn v4(buf: &[u8], at: usize) -> Option<Ipv4Addr> {
    let b: [u8; 4] = buf.get(at..at.checked_add(4)?)?.try_into().ok()?;
    Some(Ipv4Addr::from(b))
}

fn v6(buf: &[u8], at: usize) -> Option<Ipv6Addr> {
    let b: [u8; 16] = buf.get(at..at.checked_add(16)?)?.try_into().ok()?;
    Some(Ipv6Addr::from(b))
}

/// Parses a header at the start of `buf`. Headers longer than `max` bytes are invalid.
pub fn parse(buf: &[u8], max: usize) -> ProxyParse {
    if buf.is_empty() {
        return ProxyParse::NeedMore;
    }
    let sig_len = buf.len().min(V2_SIGNATURE.len());
    if buf.get(..sig_len) == V2_SIGNATURE.get(..sig_len) {
        if buf.len() < V2_FIXED {
            return ProxyParse::NeedMore;
        }
        return parse_v2(buf, max);
    }
    let v1_len = buf.len().min(6);
    if buf.get(..v1_len) == b"PROXY ".get(..v1_len) {
        return parse_v1(buf, max);
    }
    ProxyParse::Invalid("not a PROXY protocol header".into())
}

fn parse_v1(buf: &[u8], max: usize) -> ProxyParse {
    let limit = V1_MAX.min(max.max(16));
    let Some(end) = buf.iter().take(limit).position(|&b| b == b'\n') else {
        return if buf.len() >= limit {
            ProxyParse::Invalid("version 1 header too long".into())
        } else {
            ProxyParse::NeedMore
        };
    };
    if end == 0 || buf.get(end.saturating_sub(1)) != Some(&b'\r') {
        return ProxyParse::Invalid("version 1 header must end with CRLF".into());
    }
    let line = buf.get(..end.saturating_sub(1)).unwrap_or_default();
    let Ok(text) = std::str::from_utf8(line) else {
        return ProxyParse::Invalid("version 1 header is not ASCII".into());
    };
    let parts: Vec<&str> = text.split(' ').collect();
    let consumed = end.saturating_add(1);
    match parts.as_slice() {
        ["PROXY", "UNKNOWN", ..] => ProxyParse::Complete {
            header: ProxyHeader {
                version: 1,
                command: ProxyCommand::Proxy,
                transport: None,
                source: None,
                destination: None,
                tlvs: Vec::new(),
            },
            consumed,
        },
        ["PROXY", family, src, dst, sport, dport] => {
            let ip = |s: &str| -> Option<IpAddr> {
                match *family {
                    "TCP4" => s.parse::<Ipv4Addr>().ok().map(IpAddr::V4),
                    "TCP6" => s.parse::<Ipv6Addr>().ok().map(IpAddr::V6),
                    _ => None,
                }
            };
            let port = |s: &str| -> Option<u16> {
                (!s.is_empty() && s.len() <= 5 && s.bytes().all(|b| b.is_ascii_digit()))
                    .then(|| s.parse().ok())
                    .flatten()
            };
            match (ip(src), ip(dst), port(sport), port(dport)) {
                (Some(s), Some(d), Some(sp), Some(dp)) => ProxyParse::Complete {
                    header: ProxyHeader {
                        version: 1,
                        command: ProxyCommand::Proxy,
                        transport: Some(Transport::Tcp),
                        source: Some(SocketAddr::new(s, sp)),
                        destination: Some(SocketAddr::new(d, dp)),
                        tlvs: Vec::new(),
                    },
                    consumed,
                },
                _ => ProxyParse::Invalid("bad version 1 addresses".into()),
            }
        }
        _ => ProxyParse::Invalid("bad version 1 header".into()),
    }
}

fn parse_v2(buf: &[u8], max: usize) -> ProxyParse {
    let ver_cmd = buf.get(12).copied().unwrap_or(0);
    let fam = buf.get(13).copied().unwrap_or(0);
    let Some(len) = be16(buf, 14) else {
        return ProxyParse::NeedMore;
    };
    if ver_cmd >> 4 != 2 {
        return ProxyParse::Invalid(format!("unsupported version {}", ver_cmd >> 4));
    }
    let command = match ver_cmd & 0x0f {
        0 => ProxyCommand::Local,
        1 => ProxyCommand::Proxy,
        c => return ProxyParse::Invalid(format!("unsupported command {c}")),
    };
    let total = V2_FIXED.saturating_add(usize::from(len));
    if total > max {
        return ProxyParse::Invalid(format!("header of {total} bytes over the {max}-byte limit"));
    }
    let Some(body) = buf.get(V2_FIXED..total) else {
        return ProxyParse::NeedMore;
    };
    let transport = match fam & 0x0f {
        1 => Some(Transport::Tcp),
        2 => Some(Transport::Udp),
        _ => None,
    };
    let (source, destination, addr_len) = match fam >> 4 {
        // UNSPEC: no address block.
        0 => (None, None, 0usize),
        1 => {
            let (Some(s), Some(d), Some(sp), Some(dp)) =
                (v4(body, 0), v4(body, 4), be16(body, 8), be16(body, 10))
            else {
                return ProxyParse::Invalid("short IPv4 address block".into());
            };
            (
                Some(SocketAddr::new(IpAddr::V4(s), sp)),
                Some(SocketAddr::new(IpAddr::V4(d), dp)),
                12,
            )
        }
        2 => {
            let (Some(s), Some(d), Some(sp), Some(dp)) =
                (v6(body, 0), v6(body, 16), be16(body, 32), be16(body, 34))
            else {
                return ProxyParse::Invalid("short IPv6 address block".into());
            };
            (
                Some(SocketAddr::new(IpAddr::V6(s), sp)),
                Some(SocketAddr::new(IpAddr::V6(d), dp)),
                36,
            )
        }
        // UNIX: two 108-byte paths; no socket address to report.
        3 => {
            if body.len() < 216 {
                return ProxyParse::Invalid("short UNIX address block".into());
            }
            (None, None, 216)
        }
        f => return ProxyParse::Invalid(format!("unsupported address family {f}")),
    };
    let mut tlvs = Vec::new();
    let mut at = addr_len;
    while at < body.len() {
        let (Some(kind), Some(vlen)) = (body.get(at).copied(), be16(body, at.saturating_add(1)))
        else {
            return ProxyParse::Invalid("truncated TLV".into());
        };
        let start = at.saturating_add(3);
        let end = start.saturating_add(usize::from(vlen));
        let Some(value) = body.get(start..end) else {
            return ProxyParse::Invalid("TLV overruns the header".into());
        };
        if tlvs.len() < MAX_TLVS {
            tlvs.push((kind, value.to_vec()));
        }
        at = end;
    }
    ProxyParse::Complete {
        header: ProxyHeader {
            version: 2,
            command,
            transport,
            source,
            destination,
            tlvs,
        },
        consumed: total,
    }
}

/// Builds a version 2 `PROXY` header for a TCP connection from `source` to `destination`,
/// with `tlvs` appended. `None` when the families differ or the header would exceed 64 KiB.
pub fn encode_v2(
    source: SocketAddr,
    destination: SocketAddr,
    tlvs: &[(u8, &[u8])],
) -> Option<Vec<u8>> {
    let mut body = Vec::new();
    let fam = match (source, destination) {
        (SocketAddr::V4(s), SocketAddr::V4(d)) => {
            body.extend_from_slice(&s.ip().octets());
            body.extend_from_slice(&d.ip().octets());
            body.extend_from_slice(&s.port().to_be_bytes());
            body.extend_from_slice(&d.port().to_be_bytes());
            0x11
        }
        (SocketAddr::V6(s), SocketAddr::V6(d)) => {
            body.extend_from_slice(&s.ip().octets());
            body.extend_from_slice(&d.ip().octets());
            body.extend_from_slice(&s.port().to_be_bytes());
            body.extend_from_slice(&d.port().to_be_bytes());
            0x21
        }
        _ => return None,
    };
    for (kind, value) in tlvs {
        body.push(*kind);
        body.extend_from_slice(&u16::try_from(value.len()).ok()?.to_be_bytes());
        body.extend_from_slice(value);
    }
    let len = u16::try_from(body.len()).ok()?;
    let mut out = Vec::with_capacity(V2_FIXED.saturating_add(body.len()));
    out.extend_from_slice(&V2_SIGNATURE);
    out.push(0x21);
    out.push(fam);
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(&body);
    Some(out)
}

/// Why a header could not be read.
#[derive(Debug, thiserror::Error)]
pub enum ProxyReadError {
    #[error("no PROXY header within {0:?}")]
    Timeout(Duration),
    #[error("connection closed before the PROXY header was complete")]
    Eof,
    #[error("invalid PROXY header: {0}")]
    Invalid(String),
    #[error(transparent)]
    Io(#[from] std::io::Error),
}

/// Reads one header from `io`, at most `max` bytes, within `timeout`. Returns the header and
/// the bytes read past it (the start of the relayed stream).
pub async fn read_header<R: AsyncRead + Unpin>(
    io: &mut R,
    max: usize,
    timeout: Duration,
) -> Result<(ProxyHeader, Vec<u8>), ProxyReadError> {
    let max = max.clamp(V2_FIXED, V2_FIXED + usize::from(u16::MAX));
    let deadline = tokio::time::Instant::now() + timeout;
    let mut buf: Vec<u8> = Vec::with_capacity(256);
    let mut chunk = [0u8; 512];
    loop {
        match parse(&buf, max) {
            ProxyParse::Complete { header, consumed } => {
                let rest = buf.get(consumed..).unwrap_or_default().to_vec();
                return Ok((header, rest));
            }
            ProxyParse::Invalid(why) => return Err(ProxyReadError::Invalid(why)),
            ProxyParse::NeedMore => {}
        }
        if buf.len() >= max {
            return Err(ProxyReadError::Invalid("header over the size limit".into()));
        }
        // Never read past the largest header we accept, so that relayed bytes are not
        // consumed beyond what the limit allows.
        let room = max.saturating_sub(buf.len()).min(chunk.len());
        let slot = chunk.get_mut(..room).unwrap_or_default();
        let n = match tokio::time::timeout_at(deadline, io.read(slot)).await {
            Err(_) => return Err(ProxyReadError::Timeout(timeout)),
            Ok(r) => r?,
        };
        if n == 0 {
            return Err(ProxyReadError::Eof);
        }
        buf.extend_from_slice(slot.get(..n).unwrap_or_default());
    }
}
