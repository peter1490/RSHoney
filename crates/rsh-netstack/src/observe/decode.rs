//! Reading a recorded packet, which may be cut short, into its fields.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use super::Packet;
use crate::wire::tcp::{self, ParsedOptions};

/// A decoded IP packet.
#[derive(Clone, Debug)]
pub struct Decoded {
    /// Source address.
    pub src: IpAddr,
    /// Destination address.
    pub dst: IpAddr,
    /// TTL or hop limit.
    pub ttl: u8,
    /// TOS byte or traffic class.
    pub tos: u8,
    /// IPv4 identification, or the identification of an IPv6 fragment header.
    pub id: u32,
    /// IPv4 don't-fragment flag.
    pub df: bool,
    /// Flow label (IPv6).
    pub flow_label: u32,
    /// IPv4 more-fragments, or the M flag of a fragment header.
    pub more: bool,
    /// Fragment offset in bytes.
    pub offset: u32,
    /// The packet is one fragment (or an atomic fragment) of a datagram.
    pub fragment: bool,
    /// Length of the packet on the wire.
    pub len: u32,
    /// What it carries.
    pub body: Body,
}

/// The upper-layer part of a packet.
#[derive(Clone, Debug)]
pub enum Body {
    /// A TCP segment.
    Tcp(Tcp),
    /// A UDP datagram.
    Udp {
        /// Source port.
        sport: u16,
        /// Destination port.
        dport: u16,
        /// Payload bytes on the wire.
        payload: u32,
    },
    /// An ICMP or ICMPv6 message.
    Icmp {
        /// Type.
        kind: u8,
        /// Code.
        code: u8,
        /// The four bytes after the checksum.
        rest: [u8; 4],
        /// Bytes after the 8-byte header.
        data: u32,
        /// The packet quoted by an error message.
        quote: Option<Box<Decoded>>,
        /// Those bytes, as far as they were kept.
        bytes: Vec<u8>,
    },
    /// A fragment other than the first: its payload is not a header.
    Tail,
    /// Anything else.
    Other(u8),
}

/// A TCP segment.
#[derive(Clone, Debug)]
pub struct Tcp {
    /// Source port.
    pub sport: u16,
    /// Destination port.
    pub dport: u16,
    /// Sequence number.
    pub seq: u32,
    /// Acknowledgment number.
    pub ack: u32,
    /// The reserved/NS nibble.
    pub x2: u8,
    /// Flag bits.
    pub flags: u8,
    /// Window field.
    pub window: u16,
    /// Urgent pointer.
    pub urgent: u16,
    /// Options, verbatim.
    pub options: Vec<u8>,
    /// Options, parsed.
    pub parsed: ParsedOptions,
    /// Payload bytes on the wire.
    pub payload: u32,
    /// The first payload bytes that were kept.
    pub data: Vec<u8>,
}

impl Tcp {
    /// SYN is set.
    pub fn syn(&self) -> bool {
        self.flags & 0x02 != 0
    }

    /// FIN is set.
    pub fn fin(&self) -> bool {
        self.flags & 0x01 != 0
    }

    /// RST is set.
    pub fn rst(&self) -> bool {
        self.flags & 0x04 != 0
    }

    /// PSH is set.
    pub fn psh(&self) -> bool {
        self.flags & 0x08 != 0
    }

    /// ACK is set.
    pub fn has_ack(&self) -> bool {
        self.flags & 0x10 != 0
    }

    /// Sequence space the segment takes.
    pub fn len(&self) -> u32 {
        self.payload + u32::from(self.syn()) + u32::from(self.fin())
    }

    /// Whether the segment takes no sequence space.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

fn be16(b: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_be_bytes([*b.get(at)?, *b.get(at + 1)?]))
}

fn be32(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_be_bytes([
        *b.get(at)?,
        *b.get(at + 1)?,
        *b.get(at + 2)?,
        *b.get(at + 3)?,
    ]))
}

/// Decodes a recorded packet. `None` when not even the IP header is there.
pub fn packet(p: &Packet) -> Option<Decoded> {
    decode(&p.bytes, p.len, 0)
}

/// Decodes `b`, the beginning of a packet that is `len` bytes on the wire. `depth` stops a
/// quote inside a quote.
pub fn decode(b: &[u8], len: u32, depth: u8) -> Option<Decoded> {
    match b.first()? >> 4 {
        4 => ipv4(b, len, depth),
        6 => ipv6(b, len, depth),
        _ => None,
    }
}

fn ipv4(b: &[u8], len: u32, depth: u8) -> Option<Decoded> {
    let header = usize::from(b.first()? & 0x0f) * 4;
    if header < 20 {
        return None;
    }
    let total = u32::from(be16(b, 2)?);
    let field = be16(b, 6)?;
    let protocol = *b.get(9)?;
    let address = |at: usize| -> Option<IpAddr> { Some(IpAddr::V4(Ipv4Addr::from(be32(b, at)?))) };
    let offset = u32::from(field & 0x1fff) * 8;
    let more = field & 0x2000 != 0;
    let (src, dst) = (address(12)?, address(16)?);
    // A quoted packet says how long it was; one on the wire is as long as it is.
    let len = if depth > 0 { total } else { len };
    let payload = total.saturating_sub(header as u32);
    let rest = b.get(header..).unwrap_or(&[]);
    let body = if offset > 0 {
        Body::Tail
    } else {
        body(protocol, rest, payload, false, depth)
    };
    Some(Decoded {
        src,
        dst,
        ttl: *b.get(8)?,
        tos: *b.get(1)?,
        id: u32::from(be16(b, 4)?),
        df: field & 0x4000 != 0,
        flow_label: 0,
        more,
        offset,
        fragment: more || offset > 0,
        len,
        body,
    })
}

fn ipv6(b: &[u8], len: u32, depth: u8) -> Option<Decoded> {
    let head = be32(b, 0)?;
    let payload = u32::from(be16(b, 4)?);
    let mut next = *b.get(6)?;
    let address = |at: usize| -> Option<IpAddr> {
        let mut a = [0u8; 16];
        a.copy_from_slice(b.get(at..at + 16)?);
        Some(IpAddr::V6(Ipv6Addr::from(a)))
    };
    let (src, dst) = (address(8)?, address(24)?);
    let mut at = 40usize;
    let mut remaining = payload;
    let (mut id, mut offset, mut more, mut fragment) = (0, 0, false, false);
    for _ in 0..8 {
        match next {
            0 | 43 | 60 => {
                let (n, l) = (*b.get(at)?, (usize::from(*b.get(at + 1)?) + 1) * 8);
                next = n;
                at += l;
                remaining = remaining.saturating_sub(l as u32);
            }
            44 => {
                let field = be16(b, at + 2)?;
                id = be32(b, at + 4)?;
                offset = u32::from(field & 0xfff8);
                more = field & 1 != 0;
                fragment = true;
                next = *b.get(at)?;
                at += 8;
                remaining = remaining.saturating_sub(8);
                if offset > 0 {
                    break;
                }
            }
            _ => break,
        }
    }
    let rest = b.get(at..).unwrap_or(&[]);
    let body = if offset > 0 {
        Body::Tail
    } else {
        body(next, rest, remaining, true, depth)
    };
    Some(Decoded {
        src,
        dst,
        ttl: *b.get(7)?,
        tos: ((head >> 20) & 0xff) as u8,
        id,
        df: false,
        flow_label: head & 0x000f_ffff,
        more,
        offset,
        fragment,
        len: if depth > 0 { payload + 40 } else { len },
        body,
    })
}

fn body(protocol: u8, b: &[u8], len: u32, v6: bool, depth: u8) -> Body {
    let parsed = match protocol {
        6 => tcp_body(b, len),
        17 => (|| {
            Some(Body::Udp {
                sport: be16(b, 0)?,
                dport: be16(b, 2)?,
                payload: len.saturating_sub(8),
            })
        })(),
        1 if !v6 => icmp_body(b, len, matches!(b.first(), Some(3 | 11 | 12)), depth),
        58 if v6 => icmp_body(b, len, matches!(b.first(), Some(1..=4)), depth),
        _ => None,
    };
    parsed.unwrap_or(Body::Other(protocol))
}

fn tcp_body(b: &[u8], len: u32) -> Option<Body> {
    let header = usize::from(b.get(12)? >> 4) * 4;
    if header < 20 {
        return None;
    }
    let options = b.get(20..header.min(b.len())).unwrap_or(&[]).to_vec();
    Some(Body::Tcp(Tcp {
        sport: be16(b, 0)?,
        dport: be16(b, 2)?,
        seq: be32(b, 4)?,
        ack: be32(b, 8)?,
        x2: b.get(12)? & 0x0f,
        flags: *b.get(13)?,
        window: be16(b, 14)?,
        urgent: be16(b, 18)?,
        parsed: tcp::parse_options(&options),
        options,
        payload: len.saturating_sub(header as u32),
        data: b.get(header..).unwrap_or(&[]).to_vec(),
    }))
}

fn icmp_body(b: &[u8], len: u32, error: bool, depth: u8) -> Option<Body> {
    let rest = [*b.get(4)?, *b.get(5)?, *b.get(6)?, *b.get(7)?];
    let data = b.get(8..).unwrap_or(&[]);
    let quote = if error && depth == 0 {
        decode(data, len.saturating_sub(8), 1).map(Box::new)
    } else {
        None
    };
    Some(Body::Icmp {
        kind: *b.first()?,
        code: *b.get(1)?,
        rest,
        data: len.saturating_sub(8),
        quote,
        bytes: data.to_vec(),
    })
}

/// The options of a segment as `mss 1460,sackOK,TS,nop,ws 7`.
pub fn options_text(t: &Tcp) -> String {
    let mut out = Vec::new();
    for o in &t.parsed.list {
        out.push(match o.kind {
            0 => "eol".to_owned(),
            1 => "nop".to_owned(),
            2 => format!("mss {}", t.parsed.mss.unwrap_or(0)),
            3 => format!("ws {}", t.parsed.window_scale.unwrap_or(0)),
            4 => "sackOK".to_owned(),
            5 => format!("sack{}", t.parsed.sack_blocks.len()),
            8 => "TS".to_owned(),
            k => format!("opt{k}"),
        });
    }
    out.join(",")
}

/// A one-line rendering with absolute numbers, for reading documents by eye.
pub fn line(d: &Decoded) -> String {
    let mut s = match d.src {
        IpAddr::V4(_) => format!(
            "ttl={} tos={:#04x} id={} {}len={}",
            d.ttl,
            d.tos,
            d.id,
            if d.df { "df " } else { "" },
            d.len
        ),
        IpAddr::V6(_) => format!(
            "hl={} tc={:#04x} fl={:#x} len={}",
            d.ttl, d.tos, d.flow_label, d.len
        ),
    };
    if d.fragment {
        s += &format!(
            " frag(id={} off={}{})",
            d.id,
            d.offset,
            if d.more { " +" } else { "" }
        );
    }
    s += " ";
    s += &body_line(&d.body);
    s
}

fn body_line(body: &Body) -> String {
    match body {
        Body::Tcp(t) => {
            let flags = crate::wire::tcp::TcpFlags(t.flags).letters();
            let mut s = format!(
                "TCP {}>{} {flags}{} seq={} ack={} win={} len={}",
                t.sport,
                t.dport,
                if t.x2 != 0 { "+x2" } else { "" },
                t.seq,
                t.ack,
                t.window,
                t.payload
            );
            if t.urgent != 0 {
                s += &format!(" urg={}", t.urgent);
            }
            if !t.options.is_empty() {
                s += &format!(" [{}]", options_text(t));
                if let Some((v, e)) = t.parsed.timestamp {
                    s += &format!(" ts={v}/{e}");
                }
                for (a, b) in &t.parsed.sack_blocks {
                    s += &format!(" sack={a}-{b}");
                }
            }
            s
        }
        Body::Udp {
            sport,
            dport,
            payload,
        } => format!("UDP {sport}>{dport} len={payload}"),
        Body::Icmp {
            kind,
            code,
            rest,
            data,
            quote,
            ..
        } => {
            let mut s = format!(
                "ICMP type={kind} code={code} rest={} data={data}",
                crate::persona::to_hex(rest)
            );
            if let Some(q) = quote {
                s += &format!(" quoting {{{}}}", line(q));
            }
            s
        }
        Body::Tail => "fragment data".to_owned(),
        Body::Other(p) => format!("protocol {p}"),
    }
}
