//! JA4L / JA4LS — light-distance latency of the client and of the server (JA4+, FoxIO
//! License 1.1, feature `ja4plus`).
//!
//! Implemented from FoxIO's Wireshark plugin (`packet-ja4.c`). Latencies are half the time
//! between two packets, in whole microseconds (integer division, truncating).
//!
//! TCP: A = first SYN, B = first SYN-ACK, C = first pure ACK with relative sequence and
//! acknowledgment numbers 1, D = first client payload after C, E = first server payload
//! after D, F = first client payload after E. The client TTL is the TTL of the last SYN seen,
//! the server TTL that of the last SYN-ACK.
//!
//! * when the server's first payload (E) is HTTP, at E:
//!   JA4L = `{(C-B)/2}_{client ttl}_tcp`, JA4LS = `{(B-A)/2}_{server ttl}_tcp`;
//! * otherwise, at F: JA4L = `{(C-B)/2}_{client ttl}_{(F-E)/2}`,
//!   JA4LS = `{(B-A)/2}_{server ttl}_{(E-D)/2}`, with the deltas `(F-E)/(C-B)` and
//!   `(E-D)/(B-A)` rounded to one decimal.
//!
//! QUIC (server port 443): A = first Initial to the server, B = first Initial from it, C =
//! first Handshake from it, D = first Handshake to it after C; at D:
//! JA4L = `{(D-C)/2}_{client ttl}_quic`, JA4LS = `{(B-A)/2}_{server ttl}_quic`, the TTLs
//! taken from A and B.
//!
//! "HTTP" is recognised as a server payload starting with `HTTP/` (the plugin asks
//! Wireshark's HTTP dissector, which also needs the traffic in clear).

use serde::{Deserialize, Serialize};

use crate::tcp::{self, TcpPacket, flags};
use crate::trace::{MAX_TRACE_PACKETS, TimedPacket};

/// The JA4L pair of one connection.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Ja4Latency {
    /// Client fingerprint.
    pub ja4l: String,
    /// Server fingerprint.
    pub ja4ls: String,
    /// `(F-E)/(C-B)` rounded to one decimal (TCP without HTTP).
    pub ja4l_delta: Option<f64>,
    /// `(E-D)/(B-A)` rounded to one decimal (TCP without HTTP).
    pub ja4ls_delta: Option<f64>,
    /// `tcp` or `quic`.
    pub transport: String,
}

/// QUIC server port the plugin assumes.
const QUIC_PORT: u16 = 443;
/// QUIC version 2 (RFC 9369) uses other long-header type numbers.
const QUIC_V2: u32 = 0x6b33_43cf;

fn half_us(from: u64, to: u64) -> i64 {
    let d = i128::from(to).saturating_sub(i128::from(from));
    let us = d / 1000;
    i64::try_from(us / 2).unwrap_or(if us < 0 { i64::MIN } else { i64::MAX })
}

fn ratio(num_from: u64, num_to: u64, den_from: u64, den_to: u64) -> Option<f64> {
    let num = i128::from(num_to).saturating_sub(i128::from(num_from));
    let den = i128::from(den_to).saturating_sub(i128::from(den_from));
    if den == 0 {
        return None;
    }
    #[allow(clippy::cast_precision_loss)]
    let r = num as f64 / den as f64;
    Some((r * 10.0).round() / 10.0)
}

/// JA4L / JA4LS of a TCP connection's packets (in capture order). `None` until the
/// emission point is reached.
pub fn ja4l_tcp(packets: &[TimedPacket]) -> Option<Ja4Latency> {
    let mut a: Option<u64> = None;
    let mut b: Option<u64> = None;
    let mut c: Option<u64> = None;
    let mut d: Option<u64> = None;
    let mut e: Option<(u64, bool)> = None;
    let mut client_ttl = 0u8;
    let mut server_ttl = 0u8;
    let mut client_port: Option<u16> = None;
    let mut server_port: Option<u16> = None;
    let mut client_isn = 0u32;
    let mut server_isn: Option<u32> = None;
    for tp in packets.iter().take(MAX_TRACE_PACKETS) {
        let Ok(p) = tcp::parse_packet(&tp.bytes) else {
            continue;
        };
        let syn_ack_bits = p.flags & (flags::SYN | flags::ACK);
        if syn_ack_bits == flags::SYN {
            client_ttl = p.ttl;
            if a.is_none() {
                a = Some(tp.time_ns);
                client_port = Some(p.src_port);
                server_port = Some(p.dst_port);
                client_isn = p.seq;
            }
            continue;
        }
        if syn_ack_bits == flags::SYN | flags::ACK {
            server_ttl = p.ttl;
            if b.is_none() {
                b = Some(tp.time_ns);
                server_isn = Some(p.seq);
                if client_port.is_none() {
                    client_port = Some(p.dst_port);
                    server_port = Some(p.src_port);
                }
            }
            continue;
        }
        let (Some(cp), Some(sp)) = (client_port, server_port) else {
            continue;
        };
        let from_client = p.src_port == cp && p.dst_port == sp;
        let from_server = p.src_port == sp && p.dst_port == cp;
        if c.is_none() {
            if from_client && is_pure_ack(&p) {
                let rel_seq = p.seq.wrapping_sub(client_isn);
                let rel_ack = server_isn.map(|s| p.ack.wrapping_sub(s));
                if rel_seq == 1 && rel_ack == Some(1) {
                    c = Some(tp.time_ns);
                }
            }
            continue;
        }
        if p.payload_len == 0 {
            continue;
        }
        if d.is_none() {
            if from_client && client_ttl != 0 && server_ttl != 0 {
                d = Some(tp.time_ns);
            }
            continue;
        }
        if e.is_none() {
            if from_server {
                let http = p.payload_head.starts_with(b"HTTP/");
                e = Some((tp.time_ns, http));
                if http {
                    return Some(tcp_result(a, b, c, None, None, client_ttl, server_ttl));
                }
            }
            continue;
        }
        if from_client {
            return Some(tcp_result(
                a,
                b,
                c,
                d,
                e.map(|(t, _)| (t, tp.time_ns)),
                client_ttl,
                server_ttl,
            ));
        }
    }
    None
}

fn is_pure_ack(p: &TcpPacket) -> bool {
    p.flags == flags::ACK && p.payload_len == 0
}

fn tcp_result(
    a: Option<u64>,
    b: Option<u64>,
    c: Option<u64>,
    d: Option<u64>,
    ef: Option<(u64, u64)>,
    client_ttl: u8,
    server_ttl: u8,
) -> Ja4Latency {
    let a = a.unwrap_or(0);
    let b = b.unwrap_or(a);
    let c = c.unwrap_or(b);
    match (d, ef) {
        (Some(d), Some((e, f))) => Ja4Latency {
            ja4l: format!("{}_{}_{}", half_us(b, c), client_ttl, half_us(e, f)),
            ja4ls: format!("{}_{}_{}", half_us(a, b), server_ttl, half_us(d, e)),
            ja4l_delta: ratio(e, f, b, c),
            ja4ls_delta: ratio(d, e, a, b),
            transport: "tcp".into(),
        },
        _ => Ja4Latency {
            ja4l: format!("{}_{}_tcp", half_us(b, c), client_ttl),
            ja4ls: format!("{}_{}_tcp", half_us(a, b), server_ttl),
            ja4l_delta: None,
            ja4ls_delta: None,
            transport: "tcp".into(),
        },
    }
}

/// Long-header packet type, normalised to the QUIC v1 numbering (0 Initial, 1 0-RTT,
/// 2 Handshake, 3 Retry). `None` for a short header or a version negotiation packet.
fn quic_long_type(payload: &[u8]) -> Option<u8> {
    let first = *payload.first()?;
    if first & 0x80 == 0 {
        return None;
    }
    let v = payload.get(1..5)?;
    let version = u32::from_be_bytes([*v.first()?, *v.get(1)?, *v.get(2)?, *v.get(3)?]);
    if version == 0 {
        return None;
    }
    let t = (first >> 4) & 0x03;
    Some(if version == QUIC_V2 { (t + 3) % 4 } else { t })
}

/// JA4L / JA4LS of a QUIC connection's packets (in capture order).
pub fn ja4l_quic(packets: &[TimedPacket]) -> Option<Ja4Latency> {
    let mut a: Option<u64> = None;
    let mut b: Option<u64> = None;
    let mut c: Option<u64> = None;
    let mut client_ttl = 0u8;
    let mut server_ttl = 0u8;
    for tp in packets.iter().take(MAX_TRACE_PACKETS) {
        let Ok(u) = tcp::parse_udp_packet(&tp.bytes) else {
            continue;
        };
        let Some(t) = quic_long_type(&u.payload) else {
            continue;
        };
        let to_server = u.dst_port == QUIC_PORT;
        let from_server = u.src_port == QUIC_PORT;
        match t {
            0 if to_server && a.is_none() => {
                a = Some(tp.time_ns);
                client_ttl = u.ttl;
            }
            0 if from_server && b.is_none() => {
                b = Some(tp.time_ns);
                server_ttl = u.ttl;
            }
            2 if from_server && c.is_none() => c = Some(tp.time_ns),
            2 if to_server => {
                if let Some(c) = c {
                    let a = a.unwrap_or(0);
                    let b = b.unwrap_or(a);
                    return Some(Ja4Latency {
                        ja4l: format!("{}_{}_quic", half_us(c, tp.time_ns), client_ttl),
                        ja4ls: format!("{}_{}_quic", half_us(a, b), server_ttl),
                        ja4l_delta: None,
                        ja4ls_delta: None,
                        transport: "quic".into(),
                    });
                }
            }
            _ => {}
        }
    }
    None
}

/// JA4L / JA4LS of a trace: TCP if it holds a TCP handshake, else QUIC.
pub fn ja4l(packets: &[TimedPacket]) -> Option<Ja4Latency> {
    ja4l_tcp(packets).or_else(|| ja4l_quic(packets))
}
