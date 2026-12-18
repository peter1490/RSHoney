//! JA4+ connection and protocol fingerprints: JA4SSH, JA4L/JA4LS, JA4D, JA4N. FoxIO License
//! 1.1, compiled only with the `ja4plus` feature (the other JA4+ methods live next to the
//! protocol they read: JA4S in `tls`, JA4H in `http`, JA4X in `x509`, JA4T in `tcp`).

pub mod dhcp;
pub mod latency;
pub mod ntp;
pub mod ssh;

pub use dhcp::{DhcpMessage, DhcpOption, ja4d};
pub use latency::{Ja4Latency, ja4l, ja4l_quic, ja4l_tcp};
pub use ntp::{ja4n, poll_seconds};
pub use ssh::{Ja4Ssh, Ja4SshConfig, ja4ssh};

use crate::FingerprintError;
use crate::fingerprint::{Fingerprint, FingerprintKind};
use crate::tcp::{self, TcpPacket};
use crate::trace::{MAX_TRACE_PACKETS, TimedPacket};

/// TCP packets of a trace that parse, in order.
fn tcp_packets(packets: &[TimedPacket]) -> Vec<TcpPacket> {
    packets
        .iter()
        .take(MAX_TRACE_PACKETS)
        .filter_map(|p| tcp::parse_packet(&p.bytes).ok())
        .collect()
}

/// The server port of a TCP trace: `server_port` if given, else the destination of the
/// first SYN, else the source of the first SYN-ACK.
fn server_port_of(packets: &[TcpPacket], server_port: Option<u16>) -> Option<u16> {
    server_port.or_else(|| {
        packets.iter().find_map(|p| {
            let s = p.flags & (tcp::flags::SYN | tcp::flags::ACK);
            if s == tcp::flags::SYN {
                Some(p.dst_port)
            } else if s == tcp::flags::SYN | tcp::flags::ACK {
                Some(p.src_port)
            } else {
                None
            }
        })
    })
}

/// JA4SSH of a trace. The value is the first fingerprint emitted (first 200-packet window
/// or connection end); details: `all` (every emission), `complete` (false when the trace
/// reached neither, the value then being the counters at the end of the trace),
/// `server_port`. Fails when the client's first payload is not an SSH identification.
pub fn ja4ssh_fingerprint(
    packets: &[TimedPacket],
    server_port: Option<u16>,
) -> Result<Fingerprint, FingerprintError> {
    let tcp = tcp_packets(packets);
    let port = server_port_of(&tcp, server_port)
        .ok_or(FingerprintError::NotFound("TCP handshake or server port"))?;
    let first_client = tcp
        .iter()
        .find(|p| p.dst_port == port && p.payload_len > 0)
        .ok_or(FingerprintError::NotFound("client payload"))?;
    if !first_client.payload_head.starts_with(b"SSH-") {
        return Err(FingerprintError::NotFound("SSH identification"));
    }
    let config = Ja4SshConfig {
        server_port: port,
        ..Ja4SshConfig::default()
    };
    let mut state = Ja4Ssh::new(config);
    let all: Vec<String> = tcp.iter().filter_map(|p| state.push(p)).collect();
    let complete = !all.is_empty();
    let value = all.first().cloned().unwrap_or_else(|| state.current());
    Ok(Fingerprint::new(FingerprintKind::Ja4ssh, value, None)
        .with_detail("all", all)
        .with_detail("complete", complete)
        .with_detail("server_port", port))
}

/// JA4L (`client = true`) or JA4LS of a trace. Details: `delta`, `transport`.
pub fn ja4l_fingerprint(
    packets: &[TimedPacket],
    client: bool,
) -> Result<Fingerprint, FingerprintError> {
    let l = ja4l(packets).ok_or(FingerprintError::NotFound(
        "handshake and first payloads for JA4L",
    ))?;
    let (kind, value, delta) = if client {
        (FingerprintKind::Ja4l, l.ja4l, l.ja4l_delta)
    } else {
        (FingerprintKind::Ja4ls, l.ja4ls, l.ja4ls_delta)
    };
    Ok(Fingerprint::new(kind, value, None)
        .with_detail("delta", delta)
        .with_detail("transport", l.transport))
}

/// JA4D of a DHCPv4 message (UDP payload). Details: `op`, `truncated`.
pub fn ja4d_fingerprint(bytes: &[u8]) -> Result<Fingerprint, FingerprintError> {
    let m = DhcpMessage::parse(bytes)?;
    Ok(Fingerprint::new(FingerprintKind::Ja4d, ja4d(&m), None)
        .with_detail("op", m.op)
        .with_detail("truncated", m.truncated))
}

/// JA4N of one NTP message.
pub fn ja4n_fingerprint(
    payload: &[u8],
    first_packet_unix_secs: i64,
) -> Result<Fingerprint, FingerprintError> {
    Ok(Fingerprint::new(
        FingerprintKind::Ja4n,
        ja4n(payload, first_packet_unix_secs)?,
        None,
    ))
}
