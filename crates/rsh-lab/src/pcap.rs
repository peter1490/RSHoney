//! The TCP handshakes of a packet capture, for comparing the SYN-ACK a reference and a decoy
//! send. The file is a classic libpcap capture (what `tcpdump -w` writes); pcapng is refused.
//! It comes from a lab operator, but a capture holds bytes an attacker may have sent, so it is
//! read with the same bounds as any other input: nothing in it is trusted.

use rsh_fingerprint::tcp::{TcpPacket, flags, parse_packet};

use crate::error::LabError;

/// Largest capture file read.
pub const MAX_PCAP_BYTES: usize = 64 << 20;
/// Most records looked at.
pub const MAX_RECORDS: usize = 1_000_000;
/// Most handshakes returned.
pub const MAX_HANDSHAKES: usize = 256;
/// Most SYNs waiting for their SYN-ACK.
const MAX_PENDING: usize = 1024;

/// One SYN and the SYN-ACK that answered it, each from its IP header.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Handshake {
    pub syn: Vec<u8>,
    pub syn_ack: Vec<u8>,
    /// Port of the server (the source port of the SYN-ACK).
    pub server_port: u16,
}

#[derive(Clone, Copy)]
struct Order {
    little: bool,
}

impl Order {
    fn u32(self, b: &[u8], at: usize) -> Option<u32> {
        let a: [u8; 4] = b.get(at..at.checked_add(4)?)?.try_into().ok()?;
        Some(if self.little {
            u32::from_le_bytes(a)
        } else {
            u32::from_be_bytes(a)
        })
    }
}

fn magic(data: &[u8]) -> Result<Order, LabError> {
    let m: [u8; 4] = data
        .get(..4)
        .and_then(|b| b.try_into().ok())
        .ok_or_else(|| LabError::Invalid("pcap: shorter than its header".into()))?;
    match u32::from_le_bytes(m) {
        0xa1b2_c3d4 | 0xa1b2_3c4d => Ok(Order { little: true }),
        0xd4c3_b2a1 | 0x4d3c_b2a1 => Ok(Order { little: false }),
        0x0a0d_0d0a => Err(LabError::Invalid(
            "pcap: a pcapng file; write a classic pcap (tcpdump -w)".into(),
        )),
        _ => Err(LabError::Invalid("pcap: unknown magic number".into())),
    }
}

/// The IP packet of one captured frame, for the link types `tcpdump` writes.
fn ip_of(link: u32, frame: &[u8]) -> Result<Option<&[u8]>, LabError> {
    let be16 = |at: usize| -> Option<u16> {
        let a: [u8; 2] = frame.get(at..at.checked_add(2)?)?.try_into().ok()?;
        Some(u16::from_be_bytes(a))
    };
    let is_ip = |t: u16| t == 0x0800 || t == 0x86dd;
    Ok(match link {
        // Ethernet, with up to two VLAN tags.
        1 => {
            let mut at = 12usize;
            let mut kind = be16(at);
            for _ in 0..2 {
                if matches!(kind, Some(0x8100 | 0x88a8)) {
                    at = at.saturating_add(4);
                    kind = be16(at);
                }
            }
            match kind {
                Some(t) if is_ip(t) => frame.get(at.saturating_add(2)..),
                _ => None,
            }
        }
        // Linux cooked capture, versions 1 and 2.
        113 => be16(14).filter(|t| is_ip(*t)).and_then(|_| frame.get(16..)),
        276 => be16(0).filter(|t| is_ip(*t)).and_then(|_| frame.get(20..)),
        // Raw IP.
        12 | 101 | 228 | 229 => Some(frame),
        // BSD loopback.
        0 => frame.get(4..),
        other => {
            return Err(LabError::Invalid(format!(
                "pcap: link type {other} is not read"
            )));
        }
    })
}

fn answers(syn: &TcpPacket, syn_ack: &TcpPacket) -> bool {
    syn.src == syn_ack.dst
        && syn.dst == syn_ack.src
        && syn.src_port == syn_ack.dst_port
        && syn.dst_port == syn_ack.src_port
        && syn_ack.ack == syn.seq.wrapping_add(1)
}

/// Reads a capture of at most `max_bytes` from `reader` and returns its [`handshakes`]. No
/// more than one byte past the limit is read.
pub fn read_handshakes(
    reader: impl std::io::Read,
    max_bytes: usize,
) -> Result<Vec<Handshake>, LabError> {
    let mut data = Vec::new();
    let most = u64::try_from(max_bytes).map_or(u64::MAX, |n| n.saturating_add(1));
    std::io::Read::read_to_end(&mut std::io::Read::take(reader, most), &mut data)
        .map_err(|e| LabError::Invalid(format!("pcap: {e}")))?;
    handshakes_within(&data, max_bytes)
}

/// Every SYN-ACK of the capture whose SYN is in it too, in order (at most
/// [`MAX_HANDSHAKES`]). Frames that are not TCP over IP are skipped, as are truncated ones.
pub fn handshakes(data: &[u8]) -> Result<Vec<Handshake>, LabError> {
    handshakes_within(data, MAX_PCAP_BYTES)
}

/// [`handshakes`] of a capture of at most `max_bytes`; a larger one is refused.
pub fn handshakes_within(data: &[u8], max_bytes: usize) -> Result<Vec<Handshake>, LabError> {
    if data.len() > max_bytes {
        return Err(LabError::Invalid(format!(
            "pcap: larger than {max_bytes} bytes"
        )));
    }
    let order = magic(data)?;
    let link = order
        .u32(data, 20)
        .ok_or_else(|| LabError::Invalid("pcap: shorter than its header".into()))?
        & 0xffff;
    let mut at = 24usize;
    let mut pending: Vec<(TcpPacket, Vec<u8>)> = Vec::new();
    let mut out = Vec::new();
    for _ in 0..MAX_RECORDS {
        if out.len() >= MAX_HANDSHAKES {
            break;
        }
        let Some(captured) = order.u32(data, at.saturating_add(8)) else {
            break;
        };
        let start = at.saturating_add(16);
        let Some(frame) = usize::try_from(captured)
            .ok()
            .and_then(|n| start.checked_add(n))
            .and_then(|end| data.get(start..end))
        else {
            break;
        };
        at = start.saturating_add(frame.len());
        let Some(ip) = ip_of(link, frame)? else {
            continue;
        };
        let Ok(packet) = parse_packet(ip) else {
            continue;
        };
        if packet.flags & flags::SYN == 0 {
            continue;
        }
        if packet.flags & flags::ACK == 0 {
            // A retransmitted SYN replaces the first one.
            pending.retain(|(p, _)| {
                (p.src, p.src_port, p.dst, p.dst_port)
                    != (packet.src, packet.src_port, packet.dst, packet.dst_port)
            });
            if pending.len() >= MAX_PENDING {
                pending.remove(0);
            }
            pending.push((packet, ip.to_vec()));
        } else if let Some(i) = pending.iter().position(|(syn, _)| answers(syn, &packet)) {
            let (_, syn) = pending.remove(i);
            out.push(Handshake {
                syn,
                syn_ack: ip.to_vec(),
                server_port: packet.src_port,
            });
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;
    use rsh_fingerprint::tcp::build_ipv4_tcp;

    use super::*;

    fn file(link: u32, frames: &[Vec<u8>]) -> Vec<u8> {
        let mut out = Vec::new();
        for word in [0xa1b2_c3d4u32, 0x0004_0002, 0, 0, 65_535, link] {
            out.extend_from_slice(&word.to_le_bytes());
        }
        for f in frames {
            let n = u32::try_from(f.len()).unwrap();
            for word in [1u32, 2, n, n] {
                out.extend_from_slice(&word.to_le_bytes());
            }
            out.extend_from_slice(f);
        }
        out
    }

    /// The builder's packet goes from 192.0.2.1:40000 to 198.51.100.2:443.
    fn packet(seq: u32, ack: u32, fl: u16) -> Vec<u8> {
        build_ipv4_tcp(64, true, 1, fl, seq, ack, 65_535, &[2, 4, 5, 180], &[])
    }

    /// The other direction: addresses and ports swapped.
    fn reversed(mut p: Vec<u8>) -> Vec<u8> {
        for i in 0..4 {
            p.swap(12 + i, 16 + i);
        }
        for i in 0..2 {
            p.swap(20 + i, 22 + i);
        }
        p
    }

    fn pair() -> (Vec<u8>, Vec<u8>) {
        let syn = packet(100, 0, flags::SYN);
        let syn_ack = reversed(packet(7, 101, flags::SYN | flags::ACK));
        (syn, syn_ack)
    }

    fn ethernet(ip: &[u8]) -> Vec<u8> {
        let mut f = vec![0u8; 12];
        f.extend_from_slice(&[0x08, 0x00]);
        f.extend_from_slice(ip);
        f
    }

    #[test]
    fn pairs_a_syn_with_its_answer() {
        let (syn, syn_ack) = pair();
        // A SYN-ACK whose SYN is not in the capture.
        let stray = reversed(packet(7, 999, flags::SYN | flags::ACK));
        let data = file(1, &[ethernet(&stray), ethernet(&syn), ethernet(&syn_ack)]);
        let got = handshakes(&data).unwrap();
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].syn, syn);
        assert_eq!(got[0].syn_ack, syn_ack);
        assert_eq!(got[0].server_port, 443);
        // The same packets as raw IP.
        assert_eq!(handshakes(&file(101, &[syn, syn_ack])).unwrap(), got);
    }

    #[test]
    fn refuses_what_it_cannot_read() {
        assert!(handshakes(b"").is_err());
        assert!(handshakes(&[0x0a, 0x0d, 0x0d, 0x0a, 0, 0, 0, 0]).is_err());
        let (syn, _) = pair();
        assert!(handshakes(&file(147, &[syn])).is_err());
        // A record longer than the file ends the reading.
        let mut data = file(101, &[]);
        data.extend_from_slice(&[0xff; 16]);
        assert!(handshakes(&data).unwrap().is_empty());
    }

    proptest! {
        #[test]
        fn never_panics(
            link in prop_oneof![Just(0u32), Just(1), Just(101), Just(113), Just(276)],
            frames in prop::collection::vec(prop::collection::vec(any::<u8>(), 0..80), 0..8),
            tail in prop::collection::vec(any::<u8>(), 0..64),
        ) {
            let mut data = file(link, &frames);
            data.extend_from_slice(&tail);
            let _ = handshakes(&data);
            let _ = handshakes(&tail);
        }
    }

    #[test]
    fn a_capture_over_the_limit_is_refused_and_read_no_further() {
        let data = file(1, &[]);
        let n = data.len();
        assert!(handshakes_within(&data, n).is_ok());
        assert!(read_handshakes(data.as_slice(), n).is_ok());
        for e in [
            handshakes_within(&data, n - 1).unwrap_err(),
            read_handshakes(data.as_slice(), n - 1).unwrap_err(),
        ] {
            assert!(e.to_string().contains("larger than"), "{e}");
        }
        // An endless one ends one byte past the limit.
        struct Endless(usize);
        impl std::io::Read for Endless {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                buf.fill(0);
                self.0 += buf.len();
                assert!(self.0 <= 1001, "read on past the limit");
                Ok(buf.len())
            }
        }
        let e = read_handshakes(Endless(0), 1000).unwrap_err();
        assert!(e.to_string().contains("larger than"), "{e}");
    }
}
