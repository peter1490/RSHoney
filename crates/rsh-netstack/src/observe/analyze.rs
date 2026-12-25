//! Reading the packets of an observation back: decoding, and finding what answered what.

use super::decode::{self, Body, Decoded, Tcp};
use super::{Conversation, Dir, Observation};

/// One decoded packet of a conversation.
#[derive(Clone, Debug)]
pub struct Seen {
    /// Microseconds since the conversation began.
    pub t_us: u64,
    /// Direction.
    pub dir: Dir,
    /// The packet.
    pub ip: Decoded,
}

/// An ICMP message of a [`Seen`] packet.
#[derive(Clone, Copy, Debug)]
pub struct Icmp<'a> {
    /// Type.
    pub kind: u8,
    /// Code.
    pub code: u8,
    /// The four bytes after the checksum.
    pub rest: [u8; 4],
    /// Bytes after the 8-byte header.
    pub data: u32,
    /// The packet an error quotes.
    pub quote: Option<&'a Decoded>,
    /// The bytes after the header, as far as they were kept.
    pub bytes: &'a [u8],
}

impl Seen {
    /// Milliseconds since the conversation began.
    pub fn ms(&self) -> f64 {
        self.t_us as f64 / 1000.0
    }

    /// The TCP segment, when the packet is one.
    pub fn tcp(&self) -> Option<&Tcp> {
        match &self.ip.body {
            Body::Tcp(t) => Some(t),
            _ => None,
        }
    }

    /// The ICMP or ICMPv6 message, when the packet is one.
    pub fn icmp(&self) -> Option<Icmp<'_>> {
        match &self.ip.body {
            Body::Icmp {
                kind,
                code,
                rest,
                data,
                quote,
                bytes,
            } => Some(Icmp {
                kind: *kind,
                code: *code,
                rest: *rest,
                data: *data,
                quote: quote.as_deref(),
                bytes,
            }),
            _ => None,
        }
    }

    /// Received from the system under observation.
    pub fn rx(&self) -> bool {
        self.dir == Dir::Rx
    }

    /// Sent by the prober.
    pub fn tx(&self) -> bool {
        self.dir == Dir::Tx
    }
}

/// Whether a packet belongs to IPv6 neighbour discovery or multicast listener reports, which
/// come and go on their own.
pub fn background(d: &Decoded) -> bool {
    matches!(&d.body, Body::Icmp { kind, .. } if d.src.is_ipv6()
        && matches!(kind, 130..=137 | 143))
}

/// The packets of a conversation, neighbour discovery left out.
pub fn seen(c: &Conversation) -> Vec<Seen> {
    all(c).into_iter().filter(|s| !background(&s.ip)).collect()
}

/// Every packet of a conversation that can be decoded.
pub fn all(c: &Conversation) -> Vec<Seen> {
    c.packets
        .iter()
        .filter_map(|p| {
            decode::packet(p).map(|ip| Seen {
                t_us: p.t_us,
                dir: p.dir,
                ip,
            })
        })
        .collect()
}

impl Observation {
    /// The packets of the conversation `id`, neighbour discovery left out.
    ///
    /// # Errors
    /// The observation has no such conversation.
    pub fn seen(&self, id: &str) -> Result<Vec<Seen>, String> {
        self.conversation(id)
            .map(seen)
            .ok_or_else(|| format!("the observation has no conversation {id}"))
    }

    /// A kernel setting read on the system, as a number.
    pub fn sysctl(&self, name: &str) -> Option<u64> {
        self.sysctls
            .get(name)
            .and_then(|v| v.split_whitespace().next())
            .and_then(|v| v.parse().ok())
    }
}

/// The first received TCP segment, with its packet.
pub fn first_rx_tcp(v: &[Seen]) -> Option<(&Seen, &Tcp)> {
    v.iter()
        .filter(|s| s.rx())
        .find_map(|s| Some((s, s.tcp()?)))
}

/// The first sent TCP segment, with its packet.
pub fn first_tx_tcp(v: &[Seen]) -> Option<(&Seen, &Tcp)> {
    v.iter()
        .filter(|s| s.tx())
        .find_map(|s| Some((s, s.tcp()?)))
}

/// The first received SYN-ACK.
pub fn syn_ack(v: &[Seen]) -> Option<(&Seen, &Tcp)> {
    v.iter()
        .filter(|s| s.rx())
        .find_map(|s| Some((s, s.tcp().filter(|t| t.syn() && t.has_ack())?)))
}

/// Every received TCP segment.
pub fn rx_tcp(v: &[Seen]) -> impl Iterator<Item = (&Seen, &Tcp)> {
    v.iter()
        .filter(|s| s.rx())
        .filter_map(|s| Some((s, s.tcp()?)))
}

/// Every received ICMP message.
pub fn rx_icmp(v: &[Seen]) -> impl Iterator<Item = (&Seen, Icmp<'_>)> {
    v.iter()
        .filter(|s| s.rx())
        .filter_map(|s| Some((s, s.icmp()?)))
}

/// Gaps in milliseconds between the start of the conversation's first sent packet that
/// `matches` picks and the received segments that `repeats` picks: what a retransmission
/// schedule shows.
pub fn gaps(times_ms: &[f64]) -> Vec<f64> {
    times_ms.windows(2).map(|w| w[1] - w[0]).collect()
}

/// `value` rounded to the nearest multiple of `step`.
pub fn round_to(value: f64, step: u32) -> u32 {
    let step = f64::from(step.max(1));
    ((value / step).round() * step).clamp(0.0, f64::from(u32::MAX)) as u32
}

/// The member of `choices` closest to `value`, when within `tolerance` of it (as a fraction).
pub fn snap(value: f64, choices: &[u32], tolerance: f64) -> Option<u32> {
    choices
        .iter()
        .map(|c| (*c, (value - f64::from(*c)).abs() / f64::from((*c).max(1))))
        .filter(|(_, d)| *d <= tolerance)
        .min_by(|a, b| a.1.total_cmp(&b.1))
        .map(|(c, _)| c)
}

/// The median of `values`.
pub fn median(values: &[f64]) -> Option<f64> {
    let mut v: Vec<f64> = values.iter().copied().filter(|x| x.is_finite()).collect();
    v.sort_by(f64::total_cmp);
    v.get(v.len() / 2).copied()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn helpers() {
        assert_eq!(round_to(1003.0, 1000), 1000);
        assert_eq!(snap(249.0, &[100, 250, 1000], 0.05), Some(250));
        assert_eq!(snap(600.0, &[100, 250, 1000], 0.05), None);
        assert_eq!(median(&[3.0, 1.0, 2.0]), Some(2.0));
        assert_eq!(median(&[]), None);
        assert_eq!(gaps(&[1.0, 4.0, 9.0]), vec![3.0, 5.0]);
    }
}
