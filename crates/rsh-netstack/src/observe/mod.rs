//! Observation documents: what a TCP/IP stack was seen to do, as data.
//!
//! An [`Observation`] is a set of [`Conversation`]s. Each one holds, in order and with their
//! times, the packets a prober sent from one source address of its own and every packet the
//! system under observation sent back. The same procedure (`examples/tcpip_lab`, run by
//! `scripts/tcpip-observe.sh` and `scripts/tcpip-check.sh`) observes a reference system over an
//! Ethernet pair and this stack over a TUN device, so that the two can be compared.
//!
//! * [`analyze`] reads the facts a persona is made of out of the packets;
//! * [`compile`] turns those facts into a [`crate::persona::NetPersona`] and says where each
//!   value came from;
//! * [`compare`] lists where two observations differ.

use std::collections::BTreeMap;
use std::fmt;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::persona::{from_hex, to_hex};

pub mod analyze;
pub mod compare;
pub mod compile;
pub mod decode;

/// Identifier of the document layout.
pub const SCHEMA: &str = "rsh-netstack/tcpip-observation@1";

/// Largest number of bytes of one packet kept in a document. Packets sent by the prober are
/// short; longer replies are data whose content is a known pattern.
pub const KEEP_BYTES: usize = 192;

/// Who was observed, how and when.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Reference {
    /// Name of the system, for example `Linux 6.18.44`.
    pub system: String,
    /// Kernel release as the system reports it.
    pub kernel: String,
    /// Container image the listener and the prober ran from, with its digest.
    pub image: String,
    /// Time of the observation (RFC 3339, UTC).
    pub observed_at: String,
    /// `veth` (two containers on an internal network) or `tun`.
    pub link: String,
    /// MTU of that link.
    pub mtu: u16,
    /// IPv4 address observed.
    pub target4: Option<Ipv4Addr>,
    /// IPv6 address observed.
    pub target6: Option<Ipv6Addr>,
    /// How the observation was made.
    #[serde(default)]
    pub commands: Vec<String>,
}

/// Direction of a packet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Dir {
    /// Sent by the prober.
    Tx,
    /// Received from the system under observation.
    Rx,
}

/// One IP packet of a conversation. Written `"<microseconds> <tx|rx> <length> <hex>"`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Packet {
    /// Time since the conversation began.
    pub t_us: u64,
    /// Direction.
    pub dir: Dir,
    /// Length on the wire.
    pub len: u32,
    /// The packet from the IP header on, cut to [`KEEP_BYTES`].
    pub bytes: Vec<u8>,
}

impl Packet {
    /// A packet as recorded: cut to [`KEEP_BYTES`].
    pub fn new(t_us: u64, dir: Dir, packet: &[u8]) -> Packet {
        Packet {
            t_us,
            dir,
            len: u32::try_from(packet.len()).unwrap_or(u32::MAX),
            bytes: packet
                .get(..packet.len().min(KEEP_BYTES))
                .unwrap_or(packet)
                .to_vec(),
        }
    }

    /// Whether every byte of the packet is here.
    pub fn complete(&self) -> bool {
        self.bytes.len() == self.len as usize
    }
}

impl fmt::Display for Packet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let dir = match self.dir {
            Dir::Tx => "tx",
            Dir::Rx => "rx",
        };
        write!(
            f,
            "{} {dir} {} {}",
            self.t_us,
            self.len,
            to_hex(&self.bytes)
        )
    }
}

impl FromStr for Packet {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, String> {
        let mut it = s.split(' ');
        let (Some(t), Some(d), Some(len), Some(hex), None) =
            (it.next(), it.next(), it.next(), it.next(), it.next())
        else {
            return Err("a packet is \"time direction length hex\"".into());
        };
        let t_us = t.parse().map_err(|e| format!("time: {e}"))?;
        let dir = match d {
            "tx" => Dir::Tx,
            "rx" => Dir::Rx,
            other => return Err(format!("direction {other:?}")),
        };
        let len: u32 = len.parse().map_err(|e| format!("length: {e}"))?;
        let bytes = from_hex(hex).map_err(|e| format!("hex: {e}"))?;
        if bytes.len() > len as usize {
            return Err("more bytes than the length says".into());
        }
        Ok(Packet {
            t_us,
            dir,
            len,
            bytes,
        })
    }
}

impl Serialize for Packet {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for Packet {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        s.parse().map_err(serde::de::Error::custom)
    }
}

/// One scripted exchange.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Conversation {
    /// What was asked, for example `syn4/linux` or `probe4/closed/ack`.
    pub id: String,
    /// Configuration of the listener: `default`, or `cookies` for the run with SYN cookies
    /// forced and short keep-alive timers.
    #[serde(default = "default_variant")]
    pub variant: String,
    /// The packets, in the order the prober saw them.
    pub packets: Vec<Packet>,
    /// What the listening application reported or the prober measured besides packets (bytes
    /// echoed back, for example), by name.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub notes: BTreeMap<String, String>,
}

fn default_variant() -> String {
    "default".into()
}

/// Everything one run of the procedure saw.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Observation {
    /// [`SCHEMA`].
    pub schema: String,
    /// Who was observed.
    pub reference: Reference,
    /// Kernel settings read on the system (name without `/proc/sys/`, value). Empty for a
    /// system that has none.
    #[serde(default)]
    pub sysctls: BTreeMap<String, String>,
    /// The exchanges.
    pub conversations: Vec<Conversation>,
    /// Lines printed by fingerprinting tools (`nmap4`, `nmap6`, `p0f`).
    #[serde(default)]
    pub tools: BTreeMap<String, Vec<String>>,
}

impl Observation {
    /// The conversation called `id`.
    pub fn conversation(&self, id: &str) -> Option<&Conversation> {
        self.conversations.iter().find(|c| c.id == id)
    }

    /// Every conversation whose identifier begins with `prefix`.
    pub fn with_prefix<'a>(&'a self, prefix: &'a str) -> impl Iterator<Item = &'a Conversation> {
        self.conversations
            .iter()
            .filter(move |c| c.id.starts_with(prefix))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn packets_round_trip_and_reject_nonsense() {
        let p = Packet::new(12, Dir::Rx, &[0x45, 0, 0, 20]);
        let text = p.to_string();
        assert_eq!(text, "12 rx 4 45000014");
        assert_eq!(text.parse::<Packet>(), Ok(p.clone()));
        let long = Packet::new(1, Dir::Tx, &[7; 500]);
        assert_eq!(long.len, 500);
        assert_eq!(long.bytes.len(), KEEP_BYTES);
        assert!(!long.complete());
        for bad in [
            "",
            "1 rx 4",
            "x rx 4 00",
            "1 up 1 00",
            "1 rx 0 00",
            "1 rx 4 zz",
        ] {
            assert!(bad.parse::<Packet>().is_err(), "{bad}");
        }
    }
}
