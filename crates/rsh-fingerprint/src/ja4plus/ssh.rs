//! JA4SSH — SSH traffic fingerprint (JA4+, FoxIO License 1.1, feature `ja4plus`).
//!
//! `c{client mode}s{server mode}_c{client packets}s{server packets}_c{client ACKs}s{server
//! ACKs}`, computed over windows of 200 SSH packets and at connection end. Implemented from
//! FoxIO's Wireshark plugin (`packet-ja4.c`):
//!
//! * an SSH packet is a TCP segment of the connection carrying payload; it is a server
//!   packet when it comes from the server port. The mode of each direction is the most
//!   frequent payload length (ties: the smallest length; none: 0);
//! * a pure ACK (flags exactly ACK, no payload) counts as a client ACK when sent to the server
//!   port and a server ACK when sent from it;
//! * after every 200th SSH packet (cumulative) a fingerprint is emitted and every counter
//!   but the cumulative one is reset; a FIN+ACK (flags exactly FIN|ACK once NS, CWR and ECE
//!   are masked) emits one with the current counters, without reset.
//!
//! The plugin hard-codes port 22 for the ACK and FIN tests; here the server port is a
//! parameter (22 by default).

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::tcp::{TcpPacket, flags};

/// JA4SSH parameters.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Ja4SshConfig {
    /// The server's TCP port.
    pub server_port: u16,
    /// SSH packets per window (the plugin's `SAMPLE_COUNT`).
    pub sample_count: u32,
}

impl Default for Ja4SshConfig {
    fn default() -> Self {
        Self {
            server_port: 22,
            sample_count: 200,
        }
    }
}

/// Incremental JA4SSH state of one connection.
#[derive(Clone, Debug, Default)]
pub struct Ja4Ssh {
    config: Ja4SshConfig,
    pkts: u64,
    client_pkts: u32,
    server_pkts: u32,
    client_acks: u32,
    server_acks: u32,
    client_mode: BTreeMap<usize, u32>,
    server_mode: BTreeMap<usize, u32>,
}

/// Distinct payload lengths tracked per direction and window (bounded memory).
const MAX_LENGTHS: usize = 4096;

fn update_mode(map: &mut BTreeMap<usize, u32>, len: usize) {
    if let Some(c) = map.get_mut(&len) {
        *c = c.saturating_add(1);
    } else if map.len() < MAX_LENGTHS {
        map.insert(len, 1);
    }
}

/// Most frequent length; the smallest on ties (BTreeMap iterates in ascending order).
fn max_mode(map: &BTreeMap<usize, u32>) -> usize {
    let mut best = (0usize, 0u32);
    for (len, count) in map {
        if *count > best.1 {
            best = (*len, *count);
        }
    }
    best.0
}

impl Ja4Ssh {
    /// Empty state.
    pub fn new(config: Ja4SshConfig) -> Self {
        Self {
            config,
            ..Self::default()
        }
    }

    /// The fingerprint of the current counters.
    pub fn current(&self) -> String {
        format!(
            "c{}s{}_c{}s{}_c{}s{}",
            max_mode(&self.client_mode),
            max_mode(&self.server_mode),
            self.client_pkts,
            self.server_pkts,
            self.client_acks,
            self.server_acks
        )
    }

    /// SSH packets seen so far.
    pub fn packets(&self) -> u64 {
        self.pkts
    }

    /// Feeds one TCP packet of the connection; returns a fingerprint when a window
    /// completes or the connection ends.
    pub fn push(&mut self, p: &TcpPacket) -> Option<String> {
        let port = self.config.server_port;
        if p.src_port != port && p.dst_port != port {
            return None;
        }
        let f = p.flags & !(flags::NS | flags::CWR | flags::ECE);
        if f == flags::ACK && p.payload_len == 0 {
            if p.dst_port == port {
                self.client_acks = self.client_acks.saturating_add(1);
            } else {
                self.server_acks = self.server_acks.saturating_add(1);
            }
        }
        let mut emitted = None;
        if p.payload_len > 0 {
            if p.src_port == port {
                self.server_pkts = self.server_pkts.saturating_add(1);
                update_mode(&mut self.server_mode, p.payload_len);
            } else {
                self.client_pkts = self.client_pkts.saturating_add(1);
                update_mode(&mut self.client_mode, p.payload_len);
            }
            self.pkts = self.pkts.saturating_add(1);
            let n = u64::from(self.config.sample_count.max(1));
            if self.pkts.is_multiple_of(n) {
                emitted = Some(self.current());
                self.client_pkts = 0;
                self.server_pkts = 0;
                self.client_acks = 0;
                self.server_acks = 0;
                self.client_mode.clear();
                self.server_mode.clear();
            }
        }
        if f == flags::FIN | flags::ACK {
            // The end of the connection reports the counters as they stand.
            return Some(emitted.unwrap_or_else(|| self.current()));
        }
        emitted
    }
}

/// Every JA4SSH fingerprint of a connection's TCP packets, in emission order.
pub fn ja4ssh(packets: &[TcpPacket], config: Ja4SshConfig) -> Vec<String> {
    let mut state = Ja4Ssh::new(config);
    packets.iter().filter_map(|p| state.push(p)).collect()
}
