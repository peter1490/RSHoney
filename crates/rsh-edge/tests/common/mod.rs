//! Shared harness: a sensor core and a hub connected through a simulated network.
#![allow(dead_code)]

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use rsh_base::TestEnv;
use rsh_edge::config::{FarmNode, SensorConfig};
use rsh_edge::event::CollectingObserver;
use rsh_edge::hub::{Hub, HubConfig, HubIo, Inbound, SensorEntry};
use rsh_edge::keys::PrivateKey;
use rsh_edge::packet::PacketInfo;
use rsh_edge::path::DfMode;
use rsh_edge::sensor::{IoFailure, SensorCore, SensorIo};
use rsh_edge::tunnel::TunnelState;

pub const HUB_ADDR: &str = "192.0.2.10:51820";
pub const SENSOR_ADDR: &str = "192.0.2.50:40000";
pub const DECOY4: [u8; 4] = [198, 51, 100, 20];
pub const DECOY6: [u8; 16] = [
    0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x20,
];
pub const ATTACKER4: [u8; 4] = [203, 0, 113, 57];
pub const ATTACKER6: [u8; 16] = [
    0x20, 0x01, 0x0d, 0xb8, 0xbe, 0xef, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x57,
];

// ------------------------------------------------------------------------------------------
// Packet builders
// ------------------------------------------------------------------------------------------

pub fn checksum(parts: &[&[u8]]) -> u16 {
    rsh_edge::packet::internet_checksum(parts)
}

#[allow(clippy::too_many_arguments)]
/// IPv4 packet with options allowed (`options.len()` multiple of 4) and a valid checksum.
pub fn ipv4(
    src: [u8; 4],
    dst: [u8; 4],
    proto: u8,
    ttl: u8,
    id: u16,
    flags_frag: u16,
    options: &[u8],
    payload: &[u8],
) -> Vec<u8> {
    let ihl = (20 + options.len()) / 4;
    let total = (ihl * 4 + payload.len()) as u16;
    let mut p = vec![0x40 | ihl as u8, 0x00];
    p.extend_from_slice(&total.to_be_bytes());
    p.extend_from_slice(&id.to_be_bytes());
    p.extend_from_slice(&flags_frag.to_be_bytes());
    p.push(ttl);
    p.push(proto);
    p.extend_from_slice(&[0, 0]);
    p.extend_from_slice(&src);
    p.extend_from_slice(&dst);
    p.extend_from_slice(options);
    let c = checksum(&[&p]);
    p[10..12].copy_from_slice(&c.to_be_bytes());
    p.extend_from_slice(payload);
    p
}

pub fn ipv6(src: [u8; 16], dst: [u8; 16], next: u8, hop: u8, payload: &[u8]) -> Vec<u8> {
    let mut p = vec![0x60, 0x0a, 0xbc, 0xde];
    p.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    p.push(next);
    p.push(hop);
    p.extend_from_slice(&src);
    p.extend_from_slice(&dst);
    p.extend_from_slice(payload);
    p
}

/// A TCP SYN with a typical option set (MSS, SACK-permitted, timestamps, NOP, window scale).
pub fn tcp_syn(sport: u16, dport: u16) -> Vec<u8> {
    let mut t = Vec::new();
    t.extend_from_slice(&sport.to_be_bytes());
    t.extend_from_slice(&dport.to_be_bytes());
    t.extend_from_slice(&0x1234_5678u32.to_be_bytes());
    t.extend_from_slice(&0u32.to_be_bytes());
    t.push(0xa0); // data offset 10 words
    t.push(0x02); // SYN
    t.extend_from_slice(&64240u16.to_be_bytes());
    t.extend_from_slice(&[0xbe, 0xef]); // checksum (not verified by the sensor)
    t.extend_from_slice(&[0, 0]);
    t.extend_from_slice(&[
        2, 4, 0x05, 0xb4, 4, 2, 8, 10, 0, 0, 0, 1, 0, 0, 0, 0, 1, 3, 3, 7,
    ]);
    t
}

/// The fixture set used by the byte-identity tests: every shape the sensor must carry.
pub fn attacker_packets() -> Vec<(&'static str, Vec<u8>)> {
    let big4 = ipv4(
        ATTACKER4,
        DECOY4,
        6,
        51,
        0x4242,
        0x4000,
        &[],
        &vec![0xa5; 1480],
    );
    assert_eq!(big4.len(), 1500);
    let big6 = ipv6(ATTACKER6, DECOY6, 17, 60, &vec![0x5a; 1460]);
    assert_eq!(big6.len(), 1500);
    let mut frag6_first = vec![17, 0, 0x00, 0x01, 0xca, 0xfe, 0xba, 0xbe];
    frag6_first.extend_from_slice(&[0x11; 64]);
    let mut frag6_last = vec![17, 0, 0x00, 0x40, 0xca, 0xfe, 0xba, 0xbe];
    frag6_last.extend_from_slice(&[0x22; 24]);
    let mut trailing = ipv4(
        ATTACKER4,
        DECOY4,
        17,
        64,
        9,
        0,
        &[],
        &[1, 2, 3, 4, 5, 6, 7, 8],
    );
    trailing.extend_from_slice(&[
        0xde, 0xad, 0xbe, 0xef, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    ]);
    let mut truncated = ipv4(ATTACKER4, DECOY4, 6, 64, 10, 0, &[], &[0u8; 60]);
    truncated.truncate(50);
    let mut bad_csum = ipv4(ATTACKER4, DECOY4, 6, 1, 11, 0, &[], &tcp_syn(1, 2));
    bad_csum[10] ^= 0x55;
    vec![
        (
            "ipv4 tcp syn with options",
            ipv4(
                ATTACKER4,
                DECOY4,
                6,
                49,
                0xbeef,
                0x4000,
                &[],
                &tcp_syn(51844, 443),
            ),
        ),
        (
            "ipv4 with ip options (record route)",
            ipv4(
                ATTACKER4,
                DECOY4,
                6,
                64,
                0x0102,
                0,
                &[7, 7, 4, 0, 0, 0, 0, 1],
                &tcp_syn(1, 80),
            ),
        ),
        (
            "ipv4 icmp echo",
            ipv4(
                ATTACKER4,
                DECOY4,
                1,
                128,
                0x0001,
                0,
                &[],
                &[8, 0, 0xf7, 0xfc, 0, 1, 0, 2],
            ),
        ),
        (
            "ipv4 udp",
            ipv4(
                ATTACKER4,
                DECOY4,
                17,
                64,
                0x7777,
                0,
                &[],
                &[0x13, 0x88, 0x00, 0xa1, 0, 12, 0, 0, 0x30, 0x82, 0, 0],
            ),
        ),
        (
            "ipv4 gre (proto 47)",
            ipv4(
                ATTACKER4,
                DECOY4,
                47,
                64,
                3,
                0,
                &[],
                &[0, 0, 0x08, 0x00, 1, 2, 3, 4],
            ),
        ),
        (
            "ipv4 sctp (proto 132)",
            ipv4(ATTACKER4, DECOY4, 132, 64, 4, 0, &[], &[0u8; 28]),
        ),
        (
            "ipv4 proto 253",
            ipv4(ATTACKER4, DECOY4, 253, 64, 5, 0, &[], b"experimental"),
        ),
        (
            "ipv4 first fragment",
            ipv4(ATTACKER4, DECOY4, 17, 64, 0x5151, 0x2000, &[], &[0x33; 64]),
        ),
        (
            "ipv4 middle fragment",
            ipv4(ATTACKER4, DECOY4, 17, 64, 0x5151, 0x2008, &[], &[0x44; 64]),
        ),
        (
            "ipv4 last fragment",
            ipv4(ATTACKER4, DECOY4, 17, 64, 0x5151, 0x0010, &[], &[0x55; 13]),
        ),
        (
            "ipv4 ttl 1",
            ipv4(ATTACKER4, DECOY4, 17, 1, 0x0606, 0, &[], &[0u8; 8]),
        ),
        ("ipv4 bad header checksum", bad_csum),
        ("ipv4 trailing bytes (malformed)", trailing),
        ("ipv4 truncated (malformed)", truncated),
        ("ipv4 full size 1500", big4),
        (
            "ipv6 icmpv6 echo",
            ipv6(ATTACKER6, DECOY6, 58, 64, &[128, 0, 0x12, 0x34, 0, 1, 0, 1]),
        ),
        (
            "ipv6 tcp syn",
            ipv6(ATTACKER6, DECOY6, 6, 57, &tcp_syn(40000, 22)),
        ),
        (
            "ipv6 first fragment",
            ipv6(ATTACKER6, DECOY6, 44, 64, &frag6_first),
        ),
        (
            "ipv6 last fragment",
            ipv6(ATTACKER6, DECOY6, 44, 64, &frag6_last),
        ),
        (
            "ipv6 hop limit 255 proto 132",
            ipv6(ATTACKER6, DECOY6, 132, 255, &[0u8; 16]),
        ),
        ("ipv6 full size 1500", big6),
    ]
}

/// Replies the farm might build: from the decoy to the attacker.
pub fn farm_replies() -> Vec<(&'static str, Vec<u8>)> {
    attacker_packets()
        .into_iter()
        .map(|(name, p)| (name, swap_addresses(&p)))
        .collect()
}

/// Swaps source and destination (fixing nothing else: the IPv4 checksum is invariant under a
/// swap of two 16-bit-aligned fields).
pub fn swap_addresses(p: &[u8]) -> Vec<u8> {
    let mut q = p.to_vec();
    match p.first().map(|b| b >> 4) {
        Some(4) if p.len() >= 20 => {
            q[12..16].copy_from_slice(&p[16..20]);
            q[16..20].copy_from_slice(&p[12..16]);
        }
        Some(6) if p.len() >= 40 => {
            q[8..24].copy_from_slice(&p[24..40]);
            q[24..40].copy_from_slice(&p[8..24]);
        }
        _ => {}
    }
    q
}

// ------------------------------------------------------------------------------------------
// Simulated network
// ------------------------------------------------------------------------------------------

#[derive(Clone, Copy, Debug)]
pub struct LinkProfile {
    /// Probability of dropping a transport-data datagram (handshakes are never dropped:
    /// boringtun retransmits them on its own real-time clock, which the simulation does not
    /// advance).
    pub loss: f64,
    pub duplicate: f64,
    pub reorder: f64,
    /// Outer IPv4 path MTU (datagram + 28 bytes of IP and UDP headers).
    pub mtu: usize,
    /// Whether fragments pass.
    pub fragments: bool,
}

impl LinkProfile {
    pub fn clean() -> Self {
        Self {
            loss: 0.0,
            duplicate: 0.0,
            reorder: 0.0,
            mtu: 9000,
            fragments: true,
        }
    }
    pub fn hostile() -> Self {
        Self {
            loss: 0.1,
            duplicate: 0.1,
            reorder: 0.3,
            mtu: 9000,
            fragments: true,
        }
    }
}

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> f64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        ((z ^ (z >> 31)) >> 11) as f64 / (1u64 << 53) as f64
    }
}

#[derive(Default)]
pub struct SensorSide {
    pub out: Vec<(SocketAddr, Vec<u8>, Option<DfMode>)>,
    pub injected: Vec<Vec<u8>>,
    pub steady: Option<DfMode>,
}

impl SensorIo for SensorSide {
    fn send_datagram(
        &mut self,
        _node: usize,
        endpoint: SocketAddr,
        d: &[u8],
        df: Option<DfMode>,
    ) -> Result<(), IoFailure> {
        self.out.push((endpoint, d.to_vec(), df));
        Ok(())
    }
    fn inject(&mut self, p: &[u8], _info: &PacketInfo) -> Result<(), IoFailure> {
        self.injected.push(p.to_vec());
        Ok(())
    }
    fn set_steady_df(&mut self, _node: usize, mode: DfMode) {
        self.steady = Some(mode);
    }
}

#[derive(Default)]
pub struct HubSide {
    pub out: Vec<(SocketAddr, Vec<u8>)>,
    pub delivered: Vec<(String, Vec<u8>, bool)>,
    /// Every datagram the hub ever sent, with its destination.
    pub all_sent: Vec<(SocketAddr, Vec<u8>)>,
}

impl HubIo for HubSide {
    fn send_to(&mut self, to: SocketAddr, d: &[u8]) {
        self.out.push((to, d.to_vec()));
        self.all_sent.push((to, d.to_vec()));
    }
    fn deliver(&mut self, p: Inbound<'_>) {
        self.delivered
            .push((p.sensor.to_owned(), p.packet.to_vec(), p.wrapped));
    }
}

pub struct World {
    pub env: Arc<TestEnv>,
    pub sensor: SensorCore,
    pub hub: Hub,
    pub s_io: SensorSide,
    pub h_io: HubSide,
    pub link: LinkProfile,
    rng: Rng,
    pub sensor_addr: SocketAddr,
    pub hub_addr: SocketAddr,
    pub s_obs: Arc<CollectingObserver>,
    pub h_obs: Arc<CollectingObserver>,
    pub sensor_key: PrivateKey,
    pub hub_key: PrivateKey,
    /// Datagrams the link dropped because of the MTU.
    pub mtu_drops: usize,
}

pub fn sensor_config(hub_key: &PrivateKey) -> SensorConfig {
    let yaml = format!(
        r#"
sensor_id: edge-test-1
private_key_file: /dev/null
decoys: ["198.51.100.20/32", "198.51.100.64/28", "2001:db8::20/128"]
farm_nodes:
  - name: farm-a
    endpoint: "{HUB_ADDR}"
    public_key: "{}"
capture:
  link_min_payload: 46
"#,
        hub_key.public_key()
    );
    serde_yaml_ng::from_str(&yaml).expect("config parses")
}

impl World {
    pub fn new(link: LinkProfile) -> Self {
        Self::with(link, |_| {}, true)
    }

    /// `tweak` edits the sensor configuration; `authorise` adds the sensor to the hub.
    pub fn with(link: LinkProfile, tweak: impl FnOnce(&mut SensorConfig), authorise: bool) -> Self {
        let env = Arc::new(TestEnv::new(1_800_000_000, 7));
        let sensor_key = PrivateKey::generate(&*env);
        let hub_key = PrivateKey::generate(&*env);
        let mut cfg = sensor_config(&hub_key);
        tweak(&mut cfg);
        let s_obs = Arc::new(CollectingObserver::default());
        let h_obs = Arc::new(CollectingObserver::default());
        let sensors = if authorise {
            vec![SensorEntry {
                id: "edge-1".to_owned(),
                public_key: sensor_key.public_key(),
                preshared_key_file: None,
            }]
        } else {
            vec![]
        };
        let hub = Hub::new(
            hub_key.clone(),
            HubConfig {
                sensors,
                ..HubConfig::default()
            },
            env.clone(),
            h_obs.clone(),
        )
        .expect("hub");
        let sensor =
            SensorCore::new(cfg, sensor_key.clone(), env.clone(), s_obs.clone()).expect("sensor");
        Self {
            env,
            sensor,
            hub,
            s_io: SensorSide::default(),
            h_io: HubSide::default(),
            link,
            rng: Rng(42),
            sensor_addr: SENSOR_ADDR.parse().expect("addr"),
            hub_addr: HUB_ADDR.parse().expect("addr"),
            s_obs,
            h_obs,
            sensor_key,
            hub_key,
            mtu_drops: 0,
        }
    }

    fn passes(&mut self, len: usize, df: DfMode) -> bool {
        let outer = len + 28;
        if outer <= self.link.mtu {
            return true;
        }
        let ok = df == DfMode::Clear && self.link.fragments;
        if !ok {
            self.mtu_drops += 1;
        }
        ok
    }

    /// Moves datagrams between the two ends until nothing is in flight.
    pub fn pump(&mut self) {
        for _ in 0..1000 {
            let mut to_hub: Vec<Vec<u8>> = Vec::new();
            for (to, d, df) in std::mem::take(&mut self.s_io.out) {
                assert_eq!(to, self.hub_addr);
                let mode = df.or(self.s_io.steady).unwrap_or(DfMode::Clear);
                if self.passes(d.len(), mode) {
                    self.impair(&mut to_hub, d);
                }
            }
            let mut to_sensor: Vec<(SocketAddr, Vec<u8>)> = Vec::new();
            for (to, d) in std::mem::take(&mut self.h_io.out) {
                if self.passes(d.len(), DfMode::Clear) {
                    let mut tmp = Vec::new();
                    self.impair(&mut tmp, d);
                    to_sensor.extend(tmp.into_iter().map(|d| (to, d)));
                }
            }
            if to_hub.is_empty() && to_sensor.is_empty() {
                return;
            }
            for d in to_hub {
                self.hub.on_datagram(self.sensor_addr, &d, &mut self.h_io);
            }
            for (to, d) in to_sensor {
                if to == self.sensor_addr {
                    self.sensor
                        .on_datagram(0, self.hub_addr, &d, &mut self.s_io);
                }
            }
        }
        panic!("network never quiesced");
    }

    fn impair(&mut self, queue: &mut Vec<Vec<u8>>, d: Vec<u8>) {
        let is_data = d.first() == Some(&4);
        if is_data && self.rng.next() < self.link.loss {
            return;
        }
        let copies = if self.rng.next() < self.link.duplicate {
            2
        } else {
            1
        };
        for _ in 0..copies {
            if !queue.is_empty() && self.rng.next() < self.link.reorder {
                let at = (self.rng.next() * queue.len() as f64) as usize;
                queue.insert(at.min(queue.len()), d.clone());
            } else {
                queue.push(d.clone());
            }
        }
    }

    pub fn step(&mut self, dt: Duration) {
        self.env.advance(dt);
        let _ = self.sensor.on_tick(&mut self.s_io);
        self.hub.on_tick(&mut self.h_io);
        self.pump();
    }

    pub fn start(&mut self) {
        self.sensor.start(&mut self.s_io);
        self.pump();
    }

    /// Starts and runs until the tunnel is up and the path probe finished.
    pub fn establish(&mut self) {
        self.start();
        for _ in 0..2000 {
            let up = self
                .sensor
                .nodes()
                .first()
                .is_some_and(|n| n.state == TunnelState::Up && n.path.is_some());
            if up {
                return;
            }
            self.step(Duration::from_millis(100));
        }
        panic!("tunnel never came up: {:?}", self.sensor.nodes());
    }

    pub fn capture(&mut self, p: &[u8]) -> rsh_edge::sensor::CaptureOutcome {
        let r = self.sensor.on_capture(p, &mut self.s_io);
        self.pump();
        r
    }

    pub fn hub_send(&mut self, p: &[u8]) -> Result<(), rsh_edge::hub::HubSendError> {
        let r = self.hub.send("edge-1", p, &mut self.h_io);
        self.pump();
        r
    }

    /// Delivered packets, data only (heartbeats and probes are control and never delivered).
    pub fn delivered(&self) -> Vec<Vec<u8>> {
        self.h_io
            .delivered
            .iter()
            .map(|(_, p, _)| p.clone())
            .collect()
    }
}

/// Adds the sensor to a fresh `FarmNode` list (helper for multi-node tests).
pub fn node(name: &str, endpoint: &str, key: &PrivateKey) -> FarmNode {
    FarmNode {
        name: name.to_owned(),
        endpoint: endpoint.parse().expect("addr"),
        public_key: key.public_key(),
        preshared_key_file: None,
    }
}
