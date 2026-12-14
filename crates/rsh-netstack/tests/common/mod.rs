//! Helpers shared by the integration tests.
#![allow(dead_code)]

use std::net::{IpAddr, Ipv4Addr};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use rsh_base::{Env, TestEnv};
use rsh_netstack::surface::{PortSet, PortTable};
use rsh_netstack::{HostConfig, NetPersona, Stack, StackConfig, StackLimits, Surface};

/// Decoy address used by single-stack tests.
pub const DECOY: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 20);
/// Prober address.
pub const PROBER: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 9);
/// Open TCP port of the test surface.
pub const OPEN_TCP: u16 = 80;
/// Open UDP port of the test surface.
pub const OPEN_UDP: u16 = 53;
/// Filtered TCP port of the test surface.
pub const FILTERED_TCP: u16 = 445;

/// Loads `tests/fixtures/<name>.yaml` and validates it.
pub fn persona(name: &str) -> NetPersona {
    let path: PathBuf = [
        env!("CARGO_MANIFEST_DIR"),
        "tests",
        "fixtures",
        &format!("{name}.yaml"),
    ]
    .iter()
    .collect();
    let text = std::fs::read_to_string(&path).expect("fixture readable");
    assert!(
        text.starts_with("# UNVERIFIED — not captured from a reference system"),
        "illustrative fixtures must carry the UNVERIFIED header"
    );
    // Enums are written as single-key maps, as the profile loader reads them.
    let p: NetPersona = serde_yaml_ng::with::singleton_map_recursive::deserialize(
        serde_yaml_ng::Deserializer::from_str(&text),
    )
    .expect("fixture parses");
    p.validate().expect("fixture valid");
    p
}

/// Surface used by single-stack tests: TCP 80 open, 445 filtered, UDP 53 open, rest closed.
pub fn surface() -> Surface {
    Surface {
        tcp: PortTable {
            open: PortSet::of(&[OPEN_TCP]),
            filtered: PortSet::of(&[FILTERED_TCP]),
            ..PortTable::default()
        },
        udp: PortTable {
            open: PortSet::of(&[OPEN_UDP]),
            ..PortTable::default()
        },
        ..Surface::default()
    }
}

/// A deterministic environment.
pub fn env(seed: u64) -> Arc<TestEnv> {
    Arc::new(TestEnv::new(1_700_000_000, seed))
}

/// A stack serving `persona` on `addr` with `surface`.
pub fn stack_with(
    persona: NetPersona,
    addr: Ipv4Addr,
    surface: Surface,
    limits: StackLimits,
    seed: u64,
) -> Stack {
    let env: Arc<dyn Env> = env(seed);
    Stack::new(
        StackConfig {
            hosts: vec![HostConfig {
                address: IpAddr::V4(addr),
                persona: Arc::new(persona),
                surface,
                uptime_at_origin: Duration::from_secs(3 * 86_400 + 1234),
            }],
            limits,
        },
        env,
    )
    .expect("stack")
}

/// The single-stack default: fixture `name` on [`DECOY`] with [`surface`].
pub fn stack(name: &str, seed: u64) -> Stack {
    stack_with(
        persona(name),
        DECOY,
        surface(),
        StackLimits::default(),
        seed,
    )
}

/// A TCP segment in an IPv4 packet from `src` to `dst`.
#[allow(clippy::too_many_arguments)]
pub fn tcp_packet(
    src: (Ipv4Addr, u16),
    dst: (Ipv4Addr, u16),
    seq: u32,
    ack: u32,
    flags: u8,
    window: u16,
    options: &[u8],
    payload: &[u8],
    ttl: u8,
) -> Vec<u8> {
    use rsh_netstack::wire::{ipv4, tcp};
    let seg = tcp::build(
        &tcp::TcpOut {
            src_port: src.1,
            dst_port: dst.1,
            seq,
            ack,
            x2: 0,
            flags: tcp::TcpFlags(flags),
            window,
            urgent: 0,
            options,
            payload,
        },
        IpAddr::V4(src.0),
        IpAddr::V4(dst.0),
    );
    ipv4::build(
        &ipv4::Ipv4Out {
            tos: 0,
            id: 0x1234,
            df: true,
            ttl,
            protocol: ipv4::proto::TCP,
            src: src.0,
            dst: dst.0,
        },
        &seg,
    )
}

/// A SYN from the prober to the decoy with a typical option set.
pub fn syn(src_port: u16, dst_port: u16, seq: u32) -> Vec<u8> {
    syn_from(PROBER, src_port, dst_port, seq)
}

/// A SYN from `src` to the decoy.
pub fn syn_from(src: Ipv4Addr, src_port: u16, dst_port: u16, seq: u32) -> Vec<u8> {
    // MSS 1460, SACK permitted, timestamps, NOP, window scale 7.
    let opts = [
        2, 4, 0x05, 0xb4, 4, 2, 8, 10, 0, 0, 0, 9, 0, 0, 0, 0, 1, 3, 3, 7,
    ];
    tcp_packet(
        (src, src_port),
        (DECOY, dst_port),
        seq,
        0,
        rsh_netstack::wire::tcp::TcpFlags::SYN,
        64_240,
        &opts,
        &[],
        64,
    )
}

/// Parses an emitted IPv4/TCP packet into (IP header, TCP header, options bytes).
pub fn parse_tcp(
    pkt: &[u8],
) -> (
    rsh_netstack::wire::ipv4::Ipv4Header,
    rsh_netstack::wire::tcp::TcpHeader,
    Vec<u8>,
) {
    use rsh_netstack::wire::{ipv4, tcp};
    let ip = ipv4::parse(pkt).expect("ip");
    let seg = tcp::parse(ip.payload).expect("tcp");
    (ip.header, seg.header, seg.options.to_vec())
}
