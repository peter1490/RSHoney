//! Test helpers: read PCAPNG back with an independent parser (`pcap-parser`), decode IP/TCP/UDP
//! with another (`etherparse`), check checksums and TCP sequence continuity, reassemble streams.
#![allow(dead_code)]

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;

use etherparse::{Ipv4Header, Ipv6Header, TcpHeader, UdpHeader};
use pcap_parser::pcapng::{Block, parse_block_le};
use rsh_base::{Env, TestEnv};
use rsh_recorder::{
    ArtifactKind, ManifestSigner, MemoryObserver, MemorySink, Recorder, RecorderConfig,
    SessionManifest,
};

pub fn recorder_with(
    config: RecorderConfig,
) -> (Recorder, MemorySink, MemoryObserver, Arc<TestEnv>) {
    let sink = MemorySink::new();
    let obs = MemoryObserver::new(10_000);
    let env = Arc::new(TestEnv::default());
    let signer = ManifestSigner::from_seed([7u8; 32], "test-key");
    let rec = Recorder::new(
        config,
        Arc::new(sink.clone()),
        Arc::new(obs.clone()),
        env.clone() as Arc<dyn Env>,
        signer,
    );
    (rec, sink, obs, env)
}

pub fn recorder() -> (Recorder, MemorySink, MemoryObserver, Arc<TestEnv>) {
    recorder_with(RecorderConfig::default())
}

#[derive(Debug, Clone)]
pub struct Packet {
    pub iface: u32,
    pub ts_ns: u64,
    pub data: Vec<u8>,
    pub origlen: u32,
    pub comment: Option<String>,
    pub flags: Option<u32>,
}

#[derive(Debug, Default)]
pub struct Capture {
    pub blocks: Vec<&'static str>,
    pub user_appl: Option<String>,
    pub interfaces: Vec<(u16, Option<String>, u8)>,
    pub secrets: Vec<(u32, Vec<u8>)>,
    pub packets: Vec<Packet>,
}

/// Parses a whole little-endian PCAPNG file, asserting its block structure.
pub fn parse_pcapng(bytes: &[u8]) -> Capture {
    assert_eq!(bytes.len() % 4, 0, "file length not 32-bit aligned");
    let mut cap = Capture::default();
    let mut rem = bytes;
    while !rem.is_empty() {
        let (next, block) = parse_block_le(rem).unwrap_or_else(|e| panic!("bad block: {e:?}"));
        assert!(next.len() < rem.len());
        match block {
            Block::SectionHeader(shb) => {
                assert_eq!(shb.major_version, 1);
                assert_eq!(shb.minor_version, 0);
                assert!(!shb.big_endian());
                cap.user_appl = shb.shb_userappl().and_then(Result::ok).map(str::to_owned);
                cap.blocks.push("SHB");
            }
            Block::InterfaceDescription(idb) => {
                assert!(cap.blocks.first() == Some(&"SHB"));
                let name = idb.if_name().and_then(Result::ok).map(str::to_owned);
                cap.interfaces
                    .push((idb.linktype.0 as u16, name, idb.if_tsresol));
                cap.blocks.push("IDB");
            }
            Block::DecryptionSecrets(dsb) => {
                let len = dsb.secrets_len as usize;
                cap.secrets
                    .push((dsb.secrets_type.0, dsb.data[..len].to_vec()));
                cap.blocks.push("DSB");
            }
            Block::EnhancedPacket(epb) => {
                assert!(
                    (epb.if_id as usize) < cap.interfaces.len(),
                    "EPB before its IDB"
                );
                let caplen = epb.caplen as usize;
                let mut comment = None;
                let mut flags = None;
                for o in &epb.options {
                    match o.code.0 {
                        1 => {
                            comment = o
                                .as_bytes()
                                .ok()
                                .map(|b| String::from_utf8_lossy(b).into_owned())
                        }
                        2 => {
                            let b = o.as_bytes().unwrap_or(&[]);
                            if b.len() == 4 {
                                flags = Some(u32::from_le_bytes([b[0], b[1], b[2], b[3]]));
                            }
                        }
                        _ => {}
                    }
                }
                cap.packets.push(Packet {
                    iface: epb.if_id,
                    ts_ns: (u64::from(epb.ts_high) << 32) | u64::from(epb.ts_low),
                    data: epb.data[..caplen].to_vec(),
                    origlen: epb.origlen,
                    comment,
                    flags,
                });
                cap.blocks.push("EPB");
            }
            other => panic!("unexpected block {other:?}"),
        }
        rem = next;
    }
    cap
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Transport {
    Tcp {
        seq: u32,
        ack: u32,
        syn: bool,
        ackf: bool,
        fin: bool,
        rst: bool,
        psh: bool,
        window: u16,
        mss: Option<u16>,
    },
    Udp,
}

#[derive(Debug, Clone)]
pub struct Decoded {
    pub src: SocketAddr,
    pub dst: SocketAddr,
    pub transport: Transport,
    pub payload: Vec<u8>,
}

/// Decodes a raw IP packet with etherparse and asserts every checksum and length.
pub fn decode(data: &[u8]) -> Decoded {
    let version = data[0] >> 4;
    let (src_ip, dst_ip, proto, rest, v4, v6): (IpAddr, IpAddr, u8, &[u8], _, _) = match version {
        4 => {
            let (h, rest) = Ipv4Header::from_slice(data).unwrap_or_else(|e| panic!("{e:?}"));
            assert_eq!(
                h.header_checksum,
                h.calc_header_checksum(),
                "IPv4 header checksum"
            );
            assert_eq!(h.total_len as usize, data.len(), "IPv4 total length");
            assert!(h.dont_fragment);
            (
                IpAddr::V4(Ipv4Addr::from(h.source)),
                IpAddr::V4(Ipv4Addr::from(h.destination)),
                h.protocol.0,
                rest,
                Some((h.source, h.destination)),
                None,
            )
        }
        6 => {
            let (h, rest) = Ipv6Header::from_slice(data).unwrap_or_else(|e| panic!("{e:?}"));
            assert_eq!(h.payload_length as usize, rest.len(), "IPv6 payload length");
            (
                IpAddr::V6(Ipv6Addr::from(h.source)),
                IpAddr::V6(Ipv6Addr::from(h.destination)),
                h.next_header.0,
                rest,
                None,
                Some((h.source, h.destination)),
            )
        }
        v => panic!("IP version {v}"),
    };
    match proto {
        6 => {
            let (t, payload) = TcpHeader::from_slice(rest).unwrap_or_else(|e| panic!("{e:?}"));
            let want = match (v4, v6) {
                (Some((s, d)), _) => t.calc_checksum_ipv4_raw(s, d, payload),
                (_, Some((s, d))) => t.calc_checksum_ipv6_raw(s, d, payload),
                _ => unreachable!(),
            }
            .unwrap_or_else(|e| panic!("{e:?}"));
            assert_eq!(t.checksum, want, "TCP checksum");
            let mss = t.options.elements_iter().find_map(|o| match o {
                Ok(etherparse::TcpOptionElement::MaximumSegmentSize(m)) => Some(m),
                _ => None,
            });
            Decoded {
                src: SocketAddr::new(src_ip, t.source_port),
                dst: SocketAddr::new(dst_ip, t.destination_port),
                transport: Transport::Tcp {
                    seq: t.sequence_number,
                    ack: t.acknowledgment_number,
                    syn: t.syn,
                    ackf: t.ack,
                    fin: t.fin,
                    rst: t.rst,
                    psh: t.psh,
                    window: t.window_size,
                    mss,
                },
                payload: payload.to_vec(),
            }
        }
        17 => {
            let (u, payload) = UdpHeader::from_slice(rest).unwrap_or_else(|e| panic!("{e:?}"));
            assert_eq!(u.length as usize, rest.len(), "UDP length");
            let want = match (v4, v6) {
                (Some((s, d)), _) => u.calc_checksum_ipv4_raw(s, d, payload),
                (_, Some((s, d))) => u.calc_checksum_ipv6_raw(s, d, payload),
                _ => unreachable!(),
            }
            .unwrap_or_else(|e| panic!("{e:?}"));
            assert_eq!(u.checksum, want, "UDP checksum");
            Decoded {
                src: SocketAddr::new(src_ip, u.source_port),
                dst: SocketAddr::new(dst_ip, u.destination_port),
                transport: Transport::Udp,
                payload: payload.to_vec(),
            }
        }
        p => panic!("protocol {p}"),
    }
}

/// One TCP conversation, reassembled from a capture with strict checks.
#[derive(Debug, Default)]
pub struct TcpConv {
    pub client: Option<SocketAddr>,
    pub server: Option<SocketAddr>,
    pub c2s: Vec<u8>,
    pub s2c: Vec<u8>,
    /// (from client?, expected seq, found seq) for every data/FIN/RST not where expected.
    pub holes: Vec<(bool, u32, u32)>,
    pub fin_from_client: bool,
    pub fin_from_server: bool,
    pub rst_from_client: bool,
    pub rst_from_server: bool,
    pub max_segment: usize,
    pub packets: usize,
}

/// Groups TCP packets by conversation (keyed by the SYN's client endpoint) and checks the
/// handshake, sequence continuity and acknowledgements.
pub fn tcp_conversations(cap: &Capture) -> BTreeMap<(SocketAddr, SocketAddr), TcpConv> {
    let mut convs: BTreeMap<(SocketAddr, SocketAddr), TcpConv> = BTreeMap::new();
    // next expected sequence number per (conversation, from_client)
    let mut next: BTreeMap<((SocketAddr, SocketAddr), bool), u32> = BTreeMap::new();
    let mut last_ts = 0u64;
    for p in &cap.packets {
        assert!(p.ts_ns >= last_ts, "timestamps go backwards");
        last_ts = p.ts_ns;
        let d = decode(&p.data);
        let Transport::Tcp {
            seq,
            ack,
            syn,
            ackf,
            fin,
            rst,
            ..
        } = d.transport
        else {
            continue;
        };
        let key_c = (d.src, d.dst);
        let key_s = (d.dst, d.src);
        let (key, from_client) = if syn && !ackf {
            convs.entry(key_c).or_default();
            (key_c, true)
        } else if convs.contains_key(&key_c) {
            (key_c, true)
        } else if convs.contains_key(&key_s) {
            (key_s, false)
        } else {
            panic!("TCP packet outside any conversation: {d:?}");
        };
        let conv = convs.get_mut(&key).unwrap_or_else(|| unreachable!());
        conv.packets += 1;
        conv.client = Some(key.0);
        conv.server = Some(key.1);
        if syn {
            assert!(d.payload.is_empty());
            if from_client {
                assert!(!ackf);
            } else {
                let cn = next.get(&(key, true)).copied().unwrap_or_default();
                assert!(ackf);
                assert_eq!(ack, cn, "SYN-ACK must acknowledge the SYN");
            }
            next.insert((key, from_client), seq.wrapping_add(1));
            continue;
        }
        let expect = *next
            .get(&(key, from_client))
            .unwrap_or_else(|| panic!("segment before SYN"));
        if (!d.payload.is_empty() || fin || rst) && seq != expect {
            conv.holes.push((from_client, expect, seq));
        }
        if ackf {
            let other = next.get(&(key, !from_client)).copied().unwrap_or_default();
            assert_eq!(ack, other, "ACK must cover everything the other side sent");
        }
        conv.max_segment = conv.max_segment.max(d.payload.len());
        let stream = if from_client {
            &mut conv.c2s
        } else {
            &mut conv.s2c
        };
        stream.extend_from_slice(&d.payload);
        let mut adv = seq.wrapping_add(d.payload.len() as u32);
        if fin {
            adv = adv.wrapping_add(1);
            if from_client {
                conv.fin_from_client = true;
            } else {
                conv.fin_from_server = true;
            }
        }
        if rst {
            if from_client {
                conv.rst_from_client = true;
            } else {
                conv.rst_from_server = true;
            }
        }
        next.insert((key, from_client), adv);
    }
    convs
}

/// The capture artifact of `name` from a finished manifest.
pub fn artifact_bytes(sink: &MemorySink, m: &SessionManifest, name: &str) -> Option<Vec<u8>> {
    let a = m.artifacts.iter().find(|a| a.name == name)?;
    sink.get(&a.sha256).map(|b| b.to_vec())
}

pub fn capture_packets(m: &SessionManifest, name: &str) -> Option<u64> {
    m.artifacts
        .iter()
        .find(|a| a.name == name)
        .and_then(|a| match &a.kind {
            ArtifactKind::PacketCapture { packets, .. } => Some(*packets),
            _ => None,
        })
}
