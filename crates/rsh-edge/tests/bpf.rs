//! The capture filter, run by a small classic-BPF interpreter against crafted frames. The
//! interpreter follows the kernel for the instructions the program uses: big-endian loads, a
//! load past the end of the packet drops it, and the ancillary loads of `SKF_AD_OFF`.
//! `tests/netns.sh` runs the same programs on a real kernel.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use ipnet::IpNet;
use proptest::prelude::*;
use rsh_edge::bpf::{Insn, MAX_INSNS, capture_filter, guard_filter};
use rsh_edge::packet::classify;

const HOST: u8 = 0;
const BROADCAST: u8 = 1;
const MULTICAST: u8 = 2;
const OTHERHOST: u8 = 3;
const OUTGOING: u8 = 4;

const IP: u16 = 0x0800;
const ARP: u16 = 0x0806;
const IPV6: u16 = 0x86dd;

#[derive(Clone, Copy)]
struct Meta {
    protocol: u16,
    pkttype: u8,
    vlan: Option<u16>,
}

fn meta(protocol: u16) -> Meta {
    Meta {
        protocol,
        pkttype: HOST,
        vlan: None,
    }
}

/// Runs `prog`; the kernel keeps the packet when the result is not zero.
fn run(prog: &[Insn], m: Meta, pkt: &[u8]) -> u32 {
    let mut a: u32 = 0;
    let mut pc = 0usize;
    for _ in 0..=prog.len() {
        let i = prog[pc];
        pc += 1;
        let load = |k: u32, width: usize| -> Option<u32> {
            if k >= 0xffff_f000 {
                return Some(match k - 0xffff_f000 {
                    0 => u32::from(m.protocol),
                    4 => u32::from(m.pkttype),
                    44 => u32::from(m.vlan.unwrap_or(0)),
                    48 => u32::from(m.vlan.is_some()),
                    other => panic!("unknown ancillary load {other}"),
                });
            }
            let at = k as usize;
            let bytes = pkt.get(at..at.checked_add(width)?)?;
            Some(bytes.iter().fold(0u32, |v, b| (v << 8) | u32::from(*b)))
        };
        let cond = |taken: bool| usize::from(if taken { i.jt } else { i.jf });
        match i.code {
            0x20 => match load(i.k, 4) {
                Some(v) => a = v,
                None => return 0,
            },
            0x30 => match load(i.k, 1) {
                Some(v) => a = v,
                None => return 0,
            },
            0x80 => a = u32::try_from(pkt.len()).unwrap(),
            0x54 => a &= i.k,
            0x05 => pc += i.k as usize,
            0x15 => pc += cond(a == i.k),
            0x25 => pc += cond(a > i.k),
            0x35 => pc += cond(a >= i.k),
            0x06 => return i.k,
            other => panic!("unknown opcode {other:#x}"),
        }
    }
    panic!("the program does not end");
}

fn keeps(prog: &[Insn], m: Meta, pkt: &[u8]) -> bool {
    run(prog, m, pkt) != 0
}

/// What the kernel's verifier demands of a classic program.
fn assert_loadable(prog: &[Insn]) {
    assert!(!prog.is_empty() && prog.len() <= MAX_INSNS);
    assert_eq!(prog.last().unwrap().code, 0x06, "ends in a return");
    for (pc, i) in prog.iter().enumerate() {
        match i.code {
            0x05 => assert!(pc + 1 + (i.k as usize) < prog.len(), "ja at {pc}"),
            0x15 | 0x25 | 0x35 => {
                assert!(pc + 1 + usize::from(i.jt) < prog.len(), "jt at {pc}");
                assert!(pc + 1 + usize::from(i.jf) < prog.len(), "jf at {pc}");
            }
            _ => {}
        }
    }
}

fn v4(dst: [u8; 4]) -> Vec<u8> {
    let mut p = vec![0u8; 28];
    p[0] = 0x45;
    p[3] = 28;
    p[8] = 64;
    p[9] = 17;
    p[12..16].copy_from_slice(&[203, 0, 113, 9]);
    p[16..20].copy_from_slice(&dst);
    p
}

fn v6(dst: &str, next: u8, payload: &[u8]) -> Vec<u8> {
    let dst: Ipv6Addr = dst.parse().unwrap();
    let mut p = vec![0u8; 40];
    p[0] = 0x60;
    p[4..6].copy_from_slice(&u16::try_from(payload.len()).unwrap().to_be_bytes());
    p[6] = next;
    p[7] = 64;
    p[8..24].copy_from_slice(&"2001:db8:ffff::9".parse::<Ipv6Addr>().unwrap().octets());
    p[24..40].copy_from_slice(&dst.octets());
    p.extend_from_slice(payload);
    p
}

fn nets(list: &[&str]) -> Vec<IpNet> {
    list.iter().map(|n| n.parse().unwrap()).collect()
}

fn filter(list: &[&str]) -> Vec<Insn> {
    let p = capture_filter(&nets(list)).unwrap();
    assert_loadable(&p);
    p
}

#[test]
fn ipv4_destinations_are_matched_by_address_and_prefix() {
    let f = filter(&["198.51.100.20/32", "192.0.2.64/26", "2001:db8::20/128"]);
    for dst in [[198, 51, 100, 20], [192, 0, 2, 64], [192, 0, 2, 127]] {
        assert!(keeps(&f, meta(IP), &v4(dst)), "{dst:?}");
    }
    for dst in [
        [198, 51, 100, 21],
        [198, 51, 100, 19],
        [192, 0, 2, 63],
        [192, 0, 2, 128],
        [10, 0, 0, 1],
    ] {
        assert!(!keeps(&f, meta(IP), &v4(dst)), "{dst:?}");
    }
    // The source address does not count.
    let mut from_decoy = v4([10, 0, 0, 1]);
    from_decoy[12..16].copy_from_slice(&[198, 51, 100, 20]);
    assert!(!keeps(&f, meta(IP), &from_decoy));
}

#[test]
fn ipv6_destinations_are_matched_by_address_and_prefix_of_any_length() {
    let f = filter(&[
        "2001:db8::20/128",
        "2001:db8:1::/48",
        "2001:db8:2:8000::/49",
        "2001:db8:3:0:fc00::/70",
    ]);
    for dst in [
        "2001:db8::20",
        "2001:db8:1::1",
        "2001:db8:1:ffff::1",
        "2001:db8:2:8000::1",
        "2001:db8:2:ffff::1",
        "2001:db8:3:0:fc00::1",
        "2001:db8:3:0:ffff::1",
    ] {
        assert!(keeps(&f, meta(IPV6), &v6(dst, 17, &[0; 8])), "{dst}");
    }
    for dst in [
        "2001:db8::21",
        "2001:db8::1:0:20",
        "2001:db8:4::1",
        "2001:db8:2:7fff::1",
        "2001:db8:3:0:f800::1",
        "2001:db8:3:1:fc00::1",
    ] {
        assert!(!keeps(&f, meta(IPV6), &v6(dst, 17, &[0; 8])), "{dst}");
    }
}

#[test]
fn zero_length_prefixes_keep_their_family_only() {
    let f4 = filter(&["0.0.0.0/0"]);
    assert!(keeps(&f4, meta(IP), &v4([1, 2, 3, 4])));
    assert!(!keeps(&f4, meta(IPV6), &v6("2001:db8::1", 17, &[0; 8])));
    let f6 = filter(&["::/0"]);
    assert!(keeps(&f6, meta(IPV6), &v6("2001:db8::1", 17, &[0; 8])));
    assert!(!keeps(&f6, meta(IP), &v4([1, 2, 3, 4])));
}

#[test]
fn arp_and_neighbour_discovery_pass_whatever_their_destination() {
    let f = filter(&["198.51.100.20/32"]);
    assert!(keeps(&f, meta(ARP), &[0; 28]));
    for kind in 133..=137u8 {
        let p = v6("ff02::1:ff00:20", 58, &[kind, 0, 0, 0, 0, 0, 0, 0]);
        assert!(keeps(&f, meta(IPV6), &p), "type {kind}");
    }
    for kind in [1u8, 128, 129, 132, 138, 255] {
        let p = v6("ff02::1", 58, &[kind, 0, 0, 0, 0, 0, 0, 0]);
        assert!(!keeps(&f, meta(IPV6), &p), "type {kind}");
    }
    // The same first byte after another protocol is not neighbour discovery.
    let udp = v6("ff02::1", 17, &[135, 0, 0, 0, 0, 0, 0, 0]);
    assert!(!keeps(&f, meta(IPV6), &udp));
}

#[test]
fn an_icmpv6_packet_without_a_type_byte_still_reaches_a_decoy() {
    // Next header 58 and no payload: user space forwards it (the raw bytes are evidence), so
    // the filter must not let the load of the missing type byte drop it.
    let f = filter(&["2001:db8::20/128"]);
    let p = v6("2001:db8::20", 58, &[]);
    assert!(classify(&p).is_ok());
    assert!(keeps(&f, meta(IPV6), &p));
    assert!(!keeps(&f, meta(IPV6), &v6("2001:db8::21", 58, &[])));
}

#[test]
fn packets_too_short_for_their_destination_are_dropped() {
    let f = filter(&["198.51.100.20/32", "2001:db8::20/128"]);
    let p4 = v4([198, 51, 100, 20]);
    for len in 0..20 {
        assert!(!keeps(&f, meta(IP), &p4[..len]), "{len}");
    }
    assert!(keeps(&f, meta(IP), &p4[..20]));
    let p6 = v6("2001:db8::20", 17, &[0; 4]);
    for len in 0..40 {
        assert!(!keeps(&f, meta(IPV6), &p6[..len]), "{len}");
    }
    assert!(keeps(&f, meta(IPV6), &p6[..40]));
}

#[test]
fn other_protocols_and_foreign_or_own_frames_are_dropped() {
    let f = filter(&["198.51.100.20/32"]);
    let p = v4([198, 51, 100, 20]);
    for protocol in [0x0000, 0x8035, 0x8100, 0x88a8, 0x88cc, 0x888e, 0x9000] {
        assert!(!keeps(&f, meta(protocol), &p), "{protocol:#x}");
    }
    for pkttype in [HOST, BROADCAST, MULTICAST] {
        assert!(
            keeps(
                &f,
                Meta {
                    pkttype,
                    ..meta(IP)
                },
                &p
            ),
            "{pkttype}"
        );
    }
    for pkttype in [OTHERHOST, OUTGOING] {
        for prog in [&f, &guard_filter()] {
            assert!(
                !keeps(
                    prog,
                    Meta {
                        pkttype,
                        ..meta(IP)
                    },
                    &p
                ),
                "{pkttype}"
            );
            assert!(
                !keeps(
                    prog,
                    Meta {
                        pkttype,
                        ..meta(ARP)
                    },
                    &p
                ),
                "{pkttype}"
            );
        }
    }
}

#[test]
fn frames_tagged_for_a_vlan_are_dropped_and_priority_tags_pass() {
    // The kernel strips the tag, so the frame looks untagged apart from the ancillary data.
    let f = filter(&["198.51.100.20/32", "2001:db8::20/128"]);
    let cases = [
        (IP, v4([198, 51, 100, 20])),
        (IPV6, v6("2001:db8::20", 17, &[0; 8])),
        (ARP, vec![0; 28]),
    ];
    for prog in [&f, &guard_filter()] {
        assert_loadable(prog);
        for (protocol, p) in &cases {
            // Every bit of the identifier on its own, among others: a mask a bit short would
            // pass a VLAN.
            for tci in (0..12)
                .map(|bit| 1u16 << bit)
                .chain([1u16, 100, 4094, 0x2001, 0xf064, 0xe800])
            {
                let m = Meta {
                    vlan: Some(tci),
                    ..meta(*protocol)
                };
                assert!(!keeps(prog, m, p), "tag {tci:#x}");
            }
            // Identifier 0 (priority only, or drop-eligible) is the interface's own network.
            for tci in [0u16, 0xe000, 0x1000] {
                let m = Meta {
                    vlan: Some(tci),
                    ..meta(*protocol)
                };
                assert!(keeps(prog, m, p), "tag {tci:#x}");
            }
        }
    }
}

#[test]
fn the_guard_alone_keeps_every_untagged_frame_addressed_to_the_interface() {
    let g = guard_filter();
    assert_loadable(&g);
    for protocol in [IP, ARP, IPV6, 0x88cc] {
        assert!(keeps(&g, meta(protocol), &[]));
        assert!(keeps(&g, meta(protocol), &v4([10, 0, 0, 1])));
    }
}

#[test]
fn a_decoy_set_too_large_for_the_kernel_is_reported_and_large_ones_stay_loadable() {
    let many: Vec<IpNet> = (0..600u32)
        .map(|i| {
            IpNet::from(IpAddr::from(Ipv6Addr::from(
                0x2001_0db8u128 << 96 | u128::from(i),
            )))
        })
        .collect();
    assert!(capture_filter(&many).is_err());
    let many: Vec<IpNet> = (0..1024u32)
        .map(|i| IpNet::from(IpAddr::from(Ipv4Addr::from(0x0a00_0000 + i))))
        .collect();
    let f = capture_filter(&many).unwrap();
    assert_loadable(&f);
    assert!(keeps(&f, meta(IP), &v4([10, 0, 3, 255])));
    assert!(!keeps(&f, meta(IP), &v4([10, 0, 4, 0])));
}

fn decoy() -> impl Strategy<Value = IpNet> {
    prop_oneof![
        (any::<[u8; 2]>(), 0..=32u8)
            .prop_map(|([c, d], len)| { IpNet::new(IpAddr::from([198, 51, c, d]), len).unwrap() }),
        (any::<[u16; 2]>(), 0..=128u8).prop_map(|([g, h], len)| {
            let a = Ipv6Addr::new(0x2001, 0xdb8, g, 0, 0, 0, 0, h);
            IpNet::new(IpAddr::V6(a), len).unwrap()
        }),
    ]
}

/// A packet that often hits (or nearly hits) a decoy: its destination is a decoy's address
/// with a few bits flipped, and it is cut at an arbitrary length.
fn aimed(decoys: Vec<IpNet>) -> impl Strategy<Value = (Vec<IpNet>, Vec<u8>)> {
    let n = decoys.len();
    (
        0..n,
        proptest::option::of(0..128u32),
        prop_oneof![Just(17u8), Just(58u8), Just(0u8), any::<u8>()],
        proptest::collection::vec(any::<u8>(), 0..48),
        proptest::option::of(0..80usize),
    )
        .prop_map(move |(i, flip, next, payload, cut)| {
            let mut p = match decoys[i].addr() {
                IpAddr::V4(a) => {
                    let mut o = a.octets();
                    if let Some(f) = flip {
                        o[(f as usize / 8) % 4] ^= 1 << (f % 8);
                    }
                    let mut p = v4(o);
                    p.extend_from_slice(&payload);
                    p
                }
                IpAddr::V6(a) => {
                    let mut o = a.octets();
                    if let Some(f) = flip {
                        o[f as usize / 8] ^= 1 << (f % 8);
                    }
                    v6(&Ipv6Addr::from(o).to_string(), next, &payload)
                }
            };
            if let Some(cut) = cut {
                p.truncate(cut);
            }
            (decoys.clone(), p)
        })
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 3000, failure_persistence: None, ..ProptestConfig::default() })]

    /// The filter never drops a packet user space would forward, and keeps nothing else but
    /// neighbour discovery and packets too short to be read.
    #[test]
    fn the_filter_agrees_with_user_space(
        (decoys, p) in proptest::collection::vec(decoy(), 1..6).prop_flat_map(aimed)
    ) {
        let f = capture_filter(&decoys).unwrap();
        assert_loadable(&f);
        let protocol = match p.first().map(|b| b >> 4) {
            Some(6) => IPV6,
            _ => IP,
        };
        let kept = keeps(&f, meta(protocol), &p);
        match classify(&p) {
            Ok(info) if decoys.iter().any(|d| d.contains(&info.dst)) => {
                prop_assert!(kept, "dropped a packet for a decoy");
            }
            Ok(info) => {
                let nd = protocol == IPV6
                    && p.get(6) == Some(&58)
                    && p.get(40).is_some_and(|t| (133..=137).contains(t));
                prop_assert!(!kept || nd, "kept a packet for {}", info.dst);
            }
            Err(_) => {}
        }
    }

    #[test]
    fn no_frame_makes_the_program_misbehave(
        decoys in proptest::collection::vec(decoy(), 0..6),
        protocol in prop_oneof![Just(IP), Just(IPV6), Just(ARP), any::<u16>()],
        pkttype in 0..8u8,
        vlan in proptest::option::of(any::<u16>()),
        p in proptest::collection::vec(any::<u8>(), 0..96),
    ) {
        let f = capture_filter(&decoys).unwrap();
        assert_loadable(&f);
        let m = Meta { protocol, pkttype, vlan };
        let r = run(&f, m, &p);
        prop_assert!(r == 0 || r == u32::MAX);
        if vlan.is_some_and(|t| t & 0x0fff != 0) || pkttype == OTHERHOST || pkttype == OUTGOING {
            prop_assert_eq!(r, 0);
        }
    }
}
