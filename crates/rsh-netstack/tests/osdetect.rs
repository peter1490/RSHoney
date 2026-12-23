//! The standard active OS-detection probe sequence against stacks running the illustrative
//! personas: every measured reply field must be the one the persona configures.

mod common;

use std::net::IpAddr;
use std::time::Duration;

use rsh_netstack::osprobe::{self, OsFingerprint, ProbeName, ProbeResult, ProbeTarget};
use rsh_netstack::wire::{icmp, ipv4, tcp, udp};

use common::{DECOY, OPEN_TCP, PROBER};

fn target() -> ProbeTarget {
    ProbeTarget {
        src: PROBER,
        dst: DECOY,
        open_port: OPEN_TCP,
        closed_tcp_port: 1,
        closed_udp_port: 31_337,
        src_port_base: 40_000,
        ttl: 47,
        seq_base: 0x1000_0000,
        ack_base: 0x2000_0000,
        icmp_id: 0x0e0e,
    }
}

fn run(name: &str) -> (Vec<ProbeResult>, OsFingerprint) {
    let mut s = common::stack(name, 7);
    let results = osprobe::run_against(&mut s, &target(), Duration::from_secs(10));
    let fp = osprobe::fingerprint(&results);
    (results, fp)
}

fn check(fp: &OsFingerprint, line: &str, expected: &[(&str, &str)]) {
    for (k, v) in expected {
        assert_eq!(fp.value(line, k), Some(*v), "{line}.{k} in\n{fp}");
    }
}

/// Every reply is well formed: IP checksum, transport checksum, addresses.
fn replies_well_formed(results: &[ProbeResult]) {
    for r in results {
        let Some(rep) = &r.reply else { continue };
        let ip = ipv4::parse(rep).expect("reply parses");
        assert!(ip.checksum_ok(), "{}: IP checksum", r.name);
        assert_eq!(ip.header.src, DECOY);
        assert_eq!(ip.header.dst, PROBER);
        match ip.header.protocol {
            ipv4::proto::TCP => assert!(
                tcp::checksum_ok(IpAddr::V4(DECOY), IpAddr::V4(PROBER), ip.payload),
                "{}: TCP checksum",
                r.name
            ),
            ipv4::proto::ICMP => {
                assert!(icmp::checksum_ok(ip.payload), "{}: ICMP checksum", r.name)
            }
            p => panic!("{}: unexpected protocol {p}", r.name),
        }
    }
}

#[test]
fn alpha_answers_every_probe_as_configured() {
    let p = common::persona("illustrative-alpha");
    let (results, fp) = run("illustrative-alpha");
    replies_well_formed(&results);
    let ttl = format!("{:X}", p.ip.ttl);
    assert_eq!(ttl, "80");

    // ISN counter of 64000 per connection; TS clock 100 Hz; one shared IP ID counter.
    check(
        &fp,
        "SEQ",
        &[
            ("GCD", "FA00"),
            ("ISR", "9A"),
            ("TI", "I"),
            ("CI", "I"),
            ("II", "I"),
            ("SS", "S"),
            ("TS", "7"),
        ],
    );
    check(
        &fp,
        "OPS",
        &[
            ("O1", "M5B4NW8ST11"),
            ("O2", "M5B4NW8ST11"),
            ("O3", "M5B4NW8NNT11"),
            ("O4", "M5B4NW8ST11"),
            ("O5", "M5B4NW8ST11"),
            ("O6", "M5B4ST11"),
        ],
    );
    check(
        &fp,
        "WIN",
        &[
            ("W1", "2000"),
            ("W2", "2000"),
            ("W3", "2000"),
            ("W4", "2000"),
            ("W5", "2000"),
            ("W6", "2000"),
        ],
    );
    check(
        &fp,
        "ECN",
        &[
            ("R", "Y"),
            ("DF", "Y"),
            ("T", &ttl),
            ("W", "2000"),
            ("O", "M5B4NW8NNS"),
            ("CC", "N"),
            ("Q", ""),
        ],
    );
    check(
        &fp,
        "T1",
        &[
            ("R", "Y"),
            ("DF", "Y"),
            ("T", &ttl),
            ("S", "O"),
            ("A", "S+"),
            ("F", "AS"),
            ("RD", "0"),
            ("Q", ""),
        ],
    );
    check(
        &fp,
        "T2",
        &[
            ("R", "Y"),
            ("DF", "Y"),
            ("W", "0"),
            ("S", "Z"),
            ("A", "S"),
            ("F", "AR"),
            ("O", ""),
        ],
    );
    check(
        &fp,
        "T3",
        &[("R", "Y"), ("S", "Z"), ("A", "S+"), ("F", "AR")],
    );
    check(
        &fp,
        "T4",
        &[
            ("R", "Y"),
            ("DF", "Y"),
            ("W", "0"),
            ("S", "A"),
            ("A", "Z"),
            ("F", "R"),
        ],
    );
    check(
        &fp,
        "T5",
        &[
            ("R", "Y"),
            ("T", &ttl),
            ("S", "Z"),
            ("A", "S+"),
            ("F", "AR"),
        ],
    );
    check(&fp, "T6", &[("R", "Y"), ("S", "A"), ("A", "Z"), ("F", "R")]);
    check(
        &fp,
        "T7",
        &[("R", "Y"), ("S", "Z"), ("A", "S+"), ("F", "AR")],
    );
    // Header plus 8 bytes quoted: 20 + 8 + 20 + 8 = 56. Quoted IP checksum zeroed.
    check(
        &fp,
        "U1",
        &[
            ("R", "Y"),
            ("DF", "N"),
            ("T", &ttl),
            ("IPL", "38"),
            ("UN", "0"),
            ("RIPL", "G"),
            ("RID", "G"),
            ("RIPCK", "Z"),
            ("RUCK", "G"),
            ("RUD", "G"),
        ],
    );
    check(
        &fp,
        "IE",
        &[("R", "Y"), ("DFI", "N"), ("T", &ttl), ("CD", "Z")],
    );
}

#[test]
fn beta_answers_every_probe_as_configured() {
    let p = common::persona("illustrative-beta");
    let (results, fp) = run("illustrative-beta");
    replies_well_formed(&results);
    let ttl = format!("{:X}", p.ip.ttl);
    assert_eq!(ttl, "40");

    check(
        &fp,
        "SEQ",
        &[("TI", "Z"), ("CI", "Z"), ("II", "I"), ("TS", "A")],
    );
    assert_eq!(fp.value("SEQ", "SS"), None, "SS only when TI equals II");
    // MSS clamped to the peer's; window 44 × effective MSS.
    check(
        &fp,
        "OPS",
        &[
            ("O1", "M5B4ST11NW7"),
            ("O2", "M578ST11NW7"),
            ("O3", "M280NNT11NW7"),
            ("O4", "M5B4ST11NW7"),
            ("O5", "M218ST11NW7"),
            ("O6", "M109ST11"),
        ],
    );
    check(
        &fp,
        "WIN",
        &[
            ("W1", "FAF0"),
            ("W2", "F0A0"),
            ("W3", "6E00"),
            ("W4", "5C20"),
            ("W5", "5C20"),
            ("W6", "2D8C"),
        ],
    );
    check(
        &fp,
        "ECN",
        &[
            ("R", "Y"),
            ("DF", "Y"),
            ("T", &ttl),
            ("W", "FAF0"),
            ("O", "M5B4NNSNW7"),
            ("CC", "Y"),
            ("Q", ""),
        ],
    );
    check(
        &fp,
        "T1",
        &[
            ("R", "Y"),
            ("DF", "Y"),
            ("T", &ttl),
            ("S", "O"),
            ("A", "S+"),
            ("F", "AS"),
        ],
    );
    check(&fp, "T2", &[("R", "N")]);
    check(&fp, "T3", &[("R", "N")]);
    check(
        &fp,
        "T4",
        &[
            ("R", "Y"),
            ("DF", "Y"),
            ("W", "0"),
            ("S", "A"),
            ("A", "Z"),
            ("F", "R"),
            ("O", ""),
        ],
    );
    check(
        &fp,
        "T5",
        &[("R", "Y"), ("S", "Z"), ("A", "S+"), ("F", "AR")],
    );
    check(&fp, "T6", &[("R", "Y"), ("S", "A"), ("A", "Z"), ("F", "R")]);
    check(
        &fp,
        "T7",
        &[("R", "Y"), ("S", "Z"), ("A", "S+"), ("F", "AR")],
    );
    // Up to 576 bytes quoted: the whole 328-byte datagram fits, 20 + 8 + 328 = 356.
    check(
        &fp,
        "U1",
        &[
            ("R", "Y"),
            ("DF", "N"),
            ("T", &ttl),
            ("IPL", "164"),
            ("UN", "0"),
            ("RIPL", "G"),
            ("RID", "G"),
            ("RIPCK", "G"),
            ("RUCK", "G"),
            ("RUD", "G"),
        ],
    );
    check(
        &fp,
        "IE",
        &[("R", "Y"), ("DFI", "S"), ("T", &ttl), ("CD", "S")],
    );

    // Fields the fingerprint lines do not show: the ICMP error's TOS, the SYN-ACK's TSecr.
    let u1 = results
        .iter()
        .find(|r| r.name == ProbeName::U1)
        .and_then(|r| r.reply.clone());
    let u1 = u1.expect("U1 reply");
    assert_eq!(ipv4::parse(&u1).expect("ip").header.tos, 192);
    let t1 = results
        .iter()
        .find(|r| r.name == ProbeName::Seq(1))
        .and_then(|r| r.reply.clone())
        .expect("T1 reply");
    let ip = ipv4::parse(&t1).expect("ip");
    let seg = tcp::parse(ip.payload).expect("tcp");
    let ts = tcp::parse_options(seg.options)
        .timestamp
        .expect("timestamp");
    assert_eq!(ts.1, 0xffff_ffff, "TSecr echoes the probe's TSval");
}

#[test]
fn the_two_personas_differ_exactly_where_configured() {
    let (_, a) = run("illustrative-alpha");
    let (_, b) = run("illustrative-beta");
    for line in ["SEQ", "OPS", "WIN", "ECN", "T1", "T2", "T3", "U1", "IE"] {
        assert_ne!(a.line(line), b.line(line), "{line} should differ");
    }
    // T5..T7 differ only by TTL.
    for line in ["T5", "T6", "T7"] {
        let strip = |fp: &OsFingerprint| {
            fp.line(line).map(|l| {
                l.fields
                    .iter()
                    .filter(|(k, _)| k != "T")
                    .cloned()
                    .collect::<Vec<_>>()
            })
        };
        assert_eq!(strip(&a), strip(&b), "{line} differs beyond TTL");
    }
}

#[test]
fn identical_seeds_give_identical_fingerprints() {
    let (_, a) = run("illustrative-beta");
    let (_, b) = run("illustrative-beta");
    assert_eq!(a, b);
}

#[test]
fn closed_udp_port_unreachable_is_rate_limited_per_persona() {
    // Beta: burst 6, 1 per second per destination. Alpha: unlimited.
    for (name, expected) in [("illustrative-beta", 6usize), ("illustrative-alpha", 10)] {
        let mut s = common::stack(name, 3);
        let mut replies = 0;
        for i in 0..10u16 {
            let d = udp::build(5000 + i, 9999, b"x", IpAddr::V4(PROBER), IpAddr::V4(DECOY));
            let pkt = ipv4::build(
                &ipv4::Ipv4Out {
                    tos: 0,
                    id: i,
                    df: false,
                    ttl: 50,
                    protocol: ipv4::proto::UDP,
                    src: PROBER,
                    dst: DECOY,
                },
                &d,
            );
            let a = s.handle_packet(Duration::from_millis(1000 + u64::from(i)), &pkt);
            replies += a.transmit.len();
        }
        assert_eq!(replies, expected, "{name}");
        // After two seconds the bucket has refilled by two.
        if name == "illustrative-beta" {
            let d = udp::build(6000, 9999, b"x", IpAddr::V4(PROBER), IpAddr::V4(DECOY));
            let mut n = 0;
            for k in 0..4u16 {
                let pkt = ipv4::build(
                    &ipv4::Ipv4Out {
                        tos: 0,
                        id: 100 + k,
                        df: false,
                        ttl: 50,
                        protocol: ipv4::proto::UDP,
                        src: PROBER,
                        dst: DECOY,
                    },
                    &d,
                );
                n += s
                    .handle_packet(Duration::from_millis(3100), &pkt)
                    .transmit
                    .len();
            }
            assert_eq!(n, 2);
        }
    }
}

/// Parses the `OS:` lines nmap prints into (test name, fields).
fn nmap_fingerprint(text: &str) -> Vec<(String, Vec<(String, String)>)> {
    let joined: String = text.lines().filter_map(|l| l.strip_prefix("OS:")).collect();
    let mut out = Vec::new();
    let mut rest = joined.as_str();
    while let Some(open) = rest.find('(') {
        let name = rest[..open].to_owned();
        let Some(close) = rest[open..].find(')') else {
            break;
        };
        let body = &rest[open + 1..open + close];
        let fields = body
            .split('%')
            .filter_map(|kv| kv.split_once('='))
            .map(|(k, v)| (k.to_owned(), v.to_owned()))
            .collect();
        out.push((name, fields));
        rest = &rest[open + close + 1..];
    }
    out
}

/// The probe kit computes, for the same persona, the values real nmap 7.98 reported when it
/// scanned the stack over a TUN device (fixtures captured with `scripts/nmap-lab.sh`).
#[test]
fn computed_lines_agree_with_a_real_nmap_scan_of_the_same_persona() {
    for (persona, random_isn) in [("illustrative-alpha", false), ("illustrative-beta", true)] {
        let path = format!(
            "{}/tests/fixtures/nmap-7.98-{persona}.txt",
            env!("CARGO_MANIFEST_DIR")
        );
        let text = std::fs::read_to_string(path).expect("capture");
        let nmap = nmap_fingerprint(&text);
        let (_, ours) = run(persona);
        let mut compared = 0;
        for line in &ours.lines {
            // nmap repeats SEQ once per OS-detection try; the first is compared.
            let Some((_, theirs)) = nmap.iter().find(|(n, _)| *n == line.name) else {
                panic!("{persona}: nmap has no {} line", line.name);
            };
            for (k, v) in &line.fields {
                if random_isn && line.name == "SEQ" && matches!(k.as_str(), "SP" | "GCD" | "ISR") {
                    continue;
                }
                // Inputs of the two scans, not measurements: Nmap picked its own closed UDP
                // port, and scanned a private address where the test decoy is a public one.
                if line.name == "SCAN" && matches!(k.as_str(), "CU" | "PV") {
                    continue;
                }
                if let Some((_, tv)) = theirs.iter().find(|(tk, _)| tk == k) {
                    if k == "ISR" {
                        // Derived from real send times: allow scheduling jitter.
                        let a = i64::from_str_radix(v, 16).expect("hex");
                        let b = i64::from_str_radix(tv, 16).expect("hex");
                        assert!((a - b).abs() <= 2, "{persona}: ISR {v} vs {tv}");
                    } else {
                        assert_eq!(v, tv, "{persona}: {}.{k}", line.name);
                    }
                    compared += 1;
                }
            }
        }
        assert!(compared >= 80, "{persona}: only {compared} fields compared");
    }
}
