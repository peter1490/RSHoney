//! Conversations at the edges of what a system takes: broken and authentication options of
//! TCP, UDP length fields that disagree with the datagram, the feedback of ECN, protocol
//! numbers, IPv6 header rules, ICMP errors about a half-open connection, IPv4 options, and a
//! window closed on data in flight.

use std::time::Duration;

use rsh_netstack::wire::{checksum, tcp, udp};

use super::peer::{Client, Ip, Peer, SEC, ms, options};
use super::scenarios::{CLOSED, CLOSED_UDP, ECHO, Group, LINUX, List, OPEN};

/// The bytes a string of hexadecimal digits spells (blanks ignored).
fn hex(s: &str) -> Vec<u8> {
    let digits: Vec<u8> = s
        .chars()
        .filter_map(|c| c.to_digit(16))
        .map(|d| d as u8)
        .collect();
    digits.chunks_exact(2).map(|p| p[0] << 4 | p[1]).collect()
}

/// One SYN with these option bytes; a half-open connection it leaves is reset.
fn syn_with(p: &mut Peer, o: &[u8], port: u16) {
    p.tcp(
        Ip::default(),
        33100,
        port,
        "S",
        0x2000_0000,
        0,
        64240,
        o,
        &[],
    );
    if let Some(r) = p.recv_tcp(33100, port, ms(600))
        && r.flags.0 & 0x12 == 0x12
    {
        p.tcp(Ip::default(), 33100, port, "R", 0x2000_0001, 0, 0, &[], &[]);
    }
    p.listen(ms(50));
}

/// The 16 bytes of an MD5 signature option, and two bytes of padding.
const MD5: &str = "1312 00112233445566778899aabbccddeeff 0101";

fn option_scenarios(l: &mut List) {
    let syns: [(&str, &str); 13] = [
        // A length that runs past the end of the header, with 2 and 8 bytes left.
        ("overrun", "020405b4 01010213"),
        ("overrun-sack", "0402 020405b4 0803"),
        ("overrun-8", "020405b4 0213 000000000000"),
        // A length below two, with 2, 4, 5 and 8 bytes left from the kind byte on.
        ("badlen-2", "020405b4 0101 0200"),
        ("badlen-4", "020405b4 02000000"),
        ("badlen-5", "020405b4 010101 0200000000"),
        ("len1-8", "020405b4 08 01010101010101"),
        ("kind-only", "020405b4 010101 03"),
        // Authentication options with no key configured.
        ("md5", "020405b4 1312 00112233445566778899aabbccddeeff 0101"),
        ("md5-size", "020405b4 1306 00112233 0101"),
        ("md5-tail", "020405b4 13040000"),
        ("ao", "020405b4 1d100101 000102030405060708090a0b"),
        ("ao-tail", "020405b4 1d040000"),
    ];
    for v6 in [false, true] {
        let f = if v6 { 6 } else { 4 };
        for (name, o) in syns {
            let o = hex(o);
            l.add(format!("opt{f}/{name}"), v6, Group::Short, move |p| {
                syn_with(p, &o, OPEN);
            });
        }
        for (name, o) in [
            ("closed-overrun", "020405b4 01010213"),
            ("closed-badlen", "020405b4 0200000000000000"),
            ("closed-md5", MD5),
            ("closed-ao", "1d100101 000102030405060708090a0b"),
        ] {
            let o = hex(o);
            l.add(format!("opt{f}/{name}"), v6, Group::Short, move |p| {
                syn_with(p, &o, CLOSED);
            });
        }
        // The same on a connection: data and a reset carrying the option.
        for (name, extra) in [("est-md5", MD5), ("est-badlen", "0200000000000000")] {
            let extra = hex(extra);
            l.add(format!("opt{f}/{name}"), v6, Group::Short, move |p| {
                let Some(mut c) = Client::open(p, 47500, OPEN, LINUX, 64240) else {
                    return;
                };
                let mut o = c.opts();
                o.extend_from_slice(&extra);
                c.segment(p, "PA", c.nxt, c.rcv, &o, b"W 6\n");
                p.listen(ms(300));
                c.data(p, b"W 4\n");
                c.drain(p, ms(300), SEC, 1);
                let mut o = c.opts();
                o.extend_from_slice(&extra);
                c.segment(p, "R", c.nxt, c.rcv, &o, &[]);
                p.listen(ms(100));
                c.data(p, b"W 5\n");
                c.drain(p, ms(300), SEC, 1);
                c.reset(p);
            });
        }
        // The acknowledgment that completes a handshake, carrying the option.
        l.add(format!("opt{f}/halfopen-md5"), v6, Group::Short, move |p| {
            let mut c = Client::new(47501, OPEN);
            if c.syn(p, LINUX).is_none() {
                return;
            }
            let mut o = c.opts();
            o.extend_from_slice(&hex(MD5));
            c.segment(p, "PA", c.nxt, c.rcv, &o, b"W 6\n");
            p.listen(ms(300));
            c.data(p, b"W 4\n");
            c.drain(p, ms(300), SEC, 1);
            c.reset(p);
        });
    }
}

/// A datagram to `port` with 16 bytes of data whose length field says `length`, with a
/// checksum over the first `summed` bytes (none when that is zero).
fn datagram(p: &Peer, sport: u16, port: u16, length: u16, summed: usize) -> Vec<u8> {
    let mut d = udp::build(sport, port, b"0123456789abcdef", p.src, p.dst);
    d[4..6].copy_from_slice(&length.to_be_bytes());
    d[6..8].copy_from_slice(&[0, 0]);
    if summed > 0 {
        let n = summed.min(d.len());
        let c = checksum::transport_checksum(p.src, p.dst, 17, &d[..n]);
        let c = if c == 0 { 0xffff } else { c };
        d[6..8].copy_from_slice(&c.to_be_bytes());
    }
    d
}

fn udp_length_scenarios(l: &mut List) {
    for v6 in [false, true] {
        let f = if v6 { 6 } else { 4 };
        // name, port, length field, bytes under the checksum (0: none)
        for (name, port, length, summed) in [
            ("short", ECHO, 12u16, 12usize),
            ("short-nosum", ECHO, 12, 0),
            ("long", ECHO, 60, 24),
            ("long-nosum", ECHO, 60, 0),
            ("below", ECHO, 7, 24),
            ("below-nosum", ECHO, 7, 0),
            ("zero", ECHO, 0, 24),
            ("zero-nosum", ECHO, 0, 0),
            ("closed-short", CLOSED_UDP, 12, 12),
            ("closed-long", CLOSED_UDP, 60, 24),
        ] {
            if v6 && summed == 0 {
                continue;
            }
            l.add(format!("udplen{f}/{name}"), v6, Group::Short, move |p| {
                let d = datagram(p, 35600, port, length, summed);
                p.send(Ip::default(), 17, &d);
                p.listen(ms(300));
            });
        }
        l.add(format!("udplen{f}/sport-zero"), v6, Group::Short, |p| {
            p.udp(Ip::default(), 0, ECHO, b"from port zero");
            p.listen(ms(300));
        });
    }
}

/// A connection that asks for ECN; its data is marked ECT(0).
pub(super) fn open_ecn(p: &mut Peer, sport: u16) -> Option<Client> {
    let mut c = Client::new(sport, OPEN);
    let o = options(LINUX, c.tsval(), 0);
    p.tcp(c.ip, c.sport, OPEN, "SEC", c.iss, 0, 64240, &o, &[]);
    c.nxt = c.iss.wrapping_add(1);
    let r = p.recv_tcp(c.sport, OPEN, ms(1500))?;
    if r.flags.0 & 0x12 != 0x12 {
        return None;
    }
    c.irs = r.seq;
    c.rcv = r.seq.wrapping_add(1);
    c.ts = true;
    c.their_ts = r.options.timestamp.map_or(0, |t| t.0);
    c.ack(p);
    c.ip.tos = 2;
    Some(c)
}

/// Sends one segment of data with these flags and IP codepoint, and reads what follows.
pub(super) fn ecn_data(p: &mut Peer, c: &mut Client, flags: &str, tos: u8, data: &[u8]) {
    let o = c.opts();
    c.ip.tos = tos;
    c.segment(p, flags, c.nxt, c.rcv, &o, data);
    c.ip.tos = 2;
    c.nxt = c.nxt.wrapping_add(data.len() as u32);
    c.drain(p, ms(300), SEC, 1);
}

fn ecn_scenarios(l: &mut List) {
    for v6 in [false, true] {
        let f = if v6 { 6 } else { 4 };
        // Receiving: what a CE mark does to the acknowledgments, and what ends it.
        l.add(format!("ecn{f}/ce"), v6, Group::Short, |p| {
            let Some(mut c) = open_ecn(p, 47600) else {
                return;
            };
            ecn_data(p, &mut c, "PA", 2, b"x\n");
            ecn_data(p, &mut c, "PA", 3, b"W 10\n");
            ecn_data(p, &mut c, "PA", 2, b"x\n");
            // CWR on a pure acknowledgment.
            ecn_data(p, &mut c, "AC", 0, b"");
            ecn_data(p, &mut c, "PA", 2, b"x\n");
            // CWR on data.
            ecn_data(p, &mut c, "PAC", 2, b"x\n");
            ecn_data(p, &mut c, "PA", 2, b"W 10\n");
            // A mark on a pure acknowledgment.
            ecn_data(p, &mut c, "A", 3, b"");
            ecn_data(p, &mut c, "PA", 2, b"x\n");
            // A mark on a segment that also carries CWR.
            ecn_data(p, &mut c, "PAC", 3, b"x\n");
            ecn_data(p, &mut c, "PA", 2, b"x\n");
            c.reset(p);
        });
        // Sending: what an ECE does to the flight, and the CWR that answers it.
        l.add(format!("ecn{f}/echo"), v6, Group::Alone, |p| {
            let Some(mut c) = open_ecn(p, 47601) else {
                return;
            };
            c.data(p, b"W 200000\n");
            // Round by round: take a flight, then acknowledge it, the second one with ECE,
            // before the retransmission timer (200 ms at least on Linux) runs out.
            for round in 0..6 {
                let mut end = c.rcv;
                let mut segments = 0;
                while let Some(r) = p.recv_tcp(c.sport, OPEN, ms(80)) {
                    if r.payload > 0 {
                        c.note(&r);
                        segments += 1;
                        end = c.rcv;
                    }
                }
                p.notes
                    .insert(format!("round{round}"), segments.to_string());
                // The last flight is not acknowledged: the reset would cut off the answer.
                if segments == 0 || round == 5 {
                    break;
                }
                c.rcv = end;
                let o = c.opts();
                let flags = if round == 1 { "AE" } else { "A" };
                c.segment(p, flags, c.nxt, c.rcv, &o, &[]);
            }
            c.reset(p);
        });
        // Retransmitted data: which codepoint it leaves with.
        l.add(format!("ecn{f}/retransmit"), v6, Group::Long, |p| {
            let Some(mut c) = open_ecn(p, 47602) else {
                return;
            };
            c.data(p, b"W 100\n");
            p.listen(Duration::from_millis(1800));
            c.rcv = c.rcv.wrapping_add(100);
            let o = c.opts();
            c.segment(p, "AE", c.nxt, c.rcv, &o, &[]);
            p.listen(ms(200));
            c.data(p, b"W 100\n");
            c.drain(p, ms(300), SEC, 1);
            c.reset(p);
        });
    }
}

/// Protocol numbers the system is not asked about otherwise, spaced beyond the rate limit.
fn protocol_scenarios(l: &mut List) {
    for (name, v6, numbers) in [
        (
            "proto4/numbers",
            false,
            &[0u8, 2, 4, 41, 47, 50, 51, 108, 132, 136, 143, 253, 255][..],
        ),
        (
            "proto6/numbers",
            true,
            &[1u8, 2, 4, 41, 47, 50, 51, 108, 132, 135, 136, 139, 253, 254][..],
        ),
    ] {
        l.add(name, v6, Group::Long, move |p| {
            for &n in numbers {
                p.send(Ip::default(), n, &[0x45; 40]);
                p.listen(ms(1100));
            }
        });
    }
}

/// Sends an echo request behind one extension header of kind `header` holding `body` (which is
/// what follows the next-header and length bytes).
fn behind(p: &mut Peer, header: u8, body: &[u8]) {
    let echo = p.icmp_message(128, 0, [0x12, 0x34, 0, 1], b"behind");
    let mut b = body.to_vec();
    while !(b.len() + 2).is_multiple_of(8) {
        b.push(0);
    }
    let mut payload = vec![58, ((b.len() + 2) / 8 - 1) as u8];
    payload.extend_from_slice(&b);
    payload.extend_from_slice(&echo);
    p.send(Ip::default(), header, &payload);
    p.listen(ms(400));
}

fn header_scenarios(l: &mut List) {
    // Routing headers with a segment left, by type.
    for kind in [0u8, 2, 3, 4, 253] {
        l.add(
            format!("hdr6/rh{kind}-left"),
            true,
            Group::Short,
            move |p| {
                let mut body = vec![kind, 1, 0, 0, 0, 0];
                if kind == 2 || kind == 4 {
                    body.extend_from_slice(&p.dst6().octets());
                }
                behind(p, 43, &body);
            },
        );
    }
    for (name, body) in [
        ("padn-7", "0105 0000000000 3e05 0000000000"),
        ("padn-8", "0106 000000000000 3e04 00000000"),
        ("pad1-7", "00000000000000 3e05 0000000000"),
        ("pad1-8", "0000000000000000 3e04 00000000"),
        ("padn-data", "0104 01020304"),
        (
            "opts-8",
            "3e00 3e00 3e00 3e00 3e00 3e00 3e00 3e00 0104 00000000",
        ),
        (
            "opts-9",
            "3e00 3e00 3e00 3e00 3e00 3e00 3e00 3e00 3e00 0102 0000",
        ),
        ("jumbo", "c204 00000028"),
        ("opt-past-end", "3e14 00000000"),
    ] {
        let body = hex(body);
        for (suffix, header) in [("", 0u8), ("-dst", 60)] {
            let body = body.clone();
            if suffix == "-dst" && !matches!(name, "padn-8" | "opts-9") {
                continue;
            }
            l.add(
                format!("hdr6/{name}{suffix}"),
                true,
                Group::Short,
                move |p| behind(p, header, &body),
            );
        }
    }
}

/// An ICMP error about the SYN-ACK of a half-open connection, then data.
fn unreachable_scenarios(l: &mut List) {
    for v6 in [false, true] {
        let f = if v6 { 6 } else { 4 };
        let errors: &[(&str, u8, u8)] = if v6 {
            &[
                ("noroute", 1, 0),
                ("admin", 1, 1),
                ("address", 1, 3),
                ("port", 1, 4),
                ("toobig", 2, 0),
                ("hops", 3, 0),
                ("param", 4, 0),
                ("header", 4, 1),
            ]
        } else {
            &[
                ("net", 3, 0),
                ("host", 3, 1),
                ("proto", 3, 2),
                ("port", 3, 3),
                ("needfrag", 3, 4),
                ("admin", 3, 13),
                ("ttl", 11, 0),
                ("reassembly", 11, 1),
                ("param", 12, 0),
                ("quench", 4, 0),
            ]
        };
        for &(name, kind, code) in errors {
            l.add(format!("unreach{f}/{name}"), v6, Group::Short, move |p| {
                let mut c = Client::new(47700, OPEN);
                let Some(r) = c.syn(p, LINUX) else { return };
                let rest = match (p.v6(), kind, code) {
                    (false, 3, 4) => [0, 0, 2, 64],
                    (true, 2, _) => 1280u32.to_be_bytes(),
                    _ => [0; 4],
                };
                let quoted = if p.v6() {
                    r.packet.clone()
                } else {
                    r.packet[..r.packet.len().min(28)].to_vec()
                };
                p.icmp(Ip::default(), kind, code, rest, &quoted);
                p.listen(ms(150));
                c.data(p, b"W 3\n");
                p.listen(ms(300));
                c.reset(p);
            });
        }
    }
}

/// The packet with these IPv4 options in its header.
fn with_ip_options(packet: &[u8], options: &[u8]) -> Vec<u8> {
    let mut o = options.to_vec();
    while !o.len().is_multiple_of(4) {
        o.push(0);
    }
    let mut out = packet[..20].to_vec();
    out[0] = 0x40 | (5 + o.len() / 4) as u8;
    let total = (packet.len() + o.len()) as u16;
    out[2..4].copy_from_slice(&total.to_be_bytes());
    out.extend_from_slice(&o);
    out[10..12].copy_from_slice(&[0, 0]);
    let sum = checksum::checksum(&out);
    out[10..12].copy_from_slice(&sum.to_be_bytes());
    out.extend_from_slice(&packet[20..]);
    out
}

fn ip_option_scenarios(l: &mut List) {
    for (name, o) in [
        ("lsrr", "8307040a010203"),
        ("ssrr-done", "8907080a010203"),
        ("rr-short", "0702040000000000"),
        ("len1", "9401000000000000"),
        ("past-end", "440f050000000000"),
        ("rr-pointer", "0707010000000000"),
        ("ts-short", "4403050000000000"),
        ("alert-short", "9403000000000000"),
        ("unknown", "5e04000001010101"),
        ("nop", "01010101"),
    ] {
        let o = hex(o);
        l.add(
            format!("ipopt4/echo-{name}"),
            false,
            Group::Short,
            move |p| {
                let echo = p.icmp_message(8, 0, [0x12, 0x34, 0, 1], b"with options");
                let packet = p.packet(Ip::default(), 1, &echo);
                p.raw(&with_ip_options(&packet, &o));
                p.listen(ms(300));
            },
        );
    }
    for (name, o) in [("lsrr", "8307040a010203"), ("bad", "0702040000000000")] {
        let option = hex(o);
        l.add(
            format!("ipopt4/syn-{name}"),
            false,
            Group::Short,
            move |p| {
                let s = tcp::build(
                    &tcp::TcpOut {
                        src_port: 33200,
                        dst_port: OPEN,
                        seq: 100,
                        ack: 0,
                        x2: 0,
                        flags: tcp::TcpFlags(tcp::TcpFlags::SYN),
                        window: 64240,
                        urgent: 0,
                        options: &options(LINUX, 100_000, 0),
                        payload: &[],
                    },
                    p.src,
                    p.dst,
                );
                let packet = p.packet(Ip::default(), 6, &s);
                p.raw(&with_ip_options(&packet, &option));
                p.listen(ms(300));
                p.tcp(Ip::default(), 33200, OPEN, "R", 101, 0, 0, &[], &[]);
            },
        );
        let option = hex(o);
        l.add(
            format!("ipopt4/udp-{name}"),
            false,
            Group::Short,
            move |p| {
                let d = udp::build(35700, CLOSED_UDP, b"options", p.src, p.dst);
                let packet = p.packet(Ip::default(), 17, &d);
                p.raw(&with_ip_options(&packet, &option));
                p.listen(ms(300));
            },
        );
    }
}

/// The peer closes its window while data is in flight, and loses without SACK.
fn zero_window_scenarios(l: &mut List) {
    for v6 in [false, true] {
        let f = if v6 { 6 } else { 4 };
        for (name, acked) in [("closed", 0u32), ("closed-partial", 1)] {
            l.add(format!("zerowin{f}/{name}"), v6, Group::Long, move |p| {
                let Some(mut c) = Client::open(p, 47800, OPEN, LINUX, 64240) else {
                    return;
                };
                c.data(p, b"W 4000\n");
                let base = c.rcv;
                let mut first = 0;
                while let Some(r) = p.recv_tcp(c.sport, OPEN, ms(150)) {
                    if first == 0 {
                        first = r.payload as u32;
                    }
                    c.note(&r);
                }
                // Acknowledge nothing (or only the first segment) and take no more.
                let all = c.rcv;
                c.rcv = base.wrapping_add(acked * first);
                c.window = 0;
                c.ack(p);
                p.listen(Duration::from_millis(2600));
                c.window = 64240;
                c.rcv = all;
                c.ack(p);
                c.drain(p, ms(400), Duration::from_secs(3), 1);
                c.reset(p);
            });
        }
        // Loss without SACK, then a partial acknowledgment. A faithful receiver echoes the
        // time stamp of the retransmission that filled the hole; an echo from before it says
        // the original had arrived after all.
        for (name, faithful) in [("nosack-loss", true), ("nosack-spurious", false)] {
            l.add(format!("zerowin{f}/{name}"), v6, Group::Alone, move |p| {
                let Some(mut c) = Client::open(p, 47801, OPEN, "mss1460,nop,nop,ts,nop,ws7", 64240)
                else {
                    return;
                };
                // Eight full segments.
                let (mss, command): (u32, &[u8]) = if v6 {
                    (1428, b"W 11424\n")
                } else {
                    (1448, b"W 11584\n")
                };
                c.data(p, command);
                let base = c.rcv;
                p.listen(ms(120));
                // One segment arrives, the next is lost, three more come as duplicates.
                c.rcv = base.wrapping_add(mss);
                c.ack(p);
                p.listen(ms(10));
                let mut again = Vec::new();
                for _ in 0..3 {
                    c.ack(p);
                    again.extend(p.listen(ms(10)));
                }
                again.extend(p.listen(ms(30)));
                if faithful
                    && let Some(t) = again
                        .iter()
                        .filter_map(|x| p.tcp_of(x))
                        .rfind(|r| r.payload > 0)
                        .and_then(|r| r.options.timestamp)
                {
                    c.their_ts = t.0;
                }
                c.rcv = base.wrapping_add(3 * mss);
                c.ack(p);
                p.listen(ms(40));
                c.rcv = base.wrapping_add(8 * mss);
                c.ack(p);
                p.listen(ms(300));
                c.reset(p);
            });
        }
        // Data that starts inside the window offered and ends past it, then data wholly
        // past it: what the acknowledgments report.
        l.add(format!("overwin{f}/straddle"), v6, Group::Short, |p| {
            let Some(mut c) = Client::open(p, 47802, OPEN, LINUX, 64240) else {
                return;
            };
            for at in [64_800u32, 70_000] {
                let o = c.opts();
                c.segment(p, "PA", c.nxt.wrapping_add(at), c.rcv, &o, &[b'w'; 1400]);
                p.listen(ms(300));
            }
            c.reset(p);
        });
    }
}

pub fn scenarios(l: &mut List) {
    option_scenarios(l);
    udp_length_scenarios(l);
    ecn_scenarios(l);
    protocol_scenarios(l);
    header_scenarios(l);
    unreachable_scenarios(l);
    ip_option_scenarios(l);
    zero_window_scenarios(l);
}
