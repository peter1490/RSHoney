//! Conversations added after the persona was first checked: IPv6 flow labels per message
//! type, the segment sizes assumed over IPv6 and held in SYN cookies, the ECN bits of resets
//! and echoes, errors about later fragments, fragments that carry nothing or differ in their
//! ECN bits, IPv4 options, the restart after an idle period and rules of established
//! connections.

use std::time::Duration;

use super::peer::{Client, Ip, Peer, SEC, ms, options};
use super::scenarios::{CLOSED, CLOSED_UDP, ECHO, Group, LINUX, List, OPEN, SINK};

pub fn scenarios(l: &mut List) {
    flow_labels(l);
    peers_without_mss(l);
    ecn_bits(l);
    later_fragments(l);
    odd_fragments(l);
    ip_options(l);
    idle(l);
    connection_rules(l);
    path_mtu_floor(l);
    minisocket_tos(l);
}

/// The ICMPv6 messages and datagrams to one address: which of them share a label.
fn flow_labels(l: &mut List) {
    l.add("flow6/types", true, Group::Short, |p| {
        for n in 0..2u16 {
            p.echo(Ip::default(), n, 16);
            p.listen(ms(50));
        }
        for port in [35500u16, 35501] {
            p.udp(Ip::default(), port, CLOSED_UDP, b"closed");
            p.listen(ms(50));
        }
        p.send(Ip::default(), 200, &[0x55; 40]);
        p.listen(ms(50));
        p.echo(Ip::default(), 2, 16);
        p.listen(ms(50));
        for _ in 0..2 {
            p.udp(Ip::default(), 35502, ECHO, b"echo me");
            p.listen(ms(50));
        }
        p.listen(ms(200));
    });
}

fn peers_without_mss(l: &mut List) {
    for (id, v6, spec) in [
        ("data6/nomss", true, "sack,ts"),
        ("data6/nomss-bare", true, ""),
        ("data4/nomss-bare", false, ""),
    ] {
        l.add(id, v6, Group::Alone, move |p| {
            let Some(mut c) = Client::open(p, 42300, OPEN, spec, 65535) else {
                return;
            };
            c.data(p, b"W 3000\n");
            c.drain(p, ms(300), Duration::from_secs(5), 1);
            c.reset(p);
        });
    }
}

/// Probes that arrive with ECN bits set, which a reply either copies or clears.
fn ecn_bits(l: &mut List) {
    for v6 in [false, true] {
        let f = if v6 { 6 } else { 4 };
        for (state, port, name, flags, tos) in [
            ("closed", CLOSED, "ecn-syn", "S", 0x02u8),
            ("closed", CLOSED, "ecn-fin", "F", 0x03),
            ("closed", CLOSED, "ecn-ack", "A", 0xff),
            ("open", OPEN, "ecn-ack-ect", "A", 0x01),
            ("open", OPEN, "ecn-ack-ce", "A", 0x2b),
            ("open", OPEN, "ecn-ack-all", "A", 0xff),
        ] {
            l.add(
                format!("probe{f}/{state}/{name}"),
                v6,
                Group::Short,
                move |p| {
                    let ip = Ip {
                        tos,
                        ..Ip::default()
                    };
                    let o = if flags == "S" {
                        options(LINUX, 100_000, 0)
                    } else {
                        Vec::new()
                    };
                    p.tcp(
                        ip,
                        34100,
                        port,
                        flags,
                        0x3000_0000,
                        0x4000_0000,
                        1024,
                        &o,
                        &[],
                    );
                    p.listen(ms(400));
                },
            );
        }
        let echo_kind: u8 = if v6 { 128 } else { 8 };
        for (name, tos) in [("echo-ecn", 0x2bu8), ("echo-ect", 0x01)] {
            l.add(format!("icmp{f}/{name}"), v6, Group::Short, move |p| {
                let ip = Ip {
                    tos,
                    ..Ip::default()
                };
                p.icmp(ip, echo_kind, 0, [0x12, 0x34, 0, 1], b"with ecn bits");
                p.listen(ms(400));
            });
        }
        l.add(format!("udp{f}/closed-tos-all"), v6, Group::Short, |p| {
            let ip = Ip {
                tos: 0xff,
                ..Ip::default()
            };
            p.udp(ip, 35001, CLOSED_UDP, &[b'u'; 16]);
            p.listen(ms(400));
        });
    }
    l.add("icmp4/timestamp-ecn", false, Group::Short, |p| {
        let ip = Ip {
            tos: 0x13,
            ..Ip::default()
        };
        p.icmp(ip, 13, 0, [0x12, 0x34, 0, 3], &[0; 12]);
        p.listen(ms(400));
    });
}

/// Errors about fragments that are not the first of their datagram: what their first byte
/// would mean as an ICMPv6 type is just data.
fn later_fragments(l: &mut List) {
    for (name, next_header, byte) in [
        ("icmp-00", 58u8, 0x00u8),
        ("icmp-09", 58, 0x09),
        ("icmp-80", 58, 0x80),
        ("udp-00", 17, 0x00),
        ("tcp-09", 6, 0x09),
    ] {
        l.add(
            format!("frag6/later-oversize-{name}"),
            true,
            Group::Short,
            move |p| {
                p.fragment6(83, next_header, &[byte; 1400], 65_000, false);
                p.listen(ms(400));
            },
        );
        l.add(
            format!("frag6/later-odd-{name}"),
            true,
            Group::Short,
            move |p| {
                p.fragment6(84, next_header, &[byte; 501], 800, true);
                p.listen(ms(400));
            },
        );
    }
    // The first fragment of an ICMPv6 error message: nothing answers that with an error.
    l.add("frag6/first-odd-error", true, Group::Short, |p| {
        p.fragment6(85, 58, &[1; 13], 0, true);
        p.listen(ms(400));
    });
}

/// The pieces of an echo request: (from, to, more, type of service).
type Pieces = &'static [(usize, usize, bool, u8)];

fn odd_fragments(l: &mut List) {
    let plans: [(&str, Pieces); 8] = [
        (
            "empty-middle",
            &[(0, 40, true, 0), (40, 40, true, 0), (40, 112, false, 0)],
        ),
        (
            "empty-last",
            &[(0, 40, true, 0), (40, 112, true, 0), (112, 112, false, 0)],
        ),
        (
            "short-middle",
            &[(0, 40, true, 0), (40, 44, true, 0), (40, 112, false, 0)],
        ),
        (
            "ecn-not-ect",
            &[(0, 40, true, 0x00), (40, 112, false, 0x02)],
        ),
        ("ecn-not-ce", &[(0, 40, true, 0x00), (40, 112, false, 0x03)]),
        ("ecn-ect-ce", &[(0, 40, true, 0x2a), (40, 112, false, 0x03)]),
        (
            "ecn-ect-mix",
            &[(0, 40, true, 0x02), (40, 112, false, 0x01)],
        ),
        ("ecn-ce-ect", &[(0, 40, true, 0x03), (40, 112, false, 0x02)]),
    ];
    for v6 in [false, true] {
        let f = if v6 { 6 } else { 4 };
        for (name, plan) in plans {
            l.add(format!("frag{f}/{name}"), v6, Group::Short, move |p| {
                let data: Vec<u8> = (0..104).map(|i| i as u8).collect();
                let kind = if p.v6() { 128 } else { 8 };
                let m = p.icmp_message(kind, 0, [0x12, 0x34, 0, 1], &data);
                for &(from, to, more, tos) in plan {
                    let data = &m[from..to];
                    if p.v6() {
                        p.fragment6_tos(tos, 86, 58, data, from, more);
                    } else {
                        p.fragment4_tos(tos, 86, 1, data, from, more);
                    }
                    p.listen(ms(5));
                }
                p.listen(ms(500));
            });
        }
    }
}

fn hex(s: &str) -> Vec<u8> {
    let digits: Vec<u32> = s.chars().filter_map(|c| c.to_digit(16)).collect();
    digits.chunks(2).map(|c| (c[0] * 16 + c[1]) as u8).collect()
}

/// `packet` with `options` inserted into its IPv4 header.
fn with_options(packet: &[u8], options: &[u8]) -> Vec<u8> {
    let mut padded = options.to_vec();
    while !padded.len().is_multiple_of(4) {
        padded.push(0);
    }
    let mut p = packet[..20].to_vec();
    p.extend_from_slice(&padded);
    p.extend_from_slice(&packet[20..]);
    p[0] = 0x45 + (padded.len() / 4) as u8;
    let total = p.len() as u16;
    p[2..4].copy_from_slice(&total.to_be_bytes());
    p[10..12].copy_from_slice(&[0, 0]);
    let header = 20 + padded.len();
    let sum = rsh_netstack::wire::checksum::checksum(&p[..header]);
    p[10..12].copy_from_slice(&sum.to_be_bytes());
    p
}

fn ip_options(l: &mut List) {
    for (name, o) in [
        ("ts-overflow15", "440809f0 00000000"),
        ("ts-overflow14", "440809e0 00000000"),
        ("ts-full-flag5", "44080905 00000000"),
        ("ts-full-prespec", "440809f3 00000000"),
        ("ts-room-flag5", "44080505 00000000"),
        ("ts-addr-short", "44080501 00000000"),
        ("ts-low-pointer", "44080400 00000000"),
        ("ts-ptr-past", "44080800 00000000"),
        ("ts-len-3", "44030500"),
        ("cipso-short", "8606000000010000"),
        ("cipso-doi", "860a00000001 01040001"),
        ("sid", "88040001"),
    ] {
        let o = hex(o);
        l.add(
            format!("ipopt4/more-{name}"),
            false,
            Group::Short,
            move |p| {
                let echo = p.icmp_message(8, 0, [0x12, 0x34, 0, 1], b"with options");
                let packet = p.packet(Ip::default(), 1, &echo);
                p.raw(&with_options(&packet, &o));
                p.listen(ms(300));
            },
        );
    }
}

/// A second request after the connection has been quiet: how large the first flight is.
fn idle(l: &mut List) {
    for v6 in [false, true] {
        let f = if v6 { 6 } else { 4 };
        // How long the listener has sent nothing when the second request arrives: the wait
        // for the first transfer to end, then `quiet`. The first of these is well past the
        // retransmission timeout many times over, the second a little more than once.
        for (name, end, quiet) in [("restart", 300u64, 2500u64), ("halved", 50, 300)] {
            l.add(format!("idle{f}/{name}"), v6, Group::Alone, move |p| {
                let Some(mut c) = Client::open(p, 43100, OPEN, LINUX, 65535) else {
                    return;
                };
                c.data(p, b"W 60000\n");
                c.drain(p, ms(end), 5 * SEC, 1);
                std::thread::sleep(ms(quiet));
                c.data(p, b"W 60000\n");
                let first = p.listen(ms(100));
                for r in first.iter().filter_map(|x| p.tcp_of(x)) {
                    c.note(&r);
                }
                c.ack(p);
                c.drain(p, ms(300), 5 * SEC, 1);
                c.reset(p);
            });
        }
    }
}

/// Takes the SYN-ACK, answers it with a timestamp echo moved by `delta` (zero when `None`),
/// then completes the handshake properly.
fn handshake_echo(p: &mut Peer, delta: Option<i64>) {
    let mut c = Client::new(46200, OPEN);
    if c.syn(p, LINUX).is_none() {
        return;
    }
    let theirs = c.their_ts;
    c.their_ts = delta.map_or(0, |d| theirs.wrapping_add_signed(d as i32));
    c.ack(p);
    p.listen(ms(300));
    c.their_ts = theirs;
    c.data(p, b"W 1\n");
    c.drain(p, ms(100), ms(300), 1);
    c.reset(p);
}

/// After whatever was done: an acknowledgment nothing answers, unless the connection is gone.
fn still_there(p: &mut Peer, c: &mut Client) {
    p.listen(ms(200));
    let o = c.opts();
    c.segment(p, "A", c.nxt, c.rcv, &o, &[]);
    p.listen(ms(300));
}

fn connection_rules(l: &mut List) {
    for (name, delta) in [
        ("tsecr-future", Some(9_000_000i64)),
        ("tsecr-past", Some(-100_000)),
        ("tsecr-zero", None),
    ] {
        l.add(format!("synrcv/{name}"), false, Group::Short, move |p| {
            handshake_echo(p, delta);
        });
    }
    // A reset at the end of the data the listener reports with SACK.
    l.add("reset/sack-edge", false, Group::Short, |p| {
        let Some(mut c) = Client::open(p, 47400, OPEN, LINUX, 65535) else {
            return;
        };
        let o = c.opts();
        c.segment(p, "PA", c.nxt.wrapping_add(5), c.rcv, &o, b"later");
        p.listen(ms(200));
        c.segment(p, "R", c.nxt.wrapping_add(10), 0, &[], &[]);
        still_there(p, &mut c);
        c.reset(p);
    });
    // Resets just before the byte expected once the peer has sent its FIN.
    for (name, back) in [("after-fin", 1u32), ("after-fin-2", 2)] {
        l.add(format!("reset/{name}"), false, Group::Short, move |p| {
            let Some(mut c) = Client::open(p, 47500, SINK, LINUX, 65535) else {
                return;
            };
            c.fin(p);
            c.drain(p, ms(200), SEC, 0);
            c.segment(p, "R", c.nxt.wrapping_sub(back), 0, &[], &[]);
            still_there(p, &mut c);
            c.reset(p);
        });
    }
    // A FIN that arrives ahead of data, then the data.
    l.add("fin4/hole", false, Group::Short, |p| {
        let Some(mut c) = Client::open(p, 47600, SINK, LINUX, 65535) else {
            return;
        };
        let o = c.opts();
        c.segment(p, "FPA", c.nxt.wrapping_add(5), c.rcv, &o, b"later");
        p.listen(ms(300));
        c.segment(p, "PA", c.nxt, c.rcv, &o, b"first");
        p.listen(ms(300));
        c.nxt = c.nxt.wrapping_add(11);
        c.reset(p);
    });
    // The same FIN twice.
    l.add("fin4/again", false, Group::Short, |p| {
        let Some(mut c) = Client::open(p, 47610, SINK, LINUX, 65535) else {
            return;
        };
        c.data(p, b"five!");
        p.listen(ms(100));
        c.fin(p);
        p.listen(ms(300));
        let o = c.opts();
        c.segment(p, "FA", c.nxt.wrapping_sub(1), c.rcv, &o, &[]);
        p.listen(ms(300));
        c.reset(p);
    });
    // A window reopened to less than a segment, after it was closed.
    for (name, spec, window) in [
        ("reopen-500", "mss1460,nop,nop,ts", 500u16),
        ("reopen-128", LINUX, 1),
    ] {
        l.add(format!("window/{name}"), false, Group::Long, move |p| {
            let Some(mut c) = Client::open(p, 47900, OPEN, spec, 65535) else {
                return;
            };
            c.data(p, b"W 100\n");
            c.drain(p, ms(150), SEC, 1);
            let open = c.window;
            c.window = 0;
            c.data(p, b"W 4000\n");
            p.listen(ms(300));
            c.window = window;
            c.ack(p);
            p.listen(ms(1500));
            c.window = open;
            c.ack(p);
            c.drain(p, ms(400), 4 * SEC, 1);
            c.reset(p);
        });
    }
}

/// A path MTU report below the floor while data is in flight, then a new connection.
fn path_mtu_floor(l: &mut List) {
    l.add("pmtu4/tcp-below-floor", false, Group::Short, |p| {
        let Some(mut c) = Client::open(p, 39300, OPEN, LINUX, 65535) else {
            return;
        };
        c.data(p, b"W 6000\n");
        let flight = p.listen(ms(120));
        let quoted = flight
            .iter()
            .filter_map(|x| p.tcp_of(x))
            .find(|r| r.payload > 1000);
        let Some(quoted) = quoted else {
            return;
        };
        p.too_big(68, &quoted.packet, 548);
        c.drain(p, ms(400), Duration::from_secs(4), 1);
        c.reset(p);
        let mut second = Client::new(39301, OPEN);
        second.window = 65535;
        if second.syn(p, LINUX).is_some() {
            second.ack(p);
            second.data(p, b"W 1500\n");
            second.drain(p, ms(200), SEC, 1);
            second.reset(p);
        }
    });
}

/// The type of service of the acknowledgments a connection sends without a full socket.
fn minisocket_tos(l: &mut List) {
    l.add("tos4/half-open", false, Group::Short, |p| {
        let mut c = Client::new(47700, OPEN);
        let Some(r) = c.syn(p, LINUX) else {
            return;
        };
        let o = c.opts();
        c.ip.tos = 0x2b;
        c.segment(
            p,
            "A",
            c.nxt.wrapping_sub(1),
            r.seq.wrapping_add(1),
            &o,
            &[],
        );
        p.listen(ms(300));
        c.reset(p);
    });
    l.add("tos4/time-wait", false, Group::Short, |p| {
        let Some(mut c) = Client::open(p, 47710, OPEN, LINUX, 65535) else {
            return;
        };
        c.data(p, b"C 0\n");
        c.drain(p, ms(200), SEC, 1);
        c.fin(p);
        c.drain(p, ms(200), SEC, 0);
        let o = c.opts();
        c.ip.tos = 0x2b;
        c.segment(p, "FA", c.nxt.wrapping_sub(1), c.rcv, &o, &[]);
        p.listen(ms(300));
    });
}

/// The conversations of the run with SYN cookies forced: connections whose data shows the
/// segment size and the window a cookie restores for a range of announced sizes.
pub fn cookies(l: &mut List) {
    let v4: &[u16] = &[0, 535, 536, 1299, 1300, 1439, 1440, 1459, 1460, 9000];
    let v6: &[u16] = &[0, 900, 1219, 1220, 1419, 1420, 1439, 1440, 8939, 8940, 9000];
    for (six, sizes) in [(false, v4), (true, v6)] {
        let f = if six { 6 } else { 4 };
        for &mss in sizes {
            let (name, spec) = match mss {
                0 => ("data-nomss".to_owned(), String::new()),
                _ => (format!("data-mss{mss}"), format!("mss{mss}")),
            };
            l.add(format!("cookie{f}/{name}"), six, Group::Short, move |p| {
                let Some(mut c) = Client::open(p, 33300, OPEN, &spec, 65535) else {
                    return;
                };
                c.data(p, b"W 4000\n");
                c.drain(p, ms(300), SEC, 1);
                c.reset(p);
            });
        }
        l.add(format!("cookie{f}/data-ts"), six, Group::Short, |p| {
            let spec = "mss1400,sack,ts,nop,ws7";
            let Some(mut c) = Client::open(p, 33310, OPEN, spec, 65535) else {
                return;
            };
            c.data(p, b"W 4000\n");
            c.drain(p, ms(300), SEC, 1);
            c.reset(p);
        });
    }
}
