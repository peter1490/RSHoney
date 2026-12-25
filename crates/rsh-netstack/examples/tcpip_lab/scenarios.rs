//! The scripted conversations. Every one is self-contained: it has a source address of its
//! own, so nothing one of them leaves in the observed system (a half-open connection, a learned
//! path MTU, a rate limiter, cached metrics) reaches another.

use std::net::{IpAddr, Ipv6Addr};
use std::time::Duration;

use rsh_netstack::wire::{ipv6, tcp, udp};

use super::peer::{Client, Ip, Peer, SEC, ms, options};

pub const OPEN: u16 = 80;
pub const CLOSED: u16 = 81;
pub const ECHO: u16 = 7;
pub const SINK: u16 = 9;
pub const CLOSED_UDP: u16 = 82;
pub const CONTROL: u16 = 9999;

/// The usual option set of a client.
pub const LINUX: &str = "mss1460,sack,ts,nop,ws7";

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Group {
    /// Run a few at a time.
    Short,
    /// Mostly waiting: all at once.
    Long,
    /// Timing or rate limits matter: one at a time.
    Alone,
}

type Run = Box<dyn Fn(&mut Peer) + Send + Sync>;

pub struct Scenario {
    pub id: String,
    pub v6: bool,
    pub group: Group,
    pub run: Run,
}

pub struct List(Vec<Scenario>);

impl List {
    pub fn add(
        &mut self,
        id: impl Into<String>,
        v6: bool,
        group: Group,
        run: impl Fn(&mut Peer) + Send + Sync + 'static,
    ) {
        self.0.push(Scenario {
            id: id.into(),
            v6,
            group,
            run: Box::new(run),
        });
    }
}

/// `linux`, `win1024`, ... : options, window, flags, TOS, DF, the reserved nibble, data.
struct Syn {
    name: &'static str,
    opts: &'static str,
    window: u16,
    flags: &'static str,
    x2: u8,
    tos: u8,
    df: bool,
    data: usize,
}

const fn syn(name: &'static str, opts: &'static str) -> Syn {
    Syn {
        name,
        opts,
        window: 64240,
        flags: "S",
        x2: 0,
        tos: 0,
        df: true,
        data: 0,
    }
}

fn syns() -> Vec<Syn> {
    let mut list = vec![
        syn("linux", LINUX),
        syn("nots", "mss1460,nop,nop,sack,nop,ws7"),
        syn("mss", "mss1460"),
        syn("none", ""),
        syn("mss536", "mss536,sack,ts,nop,ws7"),
        syn("mss1300", "mss1300,sack,ts,nop,ws7"),
        syn("mss1380-nots", "mss1380,nop,ws7,nop,nop,sack"),
        syn("mss1440-nots", "mss1440,nop,ws8,nop,nop,sack"),
        syn("mss9000", "mss9000,sack,ts,nop,ws7"),
        syn("mss9000-nots", "mss9000,nop,ws7"),
        syn("mss200", "mss200,sack,ts,nop,ws7"),
        syn("mss88", "mss88,sack,ts,nop,ws7"),
        syn("mss48", "mss48,sack,ts,nop,ws7"),
        syn("mss40", "mss40,sack,ts,nop,ws7"),
        syn("mss8", "mss8"),
        syn("nows", "mss1460,sack,ts"),
        syn("nosack", "mss1460,nop,nop,ts,nop,ws7"),
        syn("ws0", "mss1460,sack,ts,nop,ws0"),
        syn("ws14", "mss1460,sack,ts,nop,ws14"),
        syn("ws15", "mss1460,sack,ts,nop,ws15"),
        syn("order", "ts,nop,ws7,sack,mss1460"),
        syn("order2", "nop,ws7,nop,nop,ts,mss1460,sack,eol"),
        syn("eol", "mss1460,sack,ts,nop,ws7,eol,eol,eol,eol"),
        syn("eol-early", "mss1460,eol,sack,ts"),
        syn("unknown", "mss1460,unk,sack"),
        syn("badlen", "mss1460,bad,sack,ts"),
        syn("shortmss", "short,sack"),
        syn("fastopen", "mss1460,sack,ts,nop,ws7,fastopen"),
    ];
    for (name, window) in [
        ("win0", 0u16),
        ("win512", 512),
        ("win1024", 1024),
        ("win8192", 8192),
        ("win65535", 65535),
    ] {
        list.push(Syn {
            window,
            ..syn(name, LINUX)
        });
    }
    list.push(Syn {
        flags: "SEC",
        ..syn("ecn", LINUX)
    });
    list.push(Syn {
        flags: "SEC",
        x2: 1,
        ..syn("accecn", LINUX)
    });
    list.push(Syn {
        flags: "SEC",
        tos: 2,
        ..syn("ecn-ect", LINUX)
    });
    list.push(Syn {
        flags: "SP",
        ..syn("psh", LINUX)
    });
    list.push(Syn {
        flags: "SU",
        ..syn("urg", LINUX)
    });
    list.push(Syn {
        tos: 0x10,
        ..syn("tos", LINUX)
    });
    list.push(Syn {
        df: false,
        ..syn("nodf", LINUX)
    });
    list.push(Syn {
        data: 16,
        ..syn("data", LINUX)
    });
    list
}

/// Sends one SYN, waits for the answer and resets a half-open connection.
fn one_syn(p: &mut Peer, s: &Syn, sport: u16) {
    let flags = tcp::TcpFlags::from_letters(s.flags).unwrap_or(tcp::TcpFlags(2));
    let o = options(s.opts, 100_000, 0);
    let data = vec![b'd'; s.data];
    let ip = Ip {
        tos: s.tos,
        df: s.df,
        ..Ip::default()
    };
    p.tcp_raw(
        ip,
        sport,
        OPEN,
        flags,
        s.x2,
        0x2000_0000,
        0,
        s.window,
        0,
        &o,
        &data,
    );
    if let Some(r) = p.recv_tcp(sport, OPEN, ms(700))
        && r.flags.0 & 0x12 == 0x12
    {
        p.tcp(ip, sport, OPEN, "R", 0x2000_0001, 0, 0, &[], &[]);
        p.listen(ms(20));
    }
}

fn syn_scenarios(l: &mut List) {
    for v6 in [false, true] {
        let f = if v6 { 6 } else { 4 };
        for s in syns() {
            if v6 && s.name == "nodf" {
                continue;
            }
            let id = format!("syn{f}/{}", s.name);
            l.add(id, v6, Group::Short, move |p| one_syn(p, &s, 33000));
        }
    }
}

fn isn_scenarios(l: &mut List) {
    for v6 in [false, true] {
        let f = if v6 { 6 } else { 4 };
        l.add(format!("isn{f}/ports"), v6, Group::Alone, |p| {
            for n in 0..48u16 {
                let o = options(LINUX, 100_000 + u32::from(n), 0);
                let sport = 41000 + n * 3;
                p.tcp(Ip::default(), sport, OPEN, "S", 1000, 0, 64240, &o, &[]);
                if p.recv_tcp(sport, OPEN, ms(300)).is_some() {
                    p.tcp(Ip::default(), sport, OPEN, "R", 1001, 0, 0, &[], &[]);
                }
                p.listen(ms(5));
            }
        });
        l.add(format!("isn{f}/same"), v6, Group::Alone, |p| {
            let gaps = [10u64, 50, 100, 200, 300, 500, 700, 1000, 1500, 2000, 50, 10];
            for (n, gap) in gaps.into_iter().enumerate() {
                let o = options(LINUX, 100_000 + n as u32, 0);
                p.tcp(Ip::default(), 40000, OPEN, "S", 5000, 0, 64240, &o, &[]);
                if p.recv_tcp(40000, OPEN, ms(300)).is_some() {
                    p.tcp(Ip::default(), 40000, OPEN, "R", 5001, 0, 0, &[], &[]);
                }
                p.listen(ms(gap));
            }
        });
    }
}

fn probe_scenarios(l: &mut List) {
    // name, flags, tos, data
    let classes: [(&str, &str, u8, usize); 20] = [
        ("syn", "S", 0, 0),
        ("syn-tos", "S", 0x10, 0),
        ("syn-data", "S", 0, 10),
        ("synack", "SA", 0, 0),
        ("ack", "A", 0, 0),
        ("ack-tos", "A", 0x10, 0),
        ("ack-data", "PA", 0, 10),
        ("fin", "F", 0, 0),
        ("fin-tos", "F", 0x08, 0),
        ("finack", "FA", 0, 0),
        ("null", "", 0, 0),
        ("xmas", "FPU", 0, 0),
        ("synfin", "SF", 0, 0),
        ("synpsh", "SP", 0, 0),
        ("urg", "U", 0, 0),
        ("rst", "R", 0, 0),
        ("rstack", "RA", 0, 0),
        ("all", "FSRPAU", 0, 0),
        ("psh", "P", 0, 0),
        ("ecnsyn", "SEC", 0, 0),
    ];
    for v6 in [false, true] {
        let f = if v6 { 6 } else { 4 };
        for (state, port) in [("open", OPEN), ("closed", CLOSED)] {
            for (name, flags, tos, data) in classes {
                let id = format!("probe{f}/{state}/{name}");
                l.add(id, v6, Group::Short, move |p| {
                    let ip = Ip {
                        tos,
                        ..Ip::default()
                    };
                    let o = if flags.contains('S') {
                        options(LINUX, 100_000, 0)
                    } else {
                        Vec::new()
                    };
                    p.tcp(
                        ip,
                        34000,
                        port,
                        flags,
                        0x3000_0000,
                        0x4000_0000,
                        1024,
                        &o,
                        &vec![b'p'; data],
                    );
                    if let Some(r) = p.recv_tcp(34000, port, ms(600))
                        && r.flags.0 & 0x12 == 0x12
                    {
                        p.tcp(ip, 34000, port, "R", r.ack, 0, 0, &[], &[]);
                        p.listen(ms(20));
                    }
                });
            }
        }
    }
}

fn icmp_scenarios(l: &mut List) {
    for v6 in [false, true] {
        let f = if v6 { 6 } else { 4 };
        let echo_kind: u8 = if v6 { 128 } else { 8 };
        let echoes: [(&str, u8, u8, bool, usize); 7] = [
            // name, code, tos, df, size
            ("echo", 0, 0, true, 32),
            ("echo-code9", 9, 0, true, 32),
            ("echo-tos", 0, 0x04, true, 32),
            ("echo-nodf", 0, 0, false, 32),
            ("echo-empty", 0, 0, true, 0),
            ("echo-big", 0, 0, true, 1400),
            ("echo-big-nodf", 0, 0, false, 1400),
        ];
        for (name, code, tos, df, size) in echoes {
            if v6 && name.ends_with("nodf") {
                continue;
            }
            l.add(format!("icmp{f}/{name}"), v6, Group::Short, move |p| {
                let data: Vec<u8> = (0..size).map(|i| i as u8).collect();
                let ip = Ip {
                    tos,
                    df,
                    ..Ip::default()
                };
                p.icmp(ip, echo_kind, code, [0x12, 0x34, 0, 1], &data);
                p.listen(ms(400));
            });
        }
        l.add(format!("icmp{f}/echo-series"), v6, Group::Short, |p| {
            for n in 0..8u16 {
                p.echo(Ip::default(), n, 16);
                p.listen(ms(20));
            }
            p.listen(ms(200));
        });
        for (name, size, tos, df) in [
            ("closed-4", 4usize, 0u8, true),
            ("closed-300", 300, 0, true),
            ("closed-1400", 1400, 0, true),
            ("closed-tos", 16, 0x08, true),
            ("closed-tos-ce", 16, 0x0f, true),
            ("closed-nodf", 16, 0, false),
        ] {
            if v6 && name.ends_with("nodf") {
                continue;
            }
            l.add(format!("udp{f}/{name}"), v6, Group::Short, move |p| {
                let ip = Ip {
                    tos,
                    df,
                    ..Ip::default()
                };
                p.udp(ip, 35000, CLOSED_UDP, &vec![b'u'; size]);
                p.listen(ms(400));
            });
        }
        l.add(format!("udp{f}/closed-series"), v6, Group::Short, |p| {
            for n in 0..4u16 {
                p.udp(Ip::default(), 35000 + n, CLOSED_UDP, b"series");
                p.listen(ms(50));
            }
            p.listen(ms(200));
        });
        l.add(format!("udp{f}/echo"), v6, Group::Short, |p| {
            for n in 0..4u16 {
                p.udp(Ip::default(), 35100 + n, ECHO, b"echo me");
                p.listen(ms(50));
            }
            p.udp(
                Ip {
                    tos: 0x10,
                    ..Ip::default()
                },
                35200,
                ECHO,
                b"tos",
            );
            p.listen(ms(200));
        });
        l.add(format!("udp{f}/echo-big"), v6, Group::Short, |p| {
            p.udp(Ip::default(), 35300, ECHO, &vec![b'e'; 1400]);
            p.listen(ms(300));
        });
    }
    for (name, kind) in [
        ("timestamp", 13u8),
        ("netmask", 17),
        ("info", 15),
        ("router-solicit", 10),
    ] {
        l.add(format!("icmp4/{name}"), false, Group::Short, move |p| {
            p.icmp(
                Ip::default(),
                kind,
                0,
                [0x12, 0x34, 0, 1],
                if kind == 13 { &[0; 12] } else { &[0; 4] },
            );
            p.listen(ms(400));
        });
    }
    l.add("icmp4/timestamp-tos", false, Group::Short, |p| {
        let ip = Ip {
            tos: 0x10,
            ..Ip::default()
        };
        p.icmp(ip, 13, 0, [0x12, 0x34, 0, 2], &[0; 12]);
        p.listen(ms(400));
    });
    l.add("icmp4/protocol", false, Group::Short, |p| {
        p.send(Ip::default(), 200, &[0x55; 40]);
        p.listen(ms(400));
    });
    l.add("icmp6/next-header", true, Group::Short, |p| {
        p.send(Ip::default(), 200, &[0x55; 40]);
        p.listen(ms(400));
    });
    // Extension headers: an unknown option of each action class, and a routing header.
    for (name, header, body) in [
        ("opt-skip", ipv6::next::HOP_BY_HOP, [0x3e, 4, 0, 0, 0, 0]),
        ("opt-discard", ipv6::next::HOP_BY_HOP, [0x7e, 4, 0, 0, 0, 0]),
        ("opt-problem", ipv6::next::HOP_BY_HOP, [0xbe, 4, 0, 0, 0, 0]),
        ("dopt-problem", ipv6::next::DEST_OPTS, [0xfe, 4, 0, 0, 0, 0]),
        ("routing", ipv6::next::ROUTING, [2, 1, 0, 0, 0, 0]),
    ] {
        l.add(format!("icmp6/{name}"), true, Group::Short, move |p| {
            let echo = p.icmp_message(128, 0, [0x12, 0x34, 0, 1], b"behind a header");
            let mut payload = vec![58, 0];
            payload.extend_from_slice(&body);
            payload.extend_from_slice(&echo);
            p.send(Ip::default(), header, &payload);
            p.listen(ms(400));
        });
    }
}

fn rate_scenarios(l: &mut List) {
    for v6 in [false, true] {
        let f = if v6 { 6 } else { 4 };
        l.add(format!("rate{f}/unreach-burst"), v6, Group::Alone, |p| {
            std::thread::sleep(SEC);
            for n in 0..30u16 {
                p.udp(Ip::default(), 36000 + n, CLOSED_UDP, b"burst");
                p.listen(ms(2));
            }
            p.listen(SEC);
        });
        l.add(format!("rate{f}/unreach-steady"), v6, Group::Alone, |p| {
            std::thread::sleep(SEC);
            for n in 0..40u16 {
                p.udp(Ip::default(), 36500 + n, CLOSED_UDP, b"steady");
                p.listen(ms(200));
            }
            p.listen(SEC);
        });
        // Faster than any limit refills: the answers count the burst and the rate.
        l.add(format!("rate{f}/unreach-flood"), v6, Group::Alone, |p| {
            std::thread::sleep(SEC);
            for n in 0..150u16 {
                p.udp(Ip::default(), 37500 + n, CLOSED_UDP, b"flood");
                p.listen(ms(5));
            }
            p.listen(SEC);
        });
        l.add(format!("rate{f}/echo"), v6, Group::Alone, |p| {
            std::thread::sleep(SEC);
            for n in 0..60u16 {
                p.echo(Ip::default(), n, 8);
                p.listen(ms(2));
            }
            p.listen(SEC);
        });
        l.add(format!("rate{f}/rst"), v6, Group::Alone, |p| {
            std::thread::sleep(SEC);
            for n in 0..30u16 {
                p.tcp(
                    Ip::default(),
                    37000 + n,
                    CLOSED,
                    "S",
                    100,
                    0,
                    1024,
                    &[],
                    &[],
                );
                p.listen(ms(2));
            }
            p.listen(ms(500));
        });
    }
}

/// An echo request as an upper-layer message of `8 + size` bytes.
fn echo_message(p: &mut Peer, size: usize) -> Vec<u8> {
    let data: Vec<u8> = (0..size).map(|i| i as u8).collect();
    let kind = if p.v6() { 128 } else { 8 };
    p.icmp_message(kind, 0, [0x12, 0x34, 0, 1], &data)
}

fn fragment_scenarios(l: &mut List) {
    for v6 in [false, true] {
        let f = if v6 { 6 } else { 4 };
        // (name, pieces): each piece is (from, to, more) of a 112-byte message.
        type Pieces = &'static [(usize, usize, bool)];
        let plans: [(&str, Pieces); 8] = [
            ("two", &[(0, 40, true), (40, 112, false)]),
            ("reverse", &[(40, 112, false), (0, 40, true)]),
            ("three", &[(0, 40, true), (80, 112, false), (40, 80, true)]),
            (
                "duplicate",
                &[(0, 40, true), (0, 40, true), (40, 112, false)],
            ),
            ("overlap", &[(0, 48, true), (40, 112, false)]),
            ("overlap-late", &[(40, 112, false), (0, 48, true)]),
            ("tiny", &[(0, 8, true), (8, 112, false)]),
            ("odd", &[(0, 13, true), (8, 112, false)]),
        ];
        for (name, plan) in plans {
            let plan = plan.to_vec();
            l.add(format!("frag{f}/{name}"), v6, Group::Short, move |p| {
                let m = echo_message(p, 104);
                for (from, to, more) in &plan {
                    let data = &m[*from..*to];
                    if p.v6() {
                        p.fragment6(77, 58, data, *from, *more);
                    } else {
                        p.fragment4(77, 1, data, *from, *more);
                    }
                    p.listen(ms(5));
                }
                p.listen(ms(400));
            });
        }
        let wait = Duration::from_secs(if v6 { 66 } else { 36 });
        for (name, from, to, more) in [
            ("timeout-first", 0usize, 40usize, true),
            ("timeout-rest", 40, 112, false),
        ] {
            l.add(format!("frag{f}/{name}"), v6, Group::Long, move |p| {
                let m = echo_message(p, 104);
                if p.v6() {
                    p.fragment6(78, 58, &m[from..to], from, more);
                } else {
                    p.fragment4(78, 1, &m[from..to], from, more);
                }
                p.listen(wait);
            });
        }
    }
    l.add("frag6/atomic", true, Group::Short, |p| {
        let m = echo_message(p, 32);
        p.fragment6(79, 58, &m, 0, false);
        p.listen(ms(400));
    });
    // A first fragment that cannot hold the upper-layer header (RFC 7112).
    l.add("frag6/short-tcp", true, Group::Short, |p| {
        let segment = tcp::build(
            &tcp::TcpOut {
                src_port: 38000,
                dst_port: OPEN,
                seq: 1,
                ack: 0,
                x2: 0,
                flags: tcp::TcpFlags(2),
                window: 1024,
                urgent: 0,
                options: &[],
                payload: &[],
            },
            p.src,
            p.dst,
        );
        p.fragment6(80, 6, &segment[..8], 0, true);
        p.listen(ms(400));
    });
    l.add("frag6/short-udp", true, Group::Short, |p| {
        p.fragment6(81, 17, &[], 0, true);
        p.listen(ms(400));
    });
    l.add("frag6/oversize-odd", true, Group::Short, |p| {
        let m = echo_message(p, 32);
        p.fragment6(82, 58, &m[..13], 0, true);
        p.listen(ms(400));
    });
}

/// Whether an echo of `size` bytes comes back in fragments shows what path MTU is remembered.
fn probe_path(p: &mut Peer, seq: u16, size: usize) {
    p.echo(Ip::default(), seq, size);
    p.listen(ms(300));
}

fn pmtu_scenarios(l: &mut List) {
    for v6 in [false, true] {
        let f = if v6 { 6 } else { 4 };
        let plans: &[(&str, &[u32])] = if v6 {
            &[
                ("echo-1280", &[1280]),
                ("echo-1400-then-1300", &[1400, 1300, 1450]),
                ("echo-low", &[1000]),
                ("echo-zero", &[0]),
            ]
        } else {
            &[
                ("echo-1000", &[1000]),
                ("echo-800-then-1200", &[800, 1200, 700]),
                ("echo-552", &[552]),
                ("echo-300", &[300]),
                ("echo-zero", &[0]),
            ]
        };
        for (name, mtus) in plans {
            let mtus = mtus.to_vec();
            l.add(format!("pmtu{f}/{name}"), v6, Group::Short, move |p| {
                p.echo(Ip::default(), 1, 1400);
                let Some(reply) = p.recv(ms(500)) else {
                    return;
                };
                for (n, mtu) in mtus.iter().enumerate() {
                    p.too_big(*mtu, &reply, 548);
                    p.listen(ms(50));
                    probe_path(p, 2 + n as u16, 1400);
                }
            });
        }
        l.add(format!("pmtu{f}/udp"), v6, Group::Short, |p| {
            let ip = Ip::default();
            p.udp(ip, 39000, ECHO, &vec![b'm'; 1400]);
            let Some(reply) = p.recv(ms(500)) else {
                return;
            };
            p.too_big(1300, &reply, 548);
            p.listen(ms(50));
            p.udp(ip, 39000, ECHO, &vec![b'm'; 1400]);
            p.listen(ms(300));
            probe_path(p, 9, 1400);
        });
        l.add(format!("pmtu{f}/udp-unsent"), v6, Group::Short, |p| {
            // A report quoting a datagram the system never sent, from its open port.
            let fake = {
                let d = udp::build(ECHO, 39999, &[b'x'; 1400], p.dst, p.src);
                reversed(p, 17, &d)
            };
            p.too_big(1300, &fake, 548);
            p.listen(ms(50));
            probe_path(p, 9, 1400);
        });
        if !v6 {
            // A report below the floor, then a datagram of a service: how it is split and
            // whether it still says "do not fragment".
            l.add("pmtu4/udp-below-floor", v6, Group::Short, |p| {
                let fake = {
                    let d = udp::build(ECHO, 39999, &[b'x'; 1400], p.dst, p.src);
                    reversed(p, 17, &d)
                };
                p.too_big(300, &fake, 548);
                p.listen(ms(50));
                p.udp(Ip::default(), 39001, ECHO, &vec![b'm'; 1400]);
                p.listen(ms(300));
            });
        }
        l.add(format!("pmtu{f}/echo-unsent"), v6, Group::Short, |p| {
            let fake = {
                let kind = if p.v6() { 129 } else { 0 };
                let m = from_target(p, kind, &[0x12; 1400]);
                let protocol = if p.v6() { 58 } else { 1 };
                reversed(p, protocol, &m)
            };
            p.too_big(1300, &fake, 548);
            p.listen(ms(50));
            probe_path(p, 9, 1400);
        });
        l.add(format!("pmtu{f}/short-quote"), v6, Group::Short, |p| {
            p.echo(Ip::default(), 1, 1400);
            let Some(reply) = p.recv(ms(500)) else {
                return;
            };
            let quote = if p.v6() { 48 } else { 28 };
            p.too_big(1300, &reply, quote);
            p.listen(ms(50));
            probe_path(p, 2, 1400);
        });
        l.add(format!("pmtu{f}/tcp"), v6, Group::Short, move |p| {
            pmtu_tcp(p, if v6 { 1300 } else { 1000 });
        });
        for (name, ahead) in [("tcp-at-next", 0u32), ("tcp-beyond", 5000)] {
            l.add(format!("pmtu{f}/{name}"), v6, Group::Short, move |p| {
                let Some(mut c) = Client::open(p, 39100, OPEN, LINUX, 65535) else {
                    return;
                };
                c.data(p, b"W 100\n");
                c.drain(p, ms(150), SEC, 1);
                // Nothing is in flight: quote a segment at (or past) the next byte to come.
                let s = tcp::build(
                    &tcp::TcpOut {
                        src_port: OPEN,
                        dst_port: c.sport,
                        seq: c.rcv.wrapping_add(ahead),
                        ack: c.nxt,
                        x2: 0,
                        flags: tcp::TcpFlags(0x10),
                        window: 500,
                        urgent: 0,
                        options: &[],
                        payload: &[b'q'; 1000],
                    },
                    p.dst,
                    p.src,
                );
                let fake = reversed(p, 6, &s);
                p.too_big(1300, &fake, 548);
                p.listen(ms(50));
                probe_path(p, 2, 1400);
                c.reset(p);
            });
        }
    }
}

/// An IP packet as the system would have sent it to us.
fn reversed(p: &Peer, protocol: u8, payload: &[u8]) -> Vec<u8> {
    use rsh_netstack::wire::ipv4;
    match (p.src, p.dst) {
        (IpAddr::V4(src), IpAddr::V4(dst)) => ipv4::build(
            &ipv4::Ipv4Out {
                tos: 0,
                id: 0,
                df: true,
                ttl: 64,
                protocol,
                src: dst,
                dst: src,
            },
            payload,
        ),
        _ => ipv6::build(
            &ipv6::Ipv6Out {
                traffic_class: 0,
                flow_label: 0,
                next_header: protocol,
                hop_limit: 64,
                src: p.dst6(),
                dst: p.src6(),
            },
            payload,
        ),
    }
}

/// An ICMP echo reply as the system would have built it.
fn from_target(p: &Peer, kind: u8, data: &[u8]) -> Vec<u8> {
    use rsh_netstack::wire::{icmp, icmp6};
    if p.v6() {
        icmp6::build(p.dst6(), p.src6(), kind, 0, [0x12, 0x34, 0, 1], data)
    } else {
        icmp::build(kind, 0, [0x12, 0x34, 0, 1], data)
    }
}

/// Lowers the path MTU while data is in flight, then opens a second connection.
fn pmtu_tcp(p: &mut Peer, mtu: u32) {
    let Some(mut c) = Client::open(p, 39200, OPEN, LINUX, 65535) else {
        return;
    };
    c.data(p, b"W 12000\n");
    // Take the first flight without acknowledging it.
    let flight = p.listen(ms(120));
    let quoted = flight
        .iter()
        .filter_map(|x| p.tcp_of(x))
        .find(|r| r.payload > 1000);
    let Some(quoted) = quoted else {
        return;
    };
    p.too_big(mtu, &quoted.packet, 548);
    c.drain(p, ms(400), Duration::from_secs(4), 1);
    c.reset(p);
    let mut second = Client::new(39201, OPEN);
    second.window = 65535;
    if second.syn(p, LINUX).is_some() {
        second.ack(p);
        second.data(p, b"W 3000\n");
        second.drain(p, ms(200), SEC, 1);
        second.reset(p);
    }
}

fn data_scenarios(l: &mut List) {
    // (name, peer options, peer window, command, acknowledge every n-th)
    let plans: [(&str, &str, u16, &str, usize); 16] = [
        ("w100", LINUX, 65535, "W 100\n", 1),
        ("push-writes", LINUX, 65535, "M 100 5 60\n", 1),
        ("push-burst", LINUX, 65535, "M 100 30 0\n", 1),
        ("push-blocks", LINUX, 65535, "M 4000 8 0\n", 2),
        ("push-large", LINUX, 65535, "W 40000\n", 1),
        ("push-large-2", LINUX, 65535, "W 40000\n", 2),
        ("push-smallwin", "mss1460,sack,ts", 8000, "W 24000\n", 1),
        (
            "push-mss536",
            "mss536,sack,ts,nop,ws7",
            65535,
            "W 16000\n",
            2,
        ),
        (
            "push-mss1460-nots",
            "mss1460,nop,nop,sack,nop,ws7",
            65535,
            "W 16000\n",
            2,
        ),
        ("bulk", LINUX, 65535, "W 300000\n", 2),
        ("push-win14600", "mss1460,sack,ts", 14600, "W 40000\n", 1),
        ("push-win29200", "mss1460,sack,ts", 29200, "W 40000\n", 1),
        (
            "push-win65535-nows",
            "mss1460,sack,ts",
            65535,
            "W 120000\n",
            1,
        ),
        ("push-writes-3000", LINUX, 65535, "M 3000 6 40\n", 1),
        ("push-writes-20000", LINUX, 65535, "M 20000 3 40\n", 1),
        ("swallow", LINUX, 300, "W 1000\n", 1),
    ];
    for v6 in [false, true] {
        let f = if v6 { 6 } else { 4 };
        for (name, spec, window, command, every) in plans {
            if v6 && !matches!(name, "w100" | "push-large" | "push-writes") {
                continue;
            }
            l.add(format!("data{f}/{name}"), v6, Group::Alone, move |p| {
                let Some(mut c) = Client::open(p, 42000, OPEN, spec, window) else {
                    return;
                };
                c.data(p, command.as_bytes());
                c.drain(p, ms(300), Duration::from_secs(5), every);
                c.reset(p);
            });
        }
    }
    // A peer that names no MSS shows the size assumed for it.
    l.add("data4/nomss", false, Group::Alone, |p| {
        let Some(mut c) = Client::open(p, 42300, OPEN, "sack,ts", 65535) else {
            return;
        };
        c.data(p, b"W 3000\n");
        c.drain(p, ms(300), Duration::from_secs(5), 1);
        c.reset(p);
    });
    // The first flight: nothing is acknowledged for a while.
    l.add("data4/flight", false, Group::Alone, |p| {
        let Some(mut c) = Client::open(p, 42100, OPEN, LINUX, 65535) else {
            return;
        };
        c.data(p, b"W 60000\n");
        let first = p.listen(ms(120));
        for r in first.iter().filter_map(|x| p.tcp_of(x)) {
            c.note(&r);
        }
        p.notes
            .insert("first_flight_packets".into(), first.len().to_string());
        c.ack(p);
        c.drain(p, ms(300), Duration::from_secs(5), 1);
        c.reset(p);
    });
    // Loss: the first data segment is never seen; later ones are selectively acknowledged.
    l.add("data4/loss", false, Group::Alone, |p| {
        let Some(mut c) = Client::open(p, 42200, OPEN, LINUX, 65535) else {
            return;
        };
        c.data(p, b"W 14000\n");
        let flight: Vec<_> = p
            .listen(ms(120))
            .iter()
            .filter_map(|x| p.tcp_of(x))
            .filter(|r| r.payload > 0)
            .collect();
        if flight.len() < 3 {
            return;
        }
        let first_end = flight[0].seq.wrapping_add(flight[0].payload as u32);
        for r in flight.iter().skip(1).take(6) {
            let mut o = options("nop,nop,ts", c.tsval(), c.their_ts);
            o.extend_from_slice(&[1, 1, 5, 10]);
            o.extend_from_slice(&first_end.to_be_bytes());
            o.extend_from_slice(&r.seq.wrapping_add(r.payload as u32).to_be_bytes());
            c.segment(p, "A", c.nxt, c.rcv, &o, &[]);
            p.listen(ms(5));
        }
        c.drain(p, ms(500), Duration::from_secs(3), 1);
        c.reset(p);
    });
}

fn ack_scenarios(l: &mut List) {
    // Small segments the application reads and does not answer.
    l.add("ack/sparse", false, Group::Alone, |p| {
        let Some(mut c) = Client::open(p, 43000, OPEN, LINUX, 65535) else {
            return;
        };
        for _ in 0..24 {
            c.data(p, b"x\n");
            c.drain(p, ms(300), ms(400), 0);
        }
        c.reset(p);
    });
    l.add("ack/quick", false, Group::Alone, |p| {
        let Some(mut c) = Client::open(p, 43100, OPEN, LINUX, 65535) else {
            return;
        };
        for _ in 0..24 {
            c.data(p, b"x\n");
            c.drain(p, ms(5), ms(8), 0);
        }
        c.drain(p, ms(400), SEC, 0);
        c.reset(p);
    });
    l.add("ack/full", false, Group::Alone, |p| {
        let Some(mut c) = Client::open(p, 43200, OPEN, LINUX, 65535) else {
            return;
        };
        for _ in 0..30 {
            c.data(p, &[b'y'; 1448]);
            c.drain(p, Duration::from_micros(500), ms(1), 0);
        }
        c.drain(p, ms(500), SEC, 0);
        c.reset(p);
    });
    l.add("ack/full-spaced", false, Group::Alone, |p| {
        let Some(mut c) = Client::open(p, 43250, OPEN, LINUX, 65535) else {
            return;
        };
        for _ in 0..24 {
            c.data(p, &[b'y'; 1448]);
            c.drain(p, ms(60), ms(70), 0);
        }
        c.drain(p, ms(500), SEC, 0);
        c.reset(p);
    });
    l.add("ack/pairs", false, Group::Alone, |p| {
        let Some(mut c) = Client::open(p, 43300, OPEN, LINUX, 65535) else {
            return;
        };
        for n in 0..20 {
            c.data(p, &[b'z'; 1000]);
            if n % 2 == 1 {
                c.drain(p, ms(150), ms(200), 0);
            }
        }
        c.drain(p, ms(500), SEC, 0);
        c.reset(p);
    });
    l.add("ack/piggyback", false, Group::Alone, |p| {
        let Some(mut c) = Client::open(p, 43400, ECHO, LINUX, 65535) else {
            return;
        };
        for _ in 0..8 {
            c.data(p, b"ping");
            c.drain(p, ms(100), ms(250), 1);
        }
        c.reset(p);
    });
    l.add("ack/delayed-echo", false, Group::Alone, |p| {
        // The answer comes after 20 ms (within the delayed-ACK time) and after 300 ms.
        let Some(mut c) = Client::open(p, 43500, OPEN, LINUX, 65535) else {
            return;
        };
        for wait in [2, 10, 20, 100, 300] {
            for _ in 0..3 {
                c.data(p, format!("D {wait} 10\n").as_bytes());
                c.drain(p, ms(500), Duration::from_secs(1), 1);
            }
        }
        c.reset(p);
    });
    for v6 in [false, true] {
        let f = if v6 { 6 } else { 4 };
        l.add(format!("ooo{f}/holes"), v6, Group::Alone, |p| {
            let Some(mut c) = Client::open(p, 43600, OPEN, LINUX, 65535) else {
                return;
            };
            let base = c.nxt;
            let block = [b'o'; 100];
            let o = c.opts();
            for offset in [100u32, 300, 500, 700, 900, 400] {
                c.segment(p, "A", base.wrapping_add(offset), c.rcv, &o, &block);
                c.drain(p, ms(40), ms(60), 0);
            }
            // A repeat, then the holes filled from the front.
            c.segment(p, "A", base.wrapping_add(300), c.rcv, &o, &block);
            c.drain(p, ms(40), ms(60), 0);
            for offset in [0u32, 200, 600, 800] {
                c.segment(p, "A", base.wrapping_add(offset), c.rcv, &o, &block);
                c.drain(p, ms(100), ms(200), 0);
            }
            // Old data again (already delivered), and data partly old.
            c.segment(p, "A", base, c.rcv, &o, &block);
            c.drain(p, ms(100), ms(200), 0);
            c.segment(p, "A", base.wrapping_add(950), c.rcv, &o, &block);
            c.drain(p, ms(300), ms(500), 0);
            c.nxt = base.wrapping_add(1050);
            c.reset(p);
        });
    }
}

fn window_scenarios(l: &mut List) {
    // The window the listener offers as data arrives and is read.
    l.add("window/grow", false, Group::Alone, |p| {
        let Some(mut c) = Client::open(p, 44000, OPEN, LINUX, 65535) else {
            return;
        };
        for _ in 0..60 {
            c.data(p, &[b'g'; 1448]);
            c.drain(p, ms(3), ms(5), 0);
        }
        c.drain(p, ms(400), SEC, 0);
        c.reset(p);
    });
    // Data to a port that never reads.
    l.add("window/fill", false, Group::Alone, |p| {
        let Some(mut c) = Client::open(p, 44100, SINK, LINUX, 65535) else {
            return;
        };
        let mut limit = c.nxt.wrapping_add(8192);
        for _ in 0..200 {
            let room = limit.wrapping_sub(c.nxt) as i32;
            if room <= 0 {
                break;
            }
            let n = (room as usize).min(1448);
            c.data(p, &vec![b'f'; n]);
            while let Some(r) = c.recv(p, ms(if room > 2896 { 2 } else { 300 })) {
                if r.flags.0 & 0x10 != 0 {
                    limit = r.ack.wrapping_add(u32::from(r.window) << 10);
                }
            }
        }
        c.drain(p, ms(600), SEC, 0);
        // A probe of the closed window.
        c.data(p, b"!");
        c.drain(p, ms(600), SEC, 0);
        c.reset(p);
    });
    // Our window is closed: the listener must probe it.
    l.add("window/zero", false, Group::Long, |p| {
        let Some(mut c) = Client::open(p, 44200, OPEN, LINUX, 65535) else {
            return;
        };
        c.window = 0;
        c.data(p, b"W 3000\n");
        for r in p.listen(Duration::from_secs(14)).iter() {
            let Some(r) = p.tcp_of(r) else {
                continue;
            };
            if r.payload == 0 && r.seq != c.rcv {
                // A probe: answer it with the window still closed.
                c.ack(p);
            }
        }
        c.window = 65535;
        c.ack(p);
        c.drain(p, ms(500), Duration::from_secs(3), 1);
        c.reset(p);
    });
}

fn retransmit_scenarios(l: &mut List) {
    for v6 in [false, true] {
        let f = if v6 { 6 } else { 4 };
        for (name, spec) in [("synack", LINUX), ("synack-nots", "mss1460")] {
            if v6 && name != "synack" {
                continue;
            }
            l.add(format!("rto{f}/{name}"), v6, Group::Long, move |p| {
                let o = options(spec, 100_000, 0);
                p.tcp(Ip::default(), 45000, OPEN, "S", 7000, 0, 64240, &o, &[]);
                p.listen(Duration::from_secs(70));
            });
        }
        l.add(format!("rto{f}/data"), v6, Group::Long, |p| {
            let Some(mut c) = Client::open(p, 45100, OPEN, LINUX, 65535) else {
                return;
            };
            c.data(p, b"W 100\n");
            p.listen(Duration::from_secs(55));
        });
        if v6 {
            continue;
        }
        // The handshake takes 600 ms: what the first retransmission time then is.
        l.add("rto4/data-slow", false, Group::Long, |p| {
            let mut c = Client::new(45200, OPEN);
            if c.syn(p, LINUX).is_none() {
                return;
            }
            std::thread::sleep(ms(600));
            c.ack(p);
            c.data(p, b"W 100\n");
            p.listen(Duration::from_secs(20));
        });
        // A steady round trip of 400 ms, then silence: the timeout shows the variance floor.
        // Without SACK there is no tail loss probe, so the first repeat is the timeout.
        l.add("rto4/data-steady", false, Group::Long, |p| {
            let Some(mut c) = Client::open(p, 45400, OPEN, "mss1460,ts", 65535) else {
                return;
            };
            for _ in 0..12 {
                c.data(p, b"W 100\n");
                c.drain(p, ms(100), ms(150), 0);
                std::thread::sleep(ms(250));
                c.ack(p);
                p.listen(ms(20));
            }
            c.data(p, b"W 100\n");
            p.listen(Duration::from_secs(4));
            c.reset(p);
        });
        l.add("rto4/data-nots", false, Group::Long, |p| {
            let Some(mut c) = Client::open(p, 45300, OPEN, "mss1460", 65535) else {
                return;
            };
            c.data(p, b"W 3000\n");
            p.listen(Duration::from_secs(20));
        });
        l.add("rto4/fin", false, Group::Long, |p| {
            let Some(mut c) = Client::open(p, 45400, OPEN, LINUX, 65535) else {
                return;
            };
            c.data(p, b"C 0\n");
            p.listen(Duration::from_secs(30));
        });
    }
    // A handshake completed late: how the listener treats the retransmitted SYN.
    l.add("synrcv/syn-again", false, Group::Short, |p| {
        let o = options(LINUX, 100_000, 0);
        p.tcp(Ip::default(), 46000, OPEN, "S", 7000, 0, 64240, &o, &[]);
        p.listen(ms(200));
        for _ in 0..3 {
            p.tcp(Ip::default(), 46000, OPEN, "S", 7000, 0, 64240, &o, &[]);
            p.listen(ms(100));
        }
        p.listen(ms(1200));
        p.tcp(Ip::default(), 46000, OPEN, "R", 7001, 0, 0, &[], &[]);
    });
}

/// What the listener does with each unacceptable segment in SYN-RECEIVED.
fn half_open_scenarios(l: &mut List) {
    // name, flags, seq offset from the next expected, ack offset from the right one, data
    let plans: [(&str, &str, i32, i32, usize); 12] = [
        ("bad-ack", "A", 0, 7, 0),
        ("old-ack", "A", 0, -1, 0),
        ("old-seq", "A", -1, 0, 0),
        ("far-seq", "A", 1_000_000, 0, 0),
        ("new-syn", "S", 100, 0, 0),
        ("rst-exact", "R", 0, 0, 0),
        ("rst-inwindow", "R", 10, 0, 0),
        ("rst-outside", "R", 1_000_000, 0, 0),
        ("fin", "FA", 0, 0, 0),
        ("data", "PA", 0, 0, 10),
        ("future-data", "PA", 100, 0, 10),
        ("synack", "SA", 0, 0, 0),
    ];
    for (name, flags, seq, ack, data) in plans {
        l.add(format!("synrcv/{name}"), false, Group::Short, move |p| {
            let mut c = Client::new(46100, OPEN);
            let Some(r) = c.syn(p, LINUX) else {
                return;
            };
            let o = if flags == "S" {
                options(LINUX, c.tsval(), 0)
            } else {
                c.opts()
            };
            let seq = c.nxt.wrapping_add_signed(seq);
            let ack = r.seq.wrapping_add(1).wrapping_add_signed(ack);
            c.segment(p, flags, seq, ack, &o, &vec![b'h'; data]);
            p.listen(ms(300));
            // Is it still there? Complete the handshake properly and send a command.
            let o = c.opts();
            c.segment(p, "PA", c.nxt, r.seq.wrapping_add(1), &o, b"W 1\n");
            p.listen(ms(300));
            c.nxt = c.nxt.wrapping_add(4);
            c.reset(p);
        });
    }
}

/// Unacceptable segments on an established connection, and how often they are answered.
fn challenge_scenarios(l: &mut List) {
    // name, flags, seq offset, ack offset, data
    let plans: [(&str, &str, i32, i32, usize); 10] = [
        ("rst-inwindow", "R", 100, 0, 0),
        ("rst-outside", "R", 3_000_000, 0, 0),
        ("syn-inwindow", "S", 100, 0, 0),
        ("syn-outside", "S", 3_000_000, 0, 0),
        ("ack-outside", "A", 3_000_000, 0, 0),
        ("data-outside", "PA", 3_000_000, 0, 10),
        ("data-old", "PA", -10, 0, 10),
        ("ack-future", "A", 0, 100_000, 0),
        ("ack-old", "A", 0, -300_000, 0),
        ("data-future-ack", "PA", 0, 100_000, 10),
    ];
    for v6 in [false, true] {
        let f = if v6 { 6 } else { 4 };
        for (name, flags, seq, ack, data) in plans {
            if v6 && !matches!(name, "rst-inwindow" | "ack-outside") {
                continue;
            }
            l.add(format!("challenge{f}/{name}"), v6, Group::Short, move |p| {
                let Some(mut c) = Client::open(p, 47000, OPEN, LINUX, 65535) else {
                    return;
                };
                c.data(p, b"W 1\n");
                c.drain(p, ms(100), ms(300), 1);
                let seq = c.nxt.wrapping_add_signed(seq);
                let ack = c.rcv.wrapping_add_signed(ack);
                let o = c.opts();
                // Ten at once, then one every 200 ms.
                for _ in 0..10 {
                    c.segment(p, flags, seq, ack, &o, &vec![b'c'; data]);
                    p.listen(ms(10));
                }
                for _ in 0..8 {
                    p.listen(ms(200));
                    c.segment(p, flags, seq, ack, &o, &vec![b'c'; data]);
                }
                p.listen(ms(700));
                // Still alive?
                c.data(p, b"W 1\n");
                c.drain(p, ms(100), ms(300), 1);
                c.reset(p);
            });
        }
    }
    l.add("reset/exact", false, Group::Short, |p| {
        let Some(mut c) = Client::open(p, 47100, OPEN, LINUX, 65535) else {
            return;
        };
        c.reset(p);
        p.listen(ms(100));
        c.data(p, b"W 1\n");
        p.listen(ms(300));
    });
    l.add("reset/abort", false, Group::Short, |p| {
        let Some(mut c) = Client::open(p, 47200, OPEN, LINUX, 65535) else {
            return;
        };
        c.data(p, b"A\n");
        p.listen(ms(300));
    });
    l.add("reset/abort-data", false, Group::Short, |p| {
        let Some(mut c) = Client::open(p, 47300, OPEN, LINUX, 65535) else {
            return;
        };
        c.data(p, b"W 5\n");
        c.drain(p, ms(100), ms(300), 1);
        c.data(p, b"A\n");
        p.listen(ms(300));
    });
}

fn close_scenarios(l: &mut List) {
    for v6 in [false, true] {
        let f = if v6 { 6 } else { 4 };
        // We close first.
        l.add(format!("fin{f}/peer-first"), v6, Group::Short, |p| {
            let Some(mut c) = Client::open(p, 48000, OPEN, LINUX, 65535) else {
                return;
            };
            // Time for the listener to take the connection and wait for data.
            p.listen(ms(100));
            c.fin(p);
            c.drain(p, ms(300), SEC, 1);
            // The connection is gone on both sides.
            c.ack(p);
            p.listen(ms(300));
        });
        // The listener closes first, then we do.
        l.add(format!("fin{f}/listener-first"), v6, Group::Short, |p| {
            let Some(mut c) = Client::open(p, 48100, OPEN, LINUX, 65535) else {
                return;
            };
            c.data(p, b"C 100\n");
            c.drain(p, ms(200), SEC, 1);
            c.fin(p);
            c.drain(p, ms(300), SEC, 0);
            // TIME-WAIT: our FIN again, a reset, a new SYN.
            let o = c.opts();
            c.segment(p, "FA", c.nxt.wrapping_sub(1), c.rcv, &o, &[]);
            p.listen(ms(300));
            c.segment(p, "A", c.nxt, c.rcv, &o, &[]);
            p.listen(ms(300));
            let mut again = Client::new(48100, OPEN);
            again.iss = c.nxt.wrapping_add(100_000);
            // A later timestamp, as a real peer's clock would give: an earlier one is
            // refused as an old duplicate.
            again.base_ts = c.base_ts.wrapping_add(60_000);
            if again.syn(p, LINUX).is_some() {
                again.reset(p);
            }
            p.listen(ms(300));
        });
    }
    l.add("fin4/with-data", false, Group::Short, |p| {
        let Some(mut c) = Client::open(p, 48200, OPEN, LINUX, 65535) else {
            return;
        };
        let o = c.opts();
        c.segment(p, "FPA", c.nxt, c.rcv, &o, b"W 100\n");
        c.nxt = c.nxt.wrapping_add(7);
        c.drain(p, ms(300), SEC, 1);
    });
    l.add("fin4/then-data", false, Group::Short, |p| {
        let Some(mut c) = Client::open(p, 48300, ECHO, LINUX, 65535) else {
            return;
        };
        c.fin(p);
        c.drain(p, ms(200), SEC, 0);
        // Data beyond our FIN.
        c.data(p, b"late");
        p.listen(ms(300));
        c.reset(p);
    });
    l.add("fin4/half-close", false, Group::Short, |p| {
        let Some(mut c) = Client::open(p, 48400, OPEN, LINUX, 65535) else {
            return;
        };
        c.data(p, b"S\n");
        c.drain(p, ms(200), SEC, 1);
        c.data(p, b"x\n");
        c.drain(p, ms(300), SEC, 0);
        c.data(p, b"A\n");
        p.listen(ms(300));
    });
    l.add("fin4/unread", false, Group::Short, |p| {
        let Some(mut c) = Client::open(p, 48500, OPEN, LINUX, 65535) else {
            return;
        };
        c.data(p, b"H 500\nQ\n");
        p.listen(ms(100));
        c.data(p, b"never read");
        p.listen(ms(800));
    });
    l.add("fin4/data-after-close", false, Group::Short, |p| {
        let Some(mut c) = Client::open(p, 48600, OPEN, LINUX, 65535) else {
            return;
        };
        c.data(p, b"C 0\n");
        c.drain(p, ms(200), SEC, 1);
        c.data(p, b"too late");
        p.listen(ms(300));
    });
    l.add("fin4/rst-timewait", false, Group::Short, |p| {
        let Some(mut c) = Client::open(p, 48700, OPEN, LINUX, 65535) else {
            return;
        };
        c.data(p, b"C 0\n");
        c.drain(p, ms(200), SEC, 1);
        c.fin(p);
        c.drain(p, ms(200), SEC, 0);
        c.reset(p);
        p.listen(ms(200));
        let o = c.opts();
        c.segment(p, "FA", c.nxt.wrapping_sub(1), c.rcv, &o, &[]);
        p.listen(ms(300));
    });
    // How long TIME-WAIT and FIN-WAIT-2 last.
    // A retransmitted FIN restarts TIME-WAIT, so each wait is its own connection.
    for (name, wait) in [("timewait-early", 55u64), ("timewait-late", 66)] {
        l.add(format!("fin4/{name}"), false, Group::Long, move |p| {
            let Some(mut c) = Client::open(p, 48800, OPEN, LINUX, 65535) else {
                return;
            };
            c.data(p, b"C 0\n");
            c.drain(p, ms(200), SEC, 1);
            c.fin(p);
            c.drain(p, ms(200), SEC, 0);
            // Our FIN again: acknowledged while TIME-WAIT lasts, reset afterwards.
            std::thread::sleep(Duration::from_secs(wait));
            let o = c.opts();
            c.segment(p, "FA", c.nxt.wrapping_sub(1), c.rcv, &o, &[]);
            p.listen(ms(300));
        });
    }
    for (name, wait) in [("finwait2-early", 30u64), ("finwait2-late", 75)] {
        l.add(format!("fin4/{name}"), false, Group::Long, move |p| {
            let Some(mut c) = Client::open(p, 48900, OPEN, LINUX, 65535) else {
                return;
            };
            c.data(p, b"C 0\n");
            // Long enough for the FIN of a slow listener: it has to be acknowledged.
            c.drain(p, ms(900), 3 * SEC, 1);
            std::thread::sleep(Duration::from_secs(wait));
            c.ack(p);
            p.listen(ms(300));
            c.fin(p);
            c.drain(p, ms(300), SEC, 0);
        });
    }
}

/// The conversations with an application that turns keep-alives on.
pub fn keepalive() -> Vec<Scenario> {
    let mut l = List(Vec::new());
    l.add("keepalive/unanswered", false, Group::Long, |p| {
        let Some(mut c) = Client::open(p, 49000, OPEN, LINUX, 65535) else {
            return;
        };
        c.data(p, b"K 2 1 3\n");
        c.drain(p, ms(100), ms(300), 1);
        p.listen(Duration::from_secs(9));
    });
    l.add("keepalive/answered", false, Group::Long, |p| {
        let Some(mut c) = Client::open(p, 49100, OPEN, LINUX, 65535) else {
            return;
        };
        c.data(p, b"K 2 1 3\n");
        c.drain(p, ms(100), ms(300), 1);
        for _ in 0..3 {
            if p.recv_tcp(c.sport, c.dport, Duration::from_secs(4))
                .is_some()
            {
                c.ack(p);
            }
        }
        c.reset(p);
    });
    l.0
}

fn urgent_scenarios(l: &mut List) {
    for (name, urgent) in [
        ("middle", 3u16),
        ("end", 6),
        ("first", 1),
        ("past", 40),
        ("zero", 0),
    ] {
        l.add(format!("urgent/{name}"), false, Group::Short, move |p| {
            let Some(mut c) = Client::open(p, 49500, ECHO, LINUX, 65535) else {
                return;
            };
            let o = c.opts();
            let flags = tcp::TcpFlags(0x38);
            p.tcp_raw(
                c.ip, c.sport, c.dport, flags, 0, c.nxt, c.rcv, c.window, urgent, &o, b"abcdef",
            );
            c.nxt = c.nxt.wrapping_add(6);
            c.drain(p, ms(300), SEC, 1);
            c.data(p, b"ghi");
            c.drain(p, ms(300), SEC, 1);
            c.reset(p);
        });
    }
}

fn active_scenarios(l: &mut List) {
    for v6 in [false, true] {
        let f = if v6 { 6 } else { 4 };
        l.add(format!("active{f}/connect"), v6, Group::Short, |p| {
            let command = format!("connect {} 4444", p.src);
            p.udp(Ip::default(), 49700, CONTROL, command.as_bytes());
            let Some(syn) = wait_syn(p, 4444) else {
                return;
            };
            let spec = LINUX;
            let tsecr = syn.options.timestamp.map_or(0, |t| t.0);
            let o = options(spec, 100_000, tsecr);
            let iss = 0x5000_0000u32;
            p.tcp(
                Ip::default(),
                4444,
                syn.sport,
                "SA",
                iss,
                syn.seq.wrapping_add(1),
                65535,
                &o,
                &[],
            );
            let mut c = Client::new(4444, syn.sport);
            c.ts = syn.options.timestamp.is_some();
            c.their_ts = tsecr;
            c.nxt = iss.wrapping_add(1);
            c.rcv = syn.seq.wrapping_add(1);
            p.listen(ms(200));
            c.data(p, b"hello");
            c.drain(p, ms(300), SEC, 1);
            c.reset(p);
        });
        l.add(format!("active{f}/unanswered"), v6, Group::Long, |p| {
            let command = format!("connect {} 4445", p.src);
            p.udp(Ip::default(), 49800, CONTROL, command.as_bytes());
            p.listen(Duration::from_secs(19));
        });
    }
}

/// The connection attempt the listener makes to `port`.
fn wait_syn(p: &mut Peer, port: u16) -> Option<super::peer::Reply> {
    for _ in 0..40 {
        let Some(x) = p.recv(ms(100)) else {
            continue;
        };
        if let Some(r) = p.tcp_of(&x)
            && r.dport == port
            && r.flags.0 & 0x02 != 0
        {
            return Some(r);
        }
    }
    None
}

fn neighbor_scenarios(l: &mut List) {
    l.add("ndp/solicit", true, Group::Short, |p| {
        neighbor_solicit(p, false, false);
    });
    l.add("ndp/unicast", true, Group::Short, |p| {
        neighbor_solicit(p, true, false);
    });
    l.add("ndp/dad", true, Group::Alone, |p| {
        neighbor_solicit(p, false, true);
    });
}

fn neighbor_solicit(p: &mut Peer, unicast: bool, dad: bool) {
    let target = p.dst6();
    let o = target.octets();
    let group = Ipv6Addr::new(
        0xff02,
        0,
        0,
        0,
        0,
        1,
        0xff00 | u16::from(o[13]),
        u16::from_be_bytes([o[14], o[15]]),
    );
    let source = if dad { Ipv6Addr::UNSPECIFIED } else { p.src6() };
    let destination = if unicast { target } else { group };
    let mut data = target.octets().to_vec();
    if !dad && p.link_ethernet() {
        data.extend_from_slice(&[1, 1, 2, 0, 0, 0, 0, 9]);
    }
    let message = rsh_netstack::wire::icmp6::build(source, destination, 135, 0, [0; 4], &data);
    let packet = ipv6::build(
        &ipv6::Ipv6Out {
            traffic_class: 0,
            flow_label: 0,
            next_header: 58,
            hop_limit: 255,
            src: source,
            dst: destination,
        },
        &message,
    );
    if dad {
        // The advertisement goes to all nodes.
        p.claim(IpAddr::V6(Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 1)));
    }
    p.raw(&packet);
    p.listen(ms(1500));
}

/// Every conversation, in the order it is run.
pub fn all() -> Vec<Scenario> {
    let mut l = List(Vec::new());
    syn_scenarios(&mut l);
    isn_scenarios(&mut l);
    probe_scenarios(&mut l);
    icmp_scenarios(&mut l);
    fragment_scenarios(&mut l);
    pmtu_scenarios(&mut l);
    data_scenarios(&mut l);
    ack_scenarios(&mut l);
    window_scenarios(&mut l);
    retransmit_scenarios(&mut l);
    half_open_scenarios(&mut l);
    challenge_scenarios(&mut l);
    close_scenarios(&mut l);
    urgent_scenarios(&mut l);
    active_scenarios(&mut l);
    neighbor_scenarios(&mut l);
    rate_scenarios(&mut l);
    super::edge::scenarios(&mut l);
    super::more::scenarios(&mut l);
    l.0
}

/// The conversations of the run with SYN cookies forced.
pub fn expiry() -> Vec<Scenario> {
    let mut l = List(Vec::new());
    for v6 in [false, true] {
        let f = if v6 { 6 } else { 4 };
        // Run with path MTU entries that live ten seconds. `renew` repeats the report after
        // seven and asks after twelve; `early` repeats it after three.
        for (name, repeat) in [("renew", 7u64), ("early", 3)] {
            l.add(format!("expiry{f}/{name}"), v6, Group::Long, move |p| {
                p.echo(Ip::default(), 1, 1400);
                let Some(reply) = p.recv(ms(500)) else {
                    return;
                };
                p.too_big(1300, &reply, 548);
                p.listen(ms(50));
                probe_path(p, 2, 1400);
                std::thread::sleep(Duration::from_secs(repeat));
                p.too_big(1300, &reply, 548);
                p.listen(ms(50));
                std::thread::sleep(Duration::from_secs(12 - repeat));
                probe_path(p, 3, 1400);
            });
        }
    }
    l.0
}

/// The conversations of a listener with SYN cookies forced.
pub fn cookies() -> Vec<Scenario> {
    let mut l = List(Vec::new());
    for v6 in [false, true] {
        let f = if v6 { 6 } else { 4 };
        for s in syns() {
            if !matches!(
                s.name,
                "linux"
                    | "nots"
                    | "mss"
                    | "none"
                    | "mss536"
                    | "mss1300"
                    | "mss9000"
                    | "mss200"
                    | "ws0"
                    | "ws14"
                    | "ecn"
                    | "nosack"
                    | "mss1440-nots"
            ) {
                continue;
            }
            l.add(
                format!("cookie{f}/{}", s.name),
                v6,
                Group::Short,
                move |p| one_syn(p, &s, 33000),
            );
        }
        l.add(format!("cookie{f}/connect"), v6, Group::Alone, |p| {
            let mut c = Client::new(33100, OPEN);
            if c.syn(p, LINUX).is_none() {
                return;
            }
            c.ack(p);
            c.data(p, b"W 3000\n");
            c.drain(p, ms(300), SEC, 1);
            c.reset(p);
        });
        l.add(format!("cookie{f}/unanswered"), v6, Group::Long, |p| {
            let o = options(LINUX, 100_000, 0);
            p.tcp(Ip::default(), 33200, OPEN, "S", 7000, 0, 64240, &o, &[]);
            p.listen(Duration::from_secs(8));
        });
    }
    super::more::cookies(&mut l);
    l.0
}
