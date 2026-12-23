//! The standard active OS-detection probe sequence, and the computation of its test values.
//!
//! Probes and test definitions follow the published description of Nmap's second-generation
//! OS detection (the six timed SYNs `SEQ`, the ECN SYN, `T2`–`T7`, the closed-UDP probe `U1`
//! and the two ICMP echoes `IE`). They were written from that documentation, not from Nmap's
//! source. For the two illustrative personas the computed lines agree field by field with what
//! Nmap 7.98 itself reported when it scanned the stack over a TUN device (see
//! `tests/fixtures/nmap-7.98-*.txt`). Of the `SCAN` line only the values that describe the
//! target are computed (`OT`, `CT`, `CU`, `PV`, `DS`, `DC`), not those that describe the
//! scanner. The purpose is to drive a stack, or a reference system in the lab, with the same
//! probes and compare the replies.
//!
//! [`passive_signature`] reads one SYN-ACK the way a passive fingerprinter does.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr};
use std::time::Duration;

use crate::stack::Stack;
use crate::wire::tcp::{self, TcpFlags, TcpOut};
use crate::wire::{icmp, ipv4, ipv6, udp};

/// Probe names.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ProbeName {
    /// One of the six sequence SYNs (1..=6).
    Seq(u8),
    /// ECN SYN.
    Ecn,
    /// TCP tests 2..=7.
    T(u8),
    /// UDP to a closed port.
    U1,
    /// ICMP echo 1 or 2.
    Ie(u8),
}

impl fmt::Display for ProbeName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ProbeName::Seq(n) => write!(f, "SEQ{n}"),
            ProbeName::Ecn => write!(f, "ECN"),
            ProbeName::T(n) => write!(f, "T{n}"),
            ProbeName::U1 => write!(f, "U1"),
            ProbeName::Ie(n) => write!(f, "IE{n}"),
        }
    }
}

/// Where to send the probes.
#[derive(Clone, Copy, Debug)]
pub struct ProbeTarget {
    /// Prober address.
    pub src: Ipv4Addr,
    /// Target address.
    pub dst: Ipv4Addr,
    /// An open TCP port.
    pub open_port: u16,
    /// A closed TCP port.
    pub closed_tcp_port: u16,
    /// A closed UDP port.
    pub closed_udp_port: u16,
    /// First source port; each TCP probe uses its own.
    pub src_port_base: u16,
    /// TTL of the probes.
    pub ttl: u8,
    /// Base of the probes' sequence numbers.
    pub seq_base: u32,
    /// Base of the probes' acknowledgment numbers.
    pub ack_base: u32,
    /// ICMP identifier of the first echo.
    pub icmp_id: u16,
}

/// One probe packet.
#[derive(Clone, Debug)]
pub struct Probe {
    /// Name.
    pub name: ProbeName,
    /// Complete IPv4 packet.
    pub packet: Vec<u8>,
    /// Delay after the previous probe.
    pub delay: Duration,
}

const TS_MAX: [u8; 10] = [8, 10, 0xff, 0xff, 0xff, 0xff, 0, 0, 0, 0];

fn seq_options(n: u8) -> (u16, Vec<u8>) {
    let mut o = Vec::new();
    let w = match n {
        1 => {
            o.extend_from_slice(&[3, 3, 10, 1, 2, 4, 0x05, 0xb4]);
            o.extend_from_slice(&TS_MAX);
            o.extend_from_slice(&[4, 2]);
            1
        }
        2 => {
            o.extend_from_slice(&[2, 4, 0x05, 0x78, 3, 3, 0, 4, 2]);
            o.extend_from_slice(&TS_MAX);
            o.push(0);
            63
        }
        3 => {
            o.extend_from_slice(&TS_MAX);
            o.extend_from_slice(&[1, 1, 3, 3, 5, 1, 2, 4, 0x02, 0x80]);
            4
        }
        4 => {
            o.extend_from_slice(&[4, 2]);
            o.extend_from_slice(&TS_MAX);
            o.extend_from_slice(&[3, 3, 10, 0]);
            4
        }
        5 => {
            o.extend_from_slice(&[2, 4, 0x02, 0x18, 4, 2]);
            o.extend_from_slice(&TS_MAX);
            o.extend_from_slice(&[3, 3, 10, 0]);
            16
        }
        _ => {
            o.extend_from_slice(&[2, 4, 0x01, 0x09, 4, 2]);
            o.extend_from_slice(&TS_MAX);
            512
        }
    };
    (w, o)
}

fn t_options(ws: u8) -> Vec<u8> {
    let mut o = vec![3, 3, ws, 1, 2, 4, 0x01, 0x09];
    o.extend_from_slice(&TS_MAX);
    o.extend_from_slice(&[4, 2]);
    o
}

#[allow(clippy::too_many_arguments)]
fn tcp_probe(
    t: &ProbeTarget,
    sport: u16,
    dport: u16,
    seq: u32,
    ack: u32,
    flags: u8,
    x2: u8,
    window: u16,
    urgent: u16,
    options: &[u8],
    df: bool,
    id: u16,
) -> Vec<u8> {
    let seg = tcp::build(
        &TcpOut {
            src_port: sport,
            dst_port: dport,
            seq,
            ack,
            x2,
            flags: TcpFlags(flags),
            window,
            urgent,
            options,
            payload: &[],
        },
        IpAddr::V4(t.src),
        IpAddr::V4(t.dst),
    );
    ipv4::build(
        &ipv4::Ipv4Out {
            tos: 0,
            id,
            df,
            ttl: t.ttl,
            protocol: ipv4::proto::TCP,
            src: t.src,
            dst: t.dst,
        },
        &seg,
    )
}

/// The probe sequence, in sending order.
pub fn standard_probes(t: &ProbeTarget) -> Vec<Probe> {
    let mut out = Vec::new();
    let sp = |i: u16| t.src_port_base.wrapping_add(i);
    for n in 1..=6u8 {
        let (w, o) = seq_options(n);
        let i = u16::from(n);
        out.push(Probe {
            name: ProbeName::Seq(n),
            packet: tcp_probe(
                t,
                sp(i),
                t.open_port,
                t.seq_base.wrapping_add(u32::from(n)),
                t.ack_base.wrapping_add(u32::from(n)),
                TcpFlags::SYN,
                0,
                w,
                0,
                &o,
                false,
                0x3000 + i,
            ),
            delay: if n == 1 {
                Duration::ZERO
            } else {
                Duration::from_millis(100)
            },
        });
    }
    // ICMP echoes.
    for n in 1..=2u8 {
        let (code, len, tos, df, seq) = if n == 1 {
            (9u8, 120usize, 0u8, true, 295u16)
        } else {
            (0, 150, 4, false, 296)
        };
        let id = t.icmp_id.wrapping_add(u16::from(n) - 1);
        let mut rest = [0u8; 4];
        rest[..2].copy_from_slice(&id.to_be_bytes());
        rest[2..].copy_from_slice(&seq.to_be_bytes());
        let msg = icmp::build(icmp::kind::ECHO_REQUEST, code, rest, &vec![0u8; len]);
        out.push(Probe {
            name: ProbeName::Ie(n),
            packet: ipv4::build(
                &ipv4::Ipv4Out {
                    tos,
                    id: 0x4000 + u16::from(n),
                    df,
                    ttl: t.ttl,
                    protocol: ipv4::proto::ICMP,
                    src: t.src,
                    dst: t.dst,
                },
                &msg,
            ),
            delay: Duration::from_millis(50),
        });
    }
    // ECN.
    out.push(Probe {
        name: ProbeName::Ecn,
        packet: tcp_probe(
            t,
            sp(7),
            t.open_port,
            t.seq_base.wrapping_add(7),
            0,
            TcpFlags::SYN | TcpFlags::ECE | TcpFlags::CWR,
            0x01,
            3,
            0xf7f5,
            &[3, 3, 10, 1, 2, 4, 0x05, 0xb4, 4, 2, 1, 1],
            false,
            0x3007,
        ),
        delay: Duration::from_millis(50),
    });
    // T2..T7: (flags, df, window, port, wscale).
    let tests: [(u8, u8, bool, u16, u16, u8); 6] = [
        (2, 0, true, 128, t.open_port, 10),
        (
            3,
            TcpFlags::SYN | TcpFlags::FIN | TcpFlags::URG | TcpFlags::PSH,
            false,
            256,
            t.open_port,
            10,
        ),
        (4, TcpFlags::ACK, true, 1024, t.open_port, 10),
        (5, TcpFlags::SYN, false, 31337, t.closed_tcp_port, 10),
        (6, TcpFlags::ACK, true, 32768, t.closed_tcp_port, 10),
        (
            7,
            TcpFlags::FIN | TcpFlags::PSH | TcpFlags::URG,
            false,
            65535,
            t.closed_tcp_port,
            15,
        ),
    ];
    for (n, flags, df, window, port, ws) in tests {
        let i = 6 + u16::from(n);
        out.push(Probe {
            name: ProbeName::T(n),
            packet: tcp_probe(
                t,
                sp(i),
                port,
                t.seq_base.wrapping_add(u32::from(i)),
                t.ack_base.wrapping_add(u32::from(i)),
                flags,
                0,
                window,
                0,
                &t_options(ws),
                df,
                0x3000 + i,
            ),
            delay: Duration::from_millis(50),
        });
    }
    // U1.
    let d = udp::build(
        sp(20),
        t.closed_udp_port,
        &[b'C'; 300],
        IpAddr::V4(t.src),
        IpAddr::V4(t.dst),
    );
    out.push(Probe {
        name: ProbeName::U1,
        packet: ipv4::build(
            &ipv4::Ipv4Out {
                tos: 0,
                id: 0x1042,
                df: false,
                ttl: t.ttl,
                protocol: ipv4::proto::UDP,
                src: t.src,
                dst: t.dst,
            },
            &d,
        ),
        delay: Duration::from_millis(50),
    });
    out
}

/// A probe and the reply it got.
#[derive(Clone, Debug)]
pub struct ProbeResult {
    /// Name.
    pub name: ProbeName,
    /// When it was sent.
    pub sent_at: Duration,
    /// The probe packet.
    pub probe: Vec<u8>,
    /// The first reply packet, if any.
    pub reply: Option<Vec<u8>>,
}

/// Sends the standard probes to a sans-IO stack, starting at `start`, and pairs each with the
/// reply it produced (the first packet sent back to the prober in response).
pub fn run_against(stack: &mut Stack, target: &ProbeTarget, start: Duration) -> Vec<ProbeResult> {
    let mut now = start;
    let mut results = Vec::new();
    for p in standard_probes(target) {
        now = now.saturating_add(p.delay);
        let actions = stack.handle_packet(now, &p.packet);
        let reply = actions
            .transmit
            .iter()
            .find(|r| is_reply_to(r, &p.packet))
            .map(|r| r.to_vec());
        results.push(ProbeResult {
            name: p.name,
            sent_at: now,
            probe: p.packet,
            reply,
        });
    }
    results
}

/// True when `reply` answers `probe` (same address pair reversed; same ports for TCP; ICMP
/// identifier for echoes; quoted datagram for errors).
pub fn is_reply_to(reply: &[u8], probe: &[u8]) -> bool {
    let (Ok(r), Ok(p)) = (ipv4::parse(reply), ipv4::parse(probe)) else {
        return false;
    };
    if r.header.src != p.header.dst || r.header.dst != p.header.src {
        return false;
    }
    match (r.header.protocol, p.header.protocol) {
        (ipv4::proto::TCP, ipv4::proto::TCP) => {
            match (tcp::parse(r.payload), tcp::parse(p.payload)) {
                (Ok(a), Ok(b)) => {
                    a.header.src_port == b.header.dst_port && a.header.dst_port == b.header.src_port
                }
                _ => false,
            }
        }
        (ipv4::proto::ICMP, ipv4::proto::ICMP) => {
            match (icmp::parse(r.payload), icmp::parse(p.payload)) {
                (Ok(a), Ok(b)) => a.kind == icmp::kind::ECHO_REPLY && a.rest == b.rest,
                _ => false,
            }
        }
        (ipv4::proto::ICMP, _) => match icmp::parse(r.payload) {
            Ok(a) => a.kind == icmp::kind::DEST_UNREACHABLE && quoted_matches(a.data, probe),
            _ => false,
        },
        _ => false,
    }
}

fn quoted_matches(quoted: &[u8], probe: &[u8]) -> bool {
    // Source/destination addresses and the first transport bytes identify the datagram.
    quoted.get(12..20) == probe.get(12..20) && quoted.get(20..24) == probe.get(20..24)
}

// ---------------------------------------------------------------------------------------------
// Passive reading of a SYN-ACK
// ---------------------------------------------------------------------------------------------

/// The signature of a SYN-ACK (an IPv4 or IPv6 packet) in the layout of p0f 3 `raw_sig`:
/// `ver:ittl+dist:olen:mss:wsize,scale:olayout:quirks:pclass`. `None` for anything else.
///
/// The window is written as `mss*N` or `mtu*N` when it is such a multiple.
pub fn passive_signature(packet: &[u8]) -> Option<String> {
    let mut quirks: Vec<&str> = Vec::new();
    let (version, ttl, ip_options, l4) = match packet.first()? >> 4 {
        4 => {
            let p = ipv4::parse(packet).ok()?;
            if p.header.protocol != ipv4::proto::TCP || p.header.is_fragment() {
                return None;
            }
            let flags = packet.get(6).copied().unwrap_or(0);
            if p.header.df() {
                quirks.push("df");
                if p.header.id != 0 {
                    quirks.push("id+");
                }
            } else if p.header.id == 0 {
                quirks.push("id-");
            }
            if p.header.tos & 3 != 0 {
                quirks.push("ecn");
            }
            if flags & 0x80 != 0 {
                quirks.push("0+");
            }
            let options = usize::from(packet.first()? & 0x0f).saturating_sub(5) * 4;
            (4u8, p.header.ttl, options, p.payload)
        }
        6 => {
            let p = ipv6::parse(packet).ok()?;
            if p.next_header != ipv6::next::TCP {
                return None;
            }
            if p.flow_label != 0 {
                quirks.push("flow");
            }
            if p.traffic_class & 3 != 0 {
                quirks.push("ecn");
            }
            (6u8, p.hop_limit, 0, p.payload)
        }
        _ => return None,
    };
    let s = tcp::parse(l4).ok()?;
    let h = s.header;
    if !h.flags.has(TcpFlags::SYN | TcpFlags::ACK) || h.flags.any(TcpFlags::RST | TcpFlags::FIN) {
        return None;
    }

    let mut layout: Vec<String> = Vec::new();
    let (mut mss, mut scale, mut bad, mut excess_scale) = (0u16, 0u8, false, false);
    let (mut own_ts_zero, mut trailing) = (false, false);
    let o = s.options;
    let mut at = 0usize;
    while let Some(&kind) = o.get(at) {
        match kind {
            0 => {
                let pad = o.get(at + 1..).unwrap_or(&[]);
                layout.push(format!("eol+{}", pad.len()));
                trailing = pad.iter().any(|b| *b != 0);
                break;
            }
            1 => {
                layout.push("nop".into());
                at += 1;
                continue;
            }
            _ => {}
        }
        let len = o.get(at + 1).copied().map(usize::from);
        let Some(body) = len.filter(|l| *l >= 2).and_then(|l| o.get(at + 2..at + l)) else {
            bad = true;
            break;
        };
        match kind {
            2 => {
                layout.push("mss".into());
                match body {
                    [a, b] => mss = u16::from_be_bytes([*a, *b]),
                    _ => bad = true,
                }
            }
            3 => {
                layout.push("ws".into());
                match body {
                    [w] => {
                        scale = *w;
                        excess_scale = *w > 14;
                    }
                    _ => bad = true,
                }
            }
            4 => layout.push("sok".into()),
            5 => layout.push("sack".into()),
            8 => {
                layout.push("ts".into());
                match body.get(..4) {
                    Some(v) => own_ts_zero = v == [0; 4],
                    None => bad = true,
                }
            }
            other => layout.push(format!("?{other}")),
        }
        at += 2 + body.len();
    }

    let ece_cwr = h.flags.any(TcpFlags::ECE | TcpFlags::CWR) || h.x2 & 1 != 0;
    if ece_cwr && !quirks.contains(&"ecn") {
        quirks.push("ecn");
    }
    for (set, quirk) in [
        (h.seq == 0, "seq-"),
        (h.ack == 0, "ack-"),
        (h.urgent != 0 && !h.flags.any(TcpFlags::URG), "uptr+"),
        (h.flags.any(TcpFlags::URG), "urgf+"),
        (h.flags.any(TcpFlags::PSH), "pushf+"),
        (own_ts_zero, "ts1-"),
        (trailing, "opt+"),
        (excess_scale, "exws"),
        (bad, "bad"),
    ] {
        if set {
            quirks.push(quirk);
        }
    }

    let initial: u8 = match ttl {
        0..=32 => 32,
        33..=64 => 64,
        65..=128 => 128,
        _ => 255,
    };
    let window = window_form(h.window, mss, layout.iter().any(|l| l == "ts"), version);
    Some(format!(
        "{version}:{ttl}+{}:{ip_options}:{mss}:{window},{scale}:{}:{}:{}",
        initial - ttl,
        layout.join(","),
        quirks.join(","),
        if s.payload.is_empty() { "0" } else { "+" },
    ))
}

fn window_form(window: u16, mss: u16, timestamps: bool, version: u8) -> String {
    let w = u32::from(window);
    let mss = u32::from(mss);
    if w == 0 || mss < 100 {
        return w.to_string();
    }
    let headers = if version == 4 { 40 } else { 60 };
    let by_mss = [
        Some(mss),
        timestamps.then(|| mss - 12),
        Some(1500 - headers),
        Some(1500 - headers - 12),
    ];
    if let Some(d) = by_mss.into_iter().flatten().find(|d| w % d == 0) {
        return format!("mss*{}", w / d);
    }
    let by_mtu = [Some(mss + headers), Some(1500)];
    if let Some(d) = by_mtu.into_iter().flatten().find(|d| w % d == 0) {
        return format!("mtu*{}", w / d);
    }
    w.to_string()
}

// ---------------------------------------------------------------------------------------------
// Test values
// ---------------------------------------------------------------------------------------------

/// One test line, for example `T1(R=Y%DF=Y%…)`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TestLine {
    /// Test name.
    pub name: String,
    /// Field names and values, in order.
    pub fields: Vec<(String, String)>,
}

impl TestLine {
    fn new(name: &str) -> Self {
        TestLine {
            name: name.to_owned(),
            fields: Vec::new(),
        }
    }

    fn put(&mut self, k: &str, v: impl Into<String>) {
        self.fields.push((k.to_owned(), v.into()));
    }

    /// Value of field `k`.
    pub fn get(&self, k: &str) -> Option<&str> {
        self.fields
            .iter()
            .find(|(n, _)| n == k)
            .map(|(_, v)| v.as_str())
    }
}

impl fmt::Display for TestLine {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}(", self.name)?;
        for (i, (k, v)) in self.fields.iter().enumerate() {
            if i > 0 {
                write!(f, "%")?;
            }
            write!(f, "{k}={v}")?;
        }
        write!(f, ")")
    }
}

/// The test lines computed from a probe run.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct OsFingerprint {
    /// Lines in order: SCAN, SEQ, OPS, WIN, ECN, T1..T7, U1, IE.
    pub lines: Vec<TestLine>,
}

impl OsFingerprint {
    /// Line by name.
    pub fn line(&self, name: &str) -> Option<&TestLine> {
        self.lines.iter().find(|l| l.name == name)
    }

    /// Field `k` of line `name`.
    pub fn value(&self, name: &str, k: &str) -> Option<&str> {
        self.line(name).and_then(|l| l.get(k))
    }
}

impl fmt::Display for OsFingerprint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for l in &self.lines {
            writeln!(f, "{l}")?;
        }
        Ok(())
    }
}

fn hex(v: impl fmt::UpperHex) -> String {
    format!("{v:X}")
}

/// nmap-style option string of a TCP options area: `M5B4NW8ST11`.
pub fn option_string(raw: &[u8]) -> String {
    let p = tcp::parse_options(raw);
    let mut s = String::new();
    for o in &p.list {
        match o.kind {
            tcp::opt::EOL => s.push('L'),
            tcp::opt::NOP => s.push('N'),
            tcp::opt::MSS if o.data.len() == 2 => {
                s.push('M');
                s.push_str(&hex(u16::from_be_bytes([o.data[0], o.data[1]])));
            }
            tcp::opt::WSCALE if o.data.len() == 1 => {
                s.push('W');
                s.push_str(&hex(o.data[0]));
            }
            tcp::opt::SACK_PERM => s.push('S'),
            tcp::opt::TIMESTAMP if o.data.len() == 8 => {
                let v = u32::from_be_bytes([o.data[0], o.data[1], o.data[2], o.data[3]]);
                let e = u32::from_be_bytes([o.data[4], o.data[5], o.data[6], o.data[7]]);
                s.push('T');
                s.push(if v == 0 { '0' } else { '1' });
                s.push(if e == 0 { '0' } else { '1' });
            }
            _ => {}
        }
    }
    s
}

fn flag_string(f: TcpFlags) -> String {
    [
        (TcpFlags::ECE, 'E'),
        (TcpFlags::URG, 'U'),
        (TcpFlags::ACK, 'A'),
        (TcpFlags::PSH, 'P'),
        (TcpFlags::RST, 'R'),
        (TcpFlags::SYN, 'S'),
        (TcpFlags::FIN, 'F'),
    ]
    .iter()
    .filter(|(b, _)| f.any(*b))
    .map(|(_, c)| *c)
    .collect()
}

/// CRC-32 (IEEE) of `data`.
pub fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xffff_ffffu32;
    for b in data {
        crc ^= u32::from(*b);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xedb8_8320 & mask);
        }
    }
    !crc
}

fn find(results: &[ProbeResult], name: ProbeName) -> Option<&ProbeResult> {
    results.iter().find(|r| r.name == name)
}

fn tcp_line(name: &str, r: Option<&ProbeResult>, hops: Option<u8>) -> TestLine {
    let mut l = TestLine::new(name);
    let reply = r.and_then(|r| r.reply.as_ref().map(|rep| (r, rep)));
    let Some((res, rep)) = reply else {
        l.put("R", "N");
        return l;
    };
    let (Ok(ip), Ok(pip)) = (ipv4::parse(rep), ipv4::parse(&res.probe)) else {
        l.put("R", "N");
        return l;
    };
    let (Ok(seg), Ok(pseg)) = (tcp::parse(ip.payload), tcp::parse(pip.payload)) else {
        l.put("R", "N");
        return l;
    };
    let h = seg.header;
    let ph = pseg.header;
    l.put("R", "Y");
    l.put("DF", if ip.header.df() { "Y" } else { "N" });
    l.put("T", hex(initial_ttl(ip.header.ttl, hops)));
    l.put("W", hex(h.window));
    let s = if h.seq == 0 {
        "Z".to_owned()
    } else if h.seq == ph.ack {
        "A".to_owned()
    } else if h.seq == ph.ack.wrapping_add(1) {
        "A+".to_owned()
    } else {
        "O".to_owned()
    };
    l.put("S", s);
    let a = if h.ack == 0 {
        "Z"
    } else if h.ack == ph.seq {
        "S"
    } else if h.ack == ph.seq.wrapping_add(1) {
        "S+"
    } else {
        "O"
    };
    l.put("A", a);
    l.put("F", flag_string(h.flags));
    l.put("O", option_string(seg.options));
    l.put(
        "RD",
        if seg.payload.is_empty() {
            "0".to_owned()
        } else {
            hex(crc32(seg.payload))
        },
    );
    let mut q = String::new();
    if h.x2 != 0 {
        q.push('R');
    }
    if h.urgent != 0 && !h.flags.any(TcpFlags::URG) {
        q.push('U');
    }
    l.put("Q", q);
    l
}

/// IP ID sequence class per the published rules: `Z`, `RD`, `RI`, `BI`, `I`, a constant
/// value in hex, or empty when unclassified or too few samples.
pub fn ip_id_class(ids: &[u16], min_samples: usize) -> String {
    if ids.len() < min_samples || ids.is_empty() {
        return String::new();
    }
    if ids.iter().all(|i| *i == 0) {
        return "Z".into();
    }
    let diffs: Vec<u16> = ids.windows(2).map(|w| w[1].wrapping_sub(w[0])).collect();
    if diffs.iter().all(|d| *d == 0) {
        return hex(ids[0]);
    }
    if diffs.iter().any(|d| *d >= 20_000) {
        return "RD".into();
    }
    if diffs.iter().all(|d| d % 256 == 0 && *d <= 5120) {
        return "BI".into();
    }
    if diffs.iter().any(|d| *d > 1000 && d % 256 != 0) {
        return "RI".into();
    }
    if diffs.iter().all(|d| *d < 10) {
        return "I".into();
    }
    String::new()
}

fn gcd(a: u32, b: u32) -> u32 {
    if b == 0 { a } else { gcd(b, a % b) }
}

struct SeqSample {
    sent_at: Duration,
    ip_id: u16,
    isn: u32,
    tsval: Option<u32>,
}

fn seq_samples(results: &[ProbeResult]) -> Vec<SeqSample> {
    (1..=6u8)
        .filter_map(|n| find(results, ProbeName::Seq(n)))
        .filter_map(|r| {
            let rep = r.reply.as_ref()?;
            let ip = ipv4::parse(rep).ok()?;
            let seg = tcp::parse(ip.payload).ok()?;
            if !seg.header.flags.has(TcpFlags::SYN | TcpFlags::ACK) {
                return None;
            }
            Some(SeqSample {
                sent_at: r.sent_at,
                ip_id: ip.header.id,
                isn: seg.header.seq,
                tsval: tcp::parse_options(seg.options).timestamp.map(|t| t.0),
            })
        })
        .collect()
}

fn reply_ids(results: &[ProbeResult], names: &[ProbeName]) -> Vec<u16> {
    names
        .iter()
        .filter_map(|n| find(results, *n))
        .filter_map(|r| r.reply.as_ref())
        .filter_map(|rep| ipv4::parse(rep).ok().map(|p| p.header.id))
        .collect()
}

/// Hops to the target, from the TTL the probe had left when the ICMP error to `U1` quoted it.
fn distance(results: &[ProbeResult]) -> Option<u8> {
    let r = find(results, ProbeName::U1)?;
    let reply = ipv4::parse(r.reply.as_ref()?).ok()?;
    let quoted = *icmp::parse(reply.payload).ok()?.data.get(8)?;
    let sent = ipv4::parse(&r.probe).ok()?.header.ttl;
    sent.checked_sub(quoted)?.checked_add(1)
}

/// The initial TTL of a reply seen `distance` hops away.
fn initial_ttl(seen: u8, distance: Option<u8>) -> u8 {
    seen.saturating_add(distance.unwrap_or(1).saturating_sub(1))
}

/// `SP`: how unpredictable the initial sequence numbers are, from their rates of increase.
fn sequence_predictability(rates: &[f64], gcd: u32) -> u64 {
    let divisor = if gcd > 9 { f64::from(gcd) } else { 1.0 };
    let n = rates.len() as f64;
    let mean = rates.iter().sum::<f64>() / n / divisor;
    let variance = rates
        .iter()
        .map(|r| (r / divisor - mean).powi(2))
        .sum::<f64>()
        / (n - 1.0);
    let deviation = variance.sqrt();
    if deviation <= 1.0 {
        0
    } else {
        (deviation.log2() * 8.0).round() as u64
    }
}

/// The target part of the `SCAN` line.
fn scan_line(results: &[ProbeResult]) -> Option<TestLine> {
    let port = |name| -> Option<(u16, Ipv4Addr)> {
        let r = find(results, name)?;
        r.reply.as_ref()?;
        let ip = ipv4::parse(&r.probe).ok()?;
        let at = |i: usize| ip.payload.get(i).copied();
        Some((u16::from_be_bytes([at(2)?, at(3)?]), ip.header.dst))
    };
    let (open, target) = port(ProbeName::Seq(1))?;
    let mut l = TestLine::new("SCAN");
    l.put("OT", open.to_string());
    if let Some((closed, _)) = port(ProbeName::T(5)) {
        l.put("CT", closed.to_string());
    }
    if let Some((closed, _)) = port(ProbeName::U1) {
        l.put("CU", closed.to_string());
    }
    let private = target.is_private() || target.is_link_local();
    l.put("PV", if private { "Y" } else { "N" });
    if let Some(d) = distance(results) {
        l.put("DS", hex(d));
        l.put("DC", "I");
    }
    Some(l)
}

/// Computes test lines from a probe run.
pub fn fingerprint(results: &[ProbeResult]) -> OsFingerprint {
    let mut fp = OsFingerprint::default();
    let samples = seq_samples(results);
    let hops = distance(results);
    fp.lines.extend(scan_line(results));

    // SEQ.
    let mut seq = TestLine::new("SEQ");
    if samples.len() >= 2 {
        let diffs: Vec<u32> = samples
            .windows(2)
            .map(|w| w[1].isn.wrapping_sub(w[0].isn))
            .collect();
        let g = diffs.iter().fold(0u32, |a, d| gcd(a, *d));
        let rates: Vec<f64> = samples
            .windows(2)
            .zip(&diffs)
            .map(|(w, d)| {
                let dt = w[1].sent_at.saturating_sub(w[0].sent_at).as_secs_f64();
                if dt > 0.0 { f64::from(*d) / dt } else { 0.0 }
            })
            .collect();
        // Defined from four responses on.
        if samples.len() >= 4 {
            seq.put("SP", hex(sequence_predictability(&rates, g)));
        }
        seq.put("GCD", hex(g));
        let avg = rates.iter().sum::<f64>() / rates.len().max(1) as f64;
        let isr = if avg < 1.0 {
            0.0
        } else {
            (avg.log2() * 8.0).round()
        };
        seq.put("ISR", hex(isr as u64));
    }
    let ti = ip_id_class(&samples.iter().map(|s| s.ip_id).collect::<Vec<_>>(), 3);
    let ci = ip_id_class(
        &reply_ids(
            results,
            &[ProbeName::T(5), ProbeName::T(6), ProbeName::T(7)],
        ),
        2,
    );
    let ie_ids = reply_ids(results, &[ProbeName::Ie(1), ProbeName::Ie(2)]);
    let ii = ip_id_class(&ie_ids, 2);
    seq.put("TI", ti.clone());
    seq.put("CI", ci);
    seq.put("II", ii.clone());
    if !ti.is_empty() && ti == ii && matches!(ti.as_str(), "I" | "BI" | "RI") && samples.len() >= 2
    {
        let first = samples.first().map(|s| s.ip_id).unwrap_or(0);
        let last = samples.last().map(|s| s.ip_id).unwrap_or(0);
        let n = u32::try_from(samples.len() - 1).unwrap_or(1).max(1);
        let avg = u32::from(last.wrapping_sub(first)) / n;
        let icmp_first = ie_ids.first().copied().unwrap_or(0);
        let gap = u32::from(icmp_first.wrapping_sub(last));
        seq.put(
            "SS",
            if gap < avg.saturating_mul(3).max(3) {
                "S"
            } else {
                "O"
            },
        );
    }
    let tsvals: Vec<(Duration, u32)> = samples
        .iter()
        .filter_map(|s| s.tsval.map(|t| (s.sent_at, t)))
        .collect();
    let ts = if tsvals.is_empty() {
        "U".to_owned()
    } else if tsvals.iter().any(|(_, t)| *t == 0) {
        "0".to_owned()
    } else if tsvals.len() < 2 {
        String::new()
    } else {
        let rates: Vec<f64> = tsvals
            .windows(2)
            .map(|w| {
                let dt = w[1].0.saturating_sub(w[0].0).as_secs_f64();
                let d = f64::from(w[1].1.wrapping_sub(w[0].1));
                if dt > 0.0 { d / dt } else { 0.0 }
            })
            .collect();
        let avg = rates.iter().sum::<f64>() / rates.len() as f64;
        if avg <= 5.66 {
            "1".to_owned()
        } else if (70.0..=150.0).contains(&avg) {
            "7".to_owned()
        } else if (150.0..=350.0).contains(&avg) {
            "8".to_owned()
        } else {
            hex(avg.log2().round() as u64)
        }
    };
    seq.put("TS", ts);
    fp.lines.push(seq);

    // OPS and WIN.
    let mut ops = TestLine::new("OPS");
    let mut win = TestLine::new("WIN");
    for n in 1..=6u8 {
        let rep = find(results, ProbeName::Seq(n))
            .and_then(|r| r.reply.as_ref())
            .and_then(|rep| ipv4::parse(rep).ok())
            .and_then(|ip| {
                tcp::parse(ip.payload)
                    .ok()
                    .map(|s| (s.header.window, option_string(s.options)))
            });
        if let Some((w, o)) = rep {
            ops.put(&format!("O{n}"), o);
            win.put(&format!("W{n}"), hex(w));
        }
    }
    fp.lines.push(ops);
    fp.lines.push(win);

    // ECN.
    let mut ecn = TestLine::new("ECN");
    let er = find(results, ProbeName::Ecn).and_then(|r| r.reply.as_ref());
    match er.and_then(|rep| ipv4::parse(rep).ok()) {
        Some(ip) => match tcp::parse(ip.payload) {
            Ok(seg) => {
                ecn.put("R", "Y");
                ecn.put("DF", if ip.header.df() { "Y" } else { "N" });
                ecn.put("T", hex(initial_ttl(ip.header.ttl, hops)));
                ecn.put("W", hex(seg.header.window));
                ecn.put("O", option_string(seg.options));
                let e = seg.header.flags.any(TcpFlags::ECE);
                let c = seg.header.flags.any(TcpFlags::CWR);
                ecn.put(
                    "CC",
                    match (e, c) {
                        (true, false) => "Y",
                        (false, false) => "N",
                        (true, true) => "S",
                        (false, true) => "O",
                    },
                );
                let mut q = String::new();
                if seg.header.x2 != 0 {
                    q.push('R');
                }
                if seg.header.urgent != 0 && !seg.header.flags.any(TcpFlags::URG) {
                    q.push('U');
                }
                ecn.put("Q", q);
            }
            Err(_) => ecn.put("R", "N"),
        },
        None => ecn.put("R", "N"),
    }
    fp.lines.push(ecn);

    // T1..T7.
    fp.lines
        .push(tcp_line("T1", find(results, ProbeName::Seq(1)), hops));
    for n in 2..=7u8 {
        fp.lines.push(tcp_line(
            &format!("T{n}"),
            find(results, ProbeName::T(n)),
            hops,
        ));
    }

    // U1.
    let mut u1 = TestLine::new("U1");
    let ur = find(results, ProbeName::U1);
    match ur.and_then(|r| r.reply.as_ref().map(|rep| (r, rep))) {
        Some((res, rep)) => match (ipv4::parse(rep), ipv4::parse(&res.probe)) {
            (Ok(ip), Ok(pip)) => {
                u1.put("R", "Y");
                u1.put("DF", if ip.header.df() { "Y" } else { "N" });
                u1.put("T", hex(initial_ttl(ip.header.ttl, hops)));
                u1.put("IPL", hex(ip.header.total_length));
                let msg = icmp::parse(ip.payload).ok();
                let un = msg
                    .as_ref()
                    .map(|m| u32::from_be_bytes(m.rest))
                    .unwrap_or(0);
                u1.put("UN", hex(un));
                let q = msg.map(|m| m.data.to_vec()).unwrap_or_default();
                let field = |at: usize| q.get(at..at + 2).map(|b| u16::from_be_bytes([b[0], b[1]]));
                let ripl = field(2);
                u1.put(
                    "RIPL",
                    match ripl {
                        Some(v) if v == pip.header.total_length => "G".to_owned(),
                        Some(v) => hex(v),
                        None => String::new(),
                    },
                );
                u1.put(
                    "RID",
                    match field(4) {
                        Some(v) if v == pip.header.id => "G".to_owned(),
                        Some(v) => hex(v),
                        None => String::new(),
                    },
                );
                u1.put(
                    "RIPCK",
                    match field(10) {
                        Some(0) => "Z".to_owned(),
                        Some(v) if v == pip.header.checksum => "G".to_owned(),
                        Some(_) => "I".to_owned(),
                        None => String::new(),
                    },
                );
                let ihl = q.first().map(|b| usize::from(b & 0x0f) * 4).unwrap_or(20);
                let orig_uck = res
                    .probe
                    .get(20 + 6..20 + 8)
                    .map(|b| u16::from_be_bytes([b[0], b[1]]));
                u1.put(
                    "RUCK",
                    match field(ihl + 6) {
                        Some(v) if Some(v) == orig_uck => "G".to_owned(),
                        Some(v) => hex(v),
                        None => String::new(),
                    },
                );
                let data = q.get(ihl + 8..).unwrap_or(&[]);
                u1.put(
                    "RUD",
                    if data.iter().all(|b| *b == b'C') {
                        "G"
                    } else {
                        "I"
                    },
                );
            }
            _ => u1.put("R", "N"),
        },
        None => u1.put("R", "N"),
    }
    fp.lines.push(u1);

    // IE.
    let mut ie = TestLine::new("IE");
    let pairs: Vec<(bool, bool, u8, u8, u8)> = [ProbeName::Ie(1), ProbeName::Ie(2)]
        .iter()
        .filter_map(|n| find(results, *n))
        .filter_map(|r| {
            let rep = ipv4::parse(r.reply.as_ref()?).ok()?;
            let pr = ipv4::parse(&r.probe).ok()?;
            let rm = icmp::parse(rep.payload).ok()?;
            let pm = icmp::parse(pr.payload).ok()?;
            Some((
                rep.header.df(),
                pr.header.df(),
                rep.header.ttl,
                rm.code,
                pm.code,
            ))
        })
        .collect();
    if pairs.len() == 2 {
        ie.put("R", "Y");
        let dfi = if pairs.iter().all(|p| !p.0) {
            "N"
        } else if pairs.iter().all(|p| p.0 == p.1) {
            "S"
        } else if pairs.iter().all(|p| p.0) {
            "Y"
        } else {
            "O"
        };
        ie.put("DFI", dfi);
        ie.put("T", hex(initial_ttl(pairs[0].2, hops)));
        let cd = if pairs.iter().all(|p| p.3 == 0) {
            "Z".to_owned()
        } else if pairs.iter().all(|p| p.3 == p.4) {
            "S".to_owned()
        } else if pairs[0].3 == pairs[1].3 {
            hex(pairs[0].3)
        } else {
            "O".to_owned()
        };
        ie.put("CD", cd);
    } else {
        ie.put("R", "N");
    }
    fp.lines.push(ie);
    fp
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crc32_known_value() {
        assert_eq!(crc32(b"123456789"), 0xcbf4_3926);
    }

    #[test]
    fn option_strings() {
        assert_eq!(
            option_string(&[
                2, 4, 5, 0xb4, 1, 3, 3, 8, 4, 2, 8, 10, 0, 0, 0, 1, 0, 0, 0, 0
            ]),
            "M5B4NW8ST10"
        );
    }

    #[test]
    fn ip_id_classes() {
        assert_eq!(ip_id_class(&[0, 0, 0], 3), "Z");
        assert_eq!(ip_id_class(&[5, 6, 7], 3), "I");
        assert_eq!(ip_id_class(&[0x100, 0x200, 0x300], 3), "BI");
        assert_eq!(ip_id_class(&[1, 30_001, 60_001], 3), "RD");
        assert_eq!(ip_id_class(&[1, 1500, 3000], 3), "RI");
        assert_eq!(ip_id_class(&[7, 7, 7], 3), "7");
        assert_eq!(ip_id_class(&[7, 7], 3), "");
    }

    #[test]
    fn probes_are_well_formed() {
        let t = ProbeTarget {
            src: Ipv4Addr::new(203, 0, 113, 9),
            dst: Ipv4Addr::new(198, 51, 100, 20),
            open_port: 80,
            closed_tcp_port: 1,
            closed_udp_port: 2,
            src_port_base: 40000,
            ttl: 50,
            seq_base: 1000,
            ack_base: 5000,
            icmp_id: 77,
        };
        let probes = standard_probes(&t);
        assert_eq!(probes.len(), 16);
        for p in &probes {
            let ip = ipv4::parse(&p.packet).expect("ip");
            assert!(ip.checksum_ok(), "{}", p.name);
            if ip.header.protocol == ipv4::proto::TCP {
                assert!(tcp::checksum_ok(
                    IpAddr::V4(t.src),
                    IpAddr::V4(t.dst),
                    ip.payload
                ));
                let seg = tcp::parse(ip.payload).expect("tcp");
                assert!(!tcp::parse_options(seg.options).malformed, "{}", p.name);
            }
        }
    }
}
