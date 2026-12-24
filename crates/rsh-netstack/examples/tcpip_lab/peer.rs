//! One end of a conversation: crafting packets from a source address of its own and recording
//! what comes back.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv6Addr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use rsh_netstack::observe::{Dir, Packet};
use rsh_netstack::wire::{checksum, icmp, icmp6, ipv4, ipv6, tcp, udp};

use super::link::{Inbox, Link};

fn is_neighbor_discovery(p: &[u8]) -> bool {
    ipv6::parse(p).is_ok_and(|p| {
        p.next_header == ipv6::next::ICMPV6
            && p.payload.first().is_some_and(|k| (133..=137).contains(k))
    })
}

pub fn ms(n: u64) -> Duration {
    Duration::from_millis(n)
}

pub const SEC: Duration = Duration::from_secs(1);

/// IP header fields of a packet the prober sends.
#[derive(Clone, Copy)]
pub struct Ip {
    pub tos: u8,
    pub ttl: u8,
    pub df: bool,
}

impl Default for Ip {
    fn default() -> Ip {
        Ip {
            tos: 0,
            ttl: 64,
            df: true,
        }
    }
}

/// A TCP segment received from the system.
pub struct Reply {
    pub sport: u16,
    pub dport: u16,
    pub seq: u32,
    pub ack: u32,
    pub flags: tcp::TcpFlags,
    pub window: u16,
    pub options: tcp::ParsedOptions,
    pub payload: usize,
    /// The whole IP packet.
    pub packet: Vec<u8>,
}

/// Lays out TCP options from a list like `mss1460,sack,ts,nop,ws7`.
pub fn options(spec: &str, tsval: u32, tsecr: u32) -> Vec<u8> {
    let mut o = Vec::new();
    for item in spec.split(',').filter(|s| !s.is_empty()) {
        match item {
            "sack" => o.extend_from_slice(&[4, 2]),
            "ts" => {
                o.extend_from_slice(&[8, 10]);
                o.extend_from_slice(&tsval.to_be_bytes());
                o.extend_from_slice(&tsecr.to_be_bytes());
            }
            "nop" => o.push(1),
            "eol" => o.push(0),
            "unk" => o.extend_from_slice(&[254, 6, 1, 2, 3, 4]),
            "bad" => o.extend_from_slice(&[2, 0]),
            "short" => o.extend_from_slice(&[2, 3, 5]),
            "fastopen" => o.extend_from_slice(&[34, 2]),
            s => {
                if let Some(v) = s.strip_prefix("mss") {
                    o.extend_from_slice(&[2, 4]);
                    o.extend_from_slice(&v.parse::<u16>().unwrap_or(1460).to_be_bytes());
                } else if let Some(v) = s.strip_prefix("ws") {
                    o.extend_from_slice(&[3, 3, v.parse().unwrap_or(7)]);
                }
            }
        }
    }
    o
}

pub struct Peer {
    link: Arc<Link>,
    inbox: Inbox,
    start: Instant,
    pub src: IpAddr,
    pub dst: IpAddr,
    pub log: Vec<Packet>,
    pub notes: BTreeMap<String, String>,
    ip_id: u16,
}

impl Peer {
    pub fn new(link: Arc<Link>, src: IpAddr, dst: IpAddr) -> Peer {
        let inbox = link.claim(src);
        Peer {
            link,
            inbox,
            start: Instant::now(),
            src,
            dst,
            log: Vec::new(),
            notes: BTreeMap::new(),
            ip_id: 0x1000,
        }
    }

    /// Starts the clock of the record.
    pub fn restart_clock(&mut self) {
        self.start = Instant::now();
    }

    pub fn v6(&self) -> bool {
        self.src.is_ipv6()
    }

    pub fn src6(&self) -> Ipv6Addr {
        match self.src {
            IpAddr::V6(a) => a,
            IpAddr::V4(_) => Ipv6Addr::UNSPECIFIED,
        }
    }

    pub fn dst6(&self) -> Ipv6Addr {
        match self.dst {
            IpAddr::V6(a) => a,
            IpAddr::V4(_) => Ipv6Addr::UNSPECIFIED,
        }
    }

    pub fn link_ethernet(&self) -> bool {
        self.link.ethernet()
    }

    pub fn claim(&mut self, address: IpAddr) {
        // A second address for this conversation shares the record through its own inbox.
        self.inbox = self.link.claim(address);
    }

    /// An IP packet from our address to the system's.
    pub fn packet(&mut self, ip: Ip, protocol: u8, payload: &[u8]) -> Vec<u8> {
        self.ip_id = self.ip_id.wrapping_add(1);
        match (self.src, self.dst) {
            (IpAddr::V4(src), IpAddr::V4(dst)) => ipv4::build(
                &ipv4::Ipv4Out {
                    tos: ip.tos,
                    id: self.ip_id,
                    df: ip.df,
                    ttl: ip.ttl,
                    protocol,
                    src,
                    dst,
                },
                payload,
            ),
            _ => ipv6::build(
                &ipv6::Ipv6Out {
                    traffic_class: ip.tos,
                    flow_label: 0,
                    next_header: protocol,
                    hop_limit: ip.ttl,
                    src: self.src6(),
                    dst: self.dst6(),
                },
                payload,
            ),
        }
    }

    pub fn raw(&mut self, packet: &[u8]) {
        let t = self.start.elapsed().as_micros() as u64;
        self.log.push(Packet::new(t, Dir::Tx, packet));
        if let Err(e) = self.link.send(packet) {
            eprintln!("send from {}: {e}", self.src);
        }
    }

    pub fn send(&mut self, ip: Ip, protocol: u8, payload: &[u8]) {
        let p = self.packet(ip, protocol, payload);
        self.raw(&p);
    }

    /// The next packet. Neighbour discovery is recorded and passed over: it is the link's
    /// business, not an answer.
    pub fn recv(&mut self, timeout: Duration) -> Option<Vec<u8>> {
        let end = Instant::now() + timeout;
        loop {
            let left = end.saturating_duration_since(Instant::now());
            let (at, p) = self.inbox.recv_timeout(left).ok()?;
            let t = at.saturating_duration_since(self.start).as_micros() as u64;
            self.log.push(Packet::new(t, Dir::Rx, &p));
            if !is_neighbor_discovery(&p) {
                return Some(p);
            }
        }
    }

    /// Everything that arrives during `window`.
    pub fn listen(&mut self, window: Duration) -> Vec<Vec<u8>> {
        let end = Instant::now() + window;
        let mut all = Vec::new();
        while let Some(left) = end.checked_duration_since(Instant::now()) {
            match self.recv(left) {
                Some(p) => all.push(p),
                None => break,
            }
        }
        all
    }

    pub fn tcp_of(&self, packet: &[u8]) -> Option<Reply> {
        let payload = if self.v6() {
            let p = ipv6::parse(packet).ok()?;
            (p.next_header == ipv6::next::TCP).then_some(p.payload)?
        } else {
            let p = ipv4::parse(packet).ok()?;
            (p.header.protocol == ipv4::proto::TCP && p.header.frag_offset == 0)
                .then_some(p.payload)?
        };
        let s = tcp::parse(payload).ok()?;
        Some(Reply {
            sport: s.header.src_port,
            dport: s.header.dst_port,
            seq: s.header.seq,
            ack: s.header.ack,
            flags: s.header.flags,
            window: s.header.window,
            options: tcp::parse_options(s.options),
            payload: s.payload.len(),
            packet: packet.to_vec(),
        })
    }

    /// The next TCP segment between these two ports, if one arrives in time.
    pub fn recv_tcp(&mut self, sport: u16, dport: u16, timeout: Duration) -> Option<Reply> {
        let end = Instant::now() + timeout;
        while let Some(left) = end.checked_duration_since(Instant::now()) {
            let p = self.recv(left)?;
            if let Some(r) = self.tcp_of(&p)
                && r.sport == dport
                && r.dport == sport
            {
                return Some(r);
            }
        }
        None
    }

    #[allow(clippy::too_many_arguments)]
    pub fn tcp(
        &mut self,
        ip: Ip,
        sport: u16,
        dport: u16,
        flags: &str,
        seq: u32,
        ack: u32,
        window: u16,
        opts: &[u8],
        payload: &[u8],
    ) {
        let flags = tcp::TcpFlags::from_letters(flags).unwrap_or(tcp::TcpFlags(0));
        let x2 = 0;
        self.tcp_raw(
            ip, sport, dport, flags, x2, seq, ack, window, 0, opts, payload,
        );
    }

    #[allow(clippy::too_many_arguments)]
    pub fn tcp_raw(
        &mut self,
        ip: Ip,
        sport: u16,
        dport: u16,
        flags: tcp::TcpFlags,
        x2: u8,
        seq: u32,
        ack: u32,
        window: u16,
        urgent: u16,
        opts: &[u8],
        payload: &[u8],
    ) {
        let segment = tcp::build(
            &tcp::TcpOut {
                src_port: sport,
                dst_port: dport,
                seq,
                ack,
                x2,
                flags,
                window,
                urgent,
                options: opts,
                payload,
            },
            self.src,
            self.dst,
        );
        self.send(ip, 6, &segment);
    }

    pub fn udp(&mut self, ip: Ip, sport: u16, dport: u16, payload: &[u8]) {
        let d = udp::build(sport, dport, payload, self.src, self.dst);
        self.send(ip, 17, &d);
    }

    /// An ICMP message (ICMPv6 when this conversation is IPv6).
    pub fn icmp_message(&mut self, kind: u8, code: u8, rest: [u8; 4], data: &[u8]) -> Vec<u8> {
        if self.v6() {
            icmp6::build(self.src6(), self.dst6(), kind, code, rest, data)
        } else {
            icmp::build(kind, code, rest, data)
        }
    }

    pub fn icmp(&mut self, ip: Ip, kind: u8, code: u8, rest: [u8; 4], data: &[u8]) {
        let m = self.icmp_message(kind, code, rest, data);
        let protocol = if self.v6() { 58 } else { 1 };
        self.send(ip, protocol, &m);
    }

    pub fn echo(&mut self, ip: Ip, seq: u16, size: usize) {
        let data: Vec<u8> = (0..size).map(|i| i as u8).collect();
        let kind = if self.v6() { 128 } else { 8 };
        let s = seq.to_be_bytes();
        self.icmp(ip, kind, 0, [0x12, 0x34, s[0], s[1]], &data);
    }

    /// "Too big for the next link": frag needed (IPv4) or packet too big (IPv6) quoting
    /// `quoted`, at most `quote` bytes of it.
    pub fn too_big(&mut self, mtu: u32, quoted: &[u8], quote: usize) {
        let q = &quoted[..quoted.len().min(quote)];
        if self.v6() {
            self.icmp(Ip::default(), 2, 0, mtu.to_be_bytes(), q);
        } else {
            let m = (mtu as u16).to_be_bytes();
            self.icmp(Ip::default(), 3, 4, [0, 0, m[0], m[1]], q);
        }
    }

    /// An IPv4 fragment of an upper-layer message.
    pub fn fragment4(&mut self, id: u16, protocol: u8, data: &[u8], offset: usize, more: bool) {
        self.fragment4_tos(0, id, protocol, data, offset, more);
    }

    /// The same with a type of service.
    pub fn fragment4_tos(
        &mut self,
        tos: u8,
        id: u16,
        protocol: u8,
        data: &[u8],
        offset: usize,
        more: bool,
    ) {
        let (IpAddr::V4(src), IpAddr::V4(dst)) = (self.src, self.dst) else {
            return;
        };
        let mut p = ipv4::build(
            &ipv4::Ipv4Out {
                tos,
                id,
                df: false,
                ttl: 64,
                protocol,
                src,
                dst,
            },
            data,
        );
        let field = ((offset / 8) as u16) | if more { 0x2000 } else { 0 };
        p[6..8].copy_from_slice(&field.to_be_bytes());
        p[10..12].copy_from_slice(&[0, 0]);
        let sum = checksum::checksum(&p[..20]);
        p[10..12].copy_from_slice(&sum.to_be_bytes());
        self.raw(&p);
    }

    /// An IPv6 fragment of an upper-layer message.
    pub fn fragment6(&mut self, id: u32, protocol: u8, data: &[u8], offset: usize, more: bool) {
        self.fragment6_tos(0, id, protocol, data, offset, more);
    }

    /// The same with a traffic class.
    pub fn fragment6_tos(
        &mut self,
        tos: u8,
        id: u32,
        protocol: u8,
        data: &[u8],
        offset: usize,
        more: bool,
    ) {
        let mut payload = vec![protocol, 0];
        let field = ((offset / 8) as u16) << 3 | u16::from(more);
        payload.extend_from_slice(&field.to_be_bytes());
        payload.extend_from_slice(&id.to_be_bytes());
        payload.extend_from_slice(data);
        let ip = Ip {
            tos,
            ..Ip::default()
        };
        self.send(ip, ipv6::next::FRAGMENT, &payload);
    }
}

/// The prober's end of one TCP connection.
pub struct Client {
    pub sport: u16,
    pub dport: u16,
    pub iss: u32,
    pub irs: u32,
    /// Next sequence number we send.
    pub nxt: u32,
    /// Next sequence number we expect.
    pub rcv: u32,
    pub window: u16,
    /// Timestamps were agreed.
    pub ts: bool,
    pub their_ts: u32,
    /// Value of this end's timestamp clock when the connection starts.
    pub base_ts: u32,
    started: Instant,
    pub ip: Ip,
}

impl Client {
    /// A connection not yet opened.
    pub fn new(sport: u16, dport: u16) -> Client {
        Client {
            sport,
            dport,
            iss: 0x1000_0000 + u32::from(sport),
            irs: 0,
            nxt: 0,
            rcv: 0,
            window: 64240,
            ts: false,
            their_ts: 0,
            base_ts: 100_000,
            started: Instant::now(),
            ip: Ip::default(),
        }
    }

    pub fn tsval(&self) -> u32 {
        self.base_ts
            .wrapping_add(self.started.elapsed().as_millis() as u32)
    }

    /// The options of an ordinary segment.
    pub fn opts(&self) -> Vec<u8> {
        if self.ts {
            options("nop,nop,ts", self.tsval(), self.their_ts)
        } else {
            Vec::new()
        }
    }

    /// Sends a SYN laid out by `spec` and takes the SYN-ACK.
    pub fn syn(&mut self, p: &mut Peer, spec: &str) -> Option<Reply> {
        let o = options(spec, self.tsval(), 0);
        p.tcp(
            self.ip,
            self.sport,
            self.dport,
            "S",
            self.iss,
            0,
            self.window,
            &o,
            &[],
        );
        self.nxt = self.iss.wrapping_add(1);
        let r = p.recv_tcp(self.sport, self.dport, ms(1500))?;
        if r.flags.0 & 0x12 != 0x12 {
            return None;
        }
        self.irs = r.seq;
        self.rcv = r.seq.wrapping_add(1);
        if let Some((v, _)) = r.options.timestamp {
            self.ts = spec.contains("ts");
            self.their_ts = v;
        }
        Some(r)
    }

    /// The whole handshake; `None` if the system did not answer with a SYN-ACK.
    pub fn open(p: &mut Peer, sport: u16, dport: u16, spec: &str, window: u16) -> Option<Client> {
        let mut c = Client::new(sport, dport);
        c.window = window;
        c.syn(p, spec)?;
        c.ack(p);
        Some(c)
    }

    pub fn segment(
        &mut self,
        p: &mut Peer,
        flags: &str,
        seq: u32,
        ack: u32,
        opts: &[u8],
        data: &[u8],
    ) {
        p.tcp(
            self.ip,
            self.sport,
            self.dport,
            flags,
            seq,
            ack,
            self.window,
            opts,
            data,
        );
    }

    pub fn ack(&mut self, p: &mut Peer) {
        let o = self.opts();
        self.segment(p, "A", self.nxt, self.rcv, &o, &[]);
    }

    /// Sends new data (PSH, ACK) and advances.
    pub fn data(&mut self, p: &mut Peer, data: &[u8]) {
        let o = self.opts();
        self.segment(p, "PA", self.nxt, self.rcv, &o, data);
        self.nxt = self.nxt.wrapping_add(data.len() as u32);
    }

    pub fn fin(&mut self, p: &mut Peer) {
        let o = self.opts();
        self.segment(p, "FA", self.nxt, self.rcv, &o, &[]);
        self.nxt = self.nxt.wrapping_add(1);
    }

    /// Takes note of a segment from the system.
    pub fn note(&mut self, r: &Reply) -> bool {
        if let Some((v, _)) = r.options.timestamp {
            self.their_ts = v;
        }
        let mut len = r.payload as u32;
        if r.flags.0 & 0x01 != 0 {
            len += 1;
        }
        if r.seq == self.rcv && len > 0 {
            self.rcv = self.rcv.wrapping_add(len);
            return true;
        }
        false
    }

    pub fn recv(&mut self, p: &mut Peer, timeout: Duration) -> Option<Reply> {
        let r = p.recv_tcp(self.sport, self.dport, timeout)?;
        self.note(&r);
        Some(r)
    }

    /// Receives until nothing arrives for `idle` (at most `limit`), acknowledging every
    /// `every`th segment that carries data or a FIN (never, for zero) and always the last.
    pub fn drain(&mut self, p: &mut Peer, idle: Duration, limit: Duration, every: usize) {
        let end = Instant::now() + limit;
        let mut pending = 0;
        while Instant::now() < end {
            let wait = if pending > 0 { ms(30) } else { idle };
            match p.recv_tcp(self.sport, self.dport, wait) {
                Some(r) => {
                    let advanced = self.note(&r);
                    if r.payload > 0 || r.flags.0 & 0x01 != 0 {
                        if !advanced {
                            // Out of order or repeated: acknowledge at once, as a receiver does.
                            if every > 0 {
                                self.ack(p);
                            }
                            continue;
                        }
                        pending += 1;
                        if every > 0 && pending >= every {
                            self.ack(p);
                            pending = 0;
                        }
                    }
                }
                None if pending > 0 && every > 0 => {
                    self.ack(p);
                    pending = 0;
                }
                None => break,
            }
        }
    }

    pub fn reset(&mut self, p: &mut Peer) {
        self.segment(p, "R", self.nxt, 0, &[], &[]);
    }
}
