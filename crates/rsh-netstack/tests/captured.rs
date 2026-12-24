//! The captured persona `profiles/tcpip/linux-6.18` replayed against the observation it was
//! compiled from, without a network: every conversation's probe packets are fed to the stack
//! at their recorded times, and the stack's answers are compared with what the kernel
//! answered. A conversation that differs has to be one of those listed here, with its reason.

use std::collections::{BTreeMap, BinaryHeap, HashMap, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use rsh_base::{Env, TestEnv};
use rsh_netstack::observe::compare::{Class, compare};
use rsh_netstack::observe::decode::{self, Body};
use rsh_netstack::observe::{Conversation, Dir, Observation, Packet, compile};
use rsh_netstack::persona::{CookieWhen, HexBytes, KeepaliveSpec};
use rsh_netstack::stack::{Actions, AppEvent, ConnError};
use rsh_netstack::surface::{PortSet, PortTable};
use rsh_netstack::wire::{checksum, ipv4, ipv6};
use rsh_netstack::{ConnId, HostConfig, NetPersona, Stack, StackConfig, StackLimits, Surface};

/// Offset of the replay's clock: the stack has been up for a while.
const ORIGIN: Duration = Duration::from_secs(100);
/// Time the replay goes on after the last recorded packet.
const TAIL: Duration = Duration::from_millis(1500);

fn profile(name: &str) -> PathBuf {
    [
        env!("CARGO_MANIFEST_DIR"),
        "..",
        "..",
        "profiles",
        "tcpip",
        "linux-6.18",
        name,
    ]
    .iter()
    .collect()
}

fn persona() -> NetPersona {
    let text = std::fs::read_to_string(profile("persona.yaml")).expect("persona.yaml");
    let persona: NetPersona = serde_yaml_ng::with::singleton_map_recursive::deserialize(
        serde_yaml_ng::Deserializer::from_str(&text),
    )
    .expect("persona parses");
    persona.validate().expect("persona valid");
    persona
}

fn observation() -> Observation {
    let text = std::fs::read_to_string(profile("observation.json")).expect("observation.json");
    serde_json::from_str(&text).expect("observation parses")
}

// -------------------------------------------------------------------------------------------
// The application the observed system ran (examples/tcpip_lab/target.rs), over the stack.
// -------------------------------------------------------------------------------------------

#[derive(Debug, Clone)]
enum Step {
    Write(usize),
    /// Go on reading and carrying out commands.
    Read,
    /// The same, when the application gets to it.
    Resume,
}

#[derive(Default)]
struct Session {
    line: Vec<u8>,
    /// Commands read and not yet carried out.
    commands: VecDeque<String>,
    /// Bytes to write that the stack has not taken yet.
    pending: VecDeque<u8>,
    close_after: bool,
    held: bool,
    closed: bool,
}

/// Timed steps: (due, order, connection, kind, bytes).
type Timers = BinaryHeap<std::cmp::Reverse<(Duration, u64, ConnId, u8, usize)>>;

#[derive(Default)]
struct App {
    /// Port of each accepted connection.
    conns: HashMap<ConnId, u16>,
    sessions: HashMap<ConnId, Session>,
    timers: Timers,
    order: u64,
    /// What the stack emitted between two commands, in order.
    emitted: Vec<Actions>,
    /// When the listener of the observed system was seen to send new data, per pair of ports
    /// (the prober's, the system's): the time it took to answer is the application's.
    answered: HashMap<(u16, u16), Vec<Duration>>,
    /// The prober's port of each accepted connection.
    peers: HashMap<ConnId, u16>,
}

fn pattern(from: usize, n: usize) -> Vec<u8> {
    (from..from + n).map(|i| b'a' + (i % 26) as u8).collect()
}

impl App {
    fn later(&mut self, due: Duration, conn: ConnId, step: Step) {
        let (kind, n) = match step {
            Step::Write(n) => (0, n),
            Step::Read | Step::Resume => (1, 0),
        };
        self.order += 1;
        self.timers
            .push(std::cmp::Reverse((due, self.order, conn, kind, n)));
    }

    fn next_due(&self) -> Option<Duration> {
        self.timers.peek().map(|r| r.0.0)
    }

    fn run_timers(&mut self, stack: &mut Stack, now: Duration) {
        while let Some(&std::cmp::Reverse((due, _, conn, kind, n))) = self.timers.peek() {
            if due > now {
                break;
            }
            self.timers.pop();
            if kind == 0 {
                self.write(stack, conn, n);
            }
            if let Some(s) = self.sessions.get_mut(&conn) {
                s.held = false;
            }
            self.run_commands(stack, conn, now);
            self.read(stack, conn, now);
        }
    }

    fn write(&mut self, stack: &mut Stack, conn: ConnId, n: usize) {
        if let Some(s) = self.sessions.get_mut(&conn) {
            s.pending.extend(pattern(0, n));
        }
        self.flush(stack, conn);
    }

    fn flush(&mut self, stack: &mut Stack, conn: ConnId) {
        let Some(s) = self.sessions.get_mut(&conn) else {
            return;
        };
        while !s.pending.is_empty() {
            let chunk: Vec<u8> = s.pending.iter().copied().take(65_536).collect();
            match stack.send(conn, &chunk) {
                Ok(n) if n > 0 => {
                    s.pending.drain(..n);
                }
                _ => break,
            }
        }
        if s.pending.is_empty() && s.close_after && !s.closed {
            s.closed = true;
            stack.close(conn);
        }
    }

    fn close(&mut self, stack: &mut Stack, conn: ConnId) {
        if let Some(s) = self.sessions.get_mut(&conn) {
            s.close_after = true;
        }
        self.flush(stack, conn);
    }

    /// Carries out queued commands until one that waits.
    fn run_commands(&mut self, stack: &mut Stack, conn: ConnId, now: Duration) {
        loop {
            let Some(s) = self.sessions.get_mut(&conn) else {
                return;
            };
            if s.held || s.closed || s.close_after {
                return;
            }
            let Some(line) = s.commands.pop_front() else {
                return;
            };
            self.command(stack, conn, &line, now);
            // Each command is a system call of its own.
            self.emitted.push(stack.poll(now));
        }
    }

    /// The first time from `now` at which the observed listener sent new data on this
    /// connection, if it did within a second.
    fn written_at(&self, conn: ConnId, now: Duration) -> Option<Duration> {
        let key = (*self.peers.get(&conn)?, *self.conns.get(&conn)?);
        let at = self.answered.get(&key)?.iter().find(|t| **t >= now)?;
        (*at <= now + Duration::from_secs(1)).then_some(*at)
    }

    fn hold(&mut self, conn: ConnId) {
        if let Some(s) = self.sessions.get_mut(&conn) {
            s.held = true;
        }
    }

    fn command(&mut self, stack: &mut Stack, conn: ConnId, line: &str, now: Duration) {
        let mut words = line.split_ascii_whitespace();
        let verb = words.next().unwrap_or("");
        let n: Vec<u64> = words.map_while(|w| w.parse().ok()).collect();
        let ms = Duration::from_millis;
        // The listener writes when the observed one did: its own thinking time, which no
        // stack decides.
        if matches!(verb, "W" | "M" | "C")
            && let Some(at) = self.written_at(conn, now)
            && at > now
        {
            if let Some(s) = self.sessions.get_mut(&conn) {
                s.commands.push_front(line.to_owned());
                s.held = true;
            }
            self.later(at, conn, Step::Resume);
            return;
        }
        match (verb, n.as_slice()) {
            ("W", [a]) => self.write(stack, conn, *a as usize),
            ("M", [size, count, gap]) => {
                if *gap == 0 {
                    // Separate calls, one after another, as the listener makes them.
                    for _ in 0..*count {
                        self.write(stack, conn, *size as usize);
                        self.emitted.push(stack.poll(now));
                    }
                } else {
                    self.write(stack, conn, *size as usize);
                    for i in 1..*count {
                        self.later(now + ms(*gap * i), conn, Step::Write(*size as usize));
                    }
                }
            }
            ("C", [a]) => {
                if let Some(s) = self.sessions.get_mut(&conn) {
                    s.close_after = true;
                }
                self.write(stack, conn, *a as usize);
            }
            // Both waits block the listener's thread: nothing is read meanwhile.
            ("D", [after, a]) => {
                self.hold(conn);
                self.later(now + ms(*after), conn, Step::Write(*a as usize));
            }
            ("H", [a]) => {
                self.hold(conn);
                self.later(now + ms(*a), conn, Step::Read);
            }
            ("A", []) => stack.abort(conn),
            ("S", []) => {
                let _ = stack.shutdown(conn);
            }
            ("Q", []) => self.close(stack, conn),
            _ => {}
        }
    }

    fn read(&mut self, stack: &mut Stack, conn: ConnId, now: Duration) {
        let Some(&port) = self.conns.get(&conn) else {
            return;
        };
        let mut buf = [0u8; 4096];
        loop {
            let Some(s) = self.sessions.get(&conn) else {
                return;
            };
            if s.held || s.closed || port == 9 {
                return;
            }
            match stack.recv(conn, &mut buf) {
                Ok(0) => {
                    self.sessions.get_mut(&conn).expect("session").closed = true;
                    stack.close(conn);
                    return;
                }
                Ok(n) => {
                    if port == 80 {
                        for &b in &buf[..n] {
                            let s = self.sessions.get_mut(&conn).expect("session");
                            if b != b'\n' {
                                s.line.push(b);
                                continue;
                            }
                            let line =
                                String::from_utf8_lossy(&std::mem::take(&mut s.line)).into_owned();
                            s.commands.push_back(line);
                        }
                        self.run_commands(stack, conn, now);
                    } else {
                        let data = buf[..n].to_vec();
                        self.sessions
                            .get_mut(&conn)
                            .expect("session")
                            .pending
                            .extend(data);
                        self.flush(stack, conn);
                        // The echo is a write per read.
                        self.emitted.push(stack.poll(now));
                    }
                }
                Err(ConnError::WouldBlock | ConnError::NotConnected) => return,
                Err(_) => {
                    self.sessions.get_mut(&conn).expect("session").closed = true;
                    stack.close(conn);
                    return;
                }
            }
        }
    }

    fn events(&mut self, stack: &mut Stack, events: &[AppEvent], now: Duration) {
        for event in events {
            match event {
                AppEvent::Incoming { local } => {
                    while let Some(a) = stack.accept_on(*local) {
                        self.conns.insert(a.conn, a.local.port());
                        self.peers.insert(a.conn, a.remote.port());
                        self.sessions.insert(a.conn, Session::default());
                        self.read(stack, a.conn, now);
                    }
                }
                AppEvent::Conn(id) => {
                    self.flush(stack, *id);
                    self.read(stack, *id, now);
                }
                AppEvent::Datagram(d) => {
                    if d.local.port() == 7 {
                        let _ = stack.send_udp(d.local, d.remote, &d.payload);
                    } else {
                        let text = String::from_utf8_lossy(&d.payload).into_owned();
                        let w: Vec<&str> = text.split_ascii_whitespace().collect();
                        if let ["connect", address, port] = w.as_slice()
                            && let (Ok(address), Ok(port)) =
                                (address.parse::<IpAddr>(), port.parse::<u16>())
                        {
                            let local = SocketAddr::new(d.local.ip(), 51_000);
                            if let Ok(id) =
                                stack.connect(now, local, SocketAddr::new(address, port))
                            {
                                self.conns.insert(id, 7);
                                self.sessions.insert(id, Session::default());
                            }
                        }
                    }
                }
            }
        }
    }
}

// -------------------------------------------------------------------------------------------
// The replay.
// -------------------------------------------------------------------------------------------

/// The prober's packet as it was sent: a long one is stored cut, and its tail is a repeated
/// byte.
fn whole(p: &Packet) -> (Vec<u8>, bool) {
    let mut bytes = p.bytes.clone();
    let cut = bytes.len() < p.len as usize;
    if cut {
        let fill = bytes.last().copied().unwrap_or(0);
        bytes.resize(p.len as usize, fill);
    }
    (bytes, cut)
}

/// Recomputes the transport checksum of an unfragmented packet.
fn checksummed(mut packet: Vec<u8>) -> Vec<u8> {
    let (source, destination, protocol, at) = match packet.first().map(|b| b >> 4) {
        Some(4) => {
            let Ok(ip) = ipv4::parse(&packet) else {
                return packet;
            };
            if ip.header.is_fragment() {
                return packet;
            }
            let at = usize::from(packet[0] & 0x0f) * 4;
            (
                IpAddr::V4(ip.header.src),
                IpAddr::V4(ip.header.dst),
                ip.header.protocol,
                at,
            )
        }
        Some(6) => {
            if packet.len() < 40 || !matches!(packet[6], 6 | 17 | 58) {
                return packet;
            }
            let Ok(ip) = ipv6::parse(&packet) else {
                return packet;
            };
            (IpAddr::V6(ip.src), IpAddr::V6(ip.dst), packet[6], 40)
        }
        _ => return packet,
    };
    let field = match protocol {
        6 => at + 16,
        17 => at + 6,
        1 | 58 => at + 2,
        _ => return packet,
    };
    if field + 2 > packet.len() {
        return packet;
    }
    packet[field] = 0;
    packet[field + 1] = 0;
    let sum = match (protocol, source, destination) {
        (1, ..) => checksum::checksum(&packet[at..]),
        (_, s, d) => checksum::transport_checksum(s, d, protocol, &packet[at..]),
    };
    packet[field..field + 2].copy_from_slice(&sum.to_be_bytes());
    packet
}

/// The initial sequence numbers of one conversation: the kernel's and the stack's, per pair of
/// ports (the prober's, the system's).
/// (when, TSval, sequence number, length) of a segment of the kernel's.
type KernelStamp = (u64, u32, u32, u32);
/// (sequence number, length, TSval) of a segment of the stack's.
type OurStamp = (u32, u32, u32);

#[derive(Default)]
struct Numbers {
    kernel: HashMap<(u16, u16), Vec<(u64, u32)>>,
    ours: HashMap<(u16, u16), u32>,
    /// Timestamp of the SYN-ACK, the kernel's and the stack's: a SYN cookie keeps the options
    /// of the SYN in it, so the echo of it has to be the stack's.
    kernel_ts: HashMap<(u16, u16), u32>,
    ours_ts: HashMap<(u16, u16), u32>,
    /// Port the kernel chose for an outgoing connection, and the one the stack did.
    ports: Option<(u16, u16)>,
    /// Every later segment with a timestamp, so that the prober's echo of one can be turned
    /// into the echo of the stack's.
    kernel_stamps: HashMap<(u16, u16), Vec<KernelStamp>>,
    ours_stamps: HashMap<(u16, u16), Vec<OurStamp>>,
}

impl Numbers {
    fn of(c: &Conversation) -> Numbers {
        let mut n = Numbers::default();
        for p in c.packets.iter().filter(|p| p.dir == Dir::Rx) {
            if let Some(d) = decode::packet(p)
                && let Body::Tcp(t) = &d.body
                && let Some((value, _)) = t.parsed.timestamp
            {
                n.kernel_stamps
                    .entry((t.dport, t.sport))
                    .or_default()
                    .push((p.t_us, value, t.seq, t.payload));
            }
            if let Some(d) = decode::packet(p)
                && let Body::Tcp(t) = &d.body
                && t.syn()
            {
                if let Some((value, _)) = t.parsed.timestamp {
                    n.kernel_ts.insert((t.dport, t.sport), value);
                }
                n.kernel
                    .entry((t.dport, t.sport))
                    .or_default()
                    .push((p.t_us, t.seq));
            }
        }
        n
    }

    /// The stack's TSval of the segment the kernel stamped `echo`: the same bytes, sent for
    /// the same time.
    fn echo(&self, key: (u16, u16), echo: u32, at: u64) -> Option<u32> {
        let kernel = self.kernel_stamps.get(&key)?;
        let index = kernel.iter().position(|s| s.0 <= at && s.1 == echo)?;
        let (_, _, seq, length) = kernel[index];
        let same = |a: u32, b: u32| a == seq && b == length;
        let time = kernel[..index].iter().filter(|s| same(s.2, s.3)).count();
        let seq = self.translate(key, seq, at);
        let ours: Vec<u32> = self
            .ours_stamps
            .get(&key)?
            .iter()
            .filter(|s| s.0 == seq && s.1 == length)
            .map(|s| s.2)
            .collect();
        ours.get(time).or_else(|| ours.last()).copied()
    }

    /// What the stack calls a sequence number the kernel calls `value`, at time `at`.
    fn translate(&self, key: (u16, u16), value: u32, at: u64) -> u32 {
        let Some(ours) = self.ours.get(&key) else {
            return value;
        };
        let Some((_, theirs)) = self
            .kernel
            .get(&key)
            .and_then(|v| v.iter().rev().find(|(t, _)| *t <= at))
        else {
            return value;
        };
        let near = value.wrapping_sub(*theirs).wrapping_add(1 << 24) < (1 << 25);
        if near {
            value.wrapping_sub(*theirs).wrapping_add(*ours)
        } else {
            value
        }
    }
}

/// Rewrites what a packet of the prober says about the kernel's numbers into the stack's.
fn translate(numbers: &Numbers, p: &Packet) -> Vec<u8> {
    let (mut bytes, cut) = whole(p);
    let Some(d) = decode::packet(p) else {
        return bytes;
    };
    let at = match d.src {
        IpAddr::V4(_) => usize::from(bytes[0] & 0x0f) * 4,
        IpAddr::V6(_) => 40,
    };
    let put = |bytes: &mut Vec<u8>, at: usize, v: u32| {
        if let Some(b) = bytes.get_mut(at..at + 4) {
            b.copy_from_slice(&v.to_be_bytes());
        }
    };
    let get = |bytes: &[u8], at: usize| {
        bytes
            .get(at..at + 4)
            .map(|b| u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    };
    let mut changed = cut;
    match &d.body {
        Body::Tcp(t) if !d.fragment => {
            let mut dport = t.dport;
            if let Some((kernel, ours)) = numbers.ports
                && dport == kernel
            {
                dport = ours;
                bytes[at + 2..at + 4].copy_from_slice(&ours.to_be_bytes());
                changed = true;
            }
            let key = (
                t.sport,
                if numbers.ports.is_some() {
                    dport
                } else {
                    t.dport
                },
            );
            let key_kernel = (t.sport, t.dport);
            let shifted = |v: u32| {
                if numbers.ports.is_some() {
                    // Outgoing: the kernel's numbers are filed under its own port.
                    let ours = numbers.ours.get(&key);
                    let theirs = numbers.kernel.get(&key_kernel).and_then(|v| v.first());
                    match (ours, theirs) {
                        (Some(o), Some((_, k))) => v.wrapping_sub(*k).wrapping_add(*o),
                        _ => v,
                    }
                } else {
                    numbers.translate(key, v, p.t_us)
                }
            };
            if t.has_ack() {
                let v = shifted(t.ack);
                changed |= v != t.ack;
                put(&mut bytes, at + 8, v);
            }
            // SACK blocks.
            let header = usize::from(bytes[at + 12] >> 4) * 4;
            let mut i = at + 20;
            while i + 1 < at + header && i + 1 < bytes.len() {
                match bytes[i] {
                    0 => break,
                    1 => i += 1,
                    kind => {
                        let len = usize::from(bytes[i + 1]).max(2);
                        if kind == 8
                            && len == 10
                            && let Some(echo) = get(&bytes, i + 6)
                        {
                            let ours = if numbers.kernel_ts.get(&key) == Some(&echo) {
                                numbers.ours_ts.get(&key).copied()
                            } else {
                                numbers.echo(key, echo, p.t_us)
                            };
                            if let Some(ours) = ours {
                                put(&mut bytes, i + 6, ours);
                                changed = true;
                            }
                        }
                        if kind == 5 {
                            let mut b = i + 2;
                            while b + 4 <= i + len {
                                if let Some(v) = get(&bytes, b) {
                                    put(&mut bytes, b, shifted(v));
                                    changed = true;
                                }
                                b += 4;
                            }
                        }
                        i += len;
                    }
                }
            }
        }
        // An error quoting one of the system's segments names its sequence number. An ICMP
        // quote may hold no more than the ports and that number.
        Body::Icmp { .. } => {
            let quoted = at + 8;
            let inner = match bytes.get(quoted).map(|b| b >> 4) {
                Some(4) if bytes.get(quoted + 9) == Some(&6) => {
                    Some(quoted + usize::from(bytes[quoted] & 0x0f) * 4)
                }
                Some(6) if bytes.get(quoted + 6) == Some(&6) => Some(quoted + 40),
                _ => None,
            };
            if let Some(inner) = inner
                && let Some(word) = get(&bytes, inner)
                && let Some(seq) = get(&bytes, inner + 4)
            {
                // The quote is of the system's segment: its source is the system's port.
                let key = ((word & 0xffff) as u16, (word >> 16) as u16);
                let v = numbers.translate(key, seq, p.t_us);
                if v != seq {
                    put(&mut bytes, inner + 4, v);
                    changed = true;
                }
            }
        }
        _ => {}
    }
    if changed { checksummed(bytes) } else { bytes }
}

struct Replay {
    stack: Stack,
    app: App,
    numbers: Numbers,
    out: Vec<Packet>,
}

impl Replay {
    fn record<T: std::ops::Deref<Target = [u8]>>(&mut self, transmit: &[T], at: Duration) {
        for bytes in transmit {
            let packet = Packet {
                t_us: (at - ORIGIN).as_micros() as u64,
                dir: Dir::Rx,
                len: bytes.len() as u32,
                bytes: bytes[..bytes.len().min(rsh_netstack::observe::KEEP_BYTES)].to_vec(),
            };
            if let Some(d) = decode::packet(&packet)
                && let Body::Tcp(t) = &d.body
                && t.syn()
            {
                let port = t.sport;
                if let Some(kernel) = self
                    .numbers
                    .kernel
                    .keys()
                    .find(|(a, _)| *a == t.dport)
                    .map(|(_, b)| *b)
                    && kernel != port
                {
                    self.numbers.ports = Some((kernel, port));
                }
                self.numbers.ours.insert((t.dport, port), t.seq);
                if let Some((value, _)) = t.parsed.timestamp {
                    self.numbers.ours_ts.insert((t.dport, port), value);
                }
            }
            if let Some(d) = decode::packet(&packet)
                && let Body::Tcp(t) = &d.body
                && let Some((value, _)) = t.parsed.timestamp
            {
                self.numbers
                    .ours_stamps
                    .entry((t.dport, t.sport))
                    .or_default()
                    .push((t.seq, t.payload, value));
            }
            self.out.push(packet);
        }
    }

    fn apply(&mut self, actions: Actions, at: Duration) {
        // The application's answers come in the same instant.
        let mut queue = VecDeque::from([actions]);
        for _ in 0..4096 {
            let Some(mut actions) = queue.pop_front() else {
                break;
            };
            self.record(&actions.transmit, at);
            let events = std::mem::take(&mut actions.app);
            if !events.is_empty() {
                self.app.events(&mut self.stack, &events, at);
            }
            let between = std::mem::take(&mut self.app.emitted);
            if !between.is_empty() || !events.is_empty() {
                queue.extend(between);
                queue.push_back(self.stack.poll(at));
            }
        }
    }

    /// Runs timers up to `until`.
    fn run_to(&mut self, until: Duration) {
        for _ in 0..10_000 {
            let next = [self.stack.next_poll(), self.app.next_due()]
                .into_iter()
                .flatten()
                .min();
            match next {
                Some(t) if t <= until => {
                    self.app.run_timers(&mut self.stack, t);
                    let actions = self.stack.poll(t);
                    // What the application's timed steps sent comes first.
                    for before in std::mem::take(&mut self.app.emitted) {
                        self.apply(before, t);
                    }
                    self.apply(actions, t);
                }
                _ => break,
            }
        }
    }
}

fn surface() -> Surface {
    Surface {
        tcp: PortTable {
            open: PortSet::of(&[7, 9, 80]),
            ..PortTable::default()
        },
        udp: PortTable {
            open: PortSet::of(&[7, 9999]),
            ..PortTable::default()
        },
        ..Surface::default()
    }
}

fn variant(mut persona: NetPersona, variant: &str) -> NetPersona {
    match variant {
        "cookies" => {
            if let Some(c) = persona.tcp.syn_cookies.as_mut() {
                c.when = CookieWhen::Always;
            }
        }
        "expiry" => {
            if let Some(m) = persona.ip.path_mtu.as_mut() {
                m.lifetime_ms = 10_000;
            }
            if let Some(m) = persona.ipv6.as_mut().and_then(|v| v.path_mtu.as_mut()) {
                m.lifetime_ms = 10_000;
            }
        }
        "keepalive" => {
            persona.tcp.connection.keepalive = Some(KeepaliveSpec {
                idle_ms: 2000,
                interval_ms: 1000,
                probes: 3,
                probe_byte: false,
            });
        }
        _ => {}
    }
    persona
}

/// The link-layer address the observed system put in its neighbour advertisements. A stack
/// behind a TUN device has none of its own; a deployment on Ethernet configures one.
fn link_address(o: &Observation) -> Option<HexBytes> {
    o.conversations
        .iter()
        .flat_map(|c| &c.packets)
        .filter(|p| p.dir == Dir::Rx)
        .find_map(|p| {
            let b = &p.bytes;
            let advertisement = b.first().is_some_and(|v| v >> 4 == 6)
                && b.get(6) == Some(&58)
                && b.get(40) == Some(&136)
                && b.get(64..66) == Some(&[2, 1]);
            advertisement
                .then(|| b.get(66..72).map(|a| HexBytes(a.to_vec())))
                .flatten()
        })
}

/// When the observed system sent data it had not sent before, per pair of ports: the time
/// its application took to answer. Nothing says it where the command came with a closed
/// window, as the data then leaves when the window lets it.
fn new_data_times(c: &Conversation) -> HashMap<(u16, u16), Vec<Duration>> {
    let mut highest: HashMap<(u16, u16), u32> = HashMap::new();
    let mut times: HashMap<(u16, u16), Vec<Duration>> = HashMap::new();
    let mut hidden: Vec<(u16, u16)> = Vec::new();
    for p in &c.packets {
        let Some(Body::Tcp(t)) = decode::packet(p).map(|d| d.body) else {
            continue;
        };
        if p.dir == Dir::Tx {
            if t.payload > 0 && t.window == 0 {
                hidden.push((t.sport, t.dport));
            }
            continue;
        }
        let key = (t.dport, t.sport);
        if hidden.contains(&key) {
            continue;
        }
        let end = t.seq.wrapping_add(t.payload);
        if t.syn() {
            highest.remove(&key);
        } else if t.payload > 0
            && highest
                .get(&key)
                .is_none_or(|h| end.wrapping_sub(*h).cast_signed() > 0)
        {
            highest.insert(key, end);
            times
                .entry(key)
                .or_default()
                .push(ORIGIN + Duration::from_micros(p.t_us));
        }
    }
    times
}

fn replay(o: &Observation, c: &Conversation, persona: &NetPersona) -> Conversation {
    let mut persona = variant(persona.clone(), &c.variant);
    if let Some(n) = persona.ipv6.as_mut().and_then(|v| v.neighbor.as_mut()) {
        n.link_address = link_address(o);
    }
    let persona = Arc::new(persona);
    let env: Arc<dyn Env> = Arc::new(TestEnv::new(1_700_000_000, 7));
    let hosts = [
        o.reference.target4.map(IpAddr::V4),
        o.reference.target6.map(IpAddr::V6),
    ]
    .into_iter()
    .flatten()
    .map(|address| HostConfig {
        address,
        persona: persona.clone(),
        surface: surface(),
        uptime_at_origin: Duration::from_secs(3 * 86_400 + 1234),
    })
    .collect();
    let limits = StackLimits {
        max_half_open_per_source: 512,
        max_half_open: 4096,
        max_connections_per_source: 4096,
        ..Default::default()
    };
    let stack = Stack::new(StackConfig { hosts, limits }, env).expect("stack");
    let mut r = Replay {
        stack,
        app: App {
            answered: new_data_times(c),
            ..App::default()
        },
        numbers: Numbers::of(c),
        out: Vec::new(),
    };
    let last = c.packets.iter().map(|p| p.t_us).max().unwrap_or(0);
    for p in c.packets.iter().filter(|p| p.dir == Dir::Tx) {
        let at = ORIGIN + Duration::from_micros(p.t_us);
        r.run_to(at);
        let bytes = translate(&r.numbers, p);
        r.out.push(Packet {
            t_us: p.t_us,
            dir: Dir::Tx,
            len: bytes.len() as u32,
            bytes: bytes[..bytes.len().min(rsh_netstack::observe::KEEP_BYTES)].to_vec(),
        });
        let actions = r.stack.handle_packet(at, &bytes);
        r.apply(actions, at);
    }
    r.run_to(ORIGIN + Duration::from_micros(last) + TAIL);
    r.out.sort_by_key(|p| p.t_us);
    Conversation {
        id: c.id.clone(),
        variant: c.variant.clone(),
        packets: r.out,
        notes: BTreeMap::new(),
    }
}

/// Conversations that are not identical in a replay, with the most they may differ by and
/// why. A name ending in `*` covers every conversation it begins; the first entry that covers
/// a conversation counts.
const EXPECTED: &[(&str, Class, &str)] = &[
    (
        "data4/push-smallwin",
        Class::Segmentation,
        "where the kernel cuts a short segment at the end of a small window moves from run to run",
    ),
    (
        "data4/push-win14600",
        Class::Segmentation,
        "the same: the 120 bytes left of the window leave on their own at varying places",
    ),
    (
        "pmtu4/tcp",
        Class::Segmentation,
        "after a path MTU report the kernel cuts each buffer of two or three segments on its \
         own, and how the data was buffered varies from run to run",
    ),
    ("pmtu6/tcp", Class::Segmentation, "the same over IPv6"),
    (
        "ack/full",
        Class::AckPacing,
        "the kernel's window dips while its application has not read yet; the replayed \
         application reads at once",
    ),
    ("ack/pairs", Class::AckPacing, "the same"),
    (
        "window/fill",
        Class::AckPacing,
        "with nothing read the kernel's window shrinks faster than the bytes held: it charges \
         whole receive buffers, whose size depends on the network driver",
    ),
    (
        "challenge4/data-old",
        Class::AckPacing,
        "the kernel's acknowledgment left before its application answered; the replayed one \
         answers at once",
    ),
    (
        "fin4/then-data",
        Class::AckPacing,
        "the kernel acknowledged before its application closed; the replayed one closes at once",
    ),
    // PSH: the kernel's positions inside a long write move from run to run.
    (
        "cookie4/connect",
        Class::Push,
        "PSH positions inside a long write",
    ),
    ("cookie6/connect", Class::Push, "the same"),
    ("rto4/data-nots", Class::Push, "the same"),
    ("window/zero", Class::Push, "the same"),
    ("data4/*", Class::Push, "the same"),
    // Answers that end with a close, and two of the silent prober's long writes.
    ("close4/answer-*", Class::Push, "the same"),
    ("close6/answer-*", Class::Push, "the same"),
    ("close4/head-body", Class::Push, "the same"),
    ("close4/shut", Class::Push, "the same"),
    ("close4/window-exact", Class::Push, "the same"),
    ("quiet4/w3000", Class::Push, "the same"),
    ("quiet4/c5000", Class::Push, "the same"),
    ("quiet4/tail-lost", Class::Push, "the same"),
    ("data6/*", Class::Push, "the same"),
    ("zerowin4/closed", Class::Push, "the same"),
    ("zerowin6/closed", Class::Push, "the same"),
    ("zerowin4/nosack-loss", Class::Push, "the same"),
    ("zerowin4/nosack-spurious", Class::Push, "the same"),
    // PSH again: these write more than a flight holds.
    ("cookie4/data-ts", Class::Push, "the same"),
    ("idle4/*", Class::Push, "the same"),
    ("idle6/*", Class::Push, "the same"),
    (
        "pmtu4/tcp-below-floor",
        Class::Segmentation,
        "as pmtu4/tcp: the kernel cuts each buffer on its own after the report",
    ),
    (
        "window/reopen-128",
        Class::AckPacing,
        "the replay's round trip is shorter than the guest's, so it probes the closed window \
         once before the window reopens; the kernel's probe was not due yet",
    ),
    // Known gap: the kernel repeats the options of a packet in its answer, the stack sends
    // none. What it decides about the options is held by
    // `the_captured_persona_judges_ip_options_as_the_kernel`.
    (
        "ipopt4/more-cipso-*",
        Class::Different,
        "options not repeated",
    ),
    ("ipopt4/more-ts-overflow14", Class::Different, "the same"),
    ("ipopt4/more-ts-full-*", Class::Different, "the same"),
    ("ipopt4/more-ts-room-flag5", Class::Different, "the same"),
    (
        "cookie6/data-mss8940",
        Class::Window,
        "without window scaling the kernel's window returns to the 62580 it offered once the \
         data is read, and the stack keeps the edge it had, 7 bytes lower; the room the kernel \
         decides this by is not observable",
    ),
    ("cookie6/data-mss9000", Class::Window, "the same"),
    // What the last flight sends beyond the kernel's is cut off first (`without_overshoot`).
    ("ecn4/echo", Class::Push, "the same"),
    ("ecn6/echo", Class::Push, "the same"),
    // The conversations below depend on how long the emulated guest took; the captures that
    // were not used as the reference show the other answer.
    (
        "zerowin4/closed-partial",
        Class::Segmentation,
        "the replay sends a tail loss probe, as the kernel did in two other captures of this \
         conversation; in this one the window closed before the kernel sent it",
    ),
    ("zerowin6/closed-partial", Class::Segmentation, "the same"),
    (
        "ecn4/retransmit",
        Class::AckPacing,
        "the replay acknowledges before its application answers, as the kernel did in two other \
         captures of this conversation; in this one the answer carried the acknowledgment",
    ),
    (
        "ecn6/retransmit",
        Class::Timing,
        "the kernel's retransmission timeout holds a round trip it measured inside the guest, \
         which the prober's capture does not show (300 to 410 ms in three captures)",
    ),
];

/// Takes off `replayed` the data beyond the last byte the kernel sent, and says how many
/// segments that was. The stack grows its window after an ECE by a segment a round trip and
/// CUBIC by less, so its last flight of `ecn*/echo`, which is never acknowledged, is one
/// segment longer.
fn without_overshoot(replayed: &mut Conversation, kernel: &Conversation) -> usize {
    let last = data_ends(kernel).into_iter().flatten().max().unwrap_or(0);
    let mut beyond = data_ends(replayed)
        .into_iter()
        .map(|end| end.is_some_and(|end| end > last));
    let before = replayed.packets.len();
    replayed.packets.retain(|_| !beyond.next().unwrap_or(false));
    before - replayed.packets.len()
}

/// For each packet, where it ends if it is data the system sent, counted from the system's
/// initial sequence number.
fn data_ends(c: &Conversation) -> Vec<Option<u32>> {
    let mut isn = None;
    let mut ends = Vec::new();
    for p in &c.packets {
        let mut end = None;
        if p.dir == Dir::Rx
            && let Some(Body::Tcp(t)) = decode::packet(p).map(|d| d.body)
        {
            if t.syn() {
                isn = Some(t.seq);
            }
            if let (Some(isn), true) = (isn, t.payload > 0) {
                end = Some(t.seq.wrapping_add(t.payload).wrapping_sub(isn));
            }
        }
        ends.push(end);
    }
    ends
}

fn expected(id: &str) -> Class {
    EXPECTED
        .iter()
        .find(|(name, ..)| {
            name.strip_suffix('*')
                .map_or(id == *name, |prefix| id.starts_with(prefix))
        })
        .map_or(Class::Identical, |(_, class, _)| *class)
}

#[test]
fn the_captured_persona_answers_as_the_kernel_did() {
    let persona = persona();
    let reference = observation();
    let mut replayed = Observation {
        schema: reference.schema.clone(),
        reference: reference.reference.clone(),
        sysctls: BTreeMap::new(),
        conversations: reference
            .conversations
            .iter()
            .map(|c| replay(&reference, c, &persona))
            .collect(),
        tools: reference.tools.clone(),
    };
    // Debugging aid: what the stack answered, in the observation's own form.
    if let Some(path) = std::env::var_os("RSH_REPLAY_DUMP") {
        let text = serde_json::to_string(&replayed).expect("serialises");
        std::fs::write(path, text).expect("dump written");
    }
    for (ours, kernel) in replayed
        .conversations
        .iter_mut()
        .zip(&reference.conversations)
    {
        if matches!(ours.id.as_str(), "ecn4/echo" | "ecn6/echo") {
            let cut = without_overshoot(ours, kernel);
            assert!(cut <= 1, "{}: {cut} segments beyond the kernel's", ours.id);
        }
    }
    let report = compare(&reference, &replayed);
    let unexpected: Vec<String> = report
        .differences
        .iter()
        .filter(|d| d.class > expected(&d.id))
        .map(|d| {
            format!(
                "{} [{}]: {:?}\n  kernel:\n    {}\n  stack:\n    {}",
                d.id,
                d.variant,
                d.class,
                d.reference.join("\n    "),
                d.observed.join("\n    ")
            )
        })
        .collect();
    assert!(
        unexpected.is_empty(),
        "{} of {} conversations differ unexpectedly ({:?}):\n{}",
        unexpected.len(),
        report.conversations,
        report.counts,
        unexpected.join("\n")
    );
}

/// Each rule of how an answer ends, what is sent again and what a repeated or foreign
/// segment does is what makes its conversation the kernel's: with the rule off the replay
/// differs.
#[test]
fn the_rules_of_the_end_of_a_connection_are_each_needed() {
    type Off = fn(&mut NetPersona);
    let rules: [(&str, &str, Off); 7] = [
        ("fin_on_last_data", "close4/two-small", |p| {
            p.tcp.connection.fin_on_last_data = false;
        }),
        ("retransmit_as_sent", "quiet4/m300x4-nosack", |p| {
            p.tcp.connection.retransmit_as_sent = false;
        }),
        ("retransmit_collapse", "quiet4/c1000-nosack", |p| {
            p.tcp.connection.retransmit_collapse = false;
        }),
        ("ts_recent_from_duplicates", "dup4/data", |p| {
            p.tcp.connection.ts_recent_from_duplicates = false;
        }),
        ("half_open.ack_number_first", "synrcv4/rst-badts", |p| {
            p.tcp.connection.half_open.ack_number_first = false;
        }),
        ("zero_mss_is_absent", "data4/mss0", |p| {
            p.tcp.syn_validation.zero_mss_is_absent = false;
        }),
        ("syn_ack.ecn.cwr_on_repeated_data", "dup4/cwr", |p| {
            p.tcp.syn_ack.ecn.cwr_on_repeated_data = false;
        }),
    ];
    let reference = observation();
    for (rule, id, off) in rules {
        let c = reference.conversation(id).expect(id);
        let class = |persona: &NetPersona| {
            let one = |conversations: Vec<Conversation>| Observation {
                schema: reference.schema.clone(),
                reference: reference.reference.clone(),
                sysctls: BTreeMap::new(),
                conversations,
                tools: BTreeMap::new(),
            };
            let ours = one(vec![replay(&reference, c, persona)]);
            let report = compare(&one(vec![c.clone()]), &ours);
            report
                .differences
                .first()
                .map_or(Class::Identical, |d| d.class)
        };
        let mut without = persona();
        off(&mut without);
        assert!(class(&persona()) <= expected(id), "{id} with {rule}");
        assert!(class(&without) > expected(id), "{id} without {rule}");
    }
}

/// Whether IP options are refused, and at which byte, is the kernel's even where the answers
/// differ by the options it repeats in them.
#[test]
fn the_captured_persona_judges_ip_options_as_the_kernel() {
    let persona = persona();
    let reference = observation();
    let verdicts = |c: &Conversation| -> Vec<(u8, u8, u8)> {
        c.packets
            .iter()
            .filter(|p| p.dir == Dir::Rx)
            .filter_map(|p| match decode::packet(p)?.body {
                // The first of the four bytes is the pointer of a parameter problem.
                Body::Icmp {
                    kind, code, rest, ..
                } => Some((kind, code, if kind == 12 { rest[0] } else { 0 })),
                _ => None,
            })
            .collect()
    };
    let mut judged = 0;
    for c in reference
        .conversations
        .iter()
        .filter(|c| c.id.starts_with("ipopt4/more-"))
    {
        let ours = replay(&reference, c, &persona);
        assert_eq!(verdicts(&ours), verdicts(c), "{}", c.id);
        judged += 1;
    }
    assert_eq!(judged, 15);
}

/// The shipped persona is what the compiler makes of the shipped observation.
#[test]
fn the_captured_persona_is_the_compiled_observation() {
    let compiled = compile::persona(&observation(), "linux-6.18").expect("compiles");
    assert_eq!(compiled.persona, persona());
    let text = std::fs::read_to_string(profile("provenance.json")).expect("provenance.json");
    let stored: serde_json::Value = serde_json::from_str(&text).expect("provenance parses");
    assert_eq!(
        stored["provenance"],
        serde_json::to_value(&compiled.provenance).expect("serialises")
    );
}

/// Packets the system sent in a conversation that `keep` takes.
fn sent_tcp(c: &Conversation, keep: impl Fn(&decode::Tcp) -> bool) -> Vec<decode::Tcp> {
    c.packets
        .iter()
        .filter(|p| p.dir == Dir::Rx)
        .filter_map(|p| match decode::packet(p)?.body {
            Body::Tcp(t) if keep(&t) => Some(t),
            _ => None,
        })
        .collect()
}

/// Full-sized data segments that carry PSH. Where in a long write they fall moves from run to
/// run (class `push` above), but how many there are does not.
fn pushed_full(c: &Conversation) -> usize {
    let data = sent_tcp(c, |t| t.payload > 0);
    let full = data.iter().map(|t| t.payload).max().unwrap_or(0);
    data.iter()
        .filter(|t| t.payload == full && t.flags & 0x08 != 0)
        .count()
}

#[test]
fn the_captured_persona_pushes_as_often_as_the_kernel() {
    let persona = persona();
    let reference = observation();
    let (mut kernel, mut stack) = (0, 0);
    for c in reference
        .conversations
        .iter()
        .filter(|c| c.id.starts_with("data"))
    {
        let ours = replay(&reference, c, &persona);
        let (theirs, ours) = (pushed_full(c), pushed_full(&ours));
        assert!(
            theirs < 4 || ours * 3 >= theirs,
            "{}: {ours} against {theirs}",
            c.id
        );
        kernel += theirs;
        stack += ours;
    }
    assert!(kernel > 50, "the observation has long writes: {kernel}");
    assert!(
        stack * 4 >= kernel * 3 && stack * 10 <= kernel * 13,
        "full segments with PSH: {stack} against {kernel}"
    );
}

/// The number of acknowledgments without data says how long the receiver acknowledged at
/// once, which the classes above do not see.
#[test]
fn the_captured_persona_acknowledges_as_often_as_the_kernel() {
    let persona = persona();
    let reference = observation();
    for c in reference
        .conversations
        .iter()
        .filter(|c| c.id.starts_with("ack/"))
    {
        let bare = |c: &Conversation| sent_tcp(c, |t| t.payload == 0 && t.flags == 0x10).len();
        let ours = bare(&replay(&reference, c, &persona));
        assert!(
            ours.abs_diff(bare(c)) <= 1,
            "{}: {ours} against {}",
            c.id,
            bare(c)
        );
    }
}

/// New data segments the system sent between one bare acknowledgment of the prober and the
/// next.
fn flights(c: &Conversation) -> Vec<usize> {
    let mut flights = vec![0];
    let mut highest = None::<u32>;
    for p in &c.packets {
        let Some(d) = decode::packet(p) else { continue };
        let Body::Tcp(t) = d.body else { continue };
        if p.dir == Dir::Tx {
            if !t.syn() && !t.rst() && t.payload == 0 {
                flights.push(0);
            }
            continue;
        }
        let end = t.seq.wrapping_add(t.payload);
        if t.payload > 0 && highest.is_none_or(|h| end.wrapping_sub(h).cast_signed() > 0) {
            highest = Some(end);
            *flights.last_mut().expect("never empty") += 1;
        }
    }
    flights.retain(|&n| n > 0);
    flights
}

/// What an ECE does to the flight, and how the window grows before and after it, is the
/// kernel's. The last flight is left out by one segment: by then CUBIC, which the stack does
/// not model, departs from growth by one segment a round trip.
#[test]
fn the_captured_persona_sends_the_flights_the_kernel_sent_around_an_ece() {
    let persona = persona();
    let reference = observation();
    for id in ["ecn4/echo", "ecn6/echo"] {
        let c = reference.conversation(id).expect(id);
        let kernel = flights(c);
        let stack = flights(&replay(&reference, c, &persona));
        assert_eq!(kernel.len(), 6, "{id}: {kernel:?}");
        assert_eq!(stack.len(), 6, "{id}: {stack:?}");
        assert_eq!(stack[..5], kernel[..5], "{id}: {stack:?} {kernel:?}");
        assert!(
            stack[5].abs_diff(kernel[5]) <= 1,
            "{id}: {stack:?} {kernel:?}"
        );
    }
}
