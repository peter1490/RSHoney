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
    Read,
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
}

fn pattern(from: usize, n: usize) -> Vec<u8> {
    (from..from + n).map(|i| b'a' + (i % 26) as u8).collect()
}

impl App {
    fn later(&mut self, due: Duration, conn: ConnId, step: Step) {
        let (kind, n) = match step {
            Step::Write(n) => (0, n),
            Step::Read => (1, 0),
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
}

impl Numbers {
    fn of(c: &Conversation) -> Numbers {
        let mut n = Numbers::default();
        for p in c.packets.iter().filter(|p| p.dir == Dir::Rx) {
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
                            && get(&bytes, i + 6) == numbers.kernel_ts.get(&key).copied()
                            && let Some(ours) = numbers.ours_ts.get(&key)
                        {
                            put(&mut bytes, i + 6, *ours);
                            changed = true;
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
        // An error quoting one of the system's segments names its sequence number.
        Body::Icmp { quote: Some(q), .. } => {
            if let Body::Tcp(t) = &q.body {
                let inner = at
                    + 8
                    + match q.src {
                        IpAddr::V4(_) => 20,
                        IpAddr::V6(_) => 40,
                    };
                let key = (t.dport, t.sport);
                let v = numbers.translate(key, t.seq, p.t_us);
                put(&mut bytes, inner + 4, v);
                changed = true;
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
        app: App::default(),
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

/// Conversations that are not identical in a replay, the worst class allowed, and why.
/// `*` at the end of a name matches any ending.
/// Conversations that differ, with the most they may differ by. A name ending in `*` covers
/// every conversation it begins; the first entry that covers a conversation counts.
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
    ("data6/*", Class::Push, "the same"),
];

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
    let replayed = Observation {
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
