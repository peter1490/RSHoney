//! Two sans-IO stacks exchanging data over a simulated network that loses, duplicates and
//! reorders packets.

mod common;

use std::collections::BTreeMap;
use std::net::{Ipv4Addr, SocketAddr};
use std::time::Duration;

use bytes::Bytes;
use rsh_netstack::surface::{PortSet, PortTable};
use rsh_netstack::{Actions, ConnError, ConnId, Stack, StackLimits, Surface, TcpState};

const A: Ipv4Addr = Ipv4Addr::new(10, 1, 0, 1);
const B: Ipv4Addr = Ipv4Addr::new(10, 1, 0, 2);
const PORT: u16 = 8080;

/// Impairments, in per-mille.
#[derive(Clone, Copy)]
struct Impair {
    loss: u64,
    dup: u64,
    max_delay_ms: u64,
}

const CLEAN: Impair = Impair {
    loss: 0,
    dup: 0,
    max_delay_ms: 1,
};

struct Net {
    rng: u64,
    impair: Impair,
    queue: BTreeMap<(Duration, u64), (usize, Bytes)>,
    n: u64,
    delivered: u64,
    dropped: u64,
    duplicated: u64,
}

impl Net {
    fn new(seed: u64, impair: Impair) -> Self {
        Net {
            rng: seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1,
            impair,
            queue: BTreeMap::new(),
            n: 0,
            delivered: 0,
            dropped: 0,
            duplicated: 0,
        }
    }

    fn next(&mut self) -> u64 {
        // xorshift64*
        let mut x = self.rng;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.rng = x;
        x.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    fn send(&mut self, now: Duration, to: usize, pkt: Bytes) {
        if self.next() % 1000 < self.impair.loss {
            self.dropped += 1;
            return;
        }
        let copies = if self.next() % 1000 < self.impair.dup {
            self.duplicated += 1;
            2
        } else {
            1
        };
        for _ in 0..copies {
            let delay = 1 + self.next() % self.impair.max_delay_ms.max(1);
            self.n += 1;
            self.queue.insert(
                (now + Duration::from_millis(delay), self.n),
                (to, pkt.clone()),
            );
        }
    }
}

struct Sim {
    stacks: [Stack; 2],
    net: Net,
    now: Duration,
    same_time_steps: u32,
}

fn surface_open(port: u16) -> Surface {
    Surface {
        tcp: PortTable {
            open: PortSet::of(&[port]),
            ..PortTable::default()
        },
        ..Surface::default()
    }
}

impl Sim {
    fn new(seed: u64, impair: Impair, limits: StackLimits) -> Self {
        let a = common::stack_with(
            common::persona("illustrative-alpha"),
            A,
            Surface::default(),
            limits.clone(),
            seed,
        );
        let b = common::stack_with(
            common::persona("illustrative-beta"),
            B,
            surface_open(PORT),
            limits,
            seed.wrapping_add(1),
        );
        Sim {
            stacks: [a, b],
            net: Net::new(seed, impair),
            now: Duration::from_secs(1),
            same_time_steps: 0,
        }
    }

    fn route(&mut self, from: usize, actions: Actions) {
        for p in actions.transmit {
            self.net.send(self.now, 1 - from, p);
        }
    }

    fn flush(&mut self) {
        for i in 0..2 {
            let a = self.stacks[i].take();
            self.route(i, a);
        }
    }

    /// Advances to the next event (delivery or timer). Returns false when nothing is pending.
    fn step(&mut self) -> bool {
        self.flush();
        let net_next = self.net.queue.keys().next().map(|k| k.0);
        let timers = self.stacks.iter().filter_map(|s| s.next_poll()).min();
        let next = match (net_next, timers) {
            (Some(a), Some(b)) => a.min(b),
            (Some(a), None) => a,
            (None, Some(b)) => b,
            (None, None) => return false,
        };
        if next <= self.now {
            self.same_time_steps += 1;
            assert!(self.same_time_steps < 100_000, "livelock at {:?}", self.now);
        } else {
            self.same_time_steps = 0;
        }
        self.now = self.now.max(next);
        while let Some((&k, _)) = self.net.queue.iter().next() {
            if k.0 > self.now {
                break;
            }
            let Some((to, pkt)) = self.net.queue.remove(&k) else {
                break;
            };
            self.net.delivered += 1;
            let a = self.stacks[to].handle_packet(self.now, &pkt);
            self.route(to, a);
        }
        for i in 0..2 {
            if self.stacks[i].next_poll().is_some_and(|t| t <= self.now) {
                let a = self.stacks[i].poll(self.now);
                self.route(i, a);
            }
        }
        true
    }
}

fn pattern(len: usize, salt: u8) -> Vec<u8> {
    (0..len)
        .map(|i| (i as u8).wrapping_mul(31).wrapping_add((i >> 8) as u8) ^ salt)
        .collect()
}

/// Peer state for a simple app: send `out`, then shut down; read everything until EOF.
struct App {
    id: Option<ConnId>,
    out: Vec<u8>,
    sent: usize,
    shut: bool,
    got: Vec<u8>,
    eof: bool,
    error: Option<ConnError>,
    read_enabled: bool,
    closed: bool,
}

impl App {
    fn new(out: Vec<u8>) -> Self {
        App {
            id: None,
            out,
            sent: 0,
            shut: false,
            got: Vec::new(),
            eof: false,
            error: None,
            read_enabled: true,
            closed: false,
        }
    }

    fn pump(&mut self, s: &mut Stack) {
        let Some(id) = self.id else { return };
        if self.closed {
            return;
        }
        while self.sent < self.out.len() {
            match s.send(id, &self.out[self.sent..]) {
                Ok(0) => break,
                Ok(n) => self.sent += n,
                Err(ConnError::WouldBlock | ConnError::NotConnected) => break,
                Err(e) => {
                    self.error = Some(e);
                    return;
                }
            }
        }
        if self.sent == self.out.len() && !self.shut {
            self.shut = s.shutdown(id).is_ok();
        }
        if !self.read_enabled {
            return;
        }
        let mut buf = [0u8; 4096];
        loop {
            match s.recv(id, &mut buf) {
                Ok(0) => {
                    self.eof = true;
                    break;
                }
                Ok(n) => self.got.extend_from_slice(&buf[..n]),
                Err(ConnError::WouldBlock | ConnError::NotConnected) => break,
                Err(e) => {
                    self.error = Some(e);
                    break;
                }
            }
        }
        if self.eof && self.shut {
            s.close(id);
            self.closed = true;
        }
    }
}

/// Runs a bidirectional exchange of `len_a` and `len_b` bytes; returns the simulation.
fn exchange(seed: u64, impair: Impair, len_a: usize, len_b: usize) -> (Sim, App, App) {
    let mut sim = Sim::new(seed, impair, StackLimits::default());
    let mut a = App::new(pattern(len_a, 0xa5));
    let mut b = App::new(pattern(len_b, 0x5a));
    let now = sim.now;
    a.id = Some(
        sim.stacks[0]
            .connect(
                now,
                SocketAddr::from((A, 40_001)),
                SocketAddr::from((B, PORT)),
            )
            .expect("connect"),
    );
    let deadline = Duration::from_secs(1200);
    while sim.now < deadline {
        if b.id.is_none()
            && let Some(acc) = sim.stacks[1].accept(PORT)
        {
            assert_eq!(acc.remote, SocketAddr::from((A, 40_001)));
            let syn = acc.client_syn.as_ref().expect("client SYN recorded");
            assert_eq!(syn.ip.ttl, 128, "client SYN TTL is alpha's");
            b.id = Some(acc.conn);
        }
        a.pump(&mut sim.stacks[0]);
        b.pump(&mut sim.stacks[1]);
        let done = a.eof && b.eof && a.shut && b.shut;
        if done && sim.stacks.iter().all(|s| s.connection_count() == 0) {
            break;
        }
        if a.error.is_some() || b.error.is_some() {
            break;
        }
        if !sim.step() {
            break;
        }
    }
    (sim, a, b)
}

fn assert_exchanged(sim: &Sim, a: &App, b: &App) {
    assert!(a.error.is_none(), "A error {:?}", a.error);
    assert!(b.error.is_none(), "B error {:?}", b.error);
    assert_eq!(b.got.len(), a.out.len(), "B received all of A's bytes");
    assert!(b.got == a.out, "B received A's bytes in order");
    assert_eq!(a.got.len(), b.out.len(), "A received all of B's bytes");
    assert!(a.got == b.out, "A received B's bytes in order");
    assert!(a.eof && b.eof);
    for s in &sim.stacks {
        assert_eq!(
            s.connection_count(),
            0,
            "connections released after TIME-WAIT"
        );
        assert_eq!(s.buffered_bytes(), 0);
    }
}

#[test]
fn clean_network_bidirectional_transfer() {
    let (sim, a, b) = exchange(1, CLEAN, 100_000, 70_000);
    assert_exchanged(&sim, &a, &b);
    assert_eq!(sim.net.dropped, 0);
}

#[test]
fn transfer_survives_loss_duplication_and_reordering() {
    let impair = Impair {
        loss: 100,
        dup: 50,
        max_delay_ms: 40,
    };
    for seed in 1..=4u64 {
        let (sim, a, b) = exchange(seed, impair, 200_000, 50_000);
        assert_exchanged(&sim, &a, &b);
        assert!(
            sim.net.dropped > 0 && sim.net.duplicated > 0,
            "seed {seed}: impairments applied"
        );
    }
}

#[test]
fn heavy_reordering_without_loss() {
    let impair = Impair {
        loss: 0,
        dup: 200,
        max_delay_ms: 200,
    };
    let (sim, a, b) = exchange(9, impair, 150_000, 1);
    assert_exchanged(&sim, &a, &b);
}

#[test]
fn flow_control_with_a_slow_reader() {
    let mut sim = Sim::new(5, CLEAN, StackLimits::default());
    let mut a = App::new(pattern(1_000_000, 1));
    let mut b = App::new(Vec::new());
    b.read_enabled = false;
    let now = sim.now;
    a.id = Some(
        sim.stacks[0]
            .connect(
                now,
                SocketAddr::from((A, 40_002)),
                SocketAddr::from((B, PORT)),
            )
            .expect("connect"),
    );
    // B does not read for 30 s: A must stall at B's receive buffer, probing the zero window.
    let mut max_b_buffered = 0;
    while sim.now < Duration::from_secs(31) {
        if b.id.is_none() {
            b.id = sim.stacks[1].accept(PORT).map(|x| x.conn);
        }
        a.pump(&mut sim.stacks[0]);
        b.pump(&mut sim.stacks[1]);
        max_b_buffered = max_b_buffered.max(sim.stacks[1].buffered_bytes());
        if !sim.step() {
            break;
        }
    }
    let rcv_buffer = common::persona("illustrative-beta")
        .tcp
        .connection
        .rcv_buffer as usize;
    assert!(
        max_b_buffered <= rcv_buffer + 2 * 1460,
        "receiver buffered {max_b_buffered}"
    );
    assert!(a.sent < a.out.len(), "sender stalled");
    let status = sim.stacks[0].status(a.id.expect("id")).expect("status");
    // B has nothing to send and half-closed at once; A keeps sending into CLOSE-WAIT.
    assert_eq!(status.state, TcpState::CloseWait);
    assert_eq!(status.error, None);
    // Now read: everything arrives.
    b.read_enabled = true;
    while sim.now < Duration::from_secs(600) && b.got.len() < a.out.len() {
        a.pump(&mut sim.stacks[0]);
        b.pump(&mut sim.stacks[1]);
        if !sim.step() {
            break;
        }
    }
    assert!(b.got == a.out);
}

#[test]
fn close_with_unread_data_resets_the_peer() {
    let mut sim = Sim::new(6, CLEAN, StackLimits::default());
    let now = sim.now;
    let ida = sim.stacks[0]
        .connect(
            now,
            SocketAddr::from((A, 40_003)),
            SocketAddr::from((B, PORT)),
        )
        .expect("connect");
    let mut idb = None;
    for _ in 0..1000 {
        if idb.is_none() {
            idb = sim.stacks[1].accept(PORT).map(|x| x.conn);
        }
        if idb.is_some() {
            break;
        }
        if !sim.step() {
            break;
        }
    }
    let idb = idb.expect("accepted");
    assert_eq!(sim.stacks[0].send(ida, b"unread"), Ok(6));
    for _ in 0..50 {
        sim.step();
    }
    // Beta's persona closes with a reset when data is unread.
    sim.stacks[1].close(idb);
    for _ in 0..50 {
        sim.step();
    }
    let mut buf = [0u8; 16];
    assert_eq!(sim.stacks[0].recv(ida, &mut buf), Err(ConnError::Reset));
}

#[test]
fn simultaneous_close() {
    let mut sim = Sim::new(8, CLEAN, StackLimits::default());
    let now = sim.now;
    let ida = sim.stacks[0]
        .connect(
            now,
            SocketAddr::from((A, 40_004)),
            SocketAddr::from((B, PORT)),
        )
        .expect("connect");
    let mut idb = None;
    while idb.is_none() && sim.step() {
        idb = sim.stacks[1].accept(PORT).map(|x| x.conn);
    }
    let idb = idb.expect("accepted");
    // Let the handshake's final ACK land.
    for _ in 0..5 {
        sim.step();
    }
    sim.stacks[0].shutdown(ida).expect("shutdown a");
    sim.stacks[1].shutdown(idb).expect("shutdown b");
    // Both FINs leave before either arrives.
    sim.flush();
    let mut saw_closing = false;
    for _ in 0..20 {
        sim.step();
        for (s, id) in [(&sim.stacks[0], ida), (&sim.stacks[1], idb)] {
            if let Some(st) = s.status(id) {
                saw_closing |= matches!(st.state, TcpState::Closing | TcpState::TimeWait);
            }
        }
    }
    assert!(saw_closing);
    let mut buf = [0u8; 4];
    assert_eq!(sim.stacks[0].recv(ida, &mut buf), Ok(0));
    assert_eq!(sim.stacks[1].recv(idb, &mut buf), Ok(0));
    sim.stacks[0].close(ida);
    sim.stacks[1].close(idb);
    while sim.step() {}
    assert_eq!(sim.stacks[0].connection_count(), 0);
    assert_eq!(sim.stacks[1].connection_count(), 0);
}

#[test]
fn keepalive_probes_detect_a_dead_peer() {
    // Beta enables keep-alive (2 h idle, 9 probes 75 s apart) and stays silent on exhaustion.
    let mut sim = Sim::new(10, CLEAN, StackLimits::default());
    let now = sim.now;
    let ida = sim.stacks[0]
        .connect(
            now,
            SocketAddr::from((A, 40_005)),
            SocketAddr::from((B, PORT)),
        )
        .expect("connect");
    let mut idb = None;
    while idb.is_none() && sim.step() {
        idb = sim.stacks[1].accept(PORT).map(|x| x.conn);
    }
    let idb = idb.expect("accepted");
    for _ in 0..5 {
        sim.step();
    }
    // A vanishes: drop everything from now on.
    let _ = ida;
    sim.net.impair.loss = 1000;
    let ka = common::persona("illustrative-beta")
        .tcp
        .connection
        .keepalive
        .expect("keepalive");
    let limit = sim.now
        + Duration::from_millis(u64::from(ka.idle_ms))
        + Duration::from_millis(u64::from(ka.interval_ms) * (u64::from(ka.probes) + 2));
    while sim.now < limit && sim.step() {
        if sim.stacks[1]
            .status(idb)
            .is_none_or(|s| s.state == TcpState::Closed)
        {
            break;
        }
    }
    let mut buf = [0u8; 4];
    assert_eq!(sim.stacks[1].recv(idb, &mut buf), Err(ConnError::TimedOut));
    assert!(sim.now >= Duration::from_millis(u64::from(ka.idle_ms)));
}
