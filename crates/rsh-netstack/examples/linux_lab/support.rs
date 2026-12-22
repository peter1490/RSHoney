//! Tap, lab set-up, packet crafting and Linux-side helpers of the harness.

use std::collections::{HashMap, VecDeque};
use std::future::Future;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::process::Command;
use std::sync::{Arc, Mutex, MutexGuard};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use bytes::Bytes;
use rsh_base::{Env, SystemEnv};
use rsh_netstack::bridge::{BridgeConfig, NetObserver, NetStack, PacketIo, TunPacketIo};
use rsh_netstack::persona::Ipv6Behaviour;
use rsh_netstack::surface::{PortSet, PortTable};
use rsh_netstack::wire::{ipv4, ipv6, tcp, udp};
use rsh_netstack::{HostConfig, NetEvent, NetPersona, Stack, StackConfig, Surface};
use tokio::sync::mpsc;

pub type Result<T> = std::result::Result<T, String>;

/// Fails the scenario with a message.
#[macro_export]
macro_rules! check {
    ($cond:expr, $($msg:tt)+) => {
        if !($cond) {
            return Err(format!($($msg)+));
        }
    };
}

pub fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

// ---------------------------------------------------------------------------------------------
// Personas
// ---------------------------------------------------------------------------------------------

/// Parses persona YAML (enums written as single-key maps, as the profile loader reads them).
pub fn yaml<T: serde::de::DeserializeOwned>(text: &str) -> T {
    serde_yaml_ng::with::singleton_map_recursive::deserialize(
        serde_yaml_ng::Deserializer::from_str(text),
    )
    .expect("lab YAML parses")
}

/// An illustrative fixture persona with the illustrative IPv6 section.
pub fn persona(name: &str) -> NetPersona {
    let text = match name {
        "alpha" => include_str!("../../tests/fixtures/illustrative-alpha.yaml"),
        "beta" => include_str!("../../tests/fixtures/illustrative-beta.yaml"),
        other => panic!("unknown persona {other}"),
    };
    let mut p: NetPersona = yaml(text);
    let v6: Ipv6Behaviour = yaml(include_str!("../../tests/fixtures/illustrative-ipv6.yaml"));
    p.ipv6 = Some(v6);
    p.ip.fragments = Some(yaml(
        "timeout_ms: 2000\noverlap: discard\ntime_exceeded: true",
    ));
    p.validate().expect("lab persona valid");
    p
}

// ---------------------------------------------------------------------------------------------
// Tap
// ---------------------------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Dir {
    /// Sent by the Linux kernel, on its way to the stack.
    FromKernel,
    /// Sent by the stack, on its way to the kernel.
    ToKernel,
}

pub enum Verdict {
    Pass,
    Drop,
    Delay(Duration),
}

#[derive(Clone, Debug)]
pub struct Rec {
    pub dir: Dir,
    pub pkt: Bytes,
    pub dropped: bool,
}

pub enum Inject {
    ToKernel(Bytes),
    ToStack(Bytes),
}

type Rule = Box<dyn FnMut(Dir, &[u8]) -> Verdict + Send>;

pub struct TapCtl {
    log: Mutex<Vec<Rec>>,
    rule: Mutex<Option<Rule>>,
    inject: mpsc::UnboundedSender<Inject>,
}

impl TapCtl {
    pub fn set_rule(&self, rule: impl FnMut(Dir, &[u8]) -> Verdict + Send + 'static) {
        *lock(&self.rule) = Some(Box::new(rule));
    }

    pub fn records(&self) -> Vec<Rec> {
        lock(&self.log).clone()
    }

    pub fn to_kernel(&self, pkt: Vec<u8>) {
        let _ = self.inject.send(Inject::ToKernel(Bytes::from(pkt)));
    }

    pub fn to_stack(&self, pkt: Vec<u8>) {
        let _ = self.inject.send(Inject::ToStack(Bytes::from(pkt)));
    }

    fn judge(&self, dir: Dir, pkt: &Bytes) -> Verdict {
        let v = match lock(&self.rule).as_mut() {
            Some(r) => r(dir, pkt),
            None => Verdict::Pass,
        };
        lock(&self.log).push(Rec {
            dir,
            pkt: pkt.clone(),
            dropped: matches!(v, Verdict::Drop),
        });
        v
    }

    fn record(&self, dir: Dir, pkt: &Bytes) {
        lock(&self.log).push(Rec {
            dir,
            pkt: pkt.clone(),
            dropped: false,
        });
    }
}

pub struct Tap {
    tun: TunPacketIo,
    ctl: Arc<TapCtl>,
    inject: mpsc::UnboundedReceiver<Inject>,
    delayed: VecDeque<(tokio::time::Instant, Dir, Bytes)>,
    sleep: Pin<Box<tokio::time::Sleep>>,
}

impl PacketIo for Tap {
    fn poll_recv(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<Bytes>> {
        loop {
            match self.inject.poll_recv(cx) {
                Poll::Ready(Some(Inject::ToKernel(p))) => {
                    self.ctl.record(Dir::ToKernel, &p);
                    let _ = self.tun.poll_send(cx, &p);
                    continue;
                }
                Poll::Ready(Some(Inject::ToStack(p))) => {
                    self.ctl.record(Dir::FromKernel, &p);
                    return Poll::Ready(Ok(p));
                }
                _ => break,
            }
        }
        while let Some(&(due, dir, _)) = self.delayed.front() {
            if due > tokio::time::Instant::now() {
                self.sleep.as_mut().reset(due);
                if self.sleep.as_mut().poll(cx).is_pending() {
                    break;
                }
                continue;
            }
            let Some((_, _, p)) = self.delayed.pop_front() else {
                break;
            };
            match dir {
                Dir::FromKernel => return Poll::Ready(Ok(p)),
                Dir::ToKernel => {
                    let _ = self.tun.poll_send(cx, &p);
                }
            }
        }
        loop {
            let p = match self.tun.poll_recv(cx) {
                Poll::Ready(Ok(p)) => p,
                other => return other,
            };
            match self.ctl.judge(Dir::FromKernel, &p) {
                Verdict::Pass => return Poll::Ready(Ok(p)),
                Verdict::Drop => {}
                Verdict::Delay(d) => {
                    let due = tokio::time::Instant::now() + d;
                    self.delayed.push_back((due, Dir::FromKernel, p));
                    self.sleep.as_mut().reset(due);
                    let _ = self.sleep.as_mut().poll(cx);
                }
            }
        }
    }

    fn poll_send(&mut self, cx: &mut Context<'_>, packet: &Bytes) -> Poll<io::Result<()>> {
        match self.ctl.judge(Dir::ToKernel, packet) {
            Verdict::Pass => self.tun.poll_send(cx, packet),
            Verdict::Drop => Poll::Ready(Ok(())),
            Verdict::Delay(d) => {
                let due = tokio::time::Instant::now() + d;
                self.delayed.push_back((due, Dir::ToKernel, packet.clone()));
                Poll::Ready(Ok(()))
            }
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Lab
// ---------------------------------------------------------------------------------------------

struct Events(Arc<Mutex<Vec<NetEvent>>>);

impl NetObserver for Events {
    fn on_event(&self, e: &NetEvent) {
        lock(&self.0).push(e.clone());
    }
}

pub struct Lab {
    pub net: NetStack,
    pub tap: Arc<TapCtl>,
    events: Arc<Mutex<Vec<NetEvent>>>,
    /// Linux side.
    pub host4: Ipv4Addr,
    /// The decoy.
    pub decoy4: Ipv4Addr,
    /// An address routed to the device that nobody owns (crafted traffic).
    pub other4: Ipv4Addr,
    pub host6: Ipv6Addr,
    pub decoy6: Ipv6Addr,
    pub other6: Ipv6Addr,
}

impl Lab {
    pub fn events(&self) -> Vec<NetEvent> {
        lock(&self.events).clone()
    }

    pub fn v4(&self, port: u16) -> SocketAddr {
        SocketAddr::new(IpAddr::V4(self.decoy4), port)
    }

    pub fn v6(&self, port: u16) -> SocketAddr {
        SocketAddr::new(IpAddr::V6(self.decoy6), port)
    }
}

pub fn run(cmd: &str, args: &[&str]) -> Result<String> {
    let out = Command::new(cmd)
        .args(args)
        .output()
        .map_err(|e| format!("{cmd}: {e}"))?;
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    if out.status.success() {
        Ok(text)
    } else {
        Err(format!("{cmd} {args:?} failed: {text}"))
    }
}

/// Default surface: TCP 7 and 80 open, UDP 7 open, everything else closed.
pub fn surface() -> Surface {
    Surface {
        tcp: PortTable {
            open: PortSet::of(&[7, 80]),
            ..PortTable::default()
        },
        udp: PortTable {
            open: PortSet::of(&[7]),
            ..PortTable::default()
        },
        ..Surface::default()
    }
}

/// Creates TUN interface `lab<n>`, configures the Linux side and starts a stack serving the
/// decoy addresses with `persona`.
pub async fn lab(n: u8, persona: NetPersona) -> Result<Lab> {
    let dev = format!("lab{n}");
    let host4 = Ipv4Addr::new(10, 66, n, 1);
    let decoy4 = Ipv4Addr::new(10, 66, n, 2);
    let other4 = Ipv4Addr::new(10, 66, n, 9);
    let host6 = Ipv6Addr::new(0xfd66, u16::from(n), 0, 0, 0, 0, 0, 1);
    let decoy6 = Ipv6Addr::new(0xfd66, u16::from(n), 0, 0, 0, 0, 0, 2);
    let other6 = Ipv6Addr::new(0xfd66, u16::from(n), 0, 0, 0, 0, 0, 9);
    let tun = TunPacketIo::open(&dev, 1500, 4096).map_err(|e| format!("tun: {e}"))?;
    run("ip", &["addr", "add", &format!("{host4}/24"), "dev", &dev])?;
    run(
        "ip",
        &["-6", "addr", "add", &format!("{host6}/64"), "dev", &dev],
    )?;
    run("ip", &["link", "set", "dev", &dev, "up", "qlen", "2000"])?;
    let (tx, rx) = mpsc::unbounded_channel();
    let tap = Arc::new(TapCtl {
        log: Mutex::new(Vec::new()),
        rule: Mutex::new(None),
        inject: tx,
    });
    let io = Tap {
        tun,
        ctl: tap.clone(),
        inject: rx,
        delayed: VecDeque::new(),
        sleep: Box::pin(tokio::time::sleep(Duration::from_secs(3600))),
    };
    let env: Arc<dyn Env> = Arc::new(SystemEnv::new());
    let persona = Arc::new(persona);
    let hosts = [IpAddr::V4(decoy4), IpAddr::V6(decoy6)]
        .into_iter()
        .map(|address| HostConfig {
            address,
            persona: persona.clone(),
            surface: surface(),
            uptime_at_origin: Duration::from_secs(5 * 86_400),
        })
        .collect();
    let stack = Stack::new(
        StackConfig {
            hosts,
            limits: Default::default(),
        },
        env.clone(),
    )
    .map_err(|e| format!("stack: {e}"))?;
    let events = Arc::new(Mutex::new(Vec::new()));
    let (net, task) = NetStack::spawn(
        stack,
        io,
        env,
        Arc::new(Events(events.clone())),
        BridgeConfig::default(),
    );
    tokio::spawn(task);
    // Let the kernel finish bringing the interface up before anyone connects.
    tokio::time::sleep(Duration::from_millis(100)).await;
    Ok(Lab {
        net,
        tap,
        events,
        host4,
        decoy4,
        other4,
        host6,
        decoy6,
        other6,
    })
}

/// Runs blocking Linux-side socket code off the async workers.
pub async fn linux<T: Send + 'static>(
    f: impl FnOnce() -> io::Result<T> + Send + 'static,
) -> Result<T> {
    tokio::task::spawn_blocking(f)
        .await
        .map_err(|e| format!("linux side panicked: {e}"))?
        .map_err(|e| format!("linux side: {e} ({:?})", e.kind()))
}

// ---------------------------------------------------------------------------------------------
// Data and counters
// ---------------------------------------------------------------------------------------------

pub fn pattern(len: usize, salt: u8) -> Vec<u8> {
    (0..len)
        .map(|i| (i as u8).wrapping_mul(31).wrapping_add((i >> 8) as u8) ^ salt)
        .collect()
}

pub fn differ(expected: &[u8], got: &[u8]) -> String {
    let at = expected
        .iter()
        .zip(got)
        .position(|(a, b)| a != b)
        .unwrap_or_else(|| expected.len().min(got.len()));
    format!(
        "expected {} bytes, got {}, first difference at {at}",
        expected.len(),
        got.len()
    )
}

/// Kernel counters of this network namespace (`/proc/net/{snmp,netstat,snmp6}`).
pub fn counters() -> HashMap<String, i64> {
    let mut out = HashMap::new();
    for path in ["/proc/net/snmp", "/proc/net/netstat"] {
        let text = std::fs::read_to_string(path).unwrap_or_default();
        let lines: Vec<&str> = text.lines().collect();
        for pair in lines.chunks(2) {
            let [names, values] = pair else { continue };
            let mut n = names.split_whitespace();
            let mut v = values.split_whitespace();
            let prefix = n.next().unwrap_or_default().trim_end_matches(':');
            v.next();
            for (name, value) in n.zip(v) {
                if let Ok(x) = value.parse() {
                    out.insert(format!("{prefix}.{name}"), x);
                }
            }
        }
    }
    for line in std::fs::read_to_string("/proc/net/snmp6")
        .unwrap_or_default()
        .lines()
    {
        let mut it = line.split_whitespace();
        if let (Some(name), Some(Ok(v))) = (it.next(), it.next().map(str::parse)) {
            out.insert(name.to_owned(), v);
        }
    }
    out
}

pub fn delta(before: &HashMap<String, i64>, name: &str) -> i64 {
    counters().get(name).copied().unwrap_or(0) - before.get(name).copied().unwrap_or(0)
}

// ---------------------------------------------------------------------------------------------
// Decoding and crafting packets
// ---------------------------------------------------------------------------------------------

#[derive(Clone, Debug)]
pub struct Segment {
    pub dir: Dir,
    pub dropped: bool,
    pub src: SocketAddr,
    pub dst: SocketAddr,
    pub seq: u32,
    pub ack: u32,
    pub flags: u8,
    pub window: u16,
    pub urgent: u16,
    pub options: tcp::ParsedOptions,
    pub payload: Vec<u8>,
}

fn decode(r: &Rec) -> Option<Segment> {
    let (src, dst, l4) = match r.pkt.first()? >> 4 {
        4 => {
            let p = ipv4::parse(&r.pkt).ok()?;
            if p.header.protocol != ipv4::proto::TCP || p.header.is_fragment() {
                return None;
            }
            (
                IpAddr::V4(p.header.src),
                IpAddr::V4(p.header.dst),
                p.payload.to_vec(),
            )
        }
        _ => {
            let p = ipv6::parse(&r.pkt).ok()?;
            if p.next_header != ipv6::next::TCP {
                return None;
            }
            (IpAddr::V6(p.src), IpAddr::V6(p.dst), p.payload.to_vec())
        }
    };
    let s = tcp::parse(&l4).ok()?;
    Some(Segment {
        dir: r.dir,
        dropped: r.dropped,
        src: SocketAddr::new(src, s.header.src_port),
        dst: SocketAddr::new(dst, s.header.dst_port),
        seq: s.header.seq,
        ack: s.header.ack,
        flags: s.header.flags.0,
        window: s.header.window,
        urgent: s.header.urgent,
        options: tcp::parse_options(s.options),
        payload: s.payload.to_vec(),
    })
}

/// Every TCP segment the tap saw.
pub fn segments(tap: &TapCtl) -> Vec<Segment> {
    tap.records().iter().filter_map(decode).collect()
}

/// An IPv4 or IPv6 packet around `l4`.
pub fn ip_packet(src: IpAddr, dst: IpAddr, protocol: u8, l4: &[u8]) -> Vec<u8> {
    match (src, dst) {
        (IpAddr::V4(src), IpAddr::V4(dst)) => ipv4::build(
            &ipv4::Ipv4Out {
                tos: 0,
                id: 0x4141,
                df: false,
                ttl: 64,
                protocol,
                src,
                dst,
            },
            l4,
        ),
        (IpAddr::V6(src), IpAddr::V6(dst)) => ipv6::build(
            &ipv6::Ipv6Out {
                traffic_class: 0,
                flow_label: 0,
                next_header: protocol,
                hop_limit: 64,
                src,
                dst,
            },
            l4,
        ),
        _ => panic!("mixed address families"),
    }
}

#[allow(clippy::too_many_arguments)]
pub fn tcp_packet(
    src: SocketAddr,
    dst: SocketAddr,
    seq: u32,
    ack: u32,
    flags: u8,
    window: u16,
    options: &[u8],
    payload: &[u8],
) -> Vec<u8> {
    let seg = tcp::build(
        &tcp::TcpOut {
            src_port: src.port(),
            dst_port: dst.port(),
            seq,
            ack,
            x2: 0,
            flags: tcp::TcpFlags(flags),
            window,
            urgent: 0,
            options,
            payload,
        },
        src.ip(),
        dst.ip(),
    );
    ip_packet(src.ip(), dst.ip(), 6, &seg)
}

/// A UDP datagram (header and payload) with a checksum, for fragmenting.
pub fn udp_datagram(src: SocketAddr, dst: SocketAddr, payload: &[u8]) -> Vec<u8> {
    udp::build(src.port(), dst.port(), payload, src.ip(), dst.ip())
}

/// One IPv4 fragment carrying `data` at byte `offset` of the datagram.
pub fn fragment4(
    src: Ipv4Addr,
    dst: Ipv4Addr,
    id: u16,
    offset: usize,
    more: bool,
    data: &[u8],
) -> Vec<u8> {
    let mut p = ipv4::build(
        &ipv4::Ipv4Out {
            tos: 0,
            id,
            df: false,
            ttl: 64,
            protocol: 17,
            src,
            dst,
        },
        data,
    );
    let units = u16::try_from(offset / 8).expect("offset");
    let field = units | if more { 0x2000 } else { 0 };
    p[6..8].copy_from_slice(&field.to_be_bytes());
    p[10] = 0;
    p[11] = 0;
    let ck = rsh_netstack::wire::checksum::checksum(&p[..20]).to_be_bytes();
    p[10..12].copy_from_slice(&ck);
    p
}

/// One IPv6 fragment carrying `data` at byte `offset` of the fragmentable part.
pub fn fragment6(
    src: Ipv6Addr,
    dst: Ipv6Addr,
    id: u32,
    offset: usize,
    more: bool,
    data: &[u8],
) -> Vec<u8> {
    let units = u16::try_from(offset / 8).expect("offset");
    let mut body = vec![17u8, 0];
    body.extend_from_slice(&((units << 3) | u16::from(more)).to_be_bytes());
    body.extend_from_slice(&id.to_be_bytes());
    body.extend_from_slice(data);
    ip_packet(IpAddr::V6(src), IpAddr::V6(dst), 44, &body)
}

/// Performs a minimal handshake with crafted segments from `src` to `dst`, sending them with
/// `send` and reading the SYN-ACK from the tap. Returns the next sequence numbers (ours, the
/// peer's).
pub async fn handshake(
    tap: &TapCtl,
    send: &(dyn Fn(Vec<u8>) + Send + Sync),
    src: SocketAddr,
    dst: SocketAddr,
    isn: u32,
) -> Result<(u32, u32)> {
    // MSS 1460.
    send(tcp_packet(
        src,
        dst,
        isn,
        0,
        tcp::TcpFlags::SYN,
        65_535,
        &[2, 4, 5, 0xb4],
        &[],
    ));
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        if let Some(sa) = segments(tap).iter().find(|s| {
            s.src == dst && s.dst == src && s.flags & 0x12 == 0x12 && s.ack == isn.wrapping_add(1)
        }) {
            let (mine, theirs) = (isn.wrapping_add(1), sa.seq.wrapping_add(1));
            send(tcp_packet(
                src,
                dst,
                mine,
                theirs,
                tcp::TcpFlags::ACK,
                65_535,
                &[],
                &[],
            ));
            return Ok((mine, theirs));
        }
        if Instant::now() > deadline {
            return Err(format!("no SYN-ACK from {dst}"));
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}
