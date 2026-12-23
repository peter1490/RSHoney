//! The scenarios. Each uses its own TUN interface and addresses.

use std::future::Future;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv6Addr, Shutdown, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::os::fd::AsRawFd;
use std::pin::Pin;
use std::time::{Duration, Instant};

use nix::sys::socket::{MsgFlags, recv};
use rsh_netstack::persona::SynDataPolicy;
use rsh_netstack::wire::{icmp, ipv4, ipv6, tcp};
use rsh_netstack::{NetEvent, events::CloseReason};
use socket2::{Domain, Protocol, SockAddr, Socket, Type};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::check;
use crate::support::*;

const SYN: u8 = 0x02;
const ACK: u8 = 0x10;
const FIN: u8 = 0x01;
const URG: u8 = 0x20;
const TIMEOUT: Duration = Duration::from_secs(5);

// ---------------------------------------------------------------------------------------------
// Shared pieces
// ---------------------------------------------------------------------------------------------

/// Serves port 80: echoes until the client's end of stream, then closes.
async fn serve_echo(lab: &Lab) -> Result<()> {
    let mut l = lab.net.listen(80).await.map_err(|e| e.to_string())?;
    tokio::spawn(async move {
        while let Ok(mut s) = l.accept().await {
            tokio::spawn(async move {
                let mut buf = vec![0u8; 16 * 1024];
                loop {
                    match s.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if s.write_all(&buf[..n]).await.is_err() {
                                return;
                            }
                        }
                    }
                }
                let _ = s.shutdown().await;
            });
        }
    });
    Ok(())
}

fn connect(addr: SocketAddr) -> std::io::Result<TcpStream> {
    let s = TcpStream::connect_timeout(&addr, TIMEOUT)?;
    s.set_read_timeout(Some(TIMEOUT))?;
    s.set_write_timeout(Some(TIMEOUT))?;
    Ok(s)
}

/// Linux side of an echo: sends `data`, half-closes and reads everything back.
fn echo_roundtrip(mut s: TcpStream, data: Vec<u8>) -> std::io::Result<Vec<u8>> {
    let mut w = s.try_clone()?;
    let writer = std::thread::spawn(move || -> std::io::Result<()> {
        w.write_all(&data)?;
        w.shutdown(Shutdown::Write)
    });
    let mut got = Vec::new();
    s.read_to_end(&mut got)?;
    writer
        .join()
        .map_err(|_| std::io::Error::other("writer"))??;
    Ok(got)
}

/// Reads a connection accepted by the userspace stack to its end.
async fn read_all(lab: &Lab) -> Result<tokio::sync::oneshot::Receiver<Vec<u8>>> {
    let mut l = lab.net.listen(80).await.map_err(|e| e.to_string())?;
    let (tx, rx) = tokio::sync::oneshot::channel();
    tokio::spawn(async move {
        if let Ok(mut s) = l.accept().await {
            let mut got = Vec::new();
            let _ = s.read_to_end(&mut got).await;
            let _ = tx.send(got);
        }
    });
    Ok(rx)
}

/// Writes `data` on the first connection the stack accepts on port 80, then closes.
async fn serve_bytes(lab: &Lab, data: Vec<u8>) -> Result<()> {
    let mut l = lab.net.listen(80).await.map_err(|e| e.to_string())?;
    tokio::spawn(async move {
        if let Ok(mut s) = l.accept().await {
            if s.write_all(&data).await.is_ok() {
                let _ = s.shutdown().await;
            }
            let mut rest = Vec::new();
            let _ = s.read_to_end(&mut rest).await;
        }
    });
    Ok(())
}

async fn within<T>(what: &str, f: impl Future<Output = T>) -> Result<T> {
    tokio::time::timeout(Duration::from_secs(10), f)
        .await
        .map_err(|_| format!("timed out: {what}"))
}

async fn settle() {
    tokio::time::sleep(Duration::from_millis(200)).await;
}

/// Data segments of the given direction with a source or destination port of 80.
fn data_segments(lab: &Lab, dir: Dir) -> Vec<Segment> {
    segments(&lab.tap)
        .into_iter()
        .filter(|s| s.dir == dir && !s.payload.is_empty())
        .filter(|s| s.src.port() == 80 || s.dst.port() == 80)
        .collect()
}

// ---------------------------------------------------------------------------------------------
// Plain exchanges
// ---------------------------------------------------------------------------------------------

async fn echo(n: u8, name: &'static str, v6: bool) -> Result<()> {
    let lab = lab(n, persona(name)).await?;
    serve_echo(&lab).await?;
    let addr = if v6 { lab.v6(80) } else { lab.v4(80) };
    let data = pattern(300_000, n);
    let sent = data.clone();
    let got = linux(move || echo_roundtrip(connect(addr)?, sent)).await?;
    check!(got == data, "{}", differ(&data, &got));
    settle().await;
    let ev = lab.events();
    let syn = ev.iter().find_map(|e| match e {
        NetEvent::ClientSyn(c) => Some(c.clone()),
        _ => None,
    });
    let Some(syn) = syn else {
        return Err("no ClientSyn event".into());
    };
    check!(
        syn.sack_permitted && syn.timestamp.is_some() && syn.window_scale.is_some(),
        "Linux SYN options: {}",
        syn.layout
    );
    check!(
        syn.mss == Some(if v6 { 1440 } else { 1460 }),
        "Linux MSS {:?}",
        syn.mss
    );
    check!(
        ev.iter().any(|e| matches!(e, NetEvent::Established(_))),
        "no Established event"
    );
    check!(
        ev.iter().any(
            |e| matches!(e, NetEvent::Closed(c) if c.reason == CloseReason::Normal
            && c.bytes_in == 300_000 && c.bytes_out == 300_000)
        ),
        "no orderly Closed event with the byte counts"
    );
    Ok(())
}

async fn ping() -> Result<()> {
    let lab = lab(10, persona("alpha")).await?;
    let v4 = lab.decoy4.to_string();
    let v6 = lab.decoy6.to_string();
    for (cmd, addr) in [("ping", &v4), ("ping6", &v6)] {
        for size in ["56", "1400", "4000"] {
            let (cmd2, addr2) = (cmd, addr.clone());
            let out = tokio::task::spawn_blocking(move || {
                run(
                    cmd2,
                    &["-c", "3", "-i", "0.2", "-W", "3", "-s", size, &addr2],
                )
            })
            .await
            .map_err(|e| e.to_string())??;
            check!(out.contains("3 packets received"), "{cmd} -s {size}: {out}");
        }
    }
    check!(
        lab.events().iter().any(|e| matches!(e, NetEvent::Anomaly(a)
            if format!("{:?}", a.kind) == "Fragment")),
        "a 4000-byte echo arrives in fragments, but no Fragment anomaly was reported"
    );
    Ok(())
}

async fn udp_port_unreachable() -> Result<()> {
    let lab = lab(11, persona("alpha")).await?;
    for addr in [lab.v4(9999), lab.v6(9999)] {
        let err = linux(move || {
            let bind = if addr.is_ipv4() {
                "0.0.0.0:0"
            } else {
                "[::]:0"
            };
            let s = UdpSocket::bind(bind)?;
            s.connect(addr)?;
            s.set_read_timeout(Some(TIMEOUT))?;
            s.send(b"anyone")?;
            let mut buf = [0u8; 64];
            Ok(s.recv(&mut buf).err().map(|e| e.kind()))
        })
        .await?;
        check!(
            err == Some(std::io::ErrorKind::ConnectionRefused),
            "{addr}: expected the ICMP port unreachable to reach the socket, got {err:?}"
        );
    }
    Ok(())
}

/// Datagrams Linux fragments on the way in and gets back in one large packet.
async fn udp_large() -> Result<()> {
    let lab = lab(12, persona("alpha")).await?;
    let mut sock = lab.net.bind_udp(7).await.map_err(|e| e.to_string())?;
    tokio::spawn(async move {
        while let Some(d) = sock.recv().await {
            let _ = sock.send_to(d.local, d.remote, d.payload).await;
        }
    });
    for addr in [lab.v4(7), lab.v6(7)] {
        for len in [1000usize, 6000, 20_000] {
            let data = pattern(len, 7);
            let sent = data.clone();
            let got = linux(move || {
                let bind = if addr.is_ipv4() {
                    "0.0.0.0:0"
                } else {
                    "[::]:0"
                };
                let s = UdpSocket::bind(bind)?;
                s.connect(addr)?;
                s.set_read_timeout(Some(TIMEOUT))?;
                s.send(&sent)?;
                let mut buf = vec![0u8; 70_000];
                let n = s.recv(&mut buf)?;
                buf.truncate(n);
                Ok(buf)
            })
            .await
            .map_err(|e| format!("{addr} {len}: {e}"))?;
            check!(got == data, "{addr} {len}: {}", differ(&data, &got));
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// Fragment and segment overlaps, compared with Linux
// ---------------------------------------------------------------------------------------------

/// Fragment sets over a 64-byte datagram: (offset, end, altered). An altered fragment carries
/// bytes that differ from the datagram.
type Fragments = &'static [(usize, usize, bool)];
const OVERLAPS: &[(&str, Fragments)] = &[
    (
        "reordered",
        &[(32, 64, false), (0, 16, false), (16, 32, false)],
    ),
    (
        "exact duplicate",
        &[
            (0, 16, false),
            (16, 32, false),
            (16, 32, false),
            (32, 64, false),
        ],
    ),
    (
        "altered duplicate",
        &[
            (0, 16, false),
            (16, 32, false),
            (16, 32, true),
            (32, 64, false),
        ],
    ),
    (
        "contained",
        &[(0, 32, false), (8, 24, true), (32, 64, false)],
    ),
    (
        "contained across two",
        &[
            (0, 16, false),
            (16, 32, false),
            (8, 24, true),
            (32, 64, false),
        ],
    ),
    (
        "contained across two, second first",
        &[
            (16, 32, false),
            (0, 16, false),
            (8, 24, true),
            (32, 64, false),
        ],
    ),
    (
        "duplicate of an out-of-order piece",
        &[
            (16, 32, false),
            (0, 16, false),
            (16, 32, true),
            (32, 64, false),
        ],
    ),
    (
        "contained in a gap-separated run",
        &[
            (32, 56, false),
            (40, 48, true),
            (0, 32, false),
            (56, 64, false),
        ],
    ),
    (
        "partial overlap",
        &[(0, 24, false), (16, 40, true), (40, 64, false)],
    ),
    (
        "covering",
        &[
            (0, 16, false),
            (16, 24, false),
            (8, 40, true),
            (40, 64, false),
        ],
    ),
    (
        "same start longer",
        &[
            (0, 16, false),
            (16, 24, false),
            (16, 32, true),
            (32, 64, false),
        ],
    ),
    (
        "same start shorter",
        &[
            (0, 16, false),
            (16, 40, false),
            (16, 24, true),
            (40, 64, false),
        ],
    ),
    (
        "overlap after complete head",
        &[(0, 32, false), (24, 48, true), (48, 64, false)],
    ),
];

/// Extension header chains in front of a UDP datagram: (header type, options).
type Headers = &'static [(u8, &'static [u8])];
const OPTION_CASES: &[(&str, Headers)] = &[
    ("router alert", &[(0, &[5, 2, 0, 0])]),
    ("skippable hop-by-hop", &[(0, &[0x1e, 2, 1, 2])]),
    ("discarded hop-by-hop", &[(0, &[0x5e, 2, 1, 2])]),
    ("reported hop-by-hop", &[(0, &[0x9e, 2, 1, 2])]),
    ("reported unless multicast", &[(0, &[0xde, 2, 1, 2])]),
    ("skippable destination", &[(60, &[0x1e, 2, 1, 2])]),
    ("discarded destination", &[(60, &[0x5e, 2, 1, 2])]),
    ("reported destination", &[(60, &[0x9e, 0])]),
    ("second option reported", &[(60, &[0x1e, 0, 0x9f, 0])]),
    ("late hop-by-hop", &[(60, &[]), (0, &[])]),
    ("overrunning option", &[(60, &[0x1e, 40, 0, 0])]),
];

/// An extension header chain followed by `udp`; returns the first next-header value too.
fn option_chain(headers: &[(u8, &[u8])], udp: &[u8]) -> (u8, Vec<u8>) {
    let mut body = Vec::new();
    for (i, (_, options)) in headers.iter().enumerate() {
        let next = headers.get(i + 1).map_or(17, |h| h.0);
        let mut h = vec![next, 0];
        h.extend_from_slice(options);
        let pad = (8 - h.len() % 8) % 8;
        match pad {
            0 => {}
            1 => h.push(0),
            n => {
                h.extend_from_slice(&[1, (n - 2) as u8]);
                h.extend(std::iter::repeat_n(0, n - 2));
            }
        }
        h[1] = (h.len() / 8 - 1) as u8;
        body.extend_from_slice(&h);
    }
    body.extend_from_slice(udp);
    (headers.first().map_or(17, |h| h.0), body)
}

/// Unknown IPv6 options and a misplaced Hop-by-Hop header, answered like Linux answers them.
async fn ipv6_options() -> Result<()> {
    let mut p = persona("alpha");
    if let Some(v) = p.ipv6.as_mut() {
        v.options = Some(yaml("recognised: [5]"));
    }
    let lab = lab(35, p).await?;
    let mut stack_sock = lab.net.bind_udp(7).await.map_err(|e| e.to_string())?;
    let receiver =
        UdpSocket::bind(SocketAddr::from((lab.host6, 21_000))).map_err(|e| e.to_string())?;
    receiver
        .set_read_timeout(Some(Duration::from_millis(200)))
        .map_err(|e| e.to_string())?;
    let mut mismatches = Vec::new();
    for (i, (name, headers)) in OPTION_CASES.iter().enumerate() {
        let mut results = Vec::new();
        for to_linux in [true, false] {
            // A source of its own for every exchange: Linux rate-limits errors per peer.
            let mut s = lab.other6.segments();
            s[7] = 0x100 + 2 * i as u16 + u16::from(to_linux);
            let src = Ipv6Addr::from(s);
            let dst: SocketAddr = if to_linux {
                (lab.host6, 21_000).into()
            } else {
                lab.v6(7)
            };
            let udp = udp_datagram((src, 21_001).into(), dst, b"options");
            let (first, body) = option_chain(headers, &udp);
            let IpAddr::V6(dst6) = dst.ip() else {
                return Err("IPv6 only".into());
            };
            let pkt = ip_packet(src.into(), dst6.into(), first, &body);
            if to_linux {
                lab.tap.to_kernel(pkt);
            } else {
                lab.tap.to_stack(pkt);
            }
            let delivered = if to_linux {
                let r = receiver.try_clone().map_err(|e| e.to_string())?;
                tokio::task::spawn_blocking(move || r.recv(&mut [0u8; 64]).is_ok())
                    .await
                    .map_err(|e| e.to_string())?
            } else {
                tokio::time::timeout(Duration::from_millis(200), stack_sock.recv())
                    .await
                    .ok()
                    .flatten()
                    .is_some()
            };
            let from = if to_linux {
                Dir::FromKernel
            } else {
                Dir::ToKernel
            };
            let errors: Vec<(u8, u8, u32)> = lab
                .tap
                .records()
                .iter()
                .filter(|r| r.dir == from)
                .filter_map(|r| {
                    let p = ipv6::parse(&r.pkt).ok()?;
                    if p.dst != src || p.next_header != 58 || *p.payload.first()? >= 128 {
                        return None;
                    }
                    let pointer = u32::from_be_bytes(p.payload.get(4..8)?.try_into().ok()?);
                    Some((*p.payload.first()?, *p.payload.get(1)?, pointer))
                })
                .collect();
            results.push((delivered, errors));
        }
        println!(
            "    {name}: Linux delivered {}, errors {:?}",
            results[0].0, results[0].1
        );
        if results[0] != results[1] {
            mismatches.push(format!(
                "{name}: Linux {:?}, stack {:?}",
                results[0], results[1]
            ));
        }
    }
    check!(mismatches.is_empty(), "{}", mismatches.join("; "));
    Ok(())
}

async fn fragment_overlaps(n: u8, v6: bool) -> Result<()> {
    let mut p = persona("alpha");
    let spec = yaml("timeout_ms: 2000\noverlap: discard_partial\ntime_exceeded: true");
    p.ip.fragments = Some(spec);
    if let Some(v) = p.ipv6.as_mut() {
        v.fragments = Some(spec);
    }
    let lab = lab(n, p).await?;
    let mut stack_sock = lab.net.bind_udp(7).await.map_err(|e| e.to_string())?;
    let mut mismatches = Vec::new();
    for (i, (name, frags)) in OVERLAPS.iter().enumerate() {
        let port = 20_000 + u16::try_from(i).unwrap_or(0);
        let id = 100 + u16::try_from(i).unwrap_or(0);
        let host_addr: SocketAddr = if v6 {
            (lab.host6, port).into()
        } else {
            (lab.host4, port).into()
        };
        let other: SocketAddr = if v6 {
            (lab.other6, port).into()
        } else {
            (lab.other4, port).into()
        };
        let decoy: SocketAddr = if v6 { lab.v6(7) } else { lab.v4(7) };
        let payload = pattern(56, 3);
        let receiver = UdpSocket::bind(host_addr).map_err(|e| e.to_string())?;
        receiver
            .set_read_timeout(Some(Duration::from_millis(400)))
            .map_err(|e| e.to_string())?;
        // To Linux, then to the stack, with the same fragments.
        let mut results = Vec::new();
        for to_linux in [true, false] {
            let dst = if to_linux { host_addr } else { decoy };
            let datagram = udp_datagram(other, dst, &payload);
            for (start, end, altered) in frags.iter() {
                let mut data = datagram[*start..*end].to_vec();
                if *altered {
                    // Never the UDP header: the two sides must agree on the length.
                    for (k, b) in data.iter_mut().enumerate() {
                        if start + k >= 8 {
                            *b ^= 0x5a;
                        }
                    }
                }
                let more = *end < datagram.len();
                let pkt = match (other, dst) {
                    (SocketAddr::V4(a), SocketAddr::V4(b)) => {
                        fragment4(*a.ip(), *b.ip(), id, *start, more, &data)
                    }
                    (SocketAddr::V6(a), SocketAddr::V6(b)) => {
                        fragment6(*a.ip(), *b.ip(), u32::from(id), *start, more, &data)
                    }
                    _ => return Err("mixed families".into()),
                };
                if to_linux {
                    lab.tap.to_kernel(pkt);
                } else {
                    lab.tap.to_stack(pkt);
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            let got = if to_linux {
                let r = receiver.try_clone().map_err(|e| e.to_string())?;
                tokio::task::spawn_blocking(move || {
                    let mut buf = [0u8; 256];
                    r.recv(&mut buf).ok().map(|n| buf[..n].to_vec())
                })
                .await
                .map_err(|e| e.to_string())?
            } else {
                tokio::time::timeout(Duration::from_millis(400), stack_sock.recv())
                    .await
                    .ok()
                    .flatten()
                    .map(|d| d.payload.to_vec())
            };
            results.push(got);
        }
        if results[0] != results[1] {
            mismatches.push(format!(
                "{name}: Linux {}, stack {}",
                describe(&results[0], &payload),
                describe(&results[1], &payload)
            ));
        }
    }
    check!(mismatches.is_empty(), "{}", mismatches.join("; "));
    Ok(())
}

fn describe(got: &Option<Vec<u8>>, payload: &[u8]) -> String {
    match got {
        None => "dropped it".into(),
        Some(g) if g == payload => "delivered the original".into(),
        Some(g) => format!("delivered altered data ({} bytes)", g.len()),
    }
}

/// Segments of a stream of letters; each pair is (offset, text). They arrive in this order:
/// the overlapping pieces first (all beyond a hole at 0), then the holes.
fn overlap_stream() -> Vec<(u32, Vec<u8>)> {
    let seg = |at: u32, len: usize, c: u8| (at, vec![c; len]);
    vec![
        // New starts before the old piece and ends inside it.
        seg(10, 10, b'a'),
        seg(5, 10, b'B'),
        // New starts inside the old piece and ends after it.
        seg(30, 10, b'c'),
        seg(35, 10, b'D'),
        // Same start, new longer.
        seg(50, 5, b'e'),
        seg(50, 10, b'F'),
        // Same start, new shorter.
        seg(65, 10, b'g'),
        seg(65, 5, b'H'),
        // New covers the old piece.
        seg(85, 5, b'i'),
        seg(80, 15, b'J'),
        // Old covers the new piece.
        seg(100, 10, b'k'),
        seg(103, 4, b'L'),
        // The holes, lowest first.
        seg(0, 5, b'.'),
        seg(20, 10, b'.'),
        seg(45, 5, b'.'),
        seg(60, 5, b'.'),
        seg(75, 5, b'.'),
        seg(95, 5, b'.'),
    ]
}

/// The Linux-like table: where the new piece starts first, or starts at the same byte and is
/// longer, it wins; otherwise the bytes held win.
const LINUX_LIKE: &str = "rules: {new_starts_before: new, same_start_new_longer: new, \
same_start_new_not_longer: old, new_starts_after: old}";

async fn tcp_overlaps() -> Result<()> {
    let mut p = persona("alpha");
    p.tcp.connection.reassembly = yaml(LINUX_LIKE);
    let lab = lab(14, p).await?;
    let pieces = overlap_stream();
    const TOTAL: u32 = 110;

    // Linux as receiver.
    let listener = TcpListener::bind((lab.host4, 7000)).map_err(|e| e.to_string())?;
    let linux_read = tokio::task::spawn_blocking(move || -> std::io::Result<Vec<u8>> {
        let (mut s, _) = listener.accept()?;
        s.set_read_timeout(Some(TIMEOUT))?;
        let mut got = Vec::new();
        s.read_to_end(&mut got)?;
        Ok(got)
    });
    let stack_read = read_all(&lab).await?;

    let other = SocketAddr::from((lab.other4, 41_000));
    let mut results = Vec::new();
    for (dst, to_linux) in [
        (SocketAddr::from((lab.host4, 7000)), true),
        (lab.v4(80), false),
    ] {
        let tap = lab.tap.clone();
        let send = move |pkt: Vec<u8>| {
            if to_linux {
                tap.to_kernel(pkt);
            } else {
                tap.to_stack(pkt);
            }
        };
        let (mine, theirs) = handshake(&lab.tap, &send, other, dst, 1_000_000).await?;
        for (at, data) in &pieces {
            send(tcp_packet(
                other,
                dst,
                mine.wrapping_add(*at),
                theirs,
                ACK,
                65_535,
                &[],
                data,
            ));
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        send(tcp_packet(
            other,
            dst,
            mine.wrapping_add(TOTAL),
            theirs,
            ACK | FIN,
            65_535,
            &[],
            &[],
        ));
        results.push((mine, theirs));
    }
    let linux_got = within("Linux read", linux_read)
        .await?
        .map_err(|e| e.to_string())?
        .map_err(|e| format!("Linux side: {e}"))?;
    let stack_got = within("stack read", stack_read)
        .await?
        .map_err(|e| e.to_string())?;
    check!(
        linux_got.len() == TOTAL as usize,
        "Linux delivered {} bytes",
        linux_got.len()
    );
    check!(
        stack_got == linux_got,
        "Linux read {:?}, the stack read {:?}",
        String::from_utf8_lossy(&linux_got),
        String::from_utf8_lossy(&stack_got)
    );
    println!(
        "    Linux delivers: {}",
        String::from_utf8_lossy(&linux_got)
    );
    Ok(())
}

async fn fragment_timeout() -> Result<()> {
    let mut p = persona("alpha");
    p.ip.fragments = Some(yaml(
        "timeout_ms: 500\noverlap: discard\ntime_exceeded: true",
    ));
    if let Some(v) = p.ipv6.as_mut() {
        v.fragments = Some(yaml(
            "timeout_ms: 500\noverlap: discard\ntime_exceeded: true",
        ));
    }
    let lab = lab(15, p).await?;
    let before = counters();
    let datagram = udp_datagram((lab.host4, 5000).into(), lab.v4(7), &pattern(64, 1));
    lab.tap.to_stack(fragment4(
        lab.host4,
        lab.decoy4,
        77,
        0,
        true,
        &datagram[..32],
    ));
    let d6 = udp_datagram((lab.host6, 5000).into(), lab.v6(7), &pattern(64, 1));
    lab.tap
        .to_stack(fragment6(lab.host6, lab.decoy6, 77, 0, true, &d6[..32]));
    tokio::time::sleep(Duration::from_millis(900)).await;
    let timeouts = lab
        .events()
        .iter()
        .filter(
            |e| matches!(e, NetEvent::Anomaly(a) if format!("{:?}", a.kind) == "FragmentTimeout"),
        )
        .count();
    check!(timeouts == 2, "{timeouts} FragmentTimeout anomalies");
    let v4 = delta(&before, "Icmp.InTimeExcds");
    let v6 = delta(&before, "Icmp6InTimeExcds");
    check!(
        v4 == 1 && v6 == 1,
        "Linux counted {v4} ICMP and {v6} ICMPv6 time-exceeded messages"
    );
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// Loss, SACK and recovery
// ---------------------------------------------------------------------------------------------

fn sack_persona() -> rsh_netstack::NetPersona {
    let mut p = persona("alpha");
    p.tcp.connection.segment_options = yaml(
        "padding: eol\nitems:\n  - when: { offered: timestamp }\n    emit: [nop, nop, timestamp]\n  - when: { offered: sack_permitted }\n    emit: [nop, nop, sack_blocks]\n",
    );
    p.tcp.connection.sack_recovery = true;
    p.tcp.connection.initial_cwnd_segments = 10;
    // A retransmission timeout this long shows in the elapsed time.
    p.tcp.connection.rto = yaml("initial_ms: 4000\nmin_ms: 4000\nmax_ms: 60000");
    p.validate().expect("valid");
    p
}

/// Drops the data segments with these ordinal numbers (first transmissions only).
fn drop_data(tap: &TapCtl, dir: Dir, ordinals: &'static [usize]) {
    let mut seen = std::collections::HashSet::new();
    let mut count = 0usize;
    tap.set_rule(move |d, pkt| {
        if d != dir {
            return Verdict::Pass;
        }
        let Ok(ip) = ipv4::parse(pkt) else {
            return Verdict::Pass;
        };
        let Ok(seg) = tcp::parse(ip.payload) else {
            return Verdict::Pass;
        };
        if ip.header.protocol != 6 || seg.payload.is_empty() || !seen.insert(seg.header.seq) {
            return Verdict::Pass;
        }
        count += 1;
        if ordinals.contains(&count) {
            Verdict::Drop
        } else {
            Verdict::Pass
        }
    });
}

async fn sack_stack_sends() -> Result<()> {
    let lab = lab(16, sack_persona()).await?;
    let data = pattern(600_000, 9);
    serve_bytes(&lab, data.clone()).await?;
    drop_data(&lab.tap, Dir::ToKernel, &[20, 24, 28, 90]);
    let addr = lab.v4(80);
    let started = Instant::now();
    let got = linux(move || {
        let mut s = connect(addr)?;
        let mut got = Vec::new();
        s.read_to_end(&mut got)?;
        Ok(got)
    })
    .await?;
    let elapsed = started.elapsed();
    check!(got == data, "{}", differ(&data, &got));
    let segs = segments(&lab.tap);
    let dropped = segs.iter().filter(|s| s.dropped).count();
    check!(dropped == 4, "{dropped} segments dropped");
    check!(
        segs.iter()
            .any(|s| s.dir == Dir::FromKernel && !s.options.sack_blocks.is_empty()),
        "Linux sent no SACK block"
    );
    check!(
        elapsed < Duration::from_millis(3500),
        "recovery needed a retransmission timeout: {elapsed:?}"
    );
    let retransmitted = retransmissions(&segs, Dir::ToKernel);
    check!(
        retransmitted <= 8,
        "{retransmitted} data segments retransmitted for 4 losses"
    );
    Ok(())
}

/// Data segments of `dir` whose sequence number was already sent.
fn retransmissions(segs: &[Segment], dir: Dir) -> usize {
    let mut seen = std::collections::HashSet::new();
    segs.iter()
        .filter(|s| s.dir == dir && !s.payload.is_empty())
        .filter(|s| !seen.insert((s.src, s.dst, s.seq)))
        .count()
}

async fn sack_linux_sends() -> Result<()> {
    let lab = lab(17, sack_persona()).await?;
    let got = read_all(&lab).await?;
    drop_data(&lab.tap, Dir::FromKernel, &[20, 24, 28, 90]);
    let data = pattern(600_000, 11);
    let sent = data.clone();
    let before = counters();
    let addr = lab.v4(80);
    linux(move || {
        let mut s = connect(addr)?;
        s.write_all(&sent)?;
        s.shutdown(Shutdown::Write)?;
        let mut rest = Vec::new();
        s.read_to_end(&mut rest)
    })
    .await?;
    let got = within("stack read", got)
        .await?
        .map_err(|e| e.to_string())?;
    check!(got == data, "{}", differ(&data, &got));
    let segs = segments(&lab.tap);
    check!(
        segs.iter()
            .any(|s| s.dir == Dir::ToKernel && !s.options.sack_blocks.is_empty()),
        "the stack sent no SACK block"
    );
    let recoveries = delta(&before, "TcpExt.TCPSackRecovery");
    let timeouts = delta(&before, "TcpExt.TCPTimeouts");
    let retrans = delta(&before, "Tcp.RetransSegs");
    println!("    Linux: SACK recoveries {recoveries}, timeouts {timeouts}, retransmits {retrans}");
    check!(
        recoveries >= 1,
        "Linux never entered SACK recovery on the stack's blocks"
    );
    check!(timeouts == 0, "Linux fell back to {timeouts} timeouts");
    check!(
        (4..=12).contains(&retrans),
        "Linux retransmitted {retrans} segments for 4 losses"
    );
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// SYN cookies
// ---------------------------------------------------------------------------------------------

fn cookie_spec(when: &str) -> rsh_netstack::persona::SynCookieSpec {
    yaml(&format!(
        "when: {when}\nmss_table: [536, 1300, 1440, 1460]\ncounter_bits: 5\nmss_bits: 2\n\
         period_ms: 64000\nvalid_periods: 2\noptions_in_timestamp: true\n"
    ))
}

async fn cookies_always(n: u8, v6: bool) -> Result<()> {
    let mut p = persona("alpha");
    p.tcp.syn_cookies = Some(cookie_spec("always"));
    let lab = lab(n, p).await?;
    serve_echo(&lab).await?;
    let addr = if v6 { lab.v6(80) } else { lab.v4(80) };
    let data = pattern(300_000, 21);
    let sent = data.clone();
    let got = linux(move || echo_roundtrip(connect(addr)?, sent)).await?;
    check!(got == data, "{}", differ(&data, &got));
    let segs = segments(&lab.tap);
    let Some(synack) = segs
        .iter()
        .find(|s| s.dir == Dir::ToKernel && s.flags & (SYN | ACK) == SYN | ACK)
    else {
        return Err("no SYN-ACK".into());
    };
    check!(
        synack.options.window_scale.is_some()
            && synack.options.sack_permitted
            && synack.options.timestamp.is_some(),
        "cookie SYN-ACK options {}",
        synack.options.layout()
    );
    check!(
        lab.events()
            .iter()
            .any(|e| matches!(e, NetEvent::Established(_))),
        "no Established event"
    );
    // Data segments after a cookie handshake carry what was negotiated.
    check!(
        segs.iter()
            .filter(|s| s.dir == Dir::ToKernel && !s.payload.is_empty())
            .all(|s| s.options.timestamp.is_some()),
        "timestamps were not restored from the cookie"
    );
    Ok(())
}

/// More simultaneous clients than the listen backlog: cookies carry the excess.
async fn cookies_overflow() -> Result<()> {
    let mut p = persona("alpha");
    p.tcp.syn_cookies = Some(cookie_spec("overflow"));
    p.tcp.backlog = 2;
    let lab = lab(20, p).await?;
    // The bridge takes established connections off the stack's queue by itself, so the queue
    // fills only with handshakes under way: what Linux sends after each SYN is held back.
    lab.tap.set_rule(|d, pkt| {
        let syn = ipv4::parse(pkt)
            .ok()
            .and_then(|ip| Some(tcp::parse(ip.payload).ok()?.header.flags.0 & 0x02 != 0));
        if d == Dir::FromKernel && syn == Some(false) {
            Verdict::Delay(Duration::from_secs(1))
        } else {
            Verdict::Pass
        }
    });
    let mut l = lab.net.listen(80).await.map_err(|e| e.to_string())?;
    let addr = lab.v4(80);
    let clients: Vec<_> = (0..8u8)
        .map(|i| {
            tokio::task::spawn_blocking(move || -> std::io::Result<Vec<u8>> {
                echo_roundtrip(connect(addr)?, vec![i; 100])
            })
        })
        .collect();
    tokio::spawn(async move {
        while let Ok(mut s) = l.accept().await {
            tokio::spawn(async move {
                let mut got = Vec::new();
                let _ = s.read_to_end(&mut got).await;
                let _ = s.write_all(&got).await;
                let _ = s.shutdown().await;
            });
        }
    });
    for (i, c) in clients.into_iter().enumerate() {
        let got = within("client", c)
            .await?
            .map_err(|e| e.to_string())?
            .map_err(|e| format!("client {i}: {e}"))?;
        check!(
            got == vec![u8::try_from(i).unwrap_or(0); 100],
            "client {i} read {} bytes",
            got.len()
        );
    }
    check!(
        lab.events().iter().any(|e| matches!(e, NetEvent::Limit(_))),
        "the backlog never filled, so the scenario tested nothing"
    );
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// IPv4 MTU and path MTU
// ---------------------------------------------------------------------------------------------

/// A link of 1000 bytes, then a router reporting 700 on the way to Linux: the kernel
/// reassembles the stack's fragments, and a download goes on in segments that fit.
async fn mtu_ipv4() -> Result<()> {
    let mut p = persona("alpha");
    p.ip.mtu = Some(1_000);
    p.ip.path_mtu = Some(yaml(
        "min_mtu: 552\nlifetime_ms: 600000\nclear_df_below_min: true\nudp_any_port: true",
    ));
    let lab = lab(40, p).await?;
    let fragments = |lab: &Lab| {
        lab.tap
            .records()
            .iter()
            .filter(|r| {
                r.dir == Dir::ToKernel
                    && ipv4::parse(&r.pkt).is_ok_and(|ip| ip.header.is_fragment())
            })
            .count()
    };

    let v4 = lab.decoy4.to_string();
    let out = tokio::task::spawn_blocking(move || {
        run(
            "ping",
            &["-c", "3", "-i", "0.2", "-W", "3", "-s", "2000", &v4],
        )
    })
    .await
    .map_err(|e| e.to_string())??;
    check!(out.contains("3 packets received"), "ping: {out}");
    check!(fragments(&lab) == 9, "{} fragments", fragments(&lab));

    let mut l = lab.net.listen(80).await.map_err(|e| e.to_string())?;
    let data = pattern(200_000, 5);
    let served = data.clone();
    tokio::spawn(async move {
        if let Ok(mut s) = l.accept().await {
            let _ = s.write_all(&served).await;
            let _ = s.shutdown().await;
        }
    });
    // Acknowledgments arrive late, so that the report finds data in flight.
    lab.tap.set_rule(|d, _| {
        if d == Dir::FromKernel {
            Verdict::Delay(Duration::from_millis(100))
        } else {
            Verdict::Pass
        }
    });
    let addr = lab.v4(80);
    let download = tokio::task::spawn_blocking(move || -> std::io::Result<Vec<u8>> {
        let mut got = Vec::new();
        connect(addr)?.read_to_end(&mut got)?;
        Ok(got)
    });
    let sent_data = |r: &Rec| {
        r.dir == Dir::ToKernel
            && ipv4::parse(&r.pkt).is_ok_and(|ip| ip.header.protocol == 6 && ip.payload.len() > 200)
    };
    let mut quote = None;
    for _ in 0..500 {
        quote = lab.tap.records().into_iter().rev().find(|r| sent_data(r));
        if quote.is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    let quote = quote.ok_or("no data was sent")?;
    check!(
        quote.pkt.len() == 1_000,
        "a segment of {} bytes",
        quote.pkt.len()
    );
    let report = icmp::build(3, 4, [0, 0, 2, 188], &quote.pkt[..48]);
    let router = IpAddr::V4(lab.other4);
    let before = lab.tap.records().len();
    lab.tap
        .to_stack(ip_packet(router, IpAddr::V4(lab.decoy4), 1, &report));
    let got = within("download", download)
        .await?
        .map_err(|e| e.to_string())?
        .map_err(|e| e.to_string())?;
    check!(got == data, "{} bytes", differ(&data, &got));
    let after: Vec<usize> = lab
        .tap
        .records()
        .iter()
        .skip(before)
        .filter(|r| sent_data(r))
        .map(|r| r.pkt.len())
        .collect();
    check!(
        after.len() > 100 && after.iter().skip(1).all(|n| *n <= 700),
        "segments after the report: {:?}",
        &after[..after.len().min(12)]
    );
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// Nagle, urgent data, data on SYN
// ---------------------------------------------------------------------------------------------

async fn nagle() -> Result<()> {
    for (n, nodelay) in [(21u8, false), (22u8, true)] {
        let mut p = persona("alpha");
        p.tcp.connection.nagle = true;
        p.tcp.connection.initial_cwnd_segments = 100;
        let lab = lab(n, p).await?;
        // Acknowledgments arrive late, so that data stays in flight.
        lab.tap.set_rule(|d, _| {
            if d == Dir::FromKernel {
                Verdict::Delay(Duration::from_millis(60))
            } else {
                Verdict::Pass
            }
        });
        let mut l = lab.net.listen(80).await.map_err(|e| e.to_string())?;
        tokio::spawn(async move {
            if let Ok(mut s) = l.accept().await {
                if nodelay {
                    s.set_nodelay(true);
                }
                for i in 0..30u8 {
                    if s.write_all(&[i; 10]).await.is_err() {
                        return;
                    }
                    tokio::time::sleep(Duration::from_millis(4)).await;
                }
                let _ = s.shutdown().await;
                let mut rest = Vec::new();
                let _ = s.read_to_end(&mut rest).await;
            }
        });
        let addr = lab.v4(80);
        let got = linux(move || {
            let mut s = connect(addr)?;
            let mut got = Vec::new();
            s.read_to_end(&mut got)?;
            Ok(got)
        })
        .await?;
        let want: Vec<u8> = (0..30u8).flat_map(|i| [i; 10]).collect();
        check!(got == want, "{}", differ(&want, &got));
        let count = data_segments(&lab, Dir::ToKernel).len();
        println!("    nodelay={nodelay}: {count} data segments for 30 writes");
        if nodelay {
            check!(count >= 25, "TCP_NODELAY still coalesced: {count} segments");
        } else {
            check!(count <= 12, "Nagle did not coalesce: {count} segments");
        }
    }
    Ok(())
}

async fn urgent_from_linux(n: u8, out_of_band: bool) -> Result<()> {
    let mut p = persona("alpha");
    p.tcp.connection.urgent = yaml(&format!("pointer: after_last\nout_of_band: {out_of_band}"));
    let lab = lab(n, p).await?;
    let mut l = lab.net.listen(80).await.map_err(|e| e.to_string())?;
    let server = tokio::spawn(async move {
        let mut s = l.accept().await.map_err(|e| e.to_string())?;
        let mut got = Vec::new();
        s.read_to_end(&mut got).await.map_err(|e| e.to_string())?;
        Ok::<_, String>((got, s.take_urgent()))
    });
    let addr = lab.v4(80);
    linux(move || {
        let s = Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP))?;
        s.set_tcp_nodelay(true)?;
        s.connect_timeout(&SockAddr::from(addr), TIMEOUT)?;
        let mut w: TcpStream = s.try_clone()?.into();
        w.write_all(b"abc")?;
        std::thread::sleep(Duration::from_millis(50));
        s.send_out_of_band(b"!")?;
        std::thread::sleep(Duration::from_millis(50));
        w.write_all(b"def")?;
        w.shutdown(Shutdown::Write)
    })
    .await?;
    let (got, urgent) = within("server", server)
        .await?
        .map_err(|e| e.to_string())??;
    let text = String::from_utf8_lossy(&got).into_owned();
    if out_of_band {
        check!(
            text == "abcdef" && urgent == Some(b'!'),
            "out of band: stream {text:?}, urgent {urgent:?}"
        );
    } else {
        check!(
            text == "abc!def" && urgent.is_none(),
            "in band: stream {text:?}, urgent {urgent:?}"
        );
    }
    check!(
        lab.events()
            .iter()
            .any(|e| matches!(e, NetEvent::Anomaly(a) if format!("{:?}", a.kind) == "UrgentData")),
        "no UrgentData anomaly"
    );
    Ok(())
}

async fn urgent_to_linux() -> Result<()> {
    let lab = lab(25, persona("alpha")).await?;
    let mut l = lab.net.listen(80).await.map_err(|e| e.to_string())?;
    tokio::spawn(async move {
        if let Ok(mut s) = l.accept().await {
            let _ = s.write_all(b"hello ").await;
            tokio::time::sleep(Duration::from_millis(50)).await;
            let _ = s.send_urgent(b"X").await;
            tokio::time::sleep(Duration::from_millis(50)).await;
            let _ = s.write_all(b" world").await;
            let _ = s.shutdown().await;
            let mut rest = Vec::new();
            let _ = s.read_to_end(&mut rest).await;
        }
    });
    let addr = lab.v4(80);
    let (oob, stream) = linux(move || {
        let mut s = connect(addr)?;
        std::thread::sleep(Duration::from_millis(400));
        let mut b = [0u8; 4];
        let n = recv(s.as_raw_fd(), &mut b, MsgFlags::MSG_OOB)?;
        let mut stream = Vec::new();
        s.read_to_end(&mut stream)?;
        Ok((b[..n].to_vec(), stream))
    })
    .await?;
    check!(oob == b"X", "Linux read {oob:?} out of band");
    check!(
        stream == b"hello  world",
        "stream {:?}",
        String::from_utf8_lossy(&stream)
    );
    let segs = segments(&lab.tap);
    check!(
        segs.iter()
            .any(|s| s.dir == Dir::ToKernel && s.flags & URG != 0 && s.urgent == 1),
        "no segment with URG and a pointer past the urgent byte"
    );
    Ok(())
}

async fn fast_open(n: u8, policy: SynDataPolicy) -> Result<()> {
    let mut p = persona("alpha");
    p.tcp.syn_data = policy;
    let lab = lab(n, p).await?;
    serve_echo(&lab).await?;
    let addr = lab.v4(80);
    let got = linux(move || {
        let s = Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP))?;
        s.set_read_timeout(Some(TIMEOUT))?;
        s.send_to_with_flags(b"fast-open-data", &SockAddr::from(addr), libc::MSG_FASTOPEN)?;
        let mut s: TcpStream = s.into();
        std::thread::sleep(Duration::from_millis(100));
        s.shutdown(Shutdown::Write)?;
        let mut got = Vec::new();
        s.read_to_end(&mut got)?;
        Ok(got)
    })
    .await?;
    check!(
        got == b"fast-open-data",
        "echoed {:?}",
        String::from_utf8_lossy(&got)
    );
    let segs = segments(&lab.tap);
    let Some(syn) = segs
        .iter()
        .find(|s| s.dir == Dir::FromKernel && s.flags & (SYN | ACK) == SYN)
    else {
        return Err("no SYN".into());
    };
    check!(
        syn.payload == b"fast-open-data",
        "Linux did not put the data on the SYN ({} bytes)",
        syn.payload.len()
    );
    let Some(synack) = segs
        .iter()
        .find(|s| s.dir == Dir::ToKernel && s.flags & (SYN | ACK) == SYN | ACK)
    else {
        return Err("no SYN-ACK".into());
    };
    let acked = synack.ack.wrapping_sub(syn.seq);
    let want = if policy == SynDataPolicy::Accept {
        15
    } else {
        1
    };
    check!(acked == want, "the SYN-ACK acknowledges {acked} of {want}");
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// Windows, resets, small segments, keep-alive
// ---------------------------------------------------------------------------------------------

async fn tiny_receive_window() -> Result<()> {
    let lab = lab(29, persona("alpha")).await?;
    let data = pattern(100_000, 5);
    serve_bytes(&lab, data.clone()).await?;
    let addr = lab.v4(80);
    let got = linux(move || {
        let s = Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP))?;
        s.set_recv_buffer_size(2048)?;
        s.connect_timeout(&SockAddr::from(addr), TIMEOUT)?;
        s.set_read_timeout(Some(TIMEOUT))?;
        let mut s: TcpStream = s.into();
        std::thread::sleep(Duration::from_millis(1500));
        let mut got = Vec::new();
        s.read_to_end(&mut got)?;
        Ok(got)
    })
    .await?;
    check!(got == data, "{}", differ(&data, &got));
    check!(
        segments(&lab.tap)
            .iter()
            .any(|s| s.dir == Dir::FromKernel && s.window == 0),
        "Linux never closed its window"
    );
    Ok(())
}

async fn stack_receive_window_closes() -> Result<()> {
    let mut p = persona("alpha");
    p.tcp.connection.rcv_buffer = 4096;
    let lab = lab(30, p).await?;
    let mut l = lab.net.listen(80).await.map_err(|e| e.to_string())?;
    let server = tokio::spawn(async move {
        let mut s = l.accept().await.map_err(|e| e.to_string())?;
        tokio::time::sleep(Duration::from_millis(1500)).await;
        let mut got = Vec::new();
        s.read_to_end(&mut got).await.map_err(|e| e.to_string())?;
        Ok::<_, String>(got)
    });
    let data = pattern(400_000, 6);
    let sent = data.clone();
    let addr = lab.v4(80);
    linux(move || {
        let mut s = connect(addr)?;
        s.write_all(&sent)?;
        s.shutdown(Shutdown::Write)?;
        let mut rest = Vec::new();
        s.read_to_end(&mut rest)
    })
    .await?;
    let got = within("server", server)
        .await?
        .map_err(|e| e.to_string())??;
    check!(got == data, "{}", differ(&data, &got));
    check!(
        segments(&lab.tap)
            .iter()
            .any(|s| s.dir == Dir::ToKernel && s.window == 0),
        "the stack never closed its window"
    );
    Ok(())
}

async fn resets() -> Result<()> {
    let lab = lab(31, persona("alpha")).await?;
    let mut l = lab.net.listen(80).await.map_err(|e| e.to_string())?;
    let server = tokio::spawn(async move {
        // First connection: the client resets it.
        let mut s = l.accept().await.map_err(|e| e.to_string())?;
        let mut buf = [0u8; 16];
        let first = loop {
            match s.read(&mut buf).await {
                Ok(0) => break Err("end of stream instead of a reset".to_owned()),
                Ok(_) => {}
                Err(e) => break Ok(e.kind()),
            }
        };
        // Second: the server aborts.
        let mut s = l.accept().await.map_err(|e| e.to_string())?;
        let _ = s.read(&mut buf).await;
        s.abort_handle().abort();
        first
    });
    let addr = lab.v4(80);
    linux(move || {
        let s = Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP))?;
        s.connect_timeout(&SockAddr::from(addr), TIMEOUT)?;
        s.send(b"going away")?;
        std::thread::sleep(Duration::from_millis(50));
        s.set_linger(Some(Duration::ZERO))?;
        drop(s);
        Ok(())
    })
    .await?;
    let second = linux(move || {
        let mut s = connect(addr)?;
        s.write_all(b"abort me")?;
        let mut buf = [0u8; 16];
        Ok(s.read(&mut buf).err().map(|e| e.kind()))
    })
    .await?;
    check!(
        second == Some(std::io::ErrorKind::ConnectionReset),
        "Linux saw {second:?} after the abort"
    );
    let first = within("server", server)
        .await?
        .map_err(|e| e.to_string())??;
    check!(
        first == std::io::ErrorKind::ConnectionReset,
        "the server saw {first:?}"
    );
    settle().await;
    check!(
        lab.events()
            .iter()
            .any(|e| matches!(e, NetEvent::Closed(c) if c.reason == CloseReason::ResetByPeer)),
        "no reset-by-peer Closed event"
    );
    Ok(())
}

async fn small_mss() -> Result<()> {
    let lab = lab(32, persona("alpha")).await?;
    let data = pattern(20_000, 8);
    serve_bytes(&lab, data.clone()).await?;
    let addr = lab.v4(80);
    let got = linux(move || {
        let s = Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP))?;
        s.set_tcp_mss(88)?;
        s.connect_timeout(&SockAddr::from(addr), TIMEOUT)?;
        s.set_read_timeout(Some(TIMEOUT))?;
        let mut s: TcpStream = s.into();
        let mut got = Vec::new();
        s.read_to_end(&mut got)?;
        Ok(got)
    })
    .await?;
    check!(got == data, "{}", differ(&data, &got));
    let biggest = data_segments(&lab, Dir::ToKernel)
        .iter()
        .map(|s| s.payload.len())
        .max()
        .unwrap_or(0);
    // 88 minus the 12 bytes of timestamps.
    check!(biggest == 76, "largest segment {biggest} bytes for MSS 88");
    Ok(())
}

async fn keepalive() -> Result<()> {
    let mut p = persona("alpha");
    p.tcp.connection.keepalive = Some(yaml(
        "idle_ms: 400\ninterval_ms: 200\nprobes: 3\nprobe_byte: false",
    ));
    let lab = lab(33, p).await?;
    serve_echo(&lab).await?;
    let addr = lab.v4(80);
    let got = linux(move || {
        let s = connect(addr)?;
        std::thread::sleep(Duration::from_millis(2000));
        echo_roundtrip(s, b"still here".to_vec())
    })
    .await?;
    check!(got == b"still here", "echoed {} bytes", got.len());
    let segs = segments(&lab.tap);
    let Some(synack) = segs
        .iter()
        .find(|s| s.dir == Dir::ToKernel && s.flags & SYN != 0)
    else {
        return Err("no SYN-ACK".into());
    };
    // While idle the stack has sent nothing but its SYN: a probe carries the byte before the
    // next one, which is the SYN's own sequence number.
    let probes = segs
        .iter()
        .filter(|s| s.dir == Dir::ToKernel && s.flags == ACK && s.payload.is_empty())
        .filter(|s| s.seq == synack.seq)
        .count();
    check!(
        (2..=6).contains(&probes),
        "{probes} keep-alive probes in two idle seconds"
    );
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// Runner
// ---------------------------------------------------------------------------------------------

type Scenario = Pin<Box<dyn Future<Output = Result<()>> + Send>>;

fn all() -> Vec<(&'static str, Scenario)> {
    vec![
        ("echo_ipv4_alpha", Box::pin(echo(1, "alpha", false))),
        ("echo_ipv4_beta", Box::pin(echo(2, "beta", false))),
        ("echo_ipv6_alpha", Box::pin(echo(3, "alpha", true))),
        ("ping", Box::pin(ping())),
        ("udp_port_unreachable", Box::pin(udp_port_unreachable())),
        ("udp_large_datagrams", Box::pin(udp_large())),
        (
            "fragment_overlaps_ipv4",
            Box::pin(fragment_overlaps(13, false)),
        ),
        (
            "fragment_overlaps_ipv6",
            Box::pin(fragment_overlaps(34, true)),
        ),
        ("tcp_overlaps", Box::pin(tcp_overlaps())),
        ("fragment_timeout", Box::pin(fragment_timeout())),
        ("ipv6_options", Box::pin(ipv6_options())),
        ("sack_stack_sends", Box::pin(sack_stack_sends())),
        ("sack_linux_sends", Box::pin(sack_linux_sends())),
        ("syn_cookies_ipv4", Box::pin(cookies_always(18, false))),
        ("syn_cookies_ipv6", Box::pin(cookies_always(19, true))),
        ("syn_cookies_overflow", Box::pin(cookies_overflow())),
        ("mtu_ipv4", Box::pin(mtu_ipv4())),
        ("nagle", Box::pin(nagle())),
        (
            "urgent_from_linux_inline",
            Box::pin(urgent_from_linux(23, false)),
        ),
        (
            "urgent_from_linux_oob",
            Box::pin(urgent_from_linux(24, true)),
        ),
        ("urgent_to_linux", Box::pin(urgent_to_linux())),
        (
            "syn_data_accept",
            Box::pin(fast_open(26, SynDataPolicy::Accept)),
        ),
        (
            "syn_data_queue",
            Box::pin(fast_open(27, SynDataPolicy::Queue)),
        ),
        (
            "syn_data_discard",
            Box::pin(fast_open(28, SynDataPolicy::Discard)),
        ),
        ("tiny_receive_window", Box::pin(tiny_receive_window())),
        (
            "stack_receive_window",
            Box::pin(stack_receive_window_closes()),
        ),
        ("resets", Box::pin(resets())),
        ("small_mss", Box::pin(small_mss())),
        ("keepalive", Box::pin(keepalive())),
    ]
}

/// Runs every scenario whose name contains `filter`; returns how many failed. Last, checks
/// that the kernel counted no bad checksum in anything it was sent.
pub async fn run_all(filter: Option<&str>) -> usize {
    let mut failures = 0;
    // Header errors Linux counts for packets a scenario sends to be refused.
    let mut refused_on_purpose = 0;
    for (name, scenario) in all() {
        if filter.is_some_and(|f| !name.contains(f)) {
            continue;
        }
        let before = counters();
        let task = tokio::spawn(async move { within(name, scenario).await? });
        let result = match task.await {
            Ok(r) => r,
            Err(e) => Err(format!("panicked: {e}")),
        };
        if name == "ipv6_options" {
            refused_on_purpose += delta(&before, "Ip6InHdrErrors");
        }
        match result {
            Ok(()) => println!("ok   {name}"),
            Err(e) => {
                println!("FAIL {name}: {e}");
                failures += 1;
            }
        }
    }
    let c = counters();
    for name in [
        "Tcp.InCsumErrors",
        "Udp.InCsumErrors",
        "Icmp.InCsumErrors",
        "IpExt.InCsumErrors",
        "Icmp6InCsumErrors",
        "Ip6InHdrErrors",
        "Ip.InHdrErrors",
    ] {
        let mut v = c.get(name).copied().unwrap_or(0);
        if name == "Ip6InHdrErrors" {
            v -= refused_on_purpose;
        }
        if v != 0 {
            println!("FAIL kernel counter {name} = {v}");
            failures += 1;
        }
    }
    failures
}
