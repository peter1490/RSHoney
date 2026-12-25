//! The application behind the observed stack, on real sockets.
//!
//! Port 80 takes one command per line, port 7 (TCP and UDP) echoes, port 9 accepts and never
//! reads, and a datagram `connect <address> <port>` to UDP 9999 makes the program open a TCP
//! connection to that address. `serve.rs` offers the same over this crate's stack.

use std::io::{self, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream};
use std::time::{Duration, Instant};

use socket2::{Domain, Protocol, SockRef, Socket, TcpKeepalive, Type};

/// The bytes a command makes the listener write: a repeating alphabet.
pub fn pattern(n: usize) -> Vec<u8> {
    (0..n).map(|i| b'a' + (i % 26) as u8).collect()
}

/// A command of port 80.
#[derive(Debug, PartialEq, Eq)]
pub enum Command {
    /// `W n`: write `n` bytes.
    Write(usize),
    /// `M size count gap_ms`: write `count` times `size` bytes.
    Writes(usize, usize, u64),
    /// `C n`: write `n` bytes, then close.
    WriteClose(usize),
    /// `D ms n`: wait, then write `n` bytes.
    Later(u64, usize),
    /// `H ms`: stop reading for a while.
    Hold(u64),
    /// `K idle interval probes` (seconds): turn keep-alives on.
    KeepAlive(u64, u64, u32),
    /// `A`: reset.
    Abort,
    /// `S`: shut the sending side only.
    ShutWrite,
    /// `Q`: close.
    Close,
    /// Anything else: ignored.
    Other,
}

pub fn parse(line: &[u8]) -> Command {
    let text = String::from_utf8_lossy(line);
    let mut it = text.split_ascii_whitespace();
    let verb = it.next().unwrap_or("");
    let n: Vec<u64> = it.map_while(|w| w.parse().ok()).collect();
    let size = |v: u64| usize::try_from(v.min(4 << 20)).unwrap_or(0);
    match (verb, n.as_slice()) {
        ("W", [a]) => Command::Write(size(*a)),
        ("M", [a, b, c]) => Command::Writes(size(*a), size(*b).min(1000), (*c).min(10_000)),
        ("C", [a]) => Command::WriteClose(size(*a)),
        ("D", [a, b]) => Command::Later((*a).min(600_000), size(*b)),
        ("H", [a]) => Command::Hold((*a).min(600_000)),
        ("K", [a, b, c]) => Command::KeepAlive(*a, *b, u32::try_from(*c).unwrap_or(3)),
        ("A", []) => Command::Abort,
        ("S", []) => Command::ShutWrite,
        ("Q", []) => Command::Close,
        _ => Command::Other,
    }
}

fn command_connection(mut s: TcpStream) {
    let mut line = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        let n = match s.read(&mut buf) {
            Ok(0) | Err(_) => return,
            Ok(n) => n,
        };
        for &b in &buf[..n] {
            if b != b'\n' {
                if line.len() < 200 {
                    line.push(b);
                }
                continue;
            }
            let command = parse(&line);
            line.clear();
            let done = match command {
                Command::Write(n) => s.write_all(&pattern(n)).is_err(),
                Command::Writes(size, count, gap) => {
                    // Each write at its own time after the first, so that late wake-ups do
                    // not add up: a replay writes at those times.
                    let start = Instant::now();
                    (0..count).any(|i| {
                        let failed = s.write_all(&pattern(size)).is_err();
                        if gap > 0 {
                            let next = start + Duration::from_millis(gap * (i as u64 + 1));
                            std::thread::sleep(next.saturating_duration_since(Instant::now()));
                        }
                        failed
                    })
                }
                Command::WriteClose(n) => {
                    let _ = s.write_all(&pattern(n));
                    true
                }
                Command::Later(ms, n) => {
                    std::thread::sleep(Duration::from_millis(ms));
                    s.write_all(&pattern(n)).is_err()
                }
                Command::Hold(ms) => {
                    std::thread::sleep(Duration::from_millis(ms));
                    false
                }
                Command::KeepAlive(idle, interval, probes) => {
                    let k = TcpKeepalive::new()
                        .with_time(Duration::from_secs(idle.max(1)))
                        .with_interval(Duration::from_secs(interval.max(1)))
                        .with_retries(probes.max(1));
                    SockRef::from(&s).set_tcp_keepalive(&k).is_err()
                }
                Command::Abort => {
                    let _ = SockRef::from(&s).set_linger(Some(Duration::ZERO));
                    true
                }
                Command::ShutWrite => s.shutdown(std::net::Shutdown::Write).is_err(),
                Command::Close => true,
                Command::Other => false,
            };
            if done {
                return;
            }
        }
    }
}

fn echo_connection(mut s: TcpStream) {
    let mut buf = [0u8; 4096];
    loop {
        match s.read(&mut buf) {
            Ok(0) | Err(_) => return,
            Ok(n) => {
                if s.write_all(&buf[..n]).is_err() {
                    return;
                }
            }
        }
    }
}

fn listener(address: SocketAddr, handle: fn(TcpStream)) -> io::Result<()> {
    let domain = Domain::for_address(address);
    let s = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))?;
    if address.is_ipv6() {
        s.set_only_v6(true)?;
    }
    s.set_reuse_address(true)?;
    s.bind(&address.into())?;
    s.listen(512)?;
    let l: std::net::TcpListener = s.into();
    std::thread::spawn(move || {
        for c in l.incoming().flatten() {
            std::thread::spawn(move || handle(c));
        }
    });
    Ok(())
}

fn udp(address: SocketAddr) -> io::Result<()> {
    let domain = Domain::for_address(address);
    let s = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
    if address.is_ipv6() {
        s.set_only_v6(true)?;
    }
    s.bind(&address.into())?;
    let s: std::net::UdpSocket = s.into();
    let control = address.port() == 9999;
    std::thread::spawn(move || {
        let mut buf = [0u8; 65_536];
        loop {
            let Ok((n, peer)) = s.recv_from(&mut buf) else {
                continue;
            };
            if control {
                let text = String::from_utf8_lossy(&buf[..n]).into_owned();
                let w: Vec<&str> = text.split_ascii_whitespace().collect();
                if let ["connect", address, port] = w.as_slice()
                    && let (Ok(address), Ok(port)) =
                        (address.parse::<IpAddr>(), port.parse::<u16>())
                {
                    std::thread::spawn(move || {
                        if let Ok(c) = TcpStream::connect_timeout(
                            &SocketAddr::new(address, port),
                            Duration::from_secs(20),
                        ) {
                            echo_connection(c);
                        }
                    });
                }
            } else {
                let _ = s.send_to(&buf[..n], peer);
            }
        }
    });
    Ok(())
}

/// Listens on both families (IPv6 only where the kernel has it) and never returns.
pub fn run() -> io::Result<()> {
    let ipv6 = std::path::Path::new("/proc/sys/net/ipv6").exists();
    for host in ["0.0.0.0", "::"].into_iter().take(if ipv6 { 2 } else { 1 }) {
        let host: IpAddr = host.parse().map_err(io::Error::other)?;
        listener(SocketAddr::new(host, 80), command_connection)?;
        listener(SocketAddr::new(host, 7), echo_connection)?;
        listener(SocketAddr::new(host, 9), |c| {
            std::thread::sleep(Duration::from_secs(900));
            drop(c);
        })?;
        udp(SocketAddr::new(host, 7))?;
        udp(SocketAddr::new(host, 9999))?;
    }
    println!("ready");
    loop {
        std::thread::sleep(Duration::from_secs(3600));
    }
}
