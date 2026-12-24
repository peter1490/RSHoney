//! The same application as `target.rs`, served by this crate's stack over a TUN device with a
//! persona: what the check observes.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU16, Ordering};
use std::time::Duration;

use rsh_base::{Env, SystemEnv};
use rsh_netstack::bridge::{BridgeConfig, NetStack, NoopObserver, TcpStream, TunPacketIo};
use rsh_netstack::persona::{CookieWhen, KeepaliveSpec};
use rsh_netstack::surface::{PortSet, PortTable};
use rsh_netstack::{HostConfig, NetPersona, Stack, StackConfig, Surface};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use super::target::{Command, parse, pattern};

async fn command_connection(mut s: TcpStream) {
    let mut line = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        let n = match s.read(&mut buf).await {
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
                Command::Write(n) => write(&mut s, n).await.is_err(),
                Command::Writes(size, count, gap) => {
                    // At the times the listener of `target.rs` writes at.
                    let start = tokio::time::Instant::now();
                    let mut failed = false;
                    for i in 0..count {
                        failed |= write(&mut s, size).await.is_err();
                        if gap > 0 {
                            let next = Duration::from_millis(gap * (i as u64 + 1));
                            tokio::time::sleep_until(start + next).await;
                        }
                    }
                    failed
                }
                Command::WriteClose(n) => {
                    let _ = write(&mut s, n).await;
                    true
                }
                Command::Later(ms, n) => {
                    tokio::time::sleep(Duration::from_millis(ms)).await;
                    write(&mut s, n).await.is_err()
                }
                Command::Hold(ms) => {
                    tokio::time::sleep(Duration::from_millis(ms)).await;
                    false
                }
                // Keep-alives are the persona's here.
                Command::KeepAlive(..) => false,
                Command::Abort => {
                    s.abort_handle().abort();
                    true
                }
                Command::ShutWrite => s.shutdown().await.is_err(),
                Command::Close => true,
                Command::Other => false,
            };
            if done {
                return;
            }
        }
    }
}

async fn write(s: &mut TcpStream, n: usize) -> io::Result<()> {
    s.write_all(&pattern(n)).await?;
    // Hand each write to the stack on its own, as separate calls to the kernel would be.
    s.flush().await
}

async fn echo_connection(mut s: TcpStream) {
    let mut buf = [0u8; 4096];
    loop {
        match s.read(&mut buf).await {
            Ok(0) | Err(_) => return,
            Ok(n) => {
                if s.write_all(&buf[..n]).await.is_err() {
                    return;
                }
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

/// Adapts the persona to the configuration of a variant of the observation.
pub fn variant_persona(mut persona: NetPersona, variant: &str) -> NetPersona {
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

/// Serves `persona` on `device` as `addresses` until killed.
pub async fn run(
    persona: NetPersona,
    variant: &str,
    device: &str,
    target4: Ipv4Addr,
    target6: Ipv6Addr,
) -> io::Result<()> {
    let persona = Arc::new(variant_persona(persona, variant));
    let env: Arc<dyn Env> = Arc::new(SystemEnv::new());
    let tun = TunPacketIo::open(device, 1500, 4096)?;
    let mut addresses = vec![IpAddr::V4(target4)];
    if persona.ipv6.is_some() {
        addresses.push(IpAddr::V6(target6));
    }
    let hosts = addresses
        .iter()
        .map(|&address| HostConfig {
            address,
            persona: persona.clone(),
            surface: surface(),
            uptime_at_origin: Duration::from_secs(3 * 86_400 + 1234),
        })
        .collect();
    let limits = rsh_netstack::StackLimits {
        max_half_open_per_source: 512,
        max_half_open: 4096,
        max_connections_per_source: 4096,
        ..Default::default()
    };
    let stack = Stack::new(StackConfig { hosts, limits }, env.clone()).map_err(io::Error::other)?;
    let config = BridgeConfig {
        stream_rx_buffer: 4096,
        stream_tx_buffer: 1 << 20,
        ..BridgeConfig::default()
    };
    let (net, task) = NetStack::spawn(stack, tun, env, Arc::new(NoopObserver), config);
    for (port, kind) in [(80u16, 0u8), (7, 1), (9, 2)] {
        let mut l = net.listen(port).await.map_err(io::Error::other)?;
        tokio::spawn(async move {
            while let Ok(s) = l.accept().await {
                match kind {
                    0 => drop(tokio::spawn(command_connection(s))),
                    1 => drop(tokio::spawn(echo_connection(s))),
                    _ => drop(tokio::spawn(async move {
                        tokio::time::sleep(Duration::from_secs(900)).await;
                        drop(s);
                    })),
                }
            }
        });
    }
    let mut echo = net.bind_udp(7).await.map_err(io::Error::other)?;
    tokio::spawn(async move {
        while let Some(d) = echo.recv().await {
            let _ = echo.send_to(d.local, d.remote, d.payload).await;
        }
    });
    let mut control = net.bind_udp(9999).await.map_err(io::Error::other)?;
    let connector = net.clone();
    static PORT: AtomicU16 = AtomicU16::new(51_000);
    tokio::spawn(async move {
        while let Some(d) = control.recv().await {
            let text = String::from_utf8_lossy(&d.payload).into_owned();
            let w: Vec<&str> = text.split_ascii_whitespace().collect();
            if let ["connect", address, port] = w.as_slice()
                && let (Ok(address), Ok(port)) = (address.parse::<IpAddr>(), port.parse::<u16>())
            {
                let net = connector.clone();
                let local = SocketAddr::new(d.local.ip(), PORT.fetch_add(1, Ordering::Relaxed));
                tokio::spawn(async move {
                    if let Ok(s) = net.connect(local, SocketAddr::new(address, port)).await {
                        echo_connection(s).await;
                    }
                });
            }
        }
    });
    println!("ready");
    task.await.map_err(io::Error::other)?
}
