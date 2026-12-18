//! Test-only subcommands used by the Docker integration test (`tests/docker.rs`). Compiled
//! only with the `test-tools` feature; never part of a production build.
//!
//! * `client`: resolves the decoys through ARP and neighbour discovery (as a spoofed,
//!   unassigned source address), crafts the fixture packets with `AF_PACKET`, and records
//!   every frame it receives. Prints one JSON report.
//! * `hub-echo`: a hub that answers every delivered packet with the same bytes, source and
//!   destination swapped. Prints one JSON line per delivered packet.
//! * `supervise`: runs the sensor as a child, records the frames the sensor host emits on
//!   the capture interface, audits its credentials and the nftables tables while it runs,
//!   stops it with SIGTERM and audits nftables again. Prints one JSON report.
//! * `nft-list`: prints the nftables tables.

use std::collections::HashMap;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use serde::Serialize;

use super::nft::Nft;
use super::runtime::interface;
use super::sys::{self, ETH_P_ALL, ETH_P_ARP, ETH_P_IP, ETH_P_IPV6, PacketType};
use crate::claim::{Arp, BROADCAST_MAC, Nd, build_nd, mac_string, solicited_node};

/// Test subcommands.
#[derive(clap::Subcommand, Debug)]
pub enum TestCmd {
    /// Craft fixture packets towards the decoys and record what comes back.
    Client {
        #[arg(long)]
        iface_ip: Ipv4Addr,
        #[arg(long)]
        src4: Ipv4Addr,
        #[arg(long)]
        decoy4: Ipv4Addr,
        #[arg(long)]
        src6: Ipv6Addr,
        #[arg(long)]
        decoy6: Ipv6Addr,
        #[arg(long, default_value_t = 3000)]
        listen_ms: u64,
    },
    /// Hub that echoes every packet back with source and destination swapped.
    HubEcho {
        #[arg(long)]
        listen: SocketAddr,
        #[arg(long)]
        key: PathBuf,
        #[arg(long)]
        sensor_id: String,
        #[arg(long)]
        sensor_key: String,
    },
    /// Run and audit the sensor.
    Supervise {
        #[arg(long)]
        config_template: PathBuf,
        #[arg(long)]
        config_out: PathBuf,
        #[arg(long)]
        front_ip: Ipv4Addr,
    },
    /// Print the nftables tables.
    NftList,
}

/// Entry point for `rsh-edge test …`.
pub fn main(cmd: TestCmd) -> ExitCode {
    let r = match cmd {
        TestCmd::Client {
            iface_ip,
            src4,
            decoy4,
            src6,
            decoy6,
            listen_ms,
        } => client(iface_ip, src4, decoy4, src6, decoy6, listen_ms),
        TestCmd::HubEcho {
            listen,
            key,
            sensor_id,
            sensor_key,
        } => hub_echo(listen, key, sensor_id, sensor_key),
        TestCmd::Supervise {
            config_template,
            config_out,
            front_ip,
        } => supervise(config_template, config_out, front_ip),
        TestCmd::NftList => Nft::open()
            .and_then(|mut n| n.list_tables())
            .map(|t| println!("{}", serde_json::to_string(&t).unwrap_or_default()))
            .map_err(|e| e.to_string()),
    };
    match r {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("rsh-edge test: {e}");
            ExitCode::FAILURE
        }
    }
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn iface_by_ip(ip: Ipv4Addr) -> Result<String, String> {
    let addrs = nix::ifaddrs::getifaddrs().map_err(|e| e.to_string())?;
    for a in addrs {
        if let Some(sin) = a.address.as_ref().and_then(|s| s.as_sockaddr_in())
            && sin.ip() == ip
        {
            return Ok(a.interface_name);
        }
    }
    Err(format!("no interface holds {ip}"))
}

// ---------------------------------------------------------------------------------------
// Fixtures (mirrors tests/common: every shape the sensor must carry unchanged).
// ---------------------------------------------------------------------------------------

fn checksum(b: &[u8]) -> u16 {
    crate::packet::internet_checksum(&[b])
}

#[allow(clippy::too_many_arguments)]
fn ipv4(
    src: Ipv4Addr,
    dst: Ipv4Addr,
    proto: u8,
    ttl: u8,
    id: u16,
    ff: u16,
    opts: &[u8],
    payload: &[u8],
) -> Vec<u8> {
    let ihl = (20 + opts.len()) / 4;
    let total = u16::try_from(ihl * 4 + payload.len()).unwrap_or(u16::MAX);
    let mut p = vec![0x40 | u8::try_from(ihl).unwrap_or(5), 0];
    p.extend_from_slice(&total.to_be_bytes());
    p.extend_from_slice(&id.to_be_bytes());
    p.extend_from_slice(&ff.to_be_bytes());
    p.extend_from_slice(&[ttl, proto, 0, 0]);
    p.extend_from_slice(&src.octets());
    p.extend_from_slice(&dst.octets());
    p.extend_from_slice(opts);
    let c = checksum(&p);
    p[10..12].copy_from_slice(&c.to_be_bytes());
    p.extend_from_slice(payload);
    p
}

fn ipv6(src: Ipv6Addr, dst: Ipv6Addr, next: u8, hop: u8, payload: &[u8]) -> Vec<u8> {
    let mut p = vec![0x60, 0x0a, 0xbc, 0xde];
    p.extend_from_slice(
        &u16::try_from(payload.len())
            .unwrap_or(u16::MAX)
            .to_be_bytes(),
    );
    p.extend_from_slice(&[next, hop]);
    p.extend_from_slice(&src.octets());
    p.extend_from_slice(&dst.octets());
    p.extend_from_slice(payload);
    p
}

fn tcp_syn(sport: u16, dport: u16) -> Vec<u8> {
    let mut t = Vec::new();
    t.extend_from_slice(&sport.to_be_bytes());
    t.extend_from_slice(&dport.to_be_bytes());
    t.extend_from_slice(&0x1234_5678u32.to_be_bytes());
    t.extend_from_slice(&[0, 0, 0, 0, 0xa0, 0x02]);
    t.extend_from_slice(&64240u16.to_be_bytes());
    t.extend_from_slice(&[0xbe, 0xef, 0, 0]);
    t.extend_from_slice(&[
        2, 4, 0x05, 0xb4, 4, 2, 8, 10, 0, 0, 0, 1, 0, 0, 0, 0, 1, 3, 3, 7,
    ]);
    t
}

/// Swaps source and destination addresses (nothing else).
pub fn swap_addresses(p: &[u8]) -> Vec<u8> {
    let mut q = p.to_vec();
    match p.first().map(|b| b >> 4) {
        Some(4) if p.len() >= 20 => {
            q[12..16].copy_from_slice(&p[16..20]);
            q[16..20].copy_from_slice(&p[12..16]);
        }
        Some(6) if p.len() >= 40 => {
            q[8..24].copy_from_slice(&p[24..40]);
            q[24..40].copy_from_slice(&p[8..24]);
        }
        _ => {}
    }
    q
}

fn fixtures(
    s4: Ipv4Addr,
    d4: Ipv4Addr,
    s6: Ipv6Addr,
    d6: Ipv6Addr,
) -> Vec<(&'static str, Vec<u8>)> {
    let mut frag6_first = vec![17, 0, 0x00, 0x01, 0xca, 0xfe, 0xba, 0xbe];
    frag6_first.extend_from_slice(&[0x11; 64]);
    let mut frag6_last = vec![17, 0, 0x00, 0x40, 0xca, 0xfe, 0xba, 0xbe];
    frag6_last.extend_from_slice(&[0x22; 24]);
    let mut trailing = ipv4(s4, d4, 17, 64, 9, 0, &[], &[1, 2, 3, 4, 5, 6, 7, 8]);
    trailing.extend_from_slice(&[0xde; 40]);
    let mut truncated = ipv4(s4, d4, 6, 64, 10, 0, &[], &[0x77; 60]);
    truncated.truncate(70);
    let mut bad_csum = ipv4(s4, d4, 6, 1, 11, 0, &[], &tcp_syn(1, 2));
    bad_csum[10] ^= 0x55;
    vec![
        (
            "ipv4 tcp syn",
            ipv4(s4, d4, 6, 49, 0xbeef, 0x4000, &[], &tcp_syn(51844, 443)),
        ),
        (
            "ipv4 ip options",
            ipv4(
                s4,
                d4,
                6,
                64,
                0x0102,
                0,
                &[7, 7, 4, 0, 0, 0, 0, 1],
                &tcp_syn(1, 80),
            ),
        ),
        (
            "ipv4 icmp echo",
            ipv4(
                s4,
                d4,
                1,
                128,
                0x0001,
                0,
                &[],
                &[8, 0, 0xf7, 0xfc, 0, 1, 0, 2],
            ),
        ),
        (
            "ipv4 udp",
            ipv4(
                s4,
                d4,
                17,
                64,
                0x7777,
                0,
                &[],
                &[0x13, 0x88, 0, 0xa1, 0, 12, 0, 0, 0x30, 0x82, 0, 0],
            ),
        ),
        (
            "ipv4 gre",
            ipv4(s4, d4, 47, 64, 3, 0, &[], &[0, 0, 0x08, 0, 1, 2, 3, 4]),
        ),
        (
            "ipv4 proto 253",
            ipv4(
                s4,
                d4,
                253,
                64,
                5,
                0,
                &[],
                b"experimental-protocol-payload-xx",
            ),
        ),
        (
            "ipv4 first fragment",
            ipv4(s4, d4, 17, 64, 0x5151, 0x2000, &[], &[0x33; 64]),
        ),
        (
            "ipv4 last fragment",
            ipv4(s4, d4, 17, 64, 0x5151, 0x0008, &[], &[0x55; 40]),
        ),
        (
            "ipv4 ttl 1",
            ipv4(s4, d4, 17, 1, 0x0606, 0, &[], &[0u8; 32]),
        ),
        ("ipv4 bad header checksum", bad_csum),
        ("ipv4 trailing bytes", trailing),
        ("ipv4 truncated", truncated),
        (
            "ipv4 full size",
            ipv4(s4, d4, 6, 51, 0x4242, 0x4000, &[], &[0xa5; 1480]),
        ),
        (
            "ipv6 icmpv6 echo",
            ipv6(
                s6,
                d6,
                58,
                64,
                &[128, 0, 0x12, 0x34, 0, 1, 0, 1, 9, 9, 9, 9],
            ),
        ),
        ("ipv6 tcp syn", ipv6(s6, d6, 6, 57, &tcp_syn(40000, 22))),
        ("ipv6 first fragment", ipv6(s6, d6, 44, 64, &frag6_first)),
        ("ipv6 last fragment", ipv6(s6, d6, 44, 64, &frag6_last)),
        ("ipv6 full size", ipv6(s6, d6, 17, 60, &[0x5a; 1460])),
    ]
}

// ---------------------------------------------------------------------------------------
// client
// ---------------------------------------------------------------------------------------

#[derive(Serialize)]
struct Frame {
    t_us: u64,
    proto: u16,
    pkttype: String,
    src_mac: String,
    hex: String,
}

#[derive(Serialize)]
struct Sent {
    name: &'static str,
    t_us: u64,
    hex: String,
}

#[derive(Serialize)]
struct ClientReport {
    client_mac: String,
    sensor_mac: String,
    sensor_mac6: String,
    sent: Vec<Sent>,
    frames: Vec<Frame>,
}

fn recv_until(
    fd: &std::os::fd::OwnedFd,
    deadline: Instant,
    mut f: impl FnMut(&sys::RecvMeta, &[u8]) -> bool,
) -> bool {
    let mut buf = vec![0u8; 65_536];
    while Instant::now() < deadline {
        match sys::recv_packet(fd, &mut buf) {
            Ok(m) => {
                if f(&m, buf.get(..m.len).unwrap_or_default()) {
                    return true;
                }
            }
            Err(_) => std::thread::sleep(Duration::from_micros(200)),
        }
    }
    false
}

fn client(
    iface_ip: Ipv4Addr,
    src4: Ipv4Addr,
    decoy4: Ipv4Addr,
    src6: Ipv6Addr,
    decoy6: Ipv6Addr,
    listen_ms: u64,
) -> Result<(), String> {
    let name = iface_by_ip(iface_ip)?;
    let ifc = interface(&name).map_err(|e| e.to_string())?;
    let cap = sys::packet_socket(ETH_P_ALL).map_err(|e| e.to_string())?;
    sys::bind_packet(&cap, ifc.index, ETH_P_ALL).map_err(|e| e.to_string())?;
    let tx = sys::packet_socket(0).map_err(|e| e.to_string())?;
    let start = Instant::now();
    let us = |t: Instant| u64::try_from(t.duration_since(start).as_micros()).unwrap_or(u64::MAX);
    let mut frames = Vec::new();
    let record = |m: &sys::RecvMeta, d: &[u8], frames: &mut Vec<Frame>| {
        if m.pkttype != PacketType::Outgoing && frames.len() < 10_000 {
            frames.push(Frame {
                t_us: us(Instant::now()),
                proto: m.protocol,
                pkttype: format!("{:?}", m.pkttype),
                src_mac: m.src_mac.map(|x| mac_string(&x)).unwrap_or_default(),
                hex: hex(d),
            });
        }
    };

    // ARP for the IPv4 decoy, from the spoofed source.
    let req = Arp {
        oper: 1,
        sha: ifc.mac,
        spa: src4,
        tha: [0; 6],
        tpa: decoy4,
    };
    let mut sensor_mac = None;
    for _ in 0..40 {
        sys::send_packet(&tx, ifc.index, ETH_P_ARP, BROADCAST_MAC, &req.encode())
            .map_err(|e| e.to_string())?;
        recv_until(&cap, Instant::now() + Duration::from_millis(500), |m, d| {
            record(m, d, &mut frames);
            if m.protocol == ETH_P_ARP
                && let Some(a) = Arp::parse(d)
                && a.oper == 2
                && a.spa == decoy4
                && a.tpa == src4
            {
                sensor_mac = Some(a.sha);
                return true;
            }
            false
        });
        if sensor_mac.is_some() {
            break;
        }
    }
    let sensor_mac = sensor_mac.ok_or("the IPv4 decoy was never claimed")?;

    // Unicast neighbour solicitation for the IPv6 decoy (multicast snooping on the bridge
    // makes solicited-node delivery unreliable without an MLD querier).
    let ns = build_nd(135, src6, solicited_node(decoy6), 0, decoy6, Some(ifc.mac));
    let mut sensor_mac6 = None;
    for _ in 0..20 {
        sys::send_packet(&tx, ifc.index, ETH_P_IPV6, sensor_mac, &ns).map_err(|e| e.to_string())?;
        recv_until(&cap, Instant::now() + Duration::from_millis(500), |m, d| {
            record(m, d, &mut frames);
            if m.protocol == ETH_P_IPV6
                && let Some(nd) = Nd::parse(d)
                && nd.kind == 136
                && nd.target == decoy6
            {
                sensor_mac6 = nd.lladdr.or(m.src_mac);
                return true;
            }
            false
        });
        if sensor_mac6.is_some() {
            break;
        }
    }
    let sensor_mac6 = sensor_mac6.ok_or("the IPv6 decoy was never claimed")?;

    let mut sent = Vec::new();
    for (name, p) in fixtures(src4, decoy4, src6, decoy6) {
        let (proto, mac) = if p.first().map(|b| b >> 4) == Some(6) {
            (ETH_P_IPV6, sensor_mac6)
        } else {
            (ETH_P_IP, sensor_mac)
        };
        let t = us(Instant::now());
        sys::send_packet(&tx, ifc.index, proto, mac, &p).map_err(|e| format!("{name}: {e}"))?;
        sent.push(Sent {
            name,
            t_us: t,
            hex: hex(&p),
        });
        recv_until(&cap, Instant::now() + Duration::from_millis(20), |m, d| {
            record(m, d, &mut frames);
            false
        });
    }
    recv_until(
        &cap,
        Instant::now() + Duration::from_millis(listen_ms),
        |m, d| {
            record(m, d, &mut frames);
            false
        },
    );
    let report = ClientReport {
        client_mac: mac_string(&ifc.mac),
        sensor_mac: mac_string(&sensor_mac),
        sensor_mac6: mac_string(&sensor_mac6),
        sent,
        frames,
    };
    println!(
        "{}",
        serde_json::to_string(&report).map_err(|e| e.to_string())?
    );
    Ok(())
}

// ---------------------------------------------------------------------------------------
// hub-echo
// ---------------------------------------------------------------------------------------

#[derive(Serialize)]
struct Delivered<'a> {
    delivered: String,
    sensor: &'a str,
    wrapped: bool,
}

fn hub_echo(
    listen: SocketAddr,
    key: PathBuf,
    sensor_id: String,
    sensor_key: String,
) -> Result<(), String> {
    let key = crate::keys::load_private_key(&key).map_err(|e| e.to_string())?;
    let public_key = crate::keys::PublicKey::from_base64(&sensor_key).map_err(|e| e.to_string())?;
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| e.to_string())?;
    rt.block_on(async move {
        let env = Arc::new(rsh_base::SystemEnv::new());
        let hub = crate::hub::Hub::new(
            key,
            crate::hub::HubConfig {
                sensors: vec![crate::hub::SensorEntry {
                    id: sensor_id,
                    public_key,
                    preshared_key_file: None,
                }],
                ..Default::default()
            },
            env,
            Arc::new(crate::event::TracingObserver),
        )
        .map_err(|e| e.to_string())?;
        let sock = tokio::net::UdpSocket::bind(listen).await.map_err(|e| e.to_string())?;
        let (handle, mut rx, task) = crate::hub::spawn(hub, sock);
        let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            .map_err(|e| e.to_string())?;
        loop {
            tokio::select! {
                _ = term.recv() => break,
                p = rx.recv() => {
                    let Some(p) = p else { break };
                    let line = Delivered { delivered: hex(&p.packet), sensor: &p.sensor, wrapped: p.wrapped };
                    println!("{}", serde_json::to_string(&line).unwrap_or_default());
                    let _ = handle.send(&p.sensor, bytes::Bytes::from(swap_addresses(&p.packet)));
                }
            }
        }
        if let Some((status, counters, dropped)) = handle.status().await {
            println!(
                "{}",
                serde_json::json!({ "status": status, "counters": counters, "inbound_dropped": dropped })
            );
        }
        handle.shutdown().await;
        let _ = task.await;
        Ok(())
    })
}

// ---------------------------------------------------------------------------------------
// supervise
// ---------------------------------------------------------------------------------------

#[derive(Serialize, Default)]
struct SuperviseReport {
    iface: String,
    tables_running: Vec<(u8, String)>,
    proc_status: HashMap<String, String>,
    exit_code: Option<i32>,
    tables_after: Vec<(u8, String)>,
    outgoing: Vec<Frame>,
    errors: Vec<String>,
}

fn proc_status(pid: u32) -> HashMap<String, String> {
    let text = std::fs::read_to_string(format!("/proc/{pid}/status")).unwrap_or_default();
    text.lines()
        .filter_map(|l| l.split_once(':'))
        .filter(|(k, _)| {
            matches!(
                *k,
                "Uid"
                    | "Gid"
                    | "CapInh"
                    | "CapPrm"
                    | "CapEff"
                    | "CapBnd"
                    | "CapAmb"
                    | "NoNewPrivs"
                    | "Threads"
            )
        })
        .map(|(k, v)| (k.to_owned(), v.trim().to_owned()))
        .collect()
}

fn supervise(template: PathBuf, out: PathBuf, front_ip: Ipv4Addr) -> Result<(), String> {
    let iface = iface_by_ip(front_ip)?;
    let text = std::fs::read_to_string(&template).map_err(|e| e.to_string())?;
    std::fs::write(&out, text.replace("{iface}", &iface)).map_err(|e| e.to_string())?;
    let ifc = interface(&iface).map_err(|e| e.to_string())?;

    // Record everything this host emits on the capture interface while the sensor runs.
    let stop = Arc::new(AtomicBool::new(false));
    let cap = sys::packet_socket(ETH_P_ALL).map_err(|e| e.to_string())?;
    sys::bind_packet(&cap, ifc.index, ETH_P_ALL).map_err(|e| e.to_string())?;
    let stop_cap = stop.clone();
    let recorder = std::thread::spawn(move || {
        let start = Instant::now();
        let mut frames = Vec::new();
        let mut buf = vec![0u8; 65_536];
        while !stop_cap.load(Ordering::Relaxed) {
            match sys::recv_packet(&cap, &mut buf) {
                Ok(m) if m.pkttype == PacketType::Outgoing && frames.len() < 10_000 => {
                    frames.push(Frame {
                        t_us: u64::try_from(start.elapsed().as_micros()).unwrap_or(u64::MAX),
                        proto: m.protocol,
                        pkttype: "Outgoing".into(),
                        src_mac: String::new(),
                        hex: hex(buf.get(..m.len).unwrap_or_default()),
                    })
                }
                Ok(_) => {}
                Err(_) => std::thread::sleep(Duration::from_millis(1)),
            }
        }
        frames
    });

    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let mut child = std::process::Command::new(exe)
        .arg("run")
        .arg("--config")
        .arg(&out)
        .spawn()
        .map_err(|e| e.to_string())?;
    let pid = child.id();
    let mut report = SuperviseReport {
        iface,
        ..Default::default()
    };

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| e.to_string())?;
    rt.block_on(async {
        let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            .map_err(|e| e.to_string())?;
        let mut tick = tokio::time::interval(Duration::from_millis(50));
        let started = Instant::now();
        let mut audited = false;
        loop {
            tokio::select! {
                _ = term.recv() => break,
                _ = tick.tick() => {}
            }
            if let Ok(Some(status)) = child.try_wait() {
                report.errors.push(format!("sensor exited early: {status}"));
                report.exit_code = status.code();
                return Ok::<(), String>(());
            }
            if !audited && started.elapsed() > Duration::from_secs(3) {
                audited = true;
                report.proc_status = proc_status(pid);
                match Nft::open().and_then(|mut n| n.list_tables()) {
                    Ok(t) => report.tables_running = t,
                    Err(e) => report.errors.push(format!("nft list (running): {e}")),
                }
            }
        }
        if let Err(e) = nix::sys::signal::kill(
            nix::unistd::Pid::from_raw(i32::try_from(pid).unwrap_or(0)),
            nix::sys::signal::Signal::SIGTERM,
        ) {
            report.errors.push(format!("SIGTERM to the sensor: {e}"));
        }
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            if let Ok(Some(status)) = child.try_wait() {
                report.exit_code = status.code();
                break;
            }
            if Instant::now() > deadline {
                report.errors.push("sensor ignored SIGTERM".into());
                let _ = child.kill();
                let _ = child.wait();
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        Ok(())
    })?;
    stop.store(true, Ordering::Relaxed);
    report.outgoing = recorder.join().unwrap_or_default();
    match Nft::open().and_then(|mut n| n.list_tables()) {
        Ok(t) => report.tables_after = t,
        Err(e) => report.errors.push(format!("nft list (after): {e}")),
    }
    println!(
        "RSH-EDGE-REPORT {}",
        serde_json::to_string(&report).map_err(|e| e.to_string())?
    );
    Ok(())
}
