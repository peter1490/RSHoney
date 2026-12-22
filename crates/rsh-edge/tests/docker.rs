//! Docker integration test: client → sensor → hub that echoes crafted replies.
//!
//! Opt-in (`RSH_EDGE_DOCKER=1`); skips cleanly without Docker, without the pinned base image,
//! or when the static test binary cannot be cross-built. Three small containers and two
//! internal networks, all named `rsh-edge-*` and removed afterwards (also on failure).
//!
//! `RSH_EDGE_LINUX_BIN` names a prebuilt static binary (feature `test-tools`) instead of the
//! cross build, `RSH_EDGE_DOCKER_BASE` another local base image, and
//! `RSH_EDGE_DOCKER_NO_TIMING=1` leaves out the round-trip time report and its bound.
//! `RSH_EDGE_DOCKER_SOCKET_FILTER=1` runs the sensor with `capture.socket_filter` on.
//!
//! ```text
//!   rsh-edge-client ──(rsh-edge-front 172.31.231.0/24)── rsh-edge-sensor ──(rsh-edge-back
//!   crafts packets as                                    claims decoys,     172.31.232.0/24)
//!   172.31.231.77 /                                      AF_PACKET + nft         │
//!   2001:db8:231::77                                                       rsh-edge-hub
//!                                                                          echoes swapped
//! ```
//!
//! Asserted: every crafted packet reaches the hub byte for byte (TTL, ID, options, checksums,
//! fragments, malformed lengths, full size); every echoed reply reaches the client byte for
//! byte; the sensor host emits nothing for the decoys except the claimed-address answers
//! and the farm's replies (no RST, no ICMP, no echo reply, no neighbour resolution of the
//! attacker); the sensor runs as uid 65532 with only CAP_NET_ADMIN permitted and nothing
//! effective; the nftables table exists while it runs and is gone after a clean stop.

use std::collections::HashMap;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

use rsh_edge::keys::{PrivateKey, write_private_key};

const IMAGE: &str = "rsh-edge-test:it";
const BASE: &str = "gcr.io/distroless/base-nossl-debian13@sha256:a6d287ece9070d33e24682f426e24c95f3ee30ca5a5ffc0826d6be87aba0441b";
const FRONT: &str = "rsh-edge-front";
const BACK: &str = "rsh-edge-back";
const CLIENT: &str = "rsh-edge-client";
const SENSOR: &str = "rsh-edge-sensor";
const HUB: &str = "rsh-edge-hub";
const CLIENT_IP: &str = "172.31.231.10";
const SENSOR_FRONT_IP: &str = "172.31.231.20";
const SENSOR_BACK_IP: &str = "172.31.232.20";
const HUB_IP: &str = "172.31.232.30";
const SRC4: Ipv4Addr = Ipv4Addr::new(172, 31, 231, 77);
const DECOY4: Ipv4Addr = Ipv4Addr::new(172, 31, 231, 200);
const SRC6: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 0x231, 0, 0, 0, 0, 0x77);
const DECOY6: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 0x231, 0, 0, 0, 0, 0x200);

fn docker(args: &[&str]) -> Result<String, String> {
    let out = Command::new("docker")
        .args(args)
        .output()
        .map_err(|e| format!("docker {}: {e}", args.join(" ")))?;
    if out.status.success() {
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    } else {
        Err(format!(
            "docker {}: {}",
            args.join(" "),
            String::from_utf8_lossy(&out.stderr).trim()
        ))
    }
}

fn logs(name: &str) -> String {
    Command::new("docker")
        .args(["logs", name])
        .output()
        .map(|o| {
            let mut s = String::from_utf8_lossy(&o.stdout).into_owned();
            s.push('\n');
            s.push_str(&String::from_utf8_lossy(&o.stderr));
            s
        })
        .unwrap_or_default()
}

/// Removes everything this test creates (run before and after).
struct Cleanup;

impl Cleanup {
    fn run() {
        for c in [CLIENT, SENSOR, HUB] {
            let _ = docker(&["rm", "-f", c]);
        }
        for n in [FRONT, BACK] {
            let _ = docker(&["network", "rm", n]);
        }
    }
}

impl Drop for Cleanup {
    fn drop(&mut self) {
        Self::run();
        let _ = docker(&["image", "rm", IMAGE]);
    }
}

fn skip(why: &str) {
    eprintln!("rsh-edge docker test skipped: {why}");
}

fn build_binary() -> Result<PathBuf, String> {
    if let Ok(p) = std::env::var("RSH_EDGE_LINUX_BIN") {
        return Ok(PathBuf::from(p));
    }
    let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/docker/build.sh");
    let out = Command::new(&script)
        .output()
        .map_err(|e| format!("{}: {e}", script.display()))?;
    if !out.status.success() {
        return Err(format!(
            "cross build failed: {}",
            String::from_utf8_lossy(&out.stderr)
                .lines()
                .rev()
                .take(10)
                .collect::<Vec<_>>()
                .join(" | ")
        ));
    }
    let path = String::from_utf8_lossy(&out.stdout)
        .lines()
        .last()
        .unwrap_or_default()
        .to_owned();
    Ok(PathBuf::from(path))
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len() / 2)
        .filter_map(|i| u8::from_str_radix(s.get(2 * i..2 * i + 2)?, 16).ok())
        .collect()
}

fn swap(p: &[u8]) -> Vec<u8> {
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

/// Equal, or equal followed only by Ethernet padding (zeros) on a minimum-size frame.
fn same_frame(got: &[u8], want: &[u8]) -> bool {
    got == want
        || (want.len() < 46
            && got.len() == 46
            && got.starts_with(want)
            && got[want.len()..].iter().all(|b| *b == 0))
}

fn sensor_config(hub_pub: &str) -> String {
    let socket_filter = std::env::var_os("RSH_EDGE_DOCKER_SOCKET_FILTER").is_some();
    format!(
        r#"sensor_id: edge-docker
private_key_file: /cfg/sensor.key
decoys: ["{DECOY4}/32", "{DECOY6}/128"]
farm_nodes:
  - name: farm-docker
    endpoint: "{HUB_IP}:51820"
    public_key: "{hub_pub}"
capture:
  interface: "{{iface}}"
  socket_filter: {socket_filter}
claim:
  addresses: ["{DECOY4}", "{DECOY6}"]
  probe_count: 1
  probe_interval_ms: 100
  probe_wait_ms: 300
"#
    )
}

/// What a frame the sensor host put on the front network is.
#[derive(Debug, PartialEq, Eq)]
enum Emitted {
    ExpectedReply,
    ClaimArp,
    ClaimNd,
    /// The host's own housekeeping, unrelated to decoys and attackers (gratuitous ARP for its
    /// own address, IPv6 router/neighbour solicitations for itself, MLD reports).
    Background,
    /// Anything that involves a decoy or an attacker address and is not one of the above:
    /// the sensor's kernel reacted to decoy traffic.
    Unexpected,
}

fn v6_at(b: &[u8], at: usize) -> Option<Ipv6Addr> {
    let a: [u8; 16] = b.get(at..at + 16)?.try_into().ok()?;
    Some(Ipv6Addr::from(a))
}

fn v4_at(b: &[u8], at: usize) -> Option<Ipv4Addr> {
    let a: [u8; 4] = b.get(at..at + 4)?.try_into().ok()?;
    Some(Ipv4Addr::from(a))
}

fn classify_emitted(proto: u16, b: &[u8], replies: &[Vec<u8>]) -> Emitted {
    if replies.iter().any(|r| same_frame(b, r)) {
        return Emitted::ExpectedReply;
    }
    let watched4 = |a: Option<Ipv4Addr>| a == Some(DECOY4) || a == Some(SRC4);
    let watched6 = |a: Option<Ipv6Addr>| a == Some(DECOY6) || a == Some(SRC6);
    match proto {
        0x0806 => {
            let (spa, tpa) = (v4_at(b, 14), v4_at(b, 24));
            if spa == Some(DECOY4) || (spa == Some(Ipv4Addr::UNSPECIFIED) && tpa == Some(DECOY4)) {
                Emitted::ClaimArp
            } else if watched4(spa) || watched4(tpa) {
                Emitted::Unexpected
            } else {
                Emitted::Background
            }
        }
        0x0800 if watched4(v4_at(b, 12)) || watched4(v4_at(b, 16)) => Emitted::Unexpected,
        0x0800 => Emitted::Background,
        0x86dd => {
            let nd = b.get(6) == Some(&58) && matches!(b.get(40), Some(135 | 136));
            let target = if nd { v6_at(b, 48) } else { None };
            if nd && target == Some(DECOY6) {
                Emitted::ClaimNd
            } else if watched6(target) || watched6(v6_at(b, 8)) || watched6(v6_at(b, 24)) {
                Emitted::Unexpected
            } else {
                Emitted::Background
            }
        }
        _ => Emitted::Unexpected,
    }
}

#[test]
fn docker_client_sensor_hub() {
    if std::env::var("RSH_EDGE_DOCKER").ok().as_deref() != Some("1") {
        return skip("set RSH_EDGE_DOCKER=1 to run");
    }
    if docker(&["info", "--format", "{{.ServerVersion}}"]).is_err() {
        return skip("Docker is not available");
    }
    let other_base = std::env::var("RSH_EDGE_DOCKER_BASE").ok();
    let base = other_base.as_deref().unwrap_or(BASE);
    if docker(&["image", "inspect", base]).is_err() {
        return skip("base image not present locally (tests never pull)");
    }
    let bin = match build_binary() {
        Ok(b) => b,
        Err(e) => return skip(&e),
    };
    Cleanup::run();
    let _guard = Cleanup;
    let tmp = tempfile::tempdir().expect("tempdir");

    // Image: the binary on the pinned base.
    let ctx = tmp.path().join("ctx");
    std::fs::create_dir(&ctx).expect("ctx");
    std::fs::copy(&bin, ctx.join("rsh-edge")).expect("copy binary");
    std::fs::copy(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/docker/Dockerfile"),
        ctx.join("Dockerfile"),
    )
    .expect("copy Dockerfile");
    let context = ctx.to_str().expect("utf8");
    let build_arg = other_base.as_ref().map(|b| format!("BASE={b}"));
    let mut build = vec!["build", "-q", "-t", IMAGE];
    if let Some(a) = &build_arg {
        build.extend(["--build-arg", a]);
    }
    build.push(context);
    docker(&build).expect("image");

    // Keys and configuration.
    let env = rsh_base::SystemEnv::new();
    let sensor_key = PrivateKey::generate(&env);
    let hub_key = PrivateKey::generate(&env);
    let sdir = tmp.path().join("sensor");
    let hdir = tmp.path().join("hub");
    std::fs::create_dir(&sdir).expect("dir");
    std::fs::create_dir(&hdir).expect("dir");
    write_private_key(&sdir.join("sensor.key"), &sensor_key).expect("key");
    write_private_key(&hdir.join("hub.key"), &hub_key).expect("key");
    std::fs::write(
        sdir.join("sensor.yaml"),
        sensor_config(&hub_key.public_key().to_string()),
    )
    .expect("config");

    // The attacker-facing segment is a macvlan network (bridge mode on a dummy parent):
    // Docker's Linux bridges run br_netfilter, which drops IPv4 packets with a bad header
    // checksum or a length field larger than the frame and trims trailing bytes, so the
    // malformed fixtures would never reach the sensor intact. The tunnel side is a bridge.
    for (driver, net, subnet) in [
        ("macvlan", FRONT, "172.31.231.0/24"),
        ("bridge", BACK, "172.31.232.0/24"),
    ] {
        docker(&[
            "network",
            "create",
            "-d",
            driver,
            "--internal",
            "--subnet",
            subnet,
            net,
        ])
        .expect("network");
    }
    let sensor_pub = sensor_key.public_key().to_string();
    docker(&[
        "create",
        "--ulimit",
        "core=1:1",
        "--name",
        HUB,
        "--network",
        BACK,
        "--ip",
        HUB_IP,
        "--user",
        "0",
        "--cap-drop",
        "ALL",
        "--memory",
        "64m",
        IMAGE,
        "test",
        "hub-echo",
        "--listen",
        "0.0.0.0:51820",
        "--key",
        "/keys/hub.key",
        "--sensor-id",
        "edge-docker",
        "--sensor-key",
        &sensor_pub,
    ])
    .expect("hub container");
    let hub_key_file = std::fs::read(hdir.join("hub.key")).expect("key");
    docker_cp_tar(
        HUB,
        &root_tar(&[
            ("keys/", 0o700, None),
            ("keys/hub.key", 0o600, Some(&hub_key_file)),
        ]),
    );
    docker(&[
        "create",
        "--ulimit",
        "core=1:1",
        "--name",
        SENSOR,
        "--network",
        FRONT,
        "--ip",
        SENSOR_FRONT_IP,
        "--user",
        "0",
        "--cap-drop",
        "ALL",
        "--cap-add",
        "NET_RAW",
        "--cap-add",
        "NET_ADMIN",
        "--cap-add",
        "SETUID",
        "--cap-add",
        "SETGID",
        "--cap-add",
        "SETPCAP",
        // The supervisor (root) signals the sensor after it switched to uid 65532.
        "--cap-add",
        "KILL",
        "--memory",
        "64m",
        "--stop-timeout",
        "20",
        // Docker enables forwarding in container namespaces; the sensor refuses to run so.
        "--sysctl",
        "net.ipv4.ip_forward=0",
        "--sysctl",
        "net.ipv6.conf.all.forwarding=0",
        IMAGE,
        "test",
        "supervise",
        "--config-template",
        "/cfg/sensor.yaml",
        "--config-out",
        "/tmp/sensor.yaml",
        "--front-ip",
        SENSOR_FRONT_IP,
    ])
    .expect("sensor container");
    docker(&["network", "connect", "--ip", SENSOR_BACK_IP, BACK, SENSOR]).expect("connect back");
    let sensor_key_file = std::fs::read(sdir.join("sensor.key")).expect("key");
    let sensor_yaml = std::fs::read(sdir.join("sensor.yaml")).expect("config");
    docker_cp_tar(
        SENSOR,
        &root_tar(&[
            ("cfg/", 0o755, None),
            ("cfg/sensor.key", 0o600, Some(&sensor_key_file)),
            ("cfg/sensor.yaml", 0o644, Some(&sensor_yaml)),
        ]),
    );
    docker(&[
        "create",
        "--ulimit",
        "core=1:1",
        "--name",
        CLIENT,
        "--network",
        FRONT,
        "--ip",
        CLIENT_IP,
        "--user",
        "0",
        "--cap-drop",
        "ALL",
        "--cap-add",
        "NET_RAW",
        "--memory",
        "64m",
        // Docker enables forwarding in containers: the client's own kernel would then route
        // the replies addressed to the spoofed source (TTL decremented in the shared buffer
        // before the tap reads it, ICMP redirects). With forwarding off it drops them silently.
        "--sysctl",
        "net.ipv4.ip_forward=0",
        "--sysctl",
        "net.ipv6.conf.all.forwarding=0",
        IMAGE,
        "test",
        "client",
        "--iface-ip",
        CLIENT_IP,
        "--src4",
        &SRC4.to_string(),
        "--decoy4",
        &DECOY4.to_string(),
        "--src6",
        &SRC6.to_string(),
        "--decoy6",
        &DECOY6.to_string(),
        "--listen-ms",
        "2000",
    ])
    .expect("client container");

    docker(&["start", HUB]).expect("start hub");
    docker(&["start", SENSOR]).expect("start sensor");
    let t0 = Instant::now();
    loop {
        let l = logs(SENSOR);
        if l.contains("path_report") && l.contains("address_claimed") {
            break;
        }
        if t0.elapsed() > Duration::from_secs(30) {
            panic!("sensor never came up:\n{l}\nhub:\n{}", logs(HUB));
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    let client_out = docker(&["start", "-a", CLIENT])
        .unwrap_or_else(|e| panic!("client: {e}\nsensor:\n{}", logs(SENSOR)));
    // Let the last replies drain, then stop the sensor cleanly (SIGTERM to the supervisor).
    std::thread::sleep(Duration::from_millis(500));
    docker(&["stop", "-t", "20", SENSOR]).expect("stop sensor");
    docker(&["stop", "-t", "5", HUB]).expect("stop hub");
    let sensor_logs = logs(SENSOR);
    let hub_logs = logs(HUB);
    // Optional artefacts for diagnosis.
    if let Ok(dir) = std::env::var("RSH_EDGE_DOCKER_ARTIFACTS") {
        let dir = PathBuf::from(dir);
        let _ = std::fs::create_dir_all(&dir);
        let _ = std::fs::write(dir.join("client.json"), &client_out);
        let _ = std::fs::write(dir.join("sensor.log"), &sensor_logs);
        let _ = std::fs::write(dir.join("hub.log"), &hub_logs);
    }

    let client: serde_json::Value =
        serde_json::from_str(client_out.lines().last().unwrap_or_default())
            .unwrap_or_else(|e| panic!("client report: {e}\n{client_out}"));
    let report: serde_json::Value = sensor_logs
        .lines()
        .find_map(|l| l.strip_prefix("RSH-EDGE-REPORT "))
        .and_then(|l| serde_json::from_str(l).ok())
        .unwrap_or_else(|| panic!("no supervisor report:\n{sensor_logs}"));

    let sent: Vec<(String, u64, Vec<u8>)> = client["sent"]
        .as_array()
        .expect("sent")
        .iter()
        .map(|s| {
            (
                s["name"].as_str().unwrap_or_default().to_owned(),
                s["t_us"].as_u64().unwrap_or(0),
                unhex(s["hex"].as_str().unwrap_or_default()),
            )
        })
        .collect();
    let sensor_mac = client["sensor_mac"].as_str().expect("mac").to_owned();
    assert_eq!(
        client["sensor_mac6"].as_str(),
        Some(sensor_mac.as_str()),
        "one interface answers both decoys"
    );
    let frames: Vec<(u64, u16, String, Vec<u8>)> = client["frames"]
        .as_array()
        .expect("frames")
        .iter()
        .map(|f| {
            (
                f["t_us"].as_u64().unwrap_or(0),
                u16::try_from(f["proto"].as_u64().unwrap_or(0)).unwrap_or(0),
                f["src_mac"].as_str().unwrap_or_default().to_owned(),
                unhex(f["hex"].as_str().unwrap_or_default()),
            )
        })
        .collect();

    // 1. Capture direction: the hub received every crafted packet byte for byte.
    let delivered: Vec<Vec<u8>> = hub_logs
        .lines()
        .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
        .filter_map(|v| v["delivered"].as_str().map(unhex))
        .collect();
    let mut problems = Vec::new();
    for (name, _, p) in &sent {
        if !delivered.contains(p) {
            problems.push(format!("hub did not receive {name} unchanged"));
        }
    }
    assert!(
        problems.is_empty(),
        "{problems:#?}\nhub:\n{hub_logs}\nsensor:\n{sensor_logs}"
    );
    let syn = &delivered[delivered
        .iter()
        .position(|d| d.len() > 20 && d[9] == 6 && d[4..6] == [0xbe, 0xef])
        .expect("syn")];
    assert_eq!(syn[8], 49, "TTL preserved");

    // 2. Injection direction: every echoed reply reached the client byte for byte.
    let replies: Vec<Vec<u8>> = sent.iter().map(|(_, _, p)| swap(p)).collect();
    let mut rtts = Vec::new();
    for ((name, t_sent, _), want) in sent.iter().zip(&replies) {
        match frames
            .iter()
            .find(|(_, _, mac, b)| *mac == sensor_mac && same_frame(b, want))
        {
            Some((t, ..)) => rtts.push((name.clone(), t.saturating_sub(*t_sent))),
            None => problems.push(format!(
                "client did not receive the reply to {name} unchanged"
            )),
        }
    }
    let seen: Vec<String> = frames
        .iter()
        .map(|(t, proto, mac, b)| format!("{t} {proto:#06x} {mac} {}", hex(&b[..b.len().min(28)])))
        .collect();
    assert!(
        problems.is_empty(),
        "{problems:#?}\nclient frames:\n{}\nsensor:\n{sensor_logs}",
        seen.join("\n")
    );
    if std::env::var_os("RSH_EDGE_DOCKER_NO_TIMING").is_none() {
        let max_rtt = rtts.iter().map(|r| r.1).max().unwrap_or(0);
        eprintln!("client→sensor→hub→sensor→client round trips (µs): {rtts:?}");
        assert!(max_rtt < 1_000_000, "round trip above 1 s: {rtts:?}");
    }

    // 3. Kernel silence, seen from the client: from the sensor's MAC only claim answers and
    //    the farm's replies.
    for (_, proto, mac, b) in &frames {
        if *mac != sensor_mac {
            continue;
        }
        match classify_emitted(*proto, b, &replies) {
            Emitted::ExpectedReply | Emitted::ClaimArp | Emitted::ClaimNd | Emitted::Background => {
            }
            Emitted::Unexpected => problems.push(format!(
                "client saw from the sensor: proto {proto:#06x} {}",
                hex(b)
            )),
        }
    }
    // ...and from the sensor host itself: every frame its kernel emitted on the front
    //    interface. Injected replies and claim answers leave through PACKET_QDISC_BYPASS and
    //    are invisible to local taps, so anything decoy-related here came from the kernel.
    let outgoing = report["outgoing"].as_array().expect("outgoing");
    let mut background = 0;
    for f in outgoing {
        let proto = u16::try_from(f["proto"].as_u64().unwrap_or(0)).unwrap_or(0);
        let b = unhex(f["hex"].as_str().unwrap_or_default());
        match classify_emitted(proto, &b, &replies) {
            Emitted::Unexpected => problems.push(format!(
                "sensor host emitted: proto {proto:#06x} {}",
                hex(&b)
            )),
            Emitted::Background => background += 1,
            _ => {}
        }
    }
    assert!(problems.is_empty(), "{problems:#?}");
    eprintln!(
        "sensor host kernel: {} frames on the capture interface, all unrelated housekeeping ({background})",
        outgoing.len()
    );

    // 4. Credentials while running.
    let st: HashMap<String, String> =
        serde_json::from_value(report["proc_status"].clone()).expect("proc status");
    let first = |k: &str| {
        st.get(k)
            .and_then(|v| v.split_whitespace().next().map(str::to_owned))
            .unwrap_or_default()
    };
    assert_eq!(
        st.get("Uid")
            .map(|u| u.split_whitespace().collect::<Vec<_>>()),
        Some(vec!["65532"; 4]),
        "{st:?}"
    );
    assert_eq!(first("CapEff"), "0000000000000000", "{st:?}");
    assert_eq!(
        first("CapPrm"),
        "0000000000001000",
        "only CAP_NET_ADMIN permitted: {st:?}"
    );
    assert_eq!(
        first("CapBnd"),
        "0000000000001000",
        "bounding set reduced: {st:?}"
    );
    assert_eq!(first("CapAmb"), "0000000000000000", "{st:?}");
    assert_eq!(first("NoNewPrivs"), "1", "{st:?}");

    // 5. nftables: present while running, gone after the clean stop; clean exit.
    let has_table = |v: &serde_json::Value| {
        v.as_array().is_some_and(|t| {
            t.iter()
                .any(|e| e[0].as_u64() == Some(5) && e[1].as_str() == Some("rsh_edge"))
        })
    };
    assert!(
        has_table(&report["tables_running"]),
        "table missing while running: {report}"
    );
    assert!(
        !has_table(&report["tables_after"]),
        "table left after stop: {report}"
    );
    // Tables that belong to Docker (embedded DNS) were there before and stay; nothing new.
    let running = report["tables_running"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    assert!(
        report["tables_after"]
            .as_array()
            .is_some_and(|t| t.iter().all(|e| running.contains(e))),
        "a table appeared and stayed: {report}"
    );
    assert_eq!(report["exit_code"].as_i64(), Some(0), "{report}");
    assert!(
        report["errors"].as_array().is_some_and(|e| e.is_empty()),
        "{report}"
    );
    assert!(
        sensor_logs.contains("sensor_stopped") && sensor_logs.contains(r#"\"clean\":true"#),
        "{sensor_logs}"
    );
}

/// A ustar archive whose entries belong to root (`docker cp -` keeps the archive's owners,
/// so the containers, which run without CAP_DAC_OVERRIDE, can read their 0600 key files).
fn root_tar(entries: &[(&str, u32, Option<&[u8]>)]) -> Vec<u8> {
    fn octal(field: &mut [u8], v: u64) {
        let s = format!("{v:0w$o}", w = field.len() - 1);
        field[..s.len()].copy_from_slice(s.as_bytes());
    }
    let mut out = Vec::new();
    for (name, mode, data) in entries {
        let mut h = [0u8; 512];
        h[..name.len()].copy_from_slice(name.as_bytes());
        octal(&mut h[100..108], u64::from(*mode));
        octal(&mut h[108..116], 0);
        octal(&mut h[116..124], 0);
        octal(&mut h[124..136], data.map_or(0, |d| d.len() as u64));
        octal(&mut h[136..148], 0);
        h[156] = if data.is_some() { b'0' } else { b'5' };
        h[257..263].copy_from_slice(b"ustar\0");
        h[263..265].copy_from_slice(b"00");
        h[148..156].copy_from_slice(b"        ");
        let sum: u32 = h.iter().map(|b| u32::from(*b)).sum();
        let c = format!("{sum:06o}\0 ");
        h[148..156].copy_from_slice(c.as_bytes());
        out.extend_from_slice(&h);
        if let Some(d) = data {
            out.extend_from_slice(d);
            out.resize(out.len().div_ceil(512) * 512, 0);
        }
    }
    out.resize(out.len() + 1024, 0);
    out
}

fn docker_cp_tar(container: &str, tar: &[u8]) {
    use std::io::Write;
    let mut child = Command::new("docker")
        .args(["cp", "-", &format!("{container}:/")])
        .stdin(std::process::Stdio::piped())
        .spawn()
        .expect("docker cp");
    child
        .stdin
        .take()
        .expect("stdin")
        .write_all(tar)
        .expect("tar");
    assert!(
        child.wait().expect("docker cp").success(),
        "docker cp into {container}"
    );
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}
