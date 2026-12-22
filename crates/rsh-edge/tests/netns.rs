//! The capture filter and the sensor runtime on a real kernel: packet sockets and nftables on a
//! veth pair. This needs `CAP_NET_ADMIN`, so these tests run only inside a container with its
//! own network namespace (`tests/netns.sh`, which sets `RSH_EDGE_NETNS=1`). **Never run them on
//! a host's network namespace.**

#![cfg(target_os = "linux")]

use std::net::Ipv6Addr;
use std::os::fd::OwnedFd;
use std::process::Command;
use std::time::{Duration, Instant};

use ipnet::IpNet;
use rsh_edge::bpf::{Insn, capture_filter, guard_filter};
use rsh_edge::linux::sys;

const HOST_MAC: [u8; 6] = [0x02, 0, 0, 0, 0, 0x02];
const PEER_MAC: [u8; 6] = [0x02, 0, 0, 0, 0, 0x01];

fn enabled() -> bool {
    if std::env::var_os("RSH_EDGE_NETNS").is_some() {
        return true;
    }
    eprintln!("skipping: run tests/netns.sh (needs a container with its own network namespace)");
    false
}

fn ip(args: &str) {
    let status = Command::new("ip")
        .args(args.split_whitespace())
        .status()
        .expect("ip");
    assert!(status.success(), "ip {args}");
}

fn index(interface: &str) -> i32 {
    std::fs::read_to_string(format!("/sys/class/net/{interface}/ifindex"))
        .unwrap()
        .trim()
        .parse()
        .unwrap()
}

/// A veth pair: `<name>a` sends, `<name>b` is captured.
struct Pair {
    sender: OwnedFd,
    from: i32,
    captured: String,
}

impl Pair {
    fn new(name: &str) -> Self {
        let (a, b) = (format!("{name}a"), format!("{name}b"));
        ip(&format!("link add {a} type veth peer name {b}"));
        let mac = |m: [u8; 6]| m.map(|o| format!("{o:02x}")).join(":");
        ip(&format!(
            "link set {a} address {} arp off up",
            mac(PEER_MAC)
        ));
        ip(&format!(
            "link set {b} address {} arp off up",
            mac(HOST_MAC)
        ));
        Pair {
            sender: sys::packet_socket(0).unwrap(),
            from: index(&a),
            captured: b,
        }
    }

    /// A capture socket on `interface`, set up as the sensor sets up its own.
    fn capture(interface: &str, filter: Option<&[Insn]>) -> OwnedFd {
        let fd = sys::packet_socket(0).unwrap();
        if let Some(f) = filter {
            sys::attach_filter(&fd, f).expect("the kernel accepts the program");
        }
        sys::bind_packet(&fd, index(interface), sys::ETH_P_ALL).unwrap();
        fd
    }

    fn send(&self, ethertype: u16, to: [u8; 6], data: &[u8]) {
        let n = sys::send_packet(&self.sender, self.from, ethertype, to, data).unwrap();
        assert_eq!(n, data.len());
    }
}

/// Everything that arrives on `fd` within a short while.
fn drain(fd: &OwnedFd) -> Vec<(u16, Vec<u8>)> {
    let end = Instant::now() + Duration::from_millis(200);
    let mut out = Vec::new();
    let mut buf = [0u8; 2048];
    loop {
        match sys::recv_packet(fd, &mut buf) {
            Ok(meta) => out.push((meta.protocol, buf[..meta.len].to_vec())),
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                if Instant::now() > end {
                    return out;
                }
                std::thread::sleep(Duration::from_millis(5));
            }
            Err(e) => panic!("recv: {e}"),
        }
    }
}

fn v4(dst: [u8; 4], mark: u8) -> Vec<u8> {
    let mut p = vec![0u8; 28];
    p[0] = 0x45;
    p[3] = 28;
    p[8] = 64;
    p[9] = 253;
    p[12..16].copy_from_slice(&[203, 0, 113, 9]);
    p[16..20].copy_from_slice(&dst);
    p[27] = mark;
    p
}

fn v6(dst: &str, next: u8, payload: &[u8]) -> Vec<u8> {
    let mut p = vec![0u8; 40];
    p[0] = 0x60;
    p[5] = u8::try_from(payload.len()).unwrap();
    p[6] = next;
    p[7] = 64;
    p[8..24].copy_from_slice(&"2001:db8:ffff::9".parse::<Ipv6Addr>().unwrap().octets());
    p[24..40].copy_from_slice(&dst.parse::<Ipv6Addr>().unwrap().octets());
    p.extend_from_slice(payload);
    p
}

/// `packet` behind a VLAN tag, as the payload of a frame of EtherType 0x8100 or 0x88a8.
fn tagged(tci: u16, inner: u16, packet: &[u8]) -> Vec<u8> {
    let mut p = tci.to_be_bytes().to_vec();
    p.extend_from_slice(&inner.to_be_bytes());
    p.extend_from_slice(packet);
    p
}

fn decoys() -> Vec<IpNet> {
    ["198.51.100.20/32", "192.0.2.64/26", "2001:db8::20/128"]
        .iter()
        .map(|n| n.parse().unwrap())
        .collect()
}

#[test]
fn the_decoy_filter_passes_exactly_what_it_should() {
    if !enabled() {
        return;
    }
    let pair = Pair::new("f");
    let filter = capture_filter(&decoys()).unwrap();
    let cap = Pair::capture(&pair.captured, Some(&filter));
    drain(&cap);

    let wanted: Vec<(u16, Vec<u8>)> = vec![
        (sys::ETH_P_IP, v4([198, 51, 100, 20], 1)),
        (sys::ETH_P_IP, v4([192, 0, 2, 100], 2)),
        (sys::ETH_P_IPV6, v6("2001:db8::20", 253, &[3; 8])),
        (
            sys::ETH_P_IPV6,
            v6("ff02::1:ff00:20", 58, &[135, 0, 0, 0, 4, 0, 0, 0]),
        ),
        (sys::ETH_P_IPV6, v6("2001:db8::20", 58, &[])),
        (sys::ETH_P_ARP, vec![5; 28]),
    ];
    let unwanted: Vec<(u16, Vec<u8>)> = vec![
        (sys::ETH_P_IP, v4([198, 51, 100, 21], 6)),
        (sys::ETH_P_IP, v4([192, 0, 2, 128], 7)),
        (sys::ETH_P_IPV6, v6("2001:db8::21", 253, &[8; 8])),
        (
            sys::ETH_P_IPV6,
            v6("2001:db8::21", 58, &[128, 0, 0, 0, 9, 0, 0, 0]),
        ),
        (0x88cc, v4([198, 51, 100, 20], 10)),
    ];
    for (ethertype, data) in wanted.iter().chain(&unwanted) {
        pair.send(*ethertype, HOST_MAC, data);
    }
    // Addressed to a decoy, but the frame is for another host.
    pair.send(
        sys::ETH_P_IP,
        [0x02, 0, 0, 0, 0, 0x99],
        &v4([198, 51, 100, 20], 11),
    );
    // Sent by this host itself on the captured interface.
    let tx = sys::packet_socket(0).unwrap();
    sys::send_packet(
        &tx,
        index(&pair.captured),
        sys::ETH_P_IP,
        PEER_MAC,
        &v4([198, 51, 100, 20], 12),
    )
    .unwrap();

    assert_eq!(drain(&cap), wanted);
}

#[test]
fn tagged_frames_look_untagged_to_an_unfiltered_socket_and_the_guard_drops_them() {
    if !enabled() {
        return;
    }
    let pair = Pair::new("v");
    let decoy = v4([198, 51, 100, 20], 1);
    let bare = Pair::capture(&pair.captured, None);
    let guarded = Pair::capture(&pair.captured, Some(&guard_filter()));
    let filtered = Pair::capture(&pair.captured, Some(&capture_filter(&decoys()).unwrap()));
    for s in [&bare, &guarded, &filtered] {
        drain(s);
    }

    pair.send(0x8100, HOST_MAC, &tagged(100, sys::ETH_P_IP, &decoy));
    // Why the guard exists: the kernel has removed the tag.
    assert_eq!(drain(&bare), vec![(sys::ETH_P_IP, decoy.clone())]);
    assert_eq!(drain(&guarded), vec![]);
    assert_eq!(drain(&filtered), vec![]);

    for (ethertype, frame) in [
        (0x88a8, tagged(100, sys::ETH_P_IP, &decoy)),
        (0x8100, tagged(0x2064, sys::ETH_P_IP, &decoy)),
        (0x88a8, tagged(7, 0x8100, &tagged(8, sys::ETH_P_IP, &decoy))),
        (0x8100, tagged(100, sys::ETH_P_ARP, &[5; 28])),
    ] {
        pair.send(ethertype, HOST_MAC, &frame);
        assert_eq!(drain(&guarded), vec![], "{ethertype:#x}");
        assert_eq!(drain(&filtered), vec![], "{ethertype:#x}");
    }

    // A priority tag (identifier 0) is the interface's own traffic.
    pair.send(0x8100, HOST_MAC, &tagged(0xa000, sys::ETH_P_IP, &decoy));
    assert_eq!(drain(&guarded), vec![(sys::ETH_P_IP, decoy.clone())]);
    assert_eq!(drain(&filtered), vec![(sys::ETH_P_IP, decoy.clone())]);
}

#[test]
fn a_vlan_interface_captures_its_own_frames() {
    if !enabled() {
        return;
    }
    let pair = Pair::new("s");
    let vlan = format!("{}.100", pair.captured);
    ip(&format!(
        "link add link {} name {vlan} type vlan id 100",
        pair.captured
    ));
    ip(&format!("link set {vlan} arp off up"));
    let cap = Pair::capture(&vlan, Some(&capture_filter(&decoys()).unwrap()));
    drain(&cap);
    let decoy = v4([198, 51, 100, 20], 1);
    pair.send(0x8100, HOST_MAC, &tagged(100, sys::ETH_P_IP, &decoy));
    pair.send(0x8100, HOST_MAC, &tagged(101, sys::ETH_P_IP, &decoy));
    assert_eq!(drain(&cap), vec![(sys::ETH_P_IP, decoy)]);
}

/// The whole runtime, as the binary runs it: capture, nftables, the control pull over TLS with
/// the node credential, and a restart from the stored document. A hub and a control server run
/// in this process; decoy packets are sent on the other end of the veth pair.
mod runtime {
    use std::io::Write as _;
    use std::net::SocketAddr;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};

    use ed25519_dalek::SigningKey;
    use rsh_edge::SensorConfig;
    use rsh_edge::control::{DESIRED_STATE_KIND, sign_document};
    use rsh_edge::event::{NullObserver, SensorProblem};
    use rsh_edge::hub::{self, Hub, HubConfig, HubHandle, HubReceiver, SensorEntry};
    use rsh_edge::keys::PrivateKey;
    use rsh_edge::kill::KILL_SWITCH_KIND;
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    use tokio::net::{TcpListener, UdpSocket};
    use tokio_rustls::TlsAcceptor;
    use tokio_rustls::rustls;

    use super::*;

    const INTERVAL: u64 = 10;

    /// What the control plane says about kill switches, and whether it still knows the sensor.
    #[derive(Default)]
    struct Kill {
        generation: u64,
        engaged: Vec<serde_json::Value>,
        retired: bool,
        /// Kill-list pulls are answered 503.
        down: bool,
        /// Kill-list pulls are answered with 8 KiB that are no list.
        oversize: bool,
        /// Nothing is answered.
        hang: bool,
    }

    struct ControlPlane {
        document: Arc<Mutex<Vec<u8>>>,
        kill: Arc<Mutex<Kill>>,
        requests: Arc<Mutex<Vec<String>>>,
        url: String,
        ca_pem: String,
    }

    async fn control_plane(document: Vec<u8>) -> ControlPlane {
        let cert = rcgen::generate_simple_self_signed(vec!["127.0.0.1".to_owned()]).unwrap();
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let tls = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![cert.cert.der().clone()],
                rustls::pki_types::PrivateKeyDer::Pkcs8(cert.signing_key.serialize_der().into()),
            )
            .unwrap();
        let acceptor = TlsAcceptor::from(Arc::new(tls));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!(
            "https://{}/api/v1/nodes/desired-state",
            listener.local_addr().unwrap()
        );
        let document = Arc::new(Mutex::new(document));
        let requests = Arc::new(Mutex::new(Vec::new()));
        let kill = Arc::new(Mutex::new(Kill {
            generation: 1,
            ..Kill::default()
        }));
        let (served, seen, switches) = (document.clone(), requests.clone(), kill.clone());
        tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                let Ok(mut s) = acceptor.accept(tcp).await else {
                    continue;
                };
                let mut request = Vec::new();
                let mut buf = [0u8; 1024];
                while !request.windows(4).any(|w| w == b"\r\n\r\n") {
                    match s.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => request.extend_from_slice(&buf[..n]),
                    }
                }
                let request = String::from_utf8_lossy(&request).into_owned();
                let kill_list = request.starts_with("GET /api/v1/nodes/kill-switches ");
                seen.lock().unwrap().push(request);
                if switches.lock().unwrap().hang {
                    tokio::spawn(async move {
                        tokio::time::sleep(Duration::from_secs(120)).await;
                        drop(s);
                    });
                    continue;
                }
                let (mut status, mut body) = ("200 OK", served.lock().unwrap().clone());
                {
                    let switches = switches.lock().unwrap();
                    if switches.retired {
                        (status, body) = ("403 Forbidden", Vec::new());
                    } else if kill_list && switches.down {
                        (status, body) = ("503 Service Unavailable", Vec::new());
                    } else if kill_list && switches.oversize {
                        body = vec![b' '; 8192];
                    } else if kill_list {
                        body = signed_kill_list(switches.generation, &switches.engaged);
                    }
                }
                let head = format!(
                    "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = s.write_all(head.as_bytes()).await;
                let _ = s.write_all(&body).await;
                let _ = s.shutdown().await;
            }
        });
        ControlPlane {
            document,
            kill,
            requests,
            url,
            ca_pem: cert.cert.pem(),
        }
    }

    /// The seed of the signing key the sensor trusts.
    const SIGNER: [u8; 32] = [7; 32];

    fn document(key: &PrivateKey, generation: u64, lifecycles: [&str; 2], state: &str) -> Vec<u8> {
        signed_by(SIGNER, key, generation, lifecycles, state)
    }

    fn issued_now() -> String {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        time::OffsetDateTime::from_unix_timestamp(now as i64)
            .unwrap()
            .format(&time::format_description::well_known::Rfc3339)
            .unwrap()
    }

    fn signed_kill_list(generation: u64, engaged: &[serde_json::Value]) -> Vec<u8> {
        let payload = serde_json::json!({
            "generation": generation,
            "issued_at": issued_now(),
            "engaged": engaged,
        });
        sign_document(
            KILL_SWITCH_KIND,
            payload.to_string(),
            &SigningKey::from_bytes(&SIGNER),
            "k",
        )
    }

    fn signed_by(
        signer: [u8; 32],
        key: &PrivateKey,
        generation: u64,
        lifecycles: [&str; 2],
        state: &str,
    ) -> Vec<u8> {
        signed_named(
            signer,
            key,
            generation,
            ["dcy_20", "dcy_66"],
            lifecycles,
            state,
        )
    }

    /// The document with the decoys on .20 and .66 under the ids given.
    fn signed_named(
        signer: [u8; 32],
        key: &PrivateKey,
        generation: u64,
        ids: [&str; 2],
        lifecycles: [&str; 2],
        state: &str,
    ) -> Vec<u8> {
        let addresses = ["198.51.100.20", "198.51.100.66"];
        let decoys: Vec<_> = addresses
            .iter()
            .zip(lifecycles)
            .zip(ids)
            .map(|((a, l), id)| {
                serde_json::json!({
                    "id": id, "addresses": [a], "sensor_group": "g", "lifecycle": l,
                })
            })
            .collect();
        let payload = serde_json::json!({
            "generation": generation,
            "issued_at": issued_now(),
            "decoys": decoys,
            "sensors": [{
                "group": "g", "addresses": addresses, "state": state,
                "tunnel_public_key": key.public_key().to_base64(),
            }],
            "farm_nodes": [{"name": "farm", "state": "active"}],
        });
        sign_document(
            DESIRED_STATE_KIND,
            payload.to_string(),
            &SigningKey::from_bytes(&signer),
            "k",
        )
    }

    fn write(path: &Path, text: &str) -> PathBuf {
        let mut f = std::fs::File::create(path).unwrap();
        f.write_all(text.as_bytes()).unwrap();
        path.to_owned()
    }

    fn nft_ruleset() -> String {
        let out = Command::new("nft")
            .args(["list", "ruleset"])
            .output()
            .expect("nft");
        String::from_utf8_lossy(&out.stdout).into_owned()
    }

    /// Runs the sensor on its own thread (its capabilities are dropped there only) until the
    /// process is signalled.
    fn start(cfg: SensorConfig, key: PrivateKey) -> std::thread::JoinHandle<Result<(), String>> {
        std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            rt.block_on(rsh_edge::linux::runtime::run(cfg, key))
                .map_err(|e| e.to_string())
        })
    }

    async fn stop(sensor: std::thread::JoinHandle<Result<(), String>>) {
        let status = Command::new("kill")
            .args(["-TERM", &std::process::id().to_string()])
            .status()
            .unwrap();
        assert!(status.success());
        tokio::task::spawn_blocking(move || sensor.join().unwrap())
            .await
            .unwrap()
            .expect("a clean stop");
    }

    async fn wait_up(hub: &HubHandle) {
        for _ in 0..200 {
            if hub.status().await.unwrap().0.iter().any(|s| s.alive) {
                return;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        panic!("the sensor never connected");
    }

    /// Sends one packet to each decoy address and returns the destinations the hub receives.
    async fn captured(pair: &Pair, packets: &mut HubReceiver, mark: u8) -> Vec<u8> {
        for dst in [20, 66] {
            pair.send(sys::ETH_P_IP, HOST_MAC, &v4([198, 51, 100, dst], mark));
        }
        let mut got = Vec::new();
        while let Ok(Some(p)) =
            tokio::time::timeout(Duration::from_millis(700), packets.recv()).await
        {
            if p.packet.len() == 28 && p.packet[27] == mark {
                got.push(p.packet[19]);
            }
        }
        got.sort_unstable();
        got
    }

    async fn until_captured(pair: &Pair, packets: &mut HubReceiver, mark: u8, want: &[u8]) {
        let end = Instant::now() + Duration::from_secs(INTERVAL + 8);
        loop {
            let got = captured(pair, packets, mark).await;
            if got == want {
                return;
            }
            assert!(Instant::now() < end, "captured {got:?}, wanted {want:?}");
        }
    }

    #[test]
    fn the_sensor_follows_the_control_plane_and_remembers_it() {
        if !enabled() {
            return;
        }
        ip("link set lo up");
        let pair = Pair::new("r");
        let dir = tempfile::tempdir().unwrap();
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let env = Arc::new(rsh_base::SystemEnv::new());
            let sensor_key = PrivateKey::generate(&*env);
            let hub_key = PrivateKey::generate(&*env);
            let hub = Hub::new(
                hub_key.clone(),
                HubConfig {
                    sensors: vec![SensorEntry {
                        id: "edge".to_owned(),
                        public_key: sensor_key.public_key(),
                        preshared_key_file: None,
                    }],
                    ..HubConfig::default()
                },
                env.clone(),
                Arc::new(NullObserver),
            )
            .unwrap();
            let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let hub_addr: SocketAddr = socket.local_addr().unwrap();
            let (hub, mut packets, _task) = hub::spawn(hub, socket);

            // The first document already withdraws .66.
            let control =
                control_plane(document(&sensor_key, 1, ["active", "paused"], "active")).await;
            let ca = write(&dir.path().join("ca.pem"), &control.ca_pem);
            let token = write(&dir.path().join("token"), "rshn_test\n");
            let public: String = SigningKey::from_bytes(&SIGNER)
                .verifying_key()
                .to_bytes()
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect();
            let yaml = format!(
                r#"
sensor_id: edge
private_key_file: /dev/null
decoys: ["198.51.100.20/32", "198.51.100.66/32"]
farm_nodes: [{{name: farm, endpoint: "{hub_addr}", public_key: "{}"}}]
capture: {{interface: "{}", socket_filter: true}}
control:
  url: "{}"
  trusted_keys: {{k: "{public}"}}
  token_file: "{}"
  ca_file: "{}"
  state_file: "{}"
  kill_interval_secs: 1
  interval_secs: {INTERVAL}
  timeout_secs: 5
privileges: {{uid: null, gid: null}}
"#,
                hub_key.public_key(),
                pair.captured,
                control.url,
                token.display(),
                ca.display(),
                dir.path().join("state.json").display(),
            );
            let cfg: SensorConfig = serde_yaml_ng::from_str(&yaml).unwrap();

            let sensor = start(cfg.clone(), sensor_key.clone());
            wait_up(&hub).await;
            until_captured(&pair, &mut packets, 1, &[20]).await;
            let requests = control.requests.lock().unwrap().clone();
            assert!(
                requests[0].contains("authorization: Bearer rshn_test\r\n"),
                "{requests:?}"
            );
            // The withdrawn address is still kept from the sensor's own network stack.
            let rules = nft_ruleset();
            assert!(rules.contains("198.51.100.20"), "{rules}");
            assert!(rules.contains("198.51.100.66"), "{rules}");

            assert!(
                requests.iter().any(|r| {
                    r.starts_with("GET /api/v1/nodes/kill-switches HTTP/1.1\r\n")
                        && r.contains("rsh-kill-generation: ")
                        && r.contains("rsh-kill-status: ")
                }),
                "{requests:?}"
            );

            // A forged document changes nothing.
            *control.document.lock().unwrap() =
                signed_by([8; 32], &sensor_key, 2, ["active", "active"], "active");
            let pulls = || {
                let requests = control.requests.lock().unwrap();
                requests
                    .iter()
                    .filter(|r| r.starts_with("GET /api/v1/nodes/desired-state "))
                    .count()
            };
            let served = pulls();
            tokio::time::sleep(Duration::from_secs(INTERVAL + 2)).await;
            assert!(pulls() > served, "no pull took place");
            assert_eq!(captured(&pair, &mut packets, 2).await, vec![20]);
            // The sensor is taken down, then put back with the other decoy only.
            *control.document.lock().unwrap() =
                document(&sensor_key, 3, ["active", "active"], "down");
            until_captured(&pair, &mut packets, 3, &[]).await;
            *control.document.lock().unwrap() =
                document(&sensor_key, 4, ["paused", "active"], "active");
            until_captured(&pair, &mut packets, 4, &[66]).await;

            // A kill switch arrives on its own loop, and its release with it.
            let switch = |scope: &str, target: &str| {
                serde_json::json!({"id": format!("k-{scope}"), "scope": scope, "target": target})
            };
            let set = |generation: u64, engaged: Vec<serde_json::Value>| {
                let mut kill = control.kill.lock().unwrap();
                (kill.generation, kill.engaged) = (generation, engaged);
            };
            set(2, vec![switch("decoy", "dcy_66")]);
            until_captured(&pair, &mut packets, 5, &[]).await;
            set(3, vec![]);
            until_captured(&pair, &mut packets, 6, &[66]).await;
            set(4, vec![switch("sensor_group", "g")]);
            until_captured(&pair, &mut packets, 7, &[]).await;
            set(5, vec![]);
            until_captured(&pair, &mut packets, 8, &[66]).await;
            // Refusals are not documents: whoever answers them, nothing changes.
            let asked = || control.requests.lock().unwrap().len();
            let before = asked();
            control.kill.lock().unwrap().retired = true;
            tokio::time::sleep(Duration::from_secs(INTERVAL + 2)).await;
            assert!(asked() > before + 5, "no pulls were refused");
            assert_eq!(captured(&pair, &mut packets, 9).await, vec![66]);
            control.kill.lock().unwrap().retired = false;
            until_captured(&pair, &mut packets, 10, &[66]).await;
            stop(sensor).await;
            assert!(!nft_ruleset().contains("rsh_edge"), "table left behind");

            // Restarted without a control plane, it keeps the last document rather than
            // going back to its own configuration, which has both decoys.
            let mut offline = cfg.clone();
            offline.control.as_mut().unwrap().url = "https://127.0.0.1:1/".to_owned();
            let sensor = start(offline.clone(), sensor_key.clone());
            until_captured(&pair, &mut packets, 11, &[66]).await;
            assert_eq!(captured(&pair, &mut packets, 12).await, vec![66]);
            stop(sensor).await;

            // And once the last kill list it heard is too old, it goes dark.
            offline.control.as_mut().unwrap().kill_max_age_secs = 20;
            let sensor = start(offline, sensor_key.clone());
            until_captured(&pair, &mut packets, 13, &[66]).await;
            until_captured(&pair, &mut packets, 14, &[]).await;
            assert_eq!(captured(&pair, &mut packets, 15).await, Vec::<u8>::new());
            stop(sensor).await;
        });
    }

    /// The capture socket is readable all the time: the loop must still turn to the runtime.
    #[test]
    fn a_flood_on_a_decoy_delays_neither_the_pulls_nor_a_kill() {
        if !enabled() {
            return;
        }
        ip("link set lo up");
        let pair = Arc::new(Pair::new("q"));
        let dir = tempfile::tempdir().unwrap();
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let env = Arc::new(rsh_base::SystemEnv::new());
            let sensor_key = PrivateKey::generate(&*env);
            let hub_key = PrivateKey::generate(&*env);
            let hub = Hub::new(
                hub_key.clone(),
                HubConfig {
                    sensors: vec![SensorEntry {
                        id: "edge".to_owned(),
                        public_key: sensor_key.public_key(),
                        preshared_key_file: None,
                    }],
                    ..HubConfig::default()
                },
                env.clone(),
                Arc::new(NullObserver),
            )
            .unwrap();
            let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let hub_addr: SocketAddr = socket.local_addr().unwrap();
            let (hub, mut packets, _task) = hub::spawn(hub, socket);

            // The first document already withdraws .66.
            let control =
                control_plane(document(&sensor_key, 1, ["active", "paused"], "active")).await;
            let ca = write(&dir.path().join("ca.pem"), &control.ca_pem);
            let token = write(&dir.path().join("token"), "rshn_test\n");
            let public: String = SigningKey::from_bytes(&SIGNER)
                .verifying_key()
                .to_bytes()
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect();
            let yaml = format!(
                r#"
sensor_id: edge
private_key_file: /dev/null
decoys: ["198.51.100.20/32", "198.51.100.66/32"]
farm_nodes: [{{name: farm, endpoint: "{hub_addr}", public_key: "{}"}}]
capture: {{interface: "{}", socket_filter: true}}
control:
  url: "{}"
  trusted_keys: {{k: "{public}"}}
  token_file: "{}"
  ca_file: "{}"
  state_file: "{}"
  kill_interval_secs: 1
  interval_secs: {INTERVAL}
  timeout_secs: 5
privileges: {{uid: null, gid: null}}
"#,
                hub_key.public_key(),
                pair.captured,
                control.url,
                token.display(),
                ca.display(),
                dir.path().join("state.json").display(),
            );
            let cfg: SensorConfig = serde_yaml_ng::from_str(&yaml).unwrap();

            let sensor = start(cfg.clone(), sensor_key.clone());
            wait_up(&hub).await;
            until_captured(&pair, &mut packets, 1, &[20]).await;
            let polls = || {
                control
                    .requests
                    .lock()
                    .unwrap()
                    .iter()
                    .filter(|r| r.starts_with("GET /api/v1/nodes/kill-switches "))
                    .count()
            };
            let stop_flood = Arc::new(std::sync::atomic::AtomicBool::new(false));
            let flood: Vec<_> = (0..2)
                .map(|_| {
                    let (pair, stop) = (Arc::clone(&pair), Arc::clone(&stop_flood));
                    std::thread::spawn(move || {
                        while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                            for _ in 0..256 {
                                pair.send(sys::ETH_P_IP, HOST_MAC, &v4([198, 51, 100, 20], 99));
                            }
                        }
                    })
                })
                .collect();
            let before = polls();
            // Ten polls' worth of flood; packets keep arriving at the hub in every second of it.
            let mut quiet = 0;
            for _ in 0..10 {
                let end = Instant::now() + Duration::from_secs(1);
                let mut n = 0u64;
                while let Ok(Some(p)) = tokio::time::timeout_at(end.into(), packets.recv()).await {
                    if p.packet.get(27) == Some(&99) {
                        n += 1;
                    }
                }
                if n == 0 {
                    quiet += 1;
                }
            }
            assert!(polls() > before + 3);
            assert_eq!(quiet, 0, "went dark under the flood");
            {
                let mut kill = control.kill.lock().unwrap();
                (kill.generation, kill.engaged) = (
                    9,
                    vec![serde_json::json!({"id": "k", "scope": "sensor_group", "target": "g"})],
                );
            }
            let mut silent = false;
            for _ in 0..8 {
                let end = Instant::now() + Duration::from_secs(1);
                let mut n = 0u64;
                while let Ok(Some(_)) = tokio::time::timeout_at(end.into(), packets.recv()).await {
                    n += 1;
                }
                if n == 0 {
                    silent = true;
                    break;
                }
            }
            stop_flood.store(true, std::sync::atomic::Ordering::Relaxed);
            for f in flood {
                let _ = f.join();
            }
            assert!(silent, "the kill did not arrive under the flood");
            stop(sensor).await;
        });
    }

    /// The control plane, a hub (not yet running) and a sensor configuration that knows them.
    struct Rig {
        control: ControlPlane,
        hub: Option<(Hub, UdpSocket)>,
        sensor_key: PrivateKey,
        cfg: SensorConfig,
        _dir: tempfile::TempDir,
    }

    async fn rig(captured_interface: &str, control_settings: &str) -> Rig {
        let env = Arc::new(rsh_base::SystemEnv::new());
        let sensor_key = PrivateKey::generate(&*env);
        let hub_key = PrivateKey::generate(&*env);
        let hub = Hub::new(
            hub_key.clone(),
            HubConfig {
                sensors: vec![SensorEntry {
                    id: "edge".to_owned(),
                    public_key: sensor_key.public_key(),
                    preshared_key_file: None,
                }],
                ..HubConfig::default()
            },
            env.clone(),
            Arc::new(NullObserver),
        )
        .unwrap();
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let hub_addr: SocketAddr = socket.local_addr().unwrap();
        let control = control_plane(document(&sensor_key, 1, ["active", "paused"], "active")).await;
        let dir = tempfile::tempdir().unwrap();
        let ca = write(&dir.path().join("ca.pem"), &control.ca_pem);
        let token = write(&dir.path().join("token"), "rshn_test\n");
        let public: String = SigningKey::from_bytes(&SIGNER)
            .verifying_key()
            .to_bytes()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        let yaml = format!(
            r#"
sensor_id: edge
private_key_file: /dev/null
decoys: ["198.51.100.20/32"]
farm_nodes: [{{name: farm, endpoint: "{hub_addr}", public_key: "{}"}}]
capture: {{interface: "{captured_interface}", socket_filter: true}}
control:
  url: "{}"
  trusted_keys: {{k: "{public}"}}
  token_file: "{}"
  ca_file: "{}"
  state_file: "{}"
  kill_interval_secs: 1
  timeout_secs: 5
{control_settings}
privileges: {{uid: null, gid: null}}
"#,
            hub_key.public_key(),
            control.url,
            token.display(),
            ca.display(),
            dir.path().join("state.json").display(),
        );
        Rig {
            cfg: serde_yaml_ng::from_str(&yaml).unwrap(),
            control,
            hub: Some((hub, socket)),
            sensor_key,
            _dir: dir,
        }
    }

    /// Packets of the flood reaching the hub in each of the next `secs` seconds, until one
    /// second brings `empty`-many (none) when `until_silent`.
    async fn arrivals(packets: &mut HubReceiver, secs: u32, until_silent: bool) -> Vec<u64> {
        let mut seen = Vec::new();
        for _ in 0..secs {
            let end = Instant::now() + Duration::from_secs(1);
            let mut n = 0u64;
            while let Ok(Some(p)) = tokio::time::timeout_at(end.into(), packets.recv()).await {
                if p.packet.get(27) == Some(&99) {
                    n += 1;
                }
            }
            seen.push(n);
            if until_silent && n == 0 {
                break;
            }
        }
        seen
    }

    /// The capture socket is readable all the time: the timer that ends capture for want of a
    /// kill list, and SIGTERM, must still be served.
    #[test]
    fn under_a_flood_the_sensor_still_goes_dark_and_still_stops() {
        if !enabled() {
            return;
        }
        ip("link set lo up");
        let pair = Arc::new(Pair::new("w"));
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let mut r = rig(
                &pair.captured,
                "  kill_max_age_secs: 10\n  interval_secs: 3600",
            )
            .await;
            let (hub, socket) = r.hub.take().unwrap();
            let (hub, mut packets, _task) = hub::spawn(hub, socket);
            let sensor = start(r.cfg.clone(), r.sensor_key.clone());
            wait_up(&hub).await;
            until_captured(&pair, &mut packets, 1, &[20]).await;
            let stop_flood = Arc::new(std::sync::atomic::AtomicBool::new(false));
            let flood: Vec<_> = (0..2)
                .map(|_| {
                    let (pair, stop) = (Arc::clone(&pair), Arc::clone(&stop_flood));
                    std::thread::spawn(move || {
                        while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                            for _ in 0..256 {
                                pair.send(sys::ETH_P_IP, HOST_MAC, &v4([198, 51, 100, 20], 99));
                            }
                        }
                    })
                })
                .collect();
            assert!(
                arrivals(&mut packets, 2, false)
                    .await
                    .iter()
                    .all(|n| *n > 0)
            );
            // No kill list any more: after the ten seconds allowed, nothing is captured.
            r.control.kill.lock().unwrap().down = true;
            let seen = arrivals(&mut packets, 30, true).await;
            assert_eq!(seen.last(), Some(&0), "still capturing: {seen:?}");
            assert!(seen.len() > 3, "dark before its time: {seen:?}");
            r.control.kill.lock().unwrap().down = false;
            let end = Instant::now() + Duration::from_secs(20);
            while arrivals(&mut packets, 1, false).await == [0] {
                assert!(Instant::now() < end, "capture did not resume");
            }
            // Still flooded, asked to stop.
            tokio::time::timeout(Duration::from_secs(20), stop(sensor))
                .await
                .expect("SIGTERM was not served under the flood");
            stop_flood.store(true, std::sync::atomic::Ordering::Relaxed);
            for f in flood {
                let _ = f.join();
            }
        });
    }

    /// A revision rolled back because the farm was away is applied when it returns, from what
    /// the sensor holds: no further pull is waited for.
    #[test]
    fn a_rolled_back_revision_is_applied_when_the_farm_returns() {
        if !enabled() {
            return;
        }
        ip("link set lo up");
        let pair = Pair::new("n");
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async {
            let mut r = rig(
                &pair.captured,
                "  apply_grace_secs: 3\n  interval_secs: 3600",
            )
            .await;
            let sensor = start(r.cfg.clone(), r.sensor_key.clone());
            // No hub yet: the first document is applied and rolled back.
            tokio::time::sleep(Duration::from_secs(8)).await;
            let pulls = |control: &ControlPlane| {
                control
                    .requests
                    .lock()
                    .unwrap()
                    .iter()
                    .filter(|r| r.starts_with("GET /api/v1/nodes/desired-state "))
                    .count()
            };
            assert_eq!(pulls(&r.control), 1);
            let (hub, socket) = r.hub.take().unwrap();
            let (hub, mut packets, _task) = hub::spawn(hub, socket);
            let end = Instant::now() + Duration::from_secs(60);
            let mut reported = false;
            while captured(&pair, &mut packets, 1).await != [20] {
                reported |= hub.status().await.unwrap().0.iter().any(|s| {
                    s.last_heartbeat
                        .as_ref()
                        .is_some_and(|h| h.problems.contains(&SensorProblem::ConfigRolledBack))
                });
                assert!(Instant::now() < end, "the revision was not applied again");
            }
            assert_eq!(pulls(&r.control), 1, "applied without another pull");
            assert!(reported, "the cause was not in a heartbeat");
            stop(sensor).await;
        });
    }

    /// Everything this process logs, the sensor's events included.
    #[derive(Clone, Default)]
    struct Log(Arc<Mutex<Vec<u8>>>);

    impl Log {
        /// Starts collecting (once for the process) and forgets what came before.
        fn collect() -> Log {
            static LOG: std::sync::OnceLock<Log> = std::sync::OnceLock::new();
            let log = LOG.get_or_init(|| {
                let log = Log::default();
                let writer = log.clone();
                tracing_subscriber::fmt()
                    .with_ansi(false)
                    .with_writer(move || writer.clone())
                    .init();
                log
            });
            log.0.lock().unwrap().clear();
            log.clone()
        }

        /// Lines that contain every one of `parts`.
        fn count(&self, parts: &[&str]) -> usize {
            let log = self.0.lock().unwrap();
            String::from_utf8_lossy(&log)
                .lines()
                .filter(|line| parts.iter().all(|part| line.contains(part)))
                .count()
        }

        async fn wait_for(&self, parts: &[&str], secs: u64) {
            let end = Instant::now() + Duration::from_secs(secs);
            while self.count(parts) == 0 {
                assert!(Instant::now() < end, "never logged: {parts:?}");
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }
    }

    impl std::io::Write for Log {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// Stands between the sensor and the hub, so that a test can take the farm away.
    async fn relay(hub: SocketAddr) -> (SocketAddr, Arc<AtomicBool>) {
        let near = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let far = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        far.connect(hub).await.unwrap();
        let addr = near.local_addr().unwrap();
        let away = Arc::new(AtomicBool::new(false));
        let gone = away.clone();
        tokio::spawn(async move {
            let mut sensor = None;
            let (mut up, mut down) = (vec![0u8; 65_536], vec![0u8; 65_536]);
            loop {
                tokio::select! {
                    Ok((n, from)) = near.recv_from(&mut up) => {
                        sensor = Some(from);
                        if !gone.load(Ordering::SeqCst) {
                            let _ = far.send(&up[..n]).await;
                        }
                    }
                    Ok(n) = far.recv(&mut down) => {
                        if let Some(sensor) = sensor.filter(|_| !gone.load(Ordering::SeqCst)) {
                            let _ = near.send_to(&down[..n], sensor).await;
                        }
                    }
                }
            }
        });
        (addr, away)
    }

    fn pulls(control: &ControlPlane, path: &str) -> Vec<String> {
        let requests = control.requests.lock().unwrap();
        requests
            .iter()
            .filter(|r| r.starts_with(&format!("GET /api/v1/nodes/{path} ")))
            .cloned()
            .collect()
    }

    fn reported(hub: &[rsh_edge::hub::SensorStatus], problem: SensorProblem) -> bool {
        hub.iter().any(|s| {
            s.last_heartbeat
                .as_ref()
                .is_some_and(|h| h.problems.contains(&problem))
        })
    }

    async fn until_reported(hub: &HubHandle, problem: SensorProblem, want: bool) {
        let end = Instant::now() + Duration::from_secs(25);
        while reported(&hub.status().await.unwrap().0, problem) != want {
            assert!(
                Instant::now() < end,
                "{problem:?} in heartbeats: not {want}"
            );
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    }

    fn switches(control: &ControlPlane, generation: u64, engaged: &[&str]) {
        let mut kill = control.kill.lock().unwrap();
        kill.generation = generation;
        kill.engaged = engaged
            .iter()
            .map(|decoy| {
                serde_json::json!({"id": format!("k-{decoy}"), "scope": "decoy", "target": decoy})
            })
            .collect();
    }

    fn runtime() -> tokio::runtime::Runtime {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap()
    }

    /// While a rolled-back revision waits, the pulls that bring it again change nothing; and
    /// a kill switch finds its decoys by the names of that revision too.
    #[test]
    fn a_revision_held_back_waits_through_the_pulls_and_kills_find_its_names() {
        if !enabled() {
            return;
        }
        ip("link set lo up");
        let pair = Pair::new("j");
        runtime().block_on(async {
            let log = Log::collect();
            let mut r = rig(&pair.captured, "  apply_grace_secs: 3\n  interval_secs: 10").await;
            let (hub, socket) = r.hub.take().unwrap();
            let hub_addr = socket.local_addr().unwrap();
            let (hub, mut packets, _task) = hub::spawn(hub, socket);
            let (through, away) = relay(hub_addr).await;
            r.cfg.farm_nodes[0].endpoint = through;
            let sensor = start(r.cfg.clone(), r.sensor_key.clone());
            wait_up(&hub).await;
            until_captured(&pair, &mut packets, 1, &[20]).await;
            // The farm goes away; the next revision renames the decoy and adds one.
            away.store(true, Ordering::SeqCst);
            *r.control.document.lock().unwrap() = signed_named(
                SIGNER,
                &r.sensor_key,
                2,
                ["dcy_new", "dcy_66"],
                ["active", "active"],
                "active",
            );
            log.wait_for(&["config_rolled_back", "\"version\":2"], 30)
                .await;
            let rolled_back = Instant::now();
            away.store(false, Ordering::SeqCst);
            let applied = || log.count(&["config_applied", "\"version\":2"]);
            assert_eq!(applied(), 1);
            // The farm is back and the earlier revision runs: capture first, then the switch,
            // which names the decoy as the revision that was undone does.
            until_captured(&pair, &mut packets, 2, &[20]).await;
            switches(&r.control, 2, &["dcy_new"]);
            let mut mark = 3;
            let mut silent = 0;
            while silent < 2 {
                let got = captured(&pair, &mut packets, mark).await;
                silent = if got.is_empty() { silent + 1 } else { 0 };
                assert!(
                    silent > 0 || rolled_back.elapsed() < Duration::from_secs(8),
                    "the kill did not find the decoy"
                );
                mark += 1;
            }
            // The next pull comes about seven seconds after the rollback, the retry after ten.
            tokio::time::sleep_until((rolled_back + Duration::from_millis(8500)).into()).await;
            assert!(
                pulls(&r.control, "desired-state").len() >= 3,
                "no pull to ignore"
            );
            assert_eq!(applied(), 1, "applied again while held back");
            until_captured(&pair, &mut packets, 100, &[66]).await;
            assert_eq!(applied(), 2);
            stop(sensor).await;
        });
    }

    /// Time alone ends capture, though no pull has ended: every one of them hangs. And the
    /// age of the list goes on being written for the next start.
    #[test]
    fn the_sensor_goes_dark_on_time_while_the_control_plane_hangs() {
        if !enabled() {
            return;
        }
        ip("link set lo up");
        let pair = Pair::new("k");
        runtime().block_on(async {
            let mut r = rig(
                &pair.captured,
                "  interval_secs: 3600\n  kill_max_age_secs: 10\n  kill_current_secs: 4",
            )
            .await;
            let control = r.cfg.control.as_mut().unwrap();
            control.timeout_secs = 25;
            let state = control.state_file.clone().unwrap().with_extension("kill");
            control.kill_state_file = Some(state.clone());
            let (hub, socket) = r.hub.take().unwrap();
            let (hub, mut packets, _task) = hub::spawn(hub, socket);
            let sensor = start(r.cfg.clone(), r.sensor_key.clone());
            wait_up(&hub).await;
            until_captured(&pair, &mut packets, 1, &[20]).await;
            r.control.kill.lock().unwrap().hang = true;
            let since = Instant::now();
            tokio::time::sleep(Duration::from_secs(4)).await;
            assert_eq!(
                captured(&pair, &mut packets, 2).await,
                vec![20],
                "too early"
            );
            let mut mark = 3;
            while !captured(&pair, &mut packets, mark).await.is_empty() {
                assert!(
                    since.elapsed() < Duration::from_secs(17),
                    "still capturing: nothing but the pulls looks at the time"
                );
                mark += 1;
            }
            let written: serde_json::Value =
                serde_json::from_slice(&std::fs::read(&state).unwrap()).unwrap();
            assert!(
                written["age_secs"].as_u64().unwrap() >= 4,
                "{}",
                written["age_secs"]
            );
            stop(sensor).await;
        });
    }

    /// A pull that brings no list is said so, to the control plane and, if the list was too
    /// large to read, in the heartbeats.
    #[test]
    fn a_pull_that_fails_is_reported() {
        if !enabled() {
            return;
        }
        ip("link set lo up");
        let pair = Pair::new("y");
        runtime().block_on(async {
            let mut r = rig(&pair.captured, "  interval_secs: 3600").await;
            r.cfg.control.as_mut().unwrap().max_document_bytes = 4096;
            let (hub, socket) = r.hub.take().unwrap();
            let (hub, mut packets, _task) = hub::spawn(hub, socket);
            let sensor = start(r.cfg.clone(), r.sensor_key.clone());
            wait_up(&hub).await;
            until_captured(&pair, &mut packets, 1, &[20]).await;
            let told = |status: &str| {
                let header = format!("rsh-kill-status: {status}\r\n");
                pulls(&r.control, "kill-switches")
                    .last()
                    .is_some_and(|r| r.contains(&header))
            };
            let told = &told;
            let until_told = |status: &'static str| async move {
                let end = Instant::now() + Duration::from_secs(10);
                while !told(status) {
                    assert!(Instant::now() < end, "never told {status}");
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            };
            until_told("applied").await;
            r.control.kill.lock().unwrap().down = true;
            until_told("unreachable").await;
            r.control.kill.lock().unwrap().down = false;
            until_told("applied").await;
            r.control.kill.lock().unwrap().oversize = true;
            until_reported(&hub, SensorProblem::KillListTooLarge, true).await;
            assert_eq!(captured(&pair, &mut packets, 2).await, vec![20]);
            r.control.kill.lock().unwrap().oversize = false;
            until_reported(&hub, SensorProblem::KillListTooLarge, false).await;
            stop(sensor).await;
        });
    }

    /// Both state files are written once they can be, without another document arriving.
    #[test]
    fn a_state_file_that_cannot_be_written_is_written_when_it_can_be() {
        if !enabled() {
            return;
        }
        ip("link set lo up");
        let pair = Pair::new("z");
        runtime().block_on(async {
            let mut r = rig(&pair.captured, "  interval_secs: 10").await;
            let control = r.cfg.control.as_mut().unwrap();
            let later = control.state_file.clone().unwrap().with_file_name("later");
            let (document, list) = (later.join("state.json"), later.join("kill.json"));
            control.state_file = Some(document.clone());
            control.kill_state_file = Some(list.clone());
            let (hub, socket) = r.hub.take().unwrap();
            let (hub, mut packets, _task) = hub::spawn(hub, socket);
            let sensor = start(r.cfg.clone(), r.sensor_key.clone());
            wait_up(&hub).await;
            until_captured(&pair, &mut packets, 1, &[20]).await;
            until_reported(&hub, SensorProblem::StateNotSaved, true).await;
            until_reported(&hub, SensorProblem::KillStateNotSaved, true).await;
            // No document from now on: only the sensor's own retry is left.
            r.control.kill.lock().unwrap().retired = true;
            tokio::time::sleep(Duration::from_secs(2)).await;
            std::fs::create_dir(&later).unwrap();
            let end = Instant::now() + Duration::from_secs(12);
            while !(document.exists() && list.exists()) {
                assert!(
                    Instant::now() < end,
                    "not written: document {}, kill list {}",
                    document.exists(),
                    list.exists()
                );
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
            until_reported(&hub, SensorProblem::StateNotSaved, false).await;
            until_reported(&hub, SensorProblem::KillStateNotSaved, false).await;
            stop(sensor).await;
        });
    }
}
