//! Interoperability with the net-snmp command-line tools: full walks over v2c and v3
//! (auth+priv) against the agent on a loopback UDP socket, compared with the tree.
//!
//! Skips cleanly when the tools are missing. The container parts run only when their images
//! are already present (the tests never pull or build them): `rsh-proto-snmp-netsnmp:1` for
//! SHA-2 / AES-256 users, rows, TCP and textual names; `rsh-proto-snmp-trapd:1` as the
//! receiver of scheduled traps and informs. See the README for how to build them. On Linux
//! the containers share the host network, so that all traffic stays on the loopback.

mod common;

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use common::*;
use rsh_base::{ConnInfo, Env, SystemEnv};
use rsh_proto_snmp::import::{NameMap, import_walk, import_walk_with_names};
use rsh_proto_snmp::persona::BucketDesc;
use rsh_proto_snmp::store::{InstanceDesc, instance_value};
use rsh_proto_snmp::stream::serve_connection;
use rsh_proto_snmp::{
    AgentConfig, CollectingObserver, ObjectStore, Oid, SnmpAgent, SnmpEvent, TreeDescriptor, Value,
};
use tokio::net::{TcpListener, UdpSocket};
use tokio::process::Command;
use tokio::sync::oneshot;

const IMAGE: &str = "rsh-proto-snmp-netsnmp:1";
const TRAPD_IMAGE: &str = "rsh-proto-snmp-trapd:1";

/// The address under which a container reaches a loopback listener of the host.
fn host_from_container() -> &'static str {
    if cfg!(target_os = "linux") {
        "127.0.0.1"
    } else {
        "host.docker.internal"
    }
}

fn network_args() -> &'static [&'static str] {
    if cfg!(target_os = "linux") {
        &["--network", "host"]
    } else {
        &["--add-host", "host.docker.internal:host-gateway"]
    }
}

fn image_present(image: &str) -> bool {
    std::process::Command::new("docker")
        .args(["image", "inspect", image])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

/// Runs one net-snmp command in a throw-away container; (success, stdout, stderr).
async fn in_container(label: &str, command: &[&str]) -> (bool, String, String) {
    in_image(IMAGE, label, command).await
}

async fn in_image(image: &str, label: &str, command: &[&str]) -> (bool, String, String) {
    let name = format!("rsh-proto-snmp-{label}-{}", std::process::id());
    let mut cmd = Command::new("docker");
    cmd.args(["run", "--rm", "--name", &name, "-m", "128m", "-e", "MIBS="])
        .args(network_args())
        .arg(image)
        .args(command)
        .kill_on_drop(true);
    let out = tokio::time::timeout(Duration::from_secs(60), cmd.output()).await;
    let _ = Command::new("docker")
        .args(["rm", "-f", &name])
        .output()
        .await;
    let out = out.expect("the container ends").expect("docker runs");
    (
        out.status.success(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

/// One agent behind a UDP socket and a TCP listener.
struct Shared {
    udp: SocketAddr,
    tcp: SocketAddr,
    agent: Arc<Mutex<SnmpAgent>>,
    tasks: Vec<tokio::task::JoinHandle<()>>,
}

impl Drop for Shared {
    fn drop(&mut self) {
        for t in &self.tasks {
            t.abort();
        }
    }
}

async fn start_shared(tweak: impl FnOnce(&mut rsh_proto_snmp::SnmpPersona)) -> Shared {
    let mut p = persona("edge-router");
    p.safety.rate.per_source = BucketDesc {
        burst: 100_000,
        per_sec: 100_000.0,
    };
    p.safety.rate.global = p.safety.rate.per_source.clone();
    tweak(&mut p);
    let (store, _) = ObjectStore::from_descriptor(&tree(), &p.encoding.values).unwrap();
    let env: Arc<dyn Env> = Arc::new(SystemEnv::new());
    let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (udp_addr, tcp_addr) = (udp.local_addr().unwrap(), tcp.local_addr().unwrap());
    let mut agent = SnmpAgent::new(AgentConfig {
        persona: Arc::new(p),
        store: Arc::new(store),
        env: env.clone(),
        observer: Arc::new(CollectingObserver::new()),
        auth_policy: None,
        decoy_id: "dcy_shared".into(),
    })
    .unwrap();
    agent.set_notification_source(udp_addr);
    let agent = Arc::new(Mutex::new(agent));
    let (a, e) = (agent.clone(), env.clone());
    let datagrams = tokio::spawn(async move {
        let mut buf = vec![0u8; 65_535];
        loop {
            let due = a.lock().unwrap().poll_timeout();
            let wait = due
                .map(|d| d.saturating_sub(e.monotonic()))
                .unwrap_or(Duration::from_secs(3600));
            let out = tokio::select! {
                r = udp.recv_from(&mut buf) => {
                    let Ok((n, from)) = r else { continue };
                    a.lock().unwrap().handle_datagram(e.monotonic(), from, udp_addr, &buf[..n])
                }
                _ = tokio::time::sleep(wait) => a.lock().unwrap().handle_timeout(e.monotonic()),
            };
            for t in out {
                let _ = udp.send_to(&t.payload, t.to).await;
            }
        }
    });
    let a = agent.clone();
    let streams = tokio::spawn(async move {
        loop {
            let Ok((stream, peer)) = tcp.accept().await else {
                continue;
            };
            let conn = ConnInfo {
                peer,
                local: tcp_addr,
                ..ConnInfo::for_test()
            };
            let (a, e) = (a.clone(), env.clone());
            tokio::spawn(async move {
                let _ = serve_connection(stream, conn, a, e).await;
            });
        }
    });
    Shared {
        udp: udp_addr,
        tcp: tcp_addr,
        agent,
        tasks: vec![datagrams, streams],
    }
}

/// Runs the agent on `sock` until `stop` fires.
async fn serve(
    sock: UdpSocket,
    mut agent: SnmpAgent,
    env: Arc<dyn Env>,
    mut stop: oneshot::Receiver<()>,
) {
    let local = sock.local_addr().unwrap();
    let mut buf = vec![0u8; 65_535];
    loop {
        let wait = agent
            .poll_timeout()
            .map(|d| d.saturating_sub(env.monotonic()))
            .unwrap_or(Duration::from_secs(3600));
        tokio::select! {
            r = sock.recv_from(&mut buf) => {
                let Ok((n, peer)) = r else { continue };
                for t in agent.handle_datagram(env.monotonic(), peer, local, &buf[..n]) {
                    let _ = sock.send_to(&t.payload, t.to).await;
                }
            }
            _ = tokio::time::sleep(wait) => {
                for t in agent.handle_timeout(env.monotonic()) {
                    let _ = sock.send_to(&t.payload, t.to).await;
                }
            }
            _ = &mut stop => return,
        }
    }
}

struct Running {
    addr: SocketAddr,
    obs: Arc<CollectingObserver>,
    stop: Option<oneshot::Sender<()>>,
    task: tokio::task::JoinHandle<()>,
}

impl Running {
    async fn shutdown(mut self) {
        if let Some(s) = self.stop.take() {
            let _ = s.send(());
        }
        let _ = self.task.await;
    }
}

async fn start(bind: &str) -> Running {
    start_with(bind, |_| {}).await
}

async fn start_with(bind: &str, tweak: impl FnOnce(&mut rsh_proto_snmp::SnmpPersona)) -> Running {
    let mut p = persona("edge-router");
    tweak(&mut p);
    // Tool walks are fast and sequential: lift the rate budgets for this test only.
    p.safety.rate.per_source = BucketDesc {
        burst: 100_000,
        per_sec: 100_000.0,
    };
    p.safety.rate.global = p.safety.rate.per_source.clone();
    let desc = tree();
    let (store, _) = ObjectStore::from_descriptor(&desc, &p.encoding.values).unwrap();
    let env: Arc<dyn Env> = Arc::new(SystemEnv::new());
    let obs = Arc::new(CollectingObserver::new());
    let agent = SnmpAgent::new(AgentConfig {
        persona: Arc::new(p),
        store: Arc::new(store),
        env: env.clone(),
        observer: obs.clone(),
        auth_policy: None,
        decoy_id: "dcy_interop".into(),
    })
    .unwrap();
    let sock = UdpSocket::bind(bind).await.unwrap();
    let addr = sock.local_addr().unwrap();
    let (tx, rx) = oneshot::channel();
    let task = tokio::spawn(serve(sock, agent, env, rx));
    Running {
        addr,
        obs,
        stop: Some(tx),
        task,
    }
}

fn tools_present() -> bool {
    std::process::Command::new("snmpwalk")
        .arg("-V")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok()
}

/// A scratch configuration directory so that the tools read no user configuration and
/// write no persistent state in the home directory.
fn scratch() -> PathBuf {
    let d = std::env::temp_dir().join(format!("rsh-proto-snmp-interop-{}", std::process::id()));
    std::fs::create_dir_all(&d).unwrap();
    d
}

async fn run_tool(tool: &str, args: &[&str]) -> (bool, String, String) {
    let dir = scratch();
    let out = Command::new(tool)
        .args(args)
        .env("SNMPCONFPATH", &dir)
        .env("SNMP_PERSISTENT_DIR", &dir)
        .env("MIBS", "")
        .output()
        .await
        .unwrap();
    (
        out.status.success(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

/// Expected static value of a tree instance (raw elements decoded), or `None` if dynamic.
fn expected(i: &InstanceDesc) -> Option<Value> {
    if i.dynamic.is_some() {
        return None;
    }
    if let Some(raw) = &i.raw {
        let b = hex::decode(raw.replace(' ', "")).unwrap();
        let opts = rsh_proto_snmp::ber::DecodeOptions::lenient();
        let mut ctx = rsh_proto_snmp::ber::DecodeCtx::new(&opts);
        let mut cur = rsh_proto_snmp::ber::Cursor::new(&b);
        let t = cur.read_tlv(&mut ctx).unwrap();
        return Some(Value::decode(&t, &b, &mut ctx).unwrap());
    }
    instance_value(i).ok()
}

/// Compares tool output with the tree: same identifiers in the same order; equal static
/// values except where the importer flagged the text as lossy; same types for dynamic ones.
fn compare(label: &str, text: &str, desc: &TreeDescriptor) {
    let (walked, report) = import_walk(text, label);
    assert!(
        report.skipped.is_empty(),
        "{label}: unparsed lines {:?}\n{text}",
        report.skipped
    );
    let mut want: Vec<&InstanceDesc> = desc.instances.iter().collect();
    want.sort_by(|a, b| a.oid.cmp(&b.oid));
    let got_names: Vec<&Oid> = walked.instances.iter().map(|i| &i.oid).collect();
    let want_names: Vec<&Oid> = want.iter().map(|i| &i.oid).collect();
    assert_eq!(got_names, want_names, "{label}: identifiers\n{text}");
    let flagged: BTreeMap<&Oid, &String> = report.flagged.iter().map(|(o, f)| (o, f)).collect();
    for (g, w) in walked.instances.iter().zip(want) {
        if let Some(why) = flagged.get(&g.oid) {
            eprintln!("{label}: {} not compared: {why}", g.oid);
            continue;
        }
        match expected(w) {
            Some(v) => assert_eq!(instance_value(g).unwrap(), v, "{label}: {}", g.oid),
            None => assert_eq!(
                instance_value(g).unwrap().tag(),
                w.value_type.tag(),
                "{label}: type of {}",
                g.oid
            ),
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn net_snmp_walks_v2c_and_v3() {
    if !tools_present() {
        eprintln!("skipping: net-snmp tools not installed");
        return;
    }
    let desc = tree();
    let agent = start("127.0.0.1:0").await;
    let target = format!("udp:{}", agent.addr);
    let common_args = ["-On", "-Oe", "-t", "2", "-r", "1"];

    let mut cases: Vec<(&str, &str, Vec<&str>)> = vec![
        ("v2c walk", "snmpwalk", vec!["-v2c", "-c", "public"]),
        (
            "v2c bulkwalk",
            "snmpbulkwalk",
            vec!["-v2c", "-c", "public", "-Cr25"],
        ),
        ("v1 walk", "snmpwalk", vec!["-v1", "-c", "public"]),
        (
            "v3 MD5/DES",
            "snmpwalk",
            vec![
                "-v3",
                "-l",
                "authPriv",
                "-u",
                "legacy",
                "-a",
                "MD5",
                "-A",
                "legacy-pass-1",
                "-x",
                "DES",
                "-X",
                "legacy-priv-1",
            ],
        ),
        (
            "v3 SHA/AES bulk",
            "snmpbulkwalk",
            vec![
                "-v3",
                "-l",
                "authPriv",
                "-u",
                "monitor",
                "-a",
                "SHA",
                "-A",
                "monitor-pass-1",
                "-x",
                "AES",
                "-X",
                "monitor-priv-1",
            ],
        ),
    ];
    for (label, tool, args) in cases.drain(..) {
        let mut all: Vec<&str> = args.clone();
        all.extend(common_args);
        all.push(&target);
        all.push("1.3.6.1");
        let (ok, out, err) = run_tool(tool, &all).await;
        assert!(ok, "{label}: {tool} failed: {err}");
        let out = if label.starts_with("v1") {
            // v1 cannot carry Counter64: the persona skips those instances in v1.
            out
        } else {
            out
        };
        if label.starts_with("v1") {
            let mut v1_desc = desc.clone();
            v1_desc
                .instances
                .retain(|i| i.value_type != rsh_proto_snmp::ValueType::Counter64);
            compare(label, &out, &v1_desc);
        } else {
            compare(label, &out, &desc);
        }
        eprintln!("{label}: {} lines ok", out.lines().count());
    }

    // A wrong v3 password is refused by the tool after a wrongDigest report.
    let (ok, _, err) = run_tool(
        "snmpget",
        &[
            "-v3",
            "-l",
            "authNoPriv",
            "-u",
            "legacy",
            "-a",
            "MD5",
            "-A",
            "wrong-pass-1",
            "-t",
            "1",
            "-r",
            "0",
            &target,
            "1.3.6.1.2.1.1.1.0",
        ],
    )
    .await;
    assert!(!ok);
    assert!(
        err.to_lowercase().contains("authentication failure") || err.contains("wrongDigest"),
        "{err}"
    );

    let events = agent.obs.take();
    agent.shutdown().await;
    let _ = std::fs::remove_dir_all(scratch());
    let creds: Vec<_> = events
        .iter()
        .filter_map(|e| match e {
            SnmpEvent::Credential(c) => Some(c),
            _ => None,
        })
        .collect();
    assert!(
        creds
            .iter()
            .any(|c| c.credential.username.as_deref() == Some("legacy")
                && c.reason.as_deref() == Some("wrong_digest"))
    );
    assert!(creds.iter().any(|c| c.credential.mechanism == "community"));
}

/// SHA-2 and AES-192/256 users through a newer net-snmp in a container, when its image
/// exists.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn container_net_snmp_sha2_aes256() {
    if !image_present(IMAGE) {
        eprintln!("skipping: docker or image {IMAGE} not available");
        return;
    }
    use rsh_proto_snmp::persona::{
        KeyDesc, Octets, SecurityLevel, UserAuthDesc, UserDesc, UserPrivDesc,
    };
    use rsh_proto_snmp::usm::{AuthProtocol, PrivProtocol};
    // (user, auth, tool auth name, privacy, tool privacy name)
    let users = [
        (
            "modern",
            AuthProtocol::HmacSha256,
            "SHA-256",
            PrivProtocol::Aes256,
            "AES-256",
        ),
        (
            "u224",
            AuthProtocol::HmacSha224,
            "SHA-224",
            PrivProtocol::Aes192,
            "AES-192",
        ),
        (
            "u384",
            AuthProtocol::HmacSha384,
            "SHA-384",
            PrivProtocol::Aes256,
            "AES-256",
        ),
        (
            "u512",
            AuthProtocol::HmacSha512,
            "SHA-512",
            PrivProtocol::Aes128,
            "AES",
        ),
        (
            "u1-192",
            AuthProtocol::HmacSha1,
            "SHA",
            PrivProtocol::Aes192,
            "AES-192",
        ),
    ];
    let desc = tree();
    let agent = start_with("127.0.0.1:0", |p| {
        let v3 = p.v3.as_mut().unwrap();
        for (name, a, _, x, _) in users.iter().skip(1) {
            v3.users.push(UserDesc {
                name: Octets::Text((*name).into()),
                auth: Some(UserAuthDesc {
                    protocol: *a,
                    key: KeyDesc::Password(format!("{name}-auth-pass")),
                }),
                privacy: Some(UserPrivDesc {
                    protocol: *x,
                    key: KeyDesc::Password(format!("{name}-priv-pass")),
                }),
                min_level: SecurityLevel::AuthPriv,
                read_view: "all".into(),
                write_view: None,
            });
        }
    })
    .await;
    let port = agent.addr.port();
    let target = format!("udp:{}:{port}", host_from_container());
    for (user, _, a, _, x) in users {
        let (apw, xpw) = if user == "modern" {
            ("modern-pass-1".to_string(), "modern-priv-1".to_string())
        } else {
            (format!("{user}-auth-pass"), format!("{user}-priv-pass"))
        };
        let (ok, stdout, stderr) = in_container(
            user,
            &[
                "snmpbulkwalk",
                "-v3",
                "-l",
                "authPriv",
                "-u",
                user,
                "-a",
                a,
                "-A",
                &apw,
                "-x",
                x,
                "-X",
                &xpw,
                "-On",
                "-Oe",
                "-t",
                "3",
                "-r",
                "1",
                &target,
                "1.3.6.1",
            ],
        )
        .await;
        if !ok
            && !cfg!(target_os = "linux")
            && (stderr.contains("Timeout") || stderr.contains("No Response"))
            && user == "modern"
        {
            eprintln!("skipping: container cannot reach the host loopback ({stderr})");
            agent.shutdown().await;
            return;
        }
        assert!(ok, "{user}: {stderr}");
        let label = format!("container {user} {a}/{x}");
        if user == "modern" {
            // modern reads view "restricted": mib-2 without interfaces (1.3.6.1.2.1.2).
            let mut restricted = desc.clone();
            restricted.instances.retain(|i| {
                let s = i.oid.to_string();
                s.starts_with("1.3.6.1.2.1.") && !s.starts_with("1.3.6.1.2.1.2.")
            });
            compare(&label, &stdout, &restricted);
        } else {
            compare(&label, &stdout, &desc);
        }
        eprintln!("{label}: {} lines ok", stdout.lines().count());
    }
    agent.shutdown().await;
}

/// The lab's capture client (`lab/refs/net-snmp-5.9.4/client`): Debian 13's net-snmp,
/// which also has the Reeder variants of the AES-192 and AES-256 key extension.
const CLIENT_IMAGE: &str = "rsh-proto-snmp-client:1";

/// The Reeder key extension against net-snmp's own, and that it is not Blumenthal's.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn container_net_snmp_reeder_keys() {
    if !image_present(CLIENT_IMAGE) {
        eprintln!("SKIPPED: net-snmp Reeder keys: docker or image {CLIENT_IMAGE} not available");
        return;
    }
    use rsh_proto_snmp::persona::{
        KeyDesc, Octets, SecurityLevel, UserAuthDesc, UserDesc, UserPrivDesc,
    };
    use rsh_proto_snmp::usm::{AuthProtocol, PrivProtocol};
    // (user, auth, tool auth name, privacy, tool Reeder name, tool Blumenthal name)
    let users = [
        (
            "r192",
            AuthProtocol::HmacSha1,
            "SHA",
            PrivProtocol::Aes192Reeder,
            "AES-192-C",
            "AES-192",
        ),
        (
            "r256",
            AuthProtocol::HmacSha1,
            "SHA",
            PrivProtocol::Aes256Reeder,
            "AES-256-C",
            "AES-256",
        ),
    ];
    let agent = start_with("127.0.0.1:0", |p| {
        let v3 = p.v3.as_mut().unwrap();
        for (name, a, _, x, _, _) in users {
            v3.priv_protocols.push(x);
            v3.users.push(UserDesc {
                name: Octets::Text(name.into()),
                auth: Some(UserAuthDesc {
                    protocol: a,
                    key: KeyDesc::Password(format!("{name}-auth-pass")),
                }),
                privacy: Some(UserPrivDesc {
                    protocol: x,
                    key: KeyDesc::Password(format!("{name}-priv-pass")),
                }),
                min_level: SecurityLevel::AuthPriv,
                read_view: "all".into(),
                write_view: None,
            });
        }
    })
    .await;
    let target = format!("udp:{}:{}", host_from_container(), agent.addr.port());
    for (user, _, a, _, reeder, blumenthal) in users {
        let (apw, xpw) = (format!("{user}-auth-pass"), format!("{user}-priv-pass"));
        let ask = |cipher| {
            [
                "snmpget",
                "-v3",
                "-l",
                "authPriv",
                "-u",
                user,
                "-a",
                a,
                "-A",
                &apw,
                "-x",
                cipher,
                "-X",
                &xpw,
                "-On",
                "-t",
                "3",
                "-r",
                "1",
                &target,
                "1.3.6.1.2.1.1.5.0",
            ]
        };
        let (ok, stdout, stderr) = in_image(CLIENT_IMAGE, user, &ask(reeder)).await;
        if !ok && !cfg!(target_os = "linux") && stderr.contains("Timeout") {
            eprintln!("SKIPPED: net-snmp container cannot reach the host loopback ({stderr})");
            agent.shutdown().await;
            return;
        }
        assert!(ok, "{user} {reeder}: {stderr}");
        assert!(
            stdout.starts_with(".1.3.6.1.2.1.1.5.0 = STRING: "),
            "{stdout}"
        );
        let (ok, stdout, _) = in_image(CLIENT_IMAGE, user, &ask(blumenthal)).await;
        assert!(!ok, "{user} accepted the other key extension: {stdout}");
    }
    agent.shutdown().await;
}

/// RowStatus handling and the TCP entry point, driven by net-snmp.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn container_net_snmp_creates_rows_and_walks_over_tcp() {
    if !image_present(IMAGE) {
        eprintln!("skipping: docker or image {IMAGE} not available");
        return;
    }
    use rsh_proto_snmp::persona::{RowColumnDesc, RowCreationDesc, VersionedError};
    use rsh_proto_snmp::value::ValueType;
    const ENTRY: &str = "1.3.6.1.4.1.32473.9.1.1";
    let agent = start_shared(|p| {
        for c in &mut p.communities {
            if c.write_view.is_some() {
                c.write_view = Some("all".into());
            }
        }
        p.writes
            .writable
            .push("1.3.6.1.4.1.32473.9".parse().unwrap());
        p.writes.rows = vec![RowCreationDesc {
            entry: ENTRY.parse().unwrap(),
            status_column: 4,
            columns: vec![RowColumnDesc {
                column: 2,
                value_type: ValueType::OctetString,
                required: true,
                default: None,
                checks: Vec::new(),
                missing_row: None,
                read_only: false,
                from_index: None,
                copy_of: None,
                row_checks: Vec::new(),
                ends_at_nul: false,
                error: None,
                cases: Vec::new(),
            }],
            max_index_arcs: 1,
            inconsistent_value: VersionedError { v1: 3, v2: 12 },
            wrong_value: VersionedError { v1: 3, v2: 10 },
            no_creation: VersionedError { v1: 2, v2: 11 },
            unknown_column: None,
            incomplete_create_and_go: false,
            repeated_status: false,
            clone: None,
            first_status_counts: false,
            wait_status: None,
            stays_not_ready: false,
            active_not_in_service: None,
            destroy_missing: None,
            index: None,
        }];
    })
    .await;
    let udp = format!("udp:{}:{}", host_from_container(), agent.udp.port());
    let tcp = format!("tcp:{}:{}", host_from_container(), agent.tcp.port());
    let status = format!("{ENTRY}.4.7");
    let name = format!("{ENTRY}.2.7");
    let set = [
        "snmpset", "-v2c", "-c", "private", "-On", "-t", "3", "-r", "1",
    ];

    let mut args = set.to_vec();
    args.extend([tcp.as_str(), &status, "i", "4", &name, "s", "seven"]);
    let (ok, out, err) = in_container("set", &args).await;
    assert!(ok, "{out}{err}");

    let walk = |target: String| async move {
        let (ok, out, err) = in_container(
            "walk",
            &[
                "snmpwalk",
                "-v2c",
                "-c",
                "public",
                "-On",
                target.as_str(),
                "1.3.6.1.4.1.32473.9",
            ],
        )
        .await;
        assert!(ok, "{out}{err}");
        out
    };
    let out = walk(udp.clone()).await;
    assert!(
        out.contains(&format!(".{name} = STRING: \"seven\"")),
        "{out}"
    );
    assert!(out.contains(&format!(".{status} = INTEGER: 1")), "{out}");

    // net-snmp names the persona's error statuses.
    for (value, column, reason) in [
        ("1", 4, "inconsistentValue"),
        ("3", 4, "wrongValue"),
        ("x", 2, "noCreation"),
    ] {
        let oid = format!("{ENTRY}.{column}.8");
        let kind = if column == 4 { "i" } else { "s" };
        let mut args = set.to_vec();
        args.extend([udp.as_str(), &oid, kind, value]);
        let (ok, out, err) = in_container("refused", &args).await;
        assert!(!ok && err.contains(reason), "{reason}: {out}{err}");
    }

    let mut args = set.to_vec();
    args.extend([udp.as_str(), &status, "i", "6"]);
    let (ok, out, err) = in_container("destroy", &args).await;
    assert!(ok, "{out}{err}");
    let out = walk(tcp.clone()).await;
    assert!(!out.contains("seven"), "{out}");

    // A full walk over TCP, with authentication and privacy.
    let (ok, out, err) = in_container(
        "tcpwalk",
        &[
            "snmpbulkwalk",
            "-v3",
            "-l",
            "authPriv",
            "-u",
            "monitor",
            "-a",
            "SHA",
            "-A",
            "monitor-pass-1",
            "-x",
            "AES",
            "-X",
            "monitor-priv-1",
            "-On",
            "-Oe",
            "-t",
            "3",
            "-r",
            "1",
            &tcp,
            "1.3.6.1",
        ],
    )
    .await;
    assert!(ok, "{err}");
    compare("container v3 over tcp", &out, &tree());
}

/// Textual output of net-snmp, read back through the name map that net-snmp prints: the
/// same objects as the numeric walk.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn container_net_snmp_textual_walks_import_through_its_name_map() {
    use rsh_proto_snmp::value::ValueType;
    if !image_present(IMAGE) {
        eprintln!("skipping: docker or image {IMAGE} not available");
        return;
    }
    let agent = start_shared(|_| {}).await;
    let udp = format!("udp:{}:{}", host_from_container(), agent.udp.port());
    let (ok, table, err) = in_container("names", &["snmptranslate", "-m", "ALL", "-Tz"]).await;
    assert!(ok, "{err}");
    let (names, bad) = NameMap::parse(&table);
    assert!(bad.is_empty(), "{bad:?}");
    let walk = [
        "snmpbulkwalk",
        "-m",
        "ALL",
        "-v2c",
        "-c",
        "public",
        "-t",
        "3",
        "-r",
        "1",
    ];

    let mut args = walk.to_vec();
    args.extend(["-On", "-Oe", udp.as_str(), "1.3.6.1"]);
    let (ok, numeric, err) = in_container("numeric", &args).await;
    assert!(ok, "{err}");
    let mut args = walk.to_vec();
    args.extend([udp.as_str(), "1.3.6.1"]);
    let (ok, textual, err) = in_container("textual", &args).await;
    assert!(ok, "{err}");
    assert!(textual.contains("::sysDescr.0"), "{textual}");

    // Without MIBs, the default output: `iso.3.6.1…`, which needs no name map.
    let mut args = walk.to_vec();
    args.drain(1..3);
    args.extend([udp.as_str(), "1.3.6.1"]);
    let (ok, bare, err) = in_container("bare", &args).await;
    assert!(ok, "{err}");
    assert!(bare.starts_with("iso.3.6.1.2.1.1.1.0 = "), "{bare}");

    let (numeric, _) = import_walk(&numeric, "numeric");
    let (bare, bare_report) = import_walk(&bare, "bare");
    assert_eq!(
        bare.instances.len(),
        numeric.instances.len(),
        "{bare_report:#?}"
    );
    for (a, b) in bare.instances.iter().zip(&numeric.instances) {
        assert_eq!((&a.oid, a.value_type), (&b.oid, b.value_type));
    }
    let (textual_desc, report) = import_walk_with_names(&textual, "textual", &names);
    let ids = |d: &TreeDescriptor| -> Vec<String> {
        d.instances.iter().map(|i| i.oid.to_string()).collect()
    };
    assert_eq!(ids(&textual_desc), ids(&numeric), "{report:#?}");
    assert!(report.skipped.is_empty(), "{report:#?}");
    // Values that text can carry are the same; the others (moving counters and clocks, and
    // renderings the report flags) keep at least their type.
    let mut same = 0;
    for (a, b) in textual_desc.instances.iter().zip(&numeric.instances) {
        assert_eq!(a.value_type, b.value_type, "{}\n{report:#?}", a.oid);
        let flagged = report.flagged.iter().any(|(o, _)| *o == a.oid);
        let moving = matches!(
            a.value_type,
            ValueType::Counter32 | ValueType::Counter64 | ValueType::Gauge32 | ValueType::Timeticks
        ) || a.oid.to_string().starts_with("1.3.6.1.6.3.10.2.1.3");
        if !flagged && !moving {
            assert_eq!((&a.value, &a.hex), (&b.value, &b.hex), "{}", a.oid);
            same += 1;
        }
    }
    assert!(same >= 12, "only {same} values compared\n{report:#?}");
}

/// Scheduled traps and informs (v1, v2c and authPriv v3), received and decoded by snmptrapd.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn container_snmptrapd_receives_scheduled_notifications() {
    if !cfg!(target_os = "linux") || !image_present(TRAPD_IMAGE) {
        eprintln!("skipping: not Linux, or docker or image {TRAPD_IMAGE} not available");
        return;
    }
    use rsh_proto_snmp::message::Version;
    use rsh_proto_snmp::persona::{
        Octets, SecurityLevel, SendDesc, SendKind, SendVarBind, V1TrapDesc, V3SendDesc,
    };
    // The engine id the persona derives: snmptrapd needs it to authenticate v3 traps.
    let engine = {
        let mut p = common::persona("edge-router");
        p.notifications.send = Vec::new();
        let h = common::Harness::with(p, &common::tree());
        hex::encode(h.agent.engine_id().expect("v3 engine"))
    };
    // A free port for snmptrapd.
    let port = std::net::UdpSocket::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let name = format!("rsh-proto-snmp-trapd-{}", std::process::id());
    let listen = format!("udp:127.0.0.1:{port}");
    // One user twice: for the agent's engine (traps) and for snmptrapd's own (informs).
    let user = "monitor SHA monitor-pass-1 AES monitor-priv-1";
    let run = format!(
        "printf 'createUser -e 0x{engine} {user}\\ncreateUser {user}\\n' > /tmp/trapd.conf \
         && exec timeout 90 snmptrapd -f -Lo -On -C -c /tmp/trapd.conf \
         --disableAuthorization=yes {listen}"
    );
    let started = Command::new("docker")
        .args([
            "run",
            "-d",
            "--name",
            &name,
            "-m",
            "128m",
            "--network",
            "host",
            "-e",
            "MIBS=",
        ])
        .arg(TRAPD_IMAGE)
        .args(["sh", "-c", &run])
        .output()
        .await
        .unwrap();
    assert!(started.status.success(), "{started:?}");
    let logs = || async {
        let out = Command::new("docker")
            .args(["logs", &name])
            .output()
            .await
            .unwrap();
        String::from_utf8_lossy(&out.stdout).into_owned() + &String::from_utf8_lossy(&out.stderr)
    };
    async fn wait_for<F, Fut>(logs: &F, done: impl Fn(&str) -> bool) -> String
    where
        F: Fn() -> Fut,
        Fut: std::future::Future<Output = String>,
    {
        let mut text = String::new();
        for _ in 0..100 {
            text = logs().await;
            if done(&text) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
        text
    }
    let ready = wait_for(&logs, |t| t.contains("NET-SNMP version")).await;
    let result = async {
        if !ready.contains("NET-SNMP version") {
            return Err(format!("snmptrapd did not start: {ready}"));
        }
        let send = |version, kind, specific: i32| SendDesc {
            to: format!("127.0.0.1:{port}").parse().unwrap(),
            version,
            community: Octets::Text("trapsink".into()),
            v3: (version == Version::V3).then(|| V3SendDesc {
                user: Octets::Text("monitor".into()),
                level: SecurityLevel::AuthPriv,
                context: Octets::default(),
                receiver_engine_id: None,
            }),
            kind,
            after_secs: 0,
            every_secs: None,
            count: None,
            trap_oid: format!("1.3.6.1.4.1.32473.0.{specific}").parse().unwrap(),
            v1: Some(V1TrapDesc {
                enterprise: "1.3.6.1.4.1.32473".parse().unwrap(),
                agent_addr: std::net::Ipv4Addr::new(198, 51, 100, 20),
                generic: 6,
                specific,
            }),
            varbinds: vec![SendVarBind {
                oid: "1.3.6.1.2.1.1.5.0".parse().unwrap(),
                raw: None,
            }],
            uptime_instance: "1.3.6.1.2.1.1.3.0".parse().unwrap(),
            trap_oid_instance: "1.3.6.1.6.3.1.1.4.1.0".parse().unwrap(),
        };
        let agent = start_shared(|p| {
            p.notifications.send = vec![
                send(Version::V1, SendKind::Trap, 11),
                send(Version::V2c, SendKind::Trap, 22),
                send(
                    Version::V2c,
                    SendKind::Inform {
                        timeout_ms: 1000,
                        retries: 3,
                    },
                    33,
                ),
                send(Version::V3, SendKind::Trap, 44),
                send(
                    Version::V3,
                    SendKind::Inform {
                        timeout_ms: 1000,
                        retries: 3,
                    },
                    55,
                ),
            ];
        })
        .await;
        let text = wait_for(&logs, |t| {
            [
                "(11)",
                ".32473.0.22",
                ".32473.0.33",
                ".32473.0.44",
                ".32473.0.55",
            ]
            .iter()
            .all(|m| t.contains(m))
        })
        .await;
        let mut acked = 0;
        for _ in 0..50 {
            acked = agent
                .agent
                .lock()
                .unwrap()
                .notification_counters()
                .informs_acknowledged;
            if acked == 2 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        Ok((text, acked))
    }
    .await;
    let _ = Command::new("docker")
        .args(["rm", "-f", &name])
        .output()
        .await;
    let (text, acked) = result.unwrap();
    for expected in [
        "Enterprise Specific Trap (11)",
        ".1.3.6.1.4.1.32473 ",
        ".1.3.6.1.6.3.1.1.4.1.0 = OID: .1.3.6.1.4.1.32473.0.22",
        ".1.3.6.1.6.3.1.1.4.1.0 = OID: .1.3.6.1.4.1.32473.0.33",
        ".1.3.6.1.6.3.1.1.4.1.0 = OID: .1.3.6.1.4.1.32473.0.44",
        ".1.3.6.1.6.3.1.1.4.1.0 = OID: .1.3.6.1.4.1.32473.0.55",
        ".1.3.6.1.2.1.1.5.0 = STRING:",
    ] {
        assert!(text.contains(expected), "missing {expected:?} in:\n{text}");
    }
    assert_eq!(acked, 2, "{text}");
}

/// The MIB reader against net-snmp's: every identifier net-snmp names from the MIB files it
/// ships resolves to the same arcs.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn container_net_snmp_mib_files_resolve_like_snmptranslate() {
    use rsh_proto_snmp::mib::{MibLimits, parse_mibs};
    if !image_present(IMAGE) {
        eprintln!("skipping: docker or image {IMAGE} not available");
        return;
    }
    const MARK: &str = "\n@@@@rsh-file ";
    let dump = "for f in /usr/share/snmp/mibs/*; do printf '\\n@@@@rsh-file %s\\n' \"$f\"; cat \"$f\"; done";
    let (ok, files, err) = in_container("mibfiles", &["sh", "-c", dump]).await;
    assert!(ok, "{err}");
    let files: Vec<(&str, &[u8])> = files
        .split(MARK)
        .filter_map(|part| part.split_once('\n'))
        .map(|(name, text)| (name, text.as_bytes()))
        .collect();
    assert!(files.len() > 30, "{}", files.len());
    let (map, report) = parse_mibs(files.iter().copied(), &MibLimits::default());

    let (ok, table, err) = in_container("mibnames", &["snmptranslate", "-m", "ALL", "-Tz"]).await;
    assert!(ok, "{err}");
    let mut compared = 0;
    let mut ambiguous = 0;
    for line in table.lines() {
        let mut parts = line.split_whitespace().map(|p| p.trim_matches('"'));
        let (Some(name), Some(oid)) = (parts.next(), parts.next()) else {
            continue;
        };
        compared += 1;
        match map.get(name) {
            Some(ours) => assert_eq!(ours.to_string(), oid, "{name}"),
            // Several modules give the bare name different identifiers: ask by module.
            None => {
                ambiguous += 1;
                assert!(
                    report.modules.iter().any(|m| map
                        .get(&format!("{m}::{name}"))
                        .is_some_and(|o| o.to_string() == oid)),
                    "{name} {oid} is unknown: {:#?}",
                    report.problems
                );
            }
        }
    }
    eprintln!(
        "{} files, {} definitions; {compared} names of snmptranslate agree, {ambiguous} of them only by module",
        files.len(),
        report.resolved,
    );
    assert!(compared > 1000, "{compared}");
    let unexplained: Vec<_> = report
        .problems
        .iter()
        .filter(|p| !p.message.contains("defined differently"))
        .collect();
    assert!(unexplained.is_empty(), "{unexplained:#?}");
}
