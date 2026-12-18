//! Interoperability with the net-snmp command-line tools: full walks over v2c and v3
//! (auth+priv) against the agent on a loopback UDP socket, compared with the tree.
//!
//! Skips cleanly when the tools are missing. The optional container part (SHA-2 / AES-256
//! users, which older local tools lack) runs only when the image `rsh-proto-snmp-netsnmp:1`
//! is already present: the test never pulls or builds images.

mod common;

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;

use common::*;
use rsh_base::{Env, SystemEnv};
use rsh_proto_snmp::import::import_walk;
use rsh_proto_snmp::persona::BucketDesc;
use rsh_proto_snmp::store::{InstanceDesc, instance_value};
use rsh_proto_snmp::{
    AgentConfig, CollectingObserver, ObjectStore, Oid, SnmpAgent, SnmpEvent, TreeDescriptor, Value,
};
use tokio::net::UdpSocket;
use tokio::process::Command;
use tokio::sync::oneshot;

const IMAGE: &str = "rsh-proto-snmp-netsnmp:1";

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
    let have_image = std::process::Command::new("docker")
        .args(["image", "inspect", IMAGE])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false);
    if !have_image {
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
    // Docker Desktop forwards host.docker.internal to the host's loopback.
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
    let target = format!("udp:host.docker.internal:{port}");
    for (user, _, a, _, x) in users {
        let (apw, xpw) = if user == "modern" {
            ("modern-pass-1".to_string(), "modern-priv-1".to_string())
        } else {
            (format!("{user}-auth-pass"), format!("{user}-priv-pass"))
        };
        let name = format!("rsh-proto-snmp-interop-{}-{user}", std::process::id());
        let out = Command::new("docker")
            .args([
                "run",
                "--rm",
                "--name",
                &name,
                "-e",
                "MIBS=",
                "--add-host",
                "host.docker.internal:host-gateway",
                IMAGE,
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
            ])
            .output()
            .await
            .unwrap();
        let _ = Command::new("docker")
            .args(["rm", "-f", &name])
            .output()
            .await;
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        if !out.status.success()
            && (stderr.contains("Timeout") || stderr.contains("No Response"))
            && user == "modern"
        {
            eprintln!("skipping: container cannot reach the host loopback ({stderr})");
            agent.shutdown().await;
            return;
        }
        assert!(out.status.success(), "{user}: {stderr}");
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
