//! Running a real strongSwan initiator in a container against the responder on a UDP socket.
//!
//! On Linux every run gets its own `--internal` Docker network: the responder binds the
//! network's gateway address (reachable from the host and from that network only) and the
//! initiator container joins it, with `NET_ADMIN` in its own network namespace. Elsewhere
//! (Docker Desktop) the responder binds the loopback and the container calls
//! `host.docker.internal`; a container that cannot reach it makes the test skip.

use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};
use std::process::Stdio;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use rsh_base::{AuthPolicy, Env, SystemEnv};
use rsh_proto_ike::{CollectingObserver, IkeEvent, IkePersona, Limits, Responder, ResponderConfig};
use tokio::process::Command;
use tokio::sync::{Mutex, MutexGuard, OnceCell};

use crate::driver;
use crate::support::vendor_table;

pub const IMAGE: &str = "rsh-proto-ike-strongswan:1";
/// The initiator script; passed as the container's command, so the image only has to hold
/// strongSwan.
const SCRIPT: &str = include_str!("../interop/initiate.sh");
/// One container stack at a time, whatever the test threads do.
static ONE_STACK: Mutex<()> = Mutex::const_new(());
static SEQUENCE: AtomicUsize = AtomicUsize::new(0);

fn next_name(kind: &str) -> String {
    format!(
        "rsh-proto-ike-{kind}-{}-{}",
        std::process::id(),
        SEQUENCE.fetch_add(1, Ordering::Relaxed)
    )
}

fn docker_ok(args: &[&str]) -> bool {
    std::process::Command::new("docker")
        .args(args)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

/// Where the responder listens and how the container gets there. Removes its network when
/// dropped.
pub struct Net {
    network: Option<String>,
    /// The address the responder binds.
    pub bind: IpAddr,
    _stack: MutexGuard<'static, ()>,
}

impl Net {
    /// `None` when Docker or the image is missing: the test skips.
    pub async fn new() -> Option<Net> {
        if !docker_ok(&["image", "inspect", IMAGE]) {
            eprintln!("skipping: docker or image {IMAGE} not available");
            return None;
        }
        let stack = ONE_STACK.lock().await;
        if !cfg!(target_os = "linux") {
            return Some(Net {
                network: None,
                bind: "127.0.0.1".parse().unwrap(),
                _stack: stack,
            });
        }
        let name = next_name("net");
        assert!(
            docker_ok(&["network", "create", "--internal", &name]),
            "cannot create the docker network {name}"
        );
        let out = std::process::Command::new("docker")
            .args([
                "network",
                "inspect",
                "-f",
                "{{(index .IPAM.Config 0).Gateway}}",
                &name,
            ])
            .output()
            .expect("docker network inspect");
        let gateway = String::from_utf8_lossy(&out.stdout).trim().to_owned();
        let net = Net {
            network: Some(name),
            bind: gateway.parse().expect("gateway address"),
            _stack: stack,
        };
        Some(net)
    }

    /// The address of the responder as the container writes it.
    fn remote(&self) -> String {
        match self.network {
            Some(_) => self.bind.to_string(),
            None => "host.docker.internal".to_owned(),
        }
    }
}

impl Drop for Net {
    fn drop(&mut self) {
        if let Some(name) = &self.network {
            docker_ok(&["network", "rm", name]);
        }
    }
}

/// One initiation.
pub struct Initiation {
    pub persona: IkePersona,
    /// `swanctl.conf` with `{addr}` and `{port}` standing for the responder.
    pub swanctl: String,
    /// Extra lines of the `charon {}` section of `strongswan.conf`.
    pub charon: String,
    /// Files written before charon starts: path under `/etc/swanctl`, content.
    pub files: Vec<(String, String)>,
    /// Call the responder's NAT-T socket on UDP port 4500 (which needs no privilege) rather
    /// than its IKE socket on an ephemeral port.
    pub to_port_4500: bool,
    pub auth: Arc<dyn AuthPolicy>,
}

impl Initiation {
    pub fn new(persona: IkePersona, swanctl: String) -> Self {
        Initiation {
            persona,
            swanctl,
            charon: String::new(),
            files: Vec::new(),
            to_port_4500: false,
            auth: Arc::new(rsh_base::RejectAll),
        }
    }
}

pub struct Outcome {
    /// Everything strongSwan printed.
    pub log: String,
    pub events: Vec<IkeEvent>,
}

impl Outcome {
    /// The log, for assertion messages.
    pub fn show(&self) -> String {
        format!("{}\n{:#?}", self.log, self.events)
    }
}

/// Runs one strongSwan initiation against a fresh responder. `None` when the container cannot
/// reach the responder at all on a platform where that is allowed to happen.
pub async fn run(net: &Net, case: Initiation) -> Option<Outcome> {
    let ip = net.bind;
    let port_4500 = if case.to_port_4500 { 4500 } else { 0 };
    let (ike, natt) = driver::bind(SocketAddr::new(ip, 0), SocketAddr::new(ip, port_4500))
        .await
        .expect("bind the responder sockets");
    let ike_port = ike.local_addr().unwrap().port();
    let natt_port = natt.local_addr().unwrap().port();
    let config = ResponderConfig {
        decoy_id: "interop".into(),
        nat_t_ports: vec![natt_port],
        limits: Limits::default(),
        vendor_ids: vendor_table(),
    };
    let env: Arc<dyn Env> = Arc::new(SystemEnv::new());
    let obs = Arc::new(CollectingObserver::new());
    let responder = Responder::new(
        Arc::new(case.persona),
        config,
        Arc::clone(&env),
        Arc::clone(&case.auth),
        obs.clone(),
    )
    .expect("responder");
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
    let task = tokio::spawn(driver::run(
        responder,
        case.auth,
        env,
        ike,
        natt,
        async move {
            let _ = stop_rx.await;
        },
    ));

    let remote_port = if case.to_port_4500 {
        natt_port
    } else {
        ike_port
    };
    let swanctl = case
        .swanctl
        .replace("{addr}", &net.remote())
        .replace("{port}", &remote_port.to_string());
    let mut setup = String::new();
    for (path, content) in &case.files {
        setup.push_str(&format!(
            "mkdir -p \"$(dirname /etc/swanctl/{path})\"\ncat > /etc/swanctl/{path} <<'RSH_EOF'\n{}\nRSH_EOF\n",
            content.trim_end()
        ));
    }
    let name = next_name("swan");
    let mut args: Vec<String> = [
        "run",
        "--rm",
        "--name",
        &name,
        "--cap-add",
        "NET_ADMIN",
        "--memory",
        "256m",
        "--entrypoint",
        "sh",
    ]
    .iter()
    .map(|s| (*s).to_owned())
    .collect();
    match &net.network {
        Some(network) => args.extend(["--network".to_owned(), network.clone()]),
        None => args.extend([
            "--add-host".to_owned(),
            "host.docker.internal:host-gateway".to_owned(),
        ]),
    }
    for (var, value) in [
        ("SWANCTL_CONF", &swanctl),
        ("CHARON_EXTRA", &case.charon),
        ("SETUP", &setup),
    ] {
        args.push("-e".to_owned());
        args.push(format!("{var}={value}"));
    }
    args.extend([IMAGE.to_owned(), "-c".to_owned(), SCRIPT.to_owned()]);
    let run = Command::new("docker")
        .args(&args)
        .kill_on_drop(true)
        .output();
    let out = tokio::time::timeout(Duration::from_secs(90), run).await;
    let _ = Command::new("docker")
        .args(["rm", "-f", &name])
        .output()
        .await;
    // Let the last datagrams of the initiator be handled before the responder stops.
    tokio::time::sleep(Duration::from_millis(100)).await;
    let _ = stop_tx.send(());
    let _ = task.await;
    let out = out
        .expect("strongSwan finished in time")
        .expect("docker run");
    let log = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let events = obs.take();
    if events.is_empty() {
        assert!(
            net.network.is_none(),
            "strongSwan did not reach the responder at {ip}:{remote_port} (host firewall?)\n{log}"
        );
        eprintln!(
            "skipping: the container did not reach the responder on the host loopback\n{log}"
        );
        return None;
    }
    Some(Outcome { log, events })
}

/// Test certificates made once by strongSwan's own `pki`, by file name.
static PKI: OnceCell<BTreeMap<String, String>> = OnceCell::const_new();

/// `ca` (RSA) signs `rsa`, `ec256`, `ec384`, `ec521`, `expired` and the intermediate `int`,
/// which signs `chain`; `rogueca` signs `rogue`. Each name has `<name>.key` and `<name>.crt`.
/// Leaves carry the subject alternative name `alice@example.test`.
pub async fn pki() -> &'static BTreeMap<String, String> {
    PKI.get_or_init(|| async {
        let script = r#"
set -e
cd /tmp
gen() { pki --gen --type "$2" --size "$3" --outform pem > "$1.key"; }
san=alice@example.test
leaf() { # name issuer [extra pki --issue options]
  n=$1; i=$2; shift 2
  pki --pub --in "$n.key" | pki --issue --cacert "$i.crt" --cakey "$i.key" \
    --dn "O=rsh test, CN=$n" --san "$san" --outform pem "$@" > "$n.crt"
}
gen ca rsa 2048
pki --self --ca --lifetime 3650 --in ca.key --dn "O=rsh test, CN=rsh test CA" --outform pem > ca.crt
gen rogueca rsa 2048
pki --self --ca --lifetime 3650 --in rogueca.key --dn "O=rsh test, CN=rsh rogue CA" --outform pem > rogueca.crt
gen int ecdsa 384
leaf int ca --ca --lifetime 365
gen rsa rsa 2048;      leaf rsa ca --lifetime 100
gen ec256 ecdsa 256;   leaf ec256 ca --lifetime 100
gen ec384 ecdsa 384;   leaf ec384 ca --lifetime 100
gen ec521 ecdsa 521;   leaf ec521 ca --lifetime 100
gen chain ecdsa 256;   leaf chain int --lifetime 100
gen rogue ecdsa 256;   leaf rogue rogueca --lifetime 100
gen expired ecdsa 256; leaf expired ca --dateform "%d.%m.%Y" --not-before 01.01.2001 --not-after 01.01.2002
for f in *.key *.crt; do echo "=== $f"; cat "$f"; done
"#;
        let out = Command::new("docker")
            .args([
                "run",
                "--rm",
                "--network",
                "none",
                "--name",
                &next_name("pki"),
                "--entrypoint",
                "sh",
                IMAGE,
                "-c",
                script,
            ])
            .output()
            .await
            .expect("docker run pki");
        assert!(
            out.status.success(),
            "pki failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let text = String::from_utf8(out.stdout).expect("PEM output");
        text.split("=== ")
            .filter_map(|block| block.split_once('\n'))
            .map(|(name, pem)| (name.to_owned(), pem.to_owned()))
            .collect()
    })
    .await
}

/// The DER bytes of a PEM certificate.
pub fn der(pem: &str) -> Vec<u8> {
    use base64::Engine;
    let body: String = pem.lines().filter(|l| !l.starts_with("-----")).collect();
    base64::engine::general_purpose::STANDARD
        .decode(body)
        .expect("PEM body")
}
