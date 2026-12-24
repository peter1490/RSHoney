//! The isolation of attacker requests, on the real Docker daemon: the nginx reference of the
//! lab, copied under the build directory, started for a run with no network.
//!
//! Every test skips when Docker or an image is missing; none pulls one.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;

use std::time::{Duration, Instant};
use tokio::sync::Mutex;

use rsh_lab::capture::store::Capture;
use rsh_lab::capture::tls::client_config;
use rsh_lab::isolation::{CHECKOUT_LABEL, DockerCli, Plan, RELAY_IMAGE, Route};
use rsh_lab::target::load_target;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// One stack at a time.
static ONE: Mutex<()> = Mutex::const_new(());

const NGINX: &str =
    "nginx:1.30.9-alpine@sha256:83cc137be6094da4a311e2882a048eb15d463ff06250f4c05dd611d27468bdce";

fn docker(args: &[&str]) -> Option<String> {
    let out = Command::new("docker").args(args).output().ok()?;
    out.status
        .success()
        .then(|| String::from_utf8_lossy(&out.stdout).trim().to_owned())
}

/// Holds the stack lock, or none when the test cannot run here.
fn ready() -> Option<()> {
    if docker(&["version", "--format", "{{.Server.Version}}"]).is_none() {
        eprintln!("SKIP: docker not available");
        return None;
    }
    for image in [NGINX, RELAY_IMAGE] {
        if docker(&["image", "inspect", "--format", "{{.Id}}", image]).is_none() {
            eprintln!("SKIP: image {image} not present locally");
            return None;
        }
    }
    Some(())
}

fn copy(from: &Path, to: &Path) {
    if from.is_dir() {
        std::fs::create_dir_all(to).unwrap();
        for e in std::fs::read_dir(from).unwrap() {
            let e = e.unwrap();
            copy(&e.path(), &to.join(e.file_name()));
        }
    } else {
        std::fs::create_dir_all(to.parent().unwrap()).unwrap();
        std::fs::copy(from, to).unwrap();
    }
}

/// The nginx reference of the lab, with certificates of its own, under the build directory
/// (Docker may not mount anything outside the checkout or the scratch directory).
struct LabCopy {
    root: tempfile::TempDir,
}

impl LabCopy {
    fn new() -> Self {
        let lab = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../lab");
        let root = tempfile::Builder::new()
            .prefix("rshlab-test-")
            .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
            .unwrap();
        let to = root.path().join("lab");
        for part in [
            "refs/nginx-1.30.9/compose.yaml",
            "refs/nginx-1.30.9/conf",
            "refs/nginx-1.30.9/a",
            "refs/_shared/personas",
            "refs/_shared/gateway",
        ] {
            copy(&lab.join(part), &to.join(part));
        }
        let certs = to.join("out/certs/northwind/www");
        std::fs::create_dir_all(&certs).unwrap();
        let ck =
            rcgen::generate_simple_self_signed(vec!["www.northwind-trading.example".to_owned()])
                .unwrap();
        std::fs::write(certs.join("cert.pem"), ck.cert.pem()).unwrap();
        std::fs::write(certs.join("key.pem"), ck.signing_key.serialize_pem()).unwrap();
        Self { root }
    }

    /// Gives the reference another address inside its namespace.
    fn at(self, address: &str) -> Self {
        let target = self.target();
        let text = std::fs::read_to_string(&target).unwrap();
        assert!(text.contains("server: \"10.231.1.10\""));
        let text = text.replace("server: \"10.231.1.10\"", &format!("server: \"{address}\""));
        std::fs::write(&target, text).unwrap();
        self
    }

    fn path(&self) -> PathBuf {
        std::fs::canonicalize(self.root.path()).unwrap()
    }

    fn target(&self) -> PathBuf {
        self.path().join("lab/refs/nginx-1.30.9/a/target.yaml")
    }

    /// Containers still there that this copy started.
    fn containers(&self) -> Vec<String> {
        let label = format!("label={CHECKOUT_LABEL}={}", self.path().display());
        docker(&["ps", "-a", "--filter", &label, "--format", "{{.Names}}"])
            .unwrap()
            .lines()
            .map(str::to_owned)
            .collect()
    }

    fn start(&self) -> Route {
        let target = load_target(&self.target()).unwrap();
        let cli = Arc::new(DockerCli::local().unwrap());
        let services = BTreeSet::from(["http".to_owned(), "https".to_owned()]);
        let plan = Plan::from_lab(cli.as_ref(), &self.target(), &target, &services).unwrap();
        Route::start(cli, plan, &rsh_base::SystemEnv::new()).unwrap()
    }

    /// Writes a miss export with these requests and returns (export, objects).
    fn export(&self, requests: &[(&str, Vec<u8>)]) -> (PathBuf, PathBuf) {
        let objects = self.path().join("objects");
        std::fs::create_dir_all(&objects).unwrap();
        let items: Vec<Value> = requests
            .iter()
            .enumerate()
            .map(|(i, (protocol, bytes))| {
                let sha = hex::encode(Sha256::digest(bytes));
                std::fs::write(objects.join(&sha), bytes).unwrap();
                json!({"id": format!("m{i}"), "count": 1,
                       "request": {"protocol": protocol, "request_sha256": sha}})
            })
            .collect();
        let export = self.path().join("misses.json");
        std::fs::write(&export, serde_json::to_vec(&items).unwrap()).unwrap();
        (export, objects)
    }

    fn import(&self, export: &Path, objects: &Path, out: &Path) -> Command {
        let mut c = Command::new(env!("CARGO_BIN_EXE_rsh-lab"));
        c.args(["import-misses", "--reps", "1", "--misses"])
            .arg(export)
            .arg("--objects")
            .arg(objects)
            .arg("--target")
            .arg(self.target())
            .arg("--out")
            .arg(out);
        c
    }
}

/// Waits until `done`, at most 60 s.
fn until(what: &str, mut done: impl FnMut() -> bool) {
    let end = Instant::now() + Duration::from_secs(60);
    while !done() {
        assert!(Instant::now() < end, "{what}: not after 60 s");
        std::thread::sleep(Duration::from_millis(200));
    }
}

/// A container on a routed network that holds the reference's address and answers to its
/// names, and logs every connection made to it.
struct Victim {
    network: String,
    container: String,
}

impl Victim {
    const ADDRESS: &str = "10.231.254.10";

    fn new() -> Self {
        let id = std::process::id();
        let network = format!("rshlab-test-{id}-victim");
        let container = format!("{network}-1");
        let this = Self { network, container };
        this.remove();
        docker(&[
            "network",
            "create",
            "--subnet",
            "10.231.254.0/24",
            &this.network,
        ])
        .expect("victim network");
        docker(&[
            "run",
            "-d",
            "--name",
            &this.container,
            "--network",
            &this.network,
            "--ip",
            Self::ADDRESS,
            "--network-alias",
            "web-a",
            "--network-alias",
            "www.northwind-trading.example",
            "--memory",
            "32m",
            "--ulimit",
            "core=1:1",
            "--cap-drop",
            "ALL",
            "--cap-add",
            "NET_BIND_SERVICE",
            "--entrypoint",
            "/bin/sh",
            RELAY_IMAGE,
            "-c",
            "exec socat -d -d TCP-LISTEN:80,fork,reuseaddr OPEN:/dev/null",
        ])
        .expect("victim container");
        this
    }

    fn received(&self) -> bool {
        let out = Command::new("docker")
            .args(["logs", &self.container])
            .output()
            .unwrap();
        String::from_utf8_lossy(&out.stderr).contains("accepting connection")
    }

    fn remove(&self) {
        let _ = docker(&["rm", "-f", &self.container]);
        let _ = docker(&["network", "rm", &self.network]);
    }
}

impl Drop for Victim {
    fn drop(&mut self) {
        self.remove();
    }
}

async fn get(route: &Route, request: &[u8]) -> std::io::Result<Vec<u8>> {
    let (mut s, _) = route.connect("http").await?;
    s.write_all(request).await?;
    let mut out = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        let n = tokio::time::timeout(Duration::from_secs(20), s.read(&mut buf)).await??;
        out.extend_from_slice(buf.get(..n).unwrap_or(&[]));
        if n == 0 {
            return Ok(out);
        }
    }
}

const REQUEST: &[u8] = b"GET /robots.txt HTTP/1.1\r\nHost: www.northwind-trading.example\r\n\
                         Connection: close\r\n\r\n";

/// Output of a command run in `container`; the command must succeed.
fn exec_ok(container: &str, args: &[&str]) -> String {
    let out = Command::new("docker")
        .args(["exec", container])
        .args(args)
        .output()
        .unwrap();
    assert!(out.status.success(), "{container} {args:?}: {out:?}");
    String::from_utf8_lossy(&out.stdout).into_owned()
}

/// The devices of the container's namespace: name and flags (`lo`, `UP`…).
fn links(container: &str) -> Vec<(String, Vec<String>)> {
    exec_ok(container, &["ip", "-o", "link"])
        .lines()
        .map(|line| {
            let mut parts = line.splitn(3, ": ");
            let name = parts
                .nth(1)
                .and_then(|n| n.split('@').next())
                .unwrap_or_else(|| panic!("no device name: {line}"));
            let flags = parts
                .next()
                .and_then(|r| r.strip_prefix('<'))
                .and_then(|r| r.split_once('>'))
                .unwrap_or_else(|| panic!("no flags: {line}"))
                .0;
            (
                name.to_owned(),
                flags.split(',').map(str::to_owned).collect(),
            )
        })
        .collect()
}

/// Nothing but loopback is up, has an address or appears in a route, IPv4 or IPv6. A kernel may
/// give every namespace dormant tunnel devices (`tunl0`, `sit0`…); they are accepted only
/// down, without address and without route.
fn assert_only_loopback(container: &str) {
    let devices = links(container);
    assert!(
        devices
            .iter()
            .any(|(n, f)| n == "lo" && f.contains(&"LOOPBACK".to_owned())),
        "{devices:?}"
    );
    for (name, flags) in devices.iter().filter(|(n, _)| n != "lo") {
        assert!(
            !flags.iter().any(|f| f == "UP" || f == "LOWER_UP"),
            "{container}: {name} is up: {flags:?}"
        );
    }
    for line in exec_ok(container, &["ip", "-o", "addr"]).lines() {
        let device = line.split_whitespace().nth(1);
        assert_eq!(
            device,
            Some("lo"),
            "{container}: address outside loopback: {line}"
        );
    }
    for family in ["-4", "-6"] {
        let routes = exec_ok(container, &["ip", family, "route", "show", "table", "all"]);
        for line in routes.lines().filter(|l| !l.trim().is_empty()) {
            let device = line.split_whitespace().skip_while(|w| *w != "dev").nth(1);
            assert_eq!(
                device,
                Some("lo"),
                "{container}: route outside loopback: {line}"
            );
        }
    }
    // The kernel's own tables say the same: no IPv4 route of the main table (the first line is
    // the header), and every IPv6 route and address on loopback.
    let main = exec_ok(container, &["cat", "/proc/net/route"]);
    assert_eq!(main.lines().count(), 1, "{container}: {main}");
    // A kernel without IPv6 has neither file, and nothing to reach.
    for file in ["/proc/net/ipv6_route", "/proc/net/if_inet6"] {
        let read = format!("[ ! -e {file} ] || cat {file}");
        for line in exec_ok(container, &["sh", "-c", &read]).lines() {
            assert_eq!(line.split_whitespace().last(), Some("lo"), "{file}: {line}");
        }
    }
}

/// The container holds neither `NET_ADMIN` nor `NET_RAW` (the relay: no capability at all), and
/// every attempt to bring a device up, add one, or give it an address or a route is refused.
fn assert_cannot_configure_network(container: &str, no_capability: bool) {
    const NET_ADMIN: u64 = 1 << 12;
    const NET_RAW: u64 = 1 << 13;
    let status = exec_ok(container, &["cat", "/proc/self/status"]);
    for set in ["CapPrm", "CapEff", "CapBnd", "CapAmb"] {
        let value = status
            .lines()
            .find_map(|l| l.strip_prefix(&format!("{set}:")))
            .and_then(|v| u64::from_str_radix(v.trim(), 16).ok())
            .unwrap_or_else(|| panic!("{container}: no {set}: {status}"));
        let forbidden = if no_capability {
            u64::MAX
        } else {
            NET_ADMIN | NET_RAW
        };
        assert_eq!(value & forbidden, 0, "{container}: {set} is {value:016x}");
    }
    // `not permitted` proves the refusal is the kernel's, not a command that does not exist.
    let refused = |args: &[&str], message: bool| {
        let out = Command::new("docker")
            .args(["exec", container])
            .args(args)
            .output()
            .unwrap();
        assert!(!out.status.success(), "{container} {args:?} succeeded");
        if message {
            let err = String::from_utf8_lossy(&out.stderr);
            assert!(err.contains("not permitted"), "{container} {args:?}: {err}");
        }
    };
    let devices = links(container);
    for (name, _) in devices.iter().filter(|(n, _)| n != "lo") {
        refused(&["ip", "link", "set", name, "up"], true);
        refused(&["ip", "addr", "add", "10.231.253.1/32", "dev", name], true);
    }
    refused(
        &["ip", "link", "add", "name", "rshlab0", "type", "dummy"],
        false,
    );
    refused(&["ip", "addr", "add", "10.231.253.1/32", "dev", "lo"], true);
    refused(
        &["ip", "route", "add", "10.231.254.0/24", "dev", "lo"],
        true,
    );
    assert_eq!(links(container), devices, "{container}: a device changed");
}

#[test]
fn the_requests_of_an_export_are_captured_from_a_reference_of_its_own() {
    let Some(()) = ready() else { return };
    let _one = ONE.blocking_lock();
    let lab = LabCopy::new();
    let (export, objects) = lab.export(&[
        ("http", REQUEST.to_vec()),
        (
            "http",
            b"GET /nope HTTP/1.1\r\nHost: www.northwind-trading.example\r\n\r\n".to_vec(),
        ),
        (
            "https",
            b"GET /robots.txt HTTP/1.0\r\nHost: www.northwind-trading.example\r\n\r\n".to_vec(),
        ),
    ]);
    let out = lab.path().join("out");
    let done = lab.import(&export, &objects, &out).output().unwrap();
    assert!(
        done.status.success(),
        "{}",
        String::from_utf8_lossy(&done.stderr)
    );
    let report: Value =
        serde_json::from_slice(&std::fs::read(out.join("import-report.json")).unwrap()).unwrap();
    assert_eq!(report["verified"]["image"], NGINX);
    assert_eq!(report["verified"]["addresses"]["http"], "10.231.1.10:80");
    assert_eq!(report["verified"]["client"], "10.231.1.2");
    let dir = PathBuf::from(report["capture"].as_str().unwrap());
    let got = Capture::load(&dir).unwrap();
    assert_eq!(got.runs.len(), 3);
    let mut answers: Vec<String> = got
        .runs
        .iter()
        .map(|r| {
            let rx = got.blob(&r.rx).unwrap();
            let line = String::from_utf8_lossy(&rx);
            format!("{} {}", line.lines().next().unwrap_or(""), r.outcome.kind)
        })
        .collect();
    answers.sort();
    // The closed connections are seen as closed, the kept one as open.
    assert_eq!(
        answers,
        [
            "HTTP/1.1 200 OK fin",
            "HTTP/1.1 200 OK fin",
            "HTTP/1.1 404 Not Found open",
        ]
    );
    until("removed", || lab.containers().is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn whatever_happens_to_the_reference_the_requests_have_nowhere_to_go() {
    let Some(()) = ready() else { return };
    let _one = ONE.lock().await;
    // The permissive TLS client is not needed here, but its provider is the process's.
    let _ = client_config(&Default::default());
    // The victim holds, outside, the very address the reference has inside.
    let lab = LabCopy::new().at(Victim::ADDRESS);
    let victim = Victim::new();
    let route = tokio::task::block_in_place(|| lab.start());
    let verified = route.verified();
    let [netns, reference, relay] = verified.containers.clone();
    route.check().unwrap();
    let answer = get(&route, REQUEST).await.unwrap();
    assert!(answer.starts_with(b"HTTP/1.1 200"), "{answer:?}");

    // There is no network: nothing but loopback is up, addressed or routed, and neither the
    // relay nor the reference may change that.
    for (container, no_capability) in [(&relay, true), (&reference, false)] {
        assert_only_loopback(container);
        assert_cannot_configure_network(container, no_capability);
        assert_only_loopback(container);
    }
    let exec = |args: &[&str]| {
        Command::new("docker")
            .args(["exec", &relay])
            .args(args)
            .output()
            .unwrap()
    };
    let reach = exec(&[
        "socat",
        "-T2",
        "/dev/null",
        "TCP4:10.231.254.1:80,connect-timeout=3",
    ]);
    assert!(
        String::from_utf8_lossy(&reach.stderr).contains("Network unreachable"),
        "{reach:?}"
    );

    // Attached to a routed network: Docker refuses, for each of the three.
    for container in [&netns, &reference, &relay] {
        for network in [victim.network.as_str(), "bridge"] {
            assert!(
                docker(&["network", "connect", network, container]).is_none(),
                "{container} attached to {network}"
            );
        }
    }
    route.check().unwrap();

    // The reference stopped: the run ends, and a request sent anyway is refused inside.
    docker(&["stop", "-t", "1", &reference]).unwrap();
    let e = route.check().unwrap_err().to_string();
    assert!(e.contains("refusing to send"), "{e}");
    let e = get(&route, REQUEST).await.unwrap_err();
    assert_eq!(e.kind(), std::io::ErrorKind::ConnectionRefused, "{e}");

    // Replaced under its own name, in the same namespace: not the one that was verified.
    let label = format!("{CHECKOUT_LABEL}={}", lab.path().display());
    until("the reference is gone", || {
        docker(&["inspect", &reference]).is_none()
    });
    let network = format!("container:{netns}");
    docker(&[
        "run",
        "-d",
        "--rm",
        "--name",
        &reference,
        "--label",
        &label,
        "--network",
        &network,
        "--memory",
        "32m",
        "--ulimit",
        "core=1:1",
        "--entrypoint",
        "/bin/sleep",
        RELAY_IMAGE,
        "60",
    ])
    .unwrap();
    let e = route.check().unwrap_err().to_string();
    assert!(e.contains("refusing to send"), "{e}");
    assert!(!victim.received(), "the victim was reached");
    // The victim does log what reaches it.
    let _ = docker(&[
        "exec",
        &victim.container,
        "socat",
        "-T1",
        "/dev/null",
        "TCP4:127.0.0.1:80",
    ]);
    until("the victim's log", || victim.received());

    drop(route);
    until("removed", || lab.containers().is_empty());
}

#[test]
fn a_run_killed_in_the_middle_leaves_nothing_behind() {
    let Some(()) = ready() else { return };
    let _one = ONE.blocking_lock();
    let lab = LabCopy::new();
    let requests: Vec<(&str, Vec<u8>)> = (0..300)
        .map(|i| {
            let r = format!("GET /{i} HTTP/1.1\r\nHost: www.northwind-trading.example\r\n\r\n");
            ("http", r.into_bytes())
        })
        .collect();
    let (export, objects) = lab.export(&requests);
    let out = lab.path().join("out");
    let mut child = lab
        .import(&export, &objects, &out)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    // Until requests are on their way.
    until("the reference runs", || lab.containers().len() == 3);
    until("the capture started", || {
        std::fs::read_dir(out.join("captures")).is_ok_and(|mut d| d.next().is_some())
    });
    assert!(child.try_wait().unwrap().is_none(), "ended already");
    child.kill().unwrap();
    child.wait().unwrap();
    until("nothing left", || lab.containers().is_empty());
}
