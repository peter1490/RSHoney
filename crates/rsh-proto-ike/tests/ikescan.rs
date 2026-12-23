//! Runs ike-scan against the engine with the captured strongSwan persona and compares what it
//! prints with what it printed about the reference: fingerprint, notifications, the aggressive
//! mode hash and its cracking, and the retransmission backoff verdict. The reference's output is
//! in `fixtures/captured-strongswan-6.0.1/ikescan/`, taken by
//! `lab/refs/strongswan-6.0.1/capture/ikescan.sh` from the same `cases.tsv`.
//!
//! The container test needs Linux, Docker and the client image of that reference; without them
//! it prints `SKIPPED` and the reason:
//!
//! ```text
//! docker build -t rsh-proto-ike-capture:1 lab/refs/strongswan-6.0.1/client
//! ```

#[path = "../examples/support/driver.rs"]
mod driver;

use std::net::{IpAddr, SocketAddr};
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;

use rsh_base::{Env, RejectAll, SystemEnv};
use rsh_proto_ike::{CollectingObserver, IkePersona, Limits, Responder, ResponderConfig};
use tokio::process::Command;

const IMAGE: &str = "rsh-proto-ike-capture:1";
/// The reference's address, as the captured outputs have it.
const TARGET: &str = "10.231.24.10";
/// Largest difference between a retransmission delay ike-scan measured about the engine and
/// the one it measured about the reference.
const DELTA_TOLERANCE_S: f64 = 0.5;
/// The aggressive-mode offer that the reference answers.
const AGGRESSIVE: &str =
    "--aggressive --id=northwind-partners --idtype=11 --trans=7/256,2,1,14 --dhgroup=14";

fn fixture(name: &str) -> String {
    let path = format!(
        "{}/tests/fixtures/captured-strongswan-6.0.1/{name}",
        env!("CARGO_MANIFEST_DIR")
    );
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path}: {e}"))
}

/// `(name, arguments)` of every case.
fn cases() -> Vec<(String, Vec<String>)> {
    fixture("ikescan/cases.tsv")
        .lines()
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(|l| {
            let (name, args) = l.split_once('\t').expect("name<TAB>arguments");
            (
                name.to_owned(),
                args.split_whitespace().map(str::to_owned).collect(),
            )
        })
        .collect()
}

/// An output with everything that differs between two runs against the same responder taken
/// out: the address, cookies, message identifiers, the hash, run times and receive times. The
/// retransmission delays are kept apart, to be compared within a tolerance.
struct Printed {
    lines: Vec<String>,
    deltas: Vec<f64>,
}

/// Replaces the `len` hex digits after `key` by `X`, unless they are all zero.
fn mask(line: &str, key: &str, len: usize) -> String {
    let Some(at) = line.find(key).map(|i| i + key.len()) else {
        return line.to_owned();
    };
    match line.get(at..at + len) {
        Some(v) if v.chars().all(|c| c.is_ascii_hexdigit()) && v.chars().any(|c| c != '0') => {
            format!("{}X{}", &line[..at], &line[at + len..])
        }
        _ => line.to_owned(),
    }
}

fn normalise(text: &str, target: &str) -> Printed {
    let mut lines = Vec::new();
    let mut deltas = Vec::new();
    for line in text.lines() {
        // A row of the backoff table: address, packet number, receive time, delay.
        let f: Vec<&str> = line.split('\t').filter(|s| !s.is_empty()).collect();
        if let [address, number, time, delta] = f.as_slice()
            && *address == target
            && number.parse::<u32>().is_ok()
            && time.parse::<f64>().is_ok()
            && let Ok(delta) = delta.parse::<f64>()
        {
            deltas.push(delta);
            lines.push(format!("TARGET\t{number}\tTIME\tDELTA"));
            continue;
        }
        let mut l = line.replace(target, "TARGET");
        l = mask(&l, "CKY-R=", 16);
        l = mask(&l, "msgid=", 8);
        l = mask(&l, "SHA1 hash ", 40);
        // "... 1 hosts scanned in 0.012 seconds (83.75 hosts/sec).  0 returned ..."
        if let (Some(a), Some(b)) = (l.find(" scanned in "), l.find("hosts/sec)")) {
            l = format!("{} scanned{}", &l[..a], &l[b + "hosts/sec)".len()..]);
        }
        // "Ending psk-crack: 3 iterations in 0.000 seconds (...)"
        if l.starts_with("Ending psk-crack:")
            && let Some(a) = l.find(" in ")
        {
            l.truncate(a);
        }
        lines.push(l);
    }
    Printed { lines, deltas }
}

/// Every way `engine` differs from `reference`.
fn differences(reference: &Printed, engine: &Printed) -> Vec<String> {
    let mut out = Vec::new();
    if reference.lines != engine.lines {
        out.push(format!(
            "reference:\n{}\nengine:\n{}",
            reference.lines.join("\n"),
            engine.lines.join("\n")
        ));
    }
    let close = reference.deltas.len() == engine.deltas.len()
        && reference
            .deltas
            .iter()
            .zip(&engine.deltas)
            .all(|(a, b)| (a - b).abs() <= DELTA_TOLERANCE_S);
    if !close {
        out.push(format!(
            "retransmission delays: reference {:?}, engine {:?}",
            reference.deltas, engine.deltas
        ));
    }
    out
}

#[test]
fn the_comparison_hides_only_what_differs_between_runs() {
    let a = "10.231.24.10\tMain Mode Handshake returned\n\tHDR=(CKY-R=0d38f62207b4b383, msgid=bb62f201)\n\
             10.231.24.10\t1\t1798062970.035879\t0.000000\n10.231.24.10\t2\t1798062974.034777\t3.998898\n\
             Ending ike-scan 1.9.6: 1 hosts scanned in 0.012 seconds (83.75 hosts/sec).  1 returned handshake";
    let same = a
        .replace("10.231.24.10", "172.20.0.1")
        .replace("0d38f62207b4b383", "1111111111111111")
        .replace("bb62f201", "00000001")
        .replace("3.998898", "4.100000")
        .replace("0.012 seconds (83.75", "9.000 seconds (0.11");
    let reference = normalise(a, TARGET);
    assert!(differences(&reference, &normalise(&same, "172.20.0.1")).is_empty());

    for changed in [
        a.replace("Main Mode", "Aggressive Mode"),
        a.replace("0d38f62207b4b383", "0000000000000000"),
        a.replace("3.998898", "5.000000"),
        a.replace("1 returned handshake", "0 returned handshake"),
        format!("{a}\n10.231.24.10\t3\t1798062981.239220\t7.204443"),
    ] {
        assert!(
            !differences(&reference, &normalise(&changed, TARGET)).is_empty(),
            "not noticed:\n{changed}"
        );
    }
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

/// An `--internal` network of this test's own, removed when dropped.
struct Net {
    name: String,
    gateway: IpAddr,
}

impl Net {
    fn new() -> Net {
        let name = format!("rsh-proto-ike-ikescan-{}", std::process::id());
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
        let gateway = String::from_utf8_lossy(&out.stdout)
            .trim()
            .parse()
            .expect("gateway address");
        Net { name, gateway }
    }

    /// Runs one command in a client container on the network and returns what it printed.
    async fn client(&self, case: &str, command: &[String]) -> String {
        let container = format!("{}-{case}", self.name);
        let run = Command::new("docker")
            .args(["run", "--rm", "--name", &container, "--network", &self.name])
            .arg(IMAGE)
            .args(command)
            .stdin(Stdio::null())
            .kill_on_drop(true)
            .output();
        let Ok(out) = tokio::time::timeout(Duration::from_secs(150), run).await else {
            docker_ok(&["rm", "-f", &container]);
            panic!("{case}: the client did not finish");
        };
        let out = out.expect("docker run");
        let mut text = String::from_utf8_lossy(&out.stdout).into_owned();
        text.push_str(&String::from_utf8_lossy(&out.stderr));
        text
    }
}

impl Drop for Net {
    fn drop(&mut self) {
        docker_ok(&["network", "rm", &self.name]);
    }
}

/// Runs one command against a responder of its own, so that no half-open SA of an earlier case
/// counts (the reference was asked from an address of its own for the same reason).
async fn against_engine(net: &Net, case: &str, command: impl Fn(u16) -> Vec<String>) -> String {
    let persona: IkePersona =
        serde_yaml_ng::from_str(&fixture("persona.yaml")).expect("captured persona");
    let any = SocketAddr::new(net.gateway, 0);
    let (ike, natt) = driver::bind(any, any)
        .await
        .expect("bind the responder sockets");
    let port = ike.local_addr().expect("IKE address").port();
    let config = ResponderConfig {
        decoy_id: "ikescan".into(),
        nat_t_ports: vec![natt.local_addr().expect("NAT-T address").port()],
        limits: Limits::default(),
        vendor_ids: Default::default(),
    };
    let env: Arc<dyn Env> = Arc::new(SystemEnv::new());
    let auth = Arc::new(RejectAll);
    let responder = Responder::new(
        Arc::new(persona),
        config,
        Arc::clone(&env),
        auth.clone(),
        Arc::new(CollectingObserver::new()),
    )
    .expect("responder");
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
    let task = tokio::spawn(driver::run(responder, auth, env, ike, natt, async move {
        let _ = stop_rx.await;
    }));
    let text = net.client(case, &command(port)).await;
    let _ = stop_tx.send(());
    task.await.expect("driver task").expect("driver");
    text
}

#[tokio::test(flavor = "multi_thread")]
async fn ike_scan_prints_the_same_about_the_engine_as_about_the_reference() {
    if !cfg!(target_os = "linux") {
        eprintln!("SKIPPED: ike-scan comparison needs a Linux Docker bridge");
        return;
    }
    if !docker_ok(&["image", "inspect", IMAGE]) {
        eprintln!("SKIPPED: docker or image {IMAGE} not available");
        return;
    }
    let net = Net::new();
    let gateway = net.gateway.to_string();

    // The comparison means something only with the same tool.
    let version = net
        .client("version", &["ike-scan".into(), "--version".into()])
        .await;
    assert!(
        fixture("ikescan/version.txt").starts_with(&version),
        "another ike-scan than the captured one:\n{version}"
    );

    let mut failures = Vec::new();
    let all = cases();
    assert_eq!(all.len(), 10, "cases.tsv");
    for (name, args) in all {
        let engine = against_engine(&net, &name, |port| {
            let mut c = vec!["ike-scan".to_owned()];
            c.extend(args.iter().cloned());
            c.push(format!("--dport={port}"));
            c.push(gateway.clone());
            c
        })
        .await;
        let reference = fixture(&format!("ikescan/{name}.txt"));
        let found = differences(
            &normalise(&reference, TARGET),
            &normalise(&engine, &gateway),
        );
        eprintln!(
            "ike-scan {name}: {}",
            if found.is_empty() { "same" } else { "DIFFERS" }
        );
        for d in found {
            failures.push(format!("{name}: {d}"));
        }
    }

    // The pre-shared key is recovered from the engine's hash as from the reference's.
    let engine = against_engine(&net, "psk-crack", |port| {
        vec![
            "sh".to_owned(),
            "-c".to_owned(),
            format!(
                "ike-scan {AGGRESSIVE} --pskcrack=/tmp/hash --dport={port} {gateway} >/dev/null 2>&1
                 printf 'password\\nNorthwind\\npartners2019\\n' >/tmp/words
                 psk-crack -d /tmp/words /tmp/hash 2>&1"
            ),
        ]
    })
    .await;
    let reference = fixture("ikescan/psk-crack.txt");
    assert!(reference.contains("key \"partners2019\" matches"));
    let found = differences(
        &normalise(&reference, TARGET),
        &normalise(&engine, &gateway),
    );
    eprintln!(
        "ike-scan psk-crack: {}",
        if found.is_empty() { "same" } else { "DIFFERS" }
    );
    for d in found {
        failures.push(format!("psk-crack: {d}"));
    }

    assert!(failures.is_empty(), "{}", failures.join("\n\n"));
}
