//! RELP against a real rsyslog with its `imrelp` input, plain and over TLS, through a restart
//! and a stop in the middle of a batch. Needs Docker and the image `tests/relp/Dockerfile`
//! builds.

mod common;

use std::collections::BTreeSet;
use std::process::Command;
use std::sync::Arc;
use std::time::Duration;

use common::T0;
use rsh_base::{Env, TestEnv};
use rsh_publish::Severity;
use rsh_publish::sink::syslog::{SyslogConfig, SyslogSink};
use rsh_publish::sink::{Batch, DeliveryItem, ItemKind, Sink};
use serde_json::{Value, json};

const IMAGE: &str = "rsh-publish-relp:1";

fn docker(args: &[&str]) -> Option<std::process::Output> {
    Command::new("docker").args(args).output().ok()
}

/// A running collector, removed when dropped. rsyslogd is started again when it exits, so that
/// it can be stopped while the container keeps its ports.
struct Collector(String);

impl Collector {
    fn start(tls: &std::path::Path) -> Self {
        let name = format!("rsh-publish-relp-{}", std::process::id());
        let mount = format!("{}:/tls:ro", tls.display());
        let config = format!(
            "{}/tests/relp/rsyslog.conf:/etc/rsyslog.conf:ro",
            env!("CARGO_MANIFEST_DIR")
        );
        let out = docker(&[
            "run",
            "-d",
            "--name",
            &name,
            "--memory",
            "256m",
            "-p",
            "127.0.0.1::2514",
            "-p",
            "127.0.0.1::2515",
            "-v",
            &mount,
            "-v",
            &config,
            "--entrypoint",
            "sh",
            IMAGE,
            "-c",
            "while true; do rsyslogd -n -i /tmp/rsyslogd.pid; sleep 0.3; done",
        ])
        .expect("docker run");
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        Self(name)
    }

    fn port(&self, inside: &str) -> u16 {
        let out = docker(&["port", &self.0, inside]).expect("docker port");
        let text = String::from_utf8_lossy(&out.stdout).into_owned();
        text.lines()
            .find_map(|l| l.trim().rsplit(':').next()?.parse().ok())
            .unwrap_or_else(|| panic!("no port: {text:?}"))
    }

    /// Ends rsyslogd; the loop starts it again.
    fn stop_rsyslog(&self) {
        docker(&["exec", &self.0, "sh", "-c", "kill $(cat /tmp/rsyslogd.pid)"]).expect("kill");
    }

    /// The `n` of every message written to the file.
    fn received(&self) -> Vec<(String, u64)> {
        let out = docker(&["exec", &self.0, "cat", "/var/log/received.log"]).expect("cat");
        String::from_utf8_lossy(&out.stdout)
            .lines()
            .map(|line| {
                let body: Value =
                    serde_json::from_str(line.get(line.find('{').expect("a JSON body")..).unwrap())
                        .unwrap_or_else(|e| panic!("{e}: {line}"));
                (
                    body["run"].as_str().unwrap().to_owned(),
                    body["n"].as_u64().unwrap(),
                )
            })
            .collect()
    }

    /// Waits until the file holds every number below `count` of `run`, and returns them as
    /// written.
    async fn wait_for(&self, run: &str, count: u64) -> Vec<u64> {
        let mut seen = Vec::new();
        for _ in 0..100 {
            seen = self
                .received()
                .into_iter()
                .filter(|(r, _)| r == run)
                .map(|(_, n)| n)
                .collect();
            if seen.iter().collect::<BTreeSet<_>>().len() as u64 == count {
                return seen;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        panic!("{run}: {} of {count} arrived", seen.len());
    }
}

impl Drop for Collector {
    fn drop(&mut self) {
        // What rsyslog had to say about a test that failed.
        if std::thread::panicking()
            && let Some(out) = docker(&["logs", "--tail", "40", &self.0])
        {
            println!("{}", String::from_utf8_lossy(&out.stderr));
        }
        let _ = docker(&["rm", "-f", &self.0]);
    }
}

/// A CA, the collector's certificate for `localhost` and a client's named `rsh-client`, in
/// `dir`; returns the CA's certificate.
fn certificates(dir: &std::path::Path) -> String {
    use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair};

    let params = |name: &str, hosts: &[&str]| {
        let mut params =
            CertificateParams::new(hosts.iter().map(|h| (*h).to_owned()).collect::<Vec<_>>())
                .unwrap();
        params.distinguished_name.push(DnType::CommonName, name);
        params
    };
    let mut ca_params = params("rsh test CA", &[]);
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let ca_key = KeyPair::generate().unwrap();
    let ca = ca_params.self_signed(&ca_key).unwrap().pem();
    let issuer = Issuer::new(ca_params, ca_key);
    std::fs::write(dir.join("ca.pem"), &ca).unwrap();
    for (name, host, cert_file, key_file) in [
        ("collector", "localhost", "cert.pem", "key.pem"),
        ("rsh-client", "rsh-client", "client.pem", "client.key"),
    ] {
        let key = KeyPair::generate().unwrap();
        let cert = params(name, &[host]).signed_by(&key, &issuer).unwrap();
        std::fs::write(dir.join(cert_file), cert.pem()).unwrap();
        std::fs::write(dir.join(key_file), key.serialize_pem()).unwrap();
    }
    ca
}

fn sink(port: u16, transport: Value) -> SyslogSink {
    let cfg: SyslogConfig = serde_json::from_value(json!({
        "name": "siem",
        "host": "127.0.0.1",
        "port": port,
        "transport": transport,
        "hostname": "decoy-gw",
        "sd_params": {},
        "body": {"type": "json"},
        "connect_timeout_ms": 3000,
        "write_timeout_ms": 3000
    }))
    .unwrap();
    let env: Arc<dyn Env> = Arc::new(TestEnv::new(T0 as u64, 3));
    SyslogSink::new(cfg, env).unwrap()
}

fn batch(run: &str, count: u64) -> Batch {
    Batch {
        id: format!("bt-{run}"),
        destination: "siem".into(),
        attempt: 1,
        items: (0..count)
            .map(|n| DeliveryItem {
                id: format!("{run}-{n}"),
                kind: ItemKind::Alert,
                severity: Some(Severity::High),
                body: json!({"run": run, "n": n}),
            })
            .collect(),
    }
}

/// Delivers, trying again as the delivery engine would.
async fn delivered(sink: &SyslogSink, batch: &Batch) -> usize {
    for attempt in 1..=40 {
        match sink.deliver(batch).await {
            Ok(_) => return attempt,
            Err(e) => {
                assert!(e.is_retryable(), "{e}");
                println!("{}: attempt {attempt}: {e}", batch.id);
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
        }
    }
    panic!("never delivered");
}

#[tokio::test(flavor = "multi_thread")]
async fn rsyslog_takes_every_message_once_it_is_counted() {
    if !docker(&["image", "inspect", IMAGE]).is_some_and(|o| o.status.success()) {
        println!("SKIPPED: docker image {IMAGE} is not present (see tests/relp/Dockerfile)");
        return;
    }
    let tls = tempfile::tempdir().unwrap();
    let ca = certificates(tls.path());
    let collector = Collector::start(tls.path());

    let plain = sink(collector.port("2514/tcp"), json!({"type": "relp"}));
    delivered(&plain, &batch("plain", 1)).await;
    assert_eq!(collector.wait_for("plain", 1).await, [0]);

    // More than a window of messages, in order and once each.
    delivered(&plain, &batch("many", 1000)).await;
    assert_eq!(
        collector.wait_for("many", 1000).await,
        (0..1000).collect::<Vec<_>>()
    );

    let transport = |identity: Option<Value>| {
        json!({
            "type": "relp_tls",
            "server_name": "localhost",
            "trust": {"builtin_roots": false, "extra_root_pems": [ca]},
            "identity": identity
        })
    };
    // Without a certificate of its own the client is refused, and nothing counts.
    let anonymous = sink(collector.port("2515/tcp"), transport(None));
    let refused = anonymous.deliver(&batch("anonymous", 3)).await.unwrap_err();
    assert!(refused.is_retryable(), "{refused}");
    let over_tls = sink(
        collector.port("2515/tcp"),
        transport(Some(json!({
            "certificate_file": tls.path().join("client.pem"),
            "key_file": tls.path().join("client.key")
        }))),
    );
    assert_eq!(delivered(&over_tls, &batch("tls", 200)).await, 1);
    assert_eq!(
        collector.wait_for("tls", 200).await,
        (0..200).collect::<Vec<_>>()
    );

    // The collector restarts between two batches: the kept connection is replaced.
    delivered(&plain, &batch("before", 5)).await;
    collector.stop_rsyslog();
    tokio::time::sleep(Duration::from_secs(2)).await;
    delivered(&plain, &batch("after", 5)).await;
    assert_eq!(collector.wait_for("before", 5).await.len(), 5);
    assert_eq!(collector.wait_for("after", 5).await.len(), 5);

    assert!(
        collector
            .received()
            .iter()
            .all(|(run, _)| run != "anonymous")
    );

    // It stops while a batch is on its way: what was not answered is sent again, so every
    // message is there at least once.
    let large = batch("during", 20_000);
    let delivering = delivered(&plain, &large);
    let stopping = async {
        // Once some of it has arrived.
        while !collector.received().iter().any(|(r, _)| r == "during") {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        collector.stop_rsyslog();
    };
    let (attempts, ()) = tokio::join!(delivering, stopping);
    let seen = collector.wait_for("during", 20_000).await;
    println!(
        "stopped mid-batch: {attempts} attempts, {} lines for 20000 messages",
        seen.len()
    );
}
