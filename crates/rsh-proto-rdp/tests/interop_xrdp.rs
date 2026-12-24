//! FreeRDP 3, rdesktop and nmap against the engine with the persona captured from xrdp 0.10.1,
//! compared with what the same programs said about the reference (`clients.json`, target
//! `gateway`). For FreeRDP and rdesktop the server's records up to the update synchronize and
//! the static channel data after it are compared too: a client's own lines do not show
//! whether the activation went as it did with the reference.
//!
//! Needs Docker and the client image of the lab reference (built by
//! `lab/refs/xrdp-0.10.1/capture/run.sh`); prints `SKIPPED` without them. TLS is rustls with a
//! self-signed certificate. The container shares the host's network to reach the engine on the
//! loopback address.

mod common;

use std::path::PathBuf;
use std::process::Command;
use std::sync::Arc;

use common::{persona, rustls_upgrader};
use rsh_base::{
    AuthDecision, AuthPolicy, BoxFuture, BoxedIo, CapturedCredential, ConnInfo, SystemEnv,
    TlsSummary, TlsUpgrader, TokenExchangeFactory, UpgradeError,
};
use rsh_proto_rdp::{RdpEvent, RdpHandler, serve_connection};
use serde_json::Value;
use tokio::net::TcpListener;

const IMAGE: &str = "rsh-proto-rdp-capture:1";

struct Refuse;

impl AuthPolicy for Refuse {
    fn check<'a>(
        &'a self,
        _conn: &'a ConnInfo,
        _service: &'a str,
        _credential: &'a CapturedCredential,
    ) -> BoxFuture<'a, AuthDecision> {
        Box::pin(async { AuthDecision::Reject })
    }

    fn known_password(&self, _: &str, _: &str, _: Option<&str>) -> Option<String> {
        None
    }
}

struct Shared<U>(Arc<U>);

impl<U: TlsUpgrader> TlsUpgrader for Shared<U> {
    fn upgrade<'a>(
        &'a self,
        io: BoxedIo,
        conn: &'a ConnInfo,
    ) -> BoxFuture<'a, Result<(BoxedIo, TlsSummary), UpgradeError>> {
        self.0.upgrade(io, conn)
    }
}

struct Handler {
    tls: Arc<common::RustlsUpgrader>,
}

impl RdpHandler for Handler {
    fn on_event(&self, _conn: &ConnInfo, _event: RdpEvent) {}
    fn tls_upgrader(&self) -> Option<Arc<dyn TlsUpgrader>> {
        Some(Arc::new(Shared(self.tls.clone())))
    }
    fn token_exchange(&self) -> Option<Arc<dyn TokenExchangeFactory>> {
        None
    }
    fn auth_policy(&self) -> Arc<dyn AuthPolicy> {
        Arc::new(Refuse)
    }
    fn server_public_key(&self, _conn: &ConnInfo) -> Option<Vec<u8>> {
        None
    }
}

fn docker_image_present() -> bool {
    Command::new("docker")
        .args(["image", "inspect", IMAGE])
        .output()
        .is_ok_and(|o| o.status.success())
}

/// What one program said, in the form `make_fixtures.py` stores for the reference.
fn verdict(facts: &Value) -> (Option<i64>, Vec<String>) {
    if let Some(run) = facts.get("rdesktop") {
        let mut lines: Vec<String> = run["output"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .filter(|l| {
                let l = l.to_ascii_lowercase();
                [
                    "connection established",
                    "disconnect",
                    "error",
                    "failed",
                    "unable",
                ]
                .iter()
                .any(|w| l.contains(w))
            })
            .map(str::to_owned)
            .collect();
        lines.sort();
        lines.dedup();
        return (run["exit"].as_i64(), lines);
    }
    if let Some(run) = facts.get("freerdp") {
        let mut lines: Vec<String> = run["output"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .filter(|l| {
                [
                    "ERRINFO",
                    "ERRCONNECT",
                    "Authentication only",
                    "disconnect",
                    "Negotiation",
                ]
                .iter()
                .any(|w| l.contains(w))
            })
            .map(|l| l.split_once("]: ").map_or(l, |(_, rest)| rest).to_owned())
            .collect();
        lines.sort();
        lines.dedup();
        return (run["exit"].as_i64(), lines);
    }
    // Without version detection the service column is nmap's name for the port number.
    let probed = facts["command"]
        .as_array()
        .is_some_and(|c| c.iter().any(|a| a == "-sV"));
    let lines = facts["output"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .filter_map(|l| {
            if l.starts_with('|') || l.starts_with("Service Info") {
                return Some(l.to_owned());
            }
            let (port, rest) = l.split_once("/tcp ")?;
            let rest = if probed {
                rest
            } else {
                rest.split_whitespace().next()?
            };
            port.chars()
                .all(|c| c.is_ascii_digit())
                .then(|| format!("PORT/tcp {rest}"))
        })
        .collect();
    (None, lines)
}

/// The TPKT and fast-path records of a server's byte stream.
fn records(mut stream: &[u8]) -> Vec<&[u8]> {
    let mut out = Vec::new();
    while stream.len() >= 4 {
        let n = match (stream[0], stream[1]) {
            (3, _) => usize::from(u16::from_be_bytes([stream[2], stream[3]])),
            (_, short) if short < 0x80 => usize::from(short),
            (_, long) => (usize::from(long & 0x7F) << 8) | usize::from(stream[2]),
        };
        if n < 2 || n > stream.len() {
            break;
        }
        out.push(&stream[..n]);
        stream = &stream[n..];
    }
    out
}

/// The data behind the `CHANNEL_PDU_HEADER` of a static channel record sent inside TLS.
fn channel_body(record: &[u8]) -> &[u8] {
    // TPKT 4, X.224 3, Send Data Indication 6, a one or two byte length, the header 8.
    let at = if record.get(13).is_some_and(|b| b & 0x80 != 0) {
        15
    } else {
        14
    };
    record.get(at + 8..).unwrap_or_default()
}

/// `activation_shape` of `make_fixtures.py`: per connection, the server's records up to the
/// update synchronize and the static channel data after it, drawing and the dynamic graphics
/// channel left out; inside TLS in hex, else their lengths.
fn activation_shape(log: &Value) -> Value {
    let entries: Vec<&Value> = log.as_array().into_iter().flatten().collect();
    let mut numbers: Vec<u64> = entries.iter().filter_map(|e| e["conn"].as_u64()).collect();
    numbers.sort_unstable();
    numbers.dedup();
    let mut out = Vec::new();
    for number in numbers {
        let mine = entries
            .iter()
            .filter(|e| e["conn"].as_u64() == Some(number));
        let tls = mine.clone().any(|e| e["tls"].as_bool() == Some(true));
        let stream: String = mine.filter_map(|e| e["s"].as_str()).collect();
        let stream = hex::decode(stream).unwrap();
        let mut synced = false;
        let mut graphics_ids = Vec::new();
        let mut got = Vec::new();
        for record in records(&stream) {
            let h = hex::encode(record);
            if synced {
                let channel_data = h.starts_with("03")
                    && h.get(14..16) == Some("68")
                    && h.get(20..24) != Some("03eb");
                if !channel_data {
                    continue;
                }
                let body = if tls { channel_body(record) } else { &[] };
                if let [first, id, ..] = *body {
                    // Create Request of the graphics channel, then what is written on it.
                    if first >> 4 == 1 && body.ends_with(b"::Graphics\0") {
                        graphics_ids.push(id);
                    } else if matches!(first >> 4, 2 | 3) && graphics_ids.contains(&id) {
                        continue;
                    }
                }
            }
            got.push(if tls {
                Value::from(h.clone())
            } else {
                Value::from(record.len())
            });
            synced |= (h.len() == 72
                && h.get(14..16) == Some("68")
                && h.get(56..58) == Some("02")
                && h.ends_with("03000000"))
                || h == "008006030000"
                || h == "00800783000000"
                || (h.starts_with("80800e") && h.len() == 28)
                || (h.starts_with("80800f") && h.len() == 30);
        }
        out.push(Value::from(got));
    }
    Value::from(out)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn freerdp_and_nmap_say_what_they_said_about_xrdp() {
    if !docker_image_present() {
        println!("SKIPPED: Docker or the image {IMAGE} is missing");
        return;
    }
    let manifest = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let capture = manifest.join("../../lab/refs/xrdp-0.10.1/capture");
    let fixtures = manifest.join("tests/fixtures/captured-xrdp-0.10.1");

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let persona = Arc::new(persona("captured-xrdp-0.10.1/persona"));
    let tls = Arc::new(rustls_upgrader().0);
    let server = tokio::spawn(async move {
        let env = Arc::new(SystemEnv::new());
        while let Ok((stream, _)) = listener.accept().await {
            let handler = Arc::new(Handler { tls: tls.clone() });
            tokio::spawn(serve_connection(
                stream,
                ConnInfo::for_test(),
                persona.clone(),
                handler,
                env.clone(),
            ));
        }
    });

    let out = std::env::temp_dir().join(format!("rsh-proto-rdp-interop-{}", std::process::id()));
    std::fs::create_dir_all(&out).unwrap();
    let mounts = [
        format!("{}:/capture:ro", capture.canonicalize().unwrap().display()),
        format!("{}:/out", out.display()),
    ];
    let name = format!("rsh-proto-rdp-interop-{port}");
    let target = format!("127.0.0.1:{port}");
    let run = tokio::task::spawn_blocking(move || {
        Command::new("docker")
            .args(["run", "--rm", "--name", &name, "--network", "host"])
            .args(["--cap-drop", "NET_RAW"])
            .args(["-v", &mounts[0], "-v", &mounts[1], IMAGE])
            .args(["python3", "-B", "/capture/capture.py"])
            .args(["--target", &target, "--out", "/out/engine.json"])
            .output()
    })
    .await
    .unwrap()
    .unwrap();
    server.abort();
    assert!(
        run.status.success(),
        "the client container failed: {}",
        String::from_utf8_lossy(&run.stderr)
    );

    let read = |path: PathBuf| -> Value {
        serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
    };
    let engine = read(out.join("engine.json"));
    let reference = read(fixtures.join("clients.json"));

    let mut compared = 0;
    let mut shapes = 0;
    let mut differences = Vec::new();
    for expected in reference.as_array().unwrap() {
        if expected["target"] != "gateway" {
            continue;
        }
        let id = expected["id"].as_str().unwrap();
        let run = engine["scenarios"]
            .as_array()
            .unwrap()
            .iter()
            .find(|s| s["id"].as_str().unwrap().replace("-127.0.0.1", "") == id)
            .unwrap_or_else(|| panic!("the client run has no {id}"));
        if let Some(want) = expected.get("server") {
            shapes += 1;
            let got = activation_shape(&run["log"]);
            if &got != want {
                differences.push(format!(
                    "{id} server records:\n  xrdp   {want}\n  engine {got}"
                ));
            }
        }
        let got = verdict(&run["facts"]);
        let want_lines: Vec<String> = expected["lines"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(Value::as_str)
            .map(str::to_owned)
            .collect();
        let want = (expected["exit"].as_i64(), want_lines);
        if got != want {
            differences.push(format!("{id}:\n  xrdp   {want:?}\n  engine {got:?}"));
        } else {
            println!("{id}: {got:?}");
        }
        compared += 1;
    }
    // The full output of both programs stays behind for a failure to be looked into.
    assert!(
        differences.is_empty(),
        "{}\nsee {}",
        differences.join("\n"),
        out.join("engine.json").display()
    );
    let _ = std::fs::remove_dir_all(&out);
    assert_eq!(
        compared, 11,
        "two nmap runs, eight FreeRDP cases and rdesktop"
    );
    assert_eq!(shapes, 9, "the server records of every real client");
}
