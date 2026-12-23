//! The unmodified client programs of the lab reference (FreeTDS `tsql` and unixODBC, python-tds,
//! impacket's `mssqlclient`, nmap's scripts and version detection, go-sqlcmd) against the engine
//! serving the captured Babelfish persona: each has to print what it printed against the
//! reference. The scenarios are `lab/refs/babelfish-5.4.0/capture/clients.py`, the expected
//! output is `tests/fixtures/captured-babelfish-5.4.0/captures/client_*.json`.
//!
//! Skips when the client image of the lab reference is not there (it is built by the reference's
//! `capture/run.sh`, with network access); `go-sqlcmd` scenarios also need the binary that script
//! leaves in `lab/out/cache`.

mod common;

use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;

use common::{env, services};
use rsh_base::{AuthDecision, AuthPolicy, BoxFuture, CapturedCredential, CapturedSecret, ConnInfo};
use rsh_proto_tds::{RecordedResponder, TdsPersona, serve_connection};
use serde_json::Value;
use tokio::net::TcpListener;

const IMAGE: &str = "rshlab/babelfish-client:trixie-20261123";

struct LabAuth;

impl AuthPolicy for LabAuth {
    fn check<'a>(
        &'a self,
        _conn: &'a ConnInfo,
        _service: &'a str,
        credential: &'a CapturedCredential,
    ) -> BoxFuture<'a, AuthDecision> {
        let password = match &credential.secret {
            CapturedSecret::Plaintext { password } => password.as_str(),
            _ => "",
        };
        let ok = credential
            .username
            .as_deref()
            .is_some_and(|u| u.eq_ignore_ascii_case("babelfish_user"))
            && password == "LabTds-2026";
        Box::pin(async move {
            if ok {
                AuthDecision::Accept {
                    principal: "babelfish_user".into(),
                }
            } else {
                AuthDecision::Reject
            }
        })
    }

    fn known_password(&self, _: &str, _: &str, _: Option<&str>) -> Option<String> {
        None
    }
}

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/captured-babelfish-5.4.0")
}

fn read(path: PathBuf) -> String {
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

fn run_docker(args: &[&str]) -> Option<String> {
    let out = std::process::Command::new("docker")
        .args(args)
        .stderr(Stdio::null())
        .output()
        .ok()?;
    out.status
        .success()
        .then(|| String::from_utf8_lossy(&out.stdout).trim().to_owned())
}

/// The address of the host on Docker's default bridge: containers reach the engine there.
fn bridge_gateway() -> Option<String> {
    run_docker(&[
        "network",
        "inspect",
        "bridge",
        "-f",
        "{{(index .IPAM.Config 0).Gateway}}",
    ])
    .filter(|a| !a.is_empty())
}

/// Takes out what differs from one run of nmap to the next: the clock, the durations and the
/// order in which scripts that ran at the same time report.
fn steady(text: &str) -> String {
    let mut lines = Vec::new();
    for line in text.lines() {
        let line = if line.starts_with("Starting Nmap") {
            "Starting Nmap"
        } else if line.starts_with("Host is up") {
            "Host is up"
        } else if line.starts_with("Nmap done:") {
            "Nmap done"
        } else {
            line
        };
        let mut line = line.to_owned();
        for field in ["%D=", "%Time="] {
            if let Some(at) = line.find(field) {
                let from = at + field.len();
                let to = line
                    .get(from..)
                    .and_then(|rest| rest.find('%'))
                    .map_or(line.len(), |n| from + n);
                line.replace_range(from..to, "*");
            }
        }
        lines.push(line);
    }
    for block in lines.chunk_by_mut(|a, b| a.starts_with("|_") && b.starts_with("|_")) {
        block.sort_unstable();
    }
    lines.join("\n")
}

struct Outcome {
    exit: Option<i64>,
    stdout: String,
    stderr: String,
    connections: usize,
}

fn outcome(file: &Path) -> Outcome {
    let v: Value = serde_json::from_str(&read(file.to_owned())).expect("result parses");
    let text = |k: &str| steady(v["result"][k].as_str().unwrap_or_default());
    Outcome {
        exit: v["result"]["exit"].as_i64(),
        stdout: text("stdout"),
        stderr: text("stderr"),
        connections: v["conversations"].as_array().map_or(0, Vec::len),
    }
}

/// Accepts until the task is aborted.
async fn serve(listener: TcpListener) {
    let persona = Arc::new(
        TdsPersona::from_yaml(&read(fixtures().join("persona.yaml"))).expect("persona loads"),
    );
    let responder = Arc::new(
        RecordedResponder::from_yaml(&read(fixtures().join("exchanges.yaml")))
            .expect("exchanges load"),
    );
    loop {
        let Ok((stream, peer)) = listener.accept().await else {
            return;
        };
        let (s, _log) = services();
        let services = s
            .with_auth_policy(Arc::new(LabAuth))
            .with_responder(responder.clone());
        let persona = persona.clone();
        tokio::spawn(async move {
            let mut conn = ConnInfo::for_test();
            conn.peer = peer;
            let _ = serve_connection(stream, conn, persona, Arc::new(services), env()).await;
        });
    }
}

/// Lines of `ours` that are not those of `theirs`, by position.
fn differing(theirs: &str, ours: &str) -> Vec<(usize, String, String)> {
    let a: Vec<&str> = theirs.lines().collect();
    let b: Vec<&str> = ours.lines().collect();
    (0..a.len().max(b.len()))
        .filter(|&i| a.get(i) != b.get(i))
        .map(|i| {
            let line = |v: &[&str]| v.get(i).copied().unwrap_or("<nothing>").to_owned();
            (i, line(&a), line(&b))
        })
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn real_clients_print_what_they_printed_against_the_reference() {
    let present = run_docker(&["image", "inspect", "-f", "{{.Id}}", IMAGE]).is_some();
    let Some(gateway) = bridge_gateway().filter(|_| present) else {
        eprintln!("SKIPPED: no local babelfish-client image ({IMAGE}) or no Docker bridge");
        return;
    };
    let Ok(listener) = TcpListener::bind((gateway.as_str(), 0)).await else {
        eprintln!(
            "SKIPPED: no local babelfish-client image can reach a server: the bridge \
                   address {gateway} is not one of this host"
        );
        return;
    };
    let port = listener.local_addr().expect("address").port();

    let mut scenarios = vec![
        "tsql",
        "tsql_bad_password",
        "tsql_71",
        "tsql_bad_database",
        "impacket",
        "impacket_bad_password",
        "impacket_windows_auth",
        "nmap_scripts",
        "nmap_empty_password",
        "nmap_version",
        "pytds",
        "pyodbc",
    ];
    let sqlcmd = root().join("lab/out/cache/babelfish-5.4.0-sqlcmd");
    if sqlcmd.join("sqlcmd").is_file() {
        scenarios.extend(["sqlcmd", "sqlcmd_query", "sqlcmd_bad_password"]);
    } else {
        eprintln!("SKIPPED: the sqlcmd scenarios: no sqlcmd or tsql build in lab/out/cache");
    }

    let server = tokio::spawn(serve(listener));
    let out = std::env::temp_dir().join(format!(
        "rsh-proto-tds-babelfish-{}-{port}",
        std::process::id()
    ));
    std::fs::create_dir_all(&out).expect("output directory");
    let name = format!("rsh-proto-tds-babelfish-{}-{port}", std::process::id());
    let capture = root().join("lab/refs/babelfish-5.4.0/capture");
    let capture = capture.canonicalize().expect("capture directory");
    let mut cmd = tokio::process::Command::new("docker");
    cmd.args(["run", "--rm", "--name", &name, "--memory", "512m"])
        .args(["--ulimit", "core=1:1", "--cap-drop", "NET_RAW"])
        .args(["-e", &format!("UPSTREAM_PORT={port}")])
        .args(["-v", &format!("{}:/capture:ro", capture.display())])
        .args(["-v", &format!("{}:/out", out.display())]);
    if let Ok(dir) = sqlcmd.canonicalize() {
        cmd.args(["-v", &format!("{}:/opt/sqlcmd:ro", dir.display())]);
    }
    cmd.args([
        IMAGE,
        "python3",
        "-B",
        "/capture/clients.py",
        "/out",
        &gateway,
    ])
    .args(&scenarios)
    .stdin(Stdio::null())
    .kill_on_drop(true);
    let run = tokio::time::timeout(Duration::from_secs(400), cmd.output()).await;
    run_docker(&["rm", "-f", &name]);
    server.abort();
    let run = run.expect("clients finish in time").expect("docker run");
    assert!(
        run.status.success(),
        "{}{}",
        String::from_utf8_lossy(&run.stdout),
        String::from_utf8_lossy(&run.stderr)
    );

    // A recorded answer does not depend on the values of the parameters: the second of pyodbc's
    // three calls of one statement gets the row of the first.
    let known = [("pyodbc", 2usize)];
    let mut failures = Vec::new();
    for scenario in &scenarios {
        let file = format!("client_{scenario}.json");
        let theirs = outcome(&fixtures().join("captures").join(&file));
        let ours = outcome(&out.join(&file));
        if theirs.exit != ours.exit {
            failures.push(format!(
                "{scenario}: exit {:?} against {:?}",
                ours.exit, theirs.exit
            ));
        }
        if theirs.connections != ours.connections {
            failures.push(format!(
                "{scenario}: {} connections against {}",
                ours.connections, theirs.connections
            ));
        }
        for (stream, a, b) in [
            ("stdout", &theirs.stdout, &ours.stdout),
            ("stderr", &theirs.stderr, &ours.stderr),
        ] {
            let lines = differing(a, b);
            let allowed: Vec<usize> = known
                .iter()
                .filter(|(s, _)| s == scenario && stream == "stdout")
                .map(|(_, line)| *line)
                .collect();
            let found: Vec<usize> = lines.iter().map(|l| l.0).collect();
            if found != allowed {
                failures.push(format!("{scenario} {stream}: {:#?}", lines));
            }
        }
    }
    let _ = std::fs::remove_dir_all(&out);
    assert!(failures.is_empty(), "{}", failures.join("\n"));
    println!(
        "{} scenarios printed what the reference made them print",
        scenarios.len()
    );
}
