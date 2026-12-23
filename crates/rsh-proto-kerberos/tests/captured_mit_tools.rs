//! The verdicts of real client tools (MIT `kinit`, `kvno`, `klist`, `kpasswd`, impacket
//! 0.13.1 `GetNPUsers.py`/`GetUserSPNs.py`/`getTGT.py`/`getST.py`, nmap 7.95
//! `krb5-enum-users`) against the engine with the captured persona, compared with what the
//! same commands printed against the MIT 1.21.3 reference.
//!
//! The commands are those of `lab/refs/krb5-kdc-1.21.3/capture/capture.py`, run in the same
//! client image (`rsh-proto-kerberos-capture:1`, built by `capture/run.sh`) with the engine as
//! their KDC. The test prints SKIPPED when Docker or that image is missing.

mod common;

use std::collections::BTreeMap;
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;

use common::docker::{self, HOST};
use rsh_proto_kerberos::{KdcPersona, MemoryPrincipalStore};
use serde_json::Value;

const IMAGE: &str = "rsh-proto-kerberos-capture:1";

fn fixture(name: &str) -> String {
    let path = format!(
        "{}/tests/fixtures/captured-krb5-1.21.3/{name}",
        env!("CARGO_MANIFEST_DIR")
    );
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path}: {e}"))
}

fn image_present() -> bool {
    std::process::Command::new("docker")
        .args(["image", "inspect", IMAGE])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

/// What a tool run printed, without what differs between any two runs: temporary paths,
/// dates, hash and key octets, nmap timings.
fn verdict(stdout: &str, stderr: &str) -> Vec<String> {
    let mut lines = Vec::new();
    let mut names = Vec::new();
    for line in stdout.lines().chain(stderr.lines()) {
        if [
            "Starting Nmap",
            "Host is up",
            "Nmap done",
            "Nmap scan report",
        ]
        .iter()
        .any(|p| line.starts_with(p))
            || line.contains("/tcp ")
            || line.starts_with("PORT ")
        {
            continue;
        }
        let mut out = String::new();
        let mut run = String::new();
        // Words of 16 hex digits or more are keys, checksums or ciphertext.
        let flush = |run: &mut String, out: &mut String| {
            if run.len() >= 16 && run.chars().all(|c| c.is_ascii_hexdigit()) {
                out.push_str("<hex>");
            } else {
                out.push_str(run);
            }
            run.clear();
        };
        for c in line.chars() {
            if c.is_ascii_alphanumeric() {
                run.push(c);
            } else {
                flush(&mut run, &mut out);
                out.push(c);
            }
        }
        flush(&mut run, &mut out);
        if let Some(i) = out.find("krbcap") {
            let end = out[i..].find(['/', ' ']).map_or(out.len(), |n| i + n);
            out.replace_range(i..end, "WORK");
        }
        // klist dates: MM/DD/YY HH:MM:SS.
        let mut words: Vec<String> = out.split(' ').map(str::to_owned).collect();
        for w in &mut words {
            let digits = w.chars().filter(char::is_ascii_digit).count();
            let date = w.len() == 8 && digits == 6 && w.matches('/').count() == 2;
            let time =
                w.trim_end_matches(',').len() == 8 && w.matches(':').count() == 2 && digits == 6;
            if date || time {
                *w = "<when>".to_owned();
            }
        }
        // The last line of an nmap script block is marked differently.
        let out = words.join(" ").replacen("|_", "| ", 1);
        // nmap lists the accounts it found in no fixed order.
        if out.starts_with('|') && out.contains('@') {
            names.push(out);
        } else {
            lines.push(out);
        }
    }
    names.sort();
    lines.extend(names);
    lines
}

/// A run whose verdict differs on purpose: the engine's exit status, and the lines only the
/// reference and only the engine printed.
struct Different {
    id: &'static str,
    exit: i64,
    reference_only: &'static [&'static str],
    engine_only: &'static [&'static str],
}

const DIFFERENT: &[Different] = &[
    // The reference locked `locked.tool` after two failures; the engine has no per-account
    // lockout policy.
    Different {
        id: "kinit-locked",
        exit: 0,
        reference_only: &["kinit: Client's credentials have been revoked"],
        // A locked account fails before the password is asked for.
        engine_only: &["Password for locked.tool@"],
    },
    Different {
        id: "impacket-getnpusers",
        exit: 0,
        reference_only: &["KDC_ERR_CLIENT_REVOKED"],
        engine_only: &["User locked.tool doesn't have UF_DONT_REQUIRE_PREAUTH set"],
    },
    Different {
        id: "nmap-enum-users",
        exit: 0,
        reference_only: &[],
        engine_only: &["locked.tool@NORTHWIND-TRADING.EXAMPLE"],
    },
    // The decoy never changes a password: the new one does not work.
    Different {
        id: "kpasswd-changed-login",
        exit: 1,
        reference_only: &[],
        engine_only: &["kinit: Password incorrect"],
    },
    Different {
        id: "kpasswd-expired-user",
        exit: 1,
        reference_only: &[],
        engine_only: &["kinit: "],
    },
    // The reference's run used another KDC configuration (a trusted realm) that the plain
    // persona does not have.
    Different {
        id: "kvno-referral",
        exit: 1,
        reference_only: &["Cannot find KDC for realm \"PARTNER.KESTREL.TEST\""],
        engine_only: &["not found in Kerberos database"],
    },
];

/// The lines of `a` that `b` lacks, counting repetitions.
fn missing<'a>(a: &'a [String], b: &[String]) -> Vec<&'a str> {
    let mut left: Vec<&String> = b.iter().collect();
    a.iter()
        .filter(|line| match left.iter().position(|l| l == line) {
            Some(i) => {
                left.remove(i);
                false
            }
            None => true,
        })
        .map(String::as_str)
        .collect()
}

/// Whether there is one line for every expected fragment and no other.
fn exactly(lines: &[&str], expected: &[&str]) -> bool {
    lines.len() == expected.len() && expected.iter().all(|e| lines.iter().any(|l| l.contains(e)))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn client_tools_reach_the_same_verdicts() {
    if !image_present() {
        println!(
            "SKIPPED: docker or image {IMAGE} unavailable \
             (lab/refs/krb5-kdc-1.21.3/capture/run.sh builds it)"
        );
        return;
    }
    let _lock = docker::container_lock();
    let persona = KdcPersona::from_yaml(&fixture("persona.yaml")).unwrap_or_else(|e| panic!("{e}"));
    let directory = Arc::new(
        MemoryPrincipalStore::from_yaml(&fixture("directory.yaml"))
            .unwrap_or_else(|e| panic!("{e}")),
    );
    let srv = docker::serve(persona, directory, None).await;
    let capture = format!(
        "{}/../../lab/refs/krb5-kdc-1.21.3/capture",
        env!("CARGO_MANIFEST_DIR")
    );
    let out = std::path::Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("krb5-verdicts-{}", std::process::id()));
    std::fs::create_dir_all(&out).unwrap_or_else(|e| panic!("{e}"));
    let name = format!("rsh-proto-kerberos-verdicts-{}", std::process::id());
    let target = format!("{HOST}:{}:{}", srv.port, srv.kpasswd_port);
    let network: &[&str] = if cfg!(target_os = "linux") {
        &["--network", "host"]
    } else {
        &[]
    };
    let mut cmd = tokio::process::Command::new("docker");
    cmd.args([
        "run",
        "--rm",
        "--name",
        &name,
        "--memory",
        "512m",
        "--cap-drop",
        "NET_RAW",
    ])
    .args(network)
    .arg("-v")
    .arg(format!("{capture}:/capture:ro"))
    .arg("-v")
    .arg(format!("{}:/out", out.display()))
    .args([
        IMAGE,
        "python3",
        "-B",
        "/capture/capture.py",
        "--out",
        "/out/verdicts.json",
    ])
    .args(["--target", &target])
    .kill_on_drop(true);
    let run = tokio::time::timeout(Duration::from_secs(400), cmd.output()).await;
    let Ok(Ok(run)) = run else {
        let _ = std::process::Command::new("docker")
            .args(["rm", "-f", &name])
            .output();
        panic!("container did not finish: {run:?}");
    };
    assert!(
        run.status.success(),
        "{}",
        String::from_utf8_lossy(&run.stderr)
    );
    let text = std::fs::read_to_string(out.join("verdicts.json")).unwrap_or_else(|e| panic!("{e}"));
    let _ = std::fs::remove_dir_all(&out);

    let tools = |json: &str| -> BTreeMap<String, Value> {
        let v: Value = serde_json::from_str(json).expect("json");
        v["scenarios"]
            .as_array()
            .expect("scenarios")
            .iter()
            .filter(|s| s["group"] == "tool")
            .map(|s| (s["id"].as_str().unwrap_or_default().to_owned(), s.clone()))
            .collect()
    };
    let (reference, engine) = (tools(&fixture("transcripts.json")), tools(&text));
    assert_eq!(
        reference.keys().collect::<Vec<_>>(),
        engine.keys().collect::<Vec<_>>(),
        "the same commands"
    );
    let mut failures = Vec::new();
    for (id, a) in &reference {
        let b = &engine[id];
        let s = |v: &Value, k: &str| v[k].as_str().unwrap_or_default().to_owned();
        let (x, y) = (
            verdict(&s(a, "stdout"), &s(a, "stderr")),
            verdict(&s(b, "stdout"), &s(b, "stderr")),
        );
        if let Some(d) = DIFFERENT.iter().find(|d| d.id == id) {
            let (only_a, only_b) = (missing(&x, &y), missing(&y, &x));
            if b["exit"].as_i64() != Some(d.exit)
                || !exactly(&only_a, d.reference_only)
                || !exactly(&only_b, d.engine_only)
            {
                failures.push(format!(
                    "{id}: engine exit {}, only the reference printed {only_a:#?}, \
                     only the engine {only_b:#?}",
                    b["exit"]
                ));
            }
            continue;
        }
        if a["exit"] != b["exit"] || x != y {
            failures.push(format!(
                "{id}: reference exit {} {x:#?}\nengine exit {} {y:#?}",
                a["exit"], b["exit"]
            ));
        }
    }
    println!(
        "{} client-tool runs: {} same verdict, {} known differences",
        reference.len(),
        reference.len() - DIFFERENT.len(),
        DIFFERENT.len()
    );
    assert!(failures.is_empty(), "{}", failures.join("\n\n"));
}
