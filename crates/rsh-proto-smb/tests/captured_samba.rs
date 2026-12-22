//! Replay of the captured `samba-4.22.11` reference against the engine, byte for byte.
//!
//! `tests/fixtures/captured-samba-4.22.11/` holds the lab probe set (`corpus/smb`, the requests)
//! and the reference's responses to it (`reference-responses.json`, first of three repetitions,
//! with every byte the reference itself varied masked; see `PROVENANCE.md`). Each probe runs
//! on its own in-memory connection against the engine configured with the captured persona,
//! NTLM persona and share content; every response must equal the reference's outside the
//! masked bytes, and the engine must close the connection exactly when the reference did.
//!
//! No Docker, no network, no lab binary. `live_recapture_matches_fixture` is the optional live
//! check against a running reference (see its documentation); it skips without one.

#[path = "../examples/support/captured.rs"]
mod captured;

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use rsh_base::{ConnInfo, Env, TestEnv, Transport};
use rsh_proto_smb::{SmbPersona, serve_connection};
use serde::Deserialize;
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};

/// Probes whose response differs from the reference, with the cause. The test fails if one of
/// them starts matching, so this list stays true.
const KNOWN_DIFFERENCES: &[(&str, &str)] = &[(
    "ss-spnego-no-token",
    "rsh-proto-ntlm answers a NegTokenInit without mechToken with negState request-mic (3); \
     Samba answers accept-incomplete (1). NTLM/SPNEGO is rsh-proto-ntlm's, not this crate's.",
)];

#[derive(Deserialize)]
struct Fixture {
    probes: Vec<ExpectedProbe>,
}

#[derive(Deserialize)]
struct ExpectedProbe {
    probe: String,
    service: String,
    /// `fin`: the reference closed the connection; `open` / `timeout`: it did not.
    outcome: String,
    /// When the reference answered: the engine's clock starts there.
    started_unix_ms: u64,
    recv: Vec<ExpectedRecv>,
}

#[derive(Deserialize)]
struct ExpectedRecv {
    step: usize,
    expect: String,
}

#[derive(Debug)]
enum Step {
    Send(Vec<u8>),
    Recv { until_close: bool },
}

fn decode_escapes(s: &str) -> Vec<u8> {
    let b = s.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'\\' && i + 1 < b.len() {
            let c = b[i + 1];
            i += 2;
            match c {
                b'r' => out.push(b'\r'),
                b'n' => out.push(b'\n'),
                b't' => out.push(b'\t'),
                b'0' => out.push(0),
                b'x' if i + 2 <= b.len() => {
                    let h = std::str::from_utf8(&b[i..i + 2]).unwrap_or("00");
                    out.push(u8::from_str_radix(h, 16).unwrap_or(0));
                    i += 2;
                }
                other => out.push(other),
            }
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    out
}

/// Probe id → steps, from the corpus files of the fixture.
fn corpus() -> BTreeMap<String, Vec<Step>> {
    let dir = captured::fixture_dir().join("corpus/smb");
    let mut files: Vec<_> = std::fs::read_dir(&dir)
        .unwrap_or_else(|e| panic!("{}: {e}", dir.display()))
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|x| x == "yaml"))
        .collect();
    files.sort();
    let mut out = BTreeMap::new();
    for f in files {
        let text = std::fs::read_to_string(&f).unwrap_or_default();
        let doc: serde_yaml_ng::Value =
            serde_yaml_ng::from_str(&text).unwrap_or_else(|e| panic!("{}: {e}", f.display()));
        let Some(probes) = doc.get("probes").and_then(|p| p.as_sequence()) else {
            continue;
        };
        for p in probes {
            let id = p["id"].as_str().unwrap_or_default().to_owned();
            let mut steps = Vec::new();
            for s in p["steps"].as_sequence().into_iter().flatten() {
                if let Some(h) = s.get("send_hex").and_then(|v| v.as_str()) {
                    let clean: String = h.chars().filter(|c| c.is_ascii_hexdigit()).collect();
                    steps.push(Step::Send(hex::decode(clean).unwrap_or_default()));
                } else if let Some(t) = s.get("send").and_then(|v| v.as_str()) {
                    steps.push(Step::Send(decode_escapes(t)));
                } else if let Some(r) = s.get("recv") {
                    let until_close = r.get("until").and_then(|v| v.as_str()) == Some("close");
                    steps.push(Step::Recv { until_close });
                }
            }
            out.insert(id, steps);
        }
    }
    out
}

fn fixture() -> Fixture {
    let p = captured::fixture_dir().join("reference-responses.json");
    let text = std::fs::read_to_string(&p).unwrap_or_else(|e| panic!("{}: {e}", p.display()));
    serde_json::from_str(&text).unwrap_or_else(|e| panic!("{}: {e}", p.display()))
}

/// Whether `got` equals the pattern (`..` matches any byte); otherwise the first differing byte.
fn compare(pattern: &str, got: &[u8]) -> Result<(), String> {
    let want_len = pattern.len() / 2;
    for (i, b) in got.iter().enumerate().take(want_len) {
        let w = &pattern[2 * i..2 * i + 2];
        if w != ".." && w != format!("{b:02x}") {
            return Err(format!(
                "byte {i}: reference {w}, engine {b:02x}\n  reference {}\n  engine    {}",
                &pattern[(2 * i).saturating_sub(32)..(2 * i + 34).min(pattern.len())],
                hex::encode(&got[i.saturating_sub(16)..(i + 17).min(got.len())])
            ));
        }
    }
    if got.len() != want_len {
        return Err(format!(
            "length: reference {want_len} bytes, engine {} bytes",
            got.len()
        ));
    }
    Ok(())
}

/// Reads what the server sends for one `recv` step: waits up to `first` for a first byte, then
/// until 40 ms pass without one (or until end of stream). `true` when the server closed.
async fn recv(io: &mut DuplexStream, first: Duration, until_close: bool) -> (Vec<u8>, bool) {
    let mut out = Vec::new();
    let mut buf = vec![0u8; 65536];
    let mut wait = first;
    loop {
        match tokio::time::timeout(wait, io.read(&mut buf)).await {
            Ok(Ok(0)) | Ok(Err(_)) => return (out, true),
            Ok(Ok(n)) => {
                out.extend_from_slice(&buf[..n]);
                wait = if until_close {
                    Duration::from_secs(2)
                } else {
                    Duration::from_millis(40)
                };
            }
            Err(_) => return (out, false),
        }
    }
}

struct Outcome {
    responses: BTreeMap<usize, Vec<u8>>,
    closed: bool,
}

async fn run_probe(
    steps: &[Step],
    expected: &ExpectedProbe,
    persona: Arc<SmbPersona>,
    seed: u64,
) -> Outcome {
    // A frozen clock at the reference's capture time and a seeded random stream: bytes the
    // reference varied are masked, the rest (high-order clock bytes included) must be equal.
    let env: Arc<dyn Env> = Arc::new(TestEnv::new(expected.started_unix_ms / 1000, seed));
    let handler = captured::handler(env.clone(), None).unwrap_or_else(|e| panic!("{e}"));
    let port = if expected.service == "netbios-ssn" {
        139
    } else {
        445
    };
    let conn = ConnInfo {
        peer: SocketAddr::from(([192, 0, 2, 10], 50000)),
        local: SocketAddr::from(([192, 0, 2, 1], port)),
        transport: Transport::Tcp,
        decoy_id: "replay".into(),
        session_id: expected.probe.clone(),
        tls: None,
    };
    let (mut client, server) = tokio::io::duplex(1 << 20);
    let task = tokio::spawn(serve_connection(server, conn, persona, handler, env));
    let had_bytes: BTreeMap<usize, bool> = expected
        .recv
        .iter()
        .map(|r| (r.step, !r.expect.is_empty()))
        .collect();
    let mut responses = BTreeMap::new();
    let mut closed = false;
    for (index, step) in steps.iter().enumerate() {
        match step {
            Step::Send(bytes) => {
                if closed {
                    continue;
                }
                if client.write_all(bytes).await.is_err() {
                    closed = true;
                }
            }
            Step::Recv { until_close } => {
                let first = if had_bytes.get(&index).copied().unwrap_or(false) {
                    Duration::from_secs(3)
                } else {
                    Duration::from_millis(150)
                };
                let (data, eof) = if closed {
                    (Vec::new(), true)
                } else {
                    recv(&mut client, first, *until_close).await
                };
                closed |= eof;
                responses.insert(index, data);
            }
        }
    }
    if !closed {
        // The reference's last read ended on idle or timeout; did the engine close meanwhile?
        let (extra, eof) = recv(&mut client, Duration::from_millis(150), false).await;
        closed = eof && extra.is_empty();
    }
    drop(client);
    let _ = tokio::time::timeout(Duration::from_secs(5), task).await;
    Outcome { responses, closed }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn engine_replays_reference_responses() {
    let persona = Arc::new(captured::smb_persona().unwrap_or_else(|e| panic!("{e}")));
    let corpus = corpus();
    let fixture = fixture();
    assert_eq!(
        corpus.len(),
        fixture.probes.len(),
        "corpus and fixture disagree on the probe count"
    );

    let mut tasks = Vec::new();
    for (seed, expected) in fixture.probes.into_iter().enumerate() {
        let steps = corpus
            .get(&expected.probe)
            .unwrap_or_else(|| panic!("probe {} is not in the corpus", expected.probe));
        let steps: Vec<Step> = steps
            .iter()
            .map(|s| match s {
                Step::Send(b) => Step::Send(b.clone()),
                Step::Recv { until_close } => Step::Recv {
                    until_close: *until_close,
                },
            })
            .collect();
        let persona = persona.clone();
        let seed = seed as u64 + 1;
        tasks.push(tokio::spawn(async move {
            let outcome = run_probe(&steps, &expected, persona, seed).await;
            let mut problems = Vec::new();
            for r in &expected.recv {
                let got = outcome.responses.get(&r.step).cloned().unwrap_or_default();
                if let Err(e) = compare(&r.expect, &got) {
                    problems.push(format!("step {}: {e}", r.step));
                }
            }
            let reference_closed = expected.outcome == "fin";
            if reference_closed != outcome.closed {
                problems.push(format!(
                    "connection: reference {}, engine {}",
                    if reference_closed {
                        "closed"
                    } else {
                        "kept it open"
                    },
                    if outcome.closed {
                        "closed"
                    } else {
                        "kept it open"
                    }
                ));
            }
            (expected.probe, expected.recv.len(), problems)
        }));
    }

    let mut identical = 0usize;
    let mut steps = 0usize;
    let mut failures = Vec::new();
    let mut known_seen = Vec::new();
    for t in tasks {
        let (probe, n, problems) = t.await.unwrap_or_else(|e| panic!("{e}"));
        steps += n;
        let known = KNOWN_DIFFERENCES.iter().find(|(p, _)| *p == probe);
        match (problems.is_empty(), known) {
            (true, None) => identical += 1,
            (true, Some(_)) => failures.push(format!(
                "{probe}: now identical to the reference; remove it from KNOWN_DIFFERENCES"
            )),
            (false, Some((_, cause))) => {
                known_seen.push(format!("{probe}: {cause}\n    {}", problems.join("\n    ")))
            }
            (false, None) => failures.push(format!("{probe}:\n    {}", problems.join("\n    "))),
        }
    }
    eprintln!(
        "replay: {identical} probes identical ({steps} response steps), {} known differences",
        known_seen.len()
    );
    for k in &known_seen {
        eprintln!("known difference {k}");
    }
    assert!(
        failures.is_empty(),
        "{} probe(s) differ from the reference:\n{}",
        failures.len(),
        failures.join("\n")
    );
}

/// Optional: re-captures the probe set from a running reference and checks the fixture still
/// describes it. Runs only when `RSH_SMB_LIVE_TARGET` names a `target.yaml` (for instance
/// `lab/refs/samba-4.22.11/a/target.yaml`, after `lab/up.sh samba-4.22.11`) and `RSH_LAB_BIN`
/// names the `rsh-lab` binary; skips otherwise, and when the reference does not answer.
#[test]
fn live_recapture_matches_fixture() {
    let (Some(target), Some(bin)) = (
        std::env::var_os("RSH_SMB_LIVE_TARGET"),
        std::env::var_os("RSH_LAB_BIN"),
    ) else {
        eprintln!("skipped: set RSH_SMB_LIVE_TARGET and RSH_LAB_BIN to re-capture the reference");
        return;
    };
    if !std::path::Path::new(&bin).is_file() || !std::path::Path::new(&target).is_file() {
        eprintln!("skipped: rsh-lab binary or target file not found");
        return;
    }
    let out = std::env::temp_dir().join(format!("rsh-proto-smb-live-{}", std::process::id()));
    let corpus = captured::fixture_dir().join("corpus/smb");
    let status = std::process::Command::new(&bin)
        .arg("capture")
        .arg("--corpus")
        .arg(&corpus)
        .arg("--target")
        .arg(&target)
        .args(["--reps", "1", "--out"])
        .arg(&out)
        .status();
    let Ok(status) = status else {
        eprintln!("skipped: rsh-lab did not start");
        return;
    };
    if !status.success() {
        eprintln!("skipped: rsh-lab capture failed (is the reference up?)");
        let _ = std::fs::remove_dir_all(&out);
        return;
    }
    let Some(run_dir) = std::fs::read_dir(&out)
        .ok()
        .and_then(|mut d| d.find_map(Result::ok))
        .map(|e| e.path())
    else {
        eprintln!("skipped: no capture written");
        return;
    };
    let runs = std::fs::read_to_string(run_dir.join("runs.jsonl")).unwrap_or_default();
    let fixture = fixture();
    let mut failures = Vec::new();
    let mut checked = 0usize;
    for line in runs.lines() {
        let Ok(run) = serde_json::from_str::<serde_json::Value>(line) else {
            continue;
        };
        let probe = run["probe"].as_str().unwrap_or_default();
        if KNOWN_DIFFERENCES.iter().any(|(p, _)| *p == probe) {
            continue;
        }
        let Some(expected) = fixture.probes.iter().find(|p| p.probe == probe) else {
            failures.push(format!("{probe}: not in the fixture"));
            continue;
        };
        let sha = run["rx"]["sha256"].as_str().unwrap_or_default();
        let rx = if sha.len() > 2 {
            std::fs::read(run_dir.join("blobs").join(&sha[..2]).join(sha)).unwrap_or_default()
        } else {
            Vec::new()
        };
        for step in run["steps"].as_array().into_iter().flatten() {
            if step["kind"] != "recv" {
                continue;
            }
            let index = step["index"].as_u64().unwrap_or(0) as usize;
            let a = step["rx"][0].as_u64().unwrap_or(0) as usize;
            let b = step["rx"][1].as_u64().unwrap_or(0) as usize;
            let got = rx.get(a..b).unwrap_or_default();
            if let Some(r) = expected.recv.iter().find(|r| r.step == index) {
                checked += 1;
                if let Err(e) = compare(&r.expect, got) {
                    failures.push(format!("{probe} step {index}: {e}"));
                }
            }
        }
    }
    let _ = std::fs::remove_dir_all(&out);
    eprintln!("live: {checked} response steps checked");
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}
