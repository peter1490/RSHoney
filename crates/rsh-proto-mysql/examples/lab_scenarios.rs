//! Runs the comparison scenarios against a live MySQL server (the lab reference or the
//! engine candidate) and writes what the server sent.
//!
//! ```sh
//! cargo run --example lab_scenarios -- --target 127.0.0.1:18150 \
//!     --scenarios tests/fixtures/captured-mysql-8.4.13/scenarios.yaml \
//!     --reps 3 --out ../../lab/out/rsh-proto-mysql/scen-ref.json \
//!     [--expected tests/fixtures/captured-mysql-8.4.13/expected.yaml] [--only id,id]
//! ```
//!
//! `--out` gets every raw recording (JSON). With several repetitions the normalised runs are
//! compared with each other and every difference is printed: a field that varies on the
//! reference and is not masked yet. `--expected` writes the normalised first repetition in
//! the fixture format used by `tests/captured_mysql_8_4.rs`; `--compare` instead compares the
//! runs with that file and exits 3 on a difference.
#![forbid(unsafe_code)]

#[path = "../tests/scenario/mod.rs"]
mod scenario;

use std::time::Duration;

use scenario::{BoxStream, Connector, Observed, Recording, ScenarioFile};
use serde::{Deserialize, Serialize};

struct Tcp {
    addr: String,
    sni: String,
}

impl Connector for Tcp {
    fn connect(&self) -> futures::future::BoxFuture<'_, std::io::Result<BoxStream>> {
        Box::pin(async move {
            let s = tokio::net::TcpStream::connect(&self.addr).await?;
            s.set_nodelay(true)?;
            Ok(Box::new(s) as BoxStream)
        })
    }
    fn tls(&self, s: BoxStream) -> futures::future::BoxFuture<'_, std::io::Result<BoxStream>> {
        Box::pin(scenario::tls_connect(s, &self.sni))
    }
}

/// Fixture with the normalised reference answers.
#[derive(Serialize, Deserialize)]
struct Expected {
    format: String,
    source: String,
    recordings: Vec<Recording>,
}

fn arg(args: &[String], name: &str) -> Option<String> {
    args.iter()
        .position(|a| a == name)
        .and_then(|i| args.get(i + 1).cloned())
}

#[tokio::main(flavor = "current_thread")]
async fn main() {
    let args: Vec<String> = std::env::args().collect();
    let target = arg(&args, "--target").unwrap_or_else(|| "127.0.0.1:18150".into());
    let path = arg(&args, "--scenarios").expect("--scenarios <file>");
    let reps: usize = arg(&args, "--reps")
        .and_then(|r| r.parse().ok())
        .unwrap_or(1);
    let only: Option<Vec<String>> =
        arg(&args, "--only").map(|s| s.split(',').map(str::to_owned).collect());
    let timeout_ms: u64 = arg(&args, "--timeout-ms")
        .and_then(|r| r.parse().ok())
        .unwrap_or(5000);
    let sni = arg(&args, "--sni").unwrap_or_else(|| "db01.northwind-trading.example".into());
    let file: ScenarioFile =
        serde_yaml_ng::from_str(&std::fs::read_to_string(&path).expect("scenarios readable"))
            .expect("scenarios parse");
    let conn = Tcp {
        addr: target.clone(),
        sni,
    };
    let mut raw_runs: Vec<Vec<Recording>> = Vec::new();
    let mut norm_runs: Vec<Vec<Recording>> = Vec::new();
    let mut obs = Observed::default();
    for rep in 0..reps {
        let mut raws = Vec::new();
        let mut norms = Vec::new();
        for sc in &file.scenarios {
            if only.as_ref().is_some_and(|o| !o.contains(&sc.id)) {
                continue;
            }
            let r = scenario::run(&conn, sc, Duration::from_millis(timeout_ms)).await;
            let (m, rep_) = scenario::compile_masks(&file, sc);
            let n = scenario::normalize(&r, &m, &rep_, &mut obs);
            eprintln!(
                "rep {rep} {}: {} steps, ends {:?}",
                sc.id,
                r.steps.len(),
                r.steps.iter().map(|s| s.end.as_str()).collect::<Vec<_>>()
            );
            raws.push(r);
            norms.push(n);
        }
        raw_runs.push(raws);
        norm_runs.push(norms);
    }
    let mut status = 0;
    // Setup scenarios depend on the state the server was in before: never compared.
    let setup: std::collections::BTreeSet<&str> = file
        .scenarios
        .iter()
        .filter(|s| s.setup)
        .map(|s| s.id.as_str())
        .collect();
    // Variability between repetitions after normalisation.
    if let Some(first) = norm_runs.first() {
        for (k, other) in norm_runs.iter().enumerate().skip(1) {
            for (a, b) in first.iter().zip(other) {
                if setup.contains(a.id.as_str()) {
                    continue;
                }
                for d in scenario::compare(a, b) {
                    println!("VARIES rep0 vs rep{k}: {d}");
                }
            }
        }
    }
    let lens: std::collections::BTreeSet<usize> = obs.scramble_lens.iter().copied().collect();
    let min = obs.scramble_bytes.iter().min().copied().unwrap_or(0);
    let max = obs.scramble_bytes.iter().max().copied().unwrap_or(0);
    let mut seen = [0u32; 256];
    for b in &obs.scramble_bytes {
        seen[usize::from(*b)] += 1;
    }
    let absent: Vec<usize> = (usize::from(min)..=usize::from(max))
        .filter(|i| seen[*i] == 0)
        .collect();
    println!(
        "scramble: {} bytes in {} scrambles, lengths {lens:?}, min {min}, max {max}, absent in range {absent:?}",
        obs.scramble_bytes.len(),
        obs.scramble_lens.len()
    );
    println!("connection ids in order: {:?}", obs.conn_ids);
    let keys: std::collections::BTreeSet<&String> = obs.public_keys.iter().collect();
    println!(
        "public keys: {} seen, {} distinct, lengths {:?}",
        obs.public_keys.len(),
        keys.len(),
        keys.iter().map(|k| k.len()).collect::<Vec<_>>()
    );
    if let Some(out) = arg(&args, "--out") {
        let doc = serde_json::json!({
            "target": target,
            "scenarios": path,
            "reps": raw_runs,
        });
        std::fs::write(&out, serde_json::to_vec_pretty(&doc).expect("json")).expect("write out");
    }
    if let Some(exp) = arg(&args, "--expected")
        && let Some(first) = norm_runs.first()
    {
        let doc = Expected {
            format: "rsh-mysql-scenario-expected/1".into(),
            source: format!("lab reference at {target}, first of {reps} repetition(s), normalised"),
            recordings: first.clone(),
        };
        let text = serde_yaml_ng::to_string(&doc).expect("yaml");
        std::fs::write(&exp, text).expect("write expected");
    }
    if let Some(cmp) = arg(&args, "--compare") {
        let want: Expected =
            serde_yaml_ng::from_str(&std::fs::read_to_string(&cmp).expect("expected readable"))
                .expect("expected parses");
        for run in &norm_runs {
            for got in run {
                if setup.contains(got.id.as_str()) {
                    println!("SETUP {}", got.id);
                    continue;
                }
                let Some(e) = want.recordings.iter().find(|r| r.id == got.id) else {
                    println!("NO-REFERENCE {}", got.id);
                    continue;
                };
                let d = scenario::compare(e, got);
                if d.is_empty() {
                    println!("SAME {}", got.id);
                } else {
                    status = 3;
                    for x in d {
                        println!("DIFF {x}");
                    }
                }
            }
        }
    }
    std::process::exit(status);
}
