//! Runs parity scenarios against a live SMTP server (the Golden Lab reference, or the engine
//! served by `lab_candidate`) and writes normalised transcripts.
//!
//! ```text
//! cargo run --example lab_scenarios -- --target 127.0.0.1:18130 \
//!     --scenarios tests/fixtures/captured-postfix-3.10.13/scenarios.json \
//!     --out /tmp/reference.json [--reps 3] [--slow] [--only ID]... [--jobs 4] [--source TEXT]
//! ```
//!
//! With `--reps N` every scenario runs N times; the normalised transcripts must agree (arrival
//! times within tolerance), otherwise the scenario is reported as unstable and exit status is 3.
//! Exit status 0 means every scenario ran and was stable.

#[path = "../tests/parity/scenario.rs"]
mod scenario;
#[path = "../tests/parity/tls.rs"]
mod tls;

use std::sync::Arc;

use rsh_base::BoxedIo;
use scenario::{POSTFIX_VARIABLES, ScenarioFile, Transcript, TranscriptFile, compare, normalise};
use tokio::net::TcpStream;
use tokio::sync::Semaphore;

fn arg(args: &[String], name: &str) -> Option<String> {
    args.iter()
        .position(|a| a == name)
        .and_then(|i| args.get(i + 1).cloned())
}

fn all(args: &[String], name: &str) -> Vec<String> {
    args.iter()
        .enumerate()
        .filter(|(_, a)| *a == name)
        .filter_map(|(i, _)| args.get(i + 1).cloned())
        .collect()
}

#[tokio::main]
async fn main() -> std::process::ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let (Some(target), Some(file), Some(out)) = (
        arg(&args, "--target"),
        arg(&args, "--scenarios"),
        arg(&args, "--out"),
    ) else {
        eprintln!(
            "usage: lab_scenarios --target HOST:PORT --scenarios FILE --out FILE [--reps N] [--slow] [--only ID]... [--jobs N] [--sni NAME] [--source TEXT]"
        );
        return std::process::ExitCode::from(2);
    };
    let reps: usize = arg(&args, "--reps")
        .and_then(|s| s.parse().ok())
        .unwrap_or(1)
        .max(1);
    let jobs: usize = arg(&args, "--jobs")
        .and_then(|s| s.parse().ok())
        .unwrap_or(4)
        .max(1);
    let slow = args.iter().any(|a| a == "--slow");
    let only = all(&args, "--only");
    let sni = arg(&args, "--sni").unwrap_or_else(|| "mail.northwind-trading.example".into());
    let source = arg(&args, "--source").unwrap_or_else(|| format!("live capture from {target}"));
    let text = match std::fs::read_to_string(&file) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("{file}: {e}");
            return std::process::ExitCode::from(1);
        }
    };
    let sf: ScenarioFile = match serde_json::from_str(&text) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("{file}: {e}");
            return std::process::ExitCode::from(1);
        }
    };
    let selected: Vec<_> = sf
        .scenarios
        .into_iter()
        .filter(|s| {
            (only.is_empty() || only.contains(&s.id)) && (slow || !s.slow || !only.is_empty())
        })
        .collect();
    let client = Arc::new(tls::ObservingClient::new(&sni));
    let sem = Arc::new(Semaphore::new(jobs));
    let mut handles = Vec::new();
    for sc in selected {
        let target = target.clone();
        let client = client.clone();
        let sem = sem.clone();
        handles.push(tokio::spawn(async move {
            let mut runs: Vec<Transcript> = Vec::new();
            for _ in 0..reps {
                let Ok(_permit) = sem.acquire().await else {
                    break;
                };
                let t = match TcpStream::connect(&target).await {
                    Ok(s) => {
                        let _ = s.set_nodelay(true);
                        scenario::run(&sc, Box::new(s) as BoxedIo, client.as_ref()).await
                    }
                    Err(e) => {
                        eprintln!("{}: connect: {e}", sc.id);
                        continue;
                    }
                };
                let t = normalise(t, POSTFIX_VARIABLES);
                runs.push(if sc.vary_auth_delays {
                    scenario::drop_auth_delays(t)
                } else {
                    t
                });
            }
            (sc.id.clone(), runs)
        }));
    }
    let mut transcripts = Vec::new();
    let mut unstable = 0;
    for h in handles {
        let Ok((id, runs)) = h.await else { continue };
        let Some(first) = runs.first().cloned() else {
            eprintln!("{id}: no run");
            unstable += 1;
            continue;
        };
        for (k, r) in runs.iter().enumerate().skip(1) {
            let d = compare(&first, r);
            if !d.is_empty() {
                unstable += 1;
                eprintln!("{id}: repetition {k} differs from repetition 0:");
                for x in d {
                    eprintln!("  {x}");
                }
            }
        }
        eprintln!(
            "{id}: {} run(s){}",
            runs.len(),
            first
                .variables
                .iter()
                .map(|v| format!(" {v}"))
                .collect::<String>()
        );
        let mut t = first;
        t.variables = runs.iter().flat_map(|r| r.variables.clone()).collect();
        transcripts.push(t);
    }
    let file = TranscriptFile {
        schema: "rsh-proto-smtp/transcripts@1".into(),
        source,
        transcripts,
    };
    let json = match serde_json::to_string_pretty(&file) {
        Ok(j) => j,
        Err(e) => {
            eprintln!("serialise: {e}");
            return std::process::ExitCode::from(1);
        }
    };
    if let Err(e) = std::fs::write(&out, json + "\n") {
        eprintln!("{out}: {e}");
        return std::process::ExitCode::from(1);
    }
    if unstable > 0 {
        eprintln!("{unstable} unstable scenario repetition(s)");
        return std::process::ExitCode::from(3);
    }
    std::process::ExitCode::SUCCESS
}
