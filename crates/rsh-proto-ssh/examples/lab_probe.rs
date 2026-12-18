//! Runs the post-key-exchange probe scenarios (`rsh_proto_ssh::probe`) against an SSH
//! server over TCP and writes one JSON file per scenario with every repetition's transcript.
//!
//! ```sh
//! cargo run --example lab_probe -- --target 127.0.0.1:18120 --out lab/out/rsh-proto-ssh/probe-ref \
//!     --reps 3 [--scenario auth-none ...] [--user jsmith --password 'Northwind2026!']
//! ```
//!
//! Lab use only: it connects to the address it is given and nowhere else.

use std::path::PathBuf;
use std::sync::Arc;

use rsh_proto_ssh::probe::{self, ScenarioParams, TRANSCRIPT_SCHEMA};

fn usage() -> ! {
    eprintln!(
        "usage: lab_probe --target HOST:PORT --out DIR [--reps N] [--scenario NAME]... \
         [--user U] [--password P] [--other-user U] [--unknown-user U] [--unreachable HOST] [--list]"
    );
    std::process::exit(2)
}

#[tokio::main(flavor = "current_thread")]
async fn main() {
    let mut args = std::env::args().skip(1);
    let mut target = None;
    let mut out = None;
    let mut reps = 1usize;
    let mut only: Vec<String> = Vec::new();
    let mut params = ScenarioParams::default();
    while let Some(a) = args.next() {
        let mut val = || args.next().unwrap_or_else(|| usage());
        match a.as_str() {
            "--target" => target = Some(val()),
            "--out" => out = Some(PathBuf::from(val())),
            "--reps" => reps = val().parse().unwrap_or_else(|_| usage()),
            "--scenario" => only.push(val()),
            "--user" => params.user = val(),
            "--password" => params.password = val(),
            "--other-user" => params.other_user = val(),
            "--unknown-user" => params.unknown_user = val(),
            "--unreachable" => params.unreachable_host = val(),
            "--list" => {
                for s in probe::scenarios() {
                    println!("{:32} {}", s.name, s.description);
                }
                return;
            }
            _ => usage(),
        }
    }
    let (Some(target), Some(out)) = (target, out) else {
        usage()
    };
    if let Err(e) = std::fs::create_dir_all(&out) {
        eprintln!("cannot create {}: {e}", out.display());
        std::process::exit(1);
    }
    let env: Arc<dyn rsh_base::Env> = Arc::new(rsh_base::SystemEnv::new());
    for s in probe::scenarios() {
        if !only.is_empty() && !only.iter().any(|o| o == s.name) {
            continue;
        }
        let mut runs = Vec::new();
        for _ in 0..reps {
            let io = match tokio::net::TcpStream::connect(&target).await {
                Ok(io) => io,
                Err(e) => {
                    eprintln!("connect {target}: {e}");
                    std::process::exit(1);
                }
            };
            let _ = io.set_nodelay(true);
            let t = probe::run_scenario(&s, &params, Box::new(io), env.clone()).await;
            runs.push(t);
            // Let the server finish its side before the next connection.
            tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        }
        let same = runs
            .windows(2)
            .all(|w| w[0].server_view() == w[1].server_view());
        println!(
            "{:32} reps={} server entries={} identical_across_reps={}",
            s.name,
            runs.len(),
            runs.first().map_or(0, |r| r.server_view().len()),
            same
        );
        let doc = serde_json::json!({
            "schema": TRANSCRIPT_SCHEMA,
            "scenario": s.name,
            "description": s.description,
            "params": params,
            "runs": runs,
        });
        let path = out.join(format!("{}.json", s.name));
        let text = serde_json::to_string_pretty(&doc).unwrap_or_default();
        if let Err(e) = std::fs::write(&path, text) {
            eprintln!("write {}: {e}", path.display());
            std::process::exit(1);
        }
    }
}
