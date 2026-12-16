//! Runs scripted FTP client scenarios against a live server and records what the client
//! observes, or compares two recordings.
//!
//! ```text
//! # capture
//! cargo run --example lab_scenarios -- run --target 127.0.0.1:18140 --own-ip 10.231.9.2 \
//!     --sni ftp.northwind-trading.example \
//!     --scenarios tests/fixtures/captured-vsftpd-3.0.5/scenarios.yaml --out ref.json [--slow] [--only ID]...
//! # compare (normalised: own address and passive ports masked, per-scenario rules applied)
//! cargo run --example lab_scenarios -- compare --scenarios <file> \
//!     --reference ref.json --reference-own-ip 10.231.9.2 \
//!     --candidate cand.json --candidate-own-ip 127.0.0.1
//! # merge captures into the checked-in fixture (later files win; normalised, timings kept)
//! cargo run --example lab_scenarios -- merge --scenarios <file> --own-ip 10.231.9.2 \
//!     --in ref-a.json --in ref-b.json --out tests/fixtures/captured-vsftpd-3.0.5/transcripts.json
//! ```
//!
//! Only bytes sent by the server are recorded. Nothing local (user names, paths, host names)
//! goes into a recording.

#[path = "../tests/parity/net.rs"]
mod net;
#[path = "../tests/parity/scenario.rs"]
mod scenario;

use std::collections::BTreeSet;
use std::path::PathBuf;
use std::process::ExitCode;

fn arg_value(args: &[String], name: &str) -> Option<String> {
    args.iter()
        .position(|a| a == name)
        .and_then(|i| args.get(i + 1).cloned())
}

fn arg_values(args: &[String], name: &str) -> Vec<String> {
    args.iter()
        .enumerate()
        .filter(|(_, a)| *a == name)
        .filter_map(|(i, _)| args.get(i + 1).cloned())
        .collect()
}

fn usage() -> ExitCode {
    eprintln!(
        "usage: lab_scenarios run --target HOST:PORT --own-ip IP --sni NAME --scenarios FILE --out FILE [--slow] [--only ID]...\n       lab_scenarios compare --scenarios FILE --reference FILE --reference-own-ip IP --candidate FILE --candidate-own-ip IP\n       lab_scenarios merge --scenarios FILE --own-ip IP --in FILE... --out FILE"
    );
    ExitCode::from(2)
}

#[tokio::main]
async fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("run") => run(&args).await,
        Some("compare") => compare(&args),
        Some("merge") => merge(&args),
        _ => usage(),
    }
}

async fn run(args: &[String]) -> ExitCode {
    let (Some(target), Some(own_ip), Some(file), Some(out)) = (
        arg_value(args, "--target"),
        arg_value(args, "--own-ip"),
        arg_value(args, "--scenarios"),
        arg_value(args, "--out"),
    ) else {
        return usage();
    };
    let sni = arg_value(args, "--sni").unwrap_or_else(|| "localhost".into());
    let slow = args.iter().any(|a| a == "--slow");
    let only: BTreeSet<String> = arg_values(args, "--only").into_iter().collect();
    let Ok(addr) = target.parse() else {
        eprintln!("bad --target {target}");
        return ExitCode::from(2);
    };
    let file = scenario::load_scenarios(&PathBuf::from(file));
    let transport = net::TcpTransport {
        addr,
        tls: net::TlsClient::new(&sni),
    };
    let t = scenario::Target { own_ip };
    let mut results = Vec::new();
    for s in &file.scenarios {
        if !only.is_empty() && !only.contains(&s.id) {
            continue;
        }
        if s.slow && !slow && only.is_empty() {
            eprintln!("skip (slow) {}", s.id);
            continue;
        }
        eprintln!("run {}", s.id);
        results.push(scenario::run(s, &transport, &t).await);
    }
    let json = serde_json::to_string_pretty(&results).expect("serialise");
    if let Err(e) = std::fs::write(&out, json + "\n") {
        eprintln!("cannot write {out}: {e}");
        return ExitCode::from(1);
    }
    ExitCode::SUCCESS
}

fn compare(args: &[String]) -> ExitCode {
    let (Some(file), Some(r), Some(rip), Some(c), Some(cip)) = (
        arg_value(args, "--scenarios"),
        arg_value(args, "--reference"),
        arg_value(args, "--reference-own-ip"),
        arg_value(args, "--candidate"),
        arg_value(args, "--candidate-own-ip"),
    ) else {
        return usage();
    };
    let file = scenario::load_scenarios(&PathBuf::from(file));
    let refs = scenario::load_transcripts(&PathBuf::from(r));
    let cands = scenario::load_transcripts(&PathBuf::from(c));
    let mut same = 0usize;
    let mut differ = 0usize;
    for s in &file.scenarios {
        let (Some(rt), Some(ct)) = (refs.get(&s.id), cands.get(&s.id)) else {
            continue;
        };
        let rn = scenario::normalise(rt, s, &rip);
        let cn = scenario::normalise(ct, s, &cip);
        let d = scenario::compare(&rn, &cn);
        if d.is_empty() {
            same += 1;
            println!("same    {}", s.id);
        } else {
            differ += 1;
            println!("DIFFER  {} ({} events)", s.id, d.len());
            for line in d {
                println!("    {line}");
            }
        }
        // Timing of steps that took long on the reference (delays, timeouts).
        for (re, ce) in rt.events.iter().zip(ct.events.iter()) {
            if re.ms >= 500 || ce.ms >= 500 {
                println!(
                    "    timing step {} ({}): reference {} ms, candidate {} ms",
                    re.step, re.end, re.ms, ce.ms
                );
            }
        }
    }
    println!(
        "scenarios compared: {}, same: {same}, differ: {differ}",
        same + differ
    );
    if differ == 0 {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(3)
    }
}

fn merge(args: &[String]) -> ExitCode {
    let (Some(file), Some(ip), Some(out)) = (
        arg_value(args, "--scenarios"),
        arg_value(args, "--own-ip"),
        arg_value(args, "--out"),
    ) else {
        return usage();
    };
    let inputs = arg_values(args, "--in");
    if inputs.is_empty() {
        return usage();
    }
    let file = scenario::load_scenarios(&PathBuf::from(file));
    let mut all = std::collections::BTreeMap::new();
    for i in &inputs {
        all.extend(scenario::load_transcripts(&PathBuf::from(i)));
    }
    let mut merged = Vec::new();
    for s in &file.scenarios {
        let Some(t) = all.get(&s.id) else {
            eprintln!("no transcript for {}", s.id);
            continue;
        };
        let mut n = scenario::normalise(t, s, &ip);
        for (e, o) in n.events.iter_mut().zip(&t.events) {
            e.ms = o.ms;
        }
        merged.push(n);
    }
    let json = serde_json::to_string_pretty(&merged).expect("serialise");
    if let Err(e) = std::fs::write(&out, json + "\n") {
        eprintln!("cannot write {out}: {e}");
        return ExitCode::from(1);
    }
    eprintln!("{} transcripts written", merged.len());
    ExitCode::SUCCESS
}
