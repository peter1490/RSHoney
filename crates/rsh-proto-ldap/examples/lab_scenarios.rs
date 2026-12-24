//! Runs the parity scenarios (`tests/parity/scenario.rs`) against a live LDAP server over TCP
//! and records what the client observed, or compares two recordings.
//!
//! ```text
//! cargo run --example lab_scenarios -- run --ldap 127.0.0.1:18180 --ldaps 127.0.0.1:18181 \
//!     --sni ldap.northwind-trading.example --scenarios <file.yaml> --out <file.json> \
//!     [--only <id>]... [--slow] [--reps N]
//! cargo run --example lab_scenarios -- compare --scenarios <file.yaml> \
//!     --reference <a.json> --candidate <b.json>
//! cargo run --example lab_scenarios -- stable --runs <a.json> <b.json>...
//! cargo run --example lab_scenarios -- engine [--fixtures <dir>] [--scenarios <file.yaml>] \
//!     [--out <file.json>] [--only <id>]... [--slow] [--reference <a.json>]
//! cargo run --example lab_scenarios -- serve [--fixtures <dir>] --ldap 127.0.0.1:18190 \
//!     --ldaps 127.0.0.1:18191 [--cldap <addr>] [--cert <pem> --key <pem>]
//! cargo run --example lab_scenarios -- check [--fixtures <dir>]
//! ```
//!
//! `engine` replays the scenarios against the engine in memory with the captured persona and
//! directory (default `tests/fixtures/captured-openldap-2.6.10/`), writes the transcripts and,
//! with `--reference` (default: the fixture's `reference.json` when present), compares them.
//! `serve` exposes the same engine on TCP for the lab's candidate slot, and CLDAP on UDP
//! (`--cldap`, default the `--ldap` address) when the persona has it. A fixture directory with
//! an `ntlm.yaml` (the Samba AD one) is served with that fixture's accounts and NTLM exchange.
//! `check` loads and
//! validates the fixtures and prints what they hold.
//!
//! With `--reps N` each scenario runs N times and the JSON holds the first run's transcript,
//! with `first_byte_ms` replaced by the median over the runs; scenarios whose frames differ
//! between runs are reported on standard error.

#[path = "../tests/parity/engine.rs"]
mod engine;
#[path = "../tests/samba_ad/fixture.rs"]
#[allow(dead_code)]
mod samba_ad;
#[path = "../tests/parity/scenario.rs"]
mod scenario;
#[path = "../tests/parity/tlsclient.rs"]
mod tlsclient;

use std::collections::BTreeMap;
use std::sync::Arc;

use rsh_proto_ldap::{CldapAction, CldapResponder};

use scenario::{BoxStream, Scenario, Transcript, Transcripts};

fn arg(args: &[String], name: &str) -> Option<String> {
    args.iter()
        .position(|a| a == name)
        .and_then(|i| args.get(i + 1).cloned())
}

fn args_all(args: &[String], name: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < args.len() {
        if args[i] == name
            && let Some(v) = args.get(i + 1)
        {
            out.push(v.clone());
            i += 1;
        }
        i += 1;
    }
    out
}

fn load_scenarios(path: &str) -> Vec<Scenario> {
    let text = std::fs::read_to_string(path).unwrap_or_else(|e| panic!("{path}: {e}"));
    scenario::parse_scenarios(&text).unwrap_or_else(|e| panic!("{path}: {e}"))
}

fn load_transcripts(path: &str) -> Transcripts {
    let text = std::fs::read_to_string(path).unwrap_or_else(|e| panic!("{path}: {e}"));
    serde_json::from_str(&text).unwrap_or_else(|e| panic!("{path}: {e}"))
}

async fn connect(addr: &str, tls: bool, sni: &str) -> Result<BoxStream, String> {
    let s = tokio::net::TcpStream::connect(addr)
        .await
        .map_err(|e| format!("connect {addr}: {e}"))?;
    let _ = s.set_nodelay(true);
    if tls {
        tlsclient::handshake(Box::new(s), sni).await
    } else {
        Ok(Box::new(s))
    }
}

async fn run_one(sc: &Scenario, ldap: &str, ldaps: &str, sni: &str) -> Transcript {
    let tls = sc.service == "ldaps";
    let addr = if tls { ldaps } else { ldap };
    let sni2 = sni.to_owned();
    let upgrade: Arc<scenario::TlsClient> = Arc::new(move |io: BoxStream| {
        let sni = sni2.clone();
        Box::pin(async move { tlsclient::handshake(io, &sni).await })
    });
    match connect(addr, tls, sni).await {
        Ok(io) => scenario::run(sc, io, upgrade.as_ref()).await,
        Err(e) => Transcript {
            observed: Vec::new(),
            notes: vec![e],
        },
    }
}

fn median(mut v: Vec<f64>) -> Option<f64> {
    if v.is_empty() {
        return None;
    }
    v.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    Some(v[v.len() / 2])
}

async fn cmd_run(args: &[String]) {
    let ldap = arg(args, "--ldap").unwrap_or_else(|| "127.0.0.1:18180".into());
    let ldaps = arg(args, "--ldaps").unwrap_or_else(|| "127.0.0.1:18181".into());
    let sni = arg(args, "--sni").unwrap_or_else(|| "ldap.northwind-trading.example".into());
    let file = arg(args, "--scenarios").expect("--scenarios");
    let out = arg(args, "--out").expect("--out");
    let only = args_all(args, "--only");
    let slow = args.iter().any(|a| a == "--slow");
    let reps: usize = arg(args, "--reps")
        .and_then(|r| r.parse().ok())
        .unwrap_or(1);
    let pause: u64 = arg(args, "--pause-ms")
        .and_then(|r| r.parse().ok())
        .unwrap_or(20);
    let mut result: Transcripts = BTreeMap::new();
    for sc in load_scenarios(&file) {
        if !only.is_empty() && !only.contains(&sc.id) {
            continue;
        }
        if sc.slow && !slow && only.is_empty() {
            continue;
        }
        let mut runs: Vec<Transcript> = Vec::new();
        for _ in 0..reps {
            runs.push(run_one(&sc, &ldap, &ldaps, &sni).await);
            tokio::time::sleep(std::time::Duration::from_millis(pause)).await;
        }
        let mut first = runs[0].clone();
        for (k, r) in runs.iter().enumerate().skip(1) {
            let d = scenario::compare(&sc.id, &first, r);
            for x in d {
                eprintln!("UNSTABLE {} (run {k}): {}", x.scenario, x.detail);
            }
        }
        for (i, o) in first.observed.iter_mut().enumerate() {
            o.first_byte_ms = median(
                runs.iter()
                    .filter_map(|r| r.observed.get(i).and_then(|x| x.first_byte_ms))
                    .collect(),
            );
        }
        eprintln!(
            "{}: {}",
            sc.id,
            first
                .observed
                .iter()
                .map(|o| format!("{}[{}]", o.end, o.frames.len()))
                .collect::<Vec<_>>()
                .join(" ")
        );
        result.insert(sc.id.clone(), first);
    }
    let text = serde_json::to_string_pretty(&result).expect("json");
    std::fs::write(&out, text).unwrap_or_else(|e| panic!("{out}: {e}"));
}

fn cmd_compare(args: &[String]) {
    let file = arg(args, "--scenarios").expect("--scenarios");
    let a = load_transcripts(&arg(args, "--reference").expect("--reference"));
    let b = load_transcripts(&arg(args, "--candidate").expect("--candidate"));
    let mut same = 0;
    let mut differ = 0;
    let mut missing = 0;
    for sc in load_scenarios(&file) {
        match (a.get(&sc.id), b.get(&sc.id)) {
            (Some(x), Some(y)) => {
                let d = scenario::compare(&sc.id, x, y);
                if d.is_empty() {
                    same += 1;
                } else {
                    differ += 1;
                    for x in d {
                        println!("DIFF {}: {}", x.scenario, x.detail);
                    }
                }
            }
            _ => missing += 1,
        }
    }
    println!("identical {same}, different {differ}, missing {missing}");
}

/// Compares several recordings of the reference with the first one.
fn cmd_stable(args: &[String]) {
    let i = args.iter().position(|a| a == "--runs").expect("--runs");
    let files: Vec<&String> = args.iter().skip(i + 1).collect();
    let first = load_transcripts(files[0]);
    for f in files.iter().skip(1) {
        let other = load_transcripts(f);
        for (id, t) in &first {
            if let Some(o) = other.get(id) {
                for d in scenario::compare(id, t, o) {
                    println!("{f}: {}: {}", d.scenario, d.detail);
                }
            }
        }
    }
}

fn fixture_dir(args: &[String]) -> std::path::PathBuf {
    arg(args, "--fixtures")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(engine::fixture_dir)
}

/// Loads and validates the captured fixtures and prints a summary.
fn cmd_check(args: &[String]) {
    use rsh_proto_ldap::DirectoryStore;
    let dir = fixture_dir(args);
    let fx = engine::load(&dir);
    let store: &dyn DirectoryStore = fx.directory.as_ref();
    println!(
        "persona {}: {} results, {} controls, {} extended operations",
        fx.persona.name,
        fx.persona.results.len(),
        fx.persona.controls.len(),
        fx.persona.extended.len()
    );
    println!(
        "directory: {} entries, naming contexts {:?}",
        store.len(),
        store.naming_contexts()
    );
    let scen = dir.join("scenarios.yaml");
    if scen.exists() {
        println!(
            "scenarios: {}",
            load_scenarios(&scen.to_string_lossy()).len()
        );
    }
}

/// Replays the scenarios against the engine in memory.
async fn cmd_engine(args: &[String]) {
    let dir = fixture_dir(args);
    let fx = engine::load(&dir);
    let file = arg(args, "--scenarios")
        .unwrap_or_else(|| dir.join("scenarios.yaml").to_string_lossy().into_owned());
    let only = args_all(args, "--only");
    let slow = args.iter().any(|a| a == "--slow");
    let env: Arc<dyn rsh_base::Env> = Arc::new(rsh_base::SystemEnv::new());
    let (h, tls) = if dir.join("ntlm.yaml").exists() {
        samba_ad::handler(&fx, env.clone())
    } else {
        let tls = Arc::new(engine::RustlsUpgrader::self_signed());
        (engine::handler(&fx, tls.clone()), tls)
    };
    let mut result: Transcripts = BTreeMap::new();
    let scenarios = load_scenarios(&file);
    for sc in &scenarios {
        if !only.is_empty() && !only.contains(&sc.id) {
            continue;
        }
        if sc.slow && !slow && only.is_empty() {
            continue;
        }
        let t = engine::run_in_memory(sc, &fx, h.clone(), tls.clone(), env.clone()).await;
        result.insert(sc.id.clone(), t);
    }
    if let Some(out) = arg(args, "--out") {
        let text = serde_json::to_string_pretty(&result).expect("json");
        std::fs::write(&out, text).unwrap_or_else(|e| panic!("{out}: {e}"));
    }
    let reference = arg(args, "--reference").or_else(|| {
        let p = dir.join("reference.json");
        p.exists().then(|| p.to_string_lossy().into_owned())
    });
    let Some(reference) = reference else {
        println!("{} scenarios run", result.len());
        return;
    };
    let a = load_transcripts(&reference);
    let (mut same, mut differ, mut missing) = (0, 0, 0);
    for sc in &scenarios {
        match (a.get(&sc.id), result.get(&sc.id)) {
            (Some(x), Some(y)) => {
                let d = scenario::compare(&sc.id, x, y);
                if d.is_empty() {
                    same += 1;
                } else {
                    differ += 1;
                    for x in d {
                        println!("DIFF {}: {}", x.scenario, x.detail);
                    }
                }
            }
            _ => missing += 1,
        }
    }
    println!("identical {same}, different {differ}, missing {missing}");
}

/// Serves the engine with the captured persona on TCP (LDAP and LDAPS).
async fn cmd_serve(args: &[String]) {
    let dir = fixture_dir(args);
    let fx = engine::load(&dir);
    let (tls, certificate) = match (arg(args, "--cert"), arg(args, "--key")) {
        (Some(c), Some(k)) => {
            use rustls::pki_types::pem::PemObject;
            let cert = std::path::Path::new(&c);
            let der = rustls::pki_types::CertificateDer::from_pem_file(cert)
                .expect("certificate file")
                .to_vec();
            (
                engine::RustlsUpgrader::from_pem(cert, std::path::Path::new(&k)),
                der,
            )
        }
        _ => engine::RustlsUpgrader::self_signed_with_certificate(),
    };
    let tls = Arc::new(tls);
    let env: Arc<dyn rsh_base::Env> = Arc::new(rsh_base::SystemEnv::new());
    let h = if dir.join("ntlm.yaml").exists() {
        samba_ad::handler_with(&fx, env.clone(), tls.clone(), &certificate, &dir)
    } else {
        engine::handler(&fx, tls.clone())
    };
    let ldap = arg(args, "--ldap").unwrap_or_else(|| "127.0.0.1:18190".into());
    let ldaps = arg(args, "--ldaps").unwrap_or_else(|| "127.0.0.1:18191".into());
    let cldap = arg(args, "--cldap").unwrap_or_else(|| ldap.clone());
    let mut tasks = Vec::new();
    if fx.persona.cldap.is_some() {
        let directory: Arc<dyn rsh_proto_ldap::DirectoryStore> = fx.directory.clone();
        let mut responder = CldapResponder::new(fx.persona.clone(), directory).expect("cldap");
        let socket = tokio::net::UdpSocket::bind(&cldap)
            .await
            .unwrap_or_else(|e| panic!("bind {cldap}/udp: {e}"));
        eprintln!("listening on {cldap} (cldap)");
        let env = env.clone();
        tasks.push(tokio::spawn(async move {
            let mut buf = vec![0u8; 65536];
            loop {
                let Ok((n, peer)) = socket.recv_from(&mut buf).await else {
                    continue;
                };
                let datagram = buf.get(..n).unwrap_or_default();
                for action in responder.handle_datagram(env.now(), peer, datagram) {
                    if let CldapAction::Reply { to, payload } = action {
                        let _ = socket.send_to(&payload, to).await;
                    }
                }
            }
        }));
    }
    for (addr, secure) in [(ldap, false), (ldaps, true)] {
        let listener = tokio::net::TcpListener::bind(&addr)
            .await
            .unwrap_or_else(|e| panic!("bind {addr}: {e}"));
        eprintln!(
            "listening on {addr} ({})",
            if secure { "ldaps" } else { "ldap" }
        );
        let (fx, h, tls, env) = (fx.clone(), h.clone(), tls.clone(), env.clone());
        tasks.push(tokio::spawn(async move {
            loop {
                let Ok((s, _)) = listener.accept().await else {
                    continue;
                };
                let _ = s.set_nodelay(true);
                let (fx, h, tls, env) = (fx.clone(), h.clone(), tls.clone(), env.clone());
                tokio::spawn(async move {
                    engine::serve(Box::new(s), secure, &fx, h, tls, env).await;
                });
            }
        }));
    }
    for t in tasks {
        let _ = t.await;
    }
}

#[tokio::main]
async fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("run") => cmd_run(&args).await,
        Some("compare") => cmd_compare(&args),
        Some("stable") => cmd_stable(&args),
        Some("engine") => cmd_engine(&args).await,
        Some("serve") => cmd_serve(&args).await,
        Some("check") => cmd_check(&args),
        _ => {
            eprintln!("usage: lab_scenarios run|compare|stable|engine|serve|check ...");
            std::process::exit(2);
        }
    }
}
