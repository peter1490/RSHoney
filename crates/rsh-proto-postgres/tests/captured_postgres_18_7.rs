//! Regression test against PostgreSQL 18.7 (lab reference `postgres-18.7`).
//!
//! Every scenario of `tests/fixtures/captured-postgres-18.7/scenarios.yaml` is replayed in
//! process against the engine serving the captured persona and exchanges, and the normalised
//! transcript is compared byte for byte with what the reference sent
//! (`reference-transcripts.json`, captured by `examples/lab_probe`; see `PROVENANCE.md` there).
//! Needs neither Docker nor rsh-lab.
//!
//! `live_reference_still_matches_fixture` re-captures the scenarios from a running reference
//! and compares them with the checked-in transcripts. It runs only with `RSH_PG_LIVE=1` and
//! skips cleanly when Docker, the reference container or the rsh-lab binary is missing.

mod common;
#[path = "scenario/mod.rs"]
mod scenario;

use std::collections::BTreeMap;
use std::sync::Arc;

use rsh_base::{ConnInfo, Env, TestEnv};
use rsh_proto_postgres::{PgPersona, PgServices, RecordedResponder, serve_connection};
use scenario::{Scenario, Transcript};

const DIR: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/fixtures/captured-postgres-18.7"
);

/// The address the reference saw every client as (its lab gateway); error texts carry it.
const LAB_PEER: &str = "10.231.11.2:40000";

/// Scenarios whose engine transcript still differs from the reference, with the cause.
/// An entry that starts to match fails the test, so the list stays exact.
const KNOWN_DIFFERENCES: &[(&str, &str)] = &[];

fn read(name: &str) -> String {
    std::fs::read_to_string(format!("{DIR}/{name}")).expect("fixture readable")
}

fn persona() -> PgPersona {
    let p: PgPersona = serde_yaml_ng::from_str(&read("persona.yaml")).expect("persona parses");
    p.validate().expect("persona validates");
    p
}

fn accounts() -> common::Honey {
    #[derive(serde::Deserialize)]
    struct Accounts {
        accounts: Vec<Account>,
    }
    #[derive(serde::Deserialize)]
    struct Account {
        user: String,
        password: String,
    }
    let a: Accounts = serde_yaml_ng::from_str(&read("lab-accounts.yaml")).expect("accounts parse");
    common::Honey(
        a.accounts
            .into_iter()
            .map(|a| (a.user, a.password))
            .collect(),
    )
}

fn services() -> Arc<PgServices> {
    let responder = RecordedResponder::from_yaml(&read("exchanges.yaml")).expect("exchanges load");
    Arc::new(PgServices::new(Arc::new(responder)).with_auth_policy(Arc::new(accounts())))
}

fn reference() -> BTreeMap<String, Transcript> {
    let list: Vec<Transcript> =
        serde_json::from_str(&read("reference-transcripts.json")).expect("transcripts parse");
    list.into_iter().map(|t| (t.scenario.clone(), t)).collect()
}

async fn run_engine(
    sc: &Scenario,
    persona: Arc<PgPersona>,
    services: Arc<PgServices>,
) -> Transcript {
    let (mut client, server) = tokio::io::duplex(1 << 20);
    let conn = ConnInfo {
        peer: LAB_PEER.parse().expect("address"),
        ..ConnInfo::for_test()
    };
    let env: Arc<dyn Env> = Arc::new(TestEnv::new(1_767_225_600, 7));
    let task = tokio::spawn(serve_connection(server, conn, persona, services, env));
    let t = scenario::run(&mut client, sc).await;
    drop(client);
    let _ = task.await;
    scenario::normalize(sc, &t)
}

#[tokio::test(start_paused = true)]
async fn engine_answers_like_the_reference() {
    let file = scenario::load(&read("scenarios.yaml")).expect("scenarios load");
    let expected = reference();
    let persona = Arc::new(persona());
    let services = services();
    let known: BTreeMap<&str, &str> = KNOWN_DIFFERENCES.iter().copied().collect();
    let mut failures = Vec::new();
    let mut matched = 0usize;
    for sc in &file.scenarios {
        let Some(exp) = expected.get(&sc.id) else {
            failures.push(format!("{}: no reference transcript", sc.id));
            continue;
        };
        let actual = run_engine(sc, persona.clone(), services.clone()).await;
        match (
            scenario::first_difference(exp, &actual),
            known.get(sc.id.as_str()),
        ) {
            (None, None) => matched += 1,
            (Some(d), None) => failures.push(format!("{}: {d}", sc.id)),
            (None, Some(_)) => failures.push(format!(
                "{}: listed in KNOWN_DIFFERENCES but now matches; remove the entry",
                sc.id
            )),
            (Some(_), Some(_)) => {}
        }
    }
    assert!(
        failures.is_empty(),
        "{} of {} scenarios differ from the reference:\n\n{}",
        failures.len(),
        file.scenarios.len(),
        failures.join("\n\n")
    );
    assert_eq!(matched + known.len(), file.scenarios.len());
}

const REPO: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../..");

fn skip(why: &str) {
    eprintln!("live_reference_still_matches_fixture skipped: {why}");
}

fn reference_running() -> bool {
    std::process::Command::new("docker")
        .args([
            "ps",
            "--filter",
            "name=rshlab-postgres-18-7-db",
            "--format",
            "{{.Names}}",
        ])
        .output()
        .is_ok_and(|o| o.status.success() && !o.stdout.is_empty())
}

/// Opt-in (`RSH_PG_LIVE=1`, after `lab/up.sh postgres-18.7`): the running reference still
/// answers every scenario as `reference-transcripts.json` says, and psql and nmap
/// (`lab-tools.yaml`, through `rsh-lab tools`) see the same server in the reference and in the
/// engine served on a local port. `RSH_PG_LIVE_TARGET` (default `127.0.0.1:18160`) and
/// `RSH_LAB_BIN` (default `lab/out/bin/rsh-lab`) override the defaults.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn live_reference_still_matches_fixture() {
    if std::env::var("RSH_PG_LIVE").as_deref() != Ok("1") {
        return skip("set RSH_PG_LIVE=1 after lab/up.sh postgres-18.7");
    }
    if !reference_running() {
        return skip("Docker or the postgres-18.7 reference is not running");
    }
    let lab =
        std::env::var("RSH_LAB_BIN").unwrap_or_else(|_| format!("{REPO}/lab/out/bin/rsh-lab"));
    if !std::path::Path::new(&lab).is_file() {
        return skip("no rsh-lab binary (RSH_LAB_BIN)");
    }
    let target =
        std::env::var("RSH_PG_LIVE_TARGET").unwrap_or_else(|_| "127.0.0.1:18160".to_owned());
    let mut failures = Vec::new();

    // 1. The reference still answers as recorded.
    let file = scenario::load(&read("scenarios.yaml")).expect("scenarios load");
    let expected = reference();
    for sc in &file.scenarios {
        let Ok(mut io) = tokio::net::TcpStream::connect(&target).await else {
            failures.push(format!("{}: cannot connect to {target}", sc.id));
            continue;
        };
        let t = scenario::normalize(sc, &scenario::run(&mut io, sc).await);
        if let Some(exp) = expected.get(&sc.id)
            && let Some(d) = scenario::first_difference(exp, &t)
        {
            failures.push(format!("reference drift, {}: {d}", sc.id));
        }
    }

    // 2. Real clients see the same server: the engine on a local port against the reference.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let port = listener.local_addr().expect("local address").port();
    let (persona, services) = (Arc::new(persona()), services());
    let server = tokio::spawn(async move {
        while let Ok((io, _)) = listener.accept().await {
            let conn = ConnInfo {
                peer: LAB_PEER.parse().expect("address"),
                ..ConnInfo::for_test()
            };
            let env: Arc<dyn Env> = Arc::new(rsh_base::SystemEnv::new());
            tokio::spawn(serve_connection(
                io,
                conn,
                persona.clone(),
                services.clone(),
                env,
            ));
        }
    });
    let dir = std::env::temp_dir().join(format!("rsh-proto-postgres-live-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("temporary directory");
    let reference_target = format!("{REPO}/lab/refs/postgres-18.7/a/target.yaml");
    let candidate = std::fs::read_to_string(&reference_target)
        .expect("reference target")
        .replace("port: 18160", &format!("port: {port}"));
    let candidate_target = dir.join("target.yaml");
    std::fs::write(&candidate_target, candidate).expect("candidate target");
    let out = dir.join("tools.json");
    let args: Vec<String> = vec![
        "tools".into(),
        "--config".into(),
        format!("{DIR}/lab-tools.yaml"),
        "--reference".into(),
        reference_target,
        "--candidate".into(),
        candidate_target.display().to_string(),
        "--service".into(),
        "postgres".into(),
        "--scheme".into(),
        "postgres".into(),
        "--out".into(),
        out.display().to_string(),
    ];
    let status = tokio::task::spawn_blocking(move || {
        std::process::Command::new(lab)
            .current_dir(REPO)
            .args(args)
            .status()
    })
    .await
    .expect("rsh-lab task");
    server.abort();
    match status {
        Ok(s) if s.success() => {}
        other => failures.push(format!("rsh-lab tools failed: {other:?}")),
    }
    let tools: serde_json::Value = std::fs::read_to_string(&out)
        .ok()
        .and_then(|t| serde_json::from_str(&t).ok())
        .unwrap_or_default();
    if tools["total"].as_u64().is_none() || tools["passed"] != tools["total"] {
        failures.push(format!(
            "tools: {} of {} with the same verdict ({})",
            tools["passed"],
            tools["total"],
            out.display()
        ));
    } else {
        let _ = std::fs::remove_dir_all(&dir);
    }
    assert!(failures.is_empty(), "{}", failures.join("\n\n"));
}
