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

/// The captured persona with the line `replication-scenarios.yaml` was captured with added to
/// the reference's `pg_hba.conf`.
fn replication_persona() -> PgPersona {
    let mut p = persona();
    let rule =
        serde_yaml_ng::from_str("{ connection: any, replication: true, method: scram-sha-256 }")
            .expect("rule parses");
    p.auth.rules.insert(0, rule);
    p.validate().expect("persona validates");
    p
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
    transcripts("reference-transcripts.json")
}

fn transcripts(name: &str) -> BTreeMap<String, Transcript> {
    let list: Vec<Transcript> = serde_json::from_str(&read(name)).expect("transcripts parse");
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
    let replication = scenario::load(&read("replication-scenarios.yaml")).expect("scenarios load");
    let families = scenario::load(&read("families-scenarios.yaml")).expect("scenarios load");
    // Names no exchange was derived from: these exercise the patterns of `generalise.yaml`.
    let held_out = scenario::load(&read("families-probe.yaml")).expect("scenarios load");
    let server_files =
        scenario::load(&read("server-files-scenarios.yaml")).expect("scenarios load");
    let gaps = scenario::load(&read("gaps-scenarios.yaml")).expect("scenarios load");
    // Every statement only one of the two roles had sent, sent by the other.
    let other_role = scenario::load(&read("other-role-scenarios.yaml")).expect("scenarios load");
    let mut expected = reference();
    expected.extend(transcripts("other-role-transcripts.json"));
    // Details the engine answers itself; these recordings are not in the exchanges.
    let session = scenario::load(&read("session-scenarios.yaml")).expect("scenarios load");
    expected.extend(transcripts("session-transcripts.json"));
    let limits = scenario::load(&read("file-limits-scenarios.yaml")).expect("scenarios load");
    expected.extend(transcripts("file-limits-transcripts.json"));
    expected.extend(transcripts("server-files-transcripts.json"));
    expected.extend(transcripts("gaps-transcripts.json"));
    expected.extend(transcripts("replication-transcripts.json"));
    expected.extend(transcripts("families-transcripts.json"));
    expected.extend(transcripts("families-probe-transcripts.json"));
    let with_hba = Arc::new(replication_persona());
    let persona = Arc::new(persona());
    let services = services();
    let known: BTreeMap<&str, &str> = KNOWN_DIFFERENCES.iter().copied().collect();
    let mut failures = Vec::new();
    let mut matched = 0usize;
    let all = (file.scenarios.iter().map(|s| (s, &persona)))
        .chain(replication.scenarios.iter().map(|s| (s, &with_hba)))
        .chain(families.scenarios.iter().map(|s| (s, &persona)))
        .chain(held_out.scenarios.iter().map(|s| (s, &persona)))
        .chain(server_files.scenarios.iter().map(|s| (s, &persona)))
        .chain(gaps.scenarios.iter().map(|s| (s, &persona)))
        .chain(other_role.scenarios.iter().map(|s| (s, &persona)))
        .chain(session.scenarios.iter().map(|s| (s, &persona)))
        .chain(limits.scenarios.iter().map(|s| (s, &persona)));
    for (sc, persona) in all {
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
    let total = file.scenarios.len()
        + replication.scenarios.len()
        + families.scenarios.len()
        + held_out.scenarios.len()
        + server_files.scenarios.len()
        + gaps.scenarios.len()
        + other_role.scenarios.len()
        + session.scenarios.len()
        + limits.scenarios.len();
    assert!(
        failures.is_empty(),
        "{} of {total} scenarios differ from the reference:\n\n{}",
        failures.len(),
        failures.join("\n\n")
    );
    assert_eq!(matched + known.len(), total);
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

/// A connection that sent its startup packet and no password: it holds a slot.
async fn hold(persona: Arc<PgPersona>, services: Arc<PgServices>) -> tokio::io::DuplexStream {
    let (mut client, server) = tokio::io::duplex(4096);
    let conn = ConnInfo {
        peer: LAB_PEER.parse().expect("address"),
        ..ConnInfo::for_test()
    };
    let env: Arc<dyn Env> = Arc::new(TestEnv::new(1_767_225_600, 11));
    tokio::spawn(serve_connection(server, conn, persona, services, env));
    common::send(
        &mut client,
        &common::startup(&[("user", "postgres"), ("database", "postgres")]),
    )
    .await;
    let first = common::read_msg(&mut client).await.expect("an answer");
    assert_eq!(
        first.tag, b'R',
        "a held connection is asked for its password"
    );
    client
}

/// `max_connections` and `superuser_reserved_connections`: the refusals of
/// `connection-limits.yaml`, with as many connections held as the reference held.
#[tokio::test(start_paused = true)]
async fn connection_limits_are_refused_like_the_reference() {
    let file = scenario::load(&read("connection-limits.yaml")).expect("scenarios load");
    let expected: BTreeMap<String, Transcript> =
        serde_json::from_str::<Vec<Transcript>>(&read("connection-limits-transcripts.json"))
            .expect("transcripts parse")
            .into_iter()
            .map(|t| (t.scenario.clone(), t))
            .collect();
    assert_eq!(file.scenarios.len(), expected.len());
    let services = services();
    let mut failures = Vec::new();
    for (prefix, held) in [("conn-full-", 100), ("conn-reserved-", 97)] {
        // One persona: its connections share the slots.
        let persona = Arc::new(persona());
        let mut holders = Vec::new();
        for _ in 0..held {
            holders.push(hold(persona.clone(), services.clone()).await);
        }
        for sc in file.scenarios.iter().filter(|s| s.id.starts_with(prefix)) {
            let actual = run_engine(sc, persona.clone(), services.clone()).await;
            if let Some(d) = scenario::first_difference(&expected[&sc.id], &actual) {
                failures.push(format!("{}: {d}", sc.id));
            }
        }
        // Connections that end give their slots back.
        drop(holders);
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        for _ in 0..100 {
            std::mem::forget(hold(persona.clone(), services.clone()).await);
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

/// The transcript without the SCRAM verifiers that `pg_authid` shows: their salts are drawn
/// at each installation of the reference.
fn without_verifiers(t: &Transcript) -> Transcript {
    let verifier = regex::Regex::new(r"SCRAM-SHA-256\$[0-9]+:[A-Za-z0-9+/=$:]+").expect("regex");
    let mut t = t.clone();
    for r in &mut t.replies {
        for m in &mut r.messages {
            m.body = verifier.replace_all(&m.body, "[verifier]").into_owned();
        }
    }
    t
}

/// Opt-in (`RSH_PG_LIVE=1`, after `lab/up.sh postgres-18.7`): the running reference still
/// answers every scenario as `reference-transcripts.json` says, and psql and nmap
/// (`lab-tools.yaml`, through `rsh-lab tools`) see the same server in the reference and in the
/// engine served on a local port. `RSH_PG_LIVE_TARGET` (default `127.0.0.1:18160`) and
/// `RSH_LAB_BIN` (default `lab/out/bin/rsh-lab`) override the defaults.
///
/// The sessions tagged `tools` create and drop objects and databases, so their answers depend
/// on what ran before them: they are compared alone, on a fresh reference, with
/// `RSH_PG_LIVE_TOOLS=1`; the others (in file order, on a fresh reference) without it.
/// `replication-scenarios.yaml` needs a `pg_hba.conf` line the reference does not have and is
/// compared by hand (`PROVENANCE.md`).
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
    let tools = std::env::var("RSH_PG_LIVE_TOOLS").as_deref() == Ok("1");
    let chosen = file
        .scenarios
        .iter()
        .filter(|s| s.tags.iter().any(|t| t == "tools") == tools);
    for sc in chosen {
        let Ok(mut io) = tokio::net::TcpStream::connect(&target).await else {
            failures.push(format!("{}: cannot connect to {target}", sc.id));
            continue;
        };
        let t = scenario::normalize(sc, &scenario::run(&mut io, sc).await);
        if let Some(exp) = expected.get(&sc.id)
            && let Some(d) =
                scenario::first_difference(&without_verifiers(exp), &without_verifiers(&t))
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

/// The engine finds lexical errors itself, in the statement as it was sent. A recorded one
/// would be given to every statement with the same normalised text, valid ones included.
#[test]
fn no_exchange_answers_with_a_lexical_error() {
    const LEXICAL: &[&str] = &[
        "unterminated",
        "zero-length delimited identifier",
        "trailing junk",
        "invalid hexadecimal",
        "invalid octal",
        "invalid binary",
        "invalid Unicode",
        "operator too long",
    ];
    fn messages<'a>(v: &'a serde_yaml_ng::Value, out: &mut Vec<&'a str>) {
        match v {
            // An error's fields are pairs: (field type, text).
            serde_yaml_ng::Value::Sequence(s) => match s.as_slice() {
                [
                    serde_yaml_ng::Value::String(k),
                    serde_yaml_ng::Value::String(m),
                ] if k == "M" => {
                    out.push(m);
                }
                _ => s.iter().for_each(|v| messages(v, out)),
            },
            serde_yaml_ng::Value::Mapping(m) => m.values().for_each(|v| messages(v, out)),
            _ => {}
        }
    }
    let d: serde_yaml_ng::Value =
        serde_yaml_ng::from_str(&read("exchanges.yaml")).expect("exchanges parse");
    let mut found = Vec::new();
    messages(&d["exchanges"], &mut found);
    assert!(found.len() > 100, "{} messages read", found.len());
    let lexical: Vec<&str> = found
        .into_iter()
        .filter(|m| LEXICAL.iter().any(|p| m.starts_with(p)))
        .collect();
    assert!(lexical.is_empty(), "{lexical:?}");
}

/// The role (superuser or not) of every statement the replayed scenarios sent.
fn roles_by_statement() -> BTreeMap<String, std::collections::BTreeSet<bool>> {
    use rsh_proto_postgres::sqltok::{Dialect, normalize_text};

    let superusers = persona().superusers;
    let mut seen: BTreeMap<String, std::collections::BTreeSet<bool>> = BTreeMap::new();
    for name in [
        "scenarios.yaml",
        "replication-scenarios.yaml",
        "families-scenarios.yaml",
        "server-files-scenarios.yaml",
        "gaps-scenarios.yaml",
        "file-limits-scenarios.yaml",
        "other-role-scenarios.yaml",
    ] {
        for sc in scenario::load(&read(name))
            .expect("scenarios load")
            .scenarios
        {
            let mut role = None;
            for step in &sc.steps {
                let query = match step {
                    scenario::Step::Login(l) => {
                        role = Some(superusers.contains(&l.user));
                        continue;
                    }
                    scenario::Step::Startup(st) => {
                        role = st
                            .params
                            .iter()
                            .find(|(k, _)| k == "user")
                            .map(|(_, u)| superusers.contains(u));
                        continue;
                    }
                    scenario::Step::Query(q) => q,
                    scenario::Step::Parse { query, .. } => query,
                    _ => continue,
                };
                let Some(role) = role else { continue };
                let text = query.trim().trim_end_matches(';').trim();
                seen.entry(normalize_text(text, &Dialect::POSTGRES, false, 10_000))
                    .or_default()
                    .insert(role);
            }
        }
    }
    seen
}

/// An answer the reference gave to one kind of role is not given to the other: an exchange
/// whose statement only superusers (or only other roles) sent carries a condition on
/// `is_superuser` (or on the user). A statement sent by both may share one unconditional answer.
#[test]
fn answers_seen_for_one_kind_of_role_are_conditioned_on_it() {
    use rsh_proto_postgres::sqltok::{Dialect, normalize_text};

    #[derive(serde::Deserialize)]
    struct File {
        exchanges: Vec<serde_yaml_ng::Value>,
    }
    let file: File = serde_yaml_ng::from_str(&read("exchanges.yaml")).expect("exchanges parse");
    let seen = roles_by_statement();
    let mut loose = Vec::new();
    let mut conditioned = 0usize;
    for e in &file.exchanges {
        let when = &e["when"];
        if !when["user"].is_null() || !when["settings"]["is_superuser"].is_null() {
            conditioned += 1;
            continue;
        }
        // Replication connections are only open to roles that may replicate.
        let replication_only = when["connection"]
            .as_sequence()
            .is_some_and(|k| !k.iter().any(|k| k.as_str() == Some("normal")));
        let Some(query) = e["match"]["normalized"].as_str() else {
            continue;
        };
        let text = normalize_text(
            query.trim().trim_end_matches(';').trim(),
            &Dialect::POSTGRES,
            false,
            10_000,
        );
        let roles = seen.get(&text).map_or(0, std::collections::BTreeSet::len);
        if roles < 2 && !replication_only {
            loose.push(format!(
                "{} ({roles} role)",
                e["id"].as_str().unwrap_or("?")
            ));
        }
    }
    assert!(
        conditioned > 100,
        "{conditioned} conditioned exchanges read"
    );
    assert!(
        loose.is_empty(),
        "{} exchanges answer a role they were not captured for:\n{}",
        loose.len(),
        loose.join("\n")
    );
}
