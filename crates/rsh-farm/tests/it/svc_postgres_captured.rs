//! The PostgreSQL 18.7 capture served by the farm.
//!
//! The catalogue loads the captured engine persona and recorded exchanges of
//! `rsh-proto-postgres` (`tests/fixtures/captured-postgres-18.7`, read in place), the node
//! serves them on a decoy through the real session pipeline (frontend, honey accounts,
//! recorder), and the engine's own scenario runner replays the scenarios against the farm
//! listener over TCP. Every backend message must equal the reference's after the runner's
//! normalisation (SCRAM values, backend key) and one more mask: the client's address, which
//! error messages show.
#![cfg(feature = "svc-postgres")]

#[path = "../../../rsh-proto-postgres/tests/scenario/mod.rs"]
mod scenario;

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;

use rsh_base::Transport;
use rsh_core::fleet::Surface;
use rsh_farm::NodeConfig;
use scenario::Transcript;
use tokio::sync::Semaphore;
use tokio::task::JoinSet;

use crate::common::*;

/// Surface port of the PostgreSQL decoy.
const PG: u16 = 5432;
/// How the reference saw the client (the lab gateway's address on the lab network).
const REFERENCE_CLIENT: &str = "10.231.11.2";
/// Scenarios replayed at once: most wait a second for silence.
const PARALLEL: usize = 32;

fn captured() -> PathBuf {
    crate_dir().join("../rsh-proto-postgres/tests/fixtures/captured-postgres-18.7")
}

fn read(name: &str) -> String {
    std::fs::read_to_string(captured().join(name)).unwrap_or_else(|e| panic!("{name}: {e}"))
}

fn configure(c: &mut NodeConfig) {
    let fx = crate_dir().join("tests/fixtures/svc-postgres");
    let cat = &mut c.catalog;
    for p in cat.personas.values_mut() {
        *p = fx.join("illustrative-persona-db-captured.yaml");
    }
    let mut put = |kind: &str, name: &str, path: PathBuf| {
        cat.descriptors
            .entry(kind.into())
            .or_default()
            .insert(name.into(), path);
    };
    put(
        "postgres",
        "illustrative-gateway",
        fx.join("illustrative-postgres-captured-service.yaml"),
    );
    put(
        "postgres-persona",
        "captured-postgres-18.7",
        captured().join("persona.yaml"),
    );
    put(
        "postgres-dialect",
        "captured-postgres-18.7",
        captured().join("exchanges.yaml"),
    );
}

async fn farm() -> Farm {
    Farm::start(FarmOpts {
        configure: Some(Box::new(|c: &mut NodeConfig, _| configure(c))),
        decoys_from: Some(Box::new(|f: &Fleet| {
            let surface = Surface {
                port: PG,
                transport: Transport::Tcp,
                protocol: "postgresql".into(),
                tls: None,
            };
            vec![f.decoy_with(&f.decoy, DECOY_IP, vec![surface])]
        })),
        ..FarmOpts::default()
    })
    .await
}

/// The client's address, as the reference and as the farm saw it, replaced by one marker.
fn mask_client(mut t: Transcript) -> Transcript {
    let mask = |s: &str| {
        s.replace(REFERENCE_CLIENT, "<client>")
            .replace("127.0.0.1", "<client>")
    };
    for r in &mut t.replies {
        r.rest = mask(&r.rest);
        for m in &mut r.messages {
            m.body = mask(&m.body);
        }
    }
    t
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_farm_answers_the_postgres_reference_scenarios_message_for_message() {
    let file = scenario::load(&read("scenarios.yaml")).unwrap_or_else(|e| panic!("scenarios: {e}"));
    let list: Vec<Transcript> = serde_json::from_str(&read("reference-transcripts.json"))
        .unwrap_or_else(|e| panic!("transcripts: {e}"));
    let expected: BTreeMap<String, Transcript> =
        list.into_iter().map(|t| (t.scenario.clone(), t)).collect();
    let mut farm = farm().await;
    let addr = farm.addr(DECOY_IP, PG);
    let permits = Arc::new(Semaphore::new(PARALLEL));
    let mut runs = JoinSet::new();
    let total = file.scenarios.len();
    for sc in file.scenarios {
        let permits = permits.clone();
        runs.spawn(async move {
            let _permit = permits.acquire_owned().await;
            let mut io = tokio::net::TcpStream::connect(addr)
                .await
                .unwrap_or_else(|e| panic!("{}: {e}", sc.id));
            let t = scenario::run(&mut io, &sc).await;
            (sc.id.clone(), scenario::normalize(&sc, &t))
        });
    }
    let mut different = BTreeMap::new();
    while let Some(done) = runs.join_next().await {
        let (id, actual) = done.unwrap_or_else(|e| panic!("{e}"));
        let want = expected
            .get(&id)
            .unwrap_or_else(|| panic!("{id}: no reference transcript"));
        if let Some(d) =
            scenario::first_difference(&mask_client(want.clone()), &mask_client(actual))
        {
            different.insert(id, d);
        }
    }
    assert!(total >= 170, "only {total} scenarios");
    assert!(
        different.is_empty(),
        "{} of {total} scenarios differ from PostgreSQL 18.7:\n{}",
        different.len(),
        different
            .iter()
            .map(|(id, d)| format!("{id}: {d}"))
            .collect::<Vec<_>>()
            .join("\n")
    );
    assert_events_valid(&farm.event_values());
    farm.stop().await;
}
