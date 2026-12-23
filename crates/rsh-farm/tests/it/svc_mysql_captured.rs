//! The MySQL 8.4.13 capture served by the farm.
//!
//! The catalogue loads the captured engine persona and recorded exchanges of `rsh-proto-mysql`
//! (`tests/fixtures/captured-mysql-8.4.13`, read in place), the node serves them on a decoy
//! through the real session pipeline (frontend, honey accounts, the decoy's connection counter
//! and authentication cache, TLS, recorder), and the engine's own scenario runner replays the
//! scenarios against the farm listener over TCP. Every packet must equal the reference's after
//! the runner's normalisation (scramble, connection id, RSA key, server counters) and one more
//! mask: the client's address, which error messages show.
#![cfg(feature = "svc-mysql")]

#[path = "../../../rsh-proto-mysql/tests/scenario/mod.rs"]
mod scenario;

use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

use regex::Regex;
use rsh_base::Transport;
use rsh_core::fleet::Surface;
use rsh_farm::NodeConfig;
use scenario::{BoxStream, Connector, Observed, Recording, ScenarioFile};
use serde::Deserialize;

use crate::common::*;

/// Surface port of the MySQL decoy.
const MY: u16 = 3306;
/// How the reference saw the client (the lab gateway's address on the lab network).
const REFERENCE_CLIENT: &str = "10.231.10.2";

fn captured() -> PathBuf {
    crate_dir().join("../rsh-proto-mysql/tests/fixtures/captured-mysql-8.4.13")
}

fn read(name: &str) -> String {
    std::fs::read_to_string(captured().join(name)).unwrap_or_else(|e| panic!("{name}: {e}"))
}

#[derive(Deserialize)]
struct Expected {
    format: String,
    recordings: Vec<Recording>,
}

fn configure(c: &mut NodeConfig) {
    let fx = crate_dir().join("tests/fixtures/svc-mysql");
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
        "mysql",
        "illustrative-gateway",
        fx.join("illustrative-mysql-captured-service.yaml"),
    );
    put(
        "mysql-persona",
        "captured-mysql-8.4.13",
        captured().join("persona.yaml"),
    );
    put(
        "mysql-dialect",
        "captured-mysql-8.4.13",
        captured().join("exchanges.yaml"),
    );
}

async fn farm() -> Farm {
    Farm::start(FarmOpts {
        configure: Some(Box::new(|c: &mut NodeConfig, _| configure(c))),
        decoys_from: Some(Box::new(|f: &Fleet| {
            let surface = Surface {
                port: MY,
                transport: Transport::Tcp,
                protocol: "mysql".into(),
                tls: None,
            };
            vec![f.decoy_with(&f.decoy, DECOY_IP, vec![surface])]
        })),
        ..FarmOpts::default()
    })
    .await
}

struct Tcp(SocketAddr);

impl Connector for Tcp {
    fn connect(&self) -> futures::future::BoxFuture<'_, std::io::Result<BoxStream>> {
        Box::pin(async move {
            let s = tokio::net::TcpStream::connect(self.0).await?;
            s.set_nodelay(true)?;
            Ok(Box::new(s) as BoxStream)
        })
    }

    fn tls(&self, s: BoxStream) -> futures::future::BoxFuture<'_, std::io::Result<BoxStream>> {
        Box::pin(scenario::tls_connect(s, "db01.northwind-trading.example"))
    }
}

/// The client's address, as the reference and as the farm saw it, replaced by one marker,
/// with the length byte in front of a `user@address` value (its length follows the address).
fn mask_client(mut r: Recording) -> Recording {
    let length = Regex::new(r"\\x[0-9a-f]{2}([a-z_]+@<client>)").unwrap_or_else(|e| panic!("{e}"));
    for step in &mut r.steps {
        for p in &mut step.packets {
            let masked = p
                .replace(REFERENCE_CLIENT, "<client>")
                .replace("127.0.0.1", "<client>");
            *p = length.replace_all(&masked, "<len>$1").into_owned();
        }
    }
    r
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_farm_answers_the_mysql_reference_scenarios_packet_for_packet() {
    let file: ScenarioFile = serde_yaml_ng::from_str(&read("scenarios.yaml"))
        .unwrap_or_else(|e| panic!("scenarios: {e}"));
    let expected: Expected =
        serde_yaml_ng::from_str(&read("expected.yaml")).unwrap_or_else(|e| panic!("expected: {e}"));
    assert_eq!(expected.format, "rsh-mysql-scenario-expected/1");
    let mut farm = farm().await;
    let connector = Tcp(farm.addr(DECOY_IP, MY));
    let mut observed = Observed::default();
    let mut compared = 0;
    let mut different = Vec::new();
    for sc in &file.scenarios {
        let want = expected
            .recordings
            .iter()
            .find(|r| r.id == sc.id)
            .unwrap_or_else(|| panic!("{}: no expected recording", sc.id));
        let (masks, replace) = scenario::compile_masks(&file, sc);
        let mut attempt = 0;
        let got = loop {
            let got = scenario::run(&connector, sc, Duration::from_secs(5)).await;
            let got = scenario::normalize(&got, &masks, &replace, &mut observed);
            // A client that writes to a server that has just closed reads the end or a reset,
            // whichever packet its kernel sees first. A server that resets does so every time.
            let reset = got.steps.iter().any(|s| s.end.contains("reset by peer"));
            attempt += 1;
            if !reset || attempt == 4 {
                break got;
            }
        };
        // Scenarios that set the server's state up, and the ones the engine documents as not
        // reproduced, are run (they change the state) but not compared.
        if sc.setup || sc.known_difference.is_some() {
            continue;
        }
        compared += 1;
        let diffs = scenario::compare(&mask_client(want.clone()), &mask_client(got));
        if !diffs.is_empty() {
            different.push(format!(
                "{}:\n{}",
                sc.id,
                diffs.into_iter().take(4).collect::<Vec<_>>().join("\n")
            ));
        }
    }
    assert!(compared >= 70, "only {compared} scenarios compared");
    assert!(
        different.is_empty(),
        "{} of {compared} scenarios differ from MySQL 8.4.13:\n{}",
        different.len(),
        different.join("\n")
    );
    // One connection counter for the decoy: ids advance by one per connection.
    assert!(
        observed.conn_ids.windows(2).all(|w| w[1] == w[0] + 1),
        "{:?}",
        observed.conn_ids
    );
    assert_events_valid(&farm.event_values());
    farm.stop().await;
}
