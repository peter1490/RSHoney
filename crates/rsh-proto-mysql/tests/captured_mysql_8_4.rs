//! Offline regression against MySQL 8.4.13 LTS (official image).
//!
//! The scenarios of `tests/fixtures/captured-mysql-8.4.13/scenarios.yaml` (real client actions:
//! logins over TLS and RSA, scanner statements, attacker statements, every command byte…) were
//! replayed against the Golden Lab reference `mysql-8.4.13`; `expected.yaml` holds what the
//! reference sent, normalised where it varies between repetitions (scramble, connection id,
//! RSA key, server counters). Here the same scenarios are replayed against the engine serving
//! the captured persona and recorded exchanges, and compared byte for byte after the same
//! normalisation. Neither Docker nor the lab binary is needed.
//!
//! A scenario with `known_difference` documents a behaviour the engine does not reproduce on
//! purpose or yet; it is reported, not failed, and the test fails if it unexpectedly matches
//! (so the note is removed when the difference is closed).
//!
//! The optional live re-capture is `captured_mysql_8_4_live_reference` below: it skips unless
//! `RSH_MYSQL_LAB_TARGET` names a running reference (`lab/up.sh mysql-8.4.13`).

mod common;
#[path = "scenario/mod.rs"]
mod scenario;

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use rsh_base::{ConnInfo, Env, TestEnv};
use rsh_proto_mysql::{MyPersona, MyServices, RecordedResponder, serve_connection};
use scenario::{BoxStream, Connector, Observed, Recording, ScenarioFile};
use serde::Deserialize;

const DIR: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/fixtures/captured-mysql-8.4.13"
);
/// How the reference saw the client (the lab gateway's address on the lab network).
const PEER: Ipv4Addr = Ipv4Addr::new(10, 231, 10, 2);

#[derive(Deserialize)]
struct Expected {
    format: String,
    recordings: Vec<Recording>,
}

fn read(name: &str) -> String {
    std::fs::read_to_string(format!("{DIR}/{name}")).expect("fixture readable")
}

pub fn persona() -> MyPersona {
    let p: MyPersona = serde_yaml_ng::from_str(&read("persona.yaml")).expect("persona parses");
    p.validate().expect("persona validates");
    p
}

fn scenarios() -> ScenarioFile {
    serde_yaml_ng::from_str(&read("scenarios.yaml")).expect("scenarios parse")
}

/// The engine behind an in-memory stream, one task per connection; the services (connection
/// counter, authentication cache) are shared like a server's.
struct Engine {
    persona: Arc<MyPersona>,
    services: Arc<MyServices>,
    env: Arc<dyn Env>,
    port: std::sync::atomic::AtomicU16,
}

impl Engine {
    fn new() -> Self {
        let responder =
            RecordedResponder::from_yaml(&read("exchanges.yaml")).expect("exchanges load");
        let services = MyServices::new(Arc::new(responder))
            .with_auth_policy(Arc::new(common::Honey::with(&[
                ("root", "LabRoot-2026"),
                ("erp_app", "erp-app-2026"),
            ])))
            .with_tls(common::rustls_upgrader())
            .with_sequential_ids(9)
            .with_auth_cache(1024);
        Self {
            persona: Arc::new(persona()),
            services: Arc::new(services),
            env: Arc::new(TestEnv::new(1_797_404_190, 7)),
            port: std::sync::atomic::AtomicU16::new(40_000),
        }
    }
}

impl Connector for Engine {
    fn connect(&self) -> futures::future::BoxFuture<'_, std::io::Result<BoxStream>> {
        Box::pin(async move {
            let (client, server) = tokio::io::duplex(1 << 20);
            let mut conn = ConnInfo::for_test();
            let port = self.port.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            conn.peer = SocketAddr::new(IpAddr::V4(PEER), port);
            tokio::spawn(serve_connection(
                server,
                conn,
                self.persona.clone(),
                self.services.clone(),
                self.env.clone(),
            ));
            Ok(Box::new(client) as BoxStream)
        })
    }
    fn tls(&self, s: BoxStream) -> futures::future::BoxFuture<'_, std::io::Result<BoxStream>> {
        Box::pin(scenario::tls_connect(s, "db01.northwind-trading.example"))
    }
}

struct Outcome {
    compared: usize,
    identical: Vec<String>,
    different: Vec<(String, Vec<String>)>,
    known: Vec<(String, String, bool)>,
    observed: Observed,
}

async fn replay(connector: &dyn Connector, expected: &Expected) -> Outcome {
    let file = scenarios();
    let mut out = Outcome {
        compared: 0,
        identical: Vec::new(),
        different: Vec::new(),
        known: Vec::new(),
        observed: Observed::default(),
    };
    for sc in &file.scenarios {
        let Some(want) = expected.recordings.iter().find(|r| r.id == sc.id) else {
            panic!("scenario {} has no expected recording", sc.id);
        };
        let rec = scenario::run(connector, sc, Duration::from_secs(5)).await;
        let (masks, replace) = scenario::compile_masks(&file, sc);
        let got = scenario::normalize(&rec, &masks, &replace, &mut out.observed);
        if sc.setup {
            continue;
        }
        let diffs = scenario::compare(want, &got);
        out.compared += 1;
        match (&sc.known_difference, diffs.is_empty()) {
            (Some(why), same) => out.known.push((sc.id.clone(), why.clone(), same)),
            (None, true) => out.identical.push(sc.id.clone()),
            (None, false) => out.different.push((sc.id.clone(), diffs)),
        }
    }
    out
}

fn report(o: &Outcome) -> String {
    let mut s = format!(
        "{} scenarios compared, {} identical, {} different, {} with a known difference\n",
        o.compared,
        o.identical.len(),
        o.different.len(),
        o.known.len()
    );
    for (id, diffs) in &o.different {
        s.push_str(&format!("DIFF {id}:\n"));
        for d in diffs.iter().take(6) {
            s.push_str(&format!("  {d}\n"));
        }
    }
    for (id, why, same) in &o.known {
        let state = if *same { "now IDENTICAL" } else { "differs" };
        s.push_str(&format!("KNOWN {id} ({state}): {why}\n"));
    }
    s
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn captured_mysql_8_4_replay_matches_reference() {
    let expected: Expected =
        serde_yaml_ng::from_str(&read("expected.yaml")).expect("expected parses");
    assert_eq!(expected.format, "rsh-mysql-scenario-expected/1");
    let engine = Engine::new();
    let o = replay(&engine, &expected).await;
    let text = report(&o);
    println!("{text}");
    assert!(o.different.is_empty(), "{text}");
    assert!(
        o.known.iter().all(|(_, _, same)| !same),
        "a known difference is closed; remove its note:\n{text}"
    );
    // The scramble class of the reference: 20 bytes in 1..=127 without `$`.
    let p = persona();
    let r = &p.greeting.scramble;
    assert!(o.observed.scramble_lens.iter().all(|l| *l == 20));
    assert!(
        o.observed
            .scramble_bytes
            .iter()
            .all(|b| (r.min..=r.max).contains(b) && !r.exclude.contains(b))
    );
    // Connection ids advance by one per connection, failed ones included.
    assert!(o.observed.conn_ids.windows(2).all(|w| w[1] == w[0] + 1));
}

/// Re-captures from a running reference and checks the fixture is still what it sends.
/// Skips unless `RSH_MYSQL_LAB_TARGET` is set (for example `127.0.0.1:18150` after
/// `lab/up.sh mysql-8.4.13`); the reference must be fresh (its authentication cache is
/// emptied by the first scenario, but its connection counter and RSA key are its own).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn captured_mysql_8_4_live_reference() {
    let Ok(target) = std::env::var("RSH_MYSQL_LAB_TARGET") else {
        eprintln!("skipped: RSH_MYSQL_LAB_TARGET is not set (no lab reference)");
        return;
    };
    struct Tcp(String);
    impl Connector for Tcp {
        fn connect(&self) -> futures::future::BoxFuture<'_, std::io::Result<BoxStream>> {
            Box::pin(async move {
                let s = tokio::net::TcpStream::connect(&self.0).await?;
                s.set_nodelay(true)?;
                Ok(Box::new(s) as BoxStream)
            })
        }
        fn tls(&self, s: BoxStream) -> futures::future::BoxFuture<'_, std::io::Result<BoxStream>> {
            Box::pin(scenario::tls_connect(s, "db01.northwind-trading.example"))
        }
    }
    if tokio::net::TcpStream::connect(&target).await.is_err() {
        eprintln!("skipped: no server at {target}");
        return;
    }
    let expected: Expected =
        serde_yaml_ng::from_str(&read("expected.yaml")).expect("expected parses");
    let o = replay(&Tcp(target), &expected).await;
    let text = report(&o);
    println!("{text}");
    let unexpected: Vec<_> = o.different.iter().map(|(id, _)| id.clone()).collect();
    assert!(unexpected.is_empty(), "{text}");
}
