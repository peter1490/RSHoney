//! The OpenLDAP 2.6.10 capture served by the farm.
//!
//! The catalogue loads the captured engine persona and directory of `rsh-proto-ldap`
//! (`tests/fixtures/captured-openldap-2.6.10`) and the captured OpenLDAP TLS persona
//! (`profiles/tls/openldap/2.6.10`), all read in place. The node serves them on a decoy
//! through the real session pipeline (frontend, honey accounts, recorder, StartTLS and LDAPS
//! on the farm's TLS stack), and the engine's scenario runner replays the scenarios over TCP,
//! one at a time. Frames, partial bytes and how each read ends must equal what the engine gives
//! in process with the same documents, scenario by scenario, so that the farm adds nothing and
//! loses nothing; timings are not compared. Where the engine matches the reference, the farm
//! therefore does too. The scenarios it does not are named in [`UNLIKE_OPENLDAP`].
#![cfg(feature = "svc-directory")]

#[path = "../../../rsh-proto-ldap/tests/parity/engine.rs"]
mod engine;
#[path = "../../../rsh-proto-ldap/tests/parity/scenario.rs"]
mod scenario;
#[path = "../../../rsh-proto-ldap/tests/parity/tlsclient.rs"]
mod tlsclient;

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

use rsh_base::Transport;
use rsh_core::fleet::Surface;
use rsh_farm::NodeConfig;
use scenario::{BoxStream, Scenario, TlsClient, Transcript, Transcripts};

use crate::common::*;

/// Surface ports of the directory decoy.
const LDAP: u16 = 389;
const LDAPS: u16 = 636;
/// The server name the reference's clients used.
const SNI: &str = "ldap.northwind-trading.example";

/// The scenarios the engine, and so the farm, does not answer as OpenLDAP 2.6.10 did. A
/// scenario that differs without being here fails the test, and so does one listed here that
/// no longer differs.
const UNLIKE_OPENLDAP: &[&str] = &[
    // Entries come in another order.
    "attrs-userpassword-other-user",
    "deref-always",
    "manage-dsa-it",
    "order-children-people",
    "order-one-root-filter-ou",
    "order-sizelimit-one-root",
    "order-sizelimit-sub-people",
    "order-sub-people-not",
    "order-sub-people-uid-present",
    "search-base-spaces",
    "search-one-level-base",
    "search-one-level-people",
    "search-sub-people",
    "sort-noncritical",
    // A DN naming an unknown attribute type is taken as a name, not refused (34).
    "bind-unknown-attribute-type",
    "search-unknown-attr-type-dn",
    // The identity of the bind is kept across a later StartTLS.
    "starttls-after-bind",
    // Attributes asked for with an option are returned without it.
    "attrs-with-option",
    // A search abandoned in the same packet is answered anyway.
    "search-then-abandon-pipelined",
    // Malformed requests are taken differently: closed, kept open or worded otherwise.
    "mal-constructed-string",
    "mal-delete-constructed",
    "mal-extended-name-wrong-tag",
    "mal-length-octets-5",
    "mal-search-scope-string",
];

fn captured(name: &str) -> PathBuf {
    crate_dir()
        .join("../rsh-proto-ldap/tests/fixtures/captured-openldap-2.6.10")
        .join(name)
}

fn read(name: &str) -> String {
    std::fs::read_to_string(captured(name)).unwrap_or_else(|e| panic!("{name}: {e}"))
}

fn configure(c: &mut NodeConfig) {
    let fx = crate_dir().join("tests/fixtures/svc-directory");
    let cat = &mut c.catalog;
    for p in cat.personas.values_mut() {
        *p = fx.join("illustrative-persona-dc-captured.yaml");
    }
    cat.tls_personas.insert(
        "captured-openldap-2.6.10".into(),
        crate_dir().join("../../profiles/tls/openldap/2.6.10/persona.yaml"),
    );
    let mut put = |kind: &str, name: &str, path: PathBuf| {
        cat.descriptors
            .entry(kind.into())
            .or_default()
            .insert(name.into(), path);
    };
    put(
        "ldap",
        "illustrative-gateway",
        fx.join("illustrative-ldap-captured-service.yaml"),
    );
    put(
        "ldap-persona",
        "captured-openldap-2.6.10",
        captured("persona.yaml"),
    );
    put(
        "ldap-directory",
        "captured-openldap-2.6.10",
        captured("directory.yaml"),
    );
}

async fn farm() -> Farm {
    Farm::start(FarmOpts {
        configure: Some(Box::new(|c: &mut NodeConfig, _| configure(c))),
        decoys_from: Some(Box::new(|f: &Fleet| {
            let surface = |port, protocol: &str| Surface {
                port,
                transport: Transport::Tcp,
                protocol: protocol.into(),
                tls: None,
            };
            vec![f.decoy_with(
                &f.decoy,
                DECOY_IP,
                vec![surface(LDAP, "ldap"), surface(LDAPS, "ldaps")],
            )]
        })),
        ..FarmOpts::default()
    })
    .await
}

async fn replay(sc: &Scenario, ldap: SocketAddr, ldaps: SocketAddr) -> Transcript {
    let secure = sc.service == "ldaps";
    let s = tokio::net::TcpStream::connect(if secure { ldaps } else { ldap })
        .await
        .unwrap_or_else(|e| panic!("{}: {e}", sc.id));
    let _ = s.set_nodelay(true);
    let upgrade: Arc<TlsClient> =
        Arc::new(|io: BoxStream| Box::pin(async move { tlsclient::handshake(io, SNI).await }));
    let io: BoxStream = if secure {
        match tlsclient::handshake(Box::new(s), SNI).await {
            Ok(io) => io,
            Err(e) => panic!("{}: tls: {e}", sc.id),
        }
    } else {
        Box::new(s)
    };
    scenario::run(sc, io, upgrade.as_ref()).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_farm_answers_the_openldap_reference_scenarios() {
    let scenarios =
        scenario::parse_scenarios(&read("scenarios.yaml")).unwrap_or_else(|e| panic!("{e}"));
    let expected: Transcripts =
        serde_json::from_str(&read("reference.json")).unwrap_or_else(|e| panic!("reference: {e}"));
    let mut farm = farm().await;
    let (ldap, ldaps) = (farm.addr(DECOY_IP, LDAP), farm.addr(DECOY_IP, LDAPS));
    let fixture = engine::load(&captured(""));
    let tls = Arc::new(engine::RustlsUpgrader::self_signed());
    let handler = engine::handler(&fixture, tls.clone());
    let env: Arc<dyn rsh_base::Env> = Arc::new(rsh_base::SystemEnv::new());
    let mut compared = 0;
    let mut unlike = Vec::new();
    let mut different = Vec::new();
    for sc in scenarios.iter().filter(|s| !s.slow) {
        let want = expected
            .get(&sc.id)
            .unwrap_or_else(|| panic!("{}: no reference transcript", sc.id));
        let direct =
            engine::run_in_memory(sc, &fixture, handler.clone(), tls.clone(), env.clone()).await;
        let got = replay(sc, ldap, ldaps).await;
        compared += 1;
        for d in scenario::compare(&sc.id, &direct, &got) {
            different.push(format!("{}: {}", d.scenario, d.detail));
        }
        if !scenario::compare(&sc.id, want, &got).is_empty() {
            unlike.push(sc.id.as_str());
        }
    }
    assert!(compared >= 250, "only {compared} scenarios compared");
    assert!(
        different.is_empty(),
        "{} differences between the farm and the engine in {compared} scenarios:\n{}",
        different.len(),
        different.join("\n")
    );
    let new: Vec<&&str> = unlike
        .iter()
        .filter(|id| !UNLIKE_OPENLDAP.contains(id))
        .collect();
    assert!(new.is_empty(), "now unlike OpenLDAP 2.6.10: {new:?}");
    let stale: Vec<&&str> = UNLIKE_OPENLDAP
        .iter()
        .filter(|id| !unlike.contains(id))
        .collect();
    assert!(
        stale.is_empty(),
        "like OpenLDAP again, remove from UNLIKE_OPENLDAP: {stale:?}"
    );
    assert_events_valid(&farm.event_values());
    farm.stop().await;
}
