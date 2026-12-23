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
use rsh_farm::frontend::channel::ChannelFrontend;
use rsh_farm::frontend::{Endpoint, Frontend};
use scenario::{BoxStream, Scenario, TlsClient, Transcript, Transcripts};

use crate::common::*;
use crate::svc_directory_support::Ldap;

/// Surface ports of the directory decoy.
const LDAP: u16 = 389;
const LDAPS: u16 = 636;
/// The server name the reference's clients used.
const SNI: &str = "ldap.northwind-trading.example";

/// The scenarios the engine, and so the farm, does not answer as OpenLDAP 2.6.10 did. A
/// scenario that differs without being here fails the test, and so does one listed here that
/// no longer differs.
const UNLIKE_OPENLDAP: &[&str] = &[
    // A search abandoned in the same packet is answered anyway.
    "search-then-abandon-pipelined",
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

/// A node serving the capture; `frontend` stands for the sockets when given.
async fn farm(frontend: Option<Arc<ChannelFrontend>>) -> Farm {
    Farm::start(FarmOpts {
        frontend: frontend.map(|f| f as Arc<dyn Frontend>),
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
    let mut farm = farm(None).await;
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
        let mut got = replay(sc, ldap, ldaps).await;
        // A client that writes to a server that has just closed reads the end or a reset,
        // whichever packet its kernel sees first. A server that resets does so every time.
        for _ in 0..3 {
            let reset = scenario::compare(&sc.id, &direct, &got)
                .iter()
                .any(|d| d.detail.contains("reset on the candidate"));
            if !reset {
                break;
            }
            got = replay(sc, ldap, ldaps).await;
        }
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

/// A password a client changes is the new one for that client alone (its actor), on a later
/// connection too; another source still finds the old one.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_changed_ldap_password_works_for_its_author_and_not_for_another_source() {
    // The lab account of the capture, and the scenario `w-passmod-self`.
    const ME: &str = "uid=jsmith,ou=people,dc=northwind-trading,dc=example";
    const OLD: &str = "Northwind2026!";
    const NEW: &str = "Rsh-Self-1";
    let channel = Arc::new(ChannelFrontend::new(64));
    let mut farm = farm(Some(channel.clone())).await;
    let mut port = 40_000u16;
    let mut connect = async |host: u8| {
        port += 1;
        let peer = SocketAddr::from(([10, 20, 30, host], port));
        let ep = Endpoint::tcp(decoy_addr(DECOY_IP, LDAP));
        let io = channel
            .connect(peer, ep, 64 * 1024)
            .await
            .unwrap_or_else(|| panic!("endpoint not served"));
        Ldap::over(Box::new(io))
    };

    let mut author = connect(1).await;
    assert_eq!(author.bind(ME, OLD).await.code, 0);
    // PasswdModifyRequestValue with newPasswd [2] alone: the bound user's own.
    let mut value = vec![0x30, 2 + NEW.len() as u8, 0x82, NEW.len() as u8];
    value.extend(NEW.as_bytes());
    let changed = author
        .extended("1.3.6.1.4.1.4203.1.11.1", Some(value))
        .await;
    assert_eq!(changed.code, 0, "{changed:?}");
    author.unbind().await;

    let mut again = connect(1).await;
    assert_eq!(again.bind(ME, NEW).await.code, 0);
    assert_eq!(again.bind(ME, OLD).await.code, 49);
    again.unbind().await;

    let mut other = connect(2).await;
    assert_eq!(other.bind(ME, NEW).await.code, 49);
    assert_eq!(other.bind(ME, OLD).await.code, 0);
    other.unbind().await;
    farm.wait_summaries(3).await;
    farm.stop().await;
}
