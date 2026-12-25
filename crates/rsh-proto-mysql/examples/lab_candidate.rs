//! Serves the engine with the persona captured from MySQL 8.4.13 on a loopback port, as the
//! candidate of the differential gate (`rsh-lab capture` / `rsh-lab diff` against the lab
//! reference `mysql-8.4.13`).
//!
//! ```sh
//! cargo run --example lab_candidate -- --listen 127.0.0.1:0 \
//!     --target-out ../../lab/out/rsh-proto-mysql/candidate/a/target.yaml
//! ```
//!
//! `--log-misses` prints every statement the recorded answers do not cover to stderr, so that
//! a tool run against the candidate lists what is left to capture.
//!
//! The services are a server's: one connection counter and one authentication cache for all
//! connections. Every client is seen as `10.231.10.2`, the address the reference sees (its
//! lab gateway). The accounts are the lab's fictional ones. The TLS certificate is the test
//! harness's (ECDSA, `db.example.test`), not the reference's auto-generated RSA certificate:
//! the certificate belongs to the TLS upgrader the farm supplies, not to this crate.

#[path = "../tests/common/mod.rs"]
mod common;

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;

use rsh_base::{ConnInfo, Env, SystemEnv};
use rsh_proto_mysql::{
    MyEvent, MyEventKind, MyObserver, MyPersona, MyServices, RecordedResponder, serve_connection,
};

const DIR: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/fixtures/captured-mysql-8.4.13"
);
const PEER: Ipv4Addr = Ipv4Addr::new(10, 231, 10, 2);

struct Misses;

impl MyObserver for Misses {
    fn on_event(&self, _conn: &ConnInfo, event: &MyEvent) {
        if let MyEventKind::Miss { raw, .. } = &event.kind {
            eprintln!("miss: {}", String::from_utf8_lossy(raw).escape_debug());
        }
    }
}

fn arg(args: &[String], name: &str) -> Option<String> {
    args.iter()
        .position(|a| a == name)
        .and_then(|i| args.get(i + 1).cloned())
}

fn target_yaml(addr: SocketAddr) -> String {
    format!(
        "# Candidate: rsh-proto-mysql serving tests/fixtures/captured-mysql-8.4.13 (examples/lab_candidate.rs).\n\
ref: rsh-proto-mysql-candidate\n\
variant: A\n\
description: \"rsh-proto-mysql engine, persona captured from mysql-8.4.13\"\n\
product:\n  name: mysql\n  version: \"8.4.13\"\n  edition: \"rsh-proto-mysql decoy\"\n\
host: db01.northwind-trading.example\n\
services:\n  mysql: {{ host: \"{}\", port: {} }}\n\
facts:\n  hostname: nwt-db01\n  fqdn: nwt-db01.northwind-trading.example\n  domain: northwind-trading.example\n  service_name: db01.northwind-trading.example\n  organisation: \"Northwind Trading Ltd\"\n  databases: [northwind_erp]\n  users: [root, erp_app]\n  addresses: {{ server: \"10.231.10.10\", client_seen_by_server: \"10.231.10.2\" }}\n",
        addr.ip(),
        addr.port()
    )
}

#[tokio::main]
async fn main() {
    let args: Vec<String> = std::env::args().collect();
    let listen = arg(&args, "--listen").unwrap_or_else(|| "127.0.0.1:0".into());
    let read = |n: &str| std::fs::read_to_string(format!("{DIR}/{n}")).expect("fixture readable");
    let persona: MyPersona = serde_yaml_ng::from_str(&read("persona.yaml")).expect("persona");
    persona.validate().expect("persona valid");
    let responder = RecordedResponder::from_yaml(&read("exchanges.yaml")).expect("exchanges");
    let mut services = MyServices::new(Arc::new(responder));
    if args.iter().any(|a| a == "--log-misses") {
        services = services.with_observer(Arc::new(Misses));
    }
    let services = services
        .with_auth_policy(Arc::new(common::Honey::with(&[
            ("root", "LabRoot-2026"),
            ("erp_app", "erp-app-2026"),
        ])))
        .with_tls(common::rustls_upgrader())
        .with_sequential_ids(9)
        .with_auth_cache(1024);
    let persona = Arc::new(persona);
    let services = Arc::new(services);
    let env: Arc<dyn Env> = Arc::new(SystemEnv::new());
    let listener = tokio::net::TcpListener::bind(&listen).await.expect("bind");
    let addr = listener.local_addr().expect("local address");
    if let Some(out) = arg(&args, "--target-out") {
        if let Some(dir) = std::path::Path::new(&out).parent() {
            std::fs::create_dir_all(dir).expect("target directory");
        }
        std::fs::write(&out, target_yaml(addr)).expect("write target");
    }
    println!("listening on {addr}");
    loop {
        let Ok((sock, peer)) = listener.accept().await else {
            continue;
        };
        let _ = sock.set_nodelay(true);
        let mut conn = ConnInfo::for_test();
        conn.peer = SocketAddr::new(IpAddr::V4(PEER), peer.port());
        conn.local = addr;
        let (p, s, e) = (persona.clone(), services.clone(), env.clone());
        tokio::spawn(async move {
            let _ = serve_connection(sock, conn, p, s, e).await;
        });
    }
}
