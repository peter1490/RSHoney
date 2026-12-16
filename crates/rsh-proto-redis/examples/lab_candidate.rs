//! Lab candidate: serves the engine with a persona and seed on `127.0.0.1:<port>` (or the
//! `--listen` address), so the Golden Lab can capture it with the same corpus as the reference
//! and compare the two.
//!
//! ```text
//! cargo run --example lab_candidate -- <port> [--persona persona.yaml] [--seed seed.yaml]
//!     [--local ip:port] [--peer-ip ip] [--listen ip]
//! ```
//!
//! Defaults to the captured Redis 8.12.2 persona and seed of `tests/fixtures`. `--local` and
//! `--peer-ip` set the addresses the engine reports (`CLIENT INFO`, `MONITOR`), as a decoy
//! behind a port-forwarding gateway would see them; the lab reference sits behind such a
//! gateway (server `10.231.12.10:6379`, every client seen as `10.231.12.2`). `--listen` sets
//! the listening address (default `127.0.0.1`; `0.0.0.0` inside a container). The persona and
//! seed paths default to the fixtures of the source tree. Every credential is refused by the
//! policy; users the persona marks `nopass` are accepted as the reference accepts them.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::SystemTime;

use rsh_base::{ConnInfo, Env, SystemEnv, Transport};
use rsh_proto_redis::keyspace::{Store, StoreLimits};
use rsh_proto_redis::{RedisHandler, RedisPersona, RedisServices, serve_connection};

const USAGE: &str = "usage: lab_candidate <port> [--persona file] [--seed file] \
                     [--local ip:port] [--peer-ip ip] [--listen ip]";

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let port: u16 = args.first().ok_or(USAGE)?.parse()?;
    let dir = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/captured-redis-8.12.2"
    );
    let mut persona_path = format!("{dir}/persona.yaml");
    let mut seed_path = format!("{dir}/seed.yaml");
    let mut local: Option<SocketAddr> = None;
    let mut peer_ip: Option<IpAddr> = None;
    let mut listen: IpAddr = IpAddr::from([127, 0, 0, 1]);
    let mut it = args.iter().skip(1);
    while let Some(flag) = it.next() {
        let value = it.next().ok_or(USAGE)?;
        match flag.as_str() {
            "--persona" => persona_path.clone_from(value),
            "--seed" => seed_path.clone_from(value),
            "--local" => local = Some(value.parse()?),
            "--peer-ip" => peer_ip = Some(value.parse()?),
            "--listen" => listen = value.parse()?,
            _ => return Err(USAGE.into()),
        }
    }
    let persona = Arc::new(RedisPersona::from_yaml(&std::fs::read_to_string(
        persona_path,
    )?)?);
    let store = Arc::new(Store::from_yaml(
        &std::fs::read_to_string(seed_path)?,
        StoreLimits::default(),
        SystemTime::now(),
    )?);
    let handler: Arc<dyn RedisHandler> = Arc::new(RedisServices::new(store));
    let env: Arc<dyn Env> = Arc::new(SystemEnv::new());
    let listener = tokio::net::TcpListener::bind((listen, port)).await?;
    eprintln!("lab_candidate: serving on {listen}:{port}");
    let mut n: u64 = 0;
    loop {
        let (sock, peer) = listener.accept().await?;
        n += 1;
        let conn = ConnInfo {
            peer: SocketAddr::new(peer_ip.unwrap_or(peer.ip()), peer.port()),
            local: local.unwrap_or(sock.local_addr()?),
            transport: Transport::Tcp,
            decoy_id: "lab-candidate".to_owned(),
            session_id: format!("lab-{n}"),
            tls: None,
        };
        tokio::spawn(serve_connection(
            sock,
            conn,
            Arc::clone(&persona),
            Arc::clone(&handler),
            Arc::clone(&env),
        ));
    }
}
