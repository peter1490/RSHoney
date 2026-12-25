//! Drives the sans-IO agent from a UDP socket, and from TCP connections on the same address
//! (SNMP over TCP, RFC 3430).
//!
//! ```text
//! cargo run --example udp_agent -- <persona.yaml> <tree.yaml> [bind-address]
//! ```
//!
//! The default bind address is `127.0.0.1:1161`. Events are printed as JSON lines on
//! standard output. This is a test helper: the production deployment adapts the agent in an
//! integration crate.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use rsh_base::{ConnInfo, Env, SystemEnv, Transport};
use rsh_proto_snmp::stream::serve_connection;
use rsh_proto_snmp::{
    AgentConfig, ObjectStore, SnmpAgent, SnmpEvent, SnmpObserver, SnmpPersona, TreeDescriptor,
};
use tokio::net::{TcpListener, UdpSocket};

/// Prints every event as one JSON line.
struct PrintObserver;

impl SnmpObserver for PrintObserver {
    fn on_event(&self, event: SnmpEvent) {
        match serde_json::to_string(&event) {
            Ok(line) => println!("{line}"),
            Err(e) => eprintln!("event serialisation failed: {e}"),
        }
    }
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = std::env::args().skip(1);
    let (Some(persona_path), Some(tree_path)) = (args.next(), args.next()) else {
        eprintln!("usage: udp_agent <persona.yaml> <tree.yaml> [bind-address]");
        std::process::exit(2);
    };
    let bind: SocketAddr = args.next().as_deref().unwrap_or("127.0.0.1:1161").parse()?;
    let persona = SnmpPersona::from_yaml(&std::fs::read_to_string(persona_path)?)?;
    let warnings = persona.validate()?;
    for w in warnings {
        eprintln!("persona warning: {w}");
    }
    let tree = TreeDescriptor::from_yaml(&std::fs::read_to_string(tree_path)?)?;
    let (store, warnings) = ObjectStore::from_descriptor(&tree, &persona.encoding.values)?;
    for w in warnings {
        eprintln!("tree warning: {w}");
    }
    let env: Arc<dyn Env> = Arc::new(SystemEnv::new());
    let agent = SnmpAgent::new(AgentConfig {
        persona: Arc::new(persona),
        store: Arc::new(store),
        env: env.clone(),
        observer: Arc::new(PrintObserver),
        auth_policy: None,
        decoy_id: "example".into(),
    })?;
    let agent = Arc::new(Mutex::new(agent));
    let sock = UdpSocket::bind(bind).await?;
    let local = sock.local_addr()?;
    let listener = TcpListener::bind(local).await?;
    eprintln!("listening on udp/{local} and tcp/{local}");
    let mut buf = vec![0u8; 65_535];
    loop {
        let wait = lock(&agent)?
            .poll_timeout()
            .map(|due| due.saturating_sub(env.monotonic()))
            .unwrap_or(Duration::from_secs(3600));
        tokio::select! {
            r = sock.recv_from(&mut buf) => {
                let (n, peer) = r?;
                let datagram = buf.get(..n).unwrap_or(&[]);
                let out = lock(&agent)?.handle_datagram(env.monotonic(), peer, local, datagram);
                for t in out {
                    sock.send_to(&t.payload, t.to).await?;
                }
            }
            r = listener.accept() => {
                let (stream, peer) = r?;
                let mut conn = ConnInfo::for_test();
                conn.peer = peer;
                conn.local = stream.local_addr()?;
                conn.transport = Transport::Tcp;
                tokio::spawn(serve_connection(stream, conn, agent.clone(), env.clone()));
            }
            _ = tokio::time::sleep(wait) => {
                let out = lock(&agent)?.handle_timeout(env.monotonic());
                for t in out {
                    sock.send_to(&t.payload, t.to).await?;
                }
            }
            _ = tokio::signal::ctrl_c() => {
                lock(&agent)?.flush_summaries();
                return Ok(());
            }
        }
    }
}

fn lock(agent: &Mutex<SnmpAgent>) -> Result<MutexGuard<'_, SnmpAgent>, &'static str> {
    agent.lock().map_err(|_| "agent lock poisoned")
}
