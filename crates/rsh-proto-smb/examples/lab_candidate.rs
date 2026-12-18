//! Serves the captured `samba-4.22.11` persona over TCP, for byte-level and tool-level
//! comparison with the lab reference (`rsh-lab capture`, real SMB tools).
//!
//! ```text
//! cargo run --example lab_candidate -- 127.0.0.1:28290 127.0.0.1:28291
//! ```
//!
//! The first address behaves as TCP 445 (direct SMB), the second as TCP 139 (NetBIOS session
//! service): connections accepted there are reported to the engine with local port 445 or 139,
//! which is what the persona's NetBIOS override keys on. Set `RSH_SMB_EVENTS=1` to print every
//! engine event as a JSON line on stderr.
//!
//! Lab use only: it binds the addresses given and nothing else, keeps files in memory, and
//! executes nothing.

#[path = "support/captured.rs"]
mod captured;

use std::net::SocketAddr;
use std::sync::Arc;

use rsh_base::{ConnInfo, Env, SystemEnv, Transport};
use rsh_proto_smb::{EventSink, serve_connection};
use tokio::net::TcpListener;

#[tokio::main]
async fn main() -> Result<(), String> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let (a445, a139) = match args.as_slice() {
        [a, b] => (a.clone(), b.clone()),
        _ => return Err("usage: lab_candidate ADDR_AS_445 ADDR_AS_139".into()),
    };
    let persona = Arc::new(captured::smb_persona()?);
    let env: Arc<dyn Env> = Arc::new(SystemEnv::new());
    let sink: Option<EventSink> = std::env::var_os("RSH_SMB_EVENTS").map(|_| {
        let s: EventSink = Arc::new(|conn: &ConnInfo, e| {
            if let Ok(line) = serde_json::to_string(&e) {
                eprintln!("{} {line}", conn.peer);
            }
        });
        s
    });
    let handler = captured::handler(env.clone(), sink)?;
    let mut tasks = Vec::new();
    for (addr, port) in [(a445, 445u16), (a139, 139u16)] {
        let listener = TcpListener::bind(&addr)
            .await
            .map_err(|e| format!("bind {addr}: {e}"))?;
        eprintln!("lab_candidate: {addr} serves as port {port}");
        let (persona, handler, env) = (persona.clone(), handler.clone(), env.clone());
        tasks.push(tokio::spawn(async move {
            let mut n: u64 = 0;
            loop {
                let Ok((stream, peer)) = listener.accept().await else {
                    continue;
                };
                n += 1;
                let local = stream
                    .local_addr()
                    .map(|l| SocketAddr::new(l.ip(), port))
                    .unwrap_or_else(|_| SocketAddr::from(([127, 0, 0, 1], port)));
                let conn = ConnInfo {
                    peer,
                    local,
                    transport: Transport::Tcp,
                    decoy_id: "lab-samba-4.22.11".into(),
                    session_id: format!("{port}-{n}"),
                    tls: None,
                };
                let (persona, handler, env) = (persona.clone(), handler.clone(), env.clone());
                tokio::spawn(async move {
                    let _ = serve_connection(stream, conn, persona, handler, env).await;
                });
            }
        }));
    }
    for t in tasks {
        let _ = t.await;
    }
    Ok(())
}
