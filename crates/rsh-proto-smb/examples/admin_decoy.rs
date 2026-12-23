//! The decoy that `tests/docker_admin.rs` points administration tools at: the engine with NTLM,
//! writable in-memory shares and the `svcctl` and `winreg` pipes of the persona given.
//!
//! ```text
//! cargo run --example admin_decoy -- --listen 127.0.0.1:28295 \
//!     --persona tests/fixtures/illustrative-windows-file-server.yaml \
//!     --overlay tests/fixtures/illustrative-admin-overlay.yaml \
//!     --account Administrator:Summer2026!
//! ```
//!
//! Every engine event is printed as one JSON line on standard output. `--ntlm FILE` replaces the
//! NTLM persona of the captured fixtures, for where they are not on disk. Lab use only: it binds
//! the address given and nothing else, keeps files in memory, and executes nothing.

#[path = "support/captured.rs"]
mod captured;

use std::io::Write;
use std::sync::Arc;

use rsh_base::{ConnInfo, Env, SystemEnv, Transport};
use rsh_proto_ntlm::NtlmFactory;
use rsh_proto_smb::{
    BasicHandler, EventSink, FileTimes, MemFs, MemHost, SmbPersona, persona::ShareKind,
    serve_connection,
};
use serde_yaml_ng::Value;
use tokio::net::TcpListener;

/// Mappings are merged key by key; everything else, lists included, is replaced.
fn merge(base: &mut Value, over: Value) {
    match (base, over) {
        (Value::Mapping(b), Value::Mapping(o)) => {
            for (k, v) in o {
                match b.get_mut(&k) {
                    Some(slot) if v.get("action").is_none() => merge(slot, v),
                    Some(slot) => *slot = v,
                    None => {
                        b.insert(k, v);
                    }
                }
            }
        }
        (b, o) => *b = o,
    }
}

fn yaml(path: &str) -> Result<Value, String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))?;
    serde_yaml_ng::from_str(&text).map_err(|e| format!("{path}: {e}"))
}

#[tokio::main]
async fn main() -> Result<(), String> {
    let mut args = std::env::args().skip(1);
    let (mut listen, mut persona, mut accounts) = (None, None::<Value>, Vec::new());
    let mut ntlm_persona = None;
    while let Some(flag) = args.next() {
        let value = args.next().ok_or_else(|| format!("{flag} takes a value"))?;
        match flag.as_str() {
            "--listen" => listen = Some(value),
            "--persona" => persona = Some(yaml(&value)?),
            "--ntlm" => {
                let parsed = serde_yaml_ng::from_value(yaml(&value)?)
                    .map_err(|e| format!("{value}: {e}"))?;
                ntlm_persona = Some(parsed);
            }
            "--overlay" => {
                let base = persona.as_mut().ok_or("--persona comes before --overlay")?;
                merge(base, yaml(&value)?);
            }
            "--account" => {
                let (username, password) = value.split_once(':').ok_or("USER:PASSWORD")?;
                accounts.push(captured::Account {
                    username: username.into(),
                    password: password.into(),
                });
            }
            _ => return Err(format!("unknown option {flag}")),
        }
    }
    let listen = listen.ok_or("--listen is required")?;
    let persona: SmbPersona = serde_yaml_ng::from_value(persona.ok_or("--persona is required")?)
        .map_err(|e| format!("persona: {e}"))?;
    persona.validate().map_err(|e| e.to_string())?;

    let env: Arc<dyn Env> = Arc::new(SystemEnv::new());
    let ntlm = NtlmFactory::new(
        Arc::new(match ntlm_persona {
            Some(p) => p,
            None => captured::ntlm_persona()?,
        }),
        Arc::new(captured::Accounts(accounts.clone())),
        env.clone(),
    )
    .map_err(|e| e.to_string())?;
    let sink: EventSink = Arc::new(|_: &ConnInfo, event| {
        if let Ok(line) = serde_json::to_string(&event) {
            let mut out = std::io::stdout().lock();
            let _ = writeln!(out, "{line}").and_then(|()| out.flush());
        }
    });
    let mut handler = BasicHandler::new(Arc::new(ntlm))
        .with_accounts(accounts.iter().map(|a| a.username.clone()))
        .with_sink(sink);
    let times = FileTimes::all(134_169_129_000_000_000);
    for share in persona.shares.iter().filter(|s| s.kind == ShareKind::Disk) {
        let fs = MemFs::new(times, 1).with_writes(32 * 1024 * 1024);
        // The directories administration tools write under.
        let dirs: &[&str] = match share.name.as_str() {
            "ADMIN$" => &["Temp", "System32"],
            "C$" => &["Windows", "Windows/Temp"],
            _ => &[],
        };
        for d in dirs {
            fs.add_dir(d, times).map_err(|e| format!("{d}: {e:?}"))?;
        }
        handler = handler.with_share(&share.name, Arc::new(fs));
    }

    // What one client creates or changes stays for the next, as on a server.
    let handler = Arc::new(handler.with_host(Arc::new(MemHost::new(
        persona.rpc.services.as_ref(),
        persona.rpc.registry.as_ref(),
        persona.rpc.host_limits,
    ))));
    let persona = Arc::new(persona);
    let listener = TcpListener::bind(&listen)
        .await
        .map_err(|e| format!("bind {listen}: {e}"))?;
    eprintln!("admin_decoy: listening on {listen}");
    let mut n: u64 = 0;
    loop {
        let Ok((stream, peer)) = listener.accept().await else {
            continue;
        };
        n += 1;
        let conn = ConnInfo {
            peer,
            local: stream.local_addr().unwrap_or(peer),
            transport: Transport::Tcp,
            decoy_id: "admin-decoy".into(),
            session_id: n.to_string(),
            tls: None,
        };
        let (persona, handler, env) = (persona.clone(), handler.clone(), env.clone());
        tokio::spawn(async move {
            let _ = serve_connection(stream, conn, persona, handler, env).await;
        });
    }
}
