//! Serves the engine with a persona on a loopback port, for the lab's differential gate
//! (`rsh-lab capture` / `diff`, `lab_probe`, real clients).
//!
//! ```sh
//! cargo run --example lab_candidate -- --persona tests/fixtures/captured-openssh-10.0p1/persona.yaml \
//!     --port 18129 --host-key lab/out/keys/northwind/ssh/ssh_host_rsa_key ... \
//!     --account 'jsmith:Northwind2026!' [--reference-fs] [--events]
//! ```
//!
//! Binds 127.0.0.1 only (or `--bind`). Accepts exactly the `--account` credentials; sessions
//! run on `probe::ScriptedBackend` (it answers the probe scenarios' commands, nothing else).
//! With `--reference-fs`, SFTP and SCP are served from an in-memory copy of the files
//! `capture_files.py` sets up on the reference.

#[path = "../tests/common/memfs.rs"]
mod memfs;
#[path = "../tests/common/reference_fs.rs"]
mod reference;

use std::sync::Arc;

use rsh_base::ConnInfo;
use rsh_proto_ssh::probe::{AccountPolicy, ScriptedBackend};
use rsh_proto_ssh::{HostKey, HostKeySet, SshPersona, SshServices};

fn usage() -> ! {
    eprintln!(
        "usage: lab_candidate --persona FILE --port N [--bind ADDR] --host-key FILE... \
         [--account USER:PASSWORD]... [--reference-fs] [--events]"
    );
    std::process::exit(2)
}

fn fail(msg: String) -> ! {
    eprintln!("{msg}");
    std::process::exit(1)
}

#[tokio::main]
async fn main() {
    let mut args = std::env::args().skip(1);
    let mut persona_path = None;
    let mut port: u16 = 0;
    let mut bind = "127.0.0.1".to_owned();
    let mut keys = HostKeySet::new();
    let mut accounts = Vec::new();
    let mut events = false;
    let mut files = false;
    while let Some(a) = args.next() {
        let mut val = || args.next().unwrap_or_else(|| usage());
        match a.as_str() {
            "--persona" => persona_path = Some(val()),
            "--port" => port = val().parse().unwrap_or_else(|_| usage()),
            "--bind" => bind = val(),
            "--host-key" => {
                let path = val();
                let text =
                    std::fs::read_to_string(&path).unwrap_or_else(|e| fail(format!("{path}: {e}")));
                let key =
                    HostKey::from_openssh(&text).unwrap_or_else(|e| fail(format!("{path}: {e}")));
                keys.insert(key);
            }
            "--account" => {
                let v = val();
                let (u, p) = v.split_once(':').unwrap_or_else(|| usage());
                accounts.push((u.to_owned(), p.to_owned()));
            }
            "--events" => events = true,
            "--reference-fs" => files = true,
            _ => usage(),
        }
    }
    let Some(persona_path) = persona_path else {
        usage()
    };
    let text = std::fs::read_to_string(&persona_path)
        .unwrap_or_else(|e| fail(format!("{persona_path}: {e}")));
    let persona: SshPersona =
        serde_yaml_ng::from_str(&text).unwrap_or_else(|e| fail(format!("{persona_path}: {e}")));
    rsh_proto_ssh::check_configuration(&persona, &keys)
        .unwrap_or_else(|e| fail(format!("configuration: {e}")));
    let mut services = SshServices::new(
        keys,
        Arc::new(AccountPolicy::new(accounts)),
        Arc::new(ScriptedBackend),
    );
    if events {
        services = services.with_events(|conn: &ConnInfo, ev| {
            if let Ok(line) = serde_json::to_string(&ev) {
                eprintln!("{} {line}", conn.peer);
            }
        });
    }
    if files {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .ok()
            .and_then(|d| u32::try_from(d.as_secs()).ok())
            .unwrap_or(0);
        let fs = reference::reference_fs(now);
        reference::add_probe_files(&fs, now);
        services = services.with_file_system(fs.clone()).with_file_sink(fs);
    }
    let handler: Arc<dyn rsh_proto_ssh::SshHandler> = Arc::new(services);
    let persona = Arc::new(persona);
    let listener = tokio::net::TcpListener::bind((bind.as_str(), port))
        .await
        .unwrap_or_else(|e| fail(format!("bind {bind}:{port}: {e}")));
    let local = listener
        .local_addr()
        .unwrap_or_else(|e| fail(format!("{e}")));
    println!("listening on {local}");
    loop {
        let Ok((stream, peer)) = listener.accept().await else {
            continue;
        };
        let _ = stream.set_nodelay(true);
        let mut conn = ConnInfo::for_test();
        conn.peer = peer;
        conn.local = local;
        let (persona, handler) = (persona.clone(), handler.clone());
        tokio::spawn(async move {
            let env = Arc::new(rsh_base::SystemEnv::new());
            let _ = rsh_proto_ssh::serve_connection(stream, conn, persona, handler, env).await;
        });
    }
}
