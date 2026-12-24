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
//! `capture_files.py` sets up on the reference. With `--admission`, connections are taken or
//! refused by the persona's `admission` policy ([`Admission`]), as a listener would.

#[path = "../tests/common/memfs.rs"]
mod memfs;
#[path = "../tests/common/reference_fs.rs"]
mod reference;

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use rsh_base::{ConnInfo, Env};
use rsh_proto_ssh::admission::{Admission, Ticket};
use rsh_proto_ssh::probe::{AccountPolicy, ScriptedBackend};
use rsh_proto_ssh::{HostKey, HostKeySet, SshEvent, SshPersona, SshServices};
use tokio::io::AsyncWriteExt;

fn usage() -> ! {
    eprintln!(
        "usage: lab_candidate --persona FILE --port N [--bind ADDR] --host-key FILE... \
         [--account USER:PASSWORD]... [--reference-fs] [--events] [--admission]"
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
    let mut apply_admission = false;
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
            "--admission" => apply_admission = true,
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
    let admission = persona
        .admission
        .clone()
        .filter(|_| apply_admission)
        .map(|policy| {
            let admission =
                Admission::new(policy).unwrap_or_else(|e| fail(format!("admission: {e}")));
            Arc::new(Mutex::new(admission))
        });
    // The ticket of each admitted connection, until it ends.
    let tickets: Arc<Mutex<HashMap<SocketAddr, Ticket>>> = Arc::default();
    if events || admission.is_some() {
        let (admission, tickets) = (admission.clone(), tickets.clone());
        services = services.with_events(move |conn: &ConnInfo, ev| {
            if let (SshEvent::AuthSuccess { .. }, Some(admission)) = (&ev, &admission)
                && let (Ok(mut admission), Ok(mut tickets)) = (admission.lock(), tickets.lock())
                && let Some(ticket) = tickets.get_mut(&conn.peer)
            {
                admission.authenticated(ticket);
            }
            if events && let Ok(line) = serde_json::to_string(&ev) {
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
        // What the probe scenarios name besides: a directory for sockets and the files two
        // `scp` captures had made.
        let node = |node, mode| memfs::Entry::new(node, mode);
        fs.insert("/tmp", node(memfs::Node::Dir, 0o1777));
        let download = memfs::Node::File(b"rsh probe file for downloads\n".to_vec());
        fs.insert("/tmp/rsh-download", node(download, 0o644));
        fs.insert(
            "/tmp/rsh-large",
            node(memfs::Node::File(vec![0; 200_000]), 0o644),
        );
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
    let env = Arc::new(rsh_base::SystemEnv::new());
    loop {
        let Ok((mut stream, peer)) = listener.accept().await else {
            continue;
        };
        let _ = stream.set_nodelay(true);
        if let Some(admission) = &admission {
            let draw = u32::from_le_bytes(rsh_base::random_array(env.as_ref()));
            let taken = admission.lock().map(|mut a| {
                (
                    a.connect(env.monotonic(), peer.ip(), draw),
                    a.refusal().to_vec(),
                )
            });
            match taken {
                Ok((Ok(ticket), _)) => {
                    if let Ok(mut tickets) = tickets.lock() {
                        tickets.insert(peer, ticket);
                    }
                }
                Ok((Err(why), refusal)) => {
                    eprintln!("{peer} refused: {why:?}");
                    let _ = stream.write_all(&refusal).await;
                    continue;
                }
                Err(_) => fail("admission state lost".to_owned()),
            }
        }
        let mut conn = ConnInfo::for_test();
        conn.peer = peer;
        conn.local = local;
        let (persona, handler) = (persona.clone(), handler.clone());
        let (env, admission, tickets) = (env.clone(), admission.clone(), tickets.clone());
        tokio::spawn(async move {
            let summary =
                rsh_proto_ssh::serve_connection(stream, conn, persona, handler, env.clone()).await;
            if let Some(admission) = admission
                && let (Ok(mut admission), Ok(mut tickets)) = (admission.lock(), tickets.lock())
                && let Some(ticket) = tickets.remove(&peer)
            {
                let outcome = summary.map(|s| s.admission).unwrap_or_default();
                admission.ended(env.monotonic(), ticket, outcome);
            }
        });
    }
}
