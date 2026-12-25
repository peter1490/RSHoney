//! Running decoys on loopback for real clients in throw-away containers.

use std::fs::File;
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;

use rsh_base::{Env, SystemEnv};
use rsh_proto_kerberos::crypto::Key;
use rsh_proto_kerberos::{
    DatagramAction, DecoyState, EventLog, HeuristicTable, KdcDatagram, KdcHandler, KdcPersona,
    KdcServices, PrincipalStore, TicketStore, serve_connection, serve_kpasswd_connection,
};
use tokio::net::{TcpListener, UdpSocket};

/// The address under which a client container reaches this process. Docker Desktop forwards
/// `host.docker.internal` to the host's loopback; on Linux that name is the bridge address, so
/// the container shares the host network instead.
pub const HOST: &str = if cfg!(target_os = "linux") {
    "127.0.0.1"
} else {
    "host.docker.internal"
};

/// Whether `image` is present; says how to build it otherwise.
pub fn image_ready(image: &str, context: &str) -> bool {
    let ok = std::process::Command::new("docker")
        .args(["image", "inspect", image])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false);
    if !ok {
        eprintln!(
            "skipping: docker or image {image} unavailable \
             (docker build -t {image} crates/rsh-proto-kerberos/{context})"
        );
    }
    ok
}

/// One container of this crate at a time, across test threads and test binaries. The lock is
/// released when the file is dropped.
pub fn container_lock() -> File {
    let path = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join("kerberos-container.lock");
    let file = File::create(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    file.lock().unwrap_or_else(|e| panic!("lock: {e}"));
    file
}

/// A decoy listening on loopback: the KDC on `port` (TCP and UDP) and, when the persona serves
/// it, the password-change service on `kpasswd_port`.
pub struct Server {
    pub port: u16,
    pub kpasswd_port: u16,
    pub log: EventLog,
    tasks: Vec<tokio::task::JoinHandle<()>>,
}

impl Drop for Server {
    fn drop(&mut self) {
        for t in &self.tasks {
            t.abort();
        }
    }
}

async fn bind_pair() -> (TcpListener, UdpSocket) {
    loop {
        let tcp = TcpListener::bind("127.0.0.1:0")
            .await
            .unwrap_or_else(|e| panic!("{e}"));
        let port = tcp.local_addr().map(|a| a.port()).unwrap_or(0);
        if let Ok(udp) = UdpSocket::bind(("127.0.0.1", port)).await {
            return (tcp, udp);
        }
    }
}

fn listen(
    tcp: TcpListener,
    udp: UdpSocket,
    persona: Arc<KdcPersona>,
    handler: Arc<dyn KdcHandler>,
    env: Arc<dyn Env>,
    kpasswd: bool,
    tasks: &mut Vec<tokio::task::JoinHandle<()>>,
) {
    let local = udp.local_addr().unwrap_or_else(|e| panic!("{e}"));
    {
        let (persona, handler, env) = (persona.clone(), handler.clone(), env.clone());
        tasks.push(tokio::spawn(async move {
            while let Ok((stream, peer)) = tcp.accept().await {
                let mut conn = rsh_base::ConnInfo::for_test();
                conn.peer = peer;
                if let Ok(local) = stream.local_addr() {
                    conn.local = local;
                }
                let (p, h, e) = (persona.clone(), handler.clone(), env.clone());
                tokio::spawn(async move {
                    if kpasswd {
                        let _ = serve_kpasswd_connection(stream, conn, p, h, e).await;
                    } else {
                        let _ = serve_connection(stream, conn, p, h, e).await;
                    }
                });
            }
        }));
    }
    let dg = if kpasswd {
        KdcDatagram::kpasswd(persona, handler, env.clone(), "dcy_interop")
    } else {
        KdcDatagram::new(persona, handler, env.clone(), "dcy_interop")
    }
    .unwrap_or_else(|e| panic!("{e}"));
    tasks.push(tokio::spawn(async move {
        let mut buf = vec![0u8; 65_536];
        while let Ok((n, peer)) = udp.recv_from(&mut buf).await {
            for DatagramAction::Send { to, bytes, delay } in dg
                .handle_datagram(
                    env.monotonic(),
                    peer,
                    local,
                    buf.get(..n).unwrap_or_default(),
                )
                .await
            {
                tokio::time::sleep(delay).await;
                let _ = udp.send_to(&bytes, to).await;
            }
        }
    }));
}

/// Serves `persona` over `directory` with the real clock. `store` keeps the decoy's keys.
pub async fn serve(
    persona: KdcPersona,
    directory: Arc<dyn PrincipalStore>,
    store: Option<Arc<dyn TicketStore>>,
) -> Server {
    let env: Arc<dyn Env> = Arc::new(SystemEnv::default());
    let persona = Arc::new(persona);
    let state = Arc::new(match store {
        Some(store) => DecoyState::with_store(
            env.as_ref(),
            &persona,
            HeuristicTable::shipped(),
            store,
            "dcy_interop",
        ),
        None => DecoyState::new(env.as_ref(), &persona, HeuristicTable::shipped()),
    });
    let log = EventLog::new(100_000);
    let services = KdcServices::new(directory, state).with_observer(Arc::new(log.clone()));
    let handler: Arc<dyn KdcHandler> = Arc::new(services);
    let mut tasks = Vec::new();
    let (tcp, udp) = bind_pair().await;
    let port = tcp.local_addr().map(|a| a.port()).unwrap_or(0);
    listen(
        tcp,
        udp,
        persona.clone(),
        handler.clone(),
        env.clone(),
        false,
        &mut tasks,
    );
    let (tcp, udp) = bind_pair().await;
    let kpasswd_port = tcp.local_addr().map(|a| a.port()).unwrap_or(0);
    listen(tcp, udp, persona, handler, env, true, &mut tasks);
    Server {
        port,
        kpasswd_port,
        log,
        tasks,
    }
}

/// Runs `script` in a throw-away container of `image` and returns its output.
pub async fn run(image: &str, name: &str, script: &str) -> String {
    let network: &[&str] = if cfg!(target_os = "linux") {
        &["--network", "host"]
    } else {
        &[]
    };
    run_on(network, image, name, script).await
}

/// Like [`run`] in a container with no network but its own loopback, for a reference server
/// and its clients together.
pub async fn run_isolated(image: &str, name: &str, script: &str) -> String {
    run_on(&["--network", "none"], image, name, script).await
}

async fn run_on(network: &[&str], image: &str, name: &str, script: &str) -> String {
    let name = format!("rsh-proto-kerberos-{name}-{}", std::process::id());
    let mut cmd = tokio::process::Command::new("docker");
    cmd.args(["run", "--rm", "--name", &name, "--memory", "256m"]);
    cmd.args(network);
    cmd.args([image, script]).kill_on_drop(true);
    let out = tokio::time::timeout(Duration::from_secs(180), cmd.output()).await;
    let out = match out {
        Ok(Ok(o)) => o,
        other => {
            let _ = std::process::Command::new("docker")
                .args(["rm", "-f", &name])
                .output();
            panic!("container did not finish: {other:?}");
        }
    };
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    eprintln!("{text}");
    text
}

/// MIT keytab (format 0x0502) with one entry. Test-only writer.
pub fn keytab(principal: &[&str], realm: &str, kvno: u32, key: &Key) -> Vec<u8> {
    let mut e = Vec::new();
    let counted = |out: &mut Vec<u8>, b: &[u8]| {
        out.extend_from_slice(&(b.len() as u16).to_be_bytes());
        out.extend_from_slice(b);
    };
    e.extend_from_slice(&(principal.len() as u16).to_be_bytes());
    counted(&mut e, realm.as_bytes());
    for c in principal {
        counted(&mut e, c.as_bytes());
    }
    e.extend_from_slice(&1u32.to_be_bytes()); // name type
    e.extend_from_slice(&0u32.to_be_bytes()); // timestamp
    e.push(kvno as u8);
    e.extend_from_slice(&(key.etype().id() as u16).to_be_bytes());
    counted(&mut e, key.bytes());
    e.extend_from_slice(&kvno.to_be_bytes());
    let mut out = vec![0x05, 0x02];
    out.extend_from_slice(&(e.len() as i32).to_be_bytes());
    out.extend_from_slice(&e);
    out
}

pub fn b64(data: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut s = String::new();
    for chunk in data.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        for i in 0..4 {
            if i <= chunk.len() {
                s.push(char::from(T[((n >> (18 - 6 * i)) & 63) as usize]));
            } else {
                s.push('=');
            }
        }
    }
    s
}

/// The exit status a script reported as `KEY=status` (-1: the line is missing).
pub fn status(out: &str, key: &str) -> i32 {
    out.lines()
        .find_map(|l| l.strip_prefix(&format!("{key}=")))
        .and_then(|v| v.trim().parse::<i32>().ok())
        .unwrap_or(-1)
}

/// A shell fragment writing `/etc/krb5.conf` with `realms` (name, KDC port, kpasswd port).
pub fn krb5_conf(default_realm: &str, realms: &[(&str, u16, u16)]) -> String {
    let mut s = format!(
        "cat > /etc/krb5.conf <<EOF\n[libdefaults]\n  default_realm = {default_realm}\n  \
         dns_lookup_kdc = false\n  dns_lookup_realm = false\n  rdns = false\n  \
         dns_canonicalize_hostname = false\n[realms]\n"
    );
    for (realm, port, kpasswd) in realms {
        s.push_str(&format!(
            "  {realm} = {{\n    kdc = {HOST}:{port}\n    kpasswd_server = {HOST}:{kpasswd}\n  }}\n"
        ));
    }
    s.push_str("EOF\n");
    s
}
