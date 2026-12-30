//! `twin_shell`: the ssh decoy hands sessions to a twin. The twin here is this project's
//! SSH engine, serving on loopback under the test's control, behind the memory twin driver.

use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bytes::Bytes;
use rsh_base::{
    AuthDecision, AuthPolicy, BoxFuture, CapturedCredential, CapturedSecret, ConnInfo, Env,
    SystemEnv,
};
use rsh_core::fleet::{Decoy, TwinPoolSpec};
use rsh_farm::config::{ActorKey, FakeNetSection, NodeConfig, TwinsSection};
use rsh_proto_ssh::files::IdNames;
use rsh_proto_ssh::{
    BackendRefusal, DirEntry, ExitStatus, FileAttributes, FileContext, FsError, HostKey,
    HostKeySet, OpenFlags, SessionBackend, SessionIo, SessionKind, SessionRequest, SessionSignal,
    SshEvent, SshFileSystem, SshHandler, SshPersona,
};
use rsh_recorder::{MemorySink, ObjectSink, ObjectUpload, StorageError};
use russh::client::{self, Handle, Msg};
use russh::keys::PublicKeyOrCertificate;
use russh::{Channel, ChannelMsg, Sig};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use crate::common::*;
use crate::outbound::{action, dns, fakenet, opened};
use crate::svc_shell_support::*;

/// The same on a real machine.
#[path = "svc_ssh_firecracker.rs"]
mod firecracker;

const POOL: &str = "ssh-twin";
const WAIT: Duration = Duration::from_secs(30);

// ---------------------------------------------------------------------------------------------
// The twin
// ---------------------------------------------------------------------------------------------

/// What the twin was asked and told, in order.
#[derive(Default)]
struct Log(Mutex<Vec<String>>);

impl Log {
    fn push(&self, line: impl Into<String>) {
        self.0.lock().unwrap().push(line.into());
    }

    fn lines(&self) -> Vec<String> {
        self.0.lock().unwrap().clone()
    }

    fn has(&self, part: &str) -> bool {
        self.lines().iter().any(|l| l.contains(part))
    }

    async fn wait_for(&self, part: &str) {
        let start = Instant::now();
        while !self.has(part) {
            assert!(start.elapsed() < WAIT, "no {part:?} in {:?}", self.lines());
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }
}

/// Says in the log that the program was dropped with its channel.
struct Ended(Arc<Log>, String);

impl Drop for Ended {
    fn drop(&mut self) {
        self.0.push(format!("ended {}", self.1));
    }
}

#[derive(Clone)]
struct Node {
    data: Vec<u8>,
    mode: u32,
    mtime: u32,
}

/// The twin's files.
struct MemFs(Mutex<BTreeMap<String, Node>>);

const DIR: u32 = 0o040_000;
const FILE: u32 = 0o100_000;

impl MemFs {
    fn new() -> Self {
        let mut all = BTreeMap::new();
        for dir in ["/", "/etc", "/home", "/home/admin", "/tmp"] {
            all.insert(
                dir.to_owned(),
                Node {
                    data: Vec::new(),
                    mode: DIR | 0o755,
                    mtime: 1_700_000_000,
                },
            );
        }
        all.insert(
            "/etc/hostname".to_owned(),
            Node {
                data: b"twin-host\n".to_vec(),
                mode: FILE | 0o644,
                mtime: 1_700_000_000,
            },
        );
        Self(Mutex::new(all))
    }

    fn get(&self, path: &str) -> Option<Node> {
        self.0.lock().unwrap().get(path).cloned()
    }

    fn attributes(node: &Node) -> FileAttributes {
        FileAttributes {
            size: Some(node.data.len() as u64),
            uid: Some(1000),
            gid: Some(1000),
            permissions: Some(node.mode),
            atime: Some(node.mtime),
            mtime: Some(node.mtime),
            owner: Some("admin".into()),
            group: Some("admin".into()),
            nlink: Some(1),
            extended: Vec::new(),
        }
    }

    fn parent(path: &str) -> &str {
        match path.rfind('/') {
            Some(0) | None => "/",
            Some(i) => &path[..i],
        }
    }
}

fn now<T>(value: T) -> BoxFuture<'static, T>
where
    T: Send + 'static,
{
    Box::pin(async move { value })
}

impl SshFileSystem for MemFs {
    fn supports_names_by_id(&self) -> bool {
        true
    }

    fn names_by_id<'a>(
        &'a self,
        _ctx: &'a FileContext,
        users: &'a [u32],
        groups: &'a [u32],
    ) -> BoxFuture<'a, Result<IdNames, FsError>> {
        let name = |ids: &[u32]| {
            ids.iter()
                .map(|id| if *id == 1000 { "admin" } else { "" }.to_owned())
                .collect()
        };
        now(Ok(IdNames {
            users: name(users),
            groups: name(groups),
        }))
    }

    fn home<'a>(&'a self, _ctx: &'a FileContext) -> BoxFuture<'a, String> {
        now("/home/admin".to_owned())
    }

    fn stat<'a>(
        &'a self,
        _ctx: &'a FileContext,
        path: &'a str,
        _follow: bool,
    ) -> BoxFuture<'a, Result<FileAttributes, FsError>> {
        now(self
            .get(path)
            .map(|n| Self::attributes(&n))
            .ok_or(FsError::NotFound))
    }

    fn read_dir<'a>(
        &'a self,
        _ctx: &'a FileContext,
        path: &'a str,
    ) -> BoxFuture<'a, Result<Vec<DirEntry>, FsError>> {
        let all = self.0.lock().unwrap();
        now(Ok(all
            .iter()
            .filter(|(p, _)| *p != "/" && Self::parent(p) == path)
            .map(|(p, n)| DirEntry {
                name: p.rsplit('/').next().unwrap_or_default().to_owned(),
                attributes: Self::attributes(n),
            })
            .collect()))
    }

    fn read<'a>(
        &'a self,
        _ctx: &'a FileContext,
        path: &'a str,
        offset: u64,
        len: u32,
    ) -> BoxFuture<'a, Result<Bytes, FsError>> {
        now(match self.get(path) {
            Some(n) if n.mode & DIR == 0 => {
                let from = (offset as usize).min(n.data.len());
                let to = from.saturating_add(len as usize).min(n.data.len());
                Ok(Bytes::copy_from_slice(&n.data[from..to]))
            }
            Some(_) => Err(FsError::IsADirectory),
            None => Err(FsError::NotFound),
        })
    }

    fn create<'a>(
        &'a self,
        _ctx: &'a FileContext,
        path: &'a str,
        flags: OpenFlags,
        attributes: &'a FileAttributes,
    ) -> BoxFuture<'a, Result<(), FsError>> {
        let mut all = self.0.lock().unwrap();
        let result = if all
            .get(Self::parent(path))
            .is_none_or(|p| p.mode & DIR == 0)
        {
            Err(FsError::NotFound)
        } else {
            match all.get_mut(path) {
                Some(_) if flags.exclusive => Err(FsError::AlreadyExists),
                Some(n) if n.mode & DIR != 0 => Err(FsError::IsADirectory),
                Some(n) => {
                    if flags.truncate {
                        n.data.clear();
                    }
                    Ok(())
                }
                None if flags.create => {
                    // The twin's umask.
                    let mode = attributes.permissions.unwrap_or(0o666) & 0o7755;
                    all.insert(
                        path.to_owned(),
                        Node {
                            data: Vec::new(),
                            mode: FILE | mode,
                            mtime: 1_800_000_000,
                        },
                    );
                    Ok(())
                }
                None => Err(FsError::NotFound),
            }
        };
        now(result)
    }

    fn write<'a>(
        &'a self,
        _ctx: &'a FileContext,
        path: &'a str,
        offset: u64,
        data: &'a [u8],
    ) -> BoxFuture<'a, Result<(), FsError>> {
        let mut all = self.0.lock().unwrap();
        let result = match all.get_mut(path) {
            // A file system with no room for much.
            Some(n) if offset as usize + data.len() <= 8 << 20 => {
                let from = offset as usize;
                if n.data.len() < from + data.len() {
                    n.data.resize(from + data.len(), 0);
                }
                n.data[from..from + data.len()].copy_from_slice(data);
                Ok(())
            }
            Some(_) => Err(FsError::NoSpace),
            None => Err(FsError::NotFound),
        };
        now(result)
    }

    fn make_dir<'a>(
        &'a self,
        _ctx: &'a FileContext,
        path: &'a str,
        _attributes: &'a FileAttributes,
    ) -> BoxFuture<'a, Result<(), FsError>> {
        let mut all = self.0.lock().unwrap();
        let result = if all.contains_key(path) {
            Err(FsError::Failure)
        } else {
            all.insert(
                path.to_owned(),
                Node {
                    data: Vec::new(),
                    mode: DIR | 0o755,
                    mtime: 1_800_000_000,
                },
            );
            Ok(())
        };
        now(result)
    }

    fn remove_file<'a>(
        &'a self,
        _ctx: &'a FileContext,
        path: &'a str,
    ) -> BoxFuture<'a, Result<(), FsError>> {
        let removed = self.0.lock().unwrap().remove(path);
        now(removed.map(drop).ok_or(FsError::NotFound))
    }

    fn rename<'a>(
        &'a self,
        _ctx: &'a FileContext,
        from: &'a str,
        to: &'a str,
        _overwrite: bool,
    ) -> BoxFuture<'a, Result<(), FsError>> {
        let mut all = self.0.lock().unwrap();
        let result = match all.remove(from) {
            Some(n) => {
                all.insert(to.to_owned(), n);
                Ok(())
            }
            None => Err(FsError::NotFound),
        };
        now(result)
    }

    fn set_attributes<'a>(
        &'a self,
        _ctx: &'a FileContext,
        path: &'a str,
        attributes: &'a FileAttributes,
    ) -> BoxFuture<'a, Result<(), FsError>> {
        let mut all = self.0.lock().unwrap();
        let result = match all.get_mut(path) {
            Some(n) => {
                if let Some(mode) = attributes.permissions {
                    n.mode = (n.mode & !0o7777) | (mode & 0o7777);
                }
                if let Some(mtime) = attributes.mtime {
                    n.mtime = mtime;
                }
                if let Some(size) = attributes.size {
                    n.data.resize(size as usize, 0);
                }
                Ok(())
            }
            None => Err(FsError::NotFound),
        };
        now(result)
    }
}

/// The toy shell and commands of the twin.
struct Programs(Arc<Log>);

async fn line_shell(
    log: Arc<Log>,
    terminal: bool,
    mut stdin: rsh_proto_ssh::ChannelReader,
    mut stdout: rsh_proto_ssh::ChannelWriter,
) -> ExitStatus {
    if terminal {
        let _ = stdout.write_all(b"Welcome to the twin\r\n$ ").await;
    }
    let mut line = String::new();
    let mut secret = false;
    let mut byte = [0u8; 1];
    loop {
        match stdin.read(&mut byte).await {
            Ok(0) | Err(_) => return ExitStatus::Code { code: 0 },
            Ok(_) => {}
        }
        match byte[0] {
            b'\r' | b'\n' => {
                let run = std::mem::take(&mut line);
                if terminal {
                    let _ = stdout.write_all(b"\r\n").await;
                }
                let end = if terminal { "\r\n" } else { "\n" };
                let answer = if std::mem::take(&mut secret) {
                    log.push(format!("secret {run}"));
                    format!("updated{end}")
                } else {
                    log.push(format!("ran {run}"));
                    match run.as_str() {
                        "exit" => return ExitStatus::Code { code: 0 },
                        "" => String::new(),
                        "whoami" => format!("admin{end}"),
                        "cat /etc/hostname" => format!("twin-host{end}"),
                        "passwd" => {
                            secret = true;
                            String::new()
                        }
                        other => format!("sh: {other}: not found{end}"),
                    }
                };
                let _ = stdout.write_all(answer.as_bytes()).await;
                if terminal {
                    let prompt: &[u8] = if secret { b"Password: " } else { b"$ " };
                    let _ = stdout.write_all(prompt).await;
                }
            }
            0x7f => {
                if line.pop().is_some() && terminal && !secret {
                    let _ = stdout.write_all(b"\x08 \x08").await;
                }
            }
            b'\t' if line == "cat /etc/hostn" => {
                line.push_str("ame");
                let _ = stdout.write_all(b"ame").await;
            }
            b'\t' => {}
            other => {
                line.push(char::from(other));
                if terminal && !secret {
                    let _ = stdout.write_all(&[other]).await;
                }
            }
        }
    }
}

impl SessionBackend for Programs {
    fn start(
        &self,
        request: SessionRequest,
        io: SessionIo,
    ) -> Result<BoxFuture<'static, ExitStatus>, BackendRefusal> {
        let log = self.0.clone();
        let pty = request
            .pty
            .as_ref()
            .map(|p| format!("{} {}x{}", p.term, p.cols, p.rows));
        log.push(format!(
            "start {:?} user {} pty {pty:?} env {:?}",
            request.kind, request.username, request.env
        ));
        let SessionIo {
            mut stdin,
            mut stdout,
            mut stderr,
            mut signals,
            ..
        } = io;
        match request.kind {
            SessionKind::Shell => Ok(Box::pin(line_shell(log, pty.is_some(), stdin, stdout))),
            SessionKind::Subsystem { name } => Err(BackendRefusal(name)),
            SessionKind::Exec { command } => {
                let command = String::from_utf8_lossy(&command).into_owned();
                let env = request.env;
                Ok(Box::pin(async move {
                    let _ended = Ended(log.clone(), command.clone());
                    let code = |code| ExitStatus::Code { code };
                    match command.as_str() {
                        "id" => {
                            let _ = stdout.write_all(b"uid=1000(admin) twin\n").await;
                            code(0)
                        }
                        "fail" => {
                            let _ = stderr.write_all(b"boom\n").await;
                            code(3)
                        }
                        "cat" => {
                            let mut all = Vec::new();
                            let _ = stdin.read_to_end(&mut all).await;
                            let _ = stdout.write_all(&all).await;
                            code(0)
                        }
                        "env" => {
                            for (k, v) in env {
                                let _ = stdout.write_all(format!("{k}={v}\n").as_bytes()).await;
                            }
                            code(0)
                        }
                        "sig" => ExitStatus::Signal {
                            name: "TERM".into(),
                            core_dumped: true,
                            message: "bye".into(),
                        },
                        "big" => {
                            let _ = stdout.write_all(&big()).await;
                            code(0)
                        }
                        "half" => {
                            let _ = stdout.write_all(b"first\n").await;
                            stdout.eof().await;
                            let mut rest = Vec::new();
                            let _ = stdin.read_to_end(&mut rest).await;
                            log.push(format!("after eof {}", String::from_utf8_lossy(&rest)));
                            code(7)
                        }
                        // The end as a program may say it: its exit before the end of its
                        // output, or after it.
                        "exit first" => {
                            let _ = stdout.write_all(b"out\n").await;
                            stdout.exit(code(3)).await;
                            stdout.eof().await;
                            code(3)
                        }
                        "eof first" => {
                            let _ = stdout.write_all(b"out\n").await;
                            stdout.eof().await;
                            stdout.exit(code(3)).await;
                            code(3)
                        }
                        "wait" => {
                            let _ = stdout.write_all(b"waiting\n").await;
                            while let Some(signal) = signals.recv().await {
                                match signal {
                                    SessionSignal::WindowChange { cols, rows, .. } => {
                                        let said = format!("size {cols} {rows}\n");
                                        let _ = stdout.write_all(said.as_bytes()).await;
                                    }
                                    SessionSignal::Signal { name } => {
                                        return ExitStatus::Signal {
                                            name,
                                            core_dumped: false,
                                            message: String::new(),
                                        };
                                    }
                                    SessionSignal::Break { .. } => {}
                                }
                            }
                            code(0)
                        }
                        "hang" => {
                            // It goes on writing, so that a closed channel shows: the
                            // server ends a program that writes for nobody.
                            let _ = stdout.write_all(b"hanging\n").await;
                            loop {
                                tokio::time::sleep(Duration::from_millis(50)).await;
                                if stdout.write_all(b".").await.is_err() {
                                    std::future::pending::<()>().await;
                                }
                            }
                        }
                        _ => code(127),
                    }
                }))
            }
        }
    }
}

fn big() -> Vec<u8> {
    (0..4usize << 20).map(|i| (i % 251) as u8).collect()
}

struct TwinHandler {
    keys: HostKeySet,
    log: Arc<Log>,
    refuse: Arc<AtomicBool>,
    /// The next login is answered only after this many milliseconds.
    hold_ms: Arc<AtomicU64>,
    programs: Programs,
    files: Arc<MemFs>,
}

impl AuthPolicy for TwinHandler {
    fn check<'a>(
        &'a self,
        _conn: &'a ConnInfo,
        _service: &'a str,
        credential: &'a CapturedCredential,
    ) -> BoxFuture<'a, AuthDecision> {
        let user = credential.username.clone().unwrap_or_default();
        let right = matches!(&credential.secret,
            CapturedSecret::Plaintext { password } if password == PASSWORD);
        self.log.push(format!("login {user} right {right}"));
        let accept = right && !self.refuse.load(Ordering::SeqCst);
        let hold = Duration::from_millis(self.hold_ms.swap(0, Ordering::SeqCst));
        Box::pin(async move {
            tokio::time::sleep(hold).await;
            if accept {
                AuthDecision::Accept { principal: user }
            } else {
                AuthDecision::Reject
            }
        })
    }

    fn known_password(&self, _s: &str, _user: &str, _d: Option<&str>) -> Option<String> {
        None
    }
}

struct Twin(Arc<TwinHandler>);

impl SshHandler for Twin {
    fn host_keys(&self) -> &HostKeySet {
        &self.0.keys
    }

    fn auth_policy(&self) -> &dyn AuthPolicy {
        self.0.as_ref()
    }

    fn backend(&self) -> &dyn SessionBackend {
        &self.0.programs
    }

    fn event(&self, _conn: &ConnInfo, event: SshEvent) {
        if let SshEvent::ClientIdentification { text, .. } = event {
            self.0.log.push(format!("client {text}"));
        }
    }

    fn file_system(&self) -> Option<Arc<dyn SshFileSystem>> {
        Some(self.0.files.clone())
    }
}

fn captured_persona() -> std::path::PathBuf {
    crate_dir().join("../rsh-proto-ssh/tests/fixtures/captured-openssh-10.0p1/persona.yaml")
}

struct EngineTwin {
    addr: SocketAddr,
    log: Arc<Log>,
    refuse: Arc<AtomicBool>,
    hold_ms: Arc<AtomicU64>,
    files: Arc<MemFs>,
    connections: Arc<AtomicU64>,
    key: String,
}

async fn engine_twin() -> EngineTwin {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let log = Arc::new(Log::default());
    let refuse = Arc::new(AtomicBool::new(false));
    let hold_ms = Arc::new(AtomicU64::new(0));
    let files = Arc::new(MemFs::new());
    let connections = Arc::new(AtomicU64::new(0));
    let env: Arc<dyn Env> = Arc::new(SystemEnv::new());
    let key = HostKey::generate("ssh-ed25519", env.as_ref()).unwrap();
    let public = key.openssh_public();
    let keys = HostKeySet::new().with(key);
    let text = std::fs::read_to_string(captured_persona()).unwrap();
    let mut persona: SshPersona = serde_yaml_ng::from_str(&text).unwrap();
    // One key is enough, and quick to make: the re-keying offer too.
    persona
        .kexinit
        .server_host_key_algorithms
        .retain(|a| a == "ssh-ed25519");
    if let Some(again) = &mut persona.rekey.rekey_kexinit {
        again
            .server_host_key_algorithms
            .retain(|a| a == "ssh-ed25519");
    }
    let persona = Arc::new(persona);
    let handler = Arc::new(TwinHandler {
        keys,
        log: log.clone(),
        refuse: refuse.clone(),
        hold_ms: hold_ms.clone(),
        programs: Programs(log.clone()),
        files: files.clone(),
    });
    let count = connections.clone();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            count.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(rsh_proto_ssh::serve_connection(
                stream,
                ConnInfo::for_test(),
                persona.clone(),
                Arc::new(Twin(handler.clone())),
                env.clone(),
            ));
        }
    });
    EngineTwin {
        addr,
        log,
        refuse,
        hold_ms,
        files,
        connections,
        key: public,
    }
}

// ---------------------------------------------------------------------------------------------
// The farm
// ---------------------------------------------------------------------------------------------

fn twins(target: SocketAddr) -> TwinsSection {
    let kind = serde_json::json!({
        "spec": {
            "kind": POOL,
            "services": [{ "name": "ssh", "port": 22 }],
            "limits": serde_json::to_value(rsh_twin::ResourceLimits::conservative()).unwrap(),
            "network": serde_json::to_value(rsh_twin::NetworkAttachment::default()).unwrap(),
            "backend": {
                "driver": "docker",
                "image": "illustrative/ssh-twin:latest",
                "read_only_root": true,
                "tmpfs": [],
                "cap_add": [],
                "user": null,
                "hostname": null,
                "env": {},
            },
        },
        "warm": 1,
        "max_twins": 4,
        "session_time_limit_ms": 300_000,
        "session_idle_limit_ms": 120_000,
    });
    serde_json::from_value(serde_json::json!({
        "driver": { "kind": "memory", "targets": { "ssh": target.to_string() } },
        "pool": {
            "kinds": [kind],
            "max_total_twins": 4,
            "probe_max_age_ms": 30_000,
            "probe_timeout_ms": 1_000,
            "allow_without_probes": false,
            "destroy_attempts": 2,
            "timeouts": { "ready_poll_ms": 10 },
        },
        "node_rules": [{
            "name": "lab-grant",
            "effect": "grant",
            "when": { "exposure_class_in": ["lab"] },
        }],
        "maintain_interval_ms": 50,
    }))
    .unwrap_or_else(|e| panic!("twins section: {e}"))
}

fn pool_spec() -> TwinPoolSpec {
    serde_json::from_value(serde_json::json!({
        "name": POOL,
        "hypervisor": "firecracker",
        "image": "illustrative/ssh-twin",
        "image_sha256": "0".repeat(64),
        "min_warm": 1,
        "max_size": 4,
        "idle_timeout_seconds": 120,
        "max_session_seconds": 600,
        "limits": { "vcpus": 1, "memory_mib": 256, "disk_mib": 512, "bandwidth_kbps": 1000 },
    }))
    .unwrap_or_else(|e| panic!("pool spec: {e}"))
}

fn twin_decoy(f: &Fleet) -> Decoy {
    let mut d = f.decoy_with(&f.decoy, DECOY_IP, vec![surface(SSH_PORT, "ssh")]);
    d.twin_policy.enabled = true;
    d.twin_policy.pool = Some(POOL.into());
    d
}

/// How the farm under test is set up.
#[derive(Default)]
struct Setup {
    /// Lines of the `twin_shell` block besides the service.
    twin_shell: String,
    /// The rest of the descriptor's additions.
    more: String,
    /// Public key documents the twin must present.
    host_key: Option<String>,
    /// The node has a fake internet, which sees the twins at 127.0.0.1.
    fakenet: bool,
    /// The pool's session idle limit, when not the usual.
    idle_ms: Option<u64>,
    /// The pool's longest session, when not the usual.
    session_ms: Option<u64>,
    /// Ask the twin agent at this socket, in place of the in-memory driver.
    agent: Option<std::path::PathBuf>,
    /// The node remembers no actor: each connection gets a twin of its own.
    no_actor_key: bool,
    /// Lines of the descriptor's `capture` block, besides those it has.
    capture: &'static str,
    /// The object store, when not the usual.
    sink: Option<Arc<dyn ObjectSink>>,
    /// How long a stopping node lets its sessions go on, when not the usual.
    drain_ms: Option<u64>,
    /// The twins' driver, to have a twin die.
    driver: Option<Arc<rsh_twin::MemoryDriver>>,
}

/// What the farm's twins are and which decoy hands sessions to them.
struct Parts {
    section: TwinsSection,
    fakenet: Option<FakeNetSection>,
    pool: TwinPoolSpec,
    decoy: Box<dyn Fn(&Fleet) -> Decoy + Send>,
}

async fn twin_farm(target: SocketAddr, setup: Setup) -> (Farm, tempfile::TempDir) {
    if let Some(driver) = &setup.driver {
        driver.set_service_target("ssh", target);
    }
    let mut section = twins(target);
    if let Some(idle) = setup.idle_ms {
        section.pool.kinds[0].session_idle_limit_ms = idle;
    }
    if let Some(longest) = setup.session_ms {
        section.pool.kinds[0].session_time_limit_ms = longest;
    }
    let net = setup.fakenet.then(|| fakenet(None));
    if net.is_some() {
        section.pool.kinds[0].spec.network = serde_json::from_value(serde_json::json!({
            "subnet": "127.0.0.0/30",
            "twin_address": "127.0.0.1",
        }))
        .unwrap();
    }
    if let Some(socket) = &setup.agent {
        section.driver = serde_json::from_value(serde_json::json!({
            "kind": "agent", "config": { "socket": socket, "driver": "memory" },
        }))
        .unwrap();
        // Behind an agent the desired pool is checked against the kind, here a container
        // standing in for the pool's virtual machine.
        section.identities.insert(
            POOL.into(),
            serde_json::from_value(serde_json::json!({ "stands_in_for": "firecracker" })).unwrap(),
        );
    }
    let parts = Parts {
        section,
        fakenet: net,
        pool: pool_spec(),
        decoy: Box::new(twin_decoy),
    };
    farm_of(parts, setup).await
}

/// A farm with `parts`; of `setup`, only the descriptor and the host key.
async fn farm_of(parts: Parts, setup: Setup) -> (Farm, tempfile::TempDir) {
    let dir = tempfile::tempdir().unwrap();
    let text = std::fs::read_to_string(fixtures().join("illustrative-ssh.yaml"))
        .unwrap()
        .replace("capture:\n", &format!("capture:\n{}", setup.capture));
    let descriptor = dir.path().join("ssh.yaml");
    let keys = if setup.host_key.is_some() {
        "  host_keys: [twin-key]\n"
    } else {
        ""
    };
    let text = format!(
        "{text}\ntwin_shell:\n  service: ssh\n{keys}{}{}",
        setup.twin_shell, setup.more
    );
    std::fs::write(&descriptor, text).unwrap();
    let key = setup.host_key.map(|k| {
        let path = dir.path().join("twin-key.pub");
        std::fs::write(&path, k).unwrap();
        path
    });
    let Parts {
        section,
        fakenet: net,
        pool,
        decoy,
    } = parts;
    let twin_driver = setup.driver.map(|d| d as Arc<dyn rsh_twin::TwinDriver>);
    let farm = Farm::start(FarmOpts {
        twin_driver,
        configure: Some(Box::new(move |c: &mut NodeConfig, _| {
            shell_catalog(c);
            c.twins = Some(section);
            c.fakenet = net;
            if let Some(drain) = setup.drain_ms {
                c.limits.drain_deadline_ms = drain;
            }
            if setup.no_actor_key {
                c.state.actor_key = ActorKey::None;
            }
            let mut put = |kind: &str, name: &str, path: std::path::PathBuf| {
                c.catalog
                    .descriptors
                    .entry(kind.to_owned())
                    .or_default()
                    .insert(name.to_owned(), path);
            };
            put("ssh-persona", "illustrative-modern", captured_persona());
            put("ssh", PROFILE_NAME, descriptor);
            if let Some(key) = key {
                put("ssh-hostkey", "twin-key", key);
            }
        })),
        object_sink: setup.sink,
        twin_pools: vec![pool],
        decoys_from: Some(Box::new(move |f: &Fleet| vec![decoy(f)])),
        ..FarmOpts::default()
    })
    .await;
    (farm, dir)
}

// ---------------------------------------------------------------------------------------------
// The intruder
// ---------------------------------------------------------------------------------------------

struct AnyKey;

impl client::Handler for AnyKey {
    type Error = russh::Error;

    async fn check_server_key(&mut self, _k: &PublicKeyOrCertificate) -> Result<bool, Self::Error> {
        Ok(true)
    }
}

async fn login(farm: &Farm) -> Handle<AnyKey> {
    let config = Arc::new(client::Config::default());
    let mut handle = client::connect(config, farm.addr(DECOY_IP, SSH_PORT), AnyKey)
        .await
        .unwrap();
    assert!(
        handle
            .authenticate_password(USER, PASSWORD)
            .await
            .unwrap()
            .success()
    );
    handle
}

#[derive(Debug, Default)]
struct Run {
    stdout: Vec<u8>,
    stderr: Vec<u8>,
    status: Option<u32>,
    signal: Option<(String, bool, String)>,
    refused: bool,
}

impl Run {
    fn out(&self) -> String {
        String::from_utf8_lossy(&self.stdout).into_owned()
    }
}

async fn take(channel: &mut Channel<Msg>, run: &mut Run) -> bool {
    let message = tokio::time::timeout(WAIT, channel.wait())
        .await
        .unwrap_or_else(|_| panic!("the channel is silent: {run:?}"));
    match message {
        Some(ChannelMsg::Data { data }) => run.stdout.extend_from_slice(&data),
        Some(ChannelMsg::ExtendedData { data, .. }) => run.stderr.extend_from_slice(&data),
        Some(ChannelMsg::ExitStatus { exit_status }) => run.status = Some(exit_status),
        Some(ChannelMsg::ExitSignal {
            signal_name,
            core_dumped,
            error_message,
            ..
        }) => run.signal = Some((format!("{signal_name:?}"), core_dumped, error_message)),
        Some(ChannelMsg::Failure) => run.refused = true,
        Some(ChannelMsg::Close) | None => return false,
        Some(_) => {}
    }
    true
}

async fn finish(mut channel: Channel<Msg>, mut run: Run) -> Run {
    while !run.refused && take(&mut channel, &mut run).await {}
    run
}

async fn read_until(channel: &mut Channel<Msg>, run: &mut Run, needle: &str) {
    while !run.out().ends_with(needle) && !run.out().contains(needle) {
        assert!(
            take(channel, run).await,
            "closed before {needle:?}: {run:?}"
        );
    }
}

async fn exec(handle: &Handle<AnyKey>, command: &str) -> Run {
    let channel = handle.channel_open_session().await.unwrap();
    channel.exec(true, command).await.unwrap();
    finish(channel, Run::default()).await
}

fn str_at<'a>(e: &'a serde_json::Value, p: &str) -> &'a str {
    e.pointer(p).and_then(|v| v.as_str()).unwrap_or_default()
}

fn twin_events<'a>(events: &'a [serde_json::Value], state: &str) -> Vec<&'a serde_json::Value> {
    of_dataset(events, "rshoney.twin")
        .into_iter()
        .filter(|e| str_at(e, "/rshoney/twin/state") == state)
        .collect()
}

/// The credential event of a secret typed on the twin, which no command event holds.
fn secret<'a>(events: &'a [serde_json::Value], typed: &str) -> &'a serde_json::Value {
    for c in of_dataset(events, "rshoney.command") {
        for field in ["/process/command_line", "/process/name", "/process/args/0"] {
            assert_ne!(str_at(c, field), typed, "a secret in a command: {c}");
        }
    }
    let credentials = of_dataset(events, "rshoney.credential");
    credentials
        .iter()
        .find(|c| {
            c.pointer("/rshoney/credential/twin") == Some(&true.into())
                && str_at(c, "/rshoney/credential/secret/value/password") == typed
        })
        .copied()
        .unwrap_or_else(|| panic!("no credential for what was typed: {credentials:?}"))
}

fn command<'a>(events: &'a [serde_json::Value], line: &str) -> &'a serde_json::Value {
    let commands = of_dataset(events, "rshoney.command");
    commands
        .iter()
        .find(|c| str_at(c, "/process/command_line") == line)
        .copied()
        .unwrap_or_else(|| {
            let lines: Vec<_> = commands
                .iter()
                .map(|c| str_at(c, "/process/command_line"))
                .collect();
            panic!("no command {line:?} in {lines:?}")
        })
}

/// The honey password is in credential events and nowhere else.
fn assert_password_only_in_credentials(events: &[serde_json::Value]) {
    for e in events {
        if dataset(e) != "rshoney.credential" {
            assert!(!e.to_string().contains(PASSWORD), "{e}");
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_end_of_a_command_reaches_the_client_in_the_order_the_twin_said_it() {
    let twin = engine_twin().await;
    let (farm, _dir) = twin_farm(
        twin.addr,
        Setup {
            host_key: Some(twin.key.clone()),
            ..Setup::default()
        },
    )
    .await;
    let ssh = login(&farm).await;
    for (command, expected) in [
        ("exit first", ["data", "exit 3", "eof", "close"]),
        ("eof first", ["data", "eof", "exit 3", "close"]),
    ] {
        let mut channel = ssh.channel_open_session().await.unwrap();
        channel.exec(true, command).await.unwrap();
        let mut seen = Vec::new();
        loop {
            match tokio::time::timeout(WAIT, channel.wait()).await.unwrap() {
                Some(ChannelMsg::Data { .. }) => seen.push("data".to_owned()),
                Some(ChannelMsg::ExitStatus { exit_status }) => {
                    seen.push(format!("exit {exit_status}"));
                }
                Some(ChannelMsg::Eof) => seen.push("eof".to_owned()),
                Some(ChannelMsg::Close) | None => break,
                Some(_) => {}
            }
        }
        seen.push("close".to_owned());
        assert_eq!(seen, expected, "{command}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn exec_channels_are_carried_to_the_twin_as_the_twin_answers() {
    let twin = engine_twin().await;
    let (mut farm, _dir) = twin_farm(
        twin.addr,
        Setup {
            host_key: Some(twin.key.clone()),
            ..Setup::default()
        },
    )
    .await;
    let ssh = login(&farm).await;

    let run = exec(&ssh, "id").await;
    assert_eq!(run.out(), "uid=1000(admin) twin\n", "{run:?}");
    assert_eq!(run.status, Some(0));

    let run = exec(&ssh, "fail").await;
    assert_eq!(
        (run.status, run.stderr.as_slice()),
        (Some(3), &b"boom\n"[..])
    );
    assert!(run.stdout.is_empty());

    // Standard input and its end.
    let channel = ssh.channel_open_session().await.unwrap();
    channel.exec(true, "cat").await.unwrap();
    channel.data_bytes(&b"piped\n"[..]).await.unwrap();
    channel.eof().await.unwrap();
    let run = finish(channel, Run::default()).await;
    assert_eq!((run.out().as_str(), run.status), ("piped\n", Some(0)));

    let run = exec(&ssh, "sig").await;
    assert_eq!(
        run.signal,
        Some(("TERM".into(), true, "bye".into())),
        "{run:?}"
    );
    assert_eq!(run.status, None);

    // Only what the persona accepts of the client's environment, and nothing of the farm's.
    let channel = ssh.channel_open_session().await.unwrap();
    channel.set_env(false, "LANG", "C.UTF-8").await.unwrap();
    channel.set_env(false, "FARM_SECRET", "1").await.unwrap();
    channel.exec(true, "env").await.unwrap();
    let run = finish(channel, Run::default()).await;
    assert_eq!(run.out(), "LANG=C.UTF-8\n");

    let run = exec(&ssh, "big").await;
    assert_eq!(run.stdout.len(), big().len());
    assert!(run.stdout == big(), "the bytes came through in order");

    // The program closes its output, the client goes on sending.
    let mut channel = ssh.channel_open_session().await.unwrap();
    channel.exec(true, "half").await.unwrap();
    let mut run = Run::default();
    loop {
        match tokio::time::timeout(WAIT, channel.wait()).await.unwrap() {
            Some(ChannelMsg::Data { data }) => run.stdout.extend_from_slice(&data),
            Some(ChannelMsg::Eof) => break,
            Some(ChannelMsg::Close) | None => panic!("closed before its end of output"),
            Some(_) => {}
        }
    }
    assert_eq!(run.out(), "first\n");
    channel.data_bytes(&b"more"[..]).await.unwrap();
    channel.eof().await.unwrap();
    let run = finish(channel, run).await;
    assert_eq!(run.status, Some(7));
    assert!(twin.log.has("after eof more"));

    // Window changes and signals.
    let mut channel = ssh.channel_open_session().await.unwrap();
    channel.exec(true, "wait").await.unwrap();
    let mut run = Run::default();
    read_until(&mut channel, &mut run, "waiting\n").await;
    channel.window_change(100, 40, 0, 0).await.unwrap();
    read_until(&mut channel, &mut run, "size 100 40\n").await;
    channel.signal(Sig::INT).await.unwrap();
    let run = finish(channel, run).await;
    assert_eq!(run.signal.map(|s| s.0), Some("INT".into()));

    // The client closes the channel: the twin's is closed as sshd would.
    let mut channel = ssh.channel_open_session().await.unwrap();
    channel.exec(true, "hang").await.unwrap();
    let mut run = Run::default();
    read_until(&mut channel, &mut run, "hanging\n").await;
    channel.close().await.unwrap();
    twin.log.wait_for("ended hang").await;
    drop(channel);

    // One twin, one login, with the client of a captured OpenSSH.
    assert_eq!(twin.connections.load(Ordering::SeqCst), 1);
    let log = twin.log.lines();
    assert_eq!(
        log.iter().filter(|l| l.starts_with("login ")).count(),
        1,
        "{log:?}"
    );
    assert!(twin.log.has("login admin right true"));
    assert!(
        twin.log
            .has("client SSH-2.0-OpenSSH_10.0p2 Debian-7+deb13u4")
    );
    drop(ssh);

    let events = farm.wait_summaries(1).await;
    assert_events_valid(&events);
    assert_password_only_in_credentials(&events);
    let attached = twin_events(&events, "attached");
    assert_eq!(attached.len(), 1, "{attached:?}");
    assert_eq!(str_at(attached[0], "/rshoney/twin/pool"), POOL);
    assert_eq!(twin_events(&events, "detached").len(), 1);
    assert!(twin_events(&events, "unavailable").is_empty());

    let fail = command(&events, "fail");
    assert_eq!(
        fail.pointer("/process/exit_code"),
        Some(&3.into()),
        "{fail}"
    );
    assert_eq!(
        fail.pointer("/rshoney/command/twin"),
        Some(&true.into()),
        "{fail}"
    );
    assert_eq!(str_at(fail, "/rshoney/command/interface"), "shell");
    let output = str_at(fail, "/rshoney/command/output/sha256");
    assert_eq!(farm.object(output).as_deref(), Some(&b"boom\n"[..]));
    let sig = command(&events, "sig");
    assert_eq!(str_at(sig, "/rshoney/command/exit_signal"), "TERM", "{sig}");
    command(&events, "id");
    command(&events, "hang");
    let big = command(&events, "big");
    assert_eq!(
        big.pointer("/rshoney/command/output_truncated"),
        Some(&true.into()),
        "{big}"
    );

    // What the command read of its input is kept, as the emulator keeps it.
    assert!(
        of_dataset(&events, "rshoney.ssh")
            .iter()
            .any(|e| e.pointer("/rshoney/ssh/input_bytes") == Some(&6.into())),
    );

    // The clear text of the channels is in the recording, both ways.
    let summary = summaries(&events)[0];
    let digest = str_at(summary, "/rshoney/capture/manifest_sha256");
    let bytes = farm.object(digest).expect("manifest stored");
    let key = farm.node().manifest_key();
    let manifest = rsh_recorder::verify_manifest_json(&bytes, std::slice::from_ref(&key))
        .unwrap_or_else(|e| panic!("manifest: {e}"));
    let channels: Vec<_> = manifest
        .streams
        .iter()
        .filter(|s| {
            s.label
                .as_deref()
                .is_some_and(|l| l.starts_with("ssh-twin-channel:"))
        })
        .collect();
    assert!(!channels.is_empty(), "{:?}", manifest.streams);
    assert!(channels.iter().any(|s| s.bytes_seen.inbound > 0));
    assert!(
        channels.iter().any(|s| s.bytes_seen.outbound >= 4 << 20),
        "{channels:?}"
    );
    farm.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_shell_on_a_terminal_is_read_line_by_line() {
    let twin = engine_twin().await;
    let (mut farm, _dir) = twin_farm(
        twin.addr,
        Setup {
            twin_shell: "  limits: { line_quiet_ms: 300 }\n".into(),
            ..Setup::default()
        },
    )
    .await;
    let ssh = login(&farm).await;

    let mut channel = ssh.channel_open_session().await.unwrap();
    channel
        .request_pty(true, "xterm-256color", 100, 30, 0, 0, &[])
        .await
        .unwrap();
    channel.request_shell(true).await.unwrap();
    let mut run = Run::default();
    read_until(&mut channel, &mut run, "$ ").await;
    // MOTD and prompt are the twin's; nothing is added.
    assert_eq!(run.out(), "Welcome to the twin\r\n$ ");
    let type_line = async |channel: &mut Channel<Msg>, run: &mut Run, keys: &str, answer: &str| {
        run.stdout.clear();
        for key in keys.bytes() {
            channel.data_bytes(vec![key]).await.unwrap();
            if key != b'\r' && key != b'\t' {
                // The echo, so that the line is typed after the prompt.
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        }
        read_until(channel, run, answer).await;
    };
    type_line(&mut channel, &mut run, "whoami\r", "admin\r\n$ ").await;
    type_line(
        &mut channel,
        &mut run,
        "cat /etc/hostn\t\r",
        "twin-host\r\n$ ",
    )
    .await;
    type_line(&mut channel, &mut run, "passwd\r", "Password: ").await;
    type_line(&mut channel, &mut run, "hunter2x\r", "updated\r\n$ ").await;
    // The quiet after it: the command is reported though nothing else is typed.
    tokio::time::sleep(Duration::from_millis(800)).await;
    channel.data_bytes(&b"exit\r"[..]).await.unwrap();
    let run = finish(channel, run).await;
    assert_eq!(run.status, Some(0), "{run:?}");
    assert!(
        twin.log
            .has("start Shell user admin pty Some(\"xterm-256color 100x30\")")
    );
    drop(ssh);

    let events = farm.wait_summaries(1).await;
    assert_events_valid(&events);
    for line in ["whoami", "cat /etc/hostname", "passwd", "exit"] {
        let c = command(&events, line);
        assert_eq!(str_at(c, "/rshoney/command/read"), "screen", "{c}");
        assert!(c.pointer("/process/exit_code").is_none(), "{c}");
    }
    // What the prompt hid is a credential with the prompt, and in no command.
    let secret = secret(&events, "hunter2x");
    assert_eq!(str_at(secret, "/rshoney/credential/context"), "Password:");
    let whoami = command(&events, "whoami");
    let output = str_at(whoami, "/rshoney/command/output/sha256");
    assert!(
        farm.object(output).is_some_and(|o| o.starts_with(b"admin")),
        "{whoami}"
    );
    // Everything typed, as one object.
    let typed = of_dataset(&events, "rshoney.ssh")
        .iter()
        .find_map(|e| {
            let d = str_at(e, "/rshoney/ssh/typed_data/sha256");
            (!d.is_empty()).then(|| d.to_owned())
        })
        .unwrap_or_else(|| panic!("nothing typed was stored"));
    assert_eq!(
        farm.object(&typed).as_deref(),
        Some(&b"whoami\rcat /etc/hostn\t\rpasswd\rhunter2x\rexit\r"[..])
    );
    farm.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_shell_without_a_terminal_takes_lines() {
    let twin = engine_twin().await;
    let (mut farm, _dir) = twin_farm(twin.addr, Setup::default()).await;
    let ssh = login(&farm).await;
    let channel = ssh.channel_open_session().await.unwrap();
    channel.request_shell(true).await.unwrap();
    channel.data_bytes(&b"whoami\nnope\n"[..]).await.unwrap();
    channel.eof().await.unwrap();
    let run = finish(channel, Run::default()).await;
    assert_eq!(run.out(), "admin\nsh: nope: not found\n");
    assert_eq!(run.status, Some(0));
    drop(ssh);
    let events = farm.wait_summaries(1).await;
    for line in ["whoami", "nope"] {
        assert_eq!(
            str_at(command(&events, line), "/rshoney/command/read"),
            "typed"
        );
    }
    farm.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn without_a_twin_the_fallback_answers() {
    // The twin refuses the login.
    let twin = engine_twin().await;
    twin.refuse.store(true, Ordering::SeqCst);
    let (mut farm, _dir) = twin_farm(twin.addr, Setup::default()).await;
    let ssh = login(&farm).await;
    let run = exec(&ssh, "id").await;
    assert_eq!(
        run.out(),
        "uid=0(root) gid=0(root)\n",
        "the emulator: {run:?}"
    );
    let run = exec(&ssh, "id").await;
    assert_eq!(run.status, Some(0));
    drop(ssh);
    let events = farm.wait_summaries(1).await;
    assert_password_only_in_credentials(&events);
    let unavailable = twin_events(&events, "unavailable");
    assert_eq!(
        unavailable.len(),
        1,
        "tried once a connection: {unavailable:?}"
    );
    assert!(
        str_at(unavailable[0], "/rshoney/twin/reason").contains("refused the login"),
        "{unavailable:?}"
    );
    assert!(twin_events(&events, "attached").is_empty());
    farm.stop().await;

    // The same, refusing: no session at all.
    let (mut farm, _dir) = twin_farm(
        twin.addr,
        Setup {
            twin_shell: "  fallback: refuse\n".into(),
            ..Setup::default()
        },
    )
    .await;
    let ssh = login(&farm).await;
    let run = exec(&ssh, "id").await;
    assert!(run.refused && run.stdout.is_empty(), "{run:?}");
    farm.stop().await;
}

/// A source whose quota is used up is served as when the pool is full, and the event says why.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_source_over_its_quota_gets_the_fallback_and_the_event_says_so() {
    let twin = engine_twin().await;
    let mut section = twins(twin.addr);
    section.pool.quotas.max_twins_per_source = Some(1);
    let parts = Parts {
        section,
        fakenet: None,
        pool: pool_spec(),
        decoy: Box::new(|f| {
            let mut decoy = twin_decoy(f);
            // The quota is what binds, not the decoy's own number.
            decoy.twin_policy.max_concurrent = 4;
            decoy
        }),
    };
    let setup = Setup {
        no_actor_key: true,
        ..Setup::default()
    };
    let (mut farm, _dir) = farm_of(parts, setup).await;
    let first = login(&farm).await;
    let run = exec(&first, "id").await;
    assert_eq!(run.status, Some(0), "{run:?}");
    let second = login(&farm).await;
    let run = exec(&second, "id").await;
    assert_eq!(
        run.out(),
        "uid=0(root) gid=0(root)\n",
        "the emulator: {run:?}"
    );
    drop((first, second));
    let events = farm.wait_summaries(2).await;
    assert_eq!(twin_events(&events, "attached").len(), 1, "{events:?}");
    let unavailable = twin_events(&events, "unavailable");
    assert_eq!(unavailable.len(), 1, "{events:?}");
    assert!(
        str_at(unavailable[0], "/rshoney/twin/reason").contains("quota"),
        "{unavailable:?}"
    );
    farm.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn without_its_agent_the_fallback_answers() {
    let twin = engine_twin().await;
    let nowhere = tempfile::tempdir().unwrap();
    let (mut farm, _dir) = twin_farm(
        twin.addr,
        Setup {
            agent: Some(nowhere.path().join("agent.sock")),
            ..Setup::default()
        },
    )
    .await;
    let ssh = login(&farm).await;
    let run = exec(&ssh, "id").await;
    assert_eq!(
        run.out(),
        "uid=0(root) gid=0(root)\n",
        "the emulator: {run:?}"
    );
    drop(ssh);
    let events = farm.wait_summaries(1).await;
    assert_eq!(twin_events(&events, "unavailable").len(), 1, "{events:?}");
    assert!(twin_events(&events, "attached").is_empty());
    farm.stop().await;
}

/// A server that does to each connection what `mode` says.
async fn broken_twin(mode: &'static str) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    if mode == "closed port" {
        return addr;
    }
    tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((mut stream, _)) = listener.accept().await {
            match mode {
                "silent" => held.push(stream),
                "banner then silent" => {
                    let _ = stream.write_all(b"SSH-2.0-OpenSSH_10.0p2\r\n").await;
                    held.push(stream);
                }
                "garbage" => {
                    let _ = stream.write_all(&[0xff; 4096]).await;
                    held.push(stream);
                }
                "garbage after banner" => {
                    let _ = stream.write_all(b"SSH-2.0-x\r\n").await;
                    let _ = stream.write_all(&[0xff; 4096]).await;
                    held.push(stream);
                }
                _ => drop(stream),
            }
        }
    });
    addr
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_twin_that_stalls_sends_garbage_or_closes_is_given_up_in_time() {
    for mode in [
        "silent",
        "banner then silent",
        "garbage",
        "garbage after banner",
        "closes",
        "closed port",
    ] {
        let target = broken_twin(mode).await;
        let (mut farm, _dir) = twin_farm(
            target,
            Setup {
                twin_shell: "  login_timeout_ms: 1500\n".into(),
                ..Setup::default()
            },
        )
        .await;
        let ssh = login(&farm).await;
        let start = Instant::now();
        let run = exec(&ssh, "id").await;
        assert_eq!(run.out(), "uid=0(root) gid=0(root)\n", "{mode}: {run:?}");
        assert!(start.elapsed() < Duration::from_secs(15), "{mode}");
        drop(ssh);
        let events = farm.wait_summaries(1).await;
        assert_eq!(twin_events(&events, "unavailable").len(), 1, "{mode}");
        farm.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_twin_that_presents_another_key_is_not_used() {
    let twin = engine_twin().await;
    let other = HostKey::generate("ssh-ed25519", &SystemEnv::new())
        .unwrap()
        .openssh_public();
    let (mut farm, _dir) = twin_farm(
        twin.addr,
        Setup {
            host_key: Some(other),
            ..Setup::default()
        },
    )
    .await;
    let ssh = login(&farm).await;
    let run = exec(&ssh, "id").await;
    assert_eq!(run.out(), "uid=0(root) gid=0(root)\n", "{run:?}");
    drop(ssh);
    let events = farm.wait_summaries(1).await;
    let unavailable = twin_events(&events, "unavailable");
    assert!(
        str_at(unavailable[0], "/rshoney/twin/reason").contains("host key SHA256:"),
        "{unavailable:?}"
    );
    assert!(!twin.log.has("login"), "the password was not sent to it");
    farm.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_actor_given_a_twin_does_not_meet_the_emulator_later() {
    let twin = engine_twin().await;
    let (mut farm, _dir) = twin_farm(twin.addr, Setup::default()).await;
    let ssh = login(&farm).await;
    assert_eq!(exec(&ssh, "id").await.out(), "uid=1000(admin) twin\n");
    drop(ssh);
    farm.wait_summaries(1).await;

    // No twin to be had any more: the emulator would be another machine.
    twin.refuse.store(true, Ordering::SeqCst);
    let ssh = login(&farm).await;
    let run = exec(&ssh, "id").await;
    assert!(run.refused && run.stdout.is_empty(), "{run:?}");
    drop(ssh);
    farm.wait_summaries(2).await;
    farm.stop().await;
    // Across a restart it is the twin manager's memory, kept in the state store.
}

/// A store that takes what a client sends and never says whether it has it.
struct NoAnswer(Arc<MemorySink>);

impl ObjectSink for NoAnswer {
    fn begin<'a>(
        &'a self,
        media_type: &'a str,
    ) -> BoxFuture<'a, Result<Box<dyn ObjectUpload>, StorageError>> {
        self.0.begin(media_type)
    }

    fn begin_body<'a>(
        &'a self,
        _media_type: &'a str,
        _from: IpAddr,
    ) -> BoxFuture<'a, Result<Box<dyn ObjectUpload>, StorageError>> {
        Box::pin(std::future::pending())
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_store_that_never_answers_holds_up_no_command() {
    let twin = engine_twin().await;
    let sink = Arc::new(MemorySink::new());
    let setup = Setup {
        capture: "  queue: 16\n  max_queued_objects: 2\n  store_timeout_ms: 1000\n",
        sink: Some(Arc::new(NoAnswer(sink.clone()))),
        ..Setup::default()
    };
    let (mut farm, _dir) = twin_farm(twin.addr, setup).await;
    farm.sink = sink;
    let start = Instant::now();
    let ssh = login(&farm).await;
    for _ in 0..30 {
        assert_eq!(exec(&ssh, "id").await.out(), ON_TWIN);
    }
    drop(ssh);
    let events = farm.wait_summaries(1).await;
    assert!(
        start.elapsed() < Duration::from_secs(10),
        "{:?}",
        start.elapsed()
    );
    // Every command is reported, and none names an object that is not there.
    let commands: Vec<_> = events
        .iter()
        .filter(|e| str_at(e, "/process/command_line") == "id")
        .collect();
    assert_eq!(commands.len(), 30, "{events:?}");
    for command in &commands {
        let detail = &command["rshoney"]["command"];
        assert_eq!(detail["stored"], false, "{command}");
        assert!(detail.get("output").is_none(), "{command}");
        assert_eq!(str_at(command, "/rshoney/command/body_sha256").len(), 64);
    }
    let lost = events
        .iter()
        .find(|e| str_at(e, "/rshoney/anomaly/code") == "bodies_not_stored")
        .unwrap_or_else(|| panic!("no report: {events:?}"));
    let detail = str_at(lost, "/rshoney/anomaly/detail");
    let count: usize = detail
        .split(' ')
        .next()
        .and_then(|n| n.parse().ok())
        .unwrap();
    assert!(count >= 30, "{detail}");
    farm.stop().await;
}

/// A node that stops while the store hangs: the session's events, the report of what was not
/// stored and its summary leave within the time the node gives its sessions.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_node_stop_does_not_wait_for_a_store_that_never_answers() {
    let twin = engine_twin().await;
    let sink = Arc::new(MemorySink::new());
    let setup = Setup {
        // Far longer than the node waits.
        capture: "  store_timeout_ms: 60000\n",
        sink: Some(Arc::new(NoAnswer(sink.clone()))),
        drain_ms: Some(100),
        ..Setup::default()
    };
    let (mut farm, _dir) = twin_farm(twin.addr, setup).await;
    farm.sink = sink;
    let ssh = login(&farm).await;
    assert_eq!(exec(&ssh, "id").await.out(), ON_TWIN);
    let start = Instant::now();
    assert_eq!(farm.stop().await.cancelled, 1);
    assert!(
        start.elapsed() < Duration::from_secs(4),
        "{:?}",
        start.elapsed()
    );
    // All of it has left once the node has stopped.
    let events = farm.event_values();
    let command = events
        .iter()
        .find(|e| str_at(e, "/process/command_line") == "id")
        .unwrap_or_else(|| panic!("no command: {events:?}"));
    assert_eq!(command["rshoney"]["command"]["stored"], false, "{command}");
    assert!(
        events
            .iter()
            .any(|e| str_at(e, "/rshoney/anomaly/code") == "bodies_not_stored"),
        "{events:?}"
    );
    assert_eq!(summaries(&events).len(), 1, "{events:?}");
    drop(ssh);
}

/// The twins the farm's pool has handed out and not taken back.
fn assigned(farm: &Farm) -> usize {
    let metrics = farm.node().twins().unwrap().metrics();
    metrics.kinds.values().map(|k| k.assigned).sum()
}

fn twin_ids(events: &[serde_json::Value]) -> std::collections::BTreeSet<String> {
    twin_events(events, "attached")
        .iter()
        .map(|e| str_at(e, "/rshoney/twin/id").to_owned())
        .collect()
}

async fn until(what: &str, done: impl FnMut() -> bool) {
    until_within(what, WAIT, done).await;
}

async fn until_within(what: &str, within: Duration, mut done: impl FnMut() -> bool) {
    let start = Instant::now();
    while !done() {
        assert!(start.elapsed() < within, "not in time: {what}");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

const ON_TWIN: &str = "uid=1000(admin) twin\n";

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_actors_connections_hold_one_twin() {
    for (setting, twins) in [("", 1), ("  keep_secs: 0\n", 2)] {
        let twin = engine_twin().await;
        let (mut farm, _dir) = twin_farm(
            twin.addr,
            Setup {
                twin_shell: setting.into(),
                ..Setup::default()
            },
        )
        .await;
        // One after the other.
        for n in 1..=2 {
            let ssh = login(&farm).await;
            assert_eq!(exec(&ssh, "id").await.out(), ON_TWIN);
            drop(ssh);
            farm.wait_summaries(n).await;
        }
        let events = farm.event_values();
        assert_eq!(twin_ids(&events).len(), twins, "{setting:?}: {events:?}");
        // Two at once.
        let (a, b) = tokio::join!(login(&farm), login(&farm));
        let (x, y) = tokio::join!(exec(&a, "id"), exec(&b, "id"));
        assert_eq!((x.out(), y.out()), (ON_TWIN.into(), ON_TWIN.into()));
        drop((a, b));
        let events = farm.wait_summaries(4).await;
        // Each session says when it took the twin and when it left, and logged in by itself.
        assert_eq!(twin_events(&events, "attached").len(), 4, "{events:?}");
        assert_eq!(twin_events(&events, "detached").len(), 4, "{events:?}");
        let logins = twin.log.lines();
        let logins = logins.iter().filter(|l| l.starts_with("login ")).count();
        assert_eq!(logins, 4);
        if twins == 1 {
            assert_eq!(twin_ids(&events).len(), 1, "{events:?}");
            assert_eq!(assigned(&farm), 1, "kept without a connection");
        } else {
            until("the twins are released", || assigned(&farm) == 0).await;
        }
        farm.stop().await;
    }
}

/// A name asked as the twin would, again until the event says `attribution`: a connection
/// that just came or went is told to the record a moment later.
async fn named_as(farm: &mut Farm, server: SocketAddr, attribution: &str) -> serde_json::Value {
    static ASKED: AtomicU64 = AtomicU64::new(0);
    let start = Instant::now();
    loop {
        let n = ASKED.fetch_add(1, Ordering::SeqCst);
        let name = format!("q{n}.attribution.example");
        dns(server, &name).await;
        let asked = |e: &serde_json::Value| {
            e.pointer("/dns/question/name").and_then(|v| v.as_str()) == Some(name.as_str())
        };
        let events = farm
            .wait_for("the query", |v| {
                action(v, "twin-dns").into_iter().any(asked)
            })
            .await;
        let event = action(&events, "twin-dns")
            .into_iter()
            .find(|e| asked(e))
            .unwrap()
            .clone();
        if str_at(&event, "/rshoney/outbound/attribution") == attribution {
            return event;
        }
        assert!(start.elapsed() < WAIT, "never {attribution}: {event}");
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_kept_twins_traffic_is_named_for_whoever_holds_it() {
    let twin = engine_twin().await;
    let (mut farm, _dir) = twin_farm(
        twin.addr,
        Setup {
            fakenet: true,
            ..Setup::default()
        },
    )
    .await;
    let manager = farm.node().twins().cloned().unwrap();
    let bound = manager.fakenet_addrs().await.unwrap();
    let (udp, tcp) = (bound.dns_udp[0], bound.tcp[0]);

    // Two connections of one actor on one twin.
    let first = login(&farm).await;
    assert_eq!(exec(&first, "id").await.out(), ON_TWIN);
    let second = login(&farm).await;
    assert_eq!(exec(&second, "id").await.out(), ON_TWIN);
    let shared = named_as(&mut farm, udp, "actor").await;
    let ids = opened(&farm.event_values());
    assert_eq!(ids.len(), 2, "{ids:?}");
    assert_eq!(
        shared.pointer("/rshoney/outbound/sessions"),
        Some(&serde_json::json!(ids))
    );
    assert!(shared.pointer("/rshoney/session").is_none(), "{shared}");
    let twin_id = str_at(&shared, "/rshoney/outbound/twin_id").to_owned();

    drop(first);
    farm.wait_summaries(1).await;
    let one = named_as(&mut farm, udp, "session").await;
    assert_eq!(session_of(&one), ids[1]);

    // Kept with no connection: the last one's, and marked.
    drop(second);
    farm.wait_summaries(2).await;
    let kept = named_as(&mut farm, udp, "after_session").await;
    assert_eq!(str_at(&kept, "/rshoney/outbound/last_session_id"), ids[1]);
    assert!(kept.pointer("/rshoney/session").is_none(), "{kept}");
    assert_eq!(str_at(&kept, "/rshoney/outbound/twin_id"), twin_id);

    let third = login(&farm).await;
    assert_eq!(exec(&third, "id").await.out(), ON_TWIN);
    let back = named_as(&mut farm, udp, "session").await;
    let ids = opened(&farm.event_values());
    assert_eq!(ids.len(), 3, "{ids:?}");
    assert_eq!(session_of(&back), ids[2]);
    assert_eq!(str_at(&back, "/rshoney/outbound/twin_id"), twin_id);

    // A connection the twin opens now and keeps.
    let mut beacon = tokio::net::TcpStream::connect(tcp).await.unwrap();
    beacon.write_all(b"\x00\x02old-beacon-").await.unwrap();
    // Past the fake internet's sniffing: the connection is accepted and named.
    tokio::time::sleep(Duration::from_millis(600)).await;
    drop(third);
    farm.wait_summaries(3).await;
    named_as(&mut farm, udp, "after_session").await;

    // Another actor needs the place: the kept twin is given up for theirs, at the same
    // address.
    let mut decoy = twin_decoy(&farm.fleet);
    decoy.twin_policy.max_concurrent = 1;
    let dt = manager.decoy_twin(&decoy).unwrap();
    let (actor, other) = ("198.51.100.9", "ses_01mb0wag9nfwzthyeg5g5bf7pw");
    let from = actor.parse().unwrap();
    let facts = manager.first_byte_facts(
        &dt.decoy_id,
        Some(actor),
        from,
        other,
        Some(dt.exposure.clone()),
    );
    let requester = rsh_farm::twin::TwinManager::requester(Some(actor), from);
    let theirs = manager
        .share_for(
            &dt,
            Some(actor),
            &facts,
            &requester,
            Duration::from_secs(900),
        )
        .await
        .unwrap();
    let new = named_as(&mut farm, udp, "session").await;
    assert_eq!(session_of(&new), other);
    assert_ne!(str_at(&new, "/rshoney/outbound/twin_id"), twin_id);
    for old in &ids {
        assert!(!new.to_string().contains(old.as_str()), "{new}");
    }

    // What the old twin had open ends only now: still not the new actor's. It is the only
    // connection of this test that is not a name query.
    beacon.write_all(b"and-ends-later").await.unwrap();
    drop(beacon);
    let ended = ["twin-banner", "twin-generic", "twin-file"];
    let events = farm
        .wait_for("the old connection's end", |v| {
            ended.iter().all(|name| !action(v, name).is_empty())
        })
        .await;
    for late in ended.iter().flat_map(|name| action(&events, name)) {
        assert_eq!(
            str_at(late, "/rshoney/outbound/attribution"),
            "after_session",
            "{late}"
        );
        assert_eq!(str_at(late, "/rshoney/outbound/last_session_id"), ids[2]);
        assert!(!late.to_string().contains(other), "{late}");
    }
    drop(theirs);
    farm.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_actor_answered_by_the_emulator_keeps_it_for_a_while() {
    for (setting, wait_ms, twin_later) in [
        ("", 0, false),
        ("  fallback_after_emulator: twin\n", 0, true),
        ("  emulator_memory_secs: 1\n", 2100, true),
    ] {
        let twin = engine_twin().await;
        let (mut farm, _dir) = twin_farm(
            twin.addr,
            Setup {
                twin_shell: setting.into(),
                ..Setup::default()
            },
        )
        .await;
        twin.refuse.store(true, Ordering::SeqCst);
        let ssh = login(&farm).await;
        let run = exec(&ssh, "id").await;
        assert!(!run.refused && !run.out().contains("twin"), "{run:?}");
        drop(ssh);
        farm.wait_summaries(1).await;
        // A twin can be had again.
        twin.refuse.store(false, Ordering::SeqCst);
        tokio::time::sleep(Duration::from_millis(wait_ms)).await;
        let ssh = login(&farm).await;
        let run = exec(&ssh, "id").await;
        assert_eq!(run.out() == ON_TWIN, twin_later, "{setting:?}: {run:?}");
        drop(ssh);
        let events = farm.wait_summaries(2).await;
        let attached = twin_events(&events, "attached").len();
        assert_eq!(attached, usize::from(twin_later), "{setting:?}");
        farm.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_connection_without_a_twin_asks_again_whether_its_actor_has_one() {
    let twin = engine_twin().await;
    let (mut farm, _dir) = twin_farm(twin.addr, Setup::default()).await;
    let first = login(&farm).await;
    let second = login(&farm).await;
    // The first connection is still logging in to the twin when the second is turned away.
    twin.hold_ms.store(2000, Ordering::SeqCst);
    let first = tokio::spawn(async move { (exec(&first, "id").await, first) });
    twin.log.wait_for("login ").await;
    twin.refuse.store(true, Ordering::SeqCst);
    let run = exec(&second, "id").await;
    assert!(
        run.refused && run.stdout.is_empty(),
        "another machine: {run:?}"
    );
    let (run, first) = first.await.unwrap();
    assert_eq!(run.out(), ON_TWIN, "{run:?}");
    drop((first, second));
    farm.wait_summaries(2).await;
    farm.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stopped_decoy_takes_the_kept_twin_with_it() {
    let twin = engine_twin().await;
    let (mut farm, _dir) = twin_farm(twin.addr, Setup::default()).await;
    let ssh = login(&farm).await;
    assert_eq!(exec(&ssh, "id").await.out(), ON_TWIN);
    drop(ssh);
    farm.wait_summaries(1).await;
    assert_eq!(assigned(&farm), 1);
    let decoy = farm.fleet.decoy.to_string();
    farm.node().safety().kill_decoy(decoy.clone(), "test");
    until("the twin is released", || assigned(&farm) == 0).await;
    farm.node().safety().release_decoy(&decoy);
    let ssh = login(&farm).await;
    assert_eq!(exec(&ssh, "id").await.out(), ON_TWIN);
    drop(ssh);
    let events = farm.wait_summaries(2).await;
    assert_eq!(twin_ids(&events).len(), 2, "{events:?}");
    farm.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_twin_taken_back_drops_the_connection_as_a_machine_that_went_away() {
    let twin = engine_twin().await;
    let (farm, _dir) = twin_farm(twin.addr, Setup::default()).await;
    let ssh = login(&farm).await;
    let mut channel = ssh.channel_open_session().await.unwrap();
    channel
        .request_pty(true, "xterm", 80, 24, 0, 0, &[])
        .await
        .unwrap();
    channel.request_shell(true).await.unwrap();
    let mut run = Run::default();
    read_until(&mut channel, &mut run, "$ ").await;
    let events = farm
        .wait_for("the session", |v| !twin_events(v, "attached").is_empty())
        .await;
    let (session, taken) = (opened(&events)[0].clone(), twin_ids(&events));

    farm.node().twins().unwrap().kill_session(&session);
    // The channel is not ended and no status is given: the connection is just gone.
    while let Some(message) = tokio::time::timeout(WAIT, channel.wait())
        .await
        .expect("the connection stays open")
    {
        assert!(
            !matches!(
                message,
                ChannelMsg::Eof | ChannelMsg::Close | ChannelMsg::ExitStatus { .. }
            ),
            "{message:?}"
        );
    }
    until("the client sees it", || ssh.is_closed()).await;
    let events = farm.wait_summaries(1).await;
    assert_eq!(
        str_at(summaries(&events)[0], "/rshoney/connection/close_reason"),
        "twin_gone",
        "{}",
        summaries(&events)[0]
    );
    assert_eq!(
        str_at(twin_events(&events, "detached")[0], "/rshoney/twin/reason"),
        "the twin was taken back: kill switch"
    );
    // The actor's next connection gets a fresh one.
    let ssh = login(&farm).await;
    assert_eq!(exec(&ssh, "id").await.out(), ON_TWIN);
    let events = farm
        .wait_for("the next twin", |v| twin_events(v, "attached").len() == 2)
        .await;
    assert_eq!(twin_ids(&events).len(), 2, "{taken:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_forwarded_channel_ends_with_the_twin_it_leads_to() {
    let twin = engine_twin().await;
    let forwarding = "forwarding:\n  direct_tcpip:\n    rules:\n      - { ports: [2222], action: !twin { service: ssh } }\n";
    let (farm, _dir) = twin_farm(
        twin.addr,
        Setup {
            more: forwarding.into(),
            ..Setup::default()
        },
    )
    .await;
    let ssh = login(&farm).await;
    let mut forwarded = ssh
        .channel_open_direct_tcpip("127.0.0.1", 2222, "127.0.0.1", 40000)
        .await
        .unwrap();
    let mut run = Run::default();
    read_until(&mut forwarded, &mut run, "SSH-2.0-OpenSSH").await;
    let events = farm
        .wait_for("the relay", |v| !twin_events(v, "attached").is_empty())
        .await;
    let session = opened(&events)[0].clone();
    farm.node().twins().unwrap().kill_session(&session);
    // The twin here still runs: the output ends because it was taken back.
    loop {
        let message = tokio::time::timeout(WAIT, forwarded.wait())
            .await
            .expect("the channel stays as it was");
        match message {
            Some(ChannelMsg::Eof | ChannelMsg::Close) | None => break,
            Some(_) => {}
        }
    }
    // The server the client logged in to was not that twin: it is still there.
    assert!(!ssh.is_closed());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_passes_on_a_twin_session_keeps_it_from_being_idle() {
    let twin = engine_twin().await;
    let (farm, _dir) = twin_farm(
        twin.addr,
        Setup {
            idle_ms: Some(1_000),
            ..Setup::default()
        },
    )
    .await;
    let ssh = login(&farm).await;
    let mut channel = ssh.channel_open_session().await.unwrap();
    channel
        .request_pty(true, "xterm", 80, 24, 0, 0, &[])
        .await
        .unwrap();
    channel.request_shell(true).await.unwrap();
    let mut run = Run::default();
    read_until(&mut channel, &mut run, "$ ").await;
    let start = Instant::now();
    while start.elapsed() < Duration::from_millis(2_500) {
        tokio::time::sleep(Duration::from_millis(200)).await;
        run.stdout.clear();
        channel.data_bytes(&b"whoami\r"[..]).await.unwrap();
        read_until(&mut channel, &mut run, "$ ").await;
    }
    assert!(!ssh.is_closed());
    // Left idle, it is taken back.
    until("the idle twin is taken back", || ssh.is_closed()).await;
    let events = farm
        .wait_for("the twin left", |v| !twin_events(v, "detached").is_empty())
        .await;
    assert_eq!(
        detached_reason(&events),
        "the twin was taken back: idle limit"
    );
}

fn detached_reason(events: &[serde_json::Value]) -> &str {
    str_at(twin_events(events, "detached")[0], "/rshoney/twin/reason")
}

/// A shell on a twin, taken back by `take`: the reason the event gives.
async fn reason_after(setup: Setup, take: impl FnOnce(&Farm)) -> String {
    let twin = engine_twin().await;
    let (farm, _dir) = twin_farm(twin.addr, setup).await;
    let ssh = login(&farm).await;
    let mut channel = ssh.channel_open_session().await.unwrap();
    channel
        .request_pty(true, "xterm", 80, 24, 0, 0, &[])
        .await
        .unwrap();
    channel.request_shell(true).await.unwrap();
    let mut run = Run::default();
    read_until(&mut channel, &mut run, "$ ").await;
    take(&farm);
    until("the client is put off", || ssh.is_closed()).await;
    let events = farm
        .wait_for("the twin left", |v| !twin_events(v, "detached").is_empty())
        .await;
    detached_reason(&events).to_owned()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_detached_event_says_why_the_twin_was_taken_back() {
    let gate = |farm: &Farm| farm.node().twins().unwrap().gate().clone();
    let frozen = reason_after(Setup::default(), |farm| gate(farm).trip("a probe failed")).await;
    assert_eq!(frozen, "the twin was taken back: freeze");
    let recorder = reason_after(Setup::default(), |farm| {
        gate(farm).recorder_failed("disk full");
    })
    .await;
    assert_eq!(recorder, "the twin was taken back: recorder failure");
    let switched = reason_after(Setup::default(), |farm| {
        gate(farm).set_disabled(Some("kill switch: test".into()));
    })
    .await;
    assert_eq!(switched, "the twin was taken back: kill switch");
    let short = Setup {
        session_ms: Some(1_500),
        ..Setup::default()
    };
    assert_eq!(
        reason_after(short, |_| {}).await,
        "the twin was taken back: time limit"
    );
    // The node's kill switch cancels the session: the bridge says so, whether the pool had
    // already taken the twin or not.
    let node = reason_after(Setup::default(), |farm| {
        farm.node().safety().kill_node("test");
    })
    .await;
    assert!(node.ends_with(": kill switch"), "{node}");
    // The machine dies under the session.
    let driver = Arc::new(rsh_twin::MemoryDriver::new());
    let setup = Setup {
        driver: Some(driver.clone()),
        ..Setup::default()
    };
    let gone = reason_after(setup, |_| {
        for twin in driver.live_twins() {
            driver.end_twin(&twin, "the process ended");
        }
    })
    .await;
    assert_eq!(gone, "the twin was taken back: VM gone");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn drain_ends_the_channels_on_a_twin() {
    let twin = engine_twin().await;
    let (mut farm, _dir) = twin_farm(twin.addr, Setup::default()).await;
    let ssh = login(&farm).await;
    let mut channel = ssh.channel_open_session().await.unwrap();
    channel.exec(true, "hang").await.unwrap();
    let mut run = Run::default();
    read_until(&mut channel, &mut run, "hanging\n").await;
    let start = Instant::now();
    let stopping = tokio::spawn(async move {
        farm.stop().await;
        farm
    });
    let run = finish(channel, run).await;
    assert_eq!(
        run.status, None,
        "a machine that goes away says nothing: {run:?}"
    );
    let farm = stopping.await.unwrap();
    assert!(start.elapsed() < Duration::from_secs(20));
    twin.log.wait_for("ended hang").await;
    let events = farm.event_values();
    command(&events, "hang");
    assert_eq!(twin_events(&events, "detached").len(), 1, "{events:?}");
    assert_eq!(
        detached_reason(&events),
        "ssh connection ended: node shutdown"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_forwarded_channel_and_a_shell_share_one_twin() {
    let twin = engine_twin().await;
    let forwarding = "forwarding:\n  direct_tcpip:\n    rules:\n      - { ports: [2222], action: !twin { service: ssh } }\n";
    let (mut farm, _dir) = twin_farm(
        twin.addr,
        Setup {
            more: forwarding.into(),
            ..Setup::default()
        },
    )
    .await;
    let ssh = login(&farm).await;
    assert_eq!(exec(&ssh, "id").await.status, Some(0));
    // A forwarded channel to the twin, closed again.
    let mut forwarded = ssh
        .channel_open_direct_tcpip("127.0.0.1", 2222, "127.0.0.1", 40000)
        .await
        .unwrap();
    let mut run = Run::default();
    read_until(&mut forwarded, &mut run, "SSH-2.0-OpenSSH").await;
    forwarded.close().await.unwrap();
    tokio::time::sleep(Duration::from_millis(500)).await;
    // The shell's twin is still there.
    assert_eq!(exec(&ssh, "id").await.out(), "uid=1000(admin) twin\n");
    drop(forwarded);
    drop(ssh);
    let events = farm.wait_summaries(1).await;
    assert!(twin_events(&events, "unavailable").is_empty(), "{events:?}");
    let ids: std::collections::BTreeSet<_> = twin_events(&events, "attached")
        .iter()
        .map(|e| str_at(e, "/rshoney/twin/id").to_owned())
        .collect();
    assert_eq!(ids.len(), 1, "{ids:?}");
    farm.stop().await;
}

// ---------------------------------------------------------------------------------------------
// Files, with the OpenSSH tools
// ---------------------------------------------------------------------------------------------

/// Runs `sftp` or `scp` with the password given, against the farm's port.
async fn tool(ssh: &OpenSsh, name: &str, port: u16, args: &[&str]) -> Option<std::process::Output> {
    let bin = find_tool(name)?;
    let mut c = tokio::process::Command::new(bin);
    c.args(["-F", "/dev/null", "-P", &port.to_string()]);
    let known = format!("UserKnownHostsFile={}", ssh.known_hosts().display());
    for o in [
        known.as_str(),
        "GlobalKnownHostsFile=/dev/null",
        "StrictHostKeyChecking=accept-new",
        "HostKeyAlias=rsh-farm-ssh-twin",
        "IdentityAgent=none",
        "IdentitiesOnly=yes",
        "PubkeyAuthentication=no",
        "PreferredAuthentications=password",
        "NumberOfPasswordPrompts=1",
        "UpdateHostKeys=no",
        "ControlMaster=no",
        "ControlPath=none",
        // `sftp -b` turns batch mode on, after this.
        "BatchMode=no",
    ] {
        c.arg("-o").arg(o);
    }
    c.args(args)
        .env("SSH_ASKPASS", ssh.dir.path().join("askpass.sh"))
        .env("SSH_ASKPASS_REQUIRE", "force")
        .env("DISPLAY", ":0")
        .env("HOME", ssh.dir.path())
        .env("RSH_TEST_PASSWORD", PASSWORD)
        .current_dir(ssh.dir.path())
        .stdin(std::process::Stdio::null())
        .kill_on_drop(true);
    let out = tokio::time::timeout(WAIT, c.output())
        .await
        .unwrap_or_else(|_| panic!("{name} did not end"))
        .unwrap();
    Some(out)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn openssh_sftp_and_scp_work_on_the_twins_files() {
    let Some(ssh) = OpenSsh::find() else {
        eprintln!("skipped: no OpenSSH client on PATH");
        return;
    };
    if find_tool("sftp").is_none() || find_tool("scp").is_none() {
        eprintln!("skipped: no sftp or scp on PATH");
        return;
    }
    let twin = engine_twin().await;
    let (mut farm, _dir) = twin_farm(twin.addr, Setup::default()).await;
    let port = farm.addr(DECOY_IP, SSH_PORT).port();
    let local = ssh.dir.path();
    let payload: Vec<u8> = (0..300_000usize).map(|i| (i % 253) as u8).collect();
    std::fs::write(local.join("payload.bin"), &payload).unwrap();
    let batch = "mkdir /tmp/x\n\
                 put payload.bin /tmp/x/p.bin\n\
                 chmod 700 /tmp/x/p.bin\n\
                 rename /tmp/x/p.bin /tmp/x/run\n\
                 ls -l /tmp/x\n\
                 get /tmp/x/run back.bin\n\
                 get /etc/hostname name.txt\n\
                 -get /etc/absent nothing\n\
                 rm /etc/hostname\n";
    std::fs::write(local.join("batch"), batch).unwrap();
    let out = tool(&ssh, "sftp", port, &["-b", "batch", "admin@127.0.0.1"])
        .await
        .unwrap();
    let (stdout, stderr) = (
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    assert!(out.status.success(), "{stdout}\n{stderr}");
    assert!(
        stderr.contains("not found") || stderr.contains("No such file"),
        "{stderr}"
    );
    assert!(
        stdout.contains("-rwx------") && stdout.contains("admin"),
        "{stdout}"
    );
    assert_eq!(std::fs::read(local.join("back.bin")).unwrap(), payload);
    assert_eq!(
        std::fs::read(local.join("name.txt")).unwrap(),
        b"twin-host\n"
    );
    let run = twin.files.get("/tmp/x/run").expect("renamed in the twin");
    assert_eq!(run.data, payload);
    assert_eq!(run.mode & 0o7777, 0o700);
    assert!(twin.files.get("/etc/hostname").is_none());

    // scp in both its protocols, with times and mode preserved.
    std::fs::write(local.join("old.sh"), b"#!/bin/sh\n").unwrap();
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(local.join("old.sh"), std::fs::Permissions::from_mode(0o777))
            .unwrap();
    }
    for (flag, name) in [("-O", "/tmp/legacy.sh"), ("-s", "/tmp/sftp.sh")] {
        let target = format!("admin@127.0.0.1:{name}");
        let out = tool(&ssh, "scp", port, &[flag, "-p", "old.sh", &target])
            .await
            .unwrap();
        assert!(out.status.success(), "{flag}: {out:?}");
        let source = std::fs::metadata(local.join("old.sh")).unwrap();
        let mtime = source
            .modified()
            .unwrap()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        // The mode and the times go to the twin after the answer to the client, which may be
        // gone by then.
        let start = std::time::Instant::now();
        let written = loop {
            let written = twin.files.get(name).expect("uploaded to the twin");
            if u64::from(written.mtime) == mtime || start.elapsed() > WAIT {
                break written;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        };
        assert_eq!(written.data, b"#!/bin/sh\n");
        assert_eq!(u64::from(written.mtime), mtime, "{flag}");
        assert_eq!(written.mode & 0o7777, 0o777, "{flag}: kept past the umask");
    }
    let out = tool(
        &ssh,
        "scp",
        port,
        &["-O", "admin@127.0.0.1:/tmp/x/run", "again.bin"],
    )
    .await
    .unwrap();
    assert!(out.status.success(), "{out:?}");
    assert_eq!(std::fs::read(local.join("again.bin")).unwrap(), payload);

    // What the twin's file system refuses is the client's answer.
    std::fs::write(local.join("huge.bin"), vec![0u8; 9 << 20]).unwrap();
    let out = tool(
        &ssh,
        "scp",
        port,
        &["-s", "huge.bin", "admin@127.0.0.1:/tmp/huge"],
    )
    .await
    .unwrap();
    assert!(!out.status.success(), "{out:?}");

    let events = farm.wait_summaries(5).await;
    assert_events_valid(&events);
    assert_password_only_in_credentials(&events);
    let digest = hex::encode(<sha2::Sha256 as sha2::Digest>::digest(&payload));
    let files = of_dataset(&events, "rshoney.file");
    assert!(
        files
            .iter()
            .any(|f| str_at(f, "/file/path") == "/tmp/x/p.bin"
                && str_at(f, "/file/hash/sha256") == digest),
        "{files:?}"
    );
    assert_eq!(farm.object(&digest).as_deref(), Some(payload.as_slice()));
    assert_eq!(
        twin.connections.load(Ordering::SeqCst),
        5,
        "one twin a connection"
    );
    farm.stop().await;
}

// ---------------------------------------------------------------------------------------------
// A real OpenSSH server as the twin
// ---------------------------------------------------------------------------------------------

/// The lab's OpenSSH reference (`lab/refs/openssh-10.0p1`), used only where it is built.
const OPENSSH_IMAGE: &str = "rshlab/openssh:10.0p1-7-deb13u4";

/// That server in a container, removed when dropped.
struct RealTwin {
    name: String,
    addr: SocketAddr,
}

impl Drop for RealTwin {
    fn drop(&mut self) {
        let _ = std::process::Command::new("docker")
            .args(["rm", "-f", &self.name])
            .output();
    }
}

async fn docker(args: &[&str]) -> Option<String> {
    let out = tokio::process::Command::new("docker")
        .args(args)
        .stdin(std::process::Stdio::null())
        .kill_on_drop(true)
        .output();
    let out = tokio::time::timeout(WAIT, out).await.ok()?.ok()?;
    let text = [out.stdout, out.stderr].concat();
    out.status
        .success()
        .then(|| String::from_utf8_lossy(&text).into_owned())
}

/// Starts the server with the account the honey table accepts; `None` (test skipped)
/// without Docker or the image.
async fn real_twin() -> Option<RealTwin> {
    if find_tool("docker").is_none() || docker(&["image", "inspect", OPENSSH_IMAGE]).await.is_none()
    {
        eprintln!("skipped: no local OpenSSH image {OPENSSH_IMAGE}");
        return None;
    }
    let name = format!("rsh-farm-ssh-twin-{}", std::process::id());
    let mut twin = RealTwin {
        name: name.clone(),
        addr: "127.0.0.1:0".parse().unwrap(),
    };
    let start = format!(
        "ssh-keygen -A && useradd -m -s /bin/bash {USER} && echo {USER}:{PASSWORD} | chpasswd \
         && mkdir -p /run/sshd && exec /usr/sbin/sshd -D -e -o PerSourcePenalties=no \
         -o LogLevel=DEBUG1"
    );
    docker(&[
        "run",
        "-d",
        "--name",
        &name,
        "--hostname",
        "twin-host",
        "--memory",
        "256m",
        "-p",
        "127.0.0.1::22",
        "--entrypoint",
        "sh",
        OPENSSH_IMAGE,
        "-c",
        &start,
    ])
    .await
    .expect("docker run");
    let published = docker(&["port", &name, "22"]).await.expect("docker port");
    twin.addr = published.lines().next().unwrap().trim().parse().unwrap();
    for _ in 0..150 {
        let banner = async {
            let mut stream = tokio::net::TcpStream::connect(twin.addr).await.ok()?;
            let mut head = [0u8; 4];
            stream.read_exact(&mut head).await.ok()?;
            (&head == b"SSH-").then_some(())
        };
        if tokio::time::timeout(Duration::from_secs(1), banner)
            .await
            .ok()
            .flatten()
            .is_some()
        {
            return Some(twin);
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("the server in the container does not answer");
}

/// Reads what the client writes until `needle` shows after what was waited for before.
async fn expect(
    out: &mut tokio::process::ChildStdout,
    seen: &mut Vec<u8>,
    at: &mut usize,
    needle: &str,
) {
    let found = tokio::time::timeout(WAIT, async {
        let mut buf = [0u8; 4096];
        loop {
            let rest = seen.get(*at..).unwrap_or_default();
            if let Some(i) = rest
                .windows(needle.len())
                .position(|w| w == needle.as_bytes())
            {
                *at += i + needle.len();
                return true;
            }
            match out.read(&mut buf).await {
                Ok(0) | Err(_) => return false,
                Ok(n) => seen.extend_from_slice(&buf[..n]),
            }
        }
    })
    .await;
    assert!(
        found.unwrap_or(false),
        "no {needle:?} in {:?}",
        String::from_utf8_lossy(seen)
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_real_openssh_server_serves_as_the_twin() {
    let Some(ssh) = OpenSsh::find() else {
        eprintln!("skipped: no OpenSSH client on PATH");
        return;
    };
    if find_tool("sftp").is_none() || find_tool("scp").is_none() {
        eprintln!("skipped: no sftp or scp on PATH");
        return;
    }
    let Some(twin) = real_twin().await else {
        return;
    };
    let (mut farm, _dir) = twin_farm(twin.addr, Setup::default()).await;
    let port = farm.addr(DECOY_IP, SSH_PORT).port();

    // A command: its input, both outputs and the exit status; then a signal.
    let remote = "read x; echo got:$x; echo oops >&2; exit 7";
    let mut c = ssh.command(port, USER, PASSWORD, false, &[]);
    c.arg(remote).stdin(std::process::Stdio::piped());
    let mut child = c.spawn().unwrap();
    let mut input = child.stdin.take().unwrap();
    input.write_all(b"payload\n").await.unwrap();
    drop(input);
    let out = tokio::time::timeout(WAIT, child.wait_with_output())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(out.status.code(), Some(7), "{out:?}");
    assert_eq!(out.stdout, b"got:payload\n");
    assert_eq!(out.stderr, b"oops\n", "{out:?}");
    let killed = ssh.exec(port, USER, PASSWORD, false, "kill -TERM $$").await;
    assert_eq!(killed.status, Some(255), "{killed:?}");

    // An interactive shell: what the twin says at login, completion, a silent password.
    let mut c = ssh.command(port, USER, PASSWORD, false, &["-tt"]);
    c.stdin(std::process::Stdio::piped()).env("TERM", "xterm");
    let mut child = c.spawn().unwrap();
    let mut input = child.stdin.take().unwrap();
    let mut output = child.stdout.take().unwrap();
    let (mut seen, mut at) = (Vec::new(), 0);
    expect(&mut output, &mut seen, &mut at, "$ ").await;
    let greeting = String::from_utf8_lossy(&seen).into_owned();
    assert!(
        greeting.contains("Linux twin-host") && greeting.contains("Debian GNU/Linux"),
        "{greeting:?}"
    );
    for (typed, answers) in [
        ("cat /etc/hostn\t\r", &["twin-host\r\n", "$ "][..]),
        ("read -s -p 'Secret: ' s; echo ok\r", &["Secret: "][..]),
        ("hunter2\r", &["ok\r\n", "$ "][..]),
        ("echo done-$((40+2))\r", &["done-42\r\n", "$ "][..]),
    ] {
        input.write_all(typed.as_bytes()).await.unwrap();
        for answer in answers {
            expect(&mut output, &mut seen, &mut at, answer).await;
        }
    }
    input.write_all(b"exit 5\r").await.unwrap();
    let status = tokio::time::timeout(WAIT, child.wait())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(status.code(), Some(5));
    assert!(!String::from_utf8_lossy(&seen).contains("hunter2"));

    // A new window size reaches the twin's terminal.
    let handle = login(&farm).await;
    let mut channel = handle.channel_open_session().await.unwrap();
    channel
        .request_pty(true, "xterm", 80, 24, 0, 0, &[])
        .await
        .unwrap();
    channel.request_shell(true).await.unwrap();
    let mut run = Run::default();
    read_until(&mut channel, &mut run, "$ ").await;
    channel.data_bytes(&b"stty size\r"[..]).await.unwrap();
    read_until(&mut channel, &mut run, "24 80").await;
    channel.window_change(100, 40, 0, 0).await.unwrap();
    channel.data_bytes(&b"stty size\r"[..]).await.unwrap();
    read_until(&mut channel, &mut run, "40 100").await;
    channel.data_bytes(&b"exit\r"[..]).await.unwrap();
    let run = finish(channel, run).await;
    assert_eq!(run.status, Some(0), "{run:?}");
    drop(handle);

    // Files, by SFTP and by both protocols of scp.
    let local = ssh.dir.path();
    let payload: Vec<u8> = (0..300_000usize).map(|i| (i % 251) as u8).collect();
    let digest = hex::encode(<sha2::Sha256 as sha2::Digest>::digest(&payload));
    std::fs::write(local.join("payload.bin"), &payload).unwrap();
    std::fs::write(
        local.join("batch"),
        "put payload.bin up.bin\nchmod 750 up.bin\nls -l\nget up.bin down.bin\n\
         get /etc/os-release os.txt\n-get /etc/shadow shadow.txt\n",
    )
    .unwrap();
    let out = tool(&ssh, "sftp", port, &["-b", "batch", "admin@127.0.0.1"])
        .await
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{stdout}\n{stderr}");
    assert!(
        stdout.contains("-rwxr-x---") && stdout.contains("admin"),
        "{stdout}"
    );
    assert!(stderr.contains("Permission denied"), "{stderr}");
    assert_eq!(std::fs::read(local.join("down.bin")).unwrap(), payload);
    assert!(
        std::fs::read_to_string(local.join("os.txt"))
            .unwrap()
            .contains("Debian GNU/Linux 13")
    );
    for (flag, name) in [("-O", "legacy.bin"), ("-s", "sftp.bin")] {
        let target = format!("admin@127.0.0.1:{name}");
        let out = tool(&ssh, "scp", port, &[flag, "-p", "payload.bin", &target])
            .await
            .unwrap();
        assert!(out.status.success(), "{flag}: {out:?}");
        let out = tool(&ssh, "scp", port, &[flag, &target, "again.bin"])
            .await
            .unwrap();
        assert!(out.status.success(), "{flag}: {out:?}");
        assert_eq!(std::fs::read(local.join("again.bin")).unwrap(), payload);
    }
    // In the twin itself: the content, the owner, the mode and the time.
    let mtime = std::fs::metadata(local.join("payload.bin"))
        .unwrap()
        .modified()
        .unwrap()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let inside = docker(&[
        "exec",
        &twin.name,
        "sh",
        "-c",
        "cd /home/admin && sha256sum up.bin legacy.bin sftp.bin && \
         stat -c '%n %U %a %Y' up.bin legacy.bin sftp.bin",
    ])
    .await
    .expect("docker exec");
    assert_eq!(inside.matches(&digest).count(), 3, "{inside}");
    assert!(inside.contains("up.bin admin 750 "), "{inside}");
    for name in ["legacy.bin", "sftp.bin"] {
        let line = inside
            .lines()
            .find(|l| l.starts_with(&format!("{name} admin ")))
            .unwrap_or_else(|| panic!("{inside}"));
        assert!(line.ends_with(&format!(" {mtime}")), "{line} / {mtime}");
    }
    // A name that is no text stays the same bytes, both ways.
    let made = "printf kept > \"$(printf 'odd\\377name')\"";
    let made = ssh.exec(port, USER, PASSWORD, false, made).await;
    assert_eq!(made.status, Some(0), "{made:?}");
    std::fs::write(
        local.join("raw"),
        b"get odd\xffname odd.txt\nput odd.txt back\xfe\n",
    )
    .unwrap();
    let out = tool(&ssh, "sftp", port, &["-b", "raw", "admin@127.0.0.1"])
        .await
        .unwrap();
    assert!(out.status.success(), "{out:?}");
    assert_eq!(std::fs::read(local.join("odd.txt")).unwrap(), b"kept");
    let there = "cd /home/admin && cat \"$(printf 'back\\376')\"";
    assert_eq!(
        docker(&["exec", &twin.name, "sh", "-c", there]).await,
        Some("kept".into())
    );

    // What one connection leaves, the next one finds: an actor has one machine.
    std::fs::write(local.join("stage.sh"), "#!/bin/sh\necho ran-$((6*7))\n").unwrap();
    let target = "admin@127.0.0.1:stage.sh";
    let out = tool(&ssh, "scp", port, &["stage.sh", target])
        .await
        .unwrap();
    assert!(out.status.success(), "{out:?}");
    let started = "chmod 700 stage.sh && ./stage.sh";
    let ran = ssh.exec(port, USER, PASSWORD, false, started).await;
    assert_eq!(ran.stdout, "ran-42\n", "{ran:?}");

    // To the server, the client of a Debian machine and nothing else of the farm.
    let log = docker(&["logs", &twin.name]).await.expect("docker logs");
    assert!(
        log.contains("remote software version OpenSSH_10.0p2 Debian-7+deb13u4"),
        "{log}"
    );
    assert!(log.contains("Accepted password for admin"), "{log}");

    let events = farm.wait_summaries(13).await;
    assert_events_valid(&events);
    assert_eq!(twin_ids(&events).len(), 1, "one actor, one twin");
    assert_password_only_in_credentials(&events);
    assert!(twin_events(&events, "unavailable").is_empty(), "{events:?}");
    assert_eq!(twin_events(&events, "attached").len(), 13);
    assert_eq!(
        command(&events, remote).pointer("/process/exit_code"),
        Some(&7.into())
    );
    assert_eq!(
        str_at(
            command(&events, "kill -TERM $$"),
            "/rshoney/command/exit_signal"
        ),
        "TERM"
    );
    // Bash completed the name; the line is as it had it.
    for line in [
        "cat /etc/hostname",
        "read -s -p 'Secret: ' s; echo ok",
        "echo done-$((40+2))",
        "exit 5",
        "stty size",
    ] {
        assert_eq!(
            str_at(command(&events, line), "/rshoney/command/read"),
            "screen",
            "{line}"
        );
    }
    assert_eq!(
        str_at(secret(&events, "hunter2"), "/rshoney/credential/context"),
        "Secret:"
    );
    let files = of_dataset(&events, "rshoney.file");
    for path in [
        "/home/admin/up.bin",
        "/home/admin/legacy.bin",
        "/home/admin/sftp.bin",
    ] {
        assert!(
            files.iter().any(
                |f| str_at(f, "/file/path") == path && str_at(f, "/file/hash/sha256") == digest
            ),
            "{path}: {files:?}"
        );
    }
    assert_eq!(farm.object(&digest).as_deref(), Some(payload.as_slice()));
    farm.stop().await;
}
