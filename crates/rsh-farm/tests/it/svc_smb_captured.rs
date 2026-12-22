//! The Samba 4.22.11 capture served by the farm.
//!
//! The catalogue loads the captured engine and NTLM personas of `rsh-proto-smb`
//! (`tests/fixtures/captured-samba-4.22.11`), read in place. No answer of the reference was
//! kept with them (see their `PROVENANCE.md`), so the farm is compared with the engine itself
//! serving the same documents over TCP: what the farm puts around the engine must not change
//! what a client sees.
//!
//! - The corpus probes (negotiate, first session setup, SMB1, NetBIOS, transport errors): the
//!   same frames and the same way of ending, once the values random or taken from the clock
//!   are zeroed.
//! - A logged-in client: every share of the reference connects, lists the same names in the
//!   same order with the same attributes, sizes and times, and reads the same bytes. The trees
//!   are the farm's manifests on one side and `content.yaml`'s on the other.
#![cfg(feature = "svc-windows")]

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use rsh_base::{
    AuthDecision, AuthPolicy, BoxFuture, CapturedCredential, ConnInfo, Env, SystemEnv, Transport,
};
use rsh_core::fleet::Surface;
use rsh_farm::NodeConfig;
use rsh_proto_ntlm::{NtlmFactory, NtlmPersona};
use rsh_proto_smb::{BasicHandler, FileTimes, MemFs, SmbHandler, SmbPersona};
use serde::Deserialize;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;
use tokio::task::JoinSet;

use crate::common::*;
use crate::svc_windows_support::*;

/// Probes running at once on each side (the node allows 64 sessions from one source).
const PARALLEL: usize = 24;
const NETBIOS: u16 = 139;

fn captured(name: &str) -> PathBuf {
    crate_dir()
        .join("../rsh-proto-smb/tests/fixtures/captured-samba-4.22.11")
        .join(name)
}

fn read(name: &str) -> String {
    std::fs::read_to_string(captured(name)).unwrap_or_else(|e| panic!("{name}: {e}"))
}

fn configure(c: &mut NodeConfig) {
    let fx = fixtures();
    let cat = &mut c.catalog;
    for p in cat.personas.values_mut() {
        *p = fx.join("illustrative-persona-fs-captured.yaml");
    }
    let mut put = |kind: &str, name: &str, path: PathBuf| {
        cat.descriptors
            .entry(kind.into())
            .or_default()
            .insert(name.into(), path);
    };
    put(
        "smb",
        "illustrative-gateway",
        fx.join("illustrative-smb-captured-service.yaml"),
    );
    put(
        "smb-persona",
        "captured-samba-4.22.11",
        captured("persona.yaml"),
    );
    for tree in ["public", "finance", "empty"] {
        let name = format!("illustrative-share-nwt-{tree}");
        put("vfs-manifest", &name, fx.join(format!("{name}.yaml")));
    }
    cat.ntlm_personas
        .insert("captured-samba-4.22.11".into(), captured("ntlm.yaml"));
}

async fn farm() -> Farm {
    Farm::start(FarmOpts {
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
                vec![surface(SMB, "smb"), surface(NETBIOS, "netbios-ssn")],
            )]
        })),
        ..FarmOpts::default()
    })
    .await
}

// ---------------------------------------------------------------------------------------------
// The engine alone
// ---------------------------------------------------------------------------------------------

#[derive(Clone, Deserialize)]
struct Account {
    username: String,
    password: String,
}

#[derive(Deserialize)]
struct Entry {
    path: String,
    #[serde(default)]
    content: Option<String>,
    #[serde(default)]
    dir: bool,
    #[serde(default)]
    attributes: Option<u32>,
}

#[derive(Deserialize)]
struct ShareContent {
    name: String,
    #[serde(default)]
    writable: bool,
    entries: Vec<Entry>,
}

/// `content.yaml` of the captured fixtures.
#[derive(Deserialize)]
struct Content {
    accounts: Vec<Account>,
    time: u64,
    shares: Vec<ShareContent>,
}

fn content() -> Content {
    serde_yaml_ng::from_str(&read("content.yaml")).unwrap_or_else(|e| panic!("content.yaml: {e}"))
}

struct Accounts(Vec<Account>);

impl Accounts {
    fn find(&self, user: &str) -> Option<&Account> {
        self.0
            .iter()
            .find(|a| a.username.eq_ignore_ascii_case(user))
    }
}

impl AuthPolicy for Accounts {
    fn check<'a>(
        &'a self,
        _conn: &'a ConnInfo,
        _service: &'a str,
        credential: &'a CapturedCredential,
    ) -> BoxFuture<'a, AuthDecision> {
        let found = credential
            .username
            .as_deref()
            .and_then(|u| self.find(u))
            .map(|a| a.username.clone());
        Box::pin(async move {
            match found {
                Some(principal) => AuthDecision::Accept { principal },
                None => AuthDecision::Reject,
            }
        })
    }

    fn known_password(&self, _: &str, username: &str, _: Option<&str>) -> Option<String> {
        self.find(username).map(|a| a.password.clone())
    }
}

fn engine_handler(env: Arc<dyn Env>) -> Arc<BasicHandler> {
    let content = content();
    let ntlm: NtlmPersona =
        serde_yaml_ng::from_str(&read("ntlm.yaml")).unwrap_or_else(|e| panic!("ntlm.yaml: {e}"));
    let factory = NtlmFactory::new(
        Arc::new(ntlm),
        Arc::new(Accounts(content.accounts.clone())),
        env,
    )
    .unwrap_or_else(|e| panic!("ntlm: {e}"));
    let mut handler = BasicHandler::new(Arc::new(factory))
        .with_accounts(content.accounts.iter().map(|a| a.username.clone()));
    let times = FileTimes::all(content.time);
    for share in &content.shares {
        let mut fs = MemFs::new(times, 1).with_insertion_order();
        if share.writable {
            fs = fs.with_writes(1 << 20);
        }
        for e in &share.entries {
            let added = if e.dir {
                fs.add_dir(&e.path, times)
            } else {
                let attributes = e.attributes;
                fs.add_file_with(&e.path, e.content.clone().unwrap_or_default(), times, |m| {
                    if let Some(a) = attributes {
                        m.attributes = a;
                    }
                })
            };
            added.unwrap_or_else(|err| panic!("{}/{}: {err:?}", share.name, e.path));
        }
        handler = handler.with_share(&share.name, Arc::new(fs));
    }
    Arc::new(handler)
}

/// The engine on a loopback port of its own, telling it that the client reached `port`.
async fn engine(port: u16) -> SocketAddr {
    let persona: SmbPersona = serde_yaml_ng::from_str(&read("persona.yaml"))
        .unwrap_or_else(|e| panic!("persona.yaml: {e}"));
    let persona = Arc::new(persona);
    let env: Arc<dyn Env> = Arc::new(SystemEnv::new());
    let handler = engine_handler(env.clone());
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap_or_else(|e| panic!("bind: {e}"));
    let addr = listener.local_addr().unwrap_or_else(|e| panic!("{e}"));
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let mut conn = ConnInfo::for_test();
            conn.local.set_port(port);
            let (persona, handler, env) = (persona.clone(), handler.clone(), env.clone());
            tokio::spawn(async move {
                let handler = handler as Arc<dyn SmbHandler>;
                let _ = rsh_proto_smb::serve_connection(stream, conn, persona, handler, env).await;
            });
        }
    });
    addr
}

// ---------------------------------------------------------------------------------------------
// Corpus probes
// ---------------------------------------------------------------------------------------------

#[derive(Deserialize)]
struct ProbeFile {
    defaults: Defaults,
    probes: Vec<Probe>,
}

#[derive(Deserialize)]
struct Defaults {
    service: String,
}

#[derive(Deserialize)]
struct Probe {
    id: String,
    #[serde(default)]
    service: Option<String>,
    steps: Vec<Step>,
}

#[derive(Deserialize)]
struct Step {
    #[serde(default)]
    send_hex: Option<String>,
    #[serde(default)]
    send: Option<String>,
    #[serde(default)]
    recv: Option<Recv>,
}

#[derive(Deserialize)]
struct Recv {
    #[serde(default)]
    idle_ms: Option<u64>,
    timeout_ms: u64,
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap_or_else(|e| panic!("{e}")))
        .collect()
}

/// What a probe saw: the bytes after each read step, and whether the server ended the stream.
async fn run_probe(addr: SocketAddr, probe: &Probe) -> (Vec<Vec<u8>>, bool) {
    let mut io = TcpStream::connect(addr)
        .await
        .unwrap_or_else(|e| panic!("{}: {e}", probe.id));
    let mut reads = Vec::new();
    let mut ended = false;
    for step in &probe.steps {
        if let Some(bytes) = step
            .send_hex
            .as_deref()
            .map(unhex)
            .or_else(|| step.send.clone().map(String::into_bytes))
        {
            let _ = io.write_all(&bytes).await;
        }
        let Some(recv) = &step.recv else { continue };
        let mut got = Vec::new();
        let deadline = tokio::time::Instant::now() + Duration::from_millis(recv.timeout_ms);
        let idle = Duration::from_millis(recv.idle_ms.unwrap_or(recv.timeout_ms));
        let mut buf = vec![0u8; 65_536];
        while !ended {
            let wait = idle.min(deadline.saturating_duration_since(tokio::time::Instant::now()));
            match tokio::time::timeout(wait, io.read(&mut buf)).await {
                Ok(Ok(0)) | Ok(Err(_)) => ended = true,
                Ok(Ok(n)) => got.extend_from_slice(&buf[..n]),
                Err(_) => break,
            }
        }
        reads.push(got);
    }
    (reads, ended)
}

fn zero(b: &mut [u8], at: usize, len: usize) {
    if let Some(s) = b.get_mut(at..at + len) {
        s.fill(0);
    }
}

fn u16_at(b: &[u8], at: usize) -> usize {
    b.get(at..at + 2)
        .map_or(0, |s| usize::from(u16::from_le_bytes([s[0], s[1]])))
}

fn u32_at(b: &[u8], at: usize) -> usize {
    b.get(at..at + 4)
        .map_or(0, |s| u32::from_le_bytes([s[0], s[1], s[2], s[3]]) as usize)
}

/// Zeroes the server challenge and the timestamp of an NTLM CHALLENGE in `m`.
fn mask_ntlm(m: &mut [u8]) {
    let Some(at) = m.windows(12).position(|w| w == b"NTLMSSP\0\x02\0\0\0") else {
        return;
    };
    zero(m, at + 24, 8);
    let end = at + u32_at(m, at + 44) + u16_at(m, at + 40);
    let mut pair = at + u32_at(m, at + 44);
    while pair + 4 <= end.min(m.len()) {
        let (id, len) = (u16_at(m, pair), u16_at(m, pair + 2));
        if id == 7 {
            zero(m, pair + 4, len);
        }
        if id == 0 {
            break;
        }
        pair += 4 + len;
    }
}

/// Zeroes what differs from one connection to the next in one SMB2 or SMB1 message.
fn mask_message(m: &mut [u8]) {
    if m.starts_with(b"\xfeSMB") {
        zero(m, 40, 8); // SessionId
        if u16_at(m, 12) == 0 && u32_at(m, 8) == 0 && u16_at(m, 64) == 65 {
            zero(m, 104, 8); // SystemTime
            let mut context = u32_at(m, 124);
            for _ in 0..u16_at(m, 70) {
                let len = u16_at(m, context + 2);
                if u16_at(m, context) == 1 {
                    let algorithms = u16_at(m, context + 8);
                    zero(m, context + 12 + 2 * algorithms, u16_at(m, context + 10));
                }
                context += (8 + len).next_multiple_of(8);
            }
        }
    } else if m.starts_with(b"\xffSMB") {
        zero(m, 28, 2); // UID
        if m.get(4) == Some(&0x72) && m.get(32) == Some(&17) {
            zero(m, 56, 8); // SystemTime
            if m.get(66) == Some(&8) {
                zero(m, 69, 8); // Challenge
            }
        }
    }
    mask_ntlm(m);
}

/// The NetBIOS session messages of a stream, masked.
fn frames(stream: &[u8]) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    let mut rest = stream;
    while rest.len() >= 4 {
        let len = usize::from(rest[1]) << 16 | usize::from(rest[2]) << 8 | usize::from(rest[3]);
        let take = (4 + len).min(rest.len());
        let (frame, after) = rest.split_at(take);
        let mut frame = frame.to_vec();
        mask_message(&mut frame[4..]);
        out.push(frame);
        rest = after;
    }
    if !rest.is_empty() {
        out.push(rest.to_vec());
    }
    out
}

fn probes() -> Vec<(Probe, u16)> {
    let dir = captured("corpus/smb");
    let mut names: Vec<PathBuf> = std::fs::read_dir(&dir)
        .unwrap_or_else(|e| panic!("{}: {e}", dir.display()))
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.extension().is_some_and(|x| x == "yaml"))
        .collect();
    names.sort();
    let mut out = Vec::new();
    for path in names {
        let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{e}"));
        let file: ProbeFile =
            serde_yaml_ng::from_str(&text).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
        for probe in file.probes {
            let service = probe.service.as_deref().unwrap_or(&file.defaults.service);
            let port = if service == "netbios-ssn" {
                NETBIOS
            } else {
                SMB
            };
            out.push((probe, port));
        }
    }
    out
}

async fn replay_corpus(farm: &Farm, failures: &mut Vec<String>) {
    let sides = [
        (farm.addr(DECOY_IP, SMB), engine(SMB).await),
        (farm.addr(DECOY_IP, NETBIOS), engine(NETBIOS).await),
    ];
    let permits = Arc::new(Semaphore::new(PARALLEL));
    let mut runs = JoinSet::new();
    let probes = probes();
    assert!(probes.len() >= 115, "only {} probes", probes.len());
    let answered = Arc::new(AtomicUsize::new(0));
    for (probe, port) in probes {
        let (farm, engine) = sides[usize::from(port == NETBIOS)];
        let (permits, answered) = (permits.clone(), answered.clone());
        runs.spawn(async move {
            let _permit = permits.acquire_owned().await;
            let (got, want) = tokio::join!(run_probe(farm, &probe), run_probe(engine, &probe));
            if want.0.iter().any(|r| !r.is_empty()) {
                answered.fetch_add(1, Ordering::Relaxed);
            }
            let masked = |reads: &[Vec<u8>]| reads.iter().map(|r| frames(r)).collect::<Vec<_>>();
            let (a, b) = (masked(&got.0), masked(&want.0));
            (a != b || got.1 != want.1).then(|| {
                let size = |r: &[Vec<Vec<u8>>]| {
                    r.iter()
                        .map(|f| f.iter().map(Vec::len).collect::<Vec<_>>())
                        .collect::<Vec<_>>()
                };
                format!(
                    "{}: farm {:?} ended={}, engine {:?} ended={}",
                    probe.id,
                    size(&a),
                    got.1,
                    size(&b),
                    want.1
                )
            })
        });
    }
    while let Some(done) = runs.join_next().await {
        failures.extend(done.unwrap_or_else(|e| panic!("{e}")));
    }
    let answered = answered.load(Ordering::Relaxed);
    assert!(
        answered >= 90,
        "only {answered} probes were answered at all"
    );
}

// ---------------------------------------------------------------------------------------------
// A logged-in client
// ---------------------------------------------------------------------------------------------

/// One `FileIdBothDirectoryInformation` entry, without the allocation size and file id, which
/// follow from how the content is stored.
#[derive(Debug, PartialEq, Eq)]
struct Listed {
    name: String,
    times: [u64; 4],
    size: u64,
    attributes: u32,
}

fn listed(mut buffer: &[u8]) -> Vec<Listed> {
    let mut out = Vec::new();
    while buffer.len() >= 104 {
        let next = le32(buffer, 0) as usize;
        let name_len = le32(buffer, 60) as usize;
        out.push(Listed {
            name: from_utf16(&buffer[104..104 + name_len]),
            times: [8, 16, 24, 32].map(|at| le64(buffer, at)),
            size: le64(buffer, 40),
            attributes: le32(buffer, 56),
        });
        if next == 0 {
            break;
        }
        buffer = &buffer[next..];
    }
    out
}

/// Opens `path` on the connected share and lists it.
async fn list(client: &mut SmbClient, path: &str) -> Vec<Listed> {
    let open = client
        .create(path, LIST_ACCESS, FILE_OPEN, DIRECTORY_FILE)
        .await;
    assert_eq!(open.status(), status::SUCCESS, "open {path:?}");
    let fid = open.file_id();
    let answer = client
        .call(
            cmd::QUERY_DIRECTORY,
            &SmbClient::query_directory_body(fid, "*", 65_536),
        )
        .await;
    assert_eq!(answer.status(), status::SUCCESS, "list {path:?}");
    client.close(fid).await;
    listed(&answer.output())
}

async fn contents(client: &mut SmbClient, path: &str) -> Vec<u8> {
    let open = client
        .create(path, READ_ACCESS, FILE_OPEN, NON_DIRECTORY_FILE)
        .await;
    assert_eq!(open.status(), status::SUCCESS, "open {path:?}");
    let fid = open.file_id();
    let data = client.read(fid, 0, 4096).await.read_data();
    client.close(fid).await;
    data
}

/// Everything `user` sees: per share the tree-connect status, then each directory and file of
/// the reference's trees.
async fn browse(addr: SocketAddr, user: &str, password: &str) -> Vec<String> {
    let content = content();
    let mut client = SmbClient::tcp(addr).await;
    client.negotiate_21().await;
    let login = client.login(user, "NORTHWIND", password).await;
    assert_eq!(login.status(), status::SUCCESS, "{user}");
    let mut out = Vec::new();
    for share in &content.shares {
        let status = client.tree_connect(&share.name).await.status();
        out.push(format!("{}: tree connect {status:#010x}", share.name));
        if status != status::SUCCESS {
            continue;
        }
        out.push(format!("{}: {:?}", share.name, list(&mut client, "").await));
        for e in &share.entries {
            let path = e.path.replace('/', "\\");
            let seen = if e.dir {
                format!("{:?}", list(&mut client, &path).await)
            } else {
                String::from_utf8_lossy(&contents(&mut client, &path).await).into_owned()
            };
            out.push(format!("{}\\{path}: {seen}", share.name));
        }
    }
    out
}

async fn compare_shares(farm: &Farm, failures: &mut Vec<String>) {
    for account in content().accounts {
        let farm = browse(
            farm.addr(DECOY_IP, SMB),
            &account.username,
            &account.password,
        )
        .await;
        let engine = browse(engine(SMB).await, &account.username, &account.password).await;
        let connected = engine
            .iter()
            .filter(|l| l.ends_with("tree connect 0x00000000"));
        // Public, the printer drivers and the user's own home at least.
        assert!(connected.count() >= 3, "{}: {engine:#?}", account.username);
        if farm != engine {
            let at = farm.iter().zip(&engine).take_while(|(a, b)| a == b).count();
            failures.push(format!(
                "{}: farm {:?}, engine {:?}",
                account.username,
                farm.get(at),
                engine.get(at)
            ));
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn the_farm_serves_the_samba_capture_as_the_engine_does() {
    let mut farm = farm().await;
    let mut failures = Vec::new();
    replay_corpus(&farm, &mut failures).await;
    compare_shares(&farm, &mut failures).await;
    failures.sort();
    assert!(
        failures.is_empty(),
        "{} differences between the farm and the engine:\n{}",
        failures.len(),
        failures.join("\n")
    );
    assert_events_valid(&farm.event_values());
    farm.stop().await;
}
