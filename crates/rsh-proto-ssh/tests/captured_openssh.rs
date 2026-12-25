//! Regression against the Golden Lab reference `openssh-10.0p1` (OpenSSH 10.0p1, Debian 13
//! openssh-server 1:10.0p1-7+deb13u4): what the reference sent, captured on 2026-12-16 and
//! checked in under `tests/fixtures/captured-openssh-10.0p1/`, is replayed against the engine
//! serving the persona captured from it, and compared byte for byte.
//!
//! - `probe-views.json`: the `rsh_proto_ssh::probe` scenarios (authentication, sessions,
//!   channels, transport after the key exchange), as comparable server views.
//! - `gap-views.json`: the scenarios for the gaps closed on 2026-12-23 and 2026-12-24, whose
//!   server had files, a socket directory and an authorised key set up for them.
//! - `gssapi-views.json`: the `gssapi-*` scenarios against the reference with
//!   `GSSAPIAuthentication yes`, with and without a keytab.
//! - `corpus-replay.json`: the `lab/corpus/ssh` probes of `rsh-lab` (identification and
//!   pre-authentication key exchange), raw bytes with the KEXINIT cookie zeroed.
//!
//! No Docker, no network, no lab binary: in-memory streams and paused time. The reference's
//! host keys are not in the repository; the test generates keys of the same types and sizes
//! (RSA 3072, ECDSA P-256, Ed25519), and the comparison keeps only type and size of keys and
//! the algorithm of signatures.
//!
//! The optional live test `live_reference_matches_fixtures` re-runs the probe scenarios against
//! a running reference when `RSH_PROTO_SSH_LIVE_TARGET=host:port` is set (for example the lab's
//! `127.0.0.1:18120` after `lab/up.sh openssh-10.0p1`); it skips otherwise.

#[path = "common/memfs.rs"]
mod memfs;
#[path = "common/reference_fs.rs"]
mod reference_fs;

use std::collections::BTreeMap;
use std::io;
use std::pin::Pin;
use std::sync::{Arc, OnceLock};
use std::task::{Context, Poll};
use std::time::Duration;

use memfs::{MemFs, Node};
use rsh_base::{
    AuthDecision, AuthPolicy, BoxFuture, BoxedIo, CapturedCredential, CapturedSecret, ConnInfo,
    Env, TestEnv,
};
use rsh_proto_ssh::persona::CloseStep;
use rsh_proto_ssh::probe::{
    AccountPolicy, ScenarioParams, ScriptedBackend, probe_rsa_public_blob, probe_user_key,
    run_scenario, scenarios,
};
use rsh_proto_ssh::{HostKey, HostKeySet, SshHandler, SshPersona, SshServices, serve_connection};
use serde::Deserialize;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream, ReadBuf};

const PERSONA: &str = include_str!("fixtures/captured-openssh-10.0p1/persona.yaml");
const PROBE_VIEWS: &str = include_str!("fixtures/captured-openssh-10.0p1/probe-views.json");
/// The scenarios for the gaps closed since, which need a server set up for them (`rsh-farm`
/// replays `probe-views.json` against its own shell and files).
const GAP_VIEWS: &str = include_str!("fixtures/captured-openssh-10.0p1/gap-views.json");
const GSSAPI_VIEWS: &str = include_str!("fixtures/captured-openssh-10.0p1/gssapi-views.json");
const GSSAPI_NOKEYTAB_VIEWS: &str =
    include_str!("fixtures/captured-openssh-10.0p1/gssapi-nokeytab-views.json");
const CORPUS: &str = include_str!("fixtures/captured-openssh-10.0p1/corpus-replay.json");
const CLOSE_ORDERS: &str = include_str!("fixtures/captured-openssh-10.0p1/close-orders.json");

// ---------------------------------------------------------------------------------------------
// Fixture formats
// ---------------------------------------------------------------------------------------------

#[derive(Deserialize)]
struct ProbeViews {
    schema: String,
    params: ScenarioParams,
    scenarios: BTreeMap<String, ScenarioViews>,
}

#[derive(Deserialize)]
struct ScenarioViews {
    reps: u32,
    views: Vec<CountedView>,
}

#[derive(Deserialize)]
struct CountedView {
    count: u32,
    view: Vec<String>,
}

#[derive(Deserialize)]
struct CorpusReplay {
    schema: String,
    probes: BTreeMap<String, CorpusProbe>,
}

#[derive(Deserialize)]
struct CorpusProbe {
    reps: u32,
    steps: Vec<Step>,
    outcomes: Vec<Outcome>,
}

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum Step {
    Send {
        hex: String,
    },
    Recv {
        until: String,
        idle_ms: Option<u64>,
        timeout_ms: u64,
        expect: Vec<Expected>,
    },
    Close {
        mode: String,
        linger_ms: u64,
    },
}

#[derive(Deserialize)]
struct Expected {
    end: String,
    hex: String,
}

#[derive(Deserialize, PartialEq, Debug)]
struct Outcome {
    kind: String,
    by: Option<String>,
    trailing_hex: String,
}

// ---------------------------------------------------------------------------------------------
// Engine under test
// ---------------------------------------------------------------------------------------------

fn persona() -> Arc<SshPersona> {
    static P: OnceLock<Arc<SshPersona>> = OnceLock::new();
    P.get_or_init(|| Arc::new(serde_yaml_ng::from_str(PERSONA).expect("captured persona")))
        .clone()
}

/// Host keys of the reference's types and sizes. RSA 3072 comes from `ssh-keygen` when it is
/// installed (fast), else is generated in Rust (slow in debug builds).
fn host_keys() -> HostKeySet {
    static KEYS: OnceLock<HostKeySet> = OnceLock::new();
    KEYS.get_or_init(|| {
        let env = TestEnv::new(1_797_379_200, 7);
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("rsa");
        let keygen = std::process::Command::new("ssh-keygen")
            .args([
                "-q", "-t", "rsa", "-b", "3072", "-N", "", "-C", "test", "-f",
            ])
            .arg(&path)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .is_ok_and(|s| s.success());
        let rsa = keygen
            .then(|| std::fs::read_to_string(&path).ok())
            .flatten()
            .and_then(|t| HostKey::from_openssh(&t).ok())
            .unwrap_or_else(|| HostKey::generate("ssh-rsa", &env).expect("rsa 3072"));
        HostKeySet::new()
            .with(rsa)
            .with(HostKey::generate("ecdsa-sha2-nistp256", &env).expect("p256"))
            .with(HostKey::generate("ssh-ed25519", &env).expect("ed25519"))
    })
    .clone()
}

/// The lab's accounts, and for `jsmith` the probe's public key when `keyed` (the reference
/// of those scenarios had it in `authorized_keys`, PROVENANCE.md).
struct LabPolicy {
    accounts: AccountPolicy,
    keyed: bool,
}

impl AuthPolicy for LabPolicy {
    fn check<'a>(
        &'a self,
        conn: &'a ConnInfo,
        service: &'a str,
        c: &'a CapturedCredential,
    ) -> BoxFuture<'a, AuthDecision> {
        let probe = self.keyed
            && c.username.as_deref() == Some("jsmith")
            && matches!(&c.secret, CapturedSecret::PublicKey { blob, .. }
                if *blob == probe_user_key().public_blob() || *blob == probe_rsa_public_blob());
        if probe {
            return Box::pin(async {
                AuthDecision::Accept {
                    principal: "jsmith".into(),
                }
            });
        }
        self.accounts.check(conn, service, c)
    }

    fn known_password(&self, s: &str, user: &str, d: Option<&str>) -> Option<String> {
        self.accounts.known_password(s, user, d)
    }
}

/// The reference's files, with the directories the socket scenarios name. One for all
/// connections, so that a socket file one leaves is there for the next.
fn files() -> Arc<MemFs> {
    static FS: OnceLock<Arc<MemFs>> = OnceLock::new();
    FS.get_or_init(|| {
        let fs = reference_fs::reference_fs(1_797_379_200);
        for (path, node, mode) in [
            ("/tmp", Node::Dir, 0o1777),
            ("/root", Node::Dir, 0o700),
            ("/usr", Node::Dir, 0o755),
            ("/usr/bin", Node::Dir, 0o755),
            ("/bin", Node::Link("usr/bin".to_owned()), 0o777),
        ] {
            fs.insert(path, memfs::Entry::new(node, mode));
        }
        let mut bashrc = memfs::Entry::new(Node::File(Vec::new()), 0o644);
        (bashrc.owner, bashrc.uid, bashrc.gid) = ("jsmith", 1000, 1000);
        fs.insert("/home/jsmith/.bashrc", bashrc);
        // What the `close-while-scp-download` captures had made on the reference.
        let download = Node::File(b"rsh probe file for downloads\n".to_vec());
        fs.insert("/tmp/rsh-download", memfs::Entry::new(download, 0o644));
        let large = Node::File(vec![0; 200_000]);
        fs.insert("/tmp/rsh-large", memfs::Entry::new(large, 0o644));
        fs
    })
    .clone()
}

fn handler() -> Arc<dyn SshHandler> {
    handler_for(false)
}

fn handler_for(keyed: bool) -> Arc<dyn SshHandler> {
    let accounts = [
        ("jsmith", "Northwind2026!"),
        ("mlopez", "Welcome123"),
        ("deploy", "deploy"),
    ]
    .iter()
    .map(|(u, p)| ((*u).to_owned(), (*p).to_owned()))
    .collect();
    let policy = LabPolicy {
        accounts: AccountPolicy::new(accounts),
        keyed,
    };
    Arc::new(
        SshServices::new(host_keys(), Arc::new(policy), Arc::new(ScriptedBackend))
            .with_file_system(files()),
    )
}

fn env(seed: u64) -> Arc<dyn Env> {
    Arc::new(TestEnv::new(1_797_379_200, seed))
}

/// Starts the engine on one end of an in-memory stream; returns the other end.
fn serve(seed: u64) -> (DuplexStream, tokio::task::JoinHandle<()>) {
    serve_as(seed, persona(), handler())
}

fn serve_as(
    seed: u64,
    persona: Arc<SshPersona>,
    handler: Arc<dyn SshHandler>,
) -> (DuplexStream, tokio::task::JoinHandle<()>) {
    let (client, server) = tokio::io::duplex(1 << 20);
    let task = tokio::spawn(async move {
        let _ = serve_connection(server, ConnInfo::for_test(), persona, handler, env(seed)).await;
    });
    (client, task)
}

/// The client half of the in-memory stream, with the write semantics of TCP: once the server
/// has closed, writes still succeed (a kernel buffers them and answers with a reset later) and
/// the next read returns end of file, which is what the probe saw over TCP against the
/// reference. A bare `DuplexStream` fails such a write at once with `BrokenPipe`, and the probe
/// would stop before reading the end of file.
struct TcpLike(DuplexStream);

impl AsyncRead for TcpLike {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_read(cx, buf)
    }
}

impl AsyncWrite for TcpLike {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match Pin::new(&mut self.0).poll_write(cx, buf) {
            Poll::Ready(Err(e)) if e.kind() == io::ErrorKind::BrokenPipe => {
                Poll::Ready(Ok(buf.len()))
            }
            other => other,
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match Pin::new(&mut self.0).poll_flush(cx) {
            Poll::Ready(Err(e)) if e.kind() == io::ErrorKind::BrokenPipe => Poll::Ready(Ok(())),
            other => other,
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match Pin::new(&mut self.0).poll_shutdown(cx) {
            Poll::Ready(Err(e)) if e.kind() == io::ErrorKind::BrokenPipe => Poll::Ready(Ok(())),
            other => other,
        }
    }
}

/// The server's bytes reach the client `delay` later, as over a network.
struct Latency<T> {
    inner: T,
    delay: Duration,
    held: Vec<u8>,
    due: Option<Pin<Box<tokio::time::Sleep>>>,
    eof: bool,
}

impl<T> Latency<T> {
    fn new(inner: T, delay: Duration) -> Self {
        Self {
            inner,
            delay,
            held: Vec::new(),
            due: None,
            eof: false,
        }
    }
}

impl<T: AsyncRead + Unpin> AsyncRead for Latency<T> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = &mut *self;
        if this.held.is_empty() && !this.eof {
            let mut chunk = [0u8; 16_384];
            let mut read = ReadBuf::new(&mut chunk);
            std::task::ready!(Pin::new(&mut this.inner).poll_read(cx, &mut read))?;
            this.eof = read.filled().is_empty();
            this.held.extend_from_slice(read.filled());
            this.due = Some(Box::pin(tokio::time::sleep(this.delay)));
        }
        if let Some(due) = this.due.as_mut() {
            std::task::ready!(std::future::Future::poll(due.as_mut(), cx));
            this.due = None;
        }
        let n = this.held.len().min(buf.remaining());
        buf.put_slice(&this.held[..n]);
        this.held.drain(..n);
        Poll::Ready(Ok(()))
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for Latency<T> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

fn paused_runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .start_paused(true)
        .build()
        .expect("runtime")
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).expect("hex"))
        .collect()
}

/// Zeroes the cookie of every cleartext KEXINIT after the identification line (the only
/// bytes of the pre-authentication exchange that vary between runs).
fn zero_cookies(rx: &[u8]) -> Vec<u8> {
    let mut b = rx.to_vec();
    let mut i = 0;
    if b.starts_with(b"SSH-") {
        match b.iter().position(|&c| c == b'\n') {
            Some(nl) => i = nl + 1,
            None => return b,
        }
    }
    while i + 6 <= b.len() {
        let n = u32::from_be_bytes([b[i], b[i + 1], b[i + 2], b[i + 3]]) as usize;
        if n < 2 || i + 4 + n > b.len() {
            break;
        }
        if b[i + 5] == 20 && n >= 18 {
            b[i + 6..i + 22].fill(0);
        }
        i += 4 + n;
    }
    b
}

// ---------------------------------------------------------------------------------------------
// Probe scenarios
// ---------------------------------------------------------------------------------------------

fn first_difference(a: &[String], b: &[String]) -> String {
    let i = a.iter().zip(b).take_while(|(x, y)| x == y).count();
    let short = |s: Option<&String>| {
        s.map_or_else(
            || "<nothing>".to_owned(),
            |s| s.chars().take(160).collect::<String>(),
        )
    };
    format!(
        "entry {i}: reference {} / engine {}",
        short(a.get(i)),
        short(b.get(i))
    )
}

/// `e` with the random part of a socket path (`rsh-own-<12 hex digits>`, different in every
/// run) set to zeros. The bytes are in hexadecimal.
fn without_unique(e: &str) -> String {
    let mut out = e.to_owned();
    for stem in ["own", "rel", "ref", "early", "gone", "half"] {
        let marker = hex(format!("rsh-{stem}-").as_bytes());
        if let Some(at) = out.find(&marker) {
            let start = at + marker.len();
            let end = (start + 24).min(out.len());
            out.replace_range(start..end, &"30".repeat((end - start) / 2));
        }
    }
    out
}

/// The entries of a scenario's view that are compared: a shell's output is its backend's, not
/// the server's, and a socket path has a part that is new in every run.
fn comparable(scenario: &str, view: &[String]) -> Vec<String> {
    let shell = scenario.starts_with("close-while-shell");
    view.iter()
        .filter(|e| !(shell && e.starts_with("packet 94 ")))
        .map(|e| without_unique(e))
        .collect()
}

#[test]
fn close_order_weights_are_the_captured_counts() {
    let captured: serde_json::Value = serde_json::from_str(CLOSE_ORDERS).expect("close-orders");
    let persona = persona();
    let weights = captured["weights"].as_array().expect("weights");
    assert_eq!(weights.len(), 6);
    for entry in weights {
        let when = &entry["when"];
        for (first, count) in [
            (CloseStep::Eof, &entry["eof_first"]),
            (CloseStep::ExitStatus, &entry["exit_status_first"]),
        ] {
            let order = persona
                .connection
                .session
                .close_orders
                .iter()
                .find(|o| {
                    o.pty == when["pty"].as_bool()
                        && o.output_at_end == when["output_at_end"].as_bool()
                        && o.client_eof == when["client_eof"].as_bool()
                        && o.client_eof_within_ms == when["client_eof_within_ms"].as_u64()
                        && o.sequence.first() == Some(&first)
                })
                .unwrap_or_else(|| panic!("no order for {when} starting with {first:?}"));
            assert_eq!(
                Some(u64::from(order.weight)),
                count.as_u64(),
                "{when} {first:?}"
            );
        }
    }
}

#[test]
fn probe_scenarios_match_the_reference() {
    let compared = replay(probe_views(), persona(), |_| true);
    assert!(compared >= 194, "only {compared} scenarios compared");
}

/// `GSSAPIAuthentication yes`, with and without a keytab: the captured persona with the
/// methods and mechanisms of that configuration.
#[test]
fn gssapi_scenarios_match_the_reference() {
    for (fixture, mechanisms) in [
        (GSSAPI_VIEWS, vec!["06092a864886f712010202".to_owned()]),
        (GSSAPI_NOKEYTAB_VIEWS, Vec::new()),
    ] {
        let mut p = (*persona()).clone();
        p.auth.methods = ["publickey", "gssapi-keyex", "gssapi-with-mic", "password"]
            .map(str::to_owned)
            .to_vec();
        p.auth.gssapi_mechanisms = mechanisms;
        p.auth.gssapi_accounts = vec!["jsmith".to_owned()];
        let compared = replay(views(fixture), Arc::new(p), |name| {
            name.starts_with("gssapi-")
        });
        assert_eq!(compared, 9);
    }
}

fn views(fixture: &str) -> ProbeViews {
    let fixture: ProbeViews = serde_json::from_str(fixture).expect("views fixture");
    assert_eq!(fixture.schema, "rsh-proto-ssh/reference-views@1");
    fixture
}

/// The probe scenarios' captures, from both files.
fn probe_views() -> ProbeViews {
    let (mut all, more) = (views(PROBE_VIEWS), views(GAP_VIEWS));
    assert_eq!(all.params, more.params);
    for (name, captured) in more.scenarios {
        assert!(
            all.scenarios.insert(name.clone(), captured).is_none(),
            "{name} is in both files"
        );
    }
    all
}

/// Replays the scenarios `wanted` of a views fixture against the engine serving `persona`,
/// fails for any that differs from every captured view, and returns how many were compared.
fn replay(fixture: ProbeViews, persona: Arc<SshPersona>, wanted: fn(&str) -> bool) -> usize {
    let rt = paused_runtime();
    let mut failures = Vec::new();
    let mut compared = 0;
    for (n, scenario) in scenarios().iter().enumerate() {
        if !wanted(scenario.name) {
            continue;
        }
        let Some(expected) = fixture.scenarios.get(scenario.name) else {
            failures.push(format!("{}: no reference capture", scenario.name));
            continue;
        };
        assert!(expected.reps > 0 && expected.views.iter().all(|v| v.count > 0));
        let seed = 1000 + n as u64;
        // The reference was a network away from its client: during a re-key a program ran
        // to its end before the client's NEWKEYS arrived.
        let latency = scenario.name.starts_with("rekey-");
        // The reference of the signed-name scenarios had the probe's key authorized.
        let keyed = (scenario.name.starts_with("user-") && scenario.name.contains("publickey"))
            || scenario.name == "publickey-rsa-queries";
        let view = rt.block_on(async {
            let (io, task) = serve_as(seed, persona.clone(), handler_for(keyed));
            let io: BoxedIo = if latency {
                Box::new(Latency::new(TcpLike(io), Duration::from_millis(10)))
            } else {
                Box::new(TcpLike(io))
            };
            let transcript = run_scenario(scenario, &fixture.params, io, env(seed)).await;
            let _ = tokio::time::timeout(Duration::from_secs(300), task).await;
            transcript.server_view()
        });
        compared += 1;
        let kept = |view: &[String]| comparable(scenario.name, view);
        let view = kept(&view);
        if !expected.views.iter().any(|v| kept(&v.view) == view) {
            failures.push(format!(
                "{}: {}",
                scenario.name,
                first_difference(&expected.views[0].view, &view)
            ));
        }
    }
    assert!(
        failures.is_empty(),
        "{} of {compared} scenarios differ from the reference:\n{}",
        failures.len(),
        failures.join("\n")
    );
    compared
}

// ---------------------------------------------------------------------------------------------
// rsh-lab corpus
// ---------------------------------------------------------------------------------------------

/// Reads under the corpus semantics: `idle` ends after `idle_ms` without data, `close` at end
/// of stream; both end at `timeout_ms`. Returns the end kind.
async fn recv(
    io: &mut DuplexStream,
    out: &mut Vec<u8>,
    until: &str,
    idle_ms: Option<u64>,
    timeout_ms: u64,
) -> &'static str {
    let deadline = tokio::time::Instant::now() + Duration::from_millis(timeout_ms);
    let idle = Duration::from_millis(idle_ms.unwrap_or(timeout_ms));
    let mut buf = vec![0u8; 65_536];
    loop {
        let now = tokio::time::Instant::now();
        if now >= deadline {
            return "timeout";
        }
        let wait = if until == "idle" {
            idle.min(deadline - now)
        } else {
            deadline - now
        };
        match tokio::time::timeout(wait, io.read(&mut buf)).await {
            Ok(Ok(0)) | Ok(Err(_)) => return "eof",
            Ok(Ok(n)) => out.extend_from_slice(&buf[..n]),
            Err(_) if until == "idle" && tokio::time::Instant::now() < deadline => return "idle",
            Err(_) => return "timeout",
        }
    }
}

#[test]
fn corpus_probes_match_the_reference() {
    let fixture: CorpusReplay = serde_json::from_str(CORPUS).expect("corpus-replay.json");
    assert_eq!(fixture.schema, "rsh-proto-ssh/corpus-replay@1");
    let rt = paused_runtime();
    let mut failures = Vec::new();
    for (n, (name, probe)) in fixture.probes.iter().enumerate() {
        assert!(probe.reps > 0);
        let seed = 5000 + n as u64;
        let (steps, outcome) = rt.block_on(async {
            let (mut io, task) = serve(seed);
            let mut rx = Vec::new();
            let mut ends = Vec::new();
            let mut closed_by_client = false;
            let mut eof = false;
            let mut last_end = "";
            for step in &probe.steps {
                match step {
                    Step::Send { hex } => {
                        let _ = io.write_all(&unhex(hex)).await;
                    }
                    Step::Recv {
                        until,
                        idle_ms,
                        timeout_ms,
                        ..
                    } => {
                        let start = rx.len();
                        let end = if eof {
                            "eof"
                        } else {
                            recv(&mut io, &mut rx, until, *idle_ms, *timeout_ms).await
                        };
                        eof |= end == "eof";
                        last_end = end;
                        ends.push((end, start, rx.len()));
                    }
                    Step::Close { mode, linger_ms } => {
                        assert_eq!(mode, "fin");
                        let _ = io.shutdown().await;
                        closed_by_client = true;
                        if !eof {
                            let mut trailing = Vec::new();
                            if recv(&mut io, &mut trailing, "close", None, *linger_ms).await
                                == "eof"
                            {
                                eof = true;
                            }
                            rx.extend_from_slice(&trailing);
                        }
                    }
                }
            }
            drop(io);
            let _ = tokio::time::timeout(Duration::from_secs(300), task).await;
            let consumed = ends.last().map_or(0, |e| e.2);
            let rx = zero_cookies(&rx);
            let steps: Vec<(String, String)> = ends
                .iter()
                .map(|(end, a, b)| ((*end).to_owned(), hex(&rx[*a..*b])))
                .collect();
            let (kind, by) = if closed_by_client {
                ("fin", Some("client"))
            } else if eof {
                ("fin", Some("server"))
            } else if last_end == "timeout" {
                ("timeout", Some("none"))
            } else {
                ("open", Some("none"))
            };
            let outcome = Outcome {
                kind: kind.to_owned(),
                by: by.map(str::to_owned),
                trailing_hex: hex(&rx[consumed..]),
            };
            (steps, outcome)
        });
        let expected_steps: Vec<&Vec<Expected>> = probe
            .steps
            .iter()
            .filter_map(|s| match s {
                Step::Recv { expect, .. } => Some(expect),
                _ => None,
            })
            .collect();
        for (i, (got, expected)) in steps.iter().zip(&expected_steps).enumerate() {
            if !expected.iter().any(|e| e.end == got.0 && e.hex == got.1) {
                let e = &expected[0];
                let at = e
                    .hex
                    .as_bytes()
                    .chunks(2)
                    .zip(got.1.as_bytes().chunks(2))
                    .take_while(|(a, b)| a == b)
                    .count();
                failures.push(format!(
                    "{name} recv #{i}: reference {} {} bytes, engine {} {} bytes, first difference at byte {at}",
                    e.end,
                    e.hex.len() / 2,
                    got.0,
                    got.1.len() / 2
                ));
            }
        }
        if !probe.outcomes.contains(&outcome) {
            failures.push(format!(
                "{name}: outcome reference {:?}, engine {outcome:?}",
                probe.outcomes[0]
            ));
        }
    }
    assert!(fixture.probes.len() >= 60, "corpus fixture incomplete");
    assert!(
        failures.is_empty(),
        "{} differences from the reference over {} probes:\n{}",
        failures.len(),
        fixture.probes.len(),
        failures.join("\n")
    );
}

// ---------------------------------------------------------------------------------------------
// Optional live re-capture
// ---------------------------------------------------------------------------------------------

/// With `RSH_PROTO_SSH_LIVE_TARGET=host:port` pointing at a running reference, re-runs the
/// probe scenarios against it and checks that the checked-in views still describe it (a
/// changed reference, not a changed engine, would fail here). Skips when the variable is unset
/// or the target does not answer.
///
/// Some scenarios need more than `lab/up.sh` gives and differ without it: `user-*-publickey*`
/// the probe's key in `authorized_keys`, `socket-forward-leftover-first` a server on which it
/// has not run yet, and the channel numbers around remote forwards the IPv6 loopback the
/// captures were made with.
#[test]
fn live_reference_matches_fixtures() {
    let Ok(target) = std::env::var("RSH_PROTO_SSH_LIVE_TARGET") else {
        eprintln!("skipped: RSH_PROTO_SSH_LIVE_TARGET not set");
        return;
    };
    let fixture = probe_views();
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("runtime");
    let mut failures = Vec::new();
    for scenario in scenarios() {
        let Some(expected) = fixture.scenarios.get(scenario.name) else {
            continue;
        };
        let view = rt.block_on(async {
            let stream = tokio::time::timeout(
                Duration::from_secs(5),
                tokio::net::TcpStream::connect(&target),
            )
            .await
            .ok()?
            .ok()?;
            let _ = stream.set_nodelay(true);
            let io: BoxedIo = Box::new(stream);
            let env: Arc<dyn Env> = Arc::new(rsh_base::SystemEnv::new());
            Some(
                run_scenario(&scenario, &fixture.params, io, env)
                    .await
                    .server_view(),
            )
        });
        let Some(view) = view else {
            eprintln!("skipped: {target} does not answer");
            return;
        };
        let kept = |view: &[String]| comparable(scenario.name, view);
        if !expected.views.iter().any(|v| kept(&v.view) == kept(&view)) {
            failures.push(format!(
                "{}: {}",
                scenario.name,
                first_difference(&expected.views[0].view, &view)
            ));
        }
        std::thread::sleep(Duration::from_millis(300));
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}
