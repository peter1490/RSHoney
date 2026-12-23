//! Forwarding handed to the caller: `ssh -W`, `-R` and the control-socket `forward`/`cancel`
//! against a [`ForwardPolicy`] whose streams live in the test. Nothing is connected by the
//! engine; the only sockets are the client's own, on loopback. Skips when `ssh` is missing.

mod common;

use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use common::{HONEY_USER, TestHandler, TestServer};
use rsh_base::{AuthPolicy, BoxFuture, BoxedIo, ConnInfo};
use rsh_proto_ssh::{
    DirectTcpipRequest, ForwardDecision, ForwardPolicy, ForwardedConnection, RemoteForwardDecision,
    RemoteForwardRequest, SessionBackend, SshEvent, SshHandler, SshPersona,
};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWriteExt, BufReader, DuplexStream};
use tokio::net::TcpListener;
use tokio::process::{Child, Command};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

const SSH: &str = "/usr/bin/ssh";

fn have_tools() -> bool {
    let ok = Path::new(SSH).exists() && Path::new("/usr/bin/ssh-keygen").exists();
    if !ok {
        eprintln!("skipping: ssh or ssh-keygen not found");
    }
    ok
}

/// Decides by the requested host, and records what it was asked.
#[derive(Default)]
struct Policy {
    asked: Mutex<Vec<DirectTcpipRequest>>,
    remote: Mutex<Vec<RemoteForwardRequest>>,
    /// Where the test feeds connections into the granted remote forwards.
    feeds: Mutex<Vec<mpsc::Sender<ForwardedConnection>>>,
    cancelled: Mutex<Vec<(String, u32)>>,
}

/// A stream that returns what it is sent.
fn echo() -> BoxedIo {
    let (ours, theirs) = tokio::io::duplex(8 * 1024);
    tokio::spawn(async move {
        let (mut r, mut w) = tokio::io::split(theirs);
        let _ = tokio::io::copy(&mut r, &mut w).await;
        let _ = w.shutdown().await;
    });
    Box::new(ours)
}

impl ForwardPolicy for Policy {
    fn direct_tcpip<'a>(&'a self, r: &'a DirectTcpipRequest) -> BoxFuture<'a, ForwardDecision> {
        self.asked.lock().unwrap().push(r.clone());
        Box::pin(async move {
            match r.host.as_str() {
                "echo.invalid" => ForwardDecision::Stream(echo()),
                "refuse.invalid" => ForwardDecision::Refuse {
                    code: 1,
                    description: "not on this network".into(),
                },
                "discard.invalid" => ForwardDecision::AcceptAndDiscard,
                "close.invalid" => ForwardDecision::AcceptAndClose,
                "slow.invalid" => std::future::pending().await,
                _ => ForwardDecision::Persona,
            }
        })
    }

    fn tcpip_forward<'a>(
        &'a self,
        r: &'a RemoteForwardRequest,
    ) -> BoxFuture<'a, RemoteForwardDecision> {
        self.remote.lock().unwrap().push(r.clone());
        Box::pin(async move {
            if r.address == "refused.invalid" {
                return RemoteForwardDecision::Refuse;
            }
            let (tx, connections) = mpsc::channel(4);
            self.feeds.lock().unwrap().push(tx);
            RemoteForwardDecision::Accept {
                bound_port: (r.port == 0).then_some(40_123),
                connections,
            }
        })
    }

    fn cancel_tcpip_forward(&self, _: &ConnInfo, address: &str, port: u32) {
        self.cancelled
            .lock()
            .unwrap()
            .push((address.to_owned(), port));
    }
}

struct Handler {
    inner: Arc<TestHandler>,
    policy: Arc<Policy>,
}

impl SshHandler for Handler {
    fn host_keys(&self) -> &rsh_proto_ssh::HostKeySet {
        self.inner.host_keys()
    }
    fn auth_policy(&self) -> &dyn AuthPolicy {
        self.inner.auth_policy()
    }
    fn backend(&self) -> &dyn SessionBackend {
        self.inner.backend()
    }
    fn event(&self, conn: &ConnInfo, event: SshEvent) {
        self.inner.event(conn, event);
    }
    fn forward_policy(&self) -> Option<Arc<dyn ForwardPolicy>> {
        Some(self.policy.clone())
    }
}

struct Fixture {
    server: TestServer,
    handler: Arc<Handler>,
    key: PathBuf,
    dir: tempfile::TempDir,
}

fn persona() -> SshPersona {
    let mut p = common::fixture("illustrative-modern.yaml");
    p.limits.forward_decision_ms = 500;
    p
}

impl Fixture {
    async fn start() -> Option<Fixture> {
        let dir = tempfile::tempdir().expect("tempdir");
        let key = common::ssh_keygen(dir.path(), "ed25519", None)?;
        let public = std::fs::read_to_string(key.with_extension("pub")).expect("pub");
        let blob = {
            use base64::Engine as _;
            base64::engine::general_purpose::STANDARD
                .decode(public.split_whitespace().nth(1).expect("base64 field"))
                .expect("base64")
        };
        let inner = TestHandler::new(common::host_keys());
        inner
            .policy
            .keys
            .lock()
            .unwrap()
            .push(rsh_proto_ssh::hostkey::fingerprint_sha256(&blob));
        let handler = Arc::new(Handler {
            inner,
            policy: Arc::new(Policy::default()),
        });
        let server = TestServer::start(persona(), handler.clone()).await;
        Some(Fixture {
            server,
            handler,
            key,
            dir,
        })
    }

    fn ssh(&self, extra: &[&str]) -> Command {
        let mut command = Command::new(SSH);
        command.args(["-F", "/dev/null", "-i"]).arg(&self.key);
        for option in [
            "StrictHostKeyChecking=no",
            "UserKnownHostsFile=/dev/null",
            "GlobalKnownHostsFile=/dev/null",
            "LogLevel=INFO",
            "ConnectTimeout=10",
            "IdentityAgent=none",
            "IdentitiesOnly=yes",
            "UpdateHostKeys=no",
            "PreferredAuthentications=publickey",
        ] {
            command.args(["-o", option]);
        }
        command
            .args(["-p", &self.server.port.to_string()])
            .args(extra)
            .current_dir(self.dir.path())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        command
    }

    fn destination() -> String {
        format!("{HONEY_USER}@127.0.0.1")
    }

    /// `ssh -W host:port` with `input` on stdin: exit status, stdout, stderr.
    async fn stdio_forward(&self, host: &str, input: Vec<u8>) -> (Option<i32>, Vec<u8>, String) {
        let target = format!("{host}:7");
        let mut child = self
            .ssh(&["-W", &target])
            .arg(Self::destination())
            .spawn()
            .expect("ssh");
        let mut stdin = child.stdin.take().expect("stdin");
        tokio::spawn(async move {
            let _ = stdin.write_all(&input).await;
        });
        let out = collect(child.stdout.take().expect("stdout"));
        let err = collect(child.stderr.take().expect("stderr"));
        let status = tokio::time::timeout(Duration::from_secs(20), child.wait()).await;
        if status.is_err() {
            child.kill().await.expect("kill");
        }
        let out = out.await.expect("stdout");
        let err = String::from_utf8_lossy(&err.await.expect("stderr")).into_owned();
        let status = status
            .unwrap_or_else(|_| panic!("ssh -W {host} did not end: {err}"))
            .expect("exit status");
        (status.code(), out, err)
    }

    fn events(&self) -> Vec<SshEvent> {
        self.handler.inner.events()
    }

    fn forwarded(&self) -> Vec<u8> {
        self.events()
            .into_iter()
            .filter_map(|e| match e {
                SshEvent::ForwardData { data, .. } => Some(data),
                _ => None,
            })
            .flatten()
            .collect()
    }
}

fn collect(mut from: impl AsyncRead + Unpin + Send + 'static) -> JoinHandle<Vec<u8>> {
    tokio::spawn(async move {
        let mut all = Vec::new();
        let _ = from.read_to_end(&mut all).await;
        all
    })
}

#[track_caller]
fn within<T>(f: impl Future<Output = T>) -> impl Future<Output = T> {
    let at = std::panic::Location::caller();
    async move {
        tokio::time::timeout(Duration::from_secs(20), f)
            .await
            .unwrap_or_else(|_| panic!("{at}: not finished in time"))
    }
}

/// Reads the client's messages until one contains `needle`.
async fn await_message(child: &mut Child, needle: &str) -> String {
    let mut lines = BufReader::new(child.stderr.as_mut().expect("stderr")).lines();
    within(async {
        while let Ok(Some(line)) = lines.next_line().await {
            if line.contains(needle) {
                return line;
            }
        }
        panic!("ssh ended without saying {needle:?}");
    })
    .await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stdio_forwarding_is_relayed_to_the_stream_the_policy_gives() {
    if !have_tools() {
        return;
    }
    let Some(f) = Fixture::start().await else {
        return;
    };
    // More than a channel window each way, so both sides must keep adjusting.
    let data: Vec<u8> = (0..5_000_000u32).map(|i| (i % 251) as u8).collect();
    let mut child = f
        .ssh(&["-W", "echo.invalid:7"])
        .arg(Fixture::destination())
        .spawn()
        .expect("ssh");
    let mut stdin = child.stdin.take().expect("stdin");
    let mut stdout = child.stdout.take().expect("stdout");
    let sent = data.clone();
    let writer = tokio::spawn(async move {
        stdin.write_all(&sent).await.expect("write");
        stdin
    });
    let mut back = vec![0u8; data.len()];
    within(stdout.read_exact(&mut back)).await.expect("echo");
    assert!(back == data);
    drop(writer.await.expect("writer"));
    let status = within(child.wait()).await.expect("exit");
    assert_eq!(status.code(), Some(0));

    let asked = f.handler.policy.asked.lock().unwrap().clone();
    assert_eq!(asked.len(), 1);
    assert_eq!(
        (
            asked[0].host.as_str(),
            asked[0].port,
            asked[0].username.as_str()
        ),
        ("echo.invalid", 7, HONEY_USER)
    );
    assert!(f.events().iter().any(|e| matches!(e,
        SshEvent::DirectTcpip { host, port: 7, .. } if host == "echo.invalid")));
    // What went through is recorded, from the start, up to the persona's capture limit.
    let captured = f.forwarded();
    let limit = persona().limits.max_forward_capture;
    assert_eq!(captured.len(), data.len().min(limit));
    assert!(captured[..] == data[..captured.len()]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn each_direct_decision_reaches_the_client() {
    if !have_tools() {
        return;
    }
    let Some(f) = Fixture::start().await else {
        return;
    };
    let (status, _, stderr) = f.stdio_forward("refuse.invalid", Vec::new()).await;
    assert_eq!(status, Some(255), "{stderr}");
    assert!(
        stderr.contains("open failed: administratively prohibited: not on this network"),
        "{stderr}"
    );

    // Discarding never answers: the client's end of input does not end the channel.
    let mut child = f
        .ssh(&["-W", "discard.invalid:7"])
        .arg(Fixture::destination())
        .spawn()
        .expect("ssh");
    let mut stdin = child.stdin.take().expect("stdin");
    stdin.write_all(b"GET /\r\n").await.expect("write");
    drop(stdin);
    let out = collect(child.stdout.take().expect("stdout"));
    within(async {
        while f.forwarded() != b"GET /\r\n" {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
    let ended = tokio::time::timeout(Duration::from_millis(500), child.wait()).await;
    assert!(ended.is_err(), "{ended:?}");
    child.kill().await.expect("kill");
    assert_eq!(out.await.expect("stdout"), b"");

    let (status, out, stderr) = f.stdio_forward("close.invalid", Vec::new()).await;
    assert_eq!((status, out.len()), (Some(0), 0), "{stderr}");

    // The persona decides for a policy that does not answer in time, and when it says so.
    for host in ["slow.invalid", "other.invalid"] {
        let (status, _, stderr) = f.stdio_forward(host, Vec::new()).await;
        assert_eq!(status, Some(255), "{host}: {stderr}");
        assert!(stderr.contains("open failed"), "{host}: {stderr}");
        assert!(!stderr.contains("not on this network"), "{host}: {stderr}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn connections_fed_into_a_remote_forward_reach_the_client() {
    if !have_tools() {
        return;
    }
    let Some(mut f) = Fixture::start().await else {
        return;
    };
    // The client's end of the forward: a service on loopback that greets and echoes.
    let service = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let target = service.local_addr().expect("addr");
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = service.accept().await else {
                return;
            };
            tokio::spawn(async move {
                let _ = s.write_all(b"service\n").await;
                let (mut r, mut w) = s.split();
                let _ = tokio::io::copy(&mut r, &mut w).await;
            });
        }
    });

    let forward = format!("0:127.0.0.1:{}", target.port());
    let mut child = f
        .ssh(&["-N", "-R", &forward])
        .arg(Fixture::destination())
        .spawn()
        .expect("ssh");
    let line = await_message(&mut child, "Allocated port").await;
    assert!(line.contains("Allocated port 40123"), "{line}");
    let feed = f.handler.policy.feeds.lock().unwrap()[0].clone();

    for i in 0..2u32 {
        let (ours, theirs): (DuplexStream, DuplexStream) = tokio::io::duplex(4096);
        feed.send(ForwardedConnection {
            originator: "203.0.113.9".into(),
            originator_port: 5000 + i,
            stream: Box::new(theirs),
        })
        .await
        .expect("the forward takes connections");
        let mut ours = ours;
        let mut greeting = [0u8; 8];
        within(ours.read_exact(&mut greeting))
            .await
            .expect("greeting");
        assert_eq!(&greeting, b"service\n");
        ours.write_all(b"hello\n").await.expect("write");
        let mut echoed = [0u8; 6];
        within(ours.read_exact(&mut echoed)).await.expect("echo");
        assert_eq!(&echoed, b"hello\n");
    }
    let remote = f.handler.policy.remote.lock().unwrap().clone();
    assert_eq!(remote.len(), 1);
    assert_eq!(
        (remote[0].address.as_str(), remote[0].port),
        ("localhost", 0)
    );
    assert!(f.events().iter().any(|e| matches!(e,
        SshEvent::RemoteForward { request, accepted: true, .. } if request == "tcpip-forward")));
    child.kill().await.expect("kill");
    let _ = f.server.next_summary().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refused_and_a_cancelled_remote_forward() {
    if !have_tools() {
        return;
    }
    let Some(f) = Fixture::start().await else {
        return;
    };
    let mut refused = f
        .ssh(&["-N", "-R", "refused.invalid:2000:127.0.0.1:9"])
        .arg(Fixture::destination())
        .spawn()
        .expect("ssh");
    await_message(&mut refused, "remote port forwarding failed").await;
    refused.kill().await.expect("kill");

    // A control socket asks for a forward, then takes it back.
    let socket = f.dir.path().join("ctl").display().to_string();
    let mut master = f
        .ssh(&["-N", "-M", "-S", &socket])
        .arg(Fixture::destination())
        .spawn()
        .expect("ssh");
    within(async {
        while !Path::new(&socket).exists() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
    for action in ["forward", "cancel"] {
        let out = within(
            f.ssh(&[
                "-S",
                &socket,
                "-O",
                action,
                "-R",
                "localhost:2000:127.0.0.1:9",
            ])
            .arg(Fixture::destination())
            .stdin(Stdio::null())
            .output(),
        )
        .await
        .expect("control command");
        assert_eq!(
            out.status.code(),
            Some(0),
            "{action}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
    let done = within(async {
        loop {
            let seen = f.handler.policy.cancelled.lock().unwrap().clone();
            if !seen.is_empty() {
                return seen;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
    assert_eq!(done, [("localhost".to_owned(), 2000)]);
    // The engine dropped its end of the feed: nothing more can arrive.
    let feed = f.handler.policy.feeds.lock().unwrap()[0].clone();
    within(feed.closed()).await;
    master.kill().await.expect("kill");
}
