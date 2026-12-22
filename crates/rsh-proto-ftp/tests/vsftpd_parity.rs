//! Parity with vsftpd 3.0.5 (Debian 13, lab reference `vsftpd-3.0.5`).
//!
//! The conversations in `tests/fixtures/captured-vsftpd-3.0.5/scenarios.yaml` were run against
//! the reference with `examples/lab_scenarios.rs`; what the client observed is checked in as
//! `transcripts.json` (normalised: client address, passive ports and container-start times
//! masked). Here the same runner drives the engine, configured with the captured persona and
//! filesystem, over an in-memory network with tokio's paused clock, and every scenario must
//! produce the same bytes, in the same order, with the same connection ends.
//!
//! `live_recapture` re-runs the scenarios against a running reference; it is opt-in
//! (`RSH_FTP_LIVE=1`) and skips without Docker, the lab binary or the reference.

#[path = "parity/engine.rs"]
mod engine;
#[path = "parity/net.rs"]
mod net;
#[path = "parity/scenario.rs"]
mod scenario;

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::Path;
use std::sync::{Arc, Mutex};

use engine::{
    LabAccounts, LabTls, OWN_IP, SNI, fixture_dir, identities, persona, persona_file, seed,
    writable_seed,
};
use rsh_base::{BoxFuture, BoxedIo, ConnInfo, TestEnv};
use rsh_proto_ftp::{
    DataChannelProvider, DataError, FtpFileSystem, FtpPersona, FtpServices, MemoryFs, OverlayFs,
    OverlayLimits, PassiveListener, PassiveRequest, serve_connection,
};
use tokio::io::DuplexStream;
use tokio::sync::mpsc;

/// 2026-12-16T07:00:00Z, during the capture.
const CAPTURE_TIME: u64 = 1_797_404_400;

// ---------------------------------------------------------------------------------------------
// In-memory network: passive listeners by port, control connections served by the engine
// ---------------------------------------------------------------------------------------------

type Pending = (DuplexStream, SocketAddr);

#[derive(Default)]
struct Ports {
    open: BTreeMap<u16, mpsc::UnboundedSender<Pending>>,
    next: u16,
    client_port: u16,
}

#[derive(Default)]
struct MemNet {
    ports: Mutex<Ports>,
}

struct MemListener {
    net: Arc<MemNet>,
    port: u16,
    rx: mpsc::UnboundedReceiver<Pending>,
}

impl Drop for MemListener {
    fn drop(&mut self) {
        if let Ok(mut p) = self.net.ports.lock() {
            p.open.remove(&self.port);
        }
    }
}

impl PassiveListener for MemListener {
    fn local_addr(&self) -> SocketAddr {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), self.port)
    }

    fn accept<'a>(&'a mut self) -> BoxFuture<'a, Result<(BoxedIo, SocketAddr), DataError>> {
        Box::pin(async move {
            match self.rx.recv().await {
                Some((io, peer)) => Ok((Box::new(io) as BoxedIo, peer)),
                None => Err(DataError::Io("listener closed".into())),
            }
        })
    }
}

struct MemData(Arc<MemNet>);

impl DataChannelProvider for MemData {
    fn open_passive<'a>(
        &'a self,
        _conn: &'a ConnInfo,
        request: PassiveRequest,
    ) -> BoxFuture<'a, Result<Box<dyn PassiveListener>, DataError>> {
        Box::pin(async move {
            let (min, max) = request
                .port_range
                .map_or((18141, 18144), |r| (r.min, r.max));
            let (tx, rx) = mpsc::unbounded_channel();
            let mut p = self.0.ports.lock().map_err(|_| DataError::Refused)?;
            let span = max.saturating_sub(min).saturating_add(1);
            for i in 0..span {
                let port = min + (p.next.wrapping_add(i)) % span;
                if !p.open.contains_key(&port) {
                    p.next = p.next.wrapping_add(i).wrapping_add(1);
                    p.open.insert(port, tx);
                    return Ok(Box::new(MemListener {
                        net: Arc::clone(&self.0),
                        port,
                        rx,
                    }) as Box<dyn PassiveListener>);
                }
            }
            Err(DataError::Unavailable("no free passive port".into()))
        })
    }
}

struct MemTransport {
    net: Arc<MemNet>,
    persona: Arc<FtpPersona>,
    services: Arc<FtpServices>,
    env: Arc<TestEnv>,
    tls: net::TlsClient,
}

impl MemTransport {
    fn new() -> Self {
        let fs = MemoryFs::from_seed(&seed()).expect("seed builds");
        Self::with(persona(), Arc::new(fs))
    }

    /// The reference with `write_enable=YES`: its persona over a writable tree.
    fn writable() -> Self {
        let base = MemoryFs::from_seed(&writable_seed()).expect("seed builds");
        let fs = OverlayFs::new(Arc::new(base), OverlayLimits::default());
        Self::with(persona_file("persona-writable.yaml"), Arc::new(fs))
    }

    fn with(persona: FtpPersona, fs: Arc<dyn FtpFileSystem>) -> Self {
        let net = Arc::new(MemNet::default());
        let tls = Arc::new(LabTls::self_signed());
        let services = FtpServices::new(fs)
            .with_auth_policy(Arc::new(LabAccounts))
            .with_tls(tls.clone())
            .with_data_tls(tls)
            .with_data_channels(Arc::new(MemData(Arc::clone(&net))))
            .with_unix_identities(identities());
        Self {
            net,
            persona: Arc::new(persona),
            services: Arc::new(services),
            env: Arc::new(TestEnv::new(CAPTURE_TIME, 7)),
            tls: net::TlsClient::new(SNI),
        }
    }

    fn client_addr(&self) -> SocketAddr {
        let port = match self.net.ports.lock() {
            Ok(mut p) => {
                p.client_port = p.client_port.wrapping_add(1);
                40_000 + p.client_port % 20_000
            }
            Err(_) => 40_000,
        };
        SocketAddr::new(OWN_IP.parse().expect("address"), port)
    }
}

impl scenario::Transport for MemTransport {
    fn control(&self) -> BoxFuture<'_, std::io::Result<BoxedIo>> {
        Box::pin(async move {
            let (client, server) = tokio::io::duplex(1 << 16);
            let conn = ConnInfo {
                peer: self.client_addr(),
                local: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 21),
                ..ConnInfo::for_test()
            };
            tokio::spawn(serve_connection(
                server,
                conn,
                Arc::clone(&self.persona),
                Arc::clone(&self.services) as Arc<dyn rsh_proto_ftp::FtpHandler>,
                Arc::clone(&self.env) as Arc<dyn rsh_base::Env>,
            ));
            Ok(Box::new(client) as BoxedIo)
        })
    }

    fn data(&self, port: u16) -> BoxFuture<'_, std::io::Result<BoxedIo>> {
        Box::pin(async move {
            let tx = self
                .net
                .ports
                .lock()
                .ok()
                .and_then(|p| p.open.get(&port).cloned());
            let refused = || std::io::Error::from(std::io::ErrorKind::ConnectionRefused);
            let tx = tx.ok_or_else(refused)?;
            let (client, server) = tokio::io::duplex(1 << 16);
            tx.send((server, self.client_addr()))
                .map_err(|_| refused())?;
            Ok(Box::new(client) as BoxedIo)
        })
    }

    fn tls(&self, io: BoxedIo, resume: bool) -> BoxFuture<'_, std::io::Result<BoxedIo>> {
        self.tls.handshake(io, resume)
    }
}

// ---------------------------------------------------------------------------------------------
// The replay
// ---------------------------------------------------------------------------------------------

/// Whether the engine's elapsed time for an event matches the reference's: under a second on
/// both sides, or within 1.1 s plus 1 % for the slow ones. The reference's failed-login delay
/// varies by about a second between repetitions (2.42–3.45 s observed); its timeouts are exact
/// to the second.
fn timing_ok(reference_ms: u64, candidate_ms: u64) -> bool {
    if reference_ms < 1000 {
        return candidate_ms < 1000;
    }
    reference_ms.abs_diff(candidate_ms) <= 1100 + reference_ms / 100
}

async fn replay(
    scenarios: &str,
    transcripts: &str,
    transport: MemTransport,
    only: Option<&str>,
) -> (usize, Vec<String>) {
    let file = scenario::load_scenarios(&fixture_dir().join(scenarios));
    let reference = scenario::load_transcripts(&fixture_dir().join(transcripts));
    let target = scenario::Target {
        own_ip: OWN_IP.to_owned(),
    };
    let mut failures = Vec::new();
    let mut compared = 0;
    for s in &file.scenarios {
        if only.is_some_and(|id| id != s.id) {
            continue;
        }
        let Some(r) = reference.get(&s.id) else {
            failures.push(format!("{}: no reference transcript", s.id));
            continue;
        };
        compared += 1;
        let c = scenario::run(s, &transport, &target).await;
        let rn = scenario::normalise(r, s, OWN_IP);
        let cn = scenario::normalise(&c, s, OWN_IP);
        for d in scenario::compare(&rn, &cn) {
            failures.push(format!("{}: {d}", s.id));
        }
        for (re, ce) in r.events.iter().zip(&c.events) {
            if re.step == ce.step && !timing_ok(re.ms, ce.ms) {
                failures.push(format!(
                    "{}: step {} took {} ms, reference {} ms",
                    s.id, re.step, ce.ms, re.ms
                ));
            }
        }
    }
    (compared, failures)
}

#[test]
fn captured_persona_loads() {
    let p = persona();
    assert_eq!(p.greeting.reply.code, 220);
    let fs = MemoryFs::from_seed(&seed()).expect("seed builds");
    drop(fs);
}

#[tokio::test(start_paused = true)]
async fn replays_reference_conversations() {
    let only = std::env::var("RSH_FTP_SCENARIO").ok();
    let (compared, failures) = replay(
        "scenarios.yaml",
        "transcripts.json",
        MemTransport::new(),
        only.as_deref(),
    )
    .await;
    assert!(compared > 0, "no scenario compared");
    assert!(
        failures.is_empty(),
        "{} difference(s) in {compared} scenario(s):\n{}",
        failures.len(),
        failures.join("\n")
    );
}

/// The same for the write commands, captured with `write_enable=YES`. The scenarios share one
/// tree, as they did on the reference.
#[tokio::test(start_paused = true)]
async fn replays_reference_write_conversations() {
    let only = std::env::var("RSH_FTP_SCENARIO").ok();
    let (compared, failures) = replay(
        "scenarios-writable.yaml",
        "transcripts-writable.json",
        MemTransport::writable(),
        only.as_deref(),
    )
    .await;
    assert!(only.is_some() || compared >= 16, "{compared}");
    assert!(
        failures.is_empty(),
        "{} difference(s) in {compared} scenario(s):\n{}",
        failures.len(),
        failures.join("\n")
    );
}

/// The reference judges the address of a passive data connection: a connection from another
/// host ends the transfer with `425 Security: Bad IP connecting.` and closes the listener
/// (probe of 2026-12-22 from the lab host: control connection to the server's own address,
/// data through the gateway; the lab clients of the scenarios all come from one address).
#[tokio::test(start_paused = true)]
async fn data_connection_from_another_address_is_refused() {
    use scenario::Transport;
    use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
    let t = MemTransport::new();
    let mut control = BufReader::new(t.control().await.expect("control"));
    let mut line = String::new();
    control.read_line(&mut line).await.expect("greeting");
    for c in ["USER jsmith\r\n", "PASS Northwind2026!\r\n", "PASV\r\n"] {
        control.write_all(c.as_bytes()).await.expect("write");
        line.clear();
        control.read_line(&mut line).await.expect("reply");
    }
    let port = scenario::passive_port(line.as_bytes()).expect("227");
    let sender = {
        let ports = t.net.ports.lock().expect("ports");
        ports.open.get(&port).cloned().expect("listening")
    };
    let (mut foreign, server) = tokio::io::duplex(1024);
    let other: SocketAddr = "192.0.2.7:40000".parse().expect("address");
    sender.send((server, other)).expect("queued");
    control.write_all(b"LIST\r\n").await.expect("write");
    line.clear();
    control.read_line(&mut line).await.expect("reply");
    assert_eq!(line, "425 Security: Bad IP connecting.\r\n");
    let mut got = Vec::new();
    foreign.read_to_end(&mut got).await.expect("closed");
    assert!(got.is_empty());
    assert!(t.data(port).await.is_err(), "the listener is gone");
    control.write_all(b"NOOP\r\n").await.expect("write");
    line.clear();
    control.read_line(&mut line).await.expect("reply");
    assert_eq!(line, "200 NOOP ok.\r\n");
}

/// Re-captures every quick scenario from a running reference and compares it with the
/// checked-in transcripts. Opt-in: `RSH_FTP_LIVE=1`, with `lab/up.sh vsftpd-3.0.5` done.
#[tokio::test]
async fn live_recapture() {
    if std::env::var("RSH_FTP_LIVE").as_deref() != Ok("1") {
        eprintln!("skipped: set RSH_FTP_LIVE=1 to re-capture from the lab reference");
        return;
    }
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    if !root.join("lab/out/bin/rsh-lab").exists() {
        eprintln!("skipped: lab/out/bin/rsh-lab not built");
        return;
    }
    let docker = std::process::Command::new("docker")
        .args(["version", "--format", "{{.Server.Version}}"])
        .output();
    if !docker.is_ok_and(|o| o.status.success()) {
        eprintln!("skipped: Docker not available");
        return;
    }
    let addr: SocketAddr = "127.0.0.1:18140".parse().expect("address");
    if tokio::net::TcpStream::connect(addr).await.is_err() {
        eprintln!("skipped: the vsftpd-3.0.5 reference is not up (lab/up.sh vsftpd-3.0.5)");
        return;
    }
    let file = scenario::load_scenarios(&fixture_dir().join("scenarios.yaml"));
    let reference = scenario::load_transcripts(&fixture_dir().join("transcripts.json"));
    let transport = net::TcpTransport {
        addr,
        tls: net::TlsClient::new(SNI),
    };
    let target = scenario::Target {
        own_ip: OWN_IP.to_owned(),
    };
    let mut failures = Vec::new();
    for s in file.scenarios.iter().filter(|s| !s.slow) {
        let Some(r) = reference.get(&s.id) else {
            continue;
        };
        let c = scenario::run(s, &transport, &target).await;
        let rn = scenario::normalise(r, s, OWN_IP);
        let cn = scenario::normalise(&c, s, OWN_IP);
        for d in scenario::compare(&rn, &cn) {
            failures.push(format!("{}: {d}", s.id));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

// ---------------------------------------------------------------------------------------------
// Hostile input against the captured persona (its listing, EPRT, SITE and pre-login paths)
// ---------------------------------------------------------------------------------------------

/// Feeds `input` to a session with the captured persona (paused time) and returns what the
/// server wrote; panics if the session task panicked.
fn hostile_session(input: Vec<u8>) -> Vec<u8> {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .start_paused(true)
        .build()
        .expect("runtime");
    rt.block_on(async move {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let t = MemTransport::new();
        let (client, server) = tokio::io::duplex(1 << 16);
        let conn = ConnInfo {
            peer: t.client_addr(),
            local: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 21),
            ..ConnInfo::for_test()
        };
        let task = tokio::spawn(serve_connection(
            server,
            conn,
            Arc::clone(&t.persona),
            Arc::clone(&t.services) as Arc<dyn rsh_proto_ftp::FtpHandler>,
            Arc::clone(&t.env) as Arc<dyn rsh_base::Env>,
        ));
        let (mut rd, mut wr) = tokio::io::split(client);
        let reader = tokio::spawn(async move {
            let mut out = Vec::new();
            let _ = rd.read_to_end(&mut out).await;
            out
        });
        let _ = wr.write_all(&input).await;
        let _ = wr.shutdown().await;
        drop(wr);
        task.await.expect("no panic").expect("valid persona");
        reader.await.expect("reader")
    })
}

fn assert_replies(out: &[u8]) {
    assert!(out.starts_with(b"220 (vsFTPd 3.0.5)\r\n"));
    let mut rest = out;
    while !rest.is_empty() {
        let n = scenario::complete_reply(rest)
            .unwrap_or_else(|| panic!("incomplete reply: {:?}", String::from_utf8_lossy(rest)));
        let line = rest.get(..n).unwrap_or_default();
        assert!(
            line.len() >= 6
                && line
                    .get(..3)
                    .is_some_and(|c| c.iter().all(u8::is_ascii_digit)),
            "bad reply: {:?}",
            String::from_utf8_lossy(line)
        );
        rest = rest.get(n..).unwrap_or_default();
    }
}

mod hostile {
    use proptest::prelude::*;

    const VERBS: &[&str] = &[
        "USER", "PASS", "CWD", "CDUP", "PWD", "LIST", "NLST", "STAT", "RETR", "SIZE", "MDTM",
        "REST", "TYPE", "MODE", "STRU", "PORT", "EPRT", "PASV", "EPSV", "ABOR", "SITE", "HELP",
        "FEAT", "OPTS", "NOOP", "AUTH", "PBSZ", "PROT", "STOR", "DELE", "REIN", "GET", "XYZZY",
    ];

    fn arg() -> impl Strategy<Value = Vec<u8>> {
        prop_oneof![
            Just(Vec::new()),
            Just(b"-aFlrt".to_vec()),
            Just(b"-at /home/jsmith".to_vec()),
            Just(b".*".to_vec()),
            Just(b"/etc/{pass,sha}*".to_vec()),
            Just(b"{a,{b,{c,d}}}*?*".to_vec()),
            Just(b"~".to_vec()),
            Just(b"~/reports/../../..".to_vec()),
            Just(b"/root/x".to_vec()),
            Just(b"|1|1.2.3.4|5|x".to_vec()),
            Just(b"|01|0x7f.1.1.1|99999999999|".to_vec()),
            Just(b"UMASK 77777777777777777777".to_vec()),
            Just(b"UMASK".to_vec()),
            Just(b"999999999999999999999999".to_vec()),
            Just(b"TLS-P".to_vec()),
            Just(vec![b'*'; 300]),
            proptest::collection::vec(any::<u8>(), 0..48),
        ]
    }

    fn line() -> impl Strategy<Value = Vec<u8>> {
        (
            proptest::sample::select(VERBS),
            arg(),
            prop_oneof![Just(&b"\r\n"[..]), Just(&b"\n"[..])],
        )
            .prop_map(|(verb, arg, eol)| {
                let mut l = verb.as_bytes().to_vec();
                if !arg.is_empty() {
                    l.push(b' ');
                    l.extend_from_slice(&arg);
                }
                l.extend_from_slice(eol);
                l
            })
    }

    proptest! {
        #![proptest_config(ProptestConfig { cases: 48, ..ProptestConfig::default() })]

        #[test]
        fn arbitrary_bytes_before_login(bytes in proptest::collection::vec(any::<u8>(), 0..3000)) {
            super::assert_replies(&super::hostile_session(bytes));
        }

        #[test]
        fn arbitrary_commands_after_login(lines in proptest::collection::vec(line(), 0..30)) {
            let mut input = b"USER jsmith\r\nPASS Northwind2026!\r\n".to_vec();
            input.extend(lines.concat());
            super::assert_replies(&super::hostile_session(input));
        }
    }
}

/// A download into a client that stops reading: the reference (probe with a 4 KiB receive
/// buffer, `lab/out/rsh-proto-ftp/ref-data-stall2.txt`) sent `421 Data timeout. Reconnect.
/// Sorry.` and closed 600.0 s after the 150: the first 300-second check saw progress (buffers
/// filling), the second saw none. Not in `transcripts.json`, because when the check fires
/// depends on the client's buffers.
#[tokio::test(start_paused = true)]
async fn data_stall_fires_after_a_period_without_progress() {
    let file = scenario::parse_scenarios(
        r#"
scenarios:
  - id: data-stall
    steps:
      - reply
      - login: jsmith Northwind2026!
      - cmd: TYPE I
      - cmd: PASV
      - data_connect
      - send: 'RETR /usr/lib/aarch64-linux-gnu/libcrypto.so.3\r\n'
      - reply
      - reply_within: 700000
      - eof: 5000
"#,
    );
    let transport = MemTransport::new();
    let target = scenario::Target {
        own_ip: OWN_IP.to_owned(),
    };
    let t = scenario::run(&file.scenarios[0], &transport, &target).await;
    let last: Vec<_> = t.events.iter().rev().take(3).rev().collect();
    assert_eq!(
        last[0].data,
        "150 Opening BINARY mode data connection for /usr/lib/aarch64-linux-gnu/libcrypto.so.3 (6302952 bytes).\\r\\n"
    );
    assert_eq!(last[1].data, "421 Data timeout. Reconnect. Sorry.\\r\\n");
    assert!(
        (599_000..=601_000).contains(&last[1].ms),
        "421 after {} ms",
        last[1].ms
    );
    assert_eq!(last[2].end, "eof");
}

/// vsftpd ends a session by shutting the socket down and then exiting; with input left unread,
/// the exit sends a RST 0.16 to 0.5 ms after the FIN (20 closes measured from inside the lab
/// network, `lab/out/rsh-proto-ftp/gapfine-ref.txt`), so a client that keeps reading sees the
/// FIN first. The engine must likewise end the stream while it still holds the socket, and
/// release it `close_release_us` later.
#[tokio::test(start_paused = true)]
async fn close_ends_the_stream_before_releasing_the_socket() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let t = MemTransport::new();
    assert_eq!(t.persona.timeouts.close_release_us, 300);
    let (client, server) = tokio::io::duplex(1 << 16);
    let conn = ConnInfo {
        peer: t.client_addr(),
        local: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 21),
        ..ConnInfo::for_test()
    };
    let task = tokio::spawn(serve_connection(
        server,
        conn,
        Arc::clone(&t.persona),
        Arc::clone(&t.services) as Arc<dyn rsh_proto_ftp::FtpHandler>,
        Arc::clone(&t.env) as Arc<dyn rsh_base::Env>,
    ));
    let (mut rd, mut wr) = tokio::io::split(client);
    let mut line = b"USER ".to_vec();
    line.extend(std::iter::repeat_n(b'a', 4996));
    line.extend_from_slice(b"\r\n");
    wr.write_all(&line).await.expect("write");
    let mut out = Vec::new();
    rd.read_to_end(&mut out).await.expect("read");
    let end_of_stream = tokio::time::Instant::now();
    assert_eq!(
        String::from_utf8_lossy(&out),
        "220 (vsFTPd 3.0.5)\r\n500 Input line too long.\r\n"
    );
    assert!(
        !task.is_finished(),
        "the engine still holds the socket when the client sees the end of the stream"
    );
    task.await.expect("no panic").expect("valid persona");
    assert!(end_of_stream.elapsed() >= std::time::Duration::from_micros(300));
}
