//! Replays of what was captured from Babelfish for PostgreSQL 5.4.0 against the captured
//! persona: the client's bytes of each recorded conversation go to the engine, and what it
//! sends back, and whether it keeps the connection, is compared with what the reference did.
//!
//! The recorded answers to statements come from the same captures, so their payloads prove
//! only that they are framed and chosen as recorded. Everything the engine builds itself —
//! pre-login, TLS carriage, login, errors, state statements, transactions, RPC handling,
//! limits and timeouts — is compared byte for byte.

mod common;

use std::collections::BTreeSet;
use std::io::{Read, Write};
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use common::{RustlsUpgrader, install_crypto, rules};
use rsh_base::{
    AuthDecision, AuthPolicy, BoxFuture, CapturedCredential, CapturedSecret, ConnInfo, Env, TestEnv,
};
use rsh_proto_tds::{
    EventLog, RecordedResponder, TdsPersona, TdsServices, TdsSummary, serve_connection,
};
use serde::Deserialize;
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
use tokio::task::JoinHandle;

#[derive(Debug, Deserialize)]
struct Capture {
    conversations: Vec<Conversation>,
}

#[derive(Debug, Deserialize)]
struct Conversation {
    name: String,
    #[serde(default)]
    server: String,
    events: Vec<Event>,
}

#[derive(Debug, Deserialize)]
struct Event {
    e: String,
    #[serde(default)]
    t: u64,
    #[serde(default)]
    hex: String,
    #[serde(default)]
    label: Option<String>,
    #[serde(default)]
    side: Option<String>,
    #[serde(default)]
    mode: Option<String>,
    #[serde(default)]
    handshake: Option<serde_json::Value>,
}

fn dir() -> String {
    format!(
        "{}/tests/fixtures/captured-babelfish-5.4.0",
        env!("CARGO_MANIFEST_DIR")
    )
}

fn read(name: &str) -> String {
    std::fs::read_to_string(format!("{}/{name}", dir())).expect("fixture readable")
}

fn capture(name: &str) -> Capture {
    serde_json::from_str(&read(&format!("captures/{name}.json"))).expect("capture parses")
}

fn persona_for(server: &str) -> TdsPersona {
    let file = match server {
        "sql-tls" => "persona-tls.yaml",
        "sql-tls-required" => "persona-tls-required.yaml",
        _ => "persona.yaml",
    };
    TdsPersona::from_yaml(&read(file)).expect("captured persona loads")
}

fn responder() -> Arc<RecordedResponder> {
    Arc::new(RecordedResponder::from_yaml(&read("exchanges.yaml")).expect("exchanges load"))
}

/// The account of the lab reference; names are not case sensitive there.
struct LabAuth;

impl AuthPolicy for LabAuth {
    fn check<'a>(
        &'a self,
        _conn: &'a ConnInfo,
        _service: &'a str,
        credential: &'a CapturedCredential,
    ) -> BoxFuture<'a, AuthDecision> {
        let password = match &credential.secret {
            CapturedSecret::Plaintext { password } => password.as_str(),
            _ => "",
        };
        let ok = credential
            .username
            .as_deref()
            .is_some_and(|u| u.eq_ignore_ascii_case("babelfish_user"))
            && password == "LabTds-2026";
        Box::pin(async move {
            if ok {
                AuthDecision::Accept {
                    principal: "babelfish_user".into(),
                }
            } else {
                AuthDecision::Reject
            }
        })
    }

    fn known_password(&self, _: &str, _: &str, _: Option<&str>) -> Option<String> {
        None
    }
}

fn unhex(text: &str) -> Vec<u8> {
    hex::decode(text).expect("hex")
}

/// `SELECT @@SPID`'s answer ends with `d1 04 <spid> <done>`: the session identifier the
/// reference gave that connection.
fn recorded_spid(c: &Conversation) -> Option<u16> {
    let mut asked = false;
    for e in &c.events {
        match e.e.as_str() {
            "send" => asked = e.label.as_deref() == Some("SELECT @@SPID"),
            "recv" if asked => {
                let b = unhex(&e.hex);
                let at = b.len().checked_sub(17)?;
                let value = u32::from_le_bytes(b.get(at..at + 4)?.try_into().ok()?);
                return u16::try_from(value).ok();
            }
            _ => {}
        }
    }
    None
}

/// The client address the reference named in its refusal of an empty password.
fn recorded_client_ip(c: &Conversation) -> Option<IpAddr> {
    let needle: Vec<u8> = "for host \""
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect();
    for e in c.events.iter().filter(|e| e.e == "recv") {
        let b = unhex(&e.hex);
        let Some(at) = b.windows(needle.len()).position(|w| w == needle) else {
            continue;
        };
        let units: Vec<u16> = b[at + needle.len()..]
            .chunks_exact(2)
            .map(|p| u16::from_le_bytes([p[0], p[1]]))
            .take_while(|&u| u != u16::from(b'"'))
            .collect();
        return String::from_utf16(&units).ok()?.parse().ok();
    }
    None
}

/// What one side of a replay saw.
#[derive(Default)]
struct Seen {
    bytes: Vec<u8>,
    closed: bool,
}

struct Replay {
    client: DuplexStream,
    server: JoinHandle<Result<TdsSummary, rsh_proto_tds::TdsError>>,
    log: Arc<EventLog>,
    seen: Seen,
    tls: Option<rustls::ClientConnection>,
    /// Whether what the server sends is TLS records.
    encrypted: bool,
    cert: Vec<u8>,
}

/// How long nothing has to arrive before the server is taken to be done. Virtual time: the
/// tests run with the clock paused.
const IDLE: Duration = Duration::from_millis(200);

impl Replay {
    fn start(c: &Conversation) -> Self {
        let mut persona = persona_for(&c.server);
        if let Some(spid) = recorded_spid(c) {
            persona.framing.spid_min = spid;
            persona.framing.spid_max = spid;
        }
        let tls = Arc::new(RustlsUpgrader::with_versions(&[], true));
        let cert = tls.cert_der.clone();
        let log = Arc::new(EventLog::new(10_000));
        let services = TdsServices::new(rules())
            .with_observer(log.clone())
            .with_auth_policy(Arc::new(LabAuth))
            .with_responder(responder())
            .with_tls(tls);
        let mut conn = ConnInfo::for_test();
        if let Some(ip) = recorded_client_ip(c) {
            conn.peer.set_ip(ip);
        }
        let env: Arc<dyn Env> = Arc::new(TestEnv::new(1_795_000_000, 11));
        let (client, server) = tokio::io::duplex(1 << 20);
        let server = tokio::spawn(serve_connection(
            server,
            conn,
            Arc::new(persona),
            Arc::new(services),
            env,
        ));
        Self {
            client,
            server,
            log,
            seen: Seen::default(),
            tls: None,
            encrypted: false,
            cert,
        }
    }

    /// Reads what arrives until nothing has for [`IDLE`], or the end of the stream.
    async fn collect(&mut self) -> Vec<u8> {
        let mut out = Vec::new();
        let mut buf = [0u8; 65536];
        while !self.seen.closed {
            match tokio::time::timeout(IDLE, self.client.read(&mut buf)).await {
                Err(_) => break,
                Ok(Ok(0) | Err(_)) => self.seen.closed = true,
                Ok(Ok(n)) => out.extend_from_slice(&buf[..n]),
            }
        }
        out
    }

    async fn settle(&mut self) {
        let raw = self.collect().await;
        match &mut self.tls {
            Some(tls) if self.encrypted => {
                let mut left = raw.as_slice();
                while !left.is_empty() {
                    tls.read_tls(&mut left).expect("record");
                    let state = tls.process_new_packets().expect("records decrypt");
                    let mut plain = vec![0; state.plaintext_bytes_to_read()];
                    tls.reader().read_exact(&mut plain).expect("plaintext");
                    self.seen.bytes.extend_from_slice(&plain);
                }
            }
            _ => self.seen.bytes.extend_from_slice(&raw),
        }
    }

    async fn write(&mut self, bytes: &[u8]) {
        // A server that has closed refuses the bytes; what it did then is compared.
        let _ = self.client.write_all(bytes).await;
        let _ = self.client.flush().await;
    }

    async fn send_encrypted(&mut self, plain: &[u8]) {
        let tls = self.tls.as_mut().expect("a TLS session");
        tls.writer().write_all(plain).expect("plaintext accepted");
        let mut wire = Vec::new();
        while tls.wants_write() {
            tls.write_tls(&mut wire).expect("records");
        }
        self.write(&wire).await;
    }

    /// The handshake inside pre-login packets. Returns the headers of the server's packets.
    async fn handshake(&mut self) -> Vec<[u8; 8]> {
        install_crypto();
        let mut roots = rustls::RootCertStore::empty();
        roots
            .add(rustls::pki_types::CertificateDer::from(self.cert.clone()))
            .expect("root");
        let cfg = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .expect("versions")
        .with_root_certificates(roots)
        .with_no_client_auth();
        let name = rustls::pki_types::ServerName::try_from("localhost").expect("name");
        let mut tls = rustls::ClientConnection::new(Arc::new(cfg), name).expect("client");
        let mut headers = Vec::new();
        let mut pending = Vec::new();
        loop {
            let mut wire = Vec::new();
            while tls.wants_write() {
                tls.write_tls(&mut wire).expect("records");
            }
            if !wire.is_empty() {
                let (packets, _) = rsh_proto_tds::codec::packet::frame(0x12, 0, &wire, 4096, 0, 1);
                self.write(&packets).await;
            }
            if !tls.is_handshaking() {
                break;
            }
            pending.extend(self.collect().await);
            assert!(!pending.is_empty(), "the server goes on with the handshake");
            while pending.len() >= 8 {
                let len = usize::from(u16::from_be_bytes([pending[2], pending[3]]));
                if pending.len() < len {
                    break;
                }
                headers.push(pending[..8].try_into().expect("eight bytes"));
                let mut body = &pending[8..len];
                while !body.is_empty() {
                    tls.read_tls(&mut body).expect("record");
                    tls.process_new_packets().expect("handshake");
                }
                pending.drain(..len);
            }
        }
        self.tls = Some(tls);
        self.encrypted = true;
        headers
    }
}

/// Server messages of a byte stream: each as its packets, so framing is compared too.
fn messages(mut bytes: &[u8]) -> Vec<String> {
    let mut out = Vec::new();
    let mut current = String::new();
    while bytes.len() >= 8 {
        let len = usize::from(u16::from_be_bytes([bytes[2], bytes[3]]));
        if len < 8 || bytes.len() < len {
            break;
        }
        current.push_str(&hex::encode(&bytes[..len]));
        current.push(' ');
        if bytes[1] & 1 != 0 {
            out.push(std::mem::take(&mut current));
        }
        bytes = &bytes[len..];
    }
    if !current.is_empty() || !bytes.is_empty() {
        out.push(current + &hex::encode(bytes));
    }
    out
}

/// What the reference did and what the engine did in one conversation.
struct Outcome {
    want: Seen,
    got: Seen,
    events: Vec<String>,
}

impl Outcome {
    fn differs(&self) -> Option<String> {
        let (want, got) = (messages(&self.want.bytes), messages(&self.got.bytes));
        let same_close = self.want.closed == self.got.closed;
        if want == got && same_close {
            return None;
        }
        let first = (0..want.len().max(got.len()))
            .find(|&i| want.get(i) != got.get(i))
            .map(|i| {
                let show = |m: Option<&String>| {
                    m.map_or("nothing".to_owned(), |m| m.chars().take(600).collect())
                };
                format!(
                    "message {i}\n  reference: {}\n  engine:    {}",
                    show(want.get(i)),
                    show(got.get(i))
                )
            })
            .unwrap_or_default();
        Some(format!(
            "closed: reference {}, engine {}; {} vs {} messages; {first}\n  events: {}",
            self.want.closed,
            self.got.closed,
            want.len(),
            got.len(),
            self.events.join(" | ")
        ))
    }
}

async fn replay(c: &Conversation) -> Outcome {
    let mut r = Replay::start(c);
    let mut want = Seen::default();
    // A server that ends its side after the client ended its own is answering the client.
    let mut client_left = false;
    for e in &c.events {
        match e.e.as_str() {
            "send" => {
                r.write(&unhex(&e.hex)).await;
                r.settle().await;
            }
            "send_clear" => {
                r.send_encrypted(&unhex(&e.hex)).await;
                if e.label.as_deref() == Some("login") && login_only(c) {
                    // The answer to the login, and all after it, is in clear.
                    r.encrypted = false;
                }
                r.settle().await;
            }
            "recv" | "recv_clear" => want.bytes.extend(unhex(&e.hex)),
            "tls" => {
                let headers = r.handshake().await;
                // Framing of the server's handshake packets as the reference had it.
                let recorded = e.handshake.as_ref().expect("handshake record");
                for packet in recorded.as_array().expect("list") {
                    if packet["dir"] == "s" {
                        for h in &headers {
                            assert_eq!(u64::from(h[0]), packet["packet_type"].as_u64().unwrap());
                            assert_eq!(u64::from(h[1]), packet["status"].as_u64().unwrap());
                            assert_eq!(u64::from(h[6]), packet["packet_id"].as_u64().unwrap());
                        }
                    }
                }
                assert!(!headers.is_empty(), "server handshake packets");
            }
            "close" => client_left = true,
            "eof" | "reset" if e.side.as_deref() == Some("client") => client_left = true,
            "eof" | "reset" => want.closed |= !client_left,
            _ => {}
        }
    }
    r.settle().await;
    let got = std::mem::take(&mut r.seen);
    // Whether the reference would have closed cannot be told once the client has left.
    if client_left && !want.closed {
        want.closed = got.closed;
    }
    drop(r.client);
    let _ = r.server.await;
    let events = r
        .log
        .events()
        .iter()
        .map(|e| {
            let mut s = format!("{:?}", e.kind);
            s.truncate(120);
            s
        })
        .collect();
    Outcome { want, got, events }
}

fn login_only(c: &Conversation) -> bool {
    c.events
        .iter()
        .any(|e| e.e == "tls" && e.mode.as_deref() == Some("login_only"))
}

/// Replays every conversation of the named captures. `differs` lists the conversations in
/// which the engine is known to do something else, with the reason: they must still differ,
/// so that the list stays true. `skipped` are not replayed at all.
async fn check(files: &[&str], differs: &[(&str, &str)], skipped: &[(&str, &str)]) {
    let mut failures = Vec::new();
    let mut compared = 0;
    let mut used = BTreeSet::new();
    for file in files {
        for c in &capture(file).conversations {
            if let Some((name, _)) = skipped.iter().find(|(n, _)| *n == c.name) {
                used.insert(*name);
                continue;
            }
            let outcome = replay(c).await;
            let known = differs.iter().find(|(n, _)| *n == c.name);
            match (outcome.differs(), known) {
                (Some(d), None) => failures.push(format!("{file}/{}: {d}", c.name)),
                (None, Some((name, why))) => {
                    failures.push(format!("{file}/{name} no longer differs ({why})"));
                }
                (Some(_), Some((name, _))) => {
                    used.insert(*name);
                }
                (None, None) => compared += 1,
            }
        }
    }
    for (name, _) in differs.iter().chain(skipped) {
        if !used.contains(name) && !failures.iter().any(|f| f.contains(name)) {
            failures.push(format!("{name} is listed but not in {files:?}"));
        }
    }
    assert!(
        failures.is_empty(),
        "{} of {} conversations are not as listed:\n{}",
        failures.len(),
        compared + failures.len(),
        failures.join("\n")
    );
    assert!(compared > 0, "something was compared");
}

#[tokio::test(start_paused = true)]
async fn prelogin() {
    check(&["prelogin"], &[], &[]).await;
}

#[tokio::test(start_paused = true)]
async fn login() {
    let chunked = "the reference cuts a large value into chunks at packet boundaries";
    check(
        &["login"],
        &[
            (
                "postgres_user",
                "that one name gets an error of its own from the reference",
            ),
            ("packet_size_512", chunked),
            ("packet_size_4095", chunked),
            ("packet_size_8000", chunked),
            ("packet_size_16384", chunked),
            ("packet_size_32767", chunked),
        ],
        &[],
    )
    .await;
}

#[tokio::test(start_paused = true)]
async fn statements() {
    check(&["session"], &[], &[]).await;
}

#[tokio::test(start_paused = true)]
async fn procedures_and_attention() {
    check(&["rpc", "attention"], &[], &[]).await;
}

#[tokio::test(start_paused = true)]
async fn malformed_and_out_of_place() {
    check(
        &["malformed", "stages", "recovery", "limits", "mars"],
        &[
            (
                "rpc_garbage",
                "the reference reads past the end of the message and names what it found there",
            ),
            (
                "prelogin_bad_offset_then_good",
                "after that one the reference answers the next pre-login with the version alone",
            ),
        ],
        &[],
    )
    .await;
}

#[tokio::test(start_paused = true)]
async fn tls() {
    // Which protocol versions are offered is the TLS upgrader's configuration.
    let unrecorded = "the client's TLS bytes of these attempts are not recorded";
    check(
        &["tls"],
        &[],
        &[
            ("tls_tls10", unrecorded),
            ("tls_tls11", unrecorded),
            ("tls_tls13", unrecorded),
        ],
    )
    .await;
}

#[tokio::test(start_paused = true)]
async fn real_clients() {
    check(
        &[
            "client_tsql",
            "client_tsql_71",
            "client_tsql_bad_password",
            "client_tsql_bad_database",
            "client_impacket",
            "client_impacket_bad_password",
            "client_impacket_windows_auth",
            "client_sqlcmd",
            "client_sqlcmd_query",
            "client_sqlcmd_bad_password",
            "client_pytds",
            "client_pyodbc",
            "client_nmap_scripts",
            "client_nmap_empty_password",
            "client_nmap_version",
        ],
        &[
            (
                "pytds#45",
                "the reference's transaction descriptors are PostgreSQL's transaction numbers",
            ),
            (
                "pyodbc#46",
                "a recorded answer does not depend on the values of the parameters",
            ),
        ],
        &[],
    )
    .await;
}

/// How long the reference waits before it gives up on a connection, and that a logged-in one
/// is left alone.
#[tokio::test(start_paused = true)]
async fn silence_before_and_after_login() {
    let mut checked = 0;
    for c in &capture("timeouts").conversations {
        let mut r = Replay::start(c);
        let mut closes_after = None;
        for e in &c.events {
            match e.e.as_str() {
                "send" => {
                    r.write(&unhex(&e.hex)).await;
                    r.settle().await;
                }
                "eof" | "reset" => closes_after = Some(Duration::from_millis(e.t)),
                _ => {}
            }
        }
        let started = tokio::time::Instant::now();
        let mut buf = [0u8; 1024];
        let closed = loop {
            match tokio::time::timeout(Duration::from_secs(75), r.client.read(&mut buf)).await {
                Err(_) => break false,
                Ok(Ok(0) | Err(_)) => break true,
                Ok(Ok(_)) => {}
            }
        };
        match closes_after {
            Some(after) => {
                assert!(closed, "{}: the reference closes after {after:?}", c.name);
                let waited = started.elapsed();
                assert!(
                    waited > after - Duration::from_secs(2)
                        && waited < after + Duration::from_secs(2),
                    "{}: reference {after:?}, engine {waited:?}",
                    c.name
                );
            }
            None => assert!(!closed, "{}: the reference keeps the connection", c.name),
        }
        checked += 1;
    }
    assert!(checked >= 6, "{checked}");
}
