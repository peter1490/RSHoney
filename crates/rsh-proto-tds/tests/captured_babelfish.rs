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
use rsh_proto_tds::codec::token::{Token, decode_stream};
use rsh_proto_tds::{
    EventLog, RecordedResponder, ResponseSource, TdsEventKind, TdsPersona, TdsServices, TdsSummary,
    serve_connection,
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

/// A stream with the descriptors of its transaction changes blanked: the reference numbers
/// transactions as PostgreSQL does.
fn without_transaction_numbers(mut bytes: Vec<u8>) -> Vec<u8> {
    // ENVCHANGE, its length (11), the kind, then an eight-byte new or old value.
    for i in 0..bytes.len().saturating_sub(13) {
        if bytes[i] == 0xE3 && bytes[i + 1] == 11 && bytes[i + 2] == 0 {
            let at = match bytes[i + 3] {
                8 if bytes[i + 4] == 8 => i + 5,
                9 | 10 if bytes[i + 4] == 0 && bytes[i + 5] == 8 => i + 6,
                _ => continue,
            };
            bytes[at..at + 8].fill(0);
        }
    }
    bytes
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
        Self::start_with(c, responder())
    }

    fn start_with(c: &Conversation, responder: Arc<RecordedResponder>) -> Self {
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
            .with_responder(responder)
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
    let mut got = std::mem::take(&mut r.seen);
    want.bytes = without_transaction_numbers(want.bytes);
    got.bytes = without_transaction_numbers(got.bytes);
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

/// One token, told briefly.
fn brief(token: &Token) -> String {
    match token {
        Token::Error(m) => format!("ERROR {} {:?}", m.number, m.message),
        Token::Info(m) => format!("INFO {} {:?}", m.number, m.message),
        Token::Done {
            token,
            status,
            curcmd,
            rowcount,
        } => format!("DONE{token:02X} {status} {curcmd} {rowcount}"),
        Token::Row { values, .. } => format!(
            "ROW {}",
            values
                .iter()
                .map(|v| hex::encode(&v.data))
                .collect::<Vec<_>>()
                .join(",")
        ),
        Token::EnvChange { ty, .. } => format!("ENVCHANGE {ty}"),
        other => {
            let mut s = format!("{other:?}");
            s.truncate(60);
            s
        }
    }
}

/// The tokens of one message, or its bytes when it is not a token stream (pre-login).
fn told(message: &str) -> Vec<String> {
    let payload: Vec<u8> = message
        .split_whitespace()
        .flat_map(|packet| unhex(packet).into_iter().skip(8))
        .collect();
    for version in [0x7400_0004, 0x7100_0001] {
        let decoded = decode_stream(&payload, version, 10_000);
        if decoded.error.is_none() {
            return decoded.tokens.iter().map(brief).collect();
        }
    }
    vec![format!("bytes {}", hex::encode(payload))]
}

/// What only the reference sent and what only the engine sent in one differing message.
fn tell(reference: Option<&String>, engine: Option<&String>) -> String {
    let (a, b) = (
        reference.map(|m| told(m)).unwrap_or_default(),
        engine.map(|m| told(m)).unwrap_or_default(),
    );
    if a == b {
        return "the same tokens, cut into packets or chunks otherwise".to_owned();
    }
    let head = a.iter().zip(&b).take_while(|(x, y)| x == y).count();
    let tail = a[head..]
        .iter()
        .rev()
        .zip(b[head..].iter().rev())
        .take_while(|(x, y)| x == y)
        .count();
    format!(
        "reference [{}] engine [{}]",
        a[head..a.len() - tail].join("; "),
        b[head..b.len() - tail].join("; ")
    )
}

/// What of a message does not depend on the moment it was asked: everything but rows and the
/// `DONE` tokens that count them.
fn lasting(message: Option<&String>) -> Vec<String> {
    message
        .map(|m| told(m))
        .unwrap_or_default()
        .into_iter()
        .filter(|t| !t.starts_with("ROW") && !t.starts_with("DONE"))
        .collect()
}

/// Every way a replay differs, one line each. In the messages listed in `moment` only what
/// does not depend on the moment has to agree.
fn difference(outcome: &Outcome, moment: &[usize]) -> Vec<String> {
    let (want, got) = (messages(&outcome.want.bytes), messages(&outcome.got.bytes));
    let mut lines = Vec::new();
    if outcome.want.closed != outcome.got.closed {
        lines.push(format!(
            "closed: reference {}, engine {}",
            outcome.want.closed, outcome.got.closed
        ));
    }
    for i in 0..want.len().max(got.len()) {
        if want.get(i) == got.get(i) {
            continue;
        }
        if moment.contains(&i) && lasting(want.get(i)) == lasting(got.get(i)) {
            lines.push(format!("message {i}: rows of the moment"));
        } else {
            lines.push(format!("message {i}: {}", tell(want.get(i), got.get(i))));
        }
    }
    lines
}

/// A conversation in which the engine is known to do something else than the reference: the
/// reason, and every line of the difference. A change of either side shows.
struct Known {
    name: &'static str,
    why: &'static str,
    lines: &'static [&'static str],
    /// Messages whose rows hold dates or running sessions of the moment they were captured.
    moment: &'static [usize],
}

/// Replays every conversation of the named captures. `differs` lists the conversations in
/// which the engine is known to do something else: they must differ in exactly the listed
/// way. `skipped` are not replayed at all.
async fn check(files: &[&str], differs: &[Known], skipped: &[(&str, &str)]) {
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
            let known = differs.iter().find(|k| k.name == c.name);
            match (outcome.differs(), known) {
                (Some(_), None) => failures.push(format!(
                    "{file}/{}: {:#?}",
                    c.name,
                    difference(&outcome, &[])
                )),
                (None, Some(k)) => {
                    failures.push(format!("{file}/{} no longer differs ({})", k.name, k.why));
                }
                (Some(_), Some(k)) => {
                    used.insert(k.name);
                    let lines = difference(&outcome, k.moment);
                    if lines != k.lines {
                        failures.push(format!(
                            "{file}/{} differs otherwise than listed: {lines:#?}",
                            k.name
                        ));
                    }
                }
                (None, None) => compared += 1,
            }
        }
    }
    for name in differs
        .iter()
        .map(|k| &k.name)
        .chain(skipped.iter().map(|(n, _)| n))
    {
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
    let chunked = |name| Known {
        name,
        why: "the reference cuts a large value into chunks at packet boundaries",
        lines: &["message 2: the same tokens, cut into packets or chunks otherwise"],
        moment: &[],
    };
    check(
        &["login"],
        &[
            Known {
                name: "postgres_user",
                why: "that one name gets an error of its own from the reference",
                lines: &[concat!(
                    r#"message 1: reference [ERROR 33557097 "could not find default database for "#,
                    r#"user \"postgres\""] engine [ERROR 18456 "Login failed for user \"postgres\""]"#
                )],
                moment: &[],
            },
            chunked("packet_size_512"),
            chunked("packet_size_4095"),
            chunked("packet_size_8000"),
            chunked("packet_size_16384"),
            chunked("packet_size_32767"),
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
            Known {
                name: "rpc_garbage",
                why: "the reference reads past the end of the message and names what it found there",
                lines: &[concat!(
                    r#"message 2: reference [ERROR 8009 "The incoming tabular data stream (TDS) "#,
                    r#"remote procedure call (RPC) protocol stream is incorrect. Parameter 1 "#,
                    r#"(\"\u{302}\"): Data type 0x83 is unknown."] engine [ERROR 16903 "The "#,
                    r#"minimum number of parameters should be 1"]"#
                )],
                moment: &[],
            },
            Known {
                name: "prelogin_bad_offset_then_good",
                why: "after that one the reference answers the next pre-login with the version alone",
                lines: &[
                    "closed: reference true, engine false",
                    "message 0: reference [bytes 0000060006ff0c0007d00000] engine []",
                ],
                moment: &[],
            },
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
            "client_nmap798_scripts",
        ],
        &[Known {
            name: "pyodbc#46",
            why: "a recorded answer does not depend on the values of the parameters",
            // The shipment of parameter 2 was asked for; the one recorded is that of 1.
            lines: &[concat!(
                "message 13: reference [ROW 02000000,4e00570054002d0032003000320036002d003000330031",
                "003300,48006100720062006f0075007200200046006f006f006400730020004c0074006400,69006e",
                "0020007400720061006e00730069007400,0cb400001016e800] engine [ROW 01000000,4e005700",
                "54002d0032003000320036002d003000330031003200,4b00650073007400720065006c0020004100",
                "6e0061006c0079007400690063007300,640065006c00690076006500720065006400,0bb40000e074",
                "9b00]"
            )],
            moment: &[],
        }],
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

#[tokio::test(start_paused = true)]
async fn statement_procedures() {
    check(&["rpc_statement"], &[], &[]).await;
}

#[tokio::test(start_paused = true)]
async fn login_names() {
    check(&["folding"], &[], &[]).await;
}

#[tokio::test(start_paused = true)]
async fn transaction_manager() {
    let why = "after a savepoint name of an odd number of bytes the reference gives up later";
    check(
        &["tm"],
        &[
            Known {
                name: "tm_odd_names",
                why,
                lines: &[
                    "closed: reference true, engine false",
                    concat!(
                        "message 5: reference [] engine [ColMetadata { columns: Some([ColumnDef { ",
                        "user_type: 0, flags; ROW 01000000; DONEFD 16 193 1]"
                    ),
                ],
                moment: &[],
            },
            Known {
                name: "tm_after_odd_name",
                why,
                lines: &[
                    "closed: reference true, engine false",
                    "message 4: reference [] engine [DONEFD 1 2 0; ENVCHANGE 9; DONEFD 0 213 0]",
                ],
                moment: &[],
            },
        ],
        &[],
    )
    .await;
}

#[tokio::test(start_paused = true)]
async fn errors_in_a_transaction() {
    check(&["txn_errors"], &[], &[]).await;
}

#[tokio::test(start_paused = true)]
async fn set_statements() {
    check(&["set_more"], &[], &[]).await;
}

/// What the generic rules of the descriptor claim, held to the reference: every statement of
/// these is answered as recorded, by an exchange or by a rule.
#[tokio::test(start_paused = true)]
async fn generic_rules() {
    /// The persona's miss, as the engine's side of a line.
    macro_rules! miss {
        () => {
            concat!(
                r#"engine [ERROR 33557097 "syntax error near '<EOF>' at line 1 and character "#,
                r#"position 0""#
            )
        };
    }
    /// A national string literal: its column is typed by its length, so no rule.
    macro_rules! national {
        ($message:literal, $row:literal) => {
            concat!(
                "message ",
                $message,
                ": reference [ColMetadata { columns: Some([ColumnDef { user_type: 0, flags; ROW ",
                $row,
                "; DONEFD 16 193 1] ",
                miss!(),
                "; DONEFD 2 2 0]"
            )
        };
    }
    /// A name no rule claims anything about.
    macro_rules! unclaimed {
        ($message:literal, $what:literal) => {
            concat!(
                "message ",
                $message,
                r#": reference [ERROR 33557097 ""#,
                $what,
                r#""] "#,
                miss!(),
                "]"
            )
        };
    }
    check(
        &["generic"],
        &[
            Known {
                name: "generic_northwind",
                why: "a national string literal has no rule, and no rule speaks of a \
                      procedure the server has",
                lines: &[
                    national!("27", "610062006300"),
                    national!("28", ""),
                    national!("29", "480065006c006c006f00200057006f0072006c006400"),
                    // The server has `sp_helptext`, and still says this of this call.
                    unclaimed!("40", "procedure sys.sp_helptext(unknown) does not exist"),
                ],
                moment: &[],
            },
            // By design: nothing is said to be missing of a catalog schema, of another
            // database's catalog or of a name of three parts.
            Known {
                name: "unclaimed",
                why: "no rule calls a catalog name or a three-part name missing",
                lines: &[
                    unclaimed!("2", r#"relation \"sys.nope5\" does not exist"#),
                    unclaimed!("3", r#"relation \"information_schema_tsql.nope5\" does not exist"#),
                    unclaimed!("4", r#"relation \"master_dbo.sysnope5\" does not exist"#),
                    unclaimed!(
                        "5",
                        r#"database \"a5\" does not exist. Make sure that the name is entered correctly."#
                    ),
                    unclaimed!("6", r#"relation \"master_dbo.nope5\" does not exist"#),
                    unclaimed!(
                        "7",
                        r#"database \"a5\" does not exist. Make sure that the name is entered correctly."#
                    ),
                ],
                moment: &[],
            },
        ],
        &[],
    )
    .await;
}

/// Each word of T-SQL and PostgreSQL alone, with an argument and after `SELECT`.
#[tokio::test(start_paused = true)]
async fn words_as_statements() {
    check(&["words"], &[], &[]).await;
}

#[tokio::test(start_paused = true)]
async fn system_procedures() {
    check(
        &["procedures"],
        &[Known {
            name: "procedures_master",
            why: "sp_helpdb names dates and sp_who running sessions; a large value is cut \
                  into chunks",
            lines: &[
                "message 42: rows of the moment",
                "message 50: the same tokens, cut into packets or chunks otherwise",
                "message 90: rows of the moment",
            ],
            moment: &[42, 90],
        }],
        &[],
    )
    .await;
}

#[tokio::test(start_paused = true)]
async fn catalog_views() {
    let chunked = |name, lines| Known {
        name,
        why: "the reference cuts a large value into chunks at packet boundaries",
        lines,
        moment: &[],
    };
    check(
        &["views", "catalog_names"],
        &[
            chunked(
                "views_master",
                &["message 5: the same tokens, cut into packets or chunks otherwise"],
            ),
            chunked(
                "catalog_names",
                &["message 2: the same tokens, cut into packets or chunks otherwise"],
            ),
        ],
        &[],
    )
    .await;
}

#[tokio::test(start_paused = true)]
async fn long_values() {
    check(&["long"], &[], &[]).await;
}

#[tokio::test(start_paused = true)]
async fn protocol_corners() {
    check(&["protocol"], &[], &[]).await;
}

/// Bytes recorded from one protocol version are no answer to a client of another: an exchange
/// that replays bytes says from which version on it holds.
#[test]
fn recorded_bytes_name_their_protocol_version() {
    let text = read("exchanges.yaml");
    let mut raw = 0;
    for exchange in text.split("\n  - name: ").skip(1) {
        if exchange.contains("- raw:") {
            raw += 1;
            assert!(
                exchange.contains("\n    min_tds_version: 0x72000000\n"),
                "{}",
                exchange.lines().next().unwrap_or_default()
            );
        }
    }
    assert!(raw > 0, "there are recorded bytes to check");
}

/// The descriptor's generic rules: name and YAML of every exchange marked as a miss.
fn generic_rule_blocks() -> Vec<(String, String)> {
    read("exchanges.yaml")
        .split("\n  - name: ")
        .skip(1)
        .filter(|block| block.trim_end().ends_with("source: miss"))
        .map(|block| {
            let name = block.lines().next().unwrap_or_default().to_owned();
            (name, block.trim_end().to_owned())
        })
        .collect()
}

/// The rules without a single recorded answer beside them.
fn rules_alone() -> Arc<RecordedResponder> {
    let text = read("exchanges.yaml");
    let mut rules = text
        .split("\n  - name: ")
        .next()
        .unwrap_or_default()
        .to_owned();
    for (_, block) in generic_rule_blocks() {
        rules.push_str("\n  - name: ");
        rules.push_str(&block);
    }
    rules.push('\n');
    Arc::new(RecordedResponder::from_yaml(&rules).expect("the rules load"))
}

/// The rule that answered what was sent after the first `from` events, when a rule did.
fn rule_of(log: &EventLog, from: usize) -> Option<String> {
    log.events().iter().skip(from).find_map(|e| match &e.kind {
        TdsEventKind::Batch { answer, .. } if answer.source == ResponseSource::Miss => {
            answer.rule.clone()
        }
        _ => None,
    })
}

/// Each rule that says something of its own says, of at least one statement captured from
/// the reference, exactly what the reference said, with no recorded answer beside it. (Where
/// a rule would say something else of a captured statement, the statement's own exchange goes
/// first: the replays of the same captures with the whole descriptor hold that.)
#[tokio::test(start_paused = true)]
async fn each_generic_rule_says_what_the_reference_said() {
    let responder = rules_alone();
    let mut agreed = BTreeSet::new();
    for file in ["session", "words", "generic", "procedures", "set_more"] {
        for c in &capture(file).conversations {
            let mut r = Replay::start_with(c, responder.clone());
            // The batch waiting for its judgement: where its reply and its events begin.
            let mut asked: Option<(usize, usize)> = None;
            let mut want = Vec::new();
            let mut events = c.events.iter().peekable();
            while let Some(e) = events.next() {
                if e.e == "send" {
                    let bytes = unhex(&e.hex);
                    asked = (bytes.first() == Some(&0x01))
                        .then(|| (r.seen.bytes.len(), r.log.events().len()));
                    want.clear();
                    r.write(&bytes).await;
                    r.settle().await;
                } else if e.e == "recv" {
                    want.extend(unhex(&e.hex));
                }
                if events.peek().is_none_or(|next| next.e == "send")
                    && let Some((from, logged)) = asked.take()
                    && let Some(rule) = rule_of(&r.log, logged)
                {
                    let first = |b: &[u8]| {
                        messages(&without_transaction_numbers(b.to_vec()))
                            .first()
                            .map(|m| told(m))
                    };
                    if first(&r.seen.bytes[from..]) == first(&want) {
                        agreed.insert(rule);
                    }
                }
            }
        }
    }
    // The rules that claim nothing answer as a statement nothing knows is answered.
    let speaking: BTreeSet<String> = generic_rule_blocks()
        .into_iter()
        .filter(|(_, block)| !block.contains("at line 1 and character position 0\""))
        .map(|(name, _)| name)
        .collect();
    assert!(speaking.len() > 20, "{speaking:?}");
    let unproven: Vec<&String> = speaking.difference(&agreed).collect();
    assert!(unproven.is_empty(), "no captured input shows {unproven:?}");
}
