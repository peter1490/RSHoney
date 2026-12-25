//! Shared test harness: fixtures, an in-memory raw client written independently of the crate's
//! encoder, test doubles for credentials and TLS.
#![allow(dead_code)]

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use rsh_base::{
    AuthDecision, AuthPolicy, BoxFuture, BoxedIo, CapturedCredential, CapturedSecret, ConnInfo,
    Env, TestEnv, TlsSummary, TlsUpgrader, UpgradeError,
};
use rsh_proto_mysql::{
    EventLog, MemoryUploadSink, MyError, MyEvent, MyEventKind, MyPersona, MyServices, MySummary,
    RecordedResponder, serve_connection,
};
use sha1::{Digest, Sha1};
use sha2::Sha256;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream};
use tokio::task::JoinHandle;

pub const HEADER: &str = "# UNVERIFIED — not captured from a reference system";

pub fn fixture(name: &str) -> String {
    let path = format!(
        "{}/tests/fixtures/illustrative-{name}.yaml",
        env!("CARGO_MANIFEST_DIR")
    );
    let text = std::fs::read_to_string(&path).expect("fixture readable");
    assert!(
        text.starts_with(HEADER),
        "fixture {path} must carry the UNVERIFIED header"
    );
    text
}

pub fn persona(name: &str) -> MyPersona {
    let p: MyPersona = serde_yaml_ng::from_str(&fixture(name)).expect("persona parses");
    p.validate().expect("persona validates");
    p
}

pub fn alpha() -> MyPersona {
    persona("mysql-alpha")
}

pub fn beta() -> MyPersona {
    persona("mysql-beta")
}

pub fn responder() -> RecordedResponder {
    RecordedResponder::from_yaml(&fixture("mysql-exchanges")).expect("descriptor loads")
}

// ------------------------------------------------------------------------------------------
// Credentials
// ------------------------------------------------------------------------------------------

/// Honey accounts: user → password. Accepts a clear password that matches, and any
/// challenge-response for a known user (the engine verifies those itself).
#[derive(Clone, Debug, Default)]
pub struct Honey(pub BTreeMap<String, String>);

impl Honey {
    pub fn with(pairs: &[(&str, &str)]) -> Self {
        Self(
            pairs
                .iter()
                .map(|(u, p)| ((*u).to_owned(), (*p).to_owned()))
                .collect(),
        )
    }
}

impl AuthPolicy for Honey {
    fn check<'a>(
        &'a self,
        _conn: &'a ConnInfo,
        _service: &'a str,
        c: &'a CapturedCredential,
    ) -> BoxFuture<'a, AuthDecision> {
        let user = c.username.clone().unwrap_or_default();
        let d = match (&c.secret, self.0.get(&user)) {
            (CapturedSecret::Plaintext { password }, Some(p)) if p == password => {
                AuthDecision::Accept { principal: user }
            }
            (CapturedSecret::ChallengeResponse { .. }, Some(_)) => {
                AuthDecision::Accept { principal: user }
            }
            _ => AuthDecision::Reject,
        };
        Box::pin(async move { d })
    }

    fn known_password(
        &self,
        _service: &str,
        username: &str,
        _domain: Option<&str>,
    ) -> Option<String> {
        self.0.get(username).cloned()
    }
}

pub fn default_honey() -> Honey {
    Honey::with(&[
        ("admin", "s3cret"),
        ("legacy", "oldpass"),
        ("clearuser", "clearpw"),
        ("shauser", "sha-pw"),
        ("modern", "m0dern"),
        ("nopw", ""),
    ])
}

// ------------------------------------------------------------------------------------------
// Harness
// ------------------------------------------------------------------------------------------

pub struct Harness {
    pub client: DuplexStream,
    pub task: JoinHandle<Result<MySummary, MyError>>,
    pub log: EventLog,
    pub sink: MemoryUploadSink,
    pub env: Arc<TestEnv>,
}

pub struct Opts {
    pub persona: MyPersona,
    pub services: Option<MyServices>,
    pub honey: Honey,
    pub tls: Option<Arc<dyn TlsUpgrader>>,
    pub conn: ConnInfo,
}

impl Opts {
    pub fn new(persona: MyPersona) -> Self {
        Self {
            persona,
            services: None,
            honey: default_honey(),
            tls: None,
            conn: ConnInfo::for_test(),
        }
    }
}

pub fn services(opts_services: Option<MyServices>) -> MyServices {
    opts_services.unwrap_or_else(|| MyServices::new(Arc::new(responder())))
}

pub fn start(opts: Opts) -> Harness {
    let (client, server) = tokio::io::duplex(1 << 20);
    let log = EventLog::new(10_000);
    let sink = MemoryUploadSink::new(1 << 20);
    let env = Arc::new(TestEnv::new(1_767_225_600, 7));
    let mut services = services(opts.services)
        .with_observer(Arc::new(log.clone()))
        .with_upload_sink(Arc::new(sink.clone()))
        .with_auth_policy(Arc::new(opts.honey));
    if let Some(t) = opts.tls {
        services = services.with_tls(t);
    }
    let persona = Arc::new(opts.persona);
    let env2: Arc<dyn Env> = env.clone();
    let task = tokio::spawn(serve_connection(
        server,
        opts.conn,
        persona,
        Arc::new(services),
        env2,
    ));
    Harness {
        client,
        task,
        log,
        sink,
        env,
    }
}

pub async fn finish(h: Harness) -> (MySummary, Vec<MyEvent>) {
    let Harness {
        client, task, log, ..
    } = h;
    finish_parts(client, task, log).await
}

/// Closes `client` and waits for the engine.
pub async fn finish_parts<S: AsyncWrite + Unpin>(
    mut client: S,
    task: JoinHandle<Result<MySummary, MyError>>,
    log: EventLog,
) -> (MySummary, Vec<MyEvent>) {
    let _ = client.shutdown().await;
    drop(client);
    let s = tokio::time::timeout(Duration::from_secs(20), task)
        .await
        .expect("engine ends")
        .expect("no panic")
        .expect("persona valid");
    (s, log.events())
}

pub fn kinds(ev: &[MyEvent]) -> Vec<&MyEventKind> {
    ev.iter().map(|e| &e.kind).collect()
}

// ------------------------------------------------------------------------------------------
// Raw protocol (independent of the crate's encoder)
// ------------------------------------------------------------------------------------------

pub mod cap {
    pub const LONG_PASSWORD: u32 = 1;
    pub const FOUND_ROWS: u32 = 2;
    pub const LONG_FLAG: u32 = 4;
    pub const CONNECT_WITH_DB: u32 = 8;
    pub const COMPRESS: u32 = 32;
    pub const LOCAL_FILES: u32 = 128;
    pub const PROTOCOL_41: u32 = 512;
    pub const INTERACTIVE: u32 = 1024;
    pub const SSL: u32 = 2048;
    pub const TRANSACTIONS: u32 = 8192;
    pub const SECURE_CONNECTION: u32 = 32768;
    pub const MULTI_STATEMENTS: u32 = 1 << 16;
    pub const MULTI_RESULTS: u32 = 1 << 17;
    pub const PS_MULTI_RESULTS: u32 = 1 << 18;
    pub const PLUGIN_AUTH: u32 = 1 << 19;
    pub const CONNECT_ATTRS: u32 = 1 << 20;
    pub const LENENC_DATA: u32 = 1 << 21;
    pub const SESSION_TRACK: u32 = 1 << 23;
    pub const DEPRECATE_EOF: u32 = 1 << 24;
    pub const QUERY_ATTRIBUTES: u32 = 1 << 27;
    /// What the tests' raw client sends by default.
    pub const BASE: u32 = LONG_PASSWORD
        | LONG_FLAG
        | PROTOCOL_41
        | TRANSACTIONS
        | SECURE_CONNECTION
        | MULTI_RESULTS
        | PS_MULTI_RESULTS
        | PLUGIN_AUTH
        | CONNECT_ATTRS
        | LENENC_DATA;
}

pub fn lenenc(out: &mut Vec<u8>, v: u64) {
    if v < 251 {
        out.push(v as u8);
    } else if v < 1 << 16 {
        out.push(0xfc);
        out.extend_from_slice(&(v as u16).to_le_bytes());
    } else if v < 1 << 24 {
        out.push(0xfd);
        out.extend_from_slice(&(v as u32).to_le_bytes()[..3]);
    } else {
        out.push(0xfe);
        out.extend_from_slice(&v.to_le_bytes());
    }
}

pub fn lenenc_str(out: &mut Vec<u8>, b: &[u8]) {
    lenenc(out, b.len() as u64);
    out.extend_from_slice(b);
}

/// Reads a length-encoded integer at `*i` (`None` for the NULL marker 0xFB).
pub fn read_lenenc(b: &[u8], i: &mut usize) -> Option<u64> {
    let first = b[*i];
    *i += 1;
    match first {
        0xfb => None,
        0xfc => {
            let v = u16::from_le_bytes([b[*i], b[*i + 1]]) as u64;
            *i += 2;
            Some(v)
        }
        0xfd => {
            let v = u32::from_le_bytes([b[*i], b[*i + 1], b[*i + 2], 0]) as u64;
            *i += 3;
            Some(v)
        }
        0xfe => {
            let v = u64::from_le_bytes(b[*i..*i + 8].try_into().unwrap());
            *i += 8;
            Some(v)
        }
        v => Some(v as u64),
    }
}

pub fn read_lenenc_str(b: &[u8], i: &mut usize) -> Option<Vec<u8>> {
    let n = read_lenenc(b, i)? as usize;
    let v = b[*i..*i + n].to_vec();
    *i += n;
    Some(v)
}

/// A raw client over any stream: framing with sequence numbers.
pub struct Raw<S> {
    pub s: S,
    pub seq: u8,
}

impl<S: AsyncRead + AsyncWrite + Unpin> Raw<S> {
    pub fn new(s: S) -> Self {
        Self { s, seq: 0 }
    }

    /// Writes one packet with the current sequence number.
    pub async fn write(&mut self, payload: &[u8]) {
        let mut v = (payload.len() as u32).to_le_bytes()[..3].to_vec();
        v.push(self.seq);
        self.seq = self.seq.wrapping_add(1);
        v.extend_from_slice(payload);
        self.s.write_all(&v).await.expect("write");
        self.s.flush().await.expect("flush");
    }

    /// Starts a command: sequence 0.
    pub async fn command(&mut self, payload: &[u8]) {
        self.seq = 0;
        self.write(payload).await;
    }

    /// Reads one packet: (sequence, payload). `None` at end of stream.
    pub async fn read(&mut self) -> Option<(u8, Vec<u8>)> {
        self.read_within(Duration::from_secs(10)).await
    }

    /// As [`Raw::read`], with an explicit guard (paused-time tests).
    pub async fn read_within(&mut self, guard: Duration) -> Option<(u8, Vec<u8>)> {
        let r = tokio::time::timeout(guard, async {
            let mut h = [0u8; 4];
            self.s.read_exact(&mut h).await.ok()?;
            let len = u32::from_le_bytes([h[0], h[1], h[2], 0]) as usize;
            let mut body = vec![0u8; len];
            self.s.read_exact(&mut body).await.ok()?;
            Some((h[3], body))
        })
        .await
        .expect("server answered in time");
        if let Some((seq, _)) = &r {
            self.seq = seq.wrapping_add(1);
        }
        r
    }

    pub async fn read_payload(&mut self) -> Vec<u8> {
        self.read().await.expect("a packet").1
    }

    /// Reads everything until the server closes.
    pub async fn until_close(&mut self, guard: Duration) -> Vec<u8> {
        let mut v = Vec::new();
        let r = tokio::time::timeout(guard, self.s.read_to_end(&mut v)).await;
        assert!(r.is_ok(), "server did not close within {guard:?}");
        v
    }
}

/// A parsed greeting (classic layout of the fixtures).
#[derive(Clone, Debug)]
pub struct Greeting {
    pub version: String,
    pub conn_id: u32,
    pub scramble: Vec<u8>,
    pub caps: u32,
    pub charset: u8,
    pub status: u16,
    pub plugin: String,
}

pub fn parse_greeting(p: &[u8]) -> Greeting {
    assert_eq!(p[0], 10, "protocol version");
    let end = 1 + p[1..].iter().position(|&b| b == 0).unwrap();
    let version = String::from_utf8_lossy(&p[1..end]).into_owned();
    let mut i = end + 1;
    let conn_id = u32::from_le_bytes(p[i..i + 4].try_into().unwrap());
    i += 4;
    let mut scramble = p[i..i + 8].to_vec();
    i += 9;
    let low = u16::from_le_bytes([p[i], p[i + 1]]) as u32;
    i += 2;
    let charset = p[i];
    i += 1;
    let status = u16::from_le_bytes([p[i], p[i + 1]]);
    i += 2;
    let high = u16::from_le_bytes([p[i], p[i + 1]]) as u32;
    i += 2;
    let len = p[i] as usize;
    i += 1 + 10;
    let part2 = (len.saturating_sub(8)).max(13);
    scramble.extend_from_slice(&p[i..i + part2 - 1]);
    i += part2;
    let pend = i + p[i..].iter().position(|&b| b == 0).unwrap();
    let plugin = String::from_utf8_lossy(&p[i..pend]).into_owned();
    Greeting {
        version,
        conn_id,
        scramble,
        caps: low | (high << 16),
        charset,
        status,
        plugin,
    }
}

pub struct Hello<'a> {
    pub caps: u32,
    pub user: &'a str,
    pub auth: Vec<u8>,
    pub db: Option<&'a str>,
    pub plugin: Option<&'a str>,
    pub attrs: Vec<(&'a str, &'a str)>,
}

pub fn handshake_response(h: &Hello<'_>) -> Vec<u8> {
    let mut caps = h.caps;
    if h.db.is_some() {
        caps |= cap::CONNECT_WITH_DB;
    }
    let mut p = Vec::new();
    p.extend_from_slice(&caps.to_le_bytes());
    p.extend_from_slice(&(1u32 << 24).to_le_bytes());
    p.push(45);
    p.extend_from_slice(&[0u8; 23]);
    p.extend_from_slice(h.user.as_bytes());
    p.push(0);
    if caps & cap::LENENC_DATA != 0 {
        lenenc_str(&mut p, &h.auth);
    } else {
        p.push(h.auth.len() as u8);
        p.extend_from_slice(&h.auth);
    }
    if let Some(db) = h.db {
        p.extend_from_slice(db.as_bytes());
        p.push(0);
    }
    if caps & cap::PLUGIN_AUTH != 0 {
        p.extend_from_slice(h.plugin.unwrap_or("").as_bytes());
        p.push(0);
    }
    if caps & cap::CONNECT_ATTRS != 0 {
        let mut a = Vec::new();
        for (k, v) in &h.attrs {
            lenenc_str(&mut a, k.as_bytes());
            lenenc_str(&mut a, v.as_bytes());
        }
        lenenc_str(&mut p, &a);
    }
    p
}

pub fn ssl_request(caps: u32) -> Vec<u8> {
    let mut p = Vec::new();
    p.extend_from_slice(&(caps | cap::SSL).to_le_bytes());
    p.extend_from_slice(&(1u32 << 24).to_le_bytes());
    p.push(45);
    p.extend_from_slice(&[0u8; 23]);
    p
}

/// `SHA1(pw) XOR SHA1(scramble ‖ SHA1(SHA1(pw)))`.
pub fn native(pw: &str, scramble: &[u8]) -> Vec<u8> {
    if pw.is_empty() {
        return Vec::new();
    }
    let a = Sha1::digest(pw.as_bytes());
    let b = Sha1::digest(a);
    let mut h = Sha1::new();
    h.update(scramble);
    h.update(b);
    let c = h.finalize();
    a.iter().zip(c.iter()).map(|(x, y)| x ^ y).collect()
}

/// `SHA256(pw) XOR SHA256(SHA256(SHA256(pw)) ‖ scramble)`.
pub fn sha2_scramble(pw: &str, scramble: &[u8]) -> Vec<u8> {
    if pw.is_empty() {
        return Vec::new();
    }
    let a = Sha256::digest(pw.as_bytes());
    let b = Sha256::digest(a);
    let mut h = Sha256::new();
    h.update(b);
    h.update(scramble);
    let c = h.finalize();
    a.iter().zip(c.iter()).map(|(x, y)| x ^ y).collect()
}

/// Deterministic RNG for the client-side RSA encryption in tests.
pub struct TestRng(pub u64);

impl rsa::rand_core::TryRng for TestRng {
    type Error = core::convert::Infallible;
    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        Ok(self.try_next_u64()? as u32)
    }
    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        self.0 = self
            .0
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        Ok(self.0 >> 11 ^ self.0 << 7)
    }
    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
        for b in dst {
            *b = self.try_next_u64()? as u8;
        }
        Ok(())
    }
}

impl rsa::rand_core::TryCryptoRng for TestRng {}

/// `(pw ‖ NUL) XOR scramble`, RSA-encrypted with the PEM public key (OAEP-SHA1 or PKCS#1 v1.5).
pub fn rsa_encrypt(pem: &str, pw: &str, scramble: &[u8], oaep: bool) -> Vec<u8> {
    use rsa::pkcs8::DecodePublicKey;
    let key = rsa::PublicKey::from_public_key_pem(pem).expect("public key");
    let mut data = pw.as_bytes().to_vec();
    data.push(0);
    for (i, b) in data.iter_mut().enumerate() {
        *b ^= scramble[i % scramble.len()];
    }
    let mut rng = TestRng(99);
    if oaep {
        key.encrypt(&mut rng, rsa::Oaep::<Sha1>::new(), &data)
            .expect("encrypt")
    } else {
        key.encrypt(&mut rng, rsa::Pkcs1v15Encrypt, &data)
            .expect("encrypt")
    }
}

/// A server reply to a command, decoded by the tests' own reader.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Reply {
    Ok {
        affected: u64,
        last_id: u64,
        status: u16,
        warnings: u16,
        info: Vec<u8>,
        state: Option<Vec<u8>>,
    },
    Err {
        code: u16,
        state: String,
        message: String,
    },
    Rows {
        columns: Vec<Column>,
        rows: Vec<Vec<Option<Vec<u8>>>>,
        status: u16,
        warnings: u16,
    },
}

impl Reply {
    pub fn err_message(&self) -> String {
        match self {
            Reply::Err { message, .. } => message.clone(),
            other => panic!("expected an error, got {other:?}"),
        }
    }

    pub fn text_rows(&self) -> Vec<Vec<Option<String>>> {
        match self {
            Reply::Rows { rows, .. } => rows
                .iter()
                .map(|r| {
                    r.iter()
                        .map(|c| c.as_ref().map(|b| String::from_utf8_lossy(b).into_owned()))
                        .collect()
                })
                .collect(),
            other => panic!("expected rows, got {other:?}"),
        }
    }

    pub fn status(&self) -> u16 {
        match self {
            Reply::Ok { status, .. } | Reply::Rows { status, .. } => *status,
            Reply::Err { .. } => 0,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Column {
    pub schema: String,
    pub table: String,
    pub name: String,
    pub org_name: String,
    pub charset: u16,
    pub length: u32,
    pub type_code: u8,
    pub flags: u16,
    pub decimals: u8,
}

pub fn parse_column(p: &[u8]) -> Column {
    let mut i = 0;
    let s = |i: &mut usize| String::from_utf8_lossy(&read_lenenc_str(p, i).unwrap()).into_owned();
    let _catalog = s(&mut i);
    let schema = s(&mut i);
    let table = s(&mut i);
    let _org_table = s(&mut i);
    let name = s(&mut i);
    let org_name = s(&mut i);
    let _fixed = read_lenenc(p, &mut i);
    let charset = u16::from_le_bytes([p[i], p[i + 1]]);
    let length = u32::from_le_bytes(p[i + 2..i + 6].try_into().unwrap());
    let type_code = p[i + 6];
    let flags = u16::from_le_bytes([p[i + 7], p[i + 8]]);
    let decimals = p[i + 9];
    Column {
        schema,
        table,
        name,
        org_name,
        charset,
        length,
        type_code,
        flags,
        decimals,
    }
}

pub fn parse_ok(p: &[u8], caps: u32) -> Reply {
    let mut i = 1;
    let affected = read_lenenc(p, &mut i).unwrap();
    let last_id = read_lenenc(p, &mut i).unwrap();
    let status = u16::from_le_bytes([p[i], p[i + 1]]);
    let warnings = u16::from_le_bytes([p[i + 2], p[i + 3]]);
    i += 4;
    let (info, state) = if caps & cap::SESSION_TRACK != 0 {
        if i < p.len() {
            let info = read_lenenc_str(p, &mut i).unwrap();
            let state = (status & 0x4000 != 0).then(|| read_lenenc_str(p, &mut i).unwrap());
            (info, state)
        } else {
            (Vec::new(), None)
        }
    } else {
        (p[i..].to_vec(), None)
    };
    Reply::Ok {
        affected,
        last_id,
        status,
        warnings,
        info,
        state,
    }
}

pub fn parse_err(p: &[u8]) -> Reply {
    let code = u16::from_le_bytes([p[1], p[2]]);
    let (state, msg) = if p.get(3) == Some(&b'#') {
        (String::from_utf8_lossy(&p[4..9]).into_owned(), &p[9..])
    } else {
        (String::new(), &p[3..])
    };
    Reply::Err {
        code,
        state,
        message: String::from_utf8_lossy(msg).into_owned(),
    }
}

/// Binary row values for the given columns (decoded to text like a client would).
pub fn parse_binary_row(p: &[u8], cols: &[Column]) -> Vec<Option<Vec<u8>>> {
    assert_eq!(p[0], 0);
    let nb = (cols.len() + 7 + 2) / 8;
    let bitmap = &p[1..1 + nb];
    let mut i = 1 + nb;
    let mut out = Vec::new();
    for (k, c) in cols.iter().enumerate() {
        let bit = k + 2;
        if bitmap[bit / 8] & (1 << (bit % 8)) != 0 {
            out.push(None);
            continue;
        }
        let v = match c.type_code {
            1 => {
                i += 1;
                (p[i - 1] as i8).to_string().into_bytes()
            }
            2 | 13 => {
                i += 2;
                i16::from_le_bytes([p[i - 2], p[i - 1]])
                    .to_string()
                    .into_bytes()
            }
            3 | 9 => {
                i += 4;
                i32::from_le_bytes(p[i - 4..i].try_into().unwrap())
                    .to_string()
                    .into_bytes()
            }
            8 => {
                i += 8;
                i64::from_le_bytes(p[i - 8..i].try_into().unwrap())
                    .to_string()
                    .into_bytes()
            }
            7 | 10 | 12 => {
                let n = p[i] as usize;
                let b = &p[i + 1..i + 1 + n];
                i += 1 + n;
                if n == 0 {
                    b"0000-00-00".to_vec()
                } else {
                    let y = u16::from_le_bytes([b[0], b[1]]);
                    let mut s = format!("{y:04}-{:02}-{:02}", b[2], b[3]);
                    if n >= 7 {
                        s.push_str(&format!(" {:02}:{:02}:{:02}", b[4], b[5], b[6]));
                    }
                    s.into_bytes()
                }
            }
            _ => read_lenenc_str(p, &mut i).unwrap(),
        };
        out.push(Some(v));
    }
    out
}

impl<S: AsyncRead + AsyncWrite + Unpin> Raw<S> {
    /// Reads one complete reply (text rows unless `binary`).
    pub async fn reply(&mut self, caps: u32, binary: bool) -> Reply {
        let p = self.read_payload().await;
        match p[0] {
            0x00 if p.len() >= 7 || !binary => parse_ok(&p, caps),
            0xff => parse_err(&p),
            _ => {
                let mut i = 0;
                let n = read_lenenc(&p, &mut i).unwrap() as usize;
                let mut columns = Vec::new();
                for _ in 0..n {
                    columns.push(parse_column(&self.read_payload().await));
                }
                if caps & cap::DEPRECATE_EOF == 0 {
                    let eof = self.read_payload().await;
                    assert_eq!(eof[0], 0xfe, "EOF after columns");
                }
                let mut rows = Vec::new();
                loop {
                    let r = self.read_payload().await;
                    if r[0] == 0xfe
                        && r.len() < 0xff_ffff
                        && (r.len() <= 9 || caps & cap::DEPRECATE_EOF != 0)
                    {
                        let (status, warnings) = if caps & cap::DEPRECATE_EOF != 0 {
                            match parse_ok(&r, caps) {
                                Reply::Ok {
                                    status, warnings, ..
                                } => (status, warnings),
                                _ => unreachable!(),
                            }
                        } else {
                            (
                                u16::from_le_bytes([r[3], r[4]]),
                                u16::from_le_bytes([r[1], r[2]]),
                            )
                        };
                        return Reply::Rows {
                            columns,
                            rows,
                            status,
                            warnings,
                        };
                    }
                    if r[0] == 0xff {
                        return parse_err(&r);
                    }
                    if binary {
                        rows.push(parse_binary_row(&r, &columns));
                    } else {
                        let mut i = 0;
                        let mut row = Vec::new();
                        while i < r.len() {
                            row.push(read_lenenc_str(&r, &mut i));
                        }
                        rows.push(row);
                    }
                }
            }
        }
    }

    /// Sends `COM_QUERY` and reads every result (following MORE_RESULTS_EXISTS).
    pub async fn query(&mut self, caps: u32, q: &str) -> Vec<Reply> {
        let mut p = vec![0x03];
        if caps & cap::QUERY_ATTRIBUTES != 0 {
            p.extend_from_slice(&[0, 1]);
        }
        p.extend_from_slice(q.as_bytes());
        self.command(&p).await;
        self.replies(caps, false).await
    }

    pub async fn replies(&mut self, caps: u32, binary: bool) -> Vec<Reply> {
        let mut out = Vec::new();
        loop {
            let r = self.reply(caps, binary).await;
            let more = r.status() & 0x0008 != 0;
            out.push(r);
            if !more {
                return out;
            }
        }
    }

    pub async fn query1(&mut self, caps: u32, q: &str) -> Reply {
        let mut r = self.query(caps, q).await;
        assert_eq!(r.len(), 1, "{r:?}");
        r.remove(0)
    }
}

/// Logs in on `h` as `user`/`pw` with the plugin the greeting names; follows auth switches
/// and caching_sha2 fast/full authentication (full only over RSA with key retrieval).
/// Returns the greeting and the final packet (OK or ERR).
pub async fn login<S: AsyncRead + AsyncWrite + Unpin>(
    raw: &mut Raw<S>,
    caps: u32,
    user: &str,
    pw: &str,
    db: Option<&str>,
) -> (Greeting, Vec<u8>) {
    let (_, g) = raw.read().await.expect("greeting");
    let g = parse_greeting(&g);
    let out = answer_auth(raw, caps, &g, user, pw, db, false).await;
    (g, out)
}

pub fn auth_for(plugin: &str, pw: &str, scramble: &[u8]) -> Vec<u8> {
    match plugin {
        "mysql_native_password" => native(pw, scramble),
        "caching_sha2_password" => sha2_scramble(pw, scramble),
        _ => Vec::new(),
    }
}

/// Sends the handshake response and follows the authentication exchange.
pub async fn answer_auth<S: AsyncRead + AsyncWrite + Unpin>(
    raw: &mut Raw<S>,
    caps: u32,
    g: &Greeting,
    user: &str,
    pw: &str,
    db: Option<&str>,
    tls: bool,
) -> Vec<u8> {
    let plugin = g.plugin.clone();
    let hello = Hello {
        caps,
        user,
        auth: auth_for(&plugin, pw, &g.scramble),
        db,
        plugin: Some(&plugin),
        attrs: vec![("_client_name", "rawtest"), ("_client_version", "0.1")],
    };
    raw.write(&handshake_response(&hello)).await;
    follow_auth(raw, &plugin, g.scramble.clone(), pw, tls).await
}

pub async fn follow_auth<S: AsyncRead + AsyncWrite + Unpin>(
    raw: &mut Raw<S>,
    plugin: &str,
    scramble: Vec<u8>,
    pw: &str,
    tls: bool,
) -> Vec<u8> {
    let mut plugin = plugin.to_owned();
    let mut scramble = scramble;
    let mut pem: Option<String> = None;
    loop {
        let p = raw.read_payload().await;
        match p[0] {
            0x00 | 0xff => return p,
            0xfe => {
                let end = 1 + p[1..].iter().position(|&b| b == 0).unwrap();
                plugin = String::from_utf8_lossy(&p[1..end]).into_owned();
                let data = &p[end + 1..];
                if !data.is_empty() {
                    scramble = data.strip_suffix(&[0]).unwrap_or(data).to_vec();
                }
                let reply = match plugin.as_str() {
                    "mysql_clear_password" => {
                        let mut v = pw.as_bytes().to_vec();
                        v.push(0);
                        v
                    }
                    "sha256_password" if tls => {
                        let mut v = pw.as_bytes().to_vec();
                        v.push(0);
                        v
                    }
                    "sha256_password" => vec![0x01],
                    other => auth_for(other, pw, &scramble),
                };
                raw.write(&reply).await;
            }
            0x01 => match (plugin.as_str(), p.get(1)) {
                ("caching_sha2_password", Some(0x03)) => {}
                ("caching_sha2_password", Some(0x04)) => {
                    if tls {
                        let mut v = pw.as_bytes().to_vec();
                        v.push(0);
                        raw.write(&v).await;
                    } else {
                        raw.write(&[0x02]).await;
                    }
                }
                _ => {
                    let key = String::from_utf8_lossy(&p[1..]).into_owned();
                    pem = Some(key.clone());
                    raw.write(&rsa_encrypt(&key, pw, &scramble, true)).await;
                }
            },
            other => panic!("unexpected auth packet 0x{other:02x}: {p:?} (pem {pem:?})"),
        }
    }
}

// ------------------------------------------------------------------------------------------
// TLS double
// ------------------------------------------------------------------------------------------

/// A real TLS server upgrader (rustls, throw-away rcgen certificate).
pub struct RustlsUpgrader {
    pub acceptor: tokio_rustls::TlsAcceptor,
    pub cert_der: Vec<u8>,
}

#[allow(deprecated)]
pub fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

pub fn rustls_upgrader() -> Arc<RustlsUpgrader> {
    let signing_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let cert = rcgen::CertificateParams::new(vec!["db.example.test".to_owned()])
        .unwrap()
        .self_signed(&signing_key)
        .unwrap();
    let cert_der = cert.der().to_vec();
    let key = rustls::pki_types::PrivateKeyDer::Pkcs8(signing_key.serialize_der().into());
    let cfg = rustls::ServerConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert.der().clone()], key)
        .unwrap();
    Arc::new(RustlsUpgrader {
        acceptor: tokio_rustls::TlsAcceptor::from(Arc::new(cfg)),
        cert_der,
    })
}

impl TlsUpgrader for RustlsUpgrader {
    fn upgrade<'a>(
        &'a self,
        io: BoxedIo,
        _conn: &'a ConnInfo,
    ) -> BoxFuture<'a, Result<(BoxedIo, TlsSummary), UpgradeError>> {
        Box::pin(async move {
            let s = self
                .acceptor
                .accept(io)
                .await
                .map_err(|e| UpgradeError(e.to_string()))?;
            let (_, c) = s.get_ref();
            // The names `TlsSummary` asks for: `TLSv1.3` and the IANA suite name.
            let version = c
                .protocol_version()
                .map(|v| format!("{v:?}").replacen("v1_", "v1.", 1))
                .unwrap_or_default();
            let cipher_suite = c
                .negotiated_cipher_suite()
                .map(|s| format!("{:?}", s.suite()).replacen("TLS13_", "TLS_", 1))
                .unwrap_or_default();
            let summary = TlsSummary {
                version,
                cipher_suite,
                sni: c.server_name().map(str::to_owned),
                alpn: c
                    .alpn_protocol()
                    .map(|a| String::from_utf8_lossy(a).into_owned()),
            };
            Ok((Box::new(s) as BoxedIo, summary))
        })
    }
}

/// A certificate verifier that accepts anything (tests only).
#[derive(Debug)]
pub struct AcceptAny;

impl rustls::client::danger::ServerCertVerifier for AcceptAny {
    fn verify_server_cert(
        &self,
        _e: &rustls::pki_types::CertificateDer<'_>,
        _i: &[rustls::pki_types::CertificateDer<'_>],
        _n: &rustls::pki_types::ServerName<'_>,
        _o: &[u8],
        _t: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        _m: &[u8],
        _c: &rustls::pki_types::CertificateDer<'_>,
        _d: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }
    fn verify_tls13_signature(
        &self,
        _m: &[u8],
        _c: &rustls::pki_types::CertificateDer<'_>,
        _d: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

pub fn client_tls_config() -> Arc<rustls::ClientConfig> {
    let cfg = rustls::ClientConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AcceptAny))
        .with_no_client_auth();
    Arc::new(cfg)
}

/// Upgrades a raw client stream to TLS.
pub async fn client_tls(s: DuplexStream) -> tokio_rustls::client::TlsStream<DuplexStream> {
    let connector = tokio_rustls::TlsConnector::from(client_tls_config());
    let name = rustls::pki_types::ServerName::try_from("db.example.test").unwrap();
    connector.connect(name, s).await.expect("client TLS")
}
