//! Scripted MySQL client used to compare the engine with a reference server.
//!
//! The same scenario file drives the lab reference (`examples/lab_scenarios.rs`, over TCP)
//! and the engine (`tests/captured_mysql_8_4.rs`, in process). The client is written from the
//! protocol, independently of the crate's encoder. It records every packet the server sends,
//! step by step; [`normalize`] then masks what a server legitimately varies between
//! connections (connection id, scramble, RSA public key, counters named by the scenario), so
//! that two recordings can be compared byte for byte.
#![allow(dead_code)]

use std::sync::Arc;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use sha1::Sha1;
use sha2::{Digest, Sha256};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// A bidirectional byte stream.
pub trait Stream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Stream for T {}

/// Boxed stream.
pub type BoxStream = Box<dyn Stream>;

// ---------------------------------------------------------------------------------------------
// Scenario file
// ---------------------------------------------------------------------------------------------

/// `rsh-mysql-scenarios/1`.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScenarioFile {
    /// Format tag.
    pub format: String,
    /// Masks applied to every scenario (regex over the escaped packet text).
    #[serde(default)]
    pub masks: Vec<Mask>,
    /// Scenarios.
    pub scenarios: Vec<Scenario>,
}

/// One connection.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Scenario {
    /// Identifier.
    pub id: String,
    /// What it shows.
    #[serde(default)]
    pub description: String,
    /// Extra masks for this scenario.
    #[serde(default)]
    pub masks: Vec<Mask>,
    /// Steps.
    #[serde(with = "serde_yaml_ng::with::singleton_map_recursive")]
    pub steps: Vec<Step>,
    /// Excluded from the offline comparison, with the reason (known difference).
    #[serde(default)]
    pub known_difference: Option<String>,
    /// Puts the server in a known state: run and recorded, never compared, because what
    /// the server answers depends on the state it was in before.
    #[serde(default)]
    pub setup: bool,
}

/// A regex replacement over the escaped packet text.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Mask {
    /// Regex.
    pub pattern: String,
    /// Replacement (`$1` allowed).
    pub replace: String,
}

/// What to read after a send.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReadKind {
    /// Nothing.
    None,
    /// One packet.
    One,
    /// A command response (OK, ERR or result sets, following "more results").
    #[default]
    Result,
    /// A binary result (prepared statement execution).
    Binary,
    /// A prepare response.
    Prepare,
    /// Column definitions up to EOF (`COM_FIELD_LIST`).
    FieldList,
    /// An authentication response (one packet; two after "fast auth success").
    Auth,
    /// Everything until the server closes (or the timeout).
    Close,
    /// Everything until the server has been silent for a moment (cursor answers, whose
    /// shape is what is being recorded).
    Idle,
}

fn bulk_send_types() -> u16 {
    128
}

/// One step.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Step {
    /// Reads the greeting.
    Greeting {},
    /// SSL request, then TLS. Without `caps`, the request is sent by the next `login` with
    /// that login's capabilities (as a real client does).
    Tls {
        /// Capabilities of an SSL request sent at once (to test a mismatch).
        #[serde(default)]
        caps: Option<Vec<String>>,
    },
    /// Handshake response and the authentication exchange that follows.
    Login(Login),
    /// `COM_QUERY`.
    Query(String),
    /// A command payload with sequence 0 (hex).
    Command {
        /// Payload, hex.
        hex: String,
        /// What to read.
        #[serde(default)]
        read: ReadKind,
    },
    /// A payload with an explicit sequence number (hex).
    Packet {
        /// Payload, hex.
        hex: String,
        /// Sequence number (default: the next one).
        #[serde(default)]
        seq: Option<u8>,
        /// What to read.
        #[serde(default)]
        read: ReadKind,
    },
    /// Raw bytes, header included (hex).
    Raw {
        /// Bytes, hex.
        hex: String,
        /// What to read.
        #[serde(default)]
        read: ReadKind,
    },
    /// MariaDB `COM_STMT_BULK_EXECUTE` of the last prepared statement: every parameter is
    /// sent as a string; `null`, `"$default"` and `"$ignore"` use their indicator bytes.
    Bulk {
        #[serde(default = "bulk_send_types")]
        flags: u16,
        rows: Vec<Vec<Option<String>>>,
    },
    /// `COM_STMT_PREPARE`; the statement id is kept for the next steps.
    Prepare(String),
    /// `COM_STMT_EXECUTE` of the last prepared statement with text parameters.
    Execute {
        /// Parameters (`null` for NULL), sent as `VAR_STRING`.
        #[serde(default)]
        params: Vec<Option<String>>,
        /// Ask for a read-only server-side cursor.
        #[serde(default)]
        cursor: bool,
        /// Read until the server is silent (replies whose definitions may be left out).
        #[serde(default)]
        idle: bool,
        /// Name the statement `0xFFFFFFFF` (MariaDB: the last one prepared).
        #[serde(default)]
        last: bool,
    },
    /// `COM_STMT_FETCH` of rows from the last prepared statement's cursor.
    Fetch {
        /// Most rows asked for.
        rows: u32,
    },
    /// `COM_STMT_RESET` of the last prepared statement.
    StmtReset {},
    /// `COM_STMT_CLOSE` of the last prepared statement (no answer).
    StmtClose {},
    /// `COM_CHANGE_USER`, then the authentication exchange.
    ChangeUser(ChangeUser),
    /// Reads without sending.
    Read(ReadKind),
    /// Waits.
    Sleep(u64),
    /// Reads until the server closes or `ms` pass; records whether it closed.
    CloseCheck {
        /// Milliseconds.
        ms: u64,
    },
}

/// A handshake response.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Login {
    /// User.
    pub user: String,
    /// Password (`""`: empty).
    #[serde(default)]
    pub password: String,
    /// Plugin the client claims (`None`: no plugin name sent).
    #[serde(default = "default_plugin")]
    pub plugin: Option<String>,
    /// Database.
    #[serde(default)]
    pub db: Option<String>,
    /// Capability names (default [`DEFAULT_CAPS`]).
    #[serde(default)]
    pub caps: Option<Vec<String>>,
    /// MariaDB extended capability names. Given (even empty), `long_password`
    /// (`CLIENT_MYSQL`) is cleared and the bits follow the collation byte.
    #[serde(default)]
    pub ext: Option<Vec<String>>,
    /// Raw initial auth data instead of the computed one (hex).
    #[serde(default)]
    pub auth_hex: Option<String>,
    /// Connection attributes.
    #[serde(default)]
    pub attrs: Vec<(String, String)>,
    /// Character set.
    #[serde(default = "default_charset")]
    pub charset: u8,
    /// Full authentication without TLS: `rsa` (request the key, encrypt), `cleartext`
    /// (send the password as is), `stop` (do not answer).
    #[serde(default)]
    pub full_auth: FullAuth,
    /// Answer to an auth switch: compute it (default) or `stop`.
    #[serde(default)]
    pub on_switch: OnSwitch,
}

fn default_plugin() -> Option<String> {
    Some("caching_sha2_password".into())
}

fn default_charset() -> u8 {
    255
}

/// Full-authentication strategy on a plain connection.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FullAuth {
    /// Request the public key, then send the RSA-encrypted password.
    #[default]
    Rsa,
    /// Send the password in clear text.
    Cleartext,
    /// Do not answer.
    Stop,
}

/// What to do with an auth switch request.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OnSwitch {
    /// Answer for the requested plugin.
    #[default]
    Answer,
    /// Stop.
    Stop,
}

/// `COM_CHANGE_USER`.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChangeUser {
    /// User.
    pub user: String,
    /// Password.
    #[serde(default)]
    pub password: String,
    /// Database.
    #[serde(default)]
    pub db: String,
    /// Plugin claimed.
    #[serde(default = "default_plugin")]
    pub plugin: Option<String>,
    /// Character set.
    #[serde(default = "default_charset")]
    pub charset: u8,
}

// ---------------------------------------------------------------------------------------------
// Recording
// ---------------------------------------------------------------------------------------------

/// What the server sent during one step.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StepRecord {
    /// Step index.
    pub step: usize,
    /// Step kind.
    pub kind: String,
    /// Packets: `"<seq>|<escaped payload>"`; trailing bytes that do not form a packet as
    /// `"raw|<escaped>"`.
    pub packets: Vec<String>,
    /// `ok`, `eof` (server closed), `timeout`, `open`, or `error: …`.
    pub end: String,
    /// Microseconds from the last write of the step to its first packet (timing reports; not
    /// compared).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub first_us: Option<u64>,
}

/// A scenario run.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Recording {
    /// Scenario id.
    pub id: String,
    /// Steps.
    pub steps: Vec<StepRecord>,
}

/// Escapes bytes: printable ASCII as is (backslash doubled), the rest as `\xNN`.
pub fn escape(b: &[u8]) -> String {
    let mut s = String::with_capacity(b.len());
    for &c in b {
        match c {
            b'\\' => s.push_str("\\\\"),
            0x20..=0x7e => s.push(char::from(c)),
            _ => s.push_str(&format!("\\x{c:02x}")),
        }
    }
    s
}

/// Inverse of [`escape`] (masks excepted).
pub fn unescape(s: &str) -> Vec<u8> {
    let b = s.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'\\' && b.get(i + 1) == Some(&b'\\') {
            out.push(b'\\');
            i += 2;
        } else if b[i] == b'\\' && b.get(i + 1) == Some(&b'x') && i + 3 < b.len() {
            let h = std::str::from_utf8(&b[i + 2..i + 4]).unwrap_or("00");
            out.push(u8::from_str_radix(h, 16).unwrap_or(0));
            i += 4;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    out
}

// ---------------------------------------------------------------------------------------------
// Protocol helpers
// ---------------------------------------------------------------------------------------------

/// Capability names and bits.
pub const CAPS: &[(&str, u32)] = &[
    ("long_password", 1),
    ("found_rows", 1 << 1),
    ("long_flag", 1 << 2),
    ("connect_with_db", 1 << 3),
    ("no_schema", 1 << 4),
    ("compress", 1 << 5),
    ("odbc", 1 << 6),
    ("local_files", 1 << 7),
    ("ignore_space", 1 << 8),
    ("protocol_41", 1 << 9),
    ("interactive", 1 << 10),
    ("ssl", 1 << 11),
    ("ignore_sigpipe", 1 << 12),
    ("transactions", 1 << 13),
    ("reserved", 1 << 14),
    ("secure_connection", 1 << 15),
    ("multi_statements", 1 << 16),
    ("multi_results", 1 << 17),
    ("ps_multi_results", 1 << 18),
    ("plugin_auth", 1 << 19),
    ("connect_attrs", 1 << 20),
    ("plugin_auth_lenenc_client_data", 1 << 21),
    ("can_handle_expired_passwords", 1 << 22),
    ("session_track", 1 << 23),
    ("deprecate_eof", 1 << 24),
    ("optional_resultset_metadata", 1 << 25),
    ("zstd_compression_algorithm", 1 << 26),
    ("query_attributes", 1 << 27),
    ("multi_factor_authentication", 1 << 28),
];

const PROTOCOL_41: u32 = 1 << 9;
const LONG_PASSWORD: u32 = 1;
const SSL: u32 = 1 << 11;
const SECURE_CONNECTION: u32 = 1 << 15;
const CONNECT_WITH_DB: u32 = 1 << 3;
const PLUGIN_AUTH: u32 = 1 << 19;
const CONNECT_ATTRS: u32 = 1 << 20;
const LENENC_DATA: u32 = 1 << 21;
const DEPRECATE_EOF: u32 = 1 << 24;
const OPTIONAL_RESULTSET_METADATA: u32 = 1 << 25;
const QUERY_ATTRIBUTES: u32 = 1 << 27;
const MORE_RESULTS: u16 = 1 << 3;

/// What the scenarios' client announces by default (the flags `mysql` 8.4 sends, minus
/// compression and the optional metadata).
pub const DEFAULT_CAPS: &[&str] = &[
    "long_password",
    "long_flag",
    "local_files",
    "protocol_41",
    "interactive",
    "transactions",
    "secure_connection",
    "multi_statements",
    "multi_results",
    "ps_multi_results",
    "plugin_auth",
    "connect_attrs",
    "plugin_auth_lenenc_client_data",
    "can_handle_expired_passwords",
    "session_track",
    "deprecate_eof",
    "query_attributes",
];

fn caps_of(names: &[String]) -> u32 {
    names
        .iter()
        .filter_map(|n| CAPS.iter().find(|(c, _)| c == n).map(|(_, b)| *b))
        .fold(0, |a, b| a | b)
}

fn lenenc(out: &mut Vec<u8>, v: u64) {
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

fn lenenc_str(out: &mut Vec<u8>, b: &[u8]) {
    lenenc(out, b.len() as u64);
    out.extend_from_slice(b);
}

/// Reads a length-encoded integer; `None` on NULL or short input.
fn read_lenenc(b: &[u8], i: &mut usize) -> Option<u64> {
    let first = *b.get(*i)?;
    *i += 1;
    let n = match first {
        0xfb => return None,
        0xfc => 2,
        0xfd => 3,
        0xfe => 8,
        v => return Some(u64::from(v)),
    };
    let s = b.get(*i..*i + n)?;
    *i += n;
    let mut a = [0u8; 8];
    a[..n].copy_from_slice(s);
    Some(u64::from_le_bytes(a))
}

/// `SHA1(pw) XOR SHA1(scramble ‖ SHA1(SHA1(pw)))`.
pub fn native_token(pw: &str, scramble: &[u8]) -> Vec<u8> {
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
pub fn sha2_token(pw: &str, scramble: &[u8]) -> Vec<u8> {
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

fn token_for(plugin: &str, pw: &str, scramble: &[u8]) -> Vec<u8> {
    match plugin {
        "mysql_native_password" => native_token(pw, scramble),
        "caching_sha2_password" => sha2_token(pw, scramble),
        "mysql_clear_password" | "sha256_password" => {
            let mut v = pw.as_bytes().to_vec();
            v.push(0);
            v
        }
        _ => Vec::new(),
    }
}

/// Deterministic RNG for the client-side RSA padding.
struct ClientRng(u64);

impl rsa::rand_core::TryRng for ClientRng {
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

impl rsa::rand_core::TryCryptoRng for ClientRng {}

/// `(pw ‖ NUL) XOR scramble`, RSA-OAEP(SHA-1) with the PEM key (what libmysqlclient does).
fn rsa_encrypt(pem: &[u8], pw: &str, scramble: &[u8]) -> Option<Vec<u8>> {
    use rsa::pkcs8::DecodePublicKey;
    let text = std::str::from_utf8(pem).ok()?;
    let key = rsa::PublicKey::from_public_key_pem(text.trim_end_matches('\0')).ok()?;
    let mut data = pw.as_bytes().to_vec();
    data.push(0);
    for (i, b) in data.iter_mut().enumerate() {
        *b ^= scramble
            .get(i % scramble.len().max(1))
            .copied()
            .unwrap_or(0);
    }
    key.encrypt(&mut ClientRng(7), rsa::Oaep::<Sha1>::new(), &data)
        .ok()
}

/// What the client learnt from the greeting.
#[derive(Clone, Debug, Default)]
pub struct GreetingInfo {
    /// Server capabilities.
    pub caps: u32,
    /// Scramble (without the trailing NUL).
    pub scramble: Vec<u8>,
    /// Connection id.
    pub conn_id: u32,
    /// Byte ranges: (conn id), (scramble part 1), (scramble part 2).
    pub ranges: Vec<(usize, usize, &'static str)>,
}

/// Parses a protocol-10 greeting.
pub fn parse_greeting(p: &[u8]) -> Option<GreetingInfo> {
    if p.first() != Some(&10) {
        return None;
    }
    let vend = 1 + p.get(1..)?.iter().position(|&b| b == 0)?;
    let mut i = vend + 1;
    let conn_id = u32::from_le_bytes(p.get(i..i + 4)?.try_into().ok()?);
    let mut ranges = vec![(i, i + 4, "connid")];
    i += 4;
    let mut scramble = p.get(i..i + 8)?.to_vec();
    ranges.push((i, i + 8, "scramble"));
    i += 9;
    let low = u32::from(u16::from_le_bytes(p.get(i..i + 2)?.try_into().ok()?));
    i += 2;
    i += 1; // charset
    i += 2; // status
    let high = u32::from(u16::from_le_bytes(p.get(i..i + 2)?.try_into().ok()?));
    i += 2;
    let len = usize::from(*p.get(i)?);
    i += 1 + 10;
    let part2 = len.saturating_sub(8).max(13);
    // The last byte of part 2 is a NUL terminator.
    scramble.extend_from_slice(p.get(i..i + part2 - 1)?);
    ranges.push((i, i + part2 - 1, "scramble"));
    Some(GreetingInfo {
        caps: low | (high << 16),
        scramble,
        conn_id,
        ranges,
    })
}

// ---------------------------------------------------------------------------------------------
// Client
// ---------------------------------------------------------------------------------------------

/// Opens connections and upgrades them to TLS.
pub trait Connector: Send + Sync {
    /// A new connection.
    fn connect(&self) -> futures::future::BoxFuture<'_, std::io::Result<BoxStream>>;
    /// TLS client upgrade.
    fn tls(&self, s: BoxStream) -> futures::future::BoxFuture<'_, std::io::Result<BoxStream>>;
}

/// TLS client configuration that accepts any certificate (lab and tests only).
pub fn tls_client_config() -> Arc<rustls::ClientConfig> {
    #[derive(Debug)]
    struct AcceptAny(Arc<rustls::crypto::CryptoProvider>);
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
            self.0.signature_verification_algorithms.supported_schemes()
        }
    }
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let cfg = rustls::ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .expect("protocol versions")
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AcceptAny(provider)))
        .with_no_client_auth();
    Arc::new(cfg)
}

/// Upgrades a client stream to TLS (no certificate check).
pub async fn tls_connect(s: BoxStream, sni: &str) -> std::io::Result<BoxStream> {
    let connector = tokio_rustls::TlsConnector::from(tls_client_config());
    let name = rustls::pki_types::ServerName::try_from(sni.to_owned())
        .map_err(|e| std::io::Error::other(e.to_string()))?;
    let t = connector.connect(name, s).await?;
    Ok(Box::new(t))
}

struct Client {
    s: BoxStream,
    buf: Vec<u8>,
    seq: u8,
    timeout: Duration,
    greeting: GreetingInfo,
    caps: u32,
    stmt: u32,
    stmt_params: usize,
    closed: bool,
    tls: bool,
    want_tls: bool,
    last_write: Option<std::time::Instant>,
}

enum Got {
    Packet(u8, Vec<u8>),
    Eof,
    Timeout,
}

impl Client {
    async fn fill(&mut self, n: usize, timeout: Duration) -> Result<bool, String> {
        while self.buf.len() < n {
            if self.closed {
                return Ok(false);
            }
            let mut tmp = [0u8; 16384];
            match tokio::time::timeout(timeout, self.s.read(&mut tmp)).await {
                Err(_) => return Ok(false),
                Ok(Ok(0)) => {
                    self.closed = true;
                    return Ok(false);
                }
                Ok(Ok(k)) => self.buf.extend_from_slice(&tmp[..k]),
                Ok(Err(e)) if e.kind() == std::io::ErrorKind::UnexpectedEof => {
                    // A TLS peer that closes without close_notify.
                    self.closed = true;
                    return Ok(false);
                }
                Ok(Err(e)) => {
                    self.closed = true;
                    return Err(e.to_string());
                }
            }
        }
        Ok(true)
    }

    async fn packet(&mut self) -> Result<Got, String> {
        let t = self.timeout;
        if !self.fill(4, t).await? {
            return Ok(if self.closed { Got::Eof } else { Got::Timeout });
        }
        let len = usize::from(self.buf[0])
            | usize::from(self.buf[1]) << 8
            | usize::from(self.buf[2]) << 16;
        if !self.fill(4 + len, t).await? {
            return Ok(if self.closed { Got::Eof } else { Got::Timeout });
        }
        let seq = self.buf[3];
        let p: Vec<u8> = self.buf.drain(..4 + len).skip(4).collect();
        self.seq = seq.wrapping_add(1);
        Ok(Got::Packet(seq, p))
    }

    async fn write(&mut self, payload: &[u8]) -> Result<(), String> {
        let mut v = (payload.len() as u32).to_le_bytes()[..3].to_vec();
        v.push(self.seq);
        self.seq = self.seq.wrapping_add(1);
        v.extend_from_slice(payload);
        self.raw(&v).await
    }

    async fn raw(&mut self, b: &[u8]) -> Result<(), String> {
        self.last_write = Some(std::time::Instant::now());
        let res = match self.s.write_all(b).await {
            Ok(()) => self.s.flush().await,
            Err(e) => Err(e),
        };
        match res {
            Ok(()) => Ok(()),
            // The server has closed: over TCP the write usually succeeds and the next read
            // sees the end, in memory it fails at once. Both are recorded as the end.
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::BrokenPipe
                        | std::io::ErrorKind::ConnectionReset
                        | std::io::ErrorKind::ConnectionAborted
                ) =>
            {
                self.closed = true;
                Ok(())
            }
            Err(e) => Err(e.to_string()),
        }
    }
}

struct Rec<'a> {
    r: &'a mut StepRecord,
}

impl Rec<'_> {
    fn push(&mut self, seq: u8, p: &[u8]) {
        self.r.packets.push(format!("{seq}|{}", escape(p)));
    }
}

/// Reads one packet into the record. `Ok(None)`: the step ended (end recorded).
async fn next(c: &mut Client, rec: &mut Rec<'_>) -> Result<Option<Vec<u8>>, String> {
    match c.packet().await? {
        Got::Packet(seq, p) => {
            if rec.r.first_us.is_none()
                && let Some(t) = c.last_write
            {
                rec.r.first_us = Some(u64::try_from(t.elapsed().as_micros()).unwrap_or(0));
            }
            rec.push(seq, &p);
            Ok(Some(p))
        }
        Got::Eof => {
            if !c.buf.is_empty() {
                let rest = std::mem::take(&mut c.buf);
                rec.r.packets.push(format!("raw|{}", escape(&rest)));
            }
            rec.r.end = "eof".into();
            Ok(None)
        }
        Got::Timeout => {
            rec.r.end = "timeout".into();
            Ok(None)
        }
    }
}

fn is_eof_packet(p: &[u8]) -> bool {
    p.first() == Some(&0xfe) && p.len() < 0xff_ffff && p.len() <= 9
}

/// Status flags of an OK (or OK-as-EOF) packet with the 4.1 protocol.
fn ok_status(p: &[u8]) -> u16 {
    let mut i = 1;
    let _ = read_lenenc(p, &mut i);
    let _ = read_lenenc(p, &mut i);
    p.get(i..i + 2)
        .map(|s| u16::from_le_bytes([s[0], s[1]]))
        .unwrap_or(0)
}

fn eof_status(p: &[u8]) -> u16 {
    p.get(3..5)
        .map(|s| u16::from_le_bytes([s[0], s[1]]))
        .unwrap_or(0)
}

async fn read_response(c: &mut Client, kind: ReadKind, rec: &mut Rec<'_>) -> Result<(), String> {
    let deprecate_eof = c.caps & DEPRECATE_EOF != 0;
    match kind {
        ReadKind::None => Ok(()),
        ReadKind::One => {
            next(c, rec).await?;
            Ok(())
        }
        ReadKind::Auth => {
            if let Some(p) = next(c, rec).await?
                && p == [0x01, 0x03]
            {
                next(c, rec).await?;
            }
            Ok(())
        }
        ReadKind::Close => loop {
            if next(c, rec).await?.is_none() {
                return Ok(());
            }
        },
        ReadKind::Idle => {
            let saved = c.timeout;
            c.timeout = Duration::from_millis(400);
            while next(c, rec).await?.is_some() {}
            c.timeout = saved;
            if rec.r.end == "timeout" {
                rec.r.end = "open".into();
            }
            Ok(())
        }
        ReadKind::FieldList => loop {
            let Some(p) = next(c, rec).await? else {
                return Ok(());
            };
            if p.first() == Some(&0xff) || is_eof_packet(&p) {
                return Ok(());
            }
        },
        ReadKind::Prepare => {
            let Some(p) = next(c, rec).await? else {
                return Ok(());
            };
            if p.first() != Some(&0) || p.len() < 12 {
                return Ok(());
            }
            c.stmt = u32::from_le_bytes([p[1], p[2], p[3], p[4]]);
            let cols = usize::from(u16::from_le_bytes([p[5], p[6]]));
            let params = usize::from(u16::from_le_bytes([p[7], p[8]]));
            c.stmt_params = params;
            // With optional result-set metadata the reply ends with `metadata_follows`; at
            // zero the definitions are left out (their EOF is not).
            let skipped = c.caps & OPTIONAL_RESULTSET_METADATA != 0 && p.get(12) == Some(&0);
            for n in [params, cols] {
                if n == 0 {
                    continue;
                }
                for _ in 0..if skipped { 0 } else { n } {
                    if next(c, rec).await?.is_none() {
                        return Ok(());
                    }
                }
                if !deprecate_eof && next(c, rec).await?.is_none() {
                    return Ok(());
                }
            }
            Ok(())
        }
        ReadKind::Result | ReadKind::Binary => loop {
            let Some(p) = next(c, rec).await? else {
                return Ok(());
            };
            match p.first() {
                Some(0x00) => {
                    if ok_status(&p) & MORE_RESULTS != 0 {
                        continue;
                    }
                    return Ok(());
                }
                Some(0xff) | Some(0xfb) => return Ok(()),
                _ => {}
            }
            let mut i = 0;
            let n = read_lenenc(&p, &mut i).unwrap_or(0);
            for _ in 0..n {
                if next(c, rec).await?.is_none() {
                    return Ok(());
                }
            }
            if !deprecate_eof && next(c, rec).await?.is_none() {
                return Ok(());
            }
            let more = loop {
                let Some(row) = next(c, rec).await? else {
                    return Ok(());
                };
                if row.first() == Some(&0xff) {
                    return Ok(());
                }
                if is_eof_packet(&row) || (deprecate_eof && row.first() == Some(&0xfe)) {
                    let st = if deprecate_eof {
                        ok_status(&row)
                    } else {
                        eof_status(&row)
                    };
                    break st & MORE_RESULTS != 0;
                }
            };
            if !more {
                return Ok(());
            }
        },
    }
}

/// Follows the authentication exchange after the client's first answer.
async fn auth_exchange(
    c: &mut Client,
    rec: &mut Rec<'_>,
    password: &str,
    full_auth: FullAuth,
    on_switch: OnSwitch,
) -> Result<(), String> {
    let mut scramble = c.greeting.scramble.clone();
    let mut plugin = String::new();
    for _ in 0..8 {
        let Some(p) = next(c, rec).await? else {
            return Ok(());
        };
        match p.first() {
            Some(0x00) | Some(0xff) => return Ok(()),
            Some(0xfe) => {
                if on_switch == OnSwitch::Stop {
                    return Ok(());
                }
                let body = &p[1..];
                let end = body.iter().position(|&b| b == 0).unwrap_or(body.len());
                plugin = String::from_utf8_lossy(&body[..end]).into_owned();
                let rest = body.get(end + 1..).unwrap_or_default();
                let data = rest.strip_suffix(&[0]).unwrap_or(rest);
                if !data.is_empty() {
                    scramble = data.to_vec();
                }
                let reply = if plugin == "sha256_password" && !c.tls && !password.is_empty() {
                    match full_auth {
                        FullAuth::Rsa => vec![1],
                        FullAuth::Cleartext => token_for(&plugin, password, &scramble),
                        FullAuth::Stop => return Ok(()),
                    }
                } else {
                    token_for(&plugin, password, &scramble)
                };
                c.write(&reply).await?;
            }
            Some(0x01) => match p.get(1) {
                Some(0x03) if p.len() == 2 => {}
                Some(0x04) if p.len() == 2 => {
                    if c.tls {
                        let mut v = password.as_bytes().to_vec();
                        v.push(0);
                        c.write(&v).await?;
                    } else {
                        match full_auth {
                            FullAuth::Rsa => {
                                let req = if plugin == "sha256_password" { 1 } else { 2 };
                                c.write(&[req]).await?;
                            }
                            FullAuth::Cleartext => {
                                let mut v = password.as_bytes().to_vec();
                                v.push(0);
                                c.write(&v).await?;
                            }
                            FullAuth::Stop => return Ok(()),
                        }
                    }
                }
                _ => {
                    let pem = &p[1..];
                    match rsa_encrypt(pem, password, &scramble) {
                        Some(v) => c.write(&v).await?,
                        None => return Err("unparsable public key".into()),
                    }
                }
            },
            _ => return Ok(()),
        }
    }
    Ok(())
}

/// The fixed part of the handshake response (also the whole SSL request).
fn response_head(caps: u32, charset: u8, ext: u32) -> Vec<u8> {
    let mut p = caps.to_le_bytes().to_vec();
    p.extend_from_slice(&16_777_216u32.to_le_bytes());
    p.push(charset);
    p.extend_from_slice(&[0u8; 19]);
    p.extend_from_slice(&ext.to_le_bytes());
    p
}

/// The bits of MariaDB extended capability names.
fn ext_of(names: &[String]) -> u32 {
    names
        .iter()
        .filter_map(|n| {
            rsh_proto_mysql::codec::ext_caps::NAMES
                .iter()
                .find(|(x, _)| x == n)
        })
        .fold(0, |acc, (_, bit)| acc | bit)
}

async fn ssl_request(
    c: &mut Client,
    connector: &dyn Connector,
    caps: u32,
    charset: u8,
    ext: u32,
) -> Result<(), String> {
    let p = response_head(caps, charset, ext);
    c.write(&p).await?;
    let placeholder: BoxStream = Box::new(tokio::io::duplex(1).0);
    let s = std::mem::replace(&mut c.s, placeholder);
    c.s = connector.tls(s).await.map_err(|e| e.to_string())?;
    c.tls = true;
    Ok(())
}

fn hexv(s: &str) -> Result<Vec<u8>, String> {
    let clean: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    hex::decode(clean).map_err(|e| e.to_string())
}

async fn run_step(
    c: &mut Client,
    connector: &dyn Connector,
    step: &Step,
    rec: &mut Rec<'_>,
) -> Result<(), String> {
    match step {
        Step::Greeting {} => {
            if let Some(p) = next(c, rec).await? {
                c.greeting = parse_greeting(&p).unwrap_or_default();
            }
        }
        Step::Tls { caps } => match caps {
            None => c.want_tls = true,
            Some(names) => ssl_request(c, connector, caps_of(names) | SSL, 255, 0).await?,
        },
        Step::Login(l) => {
            let names = l
                .caps
                .clone()
                .unwrap_or_else(|| DEFAULT_CAPS.iter().map(|s| (*s).to_owned()).collect());
            let mut caps = caps_of(&names);
            if l.db.is_some() {
                caps |= CONNECT_WITH_DB;
            }
            let ext = l.ext.as_deref().map(ext_of);
            if ext.is_some() {
                caps &= !LONG_PASSWORD;
            }
            let ext = ext.unwrap_or(0);
            if c.want_tls {
                c.want_tls = false;
                ssl_request(c, connector, caps | SSL, l.charset, ext).await?;
            }
            if c.tls {
                caps |= SSL;
            }
            c.caps = caps & c.greeting.caps;
            let auth = match &l.auth_hex {
                Some(h) => hexv(h)?,
                None => token_for(
                    l.plugin.as_deref().unwrap_or("mysql_native_password"),
                    &l.password,
                    &c.greeting.scramble,
                ),
            };
            let mut p = response_head(caps, l.charset, ext);
            p.extend_from_slice(l.user.as_bytes());
            p.push(0);
            if caps & LENENC_DATA != 0 {
                lenenc_str(&mut p, &auth);
            } else if caps & SECURE_CONNECTION != 0 {
                p.push(auth.len() as u8);
                p.extend_from_slice(&auth);
            } else {
                p.extend_from_slice(&auth);
                p.push(0);
            }
            if let Some(db) = &l.db {
                p.extend_from_slice(db.as_bytes());
                p.push(0);
            }
            if caps & PLUGIN_AUTH != 0
                && let Some(pl) = &l.plugin
            {
                p.extend_from_slice(pl.as_bytes());
                p.push(0);
            }
            if caps & CONNECT_ATTRS != 0 {
                let mut a = Vec::new();
                for (k, v) in &l.attrs {
                    lenenc_str(&mut a, k.as_bytes());
                    lenenc_str(&mut a, v.as_bytes());
                }
                lenenc_str(&mut p, &a);
            }
            c.write(&p).await?;
            auth_exchange(c, rec, &l.password, l.full_auth, l.on_switch).await?;
        }
        Step::Query(q) => {
            c.seq = 0;
            let mut p = vec![0x03];
            if c.caps & QUERY_ATTRIBUTES != 0 {
                p.extend_from_slice(&[0, 1]);
            }
            p.extend_from_slice(q.as_bytes());
            c.write(&p).await?;
            read_response(c, ReadKind::Result, rec).await?;
        }
        Step::Command { hex, read } => {
            c.seq = 0;
            c.write(&hexv(hex)?).await?;
            read_response(c, *read, rec).await?;
        }
        Step::Packet { hex, seq, read } => {
            if let Some(s) = seq {
                c.seq = *s;
            }
            c.write(&hexv(hex)?).await?;
            read_response(c, *read, rec).await?;
        }
        Step::Raw { hex, read } => {
            c.raw(&hexv(hex)?).await?;
            read_response(c, *read, rec).await?;
        }
        Step::Prepare(q) => {
            c.seq = 0;
            let mut p = vec![0x16];
            p.extend_from_slice(q.as_bytes());
            c.write(&p).await?;
            read_response(c, ReadKind::Prepare, rec).await?;
        }
        Step::Execute {
            params,
            cursor,
            idle,
            last,
        } => {
            c.seq = 0;
            let mut p = vec![0x17];
            let id = if *last { u32::MAX } else { c.stmt };
            p.extend_from_slice(&id.to_le_bytes());
            p.push(u8::from(*cursor)); // CURSOR_TYPE_READ_ONLY
            p.extend_from_slice(&1u32.to_le_bytes());
            let n = params.len();
            if c.caps & QUERY_ATTRIBUTES != 0 {
                // PARAMETER_COUNT_AVAILABLE is set by default with query attributes.
                lenenc(&mut p, n as u64);
            }
            if n > 0 {
                let mut bitmap = vec![0u8; n.div_ceil(8)];
                for (i, v) in params.iter().enumerate() {
                    if v.is_none() {
                        bitmap[i / 8] |= 1 << (i % 8);
                    }
                }
                p.extend_from_slice(&bitmap);
                p.push(1);
                for _ in params {
                    p.extend_from_slice(&[0xfd, 0x00]);
                    if c.caps & QUERY_ATTRIBUTES != 0 {
                        p.push(0); // empty attribute name
                    }
                }
                for v in params.iter().flatten() {
                    lenenc_str(&mut p, v.as_bytes());
                }
            }
            c.write(&p).await?;
            let read = if *cursor || *idle {
                ReadKind::Idle
            } else {
                ReadKind::Binary
            };
            read_response(c, read, rec).await?;
        }
        Step::Fetch { rows } => {
            c.seq = 0;
            let mut p = vec![0x1c];
            p.extend_from_slice(&c.stmt.to_le_bytes());
            p.extend_from_slice(&rows.to_le_bytes());
            c.write(&p).await?;
            read_response(c, ReadKind::Idle, rec).await?;
        }
        Step::Bulk { flags, rows } => {
            c.seq = 0;
            let mut p = vec![0xfa];
            p.extend_from_slice(&c.stmt.to_le_bytes());
            p.extend_from_slice(&flags.to_le_bytes());
            if flags & 128 != 0 {
                for _ in 0..c.stmt_params {
                    p.extend_from_slice(&[0xfd, 0x00]);
                }
            }
            for row in rows {
                for v in row {
                    match v.as_deref() {
                        None => p.push(1),
                        Some("$default") => p.push(2),
                        Some("$ignore") => p.push(3),
                        Some(v) => {
                            p.push(0);
                            lenenc_str(&mut p, v.as_bytes());
                        }
                    }
                }
            }
            c.write(&p).await?;
            read_response(c, ReadKind::Idle, rec).await?;
        }
        Step::StmtReset {} => {
            c.seq = 0;
            let mut p = vec![0x1a];
            p.extend_from_slice(&c.stmt.to_le_bytes());
            c.write(&p).await?;
            read_response(c, ReadKind::One, rec).await?;
        }
        Step::StmtClose {} => {
            c.seq = 0;
            let mut p = vec![0x19];
            p.extend_from_slice(&c.stmt.to_le_bytes());
            c.write(&p).await?;
        }
        Step::ChangeUser(u) => {
            c.seq = 0;
            let auth = token_for(
                u.plugin.as_deref().unwrap_or("mysql_native_password"),
                &u.password,
                &c.greeting.scramble,
            );
            let mut p = vec![0x11];
            p.extend_from_slice(u.user.as_bytes());
            p.push(0);
            p.push(auth.len() as u8);
            p.extend_from_slice(&auth);
            p.extend_from_slice(u.db.as_bytes());
            p.push(0);
            p.extend_from_slice(&u16::from(u.charset).to_le_bytes());
            if let Some(pl) = &u.plugin {
                p.extend_from_slice(pl.as_bytes());
                p.push(0);
            }
            if c.caps & CONNECT_ATTRS != 0 {
                lenenc_str(&mut p, &[]);
            }
            c.write(&p).await?;
            auth_exchange(c, rec, &u.password, FullAuth::Rsa, OnSwitch::Answer).await?;
        }
        Step::Read(k) => read_response(c, *k, rec).await?,
        Step::Sleep(ms) => tokio::time::sleep(Duration::from_millis(*ms)).await,
        Step::CloseCheck { ms } => {
            let saved = c.timeout;
            c.timeout = Duration::from_millis(*ms);
            loop {
                if next(c, rec).await?.is_none() {
                    break;
                }
            }
            c.timeout = saved;
            if rec.r.end == "timeout" {
                rec.r.end = "open".into();
            }
        }
    }
    Ok(())
}

fn step_kind(s: &Step) -> &'static str {
    match s {
        Step::Greeting {} => "greeting",
        Step::Tls { .. } => "tls",
        Step::Login(_) => "login",
        Step::Query(_) => "query",
        Step::Command { .. } => "command",
        Step::Packet { .. } => "packet",
        Step::Raw { .. } => "raw",
        Step::Prepare(_) => "prepare",
        Step::Execute { .. } => "execute",
        Step::Fetch { .. } => "fetch",
        Step::Bulk { .. } => "bulk",
        Step::StmtReset {} => "stmt_reset",
        Step::StmtClose {} => "stmt_close",
        Step::ChangeUser(_) => "change_user",
        Step::Read(_) => "read",
        Step::Sleep(_) => "sleep",
        Step::CloseCheck { .. } => "close_check",
    }
}

/// Runs one scenario on a fresh connection.
pub async fn run(connector: &dyn Connector, sc: &Scenario, timeout: Duration) -> Recording {
    let mut out = Recording {
        id: sc.id.clone(),
        steps: Vec::new(),
    };
    let s = match connector.connect().await {
        Ok(s) => s,
        Err(e) => {
            out.steps.push(StepRecord {
                step: 0,
                kind: "connect".into(),
                packets: Vec::new(),
                end: format!("error: {e}"),
                first_us: None,
            });
            return out;
        }
    };
    let mut c = Client {
        s,
        buf: Vec::new(),
        seq: 0,
        timeout,
        greeting: GreetingInfo::default(),
        caps: 0,
        stmt: 0,
        stmt_params: 0,
        closed: false,
        tls: false,
        want_tls: false,
        last_write: None,
    };
    for (i, step) in sc.steps.iter().enumerate() {
        let mut r = StepRecord {
            step: i,
            kind: step_kind(step).into(),
            packets: Vec::new(),
            end: String::new(),
            first_us: None,
        };
        if c.closed && !matches!(step, Step::Sleep(_)) {
            r.end = "eof".into();
            out.steps.push(r);
            continue;
        }
        let res = run_step(&mut c, connector, step, &mut Rec { r: &mut r }).await;
        if let Err(e) = res {
            r.end = format!("error: {e}");
        } else if r.end.is_empty() {
            r.end = "ok".into();
        }
        out.steps.push(r);
    }
    let _ = c.s.shutdown().await;
    out
}

// ---------------------------------------------------------------------------------------------
// Normalisation
// ---------------------------------------------------------------------------------------------

/// Observations of masked values, for class checks.
#[derive(Clone, Debug, Default)]
pub struct Observed {
    /// Scramble bytes seen (greeting and switch).
    pub scramble_bytes: Vec<u8>,
    /// Scramble lengths.
    pub scramble_lens: Vec<usize>,
    /// Connection ids in greeting order.
    pub conn_ids: Vec<u32>,
    /// Public keys seen.
    pub public_keys: Vec<String>,
}

fn mask_ranges(p: &[u8], ranges: &[(usize, usize, &str)]) -> String {
    let mut s = String::new();
    let mut at = 0;
    for (a, b, name) in ranges {
        s.push_str(&escape(&p[at..*a]));
        s.push_str(&format!("<{name}:{}>", b - a));
        at = *b;
    }
    s.push_str(&escape(&p[at..]));
    s
}

/// Masks the per-connection values of one recording and applies the regex masks.
pub fn normalize(
    rec: &Recording,
    masks: &[regex::Regex],
    replace: &[String],
    obs: &mut Observed,
) -> Recording {
    let mut out = rec.clone();
    let mut auth_phase = true;
    for st in &mut out.steps {
        st.first_us = None;
        if st.kind == "change_user" {
            auth_phase = true;
        }
        let mut packets = Vec::new();
        for line in &st.packets {
            let (seq, text) = line.split_once('|').unwrap_or(("?", line));
            let p = unescape(text);
            let mut t = escape(&p);
            if st.kind == "greeting" {
                if let Some(g) = parse_greeting(&p) {
                    obs.conn_ids.push(g.conn_id);
                    obs.scramble_bytes.extend_from_slice(&g.scramble);
                    obs.scramble_lens.push(g.scramble.len());
                    t = mask_ranges(&p, &g.ranges);
                }
            } else if auth_phase && p.first() == Some(&0xfe) && p.len() > 9 {
                // Auth switch request: plugin NUL scramble [NUL].
                let body = &p[1..];
                if let Some(end) = body.iter().position(|&b| b == 0) {
                    let start = 1 + end + 1;
                    let mut stop = p.len();
                    if p.last() == Some(&0) {
                        stop -= 1;
                    }
                    if stop > start {
                        obs.scramble_bytes.extend_from_slice(&p[start..stop]);
                        obs.scramble_lens.push(stop - start);
                        t = mask_ranges(&p, &[(start, stop, "scramble")]);
                    }
                }
            } else if p.first() == Some(&0x01) && p.get(1..11) == Some(b"-----BEGIN") {
                let pem = String::from_utf8_lossy(&p[1..]).into_owned();
                obs.public_keys.push(pem.clone());
                let lines: Vec<&str> = pem.split('\n').collect();
                let body: usize = lines
                    .iter()
                    .filter(|l| !l.starts_with("-----") && !l.is_empty())
                    .map(|l| l.len())
                    .sum();
                let head = lines.first().copied().unwrap_or_default();
                let tail = lines
                    .iter()
                    .rev()
                    .find(|l| l.starts_with("-----END"))
                    .copied()
                    .unwrap_or_default();
                t = format!(
                    "\\x01{}\\x0a<pem-base64:{} chars in {} lines>{}\\x0a",
                    escape(head.as_bytes()),
                    body,
                    lines.len().saturating_sub(3),
                    escape(tail.as_bytes())
                );
            }
            if p.first() == Some(&0x00) && (st.kind == "login" || st.kind == "change_user") {
                auth_phase = false;
            }
            for (re, rep) in masks.iter().zip(replace) {
                t = re.replace_all(&t, rep.as_str()).into_owned();
            }
            packets.push(format!("{seq}|{t}"));
        }
        st.packets = packets;
    }
    out
}

/// Compiles the masks of the file and of a scenario.
pub fn compile_masks(file: &ScenarioFile, sc: &Scenario) -> (Vec<regex::Regex>, Vec<String>) {
    let mut res = Vec::new();
    let mut rep = Vec::new();
    for m in file.masks.iter().chain(&sc.masks) {
        res.push(regex::Regex::new(&m.pattern).expect("mask regex"));
        rep.push(m.replace.clone());
    }
    (res, rep)
}

/// Line-oriented difference of two normalised recordings (empty when equal).
pub fn compare(expected: &Recording, got: &Recording) -> Vec<String> {
    let mut d = Vec::new();
    let n = expected.steps.len().max(got.steps.len());
    for i in 0..n {
        let (e, g) = (expected.steps.get(i), got.steps.get(i));
        match (e, g) {
            (Some(e), Some(g)) => {
                if e.end != g.end {
                    d.push(format!(
                        "{} step {i} ({}): end {:?} != {:?}",
                        expected.id, e.kind, e.end, g.end
                    ));
                }
                let m = e.packets.len().max(g.packets.len());
                for j in 0..m {
                    let (a, b) = (e.packets.get(j), g.packets.get(j));
                    if a != b {
                        d.push(format!(
                            "{} step {i} ({}) packet {j}:\n  reference: {}\n  engine:    {}",
                            expected.id,
                            e.kind,
                            a.map_or("<none>", String::as_str),
                            b.map_or("<none>", String::as_str)
                        ));
                    }
                }
            }
            _ => d.push(format!(
                "{} step {i}: present on one side only",
                expected.id
            )),
        }
    }
    d
}
