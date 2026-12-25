//! Shared test toolkit: fixture persona, a fake token exchange, an event collector and a minimal
//! SMB2 client that builds requests byte by byte (independently of the engine's encoders).
#![allow(dead_code)]

pub mod ntlm;
pub mod smb1;

use std::sync::Arc;

use aes::Aes128;
use cmac::Cmac;
use hmac::{Hmac, KeyInit, Mac};
use parking_lot::Mutex;
use rsh_base::{
    AuthDecision, CapturedCredential, CapturedSecret, ConnInfo, Mechanism, TestEnv, TokenExchange,
    TokenExchangeFactory, TokenStep,
};
use rsh_proto_smb::{
    BasicHandler, FileTimes, MemFs, SmbEvent, SmbFilesystem, SmbPersona, SmbSummary,
    filetime_from_unix, serve_connection,
};
use sha2::{Digest, Sha256, Sha512};
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
use tokio::task::JoinHandle;

pub const FIXTURE: &str = include_str!("../fixtures/illustrative-windows-file-server.yaml");
pub const HONEY_USER: &str = "honey";
pub const HONEY_PASS: &str = "Winter2026!";
pub const HONEY_KEY: [u8; 16] = [0x42; 16];

pub fn persona() -> SmbPersona {
    serde_yaml_ng::from_str(FIXTURE).unwrap_or_else(|e| panic!("fixture: {e}"))
}

/// Overlay that switches on what the base fixture leaves off (see the file).
pub const OVERLAY: &str = include_str!("../fixtures/illustrative-caching-smb1-overlay.yaml");

/// Native `lsarpc` and `samr` pipes with an account database (see the file).
pub const DIRECTORY: &str = include_str!("../fixtures/illustrative-directory-overlay.yaml");

/// Administrative shares and the `svcctl` and `winreg` pipes (see the file).
pub const ADMIN: &str = include_str!("../fixtures/illustrative-admin-overlay.yaml");

/// The base fixture with [`ADMIN`] merged over it.
pub fn admin_persona() -> SmbPersona {
    merged(ADMIN)
}

/// The base fixture with [`OVERLAY`] merged over it, key by key.
pub fn overlay_persona() -> SmbPersona {
    merged(OVERLAY)
}

/// The base fixture with [`DIRECTORY`] merged over it.
pub fn directory_persona() -> SmbPersona {
    merged(DIRECTORY)
}

fn merged(overlay: &str) -> SmbPersona {
    merged_on(FIXTURE, overlay)
}

/// The persona `base` with `overlay` merged over it, key by key.
pub fn merged_on(base: &str, overlay: &str) -> SmbPersona {
    let parse = |s: &str| -> serde_yaml_ng::Value {
        serde_yaml_ng::from_str(s).unwrap_or_else(|e| panic!("fixture: {e}"))
    };
    let mut v = parse(base);
    merge(&mut v, parse(overlay));
    let p: SmbPersona =
        serde_yaml_ng::from_value(v).unwrap_or_else(|e| panic!("merged persona: {e}"));
    p.validate()
        .unwrap_or_else(|e| panic!("merged persona: {e}"));
    p
}

fn merge(base: &mut serde_yaml_ng::Value, over: serde_yaml_ng::Value) {
    use serde_yaml_ng::Value;
    match (base, over) {
        (Value::Mapping(b), Value::Mapping(o)) => {
            for (k, v) in o {
                match b.get_mut(&k) {
                    // A tagged enum (`smb1.fallback`) is replaced whole.
                    Some(slot) if v.get("action").is_none() => merge(slot, v),
                    Some(slot) => *slot = v,
                    None => {
                        b.insert(k, v);
                    }
                }
            }
        }
        (b, o) => *b = o,
    }
}

// ---------------------------------------------------------------------------------------------
// Fake token exchange: a toy mechanism with ASCII tokens.
//   "anon"                      -> complete, anonymous credential, rejected
//   "hello" then "user:U:P"     -> continue("challenge"), then complete; U/P == honey accepted
//   anything else               -> failed
// ---------------------------------------------------------------------------------------------

pub struct FakeAuth;

struct FakeExchange {
    legs: u32,
}

impl TokenExchange for FakeExchange {
    fn step(&mut self, token: &[u8]) -> TokenStep {
        self.legs += 1;
        let t = String::from_utf8_lossy(token).into_owned();
        if t == "anon" {
            return TokenStep::Complete {
                output: Some(b"done".to_vec()),
                credential: CapturedCredential {
                    mechanism: "fake".into(),
                    username: None,
                    domain: None,
                    workstation: Some("WS-ANON".into()),
                    secret: CapturedSecret::None,
                },
                decision: AuthDecision::Reject,
                session_key: None,
            };
        }
        if t == "hello" && self.legs == 1 {
            return TokenStep::Continue(b"challenge".to_vec());
        }
        if let Some(rest) = t.strip_prefix("user:") {
            let (u, p) = rest.split_once(':').unwrap_or((rest, ""));
            let ok = u == HONEY_USER && p == HONEY_PASS;
            return TokenStep::Complete {
                output: Some(b"done".to_vec()),
                credential: CapturedCredential {
                    mechanism: "fake".into(),
                    username: Some(u.to_owned()),
                    domain: Some("RETAIL".into()),
                    workstation: Some("POS-07".into()),
                    secret: CapturedSecret::Plaintext {
                        password: p.to_owned(),
                    },
                },
                decision: if ok {
                    AuthDecision::Accept {
                        principal: format!("RETAIL\\{u}"),
                    }
                } else {
                    AuthDecision::Reject
                },
                session_key: ok.then(|| HONEY_KEY.to_vec()),
            };
        }
        TokenStep::Failed {
            output: None,
            reason: format!("unexpected token {t:?}"),
        }
    }
}

impl TokenExchangeFactory for FakeAuth {
    fn start(&self, _m: Mechanism, _service: &str, _conn: &ConnInfo) -> Box<dyn TokenExchange> {
        Box::new(FakeExchange { legs: 0 })
    }
}

// ---------------------------------------------------------------------------------------------
// Filesystems and engine start-up
// ---------------------------------------------------------------------------------------------

pub fn t(secs: u64) -> FileTimes {
    FileTimes::all(filetime_from_unix(secs))
}

pub fn public_fs() -> Arc<MemFs> {
    let fs = MemFs::new(t(1_700_000_000), 0x1000).with_writes(1024 * 1024);
    fs.add_file(
        "Bienvenue.txt",
        b"Bienvenue au magasin 012\r\n".to_vec(),
        t(1_760_000_000),
    )
    .unwrap_or_else(|e| panic!("{e}"));
    fs.add_file(
        "Procedures\\Ouverture caisse.docx",
        vec![0x50, 0x4B, 3, 4, 1, 2, 3, 4, 5, 6],
        t(1_761_000_000),
    )
    .unwrap_or_else(|e| panic!("{e}"));
    fs.add_dir("Plans", t(1_762_000_000))
        .unwrap_or_else(|e| panic!("{e}"));
    let big: Vec<u8> = (0..200_000u32).map(|i| (i % 251) as u8).collect();
    fs.add_file("Archives\\inventaire.csv", big, t(1_763_000_000))
        .unwrap_or_else(|e| panic!("{e}"));
    Arc::new(fs)
}

pub fn finance_fs() -> Arc<MemFs> {
    let fs = MemFs::new(t(1_700_000_000), 0x2000);
    fs.add_file(
        "Budget 2026.xlsx",
        b"PK\x03\x04budget".to_vec(),
        t(1_764_000_000),
    )
    .unwrap_or_else(|e| panic!("{e}"));
    Arc::new(fs)
}

pub type Events = Arc<Mutex<Vec<SmbEvent>>>;

pub struct Running {
    pub client: Client,
    pub events: Events,
    pub task: JoinHandle<Result<SmbSummary, rsh_proto_smb::SmbError>>,
}

pub fn start_with(persona: SmbPersona) -> Running {
    start_with_share(persona, public_fs())
}

/// The engine with `public` behind the share `Public`.
pub fn start_with_share(persona: SmbPersona, public: Arc<dyn SmbFilesystem>) -> Running {
    let events: Events = Arc::new(Mutex::new(Vec::new()));
    let sink = events.clone();
    let finance: Arc<dyn SmbFilesystem> = finance_fs();
    let handler = BasicHandler::new(Arc::new(FakeAuth))
        .with_share("Public", public)
        .with_share("Finance", finance)
        .with_share("ADMIN$", finance_fs())
        .with_share("C$", finance_fs())
        .with_sink(Arc::new(move |_c, e| sink.lock().push(e)));
    let (a, b) = tokio::io::duplex(1 << 20);
    let env = Arc::new(TestEnv::default());
    let task = tokio::spawn(serve_connection(
        b,
        ConnInfo::for_test(),
        Arc::new(persona),
        Arc::new(handler),
        env,
    ));
    Running {
        client: Client::new(a),
        events,
        task,
    }
}

pub fn start() -> Running {
    start_with(persona())
}

// ---------------------------------------------------------------------------------------------
// Little-endian helpers
// ---------------------------------------------------------------------------------------------

pub fn le16(b: &[u8], o: usize) -> u16 {
    u16::from_le_bytes([b[o], b[o + 1]])
}
pub fn le32(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]])
}
pub fn le64(b: &[u8], o: usize) -> u64 {
    let mut a = [0u8; 8];
    a.copy_from_slice(&b[o..o + 8]);
    u64::from_le_bytes(a)
}
pub fn utf16(s: &str) -> Vec<u8> {
    s.encode_utf16().flat_map(u16::to_le_bytes).collect()
}
pub fn from_utf16(b: &[u8]) -> String {
    let u: Vec<u16> = b
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    String::from_utf16_lossy(&u)
}

// ---------------------------------------------------------------------------------------------
// Signing (independent implementation for verification)
// ---------------------------------------------------------------------------------------------

pub fn kdf(key: &[u8; 16], label: &[u8], ctx: &[u8]) -> [u8; 16] {
    let mut m = <Hmac<Sha256> as KeyInit>::new_from_slice(key).unwrap_or_else(|_| panic!());
    m.update(&[0, 0, 0, 1]);
    m.update(label);
    m.update(&[0]);
    m.update(ctx);
    m.update(&[0, 0, 0, 128]);
    let out = m.finalize().into_bytes();
    let mut k = [0u8; 16];
    k.copy_from_slice(&out[..16]);
    k
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Algo {
    Hmac,
    Cmac,
}

pub fn mac(algo: Algo, key: &[u8; 16], msg: &[u8]) -> [u8; 16] {
    let mut copy = msg.to_vec();
    copy[48..64].fill(0);
    let mut out = [0u8; 16];
    match algo {
        Algo::Hmac => {
            let mut m = <Hmac<Sha256> as KeyInit>::new_from_slice(key).unwrap_or_else(|_| panic!());
            m.update(&copy);
            out.copy_from_slice(&m.finalize().into_bytes()[..16]);
        }
        Algo::Cmac => {
            let mut m = <Cmac<Aes128> as KeyInit>::new_from_slice(key).unwrap_or_else(|_| panic!());
            m.update(&copy);
            out.copy_from_slice(&m.finalize().into_bytes()[..16]);
        }
    }
    out
}

pub fn sha512_chain(h: &mut [u8; 64], msg: &[u8]) {
    let mut d = Sha512::new();
    d.update(&h[..]);
    d.update(msg);
    h.copy_from_slice(&d.finalize());
}

// ---------------------------------------------------------------------------------------------
// Client
// ---------------------------------------------------------------------------------------------

pub mod cmd {
    pub const NEGOTIATE: u16 = 0;
    pub const SESSION_SETUP: u16 = 1;
    pub const LOGOFF: u16 = 2;
    pub const TREE_CONNECT: u16 = 3;
    pub const TREE_DISCONNECT: u16 = 4;
    pub const CREATE: u16 = 5;
    pub const CLOSE: u16 = 6;
    pub const READ: u16 = 8;
    pub const WRITE: u16 = 9;
    pub const LOCK: u16 = 10;
    pub const IOCTL: u16 = 11;
    pub const CANCEL: u16 = 12;
    pub const ECHO: u16 = 13;
    pub const QUERY_DIRECTORY: u16 = 14;
    pub const CHANGE_NOTIFY: u16 = 15;
    pub const QUERY_INFO: u16 = 16;
    pub const SET_INFO: u16 = 17;
    pub const OPLOCK_BREAK: u16 = 18;
}

/// One response message.
#[derive(Clone, Debug)]
pub struct Resp {
    pub raw: Vec<u8>,
}

impl Resp {
    pub fn status(&self) -> u32 {
        le32(&self.raw, 8)
    }
    pub fn command(&self) -> u16 {
        le16(&self.raw, 12)
    }
    pub fn credits(&self) -> u16 {
        le16(&self.raw, 14)
    }
    pub fn flags(&self) -> u32 {
        le32(&self.raw, 16)
    }
    pub fn message_id(&self) -> u64 {
        le64(&self.raw, 24)
    }
    pub fn tree_id(&self) -> u32 {
        le32(&self.raw, 36)
    }
    pub fn session_id(&self) -> u64 {
        le64(&self.raw, 40)
    }
    pub fn signature(&self) -> [u8; 16] {
        let mut s = [0u8; 16];
        s.copy_from_slice(&self.raw[48..64]);
        s
    }
    pub fn body(&self) -> &[u8] {
        &self.raw[64..]
    }
    pub fn signed(&self) -> bool {
        self.flags() & 8 != 0
    }
    /// The `FileId` of a CREATE response.
    pub fn file_id(&self) -> [u8; 16] {
        let mut f = [0u8; 16];
        f.copy_from_slice(&self.body()[64..80]);
        f
    }
    /// Output buffer of QUERY_DIRECTORY / QUERY_INFO responses.
    pub fn output(&self) -> Vec<u8> {
        let off = le16(self.body(), 2) as usize;
        let len = le32(self.body(), 4) as usize;
        if len == 0 {
            return Vec::new();
        }
        self.raw[off..off + len].to_vec()
    }
    /// Data of a READ response.
    pub fn read_data(&self) -> Vec<u8> {
        let off = self.body()[2] as usize;
        let len = le32(self.body(), 4) as usize;
        self.raw[off..off + len].to_vec()
    }
    /// Output of an IOCTL response.
    pub fn ioctl_output(&self) -> Vec<u8> {
        let off = le32(self.body(), 32) as usize;
        let len = le32(self.body(), 36) as usize;
        if len == 0 {
            return Vec::new();
        }
        self.raw[off..off + len].to_vec()
    }
}

pub struct Client {
    pub io: DuplexStream,
    /// Every byte this client has written, for replay.
    pub sent: Vec<u8>,
    pub message_id: u64,
    pub session_id: u64,
    pub tree_id: u32,
    pub sign: Option<(Algo, [u8; 16])>,
    pub dialect: u16,
    /// Session pre-authentication hash of the last successful 3.1.1 login.
    pub session_preauth: Option<[u8; 64]>,
}

pub const ANY_FILE: [u8; 16] = [0xFF; 16];

impl Client {
    pub fn new(io: DuplexStream) -> Self {
        Self {
            io,
            sent: Vec::new(),
            message_id: 0,
            session_id: 0,
            tree_id: 0,
            sign: None,
            dialect: 0,
            session_preauth: None,
        }
    }

    pub async fn send_frame(&mut self, payload: &[u8]) {
        let l = (payload.len() as u32).to_be_bytes();
        let mut f = vec![0, l[1], l[2], l[3]];
        f.extend_from_slice(payload);
        self.sent.extend_from_slice(&f);
        self.io
            .write_all(&f)
            .await
            .unwrap_or_else(|e| panic!("send: {e}"));
    }

    pub async fn send_raw(&mut self, bytes: &[u8]) {
        self.sent.extend_from_slice(bytes);
        self.io
            .write_all(bytes)
            .await
            .unwrap_or_else(|e| panic!("send: {e}"));
    }

    /// Reads one transport frame: (type, payload). `None` at end of stream.
    pub async fn recv_frame(&mut self) -> Option<(u8, Vec<u8>)> {
        let mut h = [0u8; 4];
        let r = tokio::time::timeout(
            std::time::Duration::from_secs(10),
            self.io.read_exact(&mut h),
        )
        .await
        .unwrap_or_else(|_| panic!("timed out waiting for a frame"));
        r.ok()?;
        let len = u32::from_be_bytes([0, h[1], h[2], h[3]]) as usize;
        let mut p = vec![0u8; len];
        self.io.read_exact(&mut p).await.ok()?;
        Some((h[0], p))
    }

    pub async fn recv(&mut self) -> Vec<Resp> {
        let (_, p) = self
            .recv_frame()
            .await
            .unwrap_or_else(|| panic!("connection closed"));
        split_compound(&p)
    }

    /// Builds one request message (header + body).
    pub fn message(&mut self, command: u16, body: &[u8], related: bool) -> Vec<u8> {
        let mid = self.message_id;
        self.message_id += 1;
        let mut m = Vec::with_capacity(64 + body.len());
        m.extend_from_slice(&[0xFE, b'S', b'M', b'B']);
        m.extend_from_slice(&64u16.to_le_bytes());
        m.extend_from_slice(&1u16.to_le_bytes());
        m.extend_from_slice(&0u32.to_le_bytes());
        m.extend_from_slice(&command.to_le_bytes());
        m.extend_from_slice(&64u16.to_le_bytes());
        let flags: u32 = if related { 4 } else { 0 };
        m.extend_from_slice(&flags.to_le_bytes());
        m.extend_from_slice(&0u32.to_le_bytes());
        m.extend_from_slice(&mid.to_le_bytes());
        m.extend_from_slice(&0xFEFFu32.to_le_bytes());
        m.extend_from_slice(&self.tree_id.to_le_bytes());
        m.extend_from_slice(&self.session_id.to_le_bytes());
        m.extend_from_slice(&[0u8; 16]);
        m.extend_from_slice(body);
        m
    }

    pub fn sign_message(&self, m: &mut [u8]) {
        if let Some((algo, key)) = self.sign {
            let f = le32(m, 16) | 8;
            m[16..20].copy_from_slice(&f.to_le_bytes());
            let s = mac(algo, &key, m);
            m[48..64].copy_from_slice(&s);
        }
    }

    pub async fn call(&mut self, command: u16, body: &[u8]) -> Resp {
        let mut m = self.message(command, body, false);
        self.sign_message(&mut m);
        self.send_frame(&m).await;
        let mut r = self.recv().await;
        assert_eq!(r.len(), 1, "expected one response");
        let resp = r.remove(0);
        assert_eq!(resp.command(), command);
        if let (Some((algo, key)), true) = (self.sign, resp.signed()) {
            assert_eq!(
                mac(algo, &key, &resp.raw),
                resp.signature(),
                "bad response signature"
            );
        }
        resp
    }

    /// Sends several messages as one compound frame.
    pub async fn compound(&mut self, parts: &[(u16, Vec<u8>, bool)]) -> Vec<Resp> {
        let mut msgs: Vec<Vec<u8>> = parts
            .iter()
            .map(|(c, b, rel)| self.message(*c, b, *rel))
            .collect();
        let n = msgs.len();
        for (i, m) in msgs.iter_mut().enumerate() {
            if i + 1 < n {
                while m.len() % 8 != 0 {
                    m.push(0);
                }
                let l = m.len() as u32;
                m[20..24].copy_from_slice(&l.to_le_bytes());
            }
            self.sign_message(m);
        }
        let frame: Vec<u8> = msgs.concat();
        self.send_frame(&frame).await;
        self.recv().await
    }

    // ---- request bodies ----

    pub fn negotiate_body(
        dialects: &[u16],
        guid: [u8; 16],
        contexts: &[(u16, Vec<u8>)],
    ) -> Vec<u8> {
        let mut b = Vec::new();
        b.extend_from_slice(&36u16.to_le_bytes());
        b.extend_from_slice(&(dialects.len() as u16).to_le_bytes());
        b.extend_from_slice(&1u16.to_le_bytes());
        b.extend_from_slice(&0u16.to_le_bytes());
        b.extend_from_slice(&0x7Fu32.to_le_bytes());
        b.extend_from_slice(&guid);
        let ctx_pos = b.len();
        b.extend_from_slice(&[0u8; 8]);
        for d in dialects {
            b.extend_from_slice(&d.to_le_bytes());
        }
        if dialects.contains(&0x0311) && !contexts.is_empty() {
            while (64 + b.len()) % 8 != 0 {
                b.push(0);
            }
            let off = (64 + b.len()) as u32;
            b[ctx_pos..ctx_pos + 4].copy_from_slice(&off.to_le_bytes());
            b[ctx_pos + 4..ctx_pos + 6].copy_from_slice(&(contexts.len() as u16).to_le_bytes());
            for (i, (ty, data)) in contexts.iter().enumerate() {
                if i > 0 {
                    while (64 + b.len()) % 8 != 0 {
                        b.push(0);
                    }
                }
                b.extend_from_slice(&ty.to_le_bytes());
                b.extend_from_slice(&(data.len() as u16).to_le_bytes());
                b.extend_from_slice(&[0u8; 4]);
                b.extend_from_slice(data);
            }
        }
        b
    }

    pub fn std_contexts() -> Vec<(u16, Vec<u8>)> {
        let mut pre = vec![1, 0, 32, 0, 1, 0];
        pre.extend_from_slice(&[7u8; 32]);
        vec![
            (1, pre),
            (2, vec![2, 0, 2, 0, 1, 0]),
            (8, vec![2, 0, 1, 0, 0, 0]),
        ]
    }

    pub fn session_setup_body(token: &[u8], security_mode: u8) -> Vec<u8> {
        let mut b = Vec::new();
        b.extend_from_slice(&25u16.to_le_bytes());
        b.push(0);
        b.push(security_mode);
        b.extend_from_slice(&1u32.to_le_bytes());
        b.extend_from_slice(&0u32.to_le_bytes());
        b.extend_from_slice(&0x58u16.to_le_bytes());
        b.extend_from_slice(&(token.len() as u16).to_le_bytes());
        b.extend_from_slice(&0u64.to_le_bytes());
        b.extend_from_slice(token);
        b
    }

    pub fn tree_connect_body(path: &str) -> Vec<u8> {
        let p = utf16(path);
        let mut b = Vec::new();
        b.extend_from_slice(&9u16.to_le_bytes());
        b.extend_from_slice(&0u16.to_le_bytes());
        b.extend_from_slice(&0x48u16.to_le_bytes());
        b.extend_from_slice(&(p.len() as u16).to_le_bytes());
        b.extend_from_slice(&p);
        b
    }

    pub fn create_body(
        name: &str,
        access: u32,
        disposition: u32,
        options: u32,
        contexts: &[(&[u8], Vec<u8>)],
    ) -> Vec<u8> {
        let n = utf16(name);
        let mut b = Vec::new();
        b.extend_from_slice(&57u16.to_le_bytes());
        b.push(0);
        b.push(0);
        b.extend_from_slice(&2u32.to_le_bytes());
        b.extend_from_slice(&[0u8; 16]);
        b.extend_from_slice(&access.to_le_bytes());
        b.extend_from_slice(&0u32.to_le_bytes());
        b.extend_from_slice(&7u32.to_le_bytes());
        b.extend_from_slice(&disposition.to_le_bytes());
        b.extend_from_slice(&options.to_le_bytes());
        b.extend_from_slice(&0x78u16.to_le_bytes());
        b.extend_from_slice(&(n.len() as u16).to_le_bytes());
        let ctx_pos = b.len();
        b.extend_from_slice(&[0u8; 8]);
        b.extend_from_slice(&n);
        if n.is_empty() {
            b.push(0);
        }
        if !contexts.is_empty() {
            while b.len() % 8 != 0 {
                b.push(0);
            }
            let start = b.len();
            let mut prev: Option<usize> = None;
            for (name, data) in contexts {
                while b.len() % 8 != 0 {
                    b.push(0);
                }
                let s = b.len();
                if let Some(p) = prev {
                    let rel = (s - p) as u32;
                    b[p..p + 4].copy_from_slice(&rel.to_le_bytes());
                }
                prev = Some(s);
                b.extend_from_slice(&0u32.to_le_bytes());
                b.extend_from_slice(&16u16.to_le_bytes());
                b.extend_from_slice(&(name.len() as u16).to_le_bytes());
                b.extend_from_slice(&0u16.to_le_bytes());
                let doff = if data.is_empty() { 0u16 } else { 24 };
                b.extend_from_slice(&doff.to_le_bytes());
                b.extend_from_slice(&(data.len() as u32).to_le_bytes());
                b.extend_from_slice(name);
                while (b.len() - s) < 24 {
                    b.push(0);
                }
                b.extend_from_slice(data);
            }
            let off = (64 + start) as u32;
            let len = (b.len() - start) as u32;
            b[ctx_pos..ctx_pos + 4].copy_from_slice(&off.to_le_bytes());
            b[ctx_pos + 4..ctx_pos + 8].copy_from_slice(&len.to_le_bytes());
        }
        b
    }

    pub fn close_body(fid: [u8; 16], flags: u16) -> Vec<u8> {
        let mut b = Vec::new();
        b.extend_from_slice(&24u16.to_le_bytes());
        b.extend_from_slice(&flags.to_le_bytes());
        b.extend_from_slice(&0u32.to_le_bytes());
        b.extend_from_slice(&fid);
        b
    }

    pub fn read_body(fid: [u8; 16], offset: u64, length: u32) -> Vec<u8> {
        let mut b = Vec::new();
        b.extend_from_slice(&49u16.to_le_bytes());
        b.push(0x50);
        b.push(0);
        b.extend_from_slice(&length.to_le_bytes());
        b.extend_from_slice(&offset.to_le_bytes());
        b.extend_from_slice(&fid);
        b.extend_from_slice(&0u32.to_le_bytes());
        b.extend_from_slice(&0u32.to_le_bytes());
        b.extend_from_slice(&0u32.to_le_bytes());
        b.extend_from_slice(&0u16.to_le_bytes());
        b.extend_from_slice(&0u16.to_le_bytes());
        b.push(0);
        b
    }

    pub fn write_body(fid: [u8; 16], offset: u64, data: &[u8]) -> Vec<u8> {
        let mut b = Vec::new();
        b.extend_from_slice(&49u16.to_le_bytes());
        b.extend_from_slice(&0x70u16.to_le_bytes());
        b.extend_from_slice(&(data.len() as u32).to_le_bytes());
        b.extend_from_slice(&offset.to_le_bytes());
        b.extend_from_slice(&fid);
        b.extend_from_slice(&[0u8; 16]);
        b.extend_from_slice(data);
        b
    }

    pub fn query_directory_body(
        fid: [u8; 16],
        class: u8,
        flags: u8,
        pattern: &str,
        out: u32,
    ) -> Vec<u8> {
        let p = utf16(pattern);
        let mut b = Vec::new();
        b.extend_from_slice(&33u16.to_le_bytes());
        b.push(class);
        b.push(flags);
        b.extend_from_slice(&0u32.to_le_bytes());
        b.extend_from_slice(&fid);
        b.extend_from_slice(&0x60u16.to_le_bytes());
        b.extend_from_slice(&(p.len() as u16).to_le_bytes());
        b.extend_from_slice(&out.to_le_bytes());
        b.extend_from_slice(&p);
        b
    }

    pub fn query_info_body(fid: [u8; 16], info_type: u8, class: u8, out: u32) -> Vec<u8> {
        let mut b = Vec::new();
        b.extend_from_slice(&41u16.to_le_bytes());
        b.push(info_type);
        b.push(class);
        b.extend_from_slice(&out.to_le_bytes());
        b.extend_from_slice(&0u16.to_le_bytes());
        b.extend_from_slice(&0u16.to_le_bytes());
        b.extend_from_slice(&0u32.to_le_bytes());
        b.extend_from_slice(&0u32.to_le_bytes());
        b.extend_from_slice(&0u32.to_le_bytes());
        b.extend_from_slice(&fid);
        b.push(0);
        b
    }

    pub fn ioctl_body(fid: [u8; 16], code: u32, input: &[u8], max_out: u32) -> Vec<u8> {
        let mut b = Vec::new();
        b.extend_from_slice(&57u16.to_le_bytes());
        b.extend_from_slice(&0u16.to_le_bytes());
        b.extend_from_slice(&code.to_le_bytes());
        b.extend_from_slice(&fid);
        b.extend_from_slice(&0x78u32.to_le_bytes());
        b.extend_from_slice(&(input.len() as u32).to_le_bytes());
        b.extend_from_slice(&0u32.to_le_bytes());
        b.extend_from_slice(&0u32.to_le_bytes());
        b.extend_from_slice(&0u32.to_le_bytes());
        b.extend_from_slice(&max_out.to_le_bytes());
        b.extend_from_slice(&1u32.to_le_bytes());
        b.extend_from_slice(&0u32.to_le_bytes());
        b.extend_from_slice(input);
        b
    }

    pub fn simple_body(structure_size: u16) -> Vec<u8> {
        let mut b = structure_size.to_le_bytes().to_vec();
        b.extend_from_slice(&[0, 0]);
        b
    }

    // ---- flows ----

    /// Negotiates 3.1.1 (or the dialects given) and returns the negotiate response.
    pub async fn negotiate(&mut self, dialects: &[u16]) -> Resp {
        self.negotiate_as(dialects, [0x11; 16]).await
    }

    /// [`Client::negotiate`] under the `ClientGuid` given.
    pub async fn negotiate_as(&mut self, dialects: &[u16], guid: [u8; 16]) -> Resp {
        let body = Self::negotiate_body(dialects, guid, &Self::std_contexts());
        let r = self.call(cmd::NEGOTIATE, &body).await;
        self.dialect = le16(r.body(), 4);
        r
    }

    /// Anonymous session setup.
    pub async fn anonymous(&mut self) -> Resp {
        let r = self
            .call(cmd::SESSION_SETUP, &Self::session_setup_body(b"anon", 1))
            .await;
        self.session_id = r.session_id();
        r
    }

    /// Two-leg login with the fake mechanism; tracks the 3.1.1 pre-auth hash when `preauth`
    /// is given (connection hash after negotiate) and installs the signing key on success.
    pub async fn login(&mut self, user: &str, pass: &str, preauth: Option<[u8; 64]>) -> Resp {
        let mut h = preauth;
        let m1 = self.message(
            cmd::SESSION_SETUP,
            &Self::session_setup_body(b"hello", 1),
            false,
        );
        if let Some(h) = h.as_mut() {
            sha512_chain(h, &m1);
        }
        self.send_frame(&m1).await;
        let r1 = self.recv().await.remove(0);
        assert_eq!(r1.status(), 0xC000_0016, "more processing required");
        if let Some(h) = h.as_mut() {
            sha512_chain(h, &r1.raw);
        }
        self.session_id = r1.session_id();
        let token = format!("user:{user}:{pass}");
        let m2 = self.message(
            cmd::SESSION_SETUP,
            &Self::session_setup_body(token.as_bytes(), 1),
            false,
        );
        if let Some(h) = h.as_mut() {
            sha512_chain(h, &m2);
        }
        self.send_frame(&m2).await;
        let r2 = self.recv().await.remove(0);
        if r2.status() == 0 {
            self.session_preauth = h;
            let key = match (self.dialect, h) {
                (0x0311, Some(h)) => (Algo::Cmac, kdf(&HONEY_KEY, b"SMBSigningKey\0", &h)),
                (d, _) if d >= 0x0300 => {
                    (Algo::Cmac, kdf(&HONEY_KEY, b"SMB2AESCMAC\0", b"SmbSign\0"))
                }
                _ => (Algo::Hmac, HONEY_KEY),
            };
            self.sign = Some(key);
        }
        r2
    }

    pub async fn tree_connect(&mut self, share: &str) -> Resp {
        let r = self
            .call(
                cmd::TREE_CONNECT,
                &Self::tree_connect_body(&format!("\\\\FS-STORE-012\\{share}")),
            )
            .await;
        if r.status() == 0 {
            self.tree_id = r.tree_id();
        }
        r
    }

    pub async fn open(&mut self, name: &str, access: u32, options: u32) -> Resp {
        self.call(
            cmd::CREATE,
            &Self::create_body(name, access, 1, options, &[]),
        )
        .await
    }

    pub async fn close(&mut self, fid: [u8; 16]) -> Resp {
        self.call(cmd::CLOSE, &Self::close_body(fid, 1)).await
    }
}

/// Splits a compound payload into messages.
pub fn split_compound(p: &[u8]) -> Vec<Resp> {
    let mut out = Vec::new();
    let mut pos = 0;
    loop {
        let rest = &p[pos..];
        let next = le32(rest, 20) as usize;
        let len = if next == 0 { rest.len() } else { next };
        out.push(Resp {
            raw: rest[..len].to_vec(),
        });
        if next == 0 {
            break;
        }
        pos += next;
    }
    out
}

/// Parses FileIdBothDirectoryInformation entries into names.
pub fn dir_names(buf: &[u8]) -> Vec<(String, u64, u32)> {
    let mut out = Vec::new();
    let mut pos = 0;
    loop {
        let e = &buf[pos..];
        let next = le32(e, 0) as usize;
        let size = le64(e, 40);
        let attrs = le32(e, 56);
        let nlen = le32(e, 60) as usize;
        out.push((from_utf16(&e[104..104 + nlen]), size, attrs));
        if next == 0 {
            break;
        }
        pos += next;
    }
    out
}

// ---------------------------------------------------------------------------------------------
// DCE/RPC request builders (srvsvc)
// ---------------------------------------------------------------------------------------------

pub const SRVSVC: [u8; 16] = [
    0xc8, 0x4f, 0x32, 0x4b, 0x70, 0x16, 0xd3, 0x01, 0x12, 0x78, 0x5a, 0x47, 0xbf, 0x6e, 0xe1, 0x88,
];
pub const NDR: [u8; 16] = [
    0x04, 0x5d, 0x88, 0x8a, 0xeb, 0x1c, 0xc9, 0x11, 0x9f, 0xe8, 0x08, 0x00, 0x2b, 0x10, 0x48, 0x60,
];

pub fn rpc_header(ptype: u8, call_id: u32, body: &[u8]) -> Vec<u8> {
    let mut p = vec![5, 0, ptype, 3, 0x10, 0, 0, 0];
    let len = (16 + body.len()) as u16;
    p.extend_from_slice(&len.to_le_bytes());
    p.extend_from_slice(&0u16.to_le_bytes());
    p.extend_from_slice(&call_id.to_le_bytes());
    p.extend_from_slice(body);
    p
}

pub fn srvsvc_bind() -> Vec<u8> {
    let mut b = Vec::new();
    b.extend_from_slice(&4280u16.to_le_bytes());
    b.extend_from_slice(&4280u16.to_le_bytes());
    b.extend_from_slice(&0u32.to_le_bytes());
    b.extend_from_slice(&[1, 0, 0, 0]);
    b.extend_from_slice(&0u16.to_le_bytes());
    b.extend_from_slice(&[1, 0]);
    b.extend_from_slice(&SRVSVC);
    b.extend_from_slice(&3u16.to_le_bytes());
    b.extend_from_slice(&0u16.to_le_bytes());
    b.extend_from_slice(&NDR);
    b.extend_from_slice(&2u32.to_le_bytes());
    rpc_header(11, 1, &b)
}

pub fn ndr_wstr(b: &mut Vec<u8>, s: &str) {
    while !b.len().is_multiple_of(4) {
        b.push(0);
    }
    let n = (s.encode_utf16().count() + 1) as u32;
    b.extend_from_slice(&n.to_le_bytes());
    b.extend_from_slice(&0u32.to_le_bytes());
    b.extend_from_slice(&n.to_le_bytes());
    b.extend_from_slice(&utf16(s));
    b.extend_from_slice(&[0, 0]);
}

pub fn share_enum_request(level: u32) -> Vec<u8> {
    let mut s = Vec::new();
    s.extend_from_slice(&0x0002_0000u32.to_le_bytes());
    ndr_wstr(&mut s, "\\\\FS-STORE-012");
    while !s.len().is_multiple_of(4) {
        s.push(0);
    }
    for v in [level, level, 0x0002_0004, 0, 0, 0xFFFF_FFFF, 0x0002_0008, 0] {
        s.extend_from_slice(&u32::to_le_bytes(v));
    }
    let mut body = Vec::new();
    body.extend_from_slice(&(s.len() as u32).to_le_bytes());
    body.extend_from_slice(&0u16.to_le_bytes());
    body.extend_from_slice(&15u16.to_le_bytes());
    body.extend_from_slice(&s);
    rpc_header(0, 2, &body)
}
