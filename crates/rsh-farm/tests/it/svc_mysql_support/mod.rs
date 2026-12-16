//! Helpers for the MySQL service tests: a farm with a MySQL decoy, a small classic-protocol
//! client (greeting, SSL request and TLS, handshake response, `mysql_native_password`,
//! `caching_sha2_password` fast and full, `sha256_password` and `mysql_clear_password` after a
//! switch, `COM_QUERY` and other commands), a MySQL-family CLI from a local container image,
//! and event lookups.
#![allow(dead_code)]
// `ring::default_provider` is deprecated only because it lacks post-quantum groups.
#![allow(deprecated)]

use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;

use rsh_base::Transport;
use rsh_core::fleet::Surface;
use rsh_farm::NodeConfig;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;

use crate::common::*;

// ---------------------------------------------------------------------------------------------
// Farm
// ---------------------------------------------------------------------------------------------

/// Surface port of the MySQL decoy.
pub const MY: u16 = 3306;

/// Accounts of `illustrative-persona-db-01.yaml` for `mysql` (persona A: caching_sha2 by
/// default, native for `legacy`, clear text for `clearuser`, sha256 for `shauser`).
pub const APPUSER: (&str, &str) = ("appuser", "S3cure-app-2026");
pub const LEGACY: (&str, &str) = ("legacy", "legacy-md5-pass");
pub const CLEARUSER: (&str, &str) = ("clearuser", "clear-text-pass");
pub const SHAUSER: (&str, &str) = ("shauser", "sha-two-five-six");

/// Capability bits.
pub mod caps {
    pub const LONG_PASSWORD: u32 = 1;
    pub const CONNECT_WITH_DB: u32 = 8;
    pub const LOCAL_FILES: u32 = 128;
    pub const PROTOCOL_41: u32 = 512;
    pub const SSL: u32 = 2048;
    pub const TRANSACTIONS: u32 = 8192;
    pub const SECURE_CONNECTION: u32 = 32768;
    pub const MULTI_STATEMENTS: u32 = 1 << 16;
    pub const MULTI_RESULTS: u32 = 1 << 17;
    pub const PLUGIN_AUTH: u32 = 1 << 19;
    pub const CONNECT_ATTRS: u32 = 1 << 20;
    pub const PLUGIN_AUTH_LENENC: u32 = 1 << 21;
    pub const DEPRECATE_EOF: u32 = 1 << 24;
}

/// The default client capabilities of the test client.
pub const CLIENT_CAPS: u32 = caps::LONG_PASSWORD
    | caps::CONNECT_WITH_DB
    | caps::PROTOCOL_41
    | caps::TRANSACTIONS
    | caps::SECURE_CONNECTION
    | caps::MULTI_RESULTS
    | caps::PLUGIN_AUTH
    | caps::CONNECT_ATTRS
    | caps::PLUGIN_AUTH_LENENC;

/// The svc-mysql fixture directory.
pub fn fixtures() -> PathBuf {
    crate_dir().join("tests/fixtures/svc-mysql")
}

/// The MySQL surface (TLS from the service descriptor).
pub fn my_surfaces() -> Vec<Surface> {
    vec![Surface {
        port: MY,
        transport: Transport::Tcp,
        protocol: "mysql".into(),
        tls: None,
    }]
}

/// Which service descriptor the decoy uses.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Variant {
    /// `illustrative-mysql-service.yaml` (engine persona my-decoy-a, TLS).
    A,
    /// `illustrative-mysql-service-b.yaml` (engine persona my-decoy-b, no TLS, tiny budget).
    B,
}

/// Registers the database persona, the service descriptor and the engine documents.
pub fn configure_my(c: &mut NodeConfig, variant: Variant) {
    let fx = fixtures();
    let cat = &mut c.catalog;
    for p in cat.personas.values_mut() {
        *p = crate_dir().join("tests/fixtures/svc-postgres/illustrative-persona-db-01.yaml");
    }
    let mut put = |kind: &str, name: &str, path: PathBuf| {
        cat.descriptors
            .entry(kind.into())
            .or_default()
            .insert(name.into(), path);
    };
    let service = match variant {
        Variant::A => "illustrative-mysql-service.yaml",
        Variant::B => "illustrative-mysql-service-b.yaml",
    };
    put("mysql", "illustrative-gateway", fx.join(service));
    put(
        "mysql-persona",
        "illustrative-my-decoy-a",
        fx.join("illustrative-my-decoy-a.yaml"),
    );
    put(
        "mysql-persona",
        "illustrative-my-decoy-b",
        fx.join("illustrative-my-decoy-b.yaml"),
    );
    put(
        "mysql-dialect",
        "illustrative-my-dialect",
        fx.join("illustrative-my-dialect.yaml"),
    );
}

/// A farm serving one MySQL decoy.
pub async fn my_farm(variant: Variant) -> Farm {
    my_farm_with(variant, |_| {}).await
}

/// A farm serving one MySQL decoy, with a further configuration edit.
pub async fn my_farm_with(variant: Variant, edit: impl FnOnce(&mut NodeConfig) + 'static) -> Farm {
    Farm::start(FarmOpts {
        configure: Some(Box::new(move |c: &mut NodeConfig, _| {
            configure_my(c, variant);
            edit(c);
        })),
        decoys_from: Some(Box::new(|f: &Fleet| {
            vec![f.decoy_with(&f.decoy, DECOY_IP, my_surfaces())]
        })),
        ..FarmOpts::default()
    })
    .await
}

// ---------------------------------------------------------------------------------------------
// Client
// ---------------------------------------------------------------------------------------------

/// A byte stream (TCP or TLS).
pub trait Stream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Stream for T {}

const IO_TIMEOUT: Duration = Duration::from_secs(15);

/// The server greeting.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Greeting {
    pub protocol: u8,
    pub version: String,
    pub connection_id: u32,
    pub scramble: Vec<u8>,
    pub capabilities: u32,
    pub charset: u8,
    pub status: u16,
    pub plugin: String,
}

/// An ERR packet.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Err {
    pub code: u16,
    pub state: String,
    pub message: String,
}

impl Err {
    fn parse(p: &[u8]) -> Err {
        let code = u16::from_le_bytes([
            p.get(1).copied().unwrap_or(0),
            p.get(2).copied().unwrap_or(0),
        ]);
        let (state, msg) = if p.get(3) == Some(&b'#') {
            (
                String::from_utf8_lossy(p.get(4..9).unwrap_or_default()).into_owned(),
                p.get(9..).unwrap_or_default(),
            )
        } else {
            (String::new(), p.get(3..).unwrap_or_default())
        };
        Err {
            code,
            state,
            message: String::from_utf8_lossy(msg).into_owned(),
        }
    }
}

/// A deterministic random source for the RSA padding of the tests.
pub struct CountingRng(pub u64);

impl rsa::rand_core::TryRng for CountingRng {
    type Error = core::convert::Infallible;
    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        Ok(self.try_next_u64()? as u32)
    }
    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        self.0 = self
            .0
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        Ok((self.0 >> 11) ^ (self.0 << 7))
    }
    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
        for b in dst {
            *b = self.try_next_u64()? as u8;
        }
        Ok(())
    }
}

impl rsa::rand_core::TryCryptoRng for CountingRng {}

/// What a login produced.
#[derive(Clone, Debug, Default)]
pub struct Login {
    pub ok: bool,
    pub error: Option<Err>,
    /// Plugins the server asked for, in order (the greeting's, then switches).
    pub plugins: Vec<String>,
    /// The caching_sha2 fast-auth answer (3 success, 4 full authentication), if any.
    pub fast_auth: Option<u8>,
}

/// One result of a query.
#[derive(Clone, Debug, Default)]
pub struct QueryOut {
    pub columns: Vec<String>,
    pub rows: Vec<Vec<Option<String>>>,
    pub affected_rows: Option<u64>,
    pub error: Option<Err>,
    /// First byte of the first packet of every response (0x00 OK, 0xFF ERR, 0xFB LOCAL INFILE,
    /// else a column count).
    pub first_bytes: Vec<u8>,
    /// The connection closed before the response ended.
    pub closed: bool,
}

impl QueryOut {
    pub fn first(&self) -> Option<&str> {
        self.rows
            .first()
            .and_then(|r| r.first())
            .and_then(|c| c.as_deref())
    }
}

/// A classic-protocol client with its own read buffer.
pub struct MyConn {
    io: Option<Box<dyn Stream>>,
    buf: Vec<u8>,
    seq: u8,
    pub greeting: Greeting,
    pub caps: u32,
}

fn lenenc_int(p: &[u8], at: &mut usize) -> Option<u64> {
    let b = *p.get(*at)?;
    *at += 1;
    let n = match b {
        0..=0xfa => return Some(u64::from(b)),
        0xfc => 2,
        0xfd => 3,
        0xfe => 8,
        _ => return None,
    };
    let mut v = 0u64;
    for i in 0..n {
        v |= u64::from(*p.get(*at + i)?) << (8 * i);
    }
    *at += n;
    Some(v)
}

fn lenenc_str(p: &[u8], at: &mut usize) -> Option<Option<Vec<u8>>> {
    if p.get(*at) == Some(&0xfb) {
        *at += 1;
        return Some(None);
    }
    let n = usize::try_from(lenenc_int(p, at)?).ok()?;
    let s = p.get(*at..*at + n)?.to_vec();
    *at += n;
    Some(Some(s))
}

fn put_lenenc(out: &mut Vec<u8>, v: usize) {
    if v < 251 {
        out.push(v as u8);
    } else if v < 1 << 16 {
        out.push(0xfc);
        out.extend_from_slice(&(v as u16).to_le_bytes());
    } else {
        out.push(0xfd);
        out.extend_from_slice(&(v as u32).to_le_bytes()[..3]);
    }
}

fn cstr_at(p: &[u8], at: &mut usize) -> String {
    let rest = p.get(*at..).unwrap_or_default();
    let end = rest.iter().position(|&b| b == 0).unwrap_or(rest.len());
    *at += end + 1;
    String::from_utf8_lossy(&rest[..end]).into_owned()
}

impl MyConn {
    /// Connects and reads the greeting.
    pub async fn connect(addr: SocketAddr) -> MyConn {
        let s = TcpStream::connect(addr)
            .await
            .unwrap_or_else(|e| panic!("connect {addr}: {e}"));
        let mut c = MyConn {
            io: Some(Box::new(s)),
            buf: Vec::new(),
            seq: 0,
            greeting: Greeting::default(),
            caps: CLIENT_CAPS,
        };
        let p = c.packet().await.unwrap_or_else(|| panic!("no greeting"));
        assert_ne!(
            p.first(),
            Some(&0xff),
            "error greeting: {:?}",
            Err::parse(&p)
        );
        c.greeting = parse_greeting(&p);
        c
    }

    fn io(&mut self) -> &mut Box<dyn Stream> {
        self.io.as_mut().unwrap_or_else(|| panic!("stream taken"))
    }

    async fn fill(&mut self) -> bool {
        let mut chunk = [0u8; 8192];
        let n = tokio::time::timeout(IO_TIMEOUT, self.io().read(&mut chunk))
            .await
            .unwrap_or_else(|_| panic!("read timed out"))
            .unwrap_or(0);
        self.buf.extend_from_slice(&chunk[..n]);
        n > 0
    }

    /// One packet payload, `None` on close.
    pub async fn packet(&mut self) -> Option<Vec<u8>> {
        loop {
            if self.buf.len() >= 4 {
                let len = usize::from(self.buf[0])
                    | (usize::from(self.buf[1]) << 8)
                    | (usize::from(self.buf[2]) << 16);
                if self.buf.len() >= 4 + len {
                    self.seq = self.buf[3].wrapping_add(1);
                    let p = self.buf[4..4 + len].to_vec();
                    self.buf.drain(..4 + len);
                    return Some(p);
                }
            }
            if !self.fill().await {
                return None;
            }
        }
    }

    /// Writes one packet with the next sequence number.
    pub async fn send(&mut self, payload: &[u8]) {
        let mut v = Vec::with_capacity(payload.len() + 4);
        let len = payload.len();
        v.extend_from_slice(&[len as u8, (len >> 8) as u8, (len >> 16) as u8, self.seq]);
        v.extend_from_slice(payload);
        self.seq = self.seq.wrapping_add(1);
        let io = self.io();
        let _ = tokio::time::timeout(IO_TIMEOUT, async {
            io.write_all(&v).await?;
            io.flush().await
        })
        .await;
    }

    /// Raw bytes, errors ignored.
    pub async fn send_raw(&mut self, bytes: &[u8]) -> std::io::Result<()> {
        let io = self.io();
        io.write_all(bytes).await?;
        io.flush().await
    }

    /// Sends the SSL request and upgrades the stream.
    pub async fn starttls(&mut self) {
        assert!(
            self.greeting.capabilities & caps::SSL != 0,
            "server does not offer TLS"
        );
        self.caps |= caps::SSL;
        let mut p = Vec::new();
        p.extend_from_slice(&self.caps.to_le_bytes());
        p.extend_from_slice(&16_777_216u32.to_le_bytes());
        p.push(255);
        p.extend_from_slice(&[0; 23]);
        self.send(&p).await;
        assert!(self.buf.is_empty(), "bytes after the SSL request");
        let io = self.io.take().unwrap_or_else(|| panic!("stream taken"));
        self.io = Some(Box::new(client_tls(io).await));
    }

    fn is_tls(&self) -> bool {
        self.caps & caps::SSL != 0
    }

    /// The auth response of `plugin` for `password` with `scramble`.
    fn auth_data(&self, plugin: &str, password: &str, scramble: &[u8]) -> Vec<u8> {
        if password.is_empty() {
            return Vec::new();
        }
        match plugin {
            "mysql_native_password" => {
                rsh_proto_mysql::auth::native_response(password.as_bytes(), scramble)
            }
            "caching_sha2_password" => {
                rsh_proto_mysql::auth::caching_sha2_response(password.as_bytes(), scramble)
            }
            // Clear text (clear-text plugin, or sha256 over TLS).
            _ => {
                let mut v = password.as_bytes().to_vec();
                v.push(0);
                v
            }
        }
    }

    /// Sends the handshake response as `user` and answers the server's authentication
    /// exchange with `password`, up to OK or ERR.
    pub async fn login(&mut self, user: &str, password: &str, database: Option<&str>) -> Login {
        self.login_with(user, password, database, &[("program_name", "rsh-farm-it")])
            .await
    }

    /// Like `login` with explicit connection attributes.
    pub async fn login_with(
        &mut self,
        user: &str,
        password: &str,
        database: Option<&str>,
        attrs: &[(&str, &str)],
    ) -> Login {
        let mut out = Login::default();
        let plugin = self.greeting.plugin.clone();
        let scramble = self.greeting.scramble.clone();
        out.plugins.push(plugin.clone());
        let data = self.auth_data(&plugin, password, &scramble);
        let p = self.handshake_response(user, &data, database, attrs);
        self.send(&p).await;
        let mut current = plugin;
        loop {
            let Some(r) = self.packet().await else {
                return out;
            };
            match r.first().copied() {
                Some(0x00) => {
                    out.ok = true;
                    return out;
                }
                Some(0xff) => {
                    out.error = Some(Err::parse(&r));
                    return out;
                }
                Some(0xfe) => {
                    let mut at = 1;
                    let name = cstr_at(&r, &mut at);
                    let mut s = r.get(at..).unwrap_or_default().to_vec();
                    if s.last() == Some(&0) {
                        s.pop();
                    }
                    out.plugins.push(name.clone());
                    let data = self.auth_data(&name, password, &s);
                    self.send(&data).await;
                    current = name;
                }
                Some(0x01) => match r.get(1).copied() {
                    Some(3) => out.fast_auth = Some(3),
                    Some(4) => {
                        out.fast_auth = Some(4);
                        assert!(
                            self.is_tls(),
                            "full authentication on a plain connection ({current})"
                        );
                        let mut v = password.as_bytes().to_vec();
                        v.push(0);
                        self.send(&v).await;
                    }
                    other => panic!("unexpected auth-more-data {other:?}"),
                },
                other => panic!("unexpected auth packet {other:?}"),
            }
        }
    }

    /// The handshake response as `user` with the greeting's plugin and `auth` as its data.
    fn handshake_response(
        &self,
        user: &str,
        auth: &[u8],
        database: Option<&str>,
        attrs: &[(&str, &str)],
    ) -> Vec<u8> {
        let mut caps = self.caps;
        if database.is_none() {
            caps &= !caps::CONNECT_WITH_DB;
        }
        let mut p = Vec::new();
        p.extend_from_slice(&caps.to_le_bytes());
        p.extend_from_slice(&16_777_216u32.to_le_bytes());
        p.push(255);
        p.extend_from_slice(&[0; 23]);
        p.extend_from_slice(user.as_bytes());
        p.push(0);
        put_lenenc(&mut p, auth.len());
        p.extend_from_slice(auth);
        if let Some(db) = database {
            p.extend_from_slice(db.as_bytes());
            p.push(0);
        }
        p.extend_from_slice(self.greeting.plugin.as_bytes());
        p.push(0);
        let mut a = Vec::new();
        for (k, v) in attrs {
            put_lenenc(&mut a, k.len());
            a.extend_from_slice(k.as_bytes());
            put_lenenc(&mut a, v.len());
            a.extend_from_slice(v.as_bytes());
        }
        put_lenenc(&mut p, a.len());
        p.extend_from_slice(&a);
        p
    }

    /// `caching_sha2_password` full authentication on a plain connection: the handshake
    /// carries a scramble made with `scrambled` (so fast authentication fails), the client
    /// asks for the server's public key and sends `password` RSA-encrypted under it (PKCS#1
    /// v1.5). Returns the outcome and the PEM the server sent.
    pub async fn login_rsa(
        &mut self,
        user: &str,
        scrambled: &str,
        password: &str,
    ) -> (Login, String) {
        use rsa::pkcs8::DecodePublicKey;
        let mut out = Login::default();
        let scramble = self.greeting.scramble.clone();
        assert_eq!(self.greeting.plugin, "caching_sha2_password");
        out.plugins.push(self.greeting.plugin.clone());
        let data = self.auth_data("caching_sha2_password", scrambled, &scramble);
        let p = self.handshake_response(user, &data, None, &[("program_name", "rsh-farm-it")]);
        self.send(&p).await;
        let more = self.packet().await.unwrap_or_default();
        assert_eq!(more, vec![0x01, 0x04], "full authentication expected");
        out.fast_auth = Some(4);
        self.send(&[0x02]).await;
        let key = self.packet().await.unwrap_or_default();
        assert_eq!(key.first(), Some(&0x01), "public key packet: {key:?}");
        let pem = String::from_utf8_lossy(key.get(1..).unwrap_or_default()).into_owned();
        let public =
            rsa::PublicKey::from_public_key_pem(&pem).unwrap_or_else(|e| panic!("public key: {e}"));
        let mut clear = password.as_bytes().to_vec();
        clear.push(0);
        for (i, b) in clear.iter_mut().enumerate() {
            *b ^= scramble[i % scramble.len()];
        }
        let sealed = public
            .encrypt(&mut CountingRng(7), rsa::Pkcs1v15Encrypt, &clear)
            .unwrap_or_else(|e| panic!("encrypt: {e}"));
        self.send(&sealed).await;
        match self.packet().await {
            Some(r) if r.first() == Some(&0x00) => out.ok = true,
            Some(r) if r.first() == Some(&0xff) => out.error = Some(Err::parse(&r)),
            other => panic!("unexpected answer to the RSA password: {other:?}"),
        }
        (out, pem)
    }

    /// `COM_STMT_PREPARE`: the statement id and the parameter and column counts, or the
    /// error.
    pub async fn prepare(&mut self, sql: &str) -> Result<(u32, u16, u16), Err> {
        self.command(0x16, sql.as_bytes()).await;
        let ok = self.packet().await.unwrap_or_default();
        if ok.first() == Some(&0xff) {
            return std::result::Result::Err(Err::parse(&ok));
        }
        assert_eq!(ok.first(), Some(&0x00), "prepare OK: {ok:?}");
        let id = u32::from_le_bytes([ok[1], ok[2], ok[3], ok[4]]);
        let columns = u16::from_le_bytes([ok[5], ok[6]]);
        let params = u16::from_le_bytes([ok[7], ok[8]]);
        let deprecate_eof = self.caps & caps::DEPRECATE_EOF != 0;
        for n in [params, columns] {
            for _ in 0..n {
                let _ = self.packet().await;
            }
            if n > 0 && !deprecate_eof {
                let _ = self.packet().await;
            }
        }
        Ok((id, params, columns))
    }

    /// `COM_STMT_EXECUTE` of statement `id` with `params` (type code, value; `None` is NULL),
    /// types bound. Returns the binary rows' packets, or the error.
    pub async fn execute(
        &mut self,
        id: u32,
        params: &[(u8, Option<Vec<u8>>)],
    ) -> Result<Vec<Vec<u8>>, Err> {
        let mut p = id.to_le_bytes().to_vec();
        p.push(0);
        p.extend_from_slice(&1u32.to_le_bytes());
        if !params.is_empty() {
            let mut bitmap = vec![0u8; params.len().div_ceil(8)];
            for (i, (_, v)) in params.iter().enumerate() {
                if v.is_none() {
                    bitmap[i / 8] |= 1 << (i % 8);
                }
            }
            p.extend_from_slice(&bitmap);
            p.push(1);
            for (t, _) in params {
                p.extend_from_slice(&[*t, 0]);
            }
            for v in params.iter().filter_map(|(_, v)| v.as_ref()) {
                p.extend_from_slice(v);
            }
        }
        self.command(0x17, &p).await;
        let first = self.packet().await.unwrap_or_default();
        match first.first() {
            Some(0xff) => return std::result::Result::Err(Err::parse(&first)),
            Some(0x00) => return Ok(Vec::new()),
            _ => {}
        }
        let mut at = 0;
        let n = lenenc_int(&first, &mut at).unwrap_or(0);
        for _ in 0..n {
            let _ = self.packet().await;
        }
        if self.caps & caps::DEPRECATE_EOF == 0 {
            let _ = self.packet().await;
        }
        let mut rows = Vec::new();
        loop {
            let Some(r) = self.packet().await else {
                return Ok(rows);
            };
            match r.first() {
                Some(0xfe) if r.len() < 9 => return Ok(rows),
                Some(0xff) => return std::result::Result::Err(Err::parse(&r)),
                _ => rows.push(r),
            }
        }
    }

    /// Connects, optionally upgrades, and logs in.
    pub async fn open(
        addr: SocketAddr,
        tls: bool,
        user: &str,
        password: &str,
        db: Option<&str>,
    ) -> (MyConn, Login) {
        let mut c = MyConn::connect(addr).await;
        if tls {
            c.starttls().await;
        }
        let l = c.login(user, password, db).await;
        (c, l)
    }

    /// Sends a command packet (sequence 0).
    pub async fn command(&mut self, code: u8, body: &[u8]) {
        self.seq = 0;
        let mut p = vec![code];
        p.extend_from_slice(body);
        self.send(&p).await;
    }

    /// `COM_QUERY`, reading every result set.
    pub async fn query(&mut self, sql: &str) -> QueryOut {
        self.query_bytes(sql.as_bytes()).await
    }

    /// `COM_QUERY` with raw text.
    pub async fn query_bytes(&mut self, sql: &[u8]) -> QueryOut {
        self.command(0x03, sql).await;
        self.read_response().await
    }

    /// Reads one command response (every result set).
    pub async fn read_response(&mut self) -> QueryOut {
        let mut out = QueryOut::default();
        loop {
            let Some(p) = self.packet().await else {
                out.closed = true;
                return out;
            };
            let first = p.first().copied().unwrap_or(0);
            out.first_bytes.push(first);
            match first {
                0x00 => {
                    let mut at = 1;
                    out.affected_rows = lenenc_int(&p, &mut at);
                    let _ = lenenc_int(&p, &mut at);
                    let status = u16::from_le_bytes([
                        p.get(at).copied().unwrap_or(0),
                        p.get(at + 1).copied().unwrap_or(0),
                    ]);
                    if status & 0x0008 == 0 {
                        return out;
                    }
                }
                0xff => {
                    out.error = Some(Err::parse(&p));
                    return out;
                }
                0xfb => {
                    // A LOCAL INFILE request: never expected; answer with an empty file.
                    self.send(&[]).await;
                }
                _ => {
                    let mut at = 0;
                    let n = lenenc_int(&p, &mut at).unwrap_or(0);
                    out.columns.clear();
                    for _ in 0..n {
                        let Some(c) = self.packet().await else {
                            out.closed = true;
                            return out;
                        };
                        let mut at = 0;
                        for _ in 0..4 {
                            let _ = lenenc_str(&c, &mut at);
                        }
                        let name = lenenc_str(&c, &mut at).flatten().unwrap_or_default();
                        out.columns
                            .push(String::from_utf8_lossy(&name).into_owned());
                    }
                    let deprecate_eof = self.caps & caps::DEPRECATE_EOF != 0;
                    if !deprecate_eof {
                        let _ = self.packet().await; // EOF after the column definitions
                    }
                    let more;
                    loop {
                        let Some(r) = self.packet().await else {
                            out.closed = true;
                            return out;
                        };
                        if r.first() == Some(&0xfe) && r.len() < 9 {
                            let status = u16::from_le_bytes([
                                r.get(3).copied().unwrap_or(0),
                                r.get(4).copied().unwrap_or(0),
                            ]);
                            more = status & 0x0008 != 0;
                            break;
                        }
                        if r.first() == Some(&0xff) {
                            out.error = Some(Err::parse(&r));
                            return out;
                        }
                        let mut at = 0;
                        let mut row = Vec::new();
                        for _ in 0..n {
                            row.push(
                                lenenc_str(&r, &mut at)
                                    .flatten()
                                    .map(|v| String::from_utf8_lossy(&v).into_owned()),
                            );
                        }
                        out.rows.push(row);
                    }
                    if !more {
                        return out;
                    }
                }
            }
        }
    }

    /// `COM_QUIT`.
    pub async fn quit(&mut self) {
        self.command(0x01, &[]).await;
    }

    /// True when the server closes within `wait`.
    pub async fn closed_within(&mut self, wait: Duration) -> bool {
        let deadline = tokio::time::Instant::now() + wait;
        loop {
            let mut chunk = [0u8; 4096];
            let left = deadline.saturating_duration_since(tokio::time::Instant::now());
            match tokio::time::timeout(left, self.io().read(&mut chunk)).await {
                Err(_) => return false,
                Ok(Ok(0)) | Ok(Err(_)) => return true,
                Ok(Ok(_)) => {}
            }
        }
    }
}

/// Parses a protocol-10 greeting.
pub fn parse_greeting(p: &[u8]) -> Greeting {
    let mut g = Greeting {
        protocol: p.first().copied().unwrap_or(0),
        ..Greeting::default()
    };
    let mut at = 1;
    g.version = cstr_at(p, &mut at);
    g.connection_id = u32::from_le_bytes([
        p.get(at).copied().unwrap_or(0),
        p.get(at + 1).copied().unwrap_or(0),
        p.get(at + 2).copied().unwrap_or(0),
        p.get(at + 3).copied().unwrap_or(0),
    ]);
    at += 4;
    let mut scramble = p.get(at..at + 8).unwrap_or_default().to_vec();
    at += 9;
    let low = u32::from(u16::from_le_bytes([
        p.get(at).copied().unwrap_or(0),
        p.get(at + 1).copied().unwrap_or(0),
    ]));
    at += 2;
    g.charset = p.get(at).copied().unwrap_or(0);
    at += 1;
    g.status = u16::from_le_bytes([
        p.get(at).copied().unwrap_or(0),
        p.get(at + 1).copied().unwrap_or(0),
    ]);
    at += 2;
    let high = u32::from(u16::from_le_bytes([
        p.get(at).copied().unwrap_or(0),
        p.get(at + 1).copied().unwrap_or(0),
    ]));
    at += 2;
    g.capabilities = low | (high << 16);
    let auth_len = usize::from(p.get(at).copied().unwrap_or(0));
    at += 1 + 10;
    let part2 = auth_len.saturating_sub(8).max(13);
    let mut rest = p.get(at..at + part2).unwrap_or_default().to_vec();
    if rest.last() == Some(&0) {
        rest.pop();
    }
    scramble.extend(rest);
    at += part2;
    g.scramble = scramble;
    g.plugin = cstr_at(p, &mut at);
    g
}

// ---------------------------------------------------------------------------------------------
// TLS
// ---------------------------------------------------------------------------------------------

/// A TLS client over `io` (any certificate accepted).
pub async fn client_tls(io: Box<dyn Stream>) -> tokio_rustls::client::TlsStream<Box<dyn Stream>> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let cfg = rustls::ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .unwrap_or_else(|e| panic!("{e}"))
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AcceptAny(provider)))
        .with_no_client_auth();
    let connector = tokio_rustls::TlsConnector::from(Arc::new(cfg));
    let name = rustls::pki_types::ServerName::try_from("localhost")
        .unwrap_or_else(|e| panic!("{e}"))
        .to_owned();
    tokio::time::timeout(IO_TIMEOUT, connector.connect(name, io))
        .await
        .unwrap_or_else(|_| panic!("TLS handshake timed out"))
        .unwrap_or_else(|e| panic!("TLS handshake: {e}"))
}

// ---------------------------------------------------------------------------------------------
// A MySQL-family CLI in a local container image
// ---------------------------------------------------------------------------------------------

/// Image and binary of the CLI (`RSH_FARM_MYSQL_IMAGE`, `RSH_FARM_MYSQL_BIN`), defaulting to
/// the engine crate's client image (`rsh-proto-mysql-cli:1`, `mariadb`). Never pulled.
pub fn cli_image() -> (String, String) {
    (
        std::env::var("RSH_FARM_MYSQL_IMAGE").unwrap_or_else(|_| "rsh-proto-mysql-cli:1".into()),
        std::env::var("RSH_FARM_MYSQL_BIN").unwrap_or_else(|_| "mariadb".into()),
    )
}

/// The CLI image, if Docker runs and the image is local.
pub async fn find_cli() -> Option<(String, String)> {
    find_tool("docker")?;
    let (image, bin) = cli_image();
    let ok = tokio::process::Command::new("docker")
        .args(["image", "inspect", &image])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .await
        .is_ok_and(|s| s.success());
    ok.then_some((image, bin))
}

/// Removes a container even if the test fails.
pub struct Container(pub String);

impl Drop for Container {
    fn drop(&mut self) {
        let _ = std::process::Command::new("docker")
            .args(["rm", "-f", &self.0])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
}

/// Runs `<bin> -h host.docker.internal -P <port> <args>` in `image`; returns (success, output).
pub async fn run_cli(
    image: &str,
    bin: &str,
    tag: &str,
    port: u16,
    args: &[&str],
) -> (bool, String) {
    let name = format!("rsh-farm-dba-mysql-{tag}-{}", std::process::id());
    let _guard = Container(name.clone());
    let port_s = port.to_string();
    let mut cmd = tokio::process::Command::new("docker");
    cmd.args([
        "run",
        "--rm",
        "--name",
        &name,
        "--memory",
        "256m",
        "--add-host",
        "host.docker.internal:host-gateway",
        image,
        bin,
        "-h",
        "host.docker.internal",
        "-P",
        &port_s,
    ]);
    cmd.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let child = cmd.spawn().unwrap_or_else(|e| panic!("docker: {e}"));
    let out = tokio::time::timeout(Duration::from_secs(120), child.wait_with_output())
        .await
        .unwrap_or_else(|_| panic!("CLI timed out"))
        .unwrap_or_else(|e| panic!("CLI: {e}"));
    (
        out.status.success(),
        format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        ),
    )
}

// ---------------------------------------------------------------------------------------------
// Event lookups
// ---------------------------------------------------------------------------------------------

pub fn str_at<'a>(e: &'a serde_json::Value, ptr: &str) -> &'a str {
    e.pointer(ptr).and_then(|v| v.as_str()).unwrap_or("")
}

/// Credential events of the MySQL service with `result` (`accepted`, `rejected`).
pub fn my_credentials<'a>(v: &'a [serde_json::Value], result: &str) -> Vec<&'a serde_json::Value> {
    of_dataset(v, "rshoney.credential")
        .into_iter()
        .filter(|e| {
            str_at(e, "/rshoney/credential/service") == "mysql"
                && str_at(e, "/rshoney/credential/result") == result
        })
        .collect()
}

/// Database events with `command`.
pub fn db_events<'a>(v: &'a [serde_json::Value], command: &str) -> Vec<&'a serde_json::Value> {
    of_dataset(v, "rshoney.db")
        .into_iter()
        .filter(|e| str_at(e, "/rshoney/db/command") == command)
        .collect()
}

/// Command events whose command line contains `needle` (case-insensitive).
pub fn commands<'a>(v: &'a [serde_json::Value], needle: &str) -> Vec<&'a serde_json::Value> {
    let n = needle.to_ascii_lowercase();
    of_dataset(v, "rshoney.command")
        .into_iter()
        .filter(|e| {
            str_at(e, "/process/command_line")
                .to_ascii_lowercase()
                .contains(&n)
        })
        .collect()
}
