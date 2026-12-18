//! Minimal SSH client used by in-crate tests to reach post-key-exchange states, and the
//! property tests that feed arbitrary bytes before and after key exchange.
//!
//! The client performs a real `curve25519-sha256` exchange with
//! `chacha20-poly1305@openssh.com` using the crate's own primitives. It does not verify the
//! host-key signature (the interop tests with OpenSSH and russh do that).

use std::sync::Arc;
use std::time::Duration;

use bytes::BytesMut;
use rsh_base::{
    AuthDecision, AuthPolicy, BoxFuture, CapturedCredential, CapturedSecret, ConnInfo, Env, TestEnv,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
use zeroize::Zeroizing;

use crate::backend::{BackendRefusal, ExitStatus, SessionBackend, SessionIo, SessionRequest};
use crate::cipher::{Direction, Protection};
use crate::events::SshEvent;
use crate::hostkey::{HostKey, HostKeySet};
use crate::kex::{self, HashAlg, SharedSecret};
use crate::persona::{PaddingFill, SshPersona};
use crate::server::msg;
use crate::transport::{Decoder, Encoder};
use crate::wire::{Reader, Writer};
use crate::{SshHandler, SshSummary};

pub(crate) const USER: &str = "root";
pub(crate) const PASSWORD: &str = "pw";
const CIPHER: &str = "chacha20-poly1305@openssh.com";
const KEX_ECDH_INIT: u8 = 30;
const KEX_ECDH_REPLY: u8 = 31;

/// The illustrative modern persona, restricted to an Ed25519 host key (fast to generate).
pub(crate) fn persona() -> SshPersona {
    let text = include_str!("../tests/fixtures/illustrative-modern.yaml");
    let mut p: SshPersona = match serde_yaml_ng::from_str(text) {
        Ok(p) => p,
        Err(e) => panic!("fixture: {e}"),
    };
    p.kexinit.server_host_key_algorithms = vec!["ssh-ed25519".into()];
    p
}

struct Policy;

impl AuthPolicy for Policy {
    fn check<'a>(
        &'a self,
        _conn: &'a ConnInfo,
        _service: &'a str,
        c: &'a CapturedCredential,
    ) -> BoxFuture<'a, AuthDecision> {
        let ok = c.username.as_deref() == Some(USER)
            && matches!(&c.secret, CapturedSecret::Plaintext { password } if password == PASSWORD);
        Box::pin(async move {
            if ok {
                AuthDecision::Accept {
                    principal: "fuzz".into(),
                }
            } else {
                AuthDecision::Reject
            }
        })
    }

    fn known_password(&self, _s: &str, user: &str, _d: Option<&str>) -> Option<String> {
        (user == USER).then(|| PASSWORD.to_owned())
    }
}

/// Echoes stdin to stdout until EOF; refuses subsystems.
struct Echo;

impl SessionBackend for Echo {
    fn start(
        &self,
        request: SessionRequest,
        io: SessionIo,
    ) -> Result<BoxFuture<'static, ExitStatus>, BackendRefusal> {
        if matches!(request.kind, crate::backend::SessionKind::Subsystem { .. }) {
            return Err(BackendRefusal("no subsystem".into()));
        }
        let SessionIo {
            mut stdin,
            mut stdout,
            ..
        } = io;
        Ok(Box::pin(async move {
            let mut buf = [0u8; 4096];
            loop {
                match stdin.read(&mut buf).await {
                    Ok(0) | Err(_) => return ExitStatus::Code { code: 0 },
                    Ok(n) => {
                        if stdout.write_all(&buf[..n]).await.is_err() {
                            return ExitStatus::Code { code: 1 };
                        }
                    }
                }
            }
        }))
    }
}

pub(crate) struct Handler {
    keys: HostKeySet,
    policy: Policy,
    pub events: std::sync::Mutex<Vec<SshEvent>>,
}

impl Handler {
    pub(crate) fn new() -> Arc<Self> {
        let env = TestEnv::new(1_767_225_600, 7);
        let key = match HostKey::generate("ssh-ed25519", &env) {
            Ok(k) => k,
            Err(e) => panic!("host key: {e}"),
        };
        Arc::new(Self {
            keys: HostKeySet::new().with(key),
            policy: Policy,
            events: std::sync::Mutex::new(Vec::new()),
        })
    }
}

impl SshHandler for Handler {
    fn host_keys(&self) -> &HostKeySet {
        &self.keys
    }
    fn auth_policy(&self) -> &dyn AuthPolicy {
        &self.policy
    }
    fn backend(&self) -> &dyn SessionBackend {
        &Echo
    }
    fn event(&self, _conn: &ConnInfo, event: SshEvent) {
        if let Ok(mut e) = self.events.lock()
            && e.len() < 10_000
        {
            e.push(event);
        }
    }
}

/// Starts the engine on one end of an in-memory pipe; returns the other end and the task.
pub(crate) fn start(
    persona: SshPersona,
    handler: Arc<Handler>,
    seed: u64,
) -> (
    DuplexStream,
    tokio::task::JoinHandle<Result<SshSummary, crate::SshError>>,
) {
    let (client, server) = tokio::io::duplex(64 * 1024);
    let env: Arc<dyn Env> = Arc::new(TestEnv::new(1_767_225_600, seed));
    let task = tokio::spawn(crate::serve_connection(
        server,
        ConnInfo::for_test(),
        Arc::new(persona),
        handler,
        env,
    ));
    (client, task)
}

/// Client side of a connection.
pub(crate) struct Client {
    pub io: DuplexStream,
    inbuf: BytesMut,
    pub dec: Decoder,
    pub enc: Encoder,
    env: TestEnv,
}

impl Client {
    pub(crate) fn new(io: DuplexStream) -> Self {
        Self {
            io,
            inbuf: BytesMut::new(),
            dec: Decoder::new(1 << 20),
            enc: Encoder::new(PaddingFill::Random, 0),
            env: TestEnv::new(1_767_225_600, 11),
        }
    }

    async fn fill(&mut self) -> Option<()> {
        let n = tokio::time::timeout(Duration::from_secs(30), self.io.read_buf(&mut self.inbuf))
            .await
            .ok()?
            .ok()?;
        (n > 0).then_some(())
    }

    async fn line(&mut self) -> Option<Vec<u8>> {
        loop {
            if let Some(pos) = self.inbuf.iter().position(|b| *b == b'\n') {
                let line = self.inbuf.split_to(pos + 1).to_vec();
                let mut line = line;
                while matches!(line.last(), Some(b'\n' | b'\r')) {
                    line.pop();
                }
                return Some(line);
            }
            self.fill().await?;
        }
    }

    pub(crate) async fn recv(&mut self) -> Option<Vec<u8>> {
        loop {
            match self.dec.decode(&mut self.inbuf) {
                Ok(Some(p)) => return Some(p.payload),
                Ok(None) => self.fill().await?,
                Err(_) => return None,
            }
        }
    }

    /// Receives until a message of type `want`, skipping others.
    pub(crate) async fn recv_type(&mut self, want: &[u8]) -> Option<Vec<u8>> {
        loop {
            let p = self.recv().await?;
            if p.first().is_some_and(|t| want.contains(t)) {
                return Some(p);
            }
        }
    }

    pub(crate) async fn send(&mut self, payload: &[u8]) -> Option<()> {
        let mut out = Vec::new();
        self.enc.encode(payload, &self.env, &mut out)?;
        self.io.write_all(&out).await.ok()
    }

    /// Identification and a full curve25519 key exchange.
    pub(crate) async fn handshake(&mut self) -> Option<()> {
        let v_c = b"SSH-2.0-RshTestClient_1.0".to_vec();
        let mut id = v_c.clone();
        id.extend_from_slice(b"\r\n");
        self.io.write_all(&id).await.ok()?;
        let v_s = loop {
            let l = self.line().await?;
            if l.starts_with(b"SSH-") {
                break l;
            }
        };
        let i_s = self.recv_type(&[msg::KEXINIT]).await?;
        let mut w = Writer::message(msg::KEXINIT);
        w.raw(&[7u8; 16])
            .name_list(&["curve25519-sha256"])
            .name_list(&["ssh-ed25519"])
            .name_list(&[CIPHER])
            .name_list(&[CIPHER])
            .name_list(&["hmac-sha2-256"])
            .name_list(&["hmac-sha2-256"])
            .name_list(&["none"])
            .name_list(&["none"])
            .name_list::<&str>(&[])
            .name_list::<&str>(&[])
            .bool(false)
            .u32(0);
        let i_c = w.into_vec();
        self.send(&i_c).await?;

        let mut secret = Zeroizing::new([0u8; 32]);
        self.env.fill_random(secret.as_mut());
        let q_c = x25519_dalek::x25519(*secret, x25519_dalek::X25519_BASEPOINT_BYTES);
        let mut w = Writer::message(KEX_ECDH_INIT);
        w.string(&q_c);
        self.send(&w.into_vec()).await?;

        let reply = self.recv_type(&[KEX_ECDH_REPLY]).await?;
        let mut r = Reader::new(reply.get(1..)?);
        let k_s = r.string().ok()?.to_vec();
        let q_s: [u8; 32] = r.string().ok()?.try_into().ok()?;
        let shared = x25519_dalek::x25519(*secret, q_s);
        let shared = SharedSecret::Mpint(Zeroizing::new(shared.to_vec()));
        let mut h_in = kex::hash_prefix(&v_c, &v_s, &i_c, &i_s, &k_s);
        h_in.string(&q_c).string(&q_s);
        shared.encode_into(&mut h_in);
        let h = HashAlg::Sha256.digest(h_in.as_slice());

        self.send(&[msg::NEWKEYS]).await?;
        let key = |l: u8| kex::derive_key(HashAlg::Sha256, &shared, &h, l, &h, 64);
        self.enc.set_protection(Protection::new(
            CIPHER,
            "",
            Direction::Seal,
            &key(b'C'),
            &[],
            &[],
        )?);
        self.recv_type(&[msg::NEWKEYS]).await?;
        self.dec.set_protection(Protection::new(
            CIPHER,
            "",
            Direction::Open,
            &key(b'D'),
            &[],
            &[],
        )?);
        Some(())
    }

    /// `ssh-userauth` service request and a password attempt; returns the answer type.
    pub(crate) async fn password(&mut self, user: &str, password: &str) -> Option<u8> {
        let mut w = Writer::message(msg::SERVICE_REQUEST);
        w.str("ssh-userauth");
        self.send(&w.into_vec()).await?;
        self.recv_type(&[msg::SERVICE_ACCEPT]).await?;
        let mut w = Writer::message(msg::USERAUTH_REQUEST);
        w.str(user)
            .str("ssh-connection")
            .str("password")
            .bool(false)
            .str(password);
        self.send(&w.into_vec()).await?;
        let p = self
            .recv_type(&[msg::USERAUTH_SUCCESS, msg::USERAUTH_FAILURE])
            .await?;
        p.first().copied()
    }
}

/// Runs `f` on a current-thread runtime with paused time (timers auto-advance when idle).
pub(crate) fn run_paused<F: std::future::Future>(f: F) -> F::Output {
    let rt = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .start_paused(true)
        .build()
    {
        Ok(rt) => rt,
        Err(e) => panic!("runtime: {e}"),
    };
    rt.block_on(f)
}

/// Waits for the engine to finish, draining what it sends meanwhile. Returns `None` if it
/// has not finished after `limit` of (virtual) time.
pub(crate) async fn finish(
    reader: impl tokio::io::AsyncRead + Unpin + Send + 'static,
    task: tokio::task::JoinHandle<Result<SshSummary, crate::SshError>>,
    limit: Duration,
) -> Option<SshSummary> {
    let mut reader = reader;
    let drain = async move {
        let mut buf = vec![0u8; 16 * 1024];
        loop {
            match reader.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(_) => {}
            }
        }
    };
    let drain = tokio::spawn(drain);
    let out = tokio::time::timeout(limit, task).await.ok()?.ok()?.ok();
    drain.abort();
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    const HOUR: Duration = Duration::from_secs(3600);

    #[test]
    fn handshake_and_auth_work() {
        run_paused(async {
            let handler = Handler::new();
            let (io, task) = start(persona(), handler.clone(), 1);
            let mut c = Client::new(io);
            assert!(c.handshake().await.is_some());
            assert_eq!(
                c.password("root", "nope").await,
                Some(msg::USERAUTH_FAILURE)
            );
            assert_eq!(
                c.password(USER, PASSWORD).await,
                Some(msg::USERAUTH_SUCCESS)
            );
            // A session with exec and data is echoed back.
            let mut w = Writer::message(msg::CHANNEL_OPEN);
            w.str("session").u32(5).u32(1 << 20).u32(32768);
            c.send(&w.into_vec()).await;
            let conf = c.recv_type(&[msg::CHANNEL_OPEN_CONFIRMATION]).await;
            assert!(conf.is_some());
            let mut w = Writer::message(msg::CHANNEL_REQUEST);
            w.u32(0).str("exec").bool(true).str("cat");
            c.send(&w.into_vec()).await;
            assert!(c.recv_type(&[msg::CHANNEL_SUCCESS]).await.is_some());
            let mut w = Writer::message(msg::CHANNEL_DATA);
            w.u32(0).string(b"ping");
            c.send(&w.into_vec()).await;
            let data = c.recv_type(&[msg::CHANNEL_DATA]).await.unwrap_or_default();
            assert!(data.ends_with(b"ping"));
            drop(c);
            let summary = tokio::time::timeout(HOUR, task).await;
            let summary = summary.ok().and_then(|r| r.ok()).and_then(|r| r.ok());
            assert!(summary.is_some_and(|s| s.principal.as_deref() == Some("fuzz")));
        });
    }

    /// Endless garbage without a newline: the engine stops reading early.
    #[test]
    fn endless_identification_garbage_is_cut_off() {
        run_paused(async {
            let (io, task) = start(persona(), Handler::new(), 2);
            let (mut rd, mut wr) = tokio::io::split(io);
            let writer = tokio::spawn(async move {
                let chunk = [b'A'; 4096];
                let mut written = 0usize;
                while written < 8 << 20 {
                    if wr.write_all(&chunk).await.is_err() {
                        break;
                    }
                    written += chunk.len();
                }
                written
            });
            let drain = tokio::spawn(async move {
                let mut b = vec![0u8; 4096];
                while matches!(rd.read(&mut b).await, Ok(n) if n > 0) {}
            });
            let done = tokio::time::timeout(HOUR, task).await;
            assert!(matches!(done, Ok(Ok(Ok(_)))));
            let written = writer.await.unwrap_or(usize::MAX);
            assert!(
                written < 512 * 1024,
                "engine read {written} bytes of garbage"
            );
            drain.abort();
        });
    }

    /// Endless garbage after key exchange: the engine stops at the first bad packet.
    #[test]
    fn endless_encrypted_garbage_is_cut_off() {
        run_paused(async {
            let (io, task) = start(persona(), Handler::new(), 3);
            let mut c = Client::new(io);
            assert!(c.handshake().await.is_some());
            let (mut rd, mut wr) = tokio::io::split(c.io);
            let writer = tokio::spawn(async move {
                let mut state = 0x1234_5678u32;
                let mut written = 0usize;
                let mut chunk = [0u8; 4096];
                while written < 8 << 20 {
                    for b in chunk.iter_mut() {
                        state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                        *b = (state >> 24) as u8;
                    }
                    if wr.write_all(&chunk).await.is_err() {
                        break;
                    }
                    written += chunk.len();
                }
                written
            });
            let drain = tokio::spawn(async move {
                let mut b = vec![0u8; 4096];
                while matches!(rd.read(&mut b).await, Ok(n) if n > 0) {}
            });
            let done = tokio::time::timeout(HOUR, task).await;
            assert!(matches!(done, Ok(Ok(Ok(_)))));
            let written = writer.await.unwrap_or(usize::MAX);
            assert!(written < 1 << 20, "engine read {written} bytes of garbage");
            drain.abort();
        });
    }

    /// Structured-but-hostile operations after authentication.
    #[derive(Clone, Debug)]
    enum Op {
        Raw(u8, Vec<u8>),
        Open(u32, u32, u32),
        OpenDirect(Vec<u8>, u32),
        Request(u32, &'static str, bool, bool, Vec<u8>),
        Data(u32, Vec<u8>),
        Extended(u32, u32, Vec<u8>),
        Adjust(u32, u32),
        Eof(u32),
        Close(u32),
        Global(&'static str, bool, Vec<u8>),
        ReKey,
        Garbage(Vec<u8>),
    }

    const REQUESTS: &[&str] = &[
        "pty-req",
        "env",
        "shell",
        "exec",
        "subsystem",
        "window-change",
        "signal",
        "break",
        "x11-req",
        "auth-agent-req@openssh.com",
        "keepalive@openssh.com",
        "bogus",
    ];
    const GLOBALS: &[&str] = &[
        "tcpip-forward",
        "cancel-tcpip-forward",
        "keepalive@openssh.com",
        "no-more-sessions@openssh.com",
        "hostkeys-prove-00@openssh.com",
        "x",
    ];

    fn bytes(max: usize) -> impl Strategy<Value = Vec<u8>> {
        proptest::collection::vec(any::<u8>(), 0..max)
    }

    fn op() -> impl Strategy<Value = Op> {
        let chan = 0u32..4;
        prop_oneof![
            (any::<u8>(), bytes(64)).prop_map(|(m, b)| Op::Raw(m, b)),
            ((80u8..=100), bytes(64)).prop_map(|(m, b)| Op::Raw(m, b)),
            (any::<u32>(), any::<u32>(), any::<u32>()).prop_map(|(a, b, c)| Op::Open(a, b, c)),
            (bytes(16), any::<u32>()).prop_map(|(h, p)| Op::OpenDirect(h, p)),
            (
                chan.clone(),
                proptest::sample::select(REQUESTS),
                any::<bool>(),
                any::<bool>(),
                bytes(48)
            )
                .prop_map(|(c, n, w, s, b)| Op::Request(c, n, w, s, b)),
            (chan.clone(), bytes(256)).prop_map(|(c, b)| Op::Data(c, b)),
            (chan.clone(), any::<u32>(), bytes(64)).prop_map(|(c, t, b)| Op::Extended(c, t, b)),
            (chan.clone(), any::<u32>()).prop_map(|(c, n)| Op::Adjust(c, n)),
            chan.clone().prop_map(Op::Eof),
            chan.prop_map(Op::Close),
            (proptest::sample::select(GLOBALS), any::<bool>(), bytes(32))
                .prop_map(|(n, w, b)| Op::Global(n, w, b)),
            Just(Op::ReKey),
            bytes(64).prop_map(Op::Garbage),
        ]
    }

    fn encode(op: &Op) -> Result<Vec<u8>, Vec<u8>> {
        Ok(match op {
            Op::Raw(m, b) => {
                let mut v = vec![*m];
                v.extend_from_slice(b);
                v
            }
            Op::Open(id, win, max) => {
                let mut w = Writer::message(msg::CHANNEL_OPEN);
                w.str("session").u32(*id).u32(*win).u32(*max);
                w.into_vec()
            }
            Op::OpenDirect(host, port) => {
                let mut w = Writer::message(msg::CHANNEL_OPEN);
                w.str("direct-tcpip")
                    .u32(9)
                    .u32(1 << 16)
                    .u32(1 << 15)
                    .string(host)
                    .u32(*port)
                    .str("127.0.0.1")
                    .u32(4242);
                w.into_vec()
            }
            Op::Request(c, name, want, structured, body) => {
                let mut w = Writer::message(msg::CHANNEL_REQUEST);
                w.u32(*c).str(name).bool(*want);
                if *structured {
                    w.string(body).u32(80).u32(24).u32(0).u32(0).string(body);
                } else {
                    w.raw(body);
                }
                w.into_vec()
            }
            Op::Data(c, b) => {
                let mut w = Writer::message(msg::CHANNEL_DATA);
                w.u32(*c).string(b);
                w.into_vec()
            }
            Op::Extended(c, t, b) => {
                let mut w = Writer::message(msg::CHANNEL_EXTENDED_DATA);
                w.u32(*c).u32(*t).string(b);
                w.into_vec()
            }
            Op::Adjust(c, n) => {
                let mut w = Writer::message(msg::CHANNEL_WINDOW_ADJUST);
                w.u32(*c).u32(*n);
                w.into_vec()
            }
            Op::Eof(c) => {
                let mut w = Writer::message(msg::CHANNEL_EOF);
                w.u32(*c);
                w.into_vec()
            }
            Op::Close(c) => {
                let mut w = Writer::message(msg::CHANNEL_CLOSE);
                w.u32(*c);
                w.into_vec()
            }
            Op::Global(n, want, b) => {
                let mut w = Writer::message(msg::GLOBAL_REQUEST);
                w.str(n).bool(*want).raw(b);
                w.into_vec()
            }
            Op::ReKey => {
                let mut w = Writer::message(msg::KEXINIT);
                w.raw(&[1u8; 16]);
                for _ in 0..10 {
                    w.name_list(&["curve25519-sha256"]);
                }
                w.bool(false).u32(0);
                w.into_vec()
            }
            Op::Garbage(b) => return Err(b.clone()),
        })
    }

    proptest! {
        #![proptest_config(ProptestConfig { cases: 96, ..ProptestConfig::default() })]

        /// Arbitrary bytes before key exchange, with or without a valid identification
        /// first, with the client either closing or staying silent.
        #[test]
        fn arbitrary_bytes_before_kex(
            with_id in any::<bool>(),
            data in bytes(4096),
            close in any::<bool>(),
            seed in any::<u64>(),
        ) {
            let ok = run_paused(async move {
                let (mut io, task) = start(persona(), Handler::new(), seed);
                if with_id {
                    let _ = io.write_all(b"SSH-2.0-Fuzz\r\n").await;
                }
                let _ = io.write_all(&data).await;
                let (rd, mut wr) = tokio::io::split(io);
                if close {
                    let _ = wr.shutdown().await;
                    drop(wr);
                }
                // Login grace bounds the silent case.
                let res = finish(rd, task, HOUR).await;
                res.is_some()
            });
            prop_assert!(ok, "engine did not terminate");
        }

        /// Arbitrary encrypted payloads right after key exchange (unauthenticated), then
        /// optional raw garbage, then close.
        #[test]
        fn arbitrary_packets_after_kex(
            payloads in proptest::collection::vec(bytes(300), 0..24),
            garbage in bytes(256),
            seed in any::<u64>(),
        ) {
            let ok = run_paused(async move {
                let (io, task) = start(persona(), Handler::new(), seed);
                let mut c = Client::new(io);
                if c.handshake().await.is_none() {
                    return false;
                }
                let (rd, mut wr) = tokio::io::split(c.io);
                let mut enc = c.enc;
                let env = TestEnv::new(0, seed);
                for p in &payloads {
                    let mut out = Vec::new();
                    if enc.encode(p, &env, &mut out).is_none() {
                        break;
                    }
                    if wr.write_all(&out).await.is_err() {
                        break;
                    }
                }
                let _ = wr.write_all(&garbage).await;
                let _ = wr.shutdown().await;
                drop(wr);
                finish(rd, task, HOUR).await.is_some()
            });
            prop_assert!(ok, "engine did not terminate");
        }

        /// Hostile connection-layer traffic after successful authentication.
        #[test]
        fn hostile_connection_layer_after_auth(
            ops in proptest::collection::vec(op(), 0..40),
            seed in any::<u64>(),
        ) {
            let ok = run_paused(async move {
                let (io, task) = start(persona(), Handler::new(), seed);
                let mut c = Client::new(io);
                if c.handshake().await.is_none() {
                    return false;
                }
                if c.password(USER, PASSWORD).await != Some(msg::USERAUTH_SUCCESS) {
                    return false;
                }
                let (rd, mut wr) = tokio::io::split(c.io);
                let mut enc = c.enc;
                let env = TestEnv::new(0, seed);
                let drain = tokio::spawn(async move {
                    let mut rd = rd;
                    let mut b = vec![0u8; 16 * 1024];
                    while matches!(rd.read(&mut b).await, Ok(n) if n > 0) {}
                });
                for op in &ops {
                    let bytes = match encode(op) {
                        Ok(payload) => {
                            let mut out = Vec::new();
                            if enc.encode(&payload, &env, &mut out).is_none() {
                                break;
                            }
                            out
                        }
                        Err(raw) => raw,
                    };
                    if wr.write_all(&bytes).await.is_err() {
                        break;
                    }
                }
                let _ = wr.shutdown().await;
                drop(wr);
                let done = tokio::time::timeout(HOUR, task).await;
                drain.abort();
                matches!(done, Ok(Ok(Ok(_))))
            });
            prop_assert!(ok, "engine did not terminate");
        }

        /// The KEXINIT parser on arbitrary payloads.
        #[test]
        fn kexinit_parse_never_panics(data in bytes(2048), max in 0usize..64) {
            let _ = crate::algorithms::KexInit::parse(&data, max);
        }

        /// The packet decoder (plain and chacha20-poly1305) on arbitrary input, fed in
        /// arbitrary chunks: never panics, never buffers past the configured maximum.
        #[test]
        fn decoder_never_panics(
            data in bytes(4096),
            chunk in 1usize..512,
            encrypted in any::<bool>(),
        ) {
            let mut dec = Decoder::new(32 * 1024);
            if encrypted {
                let key = [9u8; 64];
                if let Some(p) = Protection::new(CIPHER, "", Direction::Open, &key, &[], &[]) {
                    dec.set_protection(p);
                }
            }
            let mut buf = BytesMut::new();
            'outer: for part in data.chunks(chunk) {
                buf.extend_from_slice(part);
                loop {
                    match dec.decode(&mut buf) {
                        Ok(Some(p)) => prop_assert!(p.payload.len() <= 32 * 1024),
                        Ok(None) => break,
                        Err(_) => break 'outer,
                    }
                }
            }
        }

        /// Wire reader primitives on arbitrary input.
        #[test]
        fn reader_never_panics(data in bytes(512), ops in proptest::collection::vec(0u8..7, 0..32)) {
            let mut r = Reader::new(&data);
            for op in ops {
                let _ = match op {
                    0 => r.u8().map(|_| ()),
                    1 => r.u32().map(|_| ()),
                    2 => r.u64().map(|_| ()),
                    3 => r.string().map(|_| ()),
                    4 => r.mpint().map(|_| ()),
                    5 => r.name_list(16).map(|_| ()),
                    _ => r.bool().map(|_| ()),
                };
            }
        }
    }
}
