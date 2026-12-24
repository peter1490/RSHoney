//! Minimal SSH client used by in-crate tests to reach post-key-exchange states, and the
//! property tests that feed arbitrary bytes before and after key exchange.
//!
//! The client performs a real `curve25519-sha256` exchange with
//! `chacha20-poly1305@openssh.com` using the crate's own primitives. It does not verify the
//! host-key signature (the interop tests with OpenSSH and russh do that).

use std::sync::Arc;
use std::time::Duration;

use bytes::{Bytes, BytesMut};
use rsh_base::{
    AuthDecision, AuthPolicy, BoxFuture, CapturedCredential, CapturedSecret, ConnInfo, Env, TestEnv,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
use zeroize::Zeroizing;

use crate::backend::{BackendRefusal, ExitStatus, SessionBackend, SessionIo, SessionRequest};
use crate::cipher::{Direction, Protection};
use crate::events::{DataStream, SshEvent};
use crate::files::{DirEntry, FileAttributes, FileContext, FileEvent, FsError, SshFileSystem};
use crate::forward::{
    DirectTcpipRequest, ForwardDecision, ForwardPolicy, ForwardedConnection, RemoteForwardDecision,
    RemoteForwardRequest,
};
use crate::hostkey::{HostKey, HostKeySet};
use crate::kex::{self, HashAlg, SharedSecret};
use crate::persona::{PaddingFill, SshPersona};
use crate::server::msg;
use crate::transport::{Decoder, Encoder};
use crate::wire::{Reader, Writer};
use crate::{SshHandler, SshSummary};

pub(crate) const USER: &str = "root";
pub(crate) const PASSWORD: &str = "pw";
/// The Ed25519 public key the policy knows.
const USER_KEY: [u8; 32] = [7; 32];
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
            && match &c.secret {
                CapturedSecret::Plaintext { password } => password == PASSWORD,
                CapturedSecret::PublicKey { blob, .. } => blob.ends_with(&USER_KEY),
                _ => false,
            };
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

type Events = Arc<std::sync::Mutex<Vec<SshEvent>>>;

/// A file system with `/tmp`, which takes uploads, and `/tmp/big`, which holds ten thousand
/// names.
struct Tmp;

impl SshFileSystem for Tmp {
    fn home<'a>(&'a self, _: &'a FileContext) -> BoxFuture<'a, String> {
        Box::pin(async { "/tmp".to_owned() })
    }

    fn stat<'a>(
        &'a self,
        _: &'a FileContext,
        path: &'a str,
        _: bool,
    ) -> BoxFuture<'a, Result<FileAttributes, FsError>> {
        Box::pin(async move {
            let dir = FileAttributes {
                permissions: Some(crate::files::mode::S_IFDIR | 0o755),
                ..FileAttributes::default()
            };
            matches!(path, "/" | "/tmp" | "/tmp/big")
                .then_some(dir)
                .ok_or(FsError::NotFound)
        })
    }

    fn read_dir<'a>(
        &'a self,
        _: &'a FileContext,
        path: &'a str,
    ) -> BoxFuture<'a, Result<Vec<DirEntry>, FsError>> {
        let names = if path == "/tmp/big" { 10_000 } else { 0 };
        Box::pin(async move {
            Ok((0..names)
                .map(|n| DirEntry {
                    name: format!("{n}"),
                    attributes: FileAttributes::default(),
                })
                .collect())
        })
    }

    fn read<'a>(
        &'a self,
        _: &'a FileContext,
        _: &'a str,
        _: u64,
        _: u32,
    ) -> BoxFuture<'a, Result<Bytes, FsError>> {
        Box::pin(async { Err(FsError::NotFound) })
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
        let at_once = matches!(&request.kind,
            crate::backend::SessionKind::Exec { command } if command == b"true");
        Ok(Box::pin(async move {
            if at_once {
                return ExitStatus::Code { code: 0 };
            }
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

/// What an upload leaves among the events.
pub(crate) const UPLOADED: &str = "uploaded ";

/// Takes every forward: the far ends of the `direct-tcpip` streams and the feeds of the
/// remote forwards are left here.
#[derive(Default)]
pub(crate) struct Forwards {
    pub streams: std::sync::Mutex<Vec<DuplexStream>>,
    pub feeds: std::sync::Mutex<Vec<tokio::sync::mpsc::Sender<ForwardedConnection>>>,
}

impl ForwardPolicy for Forwards {
    fn direct_tcpip<'a>(&'a self, _: &'a DirectTcpipRequest) -> BoxFuture<'a, ForwardDecision> {
        let (ours, theirs) = tokio::io::duplex(64 * 1024);
        if let Ok(mut streams) = self.streams.lock() {
            streams.push(theirs);
        }
        Box::pin(async move { ForwardDecision::Stream(Box::new(ours)) })
    }

    fn tcpip_forward<'a>(
        &'a self,
        _: &'a RemoteForwardRequest,
    ) -> BoxFuture<'a, RemoteForwardDecision> {
        let (feed, connections) = tokio::sync::mpsc::channel(4);
        if let Ok(mut feeds) = self.feeds.lock() {
            feeds.push(feed);
        }
        Box::pin(async move {
            RemoteForwardDecision::Accept {
                bound_port: Some(40_123),
                connections,
            }
        })
    }
}

pub(crate) struct Handler {
    keys: HostKeySet,
    policy: Policy,
    pub events: Events,
    /// Every file event, with the count of [`Handler::turns`] when it was made.
    pub files: std::sync::Mutex<Vec<(usize, FileEvent)>>,
    /// The count when each channel request was reported.
    pub requests: std::sync::Mutex<Vec<usize>>,
    /// Turns another task has had, when one is counting.
    pub turns: Arc<std::sync::atomic::AtomicUsize>,
    forwards: Option<Arc<Forwards>>,
}

impl Handler {
    pub(crate) fn new() -> Arc<Self> {
        Self::with(None)
    }

    /// A handler that takes every forward.
    pub(crate) fn forwarding(forwards: Arc<Forwards>) -> Arc<Self> {
        Self::with(Some(forwards))
    }

    fn with(forwards: Option<Arc<Forwards>>) -> Arc<Self> {
        let env = TestEnv::new(1_767_225_600, 7);
        let key = match HostKey::generate("ssh-ed25519", &env) {
            Ok(k) => k,
            Err(e) => panic!("host key: {e}"),
        };
        Arc::new(Self {
            keys: HostKeySet::new().with(key),
            policy: Policy,
            events: Events::default(),
            files: std::sync::Mutex::default(),
            requests: std::sync::Mutex::default(),
            turns: Arc::default(),
            forwards,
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
    fn file_system(&self) -> Option<Arc<dyn SshFileSystem>> {
        Some(Arc::new(Tmp))
    }
    /// An upload is noted among the other events, to see where it falls among them.
    fn file_event(&self, _conn: &ConnInfo, event: FileEvent) {
        let turn = self.turns.load(std::sync::atomic::Ordering::Relaxed);
        if let Ok(mut files) = self.files.lock() {
            files.push((turn, event.clone()));
        }
        if let (FileEvent::Upload { path, .. }, Ok(mut events)) = (event, self.events.lock()) {
            events.push(SshEvent::ClientDebug {
                message: format!("{UPLOADED}{path}"),
            });
        }
    }
    fn forward_policy(&self) -> Option<Arc<dyn ForwardPolicy>> {
        let forwards = self.forwards.clone()?;
        Some(forwards)
    }
    fn event(&self, _conn: &ConnInfo, event: SshEvent) {
        if matches!(event, SshEvent::ChannelRequest { .. })
            && let Ok(mut requests) = self.requests.lock()
        {
            requests.push(self.turns.load(std::sync::atomic::Ordering::Relaxed));
        }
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

/// What a client that does not wait for the server's KEXINIT sends after its own.
#[derive(Clone, Copy)]
pub(crate) enum Guess<'a> {
    /// Nothing: no guess is announced.
    None,
    /// The real first key-exchange message, which the server is to use.
    Taken,
    /// This packet, which the server is to drop; the real message follows.
    Dropped(&'a [u8]),
    /// The same after an IGNORE and a DEBUG, which are not the guess.
    DroppedLater(&'a [u8]),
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

    /// Several messages in one write, so that the server has read all of them before its
    /// backends run again.
    pub(crate) async fn send_together(&mut self, payloads: &[Vec<u8>]) -> Option<()> {
        let mut out = Vec::new();
        for payload in payloads {
            self.enc.encode(payload, &self.env, &mut out)?;
        }
        self.io.write_all(&out).await.ok()
    }

    /// Identification and a full curve25519 key exchange.
    pub(crate) async fn handshake(&mut self) -> Option<()> {
        self.handshake_offering(&["curve25519-sha256"], &["ssh-ed25519"], Guess::None)
            .await
    }

    /// The same with these method and host-key lists, and perhaps a guessed packet.
    pub(crate) async fn handshake_offering(
        &mut self,
        methods: &[&str],
        host_keys: &[&str],
        guess: Guess<'_>,
    ) -> Option<()> {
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
            .name_list(methods)
            .name_list(host_keys)
            .name_list(&[CIPHER])
            .name_list(&[CIPHER])
            .name_list(&["hmac-sha2-256"])
            .name_list(&["hmac-sha2-256"])
            .name_list(&["none"])
            .name_list(&["none"])
            .name_list::<&str>(&[])
            .name_list::<&str>(&[])
            .bool(!matches!(guess, Guess::None))
            .u32(0);
        let i_c = w.into_vec();
        self.send(&i_c).await?;
        if let Guess::DroppedLater(_) = guess {
            self.send(&[msg::IGNORE, 0, 0, 0, 0]).await?;
            let debug = [msg::DEBUG, 0, 0, 0, 0, 0, 0, 0, 0, 0];
            self.send(&debug).await?;
        }
        if let Guess::Dropped(packet) | Guess::DroppedLater(packet) = guess {
            self.send(packet).await?;
        }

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
        let strict = methods.contains(&"kex-strict-c-v00@openssh.com");
        if strict {
            self.enc.seq = 0;
        }
        self.recv_type(&[msg::NEWKEYS]).await?;
        self.dec.set_protection(Protection::new(
            CIPHER,
            "",
            Direction::Open,
            &key(b'D'),
            &[],
            &[],
        )?);
        if strict {
            self.dec.seq = 0;
        }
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
    use std::sync::atomic::Ordering;

    use super::*;
    use crate::events::AnomalyKind;
    use crate::persona::{ClientGuess, Reaction, ReadOn, StreamlocalForward};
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

    /// A guessed packet that would end the connection if the server read it: an
    /// ECDH_INIT with an empty public value.
    const BAD_GUESS: &[u8] = &[KEX_ECDH_INIT, 0, 0, 0, 0];

    const STRICT_SERVER: &str = "kex-strict-s-v00@openssh.com";
    const STRICT: &str = "kex-strict-c-v00@openssh.com";

    fn guessed(
        client_guess: ClientGuess,
        server_first: &str,
        methods: &[&str],
        host_keys: &[&str],
        guess: Guess<'_>,
    ) -> bool {
        guessed_with(client_guess, server_first, methods, host_keys, guess, None)
    }

    /// The same with a reaction to messages that have no place before the first key exchange.
    fn guessed_with(
        client_guess: ClientGuess,
        server_first: &str,
        methods: &[&str],
        host_keys: &[&str],
        guess: Guess<'_>,
        refused: Option<Reaction>,
    ) -> bool {
        run_paused(async {
            let mut p = persona();
            p.transport.client_guess = client_guess;
            p.kexinit.kex_algorithms = vec![server_first.to_owned()];
            if server_first != "curve25519-sha256" {
                p.kexinit.kex_algorithms.push("curve25519-sha256".into());
            }
            p.kexinit.kex_algorithms.push(STRICT_SERVER.into());
            p.violations.non_transport_before_kex = refused;
            let (io, _task) = start(p, Handler::new(), 4);
            let mut c = Client::new(io);
            c.handshake_offering(methods, host_keys, guess)
                .await
                .is_some()
                && c.password(USER, PASSWORD).await == Some(msg::USERAUTH_SUCCESS)
        })
    }

    #[test]
    fn a_guessed_packet_is_used_only_when_both_sides_prefer_the_same() {
        const C: &str = "curve25519-sha256";
        // The engine's name for the same method, preferred by the server.
        const L: &str = "curve25519-sha256@libssh.org";
        const E: &str = "ssh-ed25519";
        let rfc = ClientGuess::Rfc;
        // Right: the guess is the exchange.
        assert!(guessed(rfc, C, &[C], &[E], Guess::Taken));
        // The negotiated method is the client's first, but not the server's.
        assert!(guessed(rfc, L, &[C], &[E], Guess::Dropped(BAD_GUESS)));
        // The host key guess is wrong.
        let keys = ["ecdsa-sha2-nistp256", E];
        assert!(guessed(rfc, C, &[C], &keys, Guess::Dropped(BAD_GUESS)));
        // A dropped packet may be of any kind, unless the persona refuses it at this point.
        const LATER: Guess<'_> = Guess::Dropped(&[63, 1, 2, 3]);
        assert!(guessed(rfc, L, &[C], &[E], LATER));
        let close = Some(Reaction::Close);
        assert!(!guessed_with(rfc, L, &[C], &[E], LATER, close));
        // Messages that may come at any time are not the guess, but with strict key exchange,
        // which forbids them, they are (both seen on OpenSSH 10.0p1).
        assert!(guessed(rfc, L, &[C], &[E], Guess::DroppedLater(BAD_GUESS)));
        let ignore = Guess::Dropped(&[msg::IGNORE, 0, 0, 0, 0]);
        assert!(guessed(rfc, L, &[C, STRICT], &[E], ignore));
        let twice = Guess::DroppedLater(BAD_GUESS);
        assert!(!guessed(rfc, L, &[C, STRICT], &[E], twice));
        // Without the flag, or with a right guess, a bad packet is not overlooked.
        assert!(!guessed(rfc, C, &[C], &[E], Guess::Dropped(BAD_GUESS)));

        let always = ClientGuess::AlwaysIgnore;
        assert!(guessed(always, C, &[C], &[E], Guess::Dropped(BAD_GUESS)));
        let never = ClientGuess::NeverIgnore;
        assert!(guessed(never, L, &[C], &[E], Guess::Taken));
        assert!(!guessed(never, L, &[C], &[E], Guess::Dropped(BAD_GUESS)));
    }

    /// Runs `command` on a new channel, with the client's end of input after `eof_after`,
    /// and returns what ends the channel, in order.
    async fn ending(
        c: &mut Client,
        id: u32,
        command: &str,
        pty: bool,
        eof_after: Option<Duration>,
    ) -> Vec<&'static str> {
        let mut w = Writer::message(msg::CHANNEL_OPEN);
        w.str("session").u32(id).u32(1 << 20).u32(32768);
        c.send(&w.into_vec()).await.expect("open");
        let conf = c.recv_type(&[msg::CHANNEL_OPEN_CONFIRMATION]).await;
        let conf = conf.expect("confirmation");
        let theirs = u32::from_be_bytes(conf[5..9].try_into().expect("channel"));
        if pty {
            let mut w = Writer::message(msg::CHANNEL_REQUEST);
            w.u32(theirs).str("pty-req").bool(false).str("vt100");
            w.u32(80).u32(24).u32(0).u32(0).str("");
            c.send(&w.into_vec()).await.expect("pty");
        }
        let mut w = Writer::message(msg::CHANNEL_REQUEST);
        w.u32(theirs).str("exec").bool(false).str(command);
        c.send(&w.into_vec()).await.expect("exec");
        if let Some(delay) = eof_after {
            tokio::time::sleep(delay).await;
            let mut w = Writer::message(msg::CHANNEL_EOF);
            w.u32(theirs);
            c.send(&w.into_vec()).await.expect("eof");
        }
        let mut seen = Vec::new();
        while seen.last() != Some(&"close") {
            let p = c.recv().await.expect("a message");
            match p[0] {
                msg::CHANNEL_EOF => seen.push("eof"),
                msg::CHANNEL_CLOSE => seen.push("close"),
                msg::CHANNEL_REQUEST => {
                    let mut r = Reader::new(&p[5..]);
                    seen.push(match r.string().expect("name") {
                        b"exit-status" => "exit",
                        b"eow@openssh.com" => "eow",
                        _ => "other request",
                    });
                }
                _ => {}
            }
        }
        let mut w = Writer::message(msg::CHANNEL_CLOSE);
        w.u32(theirs);
        c.send(&w.into_vec()).await.expect("close");
        seen
    }

    #[test]
    fn close_orders_are_chosen_by_session_and_drawn_by_weight() {
        run_paused(async {
            let mut p = persona();
            p.connection.session = serde_yaml_ng::from_str(
                r#"
close_sequence: [exit_status, close]
close_orders:
  - { pty: false, client_eof_within_ms: 500, weight: 1, sequence: [eof, exit_status, close] }
  - { pty: false, client_eof_within_ms: 500, weight: 3, sequence: [exit_status, eof, close] }
  - { pty: false, client_eof: false, sequence: [eow, exit_status, close] }
  - { pty: true, client_eof: true, sequence: [eof, close] }
  - { pty: true, client_eof: true, weight: 0, sequence: [close] }
"#,
            )
            .expect("session policy");
            let (io, _task) = start(p, Handler::new(), 5);
            let mut c = Client::new(io);
            c.handshake().await.expect("handshake");
            assert_eq!(
                c.password(USER, PASSWORD).await,
                Some(msg::USERAUTH_SUCCESS)
            );
            let now = Some(Duration::ZERO);
            let (mut first, mut second) = (0, 0);
            for id in 0..80 {
                match ending(&mut c, id, "cat", false, now).await.as_slice() {
                    ["eof", "exit", "close"] => first += 1,
                    ["exit", "eof", "close"] => second += 1,
                    other => panic!("{other:?}"),
                }
            }
            assert!(first > 0 && second > first, "{first} {second}");
            // Ended by the program: the client has not closed its input.
            let seen = ending(&mut c, 80, "true", false, None).await;
            assert_eq!(seen, ["eow", "exit", "close"]);
            let seen = ending(&mut c, 81, "cat", true, now).await;
            assert_eq!(seen, ["eof", "close"]);
            // Nothing matches a late end of input, or a pty program ending first.
            let late = Some(Duration::from_secs(2));
            assert_eq!(
                ending(&mut c, 82, "cat", false, late).await,
                ["exit", "close"]
            );
            assert_eq!(
                ending(&mut c, 83, "true", true, None).await,
                ["exit", "close"]
            );
        });
    }

    /// Sends one packet with a wrong MAC, then `more` bytes at a time, and returns how
    /// many of those had gone when the server closed (`None`: it was still open at the
    /// end) and the time that took.
    async fn after_a_bad_mac(
        read_on: Option<ReadOn>,
        more: usize,
        rounds: usize,
    ) -> (Option<usize>, Duration) {
        let mut p = persona();
        p.violations.read_on_mac_error = read_on;
        p.violations.mac_error = Reaction::Close;
        let (io, _task) = start(p, Handler::new(), 6);
        let mut c = Client::new(io);
        c.handshake().await.expect("handshake");
        let env = TestEnv::new(1_767_225_600, 12);
        let mut bad = Vec::new();
        let ignore = [msg::IGNORE, 0, 0, 0, 0];
        c.enc.encode(&ignore, &env, &mut bad).expect("encode");
        *bad.last_mut().expect("tag") ^= 1;
        c.io.write_all(&bad).await.expect("write");
        let began = tokio::time::Instant::now();
        let chunk = vec![0u8; more];
        let mut byte = [0u8; 1];
        for round in 0..=rounds {
            // Closed: the read ends. Open: it waits, and paused time passes.
            let wait = Duration::from_secs(1);
            if let Ok(n) = tokio::time::timeout(wait, c.io.read(&mut byte)).await {
                assert!(matches!(n, Ok(0) | Err(_)), "{n:?}");
                return (Some(round * more), began.elapsed());
            }
            if round < rounds {
                let _ = c.io.write_all(&chunk).await;
            }
        }
        (None, began.elapsed())
    }

    /// Kerberos 5 (RFC 4121), DER encoded.
    const KRB5: &[u8] = b"\x06\x09\x2a\x86\x48\x86\xf7\x12\x01\x02\x02";

    fn gssapi_request(mechanisms: &[&[u8]]) -> Vec<u8> {
        let mut w = Writer::message(msg::USERAUTH_REQUEST);
        w.str(USER)
            .str("ssh-connection")
            .str("gssapi-with-mic")
            .u32(u32::try_from(mechanisms.len()).unwrap_or(0));
        for m in mechanisms {
            w.string(m);
        }
        w.into_vec()
    }

    #[test]
    fn a_gssapi_token_is_asked_for_captured_and_refused() {
        run_paused(async {
            let handler = Handler::new();
            let mut p = persona();
            p.auth.methods.push("gssapi-with-mic".into());
            p.auth.gssapi_mechanisms = vec!["06092A864886F712010202".into()];
            assert!(p.validate().is_ok());
            let (io, task) = start(p, handler.clone(), 1);
            let mut c = Client::new(io);
            assert!(c.handshake().await.is_some());
            let mut w = Writer::message(msg::SERVICE_REQUEST);
            w.str("ssh-userauth");
            c.send(&w.into_vec()).await;
            assert!(c.recv_type(&[msg::SERVICE_ACCEPT]).await.is_some());
            let answers = [msg::USERAUTH_GSSAPI_RESPONSE, msg::USERAUTH_FAILURE];

            // No mechanism of the persona: refused at once.
            c.send(&gssapi_request(&[b"\x06\x01\x2a"])).await;
            let got = c.recv_type(&answers).await.unwrap_or_default();
            assert_eq!(got.first(), Some(&msg::USERAUTH_FAILURE));

            // Kerberos among others: chosen, then its token is taken and refused. An error
            // token is taken without an answer (RFC 4462 §3.9; seen on OpenSSH 10.0p1), else
            // the client would take that answer for the one to its next request.
            for reply in [msg::USERAUTH_GSSAPI_ERRTOK, msg::USERAUTH_INFO_RESPONSE] {
                c.send(&gssapi_request(&[b"\x06\x01\x2a", KRB5])).await;
                let got = c.recv_type(&answers).await.unwrap_or_default();
                let mut want = Writer::message(msg::USERAUTH_GSSAPI_RESPONSE);
                want.string(KRB5);
                assert_eq!(got, want.into_vec());
                let mut w = Writer::message(reply);
                w.string(b"\x60token");
                c.send(&w.into_vec()).await;
                if reply == msg::USERAUTH_INFO_RESPONSE {
                    let got = c.recv_type(&answers).await.unwrap_or_default();
                    assert_eq!(got.first(), Some(&msg::USERAUTH_FAILURE));
                }
            }
            // Left without a token: reported when the client goes on, or goes.
            for _ in 0..2 {
                c.send(&gssapi_request(&[KRB5])).await;
                let got = c.recv_type(&answers).await.unwrap_or_default();
                assert_eq!(got.first(), Some(&msg::USERAUTH_GSSAPI_RESPONSE));
            }
            drop(c);
            assert!(finish(tokio::io::empty(), task, HOUR).await.is_some());

            let events = handler.events.lock().map(|e| e.clone()).unwrap_or_default();
            let attempts: Vec<_> = events
                .iter()
                .filter_map(|e| match e {
                    SshEvent::Auth(a) => Some(a),
                    _ => None,
                })
                .collect();
            let tokens: Vec<_> = attempts
                .iter()
                .map(|a| {
                    let offer = a.gssapi.as_ref();
                    (
                        a.accepted,
                        offer.map(|o| o.mechanisms.len()),
                        offer.map(|o| o.token.clone()),
                    )
                })
                .collect();
            assert_eq!(
                tokens,
                [
                    (false, Some(1), Some(Vec::new())),
                    (false, Some(2), Some(b"\x60token".to_vec())),
                    (false, Some(2), Some(b"\x60token".to_vec())),
                    (false, Some(1), Some(Vec::new())),
                    (false, Some(1), Some(Vec::new())),
                ]
            );
            assert!(matches!(
                attempts.get(2).map(|a| &a.credential.secret),
                Some(CapturedSecret::ChallengeResponse { response, .. }) if response == b"\x60token"
            ));
        });
    }

    /// The connection up to an accepted service request.
    async fn before_auth(p: SshPersona, handler: Arc<Handler>) -> (Client, TaskOf) {
        assert_eq!(p.validate(), Ok(()));
        let (io, task) = start(p, handler, 3);
        let mut c = Client::new(io);
        c.handshake().await.expect("handshake");
        let mut w = Writer::message(msg::SERVICE_REQUEST);
        w.str("ssh-userauth");
        c.send(&w.into_vec()).await.expect("service");
        assert!(c.recv_type(&[msg::SERVICE_ACCEPT]).await.is_some());
        (c, task)
    }
    type TaskOf = tokio::task::JoinHandle<Result<SshSummary, crate::SshError>>;

    fn auth_request(method: &str, rest: &[u8]) -> Vec<u8> {
        let mut w = Writer::message(msg::USERAUTH_REQUEST);
        w.str(USER).str("ssh-connection").str(method).raw(rest);
        w.into_vec()
    }

    /// What a listener is told about each connection, for [`crate::admission`].
    #[test]
    fn the_summary_says_how_a_connection_counts_against_its_source() {
        use crate::admission::Outcome;
        let password = |p: &str| {
            let mut rest = Writer::new();
            rest.bool(false).str(p);
            auth_request("password", rest.as_slice())
        };
        let query = |algorithm: &str| {
            let mut key = Writer::new();
            key.str("ssh-ed25519").string(&[9; 32]);
            let mut rest = Writer::new();
            rest.bool(false).str(algorithm).string(key.as_slice());
            auth_request("publickey", rest.as_slice())
        };
        for (request, want) in [
            (None, Outcome::NoAuth),
            (Some(auth_request("none", &[])), Outcome::NoAuth),
            (Some(password("wrong")), Outcome::AuthFailed),
            (Some(query("ssh-ed25519")), Outcome::AuthFailed),
            // An algorithm nobody accepts is turned down before any check.
            (Some(query("ssh-rsa-unheard-of")), Outcome::NoAuth),
            (Some(password(PASSWORD)), Outcome::Authenticated),
        ] {
            run_paused(async {
                let (mut c, task) = before_auth(persona(), Handler::new()).await;
                if let Some(request) = request {
                    c.send(&request).await.expect("sent");
                    c.recv_type(&[
                        msg::USERAUTH_SUCCESS,
                        msg::USERAUTH_FAILURE,
                        msg::USERAUTH_PK_OK,
                    ])
                    .await
                    .expect("answered");
                }
                drop(c);
                let summary = task.await.expect("task").expect("served");
                assert_eq!(summary.admission, want);
            });
        }
        // A client that lets the login grace time pass.
        run_paused(async {
            let mut p = persona();
            p.timeouts.login_grace_ms = Some(5_000);
            let (c, task) = before_auth(p, Handler::new()).await;
            let summary = finish(c.io, task, Duration::from_secs(600))
                .await
                .expect("closed");
            assert_eq!(summary.admission, Outcome::GraceExceeded);
        });
    }

    /// `publickey-hostbound-v00@openssh.com` names the host key the client believes it talks
    /// to; another server's is refused however good the user key is.
    #[test]
    fn a_hostbound_request_must_name_this_server() {
        run_paused(async {
            let handler = Handler::new();
            let (mut c, _task) = before_auth(persona(), handler.clone()).await;
            let mut key = Writer::new();
            key.str("ssh-ed25519").string(&USER_KEY);
            let mut other = Writer::new();
            other.str("ssh-ed25519").string(&[9; 32]);
            let own = handler.keys.keys().first().expect("host key").public_blob();
            for (host, answer) in [
                (own, msg::USERAUTH_PK_OK),
                (other.as_slice(), msg::USERAUTH_FAILURE),
                (b"".as_slice(), msg::USERAUTH_FAILURE),
            ] {
                let mut w = Writer::new();
                w.bool(false).str("ssh-ed25519").string(key.as_slice());
                w.string(host);
                let method = "publickey-hostbound-v00@openssh.com";
                c.send(&auth_request(method, w.as_slice())).await;
                let got = c.recv().await.unwrap_or_default();
                assert_eq!(got.first(), Some(&answer), "{host:?}");
            }
        });
    }

    /// The persona's delay after a failure, for the methods it names and no others.
    #[test]
    fn a_failure_waits_as_long_as_the_persona_says() {
        run_paused(async {
            let mut p = persona();
            p.auth.failure_delay.min_ms = 1500;
            p.auth.failure_delay.max_ms = 1500;
            p.auth.failure_delay_methods = vec!["password".into()];
            let (mut c, _task) = before_auth(p, Handler::new()).await;
            let mut wrong = Writer::new();
            wrong.bool(false).str("wrong");
            for (method, rest, waits) in [
                ("password", wrong.as_slice(), true),
                ("hostbased", b"".as_slice(), false),
            ] {
                let asked = tokio::time::Instant::now();
                c.send(&auth_request(method, rest)).await;
                let got = c.recv().await.unwrap_or_default();
                assert_eq!(got.first(), Some(&msg::USERAUTH_FAILURE), "{method}");
                assert_eq!(asked.elapsed() >= Duration::from_millis(1500), waits);
            }
        });
    }

    /// The credentials reported for a connection that sends one authentication request
    /// which ends it.
    async fn credentials_of(p: SshPersona, method: &str, rest: &[u8]) -> Vec<CapturedSecret> {
        let handler = Handler::new();
        let (mut c, _task) = before_auth(p, handler.clone()).await;
        c.send(&auth_request(method, rest)).await;
        assert_eq!(c.recv().await, None, "the connection ends");
        let events = handler.events.lock().map(|e| e.clone()).unwrap_or_default();
        events
            .into_iter()
            .filter_map(|e| match e {
                SshEvent::Auth(a) => Some(a.credential.secret),
                _ => None,
            })
            .collect()
    }

    /// A request that ends the connection without being decided still leaves what the
    /// client sent: the old password of a change that stops short, and the key offered for
    /// another server's host key.
    #[test]
    fn an_undecided_request_still_reports_its_credential() {
        run_paused(async {
            let mut p = persona();
            p.violations.malformed_message = Reaction::Close;
            p.violations.hostbound_mismatch = Some(Reaction::Close);

            // Changing, the old password, and no new one.
            let mut change = Writer::new();
            change.bool(true).str("old-secret");
            let got = credentials_of(p.clone(), "password", change.as_slice()).await;
            let old = CapturedSecret::Plaintext {
                password: "old-secret".into(),
            };
            assert_eq!(got, [old]);

            let mut key = Writer::new();
            key.str("ssh-ed25519").string(&USER_KEY);
            let mut other = Writer::new();
            other.str("ssh-ed25519").string(&[9; 32]);
            let mut w = Writer::new();
            w.bool(false).str("ssh-ed25519").string(key.as_slice());
            w.string(other.as_slice());
            let method = "publickey-hostbound-v00@openssh.com";
            let got = credentials_of(p, method, w.as_slice()).await;
            let offered = |s: &CapturedSecret| matches!(s, CapturedSecret::PublicKey { blob, .. } if blob == key.as_slice());
            assert!(got.len() == 1 && got.iter().all(offered), "{got:?}");
        });
    }

    /// The new password of a change is kept byte for byte, UTF-8 or not.
    #[test]
    fn a_new_password_keeps_its_bytes() {
        run_paused(async {
            let handler = Handler::new();
            let (mut c, _task) = before_auth(persona(), handler.clone()).await;
            let mut change = Writer::new();
            change.bool(true).str("old").string(b"n\xff\xfew");
            c.send(&auth_request("password", change.as_slice())).await;
            assert!(c.recv().await.is_some());
            let events = handler.events.lock().map(|e| e.clone()).unwrap_or_default();
            let new = events.iter().find_map(|e| match e {
                SshEvent::Auth(a) => a.new_secret.clone(),
                _ => None,
            });
            let raw = CapturedSecret::PlaintextBytes {
                password: b"n\xff\xfew".to_vec(),
            };
            assert_eq!(new, Some(raw));
        });
    }

    /// The agent's listening socket takes its channel number once, however often a
    /// forwarding is asked for.
    #[test]
    fn the_agent_socket_takes_one_channel_number() {
        run_paused(async {
            let mut p = persona();
            p.connection.session.agent_listener_channels = 1;
            p.connection.session.agent_once = false;
            p.connection.session.agent_req = crate::persona::RequestReply::Success;
            let (io, _task) = start(p, Handler::new(), 6);
            let mut c = Client::new(io);
            c.handshake().await.expect("handshake");
            let ok = Some(msg::USERAUTH_SUCCESS);
            assert_eq!(c.password(USER, PASSWORD).await, ok);
            let number = async |c: &mut Client, peer| {
                c.send(&open_as(peer, 1000)).await;
                let confirmed = c.recv_type(&[msg::CHANNEL_OPEN_CONFIRMATION]).await;
                confirmed.and_then(|m| number_at(&m, 5))
            };
            assert_eq!(number(&mut c, 5).await, Some(0));
            for _ in 0..3 {
                c.send(&request("auth-agent-req@openssh.com", &[])).await;
                let got = c
                    .recv_type(&[msg::CHANNEL_SUCCESS, msg::CHANNEL_FAILURE])
                    .await;
                assert_eq!(
                    got.and_then(|m| m.first().copied()),
                    Some(msg::CHANNEL_SUCCESS)
                );
            }
            // Number 1 is the agent's.
            assert_eq!(number(&mut c, 6).await, Some(2));
        });
    }

    fn info_response(count: u32, answers: &[&str]) -> Vec<u8> {
        let mut w = Writer::message(msg::USERAUTH_INFO_RESPONSE);
        w.u32(count);
        for a in answers {
            w.str(a);
        }
        w.into_vec()
    }

    #[test]
    fn a_keyboard_interactive_answer_is_captured_whatever_its_shape() {
        run_paused(async {
            let handler = Handler::new();
            let mut p = persona();
            p.auth.methods.push("keyboard-interactive".into());
            p.violations.malformed_message = Reaction::Ignore;
            p.violations.trailing_bytes = Some(Reaction::Ignore);
            let (mut c, task) = before_auth(p, handler.clone()).await;
            let mut trailing = info_response(1, &["three"]);
            trailing.push(b'x');
            for answer in [
                Some(info_response(2, &["one", "two"])),
                Some(trailing),
                // Says more than it holds.
                Some(info_response(u32::MAX, &["four"])),
                Some(info_response(0, &[])),
                None,
            ] {
                let empty = [0u8; 8];
                c.send(&auth_request("keyboard-interactive", &empty)).await;
                let got = c.recv_type(&[msg::USERAUTH_GSSAPI_RESPONSE]).await;
                assert!(got.is_some(), "INFO_REQUEST has the same number");
                if let Some(answer) = answer {
                    c.send(&answer).await;
                }
            }
            drop(c);
            assert!(finish(tokio::io::empty(), task, HOUR).await.is_some());
            let events = handler.events.lock().map(|e| e.clone()).unwrap_or_default();
            let seen: Vec<(Vec<String>, bool)> = events
                .iter()
                .filter_map(|e| match e {
                    SshEvent::Auth(a) => Some((a.responses.clone(), a.accepted)),
                    _ => None,
                })
                .collect();
            let want: [&[&str]; 5] = [&["one", "two"], &["three"], &["four"], &[], &[]];
            let want = want.map(|r| (r.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>(), false));
            assert_eq!(seen, want);
        });
    }

    /// How the server answers `payload` before authentication: the message it sends, `None`
    /// when it closes.
    async fn answer_to(p: SshPersona, payload: &[u8]) -> Option<Vec<u8>> {
        let (mut c, _task) = before_auth(p, Handler::new()).await;
        c.send(payload).await?;
        // Tells silence from an answer.
        c.send(&auth_request("none", &[])).await?;
        c.recv().await
    }

    /// Reactions seen on OpenSSH 10.0p1 (PROVENANCE.md), each off unless the persona asks.
    #[test]
    fn refused_messages_early_rekeys_and_trailing_bytes_are_answered_as_the_persona_says() {
        run_paused(async {
            let plain = |p: &mut SshPersona| p.violations.unknown_message = Reaction::Unimplemented;
            let refusing = |p: &mut SshPersona| {
                plain(p);
                let words = Reaction::Disconnect {
                    code: 2,
                    description: "type {msg_type}".into(),
                    language: String::new(),
                };
                p.violations.refused_messages = [(0, words), (255, Reaction::Close)].into();
                p.violations.trailing_bytes = Some(Reaction::Close);
                p.rekey.before_auth = Some(Reaction::Unimplemented);
            };
            let mut old = persona();
            plain(&mut old);
            let mut new = persona();
            refusing(&mut new);
            let first = |p: Option<Vec<u8>>| p.and_then(|p| p.first().copied());
            let kexinit = {
                let mut w = Writer::message(msg::KEXINIT);
                w.raw(&[7u8; 16]).name_list(&["curve25519-sha256"]);
                w.name_list(&["ssh-ed25519"]).name_list(&[CIPHER]);
                w.name_list(&[CIPHER]).name_list(&["hmac-sha2-256"]);
                w.name_list(&["hmac-sha2-256"]).name_list(&["none"]);
                w.name_list(&["none"]).name_list::<&str>(&[]);
                w.name_list::<&str>(&[]).bool(false).u32(0);
                w.into_vec()
            };
            let mut service = Writer::message(msg::SERVICE_REQUEST);
            service.str("ssh-userauth").raw(b"x");
            let service = service.into_vec();
            let none = auth_request("none", b"x");
            for (payload, before, after) in [
                (&[0u8][..], Some(msg::UNIMPLEMENTED), Some(msg::DISCONNECT)),
                (&[255], Some(msg::UNIMPLEMENTED), None),
                (&[254], Some(msg::UNIMPLEMENTED), Some(msg::UNIMPLEMENTED)),
                (&kexinit, Some(msg::KEXINIT), Some(msg::UNIMPLEMENTED)),
                (&service, Some(msg::SERVICE_ACCEPT), None),
                (&none, Some(msg::USERAUTH_FAILURE), None),
            ] {
                let label = format!("{:?}", payload.get(..2));
                assert_eq!(
                    first(answer_to(old.clone(), payload).await),
                    before,
                    "{label}"
                );
                let got = answer_to(new.clone(), payload).await;
                assert_eq!(first(got.clone()), after, "{label}");
                if after == Some(msg::DISCONNECT) {
                    let got = got.unwrap_or_default();
                    assert!(got.windows(6).any(|w| w == b"type 0"), "{got:?}");
                }
            }
        });
    }

    /// The credential of a request that ends the connection is reported all the same.
    #[test]
    fn a_password_before_trailing_bytes_is_captured() {
        run_paused(async {
            let handler = Handler::new();
            let mut p = persona();
            p.violations.trailing_bytes = Some(Reaction::Close);
            let (mut c, _task) = before_auth(p, handler.clone()).await;
            let mut w = Writer::new();
            w.bool(false).str("kept").raw(b"junk");
            c.send(&auth_request("password", w.as_slice())).await;
            assert_eq!(c.recv().await, None);
            let events = handler.events.lock().map(|e| e.clone()).unwrap_or_default();
            let secrets: Vec<_> = events
                .iter()
                .filter_map(|e| match e {
                    SshEvent::Auth(a) => Some(a.credential.secret.clone()),
                    _ => None,
                })
                .collect();
            let password = "kept".to_owned();
            assert_eq!(secrets, [CapturedSecret::Plaintext { password }]);
        });
    }

    #[test]
    fn short_padding_and_refused_clients_are_answered_as_the_persona_says() {
        run_paused(async {
            let mut p = persona();
            p.violations.bad_padding = Reaction::Close;
            p.violations.short_padding = Some(Reaction::Disconnect {
                code: 2,
                description: "padding {detail}".into(),
                language: String::new(),
            });
            p.identification.refused_client_software = vec!["Probe-*".into()];
            // Padding 3 is short; 200 is longer than the packet.
            for (pad, words) in [(3u8, true), (200, false)] {
                let (io, _task) = start(p.clone(), Handler::new(), 3);
                let mut c = Client::new(io);
                c.io.write_all(b"SSH-2.0-x\r\n").await.expect("write");
                c.line().await.expect("identification");
                c.recv_type(&[msg::KEXINIT]).await.expect("KEXINIT");
                let packet = [&[0, 0, 0, 12, pad][..], &[msg::IGNORE; 11]].concat();
                c.io.write_all(&packet).await.expect("write");
                let got = c.recv().await;
                assert_eq!(got.is_some(), words, "{pad}");
                if let Some(got) = got {
                    assert_eq!(got.first(), Some(&msg::DISCONNECT));
                    assert!(got.windows(9).any(|w| w == b"padding 3"), "{got:?}");
                }
            }
            for (client, served) in [("Probe-1 x", false), ("probe-1", true), ("xProbe-1", true)] {
                let (io, _task) = start(p.clone(), Handler::new(), 3);
                let mut c = Client::new(io);
                let line = format!("SSH-2.0-{client}\r\n");
                c.io.write_all(line.as_bytes()).await.expect("write");
                c.line().await.expect("identification");
                assert_eq!(c.recv().await.is_some(), served, "{client}");
            }
        });
    }

    /// Data that costs the client no window is not queued, and the summary keeps only so many
    /// commands: neither may grow with what a client sends.
    #[test]
    fn empty_data_and_long_command_lists_are_not_kept() {
        run_paused(async {
            let handler = Handler::new();
            let (io, task) = start(persona(), handler.clone(), 5);
            let mut c = Client::new(io);
            c.handshake().await.expect("handshake");
            let ok = Some(msg::USERAUTH_SUCCESS);
            assert_eq!(c.password(USER, PASSWORD).await, ok);
            let mut w = Writer::message(msg::CHANNEL_OPEN);
            w.str("session").u32(0).u32(1 << 20).u32(32768);
            c.send(&w.into_vec()).await;
            let open = c.recv_type(&[msg::CHANNEL_OPEN_CONFIRMATION]).await;
            assert!(open.is_some());
            let long = "x".repeat(20_000);
            for command in std::iter::once("cat").chain(std::iter::repeat_n(long.as_str(), 100)) {
                let mut w = Writer::message(msg::CHANNEL_REQUEST);
                w.u32(0).str("exec").bool(true).str(command);
                c.send(&w.into_vec()).await;
                let answers = [msg::CHANNEL_SUCCESS, msg::CHANNEL_FAILURE];
                assert!(c.recv_type(&answers).await.is_some());
            }
            for data in ["", "", "end"] {
                let mut w = Writer::message(msg::CHANNEL_DATA);
                w.u32(0).str(data);
                c.send(&w.into_vec()).await;
            }
            let echo = c.recv_type(&[msg::CHANNEL_DATA]).await.unwrap_or_default();
            assert!(echo.ends_with(b"end"));
            drop(c);
            let summary = finish(tokio::io::empty(), task, HOUR)
                .await
                .expect("summary");
            let kept: usize = summary.commands.iter().map(String::len).sum();
            assert!(summary.commands.first().is_some_and(|c| c == "cat"));
            assert!((1 << 20..(1 << 20) + 20_000).contains(&kept), "{kept}");
            let events = handler.events.lock().map(|e| e.clone()).unwrap_or_default();
            let count = |f: fn(&SshEvent) -> bool| events.iter().filter(|e| f(e)).count();
            assert_eq!(count(|e| matches!(e, SshEvent::Exec { .. })), 101);
            let typed = count(
                |e| matches!(e, SshEvent::ChannelData { stream, .. } if *stream == DataStream::Stdin),
            );
            assert_eq!(typed, 1);
        });
    }

    /// Sends each message once the client has logged in, and returns the type of each answer
    /// (0: none).
    async fn answers(p: SshPersona, messages: &[Vec<u8>]) -> Vec<u8> {
        assert_eq!(p.validate(), Ok(()));
        let (io, _task) = start(p, Handler::new(), 6);
        let mut c = Client::new(io);
        c.handshake().await.expect("handshake");
        let ok = Some(msg::USERAUTH_SUCCESS);
        assert_eq!(c.password(USER, PASSWORD).await, ok);
        let mut out = Vec::new();
        for m in messages {
            c.send(m).await;
            let got = c.recv().await.unwrap_or_default();
            out.push(got.first().copied().unwrap_or(0));
        }
        out
    }

    fn open_session() -> Vec<u8> {
        let mut w = Writer::message(msg::CHANNEL_OPEN);
        w.str("session").u32(0).u32(1 << 20).u32(32768);
        w.into_vec()
    }

    fn global(name: &str, rest: &[u8]) -> Vec<u8> {
        let mut w = Writer::message(msg::GLOBAL_REQUEST);
        w.str(name).bool(true).raw(rest);
        w.into_vec()
    }

    /// Data counts against the window whatever becomes of it.
    #[test]
    fn data_beyond_the_window_is_a_violation() {
        run_paused(async {
            let mut p = persona();
            p.connection.initial_window_size = 10;
            p.connection.window_adjust_threshold = 1000;
            p.violations.window_exceeded = Reaction::Unimplemented;
            let data = |text: &str| {
                let mut w = Writer::message(msg::CHANNEL_DATA);
                w.u32(0).str(text);
                w.into_vec()
            };
            // Without a program nothing answers data that is in order: the request does.
            let mut w = Writer::message(msg::CHANNEL_REQUEST);
            w.u32(0).str("unknown").bool(true);
            let ask = w.into_vec();
            let (io, _task) = start(p, Handler::new(), 6);
            let mut c = Client::new(io);
            c.handshake().await.expect("handshake");
            let ok = Some(msg::USERAUTH_SUCCESS);
            assert_eq!(c.password(USER, PASSWORD).await, ok);
            for (message, answer) in [
                (&open_session(), msg::CHANNEL_OPEN_CONFIRMATION),
                (&data("123456"), 0),
                (&data("7890"), 0),
                (&ask, msg::CHANNEL_FAILURE),
                (&data("1"), msg::UNIMPLEMENTED),
            ] {
                c.send(message).await;
                if answer != 0 {
                    let got = c.recv().await.unwrap_or_default();
                    assert_eq!(got.first(), Some(&answer));
                }
            }
        });
    }

    /// A session channel asked for under the client's number `peer`.
    fn open_as(peer: u32, window: u32) -> Vec<u8> {
        let mut w = Writer::message(msg::CHANNEL_OPEN);
        w.str("session").u32(peer).u32(window).u32(32768);
        w.into_vec()
    }

    fn exec_cat() -> Vec<u8> {
        let mut w = Writer::message(msg::CHANNEL_REQUEST);
        w.u32(0).str("exec").bool(true).str("cat");
        w.into_vec()
    }

    fn data_on_0(text: &str) -> Vec<u8> {
        let mut w = Writer::message(msg::CHANNEL_DATA);
        w.u32(0).str(text);
        w.into_vec()
    }

    fn close_0() -> Vec<u8> {
        let mut w = Writer::message(msg::CHANNEL_CLOSE);
        w.u32(0);
        w.into_vec()
    }

    /// The number at `at` in a connection-layer message.
    fn number_at(message: &[u8], at: usize) -> Option<u32> {
        let bytes = message.get(at..at + 4)?;
        Some(u32::from_be_bytes(bytes.try_into().ok()?))
    }

    /// Server channel 0 runs `cat` for the client's channel 5, whose window is
    /// `old_window`; then the client closes it, opens its channel 6, starts another `cat`
    /// and sends data, all in one segment, so that the number is taken again before the first
    /// program's end is seen. Returns what was sent to channel 6 (message types and data) and
    /// the events.
    async fn taken_again(p: SshPersona, old_window: u32) -> (Vec<u8>, Vec<u8>, Vec<SshEvent>) {
        let handler = Handler::new();
        let (io, _task) = start(p, handler.clone(), 6);
        let mut c = Client::new(io);
        c.handshake().await.expect("handshake");
        let ok = Some(msg::USERAUTH_SUCCESS);
        assert_eq!(c.password(USER, PASSWORD).await, ok);
        c.send(&open_as(5, old_window)).await;
        c.send(&exec_cat()).await;
        c.recv_type(&[msg::CHANNEL_SUCCESS]).await.expect("exec");
        for part in ["first", "stale"] {
            c.send(&data_on_0(part)).await;
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
        let together = [
            close_0(),
            open_as(6, 1 << 20),
            exec_cat(),
            data_on_0("fresh"),
        ];
        c.send_together(&together).await;
        tokio::time::sleep(Duration::from_secs(1)).await;
        c.send(&data_on_0("later")).await;
        let (mut types, mut data) = (Vec::new(), Vec::new());
        while !data.ends_with(b"later") {
            let m = c.recv().await.expect("an echo of the later data");
            if number_at(&m, 1) != Some(6) {
                continue;
            }
            types.extend(m.first());
            if m.first() == Some(&msg::CHANNEL_DATA) {
                data.extend_from_slice(m.get(9..).unwrap_or_default());
            }
        }
        let events = handler.events.lock().map(|e| e.clone()).unwrap_or_default();
        (types, data, events)
    }

    /// The end and the output of a program whose channel number has been taken again are
    /// dropped: they do not reach the channel that has the number now.
    #[test]
    fn a_reused_channel_number_inherits_nothing() {
        use crate::persona::ChannelNumbering;
        // With the window of the first channel at 0 and almost no room for its output, what
        // its program wrote last is still waiting to be taken when the number is given again.
        for old_window in [1 << 20, 0] {
            run_paused(async {
                let mut p = persona();
                p.connection.channel_numbering = ChannelNumbering::LowestFree;
                p.limits.max_pending_output = 1;
                let (types, data, events) = taken_again(p, old_window).await;
                let expected = [
                    msg::CHANNEL_OPEN_CONFIRMATION,
                    msg::CHANNEL_SUCCESS,
                    msg::CHANNEL_DATA,
                    msg::CHANNEL_DATA,
                ];
                assert_eq!(types, expected, "window {old_window}");
                assert_eq!(data, b"freshlater", "window {old_window}");
                let ended = |e: &SshEvent| matches!(e, SshEvent::SessionEnded { .. });
                assert!(!events.iter().any(ended), "window {old_window}");
            });
        }
    }

    /// A persona that says nothing of numbering counts up and gives no number twice.
    #[test]
    fn channel_numbers_count_up_unless_the_persona_gives_them_again() {
        use crate::persona::ChannelNumbering;
        for (numbering, second) in [(None, 1), (Some(ChannelNumbering::LowestFree), 0)] {
            run_paused(async {
                let mut p = persona();
                if let Some(n) = numbering {
                    p.connection.channel_numbering = n;
                }
                let (io, _task) = start(p, Handler::new(), 6);
                let mut c = Client::new(io);
                c.handshake().await.expect("handshake");
                let ok = Some(msg::USERAUTH_SUCCESS);
                assert_eq!(c.password(USER, PASSWORD).await, ok);
                for (message, number) in [(open_as(5, 100), 0), (open_as(6, 100), second)] {
                    c.send(&message).await;
                    let confirmed = c.recv_type(&[msg::CHANNEL_OPEN_CONFIRMATION]).await;
                    let confirmed = confirmed.expect("confirmation");
                    assert_eq!(number_at(&confirmed, 5), Some(number), "{numbering:?}");
                    let mut close = Writer::message(msg::CHANNEL_CLOSE);
                    close.u32(number);
                    c.send(&close.into_vec()).await;
                }
            });
        }
    }

    /// The events of a connection that logs in, opens a session if `session`, and sends
    /// `message`.
    async fn recorded(p: SshPersona, session: bool, message: &[u8]) -> Vec<SshEvent> {
        let handler = Handler::new();
        let (io, _task) = start(p, handler.clone(), 6);
        let mut c = Client::new(io);
        c.handshake().await.expect("handshake");
        let ok = Some(msg::USERAUTH_SUCCESS);
        assert_eq!(c.password(USER, PASSWORD).await, ok);
        if session {
            c.send(&open_session()).await;
            let confirmed = c.recv_type(&[msg::CHANNEL_OPEN_CONFIRMATION]).await;
            assert!(confirmed.is_some());
        }
        c.send(message).await;
        tokio::time::sleep(Duration::from_secs(1)).await;
        handler.events.lock().map(|e| e.clone()).unwrap_or_default()
    }

    /// A persona whose faults all get `reaction`.
    fn faults_get(reaction: Reaction) -> SshPersona {
        let mut p = persona();
        p.violations.trailing_bytes = Some(reaction.clone());
        p.violations.trailing_bytes_by_message.clear();
        p.violations.trailing_bytes_refused_requests.clear();
        p.violations.embedded_nul = Some(reaction.clone());
        p.violations.malformed_message = reaction.clone();
        p.violations.unexpected_message = reaction;
        p.ext_info.client_only_before_service = true;
        p
    }

    fn direct_tcpip(host: &str, after: &[u8]) -> Vec<u8> {
        let mut w = Writer::message(msg::CHANNEL_OPEN);
        w.str("direct-tcpip").u32(1).u32(1 << 20).u32(32768);
        w.str(host).u32(5432).str("10.0.0.9").u32(50000).raw(after);
        w.into_vec()
    }

    fn request(name: &str, rest: &[u8]) -> Vec<u8> {
        let mut w = Writer::message(msg::CHANNEL_REQUEST);
        w.u32(0).str(name).bool(true).raw(rest);
        w.into_vec()
    }

    fn count(events: &[SshEvent], of: impl Fn(&SshEvent) -> bool) -> usize {
        events.iter().filter(|e| of(e)).count()
    }

    fn opened(e: &SshEvent) -> bool {
        matches!(e, SshEvent::ChannelOpen { .. })
    }

    fn asked_for_db(e: &SshEvent) -> bool {
        matches!(
            e,
            SshEvent::DirectTcpip {
                port: 5432,
                originator_port: 50000,
                ..
            }
        )
    }

    fn refused_request(e: &SshEvent) -> bool {
        matches!(e, SshEvent::ChannelRequest { success: false, .. })
    }

    /// What a message carried is recorded even when the message is what ends the
    /// connection: the connection is encrypted, so nothing else would have it.
    #[test]
    fn a_refused_message_leaves_what_it_carried() {
        run_paused(async {
            let p = faults_get(Reaction::Close);
            let ended =
                |events: &[SshEvent]| count(events, |e| matches!(e, SshEvent::Anomaly { .. }));

            let events = recorded(p.clone(), false, &direct_tcpip("db.corp", &[0])).await;
            assert_eq!(ended(&events), 1);
            assert_eq!(count(&events, opened), 1);
            assert_eq!(count(&events, asked_for_db), 1);
            let events = recorded(p.clone(), false, &direct_tcpip("db\0corp", &[])).await;
            assert_eq!(count(&events, asked_for_db), 1);

            let mut open = open_session();
            open.push(0);
            let events = recorded(p.clone(), false, &open).await;
            assert_eq!(count(&events, opened), 1);

            let mut data = data_on_0("typed");
            data.push(0);
            let events = recorded(p.clone(), true, &data).await;
            let typed =
                |e: &SshEvent| matches!(e, SshEvent::ChannelData { data, .. } if data == b"typed");
            assert_eq!(count(&events, typed), 1);

            // After authentication, which this persona does not read.
            let mut late = Writer::message(msg::EXT_INFO);
            late.u32(1).str("late-name").str("v");
            let events = recorded(p.clone(), false, late.as_slice()).await;
            let named = |e: &SshEvent| matches!(e, SshEvent::ClientExtInfo { extensions } if extensions.len() == 1);
            assert_eq!(count(&events, named), 1);

            // Cut: an x11 request that stops after its first field. Overlong: the rest.
            for message in [
                request("x11-req", &[0]),
                request("auth-agent-req@openssh.com", &[0]),
                request("shell", &[0]),
            ] {
                let events = recorded(p.clone(), true, &message).await;
                assert_eq!(count(&events, refused_request), 1, "{message:?}");
            }
        });
    }

    /// Once per message, also when the fault is let pass.
    #[test]
    fn a_fault_that_is_ignored_leaves_one_record() {
        run_paused(async {
            let p = faults_get(Reaction::Ignore);
            let events = recorded(p.clone(), false, &direct_tcpip("db\0corp", &[])).await;
            assert_eq!(count(&events, opened), 1);
            assert_eq!(count(&events, asked_for_db), 1);
            let events = recorded(p.clone(), true, &request("sh\0ll", &[])).await;
            assert_eq!(count(&events, refused_request), 1);
            // Cut and let pass: recorded, and left without an answer.
            let events = recorded(p, true, &request("x11-req", &[0])).await;
            assert_eq!(count(&events, refused_request), 1);
        });
    }

    /// The captured persona, with an Ed25519 host key only.
    /// The captured persona, winding a program down when the client closes its channel.
    fn winding_down() -> SshPersona {
        let mut p = captured();
        p.connection.session.close_while_running = None;
        p
    }

    fn captured() -> SshPersona {
        let text = include_str!("../tests/fixtures/captured-openssh-10.0p1/persona.yaml");
        let mut p: SshPersona = serde_yaml_ng::from_str(text).expect("captured persona");
        p.kexinit.server_host_key_algorithms = vec!["ssh-ed25519".into()];
        if let Some(rekey) = &mut p.rekey.rekey_kexinit {
            rekey.server_host_key_algorithms = vec!["ssh-ed25519".into()];
        }
        p
    }

    async fn logged_in(p: SshPersona, handler: Arc<Handler>) -> (Client, TaskOf) {
        let (io, task) = start(p, handler, 6);
        let mut c = Client::new(io);
        c.handshake().await.expect("handshake");
        let ok = Some(msg::USERAUTH_SUCCESS);
        assert_eq!(c.password(USER, PASSWORD).await, ok);
        (c, task)
    }

    fn events_of(handler: &Handler) -> Vec<SshEvent> {
        handler.events.lock().map(|e| e.clone()).unwrap_or_default()
    }

    fn exec(command: &str) -> Vec<u8> {
        let mut w = Writer::message(msg::CHANNEL_REQUEST);
        w.u32(0).str("exec").bool(true).str(command);
        w.into_vec()
    }

    /// What the program of a closed channel leaves when it goes is reported before anything
    /// of the channel that takes its number, also when both arrive in one segment.
    #[test]
    fn a_cut_upload_is_reported_before_its_number_is_given_again() {
        run_paused(async {
            let handler = Handler::new();
            // A persona that winds the program down when the client closes. One that keeps
            // the channel until the program has ended (`close_while_running`) does not give
            // the number again before that:
            // `a_closed_channel_keeps_its_number_until_its_program_has_ended`.
            let (mut c, _task) = logged_in(winding_down(), handler.clone()).await;
            c.send(&open_as(5, 1 << 20)).await;
            c.send(&exec("scp -t /tmp")).await;
            c.recv_type(&[msg::CHANNEL_SUCCESS]).await.expect("exec");
            for part in ["C0644 10 evil\n", "half"] {
                c.send(&data_on_0(part)).await;
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
            c.send_together(&[close_0(), open_as(6, 1 << 20), exec_cat()])
                .await;
            tokio::time::sleep(Duration::from_secs(1)).await;
            let events = events_of(&handler);
            let left = format!("{UPLOADED}/tmp/evil");
            let uploaded = events
                .iter()
                .position(|e| matches!(e, SshEvent::ClientDebug { message } if *message == left));
            let second = events.iter().position(|e| {
                matches!(
                    e,
                    SshEvent::ChannelOpen {
                        client_channel: 6,
                        server_channel: Some(0),
                        ..
                    }
                )
            });
            assert!(uploaded.is_some() && second.is_some(), "{events:?}");
            assert!(uploaded < second, "{events:?}");
        });
    }

    /// With `close_while_running` the channel of a closed session is held until its
    /// program has ended: the upload is on record, the server's CLOSE comes after it, and a
    /// channel opened in the meantime gets another number.
    #[test]
    fn a_closed_channel_keeps_its_number_until_its_program_has_ended() {
        run_paused(async {
            let handler = Handler::new();
            let (mut c, _task) = logged_in(captured(), handler.clone()).await;
            c.send(&open_as(5, 1 << 20)).await;
            c.send(&exec("scp -t /tmp")).await;
            c.recv_type(&[msg::CHANNEL_SUCCESS]).await.expect("exec");
            for part in ["C0644 10 evil\n", "half"] {
                c.send(&data_on_0(part)).await;
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
            c.send_together(&[close_0(), open_as(6, 1 << 20)]).await;
            let close = loop {
                let m = c.recv().await.expect("the server's CLOSE");
                if m.first() == Some(&msg::CHANNEL_CLOSE) {
                    break m;
                }
            };
            assert_eq!(number_at(&close, 1), Some(5));
            let events = events_of(&handler);
            let left = format!("{UPLOADED}/tmp/evil");
            let uploaded = events
                .iter()
                .position(|e| matches!(e, SshEvent::ClientDebug { message } if *message == left));
            let ended = events
                .iter()
                .position(|e| matches!(e, SshEvent::SessionEnded { channel: 0, .. }));
            let second = events.iter().any(|e| {
                matches!(
                    e,
                    SshEvent::ChannelOpen {
                        client_channel: 6,
                        server_channel: Some(1),
                        ..
                    }
                )
            });
            assert!(second, "{events:?}");
            assert!(uploaded.is_some() && uploaded < ended, "{events:?}");
        });
    }

    /// A current-thread runtime with time running, for tests where a task is always ready.
    fn run_counting<F: std::future::Future>(f: F) -> F::Output {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime");
        rt.block_on(f)
    }

    /// Counts the turns a task that is always ready gets: how often the engine lets go.
    fn count_turns(handler: &Handler) {
        let turns = Arc::clone(&handler.turns);
        tokio::spawn(async move {
            loop {
                turns.fetch_add(1, Ordering::Relaxed);
                tokio::task::yield_now().await;
            }
        });
    }

    fn turns(handler: &Handler) -> usize {
        handler.turns.load(Ordering::Relaxed)
    }

    fn files_of(handler: &Handler) -> Vec<(usize, FileEvent)> {
        handler.files.lock().map(|f| f.clone()).unwrap_or_default()
    }

    /// Path, size, captured, truncated and complete of every upload.
    fn uploads(handler: &Handler) -> Vec<(String, u64, u64, bool, bool)> {
        let upload = |(_, e): (usize, FileEvent)| match e {
            FileEvent::Upload {
                path,
                size,
                captured,
                truncated,
                complete,
                ..
            } => Some((path, size, captured, truncated, complete)),
            _ => None,
        };
        files_of(handler).into_iter().filter_map(upload).collect()
    }

    fn on_channel(channel: u32, request: &str, argument: &str) -> Vec<u8> {
        let mut w = Writer::message(msg::CHANNEL_REQUEST);
        w.u32(channel).str(request).bool(true).str(argument);
        w.into_vec()
    }

    fn data_on(channel: u32, data: &[u8]) -> Vec<u8> {
        let mut w = Writer::message(msg::CHANNEL_DATA);
        w.u32(channel).string(data);
        w.into_vec()
    }

    fn channel_message(kind: u8, channel: u32) -> Vec<u8> {
        let mut w = Writer::message(kind);
        w.u32(channel);
        w.into_vec()
    }

    /// One SFTP request with its length in front.
    fn sftp(kind: u8, fields: impl FnOnce(&mut Writer)) -> Vec<u8> {
        let mut w = Writer::message(kind);
        fields(&mut w);
        let body = w.into_vec();
        let mut out = u32::try_from(body.len()).unwrap().to_be_bytes().to_vec();
        out.extend(body);
        out
    }

    fn sftp_init() -> Vec<u8> {
        sftp(1, |w| {
            w.u32(3);
        })
    }

    /// `flags`: 1 read, 2 write, 8 create, 16 truncate.
    fn sftp_open(path: &str, flags: u32) -> Vec<u8> {
        sftp(3, |w| {
            w.u32(1).str(path).u32(flags).u32(0);
        })
    }

    fn sftp_close(handle: u32) -> Vec<u8> {
        sftp(4, |w| {
            w.u32(2).string(&handle.to_be_bytes());
        })
    }

    fn sftp_write(handle: u32, offset: u64, data: &[u8]) -> Vec<u8> {
        sftp(6, |w| {
            w.u32(3)
                .string(&handle.to_be_bytes())
                .u64(offset)
                .string(data);
        })
    }

    fn sftp_truncate(handle: u32) -> Vec<u8> {
        sftp(10, |w| {
            w.u32(4).string(&handle.to_be_bytes()).u32(1).u64(0);
        })
    }

    fn sftp_copy(from: u32, to: u32) -> Vec<u8> {
        sftp(200, |w| {
            w.u32(5)
                .str("copy-data")
                .string(&from.to_be_bytes())
                .u64(0)
                .u64(0)
                .string(&to.to_be_bytes())
                .u64(0);
        })
    }

    /// An SFTP session on channel 0, past INIT.
    struct Sftp {
        client: Client,
        task: TaskOf,
        received: Vec<u8>,
    }

    impl Sftp {
        async fn open(p: SshPersona, handler: Arc<Handler>) -> Self {
            let (mut client, task) = logged_in(p, handler).await;
            client.send(&open_as(5, u32::MAX)).await;
            client.send(&on_channel(0, "subsystem", "sftp")).await;
            let answered = client.recv_type(&[msg::CHANNEL_SUCCESS]).await;
            answered.expect("subsystem");
            let mut s = Self {
                client,
                task,
                received: Vec::new(),
            };
            s.ask(&sftp_init()).await;
            s
        }

        async fn reply(&mut self) -> Vec<u8> {
            loop {
                if let Some((len, rest)) = self.received.split_first_chunk::<4>() {
                    let len = u32::from_be_bytes(*len) as usize;
                    if rest.len() >= len {
                        let reply = rest[..len].to_vec();
                        self.received.drain(..len + 4);
                        return reply;
                    }
                }
                let data = self.client.recv_type(&[msg::CHANNEL_DATA]).await;
                let data = data.expect("a reply");
                self.received.extend_from_slice(&data[9..]);
            }
        }

        async fn ask(&mut self, request: &[u8]) -> Vec<u8> {
            self.client.send(&data_on(0, request)).await;
            self.reply().await
        }

        /// A request answered by a status of OK.
        async fn done(&mut self, request: &[u8]) {
            let reply = self.ask(request).await;
            assert_eq!(reply.first(), Some(&101), "{reply:?}");
            assert_eq!(number_at(&reply, 5), Some(0), "{reply:?}");
        }

        /// Opens and returns the handle.
        async fn handle(&mut self, request: &[u8]) -> u32 {
            let reply = self.ask(request).await;
            assert_eq!(reply.first(), Some(&102), "{reply:?}");
            number_at(&reply, 9).expect("handle")
        }
    }

    const MIB: u64 = 1 << 20;

    /// Zeros nobody sent are taken from one allowance for the connection, filled and hashed
    /// a slice at a time; past it the replies are the same and the capture says it is short.
    #[test]
    fn writes_past_the_end_cost_no_more_than_the_allowance() {
        run_counting(async {
            let mut p = captured();
            p.limits.max_generated_bytes = 40 << 20;
            let handler = Handler::new();
            let mut s = Sftp::open(p, handler.clone()).await;
            count_turns(&handler);
            // Six uploads of one byte each at the end of the capture, then one that is
            // cut back to nothing and written again five times.
            for round in 0..7 {
                let h = s
                    .handle(&sftp_open(&format!("/tmp/{round}"), 2 | 8 | 16))
                    .await;
                let again = if round < 6 { 1 } else { 5 };
                for _ in 0..again {
                    s.done(&sftp_truncate(h)).await;
                    let before = turns(&handler);
                    s.done(&sftp_write(h, 16 * MIB - 1, b"x")).await;
                    if round == 0 {
                        // Sixteen slices filled.
                        assert!(
                            turns(&handler) - before >= 15,
                            "{}",
                            turns(&handler) - before
                        );
                    }
                }
                let before = turns(&handler);
                s.done(&sftp_close(h)).await;
                if round == 0 {
                    // And sixteen hashed.
                    assert!(
                        turns(&handler) - before >= 15,
                        "{}",
                        turns(&handler) - before
                    );
                }
            }
            let got: Vec<(u64, u64, bool)> = uploads(&handler)
                .into_iter()
                .map(|(_, size, captured, truncated, _)| (size, captured, truncated))
                .collect();
            let whole = (16 * MIB, 16 * MIB, false);
            let short = (16 * MIB, 0, true);
            assert_eq!(got, [whole, whole, short, short, short, short, short]);
        });
    }

    /// What `copy-data` copies counts the same, and is copied a slice at a time.
    #[test]
    fn copies_cost_no_more_than_the_allowance() {
        run_counting(async {
            let mut p = captured();
            p.limits.max_generated_bytes = 3 << 20;
            let handler = Handler::new();
            let mut s = Sftp::open(p, handler.clone()).await;
            count_turns(&handler);
            let source = s.handle(&sftp_open("/tmp/source", 1 | 2 | 8 | 16)).await;
            let part = vec![7u8; 30_000];
            for n in 0..35 {
                s.done(&sftp_write(source, n * 30_000, &part)).await;
            }
            let size = 35 * 30_000;
            for n in 0..8 {
                let to = s.handle(&sftp_open(&format!("/tmp/{n}"), 2 | 8 | 16)).await;
                let before = turns(&handler);
                s.done(&sftp_copy(source, to)).await;
                if n == 0 {
                    assert!(turns(&handler) - before >= 1);
                }
                s.done(&sftp_close(to)).await;
            }
            let copies = uploads(&handler);
            let captured: u64 = copies.iter().map(|u| u.2).sum();
            assert!(captured <= 3 * MIB, "{captured}");
            assert!(captured >= 3 * MIB - 100_000, "{captured}");
            // Every destination has the size the copy gave it, captured or not.
            assert!(copies.iter().all(|u| u.1 == size), "{copies:?}");
            assert_eq!(copies.last().map(|u| (u.2, u.3)), Some((0, true)));
        });
    }

    /// An upload that is being hashed when the connection's task is dropped is recorded.
    #[test]
    fn an_upload_being_hashed_is_recorded_when_the_connection_is_dropped() {
        run_counting(async {
            let handler = Handler::new();
            let mut s = Sftp::open(captured(), handler.clone()).await;
            count_turns(&handler);
            let h = s.handle(&sftp_open("/tmp/f", 2 | 8 | 16)).await;
            s.done(&sftp_write(h, 16 * MIB - 1, b"x")).await;
            s.client.send(&data_on(0, &sftp_close(h))).await;
            let sent = turns(&handler);
            while turns(&handler) < sent + 6 {
                tokio::task::yield_now().await;
            }
            assert!(uploads(&handler).is_empty());
            s.task.abort();
            let _ = (&mut s.task).await;
            assert_eq!(
                uploads(&handler),
                [("/tmp/f".to_owned(), 16 * MIB, 16 * MIB, false, true)]
            );
        });
    }

    /// Each listing is loaded in a poll of its own.
    #[test]
    fn listings_are_loaded_one_to_a_turn() {
        run_counting(async {
            let handler = Handler::new();
            let mut s = Sftp::open(captured(), handler.clone()).await;
            count_turns(&handler);
            let mut all = Vec::new();
            for _ in 0..6 {
                let open = sftp(11, |w| {
                    w.u32(1).str("/tmp/big");
                });
                let h = s.handle(&open).await;
                all.extend(sftp(12, |w| {
                    w.u32(2).string(&h.to_be_bytes());
                }));
            }
            s.client.send(&data_on(0, &all)).await;
            for _ in 0..6 {
                assert_eq!(s.reply().await.first(), Some(&104));
            }
            let loaded: Vec<usize> = files_of(&handler)
                .into_iter()
                .filter(|(_, e)| {
                    matches!(e, FileEvent::Operation { operation, .. } if operation == "readdir")
                })
                .map(|(turn, _)| turn)
                .collect();
            assert_eq!(loaded.len(), 6);
            // Loaded in one poll, they would all have the same count.
            assert!(loaded[5] - loaded[0] >= 5, "{loaded:?}");
        });
    }

    /// A session that starts without a delay still starts in a poll of its own: the braces
    /// of its command are expanded before.
    #[test]
    fn sessions_without_a_start_delay_start_one_to_a_turn() {
        run_counting(async {
            let mut p = captured();
            p.connection.session.start_delay = Default::default();
            let handler = Handler::new();
            let (mut c, _task) = logged_in(p, handler.clone()).await;
            count_turns(&handler);
            let mut all = Vec::new();
            for n in 0..5 {
                all.push(open_as(n, 1 << 20));
                all.push(on_channel(n, "exec", "scp -f {a,b}{a,b}{a,b}{a,b}"));
            }
            c.send_together(&all).await;
            let asked = || {
                handler
                    .requests
                    .lock()
                    .map(|r| r.clone())
                    .unwrap_or_default()
            };
            while asked().len() < 5 {
                tokio::task::yield_now().await;
            }
            let asked = asked();
            assert!(asked[4] - asked[0] >= 4, "{asked:?}");
        });
    }

    /// The words braces write are part of what a command's wildcards may spend.
    #[test]
    fn braces_draw_on_the_wildcard_budget() {
        run_paused(async {
            // Eight groups of two empty words: nothing is named, much is read.
            let braces = "{,}".repeat(8);
            for (command, over) in [
                ("scp -f /tmp/*".to_owned(), false),
                (format!("scp -f {braces} /tmp/*"), true),
            ] {
                let mut p = captured();
                p.scp.as_mut().expect("scp").limits.max_expansion_steps = 100;
                let handler = Handler::new();
                let (mut c, _task) = logged_in(p, handler.clone()).await;
                c.send(&open_as(5, 1 << 20)).await;
                c.send(&on_channel(0, "exec", &command)).await;
                c.recv_type(&[msg::CHANNEL_SUCCESS]).await.expect("exec");
                c.send(&data_on(0, &[0])).await;
                tokio::time::sleep(Duration::from_secs(1)).await;
                let limited = files_of(&handler).iter().any(|(_, e)| {
                    matches!(e, FileEvent::Operation { operation, .. }
                        if operation == "scp:expansion-limit")
                });
                assert_eq!(limited, over, "{command}");
            }
        });
    }

    /// How a client goes once it has sent its file.
    #[derive(Clone, Copy, Debug, PartialEq)]
    enum Leaving {
        /// CHANNEL_CLOSE after its end of file, and it stays connected.
        Closes,
        /// The same without the end of file.
        ClosesWithoutEof,
        /// The socket goes.
        Drops,
        /// SSH_MSG_DISCONNECT, then the socket.
        Disconnects,
    }

    /// An upload sent in one segment with the client's leaving is on record: whole when the
    /// protocol says it is, cut otherwise, under its channel and before the connection ends
    /// or the channel number is given again.
    #[test]
    fn an_upload_is_recorded_however_fast_the_client_leaves() {
        let scp = |whole: bool| -> Vec<u8> {
            if whole {
                b"C0644 4 f\ndata\0".to_vec()
            } else {
                b"C0644 10 f\ndata".to_vec()
            }
        };
        let sftp = |whole: bool| -> Vec<u8> {
            let mut all = [
                sftp_init(),
                sftp_open("/tmp/f", 2 | 8 | 16),
                sftp_write(0, 0, b"data"),
            ]
            .concat();
            if whole {
                all.extend(sftp_close(0));
            }
            all
        };
        use Leaving::{Closes, ClosesWithoutEof, Disconnects, Drops};
        // Again and again, half the time with the client and the server on threads of their
        // own: the order the tasks happen to run in must not hide a loss.
        let threads = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .expect("runtime");
        let cases = (0..4).flat_map(|round| {
            [Closes, ClosesWithoutEof, Drops, Disconnects].map(move |leaving| (round, leaving))
        });
        for (round, leaving) in cases {
            // `at_once`: the request that starts the program is in the same segment.
            for (protocol, whole, at_once) in [
                ("scp", true, false),
                ("scp", true, true),
                ("scp", false, false),
                ("sftp", true, false),
                ("sftp", true, true),
                ("sftp", false, true),
            ] {
                let case =
                    format!("{round} {leaving:?} {protocol} whole={whole} at_once={at_once}");
                let one = async {
                    let mut p = winding_down();
                    // Room to send before the program has been started.
                    p.connection.initial_window_size = 1 << 20;
                    let handler = Handler::new();
                    let (mut c, task) = logged_in(p, handler.clone()).await;
                    c.send(&open_as(5, 1 << 20)).await;
                    c.recv_type(&[msg::CHANNEL_OPEN_CONFIRMATION]).await;
                    let start = match protocol {
                        "scp" => on_channel(0, "exec", "scp -t /tmp"),
                        _ => on_channel(0, "subsystem", "sftp"),
                    };
                    let content = match protocol {
                        "scp" => scp(whole),
                        _ => sftp(whole),
                    };
                    let mut all = Vec::new();
                    if at_once {
                        all.push(start);
                    } else {
                        c.send(&start).await;
                        c.recv_type(&[msg::CHANNEL_SUCCESS]).await.expect("started");
                    }
                    all.push(data_on(0, &content));
                    if leaving != ClosesWithoutEof {
                        all.push(channel_message(msg::CHANNEL_EOF, 0));
                    }
                    let stays = matches!(leaving, Closes | ClosesWithoutEof);
                    if stays {
                        all.push(channel_message(msg::CHANNEL_CLOSE, 0));
                        // The number is taken again at once.
                        all.push(open_as(6, 1 << 20));
                    }
                    if leaving == Disconnects {
                        let mut w = Writer::message(msg::DISCONNECT);
                        w.u32(11).str("bye").str("");
                        all.push(w.into_vec());
                    }
                    c.send_together(&all).await;
                    let expected = [("/tmp/f".to_owned(), 4, 4, false, whole)];
                    let events = if stays {
                        loop {
                            let m = c.recv().await.expect("the second channel");
                            let confirmed = m.first() == Some(&msg::CHANNEL_OPEN_CONFIRMATION);
                            if confirmed && number_at(&m, 1) == Some(6) {
                                break;
                            }
                        }
                        events_of(&handler)
                    } else {
                        drop(c);
                        let ended = tokio::time::timeout(Duration::from_secs(600), task).await;
                        ended.expect(&case).expect(&case).expect(&case);
                        events_of(&handler)
                    };
                    assert_eq!(uploads(&handler), expected, "{case}: {events:?}");
                    let left = format!("{UPLOADED}/tmp/f");
                    let at = events.iter().position(
                        |e| matches!(e, SshEvent::ClientDebug { message } if *message == left),
                    );
                    let after = events.iter().position(|e| {
                        matches!(e, SshEvent::Disconnected { .. })
                            || matches!(
                                e,
                                SshEvent::ChannelOpen {
                                    client_channel: 6,
                                    ..
                                }
                            )
                    });
                    assert!(
                        at.is_some() && after.is_some() && at < after,
                        "{case}: {events:?}"
                    );
                };
                if round % 2 == 0 {
                    run_paused(one);
                } else {
                    threads.block_on(one);
                }
            }
        }
    }

    /// A relayed forward gets what was sent with the close, and the connection does not wait
    /// for its far end.
    #[test]
    fn a_relay_is_given_what_came_with_the_close() {
        run_paused(async {
            let forwards = Arc::new(Forwards::default());
            let handler = Handler::forwarding(Arc::clone(&forwards));
            let (mut c, _task) = logged_in(persona(), handler).await;
            let mut w = Writer::message(msg::CHANNEL_OPEN);
            w.str("direct-tcpip").u32(5).u32(1 << 20).u32(32768);
            w.str("db.corp").u32(5432).str("10.0.0.9").u32(50000);
            c.send(&w.into_vec()).await;
            let confirmed = c.recv_type(&[msg::CHANNEL_OPEN_CONFIRMATION]).await;
            confirmed.expect("confirmation");
            c.send_together(&[
                data_on(0, b"last words"),
                channel_message(msg::CHANNEL_CLOSE, 0),
            ])
            .await;
            let closed = tokio::time::Instant::now();
            c.send(&open_as(6, 100)).await;
            let confirmed = c.recv_type(&[msg::CHANNEL_OPEN_CONFIRMATION]).await;
            confirmed.expect("the next channel");
            assert_eq!(closed.elapsed(), Duration::ZERO);
            let mut far = forwards.streams.lock().unwrap().pop().expect("stream");
            let mut got = Vec::new();
            far.read_to_end(&mut got).await.unwrap();
            assert_eq!(got, b"last words");
        });
    }

    /// A session whose program has returned is reported ended when the client goes while its
    /// output still waits for the window.
    #[test]
    fn a_session_closed_with_output_waiting_is_reported_ended() {
        for stays in [true, false] {
            run_paused(async {
                let handler = Handler::new();
                let (mut c, task) = logged_in(persona(), handler.clone()).await;
                c.send(&open_as(5, 0)).await;
                c.send(&exec_cat()).await;
                c.recv_type(&[msg::CHANNEL_SUCCESS]).await.expect("exec");
                c.send(&data_on_0("waits")).await;
                c.send(&channel_message(msg::CHANNEL_EOF, 0)).await;
                tokio::time::sleep(Duration::from_secs(1)).await;
                let ended = |e: &SshEvent| matches!(e, SshEvent::SessionEnded { channel: 0, .. });
                assert_eq!(count(&events_of(&handler), ended), 0);
                if stays {
                    c.send(&close_0()).await;
                    c.recv_type(&[msg::CHANNEL_CLOSE]).await.expect("close");
                } else {
                    drop(c);
                    let _ = task.await;
                }
                assert_eq!(count(&events_of(&handler), ended), 1, "stays={stays}");
            });
        }
    }

    /// Names are cut in the events and only so many socket paths are kept.
    #[test]
    fn recorded_names_and_socket_paths_are_bounded() {
        run_paused(async {
            let mut p = persona();
            p.limits.max_recorded_name = 16;
            p.limits.max_recorded_sockets = 3;
            let handler = Handler::new();
            let (mut c, task) = logged_in(p, handler.clone()).await;
            let mut path = vec![b'/'];
            path.resize(3000, 0xff);
            for n in 0..5 {
                let mut w = Writer::message(msg::CHANNEL_OPEN);
                w.str("direct-streamlocal@openssh.com");
                w.u32(n).u32(1 << 20).u32(32768).string(&path);
                c.send(&w.into_vec()).await;
            }
            let long = "h".repeat(3000);
            c.send(&direct_tcpip(&long, &[])).await;
            let mut w = Writer::message(msg::CHANNEL_OPEN);
            w.str(&long).u32(9).u32(1 << 20).u32(32768);
            c.send(&w.into_vec()).await;
            drop(c);
            let _ = task.await;
            let events = events_of(&handler);
            let mut paths = 0;
            for event in &events {
                match event {
                    SshEvent::ChannelOpen {
                        channel_type,
                        socket_path,
                        ..
                    } => {
                        assert!(channel_type.len() <= 16, "{channel_type}");
                        if let Some(path) = socket_path {
                            paths += 1;
                            assert_eq!(path.chars().count(), 16);
                        }
                    }
                    SshEvent::DirectTcpip { host, .. } => assert_eq!(host.len(), 16),
                    _ => {}
                }
            }
            assert_eq!(paths, 3);
            let counted = |e: &SshEvent| {
                matches!(e, SshEvent::Anomaly { detail, .. }
                    if detail == "2 more socket paths were not recorded")
            };
            assert_eq!(count(&events, counted), 1, "{events:?}");
        });
    }

    /// Channel data says whether a program was given it.
    #[test]
    fn data_no_program_is_given_is_marked_refused() {
        run_paused(async {
            let handler = Handler::new();
            let (mut c, task) = logged_in(persona(), handler.clone()).await;
            c.send(&open_session()).await;
            c.recv_type(&[msg::CHANNEL_OPEN_CONFIRMATION]).await;
            c.send(&data_on(0, b"early")).await;
            c.send(&exec_cat()).await;
            c.recv_type(&[msg::CHANNEL_SUCCESS]).await.expect("exec");
            c.send(&data_on(0, b"typed")).await;
            let mut w = Writer::message(msg::CHANNEL_EXTENDED_DATA);
            w.u32(0).u32(1).str("aside");
            c.send(&w.into_vec()).await;
            c.send(&data_on(9, b"stray")).await;
            drop(c);
            let _ = task.await;
            let marked: Vec<(Vec<u8>, bool)> = events_of(&handler)
                .into_iter()
                .filter_map(|e| match e {
                    SshEvent::ChannelData {
                        stream: DataStream::Stdin,
                        data,
                        refused,
                        ..
                    } => Some((data, refused)),
                    _ => None,
                })
                .collect();
            let expected = [
                (b"early".to_vec(), true),
                (b"typed".to_vec(), false),
                (b"aside".to_vec(), true),
                (b"stray".to_vec(), true),
            ];
            assert_eq!(marked, expected);
        });
    }

    /// A forward gets its window when it opens, in both directions of opening, as captured
    /// from the reference (`forward-windows.json`), whatever a session gets.
    #[test]
    fn a_forward_starts_with_the_captured_window_and_relays_what_it_is_sent() {
        run_paused(async {
            let capture: serde_json::Value = serde_json::from_str(include_str!(
                "../tests/fixtures/captured-openssh-10.0p1/forward-windows.json"
            ))
            .expect("capture");
            let captured_value = |of: &str, what: &str| {
                let n = capture[of][what].as_u64().expect("a number");
                u32::try_from(n).ok()
            };
            let forwards = Arc::new(Forwards::default());
            let (mut c, _task) =
                logged_in(captured(), Handler::forwarding(Arc::clone(&forwards))).await;

            // Client to server: a `direct-tcpip` channel.
            c.send(&direct_tcpip("echo.invalid", &[])).await;
            let confirmed = c.recv_type(&[msg::CHANNEL_OPEN_CONFIRMATION]).await;
            let confirmed = confirmed.expect("confirmation");
            let of = "direct_tcpip_confirmation";
            assert_eq!(number_at(&confirmed, 9), captured_value(of, "window"));
            assert_eq!(number_at(&confirmed, 13), captured_value(of, "max_packet"));
            let server = number_at(&confirmed, 5).expect("number");
            let far = forwards.streams.lock().ok().and_then(|mut s| s.pop());
            let mut far = far.expect("stream");
            let total = 16 * 32768;
            let reader = tokio::spawn(async move {
                let mut got = vec![0u8; total];
                far.read_exact(&mut got).await.map(|_| (got, far))
            });
            let block = vec![b'z'; 32768];
            for _ in 0..16 {
                let mut w = Writer::message(msg::CHANNEL_DATA);
                w.u32(server).string(&block);
                c.send(&w.into_vec()).await;
            }
            // More than the threshold was taken: the window is given back.
            let adjusted = c.recv_type(&[msg::CHANNEL_WINDOW_ADJUST]).await;
            assert!(adjusted.is_some(), "no WINDOW_ADJUST");
            let read = tokio::time::timeout(HOUR, reader).await;
            let (got, _far) = read.expect("in time").expect("task").expect("the data");
            assert!(got.iter().all(|b| *b == b'z'));

            // Server to client: a `forwarded-tcpip` channel.
            let mut place = Writer::new();
            place.str("localhost").u32(0);
            c.send(&global("tcpip-forward", place.as_slice())).await;
            c.recv_type(&[msg::REQUEST_SUCCESS]).await.expect("granted");
            let feed = forwards.feeds.lock().ok().and_then(|f| f.first().cloned());
            let (ours, _theirs) = tokio::io::duplex(1024);
            let arrived = ForwardedConnection {
                originator: "127.0.0.1".into(),
                originator_port: 40_000,
                stream: Box::new(ours),
            };
            assert!(feed.expect("feed").send(arrived).await.is_ok());
            let open = c.recv_type(&[msg::CHANNEL_OPEN]).await.expect("forwarded");
            let mut r = Reader::new(open.get(1..).unwrap_or_default());
            assert_eq!(r.string().ok(), Some(b"forwarded-tcpip".as_slice()));
            let _sender = r.u32();
            let of = "forwarded_tcpip_open";
            assert_eq!(r.u32().ok(), captured_value(of, "window"));
            assert_eq!(r.u32().ok(), captured_value(of, "max_packet"));
        });
    }

    fn refused_targets(events: &[SshEvent]) -> Vec<&str> {
        events
            .iter()
            .filter_map(|e| match e {
                SshEvent::DirectTcpip {
                    host,
                    accepted: false,
                    ..
                } => Some(host.as_str()),
                _ => None,
            })
            .collect()
    }

    /// Past a channel limit a target is still recorded, up to a number; the rest are counted
    /// when the connection ends.
    #[test]
    fn targets_refused_at_a_limit_are_recorded_then_counted() {
        run_paused(async {
            let mut p = persona();
            p.limits.max_channels_total = 0;
            p.limits.max_refused_targets = 2;
            let handler = Handler::new();
            let (mut c, task) = logged_in(p, handler.clone()).await;
            for host in ["a.corp", "b.corp", "c.corp", "d.corp"] {
                c.send(&direct_tcpip(host, &[])).await;
                let refused = c.recv_type(&[msg::CHANNEL_OPEN_FAILURE]).await;
                assert!(refused.is_some(), "{host}");
            }
            drop(c);
            assert!(tokio::time::timeout(HOUR, task).await.is_ok());
            let events = events_of(&handler);
            assert_eq!(refused_targets(&events), ["a.corp", "b.corp"]);
            let counted = events.iter().any(|e| {
                matches!(e, SshEvent::Anomaly { kind: AnomalyKind::ResourceLimit, detail }
                    if detail.starts_with("2 more direct-tcpip targets"))
            });
            assert!(counted, "{events:?}");
        });
    }

    fn password_request(user: &str, service: &str, password: &str) -> Vec<u8> {
        let mut w = Writer::message(msg::USERAUTH_REQUEST);
        w.str(user)
            .str(service)
            .str("password")
            .bool(false)
            .str(password);
        w.into_vec()
    }

    /// The password of a request the connection ends on is recorded: a changed user name, a
    /// service that is not there, one request too many.
    #[test]
    fn a_request_the_connection_ends_on_leaves_its_password() {
        run_paused(async {
            let mut p = persona();
            p.auth.on_user_change = Reaction::Close;
            p.auth.on_unknown_service = Reaction::Close;
            p.auth.unknown_service_fails_auth = false;
            let mut one_request = p.clone();
            one_request.limits.max_auth_requests = 1;
            let first = password_request("root", "ssh-connection", "nope");
            for (name, p, messages, user) in [
                (
                    "user change",
                    p.clone(),
                    vec![
                        first.clone(),
                        password_request("admin", "ssh-connection", "s3cret"),
                    ],
                    "admin",
                ),
                (
                    "unknown service",
                    p,
                    vec![password_request("root", "ssh-nothing", "s3cret")],
                    "root",
                ),
                (
                    "too many requests",
                    one_request,
                    vec![first, password_request("root", "ssh-connection", "s3cret")],
                    "root",
                ),
            ] {
                let handler = Handler::new();
                let (mut c, _task) = before_auth(p, handler.clone()).await;
                for message in &messages {
                    c.send(message).await;
                }
                while c.recv().await.is_some() {}
                let secret = CapturedSecret::Plaintext {
                    password: "s3cret".into(),
                };
                let recorded = events_of(&handler).iter().any(|e| {
                    matches!(e, SshEvent::Auth(a)
                        if a.credential.secret == secret
                            && a.credential.username.as_deref() == Some(user))
                });
                assert!(recorded, "{name}: {:?}", events_of(&handler));
            }
        });
    }

    fn typed(events: &[SshEvent]) -> Vec<(u32, &[u8])> {
        events
            .iter()
            .filter_map(|e| match e {
                SshEvent::ChannelData { channel, data, .. } => Some((*channel, data.as_slice())),
                _ => None,
            })
            .collect()
    }

    /// Data the server does not take, beyond the window or for a channel that is not open,
    /// is kept, up to a number of bytes over the connection.
    #[test]
    fn data_the_server_does_not_take_is_kept_up_to_a_limit() {
        run_paused(async {
            let mut p = persona();
            p.connection.initial_window_size = 4;
            p.connection.window_adjust_threshold = 1000;
            p.violations.window_exceeded = Reaction::Ignore;
            p.violations.unknown_channel = Reaction::Ignore;
            p.violations.unknown_channel_by_message.clear();
            let to_nowhere = |extended: bool, text: &str| {
                let kind = if extended {
                    msg::CHANNEL_EXTENDED_DATA
                } else {
                    msg::CHANNEL_DATA
                };
                let mut w = Writer::message(kind);
                w.u32(7);
                if extended {
                    w.u32(1);
                }
                w.str(text);
                w.into_vec()
            };
            for (limit, expected) in [
                (
                    64,
                    vec![
                        (0, b"abcdefghij".as_slice()),
                        (7, b"stray".as_slice()),
                        (7, b"error".as_slice()),
                    ],
                ),
                (
                    12,
                    vec![(0, b"abcdefghij".as_slice()), (7, b"st".as_slice())],
                ),
            ] {
                let mut p = p.clone();
                p.limits.max_refused_capture = limit;
                let handler = Handler::new();
                let (mut c, _task) = logged_in(p, handler.clone()).await;
                c.send(&open_session()).await;
                for message in [
                    data_on_0("abcdefghij"),
                    to_nowhere(false, "stray"),
                    to_nowhere(true, "error"),
                ] {
                    c.send(&message).await;
                }
                tokio::time::sleep(Duration::from_secs(1)).await;
                assert_eq!(typed(&events_of(&handler)), expected, "limit {limit}");
            }
        });
    }

    /// The path of a `direct-streamlocal` open is in no other event.
    #[test]
    fn the_socket_a_channel_is_asked_to_is_recorded() {
        run_paused(async {
            let mut w = Writer::message(msg::CHANNEL_OPEN);
            w.str("direct-streamlocal@openssh.com")
                .u32(1)
                .u32(1 << 20)
                .u32(32768)
                .str("/run/docker.sock")
                .str("")
                .u32(0);
            let events = recorded(persona(), false, w.as_slice()).await;
            let asked = events.iter().any(|e| {
                matches!(e, SshEvent::ChannelOpen { socket_path: Some(path), .. }
                    if path == "/run/docker.sock")
            });
            assert!(asked, "{events:?}");
        });
    }

    /// A socket forward is reported, and no more than the engine remembers are granted.
    #[test]
    fn socket_forwards_are_reported_and_counted() {
        run_paused(async {
            let mut p = persona();
            p.connection.streamlocal_forward = Some(StreamlocalForward {
                max_path: 64,
                listener_channels: 0,
                rebind_after_cancel: false,
                check_path: false,
                grant_empty_path: false,
                loop_back: false,
            });
            let ask = |i: usize| {
                let mut path = Writer::new();
                path.str(&format!("/tmp/s{i}"));
                global("streamlocal-forward@openssh.com", path.as_slice())
            };
            let events = recorded(p.clone(), false, &ask(1)).await;
            let reported = events.iter().any(|e| {
                matches!(e, SshEvent::RemoteForward { request, address, accepted: true, .. }
                    if request == "streamlocal-forward@openssh.com" && address == "/tmp/s1")
            });
            assert!(reported, "{events:?}");

            let messages: Vec<Vec<u8>> = (0..65).map(ask).collect();
            let got = answers(p, &messages).await;
            let mut expected = vec![msg::REQUEST_SUCCESS; 64];
            expected.push(msg::REQUEST_FAILURE);
            assert_eq!(got, expected);
        });
    }

    /// What an open carried is recorded once, whatever is wrong with it: a NUL in its type, a
    /// target that stops short, a host that does not resolve, a port there is not.
    #[test]
    fn an_open_that_is_refused_leaves_its_target() {
        run_paused(async {
            for reaction in [Reaction::Close, Reaction::Ignore] {
                let p = faults_get(reaction.clone());
                let mut w = Writer::message(msg::CHANNEL_OPEN);
                w.str("sess\0ion").u32(1).u32(1 << 20).u32(32768);
                let events = recorded(p.clone(), false, w.as_slice()).await;
                assert_eq!(count(&events, opened), 1, "{reaction:?}: {events:?}");

                // Stops before the originator.
                let mut w = Writer::message(msg::CHANNEL_OPEN);
                w.str("direct-tcpip").u32(1).u32(1 << 20).u32(32768);
                w.str("db.corp").u32(5432);
                let events = recorded(p, false, w.as_slice()).await;
                let target = |e: &SshEvent| matches!(e, SshEvent::DirectTcpip { host, port: 5432, .. } if host == "db.corp");
                assert_eq!(count(&events, target), 1, "{reaction:?}: {events:?}");
                assert_eq!(count(&events, opened), 1, "{reaction:?}: {events:?}");
            }

            let events = recorded(captured(), false, &direct_tcpip("no.such.host", &[])).await;
            assert_eq!(refused_targets(&events), ["no.such.host"]);
            let mut w = Writer::message(msg::CHANNEL_OPEN);
            w.str("direct-tcpip").u32(1).u32(1 << 20).u32(32768);
            w.str("localhost").u32(70_000).str("10.0.0.9").u32(50000);
            let events = recorded(captured(), false, w.as_slice()).await;
            assert_eq!(refused_targets(&events), ["localhost"]);
        });
    }

    /// The output and the end of a relay whose channel number has been taken again do not
    /// reach the relay that has it now.
    #[test]
    fn a_relay_inherits_nothing_from_the_one_before_it() {
        use crate::persona::ChannelNumbering;
        run_paused(async {
            let mut p = persona();
            p.connection.channel_numbering = ChannelNumbering::LowestFree;
            p.limits.max_pending_output = 1;
            let forwards = Arc::new(Forwards::default());
            let (mut c, _task) = logged_in(p, Handler::forwarding(Arc::clone(&forwards))).await;
            let open = |peer: u32, window: u32| {
                let mut w = Writer::message(msg::CHANNEL_OPEN);
                w.str("direct-tcpip").u32(peer).u32(window).u32(32768);
                w.str("echo.invalid").u32(7).str("10.0.0.9").u32(50000);
                w.into_vec()
            };
            let next_stream = || forwards.streams.lock().ok().and_then(|mut s| s.pop());

            // No room for anything: what the far end wrote last is still waiting.
            c.send(&open(5, 0)).await;
            c.recv_type(&[msg::CHANNEL_OPEN_CONFIRMATION])
                .await
                .expect("confirmation");
            let mut old = next_stream().expect("stream");
            for part in [b"first".as_slice(), b"stale"] {
                assert!(old.write_all(part).await.is_ok());
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
            c.send_together(&[close_0(), open(6, 1 << 20)]).await;
            let (mut types, mut data) = (Vec::<u8>::new(), Vec::<u8>::new());
            let mut new = None;
            while !data.ends_with(b"fresh") {
                let m = c.recv().await.expect("the new relay's data");
                if number_at(&m, 1) != Some(6) {
                    continue;
                }
                types.extend(m.first());
                if m.first() == Some(&msg::CHANNEL_OPEN_CONFIRMATION) {
                    assert_eq!(number_at(&m, 5), Some(0), "the same number");
                    let mut far = next_stream().expect("stream");
                    // The old relay's end has been seen by now.
                    tokio::time::sleep(Duration::from_secs(1)).await;
                    assert!(far.write_all(b"fresh").await.is_ok());
                    new = Some(far);
                }
                if m.first() == Some(&msg::CHANNEL_DATA) {
                    data.extend_from_slice(m.get(9..).unwrap_or_default());
                }
            }
            assert!(new.is_some());
            assert_eq!(
                types,
                [msg::CHANNEL_OPEN_CONFIRMATION, msg::CHANNEL_DATA],
                "{data:?}"
            );
            assert_eq!(data, b"fresh");
        });
    }

    #[test]
    fn requests_that_take_something_back_do_so_once() {
        run_paused(async {
            let mut p = persona();
            p.connection.tcpip_forward.reply = crate::persona::RequestReply::Success;
            p.connection.tcpip_forward.cancel_requires_forward = true;
            p.connection.session_after_no_more_sessions = None;
            let mut place = Writer::new();
            place.str("127.0.0.1").u32(8080);
            let ask = global("tcpip-forward", place.as_slice());
            let cancel = global("cancel-tcpip-forward", place.as_slice());
            let end = global("no-more-sessions@openssh.com", b"");
            let messages = [
                cancel.clone(),
                ask,
                cancel.clone(),
                cancel,
                end,
                open_session(),
            ];
            let (yes, no) = (msg::REQUEST_SUCCESS, msg::REQUEST_FAILURE);
            assert_eq!(
                answers(p, &messages).await,
                [no, yes, yes, no, no, msg::CHANNEL_OPEN_FAILURE]
            );
        });
    }

    #[test]
    fn a_bad_mac_is_answered_after_the_persona_has_read_on() {
        run_paused(async {
            // At once without it.
            assert_eq!(after_a_bad_mac(None, 10_000, 3).await.0, Some(0));
            // Only once the bytes are in, the bad packet's own included.
            let ro = Some(ReadOn {
                bytes: 35_000,
                max_ms: 600_000,
            });
            assert_eq!(after_a_bad_mac(ro, 10_000, 8).await.0, Some(40_000));
            // Or once the time is up, whatever has arrived.
            let ro = Some(ReadOn {
                bytes: 35_000,
                max_ms: 2_500,
            });
            let (sent, took) = after_a_bad_mac(ro, 100, 8).await;
            assert!(sent.is_some_and(|n| n < 1_000), "{sent:?}");
            assert!(took >= Duration::from_millis(2_500), "{took:?}");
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
        "streamlocal-forward@openssh.com",
        "cancel-streamlocal-forward@openssh.com",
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
            // The same with a well-formed first string, so paths and addresses are read.
            (proptest::sample::select(GLOBALS), any::<bool>(), bytes(32)).prop_map(|(n, w, b)| {
                let mut body = Writer::new();
                body.string(&b);
                Op::Global(n, w, body.into_vec())
            }),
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
                let mut p = persona();
                p.connection.streamlocal_forward = Some(StreamlocalForward {
                    max_path: 16,
                    listener_channels: 1,
                    rebind_after_cancel: false,
                    check_path: false,
                    grant_empty_path: false,
                    loop_back: false,
                });
                let (io, task) = start(p, Handler::new(), seed);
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
