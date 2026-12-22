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
use crate::events::{DataStream, SshEvent};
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
    use super::*;
    use crate::persona::{ClientGuess, Reaction, ReadOn};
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
