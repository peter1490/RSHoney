//! `rsh-base` — the frozen micro-kernel shared by every RSHoney crate.
//!
//! It holds the few types that protocol engines, the profile runtime and the farm must agree
//! on without depending on one another:
//!
//! * [`Env`] — the only source of time and randomness (so behaviour is testable and, where a
//!   persona demands it, reproducible);
//! * [`Io`] / [`BoxedIo`] — the byte-stream abstraction engines are generic over;
//! * [`ConnInfo`] — who is talking to which decoy;
//! * [`TlsUpgrader`] — in-band TLS upgrade (STARTTLS, RDP, TDS…), implemented by the farm
//!   on top of the TLS persona;
//! * [`TokenExchange`] — multi-leg security token exchange (NTLM, SPNEGO), implemented by
//!   the NTLM crate and consumed by HTTP, SMTP, SMB, RDP, LDAP, TDS;
//! * [`CapturedCredential`] / [`AuthPolicy`] — what an attacker tried, and whether the
//!   persona lets them in.
//!
//! This crate is **frozen**: it is edited only by the orchestrator. Ask for changes in your
//! final report instead of editing it.
#![forbid(unsafe_code)]

use std::fmt;
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncWrite};

/// A boxed, sendable future. Used in object-safe async traits.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

// ---------------------------------------------------------------------------------------------
// Environment: time and randomness
// ---------------------------------------------------------------------------------------------

/// The only source of wall-clock time, monotonic time and randomness for engine code.
///
/// Engines never call `SystemTime::now()`, `Instant::now()` or a random generator directly.
pub trait Env: Send + Sync + 'static {
    /// Wall-clock time, as the decoy should perceive it.
    fn now(&self) -> SystemTime;
    /// Monotonic time elapsed since an arbitrary fixed origin.
    fn monotonic(&self) -> Duration;
    /// Fill `buf` with random bytes of cryptographic quality (in production).
    fn fill_random(&self, buf: &mut [u8]);
}

/// Returns `N` random bytes from `env`.
pub fn random_array<const N: usize>(env: &dyn Env) -> [u8; N] {
    let mut out = [0u8; N];
    env.fill_random(&mut out);
    out
}

/// Seconds since the Unix epoch according to `env` (0 if the clock is before the epoch).
pub fn unix_seconds(env: &dyn Env) -> u64 {
    env.now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Production environment: operating-system clock and randomness.
#[derive(Debug)]
pub struct SystemEnv {
    origin: Instant,
}

impl SystemEnv {
    /// Creates an environment whose monotonic origin is now.
    pub fn new() -> Self {
        Self {
            origin: Instant::now(),
        }
    }
}

impl Default for SystemEnv {
    fn default() -> Self {
        Self::new()
    }
}

impl Env for SystemEnv {
    fn now(&self) -> SystemTime {
        SystemTime::now()
    }

    fn monotonic(&self) -> Duration {
        self.origin.elapsed()
    }

    fn fill_random(&self, buf: &mut [u8]) {
        // The operating system's generator failing is unrecoverable for a network service.
        getrandom::fill(buf).expect("operating-system randomness unavailable");
    }
}

/// Deterministic environment for tests: a clock that only moves when told to, and a seeded
/// pseudo-random stream (SplitMix64). Never use in production.
#[derive(Debug)]
pub struct TestEnv {
    start: SystemTime,
    elapsed_nanos: AtomicU64,
    rng_state: AtomicU64,
}

impl TestEnv {
    /// `start_unix_secs` is the initial wall-clock time; `seed` selects the random stream.
    pub fn new(start_unix_secs: u64, seed: u64) -> Self {
        Self {
            start: UNIX_EPOCH + Duration::from_secs(start_unix_secs),
            elapsed_nanos: AtomicU64::new(0),
            rng_state: AtomicU64::new(seed),
        }
    }

    /// Moves both clocks forward by `d`.
    pub fn advance(&self, d: Duration) {
        let nanos = u64::try_from(d.as_nanos()).unwrap_or(u64::MAX);
        self.elapsed_nanos.fetch_add(nanos, Ordering::SeqCst);
    }

    fn next_u64(&self) -> u64 {
        const GAMMA: u64 = 0x9E37_79B9_7F4A_7C15;
        let mut z = self
            .rng_state
            .fetch_add(GAMMA, Ordering::SeqCst)
            .wrapping_add(GAMMA);
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
}

impl Default for TestEnv {
    /// 2026-01-01T00:00:00Z, seed 1.
    fn default() -> Self {
        Self::new(1_767_225_600, 1)
    }
}

impl Env for TestEnv {
    fn now(&self) -> SystemTime {
        self.start + self.monotonic()
    }

    fn monotonic(&self) -> Duration {
        Duration::from_nanos(self.elapsed_nanos.load(Ordering::SeqCst))
    }

    fn fill_random(&self, buf: &mut [u8]) {
        for chunk in buf.chunks_mut(8) {
            let bytes = self.next_u64().to_le_bytes();
            chunk.copy_from_slice(&bytes[..chunk.len()]);
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Byte streams and connection identity
// ---------------------------------------------------------------------------------------------

/// A bidirectional byte stream an engine can serve: TCP, TLS, an in-memory duplex in tests.
pub trait Io: AsyncRead + AsyncWrite + Unpin + Send + 'static {}

impl<T> Io for T where T: AsyncRead + AsyncWrite + Unpin + Send + 'static {}

/// A type-erased [`Io`].
pub type BoxedIo = Box<dyn Io>;

/// Transport under a connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Transport {
    Tcp,
    Udp,
}

/// Negotiated TLS parameters of a connection, if it is (or became) TLS.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TlsSummary {
    /// For example `TLSv1.2`.
    pub version: String,
    /// IANA cipher-suite name.
    pub cipher_suite: String,
    /// Server name the client asked for.
    pub sni: Option<String>,
    /// Negotiated application protocol.
    pub alpn: Option<String>,
}

/// Who is talking to which decoy. Passed to every engine and every callback.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConnInfo {
    /// The remote (attacker) address.
    pub peer: SocketAddr,
    /// The decoy address and port that was contacted.
    pub local: SocketAddr,
    pub transport: Transport,
    /// Identifier of the decoy.
    pub decoy_id: String,
    /// Identifier of the session this connection belongs to.
    pub session_id: String,
    /// Set when the connection is wrapped in TLS.
    pub tls: Option<TlsSummary>,
}

impl ConnInfo {
    /// A plausible value for tests (documentation address ranges).
    pub fn for_test() -> Self {
        Self {
            peer: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 57)), 51844),
            local: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 20)), 443),
            transport: Transport::Tcp,
            decoy_id: "dcy_test".to_owned(),
            session_id: "ses_test".to_owned(),
            tls: None,
        }
    }
}

// ---------------------------------------------------------------------------------------------
// In-band TLS upgrade
// ---------------------------------------------------------------------------------------------

/// Failure of an in-band TLS upgrade. The connection is unusable afterwards.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UpgradeError(pub String);

impl fmt::Display for UpgradeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "TLS upgrade failed: {}", self.0)
    }
}

impl std::error::Error for UpgradeError {}

/// Performs the server side of a TLS handshake on an established stream.
///
/// Engines that support an in-band upgrade (SMTP `STARTTLS`, RDP, TDS, LDAP, FTP `AUTH TLS`,
/// PostgreSQL `SSLRequest`…) take an `Arc<dyn TlsUpgrader>` instead of depending on the TLS
/// crate. `None` means the persona does not offer TLS.
pub trait TlsUpgrader: Send + Sync + 'static {
    fn upgrade<'a>(
        &'a self,
        io: BoxedIo,
        conn: &'a ConnInfo,
    ) -> BoxFuture<'a, Result<(BoxedIo, TlsSummary), UpgradeError>>;
}

// ---------------------------------------------------------------------------------------------
// Credentials and authentication decisions
// ---------------------------------------------------------------------------------------------

/// The secret part of an authentication attempt, in whatever form the protocol exposed it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum CapturedSecret {
    /// No secret was presented (anonymous, `none` method, user-name probe).
    None,
    /// A password in clear text.
    Plaintext { password: String },
    /// A password that is not valid UTF-8.
    PlaintextBytes { password: Vec<u8> },
    /// A challenge–response exchange.
    ChallengeResponse {
        /// For example `ntlmv2`, `mysql_native_password`, `scram-sha-256`, `ike-aggressive-psk`.
        scheme: String,
        challenge: Vec<u8>,
        response: Vec<u8>,
        /// The exchange in the line format of an offline cracking tool, when one exists.
        crackable: Option<String>,
    },
    /// A password hash sent as such.
    Hash { scheme: String, value: String },
    /// A public key offered for authentication.
    PublicKey {
        algorithm: String,
        fingerprint_sha256: String,
        blob: Vec<u8>,
    },
}

/// One authentication attempt, as captured by an engine.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapturedCredential {
    /// Protocol-level mechanism, lower case: `plain`, `login`, `basic`, `password`,
    /// `publickey`, `ntlm`, `simple-bind`, `community`…
    pub mechanism: String,
    pub username: Option<String>,
    /// Domain, realm or database, depending on the protocol.
    pub domain: Option<String>,
    /// Client-declared workstation or host name.
    pub workstation: Option<String>,
    pub secret: CapturedSecret,
}

/// The persona's verdict on an authentication attempt.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "decision", rename_all = "snake_case")]
pub enum AuthDecision {
    /// Fail exactly as the product does for a wrong credential.
    Reject,
    /// Let the attacker in as `principal` (a seeded honey account).
    Accept { principal: String },
}

/// Decides whether an attempt is accepted. Implemented by the farm from the persona's honey
/// accounts; engines only call it.
pub trait AuthPolicy: Send + Sync + 'static {
    /// Verdict for a captured attempt. `service` is the engine's protocol name (`ssh`, `smtp`…).
    fn check<'a>(
        &'a self,
        conn: &'a ConnInfo,
        service: &'a str,
        credential: &'a CapturedCredential,
    ) -> BoxFuture<'a, AuthDecision>;

    /// The clear-text password of a honey account, if `username` is one. Challenge–response
    /// mechanisms need it to verify the response and derive session keys.
    fn known_password(&self, service: &str, username: &str, domain: Option<&str>)
    -> Option<String>;
}

/// An [`AuthPolicy`] that rejects everything. Useful default and test double.
#[derive(Clone, Copy, Debug, Default)]
pub struct RejectAll;

impl AuthPolicy for RejectAll {
    fn check<'a>(
        &'a self,
        _conn: &'a ConnInfo,
        _service: &'a str,
        _credential: &'a CapturedCredential,
    ) -> BoxFuture<'a, AuthDecision> {
        Box::pin(async { AuthDecision::Reject })
    }

    fn known_password(
        &self,
        _service: &str,
        _username: &str,
        _domain: Option<&str>,
    ) -> Option<String> {
        None
    }
}

// ---------------------------------------------------------------------------------------------
// Multi-leg security token exchange (NTLM, SPNEGO)
// ---------------------------------------------------------------------------------------------

/// Security mechanism carried by a token exchange.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Mechanism {
    /// Raw NTLMSSP messages.
    Ntlm,
    /// SPNEGO (`Negotiate`) wrapping NTLM.
    Spnego,
    Other(String),
}

/// Result of feeding one client token to a [`TokenExchange`].
// Produced once or twice per authentication; boxing would only complicate call sites.
#[allow(clippy::large_enum_variant)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TokenStep {
    /// Send this token to the client and wait for the next one.
    Continue(Vec<u8>),
    /// The exchange finished. `decision` is the persona's verdict.
    Complete {
        /// A final token to send, if the mechanism has one.
        output: Option<Vec<u8>>,
        credential: CapturedCredential,
        decision: AuthDecision,
        /// Session key, available only for accepted honey accounts.
        session_key: Option<Vec<u8>>,
    },
    /// The client's token was malformed or out of sequence.
    Failed {
        output: Option<Vec<u8>>,
        reason: String,
    },
}

/// Server side of one multi-leg authentication. Engines shuttle opaque tokens; they do not
/// parse them.
pub trait TokenExchange: Send {
    /// Feed the next client token (possibly empty for the first leg).
    fn step(&mut self, client_token: &[u8]) -> TokenStep;

    /// The protection negotiated for the messages that follow a successful exchange (GSS wrap
    /// tokens, SASL security layers). `None` before success, when neither signing nor sealing
    /// was negotiated, or when the implementation has no session key. The first `Some` hands the
    /// context over: sequence numbers and cipher state start there, so ask once.
    fn security_context(&mut self) -> Option<Box<dyn SecurityContext>> {
        None
    }
}

/// What a [`TokenExchange`] negotiated to protect later messages.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MessageProtection {
    /// Integrity only: the content stays readable.
    Sign,
    /// Integrity and confidentiality.
    Seal,
}

/// Per-message protection after a [`TokenExchange`], from the server's side. Messages are
/// numbered, so wrap and unwrap each one exactly once and in order. Framing (such as the
/// length prefix of a SASL buffer) belongs to the protocol engine.
pub trait SecurityContext: Send {
    /// What was negotiated, and therefore what [`wrap`](Self::wrap) does.
    fn protection(&self) -> MessageProtection;

    /// Protects one outgoing message. `None`: the context cannot be used any more.
    fn wrap(&mut self, plain: &[u8]) -> Option<Vec<u8>>;

    /// Checks one incoming token and returns its content. `None`: malformed, altered or out of
    /// sequence. The caller still holds the raw bytes for the record.
    fn unwrap(&mut self, token: &[u8]) -> Option<Vec<u8>>;
}

/// Starts token exchanges. Implemented by the NTLM crate, wired in by the farm.
pub trait TokenExchangeFactory: Send + Sync + 'static {
    /// `service` is the engine's protocol name (`http`, `smb`, `rdp`…).
    fn start(&self, mechanism: Mechanism, service: &str, conn: &ConnInfo)
    -> Box<dyn TokenExchange>;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_token_exchange_offers_no_protection_by_default() {
        struct Plain;
        impl TokenExchange for Plain {
            fn step(&mut self, _: &[u8]) -> TokenStep {
                unreachable!("not stepped")
            }
        }
        let mut exchange: Box<dyn TokenExchange> = Box::new(Plain);
        assert!(exchange.security_context().is_none());
    }

    #[test]
    fn test_env_is_deterministic_and_advances() {
        let a = TestEnv::new(1_000, 42);
        let b = TestEnv::new(1_000, 42);
        assert_eq!(random_array::<13>(&a), random_array::<13>(&b));
        assert_ne!(random_array::<8>(&a), [0u8; 8]);
        assert_eq!(unix_seconds(&a), 1_000);
        a.advance(Duration::from_secs(5));
        assert_eq!(unix_seconds(&a), 1_005);
        assert_eq!(a.monotonic(), Duration::from_secs(5));
    }

    #[test]
    fn system_env_produces_randomness() {
        let env = SystemEnv::new();
        assert_ne!(random_array::<32>(&env), [0u8; 32]);
    }

    #[tokio::test]
    async fn reject_all_rejects() {
        let conn = ConnInfo::for_test();
        let cred = CapturedCredential {
            mechanism: "password".into(),
            username: Some("admin".into()),
            domain: None,
            workstation: None,
            secret: CapturedSecret::Plaintext {
                password: "admin".into(),
            },
        };
        assert_eq!(
            RejectAll.check(&conn, "ssh", &cred).await,
            AuthDecision::Reject
        );
    }

    #[test]
    fn boxed_io_is_io() {
        fn assert_io<T: Io>(_: &T) {}
        let (a, _b) = tokio::io::duplex(8);
        let boxed: BoxedIo = Box::new(a);
        assert_io(&boxed);
    }
}
