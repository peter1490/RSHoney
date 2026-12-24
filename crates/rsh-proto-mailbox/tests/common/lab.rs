//! The captured Dovecot reference as the tests rebuild it: fixture files, the lab accounts and
//! a clock set to the day of the capture.

#![allow(dead_code)]

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rsh_base::{
    AuthDecision, AuthPolicy, BoxFuture, CapturedCredential, CapturedSecret, ConnInfo, Env,
};
use rsh_proto_mailbox::{ImapPersona, Pop3Persona, StoreSeed};

/// A file of the captured fixtures; an absolute `name` is taken as it is.
pub fn fixture_path(name: &str) -> String {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/captured-dovecot-2.4.1")
        .join(name)
        .to_string_lossy()
        .into_owned()
}

pub fn fixture(name: &str) -> String {
    let path = fixture_path(name);
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path}: {e}"))
}

pub fn imap_persona() -> Arc<ImapPersona> {
    let p: ImapPersona = serde_yaml_ng::from_str(&fixture("imap.yaml")).expect("imap.yaml parses");
    p.validate().expect("imap.yaml validates");
    Arc::new(p)
}

pub fn pop3_persona() -> Arc<Pop3Persona> {
    let p: Pop3Persona = serde_yaml_ng::from_str(&fixture("pop3.yaml")).expect("pop3.yaml parses");
    p.validate().expect("pop3.yaml validates");
    Arc::new(p)
}

pub fn seed() -> StoreSeed {
    serde_yaml_ng::from_str(&fixture("seed.yaml")).expect("seed parses")
}

/// The accounts of the lab reference.
pub struct LabAccounts;

impl AuthPolicy for LabAccounts {
    fn check<'a>(
        &'a self,
        _conn: &'a ConnInfo,
        _service: &'a str,
        credential: &'a CapturedCredential,
    ) -> BoxFuture<'a, AuthDecision> {
        let user = credential.username.clone().unwrap_or_default();
        let ok = matches!(&credential.secret,
            CapturedSecret::Plaintext { password } if self.known_password("", &user, None).as_deref()
                == Some(password.as_str()));
        let decision = if ok {
            AuthDecision::Accept { principal: user }
        } else {
            AuthDecision::Reject
        };
        Box::pin(async move { decision })
    }

    fn known_password(
        &self,
        _service: &str,
        username: &str,
        _domain: Option<&str>,
    ) -> Option<String> {
        match username {
            "jsmith" => Some("Northwind2026!".to_owned()),
            "mlopez" => Some("Welcome123".to_owned()),
            _ => None,
        }
    }
}

/// Time on the day of the capture, running from the moment it is made.
pub struct LabEnv {
    origin: tokio::time::Instant,
    start: u64,
    state: AtomicU64,
}

/// 2026-12-23T19:00:00Z.
pub const CAPTURE_TIME: u64 = 1_798_052_400;
/// 2026-12-24T04:00:00Z, the day of the second round of captures.
pub const SECOND_CAPTURE_TIME: u64 = 1_798_084_800;
/// 2026-12-24T11:28:00Z, when the third round of captures began.
pub const THIRD_CAPTURE_TIME: u64 = 1_798_111_680;
/// 2026-12-24T17:00:00Z, the fourth round of captures.
pub const FOURTH_CAPTURE_TIME: u64 = 1_798_131_600;

impl LabEnv {
    pub fn shared() -> Arc<dyn Env> {
        Self::at(CAPTURE_TIME)
    }

    /// The clock of a capture made at `start` (seconds since the epoch).
    pub fn at(start: u64) -> Arc<dyn Env> {
        Arc::new(Self {
            origin: tokio::time::Instant::now(),
            start,
            state: AtomicU64::new(0x5EED),
        })
    }
}

impl Env for LabEnv {
    fn now(&self) -> SystemTime {
        UNIX_EPOCH + Duration::from_secs(self.start) + self.monotonic()
    }

    fn monotonic(&self) -> Duration {
        self.origin.elapsed()
    }

    fn fill_random(&self, buf: &mut [u8]) {
        let mut x = self
            .state
            .fetch_add(0x9E37_79B9_7F4A_7C15, Ordering::Relaxed);
        for b in buf {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            *b = x.to_le_bytes()[0];
        }
    }
}
