//! Shared test helpers.
#![allow(dead_code)]

pub mod negoex;
pub mod peer;

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rsh_base::{AuthDecision, AuthPolicy, BoxFuture, CapturedCredential, ConnInfo, Env};
use rsh_proto_ntlm::NtlmPersona;
use rsh_proto_ntlm::wire::unhex;

/// An environment whose random stream is a fixed byte pattern (repeated) and whose clock is
/// fixed.
pub struct FixedEnv {
    pub random: Vec<u8>,
    pub now_unix: u64,
}

impl FixedEnv {
    pub fn new(random: &[u8], now_unix: u64) -> Self {
        Self {
            random: random.to_vec(),
            now_unix,
        }
    }
}

impl Env for FixedEnv {
    fn now(&self) -> SystemTime {
        UNIX_EPOCH + Duration::from_secs(self.now_unix)
    }
    fn monotonic(&self) -> Duration {
        Duration::ZERO
    }
    fn fill_random(&self, buf: &mut [u8]) {
        for (i, b) in buf.iter_mut().enumerate() {
            *b = self.random[i % self.random.len()];
        }
    }
}

/// Honey accounts keyed by lower-case user name; accepts what `check` is told to.
#[derive(Default)]
pub struct HoneyPolicy {
    pub passwords: HashMap<String, String>,
    pub accept: bool,
    pub checked: Mutex<Vec<CapturedCredential>>,
}

impl HoneyPolicy {
    pub fn new(accounts: &[(&str, &str)], accept: bool) -> Self {
        Self {
            passwords: accounts
                .iter()
                .map(|(u, p)| (u.to_lowercase(), (*p).to_owned()))
                .collect(),
            accept,
            checked: Mutex::new(Vec::new()),
        }
    }
}

impl AuthPolicy for HoneyPolicy {
    fn check<'a>(
        &'a self,
        _conn: &'a ConnInfo,
        _service: &'a str,
        credential: &'a CapturedCredential,
    ) -> BoxFuture<'a, AuthDecision> {
        if let Ok(mut c) = self.checked.lock() {
            c.push(credential.clone());
        }
        let accept = self.accept
            && credential
                .username
                .as_ref()
                .is_some_and(|u| self.passwords.contains_key(&u.to_lowercase()));
        let principal = credential.username.clone().unwrap_or_default();
        Box::pin(async move {
            if accept {
                AuthDecision::Accept { principal }
            } else {
                AuthDecision::Reject
            }
        })
    }

    fn known_password(
        &self,
        _service: &str,
        username: &str,
        _domain: Option<&str>,
    ) -> Option<String> {
        self.passwords.get(&username.to_lowercase()).cloned()
    }
}

pub fn h(s: &str) -> Vec<u8> {
    unhex(s).expect("valid hex in test")
}

pub fn fixture(name: &str) -> String {
    let path = format!("{}/tests/fixtures/{name}", env!("CARGO_MANIFEST_DIR"));
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path}: {e}"))
}

pub fn persona(name: &str) -> NtlmPersona {
    let p: NtlmPersona = serde_yaml_ng::from_str(&fixture(name)).expect("persona parses");
    p.validate().expect("persona valid");
    p
}
