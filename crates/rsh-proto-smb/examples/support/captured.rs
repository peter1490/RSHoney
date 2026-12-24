//! Builds the engine stack for the captured lab reference `samba-4.22.11`: SMB persona, NTLM
//! persona (served by `rsh-proto-ntlm`), honey accounts and in-memory shares, all from
//! `tests/fixtures/captured-samba-4.22.11/`.
//!
//! Shared by `examples/lab_candidate.rs` and the replay tests (`#[path]` module).
#![allow(dead_code)]

use std::path::{Path, PathBuf};
use std::sync::Arc;

use rsh_base::{
    AuthDecision, AuthPolicy, BoxFuture, CapturedCredential, ConnInfo, Env, TokenExchangeFactory,
};
use rsh_proto_ntlm::{NtlmFactory, NtlmPersona};
use rsh_proto_smb::{BasicHandler, CachingScope, EventSink, FileTimes, MemFs, SmbPersona};
use serde::Deserialize;

/// The fixture directory of the captured reference.
pub fn fixture_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/captured-samba-4.22.11")
}

fn read(name: &str) -> Result<String, String> {
    let p = fixture_dir().join(name);
    std::fs::read_to_string(&p).map_err(|e| format!("{}: {e}", p.display()))
}

/// The captured SMB persona.
pub fn smb_persona() -> Result<SmbPersona, String> {
    let p: SmbPersona = serde_yaml_ng::from_str(&read("persona.yaml")?)
        .map_err(|e| format!("persona.yaml: {e}"))?;
    p.validate().map_err(|e| e.to_string())?;
    Ok(p)
}

/// The captured NTLM persona.
pub fn ntlm_persona() -> Result<NtlmPersona, String> {
    serde_yaml_ng::from_str(&read("ntlm.yaml")?).map_err(|e| format!("ntlm.yaml: {e}"))
}

/// One honey account.
#[derive(Clone, Debug, Deserialize)]
pub struct Account {
    pub username: String,
    pub password: String,
}

/// One entry of a share.
#[derive(Clone, Debug, Deserialize)]
pub struct Entry {
    pub path: String,
    #[serde(default)]
    pub content: Option<String>,
    #[serde(default)]
    pub dir: bool,
    /// `FILE_ATTRIBUTE_*` of a file; `None` keeps the engine's default (archive).
    #[serde(default)]
    pub attributes: Option<u32>,
    /// The self-relative security descriptor, in hexadecimal, of an entry that did not get
    /// the one the share gives what is made on it.
    #[serde(default)]
    pub security_descriptor: Option<String>,
}

/// One share's content.
#[derive(Clone, Debug, Deserialize)]
pub struct ShareContent {
    pub name: String,
    #[serde(default)]
    pub writable: bool,
    pub entries: Vec<Entry>,
}

/// `content.yaml`.
#[derive(Clone, Debug, Deserialize)]
pub struct Content {
    pub accounts: Vec<Account>,
    pub time: u64,
    pub shares: Vec<ShareContent>,
}

/// The captured content and accounts.
pub fn content() -> Result<Content, String> {
    serde_yaml_ng::from_str(&read("content.yaml")?).map_err(|e| format!("content.yaml: {e}"))
}

/// Accepts the honey accounts (their NTLM responses are verified by `rsh-proto-ntlm` against
/// `known_password` before `check` is asked); rejects everything else.
#[derive(Debug)]
pub struct Accounts(pub Vec<Account>);

impl Accounts {
    fn find(&self, user: &str) -> Option<&Account> {
        self.0
            .iter()
            .find(|a| a.username.eq_ignore_ascii_case(user))
    }
}

impl AuthPolicy for Accounts {
    fn check<'a>(
        &'a self,
        _conn: &'a ConnInfo,
        _service: &'a str,
        credential: &'a CapturedCredential,
    ) -> BoxFuture<'a, AuthDecision> {
        let found = credential
            .username
            .as_deref()
            .and_then(|u| self.find(u))
            .map(|a| a.username.clone());
        Box::pin(async move {
            match found {
                Some(principal) => AuthDecision::Accept { principal },
                None => AuthDecision::Reject,
            }
        })
    }

    fn known_password(
        &self,
        _service: &str,
        username: &str,
        _domain: Option<&str>,
    ) -> Option<String> {
        self.find(username).map(|a| a.password.clone())
    }
}

/// The handler: NTLM through `rsh-proto-ntlm`, one `MemFs` per share, the honey accounts.
pub fn handler(env: Arc<dyn Env>, sink: Option<EventSink>) -> Result<Arc<BasicHandler>, String> {
    let c = content()?;
    let ntlm = NtlmFactory::new(
        Arc::new(ntlm_persona()?),
        Arc::new(Accounts(c.accounts.clone())),
        env,
    )
    .map_err(|e| e.to_string())?;
    // One scope for every connection, as for clients of one server: they share byte-range
    // locks, share modes and directory notifications.
    handler_with(Arc::new(ntlm), sink)
}

/// The captured content behind another authentication (tests that only look at what happens
/// after a logon).
pub fn handler_with(
    auth: Arc<dyn TokenExchangeFactory>,
    sink: Option<EventSink>,
) -> Result<Arc<BasicHandler>, String> {
    let c = content()?;
    let mut h = BasicHandler::new(auth)
        .with_accounts(c.accounts.iter().map(|a| a.username.clone()))
        .with_caching_scope(Arc::new(CachingScope::new()));
    if let Some(s) = sink {
        h = h.with_sink(s);
    }
    let times = FileTimes::all(c.time);
    for share in &c.shares {
        // Entries are listed in the order the reference listed them (its disk order).
        let mut fs = MemFs::new(times, 1).with_insertion_order();
        if share.writable {
            fs = fs.with_writes(64 * 1024 * 1024);
        }
        for e in &share.entries {
            let descriptor = e
                .security_descriptor
                .as_deref()
                .map(hex::decode)
                .transpose()
                .map_err(|err| format!("{}/{}: {err}", share.name, e.path))?;
            let r = if e.dir {
                fs.add_dir_with(&e.path, times, |m| m.security_descriptor = descriptor)
            } else {
                let attributes = e.attributes;
                fs.add_file_with(&e.path, e.content.clone().unwrap_or_default(), times, |m| {
                    if let Some(a) = attributes {
                        m.attributes = a;
                    }
                    m.security_descriptor = descriptor;
                })
            };
            r.map_err(|err| format!("{}/{}: {err:?}", share.name, e.path))?;
        }
        h = h.with_share(&share.name, Arc::new(fs));
    }
    Ok(Arc::new(h))
}
