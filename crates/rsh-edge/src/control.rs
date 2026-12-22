//! The signed desired state a sensor pulls from the control plane, and what it does with it.
//!
//! The control plane never connects to a sensor (docs/02 §2.9). A sensor with `control`
//! configured pulls `GET /api/v1/nodes/desired-state` over HTTPS at an interval, presenting
//! its node credential as `Authorization: Bearer`. The control plane answers with the document
//! of the sensor's group:
//!
//! ```json
//! {"kind": "rshoney.desired-state.v1", "key_id": "…", "payload": "<JSON text>",
//!  "signature": "<hexadecimal Ed25519>"}
//! ```
//!
//! The signature covers `"rshoney signed document\0" kind "\0" payload`. Nothing in the payload
//! is read before the signature verifies against a key pinned in the local file.
//!
//! # What a document may change
//!
//! The local file says what this sensor *may* do; the document says how much of it to do now.
//!
//! * **Decoys**: the addresses of the decoys that are exposed (`deploying`, `active`, `burned`,
//!   `rotating`), belong to this sensor's group and are addresses of this sensor. The sensor
//!   finds itself in the document by its own tunnel public key. A sensor that is `down`, or
//!   not listed at all (retired), captures nothing.
//! * **Farm nodes**: the local ones, less those the document calls `down`. Endpoints and keys
//!   are never taken from the document (it has none).
//! * **Claims**: the local claim list, less the addresses that are not captured.
//!
//! * **The sensor's own addresses**: its interfaces', its gateways', its resolvers' and the
//!   control plane's ([`Controller::set_host_addresses`]) never become decoys. Claiming one
//!   would cut the sensor off.
//!
//! # Refusals
//!
//! A document that does not verify, is older than one already accepted, is dated in the future
//! (or, with `max_age_secs`, too long ago) is refused and the running configuration stays.
//! The last accepted document is kept in `state_file` (required), and its generation beside it
//! (`<state_file>.generation`); a write that fails is tried again. A sensor captures nothing
//! before its first valid document, and nothing when the stored one cannot be used.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::{self, Read as _};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use ed25519_dalek::{Signature, VerifyingKey};
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

use crate::config::{ControlConfig, SensorConfig};
use crate::keys::PublicKey;
use crate::kill::Identity;

/// Kind of the document a sensor accepts.
pub const DESIRED_STATE_KIND: &str = "rshoney.desired-state.v1";
const DOMAIN: &[u8] = b"rshoney signed document\0";
/// Longest node credential file.
const MAX_TOKEN_FILE: u64 = 4096;

/// The signed envelope, as `rsh-api` serves it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedDocument {
    pub kind: String,
    pub key_id: String,
    /// The JSON payload, exactly as signed.
    pub payload: String,
    /// Ed25519 signature, hexadecimal.
    pub signature: String,
}

/// What a sensor reads of the desired state. Fields it does not act on are read past.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
pub struct DesiredState {
    /// Grows with every publication.
    pub generation: u64,
    /// When it was issued (RFC 3339).
    pub issued_at: String,
    #[serde(default)]
    pub decoys: Vec<Decoy>,
    #[serde(default)]
    pub sensors: Vec<Sensor>,
    #[serde(default)]
    pub farm_nodes: Vec<Node>,
}

/// A decoy of the desired state.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
pub struct Decoy {
    /// What a kill switch names it by.
    #[serde(default)]
    pub id: Option<String>,
    pub addresses: Vec<IpAddr>,
    pub sensor_group: String,
    pub lifecycle: String,
}

/// A sensor of the desired state.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
pub struct Sensor {
    /// What a kill switch names it by.
    #[serde(default)]
    pub id: Option<String>,
    pub group: String,
    pub addresses: Vec<IpAddr>,
    pub tunnel_public_key: String,
    pub state: String,
}

/// A farm node of the desired state.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
pub struct Node {
    pub name: String,
    pub state: String,
}

/// Why a document, or a setting it depends on, was refused.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum ControlError {
    #[error("document larger than {0} bytes")]
    TooLarge(usize),
    #[error("not a signed document: {0}")]
    Envelope(String),
    #[error("document of kind {0:?}, not the one asked for")]
    Kind(String),
    #[error("signed with key {0:?}, which is not trusted")]
    UnknownKey(String),
    #[error("signature does not verify")]
    BadSignature,
    #[error("payload is not a desired state: {0}")]
    Payload(String),
    #[error("generation {got} is older than the accepted generation {accepted}")]
    Stale { got: u64, accepted: u64 },
    #[error("document is dated {0}, ahead of this sensor's clock")]
    FromTheFuture(String),
    #[error("document dated {0} is older than the accepted age")]
    TooOld(String),
    #[error("trusted key {0:?} is not 64 hexadecimal characters of an Ed25519 public key")]
    Key(String),
    #[error("node credential file: {0}")]
    Token(String),
    #[error("stored document: {0}")]
    Stored(String),
    #[error("fetch failed: {0}")]
    Fetch(String),
    /// The control plane answered with a status other than 200.
    #[error("fetch failed: HTTP {0}")]
    Status(u16),
}

fn unhex<const N: usize>(text: &str) -> Option<[u8; N]> {
    let t = text.as_bytes();
    if t.len() != N * 2 {
        return None;
    }
    let digit = |c: u8| match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    };
    let mut out = [0u8; N];
    for (o, pair) in out.iter_mut().zip(t.chunks_exact(2)) {
        let [hi, lo] = pair else { return None };
        *o = digit(*hi)? << 4 | digit(*lo)?;
    }
    Some(out)
}

/// The pinned signing keys, by key id (`rsh-api --print-signing-key` prints both).
pub fn trusted_keys(
    keys: &BTreeMap<String, String>,
) -> Result<BTreeMap<String, VerifyingKey>, ControlError> {
    keys.iter()
        .map(|(id, hex)| {
            let key = unhex::<32>(hex.trim())
                .and_then(|b| VerifyingKey::from_bytes(&b).ok())
                .ok_or_else(|| ControlError::Key(id.clone()))?;
            Ok((id.clone(), key))
        })
        .collect()
}

fn signed_message(kind: &str, payload: &str) -> Vec<u8> {
    let mut m = Vec::with_capacity(DOMAIN.len() + kind.len() + 1 + payload.len());
    m.extend_from_slice(DOMAIN);
    m.extend_from_slice(kind.as_bytes());
    m.push(0);
    m.extend_from_slice(payload.as_bytes());
    m
}

/// Signs `payload` the way the control plane does (tests and tooling).
pub fn sign_document(
    kind: &str,
    payload: String,
    key: &ed25519_dalek::SigningKey,
    key_id: &str,
) -> Vec<u8> {
    use ed25519_dalek::Signer as _;
    let signature = key.sign(&signed_message(kind, &payload));
    let doc = SignedDocument {
        kind: kind.to_owned(),
        key_id: key_id.to_owned(),
        signature: signature
            .to_bytes()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect(),
        payload,
    };
    serde_json::to_vec(&doc).unwrap_or_default()
}

pub(crate) fn short(text: &str) -> String {
    text.chars().take(64).collect()
}

/// The payload of a signed document of `kind`, once its signature verifies.
pub(crate) fn verify_envelope(
    keys: &BTreeMap<String, VerifyingKey>,
    max_len: usize,
    bytes: &[u8],
    kind: &str,
) -> Result<String, ControlError> {
    if bytes.len() > max_len {
        return Err(ControlError::TooLarge(max_len));
    }
    let doc: SignedDocument =
        serde_json::from_slice(bytes).map_err(|e| ControlError::Envelope(e.to_string()))?;
    if doc.kind != kind {
        return Err(ControlError::Kind(short(&doc.kind)));
    }
    let key = keys
        .get(&doc.key_id)
        .ok_or_else(|| ControlError::UnknownKey(short(&doc.key_id)))?;
    let signature = unhex::<64>(&doc.signature).ok_or(ControlError::BadSignature)?;
    key.verify_strict(
        &signed_message(&doc.kind, &doc.payload),
        &Signature::from_bytes(&signature),
    )
    .map_err(|_| ControlError::BadSignature)?;
    Ok(doc.payload)
}

/// `issued_at` (RFC 3339) in nanoseconds since 1970.
pub(crate) fn issued_ns(issued_at: &str) -> Result<i128, ControlError> {
    OffsetDateTime::parse(issued_at, &Rfc3339)
        .map(OffsetDateTime::unix_timestamp_nanos)
        .map_err(|e| ControlError::Payload(format!("issued_at: {e}")))
}

/// The wall clock in nanoseconds since 1970.
pub(crate) fn wall_ns(now: SystemTime) -> i128 {
    now.duration_since(UNIX_EPOCH)
        .map(|d| i128::try_from(d.as_nanos()).unwrap_or(i128::MAX))
        .unwrap_or(0)
}

/// How long ago `issued_at` was (zero for a time within `max_skew` ahead).
pub(crate) fn issued_age(
    issued_at: &str,
    now: SystemTime,
    max_skew: Duration,
) -> Result<Duration, ControlError> {
    let age = wall_ns(now).saturating_sub(issued_ns(issued_at)?);
    if age < -i128::try_from(max_skew.as_nanos()).unwrap_or(i128::MAX) {
        return Err(ControlError::FromTheFuture(short(issued_at)));
    }
    let nanos = u128::try_from(age).unwrap_or(0);
    Ok(Duration::new(
        u64::try_from(nanos / 1_000_000_000).unwrap_or(u64::MAX),
        u32::try_from(nanos % 1_000_000_000).unwrap_or(0),
    ))
}

/// What a verified document asks of this sensor.
#[derive(Clone, Debug)]
pub struct Change {
    /// The configuration to run.
    pub candidate: SensorConfig,
    /// The document's generation.
    pub generation: u64,
    /// The candidate captures an address, or uses a farm node, that the running configuration
    /// does not: only then can applying it cut the sensor off, and only then is it rolled back
    /// when no node comes up. A change that only withdraws is never undone.
    pub widens: bool,
    /// Entries of the document left out, and why.
    pub notes: Vec<String>,
    /// Who the document says this sensor and its decoys are (for kill switches).
    pub identity: Identity,
}

/// What a sensor starting up should do.
#[derive(Debug)]
pub enum Initial {
    /// Nothing is stored: capture nothing until a document arrives.
    Waiting(Box<Change>),
    /// Run what the stored document says.
    Restored(Box<Change>, Vec<u8>),
    /// A document was stored and cannot be used: capture nothing until a good one arrives.
    Withdrawn(Box<Change>, ControlError),
}

/// Verifies documents and turns them into configurations.
#[derive(Debug)]
pub struct Controller {
    /// The configuration of the local file.
    local: SensorConfig,
    own_key: PublicKey,
    keys: BTreeMap<String, VerifyingKey>,
    max_len: usize,
    max_age: Option<Duration>,
    max_skew: Duration,
    state_file: Option<PathBuf>,
    /// Highest generation accepted. A rollback does not lower it.
    accepted: u64,
    /// The host's own addresses, gateways, resolvers and control plane.
    host: BTreeSet<IpAddr>,
    /// An applied document that could not be written yet.
    unsaved: Mutex<Option<(u64, Vec<u8>)>>,
}

impl Controller {
    /// For the sensor with tunnel public key `own_key`, configured by `local`.
    pub fn new(
        control: &ControlConfig,
        local: SensorConfig,
        own_key: PublicKey,
    ) -> Result<Self, ControlError> {
        Ok(Self {
            keys: trusted_keys(&control.trusted_keys)?,
            max_len: usize::try_from(control.max_document_bytes).unwrap_or(usize::MAX),
            max_age: (control.max_age_secs != 0).then(|| Duration::from_secs(control.max_age_secs)),
            max_skew: Duration::from_secs(control.max_clock_skew_secs),
            state_file: control.state_file.clone(),
            local,
            own_key,
            accepted: 0,
            host: BTreeSet::new(),
            unsaved: Mutex::new(None),
        })
    }

    /// Addresses a document may not turn into decoys: the host's own, its gateways and
    /// resolvers, and the control plane's.
    pub fn set_host_addresses(&mut self, addresses: BTreeSet<IpAddr>) {
        self.host = addresses;
    }

    /// Checks everything about a document that does not depend on the running configuration.
    pub fn verify(&self, bytes: &[u8], now: SystemTime) -> Result<DesiredState, ControlError> {
        self.check(bytes, now, self.max_skew)
    }

    fn check(
        &self,
        bytes: &[u8],
        now: SystemTime,
        ahead: Duration,
    ) -> Result<DesiredState, ControlError> {
        let payload = verify_envelope(&self.keys, self.max_len, bytes, DESIRED_STATE_KIND)?;
        let state: DesiredState =
            serde_json::from_str(&payload).map_err(|e| ControlError::Payload(e.to_string()))?;
        let age = issued_age(&state.issued_at, now, ahead)?;
        if self.max_age.is_some_and(|max| age > max) {
            return Err(ControlError::TooOld(short(&state.issued_at)));
        }
        Ok(state)
    }

    /// The configuration `state` asks for, and what it left out.
    pub fn configure(&self, state: &DesiredState) -> (SensorConfig, Vec<String>) {
        let mut notes = Vec::new();
        let mut cfg = self.local.clone();

        let down: BTreeSet<&str> = state
            .farm_nodes
            .iter()
            .filter(|n| matches!(n.state.as_str(), "down" | "retired"))
            .map(|n| n.name.as_str())
            .collect();
        cfg.farm_nodes.retain(|n| !down.contains(n.name.as_str()));
        if cfg.farm_nodes.is_empty() {
            // Keeping them lets the rest of the document (withdrawals above all) apply.
            notes.push("every local farm node is down: the node list is kept".to_owned());
            cfg.farm_nodes = self.local.farm_nodes.clone();
        }

        let own = self.own(state);
        let farm: BTreeSet<IpAddr> = self
            .local
            .farm_nodes
            .iter()
            .map(|n| n.endpoint.ip())
            .collect();
        let mut decoys = BTreeSet::new();
        match own {
            None => notes.push("this sensor is not in the document: nothing is captured".into()),
            Some(s) if matches!(s.state.as_str(), "down" | "retired") => {
                notes.push(format!("this sensor is {}: nothing is captured", s.state));
            }
            Some(s) => {
                let exposed = state.decoys.iter().filter(|d| {
                    d.sensor_group == s.group
                        && matches!(
                            d.lifecycle.as_str(),
                            "deploying" | "active" | "burned" | "rotating"
                        )
                });
                for address in exposed.flat_map(|d| &d.addresses) {
                    let net = IpNet::from(*address);
                    if !s.addresses.contains(address) {
                        continue;
                    }
                    // One bad address must not keep the rest, or a withdrawal, from applying.
                    if let Some(why) = crate::decoy::reserved_reason(&net) {
                        notes.push(format!("decoy address {address} left out: {why}"));
                    } else if farm.contains(address) {
                        notes.push(format!("decoy address {address} left out: a farm node"));
                    } else if self.host.contains(address) {
                        notes.push(format!(
                            "decoy address {address} left out: the sensor's own network \
                             (its address, gateway, resolver or control plane)"
                        ));
                    } else {
                        decoys.insert(net);
                    }
                }
            }
        }
        cfg.decoys = decoys.into_iter().collect();
        cfg.claim = self.local.claim.clone().and_then(|mut claim| {
            claim
                .addresses
                .retain(|a| cfg.decoys.iter().any(|d| d.contains(a)));
            (!claim.addresses.is_empty()).then_some(claim)
        });
        (cfg, notes)
    }

    fn change(&self, state: &DesiredState, running: &SensorConfig) -> Change {
        let (candidate, notes) = self.configure(state);
        let widens = candidate
            .decoys
            .iter()
            .any(|d| !running.decoys.iter().any(|r| r.contains(d)))
            || candidate
                .farm_nodes
                .iter()
                .any(|n| !running.farm_nodes.contains(n));
        Change {
            candidate,
            generation: state.generation,
            widens,
            notes,
            identity: self.identity(state),
        }
    }

    fn identity(&self, state: &DesiredState) -> Identity {
        let own = self.own(state);
        let mut identity = Identity {
            local_id: self.local.sensor_id.clone(),
            sensor_id: own.and_then(|s| s.id.clone()),
            group: own.map(|s| s.group.clone()),
            decoys: BTreeMap::new(),
        };
        for decoy in &state.decoys {
            if let Some(id) = &decoy.id {
                identity
                    .decoys
                    .entry(id.clone())
                    .or_default()
                    .extend(decoy.addresses.iter().copied());
            }
        }
        identity
    }

    fn own<'a>(&self, state: &'a DesiredState) -> Option<&'a Sensor> {
        state
            .sensors
            .iter()
            .find(|s| PublicKey::from_base64(&s.tunnel_public_key).is_ok_and(|k| k == self.own_key))
    }

    /// Screens a fetched document against what runs now (`running`, at `generation`).
    /// `Ok(None)`: it is the document already applied.
    pub fn accept(
        &self,
        bytes: &[u8],
        running: &SensorConfig,
        generation: u64,
        now: SystemTime,
    ) -> Result<Option<Change>, ControlError> {
        // Due writes first: the same document is pulled again and again.
        let _ = self.retry_save();
        let state = self.verify(bytes, now)?;
        let accepted = self.accepted.max(generation);
        if state.generation < accepted {
            return Err(ControlError::Stale {
                got: state.generation,
                accepted,
            });
        }
        if state.generation == generation {
            return Ok(None);
        }
        Ok(Some(self.change(&state, running)))
    }

    /// Records an applied document: its generation is the floor from now on, and both are
    /// kept in `state_file`. A write that fails stays due ([`retry_save`](Self::retry_save)).
    pub fn applied(&mut self, generation: u64, bytes: &[u8]) -> Result<(), ControlError> {
        self.accepted = self.accepted.max(generation);
        if let Ok(mut unsaved) = self.unsaved.lock() {
            *unsaved = Some((self.accepted, bytes.to_vec()));
        }
        self.retry_save()
    }

    /// Writes what is due. `Ok` when nothing is.
    pub fn retry_save(&self) -> Result<(), ControlError> {
        let Ok(mut unsaved) = self.unsaved.lock() else {
            return Err(ControlError::Stored("lock poisoned".into()));
        };
        let (Some((floor, bytes)), Some(path)) = (unsaved.as_ref(), &self.state_file) else {
            *unsaved = None;
            return Ok(());
        };
        // The floor first: it must hold even if the document is never written.
        crate::atomic::replace(&floor_file(path), floor.to_string().as_bytes())
            .and_then(|()| crate::atomic::replace(path, bytes))
            .map_err(|e| ControlError::Stored(e.to_string()))?;
        *unsaved = None;
        Ok(())
    }

    /// The state on disk is behind the one applied.
    pub fn unsaved(&self) -> bool {
        self.unsaved.lock().map_or(true, |u| u.is_some())
    }

    /// What to run at start, before the first pull.
    pub fn initial(&mut self, now: SystemTime) -> Initial {
        let nothing = |local: &SensorConfig, own: Identity| {
            let mut candidate = local.clone();
            candidate.decoys.clear();
            candidate.claim = None;
            Box::new(Change {
                candidate,
                generation: 0,
                widens: false,
                notes: Vec::new(),
                identity: own,
            })
        };
        let identity = Identity {
            local_id: self.local.sensor_id.clone(),
            ..Identity::default()
        };
        let Some(path) = &self.state_file else {
            return Initial::Waiting(nothing(&self.local, identity));
        };
        let floor = match read_bounded(&floor_file(path), 32) {
            Ok(None) => Ok(0),
            Ok(Some(text)) => std::str::from_utf8(&text)
                .ok()
                .and_then(|t| t.trim().parse::<u64>().ok())
                .ok_or_else(|| ControlError::Stored("unreadable generation".into())),
            Err(e) => Err(ControlError::Stored(e.to_string())),
        };
        let floor = match floor {
            Ok(f) => f,
            Err(e) => return Initial::Withdrawn(nothing(&self.local, identity), e),
        };
        self.accepted = floor;
        let error = match read_bounded(path, self.max_len as u64) {
            Ok(None) => return Initial::Waiting(nothing(&self.local, identity)),
            // Accepted before: a clock that has since fallen behind does not make it forged.
            Ok(Some(bytes)) => match self.check(&bytes, now, Duration::MAX) {
                Ok(state) if state.generation < floor => ControlError::Stale {
                    got: state.generation,
                    accepted: floor,
                },
                Ok(state) => {
                    self.accepted = state.generation;
                    return Initial::Restored(Box::new(self.change(&state, &self.local)), bytes);
                }
                Err(e) => e,
            },
            Err(e) => ControlError::Stored(e.to_string()),
        };
        Initial::Withdrawn(nothing(&self.local, identity), error)
    }
}

/// Where the accepted generation is kept, beside the state file.
fn floor_file(state_file: &Path) -> PathBuf {
    let mut name = state_file.as_os_str().to_owned();
    name.push(".generation");
    PathBuf::from(name)
}

/// A file's contents, `None` when it does not exist, an error when it is not a regular file of
/// at most `max` bytes.
pub(crate) fn read_bounded(path: &Path, max: u64) -> io::Result<Option<Vec<u8>>> {
    match fs::metadata(path) {
        Ok(m) if !m.is_file() => return Err(io::Error::other("not a regular file")),
        Ok(_) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    }
    let mut bytes = Vec::new();
    File::open(path)?
        .take(max.saturating_add(1))
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > max {
        return Err(io::Error::other("too large"));
    }
    Ok(Some(bytes))
}

/// The node credential: one line of visible ASCII.
pub fn read_token(path: &Path) -> Result<zeroize::Zeroizing<String>, ControlError> {
    let fail = |why: &str| ControlError::Token(format!("{}: {why}", path.display()));
    let bytes = read_bounded(path, MAX_TOKEN_FILE)
        .map_err(|e| fail(&e.to_string()))?
        .ok_or_else(|| fail("missing"))?;
    let bytes = zeroize::Zeroizing::new(bytes);
    let token = std::str::from_utf8(&bytes)
        .map_err(|_| fail("not text"))?
        .trim();
    if token.is_empty() {
        return Err(fail("empty"));
    }
    if !token.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(fail("holds characters a bearer token cannot hold"));
    }
    Ok(zeroize::Zeroizing::new(token.to_owned()))
}

/// HTTPS fetcher (rustls with the ring provider; web roots or a pinned CA file).
#[cfg(feature = "control-pull")]
pub mod fetch {
    use std::path::PathBuf;
    use std::time::Duration;

    use super::ControlError;
    use crate::config::ControlConfig;

    /// A reusable fetcher.
    #[derive(Debug, Clone)]
    pub struct Fetcher {
        client: reqwest::Client,
        url: String,
        max: usize,
        token_file: PathBuf,
    }

    impl Fetcher {
        /// The puller of the kill list: the same credential and limits, another URL, and a
        /// timeout that leaves a kill its 60 s.
        pub fn kill_list(cfg: &ControlConfig) -> Result<Self, ControlError> {
            Self::new(&ControlConfig {
                url: cfg.kill_url(),
                timeout_secs: cfg.kill_timeout_secs(),
                ..cfg.clone()
            })
        }

        /// Builds the HTTP client: TLS 1.2+ through rustls, no redirects, no proxies from
        /// the environment, the configured timeout. The credential file must be usable now;
        /// it is read again at every pull, so that a rotated credential is picked up.
        pub fn new(cfg: &ControlConfig) -> Result<Self, ControlError> {
            super::read_token(&cfg.token_file)?;
            let mut roots = rustls::RootCertStore::empty();
            match &cfg.ca_file {
                Some(path) => {
                    let pem = std::fs::read(path)
                        .map_err(|e| ControlError::Fetch(format!("ca_file: {e}")))?;
                    let mut added = 0usize;
                    use rustls::pki_types::pem::PemObject;
                    for cert in rustls::pki_types::CertificateDer::pem_slice_iter(&pem) {
                        let cert =
                            cert.map_err(|e| ControlError::Fetch(format!("ca_file: {e}")))?;
                        roots
                            .add(cert)
                            .map_err(|e| ControlError::Fetch(format!("ca_file: {e}")))?;
                        added += 1;
                    }
                    if added == 0 {
                        return Err(ControlError::Fetch("ca_file holds no certificate".into()));
                    }
                }
                None => roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned()),
            }
            // ring is the workspace's TLS provider (no C toolchain, no OpenSSL). It lacks
            // post-quantum key exchange, hence the deprecation; the document's integrity rests
            // on its Ed25519 signature, not on the channel.
            #[allow(deprecated)]
            let provider = std::sync::Arc::new(rustls::crypto::ring::default_provider());
            let tls = rustls::ClientConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .map_err(|e| ControlError::Fetch(e.to_string()))?
                .with_root_certificates(roots)
                .with_no_client_auth();
            let client = reqwest::Client::builder()
                .use_preconfigured_tls(tls)
                .https_only(true)
                .redirect(reqwest::redirect::Policy::none())
                .no_proxy()
                .timeout(Duration::from_secs(u64::from(cfg.timeout_secs)))
                .build()
                .map_err(|e| ControlError::Fetch(e.to_string()))?;
            Ok(Self {
                client,
                url: cfg.url.clone(),
                max: usize::try_from(cfg.max_document_bytes).unwrap_or(usize::MAX),
                token_file: cfg.token_file.clone(),
            })
        }

        /// Fetches the document body, refusing more than `max_document_bytes`. Without a
        /// usable credential nothing is sent.
        pub async fn fetch(&self) -> Result<Vec<u8>, ControlError> {
            self.fetch_with(&[]).await
        }

        /// [`fetch`](Self::fetch) with extra request headers.
        pub async fn fetch_with(
            &self,
            headers: &[(&'static str, String)],
        ) -> Result<Vec<u8>, ControlError> {
            let token = super::read_token(&self.token_file)?;
            let header = zeroize::Zeroizing::new(format!("Bearer {}", token.as_str()));
            let mut auth = reqwest::header::HeaderValue::from_str(&header)
                .map_err(|_| ControlError::Token("not a header value".into()))?;
            auth.set_sensitive(true);
            let mut request = self
                .client
                .get(&self.url)
                .header(reqwest::header::AUTHORIZATION, auth);
            for (name, value) in headers {
                request = request.header(*name, value);
            }
            let mut resp = request
                .send()
                .await
                .map_err(|e| ControlError::Fetch(e.without_url().to_string()))?;
            if resp.status() != reqwest::StatusCode::OK {
                return Err(ControlError::Status(resp.status().as_u16()));
            }
            let mut body = Vec::new();
            while let Some(chunk) = resp
                .chunk()
                .await
                .map_err(|e| ControlError::Fetch(e.without_url().to_string()))?
            {
                if body.len().saturating_add(chunk.len()) > self.max {
                    return Err(ControlError::TooLarge(self.max));
                }
                body.extend_from_slice(&chunk);
            }
            Ok(body)
        }
    }
}
