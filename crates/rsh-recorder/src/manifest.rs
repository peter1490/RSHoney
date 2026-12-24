//! Session manifests: what was recorded, sealed with an Ed25519 signature over a canonical
//! serialisation and chained per decoy so that a deleted manifest is detectable.
//!
//! **Canonical form.** The manifest is serialised to JSON, object keys sorted by UTF-16 code
//! units, no insignificant white space, strings escaped as `serde_json` does (which matches
//! RFC 8785 for strings). Numbers must be integers: manifests carry no floating-point values,
//! so the form is the RFC 8785 (JCS) form restricted to integers.
//!
//! **Seal.** The signature covers `SIGNATURE_CONTEXT || canonical(manifest without "seal")`.
//! Verification works on the JSON as stored, so any change — including an added field — breaks
//! it.
//!
//! **Chain.** Each manifest names the SHA-256 of the previous manifest of the same decoy
//! (canonical form, seal included) and a sequence number. A gap in sequence numbers or a hash
//! mismatch reveals a deletion or an alteration. Deleting the *latest* manifests is only
//! detectable against a chain head checkpointed elsewhere ([`ManifestChain::heads`]).

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt;
use std::net::SocketAddr;
use std::sync::Arc;

use ed25519_dalek::{Signature, Signer as _, SigningKey, VerifyingKey};
use parking_lot::Mutex;
use rsh_base::{ConnInfo, Env};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::checkpoint::CheckpointClaim;
use crate::config::RecordingLimits;
use crate::sink::Sha256Digest;
use crate::stamp::WallTime;
use crate::transcript::{DirBytes, Layer, StreamId, StreamRecord};

/// Value of [`SessionManifest::format`].
pub const MANIFEST_FORMAT: &str = "rshoney.recorder.session-manifest/1";
/// Domain-separation prefix of the signed bytes.
pub const SIGNATURE_CONTEXT: &[u8] = b"rshoney.recorder.session-manifest/1\0";
/// The only seal algorithm.
pub const SEAL_ALGORITHM: &str = "ed25519";

/// Software that produced a manifest.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Software {
    pub name: String,
    pub version: String,
}

impl Software {
    /// This crate.
    pub fn this() -> Self {
        Self {
            name: env!("CARGO_PKG_NAME").to_owned(),
            version: env!("CARGO_PKG_VERSION").to_owned(),
        }
    }
}

/// Position of a manifest in its decoy's chain.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChainLink {
    /// 0 for the first manifest of a decoy.
    pub sequence: u64,
    /// Hash of the previous manifest; `None` only for sequence 0.
    pub prev_manifest_sha256: Option<Sha256Digest>,
}

/// Why the session's recording ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SessionEndReason {
    /// The caller called `finish`.
    Finished,
    /// The session handle was dropped without `finish` (task cancelled); finished in the
    /// background.
    Cancelled,
}

/// Where a packet capture's packets came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CaptureSource {
    /// Synthesised from recorded byte streams and datagrams (headers are not the observed ones).
    Synthesised,
    /// Packets supplied by the caller as captured (for example by the userspace network stack).
    Raw,
    /// Synthesised from the decoded bytes of streams that turned compression on in band
    /// (`inflated.pcapng`; see [`crate::inflate`]).
    Inflated,
}

/// What a body or file is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BodyRole {
    Request,
    Response,
    /// A file the attacker uploaded.
    Upload,
    /// A file fetched on the attacker's behalf (fetch proxy).
    Fetched,
    Other,
}

/// Kind-specific facts about an artifact.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum ArtifactKind {
    /// A PCAPNG file.
    PacketCapture {
        source: CaptureSource,
        /// For synthesised captures, the layer of the streams it holds.
        layer: Option<Layer>,
        streams: Vec<StreamId>,
        packets: u64,
        /// The file embeds the session's TLS key log in a Decryption Secrets Block.
        tls_secrets_embedded: bool,
    },
    /// TLS key log in SSLKEYLOGFILE format.
    TlsKeyLog { lines: u64 },
    /// Semantic notes, JSON lines.
    Notes { count: u64 },
    /// A request or response body, or a file.
    Body {
        role: BodyRole,
        stream: Option<StreamId>,
        label: Option<String>,
        /// Bytes offered by the caller; more than `size` if the object was truncated.
        offered_bytes: u64,
    },
}

/// One stored artifact.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ArtifactEntry {
    /// Name within the session (`wire.pcapng`, `keylog.txt`, `body-0001`…).
    pub name: String,
    pub kind: ArtifactKind,
    pub media_type: String,
    pub sha256: Sha256Digest,
    pub size: u64,
    /// Time range of the content (first and last packet, note or write).
    pub first_at: Option<WallTime>,
    pub last_at: Option<WallTime>,
    /// The artifact is incomplete because a limit was hit.
    pub truncated: bool,
}

/// A body or file still being written when the session finished: listed so that the manifest
/// accounts for it, without a digest (its content was not complete when the manifest was
/// sealed; if it completes later, an `ArtifactStored` event carries its digest).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PendingBodyRecord {
    /// Name it would have had (`body-NNNN`).
    pub name: String,
    pub role: BodyRole,
    pub stream: Option<StreamId>,
    pub label: Option<String>,
    pub media_type: String,
    /// When writing started.
    pub first_at: WallTime,
    /// Bytes offered so far.
    pub offered_bytes: u64,
}

/// A recording limit.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LimitKind {
    SessionBytes,
    TotalBytes,
    ObjectBytes,
    Bodies,
    Streams,
    Notes,
    KeyLog,
    RawPacketCut,
    RawInterfaces,
}

/// A limit that was reached.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LimitHitRecord {
    pub limit: LimitKind,
    pub at: WallTime,
    pub stream: Option<StreamId>,
    pub detail: String,
}

/// Configured limits and the ones that were hit.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LimitsReport {
    pub configured: RecordingLimits,
    pub hit: Vec<LimitHitRecord>,
}

/// A storage operation that failed.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StorageFailureRecord {
    pub at: WallTime,
    pub operation: String,
    pub error: String,
}

/// Datagrams exchanged between two endpoints.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DatagramFlowRecord {
    pub peer: SocketAddr,
    pub local: SocketAddr,
    pub inbound_datagrams: u64,
    pub outbound_datagrams: u64,
    pub bytes: DirBytes,
    pub first_at: WallTime,
    pub last_at: WallTime,
}

/// A raw-packet interface declared by the caller.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RawInterfaceRecord {
    pub index: u32,
    pub link_type: u16,
    pub name: String,
    pub packets: u64,
    pub bytes: u64,
}

/// The seal: who signed, and the signature.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Seal {
    /// Always [`SEAL_ALGORITHM`].
    pub algorithm: String,
    pub key_id: String,
    /// Ed25519 public key, hex.
    pub public_key: String,
    /// Ed25519 signature, hex.
    pub signature: String,
}

/// Everything recorded for one session, sealed.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionManifest {
    /// Always [`MANIFEST_FORMAT`].
    pub format: String,
    pub software: Software,
    pub decoy_id: String,
    pub session_id: String,
    pub chain: ChainLink,
    /// The connection the session was started with.
    pub connection: ConnInfo,
    pub started_at: WallTime,
    pub finished_at: WallTime,
    pub end_reason: SessionEndReason,
    pub streams: Vec<StreamRecord>,
    pub datagram_flows: Vec<DatagramFlowRecord>,
    pub raw_interfaces: Vec<RawInterfaceRecord>,
    pub artifacts: Vec<ArtifactEntry>,
    pub limits: LimitsReport,
    pub storage_failures: Vec<StorageFailureRecord>,
    /// TLS key-log lines refused as malformed.
    pub key_log_lines_rejected: u64,
    /// Bodies still being written when the manifest was sealed (absent when none).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub bodies_in_progress: Vec<PendingBodyRecord>,
    /// Stream directions marked compressed and what decoding them gave (absent when none).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub inflated: Vec<crate::inflate::InflateRecord>,
    pub seal: Option<Seal>,
}

impl SessionManifest {
    /// Whether any limit truncated the recording.
    pub fn truncated(&self) -> bool {
        !self.limits.hit.is_empty() || self.streams.iter().any(|s| s.truncated)
    }
}

// ---------------------------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------------------------

/// Error producing the canonical form or sealing.
#[derive(Debug, thiserror::Error)]
pub enum ManifestError {
    #[error("manifest serialisation failed: {0}")]
    Json(#[from] serde_json::Error),
    #[error("canonical form does not allow non-integer numbers")]
    NonIntegerNumber,
}

/// Error verifying a manifest's seal.
#[derive(Debug, thiserror::Error)]
pub enum VerifyError {
    #[error("not valid JSON: {0}")]
    Json(serde_json::Error),
    #[error("not a manifest object")]
    NotAnObject,
    #[error("manifest is not sealed")]
    MissingSeal,
    #[error("malformed seal: {0}")]
    MalformedSeal(String),
    #[error("unsupported seal algorithm {0:?}")]
    UnsupportedAlgorithm(String),
    #[error("signing key {0:?} is not trusted")]
    UntrustedKey(String),
    #[error("signature does not match the manifest")]
    BadSignature,
    #[error("canonical form: {0}")]
    Canonical(#[from] ManifestError),
    #[error("signed content does not match the manifest schema: {0}")]
    Schema(serde_json::Error),
    #[error("unsupported manifest format {0:?}")]
    Format(String),
}

/// Error verifying a chain of manifests.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum ChainError {
    #[error("manifest {sequence} belongs to decoy {found:?}, expected {expected:?}")]
    DecoyMismatch {
        sequence: u64,
        expected: String,
        found: String,
    },
    #[error("sequence gap: expected {expected}, found {found} (manifests deleted or reordered)")]
    SequenceGap { expected: u64, found: u64 },
    #[error("manifest {sequence} does not link to the hash of its predecessor")]
    PrevHashMismatch { sequence: u64 },
    #[error("first manifest has sequence {sequence} but no anchor was given for its predecessor")]
    MissingAnchor { sequence: u64 },
    #[error("genesis manifest must not name a predecessor")]
    GenesisWithPredecessor,
    #[error("manifest {sequence} cannot be hashed: {reason}")]
    Unhashable { sequence: u64, reason: String },
    #[error(
        "fork at sequence {sequence}: more than one manifest with this number is continued, \
         or one links to a manifest outside the chain"
    )]
    Fork { sequence: u64 },
}

// ---------------------------------------------------------------------------------------------
// Canonical serialisation
// ---------------------------------------------------------------------------------------------

/// Writes `v` in canonical form (see the module documentation).
pub fn canonical_json(v: &Value) -> Result<Vec<u8>, ManifestError> {
    let mut out = Vec::with_capacity(1024);
    write_canonical(v, &mut out)?;
    Ok(out)
}

fn write_canonical(v: &Value, out: &mut Vec<u8>) -> Result<(), ManifestError> {
    match v {
        Value::Null => out.extend_from_slice(b"null"),
        Value::Bool(true) => out.extend_from_slice(b"true"),
        Value::Bool(false) => out.extend_from_slice(b"false"),
        Value::Number(n) => {
            if let Some(u) = n.as_u64() {
                out.extend_from_slice(u.to_string().as_bytes());
            } else if let Some(i) = n.as_i64() {
                out.extend_from_slice(i.to_string().as_bytes());
            } else {
                return Err(ManifestError::NonIntegerNumber);
            }
        }
        Value::String(s) => serde_json::to_writer(&mut *out, s)?,
        Value::Array(items) => {
            out.push(b'[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(b',');
                }
                write_canonical(item, out)?;
            }
            out.push(b']');
        }
        Value::Object(map) => {
            let mut entries: Vec<(&String, &Value)> = map.iter().collect();
            entries.sort_by(|a, b| a.0.encode_utf16().cmp(b.0.encode_utf16()));
            out.push(b'{');
            for (i, (k, val)) in entries.into_iter().enumerate() {
                if i > 0 {
                    out.push(b',');
                }
                serde_json::to_writer(&mut *out, k)?;
                out.push(b':');
                write_canonical(val, out)?;
            }
            out.push(b'}');
        }
    }
    Ok(())
}

fn signed_bytes_of(mut v: Value) -> Result<Vec<u8>, ManifestError> {
    if let Value::Object(map) = &mut v {
        map.remove("seal");
    }
    let mut out = SIGNATURE_CONTEXT.to_vec();
    out.extend_from_slice(&canonical_json(&v)?);
    Ok(out)
}

/// The canonical serialisation of the whole manifest (seal included). This is what the
/// recorder stores, and what the chain hashes.
pub fn to_canonical_json(m: &SessionManifest) -> Result<Vec<u8>, ManifestError> {
    canonical_json(&serde_json::to_value(m)?)
}

/// SHA-256 of [`to_canonical_json`]: the manifest's identity in its chain.
pub fn manifest_sha256(m: &SessionManifest) -> Result<Sha256Digest, ManifestError> {
    Ok(Sha256Digest::of(&to_canonical_json(m)?))
}

// ---------------------------------------------------------------------------------------------
// Keys and sealing
// ---------------------------------------------------------------------------------------------

/// A public key trusted to seal manifests.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustedKey {
    pub key_id: String,
    /// Ed25519 public key, hex.
    pub public_key: String,
}

impl fmt::Debug for TrustedKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "TrustedKey({}, {})", self.key_id, self.public_key)
    }
}

/// Holds the Ed25519 key that seals manifests.
pub struct ManifestSigner {
    key: SigningKey,
    key_id: String,
}

impl fmt::Debug for ManifestSigner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ManifestSigner")
            .field("key_id", &self.key_id)
            .field(
                "public_key",
                &hex::encode(self.key.verifying_key().to_bytes()),
            )
            .finish_non_exhaustive()
    }
}

impl ManifestSigner {
    /// From a 32-byte secret seed.
    pub fn from_seed(seed: [u8; 32], key_id: impl Into<String>) -> Self {
        Self {
            key: SigningKey::from_bytes(&seed),
            key_id: key_id.into(),
        }
    }

    /// A fresh key from `env`'s randomness (short-lived per-node keys).
    pub fn generate(env: &dyn Env, key_id: impl Into<String>) -> Self {
        Self::from_seed(rsh_base::random_array::<32>(env), key_id)
    }

    /// The public half, to distribute to verifiers.
    pub fn trusted_key(&self) -> TrustedKey {
        TrustedKey {
            key_id: self.key_id.clone(),
            public_key: hex::encode(self.key.verifying_key().to_bytes()),
        }
    }

    /// Sets `m.seal` to a signature over the rest of `m`.
    pub fn seal(&self, m: &mut SessionManifest) -> Result<(), ManifestError> {
        m.seal = None;
        let msg = signed_bytes_of(serde_json::to_value(&*m)?)?;
        let sig: Signature = self.key.sign(&msg);
        m.seal = Some(Seal {
            algorithm: SEAL_ALGORITHM.to_owned(),
            key_id: self.key_id.clone(),
            public_key: hex::encode(self.key.verifying_key().to_bytes()),
            signature: hex::encode(sig.to_bytes()),
        });
        Ok(())
    }
}

fn verify_value(v: Value, trusted: &[TrustedKey]) -> Result<Value, VerifyError> {
    let Value::Object(map) = &v else {
        return Err(VerifyError::NotAnObject);
    };
    let seal_v = match map.get("seal") {
        None | Some(Value::Null) => return Err(VerifyError::MissingSeal),
        Some(s) => s.clone(),
    };
    let seal: Seal =
        serde_json::from_value(seal_v).map_err(|e| VerifyError::MalformedSeal(e.to_string()))?;
    if seal.algorithm != SEAL_ALGORITHM {
        return Err(VerifyError::UnsupportedAlgorithm(seal.algorithm));
    }
    let key = trusted
        .iter()
        .find(|k| k.key_id == seal.key_id && k.public_key.eq_ignore_ascii_case(&seal.public_key))
        .ok_or_else(|| VerifyError::UntrustedKey(seal.key_id.clone()))?;
    let mut pk = [0u8; 32];
    hex::decode_to_slice(&key.public_key, &mut pk)
        .map_err(|_| VerifyError::MalformedSeal("public key is not 32 hex bytes".into()))?;
    let vk = VerifyingKey::from_bytes(&pk)
        .map_err(|_| VerifyError::MalformedSeal("invalid public key".into()))?;
    let mut sig = [0u8; 64];
    hex::decode_to_slice(&seal.signature, &mut sig)
        .map_err(|_| VerifyError::MalformedSeal("signature is not 64 hex bytes".into()))?;
    let sig = Signature::from_bytes(&sig);
    let msg = signed_bytes_of(v.clone())?;
    vk.verify_strict(&msg, &sig)
        .map_err(|_| VerifyError::BadSignature)?;
    Ok(v)
}

/// Verifies a stored manifest (any JSON serialisation of it) against trusted keys and returns
/// it parsed. Fails on any modification of the signed content.
pub fn verify_manifest_json(
    bytes: &[u8],
    trusted: &[TrustedKey],
) -> Result<SessionManifest, VerifyError> {
    let v: Value = serde_json::from_slice(bytes).map_err(VerifyError::Json)?;
    let v = verify_value(v, trusted)?;
    let m: SessionManifest = serde_json::from_value(v).map_err(VerifyError::Schema)?;
    if m.format != MANIFEST_FORMAT {
        return Err(VerifyError::Format(m.format));
    }
    Ok(m)
}

/// Verifies an in-memory manifest's seal against trusted keys.
pub fn verify_manifest(m: &SessionManifest, trusted: &[TrustedKey]) -> Result<(), VerifyError> {
    let v = serde_json::to_value(m).map_err(VerifyError::Json)?;
    verify_value(v, trusted)?;
    if m.format != MANIFEST_FORMAT {
        return Err(VerifyError::Format(m.format.clone()));
    }
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// Chain
// ---------------------------------------------------------------------------------------------

/// The latest manifest of a decoy's chain. Checkpoint it outside the object store to detect
/// deletion of the most recent manifests.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChainHead {
    pub decoy_id: String,
    pub sequence: u64,
    pub manifest_sha256: Sha256Digest,
}

/// Per-decoy chain state of one recorder. Sealing for a decoy is serialised; different
/// decoys proceed in parallel.
#[derive(Debug, Default)]
pub struct ManifestChain {
    heads: Mutex<HashMap<String, ChainHead>>,
    /// Sealed manifests being stored (the write-ahead part of a checkpoint).
    pending: Mutex<HashMap<String, ChainHead>>,
    locks: Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>,
    /// Keeps the checkpoint store these heads came from to one recorder.
    claim: Option<CheckpointClaim>,
}

impl ManifestChain {
    /// No history: each decoy's first manifest gets sequence 0.
    pub fn new() -> Self {
        Self::default()
    }

    /// Resumes from checkpointed heads.
    pub fn with_heads(heads: impl IntoIterator<Item = ChainHead>) -> Self {
        let chain = Self::new();
        {
            let mut map = chain.heads.lock();
            for h in heads {
                map.insert(h.decoy_id.clone(), h);
            }
        }
        chain
    }

    pub(crate) fn holds_claim(&self) -> bool {
        self.claim.is_some()
    }

    pub(crate) fn set_claim(&mut self, claim: Option<CheckpointClaim>) {
        self.claim = claim;
    }

    /// Current heads, for checkpointing.
    pub fn heads(&self) -> Vec<ChainHead> {
        let mut v: Vec<ChainHead> = self.heads.lock().values().cloned().collect();
        v.sort_by(|a, b| a.decoy_id.cmp(&b.decoy_id));
        v
    }

    /// Current head of one decoy.
    pub fn head(&self, decoy_id: &str) -> Option<ChainHead> {
        self.heads.lock().get(decoy_id).cloned()
    }

    pub(crate) async fn lock_decoy(&self, decoy_id: &str) -> tokio::sync::OwnedMutexGuard<()> {
        let m = {
            let mut locks = self.locks.lock();
            Arc::clone(locks.entry(decoy_id.to_owned()).or_default())
        };
        m.lock_owned().await
    }

    /// The link the next manifest of `decoy_id` must carry.
    pub(crate) fn next_link(&self, decoy_id: &str) -> ChainLink {
        match self.heads.lock().get(decoy_id) {
            Some(h) => ChainLink {
                sequence: h.sequence.saturating_add(1),
                prev_manifest_sha256: Some(h.manifest_sha256),
            },
            None => ChainLink {
                sequence: 0,
                prev_manifest_sha256: None,
            },
        }
    }

    pub(crate) fn advance(&self, head: ChainHead) {
        self.pending.lock().remove(&head.decoy_id);
        self.heads.lock().insert(head.decoy_id.clone(), head);
    }

    /// Moves a decoy's head forward to `head` if it is newer (higher sequence) than the head
    /// held, or if none is held. For a manifest found in storage that the checkpoint does not
    /// know (a crash after the store, before the checkpoint): the next manifest then follows
    /// it instead of reusing its sequence number. Returns whether the head moved. Never moves
    /// a head back.
    pub fn observe(&self, head: ChainHead) -> bool {
        let mut heads = self.heads.lock();
        match heads.get(&head.decoy_id) {
            Some(h) if h.sequence >= head.sequence => false,
            _ => {
                heads.insert(head.decoy_id.clone(), head);
                true
            }
        }
    }

    /// The checkpoint to save now: every head, and the manifests being stored.
    pub fn checkpoint(&self) -> crate::checkpoint::ChainCheckpoint {
        let mut pending: Vec<ChainHead> = self.pending.lock().values().cloned().collect();
        pending.sort_by(|a, b| a.decoy_id.cmp(&b.decoy_id));
        crate::checkpoint::ChainCheckpoint {
            heads: self.heads(),
            pending,
        }
    }

    pub(crate) fn set_pending(&self, head: ChainHead) {
        self.pending.lock().insert(head.decoy_id.clone(), head);
    }

    pub(crate) fn clear_pending(&self, decoy_id: &str) {
        self.pending.lock().remove(decoy_id);
    }
}

/// Result of [`verify_chain_recovering`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RecoveredChain {
    /// Head after the last manifest of the chain.
    pub head: Option<ChainHead>,
    /// Manifests outside the chain that reuse the sequence number and the predecessor of a
    /// chain member and have no successor: stored just before a crash lost the chain head, so
    /// the next session took the same number. They are genuine (check their seals) but not
    /// part of the chain.
    pub orphans: Vec<ChainHead>,
}

/// Like [`verify_chain`], for the manifests of one decoy in any order, tolerating the trace of
/// a crash between storing a manifest and checkpointing the chain head: a manifest whose
/// sequence number and predecessor were reused by another, and that nothing follows, is
/// reported as an orphan instead of failing. A real fork (two manifests with the same number
/// that are both continued, or a manifest linking outside the chain) is still an error.
/// When two manifests compete for the last place, the one that finished last is the head.
pub fn verify_chain_recovering(
    manifests: &[SessionManifest],
    anchor: Option<&ChainHead>,
) -> Result<RecoveredChain, ChainError> {
    let Some(decoy) = anchor
        .map(|a| a.decoy_id.clone())
        .or_else(|| manifests.first().map(|m| m.decoy_id.clone()))
    else {
        return Ok(RecoveredChain::default());
    };
    // Digest every manifest once; drop exact duplicates.
    let mut seen: HashSet<Sha256Digest> = HashSet::new();
    let mut by_seq: BTreeMap<u64, Vec<(Sha256Digest, &SessionManifest)>> = BTreeMap::new();
    let mut referenced: HashSet<Sha256Digest> = HashSet::new();
    for m in manifests {
        if m.decoy_id != decoy {
            return Err(ChainError::DecoyMismatch {
                sequence: m.chain.sequence,
                expected: decoy,
                found: m.decoy_id.clone(),
            });
        }
        let digest = manifest_sha256(m).map_err(|e| ChainError::Unhashable {
            sequence: m.chain.sequence,
            reason: e.to_string(),
        })?;
        if !seen.insert(digest) {
            continue;
        }
        if let Some(p) = m.chain.prev_manifest_sha256 {
            referenced.insert(p);
        }
        by_seq
            .entry(m.chain.sequence)
            .or_default()
            .push((digest, m));
    }
    let mut out = RecoveredChain {
        head: anchor.cloned(),
        orphans: Vec::new(),
    };
    let mut expected = match anchor {
        Some(a) => a.sequence.saturating_add(1),
        None => match by_seq.keys().next() {
            Some(0) | None => 0,
            Some(first) => return Err(ChainError::MissingAnchor { sequence: *first }),
        },
    };
    while let Some((&seq, _)) = by_seq.iter().next() {
        if seq != expected {
            return Err(ChainError::SequenceGap {
                expected,
                found: seq,
            });
        }
        let entries = by_seq.remove(&seq).unwrap_or_default();
        let prev = out.head.as_ref().map(|h| h.manifest_sha256);
        let (linking, other): (Vec<_>, Vec<_>) = entries
            .into_iter()
            .partition(|(_, m)| m.chain.prev_manifest_sha256 == prev);
        if linking.is_empty() {
            return Err(match prev {
                None => ChainError::GenesisWithPredecessor,
                Some(_) => ChainError::PrevHashMismatch { sequence: seq },
            });
        }
        if !other.is_empty() {
            return Err(ChainError::Fork { sequence: seq });
        }
        let continued = linking
            .iter()
            .filter(|(d, _)| referenced.contains(d))
            .count();
        if continued > 1 {
            return Err(ChainError::Fork { sequence: seq });
        }
        let chosen = linking
            .iter()
            .max_by(|a, b| {
                referenced
                    .contains(&a.0)
                    .cmp(&referenced.contains(&b.0))
                    .then(a.1.finished_at.cmp(&b.1.finished_at))
                    .then(a.0.cmp(&b.0))
            })
            .map(|(d, _)| *d);
        for (d, _) in &linking {
            let head = ChainHead {
                decoy_id: decoy.clone(),
                sequence: seq,
                manifest_sha256: *d,
            };
            if Some(*d) == chosen {
                out.head = Some(head);
            } else {
                out.orphans.push(head);
            }
        }
        expected = seq.saturating_add(1);
    }
    Ok(out)
}

/// Checks that `manifests` (in order) form an unbroken chain. With `anchor`, the first manifest
/// must follow it; without, the first must be the decoy's genesis manifest. Returns the head
/// after the last manifest. Seals are checked separately ([`verify_manifest`]).
pub fn verify_chain(
    manifests: &[SessionManifest],
    anchor: Option<&ChainHead>,
) -> Result<Option<ChainHead>, ChainError> {
    let mut head: Option<ChainHead> = anchor.cloned();
    for m in manifests {
        match &head {
            Some(h) => {
                if m.decoy_id != h.decoy_id {
                    return Err(ChainError::DecoyMismatch {
                        sequence: m.chain.sequence,
                        expected: h.decoy_id.clone(),
                        found: m.decoy_id.clone(),
                    });
                }
                let expected = h.sequence.saturating_add(1);
                if m.chain.sequence != expected {
                    return Err(ChainError::SequenceGap {
                        expected,
                        found: m.chain.sequence,
                    });
                }
                if m.chain.prev_manifest_sha256 != Some(h.manifest_sha256) {
                    return Err(ChainError::PrevHashMismatch {
                        sequence: m.chain.sequence,
                    });
                }
            }
            None => {
                if m.chain.sequence != 0 {
                    return Err(ChainError::MissingAnchor {
                        sequence: m.chain.sequence,
                    });
                }
                if m.chain.prev_manifest_sha256.is_some() {
                    return Err(ChainError::GenesisWithPredecessor);
                }
            }
        }
        let digest = manifest_sha256(m).map_err(|e| ChainError::Unhashable {
            sequence: m.chain.sequence,
            reason: e.to_string(),
        })?;
        head = Some(ChainHead {
            decoy_id: m.decoy_id.clone(),
            sequence: m.chain.sequence,
            manifest_sha256: digest,
        });
    }
    Ok(head)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn canonical_sorts_keys_and_strips_space() {
        let v = json!({"b": 1, "a": [true, null, "x\u{1}"], "é": -3, "Z": {"y": 0, "x": 1}});
        let out = canonical_json(&v).unwrap_or_default();
        assert_eq!(
            String::from_utf8(out).unwrap_or_default(),
            r#"{"Z":{"x":1,"y":0},"a":[true,null,"x\u0001"],"b":1,"é":-3}"#
        );
    }

    #[test]
    fn canonical_rejects_floats() {
        assert!(matches!(
            canonical_json(&json!({"x": 1.5})),
            Err(ManifestError::NonIntegerNumber)
        ));
    }

    #[test]
    fn utf16_ordering_differs_from_utf8_for_astral_keys() {
        // RFC 8785 §3.2.3: U+1F600 (surrogates D83D DE00) sorts before U+FB33 in UTF-16
        // code-unit order, although it sorts after it in UTF-8 byte order.
        let v = json!({"\u{FB33}": 1, "\u{1F600}": 2, "\u{20AC}": 3});
        let out = String::from_utf8(canonical_json(&v).unwrap_or_default()).unwrap_or_default();
        assert_eq!(out, "{\"\u{20AC}\":3,\"\u{1F600}\":2,\"\u{FB33}\":1}");
    }
}
