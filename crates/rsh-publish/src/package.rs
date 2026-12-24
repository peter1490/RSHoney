//! Evidence and disclosure packages.
//!
//! An evidence package is a POSIX ustar archive written to a caller-supplied [`Write`]:
//!
//! * the evidence files (names validated: no absolute paths, no `..`);
//! * `custody.json`: the custody record (who did what, when);
//! * `manifest.json`: case, creator, and every file with its size and SHA-256 (custody record
//!   included);
//! * `manifest.sha256`: the manifest's own digest, in `sha256sum` format.
//!
//! Archives are deterministic (fixed order, modes and times), so the same inputs give the same
//! bytes and the same digests. [`verify_package`] re-reads an archive and checks every digest.
//! JSON evidence can be redacted with an [`OpsecPolicy`] on the way in; redacted files are
//! flagged in the manifest.
//!
//! A disclosure package (docs/06 §9: request, lab result, affected builds, for a vendor or a
//! CERT) is an evidence package built by [`build_disclosure`], with decoy internals scrubbed.
//!
//! **Signing.** With a [`PackageSigner`] ([`EvidencePackageBuilder::sign_with`],
//! [`build_disclosure_signed`]) the archive also carries `manifest.sig`: an Ed25519
//! signature over `"rshoney-evidence-signature/1\0"` followed by the bytes of
//! `manifest.json`, with the key identifier, the public key and the manifest digest
//! ([`PackageSignature`]). Since the manifest lists every file's digest, the signature covers
//! the whole package. [`verify_signed_package`] checks integrity, then the signature against
//! a [`PackageVerifier`]'s trusted keys (the embedded public key is informative only: trust
//! comes from the verifier). [`verify_package`] still checks integrity of signed and unsigned
//! packages alike.

use std::collections::BTreeMap;
use std::io::Write;

use ed25519_dalek::{Signature, Signer as _, SigningKey, VerifyingKey};
use zeroize::Zeroizing;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::escape::{lossless_bytes, visible};
use crate::opsec::{OpsecFilter, OpsecPolicy};
use crate::timestamp::Timestamp;

/// Largest file accepted in a package (ustar size field limit is 8 GiB; this is lower).
pub const MAX_FILE_BYTES: usize = 1 << 30;

/// A package could not be built or verified.
#[derive(Debug, thiserror::Error)]
pub enum PackageError {
    /// A file name is not acceptable.
    #[error("invalid file name: {0}")]
    Name(String),
    /// Two files with the same name.
    #[error("duplicate file name: {0}")]
    Duplicate(String),
    /// A file is too large.
    #[error("file too large: {0}")]
    TooLarge(String),
    /// Writing failed.
    #[error("write failed: {0}")]
    Io(#[from] std::io::Error),
    /// The archive is malformed or a digest does not match.
    #[error("verification failed: {0}")]
    Verify(String),
    /// A signing key is unusable, or a signature is missing, untrusted or invalid.
    #[error("signature: {0}")]
    Signature(String),
}

/// One entry of the custody record.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CustodyEntry {
    /// When.
    pub at: Timestamp,
    /// Who (user or system identifier).
    pub actor: String,
    /// What (`collected`, `exported`, `redacted`, `transferred`…).
    pub action: String,
    /// Free text.
    #[serde(default)]
    pub note: String,
}

/// One file in the manifest.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManifestFile {
    /// Path inside the archive.
    pub name: String,
    /// Media type.
    pub media_type: String,
    /// Size in bytes.
    pub size: u64,
    /// SHA-256, hex.
    pub sha256: String,
    /// Whether the content was redacted before packaging.
    pub redacted: bool,
}

/// The package manifest.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Manifest {
    /// Format identifier.
    pub format: String,
    /// Case or reference identifier.
    pub case_id: String,
    /// Creation time.
    pub created: Timestamp,
    /// Creator.
    pub created_by: String,
    /// Files, in archive order (custody record last).
    pub files: Vec<ManifestFile>,
}

/// Format identifier written in manifests.
pub const FORMAT: &str = "rshoney-evidence/1";

/// Format identifier of `manifest.sig`.
pub const SIGNATURE_FORMAT: &str = "rshoney-evidence-signature/1";

/// Domain separation prefix of the signed message.
const SIGNATURE_CONTEXT: &[u8] = b"rshoney-evidence-signature/1\0";

/// Name of the signature entry.
pub const SIGNATURE_FILE: &str = "manifest.sig";

/// `manifest.sig`: an Ed25519 signature over the manifest.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PackageSignature {
    /// [`SIGNATURE_FORMAT`].
    pub format: String,
    /// `ed25519`.
    pub algorithm: String,
    /// Identifier of the signing key.
    pub key_id: String,
    /// Public key, hex (informative: verification uses the verifier's trusted key).
    pub public_key: String,
    /// SHA-256 of `manifest.json`, hex.
    pub manifest_sha256: String,
    /// Signature, hex (64 bytes).
    pub signature: String,
}

fn signed_message(manifest: &[u8]) -> Vec<u8> {
    let mut m = Vec::with_capacity(SIGNATURE_CONTEXT.len().saturating_add(manifest.len()));
    m.extend_from_slice(SIGNATURE_CONTEXT);
    m.extend_from_slice(manifest);
    m
}

fn valid_key_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 128
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b':' | b'/'))
}

/// Decodes a 32-byte value written as 64 hex digits or as base64.
fn decode_32(text: &str) -> Option<Zeroizing<[u8; 32]>> {
    use base64::Engine as _;
    let t = text.trim();
    let raw = Zeroizing::new(if t.len() == 64 {
        hex::decode(t).ok()?
    } else {
        base64::engine::general_purpose::STANDARD.decode(t).ok()?
    });
    let mut out = Zeroizing::new([0u8; 32]);
    if raw.len() != 32 {
        return None;
    }
    out.copy_from_slice(&raw);
    Some(out)
}

/// Signs packages with an Ed25519 key. The key is zeroed on drop and never printed.
#[derive(Clone)]
pub struct PackageSigner {
    key: SigningKey,
    key_id: String,
}

impl std::fmt::Debug for PackageSigner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PackageSigner")
            .field("key_id", &self.key_id)
            .field("public_key", &self.public_key_hex())
            .finish()
    }
}

impl PackageSigner {
    /// A signer from a 32-byte Ed25519 seed (`[A-Za-z0-9._:/-]` key identifier).
    pub fn from_seed(seed: &[u8; 32], key_id: &str) -> Result<Self, PackageError> {
        if !valid_key_id(key_id) {
            return Err(PackageError::Signature(format!(
                "invalid key id {}",
                visible(key_id, 80)
            )));
        }
        Ok(Self {
            key: SigningKey::from_bytes(seed),
            key_id: key_id.to_owned(),
        })
    }

    /// A signer from a secret holding the seed as 64 hex digits or base64.
    pub fn from_secret(
        secret: &crate::secret::SecretString,
        key_id: &str,
    ) -> Result<Self, PackageError> {
        let seed = decode_32(secret.expose()).ok_or_else(|| {
            PackageError::Signature("the signing key is not 32 bytes of hex or base64".into())
        })?;
        Self::from_seed(&seed, key_id)
    }

    /// Key identifier.
    pub fn key_id(&self) -> &str {
        &self.key_id
    }

    /// Public key.
    pub fn public_key(&self) -> [u8; 32] {
        self.key.verifying_key().to_bytes()
    }

    /// Public key, hex (for the verifier's configuration).
    pub fn public_key_hex(&self) -> String {
        hex::encode(self.public_key())
    }

    /// Signs the bytes of a `manifest.json`.
    pub fn sign_manifest(&self, manifest: &[u8]) -> PackageSignature {
        let sig: Signature = self.key.sign(&signed_message(manifest));
        PackageSignature {
            format: SIGNATURE_FORMAT.to_owned(),
            algorithm: "ed25519".to_owned(),
            key_id: self.key_id.clone(),
            public_key: self.public_key_hex(),
            manifest_sha256: hex::encode(Sha256::digest(manifest)),
            signature: hex::encode(sig.to_bytes()),
        }
    }
}

/// A trusted public key, as configured.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrustedKey {
    /// Key identifier.
    pub key_id: String,
    /// Public key: 64 hex digits or base64.
    pub public_key: String,
}

/// The public keys a package signature may come from.
#[derive(Clone, Debug, Default)]
pub struct PackageVerifier {
    keys: BTreeMap<String, VerifyingKey>,
}

impl PackageVerifier {
    /// No trusted key.
    pub fn new() -> Self {
        Self::default()
    }

    /// Trusts `public_key` under `key_id`.
    pub fn with_key(mut self, key_id: &str, public_key: &[u8; 32]) -> Result<Self, PackageError> {
        if !valid_key_id(key_id) {
            return Err(PackageError::Signature(format!(
                "invalid key id {}",
                visible(key_id, 80)
            )));
        }
        let vk = VerifyingKey::from_bytes(public_key)
            .map_err(|_| PackageError::Signature("invalid public key".into()))?;
        if vk.is_weak() {
            return Err(PackageError::Signature("weak public key".into()));
        }
        self.keys.insert(key_id.to_owned(), vk);
        Ok(self)
    }

    /// A verifier from configured keys.
    pub fn from_keys(keys: &[TrustedKey]) -> Result<Self, PackageError> {
        let mut v = Self::new();
        for k in keys {
            let pk = decode_32(&k.public_key).ok_or_else(|| {
                PackageError::Signature(format!(
                    "public key of {} is not 32 bytes of hex or base64",
                    visible(&k.key_id, 80)
                ))
            })?;
            v = v.with_key(&k.key_id, &pk)?;
        }
        Ok(v)
    }

    /// Number of trusted keys.
    pub fn len(&self) -> usize {
        self.keys.len()
    }

    /// True when no key is trusted.
    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }

    /// Checks `sig` over the bytes of a `manifest.json`.
    pub fn verify_manifest(
        &self,
        manifest: &[u8],
        sig: &PackageSignature,
    ) -> Result<(), PackageError> {
        let bad = |m: &str| PackageError::Signature(m.to_owned());
        if sig.format != SIGNATURE_FORMAT || sig.algorithm != "ed25519" {
            return Err(bad("unsupported signature format"));
        }
        let vk = self
            .keys
            .get(&sig.key_id)
            .ok_or_else(|| bad("signed by an untrusted key"))?;
        if !sig
            .manifest_sha256
            .eq_ignore_ascii_case(&hex::encode(Sha256::digest(manifest)))
        {
            return Err(bad("manifest digest does not match the signature"));
        }
        if sig.signature.len() != 128 {
            return Err(bad("signature is not 64 bytes"));
        }
        let raw = hex::decode(&sig.signature).map_err(|_| bad("signature is not hex"))?;
        let bytes: [u8; 64] = raw
            .try_into()
            .map_err(|_| bad("signature is not 64 bytes"))?;
        let signature = Signature::from_bytes(&bytes);
        vk.verify_strict(&signed_message(manifest), &signature)
            .map_err(|_| bad("invalid signature"))
    }
}

struct File {
    name: String,
    media_type: String,
    content: Vec<u8>,
    redacted: bool,
}

/// Builds an evidence package.
pub struct EvidencePackageBuilder {
    case_id: String,
    created: Timestamp,
    created_by: String,
    files: Vec<File>,
    custody: Vec<CustodyEntry>,
    redaction: Option<OpsecFilter>,
    signer: Option<PackageSigner>,
}

impl std::fmt::Debug for EvidencePackageBuilder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EvidencePackageBuilder")
            .field("case_id", &self.case_id)
            .field("files", &self.files.len())
            .field("signed", &self.signer.is_some())
            .finish()
    }
}

/// Whether `name` is an acceptable archive path: 1–100 bytes, segments of
/// `[A-Za-z0-9._-]`, no empty, `.` or `..` segment, not absolute.
pub fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 100
        && name.split('/').all(|seg| {
            !seg.is_empty()
                && seg != "."
                && seg != ".."
                && seg
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        })
}

const RESERVED: &[&str] = &[
    "manifest.json",
    "manifest.sha256",
    "custody.json",
    SIGNATURE_FILE,
];

impl EvidencePackageBuilder {
    /// A new package.
    pub fn new(case_id: &str, created_by: &str, created: Timestamp) -> Self {
        Self {
            case_id: visible(case_id, 128),
            created,
            created_by: visible(created_by, 128),
            files: Vec::new(),
            custody: Vec::new(),
            redaction: None,
            signer: None,
        }
    }

    /// Signs the package with `signer` when it is written (`manifest.sig`).
    pub fn sign_with(&mut self, signer: PackageSigner) -> &mut Self {
        self.signer = Some(signer);
        self
    }

    /// Redacts every JSON file added afterwards with `policy`.
    pub fn redact_json_with(&mut self, policy: &OpsecPolicy) -> &mut Self {
        self.redaction = Some(policy.compile());
        self
    }

    /// Adds a file as-is.
    pub fn add_file(
        &mut self,
        name: &str,
        media_type: &str,
        content: Vec<u8>,
    ) -> Result<&mut Self, PackageError> {
        self.push(name, media_type, content, false)
    }

    /// Adds a file the caller has already scrubbed; the manifest flags it as redacted.
    pub fn add_redacted_file(
        &mut self,
        name: &str,
        media_type: &str,
        content: Vec<u8>,
    ) -> Result<&mut Self, PackageError> {
        self.push(name, media_type, content, true)
    }

    /// Adds a JSON document, redacted when a policy is set.
    pub fn add_json(&mut self, name: &str, doc: &Value) -> Result<&mut Self, PackageError> {
        let (doc, redacted) = match &self.redaction {
            Some(f) => (f.apply(doc), true),
            None => (doc.clone(), false),
        };
        let bytes = serde_json::to_vec_pretty(&doc).unwrap_or_default();
        self.push(name, "application/json", bytes, redacted)
    }

    fn push(
        &mut self,
        name: &str,
        media_type: &str,
        content: Vec<u8>,
        redacted: bool,
    ) -> Result<&mut Self, PackageError> {
        if !valid_name(name) || RESERVED.contains(&name) {
            return Err(PackageError::Name(visible(name, 120)));
        }
        if self.files.iter().any(|f| f.name == name) {
            return Err(PackageError::Duplicate(name.to_owned()));
        }
        if content.len() > MAX_FILE_BYTES {
            return Err(PackageError::TooLarge(name.to_owned()));
        }
        self.files.push(File {
            name: name.to_owned(),
            media_type: visible(media_type, 100),
            content,
            redacted,
        });
        Ok(self)
    }

    /// Appends a custody entry.
    pub fn custody(&mut self, at: Timestamp, actor: &str, action: &str, note: &str) -> &mut Self {
        self.custody.push(CustodyEntry {
            at,
            actor: visible(actor, 128),
            action: visible(action, 64),
            note: visible(note, 2048),
        });
        self
    }

    /// Writes the archive and returns its manifest.
    pub fn write_to<W: Write>(&self, mut w: W) -> Result<Manifest, PackageError> {
        let mut files: Vec<&File> = self.files.iter().collect();
        files.sort_by(|a, b| a.name.cmp(&b.name));
        let custody = serde_json::to_vec_pretty(&self.custody).unwrap_or_default();
        let mut manifest = Manifest {
            format: FORMAT.to_owned(),
            case_id: self.case_id.clone(),
            created: self.created,
            created_by: self.created_by.clone(),
            files: Vec::with_capacity(files.len().saturating_add(1)),
        };
        let mtime = u64::try_from(self.created.unix_secs()).unwrap_or(0);
        for f in &files {
            manifest.files.push(ManifestFile {
                name: f.name.clone(),
                media_type: f.media_type.clone(),
                size: u64::try_from(f.content.len()).unwrap_or(u64::MAX),
                sha256: hex::encode(Sha256::digest(&f.content)),
                redacted: f.redacted,
            });
            write_entry(&mut w, &f.name, &f.content, mtime)?;
        }
        manifest.files.push(ManifestFile {
            name: "custody.json".into(),
            media_type: "application/json".into(),
            size: u64::try_from(custody.len()).unwrap_or(u64::MAX),
            sha256: hex::encode(Sha256::digest(&custody)),
            redacted: false,
        });
        write_entry(&mut w, "custody.json", &custody, mtime)?;
        let mbytes = serde_json::to_vec_pretty(&manifest).unwrap_or_default();
        write_entry(&mut w, "manifest.json", &mbytes, mtime)?;
        let digest = format!("{}  manifest.json\n", hex::encode(Sha256::digest(&mbytes)));
        write_entry(&mut w, "manifest.sha256", digest.as_bytes(), mtime)?;
        if let Some(signer) = &self.signer {
            let sig = serde_json::to_vec_pretty(&signer.sign_manifest(&mbytes)).unwrap_or_default();
            write_entry(&mut w, SIGNATURE_FILE, &sig, mtime)?;
        }
        w.write_all(&[0u8; 1024])?;
        w.flush()?;
        Ok(manifest)
    }
}

fn octal(field: &mut [u8], value: u64) {
    // Zero-padded octal, NUL-terminated, filling the field.
    let width = field.len().saturating_sub(1);
    let s = format!("{value:0width$o}");
    let bytes = s.as_bytes();
    let start = bytes.len().saturating_sub(width);
    for (dst, src) in field.iter_mut().zip(bytes.iter().skip(start)) {
        *dst = *src;
    }
    if let Some(last) = field.last_mut() {
        *last = 0;
    }
}

fn put(header: &mut [u8; 512], at: usize, len: usize, src: &[u8]) {
    if let Some(dst) = header.get_mut(at..at.saturating_add(len)) {
        for (d, s) in dst.iter_mut().zip(src.iter()) {
            *d = *s;
        }
    }
}

fn header_for(name: &str, size: u64, mtime: u64) -> [u8; 512] {
    let mut h = [0u8; 512];
    put(&mut h, 0, 100, name.as_bytes());
    if let Some(f) = h.get_mut(100..108) {
        octal(f, 0o644);
    }
    if let Some(f) = h.get_mut(108..116) {
        octal(f, 0);
    }
    if let Some(f) = h.get_mut(116..124) {
        octal(f, 0);
    }
    if let Some(f) = h.get_mut(124..136) {
        octal(f, size);
    }
    if let Some(f) = h.get_mut(136..148) {
        octal(f, mtime);
    }
    put(&mut h, 148, 8, b"        ");
    put(&mut h, 156, 1, b"0");
    put(&mut h, 257, 6, b"ustar\0");
    put(&mut h, 263, 2, b"00");
    put(&mut h, 265, 32, b"rshoney");
    put(&mut h, 297, 32, b"rshoney");
    let sum: u64 = h.iter().map(|&b| u64::from(b)).sum();
    if let Some(f) = h.get_mut(148..156) {
        // Six octal digits, NUL, space.
        let s = format!("{sum:06o}\0 ");
        for (d, c) in f.iter_mut().zip(s.bytes()) {
            *d = c;
        }
    }
    h
}

fn write_entry<W: Write>(
    w: &mut W,
    name: &str,
    content: &[u8],
    mtime: u64,
) -> Result<(), PackageError> {
    let size = u64::try_from(content.len()).unwrap_or(u64::MAX);
    w.write_all(&header_for(name, size, mtime))?;
    w.write_all(content)?;
    let pad = (512 - content.len() % 512) % 512;
    w.write_all(&vec![0u8; pad])?;
    Ok(())
}

fn parse_octal(field: &[u8]) -> Option<u64> {
    let s: String = field
        .iter()
        .take_while(|&&b| b != 0 && b != b' ')
        .map(|&b| b as char)
        .collect();
    if s.is_empty() {
        return Some(0);
    }
    u64::from_str_radix(&s, 8).ok()
}

/// Reads a ustar archive produced by [`EvidencePackageBuilder::write_to`] into (name, content)
/// pairs, checking header checksums. Bounded by the input size.
pub fn read_archive(bytes: &[u8]) -> Result<Vec<(String, Vec<u8>)>, PackageError> {
    let bad = |m: &str| PackageError::Verify(m.to_owned());
    let mut out = Vec::new();
    let mut pos = 0usize;
    loop {
        let header = bytes
            .get(pos..pos.saturating_add(512))
            .ok_or_else(|| bad("truncated header"))?;
        if header.iter().all(|&b| b == 0) {
            return Ok(out);
        }
        let mut copy = [0u8; 512];
        copy.copy_from_slice(header);
        let stored = parse_octal(header.get(148..156).ok_or_else(|| bad("header"))?)
            .ok_or_else(|| bad("checksum field"))?;
        put(&mut copy, 148, 8, b"        ");
        let sum: u64 = copy.iter().map(|&b| u64::from(b)).sum();
        if sum != stored {
            return Err(bad("header checksum"));
        }
        let name: String = header
            .get(..100)
            .ok_or_else(|| bad("header"))?
            .iter()
            .take_while(|&&b| b != 0)
            .map(|&b| b as char)
            .collect();
        if !valid_name(&name) {
            return Err(bad("entry name"));
        }
        let size = parse_octal(header.get(124..136).ok_or_else(|| bad("header"))?)
            .ok_or_else(|| bad("size field"))?;
        let size = usize::try_from(size).map_err(|_| bad("size"))?;
        let start = pos.checked_add(512).ok_or_else(|| bad("offset"))?;
        let end = start.checked_add(size).ok_or_else(|| bad("offset"))?;
        let content = bytes
            .get(start..end)
            .ok_or_else(|| bad("truncated content"))?;
        out.push((name, content.to_vec()));
        let padded = size
            .checked_add((512 - size % 512) % 512)
            .ok_or_else(|| bad("offset"))?;
        pos = start.checked_add(padded).ok_or_else(|| bad("offset"))?;
    }
}

/// Re-reads an archive and checks the manifest digest and every file digest. Returns the
/// manifest.
pub fn verify_package(bytes: &[u8]) -> Result<Manifest, PackageError> {
    let entries = read_archive(bytes)?;
    let get = |n: &str| {
        entries
            .iter()
            .find(|(name, _)| name == n)
            .map(|(_, c)| c.as_slice())
            .ok_or_else(|| PackageError::Verify(format!("{n} missing")))
    };
    let mbytes = get("manifest.json")?;
    let digest_line = String::from_utf8_lossy(get("manifest.sha256")?).into_owned();
    let expected = format!("{}  manifest.json\n", hex::encode(Sha256::digest(mbytes)));
    if digest_line != expected {
        return Err(PackageError::Verify("manifest digest mismatch".into()));
    }
    let manifest: Manifest = serde_json::from_slice(mbytes)
        .map_err(|_| PackageError::Verify("manifest is not valid".into()))?;
    for f in &manifest.files {
        let content = get(&f.name)?;
        if hex::encode(Sha256::digest(content)) != f.sha256 {
            return Err(PackageError::Verify(format!(
                "digest mismatch for {}",
                f.name
            )));
        }
    }
    let signed = entries.iter().filter(|(n, _)| n == SIGNATURE_FILE).count();
    if signed > 1 {
        return Err(PackageError::Verify("more than one signature".into()));
    }
    let listed = manifest
        .files
        .len()
        .saturating_add(2)
        .saturating_add(signed);
    if entries.len() != listed {
        return Err(PackageError::Verify("unlisted files in archive".into()));
    }
    Ok(manifest)
}

/// The signature of a package, if it carries one (read, not verified).
pub fn read_signature(bytes: &[u8]) -> Result<Option<PackageSignature>, PackageError> {
    let entries = read_archive(bytes)?;
    match entries.iter().find(|(n, _)| n == SIGNATURE_FILE) {
        None => Ok(None),
        Some((_, c)) => serde_json::from_slice(c)
            .map(Some)
            .map_err(|_| PackageError::Signature("manifest.sig is not valid".into())),
    }
}

/// Checks a package's integrity ([`verify_package`]) and its signature against `trusted`.
/// An unsigned package is refused.
pub fn verify_signed_package(
    bytes: &[u8],
    trusted: &PackageVerifier,
) -> Result<(Manifest, PackageSignature), PackageError> {
    let manifest = verify_package(bytes)?;
    let entries = read_archive(bytes)?;
    let get = |n: &str| {
        entries
            .iter()
            .find(|(name, _)| name == n)
            .map(|(_, c)| c.as_slice())
    };
    let mbytes =
        get("manifest.json").ok_or_else(|| PackageError::Verify("manifest.json missing".into()))?;
    let sig_bytes = get(SIGNATURE_FILE)
        .ok_or_else(|| PackageError::Signature("package is not signed".into()))?;
    let sig: PackageSignature = serde_json::from_slice(sig_bytes)
        .map_err(|_| PackageError::Signature("manifest.sig is not valid".into()))?;
    trusted.verify_manifest(mbytes, &sig)?;
    Ok((manifest, sig))
}

/// Content of a disclosure package (suspected new flaw, for a vendor or a CERT).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DisclosureInput {
    /// Reference identifier.
    pub reference: String,
    /// Title.
    pub title: String,
    /// Summary.
    pub summary: String,
    /// Product.
    pub product: String,
    /// Builds where the lab reproduced the behaviour.
    pub affected_builds: Vec<String>,
    /// Builds where it did not.
    #[serde(default)]
    pub unaffected_builds: Vec<String>,
    /// Protocol of the request (`http`, `ssh`…).
    pub protocol: String,
    /// The request as received, raw.
    pub request: Vec<u8>,
    /// Lab replay result.
    pub lab_result: String,
    /// First sighting.
    pub first_seen: Timestamp,
    /// Number of distinct sources seen sending it.
    pub sources: u32,
    /// Related public identifiers, if any.
    #[serde(default)]
    pub related: Vec<String>,
    /// Reporter contact.
    pub contact: String,
}

/// Disclosure options.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DisclosureOptions {
    /// Scrubs decoy addresses and names from the texts of the report, the request and the
    /// details (use the strict opsec policy with the sensor networks and persona names filled
    /// in). The package reference and the actor go into `manifest.json` and `custody.json` as
    /// given.
    pub opsec: OpsecPolicy,
    /// Include the raw request bytes as `request.bin` (unscrubbed: only when the request holds
    /// no decoy detail, which `request.txt` lets a reviewer check).
    pub include_raw_request: bool,
}

/// Builds a disclosure package into `w`: `report.md`, `request.txt` (lossless, scrubbed),
/// optionally `request.bin`, and `details.json`, plus custody and manifest.
pub fn build_disclosure<W: Write>(
    input: &DisclosureInput,
    opts: &DisclosureOptions,
    actor: &str,
    now: Timestamp,
    w: W,
) -> Result<Manifest, PackageError> {
    disclosure(input, opts, actor, now, None, w)
}

/// [`build_disclosure`], signed with `signer`.
pub fn build_disclosure_signed<W: Write>(
    input: &DisclosureInput,
    opts: &DisclosureOptions,
    actor: &str,
    now: Timestamp,
    signer: &PackageSigner,
    w: W,
) -> Result<Manifest, PackageError> {
    disclosure(input, opts, actor, now, Some(signer), w)
}

fn disclosure<W: Write>(
    input: &DisclosureInput,
    opts: &DisclosureOptions,
    actor: &str,
    now: Timestamp,
    signer: Option<&PackageSigner>,
    w: W,
) -> Result<Manifest, PackageError> {
    let f = opts.opsec.compile();
    // Scrubbed whole, then cut: a name the cut would leave in part is replaced first.
    let t = |s: &str, n: usize| visible(&f.scrub(s), n);
    let list = |v: &[String]| {
        if v.is_empty() {
            "- none listed\n".to_owned()
        } else {
            v.iter().map(|b| format!("- {}\n", t(b, 200))).collect()
        }
    };
    let report = format!(
        "# {}\n\nReference: {}\nProduct: {}\nProtocol: {}\nFirst seen: {}\nDistinct sources: {}\n\n## Summary\n\n{}\n\n## Affected builds\n\n{}\n## Unaffected builds\n\n{}\n## Lab result\n\n{}\n\n## Related identifiers\n\n{}\n## Contact\n\n{}\n",
        t(&input.title, 300),
        t(&input.reference, 128),
        t(&input.product, 200),
        t(&input.protocol, 32),
        input.first_seen.to_rfc3339(),
        input.sources,
        t(&input.summary, 20_000),
        list(&input.affected_builds),
        list(&input.unaffected_builds),
        t(&input.lab_result, 20_000),
        list(&input.related),
        t(&input.contact, 300),
    );
    let request_txt = f.scrub(&lossless_bytes(&input.request));
    let details = serde_json::json!({
        "reference": t(&input.reference, 128),
        "product": t(&input.product, 200),
        "protocol": t(&input.protocol, 32),
        "affected_builds": input.affected_builds.iter().map(|b| t(b, 200)).collect::<Vec<_>>(),
        "unaffected_builds": input.unaffected_builds.iter().map(|b| t(b, 200)).collect::<Vec<_>>(),
        "first_seen": input.first_seen,
        "sources": input.sources,
        "related": input.related.iter().map(|b| t(b, 200)).collect::<Vec<_>>(),
        "request_sha256": hex::encode(Sha256::digest(&input.request)),
        "request_bytes": input.request.len(),
    });
    let mut b = EvidencePackageBuilder::new(&input.reference, actor, now);
    b.add_file("report.md", "text/markdown", report.into_bytes())?;
    b.add_file("request.txt", "text/plain", request_txt.into_bytes())?;
    if opts.include_raw_request {
        b.add_file(
            "request.bin",
            "application/octet-stream",
            input.request.clone(),
        )?;
    }
    b.add_file(
        "details.json",
        "application/json",
        serde_json::to_vec_pretty(&details).unwrap_or_default(),
    )?;
    b.custody(
        now,
        actor,
        "disclosure-package-built",
        "decoy details scrubbed",
    );
    if let Some(s) = signer {
        b.sign_with(s.clone());
    }
    b.write_to(w)
}
