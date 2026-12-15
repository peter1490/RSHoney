//! Where the credentials stage gets its keys, directory snapshot, honey credentials and
//! default-credential list: traits, with configuration-file and in-memory sources.
//!
//! Keys use rsh-credintel's own [`KeyProvider`] trait (a KMS adapter implements it); this
//! module adds a key file loader for development and small deployments.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use parking_lot::Mutex;
use rsh_credintel::{
    DefaultCredentialList, DirectorySnapshot, HoneyCredentialSpec, InMemoryKeyProvider, KeyId,
    KeyProvider, SecretBytes,
};
use serde::Deserialize;

/// Supplies directory snapshots (names only). Polled; a snapshot is installed when its version
/// is newer than the installed one.
pub trait DirectorySource: Send + Sync {
    /// Short description for logs.
    fn describe(&self) -> String;
    /// The current snapshot, if any.
    fn snapshot(&self) -> Result<Option<DirectorySnapshot>, String>;
}

/// Supplies the honey credentials to register (clear secrets: hashed, then dropped).
pub trait HoneySource: Send + Sync {
    /// Short description for logs.
    fn describe(&self) -> String;
    /// The credentials.
    fn credentials(&self) -> Result<Vec<HoneyCredentialSpec>, String>;
}

/// Supplies the default-credential descriptor list.
pub trait DefaultsSource: Send + Sync {
    /// Short description for logs.
    fn describe(&self) -> String;
    /// The list.
    fn list(&self) -> Result<DefaultCredentialList, String>;
}

/// Everything the credentials stage can be given through [`crate::stage::Services`]. Any part
/// left `None` falls back to the stage configuration's files.
#[derive(Clone, Default)]
pub struct CredentialSources {
    /// Encryption keys and peppers.
    pub keys: Option<Arc<dyn KeyProvider>>,
    /// Directory snapshots.
    pub directory: Option<Arc<dyn DirectorySource>>,
    /// Honey credentials.
    pub honey: Option<Arc<dyn HoneySource>>,
    /// Default credentials.
    pub defaults: Option<Arc<dyn DefaultsSource>>,
}

impl std::fmt::Debug for CredentialSources {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CredentialSources")
            .field("keys", &self.keys.is_some())
            .field("directory", &self.directory.as_ref().map(|d| d.describe()))
            .field("honey", &self.honey.as_ref().map(|d| d.describe()))
            .field("defaults", &self.defaults.as_ref().map(|d| d.describe()))
            .finish()
    }
}

fn read(path: &Path) -> Result<String, String> {
    std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))
}

// ------------------------------------------------------------------------------------------
// Keys
// ------------------------------------------------------------------------------------------

/// One key in a key file.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct KeyLine {
    id: String,
    /// 32 bytes, hexadecimal.
    key_hex: String,
    #[serde(default)]
    current: bool,
}

/// A key file: encryption keys and peppers.
///
/// ```yaml
/// encryption:
///   - { id: enc-2026-12, key_hex: "<64 hex digits>", current: true }
/// peppers:
///   - { id: pep-2026-12, key_hex: "<64 hex digits>", current: true }
/// ```
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct KeyFileDoc {
    #[serde(default)]
    encryption: Vec<KeyLine>,
    #[serde(default)]
    peppers: Vec<KeyLine>,
}

fn parse_key(line: &KeyLine) -> Result<[u8; 32], String> {
    let bytes = hex::decode(line.key_hex.trim()).map_err(|_| format!("key `{}`: not hexadecimal", line.id))?;
    <[u8; 32]>::try_from(bytes.as_slice()).map_err(|_| format!("key `{}`: must be 32 bytes", line.id))
}

/// Loads a key file into an [`InMemoryKeyProvider`]. Error messages never contain key
/// material.
pub fn load_key_file(path: &Path) -> Result<InMemoryKeyProvider, String> {
    let text = read(path)?;
    let doc: KeyFileDoc = serde_yaml_ng::from_str(&text)
        .map_err(|e| format!("{}: {}", path.display(), strip_values(&e.to_string())))?;
    if doc.encryption.is_empty() || doc.peppers.is_empty() {
        return Err(format!(
            "{}: needs at least one encryption key and one pepper",
            path.display()
        ));
    }
    let keys = InMemoryKeyProvider::new();
    let pick_current = |lines: &[KeyLine]| -> usize {
        lines
            .iter()
            .rposition(|l| l.current)
            .unwrap_or(lines.len().saturating_sub(1))
    };
    let ec = pick_current(&doc.encryption);
    for (i, l) in doc.encryption.iter().enumerate() {
        keys.add_encryption_key(KeyId::new(l.id.clone()), parse_key(l)?, i == ec);
    }
    let pc = pick_current(&doc.peppers);
    for (i, l) in doc.peppers.iter().enumerate() {
        keys.add_pepper(KeyId::new(l.id.clone()), parse_key(l)?, i == pc);
    }
    Ok(keys)
}

/// YAML errors may quote the offending text; keep only the location.
fn strip_values(msg: &str) -> String {
    match msg.find(" at line ") {
        Some(i) => format!("invalid key file{}", msg.get(i..).unwrap_or("")),
        None => "invalid key file".to_owned(),
    }
}

// ------------------------------------------------------------------------------------------
// Directory
// ------------------------------------------------------------------------------------------

/// A directory snapshot read from a YAML or JSON file at every poll.
#[derive(Debug, Clone)]
pub struct FileDirectorySource {
    path: PathBuf,
}

impl FileDirectorySource {
    /// Reads `path` (YAML, which includes JSON).
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }
}

impl DirectorySource for FileDirectorySource {
    fn describe(&self) -> String {
        format!("file {}", self.path.display())
    }

    fn snapshot(&self) -> Result<Option<DirectorySnapshot>, String> {
        let text = read(&self.path)?;
        serde_yaml_ng::from_str(&text)
            .map(Some)
            .map_err(|e| format!("{}: {e}", self.path.display()))
    }
}

/// A directory snapshot held in memory and replaced by [`MemoryDirectorySource::set`].
#[derive(Debug, Default)]
pub struct MemoryDirectorySource {
    current: Mutex<Option<DirectorySnapshot>>,
}

impl MemoryDirectorySource {
    /// Starts with `snapshot`.
    pub fn new(snapshot: Option<DirectorySnapshot>) -> Self {
        Self {
            current: Mutex::new(snapshot),
        }
    }

    /// Replaces the snapshot (picked up at the next poll).
    pub fn set(&self, snapshot: DirectorySnapshot) {
        *self.current.lock() = Some(snapshot);
    }
}

impl DirectorySource for MemoryDirectorySource {
    fn describe(&self) -> String {
        "memory".to_owned()
    }

    fn snapshot(&self) -> Result<Option<DirectorySnapshot>, String> {
        Ok(self.current.lock().clone())
    }
}

// ------------------------------------------------------------------------------------------
// Honey credentials
// ------------------------------------------------------------------------------------------

/// One honey credential, as written in a file or held in memory.
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HoneyEntry {
    /// Identifier.
    pub id: String,
    /// User name.
    pub username: String,
    /// Domain.
    #[serde(default)]
    pub domain: Option<String>,
    /// The planted secret.
    pub secret: String,
    /// Where it was planted.
    pub planted_at: String,
    /// When (RFC 3339).
    pub planted_on: String,
    /// Campaign.
    #[serde(default)]
    pub campaign: Option<String>,
}

impl std::fmt::Debug for HoneyEntry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HoneyEntry")
            .field("id", &self.id)
            .field("username", &self.username)
            .field("secret", &"<redacted>")
            .finish_non_exhaustive()
    }
}

impl HoneyEntry {
    fn spec(&self) -> Result<HoneyCredentialSpec, String> {
        let planted_on = rsh_credintel::Timestamp::parse_rfc3339(&self.planted_on)
            .ok_or_else(|| format!("honey credential `{}`: bad planted_on", self.id))?;
        Ok(HoneyCredentialSpec {
            id: self.id.clone(),
            username: self.username.clone(),
            domain: self.domain.clone(),
            secret: SecretBytes::copy_from(self.secret.as_bytes()),
            planted_at: self.planted_at.clone(),
            planted_on,
            campaign: self.campaign.clone(),
        })
    }
}

/// Honey credentials from a YAML file (a list of [`HoneyEntry`]).
#[derive(Debug, Clone)]
pub struct FileHoneySource {
    path: PathBuf,
}

impl FileHoneySource {
    /// Reads `path`.
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }
}

impl HoneySource for FileHoneySource {
    fn describe(&self) -> String {
        format!("file {}", self.path.display())
    }

    fn credentials(&self) -> Result<Vec<HoneyCredentialSpec>, String> {
        let text = read(&self.path)?;
        let entries: Vec<HoneyEntry> = serde_yaml_ng::from_str(&text)
            .map_err(|_| format!("{}: invalid honey credential list", self.path.display()))?;
        entries.iter().map(HoneyEntry::spec).collect()
    }
}

/// Honey credentials held in memory.
#[derive(Debug, Clone, Default)]
pub struct MemoryHoneySource {
    entries: Vec<HoneyEntry>,
}

impl MemoryHoneySource {
    /// From entries.
    pub fn new(entries: Vec<HoneyEntry>) -> Self {
        Self { entries }
    }
}

impl HoneySource for MemoryHoneySource {
    fn describe(&self) -> String {
        format!("memory ({} entries)", self.entries.len())
    }

    fn credentials(&self) -> Result<Vec<HoneyCredentialSpec>, String> {
        self.entries.iter().map(HoneyEntry::spec).collect()
    }
}

// ------------------------------------------------------------------------------------------
// Default credentials
// ------------------------------------------------------------------------------------------

/// A default-credential list from a YAML file (rsh-credintel's descriptor format).
#[derive(Debug, Clone)]
pub struct FileDefaultsSource {
    path: PathBuf,
}

impl FileDefaultsSource {
    /// Reads `path`.
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }
}

impl DefaultsSource for FileDefaultsSource {
    fn describe(&self) -> String {
        format!("file {}", self.path.display())
    }

    fn list(&self) -> Result<DefaultCredentialList, String> {
        let text = read(&self.path)?;
        serde_yaml_ng::from_str(&text)
            .map_err(|_| format!("{}: invalid default-credential list", self.path.display()))
    }
}

/// A default-credential list held in memory as its YAML text.
#[derive(Clone, Default)]
pub struct MemoryDefaultsSource {
    yaml: String,
}

impl std::fmt::Debug for MemoryDefaultsSource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MemoryDefaultsSource").finish_non_exhaustive()
    }
}

impl MemoryDefaultsSource {
    /// From the YAML text of a descriptor list.
    pub fn new(yaml: impl Into<String>) -> Self {
        Self { yaml: yaml.into() }
    }
}

impl DefaultsSource for MemoryDefaultsSource {
    fn describe(&self) -> String {
        "memory".to_owned()
    }

    fn list(&self) -> Result<DefaultCredentialList, String> {
        serde_yaml_ng::from_str(&self.yaml).map_err(|_| "invalid default-credential list".to_owned())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn key_file_errors_do_not_echo_material() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("keys.yaml");
        std::fs::write(
            &p,
            "encryption:\n  - { id: e1, key_hex: \"zzsecretzz\", current: true }\npeppers:\n  - { id: p1, key_hex: \"00\" }\n",
        )
        .unwrap();
        let e = load_key_file(&p).err().unwrap();
        assert!(!e.contains("zzsecretzz"), "{e}");
        let good = "00".repeat(32);
        std::fs::write(
            &p,
            format!(
                "encryption:\n  - {{ id: e1, key_hex: \"{good}\", current: true }}\npeppers:\n  - {{ id: p1, key_hex: \"{good}\" }}\n"
            ),
        )
        .unwrap();
        let k = load_key_file(&p).unwrap();
        assert_eq!(k.current_encryption_key_id().unwrap().as_str(), "e1");
    }
}
