//! Which stored objects a session manifest names, read for retention.
//!
//! The manifest is written by the farm from what an attacker sent, so it is read as untrusted
//! input: a bounded size, the exact format and schema (an unknown field or format is refused,
//! since a newer one might name objects this reader would not see), and nothing taken from it
//! but the digests of [`SessionManifest::artifacts`] and the session it belongs to. Labels,
//! names and notes are never read as digests.

use serde::Deserialize;
use serde::de::IgnoredAny;

use crate::manifest::{ArtifactKind, MANIFEST_FORMAT};
use crate::sink::Sha256Digest;

/// Largest manifest read.
pub const MAX_MANIFEST_BYTES: usize = 16 * 1024 * 1024;
/// Most artifacts one manifest may name.
pub const MAX_MANIFEST_ARTIFACTS: usize = 10_000;

/// Why a manifest was not read.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum RefsError {
    /// Larger than [`MAX_MANIFEST_BYTES`].
    #[error("manifest of {0} bytes")]
    TooLarge(usize),
    /// Not a manifest of the format this build reads.
    #[error("not a session manifest: {0}")]
    NotAManifest(String),
    /// More than [`MAX_MANIFEST_ARTIFACTS`].
    #[error("manifest of {0} artifacts")]
    TooManyArtifacts(usize),
}

/// What a manifest names.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ManifestRefs {
    /// The session it says it records.
    pub session_id: String,
    /// The objects it names, each once, the manifest itself not included.
    pub objects: Vec<Sha256Digest>,
}

/// The fields of [`crate::manifest::SessionManifest`], as far as this reader needs them: the
/// same names and no others, and no timestamp is parsed (`time` panics on some of them in a
/// debug build).
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
#[allow(dead_code)]
struct Named {
    format: String,
    session_id: String,
    artifacts: Vec<Artifact>,
    software: IgnoredAny,
    decoy_id: IgnoredAny,
    chain: IgnoredAny,
    connection: IgnoredAny,
    started_at: IgnoredAny,
    finished_at: IgnoredAny,
    end_reason: IgnoredAny,
    streams: IgnoredAny,
    datagram_flows: IgnoredAny,
    raw_interfaces: IgnoredAny,
    limits: IgnoredAny,
    storage_failures: IgnoredAny,
    key_log_lines_rejected: IgnoredAny,
    #[serde(default)]
    bodies_in_progress: IgnoredAny,
    #[serde(default)]
    inflated: IgnoredAny,
    seal: IgnoredAny,
}

/// The fields of [`crate::manifest::ArtifactEntry`].
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
#[allow(dead_code)]
struct Artifact {
    name: IgnoredAny,
    kind: ArtifactKind,
    media_type: IgnoredAny,
    sha256: Sha256Digest,
    size: IgnoredAny,
    first_at: IgnoredAny,
    last_at: IgnoredAny,
    truncated: IgnoredAny,
}

/// The session and the objects of the stored manifest `json`.
pub fn manifest_refs(json: &[u8]) -> Result<ManifestRefs, RefsError> {
    if json.len() > MAX_MANIFEST_BYTES {
        return Err(RefsError::TooLarge(json.len()));
    }
    // The error's text may quote what an attacker sent: only its place is kept.
    let manifest: Named = serde_json::from_slice(json).map_err(|e| {
        RefsError::NotAManifest(format!(
            "does not match the format (line {}, column {})",
            e.line(),
            e.column()
        ))
    })?;
    if manifest.format != MANIFEST_FORMAT {
        return Err(RefsError::NotAManifest("unknown format".to_owned()));
    }
    if manifest.artifacts.len() > MAX_MANIFEST_ARTIFACTS {
        return Err(RefsError::TooManyArtifacts(manifest.artifacts.len()));
    }
    let mut objects: Vec<Sha256Digest> = manifest.artifacts.iter().map(|a| a.sha256).collect();
    objects.sort_unstable();
    objects.dedup();
    Ok(ManifestRefs {
        session_id: manifest.session_id,
        objects,
    })
}
