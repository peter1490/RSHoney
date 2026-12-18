//! Evidence verification: re-hash every artifact a manifest lists.

use serde::{Deserialize, Serialize};

use crate::manifest::SessionManifest;
use crate::sink::{ObjectSource, Sha256Digest, StorageError, rehash};

/// Outcome for one artifact.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum ArtifactStatus {
    /// Present, same digest and size.
    Intact,
    /// Not found in the store.
    Missing,
    /// Found, but its content no longer matches.
    Altered { sha256: Sha256Digest, size: u64 },
}

/// Result of checking one artifact.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArtifactCheck {
    pub name: String,
    pub sha256: Sha256Digest,
    pub status: ArtifactStatus,
}

/// Re-hashes every artifact of `manifest` from `source`. Check the manifest's seal first
/// ([`crate::verify_manifest_json`]); this checks that the objects it vouches for are intact.
pub async fn verify_artifacts(
    manifest: &SessionManifest,
    source: &dyn ObjectSource,
) -> Result<Vec<ArtifactCheck>, StorageError> {
    let mut out = Vec::with_capacity(manifest.artifacts.len());
    for a in &manifest.artifacts {
        let status = match rehash(source, &a.sha256).await? {
            None => ArtifactStatus::Missing,
            Some((d, size)) if d == a.sha256 && size == a.size => ArtifactStatus::Intact,
            Some((d, size)) => ArtifactStatus::Altered { sha256: d, size },
        };
        out.push(ArtifactCheck {
            name: a.name.clone(),
            sha256: a.sha256,
            status,
        });
    }
    Ok(out)
}
