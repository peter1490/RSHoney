//! Objects on `rsh-store`: one content-addressed store per bucket kind (S3, or the in-memory
//! double) behind the API's single [`ObjectStore`] port, and the [`ObjectCatalog`] that keeps
//! the sessions module's download rule on them.
//!
//! * [`BucketObjects`] writes what the API builds (encrypted archives, reports) to the
//!   **captures** bucket without the expiry tag, and reads from every bucket (captures,
//!   profiles, artifacts, samples — in that order) so a replay can show a body as data.
//! * [`StoreObjectCatalog`] says what an object is, conservatively: an `objects` row or a copy
//!   in the **artifacts** or **samples** bucket makes it captured content (never served raw),
//!   whatever else is known about the same bytes; a copy in the captures bucket a recording; a
//!   profile bundle a package. Unknown objects fall back to the session catalogue, then to the
//!   download handler's own content sniffing.

use std::sync::Arc;

use bytes::Bytes;
use rsh_base::BoxFuture;
use rsh_core::ports::{ObjectStore, PortError, StoredObject};
use rsh_core::{Sha256Digest, Timestamp};
use rsh_store::objects::{ObjectKind as BucketKind, ObjectStoreExt};
use rsh_store::state::model::ObjectRecord;
use rsh_store::state::value::SqlValue;
use rsh_store::state::{Cond, Entity, ListQuery as StateQuery, StateStore};
use serde::{Deserialize, Serialize};

use crate::modules::sessions::objects::{ObjectCatalog, ObjectKind};
use crate::store::Repository;

/// A bucket store usable both through the core port and the extension.
pub trait Bucket: ObjectStore + ObjectStoreExt {}
impl<T: ObjectStore + ObjectStoreExt> Bucket for T {}

/// The four buckets.
#[derive(Clone)]
pub struct Buckets {
    /// Packet captures, raw streams, and the packages the API builds.
    pub captures: Arc<dyn Bucket>,
    /// Request and response bodies, fetched artifacts.
    pub artifacts: Arc<dyn Bucket>,
    /// Malware samples.
    pub samples: Arc<dyn Bucket>,
    /// Profile bundles.
    pub profiles: Arc<dyn Bucket>,
}

impl Buckets {
    fn read_order(&self) -> [&Arc<dyn Bucket>; 4] {
        [
            &self.captures,
            &self.profiles,
            &self.artifacts,
            &self.samples,
        ]
    }
}

/// The API's object port over the buckets.
pub struct BucketObjects {
    buckets: Buckets,
}

impl BucketObjects {
    /// The port over `buckets`.
    pub fn new(buckets: Buckets) -> Self {
        Self { buckets }
    }
}

impl ObjectStore for BucketObjects {
    fn put<'a>(&'a self, data: Bytes) -> BoxFuture<'a, Result<StoredObject, PortError>> {
        // Packages the API builds are kept like recordings, never tagged for expiry.
        self.buckets.captures.put(data)
    }

    fn get<'a>(
        &'a self,
        sha256: &'a Sha256Digest,
    ) -> BoxFuture<'a, Result<Option<Bytes>, PortError>> {
        Box::pin(async move {
            for b in self.buckets.read_order() {
                if let Some(bytes) = b.get(sha256).await? {
                    return Ok(Some(bytes));
                }
            }
            Ok(None)
        })
    }

    fn exists<'a>(&'a self, sha256: &'a Sha256Digest) -> BoxFuture<'a, Result<bool, PortError>> {
        Box::pin(async move {
            for b in self.buckets.read_order() {
                if b.exists(sha256).await? {
                    return Ok(true);
                }
            }
            Ok(false)
        })
    }
}

/// An object the platform built and stored (an evidence package, a report, an archive),
/// registered under its SHA-256 so that the catalogue names it a package.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BuiltObject {
    /// What built it (`evidence_export`, `sample_archive`, `package`).
    pub what: String,
    /// The reference of the thing it was built for.
    pub reference: String,
    /// Size, bytes.
    pub size: u64,
    /// When it was built.
    pub built_at: Timestamp,
    /// Built from something marked (an archive of a marked sample): downloading it takes the
    /// right to read clear passwords.
    #[serde(default)]
    pub marked: bool,
}

/// The collection of [`BuiltObject`]s, keyed by the hexadecimal SHA-256.
pub const BUILT_OBJECTS: &str = "built_object";

/// Most registrations of [`BUILT_OBJECTS`]. Only what the platform builds is registered.
pub const MAX_BUILT_OBJECTS: usize = 1_000_000;

/// What the `objects` table and the buckets say an object is.
pub struct ObjectIndex {
    state: Arc<dyn StateStore>,
    buckets: Buckets,
    built: Option<Arc<dyn Repository<BuiltObject>>>,
}

impl ObjectIndex {
    /// The index over the `objects` table of `state` and `buckets`.
    pub fn new(state: Arc<dyn StateStore>, buckets: Buckets) -> Self {
        Self {
            state,
            buckets,
            built: None,
        }
    }

    /// Also consults `built`: an object registered there is a package, unless it is captured
    /// content.
    pub fn with_built(mut self, built: Arc<dyn Repository<BuiltObject>>) -> Self {
        self.built = Some(built);
        self
    }

    async fn table_kind(&self, sha256: &Sha256Digest) -> Result<Option<ObjectKind>, String> {
        let q = StateQuery::new(8).when(Cond::Eq("sha256".into(), SqlValue::Text(sha256.to_hex())));
        let page = self
            .state
            .list_rows(ObjectRecord::TABLE, &q)
            .await
            .map_err(|e| e.to_string())?;
        let mut kinds = Vec::new();
        for row in page.rows {
            let id = rsh_core::ids::Id::from_uuid(row.id).map_err(|e| e.to_string())?;
            let rec = ObjectRecord::from_row(id, row.values)?;
            kinds.push(rec.kind);
        }
        Ok(classify(&kinds))
    }

    /// The kind, when the table or a bucket knows the object.
    pub async fn kind(&self, sha256: &Sha256Digest) -> Result<Option<ObjectKind>, String> {
        let table = self.table_kind(sha256).await?;
        if table == Some(ObjectKind::CapturedContent) {
            return Ok(table);
        }
        let mut kinds = Vec::new();
        for (kind, b) in [
            (BucketKind::Artifact, &self.buckets.artifacts),
            (BucketKind::Sample, &self.buckets.samples),
            (BucketKind::Capture, &self.buckets.captures),
            (BucketKind::Profile, &self.buckets.profiles),
        ] {
            if b.exists(sha256).await.map_err(|e| e.to_string())? {
                kinds.push(kind);
            }
        }
        let known = match classify(&kinds) {
            // A bucket copy of captured content wins over the table's other kinds.
            Some(ObjectKind::CapturedContent) => Some(ObjectKind::CapturedContent),
            Some(k) => Some(table.unwrap_or(k)),
            None => table,
        };
        // Captured content wins over a registration too: it is never served raw.
        if known != Some(ObjectKind::CapturedContent)
            && let Some(built) = &self.built
            && built
                .get(&sha256.to_hex())
                .await
                .map_err(|e| e.to_string())?
                .is_some()
        {
            return Ok(Some(ObjectKind::Package));
        }
        Ok(known)
    }
}

/// [`ObjectCatalog`]: the [`ObjectIndex`] first, then `fallback` (the session catalogue).
pub struct StoreObjectCatalog {
    index: Arc<ObjectIndex>,
    fallback: Arc<dyn ObjectCatalog>,
}

impl StoreObjectCatalog {
    /// The catalogue; `fallback` answers for objects the index does not know.
    pub fn new(index: Arc<ObjectIndex>, fallback: Arc<dyn ObjectCatalog>) -> Self {
        Self { index, fallback }
    }
}

/// The API kind of an object stored under `kinds` (captured content wins).
fn classify(kinds: &[BucketKind]) -> Option<ObjectKind> {
    if kinds
        .iter()
        .any(|k| matches!(k, BucketKind::Artifact | BucketKind::Sample))
    {
        return Some(ObjectKind::CapturedContent);
    }
    if kinds.contains(&BucketKind::Capture) {
        return Some(ObjectKind::Recording);
    }
    if kinds.contains(&BucketKind::Profile) {
        return Some(ObjectKind::Package);
    }
    None
}

impl ObjectCatalog for StoreObjectCatalog {
    fn kind<'a>(
        &'a self,
        sha256: &'a Sha256Digest,
    ) -> BoxFuture<'a, Result<Option<ObjectKind>, String>> {
        Box::pin(async move {
            match self.index.kind(sha256).await? {
                Some(k) => Ok(Some(k)),
                None => self.fallback.kind(sha256).await,
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn captured_content_wins() {
        assert_eq!(
            classify(&[BucketKind::Capture, BucketKind::Artifact]),
            Some(ObjectKind::CapturedContent)
        );
        assert_eq!(
            classify(&[BucketKind::Profile, BucketKind::Sample]),
            Some(ObjectKind::CapturedContent)
        );
        assert_eq!(
            classify(&[BucketKind::Capture]),
            Some(ObjectKind::Recording)
        );
        assert_eq!(classify(&[BucketKind::Profile]), Some(ObjectKind::Package));
        assert_eq!(classify(&[]), None);
    }
}
