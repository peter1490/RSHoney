//! Object store: content-addressed blobs (captures, bodies, samples, profile bundles).
//!
//! Every object lives under the key `<key_prefix>sha256/<first two hex digits>/<64 hex digits>`
//! of the bucket of its [`ObjectKind`]. The digest is computed on write (and compared with the
//! caller's expectation, if any) and recomputed on every read: a mismatch is a
//! [`StoreError::Integrity`], never silently returned bytes.
//!
//! - [`S3ObjectStore`]: any S3-compatible service (RustFS in development), through presigned
//!   SigV4 requests built by `rusty-s3` and sent with the crate's rustls HTTP client.
//! - [`MemoryObjects`]: the in-memory double, with the same semantics.
//!
//! Both implement rsh-core's [`ObjectStore`] port and the richer [`ObjectStoreExt`].

use std::pin::Pin;
use std::task::{Context, Poll};

use bytes::Bytes;
use futures::Stream;
use futures::stream::BoxStream;
use rsh_base::BoxFuture;
use rsh_core::Timestamp;
use rsh_core::digest::Sha256Digest;
use rsh_core::ports::{ObjectStore, StoredObject};
use serde::Serialize;
use sha2::{Digest, Sha256};

use crate::error::{StoreError, StoreResult};
use crate::health::HealthReport;
use crate::retention::RetentionPolicy;

pub mod lifecycle;
mod memory;
mod s3;

pub use crate::state::model::ObjectKind;
pub use lifecycle::{
    CAPTURES_EXPIRY_RULE, LifecycleRule, RuleAction, lifecycle_rules, parse_lifecycle_xml,
    render_lifecycle_xml,
};
pub use memory::MemoryObjects;
pub use s3::S3ObjectStore;

/// Directory of content-addressed objects under the key prefix.
pub const OBJECTS_DIR: &str = "sha256/";
/// Directory of in-flight uploads whose digest is not known yet.
pub const STAGING_DIR: &str = "staging/";
/// Suffix, on the key of an object, of the mark that it was offered again while it was already
/// stored ([`ObjectStoreExt::seen_again`]); captures bucket only. The mark is next to its
/// object so that whoever may write the object may write it; [`digest_from_key`] reads no
/// digest from such a key, so no listing takes it for an object.
pub const SEEN_SUFFIX: &str = ".seen";

/// A stream of object bytes. Streams returned by [`ObjectStoreExt::get_stream`] verify the
/// digest: the last item is an `Err(StoreError::Integrity)` when the bytes do not match, so a
/// consumer must treat what it received as unverified until the stream ends without error.
pub type ByteStream = BoxStream<'static, StoreResult<Bytes>>;

/// The key of the object with digest `sha256` under `key_prefix`.
pub fn object_key(key_prefix: &str, sha256: &Sha256Digest) -> String {
    let hex = sha256.to_hex();
    let fan = hex.get(..2).unwrap_or_default();
    format!("{key_prefix}{OBJECTS_DIR}{fan}/{hex}")
}

/// The digest named by an object key, if `key` is one.
pub fn digest_from_key(key_prefix: &str, key: &str) -> Option<Sha256Digest> {
    let rest = key.strip_prefix(key_prefix)?.strip_prefix(OBJECTS_DIR)?;
    let (fan, hex) = rest.split_once('/')?;
    let d = Sha256Digest::parse(hex).ok()?;
    (hex.get(..2) == Some(fan)).then_some(d)
}

/// Metadata of a stored object.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub struct ObjectInfo {
    /// Digest (and address).
    pub sha256: Sha256Digest,
    /// Size, bytes.
    pub size: u64,
    /// When the backend last wrote it, when known.
    pub last_modified: Option<Timestamp>,
}

/// One stored version of an object (S3 versioning), or a delete marker.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ObjectVersion {
    /// Backend version identifier (`None` when the backend keeps no versions; S3 reports
    /// `"null"` for objects written before versioning was enabled).
    pub version_id: Option<String>,
    /// Size, bytes (0 for a delete marker).
    pub size: u64,
    /// When the backend wrote it, when known.
    pub last_modified: Option<Timestamp>,
    /// The current version.
    pub is_latest: bool,
    /// A delete marker rather than data.
    pub delete_marker: bool,
}

/// Options of a write.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PutOptions {
    /// Digest the caller expects: the write fails with [`StoreError::Integrity`] (and stores
    /// nothing) when the bytes differ.
    pub expected: Option<Sha256Digest>,
    /// Ignored: no rule of a bucket expires objects any more (the retention pass deletes
    /// them). Kept until the writers that set it are gone.
    pub expirable: bool,
}

/// Object store operations beyond the rsh-core port. Every method is idempotent.
pub trait ObjectStoreExt: ObjectStore {
    /// Stores `data` with options; returns its address. An existing object is not rewritten.
    fn put_with<'a>(
        &'a self,
        data: Bytes,
        opts: PutOptions,
    ) -> BoxFuture<'a, StoreResult<StoredObject>>;

    /// Stores a stream of unknown length with bounded memory (large bodies go up in parts).
    fn put_stream<'a>(
        &'a self,
        body: ByteStream,
        opts: PutOptions,
    ) -> BoxFuture<'a, StoreResult<StoredObject>>;

    /// The object as a verifying stream (see [`ByteStream`]), or `None` when absent.
    fn get_stream<'a>(
        &'a self,
        sha256: &'a Sha256Digest,
    ) -> BoxFuture<'a, StoreResult<Option<ByteStream>>>;

    /// Metadata, or `None` when absent.
    fn head<'a>(
        &'a self,
        sha256: &'a Sha256Digest,
    ) -> BoxFuture<'a, StoreResult<Option<ObjectInfo>>>;

    /// Deletes an object; returns whether it existed. Fails with [`StoreError::Forbidden`]
    /// while a legal hold is set.
    fn delete<'a>(&'a self, sha256: &'a Sha256Digest) -> BoxFuture<'a, StoreResult<bool>>;

    /// Objects in ascending digest order, strictly after `after`, at most `limit` (keyset
    /// pagination: pass the last digest of a page to get the next one).
    fn list<'a>(
        &'a self,
        after: Option<Sha256Digest>,
        limit: usize,
    ) -> BoxFuture<'a, StoreResult<Vec<ObjectInfo>>>;

    /// When an upload last found this object already stored and did not rewrite it (content
    /// addressed objects are written once). Retention keeps an object that was offered lately:
    /// the session that offered it may not be known yet. `None` when never, or when the store
    /// does not record it.
    fn seen_again<'a>(
        &'a self,
        _sha256: &'a Sha256Digest,
    ) -> BoxFuture<'a, StoreResult<Option<Timestamp>>> {
        Box::pin(async { Ok(None) })
    }

    /// Sets or clears a legal hold (S3 object lock; the bucket must have it enabled).
    fn set_legal_hold<'a>(
        &'a self,
        sha256: &'a Sha256Digest,
        on: bool,
    ) -> BoxFuture<'a, StoreResult<()>>;

    /// Whether a legal hold is set. [`StoreError::NotFound`] when the object is absent.
    fn legal_hold<'a>(&'a self, sha256: &'a Sha256Digest) -> BoxFuture<'a, StoreResult<bool>>;

    /// Reachability of the backend and existence of the bucket.
    fn health(&self) -> BoxFuture<'_, HealthReport>;

    /// Puts the retention periods of `policy` on the bucket as its lifecycle rules. A store
    /// with no lifecycle of its own refuses.
    fn apply_retention<'a>(
        &'a self,
        _policy: &'a RetentionPolicy,
    ) -> BoxFuture<'a, StoreResult<()>> {
        Box::pin(async {
            Err(StoreError::invalid(
                "this object store applies no retention",
            ))
        })
    }

    /// Reads the lifecycle rules back and says how they differ from those of `policy`; empty
    /// when the bucket holds exactly them.
    fn retention_drift<'a>(
        &'a self,
        _policy: &'a RetentionPolicy,
    ) -> BoxFuture<'a, StoreResult<Vec<String>>> {
        Box::pin(async {
            Err(StoreError::invalid(
                "this object store applies no retention",
            ))
        })
    }

    /// Takes the rule an older version set, which expires tagged captures, out of the bucket's
    /// lifecycle and leaves the others (unfinished uploads, staging, old versions, storage
    /// classes) as `policy` sets them. Nothing to do when the bucket holds no such rule. A
    /// store with no lifecycle of its own refuses.
    fn remove_delete_rules<'a>(
        &'a self,
        _policy: &'a RetentionPolicy,
    ) -> BoxFuture<'a, StoreResult<()>> {
        Box::pin(async {
            Err(StoreError::invalid(
                "this object store applies no retention",
            ))
        })
    }

    /// Every stored version of an object, newest first, delete markers included (at most
    /// [`MAX_VERSIONS`]). A backend without versioning reports the current object as its only
    /// version.
    fn versions<'a>(
        &'a self,
        sha256: &'a Sha256Digest,
    ) -> BoxFuture<'a, StoreResult<Vec<ObjectVersion>>> {
        Box::pin(async move {
            Ok(self
                .head(sha256)
                .await?
                .map(|i| {
                    vec![ObjectVersion {
                        version_id: None,
                        size: i.size,
                        last_modified: i.last_modified,
                        is_latest: true,
                        delete_marker: false,
                    }]
                })
                .unwrap_or_default())
        })
    }

    /// Removes an object for good: every stored version and delete marker (a plain delete in
    /// a versioned bucket only adds a delete marker). Returns how many versions were removed.
    /// Fails with [`StoreError::Forbidden`] while a legal hold is set, and when an object-lock
    /// retention protects a version (never bypassed); versions removed before that stay
    /// removed.
    fn purge_versions<'a>(&'a self, sha256: &'a Sha256Digest) -> BoxFuture<'a, StoreResult<u64>> {
        Box::pin(async move { Ok(u64::from(self.delete(sha256).await?)) })
    }
}

/// Most versions of one object listed in one call (a purge goes on until none is left).
pub const MAX_VERSIONS: usize = 10_000;

/// Wraps `inner` so that it fails with [`StoreError::Integrity`] at the end when the bytes do
/// not hash to `expected` (or their count differs from `expected_len`), and with
/// [`StoreError::LimitExceeded`] as soon as more than `max` bytes arrive.
pub(crate) fn verifying(
    inner: ByteStream,
    expected: Sha256Digest,
    expected_len: Option<u64>,
    max: u64,
) -> ByteStream {
    Box::pin(Verifying {
        inner,
        expected,
        expected_len,
        max,
        seen: 0,
        hasher: Sha256::new(),
        done: false,
    })
}

struct Verifying {
    inner: ByteStream,
    expected: Sha256Digest,
    expected_len: Option<u64>,
    max: u64,
    seen: u64,
    hasher: Sha256,
    done: bool,
}

impl Stream for Verifying {
    type Item = StoreResult<Bytes>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let this = &mut *self;
        if this.done {
            return Poll::Ready(None);
        }
        match this.inner.as_mut().poll_next(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Some(Ok(chunk))) => {
                this.seen = this.seen.saturating_add(len_u64(&chunk));
                if this.seen > this.max {
                    this.done = true;
                    return Poll::Ready(Some(Err(StoreError::LimitExceeded {
                        what: "object size",
                        limit: this.max,
                    })));
                }
                this.hasher.update(&chunk);
                Poll::Ready(Some(Ok(chunk)))
            }
            Poll::Ready(Some(Err(e))) => {
                this.done = true;
                Poll::Ready(Some(Err(e)))
            }
            Poll::Ready(None) => {
                this.done = true;
                let got = Sha256Digest(std::mem::take(&mut this.hasher).finalize().into());
                if got != this.expected {
                    return Poll::Ready(Some(Err(StoreError::Integrity(format!(
                        "object {} read back with digest {got}",
                        this.expected
                    )))));
                }
                if let Some(len) = this.expected_len
                    && len != this.seen
                {
                    return Poll::Ready(Some(Err(StoreError::Integrity(format!(
                        "object {}: {} bytes announced, {} received",
                        this.expected, len, this.seen
                    )))));
                }
                Poll::Ready(None)
            }
        }
    }
}

/// Collects a stream into memory, failing above `max` bytes.
pub(crate) async fn collect_bounded(mut s: ByteStream, max: u64) -> StoreResult<Bytes> {
    use futures::StreamExt;
    let mut buf = bytes::BytesMut::new();
    while let Some(chunk) = s.next().await {
        let chunk = chunk?;
        if len_u64(&buf).saturating_add(len_u64(&chunk)) > max {
            return Err(StoreError::LimitExceeded {
                what: "object size",
                limit: max,
            });
        }
        buf.extend_from_slice(&chunk);
    }
    Ok(buf.freeze())
}

/// Length as `u64`.
pub(crate) fn len_u64(b: &[u8]) -> u64 {
    u64::try_from(b.len()).unwrap_or(u64::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures::StreamExt;

    #[test]
    fn keys_round_trip() {
        let d = Sha256Digest::of(b"x");
        let k = object_key("p/", &d);
        assert!(k.starts_with("p/sha256/"));
        assert_eq!(digest_from_key("p/", &k), Some(d));
        assert_eq!(digest_from_key("q/", &k), None);
        let hex = d.to_hex();
        assert_eq!(digest_from_key("", &format!("sha256/zz/{hex}")), None);
        assert_eq!(digest_from_key("", "sha256/ab"), None);
        assert_eq!(digest_from_key("", "staging/abc"), None);
    }

    fn chunks(parts: &[&'static [u8]]) -> ByteStream {
        let items: Vec<StoreResult<Bytes>> =
            parts.iter().map(|p| Ok(Bytes::from_static(p))).collect();
        futures::stream::iter(items).boxed()
    }

    #[tokio::test]
    async fn verifying_stream() {
        let d = Sha256Digest::of(b"hello world");
        let ok = verifying(chunks(&[b"hello", b" ", b"world"]), d, Some(11), 100);
        assert_eq!(collect_bounded(ok, 100).await.unwrap(), "hello world");
        let bad = verifying(chunks(&[b"hello", b"WORLD"]), d, None, 100);
        assert!(matches!(
            collect_bounded(bad, 100).await,
            Err(StoreError::Integrity(_))
        ));
        let short = verifying(chunks(&[b"hello world"]), d, Some(12), 100);
        assert!(matches!(
            collect_bounded(short, 100).await,
            Err(StoreError::Integrity(_))
        ));
        let big = verifying(chunks(&[b"hello", b" world"]), d, None, 8);
        assert!(matches!(
            collect_bounded(big, 100).await,
            Err(StoreError::LimitExceeded { .. })
        ));
    }
}
