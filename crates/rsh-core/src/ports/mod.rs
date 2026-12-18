//! Object-safe async traits shared by the integration crates, each with an in-memory test
//! double in [`memory`].
//!
//! | Port | Production adapter (other crates) | Double |
//! |---|---|---|
//! | [`EventSink`] | event bus publisher | [`memory::MemoryEventSink`] |
//! | [`ObjectStore`] | S3-compatible store | [`memory::MemoryObjectStore`] |
//! | [`ActorStateStore`] | replicated key-value store with expiry | [`memory::MemoryActorStateStore`] |
//! | [`SecretBox`] | key-management service | [`memory::MemorySecretBox`] |
//!
//! The traits return [`BoxFuture`]s (the same pattern as `rsh-base`) so they can be used as
//! `Arc<dyn Trait>`.

pub mod memory;

use std::time::Duration;

use bytes::Bytes;
use rsh_base::BoxFuture;

use crate::digest::Sha256Digest;
use crate::event::{Event, SealedSecret};

/// Failure of a port operation.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum PortError {
    /// The backend is unreachable or refused the operation; retry later.
    #[error("backend unavailable: {0}")]
    Unavailable(String),
    /// A configured limit was hit.
    #[error("limit exceeded: {what} (limit {limit})")]
    LimitExceeded {
        /// Which limit.
        what: &'static str,
        /// Its value.
        limit: u64,
    },
    /// The request is malformed (empty namespace, oversized key…).
    #[error("invalid request: {0}")]
    Invalid(String),
    /// Stored data failed an integrity check (hash mismatch, authentication tag).
    #[error("integrity check failed: {0}")]
    Integrity(String),
}

/// Publishes events (to the bus, in production).
pub trait EventSink: Send + Sync + 'static {
    /// Publishes one event. Must not alter it.
    fn publish<'a>(&'a self, event: &'a Event) -> BoxFuture<'a, Result<(), PortError>>;
}

/// A stored object's address and size.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct StoredObject {
    /// SHA-256 of the bytes.
    pub sha256: Sha256Digest,
    /// Size in bytes.
    pub size: u64,
}

/// Content-addressed object store: captures, bodies, artifacts.
pub trait ObjectStore: Send + Sync + 'static {
    /// Stores `data` under its SHA-256. Idempotent.
    fn put<'a>(&'a self, data: Bytes) -> BoxFuture<'a, Result<StoredObject, PortError>>;
    /// The bytes stored under `sha256`, if any. Implementations verify the digest on read.
    fn get<'a>(
        &'a self,
        sha256: &'a Sha256Digest,
    ) -> BoxFuture<'a, Result<Option<Bytes>, PortError>>;
    /// Whether an object is stored under `sha256`.
    fn exists<'a>(&'a self, sha256: &'a Sha256Digest) -> BoxFuture<'a, Result<bool, PortError>>;
}

/// A live value and the revision of the write that produced it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Revisioned {
    /// The value.
    pub value: Bytes,
    /// Revision of the write that produced it. Revisions are positive, increase with every
    /// write of the store, and are never reused for a key (a key deleted and written again gets
    /// a fresh one), so a compare-and-swap cannot be fooled by an A-B-A sequence.
    pub revision: u64,
}

/// Result of a conditional write ([`ActorStateStore::compare_and_swap`],
/// [`ActorStateStore::delete_if_revision`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SwapOutcome {
    /// The write happened. For a delete, `revision` is the revision that was deleted.
    Applied {
        /// Revision of the new value (or of the deleted one).
        revision: u64,
    },
    /// The current revision is not the expected one; nothing was written.
    Conflict {
        /// Current revision (`None`: absent or expired).
        current: Option<u64>,
    },
}

impl SwapOutcome {
    /// Whether the write happened.
    pub fn is_applied(self) -> bool {
        matches!(self, SwapOutcome::Applied { .. })
    }
}

/// Message of the error the default revision methods return.
pub const REVISIONS_UNSUPPORTED: &str = "this actor-state store does not support revisions";

/// Namespaced key-value store with expiry, for per-actor state (docs/02 §8): what an attacker
/// uploaded, created or was told, keyed by actor cluster.
///
/// Stores that keep revisions also implement [`get_revisioned`](Self::get_revisioned),
/// [`compare_and_swap`](Self::compare_and_swap) and
/// [`delete_if_revision`](Self::delete_if_revision), and return `true` from
/// [`supports_revisions`](Self::supports_revisions), so two sessions of one actor updating the
/// same key cannot lose each other's writes. The default bodies refuse with
/// [`PortError::Invalid`] ([`REVISIONS_UNSUPPORTED`]): a compare-and-swap cannot be emulated
/// atomically on top of `get` and `put`, and a silent last-write-wins fallback would hide lost
/// updates.
pub trait ActorStateStore: Send + Sync + 'static {
    /// The value under `namespace`/`key`, if present and not expired.
    fn get<'a>(
        &'a self,
        namespace: &'a str,
        key: &'a str,
    ) -> BoxFuture<'a, Result<Option<Bytes>, PortError>>;
    /// Stores a value; `ttl` of `None` keeps it until deleted.
    fn put<'a>(
        &'a self,
        namespace: &'a str,
        key: &'a str,
        value: Bytes,
        ttl: Option<Duration>,
    ) -> BoxFuture<'a, Result<(), PortError>>;
    /// Removes a value. Returns whether it existed.
    fn delete<'a>(
        &'a self,
        namespace: &'a str,
        key: &'a str,
    ) -> BoxFuture<'a, Result<bool, PortError>>;
    /// Keys of a namespace (unexpired), sorted, at most `limit`.
    fn keys<'a>(
        &'a self,
        namespace: &'a str,
        limit: usize,
    ) -> BoxFuture<'a, Result<Vec<String>, PortError>>;

    /// Whether this store implements the revision methods below. Callers that need
    /// compare-and-swap check it once at start-up rather than on the first conflict.
    fn supports_revisions(&self) -> bool {
        false
    }

    /// The live value under `namespace`/`key` with its revision.
    fn get_revisioned<'a>(
        &'a self,
        namespace: &'a str,
        key: &'a str,
    ) -> BoxFuture<'a, Result<Option<Revisioned>, PortError>> {
        let _ = (namespace, key);
        Box::pin(async { Err(PortError::Invalid(REVISIONS_UNSUPPORTED.to_owned())) })
    }

    /// Writes `value` only if the current revision is `expected` (`None`: the key must be
    /// absent or expired). `ttl` as in [`put`](Self::put). A conflict is an `Ok` outcome, not
    /// an error: the caller re-reads and retries.
    fn compare_and_swap<'a>(
        &'a self,
        namespace: &'a str,
        key: &'a str,
        expected: Option<u64>,
        value: Bytes,
        ttl: Option<Duration>,
    ) -> BoxFuture<'a, Result<SwapOutcome, PortError>> {
        let _ = (namespace, key, expected, value, ttl);
        Box::pin(async { Err(PortError::Invalid(REVISIONS_UNSUPPORTED.to_owned())) })
    }

    /// Deletes the value only if its current revision is `expected`.
    fn delete_if_revision<'a>(
        &'a self,
        namespace: &'a str,
        key: &'a str,
        expected: u64,
    ) -> BoxFuture<'a, Result<SwapOutcome, PortError>> {
        let _ = (namespace, key, expected);
        Box::pin(async { Err(PortError::Invalid(REVISIONS_UNSUPPORTED.to_owned())) })
    }
}

/// Field-level encryption and keyed hashing (attempted passwords, decision D7).
///
/// `context` is bound to the result (associated data for `seal`/`open`, domain separation for
/// `keyed_hash`): a secret sealed under one context does not open under another.
pub trait SecretBox: Send + Sync + 'static {
    /// Encrypts `plaintext`.
    fn seal<'a>(
        &'a self,
        context: &'a str,
        plaintext: &'a [u8],
    ) -> BoxFuture<'a, Result<SealedSecret, PortError>>;
    /// Decrypts and authenticates.
    fn open<'a>(
        &'a self,
        context: &'a str,
        sealed: &'a SealedSecret,
    ) -> BoxFuture<'a, Result<Vec<u8>, PortError>>;
    /// Keyed hash of `data`, hexadecimal. Equal inputs give equal outputs under one key.
    fn keyed_hash<'a>(
        &'a self,
        context: &'a str,
        data: &'a [u8],
    ) -> BoxFuture<'a, Result<String, PortError>>;
}
