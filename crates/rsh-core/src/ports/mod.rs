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

/// Namespaced key-value store with expiry, for per-actor state (docs/02 §8): what an attacker
/// uploaded, created or was told, keyed by actor cluster.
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
