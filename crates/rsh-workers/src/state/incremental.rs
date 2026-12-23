//! Incremental checkpoints for the chunked backends ([`super::KvStateBackend`],
//! [`super::StoreStateBackend`]).
//!
//! A checkpoint is stored as a manifest plus content-addressed chunks. Every stage-lane blob
//! (and the pipeline's own state) is cut into chunks at content-defined boundaries (a gear
//! rolling hash, so an insertion moves only the boundaries next to it), and each chunk is
//! stored once under the hex SHA-256 of its bytes. The manifest lists, per blob, its length,
//! digest and chunk digests. A commit writes only the chunks the previous checkpoint did not
//! have, then the manifest, then the head; afterwards it deletes the chunks the new manifest
//! no longer references. An idle lane, or the unchanged parts of a large lane snapshot (most
//! open sessions of a lane between two checkpoints), are therefore not written again.
//!
//! Every read is verified: chunk digests, blob digests and lengths, and the manifest's own
//! digest in the head.

use std::collections::{BTreeMap, BTreeSet};

use async_trait::async_trait;
use bytes::Bytes;
use serde::{Deserialize, Serialize};

use super::{Checkpoint, MAX_CHECKPOINT, StageState, StateError};
use crate::idempotency::sha256;

/// Head `format` of a manifest checkpoint.
pub const MANIFEST_FORMAT: &str = "manifest/1";
/// Most chunks one checkpoint may reference.
const MAX_CHUNKS: usize = 1 << 20;
/// Most entries of a manifest.
const MAX_ENTRIES: usize = 1 << 16;

/// Chunk storage of a backend.
#[async_trait]
pub trait ChunkIo: Send + Sync {
    /// Stores `value` under `key` (overwriting is harmless: same key, same bytes).
    async fn put(&self, key: &str, value: Bytes) -> Result<(), StateError>;
    /// Reads `key`.
    async fn get(&self, key: &str) -> Result<Option<Bytes>, StateError>;
    /// Deletes `key` (best effort).
    async fn delete(&self, key: &str);
    /// Up to `limit` keys of the namespace (relative, as passed to the other methods), and
    /// whether more exist. A backend whose listing has a cursor returns the keys that sort
    /// after `after`; one without ignores it. Backends that cannot list answer an error (the
    /// default).
    async fn list(
        &self,
        after: Option<&str>,
        limit: usize,
    ) -> Result<(Vec<String>, bool), StateError> {
        let _ = (after, limit);
        Err(StateError::Backend("key listing is not supported".into()))
    }
}

/// A stored blob.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct BlobRef {
    len: u64,
    sha256: String,
    chunks: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
struct ManifestEntry {
    stage: String,
    lane: usize,
    lanes: usize,
    blob: BlobRef,
}

/// What a manifest checkpoint holds.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Manifest {
    id: u64,
    created_unix_ms: u64,
    plan: Vec<String>,
    pipeline: BlobRef,
    entries: Vec<ManifestEntry>,
}

impl Manifest {
    /// Checkpoint id.
    pub fn id(&self) -> u64 {
        self.id
    }

    /// Every chunk digest it references.
    pub fn chunk_set(&self) -> BTreeSet<String> {
        let mut out: BTreeSet<String> = self.pipeline.chunks.iter().cloned().collect();
        for e in &self.entries {
            out.extend(e.blob.chunks.iter().cloned());
        }
        out
    }

    /// The manifest's JSON.
    pub fn encode(&self) -> Result<Vec<u8>, StateError> {
        serde_json::to_vec(self).map_err(|e| StateError::Backend(format!("manifest: {e}")))
    }

    /// Parses a manifest (bounded size, entry and chunk counts).
    pub fn decode(bytes: &[u8]) -> Result<Self, StateError> {
        if bytes.len() > MAX_CHECKPOINT {
            return Err(StateError::Corrupt("manifest too large".into()));
        }
        let m: Manifest = serde_json::from_slice(bytes)
            .map_err(|e| StateError::Corrupt(format!("manifest: {e}")))?;
        let chunks = m.entries.iter().fold(m.pipeline.chunks.len(), |a, e| {
            a.saturating_add(e.blob.chunks.len())
        });
        if m.entries.len() > MAX_ENTRIES || chunks > MAX_CHUNKS {
            return Err(StateError::Corrupt("manifest lists too much".into()));
        }
        Ok(m)
    }
}

/// splitmix64, for the gear table.
const fn splitmix(mut x: u64) -> u64 {
    x = x.wrapping_add(0x9E37_79B9_7F4A_7C15);
    let mut z = x;
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

const fn gear_table() -> [u64; 256] {
    let mut t = [0u64; 256];
    let mut i = 0usize;
    while i < 256 {
        t[i] = splitmix(i as u64);
        i += 1;
    }
    t
}

/// The gear rolling-hash table (fixed: boundaries must be the same from run to run).
const GEAR: [u64; 256] = gear_table();

/// Content-defined chunk boundaries of `data`: chunks of at least `max / 4` and at most `max`
/// bytes, about `max / 2` on average.
pub fn cut(data: &[u8], max: usize) -> Vec<&[u8]> {
    let max = max.max(64);
    let min = max / 4;
    // Mask with as many bits as the expected stretch after the minimum.
    let span = (max / 2).saturating_sub(min).max(1);
    let bits = usize::BITS - span.leading_zeros();
    let mask = if bits >= 64 {
        u64::MAX
    } else {
        (1u64 << bits).saturating_sub(1)
    };
    let mut out = Vec::new();
    let mut rest = data;
    while !rest.is_empty() {
        if rest.len() <= min {
            out.push(rest);
            break;
        }
        let limit = rest.len().min(max);
        let mut at = limit;
        let mut h: u64 = 0;
        if let Some(window) = rest.get(min..limit) {
            for (i, b) in window.iter().enumerate() {
                h = (h << 1).wrapping_add(GEAR[usize::from(*b)]);
                if h & mask == 0 {
                    at = min + i + 1;
                    break;
                }
            }
        }
        let (chunk, tail) = rest.split_at(at.min(rest.len()));
        out.push(chunk);
        rest = tail;
    }
    out
}

fn blob<'a>(data: &'a [u8], max: usize, chunks: &mut BTreeMap<String, &'a [u8]>) -> BlobRef {
    let mut list = Vec::new();
    for c in cut(data, max) {
        let d = hex::encode(sha256(c));
        chunks.entry(d.clone()).or_insert(c);
        list.push(d);
    }
    BlobRef {
        len: data.len() as u64,
        sha256: hex::encode(sha256(data)),
        chunks: list,
    }
}

/// The manifest of `checkpoint` and the chunks it needs (digest → bytes).
pub fn split(checkpoint: &Checkpoint, max_chunk: usize) -> (Manifest, BTreeMap<String, &[u8]>) {
    let mut chunks = BTreeMap::new();
    let pipeline = blob(&checkpoint.pipeline, max_chunk, &mut chunks);
    let entries = checkpoint
        .stages
        .iter()
        .map(|s| ManifestEntry {
            stage: s.stage.clone(),
            lane: s.lane,
            lanes: s.lanes,
            blob: blob(&s.data, max_chunk, &mut chunks),
        })
        .collect();
    (
        Manifest {
            id: checkpoint.id,
            created_unix_ms: checkpoint.created_unix_ms,
            plan: checkpoint.plan.clone(),
            pipeline,
            entries,
        },
        chunks,
    )
}

/// Key of a chunk.
pub fn chunk_key(digest: &str) -> String {
    format!("k{digest}")
}

/// Whether `key` has the shape of a chunk key (`k` and 64 lowercase hex digits).
pub fn is_chunk_key(key: &str) -> bool {
    key.strip_prefix('k').is_some_and(|d| {
        d.len() == 64
            && d.bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    })
}

/// Writes the chunks of `wanted` that `existing` does not have, recording each digest
/// written in `written` (also when a later write fails).
pub async fn write_new(
    io: &dyn ChunkIo,
    wanted: &BTreeMap<String, &[u8]>,
    existing: &BTreeSet<String>,
    written: &mut BTreeSet<String>,
) -> Result<(), StateError> {
    for (digest, bytes) in wanted {
        if existing.contains(digest) {
            continue;
        }
        io.put(&chunk_key(digest), Bytes::copy_from_slice(bytes))
            .await?;
        written.insert(digest.clone());
    }
    Ok(())
}

/// Deletes the chunks in `old` that `keep` does not reference.
pub async fn delete_unreferenced(
    io: &dyn ChunkIo,
    old: &BTreeSet<String>,
    keep: &BTreeSet<String>,
) {
    for d in old.difference(keep) {
        io.delete(&chunk_key(d)).await;
    }
}

async fn read_blob(
    io: &dyn ChunkIo,
    b: &BlobRef,
    budget: &mut usize,
) -> Result<Vec<u8>, StateError> {
    let len = usize::try_from(b.len).map_err(|_| StateError::Corrupt("blob length".into()))?;
    if len > *budget {
        return Err(StateError::Corrupt("checkpoint too large".into()));
    }
    *budget -= len;
    let mut out = Vec::with_capacity(len);
    for d in &b.chunks {
        let c = io
            .get(&chunk_key(d))
            .await?
            .ok_or_else(|| StateError::Corrupt(format!("chunk {d} missing")))?;
        if out.len().saturating_add(c.len()) > len {
            return Err(StateError::Corrupt("chunks longer than the blob".into()));
        }
        if hex::encode(sha256(&c)) != *d {
            return Err(StateError::Corrupt(format!("chunk {d} digest mismatch")));
        }
        out.extend_from_slice(&c);
    }
    if out.len() != len || hex::encode(sha256(&out)) != b.sha256 {
        return Err(StateError::Corrupt("blob digest mismatch".into()));
    }
    Ok(out)
}

/// Reads every blob of `m` back into a checkpoint.
pub async fn assemble(io: &dyn ChunkIo, m: Manifest) -> Result<Checkpoint, StateError> {
    let mut budget = MAX_CHECKPOINT;
    let pipeline = read_blob(io, &m.pipeline, &mut budget).await?;
    let mut stages = Vec::with_capacity(m.entries.len());
    for e in m.entries {
        let data = read_blob(io, &e.blob, &mut budget).await?;
        stages.push(StageState {
            stage: e.stage,
            lane: e.lane,
            lanes: e.lanes,
            data,
        });
    }
    Ok(Checkpoint {
        id: m.id,
        created_unix_ms: m.created_unix_ms,
        plan: m.plan,
        stages,
        pipeline,
    })
}
