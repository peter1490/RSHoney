//! The overlay store of every rsh-vfs filesystem a service serves (the shell world of SSH
//! and Telnet, FTP's tree, SMB's disk shares): an rsh-vfs [`OverlayStore`] over the node's
//! [`StateStore`], so that what actors wrote survives a decoy reload and a node restart, and
//! nodes sharing a state store see the same overlays.
//!
//! Content is embedded in the snapshot. A filesystem whose `persist.externalise_over` is set
//! keeps larger files in rsh-vfs's in-memory blob store, which a reload loses; the services
//! warn about it at build ([`externalised_warning`]).

use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use rsh_base::BoxFuture;
use rsh_profile::{ScopeKey, StateKey, StateStore};
use rsh_vfs::{Actor, OverlaySnapshot, OverlayStore, StoreError, Vfs, VfsConfig, VfsError};
use serde_json::Value;
use sha2::{Digest, Sha256};

/// Raw bytes per stored chunk: 45 000 bytes are 60 000 base64 characters, under the state
/// store's 64 KiB value limit.
const CHUNK: usize = 45_000;
/// Name of the state-store profile the overlays are kept under.
const STATE_PROFILE: &str = "rsh-farm/vfs";

/// An rsh-vfs [`OverlayStore`] over the node's [`StateStore`]: each snapshot is JSON, split
/// into base64 chunks, with a small record naming its digest. A snapshot that fails its
/// digest is treated as absent (the actor starts again from the base tree).
pub struct StateOverlayStore {
    state: Arc<dyn StateStore>,
    decoy: String,
    ttl: Option<Duration>,
    max_bytes: u64,
}

impl std::fmt::Debug for StateOverlayStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StateOverlayStore")
            .field("decoy", &self.decoy)
            .finish_non_exhaustive()
    }
}

fn backend(e: impl std::fmt::Display) -> StoreError {
    StoreError::Backend(e.to_string())
}

impl StateOverlayStore {
    /// A store for `decoy`'s overlays, kept `ttl` and at most `max_bytes` each.
    pub fn new(
        state: Arc<dyn StateStore>,
        decoy: &str,
        ttl: Option<Duration>,
        max_bytes: u64,
    ) -> Self {
        Self {
            state,
            decoy: decoy.to_owned(),
            ttl,
            max_bytes,
        }
    }

    fn key(&self, name: String) -> StateKey {
        StateKey {
            decoy: self.decoy.clone(),
            profile: STATE_PROFILE.to_owned(),
            scope: ScopeKey::Decoy,
            name,
        }
    }

    fn meta_key(&self, fs_id: &str, world: &str) -> StateKey {
        self.key(format!("{fs_id}/{world}/meta"))
    }

    fn chunk_key(&self, fs_id: &str, world: &str, digest: &str, i: u64) -> StateKey {
        let short = digest.get(..16).unwrap_or(digest);
        self.key(format!("{fs_id}/{world}/{short}/{i}"))
    }

    async fn record(&self, fs_id: &str, world: &str) -> Result<Option<Record>, StoreError> {
        let v = self
            .state
            .get(&self.meta_key(fs_id, world))
            .await
            .map_err(backend)?;
        Ok(v.and_then(|v| serde_json::from_value::<Record>(v).ok()))
    }

    async fn forget_chunks(&self, fs_id: &str, world: &str, r: &Record) {
        for i in 0..r.chunks {
            let k = self.chunk_key(fs_id, world, &r.sha256, i);
            let _ = self
                .state
                .put(&k, Value::Null, Some(Duration::from_secs(1)))
                .await;
        }
    }
}

#[derive(serde::Serialize, serde::Deserialize)]
struct Record {
    sha256: String,
    len: u64,
    chunks: u64,
}

impl OverlayStore for StateOverlayStore {
    fn load<'a>(
        &'a self,
        fs_id: &'a str,
        world: &'a str,
    ) -> BoxFuture<'a, Result<Option<OverlaySnapshot>, StoreError>> {
        Box::pin(async move {
            let Some(r) = self.record(fs_id, world).await? else {
                return Ok(None);
            };
            let expected_chunks = r.len.div_ceil(CHUNK as u64);
            if r.len > self.max_bytes || r.chunks != expected_chunks {
                tracing::warn!(fs_id, world, "saved world refused (bounds)");
                return Ok(None);
            }
            let mut data = Vec::with_capacity(usize::try_from(r.len).unwrap_or(0));
            for i in 0..r.chunks {
                let k = self.chunk_key(fs_id, world, &r.sha256, i);
                let Some(Value::String(s)) = self.state.get(&k).await.map_err(backend)? else {
                    tracing::warn!(fs_id, world, "saved world incomplete");
                    return Ok(None);
                };
                match base64::engine::general_purpose::STANDARD.decode(s.as_bytes()) {
                    Ok(b) if b.len() <= CHUNK => data.extend_from_slice(&b),
                    _ => {
                        tracing::warn!(fs_id, world, "saved world corrupt");
                        return Ok(None);
                    }
                }
            }
            if data.len() as u64 != r.len || hex::encode(Sha256::digest(&data)) != r.sha256 {
                tracing::warn!(fs_id, world, "saved world fails its digest");
                return Ok(None);
            }
            match serde_json::from_slice::<OverlaySnapshot>(&data) {
                Ok(s) => Ok(Some(s)),
                Err(e) => {
                    tracing::warn!(fs_id, world, error = %e, "saved world does not decode");
                    Ok(None)
                }
            }
        })
    }

    fn save<'a>(
        &'a self,
        fs_id: &'a str,
        world: &'a str,
        snapshot: &'a OverlaySnapshot,
    ) -> BoxFuture<'a, Result<(), StoreError>> {
        Box::pin(async move {
            let data = serde_json::to_vec(snapshot).map_err(backend)?;
            let len = data.len() as u64;
            if len > self.max_bytes {
                return Err(StoreError::Rejected(format!(
                    "world of {len} bytes exceeds the {} byte bound",
                    self.max_bytes
                )));
            }
            let sha256 = hex::encode(Sha256::digest(&data));
            let previous = self.record(fs_id, world).await?;
            let mut chunks = 0u64;
            for piece in data.chunks(CHUNK) {
                let k = self.chunk_key(fs_id, world, &sha256, chunks);
                let v = Value::String(base64::engine::general_purpose::STANDARD.encode(piece));
                self.state.put(&k, v, self.ttl).await.map_err(backend)?;
                chunks = chunks.saturating_add(1);
            }
            let record = Record {
                sha256: sha256.clone(),
                len,
                chunks,
            };
            let v = serde_json::to_value(&record).map_err(backend)?;
            self.state
                .put(&self.meta_key(fs_id, world), v, self.ttl)
                .await
                .map_err(backend)?;
            if let Some(old) = previous
                && old.sha256 != sha256
            {
                self.forget_chunks(fs_id, world, &old).await;
            }
            Ok(())
        })
    }

    fn delete<'a>(
        &'a self,
        fs_id: &'a str,
        world: &'a str,
    ) -> BoxFuture<'a, Result<(), StoreError>> {
        Box::pin(async move {
            if let Some(old) = self.record(fs_id, world).await? {
                self.forget_chunks(fs_id, world, &old).await;
            }
            self.state
                .put(
                    &self.meta_key(fs_id, world),
                    Value::Null,
                    Some(Duration::from_secs(1)),
                )
                .await
                .map_err(backend)
        })
    }

    fn list<'a>(&'a self, _fs_id: &'a str) -> BoxFuture<'a, Result<Vec<String>, StoreError>> {
        // The state store has no listing; expiry is the store's TTL.
        Box::pin(async { Ok(Vec::new()) })
    }
}

impl StateOverlayStore {
    /// A store for `decoy`'s overlays of a filesystem configured by `config`: kept as long as
    /// the configuration keeps an overlay (its maximum age, else its idle time; forever when
    /// neither is set), each snapshot at most [`snapshot_bound`] bytes.
    pub fn for_config(state: Arc<dyn StateStore>, decoy: &str, config: &VfsConfig) -> Self {
        let ttl = config
            .ttl
            .max_age_secs
            .or(config.ttl.idle_secs)
            .map(Duration::from_secs);
        Self::new(state, decoy, ttl, snapshot_bound(config))
    }
}

/// The largest snapshot of a filesystem configured by `config`: four times its content quota
/// (the snapshot's encoding of the bytes) plus 1 MiB of metadata.
pub fn snapshot_bound(config: &VfsConfig) -> u64 {
    config
        .quota
        .max_bytes
        .saturating_mul(4)
        .saturating_add(1 << 20)
}

/// The build warning of a filesystem that keeps large files outside its snapshot.
pub fn externalised_warning(what: &str, config: &VfsConfig) -> Option<String> {
    config.persist.externalise_over.map(|n| {
        format!(
            "{what}: files over {n} bytes (persist.externalise_over) are kept in memory only and do not survive a decoy reload"
        )
    })
}

/// The build warning of a per-actor quota (`config.actor_quota`, passed to rsh-vfs as
/// written) that the world mode ignores: it applies to a shared world only, where it bounds
/// what each actor adds on top of the world's `quota`.
pub fn actor_quota_warning(what: &str, config: &VfsConfig) -> Option<String> {
    (config.actor_quota.is_some() && config.world_mode == rsh_vfs::WorldMode::Private).then(|| {
        format!(
            "{what}: actor_quota applies to a shared world only (world_mode: shared); with an overlay per actor, quota is the actor's"
        )
    })
}

/// The end of an actor's session on a filesystem: reports its pending uploads and saves its
/// overlay into the store. rsh-vfs saves at session end only when `persist.write_through` is
/// set; the farm saves here whatever that setting says, so that what a session wrote is in
/// the state store before a reload replaces the service. The overlay stays resident: a save
/// that fails loses nothing for the sessions still running.
pub async fn end_session(vfs: &Vfs, actor: &Actor) -> Result<(), VfsError> {
    vfs.end_session(actor).await?;
    vfs.persist(actor).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use rsh_base::{Env, SystemEnv};
    use rsh_profile::MemoryStateStore;
    use serde_json::json;

    #[tokio::test]
    async fn a_corrupt_saved_world_is_ignored() {
        let env: Arc<dyn Env> = Arc::new(SystemEnv::new());
        let state: Arc<dyn StateStore> = Arc::new(MemoryStateStore::new(env.clone(), 1000));
        let store = StateOverlayStore::new(state.clone(), "d", None, 1 << 20);
        let k = store.meta_key("fs", "w");
        state
            .put(&k, json!({"sha256": "00", "len": 3, "chunks": 1}), None)
            .await
            .expect("put");
        assert_eq!(store.load("fs", "w").await, Ok(None));
        state
            .put(
                &k,
                json!({"sha256": "00", "len": 1_000_000_000u64, "chunks": 1}),
                None,
            )
            .await
            .expect("put");
        assert_eq!(store.load("fs", "w").await, Ok(None));
    }
}
