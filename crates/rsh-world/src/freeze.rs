//! Freezing, loading and diffing worlds.
//!
//! The canonical form of a world is its JSON serialisation: every collection is a `Vec` in
//! identifier order or a `BTreeMap`, the model has no floating-point field, and field order is
//! the declaration order, so the bytes depend only on the world's content. The content hash
//! is the SHA-256 of those bytes. A frozen file wraps the canonical bytes with the format
//! version and the hash; loading verifies both.

use std::collections::BTreeMap;

use rsh_core::Sha256Digest;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::error::WorldError;
use crate::model::{FORMAT_VERSION, World};

/// Default size limit for loading a frozen world.
pub const DEFAULT_MAX_FROZEN_BYTES: usize = 512 << 20;

/// Canonical bytes of a world.
pub fn canonical_bytes(world: &World) -> Result<Vec<u8>, WorldError> {
    serde_json::to_vec(world).map_err(|e| WorldError::Frozen(format!("serialise: {e}")))
}

/// SHA-256 of the canonical bytes, in lower-case hexadecimal.
pub fn content_hash(world: &World) -> Result<String, WorldError> {
    Ok(Sha256Digest::of(&canonical_bytes(world)?).to_hex())
}

/// A frozen world: canonical bytes and their hash.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FrozenWorld {
    /// Content hash (hexadecimal SHA-256 of `canonical`).
    pub hash: String,
    /// Canonical bytes.
    pub canonical: Vec<u8>,
}

/// Freezes a world.
pub fn freeze(world: &World) -> Result<FrozenWorld, WorldError> {
    let canonical = canonical_bytes(world)?;
    let hash = Sha256Digest::of(&canonical).to_hex();
    Ok(FrozenWorld { hash, canonical })
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Envelope {
    rsh_world: u32,
    sha256: String,
    world: World,
}

impl FrozenWorld {
    /// The file form: `{"rsh_world":<format>,"sha256":"<hash>","world":<canonical>}`.
    pub fn to_file_bytes(&self) -> Vec<u8> {
        let head = format!(
            "{{\"rsh_world\":{FORMAT_VERSION},\"sha256\":\"{}\",\"world\":",
            self.hash
        );
        let mut out = Vec::with_capacity(head.len() + self.canonical.len() + 1);
        out.extend_from_slice(head.as_bytes());
        out.extend_from_slice(&self.canonical);
        out.push(b'}');
        out
    }

    /// Loads a frozen file, verifying the size limit, the format version and the hash.
    pub fn load(bytes: &[u8], max_bytes: usize) -> Result<World, WorldError> {
        if bytes.len() > max_bytes {
            return Err(WorldError::TooLarge {
                what: "frozen world",
                size: bytes.len(),
                limit: max_bytes,
            });
        }
        let env: Envelope = serde_json::from_slice(bytes).map_err(|e| WorldError::Parse {
            what: "frozen world",
            message: e.to_string(),
        })?;
        if env.rsh_world != FORMAT_VERSION || env.world.meta.format != FORMAT_VERSION {
            return Err(WorldError::Frozen(format!(
                "format {} / {} is not {FORMAT_VERSION}",
                env.rsh_world, env.world.meta.format
            )));
        }
        let hash = content_hash(&env.world)?;
        if hash != env.sha256 {
            return Err(WorldError::Frozen(format!(
                "content hash {hash} does not match the recorded {}",
                env.sha256
            )));
        }
        Ok(env.world)
    }

    /// The world, re-read from the canonical bytes.
    pub fn thaw(&self) -> Result<World, WorldError> {
        serde_json::from_slice(&self.canonical).map_err(|e| WorldError::Parse {
            what: "frozen world",
            message: e.to_string(),
        })
    }
}

/// What happened to one entity between two worlds.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChangeKind {
    /// Present only in the newer world.
    Added,
    /// Present only in the older world.
    Removed,
    /// Present in both with different content.
    Changed,
}

/// One entity-level difference.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EntityChange {
    /// Collection (`people`, `content.messages`, `organisation`, ...).
    pub collection: String,
    /// Entity identifier (empty for singletons).
    pub id: String,
    /// Kind of change.
    pub kind: ChangeKind,
    /// For `Changed`: the top-level fields that differ.
    pub fields: Vec<String>,
}

/// Entity-level differences between two worlds.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Diff {
    /// Changes, by collection then identifier.
    pub changes: Vec<EntityChange>,
}

impl Diff {
    /// Whether the worlds are identical.
    pub fn is_empty(&self) -> bool {
        self.changes.is_empty()
    }

    /// Number of changes of a kind.
    pub fn count(&self, kind: ChangeKind) -> usize {
        self.changes.iter().filter(|c| c.kind == kind).count()
    }

    /// Changes that are not additions, outside the collections listed in `allowed`.
    pub fn non_additive(&self, allowed: &[&str]) -> Vec<&EntityChange> {
        self.changes
            .iter()
            .filter(|c| c.kind != ChangeKind::Added && !allowed.contains(&c.collection.as_str()))
            .collect()
    }
}

/// Singleton sections compared as a whole.
const SINGLETONS: &[&str] = &["meta", "organisation", "domains", "naming"];

/// Collections compared entity by entity: (path, key field).
const COLLECTIONS: &[(&str, &str)] = &[
    ("address_plan.subnets", "id"),
    ("sites", "id"),
    ("partners", "id"),
    ("departments", "id"),
    ("people", "id"),
    ("groups", "id"),
    ("service_accounts", "id"),
    ("hosts", "id"),
    ("certificates", "id"),
    ("admin_relations", "id"),
    ("flows", "id"),
    ("content.mailboxes", "id"),
    ("content.threads", "id"),
    ("content.messages", "id"),
    ("content.file_trees", "id"),
    ("content.cms_sites", "id"),
    ("content.device_configs", "id"),
    ("content.directory", "dn"),
    ("content.shells", "id"),
    ("content.log_streams", "id"),
    ("content.log_segments", "id"),
    ("content.dns_zones", "id"),
    ("tokens.slots", "id"),
    ("tokens.placements", "slot"),
    ("imported", "id"),
];

fn at<'v>(v: &'v Value, path: &str) -> Option<&'v Value> {
    path.split('.').try_fold(v, |cur, key| cur.get(key))
}

fn changed_fields(a: &Value, b: &Value) -> Vec<String> {
    match (a.as_object(), b.as_object()) {
        (Some(x), Some(y)) => {
            let mut keys: Vec<&String> = x.keys().chain(y.keys()).collect();
            keys.sort();
            keys.dedup();
            keys.into_iter()
                .filter(|k| x.get(*k) != y.get(*k))
                .map(|k| (*k).clone())
                .collect()
        }
        _ => vec![String::new()],
    }
}

fn keyed<'v>(list: Option<&'v Value>, key: &str) -> BTreeMap<String, &'v Value> {
    let mut m = BTreeMap::new();
    if let Some(items) = list.and_then(Value::as_array) {
        for (i, item) in items.iter().enumerate() {
            let id = item
                .get(key)
                .and_then(Value::as_str)
                .map_or_else(|| format!("#{i}"), str::to_owned);
            m.entry(id).or_insert(item);
        }
    }
    m
}

/// Entity-by-entity differences from `a` (older) to `b` (newer).
pub fn diff(a: &World, b: &World) -> Result<Diff, WorldError> {
    let va = serde_json::to_value(a).map_err(|e| WorldError::Frozen(e.to_string()))?;
    let vb = serde_json::to_value(b).map_err(|e| WorldError::Frozen(e.to_string()))?;
    let mut changes = Vec::new();
    for s in SINGLETONS {
        let (x, y) = (at(&va, s), at(&vb, s));
        if x != y {
            changes.push(EntityChange {
                collection: (*s).to_owned(),
                id: String::new(),
                kind: ChangeKind::Changed,
                fields: match (x, y) {
                    (Some(x), Some(y)) => changed_fields(x, y),
                    _ => Vec::new(),
                },
            });
        }
    }
    // The address plan's scalar fields.
    for f in [
        "address_plan.public_ranges",
        "address_plan.private_supernet",
        "address_plan.prefix6",
        "address_plan.public_prefix6",
    ] {
        if at(&va, f) != at(&vb, f) {
            changes.push(EntityChange {
                collection: f.to_owned(),
                id: String::new(),
                kind: ChangeKind::Changed,
                fields: Vec::new(),
            });
        }
    }
    for (path, key) in COLLECTIONS {
        let xa = keyed(at(&va, path), key);
        let xb = keyed(at(&vb, path), key);
        for (id, ea) in &xa {
            match xb.get(id) {
                None => changes.push(EntityChange {
                    collection: (*path).to_owned(),
                    id: id.clone(),
                    kind: ChangeKind::Removed,
                    fields: Vec::new(),
                }),
                Some(eb) if eb != ea => changes.push(EntityChange {
                    collection: (*path).to_owned(),
                    id: id.clone(),
                    kind: ChangeKind::Changed,
                    fields: changed_fields(ea, eb),
                }),
                Some(_) => {}
            }
        }
        for id in xb.keys().filter(|id| !xa.contains_key(*id)) {
            changes.push(EntityChange {
                collection: (*path).to_owned(),
                id: id.clone(),
                kind: ChangeKind::Added,
                fields: Vec::new(),
            });
        }
    }
    Ok(Diff { changes })
}
