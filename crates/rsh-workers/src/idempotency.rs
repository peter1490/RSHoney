//! Idempotency keys and deterministic per-item randomness.
//!
//! The pipeline reads the bus at least once. Every output it writes carries a key derived only
//! from the input (never from the clock or a random generator), so writing it again after a
//! redelivery or a restart is recognised by the sinks and has no further effect.
//!
//! * An event's key is `evt:<event.id or ->:<first 16 bytes of SHA-256 of the bus payload, hex>`:
//!   a redelivery of the same bytes gives the same key, two different events that claim the
//!   same identifier do not collide.
//! * A record derived from an item is keyed `<item key>/<stage>/<kind>/<n>`.
//! * A record produced outside an event (a session closed by inactivity) is keyed by its own
//!   content (`session:<id>:v<version>`).
//!
//! [`ItemEnv`] gives stages an [`rsh_base::Env`] whose randomness is a pure function of the
//! item and the stage, so identifiers and nonces generated while processing an item are the
//! same on every re-processing of the same bytes.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime};

use rsh_base::Env;
use sha2::{Digest, Sha256};

/// Longest event identifier kept in a key; longer identifiers are hashed in.
const MAX_ID_IN_KEY: usize = 96;

/// The idempotency key of an event.
pub fn event_key(event_id: Option<&str>, raw_sha256: &[u8; 32]) -> String {
    let digest = hex::encode(raw_sha256.get(..16).unwrap_or(raw_sha256));
    match event_id.map(sanitize_key_part) {
        Some(id) if !id.is_empty() => format!("evt:{id}:{digest}"),
        _ => format!("evt:-:{digest}"),
    }
}

/// The key of the `n`-th record of `kind` derived from the item keyed `parent` by `stage`.
pub fn derived_key(parent: &str, stage: &str, kind: &str, n: usize) -> String {
    format!("{parent}/{stage}/{kind}/{n}")
}

/// Keeps a key fragment printable and bounded: printable ASCII except `/` and whitespace;
/// anything else, or anything too long, is replaced by a digest.
pub fn sanitize_key_part(s: &str) -> String {
    let clean = !s.is_empty()
        && s.len() <= MAX_ID_IN_KEY
        && s.bytes().all(|b| b.is_ascii_graphic() && b != b'/');
    if clean {
        s.to_owned()
    } else {
        let d = Sha256::digest(s.as_bytes());
        format!("h{}", hex::encode(d.get(..12).unwrap_or(&d[..])))
    }
}

/// SHA-256 of `bytes`.
pub fn sha256(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

/// An [`Env`] whose clock is the pipeline's and whose randomness is a deterministic stream
/// seeded by an item and a stage (SHA-256 in counter mode).
///
/// Use it for anything a stage generates that ends up in an output (record identifiers,
/// nonces): re-processing the same bytes then yields byte-identical outputs. Seeds include the
/// digest of the raw payload, so two different payloads never share a stream (nonce reuse
/// across different plaintexts would need a SHA-256 collision).
pub struct ItemEnv {
    base: Arc<dyn Env>,
    seed: [u8; 32],
    counter: AtomicU64,
}

impl std::fmt::Debug for ItemEnv {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ItemEnv").finish_non_exhaustive()
    }
}

impl ItemEnv {
    /// A stream for `stage` processing the item whose payload digest is `raw_sha256` and whose
    /// key is `item_key`.
    pub fn new(base: Arc<dyn Env>, raw_sha256: &[u8; 32], item_key: &str, stage: &str) -> Self {
        let mut h = Sha256::new();
        h.update(b"rsh-workers item env v1\0");
        h.update(raw_sha256);
        h.update(item_key.as_bytes());
        h.update([0]);
        h.update(stage.as_bytes());
        Self {
            base,
            seed: h.finalize().into(),
            counter: AtomicU64::new(0),
        }
    }
}

impl Env for ItemEnv {
    fn now(&self) -> SystemTime {
        self.base.now()
    }

    fn monotonic(&self) -> Duration {
        self.base.monotonic()
    }

    fn fill_random(&self, buf: &mut [u8]) {
        for chunk in buf.chunks_mut(32) {
            let n = self.counter.fetch_add(1, Ordering::Relaxed);
            let mut h = Sha256::new();
            h.update(self.seed);
            h.update(n.to_le_bytes());
            let block: [u8; 32] = h.finalize().into();
            let len = chunk.len();
            chunk.copy_from_slice(block.get(..len).unwrap_or(&block[..]));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rsh_base::TestEnv;

    #[test]
    fn keys_are_stable_and_bounded() {
        let d = sha256(b"payload");
        assert_eq!(event_key(Some("e1"), &d), event_key(Some("e1"), &d));
        assert_ne!(
            event_key(Some("e1"), &d),
            event_key(Some("e1"), &sha256(b"other"))
        );
        let long = "x".repeat(500);
        assert!(event_key(Some(&long), &d).len() < 120);
        assert!(event_key(Some("a/b c"), &d).starts_with("evt:h"));
        assert!(event_key(None, &d).starts_with("evt:-:"));
    }

    #[test]
    fn item_env_is_deterministic() {
        let base: Arc<dyn Env> = Arc::new(TestEnv::default());
        let d = sha256(b"x");
        let a = ItemEnv::new(base.clone(), &d, "k", "s");
        let b = ItemEnv::new(base.clone(), &d, "k", "s");
        let c = ItemEnv::new(base, &d, "k", "t");
        let (mut x, mut y, mut z) = ([0u8; 40], [0u8; 40], [0u8; 40]);
        a.fill_random(&mut x);
        b.fill_random(&mut y);
        c.fill_random(&mut z);
        assert_eq!(x, y);
        assert_ne!(x, z);
    }
}
