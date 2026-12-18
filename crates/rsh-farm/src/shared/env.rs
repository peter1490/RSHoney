//! An [`Env`] whose randomness is a deterministic stream from a seed kept with the node.

use std::sync::Arc;
use std::time::{Duration, SystemTime};

use parking_lot::Mutex;
use rsh_base::Env;
use sha2::{Digest, Sha256};

/// An [`Env`] whose randomness is a deterministic stream from a seed kept with the node
/// (`ctx.catalog.persistent`), and whose clocks are another env's. Used only to generate
/// per-decoy secrets that must survive restarts and rebuilds (a decoy's ticket-granting keys),
/// so that nothing secret is ever written in a descriptor and no real key can be configured.
pub struct SeededEnv {
    inner: Arc<dyn Env>,
    seed: [u8; 32],
    label: &'static str,
    counter: Mutex<u64>,
}

impl std::fmt::Debug for SeededEnv {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SeededEnv")
            .field("label", &self.label)
            .finish_non_exhaustive()
    }
}

impl SeededEnv {
    /// A stream for `label` from `seed` (at least 32 bytes are used; shorter seeds are
    /// hashed first).
    pub fn new(inner: Arc<dyn Env>, seed: &[u8], label: &'static str) -> Self {
        let digest: [u8; 32] = Sha256::digest(seed).into();
        Self {
            inner,
            seed: digest,
            label,
            counter: Mutex::new(0),
        }
    }
}

impl Env for SeededEnv {
    fn now(&self) -> SystemTime {
        self.inner.now()
    }

    fn monotonic(&self) -> Duration {
        self.inner.monotonic()
    }

    fn fill_random(&self, buf: &mut [u8]) {
        let mut counter = self.counter.lock();
        for chunk in buf.chunks_mut(32) {
            let mut h = Sha256::new();
            h.update(b"rsh-farm/kept-stream/v1");
            h.update(self.label.as_bytes());
            h.update([0]);
            h.update(self.seed);
            h.update(counter.to_be_bytes());
            *counter = counter.wrapping_add(1);
            let block = h.finalize();
            for (d, s) in chunk.iter_mut().zip(block.iter()) {
                *d = *s;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seeded_env_is_deterministic_per_seed_and_label() {
        let inner: Arc<dyn Env> = Arc::new(rsh_base::TestEnv::default());
        let a = SeededEnv::new(inner.clone(), b"seed", "x");
        let b = SeededEnv::new(inner.clone(), b"seed", "x");
        let c = SeededEnv::new(inner, b"seed", "y");
        let (mut x, mut y, mut z) = ([0u8; 48], [0u8; 48], [0u8; 48]);
        a.fill_random(&mut x);
        b.fill_random(&mut y);
        c.fill_random(&mut z);
        assert_eq!(x, y);
        assert_ne!(x, z);
        let mut next = [0u8; 48];
        a.fill_random(&mut next);
        assert_ne!(x, next);
    }
}
