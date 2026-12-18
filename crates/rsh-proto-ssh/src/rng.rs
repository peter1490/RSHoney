//! Adapter that lets RustCrypto APIs draw randomness from [`rsh_base::Env`].

use std::convert::Infallible;

use rand_core::{TryCryptoRng, TryRng};
use rsh_base::Env;

/// A cryptographic RNG backed by [`Env::fill_random`].
pub(crate) struct EnvRng<'a>(pub &'a dyn Env);

impl TryRng for EnvRng<'_> {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Infallible> {
        let mut b = [0u8; 4];
        self.0.fill_random(&mut b);
        Ok(u32::from_le_bytes(b))
    }

    fn try_next_u64(&mut self) -> Result<u64, Infallible> {
        let mut b = [0u8; 8];
        self.0.fill_random(&mut b);
        Ok(u64::from_le_bytes(b))
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Infallible> {
        self.0.fill_random(dst);
        Ok(())
    }
}

impl TryCryptoRng for EnvRng<'_> {}

/// A uniform value in `[min, max]` (or `min` when `max <= min`).
pub(crate) fn uniform(env: &dyn Env, min: u64, max: u64) -> u64 {
    if max <= min {
        return min;
    }
    let span = max.saturating_sub(min).saturating_add(1);
    let mut b = [0u8; 8];
    env.fill_random(&mut b);
    // Modulo bias is irrelevant for delays and port numbers.
    min.saturating_add(u64::from_le_bytes(b).checked_rem(span).unwrap_or(0))
}
