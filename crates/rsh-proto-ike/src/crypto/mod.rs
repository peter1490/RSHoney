//! Cryptographic primitives used by the responder, from maintained pure-Rust crates.
//!
//! Exposed publicly so that tests, interoperability harnesses and offline audit tooling can
//! recompute what the responder computed.

pub mod aesmac;
pub mod cipher;
pub mod dh;
pub mod ikev1;
pub mod ikev2;
pub mod prf;
pub(crate) mod sigauth;

use std::convert::Infallible;

use rand_core::{TryCryptoRng, TryRng};
use rsh_base::Env;
use thiserror::Error;

pub use cipher::{EncrAlg, Integ};
pub use dh::{DhGroup, KeyPair};
pub use prf::HashAlg;

/// Failure of a cryptographic operation. Never carries secret material.
#[derive(Clone, Debug, PartialEq, Eq, Error)]
pub enum CryptoError {
    #[error("unsupported {0}")]
    Unsupported(&'static str),
    #[error("invalid {0}")]
    Invalid(&'static str),
    #[error("integrity check failed")]
    Integrity,
}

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
