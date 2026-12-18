//! `rsh-fingerprint` — every network fingerprint RSHoney uses, as pure computations over bytes.
//!
//! Two roles:
//!
//! * **passive** — compute client fingerprints from raw material the engines captured (who is
//!   attacking, with which tool): JA3, JA4, HASSH, HTTP header order and casing, HTTP/2
//!   (Akamai notation), TCP SYN signature;
//! * **lab** — compute *server* fingerprints of a reference system and of a decoy so they can be
//!   compared for equality: JA3S, JARM (active scanner and offline hash), hasshServer, HTTP
//!   server header order, favicon hash, X.509 certificate shape, TCP SYN-ACK signature.
//!
//! Everything except [`jarm::scan`] is pure and synchronous. Every parser is tolerant of
//! hostile input: no panics, bounded work, truncation reported rather than hidden.
//!
//! The uniform result is [`Fingerprint`]; [`Registry`] answers "every fingerprint computable
//! from this [`Material`]".
//!
//! The extended JA4+ family (JA4S, JA4H, JA4X, JA4T, JA4TS, JA4SSH, JA4L, JA4LS, JA4D, JA4N)
//! is published under a separate licence (FoxIO License 1.1) and is compiled only with the
//! `ja4plus` cargo feature, which is off by default. The base JA4 TLS client fingerprint is
//! BSD-3-Clause and always available.
#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod fingerprint;
pub mod http;
pub mod http2;
#[cfg(feature = "ja4plus")]
pub mod ja4plus;
pub mod jarm;
pub mod registry;
pub mod ssh;
pub mod tcp;
pub mod tls;
pub mod trace;
pub mod x509;

mod hashing;
mod reader;

pub use fingerprint::{Fingerprint, FingerprintKind};
pub use registry::{FingerprintComputer, Material, Registry};

/// Errors from parsing fingerprint material or running the JARM scanner.
#[derive(Debug, thiserror::Error, Clone, PartialEq, Eq)]
pub enum FingerprintError {
    /// The input ended before a mandatory field.
    #[error("truncated input: {0}")]
    Truncated(&'static str),
    /// The input is structurally invalid for the expected message.
    #[error("malformed input: {0}")]
    Malformed(String),
    /// The input exceeds a configured bound.
    #[error("limit exceeded: {0}")]
    LimitExceeded(&'static str),
    /// The input is a variant this crate does not handle (for example a non-TCP IP payload).
    #[error("unsupported input: {0}")]
    Unsupported(&'static str),
    /// The expected message was not found in the material.
    #[error("not found: {0}")]
    NotFound(&'static str),
    /// Network failure in the active scanner.
    #[error("i/o error: {0}")]
    Io(String),
}
