//! `rsh-tls` — a TLS server whose wire behaviour is entirely data-driven.
//!
//! Off-the-shelf TLS libraries fix the layout of their ServerHello, their extension order,
//! their alerts and their record framing, so every decoy built on them carries the
//! library's fingerprint. This crate is a purpose-built handshake and record layer on top of
//! audited RustCrypto primitives, in which every observable choice comes from a
//! [`TlsPersona`]:
//!
//! * protocol versions, cipher suites (ECDHE, DHE, static RSA, TLS 1.3), groups (elliptic
//!   curves, RFC 7919 finite-field groups, ML-KEM hybrids) and signature schemes, with server
//!   or client preference;
//! * the exact set and order of extensions in ServerHello, HelloRetryRequest and
//!   EncryptedExtensions;
//! * ALPN, SNI, session-ID and ticket behaviour (including TLS ≤ 1.2 resumption through a
//!   [`SessionCache`]), RFC 5746 renegotiation, downgrade sentinel and fallback SCSV;
//! * record fragmentation, coalescing of handshake messages and TCP write pattern;
//! * the reaction (alert, silent close, hang) to every abnormal condition.
//!
//! Entry points:
//!
//! * [`accept`] — server handshake on any [`rsh_base::Io`];
//! * [`PersonaUpgrader`] — the same behind [`rsh_base::TlsUpgrader`] for in-band upgrades;
//! * [`cert`] — certificate factory producing product-shaped certificates;
//! * [`describe`] — parse captured server bytes (ServerHello, flight, alerts) and compute
//!   JA3S/JA4S;
//! * [`probe`] — JARM-style ClientHello probes for testing and the lab.
//!
//! The engine protects nothing of value (it serves decoys), but it parses hostile input all
//! day: no panics, bounded memory, bounded time.
#![forbid(unsafe_code)]
#![warn(missing_docs)]
#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing,
        clippy::arithmetic_side_effects
    )
)]

pub mod cert;
mod codec;
pub mod codes;
mod conn;
#[cfg(test)]
mod cost_tests;
mod crypto;
pub mod describe;
pub mod error;
mod ffdhe;
#[cfg(test)]
mod fidelity_tests;
mod flight;
#[cfg(test)]
mod golden_tests;
pub mod hello;
mod hexser;
pub mod identity;
#[cfg(test)]
mod kat_tests;
pub mod keys;
mod kx;
mod negotiate;
#[cfg(test)]
mod openssl_tests;
pub mod persona;
pub mod probe;
mod psk;
#[cfg(test)]
mod reaction_tests;
mod record;
#[cfg(test)]
mod scenario_tests;
mod server;
pub mod session;
pub mod stream;
#[cfg(test)]
mod strict_tests;
mod suites;
#[cfg(test)]
mod testclient;
mod tls12;
mod tls13;
mod upgrader;

pub use codes::{
    AlertDescription, CipherSuite, ExtensionType, NamedGroup, ProtocolVersion, SignatureScheme,
};
pub use error::{TlsError, TlsErrorKind};
pub use hello::{ClientHelloInfo, HelloAnomaly, HelloError, KeyShareEntry, RawExtension};
pub use identity::{CertifiedKey, IdentityEntry, ServerIdentity};
pub use keys::{KeyError, KeyKind, PrivateKey};
pub use persona::{
    ExtensionRule, PeerAlertReaction, PersonaError, PersonaWarning, Reaction, TlsPersona,
};
pub use server::{AcceptOptions, HandshakeInfo, accept, accept_shared, accept_with};
pub use session::SessionCache;
pub use stream::{RenegotiationEvent, RenegotiationOutcome, TlsStream};
pub use suites::{implemented_cipher_suites, implemented_groups, implemented_versions};
pub use upgrader::{PersonaUpgrader, TlsObserver};
