//! `rsh-honeytoken` — self-describing honeytokens: minting, recognition, SIEM export.
//!
//! Honeytokens are secrets planted in decoys (credentials in a configuration backup, session
//! tokens in a leaked memory dump, API keys in application settings, canary URLs in
//! documents). Any later use identifies an intruder and links them to the session that took
//! the secret.
//!
//! * **Self-describing.** A token encodes its placement id, an optional actor/session
//!   discriminator and an issue-week bucket, authenticated by a truncated HMAC and hidden
//!   by a keyed permutation over the exact set of strings the product format allows
//!   ([`envelope`], [`prp`]). Verification and attribution need the platform key only — no
//!   database — and the tokens are uniformly distributed over the format, so nothing marks
//!   them as generated.
//! * **Format-faithful.** Formats ([`format`], described by [`spec`] descriptors) cover
//!   charsets of any alphabet and length, vendor prefixes and checksums, and human-looking
//!   passwords built from persona word lists and policy rules. Kinds ([`kind`], [`kinds`])
//!   compose carriers: connection strings, access-key pairs, JWTs, PEM keys, password hashes.
//! * **Deterministic.** The same placement and discriminator always mint the same token.
//! * **Recognised anywhere.** The [`scanner`] finds tokens in streams and log lines through
//!   URL/base64/hex/JSON encodings and HTTP Basic credentials, verifies before reporting,
//!   and can also match a registry active set exactly ([`registry`]).
//! * **Exportable.** [`export`] produces exact or salted-hash detection lists with expiry.
//!
//! ```
//! use std::sync::Arc;
//! use rsh_base::TestEnv;
//! use rsh_honeytoken::{
//!     Discriminator, FormatSpec, KeyEntry, KeyId, Keyring, KindClass, KindSpec, Minter,
//!     MinterConfig, PlacementId,
//! };
//!
//! let env = Arc::new(TestEnv::default());
//! let keyring = Keyring::new(vec![KeyEntry::generate(KeyId(1), env.as_ref())]).unwrap();
//! let minter = Minter::from_specs(
//!     keyring,
//!     &[KindSpec::single("session-hex32", KindClass::SessionId, FormatSpec::hex(32))],
//!     MinterConfig::default(),
//! )
//! .unwrap();
//! let placement = minter.new_placement(PlacementId(42), env.as_ref()).unwrap();
//! let token = minter
//!     .mint("session-hex32", &placement, &Discriminator::from("session-7"), env.as_ref())
//!     .unwrap();
//!
//! let line = format!("GET /admin HTTP/1.1\r\nCookie: sid={}\r\n", token.value.to_uppercase());
//! let trips = minter.scanner(env).scan(line.as_bytes()).trips;
//! assert_eq!(trips.len(), 1);
//! assert_eq!(trips[0].placement, PlacementId(42));
//! ```
#![forbid(unsafe_code)]
#![warn(missing_docs)]

mod challenge;
pub mod envelope;
pub mod error;
pub mod export;
pub mod format;
pub mod keys;
pub mod kind;
pub mod kinds;
pub mod minter;
pub mod prp;
pub mod registry;
pub mod scanner;
pub mod spec;
pub mod store;
mod transform;
pub mod types;

pub use envelope::{Layout, Tier};
pub use error::{HoneytokenError, Result};
pub use export::{DetectionExport, ExportEntry, ExportMode, ExportOptions, export, export_records};
pub use format::{Case, ChecksumAlgorithm, SecretFormat, WordCase};
pub use keys::{KeyEntry, KeyId, KeyState, Keyring};
pub use kind::{Allowance, Carrier, CarrierDomain, DecoyKeyPair, TemplateKind, TokenKind};
pub use minter::{Minter, MinterConfig};
pub use registry::{ActiveSet, RegistryRecord};
pub use scanner::{
    CredentialReport, NotTried, ScanLimits, ScanReport, ScanStats, ScanStream, Scanner,
};
pub use spec::{
    AlphabetSpec, CarrierSpec, FormatSpec, KindSpec, NamedAlphabet, PolicyRules, SegmentSpec,
};
pub use store::{FileRegistry, FileRegistryLimits, MemoryRegistry, RegistryStore};
pub use types::{
    DetectionMethod, Discriminator, DiscriminatorCode, ExactValue, KeyStanding, KindClass,
    Location, Placement, PlacementId, Token, TokenPart, TokenTrip, Transformation,
};
