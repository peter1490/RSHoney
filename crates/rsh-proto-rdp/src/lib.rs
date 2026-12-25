//! `rsh-proto-rdp` — an RDP server engine that negotiates like a given Windows build and
//! captures who tried to log in with what.
//!
//! The engine covers the connection sequence up to and including authentication:
//!
//! 1. X.224 Connection Request (cookie / routing token, `RDP_NEG_REQ`, correlation info) and
//!    Connection Confirm, with protocol selection driven by persona rules;
//! 2. in-band TLS through [`rsh_base::TlsUpgrader`];
//! 3. CredSSP / NLA with tokens shuttled through [`rsh_base::TokenExchangeFactory`], public-key
//!    binding (legacy and nonce-hash) and decryption of `TSCredentials`;
//! 4. Early User Authorization Result for `HYBRID_EX`;
//! 5. MCS Connect Initial / Response (GCC client and server data blocks), Erect Domain, Attach
//!    User and Channel Join, then the Client Info PDU, licensing and a persona-defined ending;
//! 6. standard RDP security ([`stdsec`]: RSA key exchange with the persona's certificate and
//!    key; RC4 and MAC, or FIPS), so Client Info credentials of non-NLA clients are captured;
//! 7. RDSTLS (redirection credentials and auto-reconnect cookies inside TLS);
//! 8. capability exchange and connection finalisation from persona data (no graphics),
//!    including auto-reconnect cookies ([`reconnect`]) when the handler keeps them.
//!
//! A graphical session is out of scope: the caller relays the whole TCP connection to a
//! sandboxed VM before this engine is involved when policy wants one.
//!
//! Entry point: [`serve_connection`]. Configuration: [`RdpPersona`]. Telemetry and services:
//! [`RdpHandler`] and [`RdpEvent`].
#![forbid(unsafe_code)]
#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing
    )
)]

pub mod codec;
mod drdynvc;
mod engine;
pub mod events;
mod io;
mod nla;
pub mod persona;
mod reading;
pub mod reconnect;
pub mod sealing;
pub mod stdsec;
mod typed;

pub use engine::{RdpError, serve_connection};
pub use events::{
    BindingScheme, CredentialSource, DisconnectReason, NegotiationResult, RdpEvent,
    RdpExtensionEvent, RdpHandler, RdpSummary, Stage,
};
pub use nla::{binding_hash, classify_token, client_binding, server_binding};
pub use persona::{PersonaError, RdpPersona, SecurityProtocol};
pub use reconnect::{IssuedCookie, MemoryReconnectStore, ReconnectOutcome, ReconnectStore};
pub use sealing::{NtlmSealOptions, NtlmSessionSecurity, Role, SessionSecurity};

/// Protocol name passed to [`rsh_base::AuthPolicy`] and [`rsh_base::TokenExchangeFactory`].
pub const SERVICE: &str = "rdp";
