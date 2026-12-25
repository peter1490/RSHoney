//! Persona-driven, sans-IO IKEv1/IKEv2 responder for the RSHoney honeypot.
//!
//! The crate answers ISAKMP/IKE probes and negotiations exactly as an
//! [`IkePersona`] dictates, records everything the initiator reveals
//! (proposals, vendor identifiers, identities, pre-shared-key audit material)
//! through an [`IkeObserver`], and never completes a child SA: after
//! authentication the persona's refusal is sent and all state is discarded.
//!
//! The library never binds a socket. A caller feeds datagrams to
//! [`Responder::handle_datagram`], drives timers with
//! [`Responder::poll_timeout`] (using [`Responder::next_timeout`] to know when),
//! resolves [`Action::Authorize`] requests through its
//! [`rsh_base::AuthPolicy`] and hands the decision back with
//! [`Responder::auth_decided`], and sends every [`Action::Send`] datagram.
//! `examples/udp_responder.rs` shows the loop over a tokio UDP socket.
//!
//! Modules:
//! - [`codec`]: lossless parsing and byte-exact building of ISAKMP and IKEv2
//!   messages, including malformed-input anomalies.
//! - [`crypto`]: Diffie-Hellman groups, PRFs, ciphers and the IKEv1/IKEv2 key
//!   derivations, plus the crackable audit-line formats.
//! - [`persona`]: the serde persona and its `validate()`.
//! - [`responder`]: the state machine, its limits and counters.
//! - [`event`]: typed telemetry events and the observer trait.
//! - [`mod@fingerprint`]: the stable client fingerprint.
//! - [`vendor`]: the informational vendor-identifier label table.
#![forbid(unsafe_code)]

pub mod codec;
pub mod crypto;
pub mod event;
pub mod fingerprint;
pub mod persona;
pub mod responder;
pub mod vendor;

pub use event::{CollectingObserver, Counters, DropReason, IkeEvent, IkeObserver, NullObserver};
pub use fingerprint::{ClientFingerprint, fingerprint};
pub use persona::{IkePersona, PersonaError};
pub use responder::{
    Action, AuthRequest, AuthTicket, Datagram, Limits, Responder, ResponderConfig, StateSizes,
};
pub use vendor::VendorIdTable;
