//! # rsh-proto-kerberos — Kerberos 5 KDC façade for domain-controller decoys
//!
//! Answers authentication-service (AS) and ticket-granting-service (TGS) requests, and the
//! password-change service, exactly as a [`persona::KdcPersona`] dictates; captures every
//! request, credential and ticket presented; and hands out only material the operator
//! planted. It never issues anything usable against a real domain:
//!
//! * a principal gets a key only from a password planted for it ([`principal::PlantedKeys`]
//!   has a single constructor, string-to-key from a planted password); there is no path that
//!   loads raw key bytes or derives a key from request data;
//! * the ticket-granting keys are generated per decoy from `Env` randomness
//!   ([`state::DecoySecrets`]) and cannot be configured, so a real `krbtgt` key can never end
//!   up in a decoy;
//! * nothing is encrypted for a principal without planted keys: such requests get the
//!   persona's `client_without_key` / `service_without_key` answers;
//! * datagram replies are bounded by the persona's size limit and amplification bound.
//!
//! Transports: [`serve_connection`] / [`serve_kpasswd_connection`] for streams (rule 5 of the
//! platform), [`KdcDatagram::handle_datagram`] for datagrams (sans-IO). The crate never binds
//! or listens.
#![forbid(unsafe_code)]

pub mod crackable;
pub mod crypto;
pub mod datagram;
pub mod der;
pub mod events;
pub(crate) mod fast;
pub mod handler;
pub mod heuristics;
pub(crate) mod kdc;
pub mod msg;
pub mod pac;
pub mod persona;
pub mod principal;
pub(crate) mod serde_hex;
pub mod state;
pub mod stream;
pub mod time;

pub use datagram::{DatagramAction, KdcDatagram};
pub use events::{KdcEvent, KdcEventKind, SessionSummary};
pub use handler::{EventLog, KdcHandler, KdcObserver, KdcServices, NullObserver};
pub use heuristics::HeuristicTable;
pub use kdc::SERVICE;
pub use persona::{KdcPersona, Outcome, PersonaError};
pub use principal::{MemoryPrincipalStore, PrincipalStore};
pub use state::{DecoyState, IssuedTicket, MemoryTicketStore, SealedSecrets, TicketStore};
pub use stream::{KdcError, serve_connection, serve_kpasswd_connection};
