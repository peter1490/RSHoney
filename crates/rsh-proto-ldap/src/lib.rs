//! `rsh-proto-ldap` — a persona-driven LDAPv3 server engine for decoys that pose as directory
//! servers (and the connectionless root query used for domain-controller discovery).
//!
//! Nothing legitimate should ever query an internal directory decoy, so every connection is
//! valuable: the engine answers each request exactly as its persona dictates, captures every
//! credential, records precisely what was enumerated, and serves a believable directory to an
//! accepted honey account.
//!
//! * Wire behaviour — root entry, result codes and diagnostic texts, the bind-failure table,
//!   controls, extended operations, SASL mechanisms, limits, paging cookies, length encodings,
//!   reactions to malformed input — comes from [`LdapPersona`] (rule R1).
//! * The directory comes from a [`DirectoryStore`]; [`MemDirectory`] holds one in memory,
//!   loaded from a [`DirectoryDescriptor`] or LDIF, with indexes, constructed attributes and
//!   honeytoken marks.
//! * Credentials are decided by [`rsh_base::AuthPolicy`]; SASL negotiate/NTLM legs go through
//!   [`rsh_base::TokenExchangeFactory`]; StartTLS through [`rsh_base::TlsUpgrader`].
//! * Everything observed is emitted as typed [`LdapEvent`]s through [`LdapHandler`].
//!
//! Entry points: [`serve_connection`] (stream) and [`CldapResponder::handle_datagram`]
//! (datagram, sans-IO). The crate never binds or listens.
#![forbid(unsafe_code)]

pub mod ber;
pub mod binding;
pub mod cldap;
pub mod dn;
pub mod eval;
pub mod events;
pub mod filter;
mod idforms;
pub mod ldif;
pub mod msg;
pub mod netlogon;
pub mod octets;
pub mod overlay;
pub mod persona;
mod phonetic;
pub mod positional;
mod rewrite;
pub mod schema;
mod sd;
mod secrets;
mod server;
pub mod shapes;
pub mod store;
pub mod values;
mod yaml;

pub use binding::ChannelBinding;
pub use cldap::{CldapAction, CldapResponder};
pub use eval::{AmbiguousName, MatchingPolicy, Tri};
pub use events::{
    AnomalyKind, BasicHandler, BindEvent, EndReason, EventSink, IdentityClass, LdapEvent,
    LdapHandler, LdapSummary, SearchEvent, WriteEvent,
};
pub use filter::Filter;
pub use msg::{LdapMessage, ProtocolOp, decode_message, encode_message, encode_minimal};
pub use octets::Octets;
pub use overlay::WriteOverlay;
pub use persona::{LdapPersona, Outcome, PersonaError};
pub use server::{LdapError, serve_connection};
pub use shapes::EnumerationShapes;
pub use store::{DirectoryDescriptor, DirectoryStore, Entry, MemDirectory, MemDirectoryBuilder};
