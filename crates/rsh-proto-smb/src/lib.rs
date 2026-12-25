//! `rsh-proto-smb` — an SMB2/3 server engine for internal file-server decoys.
//!
//! A workstation that lists and opens a decoy share is one of the platform's most valuable
//! alerts (use case UC3, workflow W3). This crate serves the SMB conversation such a workstation
//! (or an attacker's tool) has with a file server, and reports everything it sees.
//!
//! * Every wire-visible choice — dialects, capabilities, sizes, security blob, negotiate
//!   contexts, share list, NT status of each failure, identifier allocation, RPC answers — comes
//!   from [`SmbPersona`] (rule R1).
//! * File content and metadata come from a caller-supplied [`SmbFilesystem`]; the host
//!   filesystem is never touched. [`MemFs`] is an in-memory implementation.
//! * Authentication tokens are shuttled to [`rsh_base::TokenExchangeFactory`]; the engine
//!   never parses NTLM.
//! * Everything observed is emitted as typed [`SmbEvent`]s through [`SmbHandler`].
//!
//! Entry point: [`serve_connection`]. The crate never binds or listens.
#![forbid(unsafe_code)]

mod crypto;
mod ea;
pub mod events;
pub mod fs;
pub mod host;
mod kept;
mod locks;
mod notify;
pub mod persona;
mod rpc;
mod scope;
mod secdesc;
mod server;
mod shortname;
mod smb2;
mod wire;

pub use events::{
    AnomalyKind, AuthOutcome, BasicHandler, ClientContext, EndReason, EventSink, LockRange,
    NegotiateInfo, SessionKind, SessionPrincipal, SessionSummary, SmbEvent, SmbHandler, SmbSummary,
};
pub use fs::{
    BasicInfo, FileMeta, FileTimes, FsError, MemFs, OpenId, OpenIntent, SmbFilesystem, SmbPath,
    StreamInfo,
};
pub use host::{KeyInfo, MemHost, RegValue, Role, Service, ServiceStart, SmbHost, Upload};
pub use persona::{PersonaError, SmbPersona};
pub use scope::CachingScope;
pub use server::{SmbError, serve_connection};
pub use wire::{filetime, filetime_from_unix};
