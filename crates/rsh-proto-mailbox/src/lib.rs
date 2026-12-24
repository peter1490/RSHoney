//! `rsh-proto-mailbox` — persona-driven IMAP4rev1 and POP3 server engines for RSHoney decoy
//! mail servers.
//!
//! Every byte the engines send — greetings, capability lists and their order, response texts
//! and codes, untagged response order, continuation texts, limits, timers, delays — comes from
//! an [`ImapPersona`] or a [`Pop3Persona`]. The engines hold only the mechanism: a tolerant,
//! bounded command parser, the state machines, STARTTLS/STLS through
//! [`rsh_base::TlsUpgrader`], SASL capture (PLAIN, LOGIN, CRAM-MD5, XOAUTH2, OAUTHBEARER,
//! and NTLM/GSSAPI through [`rsh_base::TokenExchangeFactory`]), and a MIME parser for
//! ENVELOPE, BODYSTRUCTURE and sections.
//!
//! Credentials are captured as [`rsh_base::CapturedCredential`] and decided by
//! [`rsh_base::AuthPolicy`]. An accepted honey credential opens the principal's mailbox in a
//! [`MailStore`]; [`MemoryStore`] keeps each principal's changes in a bounded overlay, so a
//! returning attacker finds their own changes and the seed is never altered. Appended
//! messages are streamed to an [`AppendSink`]. Everything observable is reported as
//! [`MailboxEvent`]s.
//!
//! ```no_run
//! # use std::sync::Arc;
//! # use rsh_proto_mailbox::*;
//! # async fn demo(io: tokio::net::TcpStream, persona: Arc<ImapPersona>, seed: StoreSeed) {
//! let store = Arc::new(MemoryStore::new(&seed, StoreLimits::default()).unwrap());
//! let handler = Arc::new(MailboxServices::new(store));
//! let env = Arc::new(rsh_base::SystemEnv::new());
//! let summary = imap::serve_connection(io, rsh_base::ConnInfo::for_test(), persona, handler, env).await;
//! # }
//! ```
#![forbid(unsafe_code)]

mod compress;
mod events;
mod handler;
pub mod imap;
mod mime;
mod mutf7;
mod penalty;
mod persona;
pub mod pop3;
mod sasl;
mod search;
mod sortthread;
mod store;
mod stream;
mod template;
mod work;

use rsh_base::TlsSummary;
use serde::{Deserialize, Serialize};

pub use events::{
    AnomalyKind, ClientProfile, EndReason, FlagOp, FolderOp, LineEndingSeen, MailboxEvent,
    MailboxEventKind, Protocol, StartTlsOutcome, UidRange,
};
pub use handler::{
    AppendInfo, AppendOutcome, AppendSink, AppendWriter, AppendedMessage, EventLog, MailboxHandler,
    MailboxObserver, MailboxServices, MemoryAppendSink, NullAppendSink, NullObserver, SinkError,
};
pub use penalty::LoginPenalties;
pub use persona::*;
pub use search::{SearchKey, SeqNum, SeqSet, matches as search_matches};
pub use store::{
    AccountHistory, Acl, Annotations, AppendMessage, AppendResult, CopyResult, FlagUpdates, Flags,
    FolderHistory, FolderInfo, FolderSeed, FolderSnapshot, FolderStatus, MailDate, MailStore,
    MailboxSeed, MemoryStore, MessageMeta, MessageSeed, SearchLimits, SearchOutcome, StoreError,
    StoreLimits, StoreResult, StoreSeed,
};
pub use template::{Template, TemplateError};

/// What happened on one connection (IMAP or POP3).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MailboxSummary {
    /// Protocol served.
    pub protocol: Protocol,
    /// Why it ended.
    pub end_reason: EndReason,
    /// TLS parameters, if the connection was or became TLS.
    pub tls: Option<TlsSummary>,
    /// Principal of a successful login.
    pub authenticated_as: Option<String>,
    /// Commands read.
    pub commands: u32,
    /// BAD (IMAP) or -ERR (POP3) responses.
    pub errors: u32,
    /// Authentication attempts captured.
    pub credentials: u32,
    /// Distinct messages whose content or metadata was sent.
    pub messages_read: u32,
    /// Bytes of message content sent.
    pub content_bytes: u64,
    /// Messages appended.
    pub appended: u32,
    /// Bytes read from the client.
    pub bytes_in: u64,
    /// Bytes written to the client.
    pub bytes_out: u64,
    /// Largest amount of unconsumed input held at once.
    pub peak_buffered: usize,
    /// Connection duration according to [`rsh_base::Env`].
    pub duration_ms: u64,
}

/// Summary of an IMAP connection.
pub type ImapSummary = MailboxSummary;
/// Summary of a POP3 connection.
pub type Pop3Summary = MailboxSummary;

/// Error that prevents serving a connection at all. Transport failures are not errors: they
/// end the session and are reported in [`MailboxSummary::end_reason`].
#[derive(Debug, thiserror::Error)]
pub enum MailboxError {
    /// The persona is inconsistent; nothing was sent.
    #[error(transparent)]
    Persona(#[from] PersonaError),
}

/// Error type of [`imap::serve_connection`].
pub type ImapError = MailboxError;
/// Error type of [`pop3::serve_connection`].
pub type Pop3Error = MailboxError;
