//! `rsh-proto-ftp` — a data-driven FTP server engine for RSHoney decoys.
//!
//! Every byte the engine sends — greeting, reply texts and codes, multi-line layouts, FEAT,
//! HELP, SYST and STAT outputs, listing formats, limits, timeouts, the treatment of malformed
//! input — comes from an [`FtpPersona`]. The engine holds only the mechanism: the RFC 959
//! command state machine with its extensions (RFC 2228, 2389, 2428, 3659, 4217), explicit TLS
//! through [`rsh_base::TlsUpgrader`], credential capture through [`rsh_base::AuthPolicy`], and
//! data transfers in bounded memory.
//!
//! The engine never binds, listens or dials. Data connections come from the caller's
//! [`DataChannelProvider`]; active mode (`PORT`/`EPRT`) is refused unless the caller's provider
//! routes it through the platform's fetch-proxy policy. Files come from an [`FtpFileSystem`]
//! (an in-memory tree, optionally under a bounded per-principal [`OverlayFs`]); uploads are
//! hashed and streamed to an [`UploadSink`]. Everything observable is reported as
//! [`FtpEvent`]s.
//!
//! ```no_run
//! # use std::sync::Arc;
//! # use rsh_proto_ftp::*;
//! # async fn demo(io: tokio::net::TcpStream, persona: Arc<FtpPersona>, seed: FsSeed) {
//! let fs = Arc::new(MemoryFs::from_seed(&seed).expect("valid seed"));
//! let handler = Arc::new(FtpServices::new(fs));
//! let env = Arc::new(rsh_base::SystemEnv::new());
//! let summary = serve_connection(io, rsh_base::ConnInfo::for_test(), persona, handler, env).await;
//! # }
//! ```
#![forbid(unsafe_code)]

mod command;
mod control;
mod data;
mod dirlist;
mod events;
mod framing;
mod fs;
mod handler;
mod hello;
mod listing;
mod path;
mod persona;
mod reply;
mod session;
mod site;
mod template;
mod transfer;
mod upload;

use std::net::SocketAddr;
use std::sync::Arc;

use rsh_base::{ConnInfo, Env, Io, TlsSummary};
use serde::{Deserialize, Serialize};

pub use data::{
    AddressFamily, DataChannelProvider, DataError, NoDataChannels, PassiveListener, PassiveRequest,
};
pub use events::{
    AnomalyKind, DataDirection, DataOutcome, EndReason, FsOp, FtpEvent, FtpEventKind,
    LineEndingSeen, TlsOutcome,
};
pub use fs::{
    DirEntry, FileKind, FileMeta, FileWriter, FsError, FsSeed, FtpFileSystem, MemoryFs, Mode,
    NAME_MAX, OverlayFs, OverlayLimits, OverlayRegistry, SeedDefaults, SeedEntry, SeedKind,
    SeedTime, Walk, WriteMode,
};
pub use handler::{
    DataTlsUpgrader, EventLog, FtpHandler, FtpObserver, FtpServices, NullObserver, UnixIdentity,
    UpgradedData,
};
pub use listing::{LineFormat, list_date, long_line, mode_string};
pub use path::{FtpPath, PathShape};
pub use persona::{
    AborReplies, AbortPair, AccountCheck, ActiveRules, AfterAuthInput, Announce, AnonymousPassword,
    AnonymousRules, ArgumentFilter, AsciiDownload, AsciiUpload, ClassifyMarks, CommandReplies,
    DateFormat, DelayRange, DotDotAboveRoot, DuringTransfer, EbcdicNewline, EbcdicType,
    EmptyArgument, EprtParse, ErrorTexts, ExtraInput, Fact, FactSpec, FeatReplies, FlushPolicy,
    ForeignPeers, FtpPersona, GeneralReplies, GlobRules, Greeting, HelpReplies, HiddenFiles,
    HumanSizes, Identity, KNOWN_VERBS, LangReplies, Limits, LineEnding, ListArgument, ListFlags,
    ListingRules, LoginRules, MAX_LINGER_SECS, MdtmReplies, MdtmSet, MffReplies, MfmtReplies,
    MlstPath, MlstRules, OkFail, OptsReplies, OverCap, OverLongLine, ParamReplies, PassiveRules,
    PathRules, PermValues, PersonaError, PipeliningRules, PortRange, PreLogin, RefusedUsers,
    RestReplies, RnfrPending, RntoReplies, SilentClose, SiteChmod, SiteCopy, SiteCopyCommand,
    SiteOp, SiteReplies, SizeReplies, SortOrder, StatReplies, StatWords, StouNaming,
    TelnetHandling, TildeRules, Timeouts, TlsRules, TransferReplies, TransferRules, TypeReplies,
    TypeValues, UmaskRules, WalkErrors, WireRules,
};
pub use reply::{Continuation, Reply, ReplyLineEnding};
pub use template::{MAX_ECHO_BYTES, MAX_ECHO_LIMIT, Template, TemplateError};
pub use upload::{
    HashingUpload, MemoryUploadSink, NullUploadSink, SinkError, StoredUpload, UploadInfo,
    UploadOutcome, UploadSink, UploadWriter,
};

/// Service name passed to [`rsh_base::AuthPolicy`].
pub const SERVICE: &str = "ftp";

/// What happened on one connection.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FtpSummary {
    /// Why it ended.
    pub end_reason: EndReason,
    /// The imitated server would have reset the connection when it closed
    /// (`wire.unread_input_resets`). The engine has sent its FIN; a caller that holds the
    /// socket (a duplicate made before handing it over) sets `SO_LINGER` to zero on it before
    /// dropping it.
    #[serde(default)]
    pub reset_connection: bool,
    /// Last `USER` argument (lossy UTF-8).
    pub user: Option<String>,
    /// Principal of a successful login.
    pub authenticated_as: Option<String>,
    /// The login was anonymous.
    pub anonymous: bool,
    /// TLS parameters, if the control connection was or became TLS.
    pub tls: Option<TlsSummary>,
    /// Command lines read.
    pub commands: u32,
    /// Credentials captured.
    pub credentials: u32,
    /// Failed logins.
    pub failed_logins: u32,
    /// Listings sent.
    pub listings: u32,
    /// Downloads attempted on a data connection.
    pub downloads: u32,
    /// Uploads attempted on a data connection.
    pub uploads: u32,
    /// File bytes read for downloads.
    pub bytes_downloaded: u64,
    /// Bytes received for uploads.
    pub bytes_uploaded: u64,
    /// Active-mode targets the client named (first 32).
    pub active_targets: Vec<SocketAddr>,
    /// Bytes read on the control connection.
    pub bytes_in: u64,
    /// Bytes written on the control connection.
    pub bytes_out: u64,
    /// Largest amount of unconsumed control input held at once.
    pub peak_buffered: usize,
    /// Connection duration according to [`rsh_base::Env`].
    pub duration_ms: u64,
}

/// Error that prevents serving a connection at all. Transport failures are not errors: they
/// end the session and are reported in [`FtpSummary::end_reason`].
#[derive(Debug, thiserror::Error)]
pub enum FtpError {
    /// The persona is inconsistent; nothing was sent.
    #[error(transparent)]
    Persona(#[from] PersonaError),
}

/// Serves one FTP control connection to its end.
///
/// `io` is the client stream (already TLS on an implicit-FTPS port, with `conn.tls` set). The
/// engine never binds or listens. It returns when the client quits or disconnects, a timeout
/// or limit is reached, a persona reply closes the connection, or the handler signals shutdown.
pub async fn serve_connection(
    io: impl Io,
    conn: ConnInfo,
    persona: Arc<FtpPersona>,
    handler: Arc<dyn FtpHandler>,
    env: Arc<dyn Env>,
) -> Result<FtpSummary, FtpError> {
    persona.validate()?;
    let session = session::Session::new(Box::new(io), conn, persona, handler, env);
    Ok(session.run().await)
}
