//! The FTP persona: every byte, limit and behaviour an attacker could fingerprint.
//!
//! The engine contains no product text. Everything it sends comes from an [`FtpPersona`],
//! which deserialises from YAML or JSON. Fields are required unless documented otherwise, so a
//! persona always states the product's behaviour instead of inheriting a default. An optional
//! command block that is absent means the product does not implement that command: it gets
//! the persona's `not_implemented` reply.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::listing::LineFormat;
use crate::reply::{Reply, ReplyLineEnding};
use crate::template::Template;

/// Error raised by an inconsistent persona.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("invalid FTP persona at `{path}`: {reason}")]
pub struct PersonaError {
    /// Dotted path of the offending field.
    pub path: String,
    /// What is wrong with it.
    pub reason: String,
}

pub(crate) fn perr(path: impl Into<String>, reason: impl Into<String>) -> PersonaError {
    PersonaError {
        path: path.into(),
        reason: reason.into(),
    }
}

/// Every verb of RFC 959 and of the common extensions the engine implements (RFC 775
/// aliases are configured through [`FtpPersona::aliases`]).
pub const KNOWN_VERBS: &[&str] = &[
    "USER", "PASS", "ACCT", "CWD", "CDUP", "SMNT", "REIN", "QUIT", "PORT", "PASV", "TYPE", "STRU",
    "MODE", "RETR", "STOR", "STOU", "APPE", "ALLO", "REST", "RNFR", "RNTO", "ABOR", "DELE", "RMD",
    "MKD", "PWD", "LIST", "NLST", "SITE", "SYST", "STAT", "HELP", "NOOP", "FEAT", "OPTS", "SIZE",
    "MDTM", "MFMT", "MFF", "MLST", "MLSD", "EPRT", "EPSV", "AUTH", "PBSZ", "PROT", "CCC", "HOST",
    "LANG",
];

/// Complete description of one FTP product build as served by one decoy.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FtpPersona {
    /// Who the host is.
    pub identity: Identity,
    /// Format of `{date}` in templates. Absent: `{date}` renders empty.
    #[serde(default)]
    pub date_format: Option<DateFormat>,
    /// Line, case and Telnet handling on the control connection.
    pub wire: WireRules,
    /// The connection banner.
    pub greeting: Greeting,
    /// Size, count and length limits.
    pub limits: Limits,
    /// Timeouts.
    pub timeouts: Timeouts,
    /// Replies not tied to one command.
    pub replies: GeneralReplies,
    /// What may be done before login.
    pub pre_login: PreLogin,
    /// USER / PASS.
    pub login: LoginRules,
    /// Anonymous login. Absent: anonymous names are ordinary user names.
    #[serde(default)]
    pub anonymous: Option<AnonymousRules>,
    /// Explicit TLS (`AUTH`, `PBSZ`, `PROT`, `CCC`). Absent: the product has no TLS.
    #[serde(default)]
    pub tls: Option<TlsRules>,
    /// Path syntax.
    pub paths: PathRules,
    /// `LIST`, `NLST` and `STAT <path>` layout.
    pub listing: ListingRules,
    /// `MLST` and `MLSD`. Absent: not implemented.
    #[serde(default)]
    pub mlst: Option<MlstRules>,
    /// `PASV` and `EPSV`.
    pub passive: PassiveRules,
    /// `PORT` and `EPRT`.
    pub active: ActiveRules,
    /// Data transfers.
    pub transfer: TransferRules,
    /// Per-command replies.
    pub commands: CommandReplies,
    /// Alternative verbs mapped to a known verb, e.g. `XPWD: PWD` (RFC 775).
    #[serde(default)]
    pub aliases: BTreeMap<String, String>,
    /// Extra verbs answered with a fixed reply. They take precedence over built-in commands.
    #[serde(default)]
    pub custom_commands: BTreeMap<String, Reply>,
    /// Verbs answered with a fixed reply once past the pre-login gate (unlike
    /// `custom_commands`, which are answered before it). They take precedence over built-in
    /// commands, so a known verb listed here does nothing else (e.g. `REIN` answered `502`
    /// without resetting the session).
    #[serde(default)]
    pub gated_commands: BTreeMap<String, Reply>,
    /// Unix permission bits of the filesystem are enforced for sessions whose principal has a
    /// Unix identity ([`crate::FtpHandler::unix_identity`]): search permission on every
    /// directory of a path, read permission to open a file or list a directory. Default:
    /// not enforced.
    #[serde(default)]
    pub unix_permissions: bool,
    /// With `unix_permissions`, writes are judged as the system would judge them: creating,
    /// removing and renaming need write and search permission on the directory, replacing a
    /// file needs write permission on the file, and in a sticky directory only the owner of
    /// the node or of the directory removes or renames it. New files and directories belong
    /// to the session's identity, with 0666 and 0777 less the session umask, and the
    /// directory's modification time moves. A refused write gets the command's own failure
    /// reply.
    #[serde(default)]
    pub unix_writes: bool,
    /// Delay before the engine handles a command (upper-case verb, after `aliases`), for
    /// products that are slow on some commands. Absent verbs answer at once.
    #[serde(default)]
    pub command_delays: BTreeMap<String, DelayRange>,
    /// Words for `{reason}` in failure replies. Absent: `{reason}` renders empty.
    #[serde(default)]
    pub error_texts: Option<ErrorTexts>,
    /// Lines that end the session with no reply (a server that knows the protocol of another).
    #[serde(default)]
    pub silent_close: Option<SilentClose>,
    /// Arguments refused before the command is looked at.
    #[serde(default)]
    pub argument_filter: Option<ArgumentFilter>,
}

fn yes() -> bool {
    true
}

/// What `{reason}` says for each way a filesystem operation can fail (`strerror` texts).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ErrorTexts {
    /// The path, or a directory on the way, does not exist.
    pub not_found: String,
    /// Permissions refuse it.
    pub permission_denied: String,
    /// A component is not a directory.
    pub not_a_directory: String,
    /// A directory where a file is needed.
    pub is_directory: String,
    /// The target exists.
    pub exists: String,
    /// The directory is not empty.
    pub not_empty: String,
    /// Anything else.
    pub other: String,
    /// The node is in use. Absent: `other`.
    #[serde(default)]
    pub busy: Option<String>,
    /// The operation makes no sense for the node. Absent: `other`.
    #[serde(default)]
    pub invalid_argument: Option<String>,
    /// A name is longer than 255 bytes. Absent: `other`.
    #[serde(default)]
    pub name_too_long: Option<String>,
}

/// Lines that close the connection without a reply.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SilentClose {
    /// First words, matched byte for byte (case included).
    #[serde(default)]
    pub verbs: Vec<String>,
    /// Beginnings of the line, matched byte for byte.
    #[serde(default)]
    pub prefixes: Vec<String>,
}

/// An argument filter such as ProFTPD's `DenyFilter \*.*/`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ArgumentFilter {
    /// An argument that holds all of these, in this order, is refused.
    pub contains_in_order: Vec<String>,
    /// The refusal (`{arg}`).
    pub reply: Reply,
    /// A refused command also drops a passive listener or active target set up before it.
    #[serde(default)]
    pub drops_data: bool,
}

/// Host identity.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Identity {
    /// Host name, rendered by `{hostname}`.
    pub hostname: String,
}

/// A `time` crate format description (version 1) and the host's clock offset.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DateFormat {
    /// For example `[weekday repr:short] [month repr:short] [day] [hour]:[minute]:[second] [year]`.
    pub format: String,
    /// Offset from UTC of the host's clock, in minutes.
    #[serde(default)]
    pub utc_offset_minutes: i16,
}

impl DateFormat {
    pub(crate) fn check(&self) -> Result<(), String> {
        check_time_format(&self.format)?;
        offset(self.utc_offset_minutes).ok_or("bad UTC offset")?;
        Ok(())
    }

    /// Renders `now`. Empty if the format is invalid (checked by [`FtpPersona::validate`]).
    pub fn render(&self, now: SystemTime) -> String {
        let secs = match now.duration_since(UNIX_EPOCH) {
            Ok(d) => i64::try_from(d.as_secs()).unwrap_or(0),
            Err(_) => 0,
        };
        format_unix(&self.format, secs, self.utc_offset_minutes).unwrap_or_default()
    }
}

pub(crate) fn offset(minutes: i16) -> Option<time::UtcOffset> {
    time::UtcOffset::from_whole_seconds(i32::from(minutes) * 60).ok()
}

pub(crate) fn check_time_format(f: &str) -> Result<(), String> {
    let items = time::format_description::parse_borrowed::<1>(f)
        .map_err(|e| format!("bad time format {f:?}: {e}"))?;
    time::OffsetDateTime::UNIX_EPOCH
        .format(&items)
        .map_err(|e| format!("time format {f:?} cannot be rendered: {e}"))?;
    Ok(())
}

/// Formats Unix seconds with a `time` format description in the given offset.
pub(crate) fn format_unix(format: &str, secs: i64, offset_minutes: i16) -> Option<String> {
    let items = time::format_description::parse_borrowed::<1>(format).ok()?;
    let dt = time::OffsetDateTime::from_unix_timestamp(secs)
        .ok()?
        .to_offset(offset(offset_minutes)?);
    dt.format(&items).ok()
}

/// Line endings accepted on command lines.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LineEnding {
    /// Only CR LF ends a line; a bare LF is part of the line.
    CrlfOnly,
    /// LF ends a line, with or without a preceding CR.
    LfAccepted,
}

/// Treatment of Telnet sequences (`IAC ...`) on the control connection (RFC 959 §4.1.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TelnetHandling {
    /// Bytes are taken literally; `IAC` is an ordinary byte of the command line.
    Literal,
    /// `IAC IAC` becomes one 0xFF byte, other sequences are removed silently.
    Strip,
    /// As `Strip`, and `WILL`/`DO` offers are refused with `DONT`/`WONT`.
    StripAndRefuse,
    /// `WILL` and `WONT` are answered `DONT`, `DO` and `DONT` are answered `WONT`, `IP` and
    /// `DM` are removed, `IAC IAC` becomes one 0xFF byte and every other byte after `IAC`
    /// stays with it. An option byte missing at the end of a line is the `CR` that ends it.
    Negotiate,
}

/// What happens to input that arrives while a command is being processed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExtraInput {
    /// Pipelined commands are processed in order.
    Process,
    /// Input already received behind a command is discarded after the command is processed
    /// (servers that read one command per receive call).
    Discard,
}

/// When replies are written to the socket.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FlushPolicy {
    /// Each reply is written as soon as it is produced.
    EachReply,
    /// Replies are held while pipelined input remains and written together.
    WhenInputDrained,
}

/// Pipelining behaviour.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PipeliningRules {
    /// Input queued behind a command.
    pub extra_input: ExtraInput,
    /// Reply flushing.
    pub flush: FlushPolicy,
}

/// Control-connection syntax.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WireRules {
    /// Verbs are matched case-insensitively (`user` = `USER`). If false, only upper case.
    pub verbs_case_insensitive: bool,
    /// Line endings accepted.
    pub line_ending: LineEnding,
    /// Line ending of replies and of control-channel listings.
    pub reply_line_ending: ReplyLineEnding,
    /// Telnet sequences on the control connection.
    pub telnet: TelnetHandling,
    /// Several spaces between verb and argument are skipped. If false, the argument starts
    /// after the first space and keeps the others.
    pub skip_extra_spaces: bool,
    /// A tab separates the command from its argument, and a `SITE` sub-command from its
    /// own, as a space does.
    #[serde(default)]
    pub tab_separates: bool,
    /// Trailing spaces and tabs are removed from the argument.
    pub trim_trailing_whitespace: bool,
    /// Pipelining.
    pub pipelining: PipeliningRules,
    /// Every CR before the LF is removed (`NOOP\r\r\n` is `NOOP`). Default: only the CR of
    /// the CR LF terminator.
    #[serde(default)]
    pub strip_trailing_crs: bool,
    /// The product reads its control connection a line at a time, so a close by the server
    /// while input is still unprocessed resets the connection (vsftpd after `GET` and its
    /// blank line). The engine reads in chunks and cannot reset a transport it does not own:
    /// it reports this in [`crate::FtpSummary::reset_connection`].
    #[serde(default)]
    pub unread_input_resets: bool,
    /// `{arg}` and `{user}` in replies end at the first CR or LF of the echoed bytes.
    /// Default: those bytes are dropped and the rest follows.
    #[serde(default)]
    pub echo_stops_at_newline: bool,
    /// Longest value of attacker input substituted into a reply, in bytes (at most
    /// [`crate::MAX_ECHO_LIMIT`]). Absent: [`crate::MAX_ECHO_BYTES`].
    #[serde(default)]
    pub echo_max_bytes: Option<usize>,
    /// A line that begins with a space is answered like an empty one (`replies.empty_line`).
    #[serde(default)]
    pub leading_space_is_empty_line: bool,
    /// The line ends at its first NUL byte, as far as the command and its argument go.
    #[serde(default)]
    pub nul_truncates: bool,
    /// Verbs whose argument keeps its trailing spaces and tabs even with
    /// `trim_trailing_whitespace`.
    #[serde(default)]
    pub untrimmed_verbs: Vec<String>,
}

/// The connection banner.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Greeting {
    /// The 220 banner (single or multi-line).
    pub reply: Reply,
    /// Time before the banner, in milliseconds.
    #[serde(default)]
    pub delay_ms: u64,
}

/// Behaviour for a command line longer than the limit.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub enum OverLongLine {
    /// Read and discard the rest of the line, then send `reply`.
    Reply {
        /// The reply sent.
        reply: Reply,
    },
    /// Keep the first `line_max` bytes, discard the rest, and process what was kept.
    Truncate,
    /// Read the line and drop it without a reply.
    Discard {
        /// A line longer than this closes the connection, also without a reply.
        #[serde(default)]
        close_above: Option<usize>,
    },
    /// Send `reply` if any, then close.
    Disconnect {
        /// The reply sent before closing.
        #[serde(default)]
        reply: Option<Reply>,
    },
}

/// Limits. All are enforced in bounded memory.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Limits {
    /// Longest command line, terminator excluded (see `line_max_includes_terminator`).
    pub line_max: usize,
    /// `line_max` counts the whole line, CR and LF included (servers reading into a fixed
    /// buffer). Default: the terminator is not counted.
    #[serde(default)]
    pub line_max_includes_terminator: bool,
    /// Behaviour for an over-long line.
    pub over_long_line: OverLongLine,
    /// An over-long line is acted on as soon as the limit is exceeded, without waiting for its
    /// end. Only meaningful with `over_long_line: disconnect`. Default: the rest of the line
    /// is read first.
    #[serde(default)]
    pub over_long_line_immediate: bool,
    /// Arguments longer than this are reported as an anomaly (and still processed).
    pub argument_anomaly_len: usize,
    /// Failed logins allowed on one connection. Absent: no limit.
    #[serde(default)]
    pub max_failed_logins: Option<u32>,
    /// Bytes read from the control connection before it is dropped (operational bound).
    pub max_session_input_bytes: u64,
    /// Total connection time in seconds.
    pub max_session_secs: u64,
    /// Seconds a write may take before the connection is dropped.
    pub write_timeout_secs: u64,
    /// Bytes of one upload handed to the upload sink and the filesystem.
    pub max_upload_bytes: u64,
    /// Directory entries read for one listing.
    pub max_listing_entries: usize,
    /// Size of one data-connection read or write.
    pub data_chunk_bytes: usize,
    /// Longest path argument kept; longer paths fail like a missing file.
    pub max_path_bytes: usize,
    /// Once the client no longer takes replies or has closed, how long, in milliseconds, what
    /// it had already sent is still read and recorded. Zero reads nothing more: only what was
    /// already received is recorded.
    #[serde(default = "default_close_grace_ms")]
    pub close_grace_ms: u64,
    /// Bytes read at most from such a client.
    #[serde(default = "default_close_grace_bytes")]
    pub close_grace_bytes: u64,
}

fn default_close_grace_ms() -> u64 {
    2000
}

fn default_close_grace_bytes() -> u64 {
    256 * 1024
}

/// Timeouts, in seconds.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Timeouts {
    /// Waiting for a command (reply: `replies.idle_timeout`).
    pub idle_secs: u64,
    /// Time allowed to complete login, from connection start (reply:
    /// `replies.login_timeout`). Absent: only the idle timeout applies.
    #[serde(default)]
    pub login_secs: Option<u64>,
    /// Waiting for the data connection to be established.
    pub data_connect_secs: u64,
    /// A logged-in session with no data transfer for this long ends
    /// (`replies.no_transfer_timeout`), whatever it sends meanwhile. Absent: no such limit.
    #[serde(default)]
    pub no_transfer_secs: Option<u64>,
    /// A transfer with no progress for this long is aborted.
    pub data_stall_secs: u64,
    /// The stall check runs every `data_stall_secs` from the start of the transfer and fires
    /// when no data moved since the previous check (an alarm that is re-armed while data
    /// flows): a transfer that stops is aborted between one and two periods later. Default:
    /// exactly `data_stall_secs` after the last progress.
    #[serde(default)]
    pub data_stall_periodic: bool,
    /// TLS handshake on the control or data connection.
    pub tls_handshake_secs: u64,
    /// Microseconds between shutting the write side of the control connection (the FIN of
    /// the close) and releasing the socket. Input still unread at release makes the
    /// operating system send a reset, so this is the gap between the FIN and the RST that
    /// follows a close with input pending; a client that reads within the gap sees the FIN
    /// first. The runtime timer may round it up to the next millisecond. Not applied when a
    /// TLS session ends without `close_notify` (the socket is released at once). Default 0:
    /// released at once.
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub close_release_us: u64,
}

fn is_zero_u64(v: &u64) -> bool {
    *v == 0
}

/// Replies not tied to one command.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GeneralReplies {
    /// A verb the product does not know.
    pub unknown_command: Reply,
    /// A standard verb the product does not implement (its block is absent).
    pub not_implemented: Reply,
    /// Malformed argument.
    pub syntax_error: Reply,
    /// Path command without argument. Absent: the empty path follows `paths.empty_argument`.
    #[serde(default)]
    pub missing_argument: Option<Reply>,
    /// Empty command line. Absent: ignored silently.
    #[serde(default)]
    pub empty_line: Option<Reply>,
    /// Operation refused for the principal.
    pub permission_denied: Reply,
    /// Idle timeout. Absent: silent close.
    #[serde(default)]
    pub idle_timeout: Option<Reply>,
    /// Login time exceeded. Absent: silent close.
    #[serde(default)]
    pub login_timeout: Option<Reply>,
    /// Session time limit. Absent: silent close.
    #[serde(default)]
    pub session_limit: Option<Reply>,
    /// `timeouts.no_transfer_secs` passed. Absent: the connection closes without a reply.
    #[serde(default)]
    pub no_transfer_timeout: Option<Reply>,
    /// The caller asked the engine to stop. Absent: silent close.
    #[serde(default)]
    pub shutdown: Option<Reply>,
}

/// What may be done before login.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PreLogin {
    /// Verbs processed normally before login (`USER` and `PASS` always are).
    pub allowed: Vec<String>,
    /// Reply to any other known verb.
    pub reply: Reply,
    /// Reply to unknown verbs before login. Absent: `replies.unknown_command`.
    #[serde(default)]
    pub unknown: Option<Reply>,
    /// Verbs of `allowed` that are allowed only while the control connection is plain text
    /// (e.g. `AUTH`); under TLS they get `reply`.
    #[serde(default)]
    pub plain_only: Vec<String>,
    /// Number of `reply`/`unknown` refusals tolerated before login. The next refusal is
    /// replaced by `too_many`. Absent: no limit.
    #[serde(default)]
    pub max_rejections: Option<u32>,
    /// Reply that replaces the refusal once `max_rejections` is reached (usually closing).
    /// Absent: the connection closes silently.
    #[serde(default)]
    pub too_many: Option<Reply>,
}

/// A random delay range in milliseconds.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DelayRange {
    /// Shortest delay.
    pub min_ms: u64,
    /// Longest delay.
    pub max_ms: u64,
    /// Number of uniform draws averaged (0 or 1: uniform over the range; more concentrate
    /// the delays around the middle, as Linux-PAM's randomised fail delay does with 3).
    /// At most [`DelayRange::MAX_DRAWS`].
    #[serde(default, skip_serializing_if = "is_zero")]
    pub draws: u32,
}

fn is_zero(v: &u32) -> bool {
    *v == 0
}

impl DelayRange {
    /// Largest accepted `draws`.
    pub const MAX_DRAWS: u32 = 16;

    pub(crate) fn pick(&self, env: &dyn rsh_base::Env) -> Duration {
        let span = self.max_ms.saturating_sub(self.min_ms);
        if span == 0 {
            return Duration::from_millis(self.min_ms);
        }
        let draws = self.draws.clamp(1, Self::MAX_DRAWS);
        let mut sum: u128 = 0;
        for _ in 0..draws {
            let r = u64::from_le_bytes(rsh_base::random_array::<8>(env));
            sum = sum.saturating_add(u128::from(r % span.saturating_add(1)));
        }
        let extra = u64::try_from(sum / u128::from(draws)).unwrap_or(span);
        Duration::from_millis(self.min_ms.saturating_add(extra))
    }

    fn check(&self, path: &str) -> Result<(), PersonaError> {
        if self.min_ms > self.max_ms || self.max_ms > 600_000 || self.draws > Self::MAX_DRAWS {
            return Err(perr(
                path,
                "min_ms must not exceed max_ms, max_ms at most 600000, draws at most 16",
            ));
        }
        Ok(())
    }
}

/// USER / PASS.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LoginRules {
    /// Reply to USER (331).
    pub user_ok: Reply,
    /// `{user}` in `user_ok` is the first word of the name given; the whole name is still
    /// the one that logs in.
    #[serde(default)]
    pub user_echo_first_word: bool,
    /// Reply to a successful PASS (230).
    pub logged_in: Reply,
    /// Reply to a failed PASS (530); its `delay_ms` models failed-login slowness.
    pub failed: Reply,
    /// PASS without a preceding USER.
    pub pass_without_user: Reply,
    /// PASS once logged in.
    pub already_logged_in: Reply,
    /// The umask of the session's process, applied to what it creates (`unix_writes`), for
    /// a server without `SITE UMASK` (which has `umask.initial`).
    #[serde(default)]
    pub umask: Option<u32>,
    /// USER once logged in. Absent: USER starts a new login.
    #[serde(default)]
    pub user_after_login: Option<Reply>,
    /// The longest name `USER` takes, in bytes; `user_too_long` answers a longer one.
    #[serde(default)]
    pub max_user_bytes: Option<usize>,
    /// Answer to a name longer than `max_user_bytes`.
    #[serde(default)]
    pub user_too_long: Option<Reply>,
    /// Time spent checking a password, before the verdict.
    pub check_delay: DelayRange,
    /// Reply sent after the failure that reaches `limits.max_failed_logins`, then the
    /// connection closes. Absent: close after the failure reply.
    #[serde(default)]
    pub limit_reply: Option<Reply>,
    /// Home directory of authenticated users, e.g. `/` or `/home/{user}`.
    pub home: Template,
    /// Authenticated users are jailed in their home (it becomes `/`).
    pub chroot: bool,
    /// Reply when the home does not exist (usually closing). Absent: `/` is used.
    #[serde(default)]
    pub missing_home: Option<Reply>,
    /// Authenticated users may change the filesystem (in their private overlay).
    pub writable: bool,
    /// Extra time before a failed-login reply, on top of `check_delay`. Absent: none.
    #[serde(default)]
    pub failed_delay: Option<DelayRange>,
    /// Reply to `USER` without an argument; no user is kept, so a following `PASS` gets
    /// `pass_without_user`. Absent: `replies.missing_argument` or `replies.syntax_error`.
    #[serde(default)]
    pub user_without_argument: Option<Reply>,
    /// Reply to `USER` naming the logged-in user again (exact bytes); the session stays
    /// logged in. Absent: `user_after_login` applies.
    #[serde(default)]
    pub same_user_after_login: Option<Reply>,
    /// Absent: every refusal waits `failed_delay`.
    #[serde(default)]
    pub account_check: Option<AccountCheck>,
}

/// What a server that authenticates against system accounts does with names it has no
/// account for. Both files are read from the virtual filesystem.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccountCheck {
    /// `passwd(5)` file: a failed login for a name it does not list is answered without
    /// `failed_delay` (there is no password to check).
    pub accounts_file: String,
    /// One name per line (`#` comments): these are refused whatever the policy says, and
    /// without `failed_delay`.
    #[serde(default)]
    pub denied_file: Option<String>,
}

/// Password rule for anonymous login.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AnonymousPassword {
    /// Anything, including an empty password.
    Any,
    /// Anything not empty.
    NonEmpty,
    /// Must contain `@`.
    EmailLike,
}

/// Anonymous login.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AnonymousRules {
    /// User names that mean anonymous, compared case-insensitively.
    pub usernames: Vec<String>,
    /// Reply to USER with an anonymous name.
    pub user_ok: Reply,
    /// Password rule.
    pub password: AnonymousPassword,
    /// Reply when the password breaks the rule.
    pub bad_password: Reply,
    /// Reply to a successful anonymous login.
    pub logged_in: Reply,
    /// Principal reported for anonymous sessions.
    pub principal: String,
    /// Directory the anonymous user is jailed in (it becomes `/`).
    pub root: String,
    /// Directories (as seen by the anonymous user) where STOR is allowed.
    #[serde(default)]
    pub upload_dirs: Vec<String>,
    /// The anonymous user may also create, delete and rename.
    pub writable: bool,
}

/// What happens to plain-text bytes pipelined after `AUTH TLS`, before the handshake.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AfterAuthInput {
    /// Discard them (correct behaviour).
    Discard,
    /// Process them after the handshake as if received over TLS (command injection class).
    Process,
}

/// The replies to bytes that are no TLS record where the hello was due (`tls.bad_hello`),
/// sent in plain text before the connection closes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BadHello {
    /// Any such bytes.
    pub reply: Reply,
    /// The start of an HTTP request (`GET`, `POST`, `HEAD`, `PUT`). Absent: `reply`.
    #[serde(default)]
    pub http: Option<Reply>,
    /// The start of a `CONNECT` request. Absent: `reply`.
    #[serde(default)]
    pub proxy: Option<Reply>,
}

/// Explicit TLS (RFC 4217).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TlsRules {
    /// Accepted `AUTH` arguments, upper case (`TLS`, `TLS-C`, `SSL`, `TLS-P`).
    pub mechanisms: Vec<String>,
    /// `AUTH` accepted (234), sent before the handshake.
    pub auth_ok: Reply,
    /// Unknown `AUTH` argument.
    pub auth_unknown: Reply,
    /// `AUTH` when TLS is already active.
    pub already_active: Reply,
    /// `AUTH` when the caller provides no TLS upgrader.
    pub unavailable: Reply,
    /// `PBSZ` accepted.
    pub pbsz_ok: Reply,
    /// `PBSZ` before TLS.
    pub pbsz_before_auth: Reply,
    /// `PROT C` accepted.
    pub prot_clear: Reply,
    /// `PROT P` accepted.
    pub prot_private: Reply,
    /// `PROT S` or `PROT E`.
    pub prot_unsupported: Reply,
    /// Any other `PROT` argument.
    pub prot_unknown: Reply,
    /// `PROT` without an argument under TLS. Absent: `prot_unknown`.
    #[serde(default)]
    pub prot_missing: Option<Reply>,
    /// `PBSZ` without an argument under TLS. Absent: `pbsz_ok`.
    #[serde(default)]
    pub pbsz_missing: Option<Reply>,
    /// `PROT` before `PBSZ` (or before TLS).
    pub prot_before_pbsz: Reply,
    /// Non-anonymous USER/PASS require TLS first.
    pub require_before_login: bool,
    /// Anonymous logins are exempt from `require_before_login`.
    pub anonymous_exempt: bool,
    /// Reply to USER when TLS is required and not active.
    pub login_requires_tls: Reply,
    /// Data connections require `PROT P`.
    pub require_private_data: bool,
    /// Reply to a transfer when `PROT P` is required and not set.
    pub data_requires_private: Reply,
    /// Reply when the data-connection handshake fails.
    pub data_tls_failed: Reply,
    /// `CCC`. Absent: not implemented. The engine never downgrades the stream.
    #[serde(default)]
    pub ccc: Option<Reply>,
    /// Plain-text bytes pipelined after `AUTH`.
    pub pipelined_after_auth: AfterAuthInput,
    /// What a client is told that sends something else than a TLS record after `AUTH`.
    /// Absent: it is left to the TLS library, which closes.
    #[serde(default)]
    pub bad_hello: Option<Box<BadHello>>,
    /// A connection that is TLS from the start (implicit FTPS) starts with `PROT P`.
    pub implicit_private: bool,
    /// `AUTH SSL` implies `PROT P` (some legacy products).
    pub ssl_implies_private: bool,
    /// Further `AUTH` mechanisms (upper case) that imply `PROT P`, e.g. `TLS-P`.
    #[serde(default)]
    pub private_mechanisms: Vec<String>,
    /// `PROT` needs a `PBSZ` first. Default: true. If false, `PROT` only needs TLS.
    #[serde(default = "yes")]
    pub prot_requires_pbsz: bool,
    /// Reply to `AUTH` once logged in. Absent: `AUTH` is processed.
    #[serde(default)]
    pub auth_after_login: Option<Reply>,
    /// User names (compared case-insensitively) refused by `USER` while TLS is active; the
    /// user is forgotten. Absent: none.
    #[serde(default)]
    pub refused_users: Option<RefusedUsers>,
    /// A TLS-protected control connection ends with a TLS `close_notify`. Default: true.
    #[serde(default = "yes")]
    pub close_notify: bool,
    /// When the data-connection handshake fails, the control connection closes without a
    /// reply instead of sending `data_tls_failed`.
    #[serde(default)]
    pub data_tls_failed_close: bool,
    /// The data-connection handshake starts after the preliminary reply (`150`), once the
    /// connection is accepted, instead of before it.
    #[serde(default)]
    pub data_handshake_after_mark: bool,
    /// Reply to a data-connection handshake that completed without resuming an earlier
    /// session (the data connection is closed first). Needs a caller that reports resumption
    /// ([`crate::FtpHandler::data_tls_upgrader`]); `None` accepts any handshake.
    #[serde(default)]
    pub data_not_resumed: Option<Reply>,
    /// `CCC` on a plain control connection. Absent: `ccc`.
    #[serde(default)]
    pub ccc_without_tls: Option<Reply>,
    /// `PBSZ` with a size other than 0. Absent: `pbsz_ok`.
    #[serde(default)]
    pub pbsz_nonzero: Option<Reply>,
}

/// User names refused under TLS.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RefusedUsers {
    /// The names, compared ASCII-case-insensitively.
    pub names: Vec<String>,
    /// The reply to `USER`.
    pub reply: Reply,
}

/// How an empty path argument is understood.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EmptyArgument {
    /// The current directory.
    CurrentDirectory,
    /// No such file.
    Invalid,
}

/// What `..` above the root does.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DotDotAboveRoot {
    /// Stays at the root (most servers).
    Clamp,
    /// The path does not exist.
    Fail,
}

/// Path syntax.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PathRules {
    /// `\` separates components as well as `/`.
    pub backslash_separator: bool,
    /// Empty path argument.
    pub empty_argument: EmptyArgument,
    /// `..` above the root.
    pub dotdot_above_root: DotDotAboveRoot,
    /// A path that is `~` or starts with `~/` starts at the user's home directory.
    #[serde(default)]
    pub tilde_home: bool,
    /// How `~` behaves beyond that. Only meaningful with `tilde_home`.
    #[serde(default)]
    pub tilde: TildeRules,
}

/// Details of `~` expansion (`paths.tilde_home`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TildeRules {
    /// `~name` and `~name/...` start at that user's home directory, when `name` is listed
    /// here (name to absolute path). Empty: `~name` is an ordinary file name.
    #[serde(default)]
    pub users: BTreeMap<String, String>,
    /// Verbs that take `~` as an ordinary file name.
    #[serde(default)]
    pub ignored_by: Vec<String>,
    /// The verbs that expand `~name` when nothing follows the name; the others take it as
    /// an ordinary file name (`~name/...` is expanded by all). Absent: every verb.
    #[serde(default)]
    pub bare_user_expanded_by: Option<Vec<String>>,
    /// The argument is rewritten before the command runs, so replies name the expanded path.
    #[serde(default)]
    pub rewrites_argument: bool,
}

/// Sort order of listings.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SortOrder {
    /// By name, byte order.
    Name,
    /// By name, ASCII case ignored.
    NameCaseInsensitive,
    /// Directories first, then by name.
    DirsFirst,
    /// As the filesystem returns them.
    Stored,
}

/// When hidden (dot) files are listed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HiddenFiles {
    /// Never.
    Never,
    /// With `-a` (or `-A`).
    WithAllFlag,
    /// Always.
    Always,
}

/// How `LIST -la`-style arguments are understood.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ListFlags {
    /// Leading `-xyz` words are options (`a`, `A`, `d` understood, others ignored).
    Honour,
    /// Leading `-xyz` words are removed and ignored.
    Ignore,
    /// The whole argument is a path.
    AsPath,
}

/// Long-listing layout (`LIST`, `STAT <path>`) and `NLST`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ListingRules {
    /// Layout of one long-listing line, e.g.
    /// `{mode} {nlink:>4} {owner:<8} {group:<8} {size:>8} {mtime} {name}{link}`.
    pub line: LineFormat,
    /// `{mtime}` for recent files (`time` format description).
    pub recent_date: String,
    /// `{mtime}` for old files.
    pub old_date: String,
    /// A file is recent when modified less than this long ago...
    pub recent_window_secs: u64,
    /// ...and not more than this far in the future.
    pub future_tolerance_secs: u64,
    /// Offset of the host's clock for listing dates, in minutes.
    pub utc_offset_minutes: i16,
    /// Line ending of listing lines on the data connection.
    pub line_ending: ReplyLineEnding,
    /// Sort order.
    pub sort: SortOrder,
    /// Dot files.
    pub hidden: HiddenFiles,
    /// With `-a`, `.` and `..` are listed first.
    pub dot_entries: bool,
    /// Option words.
    pub flags: ListFlags,
    /// First line of a directory listing, e.g. `total {size}` where `{size}` is the sum of
    /// entry sizes in 1024-byte blocks. Absent: none.
    #[serde(default)]
    pub total_line: Option<Template>,
    /// `{size_or_dir}` for a directory (e.g. `<DIR>`).
    pub dir_size_text: String,
    /// Separator between a link's name and its target in `{link}`, e.g. ` -> `.
    pub link_arrow: String,
    /// Reply to `LIST`/`NLST` of a missing path. Absent: an empty listing.
    #[serde(default)]
    pub missing: Option<Reply>,
    /// `NLST dir` prefixes names with the argument (`dir/name`).
    pub nlst_prefix: bool,
    /// How the argument of `LIST`, `NLST` and `STAT <path>` is understood. Default: `path`.
    #[serde(default)]
    pub argument: ListArgument,
    /// Option letters honoured by `flags: honour` (among `a`, `A`, `d`, `r`, `t`, `F`,
    /// `l`). Absent: `a`, `A` and `d`.
    #[serde(default)]
    pub honoured_flags: Option<String>,
    /// `.` and `..` (listed with `-a` when `dot_entries` is set) are sorted with the other
    /// entries instead of coming first.
    #[serde(default)]
    pub dot_entries_sorted: bool,
    /// With `argument: directory_or_filter`, a filter starting with `.` implies `-a`.
    #[serde(default)]
    pub dot_filter_implies_all: bool,
    /// Marks appended by `-F`. Absent: none.
    #[serde(default)]
    pub classify: Option<ClassifyMarks>,
    /// Completion reply of a listing whose directory cannot be opened (missing or not
    /// readable), with `argument: directory_or_filter`. Absent: the usual completion.
    #[serde(default)]
    pub unreadable: Option<Reply>,
    /// With `argument: path`, an operand whose last component holds `*` or `?` (or `{a,b}`
    /// with `braces`) is a pattern over the entries of its directory. Absent: the operand is
    /// an ordinary path, wildcards included.
    #[serde(default)]
    pub glob: Option<GlobRules>,
    /// With `argument: path`, `LIST` of a path that cannot be listed opens the data
    /// connection, sends nothing and completes with this reply. Absent: `missing`.
    #[serde(default)]
    pub missing_after_data: Option<Reply>,
    /// `-R` lists subdirectories too (`argument: path`).
    #[serde(default)]
    pub recursive: bool,
    /// A directory without read permission lists as empty rather than as missing.
    #[serde(default)]
    pub unreadable_is_empty: bool,
    /// `NLST` follows the filesystem's own order (`readdir`), `.` and `..` included with
    /// `-a`. Default: `sort`.
    #[serde(default)]
    pub nlst_directory_order: bool,
    /// `-A` leaves out `.` and `..`, which `-a` shows.
    #[serde(default)]
    pub almost_all_without_dots: bool,
    /// How `-h` writes sizes (`h` must be in `honoured_flags`).
    #[serde(default)]
    pub human_sizes: Option<HumanSizes>,
    /// A symbolic link given to `LIST` is followed only when its target, read from the
    /// working directory, is a directory; otherwise the link itself is listed.
    #[serde(default)]
    pub link_argument_from_cwd: bool,
    /// `LIST -R .` heads its subdirectories like `LIST -R`, without `./`.
    #[serde(default)]
    pub recursive_dot_is_bare: bool,
    /// `NLST` of a directory leaves out a link that leads nowhere.
    #[serde(default)]
    pub nlst_skips_dangling_links: bool,
    /// `NLST` names carry no `./`: a leading `./` is dropped from the prefix and `.` adds
    /// none.
    #[serde(default)]
    pub nlst_drops_dot_slash: bool,
    /// `NLST -d` lists what is in the directory all the same.
    #[serde(default)]
    pub nlst_ignores_directory_flag: bool,
    /// `LIST` of one name that begins with a dot shows nothing without `-a`.
    #[serde(default)]
    pub hidden_names_need_all: bool,
}

/// Sizes written the short way (`LIST -h`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HumanSizes {
    /// Sizes below this are written as plain integers.
    pub integer_below: u64,
    /// The unit of each power of 1024, from the first (`""`), one decimal each.
    pub units: Vec<String>,
}

/// Wildcard operands of `LIST` and `NLST` (`argument: path`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GlobRules {
    /// `{a,b}` alternatives are recognised.
    #[serde(default)]
    pub braces: bool,
    /// A matching directory lists its entries (as `ls *` does) instead of itself.
    #[serde(default)]
    pub expand_directories: bool,
    /// Reply when nothing matches. Absent: `missing`, or an empty listing (always an empty
    /// listing for `LIST` when `missing_after_data` is set).
    #[serde(default)]
    pub no_match: Option<Reply>,
    /// `[a-z]` and `[!a]` classes are recognised. Default: `[` is an ordinary byte.
    #[serde(default)]
    pub brackets: bool,
    /// A wildcard matches a name that begins with a dot only when the pattern begins with
    /// one, even with `-a` (`fnmatch` with `FNM_PERIOD`).
    #[serde(default)]
    pub dot_files_need_dot: bool,
    /// Directory components may hold wildcards (`rep*/x`).
    #[serde(default)]
    pub directories: bool,
    /// Reply of `NLST` when nothing matches. Absent: `no_match`.
    #[serde(default)]
    pub nlst_no_match: Option<Reply>,
    /// A pattern of `NLST` that begins with a dot matches dot files (`.*`), and `.` and `..`
    /// with them.
    #[serde(default)]
    pub nlst_dot_patterns: bool,
    /// A backslash takes the following `*`, `?` or `[` literally: a pattern with none left is
    /// an ordinary name.
    #[serde(default)]
    pub backslash_escapes: bool,
    /// `NLST` names its matches last first, as the directory gives them.
    #[serde(default)]
    pub nlst_reverse_order: bool,
}

/// How a listing argument is understood.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ListArgument {
    /// Option words (per `flags`), then a path: a directory lists its entries, a file lists
    /// itself, anything else is missing.
    #[default]
    Path,
    /// One option word, only when the argument starts with `-` (the rest, after one space,
    /// is the operand). The operand is a directory to list; if it cannot be opened, it is a
    /// directory (the part before its last `/`, the current directory without `/`) and a
    /// glob filter (`*`, `?`, `{a,b}`) on the entry names (the part after it).
    DirectoryOrFilter,
}

/// Marks appended to names by `-F`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClassifyMarks {
    /// Directory, in long listings.
    #[serde(default)]
    pub long_dir: String,
    /// Symbolic link, in long listings (after the target).
    #[serde(default)]
    pub long_symlink: String,
    /// Directory, in name lists.
    #[serde(default)]
    pub name_dir: String,
    /// Symbolic link, in name lists.
    #[serde(default)]
    pub name_symlink: String,
}

/// An MLST fact the engine can produce (RFC 3659 §7).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Fact {
    /// `type`.
    #[serde(rename = "type")]
    Type,
    /// `size`.
    #[serde(rename = "size")]
    Size,
    /// `modify`.
    #[serde(rename = "modify")]
    Modify,
    /// `perm`.
    #[serde(rename = "perm")]
    Perm,
    /// `unique`.
    #[serde(rename = "unique")]
    Unique,
    /// `UNIX.mode`.
    #[serde(rename = "unix.mode")]
    UnixMode,
    /// `UNIX.owner`.
    #[serde(rename = "unix.owner")]
    UnixOwner,
    /// `UNIX.group`.
    #[serde(rename = "unix.group")]
    UnixGroup,
    /// `UNIX.uid`.
    #[serde(rename = "unix.uid")]
    UnixUid,
    /// `UNIX.gid`.
    #[serde(rename = "unix.gid")]
    UnixGid,
}

/// One fact, its spelling and whether it is on by default.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FactSpec {
    /// Which fact.
    pub fact: Fact,
    /// Name as written by the product (`type`, `Type`, `UNIX.mode`).
    pub name: String,
    /// Enabled before any `OPTS MLST`.
    pub default: bool,
}

/// Values of the `type` fact.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TypeValues {
    /// Regular file.
    pub file: String,
    /// Directory.
    pub dir: String,
    /// The listed directory itself.
    pub cdir: String,
    /// Its parent.
    pub pdir: String,
    /// Symbolic link.
    pub link: String,
}

/// Values of the `perm` fact.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PermValues {
    /// File, read-only session.
    pub file: String,
    /// File, writable session.
    pub file_writable: String,
    /// Directory, read-only session.
    pub dir: String,
    /// Directory, writable session.
    pub dir_writable: String,
    /// File the session may not read (nor write). Absent: `file`.
    #[serde(default)]
    pub file_unreadable: Option<String>,
    /// Directory the session may not read (nor write). Absent: `dir`.
    #[serde(default)]
    pub dir_unreadable: Option<String>,
}

/// Path shown by MLST.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MlstPath {
    /// The resolved absolute path.
    Absolute,
    /// The argument as given (the current directory's path when absent).
    AsGiven,
}

/// `MLST` and `MLSD` (RFC 3659).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MlstRules {
    /// A symbolic link is listed as one: its own size, time, mode and owner, the `unique`
    /// and permissions of what it leads to, and `MLST` names that. `MLSD` leaves out a link
    /// that leads nowhere and `MLST` refuses it.
    #[serde(default)]
    pub links_as_links: bool,
    /// Available facts, in output order.
    pub facts: Vec<FactSpec>,
    /// `type` values.
    pub type_values: TypeValues,
    /// `modify` format (`time` format description, UTC).
    pub modify_format: String,
    /// `perm` values.
    pub perm: PermValues,
    /// `MLSD` lists the directory itself first (`type=cdir`).
    pub mlsd_cdir: bool,
    /// `MLSD` lists the parent (`type=pdir`).
    pub mlsd_pdir: bool,
    /// Code of the `MLST` reply (250).
    pub mlst_code: u16,
    /// Text of its first line.
    pub mlst_first: Template,
    /// Text of its last line.
    pub mlst_last: Template,
    /// Path shown on the fact line.
    pub mlst_path: MlstPath,
    /// `MLST`/`MLSD` of a missing path.
    pub not_found: Reply,
    /// `MLSD` of a file.
    pub mlsd_not_dir: Reply,
    /// `MLSD` transfer replies.
    pub mlsd: TransferReplies,
    /// `OPTS MLST` accepted (`{facts}`).
    pub opts_ok: Reply,
    /// `OPTS MLST` takes only the facts that end with `;`.
    #[serde(default)]
    pub opts_facts_terminated: bool,
    /// `OPTS MLST` that leaves no fact enabled. Absent: `opts_ok`.
    #[serde(default)]
    pub opts_ok_none: Option<Reply>,
    /// `MLSD` of a path that cannot be listed. Absent: `not_found`.
    #[serde(default)]
    pub mlsd_not_found: Option<Reply>,
    /// `MLSD` follows the filesystem's own order, `.` and `..` where `readdir` puts them.
    #[serde(default)]
    pub directory_order: bool,
    /// `unique` is written `<device>U<inode>` in upper-case hexadecimal with this device
    /// number (the inode is derived from the path). Absent: 16 hexadecimal digits.
    #[serde(default)]
    pub unique_device: Option<u32>,
    /// `UNIX.ownername` and `UNIX.groupname` are the session user's name for every node.
    #[serde(default)]
    pub session_user_names: bool,
    /// `UNIX.mode` is `0` and the octal mode (C `0%o`). Default: four digits.
    #[serde(default)]
    pub mode_leading_zero: bool,
    /// `OPTS MLST` answers the facts in the client's order: each `;`-terminated name the
    /// server has, repeated as often as given. Default: the server's order.
    #[serde(default)]
    pub opts_in_client_order: bool,
    /// `OPTS MLST` with more than one word after it. Absent: the extra words are ignored.
    #[serde(default)]
    pub opts_extra_words: Option<Reply>,
}

/// Address announced in passive replies.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Announce {
    /// The decoy address the client connected to.
    ControlLocal,
    /// The address the caller's listener reports.
    Listener,
    /// A fixed address (NAT setups, misconfigured devices that leak an internal address).
    Fixed {
        /// The address.
        address: IpAddr,
    },
}

/// Port range a passive listener should use.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PortRange {
    /// Lowest port.
    pub min: u16,
    /// Highest port.
    pub max: u16,
}

/// `PASV` and `EPSV` (RFC 959, RFC 2428).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PassiveRules {
    /// `PASV` reply (`{pasv}`). Absent: not implemented.
    #[serde(default)]
    pub pasv: Option<Reply>,
    /// `EPSV` reply (`{port}`). Absent: not implemented.
    #[serde(default)]
    pub epsv: Option<Reply>,
    /// Announced address.
    pub announce: Announce,
    /// Port range passed to the caller's provider. Absent: any port.
    #[serde(default)]
    pub port_range: Option<PortRange>,
    /// `PASV` on an IPv6 control connection.
    pub pasv_on_ipv6: Reply,
    /// `EPSV`/`EPRT` with a protocol the connection does not use.
    pub epsv_bad_protocol: Reply,
    /// `EPSV ALL` accepted.
    pub epsv_all: Reply,
    /// `PORT`, `PASV` or `EPRT` after `EPSV ALL`.
    pub after_epsv_all: Reply,
    /// The provider could not open a listener.
    pub unavailable: Reply,
    /// Data connections must come from the control connection's peer address.
    pub check_peer: bool,
    /// Reply when another address connected (the transfer fails).
    pub bad_peer: Reply,
    /// `EPSV` with an argument that is neither a number nor `ALL`. Absent:
    /// `replies.syntax_error`.
    #[serde(default)]
    pub epsv_bad_argument: Option<Reply>,
    /// `EPSV` with more than one word is a plain `EPSV`, and a signed number is a protocol
    /// number (a wrong one). Otherwise such an argument is a bad one.
    #[serde(default)]
    pub epsv_ignores_extra_words: bool,
    /// `EPRT` stays allowed after `EPSV ALL` (only `PASV` and `PORT` get `after_epsv_all`).
    #[serde(default)]
    pub epsv_all_allows_eprt: bool,
    /// A connection to the passive port from another address than the control
    /// connection's (with `check_peer`). Default: the transfer fails with `bad_peer`.
    #[serde(default)]
    pub foreign_peers: ForeignPeers,
}

/// What a passive listener does with a connection from a foreign address.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub enum ForeignPeers {
    /// The transfer fails with `passive.bad_peer`.
    #[default]
    Refuse,
    /// The connection is closed and the listener waits on for the client, within
    /// `timeouts.data_connect_secs`, closing at most `max` foreign connections.
    Skip {
        /// Foreign connections closed before the transfer fails with `bad_peer`.
        max: u32,
    },
}

/// `PORT` and `EPRT`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActiveRules {
    /// `PORT` accepted. Absent: not implemented.
    #[serde(default)]
    pub port: Option<Reply>,
    /// `EPRT` accepted. Absent: not implemented.
    #[serde(default)]
    pub eprt: Option<Reply>,
    /// Malformed `PORT`/`EPRT` argument.
    pub bad_syntax: Reply,
    /// `EPRT` with an unsupported protocol number.
    pub eprt_bad_protocol: Reply,
    /// Reply when the target address is not the client's own (bounce protection at command
    /// time). Absent: the command is accepted (the provider still decides at transfer time).
    #[serde(default)]
    pub refuse_foreign: Option<Reply>,
    /// Reply when the target port is below 1024. Absent: accepted.
    #[serde(default)]
    pub refuse_privileged: Option<Reply>,
    /// `PORT` and `EPRT` discard any pending `PASV`/`PORT` setup before parsing their
    /// argument, so a refused one leaves no data connection prepared.
    #[serde(default)]
    pub clear_setup_first: bool,
    /// How `EPRT` arguments are parsed. Default: `strict`.
    #[serde(default)]
    pub eprt_parse: EprtParse,
    /// Malformed `EPRT` argument. Absent: `bad_syntax`.
    #[serde(default)]
    pub eprt_bad_syntax: Option<Reply>,
    /// `EPRT` refused by `refuse_foreign` or `refuse_privileged`. Absent: those replies.
    #[serde(default)]
    pub eprt_refused: Option<Reply>,
    /// `PORT` or `EPRT` after `EPSV ALL`. Absent: `passive.after_epsv_all`.
    #[serde(default)]
    pub after_epsv_all: Option<Reply>,
    /// `EPRT` after `EPSV ALL`, where it differs from `PORT`. Absent: `after_epsv_all`.
    #[serde(default)]
    pub eprt_after_epsv_all: Option<Reply>,
    /// `PORT` naming port 0, checked before the address. Absent: port 0 is one below 1024.
    #[serde(default)]
    pub port_zero: Option<Reply>,
}

/// `EPRT` argument parsing.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EprtParse {
    /// RFC 2428: any delimiter, exactly four fields, protocol 1 or 2, a valid address and a
    /// port from 1 to 65535.
    #[default]
    Strict,
    /// `|` only, checked field by field: anything before the first `|` is a syntax error;
    /// the protocol is read like C `atoi` (an empty argument is a protocol error); the IPv4
    /// address is four decimal numbers; the port is `atoi` of a non-empty field up to
    /// 65535; the trailing `|` is optional.
    Lenient,
    /// The first byte is the delimiter and the protocol, read like `atoi`, must be 1 before
    /// anything else is looked at. The address is four decimal numbers. The port is digits
    /// only and closed by the delimiter; it counts modulo 65536 (none is 0), and what
    /// follows the delimiter is ignored.
    ProtocolFirst,
}

/// Replies around one kind of transfer.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TransferReplies {
    /// Preliminary reply in TYPE A (150).
    pub opening_ascii: Reply,
    /// Preliminary reply in TYPE I (150).
    pub opening_binary: Reply,
    /// Completion (226).
    pub complete: Reply,
    /// Preliminary reply used instead of the opening reply when the data connection is
    /// established before the preliminary reply (`transfer.mark_before_connect: false`),
    /// e.g. a 125. Absent: the opening reply.
    #[serde(default)]
    pub already_open: Option<Reply>,
    /// The opening replies used when one byte is left to send. Absent: the usual ones.
    #[serde(default)]
    pub one_byte: Option<Box<Openings>>,
    /// The opening replies used when nothing is left to send. Absent: the usual ones.
    #[serde(default)]
    pub no_bytes: Option<Box<Openings>>,
}

/// The preliminary replies of a download of a particular length.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Openings {
    /// In TYPE A.
    pub opening_ascii: Reply,
    /// In TYPE I.
    pub opening_binary: Reply,
}

/// What happens to an upload above `limits.max_upload_bytes`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub enum OverCap {
    /// Keep reading (and discarding) to the end, then complete normally.
    Truncate,
    /// Stop the transfer and send `reply`.
    Abort {
        /// The reply sent.
        reply: Reply,
    },
}

/// ASCII-mode conversion of downloads.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AsciiDownload {
    /// Every LF not preceded by CR is sent as CR LF.
    LfToCrlf,
    /// Bytes are sent unchanged.
    None,
}

/// ASCII-mode conversion of uploads.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AsciiUpload {
    /// CR LF is stored as LF.
    CrlfToLf,
    /// Bytes are stored unchanged.
    None,
}

/// Data transfers.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TransferRules {
    /// `LIST`.
    pub list: TransferReplies,
    /// `NLST`. Absent: same replies as `LIST`.
    #[serde(default)]
    pub nlst: Option<TransferReplies>,
    /// `RETR`.
    pub retr: TransferReplies,
    /// `STOR`.
    pub stor: TransferReplies,
    /// `APPE`. Absent: not implemented.
    #[serde(default)]
    pub appe: Option<TransferReplies>,
    /// A refused `RETR`, `STOR`, `APPE`, `STOU`, `NLST` or `LIST` closes a passive data
    /// connection that waits (ProFTPD); the next transfer command without a new `PASV` is
    /// answered as if it worked and moves nothing. Default: the connection is kept.
    #[serde(default)]
    pub refusal_closes_data: bool,
    /// `STOU`. Absent: not implemented.
    #[serde(default)]
    pub stou: Option<TransferReplies>,
    /// Name given to a `STOU` file.
    pub stou_name: Template,
    /// How `STOU` uses its argument and avoids existing names. Absent: `stou_name` as is.
    #[serde(default)]
    pub stou_naming: Option<StouNaming>,
    /// The preliminary reply is sent before the data connection is accepted or opened.
    pub mark_before_connect: bool,
    /// Transfer without `PORT`/`PASV` first.
    pub no_data_connection: Reply,
    /// The data connection could not be established.
    pub cant_open: Reply,
    /// The data connection broke during the transfer.
    pub aborted: Reply,
    /// The data connection of an upload broke. Absent: `aborted`.
    #[serde(default)]
    pub upload_aborted: Option<Reply>,
    /// `RETR` of a missing file.
    pub not_found: Reply,
    /// `RETR` of a file the session may not read. Absent: `not_found`.
    #[serde(default)]
    pub denied: Option<Reply>,
    /// `APPE`, or `STOR` after `REST`, over an existing file is refused with this.
    #[serde(default)]
    pub append_restart_denied: Option<Reply>,
    /// `STOR` or `APPE` of a name that is a directory. Absent: the upload is refused like
    /// any other that cannot open its file.
    #[serde(default)]
    pub upload_onto_directory: Option<Reply>,
    /// `RETR` in `TYPE A` after a `REST` with an offset above 0, refused before the file is
    /// looked at. Absent: the offset applies.
    #[serde(default)]
    pub ascii_resume_refused: Option<Reply>,
    /// An offset past the end of the file (`{arg}`), for `RETR`, `STOR` and `APPE` (a file
    /// that does not exist has no bytes). `STOR` and `APPE` leave an empty file behind.
    /// Absent: the offset is taken as it is.
    #[serde(default)]
    pub restart_beyond_end: Option<Reply>,
    /// `STOU` after a `REST` with an offset above 0. Absent: the offset is ignored.
    #[serde(default)]
    pub stou_after_restart: Option<Reply>,
    /// The replies of a download with nothing left to send (the offset is at the end, or the
    /// file is empty). Absent: `retr`.
    #[serde(default)]
    pub retr_nothing_left: Option<TransferReplies>,
    /// A data connection that never comes ends the session without a reply.
    #[serde(default)]
    pub connect_timeout_closes: bool,
    /// `RETR` of a directory. Absent: `not_found`.
    #[serde(default)]
    pub is_directory: Option<Reply>,
    /// Upload refused (permission or filesystem error).
    pub upload_denied: Reply,
    /// Upload above the cap.
    pub over_cap: OverCap,
    /// ASCII downloads.
    pub ascii_download: AsciiDownload,
    /// ASCII uploads.
    pub ascii_upload: AsciiUpload,
    /// `STOR` after `REST` writes over the file from that offset and keeps what follows the
    /// uploaded bytes. Default: the file ends with them.
    #[serde(default)]
    pub rest_stor_keeps_tail: bool,
    /// The control connection is read during a transfer so that `ABOR` interrupts it.
    /// Default: true. If false, commands wait until the transfer ends.
    #[serde(default = "yes")]
    pub watch_abor: bool,
    /// Reply when the stall timeout fires (`close: true` to end the session). Absent:
    /// `aborted`.
    #[serde(default)]
    pub stall_reply: Option<Reply>,
    /// After the last byte of a download or listing, wait up to this long for the client to
    /// close the data connection before the completion reply (0: reply at once). At most
    /// [`MAX_LINGER_SECS`].
    #[serde(default)]
    pub linger_secs: u64,
    /// The server runs the commands that arrive while it moves data. Absent: they wait until
    /// the transfer ends (`ABOR` and `STAT` as `watch_abor` and
    /// `commands.stat.during_transfer` say).
    #[serde(default)]
    pub during: Option<DuringTransfer>,
}

/// The longest `transfer.linger_secs`.
pub const MAX_LINGER_SECS: u64 = 600;

/// Commands that arrive during a transfer, for a server that serves them then and there.
///
/// Such a server looks at the control connection as data moves: between writes of a download,
/// and after each chunk of an upload. It applies to downloads and uploads; commands sent while a listing goes out wait for its
/// end. Every command not named here is run as usual, `ABOR` aborts (with
/// `transfer.watch_abor`) and `STAT` without argument uses `commands.stat.during_transfer` or
/// `during_upload`. A command that would start a second transfer, `AUTH` and `CCC` are never
/// run: they get their entry of `replies`, or `refused`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DuringTransfer {
    /// A plain `TYPE I` download is not watched: the server hands it to the kernel, and reads
    /// the next command when it is done.
    #[serde(default)]
    pub not_plain_binary_downloads: bool,
    /// Verbs refused with `refused`.
    #[serde(default)]
    pub refuse: Vec<String>,
    /// The refusal (`{command}`: the verb).
    pub refused: Reply,
    /// Verbs that are answered with a reply of their own instead of being run.
    #[serde(default)]
    pub replies: BTreeMap<String, Reply>,
    /// The two replies to an `ABOR` that interrupts a download over a protected data
    /// connection, in this order. Absent: those of `commands.abor`.
    #[serde(default)]
    pub abort_protected: Option<AbortPair>,
}

/// Two replies to one `ABOR`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AbortPair {
    /// Sent first.
    pub first: Reply,
    /// Sent second.
    pub then: Reply,
}

/// `STOU` naming.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StouNaming {
    /// An argument is resolved as a path (as for `STOR`) and names the file instead of
    /// `stou_name`.
    #[serde(default)]
    pub use_argument: bool,
    /// Appended when the name exists; `{n}` is replaced by 1, 2, … (for example `.{n}`).
    pub collision_suffix: String,
    /// The `stou_name` is never used as it is: the first file already gets suffix 1. A name
    /// given as argument is used as it is when free.
    #[serde(default)]
    pub suffix_default: bool,
    /// Names tried, the first one included, before `upload_denied` (1 to 1000).
    pub max_tries: u32,
}

/// `FEAT`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FeatReplies {
    /// Before TLS.
    pub plain: Reply,
    /// After TLS. Absent: `plain`.
    #[serde(default)]
    pub tls: Option<Reply>,
}

/// `HELP`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HelpReplies {
    /// `HELP` without argument.
    pub general: Reply,
    /// `HELP <verb>` (`{command}`). Absent: `general`.
    #[serde(default)]
    pub command: Option<Reply>,
    /// `HELP <verb>` for particular verbs (upper case), before `command`.
    #[serde(default)]
    pub topics: BTreeMap<String, Reply>,
    /// Only the first word after `HELP` names the verb.
    #[serde(default)]
    pub first_word: bool,
    /// `HELP SITE <more>` (`{arg}`: all that follows `HELP`). Absent: like any other.
    #[serde(default)]
    pub site_with_more: Option<Reply>,
}

/// `STAT`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StatReplies {
    /// `STAT` without argument.
    pub general: Reply,
    /// Code of `STAT <path>` (211 or 213).
    pub path_code: u16,
    /// Code when the path is a file. Absent: `path_code`.
    #[serde(default)]
    pub file_code: Option<u16>,
    /// `{arg}` in the lines around a listing is the path without options, `.` when there is
    /// none (`argument: path`).
    #[serde(default)]
    pub operand_arg: bool,
    /// First line text of `STAT <path>`.
    pub path_first: Template,
    /// Last line text.
    pub path_last: Template,
    /// Prefix of each listing line inside the reply.
    pub path_line_prefix: String,
    /// `STAT` of a missing path. Absent: first and last lines only.
    #[serde(default)]
    pub not_found: Option<Reply>,
    /// `STAT <path>` lists as with `-a`.
    #[serde(default)]
    pub path_all: bool,
    /// `STAT -d` lists the directory's content, as without it.
    #[serde(default)]
    pub ignores_directory_flag: bool,
    /// Words for `{type_word}`, `{control_word}` and `{data_word}`. Absent: they render
    /// empty.
    #[serde(default)]
    pub words: Option<StatWords>,
    /// `STAT` without argument while a transfer runs (`{bytes}`: bytes moved so far),
    /// answered at once. Without `transfer.watch_abor`, `ABOR` still waits for the end of
    /// the transfer. Absent: `STAT` waits until the transfer ends.
    #[serde(default)]
    pub during_transfer: Option<Reply>,
    /// The same during an upload. Absent: `during_transfer`.
    #[serde(default)]
    pub during_upload: Option<Reply>,
    /// `STAT` without argument between transfers, once the session has moved data
    /// (`{session_bytes}`). Absent: `general`.
    #[serde(default)]
    pub general_after_transfer: Option<Reply>,
}

/// Session-state words of the `STAT` reply.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StatWords {
    /// `{type_word}` in TYPE A.
    pub ascii: String,
    /// `{type_word}` in TYPE I.
    pub binary: String,
    /// `{type_word}` in TYPE E. Absent: `ascii`.
    #[serde(default)]
    pub ebcdic: Option<String>,
    /// `{control_word}` on a plain control connection.
    pub control_plain: String,
    /// `{control_word}` under TLS.
    pub control_tls: String,
    /// `{data_word}` with clear data connections.
    pub data_clear: String,
    /// `{data_word}` with `PROT P`.
    pub data_private: String,
    /// `{transfer_word}` of a passive data connection.
    #[serde(default)]
    pub passive_transfer: String,
    /// `{transfer_word}` of an active data connection.
    #[serde(default)]
    pub active_transfer: String,
}

/// `SITE`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SiteReplies {
    /// Sub-commands (upper case) and their fixed replies.
    pub commands: BTreeMap<String, Reply>,
    /// Unknown sub-command.
    pub unknown: Reply,
    /// `SITE` without argument.
    pub missing_arg: Reply,
    /// `SITE UMASK`. Absent: an ordinary entry of `commands` (or unknown).
    #[serde(default)]
    pub umask: Option<UmaskRules>,
    /// `SITE CHMOD <octal> <path>`, applied to the virtual filesystem. Absent: an ordinary
    /// entry of `commands` (or unknown).
    #[serde(default)]
    pub chmod: Option<SiteChmod>,
    /// `SITE COPY <source> <destination>` (needs `copy`). Absent: unknown.
    #[serde(default)]
    pub copy_command: Option<SiteCopyCommand>,
    /// What `SITE SYMLINK` records is the resolved absolute path of its source, not the text
    /// given.
    #[serde(default)]
    pub symlink_absolute: bool,
    /// `SITE UTIME <path> <atime> <mtime> <ctime> UTC` sets the time of modification too.
    #[serde(default)]
    pub utime_utc_form: bool,
    /// `SITE UTIME` takes month and day 0 and a day past the end of the month (as `mktime`
    /// does), and clamps what an ext4 filesystem cannot hold.
    #[serde(default)]
    pub utime_normalises: bool,
    /// The host's groups by name. When given, `SITE CHGRP` takes a numeric group (`-1` for no
    /// change), answers `error_texts.invalid_argument` for a name not listed here and
    /// refuses a group other than the home's.
    #[serde(default)]
    pub groups: BTreeMap<String, u32>,
    /// `SITE CPFR <path>` / `SITE CPTO <path>`: a copy inside the virtual filesystem.
    /// Absent: ordinary entries of `commands` (or unknown).
    #[serde(default)]
    pub copy: Option<SiteCopy>,
    /// Replies to sub-commands before login, when `SITE` is allowed then. `CPFR` and `CPTO`
    /// without a path are answered as after login.
    #[serde(default)]
    pub before_login: BTreeMap<String, Reply>,
    /// `HELP <anything>` (`{site_arg}`). Absent: the `HELP` entry of `commands`.
    #[serde(default)]
    pub help_with_argument: Option<Reply>,
    /// `HELP <topic>` for particular sub-commands (upper case), before
    /// `help_with_argument`; words after the topic are ignored.
    #[serde(default)]
    pub help_topics: BTreeMap<String, Reply>,
    /// `SITE CHGRP <group> <path>`: accepted for the session's own files and the group of
    /// its home directory.
    #[serde(default)]
    pub chgrp: Option<SiteOp>,
    /// `SITE UTIME <YYYYMMDDhhmm[ss]> <path>`: sets the modification time.
    #[serde(default)]
    pub utime: Option<SiteOp>,
    /// `SITE MKDIR <path>`: creates the directory and its parents.
    #[serde(default)]
    pub mkdir: Option<SiteOp>,
    /// `SITE RMDIR <path>`: removes the directory and what is in it.
    #[serde(default)]
    pub rmdir: Option<SiteOp>,
    /// `SITE SYMLINK <source> <destination>`: a symbolic link in the virtual filesystem.
    #[serde(default)]
    pub symlink: Option<SiteOp>,
}

/// A `SITE` sub-command that changes the filesystem. `{site_arg}` is everything after `SITE`,
/// `{operand}` the path as given.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SiteOp {
    /// Done.
    pub ok: Reply,
    /// Refused or failed (`{reason}`).
    pub fail: Reply,
    /// Parameters missing.
    pub bad_argument: Reply,
    /// A value that cannot be used (the time of `UTIME`). Absent: `bad_argument`.
    #[serde(default)]
    pub bad_value: Option<Reply>,
    /// Refused for lack of permission, where the words differ from `fail`'s. Absent: `fail`.
    #[serde(default)]
    pub denied: Option<Reply>,
}

/// `SITE COPY`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SiteCopyCommand {
    /// Copy done (`{path}`, `{size}`).
    pub ok: Reply,
    /// Failed (`{path}`, `{reason}`).
    pub fail: Reply,
    /// Not exactly two paths (`{site_arg}`).
    pub usage: Reply,
    /// Every space or tab ends a path, so two in a row make an empty one (one at the end
    /// does not). Off: runs of spaces separate the paths.
    #[serde(default)]
    pub single_space_words: bool,
}

/// `SITE CHMOD`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SiteChmod {
    /// Mode changed (`{path}`, `{arg}`: the mode as given).
    pub ok: Reply,
    /// Missing path, no permission, or a filesystem that keeps no modes.
    pub fail: Reply,
    /// Mode or path missing, or the mode is not octal.
    pub bad_argument: Reply,
    /// The mode is read as the octal digits the argument begins with (`75x` is 75, `abc` is
    /// 0). Default: one to four octal digits, anything else is `bad_argument`.
    #[serde(default)]
    pub lenient_mode: bool,
    /// The mode bits that can be set (511 is `0o777`). Default: `0o7777`.
    #[serde(default)]
    pub mode_mask: Option<u32>,
    /// The mode may also be one symbolic clause (`[ugoa]*[+-=][rwxst]+`, as ProFTPD reads
    /// it), and any number of octal digits is taken.
    #[serde(default)]
    pub symbolic: bool,
    /// A mode but no path. Absent: `bad_argument`.
    #[serde(default)]
    pub missing_path: Option<Reply>,
    /// Another user's file. Absent: `fail`.
    #[serde(default)]
    pub denied: Option<Reply>,
}

/// `SITE CPFR` / `SITE CPTO`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SiteCopy {
    /// Source exists (`{path}`).
    pub cpfr_ok: Reply,
    /// Source missing or not a file.
    pub cpfr_fail: Reply,
    /// Copy done (`{path}`, `{size}`).
    pub cpto_ok: Reply,
    /// Copy refused (permission, space, filesystem).
    pub cpto_fail: Reply,
    /// `CPTO` without a `CPFR` before.
    pub cpto_without_cpfr: Reply,
    /// Largest file copied, in bytes; larger sources get `cpto_fail`.
    pub max_bytes: u64,
    /// `CPFR` needs read permission on the source. Default true; otherwise the copy fails at
    /// `CPTO`.
    #[serde(default = "yes")]
    pub cpfr_checks_read: bool,
    /// A `CPFR` given while a source is already held is accepted and ignored.
    #[serde(default)]
    pub first_cpfr_wins: bool,
    /// Directories can be copied, with what is in them.
    #[serde(default)]
    pub directories: bool,
    /// A directory copied onto an existing one is merged into it, and missing parent
    /// directories of its destination are made.
    #[serde(default)]
    pub merges_directories: bool,
    /// Symbolic links are copied as links, not followed or skipped.
    #[serde(default)]
    pub copies_links: bool,
    /// The copy of a file keeps the source's permission bits, without set-user-ID,
    /// set-group-ID and sticky.
    #[serde(default)]
    pub keeps_mode: bool,
    /// Paths that are devices: `CPFR` takes them and `CPTO` fails with
    /// `error_texts.invalid_argument`.
    #[serde(default)]
    pub invalid_sources: Vec<String>,
    /// Spaces before a path are skipped (`CPFR  x`).
    #[serde(default)]
    pub skips_extra_spaces: bool,
    /// What `{reason}` says when the directory that is to take a directory copy may not be
    /// made, where the product reports another word. Absent: `error_texts`.
    #[serde(default)]
    pub directory_denied_reason: Option<String>,
    /// What `{reason}` says when a directory to be copied may not be read. Absent:
    /// `error_texts`.
    #[serde(default)]
    pub unreadable_directory_reason: Option<String>,
    /// `CPFR` without a path. Absent: `cpfr_fail`.
    #[serde(default)]
    pub bare_cpfr: Option<Reply>,
    /// `CPTO` without a path. Absent: `cpto_fail`.
    #[serde(default)]
    pub bare_cpto: Option<Reply>,
    /// `CPTO` without a path while a source is held; the source stays held. Absent:
    /// `bare_cpto`, and the source is given up.
    #[serde(default)]
    pub bare_cpto_pending: Option<Reply>,
}

/// `SITE UMASK [octal]`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UmaskRules {
    /// Value at session start.
    pub initial: u32,
    /// Reply without argument (`{umask}`).
    pub show: Reply,
    /// Reply after setting (`{umask}`): the leading octal digits of the argument (0 if none),
    /// masked with 0777.
    pub set: Reply,
}

/// A command that succeeds or fails.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OkFail {
    /// Success.
    pub ok: Reply,
    /// Failure.
    pub fail: Reply,
}

/// `RNTO`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RntoReplies {
    /// Success.
    pub ok: Reply,
    /// Failure.
    pub fail: Reply,
    /// No `RNFR` before.
    pub without_rnfr: Reply,
    /// The reason given when something that is no directory would replace one. Absent: the
    /// filesystem's ("Is a directory").
    #[serde(default)]
    pub file_onto_directory_reason: Option<String>,
}

/// `SIZE`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SizeReplies {
    /// Success (`{size}`).
    pub ok: Reply,
    /// Missing file or a directory.
    pub fail: Reply,
    /// Refusal in TYPE A. Absent: allowed.
    #[serde(default)]
    pub ascii_refused: Option<Reply>,
    /// A directory. Absent: `fail`.
    #[serde(default)]
    pub is_directory: Option<Reply>,
}

/// `MDTM`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MdtmReplies {
    /// Success (`{mtime}`).
    pub ok: Reply,
    /// Failure.
    pub fail: Reply,
    /// `{mtime}` format (`time` format description).
    pub format: String,
    /// Offset applied to `{mtime}`, in minutes (0 = UTC as RFC 3659 asks).
    pub utc_offset_minutes: i16,
    /// `MDTM <YYYYMMDDHHMMSS> <file>` sets the file's time (vsftpd with writes enabled).
    /// Absent: the whole argument names a file.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub set: Option<MdtmSet>,
    /// A directory. Absent: `fail`.
    #[serde(default)]
    pub is_directory: Option<Reply>,
}

/// `MFMT <time> <path>` (draft-somers-ftp-mfxx).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MfmtReplies {
    /// Set (`{mtime}`, `{arg}`: the path as given).
    pub ok: Reply,
    /// Time or path missing.
    pub bad_argument: Reply,
    /// The time is not 14 digits (`{arg}`: the time).
    pub bad_time: Reply,
    /// The time has 14 digits and is no date (`{arg}`: the path).
    pub bad_date: Reply,
    /// No such path (`{arg}`: the path, `{reason}`).
    pub fail: Reply,
    /// A path that cannot be looked at for another reason than being missing. Absent:
    /// `fail`.
    #[serde(default)]
    pub fail_other: Option<Reply>,
    /// Another user's (`{arg}`: the path).
    pub denied: Reply,
    /// `time` format description of `{mtime}`.
    pub format: String,
    /// The time is read loosely: at least 14 bytes, the text from the first `.` dropped,
    /// then the six fields as `scanf` reads them (what follows them is ignored), minutes and
    /// seconds carrying over, nothing before 1970. `{mtime}` is that text, not formatted.
    /// Off: exactly 14 digits.
    #[serde(default)]
    pub loose_values: bool,
}

/// `MFF <fact>=<value>;... <path>` (the `modify`, `UNIX.mode` and `UNIX.group` facts).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MffReplies {
    /// Set (`{arg}`: the whole argument).
    pub ok: Reply,
    /// Facts or path missing.
    pub bad_argument: Reply,
    /// A value that cannot be read (`{arg}`: the value).
    pub bad_value: Reply,
    /// A fact that cannot be changed (`{arg}`: the fact as given).
    pub unknown_fact: Reply,
    /// No such path (`{arg}`: the path, `{reason}`).
    pub fail: Reply,
    /// A path that cannot be looked at for another reason than being missing. Absent:
    /// `fail`.
    #[serde(default)]
    pub fail_other: Option<Reply>,
    /// Another user's (`{arg}`: the path).
    pub denied: Reply,
    /// The values are read loosely: the facts must hold a `;` (else `fail` names the first
    /// word), `modify` is read as `MFMT` reads its time and the reply echoes the facts only
    /// up to its `.`, `UNIX.mode` is any octal number (none is 0), and a value that cannot
    /// be read is refused naming the path.
    #[serde(default)]
    pub loose_values: bool,
}

/// Setting a file's time with `MDTM`. An argument that names nothing, starts with a digit and
/// has a space is split there when the first word is 8 or 14 characters long, or longer than
/// 15 with a `.` as the fifteenth. Each field is read like `atoi`, and out-of-range values
/// carry over (month 13 is January of the next year).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MdtmSet {
    /// The time was set.
    pub ok: Reply,
    /// No such file, not a regular file, or not the user's own.
    pub fail: Reply,
    /// Earliest time the filesystem keeps (Unix seconds); earlier ones become it.
    pub time_min: i64,
    /// Latest time the filesystem keeps.
    pub time_max: i64,
}

/// How a way that cannot be walked is told (`commands.walk_errors`), for a product that
/// resolves a path before it acts on it. Names are verbs and `SITE` sub-commands, in upper
/// case.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WalkErrors {
    /// These call a path missing when a file stands where a directory should.
    #[serde(default)]
    pub missing_for_not_a_directory: Vec<String>,
    /// These call it missing when a directory on the way may not be searched.
    #[serde(default)]
    pub missing_for_denied: Vec<String>,
}

/// What happens between `RNFR` and `RNTO` (`commands.rnfr_pending`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RnfrPending {
    /// The reply to a command that is not allowed.
    pub reply: Reply,
    /// Verbs that run meanwhile (`RNTO` among them).
    pub allowed: Vec<String>,
    /// Refused verbs that also forget the name. The rest stay refused until `RNTO`, which
    /// then has no name to rename.
    #[serde(default)]
    pub ends: Vec<String>,
}

/// `REST`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RestReplies {
    /// Accepted (`{offset}`).
    pub ok: Reply,
    /// Not a non-negative number.
    pub bad: Reply,
    /// An argument that is absent, not all digits, or longer than this many digits is taken
    /// as 0 and accepted, instead of getting `bad`. Absent: strict parsing.
    #[serde(default)]
    pub lenient_max_digits: Option<u32>,
    /// `REST` with an offset above 0 in `TYPE A`. Absent: accepted as in binary mode.
    #[serde(default)]
    pub ascii_refused: Option<Reply>,
    /// The number is read as C `strtoull` reads it: a `+` sign is taken and a number too
    /// large becomes the largest.
    #[serde(default)]
    pub like_strtoull: bool,
    /// More than one word after `REST`. Absent: `bad`.
    #[serde(default)]
    pub extra_words: Option<Reply>,
}

/// `TYPE`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TypeReplies {
    /// `TYPE A` (and `A N`).
    pub ascii: Reply,
    /// `TYPE I`.
    pub image: Reply,
    /// `TYPE L 8` (treated as binary). Absent: `unknown`.
    #[serde(default)]
    pub local8: Option<Reply>,
    /// Replies to other arguments (upper case, words joined by one space: `E`, `E N`,
    /// `A T`, `L 7`…). They change only the reply: the representation stays as it was
    /// (`commands.type_ebcdic` is what makes `TYPE E` take effect).
    #[serde(default)]
    pub values: BTreeMap<String, Reply>,
    /// Anything else.
    pub unknown: Reply,
    /// `A` and `I` take any one word after them.
    #[serde(default)]
    pub any_second_word: bool,
    /// Words are separated by single spaces only: an extra space makes the argument unknown.
    #[serde(default)]
    pub exact_spacing: bool,
}

/// `MODE` / `STRU`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ParamReplies {
    /// `MODE S` / `STRU F`.
    pub accepted: Reply,
    /// Replies to other arguments (upper case: `B`, `C`, `R`, `P`…). They change only the
    /// reply: what makes `MODE B`, `MODE C` and `STRU R` take effect is `commands.mode_block`,
    /// `mode_compressed` and `stru_record`.
    #[serde(default)]
    pub values: BTreeMap<String, Reply>,
    /// Anything else.
    pub other: Reply,
}

/// `TYPE E`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EbcdicType {
    /// Reply to `TYPE E`.
    pub reply: Reply,
    /// The byte that ends a line.
    pub newline: EbcdicNewline,
}

/// The line end of EBCDIC text.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EbcdicNewline {
    /// `NL`, 0x15 (RFC 959 3.1.1.2).
    Nl,
    /// `LF`, 0x25.
    Lf,
}

/// `LANG` (RFC 2640). Only the reply to `LANG` itself depends on the language: every other
/// text stays as the persona has it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LangReplies {
    /// Language tags accepted, compared without case.
    pub languages: Vec<String>,
    /// A listed tag, or no argument (`{arg}`).
    pub ok: Reply,
    /// Any other tag (`{arg}`).
    pub unsupported: Reply,
}

/// `ABOR`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AborReplies {
    /// No transfer in progress.
    pub idle: Reply,
    /// First reply when a transfer was aborted (426).
    pub aborted: Reply,
    /// Second reply when a transfer was aborted (226).
    pub success: Reply,
    /// `ABOR` with no transfer keeps a pending `PASV`/`PORT` setup.
    #[serde(default)]
    pub idle_keeps_data: bool,
}

/// `OPTS`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OptsReplies {
    /// `OPTS UTF8 ON`.
    pub utf8_on: Reply,
    /// `OPTS UTF8 OFF`. Absent: `unknown`.
    #[serde(default)]
    pub utf8_off: Option<Reply>,
    /// Anything else (and `OPTS MLST` when MLST is absent).
    pub unknown: Reply,
    /// Only `UTF8 ON` (any case, one space) is `utf8_on`; `UTF8`, `UTF-8 ON` and other
    /// spellings are `unknown`.
    #[serde(default)]
    pub utf8_exact: bool,
    /// `OPTS UTF8` with no value. Absent: as `utf8_on`.
    #[serde(default)]
    pub utf8_missing: Option<Reply>,
    /// Words that switch UTF-8 on, matched without case. When this or `utf8_off_words` is
    /// given, only `UTF8 <word>` is understood: any other word, or none, is `utf8_missing`,
    /// and `UTF-8` is `unknown`.
    #[serde(default)]
    pub utf8_on_words: Vec<String>,
    /// Words that switch UTF-8 off (`utf8_off`).
    #[serde(default)]
    pub utf8_off_words: Vec<String>,
}

/// Per-command replies. An absent block means "not implemented".
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CommandReplies {
    /// `SYST`.
    #[serde(default)]
    pub syst: Option<Reply>,
    /// `FEAT`.
    #[serde(default)]
    pub feat: Option<FeatReplies>,
    /// `HELP`.
    #[serde(default)]
    pub help: Option<HelpReplies>,
    /// `NOOP`.
    #[serde(default)]
    pub noop: Option<Reply>,
    /// `QUIT` (the connection closes after it).
    pub quit: Reply,
    /// `STAT`.
    #[serde(default)]
    pub stat: Option<StatReplies>,
    /// `SITE`.
    #[serde(default)]
    pub site: Option<SiteReplies>,
    /// `PWD` (`{cwd}`, `{cwd_quoted}`).
    #[serde(default)]
    pub pwd: Option<Reply>,
    /// `CWD`.
    #[serde(default)]
    pub cwd: Option<OkFail>,
    /// `CDUP`.
    #[serde(default)]
    pub cdup: Option<OkFail>,
    /// `MKD` (`{path_quoted}`).
    #[serde(default)]
    pub mkd: Option<OkFail>,
    /// `RMD`.
    #[serde(default)]
    pub rmd: Option<OkFail>,
    /// `DELE`.
    #[serde(default)]
    pub dele: Option<OkFail>,
    /// `RNFR`.
    #[serde(default)]
    pub rnfr: Option<OkFail>,
    /// `RNTO`.
    #[serde(default)]
    pub rnto: Option<RntoReplies>,
    /// The file named by `RNFR` is remembered until `RNTO`, whatever comes in between.
    /// Default: any other command forgets it.
    #[serde(default)]
    pub rnfr_persists: bool,
    /// From a successful `RNFR` until `RNTO`, only some commands run; the rest are refused.
    #[serde(default)]
    pub rnfr_pending: Option<RnfrPending>,
    /// `CWD` and `CDUP` follow symbolic links, so that the working directory is the one
    /// reached and a `..` goes up from there, as `chdir(2)` and `getcwd(3)` do. Default:
    /// the name is taken as written.
    #[serde(default)]
    pub cwd_resolves_links: bool,
    /// `RMD` resolves `.` and `..` before looking at the directory. Default: a name that
    /// ends in one of them is refused, as `rmdir(2)` does.
    #[serde(default)]
    pub rmd_resolves_dots: bool,
    /// `DELE` of a directory says so before it looks at permissions.
    #[serde(default)]
    pub dele_checks_directory_first: bool,
    /// The way to a path is looked at before anything else about it, and a way that cannot
    /// be walked is the reason given. Absent: each command finds out for itself.
    #[serde(default)]
    pub walk_errors: Option<WalkErrors>,
    /// `SIZE`.
    #[serde(default)]
    pub size: Option<SizeReplies>,
    /// `MDTM`.
    #[serde(default)]
    pub mdtm: Option<MdtmReplies>,
    /// `REST`.
    #[serde(default)]
    pub rest: Option<RestReplies>,
    /// `TYPE`.
    #[serde(rename = "type")]
    pub type_: TypeReplies,
    /// `MODE`.
    #[serde(default)]
    pub mode: Option<ParamReplies>,
    /// `STRU`.
    #[serde(default)]
    pub stru: Option<ParamReplies>,
    /// `MODE B` accepted: transfers use block mode (RFC 959 3.4.2). Absent: as `mode` says.
    #[serde(default)]
    pub mode_block: Option<Reply>,
    /// `MODE C` accepted: compressed mode (3.4.3). Absent: as `mode` says.
    #[serde(default)]
    pub mode_compressed: Option<Reply>,
    /// `STRU R` accepted: record structure (3.1.2.2), a record being a line of text. Absent:
    /// as `stru` says.
    #[serde(default)]
    pub stru_record: Option<Reply>,
    /// `TYPE E` (and `E N`) accepted: data is sent in EBCDIC, code page 037. Absent: as
    /// `type` says.
    #[serde(default)]
    pub type_ebcdic: Option<EbcdicType>,
    /// `LANG` (RFC 2640). Absent: not implemented.
    #[serde(default)]
    pub lang: Option<LangReplies>,
    /// `ALLO`.
    #[serde(default)]
    pub allo: Option<Reply>,
    /// `ACCT`.
    #[serde(default)]
    pub acct: Option<Reply>,
    /// `REIN` (resets the session).
    #[serde(default)]
    pub rein: Option<Reply>,
    /// `SMNT`.
    #[serde(default)]
    pub smnt: Option<Reply>,
    /// `ABOR`.
    #[serde(default)]
    pub abor: Option<AborReplies>,
    /// `OPTS`.
    #[serde(default)]
    pub opts: Option<OptsReplies>,
    /// `HOST` (RFC 7151, fixed reply).
    #[serde(default)]
    pub host: Option<Reply>,
    /// `MFMT`. Absent: not implemented.
    #[serde(default)]
    pub mfmt: Option<MfmtReplies>,
    /// `MFF`. Absent: the verb is treated like any other the persona does not serve.
    #[serde(default)]
    pub mff: Option<MffReplies>,
    /// Replies to a verb given without argument, after the login gate and before anything
    /// else looks at it.
    #[serde(default)]
    pub without_argument: BTreeMap<String, Reply>,
    /// Replies to a verb that takes none and is given one.
    #[serde(default)]
    pub with_argument: BTreeMap<String, Reply>,
    /// Replies a verb gets once logged in, whatever its argument.
    #[serde(default)]
    pub after_login: BTreeMap<String, Reply>,
    /// As `after_login`, for the verb without an argument only; looked at first.
    #[serde(default)]
    pub after_login_without_argument: BTreeMap<String, Reply>,
    /// `ALLO` with an argument that is not a number. Absent: `allo`.
    #[serde(default)]
    pub allo_bad: Option<Reply>,
}

impl FtpPersona {
    /// Whether the product implements a known verb (after alias resolution).
    pub fn implements(&self, verb: &str) -> bool {
        let c = &self.commands;
        match verb {
            "USER" | "PASS" | "QUIT" | "TYPE" | "LIST" | "RETR" | "STOR" => true,
            "NLST" => true,
            "ACCT" => c.acct.is_some(),
            "CWD" => c.cwd.is_some(),
            "CDUP" => c.cdup.is_some(),
            "SMNT" => c.smnt.is_some(),
            "REIN" => c.rein.is_some(),
            "PORT" => self.active.port.is_some(),
            "EPRT" => self.active.eprt.is_some(),
            "PASV" => self.passive.pasv.is_some(),
            "EPSV" => self.passive.epsv.is_some(),
            "STRU" => c.stru.is_some(),
            "LANG" => c.lang.is_some(),
            "MODE" => c.mode.is_some(),
            "STOU" => self.transfer.stou.is_some(),
            "APPE" => self.transfer.appe.is_some(),
            "ALLO" => c.allo.is_some(),
            "REST" => c.rest.is_some(),
            "RNFR" => c.rnfr.is_some(),
            "RNTO" => c.rnto.is_some(),
            "ABOR" => c.abor.is_some(),
            "DELE" => c.dele.is_some(),
            "RMD" => c.rmd.is_some(),
            "MKD" => c.mkd.is_some(),
            "PWD" => c.pwd.is_some(),
            "SITE" => c.site.is_some(),
            "SYST" => c.syst.is_some(),
            "STAT" => c.stat.is_some(),
            "HELP" => c.help.is_some(),
            "NOOP" => c.noop.is_some(),
            "FEAT" => c.feat.is_some(),
            "OPTS" => c.opts.is_some(),
            "SIZE" => c.size.is_some(),
            "MDTM" => c.mdtm.is_some(),
            "MFMT" => c.mfmt.is_some(),
            "MFF" => c.mff.is_some(),
            "MLST" | "MLSD" => self.mlst.is_some(),
            "AUTH" | "PBSZ" | "PROT" => self.tls.is_some(),
            "CCC" => self.tls.as_ref().is_some_and(|t| t.ccc.is_some()),
            "HOST" => c.host.is_some(),
            _ => false,
        }
    }

    /// Checks the persona for consistency. Called by `serve_connection`; call it at load
    /// time too.
    pub fn validate(&self) -> Result<(), PersonaError> {
        let h = &self.identity.hostname;
        if h.is_empty() || h.chars().any(char::is_control) {
            return Err(perr(
                "identity.hostname",
                "empty or contains control characters",
            ));
        }
        if self
            .wire
            .echo_max_bytes
            .is_some_and(|n| n > crate::MAX_ECHO_LIMIT)
        {
            return Err(perr("wire.echo_max_bytes", "above the engine's limit"));
        }
        if let Some(df) = &self.date_format {
            df.check().map_err(|e| perr("date_format", e))?;
        }
        for (name, offered, base) in [
            (
                "commands.mode_block",
                self.commands.mode_block.is_some(),
                self.commands.mode.is_some(),
            ),
            (
                "commands.mode_compressed",
                self.commands.mode_compressed.is_some(),
                self.commands.mode.is_some(),
            ),
            (
                "commands.stru_record",
                self.commands.stru_record.is_some(),
                self.commands.stru.is_some(),
            ),
        ] {
            if offered && !base {
                return Err(perr(
                    name,
                    "needs the command's own replies (`mode` or `stru`)",
                ));
            }
        }
        if let Some(l) = &self.commands.lang
            && (l.languages.is_empty()
                || l.languages.len() > 64
                || l.languages.iter().any(|t| {
                    t.is_empty() || !t.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
                }))
        {
            return Err(perr(
                "commands.lang.languages",
                "1 to 64 tags of letters, digits and '-'",
            ));
        }
        if self.unix_writes && !self.unix_permissions {
            return Err(perr("unix_writes", "needs unix_permissions"));
        }
        let mut result = Ok(());
        self.visit_replies(&mut |path, r| {
            if result.is_ok()
                && let Err(e) = r.check()
            {
                result = Err(perr(path, e));
            }
        });
        result?;

        let l = &self.limits;
        check_range("limits.line_max", l.line_max as u64, 16, 1 << 20)?;
        check_range(
            "limits.argument_anomaly_len",
            l.argument_anomaly_len as u64,
            1,
            1 << 20,
        )?;
        check_range(
            "limits.max_session_input_bytes",
            l.max_session_input_bytes,
            1,
            u64::MAX,
        )?;
        check_range("limits.max_session_secs", l.max_session_secs, 1, 7 * 86_400)?;
        check_range("limits.write_timeout_secs", l.write_timeout_secs, 1, 86_400)?;
        check_range("limits.max_upload_bytes", l.max_upload_bytes, 1, u64::MAX)?;
        check_range("limits.close_grace_ms", l.close_grace_ms, 0, 60_000)?;
        check_range("limits.close_grace_bytes", l.close_grace_bytes, 0, 1 << 24)?;
        check_range(
            "limits.max_listing_entries",
            l.max_listing_entries as u64,
            1,
            1 << 20,
        )?;
        check_range(
            "limits.data_chunk_bytes",
            l.data_chunk_bytes as u64,
            512,
            1 << 20,
        )?;
        check_range(
            "limits.max_path_bytes",
            l.max_path_bytes as u64,
            16,
            1 << 16,
        )?;
        if let Some(m) = l.max_failed_logins {
            check_range("limits.max_failed_logins", u64::from(m), 1, 1 << 16)?;
        }
        let t = &self.timeouts;
        for (p, v) in [
            ("timeouts.idle_secs", t.idle_secs),
            ("timeouts.data_connect_secs", t.data_connect_secs),
            ("timeouts.data_stall_secs", t.data_stall_secs),
            ("timeouts.tls_handshake_secs", t.tls_handshake_secs),
        ] {
            check_range(p, v, 1, 86_400)?;
        }
        if let Some(v) = t.login_secs {
            check_range("timeouts.login_secs", v, 1, 86_400)?;
        }
        check_range(
            "timeouts.close_release_us",
            t.close_release_us,
            0,
            10_000_000,
        )?;
        check_range("greeting.delay_ms", self.greeting.delay_ms, 0, 600_000)?;
        self.login.check_delay.check("login.check_delay")?;

        for (i, v) in self.pre_login.allowed.iter().enumerate() {
            check_verb(&format!("pre_login.allowed[{i}]"), v)?;
        }
        for (i, v) in self.pre_login.plain_only.iter().enumerate() {
            check_verb(&format!("pre_login.plain_only[{i}]"), v)?;
        }
        if let Some(m) = self.pre_login.max_rejections {
            check_range("pre_login.max_rejections", u64::from(m), 1, 1 << 16)?;
        }
        if let Some(d) = &self.login.failed_delay {
            d.check("login.failed_delay")?;
        }
        for verb in self.gated_commands.keys() {
            check_verb(&format!("gated_commands.{verb}"), verb)?;
        }
        for (alias, target) in &self.aliases {
            check_verb(&format!("aliases.{alias}"), alias)?;
            if !KNOWN_VERBS.contains(&target.as_str()) {
                return Err(perr(
                    format!("aliases.{alias}"),
                    format!("{target:?} is not a known verb"),
                ));
            }
        }
        for verb in self.custom_commands.keys() {
            check_verb(&format!("custom_commands.{verb}"), verb)?;
        }
        if let Some(site) = &self.commands.site {
            for verb in site.commands.keys() {
                check_verb(&format!("commands.site.commands.{verb}"), verb)?;
            }
            if let Some(c) = &site.copy {
                check_range("commands.site.copy.max_bytes", c.max_bytes, 0, 1 << 30)?;
            }
        }
        for (verb, d) in &self.command_delays {
            check_verb(&format!("command_delays.{verb}"), verb)?;
            d.check(&format!("command_delays.{verb}"))?;
        }
        for k in self.commands.type_.values.keys() {
            if k.is_empty()
                || k.len() > 16
                || k.bytes()
                    .any(|b| !(b.is_ascii_uppercase() || b.is_ascii_digit() || b == b' '))
            {
                return Err(perr(
                    format!("commands.type.values.{k}"),
                    "upper-case words",
                ));
            }
        }
        for (p, x) in [
            ("commands.mode", &self.commands.mode),
            ("commands.stru", &self.commands.stru),
        ] {
            for k in x.iter().flat_map(|x| x.values.keys()) {
                if k.is_empty()
                    || k.len() > 16
                    || k.bytes()
                        .any(|b| !(b.is_ascii_uppercase() || b.is_ascii_digit()))
                {
                    return Err(perr(
                        format!("{p}.values.{k}"),
                        "upper-case letters or digits",
                    ));
                }
            }
        }
        check_range(
            "transfer.linger_secs",
            self.transfer.linger_secs,
            0,
            MAX_LINGER_SECS,
        )?;
        if let Some(d) = &self.transfer.during {
            for verb in d.refuse.iter().chain(d.replies.keys()) {
                check_verb(&format!("transfer.during.{verb}"), verb)?;
            }
        }
        if let Some(s) = &self.transfer.stou_naming {
            check_range(
                "transfer.stou_naming.max_tries",
                u64::from(s.max_tries),
                1,
                1000,
            )?;
            if s.collision_suffix
                .bytes()
                .any(|b| b == b'/' || b.is_ascii_control())
            {
                return Err(perr(
                    "transfer.stou_naming.collision_suffix",
                    "must not contain '/' or control characters",
                ));
            }
        }
        if let Some(mask) = self
            .commands
            .site
            .as_ref()
            .and_then(|s| s.chmod.as_ref())
            .and_then(|c| c.mode_mask)
            && mask > 0o7777
        {
            return Err(perr(
                "commands.site.chmod.mode_mask",
                "at most 4095 (0o7777)",
            ));
        }
        if let Some(tls) = &self.tls {
            if tls.mechanisms.is_empty() {
                return Err(perr("tls.mechanisms", "at least one mechanism"));
            }
            for m in tls.mechanisms.iter().chain(&tls.private_mechanisms) {
                check_verb("tls.mechanisms", m)?;
            }
        }
        if let Some(a) = &self.anonymous {
            if a.usernames.is_empty() || a.usernames.iter().any(String::is_empty) {
                return Err(perr("anonymous.usernames", "at least one non-empty name"));
            }
            if !a.root.starts_with('/') {
                return Err(perr("anonymous.root", "must be an absolute path"));
            }
            if a.principal.is_empty() {
                return Err(perr("anonymous.principal", "empty"));
            }
        }
        if let Some(r) = &self.passive.port_range
            && (r.min == 0 || r.min > r.max)
        {
            return Err(perr(
                "passive.port_range",
                "min must be at least 1 and not above max",
            ));
        }

        let li = &self.listing;
        check_time_format(&li.recent_date).map_err(|e| perr("listing.recent_date", e))?;
        check_time_format(&li.old_date).map_err(|e| perr("listing.old_date", e))?;
        offset(li.utc_offset_minutes)
            .ok_or_else(|| perr("listing.utc_offset_minutes", "out of range"))?;
        if li.dir_size_text.contains(['\r', '\n']) || li.link_arrow.contains(['\r', '\n']) {
            return Err(perr("listing", "texts must not contain CR or LF"));
        }
        if let Some(f) = &li.honoured_flags
            && let Some(c) = f.chars().find(|c| !"aAdrtFlRSnhL".contains(*c))
        {
            return Err(perr(
                "listing.honoured_flags",
                format!("unknown flag {c:?} (a, A, d, r, t, F, l, R, S, n, h, L)"),
            ));
        }
        if let Some(h) = &li.human_sizes
            && (h.units.is_empty()
                || h.units.len() > 8
                || h.units
                    .iter()
                    .any(|u| u.len() > 8 || u.contains(['\r', '\n'])))
        {
            return Err(perr(
                "listing.human_sizes.units",
                "one to eight short texts",
            ));
        }
        if let Some(c) = &li.classify
            && [&c.long_dir, &c.long_symlink, &c.name_dir, &c.name_symlink]
                .iter()
                .any(|m| m.contains(['\r', '\n']))
        {
            return Err(perr("listing.classify", "marks must not contain CR or LF"));
        }
        if let Some(stat) = &self.commands.stat {
            check_range(
                "commands.stat.path_code",
                u64::from(stat.path_code),
                100,
                599,
            )?;
            if stat.path_line_prefix.contains(['\r', '\n']) {
                return Err(perr("commands.stat.path_line_prefix", "contains CR or LF"));
            }
            if let Some(w) = &stat.words
                && [
                    &w.ascii,
                    &w.binary,
                    &w.control_plain,
                    &w.control_tls,
                    &w.data_clear,
                    &w.data_private,
                    w.ebcdic.as_ref().unwrap_or(&w.ascii),
                ]
                .iter()
                .any(|m| m.contains(['\r', '\n']))
            {
                return Err(perr(
                    "commands.stat.words",
                    "words must not contain CR or LF",
                ));
            }
        }
        if let Some(u) = self.commands.site.as_ref().and_then(|s| s.umask.as_ref()) {
            check_range(
                "commands.site.umask.initial",
                u64::from(u.initial),
                0,
                0o777,
            )?;
        }
        if let Some(d) = self
            .commands
            .rest
            .as_ref()
            .and_then(|r| r.lenient_max_digits)
        {
            check_range("commands.rest.lenient_max_digits", u64::from(d), 1, 19)?;
        }
        if let Some(m) = &self.commands.mdtm {
            check_time_format(&m.format).map_err(|e| perr("commands.mdtm.format", e))?;
            offset(m.utc_offset_minutes)
                .ok_or_else(|| perr("commands.mdtm.utc_offset_minutes", "out of range"))?;
            if m.set.as_ref().is_some_and(|s| s.time_min > s.time_max) {
                return Err(perr("commands.mdtm.set.time_min", "after time_max"));
            }
        }
        if let Some(m) = &self.commands.mfmt {
            check_time_format(&m.format).map_err(|e| perr("commands.mfmt.format", e))?;
        }
        if let Some(a) = &self.argument_filter
            && (a.contains_in_order.is_empty() || a.contains_in_order.iter().any(String::is_empty))
        {
            return Err(perr(
                "argument_filter.contains_in_order",
                "at least one non-empty string",
            ));
        }
        if let Some(c) = &self.silent_close
            && c.verbs.iter().chain(&c.prefixes).any(String::is_empty)
        {
            return Err(perr("silent_close", "empty string"));
        }
        if let Some(t) = &self.error_texts
            && [
                &t.not_found,
                &t.permission_denied,
                &t.not_a_directory,
                &t.is_directory,
                &t.exists,
                &t.not_empty,
                &t.other,
            ]
            .iter()
            .any(|m| m.contains(['\r', '\n']))
        {
            return Err(perr("error_texts", "texts must not contain CR or LF"));
        }
        for (group, map) in [
            ("without_argument", &self.commands.without_argument),
            ("with_argument", &self.commands.with_argument),
            ("after_login", &self.commands.after_login),
            (
                "after_login_without_argument",
                &self.commands.after_login_without_argument,
            ),
        ] {
            for verb in map.keys() {
                check_verb(&format!("commands.{group}.{verb}"), verb)?;
            }
        }
        if let Some(s) = &self.commands.site {
            for verb in s.before_login.keys() {
                check_verb(&format!("commands.site.before_login.{verb}"), verb)?;
            }
        }
        if let Some(h) = &self.commands.help {
            for verb in h.topics.keys() {
                check_verb(&format!("commands.help.topics.{verb}"), verb)?;
            }
        }
        if let Some(mask) = self.login.umask {
            check_range("login.umask", u64::from(mask), 0, 0o777)?;
        }
        if let Some(n) = self.timeouts.no_transfer_secs {
            check_range("timeouts.no_transfer_secs", n, 1, 1 << 24)?;
        }
        if let Some(m) = &self.mlst {
            check_time_format(&m.modify_format).map_err(|e| perr("mlst.modify_format", e))?;
            check_range("mlst.mlst_code", u64::from(m.mlst_code), 100, 599)?;
            let mut seen = BTreeSet::new();
            for f in &m.facts {
                if !seen.insert(f.fact) {
                    return Err(perr("mlst.facts", format!("{:?} listed twice", f.fact)));
                }
                if f.name.is_empty() || f.name.contains([';', '=', ' ', '\r', '\n']) {
                    return Err(perr("mlst.facts", format!("bad fact name {:?}", f.name)));
                }
            }
        }
        self.check_feat()?;
        Ok(())
    }

    /// Every feature line of FEAT naming a command must name an implemented one.
    fn check_feat(&self) -> Result<(), PersonaError> {
        let Some(feat) = &self.commands.feat else {
            return Ok(());
        };
        for (path, reply) in [
            ("commands.feat.plain", Some(&feat.plain)),
            ("commands.feat.tls", feat.tls.as_ref()),
        ] {
            let Some(reply) = reply else { continue };
            let n = reply.text.len();
            for t in reply.text.iter().skip(1).take(n.saturating_sub(2)) {
                let Some(word) = t.source().split_whitespace().next() else {
                    continue;
                };
                let word = word.to_ascii_uppercase();
                let needs = match word.as_str() {
                    "UTF8" => Some("OPTS"),
                    "TVFS" | "LANG" => None,
                    v if KNOWN_VERBS.contains(&v) => Some(v),
                    _ => None,
                };
                if let Some(verb) = needs
                    && !self.implements(verb)
                {
                    return Err(perr(
                        path,
                        format!("advertises {word} but {verb} is not implemented"),
                    ));
                }
            }
        }
        Ok(())
    }

    /// Calls `f` with every reply in the persona and its dotted path.
    pub(crate) fn visit_replies(&self, f: &mut dyn FnMut(&str, &Reply)) {
        fn opt(f: &mut dyn FnMut(&str, &Reply), p: &str, r: &Option<Reply>) {
            if let Some(r) = r {
                f(p, r);
            }
        }
        fn tr(f: &mut dyn FnMut(&str, &Reply), p: &str, t: &TransferReplies) {
            f(&format!("{p}.opening_ascii"), &t.opening_ascii);
            f(&format!("{p}.opening_binary"), &t.opening_binary);
            f(&format!("{p}.complete"), &t.complete);
            opt(f, &format!("{p}.already_open"), &t.already_open);
            for (name, o) in [("one_byte", &t.one_byte), ("no_bytes", &t.no_bytes)] {
                if let Some(o) = o {
                    f(&format!("{p}.{name}.opening_ascii"), &o.opening_ascii);
                    f(&format!("{p}.{name}.opening_binary"), &o.opening_binary);
                }
            }
        }
        fn okfail(f: &mut dyn FnMut(&str, &Reply), p: &str, o: &Option<OkFail>) {
            if let Some(o) = o {
                f(&format!("{p}.ok"), &o.ok);
                f(&format!("{p}.fail"), &o.fail);
            }
        }
        f("greeting.reply", &self.greeting.reply);
        match &self.limits.over_long_line {
            OverLongLine::Reply { reply } => f("limits.over_long_line.reply", reply),
            OverLongLine::Disconnect { reply } => {
                opt(f, "limits.over_long_line.reply", reply);
            }
            OverLongLine::Truncate | OverLongLine::Discard { .. } => {}
        }
        let r = &self.replies;
        f("replies.unknown_command", &r.unknown_command);
        f("replies.not_implemented", &r.not_implemented);
        f("replies.syntax_error", &r.syntax_error);
        opt(f, "replies.missing_argument", &r.missing_argument);
        opt(f, "replies.empty_line", &r.empty_line);
        f("replies.permission_denied", &r.permission_denied);
        opt(f, "replies.idle_timeout", &r.idle_timeout);
        opt(f, "replies.login_timeout", &r.login_timeout);
        opt(f, "replies.session_limit", &r.session_limit);
        opt(f, "replies.shutdown", &r.shutdown);
        opt(f, "replies.no_transfer_timeout", &r.no_transfer_timeout);
        if let Some(a) = &self.argument_filter {
            f("argument_filter.reply", &a.reply);
        }
        f("pre_login.reply", &self.pre_login.reply);
        opt(f, "pre_login.unknown", &self.pre_login.unknown);
        opt(f, "pre_login.too_many", &self.pre_login.too_many);
        let l = &self.login;
        f("login.user_ok", &l.user_ok);
        f("login.logged_in", &l.logged_in);
        f("login.failed", &l.failed);
        f("login.pass_without_user", &l.pass_without_user);
        f("login.already_logged_in", &l.already_logged_in);
        opt(f, "login.user_after_login", &l.user_after_login);
        opt(f, "login.user_too_long", &l.user_too_long);
        opt(f, "login.limit_reply", &l.limit_reply);
        opt(f, "login.missing_home", &l.missing_home);
        opt(f, "login.user_without_argument", &l.user_without_argument);
        opt(f, "login.same_user_after_login", &l.same_user_after_login);
        if let Some(a) = &self.anonymous {
            f("anonymous.user_ok", &a.user_ok);
            f("anonymous.bad_password", &a.bad_password);
            f("anonymous.logged_in", &a.logged_in);
        }
        if let Some(t) = &self.tls {
            for (p, r) in [
                ("auth_ok", &t.auth_ok),
                ("auth_unknown", &t.auth_unknown),
                ("already_active", &t.already_active),
                ("unavailable", &t.unavailable),
                ("pbsz_ok", &t.pbsz_ok),
                ("pbsz_before_auth", &t.pbsz_before_auth),
                ("prot_clear", &t.prot_clear),
                ("prot_private", &t.prot_private),
                ("prot_unsupported", &t.prot_unsupported),
                ("prot_unknown", &t.prot_unknown),
                ("prot_before_pbsz", &t.prot_before_pbsz),
                ("login_requires_tls", &t.login_requires_tls),
                ("data_requires_private", &t.data_requires_private),
                ("data_tls_failed", &t.data_tls_failed),
            ] {
                f(&format!("tls.{p}"), r);
            }
            opt(f, "tls.ccc", &t.ccc);
            opt(f, "tls.auth_after_login", &t.auth_after_login);
            opt(f, "tls.data_not_resumed", &t.data_not_resumed);
            opt(f, "tls.pbsz_nonzero", &t.pbsz_nonzero);
            opt(f, "tls.ccc_without_tls", &t.ccc_without_tls);
            opt(f, "tls.prot_missing", &t.prot_missing);
            opt(f, "tls.pbsz_missing", &t.pbsz_missing);
            if let Some(b) = &t.bad_hello {
                f("tls.bad_hello.reply", &b.reply);
                opt(f, "tls.bad_hello.http", &b.http);
                opt(f, "tls.bad_hello.proxy", &b.proxy);
            }
            if let Some(r) = &t.refused_users {
                f("tls.refused_users.reply", &r.reply);
            }
        }
        opt(f, "listing.missing", &self.listing.missing);
        opt(f, "listing.unreadable", &self.listing.unreadable);
        opt(
            f,
            "listing.missing_after_data",
            &self.listing.missing_after_data,
        );
        if let Some(g) = &self.listing.glob {
            opt(f, "listing.glob.no_match", &g.no_match);
            opt(f, "listing.glob.nlst_no_match", &g.nlst_no_match);
        }
        if let Some(m) = &self.mlst {
            f("mlst.not_found", &m.not_found);
            f("mlst.mlsd_not_dir", &m.mlsd_not_dir);
            f("mlst.opts_ok", &m.opts_ok);
            opt(f, "mlst.opts_ok_none", &m.opts_ok_none);
            opt(f, "mlst.opts_extra_words", &m.opts_extra_words);
            opt(f, "mlst.mlsd_not_found", &m.mlsd_not_found);
            tr(f, "mlst.mlsd", &m.mlsd);
        }
        let p = &self.passive;
        opt(f, "passive.pasv", &p.pasv);
        opt(f, "passive.epsv", &p.epsv);
        f("passive.pasv_on_ipv6", &p.pasv_on_ipv6);
        f("passive.epsv_bad_protocol", &p.epsv_bad_protocol);
        f("passive.epsv_all", &p.epsv_all);
        f("passive.after_epsv_all", &p.after_epsv_all);
        f("passive.unavailable", &p.unavailable);
        f("passive.bad_peer", &p.bad_peer);
        opt(f, "passive.epsv_bad_argument", &p.epsv_bad_argument);
        let a = &self.active;
        opt(f, "active.port", &a.port);
        opt(f, "active.eprt", &a.eprt);
        f("active.bad_syntax", &a.bad_syntax);
        f("active.eprt_bad_protocol", &a.eprt_bad_protocol);
        opt(f, "active.refuse_foreign", &a.refuse_foreign);
        opt(f, "active.refuse_privileged", &a.refuse_privileged);
        opt(f, "active.eprt_bad_syntax", &a.eprt_bad_syntax);
        opt(f, "active.eprt_refused", &a.eprt_refused);
        opt(f, "active.eprt_after_epsv_all", &a.eprt_after_epsv_all);
        opt(f, "active.port_zero", &a.port_zero);
        let t = &self.transfer;
        tr(f, "transfer.list", &t.list);
        if let Some(n) = &t.nlst {
            tr(f, "transfer.nlst", n);
        }
        tr(f, "transfer.retr", &t.retr);
        tr(f, "transfer.stor", &t.stor);
        if let Some(x) = &t.appe {
            tr(f, "transfer.appe", x);
        }
        if let Some(x) = &t.stou {
            tr(f, "transfer.stou", x);
        }
        f("transfer.no_data_connection", &t.no_data_connection);
        f("transfer.cant_open", &t.cant_open);
        f("transfer.aborted", &t.aborted);
        if let Some(r) = &t.upload_aborted {
            f("transfer.upload_aborted", r);
        }
        f("transfer.not_found", &t.not_found);
        opt(f, "transfer.is_directory", &t.is_directory);
        opt(f, "transfer.denied", &t.denied);
        opt(
            f,
            "transfer.append_restart_denied",
            &t.append_restart_denied,
        );
        opt(
            f,
            "transfer.upload_onto_directory",
            &t.upload_onto_directory,
        );
        f("transfer.upload_denied", &t.upload_denied);
        opt(f, "transfer.stall_reply", &t.stall_reply);
        if let Some(d) = &t.during {
            f("transfer.during.refused", &d.refused);
            for r in d.replies.values() {
                f("transfer.during.replies", r);
            }
            if let Some(a) = &d.abort_protected {
                f("transfer.during.abort_protected.first", &a.first);
                f("transfer.during.abort_protected.then", &a.then);
            }
        }
        if let OverCap::Abort { reply } = &t.over_cap {
            f("transfer.over_cap.reply", reply);
        }
        let c = &self.commands;
        opt(f, "commands.syst", &c.syst);
        if let Some(x) = &c.feat {
            f("commands.feat.plain", &x.plain);
            opt(f, "commands.feat.tls", &x.tls);
        }
        if let Some(x) = &c.help {
            f("commands.help.general", &x.general);
            opt(f, "commands.help.command", &x.command);
            for (k, r) in &x.topics {
                f(&format!("commands.help.topics.{k}"), r);
            }
        }
        opt(f, "commands.noop", &c.noop);
        for (group, map) in [
            ("without_argument", &c.without_argument),
            ("with_argument", &c.with_argument),
            ("after_login", &c.after_login),
            (
                "after_login_without_argument",
                &c.after_login_without_argument,
            ),
        ] {
            for (k, r) in map {
                f(&format!("commands.{group}.{k}"), r);
            }
        }
        opt(f, "commands.allo_bad", &c.allo_bad);
        if let Some(m) = &c.mff {
            for (p, r) in [
                ("ok", &m.ok),
                ("bad_argument", &m.bad_argument),
                ("bad_value", &m.bad_value),
                ("unknown_fact", &m.unknown_fact),
                ("fail", &m.fail),
                ("denied", &m.denied),
            ] {
                f(&format!("commands.mff.{p}"), r);
            }
        }
        if let Some(m) = &c.mfmt {
            for (p, r) in [
                ("ok", &m.ok),
                ("bad_argument", &m.bad_argument),
                ("bad_time", &m.bad_time),
                ("bad_date", &m.bad_date),
                ("fail", &m.fail),
                ("denied", &m.denied),
            ] {
                f(&format!("commands.mfmt.{p}"), r);
            }
        }
        f("commands.quit", &c.quit);
        if let Some(x) = &c.stat {
            f("commands.stat.general", &x.general);
            opt(f, "commands.stat.not_found", &x.not_found);
            opt(f, "commands.stat.during_transfer", &x.during_transfer);
            opt(f, "commands.stat.during_upload", &x.during_upload);
            opt(
                f,
                "commands.stat.general_after_transfer",
                &x.general_after_transfer,
            );
        }
        if let Some(x) = &c.site {
            for (k, r) in &x.commands {
                f(&format!("commands.site.commands.{k}"), r);
            }
            f("commands.site.unknown", &x.unknown);
            f("commands.site.missing_arg", &x.missing_arg);
            for (k, r) in &x.before_login {
                f(&format!("commands.site.before_login.{k}"), r);
            }
            opt(f, "commands.site.help_with_argument", &x.help_with_argument);
            for (k, r) in &x.help_topics {
                f(&format!("commands.site.help_topics.{k}"), r);
            }
            for (name, op) in [
                ("chgrp", &x.chgrp),
                ("utime", &x.utime),
                ("mkdir", &x.mkdir),
                ("rmdir", &x.rmdir),
                ("symlink", &x.symlink),
            ] {
                if let Some(o) = op {
                    f(&format!("commands.site.{name}.ok"), &o.ok);
                    f(&format!("commands.site.{name}.fail"), &o.fail);
                    f(
                        &format!("commands.site.{name}.bad_argument"),
                        &o.bad_argument,
                    );
                    opt(f, &format!("commands.site.{name}.bad_value"), &o.bad_value);
                    opt(f, &format!("commands.site.{name}.denied"), &o.denied);
                }
            }
            if let Some(c) = &x.chmod {
                opt(f, "commands.site.chmod.missing_path", &c.missing_path);
                opt(f, "commands.site.chmod.denied", &c.denied);
            }
            if let Some(c) = &x.copy {
                opt(f, "commands.site.copy.bare_cpfr", &c.bare_cpfr);
                opt(f, "commands.site.copy.bare_cpto", &c.bare_cpto);
                opt(
                    f,
                    "commands.site.copy.bare_cpto_pending",
                    &c.bare_cpto_pending,
                );
            }
            if let Some(u) = &x.umask {
                f("commands.site.umask.show", &u.show);
                f("commands.site.umask.set", &u.set);
            }
            if let Some(c) = &x.chmod {
                f("commands.site.chmod.ok", &c.ok);
                f("commands.site.chmod.fail", &c.fail);
                f("commands.site.chmod.bad_argument", &c.bad_argument);
            }
            if let Some(c) = &x.copy {
                f("commands.site.copy.cpfr_ok", &c.cpfr_ok);
                f("commands.site.copy.cpfr_fail", &c.cpfr_fail);
                f("commands.site.copy.cpto_ok", &c.cpto_ok);
                f("commands.site.copy.cpto_fail", &c.cpto_fail);
                f("commands.site.copy.cpto_without_cpfr", &c.cpto_without_cpfr);
            }
        }
        opt(f, "commands.pwd", &c.pwd);
        okfail(f, "commands.cwd", &c.cwd);
        okfail(f, "commands.cdup", &c.cdup);
        okfail(f, "commands.mkd", &c.mkd);
        okfail(f, "commands.rmd", &c.rmd);
        okfail(f, "commands.dele", &c.dele);
        okfail(f, "commands.rnfr", &c.rnfr);
        if let Some(x) = &c.rnto {
            f("commands.rnto.ok", &x.ok);
            f("commands.rnto.fail", &x.fail);
            f("commands.rnto.without_rnfr", &x.without_rnfr);
        }
        if let Some(x) = &c.size {
            f("commands.size.ok", &x.ok);
            f("commands.size.fail", &x.fail);
            opt(f, "commands.size.is_directory", &x.is_directory);
            opt(f, "commands.size.ascii_refused", &x.ascii_refused);
        }
        if let Some(x) = &c.mdtm {
            f("commands.mdtm.ok", &x.ok);
            f("commands.mdtm.fail", &x.fail);
            opt(f, "commands.mdtm.is_directory", &x.is_directory);
            if let Some(s) = &x.set {
                f("commands.mdtm.set.ok", &s.ok);
                f("commands.mdtm.set.fail", &s.fail);
            }
        }
        if let Some(x) = &c.rest {
            f("commands.rest.ok", &x.ok);
            f("commands.rest.bad", &x.bad);
        }
        f("commands.type.ascii", &c.type_.ascii);
        f("commands.type.image", &c.type_.image);
        opt(f, "commands.type.local8", &c.type_.local8);
        for (k, r) in &c.type_.values {
            f(&format!("commands.type.values.{k}"), r);
        }
        f("commands.type.unknown", &c.type_.unknown);
        for (p, x) in [("commands.mode", &c.mode), ("commands.stru", &c.stru)] {
            if let Some(x) = x {
                f(&format!("{p}.accepted"), &x.accepted);
                f(&format!("{p}.other"), &x.other);
                for (k, r) in &x.values {
                    f(&format!("{p}.values.{k}"), r);
                }
            }
        }
        opt(f, "commands.mode_block", &c.mode_block);
        opt(f, "commands.mode_compressed", &c.mode_compressed);
        opt(f, "commands.stru_record", &c.stru_record);
        if let Some(x) = &c.type_ebcdic {
            f("commands.type_ebcdic.reply", &x.reply);
        }
        if let Some(x) = &c.lang {
            f("commands.lang.ok", &x.ok);
            f("commands.lang.unsupported", &x.unsupported);
        }
        opt(f, "commands.allo", &c.allo);
        opt(f, "commands.acct", &c.acct);
        opt(f, "commands.rein", &c.rein);
        opt(f, "commands.smnt", &c.smnt);
        if let Some(x) = &c.abor {
            f("commands.abor.idle", &x.idle);
            f("commands.abor.aborted", &x.aborted);
            f("commands.abor.success", &x.success);
        }
        if let Some(x) = &c.opts {
            f("commands.opts.utf8_on", &x.utf8_on);
            opt(f, "commands.opts.utf8_off", &x.utf8_off);
            opt(f, "commands.opts.utf8_missing", &x.utf8_missing);
            f("commands.opts.unknown", &x.unknown);
        }
        opt(f, "commands.host", &c.host);
        for (k, r) in &self.custom_commands {
            f(&format!("custom_commands.{k}"), r);
        }
        for (k, r) in &self.gated_commands {
            f(&format!("gated_commands.{k}"), r);
        }
    }
}

fn check_range(path: &str, v: u64, min: u64, max: u64) -> Result<(), PersonaError> {
    if v < min || v > max {
        return Err(perr(path, format!("{v} is outside {min}..={max}")));
    }
    Ok(())
}

fn check_verb(path: &str, v: &str) -> Result<(), PersonaError> {
    if v.is_empty()
        || v.len() > 32
        || !v
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
    {
        return Err(perr(
            path,
            format!("{v:?}: verbs must be upper-case ASCII letters, digits, '-' or '_'"),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod delay_tests {
    use super::DelayRange;

    proptest::proptest! {
        #[test]
        fn picks_stay_in_range(
            min in 0u64..10_000,
            span in 0u64..10_000,
            draws in 0u32..=DelayRange::MAX_DRAWS,
            seed: u64,
        ) {
            let env = rsh_base::TestEnv::new(0, seed);
            let d = DelayRange { min_ms: min, max_ms: min + span, draws };
            for _ in 0..8 {
                let ms = u64::try_from(d.pick(&env).as_millis()).unwrap();
                proptest::prop_assert!(ms >= min && ms <= min + span);
            }
        }
    }

    #[test]
    fn more_draws_concentrate() {
        let env = rsh_base::TestEnv::new(0, 3);
        let spread = |draws: u32| {
            let d = DelayRange {
                min_ms: 0,
                max_ms: 1000,
                draws,
            };
            let mut v: Vec<u128> = (0..2000).map(|_| d.pick(&env).as_millis()).collect();
            v.sort_unstable();
            v[1900] - v[100]
        };
        assert!(spread(3) < spread(1) * 3 / 4);
    }

    #[test]
    fn too_many_draws_rejected() {
        let d = DelayRange {
            min_ms: 0,
            max_ms: 1,
            draws: DelayRange::MAX_DRAWS + 1,
        };
        assert!(d.check("x").is_err());
    }
}
