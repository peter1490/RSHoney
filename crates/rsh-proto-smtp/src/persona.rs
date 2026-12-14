//! The SMTP persona: every byte, limit and behaviour an attacker could fingerprint.
//!
//! The engine contains no product text. Everything it sends comes from an [`SmtpPersona`],
//! which deserialises from YAML or JSON. Fields are required unless documented otherwise, so
//! a persona always states the product's behaviour instead of inheriting a default.

use std::collections::BTreeMap;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rsh_base::Mechanism;
use serde::{Deserialize, Serialize};

use crate::reply::Reply;
use crate::template::Template;

/// Error raised by an inconsistent persona.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("invalid SMTP persona at `{path}`: {reason}")]
pub struct PersonaError {
    /// Dotted path of the offending field.
    pub path: String,
    /// What is wrong with it.
    pub reason: String,
}

fn perr(path: impl Into<String>, reason: impl Into<String>) -> PersonaError {
    PersonaError {
        path: path.into(),
        reason: reason.into(),
    }
}

/// Complete description of one SMTP product build as served by one decoy.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SmtpPersona {
    /// Who the host is.
    pub identity: Identity,
    /// Format of `{date}` in templates. Absent: `{date}` renders empty.
    #[serde(default)]
    pub date_format: Option<DateFormat>,
    /// The connection banner.
    pub greeting: GreetingConfig,
    /// HELO handling.
    pub helo: HeloConfig,
    /// EHLO handling and the capability lists.
    pub ehlo: EhloConfig,
    /// Case, whitespace and line-ending tolerance.
    pub syntax: SyntaxRules,
    /// Size and length limits.
    pub limits: Limits,
    /// Idle timeouts per state.
    pub timeouts: Timeouts,
    /// Error counting and the error limit.
    pub errors: ErrorPolicy,
    /// Command pipelining rules.
    pub pipelining: PipeliningPolicy,
    /// STARTTLS behaviour.
    pub starttls: StartTlsConfig,
    /// SASL authentication.
    pub auth: AuthConfig,
    /// MAIL FROM.
    pub mail: MailConfig,
    /// RCPT TO.
    pub rcpt: RcptConfig,
    /// DATA and BDAT.
    pub data: DataConfig,
    /// Domains and users the default recipient policy knows.
    pub recipients: RecipientDirectory,
    /// VRFY behaviour.
    pub vrfy: VerifyBehaviour,
    /// EXPN behaviour.
    pub expn: VerifyBehaviour,
    /// Replies not tied to one command.
    pub replies: Replies,
    /// Extra verbs answered with a fixed reply (upper-case verb → reply). They take precedence
    /// over built-in commands, so a persona can also disable one (for example `VRFY`).
    #[serde(default)]
    pub custom_commands: BTreeMap<String, Reply>,
}

/// Host identity.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Identity {
    /// Fully-qualified host name, rendered by `{hostname}`.
    pub hostname: String,
}

/// How `{date}` is rendered.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DateFormat {
    /// A `time` crate format description (version 1), for example
    /// `[weekday repr:short], [day padding:none] [month repr:short] [year] [hour]:[minute]:[second] [offset_hour sign:mandatory][offset_minute]`.
    pub format: String,
    /// Offset from UTC of the host's clock, in minutes.
    #[serde(default)]
    pub utc_offset_minutes: i16,
}

impl DateFormat {
    fn check(&self) -> Result<(), String> {
        let items = time::format_description::parse_borrowed::<1>(&self.format)
            .map_err(|e| format!("bad date format: {e}"))?;
        time::UtcOffset::from_whole_seconds(i32::from(self.utc_offset_minutes) * 60)
            .map_err(|e| format!("bad UTC offset: {e}"))?;
        time::OffsetDateTime::UNIX_EPOCH
            .format(&items)
            .map_err(|e| format!("date format cannot be rendered: {e}"))?;
        Ok(())
    }

    /// Renders `now` in this format. Returns an empty string if the format is invalid (it is
    /// checked by [`SmtpPersona::validate`]).
    pub fn render(&self, now: SystemTime) -> String {
        let secs = match now.duration_since(UNIX_EPOCH) {
            Ok(d) => i64::try_from(d.as_secs()).unwrap_or(0),
            Err(_) => 0,
        };
        let Ok(items) = time::format_description::parse_borrowed::<1>(&self.format) else {
            return String::new();
        };
        let Ok(offset) =
            time::UtcOffset::from_whole_seconds(i32::from(self.utc_offset_minutes) * 60)
        else {
            return String::new();
        };
        let Ok(dt) = time::OffsetDateTime::from_unix_timestamp(secs) else {
            return String::new();
        };
        dt.to_offset(offset).format(&items).unwrap_or_default()
    }
}

/// What to do when a client breaks a timing rule (talks before the banner, pipelines
/// without permission).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub enum ViolationAction {
    /// Process the input as if it had arrived in time.
    Tolerate,
    /// Throw away the input received early and carry on.
    DiscardInput,
    /// Send `reply` (which usually closes) instead of processing the input.
    Reject {
        /// The reply sent.
        reply: Reply,
    },
}

/// The connection banner.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GreetingConfig {
    /// The 220 banner.
    pub reply: Reply,
    /// Time before the banner is sent, in milliseconds. Input received during it is an
    /// early-talker anomaly.
    #[serde(default)]
    pub delay_ms: u64,
    /// Behaviour for a client that talks before the banner.
    pub early_talker: ViolationAction,
}

/// HELO.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HeloConfig {
    /// Reply to a valid HELO.
    pub reply: Reply,
    /// Reply to HELO without an argument.
    pub syntax: Reply,
}

/// EHLO and the capability lists.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EhloConfig {
    /// Text of the first 250 line, for example `{hostname} Hello [{client_ip}]`.
    pub first_line: Template,
    /// Keyword lines, in order, per connection state.
    pub keywords: KeywordSets,
    /// Reply to EHLO without an argument.
    pub syntax: Reply,
}

/// EHLO keyword lines per connection state. Each entry is one line after the first, in the
/// order sent, with its parameters (`SIZE {max_size}`, `AUTH NTLM LOGIN`). The engine derives
/// what it supports from these lines: `STARTTLS`, `AUTH`, `PIPELINING`, `SIZE`, `8BITMIME`,
/// `SMTPUTF8`, `CHUNKING`, `BINARYMIME`, `DSN`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeywordSets {
    /// Clear-text session, not authenticated.
    pub plain: Vec<Template>,
    /// TLS session (after STARTTLS or on an implicit-TLS port), not authenticated.
    pub tls: Vec<Template>,
    /// Clear-text session after AUTH. Absent: same as `plain`.
    #[serde(default)]
    pub plain_authenticated: Option<Vec<Template>>,
    /// TLS session after AUTH. Absent: same as `tls`.
    #[serde(default)]
    pub tls_authenticated: Option<Vec<Template>>,
}

impl KeywordSets {
    /// The list advertised in a given state.
    pub fn for_state(&self, tls: bool, authenticated: bool) -> &[Template] {
        match (tls, authenticated) {
            (false, false) => &self.plain,
            (true, false) => &self.tls,
            (false, true) => self.plain_authenticated.as_deref().unwrap_or(&self.plain),
            (true, true) => self.tls_authenticated.as_deref().unwrap_or(&self.tls),
        }
    }
}

/// Line endings accepted on command lines.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LineEnding {
    /// Only CRLF ends a line; a bare LF is part of the line.
    CrlfOnly,
    /// LF ends a line, with or without a preceding CR.
    LfAccepted,
}

/// Case and whitespace tolerance.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SyntaxRules {
    /// Verbs are matched case-insensitively (`ehlo` = `EHLO`). If false, only upper case.
    pub verbs_case_insensitive: bool,
    /// Leading spaces and tabs before the verb are ignored. If false, the line is unknown.
    pub allow_leading_whitespace: bool,
    /// Trailing spaces and tabs are ignored. If false, they are part of the arguments.
    pub allow_trailing_whitespace: bool,
    /// `MAIL FROM: <a@b>` (space after the colon) is accepted.
    pub allow_space_after_colon: bool,
    /// `MAIL FROM:a@b` (no angle brackets) is accepted.
    pub allow_missing_brackets: bool,
    /// Line endings accepted on command lines.
    pub line_ending: LineEnding,
    /// MAIL, RCPT, DATA and AUTH require HELO or EHLO first.
    pub require_helo: bool,
    /// ESMTP parameters on MAIL and RCPT are only accepted after EHLO (not HELO).
    pub params_require_ehlo: bool,
    /// Non-ASCII addresses are a syntax error unless MAIL carried `SMTPUTF8`.
    pub require_smtputf8_for_non_ascii: bool,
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
    /// Keep the first `limit` bytes, discard the rest, and process what was kept.
    Truncate,
    /// Send `reply` if any, then close.
    Disconnect {
        /// The reply sent before closing.
        #[serde(default)]
        reply: Option<Reply>,
    },
}

/// Size and length limits.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Limits {
    /// Longest command line, terminator excluded.
    pub command_line_max: usize,
    /// Longest SASL response line, terminator excluded.
    pub auth_line_max: usize,
    /// Behaviour for an over-long line.
    pub over_long_line: OverLongLine,
    /// Message size limit in bytes (`{max_size}`). Absent: unlimited (the session input
    /// limit still applies).
    #[serde(default)]
    pub max_message_size: Option<u64>,
    /// Whether `SIZE=` on MAIL is compared with the limit (the limit is always enforced on
    /// the message itself).
    pub check_declared_size_at_mail: bool,
    /// Recipients per transaction.
    pub max_recipients: u32,
    /// Messages per connection. Absent: unlimited.
    #[serde(default)]
    pub max_messages: Option<u32>,
    /// Bytes read from the client before the connection is dropped (operational bound).
    pub max_session_input_bytes: u64,
    /// Total connection time in seconds before it is closed with the timeout reply.
    pub max_session_secs: u64,
    /// Seconds a reply may take to be written before the connection is dropped.
    pub write_timeout_secs: u64,
    /// Round trips allowed in one multi-leg AUTH exchange.
    pub max_auth_legs: u32,
}

/// Idle timeouts, in seconds.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Timeouts {
    /// Waiting for a command.
    pub command_secs: u64,
    /// Waiting for message data (DATA and BDAT).
    pub data_secs: u64,
    /// Waiting for a SASL response line.
    pub auth_secs: u64,
    /// Waiting for the TLS handshake after STARTTLS.
    pub tls_handshake_secs: u64,
}

impl Timeouts {
    pub(crate) fn command(&self) -> Duration {
        Duration::from_secs(self.command_secs)
    }
    pub(crate) fn data(&self) -> Duration {
        Duration::from_secs(self.data_secs)
    }
    pub(crate) fn auth(&self) -> Duration {
        Duration::from_secs(self.auth_secs)
    }
    pub(crate) fn tls(&self) -> Duration {
        Duration::from_secs(self.tls_handshake_secs)
    }
}

/// Which replies count as errors when they do not say so themselves.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCount {
    /// Every 4xx and 5xx reply.
    Negative,
    /// Every 5xx reply.
    Permanent,
    /// Only replies with `error: true`.
    Flagged,
}

/// When the error limit takes effect.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorEnforce {
    /// Right after the error that reaches the limit.
    Immediately,
    /// When the next command arrives (it gets the limit reply instead of being processed).
    NextCommand,
}

/// Error counting.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ErrorPolicy {
    /// Errors allowed before the connection is closed. Absent: no limit.
    #[serde(default)]
    pub limit: Option<u32>,
    /// Which replies count.
    pub count: ErrorCount,
    /// When the limit takes effect.
    pub enforce: ErrorEnforce,
    /// After this many errors, every further error reply is delayed by `soft_delay_ms`.
    #[serde(default)]
    pub soft_limit: Option<u32>,
    /// Delay applied past the soft limit.
    #[serde(default)]
    pub soft_delay_ms: u64,
    /// Reply sent when the limit is reached (normally `close: true`).
    pub reply: Reply,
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

/// Pipelining rules.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PipeliningPolicy {
    /// Behaviour when a client sends more input without waiting, although PIPELINING was not
    /// advertised to it, or after a command that must end a group (RFC 2920).
    pub violation: ViolationAction,
    /// When replies are flushed.
    pub flush: FlushPolicy,
}

/// What happens to bytes the client sent after STARTTLS before the handshake.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub enum StartTlsPipelined {
    /// Discard them (correct behaviour).
    Discard,
    /// Process them after the handshake as if received over TLS (the CVE-2011-0411 class of
    /// plaintext command injection).
    Process,
    /// Send `reply` instead of the ready reply (normally closing).
    Reject {
        /// The reply sent.
        reply: Reply,
    },
}

/// STARTTLS.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StartTlsConfig {
    /// 220 reply before the handshake.
    pub ready: Reply,
    /// STARTTLS not advertised in the current state, or no TLS upgrader wired in.
    pub unavailable: Reply,
    /// STARTTLS inside TLS.
    pub already_active: Reply,
    /// STARTTLS with arguments.
    pub syntax: Reply,
    /// Bytes pipelined after STARTTLS.
    pub pipelined_input: StartTlsPipelined,
}

/// How an advertised SASL mechanism is served.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum MechanismKind {
    /// RFC 4616.
    Plain,
    /// The LOGIN mechanism (username and password prompts).
    Login,
    /// RFC 2195 challenge–response.
    CramMd5,
    /// A multi-leg exchange delegated to [`rsh_base::TokenExchangeFactory`] (NTLM, GSSAPI).
    TokenExchange {
        /// Mechanism handed to the factory.
        mechanism: Mechanism,
    },
}

/// What to do with a final token returned by a successful token exchange.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FinalToken {
    /// Send it in a 334 challenge, wait for the client's (empty) answer, then succeed.
    Challenge,
    /// Do not send it.
    Omit,
}

/// SASL authentication.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthConfig {
    /// Upper-case mechanism name → how it is served. A mechanism is usable when it is listed
    /// on the `AUTH` line of the current EHLO list and present here.
    pub mechanisms: BTreeMap<String, MechanismKind>,
    /// Accept a mechanism present in `mechanisms` even when the current EHLO list does not
    /// advertise it.
    pub accept_unadvertised: bool,
    /// Initial responses (`AUTH PLAIN <b64>`) are accepted.
    pub allow_initial_response: bool,
    /// MAIL requires a successful AUTH.
    pub required_for_mail: bool,
    /// Prompt after `AUTH PLAIN` without an initial response.
    pub plain_prompt: Reply,
    /// LOGIN username prompt.
    pub login_username_prompt: Reply,
    /// LOGIN password prompt.
    pub login_password_prompt: Reply,
    /// CRAM-MD5 challenge text before base64 (for example `<{rand_digits:10}.{unix_time}@{hostname}>`).
    #[serde(default)]
    pub cram_md5_challenge: Option<Template>,
    /// 334 reply carrying `{challenge}` (CRAM-MD5 challenge, token-exchange leg).
    pub challenge_prompt: Reply,
    /// Prompt after a token-exchange AUTH without an initial response.
    pub token_initial_prompt: Reply,
    /// What to do with a final token on success.
    pub final_token: FinalToken,
    /// Successful authentication.
    pub success: Reply,
    /// Failed authentication.
    pub failed: Reply,
    /// Mechanism unknown or not offered.
    pub unsupported: Reply,
    /// AUTH without a mechanism, or a forbidden initial response.
    pub syntax: Reply,
    /// AUTH after a successful AUTH.
    pub already_authenticated: Reply,
    /// AUTH during a mail transaction.
    pub in_transaction: Reply,
    /// Client cancelled with `*`.
    pub cancelled: Reply,
    /// A response that is not valid base64.
    pub bad_base64: Reply,
    /// Mechanism only offered under TLS, used in clear text. Absent: `unsupported`.
    #[serde(default)]
    pub encryption_required: Option<Reply>,
    /// AUTH when the current EHLO list has no AUTH line. Absent: `unsupported`.
    #[serde(default)]
    pub not_advertised: Option<Reply>,
}

/// MAIL FROM.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MailConfig {
    /// Sender accepted (`{sender}` available).
    pub ok: Reply,
    /// Malformed command or address.
    pub syntax: Reply,
    /// MAIL inside a transaction.
    pub nested: Reply,
    /// MAIL without AUTH when `auth.required_for_mail`.
    pub auth_required: Reply,
    /// Unknown or unadvertised parameter.
    pub param_not_implemented: Reply,
    /// Bad parameter value (`SIZE=abc`, `BODY=9BIT`).
    pub param_syntax: Reply,
    /// Declared size above the limit.
    pub size_exceeded: Reply,
    /// Message limit per connection reached. Absent: `nested`.
    #[serde(default)]
    pub too_many_messages: Option<Reply>,
}

/// RCPT TO.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RcptConfig {
    /// Recipient accepted (`{recipient}` available).
    pub ok: Reply,
    /// Malformed command or address.
    pub syntax: Reply,
    /// RCPT before MAIL.
    pub need_mail: Reply,
    /// Unknown user in a local domain.
    pub unknown_user: Reply,
    /// Recipient outside the local domains.
    pub relay_denied: Reply,
    /// Recipient limit reached.
    pub too_many: Reply,
    /// Unknown local users are rejected at RCPT. If false, they are accepted (the product
    /// would bounce later) and enumeration through RCPT is impossible.
    pub reject_unknown: bool,
}

/// End-of-data sequences recognised after DATA.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EndOfData {
    /// Only `CRLF . CRLF`.
    CrlfOnly,
    /// A `.` line ended by any line ending (`LF . LF`, `CRLF . LF`, `LF . CRLF`).
    AnyLineEnding,
}

/// Bare LF inside message data.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub enum BareLfPolicy {
    /// Accept and store it.
    Accept,
    /// Send `reply` (normally closing) as soon as one is seen.
    Reject {
        /// The reply sent.
        reply: Reply,
    },
}

/// What to do once a message passes the size limit.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OversizeAction {
    /// Keep reading to the end of the message, then send `data.too_large`.
    ReadAndReject,
    /// Send `data.too_large` at once and close.
    Disconnect,
}

/// DATA and BDAT.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DataConfig {
    /// The 354 reply.
    pub start: Reply,
    /// DATA with arguments.
    pub syntax: Reply,
    /// DATA or BDAT without an accepted recipient.
    pub need_rcpt: Reply,
    /// Message accepted (`{queue_id}`, `{size}` available).
    pub accepted: Reply,
    /// The mail sink failed to store the message.
    pub failed: Reply,
    /// Message above the size limit.
    pub too_large: Reply,
    /// Template of the queue identifier.
    pub queue_id: Template,
    /// End-of-data sequences.
    pub end_of_data: EndOfData,
    /// Bare LF inside the message.
    pub bare_lf: BareLfPolicy,
    /// Behaviour past the size limit.
    pub oversize: OversizeAction,
    /// Non-final BDAT chunk received (`{chunk_size}`, `{size}` available).
    pub bdat_ok: Reply,
    /// Malformed BDAT arguments.
    pub bdat_syntax: Reply,
}

/// Domains and users of the default recipient policy.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecipientDirectory {
    /// Local domains, compared case-insensitively.
    pub domains: Vec<String>,
    /// Known local parts. Absent: every local part of a local domain exists.
    #[serde(default)]
    pub users: Option<Vec<String>>,
    /// Authenticated clients may address any domain (the message still only goes to the sink).
    pub relay_for_authenticated: bool,
}

/// VRFY or EXPN behaviour.
// Persona data, built once per persona: boxing the larger variant would only complicate it.
#[allow(clippy::large_enum_variant)]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case", deny_unknown_fields)]
pub enum VerifyBehaviour {
    /// The same reply whatever the argument.
    Static {
        /// The reply sent.
        reply: Reply,
    },
    /// Ask the recipient policy (`{recipient}` available).
    Lookup {
        /// The address exists.
        known: Reply,
        /// Unknown user in a local domain.
        unknown: Reply,
        /// Address outside the local domains.
        not_local: Reply,
        /// No argument or an unparsable one.
        syntax: Reply,
    },
}

/// Replies not tied to one command.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Replies {
    /// Unknown verb.
    pub unknown_command: Reply,
    /// Empty line. Absent: `unknown_command`.
    #[serde(default)]
    pub empty_command: Option<Reply>,
    /// Arguments on a command that takes none (RSET, QUIT) and other generic syntax errors.
    pub syntax_error: Reply,
    /// Command out of sequence (DATA after BDAT, BINARYMIME with DATA).
    pub bad_sequence: Reply,
    /// MAIL, RCPT, DATA or AUTH before HELO/EHLO when `syntax.require_helo`.
    pub need_helo: Reply,
    /// NOOP.
    pub noop: Reply,
    /// RSET.
    pub rset: Reply,
    /// HELP.
    pub help: Reply,
    /// QUIT (the connection is closed after it).
    pub quit: Reply,
    /// Idle or session timeout. Absent: the connection is closed silently.
    #[serde(default)]
    pub timeout: Option<Reply>,
    /// Service shutting down.
    pub shutdown: Reply,
}

impl SmtpPersona {
    /// Checks everything serde cannot: reply codes, enhanced codes, limits, the date format,
    /// verb and mechanism names. [`crate::serve_connection`] calls it before sending a byte.
    pub fn validate(&self) -> Result<(), PersonaError> {
        if self.identity.hostname.is_empty() || self.identity.hostname.chars().any(char::is_control)
        {
            return Err(perr(
                "identity.hostname",
                "empty or contains control characters",
            ));
        }
        if let Some(df) = &self.date_format {
            df.check().map_err(|e| perr("date_format", e))?;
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
        check_range(
            "limits.command_line_max",
            l.command_line_max as u64,
            16,
            1 << 20,
        )?;
        check_range("limits.auth_line_max", l.auth_line_max as u64, 16, 1 << 20)?;
        check_range(
            "limits.max_recipients",
            u64::from(l.max_recipients),
            1,
            1 << 20,
        )?;
        check_range("limits.max_auth_legs", u64::from(l.max_auth_legs), 1, 64)?;
        check_range(
            "limits.max_session_input_bytes",
            l.max_session_input_bytes,
            1,
            u64::MAX,
        )?;
        check_range("limits.max_session_secs", l.max_session_secs, 1, 7 * 86_400)?;
        check_range("limits.write_timeout_secs", l.write_timeout_secs, 1, 86_400)?;
        let t = &self.timeouts;
        for (p, v) in [
            ("timeouts.command_secs", t.command_secs),
            ("timeouts.data_secs", t.data_secs),
            ("timeouts.auth_secs", t.auth_secs),
            ("timeouts.tls_handshake_secs", t.tls_handshake_secs),
        ] {
            check_range(p, v, 1, 86_400)?;
        }
        check_range("greeting.delay_ms", self.greeting.delay_ms, 0, 600_000)?;

        for verb in self.custom_commands.keys() {
            if verb.is_empty()
                || verb.len() > 32
                || !verb
                    .bytes()
                    .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
            {
                return Err(perr(
                    format!("custom_commands.{verb}"),
                    "verbs must be upper-case ASCII letters, digits, '-' or '_'",
                ));
            }
        }
        for name in self.auth.mechanisms.keys() {
            if name.is_empty()
                || name
                    .bytes()
                    .any(|b| b.is_ascii_lowercase() || b.is_ascii_whitespace())
            {
                return Err(perr(
                    format!("auth.mechanisms.{name}"),
                    "mechanism names must be upper case without spaces",
                ));
            }
        }
        if self
            .auth
            .mechanisms
            .values()
            .any(|k| matches!(k, MechanismKind::CramMd5))
            && self.auth.cram_md5_challenge.is_none()
        {
            return Err(perr(
                "auth.cram_md5_challenge",
                "required when a mechanism is served as cram_md5",
            ));
        }
        for (state, list) in [
            ("plain", Some(&self.ehlo.keywords.plain)),
            ("tls", Some(&self.ehlo.keywords.tls)),
            (
                "plain_authenticated",
                self.ehlo.keywords.plain_authenticated.as_ref(),
            ),
            (
                "tls_authenticated",
                self.ehlo.keywords.tls_authenticated.as_ref(),
            ),
        ] {
            for (i, kw) in list.into_iter().flatten().enumerate() {
                let src = kw.source();
                if src.trim().is_empty() || src.contains(['\r', '\n']) {
                    return Err(perr(
                        format!("ehlo.keywords.{state}[{i}]"),
                        "keyword lines must be non-empty single lines",
                    ));
                }
            }
        }
        Ok(())
    }

    /// Calls `f` for every reply in the persona, with its path.
    pub fn visit_replies(&self, f: &mut dyn FnMut(&str, &Reply)) {
        f("greeting.reply", &self.greeting.reply);
        visit_violation("greeting.early_talker", &self.greeting.early_talker, f);
        f("helo.reply", &self.helo.reply);
        f("helo.syntax", &self.helo.syntax);
        f("ehlo.syntax", &self.ehlo.syntax);
        match &self.limits.over_long_line {
            OverLongLine::Reply { reply } => f("limits.over_long_line.reply", reply),
            OverLongLine::Disconnect { reply: Some(r) } => f("limits.over_long_line.reply", r),
            _ => {}
        }
        f("errors.reply", &self.errors.reply);
        visit_violation("pipelining.violation", &self.pipelining.violation, f);
        let s = &self.starttls;
        f("starttls.ready", &s.ready);
        f("starttls.unavailable", &s.unavailable);
        f("starttls.already_active", &s.already_active);
        f("starttls.syntax", &s.syntax);
        if let StartTlsPipelined::Reject { reply } = &s.pipelined_input {
            f("starttls.pipelined_input.reply", reply);
        }
        let a = &self.auth;
        for (p, r) in [
            ("auth.plain_prompt", &a.plain_prompt),
            ("auth.login_username_prompt", &a.login_username_prompt),
            ("auth.login_password_prompt", &a.login_password_prompt),
            ("auth.challenge_prompt", &a.challenge_prompt),
            ("auth.token_initial_prompt", &a.token_initial_prompt),
            ("auth.success", &a.success),
            ("auth.failed", &a.failed),
            ("auth.unsupported", &a.unsupported),
            ("auth.syntax", &a.syntax),
            ("auth.already_authenticated", &a.already_authenticated),
            ("auth.in_transaction", &a.in_transaction),
            ("auth.cancelled", &a.cancelled),
            ("auth.bad_base64", &a.bad_base64),
        ] {
            f(p, r);
        }
        if let Some(r) = &a.encryption_required {
            f("auth.encryption_required", r);
        }
        if let Some(r) = &a.not_advertised {
            f("auth.not_advertised", r);
        }
        let m = &self.mail;
        for (p, r) in [
            ("mail.ok", &m.ok),
            ("mail.syntax", &m.syntax),
            ("mail.nested", &m.nested),
            ("mail.auth_required", &m.auth_required),
            ("mail.param_not_implemented", &m.param_not_implemented),
            ("mail.param_syntax", &m.param_syntax),
            ("mail.size_exceeded", &m.size_exceeded),
        ] {
            f(p, r);
        }
        if let Some(r) = &m.too_many_messages {
            f("mail.too_many_messages", r);
        }
        let r = &self.rcpt;
        for (p, x) in [
            ("rcpt.ok", &r.ok),
            ("rcpt.syntax", &r.syntax),
            ("rcpt.need_mail", &r.need_mail),
            ("rcpt.unknown_user", &r.unknown_user),
            ("rcpt.relay_denied", &r.relay_denied),
            ("rcpt.too_many", &r.too_many),
        ] {
            f(p, x);
        }
        let d = &self.data;
        for (p, x) in [
            ("data.start", &d.start),
            ("data.syntax", &d.syntax),
            ("data.need_rcpt", &d.need_rcpt),
            ("data.accepted", &d.accepted),
            ("data.failed", &d.failed),
            ("data.too_large", &d.too_large),
            ("data.bdat_ok", &d.bdat_ok),
            ("data.bdat_syntax", &d.bdat_syntax),
        ] {
            f(p, x);
        }
        if let BareLfPolicy::Reject { reply } = &d.bare_lf {
            f("data.bare_lf.reply", reply);
        }
        visit_verify("vrfy", &self.vrfy, f);
        visit_verify("expn", &self.expn, f);
        let g = &self.replies;
        for (p, x) in [
            ("replies.unknown_command", &g.unknown_command),
            ("replies.syntax_error", &g.syntax_error),
            ("replies.bad_sequence", &g.bad_sequence),
            ("replies.need_helo", &g.need_helo),
            ("replies.noop", &g.noop),
            ("replies.rset", &g.rset),
            ("replies.help", &g.help),
            ("replies.quit", &g.quit),
            ("replies.shutdown", &g.shutdown),
        ] {
            f(p, x);
        }
        if let Some(x) = &g.empty_command {
            f("replies.empty_command", x);
        }
        if let Some(x) = &g.timeout {
            f("replies.timeout", x);
        }
        for (verb, x) in &self.custom_commands {
            f(&format!("custom_commands.{verb}"), x);
        }
    }
}

fn visit_violation(path: &str, v: &ViolationAction, f: &mut dyn FnMut(&str, &Reply)) {
    if let ViolationAction::Reject { reply } = v {
        f(&format!("{path}.reply"), reply);
    }
}

fn visit_verify(path: &str, v: &VerifyBehaviour, f: &mut dyn FnMut(&str, &Reply)) {
    match v {
        VerifyBehaviour::Static { reply } => f(&format!("{path}.reply"), reply),
        VerifyBehaviour::Lookup {
            known,
            unknown,
            not_local,
            syntax,
        } => {
            f(&format!("{path}.known"), known);
            f(&format!("{path}.unknown"), unknown);
            f(&format!("{path}.not_local"), not_local);
            f(&format!("{path}.syntax"), syntax);
        }
    }
}

fn check_range(path: &str, v: u64, min: u64, max: u64) -> Result<(), PersonaError> {
    if v < min || v > max {
        Err(perr(path, format!("{v} is outside {min}..={max}")))
    } else {
        Ok(())
    }
}
