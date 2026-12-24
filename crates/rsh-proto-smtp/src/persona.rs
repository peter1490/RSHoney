//! The SMTP persona: every byte, limit and behaviour an attacker could fingerprint.
//!
//! The engine contains no product text. Everything it sends comes from an [`SmtpPersona`],
//! which deserialises from YAML or JSON. Fields are required unless documented otherwise, so
//! a persona always states the product's behaviour instead of inheriting a default.

use std::collections::BTreeMap;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use ipnet::IpNet;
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
    /// Built-in verbs the product does not implement (`EXPN`): answered with
    /// `replies.unknown_command`.
    #[serde(default)]
    pub disabled_commands: Vec<String>,
    /// Order in which the checks of one command are made. Absent: the engine's default order
    /// (documented on [`CheckOrder`]).
    #[serde(default)]
    pub check_order: CheckOrder,
    /// ETRN (RFC 1985). Absent: ETRN is an unknown command.
    #[serde(default)]
    pub etrn: Option<EtrnConfig>,
    /// XCLIENT (proxy attribute override). Absent: XCLIENT is an unknown command.
    #[serde(default)]
    pub xclient: Option<ProxyCommandConfig>,
    /// XFORWARD (forwarded client attributes). Absent: XFORWARD is an unknown command.
    #[serde(default)]
    pub xforward: Option<ProxyCommandConfig>,
}

// ---------------------------------------------------------------------------------------------
// Order of checks
// ---------------------------------------------------------------------------------------------

/// A check made while handling MAIL.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MailCheck {
    /// HELO/EHLO first (`replies.need_helo`, only when `syntax.require_helo`).
    NeedHelo,
    /// A transaction is already open (`mail.nested`).
    Nested,
    /// No transaction, but a refused BDAT left the session in a BDAT transfer
    /// (`mail.after_bdat`, when set).
    AfterBdat,
    /// The message limit per connection (`mail.too_many_messages`).
    TooManyMessages,
    /// AUTH first (`mail.auth_required`, only when `auth.required_for_mail`).
    AuthRequired,
    /// The command, the address and the parameters.
    Syntax,
}

/// A check made while handling RCPT.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RcptCheck {
    /// HELO/EHLO first.
    NeedHelo,
    /// MAIL first (`rcpt.need_mail`).
    NeedMail,
    /// RCPT while a BDAT transfer is in progress (`rcpt.after_bdat`, when set).
    AfterBdat,
    /// The command, the address, the parameters and the recipient limit.
    Syntax,
}

/// A check made while handling DATA.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DataCheck {
    /// Arguments after DATA (`data.syntax`).
    Syntax,
    /// HELO/EHLO first.
    NeedHelo,
    /// MAIL first (`data.need_mail`, else `rcpt.need_mail`).
    NeedMail,
    /// DATA after BDAT, or with `BODY=BINARYMIME` (`replies.bad_sequence`).
    BadSequence,
    /// No accepted recipient (`data.need_rcpt`).
    NeedRcpt,
}

/// A check made while handling BDAT.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BdatCheck {
    /// Malformed arguments (`data.bdat_syntax`).
    Syntax,
    /// Chunk announced above the chunk limit (`data.bdat_too_large`, when set).
    TooLarge,
    /// An earlier chunk of the transfer was refused (`data.bdat_discarded`, when set).
    AfterError,
    /// HELO/EHLO first.
    NeedHelo,
    /// MAIL first.
    NeedMail,
    /// No accepted recipient.
    NeedRcpt,
}

/// A check made while handling AUTH.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthCheck {
    /// The current EHLO list has no AUTH line (`auth.not_advertised`). In the default order
    /// this is part of `mechanism`.
    NotAdvertised,
    /// No mechanism (`auth.syntax`).
    Syntax,
    /// HELO/EHLO first.
    NeedHelo,
    /// Already authenticated (`auth.already_authenticated`).
    AlreadyAuthenticated,
    /// Inside a transaction (`auth.in_transaction`).
    InTransaction,
    /// The mechanism is offered and served, the initial response allowed.
    Mechanism,
}

/// A check made while handling STARTTLS.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StartTlsCheck {
    /// Arguments after STARTTLS (`starttls.syntax`).
    Syntax,
    /// TLS is already active (`starttls.already_active`).
    AlreadyActive,
    /// Not advertised or no upgrader (`starttls.unavailable`).
    Unavailable,
}

/// A check made while handling ETRN.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EtrnCheck {
    /// Inside a transaction (`etrn.in_transaction`).
    InTransaction,
    /// HELO/EHLO first (`etrn.need_helo`, when set).
    NeedHelo,
    /// Missing or malformed domain (`etrn.syntax`, `etrn.invalid`).
    Syntax,
}

/// A check made while handling XCLIENT or XFORWARD.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProxyCheck {
    /// Inside a transaction (`in_transaction`).
    InTransaction,
    /// No attribute at all (`syntax`).
    Syntax,
    /// The client is not authorised (`unauthorized`, when `allowed` is false).
    Authorization,
}

fn default_mail_checks() -> Vec<MailCheck> {
    use MailCheck::*;
    vec![
        NeedHelo,
        Nested,
        AfterBdat,
        TooManyMessages,
        AuthRequired,
        Syntax,
    ]
}
fn default_rcpt_checks() -> Vec<RcptCheck> {
    use RcptCheck::*;
    vec![NeedHelo, NeedMail, AfterBdat, Syntax]
}
fn default_data_checks() -> Vec<DataCheck> {
    use DataCheck::*;
    vec![Syntax, NeedHelo, NeedMail, BadSequence, NeedRcpt]
}
fn default_bdat_checks() -> Vec<BdatCheck> {
    use BdatCheck::*;
    vec![Syntax, TooLarge, AfterError, NeedHelo, NeedMail, NeedRcpt]
}
fn default_auth_checks() -> Vec<AuthCheck> {
    use AuthCheck::*;
    vec![
        Syntax,
        NeedHelo,
        AlreadyAuthenticated,
        InTransaction,
        Mechanism,
    ]
}
fn default_starttls_checks() -> Vec<StartTlsCheck> {
    use StartTlsCheck::*;
    vec![Syntax, AlreadyActive, Unavailable]
}
fn default_etrn_checks() -> Vec<EtrnCheck> {
    use EtrnCheck::*;
    vec![InTransaction, NeedHelo, Syntax]
}
fn default_proxy_checks() -> Vec<ProxyCheck> {
    use ProxyCheck::*;
    vec![InTransaction, Syntax, Authorization]
}

/// Order of the checks inside each command. A check left out of a list is not made (a
/// product without that rule); the first check that fails gives the reply. Each list
/// defaults to the order shown.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CheckOrder {
    /// Default `[need_helo, nested, after_bdat, too_many_messages, auth_required, syntax]`.
    #[serde(default = "default_mail_checks")]
    pub mail: Vec<MailCheck>,
    /// Default `[need_helo, need_mail, after_bdat, syntax]`.
    #[serde(default = "default_rcpt_checks")]
    pub rcpt: Vec<RcptCheck>,
    /// Default `[syntax, need_helo, need_mail, bad_sequence, need_rcpt]`.
    #[serde(default = "default_data_checks")]
    pub data: Vec<DataCheck>,
    /// Default `[syntax, too_large, after_error, need_helo, need_mail, need_rcpt]`. A refused
    /// chunk is still read off the wire, except after `syntax` and `too_large` (the size is
    /// unknown or not worth reading; those replies normally close).
    #[serde(default = "default_bdat_checks")]
    pub bdat: Vec<BdatCheck>,
    /// Default `[syntax, need_helo, already_authenticated, in_transaction, mechanism]`.
    #[serde(default = "default_auth_checks")]
    pub auth: Vec<AuthCheck>,
    /// Default `[syntax, already_active, unavailable]`.
    #[serde(default = "default_starttls_checks")]
    pub starttls: Vec<StartTlsCheck>,
    /// Default `[in_transaction, need_helo, syntax]`.
    #[serde(default = "default_etrn_checks")]
    pub etrn: Vec<EtrnCheck>,
    /// XCLIENT and XFORWARD. Default `[in_transaction, syntax, authorization]`.
    #[serde(default = "default_proxy_checks")]
    pub proxy: Vec<ProxyCheck>,
}

impl Default for CheckOrder {
    fn default() -> Self {
        Self {
            mail: default_mail_checks(),
            rcpt: default_rcpt_checks(),
            data: default_data_checks(),
            bdat: default_bdat_checks(),
            auth: default_auth_checks(),
            starttls: default_starttls_checks(),
            etrn: default_etrn_checks(),
            proxy: default_proxy_checks(),
        }
    }
}

impl CheckOrder {
    fn check(&self) -> Result<(), PersonaError> {
        fn unique<T: Ord + Copy>(path: &str, list: &[T]) -> Result<(), PersonaError> {
            let mut seen = std::collections::BTreeSet::new();
            if list.iter().all(|x| seen.insert(*x)) {
                Ok(())
            } else {
                Err(perr(path, "a check is listed twice"))
            }
        }
        unique("check_order.mail", &self.mail)?;
        unique("check_order.rcpt", &self.rcpt)?;
        unique("check_order.data", &self.data)?;
        unique("check_order.bdat", &self.bdat)?;
        unique("check_order.auth", &self.auth)?;
        unique("check_order.starttls", &self.starttls)?;
        unique("check_order.etrn", &self.etrn)?;
        unique("check_order.proxy", &self.proxy)
    }
}

// ---------------------------------------------------------------------------------------------
// ETRN, XCLIENT, XFORWARD
// ---------------------------------------------------------------------------------------------

/// ETRN (RFC 1985). `{domain}` is the argument without its `@` or `#` option character.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EtrnConfig {
    /// Queue run started (domain listed in `domains`).
    pub ok: Reply,
    /// Any other domain.
    pub refused: Reply,
    /// No argument, or more than one.
    pub syntax: Reply,
    /// An argument that is not a domain name or address literal. Absent: `syntax`.
    #[serde(default)]
    pub invalid: Option<Reply>,
    /// Inside a transaction.
    pub in_transaction: Reply,
    /// Before HELO/EHLO. Absent: ETRN is allowed before HELO.
    #[serde(default)]
    pub need_helo: Option<Reply>,
    /// Domains whose queue the product would run (compared case-insensitively).
    #[serde(default)]
    pub domains: Vec<String>,
}

/// XCLIENT or XFORWARD: attributes a proxy sends about the real client. The engine never
/// changes the connection's addresses; it records what was claimed, and lets an XCLIENT claim
/// change later decisions only as `effects` says.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProxyCommandConfig {
    /// The decoy behaves as if the client were an authorised proxy.
    pub allowed: bool,
    /// Attributes accepted (`allowed` only). For XCLIENT the session restarts: the client
    /// must send EHLO again; the reply is usually a new 220 greeting.
    pub ok: Reply,
    /// The client is not authorised.
    pub unauthorized: Reply,
    /// No attribute at all; once authorised, also an attribute that is not `NAME=value`.
    pub syntax: Reply,
    /// Inside a transaction.
    pub in_transaction: Reply,
    /// Upper-case attribute names accepted when `allowed`; empty: any. Others get
    /// `bad_attribute` (or `syntax` when absent).
    #[serde(default)]
    pub attributes: Vec<String>,
    /// Unknown attribute name (`{param}`). Absent: `syntax`.
    #[serde(default)]
    pub bad_attribute: Option<Reply>,
    /// A word that is not `NAME=value`. Absent: as `bad_attribute`.
    #[serde(default)]
    pub not_a_pair: Option<Reply>,
    /// `NAME=` with nothing after it is not a pair.
    #[serde(default)]
    pub require_value: bool,
    /// What a value may be, by upper-case attribute name; an attribute not listed takes
    /// anything.
    #[serde(default)]
    pub values: BTreeMap<String, ProxyValue>,
    /// A value its attribute does not take (`{param}` is the name, `{value}` the value).
    /// Absent: `syntax`.
    #[serde(default)]
    pub bad_value: Option<Reply>,
    /// Longest value as sent, in bytes, checked before the name. Absent: no limit beyond the
    /// line length.
    #[serde(default)]
    pub max_value_length: Option<usize>,
    /// A longer value. Absent: `bad_value`, or else `syntax`.
    #[serde(default)]
    pub value_too_long: Option<Reply>,
    /// The decoded value ends at its first NUL, as a C string does (`NAME=a+00b` is `a`).
    #[serde(default)]
    pub values_end_at_nul: bool,
    /// What `{value}` shows for each byte of a refused value that is not printable (ASCII
    /// control, DEL, or not UTF-8) and for each character its attribute masks
    /// (`values.<name>.echo_masked`). Absent: control characters are left out.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value_mask: Option<char>,
    /// XCLIENT only: what the claims change. Absent: they are only recorded.
    #[serde(default)]
    pub effects: Option<XclientEffects>,
}

/// The values one XCLIENT or XFORWARD attribute takes (after xtext decoding).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProxyValue {
    /// Words accepted as they are, compared case-insensitively.
    #[serde(default)]
    pub words: Vec<String>,
    /// The form any other value must have. Absent: only the words are accepted.
    #[serde(default)]
    pub form: Option<ProxyForm>,
    /// Longest value of that form, in bytes.
    #[serde(default)]
    pub max_length: Option<usize>,
    /// Characters of a refused value that `{value}` shows as the command's `value_mask`.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub echo_masked: String,
}

/// A form of XCLIENT or XFORWARD value.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProxyForm {
    /// A dotted IPv4 address.
    Ipv4,
    /// A dotted IPv4 address, or `IPV6:` followed by an IPv6 address.
    Ip,
    /// Decimal digits.
    Number,
    /// Labels of letters, digits, `-` and `_`, at most 63 bytes each, none empty or starting
    /// or ending with `-`; not all digits and dots.
    Hostname,
}

/// How accepted XCLIENT claims change later decisions. With this present, a claimed `ADDR`
/// stands for the client's address (until another `ADDR` replaces it) wherever the recipient
/// policy looks at it.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct XclientEffects {
    /// `LOGIN=name` counts as authentication (relaying, and MAIL where authentication is
    /// required) until the next XCLIENT, which drops it unless it names a login again.
    /// `LOGIN=[UNAVAILABLE]` names nobody.
    #[serde(default)]
    pub login_authenticates: bool,
    /// Who may send XCLIENT. Once a claimed `ADDR` lies outside these networks, XCLIENT is
    /// neither announced nor accepted. Empty: a claim withdraws nothing.
    #[serde(default)]
    pub authorized_networks: Vec<IpNet>,
}

// ---------------------------------------------------------------------------------------------
// Smaller rule sets
// ---------------------------------------------------------------------------------------------

/// Which characters a HELO/EHLO name may contain.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HeloCharset {
    /// Anything but control characters.
    #[default]
    Any,
    /// Letters, digits, `-`, `.` and `_` (or an address literal).
    Hostname,
    /// Letters, digits, `-` and `.` only (or an address literal).
    StrictHostname,
}

/// Validation of the HELO/EHLO argument. A name breaking a rule gets `reply` (EHLO:
/// `ehlo_reply` when set), or is accepted and only reported when `reply` is absent.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HeloValidation {
    /// Longest name, in bytes. Absent: no limit beyond the line length.
    #[serde(default)]
    pub max_length: Option<usize>,
    /// More than one word is invalid. If false, the whole argument is the name.
    #[serde(default)]
    pub single_word: bool,
    /// Characters allowed.
    #[serde(default)]
    pub charset: HeloCharset,
    /// A name that is not an address literal must contain a dot.
    #[serde(default)]
    pub require_dot: bool,
    /// An address literal (`[192.0.2.1]`, `[IPv6:…]`) must contain a valid address.
    #[serde(default)]
    pub validate_literals: bool,
    /// Reply to an invalid HELO name. Absent: accepted and reported.
    #[serde(default)]
    pub reply: Option<Reply>,
    /// Reply to an invalid EHLO name. Absent: `reply`.
    #[serde(default)]
    pub ehlo_reply: Option<Reply>,
}

/// Lines refused before they are parsed as commands (HTTP requests, mail headers sent as
/// commands). Such a line gets `reply`, which normally closes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ForbiddenCommands {
    /// Verbs refused, compared case-insensitively (`GET`, `POST`, `CONNECT`).
    #[serde(default)]
    pub verbs: Vec<String>,
    /// A line whose first word contains `:` (a header line).
    #[serde(default)]
    pub header_lines: bool,
    /// A line whose first byte (after allowed leading blanks) is not an ASCII letter.
    #[serde(default)]
    pub non_letter_start: bool,
    /// The reply sent.
    pub reply: Reply,
}

/// How `{size}` counts message bytes.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SizeCount {
    /// Bytes as received (after dot-unstuffing for DATA).
    #[default]
    Raw,
    /// Bytes after line-end normalisation: every line counts its content plus CRLF (a bare
    /// LF becomes CRLF), and a last line without line end gets one.
    NormalisedLines,
}

/// Which replies the soft-limit delay applies to.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SoftDelayScope {
    /// Only replies that count as errors.
    #[default]
    Errors,
    /// Every reply, once the soft limit has been reached.
    AllReplies,
}

/// Commands without effect ("junk") that count as errors once a limit is passed.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JunkPolicy {
    /// Junk commands that never count; each later one counts as one error (after its reply).
    pub limit: u32,
    /// Upper-case verbs that are junk (`NOOP`, `RSET`, `VRFY`…).
    pub commands: Vec<String>,
    /// An accepted message resets the count.
    #[serde(default)]
    pub reset_on_message: bool,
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
    /// Without a delay, input received within this many milliseconds of the connection is
    /// an early talker; the banner waits for the end of the window (it is sent at once when
    /// the window is 0). A few milliseconds approximate a product that checks for pending
    /// input without waiting. With `delay_ms > 0` the whole delay is watched instead.
    #[serde(default)]
    pub early_talker_window_ms: u64,
    /// With no delay and no window: just before the banner, look once, without waiting,
    /// whether input has already arrived. A client is only caught if its bytes got there
    /// first.
    #[serde(default)]
    pub early_talker_pending_check: bool,
}

/// HELO.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HeloConfig {
    /// Reply to a valid HELO.
    pub reply: Reply,
    /// Reply to HELO without an argument.
    pub syntax: Reply,
    /// Rules on the HELO and EHLO argument. Absent: any non-empty argument is accepted.
    #[serde(default)]
    pub validation: Option<HeloValidation>,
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
    /// A recipient (`RCPT`, `VRFY`) whose local part ends in `@` (`a@@domain`, `"a@"@domain`)
    /// is a bad address. Senders are not affected.
    #[serde(default)]
    pub reject_at_before_domain: bool,
    /// A reply that echoes a parameter (`{param}`) repeats its control bytes as sent (CR, LF
    /// and NUL are never repeated). Default: control characters are removed.
    #[serde(default)]
    pub echo_control_bytes: bool,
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
    /// A command line ends at its first NUL byte (C-string handling); the rest is ignored.
    #[serde(default)]
    pub truncate_at_nul: bool,
    /// CR bytes at the end of a command line are removed (`NOOP\r\r\n` is `NOOP`).
    #[serde(default)]
    pub strip_trailing_cr: bool,
    /// A tab may separate the verb from its arguments, like a space.
    #[serde(default)]
    pub tab_separates: bool,
    /// A MAIL or RCPT path may be a bare local part (`<jsmith>`), not only `postmaster`.
    #[serde(default)]
    pub allow_bare_local_part: bool,
    /// Angle brackets may be nested around a path (`<<a@b>>` is `<a@b>`).
    #[serde(default)]
    pub nested_brackets: bool,
    /// How MAIL, RCPT and VRFY addresses and ESMTP parameters are read.
    #[serde(default)]
    pub envelope: EnvelopeSyntax,
    /// An address (quoting removed) that starts with `-` is a syntax error.
    #[serde(default)]
    pub refuse_leading_hyphen: bool,
}

/// How envelope addresses and parameters are read.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EnvelopeSyntax {
    /// The address as written between the brackets (quoted local parts allowed), and
    /// parameters of the form `KEY[=VALUE]`; anything else is a syntax error.
    #[default]
    Literal,
    /// The address as RFC 822 tokens: comments and blanks are dropped, a quoted string or
    /// `\x` stands for its text, control characters show as spaces, `,` and `;` separate
    /// addresses (only one may be non-empty), `phrase <address>` is the address, trailing
    /// `>`s are ignored, and the domain must be a host name or an address literal
    /// (`[IPv4]`, `[IPv6:...]`). `nested_brackets` does not apply: one layer of outer
    /// brackets is removed. Parameters are words split at blanks outside quotes and
    /// brackets, taken whole; one that is not known is answered as not implemented.
    Tokens,
}

/// How DSN parameter values are read.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DsnSyntax {
    /// RFC 3461: `NOTIFY` items are exact, `ENVID` is xtext of at most 100 bytes, `ORCPT`
    /// is `type;xtext` with a non-empty address.
    #[default]
    Rfc3461,
    /// Looser and stricter as observed on a reference: empty `NOTIFY` items are ignored,
    /// `ENVID` may hold `=` and has no length limit but must decode to printable ASCII,
    /// `ORCPT` needs a type and well-formed `+` escapes only (the address may be empty), and
    /// each of `RET`, `ENVID`, `NOTIFY` and `ORCPT` is accepted once per command.
    Relaxed,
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

/// How a command line longer than the server's read buffer is taken.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LineSplit {
    /// A line of more bytes than this, terminator included, is cut there; every piece is
    /// handled as a line of its own (`command_line_max` and `over_long_line` apply to each).
    pub bytes: usize,
    /// Close after the reply to the last piece.
    #[serde(default)]
    pub close_after: bool,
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
    /// Servers that take a very long line in pieces, each as a command of its own. Absent:
    /// a line is read to its end whatever its length.
    #[serde(default)]
    pub command_line_split: Option<LineSplit>,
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
    /// Longest MAIL or RCPT path, brackets excluded.
    #[serde(default = "default_max_path")]
    pub max_path_length: usize,
    /// Longest value echoed in a reply from client input (`{sender}`, `{param}`…), in
    /// characters.
    #[serde(default = "default_echo_max")]
    pub echo_max_chars: usize,
    /// How long, in milliseconds, a client that no longer takes replies is still read, so that
    /// what it had already sent is recorded. Zero reads nothing more.
    #[serde(default = "default_close_grace_ms")]
    pub close_grace_ms: u64,
    /// Bytes read at most from such a client.
    #[serde(default = "default_close_grace_bytes")]
    pub close_grace_bytes: u64,
    /// Connections one client address may have open at once, and what the next one is told
    /// before it is closed. Needs `SmtpHandler::connection_counter`. A client that may send
    /// XCLIENT is not counted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_connections: Option<ClientConnections>,
    /// How often one client address may do some things within a time window, and what it is
    /// told beyond that. Needs `SmtpHandler::connection_counter`. A client that may send
    /// XCLIENT is not counted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_rates: Option<ClientRates>,
    /// How long, in milliseconds, the password policy is waited for. An attempt it has not
    /// answered by then is refused, and recorded as refused.
    #[serde(default = "default_auth_wait_ms")]
    pub auth_wait_ms: u64,
    /// Bytes kept at most of a line that holds a secret and arrives cut in pieces
    /// (`command_line_split`).
    #[serde(default = "default_max_secret_bytes")]
    pub max_secret_bytes: usize,
}

fn default_close_grace_ms() -> u64 {
    2000
}
fn default_close_grace_bytes() -> u64 {
    1 << 20
}
fn default_auth_wait_ms() -> u64 {
    30_000
}
fn default_max_secret_bytes() -> usize {
    1 << 16
}

fn default_max_path() -> usize {
    256
}
fn default_echo_max() -> usize {
    256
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
    /// Which replies the soft delay applies to.
    #[serde(default)]
    pub soft_delay_scope: SoftDelayScope,
    /// The soft delay is applied before every line of a multi-line reply.
    #[serde(default)]
    pub soft_delay_per_line: bool,
    /// An accepted message resets the error count (before its reply is sent).
    #[serde(default)]
    pub reset_on_message: bool,
    /// Reply sent when the limit is reached (normally `close: true`).
    pub reply: Reply,
    /// Commands without effect that count as errors past a limit. Absent: none.
    #[serde(default)]
    pub junk: Option<JunkPolicy>,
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
    /// Commands that must end a pipelined group. Absent: the RFC 2920 list (`EHLO`, `HELO`,
    /// `DATA`, `VRFY`, `EXPN`, `TURN`, `QUIT`, `NOOP`, `AUTH`).
    #[serde(default)]
    pub group_end: Option<Vec<String>>,
    /// Commands never checked for pipelined input (`QUIT`).
    #[serde(default)]
    pub exempt: Vec<String>,
    /// Unknown verbs, empty lines and unparsable lines are checked too. If false, only
    /// commands the engine handles are.
    #[serde(default = "yes")]
    pub check_unknown_commands: bool,
    /// Held replies are written before a delayed reply waits. If false, the delayed reply
    /// waits first and is written together with the replies held before it.
    #[serde(default = "yes")]
    pub flush_before_delay: bool,
}

fn yes() -> bool {
    true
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

/// A wait that grows with the failures of one client address, across its connections, as
/// Dovecot's authentication penalty does. It applies to the password mechanisms (PLAIN,
/// LOGIN, CRAM-MD5) before their first prompt or their verdict. The state is kept by the
/// handler's [`connection_counter`](crate::SmtpHandler::connection_counter), which the
/// connections of a listener share; without one there is no penalty. A successful
/// authentication forgets the address.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FailurePenalty {
    /// The wait before an exchange by the count of failures against the address: the first
    /// entry for a count of one, the last one for its length and more.
    pub delays_ms: Vec<u64>,
    /// A count is forgotten when nothing has raised it for this long.
    pub forget_secs: u64,
    /// A user and password that have raised the count do not raise it again; this many are
    /// remembered per address. CRAM-MD5, where no password is seen, always raises it.
    pub remembered: u32,
    /// The record of an address is dropped this long after it was last raised.
    pub record_secs: u64,
    /// The mail server stops waiting for its authentication server after a while; the
    /// attempt then counts for nothing. Absent: it waits as long as the penalty.
    #[serde(default)]
    pub give_up: Option<PenaltyGiveUp>,
}

/// The mail server's patience with its authentication server.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PenaltyGiveUp {
    /// How long it waits.
    pub after_ms: u64,
    /// What the client is told then.
    pub reply: Reply,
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
    /// What the client sends instead of a TLS hello is looked at first: nothing is decided
    /// before the five bytes of a record header, at most one record is waited for, and input
    /// that does not start a TLS record closes the connection without a byte (OpenSSL does
    /// so for a plaintext command, garbage or an HTTP request). Default: everything goes to
    /// the upgrader.
    #[serde(default)]
    pub silent_on_non_tls: bool,
    /// Alerts the product's TLS library sends for a first record it rejects before reading a
    /// hello, with the bytes as hexadecimal digits. Used only with `silent_on_non_tls`; a
    /// record not listed here goes to the upgrader.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hello_alerts: Option<HelloAlerts>,
    /// The service refuses commands until the client has upgraded to TLS (a submission
    /// service with mandatory TLS). Absent: TLS is optional.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub required: Option<TlsRequired>,
}

/// Fixed alerts for a first TLS record that is no ClientHello. Each value is hexadecimal and
/// at most 64 bytes.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HelloAlerts {
    /// The record is an alert (content type 21).
    #[serde(default)]
    pub alert_record: Option<String>,
    /// The record announces more than the protocol allows.
    #[serde(default)]
    pub oversized_record: Option<String>,
    /// A handshake record whose message is not a ClientHello.
    #[serde(default)]
    pub not_client_hello: Option<String>,
    /// A handshake record of version 3.0 (SSL 3.0).
    #[serde(default)]
    pub ssl3_record: Option<String>,
    /// Any other record: application data, or a type the protocol does not have.
    #[serde(default)]
    pub other_record: Option<String>,
    /// The alerts of `alert_record` and `other_record` carry the version of the client's
    /// record instead of the one written in them.
    #[serde(default)]
    pub echo_record_version: bool,
    /// An SSLv2 form of a ClientHello that announces fewer bytes than a hello has.
    #[serde(default)]
    pub sslv2_short: Option<String>,
    /// An SSLv2 form of a ClientHello that names a version before SSL 3.0, or none that
    /// exists.
    #[serde(default)]
    pub sslv2_version: Option<String>,
    /// Handshake and ChangeCipherSpec records without a body that are passed over before
    /// the hello (OpenSSL reads past 32). Absent: they go to the upgrader like anything else.
    #[serde(default)]
    pub empty_records: Option<u8>,
    /// The alert for one empty record more than `empty_records`.
    #[serde(default)]
    pub excess_empty_record: Option<String>,
    /// The alert for bytes of no TLS version that follow an empty record. Without one before
    /// them such bytes are closed on without a byte.
    #[serde(default)]
    pub version_after_empty_record: Option<String>,
}

/// A limit on the connections of one client address (Postfix:
/// `smtpd_client_connection_count_limit`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClientConnections {
    /// The most connections open at once.
    pub max: u32,
    /// Sent instead of the greeting to the connection over the limit, which is then closed.
    pub reply: Reply,
}

/// Longest window of [`ClientRates`].
pub const MAX_RATE_WINDOW_SECS: u64 = 86_400;

/// Rates of one client address over a time window (Postfix: `smtpd_client_*_rate_limit` and
/// `anvil_rate_time_unit`). A window starts with the first event counted in it; the first
/// event more than `window_secs` later starts the next. A rate that is absent is not
/// limited. Refused events are counted too.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClientRates {
    /// Length of the window in seconds, 1 to [`MAX_RATE_WINDOW_SECS`].
    pub window_secs: u64,
    /// Connections. The reply is sent instead of the greeting and the connection is closed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub connections: Option<RateLimit>,
    /// `AUTH` commands, counted before anything else is looked at.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth: Option<RateLimit>,
    /// `MAIL` commands that have their `FROM:`, counted before the address is read.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mail: Option<RateLimit>,
    /// `RCPT` commands inside a transaction that have their `TO:`, counted before the
    /// address is read.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recipients: Option<RateLimit>,
    /// TLS sessions made with `STARTTLS`, counted after each handshake. Resumed sessions
    /// are counted too.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub new_tls_sessions: Option<TlsSessionRate>,
}

/// The limit of [`ClientRates`] on TLS sessions.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TlsSessionRate {
    /// The most sessions in one window.
    pub max: u32,
    /// Reply to `STARTTLS` once more than `max` have been made; the connection stays.
    pub refused: Reply,
    /// Sent over TLS to the session that is one too many, which is then closed.
    pub closed: Reply,
}

/// One limit of [`ClientRates`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RateLimit {
    /// The most events in one window.
    pub max: u32,
    /// The reply beyond that.
    pub reply: Reply,
}

/// Commands refused in clear text when TLS is mandatory.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TlsRequired {
    /// Reply to a known, enabled command that is not exempt (usually `530`).
    pub reply: Reply,
    /// Upper-case verbs that work in clear text (`EHLO`, `STARTTLS`, ...). Unknown and
    /// disabled verbs get their usual reply.
    pub exempt: Vec<String>,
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
    /// Google's XOAUTH2 (`user=…^Aauth=Bearer …^A^A`): the bearer token is captured.
    Xoauth2,
    /// RFC 7628 OAUTHBEARER (GS2 header and `auth=Bearer …`): the bearer token is captured.
    #[serde(rename = "oauthbearer")]
    OAuthBearer,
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
    /// An initial response (`AUTH PLAIN <b64>`) that is not valid base64. Absent:
    /// `bad_base64`.
    #[serde(default)]
    pub bad_base64_initial: Option<Reply>,
    /// Reply when the `AUTH` command has more words than a mechanism and one initial
    /// response. Absent: the rest of the line is the initial response.
    #[serde(default)]
    pub extra_words: Option<Reply>,
    /// PLAIN with an authorisation identity that differs from the user name fails (the
    /// product allows no acting for another user), whatever the password.
    #[serde(default)]
    pub foreign_authzid_fails: bool,
    /// LOGIN fails at once on an empty user name, without asking for a password.
    #[serde(default)]
    pub login_empty_username_fails: bool,
    /// `{mechanism}` is the mechanism word as the client typed it. Default: upper case.
    #[serde(default)]
    pub echo_mechanism_as_sent: bool,
    /// `AUTH CRAM-MD5 <response>` is not refused: the initial response is dropped and the
    /// challenge sent.
    #[serde(default)]
    pub cram_md5_ignores_initial_response: bool,
    /// Reply to an answer to a challenge longer than `limits.auth_line_max`. Absent:
    /// `bad_base64`.
    #[serde(default)]
    pub response_too_long: Option<Reply>,
    /// `AUTH LOGIN =` (the explicit empty initial response) is prompted for the user name,
    /// as if there were none.
    #[serde(default)]
    pub login_empty_initial_prompts: bool,
    /// A continuation line of `=` is not base64 (Dovecot behind Postfix), where otherwise it
    /// reads as the empty response it stands for in an `AUTH` command.
    #[serde(default)]
    pub continuation_equals_is_invalid: bool,
    /// A wait that grows with the failures of one client address (Dovecot's authentication
    /// penalty). Absent: none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failure_penalty: Option<FailurePenalty>,
    /// Mechanism only offered under TLS, used in clear text. Absent: `unsupported`.
    #[serde(default)]
    pub encryption_required: Option<Reply>,
    /// AUTH when the current EHLO list has no AUTH line. Absent: `unsupported`.
    #[serde(default)]
    pub not_advertised: Option<Reply>,
    /// XOAUTH2 / OAUTHBEARER failure: error document (JSON, before base64) sent in a
    /// `challenge_prompt` before `failed`, as RFC 7628 §3.2.2 describes; the client's answer
    /// is read and ignored. Absent: `failed` is sent at once.
    #[serde(default)]
    pub oauth_error: Option<Template>,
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
    /// MAIL without a transaction during a failed BDAT transfer. Absent: MAIL proceeds.
    #[serde(default)]
    pub after_bdat: Option<Reply>,
    /// The command is well formed but the address is not (`MAIL FROM:<a b>`). Absent:
    /// `syntax`.
    #[serde(default)]
    pub address_syntax: Option<Reply>,
    /// Bad value of one parameter, by upper-case keyword (`SIZE`, `RET`, `NOTIFY`…), for MAIL
    /// and RCPT. `{param}` is the parameter as sent. Others: `param_syntax`.
    #[serde(default)]
    pub param_value_errors: BTreeMap<String, Reply>,
    /// A known parameter that needs a value was sent without one (`SIZE`). Absent:
    /// `param_syntax`.
    #[serde(default)]
    pub param_missing_value: Option<Reply>,
    /// `SIZE=` value too large to be represented. Absent: the `SIZE` value error.
    #[serde(default)]
    pub size_overflow: Option<Reply>,
    /// Parameter keywords accepted even when their extension is not advertised (`AUTH`).
    #[serde(default)]
    pub params_without_extension: Vec<String>,
    /// The same parameter twice is accepted (the last value wins). If false, it is
    /// `param_syntax`.
    #[serde(default)]
    pub allow_duplicate_params: bool,
    /// DSN parameters whose values are checked (RFC 3461: `RET=FULL|HDRS`, `ENVID` and
    /// `ORCPT` xtext, `NOTIFY=NEVER` or a list of `SUCCESS`, `FAILURE`, `DELAY`); a bad value
    /// gets its `param_value_errors` entry. Others are accepted as sent.
    #[serde(default)]
    pub dsn_checks: Vec<String>,
    /// How the values `dsn_checks` names are checked.
    #[serde(default)]
    pub dsn_syntax: DsnSyntax,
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
    /// The command is well formed but the address is not. Absent: `syntax`.
    #[serde(default)]
    pub address_syntax: Option<Reply>,
    /// Every recipient of a client that has not authenticated (and is not in
    /// `recipients.relay_networks`) is refused with this reply, local ones included
    /// (`permit_sasl_authenticated,reject` on a submission service), and so is the address
    /// of a `VRFY`, with `{recipient}` the address without its brackets. A bare
    /// `postmaster`, without a domain, is taken from anyone. Absent: recipients are judged
    /// by the recipient policy.
    #[serde(default)]
    pub unauthenticated: Option<Reply>,
    /// RCPT while a BDAT transfer is in progress. Absent: RCPT is handled as usual.
    #[serde(default)]
    pub after_bdat: Option<Reply>,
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
    /// DATA or BDAT without MAIL. Absent: `rcpt.need_mail`.
    #[serde(default)]
    pub need_mail: Option<Reply>,
    /// Message accepted after `BDAT … LAST` (`{queue_id}`, `{size}`). Absent: `accepted`.
    #[serde(default)]
    pub bdat_accepted: Option<Reply>,
    /// BDAT announcing a chunk larger than the message size limit (normally closing).
    /// Absent: the chunk is read and the message rejected at its end.
    #[serde(default)]
    pub bdat_too_large: Option<Reply>,
    /// Chunks larger than this get `bdat_too_large`. Absent: the message size limit.
    #[serde(default)]
    pub bdat_chunk_limit: Option<u64>,
    /// The chunk limit covers the message received so far (counted as `size_count`) plus the
    /// announced chunk, not the chunk alone.
    #[serde(default)]
    pub bdat_limit_includes_message: bool,
    /// `BDAT 0` without `LAST`, whatever the state: refused with this reply, and the
    /// transfer counts as failed. Absent: an empty chunk like any other.
    #[serde(default)]
    pub bdat_null: Option<Reply>,
    /// A refused BDAT chunk that is not `LAST` leaves the session in a failed BDAT transfer,
    /// even without a transaction: later chunks are read and discarded with this reply
    /// (`{chunk_size}`), DATA gets `replies.bad_sequence`, `LAST` (or RSET, HELO/EHLO,
    /// STARTTLS) ends it; a refused `LAST` chunk ends the transaction at once. Absent: a
    /// refused chunk changes nothing.
    #[serde(default)]
    pub bdat_discarded: Option<Reply>,
    /// How `{size}` counts bytes in the replies that end a DATA or BDAT message.
    #[serde(default)]
    pub size_count: SizeCount,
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
    /// Client networks that may address any domain without authenticating. Matched against
    /// the peer, or the address XCLIENT claimed where `xclient.effects` applies.
    #[serde(default)]
    pub relay_networks: Vec<IpNet>,
    /// Separator of address extensions (`+` in `user+tag`): the user is looked up without
    /// the extension. Absent: no extensions.
    #[serde(default)]
    pub delimiter: Option<String>,
    /// A local part without a domain (`RCPT TO:<user>`) is in the first local domain. If
    /// false, it is an unknown user (except `postmaster`).
    #[serde(default)]
    pub bare_local_is_local: bool,
    /// Local parts carrying routing (`%`, `!`, `@`) are relay attempts, even in a local
    /// domain.
    #[serde(default)]
    pub routing_is_relay: bool,
    /// Routing in an address is followed, as Postfix's address resolver does: a local domain
    /// at the end is taken off and what is left is read again, `site!user` as `user@site`
    /// and `user%host` as `user@host`, and the recipient is judged where that leads. An
    /// operator that names no domain is an address syntax error (RCPT, VRFY and MAIL). Takes
    /// the place of `routing_is_relay`.
    #[serde(default)]
    pub resolve_routing: bool,
    /// A quoted local part (`"user"@domain`) is looked up without its quotes.
    #[serde(default)]
    pub unquote_local_part: bool,
    /// An address literal naming the server's own address is one of its domains: the
    /// connection's local address, or `[127.0.0.1]`.
    #[serde(default)]
    pub own_address_literals: bool,
    /// An empty local part (`""@domain`) in a local domain exists.
    #[serde(default)]
    pub empty_local_part_exists: bool,
    /// Local parts that exist in a local domain under their exact name only, without the
    /// `delimiter` extension (Postfix: `double_bounce_sender`).
    #[serde(default)]
    pub unextended_users: Vec<String>,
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
    /// Ask the recipient policy (`{recipient}`: the argument as sent; `{address}`: the
    /// address looked up, without brackets or source route).
    Lookup {
        /// The address exists.
        known: Reply,
        /// Unknown user in a local domain.
        unknown: Reply,
        /// Address outside the local domains.
        not_local: Reply,
        /// No argument or an unparsable one.
        syntax: Reply,
        /// No argument at all. Absent: `syntax`.
        #[serde(default)]
        missing: Option<Reply>,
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
    /// A command line that is not valid UTF-8. Absent: such lines are parsed as usual.
    #[serde(default)]
    pub invalid_utf8: Option<Reply>,
    /// Lines refused before parsing (HTTP verbs, header lines). Absent: none.
    #[serde(default)]
    pub forbidden: Option<ForbiddenCommands>,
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
        if let Some(s) = &l.command_line_split {
            check_range(
                "limits.command_line_split.bytes",
                s.bytes as u64,
                (l.command_line_max as u64).saturating_add(2),
                1 << 20,
            )?;
        }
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
        check_range("limits.close_grace_ms", l.close_grace_ms, 0, 60_000)?;
        check_range("limits.close_grace_bytes", l.close_grace_bytes, 0, 1 << 24)?;
        check_range("limits.auth_wait_ms", l.auth_wait_ms, 1, 600_000)?;
        if let Some(r) = &l.client_rates {
            check_range(
                "limits.client_rates.window_secs",
                r.window_secs,
                1,
                MAX_RATE_WINDOW_SECS,
            )?;
        }
        check_range(
            "limits.max_secret_bytes",
            l.max_secret_bytes as u64,
            1024,
            1 << 22,
        )?;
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
        if let Some(p) = &self.auth.failure_penalty {
            if p.delays_ms.is_empty() || p.delays_ms.len() > 32 {
                return Err(perr(
                    "auth.failure_penalty.delays_ms",
                    "from 1 to 32 delays",
                ));
            }
            for &d in &p.delays_ms {
                check_range("auth.failure_penalty.delays_ms", d, 0, 600_000)?;
            }
            check_range("auth.failure_penalty.forget_secs", p.forget_secs, 1, 86_400)?;
            check_range("auth.failure_penalty.record_secs", p.record_secs, 1, 86_400)?;
            check_range(
                "auth.failure_penalty.remembered",
                u64::from(p.remembered),
                0,
                64,
            )?;
            if let Some(g) = &p.give_up {
                check_range(
                    "auth.failure_penalty.give_up.after_ms",
                    g.after_ms,
                    1,
                    600_000,
                )?;
            }
        }
        if let Some(a) = &self.starttls.hello_alerts {
            for (path, v) in [
                ("starttls.hello_alerts.alert_record", &a.alert_record),
                (
                    "starttls.hello_alerts.oversized_record",
                    &a.oversized_record,
                ),
                (
                    "starttls.hello_alerts.not_client_hello",
                    &a.not_client_hello,
                ),
                ("starttls.hello_alerts.ssl3_record", &a.ssl3_record),
                ("starttls.hello_alerts.other_record", &a.other_record),
                ("starttls.hello_alerts.sslv2_short", &a.sslv2_short),
                ("starttls.hello_alerts.sslv2_version", &a.sslv2_version),
                (
                    "starttls.hello_alerts.excess_empty_record",
                    &a.excess_empty_record,
                ),
                (
                    "starttls.hello_alerts.version_after_empty_record",
                    &a.version_after_empty_record,
                ),
            ] {
                if let Some(v) = v
                    && (v.len() > 128 || hex::decode(v).is_err())
                {
                    return Err(perr(path, "not hexadecimal, or longer than 64 bytes"));
                }
            }
        }
        check_range(
            "limits.max_path_length",
            l.max_path_length as u64,
            16,
            1 << 16,
        )?;
        check_range("limits.echo_max_chars", l.echo_max_chars as u64, 1, 1 << 16)?;
        self.check_order.check()?;
        let upper_verbs = |path: &str, list: &[String]| -> Result<(), PersonaError> {
            for v in list {
                if v.is_empty()
                    || v.len() > 32
                    || v.bytes()
                        .any(|b| b.is_ascii_lowercase() || b.is_ascii_whitespace())
                {
                    return Err(perr(path, format!("{v:?} is not an upper-case verb")));
                }
            }
            Ok(())
        };
        if let Some(j) = &self.errors.junk {
            upper_verbs("errors.junk.commands", &j.commands)?;
        }
        if let Some(g) = &self.pipelining.group_end {
            upper_verbs("pipelining.group_end", g)?;
        }
        upper_verbs("pipelining.exempt", &self.pipelining.exempt)?;
        upper_verbs("disabled_commands", &self.disabled_commands)?;
        for k in &self.mail.dsn_checks {
            if !matches!(k.as_str(), "RET" | "ENVID" | "NOTIFY" | "ORCPT") {
                return Err(perr(
                    "mail.dsn_checks",
                    format!("{k:?} is not RET, ENVID, NOTIFY or ORCPT"),
                ));
            }
        }
        if !self.check_order.mail.contains(&MailCheck::Syntax)
            || !self.check_order.rcpt.contains(&RcptCheck::Syntax)
            || !self.check_order.bdat.contains(&BdatCheck::Syntax)
        {
            return Err(perr(
                "check_order",
                "mail, rcpt and bdat must include the syntax check",
            ));
        }
        upper_verbs(
            "mail.params_without_extension",
            &self.mail.params_without_extension,
        )?;
        for k in self.mail.param_value_errors.keys() {
            upper_verbs("mail.param_value_errors", std::slice::from_ref(k))?;
        }
        if let Some(f) = &self.replies.forbidden {
            for v in &f.verbs {
                if v.is_empty() || v.chars().any(char::is_whitespace) {
                    return Err(perr(
                        "replies.forbidden.verbs",
                        "verbs must be single words",
                    ));
                }
            }
        }
        for (name, cfg) in [("xclient", &self.xclient), ("xforward", &self.xforward)] {
            if let Some(c) = cfg {
                upper_verbs(&format!("{name}.attributes"), &c.attributes)?;
                let valued: Vec<String> = c.values.keys().cloned().collect();
                upper_verbs(&format!("{name}.values"), &valued)?;
            }
        }
        if self.xforward.as_ref().is_some_and(|c| c.effects.is_some()) {
            return Err(perr(
                "xforward.effects",
                "XFORWARD claims are only recorded; effects belong to xclient",
            ));
        }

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
        if let Some(v) = &self.helo.validation {
            if let Some(r) = &v.reply {
                f("helo.validation.reply", r);
            }
            if let Some(r) = &v.ehlo_reply {
                f("helo.validation.ehlo_reply", r);
            }
        }
        f("ehlo.syntax", &self.ehlo.syntax);
        if let Some(e) = &self.etrn {
            f("etrn.ok", &e.ok);
            f("etrn.refused", &e.refused);
            f("etrn.syntax", &e.syntax);
            f("etrn.in_transaction", &e.in_transaction);
            if let Some(r) = &e.invalid {
                f("etrn.invalid", r);
            }
            if let Some(r) = &e.need_helo {
                f("etrn.need_helo", r);
            }
        }
        for (name, cfg) in [("xclient", &self.xclient), ("xforward", &self.xforward)] {
            if let Some(c) = cfg {
                f(&format!("{name}.ok"), &c.ok);
                f(&format!("{name}.unauthorized"), &c.unauthorized);
                f(&format!("{name}.syntax"), &c.syntax);
                f(&format!("{name}.in_transaction"), &c.in_transaction);
                if let Some(r) = &c.bad_attribute {
                    f(&format!("{name}.bad_attribute"), r);
                }
                if let Some(r) = &c.not_a_pair {
                    f(&format!("{name}.not_a_pair"), r);
                }
                if let Some(r) = &c.bad_value {
                    f(&format!("{name}.bad_value"), r);
                }
                if let Some(r) = &c.value_too_long {
                    f(&format!("{name}.value_too_long"), r);
                }
            }
        }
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
        if let Some(r) = &a.bad_base64_initial {
            f("auth.bad_base64_initial", r);
        }
        if let Some(r) = &a.extra_words {
            f("auth.extra_words", r);
        }
        if let Some(g) = a.failure_penalty.as_ref().and_then(|p| p.give_up.as_ref()) {
            f("auth.failure_penalty.give_up.reply", &g.reply);
        }
        if let Some(r) = &self.limits.client_rates {
            let all = [
                ("limits.client_rates.connections.reply", &r.connections),
                ("limits.client_rates.auth.reply", &r.auth),
                ("limits.client_rates.mail.reply", &r.mail),
                ("limits.client_rates.recipients.reply", &r.recipients),
            ];
            if let Some(t) = &r.new_tls_sessions {
                f("limits.client_rates.new_tls_sessions.refused", &t.refused);
                f("limits.client_rates.new_tls_sessions.closed", &t.closed);
            }
            for (name, limit) in all {
                if let Some(l) = limit {
                    f(name, &l.reply);
                }
            }
        }
        if let Some(c) = &self.limits.client_connections {
            f("limits.client_connections.reply", &c.reply);
        }
        if let Some(r) = &a.response_too_long {
            f("auth.response_too_long", r);
        }
        if let Some(r) = &self.starttls.required {
            f("starttls.required.reply", &r.reply);
        }
        if let Some(r) = &self.rcpt.unauthenticated {
            f("rcpt.unauthenticated", r);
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
        if let Some(r) = &m.address_syntax {
            f("mail.address_syntax", r);
        }
        if let Some(r) = &m.param_missing_value {
            f("mail.param_missing_value", r);
        }
        if let Some(r) = &m.size_overflow {
            f("mail.size_overflow", r);
        }
        for (k, r) in &m.param_value_errors {
            f(&format!("mail.param_value_errors.{k}"), r);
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
        if let Some(x) = &r.address_syntax {
            f("rcpt.address_syntax", x);
        }
        if let Some(x) = &r.after_bdat {
            f("rcpt.after_bdat", x);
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
        if let Some(x) = &m.after_bdat {
            f("mail.after_bdat", x);
        }
        for (p, x) in [
            ("data.need_mail", &d.need_mail),
            ("data.bdat_accepted", &d.bdat_accepted),
            ("data.bdat_too_large", &d.bdat_too_large),
            ("data.bdat_discarded", &d.bdat_discarded),
            ("data.bdat_null", &d.bdat_null),
        ] {
            if let Some(x) = x {
                f(p, x);
            }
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
        if let Some(x) = &g.invalid_utf8 {
            f("replies.invalid_utf8", x);
        }
        if let Some(x) = &g.forbidden {
            f("replies.forbidden.reply", &x.reply);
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
            missing,
        } => {
            f(&format!("{path}.known"), known);
            f(&format!("{path}.unknown"), unknown);
            f(&format!("{path}.not_local"), not_local);
            f(&format!("{path}.syntax"), syntax);
            if let Some(m) = missing {
                f(&format!("{path}.missing"), m);
            }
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
