//! The POP3 persona.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use super::{
    DateFormat, FinalToken, Identity, LineEnding, LoginPenalty, MechanismKind, PersonaError,
    Pop3Reply, SessionLimits, StartTlsPipelined, ViolationAction, check_mechanisms, check_range,
    check_verbs, perr,
};
use crate::template::Template;

/// Verbs the POP3 engine implements.
pub const POP3_VERBS: &[&str] = &[
    "USER", "PASS", "APOP", "AUTH", "CAPA", "STLS", "STAT", "LIST", "UIDL", "RETR", "TOP", "DELE",
    "NOOP", "RSET", "QUIT",
];

/// Complete description of one POP3 product build as served by one decoy.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Pop3Persona {
    /// Who the host is.
    pub identity: Identity,
    /// What differs in AUTHORIZATION, for products that serve the login phase separately and
    /// answer differently there. Absent: nothing differs.
    #[serde(default)]
    pub not_authenticated: Option<Pop3NotAuthenticated>,
    /// Format of `{date}`. Absent: `{date}` renders empty.
    #[serde(default)]
    pub date_format: Option<DateFormat>,
    /// The greeting.
    pub greeting: Pop3Greeting,
    /// CAPA lists per state, in the exact order sent.
    pub capabilities: Pop3Capabilities,
    /// Parsing tolerance.
    pub syntax: Pop3Syntax,
    /// Limits.
    pub limits: Pop3Limits,
    /// Timers.
    pub timeouts: Pop3Timeouts,
    /// Which verbs are accepted in which state.
    pub commands: Pop3CommandStates,
    /// Generic errors.
    pub errors: Pop3Errors,
    /// USER/PASS, APOP and AUTH.
    pub auth: Pop3Auth,
    /// STLS (RFC 2595).
    pub stls: Pop3Stls,
    /// Maildrop commands.
    pub maildrop: Pop3Maildrop,
    /// Responses of commands with a single outcome.
    pub replies: Pop3Replies,
    /// When responses are written.
    pub pipelining: Pop3Pipelining,
}

/// What differs before authentication. Every field left out keeps the value of the main
/// section.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Pop3NotAuthenticated {
    /// Replaces `errors.unknown_command`.
    #[serde(default)]
    pub unknown_command: Option<Pop3Reply>,
    /// Unknown or disabled verbs in a row after which the connection is closed. Only those
    /// count in this phase, and the count does not carry over to the authenticated one.
    #[serde(default)]
    pub bad_limit: Option<u32>,
    /// Replaces `errors.bad_limit_reply` when `bad_limit` above is reached.
    #[serde(default)]
    pub bad_limit_reply: Option<Pop3Reply>,
    /// Replaces `limits.line_max`.
    #[serde(default)]
    pub line_max: Option<usize>,
    /// Longest AUTH line, initial response included, where `line_max` above is shorter.
    /// Absent: `line_max` holds for it too.
    #[serde(default)]
    pub sasl_line_max: Option<usize>,
    /// Replaces `limits.over_long_line`.
    #[serde(default)]
    pub over_long_line: Option<Pop3Reply>,
}

/// The greeting.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Pop3Greeting {
    /// The `+OK` line (`{apop_timestamp}` inserts the APOP timestamp).
    pub reply: Pop3Reply,
    /// Time before the greeting, in milliseconds.
    #[serde(default)]
    pub delay_ms: u64,
    /// Behaviour for a client that talks before the greeting.
    pub early_talker: ViolationAction<Pop3Reply>,
    /// APOP timestamp format, such as `<{rand_digits:5}.{unix_time}@{hostname}>`. Absent: APOP
    /// is not offered.
    #[serde(default)]
    pub apop_timestamp: Option<Template>,
}

/// CAPA lines per state, in the exact order sent. The engine derives what it supports from
/// the list of the current state: `STLS`, `USER`, `SASL <mechanisms>`, `TOP`, `UIDL`,
/// `PIPELINING`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Pop3Capabilities {
    /// AUTHORIZATION state, clear text.
    pub authorization: Vec<Template>,
    /// AUTHORIZATION state, TLS.
    pub authorization_tls: Vec<Template>,
    /// TRANSACTION state.
    pub transaction: Vec<Template>,
}

impl Pop3Capabilities {
    /// The list of a state.
    pub fn for_state(&self, tls: bool, authenticated: bool) -> &[Template] {
        match (authenticated, tls) {
            (true, _) => &self.transaction,
            (false, false) => &self.authorization,
            (false, true) => &self.authorization_tls,
        }
    }
}

/// Parsing tolerance.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Pop3Syntax {
    /// Spaces before the first argument of LIST, UIDL, RETR, TOP and DELE are passed over
    /// (`list  1`), so that `LIST  ` asks for the whole list.
    #[serde(default)]
    pub arguments_skip_spaces: bool,
    /// AUTH takes the mechanism up to the next space and all behind it as the initial
    /// response: `AUTH  PLAIN`, with two spaces, names no mechanism.
    #[serde(default)]
    pub auth_splits_once: bool,
    /// Line endings accepted.
    pub line_ending: LineEnding,
    /// Verbs are matched case-insensitively (RFC behaviour). If false, only upper case.
    pub verbs_case_insensitive: bool,
    /// A NUL byte ends the command line: what follows it is not looked at.
    #[serde(default)]
    pub nul_ends_line: bool,
    /// A line over the limit is answered as soon as it is that long, without waiting for
    /// its end.
    #[serde(default)]
    pub over_long_at_once: bool,
    /// `{arg}` of `errors.unknown_command` and `errors.already_authenticated` is the word as
    /// the client sent it, control and 8-bit bytes included.
    #[serde(default)]
    pub echo_bytes_unchanged: bool,
}

/// Limits.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Pop3Limits {
    /// Longest command line, terminator excluded.
    pub line_max: usize,
    /// Longest SASL response line.
    pub auth_line_max: usize,
    /// Round trips in one multi-leg AUTH.
    pub auth_legs_max: u32,
    /// Response to an over-long line (the rest of the line is dropped; `close` disconnects).
    pub over_long_line: Pop3Reply,
    /// Connection-wide bounds.
    pub session: SessionLimits,
}

/// Timers, in seconds.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Pop3Timeouts {
    /// Waiting for a command in AUTHORIZATION.
    pub authorization_secs: u64,
    /// Waiting for a command in TRANSACTION.
    pub transaction_secs: u64,
    /// Waiting for a SASL response.
    pub auth_secs: u64,
    /// Waiting for the TLS handshake after STLS.
    pub tls_handshake_secs: u64,
    /// Line sent when a timer expires. Absent: silent close.
    #[serde(default)]
    pub reply: Option<Pop3Reply>,
}

/// Verbs accepted per state, upper case.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Pop3CommandStates {
    /// AUTHORIZATION.
    pub authorization: Vec<String>,
    /// TRANSACTION.
    pub transaction: Vec<String>,
}

/// Generic errors.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Pop3Errors {
    /// Unknown or disabled verb (`{command}`).
    pub unknown_command: Pop3Reply,
    /// Missing or malformed arguments (`{command}`, `{arg}`).
    pub syntax_error: Pop3Reply,
    /// A TRANSACTION verb in AUTHORIZATION.
    pub needs_auth: Pop3Reply,
    /// An AUTHORIZATION verb in TRANSACTION.
    pub already_authenticated: Pop3Reply,
    /// Empty line. Absent: `unknown_command`.
    #[serde(default)]
    pub empty_line: Option<Pop3Reply>,
    /// Message number not a number (`{arg}`).
    pub invalid_number: Pop3Reply,
    /// No such message (`{msg}`).
    pub no_such_message: Pop3Reply,
    /// Message marked as deleted (`{msg}`).
    pub message_deleted: Pop3Reply,
    /// The mail store failed.
    pub server_failure: Pop3Reply,
    /// `-ERR` responses allowed before the connection is closed. Absent: no limit.
    #[serde(default)]
    pub bad_limit: Option<u32>,
    /// Line sent when the limit is reached (normally closing).
    pub bad_limit_reply: Pop3Reply,
    /// Line sent when the service shuts down.
    pub shutdown: Pop3Reply,
    /// A command that succeeds sets the `-ERR` count back to zero, so `bad_limit` counts
    /// consecutive errors.
    #[serde(default)]
    pub bad_count_resets_on_success: bool,
    /// Text after the message number where none belongs (`{arg}` is all of it, its leading
    /// space included). When set, message numbers are read the way the product reads them: the
    /// digits first, then whatever is left; a number that is not followed by a space or the
    /// end of the line, or is missing, gets `invalid_number` with the whole argument as
    /// `{arg}`. Absent: arguments are split at spaces and surplus ones ignored.
    #[serde(default)]
    pub trailing_noise: Option<Pop3Reply>,
    /// The `{arg}` of `trailing_noise` and `size_noise` keeps a bare CR (a line ended
    /// with CR CR LF). Other control characters are dropped either way.
    #[serde(default)]
    pub noise_keeps_cr: bool,
    /// TOP with a line count that is not a number (`{arg}`), with `trailing_noise`. Absent:
    /// `invalid_number`.
    #[serde(default)]
    pub invalid_size: Option<Pop3Reply>,
    /// Text after the line count of TOP (`{arg}`), with `trailing_noise`. Absent:
    /// `trailing_noise`.
    #[serde(default)]
    pub size_noise: Option<Pop3Reply>,
    /// With `trailing_noise`: a message number above 32 bits (`{arg}`: what follows the
    /// digits, or the whole argument above 64 bits). Absent: it is a number like any other.
    #[serde(default)]
    pub number_too_large: Option<Pop3Reply>,
    /// With `trailing_noise`: a TOP line count above 64 bits (`{arg}`: the argument). With it
    /// set, the largest 64-bit count asks for the whole message, as RETR does.
    #[serde(default)]
    pub size_too_large: Option<Pop3Reply>,
    /// Command words of the transaction state that are known and refused (`LAST`), with the
    /// answer to each.
    #[serde(default)]
    pub refused_commands: std::collections::BTreeMap<String, Pop3Reply>,
}

/// USER/PASS, APOP and AUTH.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Pop3Auth {
    /// The characters a user name may hold; one with another is refused without asking the
    /// password database, as `rejected_early` is. Absent: any.
    #[serde(default)]
    pub username_chars: Option<String>,
    /// USER accepted (`{user}`).
    pub user_ok: Pop3Reply,
    /// PASS without a preceding USER.
    pub pass_without_user: Pop3Reply,
    /// Successful PASS, APOP or AUTH.
    pub ok: Pop3Reply,
    /// Failed PASS or APOP (`delay_ms` reproduces the failure delay).
    pub failed: Pop3Reply,
    /// USER or PASS while the current CAPA list does not offer `USER` (plain-text login
    /// disabled before TLS).
    pub plaintext_disabled: Pop3Reply,
    /// APOP when the greeting has no timestamp.
    pub apop_unsupported: Pop3Reply,
    /// Upper-case mechanism name → how it is served. Usable when listed on the `SASL` CAPA
    /// line of the current state (or always, with `accept_unadvertised`).
    pub mechanisms: BTreeMap<String, MechanismKind>,
    /// Accept a mechanism of `mechanisms` even when not advertised.
    pub accept_unadvertised: bool,
    /// AUTH without arguments: list the advertised mechanisms after this line (`+OK …`, the
    /// names, then `.`). Absent: `errors.syntax_error`.
    #[serde(default)]
    pub list_mechanisms: Option<Pop3Reply>,
    /// CRAM-MD5 challenge before base64.
    #[serde(default)]
    pub cram_md5_challenge: Option<Template>,
    /// LOGIN mechanism user-name prompt, before base64.
    pub login_username_prompt: Template,
    /// LOGIN mechanism password prompt, before base64.
    pub login_password_prompt: Template,
    /// Text of the continuation sent when the server has no challenge (`+ ` + text).
    pub empty_continuation: Template,
    /// JSON error sent base64-encoded in a continuation before a failed XOAUTH2/OAUTHBEARER.
    #[serde(default)]
    pub oauth_failure: Option<Template>,
    /// What to do with a final token of a successful token exchange.
    pub final_token: FinalToken,
    /// Failed AUTH.
    pub auth_failed: Pop3Reply,
    /// Mechanism unknown or not offered.
    pub unsupported: Pop3Reply,
    /// Client cancelled with `*`.
    pub cancelled: Pop3Reply,
    /// SASL response that is not valid base64.
    pub bad_base64: Pop3Reply,
    /// An initial response that is not base64. Absent: `bad_base64`.
    #[serde(default)]
    pub bad_base64_initial: Option<Pop3Reply>,
    /// Failed logins allowed per connection. Absent: no limit.
    #[serde(default)]
    pub max_failures: Option<u32>,
    /// Line sent after the failure that reaches the limit. Absent: silent close.
    #[serde(default)]
    pub too_many_failures: Option<Pop3Reply>,
    /// Mechanisms answered with `plaintext_disabled`, not `unsupported`, while the current
    /// CAPA list offers no `USER` and they are not advertised.
    #[serde(default)]
    pub plaintext_disabled_mechanisms: Vec<String>,
    /// `USER` takes everything after the space as the name, an empty one included, instead of
    /// refusing a missing name and ignoring what follows the first word.
    #[serde(default)]
    pub user_takes_rest: bool,
    /// Up to this many random milliseconds are added to the delay of a failed login.
    #[serde(default)]
    pub failure_jitter_ms: u64,
    /// The per-address penalty applied before an attempt is answered.
    #[serde(default)]
    pub penalty: Option<LoginPenalty>,
    /// The answer to an attempt the server refuses without asking its password database: a
    /// PLAIN response that does not have three fields, an empty user name, or a refused
    /// authorization identity. Its delay is used (with the jitter) instead of that of the
    /// other failures, and it counts for the penalty. Absent: `auth_failed` or `failed`.
    #[serde(default)]
    pub rejected_early: Option<Pop3Reply>,
    /// A PLAIN authorization identity other than the user name is refused.
    #[serde(default)]
    pub foreign_authzid_refused: bool,
}

/// STLS.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Pop3Stls {
    /// `+OK` before the handshake.
    pub ok: Pop3Reply,
    /// STLS not advertised, or no TLS upgrader wired in.
    pub unavailable: Pop3Reply,
    /// STLS inside TLS.
    pub already_active: Pop3Reply,
    /// Bytes pipelined after STLS.
    pub pipelined_input: StartTlsPipelined<Pop3Reply>,
}

/// Maildrop commands.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Pop3Maildrop {
    /// STAT (`{count}`, `{size}`).
    pub stat_ok: Pop3Reply,
    /// LIST without argument; scan lines follow (`{count}`, `{size}`).
    pub list_all_ok: Pop3Reply,
    /// LIST with argument (`{msg}`, `{octets}`).
    pub list_one_ok: Pop3Reply,
    /// UIDL without argument; lines follow.
    pub uidl_all_ok: Pop3Reply,
    /// UIDL with argument (`{msg}`, `{uidl}`).
    pub uidl_one_ok: Pop3Reply,
    /// Unique-id format (`{uid}`, `{uid_validity}`, the `_hex8` forms, `{guid}`).
    pub uidl_format: Template,
    /// RETR; the message follows (`{msg}`, `{octets}`).
    pub retr_ok: Pop3Reply,
    /// TOP; the headers and lines follow.
    pub top_ok: Pop3Reply,
    /// DELE.
    pub dele_ok: Pop3Reply,
    /// RETR and TOP mark the message `\Seen` in the store.
    pub retr_marks_seen: bool,
    /// With `retr_marks_seen`: only RETR marks, and the marks are stored when the session
    /// ends with QUIT, not as the messages are sent.
    #[serde(default)]
    pub seen_at_quit: bool,
    /// Error after a successful authentication when another session holds the maildrop
    /// (`{user}`; RFC 2449 `[IN-USE]`). The maildrop is locked through the store
    /// ([`crate::MailStore::lock_maildrop`]) for the whole transaction. Absent: sessions do
    /// not lock.
    #[serde(default)]
    pub locked: Option<Pop3Reply>,
    /// RETR and TOP of a message which another session removed (`{msg}`). With it, a QUIT
    /// whose deleted messages are already gone succeeds. Absent: both answer
    /// `errors.server_failure`.
    #[serde(default)]
    pub expunged: Option<Pop3Reply>,
}

/// Responses of commands with a single outcome.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Pop3Replies {
    /// CAPA; the lines follow.
    pub capa_ok: Pop3Reply,
    /// NOOP.
    pub noop_ok: Pop3Reply,
    /// RSET (`{count}`, `{size}`).
    pub rset_ok: Pop3Reply,
    /// QUIT in AUTHORIZATION.
    pub quit_ok: Pop3Reply,
    /// QUIT in TRANSACTION (deletions are applied first).
    pub quit_update_ok: Pop3Reply,
    /// QUIT in TRANSACTION when messages were removed. Absent: `quit_update_ok`.
    #[serde(default)]
    pub quit_deleted_ok: Option<Pop3Reply>,
}

/// When responses are flushed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FlushPolicy {
    /// Each response is written as soon as it is produced.
    EachReply,
    /// Responses are held while pipelined input remains and written together.
    WhenInputDrained,
}

/// Pipelining behaviour.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Pop3Pipelining {
    /// When responses are written.
    pub flush: FlushPolicy,
}

impl Pop3Persona {
    /// Checks everything serde cannot. [`crate::pop3::serve_connection`] calls it before
    /// sending a byte.
    pub fn validate(&self) -> Result<(), PersonaError> {
        self.identity.check()?;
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
        for (state, list) in [
            ("authorization", &self.capabilities.authorization),
            ("authorization_tls", &self.capabilities.authorization_tls),
            ("transaction", &self.capabilities.transaction),
        ] {
            for (i, l) in list.iter().enumerate() {
                let s = l.source();
                if s.trim().is_empty() || s.contains(['\r', '\n']) || s.starts_with('.') {
                    return Err(perr(
                        format!("capabilities.{state}[{i}]"),
                        "CAPA lines must be non-empty single lines not starting with '.'",
                    ));
                }
            }
        }
        check_verbs(
            "commands.authorization",
            &self.commands.authorization,
            POP3_VERBS,
        )?;
        check_verbs(
            "commands.transaction",
            &self.commands.transaction,
            POP3_VERBS,
        )?;
        check_mechanisms(
            "auth.mechanisms",
            &self.auth.mechanisms,
            self.auth.cram_md5_challenge.is_some(),
        )?;
        self.stls
            .pipelined_input
            .check_alert("stls.pipelined_input")?;
        if let Some(pen) = &self.auth.penalty {
            pen.check("auth.penalty")?;
        }
        check_range(
            "auth.failure_jitter_ms",
            self.auth.failure_jitter_ms,
            0,
            600_000,
        )?;
        let l = &self.limits;
        check_range("limits.line_max", l.line_max as u64, 32, 1 << 20)?;
        check_range("limits.auth_line_max", l.auth_line_max as u64, 64, 1 << 20)?;
        check_range("limits.auth_legs_max", u64::from(l.auth_legs_max), 1, 64)?;
        if let Some(n) = &self.not_authenticated {
            if let Some(v) = n.line_max {
                check_range("not_authenticated.line_max", v as u64, 32, 1 << 20)?;
            }
            if let Some(v) = n.sasl_line_max {
                check_range("not_authenticated.sasl_line_max", v as u64, 64, 1 << 20)?;
            }
        }
        l.session.check("limits.session")?;
        let t = &self.timeouts;
        for (p, v) in [
            ("timeouts.authorization_secs", t.authorization_secs),
            ("timeouts.transaction_secs", t.transaction_secs),
            ("timeouts.auth_secs", t.auth_secs),
            ("timeouts.tls_handshake_secs", t.tls_handshake_secs),
        ] {
            check_range(p, v, 1, 86_400)?;
        }
        check_range("greeting.delay_ms", self.greeting.delay_ms, 0, 600_000)?;
        if self.auth.empty_continuation.source().contains(['\r', '\n']) {
            return Err(perr("auth.empty_continuation", "contains CR or LF"));
        }
        let uf = self.maildrop.uidl_format.source();
        if uf.is_empty() || uf.contains([' ', '\r', '\n']) {
            return Err(perr(
                "maildrop.uidl_format",
                "unique-ids must be non-empty without spaces",
            ));
        }
        Ok(())
    }

    /// Calls `f` for every response line in the persona, with its path.
    pub fn visit_replies(&self, f: &mut dyn FnMut(&str, &Pop3Reply)) {
        if let Some(n) = &self.not_authenticated {
            for (p, r) in [
                ("not_authenticated.unknown_command", &n.unknown_command),
                ("not_authenticated.bad_limit_reply", &n.bad_limit_reply),
                ("not_authenticated.over_long_line", &n.over_long_line),
            ] {
                if let Some(r) = r {
                    f(p, r);
                }
            }
        }
        for (p, r) in [
            ("errors.trailing_noise", &self.errors.trailing_noise),
            ("errors.invalid_size", &self.errors.invalid_size),
            ("errors.size_noise", &self.errors.size_noise),
            ("errors.number_too_large", &self.errors.number_too_large),
            ("errors.size_too_large", &self.errors.size_too_large),
            ("replies.quit_deleted_ok", &self.replies.quit_deleted_ok),
            ("maildrop.expunged", &self.maildrop.expunged),
        ] {
            if let Some(r) = r {
                f(p, r);
            }
            for r in self.errors.refused_commands.values() {
                f("errors.refused_commands", r);
            }
        }
        f("greeting.reply", &self.greeting.reply);
        if let ViolationAction::Reject { reply } = &self.greeting.early_talker {
            f("greeting.early_talker.reply", reply);
        }
        f("limits.over_long_line", &self.limits.over_long_line);
        if let Some(r) = &self.timeouts.reply {
            f("timeouts.reply", r);
        }
        let e = &self.errors;
        for (p, r) in [
            ("errors.unknown_command", &e.unknown_command),
            ("errors.syntax_error", &e.syntax_error),
            ("errors.needs_auth", &e.needs_auth),
            ("errors.already_authenticated", &e.already_authenticated),
            ("errors.invalid_number", &e.invalid_number),
            ("errors.no_such_message", &e.no_such_message),
            ("errors.message_deleted", &e.message_deleted),
            ("errors.server_failure", &e.server_failure),
            ("errors.bad_limit_reply", &e.bad_limit_reply),
            ("errors.shutdown", &e.shutdown),
        ] {
            f(p, r);
        }
        if let Some(r) = &e.empty_line {
            f("errors.empty_line", r);
        }
        let a = &self.auth;
        for (p, r) in [
            ("auth.user_ok", &a.user_ok),
            ("auth.pass_without_user", &a.pass_without_user),
            ("auth.ok", &a.ok),
            ("auth.failed", &a.failed),
            ("auth.plaintext_disabled", &a.plaintext_disabled),
            ("auth.apop_unsupported", &a.apop_unsupported),
            ("auth.auth_failed", &a.auth_failed),
            ("auth.unsupported", &a.unsupported),
            ("auth.cancelled", &a.cancelled),
            ("auth.bad_base64", &a.bad_base64),
            ("stls.ok", &self.stls.ok),
            ("stls.unavailable", &self.stls.unavailable),
            ("stls.already_active", &self.stls.already_active),
            ("maildrop.stat_ok", &self.maildrop.stat_ok),
            ("maildrop.list_all_ok", &self.maildrop.list_all_ok),
            ("maildrop.list_one_ok", &self.maildrop.list_one_ok),
            ("maildrop.uidl_all_ok", &self.maildrop.uidl_all_ok),
            ("maildrop.uidl_one_ok", &self.maildrop.uidl_one_ok),
            ("maildrop.retr_ok", &self.maildrop.retr_ok),
            ("maildrop.top_ok", &self.maildrop.top_ok),
            ("maildrop.dele_ok", &self.maildrop.dele_ok),
            ("replies.capa_ok", &self.replies.capa_ok),
            ("replies.noop_ok", &self.replies.noop_ok),
            ("replies.rset_ok", &self.replies.rset_ok),
            ("replies.quit_ok", &self.replies.quit_ok),
            ("replies.quit_update_ok", &self.replies.quit_update_ok),
        ] {
            f(p, r);
        }
        if let Some(r) = &a.list_mechanisms {
            f("auth.list_mechanisms", r);
        }
        if let Some(r) = &a.too_many_failures {
            f("auth.too_many_failures", r);
        }
        if let Some(r) = &a.rejected_early {
            f("auth.rejected_early", r);
        }
        if let Some(r) = &a.bad_base64_initial {
            f("auth.bad_base64_initial", r);
        }
        if let Some(r) = &self.maildrop.locked {
            f("maildrop.locked", r);
        }
        if let StartTlsPipelined::Reject { reply } = &self.stls.pipelined_input {
            f("stls.pipelined_input.reply", reply);
        }
    }
}
