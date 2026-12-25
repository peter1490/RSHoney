//! Personas: every byte, limit and behaviour an attacker could fingerprint.
//!
//! The engines contain no product text. Everything they send comes from an [`ImapPersona`] or a
//! [`Pop3Persona`], which deserialise from YAML or JSON. Fields are required unless documented
//! otherwise, so a persona always states the product's behaviour instead of inheriting a
//! default. Parts shared by both protocols live in this module.

mod imap;
mod pop3;
mod reply;

use std::time::{SystemTime, UNIX_EPOCH};

use rsh_base::Mechanism;
use serde::{Deserialize, Serialize};

pub use imap::*;
pub use pop3::*;
pub use reply::{ImapReply, ImapStatus, Pop3Reply};

/// Error raised by an inconsistent persona or store description.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("invalid persona at `{path}`: {reason}")]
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

pub(crate) fn check_range(path: &str, v: u64, min: u64, max: u64) -> Result<(), PersonaError> {
    if v < min || v > max {
        Err(perr(path, format!("{v} is outside {min}..={max}")))
    } else {
        Ok(())
    }
}

/// Host identity.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Identity {
    /// Fully-qualified host name, rendered by `{hostname}`. It must agree with the SMTP and
    /// webmail personas of the same host.
    pub hostname: String,
}

impl Identity {
    pub(crate) fn check(&self) -> Result<(), PersonaError> {
        if self.hostname.is_empty() || self.hostname.chars().any(char::is_control) {
            return Err(perr(
                "identity.hostname",
                "empty or contains control characters",
            ));
        }
        Ok(())
    }
}

/// How `{date}` is rendered.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DateFormat {
    /// A `time` crate format description (version 1).
    pub format: String,
    /// Offset from UTC of the host's clock, in minutes.
    #[serde(default)]
    pub utc_offset_minutes: i16,
}

impl DateFormat {
    pub(crate) fn check(&self) -> Result<(), String> {
        let items = time::format_description::parse_borrowed::<1>(&self.format)
            .map_err(|e| format!("bad date format: {e}"))?;
        time::UtcOffset::from_whole_seconds(i32::from(self.utc_offset_minutes) * 60)
            .map_err(|e| format!("bad UTC offset: {e}"))?;
        time::OffsetDateTime::UNIX_EPOCH
            .format(&items)
            .map_err(|e| format!("date format cannot be rendered: {e}"))?;
        Ok(())
    }

    /// Renders `now` in this format; empty if the format is invalid (checked at validation).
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

/// Line endings accepted on command lines.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LineEnding {
    /// Only CRLF ends a line; a bare LF is part of the line.
    CrlfOnly,
    /// LF ends a line, with or without a preceding CR.
    LfAccepted,
}

/// What to do when a client breaks a rule that the engine can recover from (talking before
/// the greeting, sending an unadvertised non-synchronising literal, pipelining).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub enum ViolationAction<R> {
    /// Process the input as if it were allowed.
    Tolerate,
    /// Throw the offending input away and carry on.
    DiscardInput,
    /// Send `reply` (which usually closes) instead of processing the input.
    Reject {
        /// The response sent.
        reply: R,
    },
}

/// What happens to bytes the client sent after STARTTLS/STLS before the handshake.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub enum StartTlsPipelined<R> {
    /// Discard them (correct behaviour).
    Discard,
    /// Process them after the handshake as if received over TLS (the CVE-2011-0411 class of
    /// plain-text command injection).
    Process,
    /// Send `reply` instead of the ready response (normally closing).
    Reject {
        /// The response sent.
        reply: R,
    },
    /// Send the ready response, then these bytes (a TLS alert) instead of a handshake, and
    /// close: what a product does that feeds the pipelined bytes to its TLS layer.
    FailHandshake {
        /// The bytes written, as hexadecimal digits.
        bytes_hex: String,
    },
}

/// How an advertised SASL mechanism is served.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum MechanismKind {
    /// RFC 4616.
    Plain,
    /// The LOGIN mechanism (user name and password prompts).
    Login,
    /// RFC 2195 challenge–response.
    CramMd5,
    /// A multi-leg exchange delegated to [`rsh_base::TokenExchangeFactory`] (NTLM, GSSAPI).
    TokenExchange {
        /// Mechanism handed to the factory.
        mechanism: Mechanism,
    },
    /// Google's XOAUTH2 (`user=…^Aauth=Bearer …^A^A`); the token is captured.
    Xoauth2,
    /// RFC 7628 OAUTHBEARER; the token is captured.
    Oauthbearer,
    /// SCRAM (RFC 5802, RFC 7677) without channel binding (`SCRAM-SHA-1`,
    /// `SCRAM-SHA-256`, `SCRAM-SHA-512`; the `-PLUS` variants are not served). The exchange
    /// is captured; an accepted attempt succeeds only when the proof verifies against the
    /// honey account's known password.
    Scram {
        /// Hash function.
        hash: ScramHash,
        /// PBKDF2 iteration count announced as `i=`.
        iterations: u32,
        /// Key the per-user salt is derived from (HMAC-SHA-256 of the user name), so a user
        /// gets the same salt in every session, as from a real password database.
        salt_key: String,
        /// Salt length in bytes (4 to 32).
        #[serde(default = "default_scram_salt_len")]
        salt_len: usize,
        /// Length of the server's part of the nonce, in base64 characters (8 to 64).
        #[serde(default = "default_scram_nonce_len")]
        nonce_len: usize,
    },
}

/// Hash function of a SCRAM mechanism.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScramHash {
    /// SHA-1 (`SCRAM-SHA-1`).
    Sha1,
    /// SHA-256 (`SCRAM-SHA-256`).
    Sha256,
    /// SHA-512 (`SCRAM-SHA-512`).
    Sha512,
}

impl ScramHash {
    /// Lower-case mechanism name, as recorded in credentials (`scram-sha-256`).
    pub fn mechanism(self) -> &'static str {
        match self {
            ScramHash::Sha1 => "scram-sha-1",
            ScramHash::Sha256 => "scram-sha-256",
            ScramHash::Sha512 => "scram-sha-512",
        }
    }
}

fn default_scram_salt_len() -> usize {
    16
}

fn default_scram_nonce_len() -> usize {
    24
}

/// What to do with a final token returned by a successful token exchange.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FinalToken {
    /// Send it in a continuation, wait for the client's (empty) answer, then succeed.
    Challenge,
    /// Do not send it.
    Omit,
}

/// A failed-login penalty shared by every connection from one client address (see
/// [`crate::LoginPenalties`]). The wait is applied before the attempt is answered; it comes on
/// top of the delay of the failure response.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LoginPenalty {
    /// Wait by penalty level, level 1 first; the last entry is the highest level.
    pub delays_ms: Vec<u64>,
    /// The level is forgotten this long after it was last raised.
    pub forget_secs: u64,
    /// Trying the same user and password again does not raise the level.
    pub repeats_free: bool,
    /// Bits of an IPv6 address that share one penalty.
    #[serde(default = "default_penalty_prefix")]
    pub ipv6_prefix: u8,
}

fn default_penalty_prefix() -> u8 {
    48
}

impl LoginPenalty {
    pub(crate) fn check(&self, path: &str) -> Result<(), PersonaError> {
        check_range(
            &format!("{path}.delays_ms"),
            self.delays_ms.len() as u64,
            1,
            32,
        )?;
        for (i, d) in self.delays_ms.iter().enumerate() {
            check_range(&format!("{path}.delays_ms[{i}]"), *d, 0, 600_000)?;
        }
        check_range(&format!("{path}.forget_secs"), self.forget_secs, 1, 86_400)?;
        check_range(
            &format!("{path}.ipv6_prefix"),
            u64::from(self.ipv6_prefix),
            1,
            128,
        )
    }
}

/// Operational bounds on one connection.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionLimits {
    /// Bytes read from the client before the connection is dropped.
    pub max_input_bytes: u64,
    /// Total connection time in seconds before it is closed with the timeout response.
    pub max_secs: u64,
    /// Seconds a response may take to be written before the connection is dropped.
    pub write_timeout_secs: u64,
    /// Milliseconds spent reading what a client that can no longer be answered had sent.
    /// Zero reads nothing more.
    #[serde(default = "default_close_grace_ms")]
    pub close_grace_ms: u64,
    /// Bytes read then, at most.
    #[serde(default = "default_close_grace_bytes")]
    pub close_grace_bytes: u64,
}

fn default_close_grace_ms() -> u64 {
    2_000
}

fn default_close_grace_bytes() -> u64 {
    256 * 1024
}

impl SessionLimits {
    pub(crate) fn check(&self, path: &str) -> Result<(), PersonaError> {
        check_range(
            &format!("{path}.max_input_bytes"),
            self.max_input_bytes,
            1,
            u64::MAX,
        )?;
        check_range(&format!("{path}.max_secs"), self.max_secs, 1, 7 * 86_400)?;
        check_range(
            &format!("{path}.close_grace_ms"),
            self.close_grace_ms,
            0,
            60_000,
        )?;
        check_range(
            &format!("{path}.close_grace_bytes"),
            self.close_grace_bytes,
            0,
            1 << 24,
        )?;
        check_range(
            &format!("{path}.write_timeout_secs"),
            self.write_timeout_secs,
            1,
            86_400,
        )
    }
}

impl<R> StartTlsPipelined<R> {
    /// Checks the bytes of `fail_handshake`.
    pub(crate) fn check_alert(&self, path: &str) -> Result<(), PersonaError> {
        match self {
            Self::FailHandshake { bytes_hex } => match hex::decode(bytes_hex) {
                Ok(b) if b.len() <= 1024 => Ok(()),
                _ => Err(perr(
                    path,
                    "bytes_hex must be at most 1024 bytes of hexadecimal",
                )),
            },
            _ => Ok(()),
        }
    }
}

/// Checks SASL mechanism names and their shared prerequisites.
pub(crate) fn check_mechanisms(
    path: &str,
    mechanisms: &std::collections::BTreeMap<String, MechanismKind>,
    has_cram_challenge: bool,
) -> Result<(), PersonaError> {
    for (name, kind) in mechanisms {
        if name.is_empty()
            || name.len() > 32
            || !name
                .bytes()
                .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
        {
            return Err(perr(
                format!("{path}.{name}"),
                "mechanism names must be upper-case ASCII letters, digits, '-' or '_'",
            ));
        }
        if let MechanismKind::Scram {
            iterations,
            salt_key,
            salt_len,
            nonce_len,
            ..
        } = kind
        {
            let at = |f: &str| format!("{path}.{name}.{f}");
            check_range(&at("iterations"), u64::from(*iterations), 1, 100_000)?;
            check_range(&at("salt_len"), *salt_len as u64, 4, 32)?;
            check_range(&at("nonce_len"), *nonce_len as u64, 8, 64)?;
            if salt_key.is_empty() {
                return Err(perr(at("salt_key"), "must not be empty"));
            }
        }
        if matches!(kind, MechanismKind::CramMd5) && !has_cram_challenge {
            return Err(perr(
                format!("{path}.{name}"),
                "a cram_md5 mechanism needs `cram_md5_challenge`",
            ));
        }
    }
    Ok(())
}

/// Checks a list of upper-case command verbs.
pub(crate) fn check_verbs(
    path: &str,
    verbs: &[String],
    known: &[&str],
) -> Result<(), PersonaError> {
    for v in verbs {
        if !known.contains(&v.as_str()) {
            return Err(perr(
                path,
                format!("unknown verb {v:?}; the engine implements {known:?}"),
            ));
        }
    }
    Ok(())
}
