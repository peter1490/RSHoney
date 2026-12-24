//! The Redis persona: every text, ordering, code, limit and timing a client could fingerprint.
//! Fields are required unless documented otherwise, so a persona states its behaviour instead of
//! inheriting a default from the engine.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use rsh_base::Env;
use serde::{Deserialize, Serialize};

use crate::resp::{Value, WireDialect};
use crate::template::Template;

/// A persona that fails validation.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("invalid Redis persona at `{path}`: {reason}")]
pub struct PersonaError {
    /// Dotted path of the offending field.
    pub path: String,
    /// What is wrong.
    pub reason: String,
}

fn perr(path: impl Into<String>, reason: impl Into<String>) -> PersonaError {
    PersonaError {
        path: path.into(),
        reason: reason.into(),
    }
}

/// An integer, literal or rendered from a template (`"{proto}"`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum IntSpec {
    /// Literal.
    Lit(i64),
    /// Template rendering to an integer (0 if it does not).
    Var(Template),
}

/// A reply, written as a single-key map (`{ simple: "OK" }`, `{ error: "ERR …" }`) or `nil`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum ReplySpec {
    /// `+text`.
    Simple(Template),
    /// `-text`.
    Error(Template),
    /// `:n`.
    Int(IntSpec),
    /// Bulk string.
    Bulk(Template),
    /// Null (`$-1` in RESP2, `_` in RESP3), written `nil`.
    #[serde(rename = "nil")]
    Null,
    /// Null array (`*-1` in RESP2, `_` in RESP3), written `nil_array`.
    #[serde(rename = "nil_array")]
    NullArray,
    /// Array.
    Array(Vec<ReplySpec>),
    /// Map (flat array in RESP2).
    Map(Vec<(ReplySpec, ReplySpec)>),
    /// Set (array in RESP2).
    Set(Vec<ReplySpec>),
    /// Exact bytes, sent as they are whatever the protocol version.
    Raw(String),
    /// Verbatim text: `=len txt:…` in RESP3, a bulk string in RESP2.
    Verbatim(Template),
}

impl ReplySpec {
    /// Builds the value; `raw` replies are returned as `Err(bytes)`.
    pub fn build(
        &self,
        lookup: &dyn Fn(&str, Option<usize>) -> Option<String>,
    ) -> Result<Value, Vec<u8>> {
        Ok(match self {
            ReplySpec::Simple(t) => Value::Simple(Bytes::from(unraw(&t.render(lookup)))),
            ReplySpec::Error(t) => Value::Error(Bytes::from(unraw(&t.render(lookup)))),
            ReplySpec::Int(IntSpec::Lit(n)) => Value::Integer(*n),
            ReplySpec::Int(IntSpec::Var(t)) => {
                Value::Integer(t.render(lookup).trim().parse().unwrap_or(0))
            }
            ReplySpec::Bulk(t) => Value::Bulk(Bytes::from(unraw(&t.render(lookup)))),
            ReplySpec::Null => Value::Null,
            ReplySpec::NullArray => Value::NullArray,
            ReplySpec::Array(v) => Value::Array(
                v.iter()
                    .map(|x| x.build(lookup))
                    .collect::<Result<_, _>>()?,
            ),
            ReplySpec::Set(v) => Value::Set(
                v.iter()
                    .map(|x| x.build(lookup))
                    .collect::<Result<_, _>>()?,
            ),
            ReplySpec::Map(kv) => Value::Map(
                kv.iter()
                    .map(|(k, v)| Ok((k.build(lookup)?, v.build(lookup)?)))
                    .collect::<Result<_, Vec<u8>>>()?,
            ),
            ReplySpec::Raw(h) => return Err(crate::parse_hex(h).unwrap_or_default()),
            ReplySpec::Verbatim(t) => Value::Verbatim {
                format: *b"txt",
                text: Bytes::from(unraw(&t.render(lookup))),
            },
        })
    }

    fn check(&self, path: &str) -> Result<(), PersonaError> {
        match self {
            ReplySpec::Raw(h) => crate::parse_hex(h).map(|_| ()).map_err(|e| perr(path, e)),
            ReplySpec::Array(v) | ReplySpec::Set(v) => v.iter().try_for_each(|x| x.check(path)),
            ReplySpec::Map(kv) => kv.iter().try_for_each(|(k, v)| {
                k.check(path)?;
                v.check(path)
            }),
            _ => Ok(()),
        }
    }
}

/// Rendered template text to bytes: the private-use characters U+E080–U+E0FF stand for the
/// raw bytes 0x80–0xFF (how the engine carries non-UTF-8 client bytes through templates).
pub(crate) fn unraw(s: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(s.len());
    for c in s.chars() {
        let u = u32::from(c);
        if (0xE080..=0xE0FF).contains(&u) {
            out.push(u8::try_from(u - 0xE000).unwrap_or(b'?'));
        } else {
            let mut b = [0u8; 4];
            out.extend_from_slice(c.encode_utf8(&mut b).as_bytes());
        }
    }
    out
}

/// A delay range drawn from [`Env`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DelaySpec {
    /// Minimum, milliseconds.
    #[serde(default)]
    pub min_ms: u64,
    /// Maximum, milliseconds (0 or ≤ min: fixed at min).
    #[serde(default)]
    pub max_ms: u64,
}

impl DelaySpec {
    /// Draws a delay.
    pub fn draw(&self, env: &dyn Env) -> Duration {
        if self.max_ms <= self.min_ms {
            return Duration::from_millis(self.min_ms);
        }
        let span = self.max_ms - self.min_ms + 1;
        let r = u64::from_le_bytes(rsh_base::random_array::<8>(env));
        Duration::from_millis(self.min_ms + r % span)
    }
}

/// Server-wide settings.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServerConfig {
    /// Value of `{version}`.
    pub version: String,
    /// Value of `{run_id}`.
    pub run_id: String,
    /// Value of `{port}`.
    pub port: u16,
    /// Number of logical databases (`SELECT` range).
    pub databases: u32,
    /// Protected mode: what a non-loopback client gets on connect, if anything.
    #[serde(default)]
    pub protected_mode: Option<ProtectedMode>,
}

/// Protected-mode refusal.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProtectedMode {
    /// Reply written on connect.
    pub reply: ReplySpec,
    /// Close after the reply.
    pub close: bool,
}

/// Protocol negotiation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProtocolConfig {
    /// Highest protocol version `HELLO` accepts (2 or 3).
    pub max_proto: u8,
    /// `HELLO` reply fields, in order (a map in RESP3, a flat array in RESP2).
    pub hello: Vec<(String, ReplySpec)>,
    /// Reply to `HELLO` with an unsupported version.
    pub noproto: ReplySpec,
    /// Inline commands are accepted (otherwise an inline request closes the connection
    /// with `errors.protocol.invalid_multibulk_length`).
    pub inline: bool,
    /// Commands accepted from a RESP2 client with subscriptions (upper case).
    pub pubsub_allowed: Vec<String>,
    /// Command names that close the connection without a reply (for example the first word
    /// of an HTTP request). Optional, default none.
    #[serde(default)]
    pub close_commands: Vec<String>,
    /// `INFO`, `CLIENT INFO` and `CLIENT LIST` answer RESP3 clients with a verbatim string.
    pub verbatim_resp3: bool,
    /// Request framing rules. Optional, default `strict`.
    #[serde(default)]
    pub wire: WireDialect,
    /// A `close_commands` command also drops the replies still waiting to be written for
    /// earlier commands of the same read (the server frees the client before writing).
    /// Optional, default false.
    #[serde(default)]
    pub close_commands_drop_replies: bool,
    /// Reply to `HELLO` whose version is not a number. Optional; absent: `errors.not_integer`.
    #[serde(default)]
    pub version_not_integer: Option<ReplySpec>,
    /// Reply to `HELLO` with an unknown or incomplete option (`{arg}`: the option as sent).
    /// Optional; absent: `errors.syntax`.
    #[serde(default)]
    pub hello_syntax: Option<ReplySpec>,
}

/// Authentication.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthConfig {
    /// A password is configured: commands need authentication.
    pub required: bool,
    /// `AUTH user password` is understood (otherwise it is a syntax error).
    pub users: bool,
    /// User name recorded for password-only `AUTH`.
    pub default_user: String,
    /// Commands allowed before authentication (upper case).
    pub allowed_unauthenticated: Vec<String>,
    /// Reply to other commands before authentication.
    pub noauth: ReplySpec,
    /// Reply to rejected credentials.
    pub wrongpass: ReplySpec,
    /// Reply to `AUTH` when no password is configured.
    pub not_configured: ReplySpec,
    /// Reply to accepted credentials.
    pub ok: ReplySpec,
    /// Reply to `HELLO` without `AUTH` while authentication is required.
    pub hello_noauth: ReplySpec,
    /// Check authentication before the command lookup and arity (otherwise after).
    /// Optional, default false.
    #[serde(default)]
    pub noauth_before_lookup: bool,
    /// Delay before answering a rejected `AUTH`.
    #[serde(default)]
    pub failure_delay: DelaySpec,
    /// Users that accept any password (`nopass`): `AUTH user x` and `HELLO … AUTH user x`
    /// succeed for them without asking the policy (the credential is still captured).
    /// Optional, default none.
    #[serde(default)]
    pub nopass_users: Vec<String>,
}

/// How `{args}` renders the arguments of a refused command.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ArgsFormat {
    /// One argument (`{arg}`), e.g. `"'{arg}' "`.
    pub item: Template,
    /// Arguments rendered at most.
    pub max_items: usize,
    /// Characters of each argument rendered at most.
    pub max_len: usize,
    /// Budget shared by all arguments: arguments are added while the rendered text is shorter
    /// than this, each clipped to what is left of it. Optional, default no budget.
    #[serde(default)]
    pub max_total: Option<usize>,
}

/// Error replies. Templates see `{command}`, `{subcommand}`, `{args}`, `{arg}`, `{param}`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Errors {
    /// Rendering of `{args}`.
    pub args_format: ArgsFormat,
    /// Unknown or disabled command.
    pub unknown_command: ReplySpec,
    /// Wrong number of arguments (`{command}` is `name` or `name|sub`).
    pub wrong_arity: ReplySpec,
    /// Unknown subcommand.
    pub unknown_subcommand: ReplySpec,
    /// Operation against a key holding the wrong kind of value.
    pub wrong_type: ReplySpec,
    /// Syntax error.
    pub syntax: ReplySpec,
    /// Value is not an integer or out of range.
    pub not_integer: ReplySpec,
    /// `SELECT` index out of range.
    pub db_out_of_range: ReplySpec,
    /// Command not allowed in subscriber context (`{command}`).
    pub pubsub_context: ReplySpec,
    /// `MULTI` inside `MULTI`.
    pub nested_multi: ReplySpec,
    /// `EXEC` without `MULTI`.
    pub exec_without_multi: ReplySpec,
    /// `DISCARD` without `MULTI`.
    pub discard_without_multi: ReplySpec,
    /// `EXEC` after a command failed to queue.
    pub exec_abort: ReplySpec,
    /// Unknown script digest.
    pub noscript: ReplySpec,
    /// Write refused because the overlay is full.
    pub oom: ReplySpec,
    /// No such key (`RENAME`).
    pub no_such_key: ReplySpec,
    /// `CONFIG SET` of an unknown parameter.
    pub config_unknown: ReplySpec,
    /// `CONFIG SET` of a parameter that cannot be changed.
    pub config_immutable: ReplySpec,
    /// `CONFIG SET dir` to a directory outside `persistence.existing_dirs`.
    pub config_bad_dir: ReplySpec,
    /// Expiry that is not positive (`{command}`).
    pub invalid_expire: ReplySpec,
    /// `SCAN` cursor that is not a number.
    pub invalid_cursor: ReplySpec,
    /// Script `numkeys` below zero.
    pub numkeys_negative: ReplySpec,
    /// Script `numkeys` above the number of arguments.
    pub numkeys_too_large: ReplySpec,
    /// Client name with spaces or control characters.
    pub client_name: ReplySpec,
    /// Protocol errors, sent before closing.
    pub protocol: ProtocolErrors,
    /// Unknown command sent without arguments. Optional; absent: `unknown_command`.
    #[serde(default)]
    pub unknown_command_no_args: Option<ReplySpec>,
    /// Unknown option of `CLIENT SETINFO` (`{arg}`: the option as sent). Optional; absent:
    /// `syntax`.
    #[serde(default)]
    pub unrecognized_option: Option<ReplySpec>,
    /// A client in `MONITOR` mode sent a command that reads or writes the keyspace (only used
    /// with `replies.monitor_feed`). Optional; absent: such commands run normally.
    #[serde(default)]
    pub monitor_keyspace: Option<ReplySpec>,
    /// `CLIENT KILL addr` naming no connected client. Optional: such calls are misses.
    #[serde(default)]
    pub no_such_client: Option<ReplySpec>,
    /// `REPLICAOF host port` with a port that is not an integer. Optional: `not_integer`.
    #[serde(default)]
    pub invalid_master_port: Option<ReplySpec>,
    /// `CONFIG SET` naming a parameter twice (`{param}`). Optional: allowed.
    #[serde(default)]
    pub config_duplicate: Option<ReplySpec>,
}

/// Replies to malformed input; the connection is closed after them.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProtocolErrors {
    /// Bad array header.
    pub invalid_multibulk_length: ReplySpec,
    /// Bad bulk header.
    pub invalid_bulk_length: ReplySpec,
    /// Element not starting with `$` (`{arg}` is the byte found).
    pub expected_dollar: ReplySpec,
    /// Inline request with unbalanced quotes.
    pub unbalanced_quotes: ReplySpec,
    /// Inline request too long.
    pub inline_too_big: ReplySpec,
    /// Bulk string not followed by CRLF.
    pub bad_terminator: ReplySpec,
    /// Query buffer over the limit: reply (if any) before closing.
    #[serde(default)]
    pub query_buffer_exceeded: Option<ReplySpec>,
    /// `wire: redis` only: no CR within `limits.max_inline_len` after `*`. Optional; absent:
    /// `invalid_multibulk_length`.
    #[serde(default)]
    pub mbulk_count_too_big: Option<ReplySpec>,
    /// `wire: redis` only: no CR within `limits.max_inline_len` after `$`. Optional; absent:
    /// `invalid_bulk_length`.
    #[serde(default)]
    pub bulk_count_too_big: Option<ReplySpec>,
}

/// One entry of the command table.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CommandSpec {
    /// Name, lower case as `COMMAND` reports it.
    pub name: String,
    /// Arity: exact if positive, minimum if negative (command name included).
    pub arity: i64,
    /// Flags as `COMMAND` reports them.
    pub flags: Vec<String>,
    /// First key position.
    pub first_key: i64,
    /// Last key position.
    pub last_key: i64,
    /// Key step.
    pub step: i64,
    /// ACL categories (reported when `command_info.acl_categories` is set).
    #[serde(default)]
    pub acl_categories: Vec<String>,
    /// Subcommands of a container command. Optional; empty: any subcommand is accepted.
    #[serde(default)]
    pub subcommands: Vec<SubcommandSpec>,
}

/// A subcommand of a container command (`CONFIG GET`, `CLIENT SETNAME`…).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SubcommandSpec {
    /// Name (case-insensitive).
    pub name: String,
    /// Arity including command and subcommand: exact if positive, minimum if negative.
    pub arity: i64,
    /// Flags as `COMMAND` reports them. Optional, default none.
    #[serde(default)]
    pub flags: Vec<String>,
}

/// Shape of `COMMAND` / `COMMAND INFO` entries.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CommandInfoShape {
    /// Include the ACL category array (7th element).
    pub acl_categories: bool,
    /// Include empty tips, key-spec and subcommand arrays (elements 8–10).
    pub extended: bool,
}

/// A renamed or disabled command.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rename {
    /// Original name.
    pub from: String,
    /// New name; empty disables the command.
    pub to: String,
}

/// One configuration parameter.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConfigParam {
    /// Name (lower case).
    pub name: String,
    /// Value.
    pub value: String,
    /// `CONFIG SET` may change it (for this session only; nothing is applied).
    pub settable: bool,
    /// Reply to `CONFIG SET` of this parameter, overriding `settable` (`{param}`: the name as
    /// sent, `{arg}`: the value). Optional.
    #[serde(default)]
    pub set_error: Option<ReplySpec>,
    /// Values `CONFIG SET` accepts; another value gets the kind's error. Optional: any value.
    #[serde(default)]
    pub kind: Option<ConfigKind>,
    /// The parameter this one is another name of: they hold one value, and naming both in
    /// one `CONFIG SET` is naming one twice. Optional.
    #[serde(default)]
    pub alias_of: Option<String>,
    /// A value that passes `kind` and is refused when the change is applied, after every
    /// value of the command has passed. Optional.
    #[serde(default)]
    pub apply: Option<ApplyRefusal>,
    /// A number that must be greater than another parameter's, unless it is zero. Optional.
    #[serde(default)]
    pub above: Option<ConfigBound>,
    /// A number that must be less than another parameter's, unless that one is zero.
    /// Optional.
    #[serde(default)]
    pub below: Option<ConfigBound>,
}

/// Values the server cannot apply.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApplyRefusal {
    /// The values it can apply (any case); every other one is refused.
    pub unless: Vec<String>,
    /// Reply to another value (`{param}`, `{arg}`).
    pub error: ReplySpec,
}

/// A bound that another parameter's value sets.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConfigBound {
    /// The other parameter.
    pub param: String,
    /// Reply to a value on the wrong side of it (`{param}`, `{arg}`).
    pub error: ReplySpec,
}

/// The values a configuration parameter accepts. Error replies see `{param}` (the name as
/// sent) and `{arg}` (the value).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum ConfigKind {
    /// A byte count: decimal digits, optionally followed by one of `units` (case-insensitive,
    /// `[suffix, multiplier]`).
    Memory {
        /// Unit suffixes. Optional, default none (digits only).
        #[serde(default)]
        units: Vec<(String, u64)>,
        /// `CONFIG SET` keeps the byte count, not the text sent. Optional, default false.
        #[serde(default)]
        normalize: bool,
        /// A count too large for 64 bits is kept as the largest. Optional, default false
        /// (refused).
        #[serde(default)]
        saturate: bool,
        /// Smaller values are raised to this one. Optional.
        #[serde(default)]
        floor: Option<u64>,
        /// Reply to another value.
        error: ReplySpec,
        /// Values below or above are refused with this reply. Optional.
        #[serde(default)]
        range: Option<MemoryRange>,
        /// `N%` is taken as well, as `client-output-buffer-limit` does not and
        /// `maxmemory-clients` does; kept as sent, `0%` as `0`. Optional.
        #[serde(default)]
        percent: Option<PercentBound>,
    },
    /// A decimal integer within `min..=max`.
    Integer {
        /// Smallest value.
        min: i64,
        /// Largest value.
        max: i64,
        /// Reply to another value.
        error: ReplySpec,
        /// Reply to an integer outside the bounds. Optional: `error`.
        #[serde(default)]
        out_of_range: Option<ReplySpec>,
        /// An accepted value is kept within these bounds. Optional.
        #[serde(default)]
        clamp: Option<(i64, i64)>,
    },
    /// Only the characters of `allowed`.
    Chars {
        /// Accepted characters.
        allowed: String,
        /// Reply to another value.
        error: ReplySpec,
        /// The characters are flags, kept in an order of the server's own. Optional: as
        /// sent.
        #[serde(default)]
        canonical: Option<FlagOrder>,
    },
    /// Pairs of integers, as `save` takes them: seconds (at least 1) and changes.
    IntegerPairs {
        /// Reply to another value.
        error: ReplySpec,
    },
    /// Words of `names` (any case) separated by single spaces, kept in the order of `names`.
    Words {
        /// Accepted words.
        names: Vec<String>,
        /// The word that stands for no other one, and what no words read as.
        none: String,
        /// Words that may not all be given, and the reply to that. Optional.
        #[serde(default)]
        exclusive: Option<(Vec<String>, ReplySpec)>,
        /// Reply to another value.
        error: ReplySpec,
    },
    /// One of `values` (case-insensitive).
    Choice {
        /// Accepted values.
        values: Vec<String>,
        /// Reply to another value.
        error: ReplySpec,
    },
    /// A host or node name: ASCII letters, digits and the characters of `extra`.
    Name {
        /// Accepted punctuation.
        extra: String,
        /// The value ends at its first zero byte, as a C string does. Optional, default
        /// false.
        #[serde(default)]
        c_string: bool,
        /// Bytes above 127 are accepted too. Optional, default false.
        #[serde(default)]
        high_bytes: bool,
        /// Longest value. Optional: any length.
        #[serde(default)]
        max_len: Option<usize>,
        /// Reply to another character.
        error: ReplySpec,
        /// Reply to a longer value. Optional: `error`.
        #[serde(default)]
        too_long: Option<ReplySpec>,
    },
    /// Numbers from 0 to 100 separated by single spaces, kept as `%g` prints them.
    Percentiles {
        /// Reply to text that is not numbers.
        error: ReplySpec,
        /// Reply to a number outside 0 to 100.
        out_of_range: ReplySpec,
    },
    /// A process title template: `{variable}` names a variable, `{{` a brace; what it
    /// expands to is not blank.
    TitleTemplate {
        /// Variables that expand to text.
        variables: Vec<String>,
        /// Variables that expand to nothing here (no UNIX socket, say).
        #[serde(default)]
        empty: Vec<String>,
        /// Reply to another value.
        error: ReplySpec,
    },
    /// `class hard soft seconds` groups, as `client-output-buffer-limit` takes them; the
    /// value kept names every class.
    BufferLimits {
        /// Accepted class names (any case) and the class each stands for.
        classes: Vec<(String, String)>,
        /// Unit suffixes of the two byte counts.
        units: Vec<(String, u64)>,
        /// Reply to words that do not make groups of four.
        wrong_count: ReplySpec,
        /// Reply to an unknown class.
        unknown_class: ReplySpec,
        /// Reply to a limit or a time that is not one.
        bad_value: ReplySpec,
    },
    /// A fixed number of integers separated by single spaces, kept in canonical form.
    Integers {
        /// How many.
        count: usize,
        /// Smallest value.
        min: i64,
        /// Largest value.
        max: i64,
        /// Reply to another number of words.
        wrong_count: ReplySpec,
        /// Reply to a word that is not an integer in range.
        out_of_range: ReplySpec,
    },
    /// Listening addresses separated by spaces. A leading `-` lets an address that is not
    /// this host's pass.
    BindAddresses {
        /// The addresses of this host, and names that resolve to them.
        addresses: Vec<String>,
        /// Most addresses.
        max: usize,
        /// Reply to an address that cannot be bound.
        failed: ReplySpec,
        /// Reply to too many.
        too_many: ReplySpec,
    },
}

/// How a set of flag characters is written.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FlagOrder {
    /// Every flag, in the order they are written.
    pub order: String,
    /// The character that stands for all of `of`, written first when they are all there.
    pub all: char,
    /// The flags `all` stands for.
    pub of: String,
}

impl FlagOrder {
    fn write(&self, value: &[u8]) -> String {
        let named = |c: char| value.iter().any(|&b| char::from(b) == c);
        let every = named(self.all) || self.of.chars().all(named);
        let mut out = String::new();
        if every {
            out.push(self.all);
        }
        out.extend(
            self.order
                .chars()
                .filter(|&c| named(c) && !(every && (c == self.all || self.of.contains(c)))),
        );
        out
    }
}

/// The largest percentage a memory value may name.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PercentBound {
    /// Largest value.
    pub max: u64,
    /// Reply to a larger one.
    pub error: ReplySpec,
}

/// `N` of `N%`, written without a leading zero.
fn percentage(value: &[u8]) -> Option<u64> {
    let digits = std::str::from_utf8(value.strip_suffix(b"%")?).ok()?;
    if digits.len() > 1 && digits.starts_with('0') || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    digits.parse().ok()
}

/// Bounds of a byte count.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MemoryRange {
    /// Smallest value.
    pub min: u64,
    /// Largest value.
    pub max: u64,
    /// Reply to a value outside (`{param}`, `{arg}`).
    pub error: ReplySpec,
}

impl ConfigKind {
    /// A memory value as a byte count: digits and one of the units. `None`: not one (or,
    /// without `saturate`, too large).
    pub fn bytes(&self, value: &[u8]) -> Option<u64> {
        let ConfigKind::Memory {
            units, saturate, ..
        } = self
        else {
            return None;
        };
        let text = std::str::from_utf8(value).ok()?;
        let digits = text.bytes().take_while(u8::is_ascii_digit).count();
        let (num, unit) = text.split_at(digits);
        if num.is_empty() || (!saturate && num.len() > 19) {
            return None;
        }
        let n: u64 = match num.parse() {
            Ok(n) => n,
            Err(_) if *saturate => u64::MAX,
            Err(_) => return None,
        };
        let mult = if unit.is_empty() {
            1
        } else {
            units
                .iter()
                .find(|(u, _)| u.eq_ignore_ascii_case(unit))
                .map(|(_, m)| *m)?
        };
        match n.checked_mul(mult) {
            Some(v) => Some(v),
            None if *saturate => Some(u64::MAX),
            None => None,
        }
    }

    /// A count that reads as negative in 64 signed bits: where `N%` is taken, the server
    /// keeps a percentage as the negative number, so such a count names one.
    fn negative(&self, value: &[u8]) -> Option<u64> {
        self.bytes(value)
            .filter(|&n| i64::try_from(n).is_err())
            .map(u64::wrapping_neg)
    }

    /// The reply to a value outside `range`.
    pub(crate) fn range_error(&self, value: &[u8]) -> Option<&ReplySpec> {
        let ConfigKind::Memory {
            range: Some(range), ..
        } = self
        else {
            return None;
        };
        let n = self.bytes(value)?;
        (n < range.min || n > range.max).then_some(&range.error)
    }

    /// What `CONFIG SET` keeps for an accepted value, when not the text sent. `current` is
    /// the value the parameter holds.
    pub(crate) fn kept(&self, value: &[u8], current: Option<&str>) -> Option<String> {
        match self {
            ConfigKind::Chars {
                canonical: Some(flags),
                ..
            } => Some(flags.write(value)),
            ConfigKind::Words { names, none, .. } => {
                let given: Vec<&[u8]> = value.split(|&b| b == b' ').collect();
                let has = |n: &str| given.iter().any(|w| n.as_bytes().eq_ignore_ascii_case(w));
                let kept: Vec<&str> = names
                    .iter()
                    .filter(|n| *n != none && has(n))
                    .map(String::as_str)
                    .collect();
                Some(match kept.is_empty() {
                    true => none.clone(),
                    false => kept.join(" "),
                })
            }
            // A choice is written as the server spells it, whatever case it was sent in.
            ConfigKind::Choice { values, .. } => values
                .iter()
                .find(|v| v.as_bytes().eq_ignore_ascii_case(value))
                .cloned(),
            ConfigKind::Name { c_string: true, .. } => {
                Some(String::from_utf8_lossy(before_zero(value)).into_owned())
            }
            ConfigKind::Memory {
                percent: Some(_), ..
            } if value.ends_with(b"%") => match percentage(value)? {
                0 => Some("0".to_owned()),
                n => Some(format!("{n}%")),
            },
            ConfigKind::Memory {
                percent: Some(_), ..
            } if self.negative(value).is_some() => self.negative(value).map(|n| format!("{n}%")),
            ConfigKind::Integer {
                clamp: Some((low, high)),
                ..
            } => {
                let n: i64 = std::str::from_utf8(value).ok()?.parse().ok()?;
                Some(n.max(*low).min(*high).to_string())
            }
            ConfigKind::Memory {
                normalize: true,
                floor,
                ..
            } => {
                let n = self.bytes(value)?;
                Some(floor.map_or(n, |f| n.max(f)).to_string())
            }
            ConfigKind::Percentiles { .. } => {
                let numbers = percentiles(value).ok()?;
                Some(join(numbers.into_iter().map(six_decimals)))
            }
            ConfigKind::Integers { count, .. } => {
                let numbers = self.integers(value, *count).ok()?;
                Some(join(numbers.into_iter().map(|n| n.to_string())))
            }
            ConfigKind::BufferLimits { classes, .. } => {
                let changes = self.buffer_limits(value).ok()?;
                Some(merged_limits(
                    classes,
                    current.unwrap_or_default(),
                    &changes,
                ))
            }
            _ => None,
        }
    }

    /// The reply to a refused value.
    pub fn error(&self) -> &ReplySpec {
        match self {
            ConfigKind::Memory { error, .. }
            | ConfigKind::Integer { error, .. }
            | ConfigKind::Chars { error, .. }
            | ConfigKind::IntegerPairs { error }
            | ConfigKind::Choice { error, .. }
            | ConfigKind::Words { error, .. }
            | ConfigKind::Name { error, .. }
            | ConfigKind::Percentiles { error, .. }
            | ConfigKind::TitleTemplate { error, .. } => error,
            ConfigKind::BufferLimits { bad_value, .. } => bad_value,
            ConfigKind::Integers { out_of_range, .. } => out_of_range,
            ConfigKind::BindAddresses { failed, .. } => failed,
        }
    }

    /// Every reply the kind can give.
    pub(crate) fn replies(&self) -> Vec<&ReplySpec> {
        let mut out = vec![self.error()];
        match self {
            ConfigKind::Memory { range, percent, .. } => {
                out.extend(range.iter().map(|r| &r.error));
                out.extend(percent.iter().map(|p| &p.error));
            }
            ConfigKind::Integer { out_of_range, .. } => out.extend(out_of_range),
            ConfigKind::Name { too_long, .. } => out.extend(too_long),
            ConfigKind::Percentiles { out_of_range, .. } => out.push(out_of_range),
            ConfigKind::BufferLimits {
                wrong_count,
                unknown_class,
                ..
            } => out.extend([wrong_count, unknown_class]),
            ConfigKind::Integers { wrong_count, .. } => out.push(wrong_count),
            ConfigKind::BindAddresses { too_many, .. } => out.push(too_many),
            ConfigKind::Words { exclusive, .. } => out.extend(exclusive.iter().map(|(_, r)| r)),
            _ => {}
        }
        out
    }

    fn integers(&self, value: &[u8], count: usize) -> Result<Vec<i64>, &ReplySpec> {
        let ConfigKind::Integers {
            min,
            max,
            wrong_count,
            out_of_range,
            ..
        } = self
        else {
            return Err(self.error());
        };
        let words: Vec<&[u8]> = value.split(|&b| b == b' ').collect();
        if words.len() != count {
            return Err(wrong_count);
        }
        words
            .iter()
            .map(|w| {
                std::str::from_utf8(w)
                    .ok()
                    .and_then(|w| w.parse::<i64>().ok())
                    .filter(|n| (*min..=*max).contains(n))
                    .ok_or(out_of_range)
            })
            .collect()
    }

    /// The groups of a buffer limit value: class and its three numbers.
    fn buffer_limits(&self, value: &[u8]) -> Result<Vec<(String, String)>, &ReplySpec> {
        let ConfigKind::BufferLimits {
            classes,
            units,
            wrong_count,
            unknown_class,
            bad_value,
        } = self
        else {
            return Err(self.error());
        };
        let words: Vec<&[u8]> = if value.is_empty() {
            Vec::new()
        } else {
            value.split(|&b| b == b' ').collect()
        };
        if !words.len().is_multiple_of(4) {
            return Err(wrong_count);
        }
        // The two byte counts, read as memory values are.
        let memory = ConfigKind::Memory {
            units: units.clone(),
            normalize: true,
            saturate: true,
            floor: None,
            error: bad_value.clone(),
            range: None,
            percent: None,
        };
        let mut out = Vec::new();
        for group in words.chunks(4) {
            let word = |i: usize| group.get(i).copied().unwrap_or_default();
            let class = classes
                .iter()
                .find(|(name, _)| word(0).eq_ignore_ascii_case(name.as_bytes()))
                .map(|(_, class)| class.clone())
                .ok_or(unknown_class)?;
            let hard = memory.bytes(word(1)).ok_or(bad_value)?;
            let soft = memory.bytes(word(2)).ok_or(bad_value)?;
            let seconds = std::str::from_utf8(word(3))
                .ok()
                .and_then(|s| s.parse::<i32>().ok())
                .filter(|&s| s >= 0)
                .ok_or(bad_value)?;
            out.push((class, format!("{hard} {soft} {seconds}")));
        }
        Ok(out)
    }

    /// The reply refusing `value`, when it is refused.
    pub(crate) fn refusal(&self, value: &[u8]) -> Option<&ReplySpec> {
        if let Some(e) = self.range_error(value) {
            return Some(e);
        }
        match self {
            ConfigKind::Memory {
                percent: Some(percent),
                ..
            } if value.ends_with(b"%") => {
                return match percentage(value) {
                    Some(n) if n <= percent.max => None,
                    Some(_) => Some(&percent.error),
                    None => Some(self.error()),
                };
            }
            ConfigKind::Memory {
                percent: Some(percent),
                ..
            } if self.negative(value).is_some() => {
                return self
                    .negative(value)
                    .filter(|&n| n > percent.max)
                    .map(|_| &percent.error);
            }
            ConfigKind::Name {
                extra,
                high_bytes,
                max_len,
                error,
                too_long,
                c_string,
            } => {
                let value = if *c_string { before_zero(value) } else { value };
                if max_len.is_some_and(|m| value.len() > m) {
                    return Some(too_long.as_ref().unwrap_or(error));
                }
                let ok = value.iter().all(|&b| {
                    b.is_ascii_alphanumeric()
                        || (b.is_ascii() && extra.contains(char::from(b)))
                        || (*high_bytes && !b.is_ascii())
                });
                return (!ok).then_some(error);
            }
            ConfigKind::Percentiles {
                error,
                out_of_range,
            } => {
                return match percentiles(value) {
                    Ok(_) => None,
                    Err(true) => Some(out_of_range),
                    Err(false) => Some(error),
                };
            }
            ConfigKind::TitleTemplate {
                variables,
                empty,
                error,
            } => return (!title_template(value, variables, empty)).then_some(error),
            ConfigKind::Integers { count, .. } => return self.integers(value, *count).err(),
            ConfigKind::BufferLimits { .. } => return self.buffer_limits(value).err(),
            ConfigKind::BindAddresses {
                addresses,
                max,
                failed,
                too_many,
            } => {
                if value.is_empty() {
                    return None;
                }
                let words: Vec<&[u8]> = value.split(|&b| b == b' ').collect();
                if words.len() > *max {
                    return Some(too_many);
                }
                // A value of nothing but blanks names the same address over again.
                let named = words.iter().any(|w| !w.is_empty());
                let ok = named
                    && words.iter().all(|w| {
                        let (optional, a) = match w.split_first() {
                            Some((b'-', rest)) => (true, rest),
                            _ => (false, *w),
                        };
                        a.is_empty()
                            || addresses.iter().any(|x| x.as_bytes() == a)
                            || (optional && is_address(a))
                    });
                return (!ok).then_some(failed);
            }
            _ => {}
        }
        if let ConfigKind::Words {
            names,
            exclusive: Some((words, conflict)),
            ..
        } = self
        {
            let given: Vec<&[u8]> = value.split(|&b| b == b' ').collect();
            let has = |n: &String| given.iter().any(|w| n.as_bytes().eq_ignore_ascii_case(w));
            let known = given
                .iter()
                .all(|w| names.iter().any(|n| n.as_bytes().eq_ignore_ascii_case(w)));
            if known && !words.is_empty() && words.iter().all(has) {
                return Some(conflict);
            }
        }
        if self.parse(value).is_some() {
            return None;
        }
        match self {
            ConfigKind::Integer {
                out_of_range: Some(e),
                ..
            } if std::str::from_utf8(value)
                .ok()
                .and_then(|t| t.parse::<i64>().ok().map(|n| n.to_string() == t))
                == Some(true) =>
            {
                Some(e)
            }
            _ => Some(self.error()),
        }
    }

    /// `value` read as this kind: `Some(n)` for a number (bytes for memory, at most
    /// `i64::MAX`), `Some(0)` for an accepted choice, `None` when the value is refused.
    pub fn parse(&self, value: &[u8]) -> Option<i64> {
        let text = std::str::from_utf8(value).ok()?;
        match self {
            ConfigKind::Memory { .. } => self
                .bytes(value)
                .map(|n| i64::try_from(n).unwrap_or(i64::MAX)),
            ConfigKind::Integer { min, max, .. } => {
                let n: i64 = text.parse().ok()?;
                (n.to_string() == text && (*min..=*max).contains(&n)).then_some(n)
            }
            ConfigKind::Chars { allowed, .. } => {
                text.chars().all(|c| allowed.contains(c)).then_some(0)
            }
            ConfigKind::Words { names, .. } => text
                .split(' ')
                .all(|w| names.iter().any(|n| n.eq_ignore_ascii_case(w)))
                .then_some(0),
            ConfigKind::IntegerPairs { .. } => {
                let mut words = text.split_ascii_whitespace();
                while let Some(seconds) = words.next() {
                    let changes = words.next()?;
                    let ok = seconds.parse::<u64>().is_ok_and(|n| n > 0)
                        && changes.parse::<u64>().is_ok();
                    if !ok {
                        return None;
                    }
                }
                Some(0)
            }
            ConfigKind::Choice { values, .. } => values
                .iter()
                .any(|v| v.eq_ignore_ascii_case(text))
                .then_some(0),
            ConfigKind::Name { .. }
            | ConfigKind::Percentiles { .. }
            | ConfigKind::TitleTemplate { .. }
            | ConfigKind::BufferLimits { .. }
            | ConfigKind::Integers { .. }
            | ConfigKind::BindAddresses { .. } => self.refusal(value).is_none().then_some(0),
        }
    }
}

fn join(words: impl Iterator<Item = String>) -> String {
    words.collect::<Vec<_>>().join(" ")
}

/// `value` up to its first zero byte.
pub(crate) fn before_zero(value: &[u8]) -> &[u8] {
    value.split(|&b| b == 0).next().unwrap_or_default()
}

/// Whether `a` reads as a numeric address (the short forms of IPv4 included).
fn is_address(a: &[u8]) -> bool {
    !a.is_empty() && a.iter().all(|&b| b.is_ascii_digit() || b == b'.')
        || std::str::from_utf8(a).is_ok_and(|a| a.parse::<std::net::IpAddr>().is_ok())
}

/// The numbers of a percentile list; `Err(true)`: a number out of range.
fn percentiles(value: &[u8]) -> Result<Vec<f64>, bool> {
    if value.is_empty() {
        return Ok(Vec::new());
    }
    let words: Vec<&[u8]> = value.split(|&b| b == b' ').collect();
    let mut out = Vec::new();
    for w in words {
        let v = crate::values::parse_score(w).ok_or(false)?;
        if !(0.0..=100.0).contains(&v) {
            return Err(true);
        }
        out.push(v);
    }
    Ok(out)
}

/// Six decimals with the trailing zeros removed.
fn six_decimals(v: f64) -> String {
    let text = format!("{v:.6}");
    text.trim_end_matches('0').trim_end_matches('.').to_owned()
}

/// What a process title template expands to is not blank.
fn title_template(value: &[u8], variables: &[String], empty: &[String]) -> bool {
    let mut text = false;
    let mut rest = value;
    while let Some((&b, tail)) = rest.split_first() {
        rest = tail;
        if b != b'{' {
            text |= !b.is_ascii_whitespace();
            continue;
        }
        if let Some((b'{', tail)) = rest.split_first() {
            text = true;
            rest = tail;
            continue;
        }
        let Some(end) = rest.iter().position(|&c| c == b'}') else {
            return false;
        };
        let (name, tail) = rest.split_at(end);
        rest = tail.get(1..).unwrap_or_default();
        if variables.iter().any(|v| v.as_bytes() == name) {
            text = true;
        } else if !empty.iter().any(|v| v.as_bytes() == name) {
            return false;
        }
    }
    text
}

/// `current` with the classes of `changes` replaced, in the order the classes are listed.
fn merged_limits(
    classes: &[(String, String)],
    current: &str,
    changes: &[(String, String)],
) -> String {
    let words: Vec<&str> = current.split(' ').collect();
    let mut order: Vec<&str> = Vec::new();
    for (_, class) in classes {
        if !order.contains(&class.as_str()) {
            order.push(class);
        }
    }
    join(order.into_iter().filter_map(|class| {
        let new = changes.iter().rev().find(|(c, _)| c == class);
        let numbers = match new {
            Some((_, numbers)) => numbers.clone(),
            None => words
                .chunks(4)
                .find(|g| g.first() == Some(&class))
                .and_then(|g| g.get(1..))?
                .join(" "),
        };
        Some(format!("{class} {numbers}"))
    }))
}

/// `INFO` layout.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InfoSpec {
    /// Section header (`{arg}` is the section name), e.g. `"# {arg}"`.
    pub header: Template,
    /// Sections in order.
    pub sections: Vec<InfoSection>,
    /// Sections sent for `INFO` without arguments (and `default`).
    pub default_sections: Vec<String>,
    /// Per-database line of the keyspace section (`{db}`, `{keys}`, `{expires}`,
    /// `{subexpiry}`: hashes with field expiry).
    pub keyspace_line: Template,
}

/// One `INFO` section.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InfoSection {
    /// Name as shown in the header.
    pub name: String,
    /// Lines (templates), before any keyspace lines.
    #[serde(default)]
    pub lines: Vec<Template>,
    /// Append one `keyspace_line` per non-empty database.
    #[serde(default)]
    pub keyspace: bool,
    /// Section added by a module: sent for `everything` and by name, not for `all`.
    /// Optional, default false.
    #[serde(default)]
    pub module: bool,
    /// Append key-size distribution lines computed from the keyspace. Optional.
    #[serde(default)]
    pub keysizes: Option<KeysizesSpec>,
    /// Module owning the section: with `module: true`, `INFO <module_name>` and `INFO modules`
    /// select it too. Optional.
    #[serde(default)]
    pub module_name: Option<String>,
    /// Append statistics lines (`commands`, `errors` or `latency`), rendered with the
    /// persona's [`StatsSpec`]. Optional.
    #[serde(default)]
    pub stats: Option<StatsKind>,
}

/// Which statistics an `INFO` section lists.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StatsKind {
    /// One line per command with calls, in command-table order.
    Commands,
    /// One line per error code, in byte order of the code.
    Errors,
    /// One line per called command with latency percentiles, in command-table order.
    Latency,
}

/// Per-command and per-error statistics: the history the server had when the persona was
/// captured, plus what the decoy's own clients add.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StatsSpec {
    /// Command line: `{name}` (full lower-case name, `config|get`), `{calls}`, `{usec}`,
    /// `{usec_per_call}` (two decimals), `{rejected}`, `{failed}`.
    pub command_line: Template,
    /// Error line: `{name}` (error code, the reply's first word), `{count}`.
    pub error_line: Template,
    /// Latency line: `{name}`, `{p50}`, `{p99}`, `{p999}`.
    pub latency_line: Template,
    /// Command history at start.
    #[serde(default)]
    pub commands: Vec<CommandStatBase>,
    /// Error-code history at start: `[code, count]`.
    #[serde(default)]
    pub errors: Vec<(String, u64)>,
    /// Modelled duration of one call of a command without history, microseconds.
    #[serde(default)]
    pub default_usec: u64,
    /// Distinct error codes tracked; codes past this are counted in the total only.
    #[serde(default = "default_max_error_codes")]
    pub max_error_codes: usize,
    /// Significant decimal digits of the latency histogram: a percentile shows the highest
    /// value of its histogram bucket, in microseconds with three decimals.
    #[serde(default = "default_latency_digits")]
    pub latency_digits: u32,
}

fn default_max_error_codes() -> usize {
    128
}

fn default_latency_digits() -> u32 {
    2
}

/// History of one command at start.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CommandStatBase {
    /// Full lower-case name (`get`, `config|get`).
    pub name: String,
    /// Calls.
    #[serde(default)]
    pub calls: u64,
    /// Total microseconds.
    #[serde(default)]
    pub usec: u64,
    /// Calls refused before execution.
    #[serde(default)]
    pub rejected: u64,
    /// Calls that answered an error.
    #[serde(default)]
    pub failed: u64,
    /// Latency percentiles as shown (`p50`, `p99`, `p99.9`); kept while the decoy adds calls.
    #[serde(default)]
    pub latency: Option<(String, String, String)>,
}

/// Key-size distribution lines of an `INFO` section: per non-empty database and kind, the
/// number of keys in each power-of-two bin of string length or collection size.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeysizesSpec {
    /// Line (`{db}`, `{arg}`: the kind label, `{args}`: the bins).
    pub line: Template,
    /// One bin (`{arg}`: the bin floor, `{keys}`: the count), e.g. `"{arg}={keys}"`.
    pub bin: Template,
    /// Separator between bins.
    pub separator: String,
    /// Bin floor suffixes for 2^10, 2^20, 2^30, 2^40… (`["K", "M", "G", "T"]`).
    #[serde(default)]
    pub units: Vec<String>,
    /// Kinds in order: `string` (sizes in bytes), `list`, `set`, `hash` (items).
    pub kinds: Vec<KeysizeKind>,
}

/// One kind of the key-size distribution.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeysizeKind {
    /// `string`, `list`, `set` or `hash`.
    pub kind: String,
    /// Label in the line, e.g. `strings_sizes`.
    pub label: String,
}

/// Moving values behind `INFO` placeholders.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Dynamics {
    /// Uptime when the store was created, seconds.
    pub uptime_offset_secs: u64,
    /// Clients added to the live count.
    pub base_clients: u64,
    /// Memory with an empty keyspace, bytes.
    pub base_memory: u64,
    /// Memory per key.
    pub memory_per_key: u64,
    /// Commands processed before the store was created.
    pub base_commands: u64,
    /// Connections received before the store was created.
    pub base_connections: u64,
    /// Key lookups that found a key before the store was created (`keyspace_hits`).
    /// Optional, default 0.
    #[serde(default)]
    pub base_keyspace_hits: u64,
    /// Key lookups that missed before the store was created (`keyspace_misses`).
    /// Optional, default 0.
    #[serde(default)]
    pub base_keyspace_misses: u64,
    /// Writes since the last save when the store was created
    /// (`{rdb_changes_since_last_save}` until the first save). Optional, default 0.
    #[serde(default)]
    pub base_changes_since_save: u64,
}

/// Replies for commands that would act on the host (never carried out).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Replies {
    /// `PING` without argument.
    pub pong: ReplySpec,
    /// `PING [message]` from a RESP2 client with subscriptions (`{arg}`: the message).
    pub pubsub_ping: ReplySpec,
    /// Generic success.
    pub ok: ReplySpec,
    /// A command queued inside `MULTI`.
    pub queued: ReplySpec,
    /// `RESET`.
    pub reset: ReplySpec,
    /// `SAVE`.
    pub save: ReplySpec,
    /// `BGSAVE`.
    pub bgsave: ReplySpec,
    /// `BGREWRITEAOF`.
    pub bgrewriteaof: ReplySpec,
    /// `REPLICAOF host port` / `SLAVEOF host port`.
    pub replicaof: ReplySpec,
    /// `REPLICAOF NO ONE`.
    pub replicaof_no_one: ReplySpec,
    /// `MODULE LOAD` / `MODULE LOADEX`.
    pub module_load: ReplySpec,
    /// `MODULE LIST`.
    pub module_list: ReplySpec,
    /// `DEBUG <sub>` replies by subcommand (upper case).
    #[serde(default)]
    pub debug: Vec<(String, ReplySpec)>,
    /// Other `DEBUG` subcommands.
    pub debug_default: ReplySpec,
    /// `SHUTDOWN`: absent, the connection closes without a reply; an error reply keeps it
    /// open (the shutdown "failed"); any other reply is sent, then the connection closes.
    pub shutdown: Option<ReplySpec>,
    /// `MONITOR`.
    pub monitor: ReplySpec,
    /// `ROLE`.
    pub role: ReplySpec,
    /// `CLIENT LIST` / `CLIENT INFO` line (templates see client placeholders).
    pub client_info: Template,
    /// `LASTSAVE` value.
    pub lastsave: IntSpec,
    /// Line a `MONITOR` client receives after each command it runs (`{monitor_time}`, `{db}`,
    /// `{client_ip}`, `{client_port}`, `{monitor_args}`). Optional; absent: a `MONITOR` client
    /// gets no replies at all.
    #[serde(default)]
    pub monitor_feed: Option<Template>,
    /// `ROLE` on a connection that ran `REPLICAOF host port` (`{master_host}`,
    /// `{master_port}`); the decoy never connects to that host. Optional: `role` stays.
    #[serde(default)]
    pub role_replica: Option<ReplySpec>,
    /// `BGSAVE` while a background save runs (`persistence.bgsave`). Optional: `bgsave`.
    #[serde(default)]
    pub bgsave_in_progress: Option<ReplySpec>,
    /// `BGREWRITEAOF` while a background save runs: the rewrite waits for it. Optional:
    /// `bgrewriteaof`.
    #[serde(default)]
    pub bgrewriteaof_scheduled: Option<ReplySpec>,
}

/// A recorded reply for a command the engine does not implement (or a script).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Recorded {
    /// Command (case-insensitive).
    pub command: String,
    /// Exact arguments after the command (case-insensitive); absent: any. Three placeholders
    /// stand for one argument each: `{any}`, `{key}` (names a key of the current database)
    /// and `{nokey}` (names none). A last `{rest}` stands for any number of further ones.
    #[serde(default)]
    pub args: Option<Vec<String>>,
    /// For `EVAL`/`EVALSHA`/`FCALL`: the script SHA-1 (hex) it answers.
    #[serde(default)]
    pub script_sha: Option<String>,
    /// Reply.
    pub reply: ReplySpec,
}

/// Persistence content written for `SAVE`/`BGSAVE` (handed to the sink, never to disk).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PersistenceSpec {
    /// Four ASCII digits after the `REDIS` magic.
    pub rdb_version: String,
    /// Auxiliary fields, in order.
    pub aux: Vec<(String, Template)>,
    /// Write a CRC-64 trailer (otherwise eight zero bytes).
    pub checksum: bool,
    /// Directories `CONFIG SET dir` accepts (a virtual view; nothing is checked on the host).
    /// Optional; absent: every directory is accepted.
    #[serde(default)]
    pub existing_dirs: Option<Vec<String>>,
    /// Compact encodings (listpack, intset, quicklist) as a server writes small values, with
    /// the thresholds read from the named configuration parameters. Optional; absent: the
    /// generic encodings (string, list, set, hash).
    #[serde(default)]
    pub compact: Option<CompactSpec>,
    /// Configuration parameter whose value `yes` LZF-compresses strings longer than 20 bytes
    /// (when that saves four bytes or more). Optional; absent: nothing is compressed.
    #[serde(default)]
    pub compression: Option<String>,
    /// How long a background save "runs" (`BGSAVE`, a replication payload): while it does,
    /// `INFO` shows it in progress and `BGREWRITEAOF` is scheduled. Optional, default 0.
    #[serde(default)]
    pub bgsave: DelaySpec,
}

/// Configuration parameters holding the thresholds of the compact encodings.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CompactSpec {
    /// Most fields of a listpack hash.
    pub hash_max_entries: String,
    /// Longest field or value of a listpack hash.
    pub hash_max_value: String,
    /// Most members of an intset (a set of integers).
    pub set_max_intset_entries: String,
    /// Most members of a listpack set.
    pub set_max_listpack_entries: String,
    /// Longest member of a listpack set.
    pub set_max_listpack_value: String,
    /// List node size: entries if positive, a size class if negative (-1: 4 KiB … -5: 64 KiB).
    pub list_max_listpack_size: String,
    /// Most members of a listpack sorted set. Optional; with `zset_max_value`, absent: sorted
    /// sets are written with the generic type.
    #[serde(default)]
    pub zset_max_entries: Option<String>,
    /// Longest member of a listpack sorted set. Optional.
    #[serde(default)]
    pub zset_max_value: Option<String>,
}

/// Bounds.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Limits {
    /// Largest bulk argument.
    pub max_bulk_len: usize,
    /// Most arguments per command.
    pub max_multibulk_len: usize,
    /// Longest inline command.
    pub max_inline_len: usize,
    /// Most unparsed input held (query buffer).
    pub max_query_buffer: usize,
    /// Largest reply to one command (client output buffer).
    pub max_output_buffer: usize,
    /// Most bytes read per connection.
    pub max_input_bytes: u64,
    /// Most commands per connection.
    pub max_commands: u64,
    /// Bytes of each argument kept in events (larger ones are hashed).
    pub max_recorded_arg: usize,
    /// Arguments kept per command event.
    pub max_recorded_args: usize,
    /// Commands queued in `MULTI`.
    pub max_multi_queue: usize,
    /// Channels and patterns subscribed.
    pub max_subscriptions: usize,
    /// Bytes of would-be persistence content handed to the sink.
    pub max_persist_bytes: usize,
    /// Scripts cached per scope (`EVAL` and `SCRIPT LOAD`).
    pub max_scripts: usize,
    /// Bytes of the scripts cached per scope; a longer script is not cached. Optional,
    /// default 128 KiB.
    #[serde(default = "default_max_script_cache_bytes")]
    pub max_script_cache_bytes: usize,
    /// Bytes of a scope's slow log: the oldest entries go first. Optional, default 256 KiB.
    #[serde(default = "default_max_slowlog_bytes")]
    pub max_slowlog_bytes: usize,
    /// Commands answered from one read before the replies are written and the task yields
    /// (pipeline depth). Optional, default 1024.
    #[serde(default = "default_max_pipeline")]
    pub max_pipeline: usize,
    /// Bytes of values one connection's pipeline may copy or scan before other connections
    /// run. A protection of the host, not something a client can tell apart.
    #[serde(default = "default_max_turn_bytes")]
    pub max_turn_bytes: usize,
    /// Bytes of one value kept in server-wide state (a `CONFIG SET` value, a `REPLICAOF`
    /// host, an ACL rule); longer ones are cut. Optional, default 4096.
    #[serde(default = "default_max_state_value")]
    pub max_state_value: usize,
    /// Commands blocked on one key (`BLPOP`…). Those past it wait until their timeout without
    /// being served. Optional, default 1024.
    #[serde(default = "default_max_blocked_per_key")]
    pub max_blocked_per_key: usize,
    /// Longest `WAIT`, `WAITAOF` or `MIGRATE` is made to block, milliseconds (also for "no
    /// timeout"). Optional, default 60000.
    #[serde(default = "default_max_wait_ms")]
    pub max_wait_ms: u64,
    /// Statements and expressions one script evaluates before it is left unanswered.
    /// Optional, default 200000.
    #[serde(default = "default_max_script_steps")]
    pub max_script_steps: u64,
    /// Bytes one script allocates before it is left unanswered. Optional, default 1 MiB.
    #[serde(default = "default_max_script_memory")]
    pub max_script_memory: usize,
    /// Longest one script runs before it is left unanswered, on the monotonic clock of the
    /// environment; the scripts of one transaction share four of these. Optional, default
    /// 250.
    #[serde(default = "default_max_script_ms")]
    pub max_script_ms: u64,
}

fn default_max_script_steps() -> u64 {
    200_000
}

fn default_max_script_memory() -> usize {
    1 << 20
}

fn default_max_script_ms() -> u64 {
    250
}

fn default_max_script_cache_bytes() -> usize {
    128 << 10
}

fn default_max_slowlog_bytes() -> usize {
    256 << 10
}

fn default_max_turn_bytes() -> usize {
    16 << 20
}

fn default_max_pipeline() -> usize {
    1024
}

fn default_max_state_value() -> usize {
    4096
}

fn default_max_blocked_per_key() -> usize {
    1024
}

fn default_max_wait_ms() -> u64 {
    60_000
}

/// Timeouts in seconds.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Timeouts {
    /// Idle time before closing (0: none, like a server with `timeout 0`).
    pub idle_secs: u64,
    /// Total session time.
    pub session_secs: u64,
    /// Time allowed for one write.
    pub write_secs: u64,
}

/// Response pacing.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Pacing {
    /// Before every reply.
    #[serde(default)]
    pub command: DelaySpec,
    /// Added before a miss reply.
    #[serde(default)]
    pub miss: DelaySpec,
}

/// Replication as a master: `PSYNC` and `SYNC` get a full resynchronisation (an RDB of the
/// connection's view of the keyspace), then the replication stream.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReplicationSpec {
    /// Replication ID before any replica attached (`{master_replid}`).
    pub replid: Template,
    /// ID drawn when the first replica of a scope attaches (the server creates its backlog
    /// then), e.g. `{rand_hex:40}`. Optional; absent: `replid` stays.
    #[serde(default)]
    pub new_replid: Option<Template>,
    /// Reply to `PSYNC` before the payload (`{replid}`, `{offset}`). `SYNC` gets none.
    pub fullresync: ReplySpec,
    /// Delay before that reply (the server forks for the payload). Optional, default 0.
    #[serde(default)]
    pub fullresync_delay: DelaySpec,
    /// Delay before a disk-based payload (`$<length>` then the RDB). Optional, default 0.
    #[serde(default)]
    pub payload_delay: DelaySpec,
    /// Transfer for a replica that announced `REPLCONF capa eof`: `$EOF:<mark>`, the RDB, then
    /// the mark. Optional; absent: always disk-based.
    #[serde(default)]
    pub diskless: Option<DisklessSpec>,
    /// Bytes written while the payload is prepared. Optional: none.
    #[serde(default)]
    pub keepalive: Option<KeepaliveSpec>,
    /// Auxiliary fields of the streamed RDB, in order (templates see `{replid}`, `{offset}`).
    /// Optional; empty: `persistence.aux`.
    #[serde(default)]
    pub aux: Vec<(String, Template)>,
    /// Command the master sends on the stream periodically. Optional: none.
    #[serde(default)]
    pub ping: Option<PingSpec>,
    /// `REPLCONF` options the engine answers (`capa eof` and `rdb-only 1` also select the
    /// transfer). Optional; others are answered from recordings or with the miss.
    #[serde(default)]
    pub replconf: Vec<ReplconfOption>,
    /// Writes of the scope's other connections reach the stream, as received. Optional;
    /// absent: the stream carries only `ping`.
    #[serde(default)]
    pub propagate: Option<PropagateSpec>,
    /// Reply to `SYNC` / `PSYNC` from a connection already attached. Optional: none.
    #[serde(default)]
    pub resync: Option<ReplySpec>,
    /// What an attached replica may send: each entry is a command name, optionally with its
    /// first argument (`replconf ack`). Those get no reply; anything else closes the
    /// connection. Optional; absent: the replica's commands are answered like any other's.
    #[serde(default)]
    pub link_commands: Option<Vec<String>>,
    /// The `INFO` line of one attached replica (`{index}`, `{ip}`, `{port}`, `{offset}`,
    /// `{lag}`), expanded where a section line is `{replica_lines}`. Optional.
    #[serde(default)]
    pub replica_line: Option<Template>,
    /// `ROLE`'s entry of one attached replica (`{ip}`, `{port}`, `{offset}`); the entries
    /// replace the last element of `replies.role`. Optional.
    #[serde(default)]
    pub replica_role: Option<ReplySpec>,
    /// Largest RDB sent; a larger view ends the connection with an anomaly. Optional,
    /// default 64 MiB.
    #[serde(default = "default_max_payload")]
    pub max_payload_bytes: usize,
}

fn default_max_payload() -> usize {
    64 << 20
}

/// Writes streamed to an attached replica.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PropagateSpec {
    /// Command sent before a write of another database than the previous one (`{db}`), e.g.
    /// `["SELECT", "{db}"]`.
    pub select: Vec<Template>,
    /// Stream what a command changed, as the server does (an expiry as `PXAT`, a pop as
    /// `LPOP`, nothing for a write that wrote nothing, a transaction of several writes inside
    /// `MULTI`/`EXEC`), instead of each write command as sent. Optional.
    #[serde(default)]
    pub rewrite: bool,
}

/// Diskless transfer.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DisklessSpec {
    /// Delay before the payload (`repl-diskless-sync-delay`).
    #[serde(default)]
    pub delay: DelaySpec,
    /// End-of-payload mark, e.g. `{rand_hex:40}`.
    pub mark: Template,
    /// The `PSYNC` reply follows the delay instead of preceding it. Optional.
    #[serde(default)]
    pub reply_after_delay: bool,
    /// The stream waits for the replica's first `REPLCONF ACK`. Optional.
    #[serde(default)]
    pub stream_after_ack: bool,
}

/// Bytes written periodically while a payload is prepared.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeepaliveSpec {
    /// The bytes, hexadecimal.
    pub hex: String,
    /// Period, milliseconds (at least 1).
    pub period_ms: u64,
    /// Also written when the wait begins and when it ends, if there is a wait. Optional.
    #[serde(default)]
    pub immediately: bool,
}

/// Periodic command of the replication stream.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PingSpec {
    /// Command and arguments, sent as a RESP array of bulk strings.
    pub command: Vec<String>,
    /// Delay after the payload before the first one.
    #[serde(default)]
    pub first: DelaySpec,
    /// Period after that, milliseconds (at least 1).
    pub period_ms: u64,
}

/// One `REPLCONF` option.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReplconfOption {
    /// Option name (case-insensitive), e.g. `listening-port`.
    pub option: String,
    /// Reply; absent: none (as for acknowledgements).
    #[serde(default)]
    pub reply: Option<ReplySpec>,
}

/// The errors of `ACL SETUSER` rules (`{arg}`: the rule).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AclRuleErrors {
    /// A command or category the server does not have.
    pub unknown_command: ReplySpec,
    /// A rule of no known form.
    pub syntax: ReplySpec,
    /// Removal of a password the user does not have.
    pub no_password: ReplySpec,
    /// A password hash that is not 64 lower-case hexadecimal characters.
    pub bad_hash: ReplySpec,
    /// A channel pattern after all channels.
    pub pattern_after_all: ReplySpec,
    /// A key pattern after all keys.
    pub key_after_all: ReplySpec,
    /// A selector without its closing parenthesis.
    pub unmatched_selector: ReplySpec,
    /// A first argument after a subcommand. Optional, default `unknown_command`.
    #[serde(default)]
    pub first_arg_of_subcommand: Option<ReplySpec>,
}

/// ACL users the engine keeps: `ACL SETUSER`, `DELUSER`, `USERS`, `LIST`, `GETUSER`,
/// `WHOAMI` and `LOG` are answered from the scope's state, and users created there log in.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AclSpec {
    /// Users the server starts with.
    pub users: Vec<AclUserSpec>,
    /// `ACL LIST` line (`{name}`, `{acl_rules}`).
    pub list_line: Template,
    /// Rule categories in `ACL LIST` order. Optional, default flags, passwords, keys,
    /// channels, commands.
    #[serde(default = "default_rule_order")]
    pub rule_order: Vec<AclRuleKind>,
    /// `ACL GETUSER` fields, in order.
    pub getuser_fields: Vec<AclField>,
    /// Rules a user created by `ACL SETUSER` starts with. Optional, default none.
    #[serde(default)]
    pub new_user_rules: Vec<String>,
    /// Reply to a rule the engine does not understand (`{arg}`: the rule). Optional: the miss.
    #[serde(default)]
    pub bad_rule: Option<ReplySpec>,
    /// The errors of `ACL SETUSER` rules by kind; with them, command and category names are
    /// checked against `commands` and `categories`, and `%R~` patterns are parsed. Optional;
    /// absent: a rule is only checked for its form and refused with `bad_rule`.
    #[serde(default)]
    pub rule_errors: Option<AclRuleErrors>,
    /// The categories `+@name` may name, besides `all`. Only read with `rule_errors`.
    #[serde(default)]
    pub categories: Vec<String>,
    /// Reply to `ACL SETUSER` of a name with a space or a null byte. Optional: accepted.
    #[serde(default)]
    pub bad_username: Option<ReplySpec>,
    /// Written before the channel patterns of an `ACL LIST` line unless the user has all
    /// channels (`resetchannels`). Optional.
    #[serde(default)]
    pub list_reset_channels: Option<String>,
    /// Reply to `ACL DELUSER` of the default user. Optional: the miss.
    #[serde(default)]
    pub delete_default: Option<ReplySpec>,
    /// Deleting the user a connection is logged in as closes that connection (after the
    /// reply). Optional, default false.
    #[serde(default)]
    pub delete_closes: bool,
    /// `ACL LOG`: entries for refused logins. Optional; absent: `ACL LOG` is answered from
    /// recordings and nothing is logged.
    #[serde(default)]
    pub log: Option<AclLogSpec>,
    /// Users per scope. Optional, default 64.
    #[serde(default = "default_acl_users")]
    pub max_users: usize,
    /// Rules per user and passwords per user. Optional, default 64.
    #[serde(default = "default_acl_users")]
    pub max_rules: usize,
    /// `ACL LOG` entries per scope. Optional, default 128.
    #[serde(default = "default_acl_log")]
    pub max_log: usize,
    /// The errors of a command the connection's user may not run. Optional; absent:
    /// permissions are recorded and shown, not enforced.
    #[serde(default)]
    pub denied: Option<AclDeniedSpec>,
}

/// The errors of refused permissions.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AclDeniedSpec {
    /// A command the user may not run (`{arg}` user, `{arg2}` command).
    pub command: ReplySpec,
    /// A key the user may not access.
    pub key: ReplySpec,
    /// A channel the user may not access.
    pub channel: ReplySpec,
    /// A queued command the user may no longer run at `EXEC`. Optional, default `command`.
    #[serde(default)]
    pub exec_command: Option<ReplySpec>,
    /// The same for a key. Optional, default `key`.
    #[serde(default)]
    pub exec_key: Option<ReplySpec>,
    /// The same for a channel. Optional, default `channel`.
    #[serde(default)]
    pub exec_channel: Option<ReplySpec>,
    /// An `EXEC` the user may not run (`{arg}` user, `{arg2}` command): the transaction is
    /// discarded with it. Optional, default: `command`, the transaction kept.
    #[serde(default)]
    pub exec_abort: Option<ReplySpec>,
    /// The error `redis.call` raises for one of these (`{message}`: the error without its
    /// code).
    pub script: String,
}

fn default_rule_order() -> Vec<AclRuleKind> {
    vec![
        AclRuleKind::Flags,
        AclRuleKind::Passwords,
        AclRuleKind::Keys,
        AclRuleKind::Channels,
        AclRuleKind::Commands,
    ]
}

fn default_acl_users() -> usize {
    64
}

fn default_acl_log() -> usize {
    128
}

/// `ACL LOG` entries.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AclLogSpec {
    /// Fields of an entry, in order (`{count}`, `{reason}`, `{context}`, `{object}`,
    /// `{username}`, `{age_seconds}`, `{client_info}`, `{entry_id}`, `{created_ms}`,
    /// `{updated_ms}`).
    pub fields: Vec<(String, ReplySpec)>,
    /// `{reason}` of a refused login.
    pub auth_reason: String,
    /// `{context}` of a refused login.
    pub auth_context: String,
    /// `{object}` of a refused login.
    pub auth_object: String,
    /// Refused logins of the same user within this many milliseconds share an entry.
    /// Optional, default 0 (no grouping).
    #[serde(default)]
    pub group_ms: u64,
    /// The newest entries looked at for one to share. Optional, default 0 (all).
    #[serde(default)]
    pub group_scan: usize,
    /// Entries listed by `ACL LOG` without a count. Optional, default 10.
    #[serde(default = "default_log_count")]
    pub default_count: usize,
    /// The words of an entry for a refused command. Optional; absent: none is logged.
    #[serde(default)]
    pub denied: Option<AclLogDenials>,
}

/// `{reason}` and `{context}` of the entries for refused commands.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AclLogDenials {
    /// Reason: the command.
    pub command_reason: String,
    /// Reason: a key.
    pub key_reason: String,
    /// Reason: a channel.
    pub channel_reason: String,
    /// Context: a command of its own.
    pub toplevel: String,
    /// Context: inside `MULTI`.
    pub multi: String,
    /// Context: inside a script.
    pub script: String,
}

fn default_log_count() -> usize {
    10
}

/// A user the server starts with.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AclUserSpec {
    /// Name.
    pub name: String,
    /// Rules, as `ACL LIST` shows them after the name (`on nopass ~* &* +@all`).
    pub rules: Vec<String>,
}

/// A category of ACL rules.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AclRuleKind {
    /// `on`/`off`, `nopass`, other flags.
    Flags,
    /// `#<sha256>` of each password.
    Passwords,
    /// `~pattern`.
    Keys,
    /// `&pattern`.
    Channels,
    /// `+command`, `-@category`…
    Commands,
}

/// A field of `ACL GETUSER`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AclField {
    /// `flags`: array of flags.
    Flags,
    /// `passwords`: array of password hashes.
    Passwords,
    /// `commands`: command rules, space-separated.
    Commands,
    /// `keys`: key patterns, space-separated.
    Keys,
    /// `channels`: channel patterns, space-separated.
    Channels,
    /// `selectors`: an array of the user's selectors, each a map of its `commands`, `keys`
    /// and `channels`.
    Selectors,
}

impl AclField {
    /// The field name.
    pub fn name(self) -> &'static str {
        match self {
            AclField::Flags => "flags",
            AclField::Passwords => "passwords",
            AclField::Commands => "commands",
            AclField::Keys => "keys",
            AclField::Channels => "channels",
            AclField::Selectors => "selectors",
        }
    }
}

/// `maxmemory` enforcement: commands flagged `denyoom` get `errors.oom` while the used memory
/// exceeds a non-zero `maxmemory` (read with the parameter's `kind`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MaxmemorySpec {
    /// Used memory in bytes, e.g. `{dyn.used_memory}` (what `INFO memory` shows).
    pub used: Template,
    /// Configuration parameter holding the limit. Optional, default `maxmemory`.
    #[serde(default = "default_maxmemory_param")]
    pub param: String,
}

fn default_maxmemory_param() -> String {
    "maxmemory".into()
}

/// The complete persona.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RedisPersona {
    /// Server identity and databases.
    pub server: ServerConfig,
    /// Protocol negotiation.
    pub protocol: ProtocolConfig,
    /// Authentication.
    pub auth: AuthConfig,
    /// Error replies.
    pub errors: Errors,
    /// Command table. Optional when `command_table` is present.
    #[serde(default)]
    pub commands: Vec<CommandSpec>,
    /// `COMMAND` entry shape.
    pub command_info: CommandInfoShape,
    /// Renamed or disabled commands.
    #[serde(default)]
    pub renamed: Vec<Rename>,
    /// Configuration parameters.
    pub config: Vec<ConfigParam>,
    /// `INFO` layout.
    pub info: InfoSpec,
    /// Moving values.
    pub dynamics: Dynamics,
    /// Fixed replies.
    pub replies: Replies,
    /// Recorded replies for other commands and scripts.
    #[serde(default)]
    pub recorded: Vec<Recorded>,
    /// Reply to a known command the engine neither implements nor has recorded.
    pub miss: ReplySpec,
    /// The same for a command the table marks `denyoom`: a reply the real server can give to
    /// any such write, so that it does not call a valid command malformed. Optional, default
    /// `miss`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub miss_denyoom: Option<ReplySpec>,
    /// Would-be persistence content.
    pub persistence: PersistenceSpec,
    /// Bounds.
    pub limits: Limits,
    /// Timeouts.
    pub timeouts: Timeouts,
    /// Pacing.
    #[serde(default)]
    pub pacing: Pacing,
    /// Commands refused before authentication because a protection option is off (`DEBUG`,
    /// `MODULE LOAD`…). Optional, default none.
    #[serde(default)]
    pub protected: Vec<ProtectedCommand>,
    /// Captured `COMMAND` / `COMMAND DOCS` replies. When present they answer the `COMMAND`
    /// family, and the dispatch table (arity, subcommands, flags) is derived from them for
    /// every command not listed in `commands`. Optional.
    #[serde(default)]
    pub command_table: Option<CommandTable>,
    /// `CONFIG GET` with an exact name (no glob character) answers with the name as sent.
    /// Optional, default false (the parameter's own name).
    #[serde(default)]
    pub config_echo_exact_name: bool,
    /// Bucket layout of the main hash table, for `KEYS` and `SCAN` order. Optional; absent:
    /// keys in byte order and `SCAN` cursors are positions in that order.
    #[serde(default)]
    pub keyspace_layout: Option<KeyspaceLayout>,
    /// Values behind `{dyn.NAME}` placeholders. Optional, default none.
    #[serde(default)]
    pub dynamic_values: Vec<DynamicValue>,
    /// Model behind the `CLIENT INFO` / `CLIENT LIST` memory and buffer placeholders.
    /// Optional, default zeros.
    #[serde(default)]
    pub client_model: ClientModel,
    /// Command, error and latency statistics. Optional: without it the statistics sections
    /// list nothing.
    #[serde(default)]
    pub stats: Option<StatsSpec>,
    /// Replication as a master. Optional; absent: `PSYNC` and `SYNC` are answered from
    /// recordings or with the miss.
    #[serde(default)]
    pub replication: Option<ReplicationSpec>,
    /// ACL users kept by the engine. Optional; absent: `ACL` is answered from recordings.
    #[serde(default)]
    pub acl: Option<AclSpec>,
    /// `maxmemory` enforcement. Optional; absent: never enforced.
    #[serde(default)]
    pub maxmemory: Option<MaxmemorySpec>,
    /// Sorted sets, streams, bitmaps, HyperLogLog, the longer list commands, blocking,
    /// `OBJECT`/`MEMORY`, `WATCH` and read-only replica. Optional, default none.
    #[serde(default)]
    pub data_types: crate::data_types::DataTypes,
    /// Decoded `command_table` (not serialised).
    #[serde(skip)]
    pub(crate) table_cache: TableCache,
}

/// A command (`debug`) or subcommand (`module|load`) refused before authentication.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProtectedCommand {
    /// Lower-case name, `command` or `command|subcommand`.
    pub name: String,
    /// Reply (`{command}`, `{name_upper}`…).
    pub reply: ReplySpec,
}

/// Captured command table: the RESP3 bytes of the reply, compressed with raw DEFLATE and
/// encoded in standard base64.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CommandTable {
    /// `COMMAND` (RESP3).
    pub info: String,
    /// `COMMAND DOCS` (RESP3). Optional.
    #[serde(default)]
    pub docs: Option<String>,
    /// `COMMAND LIST` (RESP3 array of names), when it differs from the names `COMMAND` shows
    /// (the server lists some internal subcommands only there). Optional.
    #[serde(default)]
    pub list: Option<String>,
}

/// Bucket layout of each database's main hash table.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeyspaceLayout {
    /// Buckets (a power of two). The table doubles while it holds more than
    /// `max_load × table_size` keys.
    pub table_size: u64,
    /// Keys per bucket before the table doubles. Optional, default 4.
    #[serde(default = "default_max_load")]
    pub max_load: u64,
    /// Known keys by bucket, each list in chain order. Other keys go to a bucket derived
    /// from a hash of the key, ahead of the known ones.
    pub buckets: Vec<LayoutBucket>,
}

fn default_max_load() -> u64 {
    4
}

/// Keys of one bucket.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LayoutBucket {
    /// Database. Optional, default 0.
    #[serde(default)]
    pub db: u32,
    /// Bucket index (below `table_size`).
    pub bucket: u64,
    /// Keys in chain order.
    pub keys: Vec<String>,
}

/// A moving value: `base + per_second × seconds since the store started + per_command ×
/// commands + per_connection × connections + per_key × keys + uniform(0..=jitter)`, shown
/// with `scale` decimals (the value counts in units of 10^-scale) or as a human byte size.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DynamicValue {
    /// Name used as `{dyn.NAME}`.
    pub name: String,
    /// Starting value.
    #[serde(default)]
    pub base: i64,
    /// Growth per second.
    #[serde(default)]
    pub per_second: u64,
    /// Growth per command processed by the store.
    #[serde(default)]
    pub per_command: u64,
    /// Growth per connection received by the store.
    #[serde(default)]
    pub per_connection: u64,
    /// Growth per key in the caller's view.
    #[serde(default)]
    pub per_key: u64,
    /// Random addition, drawn per rendering.
    #[serde(default)]
    pub jitter: u64,
    /// Decimal places.
    #[serde(default)]
    pub scale: u32,
    /// Render as a human byte size (`1.53M`).
    #[serde(default)]
    pub human: bool,
    /// Add the server start time (Unix seconds, `{start_time}`): `base` is then an offset.
    #[serde(default)]
    pub from_start: bool,
}

/// Numbers behind the client-list placeholders (`{qbuf_free}`, `{tot_mem}`, `{rbs}`…).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClientModel {
    /// Query buffer capacity: `qbuf_free` is this minus the current request size.
    #[serde(default)]
    pub query_buffer: u64,
    /// Fixed part of `tot_mem`.
    #[serde(default)]
    pub mem_base: u64,
    /// `tot_mem` per argument of the current command (`argv_mem` is added as well).
    #[serde(default)]
    pub mem_per_arg: u64,
    /// Reply buffer size (`rbs`), the ceiling of `rbp`.
    #[serde(default)]
    pub reply_buffer: u64,
    /// Reply buffer of a new connection, until `shrink_ms` (0: always `reply_buffer`). Its
    /// excess over `reply_buffer` counts in `tot_mem`.
    #[serde(default)]
    pub reply_buffer_initial: u64,
    /// Connection age at which the reply buffer shrinks to `reply_buffer`.
    #[serde(default)]
    pub shrink_ms: u64,
    /// Connection age at which the peak (`rbp`) is reset: before it `rbp` is the initial
    /// buffer size, after it the largest reply sent since.
    #[serde(default)]
    pub peak_reset_ms: u64,
    /// After the first reset, the peak is reset again every this many milliseconds (0: never).
    #[serde(default)]
    pub peak_period_ms: u64,
    /// `{client_flags}` letters by state (`monitor`, `pubsub`, `multi`; `normal` when none
    /// applies), concatenated in this order.
    #[serde(default)]
    pub flag_letters: Vec<(String, String)>,
    /// Added to `tot-mem` while the client has at least one subscription. Optional, default 0.
    #[serde(default)]
    pub mem_subscribed: u64,
}

/// The decoded command table, built once per persona.
#[derive(Clone, Debug, Default)]
pub(crate) struct TableCache(std::sync::OnceLock<Result<Arc<Table>, PersonaError>>);

impl PartialEq for TableCache {
    fn eq(&self, _: &Self) -> bool {
        true
    }
}

impl Eq for TableCache {}

/// Command table decoded from [`CommandTable`].
#[derive(Debug, Default)]
pub(crate) struct Table {
    /// `COMMAND` entries in reply order.
    pub entries: Vec<Value>,
    /// Lower-case full name (`get`, `config|get`) → entry.
    pub by_name: HashMap<String, Value>,
    /// Full names as the server shows them, in `COMMAND LIST` order (subcommands after their
    /// container), with their `COMMAND` entry (`Null` for a name without one).
    pub list: Vec<(String, Value)>,
    /// `COMMAND DOCS` pairs.
    pub docs: Vec<(Value, Value)>,
    /// Lower-case full name → docs pair.
    pub docs_by_name: HashMap<String, (Value, Value)>,
    /// Dispatch specs of the top-level entries.
    pub specs: Vec<CommandSpec>,
    /// Lower-case name → index in `specs`.
    pub spec_index: HashMap<String, usize>,
}

impl RedisPersona {
    /// Parses a YAML persona and validates it.
    pub fn from_yaml(text: &str) -> Result<Self, PersonaError> {
        let p: Self = crate::yaml::from_str(text).map_err(|e| perr("(document)", e.to_string()))?;
        p.validate()?;
        Ok(p)
    }

    /// The table entry for `name` (case-insensitive): `commands` first, then the captured
    /// `command_table`.
    pub fn command(&self, name: &str) -> Option<&CommandSpec> {
        if let Some(c) = self
            .commands
            .iter()
            .find(|c| c.name.eq_ignore_ascii_case(name))
        {
            return Some(c);
        }
        let t = self.table()?;
        t.spec_index
            .get(&name.to_ascii_lowercase())
            .and_then(|&i| t.specs.get(i))
    }

    /// The decoded command table, if the persona carries one that decodes.
    pub(crate) fn table(&self) -> Option<&Table> {
        self.command_table.as_ref()?;
        self.decoded_table().ok()
    }

    fn decoded_table(&self) -> Result<&Table, &PersonaError> {
        let r = self
            .table_cache
            .0
            .get_or_init(|| match &self.command_table {
                Some(t) => Table::decode(t).map(Arc::new),
                None => Ok(Arc::new(Table::default())),
            });
        r.as_ref().map(AsRef::as_ref)
    }

    /// Whether `MODULE LIST`, `HELLO` or `INFO` show a loaded module.
    fn advertises_modules(&self) -> bool {
        let listed = |spec: &ReplySpec| match spec.build(&|_, _| None) {
            Ok(Value::Array(v) | Value::Set(v)) => !v.is_empty(),
            Ok(_) => false,
            Err(raw) => raw != b"*0\r\n",
        };
        listed(&self.replies.module_list)
            || self
                .protocol
                .hello
                .iter()
                .any(|(name, spec)| name == "modules" && listed(spec))
            || self.info.sections.iter().any(|sec| {
                sec.lines.iter().any(|l| {
                    l.names().next().is_none() && l.render(&|_, _| None).starts_with("module:name=")
                })
            })
    }

    /// A client that reads of a module asks for its commands: a persona that advertises one
    /// has a recorded answer for every command the table flags as a module's.
    fn validate_modules(&self) -> Result<(), PersonaError> {
        if !self.advertises_modules() {
            return Ok(());
        }
        let of_modules: Vec<&str> = self
            .table()
            .into_iter()
            .flat_map(|t| &t.specs)
            .filter(|c| c.flags.iter().any(|f| f == "module"))
            .map(|c| c.name.as_str())
            .collect();
        if of_modules.is_empty() {
            return Err(perr(
                "replies.module_list",
                "modules are advertised but no command table lists their commands",
            ));
        }
        let unanswered: Vec<&str> = of_modules
            .into_iter()
            .filter(|name| {
                !self
                    .recorded
                    .iter()
                    .any(|r| r.command.eq_ignore_ascii_case(name))
            })
            .take(8)
            .collect();
        if unanswered.is_empty() {
            Ok(())
        } else {
            Err(perr(
                "recorded",
                format!(
                    "modules are advertised but their commands have no answer: {}",
                    unanswered.join(", ")
                ),
            ))
        }
    }

    /// Checks internal consistency.
    pub fn validate(&self) -> Result<(), PersonaError> {
        if self.server.databases == 0 || self.server.databases > 1024 {
            return Err(perr("server.databases", "must be 1..=1024"));
        }
        if !(2..=3).contains(&self.protocol.max_proto) {
            return Err(perr("protocol.max_proto", "must be 2 or 3"));
        }
        if self.command_table.is_some() {
            self.decoded_table().map_err(Clone::clone)?;
        }
        for (i, r) in self.recorded.iter().enumerate() {
            let before_last = r.args.iter().flat_map(|a| a.iter().rev().skip(1));
            if before_last.into_iter().any(|a| a == "{rest}") {
                return Err(perr(
                    format!("recorded[{i}].args"),
                    "{rest} stands only at the end",
                ));
            }
        }
        self.validate_modules()?;
        if let Some(l) = &self.keyspace_layout {
            if !l.table_size.is_power_of_two() || l.table_size > 1 << 32 || l.max_load == 0 {
                return Err(perr(
                    "keyspace_layout",
                    "table_size must be a power of two up to 2^32, max_load > 0",
                ));
            }
            if l.buckets.iter().any(|b| b.bucket >= l.table_size) {
                return Err(perr("keyspace_layout.buckets", "bucket beyond table_size"));
            }
        }
        let dyn_names: std::collections::BTreeSet<&str> = self
            .dynamic_values
            .iter()
            .map(|d| d.name.as_str())
            .collect();
        let mut templates: Vec<(&str, &Template)> =
            vec![("replies.client_info", &self.replies.client_info)];
        if let Some(t) = &self.replies.monitor_feed {
            templates.push(("replies.monitor_feed", t));
        }
        for sec in &self.info.sections {
            templates.extend(sec.lines.iter().map(|l| ("info.sections", l)));
        }
        for (path, t) in templates {
            if let Some(n) = t
                .names()
                .filter_map(|n| n.strip_prefix("dyn."))
                .find(|n| !dyn_names.contains(n))
            {
                return Err(perr(path, format!("unknown dynamic value `{n}`")));
            }
        }
        let mut seen = std::collections::BTreeSet::new();
        for (i, c) in self.commands.iter().enumerate() {
            if c.name.is_empty() || c.arity == 0 {
                return Err(perr(
                    format!("commands[{i}]"),
                    "name and non-zero arity required",
                ));
            }
            if c.subcommands
                .iter()
                .any(|s| s.name.is_empty() || s.arity == 0)
            {
                return Err(perr(
                    format!("commands[{i}].subcommands"),
                    "name and non-zero arity required",
                ));
            }
            if !seen.insert(c.name.to_ascii_lowercase()) {
                return Err(perr(
                    format!("commands[{i}]"),
                    format!("duplicate command `{}`", c.name),
                ));
            }
        }
        for (i, r) in self.renamed.iter().enumerate() {
            if self.command(&r.from).is_none() {
                return Err(perr(
                    format!("renamed[{i}]"),
                    format!("`{}` is not in the command table", r.from),
                ));
            }
        }
        if self.persistence.rdb_version.len() != 4
            || !self
                .persistence
                .rdb_version
                .bytes()
                .all(|b| b.is_ascii_digit())
        {
            return Err(perr("persistence.rdb_version", "four ASCII digits"));
        }
        let mut replies: Vec<(&str, &ReplySpec)> = vec![
            ("miss", &self.miss),
            ("protocol.noproto", &self.protocol.noproto),
            ("auth.noauth", &self.auth.noauth),
            ("auth.wrongpass", &self.auth.wrongpass),
            ("auth.not_configured", &self.auth.not_configured),
            ("auth.ok", &self.auth.ok),
            ("replies.pong", &self.replies.pong),
            ("replies.ok", &self.replies.ok),
            ("replies.save", &self.replies.save),
            ("replies.module_load", &self.replies.module_load),
            ("replies.debug_default", &self.replies.debug_default),
        ];
        for (_, r) in &self.protocol.hello {
            replies.push(("protocol.hello", r));
        }
        for c in &self.protected {
            replies.push(("protected", &c.reply));
        }
        for r in &self.recorded {
            replies.push(("recorded", &r.reply));
        }
        for c in &self.config {
            if let Some(k) = &c.kind {
                replies.extend(k.replies().into_iter().map(|r| ("config.kind", r)));
            }
            if let Some(e) = &c.set_error {
                replies.push(("config.set_error", e));
            }
            if let Some(a) = &c.apply {
                replies.push(("config.apply", &a.error));
            }
            for bound in c.above.iter().chain(&c.below) {
                replies.push(("config.bound", &bound.error));
            }
        }
        for r in [
            &self.replies.bgsave_in_progress,
            &self.replies.bgrewriteaof_scheduled,
        ]
        .into_iter()
        .flatten()
        {
            replies.push(("replies", r));
        }
        if let Some(r) = &self.replication {
            // The ID is what `{master_replid}` falls back to: it cannot refer to itself.
            for t in std::iter::once(&r.replid).chain(r.new_replid.as_ref()) {
                if t.names().any(|n| matches!(n, "replid" | "master_replid")) {
                    return Err(perr("replication.replid", "refers to the replication ID"));
                }
            }
            replies.push(("replication.fullresync", &r.fullresync));
            if let Some(x) = &r.resync {
                replies.push(("replication.resync", x));
            }
            for o in &r.replconf {
                if let Some(x) = &o.reply {
                    replies.push(("replication.replconf", x));
                }
            }
            if let Some(k) = &r.keepalive {
                crate::parse_hex(&k.hex).map_err(|e| perr("replication.keepalive.hex", e))?;
                if k.period_ms == 0 {
                    return Err(perr("replication.keepalive.period_ms", "must be > 0"));
                }
            }
            if let Some(pg) = &r.ping
                && (pg.period_ms == 0 || pg.command.is_empty())
            {
                return Err(perr(
                    "replication.ping",
                    "period_ms must be > 0 and command not empty",
                ));
            }
            if r.max_payload_bytes == 0 {
                return Err(perr("replication.max_payload_bytes", "must be > 0"));
            }
        }
        if let Some(a) = &self.acl {
            for x in [&a.bad_rule, &a.delete_default].into_iter().flatten() {
                replies.push(("acl", x));
            }
            for (_, x) in a.log.iter().flat_map(|l| &l.fields) {
                replies.push(("acl.log.fields", x));
            }
            if a.users.iter().any(|u| u.name.is_empty()) {
                return Err(perr("acl.users", "user without a name"));
            }
        }
        for (path, r) in replies {
            r.check(path)?;
        }
        let l = &self.limits;
        if l.max_bulk_len == 0
            || l.max_multibulk_len == 0
            || l.max_inline_len == 0
            || l.max_query_buffer == 0
            || l.max_output_buffer == 0
            || l.max_input_bytes == 0
            || l.max_commands == 0
        {
            return Err(perr("limits", "every limit must be > 0"));
        }
        if l.max_query_buffer < l.max_inline_len {
            return Err(perr(
                "limits.max_query_buffer",
                "must be at least max_inline_len",
            ));
        }
        if self.timeouts.session_secs == 0 || self.timeouts.write_secs == 0 {
            return Err(perr("timeouts", "session and write timeouts must be > 0"));
        }
        Ok(())
    }
}

fn items(v: &Value) -> &[Value] {
    match v {
        Value::Array(x) | Value::Set(x) | Value::Push(x) => x,
        _ => &[],
    }
}

fn int_at(v: &[Value], i: usize) -> i64 {
    match v.get(i) {
        Some(Value::Integer(n)) => *n,
        _ => 0,
    }
}

fn text_of(v: &Value) -> String {
    match v {
        Value::Bulk(b) | Value::Simple(b) => String::from_utf8_lossy(b).into_owned(),
        _ => String::new(),
    }
}

fn texts(v: Option<&Value>) -> Vec<String> {
    v.map(items).unwrap_or(&[]).iter().map(text_of).collect()
}

/// Base64, then raw DEFLATE, bounded.
fn unpack(b64: &str, path: &str) -> Result<Vec<u8>, PersonaError> {
    use base64::Engine;
    let compact: String = b64.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    let raw = base64::engine::general_purpose::STANDARD
        .decode(compact)
        .map_err(|e| perr(path, format!("base64: {e}")))?;
    miniz_oxide::inflate::decompress_to_vec_with_limit(&raw, 32 << 20)
        .map_err(|e| perr(path, format!("deflate: {e:?}")))
}

fn parse_whole(bytes: &[u8], path: &str) -> Result<Value, PersonaError> {
    let limits = crate::resp::Limits {
        max_bulk_len: 1 << 20,
        max_multibulk_len: 1 << 20,
        max_inline_len: 1 << 16,
        // Command documentation nests arguments inside arguments.
        max_depth: 64,
    };
    match crate::resp::parse_value(bytes, &limits) {
        Ok(Some((v, n))) if n == bytes.len() => Ok(v),
        Ok(_) => Err(perr(path, "incomplete or trailing RESP data")),
        Err(e) => Err(perr(path, format!("RESP: {e}"))),
    }
}

impl Table {
    fn decode(t: &CommandTable) -> Result<Self, PersonaError> {
        let info = parse_whole(
            &unpack(&t.info, "command_table.info")?,
            "command_table.info",
        )?;
        let mut table = Table::default();
        for e in items(&info) {
            let f = items(e);
            let name = f
                .first()
                .map(text_of)
                .unwrap_or_default()
                .to_ascii_lowercase();
            if name.is_empty() || int_at(f, 1) == 0 {
                return Err(perr("command_table.info", "entry without name or arity"));
            }
            let subs = items(f.get(9).unwrap_or(&Value::Null));
            let spec = CommandSpec {
                name: name.clone(),
                arity: int_at(f, 1),
                flags: texts(f.get(2)),
                first_key: int_at(f, 3),
                last_key: int_at(f, 4),
                step: int_at(f, 5),
                acl_categories: texts(f.get(6)),
                subcommands: subs
                    .iter()
                    .map(|s| {
                        let sf = items(s);
                        let full = sf.first().map(text_of).unwrap_or_default();
                        SubcommandSpec {
                            name: full
                                .split_once('|')
                                .map_or(full.clone(), |(_, b)| b.to_owned()),
                            arity: int_at(sf, 1),
                            flags: texts(sf.get(2)),
                        }
                    })
                    .collect(),
            };
            table
                .list
                .push((f.first().map(text_of).unwrap_or_default(), e.clone()));
            table.by_name.insert(name.clone(), e.clone());
            for s in subs {
                let shown = items(s).first().map(text_of).unwrap_or_default();
                table.list.push((shown.clone(), s.clone()));
                table.by_name.insert(shown.to_ascii_lowercase(), s.clone());
            }
            table.spec_index.insert(name, table.specs.len());
            table.specs.push(spec);
            table.entries.push(e.clone());
        }
        if let Some(l) = &t.list {
            let names = parse_whole(&unpack(l, "command_table.list")?, "command_table.list")?;
            table.list = items(&names)
                .iter()
                .map(|n| {
                    let shown = text_of(n);
                    let e = table
                        .by_name
                        .get(&shown.to_ascii_lowercase())
                        .cloned()
                        .unwrap_or(Value::Null);
                    (shown, e)
                })
                .collect();
        }
        if let Some(d) = &t.docs {
            let docs = parse_whole(&unpack(d, "command_table.docs")?, "command_table.docs")?;
            let Value::Map(pairs) = docs else {
                return Err(perr("command_table.docs", "not a RESP3 map"));
            };
            for (k, v) in &pairs {
                table
                    .docs_by_name
                    .insert(text_of(k).to_ascii_lowercase(), (k.clone(), v.clone()));
                if let Value::Map(fields) = v
                    && let Some((_, Value::Map(subs))) =
                        fields.iter().find(|(fk, _)| text_of(fk) == "subcommands")
                {
                    for (sk, sv) in subs {
                        table
                            .docs_by_name
                            .insert(text_of(sk).to_ascii_lowercase(), (sk.clone(), sv.clone()));
                    }
                }
            }
            table.docs = pairs;
        }
        Ok(table)
    }
}
