//! The Redis persona: every text, ordering, code, limit and timing a client could fingerprint.
//! Fields are required unless documented otherwise, so a persona states its behaviour instead of
//! inheriting a default from the engine.

use std::time::Duration;

use bytes::Bytes;
use rsh_base::Env;
use serde::{Deserialize, Serialize};

use crate::resp::Value;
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
}

impl ReplySpec {
    /// Builds the value; `raw` replies are returned as `Err(bytes)`.
    pub fn build(
        &self,
        lookup: &dyn Fn(&str, Option<usize>) -> Option<String>,
    ) -> Result<Value, Vec<u8>> {
        Ok(match self {
            ReplySpec::Simple(t) => Value::Simple(Bytes::from(t.render(lookup))),
            ReplySpec::Error(t) => Value::Error(Bytes::from(t.render(lookup))),
            ReplySpec::Int(IntSpec::Lit(n)) => Value::Integer(*n),
            ReplySpec::Int(IntSpec::Var(t)) => {
                Value::Integer(t.render(lookup).trim().parse().unwrap_or(0))
            }
            ReplySpec::Bulk(t) => Value::Bulk(Bytes::from(t.render(lookup))),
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
    /// Per-database line of the keyspace section (`{db}`, `{keys}`, `{expires}`).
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
}

/// A recorded reply for a command the engine does not implement (or a script).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Recorded {
    /// Command (case-insensitive).
    pub command: String,
    /// Exact arguments after the command (case-insensitive); absent: any.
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
    /// Scripts remembered per session.
    pub max_scripts: usize,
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
    /// Command table.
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
    /// Would-be persistence content.
    pub persistence: PersistenceSpec,
    /// Bounds.
    pub limits: Limits,
    /// Timeouts.
    pub timeouts: Timeouts,
    /// Pacing.
    #[serde(default)]
    pub pacing: Pacing,
}

impl RedisPersona {
    /// Parses a YAML persona and validates it.
    pub fn from_yaml(text: &str) -> Result<Self, PersonaError> {
        let p: Self = crate::yaml::from_str(text).map_err(|e| perr("(document)", e.to_string()))?;
        p.validate()?;
        Ok(p)
    }

    /// The table entry for `name` (case-insensitive).
    pub fn command(&self, name: &str) -> Option<&CommandSpec> {
        self.commands
            .iter()
            .find(|c| c.name.eq_ignore_ascii_case(name))
    }

    /// Checks internal consistency.
    pub fn validate(&self) -> Result<(), PersonaError> {
        if self.server.databases == 0 || self.server.databases > 1024 {
            return Err(perr("server.databases", "must be 1..=1024"));
        }
        if !(2..=3).contains(&self.protocol.max_proto) {
            return Err(perr("protocol.max_proto", "must be 2 or 3"));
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
        for r in &self.recorded {
            replies.push(("recorded", &r.reply));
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
