//! Text templates used in persona and descriptor strings.
//!
//! A template is a string with `{placeholders}`; `{{` and `}}` are literal braces. Unknown
//! placeholders fail when the persona is loaded, never on the wire.
//!
//! | Placeholder | Value |
//! |---|---|
//! | `{server}` | `identity.server_name` |
//! | `{instance}` | `identity.instance` |
//! | `{machine}` | `identity.machine_name` |
//! | `{user}` | login name presented by the client (capped) |
//! | `{user_lower}` | the same with its ASCII letters lower-cased |
//! | `{principal}` | principal accepted by the authentication policy |
//! | `{database}` | current database |
//! | `{old_database}` | database before the change being reported |
//! | `{requested_database}` | database named by the client (capped) |
//! | `{requested_database_lower}` | the same with its ASCII letters lower-cased |
//! | `{language}` | current language |
//! | `{app}` | application name presented by the client (capped) |
//! | `{client_host}` | host name presented by the client (capped) |
//! | `{client_library}` | interface library named by the client (capped) |
//! | `{client_ip}`, `{client_port}` | peer address |
//! | `{local_ip}`, `{local_port}` | decoy address |
//! | `{packet_size}`, `{old_packet_size}` | negotiated and initial packet size |
//! | `{spid}` | session identifier |
//! | `{rows}` | rows received by the bulk load being answered |
//! | `{request_first_byte}` | first payload byte of the unexpected message being answered, as C prints a signed char with `%02x` |
//! | `{requested_language}` | language named in the login record (capped) |
//! | `{requested_packet_size}` | packet size the login record asked for |
//! | `{procedure}` | procedure of the RPC call being answered, lower case (capped) |
//! | `{handle}` | prepared-statement handle of the RPC call being answered |
//! | `{trancount}` | open transactions of this session |
//! | `{request_type}` | type of the transaction-manager request being answered |
//! | `{param_number}`, `{param_name}`, `{param_type}` | the RPC parameter of an unknown type (the name capped) |
//! | `{match1}`, `{match1_lower}` | first capture group of the descriptor `pattern` that matched (capped) |
//! | `{signature}` | `name(types)` of the procedure call being answered |
//! | `{first_word}`, `{last_word}` | first and last token of the batch or statement being answered, as written (capped) |
//! | `{isolation_level}` | what follows `LEVEL` in a `SET TRANSACTION ISOLATION LEVEL`, as written (capped) |
//! | `{option}` | the `SET` option that does not exist, as written (capped) |
//! | `{isolation}` | isolation level byte of a transaction-manager begin |
//! | `{savepoint}` | save point or transaction name of the request (capped) |
//! | `{name_length}` | characters of a transaction name that is too long |
//! | `{minimum}` | parameters a statement procedure needs at least |
//! | `{unix_time}` | seconds since the epoch ([`rsh_base::Env`]) |
//! | `{rand_hex:N}`, `{rand_digits:N}` | N random hexadecimal digits or digits (1–64) |

use std::fmt;

use rsh_base::Env;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// Longest value substituted from attacker input, in characters.
pub const MAX_ECHO_CHARS: usize = 128;

/// A template that failed to parse.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("bad template `{source_text}`: {reason}")]
pub struct TemplateError {
    /// The template source.
    pub source_text: String,
    /// What is wrong.
    pub reason: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Var {
    Server,
    Instance,
    Machine,
    User,
    Principal,
    Database,
    OldDatabase,
    RequestedDatabase,
    Language,
    App,
    ClientHost,
    ClientLibrary,
    ClientIp,
    ClientPort,
    LocalIp,
    LocalPort,
    PacketSize,
    OldPacketSize,
    Spid,
    Rows,
    RequestFirstByte,
    RequestedLanguage,
    RequestedPacketSize,
    Procedure,
    Handle,
    Trancount,
    RequestType,
    ParamNumber,
    ParamName,
    ParamType,
    Match1,
    Match1Lower,
    Signature,
    UserLower,
    RequestedDatabaseLower,
    FirstWord,
    LastWord,
    IsolationLevel,
    Option,
    Isolation,
    Savepoint,
    NameLength,
    Minimum,
    UnixTime,
    RandHex(u8),
    RandDigits(u8),
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Segment {
    Literal(String),
    Var(Var),
}

/// A parsed template; (de)serialises as its source string. The default is empty.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct Template {
    source: String,
    segments: Vec<Segment>,
}

impl fmt::Debug for Template {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Template({:?})", self.source)
    }
}

fn parse_var(name: &str) -> Option<Var> {
    Some(match name {
        "server" => Var::Server,
        "instance" => Var::Instance,
        "machine" => Var::Machine,
        "user" => Var::User,
        "principal" => Var::Principal,
        "database" => Var::Database,
        "old_database" => Var::OldDatabase,
        "requested_database" => Var::RequestedDatabase,
        "language" => Var::Language,
        "app" => Var::App,
        "client_host" => Var::ClientHost,
        "client_library" => Var::ClientLibrary,
        "client_ip" => Var::ClientIp,
        "client_port" => Var::ClientPort,
        "local_ip" => Var::LocalIp,
        "local_port" => Var::LocalPort,
        "packet_size" => Var::PacketSize,
        "old_packet_size" => Var::OldPacketSize,
        "spid" => Var::Spid,
        "rows" => Var::Rows,
        "request_first_byte" => Var::RequestFirstByte,
        "requested_language" => Var::RequestedLanguage,
        "requested_packet_size" => Var::RequestedPacketSize,
        "procedure" => Var::Procedure,
        "handle" => Var::Handle,
        "trancount" => Var::Trancount,
        "request_type" => Var::RequestType,
        "param_number" => Var::ParamNumber,
        "param_name" => Var::ParamName,
        "param_type" => Var::ParamType,
        "match1" => Var::Match1,
        "match1_lower" => Var::Match1Lower,
        "signature" => Var::Signature,
        "user_lower" => Var::UserLower,
        "requested_database_lower" => Var::RequestedDatabaseLower,
        "first_word" => Var::FirstWord,
        "last_word" => Var::LastWord,
        "isolation_level" => Var::IsolationLevel,
        "option" => Var::Option,
        "isolation" => Var::Isolation,
        "savepoint" => Var::Savepoint,
        "name_length" => Var::NameLength,
        "minimum" => Var::Minimum,
        "unix_time" => Var::UnixTime,
        other => {
            let (kind, n) = other.split_once(':')?;
            let n: u8 = n.parse().ok().filter(|n| (1..=64).contains(n))?;
            match kind {
                "rand_hex" => Var::RandHex(n),
                "rand_digits" => Var::RandDigits(n),
                _ => return None,
            }
        }
    })
}

impl Template {
    /// Parses a template.
    pub fn parse(source: &str) -> Result<Self, TemplateError> {
        let err = |reason: String| TemplateError {
            source_text: source.to_owned(),
            reason,
        };
        let mut segments = Vec::new();
        let mut lit = String::new();
        let mut chars = source.chars().peekable();
        while let Some(c) = chars.next() {
            match c {
                '{' if chars.peek() == Some(&'{') => {
                    chars.next();
                    lit.push('{');
                }
                '}' if chars.peek() == Some(&'}') => {
                    chars.next();
                    lit.push('}');
                }
                '{' => {
                    let mut name = String::new();
                    loop {
                        match chars.next() {
                            Some('}') => break,
                            Some(ch) => name.push(ch),
                            None => return Err(err("unterminated placeholder".into())),
                        }
                    }
                    let var = parse_var(&name)
                        .ok_or_else(|| err(format!("unknown placeholder {{{name}}}")))?;
                    if !lit.is_empty() {
                        segments.push(Segment::Literal(std::mem::take(&mut lit)));
                    }
                    segments.push(Segment::Var(var));
                }
                '}' => return Err(err("lone `}`".into())),
                other => lit.push(other),
            }
        }
        if !lit.is_empty() {
            segments.push(Segment::Literal(lit));
        }
        Ok(Self {
            source: source.to_owned(),
            segments,
        })
    }

    /// A template without placeholders.
    pub fn literal(text: &str) -> Self {
        Self {
            source: text.replace('{', "{{").replace('}', "}}"),
            segments: vec![Segment::Literal(text.to_owned())],
        }
    }

    /// The source text.
    pub fn source(&self) -> &str {
        &self.source
    }

    /// The template has no placeholders.
    pub fn is_static(&self) -> bool {
        self.segments
            .iter()
            .all(|s| matches!(s, Segment::Literal(_)))
    }

    /// Renders with `vars`; randomness from `env`.
    pub fn render(&self, vars: &Vars, env: &dyn Env) -> String {
        let mut out = String::new();
        for s in &self.segments {
            match s {
                Segment::Literal(l) => out.push_str(l),
                Segment::Var(v) => vars.push(*v, env, &mut out),
            }
        }
        out
    }
}

impl Serialize for Template {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&self.source)
    }
}

impl<'de> Deserialize<'de> for Template {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        Template::parse(&s).map_err(serde::de::Error::custom)
    }
}

fn cap(s: &str) -> String {
    s.chars()
        .filter(|c| !c.is_control())
        .take(MAX_ECHO_CHARS)
        .collect()
}

/// Values available to templates.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Vars {
    /// `{server}`.
    pub server: String,
    /// `{instance}`.
    pub instance: String,
    /// `{machine}`.
    pub machine: String,
    /// `{user}` (attacker input).
    pub user: String,
    /// `{principal}`.
    pub principal: String,
    /// `{database}`.
    pub database: String,
    /// `{old_database}`.
    pub old_database: String,
    /// `{requested_database}` (attacker input).
    pub requested_database: String,
    /// `{language}`.
    pub language: String,
    /// `{app}` (attacker input).
    pub app: String,
    /// `{client_host}` (attacker input).
    pub client_host: String,
    /// `{client_library}` (attacker input).
    pub client_library: String,
    /// `{client_ip}`.
    pub client_ip: String,
    /// `{client_port}`.
    pub client_port: String,
    /// `{local_ip}`.
    pub local_ip: String,
    /// `{local_port}`.
    pub local_port: String,
    /// `{packet_size}`.
    pub packet_size: String,
    /// `{old_packet_size}`.
    pub old_packet_size: String,
    /// `{spid}`.
    pub spid: String,
    /// `{rows}`.
    pub rows: String,
    /// `{request_first_byte}`.
    pub request_first_byte: String,
    /// `{requested_language}` (attacker input).
    pub requested_language: String,
    /// `{requested_packet_size}` (decimal; empty before the login record).
    pub requested_packet_size: String,
    /// `{procedure}` (attacker input).
    pub procedure: String,
    /// `{handle}`.
    pub handle: String,
    /// `{trancount}`.
    pub trancount: String,
    /// `{request_type}`.
    pub request_type: String,
    /// `{param_number}`.
    pub param_number: String,
    /// `{param_name}` (attacker input).
    pub param_name: String,
    /// `{param_type}`.
    pub param_type: String,
    /// `{match1}` and `{match1_lower}` (attacker input).
    pub match1: String,
    /// `{signature}` (attacker input).
    pub signature: String,
    /// `{first_word}` (attacker input).
    pub first_word: String,
    /// `{last_word}` (attacker input).
    pub last_word: String,
    /// `{isolation_level}` (attacker input).
    pub isolation_level: String,
    /// `{option}` (attacker input).
    pub option: String,
    /// `{isolation}`.
    pub isolation: String,
    /// `{savepoint}` (attacker input).
    pub savepoint: String,
    /// `{name_length}`.
    pub name_length: String,
    /// `{minimum}`.
    pub minimum: String,
}

impl Vars {
    fn push(&self, v: Var, env: &dyn Env, out: &mut String) {
        match v {
            Var::Server => out.push_str(&self.server),
            Var::Instance => out.push_str(&self.instance),
            Var::Machine => out.push_str(&self.machine),
            Var::User => out.push_str(&cap(&self.user)),
            Var::Principal => out.push_str(&self.principal),
            Var::Database => out.push_str(&cap(&self.database)),
            Var::OldDatabase => out.push_str(&cap(&self.old_database)),
            Var::RequestedDatabase => out.push_str(&cap(&self.requested_database)),
            Var::Language => out.push_str(&cap(&self.language)),
            Var::App => out.push_str(&cap(&self.app)),
            Var::ClientHost => out.push_str(&cap(&self.client_host)),
            Var::ClientLibrary => out.push_str(&cap(&self.client_library)),
            Var::ClientIp => out.push_str(&self.client_ip),
            Var::ClientPort => out.push_str(&self.client_port),
            Var::LocalIp => out.push_str(&self.local_ip),
            Var::LocalPort => out.push_str(&self.local_port),
            Var::PacketSize => out.push_str(&self.packet_size),
            Var::OldPacketSize => out.push_str(&self.old_packet_size),
            Var::Spid => out.push_str(&self.spid),
            Var::Rows => out.push_str(&self.rows),
            Var::RequestFirstByte => out.push_str(&self.request_first_byte),
            Var::RequestedLanguage => out.push_str(&cap(&self.requested_language)),
            Var::RequestedPacketSize => out.push_str(&self.requested_packet_size),
            Var::Procedure => out.push_str(&cap(&self.procedure.to_lowercase())),
            Var::Handle => out.push_str(&self.handle),
            Var::Trancount => out.push_str(&self.trancount),
            Var::RequestType => out.push_str(&self.request_type),
            Var::ParamNumber => out.push_str(&self.param_number),
            Var::ParamName => out.push_str(&cap(&self.param_name)),
            Var::ParamType => out.push_str(&self.param_type),
            Var::Match1 => out.push_str(&cap(&self.match1)),
            Var::Match1Lower => out.push_str(&cap(&self.match1.to_lowercase())),
            Var::Signature => out.extend(
                self.signature
                    .chars()
                    .filter(|c| !c.is_control())
                    .take(crate::procedures::MAX_SIGNATURE),
            ),
            // Only ASCII letters: what the recorded server folds.
            Var::UserLower => out.push_str(&cap(&self.user).to_ascii_lowercase()),
            Var::RequestedDatabaseLower => {
                out.push_str(&cap(&self.requested_database).to_ascii_lowercase());
            }
            Var::FirstWord => out.push_str(&cap(&self.first_word)),
            Var::LastWord => out.push_str(&cap(&self.last_word)),
            Var::IsolationLevel => out.push_str(&cap(&self.isolation_level)),
            Var::Option => out.push_str(&cap(&self.option)),
            Var::Isolation => out.push_str(&self.isolation),
            Var::Savepoint => out.push_str(&cap(&self.savepoint)),
            Var::NameLength => out.push_str(&self.name_length),
            Var::Minimum => out.push_str(&self.minimum),
            Var::UnixTime => out.push_str(&rsh_base::unix_seconds(env).to_string()),
            Var::RandHex(n) => {
                let mut b = vec![0u8; usize::from(n)];
                env.fill_random(&mut b);
                for x in b {
                    out.push(char::from(b"0123456789abcdef"[usize::from(x & 15)]));
                }
            }
            Var::RandDigits(n) => {
                let mut b = vec![0u8; usize::from(n)];
                env.fill_random(&mut b);
                for x in b {
                    out.push(char::from(b'0' + x % 10));
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rsh_base::TestEnv;

    #[test]
    fn parses_and_renders() {
        let t = Template::parse("Login failed for user '{user}'. {{x}} {rand_hex:4}").expect("ok");
        let vars = Vars {
            user: "sa\r\n".into(),
            ..Vars::default()
        };
        let out = t.render(&vars, &TestEnv::default());
        assert!(out.starts_with("Login failed for user 'sa'. {x} "));
        assert_eq!(out.len(), "Login failed for user 'sa'. {x} ".len() + 4);
        assert!(Template::parse("{nope}").is_err());
        assert!(Template::parse("{user").is_err());
        assert!(Template::parse("}").is_err());
        assert!(Template::parse("{rand_hex:65}").is_err());
        assert_eq!(
            Template::literal("a{b}").render(&vars, &TestEnv::default()),
            "a{b}"
        );
        assert!(Template::literal("a{b}").is_static());
    }
}
