//! Response text templates.
//!
//! Every text the engines send comes from a persona template: a string with `{placeholders}`;
//! `{{` and `}}` stand for literal braces. Placeholders are checked when the persona is
//! deserialised, so a typo fails at load time and never on the wire. A placeholder whose value
//! is not available where the template is used renders empty.
//!
//! | Placeholder | Value |
//! |---|---|
//! | `{hostname}` | the persona's host name |
//! | `{client_ip}`, `{client_port}`, `{local_ip}`, `{local_port}` | connection addresses |
//! | `{date}` | current date in the persona's date format |
//! | `{unix_time}` | seconds since the epoch |
//! | `{tag}` | IMAP tag of the current command (sanitised) |
//! | `{command}` | verb of the current command (sanitised) |
//! | `{user}` | user name of the current login attempt (sanitised) |
//! | `{mechanism}` | SASL mechanism of the current authentication (sanitised) |
//! | `{capabilities}` | the capability list of the current state, space separated |
//! | `{mailbox}` | mailbox named by the current command (sanitised) |
//! | `{exists}`, `{recent}`, `{first_unseen}` | counts of the selected mailbox |
//! | `{uid_validity}`, `{uid_next}` | UID values of the mailbox concerned |
//! | `{flags}`, `{permanent_flags}` | flag lists of the selected mailbox, space separated |
//! | `{source_uids}`, `{dest_uids}`, `{uid}` | UID values of COPY, MOVE and APPEND results |
//! | `{limit}` | the limit that was exceeded |
//! | `{count}`, `{size}` | POP3 maildrop message count and octets |
//! | `{msg}` | POP3 message number of the current command |
//! | `{octets}` | size of the POP3 message concerned |
//! | `{uidl}` | unique-id of the POP3 message concerned |
//! | `{uid_hex8}`, `{uid_HEX8}`, `{uid_validity_hex8}`, `{uid_validity_HEX8}` | the same values as 8 hexadecimal digits |
//! | `{guid}` | the store's GUID of the message concerned |
//! | `{arg}` | the argument of the current command (sanitised) |
//! | `{apop_timestamp}` | the POP3 greeting timestamp |
//! | `{timing}` | IMAP: seconds spent on the command and waiting for the client during it, as `0.001 + 0.000`, or `0.403 + 0.402 + 0.402` when it waited |
//! | `{modseq}` | a modification sequence (HIGHESTMODSEQ of the mailbox concerned) |
//! | `{set}` | a UID or message set computed by the engine (MODIFIED, VANISHED) |
//! | `{used}`, `{quota}` | storage used and allowed, in the unit of the QUOTA reply |
//! | `{rand_hex:N}`, `{rand_HEX:N}` | N random hexadecimal digits, lower or upper case |
//! | `{rand_alnum:N}`, `{rand_digits:N}` | N random alphanumeric characters or digits |
//! | `{uuid}`, `{UUID}` | a random version-4 UUID, lower or upper case |
//!
//! `N` is between 1 and 64. Randomness comes from [`rsh_base::Env`].

use std::fmt;
use std::time::UNIX_EPOCH;

use rsh_base::{ConnInfo, Env};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::persona::DateFormat;

/// Longest value substituted for a placeholder fed by attacker input, where the persona
/// sets no other.
pub(crate) const ECHO_CHARS: usize = 256;
/// Longest random run a placeholder may ask for.
const MAX_RANDOM_LEN: u8 = 64;

/// A parsed text template. Deserialises from, and serialises to, its source string.
#[derive(Clone, PartialEq, Eq)]
pub struct Template {
    source: String,
    segments: Vec<Segment>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Segment {
    Literal(String),
    Var(Var),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Var {
    Hostname,
    ClientIp,
    ClientPort,
    LocalIp,
    LocalPort,
    Date,
    UnixTime,
    Tag,
    Command,
    User,
    Mechanism,
    Capabilities,
    Mailbox,
    Exists,
    Recent,
    FirstUnseen,
    UidValidity,
    UidNext,
    Flags,
    PermanentFlags,
    SourceUids,
    DestUids,
    Uid,
    Limit,
    Count,
    Size,
    Msg,
    Octets,
    Uidl,
    Modseq,
    Set,
    Used,
    Quota,
    UidHex8(bool),
    UidValidityHex8(bool),
    Guid,
    Arg,
    ApopTimestamp,
    Timing,
    RandHex(u8),
    RandHexUpper(u8),
    RandAlnum(u8),
    RandDigits(u8),
    Uuid,
    UuidUpper,
}

/// Error raised by an invalid template.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("invalid template {text:?}: {reason}")]
pub struct TemplateError {
    /// The template text.
    pub text: String,
    /// What is wrong with it.
    pub reason: String,
}

impl Template {
    /// Parses a template.
    pub fn parse(source: &str) -> Result<Self, TemplateError> {
        let err = |reason: String| TemplateError {
            text: source.to_owned(),
            reason,
        };
        let mut segments = Vec::new();
        let mut literal = String::new();
        let mut chars = source.chars().peekable();
        while let Some(c) = chars.next() {
            match c {
                '{' if chars.peek() == Some(&'{') => {
                    chars.next();
                    literal.push('{');
                }
                '}' if chars.peek() == Some(&'}') => {
                    chars.next();
                    literal.push('}');
                }
                '}' => return Err(err("unmatched '}'".into())),
                '{' => {
                    let mut name = String::new();
                    let mut closed = false;
                    for n in chars.by_ref() {
                        if n == '}' {
                            closed = true;
                            break;
                        }
                        name.push(n);
                    }
                    if !closed {
                        return Err(err("unterminated placeholder".into()));
                    }
                    let var = parse_var(&name).map_err(err)?;
                    if !literal.is_empty() {
                        segments.push(Segment::Literal(std::mem::take(&mut literal)));
                    }
                    segments.push(Segment::Var(var));
                }
                other => literal.push(other),
            }
        }
        if !literal.is_empty() {
            segments.push(Segment::Literal(literal));
        }
        Ok(Self {
            source: source.to_owned(),
            segments,
        })
    }

    /// The template's source text.
    pub fn source(&self) -> &str {
        &self.source
    }

    /// Renders the template to a new string.
    pub(crate) fn render(&self, ctx: &RenderContext<'_>) -> String {
        let mut out = String::new();
        for seg in &self.segments {
            match seg {
                Segment::Literal(s) => out.push_str(s),
                Segment::Var(v) => ctx.push_var(*v, &mut out),
            }
        }
        out
    }
}

fn parse_var(name: &str) -> Result<Var, String> {
    let (base, arg) = match name.split_once(':') {
        Some((b, a)) => (b, Some(a)),
        None => (name, None),
    };
    let len = |arg: Option<&str>| -> Result<u8, String> {
        let a =
            arg.ok_or_else(|| format!("placeholder {{{base}}} needs a length, e.g. {{{base}:8}}"))?;
        let n: u8 = a
            .parse()
            .map_err(|_| format!("bad length {a:?} in {{{name}}}"))?;
        if n == 0 || n > MAX_RANDOM_LEN {
            return Err(format!("length in {{{name}}} must be 1..={MAX_RANDOM_LEN}"));
        }
        Ok(n)
    };
    let no_arg = |v: Var| -> Result<Var, String> {
        if arg.is_some() {
            Err(format!("placeholder {{{base}}} takes no argument"))
        } else {
            Ok(v)
        }
    };
    match base {
        "hostname" => no_arg(Var::Hostname),
        "client_ip" => no_arg(Var::ClientIp),
        "client_port" => no_arg(Var::ClientPort),
        "local_ip" => no_arg(Var::LocalIp),
        "local_port" => no_arg(Var::LocalPort),
        "date" => no_arg(Var::Date),
        "unix_time" => no_arg(Var::UnixTime),
        "tag" => no_arg(Var::Tag),
        "command" => no_arg(Var::Command),
        "user" => no_arg(Var::User),
        "mechanism" => no_arg(Var::Mechanism),
        "capabilities" => no_arg(Var::Capabilities),
        "mailbox" => no_arg(Var::Mailbox),
        "exists" => no_arg(Var::Exists),
        "recent" => no_arg(Var::Recent),
        "first_unseen" => no_arg(Var::FirstUnseen),
        "uid_validity" => no_arg(Var::UidValidity),
        "uid_next" => no_arg(Var::UidNext),
        "flags" => no_arg(Var::Flags),
        "permanent_flags" => no_arg(Var::PermanentFlags),
        "source_uids" => no_arg(Var::SourceUids),
        "dest_uids" => no_arg(Var::DestUids),
        "uid" => no_arg(Var::Uid),
        "limit" => no_arg(Var::Limit),
        "count" => no_arg(Var::Count),
        "size" => no_arg(Var::Size),
        "msg" => no_arg(Var::Msg),
        "octets" => no_arg(Var::Octets),
        "uidl" => no_arg(Var::Uidl),
        "modseq" => no_arg(Var::Modseq),
        "set" => no_arg(Var::Set),
        "used" => no_arg(Var::Used),
        "quota" => no_arg(Var::Quota),
        "uid_hex8" => no_arg(Var::UidHex8(false)),
        "uid_HEX8" => no_arg(Var::UidHex8(true)),
        "uid_validity_hex8" => no_arg(Var::UidValidityHex8(false)),
        "uid_validity_HEX8" => no_arg(Var::UidValidityHex8(true)),
        "guid" => no_arg(Var::Guid),
        "arg" => no_arg(Var::Arg),
        "apop_timestamp" => no_arg(Var::ApopTimestamp),
        "timing" => no_arg(Var::Timing),
        "uuid" => no_arg(Var::Uuid),
        "UUID" => no_arg(Var::UuidUpper),
        "rand_hex" => Ok(Var::RandHex(len(arg)?)),
        "rand_HEX" => Ok(Var::RandHexUpper(len(arg)?)),
        "rand_alnum" => Ok(Var::RandAlnum(len(arg)?)),
        "rand_digits" => Ok(Var::RandDigits(len(arg)?)),
        other => Err(format!("unknown placeholder {{{other}}}")),
    }
}

impl fmt::Debug for Template {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Template({:?})", self.source)
    }
}

impl fmt::Display for Template {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.source)
    }
}

impl TryFrom<&str> for Template {
    type Error = TemplateError;
    fn try_from(s: &str) -> Result<Self, Self::Error> {
        Self::parse(s)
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

/// Values available to a template at render time. Every field but the connection-level ones
/// is optional; a missing value renders empty.
#[derive(Clone, Default)]
pub(crate) struct Values<'a> {
    pub tag: Option<&'a str>,
    pub command: Option<&'a str>,
    pub user: Option<&'a str>,
    pub mechanism: Option<&'a str>,
    pub capabilities: Option<&'a str>,
    pub mailbox: Option<&'a str>,
    pub exists: Option<u64>,
    pub recent: Option<u64>,
    pub first_unseen: Option<u64>,
    pub uid_validity: Option<u32>,
    pub uid_next: Option<u32>,
    pub flags: Option<&'a str>,
    pub permanent_flags: Option<&'a str>,
    pub source_uids: Option<&'a str>,
    pub dest_uids: Option<&'a str>,
    pub uid: Option<u32>,
    pub limit: Option<u64>,
    pub count: Option<u64>,
    pub size: Option<u64>,
    pub msg: Option<u64>,
    pub octets: Option<u64>,
    pub uidl: Option<&'a str>,
    pub guid: Option<&'a str>,
    pub arg: Option<&'a str>,
    /// A bare CR in `arg` is echoed (it cannot end a line by itself).
    pub arg_keeps_cr: bool,
    pub apop_timestamp: Option<&'a str>,
    pub timing: Option<&'a str>,
    pub modseq: Option<u64>,
    pub set: Option<&'a str>,
    pub used: Option<u64>,
    pub quota: Option<u64>,
}

/// Connection-level values plus per-response [`Values`].
pub(crate) struct RenderContext<'a> {
    pub env: &'a dyn Env,
    pub conn: &'a ConnInfo,
    pub hostname: &'a str,
    pub date_format: Option<&'a DateFormat>,
    /// Characters of a value from the network a placeholder repeats.
    pub echo_max: usize,
    pub values: Values<'a>,
}

impl RenderContext<'_> {
    fn push_var(&self, v: Var, out: &mut String) {
        use std::fmt::Write as _;
        let x = &self.values;
        let num = |out: &mut String, n: Option<u64>| {
            if let Some(n) = n {
                let _ = write!(out, "{n}");
            }
        };
        match v {
            Var::Hostname => out.push_str(self.hostname),
            Var::ClientIp => {
                let _ = write!(out, "{}", self.conn.peer.ip());
            }
            Var::ClientPort => {
                let _ = write!(out, "{}", self.conn.peer.port());
            }
            Var::LocalIp => {
                let _ = write!(out, "{}", self.conn.local.ip());
            }
            Var::LocalPort => {
                let _ = write!(out, "{}", self.conn.local.port());
            }
            Var::Date => {
                if let Some(df) = self.date_format {
                    out.push_str(&df.render(self.env.now()));
                }
            }
            Var::UnixTime => {
                let secs = self
                    .env
                    .now()
                    .duration_since(UNIX_EPOCH)
                    .map(|d| d.as_secs())
                    .unwrap_or(0);
                let _ = write!(out, "{secs}");
            }
            Var::Tag => push_sanitised(x.tag, self.echo_max, out),
            Var::Command => push_sanitised(x.command, self.echo_max, out),
            Var::User => push_sanitised(x.user, self.echo_max, out),
            Var::Mechanism => push_sanitised(x.mechanism, self.echo_max, out),
            Var::Mailbox => push_sanitised(x.mailbox, self.echo_max, out),
            Var::Arg if x.arg_keeps_cr => {
                if let Some(v) = x.arg {
                    out.extend(
                        v.chars()
                            .filter(|&c| c == '\r' || !c.is_control())
                            .take(self.echo_max),
                    );
                }
            }
            Var::Arg => push_sanitised(x.arg, self.echo_max, out),
            Var::Capabilities => out.push_str(x.capabilities.unwrap_or("")),
            Var::Exists => num(out, x.exists),
            Var::Recent => num(out, x.recent),
            Var::FirstUnseen => num(out, x.first_unseen),
            Var::UidValidity => num(out, x.uid_validity.map(u64::from)),
            Var::UidNext => num(out, x.uid_next.map(u64::from)),
            Var::Flags => out.push_str(x.flags.unwrap_or("")),
            Var::PermanentFlags => out.push_str(x.permanent_flags.unwrap_or("")),
            Var::SourceUids => out.push_str(x.source_uids.unwrap_or("")),
            Var::DestUids => out.push_str(x.dest_uids.unwrap_or("")),
            Var::Uid => num(out, x.uid.map(u64::from)),
            Var::Limit => num(out, x.limit),
            Var::Count => num(out, x.count),
            Var::Size => num(out, x.size),
            Var::Msg => num(out, x.msg),
            Var::Octets => num(out, x.octets),
            Var::Uidl => out.push_str(x.uidl.unwrap_or("")),
            Var::Modseq => num(out, x.modseq),
            Var::Set => out.push_str(x.set.unwrap_or("")),
            Var::Used => num(out, x.used),
            Var::Quota => num(out, x.quota),
            Var::Guid => out.push_str(x.guid.unwrap_or("")),
            Var::ApopTimestamp => out.push_str(x.apop_timestamp.unwrap_or("")),
            Var::Timing => out.push_str(x.timing.unwrap_or("")),
            Var::UidHex8(upper) => push_hex8(x.uid, upper, out),
            Var::UidValidityHex8(upper) => push_hex8(x.uid_validity, upper, out),
            Var::RandHex(n) => push_random(self.env, n, b"0123456789abcdef", out),
            Var::RandHexUpper(n) => push_random(self.env, n, b"0123456789ABCDEF", out),
            Var::RandAlnum(n) => push_random(
                self.env,
                n,
                b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz",
                out,
            ),
            Var::RandDigits(n) => push_random(self.env, n, b"0123456789", out),
            Var::Uuid => push_uuid(self.env, false, out),
            Var::UuidUpper => push_uuid(self.env, true, out),
        }
    }
}

fn push_hex8(v: Option<u32>, upper: bool, out: &mut String) {
    use std::fmt::Write as _;
    if let Some(v) = v {
        let _ = if upper {
            write!(out, "{v:08X}")
        } else {
            write!(out, "{v:08x}")
        };
    }
}

/// Appends a value that may come from the network: control characters are dropped (so a
/// response line can never be split) and the length is capped.
pub(crate) fn push_sanitised(v: Option<&str>, max: usize, out: &mut String) {
    if let Some(v) = v {
        out.extend(v.chars().filter(|c| !c.is_control()).take(max));
    }
}

/// A sanitised copy of a value that may come from the network.
pub(crate) fn sanitised(v: &str) -> String {
    let mut s = String::new();
    push_sanitised(Some(v), ECHO_CHARS, &mut s);
    s
}

fn push_random(env: &dyn Env, n: u8, alphabet: &[u8], out: &mut String) {
    let mut bytes = [0u8; MAX_RANDOM_LEN as usize];
    let n = usize::from(n.min(MAX_RANDOM_LEN));
    let slot = bytes.get_mut(..n).unwrap_or(&mut []);
    env.fill_random(slot);
    let len = alphabet.len().max(1);
    for b in slot.iter() {
        let idx = usize::from(*b) % len;
        if let Some(c) = alphabet.get(idx) {
            out.push(char::from(*c));
        }
    }
}

fn push_uuid(env: &dyn Env, upper: bool, out: &mut String) {
    let mut b = [0u8; 16];
    env.fill_random(&mut b);
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    let h = if upper {
        hex::encode_upper(b)
    } else {
        hex::encode(b)
    };
    for (i, c) in h.chars().enumerate() {
        if matches!(i, 8 | 12 | 16 | 20) {
            out.push('-');
        }
        out.push(c);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rsh_base::TestEnv;

    fn ctx<'a>(env: &'a TestEnv, conn: &'a ConnInfo, values: Values<'a>) -> RenderContext<'a> {
        RenderContext {
            env,
            conn,
            hostname: "imap.example.test",
            date_format: None,
            echo_max: ECHO_CHARS,
            values,
        }
    }

    #[test]
    fn parses_and_renders() {
        let env = TestEnv::default();
        let conn = ConnInfo::for_test();
        let t = Template::parse("{hostname} [{client_ip}] {{x}} {exists}").unwrap();
        let v = Values {
            exists: Some(3),
            ..Values::default()
        };
        assert_eq!(
            t.render(&ctx(&env, &conn, v)),
            "imap.example.test [203.0.113.57] {x} 3"
        );
    }

    #[test]
    fn rejects_bad_placeholders() {
        assert!(Template::parse("{nope}").is_err());
        assert!(Template::parse("{rand_hex}").is_err());
        assert!(Template::parse("{rand_hex:0}").is_err());
        assert!(Template::parse("{rand_hex:65}").is_err());
        assert!(Template::parse("{hostname").is_err());
        assert!(Template::parse("a } b").is_err());
        assert!(Template::parse("{hostname:3}").is_err());
    }

    #[test]
    fn sanitises_echoed_values() {
        let env = TestEnv::default();
        let conn = ConnInfo::for_test();
        let t = Template::parse("<{mailbox}>").unwrap();
        let v = Values {
            mailbox: Some("a\r\n* OK injected\0b"),
            ..Values::default()
        };
        assert_eq!(t.render(&ctx(&env, &conn, v)), "<a* OK injectedb>");
    }

    #[test]
    fn hex_and_random_shapes() {
        let env = TestEnv::default();
        let conn = ConnInfo::for_test();
        let v = Values {
            uid: Some(26),
            uid_validity: Some(0x5f1a_2b3c),
            ..Values::default()
        };
        let t = Template::parse("{uid_HEX8}{uid_validity_hex8}").unwrap();
        assert_eq!(t.render(&ctx(&env, &conn, v)), "0000001A5f1a2b3c");
        let s = Template::parse("{rand_digits:5}").unwrap().render(&ctx(
            &env,
            &conn,
            Values::default(),
        ));
        assert_eq!(s.len(), 5);
        assert!(s.bytes().all(|b| b.is_ascii_digit()));
    }
}
