//! Reply text templates.
//!
//! Every text the engine sends comes from a persona template. A template is a string with
//! `{placeholders}`; `{{` and `}}` stand for literal braces. Placeholders are checked when the
//! persona is deserialised, so a typo fails at load time and never on the wire.
//!
//! | Placeholder | Value |
//! |---|---|
//! | `{hostname}` | the persona's host name |
//! | `{client_ip}`, `{client_port}` | the peer address |
//! | `{local_ip}`, `{local_port}` | the decoy address |
//! | `{helo}` | the name the client gave in HELO/EHLO (sanitised) |
//! | `{date}` | current date in the persona's date format |
//! | `{unix_time}` | seconds since the epoch |
//! | `{sender}`, `{recipient}` | envelope addresses of the current command (sanitised) |
//! | `{command}` | the verb of the current command (sanitised) |
//! | `{queue_id}` | identifier generated for an accepted message |
//! | `{max_size}` | the persona's message size limit (empty if unlimited) |
//! | `{size}` | message size so far, in bytes |
//! | `{chunk_size}` | size of the current BDAT chunk |
//! | `{mechanism}` | SASL mechanism of the current AUTH command |
//! | `{challenge}` | base64 server challenge or token in a 334 prompt |
//! | `{param}` | the MAIL/RCPT parameter or XCLIENT/XFORWARD attribute name a reply is about (sanitised) |
//! | `{value}` | the XCLIENT/XFORWARD value a reply refuses (ASCII controls removed; see `value_mask`) |
//! | `{address}` | the address looked up by VRFY/EXPN, without brackets (sanitised) |
//! | `{domain}` | the ETRN domain, without its option character (sanitised) |
//! | `{ret}`, `{envid}` | DSN `RET` and `ENVID` of the transaction (sanitised) |
//! | `{notify}`, `{orcpt}` | DSN `NOTIFY` and `ORCPT` of the current RCPT (sanitised) |
//! | `{rand_hex:N}`, `{rand_HEX:N}` | N random hexadecimal digits, lower or upper case |
//! | `{rand_HEX_nz:N}` | N random upper-case hexadecimal digits, the first not `0` |
//! | `{rand_alnum:N}`, `{rand_digits:N}` | N random alphanumeric characters or digits |
//! | `{usec_HEX:N}` | microseconds of the current second in upper-case hex, at least N digits (the start of a Postfix short queue id) |
//! | `{uuid}`, `{UUID}` | a random version-4 UUID, lower or upper case |
//!
//! `N` is between 1 and 64. Randomness comes from [`rsh_base::Env`].

use std::fmt;
use std::time::UNIX_EPOCH;

use rsh_base::{ConnInfo, Env};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::persona::DateFormat;

/// Default longest value substituted for a placeholder fed by attacker input.
pub(crate) const MAX_ECHO_CHARS: usize = 256;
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
    Helo,
    Date,
    UnixTime,
    Sender,
    Recipient,
    Command,
    QueueId,
    MaxSize,
    Size,
    ChunkSize,
    Mechanism,
    Challenge,
    Param,
    Value,
    Address,
    Domain,
    Ret,
    Envid,
    Notify,
    Orcpt,
    RandHex(u8),
    RandHexUpper(u8),
    RandHexUpperNonZero(u8),
    RandAlnum(u8),
    RandDigits(u8),
    UsecHexUpper(u8),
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

    /// Renders the template.
    pub(crate) fn render(&self, ctx: &RenderContext<'_>, out: &mut String) {
        for seg in &self.segments {
            match seg {
                Segment::Literal(s) => out.push_str(s),
                Segment::Var(v) => ctx.push_var(*v, out),
            }
        }
    }

    /// Renders the template to a new string.
    pub(crate) fn render_string(&self, ctx: &RenderContext<'_>) -> String {
        let mut s = String::new();
        self.render(ctx, &mut s);
        s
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
        "helo" => no_arg(Var::Helo),
        "date" => no_arg(Var::Date),
        "unix_time" => no_arg(Var::UnixTime),
        "sender" => no_arg(Var::Sender),
        "recipient" => no_arg(Var::Recipient),
        "command" => no_arg(Var::Command),
        "queue_id" => no_arg(Var::QueueId),
        "max_size" => no_arg(Var::MaxSize),
        "size" => no_arg(Var::Size),
        "chunk_size" => no_arg(Var::ChunkSize),
        "mechanism" => no_arg(Var::Mechanism),
        "challenge" => no_arg(Var::Challenge),
        "param" => no_arg(Var::Param),
        "value" => no_arg(Var::Value),
        "address" => no_arg(Var::Address),
        "domain" => no_arg(Var::Domain),
        "ret" => no_arg(Var::Ret),
        "envid" => no_arg(Var::Envid),
        "notify" => no_arg(Var::Notify),
        "orcpt" => no_arg(Var::Orcpt),
        "uuid" => no_arg(Var::Uuid),
        "UUID" => no_arg(Var::UuidUpper),
        "rand_hex" => Ok(Var::RandHex(len(arg)?)),
        "rand_HEX" => Ok(Var::RandHexUpper(len(arg)?)),
        "rand_HEX_nz" => Ok(Var::RandHexUpperNonZero(len(arg)?)),
        "rand_alnum" => Ok(Var::RandAlnum(len(arg)?)),
        "rand_digits" => Ok(Var::RandDigits(len(arg)?)),
        "usec_HEX" => Ok(Var::UsecHexUpper(len(arg)?)),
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

/// Values available to a template at render time.
pub(crate) struct RenderContext<'a> {
    pub env: &'a dyn Env,
    pub conn: &'a ConnInfo,
    pub hostname: &'a str,
    pub date_format: Option<&'a DateFormat>,
    pub max_size: Option<u64>,
    pub helo: Option<&'a str>,
    pub sender: Option<&'a str>,
    pub recipient: Option<&'a str>,
    pub command: Option<&'a str>,
    pub queue_id: Option<&'a str>,
    pub size: Option<u64>,
    pub chunk_size: Option<u64>,
    pub mechanism: Option<&'a str>,
    pub challenge: Option<&'a str>,
    pub param: Option<&'a str>,
    pub value: Option<&'a str>,
    pub address: Option<&'a str>,
    pub domain: Option<&'a str>,
    pub ret: Option<&'a str>,
    pub envid: Option<&'a str>,
    pub notify: Option<&'a str>,
    pub orcpt: Option<&'a str>,
    /// Longest echoed value, in characters.
    pub echo_max: usize,
    /// `{param}` keeps control characters (all but CR, LF and NUL).
    pub keep_controls: bool,
}

impl<'a> RenderContext<'a> {
    /// A context with only the connection-level values.
    pub fn new(
        env: &'a dyn Env,
        conn: &'a ConnInfo,
        hostname: &'a str,
        date_format: Option<&'a DateFormat>,
    ) -> Self {
        Self {
            env,
            conn,
            hostname,
            date_format,
            max_size: None,
            helo: None,
            sender: None,
            recipient: None,
            command: None,
            queue_id: None,
            size: None,
            chunk_size: None,
            mechanism: None,
            challenge: None,
            param: None,
            value: None,
            address: None,
            domain: None,
            ret: None,
            envid: None,
            notify: None,
            orcpt: None,
            echo_max: MAX_ECHO_CHARS,
            keep_controls: false,
        }
    }

    fn push_var(&self, v: Var, out: &mut String) {
        use std::fmt::Write as _;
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
            Var::Helo => push_sanitised(self.helo, self.echo_max, out),
            Var::Sender => push_sanitised(self.sender, self.echo_max, out),
            Var::Recipient => push_sanitised(self.recipient, self.echo_max, out),
            Var::Command => push_sanitised(self.command, self.echo_max, out),
            Var::QueueId => out.push_str(self.queue_id.unwrap_or("")),
            Var::Mechanism => push_sanitised(self.mechanism, self.echo_max, out),
            Var::Param if self.keep_controls => {
                if let Some(v) = self.param {
                    out.extend(
                        v.chars()
                            .filter(|c| !matches!(c, '\r' | '\n' | '\0'))
                            .take(self.echo_max),
                    );
                }
            }
            Var::Param => push_sanitised(self.param, self.echo_max, out),
            // ASCII controls only: a refused XCLIENT value keeps other characters as the
            // reference prints them.
            Var::Value => {
                if let Some(v) = self.value {
                    out.extend(
                        v.chars()
                            .filter(|c| !c.is_ascii_control())
                            .take(self.echo_max),
                    );
                }
            }
            Var::Address => push_sanitised(self.address, self.echo_max, out),
            Var::Domain => push_sanitised(self.domain, self.echo_max, out),
            Var::Ret => push_sanitised(self.ret, self.echo_max, out),
            Var::Envid => push_sanitised(self.envid, self.echo_max, out),
            Var::Notify => push_sanitised(self.notify, self.echo_max, out),
            Var::Orcpt => push_sanitised(self.orcpt, self.echo_max, out),
            Var::Challenge => out.push_str(self.challenge.unwrap_or("")),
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
            Var::MaxSize => {
                if let Some(m) = self.max_size {
                    let _ = write!(out, "{m}");
                }
            }
            Var::Size => {
                let _ = write!(out, "{}", self.size.unwrap_or(0));
            }
            Var::ChunkSize => {
                let _ = write!(out, "{}", self.chunk_size.unwrap_or(0));
            }
            Var::UsecHexUpper(n) => {
                let micros = self
                    .env
                    .now()
                    .duration_since(UNIX_EPOCH)
                    .map(|d| d.subsec_micros())
                    .unwrap_or(0);
                let _ = write!(out, "{micros:0width$X}", width = usize::from(n));
            }
            Var::RandHex(n) => push_random(self.env, n, b"0123456789abcdef", out),
            Var::RandHexUpper(n) => push_random(self.env, n, b"0123456789ABCDEF", out),
            Var::RandHexUpperNonZero(n) => {
                push_random(self.env, 1, b"123456789ABCDEF", out);
                push_random(self.env, n.saturating_sub(1), b"0123456789ABCDEF", out);
            }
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

/// Appends a value that may come from the network: control characters are dropped (so a
/// reply can never be split) and the length is capped at `max` characters.
fn push_sanitised(v: Option<&str>, max: usize, out: &mut String) {
    if let Some(v) = v {
        out.extend(v.chars().filter(|c| !c.is_control()).take(max));
    }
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

    #[test]
    fn parses_and_renders() {
        let env = TestEnv::default();
        let conn = ConnInfo::for_test();
        let t = Template::parse("{hostname} Hello [{client_ip}] {{x}}").unwrap();
        let ctx = RenderContext::new(&env, &conn, "mx.example.test", None);
        assert_eq!(
            t.render_string(&ctx),
            "mx.example.test Hello [203.0.113.57] {x}"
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
        let t = Template::parse("<{sender}>").unwrap();
        let mut ctx = RenderContext::new(&env, &conn, "h", None);
        ctx.sender = Some("a\r\n250 injected\0@b");
        assert_eq!(t.render_string(&ctx), "<a250 injected@b>");
    }

    #[test]
    fn non_zero_hex_never_starts_with_zero() {
        let env = rsh_base::TestEnv::default();
        let conn = ConnInfo::for_test();
        let ctx = RenderContext::new(&env, &conn, "h", None);
        let t = Template::parse("{rand_HEX_nz:5}").unwrap();
        for _ in 0..200 {
            let v = t.render_string(&ctx);
            assert_eq!(v.len(), 5);
            assert!(!v.starts_with('0'), "{v}");
            assert!(v.chars().all(|c| matches!(c, '0'..='9' | 'A'..='F')));
        }
        assert!(Template::parse("{rand_HEX_nz:0}").is_err());
    }

    #[test]
    fn microseconds_are_five_hex_digits() {
        let env = rsh_base::TestEnv::default();
        let conn = ConnInfo::for_test();
        let ctx = RenderContext::new(&env, &conn, "h", None);
        let t = Template::parse("{usec_HEX:5}").unwrap();
        for step in [0, 1, 41, 999_000] {
            env.advance(std::time::Duration::from_micros(step));
            let micros = env
                .now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.subsec_micros())
                .unwrap();
            assert_eq!(t.render_string(&ctx), format!("{micros:05X}"));
        }
    }

    #[test]
    fn random_placeholders_have_requested_shape() {
        let env = TestEnv::default();
        let conn = ConnInfo::for_test();
        let ctx = RenderContext::new(&env, &conn, "h", None);
        let s = Template::parse("{rand_HEX:10}")
            .unwrap()
            .render_string(&ctx);
        assert_eq!(s.len(), 10);
        assert!(
            s.chars()
                .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_lowercase())
        );
        let u = Template::parse("{uuid}").unwrap().render_string(&ctx);
        assert_eq!(u.len(), 36);
        assert_eq!(u.as_bytes()[14], b'4');
    }
}
