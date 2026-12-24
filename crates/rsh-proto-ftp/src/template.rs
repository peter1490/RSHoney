//! Reply text templates.
//!
//! Every text the engine sends comes from a persona template: a string with `{placeholders}`,
//! where `{{` and `}}` stand for literal braces. Placeholders are checked when the persona is
//! deserialised, so a typo fails at load time and never on the wire. Templates render to
//! bytes, because FTP paths are bytes and real servers echo them unchanged.
//!
//! | Placeholder | Value |
//! |---|---|
//! | `{hostname}` | the persona's host name |
//! | `{client_ip}`, `{client_port}` | the control connection's peer |
//! | `{local_ip}`, `{local_port}` | the decoy address of the control connection |
//! | `{date}` | current date in the persona's date format |
//! | `{unix_time}` | seconds since the epoch |
//! | `{user}` | the name given in USER (echoed) |
//! | `{principal}` | the logged-in principal |
//! | `{cwd}`, `{cwd_quoted}` | current directory as displayed; `_quoted` doubles `"` (RFC 959 §7) |
//! | `{path}`, `{path_quoted}` | the resolved path of the current command, as displayed |
//! | `{arg}` | the argument of the current command, as given (echoed) |
//! | `{name}` | last component of `{path}` |
//! | `{size}` | file size in bytes |
//! | `{offset}` | restart offset |
//! | `{mtime}` | modification time in the MDTM format |
//! | `{command}` | the verb of the current command (echoed) |
//! | `{word}` | the first word of `{arg}` |
//! | `{operand}` | the path operand of the current command, as given (echoed) |
//! | `{site_arg}` | everything after `SITE` (echoed) |
//! | `{remaining}` | `{size}` less `{offset}` |
//! | `{reason}` | why a filesystem operation failed (`error_texts`) |
//! | `{pasv}` | `h1,h2,h3,h4,p1,p2` of a passive listener |
//! | `{port}`, `{address}` | announced passive port and address |
//! | `{bytes}` | bytes moved by the last transfer |
//! | `{session_bytes}` | bytes moved on data connections in this session |
//! | `{transfer_command}` | during a transfer, its verb |
//! | `{transfer_word}` | during a transfer, `commands.stat.words` for a passive or active one |
//! | `{data_ip}`, `{data_port}` | during a transfer, the peer of the data connection |
//! | `{facts}` | enabled MLST facts, `type;size;` style |
//! | `{target}` | the active-mode target `ip:port` |
//! | `{type_word}`, `{control_word}`, `{data_word}` | session-state words of `STAT` (`commands.stat.words`) |
//! | `{client_count}` | concurrent clients, from [`crate::FtpHandler::client_count`] |
//! | `{umask}` | the session's `SITE UMASK` value, C `%#o` style (`0`, `022`, `0777`) |
//! | `{rand_hex:N}`, `{rand_HEX:N}` | N random hexadecimal digits, lower or upper case |
//! | `{rand_alnum:N}`, `{rand_digits:N}` | N random alphanumeric characters or digits |
//! | `{uuid}`, `{UUID}` | a random version-4 UUID, lower or upper case |
//!
//! `N` is between 1 and 64. Echoed values never contain CR, LF or NUL (so a reply can never be
//! split) and are capped at [`MAX_ECHO_BYTES`]. Randomness comes from [`rsh_base::Env`].

use std::fmt;
use std::time::UNIX_EPOCH;

use rsh_base::{ConnInfo, Env};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::persona::DateFormat;

/// Longest value substituted for a placeholder fed by attacker input, unless the persona says
/// otherwise (`wire.echo_max_bytes`).
pub const MAX_ECHO_BYTES: usize = 1024;
/// The most a persona may set `wire.echo_max_bytes` to.
pub const MAX_ECHO_LIMIT: usize = 16_384;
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
    User,
    Principal,
    Cwd,
    CwdQuoted,
    Path,
    PathQuoted,
    Arg,
    Name,
    Size,
    Offset,
    Mtime,
    Command,
    Word,
    Operand,
    SiteArg,
    Reason,
    Remaining,
    Pasv,
    Port,
    Address,
    Bytes,
    SessionBytes,
    TransferCommand,
    TransferWord,
    DataIp,
    DataPort,
    Facts,
    Target,
    TypeWord,
    ControlWord,
    DataWord,
    ClientCount,
    Umask,
    RandHex(u8),
    RandHexUpper(u8),
    RandAlnum(u8),
    RandDigits(u8),
    Uuid,
    UuidUpper,
}

/// A running transfer, for `STAT` sent during it.
#[derive(Clone, Copy, Debug)]
pub struct TransferView<'a> {
    /// Its verb.
    pub command: &'a str,
    /// The persona's words for a passive or active data connection.
    pub word: &'a str,
    /// The peer of the data connection.
    pub peer: Option<std::net::SocketAddr>,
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

    /// Renders the template, appending to `out`.
    pub(crate) fn render_into(&self, ctx: &RenderContext<'_>, out: &mut Vec<u8>) {
        for seg in &self.segments {
            match seg {
                Segment::Literal(s) => out.extend_from_slice(s.as_bytes()),
                Segment::Var(v) => ctx.push_var(*v, out),
            }
        }
    }

    /// Renders the template to new bytes.
    pub(crate) fn render(&self, ctx: &RenderContext<'_>) -> Vec<u8> {
        let mut out = Vec::new();
        self.render_into(ctx, &mut out);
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
        "user" => no_arg(Var::User),
        "principal" => no_arg(Var::Principal),
        "cwd" => no_arg(Var::Cwd),
        "cwd_quoted" => no_arg(Var::CwdQuoted),
        "path" => no_arg(Var::Path),
        "path_quoted" => no_arg(Var::PathQuoted),
        "arg" => no_arg(Var::Arg),
        "name" => no_arg(Var::Name),
        "size" => no_arg(Var::Size),
        "offset" => no_arg(Var::Offset),
        "mtime" => no_arg(Var::Mtime),
        "command" => no_arg(Var::Command),
        "word" => no_arg(Var::Word),
        "operand" => no_arg(Var::Operand),
        "site_arg" => no_arg(Var::SiteArg),
        "reason" => no_arg(Var::Reason),
        "remaining" => no_arg(Var::Remaining),
        "pasv" => no_arg(Var::Pasv),
        "port" => no_arg(Var::Port),
        "address" => no_arg(Var::Address),
        "bytes" => no_arg(Var::Bytes),
        "session_bytes" => no_arg(Var::SessionBytes),
        "transfer_command" => no_arg(Var::TransferCommand),
        "transfer_word" => no_arg(Var::TransferWord),
        "data_ip" => no_arg(Var::DataIp),
        "data_port" => no_arg(Var::DataPort),
        "facts" => no_arg(Var::Facts),
        "target" => no_arg(Var::Target),
        "type_word" => no_arg(Var::TypeWord),
        "control_word" => no_arg(Var::ControlWord),
        "data_word" => no_arg(Var::DataWord),
        "client_count" => no_arg(Var::ClientCount),
        "umask" => no_arg(Var::Umask),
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

/// Values available to a template at render time.
#[derive(Clone, Copy)]
pub(crate) struct RenderContext<'a> {
    pub env: &'a dyn Env,
    pub conn: &'a ConnInfo,
    pub hostname: &'a str,
    pub date_format: Option<&'a DateFormat>,
    pub user: Option<&'a [u8]>,
    pub principal: Option<&'a str>,
    pub cwd: Option<&'a [u8]>,
    pub path: Option<&'a [u8]>,
    pub arg: Option<&'a [u8]>,
    pub size: Option<u64>,
    pub offset: Option<u64>,
    pub mtime: Option<&'a str>,
    pub command: Option<&'a str>,
    /// The verb as bytes, for one that is not plain ASCII; wins over `command`.
    pub command_raw: Option<&'a [u8]>,
    pub operand: Option<&'a [u8]>,
    pub site_arg: Option<&'a [u8]>,
    pub reason: Option<&'a str>,
    /// Echoed values end at their first CR or LF (`wire.echo_stops_at_newline`).
    pub stop_at_newline: bool,
    /// Cap of each echoed value, in bytes.
    pub echo_max: usize,
    pub pasv: Option<&'a str>,
    pub port: Option<u16>,
    pub address: Option<&'a str>,
    pub bytes: Option<u64>,
    pub session_bytes: Option<u64>,
    /// The transfer that is running.
    pub transfer: Option<TransferView<'a>>,
    pub facts: Option<&'a str>,
    pub target: Option<&'a str>,
    pub type_word: Option<&'a str>,
    pub control_word: Option<&'a str>,
    pub data_word: Option<&'a str>,
    pub client_count: Option<u32>,
    pub umask: Option<u32>,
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
            user: None,
            principal: None,
            cwd: None,
            path: None,
            arg: None,
            size: None,
            offset: None,
            mtime: None,
            command: None,
            operand: None,
            site_arg: None,
            reason: None,
            stop_at_newline: false,
            echo_max: MAX_ECHO_BYTES,
            pasv: None,
            port: None,
            address: None,
            bytes: None,
            session_bytes: None,
            transfer: None,
            facts: None,
            command_raw: None,
            target: None,
            type_word: None,
            control_word: None,
            data_word: None,
            client_count: None,
            umask: None,
        }
    }

    /// An echoed value, cut at its first CR or LF when the product does so.
    fn echo<'v>(&self, v: Option<&'v [u8]>) -> Option<&'v [u8]> {
        if !self.stop_at_newline {
            return v;
        }
        v.map(|v| {
            let end = v
                .iter()
                .position(|&b| b == b'\r' || b == b'\n')
                .unwrap_or(v.len());
            v.get(..end).unwrap_or(v)
        })
    }

    fn push_var(&self, v: Var, out: &mut Vec<u8>) {
        use std::io::Write as _;
        match v {
            Var::Hostname => out.extend_from_slice(self.hostname.as_bytes()),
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
                    out.extend_from_slice(df.render(self.env.now()).as_bytes());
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
            Var::User => push_echo(self.echo(self.user), false, self.echo_max, out),
            Var::Principal => {
                push_echo(self.principal.map(str::as_bytes), false, self.echo_max, out)
            }
            Var::Cwd => push_echo(self.cwd, false, self.echo_max, out),
            Var::CwdQuoted => push_echo(self.cwd, true, self.echo_max, out),
            Var::Path => push_echo(self.path, false, self.echo_max, out),
            Var::PathQuoted => push_echo(self.path, true, self.echo_max, out),
            Var::Arg => push_echo(self.echo(self.arg), false, self.echo_max, out),
            Var::Word => {
                let word = self
                    .echo(self.arg)
                    .and_then(|a| a.split(|&b| b == b' ').find(|w| !w.is_empty()));
                push_echo(word, false, self.echo_max, out);
            }
            Var::Operand => push_echo(self.echo(self.operand), false, self.echo_max, out),
            Var::SiteArg => push_echo(self.echo(self.site_arg), false, self.echo_max, out),
            Var::Reason => out.extend_from_slice(self.reason.unwrap_or("").as_bytes()),
            Var::Remaining => {
                let left = self
                    .size
                    .unwrap_or(0)
                    .saturating_sub(self.offset.unwrap_or(0));
                let _ = write!(out, "{left}");
            }
            Var::Name => {
                let name = self
                    .path
                    .map(|p| p.rsplit(|&b| b == b'/').next().unwrap_or(p));
                push_echo(name, false, self.echo_max, out);
            }
            Var::Size => {
                let _ = write!(out, "{}", self.size.unwrap_or(0));
            }
            Var::Offset => {
                let _ = write!(out, "{}", self.offset.unwrap_or(0));
            }
            Var::Mtime => out.extend_from_slice(self.mtime.unwrap_or("").as_bytes()),
            Var::Command => push_echo(
                self.command_raw.or(self.command.map(str::as_bytes)),
                false,
                self.echo_max,
                out,
            ),
            Var::Pasv => out.extend_from_slice(self.pasv.unwrap_or("").as_bytes()),
            Var::Port => {
                if let Some(p) = self.port {
                    let _ = write!(out, "{p}");
                }
            }
            Var::Address => out.extend_from_slice(self.address.unwrap_or("").as_bytes()),
            Var::Bytes => {
                let _ = write!(out, "{}", self.bytes.unwrap_or(0));
            }
            Var::SessionBytes => {
                let _ = write!(out, "{}", self.session_bytes.unwrap_or(0));
            }
            Var::TransferCommand => {
                out.extend_from_slice(self.transfer.map_or("", |t| t.command).as_bytes())
            }
            Var::TransferWord => {
                out.extend_from_slice(self.transfer.map_or("", |t| t.word).as_bytes())
            }
            Var::DataIp => {
                if let Some(peer) = self.transfer.and_then(|t| t.peer) {
                    let _ = write!(out, "{}", peer.ip().to_canonical());
                }
            }
            Var::DataPort => {
                if let Some(peer) = self.transfer.and_then(|t| t.peer) {
                    let _ = write!(out, "{}", peer.port());
                }
            }
            Var::Facts => out.extend_from_slice(self.facts.unwrap_or("").as_bytes()),
            Var::Target => push_echo(self.target.map(str::as_bytes), false, self.echo_max, out),
            Var::TypeWord => out.extend_from_slice(self.type_word.unwrap_or("").as_bytes()),
            Var::ControlWord => out.extend_from_slice(self.control_word.unwrap_or("").as_bytes()),
            Var::DataWord => out.extend_from_slice(self.data_word.unwrap_or("").as_bytes()),
            Var::ClientCount => {
                let _ = write!(out, "{}", self.client_count.unwrap_or(1));
            }
            Var::Umask => {
                // C `%#o`: a leading 0 unless the value is 0.
                let v = self.umask.unwrap_or(0);
                if v == 0 {
                    out.push(b'0');
                } else {
                    let _ = write!(out, "0{v:o}");
                }
            }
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

/// Appends a value that may come from the network: CR, LF and NUL are dropped and the length
/// is capped. With `quote`, every `"` is doubled (RFC 959 §7, 257 replies).
fn push_echo(v: Option<&[u8]>, quote: bool, max: usize, out: &mut Vec<u8>) {
    let Some(v) = v else { return };
    let mut n = 0usize;
    for &b in v {
        if matches!(b, b'\r' | b'\n' | 0) {
            continue;
        }
        if n >= max {
            break;
        }
        out.push(b);
        if quote && b == b'"' {
            out.push(b'"');
        }
        n += 1;
    }
}

fn push_random(env: &dyn Env, n: u8, alphabet: &[u8], out: &mut Vec<u8>) {
    let mut bytes = [0u8; MAX_RANDOM_LEN as usize];
    let n = usize::from(n.min(MAX_RANDOM_LEN));
    let slot = bytes.get_mut(..n).unwrap_or(&mut []);
    env.fill_random(slot);
    let len = alphabet.len().max(1);
    for b in slot.iter() {
        if let Some(c) = alphabet.get(usize::from(*b) % len) {
            out.push(*c);
        }
    }
}

fn push_uuid(env: &dyn Env, upper: bool, out: &mut Vec<u8>) {
    let mut b = [0u8; 16];
    env.fill_random(&mut b);
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    let h = if upper {
        hex::encode_upper(b)
    } else {
        hex::encode(b)
    };
    for (i, c) in h.bytes().enumerate() {
        if matches!(i, 8 | 12 | 16 | 20) {
            out.push(b'-');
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
        let t = Template::parse("{hostname} [{client_ip}] {{x}}").unwrap();
        let ctx = RenderContext::new(&env, &conn, "nas.example.test", None);
        assert_eq!(t.render(&ctx), b"nas.example.test [203.0.113.57] {x}");
    }

    #[test]
    fn rejects_bad_placeholders() {
        for bad in [
            "{nope}",
            "{rand_hex}",
            "{rand_hex:0}",
            "{rand_hex:65}",
            "{cwd",
            "a } b",
            "{cwd:3}",
        ] {
            assert!(Template::parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn echo_strips_line_breaks_and_quotes_when_asked() {
        let env = TestEnv::default();
        let conn = ConnInfo::for_test();
        let mut ctx = RenderContext::new(&env, &conn, "h", None);
        ctx.path = Some(b"/a\"b\r\n257 x\0y");
        let t = Template::parse("\"{path_quoted}\" {path} {name}").unwrap();
        assert_eq!(
            t.render(&ctx),
            b"\"/a\"\"b257 xy\" /a\"b257 xy a\"b257 xy".to_vec()
        );
    }

    #[test]
    fn echo_is_capped() {
        let env = TestEnv::default();
        let conn = ConnInfo::for_test();
        let mut ctx = RenderContext::new(&env, &conn, "h", None);
        let long = vec![b'a'; MAX_ECHO_BYTES * 3];
        ctx.arg = Some(&long);
        assert_eq!(
            Template::parse("{arg}").unwrap().render(&ctx).len(),
            MAX_ECHO_BYTES
        );
    }

    #[test]
    fn random_placeholders_have_requested_shape() {
        let env = TestEnv::default();
        let conn = ConnInfo::for_test();
        let ctx = RenderContext::new(&env, &conn, "h", None);
        let s = Template::parse("{rand_digits:10}").unwrap().render(&ctx);
        assert_eq!(s.len(), 10);
        assert!(s.iter().all(u8::is_ascii_digit));
        let u = Template::parse("{UUID}").unwrap().render(&ctx);
        assert_eq!(u.len(), 36);
        assert_eq!(u[14], b'4');
    }
}
