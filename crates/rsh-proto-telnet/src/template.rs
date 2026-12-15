//! Persona text templates: literal bytes (any Unicode, including control characters written
//! with YAML escapes) with `{placeholder}` substitution. `{{` and `}}` are literal braces.

use std::fmt;

use rsh_base::{ConnInfo, Env};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// Longest substituted value (client-controlled values are also stripped of control bytes).
pub const MAX_VALUE_BYTES: usize = 256;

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
    Ttype,
    Cols,
    Rows,
    Attempt,
    RandDigits(u8),
    RandHex(u8),
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Segment {
    Lit(String),
    Var(Var),
}

/// A parsed template. Placeholders are checked when the persona is loaded.
#[derive(Clone, PartialEq, Eq)]
pub struct Template {
    source: String,
    segments: Vec<Segment>,
}

/// A malformed template.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("bad template {text:?}: {reason}")]
pub struct TemplateError {
    /// The template text.
    pub text: String,
    /// What is wrong.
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
                            None => return Err(err("unclosed `{`".into())),
                        }
                    }
                    if !lit.is_empty() {
                        segments.push(Segment::Lit(std::mem::take(&mut lit)));
                    }
                    segments.push(Segment::Var(parse_var(&name).map_err(err)?));
                }
                '}' => return Err(err("lone `}` (write `}}`)".into())),
                c => lit.push(c),
            }
        }
        if !lit.is_empty() {
            segments.push(Segment::Lit(lit));
        }
        Ok(Self {
            source: source.to_owned(),
            segments,
        })
    }

    /// The source text.
    pub fn source(&self) -> &str {
        &self.source
    }

    /// Renders to bytes (UTF-8 of the literal text plus substituted values).
    pub(crate) fn render(&self, ctx: &RenderContext<'_>) -> Vec<u8> {
        let mut out = Vec::new();
        for s in &self.segments {
            match s {
                Segment::Lit(l) => out.extend_from_slice(l.as_bytes()),
                Segment::Var(v) => ctx.push(*v, &mut out),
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
    let len = || -> Result<u8, String> {
        let n: u8 = arg
            .ok_or_else(|| format!("{{{base}}} needs a length"))?
            .parse()
            .map_err(|_| format!("bad length in {{{name}}}"))?;
        if n == 0 || n > 64 {
            return Err(format!("length in {{{name}}} must be 1..=64"));
        }
        Ok(n)
    };
    let plain = |v: Var| {
        if arg.is_some() {
            Err(format!("{{{base}}} takes no argument"))
        } else {
            Ok(v)
        }
    };
    match base {
        "hostname" => plain(Var::Hostname),
        "client_ip" => plain(Var::ClientIp),
        "client_port" => plain(Var::ClientPort),
        "local_ip" => plain(Var::LocalIp),
        "local_port" => plain(Var::LocalPort),
        "date" => plain(Var::Date),
        "unix_time" => plain(Var::UnixTime),
        "user" => plain(Var::User),
        "principal" => plain(Var::Principal),
        "ttype" => plain(Var::Ttype),
        "cols" => plain(Var::Cols),
        "rows" => plain(Var::Rows),
        "attempt" => plain(Var::Attempt),
        "rand_digits" => Ok(Var::RandDigits(len()?)),
        "rand_hex" => Ok(Var::RandHex(len()?)),
        other => Err(format!("unknown placeholder {{{other}}}")),
    }
}

/// Values available when rendering.
#[derive(Clone, Copy)]
pub(crate) struct RenderContext<'a> {
    pub env: &'a dyn Env,
    pub conn: &'a ConnInfo,
    pub hostname: &'a str,
    pub date: Option<&'a crate::persona::DateFormat>,
    pub user: Option<&'a [u8]>,
    pub principal: Option<&'a str>,
    pub ttype: Option<&'a str>,
    pub window: Option<(u16, u16)>,
    pub attempt: u32,
}

/// Appends a client-controlled value without control bytes, capped.
fn push_clean(v: &[u8], out: &mut Vec<u8>) {
    out.extend(
        v.iter()
            .copied()
            .filter(|&b| b >= 0x20 && b != 0x7f && b != 0xff)
            .take(MAX_VALUE_BYTES),
    );
}

impl RenderContext<'_> {
    fn push(&self, v: Var, out: &mut Vec<u8>) {
        match v {
            Var::Hostname => out.extend_from_slice(self.hostname.as_bytes()),
            Var::ClientIp => out.extend_from_slice(self.conn.peer.ip().to_string().as_bytes()),
            Var::ClientPort => out.extend_from_slice(self.conn.peer.port().to_string().as_bytes()),
            Var::LocalIp => out.extend_from_slice(self.conn.local.ip().to_string().as_bytes()),
            Var::LocalPort => out.extend_from_slice(self.conn.local.port().to_string().as_bytes()),
            Var::Date => {
                if let Some(d) = self.date {
                    out.extend_from_slice(d.render(self.env.now()).as_bytes());
                }
            }
            Var::UnixTime => {
                out.extend_from_slice(rsh_base::unix_seconds(self.env).to_string().as_bytes());
            }
            Var::User => push_clean(self.user.unwrap_or_default(), out),
            Var::Principal => push_clean(self.principal.unwrap_or_default().as_bytes(), out),
            Var::Ttype => push_clean(self.ttype.unwrap_or_default().as_bytes(), out),
            Var::Cols => {
                if let Some((c, _)) = self.window {
                    out.extend_from_slice(c.to_string().as_bytes());
                }
            }
            Var::Rows => {
                if let Some((_, r)) = self.window {
                    out.extend_from_slice(r.to_string().as_bytes());
                }
            }
            Var::Attempt => out.extend_from_slice(self.attempt.to_string().as_bytes()),
            Var::RandDigits(n) => {
                let mut b = vec![0u8; usize::from(n)];
                self.env.fill_random(&mut b);
                out.extend(b.iter().map(|x| b'0' + x % 10));
            }
            Var::RandHex(n) => {
                let mut b = vec![0u8; usize::from(n)];
                self.env.fill_random(&mut b);
                out.extend(b.iter().map(|x| b"0123456789abcdef"[usize::from(x % 16)]));
            }
        }
    }
}

impl fmt::Debug for Template {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Template({:?})", self.source)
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
        Self::parse(&s).map_err(serde::de::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rsh_base::TestEnv;

    #[test]
    fn renders_and_cleans() {
        let env = TestEnv::new(1_767_225_600, 1);
        let conn = ConnInfo::for_test();
        let t = Template::parse("\u{1b}[1m{hostname}\u{1b}[0m {{x}} {user}@{client_ip}").unwrap();
        let ctx = RenderContext {
            env: &env,
            conn: &conn,
            hostname: "gw",
            date: None,
            user: Some(b"ro\x1bot\r\n"),
            principal: None,
            ttype: None,
            window: None,
            attempt: 1,
        };
        assert_eq!(t.render(&ctx), b"\x1b[1mgw\x1b[0m {x} root@203.0.113.57");
        let r = Template::parse("{rand_digits:4}").unwrap().render(&ctx);
        assert!(r.len() == 4 && r.iter().all(u8::is_ascii_digit));
    }

    #[test]
    fn rejects_bad_templates() {
        assert!(Template::parse("{nope}").is_err());
        assert!(Template::parse("{user").is_err());
        assert!(Template::parse("}").is_err());
        assert!(Template::parse("{rand_hex}").is_err());
        assert!(Template::parse("{user:3}").is_err());
    }
}
