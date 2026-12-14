//! `send` templates: literal bytes (escapes decoded) interleaved with `{{placeholders}}`.

use std::collections::HashMap;

use rsh_base::Env;
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::escape::{EscapeError, decode_escapes};

/// Longest random placeholder, in characters.
pub const MAX_RAND_LEN: usize = 4096;

/// Alphabet of a random placeholder.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RandKind {
    /// `[A-Za-z0-9]`
    Alnum,
    /// `[0-9a-f]`
    Hex,
    /// `[0-9]`
    Digits,
}

impl RandKind {
    fn alphabet(self) -> &'static [u8] {
        match self {
            RandKind::Alnum => b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789",
            RandKind::Hex => b"0123456789abcdef",
            RandKind::Digits => b"0123456789",
        }
    }
}

/// One placeholder.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Placeholder {
    TargetHost,
    TargetAddr,
    TargetPort,
    ClientAddr,
    ClientPort,
    Rand {
        kind: RandKind,
        len: usize,
        /// `#name` suffix: same value for every occurrence in one probe run.
        name: Option<String>,
    },
}

/// A piece of a `send` template.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TemplatePart {
    Lit(Vec<u8>),
    Ph {
        /// The text between the braces, e.g. `rand.alnum:8#p`.
        expr: String,
        ph: Placeholder,
    },
}

/// A parsed `send` value.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct SendTemplate {
    pub parts: Vec<TemplatePart>,
}

/// A malformed `send` template.
#[derive(Clone, Debug, PartialEq, Eq, Error)]
pub enum TemplateError {
    #[error("unterminated placeholder (missing `}}}}`)")]
    Unterminated,
    #[error("unknown placeholder `{{{{{0}}}}}`")]
    Unknown(String),
    #[error("bad length in `{{{{{0}}}}}`: must be 1..={MAX_RAND_LEN}")]
    BadLength(String),
    #[error("bad name in `{{{{{0}}}}}`: use [A-Za-z0-9_-]+")]
    BadName(String),
    #[error("`#{0}` is used with different kinds or lengths")]
    ConflictingName(String),
    #[error(transparent)]
    Escape(#[from] EscapeError),
}

/// One expanded placeholder, with its position in the bytes produced by [`SendTemplate::expand`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Expansion {
    pub expr: String,
    pub value: String,
    pub off: usize,
    pub len: usize,
}

/// Values available to placeholders during one probe run.
pub struct ExpandCtx<'a> {
    pub target_host: &'a str,
    pub target_addr: &'a str,
    pub target_port: u16,
    pub client_addr: &'a str,
    pub client_port: u16,
    pub env: &'a dyn Env,
    /// Values of `#name` placeholders already drawn in this run.
    pub named: &'a mut HashMap<String, String>,
}

impl SendTemplate {
    /// Parses a `send` string: placeholders are split out first, escapes are decoded in the
    /// literal parts only.
    pub fn parse(s: &str) -> Result<Self, TemplateError> {
        let mut parts = Vec::new();
        let mut rest = s;
        let mut named: HashMap<String, (RandKind, usize)> = HashMap::new();
        while let Some(start) = rest.find("{{") {
            let (lit, after) = rest.split_at(start);
            if !lit.is_empty() {
                parts.push(TemplatePart::Lit(decode_escapes(lit)?));
            }
            let inner_and_rest = after.get(2..).unwrap_or("");
            let Some(end) = inner_and_rest.find("}}") else {
                return Err(TemplateError::Unterminated);
            };
            let expr = inner_and_rest.get(..end).unwrap_or("").trim().to_owned();
            let ph = parse_placeholder(&expr)?;
            if let Placeholder::Rand {
                kind,
                len,
                name: Some(n),
            } = &ph
            {
                match named.get(n) {
                    Some(prev) if *prev != (*kind, *len) => {
                        return Err(TemplateError::ConflictingName(n.clone()));
                    }
                    _ => {
                        named.insert(n.clone(), (*kind, *len));
                    }
                }
            }
            parts.push(TemplatePart::Ph { expr, ph });
            rest = inner_and_rest.get(end + 2..).unwrap_or("");
        }
        if !rest.is_empty() {
            parts.push(TemplatePart::Lit(decode_escapes(rest)?));
        }
        Ok(Self { parts })
    }

    /// Named random placeholders of this template with their kind and length.
    pub fn named(&self) -> Vec<(String, RandKind, usize)> {
        self.parts
            .iter()
            .filter_map(|p| match p {
                TemplatePart::Ph {
                    ph:
                        Placeholder::Rand {
                            kind,
                            len,
                            name: Some(n),
                        },
                    ..
                } => Some((n.clone(), *kind, *len)),
                _ => None,
            })
            .collect()
    }

    /// Produces the bytes to send and the record of every expansion.
    pub fn expand(&self, ctx: &mut ExpandCtx<'_>) -> (Vec<u8>, Vec<Expansion>) {
        let mut out = Vec::new();
        let mut exps = Vec::new();
        for part in &self.parts {
            match part {
                TemplatePart::Lit(b) => out.extend_from_slice(b),
                TemplatePart::Ph { expr, ph } => {
                    let value = match ph {
                        Placeholder::TargetHost => ctx.target_host.to_owned(),
                        Placeholder::TargetAddr => ctx.target_addr.to_owned(),
                        Placeholder::TargetPort => ctx.target_port.to_string(),
                        Placeholder::ClientAddr => ctx.client_addr.to_owned(),
                        Placeholder::ClientPort => ctx.client_port.to_string(),
                        Placeholder::Rand { kind, len, name } => match name {
                            Some(n) => {
                                if let Some(v) = ctx.named.get(n) {
                                    v.clone()
                                } else {
                                    let v = random_string(ctx.env, *kind, *len);
                                    ctx.named.insert(n.clone(), v.clone());
                                    v
                                }
                            }
                            None => random_string(ctx.env, *kind, *len),
                        },
                    };
                    exps.push(Expansion {
                        expr: expr.clone(),
                        value: value.clone(),
                        off: out.len(),
                        len: value.len(),
                    });
                    out.extend_from_slice(value.as_bytes());
                }
            }
        }
        (out, exps)
    }
}

fn parse_placeholder(expr: &str) -> Result<Placeholder, TemplateError> {
    match expr {
        "target.host" => return Ok(Placeholder::TargetHost),
        "target.addr" => return Ok(Placeholder::TargetAddr),
        "target.port" => return Ok(Placeholder::TargetPort),
        "client.addr" => return Ok(Placeholder::ClientAddr),
        "client.port" => return Ok(Placeholder::ClientPort),
        _ => {}
    }
    let Some(spec) = expr.strip_prefix("rand.") else {
        return Err(TemplateError::Unknown(expr.to_owned()));
    };
    let (spec, name) = match spec.split_once('#') {
        Some((s, n)) => {
            if n.is_empty()
                || !n
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
            {
                return Err(TemplateError::BadName(expr.to_owned()));
            }
            (s, Some(n.to_owned()))
        }
        None => (spec, None),
    };
    let Some((kind, len)) = spec.split_once(':') else {
        return Err(TemplateError::Unknown(expr.to_owned()));
    };
    let kind = match kind {
        "alnum" => RandKind::Alnum,
        "hex" => RandKind::Hex,
        "digits" => RandKind::Digits,
        _ => return Err(TemplateError::Unknown(expr.to_owned())),
    };
    let len: usize = len
        .parse()
        .map_err(|_| TemplateError::BadLength(expr.to_owned()))?;
    if len == 0 || len > MAX_RAND_LEN {
        return Err(TemplateError::BadLength(expr.to_owned()));
    }
    Ok(Placeholder::Rand { kind, len, name })
}

/// Unbiased random string over the alphabet of `kind`, drawn from `env`.
pub fn random_string(env: &dyn Env, kind: RandKind, len: usize) -> String {
    let alphabet = kind.alphabet();
    let k = alphabet.len();
    // Largest multiple of k that fits in a byte; bytes above it are rejected.
    let limit = 256 - (256 % k);
    let mut out = String::with_capacity(len);
    let mut buf = [0u8; 64];
    while out.len() < len {
        env.fill_random(&mut buf);
        for &b in &buf {
            if out.len() >= len {
                break;
            }
            if usize::from(b) < limit
                && let Some(&c) = alphabet.get(usize::from(b) % k)
            {
                out.push(char::from(c));
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use rsh_base::TestEnv;

    fn ctx<'a>(env: &'a TestEnv, named: &'a mut HashMap<String, String>) -> ExpandCtx<'a> {
        ExpandCtx {
            target_host: "www.example.test",
            target_addr: "192.0.2.1",
            target_port: 8080,
            client_addr: "192.0.2.9",
            client_port: 40000,
            env,
            named,
        }
    }

    #[test]
    fn parses_and_expands() {
        let t = SendTemplate::parse(
            "GET /{{rand.alnum:8#p}} HTTP/1.1\\r\\nHost: {{target.host}}:{{target.port}}\\r\\nX: {{rand.alnum:8#p}}{{ client.addr }}\\r\\n\\r\\n",
        )
        .unwrap();
        let env = TestEnv::default();
        let mut named = HashMap::new();
        let (bytes, exps) = t.expand(&mut ctx(&env, &mut named));
        let text = String::from_utf8(bytes.clone()).unwrap();
        assert!(text.starts_with("GET /"));
        assert!(text.contains("Host: www.example.test:8080\r\n"));
        assert_eq!(exps.len(), 5);
        assert_eq!(exps[0].value, exps[3].value, "named placeholder repeats");
        assert_eq!(exps[0].value.len(), 8);
        for e in &exps {
            assert_eq!(&bytes[e.off..e.off + e.len], e.value.as_bytes());
        }
        assert_eq!(exps[4].value, "192.0.2.9");
    }

    #[test]
    fn fresh_values_without_name() {
        let t = SendTemplate::parse("{{rand.hex:16}}-{{rand.hex:16}}-{{rand.digits:5}}").unwrap();
        let env = TestEnv::default();
        let mut named = HashMap::new();
        let (_, exps) = t.expand(&mut ctx(&env, &mut named));
        assert_ne!(exps[0].value, exps[1].value);
        assert!(
            exps[0]
                .value
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        );
        assert!(exps[2].value.bytes().all(|b| b.is_ascii_digit()));
    }

    #[test]
    fn rejects_bad_templates() {
        assert_eq!(
            SendTemplate::parse("{{target.host"),
            Err(TemplateError::Unterminated)
        );
        assert!(matches!(
            SendTemplate::parse("{{nope}}"),
            Err(TemplateError::Unknown(_))
        ));
        assert!(matches!(
            SendTemplate::parse("{{rand.alnum:0}}"),
            Err(TemplateError::BadLength(_))
        ));
        assert!(matches!(
            SendTemplate::parse("{{rand.alnum:99999}}"),
            Err(TemplateError::BadLength(_))
        ));
        assert!(matches!(
            SendTemplate::parse("{{rand.alnum:4#a b}}"),
            Err(TemplateError::BadName(_))
        ));
        assert!(matches!(
            SendTemplate::parse("{{rand.alnum:4#a}}{{rand.hex:4#a}}"),
            Err(TemplateError::ConflictingName(_))
        ));
        assert!(matches!(
            SendTemplate::parse("\\q"),
            Err(TemplateError::Escape(_))
        ));
    }

    #[test]
    fn literal_braces_via_escape() {
        let t = SendTemplate::parse("\\x7b\\x7bx}}").unwrap();
        assert_eq!(t.parts, vec![TemplatePart::Lit(b"{{x}}".to_vec())]);
    }
}
