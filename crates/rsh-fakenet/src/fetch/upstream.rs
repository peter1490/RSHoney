//! Where payload fetches leave the farm.
//!
//! The default is **no path out**: every fetch is refused. A deployment names an HTTP
//! `CONNECT` proxy (the egress host), or says explicitly that connecting directly is
//! acceptable (development only: the origin then sees the farm's own address).
//!
//! With a proxy, the only address this host ever connects to is the proxy's. Who resolves
//! names is chosen by [`Resolution`]:
//!
//! * [`Resolution::Local`]: the farm resolves the name, applies every address rule, and asks
//!   the proxy to connect to the **checked address**. No rebinding window.
//! * [`Resolution::Proxy`]: the farm resolves nothing and sends the name. The address rules
//!   are applied to address literals only; for names they are the **proxy's** duty (the
//!   egress host must refuse reserved ranges itself).
//!
//! The answer of the proxy is bounded in size and time, must be a `2xx`, and must not be
//! followed by any byte: neither HTTP nor TLS origins speak first.

use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::time::Duration;

use base64::Engine as _;
use rsh_base::BoxedIo;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use super::{Dialer, EgressIdentity};
use crate::config::ConfigError;

/// Largest credentials file read.
const MAX_CREDENTIALS_BYTES: u64 = 4 * 1024;

fn d_max_response() -> usize {
    8 * 1024
}

/// Who resolves the names of fetched URLs when a proxy is used.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Resolution {
    /// The farm resolves and checks; the proxy is asked for an address.
    Local,
    /// The proxy resolves; the farm sends the name and performs no lookup.
    Proxy,
}

/// An HTTP `CONNECT` proxy.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConnectProxy {
    /// Address of the proxy (a literal: it is never looked up).
    pub address: SocketAddr,
    /// Who resolves names. No default: the choice moves the address rules.
    pub resolve: Resolution,
    /// File holding one line `user:password`, sent as `Proxy-Authorization: Basic`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credentials_file: Option<PathBuf>,
    /// Largest answer head accepted from the proxy, in bytes.
    #[serde(default = "d_max_response")]
    pub max_response_bytes: usize,
}

/// The configured way out for payload fetches (`FakeNetConfig::fetch_upstream`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum FetchUpstream {
    /// No path out: every fetch is refused.
    #[default]
    Refuse,
    /// Connect from this host to the origin. Development only.
    Direct,
    /// Through a `CONNECT` proxy.
    ConnectProxy(ConnectProxy),
}

impl FetchUpstream {
    /// Checks the settings (not the credentials file, which is read at start).
    pub fn validate(&self) -> Result<(), ConfigError> {
        let Self::ConnectProxy(p) = self else {
            return Ok(());
        };
        if p.address.port() == 0 || p.address.ip().is_unspecified() {
            return Err(ConfigError::new(
                "fetch_upstream.address: a proxy address and port are required",
            ));
        }
        if !(128..=64 * 1024).contains(&p.max_response_bytes) {
            return Err(ConfigError::new(
                "fetch_upstream.max_response_bytes: 128 to 65536",
            ));
        }
        Ok(())
    }
}

/// The proxy with its credentials loaded.
pub(crate) struct Proxy {
    pub config: ConnectProxy,
    authorization: Option<String>,
}

/// The way out, ready to use.
pub(crate) enum Egress {
    Refuse,
    Direct,
    Proxy(Proxy),
}

impl fmt::Debug for Egress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Refuse => f.write_str("Refuse"),
            Self::Direct => f.write_str("Direct"),
            // The credentials never reach a log.
            Self::Proxy(p) => f.debug_tuple("Proxy").field(&p.config).finish(),
        }
    }
}

/// What a hop connects to, after every check the farm can make.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Target {
    Address(SocketAddr),
    /// A host name for the proxy to resolve.
    Name(String, u16),
}

impl Target {
    pub fn address(&self) -> Option<SocketAddr> {
        match self {
            Self::Address(a) => Some(*a),
            Self::Name(..) => None,
        }
    }

    /// `host:port` of a `CONNECT` request, or `None` when the name holds a byte that has no
    /// place in a request line.
    fn authority(&self) -> Option<String> {
        match self {
            Self::Address(a) => Some(a.to_string()),
            Self::Name(host, port) => {
                let ok = !host.is_empty()
                    && host.len() <= 253
                    && host
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'));
                ok.then(|| format!("{host}:{port}"))
            }
        }
    }
}

fn bad_credentials(path: &std::path::Path, what: &str) -> ConfigError {
    ConfigError::new(format!(
        "fetch_upstream.credentials_file {}: {what}",
        path.display()
    ))
}

/// Reads `user:password` (one line) and renders the header value.
fn load_authorization(path: &std::path::Path) -> Result<String, ConfigError> {
    use std::io::Read as _;
    let file = std::fs::File::open(path).map_err(|e| bad_credentials(path, &e.to_string()))?;
    let mut text = String::new();
    file.take(MAX_CREDENTIALS_BYTES.saturating_add(1))
        .read_to_string(&mut text)
        .map_err(|e| bad_credentials(path, &e.to_string()))?;
    if text.len() as u64 > MAX_CREDENTIALS_BYTES {
        return Err(bad_credentials(path, "too large"));
    }
    let line = text.strip_suffix('\n').unwrap_or(&text);
    let line = line.strip_suffix('\r').unwrap_or(line);
    let ok = line
        .split_once(':')
        .is_some_and(|(user, _)| !user.is_empty())
        && !line.chars().any(char::is_control);
    if !ok {
        return Err(bad_credentials(path, "expected one line `user:password`"));
    }
    Ok(format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode(line.as_bytes())
    ))
}

fn refused(what: impl Into<String>) -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::ConnectionRefused, what.into())
}

/// Status code of an answer head, when it is a well-formed HTTP/1.x status line.
pub(crate) fn connect_status(head: &[u8]) -> Option<u16> {
    let end = head.windows(2).position(|w| w == b"\r\n")?;
    let line = head.get(..end)?;
    let rest = line
        .strip_prefix(b"HTTP/1.1 ")
        .or_else(|| line.strip_prefix(b"HTTP/1.0 "))?;
    let code = rest.get(..3)?;
    if !code.iter().all(u8::is_ascii_digit) || !matches!(rest.get(3), None | Some(b' ')) {
        return None;
    }
    std::str::from_utf8(code).ok()?.parse().ok()
}

/// Asks the proxy on `io` for a tunnel to `authority`.
async fn tunnel<S: AsyncRead + AsyncWrite + Unpin>(
    io: &mut S,
    authority: &str,
    authorization: Option<&str>,
    max_response: usize,
) -> std::io::Result<()> {
    let mut request = format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n");
    if let Some(value) = authorization {
        request.push_str("Proxy-Authorization: ");
        request.push_str(value);
        request.push_str("\r\n");
    }
    request.push_str("\r\n");
    io.write_all(request.as_bytes()).await?;
    io.flush().await?;
    let mut head: Vec<u8> = Vec::new();
    let mut chunk = [0u8; 512];
    let end = loop {
        let n = io.read(&mut chunk).await?;
        if n == 0 {
            return Err(refused("proxy closed before answering"));
        }
        head.extend_from_slice(chunk.get(..n).unwrap_or_default());
        if let Some(i) = head.windows(4).position(|w| w == b"\r\n\r\n") {
            break i.saturating_add(4);
        }
        if head.len() >= max_response {
            return Err(refused("proxy answer head too large"));
        }
    };
    if end > max_response {
        return Err(refused("proxy answer head too large"));
    }
    match connect_status(&head) {
        Some(200..=299) => {}
        Some(code) => return Err(refused(format!("proxy refused the tunnel ({code})"))),
        None => return Err(refused("proxy answer is not HTTP")),
    }
    if head.len() > end {
        return Err(refused("proxy sent data before the tunnel was used"));
    }
    Ok(())
}

impl Egress {
    pub fn load(config: &FetchUpstream) -> Result<Self, ConfigError> {
        config.validate()?;
        Ok(match config {
            FetchUpstream::Refuse => Self::Refuse,
            FetchUpstream::Direct => Self::Direct,
            FetchUpstream::ConnectProxy(p) => Self::Proxy(Proxy {
                authorization: p
                    .credentials_file
                    .as_deref()
                    .map(load_authorization)
                    .transpose()?,
                config: p.clone(),
            }),
        })
    }

    /// Whether the farm must not look names up itself.
    pub fn proxy_resolves(&self) -> bool {
        matches!(self, Self::Proxy(p) if p.config.resolve == Resolution::Proxy)
    }

    /// The proxy's address, when there is one.
    pub fn via(&self) -> Option<SocketAddr> {
        match self {
            Self::Proxy(p) => Some(p.config.address),
            _ => None,
        }
    }

    /// A stream to `target`, within `timeout`.
    pub async fn open(
        &self,
        dialer: &dyn Dialer,
        target: &Target,
        identity: &EgressIdentity,
        timeout: Duration,
    ) -> std::io::Result<BoxedIo> {
        let bind = |ip: IpAddr| match ip {
            IpAddr::V4(_) => identity.bind_v4.map(IpAddr::V4),
            IpAddr::V6(_) => identity.bind_v6.map(IpAddr::V6),
        };
        match self {
            Self::Refuse => Err(refused("no egress path is configured")),
            Self::Direct => {
                let address = target
                    .address()
                    .ok_or_else(|| refused("a direct fetch needs a checked address"))?;
                dialer.dial(address, bind(address.ip()), timeout).await
            }
            Self::Proxy(p) => {
                let authority = target
                    .authority()
                    .ok_or_else(|| refused("host name not valid for a proxy request"))?;
                let exchange = async {
                    let proxy = p.config.address;
                    let mut io = dialer.dial(proxy, bind(proxy.ip()), timeout).await?;
                    tunnel(
                        &mut io,
                        &authority,
                        p.authorization.as_deref(),
                        p.config.max_response_bytes,
                    )
                    .await?;
                    Ok(io)
                };
                tokio::time::timeout(timeout, exchange).await.map_err(|_| {
                    std::io::Error::new(std::io::ErrorKind::TimedOut, "proxy timeout")
                })?
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn status_lines() {
        assert_eq!(connect_status(b"HTTP/1.1 200 OK\r\n\r\n"), Some(200));
        assert_eq!(connect_status(b"HTTP/1.0 200\r\n\r\n"), Some(200));
        assert_eq!(connect_status(b"HTTP/1.1 407 x\r\n\r\n"), Some(407));
        for bad in [
            &b"HTTP/2 200 OK\r\n\r\n"[..],
            b"HTTP/1.1 2000 OK\r\n\r\n",
            b"HTTP/1.1 20 OK\r\n\r\n",
            b"HTTP/1.1  200 OK\r\n\r\n",
            b"ICY 200 OK\r\n\r\n",
            b"HTTP/1.1 200 OK",
            b"",
        ] {
            assert_eq!(connect_status(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn names_with_odd_bytes_are_not_sent() {
        for bad in ["", "a b", "a\r\nX: y", "a:1", "a@b", "a/b", "é.test"] {
            assert_eq!(Target::Name(bad.into(), 80).authority(), None, "{bad:?}");
        }
        assert_eq!(
            Target::Name("a-b_c.test".into(), 80).authority().as_deref(),
            Some("a-b_c.test:80")
        );
        let v6 = Target::Address("[2606:4700::1111]:443".parse().unwrap());
        assert_eq!(v6.authority().as_deref(), Some("[2606:4700::1111]:443"));
    }

    proptest::proptest! {
        #[test]
        fn status_parser_takes_anything(bytes in proptest::collection::vec(proptest::num::u8::ANY, 0..256)) {
            let _ = connect_status(&bytes);
        }
    }
}
