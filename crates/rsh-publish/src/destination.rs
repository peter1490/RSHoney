//! Destination safety: where things may be sent.
//!
//! Destinations come only from operator configuration, never from event content. URLs are
//! validated when a sink is built: scheme allow-list, no credentials in the URL, no fragment,
//! optional pinned host allow-list. Redirects to another host are always refused (see
//! [`redirect_policy`]). Query strings are hidden whenever a URL is printed.

use std::collections::BTreeSet;
use std::fmt;

use serde::{Deserialize, Serialize};

fn default_schemes() -> BTreeSet<String> {
    std::iter::once("https".to_owned()).collect()
}

/// Rules for destination URLs.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct UrlPolicy {
    /// Accepted schemes (default: `https` only).
    pub allowed_schemes: BTreeSet<String>,
    /// When set, the host must equal one entry, or end with an entry that starts with `*.`.
    pub pinned_hosts: Option<Vec<String>>,
    /// Whether a query string is accepted (it often carries tokens; prefer headers).
    pub allow_query: bool,
    /// Whether redirects to the same scheme, host and port are followed (at most 3). Redirects
    /// elsewhere are refused regardless.
    pub follow_same_host_redirects: bool,
}

impl Default for UrlPolicy {
    fn default() -> Self {
        Self {
            allowed_schemes: default_schemes(),
            pinned_hosts: None,
            allow_query: true,
            follow_same_host_redirects: false,
        }
    }
}

/// A destination URL was refused.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum DestinationError {
    /// Not a URL.
    #[error("destination is not a valid URL")]
    Parse,
    /// Scheme not in the allow-list.
    #[error("scheme {0} is not allowed")]
    Scheme(String),
    /// User name or password in the URL.
    #[error("credentials in a destination URL are refused; use a secret reference")]
    Credentials,
    /// No host.
    #[error("destination has no host")]
    NoHost,
    /// Host not in the pinned allow-list.
    #[error("host {0} is not in the pinned host list")]
    HostNotPinned(String),
    /// A fragment.
    #[error("fragments are not allowed in destination URLs")]
    Fragment,
    /// A query string while the policy refuses them.
    #[error("query strings are not allowed for this destination")]
    Query,
    /// A host name for a stream destination is malformed.
    #[error("invalid host name")]
    Host,
}

/// A validated destination URL. Its `Debug` and `Display` hide the query string.
#[derive(Clone, PartialEq, Eq)]
pub struct DestinationUrl {
    url: url::Url,
}

/// Whether `host` passes the pinned host list (`None` means no pinning).
pub fn host_pinned(host: &str, pinned: Option<&Vec<String>>) -> bool {
    let Some(list) = pinned else { return true };
    let host = host.to_ascii_lowercase();
    list.iter().any(|p| {
        let p = p.to_ascii_lowercase();
        match p.strip_prefix("*.") {
            Some(suffix) => crate::net::domain_matches_suffix(&host, suffix) && host != suffix,
            None => host == p,
        }
    })
}

impl DestinationUrl {
    /// Validates `s` under `policy`.
    pub fn parse(s: &str, policy: &UrlPolicy) -> Result<Self, DestinationError> {
        if s.len() > 2048 {
            return Err(DestinationError::Parse);
        }
        let url = url::Url::parse(s).map_err(|_| DestinationError::Parse)?;
        if !policy.allowed_schemes.contains(url.scheme()) {
            return Err(DestinationError::Scheme(url.scheme().to_owned()));
        }
        if !url.username().is_empty() || url.password().is_some() {
            return Err(DestinationError::Credentials);
        }
        let host = url.host_str().ok_or(DestinationError::NoHost)?;
        if host.is_empty() {
            return Err(DestinationError::NoHost);
        }
        if url.fragment().is_some() {
            return Err(DestinationError::Fragment);
        }
        if url.query().is_some() && !policy.allow_query {
            return Err(DestinationError::Query);
        }
        let bare = host.trim_start_matches('[').trim_end_matches(']');
        if !host_pinned(bare, policy.pinned_hosts.as_ref()) {
            return Err(DestinationError::HostNotPinned(bare.to_owned()));
        }
        Ok(Self { url })
    }

    /// The URL. Use only to send.
    pub fn as_url(&self) -> &url::Url {
        &self.url
    }

    /// Host as written in the URL (brackets removed for IPv6).
    pub fn host(&self) -> String {
        self.url
            .host_str()
            .unwrap_or("")
            .trim_start_matches('[')
            .trim_end_matches(']')
            .to_owned()
    }

    /// `scheme://host:port/…`: path and query are hidden, because webhook URLs often carry
    /// their credential there.
    pub fn redacted(&self) -> String {
        redact_url(&self.url)
    }
}

fn redact_url(u: &url::Url) -> String {
    let mut s = format!("{}://{}", u.scheme(), u.host_str().unwrap_or(""));
    if let Some(p) = u.port() {
        s.push(':');
        s.push_str(&p.to_string());
    }
    if u.path() != "/" || u.query().is_some() {
        s.push_str("/[redacted]");
    } else {
        s.push('/');
    }
    s
}

/// A destination URL as configured. Serialises as a plain string; `Debug` shows only scheme,
/// host and port (see [`DestinationUrl::redacted`]).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct ConfigUrl(pub String);

impl ConfigUrl {
    /// The URL text.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl From<&str> for ConfigUrl {
    fn from(s: &str) -> Self {
        ConfigUrl(s.to_owned())
    }
}

impl From<String> for ConfigUrl {
    fn from(s: String) -> Self {
        ConfigUrl(s)
    }
}

impl fmt::Debug for ConfigUrl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match url::Url::parse(&self.0) {
            Ok(u) => write!(f, "ConfigUrl({})", redact_url(&u)),
            Err(_) => f.write_str("ConfigUrl(<unparsable>)"),
        }
    }
}

impl fmt::Debug for DestinationUrl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "DestinationUrl({})", self.redacted())
    }
}

impl fmt::Display for DestinationUrl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.redacted())
    }
}

/// The redirect policy for a destination: never to another scheme, host or port; to the same
/// origin only when `follow_same_host` is set, at most 3 times. A refused redirect surfaces as a
/// 3xx response, which the sinks classify as a permanent delivery error.
pub fn redirect_policy(origin: &url::Url, follow_same_host: bool) -> reqwest::redirect::Policy {
    if !follow_same_host {
        return reqwest::redirect::Policy::none();
    }
    let scheme = origin.scheme().to_owned();
    let host = origin.host_str().map(str::to_owned);
    let port = origin.port_or_known_default();
    reqwest::redirect::Policy::custom(move |attempt| {
        let u = attempt.url();
        let same = u.scheme() == scheme
            && u.host_str().map(str::to_owned) == host
            && u.port_or_known_default() == port;
        if same && attempt.previous().len() < 3 {
            attempt.follow()
        } else {
            attempt.stop()
        }
    })
}

/// Validates a host name or address literal for a stream destination (syslog).
pub fn validate_stream_host(
    host: &str,
    pinned: Option<&Vec<String>>,
) -> Result<(), DestinationError> {
    if host.is_empty() || host.len() > 253 {
        return Err(DestinationError::Host);
    }
    let ok = host.parse::<std::net::IpAddr>().is_ok()
        || crate::indicator::canonical_domain(host, 1).is_ok();
    if !ok {
        return Err(DestinationError::Host);
    }
    if !host_pinned(host, pinned) {
        return Err(DestinationError::HostNotPinned(host.to_owned()));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validation_rules() {
        let p = UrlPolicy::default();
        assert!(DestinationUrl::parse("https://siem.example.net/intake", &p).is_ok());
        assert_eq!(
            DestinationUrl::parse("http://siem.example.net/", &p),
            Err(DestinationError::Scheme("http".into()))
        );
        assert_eq!(
            DestinationUrl::parse("https://user:pw@siem.example.net/", &p),
            Err(DestinationError::Credentials)
        );
        assert_eq!(
            DestinationUrl::parse("https://siem.example.net/#x", &p),
            Err(DestinationError::Fragment)
        );
        assert_eq!(
            DestinationUrl::parse("file:///etc/passwd", &p),
            Err(DestinationError::Scheme("file".into()))
        );
        let pinned = UrlPolicy {
            pinned_hosts: Some(vec!["*.example.net".into(), "hooks.chat.test".into()]),
            ..Default::default()
        };
        assert!(DestinationUrl::parse("https://a.example.net/", &pinned).is_ok());
        assert!(DestinationUrl::parse("https://hooks.chat.test/x", &pinned).is_ok());
        assert!(matches!(
            DestinationUrl::parse("https://example.net.evil.org/", &pinned),
            Err(DestinationError::HostNotPinned(_))
        ));
        let no_query = UrlPolicy {
            allow_query: false,
            ..Default::default()
        };
        assert_eq!(
            DestinationUrl::parse("https://a.example.net/?token=x", &no_query),
            Err(DestinationError::Query)
        );
    }

    #[test]
    fn query_is_hidden_when_printed() {
        let d = DestinationUrl::parse(
            "https://siem.example.net/intake?token=supersecret",
            &UrlPolicy::default(),
        )
        .unwrap();
        assert!(!format!("{d:?}").contains("supersecret"));
        assert!(!d.to_string().contains("supersecret"));
        assert_eq!(d.to_string(), "https://siem.example.net/[redacted]");
        let d = DestinationUrl::parse(
            "https://hooks.example.net:8443/services/T0/B0/secretpath",
            &UrlPolicy::default(),
        )
        .unwrap();
        assert_eq!(d.to_string(), "https://hooks.example.net:8443/[redacted]");
        let c = ConfigUrl::from("https://hooks.example.net/services/T0/B0/secretpath");
        assert_eq!(
            format!("{c:?}"),
            "ConfigUrl(https://hooks.example.net/[redacted])"
        );
        assert_eq!(
            format!("{:?}", ConfigUrl::from("not a url secret")),
            "ConfigUrl(<unparsable>)"
        );
    }

    #[test]
    fn stream_hosts() {
        assert!(validate_stream_host("syslog.example.net", None).is_ok());
        assert!(validate_stream_host("198.18.0.1", None).is_ok());
        assert!(validate_stream_host("bad host", None).is_err());
        assert!(
            validate_stream_host("x.example.net", Some(&vec!["y.example.net".into()])).is_err()
        );
    }
}
