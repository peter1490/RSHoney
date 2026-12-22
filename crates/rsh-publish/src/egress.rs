//! Requests to destinations that users name at run time (webhooks): HTTPS only, no redirect,
//! no proxy, and never to an internal address.
//!
//! The host is resolved first, **every** address it resolves to is checked against the
//! [`EgressPolicy`], and the connection is pinned to those addresses: the HTTP client gets a
//! resolver that can answer nothing else, so a name that resolves differently a moment later
//! (DNS rebinding) changes nothing. An address written in the URL is checked the same way.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use reqwest::header::{HeaderMap, HeaderName, HeaderValue};
use rsh_base::{BoxFuture, Env};

use crate::destination::{DestinationUrl, UrlPolicy};
use crate::net::{Cidr, builtin_protected_ranges};
use crate::sink::http::{HttpConfig, classify, classify_transport, rustls_client_config};
use crate::sink::{DeliveryError, ResponseClass, SinkConfigError};
use crate::timestamp::Timestamp;

/// Most addresses one name may resolve to.
pub const MAX_ADDRESSES: usize = 32;

/// Special-purpose blocks refused on top of [`builtin_protected_ranges`] (which is about what
/// may be published): transition mechanisms that carry an IPv4 address inside an IPv6 one, and
/// ranges that are not on the public Internet.
const EXTRA_DENIED: &[&str] = &[
    "192.88.99.0/24",
    "198.18.0.0/15",
    "::/96",
    "2001::/23",
    "2002::/16",
];

/// Which addresses a request may go to. Everything special-purpose is denied; an operator
/// opens internal networks one by one with [`EgressPolicy::allow`].
#[derive(Clone, Debug)]
pub struct EgressPolicy {
    allow: Vec<Cidr>,
    /// Special-purpose blocks: what `allow` opens.
    deny: Vec<Cidr>,
    /// What the operator refuses: nothing opens it.
    refused: Vec<Cidr>,
}

impl Default for EgressPolicy {
    fn default() -> Self {
        let deny = builtin_protected_ranges()
            .into_iter()
            .map(|r| r.network)
            .chain(EXTRA_DENIED.iter().filter_map(|s| Cidr::parse(s).ok()))
            .collect();
        Self {
            allow: Vec::new(),
            deny,
            refused: Vec::new(),
        }
    }
}

impl EgressPolicy {
    /// Permits `net` although it is special-purpose. What [`EgressPolicy::deny`] names stays
    /// refused inside it.
    pub fn allow(mut self, net: Cidr) -> Self {
        self.allow.push(net);
        self
    }

    /// Denies `net` as well (decoy addresses, the organisation's own ranges), whatever is
    /// allowed.
    pub fn deny(mut self, net: Cidr) -> Self {
        self.refused.push(net);
        self
    }

    /// Whether a request may connect to `addr`. An IPv6 address that stands for an IPv4 one
    /// through a translator or a tunnel (NAT64, 6to4, IPv4-compatible, Teredo) is permitted
    /// only when the IPv4 address is as well (IPv4-mapped addresses are that address).
    pub fn permits(&self, addr: IpAddr) -> bool {
        self.permits_itself(addr) && carried(addr).is_none_or(|v4| self.permits_itself(v4.into()))
    }

    fn permits_itself(&self, addr: IpAddr) -> bool {
        let within = |nets: &[Cidr]| nets.iter().any(|n| n.contains(addr));
        !within(&self.refused) && (within(&self.allow) || !within(&self.deny))
    }
}

/// The IPv4 address `addr` carries, as the transition mechanisms write it.
pub(crate) fn carried(addr: IpAddr) -> Option<Ipv4Addr> {
    let IpAddr::V6(a) = addr else {
        return None;
    };
    let [
        _,
        _,
        _,
        _,
        _,
        _,
        b6,
        b7,
        u,
        b9,
        b10,
        b11,
        b12,
        b13,
        b14,
        b15,
    ] = a.octets();
    let [_, _, two, three, four, five, ..] = a.octets();
    let last = Ipv4Addr::new(b12, b13, b14, b15);
    match a.segments() {
        // NAT64, the well-known prefix.
        [0x64, 0xff9b, 0, 0, 0, 0, _, _] => Some(last),
        // NAT64, the local-use prefix: its /48 form ends in zeros, its /96 form does not.
        [0x64, 0xff9b, 1, ..] if [u, b11, b12, b13, b14, b15] == [0; 6] => {
            Some(Ipv4Addr::new(b6, b7, b9, b10))
        }
        [0x64, 0xff9b, 1, ..] => Some(last),
        // 6to4.
        [0x2002, ..] => Some(Ipv4Addr::new(two, three, four, five)),
        // Teredo: the client's address, inverted.
        [0x2001, 0, ..] => Some(Ipv4Addr::new(!b12, !b13, !b14, !b15)),
        // IPv4-compatible (`::` and `::1` are not).
        [0, 0, 0, 0, 0, 0, _, _] if u128::from(a) > 1 => Some(last),
        _ => None,
    }
}

/// Turns a host name into addresses.
pub trait Resolver: Send + Sync + 'static {
    /// The addresses of `host`, each with `port`.
    fn resolve<'a>(
        &'a self,
        host: &'a str,
        port: u16,
    ) -> BoxFuture<'a, std::io::Result<Vec<SocketAddr>>>;
}

/// The system's resolver.
#[derive(Clone, Copy, Debug, Default)]
pub struct SystemResolver;

impl Resolver for SystemResolver {
    fn resolve<'a>(
        &'a self,
        host: &'a str,
        port: u16,
    ) -> BoxFuture<'a, std::io::Result<Vec<SocketAddr>>> {
        Box::pin(async move {
            Ok(tokio::net::lookup_host((host, port))
                .await?
                .take(MAX_ADDRESSES + 1)
                .collect())
        })
    }
}

/// A resolver that knows only the addresses already checked, whatever it is asked.
struct Pinned(Vec<SocketAddr>);

impl reqwest::dns::Resolve for Pinned {
    fn resolve(&self, _name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let addrs = self.0.clone();
        Box::pin(async move { Ok(Box::new(addrs.into_iter()) as reqwest::dns::Addrs) })
    }
}

/// The HTTPS client for user-named destinations.
pub struct GuardedHttps {
    policy: EgressPolicy,
    resolver: Arc<dyn Resolver>,
    tls: rustls::ClientConfig,
    http: HttpConfig,
    env: Arc<dyn Env>,
}

impl std::fmt::Debug for GuardedHttps {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GuardedHttps")
            .field("policy", &self.policy)
            .finish_non_exhaustive()
    }
}

fn local(why: &str) -> DeliveryError {
    DeliveryError::permanent(ResponseClass::Local, why.to_owned())
}

impl GuardedHttps {
    /// A client with `http`'s timeouts and trust, resolving through `resolver`.
    pub fn new(
        policy: EgressPolicy,
        resolver: Arc<dyn Resolver>,
        http: HttpConfig,
        env: Arc<dyn Env>,
    ) -> Result<Self, SinkConfigError> {
        let tls = rustls_client_config(&http.tls, &[b"http/1.1"])?;
        Ok(Self {
            policy,
            resolver,
            tls,
            http,
            env,
        })
    }

    /// Whether `url` names outright an address nothing is sent to: a literal one the policy
    /// refuses, or `localhost` while loopback is refused. Any other name is judged when it is
    /// resolved, at each delivery. For refusing a destination while it is being configured.
    pub fn refuses_literal(&self, url: &url::Url) -> bool {
        let refused = |a: IpAddr| !self.policy.permits(a);
        match url.host() {
            Some(url::Host::Ipv4(a)) => refused(IpAddr::V4(a)),
            Some(url::Host::Ipv6(a)) => refused(IpAddr::V6(a)),
            Some(url::Host::Domain(name)) => {
                let name = name.trim_end_matches('.');
                (name.eq_ignore_ascii_case("localhost")
                    || name.to_ascii_lowercase().ends_with(".localhost"))
                    && refused(IpAddr::V4(Ipv4Addr::LOCALHOST))
                    && refused(IpAddr::V6(Ipv6Addr::LOCALHOST))
            }
            None => false,
        }
    }

    /// The addresses `url` may be sent to, or why it is not sent.
    async fn addresses(&self, url: &url::Url) -> Result<Vec<SocketAddr>, DeliveryError> {
        let port = url.port_or_known_default().unwrap_or(443);
        let addrs = match url.host() {
            Some(url::Host::Ipv4(a)) => vec![SocketAddr::new(IpAddr::V4(a), port)],
            Some(url::Host::Ipv6(a)) => vec![SocketAddr::new(IpAddr::V6(a), port)],
            Some(url::Host::Domain(name)) => {
                let limit = Duration::from_millis(self.http.connect_timeout_ms.max(1));
                match tokio::time::timeout(limit, self.resolver.resolve(name, port)).await {
                    Ok(Ok(a)) => a,
                    Ok(Err(_)) | Err(_) => {
                        return Err(DeliveryError::transient(
                            ResponseClass::Connect,
                            "the destination name does not resolve",
                        ));
                    }
                }
            }
            None => return Err(local("the destination has no host")),
        };
        if addrs.is_empty() {
            return Err(DeliveryError::transient(
                ResponseClass::Connect,
                "the destination name does not resolve",
            ));
        }
        if addrs.len() > MAX_ADDRESSES {
            return Err(local("the destination name has too many addresses"));
        }
        // One refused address refuses the name: which one a connection takes is not ours to
        // choose.
        if !addrs.iter().all(|a| self.policy.permits(a.ip())) {
            return Err(local(
                "the destination is, or resolves to, an address deliveries are not sent to",
            ));
        }
        Ok(addrs)
    }

    /// POSTs `body` to `url`. The response body is never read. Errors say what happened
    /// without quoting the URL or any header.
    pub async fn post(
        &self,
        url: &str,
        headers: &[(String, String)],
        body: Vec<u8>,
    ) -> Result<u16, DeliveryError> {
        if body.len() > self.http.max_body_bytes {
            return Err(local("the body is larger than the bound"));
        }
        let policy = UrlPolicy::default();
        let url = DestinationUrl::parse(url, &policy)
            .map_err(|e| local(&format!("destination refused: {e}")))?;
        let url = url.as_url().clone();
        let addrs = self.addresses(&url).await?;
        let mut map = HeaderMap::new();
        for (name, value) in headers {
            let (Ok(name), Ok(value)) = (
                HeaderName::from_bytes(name.as_bytes()),
                HeaderValue::from_str(value),
            ) else {
                return Err(local("a header cannot be sent"));
            };
            map.insert(name, value);
        }
        let client = reqwest::Client::builder()
            .tls_backend_preconfigured(self.tls.clone())
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .https_only(true)
            .dns_resolver(Arc::new(Pinned(addrs)))
            .connect_timeout(Duration::from_millis(self.http.connect_timeout_ms.max(1)))
            .timeout(Duration::from_millis(self.http.request_timeout_ms.max(1)))
            .user_agent(self.http.user_agent.clone())
            .build()
            .map_err(|_| local("the HTTP client cannot be built"))?;
        match client.post(url).headers(map).body(body).send().await {
            Ok(resp) => classify(&resp, Timestamp::now(self.env.as_ref())).map(|a| a.status),
            Err(e) => Err(classify_transport(&e)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn internal_addresses_are_refused_unless_opened() {
        let p = EgressPolicy::default();
        for a in [
            "127.0.0.1",
            "10.1.2.3",
            "172.16.0.1",
            "192.168.1.1",
            "169.254.169.254",
            "100.64.0.1",
            "0.0.0.0",
            "224.0.0.1",
            "198.18.0.1",
            "::1",
            "::",
            "fc00::1",
            "fe80::1",
            "::ffff:127.0.0.1",
            "::ffff:10.0.0.1",
            "::7f00:1",
            "64:ff9b::7f00:1",
            "2002:7f00:1::1",
            "2001:0:4136:e378::1",
        ] {
            assert!(!p.permits(ip(a)), "{a} is permitted");
        }
        for a in ["93.184.215.14", "8.8.8.8", "2606:2800:21f:cb07::1"] {
            assert!(p.permits(ip(a)), "{a} is refused");
        }
        let p = p
            .allow(Cidr::parse("10.20.0.0/16").unwrap())
            .deny(Cidr::parse("8.8.8.0/24").unwrap());
        assert!(p.permits(ip("10.20.1.1")));
        assert!(!p.permits(ip("10.21.1.1")));
        assert!(!p.permits(ip("8.8.8.8")));
        // A denial inside an opened network holds, whichever was given first.
        let cidr = |s: &str| Cidr::parse(s).unwrap();
        for p in [
            EgressPolicy::default()
                .allow(cidr("10.0.0.0/8"))
                .deny(cidr("10.66.0.0/16")),
            EgressPolicy::default()
                .deny(cidr("10.66.0.0/16"))
                .allow(cidr("10.0.0.0/8")),
        ] {
            assert!(p.permits(ip("10.1.1.1")));
            assert!(!p.permits(ip("10.66.1.1")));
            assert!(!p.permits(ip("::ffff:10.66.1.1")));
        }
        // Behind a translator or a tunnel an address is the one it stands for, also where the
        // operator opened the prefix that carries it.
        let p = EgressPolicy::default()
            .allow(cidr("10.0.0.0/8"))
            .allow(cidr("64:ff9b::/96"))
            .allow(cidr("64:ff9b:1::/48"))
            .allow(cidr("2002::/16"))
            .allow(cidr("::/96"))
            .deny(cidr("10.66.0.0/16"));
        for a in [
            "64:ff9b::10.66.1.1",
            "64:ff9b:1::10.66.1.1",
            "64:ff9b:1:a42:1:100::",
            "2002:a42:101::1",
            "::10.66.1.1",
            "64:ff9b::127.0.0.1",
            "2002:7f00:1::1",
            "::192.168.0.1",
        ] {
            assert!(!p.permits(ip(a)), "{a} is permitted");
        }
        for a in [
            "64:ff9b::10.1.1.1",
            "64:ff9b::93.184.215.14",
            "64:ff9b:1::93.184.215.14",
            "2002:5db8:d70e::1",
        ] {
            assert!(p.permits(ip(a)), "{a} is refused");
        }
    }
}
