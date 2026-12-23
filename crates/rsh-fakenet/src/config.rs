//! Configuration: listen addresses, per-port behaviour, limits, and the building-block
//! value types (port ranges, CIDR blocks, name patterns, byte payloads).
//!
//! Everything a sandboxed client could observe (banners, texts, codes, TTLs, certificate
//! subjects, limits) is a field here or in one of the persona structs it embeds. The
//! `Default` values are deliberately bland placeholders, **not** modelled on any product;
//! deployments load a reviewed descriptor (see `tests/fixtures/illustrative-fakenet.yaml`).

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::str::FromStr;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use bytes::Bytes;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::dns::DnsPolicy;
use crate::fetch::{FetchPolicy, FetchUpstream};
use crate::http::HttpPersona;
use crate::ntp::NtpPersona;
use crate::smtp::SmtpPersona;
use crate::tls::TlsConfig;
pub use crate::transparent::OriginalDestination;

/// A configuration problem detected before anything is bound.
#[derive(Debug, thiserror::Error, Clone, PartialEq, Eq)]
#[error("invalid configuration: {0}")]
pub struct ConfigError(pub String);

impl ConfigError {
    pub(crate) fn new(msg: impl Into<String>) -> Self {
        Self(msg.into())
    }
}

/// Complete configuration of one fake-internet instance.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct FakeNetConfig {
    /// Where to bind.
    pub listen: ListenConfig,
    /// DNS sinkhole policy.
    pub dns: DnsPolicy,
    /// Catch-all TCP behaviour per port.
    pub tcp: TcpConfig,
    /// Generic HTTP responses.
    pub http: HttpPersona,
    /// SMTP sink persona.
    pub smtp: SmtpPersona,
    /// Sink certificate authority and on-the-fly leaf certificates.
    pub tls: TlsConfig,
    /// NTP responder persona.
    pub ntp: NtpPersona,
    /// Fetch-proxy policy. Default: deny everything.
    pub fetch: FetchPolicy,
    /// Way out of payload fetches: a `CONNECT` proxy, or `direct` (development). Default:
    /// none, so every fetch is refused even with an enabled policy.
    pub fetch_upstream: FetchUpstream,
    /// Resource limits.
    pub limits: Limits,
}

impl FakeNetConfig {
    /// Checks cross-field consistency. Called by `FakeNet::start`.
    pub fn validate(&self) -> Result<(), ConfigError> {
        let listeners = self.listen.listener_count();
        if listeners > self.limits.max_listeners {
            return Err(ConfigError::new(format!(
                "{listeners} listeners requested, limit is {}",
                self.limits.max_listeners
            )));
        }
        self.listen.validate()?;
        self.tcp.validate()?;
        self.dns.validate()?;
        self.http.validate()?;
        self.smtp.validate()?;
        self.tls.validate()?;
        self.fetch.validate()?;
        self.fetch_upstream.validate()?;
        self.limits.validate()?;
        Ok(())
    }
}

/// Addresses to bind. Port 0 asks the operating system for an ephemeral port.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ListenConfig {
    /// DNS over UDP.
    pub dns_udp: Vec<SocketAddr>,
    /// DNS over TCP.
    pub dns_tcp: Vec<SocketAddr>,
    /// NTP (UDP).
    pub ntp: Vec<SocketAddr>,
    /// Catch-all TCP: every port of every range gets a listener.
    pub tcp: Vec<ListenSpec>,
    /// Catch-all UDP (datagrams are recorded, never answered).
    pub udp: Vec<ListenSpec>,
    /// Relayed connections from twin gateways, each starting with a PROXY protocol header
    /// that carries the twin's address and the original destination.
    pub gateway: Vec<GatewayListen>,
}

impl ListenConfig {
    /// Total number of sockets this configuration binds.
    pub fn listener_count(&self) -> usize {
        let ranges = |specs: &[ListenSpec]| -> usize {
            specs
                .iter()
                .map(|s| s.ports.iter().map(PortRange::len).sum::<usize>())
                .sum()
        };
        self.dns_udp
            .len()
            .saturating_add(self.dns_tcp.len())
            .saturating_add(self.ntp.len())
            .saturating_add(ranges(&self.tcp))
            .saturating_add(ranges(&self.udp))
            .saturating_add(self.gateway.len())
    }

    fn validate(&self) -> Result<(), ConfigError> {
        for spec in &self.tcp {
            if !spec.original_destination.supported() {
                return Err(ConfigError::new(format!(
                    "listen.tcp {}: original_destination {:?} needs Linux",
                    spec.address, spec.original_destination
                )));
            }
        }
        for spec in &self.udp {
            if spec.original_destination != OriginalDestination::Local {
                return Err(ConfigError::new(format!(
                    "listen.udp {}: original_destination applies to TCP listeners only",
                    spec.address
                )));
            }
        }
        for g in &self.gateway {
            g.validate()?;
        }
        Ok(())
    }
}

fn d_gateway_header_timeout() -> u64 {
    5_000
}
fn d_gateway_header_bytes() -> usize {
    1_024
}

/// A listener for twin gateways (see [`crate::proxy`]). Every connection must start with a
/// PROXY protocol header (version 1 or 2) and come from a trusted peer; the stream after the
/// header is served like a catch-all connection from the header's source to its destination,
/// unless `datagrams` is set.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct GatewayListen {
    pub address: SocketAddr,
    /// Peers allowed to connect (the gateways' addresses as seen here). Required: a header
    /// from anyone else would let them choose the identity events are attributed to.
    pub trusted_peers: Vec<Cidr>,
    /// Time allowed for the header.
    #[serde(default = "d_gateway_header_timeout")]
    pub header_timeout_ms: u64,
    /// Largest header accepted, TLVs included.
    #[serde(default = "d_gateway_header_bytes")]
    pub max_header_bytes: usize,
    /// The connections here carry the twin's relayed UDP datagrams (see
    /// [`crate::datagram`]), not a relayed TCP stream. The header's source is the twin.
    #[serde(default)]
    pub datagrams: bool,
}

impl GatewayListen {
    fn validate(&self) -> Result<(), ConfigError> {
        if self.trusted_peers.is_empty() {
            return Err(ConfigError::new(format!(
                "listen.gateway {}: trusted_peers must name the gateways' addresses",
                self.address
            )));
        }
        if self.header_timeout_ms == 0 || !(16..=65_551).contains(&self.max_header_bytes) {
            return Err(ConfigError::new(format!(
                "listen.gateway {}: header_timeout_ms must be > 0 and max_header_bytes in 16..=65551",
                self.address
            )));
        }
        Ok(())
    }

    /// Whether `peer` may relay connections here. A mapped address is the IPv4 peer it
    /// names; an address that merely embeds one (NAT64, 6to4, Teredo, compatible) is another
    /// host and is not read as that IPv4 address, which would widen the list.
    pub fn trusts(&self, peer: IpAddr) -> bool {
        let peer = match peer {
            IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(peer),
            v4 => v4,
        };
        self.trusted_peers.iter().any(|c| c.contains(peer))
    }
}

/// One address and the ports to bind on it.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ListenSpec {
    pub address: IpAddr,
    pub ports: Vec<PortRange>,
    /// How TCP listeners learn the original destination of redirected connections.
    #[serde(default)]
    pub original_destination: OriginalDestination,
}

/// What a catch-all TCP port does.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct TcpConfig {
    /// How long to wait for the client's first bytes before assuming a server-first
    /// protocol.
    pub sniff_timeout_ms: u64,
    /// Bytes examined to classify a client-first protocol.
    pub sniff_max_bytes: usize,
    /// First rule whose ports contain the destination port wins.
    pub rules: Vec<PortRule>,
    /// Behaviour of ports no rule matches.
    pub default_behaviour: PortBehaviour,
}

impl Default for TcpConfig {
    fn default() -> Self {
        Self {
            sniff_timeout_ms: 1_500,
            sniff_max_bytes: 64,
            rules: Vec::new(),
            default_behaviour: PortBehaviour::default(),
        }
    }
}

impl TcpConfig {
    /// Validates the line-protocol profiles.
    pub fn validate(&self) -> Result<(), ConfigError> {
        if let Some(l) = &self.default_behaviour.lines {
            l.validate("tcp.default_behaviour")?;
        }
        for (i, r) in self.rules.iter().enumerate() {
            if let Some(l) = &r.behaviour.lines {
                l.validate(&format!("tcp.rules[{i}]"))?;
            }
        }
        Ok(())
    }

    /// Behaviour for destination port `port`.
    pub fn behaviour_for(&self, port: u16) -> &PortBehaviour {
        self.rules
            .iter()
            .find(|r| r.ports.iter().any(|p| p.contains(port)))
            .map(|r| &r.behaviour)
            .unwrap_or(&self.default_behaviour)
    }
}

/// Ports and their behaviour.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PortRule {
    pub ports: Vec<PortRange>,
    #[serde(flatten)]
    pub behaviour: PortBehaviour,
}

/// Service run when the client stays silent (server-first protocols).
#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum IdleService {
    /// Send the configured banner (if any) and record whatever arrives.
    #[default]
    Generic,
    /// Run the SMTP sink (sends its greeting).
    Smtp,
}

/// Behaviour of a port.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct PortBehaviour {
    /// Service for silent clients.
    pub idle: IdleService,
    /// Start the idle service immediately instead of sniffing first.
    pub server_first: bool,
    /// Banner sent by the generic service.
    pub banner: Option<Payload>,
    /// Label recorded for generic traffic on this port (for example `irc`).
    pub label: Option<String>,
    /// Serve DNS over TCP (RFC 7766 framing) on this port, whatever the first bytes look
    /// like; when the client opens with a TLS ClientHello the sink CA terminates it first,
    /// which makes the port a DNS-over-TLS (RFC 7858) service. Typical ports: 53 (for TCP
    /// redirected by a twin gateway) and 853.
    pub dns: bool,
    /// Answer a line protocol (IRC and similar) from this profile instead of only recording.
    /// With `greet_after_first_line` the port sniffs first, so TLS is terminated (when the
    /// sink CA is enabled) before the profile runs.
    pub lines: Option<crate::lines::LineProfile>,
}

/// Resource limits. All are hard caps applied to hostile input.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Limits {
    /// Concurrent TCP connections across all listeners; extra connections are closed.
    pub max_connections: usize,
    /// A connection with no inbound byte for this long is closed.
    pub idle_timeout_ms: u64,
    /// Hard cap on a connection's lifetime.
    pub max_connection_ms: u64,
    /// Bytes of raw generic traffic kept per connection (the rest is counted only).
    pub max_record_bytes: usize,
    /// Length of printable previews in events.
    pub preview_bytes: usize,
    /// Maximum sockets bound by one instance.
    pub max_listeners: usize,
    /// How long `shutdown` waits for connections before abandoning them.
    pub shutdown_grace_ms: u64,
    /// Bytes buffered to capture a TLS ClientHello.
    pub max_client_hello_bytes: usize,
    /// Queries answered on one DNS-over-TCP connection.
    pub dns_tcp_max_queries: u32,
    /// Largest datagram read by UDP listeners.
    pub max_udp_datagram: usize,
    /// Nested dispatch depth (TLS inside an HTTP CONNECT tunnel counts as two).
    pub max_dispatch_depth: u8,
    /// Events per second per UDP listener (and for capacity refusals); the excess is counted
    /// and reported on the next admitted event.
    pub max_udp_events_per_sec: u32,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_connections: 1_024,
            idle_timeout_ms: 30_000,
            max_connection_ms: 300_000,
            max_record_bytes: 1 << 20,
            preview_bytes: 256,
            max_listeners: 4_096,
            shutdown_grace_ms: 5_000,
            max_client_hello_bytes: 64 * 1024,
            dns_tcp_max_queries: 100,
            max_udp_datagram: 65_535,
            max_dispatch_depth: 3,
            max_udp_events_per_sec: 1_000,
        }
    }
}

impl Limits {
    fn validate(&self) -> Result<(), ConfigError> {
        if self.max_connections == 0 {
            return Err(ConfigError::new("limits.max_connections must be > 0"));
        }
        if self.max_udp_events_per_sec == 0 {
            return Err(ConfigError::new(
                "limits.max_udp_events_per_sec must be > 0 (zero would record nothing)",
            ));
        }
        if self.idle_timeout_ms == 0 || self.max_connection_ms == 0 {
            return Err(ConfigError::new("limits: timeouts must be > 0"));
        }
        if self.max_udp_datagram == 0 || self.max_udp_datagram > 65_535 {
            return Err(ConfigError::new(
                "limits.max_udp_datagram must be in 1..=65535",
            ));
        }
        if self.max_client_hello_bytes < 512 {
            return Err(ConfigError::new(
                "limits.max_client_hello_bytes must be >= 512",
            ));
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------------------------
// Value types
// ---------------------------------------------------------------------------------------------

/// An inclusive port range, written `"80"`, `80`, or `"8000-8099"`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct PortRange {
    pub first: u16,
    pub last: u16,
}

impl PortRange {
    /// A single port.
    pub const fn single(port: u16) -> Self {
        Self {
            first: port,
            last: port,
        }
    }

    /// Whether `port` is inside the range.
    pub fn contains(&self, port: u16) -> bool {
        (self.first..=self.last).contains(&port)
    }

    /// Number of ports in the range.
    pub fn len(&self) -> usize {
        usize::from(self.last)
            .saturating_sub(usize::from(self.first))
            .saturating_add(1)
    }

    /// Never true; ranges hold at least one port.
    pub fn is_empty(&self) -> bool {
        false
    }

    /// The ports of the range.
    pub fn iter(&self) -> impl Iterator<Item = u16> {
        self.first..=self.last
    }
}

impl FromStr for PortRange {
    type Err = ConfigError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let bad = || ConfigError::new(format!("bad port range {s:?}"));
        let (a, b) = match s.split_once('-') {
            Some((a, b)) => (a.trim(), b.trim()),
            None => (s.trim(), s.trim()),
        };
        let first: u16 = a.parse().map_err(|_| bad())?;
        let last: u16 = b.parse().map_err(|_| bad())?;
        if first > last {
            return Err(bad());
        }
        Ok(Self { first, last })
    }
}

impl fmt::Display for PortRange {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.first == self.last {
            write!(f, "{}", self.first)
        } else {
            write!(f, "{}-{}", self.first, self.last)
        }
    }
}

impl Serialize for PortRange {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for PortRange {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Repr {
            Num(u16),
            Text(String),
        }
        match Repr::deserialize(d)? {
            Repr::Num(n) => Ok(Self::single(n)),
            Repr::Text(t) => t.parse().map_err(serde::de::Error::custom),
        }
    }
}

/// An IPv4 or IPv6 network in CIDR notation (`10.0.0.0/8`, `fc00::/7`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Cidr {
    pub network: IpAddr,
    pub prefix: u8,
}

impl Cidr {
    /// Builds a CIDR block, masking host bits. `None` if the prefix is too long.
    pub fn new(addr: IpAddr, prefix: u8) -> Option<Self> {
        match addr {
            IpAddr::V4(v4) if prefix <= 32 => Some(Self {
                network: IpAddr::V4(Ipv4Addr::from(u32::from(v4) & mask32(prefix))),
                prefix,
            }),
            IpAddr::V6(v6) if prefix <= 128 => Some(Self {
                network: IpAddr::V6(Ipv6Addr::from(u128::from(v6) & mask128(prefix))),
                prefix,
            }),
            _ => None,
        }
    }

    /// Whether `ip` is inside the block (an IPv4 block never contains an IPv6 address).
    pub fn contains(&self, ip: IpAddr) -> bool {
        match (self.network, ip) {
            (IpAddr::V4(n), IpAddr::V4(a)) => u32::from(a) & mask32(self.prefix) == u32::from(n),
            (IpAddr::V6(n), IpAddr::V6(a)) => u128::from(a) & mask128(self.prefix) == u128::from(n),
            _ => false,
        }
    }

    /// Number of host-address bits.
    pub fn host_bits(&self) -> u8 {
        let width = if self.network.is_ipv4() { 32 } else { 128 };
        width - self.prefix.min(width)
    }
}

pub(crate) fn mask32(prefix: u8) -> u32 {
    if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - u32::from(prefix.min(32)))
    }
}

pub(crate) fn mask128(prefix: u8) -> u128 {
    if prefix == 0 {
        0
    } else {
        u128::MAX << (128 - u32::from(prefix.min(128)))
    }
}

impl FromStr for Cidr {
    type Err = ConfigError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let bad = || ConfigError::new(format!("bad CIDR {s:?}"));
        let (addr, prefix) = match s.split_once('/') {
            Some((a, p)) => {
                let addr: IpAddr = a.trim().parse().map_err(|_| bad())?;
                let prefix: u8 = p.trim().parse().map_err(|_| bad())?;
                (addr, prefix)
            }
            None => {
                let addr: IpAddr = s.trim().parse().map_err(|_| bad())?;
                (addr, if addr.is_ipv4() { 32 } else { 128 })
            }
        };
        Self::new(addr, prefix).ok_or_else(bad)
    }
}

impl fmt::Display for Cidr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.network, self.prefix)
    }
}

impl Serialize for Cidr {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for Cidr {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        String::deserialize(d)?
            .parse()
            .map_err(serde::de::Error::custom)
    }
}

/// A domain-name pattern: `example.com` matches that name exactly; `*.example.com` matches
/// `example.com` and every name below it. Matching ignores ASCII case and a trailing dot.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct NamePattern {
    suffix: String,
    subdomains: bool,
}

impl NamePattern {
    /// Parses a pattern.
    pub fn parse(s: &str) -> Self {
        let s = s.trim().trim_end_matches('.').to_ascii_lowercase();
        match s.strip_prefix("*.") {
            Some(rest) => Self {
                suffix: rest.to_owned(),
                subdomains: true,
            },
            None => Self {
                suffix: s,
                subdomains: false,
            },
        }
    }

    /// Whether `name` matches.
    pub fn matches(&self, name: &str) -> bool {
        let name = name.trim_end_matches('.');
        if name.eq_ignore_ascii_case(&self.suffix) {
            return true;
        }
        if !self.subdomains || name.len() <= self.suffix.len() {
            return false;
        }
        let split = name.len() - self.suffix.len();
        name.is_char_boundary(split)
            && name
                .get(split..)
                .is_some_and(|tail| tail.eq_ignore_ascii_case(&self.suffix))
            && name.as_bytes().get(split.wrapping_sub(1)) == Some(&b'.')
    }
}

impl fmt::Display for NamePattern {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.subdomains {
            write!(f, "*.{}", self.suffix)
        } else {
            f.write_str(&self.suffix)
        }
    }
}

impl Serialize for NamePattern {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for NamePattern {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        Ok(Self::parse(&String::deserialize(d)?))
    }
}

/// Bytes given in configuration: plain text, `{ base64: "..." }` or `{ hex: "..." }`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum Payload {
    Text(String),
    Base64 { base64: String },
    Hex { hex: String },
}

impl Default for Payload {
    fn default() -> Self {
        Self::Text(String::new())
    }
}

impl Payload {
    /// The bytes. Invalid encodings are reported by [`Payload::check`] at validation time and
    /// yield an empty body here.
    pub fn bytes(&self) -> Bytes {
        match self {
            Self::Text(t) => Bytes::copy_from_slice(t.as_bytes()),
            Self::Base64 { base64 } => STANDARD
                .decode(base64.as_bytes())
                .map(Bytes::from)
                .unwrap_or_default(),
            Self::Hex { hex } => hex::decode(hex).map(Bytes::from).unwrap_or_default(),
        }
    }

    /// Validates the encoding.
    pub fn check(&self, what: &str) -> Result<(), ConfigError> {
        let ok = match self {
            Self::Text(_) => true,
            Self::Base64 { base64 } => STANDARD.decode(base64.as_bytes()).is_ok(),
            Self::Hex { hex } => hex::decode(hex).is_ok(),
        };
        if ok {
            Ok(())
        } else {
            Err(ConfigError::new(format!("{what}: payload is not valid")))
        }
    }
}

/// A response header given in configuration.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HeaderSpec {
    pub name: String,
    pub value: String,
}

impl HeaderSpec {
    pub(crate) fn check(&self, what: &str) -> Result<(), ConfigError> {
        let bad_name =
            self.name.is_empty() || !self.name.bytes().all(|b| b.is_ascii_graphic() && b != b':');
        let bad_value = self.value.bytes().any(|b| b == b'\r' || b == b'\n');
        if bad_name || bad_value {
            Err(ConfigError::new(format!(
                "{what}: invalid header {:?}",
                self.name
            )))
        } else {
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_allow_list_is_not_opened_by_an_address_that_embeds_a_trusted_one() {
        let listen = GatewayListen {
            address: "127.0.0.1:0".parse().unwrap(),
            trusted_peers: vec!["10.0.0.0/8".parse().unwrap()],
            header_timeout_ms: 1_000,
            max_header_bytes: 1_024,
            datagrams: false,
        };
        assert!(listen.trusts("10.1.2.3".parse().unwrap()));
        assert!(listen.trusts("::ffff:10.1.2.3".parse().unwrap()));
        for other in [
            "64:ff9b::10.1.2.3",
            "2002:a01:203::1",
            "::10.1.2.3",
            "2001:0:a01:203::1",
        ] {
            assert!(!listen.trusts(other.parse().unwrap()), "{other}");
        }
    }

    #[test]
    fn port_ranges_parse() {
        assert_eq!("80".parse::<PortRange>().unwrap(), PortRange::single(80));
        let r: PortRange = "1000-1009".parse().unwrap();
        assert_eq!(r.len(), 10);
        assert!(r.contains(1005) && !r.contains(1010));
        assert!("9-1".parse::<PortRange>().is_err());
        assert!("x".parse::<PortRange>().is_err());
        let full: PortRange = "0-65535".parse().unwrap();
        assert_eq!(full.len(), 65_536);
    }

    #[test]
    fn cidr_parse_and_contains() {
        let c: Cidr = "10.1.2.3/8".parse().unwrap();
        assert_eq!(c.to_string(), "10.0.0.0/8");
        assert!(c.contains("10.200.0.1".parse().unwrap()));
        assert!(!c.contains("11.0.0.1".parse().unwrap()));
        assert!(!c.contains("::1".parse().unwrap()));
        let v6: Cidr = "fc00::/7".parse().unwrap();
        assert!(v6.contains("fd12::1".parse().unwrap()));
        assert!("1.2.3.4/33".parse::<Cidr>().is_err());
        let zero: Cidr = "0.0.0.0/0".parse().unwrap();
        assert!(zero.contains("8.8.8.8".parse().unwrap()));
        assert_eq!(zero.host_bits(), 32);
    }

    #[test]
    fn name_patterns() {
        let exact = NamePattern::parse("Example.com.");
        assert!(exact.matches("example.COM"));
        assert!(!exact.matches("a.example.com"));
        let wild = NamePattern::parse("*.example.com");
        assert!(wild.matches("example.com"));
        assert!(wild.matches("a.b.EXAMPLE.com."));
        assert!(!wild.matches("badexample.com"));
        assert!(!wild.matches("com"));
    }

    #[test]
    fn payload_forms() {
        assert_eq!(Payload::Text("hi".into()).bytes().as_ref(), b"hi");
        let b = Payload::Base64 {
            base64: "aGk=".into(),
        };
        assert_eq!(b.bytes().as_ref(), b"hi");
        let h = Payload::Hex { hex: "6869".into() };
        assert_eq!(h.bytes().as_ref(), b"hi");
        assert!(Payload::Hex { hex: "zz".into() }.check("x").is_err());
    }

    #[test]
    fn header_spec_rejects_injection() {
        let h = HeaderSpec {
            name: "X".into(),
            value: "a\r\nSet-Cookie: x".into(),
        };
        assert!(h.check("t").is_err());
    }
}
