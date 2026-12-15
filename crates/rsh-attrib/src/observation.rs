//! The input: what a decoy observed in one transaction.
//!
//! Integration code fills an [`Observation`] from the platform's events. Every field is
//! optional or empty by default, so a caller fills only what its protocol has.

use std::collections::BTreeMap;
use std::net::IpAddr;

use rsh_base::CapturedCredential;
use serde::{Deserialize, Serialize};

use crate::ids::IdsAlert;
use crate::stage::Stage;

/// One decoded transaction (an HTTP request and response, an SSH authentication, a CLI
/// command…) plus the context needed to attribute it.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Observation {
    /// Protocol, lower case: `http`, `ssh`, `smb`, `smtp`, `telnet`…
    pub protocol: String,
    /// Session the transaction belongs to.
    pub session_id: Option<String>,
    /// When the transaction happened, milliseconds since the Unix epoch.
    pub ts_ms: u64,
    /// HTTP request and response, when the protocol is HTTP.
    pub http: Option<HttpObservation>,
    /// Command lines (CLI, shell, SMTP verbs, Redis commands…), as UTF-8 (lossy is fine;
    /// byte-exact matching uses [`Observation::payload`]).
    pub commands: Vec<String>,
    /// Banners or version strings the client sent (an SSH client identification string…).
    pub banners: Vec<String>,
    /// Credentials attempted in this transaction.
    pub credentials: Vec<CapturedCredential>,
    /// Raw application payload bytes of a non-HTTP transaction.
    pub payload: Vec<u8>,
    /// Network facts about the connection.
    pub connection: ConnectionFacts,
    /// Client fingerprints already computed, by name: `ja3`, `ja4`, `hassh`, `http2`,
    /// `header_order`… The names are the caller's; signatures refer to them as
    /// `fingerprint.<name>`.
    pub fingerprints: BTreeMap<String, String>,
    /// The decoy that answered.
    pub decoy: DecoyFacts,
    /// Route annotations the decoy attached: which vuln pack route answered, at which stage.
    pub annotations: Vec<RouteAnnotation>,
    /// Intrusion-detection alerts already associated with this transaction (see
    /// [`crate::IdsAlertIndex`]).
    pub ids_alerts: Vec<IdsAlert>,
    /// Earlier observations of the same session, oldest first, for multi-step signatures and
    /// tool sequence indicators when the caller does not keep a [`crate::SessionState`].
    /// Their own `prior` lists are ignored.
    pub prior: Vec<Observation>,
}

/// An HTTP transaction.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct HttpObservation {
    /// Request method as received.
    pub method: String,
    /// Raw request target as received (path and query, possibly absolute-form), lossless.
    pub target: Vec<u8>,
    /// Decoded path variants (for example the path as the emulated product decodes it).
    /// The raw path (target up to `?`) is always considered too.
    pub path_variants: Vec<String>,
    /// Decoded query variants. The raw query (target after `?`) is always considered too.
    pub query_variants: Vec<String>,
    /// Request headers in received order, original casing.
    pub headers: Vec<HttpHeader>,
    /// The first bytes of the request body (the caller bounds the length).
    pub body_prefix: Vec<u8>,
    /// Full body length, when known.
    pub body_len: Option<u64>,
    /// SHA-256 of the full body, lower-case hex, when known.
    pub body_sha256: Option<String>,
    /// Response status the decoy returned.
    pub status: Option<u16>,
    /// Protocol version as received (`HTTP/1.1`, `HTTP/2`…).
    pub version: Option<String>,
}

/// One request header.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HttpHeader {
    /// Name with original casing.
    pub name: String,
    /// Raw value bytes.
    pub value: Vec<u8>,
}

impl HttpHeader {
    /// Convenience constructor.
    pub fn new(name: impl Into<String>, value: impl Into<Vec<u8>>) -> Self {
        Self {
            name: name.into(),
            value: value.into(),
        }
    }
}

/// Network facts about the connection the transaction arrived on.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ConnectionFacts {
    /// Remote (attacker) address.
    pub src_ip: Option<IpAddr>,
    /// Remote port.
    pub src_port: Option<u16>,
    /// Decoy address.
    pub dst_ip: Option<IpAddr>,
    /// Decoy port.
    pub dst_port: Option<u16>,
    /// `tcp` or `udp`.
    pub transport: Option<String>,
    /// Whether the transaction was carried in TLS.
    pub tls: Option<bool>,
    /// TLS server name indication.
    pub sni: Option<String>,
    /// Negotiated application protocol.
    pub alpn: Option<String>,
}

impl ConnectionFacts {
    /// Builds the facts from the platform's connection descriptor.
    pub fn from_conn_info(conn: &rsh_base::ConnInfo) -> Self {
        Self {
            src_ip: Some(conn.peer.ip()),
            src_port: Some(conn.peer.port()),
            dst_ip: Some(conn.local.ip()),
            dst_port: Some(conn.local.port()),
            transport: Some(
                match conn.transport {
                    rsh_base::Transport::Tcp => "tcp",
                    rsh_base::Transport::Udp => "udp",
                }
                .to_owned(),
            ),
            tls: Some(conn.tls.is_some()),
            sni: conn.tls.as_ref().and_then(|t| t.sni.clone()),
            alpn: conn.tls.as_ref().and_then(|t| t.alpn.clone()),
        }
    }
}

/// The decoy that answered.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct DecoyFacts {
    /// Decoy identifier.
    pub id: Option<String>,
    /// Persona identifier.
    pub persona: Option<String>,
    /// Product the decoy presents (free text; compared case-insensitively with attributed
    /// products).
    pub product: Option<String>,
    /// Product version the decoy presents.
    pub version: Option<String>,
}

/// An annotation the decoy attached to the route that answered.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct RouteAnnotation {
    /// Identifier of the vuln pack whose route answered, if any.
    pub pack: Option<String>,
    /// Route name inside the persona or pack.
    pub route: Option<String>,
    /// Stage the pack declares for this route.
    pub stage: Option<Stage>,
}
