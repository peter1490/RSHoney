//! Typed telemetry. Every outbound attempt by a twin produces a [`Verdict`]; richer events
//! carry the raw material analysts and fingerprinting need (full HTTP request heads, TLS
//! ClientHello records, credentials, client banners, fetch hops, anomalies).

use std::net::SocketAddr;

use rsh_base::{CapturedCredential, Transport};
use serde::{Deserialize, Serialize};

use crate::util::serde_b64;

/// Which decoy and session a twin's traffic belongs to.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct SessionTag {
    pub decoy_id: String,
    pub session_id: String,
    /// The twin that had the address when the tag was taken: what tells one twin's traffic
    /// from that of the next one at the same address.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub twin_id: Option<String>,
}

/// Application protocol as classified by the fake internet.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Protocol {
    Dns,
    Http,
    Tls,
    Smtp,
    Ntp,
    Irc,
    Ssh,
    Generic,
    Udp,
    Fetch,
}

impl Protocol {
    /// Lower-case name.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Dns => "dns",
            Self::Http => "http",
            Self::Tls => "tls",
            Self::Smtp => "smtp",
            Self::Ntp => "ntp",
            Self::Irc => "irc",
            Self::Ssh => "ssh",
            Self::Generic => "generic",
            Self::Udp => "udp",
            Self::Fetch => "fetch",
        }
    }
}

/// Where an event happened: who (the twin), to what, when.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EventContext {
    /// Wall-clock time from `Env`, milliseconds since the Unix epoch.
    pub time_unix_ms: u64,
    /// Identifier of the connection or datagram exchange, unique per instance.
    pub conn_id: u64,
    pub transport: Transport,
    /// The twin (source) address.
    pub client: SocketAddr,
    /// The sink address and port the twin actually reached.
    pub destination: SocketAddr,
    /// The name the twin was trying to reach: TLS SNI, HTTP `Host`, `CONNECT` target, or the
    /// name the DNS sinkhole handed this destination address out for.
    pub destination_name: Option<String>,
    /// The logical destination port (differs from `destination` inside a `CONNECT` tunnel).
    pub destination_port: u16,
    /// Decoy and session, when the twin address is known to the session directory.
    pub session: Option<SessionTag>,
    /// Whether the traffic was inside TLS terminated by the sink CA.
    pub tls: bool,
    /// The twin gateway that relayed the connection (the unique-id of its PROXY header),
    /// when it arrived on a gateway listener.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gateway: Option<String>,
}

/// What the fake internet did with an attempt.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum Answer {
    /// Answered with fabricated data (sink address, generic page, accepted mail…).
    Sinkholed,
    /// DNS name answered as non-existent by policy.
    NxDomain,
    /// Content retrieved from the real internet through the fetch proxy and served.
    Fetched {
        url: String,
        final_url: String,
        status: u16,
        sha256: String,
        size: u64,
    },
    /// Refused or dropped (malformed, over a limit, unsupported).
    Refused { reason: String },
    /// Bytes were recorded; nothing meaningful was answered.
    Recorded,
}

/// Size, hash and preview of a payload.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PayloadSummary {
    /// Total bytes seen.
    pub size: u64,
    /// SHA-256 of the kept bytes (all of them unless `truncated`).
    pub sha256: String,
    /// Printable preview of the first bytes.
    pub preview: String,
    /// The payload exceeded the recording limit; only the first bytes were kept.
    pub truncated: bool,
}

/// SMTP envelope of an accepted message.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MailEnvelope {
    pub helo: Option<String>,
    pub mail_from: String,
    pub rcpt_to: Vec<String>,
    /// Message size in bytes after dot-unstuffing.
    pub size: u64,
    /// SHA-256 of the stored message.
    pub sha256: String,
    /// Queue identifier given to the client.
    pub queue_id: String,
    /// The message travelled over STARTTLS or implicit TLS.
    pub tls: bool,
    /// User name of a successful `AUTH`, if any.
    pub auth_user: Option<String>,
}

/// DNS specifics of a verdict.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsDetail {
    pub id: u16,
    /// Query name, presentation format with `\DDD` escapes, case preserved.
    pub qname: String,
    pub qtype: u16,
    pub qtype_name: String,
    pub qclass: u16,
    /// Response code sent (`NOERROR`, `NXDOMAIN`…), or `DROPPED`.
    pub rcode: String,
    /// Answer records in presentation form.
    pub answers: Vec<String>,
}

/// The analyst-facing record of one outbound attempt.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Verdict {
    pub ctx: EventContext,
    pub protocol: Protocol,
    /// One-line description: `A evil.example`, `GET evil.example/stage2.bin`, `MAIL 2 rcpt`…
    pub summary: String,
    pub answer: Answer,
    /// Bytes received from the twin.
    pub bytes_in: u64,
    /// Bytes sent to the twin.
    pub bytes_out: u64,
    pub payload: Option<PayloadSummary>,
    pub mail: Option<MailEnvelope>,
    pub dns: Option<DnsDetail>,
    /// Free-form remarks (fetch refusal reason, TLS failure, limit hit…).
    pub notes: Vec<String>,
}

/// One HTTP request exactly as received.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HttpRequestRecord {
    pub method: String,
    pub target: String,
    /// `0` for HTTP/1.0, `1` for HTTP/1.1.
    pub version: Option<u8>,
    pub host: Option<String>,
    /// Header names and values, lossy UTF-8, in order.
    pub headers: Vec<(String, String)>,
    /// The raw request head, byte for byte.
    #[serde(with = "serde_b64")]
    pub head_raw: Vec<u8>,
    pub body: Option<PayloadSummary>,
    /// Set when the request could not be parsed; `head_raw` holds what arrived.
    pub malformed: Option<String>,
}

/// Kinds of protocol anomaly.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AnomalyKind {
    /// Input that violates the protocol.
    Malformed,
    /// A configured limit was reached.
    LimitExceeded,
    /// The TLS handshake failed.
    TlsHandshakeFailed,
    /// Data pipelined before a STARTTLS upgrade (command injection attempt).
    PlaintextAfterStarttls,
    /// A connection was refused because the instance is at capacity.
    Capacity,
    /// A request that could be used for reflection or amplification (NTP control modes…).
    ReflectionProbe,
    /// The artifact sink failed to store an object.
    ArtifactStoreFailed,
}

/// One hop of a fetch.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FetchHop {
    pub url: String,
    /// What the resolver answered (at most 16), recorded even when the hop was refused.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub resolved: Vec<std::net::IpAddr>,
    /// Address actually connected to, after the forbidden-address check (the address asked of
    /// the proxy when there is one; `None` when the proxy resolves the name).
    pub connected: Option<SocketAddr>,
    /// The `CONNECT` proxy the hop went through.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub via: Option<SocketAddr>,
    pub status: Option<u16>,
    pub error: Option<String>,
}

/// Full record of one fetch-proxy attempt.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FetchRecord {
    pub ctx: EventContext,
    pub requested_url: String,
    pub hops: Vec<FetchHop>,
    /// `Fetched` or `Refused`.
    pub answer: Answer,
    pub content_type: Option<String>,
    pub elapsed_ms: u64,
    /// Answered from the response cache (no hop; nothing left the fake internet).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub cached: bool,
    /// The policy that governed the fetch (a decoy's own, or the strictest fallback).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy: Option<crate::fetch::PolicyScope>,
}

/// Everything the fake internet reports.
// Events are built once and moved to the observer; boxing the verdict would only complicate
// every producer and consumer.
#[allow(clippy::large_enum_variant)]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum FakeNetEvent {
    /// One outbound attempt and what was answered.
    Verdict(Verdict),
    /// A complete HTTP request head (and body summary).
    HttpRequest {
        ctx: EventContext,
        request: HttpRequestRecord,
    },
    /// The raw TLS records carrying the ClientHello, for JA3/JA4 fingerprinting.
    ClientHello {
        ctx: EventContext,
        sni: Option<String>,
        alpn: Vec<String>,
        #[serde(with = "serde_b64")]
        records: Vec<u8>,
        /// The ClientHello did not fit in the capture limit or the client stopped sending.
        incomplete: bool,
    },
    /// First bytes a client sent on a client-first protocol (SSH banner, IRC registration…).
    ClientBanner {
        ctx: EventContext,
        protocol: Protocol,
        #[serde(with = "serde_b64")]
        bytes: Vec<u8>,
    },
    /// A credential presented to a sink service.
    Credential {
        ctx: EventContext,
        service: String,
        credential: CapturedCredential,
    },
    /// A protocol anomaly.
    Anomaly {
        ctx: EventContext,
        protocol: Protocol,
        kind: AnomalyKind,
        detail: String,
    },
    /// A fetch-proxy attempt with its hops.
    Fetch(FetchRecord),
}

impl FakeNetEvent {
    /// The verdict, if this event is one.
    pub fn as_verdict(&self) -> Option<&Verdict> {
        match self {
            Self::Verdict(v) => Some(v),
            _ => None,
        }
    }

    /// The event context.
    pub fn ctx(&self) -> &EventContext {
        match self {
            Self::Verdict(v) => &v.ctx,
            Self::Fetch(f) => &f.ctx,
            Self::HttpRequest { ctx, .. }
            | Self::ClientHello { ctx, .. }
            | Self::ClientBanner { ctx, .. }
            | Self::Credential { ctx, .. }
            | Self::Anomaly { ctx, .. } => ctx,
        }
    }
}
