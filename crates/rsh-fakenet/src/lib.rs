//! `rsh-fakenet` — the fake internet every sandboxed twin talks to instead of the real one,
//! and the single policy-controlled path by which a second-stage payload may be retrieved
//! from the real internet.
//!
//! Containment is the purpose: malware in a twin must believe it has connectivity while
//! nothing it sends reaches a third party, and everything it tries is recorded.
//!
//! * [`dns`] — DNS sinkhole (sans-IO responder, served over UDP and TCP); answers from policy,
//!   never recurses. Optional per-name sink addresses reveal which name a raw TCP connection
//!   was aimed at.
//! * Catch-all TCP ([`FakeNet`]): sniffs the first bytes and dispatches to HTTP ([`http`]),
//!   TLS terminated with on-the-fly certificates from a sink CA ([`tls`], then sniffs again
//!   inside), an SMTP sink ([`smtp`], never relays), answers for IRC and similar line
//!   protocols from a configured profile ([`lines`]), DNS over TCP and DNS over TLS on ports
//!   marked `dns`, or a generic recorder with optional banner. HTTP answers HTTP/1.x and
//!   HTTP/2, and DNS over HTTPS on the configured paths. `CONNECT` tunnels are followed.
//! * UDP catch-all records datagrams; [`ntp`] answers client-mode NTP so clocks look sane.
//! * [`fetch`] — the fetch proxy: default deny; hard egress rules (no private, loopback,
//!   link-local, multicast, carrier-NAT or metadata address, checked on the resolved address
//!   for every hop) that policy cannot relax.
//! * [`events`] — the [`Verdict`] log and typed events through [`FakeNetObserver`].
//! * [`proxy`] and [`transparent`] — how redirected twin traffic arrives: PROXY protocol
//!   headers from twin gateways, and the original destination of connections redirected by
//!   netfilter (`SO_ORIGINAL_DST`) or `TPROXY` on Linux.
//!
//! This crate is a service: it binds the sockets its configuration names. It is the one
//! exception to the "engines never listen" rule.
#![forbid(unsafe_code)]

pub mod config;
pub mod datagram;
pub mod dns;
pub mod events;
pub mod fetch;
mod generic;
pub mod http;
pub mod io;
pub mod lines;
pub mod ntp;
pub mod proxy;
mod server;
pub mod sinks;
pub mod smtp;
pub mod sniff;
pub mod tls;
pub mod transparent;
pub mod util;

pub use config::{
    Cidr, ConfigError, FakeNetConfig, GatewayListen, HeaderSpec, IdleService, Limits, ListenConfig,
    ListenSpec, NamePattern, OriginalDestination, Payload, PortBehaviour, PortRange, PortRule,
    TcpConfig,
};
pub use dns::{DnsOutcome, DnsPolicy, DnsResponder, SinkAddressing};
pub use events::{
    AnomalyKind, Answer, EventContext, FakeNetEvent, FetchHop, FetchRecord, HttpRequestRecord,
    MailEnvelope, PayloadSummary, Protocol, SessionTag, Verdict,
};
pub use fetch::cache::FetchCacheConfig;
pub use fetch::{
    ConnectProxy, Dialer, DirectDialer, FetchOutcome, FetchPolicy, FetchProxy, FetchRefusal,
    FetchRequest, FetchUpstream, FetchedObject, MAX_DECOY_POLICIES, PolicyScope, Resolution,
    Resolver, Selector, StaticResolver, SystemResolver,
};
pub use http::{DohSettings, H2Settings};
pub use lines::{Capture, LineCredential, LineProfile, LineRule};
pub use server::{BoundAddrs, FakeNet, FakeNetDeps, FakeNetHandle, ShutdownReport, StartError};
pub use sinks::{
    Artifact, ArtifactError, ArtifactKind, ArtifactSink, ChannelObserver, DiscardArtifacts,
    FakeNetObserver, MemoryArtifacts, MemoryObserver, NullObserver, SessionDirectory,
    StaticSessions,
};
pub use tls::{CaSource, SinkCa, SinkTls, TlsConfig};
