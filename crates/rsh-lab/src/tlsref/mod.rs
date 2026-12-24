//! The TLS behaviour of a server, observed from outside: which versions, suites, groups and
//! signature schemes it takes and in what order, what its ServerHello and
//! EncryptedExtensions carry, how it answers ALPN, server names and broken input, its session
//! tickets and whether it resumes, and the certificates it shows. [`compile`] turns an
//! observation into an `rsh-tls` persona; [`compare`] lists where two observations differ.
//!
//! What is not observed is listed in `unknown` with the reason, never filled in.

pub mod certificate;
pub mod compile;
mod compile_strict;
mod established;
mod extras;
mod full;
#[cfg(test)]
mod observer_tests;
#[cfg(test)]
mod replay_tests;
mod strict;
mod wire;

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use indexmap::IndexMap;
use ring::{agreement, rand::SystemRandom};
use rsh_base::Env;
use rsh_tls::codes::{CipherSuite, NamedGroup, SignatureScheme};
use rsh_tls::describe::ServerHelloSummary;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::error::LabError;
pub use extras::{JarmSeen, Patience, Timeouts};
use full::{Client, Handshake};
pub use strict::Strict;
pub use wire::Reply;
pub(crate) use wire::flight_shape;
use wire::{Exchange, Flight, Hello, Waits, alpn_body, list16, sni_body, vec16};

/// Schema of [`TlsObservation`].
pub const OBSERVATION_SCHEMA: &str = "rsh-lab/tls-observation@1";

/// A name no server is configured for (RFC 6761).
const UNKNOWN_NAME: &str = "unknown.invalid";
/// An ALPN protocol no server knows.
const UNKNOWN_PROTOCOL: &str = "x-rsh-lab";

/// Code points offered when asking for the server's cipher suites (the IANA registry's
/// numbers; which of them a server takes is what is observed).
const TLS13_SUITES: &[u16] = &[0x1301, 0x1302, 0x1303, 0x1304, 0x1305];
const LEGACY_SUITES: &[u16] = &[
    0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc009, 0xc013, 0xc00a, 0xc014, 0xc023, 0xc027,
    0xc024, 0xc028, 0xc008, 0xc012, 0xc007, 0xc011, 0xc0ac, 0xc0ad, 0xc0ae, 0xc0af, 0x009e, 0x009f,
    0xccaa, 0x0033, 0x0039, 0x0067, 0x006b, 0x0016, 0xc09e, 0xc09f, 0x009c, 0x009d, 0x002f, 0x0035,
    0x003c, 0x003d, 0x000a, 0x0005, 0x0004, 0xc09c, 0xc09d, 0x0041, 0x0084, 0x0096, 0xc050, 0xc051,
    0xc05c, 0xc05d, 0xc060, 0xc061, 0xc072, 0xc073, 0xc076, 0xc077, 0x0045, 0x0088, 0x00ba, 0x00be,
    0x00c0, 0x00c4, 0xc052, 0xc053, 0xc0a0, 0xc0a1, 0xc0a2, 0xc0a3,
    // Anonymous (no certificate) suites, after the others so that a server which follows the
    // client's order is asked for them last.
    0x001b, 0x0034, 0x003a, 0x0046, 0x0089, 0x006c, 0x006d, 0x00a6, 0x00a7, 0x00bf, 0x00c5, 0xc017,
    0xc018, 0xc019,
];
const MAX_FRAGMENT_LENGTH: u16 = 1;
/// How long after a full TLS 1.3 handshake the session is resumed.
const LIFETIME_SHOWS_AFTER: Duration = Duration::from_millis(2100);
/// The suites of [`LEGACY_SUITES`] that encrypt in CBC mode.
const CBC_SUITES: &[u16] = &[
    0xc009, 0xc013, 0xc00a, 0xc014, 0xc023, 0xc027, 0xc024, 0xc028, 0xc008, 0xc012, 0x0033, 0x0039,
    0x0067, 0x006b, 0x0016, 0x002f, 0x0035, 0x003c, 0x003d, 0x000a, 0x0041, 0x0084, 0x0096, 0xc072,
    0xc073, 0xc076, 0xc077, 0x0045, 0x0088, 0x00ba, 0x00be, 0x00c0, 0x00c4,
];
/// Anonymous finite-field suites by the strength of their cipher.
const ANONYMOUS_DHE: &[(u16, &[u16])] = &[
    (112, &[0x001b]),
    (128, &[0x0034, 0x006c, 0x00a6, 0x0046, 0x00bf]),
    (256, &[0x003a, 0x006d, 0x00a7, 0x0089, 0x00c5]),
];
const GROUPS: &[u16] = &[
    0x001d, 0x0017, 0x0018, 0x0019, 0x001e, 0x0100, 0x0101, 0x0102, 0x0103, 0x0104, 0x11ec, 0x11eb,
    0x11ed,
];
const SCHEMES: &[u16] = &[
    0x0403, 0x0503, 0x0603, 0x0804, 0x0805, 0x0806, 0x0401, 0x0501, 0x0601, 0x0807, 0x0808, 0x0809,
    0x080a, 0x080b, 0x0203, 0x0201, 0x0303, 0x0301,
];

/// The plaintext exchange a protocol needs before the TLS handshake.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StartTls {
    /// `EHLO`, `STARTTLS` (RFC 3207).
    Smtp,
    /// `AUTH TLS` (RFC 4217).
    Ftp,
    /// The StartTLS extended operation (RFC 4511 §4.14).
    Ldap,
    /// PostgreSQL's `SSLRequest`.
    Postgres,
}

/// How to observe.
#[derive(Clone, Debug)]
pub struct ObserveOptions {
    /// The server name of the site.
    pub sni: String,
    /// Another name, to see whether a session is resumed under it.
    pub other_name: String,
    /// Connect, and first byte of an answer.
    pub timeout: Duration,
    /// Silence after which an answer is taken to be complete.
    pub idle: Duration,
    /// Longest the observer may wait to learn whether a chain of TLS 1.3 tickets outlives
    /// the ticket lifetime (needs 1.5 lifetimes). Zero: not asked, listed as unknown.
    pub lifetime_wait: Duration,
    /// Longest the observer may wait for a server to give up on a handshake it is not given
    /// (nothing, a few bytes, or a byte a second). `None`: `lifetime_wait`. Zero: not asked,
    /// listed as unknown.
    pub handshake_wait: Option<Duration>,
    /// Asked for on every connection before the handshake. `None`: TLS from the first byte.
    pub starttls: Option<StartTls>,
    /// What every ordinary hello offers in ALPN: what a client of the protocol would. Empty:
    /// no ALPN extension. A server may refuse a protocol it does not serve.
    pub alpn: Vec<String>,
    /// The ALPN names the server is asked about.
    pub alpn_asked: Vec<String>,
}

impl ObserveOptions {
    pub fn new(sni: impl Into<String>) -> Self {
        Self {
            sni: sni.into(),
            other_name: UNKNOWN_NAME.into(),
            timeout: Duration::from_secs(5),
            idle: Duration::from_millis(500),
            lifetime_wait: Duration::ZERO,
            handshake_wait: None,
            starttls: None,
            alpn: vec!["h2".into(), "http/1.1".into()],
            alpn_asked: ["h2", "http/1.1", "http/1.0", "http/0.9"]
                .map(Into::into)
                .to_vec(),
        }
    }

    /// A protocol that starts TLS in band: its preamble, and the ALPN of its clients (none in
    /// ordinary hellos; the registered name, where there is one, is asked about).
    #[must_use]
    pub fn with_protocol(mut self, protocol: StartTls) -> Self {
        self.starttls = Some(protocol);
        self.alpn = Vec::new();
        self.alpn_asked = match protocol {
            StartTls::Ftp => vec!["ftp".into()],
            StartTls::Postgres => vec!["postgresql".into()],
            StartTls::Smtp | StartTls::Ldap => Vec::new(),
        };
        self
    }
}

/// Whose order wins.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Order {
    Server,
    Client,
}

/// Values the server took, in the order it took them.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Ranked<T> {
    pub values: Vec<T>,
    /// `None` when one value or neither order explains the choice.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preference: Option<Order>,
}

impl<T> Default for Ranked<T> {
    fn default() -> Self {
        Self {
            values: Vec::new(),
            preference: None,
        }
    }
}

/// One extension as sent; `data` in hex, absent for bodies that differ per connection.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Extension {
    #[serde(rename = "type")]
    pub ext_type: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data: Option<String>,
}

/// How the ServerHello fills the session id.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "mode")]
pub enum SessionId {
    Echo,
    Empty,
    Random { length: u8 },
}

/// What a ServerHello of TLS 1.2 or below carries.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LegacyHello {
    pub extensions: Vec<Extension>,
    pub session_id: Option<SessionId>,
    /// Session id when the client offered no ticket extension.
    pub session_id_without_ticket: Option<SessionId>,
    /// The random starts with the time.
    pub unix_time_random: Option<bool>,
    /// The answer to a hello without any extension.
    pub bare_hello: Option<Reply>,
    /// Extensions sent although none was offered.
    pub unoffered_extensions: Option<Vec<u16>>,
    /// With no extension offered and none sent: the block is sent empty rather than left out.
    pub empty_extensions_block: Option<bool>,
    /// The answer to a hello without an extensions block at all (`bare_hello` sends an empty
    /// one).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub no_extensions_hello: Option<Reply>,
    /// Extensions of the ServerHello when only CBC suites are offered: encrypt_then_mac is
    /// acknowledged for those alone.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cbc_extensions: Option<Vec<Extension>>,
}

/// HelloRetryRequest.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Retry {
    pub extensions: Vec<Extension>,
    pub cookie_len: u16,
    /// Asks for its preferred group although the client sent a share it could use.
    pub prefer_server_group: Option<bool>,
}

/// The finite-field Diffie-Hellman of TLS 1.2 and below.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Dh {
    /// Prime and generator, hex, to a client that names no FFDHE group.
    pub p: String,
    pub g: String,
    /// The public value was as long as the prime.
    pub public_is_full_length: bool,
    /// A client naming an FFDHE group gets that group (RFC 7919).
    pub negotiates_ffdhe: Option<bool>,
    /// The groups of anonymous suites, asked for one cipher strength at a time.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub anonymous: Vec<AnonymousDh>,
}

/// The finite-field group of anonymous suites of one cipher strength.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnonymousDh {
    /// Strength of the suites asked for, in bits (112 for 3DES).
    pub key_bits: u16,
    pub p: String,
    pub g: String,
}

/// ALPN.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Alpn {
    /// Protocols it selects, the preferred first when the server's order wins.
    pub protocols: Vec<String>,
    pub preference: Option<Order>,
    pub no_overlap: Option<Reply>,
    /// The same, to a TLS 1.3 hello without a key share, which would otherwise be asked to
    /// retry.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub no_overlap_before_retry: Option<Reply>,
    /// Protocol a TLS 1.2 ServerHello named although the client did not offer it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub no_overlap_selected: Option<String>,
}

/// Server names.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Names {
    /// The answer to a name it is not configured for.
    pub unknown: Reply,
    /// `server_name` acknowledged for the site's name.
    pub acked: Option<bool>,
    /// …and for an unknown one.
    pub acked_unknown: Option<bool>,
}

/// Session tickets and resumption.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Sessions {
    pub tls12_ticket_lifetime_hint: Option<u32>,
    pub tls12_ticket_len: Option<u16>,
    pub tls12_ticket_resumption: Option<bool>,
    pub tls12_session_id_resumption: Option<bool>,
    pub tls12_renews_ticket: Option<bool>,
    pub tls12_other_name: Option<bool>,
    /// Extensions of a ServerHello that resumes, to a hello offering what the full one did.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls12_resumption_extensions: Option<Vec<Extension>>,
    pub tls13_tickets: Option<u8>,
    pub tls13_ticket_lifetime: Option<u32>,
    pub tls13_ticket_nonce_len: Option<u8>,
    pub tls13_ticket_len: Option<u16>,
    pub tls13_resumption: Option<bool>,
    pub tls13_tickets_on_resumption: Option<u8>,
    pub tls13_other_name: Option<bool>,
    /// The chain of tickets ends with the lifetime of the first, counted from the full
    /// handshake (only with `lifetime_wait`).
    pub tls13_chain_bounded: Option<bool>,
    /// A ticket issued on a resumption, two seconds after the full handshake, had a shorter
    /// lifetime than the first: what is left of the session.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls13_resumption_lifetime_lowered: Option<bool>,
    /// Bytes at the start of every ticket that were the same in tickets of separate
    /// handshakes (an OpenSSL ticket's key name), when at least 8 were.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ticket_key_name_len: Option<u8>,
}

/// Record framing of the server's first flight.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Framing {
    /// Several handshake messages share a record.
    pub tls12_coalesced: Option<bool>,
    pub tls13_coalesced: Option<bool>,
    /// The flight arrived in one read (on a loopback link, one write).
    pub tls12_one_read: Option<bool>,
    pub tls13_one_read: Option<bool>,
    /// `never`, `always` or `if_client_session_id`.
    pub compat_ccs: Option<String>,
}

/// Everything observed.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TlsObservation {
    pub schema: String,
    pub tool: String,
    pub observed_at: String,
    pub sni: String,
    /// The exchange each connection began with. The behaviour below is from after it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub starttls: Option<StartTls>,
    /// Versions accepted, newest first.
    pub versions: Vec<String>,
    pub tls13_suites: Ranked<CipherSuite>,
    /// Suites of the newest version up to TLS 1.2.
    pub legacy_suites: Ranked<CipherSuite>,
    /// With TLS 1.3 offered but no common 1.3 suite: the next version is used.
    pub tls13_without_suite_falls_back: Option<bool>,
    pub groups: Ranked<NamedGroup>,
    /// Present when a DHE suite was accepted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dhe: Option<Dh>,
    pub signature_schemes: Ranked<SignatureScheme>,
    /// Without `signature_algorithms` in TLS 1.2: `assume_sha1`, `first_supported`, `refuse`.
    pub missing_signature_algorithms: Option<String>,
    pub legacy_hello: LegacyHello,
    pub tls13_hello: Vec<Extension>,
    pub retry: Option<Retry>,
    pub encrypted_extensions: Option<Vec<Extension>>,
    pub alpn: Alpn,
    pub names: Names,
    /// The downgrade sentinel in a TLS 1.2 ServerHello of a TLS 1.3 server.
    pub downgrade_sentinel: Option<bool>,
    pub honors_fallback_scsv: Option<bool>,
    /// Answers to broken input, by the persona's reaction names.
    pub reactions: IndexMap<String, Reply>,
    pub sessions: Sessions,
    pub framing: Framing,
    /// DER certificates, base64, leaf first.
    pub certificates: Vec<String>,
    /// What the observation could not settle, and why.
    pub unknown: Vec<String>,
    /// The answers to the ten JARM hellos, and the JARM they make.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jarm: Option<JarmSeen>,
    /// Text the server wrote in the clear after an alert, by the name of the probe that drew
    /// it (as in `reactions`, or `alpn.on_no_overlap` and `sni.on_unknown`).
    #[serde(default, skip_serializing_if = "IndexMap::is_empty")]
    pub trailers: IndexMap<String, String>,
    /// What followed an alert sent by the client after the server's TLS 1.2 flight, by the
    /// alert's description.
    #[serde(default, skip_serializing_if = "IndexMap::is_empty")]
    pub peer_alerts: IndexMap<String, Reply>,
    /// How long the server waits for a handshake.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeouts: Option<Timeouts>,
    /// What stricter probes showed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub strict: Option<Strict>,
}

struct Prober {
    addr: SocketAddr,
    sni: String,
    alpn: Vec<String>,
    waits: Waits,
    env: Arc<dyn Env>,
}

struct Answer {
    x: Exchange,
    flight: Flight,
    reply: Reply,
}

impl Answer {
    fn hello(&self, version: &str) -> Option<&ServerHelloSummary> {
        match &self.reply {
            Reply::Hello { version: v } if v == version => self.flight.server_hello.as_ref(),
            _ => None,
        }
    }

    fn message(&self, kind: u8) -> Option<&[u8]> {
        self.flight
            .messages
            .iter()
            .find(|(t, _)| *t == kind)
            .map(|(_, b)| b.as_slice())
    }
}

/// A key share for the groups a throwaway key can be made for.
fn key_share(group: u16) -> Option<Vec<u8>> {
    let algorithm = match group {
        0x001d => &agreement::X25519,
        0x0017 => &agreement::ECDH_P256,
        0x0018 => &agreement::ECDH_P384,
        _ => return None,
    };
    let key = agreement::EphemeralPrivateKey::generate(algorithm, &SystemRandom::new()).ok()?;
    let public = key.compute_public_key().ok()?;
    let mut entry = group.to_be_bytes().to_vec();
    entry.extend_from_slice(&vec16(public.as_ref()));
    Some(entry)
}

fn key_share_body(group: Option<u16>) -> Vec<u8> {
    vec16(&group.and_then(key_share).unwrap_or_default())
}

impl Prober {
    /// A hello of TLS 1.2 or below carrying the extensions servers commonly answer.
    fn legacy(&self, version: u16, suites: &[u16]) -> Hello {
        Hello {
            record_version: 0x0301,
            legacy_version: version,
            session_id_len: 32,
            suites: suites.to_vec(),
            compression: vec![0],
            extensions: vec![
                (0, sni_body(&self.sni)),
                (5, vec![1, 0, 0, 0, 0]),
                (10, list16(GROUPS)),
                (11, vec![1, 0]),
                (13, list16(SCHEMES)),
                (15, vec![1]),
                (18, Vec::new()),
                (22, Vec::new()),
                (23, Vec::new()),
                (35, Vec::new()),
                (0xff01, vec![0]),
            ],
        }
        .with_alpn(&self.alpn)
    }

    fn tls13(&self, suites: &[u16], groups: &[u16], share: Option<u16>) -> Hello {
        Hello {
            record_version: 0x0301,
            legacy_version: 0x0303,
            session_id_len: 32,
            suites: suites.to_vec(),
            compression: vec![0],
            extensions: vec![
                (0, sni_body(&self.sni)),
                (5, vec![1, 0, 0, 0, 0]),
                (10, list16(groups)),
                (13, list16(SCHEMES)),
                (18, Vec::new()),
                (43, vec![2, 3, 4]),
                (45, vec![1, 1]),
                (51, key_share_body(share)),
            ],
        }
        .with_alpn(&self.alpn)
    }

    async fn raw(&self, bytes: &[u8]) -> Result<Answer, LabError> {
        let x = wire::exchange(self.addr, bytes, self.waits).await?;
        let flight = wire::flight(&x.data);
        let reply = wire::reply(&x);
        Ok(Answer { x, flight, reply })
    }

    async fn send(&self, hello: &Hello) -> Result<Answer, LabError> {
        self.raw(&hello.record(self.env.as_ref())).await
    }

    /// Asks for one choice after another, removing each, until the server refuses.
    async fn drain<F>(&self, candidates: &[u16], mut ask: F) -> Result<Vec<u16>, LabError>
    where
        F: AsyncFnMut(&Self, &[u16]) -> Result<Option<u16>, LabError>,
    {
        let mut left = candidates.to_vec();
        let mut found = Vec::new();
        while !left.is_empty() && found.len() < candidates.len() {
            match ask(self, &left).await? {
                Some(v) if left.contains(&v) => {
                    left.retain(|x| *x != v);
                    found.push(v);
                }
                _ => break,
            }
        }
        Ok(found)
    }

    /// Whose order wins: ask again with what was found, reversed.
    async fn preference<F>(&self, found: &[u16], mut ask: F) -> Result<Option<Order>, LabError>
    where
        F: AsyncFnMut(&Self, &[u16]) -> Result<Option<u16>, LabError>,
    {
        if found.len() < 2 {
            return Ok(None);
        }
        let reversed: Vec<u16> = found.iter().rev().copied().collect();
        Ok(match ask(self, &reversed).await? {
            Some(v) if found.first() == Some(&v) => Some(Order::Server),
            Some(v) if found.last() == Some(&v) => Some(Order::Client),
            _ => None,
        })
    }
}

/// The extensions of a ServerHello that resumes the session `made` produced, to a hello
/// offering what [`Prober::legacy`] offers. `None` when the server did not resume it.
async fn resumed_hello(
    p: &Prober,
    made: &full::Handshake,
    by_ticket: bool,
) -> Result<Option<Vec<Extension>>, LabError> {
    let mut suites = vec![made.suite];
    suites.extend(LEGACY_SUITES.iter().filter(|s| **s != made.suite));
    let mut h = p.legacy(0x0303, &suites);
    if by_ticket {
        h.set(35, made.tls12_ticket.clone());
    }
    let mut message = h.message(p.env.as_ref());
    if !by_ticket {
        // The session id follows the header, the version and the random.
        let Some(id) = message
            .get_mut(39..39 + h.session_id_len)
            .filter(|at| at.len() == made.session_id.len())
        else {
            return Ok(None);
        };
        id.copy_from_slice(&made.session_id);
    }
    let a = p
        .raw(&wire::record(wire::HANDSHAKE, h.record_version, &message))
        .await?;
    // Resumed: ChangeCipherSpec follows the ServerHello, with no Certificate before it.
    let resumed = a.flight.ccs && a.message(11).is_none();
    Ok(a.hello("tls1.2").filter(|_| resumed).map(kept))
}

/// The named curve and signature scheme of a TLS 1.2 ECDHE ServerKeyExchange.
fn key_exchange(body: &[u8]) -> Option<(u16, u16)> {
    let [3, g0, g1, len, rest @ ..] = body else {
        return None;
    };
    let after = rest.get(usize::from(*len)..)?;
    let [s0, s1, ..] = after else { return None };
    Some((
        u16::from_be_bytes([*g0, *g1]),
        u16::from_be_bytes([*s0, *s1]),
    ))
}

/// Prime, generator and public value of a DHE ServerKeyExchange.
fn dh_parameters(body: &[u8]) -> Option<(&[u8], &[u8], &[u8])> {
    fn take(b: &[u8]) -> Option<(&[u8], &[u8])> {
        let [a, c, rest @ ..] = b else { return None };
        rest.split_at_checked(usize::from(u16::from_be_bytes([*a, *c])))
    }
    let (p, rest) = take(body)?;
    let (g, rest) = take(rest)?;
    let (public, _) = take(rest)?;
    Some((p, g, public))
}

/// Extensions of a ServerHello. Bodies that change per connection are left out.
fn kept(sh: &ServerHelloSummary) -> Vec<Extension> {
    sh.extensions
        .iter()
        .map(|e| Extension {
            ext_type: e.ext_type.0,
            // max_fragment_length, key_share, pre_shared_key, cookie, renegotiation_info,
            // SCT and supported versions are computed by whoever serves them.
            data: (!matches!(e.ext_type.0, 1 | 41 | 43 | 44 | 51 | 0xff01 | 18)
                && !e.data.is_empty())
            .then(|| hex::encode(&e.data)),
        })
        .collect()
}

fn session_id(sh: &ServerHelloSummary, sent: &[u8]) -> SessionId {
    if sh.session_id.is_empty() {
        SessionId::Empty
    } else if sh.session_id == sent {
        SessionId::Echo
    } else {
        SessionId::Random {
            length: u8::try_from(sh.session_id.len()).unwrap_or(u8::MAX),
        }
    }
}

/// The session id a hello message carries.
fn sent_session_id(message: &[u8]) -> Vec<u8> {
    let at = 4 + 2 + 32;
    let len = message.get(at).map_or(0, |&n| usize::from(n));
    message
        .get(at + 1..at + 1 + len)
        .unwrap_or_default()
        .to_vec()
}

fn coalesced(records: usize, messages: usize) -> Option<bool> {
    (records > 0 && messages > 1).then_some(records < messages)
}

fn small(n: usize) -> u8 {
    u8::try_from(n).unwrap_or(u8::MAX)
}

/// Observes the server at `addr`. Every connection is a new one; nothing is sent but
/// handshakes and broken handshakes.
pub async fn observe(
    addr: SocketAddr,
    opts: &ObserveOptions,
    env: Arc<dyn Env>,
) -> Result<TlsObservation, LabError> {
    let mut p = Prober {
        addr,
        sni: opts.sni.clone(),
        alpn: opts.alpn.clone(),
        waits: Waits {
            timeout: opts.timeout,
            idle: opts.idle,
            start: opts.starttls,
        },
        env: env.clone(),
    };
    // A client of an in-band protocol may send no ALPN. Offer what the server does serve, so
    // that its answers show where the extension goes.
    if p.alpn.is_empty() {
        for name in &opts.alpn_asked {
            let c = Client::new(&["1.3", "1.2"], &[name], false)?;
            let shown = c.handshake(addr, &opts.sni, env.clone(), p.waits).await?;
            if shown.is_some_and(|h| h.alpn.as_ref() == Some(name)) {
                p.alpn.push(name.clone());
            }
        }
    }
    let mut unknown: Vec<String> = Vec::new();
    let mut reactions = IndexMap::new();
    let mut trailers = IndexMap::new();

    // Versions.
    let mut versions = Vec::new();
    let mut refused = None;
    let a = p.send(&p.tls13(TLS13_SUITES, GROUPS, Some(0x001d))).await?;
    let has13 = a.hello("tls1.3").is_some() || matches!(a.reply, Reply::Retry { .. });
    if has13 {
        versions.push("tls1.3".to_owned());
    } else {
        refused = Some((a.reply, wire::trailer(&a.x)));
    }
    let mut legacy = None;
    for (code, name) in [(0x0303, "tls1.2"), (0x0302, "tls1.1"), (0x0301, "tls1.0")] {
        let a = p.send(&p.legacy(code, LEGACY_SUITES)).await?;
        if a.hello(name).is_some() {
            versions.push(name.to_owned());
            legacy.get_or_insert((code, name));
        } else {
            refused = Some((a.reply, wire::trailer(&a.x)));
        }
    }
    if versions.is_empty() {
        return Err(LabError::Invalid(format!(
            "{addr}: no TLS version was accepted for {:?} (last answer: {refused:?})",
            opts.sni
        )));
    }
    let ssl3 = p.send(&p.legacy(0x0300, LEGACY_SUITES)).await?;
    if let Some((r, text)) = refused.or_else(|| {
        ssl3.hello("ssl3.0")
            .is_none()
            .then(|| (ssl3.reply.clone(), wire::trailer(&ssl3.x)))
    }) {
        reactions.insert("unsupported_version".to_owned(), r);
        trailers.extend(text.map(|t| ("unsupported_version".to_owned(), t)));
    }
    // SSL 3.0, where refused otherwise than the other versions are.
    if ssl3.hello("ssl3.0").is_none() {
        let text = wire::trailer(&ssl3.x);
        if reactions.get("unsupported_version") != Some(&ssl3.reply)
            || trailers.get("unsupported_version") != text.as_ref()
        {
            reactions.insert("ssl3_hello".to_owned(), ssl3.reply.clone());
            trailers.extend(text.map(|t| ("ssl3_hello".to_owned(), t)));
        }
    }

    // TLS 1.3 suites.
    let mut tls13_suites = Ranked::default();
    let mut falls_back = None;
    if has13 {
        let ask = async |p: &Prober, suites: &[u16]| {
            let a = p.send(&p.tls13(suites, GROUPS, Some(0x001d))).await?;
            Ok(a.flight
                .server_hello
                .as_ref()
                .filter(|sh| sh.selected_version.0 == 0x0304)
                .map(|sh| sh.cipher_suite.0))
        };
        let found = p.drain(TLS13_SUITES, ask).await?;
        tls13_suites.preference = p.preference(&found, ask).await?;
        tls13_suites.values = found.into_iter().map(CipherSuite).collect();
        if legacy.is_some() {
            let mut suites = vec![0x13fe];
            suites.extend_from_slice(LEGACY_SUITES);
            let mut h = p.tls13(&suites, GROUPS, Some(0x001d));
            h.set(43, vec![4, 3, 4, 3, 3]);
            let a = p.send(&h).await?;
            falls_back = Some(matches!(&a.reply, Reply::Hello { version } if version != "tls1.3"));
        }
    }

    // Suites of TLS 1.2 or below.
    let mut legacy_suites = Ranked::default();
    if let Some((code, name)) = legacy {
        let ask = async |p: &Prober, suites: &[u16]| {
            let a = p.send(&p.legacy(code, suites)).await?;
            Ok(a.hello(name).map(|sh| sh.cipher_suite.0))
        };
        let found = p.drain(LEGACY_SUITES, ask).await?;
        legacy_suites.preference = p.preference(&found, ask).await?;
        legacy_suites.values = found.into_iter().map(CipherSuite).collect();
    }
    let ecdhe: Vec<u16> = legacy_suites
        .values
        .iter()
        .map(|s| s.0)
        .filter(|s| extras::is_ecdhe(*s))
        .collect();

    // Groups and HelloRetryRequest.
    let mut groups = Ranked::default();
    let mut retry = None;
    if has13 {
        let ask = async |p: &Prober, groups: &[u16]| {
            let a = p.send(&p.tls13(TLS13_SUITES, groups, None)).await?;
            Ok(match a.reply {
                Reply::Retry { group } => Some(group),
                _ => None,
            })
        };
        let found = p.drain(GROUPS, ask).await?;
        groups.preference = p.preference(&found, ask).await?;
        if let Some(&first) = found.first() {
            let a = p.send(&p.tls13(TLS13_SUITES, GROUPS, None)).await?;
            if let Some(sh) = a.flight.server_hello.as_ref() {
                let cookie = sh
                    .extensions
                    .iter()
                    .find(|e| e.ext_type.0 == 44)
                    .map_or(0, |e| e.data.len().saturating_sub(2));
                // A client share for another group the server takes.
                let mut prefer = None;
                if let Some(&second) = found.iter().skip(1).find(|g| key_share(**g).is_some()) {
                    let mut offer = vec![second, first];
                    offer.extend(
                        found
                            .iter()
                            .copied()
                            .filter(|g| *g != second && *g != first),
                    );
                    let a = p.send(&p.tls13(TLS13_SUITES, &offer, Some(second))).await?;
                    prefer = match a.reply {
                        Reply::Retry { group } => Some(group == first),
                        Reply::Hello { .. } => Some(false),
                        _ => None,
                    };
                }
                retry = Some(Retry {
                    extensions: kept(sh),
                    cookie_len: u16::try_from(cookie).unwrap_or(u16::MAX),
                    prefer_server_group: prefer,
                });
            }
        } else {
            unknown.push("groups: no HelloRetryRequest was drawn with an empty key share".into());
        }
        groups.values = found.into_iter().map(NamedGroup).collect();
    } else if let Some((code, name)) = legacy {
        let ask = async |p: &Prober, groups: &[u16]| {
            let mut h = p.legacy(code, &ecdhe);
            h.set(10, list16(groups));
            let a = p.send(&h).await?;
            Ok(a.hello(name)
                .and_then(|_| a.message(12))
                .and_then(key_exchange)
                .map(|(g, _)| g))
        };
        let found = p.drain(GROUPS, ask).await?;
        groups.preference = p.preference(&found, ask).await?;
        groups.values = found.into_iter().map(NamedGroup).collect();
    }

    // Finite-field Diffie-Hellman parameters.
    let dhe_suites: Vec<u16> = legacy_suites
        .values
        .iter()
        .map(|s| s.0)
        .filter(|s| {
            matches!(
                s,
                0x0016
                    | 0x0033
                    | 0x0039
                    | 0x0067
                    | 0x006b
                    | 0x009e
                    | 0x009f
                    | 0xc09e
                    | 0xc09f
                    | 0xccaa
            )
        })
        .collect();
    let mut dhe = None;
    if let Some((code, name)) = legacy {
        let parameters = async |suites: &[u16],
                                groups: &[u16]|
               -> Result<Option<(String, String, bool)>, LabError> {
            let mut h = p.legacy(code, suites);
            h.set(10, list16(groups));
            let a = p.send(&h).await?;
            Ok(a.hello(name)
                .and_then(|_| a.message(12))
                .and_then(dh_parameters)
                .map(|(prime, g, public)| {
                    (
                        hex::encode(prime),
                        hex::encode(g),
                        prime.len() == public.len(),
                    )
                }))
        };
        if !dhe_suites.is_empty() {
            if let Some((prime, g, full)) = parameters(&dhe_suites, &[0x001d, 0x0017]).await? {
                // A client that names a large FFDHE group: does the prime follow?
                let named = parameters(&dhe_suites, &[0x001d, 0x0017, 0x0104]).await?;
                dhe = Some(Dh {
                    p: prime.clone(),
                    g,
                    public_is_full_length: full,
                    negotiates_ffdhe: named.map(|(other, ..)| other != prime),
                    anonymous: Vec::new(),
                });
            } else {
                unknown.push("dhe: a DHE suite was accepted but no parameters were read".into());
            }
        }
        // Anonymous suites, one strength at a time: a server may choose the group by the
        // cipher when there is no certificate key to match.
        let mut anonymous = Vec::new();
        for (key_bits, suites) in ANONYMOUS_DHE {
            let accepted: Vec<u16> = suites
                .iter()
                .copied()
                .filter(|s| legacy_suites.values.iter().any(|v| v.0 == *s))
                .collect();
            if accepted.is_empty() {
                continue;
            }
            match parameters(&accepted, &[0x001d, 0x0017]).await? {
                Some((prime, g, full)) => anonymous.push((
                    AnonymousDh {
                        key_bits: *key_bits,
                        p: prime,
                        g,
                    },
                    full,
                )),
                None => unknown.push(format!(
                    "dhe.anonymous: a suite of {key_bits} bits was accepted but no parameters \
                     were read"
                )),
            }
        }
        // A server with anonymous finite-field suites alone still has parameters.
        if dhe.is_none()
            && let Some((first, full)) = anonymous.first()
        {
            dhe = Some(Dh {
                p: first.p.clone(),
                g: first.g.clone(),
                public_is_full_length: *full,
                negotiates_ffdhe: None,
                anonymous: Vec::new(),
            });
        }
        if let Some(dhe) = dhe.as_mut() {
            dhe.anonymous = anonymous.into_iter().map(|(a, _)| a).collect();
        }
    }

    // Signature schemes, from the signature over the TLS 1.2 key exchange.
    let mut signature_schemes = Ranked::default();
    let mut missing_sigalgs = None;
    if versions.iter().any(|v| v == "tls1.2") && !ecdhe.is_empty() {
        let ask = async |p: &Prober, schemes: &[u16]| {
            let mut h = p.legacy(0x0303, &ecdhe);
            h.set(13, list16(schemes));
            let a = p.send(&h).await?;
            Ok(a.hello("tls1.2")
                .and_then(|_| a.message(12))
                .and_then(key_exchange)
                .map(|(_, s)| s))
        };
        let found = p.drain(SCHEMES, ask).await?;
        signature_schemes.preference = p.preference(&found, ask).await?;
        signature_schemes.values = found.into_iter().map(SignatureScheme).collect();
        let mut h = p.legacy(0x0303, &ecdhe);
        h.remove(13);
        let a = p.send(&h).await?;
        missing_sigalgs = match a
            .hello("tls1.2")
            .and_then(|_| a.message(12))
            .and_then(key_exchange)
        {
            Some((_, 0x0201 | 0x0203)) => Some("assume_sha1".to_owned()),
            Some(_) => Some("first_supported".to_owned()),
            None => Some("refuse".to_owned()),
        };
        // A suite that signs nothing needs no signature algorithm, unless the server refuses
        // such a hello altogether.
        let unsigned: Vec<u16> = legacy_suites
            .values
            .iter()
            .map(|s| s.0)
            .filter(|s| extras::is_static_rsa(*s))
            .collect();
        if missing_sigalgs.as_deref() == Some("refuse") && !unsigned.is_empty() {
            let mut h = p.legacy(0x0303, &unsigned);
            h.remove(13);
            if p.send(&h).await?.hello("tls1.2").is_none() {
                missing_sigalgs = Some("refuse_handshake".to_owned());
            }
        }
    } else {
        unknown.push(
            "signature_schemes: read from a TLS 1.2 ECDHE key exchange, which this server \
             does not offer"
                .into(),
        );
    }

    // ServerHello of TLS 1.2 and below.
    let mut legacy_hello = LegacyHello::default();
    let mut framing = Framing::default();
    let mut certificates: Vec<Vec<u8>> = Vec::new();
    let mut acked = None;
    if let Some((code, name)) = legacy {
        let h = p.legacy(code, LEGACY_SUITES);
        let message = h.message(env.as_ref());
        let a = p
            .raw(&wire::record(wire::HANDSHAKE, h.record_version, &message))
            .await?;
        if let Some(sh) = a.hello(name) {
            legacy_hello.extensions = kept(sh);
            legacy_hello.session_id = Some(session_id(sh, &sent_session_id(&message)));
            let time: Option<[u8; 4]> = sh.random.get(..4).and_then(|b| b.try_into().ok());
            let now = rsh_base::unix_seconds(env.as_ref());
            legacy_hello.unix_time_random =
                time.map(|t| now.abs_diff(u64::from(u32::from_be_bytes(t))) < 86_400);
            acked = Some(sh.extensions.iter().any(|e| e.ext_type.0 == 0));
            let handshake_records = a
                .flight
                .records
                .iter()
                .filter(|r| r.0 == wire::HANDSHAKE)
                .count();
            framing.tls12_coalesced = coalesced(handshake_records, a.flight.messages.len());
            framing.tls12_one_read = Some(a.x.reads == 1);
            if let Some(body) = a.message(11) {
                let mut body = body.get(3..).unwrap_or_default();
                while certificates.len() < 8 {
                    let Some(&[x, y, z]) = body.get(..3) else {
                        break;
                    };
                    let n = usize::from(x) << 16 | usize::from(y) << 8 | usize::from(z);
                    let Some(der) = body.get(3..3 + n) else { break };
                    certificates.push(der.to_vec());
                    body = body.get(3 + n..).unwrap_or_default();
                }
            }
        }
        // max_fragment_length, by itself: a server that accepts it limits its records, which
        // would change what the other hellos measure.
        let mut h = p.legacy(code, LEGACY_SUITES);
        h.extensions
            .insert(1.min(h.extensions.len()), (MAX_FRAGMENT_LENGTH, vec![1]));
        let a = p.send(&h).await?;
        if let Some(sh) = a.hello(name)
            && sh
                .extensions
                .iter()
                .any(|e| e.ext_type.0 == MAX_FRAGMENT_LENGTH)
        {
            // The same extensions, with the echo at the place the server gives it.
            legacy_hello.extensions = kept(sh);
        }
        let mut h = p.legacy(code, LEGACY_SUITES);
        h.remove(35);
        let message = h.message(env.as_ref());
        let a = p
            .raw(&wire::record(wire::HANDSHAKE, h.record_version, &message))
            .await?;
        legacy_hello.session_id_without_ticket = a
            .hello(name)
            .map(|sh| session_id(sh, &sent_session_id(&message)));
        let mut h = p.legacy(code, LEGACY_SUITES);
        h.extensions.clear();
        let message = h.message_without_block(env.as_ref());
        let a = p
            .raw(&wire::record(wire::HANDSHAKE, h.record_version, &message))
            .await?;
        legacy_hello.no_extensions_hello = Some(a.reply.clone());
        extras::note_trailer(&mut trailers, "hello_without_extensions", &a.x);
        let a = p.send(&h).await?;
        extras::note_trailer(&mut trailers, "hello_empty_extensions_block", &a.x);
        legacy_hello.bare_hello = Some(a.reply.clone());
        legacy_hello.unoffered_extensions = a
            .hello(name)
            .map(|sh| sh.extensions.iter().map(|e| e.ext_type.0).collect());
        legacy_hello.empty_extensions_block = a
            .hello(name)
            .filter(|sh| sh.extensions.is_empty())
            .map(|sh| sh.has_extension_block);
        // CBC suites alone: the ServerHello may say more (encrypt_then_mac).
        let cbc: Vec<u16> = legacy_suites
            .values
            .iter()
            .map(|s| s.0)
            .filter(|s| CBC_SUITES.contains(s))
            .collect();
        if cbc.is_empty() {
            unknown.push(
                "server_hello.tls12_extensions: encrypt_then_mac was not asked about (no CBC \
                 suite accepted)"
                    .into(),
            );
        } else {
            let a = p.send(&p.legacy(code, &cbc)).await?;
            legacy_hello.cbc_extensions = a.hello(name).map(kept);
        }
    }

    // TLS 1.3 ServerHello and the change-cipher-spec around it.
    let mut tls13_hello = Vec::new();
    if has13 {
        // One group only, so that the server cannot ask for another with a retry.
        let share = groups
            .values
            .iter()
            .map(|g| g.0)
            .find(|g| key_share(*g).is_some())
            .unwrap_or(0x001d);
        let offer = [share];
        let share = Some(share);
        let mut h = p.tls13(TLS13_SUITES, &offer, share);
        let a = p.send(&h).await?;
        if a.hello("tls1.3").is_none() {
            unknown.push(
                "server_hello.tls13_extensions: no TLS 1.3 ServerHello was drawn (no group \
                 the observer can make a key for)"
                    .into(),
            );
        }
        let with_id = a.hello("tls1.3").map(|sh| (kept(sh), a.flight.ccs));
        framing.tls13_one_read = a.hello("tls1.3").map(|_| a.x.reads == 1);
        h = p.tls13(TLS13_SUITES, &offer, share);
        h.session_id_len = 0;
        let b = p.send(&h).await?;
        let without_id = b.hello("tls1.3").map(|_| b.flight.ccs);
        if let Some((exts, ccs)) = with_id {
            tls13_hello = exts;
            framing.compat_ccs = without_id.and_then(|none| {
                match (ccs, none) {
                    (true, true) => Some("always"),
                    (true, false) => Some("if_client_session_id"),
                    (false, false) => Some("never"),
                    (false, true) => None,
                }
                .map(str::to_owned)
            });
        }
    }

    // ALPN, server names, downgrade protection.
    let base = |p: &Prober| match legacy {
        Some((code, _)) => p.legacy(code, LEGACY_SUITES),
        None => p.tls13(TLS13_SUITES, GROUPS, Some(0x001d)),
    };
    let mut h = base(&p);
    h.set(16, alpn_body(&[UNKNOWN_PROTOCOL]));
    let a = p.send(&h).await?;
    extras::note_trailer(&mut trailers, "alpn.on_no_overlap", &a.x);
    let no_overlap_selected = a.hello("tls1.2").and_then(|h| h.alpn.clone());
    let no_overlap = a.reply;
    let mut h = base(&p);
    h.set(0, sni_body(UNKNOWN_NAME));
    let a = p.send(&h).await?;
    extras::note_trailer(&mut trailers, "sni.on_unknown", &a.x);
    let names = Names {
        unknown: a.reply.clone(),
        acked,
        acked_unknown: legacy.and_then(|(_, name)| {
            a.hello(name)
                .map(|sh| sh.extensions.iter().any(|e| e.ext_type.0 == 0))
        }),
    };
    let mut downgrade_sentinel = None;
    let mut honors_fallback = None;
    if has13 && versions.iter().any(|v| v == "tls1.2") {
        let a = p.send(&p.legacy(0x0303, LEGACY_SUITES)).await?;
        downgrade_sentinel = a.hello("tls1.2").map(|sh| sh.downgrade_sentinel.is_some());
    }
    if versions.len() > 1
        && let Some((code, _)) = legacy
    {
        // A fallback to an older version than the server's newest.
        let old = if has13 { code } else { code.saturating_sub(1) };
        let mut suites = LEGACY_SUITES.to_vec();
        suites.push(0x5600);
        let a = p.send(&p.legacy(old, &suites)).await?;
        honors_fallback = match a.reply {
            Reply::Alert {
                description: 86, ..
            } => {
                reactions.insert("inappropriate_fallback".to_owned(), a.reply.clone());
                extras::note_trailer(&mut trailers, "inappropriate_fallback", &a.x);
                Some(true)
            }
            Reply::Hello { .. } => Some(false),
            _ => None,
        };
    }

    // Broken input.
    let code = legacy.map_or(0x0303, |l| l.0);
    let env_ref = env.as_ref();
    // Plain bytes: a request per method, and bytes that are no request at all. Web servers
    // answer them differently.
    let mut probes: Vec<(&str, Vec<u8>)> = vec![
        ("not_tls", b"GET / HTTP/1.0\r\n\r\n".to_vec()),
        ("not_tls_head", b"HEAD / HTTP/1.0\r\n\r\n".to_vec()),
        (
            "not_tls_post",
            b"POST / HTTP/1.0\r\nContent-Length: 0\r\n\r\n".to_vec(),
        ),
        ("not_tls_options", b"OPTIONS / HTTP/1.0\r\n\r\n".to_vec()),
        ("not_tls_garbage", (0u8..64).collect()),
    ];
    let mut sslv2 = vec![0x80, 0x2e, 1, 3, 1, 0, 0x15, 0, 0, 0, 0x10];
    for suite in [
        [0u8, 0, 0x2f],
        [0, 0, 0x35],
        [0, 0xc0, 0x2f],
        [0, 0xc0, 0x30],
        [0, 0, 0x9c],
        [0, 0, 0x0a],
        [1, 0, 0x80],
    ] {
        sslv2.extend_from_slice(&suite);
    }
    sslv2.extend_from_slice(&[7u8; 16]);
    probes.push(("sslv2_hello", sslv2));
    probes.push((
        "malformed_hello",
        wire::record(wire::HANDSHAKE, 0x0301, &[1, 0, 0, 4, 3, 3, 0, 0]),
    ));
    let mut h = base(&p);
    h.suites = vec![0xfefe];
    probes.push(("no_common_cipher", h.record(env_ref)));
    let mut h = if has13 {
        p.tls13(TLS13_SUITES, &[0x2a2a], None)
    } else {
        p.legacy(code, &ecdhe)
    };
    h.set(10, list16(&[0x2a2a]));
    probes.push(("no_common_group", h.record(env_ref)));
    // One group, so that no retry for another one comes first.
    let mut h = if has13 {
        p.tls13(TLS13_SUITES, &[0x001d], Some(0x001d))
    } else {
        p.legacy(code, &ecdhe)
    };
    h.set(13, list16(&[0x2a2a]));
    probes.push(("no_common_signature", h.record(env_ref)));
    let mut h = base(&p);
    h.compression = vec![1];
    probes.push(("no_null_compression", h.record(env_ref)));
    let mut finished = vec![20, 0, 0, 12];
    finished.extend_from_slice(&[0u8; 12]);
    probes.push((
        "unexpected_message",
        wire::record(wire::HANDSHAKE, 0x0301, &finished),
    ));
    probes.push((
        "record_overflow",
        wire::record(wire::HANDSHAKE, 0x0301, &vec![0u8; 18_688]),
    ));
    probes.push(("bad_record", wire::record(99, 0x0301, &[0u8; 8])));
    probes.push((
        "alert_before_hello",
        wire::record(wire::ALERT, 0x0301, &[2, 40]),
    ));
    if has13 {
        let mut h = p.tls13(TLS13_SUITES, GROUPS, Some(0x001d));
        h.remove(13);
        probes.push(("missing_extension", h.record(env_ref)));
    }
    for (name, bytes) in probes {
        let mut a = p.raw(&bytes).await?;
        // A server that rejects a record from its header closes with the body unread, and the
        // reset that follows sometimes overtakes its alert.
        for _ in 0..extras::LOST_ALERT_RETRIES {
            if name != "record_overflow" || !matches!(a.reply, Reply::Closed) {
                break;
            }
            a = p.raw(&bytes).await?;
        }
        extras::note_trailer(&mut trailers, name, &a.x);
        reactions.insert(name.to_owned(), a.reply);
    }
    // Where a request is answered otherwise than bytes that are none, the methods the TLS
    // library tells apart from the others are asked too.
    if extras::tells_requests_apart(reactions.get("not_tls_garbage"), reactions.get("not_tls")) {
        for (name, request) in [
            ("not_tls_put", &b"PUT / HTTP/1.0\r\n\r\n"[..]),
            ("not_tls_delete", b"DELETE / HTTP/1.0\r\n\r\n"),
            ("not_tls_connect", b"CONNECT site:443 HTTP/1.0\r\n\r\n"),
        ] {
            reactions.insert(name.to_owned(), p.raw(request).await?.reply);
        }
    }
    if has13 {
        extras::key_shares(&p, &mut reactions, &mut trailers).await?;
    }
    for r in ["bad_record_mac", "bad_finished"] {
        unknown.push(format!("reactions.{r}: not probed"));
    }

    let mut peer_alerts = IndexMap::new();
    if versions.iter().any(|v| v == "tls1.2") {
        extras::after_flight(&p, &mut reactions, &mut trailers, &mut peer_alerts).await?;
    } else {
        unknown.push(
            "reactions.unknown_record_type, reactions.peer_alert: probed after a TLS 1.2 \
             flight, which this server does not send"
                .into(),
        );
    }
    let jarm = Some(extras::jarm(&p).await?);

    // Complete handshakes: ALPN, encrypted parts, tickets, resumption.
    let mut alpn = Alpn {
        no_overlap: Some(no_overlap),
        no_overlap_selected,
        ..Alpn::default()
    };
    if has13 {
        let mut h = p.tls13(TLS13_SUITES, GROUPS, None);
        h.set(16, alpn_body(&[UNKNOWN_PROTOCOL]));
        alpn.no_overlap_before_retry = Some(p.send(&h).await?.reply);
    }
    let both: Vec<&str> = [("1.3", "tls1.3"), ("1.2", "tls1.2")]
        .iter()
        .filter(|(_, n)| versions.iter().any(|v| v == n))
        .map(|(v, _)| *v)
        .collect();
    let mut sessions = Sessions::default();
    // The first ticket of each version, to compare with tickets of other handshakes.
    let mut first_tickets: Vec<(u16, full::Ticket)> = Vec::new();
    let mut encrypted_extensions = None;
    if both.is_empty() {
        unknown
            .push("sessions, alpn.protocols: complete handshakes need TLS 1.2 or 1.3".to_owned());
    } else {
        let choose = async |offer: &[&str]| -> Result<Option<String>, LabError> {
            let c = Client::new(&both, offer, false)?;
            Ok(c.handshake(addr, &opts.sni, env.clone(), p.waits)
                .await?
                .and_then(|h| h.alpn))
        };
        let asked: Vec<&str> = opts.alpn_asked.iter().map(String::as_str).collect();
        if asked.is_empty() {
            unknown.push("alpn.protocols: no ALPN name is registered for this protocol".into());
        }
        for offer in &asked {
            if choose(&[offer]).await?.as_deref() == Some(*offer) {
                alpn.protocols.push((*offer).to_owned());
            }
        }
        if let [a, b, ..] = asked.as_slice() {
            let first = choose(&[a, b]).await?;
            let second = choose(&[b, a]).await?;
            if let (Some(x), Some(y)) = (&first, &second) {
                alpn.preference = Some(if x == y { Order::Server } else { Order::Client });
                if x == y {
                    alpn.protocols.sort_by_key(|p| p != x);
                }
            }
        }
    }
    // What the session probes offer: one protocol an HTTP client has, or nothing.
    let usual: Vec<&str> = p.alpn.iter().map(String::as_str).collect();
    let one: Vec<&str> = usual.last().copied().into_iter().collect();
    let waits = p.waits;
    if both.contains(&"1.3") {
        let client = Client::new(&["1.3"], &usual, false)?;
        let full = client
            .handshake(addr, &opts.sni, env.clone(), waits)
            .await?;
        match full {
            Some(h) => {
                record_full13(&h, &mut sessions, &mut framing);
                first_tickets.extend(h.tickets.first().map(|t| (0x0304u16, *t)));
                certificates.clone_from(&h.certificates);
                encrypted_extensions = h.encrypted_extensions.map(|list| {
                    list.into_iter()
                        .map(|(t, d)| Extension {
                            ext_type: t,
                            data: (!d.is_empty()).then(|| hex::encode(d)),
                        })
                        .collect::<Vec<_>>()
                });
                if !h.tickets.is_empty() {
                    // Late enough for a lifetime counted from the full handshake to show,
                    // where the ticket lasts long enough to be offered then.
                    let waited = h.tickets.first().is_some_and(|t| {
                        u64::from(t.lifetime) > 2 * LIFETIME_SHOWS_AFTER.as_secs()
                    });
                    if waited {
                        tokio::time::sleep(LIFETIME_SHOWS_AFTER).await;
                    }
                    let again = client
                        .handshake(addr, &opts.sni, env.clone(), waits)
                        .await?;
                    sessions.tls13_resumption = again.as_ref().map(|h| h.resumed);
                    sessions.tls13_resumption_lifetime_lowered = again
                        .as_ref()
                        .filter(|h| waited && h.resumed)
                        .and_then(|h| h.tickets.first())
                        .zip(h.tickets.first())
                        .map(|(after, before)| after.lifetime < before.lifetime);
                    sessions.tls13_tickets_on_resumption =
                        again.filter(|h| h.resumed).map(|h| small(h.tickets.len()));
                    if sessions.tls13_resumption == Some(true) {
                        let other = Client::new(&["1.3"], &one, false)?;
                        other.handshake(addr, &opts.sni, env.clone(), waits).await?;
                        sessions.tls13_other_name = other
                            .handshake(addr, &opts.other_name, env.clone(), waits)
                            .await?
                            .map(|h| h.resumed);
                        sessions.tls13_chain_bounded =
                            chain_bounded(addr, opts, env.clone(), waits, &h.tickets).await?;
                    }
                }
            }
            None => unknown.push(
                "encrypted_extensions, sessions (TLS 1.3): the complete handshake failed".into(),
            ),
        }
    }
    if both.contains(&"1.2") {
        let client = Client::new(&["1.2"], &usual, false)?;
        let full = client
            .handshake(addr, &opts.sni, env.clone(), waits)
            .await?;
        match full {
            Some(h) => {
                if certificates.is_empty() {
                    certificates.clone_from(&h.certificates);
                }
                let ticket = h.tickets.first().copied();
                first_tickets.extend(ticket.map(|t| (0x0303u16, t)));
                sessions.tls12_ticket_lifetime_hint = ticket.map(|t| t.lifetime);
                sessions.tls12_ticket_len = ticket.map(|t| t.len);
                let again = client
                    .handshake(addr, &opts.sni, env.clone(), waits)
                    .await?;
                let resumed = again.as_ref().map(|h| h.resumed);
                if ticket.is_some() {
                    sessions.tls12_ticket_resumption = resumed;
                    sessions.tls12_renews_ticket =
                        again.filter(|h| h.resumed).map(|h| !h.tickets.is_empty());
                } else {
                    sessions.tls12_ticket_resumption = Some(false);
                }
                let ids = Client::new(&["1.2"], &one, true)?;
                let by_id = ids.handshake(addr, &opts.sni, env.clone(), waits).await?;
                sessions.tls12_session_id_resumption = ids
                    .handshake(addr, &opts.sni, env.clone(), waits)
                    .await?
                    .map(|h| h.resumed);
                // The ServerHello of a resumption, to the hello the full one was read from:
                // by ticket where that resumed, else by session id.
                let offered = if sessions.tls12_ticket_resumption == Some(true) {
                    Some(&h)
                } else {
                    by_id
                        .as_ref()
                        .filter(|_| sessions.tls12_session_id_resumption == Some(true))
                };
                if let Some(made) = offered {
                    let by_ticket = sessions.tls12_ticket_resumption == Some(true);
                    sessions.tls12_resumption_extensions =
                        resumed_hello(&p, made, by_ticket).await?;
                    if sessions.tls12_resumption_extensions.is_none() {
                        unknown.push(
                            "server_hello.tls12_resumption_extensions: the session was not \
                             resumed for the hello that reads them"
                                .into(),
                        );
                    }
                }
                if sessions.tls12_ticket_resumption == Some(true)
                    || sessions.tls12_session_id_resumption == Some(true)
                {
                    let ids_only = sessions.tls12_ticket_resumption != Some(true);
                    let other = Client::new(&["1.2"], &one, ids_only)?;
                    other.handshake(addr, &opts.sni, env.clone(), waits).await?;
                    sessions.tls12_other_name = other
                        .handshake(addr, &opts.other_name, env.clone(), waits)
                        .await?
                        .map(|h| h.resumed);
                }
            }
            None => unknown.push("sessions (TLS 1.2): the complete handshake failed".into()),
        }
    }
    sessions.ticket_key_name_len =
        extras::key_name_len(addr, opts, env.clone(), waits, &usual, &first_tickets).await?;
    if sessions.tls13_resumption == Some(true) {
        unknown.push("sessions.tls13_ticket_use: a ticket was not offered twice".into());
        unknown.push("sessions.tls13_ticket_age_tolerance_ms: not probed".into());
        if sessions.tls13_chain_bounded.is_none()
            && sessions.tls13_resumption_lifetime_lowered != Some(true)
        {
            unknown.push(
                "sessions.tls13_session_lifetime: learning it takes 1.5 ticket lifetimes \
                 (lifetime_wait)"
                    .into(),
            );
        }
    }
    unknown.push("records.max_fragment: the flights seen were too small to show it".into());
    unknown.push(
        "post_handshake: renegotiation and heartbeats are not asked about once a handshake is \
         done"
            .into(),
    );
    let wait = opts.handshake_wait.unwrap_or(opts.lifetime_wait);
    let timeouts = if wait.is_zero() {
        unknown.push(
            "limits.handshake_timeout_ms, limits.first_byte_timeout_ms, \
             limits.handshake_idle_timeout_ms, reactions.timeout: not waited for"
                .into(),
        );
        None
    } else {
        Some(extras::timeouts(&p, wait).await?)
    };

    let static_rsa: Vec<u16> = legacy_suites
        .values
        .iter()
        .map(|s| s.0)
        .filter(|s| extras::is_static_rsa(*s))
        .collect();
    let strict = strict::observe(
        &p,
        &strict::Seen {
            legacy: legacy.map(|l| l.0),
            has13,
            tls12: versions.iter().any(|v| v == "tls1.2"),
            groups: &groups.values.iter().map(|g| g.0).collect::<Vec<_>>(),
            ecdhe: &ecdhe,
            static_rsa: &static_rsa,
            retry_cookie: retry.as_ref().is_some_and(|r| r.cookie_len > 0),
        },
        &mut unknown,
    )
    .await?;
    unknown.push(if strict.replies.contains_key("bad_key_share") {
        "reactions.bad_key_exchange: asked only with a TLS 1.3 key share that is no point of \
         its curve; no bad TLS 1.2 ECDHE or DHE ClientKeyExchange was sent"
            .into()
    } else {
        "reactions.bad_key_exchange: not probed".into()
    });

    let engine = base64::engine::general_purpose::STANDARD;
    Ok(TlsObservation {
        schema: OBSERVATION_SCHEMA.into(),
        tool: format!("rsh-lab {}", env!("CARGO_PKG_VERSION")),
        observed_at: crate::capture::rfc3339(env.as_ref()),
        sni: opts.sni.clone(),
        starttls: opts.starttls,
        versions,
        tls13_suites,
        legacy_suites,
        tls13_without_suite_falls_back: falls_back,
        groups,
        dhe,
        signature_schemes,
        missing_signature_algorithms: missing_sigalgs,
        legacy_hello,
        tls13_hello,
        retry,
        encrypted_extensions,
        alpn,
        names,
        downgrade_sentinel,
        honors_fallback_scsv: honors_fallback,
        reactions,
        sessions,
        framing,
        certificates: certificates.iter().map(|c| engine.encode(c)).collect(),
        unknown,
        jarm,
        trailers,
        peer_alerts,
        timeouts,
        strict: Some(strict),
    })
}

fn record_full13(h: &Handshake, sessions: &mut Sessions, framing: &mut Framing) {
    sessions.tls13_tickets = Some(small(h.tickets.len()));
    if let Some(t) = h.tickets.first() {
        sessions.tls13_ticket_lifetime = Some(t.lifetime);
        sessions.tls13_ticket_nonce_len = Some(t.nonce_len);
        sessions.tls13_ticket_len = Some(t.len);
    }
    framing.tls13_coalesced = coalesced(h.flight_records, h.flight_messages);
}

/// Whether a ticket issued on a resumption still resumes after the lifetime counted from the
/// full handshake is over. `None` when it was not asked or the answer is not clear.
async fn chain_bounded(
    addr: SocketAddr,
    opts: &ObserveOptions,
    env: Arc<dyn Env>,
    waits: Waits,
    tickets: &[full::Ticket],
) -> Result<Option<bool>, LabError> {
    let Some(life) = tickets.first().map(|t| u64::from(t.lifetime)) else {
        return Ok(None);
    };
    // Three quarters of a lifetime, twice.
    let step = Duration::from_millis(life.saturating_mul(750));
    if life == 0 || step.saturating_mul(2) > opts.lifetime_wait {
        return Ok(None);
    }
    let one: Vec<&str> = opts.alpn.last().map(String::as_str).into_iter().collect();
    let c = Client::new(&["1.3"], &one, false)?;
    c.handshake(addr, &opts.sni, env.clone(), waits).await?;
    c.keep_newest_ticket();
    tokio::time::sleep(step).await;
    let middle = c.handshake(addr, &opts.sni, env.clone(), waits).await?;
    if !middle.is_some_and(|h| h.resumed && !h.tickets.is_empty()) {
        return Ok(None);
    }
    tokio::time::sleep(step).await;
    Ok(c.handshake(addr, &opts.sni, env, waits)
        .await?
        .map(|h| !h.resumed))
}

/// One field that differs.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Difference {
    pub field: String,
    pub reference: Value,
    pub candidate: Value,
}

fn walk(path: &str, a: &Value, b: &Value, out: &mut Vec<Difference>) {
    match (a, b) {
        (Value::Object(x), Value::Object(y)) => {
            let keys: std::collections::BTreeSet<&String> = x.keys().chain(y.keys()).collect();
            for k in keys {
                let next = if path.is_empty() {
                    k.clone()
                } else {
                    format!("{path}.{k}")
                };
                walk(
                    &next,
                    x.get(k).unwrap_or(&Value::Null),
                    y.get(k).unwrap_or(&Value::Null),
                    out,
                );
            }
        }
        _ if a != b => out.push(Difference {
            field: path.to_owned(),
            reference: a.clone(),
            candidate: b.clone(),
        }),
        _ => {}
    }
}

/// The shape of each certificate (names, order, encodings, key and signature kinds; not the
/// values that differ between two installations).
fn shapes(o: &TlsObservation) -> Vec<String> {
    let engine = base64::engine::general_purpose::STANDARD;
    o.certificates
        .iter()
        .map(|c| {
            engine
                .decode(c)
                .ok()
                .and_then(|der| rsh_fingerprint::x509::parse_certificate(&der).ok())
                .map_or_else(
                    || "unreadable".to_owned(),
                    |p| rsh_fingerprint::x509::x509_shape_fingerprint(&p).value,
                )
        })
        .collect()
}

/// What `candidate` was asked that `reference` was not, among the single probes of `strict`:
/// an observation taken before a probe existed says nothing about it.
fn unasked_probes(reference: &Strict, candidate: &Strict) -> Vec<String> {
    candidate
        .replies
        .keys()
        .filter(|probe| !reference.replies.contains_key(*probe))
        .cloned()
        .collect()
}

/// The parts of an observation that only one of the two made, which [`compare`] therefore
/// leaves out: nothing can be said of them.
pub fn not_compared(reference: &TlsObservation, candidate: &TlsObservation) -> Vec<&'static str> {
    let made = |o: &TlsObservation| {
        [
            ("timeouts", o.timeouts.is_some()),
            (
                "sessions.tls13_chain_bounded",
                o.sessions.tls13_chain_bounded.is_some(),
            ),
            ("strict", o.strict.is_some()),
        ]
    };
    made(reference)
        .into_iter()
        .zip(made(candidate))
        .filter(|((_, a), (_, b))| a != b)
        .map(|((name, _), _)| name)
        .collect()
}

/// Where the behaviour of `candidate` differs from `reference`. Certificates are compared by
/// shape, under `certificates`. A field neither side observed is equal by absence: read
/// `unknown` too. A block only one side asked for (see [`not_compared`]) is left out and
/// logged.
pub fn compare(reference: &TlsObservation, candidate: &TlsObservation) -> Vec<Difference> {
    let mut candidate_times = candidate.clone();
    extras::align_timeouts(reference, &mut candidate_times);
    let candidate = &candidate_times;
    let skipped = not_compared(reference, candidate);
    if !skipped.is_empty() {
        tracing::warn!(blocks = ?skipped, "not compared: only one side observed these");
    }
    let value = |o: &TlsObservation| {
        let mut o = o.clone();
        if skipped.contains(&"timeouts") {
            o.timeouts = None;
        }
        if skipped.contains(&"sessions.tls13_chain_bounded") {
            o.sessions.tls13_chain_bounded = None;
        }
        if skipped.contains(&"strict") {
            o.strict = None;
        }
        // Questions an earlier observation did not ask.
        if reference.legacy_hello.cbc_extensions.is_none() {
            o.legacy_hello.cbc_extensions = None;
        }
        if reference.sessions.tls12_resumption_extensions.is_none() {
            o.sessions.tls12_resumption_extensions = None;
        }
        if reference
            .sessions
            .tls13_resumption_lifetime_lowered
            .is_none()
        {
            o.sessions.tls13_resumption_lifetime_lowered = None;
        }
        if let (Some(theirs), Some(dhe)) = (&reference.dhe, o.dhe.as_mut())
            && theirs.anonymous.is_empty()
        {
            dhe.anonymous.clear();
        }
        if let (Some(theirs), Some(s)) = (&reference.strict, o.strict.as_mut()) {
            for probe in unasked_probes(theirs, candidate.strict.as_ref().unwrap_or(theirs)) {
                s.replies.shift_remove(&probe);
                s.alert_versions.shift_remove(&probe);
                s.trailers.shift_remove(&probe);
            }
            // An alert the reference drew with no version beside it was taken before the
            // version of that probe's alert was recorded.
            s.alert_versions.retain(|probe, _| {
                theirs.alert_versions.contains_key(probe)
                    || !matches!(theirs.replies.get(probe), Some(Reply::Alert { .. }))
            });
            if theirs.empty_name_acknowledged.is_none() {
                s.empty_name_acknowledged = None;
            }
            if theirs.unprintable_name_acknowledged.is_none() {
                s.unprintable_name_acknowledged = None;
            }
            if theirs.longest_hello.is_none() {
                s.longest_hello = None;
            }
            if theirs.shares_over_list.is_none() {
                s.shares_over_list = None;
            }
            if theirs.recognised_extensions.is_none() {
                s.recognised_extensions = None;
            }
        }
        let strict = o.strict.iter_mut().flat_map(|s| s.replies.values_mut());
        let gave_up = o
            .timeouts
            .iter_mut()
            .flat_map(|t| [&mut t.silent, &mut t.partial, &mut t.trickle])
            .filter_map(|p| p.answer.as_mut());
        for reply in o
            .reactions
            .values_mut()
            .chain(o.peer_alerts.values_mut())
            .chain(strict)
            .chain(gave_up)
        {
            // A plain HTTP answer carries the time it was given: compare what precedes it.
            if let Reply::Other { start, data } = reply {
                if let Some(at) = start.find("Date: ") {
                    start.truncate(at);
                }
                // A numbered reply of a line protocol is its first line: whether a second
                // follows is a race between vsftpd's processes (`start` is escaped).
                if matches!(start.as_bytes(), [a, b, c, b' ', ..]
                    if [a, b, c].iter().all(|d| d.is_ascii_digit()))
                    && let Some(at) = start.find("\\r\\n")
                {
                    start.truncate(at);
                }
                *data = None;
            }
        }
        let mut v = serde_json::to_value(o).unwrap_or(Value::Null);
        if let Value::Object(m) = &mut v {
            // How the connection got to TLS is not TLS behaviour.
            for k in ["tool", "observed_at", "unknown", "certificates", "starttls"] {
                m.remove(k);
            }
        }
        v
    };
    let mut out = Vec::new();
    walk("", &value(reference), &value(candidate), &mut out);
    let (a, b) = (shapes(reference), shapes(candidate));
    if a != b {
        out.push(Difference {
            field: "certificates".into(),
            reference: a.into(),
            candidate: b.into(),
        });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_a_key_exchange() {
        let body = [3, 0, 29, 2, 0xaa, 0xbb, 8, 4, 0, 0];
        assert_eq!(key_exchange(&body), Some((0x001d, 0x0804)));
        for n in 0..body.len() - 3 {
            assert_eq!(key_exchange(&body[..n]), None, "{n}");
        }
        assert_eq!(key_exchange(&[1, 0, 29, 0, 8, 4]), None);
    }

    #[test]
    fn reads_dh_parameters() {
        let body = [0, 2, 0xfb, 0x01, 0, 1, 2, 0, 2, 9, 9, 4, 3];
        let (p, g, public) = dh_parameters(&body).unwrap();
        assert_eq!((p, g, public), (&[0xfb, 1][..], &[2][..], &[9, 9][..]));
        for n in 0..11 {
            assert!(dh_parameters(&body[..n]).is_none(), "{n}");
        }
    }

    /// A candidate observed without waiting for handshake timeouts (`tls-compare`), or before
    /// a block of probes existed, differs in nothing it was not asked.
    #[test]
    fn a_block_only_one_side_asked_for_is_left_out() {
        let text = std::fs::read_to_string(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../profiles/tls/nginx/1.30.9/observation.json"
        ))
        .unwrap();
        let mut reference: TlsObservation = serde_json::from_str(&text).unwrap();
        reference.timeouts = Some(Timeouts {
            waited_s: 100,
            silent: Patience::default(),
            partial: Patience::default(),
            trickle: Patience::default(),
        });
        reference.sessions.tls13_chain_bounded = Some(false);
        reference.strict = Some(Strict::default());
        let mut candidate = reference.clone();
        assert!(not_compared(&reference, &candidate).is_empty());
        assert!(compare(&reference, &candidate).is_empty());
        candidate.timeouts = None;
        candidate.sessions.tls13_chain_bounded = None;
        candidate.strict = None;
        for (a, b) in [(&reference, &candidate), (&candidate, &reference)] {
            assert_eq!(
                not_compared(a, b),
                ["timeouts", "sessions.tls13_chain_bounded", "strict"]
            );
            assert!(compare(a, b).is_empty(), "{:?}", compare(a, b));
        }
        // What both asked for is still compared.
        let mut newer = reference.clone();
        let asked = newer.strict.get_or_insert_default();
        asked.replies.insert("a_later_probe".into(), Reply::Closed);
        asked.alert_versions.insert("a_later_probe".into(), 0x0303);
        asked.empty_name_acknowledged = Some(true);
        // An alert recorded without its version, against one with it.
        let alert = Reply::Alert {
            level: 2,
            description: 47,
        };
        reference
            .strict
            .get_or_insert_default()
            .replies
            .insert("an_old_probe".into(), alert.clone());
        let asked = newer.strict.get_or_insert_default();
        asked.replies.insert("an_old_probe".into(), alert);
        asked.alert_versions.insert("an_old_probe".into(), 0x0303);
        assert!(
            compare(&reference, &newer).is_empty(),
            "{:?}",
            compare(&reference, &newer)
        );
        // What the reference was asked and the candidate did not answer stays a difference.
        assert!(!compare(&newer, &reference).is_empty());
        candidate.honors_fallback_scsv = Some(false);
        reference.honors_fallback_scsv = Some(true);
        let fields: Vec<String> = compare(&reference, &candidate)
            .into_iter()
            .map(|d| d.field)
            .collect();
        assert_eq!(fields, ["honors_fallback_scsv"]);
    }

    #[test]
    fn differences_are_named_by_field() {
        let a = serde_json::json!({"a": {"b": [1, 2]}, "c": 1});
        let b = serde_json::json!({"a": {"b": [2, 1]}, "c": 1, "d": true});
        let mut out = Vec::new();
        walk("", &a, &b, &mut out);
        let fields: Vec<&str> = out.iter().map(|d| d.field.as_str()).collect();
        assert_eq!(fields, ["a.b", "d"]);
    }
}
