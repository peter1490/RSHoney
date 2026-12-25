//! Probes of what a server does beyond its first answer to an ordinary hello: hellos and
//! records with something a strict stack refuses, plain requests of other methods, the record
//! version of its alerts, how it splits its flight after `max_fragment_length`, which groups
//! it holds equal, and what its encrypted flight holds.

use indexmap::IndexMap;
use rsh_base::Env;
use rsh_tls::codes::{CipherSuite, NamedGroup};
use rsh_tls::probe::{ClientShare, FirstFlight, read_first_flight};
use serde::{Deserialize, Serialize};

use super::wire::{self, Exchange, Hello, Reply, list16, sni_body, vec16};
use super::{
    Answer, Extension, LEGACY_SUITES, MAX_FRAGMENT_LENGTH, Order, Prober, TLS13_SUITES,
    established, extras,
};
use crate::error::LabError;

/// Elliptic-curve groups a TLS 1.2 key exchange can use.
const CURVES: &[u16] = &[0x001d, 0x0017, 0x0018, 0x0019, 0x001e];
/// Finite-field groups and the length of a public value of each.
const FFDHE: &[(u16, usize)] = &[
    (0x0100, 256),
    (0x0101, 384),
    (0x0102, 512),
    (0x0103, 768),
    (0x0104, 1024),
];
/// Extension types a strict server might not know.
const UNKNOWN_EXTENSION: u16 = 0x7777;
/// Extension types asked about twice: those TLS and its companions define, and those servers
/// are known to read. `pre_shared_key` is left out (it must come last).
const CANDIDATE_EXTENSIONS: &[u16] = &[
    0, 1, 5, 10, 11, 12, 13, 15, 16, 18, 19, 20, 21, 22, 23, 27, 28, 34, 35, 42, 43, 44, 45, 47,
    49, 50, 51, 13172, 64768, 65037, 65281,
];
/// `use_srtp`, a DTLS extension, and an offer of one profile.
const USE_SRTP: (u16, [u8; 5]) = (14, [0, 2, 0, 1, 0]);
/// The heartbeat record type (RFC 6520).
const HEARTBEAT: u8 = 24;
const EXTENDED_MASTER_SECRET: u16 = 23;
/// What a reply that begins with a protected record is written as: its bytes differ between
/// any two connections.
pub(super) const PROTECTED: &str = "a protected record";

/// Behaviour asked with probes added after the others: absent from observations taken before
/// them.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Strict {
    /// Answers by probe name.
    pub replies: IndexMap<String, Reply>,
    /// The record version of the alert a probe drew, by probe name.
    pub alert_versions: IndexMap<String, u16>,
    /// Text written in the clear after an alert, by probe name.
    #[serde(default, skip_serializing_if = "IndexMap::is_empty")]
    pub trailers: IndexMap<String, String>,
    /// A `server_name` whose host name is empty was acknowledged.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub empty_name_acknowledged: Option<bool>,
    /// The same for a host name with a space in it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unprintable_name_acknowledged: Option<bool>,
    /// The longest ClientHello that a header may announce without being refused at once.
    /// Absent where the longest a header can name was waited for.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub longest_hello: Option<u32>,
    /// The extension types a second copy of which was refused, asked only where a second copy
    /// of an unknown type passed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recognised_extensions: Option<Vec<u16>>,
    /// A CertificateRequest in the first flight.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub certificate_requested: Option<bool>,
    /// The TLS 1.2 suite chosen for a hello without `supported_groups`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub suite_without_groups: Option<CipherSuite>,
    /// The longest handshake record of the TLS 1.2 flight after `max_fragment_length` 512.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fragment_tls12: Option<u16>,
    /// The same for the protected records of a TLS 1.3 flight (content alone).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fragment_tls13: Option<u16>,
    /// EncryptedExtensions of that flight.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub encrypted_extensions_fragment: Option<Vec<Extension>>,
    /// EncryptedExtensions when the key share was of the server's first group.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub encrypted_extensions_first_group: Option<Vec<Extension>>,
    /// EncryptedExtensions when it was of another group.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub encrypted_extensions_other_group: Option<Vec<Extension>>,
    /// The groups of TLS 1.3 in runs a server holds equal: a share of any group of the best
    /// run is used, a share of a lower one draws a retry.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group_tuples: Option<Vec<Vec<NamedGroup>>>,
    /// Whose order picks between two shares of one run.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub share_preference: Option<Order>,
    /// Where the client's order wins: it is the order of its key shares, not of
    /// `supported_groups`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shares_over_list: Option<bool>,
    /// Whose order picks the curve of a TLS 1.2 key exchange.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub curve_preference: Option<Order>,
}

/// What the earlier probes found.
pub(super) struct Seen<'a> {
    /// The newest version up to TLS 1.2, by code.
    pub legacy: Option<u16>,
    pub has13: bool,
    pub tls12: bool,
    /// The groups found, in the order the server took them.
    pub groups: &'a [u16],
    pub ecdhe: &'a [u16],
    pub static_rsa: &'a [u16],
    /// The HelloRetryRequest holds a cookie.
    pub retry_cookie: bool,
}

fn alert_version(x: &Exchange) -> Option<u16> {
    wire::records(&x.data)
        .iter()
        .find(|r| r.0 == wire::ALERT)
        .map(|r| r.1)
}

fn longest_handshake_record(x: &Exchange) -> Option<u16> {
    wire::records(&x.data)
        .iter()
        .filter(|r| r.0 == wire::HANDSHAKE)
        .filter_map(|r| u16::try_from(r.2.len()).ok())
        .max()
}

fn extensions(list: &[(u16, Vec<u8>)]) -> Vec<Extension> {
    list.iter()
        .map(|(t, d)| Extension {
            ext_type: *t,
            data: (!d.is_empty()).then(|| hex::encode(d)),
        })
        .collect()
}

/// A key share entry: group and key.
fn entry(group: u16, key: &[u8]) -> Vec<u8> {
    let mut out = group.to_be_bytes().to_vec();
    out.extend_from_slice(&vec16(key));
    out
}

/// A share for `group` that need not be completed: a real key where one can be made, else a
/// value of a finite-field group's length below its prime.
fn any_share(group: u16, env: &dyn Env) -> Option<Vec<u8>> {
    if let Some(share) = ClientShare::generate(group, env) {
        return Some(entry(group, share.public()));
    }
    let len = FFDHE.iter().find(|(g, _)| *g == group)?.1;
    let mut key = vec![0u8; len];
    env.fill_random(&mut key);
    if let Some(first) = key.first_mut() {
        *first &= 0x7f;
    }
    Some(entry(group, &key))
}

impl Prober {
    /// A TLS 1.3 hello offering `groups` with the shares `entries`.
    pub(super) fn shares(&self, groups: &[u16], entries: &[Vec<u8>]) -> Hello {
        let mut h = self.tls13(TLS13_SUITES, groups, None);
        let list: Vec<u8> = entries.iter().flatten().copied().collect();
        h.set(51, vec16(&list));
        h
    }

    /// The first flight of a TLS 1.3 server for `hello`, completed with `share`.
    async fn flight13(
        &self,
        mut hello: Hello,
        share: &ClientShare,
    ) -> Result<Option<FirstFlight>, LabError> {
        hello.set(51, vec16(&entry(share.group(), share.public())));
        let message = hello.message(self.env.as_ref());
        let a = self
            .raw(&wire::record(
                wire::HANDSHAKE,
                hello.record_version,
                &message,
            ))
            .await?;
        Ok(read_first_flight(&message, share, &a.x.data))
    }
}

/// Every probe of this module. What could not be asked is added to `unknown`.
pub(super) async fn observe(
    p: &Prober,
    seen: &Seen<'_>,
    unknown: &mut Vec<String>,
) -> Result<Strict, LabError> {
    let mut out = Strict::default();
    plain(p, &mut out).await?;
    if let Some(code) = seen.legacy {
        hellos(p, code, &mut out).await?;
        negotiation(p, code, seen, &mut out).await?;
    }
    if seen.tls12 {
        curves(p, seen, &mut out).await?;
        after_flight(p, &mut out).await?;
    }
    if seen.has13 {
        if seen.retry_cookie {
            unknown.push(
                "reactions.second_hello_violation: not asked of a server whose \
                 HelloRetryRequest holds a cookie"
                    .into(),
            );
        } else {
            second_hello(p, seen, &mut out).await?;
        }
    }
    if seen.has13 && !tls13(p, seen, &mut out).await? {
        unknown.push(
            "encrypted_extensions: max_fragment_length was not probed over TLS 1.3 (no flight \
             could be read)"
                .into(),
        );
    }
    out.longest_hello = longest_hello(p).await?;
    established::observe(p, seen, &mut out).await?;
    Ok(out)
}

/// Whether a header announcing a ClientHello of `length` bytes is refused before any of them
/// arrives.
async fn refused_at(p: &Prober, length: u32) -> Result<bool, LabError> {
    let mut start = vec![1];
    start.extend_from_slice(length.to_be_bytes().get(1..).unwrap_or(&[0; 3]));
    start.extend_from_slice(&[3, 3]);
    let waited = wire::patience(
        p.addr,
        &wire::record(wire::HANDSHAKE, 0x0301, &start),
        &[],
        p.waits.idle,
        p.waits.idle.saturating_mul(2),
        p.waits,
    )
    .await?;
    Ok(waited.closed_after.is_some() || !waited.answer.data.is_empty())
}

async fn longest_hello(p: &Prober) -> Result<Option<u32>, LabError> {
    let (mut taken, mut refused) = (1u32 << 10, (1u32 << 24) - 1);
    if !refused_at(p, refused).await? || refused_at(p, taken).await? {
        return Ok(None);
    }
    while refused.saturating_sub(taken) > 1 {
        let middle = taken.midpoint(refused);
        if refused_at(p, middle).await? {
            refused = middle;
        } else {
            taken = middle;
        }
    }
    Ok(Some(taken))
}

async fn ask(p: &Prober, out: &mut Strict, name: &str, bytes: &[u8]) -> Result<(), LabError> {
    let a = p.raw(bytes).await?;
    note(out, name, &a.x, a.reply);
    Ok(())
}

fn note(out: &mut Strict, name: &str, x: &Exchange, reply: Reply) {
    if let Some(v) = alert_version(x) {
        out.alert_versions.insert(name.to_owned(), v);
    }
    extras::note_trailer(&mut out.trailers, name, x);
    let reply = match reply {
        Reply::Other { .. } if x.data.first() == Some(&wire::APPLICATION_DATA) => Reply::Other {
            start: PROTECTED.to_owned(),
            data: None,
        },
        reply => reply,
    };
    out.replies.insert(name.to_owned(), reply);
}

/// Requests of methods beyond the usual four, and first bytes that are no hello.
async fn plain(p: &Prober, out: &mut Strict) -> Result<(), LabError> {
    for (name, request) in [
        ("method_put", &b"PUT / HTTP/1.0\r\n\r\n"[..]),
        ("method_delete", b"DELETE / HTTP/1.0\r\n\r\n"),
        ("method_patch", b"PATCH / HTTP/1.0\r\n\r\n"),
        ("method_propfind", b"PROPFIND / HTTP/1.0\r\n\r\n"),
        ("method_trace", b"TRACE / HTTP/1.0\r\n\r\n"),
        ("method_connect", b"CONNECT site:443 HTTP/1.0\r\n\r\n"),
    ] {
        ask(p, out, name, request).await?;
    }
    for (name, bytes) in [
        ("first_broken_handshake", vec![22, 4, 0, 0, 1, 0]),
        ("first_high_bytes", vec![0xff; 8]),
        ("first_heartbeat", wire::record(24, 0x0303, &[1, 0, 0])),
        ("first_ccs", wire::record(wire::CCS, 0x0301, &[1])),
        (
            "first_application_data",
            wire::record(wire::APPLICATION_DATA, 0x0302, &[0; 8]),
        ),
        (
            "oversized_message",
            wire::record(wire::HANDSHAKE, 0x0301, &[1, 0xff, 0xff, 0xff, 0]),
        ),
        // Too short even for its version.
        (
            "empty_hello",
            wire::record(wire::HANDSHAKE, 0x0301, &[1, 0, 0, 0]),
        ),
    ] {
        ask(p, out, name, &bytes).await?;
    }
    Ok(())
}

/// The hello message with `extra` appended inside it, its length made to fit.
fn with_trailing(mut message: Vec<u8>, extra: &[u8]) -> Vec<u8> {
    message.extend_from_slice(extra);
    let len = u32::try_from(message.len().saturating_sub(4)).unwrap_or(u32::MAX);
    if let Some(field) = message.get_mut(1..4) {
        field.copy_from_slice(len.to_be_bytes().get(1..).unwrap_or(&[0; 3]));
    }
    message
}

/// Hellos with one thing wrong.
async fn hellos(p: &Prober, code: u16, out: &mut Strict) -> Result<(), LabError> {
    let env = p.env.as_ref();
    let base = || p.legacy(code, LEGACY_SUITES);
    let name = |kind: u8, host: &[u8]| {
        let mut e = vec![kind];
        e.extend_from_slice(&vec16(host));
        e
    };
    let mut twice = base();
    twice.extensions.push((EXTENDED_MASTER_SECRET, Vec::new()));
    let mut unknown_twice = base();
    for _ in 0..2 {
        unknown_twice
            .extensions
            .push((UNKNOWN_EXTENSION, Vec::new()));
    }
    let mut no_groups = base();
    no_groups.set(10, list16(&[]));
    let server_name = |entries: Vec<u8>| {
        let mut h = base();
        h.set(0, vec16(&entries));
        h
    };
    let host = p.sni.as_bytes();
    let long = "a".repeat(300);
    for (probe, hello) in [
        ("duplicate_extension", twice),
        ("duplicate_unknown_extension", unknown_twice),
        ("empty_extension_list", no_groups),
        ("server_name_other_type", server_name(name(1, host))),
        (
            "server_name_twice",
            server_name([name(0, host), name(0, host)].concat()),
        ),
        ("server_name_nul", {
            let mut h = base();
            h.set(0, sni_body("a\0b"));
            h
        }),
        ("server_name_long", {
            let mut h = base();
            h.set(0, sni_body(&long));
            h
        }),
    ] {
        ask(p, out, probe, &hello.record(env)).await?;
    }
    for (probe, extension, body) in [
        ("server_name_empty", 0, Vec::new()),
        // A status_request that ends before its two lists.
        ("status_request_truncated", 5, vec![1, 0]),
        // An identity of 16 bytes and a binder of 32.
        ("tls12_pre_shared_key", 41, {
            let mut offer = vec16(&[vec16(&[7; 16]), vec![0; 4]].concat());
            offer.extend_from_slice(&vec16(&[&[32][..], &[9; 32]].concat()));
            offer
        }),
    ] {
        let mut h = base();
        h.set(extension, body);
        ask(p, out, probe, &h.record(env)).await?;
    }
    let mut srtp = base();
    srtp.extensions.push((USE_SRTP.0, USE_SRTP.1.to_vec()));
    ask(p, out, "use_srtp_over_tls", &srtp.record(env)).await?;
    // Which types are read at all matters only where an unknown one may come twice.
    if matches!(
        out.replies.get("duplicate_unknown_extension"),
        Some(Reply::Hello { .. })
    ) {
        // Only the alert a repeated extension draws counts: one empty copy of some types is
        // already malformed.
        let repeated = out.replies.get("duplicate_extension").cloned();
        let mut refused = Vec::new();
        for &t in CANDIDATE_EXTENSIONS {
            let mut h = base();
            match h.extensions.iter().find(|(x, _)| *x == t) {
                Some((_, data)) => {
                    let data = data.clone();
                    h.extensions.push((t, data));
                }
                None => h.extensions.extend([(t, Vec::new()), (t, Vec::new())]),
            }
            let reply = p.send(&h).await?.reply;
            if matches!(reply, Reply::Alert { .. }) && Some(&reply) == repeated.as_ref() {
                refused.push(t);
            }
        }
        out.recognised_extensions = Some(refused);
    }
    let trailing = with_trailing(base().message(env), b"zz");
    ask(
        p,
        out,
        "trailing_hello_bytes",
        &wire::record(wire::HANDSHAKE, 0x0301, &trailing),
    )
    .await?;
    // Alerts for hellos refused: which record version they carry.
    let mut bogus = base();
    bogus.legacy_version = 0x0200;
    ask(p, out, "bogus_version", &bogus.record(env)).await?;
    ask(
        p,
        out,
        "refused_suites",
        &p.legacy(code, &[0xfefe]).record(env),
    )
    .await
}

/// What needs no more than a hello to show: a certificate that cannot sign for the client,
/// a hello without groups, and the flight after `max_fragment_length`.
async fn negotiation(
    p: &Prober,
    code: u16,
    seen: &Seen<'_>,
    out: &mut Strict,
) -> Result<(), LabError> {
    let env = p.env.as_ref();
    if seen.tls12 && !seen.static_rsa.is_empty() {
        let mut h = p.legacy(0x0303, seen.static_rsa);
        h.set(13, list16(&[0x0403, 0x0503]));
        ask(p, out, "no_usable_signature", &h.record(env)).await?;
        // A ClientKeyExchange whose encrypted premaster secret is of no length.
        let h = p.legacy(0x0303, seen.static_rsa);
        let answered = |x: &Exchange| matches!(wire::reply(x), Reply::Hello { .. });
        let cke = wire::record(wire::HANDSHAKE, 0x0303, &[16, 0, 0, 2, 0, 0]);
        if let Some(x) = wire::exchange_if(p.addr, &h.record(env), answered, &cke, p.waits).await? {
            note(out, "rsa_premaster_empty", &x, wire::reply(&x));
        }
    }
    if !seen.ecdhe.is_empty() {
        let mut suites = seen.ecdhe.to_vec();
        suites.extend_from_slice(seen.static_rsa);
        let mut h = p.legacy(code, &suites);
        h.remove(10);
        let a = p.send(&h).await?;
        note(out, "no_supported_groups", &a.x, a.reply.clone());
        out.suite_without_groups = a.flight.server_hello.as_ref().map(|sh| sh.cipher_suite);
    }
    let mut h = p.legacy(code, LEGACY_SUITES);
    h.set(0, vec16(&[0, 0, 0]));
    let named = |a: &Answer| {
        a.flight
            .server_hello
            .as_ref()
            .map(|sh| sh.extensions.iter().any(|e| e.ext_type.0 == 0))
    };
    out.empty_name_acknowledged = named(&p.send(&h).await?);
    h.set(0, sni_body("no such host"));
    out.unprintable_name_acknowledged = named(&p.send(&h).await?);
    // The same, at version 1.2, in SSL 2.0 framing: RSA suites and a 16-byte challenge.
    let mut sslv2 = vec![0x80, 0x25, 1, 3, 3, 0, 0x0c, 0, 0, 0, 0x10];
    for suite in [[0u8, 0, 0x2f], [0, 0, 0x35], [0, 0, 0x9c], [0, 0, 0x9d]] {
        sslv2.extend_from_slice(&suite);
    }
    sslv2.extend_from_slice(&[7u8; 16]);
    ask(p, out, "sslv2_hello_12", &sslv2).await?;
    let fragment = |h: &mut Hello, code: u8| {
        h.extensions
            .insert(1.min(h.extensions.len()), (MAX_FRAGMENT_LENGTH, vec![code]));
    };
    let mut h = p.legacy(code, LEGACY_SUITES);
    fragment(&mut h, 1);
    let a = p.send(&h).await?;
    out.certificate_requested = a
        .flight
        .server_hello
        .as_ref()
        .map(|_| a.message(13).is_some());
    let acknowledged = a.flight.server_hello.as_ref().is_some_and(|sh| {
        sh.extensions
            .iter()
            .any(|e| e.ext_type.0 == MAX_FRAGMENT_LENGTH)
    });
    if acknowledged {
        out.fragment_tls12 = longest_handshake_record(&a.x);
    }
    let mut h = p.legacy(code, LEGACY_SUITES);
    fragment(&mut h, 5);
    ask(p, out, "invalid_max_fragment_length", &h.record(env)).await
}

/// Whose order picks the curve of a TLS 1.2 key exchange.
async fn curves(p: &Prober, seen: &Seen<'_>, out: &mut Strict) -> Result<(), LabError> {
    let mut curves = seen.groups.iter().filter(|g| CURVES.contains(g));
    let (Some(&a), Some(&b)) = (curves.next(), curves.next()) else {
        return Ok(());
    };
    if seen.ecdhe.is_empty() {
        return Ok(());
    }
    let chosen = async |groups: [u16; 2]| -> Result<Option<u16>, LabError> {
        let mut h = p.legacy(0x0303, seen.ecdhe);
        h.set(10, list16(&groups));
        let answer = p.send(&h).await?;
        Ok(answer
            .message(12)
            .and_then(super::key_exchange)
            .map(|(g, _)| g))
    };
    let (first, second) = (chosen([a, b]).await?, chosen([b, a]).await?);
    out.curve_preference = match (first, second) {
        (Some(x), Some(y)) if x == a && y == b => Some(Order::Client),
        (Some(x), Some(y)) if x == y => Some(Order::Server),
        _ => None,
    };
    Ok(())
}

/// Records sent after the server's TLS 1.2 flight.
async fn after_flight(p: &Prober, out: &mut Strict) -> Result<(), LabError> {
    for (name, second) in [
        ("alert_short", wire::record(wire::ALERT, 0x0303, &[2])),
        (
            "alert_unknown_level",
            wire::record(wire::ALERT, 0x0303, &[3, 112]),
        ),
        (
            "record_version_change",
            wire::record(wire::HANDSHAKE, 0x0301, &[16, 0, 0, 1, 0]),
        ),
        // A heartbeat request declaring far more payload than it carries. A server that
        // speaks RFC 6520 discards it; one that does not may answer the record type.
        (
            "heartbeat",
            wire::record(HEARTBEAT, 0x0303, &[1, 0x40, 0x00]),
        ),
    ] {
        if let Some(a) = extras::after(p, &second).await? {
            note(out, name, &a.x, a.reply);
        }
    }
    Ok(())
}

/// What the hello after a HelloRetryRequest is held to: variants of it, each sent on a
/// connection of its own.
async fn second_hello(p: &Prober, seen: &Seen<'_>, out: &mut Strict) -> Result<(), LabError> {
    let env = p.env.as_ref();
    // The first two groups a share can be made for; the server asks for one of them.
    let mut shares = seen
        .groups
        .iter()
        .filter_map(|g| ClientShare::generate(*g, env));
    let Some(first) = shares.next() else {
        return Ok(());
    };
    let other = shares.next();
    let groups: Vec<u16> = [Some(&first), other.as_ref()]
        .into_iter()
        .flatten()
        .map(ClientShare::group)
        .collect();
    let before = p.shares(&groups, &[]).message(env);
    // The same random and session id as the first hello.
    let again = |h: &Hello| {
        let mut m = h.message(env);
        if let (Some(to), Some(from)) = (m.get_mut(6..71), before.get(6..71)) {
            to.copy_from_slice(from);
        }
        m
    };
    let one = entry(first.group(), first.public());
    let plain = p.shares(&groups, std::slice::from_ref(&one));
    let mut early = plain.clone();
    early.set(42, Vec::new());
    let mut no_versions = plain.clone();
    no_versions.remove(43);
    let mut variants = vec![
        ("second_hello_early_data", again(&early)),
        ("second_hello_no_versions", again(&no_versions)),
        ("second_hello_trailing", with_trailing(again(&plain), b"zz")),
    ];
    if let Some(other) = &other {
        let two = p.shares(&groups, &[one, entry(other.group(), other.public())]);
        variants.insert(0, ("second_hello_two_shares", again(&two)));
    }
    let asked = wire::record(wire::HANDSHAKE, 0x0301, &before);
    for (name, message) in variants {
        let retried = |x: &Exchange| matches!(wire::reply(x), Reply::Retry { .. });
        let second = wire::record(wire::HANDSHAKE, 0x0303, &message);
        if let Some(x) = wire::exchange_if(p.addr, &asked, retried, &second, p.waits).await? {
            note(out, name, &x, wire::reply(&x));
        }
    }
    Ok(())
}

/// The protected flight and the groups of TLS 1.3. False: the flight after
/// `max_fragment_length` could not be asked for.
async fn tls13(p: &Prober, seen: &Seen<'_>, out: &mut Strict) -> Result<bool, LabError> {
    let mut asked_fragment = false;
    let env = p.env.as_ref();
    let shareable = |g: &u16| ClientShare::generate(*g, env);
    let first = seen.groups.first().copied();
    if let Some(share) = seen.groups.iter().find_map(shareable) {
        let mut h = p.shares(&[share.group()], &[]);
        h.extensions
            .insert(1.min(h.extensions.len()), (MAX_FRAGMENT_LENGTH, vec![1]));
        let flight = p.flight13(h, &share).await?;
        asked_fragment = flight.is_some();
        if let Some(f) = flight
            && f.encrypted_extensions
                .iter()
                .any(|e| e.0 == MAX_FRAGMENT_LENGTH)
        {
            out.fragment_tls13 = f
                .record_sizes
                .iter()
                .filter_map(|&n| u16::try_from(n).ok())
                .max();
            out.encrypted_extensions_fragment = Some(extensions(&f.encrypted_extensions));
        }
    }
    if let Some(share) = first.as_ref().and_then(shareable) {
        let h = p.shares(seen.groups, &[]);
        if let Some(f) = p.flight13(h, &share).await? {
            out.encrypted_extensions_first_group = Some(extensions(&f.encrypted_extensions));
            out.certificate_requested = Some(f.certificate_requested);
        }
    }
    if let Some(share) = seen
        .groups
        .iter()
        .filter(|g| Some(**g) != first)
        .find_map(shareable)
    {
        let h = p.shares(&[share.group()], &[]);
        if let Some(f) = p.flight13(h, &share).await? {
            out.encrypted_extensions_other_group = Some(extensions(&f.encrypted_extensions));
        }
    }
    protected_flight_records(p, seen, out).await?;
    bad_share(p, seen, out).await?;
    tuples(p, seen.groups, out).await?;
    Ok(asked_fragment)
}

/// Unprotected records after the TLS 1.3 flight: two compatibility ChangeCipherSpecs, and an
/// alert.
async fn protected_flight_records(
    p: &Prober,
    seen: &Seen<'_>,
    out: &mut Strict,
) -> Result<(), LabError> {
    let env = p.env.as_ref();
    let Some(share) = seen
        .groups
        .iter()
        .find_map(|&g| ClientShare::generate(g, env))
    else {
        return Ok(());
    };
    let mut h = p.shares(&[share.group()], &[]);
    h.set(51, vec16(&entry(share.group(), share.public())));
    let first = h.record(env);
    let ccs = wire::record(wire::CCS, 0x0303, &[1]);
    for (name, second) in [
        ("tls13_two_ccs", [ccs.clone(), ccs].concat()),
        (
            "tls13_plain_alert",
            wire::record(wire::ALERT, 0x0303, &[2, 48]),
        ),
    ] {
        if let Some(x) = wire::exchange_after(p.addr, &first, &second, p.waits).await? {
            let reply = wire::reply(&x);
            note(out, name, &x, reply);
        }
    }
    Ok(())
}

/// A P-256 share that is no point of the curve.
async fn bad_share(p: &Prober, seen: &Seen<'_>, out: &mut Strict) -> Result<(), LabError> {
    const P256: u16 = 0x0017;
    if !seen.groups.contains(&P256) {
        return Ok(());
    }
    let mut point = vec![0u8; 65];
    if let Some(form) = point.first_mut() {
        *form = 4;
    }
    let h = p.shares(&[P256], &[entry(P256, &point)]);
    ask(p, out, "bad_key_share", &h.record(p.env.as_ref())).await
}

/// Which neighbours of the server's order it holds equal.
async fn tuples(p: &Prober, groups: &[u16], out: &mut Strict) -> Result<(), LabError> {
    let env = p.env.as_ref();
    let mut runs: Vec<Vec<u16>> = Vec::new();
    let mut previous = None;
    for &group in groups {
        let equal = match previous {
            None => false,
            Some(best) => match any_share(group, env) {
                // A group no share can be made for starts a run of its own.
                None => false,
                Some(share) => {
                    let a = p.send(&p.shares(&[best, group], &[share])).await?;
                    !matches!(a.reply, Reply::Retry { group } if group == best)
                }
            },
        };
        match runs.last_mut() {
            Some(run) if equal => run.push(group),
            _ => runs.push(vec![group]),
        }
        previous = Some(group);
    }
    let pair = runs.iter().find_map(|r| match r.as_slice() {
        [a, b, ..] => Some((*a, *b)),
        _ => None,
    });
    if let Some((a, b)) = pair
        && let (Some(x), Some(y)) = (any_share(a, env), any_share(b, env))
    {
        let answer = p.send(&p.shares(&[b, a], &[y, x])).await?;
        out.share_preference = match answer
            .flight
            .server_hello
            .as_ref()
            .and_then(|sh| sh.key_share_group)
        {
            Some(g) if g.0 == a => Some(Order::Server),
            Some(g) if g.0 == b => Some(Order::Client),
            _ => None,
        };
        if out.share_preference == Some(Order::Client)
            && let (Some(x), Some(y)) = (any_share(a, env), any_share(b, env))
        {
            // The list says b first, the shares say a first.
            let answer = p.send(&p.shares(&[b, a], &[x, y])).await?;
            out.shares_over_list = answer
                .flight
                .server_hello
                .as_ref()
                .and_then(|sh| sh.key_share_group)
                .map(|g| g.0 == a);
        }
    }
    if !runs.is_empty() {
        out.group_tuples = Some(
            runs.into_iter()
                .map(|r| r.into_iter().map(NamedGroup).collect())
                .collect(),
        );
    }
    Ok(())
}
