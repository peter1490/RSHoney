//! From an observation to an `rsh-tls` persona, with where each value comes from, and the
//! check that serving the persona behaves as observed.

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use indexmap::IndexMap;
use rsh_base::Env;
use rsh_tls::identity::IdentityEntry;
use rsh_tls::persona::Limits;
use rsh_tls::{AcceptOptions, ServerIdentity, SessionCache, TlsPersona, accept_with};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use super::certificate;
use super::compile_strict;
use super::{
    AnonymousDh, Dh, Difference, Extension, ObserveOptions, Order, Patience, Reply, SessionId,
    Timeouts, TlsObservation, compare, observe,
};
use crate::error::LabError;

/// Extensions whose body the server computes; the others are sent as observed.
const COMPUTED: &[u16] = &[0, 1, 5, 16, 23, 35, 41, 43, 44, 51, 0xff01];
const MAX_FRAGMENT_LENGTH: u16 = 1;
/// Acknowledged only where the suite is a CBC suite, which most probes do not negotiate.
const ENCRYPT_THEN_MAC: u16 = 22;
const PRE_SHARED_KEY: u16 = 41;

/// A persona compiled from an observation.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CompiledTls {
    pub persona: TlsPersona,
    /// Persona field → how the observation settles it.
    pub provenance: IndexMap<String, String>,
    /// Fields left at the engine's default, and behaviour the persona cannot express.
    pub unknown: Vec<String>,
    /// What `TlsPersona::validate` warns about.
    pub warnings: Vec<String>,
}

pub(super) struct Build {
    pub(super) persona: Map<String, Value>,
    provenance: IndexMap<String, String>,
    pub(super) unknown: Vec<String>,
    /// The observation's text after alerts, by probe.
    trailers: IndexMap<String, String>,
}

impl Build {
    pub(super) fn put(&mut self, section: &str, key: &str, value: Value, from: &str) {
        let path = if section.is_empty() {
            key.to_owned()
        } else {
            format!("{section}.{key}")
        };
        self.provenance.insert(path, from.to_owned());
        if section.is_empty() {
            self.persona.insert(key.to_owned(), value);
            return;
        }
        if let Value::Object(m) = self
            .persona
            .entry(section.to_owned())
            .or_insert_with(|| json!({}))
        {
            m.insert(key.to_owned(), value);
        }
    }

    fn put_if<T: Serialize>(&mut self, section: &str, key: &str, value: Option<T>, from: &str) {
        match value {
            Some(v) => self.put(section, key, json!(v), from),
            None => {
                let dot = if section.is_empty() { "" } else { "." };
                self.unknown
                    .push(format!("{section}{dot}{key}: not observed"));
            }
        }
    }

    fn rules(list: &[Extension]) -> Vec<Value> {
        let mut out = Vec::new();
        for e in list {
            let mut rule = Map::new();
            rule.insert("type".into(), json!(e.ext_type));
            if let Some(data) = &e.data
                && !COMPUTED.contains(&e.ext_type)
            {
                rule.insert("data".into(), json!(data));
            }
            if e.ext_type == 44 {
                rule.insert("when".into(), json!("always"));
            }
            out.push(Value::Object(rule));
        }
        out
    }

    /// The reaction a persona can express for `reply`, drawn by the probe `probe`.
    pub(super) fn reaction(
        &mut self,
        name: &str,
        probe: &str,
        reply: &Reply,
        may_continue: bool,
    ) -> Option<Value> {
        let why = match reply {
            Reply::Alert { level, description } => {
                let mut alert =
                    json!({"action": "alert", "level": level, "description": description});
                if let (Some(text), Value::Object(m)) = (self.trailers.get(probe), &mut alert) {
                    m.insert("then_text".into(), json!(text));
                }
                return Some(alert);
            }
            Reply::Closed => return Some(json!({"action": "close"})),
            Reply::Hello { .. } | Reply::Retry { .. } if may_continue => {
                return Some(json!({"action": "continue"}));
            }
            Reply::Hello { .. } | Reply::Retry { .. } => {
                "the reference went on with the handshake".to_owned()
            }
            Reply::Silent => "the reference did not answer within the timeout; how long it waits \
                              was not observed"
                .to_owned(),
            Reply::Other { start, .. } => format!(
                "the reference answered with application bytes (\"{start}\"), which a persona \
                 cannot express"
            ),
        };
        self.unknown.push(format!("{name}: {why}"));
        None
    }
}

fn preference(o: Option<Order>) -> Option<Value> {
    o.map(|o| json!(o))
}

fn session_id(s: SessionId) -> Value {
    json!(s)
}

/// The bytes of a complete answer outside TLS, an HTTP page's `Date` value made the time of
/// sending; `None` for anything else.
pub(super) fn plain_answer(reply: &Reply) -> Option<Vec<u8>> {
    let Reply::Other {
        data: Some(data), ..
    } = reply
    else {
        return None;
    };
    let mut bytes = hex::decode(data).ok()?;
    if !bytes.starts_with(b"HTTP/") {
        bytes.truncate(first_reply(&bytes));
        return Some(bytes);
    }
    let head = crate::util::find(&bytes, b"\r\n\r\n").unwrap_or(bytes.len());
    if let Some(at) = crate::util::find(bytes.get(..head)?, b"\r\nDate: ") {
        let from = at.checked_add(8)?;
        let len = crate::util::find(bytes.get(from..)?, b"\r\n")?;
        bytes.splice(from..from.checked_add(len)?, *b"{http_date}");
    }
    Some(bytes)
}

/// The length of `bytes` that answers: of a line protocol's numbered reply (`500 …`), its
/// first line. vsftpd writes a second line after some, by a race between its processes.
fn first_reply(bytes: &[u8]) -> usize {
    let numbered =
        matches!(bytes, [a, b, c, b' ', ..] if [a, b, c].iter().all(|d| d.is_ascii_digit()));
    match crate::util::find(bytes, b"\r\n") {
        Some(at) if numbered => at.saturating_add(2),
        _ => bytes.len(),
    }
}

pub(super) fn respond(bytes: &[u8]) -> Value {
    json!({"action": "respond", "data": hex::encode(bytes)})
}

/// What the server does with plain bytes: the answer to bytes that are no request
/// (`not_tls`), a rule per method whose answer differs, and the answer to an unknown record
/// type. Returns the reaction names it took care of.
fn plain_bytes(b: &mut Build, obs: &TlsObservation) -> BTreeSet<&'static str> {
    let mut done = BTreeSet::new();
    let Some(garbage) = obs.reactions.get("not_tls_garbage") else {
        return done;
    };
    // What bytes that are no request get: bytes, a closed connection or an alert.
    let fallback = plain_answer(garbage);
    let default = match (&fallback, garbage) {
        (Some(bytes), _) => Some(respond(bytes)),
        (None, Reply::Alert { .. } | Reply::Closed) => {
            b.reaction("reactions.not_tls", "not_tls_garbage", garbage, false)
        }
        // Nothing complete: `not_tls` is what the first probe showed, as compiled below.
        (None, _) => None,
    };
    let Some(default) = default else {
        return done;
    };
    done.insert("not_tls");
    b.put(
        "reactions",
        "not_tls",
        default,
        "the answer to bytes that are no request",
    );
    let mut rules: Vec<(Vec<u8>, Vec<&str>)> = Vec::new();
    for (name, prefix) in [
        ("not_tls", "GET "),
        ("not_tls_head", "HEAD "),
        ("not_tls_post", "POST "),
        ("not_tls_options", "OPTIO"),
        ("not_tls_put", "PUT "),
        ("not_tls_delete", "DELET"),
        ("not_tls_connect", "CONNE"),
    ] {
        let Some(reply) = obs.reactions.get(name) else {
            continue;
        };
        match plain_answer(reply) {
            Some(answer) if fallback.as_ref() != Some(&answer) => {
                match rules.iter_mut().find(|(a, _)| *a == answer) {
                    Some((_, prefixes)) => prefixes.push(prefix),
                    None => rules.push((answer, vec![prefix])),
                }
            }
            Some(_) => {}
            None if fallback.is_none() && reply == garbage => {}
            None => b.unknown.push(format!(
                "reactions.{name}: the answer to plain `{}` was not a complete response",
                prefix.trim_end()
            )),
        }
    }
    if !rules.is_empty() {
        let rules: Vec<Value> = rules
            .iter()
            .map(|(answer, prefixes)| json!({"prefixes": prefixes, "reaction": respond(answer)}))
            .collect();
        b.put(
            "reactions",
            "not_tls_prefixed",
            Value::Array(rules),
            "a plain request of each method",
        );
    }
    if let Some(answer) = obs.reactions.get("bad_record").and_then(plain_answer) {
        done.insert("bad_record");
        if fallback.as_ref() != Some(&answer) {
            b.put(
                "reactions",
                "first_record_unknown_type",
                respond(&answer),
                "a first record of a type TLS does not define",
            );
        }
        b.unknown
            .push("reactions.bad_record: a bad record after the first one was not observed".into());
    }
    done
}

/// The reactions the probes of broken input, and of hellos a server may or may not take, show.
fn probe_reactions(b: &mut Build, obs: &TlsObservation, plain: &BTreeSet<&'static str>) {
    for (name, reply) in &obs.reactions {
        // A server that writes a line after its alerts does so after this one too.
        let trailed = name == "inappropriate_fallback" && b.trailers.contains_key(name);
        if (name == "inappropriate_fallback" && !trailed)
            || name.starts_with("not_tls_")
            || plain.contains(name.as_str())
        {
            // Covered by honor_fallback_scsv, or by the rules for plain bytes.
            continue;
        }
        let (field, from) = match name.as_str() {
            "unlisted_key_share_after" => {
                let before = obs.reactions.get("unlisted_key_share");
                if before.is_some_and(|r| matches!(r, Reply::Alert { .. }))
                    != matches!(reply, Reply::Alert { .. })
                {
                    b.unknown.push(
                        "reactions.unlisted_key_share: a share for an unlisted group is refused \
                         only on one side of a usable one, which the persona cannot express"
                            .into(),
                    );
                }
                continue;
            }
            // The probe is a record of unknown type at the start of the connection.
            "bad_record" => (
                "first_record_unknown_type",
                "a first record of a type TLS does not define".to_owned(),
            ),
            "unlisted_key_share" => (
                "unlisted_key_share",
                "a key share for a group the hello does not list".to_owned(),
            ),
            "unknown_record_type" => (
                "unknown_record_type",
                "a record of unknown type after the server's flight".to_owned(),
            ),
            other => (other, format!("the answer to a {other} probe")),
        };
        if matches!(reply, Reply::Hello { .. } | Reply::Retry { .. }) {
            // Not broken for this server; an SSL 2 framed hello needs to be said to be.
            if name == "sslv2_hello" {
                b.put(
                    "reactions",
                    "sslv2_hello",
                    json!({"action": "continue"}),
                    "a ClientHello in SSL 2.0 framing was answered with a ServerHello",
                );
            }
            continue;
        }
        let path = format!("reactions.{field}");
        // Before a hello, a server may answer outside TLS; there is no alert of its own due.
        let answer = matches!(name.as_str(), "alert_before_hello" | "sslv2_hello")
            .then(|| plain_answer(reply))
            .flatten();
        let reaction = match answer {
            Some(bytes) => Some(respond(&bytes)),
            None => b.reaction(&path, name, reply, false),
        };
        if let Some(r) = reaction {
            b.put("reactions", field, r, &from);
        }
    }
    let legacy = &obs.legacy_hello;
    for (field, reply, probe, from) in [
        (
            "hello_without_extensions",
            &legacy.no_extensions_hello,
            "hello_without_extensions",
            "a hello without an extensions block",
        ),
        (
            "hello_empty_extensions_block",
            &legacy.bare_hello,
            "hello_empty_extensions_block",
            "a hello with an empty extensions block",
        ),
    ] {
        match reply {
            Some(Reply::Hello { .. } | Reply::Retry { .. }) | None => {}
            Some(reply) => {
                if let Some(r) = b.reaction(&format!("reactions.{field}"), probe, reply, false) {
                    b.put("reactions", field, r, from);
                }
            }
        }
    }
}

/// `reactions.peer_alert`: a rule for every answer the client's alerts drew.
fn peer_alerts(b: &mut Build, obs: &TlsObservation) {
    let mut rules: Vec<(Value, Vec<u8>)> = Vec::new();
    for (description, reply) in &obs.peer_alerts {
        let Ok(description) = description.parse::<u8>() else {
            continue;
        };
        let reaction = match (reply, plain_answer(reply)) {
            (_, Some(bytes)) => respond(&bytes),
            (Reply::Closed, _) => continue,
            (Reply::Alert { .. }, _) => {
                let name = format!("reactions.peer_alert.{description}");
                match b.reaction(&name, &name, reply, false) {
                    Some(r) => r,
                    None => continue,
                }
            }
            _ => {
                b.unknown.push(format!(
                    "reactions.peer_alert: what an alert {description} of the client drew was \
                     not a complete answer"
                ));
                continue;
            }
        };
        match rules.iter_mut().find(|(r, _)| *r == reaction) {
            Some((_, list)) => list.push(description),
            None => rules.push((reaction, vec![description])),
        }
    }
    if !rules.is_empty() {
        let rules: Vec<Value> = rules
            .into_iter()
            .map(|(reaction, descriptions)| {
                json!({"descriptions": descriptions, "reaction": reaction})
            })
            .collect();
        b.put(
            "reactions",
            "peer_alert",
            Value::Array(rules),
            "an alert of the client after the server's TLS 1.2 flight, each description",
        );
    }
}

/// The handshake's time limits, from how long the server waited for a silent client, one that
/// stopped after a few bytes and one that kept sending a byte a second.
fn timeouts(b: &mut Build, t: &Timeouts) {
    const SAME: u64 = 2;
    const UNSEEN_MARGIN_S: u64 = 60;
    let waited = t.waited_s;
    let (silent, partial, trickle) = (
        t.silent.closed_after_s,
        t.partial.closed_after_s,
        t.trickle.closed_after_s,
    );
    let near = |a: u64, b: u64| a.abs_diff(b) <= SAME;
    // The whole handshake: what closed a client that never stopped sending.
    let total = trickle;
    let defaults = Limits::default().handshake_timeout_ms;
    // Not closed while we waited: past the wait by a margin, so that the served persona is
    // seen to outlast it too.
    let at_least = waited.saturating_add(UNSEEN_MARGIN_S).saturating_mul(1000);
    let total_ms = match total {
        Some(s) => s.saturating_mul(1000),
        None => at_least.max(defaults),
    };
    let from = match total {
        Some(_) => "a client sending a byte a second was closed after this long",
        None => {
            b.unknown.push(format!(
                "limits.handshake_timeout_ms: a client sending a byte a second was not closed \
                 in {waited} s; the handshake's bound is at least that"
            ));
            "inferred: the time waited and a margin, for a bound that was not reached"
        }
    };
    if total.is_some() || at_least > defaults {
        b.put("limits", "handshake_timeout_ms", json!(total_ms), from);
    }
    // A bound of its own for silence between bytes.
    let idle = partial.filter(|&p| trickle.is_none_or(|t| t > p.saturating_add(SAME)));
    if let Some(p) = idle {
        b.put(
            "limits",
            "handshake_idle_timeout_ms",
            json!(p.saturating_mul(1000)),
            "a client that stopped after a few bytes was closed this long after",
        );
    }
    let usual = idle.or(total);
    match (silent, usual) {
        (Some(s), Some(u)) if !near(s, u) => b.put(
            "limits",
            "first_byte_timeout_ms",
            json!(s.saturating_mul(1000)),
            "a client that sent nothing was closed after this long",
        ),
        (None, Some(u)) if u.saturating_add(SAME) < waited => b.unknown.push(format!(
            "limits.first_byte_timeout_ms: a silent client was not closed in {waited} s"
        )),
        _ => {}
    }
    // What the server says when it gives up.
    let answers: Vec<&Reply> = [&t.partial, &t.silent, &t.trickle]
        .iter()
        .filter_map(|p| p.closed_after_s.and(p.answer.as_ref()))
        .collect();
    let closed_any = [&t.partial, &t.silent, &t.trickle]
        .iter()
        .any(|p: &&Patience| p.closed_after_s.is_some());
    if !closed_any {
        b.unknown.push(format!(
            "reactions.timeout: nothing was closed in {waited} s"
        ));
        return;
    }
    // Plain bytes are one answer when their first reply is (see [`first_reply`]).
    let reaction = match answers.first() {
        None => Some(json!({"action": "close"})),
        Some(first)
            if answers.iter().all(|a| {
                a == first || plain_answer(a).is_some_and(|x| plain_answer(first) == Some(x))
            }) =>
        {
            match plain_answer(first) {
                Some(bytes) => Some(respond(&bytes)),
                None => b.reaction("reactions.timeout", "timeout", first, false),
            }
        }
        Some(_) => {
            b.unknown
                .push("reactions.timeout: the answers on giving up differed".into());
            None
        }
    };
    if let Some(r) = reaction {
        b.put(
            "reactions",
            "timeout",
            r,
            "what was sent on giving up a handshake that was not finished",
        );
    }
}

/// Compiles `obs` into a persona named `name`. Fails when the observation does not hold
/// enough for a persona that loads (for instance no signature scheme at all).
pub fn compile(obs: &TlsObservation, name: &str) -> Result<CompiledTls, LabError> {
    let mut trailers = obs.trailers.clone();
    for (name, text) in obs.strict.iter().flat_map(|s| &s.trailers) {
        trailers.entry(name.clone()).or_insert_with(|| text.clone());
    }
    let mut b = Build {
        persona: Map::new(),
        provenance: IndexMap::new(),
        unknown: obs.unknown.clone(),
        trailers,
    };
    b.put("", "name", json!(name), "given to the compiler");
    b.put(
        "",
        "description",
        json!(format!(
            "Compiled by rsh-lab from the TLS behaviour observed for {:?} on {}.",
            obs.sni, obs.observed_at
        )),
        "the observation",
    );
    b.put("", "versions", json!(obs.versions), "one hello per version");
    let mut suites = obs.tls13_suites.values.clone();
    suites.extend(&obs.legacy_suites.values);
    b.put(
        "",
        "cipher_suites",
        json!(suites),
        "offered until refused, each choice removed: the order of the choices",
    );
    let orders = (obs.tls13_suites.preference, obs.legacy_suites.preference);
    if let (Some(a), Some(c)) = orders
        && a != c
    {
        b.unknown.push(
            "cipher_preference: TLS 1.3 and earlier versions choose by different orders; the \
             persona has one, taken from the earlier versions"
                .into(),
        );
    }
    b.put_if(
        "",
        "cipher_preference",
        preference(orders.1.or(orders.0)),
        "the same suites offered in reverse",
    );
    if let Some(falls_back) = obs.tls13_without_suite_falls_back {
        b.put(
            "",
            "tls13_without_common_suite",
            json!(if falls_back { "next_version" } else { "fail" }),
            "TLS 1.3 offered with no TLS 1.3 suite the server knows",
        );
    }
    b.put(
        "",
        "groups",
        json!(obs.groups.values),
        "HelloRetryRequests for an empty key share, or the curve of the key exchange",
    );
    b.put_if(
        "",
        "group_preference",
        preference(obs.groups.preference),
        "the same groups offered in reverse",
    );
    b.put(
        "",
        "signature_schemes",
        json!(obs.signature_schemes.values),
        "the scheme of the TLS 1.2 key exchange signature, each choice removed",
    );
    b.put_if(
        "",
        "signature_preference",
        preference(obs.signature_schemes.preference),
        "the same schemes offered in reverse",
    );
    b.put_if(
        "",
        "tls12_missing_signature_algorithms",
        obs.missing_signature_algorithms.as_ref(),
        "a TLS 1.2 hello without signature_algorithms",
    );

    if let Some(dh) = &obs.dhe {
        b.put(
            "dhe",
            "params",
            json!({"mode": "explicit", "p": dh.p, "g": dh.g}),
            "the DHE ServerKeyExchange to a client naming no FFDHE group",
        );
        b.put(
            "dhe",
            "pad_public_value",
            json!(dh.public_is_full_length),
            "inferred: whether that public value was as long as the prime",
        );
        b.put_if(
            "dhe",
            "negotiate_ffdhe",
            dh.negotiates_ffdhe,
            "a client naming ffdhe8192",
        );
        b.unknown
            .push("dhe.exponent_bits, dhe.on_no_common_ffdhe: not observable".into());
        if let Some(entries) = anonymous_groups(dh) {
            b.put(
                "dhe",
                "anonymous",
                json!(entries),
                "the ServerKeyExchange of anonymous suites, asked for one cipher strength at a \
                 time",
            );
        }
    }

    // ServerHello.
    let legacy = &obs.legacy_hello;
    // What a CBC suite adds is placed where the server put it among the others.
    let full = merged(
        &legacy.extensions,
        legacy.cbc_extensions.as_deref().unwrap_or_default(),
        &[ENCRYPT_THEN_MAC],
    );
    let tls12 = Build::rules(&full);
    b.put(
        "server_hello",
        "tls12_extensions",
        json!(tls12),
        if full.len() == legacy.extensions.len() {
            "the ServerHello of TLS 1.2 or below, to a hello offering the usual extensions"
        } else {
            "the ServerHello of TLS 1.2 or below, to a hello offering the usual extensions; \
             encrypt_then_mac from the one to CBC suites alone"
        },
    );
    if let Some(resumed) = &obs.sessions.tls12_resumption_extensions {
        // The resumption asked about offers no max_fragment_length (the session was made
        // without it) and resumes an AEAD suite where the server has one: both are taken
        // from the full handshake, as OpenSSL repeats them.
        let list = merged(resumed, &full, &[MAX_FRAGMENT_LENGTH, ENCRYPT_THEN_MAC]);
        let rules = Build::rules(&list);
        b.put(
            "server_hello",
            "tls12_resumption_extensions",
            json!(rules),
            if list.len() == resumed.len() {
                "the ServerHello resuming a TLS 1.2 session, to the same offer"
            } else {
                "the ServerHello resuming a TLS 1.2 session, to the same offer; \
                 max_fragment_length and encrypt_then_mac, which that could not show, as in the \
                 full handshake"
            },
        );
    }
    if !obs.tls13_hello.is_empty() {
        let mut tls13 = Build::rules(&obs.tls13_hello);
        if obs.sessions.tls13_resumption == Some(true) {
            tls13.push(json!({"type": PRE_SHARED_KEY}));
            b.unknown.push(
                "server_hello.tls13_extensions: the place of pre_shared_key in a resumed \
                 ServerHello was not observed; it is listed last"
                    .into(),
            );
        }
        b.put(
            "server_hello",
            "tls13_extensions",
            json!(tls13),
            "the ServerHello of TLS 1.3",
        );
    }
    b.put_if(
        "server_hello",
        "random",
        legacy
            .unix_time_random
            .map(|t| if t { "unix_time_prefix" } else { "random" }),
        "the first four bytes of the ServerHello random against the clock",
    );
    let plain = legacy.session_id_without_ticket.or(legacy.session_id);
    b.put_if(
        "server_hello",
        "session_id",
        plain.map(session_id),
        "the session id of the ServerHello",
    );
    if legacy.session_id.is_some() && legacy.session_id != plain {
        b.put_if(
            "server_hello",
            "session_id_with_ticket",
            legacy.session_id.map(session_id),
            "the session id when the client offered a ticket extension",
        );
    }
    b.put_if(
        "server_hello",
        "empty_extensions_block",
        legacy
            .empty_extensions_block
            .map(|e| if e { "empty" } else { "omit" }),
        "a hello without extensions",
    );
    if let Some(ee) = compile_strict::encrypted_extensions(obs) {
        let rules = Build::rules(&ee);
        b.put(
            "",
            "encrypted_extensions",
            json!(rules),
            "EncryptedExtensions of a complete TLS 1.3 handshake, read with its secrets",
        );
    }
    if let Some(retry) = &obs.retry {
        let rules = Build::rules(&retry.extensions);
        b.put(
            "hello_retry",
            "extensions",
            json!(rules),
            "a HelloRetryRequest",
        );
        b.put("hello_retry", "enabled", json!(true), "a HelloRetryRequest");
        b.put(
            "hello_retry",
            "cookie_len",
            json!(retry.cookie_len),
            "the cookie of the HelloRetryRequest",
        );
        b.put_if(
            "hello_retry",
            "prefer_server_group",
            retry.prefer_server_group,
            "a key share for a group the server ranks second",
        );
    }

    // ALPN and server names.
    b.put(
        "alpn",
        "protocols",
        json!(obs.alpn.protocols),
        if obs.starttls.is_none() {
            "h2, http/1.1 and http/1.0 offered one at a time and together (no other protocol asked)"
        } else {
            "the protocol's registered ALPN name offered, where it has one"
        },
    );
    b.put_if(
        "alpn",
        "preference",
        preference(obs.alpn.preference),
        "two names offered in both orders",
    );
    if let Some(reply) = &obs.alpn.no_overlap
        && let Some(r) = b.reaction("alpn.on_no_overlap", "alpn.on_no_overlap", reply, true)
    {
        b.put("alpn", "on_no_overlap", r, "an unknown protocol offered");
    }
    if let Some(protocol) = &obs.alpn.no_overlap_selected
        && !obs.alpn.protocols.is_empty()
    {
        b.put(
            "alpn",
            "fallback",
            json!(protocol),
            "named in the ServerHello to a client that offered only an unknown protocol",
        );
    }
    if let Some(Reply::Alert { .. }) = &obs.alpn.no_overlap_before_retry {
        b.put(
            "alpn",
            "before_hello_retry",
            json!(true),
            "an unknown protocol offered by a hello that would be asked to retry",
        );
    }
    if let Some(r) = b.reaction("sni.on_unknown", "sni.on_unknown", &obs.names.unknown, true) {
        b.put(
            "sni",
            "on_unknown",
            r,
            "a name the server is not configured for",
        );
    }
    if let (Some(true), Some(unknown)) = (obs.names.acked, obs.names.acked_unknown) {
        b.put(
            "sni",
            "ack",
            json!(if unknown { "any" } else { "matched" }),
            "server_name in the ServerHello for the site's name and for another",
        );
    }

    sessions(&mut b, obs);

    // Records, downgrade, reactions.
    let coalesced = [obs.framing.tls13_coalesced, obs.framing.tls12_coalesced];
    if let [Some(a), Some(c)] = coalesced
        && a != c
    {
        b.unknown.push(
            "records.coalesce_handshake: differs between TLS 1.3 and 1.2; taken from 1.3".into(),
        );
    }
    b.put_if(
        "records",
        "coalesce_handshake",
        coalesced.into_iter().flatten().next(),
        "handshake messages against records in the first flight",
    );
    let reads = [obs.framing.tls13_one_read, obs.framing.tls12_one_read];
    b.put_if(
        "records",
        "single_write_flight",
        reads.into_iter().flatten().next(),
        "inferred: whether the first flight arrived in one read over loopback",
    );
    b.put_if(
        "records",
        "tls13_compat_ccs",
        obs.framing.compat_ccs.as_ref(),
        "ChangeCipherSpec with and without a client session id",
    );
    b.put_if(
        "downgrade",
        "sentinel",
        obs.downgrade_sentinel,
        "the random of a TLS 1.2 ServerHello",
    );
    b.put_if(
        "downgrade",
        "honor_fallback_scsv",
        obs.honors_fallback_scsv,
        "TLS_FALLBACK_SCSV with an older version",
    );
    let plain = plain_bytes(&mut b, obs);
    probe_reactions(&mut b, obs, &plain);
    peer_alerts(&mut b, obs);
    if let Some(t) = &obs.timeouts {
        timeouts(&mut b, t);
    }
    compile_strict::strictness(&mut b, obs);

    let persona: TlsPersona = serde_json::from_value(Value::Object(b.persona))
        .map_err(|e| LabError::Invalid(format!("the observation makes no persona: {e}")))?;
    let warnings = persona
        .validate()
        .map_err(|e| LabError::Invalid(format!("the observation makes no persona: {e}")))?
        .iter()
        .map(|w| format!("{w:?}"))
        .collect();
    b.unknown.push(
        "certificate chain: not part of a persona, and no chain template is derived from the \
         observed certificates"
            .into(),
    );
    let left = defaults(&persona, &b.provenance, &b.unknown)?;
    b.unknown.extend(left);
    Ok(CompiledTls {
        persona,
        provenance: b.provenance,
        unknown: b.unknown,
        warnings,
    })
}

/// The fields of `persona` that neither `provenance` nor `unknown` names. They hold the
/// engine's default, which says nothing of the reference, so each is listed as unknown.
fn defaults(
    persona: &TlsPersona,
    provenance: &IndexMap<String, String>,
    unknown: &[String],
) -> Result<Vec<String>, LabError> {
    let mut persona = serde_json::to_value(persona)
        .map_err(|e| LabError::Invalid(format!("the persona cannot be read back: {e}")))?;
    // One order in every program, whatever the features `serde_json` is built with.
    persona.sort_all_objects();
    // An entry names one field or several before its first colon.
    let named = |path: &str| {
        unknown
            .iter()
            .filter_map(|u| u.split_once(':'))
            .any(|(fields, _)| fields.split(", ").any(|f| f == path))
    };
    let mut out = Vec::new();
    let mut leaf = |path: String, value: &Value| {
        if !provenance.contains_key(&path) && !named(&path) {
            let shown: String = value.to_string().chars().take(80).collect();
            out.push(format!("{path}: left at the engine's default, {shown}"));
        }
    };
    for (key, value) in persona.as_object().into_iter().flatten() {
        match value {
            Value::Object(section) if !provenance.contains_key(key) => {
                for (field, value) in section {
                    leaf(format!("{key}.{field}"), value);
                }
            }
            value => leaf(key.clone(), value),
        }
    }
    Ok(out)
}

fn sessions(b: &mut Build, obs: &TlsObservation) {
    let s = &obs.sessions;
    let had12 = s.tls12_ticket_resumption.is_some() || s.tls12_session_id_resumption.is_some();
    if had12 {
        b.put(
            "sessions",
            "tls12_tickets",
            json!(s.tls12_ticket_len.is_some()),
            "NewSessionTicket in a complete TLS 1.2 handshake",
        );
        b.put_if(
            "sessions",
            "tls12_ticket_lifetime_hint",
            s.tls12_ticket_lifetime_hint,
            "the ticket's lifetime hint",
        );
        b.put_if(
            "sessions",
            "tls12_ticket_resumption",
            s.tls12_ticket_resumption,
            "a second handshake offering the ticket",
        );
        b.put_if(
            "sessions",
            "tls12_session_id_resumption",
            s.tls12_session_id_resumption,
            "a second handshake offering the session id",
        );
        if let Some(v) = s.tls12_renews_ticket {
            b.put(
                "sessions",
                "tls12_renew_ticket_on_resumption",
                json!(v),
                "NewSessionTicket on the resumed handshake",
            );
        }
        b.put_if(
            "sessions",
            "tls12_resume_under_other_name",
            s.tls12_other_name,
            "the session offered under another server name",
        );
        if let Some(hint) = s.tls12_ticket_lifetime_hint.filter(|h| *h > 0) {
            b.put(
                "sessions",
                "tls12_session_lifetime",
                json!(hint),
                "inferred from the ticket's lifetime hint, not waited out",
            );
        }
        b.unknown.push("sessions.ems_mismatch: not probed".into());
    }
    if let Some(count) = s.tls13_tickets {
        b.put(
            "sessions",
            "tls13_ticket_count",
            json!(count),
            "NewSessionTickets after a complete TLS 1.3 handshake",
        );
    }
    if let Some(v) = s.tls13_ticket_lifetime {
        b.put("sessions", "tls13_ticket_lifetime", json!(v), "the ticket");
    }
    if let Some(v) = s.tls13_ticket_nonce_len {
        b.put("sessions", "tls13_ticket_nonce_len", json!(v), "the ticket");
    }
    let lens = (s.tls13_ticket_len, s.tls12_ticket_len);
    if let Some(len) = lens.0.or(lens.1) {
        b.put("sessions", "ticket_len", json!(len), "the ticket");
    }
    if let (Some(a), Some(c)) = lens
        && a != c
    {
        b.put(
            "sessions",
            "tls12_ticket_len",
            json!(c),
            "the ticket of a TLS 1.2 handshake",
        );
    }
    if let Some(n) = s.ticket_key_name_len {
        // Every ticket must keep 16 random bytes beside the name.
        let shortest = [lens.0, lens.1].into_iter().flatten().min();
        if shortest.is_some_and(|len| len >= u16::from(n) + 16) {
            b.put(
                "sessions",
                "ticket_key_name_len",
                json!(n),
                "the bytes tickets of separate handshakes all began with",
            );
        }
    }
    // Resumption needs the ServerHello's extension list to name pre_shared_key.
    if obs.tls13_hello.is_empty() {
        if s.tls13_resumption == Some(true) {
            b.unknown.push(
                "sessions.tls13_psk_resumption: the reference resumes, but its TLS 1.3 \
                 ServerHello was not observed"
                    .into(),
            );
        }
    } else if let Some(v) = s.tls13_resumption {
        b.put(
            "sessions",
            "tls13_psk_resumption",
            json!(v),
            "a second handshake offering the ticket",
        );
    }
    if let Some(v) = s.tls13_tickets_on_resumption {
        b.put(
            "sessions",
            "tls13_ticket_count_on_resumption",
            json!(v),
            "NewSessionTickets on the resumed handshake",
        );
    }
    if let Some(v) = s.tls13_other_name {
        b.put(
            "sessions",
            "tls13_resume_under_other_name",
            json!(v),
            "the ticket offered under another server name",
        );
    }
    if s.tls13_resumption_lifetime_lowered == Some(true) {
        b.put(
            "sessions",
            "tls13_resumption_lifetime_remaining",
            json!(true),
            "a ticket issued on resumption two seconds after the full handshake had a shorter \
             lifetime than the first",
        );
    }
    if s.tls13_chain_bounded == Some(false) {
        b.put(
            "sessions",
            "tls13_session_lifetime",
            json!(0),
            "a ticket issued on resumption still resumed 1.5 lifetimes after the full \
             handshake",
        );
    }
}

/// `base`, with each of `types` that only `other` has, after the extension that precedes it
/// there.
fn merged(base: &[Extension], other: &[Extension], types: &[u16]) -> Vec<Extension> {
    let mut out = base.to_vec();
    let mut after = 0;
    for e in other {
        match out.iter().position(|o| o.ext_type == e.ext_type) {
            Some(at) => after = at + 1,
            None if types.contains(&e.ext_type) => {
                out.insert(after.min(out.len()), e.clone());
                after += 1;
            }
            None => {}
        }
    }
    out
}

/// `dhe.anonymous`: one entry for each run of strengths with one group, the last without a
/// bound. `None` when every anonymous suite takes the parameters of the others.
fn anonymous_groups(dh: &Dh) -> Option<Vec<Value>> {
    let mut sorted: Vec<&AnonymousDh> = dh.anonymous.iter().collect();
    sorted.sort_by_key(|a| a.key_bits);
    let mut runs: Vec<&AnonymousDh> = Vec::new();
    for a in sorted {
        match runs.last_mut() {
            Some(last) if (&last.p, &last.g) == (&a.p, &a.g) => *last = a,
            _ => runs.push(a),
        }
    }
    if runs.iter().all(|a| (&a.p, &a.g) == (&dh.p, &dh.g)) {
        return None;
    }
    let last = runs.len().saturating_sub(1);
    Some(
        runs.iter()
            .enumerate()
            .map(|(i, a)| {
                let params = json!({"mode": "explicit", "p": a.p, "g": a.g});
                if i == last {
                    json!({"params": params})
                } else {
                    json!({"max_key_bits": a.key_bits, "params": params})
                }
            })
            .collect(),
    )
}

/// An identity for serving a compiled persona: a chain of the observed one's shape with keys of
/// its own ([`certificate::identity_of`]), or, where no shape can be read from it, a
/// self-signed certificate for the observed name with the key type of the observed leaf.
fn identity(obs: &TlsObservation, env: &dyn Env) -> Result<ServerIdentity, LabError> {
    let chain: Vec<Vec<u8>> = obs
        .certificates
        .iter()
        .filter_map(|c| base64::engine::general_purpose::STANDARD.decode(c).ok())
        .collect();
    match certificate::identity_of(&chain, vec![obs.sni.clone()], env) {
        Ok(identity) => Ok(identity),
        Err(_) => self_signed(obs, env),
    }
}

fn self_signed(obs: &TlsObservation, env: &dyn Env) -> Result<ServerIdentity, LabError> {
    // id-ecPublicKey, as it appears in a SubjectPublicKeyInfo.
    const EC_KEY: &[u8] = &[0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
    let leaf = obs
        .certificates
        .first()
        .and_then(|c| base64::engine::general_purpose::STANDARD.decode(c).ok())
        .unwrap_or_default();
    let ec = leaf.windows(EC_KEY.len()).any(|w| w == EC_KEY);
    let (key, signature) = if ec {
        (json!({"type": "ecdsa_p256"}), "ecdsa_sha256")
    } else {
        (json!({"type": "rsa", "bits": 2048}), "rsa_sha256")
    };
    let template = json!({
        "leaf": {
            "serial": {"mode": "random", "bytes": 16},
            "signature": signature,
            "subject": [{"attr": "CN", "value": obs.sni, "encoding": "utf8"}],
            "validity": {
                "not_before": {"mode": "relative", "seconds": -3600},
                "not_after": {"mode": "relative", "seconds": 7_776_000},
            },
            "key": key,
            "extensions": [{
                "kind": "subject_alt_name",
                "names": [{"type": "dns", "value": obs.sni}],
            }],
        },
    });
    let bad = |e: String| LabError::Invalid(format!("certificate for the check: {e}"));
    let template = serde_json::from_value(template).map_err(|e| bad(e.to_string()))?;
    let chain = rsh_tls::cert::generate(&template, env).map_err(|e| bad(e.to_string()))?;
    // Named, so that the server name is recognised as the site's.
    Ok(ServerIdentity {
        entries: vec![IdentityEntry {
            names: vec![obs.sni.clone()],
            keys: vec![chain.certified_key().ok_or_else(|| bad("no key".into()))?],
        }],
        default_entry: 0,
    })
}

/// Serves `persona` on a loopback port, observes it as `obs` was observed, and lists the
/// differences. The certificate is of the reference's shape where that can be made, and is
/// never the reference's own.
pub async fn check(
    persona: &TlsPersona,
    obs: &TlsObservation,
    opts: &ObserveOptions,
    env: Arc<dyn Env>,
) -> Result<(TlsObservation, Vec<Difference>), LabError> {
    let persona = Arc::new(persona.clone());
    let identity = Arc::new(identity(obs, env.as_ref())?);
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .map_err(|e| LabError::Invalid(format!("bind: {e}")))?;
    let addr = listener
        .local_addr()
        .map_err(|e| LabError::Invalid(format!("bind: {e}")))?;
    let cache = Arc::new(SessionCache::new(1024));
    let server_env = env.clone();
    let server = tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let (persona, identity, env) = (persona.clone(), identity.clone(), server_env.clone());
            let options = AcceptOptions::new().with_session_cache(cache.clone());
            tokio::spawn(async move {
                if let Ok((mut tls, _)) =
                    accept_with(stream, &persona, &identity, env.as_ref(), &options).await
                {
                    let mut buf = [0u8; 1024];
                    // Whatever is sent is answered, as a service behind TLS answers: some
                    // probes look at what comes before the answer.
                    while matches!(tls.read(&mut buf).await, Ok(n) if n > 0) {
                        if tls.write_all(b"\r\n").await.is_err() || tls.flush().await.is_err() {
                            break;
                        }
                    }
                    let _ = tls.shutdown().await;
                }
            });
        }
    });
    // The persona is served as TLS from the first byte, and waited for as long as the
    // reference was.
    let direct = ObserveOptions {
        starttls: None,
        handshake_wait: Some(Duration::from_secs(
            obs.timeouts.as_ref().map_or(0, |t| t.waited_s),
        )),
        ..opts.clone()
    };
    let observed = observe(addr, &direct, env).await;
    server.abort();
    let observed = observed?;
    let differences = compare(obs, &observed);
    Ok((observed, differences))
}
