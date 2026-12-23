//! From an observation to an `rsh-tls` persona, with where each value comes from, and the
//! check that serving the persona behaves as observed.

use std::collections::BTreeSet;
use std::sync::Arc;

use base64::Engine as _;
use indexmap::IndexMap;
use rsh_base::Env;
use rsh_tls::identity::IdentityEntry;
use rsh_tls::{AcceptOptions, ServerIdentity, SessionCache, TlsPersona, accept_with};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use super::{
    Difference, Extension, ObserveOptions, Order, Reply, SessionId, TlsObservation, compare,
    observe,
};
use crate::error::LabError;

/// Extensions whose body the server computes; the others are sent as observed.
const COMPUTED: &[u16] = &[0, 1, 5, 16, 23, 35, 41, 43, 44, 51, 0xff01];
/// `encrypt_then_mac`, which a persona cannot claim.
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

struct Build {
    persona: Map<String, Value>,
    provenance: IndexMap<String, String>,
    unknown: Vec<String>,
}

impl Build {
    fn put(&mut self, section: &str, key: &str, value: Value, from: &str) {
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

    fn rules(&mut self, name: &str, list: &[Extension]) -> Vec<Value> {
        let mut out = Vec::new();
        for e in list {
            if e.ext_type == ENCRYPT_THEN_MAC {
                self.unknown.push(format!(
                    "{name}: the reference acknowledged encrypt_then_mac, which the engine \
                     does not implement"
                ));
                continue;
            }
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

    /// The reaction a persona can express for `reply`.
    fn reaction(&mut self, name: &str, reply: &Reply, may_continue: bool) -> Option<Value> {
        let why = match reply {
            Reply::Alert { level, description } => {
                return Some(
                    json!({"action": "alert", "level": level, "description": description}),
                );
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

/// The bytes of a plain HTTP answer, its `Date` value made the time of sending; `None` for
/// anything else.
fn http_answer(reply: &Reply) -> Option<Vec<u8>> {
    let Reply::Other {
        data: Some(data), ..
    } = reply
    else {
        return None;
    };
    let mut bytes = hex::decode(data).ok()?;
    if !bytes.starts_with(b"HTTP/") {
        return None;
    }
    let head = crate::util::find(&bytes, b"\r\n\r\n").unwrap_or(bytes.len());
    if let Some(at) = crate::util::find(bytes.get(..head)?, b"\r\nDate: ") {
        let from = at.checked_add(8)?;
        let len = crate::util::find(bytes.get(from..)?, b"\r\n")?;
        bytes.splice(from..from.checked_add(len)?, *b"{http_date}");
    }
    Some(bytes)
}

fn respond(bytes: &[u8]) -> Value {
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
    // What bytes that are no request get: an HTTP answer, a closed connection or an alert.
    let fallback = http_answer(garbage);
    let default = match (&fallback, garbage) {
        (Some(bytes), _) => Some(respond(bytes)),
        (None, Reply::Alert { .. } | Reply::Closed) => {
            b.reaction("reactions.not_tls", garbage, false)
        }
        // Not an HTTP server: `not_tls` is what the first probe showed, as compiled below.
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
    ] {
        let Some(reply) = obs.reactions.get(name) else {
            continue;
        };
        match http_answer(reply) {
            Some(answer) if fallback.as_ref() != Some(&answer) => {
                match rules.iter_mut().find(|(a, _)| *a == answer) {
                    Some((_, prefixes)) => prefixes.push(prefix),
                    None => rules.push((answer, vec![prefix])),
                }
            }
            Some(_) => {}
            None if fallback.is_none() && reply == garbage => {}
            None => b.unknown.push(format!(
                "reactions.{name}: the answer to plain `{}` was not a complete HTTP response",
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
    if let Some(answer) = obs.reactions.get("bad_record").and_then(http_answer) {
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

/// Compiles `obs` into a persona named `name`. Fails when the observation does not hold
/// enough for a persona that loads (for instance no signature scheme at all).
pub fn compile(obs: &TlsObservation, name: &str) -> Result<CompiledTls, LabError> {
    let mut b = Build {
        persona: Map::new(),
        provenance: IndexMap::new(),
        unknown: obs.unknown.clone(),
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
    }

    // ServerHello.
    let legacy = &obs.legacy_hello;
    let tls12 = b.rules("server_hello.tls12_extensions", &legacy.extensions);
    b.put(
        "server_hello",
        "tls12_extensions",
        json!(tls12),
        "the ServerHello of TLS 1.2 or below, to a hello offering the usual extensions",
    );
    if !obs.tls13_hello.is_empty() {
        let mut tls13 = b.rules("server_hello.tls13_extensions", &obs.tls13_hello);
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
    if let Some(ee) = &obs.encrypted_extensions {
        let rules = b.rules("encrypted_extensions", ee);
        b.put(
            "",
            "encrypted_extensions",
            json!(rules),
            "EncryptedExtensions of a complete TLS 1.3 handshake, read with its secrets",
        );
    }
    if let Some(retry) = &obs.retry {
        let rules = b.rules("hello_retry.extensions", &retry.extensions);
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
        && let Some(r) = b.reaction("alpn.on_no_overlap", reply, true)
    {
        b.put("alpn", "on_no_overlap", r, "an unknown protocol offered");
    }
    if let Some(r) = b.reaction("sni.on_unknown", &obs.names.unknown, true) {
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
    for (name, reply) in &obs.reactions {
        if name == "inappropriate_fallback"
            || matches!(reply, Reply::Hello { .. } | Reply::Retry { .. })
            || name.starts_with("not_tls_")
            || plain.contains(name.as_str())
        {
            // Covered by honor_fallback_scsv, or not broken for this server.
            continue;
        }
        if let Some(r) = b.reaction(&format!("reactions.{name}"), reply, false) {
            b.put(
                "reactions",
                name,
                r,
                &format!("the answer to a {name} probe"),
            );
        }
    }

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
    if let (Some(a), Some(c)) = lens
        && a != c
    {
        b.unknown.push(format!(
            "sessions.ticket_len: {a} bytes in TLS 1.3, {c} in TLS 1.2; the persona has one, \
             taken from 1.3"
        ));
    }
    if let Some(len) = lens.0.or(lens.1) {
        b.put("sessions", "ticket_len", json!(len), "the ticket");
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

/// An identity for serving a compiled persona: a self-signed certificate for the observed
/// name, with the key type of the observed leaf. Not a copy of the reference's chain.
fn identity(obs: &TlsObservation, env: &dyn Env) -> Result<ServerIdentity, LabError> {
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
/// differences. The certificate is not the reference's, so `certificates` always differs
/// unless the reference's was generated the same way.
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
                    while matches!(tls.read(&mut buf).await, Ok(n) if n > 0) {}
                    let _ = tls.shutdown().await;
                }
            });
        }
    });
    // The persona is served as TLS from the first byte.
    let direct = ObserveOptions {
        starttls: None,
        ..opts.clone()
    };
    let observed = observe(addr, &direct, env).await;
    server.abort();
    let observed = observed?;
    let differences = compare(obs, &observed);
    Ok((observed, differences))
}
