//! The persona options that the stricter probes show ([`super::Strict`]). Nothing is set for a
//! probe that was not made or drew nothing that a persona can say.

use serde_json::{Value, json};

use super::compile::{Build, plain_answer, respond};
use super::established::{
    CLOSE_NOTIFY, EMPTY_HANDSHAKE, FINISHED_SHORT, KEY_UPDATE, NO_RENEGOTIATION, RECORD_VERSION,
    UPDATE_AT_ONCE, UPDATE_WITH_DATA, USER_CANCELED,
};
use super::strict::{PROTECTED, Strict};
use super::wire::Reply;
use super::{Extension, Order, TlsObservation, extras};

const SUPPORTED_GROUPS: u16 = 10;
/// The fragment size asked for with code 1.
const ASKED_FRAGMENT: u16 = 512;

/// EncryptedExtensions from every flight read: a server sends what each hello calls for, so
/// the list is the union, each type where it was first seen after its predecessor.
pub(super) fn encrypted_extensions(obs: &TlsObservation) -> Option<Vec<Extension>> {
    let strict = obs.strict.as_ref();
    let mut lists = obs.encrypted_extensions.iter().chain(
        strict
            .into_iter()
            .flat_map(|s| {
                [
                    &s.encrypted_extensions_other_group,
                    &s.encrypted_extensions_first_group,
                    &s.encrypted_extensions_fragment,
                ]
            })
            .flatten(),
    );
    let mut merged = lists.next()?.clone();
    for list in lists {
        let mut after = 0;
        for e in list {
            match merged.iter().position(|m| m.ext_type == e.ext_type) {
                Some(at) => after = at + 1,
                None => {
                    merged.insert(after.min(merged.len()), e.clone());
                    after += 1;
                }
            }
        }
    }
    Some(merged)
}

pub(super) fn strictness(b: &mut Build, obs: &TlsObservation) {
    let Some(s) = &obs.strict else { return };
    methods(b, obs, s);
    first_byte(b, obs, s);
    record_versions(b, obs, s);
    versions(b, obs, s);
    hellos(b, s);
    extension_types(b, s);
    second_hello(b, s);
    plain_faults(b, s);
    sslv2(b, obs, s);
    after_flight(b, s);
    established_connection(b, s);
    negotiation(b, obs, s);
    groups(b, obs, s);
    if s.certificate_requested == Some(true) {
        b.unknown.push(
            "certificate_request: the reference asks for a client certificate, which a persona \
             cannot express"
                .into(),
        );
    }
}

/// The reaction for a plain answer or a silent close.
fn plain_reaction(b: &mut Build, name: &str, reply: &Reply) -> Option<Value> {
    match plain_answer(reply) {
        Some(bytes) => Some(respond(&bytes)),
        None => b.reaction(&format!("reactions.{name}"), name, reply, false),
    }
}

/// The reaction of the persona built so far for bytes that are no request.
fn not_tls(b: &Build) -> Option<Value> {
    b.persona.get("reactions")?.get("not_tls").cloned()
}

/// Whether a rule of `reactions.not_tls_prefixed` already answers requests beginning with
/// `head`.
fn covered(b: &Build, head: &str) -> bool {
    b.persona
        .get("reactions")
        .and_then(|r| r.get("not_tls_prefixed"))
        .and_then(Value::as_array)
        .is_some_and(|rules| {
            rules
                .iter()
                .filter_map(|r| r.get("prefixes").and_then(Value::as_array))
                .flatten()
                .filter_map(Value::as_str)
                .any(|p| head.starts_with(p))
        })
}

/// `reactions.http_methods`: methods beyond GET, HEAD, POST and OPTIONS that are answered
/// otherwise than bytes that are no request. Methods no server list names (PUT, DELETE, PATCH,
/// PROPFIND) that are answered alike stand for every other method.
fn methods(b: &mut Build, obs: &TlsObservation, s: &Strict) {
    let Some(other) = not_tls(b) else { return };
    let mut seen: Vec<(&'static str, Value)> = Vec::new();
    for (name, method) in [
        ("method_put", "PUT"),
        ("method_delete", "DELETE"),
        ("method_patch", "PATCH"),
        ("method_propfind", "PROPFIND"),
        ("method_trace", "TRACE"),
        ("method_connect", "CONNECT"),
    ] {
        let Some(reply) = s.replies.get(name) else {
            continue;
        };
        // A reply that is the answer to other bytes, whatever its date says.
        let same = obs.reactions.get("not_tls_garbage").is_some_and(|g| {
            g == reply
                || matches!((plain_answer(g), plain_answer(reply)), (Some(a), Some(b)) if a == b)
        });
        let reaction = if same {
            Some(other.clone())
        } else {
            plain_reaction(b, name, reply)
        };
        if let Some(r) = reaction {
            seen.push((method, r));
        }
    }
    let unnamed = ["PUT", "DELETE", "PATCH", "PROPFIND"];
    let mut any = None;
    let mut given = seen
        .iter()
        .filter(|(h, _)| unnamed.contains(h))
        .map(|(_, r)| r);
    if let Some(first) = given.next()
        && *first != other
        && given.all(|r| r == first)
    {
        any = Some(first.clone());
    }
    let usual = any.clone().unwrap_or_else(|| other.clone());
    let mut rules: Vec<(Value, Vec<&str>)> = Vec::new();
    let mut add = |method: &'static str, reaction: &Value| match rules
        .iter_mut()
        .find(|(r, _)| r == reaction)
    {
        Some((_, methods)) => methods.push(method),
        None => rules.push((reaction.clone(), vec![method])),
    };
    for &(method, ref reaction) in &seen {
        if *reaction != usual && !covered(b, &format!("{method} ")) {
            add(method, reaction);
        }
    }
    // A method that is answered as other bytes are must not fall under `any`.
    if any.is_some() {
        for method in ["GET", "HEAD", "POST", "OPTIONS"] {
            if !covered(b, &format!("{method} ")) {
                add(method, &other);
            }
        }
    }
    if rules.is_empty() && any.is_none() {
        return;
    }
    let mut value = serde_json::Map::new();
    if !rules.is_empty() {
        let rules: Vec<Value> = rules
            .into_iter()
            .map(|(reaction, methods)| json!({"methods": methods, "reaction": reaction}))
            .collect();
        value.insert("named".into(), rules.into());
    }
    if let Some(any) = any {
        value.insert("any".into(), any);
    }
    b.put(
        "reactions",
        "http_methods",
        value.into(),
        "a plain request of each further method",
    );
}

/// `reactions.first_byte`: a server that answers bytes that are no request with a page, but
/// closes on a broken handshake record and on bytes with the high bit set, chooses by the first
/// byte between a parser of its own and its TLS library.
fn first_byte(b: &mut Build, obs: &TlsObservation, s: &Strict) {
    let paged = |r: Option<&Reply>| r.and_then(plain_answer).is_some();
    if !(paged(obs.reactions.get("not_tls_garbage"))
        && paged(s.replies.get("first_heartbeat"))
        && matches!(s.replies.get("first_broken_handshake"), Some(Reply::Closed)))
    {
        return;
    }
    let high = match s.replies.get("first_high_bytes") {
        Some(Reply::Closed) => None,
        Some(reply @ Reply::Alert { .. }) => b.reaction(
            "reactions.first_byte.high_bit",
            "first_high_bytes",
            reply,
            false,
        ),
        _ => return,
    };
    let mut tls = vec![22u8];
    for (kind, reply) in [
        (21u8, obs.reactions.get("alert_before_hello")),
        (20, s.replies.get("first_ccs")),
        (23, s.replies.get("first_application_data")),
    ] {
        if reply.is_some() && !paged(reply) {
            tls.push(kind);
        }
    }
    tls.sort_unstable();
    let mut rule = json!({"tls": tls, "tls_high_bit": true, "not_a_record": {"action": "close"}});
    if let (Some(high), Value::Object(m)) = (high, &mut rule) {
        m.insert("high_bit".into(), high);
    }
    b.put(
        "reactions",
        "first_byte",
        rule,
        "which first bytes were answered with a page and which closed the connection",
    );
}

/// The record version of alerts that answer a first record or a refused hello.
fn record_versions(b: &mut Build, obs: &TlsObservation, s: &Strict) {
    // Each probe was sent in a record of 0x0301.
    if let Some(&v) = s.alert_versions.get("first_ccs")
        && v != 0x0301
    {
        b.put(
            "records",
            "first_ccs_alert_version",
            json!(v),
            "the record version of the alert that answered a ChangeCipherSpec sent first",
        );
    }
    let tls12 = obs.versions.iter().any(|v| v == "tls1.2");
    // Only the version of a hello that no server can negotiate tells the hello's version from
    // the one negotiated.
    let rule = if s.alert_versions.get("bogus_version") == Some(&0x0200) {
        Some("client_hello")
    } else if s.alert_versions.get("refused_suites") == Some(&0x0301) && tls12 {
        Some("client_record")
    } else {
        None
    };
    if let Some(mode) = rule {
        b.put(
            "records",
            "initial_record_version",
            json!({"mode": mode}),
            "the record version of the alerts that refused a hello, against its own versions",
        );
    }
    if rule == Some("client_hello")
        && let Some(&v) = s.alert_versions.get("oversized_message")
        && v != 0x0301
    {
        b.put(
            "records",
            "unread_hello_alert_version",
            json!(v),
            "the record version of the alert that refused a handshake header of 16 MiB",
        );
    }
}

/// A version below SSL 3.0 that is refused otherwise than the version that `unsupported_version`
/// was read from. Where TLS 1.0 is accepted that was SSL 3.0 alone: the general refusal is then
/// the one of the unknown version (a hello that offers nothing else the server knows gets it
/// too), and SSL 3.0 keeps its own. Otherwise TLS 1.0 and 1.1 are refused by
/// `unsupported_version`, and the unknown version has its own rule.
fn versions(b: &mut Build, obs: &TlsObservation, s: &Strict) {
    let Some(reply @ Reply::Alert { .. }) = s.replies.get("bogus_version") else {
        return;
    };
    let Some(reaction) = b.reaction(
        "reactions.unsupported_version",
        "bogus_version",
        reply,
        false,
    ) else {
        return;
    };
    let general = b
        .persona
        .get("reactions")
        .and_then(|r| r.get("unsupported_version"))
        .cloned();
    let Some(general) = general.filter(|g| *g != reaction) else {
        return;
    };
    if !obs.versions.iter().any(|v| v == "tls1.0") {
        b.put(
            "reactions",
            "pre_ssl3_hello",
            reaction,
            "a hello of a version below SSL 3.0",
        );
        return;
    }
    if b.persona
        .get("reactions")
        .is_some_and(|r| r.get("ssl3_hello").is_none())
    {
        b.put("reactions", "ssl3_hello", general, "an SSL 3.0 hello");
    }
    b.put(
        "reactions",
        "unsupported_version",
        reaction,
        "a hello of a version below SSL 3.0",
    );
}

/// Puts the reaction `reply` under `field` when the server refused the probe.
fn refusal(b: &mut Build, s: &Strict, field: &str, probe: &str, from: &str) {
    match s.replies.get(probe) {
        None | Some(Reply::Hello { .. } | Reply::Retry { .. }) => {}
        Some(reply) => {
            if let Some(r) = b.reaction(&format!("reactions.{field}"), probe, reply, false) {
                b.put("reactions", field, r, from);
            }
        }
    }
}

fn went_on(s: &Strict, probe: &str) -> bool {
    matches!(
        s.replies.get(probe),
        Some(Reply::Hello { .. } | Reply::Retry { .. })
    )
}

/// `use_srtp`, the extension of DTLS the observer sends over TLS.
const USE_SRTP: u16 = 14;
/// Read by every server and not asked about twice (`pre_shared_key`, which must come last).
const PRE_SHARED_KEY: u16 = 41;

/// The extension types the server reads, and those it refuses outright.
fn extension_types(b: &mut Build, s: &Strict) {
    if let Some(reply @ (Reply::Alert { .. } | Reply::Closed)) = s.replies.get("use_srtp_over_tls")
        && let Some(r) = b.reaction(
            "reactions.refused_extension",
            "use_srtp_over_tls",
            reply,
            false,
        )
    {
        let from = "a hello offering use_srtp, an extension of DTLS";
        b.put("", "refused_extensions", json!([USE_SRTP]), from);
        b.put("reactions", "refused_extension", r, from);
    }
    if let Some(refused) = &s.recognised_extensions {
        let mut types = refused.clone();
        types.push(PRE_SHARED_KEY);
        types.sort_unstable();
        types.dedup();
        b.put(
            "",
            "recognised_extensions",
            json!(types),
            "the types a second copy of which was refused; pre_shared_key was not asked",
        );
    }
}

/// Refusals of TLS 1.2 hellos and key exchanges by what they plainly hold.
fn plain_faults(b: &mut Build, s: &Strict) {
    for (field, probe, from) in [
        (
            "empty_server_name",
            "server_name_empty",
            "a hello whose server_name extension had no body",
        ),
        (
            "malformed_status_request",
            "status_request_truncated",
            "a hello whose status_request ends before its lists",
        ),
        (
            "tls12_pre_shared_key",
            "tls12_pre_shared_key",
            "a TLS 1.2 hello offering a pre-shared key",
        ),
        (
            "rsa_premaster_length",
            "rsa_premaster_empty",
            "a ClientKeyExchange whose encrypted premaster secret was empty",
        ),
    ] {
        refusal(b, s, field, probe, from);
    }
}

/// What the hello after a HelloRetryRequest is held to.
fn second_hello(b: &mut Build, s: &Strict) {
    let [shares, early] = ["second_hello_two_shares", "second_hello_early_data"]
        .map(|probe| s.replies.get(probe).map(|r| (probe, r)));
    let refused = |r: &Reply| !matches!(r, Reply::Hello { .. } | Reply::Retry { .. });
    let broken: Vec<_> = [shares, early].into_iter().flatten().collect();
    if let Some((probe, reply)) = broken.iter().find(|(_, r)| refused(r)) {
        refusal(
            b,
            s,
            "second_hello_violation",
            probe,
            "a second hello with two key shares, and one with early_data",
        );
        if broken.iter().any(|(_, other)| other != reply) {
            b.unknown.push(
                "reactions.second_hello_violation: two key shares and early_data were answered \
                 differently in the second hello; taken from the one refused"
                    .into(),
            );
        }
    }
    refusal(
        b,
        s,
        "second_hello_without_versions",
        "second_hello_no_versions",
        "a second hello without supported_versions",
    );
    if let (Some(second), Some(first)) = (
        s.replies.get("second_hello_trailing"),
        s.replies.get("trailing_hello_bytes"),
    ) && second != first
    {
        b.unknown.push(
            "reactions.trailing_hello_bytes: the hello after a HelloRetryRequest was answered \
             otherwise than the first"
                .into(),
        );
    }
}

/// Refusals of hellos with one thing wrong.
fn hellos(b: &mut Build, s: &Strict) {
    refusal(
        b,
        s,
        "duplicate_extension",
        "duplicate_extension",
        "a hello naming one extension twice",
    );
    if went_on(s, "duplicate_extension") {
        b.unknown.push(
            "reactions.duplicate_extension: the reference accepted a known extension twice, \
             which the engine cannot"
                .into(),
        );
    }
    if went_on(s, "duplicate_unknown_extension") {
        b.put(
            "reactions",
            "duplicate_unknown_extension",
            json!({"action": "continue"}),
            "a hello naming an unknown extension twice was answered with a ServerHello",
        );
    } else if s.replies.get("duplicate_unknown_extension") != s.replies.get("duplicate_extension") {
        refusal(
            b,
            s,
            "duplicate_unknown_extension",
            "duplicate_unknown_extension",
            "a hello naming an unknown extension twice",
        );
    }
    refusal(
        b,
        s,
        "empty_extension_list",
        "empty_extension_list",
        "a hello whose supported_groups lists nothing",
    );
    refusal(
        b,
        s,
        "trailing_hello_bytes",
        "trailing_hello_bytes",
        "a ClientHello with two bytes after its extensions",
    );
    for (field, probes, from) in [
        (
            "server_name_list",
            ["server_name_other_type", "server_name_twice"],
            "a server_name of another type, and one naming two hosts",
        ),
        (
            "server_name_value",
            ["server_name_nul", "server_name_long"],
            "a server name holding a zero byte, and one of 300 bytes",
        ),
    ] {
        let [first, second] = probes;
        refusal(b, s, field, first, from);
        if s.replies.get(first) != s.replies.get(second) {
            b.unknown.push(format!(
                "reactions.{field}: {first} and {second} were answered differently; taken from \
                 the first"
            ));
        }
    }
    refusal(
        b,
        s,
        "oversized_message",
        "oversized_message",
        "a handshake header naming 16 MiB",
    );
    // Its own rule only where it is told from any other malformed hello.
    if let Some(reply @ (Reply::Alert { .. } | Reply::Closed)) = s.replies.get("empty_hello")
        && let Some(r) = b.reaction("reactions.short_hello", "empty_hello", reply, false)
        && b.persona
            .get("reactions")
            .and_then(|m| m.get("malformed_hello"))
            != Some(&r)
    {
        b.put("reactions", "short_hello", r, "a ClientHello of no bytes");
    }
}

/// An SSL 2.0 framed hello refused at version 1.2 otherwise than at version 1.0, where the
/// latter was refused as an unsupported version: the framing is read, the hello judged as any.
fn sslv2(b: &mut Build, obs: &TlsObservation, s: &Strict) {
    let (Some(old), Some(newer)) = (
        obs.reactions.get("sslv2_hello"),
        s.replies.get("sslv2_hello_12"),
    ) else {
        return;
    };
    let refused_as_version = !obs.versions.iter().any(|v| v == "tls1.0")
        && obs.reactions.get("unsupported_version") == Some(old);
    if refused_as_version && old != newer {
        b.put(
            "reactions",
            "sslv2_hello",
            json!({"action": "continue"}),
            "SSL 2.0 framed hellos of versions 1.0 and 1.2 were answered differently, the first \
             as an unsupported version",
        );
    }
}

/// Refusals of records sent after the server's TLS 1.2 flight. A server that answered nothing
/// was still waiting, and keeps the engine's handling.
fn after_flight(b: &mut Build, s: &Strict) {
    for (field, probe, from) in [
        (
            "malformed_alert",
            "alert_short",
            "an alert of one byte after the server's flight",
        ),
        (
            "unknown_alert_level",
            "alert_unknown_level",
            "an alert of level 3 after the server's flight",
        ),
        (
            "record_version_change",
            "record_version_change",
            "a handshake record of another version after the server's flight",
        ),
        (
            "unanswered_heartbeat",
            "heartbeat",
            "a heartbeat record after the server's TLS 1.2 flight (the engine applies this \
             after the handshake and in TLS 1.3 too, which is not asked)",
        ),
    ] {
        if !matches!(s.replies.get(probe), Some(Reply::Silent)) {
            refusal(b, s, field, probe, from);
        }
    }
    // After a TLS 1.3 flight: a server still waiting took the records.
    match s.replies.get("tls13_two_ccs") {
        // An alert under protection: what the engine does when nothing is said.
        Some(Reply::Other { start, .. }) if start == PROTECTED => {}
        Some(Reply::Silent) => b.put(
            "reactions",
            "tls13_repeated_ccs",
            json!({"action": "continue"}),
            "two ChangeCipherSpec records after the TLS 1.3 flight were waited past",
        ),
        _ => refusal(
            b,
            s,
            "tls13_repeated_ccs",
            "tls13_two_ccs",
            "two ChangeCipherSpec records after the TLS 1.3 flight",
        ),
    }
    // Closed, or closed after text of its own: the alert was read as one.
    if matches!(
        s.replies.get("tls13_plain_alert"),
        Some(Reply::Closed | Reply::Other { .. })
    ) && !matches!(
        s.replies.get("tls13_plain_alert"),
        Some(Reply::Other { start, .. }) if start == PROTECTED
    ) {
        b.put(
            "reactions",
            "tls13_plaintext_alert",
            json!({"action": "continue"}),
            "an unprotected alert after the TLS 1.3 flight closed the connection without a word",
        );
    }
    refusal(
        b,
        s,
        "bad_key_exchange",
        "bad_key_share",
        "a P-256 key share that is no point of the curve",
    );
}

/// What a connection does once its handshake is complete, and the longest hello taken.
fn established_connection(b: &mut Build, s: &Strict) {
    if let Some(longest) = s.longest_hello {
        b.put(
            "limits",
            "max_handshake_message",
            json!(longest),
            "the longest ClientHello a header may announce without being refused at once (the \
             engine holds every handshake message to it)",
        );
    }
    refusal(
        b,
        s,
        "finished_length",
        FINISHED_SHORT,
        "a Finished one byte short",
    );
    // Both are ignored by a server still waiting.
    for (field, probe, from) in [
        (
            "tls13_user_canceled",
            USER_CANCELED,
            "a user_canceled warning after the TLS 1.3 handshake",
        ),
        (
            "tls13_empty_handshake_record",
            EMPTY_HANDSHAKE,
            "a protected handshake record with no content after the TLS 1.3 handshake",
        ),
    ] {
        if s.replies.get(probe) == Some(&Reply::Silent) {
            b.put("reactions", field, json!({"action": "continue"}), from);
        } else {
            refusal(b, s, field, probe, from);
        }
    }
    match s.replies.get(CLOSE_NOTIFY) {
        None => {}
        Some(Reply::Alert { description: 0, .. }) => b.put(
            "post_handshake",
            "reply_close_notify",
            json!(true),
            "close_notify after the handshake was answered with one",
        ),
        Some(Reply::Closed | Reply::Silent) => b.put(
            "post_handshake",
            "reply_close_notify",
            json!(false),
            "close_notify after the handshake drew none",
        ),
        Some(_) => b.unknown.push(
            "post_handshake.reply_close_notify: close_notify drew another alert, which a persona \
             cannot express"
                .into(),
        ),
    }
    match s.replies.get(KEY_UPDATE) {
        Some(Reply::Other { start, .. }) if start == UPDATE_WITH_DATA => b.put(
            "post_handshake",
            "key_update_reply",
            json!("with_next_write"),
            "KeyUpdate(update_requested) was answered with the next data and not before",
        ),
        // The engine's default.
        Some(Reply::Other { start, .. }) if start == UPDATE_AT_ONCE => {}
        None => {}
        Some(_) => b.unknown.push(
            "post_handshake.key_update_reply: no KeyUpdate answered one that asked for it".into(),
        ),
    }
    // A server still there ignored the warning, as the engine does when nothing is said.
    if matches!(
        s.replies.get(NO_RENEGOTIATION),
        Some(Reply::Alert { .. } | Reply::Closed)
    ) {
        refusal(
            b,
            s,
            "warning_no_renegotiation",
            NO_RENEGOTIATION,
            "a no_renegotiation warning after the TLS 1.2 handshake that nothing asked for",
        );
    }
    // A server still there took the record.
    if matches!(
        s.replies.get(RECORD_VERSION),
        Some(Reply::Alert { .. } | Reply::Closed)
    ) {
        refusal(
            b,
            s,
            "established_record_version",
            RECORD_VERSION,
            "a record of another version after the TLS 1.2 handshake",
        );
    }
}

fn negotiation(b: &mut Build, obs: &TlsObservation, s: &Strict) {
    let ecdhe = obs
        .legacy_suites
        .values
        .iter()
        .any(|c| extras::is_ecdhe(c.0));
    // A certificate that cannot sign for the client leaves static RSA, or nothing.
    if matches!(
        s.replies.get("no_usable_signature"),
        Some(Reply::Alert { .. })
    ) {
        b.put(
            "",
            "tls12_certificate_needs_signature",
            json!(true),
            "static-RSA suites offered with no signature algorithm the RSA key fits",
        );
    }
    if ecdhe && s.replies.contains_key("no_supported_groups") {
        let no_ecdhe = !s
            .suite_without_groups
            .is_some_and(|c| extras::is_ecdhe(c.0));
        b.put(
            "",
            "tls12_missing_supported_groups",
            json!(if no_ecdhe { "no_ecdhe" } else { "any_group" }),
            "ECDHE and static-RSA suites offered without supported_groups",
        );
    }
    if s.empty_name_acknowledged == Some(true) {
        b.put(
            "sni",
            "ack_empty_name",
            json!(true),
            "server_name in the ServerHello for a host name of no bytes",
        );
    }
    let acknowledged = s.fragment_tls12.is_some() || s.fragment_tls13.is_some();
    if acknowledged {
        refusal(
            b,
            s,
            "invalid_max_fragment_length",
            "invalid_max_fragment_length",
            "a max_fragment_length code the extension does not define",
        );
    }
    for (name, longest) in [("TLS 1.2", s.fragment_tls12), ("TLS 1.3", s.fragment_tls13)] {
        if longest.is_some_and(|n| n > ASKED_FRAGMENT) {
            b.unknown.push(format!(
                "max_fragment_length: the reference acknowledged 512 bytes and sent {} in {name}",
                longest.unwrap_or_default()
            ));
        }
    }
    let lists = |e: &Option<Vec<Extension>>| {
        e.as_ref()
            .map(|l| l.iter().any(|e| e.ext_type == SUPPORTED_GROUPS))
    };
    if let (Some(false), Some(true)) = (
        lists(&s.encrypted_extensions_first_group),
        lists(&s.encrypted_extensions_other_group),
    ) {
        b.put(
            "",
            "omit_supported_groups_if_preferred",
            json!(true),
            "EncryptedExtensions with a share of the server's first group and of another",
        );
    }
}

/// Runs of groups held equal, and whose order counts among them.
fn groups(b: &mut Build, obs: &TlsObservation, s: &Strict) {
    let runs = s.group_tuples.as_deref().unwrap_or_default();
    // One run of equals changes nothing unless the order of the shares is what counts in it.
    let tupled =
        runs.iter().any(|r| r.len() > 1) && (runs.len() > 1 || s.shares_over_list == Some(true));
    if tupled {
        b.put(
            "",
            "group_tuples",
            json!(runs),
            "a key share for each group beside its neighbour in the server's order",
        );
    }
    if let (Some(x), Some(y)) = (s.curve_preference, s.share_preference)
        && x != y
    {
        b.unknown.push(
            "equal_group_preference: the TLS 1.2 curve and a TLS 1.3 share are chosen by \
             different orders; taken from TLS 1.2"
                .into(),
        );
    }
    let among: Option<Order> = s.curve_preference.or(s.share_preference);
    if let Some(order) = among
        && Some(order) != obs.groups.preference
    {
        b.put(
            "",
            "equal_group_preference",
            json!(order),
            "two curves or two key shares offered in both orders",
        );
    }
}
