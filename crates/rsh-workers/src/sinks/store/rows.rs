//! The pipeline tables of rsh-store (migration 0003): what session and visit summaries,
//! findings and links become as typed rows. Pure functions, no I/O; everything is bounded
//! here (strings cut, lists capped, addresses parsed or dropped, documents size-capped).

use std::collections::BTreeMap;
use std::net::IpAddr;

use rsh_core::Timestamp;
use rsh_core::ids::{Id, kind as core};
use rsh_store::state::pipeline::kind as pipeline;
use rsh_store::state::{
    CredentialRow, EnrichmentRow, FindingRow, QuarantineRow, SessionRow, SourceLinkRow, VisitRow,
};
use serde::Serialize;
use serde_json::{Value, json};

use super::ids::{derived_id, micros};
use super::mapping::{MAX_IDENT, MAX_LISTED, MAX_TEXT, bounded};
use crate::records::{
    EnrichmentUpdate, FileRef, FindingRecord, LinkRecord, QuarantineRecord, ResponseCounts,
    SessionCounts, SessionRecord, VisitSummary,
};

/// Largest stage-specific document kept on a row (serialised bytes); larger ones are
/// replaced by a marker (the full record stays in its generic document).
pub const MAX_DETAIL_BYTES: usize = 16 * 1024;

/// The wire name of a serde enum (`snake_case` variants).
fn wire<T: Serialize>(v: &T) -> Option<String> {
    serde_json::to_value(v)
        .ok()
        .and_then(|x| x.as_str().map(str::to_owned))
}

fn addr(s: Option<&str>) -> Option<IpAddr> {
    s.and_then(|x| x.parse::<IpAddr>().ok())
}

fn text(s: Option<&str>, max: usize) -> Option<String> {
    s.map(|x| bounded(x, max)).filter(|x| !x.is_empty())
}

fn list(v: &[String], max_items: usize, max_len: usize) -> Vec<String> {
    v.iter()
        .filter(|s| !s.is_empty())
        .take(max_items)
        .map(|s| bounded(s, max_len))
        .collect()
}

fn count(n: u64) -> i64 {
    i64::try_from(n).unwrap_or(i64::MAX)
}

/// Deepest document level kept (deeper values become `null`).
const MAX_DOC_DEPTH: usize = 32;

/// `v` without NUL characters in strings or keys (PostgreSQL refuses them in `jsonb`), and
/// without levels past [`MAX_DOC_DEPTH`].
fn clean_doc(v: Value, depth: usize) -> Value {
    if depth > MAX_DOC_DEPTH {
        return Value::Null;
    }
    match v {
        Value::String(s) if s.contains('\0') => Value::String(s.replace('\0', "")),
        Value::Array(a) => Value::Array(a.into_iter().map(|x| clean_doc(x, depth + 1)).collect()),
        Value::Object(o) => Value::Object(
            o.into_iter()
                .map(|(k, x)| (k.replace('\0', ""), clean_doc(x, depth + 1)))
                .collect(),
        ),
        other => other,
    }
}

/// A document if it is small enough, else a marker; NUL characters removed.
pub fn bounded_doc(v: Value) -> Value {
    let v = clean_doc(v, 0);
    match serde_json::to_vec(&v) {
        Ok(b) if b.len() <= MAX_DETAIL_BYTES => v,
        Ok(b) => json!({ "truncated": true, "bytes": b.len() }),
        Err(_) => Value::Null,
    }
}

/// What a session row keeps of the summary besides its columns.
#[derive(Serialize)]
struct SessionDetail<'a> {
    phase: &'static str,
    counts: &'a SessionCounts,
    datasets: &'a BTreeMap<String, u64>,
    responses: &'a ResponseCounts,
    #[serde(skip_serializing_if = "Option::is_none")]
    http_headers: Option<&'a str>,
    files: &'a [FileRef],
    #[serde(skip_serializing_if = "Option::is_none")]
    hostname: Option<&'a str>,
}

/// The `sessions` row of a session summary; `None` when the session identifier is not an
/// rsh-core session identifier. The severity is left empty (alerts set it).
pub fn session_row(r: &SessionRecord) -> Option<SessionRow> {
    let s = &r.summary;
    let id = s.session_id.trim().parse::<Id<core::Session>>().ok()?;
    let rc = &s.responses;
    let mut response_sources = Vec::new();
    for (n, name) in [
        (rc.exact.saturating_add(rc.class), "replica"),
        (rc.twin, "twin"),
        (rc.degraded, "degraded"),
        (rc.synthetic, "synthetic"),
    ] {
        if n > 0 {
            response_sources.push(name.to_owned());
        }
    }
    let file_digests: Vec<String> = s
        .files
        .iter()
        .filter_map(|f| f.sha256.as_deref())
        .filter(|d| d.len() == 64 && d.bytes().all(|b| b.is_ascii_hexdigit()))
        .map(str::to_ascii_lowercase)
        .take(MAX_LISTED)
        .collect();
    let detail = bounded_doc(
        serde_json::to_value(SessionDetail {
            phase: r.phase.as_str(),
            counts: &s.counts,
            datasets: &s.datasets,
            responses: &s.responses,
            http_headers: s.fingerprints.http_headers.as_deref(),
            files: s.files.get(..s.files.len().min(MAX_LISTED)).unwrap_or(&[]),
            hostname: s.source.hostname.as_deref(),
        })
        .unwrap_or(Value::Null),
    );
    Some(SessionRow {
        id,
        version: count(s.version),
        closed: s.closed,
        close_reason: s.close_reason.as_ref().and_then(wire),
        started_at: micros(s.first_seen),
        last_seen: micros(s.last_seen.max(s.first_seen)),
        duration_ms: count(s.duration_ms),
        decoy_id: text(s.decoy.id.as_deref(), MAX_IDENT),
        sensor_id: None,
        persona: text(s.decoy.persona.as_deref(), MAX_IDENT),
        profile: text(s.decoy.profile.as_deref(), MAX_IDENT),
        exposure: s.decoy.exposure,
        source_ip: addr(s.source.ip.as_deref()),
        source_port: s.source.port.map(i64::from),
        asn: s.source.asn.map(i64::from),
        as_org: text(s.source.as_org.as_deref(), MAX_IDENT),
        country: text(s.source.country.as_deref(), 8),
        destination_ip: addr(s.destination.ip.as_deref()),
        destination_port: s.destination.port.map(i64::from),
        transport: text(s.transport.as_deref(), 32),
        protocol: s.protocols.first().map(|p| bounded(p, 64)),
        protocols: list(&s.protocols, MAX_LISTED, 64),
        event_count: count(s.counts.events),
        transaction_count: count(s.counts.transactions),
        credential_count: count(s.counts.credentials),
        credentials_accepted: count(s.counts.credentials_accepted),
        file_count: count(s.counts.files),
        command_count: count(s.counts.commands),
        token_trip_count: count(s.counts.token_trips),
        response_sources,
        stage: s.stage.map(|x| x.as_str().to_owned()),
        outcome: wire(&s.outcome).unwrap_or_else(|| "connection_only".into()),
        vulns: list(&s.vulns, MAX_LISTED, MAX_IDENT),
        techniques: list(&s.techniques, MAX_LISTED, MAX_IDENT),
        tool: text(s.tool.as_deref(), MAX_IDENT),
        source_class: s.source_class.map(|x| x.as_str().to_owned()),
        actor_ref: text(s.actor_id.as_deref(), MAX_IDENT),
        actor_id: None,
        severity: None,
        novelty_max: s.novelty_max.filter(|x| x.is_finite()),
        ja3: text(s.fingerprints.ja3.as_deref(), MAX_IDENT),
        ja4: text(s.fingerprints.ja4.as_deref(), MAX_IDENT),
        hassh: text(s.fingerprints.hassh.as_deref(), MAX_IDENT),
        user_agent: text(s.fingerprints.user_agent.as_deref(), MAX_TEXT),
        usernames: list(&s.usernames, MAX_LISTED, MAX_IDENT),
        paths: list(&s.paths, MAX_LISTED, MAX_TEXT),
        file_digests,
        honey_credential_used: s.honey_credential_used,
        capture_sha256: s.capture_sha256.clone(),
        detail,
    })
}

/// The `visits` row of a visit summary.
pub fn visit_row(v: &VisitSummary) -> Option<VisitRow> {
    let key = bounded(&v.visit_id, MAX_IDENT);
    if key.is_empty() {
        return None;
    }
    let first_seen = micros(v.first_seen);
    let id = derived_id::<pipeline::Visit>(first_seen.unix_millis(), &format!("visit:{key}"))?;
    Some(VisitRow {
        id,
        visit_key: key,
        version: count(v.version),
        closed: v.closed,
        close_reason: v.close_reason.as_ref().and_then(wire),
        source_ip: addr(Some(&v.source_ip)),
        first_seen,
        last_seen: micros(v.last_seen.max(v.first_seen)),
        sessions: list(&v.sessions, MAX_LISTED, MAX_IDENT),
        session_count: count(v.session_count),
        decoys: list(&v.decoys, MAX_LISTED, MAX_IDENT),
        decoy_count: count(v.decoy_count),
        protocols: list(&v.protocols, MAX_LISTED, 64),
    })
}

/// The `findings` row of a finding, keyed by the record key.
pub fn finding_row(f: &FindingRecord, record_key: &str) -> Option<FindingRow> {
    let key = bounded(record_key, MAX_TEXT);
    if key.is_empty() {
        return None;
    }
    let detected_at = micros(f.detected_at);
    let id = derived_id::<pipeline::Finding>(detected_at.unix_millis(), &format!("finding:{key}"))?;
    Some(FindingRow {
        id,
        record_key: key,
        stage: bounded(&f.stage, 64),
        kind: bounded(&f.kind, MAX_IDENT),
        severity: f.severity,
        detected_at,
        source_ip: addr(f.subject.source_ip.as_deref()),
        session_id: text(f.subject.session_id.as_deref(), MAX_IDENT),
        decoy_id: text(f.subject.decoy_id.as_deref(), MAX_IDENT),
        event_key: text(f.subject.event_key.as_deref(), MAX_TEXT),
        summary: bounded(&f.summary, MAX_TEXT),
        detail: bounded_doc(f.detail.clone()),
    })
}

/// The `source_links` row of a link, keyed by its type and ends (the time is set by the
/// writer).
pub fn link_row(l: &LinkRecord, at: Timestamp) -> Option<SourceLinkRow> {
    let link_type = bounded(&l.link_type, 64);
    let from_ref = bounded(&l.from, MAX_IDENT);
    let to_ref = bounded(&l.to, MAX_IDENT);
    if link_type.is_empty() || from_ref.is_empty() || to_ref.is_empty() {
        return None;
    }
    let record_key = bounded(&format!("{link_type}|{from_ref}|{to_ref}"), MAX_TEXT);
    let id = derived_id::<pipeline::SourceLink>(0, &format!("link:{record_key}"))?;
    Some(SourceLinkRow {
        id,
        record_key,
        link_type,
        from_ref,
        to_ref,
        strength: if l.strength.is_finite() {
            l.strength.clamp(0.0, 1.0)
        } else {
            0.0
        },
        evidence: list(&l.evidence, MAX_LISTED, MAX_TEXT),
        linked_at: micros(at),
    })
}

/// `<key id>:<hex>` of a keyed hash.
fn keyed(h: Option<&rsh_credintel::KeyedHash>) -> Option<String> {
    h.map(|h| {
        bounded(
            &format!("{}:{}", h.key_id.as_str(), hex::encode(h.value)),
            MAX_IDENT,
        )
    })
}

/// The `credential_records` row of a protected credential record; `None` when it has no
/// record identifier. Holds no clear secret and no sealed material (those stay in the
/// record's document).
pub fn credential_row(
    c: &rsh_credintel::CredentialRecord,
    record_key: &str,
) -> Option<CredentialRow> {
    let record_id = bounded(c.record_id.as_str(), MAX_IDENT);
    if record_id.is_empty() {
        return None;
    }
    let cx = &c.context;
    let observed_at = i64::try_from(cx.observed_at.unix_millis())
        .ok()
        .and_then(Timestamp::from_unix_millis)
        .map(micros)?;
    let id = derived_id::<pipeline::CredentialRecord>(
        observed_at.unix_millis(),
        &format!("credential:{record_id}"),
    )?;
    let sec = &c.secret;
    let lossy = |t: &rsh_credintel::RawText| text(Some(t.to_lossy().as_ref()), MAX_IDENT);
    let detail = bounded_doc(json!({
        "shape": sec.shape,
        "username_truncated": c.username.as_ref().map(rsh_credintel::RawText::is_truncated),
        "username_len": c.username.as_ref().map(rsh_credintel::RawText::original_len),
    }));
    Some(CredentialRow {
        id,
        record_id,
        record_key: bounded(record_key, MAX_TEXT),
        schema_version: i64::from(c.schema_version),
        observed_at,
        decoy_id: text(Some(&cx.decoy_id), MAX_IDENT),
        product: text(cx.product.as_deref(), MAX_IDENT),
        service: bounded(&cx.service, 64),
        source_ip: Some(cx.source_ip),
        source_port: cx.source_port.map(i64::from),
        session_id: text(Some(&cx.session_id), MAX_IDENT),
        source_class: wire(&cx.source_class),
        internal_decoy: cx.internal_decoy,
        mechanism: bounded(&c.mechanism.to_lossy(), 64),
        username: c.username.as_ref().and_then(lossy),
        auth_domain: c.domain.as_ref().and_then(lossy),
        workstation: c.workstation.as_ref().and_then(lossy),
        user_hash: keyed(c.user_hash.as_ref()),
        secret_kind: wire(&sec.kind).unwrap_or_else(|| "none".into()),
        secret_scheme: text(sec.scheme.as_deref(), 64),
        secret_hash: keyed(sec.secret_hash.as_ref()),
        pair_hash: keyed(sec.pair_hash.as_ref()),
        public_key_fingerprint: text(sec.public_key_fingerprint.as_deref(), MAX_IDENT),
        secret_len: count(sec.original_len),
        truncated: sec.truncated,
        crackable: sec.crackable,
        sealed: sec.sealed.is_some(),
        detail,
    })
}

/// The `enrichment_updates` row of a late enrichment result.
pub fn enrichment_row(e: &EnrichmentUpdate, record_key: &str) -> Option<EnrichmentRow> {
    let key = bounded(record_key, MAX_TEXT);
    if key.is_empty() {
        return None;
    }
    let cx = &e.context;
    let enriched_at = Timestamp::from_unix_millis(
        i64::try_from(cx.enriched_at.unix_timestamp_nanos() / 1_000_000).ok()?,
    )
    .map(micros)?;
    let id = derived_id::<pipeline::EnrichmentUpdate>(
        enriched_at.unix_millis(),
        &format!("enrichment:{key}"),
    )?;
    let c = &cx.classes;
    let mut classes = Vec::new();
    for (on, name) in [
        (c.hosting, "hosting"),
        (c.residential, "residential"),
        (c.mobile, "mobile"),
        (c.vpn, "vpn"),
        (c.proxy, "proxy"),
        (c.tor, "tor"),
        (c.cdn, "cdn"),
        (c.shared_egress, "shared_egress"),
        (c.research_scanner, "research_scanner"),
        (c.own_network, "own_network"),
        (c.own_tooling, "own_tooling"),
        (c.internal, "internal"),
    ] {
        if on {
            classes.push(name.to_owned());
        }
    }
    let rdns = cx.reverse_dns.as_ref();
    Some(EnrichmentRow {
        id,
        record_key: key,
        source_ip: addr(Some(&e.source_ip)).or(Some(cx.ip)),
        session_id: text(e.session_id.as_deref(), MAX_IDENT),
        event_key: bounded(&e.event_key, MAX_TEXT),
        enriched_at,
        changed: list(&e.changed, MAX_LISTED, 64),
        asn: cx.network.as_ref().and_then(|n| n.asn).map(i64::from),
        as_org: text(
            cx.network.as_ref().and_then(|n| n.organisation.as_deref()),
            MAX_IDENT,
        ),
        country: text(cx.geo.as_ref().and_then(|g| g.country_iso.as_deref()), 8),
        reverse_dns: text(rdns.and_then(|r| r.name.as_deref()), MAX_IDENT),
        reverse_dns_confirmed: rdns.is_some_and(|r| r.forward_confirmed),
        classes,
        allow_listed: cx.is_allow_listed(),
        context: bounded_doc(serde_json::to_value(cx).unwrap_or(Value::Null)),
    })
}

/// The `quarantines` row of a quarantined event.
pub fn quarantine_row(q: &QuarantineRecord, record_key: &str) -> Option<QuarantineRow> {
    let key = bounded(record_key, MAX_TEXT);
    if key.is_empty() {
        return None;
    }
    let at = micros(q.at);
    let id = derived_id::<pipeline::Quarantine>(at.unix_millis(), &format!("quarantine:{key}"))?;
    let sha = q.payload_sha256.to_ascii_lowercase();
    Some(QuarantineRow {
        id,
        record_key: key,
        stage: bounded(&q.stage, 64),
        code: bounded(&q.code, 64),
        detail: bounded(&q.detail, MAX_TEXT),
        subject: text(q.subject.as_deref(), MAX_IDENT),
        stream: text(q.stream.as_deref(), MAX_IDENT),
        stream_sequence: q.stream_sequence.and_then(|n| i64::try_from(n).ok()),
        producer: text(q.producer.as_deref(), MAX_IDENT),
        payload_sha256: if sha.len() == 64 && sha.bytes().all(|b| b.is_ascii_hexdigit()) {
            sha
        } else {
            String::new()
        },
        payload_len: i64::try_from(q.payload_len).unwrap_or(i64::MAX),
        quarantined_at: at,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn large_documents_become_markers() {
        let big = json!({ "x": "y".repeat(MAX_DETAIL_BYTES) });
        assert_eq!(bounded_doc(big)["truncated"], json!(true));
        assert_eq!(bounded_doc(json!({"a": 1})), json!({"a": 1}));
        assert_eq!(
            bounded_doc(json!({"k\u{0}": ["x\u{0}y"]})),
            json!({"k": ["xy"]})
        );
        let mut deep = json!(1);
        for _ in 0..100 {
            deep = json!([deep]);
        }
        assert!(
            !serde_json::to_string(&bounded_doc(deep))
                .unwrap()
                .contains('1')
        );
    }
}
