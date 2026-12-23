//! Folding one event into a session summary.

use rsh_core::event::{AuthResult, ConnectionPhase};
use rsh_core::{AttackStage, Dataset, Event, Fidelity, ResponseSource, Timestamp};
use rsh_enrich::SourceContext;

use crate::annotations::Annotations;
use crate::records::{
    DecoyRef, EndpointRef, FileRef, SessionCounts, SessionFingerprints, SessionOutcome,
    SessionSummary, SourceRef,
};

/// Bounds of the lists a summary keeps.
#[derive(Clone, Copy, Debug)]
pub struct ListLimits {
    /// Paths, user names, files.
    pub samples: usize,
    /// Vulnerabilities, techniques, protocols.
    pub tags: usize,
    /// Characters kept of one sample.
    pub sample_chars: usize,
}

/// A fresh summary for `session_id`, first seen at `at`.
pub fn new_summary(session_id: &str, at: Timestamp) -> SessionSummary {
    SessionSummary {
        session_id: session_id.to_owned(),
        version: 0,
        closed: false,
        close_reason: None,
        first_seen: at,
        last_seen: at,
        duration_ms: 0,
        decoy: DecoyRef::default(),
        source: SourceRef::default(),
        destination: EndpointRef::default(),
        transport: None,
        protocols: Vec::new(),
        counts: SessionCounts::default(),
        datasets: Default::default(),
        responses: Default::default(),
        stage: None,
        outcome: SessionOutcome::ConnectionOnly,
        vulns: Vec::new(),
        techniques: Vec::new(),
        tool: None,
        source_class: None,
        actor_id: None,
        novelty_max: None,
        fingerprints: SessionFingerprints::default(),
        paths: Vec::new(),
        usernames: Vec::new(),
        files: Vec::new(),
        honey_credential_used: false,
        capture_sha256: None,
    }
}

/// The recording manifest digest a farm node reports on a connection close
/// (`rshoney.capture.manifest_sha256`), lower case, when it is 64 hexadecimal characters.
pub fn capture_manifest_sha256(ev: &Event) -> Option<String> {
    let v = ev
        .rshoney
        .capture
        .as_ref()?
        .extra
        .get("manifest_sha256")?
        .as_str()?;
    (v.len() == 64 && v.bytes().all(|b| b.is_ascii_hexdigit())).then(|| v.to_ascii_lowercase())
}

fn clip(s: &str, n: usize) -> String {
    s.chars().take(n).collect()
}

fn push_unique(list: &mut Vec<String>, v: &str, cap: usize, chars: usize) {
    let v = clip(v, chars);
    if list.len() < cap && !list.contains(&v) {
        list.push(v);
    }
}

fn first<T: Clone>(slot: &mut Option<T>, v: Option<&T>) {
    if slot.is_none() {
        *slot = v.cloned();
    }
}

/// Connection phase of a `rshoney.connection` event.
pub fn connection_phase(ev: &Event) -> Option<ConnectionPhase> {
    if ev.dataset() != Dataset::Connection {
        return None;
    }
    ev.rshoney.connection.as_ref().and_then(|c| c.phase)
}

/// Application protocols an event shows: `network.protocol`, the line protocol, and the one
/// its dataset implies. Lower case, at most 32 characters each.
pub fn protocols_of(ev: &Event) -> Vec<String> {
    let mut v: Vec<String> = Vec::new();
    let mut add = |p: &str| {
        let p = clip(&p.to_ascii_lowercase(), 32);
        if !p.is_empty() && !v.contains(&p) {
            v.push(p);
        }
    };
    if let Some(p) = ev.network.as_ref().and_then(|n| n.protocol.as_deref()) {
        add(p);
    }
    if let Some(p) = ev.rshoney.line.as_ref().and_then(|l| l.protocol.as_deref()) {
        add(p);
    }
    let implied = match ev.dataset() {
        Dataset::Http => Some("http"),
        Dataset::Tls => Some("tls"),
        Dataset::Ssh => Some("ssh"),
        Dataset::Rdp => Some("rdp"),
        Dataset::Smb => Some("smb"),
        Dataset::Ike => Some("ike"),
        Dataset::Snmp => Some("snmp"),
        Dataset::Ldap => Some("ldap"),
        Dataset::Dns => Some("dns"),
        _ => None,
    };
    if let Some(p) = implied {
        add(p);
    }
    v
}

/// Folds `ev` (with the annotations of earlier stages) into `s`. `at` is the event's activity
/// time. Counters saturate.
pub fn apply(
    s: &mut SessionSummary,
    ev: &Event,
    ann: &Annotations,
    at: Timestamp,
    lim: ListLimits,
) {
    if at < s.first_seen {
        s.first_seen = at;
    }
    if at > s.last_seen {
        s.last_seen = at;
    }
    s.duration_ms = s
        .last_seen
        .duration_since(s.first_seen)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0);
    let c = &mut s.counts;
    c.events = c.events.saturating_add(1);
    let ds = ev.dataset();
    let ds_name = ds.as_str().to_owned();
    if s.datasets.len() < 64 || s.datasets.contains_key(&ds_name) {
        let e = s.datasets.entry(ds_name).or_insert(0);
        *e = e.saturating_add(1);
    }
    let r = &ev.rshoney;
    if r.transaction.as_ref().is_some_and(|t| t.id.is_some()) {
        c.transactions = c.transactions.saturating_add(1);
    }
    match ds {
        Dataset::Credential => {
            c.credentials = c.credentials.saturating_add(1);
            if r.credential.as_ref().and_then(|x| x.result.as_ref()) == Some(&AuthResult::Accepted)
            {
                c.credentials_accepted = c.credentials_accepted.saturating_add(1);
            }
            if let Some(u) = ev.user.as_ref().and_then(|u| u.name.as_deref()) {
                push_unique(&mut s.usernames, u, lim.samples, lim.sample_chars);
            }
        }
        Dataset::File => {
            c.files = c.files.saturating_add(1);
            if s.files.len() < lim.samples {
                let f = ev.file.as_ref();
                let fr = FileRef {
                    sha256: f
                        .and_then(|f| f.hash.as_ref())
                        .and_then(|h| h.sha256.clone()),
                    name: f
                        .and_then(|f| f.name.as_deref())
                        .map(|n| clip(n, lim.sample_chars)),
                    artifact_id: r.artifact.as_ref().and_then(|a| a.id.clone()),
                    size: f.and_then(|f| f.size),
                };
                if !s.files.contains(&fr) {
                    s.files.push(fr);
                }
            }
        }
        Dataset::Command => c.commands = c.commands.saturating_add(1),
        Dataset::Anomaly => c.anomalies = c.anomalies.saturating_add(1),
        Dataset::Connection => match connection_phase(ev) {
            Some(ConnectionPhase::Open) => {
                c.connections_opened = c.connections_opened.saturating_add(1);
            }
            Some(ConnectionPhase::Close) => {
                c.connections_closed = c.connections_closed.saturating_add(1);
            }
            _ => {}
        },
        _ => {}
    }
    c.token_trips = c
        .token_trips
        .saturating_add(u64::try_from(ann.token_trips.len()).unwrap_or(u64::MAX));
    if ann.credential.as_ref().is_some_and(|a| a.honey_used) {
        s.honey_credential_used = true;
    }
    if s.capture_sha256.is_none() {
        s.capture_sha256 = capture_manifest_sha256(ev);
    }

    // Decoy, endpoints, transport, protocols.
    if let Some(d) = r.decoy.as_ref() {
        first(&mut s.decoy.id, d.id.as_ref());
        first(&mut s.decoy.persona, d.persona.as_ref());
        first(&mut s.decoy.profile, d.profile.as_ref());
        first(&mut s.decoy.exposure, d.exposure.as_ref());
    }
    if let Some(src) = ev.source.as_ref() {
        if s.source.ip.is_none() {
            s.source.ip = src.ip.map(|ip| ip.to_string());
        }
        first(&mut s.source.port, src.port.as_ref());
        if let Some(a) = src.autonomous_system.as_ref() {
            first(&mut s.source.asn, a.number.as_ref());
            first(
                &mut s.source.as_org,
                a.organization.as_ref().and_then(|o| o.name.as_ref()),
            );
        }
        first(
            &mut s.source.country,
            src.geo.as_ref().and_then(|g| g.country_iso_code.as_ref()),
        );
    }
    if let Some(dst) = ev.destination.as_ref() {
        if s.destination.ip.is_none() {
            s.destination.ip = dst.ip.map(|ip| ip.to_string());
        }
        first(&mut s.destination.port, dst.port.as_ref());
    }
    if let Some(n) = ev.network.as_ref() {
        first(&mut s.transport, n.transport.as_ref());
    }
    for p in protocols_of(ev) {
        push_unique(&mut s.protocols, &p, lim.tags, 32);
    }
    s.protocols.sort();

    // Response sources (docs/03 §9).
    if let Some(resp) = r.response.as_ref() {
        let rc = &mut s.responses;
        let slot = match (resp.source.as_ref(), resp.fidelity.as_ref()) {
            (Some(ResponseSource::Replica), Some(Fidelity::Degraded)) => Some(&mut rc.class),
            (Some(ResponseSource::Replica), _) => Some(&mut rc.exact),
            (Some(ResponseSource::Degraded), _) => Some(&mut rc.degraded),
            (Some(ResponseSource::Twin | ResponseSource::DressedTwin), _) => Some(&mut rc.twin),
            (Some(ResponseSource::Synthetic), _) => Some(&mut rc.synthetic),
            (None, Some(Fidelity::Exact)) => Some(&mut rc.exact),
            (None, Some(Fidelity::Synthetic)) => Some(&mut rc.synthetic),
            _ => None,
        };
        if let Some(n) = slot {
            *n = n.saturating_add(1);
        }
    }

    // Attribution.
    if let Some(a) = r.attribution.as_ref() {
        if let Some(st) = a.stage.flatten() {
            s.stage = Some(s.stage.map_or(st, |cur| cur.max(st)));
        }
        for v in a.vuln.iter().flatten() {
            push_unique(&mut s.vulns, v, lim.tags, 64);
        }
        for t in a.technique.iter().flatten() {
            push_unique(&mut s.techniques, t, lim.tags, 64);
        }
        if let Some(t) = a.tool.clone().flatten() {
            s.tool = Some(clip(&t, 128));
        }
        if let Some(c) = a.source_class.flatten() {
            s.source_class = Some(c);
        }
    }
    if let Some(id) = r.actor.as_ref().and_then(|a| a.id.as_ref()) {
        s.actor_id = Some(id.clone());
    }
    if let Some(n) = r.novelty.filter(|n| n.is_finite()) {
        s.novelty_max = Some(s.novelty_max.map_or(n, |m| m.max(n)));
    }

    // Fingerprints: first value of each.
    let fp = &mut s.fingerprints;
    if let Some(t) = ev.tls.as_ref().and_then(|t| t.client.as_ref()) {
        first(&mut fp.ja3, t.ja3.as_ref());
        first(&mut fp.ja4, t.ja4.as_ref());
    }
    first(&mut fp.hassh, r.ssh.as_ref().and_then(|x| x.hassh.as_ref()));
    if fp.user_agent.is_none() {
        fp.user_agent = ev
            .user_agent
            .as_ref()
            .and_then(|u| u.original.as_deref())
            .map(|u| clip(u, lim.sample_chars));
    }
    first(
        &mut fp.http_headers,
        r.http.as_ref().and_then(|h| h.ja4h.as_ref()),
    );
    for f in &ann.fingerprints {
        let v = Some(&f.value);
        match f.kind {
            rsh_fingerprint::FingerprintKind::Ja3 => first(&mut fp.ja3, v),
            rsh_fingerprint::FingerprintKind::Ja4 => first(&mut fp.ja4, v),
            rsh_fingerprint::FingerprintKind::Hassh => first(&mut fp.hassh, v),
            rsh_fingerprint::FingerprintKind::Ja4h => first(&mut fp.http_headers, v),
            _ => {}
        }
    }
    if let Some(p) = ev.url.as_ref().and_then(|u| u.path.as_deref()) {
        push_unique(&mut s.paths, p, lim.samples, lim.sample_chars);
    }

    s.outcome = s.outcome.max(outcome_of(ds, ev, s.stage));
}

fn outcome_of(ds: Dataset, ev: &Event, stage: Option<AttackStage>) -> SessionOutcome {
    let by_stage = match stage {
        Some(AttackStage::Interactive) => SessionOutcome::Interactive,
        Some(AttackStage::Execution) => SessionOutcome::CodeExecution,
        Some(_) => SessionOutcome::ExploitAttempt,
        None => SessionOutcome::ConnectionOnly,
    };
    let by_event = match ds {
        Dataset::Connection => SessionOutcome::ConnectionOnly,
        Dataset::Credential => {
            let accepted = ev
                .rshoney
                .credential
                .as_ref()
                .and_then(|c| c.result.as_ref())
                == Some(&AuthResult::Accepted);
            if accepted {
                SessionOutcome::AuthSucceeded
            } else {
                SessionOutcome::AuthFailed
            }
        }
        Dataset::Command => SessionOutcome::CodeExecution,
        _ => SessionOutcome::Probe,
    };
    by_stage.max(by_event)
}

/// Applies a full-path enrichment result to the session's source.
pub fn apply_enrichment(s: &mut SessionSummary, ctx: &SourceContext) -> bool {
    let before = s.source.clone();
    if let Some(name) = ctx
        .reverse_dns
        .as_ref()
        .filter(|r| r.forward_confirmed)
        .and_then(|r| r.name.as_deref())
    {
        s.source.hostname = Some(clip(name, 255));
    }
    if let Some(n) = ctx.network.as_ref() {
        if s.source.asn.is_none() {
            s.source.asn = n.asn;
        }
        if s.source.as_org.is_none() {
            s.source.as_org = n.organisation.clone();
        }
    }
    if s.source.country.is_none() {
        s.source.country = ctx.geo.as_ref().and_then(|g| g.country_iso.clone());
    }
    s.source != before
}
