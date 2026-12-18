//! From a work item to an rsh-attrib [`Observation`].
//!
//! Raw values come from the event, decoded variants from the canonical forms of the normalise
//! stage, fingerprints from the enrich stage. Credentials are passed with their user name and
//! mechanism only: the secret is never copied (the event no longer carries it after the
//! credentials stage, and this stage does not look for it elsewhere).

use std::collections::BTreeMap;

use rsh_attrib::{
    ConnectionFacts, DecoyFacts, HttpHeader, HttpObservation, Observation, RouteAnnotation, Stage,
};
use rsh_base::{CapturedCredential, CapturedSecret};
use rsh_core::{Dataset, Event};

use crate::annotations::Annotations;

/// Most request headers copied.
const MAX_HEADERS: usize = 256;
/// Most decoded variants per path or query.
const MAX_VARIANTS: usize = 8;
/// Most command lines per observation.
const MAX_COMMANDS: usize = 16;
/// Most fingerprints per observation.
const MAX_FINGERPRINTS: usize = 32;
/// Longest protocol name kept.
const MAX_PROTOCOL: usize = 32;

/// A protocol token: lower case `[a-z0-9._-]`, bounded.
fn token(s: &str) -> String {
    s.chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '/'))
        .take(MAX_PROTOCOL)
        .collect::<String>()
        .to_ascii_lowercase()
}

/// The application protocol of an event: `network.protocol`, else the dataset's.
pub fn protocol(ev: &Event) -> String {
    if let Some(p) = ev.network.as_ref().and_then(|n| n.protocol.as_deref()) {
        let t = token(p);
        if !t.is_empty() {
            return t;
        }
    }
    if let Some(p) = ev.rshoney.line.as_ref().and_then(|l| l.protocol.as_deref()) {
        let t = token(p);
        if !t.is_empty() {
            return t;
        }
    }
    let ds = ev.dataset();
    match ds {
        Dataset::Http => "http".into(),
        Dataset::Ssh => "ssh".into(),
        Dataset::Tls => "tls".into(),
        other => {
            let name = other.as_str();
            token(name.strip_prefix("rshoney.").unwrap_or(name))
        }
    }
}

/// Splits `name@version`.
fn profile(ev: &Event) -> (Option<String>, Option<String>) {
    let Some(p) = ev.rshoney.decoy.as_ref().and_then(|d| d.profile.as_deref()) else {
        return (None, None);
    };
    match p.split_once('@') {
        Some((n, v)) => (Some(n.to_owned()), Some(v.to_owned())),
        None => (Some(p.to_owned()), None),
    }
}

fn push_unique(v: &mut Vec<String>, s: &str, cap: usize) {
    if v.len() < cap && !s.is_empty() && !v.iter().any(|x| x == s) {
        v.push(s.to_owned());
    }
}

fn http(ev: &Event, ann: &Annotations) -> Option<HttpObservation> {
    let req = ev.http.as_ref().and_then(|h| h.request.as_ref());
    let rh = ev.rshoney.http.as_ref();
    let target = rh
        .and_then(|h| h.raw_target.as_deref())
        .or_else(|| ev.url.as_ref().and_then(|u| u.original.as_deref()));
    if ev.dataset() != Dataset::Http && req.is_none() && rh.is_none() && target.is_none() {
        return None;
    }
    let mut path_variants = Vec::new();
    let mut query_variants = Vec::new();
    if let Some(forms) = ann.normalised.as_ref() {
        for f in &forms.fields {
            match f.source.path.as_str() {
                "url.path" => push_unique(&mut path_variants, &f.value, MAX_VARIANTS),
                "url.query" => push_unique(&mut query_variants, &f.value, MAX_VARIANTS),
                "url.original" | "rshoney.http.raw_target" => {
                    let (p, q) = match f.value.split_once('?') {
                        Some((p, q)) => (p, Some(q)),
                        None => (f.value.as_str(), None),
                    };
                    push_unique(&mut path_variants, p, MAX_VARIANTS);
                    if let Some(q) = q {
                        push_unique(&mut query_variants, q, MAX_VARIANTS);
                    }
                }
                _ => {}
            }
        }
    }
    let mut headers: Vec<HttpHeader> = rh
        .and_then(|h| h.request_headers.as_ref())
        .map(|hs| {
            hs.iter()
                .take(MAX_HEADERS)
                .map(|h| {
                    HttpHeader::new(
                        h.name.clone().unwrap_or_default(),
                        h.value.clone().unwrap_or_default().into_bytes(),
                    )
                })
                .collect()
        })
        .unwrap_or_default();
    // Producers that keep only a few headers still set `user_agent.original`.
    if let Some(ua) = ev.user_agent.as_ref().and_then(|u| u.original.as_deref())
        && headers.len() < MAX_HEADERS
        && !headers
            .iter()
            .any(|h| h.name.eq_ignore_ascii_case("user-agent"))
    {
        headers.push(HttpHeader::new(
            "User-Agent".to_owned(),
            ua.as_bytes().to_vec(),
        ));
    }
    let version = ev
        .http
        .as_ref()
        .and_then(|h| h.version.as_deref())
        .map(|v| {
            if v.get(..4).is_some_and(|p| p.eq_ignore_ascii_case("http")) {
                v.to_owned()
            } else {
                format!("HTTP/{v}")
            }
        });
    Some(HttpObservation {
        method: req.and_then(|r| r.method.clone()).unwrap_or_default(),
        target: target.unwrap_or_default().as_bytes().to_vec(),
        path_variants,
        query_variants,
        headers,
        body_prefix: Vec::new(),
        body_len: req
            .and_then(|r| r.body.as_ref())
            .and_then(|b| b.bytes)
            .or_else(|| req.and_then(|r| r.bytes)),
        body_sha256: ev
            .rshoney
            .capture
            .as_ref()
            .and_then(|c| c.request_body_sha256.clone()),
        status: ev
            .http
            .as_ref()
            .and_then(|h| h.response.as_ref())
            .and_then(|r| r.status_code),
        version,
    })
}

/// Command lines and line-protocol commands, raw.
fn commands(ev: &Event) -> Vec<String> {
    let mut out = Vec::new();
    let r = &ev.rshoney;
    if let Some(c) = ev.process.as_ref().and_then(|p| p.command_line.as_deref()) {
        push_unique(&mut out, c, MAX_COMMANDS);
    }
    if let Some(c) = r
        .ssh
        .as_ref()
        .and_then(|s| s.exec.as_ref())
        .and_then(|e| e.command.as_deref())
    {
        push_unique(&mut out, c, MAX_COMMANDS);
    }
    if let Some(l) = &r.line {
        match (l.raw.as_deref(), l.verb.as_deref()) {
            (Some(raw), _) => push_unique(&mut out, raw, MAX_COMMANDS),
            (None, Some(verb)) => {
                let line = match l.argument.as_deref() {
                    Some(a) => format!("{verb} {a}"),
                    None => verb.to_owned(),
                };
                push_unique(&mut out, &line, MAX_COMMANDS);
            }
            _ => {}
        }
    }
    if let Some(s) = r.db.as_ref().and_then(|d| d.statement.as_deref()) {
        push_unique(&mut out, s, MAX_COMMANDS);
    }
    if let Some(f) = r.ldap.as_ref().and_then(|l| l.filter.as_deref()) {
        push_unique(&mut out, f, MAX_COMMANDS);
    }
    out
}

/// The user name and mechanism of an authentication attempt; never the secret.
fn credentials(ev: &Event) -> Vec<CapturedCredential> {
    let c = ev.rshoney.credential.as_ref();
    let user = ev.user.as_ref();
    if c.is_none() && user.and_then(|u| u.name.as_ref()).is_none() {
        return Vec::new();
    }
    vec![CapturedCredential {
        mechanism: c
            .and_then(|c| c.mechanism.clone())
            .unwrap_or_default()
            .to_ascii_lowercase(),
        username: user.and_then(|u| u.name.clone()),
        domain: user.and_then(|u| u.domain.clone()),
        workstation: c.and_then(|c| c.workstation.clone()),
        secret: CapturedSecret::None,
    }]
}

fn fingerprints(ev: &Event, ann: &Annotations) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    for f in ann.fingerprints.iter().take(MAX_FINGERPRINTS) {
        out.entry(f.kind.as_str().to_owned())
            .or_insert_with(|| f.value.clone());
    }
    let mut add = |name: &str, v: Option<&String>| {
        if let Some(v) = v
            && !v.is_empty()
        {
            out.entry(name.to_owned()).or_insert_with(|| v.clone());
        }
    };
    let client = ev.tls.as_ref().and_then(|t| t.client.as_ref());
    add("ja3", client.and_then(|c| c.ja3.as_ref()));
    add("ja4", client.and_then(|c| c.ja4.as_ref()));
    add(
        "hassh",
        ev.rshoney.ssh.as_ref().and_then(|s| s.hassh.as_ref()),
    );
    add(
        "ja4h",
        ev.rshoney.http.as_ref().and_then(|h| h.ja4h.as_ref()),
    );
    add(
        "header_order",
        ev.rshoney
            .http
            .as_ref()
            .and_then(|h| h.header_order.as_ref()),
    );
    out
}

fn route(ev: &Event) -> Vec<RouteAnnotation> {
    let Some(r) = ev.rshoney.response.as_ref() else {
        return Vec::new();
    };
    let pack = r
        .extra
        .get("pack")
        .and_then(|v| v.as_str())
        .map(|s| s.chars().take(128).collect::<String>());
    let stage = r
        .extra
        .get("stage")
        .and_then(|v| v.as_str())
        .and_then(Stage::parse);
    if pack.is_none() && r.route.is_none() {
        return Vec::new();
    }
    vec![RouteAnnotation {
        pack,
        route: r.route.clone(),
        stage,
    }]
}

/// What the decoy answered to this event, as the client saw it, from what the event keeps:
/// the HTTP response headers served and the reply line of a line protocol. At most `max`
/// bytes (the body itself is only kept as a digest in the event).
pub fn response_bytes(ev: &Event, max: usize) -> Vec<u8> {
    let mut out: Vec<u8> = Vec::new();
    let push = |out: &mut Vec<u8>, b: &[u8]| {
        let room = max.saturating_sub(out.len());
        out.extend_from_slice(b.get(..b.len().min(room)).unwrap_or_default());
    };
    if let Some(hs) = ev
        .rshoney
        .http
        .as_ref()
        .and_then(|h| h.response_headers.as_ref())
    {
        for h in hs.iter().take(MAX_HEADERS) {
            if out.len() >= max {
                break;
            }
            push(&mut out, h.name.as_deref().unwrap_or("").as_bytes());
            push(&mut out, b": ");
            push(&mut out, h.value.as_deref().unwrap_or("").as_bytes());
            push(&mut out, b"\r\n");
        }
    }
    if let Some(l) = ev.rshoney.line.as_ref() {
        if let Some(code) = l.reply_code {
            push(&mut out, code.to_string().as_bytes());
            push(&mut out, b" ");
        }
        if let Some(t) = l.reply_text.as_deref() {
            push(&mut out, t.as_bytes());
            push(&mut out, b"\r\n");
        }
    }
    out
}

/// The observation of one event, at `ts_ms`.
pub fn observation(ev: &Event, ann: &Annotations, ts_ms: u64) -> Observation {
    let (product, version) = profile(ev);
    let src = ev.source.as_ref();
    let dst = ev.destination.as_ref();
    let tls = ev.tls.as_ref();
    let line_raw = ev
        .rshoney
        .line
        .as_ref()
        .and_then(|l| l.raw.as_deref())
        .map(|s| s.as_bytes().to_vec())
        .unwrap_or_default();
    Observation {
        protocol: protocol(ev),
        session_id: ev.rshoney.session.as_ref().and_then(|s| s.id.clone()),
        ts_ms,
        http: http(ev, ann),
        commands: commands(ev),
        banners: ev
            .rshoney
            .ssh
            .as_ref()
            .and_then(|s| s.client_version.clone())
            .into_iter()
            .collect(),
        credentials: credentials(ev),
        payload: line_raw,
        connection: ConnectionFacts {
            src_ip: src.and_then(|s| s.ip),
            src_port: src.and_then(|s| s.port),
            dst_ip: dst.and_then(|d| d.ip),
            dst_port: dst.and_then(|d| d.port),
            transport: ev
                .network
                .as_ref()
                .and_then(|n| n.transport.as_deref())
                .map(token),
            tls: (tls.is_some() || ev.dataset() == Dataset::Tls).then_some(true),
            sni: tls
                .and_then(|t| t.client.as_ref())
                .and_then(|c| c.server_name.clone()),
            alpn: tls.and_then(|t| t.next_protocol.clone()),
        },
        fingerprints: fingerprints(ev, ann),
        decoy: DecoyFacts {
            id: ev.rshoney.decoy.as_ref().and_then(|d| d.id.clone()),
            persona: ev.rshoney.decoy.as_ref().and_then(|d| d.persona.clone()),
            product,
            version,
        },
        annotations: route(ev),
        ids_alerts: Vec::new(),
        prior: Vec::new(),
    }
}
