//! Honeytoken recognition: credentials and bounded text fields of the event, and the request
//! body when an object store holds it.

use std::collections::HashMap;
use std::path::Path;
use std::sync::Arc;

use rsh_base::{CapturedCredential, Env};
use rsh_core::event::{HoneytokenAction, HoneytokenDetail, HoneytokenKind};
use rsh_core::ids::{DecoyId, HoneytokenId, SessionId};
use rsh_core::{Event, Payload};
use rsh_honeytoken::{KindClass, Scanner, TokenTrip};

use crate::records::{PlacementInfo, TokenTripRecord, TripObservation};

/// What is known about placements (where each honeytoken was planted).
pub trait PlacementDirectory: Send + Sync {
    /// The placement numbered `id`.
    fn lookup(&self, id: u32) -> Option<PlacementInfo>;
}

/// Placements held in memory (loaded from a file or given by tests).
#[derive(Clone, Debug, Default)]
pub struct MemoryPlacements(pub HashMap<u32, PlacementInfo>);

impl MemoryPlacements {
    /// Reads a YAML or JSON map from placement number to [`PlacementInfo`].
    pub fn load(path: &Path) -> Result<Self, String> {
        let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
        let map: HashMap<u32, PlacementInfo> =
            serde_yaml_ng::from_str(&text).map_err(|e| format!("{}: {e}", path.display()))?;
        Ok(Self(map))
    }
}

impl PlacementDirectory for MemoryPlacements {
    fn lookup(&self, id: u32) -> Option<PlacementInfo> {
        self.0.get(&id).cloned()
    }
}

/// Text fields of an event that are scanned, with their names.
pub fn text_fields(ev: &Event) -> Vec<(&'static str, &str)> {
    let mut v: Vec<(&'static str, &str)> = Vec::new();
    fn push<'a>(v: &mut Vec<(&'static str, &'a str)>, name: &'static str, s: Option<&'a str>) {
        if let Some(s) = s.filter(|s| !s.is_empty()) {
            v.push((name, s));
        }
    }
    push(
        &mut v,
        "url.original",
        ev.url.as_ref().and_then(|u| u.original.as_deref()),
    );
    push(
        &mut v,
        "url.query",
        ev.url.as_ref().and_then(|u| u.query.as_deref()),
    );
    push(
        &mut v,
        "user_agent.original",
        ev.user_agent.as_ref().and_then(|u| u.original.as_deref()),
    );
    push(
        &mut v,
        "user.name",
        ev.user.as_ref().and_then(|u| u.name.as_deref()),
    );
    push(
        &mut v,
        "process.command_line",
        ev.process.as_ref().and_then(|p| p.command_line.as_deref()),
    );
    let r = &ev.rshoney;
    push(
        &mut v,
        "rshoney.http.raw_target",
        r.http.as_ref().and_then(|h| h.raw_target.as_deref()),
    );
    push(
        &mut v,
        "rshoney.line.argument",
        r.line.as_ref().and_then(|l| l.argument.as_deref()),
    );
    push(
        &mut v,
        "rshoney.ssh.exec.command",
        r.ssh
            .as_ref()
            .and_then(|s| s.exec.as_ref())
            .and_then(|e| e.command.as_deref()),
    );
    push(
        &mut v,
        "rshoney.ldap.filter",
        r.ldap.as_ref().and_then(|l| l.filter.as_deref()),
    );
    push(
        &mut v,
        "rshoney.db.statement",
        r.db.as_ref().and_then(|d| d.statement.as_deref()),
    );
    if let Some(headers) = r.http.as_ref().and_then(|h| h.request_headers.as_ref()) {
        for h in headers.iter().take(128) {
            push(&mut v, "rshoney.http.request_headers", h.value.as_deref());
        }
    }
    v
}

/// One trip with where it was found.
#[derive(Debug, Clone)]
pub struct FoundTrip {
    /// Field.
    pub field: String,
    /// The trip.
    pub trip: TokenTrip,
}

/// Scans the event. `credential` is the attempt in clear, if any; `body` the request body.
pub fn scan(
    scanner: &Scanner,
    ev: &Event,
    credential: Option<&CapturedCredential>,
    body: Option<&[u8]>,
    max_field_bytes: usize,
) -> Vec<FoundTrip> {
    let mut out: Vec<FoundTrip> = Vec::new();
    let push = |field: &str, trips: Vec<TokenTrip>, out: &mut Vec<FoundTrip>| {
        for t in trips {
            let dup = out.iter().any(|f| {
                f.trip.kind == t.kind
                    && f.trip.role == t.role
                    && f.trip.placement == t.placement
                    && f.trip.discriminator == t.discriminator
            });
            if !dup {
                out.push(FoundTrip {
                    field: field.to_owned(),
                    trip: t,
                });
            }
        }
    };
    if let Some(c) = credential {
        let trips = scanner
            .check_credential(c)
            .into_iter()
            .map(|mut t| {
                // Never keep text around a credential.
                t.context = String::new();
                t
            })
            .collect();
        push("credential", trips, &mut out);
    }
    for (field, text) in text_fields(ev) {
        let bytes = text.as_bytes();
        let bytes = bytes
            .get(..bytes.len().min(max_field_bytes))
            .unwrap_or(bytes);
        push(field, scanner.scan(bytes).trips, &mut out);
    }
    if let Some(name) = ev
        .dns
        .as_ref()
        .and_then(|d| d.question.as_ref())
        .and_then(|q| q.name.as_deref())
    {
        push(
            "dns.question.name",
            scanner.decode_canary_hit(name),
            &mut out,
        );
    }
    if let Some(b) = body {
        push("request_body", scanner.scan(b).trips, &mut out);
    }
    out
}

fn text_of<T: serde::Serialize>(v: &T) -> String {
    serde_json::to_value(v)
        .ok()
        .map(|v| match v {
            serde_json::Value::String(s) => s,
            other => other.to_string(),
        })
        .unwrap_or_default()
}

/// The trip record.
pub fn record(
    f: &FoundTrip,
    planted: Option<PlacementInfo>,
    ev: &Event,
    event_key: &str,
) -> TokenTripRecord {
    let t = &f.trip;
    TokenTripRecord {
        kind: t.kind.clone(),
        class: text_of(&t.class),
        role: t.role.clone(),
        placement: t.placement.0,
        planted,
        observed: TripObservation {
            decoy_id: ev.rshoney.decoy.as_ref().and_then(|d| d.id.clone()),
            session_id: ev.rshoney.session.as_ref().and_then(|s| s.id.clone()),
            source_ip: ev.source.as_ref().and_then(|s| s.ip).map(|i| i.to_string()),
            event_key: event_key.to_owned(),
            field: f.field.clone(),
            at: ev.timestamp,
        },
        offset: t.location.offset,
        length: t.location.length,
        transformations: t.transformations.iter().map(text_of).collect(),
        context: crate::item::sanitize_detail(&t.context),
        method: text_of(&t.method),
        key_standing: t.key_standing.as_ref().map(text_of),
    }
}

fn kind_of(c: KindClass) -> HoneytokenKind {
    match c {
        KindClass::Password
        | KindClass::Username
        | KindClass::Email
        | KindClass::PasswordHash
        | KindClass::PreSharedKey
        | KindClass::CommunityString => HoneytokenKind::Credential,
        KindClass::ApiKey | KindClass::CloudAccessKey | KindClass::Jwt => HoneytokenKind::ApiKey,
        KindClass::SessionId => HoneytokenKind::SessionCookie,
        KindClass::CanaryUrl => HoneytokenKind::Url,
        KindClass::CanaryDns => HoneytokenKind::DnsName,
        _ => HoneytokenKind::ConfigSecret,
    }
}

/// The `rshoney.honeytoken` event (action `tripped`) for a trip. Identifiers that do not parse
/// are left out; the token identifier comes from the placement directory or is derived
/// deterministically from `env` (an item environment).
pub fn trip_event(
    f: &FoundTrip,
    rec: &TokenTripRecord,
    ev: &Event,
    env: &dyn Env,
    event_id: String,
) -> Event {
    let planted = rec.planted.as_ref();
    let id = planted
        .and_then(|p| p.honeytoken_id.clone())
        .filter(|s| s.parse::<HoneytokenId>().is_ok())
        .unwrap_or_else(|| HoneytokenId::generate(env).to_string());
    let detail = HoneytokenDetail {
        id: Some(id),
        kind: Some(kind_of(f.trip.class)),
        action: Some(HoneytokenAction::Tripped),
        value_hash: f.trip.token_id.clone(),
        planted_decoy: planted
            .and_then(|p| p.decoy_id.clone())
            .filter(|s| s.parse::<DecoyId>().is_ok()),
        planted_session: planted
            .and_then(|p| p.session_id.clone())
            .filter(|s| s.parse::<SessionId>().is_ok()),
        planted_in: planted.and_then(|p| p.planted_in.clone()),
        observed_on: Some("decoy".to_owned()),
        observed_system: ev.rshoney.decoy.as_ref().and_then(|d| d.id.clone()),
        trip_source: Some("decoy".to_owned()),
        ..HoneytokenDetail::default()
    };
    let mut out = Event::from_payload(ev.timestamp, Payload::Honeytoken(detail));
    out.source = ev.source.clone();
    out.destination = ev.destination.clone();
    out.rshoney.decoy = ev.rshoney.decoy.clone();
    out.rshoney.sensor = ev.rshoney.sensor.clone();
    out.rshoney.session = ev.rshoney.session.clone();
    out.event.id = Some(event_id);
    out.event.module = Some("workers".to_owned());
    out
}

/// A scanner shared by lanes.
pub type SharedScanner = Arc<Scanner>;
