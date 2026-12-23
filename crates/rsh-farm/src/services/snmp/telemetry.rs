//! rsh-proto-snmp events to rsh-core events (`rshoney.snmp`, `rshoney.credential`,
//! `rshoney.anomaly`), as aggregation [`Item`]s.
//!
//! Community strings are secrets: they appear only in `rshoney.credential.secret` (sealed or
//! redacted downstream), never in request, set, walk or summary events.

use rsh_base::{AuthDecision, CapturedSecret};
use rsh_core::event::{AnomalyDetail, CredentialAttempt, Payload, SnmpDetail};
use rsh_proto_snmp::event::{Lossless, Outcome, VarBindRecord};
use rsh_proto_snmp::message::{PduType, Version};
use rsh_proto_snmp::persona::SecurityLevel;
use rsh_proto_snmp::{SERVICE, SnmpEvent};
use serde_json::{Value, json};

use crate::events::Emitter;
use crate::events::{Basis, annotate_response};
use crate::shared::auth::HoneyAuth;
use crate::shared::boxed;
use crate::shared::datagram::{Item, Summary, summary_value, variant_name};

/// Varbinds listed in a set or notification event.
const MAX_VARBINDS: usize = 16;
/// Decoding anomalies listed in an anomaly event.
const MAX_ANOMALIES: usize = 32;

/// Maps engine events for one instance.
#[derive(Debug, Clone)]
pub struct Mapper {
    /// The persona's accounts (honey flags).
    pub auth: HoneyAuth,
    /// Basis of answers.
    pub basis: Basis,
}

fn version(v: Version) -> &'static str {
    match v {
        Version::V1 => "1",
        Version::V2c => "2c",
        Version::V3 => "3",
    }
}

fn pdu(p: PduType) -> &'static str {
    match p {
        PduType::Get => "get",
        PduType::GetNext => "getnext",
        PduType::GetBulk => "getbulk",
        PduType::Set => "set",
        PduType::Response => "response",
        PduType::TrapV1 | PduType::TrapV2 => "trap",
        PduType::Inform => "inform",
        PduType::Report => "report",
    }
}

fn level(l: SecurityLevel) -> &'static str {
    match l {
        SecurityLevel::NoAuthNoPriv => "noAuthNoPriv",
        SecurityLevel::AuthNoPriv => "authNoPriv",
        SecurityLevel::AuthPriv => "authPriv",
    }
}

fn text(l: &Lossless) -> String {
    l.text.clone().unwrap_or_else(|| format!("hex:{}", l.hex))
}

fn varbinds(v: &[VarBindRecord]) -> Value {
    json!(
        v.iter()
            .take(MAX_VARBINDS)
            .map(|r| json!({
                "oid": r.oid.to_string(),
                "type": r.value_type,
                "raw": r.raw,
                "text": r.text,
            }))
            .collect::<Vec<_>>()
    )
}

/// The summary payload of a closed window.
pub fn summary_payload(s: &Summary) -> Payload {
    let mut d = SnmpDetail::default();
    d.extra.insert("aggregate".into(), summary_value(s));
    Payload::Snmp(d)
}

impl Mapper {
    /// Items for one engine event.
    pub fn items(&self, ev: SnmpEvent, emitter: &Emitter) -> Vec<Item> {
        match ev {
            SnmpEvent::Request(r) => {
                let p = r.pdu_type.map_or("unreadable", pdu);
                let (kind, answered) = match &r.outcome {
                    Outcome::Response { .. } => ("response".to_owned(), true),
                    Outcome::Report { .. } => ("report".to_owned(), true),
                    Outcome::Dropped { reason } => {
                        (format!("dropped:{}", variant_name(reason)), false)
                    }
                };
                let category = format!("request:{p}:{kind}");
                let mut d = SnmpDetail {
                    version: Some(version(r.version).into()),
                    pdu: Some(p.into()),
                    request_id: r.request_id.map(i64::from),
                    oids: Some(r.oids.iter().map(ToString::to_string).collect()),
                    non_repeaters: r.non_repeaters.map(i64::from),
                    max_repetitions: r.max_repetitions.map(i64::from),
                    user: r.user.as_ref().map(text),
                    security_level: r.security_level.map(|l| level(l).into()),
                    ..SnmpDetail::default()
                };
                if let Outcome::Response {
                    error_status,
                    error_index,
                    ..
                } = &r.outcome
                {
                    d.error_status = Some(error_status.to_string());
                    d.error_index = Some(i64::from(*error_index));
                }
                let x = &mut d.extra;
                x.insert("outcome".into(), json!(r.outcome));
                x.insert("wire_features".into(), json!(r.features));
                x.insert("request_bytes".into(), json!(r.request_bytes));
                x.insert("oids_omitted".into(), json!(r.oids_omitted));
                x.insert("community_presented".into(), json!(r.community.is_some()));
                if let Some(m) = r.msg_id {
                    x.insert("msg_id".into(), json!(m));
                }
                if let Some(c) = &r.context_name {
                    x.insert("context_name".into(), json!(text(c)));
                }
                x.insert("engine_session".into(), json!(r.session_id));
                let mut e = boxed::event(emitter, Payload::Snmp(d));
                e.event.action = Some("snmp-request".into());
                if answered {
                    annotate_response(&mut e, self.basis, None);
                }
                vec![Item {
                    source: r.peer.ip(),
                    dedup: category.clone(),
                    category,
                    event: Some(e),
                }]
            }
            SnmpEvent::Credential(c) => {
                let cred = &c.credential;
                let accepted = matches!(c.decision, AuthDecision::Accept { .. });
                let community = cred.mechanism == "community";
                let mut attempt =
                    CredentialAttempt::from_captured(SERVICE, cred, Some(&c.decision));
                let honey = if community {
                    accepted && c.decided_by == "policy"
                } else {
                    cred.username
                        .as_deref()
                        .is_some_and(|u| self.auth.is_honey(u))
                };
                attempt.credential.honey_account = Some(honey);
                if community && c.decided_by != "policy" {
                    // The engine names the community itself as the principal: a secret.
                    attempt.credential.principal = None;
                }
                let x = &mut attempt.credential.extra;
                x.insert("decided_by".into(), json!(c.decided_by));
                if let Some(r) = &c.reason {
                    x.insert("reason".into(), json!(r));
                }
                x.insert("snmp_version".into(), json!(version(c.version)));
                let result = if accepted { "accepted" } else { "rejected" };
                let material = match &cred.secret {
                    CapturedSecret::Plaintext { password } => password.clone(),
                    CapturedSecret::PlaintextBytes { password } => hex::encode(password),
                    CapturedSecret::ChallengeResponse { scheme, .. } => scheme.clone(),
                    _ => String::new(),
                };
                let dedup = format!(
                    "credential|{}|{}|{}|{material}|{result}",
                    cred.mechanism,
                    cred.username.as_deref().unwrap_or(""),
                    cred.domain.as_deref().unwrap_or("")
                );
                let mut e = boxed::event(emitter, Payload::Credential(attempt));
                e.event.action = Some("snmp-credential".into());
                vec![Item {
                    source: c.conn.peer.ip(),
                    category: format!("credential:{}:{result}", cred.mechanism),
                    dedup,
                    event: Some(e),
                }]
            }
            SnmpEvent::Set(s) => {
                let result = if s.accepted { "accepted" } else { "refused" };
                let mut d = SnmpDetail {
                    version: Some(version(s.version).into()),
                    pdu: Some("set".into()),
                    oids: Some(s.varbinds.iter().map(|v| v.oid.to_string()).collect()),
                    error_status: Some(s.error_status.to_string()),
                    error_index: Some(i64::from(s.error_index)),
                    ..SnmpDetail::default()
                };
                if s.version == Version::V3 {
                    d.user = Some(text(&s.principal));
                }
                d.extra.insert(
                    "set".into(),
                    json!({ "accepted": s.accepted, "varbinds": varbinds(&s.varbinds) }),
                );
                d.extra.insert("engine_session".into(), json!(s.session_id));
                let dedup = format!(
                    "set|{}",
                    s.varbinds
                        .iter()
                        .map(|v| format!("{}={}", v.oid, v.raw))
                        .collect::<Vec<_>>()
                        .join(",")
                );
                let mut e = boxed::event(emitter, Payload::Snmp(d));
                e.event.action = Some("snmp-set".into());
                vec![Item {
                    source: s.peer.ip(),
                    category: format!("set:{result}"),
                    dedup,
                    event: Some(e),
                }]
            }
            SnmpEvent::Notification(n) => {
                let p = pdu(n.pdu_type);
                let mut d = SnmpDetail {
                    version: Some(version(n.version).into()),
                    pdu: Some(p.into()),
                    oids: Some(n.varbinds.iter().map(|v| v.oid.to_string()).collect()),
                    ..SnmpDetail::default()
                };
                if n.version == Version::V3 {
                    d.user = Some(text(&n.principal));
                }
                d.extra.insert(
                    "notification".into(),
                    json!({
                        "pdu_type": n.pdu_type,
                        "enterprise": n.enterprise.as_ref().map(ToString::to_string),
                        "agent_addr": n.agent_addr,
                        "trap_numbers": n.trap_numbers,
                        "varbinds": varbinds(&n.varbinds),
                    }),
                );
                let category = format!("notification:{}", variant_name(&n.pdu_type));
                let mut e = boxed::event(emitter, Payload::Snmp(d));
                e.event.action = Some("snmp-notification".into());
                vec![Item {
                    source: n.peer.ip(),
                    dedup: category.clone(),
                    category,
                    event: Some(e),
                }]
            }
            SnmpEvent::Anomaly(a) => {
                let code = a
                    .anomalies
                    .first()
                    .map(|x| variant_name(&x.kind))
                    .unwrap_or_else(|| "decode_error".into());
                let list: Vec<Value> = a
                    .anomalies
                    .iter()
                    .take(MAX_ANOMALIES)
                    .map(|x| json!({"kind": variant_name(&x.kind), "offset": x.offset, "accepted": x.accepted}))
                    .collect();
                let kinds: Vec<String> =
                    a.anomalies.iter().map(|x| variant_name(&x.kind)).collect();
                let mut d = AnomalyDetail {
                    protocol: Some(SERVICE.into()),
                    code: Some(code.clone()),
                    detail: Some(match &a.error {
                        Some(err) => format!("rejected: {err}"),
                        None => format!("accepted deviations: {}", kinds.join(", ")),
                    }),
                    offset: a
                        .anomalies
                        .first()
                        .map(|x| u64::try_from(x.offset).unwrap_or(u64::MAX)),
                    ..AnomalyDetail::default()
                };
                d.extra.insert("anomalies".into(), json!(list));
                if let Some(err) = &a.error {
                    d.extra.insert("error".into(), json!(err));
                }
                let category = format!("anomaly:{code}");
                let dedup = format!("anomaly|{}|{}", kinds.join(","), a.error.is_some());
                vec![Item {
                    source: a.peer.ip(),
                    category,
                    dedup,
                    event: Some(boxed::event(emitter, Payload::Anomaly(d))),
                }]
            }
            SnmpEvent::Amplification(a) => {
                let mut d = AnomalyDetail {
                    protocol: Some(SERVICE.into()),
                    code: Some("amplification_cap".into()),
                    detail: Some(format!(
                        "{}: request {} bytes, cap {} bytes",
                        a.action, a.request_bytes, a.cap_bytes
                    )),
                    ..AnomalyDetail::default()
                };
                d.extra.insert(
                    "amplification".into(),
                    json!({"action": a.action, "request_bytes": a.request_bytes, "cap_bytes": a.cap_bytes}),
                );
                let category = format!("amplification:{}", a.action);
                vec![Item {
                    source: a.peer.ip(),
                    dedup: category.clone(),
                    category,
                    event: Some(boxed::event(emitter, Payload::Anomaly(d))),
                }]
            }
            SnmpEvent::Walk(w) => {
                let mut v = serde_json::to_value(&*w).unwrap_or(Value::Null);
                if let Value::Object(m) = &mut v {
                    // Community strings are secrets: only their number is published.
                    m.insert("communities".into(), json!(w.communities.len()));
                    m.remove("decoy_id");
                    m.remove("peer");
                    if let Some(s) = m.remove("session_id") {
                        m.insert("engine_session".into(), s);
                    }
                }
                let mut d = SnmpDetail::default();
                if let Some(u) = w.users.first() {
                    d.user = Some(text(u));
                }
                d.extra.insert("walk".into(), v);
                let mut e = boxed::event(emitter, Payload::Snmp(d));
                e.event.action = Some("snmp-walk-summary".into());
                vec![Item {
                    source: w.peer,
                    category: "walk".into(),
                    dedup: format!("walk|{}", w.session_id),
                    event: Some(e),
                }]
            }
        }
    }
}
