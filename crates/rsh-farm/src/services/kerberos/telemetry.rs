//! KDC events → farm events.
//!
//! A request and what the engine records until its reply (tickets issued or presented,
//! extensions, heuristic facts, rate limiting) become one `rshoney.line` event (protocol
//! `kerberos`, verb `AS-REQ`, `TGS-REQ`…; rsh-core has no Kerberos dataset yet) with the
//! client, realm, service, encryption types, options, pre-authentication data and request
//! shape in `extra`. Every PA-ENC-TIMESTAMP is an `rshoney.credential` event decided by
//! [`KerberosAuth`] (the account password through a proof verifier). Roasting bait handed out
//! (an AS-REP without pre-authentication, a service ticket under a honey key) is an `emitted`
//! honeytoken event; a later pre-authentication with its password is `tripped`.

use std::sync::Arc;

use rsh_base::{AuthDecision, CapturedSecret};
use rsh_core::event::{CredentialAttempt, Event, LineCommand, LineDetail, Payload};
use rsh_proto_kerberos::KdcEvent;
use rsh_proto_kerberos::events::{
    CredentialRecord, CredentialVerdict, HoneytokenRecord, HoneytokenUsage, KdcEventKind,
    ReplyRecord, RequestKind, RequestRecord,
};
use serde_json::{Map, Value, json};

use crate::events::anomaly_payload;
use crate::events::{Basis, Emitter, annotate_response};
use crate::services::kerberos::auth::{KerberosAuth, SERVICE};
use crate::shared::honeytokens::NodeHoneytokens;
use crate::shared::honeytokens::TokenPlace;
use crate::shared::redact::cut_hex_without;
use crate::shared::text::{
    EVENT_ITEMS as MAX_EVENT_ITEMS, EVENT_TEXT as MAX_EVENT_TEXT, capped, label_any as label,
};

/// One farm event with its aggregation keys (datagrams).
#[derive(Debug)]
pub struct Item {
    /// The event.
    pub event: Event,
    /// Aggregation category.
    pub category: String,
    /// What makes two items the same (hashed in memory, never published).
    pub dedup: String,
    /// Published whatever the aggregation (credentials, honeytokens).
    pub always: bool,
}

/// The request being answered and what was recorded since.
#[derive(Debug, Default)]
pub struct Pending {
    request: Option<Box<RequestRecord>>,
    notes: Map<String, Value>,
    /// The responses that the credential events of this request report.
    reported: Vec<Vec<u8>>,
}

impl Pending {
    fn note(&mut self, key: &str, v: Value) {
        match self.notes.get_mut(key) {
            Some(Value::Array(a)) => {
                if a.len() < MAX_EVENT_ITEMS {
                    a.push(v);
                }
            }
            _ => {
                self.notes.insert(key.to_owned(), Value::Array(vec![v]));
            }
        }
    }
}

/// Turns one decoy's KDC events into farm events.
pub struct KdcTelemetry {
    /// Pre-authentication policy.
    pub auth: Arc<KerberosAuth>,
    /// Where honeytokens live.
    pub place: TokenPlace,
    /// Honeytoken hashing.
    pub honeytokens: Arc<NodeHoneytokens>,
    /// Response basis.
    pub basis: Basis,
}

impl std::fmt::Debug for KdcTelemetry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KdcTelemetry")
            .field("place", &self.place)
            .finish_non_exhaustive()
    }
}

fn verb(kind: RequestKind) -> &'static str {
    match kind {
        RequestKind::AsReq => "AS-REQ",
        RequestKind::TgsReq => "TGS-REQ",
        RequestKind::Kpasswd => "KPASSWD",
        RequestKind::Other => "OTHER",
        RequestKind::Undecodable => "UNDECODABLE",
    }
}

fn to_value<T: serde::Serialize>(v: &T) -> Value {
    serde_json::to_value(v).unwrap_or(Value::Null)
}

fn put(m: &mut Map<String, Value>, key: &str, v: Value) {
    if !v.is_null() {
        m.insert(key.to_owned(), v);
    }
}

impl KdcTelemetry {
    fn line(&self, emitter: &Emitter, p: &mut Pending, reply: Option<&ReplyRecord>) -> Item {
        let req = p.request.take();
        let notes = std::mem::take(&mut p.notes);
        let reported = std::mem::take(&mut p.reported);
        let verb = req.as_ref().map_or("REPLY", |r| verb(r.kind));
        let client = req
            .as_ref()
            .and_then(|r| r.client.as_ref())
            .map(|c| capped(&c.display()));
        let realm = req
            .as_ref()
            .and_then(|r| r.realm.as_ref())
            .map(|r| capped(&r.display()));
        let service = req
            .as_ref()
            .and_then(|r| r.service.as_ref())
            .map(|s| capped(&s.display()));
        let mut d = LineDetail {
            protocol: Some(SERVICE.into()),
            verb: Some(verb.into()),
            argument: service.clone().or_else(|| client.clone()),
            reply_code: reply
                .and_then(|r| r.error_code)
                .and_then(|c| u16::try_from(c).ok()),
            reply_text: reply.map(|r| r.message.to_owned()),
            ..LineDetail::default()
        };
        let x = &mut d.extra;
        put(x, "client", json!(client));
        put(x, "realm", json!(realm));
        put(x, "service", json!(service));
        if let Some(r) = &req {
            put(x, "transport", to_value(&r.transport));
            put(x, "pvno", json!(r.pvno));
            put(x, "msg_type", json!(r.msg_type));
            put(
                x,
                "etypes",
                json!(r.etypes.iter().take(MAX_EVENT_ITEMS).collect::<Vec<_>>()),
            );
            put(x, "kdc_options", json!(r.kdc_options));
            put(x, "kdc_option_names", json!(r.kdc_option_names));
            put(
                x,
                "padata",
                Value::Array(
                    r.padata
                        .iter()
                        .take(MAX_EVENT_ITEMS)
                        .map(to_value)
                        .collect(),
                ),
            );
            put(
                x,
                "addresses",
                json!(
                    r.addresses
                        .iter()
                        .take(MAX_EVENT_ITEMS)
                        .map(|a| capped(a))
                        .collect::<Vec<_>>()
                ),
            );
            put(x, "till", json!(r.till.as_ref().map(|t| t.unix)));
            put(x, "nonce", json!(r.nonce));
            put(x, "additional_tickets", json!(r.additional_tickets));
            put(x, "enc_authorization_data", json!(r.enc_authorization_data));
            put(x, "unknown_fields", json!(r.unknown_fields));
            if !r.deviations.is_empty() {
                put(
                    x,
                    "deviations",
                    Value::Array(
                        r.deviations
                            .iter()
                            .take(MAX_EVENT_ITEMS)
                            .map(to_value)
                            .collect(),
                    ),
                );
            }
            put(
                x,
                "decode_error",
                r.decode_error.as_ref().map_or(Value::Null, to_value),
            );
            put(x, "shape", json!(capped(&r.shape)));
            // Its credential event holds the encrypted timestamp, which can be cracked.
            let raw = cut_hex_without(&r.raw, &reported, MAX_EVENT_TEXT / 2);
            put(x, "raw_hex", json!(raw));
        }
        if let Some(r) = reply {
            put(
                x,
                "outcome",
                r.outcome.as_ref().map_or(Value::Null, |o| json!(label(o))),
            );
            put(x, "reply_bytes", json!(r.bytes));
            put(x, "delay_ms", json!(r.delay_ms));
            put(x, "too_big", json!(r.too_big));
            put(x, "dropped_amplification", json!(r.dropped_amplification));
        }
        for (k, v) in notes {
            x.insert(k, v);
        }
        let dedup = format!(
            "{verb}\u{0}{}\u{0}{}\u{0}{}\u{0}{:?}",
            client.as_deref().unwrap_or_default(),
            service.as_deref().unwrap_or_default(),
            req.as_ref().map(|r| r.shape.as_str()).unwrap_or_default(),
            d.reply_code
        );
        let mut e = emitter.transaction_event(Payload::Line(LineCommand {
            line: d,
            email: None,
        }));
        if reply.is_some_and(|r| r.bytes > 0) {
            annotate_response(&mut e, self.basis, None);
        }
        Item {
            event: e,
            category: format!("kerberos:{verb}"),
            dedup,
            always: false,
        }
    }

    fn credential(&self, emitter: &Emitter, c: &CredentialRecord) -> Vec<Item> {
        // A password-change request's new password and a PKINIT certificate are captured
        // material, not authentications: no verdict is asked of the account table.
        let purpose = match c.verdict {
            CredentialVerdict::PasswordChange => Some("password_change"),
            CredentialVerdict::CertificateOffered => Some("pkinit_certificate"),
            _ => None,
        };
        let decision = purpose.is_none().then(|| self.auth.decide(&c.credential));
        let mut attempt =
            CredentialAttempt::from_captured(SERVICE, &c.credential, decision.as_ref());
        attempt.credential.honey_account = Some(self.auth.is_honey(&c.credential));
        let x = &mut attempt.credential.extra;
        put(x, "engine_verdict", json!(label(&c.verdict)));
        if let Some(p) = purpose {
            put(x, "purpose", json!(p));
        }
        put(x, "principal_known", json!(c.principal_known));
        put(
            x,
            "honeytoken_id",
            json!(c.honeytoken_id.as_deref().map(capped)),
        );
        put(x, "etype", json!(c.etype));
        let mut out = vec![Item {
            event: emitter.event(Payload::Credential(attempt)),
            category: "credential".into(),
            dedup: String::new(),
            always: true,
        }];
        let Some(decision) = decision else {
            return out;
        };
        let accepted = matches!(decision, AuthDecision::Accept { .. });
        let engine_ok = matches!(
            c.verdict,
            CredentialVerdict::Verified
                | CredentialVerdict::Skewed
                | CredentialVerdict::PolicyAcceptedWithoutKey
        );
        let engine_no = matches!(
            c.verdict,
            CredentialVerdict::Wrong | CredentialVerdict::PolicyRejected
        );
        if (engine_ok && !accepted) || (engine_no && accepted) {
            out.push(Item {
                event: emitter.event(anomaly_payload(
                    SERVICE,
                    "verdict_mismatch",
                    &format!(
                        "engine verdict {} but the account table {}",
                        label(&c.verdict),
                        if accepted { "accepts" } else { "rejects" }
                    ),
                )),
                category: "anomaly:verdict_mismatch".into(),
                dedup: "verdict_mismatch".into(),
                always: true,
            });
        }
        out
    }

    fn honeytoken(&self, emitter: &Emitter, h: &HoneytokenRecord) -> Item {
        let (place, tripped) = match h.usage {
            HoneytokenUsage::AsRepIssued => ("as-rep", false),
            HoneytokenUsage::ServiceTicketIssued => ("tgs-rep", false),
            HoneytokenUsage::PasswordUsed => ("password", true),
        };
        let session = emitter.conn().session_id;
        let mut d = self.place.detail(
            &self.honeytokens,
            &h.token_id,
            &session,
            &format!("kerberos/{place}/{}", h.principal),
            tripped,
        );
        put(&mut d.extra, "usage", json!(label(&h.usage)));
        put(&mut d.extra, "etype", json!(h.etype));
        put(&mut d.extra, "principal", json!(capped(&h.principal)));
        Item {
            event: emitter.event(Payload::Honeytoken(d)),
            category: "honeytoken".into(),
            dedup: String::new(),
            always: true,
        }
    }

    /// The farm events of one engine event; `pending` carries the open request.
    pub fn events(&self, emitter: &Emitter, pending: &mut Pending, ev: &KdcEvent) -> Vec<Item> {
        let mut out = Vec::new();
        match &ev.kind {
            KdcEventKind::SessionStart { .. } => {}
            KdcEventKind::Request(r) => {
                if pending.request.is_some() {
                    out.push(self.line(emitter, pending, None));
                }
                pending.request = Some(r.clone());
            }
            KdcEventKind::Reply(r) => out.push(self.line(emitter, pending, Some(r))),
            KdcEventKind::Credential(c) => {
                if let CapturedSecret::ChallengeResponse { response, .. } = &c.credential.secret
                    && pending.reported.len() < MAX_EVENT_ITEMS
                {
                    pending.reported.push(response.clone());
                }
                out.extend(self.credential(emitter, c));
            }
            KdcEventKind::Honeytoken(h) => out.push(self.honeytoken(emitter, h)),
            KdcEventKind::TicketIssued(t) => pending.note("tickets_issued", to_value(t)),
            KdcEventKind::TicketPresented(t) => pending.note("tickets_presented", to_value(t)),
            KdcEventKind::Extension(x) => pending.note("extensions", to_value(x)),
            KdcEventKind::Fact(f) => pending.note("facts", to_value(f)),
            KdcEventKind::Kpasswd(k) => pending.note("kpasswd", to_value(k)),
            KdcEventKind::RateLimited { scope, answered } => {
                pending.note(
                    "rate_limited",
                    json!({ "scope": scope, "answered": answered }),
                );
            }
            KdcEventKind::Anomaly(a) => {
                let code = label(&a.kind);
                out.push(Item {
                    event: emitter.event(anomaly_payload(SERVICE, &code, &a.detail)),
                    category: format!("anomaly:{code}"),
                    dedup: format!("{code}\u{0}{}", a.detail),
                    always: false,
                });
            }
            KdcEventKind::SessionEnd(_) => out.extend(self.flush(emitter, pending)),
        }
        out
    }

    /// The event of a request left without a reply.
    pub fn flush(&self, emitter: &Emitter, pending: &mut Pending) -> Option<Item> {
        (pending.request.is_some() || !pending.notes.is_empty())
            .then(|| self.line(emitter, pending, None))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verbs_are_named() {
        assert_eq!(verb(RequestKind::AsReq), "AS-REQ");
        assert_eq!(verb(RequestKind::Undecodable), "UNDECODABLE");
    }

    #[test]
    fn notes_are_bounded() {
        let mut p = Pending::default();
        for i in 0..(MAX_EVENT_ITEMS + 10) {
            p.note("facts", json!(i));
        }
        assert_eq!(
            p.notes.get("facts").and_then(Value::as_array).map(Vec::len),
            Some(MAX_EVENT_ITEMS)
        );
    }
}
