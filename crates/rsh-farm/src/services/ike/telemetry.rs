//! rsh-proto-ike events to rsh-core events (`rshoney.ike`, `rshoney.credential`,
//! `rshoney.anomaly`), as aggregation [`Item`]s.
//!
//! The raw request and response bytes of the engine's exchange events are not repeated:
//! the node records the datagrams themselves.

use rsh_base::{AuthDecision, CapturedSecret, ConnInfo};
use rsh_core::event::{AnomalyDetail, CredentialAttempt, IkeDetail, Payload};
use rsh_proto_ike::IkeEvent;
use rsh_proto_ike::codec::{Header, IkeVersion};
use rsh_proto_ike::event::{AnomalyDetail as IkeAnomaly, OfferedProposals};
use rsh_proto_ike::responder::SERVICE;
use serde_json::{Value, json};

use crate::events::Emitter;
use crate::events::{Basis, annotate_response};
use crate::shared::auth::HoneyAuth;
use crate::shared::boxed;
use crate::shared::datagram::{Item, Summary, summary_value, variant_name};

/// Proposals listed in an offer event.
const MAX_PROPOSALS: usize = 32;

/// An engine event with the farm's verdict when it was a credential the engine asked about.
#[derive(Clone, Debug, PartialEq)]
pub struct IkeItem {
    /// The engine event.
    pub event: IkeEvent,
    /// The verdict given to the engine for this credential, if it asked.
    pub decision: Option<AuthDecision>,
}

/// Maps engine events for one instance.
#[derive(Debug, Clone)]
pub struct Mapper {
    /// The persona's accounts (honey flags).
    pub auth: HoneyAuth,
    /// Basis of answers.
    pub basis: Basis,
}

fn version_number(v: IkeVersion) -> u8 {
    match v {
        IkeVersion::V1 => 1,
        IkeVersion::V2 => 2,
    }
}

/// Exchange names (RFC 2408 §3.1, RFC 7296 §3.1); others as `type-<n>`.
fn exchange_name(version: Option<IkeVersion>, t: u8) -> String {
    let name = match (version, t) {
        (Some(IkeVersion::V1), 2) => "main",
        (Some(IkeVersion::V1), 4) => "aggressive",
        (Some(IkeVersion::V1), 5) => "informational",
        (Some(IkeVersion::V1), 6) => "transaction",
        (Some(IkeVersion::V1), 32) => "quick",
        (Some(IkeVersion::V2), 34) => "ike_sa_init",
        (Some(IkeVersion::V2), 35) => "ike_auth",
        (Some(IkeVersion::V2), 36) => "create_child_sa",
        (Some(IkeVersion::V2), 37) => "informational",
        _ => return format!("type-{t}"),
    };
    name.to_owned()
}

/// An IKE message without the NAT-T non-ESP marker of port-4500 datagrams.
fn unframed(bytes: &[u8], nat_t: bool) -> &[u8] {
    if nat_t {
        bytes.get(4..).unwrap_or(&[])
    } else {
        bytes
    }
}

/// The initiator SPI the engine put in its connection id (`ike-<hex>`).
fn initiator_spi(conn: &ConnInfo) -> Option<String> {
    conn.session_id.strip_prefix("ike-").map(str::to_owned)
}

/// The summary payload of a closed window.
pub fn summary_payload(s: &Summary) -> Payload {
    let mut d = IkeDetail::default();
    d.extra.insert("aggregate".into(), summary_value(s));
    Payload::Ike(d)
}

fn engine_exchange(d: &mut IkeDetail, conn: &ConnInfo) {
    d.extra
        .insert("engine_exchange".into(), json!(conn.session_id));
}

impl Mapper {
    /// Items for one engine event.
    pub fn items(&self, item: IkeItem, emitter: &Emitter) -> Vec<Item> {
        let IkeItem { event, decision } = item;
        let source = event.conn().peer.ip();
        let one = |category: String, dedup: String, e: Option<Box<rsh_core::event::Event>>| {
            vec![Item {
                source,
                category,
                dedup,
                event: e,
            }]
        };
        match event {
            IkeEvent::Exchange(x) => {
                let request = Header::parse(unframed(&x.request, x.nat_t_port));
                // The answer carries both SPIs; an event raised by a verdict has no request.
                let response = x
                    .responses
                    .first()
                    .and_then(|r| Header::parse(unframed(&r.0, x.nat_t_port)));
                let exchange_type = match (&request, &response) {
                    (None, Some(h)) => Some(h.exchange_type),
                    _ => x.exchange_type,
                };
                let mut d = IkeDetail {
                    version: x.version.map(version_number),
                    exchange: exchange_type.map(|t| exchange_name(x.version, t)),
                    message_id: x.message_id,
                    ..IkeDetail::default()
                };
                match response.as_ref().or(request.as_ref()) {
                    Some(h) => {
                        d.initiator_spi = Some(hex::encode(h.initiator_spi));
                        d.responder_spi = Some(hex::encode(h.responder_spi));
                    }
                    None => d.initiator_spi = initiator_spi(&x.conn),
                }
                let answered = !x.responses.is_empty();
                let e = &mut d.extra;
                e.insert("outcome".into(), json!(x.outcome));
                e.insert("nat_t_port".into(), json!(x.nat_t_port));
                e.insert("request_bytes".into(), json!(x.request.len()));
                e.insert("responses".into(), json!(x.responses.len()));
                e.insert(
                    "response_bytes".into(),
                    json!(x.responses.iter().map(|r| r.0.len()).sum::<usize>()),
                );
                engine_exchange(&mut d, &x.conn);
                let mut ev = boxed::event(emitter, Payload::Ike(d));
                ev.event.action = Some("ike-exchange".into());
                if answered {
                    annotate_response(&mut ev, self.basis, None);
                }
                let category = format!("exchange:{}", x.outcome);
                one(category.clone(), category, Some(ev))
            }
            IkeEvent::ClientOffer(o) => {
                let proposals: Vec<String> = match &o.proposals {
                    OfferedProposals::V1(p) => p
                        .iter()
                        .take(MAX_PROPOSALS)
                        .map(|x| serde_json::to_string(x).unwrap_or_default())
                        .collect(),
                    OfferedProposals::V2(p) => p
                        .iter()
                        .take(MAX_PROPOSALS)
                        .map(|x| serde_json::to_string(x).unwrap_or_default())
                        .collect(),
                };
                let mut d = IkeDetail {
                    version: Some(version_number(o.version)),
                    exchange: Some(exchange_name(Some(o.version), o.exchange_type)),
                    initiator_spi: initiator_spi(&o.conn),
                    vendor_ids: Some(o.vendor_ids.iter().map(|v| hex::encode(&v.data)).collect()),
                    proposals: Some(proposals),
                    notifications: Some(o.notify_types.iter().map(ToString::to_string).collect()),
                    ..IkeDetail::default()
                };
                let e = &mut d.extra;
                e.insert(
                    "fingerprint".into(),
                    json!({"text": o.fingerprint.text, "hash": o.fingerprint.hash}),
                );
                e.insert("payload_order".into(), json!(o.payload_order));
                e.insert("ke_group".into(), json!(o.ke_group));
                e.insert("ke_len".into(), json!(o.ke_len));
                e.insert("nonce_len".into(), json!(o.nonce_len));
                e.insert(
                    "vendor_labels".into(),
                    json!(
                        o.vendor_ids
                            .iter()
                            .map(|v| v.label.clone())
                            .collect::<Vec<_>>()
                    ),
                );
                engine_exchange(&mut d, &o.conn);
                let mut ev = boxed::event(emitter, Payload::Ike(d));
                ev.event.action = Some("ike-client-offer".into());
                one(
                    "offer".into(),
                    format!("offer|{}", o.fingerprint.hash),
                    Some(ev),
                )
            }
            IkeEvent::Identity(i) => {
                let mut d = IkeDetail {
                    initiator_spi: initiator_spi(&i.conn),
                    id_type: Some(i.id_type.to_string()),
                    id_value: Some(i.value.clone()),
                    ..IkeDetail::default()
                };
                d.extra.insert("identity_source".into(), json!(i.source));
                d.extra
                    .insert("identity_raw".into(), json!(hex::encode(&i.raw)));
                engine_exchange(&mut d, &i.conn);
                let mut ev = boxed::event(emitter, Payload::Ike(d));
                ev.event.action = Some("ike-identity".into());
                one(
                    format!("identity:{}", variant_name(&i.source)),
                    format!("identity|{}|{}", i.id_type, hex::encode(&i.raw)),
                    Some(ev),
                )
            }
            IkeEvent::Credential(c) => {
                let cred = &c.credential;
                let mut attempt =
                    CredentialAttempt::from_captured(SERVICE, cred, decision.as_ref());
                attempt.credential.honey_account = Some(
                    cred.username
                        .as_deref()
                        .is_some_and(|u| self.auth.is_honey(u)),
                );
                let x = &mut attempt.credential.extra;
                x.insert("matches_persona_key".into(), json!(c.matches_persona_key));
                x.insert("certificates".into(), json!(c.certificates.len()));
                x.insert("engine_exchange".into(), json!(c.conn.session_id));
                let result = match &decision {
                    Some(AuthDecision::Accept { .. }) => "accepted",
                    Some(AuthDecision::Reject) => "rejected",
                    None => "captured",
                };
                let scheme = match &cred.secret {
                    CapturedSecret::ChallengeResponse { scheme, .. } => scheme.clone(),
                    other => variant_name(&rsh_core::event::credential::secret_kind(other)),
                };
                // Distinct proofs are distinct attempts (a retransmitted proof is not); the key
                // is hashed in memory and never published.
                let material = match &cred.secret {
                    CapturedSecret::ChallengeResponse { response, .. } => hex::encode(response),
                    CapturedSecret::Plaintext { password } => password.clone(),
                    _ => String::new(),
                };
                let dedup = format!(
                    "credential|{}|{}|{scheme}|{:?}|{result}|{material}",
                    cred.mechanism,
                    cred.username.as_deref().unwrap_or(""),
                    c.matches_persona_key
                );
                let mut ev = boxed::event(emitter, Payload::Credential(attempt));
                ev.event.action = Some("ike-credential".into());
                one(
                    format!("credential:{}:{result}", cred.mechanism),
                    dedup,
                    Some(ev),
                )
            }
            IkeEvent::ConfigRequest(r) => {
                let mut d = IkeDetail {
                    initiator_spi: initiator_spi(&r.conn),
                    ..IkeDetail::default()
                };
                d.extra.insert(
                    "config_request".into(),
                    serde_json::to_value(&r.request).unwrap_or(Value::Null),
                );
                engine_exchange(&mut d, &r.conn);
                let mut ev = boxed::event(emitter, Payload::Ike(d));
                ev.event.action = Some("ike-config-request".into());
                one("config_request".into(), "config_request".into(), Some(ev))
            }
            IkeEvent::Anomaly(a) => {
                let (code, offset) = match &a.detail {
                    IkeAnomaly::Codec(x) => (
                        variant_name(&x.kind),
                        Some(u64::try_from(x.offset).unwrap_or(u64::MAX)),
                    ),
                    IkeAnomaly::Protocol { anomaly } => (variant_name(anomaly), None),
                };
                let detail = serde_json::to_value(&a.detail).unwrap_or(Value::Null);
                let mut d = AnomalyDetail {
                    protocol: Some(SERVICE.into()),
                    code: Some(code.clone()),
                    detail: Some(detail.to_string()),
                    offset,
                    ..AnomalyDetail::default()
                };
                if let Some(v) = a.version {
                    d.extra
                        .insert("ike_version".into(), json!(version_number(v)));
                }
                d.extra
                    .insert("engine_exchange".into(), json!(a.conn.session_id));
                let category = format!("anomaly:{code}");
                one(
                    category.clone(),
                    category,
                    Some(boxed::event(emitter, Payload::Anomaly(d))),
                )
            }
            IkeEvent::Scanner(s) => {
                let mut d = IkeDetail {
                    initiator_spi: initiator_spi(&s.conn),
                    ..IkeDetail::default()
                };
                d.extra.insert(
                    "scanner".into(),
                    json!({"behaviour": s.behaviour, "count": s.count}),
                );
                let mut ev = boxed::event(emitter, Payload::Ike(d));
                ev.event.action = Some("ike-scanner".into());
                let category = format!("scanner:{}", variant_name(&s.behaviour));
                one(category.clone(), category, Some(ev))
            }
            IkeEvent::Amplification(a) => {
                let mut d = AnomalyDetail {
                    protocol: Some(SERVICE.into()),
                    code: Some("amplification_withheld".into()),
                    detail: Some(format!(
                        "withheld {} bytes: request {} bytes, {} already sent, limit {}",
                        a.withheld, a.request_len, a.already_sent, a.limit
                    )),
                    ..AnomalyDetail::default()
                };
                d.extra.insert(
                    "amplification".into(),
                    json!({"request_len": a.request_len, "already_sent": a.already_sent, "withheld": a.withheld, "limit": a.limit}),
                );
                one(
                    "amplification:withheld".into(),
                    "amplification".into(),
                    Some(boxed::event(emitter, Payload::Anomaly(d))),
                )
            }
            // The node cannot send a retransmission (no unsolicited datagrams): counted only.
            IkeEvent::Retransmission(_) => one(
                "retransmission:unsent".into(),
                "retransmission".into(),
                None,
            ),
            IkeEvent::SaClosed(c) => one(
                format!("sa_closed:{}", variant_name(&c.reason)),
                "sa_closed".into(),
                None,
            ),
        }
    }
}
