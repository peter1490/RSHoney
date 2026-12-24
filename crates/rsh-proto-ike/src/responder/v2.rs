//! IKEv2 responder: IKE_SA_INIT with real key exchange, decryption of IKE_AUTH (with RFC 7383
//! reassembly), capture of identities and authentication material, EAP identity, then the
//! persona's refusal. No child SA is ever built.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use rsh_base::{CapturedCredential, CapturedSecret};
use zeroize::Zeroizing;

use crate::codec::{
    self, Anomaly, AuthV2, Body, Header, IdV2, IkeVersion, KeV2, Notify, Payload, SaV2, Writer,
    flags, pt,
};
use crate::crypto::ikev2::{self, V2Suite};
use crate::crypto::{DhGroup, dh, sigauth};
use crate::event::{
    AnomalyDetail, CloseReason, ConfigRequestEvent, DropReason, IdentitySource, IkeEvent,
    ProtocolAnomaly,
};
use crate::persona::{
    CookieDemand, CookieTime, NotifyData, NotifyDataRule, Reaction, ResponseKind, SignatureAnswer,
    V2NotifySpec, V2Payload, V2Persona, V2Template, over_limit,
};

use super::build::{self, ElemCtx};
use super::select;
use super::table::{Reassembly, Sa, SaKey, Stage, V2State};
use super::{
    Dest, Out, ReactExtras, Req, Responder, client_notifies, client_vids, critical_unknown,
    critical_unknown_in, has_certreq, is_malformed, missing,
};

pub(crate) const EXCH_SA_INIT: u8 = 34;
pub(crate) const EXCH_AUTH: u8 = 35;
pub(crate) const EXCH_CREATE_CHILD_SA: u8 = 36;
pub(crate) const EXCH_INFORMATIONAL: u8 = 37;

const N_NAT_DETECTION_SOURCE_IP: u16 = 16388;
const N_NAT_DETECTION_DESTINATION_IP: u16 = 16389;
const N_COOKIE: u16 = 16390;
/// `REKEY_SA` (RFC 7296 §1.3.3).
const N_REKEY_SA: u16 = 16393;

/// The time a cookie made now carries.
fn cookie_time(clock: &CookieTime, now: Duration) -> u32 {
    u32::try_from(now.as_secs())
        .unwrap_or(u32::MAX)
        .saturating_add(clock.offset_s)
}
/// `IKEV2_FRAGMENTATION_SUPPORTED` (RFC 7383 §2.3).
const N_FRAGMENTATION_SUPPORTED: u16 = 16430;

const V2: IkeVersion = IkeVersion::V2;

enum Reassembled {
    Complete(u8, Vec<u8>),
    Pending,
    /// Numbers no fragment can have.
    Invalid,
    /// Not taken: fragmentation off, too many or too much.
    Rejected,
}

/// Delete payloads for this protocol are for the IKE SA itself (RFC 7296 §3.11).
const PROTO_IKE: u8 = 1;
/// Configuration payload type of a request (RFC 7296 §3.15).
const CFG_REQUEST: u8 = 1;
/// `SIGNATURE_HASH_ALGORITHMS` (RFC 7427 §4).
const N_SIGNATURE_HASH_ALGORITHMS: u16 = 16431;

/// What to do with an encrypted payload that is judged before its checksum: `Some(true)`
/// refuses the request, `Some(false)` ignores it, `None` goes on to decrypt it.
fn unreadable_encrypted(
    p2: &V2Persona,
    stage: Stage,
    aead: bool,
    msg: &codec::Message,
) -> Option<bool> {
    let last = msg.payloads.last()?;
    let established = stage == Stage::V2Established;
    let alone = msg.payloads.len() == 1;
    let refuse_empty = || {
        p2.refuse_empty_encrypted
            && !(p2.ignore_empty_aead && aead)
            && !(p2.ignore_empty_after_payload && !alone)
    };
    match last.payload_type {
        pt::V2_SK => match &last.body {
            Body::Sk { data } if data.is_empty() && p2.refuse_empty_encrypted => {
                Some(refuse_empty())
            }
            _ => None,
        },
        pt::V2_SKF if established => p2.fragmentation.ignore_when_established.then_some(false),
        pt::V2_SKF if p2.fragmentation.refuse_impossible_unverified => match &last.body {
            Body::Skf(f) => {
                let numbered = f.number != 0 && f.total != 0 && f.number <= f.total;
                if f.data.is_empty() && numbered {
                    Some(refuse_empty())
                } else {
                    (!numbered).then_some(true)
                }
            }
            // Too short to hold the fragment numbers.
            _ => Some(true),
        },
        _ => None,
    }
}

/// Whether a fragment's numbers are ones no fragment can have.
fn impossible_fragment(msg: &codec::Message) -> bool {
    msg.payloads.iter().any(
        |p| matches!(&p.body, Body::Skf(f) if f.number == 0 || f.total == 0 || f.number > f.total),
    )
}

/// Whether a notification's data breaks one of the persona's length rules.
fn broken_notify_data(rules: &[NotifyDataRule], msg: &codec::Message) -> bool {
    msg.payloads.iter().any(|p| match &p.body {
        Body::Notify(n) => rules.iter().any(|r| {
            r.notify_type == n.notify_type
                && (r.length.is_some_and(|l| usize::from(l) != n.data.len())
                    || r.multiple_of
                        .is_some_and(|m| n.data.len().checked_rem(usize::from(m)) != Some(0)))
        }),
        _ => false,
    })
}

/// The hash algorithms the message's `SIGNATURE_HASH_ALGORITHMS` notification lists.
fn signature_hash_algorithms(msg: &codec::Message) -> Vec<u16> {
    msg.payloads
        .iter()
        .filter_map(|p| match &p.body {
            Body::Notify(n) if n.notify_type == N_SIGNATURE_HASH_ALGORITHMS => Some(&n.data),
            _ => None,
        })
        .flat_map(|d| d.chunks_exact(2))
        .filter_map(|c| c.try_into().ok().map(u16::from_be_bytes))
        .collect()
}

fn find_sa(msg: &codec::Message) -> Option<&SaV2> {
    msg.payloads.iter().find_map(|p| match &p.body {
        Body::SaV2(s) => Some(s),
        _ => None,
    })
}

fn find_ke(msg: &codec::Message) -> Option<&KeV2> {
    msg.payloads.iter().find_map(|p| match &p.body {
        Body::KeV2(k) => Some(k),
        _ => None,
    })
}

fn find_nonce(msg: &codec::Message) -> Option<Vec<u8>> {
    msg.payloads
        .iter()
        .find_map(|p| match (&p.body, p.payload_type) {
            (Body::Nonce { data }, pt::V2_NONCE) => Some(data.clone()),
            _ => None,
        })
}

impl Responder {
    pub(crate) fn v2_handle(&mut self, req: &Req<'_>, out: &mut Out, anomalies: &[Anomaly]) {
        let persona = Arc::clone(&self.persona);
        let Some(p2) = persona.ikev2.as_ref() else {
            return;
        };
        let rx = &persona.reactions.v2;
        let h = &req.msg.header;
        if h.flags & flags::V2_RESPONSE != 0 {
            self.counters.drop(DropReason::UnexpectedResponse);
            self.protocol_anomaly(req, V2, ProtocolAnomaly::UnexpectedResponse);
            out.outcome = "dropped:response_flag".into();
            return;
        }
        if h.exchange_type == EXCH_SA_INIT && h.responder_spi == [0u8; 8] {
            self.v2_sa_init(req, out, p2, anomalies);
            return;
        }
        if !matches!(
            h.exchange_type,
            EXCH_SA_INIT | EXCH_AUTH | EXCH_CREATE_CHILD_SA | EXCH_INFORMATIONAL
        ) {
            self.protocol_anomaly(
                req,
                V2,
                ProtocolAnomaly::UnsupportedExchange {
                    exchange_type: h.exchange_type,
                },
            );
            self.react(
                req,
                out,
                &rx.unsupported_exchange,
                "unsupported_exchange",
                ReactExtras::default(),
            );
            return;
        }
        let key = SaKey {
            version: V2,
            i_spi: h.initiator_spi,
            r_spi: h.responder_spi,
        };
        let Some(mut sa) = self.take_sa(&key) else {
            self.counters.drop(DropReason::UnknownSa);
            self.protocol_anomaly(req, V2, ProtocolAnomaly::UnknownSa);
            self.react(
                req,
                out,
                &rx.invalid_spi,
                "invalid_spi",
                ReactExtras::default(),
            );
            return;
        };
        if self.v2_in_sa(req, out, p2, &mut sa) {
            self.restore_sa(sa);
        } else {
            self.discard_sa(sa);
        }
    }

    fn make_cookie(
        &self,
        p2: &V2Persona,
        version: u32,
        secret: &[u8],
        ni: &[u8],
        req: &Req<'_>,
        made_at: Option<u32>,
    ) -> Vec<u8> {
        build::cookie(
            &p2.cookies,
            version,
            secret,
            ni,
            req.peer,
            req.local,
            &req.msg.header.initiator_spi,
            made_at,
        )
    }

    /// Whether the presented cookie is one this responder made for this request.
    fn cookie_verifies(&self, p2: &V2Persona, presented: &[u8], ni: &[u8], req: &Req<'_>) -> bool {
        let made_at = match &p2.cookies.time_prefix {
            None => None,
            Some(clock) => {
                let Some(head) = presented.first_chunk::<4>() else {
                    return false;
                };
                let t = u32::from_le_bytes(*head);
                let now = cookie_time(clock, req.now);
                if now.checked_sub(t).is_none_or(|age| age > clock.lifetime_s) {
                    return false;
                }
                Some(t)
            }
        };
        let matches = |expected: Vec<u8>| {
            if p2.cookies.accept_trailing_bytes {
                presented.starts_with(&expected)
            } else {
                presented == expected
            }
        };
        if matches(self.make_cookie(
            p2,
            self.cookie_version,
            self.cookie_secret.as_slice(),
            ni,
            req,
            made_at,
        )) {
            return true;
        }
        p2.cookies.accept_previous_secret
            && self.cookie_prev.as_ref().is_some_and(|prev| {
                matches(self.make_cookie(
                    p2,
                    self.cookie_version.wrapping_sub(1),
                    prev.as_slice(),
                    ni,
                    req,
                    made_at,
                ))
            })
    }

    /// The anti-clogging checks of a new `IKE_SA_INIT`: the cookie demand, then the block of
    /// a source with too many half-open exchanges. Returns whether to go on.
    fn v2_gate(&mut self, req: &Req<'_>, out: &mut Out, p2: &V2Persona, ni: &[u8]) -> bool {
        let per_source = self.sas.source_count(req.peer.ip());
        let met = match p2.cookies.demand {
            CookieDemand::Never => false,
            CookieDemand::Always => true,
            CookieDemand::HalfOpenAtLeast(n) => self.sas.v2_len() >= n,
        } || p2
            .cookies
            .per_source_at_least
            .is_some_and(|n| per_source >= n);
        // Once a source met a threshold, cookies are asked of it for a while longer.
        let held = self
            .sources
            .get(&req.peer.ip())
            .is_some_and(|s| req.now < s.cookie_hold_until);
        if met
            && p2.cookies.hold_ms > 0
            && let Some(source) = self.sources.get_mut(&req.peer.ip())
        {
            source.cookie_hold_until = req
                .now
                .saturating_add(Duration::from_millis(p2.cookies.hold_ms));
        }
        let demanded = met || held;
        if demanded {
            let presented = if p2.cookies.first_payload_only {
                req.msg.payloads.first()
            } else {
                req.msg
                    .payloads
                    .iter()
                    .find(|p| matches!(&p.body, Body::Notify(n) if n.notify_type == N_COOKIE))
            };
            let presented = presented.and_then(|p| match &p.body {
                Body::Notify(n) if n.notify_type == N_COOKIE => Some(n.data.clone()),
                _ => None,
            });
            let made_at = p2
                .cookies
                .time_prefix
                .as_ref()
                .map(|clock| cookie_time(clock, req.now));
            let extras = ReactExtras {
                cookie: Some(self.make_cookie(
                    p2,
                    self.cookie_version,
                    self.cookie_secret.as_slice(),
                    ni,
                    req,
                    made_at,
                )),
                ..ReactExtras::default()
            };
            let rx = &self.persona.reactions.v2;
            let bad = rx.bad_cookie.clone();
            match presented {
                None => {
                    self.react(req, out, &p2.cookies.response, "cookie_demand", extras);
                    return false;
                }
                Some(v) => {
                    if !self.cookie_verifies(p2, &v, ni, req) {
                        self.protocol_anomaly(req, V2, ProtocolAnomaly::BadCookie);
                        self.react(req, out, &bad, "bad_cookie", extras);
                        return false;
                    }
                }
            }
        }
        if !self.source_not_blocked(req.peer) {
            out.outcome = "dropped:source_blocked".into();
            return false;
        }
        true
    }

    fn v2_sa_init(&mut self, req: &Req<'_>, out: &mut Out, p2: &V2Persona, anomalies: &[Anomaly]) {
        let persona = Arc::clone(&self.persona);
        let rx = &persona.reactions.v2;
        let h = &req.msg.header;
        let ik = self.init_key(req, V2);
        if let Some(k) = self.sas.by_init(&ik)
            && let Some(mut sa) = self.take_sa(&k)
        {
            if sa.last_request == req.ike {
                self.duplicate(req, out, &mut sa);
            } else {
                // The exchange has gone on since this message: a late repeat of it.
                self.counters.drop(DropReason::Duplicate);
                out.outcome = "duplicate:late".into();
            }
            self.restore_sa(sa);
            return;
        }
        if p2.require_initial_header
            && (h.flags & flags::V2_INITIATOR == 0
                || h.message_id != 0
                || h.initiator_spi == [0u8; 8])
        {
            out.outcome = "dropped:initial_header".into();
            return;
        }
        if p2.cookies.before_validation {
            let ni = find_nonce(req.msg).unwrap_or_default();
            if !self.v2_gate(req, out, p2, &ni) {
                return;
            }
        }
        if let Some(t) = critical_unknown(req.msg) {
            self.protocol_anomaly(
                req,
                V2,
                ProtocolAnomaly::UnsupportedCriticalPayload { payload_type: t },
            );
            let extras = ReactExtras {
                offending_type: Some(t),
                ..ReactExtras::default()
            };
            self.react(
                req,
                out,
                &rx.unsupported_critical_payload,
                "unsupported_critical_payload",
                extras,
            );
            return;
        }
        if is_malformed(anomalies)
            || impossible_fragment(req.msg)
            || broken_notify_data(&p2.notify_data_rules, req.msg)
        {
            self.react(
                req,
                out,
                &rx.invalid_syntax,
                "invalid_syntax",
                ReactExtras::default(),
            );
            return;
        }
        if req
            .msg
            .payloads
            .iter()
            .any(|p| p2.silent_sa_init_payloads.contains(&p.payload_type))
        {
            out.outcome = "dropped:unexpected_payload".into();
            return;
        }
        if over_limit(
            &p2.sa_init_limits,
            req.msg.payloads.iter().map(|p| p.payload_type),
        ) {
            self.react(
                req,
                out,
                &rx.invalid_syntax,
                "invalid_syntax",
                ReactExtras::default(),
            );
            return;
        }
        if let Some(t) = missing(req.msg, &[pt::V2_SA, pt::V2_KE, pt::V2_NONCE]) {
            self.protocol_anomaly(req, V2, ProtocolAnomaly::MissingPayload { payload_type: t });
            self.react(
                req,
                out,
                &rx.invalid_syntax,
                "invalid_syntax",
                ReactExtras::default(),
            );
            return;
        }
        let (Some(client_sa), Some(ke), Some(ni)) =
            (find_sa(req.msg), find_ke(req.msg), find_nonce(req.msg))
        else {
            self.react(
                req,
                out,
                &rx.invalid_syntax,
                "invalid_syntax",
                ReactExtras::default(),
            );
            return;
        };
        let repeated = |t: u8| {
            req.msg
                .payloads
                .iter()
                .filter(|p| p.payload_type == t)
                .count()
                > 1
        };
        let miscounted = client_sa
            .proposals
            .iter()
            .any(|p| usize::from(p.declared_transforms) != p.transforms.len());
        if (p2.reject_repeated_payloads
            && [pt::V2_SA, pt::V2_KE, pt::V2_NONCE]
                .into_iter()
                .any(repeated))
            || p2.nonce_i_len.is_some_and(|r| !r.contains(ni.len()))
            || (p2.reject_transform_count_mismatch && miscounted)
            || req
                .msg
                .payloads
                .iter()
                .any(|p| p2.invalid_sa_init_payloads.contains(&p.payload_type))
        {
            self.react(
                req,
                out,
                &rx.invalid_syntax,
                "invalid_syntax",
                ReactExtras::default(),
            );
            return;
        }
        self.offer(req, V2);
        let notifies = client_notifies(req.msg);
        let vids = client_vids(req.msg);
        let nat_detected = notifies.contains(&N_NAT_DETECTION_SOURCE_IP)
            || notifies.contains(&N_NAT_DETECTION_DESTINATION_IP);
        if !p2.cookies.before_validation && !self.v2_gate(req, out, p2, &ni) {
            return;
        }
        if let Some(rules) = &p2.proposal_rules {
            let numbers: Vec<u8> = client_sa.proposals.iter().map(|p| p.number).collect();
            if (rules.refuse_number_zero && numbers.contains(&0))
                || (rules.refuse_decreasing_numbers
                    && numbers
                        .iter()
                        .zip(numbers.iter().skip(1))
                        .any(|(a, b)| b < a))
                || (!rules.spi_sizes.is_empty()
                    // Proposals for another protocol are simply not selected.
                    && client_sa.proposals.iter().any(|p| {
                        p.protocol_id == PROTO_IKE
                            && !u8::try_from(p.spi.len())
                                .is_ok_and(|n| rules.spi_sizes.contains(&n))
                    }))
            {
                self.react(
                    req,
                    out,
                    &rx.invalid_syntax,
                    "invalid_syntax",
                    ReactExtras::default(),
                );
                return;
            }
            let repeated_number = numbers
                .iter()
                .enumerate()
                .any(|(i, n)| numbers.iter().take(i).any(|m| m == n));
            if rules.refuse_repeated_numbers && repeated_number {
                self.react(
                    req,
                    out,
                    &rx.no_proposal_chosen,
                    "no_proposal_chosen",
                    ReactExtras::default(),
                );
                return;
            }
        }
        let Some(choice) = select::select_v2(p2, client_sa, Some(ke.group)) else {
            self.react(
                req,
                out,
                &rx.no_proposal_chosen,
                "no_proposal_chosen",
                ReactExtras::default(),
            );
            return;
        };
        let group = choice.dh.0;
        if group.id() != ke.group {
            let extras = ReactExtras {
                preferred_group: Some(group.id()),
                ..ReactExtras::default()
            };
            self.react(
                req,
                out,
                &rx.invalid_ke_payload,
                "invalid_ke_payload",
                extras,
            );
            return;
        }
        let (bad_ke, bad_ke_label) = match &rx.invalid_key_exchange {
            Some(r) => (r, "invalid_key_exchange"),
            None => (&rx.invalid_syntax, "invalid_syntax"),
        };
        if ke.data.len() != group.public_len() {
            self.protocol_anomaly(
                req,
                V2,
                ProtocolAnomaly::InvalidKeyExchange {
                    group: ke.group,
                    len: ke.data.len(),
                },
            );
            self.react(req, out, bad_ke, bad_ke_label, ReactExtras::default());
            return;
        }
        if !self.source_may_open(req.peer) {
            out.outcome = "dropped:source_half_open_cap".into();
            return;
        }
        if !self.expensive_ok(req.now) {
            let made_at = p2
                .cookies
                .time_prefix
                .as_ref()
                .map(|clock| cookie_time(clock, req.now));
            let extras = ReactExtras {
                cookie: Some(self.make_cookie(
                    p2,
                    self.cookie_version,
                    self.cookie_secret.as_slice(),
                    &ni,
                    req,
                    made_at,
                )),
                ..ReactExtras::default()
            };
            self.react(req, out, &rx.overload, "overload", extras);
            return;
        }
        let Ok(kp) = dh::generate(group, self.env.as_ref()) else {
            return;
        };
        let low_order = p2.accept_zero_shared_secret
            && group == DhGroup::Curve25519
            && ke.data.len() == group.public_len();
        let agreed = kp
            .agree(&ke.data)
            .ok()
            .or_else(|| low_order.then(|| Zeroizing::new(vec![0; group.public_len()])));
        let Some(shared) = agreed else {
            self.protocol_anomaly(
                req,
                V2,
                ProtocolAnomaly::InvalidKeyExchange {
                    group: ke.group,
                    len: ke.data.len(),
                },
            );
            self.react(req, out, bad_ke, bad_ke_label, ReactExtras::default());
            return;
        };
        let nr = self.random(p2.nonce_len);
        let Some(r_spi) = self.fresh_spi(req, V2) else {
            out.outcome = "dropped:spi_in_use".into();
            return;
        };
        let suite = V2Suite {
            prf: choice.prf.0,
            integ: choice.integ.map(|x| x.0),
            encr: choice.encr.0,
        };
        let Ok(keys) = ikev2::derive(&suite, &ni, &nr, &shared, &h.initiator_spi, &r_spi) else {
            return;
        };
        let Some(resp_sa) = select::v2_response_sa(p2, client_sa, &choice) else {
            return;
        };
        let ctx = ElemCtx {
            peer: Some(req.peer),
            local: Some(req.local),
            i_spi: h.initiator_spi,
            r_spi,
            client_vids: &vids,
            client_notifies: &notifies,
            client_certreq: has_certreq(req.msg),
            nat_t: nat_detected,
            sa_v2: Some(&resp_sa),
            ke: Some(&kp.public),
            ke_group: group.id(),
            ke_reserved: p2.ke_reserved,
            nonce: Some(&nr),
            ..ElemCtx::default()
        };
        let hash_algorithms = signature_hash_algorithms(req.msg);
        let ctx = ElemCtx {
            hash_algorithms: &hash_algorithms,
            ..ctx
        };
        let tpl = &p2.sa_init_response;
        let payloads = build::v2_payloads(&tpl.payloads, tpl.payload_header_byte, &ctx);
        let header = Header {
            initiator_spi: h.initiator_spi,
            responder_spi: r_spi,
            next_payload: 0,
            version: tpl.version,
            exchange_type: EXCH_SA_INIT,
            flags: tpl.flags,
            message_id: h.message_id,
            length: 0,
        };
        let Some(bytes) = build::plain(header, payloads) else {
            return;
        };
        let key = SaKey {
            version: V2,
            i_spi: h.initiator_spi,
            r_spi,
        };
        let mut sa = self.new_sa(req, key, EXCH_SA_INIT, Stage::V2Init);
        sa.v2 = Some(Box::new(V2State {
            suite,
            keys,
            msg1: req.ike.to_vec(),
            msg2: bytes.clone(),
            ni,
            nr,
            next_msg_id: h.message_id.wrapping_add(1),
            pending_msg_id: 0,
            nat_detected,
            client_vids: vids.clone(),
            client_notifies: notifies.clone(),
            fragments: None,
            responder_auth: None,
            child_sa_requested: false,
            auth_notifies: Vec::new(),
            auth_config_request: Vec::new(),
            responder_id_asked: None,
        }));
        if let Some((wire, delay)) = self.send(req, out, &mut sa.amp, bytes, ResponseKind::V2SaInit)
        {
            sa.set_last_response(wire);
            self.arm_retransmit(
                &mut sa,
                req.now.saturating_add(delay),
                ResponseKind::V2SaInit,
            );
        }
        out.outcome = "sa_init_sent".into();
        self.insert_sa(sa);
    }

    fn v2_in_sa(&mut self, req: &Req<'_>, out: &mut Out, p2: &V2Persona, sa: &mut Sa) -> bool {
        let persona = Arc::clone(&self.persona);
        let rx = &persona.reactions.v2;
        let h = &req.msg.header;
        let floated = req.peer != sa.peer || req.local != sa.local;
        if floated && !(persona.nat_traversal.port_float && req.peer.ip() == sa.peer.ip()) {
            self.protocol_anomaly(req, V2, ProtocolAnomaly::UnknownSa);
            self.react(
                req,
                out,
                &rx.invalid_spi,
                "invalid_spi",
                ReactExtras::default(),
            );
            return true;
        }
        if p2.require_request_flags
            && (h.flags & flags::V2_INITIATOR == 0 || h.flags & flags::V2_RESPONSE != 0)
        {
            out.outcome = "dropped:request_flags".into();
            return true;
        }
        if sa.last_request == req.ike {
            self.duplicate(req, out, sa);
            return true;
        }
        let Some(mut st) = sa.v2.take() else {
            return false;
        };
        if h.message_id != st.next_msg_id || sa.stage == Stage::V2AwaitAuth {
            self.counters.drop(DropReason::OutOfSequence);
            self.protocol_anomaly(req, V2, ProtocolAnomaly::OutOfSequence);
            out.outcome = "dropped:out_of_sequence".into();
            sa.v2 = Some(st);
            return true;
        }
        if let Some(refuse) = unreadable_encrypted(p2, sa.stage, st.suite.encr.is_aead(), req.msg) {
            self.protocol_anomaly(req, V2, ProtocolAnomaly::DecryptionFailed);
            sa.v2 = Some(st);
            return if refuse {
                self.refresh(sa, req);
                self.v2_refuse_and_close(req, out, sa, &rx.invalid_syntax)
            } else {
                out.outcome = "dropped:unreadable".into();
                true
            };
        }
        let msg_end = req.ike.len().saturating_sub(req.msg.trailing.len());
        let enc = req.msg.payloads.last().and_then(|last| match &last.body {
            Body::Sk { data } => Some((data.len(), None, last.next_payload)),
            Body::Skf(f) => Some((f.data.len(), Some((f.number, f.total)), last.next_payload)),
            _ => None,
        });
        let Some((enc_len, frag, first_inner)) = enc else {
            self.protocol_anomaly(
                req,
                V2,
                ProtocolAnomaly::MissingPayload {
                    payload_type: pt::V2_SK,
                },
            );
            sa.v2 = Some(st);
            let (reaction, label) = match &rx.unprotected_in_sa {
                Some(r) => (r, "unprotected_in_sa"),
                None => (&rx.invalid_syntax, "invalid_syntax"),
            };
            self.react(req, out, reaction, label, ReactExtras::default());
            return true;
        };
        if !self.expensive_ok(req.now) {
            sa.v2 = Some(st);
            self.react(req, out, &rx.overload, "overload", ReactExtras::default());
            return true;
        }
        let enc_start = msg_end.saturating_sub(enc_len);
        let message = req.ike.get(..msg_end).unwrap_or(&[]);
        let plain = match ikev2::open(
            &st.suite,
            &st.keys.sk_ei,
            &st.keys.sk_ai,
            message,
            enc_start,
        ) {
            Ok(p) => p,
            Err(e) if p2.close_on_invalid_request && ikev2::is_content_error(&e) => {
                // The message is authentic: what is wrong is what it holds.
                self.protocol_anomaly(req, V2, ProtocolAnomaly::DecryptionFailed);
                self.refresh(sa, req);
                sa.v2 = Some(st);
                return self.v2_refuse_and_close(req, out, sa, &rx.invalid_syntax);
            }
            Err(_) => {
                self.counters.drop(DropReason::Integrity);
                self.protocol_anomaly(req, V2, ProtocolAnomaly::IntegrityFailed);
                sa.v2 = Some(st);
                self.react(
                    req,
                    out,
                    &rx.integrity_failed,
                    "integrity_failed",
                    ReactExtras::default(),
                );
                return true;
            }
        };
        if floated {
            self.sas.repoint(sa.peer, req.peer);
            sa.peer = req.peer;
            sa.local = req.local;
            sa.nat_t_port = req.nat_t_port;
        }
        let (first, plaintext) = match frag {
            None => (first_inner, plain),
            Some((number, total)) => {
                match self.v2_reassemble(
                    p2,
                    &mut st,
                    h.message_id,
                    number,
                    total,
                    first_inner,
                    plain,
                ) {
                    Reassembled::Complete(f, p) => (f, p),
                    Reassembled::Pending => {
                        sa.expires = req.now.saturating_add(self.lifetime());
                        sa.v2 = Some(st);
                        out.outcome = "fragment_stored".into();
                        return true;
                    }
                    Reassembled::Invalid if p2.close_on_invalid_request => {
                        self.counters.drop(DropReason::Fragment);
                        self.protocol_anomaly(req, V2, ProtocolAnomaly::BadFragment);
                        self.refresh(sa, req);
                        sa.v2 = Some(st);
                        return self.v2_refuse_and_close(req, out, sa, &rx.invalid_syntax);
                    }
                    Reassembled::Invalid | Reassembled::Rejected => {
                        self.counters.drop(DropReason::Fragment);
                        self.protocol_anomaly(req, V2, ProtocolAnomaly::BadFragment);
                        sa.v2 = Some(st);
                        out.outcome = "dropped:fragment".into();
                        return true;
                    }
                }
            }
        };
        self.refresh(sa, req);
        let chain = codec::parse_chain(V2, first, &plaintext, 0, &self.config.limits.codec);
        let conn = self.sa_conn(sa);
        for a in &chain.anomalies {
            self.anomaly(&conn, Some(V2), AnomalyDetail::Codec(a.clone()));
        }
        let inner = chain.payloads;
        st.next_msg_id = st.next_msg_id.wrapping_add(1);
        if p2.reject_bad_inner_chain {
            if let Some(t) = critical_unknown_in(&inner) {
                sa.v2 = Some(st);
                self.v2_keyed_react(
                    req,
                    out,
                    sa,
                    &rx.unsupported_critical_payload,
                    "unsupported_critical_payload",
                    Some(t),
                );
                return true;
            }
            if is_malformed(&chain.anomalies) {
                sa.v2 = Some(st);
                if p2.close_on_invalid_request {
                    return self.v2_refuse_and_close(req, out, sa, &rx.invalid_syntax);
                }
                self.v2_keyed_react(req, out, sa, &rx.invalid_syntax, "invalid_syntax", None);
                return true;
            }
        }
        match (h.exchange_type, sa.stage) {
            (EXCH_AUTH, Stage::V2Init)
                if over_limit(&p2.auth_limits, inner.iter().map(|p| p.payload_type)) =>
            {
                sa.v2 = Some(st);
                if p2.close_on_invalid_request {
                    return self.v2_refuse_and_close(req, out, sa, &rx.invalid_syntax);
                }
                self.v2_keyed_react(req, out, sa, &rx.invalid_syntax, "invalid_syntax", None);
                true
            }
            (EXCH_AUTH, Stage::V2Init) => self.v2_auth(req, out, p2, sa, st, &inner),
            (EXCH_AUTH, Stage::V2Eap) => self.v2_eap(req, out, sa, st, &inner),
            (EXCH_INFORMATIONAL, _) => self.v2_informational(req, out, p2, sa, st, &inner),
            _ => {
                self.protocol_anomaly(
                    req,
                    V2,
                    ProtocolAnomaly::UnsupportedExchange {
                        exchange_type: h.exchange_type,
                    },
                );
                sa.v2 = Some(st);
                if h.exchange_type == EXCH_CREATE_CHILD_SA
                    && sa.stage == Stage::V2Established
                    && p2
                        .create_child_sa_required
                        .iter()
                        .any(|t| !inner.iter().any(|p| p.payload_type == *t))
                {
                    if p2.close_on_invalid_request {
                        return self.v2_refuse_and_close(req, out, sa, &rx.invalid_syntax);
                    }
                    self.v2_keyed_react(req, out, sa, &rx.invalid_syntax, "invalid_syntax", None);
                    return true;
                }
                if sa.stage == Stage::V2Established {
                    if h.exchange_type == EXCH_SA_INIT
                        && let Some(reaction) = &rx.sa_init_in_sa
                    {
                        self.v2_keyed_react(req, out, sa, reaction, "sa_init_in_sa", None);
                        return true;
                    }
                    if h.exchange_type == EXCH_CREATE_CHILD_SA
                        && let Some(Reaction::NotifyV2(spec)) = &rx.rekey_unknown_child
                        && let Some(rekeyed) = inner.iter().find_map(|p| match &p.body {
                            Body::Notify(n) if n.notify_type == N_REKEY_SA => Some(n),
                            _ => None,
                        })
                    {
                        // No child SA exists: the answer names the one asked for.
                        let reaction = Reaction::NotifyV2(V2NotifySpec {
                            protocol_id: rekeyed.protocol_id,
                            spi: rekeyed.spi.clone(),
                            ..spec.clone()
                        });
                        self.v2_keyed_react(req, out, sa, &reaction, "rekey_unknown_child", None);
                        return true;
                    }
                }
                let (reaction, label) = match &rx.early_child_sa {
                    Some(r)
                        if h.exchange_type == EXCH_CREATE_CHILD_SA && sa.stage == Stage::V2Init =>
                    {
                        (r, "early_child_sa")
                    }
                    _ => match &rx.established_child_sa {
                        Some(r)
                            if h.exchange_type == EXCH_CREATE_CHILD_SA
                                && sa.stage == Stage::V2Established =>
                        {
                            (r, "established_child_sa")
                        }
                        _ => (&rx.unsupported_exchange, "unsupported_exchange"),
                    },
                };
                self.v2_keyed_react(req, out, sa, reaction, label, None);
                if label == "early_child_sa" {
                    // The exchange is over: the SA goes with the refusal.
                    self.close(sa, CloseReason::Finished);
                    return false;
                }
                true
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn v2_reassemble(
        &self,
        p2: &V2Persona,
        st: &mut V2State,
        msg_id: u32,
        number: u16,
        total: u16,
        next: u8,
        plain: Vec<u8>,
    ) -> Reassembled {
        if !p2.fragmentation.accept {
            return Reassembled::Rejected;
        }
        if total == 0 || number == 0 || number > total {
            st.fragments = None;
            return Reassembled::Invalid;
        }
        if total > p2.fragmentation.max_fragments {
            return Reassembled::Rejected;
        }
        let r = st.fragments.get_or_insert_with(|| Reassembly {
            msg_id,
            total,
            first_inner: pt::NONE,
            parts: BTreeMap::new(),
            bytes: 0,
        });
        if r.msg_id != msg_id || r.total != total {
            st.fragments = None;
            return Reassembled::Rejected;
        }
        if r.parts.contains_key(&number) {
            return Reassembled::Pending;
        }
        let bytes = r.bytes.saturating_add(plain.len());
        if bytes > self.config.limits.max_reassembly_bytes {
            st.fragments = None;
            return Reassembled::Rejected;
        }
        if number == 1 {
            r.first_inner = next;
        }
        r.bytes = bytes;
        r.parts.insert(number, plain);
        if r.parts.len() < usize::from(total) {
            return Reassembled::Pending;
        }
        let first = r.first_inner;
        let whole: Vec<u8> = r.parts.values().flatten().copied().collect();
        st.fragments = None;
        Reassembled::Complete(first, whole)
    }

    fn v2_auth(
        &mut self,
        req: &Req<'_>,
        out: &mut Out,
        p2: &V2Persona,
        sa: &mut Sa,
        st: Box<V2State>,
        inner: &[Payload],
    ) -> bool {
        let persona = Arc::clone(&self.persona);
        let rx = &persona.reactions.v2;
        let conn = self.sa_conn(sa);
        let idi = inner.iter().find_map(|p| match (&p.body, p.payload_type) {
            (Body::IdV2(id), pt::V2_IDI) => p.encode_body().ok().map(|b| (id.clone(), b)),
            _ => None,
        });
        let Some((idi, idi_b)) = idi else {
            self.protocol_anomaly(
                req,
                V2,
                ProtocolAnomaly::MissingPayload {
                    payload_type: pt::V2_IDI,
                },
            );
            sa.v2 = Some(st);
            let (reaction, label) = match &rx.missing_identity {
                Some(r) => (r, "missing_identity"),
                None => (&rx.invalid_syntax, "invalid_syntax"),
            };
            self.v2_keyed_react(req, out, sa, reaction, label, None);
            return true;
        };
        let identity =
            self.emit_identity(&conn, IdentitySource::V2Initiator, idi.id_type, &idi.data);
        for p in inner {
            match (&p.body, p.payload_type) {
                (Body::IdV2(id), pt::V2_IDR) => {
                    self.emit_identity(
                        &conn,
                        IdentitySource::V2RequestedResponder,
                        id.id_type,
                        &id.data,
                    );
                }
                (Body::Cp(cp), _) => self.emit(IkeEvent::ConfigRequest(ConfigRequestEvent {
                    conn: conn.clone(),
                    request: cp.clone(),
                })),
                _ => {}
            }
        }
        let certs: Vec<Vec<u8>> = inner
            .iter()
            .filter_map(|p| match &p.body {
                Body::Cert(c) => Some(c.data.clone()),
                _ => None,
            })
            .collect();
        let auth = inner.iter().find_map(|p| match &p.body {
            Body::AuthV2(a) => Some(a.clone()),
            _ => None,
        });
        let prf = st.suite.prf;
        let msg_id = req.msg.header.message_id;
        let child_sa_requested = inner.iter().any(|p| matches!(p.body, Body::SaV2(_)));
        let auth_notifies: Vec<u16> = inner
            .iter()
            .filter_map(|p| match &p.body {
                Body::Notify(n) => Some(n.notify_type),
                _ => None,
            })
            .collect();
        let auth_config_request: Vec<u16> = inner
            .iter()
            .filter_map(|p| match &p.body {
                Body::Cp(cp) if cp.cfg_type == CFG_REQUEST => Some(&cp.attributes),
                _ => None,
            })
            .flatten()
            .map(|a| a.attr_type)
            .collect();
        let mut st = st;
        st.responder_id_asked = inner.iter().find_map(|p| match (&p.body, p.payload_type) {
            (Body::IdV2(id), pt::V2_IDR)
                if p2.auth.responder_id_ignore_case
                    && id.id_type == p2.auth.responder_id.id_type
                    && id.data.eq_ignore_ascii_case(&build::id_value(
                        &p2.auth.responder_id.value,
                        Some(sa.local),
                    )) =>
            {
                Some(id.data.clone())
            }
            _ => None,
        });
        let wrong_responder = p2.auth.require_responder_id_match
            && inner.iter().any(|p| match (&p.body, p.payload_type) {
                (Body::IdV2(id), pt::V2_IDR)
                    if !p2.auth.responder_id_any_types.contains(&id.id_type) =>
                {
                    let mine = build::id_value(&p2.auth.responder_id.value, Some(sa.local));
                    let same = if p2.auth.responder_id_ignore_case {
                        id.data.eq_ignore_ascii_case(&mine)
                    } else {
                        id.data == mine
                    };
                    id.id_type != p2.auth.responder_id.id_type || !same
                }
                _ => false,
            });
        match auth {
            Some(a) => {
                let signed = ikev2::signed_octets(prf, &st.msg1, &st.nr, &st.keys.sk_pi, &idi_b);
                let mut responder_auth = None;
                let mut check = None;
                let (credential, matches) = if a.method == 2 {
                    let matches = self
                        .lookup_psk_typed(&p2.auth.psk, &identity, &idi.data, idi.id_type)
                        .map(|k| ikev2::psk_auth(prf, &k, &signed) == a.data);
                    if matches == Some(true) {
                        responder_auth = self.v2_responder_auth(p2, &st, sa.local, &identity, &idi);
                    }
                    (
                        CapturedCredential {
                            mechanism: "ikev2-psk".into(),
                            username: Some(identity),
                            domain: None,
                            workstation: None,
                            secret: CapturedSecret::ChallengeResponse {
                                scheme: "ikev2-psk".into(),
                                crackable: Some(ikev2::psk_line(prf, &signed, &a.data)),
                                challenge: signed,
                                response: a.data.clone(),
                            },
                        },
                        matches,
                    )
                } else {
                    check = match &p2.auth.signature {
                        Some(cfg) if self.expensive_ok(req.now) => Some(sigauth::check(
                            sigauth::Proto::V2,
                            u64::from(a.method),
                            &a.data,
                            &signed,
                            &certs,
                            cfg,
                            rsh_base::unix_seconds(self.env.as_ref()),
                        )),
                        _ => None,
                    };
                    let matches = check.as_ref().and_then(|c| sigauth::matches(c.verdict));
                    (
                        CapturedCredential {
                            mechanism: "ikev2-signature".into(),
                            username: Some(identity),
                            domain: None,
                            workstation: None,
                            secret: CapturedSecret::ChallengeResponse {
                                scheme: format!("ikev2-auth-method-{}", a.method),
                                challenge: signed,
                                response: a.data.clone(),
                                crackable: None,
                            },
                        },
                        matches,
                    )
                };
                let direct = match (&p2.auth.signature, &check) {
                    (Some(cfg), Some(c)) => match sigauth::answer(cfg, c.verdict) {
                        SignatureAnswer::Policy => None,
                        SignatureAnswer::Reject => Some(false),
                        SignatureAnswer::Accept => Some(true),
                    },
                    _ => None,
                };
                let direct = if wrong_responder { Some(false) } else { direct };
                self.emit_credential_checked(&conn, &credential, matches, certs, check);
                let mut st = st;
                st.pending_msg_id = msg_id;
                st.responder_auth = responder_auth;
                st.child_sa_requested = child_sa_requested;
                st.auth_notifies = auth_notifies;
                st.auth_config_request = auth_config_request;
                sa.v2 = Some(st);
                self.disarm_retransmit(sa);
                if let Some(accepted) = direct {
                    // The persona answers the verdict itself: no question to the farm.
                    if self.v2_finish(req.now, sa, accepted, out) {
                        return true;
                    }
                    self.close(sa, CloseReason::Finished);
                    return false;
                }
                sa.stage = Stage::V2AwaitAuth;
                self.authorize(out, sa, credential);
                out.outcome = "auth_captured".into();
                true
            }
            None => match &p2.auth.eap {
                Some(flow) => {
                    let (idr, auth_r) =
                        self.v2_identity_and_auth(p2, &st, sa.local, &identity, &idi);
                    let ctx = ElemCtx {
                        peer: Some(sa.peer),
                        local: Some(sa.local),
                        i_spi: sa.key.i_spi,
                        r_spi: sa.key.r_spi,
                        client_vids: &st.client_vids,
                        client_notifies: &st.client_notifies,
                        nat_t: st.nat_detected,
                        id_v2: Some(&idr),
                        auth_v2: auth_r.as_ref(),
                        eap_identifier: rsh_base::random_array::<1>(self.env.as_ref())[0],
                        ..ElemCtx::default()
                    };
                    let tpl = &flow.first_response;
                    let payloads = build::v2_payloads(&tpl.payloads, tpl.payload_header_byte, &ctx);
                    let parts = self.v2_sealed_parts(sa, &st, EXCH_AUTH, msg_id, tpl, payloads);
                    sa.v2 = Some(st);
                    sa.stage = Stage::V2Eap;
                    if let Some(parts) = parts
                        && let Some((wires, delay)) = self.send_all_to(
                            &Dest::from_req(req),
                            out,
                            &mut sa.amp,
                            parts,
                            ResponseKind::V2Auth,
                        )
                    {
                        sa.set_last_responses(wires);
                        self.arm_retransmit(
                            sa,
                            req.now.saturating_add(delay),
                            ResponseKind::V2Auth,
                        );
                    }
                    out.outcome = "eap_request_sent".into();
                    true
                }
                None => {
                    let tpl = &p2.auth.no_auth_payload;
                    let payloads = build::v2_payloads(
                        &tpl.payloads,
                        tpl.payload_header_byte,
                        &ElemCtx::default(),
                    );
                    if let Some(parts) =
                        self.v2_sealed_parts(sa, &st, EXCH_AUTH, msg_id, tpl, payloads)
                    {
                        self.send_all_to(
                            &Dest::from_req(req),
                            out,
                            &mut sa.amp,
                            parts,
                            ResponseKind::V2Auth,
                        );
                    }
                    sa.v2 = Some(st);
                    out.outcome = "no_auth_payload".into();
                    self.close(sa, CloseReason::Finished);
                    false
                }
            },
        }
    }

    fn v2_eap(
        &mut self,
        req: &Req<'_>,
        out: &mut Out,
        sa: &mut Sa,
        st: Box<V2State>,
        inner: &[Payload],
    ) -> bool {
        let persona = Arc::clone(&self.persona);
        let rx = &persona.reactions.v2;
        let conn = self.sa_conn(sa);
        let Some(eap) = inner.iter().find_map(|p| match &p.body {
            Body::Eap(e) => Some(e.clone()),
            _ => None,
        }) else {
            self.protocol_anomaly(
                req,
                V2,
                ProtocolAnomaly::MissingPayload {
                    payload_type: pt::V2_EAP,
                },
            );
            sa.v2 = Some(st);
            self.v2_keyed_react(req, out, sa, &rx.invalid_syntax, "invalid_syntax", None);
            return true;
        };
        let credential = match (eap.code, eap.eap_type) {
            (2, Some(1)) => {
                let identity = self.emit_identity(&conn, IdentitySource::Eap, 0, &eap.data);
                CapturedCredential {
                    mechanism: "eap-identity".into(),
                    username: Some(identity),
                    domain: None,
                    workstation: None,
                    secret: CapturedSecret::None,
                }
            }
            (2, Some(t)) => CapturedCredential {
                mechanism: format!("eap-{t}"),
                username: None,
                domain: None,
                workstation: None,
                secret: CapturedSecret::ChallengeResponse {
                    scheme: format!("eap-type-{t}"),
                    challenge: Vec::new(),
                    response: eap.data.clone(),
                    crackable: None,
                },
            },
            _ => CapturedCredential {
                mechanism: "eap".into(),
                username: None,
                domain: None,
                workstation: None,
                secret: CapturedSecret::None,
            },
        };
        self.emit_credential(&conn, &credential, None, Vec::new());
        let mut st = st;
        st.pending_msg_id = req.msg.header.message_id;
        sa.v2 = Some(st);
        self.disarm_retransmit(sa);
        sa.stage = Stage::V2AwaitAuth;
        self.authorize(out, sa, credential);
        out.outcome = "eap_response_captured".into();
        true
    }

    fn v2_informational(
        &mut self,
        req: &Req<'_>,
        out: &mut Out,
        p2: &V2Persona,
        sa: &mut Sa,
        st: Box<V2State>,
        inner: &[Payload],
    ) -> bool {
        // Deleting a child SA (protocol 2 or 3) leaves the IKE SA as it is.
        let delete_ike = inner
            .iter()
            .any(|p| matches!(&p.body, Body::Delete(d) if d.protocol_id == PROTO_IKE));
        let close_notified = inner.iter().any(|p| {
            matches!(&p.body, Body::Notify(n) if p2.informational_close.contains(&n.notify_type))
        });
        let tpl = &p2.informational_response;
        let mut payloads =
            build::v2_payloads(&tpl.payloads, tpl.payload_header_byte, &ElemCtx::default());
        let nat_probe = inner.iter().any(|p| {
            matches!(&p.body, Body::Notify(n) if matches!(
                n.notify_type,
                N_NAT_DETECTION_SOURCE_IP | N_NAT_DETECTION_DESTINATION_IP
            ))
        });
        if p2.informational_nat_detection && nat_probe {
            let ctx = ElemCtx {
                peer: Some(req.peer),
                local: Some(req.local),
                i_spi: sa.key.i_spi,
                r_spi: sa.key.r_spi,
                ..ElemCtx::default()
            };
            for (notify_type, data) in [
                (N_NAT_DETECTION_SOURCE_IP, NotifyData::NatDetectionSource),
                (
                    N_NAT_DETECTION_DESTINATION_IP,
                    NotifyData::NatDetectionDestination,
                ),
            ] {
                if let Some(data) = build::notify_data(&data, &ctx) {
                    payloads.push(Payload::new(
                        pt::V2_N,
                        tpl.payload_header_byte,
                        Body::Notify(Notify {
                            doi: None,
                            protocol_id: 0,
                            notify_type,
                            spi: Vec::new(),
                            data,
                        }),
                    ));
                }
            }
        }
        for echoed in &p2.informational_echo {
            let last = inner.iter().rev().find_map(|p| match &p.body {
                Body::Notify(n) if n.notify_type == *echoed => Some(n),
                _ => None,
            });
            if let Some(n) = last
                && !n.data.is_empty()
            {
                payloads.push(Payload::new(
                    pt::V2_N,
                    tpl.payload_header_byte,
                    Body::Notify(Notify {
                        doi: None,
                        protocol_id: 0,
                        notify_type: n.notify_type,
                        spi: Vec::new(),
                        data: n.data.clone(),
                    }),
                ));
            }
        }
        if let Some(parts) = self.v2_sealed_parts(
            sa,
            &st,
            EXCH_INFORMATIONAL,
            req.msg.header.message_id,
            tpl,
            payloads,
        ) && let Some((wires, _)) = self.send_all_to(
            &Dest::from_req(req),
            out,
            &mut sa.amp,
            parts,
            ResponseKind::V2Informational,
        ) {
            sa.set_last_responses(wires);
        }
        sa.v2 = Some(st);
        let may_close = sa.stage == Stage::V2Established || !p2.half_open_survives_delete;
        if (delete_ike || close_notified) && may_close {
            out.outcome = "informational:delete".into();
            self.close(sa, CloseReason::Deleted);
            return false;
        }
        out.outcome = "informational".into();
        true
    }

    /// Sends the persona's final IKEv2 answer.
    /// Returns whether the exchange is kept (an established SA).
    pub(crate) fn v2_finish(
        &mut self,
        now: Duration,
        sa: &mut Sa,
        accepted: bool,
        out: &mut Out,
    ) -> bool {
        let persona = Arc::clone(&self.persona);
        let Some(p2) = persona.ikev2.as_ref() else {
            return false;
        };
        let Some(st) = sa.v2.take() else {
            return false;
        };
        // A template that signs the responder's identity needs the initiator's key proven.
        let signs = |t: &V2Template| {
            t.payloads
                .iter()
                .any(|e| matches!(e.payload, V2Payload::AuthSharedKey))
        };
        let accepted = accepted && (!signs(&p2.auth.on_accept) || st.responder_auth.is_some());
        let tpl = if accepted {
            &p2.auth.on_accept
        } else {
            &p2.auth.on_reject
        };
        let (id_v2, auth_v2) = match &st.responder_auth {
            Some((id, auth)) if accepted => (Some(id), Some(auth)),
            _ => (None, None),
        };
        let ctx = ElemCtx {
            peer: Some(sa.peer),
            local: Some(sa.local),
            i_spi: sa.key.i_spi,
            r_spi: sa.key.r_spi,
            client_vids: &st.client_vids,
            client_notifies: &st.client_notifies,
            nat_t: st.nat_detected,
            eap_identifier: rsh_base::random_array::<1>(self.env.as_ref())[0],
            child_sa: st.child_sa_requested,
            auth_notifies: &st.auth_notifies,
            config_request: &st.auth_config_request,
            id_v2,
            auth_v2,
            ..ElemCtx::default()
        };
        let payloads = build::v2_payloads(&tpl.payloads, tpl.payload_header_byte, &ctx);
        let bytes = self.v2_sealed_parts(sa, &st, EXCH_AUTH, st.pending_msg_id, tpl, payloads);
        let dest = Dest {
            now,
            peer: sa.peer,
            local: sa.local,
            nat_t_port: sa.nat_t_port,
            i_spi: sa.key.i_spi,
        };
        let label = if accepted {
            "auth_accepted"
        } else {
            "auth_rejected"
        };
        out.outcome = match bytes {
            Some(b) => match self.send_all_to(&dest, out, &mut sa.amp, b, ResponseKind::V2Auth) {
                Some((wires, _)) => {
                    sa.set_last_responses(wires);
                    label.to_owned()
                }
                None => format!("{label}:withheld"),
            },
            None => format!("{label}:nothing_to_send"),
        };
        sa.v2 = Some(st);
        let lifetime = p2.auth.established_lifetime_ms.filter(|_| accepted);
        let Some(ms) = lifetime else {
            return false;
        };
        sa.stage = Stage::V2Established;
        sa.expires = now.saturating_add(Duration::from_millis(ms));
        self.sas.established(sa);
        true
    }

    /// The responder's identity, and its shared-key `AUTH` over the `IKE_SA_INIT` response
    /// when a key is configured for the initiator's identity.
    fn v2_identity_and_auth(
        &self,
        p2: &V2Persona,
        st: &V2State,
        local: SocketAddr,
        initiator: &str,
        idi: &IdV2,
    ) -> (IdV2, Option<AuthV2>) {
        let idr = IdV2 {
            id_type: p2.auth.responder_id.id_type,
            reserved: vec![0; 3],
            data: st
                .responder_id_asked
                .clone()
                .unwrap_or_else(|| build::id_value(&p2.auth.responder_id.value, Some(local))),
        };
        let idr_b = Payload::new(pt::V2_IDR, 0, Body::IdV2(idr.clone()))
            .encode_body()
            .unwrap_or_default();
        let key = self.lookup_psk_typed(&p2.auth.psk, initiator, &idi.data, idi.id_type);
        let auth = key.map(|k| {
            let prf = st.suite.prf;
            let signed = ikev2::signed_octets(prf, &st.msg2, &st.ni, &st.keys.sk_pr, &idr_b);
            AuthV2 {
                method: 2,
                reserved: vec![0; 3],
                data: ikev2::psk_auth(prf, &k, &signed),
            }
        });
        (idr, auth)
    }

    fn v2_responder_auth(
        &self,
        p2: &V2Persona,
        st: &V2State,
        local: SocketAddr,
        initiator: &str,
        idi: &IdV2,
    ) -> Option<(IdV2, AuthV2)> {
        let (idr, auth) = self.v2_identity_and_auth(p2, st, local, initiator, idi);
        auth.map(|a| (idr, a))
    }

    /// A reaction inside an IKE SA: encrypted when the persona says so.
    fn v2_keyed_react(
        &mut self,
        req: &Req<'_>,
        out: &mut Out,
        sa: &mut Sa,
        reaction: &Reaction,
        label: &str,
        offending_type: Option<u8>,
    ) {
        let extras = || ReactExtras {
            offending_type,
            ..ReactExtras::default()
        };
        let Reaction::NotifyV2(spec) = reaction else {
            self.react(req, out, reaction, label, extras());
            return;
        };
        if !spec.encrypted {
            self.react(req, out, reaction, label, extras());
            return;
        }
        let Some(st) = sa.v2.take() else {
            return;
        };
        let ctx = ElemCtx {
            peer: Some(sa.peer),
            local: Some(sa.local),
            i_spi: sa.key.i_spi,
            r_spi: sa.key.r_spi,
            offending_type,
            ..ElemCtx::default()
        };
        let sent =
            build::v2_notify_parts(spec, &req.msg.header, sa.key.r_spi, &ctx, self.env.as_ref())
                .and_then(|(h, p)| {
                    let tpl = V2Template {
                        version: h.version,
                        flags: h.flags,
                        payload_header_byte: spec.payload_header_byte,
                        payloads: Vec::new(),
                    };
                    self.v2_sealed_parts(sa, &st, h.exchange_type, h.message_id, &tpl, vec![p])
                })
                .and_then(|b| {
                    self.send_all_to(
                        &Dest::from_req(req),
                        out,
                        &mut sa.amp,
                        b,
                        ResponseKind::Reaction,
                    )
                });
        sa.v2 = Some(st);
        out.outcome = if sent.is_some() {
            format!("reaction:{label}")
        } else {
            format!("reaction:{label}:withheld")
        };
        if let Some((wires, _)) = sent {
            sa.set_last_responses(wires);
        }
    }

    /// Answers an authentic request whose content is wrong and ends the IKE SA. Returns that
    /// the exchange does not stay.
    fn v2_refuse_and_close(
        &mut self,
        req: &Req<'_>,
        out: &mut Out,
        sa: &mut Sa,
        reaction: &Reaction,
    ) -> bool {
        self.v2_keyed_react(req, out, sa, reaction, "invalid_syntax", None);
        self.close(sa, CloseReason::Finished);
        false
    }

    /// [`Responder::v2_sealed`], as RFC 7383 fragments (`HDR, SKF { inner part }` each) when
    /// the persona fragments responses this long and the initiator sent
    /// `IKEV2_FRAGMENTATION_SUPPORTED` in its IKE_SA_INIT request.
    fn v2_sealed_parts(
        &self,
        sa: &Sa,
        st: &V2State,
        exchange_type: u8,
        message_id: u32,
        tpl: &V2Template,
        inner: Vec<Payload>,
    ) -> Option<Vec<Vec<u8>>> {
        let p2 = self.persona.ikev2.as_ref()?;
        let whole = self.v2_sealed(sa, st, exchange_type, message_id, tpl, inner.clone())?;
        let Some(limit) = p2.fragmentation.fragment_responses_over else {
            return Some(vec![whole]);
        };
        if whole.len() <= limit
            || inner.is_empty()
            || !st.client_notifies.contains(&N_FRAGMENTATION_SUPPORTED)
        {
            return Some(vec![whole]);
        }
        let (first, inner_bytes) = build::encode_chain(inner)?;
        let encr = st.suite.encr;
        let iv_len = encr.iv_len();
        let icv_len = st.suite.icv_len();
        let aligned = encr.needs_alignment();
        let unit = if aligned { encr.block_len() } else { 4 };
        let extra = usize::from(p2.padding.extra_blocks).saturating_mul(unit);
        let overhead = codec::HEADER_LEN
            .saturating_add(8)
            .saturating_add(iv_len)
            .saturating_add(icv_len);
        let Some(room) = limit.checked_sub(overhead) else {
            return Some(vec![whole]);
        };
        let room = if aligned {
            room / encr.block_len().max(1) * encr.block_len()
        } else {
            room
        };
        let chunk = room.saturating_sub(extra.saturating_add(1));
        if chunk == 0 {
            return Some(vec![whole]);
        }
        let count = inner_bytes.len().div_ceil(chunk);
        let total = u16::try_from(count).ok()?;
        let mut out = Vec::with_capacity(count);
        for (i, part) in inner_bytes.chunks(chunk).enumerate() {
            let number = u16::try_from(i.saturating_add(1)).ok()?;
            let plaintext = build::v2_plaintext(
                part,
                &p2.padding,
                encr.block_len(),
                !aligned,
                self.env.as_ref(),
            );
            let iv = self.random(iv_len);
            let skf_len = 8usize
                .saturating_add(iv.len())
                .saturating_add(plaintext.len())
                .saturating_add(icv_len);
            let header = Header {
                initiator_spi: sa.key.i_spi,
                responder_spi: sa.key.r_spi,
                next_payload: pt::V2_SKF,
                version: tpl.version,
                exchange_type,
                flags: tpl.flags,
                message_id,
                length: u32::try_from(codec::HEADER_LEN.saturating_add(skf_len)).ok()?,
            };
            let mut w = Writer::new();
            header.encode(&mut w);
            w.u8(if number == 1 { first } else { pt::NONE });
            w.u8(tpl.payload_header_byte);
            w.u16(u16::try_from(skf_len).ok()?);
            w.u16(number);
            w.u16(total);
            let prefix = w.into_vec();
            out.push(
                ikev2::seal(
                    &st.suite,
                    &st.keys.sk_er,
                    &st.keys.sk_ar,
                    &prefix,
                    &iv,
                    &plaintext,
                )
                .ok()?,
            );
        }
        Some(out)
    }

    /// An encrypted IKEv2 message: `HDR, SK { inner }`, header fields from `tpl`.
    fn v2_sealed(
        &self,
        sa: &Sa,
        st: &V2State,
        exchange_type: u8,
        message_id: u32,
        tpl: &V2Template,
        inner: Vec<Payload>,
    ) -> Option<Vec<u8>> {
        let p2 = self.persona.ikev2.as_ref()?;
        let (first, inner_bytes) = if inner.is_empty() {
            (pt::NONE, Vec::new())
        } else {
            build::encode_chain(inner)?
        };
        let encr = st.suite.encr;
        let plaintext = build::v2_plaintext(
            &inner_bytes,
            &p2.padding,
            encr.block_len(),
            !encr.needs_alignment(),
            self.env.as_ref(),
        );
        let iv = self.random(encr.iv_len());
        let sk_len = 4usize
            .saturating_add(iv.len())
            .saturating_add(plaintext.len())
            .saturating_add(st.suite.icv_len());
        let total = codec::HEADER_LEN.saturating_add(sk_len);
        let header = Header {
            initiator_spi: sa.key.i_spi,
            responder_spi: sa.key.r_spi,
            next_payload: pt::V2_SK,
            version: tpl.version,
            exchange_type,
            flags: tpl.flags,
            message_id,
            length: u32::try_from(total).ok()?,
        };
        let mut w = Writer::new();
        header.encode(&mut w);
        w.u8(first);
        w.u8(tpl.payload_header_byte);
        w.u16(u16::try_from(sk_len).ok()?);
        let prefix = w.into_vec();
        ikev2::seal(
            &st.suite,
            &st.keys.sk_er,
            &st.keys.sk_ar,
            &prefix,
            &iv,
            &plaintext,
        )
        .ok()
    }
}
