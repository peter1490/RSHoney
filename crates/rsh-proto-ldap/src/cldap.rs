//! Connectionless LDAP (CLDAP): the root-entry query over UDP, as a sans-IO state machine.
//!
//! Clients use it to discover directory servers. A spoofed source address turns any answer
//! into a reflection, so the responder bounds every reply: its size may not exceed
//! `max_response_bytes` nor `request_size × max_amplification`, and each source address has
//! a token bucket. Requests other than a base-scope search of the root entry are recorded
//! and left unanswered, unless the persona's `cldap.directory` allows anonymous searches of
//! the directory itself (bounded by entry count and scope, with the anonymous access rules).

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use indexmap::IndexMap;
use rsh_base::CapturedCredential;

use crate::ber::{DecodeCtx, frame_len};
use crate::dn;
use crate::eval::{EntryView, Evaluator, Tri};
use crate::events::{AnomalyKind, BindEvent, LdapEvent};
use crate::filter::Filter;
use crate::msg::{
    BindAuth, BindRequest, LdapMessage, LdapResult, PartialAttribute, ProtocolOp, SearchRequest,
    SearchResultEntry, decode_message, encode_message,
};
use crate::octets::Octets;
use crate::persona::{
    CldapDirectory, CldapPolicy, ControlKind, LdapPersona, MatchedDn, Outcome, PersonaError,
    TemplatePart, expand_template,
};
use crate::secrets;
use crate::server::{Holds, holds, refused_credential, unread_event};
use crate::store::{Attribute, DirectoryStore, Entry, EntryId, Value};

/// protocolError: what a request that gets no answer is recorded with.
const PROTOCOL_ERROR: i64 = 2;
/// The most filter steps of one datagram's search of the directory (the persona's budget, if
/// smaller): it is answered in one go, and anyone can send one.
const MAX_DATAGRAM_STEPS: u64 = 262_144;

/// What the caller must do after a datagram.
#[derive(Clone, Debug, PartialEq)]
pub enum CldapAction {
    /// Send `payload` to `to`.
    Reply { to: SocketAddr, payload: Vec<u8> },
    /// Record an event.
    Event(Box<LdapEvent>),
}

/// One attribute of the root entry as served over CLDAP.
struct RootAttr {
    name: String,
    values: Vec<Vec<u8>>,
    token: Option<String>,
    on_request: bool,
    /// Served only over CLDAP and only when requested by name.
    ping: bool,
}

/// Whether an entry was sent, the answer datagrams, and the honeytokens they carried.
type Answer = (bool, Vec<Vec<u8>>, Vec<(String, Option<String>)>);

#[derive(Clone, Copy, Debug)]
struct Bucket {
    /// Tokens × 1000.
    milli: u64,
    last: SystemTime,
}

/// The CLDAP responder of one decoy.
pub struct CldapResponder {
    persona: Arc<LdapPersona>,
    policy: CldapPolicy,
    directory: Arc<dyn DirectoryStore>,
    peers: IndexMap<IpAddr, Bucket>,
    /// The budget of answer bytes of all sources, when the persona has one.
    budget: Option<Bucket>,
    /// The anonymous class's hidden-entry filter.
    hidden_entries: Option<Filter>,
}

impl std::fmt::Debug for CldapResponder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CldapResponder")
            .field("persona", &self.persona.name)
            .field("peers", &self.peers.len())
            .finish()
    }
}

fn hex_bytes(s: &str) -> Vec<u8> {
    hex::decode(s).unwrap_or_default()
}

/// Assertion value of the first equality item for canonical `key` (And/Or descended).
fn assertion<'f>(f: &'f Filter, key: &str, canon: &dyn Fn(&str) -> String) -> Option<&'f [u8]> {
    match f {
        Filter::Equality(a) => {
            (canon(&String::from_utf8_lossy(&a.attribute)) == key).then_some(&a.value[..])
        }
        Filter::And(items) | Filter::Or(items) => {
            items.iter().find_map(|i| assertion(i, key, canon))
        }
        _ => None,
    }
}

impl CldapResponder {
    /// A responder for `persona` (which must have a `cldap` section) over `directory`.
    pub fn new(
        persona: Arc<LdapPersona>,
        directory: Arc<dyn DirectoryStore>,
    ) -> Result<Self, PersonaError> {
        persona.validate()?;
        let policy = persona.cldap.clone().ok_or_else(|| PersonaError {
            field: "cldap".into(),
            reason: "the persona has no cldap section".into(),
        })?;
        let hidden_entries = match &persona.access.anonymous.hidden_entries {
            Some(f) => Some(Filter::parse_str(f).map_err(|e| PersonaError {
                field: "access.anonymous.hidden_entries".into(),
                reason: e.to_string(),
            })?),
            None => None,
        };
        Ok(Self {
            persona,
            policy,
            directory,
            peers: IndexMap::new(),
            budget: None,
            hidden_entries,
        })
    }

    /// Number of source addresses currently tracked by the rate limiter.
    pub fn tracked_peers(&self) -> usize {
        self.peers.len()
    }

    fn allow(&mut self, now: SystemTime, ip: IpAddr) -> bool {
        let rate = self.policy.rate;
        let cap = u64::from(rate.burst).saturating_mul(1000);
        let mut b = match self.peers.shift_remove(&ip) {
            Some(b) => b,
            None => Bucket {
                milli: cap,
                last: now,
            },
        };
        let elapsed = now.duration_since(b.last).unwrap_or(Duration::ZERO);
        let add = elapsed
            .as_millis()
            .saturating_mul(u128::from(rate.per_second));
        b.milli = u64::try_from(u128::from(b.milli).saturating_add(add))
            .unwrap_or(u64::MAX)
            .min(cap);
        if elapsed > Duration::ZERO {
            b.last = now;
        }
        let ok = b.milli >= 1000;
        if ok {
            b.milli -= 1000;
        }
        while self.peers.len() >= self.policy.rate.max_peers as usize && !self.peers.is_empty() {
            self.peers.shift_remove_index(0);
        }
        self.peers.insert(ip, b);
        ok
    }

    fn event(
        peer: SocketAddr,
        message_id: Option<i64>,
        req: Option<&SearchRequest>,
        outcome: &str,
        request_bytes: usize,
        response_bytes: usize,
    ) -> CldapAction {
        CldapAction::Event(Box::new(LdapEvent::Cldap {
            peer,
            message_id,
            filter: req.map(|r| r.filter.to_string()),
            attributes: req.map(|r| r.attributes.clone()).unwrap_or_default(),
            outcome: outcome.into(),
            request_bytes,
            response_bytes,
        }))
    }

    /// Hides the passwords the filter of `req` asserts, one credential event each.
    fn take_asserted(&self, id: i64, req: &mut SearchRequest) -> Vec<CldapAction> {
        let mut taken = Vec::new();
        secrets::take_from_filter(self.directory.schema(), &mut req.filter, &mut taken);
        taken
            .into_iter()
            .map(|t| {
                CldapAction::Event(Box::new(LdapEvent::PasswordWrite {
                    message_id: id,
                    dn: req.base.clone(),
                    attribute: String::from_utf8_lossy(&t.attribute.0).into_owned(),
                    credential: CapturedCredential {
                        mechanism: "ldap-password-filter".into(),
                        username: None,
                        domain: None,
                        workstation: None,
                        secret: t.secret,
                    },
                }))
            })
            .collect()
    }

    fn holds(&self, bytes: &[u8]) -> Holds {
        holds(bytes, self.directory.schema().password_names())
    }

    /// An anomaly about a datagram. One that can hold a secret is named by its length only,
    /// and its bytes are kept as a credential.
    fn anomaly(
        &self,
        kind: AnomalyKind,
        detail: &str,
        bytes: &[u8],
        raw: Octets,
    ) -> Vec<CldapAction> {
        let holds = self.holds(bytes);
        let (detail, raw, kept) = if holds == Holds::Nothing {
            (detail.to_owned(), raw, None)
        } else {
            (
                format!("{detail} ({} bytes withheld)", bytes.len()),
                Octets::default(),
                unread_event(holds, 0, PROTOCOL_ERROR, false, raw.0),
            )
        };
        let anomaly = LdapEvent::Anomaly {
            kind,
            message_id: None,
            detail,
            deviations: Vec::new(),
            raw,
        };
        [Some(anomaly), kept]
            .into_iter()
            .flatten()
            .map(|e| CldapAction::Event(Box::new(e)))
            .collect()
    }

    /// The record of a bind sent over UDP, which is never answered.
    fn bind_event(id: i64, req: BindRequest) -> CldapAction {
        let credential = refused_credential(&req);
        let (method, mechanism) = match &req.auth {
            BindAuth::Simple(_) => ("simple", None),
            BindAuth::Sasl { mechanism, .. } => (
                "sasl",
                Some(String::from_utf8_lossy(mechanism).into_owned()),
            ),
            BindAuth::Other { tag, .. } => ("other", Some(format!("tag-{tag}"))),
        };
        CldapAction::Event(Box::new(LdapEvent::Bind(BindEvent {
            message_id: id,
            version: req.version,
            name: req.name,
            method: method.to_owned(),
            mechanism,
            leg: 1,
            credential,
            decision: None,
            outcome: Outcome::ProtocolError,
            result_code: PROTOCOL_ERROR,
            principal: None,
            entry_dn: None,
            tls: false,
            channel_binding: None,
            layer: None,
        })))
    }

    /// Handles one datagram from `peer` received at wall-clock `now`.
    pub fn handle_datagram(
        &mut self,
        now: SystemTime,
        peer: SocketAddr,
        bytes: &[u8],
    ) -> Vec<CldapAction> {
        let n = bytes.len();
        let p = Arc::clone(&self.persona);
        let cap = p.limits.max_event_bytes;
        let raw = Octets(bytes.get(..n.min(cap)).unwrap_or_default().to_vec());
        if n > self.policy.max_request_bytes {
            let mut actions = vec![Self::event(peer, None, None, "refused", n, 0)];
            actions.extend(self.anomaly(AnomalyKind::Oversized, "cldap request", bytes, raw));
            return actions;
        }
        if !self.allow(now, peer.ip()) {
            return vec![Self::event(peer, None, None, "rate_limited", n, 0)];
        }
        let ctx = DecodeCtx::new(p.limits.decode, p.tolerance);
        let first = match frame_len(bytes, &ctx) {
            Ok(Some(l)) if l == n => Some(bytes),
            Ok(Some(l)) if self.policy.ignores_trailing_bytes => bytes.get(..l),
            _ => None,
        };
        let decoded = first.and_then(|m| decode_message(m, p.limits.decode, p.tolerance).ok());
        let Some(d) = decoded else {
            let mut actions = vec![Self::event(peer, None, None, "malformed", n, 0)];
            actions.extend(self.anomaly(AnomalyKind::BadEnvelope, "cldap datagram", bytes, raw));
            return actions;
        };
        let id = d.message.message_id;
        let req = match d.message.op {
            ProtocolOp::SearchRequest(req) => req,
            op => {
                let mut actions = vec![Self::event(peer, Some(id), None, "refused", n, 0)];
                let answered = self.policy.answer_other_requests
                    && !matches!(op, ProtocolOp::AbandonRequest(_));
                // The event of a refused request says nothing of what it carried.
                actions.extend(match op {
                    ProtocolOp::BindRequest(req) => Some(Self::bind_event(id, req)),
                    _ => {
                        let holds = self.holds(bytes);
                        unread_event(holds, id, PROTOCOL_ERROR, false, raw.0)
                            .map(|e| CldapAction::Event(Box::new(e)))
                    }
                });
                if answered {
                    actions.extend(self.done(now, peer, id, n, Outcome::CldapBadRequest));
                }
                return actions;
            }
        };
        let directory = self
            .policy
            .directory
            .filter(|d| !req.base.is_empty() && req.scope >= 0 && req.scope <= d.max_scope);
        // A password the filter asserts goes into a credential event; the search itself is
        // answered on the filter as sent.
        let mut shown = req.clone();
        let mut actions = self.take_asserted(id, &mut shown);
        if directory.is_none() && (!req.base.is_empty() || req.scope != 0) {
            let refusal = if !req.base.is_empty() {
                (self.policy.answer_bad_base).then_some((Outcome::CldapBadBase, "bad_base"))
            } else {
                (self.policy.answer_bad_scope).then_some((Outcome::CldapBadScope, "bad_scope"))
            };
            if let Some((outcome, kind)) = refusal
                && let Some(CldapAction::Reply { to, payload }) =
                    self.done(now, peer, id, n, outcome)
            {
                let sent = payload.len();
                actions.push(Self::event(peer, Some(id), Some(&shown), kind, n, sent));
                actions.push(CldapAction::Reply { to, payload });
                return actions;
            }
            actions.push(Self::event(peer, Some(id), Some(&shown), "refused", n, 0));
            return actions;
        }
        if directory.is_some() && !p.access.anonymous.search {
            actions.push(Self::event(peer, Some(id), Some(&shown), "refused", n, 0));
            return actions;
        }
        let (entry, payloads, tokens) = match directory {
            Some(d) => self.answer_directory(now, id, &req, d),
            None => {
                let (entry, payloads, tokens) = self.answer(now, id, &req);
                let tokens = tokens
                    .into_iter()
                    .map(|(t, a)| (t, String::new(), a))
                    .collect();
                (entry, payloads, tokens)
            }
        };
        let total: usize = payloads.iter().map(Vec::len).sum();
        if total > self.bound(n) || !self.spend(now, total) {
            actions.push(Self::event(
                peer,
                Some(id),
                Some(&shown),
                "amplification_bounded",
                n,
                0,
            ));
            return actions;
        }
        if entry {
            for (token, dn, attribute) in tokens {
                actions.push(CldapAction::Event(Box::new(LdapEvent::HoneytokenRead {
                    message_id: id,
                    token,
                    dn,
                    attribute,
                    via: "cldap".into(),
                })));
            }
        }
        actions.push(Self::event(
            peer,
            Some(id),
            Some(&shown),
            "answered",
            n,
            total,
        ));
        actions.extend(
            payloads
                .into_iter()
                .map(|payload| CldapAction::Reply { to: peer, payload }),
        );
        actions
    }

    /// A search result done saying `outcome`, within the bounds of the request of `n` bytes.
    fn done(
        &mut self,
        now: SystemTime,
        peer: SocketAddr,
        id: i64,
        n: usize,
        outcome: Outcome,
    ) -> Option<CldapAction> {
        let done = self.result(outcome, "", None);
        let payload = encode_message(
            &LdapMessage::new(id, ProtocolOp::SearchResultDone(done)),
            &self.persona.encoding.lengths,
        );
        (payload.len() <= self.bound(n) && self.spend(now, payload.len()))
            .then_some(CldapAction::Reply { to: peer, payload })
    }

    /// Most answer bytes a request of `n` bytes may get.
    fn bound(&self, n: usize) -> usize {
        self.policy
            .max_response_bytes
            .min(n.saturating_mul(self.policy.max_amplification as usize))
    }

    /// Takes `bytes` from the budget of all sources; `false` when it is short.
    fn spend(&mut self, now: SystemTime, bytes: usize) -> bool {
        let rate = u64::from(self.policy.reply_bytes_per_second);
        if rate == 0 {
            return true;
        }
        // Two seconds' worth, and at least one largest answer.
        let cap = rate
            .saturating_mul(2)
            .max(self.policy.max_response_bytes as u64)
            .saturating_mul(1000);
        let b = self.budget.get_or_insert(Bucket {
            milli: cap,
            last: now,
        });
        let elapsed = now.duration_since(b.last).unwrap_or(Duration::ZERO);
        let add = elapsed.as_millis().saturating_mul(u128::from(rate));
        b.milli = u64::try_from(u128::from(b.milli).saturating_add(add))
            .unwrap_or(u64::MAX)
            .min(cap);
        if elapsed > Duration::ZERO {
            b.last = now;
        }
        let cost = (bytes as u64).saturating_mul(1000);
        let ok = b.milli >= cost;
        if ok {
            b.milli -= cost;
        }
        ok
    }

    /// Builds the answer datagrams; returns whether an entry was sent and the honeytokens
    /// it carried.
    fn answer(&self, now: SystemTime, id: i64, req: &SearchRequest) -> Answer {
        let p = &self.persona;
        let store = self.directory.as_ref();
        let schema = store.schema();
        let canon = |s: &str| schema.canonical(s);
        // The root entry: persona attributes, then ping attributes.
        let mut attrs: Vec<RootAttr> = Vec::new();
        let omitted = |name: &str| {
            self.policy
                .omit_attributes
                .iter()
                .any(|o| o.eq_ignore_ascii_case(name))
        };
        for a in p.root_dse.attributes.iter().filter(|a| !omitted(&a.name)) {
            let token = a
                .values
                .iter()
                .find_map(|v| v.honeytoken().map(str::to_owned));
            attrs.push(RootAttr {
                name: a.name.clone(),
                values: a.values.iter().map(|v| v.render(now)).collect(),
                token,
                on_request: a.on_request_only,
                ping: false,
            });
        }
        for pa in &self.policy.ping_attributes {
            let mut v = Vec::new();
            let mut token = None;
            for part in &pa.parts {
                match part {
                    TemplatePart::Hex(h) => v.extend(hex_bytes(h)),
                    TemplatePart::Assertion { attribute } => {
                        if let Some(a) = assertion(&req.filter, &canon(attribute), &canon) {
                            v.extend_from_slice(a);
                        }
                    }
                    TemplatePart::Value(spec) => {
                        if token.is_none() {
                            token = spec.honeytoken().map(str::to_owned);
                        }
                        v.extend(spec.render(now));
                    }
                }
            }
            attrs.push(RootAttr {
                name: pa.name.clone(),
                values: vec![v],
                token,
                on_request: true,
                ping: true,
            });
        }
        let requested: Vec<String> = req
            .attributes
            .iter()
            .map(|a| String::from_utf8_lossy(a).into_owned())
            .collect();
        // A netlogon ping: the filter is its parameters, and no record means no entry.
        let ping = self.policy.netlogon.as_ref().filter(|n| {
            requested
                .iter()
                .any(|r| r.eq_ignore_ascii_case(&n.attribute))
        });
        let mut answered_ping = false;
        if let Some(n) = ping
            && let Some(value) = n.answer(&req.filter, store)
        {
            answered_ping = true;
            attrs.push(RootAttr {
                name: n.attribute.clone(),
                values: vec![value],
                token: None,
                on_request: true,
                ping: true,
            });
        }
        let parameters = ping.is_some() || self.policy.filter_as_parameters;
        let matched = answered_ping
            || (ping.is_none() && parameters)
            || !parameters && {
                let entry = Entry {
                    dn: "".into(),
                    ndn: "".into(),
                    attributes: attrs
                        .iter()
                        .filter(|a| !a.ping)
                        .map(|a| Attribute {
                            name: Arc::from(a.name.as_str()),
                            key: Arc::from(canon(&a.name).as_str()),
                            values: a.values.iter().map(|v| Value::new(v.clone())).collect(),
                        })
                        .collect(),
                    token: None,
                };
                let none = |_: &str| false;
                let ev = Evaluator::new(store, &p.matching, &none, now, p.limits.max_filter_steps);
                matches!(
                    ev.eval(
                        &req.filter,
                        EntryView {
                            entry: &entry,
                            id: None
                        }
                    ),
                    Ok(Tri::True)
                )
            };
        // Selection.
        let sel = &p.search.selectors;
        let all_user = requested.is_empty() || requested.contains(&sel.all_user);
        let all_op = sel
            .all_operational
            .as_ref()
            .is_some_and(|o| requested.contains(o));
        let named: Vec<String> = requested.iter().map(|r| canon(r)).collect();
        let mut out_attrs = Vec::new();
        let mut tokens = Vec::new();
        if matched {
            for a in &attrs {
                let key = canon(&a.name);
                let by_name = named.contains(&key);
                let take = by_name || (!a.ping && if a.on_request { all_op } else { all_user });
                if !take || a.values.is_empty() {
                    continue;
                }
                if let Some(t) = &a.token
                    && !req.types_only
                {
                    tokens.push((t.clone(), Some(a.name.clone())));
                }
                out_attrs.push(PartialAttribute {
                    name: Octets::from(a.name.as_str()),
                    values: if req.types_only {
                        Vec::new()
                    } else {
                        a.values.iter().map(|v| Octets(v.clone())).collect()
                    },
                });
            }
        }
        let done = p
            .result(Outcome::Success)
            .map(|s| LdapResult {
                code: s.code,
                matched_dn: Octets::default(),
                message: Octets::from(expand_template(&s.message, &|_| None)),
                referral: None,
            })
            .unwrap_or_default();
        let style = &p.encoding.lengths;
        let done_bytes = encode_message(
            &LdapMessage::new(id, ProtocolOp::SearchResultDone(done)),
            style,
        );
        let mut payloads = Vec::new();
        if matched {
            let entry_bytes = encode_message(
                &LdapMessage::new(
                    id,
                    ProtocolOp::SearchResultEntry(SearchResultEntry {
                        dn: Octets::default(),
                        attributes: out_attrs,
                    }),
                ),
                style,
            );
            if self.policy.single_datagram {
                let mut one = entry_bytes;
                one.extend_from_slice(&done_bytes);
                payloads.push(one);
            } else {
                payloads.push(entry_bytes);
                payloads.push(done_bytes);
            }
        } else {
            payloads.push(done_bytes);
        }
        (matched, payloads, tokens)
    }

    /// The result for `outcome` with `matched` as the closest existing entry.
    fn result(&self, outcome: Outcome, base: &str, matched: Option<&str>) -> LdapResult {
        let Some(spec) = self.persona.result(outcome) else {
            return LdapResult::default();
        };
        let matched_dn = match spec.matched_dn {
            MatchedDn::Empty => String::new(),
            MatchedDn::Closest => matched.unwrap_or_default().to_owned(),
            MatchedDn::Request => base.to_owned(),
        };
        LdapResult {
            code: spec.code,
            matched_dn: Octets::from(matched_dn),
            message: Octets::from(expand_template(&spec.message, &|n| match n {
                "dn" => Some(base.to_owned()),
                _ => None,
            })),
            referral: None,
        }
    }

    /// The closest existing ancestor of `ndn` (display form).
    fn closest(&self, ndn: &str) -> Option<String> {
        let store = self.directory.as_ref();
        let mut cur = ndn;
        for _ in 0..256 {
            if cur.is_empty() {
                return None;
            }
            if let Some(e) = store.lookup(cur).and_then(|id| store.entry(id)) {
                return Some(e.dn.to_string());
            }
            cur = dn::split_first(cur).1;
        }
        None
    }

    /// Answers an anonymous search of the directory: entries under the base that match the
    /// filter, with the anonymous access rules, at most `dir.max_entries`.
    #[allow(clippy::type_complexity)]
    fn answer_directory(
        &self,
        now: SystemTime,
        id: i64,
        req: &SearchRequest,
        dir: CldapDirectory,
    ) -> (bool, Vec<Vec<u8>>, Vec<(String, String, Option<String>)>) {
        let p = &self.persona;
        let store = self.directory.as_ref();
        let schema = store.schema();
        let base_text = String::from_utf8_lossy(&req.base).into_owned();
        let style = &p.encoding.lengths;
        let done = |res: LdapResult| {
            encode_message(
                &LdapMessage::new(id, ProtocolOp::SearchResultDone(res)),
                style,
            )
        };
        let Ok(ndn) = schema.normalize_dn(&req.base) else {
            let r = self.result(Outcome::InvalidDnSyntax, &base_text, None);
            return (false, vec![done(r)], Vec::new());
        };
        let in_context = store
            .naming_contexts()
            .iter()
            .any(|nc| dn::is_under(&ndn, nc));
        let Some(base_id) = store.lookup(&ndn) else {
            let r = if in_context {
                let m = self.closest(&ndn);
                self.result(Outcome::NoSuchObject, &base_text, m.as_deref())
            } else {
                self.result(Outcome::OutsideNamingContexts, &base_text, None)
            };
            return (false, vec![done(r)], Vec::new());
        };
        let class = &p.access.anonymous;
        let hidden: Vec<String> = class
            .hidden_attributes
            .iter()
            .chain(p.access.never_returned.iter())
            .chain(class.self_only_attributes.iter())
            .map(|a| schema.canonical(a))
            .collect();
        let is_hidden = |k: &str| hidden.iter().any(|h| h == k);
        // A datagram is answered on the spot: its search has a budget to match.
        let ev = Evaluator::new(
            store,
            &p.matching,
            &is_hidden,
            now,
            p.limits.max_filter_steps.min(MAX_DATAGRAM_STEPS),
        );
        let hidden_entry = |e: &Entry, eid: EntryId| {
            self.hidden_entries.as_ref().is_some_and(|f| {
                matches!(
                    ev.eval(
                        f,
                        EntryView {
                            entry: e,
                            id: Some(eid)
                        }
                    ),
                    Ok(Tri::True)
                )
            })
        };
        let mut cands: Vec<EntryId> = Vec::new();
        match req.scope {
            0 => cands.push(base_id),
            1 => cands = store.children(base_id),
            _ => store.subtree(base_id, &mut cands),
        }
        let mut limit = dir.max_entries as usize;
        if let Ok(n) = usize::try_from(req.size_limit)
            && n > 0
        {
            limit = limit.min(n);
        }
        if class.size_limit > 0 {
            limit = limit.min(class.size_limit as usize);
        }
        // Selection.
        let sel = &p.search.selectors;
        let requested: Vec<String> = req
            .attributes
            .iter()
            .map(|a| String::from_utf8_lossy(a).into_owned())
            .collect();
        let all_user = requested.is_empty() || requested.contains(&sel.all_user);
        let all_op = sel
            .all_operational
            .as_ref()
            .is_some_and(|o| requested.contains(o));
        let named: Vec<String> = requested.iter().map(|r| schema.canonical(r)).collect();
        let take = |key: &str, name: &str, operational: bool| {
            !is_hidden(key)
                && (named.iter().any(|n| n == key)
                    || if operational || schema.is_operational(name) {
                        all_op
                    } else {
                        all_user
                    })
        };
        let mut payloads: Vec<Vec<u8>> = Vec::new();
        let mut tokens = Vec::new();
        let mut outcome = Outcome::Success;
        let mut sent = 0usize;
        // Subentries show to base-object searches only (RFC 3672 §3).
        let subentry_class = p.controls.iter().find_map(|s| match &s.kind {
            ControlKind::Subentries { object_class } if req.scope != 0 => Some(object_class),
            _ => None,
        });
        let examine = p.limits.max_examined_entries as usize;
        for eid in cands.into_iter().take(examine) {
            let Some(e) = store.entry(eid) else { continue };
            if hidden_entry(e, eid) {
                continue;
            }
            if let Some(class) = subentry_class
                && e.get("objectclass").is_some_and(|a| {
                    a.values
                        .iter()
                        .any(|v| v.bytes.eq_ignore_ascii_case(class.as_bytes()))
                })
            {
                continue;
            }
            match ev.eval(
                &req.filter,
                EntryView {
                    entry: e,
                    id: Some(eid),
                },
            ) {
                Ok(Tri::True) => {}
                Ok(_) => continue,
                Err(_) => {
                    outcome = p.search.work_exhausted;
                    break;
                }
            }
            if sent >= limit {
                outcome = Outcome::SizeLimitExceeded;
                break;
            }
            let mut out = Vec::new();
            for a in &e.attributes {
                if !take(&a.key, &a.name, false) || a.values.is_empty() {
                    continue;
                }
                if !req.types_only {
                    for v in &a.values {
                        if let Some(t) = &v.token {
                            tokens.push((
                                t.to_string(),
                                e.dn.to_string(),
                                Some(a.name.to_string()),
                            ));
                        }
                    }
                }
                out.push(PartialAttribute {
                    name: Octets::from(&*a.name),
                    values: if req.types_only {
                        Vec::new()
                    } else {
                        a.values.iter().map(|v| Octets(v.bytes.to_vec())).collect()
                    },
                });
            }
            for (i, rule) in store.constructed_rules().iter().enumerate() {
                let key = schema.canonical(rule.attribute());
                if !take(&key, rule.attribute(), rule.operational()) {
                    continue;
                }
                let values = store.constructed_values(eid, i, now);
                if values.is_empty() {
                    continue;
                }
                out.push(PartialAttribute {
                    name: Octets::from(rule.attribute()),
                    values: if req.types_only {
                        Vec::new()
                    } else {
                        values.into_iter().map(Octets).collect()
                    },
                });
            }
            if let Some(t) = &e.token {
                tokens.push((t.to_string(), e.dn.to_string(), None));
            }
            payloads.push(encode_message(
                &LdapMessage::new(
                    id,
                    ProtocolOp::SearchResultEntry(SearchResultEntry {
                        dn: Octets::from(&*e.dn),
                        attributes: out,
                    }),
                ),
                style,
            ));
            sent += 1;
        }
        payloads.push(done(self.result(outcome, &base_text, None)));
        if self.policy.single_datagram {
            payloads = vec![payloads.concat()];
        }
        (sent > 0, payloads, tokens)
    }
}
