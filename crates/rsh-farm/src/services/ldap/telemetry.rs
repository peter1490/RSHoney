//! Engine events → farm events.
//!
//! Every search becomes an `rshoney.ldap` event with its base, scope, filter and requested
//! attributes, plus what recognising reconnaissance needs (`extra`): the attributes the filter
//! tests, requested and tested attributes the schema marks sensitive or as passwords, the
//! enumeration shapes the engine recognised, paging, what was returned (object classes,
//! sensitive attributes, honeytokens). Every bind with a captured secret becomes an
//! `rshoney.credential` event; honeytokens read become `emitted` honeytoken events, a bind
//! naming a honeytoken entry a `tripped` one. Text copied from the client is capped.
//!
//! A password the client sends outside a bind (written, deleted, compared, asserted in a
//! filter) comes from the engine as a password write of its own and becomes a credential
//! event; the event of the operation carries `*` in its place.

use std::collections::BTreeSet;
use std::sync::Arc;

use rsh_base::{AuthDecision, CapturedCredential, CapturedSecret};
use rsh_core::event::{CredentialAttempt, Event, LdapDetail, Payload};
use rsh_proto_ldap::{BindEvent, DirectoryStore, Filter, LdapEvent, Octets, SearchEvent};
use serde_json::{Value, json};

use crate::events::anomaly_payload;
use crate::events::{Basis, Emitter, annotate_response};
use crate::services::ldap::auth::{LdapAuth, SERVICE};
use crate::shared::boxed;
use crate::shared::honeytokens::NodeHoneytokens;
use crate::shared::honeytokens::TokenPlace;
use crate::shared::text::{
    EVENT_ITEMS as MAX_EVENT_ITEMS, EVENT_TEXT as MAX_EVENT_TEXT, capped, label_any as label,
    lossy_capped as lossy,
};

/// Turns one decoy's engine events into farm events.
pub struct Telemetry {
    /// Bind policy (account mapping, honey flag).
    pub auth: Arc<LdapAuth>,
    /// The directory served (schema flags, honeytoken entries).
    pub directory: Arc<dyn DirectoryStore>,
    /// Where honeytokens live.
    pub place: TokenPlace,
    /// Honeytoken hashing.
    pub honeytokens: Arc<NodeHoneytokens>,
    /// Response basis.
    pub basis: Basis,
    /// Accounts whose password is a honeytoken (lower-cased name → token id).
    pub account_tokens: std::collections::BTreeMap<String, String>,
}

impl std::fmt::Debug for Telemetry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Telemetry")
            .field("place", &self.place)
            .finish_non_exhaustive()
    }
}

fn texts(items: &[Octets]) -> Vec<String> {
    items
        .iter()
        .take(MAX_EVENT_ITEMS)
        .map(|o| lossy(&o.0))
        .collect()
}

fn scope_name(scope: i64) -> String {
    match scope {
        0 => "base".into(),
        1 => "one".into(),
        2 => "sub".into(),
        3 => "children".into(),
        n => n.to_string(),
    }
}

fn hex_capped(b: &[u8]) -> String {
    crate::shared::redact::cut_hex(b, MAX_EVENT_TEXT / 2)
}

fn ldap(operation: &str, message_id: Option<i64>) -> LdapDetail {
    LdapDetail {
        operation: Some(operation.to_owned()),
        message_id,
        ..LdapDetail::default()
    }
}

fn put(d: &mut LdapDetail, key: &str, v: Value) {
    if !v.is_null() {
        d.extra.insert(key.to_owned(), v);
    }
}

fn strings<I: IntoIterator<Item = String>>(items: I) -> Value {
    Value::Array(
        items
            .into_iter()
            .take(MAX_EVENT_ITEMS)
            .map(|s| Value::String(capped(&s)))
            .collect(),
    )
}

/// Attribute descriptions a filter tests, in order of first appearance (bounded).
pub fn filter_attributes(f: &Filter) -> Vec<String> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    f.for_each_leaf(&mut |leaf| {
        let attr = match leaf {
            Filter::Equality(a)
            | Filter::GreaterOrEqual(a)
            | Filter::LessOrEqual(a)
            | Filter::Approx(a) => Some(&a.attribute),
            Filter::Substrings(s) => Some(&s.attribute),
            Filter::Present(p) => Some(p),
            Filter::Extensible(e) => e.attribute.as_ref(),
            _ => None,
        };
        if let Some(a) = attr
            && out.len() < MAX_EVENT_ITEMS
        {
            let text = lossy(&a.0);
            if seen.insert(text.to_lowercase()) {
                out.push(text);
            }
        }
    });
    out
}

impl Telemetry {
    fn schema_flags(&self, names: &[String]) -> (Vec<String>, Vec<String>) {
        let schema = self.directory.schema();
        let mut sensitive = Vec::new();
        let mut password = Vec::new();
        for n in names {
            let def = schema.attr(n);
            if def.is_some_and(|d| d.password.is_some()) {
                password.push(n.clone());
            }
            if def.is_some_and(|d| d.sensitive || d.password.is_some()) {
                sensitive.push(n.clone());
            }
        }
        (sensitive, password)
    }

    fn attempt(
        &self,
        cred: &CapturedCredential,
        decision: Option<&AuthDecision>,
    ) -> CredentialAttempt {
        let mut attempt = CredentialAttempt::from_captured(SERVICE, cred, decision);
        attempt.credential.honey_account = Some(self.auth.is_honey(cred));
        if let Some(account) = self.auth.account_name(cred) {
            attempt
                .credential
                .extra
                .insert("account".into(), Value::String(capped(&account)));
        }
        attempt
    }

    fn credential(
        &self,
        emitter: &Emitter,
        cred: &CapturedCredential,
        decision: Option<&AuthDecision>,
    ) -> Box<Event> {
        boxed::event(emitter, Payload::Credential(self.attempt(cred, decision)))
    }

    fn token(&self, emitter: &Emitter, token: &str, planted_in: &str, tripped: bool) -> Box<Event> {
        let session = emitter.conn().session_id;
        boxed::event(
            emitter,
            Payload::Honeytoken(self.place.detail(
                &self.honeytokens,
                token,
                &session,
                planted_in,
                tripped,
            )),
        )
    }

    /// The honeytoken of the entry `dn` names, if any.
    fn entry_token(&self, dn: &str) -> Option<String> {
        let ndn = self.directory.schema().normalize_dn(dn.as_bytes()).ok()?;
        let id = self.directory.lookup(&ndn)?;
        self.directory
            .entry(id)?
            .token
            .as_deref()
            .map(str::to_owned)
    }

    fn bind(&self, emitter: &Emitter, b: &BindEvent, out: &mut Vec<Box<Event>>) {
        let mut d = ldap("bind", Some(b.message_id));
        d.base_dn = Some(lossy(&b.name.0));
        d.result_code = Some(b.result_code);
        put(&mut d, "method", json!(b.method));
        put(
            &mut d,
            "mechanism",
            json!(b.mechanism.as_deref().map(capped)),
        );
        put(&mut d, "leg", json!(b.leg));
        put(&mut d, "version", json!(b.version));
        put(&mut d, "outcome", json!(label(&b.outcome)));
        put(
            &mut d,
            "principal",
            json!(b.principal.as_deref().map(capped)),
        );
        put(&mut d, "entry_dn", json!(b.entry_dn.as_deref().map(capped)));
        put(&mut d, "tls", json!(b.tls));
        out.push(boxed::event(emitter, Payload::Ldap(d)));
        if let Some(cred) = &b.credential
            && !(matches!(cred.secret, CapturedSecret::None) && cred.username.is_none())
        {
            out.push(self.credential(emitter, cred, b.decision.as_ref()));
        }
        if let (Some(cred), Some(AuthDecision::Accept { .. })) = (&b.credential, &b.decision)
            && let Some(account) = self.auth.map(cred).username
            && let Some(token) = self.account_tokens.get(&account.to_lowercase())
        {
            out.push(self.token(
                emitter,
                token,
                &format!("ldap/bind/account/{account}"),
                true,
            ));
        }
        if let Some(dn) = &b.entry_dn
            && let Some(token) = self.entry_token(dn)
        {
            let mut e = self.token(emitter, &token, &format!("ldap/bind/{dn}"), true);
            e.event.outcome = Some(if matches!(b.decision, Some(AuthDecision::Accept { .. })) {
                rsh_core::event::EventOutcome::Success
            } else {
                rsh_core::event::EventOutcome::Failure
            });
            out.push(e);
        }
    }

    fn search(&self, emitter: &Emitter, s: &SearchEvent) -> Box<Event> {
        let attributes = texts(&s.attributes);
        let filter_attrs = filter_attributes(&s.filter_parsed);
        let (req_sensitive, req_password) = self.schema_flags(&attributes);
        let (flt_sensitive, flt_password) = self.schema_flags(&filter_attrs);
        let mut d = ldap("search", Some(s.message_id));
        d.base_dn = Some(lossy(&s.base.0));
        d.scope = Some(scope_name(s.scope));
        d.filter = Some(capped(&s.filter));
        d.attributes = Some(attributes);
        d.size_limit = Some(s.size_limit);
        d.entries_returned = Some(s.entries);
        d.result_code = Some(s.result_code);
        put(&mut d, "outcome", json!(label(&s.outcome)));
        put(&mut d, "deref", json!(s.deref));
        put(&mut d, "time_limit", json!(s.time_limit));
        put(&mut d, "types_only", json!(s.types_only));
        put(&mut d, "root_dse", json!(s.root_dse));
        put(&mut d, "references", json!(s.references));
        put(&mut d, "examined", json!(s.examined));
        put(&mut d, "abandoned", json!(s.abandoned));
        put(&mut d, "identity", json!(label(&s.identity)));
        put(
            &mut d,
            "principal",
            json!(s.principal.as_deref().map(capped)),
        );
        put(&mut d, "filter_attributes", strings(filter_attrs));
        put(&mut d, "requested_sensitive", strings(req_sensitive));
        put(
            &mut d,
            "requested_password_attributes",
            strings(req_password),
        );
        put(&mut d, "filter_sensitive", strings(flt_sensitive));
        put(&mut d, "filter_password_attributes", strings(flt_password));
        put(&mut d, "shapes", strings(s.shapes.iter().cloned()));
        put(
            &mut d,
            "controls",
            strings(s.controls.iter().map(|c| lossy(&c.oid.0))),
        );
        put(&mut d, "page_size", json!(s.page_size));
        put(&mut d, "more_pages", json!(s.more_pages));
        put(
            &mut d,
            "object_classes",
            Value::Object(
                s.object_classes
                    .iter()
                    .take(MAX_EVENT_ITEMS)
                    .map(|(k, v)| (capped(k), json!(v)))
                    .collect(),
            ),
        );
        put(
            &mut d,
            "returned_sensitive",
            strings(s.sensitive_attributes.iter().cloned()),
        );
        put(
            &mut d,
            "honeytokens",
            strings(s.honeytokens.iter().cloned()),
        );
        put(&mut d, "filter_raw", json!(hex_capped(&s.filter_raw.0)));
        let mut e = boxed::transaction_event(emitter, Payload::Ldap(d));
        annotate_response(&mut e, self.basis, None);
        e
    }

    /// The farm events of one engine event.
    pub fn events(&self, emitter: &Emitter, ev: &LdapEvent) -> Vec<Box<Event>> {
        let mut out = Vec::new();
        match ev {
            LdapEvent::Connected { .. } => {}
            LdapEvent::TlsStarted {
                message_id,
                pipelined_bytes,
                pipelined,
                ..
            } => {
                let mut d = ldap("start_tls", Some(*message_id));
                put(&mut d, "pipelined_bytes", json!(pipelined_bytes));
                put(&mut d, "pipelined", json!(label(pipelined)));
                out.push(boxed::event(emitter, Payload::Ldap(d)));
            }
            LdapEvent::TlsFailed { message_id, reason } => {
                let mut d = ldap("start_tls", Some(*message_id));
                put(&mut d, "failed", json!(capped(reason)));
                out.push(boxed::event(emitter, Payload::Ldap(d)));
            }
            LdapEvent::Bind(b) => self.bind(emitter, b, &mut out),
            LdapEvent::Search(s) => out.push(self.search(emitter, s)),
            LdapEvent::Compare {
                message_id,
                dn,
                attribute,
                value,
                outcome,
                result_code,
            } => {
                let attr = lossy(&attribute.0);
                let mut d = ldap("compare", Some(*message_id));
                d.base_dn = Some(lossy(&dn.0));
                d.attributes = Some(vec![attr.clone()]);
                d.result_code = Some(*result_code);
                put(&mut d, "outcome", json!(label(outcome)));
                let schema = self.directory.schema();
                let password = schema.attr(&attr).is_some_and(|a| a.password.is_some());
                put(
                    &mut d,
                    "sensitive",
                    json!(password || schema.is_sensitive(&attr)),
                );
                if !password {
                    put(&mut d, "value", json!(lossy(&value.0)));
                }
                out.push(boxed::event(emitter, Payload::Ldap(d)));
            }
            LdapEvent::HoneytokenRead {
                token,
                dn,
                attribute,
                via,
                ..
            } => {
                let place = match attribute {
                    Some(a) => format!("{via}/{dn}/{a}"),
                    None => format!("{via}/{dn}"),
                };
                out.push(self.token(emitter, token, &place, false));
            }
            LdapEvent::Extended {
                message_id,
                oid,
                kind,
                outcome,
                result_code,
                value,
            } => {
                let mut d = ldap("extended", Some(*message_id));
                d.extended_oid = Some(lossy(&oid.0));
                d.result_code = Some(*result_code);
                put(&mut d, "kind", json!(capped(kind)));
                put(&mut d, "outcome", json!(label(outcome)));
                put(
                    &mut d,
                    "value_bytes",
                    json!(value.as_ref().map(|v| v.0.len())),
                );
                out.push(boxed::event(emitter, Payload::Ldap(d)));
            }
            LdapEvent::PasswordModify {
                message_id,
                user_identity,
                credential,
                new_password,
                outcome,
            } => {
                let mut d = ldap("password_modify", Some(*message_id));
                d.base_dn = user_identity.as_ref().map(|u| lossy(&u.0));
                put(&mut d, "outcome", json!(label(outcome)));
                // The engine hides the one the client sent, and reports it as a password write.
                let generated = new_password
                    .as_ref()
                    .filter(|p| p.0.iter().any(|b| *b != b'*'));
                put(
                    &mut d,
                    "new_password_given",
                    json!(new_password.is_some() && generated.is_none()),
                );
                out.push(boxed::event(emitter, Payload::Ldap(d)));
                let mut attempt = self.attempt(credential, None);
                if let Some(np) = generated {
                    attempt
                        .credential
                        .extra
                        .insert("new_password".into(), json!(lossy(&np.0)));
                }
                out.push(boxed::event(emitter, Payload::Credential(attempt)));
            }
            LdapEvent::PasswordWrite {
                message_id,
                dn,
                attribute,
                credential,
            } => {
                let mut d = ldap("password_write", Some(*message_id));
                d.base_dn = Some(lossy(&dn.0));
                d.attributes = Some(vec![capped(attribute)]);
                out.push(boxed::event(emitter, Payload::Ldap(d)));
                out.push(self.credential(emitter, credential, None));
            }
            LdapEvent::Write(w) => {
                let mut d = ldap(&w.op, Some(w.message_id));
                d.base_dn = Some(lossy(&w.dn.0));
                d.attributes = Some(
                    w.changes
                        .iter()
                        .take(MAX_EVENT_ITEMS)
                        .map(|(_, a)| lossy(&a.name.0))
                        .collect(),
                );
                d.result_code = Some(w.result_code);
                put(&mut d, "accepted", json!(w.accepted));
                put(&mut d, "outcome", json!(label(&w.outcome)));
                put(
                    &mut d,
                    "principal",
                    json!(w.principal.as_deref().map(capped)),
                );
                put(
                    &mut d,
                    "new_rdn",
                    json!(w.new_rdn.as_ref().map(|o| lossy(&o.0))),
                );
                put(
                    &mut d,
                    "new_superior",
                    json!(w.new_superior.as_ref().map(|o| lossy(&o.0))),
                );
                let changes: Vec<Value> = w
                    .changes
                    .iter()
                    .take(MAX_EVENT_ITEMS)
                    .map(|(op, a)| {
                        json!({
                            "op": op,
                            "attribute": lossy(&a.name.0),
                            "values": texts(&a.values),
                        })
                    })
                    .collect();
                put(&mut d, "changes", Value::Array(changes));
                out.push(boxed::event(emitter, Payload::Ldap(d)));
            }
            LdapEvent::Abandon {
                message_id,
                target,
                effective,
            } => {
                let mut d = ldap("abandon", Some(*message_id));
                put(&mut d, "target", json!(target));
                put(&mut d, "effective", json!(effective));
                out.push(boxed::event(emitter, Payload::Ldap(d)));
            }
            LdapEvent::Unbind { message_id } => {
                out.push(boxed::event(
                    emitter,
                    Payload::Ldap(ldap("unbind", Some(*message_id))),
                ));
            }
            LdapEvent::Cldap {
                message_id,
                filter,
                attributes,
                outcome,
                request_bytes,
                response_bytes,
                ..
            } => {
                let mut d = ldap("cldap", *message_id);
                d.base_dn = Some(String::new());
                d.scope = Some("base".into());
                d.filter = filter.as_deref().map(capped);
                d.attributes = Some(texts(attributes));
                put(&mut d, "outcome", json!(capped(outcome)));
                put(&mut d, "request_bytes", json!(request_bytes));
                put(&mut d, "response_bytes", json!(response_bytes));
                let mut e = boxed::event(emitter, Payload::Ldap(d));
                if outcome == "answered" {
                    annotate_response(&mut e, self.basis, None);
                }
                out.push(e);
            }
            LdapEvent::Anomaly {
                kind,
                message_id,
                detail,
                deviations,
                raw,
            } => {
                let mut p = anomaly_payload("ldap", &label(kind), detail);
                if let Payload::Anomaly(a) = &mut p {
                    if let Some(id) = message_id {
                        a.extra.insert("message_id".into(), json!(id));
                    }
                    let devs: Vec<Value> = deviations
                        .iter()
                        .take(MAX_EVENT_ITEMS)
                        .filter_map(|d| serde_json::to_value(d).ok())
                        .collect();
                    if !devs.is_empty() {
                        a.extra.insert("deviations".into(), Value::Array(devs));
                    }
                    a.extra.insert("raw_hex".into(), json!(hex_capped(&raw.0)));
                }
                out.push(boxed::event(emitter, p));
            }
        }
        out
    }

    /// The category and de-duplication key of a CLDAP event, for aggregation.
    pub fn cldap_kind(ev: &LdapEvent) -> (String, String) {
        match ev {
            LdapEvent::Cldap {
                outcome,
                filter,
                attributes,
                ..
            } => (
                format!("cldap:{outcome}"),
                format!(
                    "{outcome}\u{0}{}\u{0}{}",
                    filter.as_deref().unwrap_or_default(),
                    texts(attributes).join(",")
                ),
            ),
            LdapEvent::HoneytokenRead { token, .. } => {
                ("honeytoken".into(), format!("honeytoken\u{0}{token}"))
            }
            LdapEvent::Anomaly { kind, detail, .. } => {
                let k = label(kind);
                (
                    format!("anomaly:{k}"),
                    format!("anomaly\u{0}{k}\u{0}{detail}"),
                )
            }
            other => {
                let k = label(other);
                (k.clone(), k)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn filter_attributes_are_collected_once() {
        let f = Filter::And(vec![
            Filter::Present(Octets(b"servicePrincipalName".to_vec())),
            Filter::Not(Box::new(Filter::Equality(rsh_proto_ldap::filter::Ava {
                attribute: Octets(b"ObjectClass".to_vec()),
                value: Octets(b"computer".to_vec()),
            }))),
            Filter::Present(Octets(b"serviceprincipalname".to_vec())),
        ]);
        assert_eq!(
            filter_attributes(&f),
            vec!["servicePrincipalName".to_owned(), "ObjectClass".to_owned()]
        );
    }

    #[test]
    fn scopes_are_named() {
        assert_eq!(scope_name(0), "base");
        assert_eq!(scope_name(2), "sub");
        assert_eq!(scope_name(77), "77");
    }
}
