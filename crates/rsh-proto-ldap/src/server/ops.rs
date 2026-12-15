//! Compare, writes (refused, or kept in the principal's private overlay), and extended
//! operations (StartTLS, who am I, password modify, refused ones).

use std::borrow::Cow;
use std::sync::Arc;

use rsh_base::{CapturedCredential, CapturedSecret};

use super::bind::{secret_of, split_name};
use super::{Conn, Identity, Incoming, Tpl, lossy};
use crate::ber::{DecodeCtx, Reader, Tag};
use crate::dn::{self, Dn};
use crate::eval::{EntryView, Evaluator};
use crate::events::{AnomalyKind, EndReason, LdapEvent, WriteEvent};
use crate::msg::{CompareRequest, Control, ModifyDnRequest, PartialAttribute, ProtocolOp};
use crate::octets::Octets;
use crate::overlay::{OverlayEntry, OverlayLimits, PrincipalView};
use crate::persona::{
    ControlKind, ExtendedKind, Outcome, PipelinedAction, WriteMode, expand_template,
};
use crate::schema::{PasswordEncoding, Schema};
use crate::store::{Attribute, DirectoryStore, Entry, Value};

/// Decodes a written password value.
fn decode_password(enc: PasswordEncoding, v: &[u8]) -> CapturedSecret {
    match enc {
        PasswordEncoding::Plain => secret_of(v),
        PasswordEncoding::Utf16leQuoted => {
            let units: Vec<u16> = v
                .chunks(2)
                .map(|c| {
                    let lo = c.first().copied().unwrap_or(0);
                    let hi = c.get(1).copied().unwrap_or(0);
                    u16::from_le_bytes([lo, hi])
                })
                .collect();
            match String::from_utf16(&units) {
                Ok(s) if v.len().is_multiple_of(2) => {
                    let t = s
                        .strip_prefix('"')
                        .and_then(|x| x.strip_suffix('"'))
                        .unwrap_or(&s);
                    CapturedSecret::Plaintext {
                        password: t.to_owned(),
                    }
                }
                _ => CapturedSecret::PlaintextBytes {
                    password: v.to_vec(),
                },
            }
        }
    }
}

/// Builds the attributes of an entry from request attributes, merging repeated names.
fn attributes_from(schema: &Schema, list: &[PartialAttribute]) -> Vec<Attribute> {
    let mut out: Vec<Attribute> = Vec::new();
    for pa in list {
        let name = lossy(&pa.name);
        let key = schema.canonical(&name);
        let values = pa.values.iter().map(|v| Value::new(v.0.clone()));
        match out.iter_mut().find(|a| *a.key == *key) {
            Some(a) => a.values.extend(values),
            None => out.push(Attribute {
                name: Arc::from(dn_attr_name(&name)),
                key: Arc::from(key.as_str()),
                values: values.collect(),
            }),
        }
    }
    out
}

/// Attribute description without options.
fn dn_attr_name(desc: &str) -> &str {
    desc.split(';').next().unwrap_or_default()
}

fn same_value(schema: &Schema, key: &str, a: &[u8], b: &[u8]) -> bool {
    match (schema.normalize(key, a), schema.normalize(key, b)) {
        (Some(x), Some(y)) => x == y,
        _ => a == b,
    }
}

/// Applies the changes of a modify request to `e`.
fn apply_changes(
    schema: &Schema,
    e: &mut Entry,
    changes: &[crate::msg::Change],
) -> Result<(), Outcome> {
    for ch in changes {
        let name = lossy(&ch.modification.name);
        let key = schema.canonical(&name);
        let vals: Vec<&[u8]> = ch
            .modification
            .values
            .iter()
            .map(|v| v.0.as_slice())
            .collect();
        match ch.operation {
            0 => {
                if vals.is_empty() {
                    return Err(Outcome::ProtocolError);
                }
                match e.get_mut(&key) {
                    Some(a) => {
                        for v in vals {
                            if !a
                                .values
                                .iter()
                                .any(|x| same_value(schema, &key, &x.bytes, v))
                            {
                                a.values.push(Value::new(v.to_vec()));
                            }
                        }
                    }
                    None => e.attributes.push(Attribute {
                        name: Arc::from(dn_attr_name(&name)),
                        key: Arc::from(key.as_str()),
                        values: vals.into_iter().map(|v| Value::new(v.to_vec())).collect(),
                    }),
                }
            }
            1 => {
                let Some(pos) = e.attributes.iter().position(|a| *a.key == *key) else {
                    return Err(Outcome::NoSuchAttribute);
                };
                if vals.is_empty() {
                    e.attributes.remove(pos);
                } else {
                    let Some(a) = e.attributes.get_mut(pos) else {
                        return Err(Outcome::NoSuchAttribute);
                    };
                    for v in vals {
                        let Some(i) = a
                            .values
                            .iter()
                            .position(|x| same_value(schema, &key, &x.bytes, v))
                        else {
                            return Err(Outcome::NoSuchAttribute);
                        };
                        a.values.remove(i);
                    }
                    if a.values.is_empty() {
                        e.attributes.remove(pos);
                    }
                }
            }
            2 => {
                let pos = e.attributes.iter().position(|a| *a.key == *key);
                match (pos, vals.is_empty()) {
                    (Some(p), true) => {
                        e.attributes.remove(p);
                    }
                    (None, true) => {}
                    (Some(p), false) => {
                        if let Some(a) = e.attributes.get_mut(p) {
                            a.values = vals.into_iter().map(|v| Value::new(v.to_vec())).collect();
                        }
                    }
                    (None, false) => e.attributes.push(Attribute {
                        name: Arc::from(dn_attr_name(&name)),
                        key: Arc::from(key.as_str()),
                        values: vals.into_iter().map(|v| Value::new(v.to_vec())).collect(),
                    }),
                }
            }
            3 => {
                let [delta] = vals.as_slice() else {
                    return Err(Outcome::ProtocolError);
                };
                let delta = crate::schema::parse_int(delta).ok_or(Outcome::ProtocolError)?;
                let Some(a) = e.get_mut(&key) else {
                    return Err(Outcome::NoSuchAttribute);
                };
                for v in &mut a.values {
                    let cur = crate::schema::parse_int(&v.bytes).ok_or(Outcome::ProtocolError)?;
                    let next = cur.checked_add(delta).ok_or(Outcome::ProtocolError)?;
                    *v = Value::new(next.to_string().into_bytes());
                }
            }
            _ => return Err(Outcome::ProtocolError),
        }
    }
    Ok(())
}

/// Fields of a password modify request (RFC 3062).
#[derive(Default)]
struct PasswdModify {
    user: Option<Vec<u8>>,
    old: Option<Vec<u8>>,
    new: Option<Vec<u8>>,
}

fn parse_passwd_modify(v: &[u8], ctx: &DecodeCtx) -> Option<PasswdModify> {
    let mut out = PasswdModify::default();
    if v.is_empty() {
        return Some(out);
    }
    let mut r = Reader::new(v, ctx);
    let seq = r.expect(Tag::SEQUENCE, "passwd modify").ok()?;
    let mut c = r.child(&seq).ok()?;
    if let Some(t) = c.read_if(Tag::ctx(0, false)).ok()? {
        out.user = Some(c.octets(&t).ok()?);
    }
    if let Some(t) = c.read_if(Tag::ctx(1, false)).ok()? {
        out.old = Some(c.octets(&t).ok()?);
    }
    if let Some(t) = c.read_if(Tag::ctx(2, false)).ok()? {
        out.new = Some(c.octets(&t).ok()?);
    }
    Some(out)
}

impl Conn {
    fn current_view(&self) -> Option<PrincipalView> {
        let principal = self.identity.principal()?;
        let h = Arc::clone(&self.h);
        Some(h.overlay()?.view(principal))
    }

    /// Whether `ndn` (present for the principal) has children it can see.
    fn has_children(store: &dyn DirectoryStore, view: Option<&PrincipalView>, ndn: &str) -> bool {
        if let Some(id) = store.lookup(ndn) {
            for c in store.children(id) {
                let Some(e) = store.entry(c) else { continue };
                let deleted =
                    view.is_some_and(|v| matches!(v.get(&e.ndn), Some(OverlayEntry::Deleted)));
                if !deleted {
                    return true;
                }
            }
        }
        view.is_some_and(|v| {
            v.entries
                .iter()
                .any(|(k, s)| matches!(s, OverlayEntry::Present(_)) && dn::split_first(k).1 == ndn)
        })
    }

    pub(crate) async fn compare(
        &mut self,
        id: i64,
        c: CompareRequest,
        controls: &[Control],
    ) -> Result<(), EndReason> {
        let t0 = self.env.monotonic();
        let mut tpl = Tpl {
            dn: lossy(&c.dn),
            attribute: lossy(&c.ava.attribute),
            ..Tpl::default()
        };
        let outcome = self.compare_outcome(id, &c, controls, &mut tpl);
        let res = self.result(outcome, &tpl);
        self.emit(LdapEvent::Compare {
            message_id: id,
            dn: c.dn.clone(),
            attribute: c.ava.attribute.clone(),
            value: c.ava.value.clone(),
            outcome,
            result_code: res.code,
        });
        self.pace(self.p.pacing.other, t0).await;
        self.send_msg(id, ProtocolOp::CompareResponse(res), None)
            .await
    }

    fn compare_outcome(
        &mut self,
        id: i64,
        c: &CompareRequest,
        controls: &[Control],
        tpl: &mut Tpl,
    ) -> Outcome {
        if let Some(o) = self.check_controls(
            id,
            controls,
            &|k| matches!(k, ControlKind::ManageDsaIt),
            tpl,
        ) {
            return o;
        }
        let policy = self.class_policy();
        if !policy.compare {
            return policy.denied;
        }
        let h = Arc::clone(&self.h);
        let p = Arc::clone(&self.p);
        let store = h.directory();
        let schema = store.schema();
        let Ok(ndn) = schema.normalize_dn(&c.dn) else {
            return Outcome::InvalidDnSyntax;
        };
        let view = self.overlay_view();
        let Some((e, eid)) = Self::lookup_view(store, view.as_ref(), &ndn) else {
            tpl.matched = Self::closest(store, view.as_ref(), &ndn);
            return Outcome::NoSuchObject;
        };
        if self.entry_hidden(&e, eid) {
            tpl.matched = Self::closest(store, view.as_ref(), &ndn);
            return Outcome::NoSuchObject;
        }
        let attr = lossy(&c.ava.attribute);
        let key = schema.canonical(&attr);
        if self.hidden_attr(&key) {
            return Outcome::InsufficientAccess;
        }
        let none = |_: &str| false;
        let evaluator = Evaluator::new(
            store,
            &p.matching,
            &none,
            self.env.now(),
            p.limits.max_filter_steps,
        );
        let values = evaluator.values(EntryView { entry: &e, id: eid }, &key);
        if let Some(t) = &e.token {
            self.emit(LdapEvent::HoneytokenRead {
                message_id: id,
                token: t.to_string(),
                dn: e.dn.to_string(),
                attribute: None,
                via: "compare".into(),
            });
            self.summary.honeytokens.insert(t.to_string());
        }
        if values.is_empty() {
            return if schema.is_known(&attr) {
                Outcome::NoSuchAttribute
            } else {
                Outcome::UndefinedAttribute
            };
        }
        let hit = values
            .iter()
            .position(|v| same_value(schema, &key, v, &c.ava.value));
        let Some(i) = hit else {
            return Outcome::CompareFalse;
        };
        let token = e
            .get(&key)
            .and_then(|a| a.values.get(i))
            .and_then(|v| v.token.as_deref())
            .map(str::to_owned);
        if let Some(t) = token {
            self.emit(LdapEvent::HoneytokenRead {
                message_id: id,
                token: t.clone(),
                dn: e.dn.to_string(),
                attribute: Some(attr),
                via: "compare".into(),
            });
            self.summary.honeytokens.insert(t);
        }
        Outcome::CompareTrue
    }

    /// Captures passwords written through add or modify.
    fn capture_password_writes(
        &mut self,
        id: i64,
        dn_bytes: &Octets,
        attrs: &[(i64, &PartialAttribute)],
    ) {
        let h = Arc::clone(&self.h);
        let schema = h.directory().schema();
        let dn_text = lossy(dn_bytes);
        for (op, pa) in attrs {
            if *op == 1 || *op == 3 {
                continue;
            }
            let name = lossy(&pa.name);
            let Some(enc) = schema.attr(&name).and_then(|d| d.password) else {
                continue;
            };
            for v in &pa.values {
                let (user, domain) = split_name(&dn_text);
                self.emit(LdapEvent::PasswordWrite {
                    message_id: id,
                    dn: dn_bytes.clone(),
                    attribute: name.clone(),
                    credential: CapturedCredential {
                        mechanism: "ldap-password-write".into(),
                        username: Some(user),
                        domain,
                        workstation: None,
                        secret: decode_password(enc, v),
                    },
                });
            }
        }
    }

    pub(crate) async fn write(
        &mut self,
        id: i64,
        op: ProtocolOp,
        controls: &[Control],
    ) -> Result<(), EndReason> {
        let t0 = self.env.monotonic();
        self.summary.writes = self.summary.writes.saturating_add(1);
        type Facts = (&'static str, Octets, Vec<(i64, PartialAttribute)>);
        let ((name, dn_bytes, changes), new_rdn, new_superior): (Facts, _, _) = match &op {
            ProtocolOp::AddRequest(a) => (
                (
                    "add",
                    a.dn.clone(),
                    a.attributes.iter().map(|x| (-1, x.clone())).collect(),
                ),
                None,
                None,
            ),
            ProtocolOp::ModifyRequest(m) => (
                (
                    "modify",
                    m.dn.clone(),
                    m.changes
                        .iter()
                        .map(|c| (c.operation, c.modification.clone()))
                        .collect(),
                ),
                None,
                None,
            ),
            ProtocolOp::DelRequest(d) => (("delete", d.clone(), Vec::new()), None, None),
            ProtocolOp::ModifyDnRequest(m) => (
                ("modify_dn", m.dn.clone(), Vec::new()),
                Some(m.new_rdn.clone()),
                m.new_superior.clone(),
            ),
            _ => return Ok(()),
        };
        let refs: Vec<(i64, &PartialAttribute)> = changes.iter().map(|(o, a)| (*o, a)).collect();
        self.capture_password_writes(id, &dn_bytes, &refs);
        let mut tpl = Tpl {
            dn: lossy(&dn_bytes),
            op: name.to_owned(),
            ..Tpl::default()
        };
        let outcome = self.write_outcome(id, &op, controls, &mut tpl);
        let res = self.result(outcome, &tpl);
        self.emit(LdapEvent::Write(Box::new(WriteEvent {
            message_id: id,
            op: name.to_owned(),
            dn: dn_bytes,
            changes,
            new_rdn,
            new_superior,
            accepted: outcome == Outcome::WriteAccepted,
            outcome,
            result_code: res.code,
            principal: self.identity.principal().map(str::to_owned),
        })));
        self.pace(self.p.pacing.other, t0).await;
        let resp = match op {
            ProtocolOp::AddRequest(_) => ProtocolOp::AddResponse(res),
            ProtocolOp::ModifyRequest(_) => ProtocolOp::ModifyResponse(res),
            ProtocolOp::DelRequest(_) => ProtocolOp::DelResponse(res),
            _ => ProtocolOp::ModifyDnResponse(res),
        };
        self.send_msg(id, resp, None).await
    }

    fn write_outcome(
        &mut self,
        id: i64,
        op: &ProtocolOp,
        controls: &[Control],
        tpl: &mut Tpl,
    ) -> Outcome {
        if let Some(o) = self.check_controls(
            id,
            controls,
            &|k| matches!(k, ControlKind::ManageDsaIt),
            tpl,
        ) {
            return o;
        }
        let p = Arc::clone(&self.p);
        let Some(principal) = self.identity.principal().map(str::to_owned) else {
            return p.writes.anonymous;
        };
        let h = Arc::clone(&self.h);
        let Some(overlay) = h.overlay().filter(|_| p.writes.mode == WriteMode::Overlay) else {
            return Outcome::WriteRefused;
        };
        let store = h.directory();
        let schema = store.schema();
        let view = self.current_view();
        let view = view.as_ref();
        let limits = OverlayLimits {
            max_entries_per_principal: p.writes.max_entries_per_principal,
            max_bytes_per_principal: p.writes.max_bytes_per_principal,
            max_principals: p.writes.max_principals,
        };
        let in_context = |ndn: &str| {
            store
                .naming_contexts()
                .iter()
                .any(|nc| dn::is_under(ndn, nc))
        };
        let batch: Vec<(String, OverlayEntry)> = match op {
            ProtocolOp::AddRequest(a) => {
                let Ok(ndn) = schema.normalize_dn(&a.dn) else {
                    return Outcome::InvalidDnSyntax;
                };
                if !in_context(&ndn) || store.naming_contexts().contains(&ndn) {
                    tpl.matched = Self::closest(store, view, &ndn);
                    return if in_context(&ndn) {
                        Outcome::EntryAlreadyExists
                    } else {
                        Outcome::NoSuchObject
                    };
                }
                if Self::lookup_view(store, view, &ndn).is_some() {
                    return Outcome::EntryAlreadyExists;
                }
                let (_, parent) = dn::split_first(&ndn);
                if Self::lookup_view(store, view, parent).is_none() {
                    tpl.matched = Self::closest(store, view, &ndn);
                    return Outcome::NoSuchObject;
                }
                let entry = Entry {
                    dn: lossy(&a.dn).into(),
                    ndn: ndn.clone().into(),
                    attributes: attributes_from(schema, &a.attributes),
                    token: None,
                };
                vec![(ndn, OverlayEntry::Present(entry))]
            }
            ProtocolOp::DelRequest(d) => {
                let Ok(ndn) = schema.normalize_dn(d) else {
                    return Outcome::InvalidDnSyntax;
                };
                let Some((e, eid)) = Self::lookup_view(store, view, &ndn) else {
                    tpl.matched = Self::closest(store, view, &ndn);
                    return Outcome::NoSuchObject;
                };
                if self.entry_hidden(&e, eid) {
                    tpl.matched = Self::closest(store, view, &ndn);
                    return Outcome::NoSuchObject;
                }
                if Self::has_children(store, view, &ndn) {
                    return Outcome::NotAllowedOnNonLeaf;
                }
                vec![(ndn, OverlayEntry::Deleted)]
            }
            ProtocolOp::ModifyRequest(m) => {
                let Ok(ndn) = schema.normalize_dn(&m.dn) else {
                    return Outcome::InvalidDnSyntax;
                };
                let Some((e, eid)) = Self::lookup_view(store, view, &ndn) else {
                    tpl.matched = Self::closest(store, view, &ndn);
                    return Outcome::NoSuchObject;
                };
                if self.entry_hidden(&e, eid) {
                    tpl.matched = Self::closest(store, view, &ndn);
                    return Outcome::NoSuchObject;
                }
                let mut next = e.into_owned();
                if let Err(o) = apply_changes(schema, &mut next, &m.changes) {
                    return o;
                }
                vec![(ndn, OverlayEntry::Present(next))]
            }
            ProtocolOp::ModifyDnRequest(m) => match self.rename(store, view, m, tpl) {
                Ok(b) => b,
                Err(o) => return o,
            },
            _ => return Outcome::ProtocolError,
        };
        match overlay.put(&principal, batch, limits) {
            Ok(()) => Outcome::WriteAccepted,
            Err(_) => {
                self.anomaly(
                    AnomalyKind::Other,
                    Some(id),
                    "write overlay full",
                    Vec::new(),
                    &[],
                );
                Outcome::OverlayFull
            }
        }
    }

    fn rename(
        &self,
        store: &dyn DirectoryStore,
        view: Option<&PrincipalView>,
        m: &ModifyDnRequest,
        tpl: &mut Tpl,
    ) -> Result<Vec<(String, OverlayEntry)>, Outcome> {
        let schema = store.schema();
        let ndn = schema
            .normalize_dn(&m.dn)
            .map_err(|_| Outcome::InvalidDnSyntax)?;
        let Some((e, eid)) = Self::lookup_view(store, view, &ndn) else {
            tpl.matched = Self::closest(store, view, &ndn);
            return Err(Outcome::NoSuchObject);
        };
        if self.entry_hidden(&e, eid) {
            tpl.matched = Self::closest(store, view, &ndn);
            return Err(Outcome::NoSuchObject);
        }
        if Self::has_children(store, view, &ndn) {
            return Err(Outcome::NotAllowedOnNonLeaf);
        }
        let rdn = Dn::parse(&m.new_rdn).map_err(|_| Outcome::InvalidDnSyntax)?;
        let [new_rdn] = rdn.rdns.as_slice() else {
            return Err(Outcome::InvalidDnSyntax);
        };
        let (parent_dn, parent_ndn): (Cow<'_, str>, String) = match &m.new_superior {
            Some(s) => {
                let pn = schema
                    .normalize_dn(s)
                    .map_err(|_| Outcome::InvalidDnSyntax)?;
                match Self::lookup_view(store, view, &pn) {
                    Some((pe, _)) => (Cow::Owned(pe.dn.to_string()), pn),
                    None => {
                        tpl.matched = Self::closest(store, view, &pn);
                        return Err(Outcome::NoSuchObject);
                    }
                }
            }
            None => {
                let (_, pn) = dn::split_first(&ndn);
                let display = dn::split_first(&e.dn).1.trim_start().to_owned();
                (Cow::Owned(display), pn.to_owned())
            }
        };
        let rdn_text = lossy(&m.new_rdn);
        let new_dn = if parent_dn.is_empty() {
            rdn_text.clone()
        } else {
            format!("{rdn_text},{parent_dn}")
        };
        let new_ndn = schema
            .normalize_dn(new_dn.as_bytes())
            .map_err(|_| Outcome::InvalidDnSyntax)?;
        if !store
            .naming_contexts()
            .iter()
            .any(|nc| dn::is_under(&new_ndn, nc))
            || parent_ndn.is_empty()
        {
            return Err(Outcome::UnwillingToPerform);
        }
        if new_ndn != ndn && Self::lookup_view(store, view, &new_ndn).is_some() {
            return Err(Outcome::EntryAlreadyExists);
        }
        let mut next = e.into_owned();
        // Old RDN values, when asked to remove them.
        if m.delete_old_rdn
            && let Ok(old) = Dn::parse(next.dn.as_bytes())
            && let Some(first) = old.rdns.first()
        {
            for ava in first {
                let key = schema.canonical(&ava.attr);
                if let Some(a) = next.get_mut(&key) {
                    a.values
                        .retain(|v| !same_value(schema, &key, &v.bytes, &ava.value));
                }
            }
            next.attributes.retain(|a| !a.values.is_empty());
        }
        for ava in new_rdn {
            let key = schema.canonical(&ava.attr);
            match next.get_mut(&key) {
                Some(a) => {
                    if !a
                        .values
                        .iter()
                        .any(|v| same_value(schema, &key, &v.bytes, &ava.value))
                    {
                        a.values.push(Value::new(ava.value.clone()));
                    }
                }
                None => next.attributes.push(Attribute {
                    name: Arc::from(ava.attr.as_str()),
                    key: Arc::from(key.as_str()),
                    values: vec![Value::new(ava.value.clone())],
                }),
            }
        }
        next.dn = new_dn.into();
        next.ndn = new_ndn.clone().into();
        if new_ndn == ndn {
            return Ok(vec![(ndn, OverlayEntry::Present(next))]);
        }
        Ok(vec![
            (ndn, OverlayEntry::Deleted),
            (new_ndn, OverlayEntry::Present(next)),
        ])
    }

    pub(crate) async fn extended(
        &mut self,
        id: i64,
        name: Octets,
        value: Option<Octets>,
        controls: &[Control],
    ) -> Result<(), EndReason> {
        let t0 = self.env.monotonic();
        let p = Arc::clone(&self.p);
        let oid = lossy(&name);
        let mut tpl = Tpl {
            oid: oid.clone(),
            ..Tpl::default()
        };
        let spec = p.extended.iter().find(|s| s.oid == oid).cloned();
        let kind_name = match spec.as_ref().map(|s| &s.kind) {
            None => "unsupported",
            Some(ExtendedKind::StartTls) => "start_tls",
            Some(ExtendedKind::WhoAmI { .. }) => "who_am_i",
            Some(ExtendedKind::PasswordModify { .. }) => "password_modify",
            Some(ExtendedKind::Refuse { .. }) => "refused",
        };
        let echo = match &spec {
            Some(s) => s.response_name,
            None => p.encoding.echo_unknown_extended_name,
        };
        let mut resp_value: Option<Octets> = None;
        let mut start_tls = false;
        let outcome = 'o: {
            if let Some(o) = self.check_controls(id, controls, &|_| false, &mut tpl) {
                break 'o o;
            }
            let Some(spec) = &spec else {
                break 'o Outcome::ExtendedUnsupported;
            };
            if matches!(self.identity, Identity::Anonymous) && !spec.anonymous {
                break 'o Outcome::AnonymousDenied;
            }
            match &spec.kind {
                ExtendedKind::Refuse { outcome } => *outcome,
                ExtendedKind::WhoAmI {
                    template,
                    anonymous_value,
                } => {
                    let text = match &self.identity {
                        Identity::Anonymous => anonymous_value.clone(),
                        Identity::Bound { principal, dn, .. } => {
                            let dn = dn.clone().unwrap_or_default();
                            let principal = principal.clone();
                            expand_template(template, &|n| match n {
                                "dn" => Some(dn.clone()),
                                "principal" => Some(principal.clone()),
                                _ => None,
                            })
                        }
                    };
                    resp_value = Some(Octets::from(text));
                    Outcome::ExtendedSuccess
                }
                ExtendedKind::PasswordModify { accept } => {
                    let ctx = DecodeCtx::new(p.limits.decode, p.tolerance);
                    let raw = value.as_ref().map(|v| v.0.as_slice()).unwrap_or_default();
                    let Some(pm) = parse_passwd_modify(raw, &ctx) else {
                        self.anomaly(
                            AnomalyKind::BadOperation,
                            Some(id),
                            "password modify value",
                            Vec::new(),
                            raw,
                        );
                        break 'o Outcome::ProtocolError;
                    };
                    let user_text = pm
                        .user
                        .as_deref()
                        .map(lossy)
                        .or_else(|| self.identity.principal().map(str::to_owned));
                    let (username, domain) = match user_text {
                        Some(u) => {
                            let (u, d) = split_name(&u);
                            (Some(u), d)
                        }
                        None => (None, None),
                    };
                    let outcome = if *accept && self.identity.principal().is_some() {
                        Outcome::PasswordModifyAccepted
                    } else {
                        Outcome::PasswordModifyRefused
                    };
                    self.emit(LdapEvent::PasswordModify {
                        message_id: id,
                        user_identity: pm.user.map(Octets),
                        credential: CapturedCredential {
                            mechanism: "ldap-password-modify".into(),
                            username,
                            domain,
                            workstation: None,
                            secret: pm
                                .old
                                .as_deref()
                                .map(secret_of)
                                .unwrap_or(CapturedSecret::None),
                        },
                        new_password: pm.new.map(Octets),
                        outcome,
                    });
                    outcome
                }
                ExtendedKind::StartTls => {
                    if self.tls {
                        Outcome::StartTlsAlreadyActive
                    } else if self.layer_possible
                        || (!p.start_tls.allowed_after_bind
                            && !matches!(self.identity, Identity::Anonymous))
                    {
                        Outcome::UnwillingToPerform
                    } else if self.h.tls_upgrader().is_none() {
                        Outcome::StartTlsUnavailable
                    } else {
                        start_tls = true;
                        Outcome::StartTlsSuccess
                    }
                }
            }
        };
        let res = self.result(outcome, &tpl);
        self.emit(LdapEvent::Extended {
            message_id: id,
            oid: name.clone(),
            kind: kind_name.into(),
            value: if kind_name == "password_modify" {
                None
            } else {
                value
            },
            outcome,
            result_code: res.code,
        });
        self.pace(p.pacing.other, t0).await;
        let resp = ProtocolOp::ExtendedResponse {
            result: res,
            name: echo.then_some(name),
            value: resp_value,
        };
        self.send_msg(id, resp, None).await?;
        if start_tls {
            return self.start_tls(id).await;
        }
        Ok(())
    }

    /// Runs the TLS handshake after a successful StartTLS response.
    async fn start_tls(&mut self, id: i64) -> Result<(), EndReason> {
        let action = self.p.start_tls.pipelined;
        // Bytes the client sent after the request, before seeing the response.
        let mut pipelined: Vec<u8> = Vec::new();
        for inc in self.queue.drain(..) {
            match inc {
                Incoming::Msg { raw, .. }
                | Incoming::Bad { raw, .. }
                | Incoming::Unframeable { raw, .. }
                | Incoming::Wrapped { raw } => pipelined.extend_from_slice(&raw),
            }
        }
        pipelined.append(&mut self.inbuf);
        let count = pipelined.len();
        if count > 0 {
            self.anomaly(
                AnomalyKind::StartTlsPipelined,
                Some(id),
                format!("{count} bytes before the TLS handshake"),
                Vec::new(),
                &pipelined,
            );
            if action == PipelinedAction::Close {
                return Err(EndReason::StartTlsPipelined);
            }
        }
        let h = Arc::clone(&self.h);
        let Some(upgrader) = h.tls_upgrader() else {
            return Err(EndReason::TlsFailed);
        };
        let Some(io) = self.io.take() else {
            return Err(EndReason::TlsFailed);
        };
        let io: rsh_base::BoxedIo = if action == PipelinedAction::Feed && count > 0 {
            Box::new(super::PrefixedIo {
                prefix: pipelined,
                pos: 0,
                inner: io,
            })
        } else {
            io
        };
        match upgrader.upgrade(io, &self.conn).await {
            Ok((io, summary)) => {
                self.io = Some(io);
                self.tls = true;
                self.summary.tls = true;
                self.conn.tls = Some(summary.clone());
                self.emit(LdapEvent::TlsStarted {
                    message_id: id,
                    tls: summary,
                    pipelined_bytes: count,
                    pipelined: action,
                });
                Ok(())
            }
            Err(e) => {
                self.emit(LdapEvent::TlsFailed {
                    message_id: id,
                    reason: e.to_string(),
                });
                Err(EndReason::TlsFailed)
            }
        }
    }
}
