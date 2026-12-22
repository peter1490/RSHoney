//! Compare, writes (refused, or kept in the principal's private overlay), and extended
//! operations (StartTLS, who am I, password modify, refused ones).

use std::borrow::Cow;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::sync::Arc;

use rsh_base::{CapturedCredential, CapturedSecret};

use super::bind::{secret_of, split_name};
use super::{Conn, Identity, Incoming, Tpl, lossy};
use crate::ber::{DecodeCtx, Reader, Tag};
use crate::dn::{self, Ava, Dn};
use crate::eval::{AttributeOptions, EntryView, Evaluator, UnknownEval};
use crate::events::{AnomalyKind, EndReason, IdentityClass, LdapEvent, WriteEvent};
use crate::msg::{
    AddRequest, Change, CompareRequest, Control, ModifyDnRequest, ModifyRequest, PartialAttribute,
    ProtocolOp, encode_op,
};
use crate::octets::Octets;
use crate::overlay::{
    ChangeKind, ChangeNote, OverlayEntry, OverlayLimits, PrincipalView, has_children,
};
use crate::persona::{
    ControlKind, ExtendedKind, GeneratedPassword, IntermediateSpec, OperationalSource, Outcome,
    PipelinedAction, Situation, TemplateInput, WriteMode, Writer, expand_template,
};
use crate::schema::{self, OBJECT_CLASS_KEY, PasswordEncoding, Schema, Syntax};
use crate::store::{Attribute, ConstructedRule, DirectoryStore, Entry, Value};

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

/// The structural object classes of two objectClass attributes, where they differ.
fn structural_class_change(
    schema: &Schema,
    before: Option<&Attribute>,
    after: Option<&Attribute>,
) -> Option<(String, String)> {
    let name = |a: Option<&Attribute>| {
        let values: Vec<&[u8]> = a
            .map(|a| a.values.iter().map(|v| &*v.bytes).collect())
            .unwrap_or_default();
        match schema.structural_class(&values) {
            Ok(Some(c)) => Some(c.name.clone()),
            _ => None,
        }
    };
    match (name(before), name(after)) {
        (Some(a), Some(b)) if a != b => Some((a, b)),
        _ => None,
    }
}

/// Attribute description without options.
fn dn_attr_name(desc: &str) -> &str {
    desc.split(';').next().unwrap_or_default()
}

/// Whether `v` is a value of the syntax of `key`: text is not empty and is UTF-8.
fn valid_value(schema: &Schema, key: &str, v: &[u8]) -> bool {
    match schema.syntax(key) {
        Syntax::CaseIgnore | Syntax::CaseExact => !v.is_empty() && std::str::from_utf8(v).is_ok(),
        _ => schema.normalize(key, v).is_some(),
    }
}

/// What two values of `key` are compared by: the normalised form, or the bytes when the
/// value does not normalise.
fn value_key(schema: &Schema, key: &str, v: &[u8]) -> (bool, Vec<u8>) {
    match schema.normalize(key, v) {
        Some(n) => (true, n),
        None => (false, v.to_vec()),
    }
}

fn same_value(schema: &Schema, key: &str, a: &[u8], b: &[u8]) -> bool {
    value_key(schema, key, a) == value_key(schema, key, b)
}

/// Adds the values of an RDN to `e` where it does not have them: they are part of the entry
/// whether the request lists them or not (RFC 4511 §4.7 and §4.9).
fn add_naming_values(schema: &Schema, e: &mut Entry, rdn: &[Ava]) {
    for ava in rdn {
        let key = schema.canonical(&ava.attr);
        match e.get_mut(&key) {
            Some(a) => {
                if !a
                    .values
                    .iter()
                    .any(|v| same_value(schema, &key, &v.bytes, &ava.value))
                {
                    a.values.push(Value::new(ava.value.clone()));
                }
            }
            None => e.attributes.push(Attribute {
                name: Arc::from(ava.attr.as_str()),
                key: Arc::from(key.as_str()),
                values: vec![Value::new(ava.value.clone())],
            }),
        }
    }
}

/// Why a write is not carried out: the outcome, and what the persona may say instead.
struct Refusal {
    outcome: Outcome,
    situation: Option<Situation>,
    attribute: Option<String>,
    index: usize,
    class: String,
    /// The second object class of a message about two.
    other: String,
    change: &'static str,
}

impl From<Outcome> for Refusal {
    fn from(outcome: Outcome) -> Self {
        Self {
            outcome,
            situation: None,
            attribute: None,
            index: 0,
            class: String::new(),
            other: String::new(),
            change: "",
        }
    }
}

impl Refusal {
    fn new(outcome: Outcome, situation: Situation) -> Self {
        Self {
            situation: Some(situation),
            ..outcome.into()
        }
    }

    fn attribute(mut self, name: impl Into<String>) -> Self {
        self.attribute = Some(name.into());
        self
    }

    fn index(mut self, index: usize) -> Self {
        self.index = index;
        self
    }

    /// Puts what the message needs into `tpl`.
    fn apply(self, tpl: &mut Tpl) -> Outcome {
        tpl.situation = self.situation;
        if let Some(a) = self.attribute {
            tpl.attribute = a;
        }
        tpl.index = self.index;
        tpl.class = self.class;
        tpl.other = self.other;
        tpl.change = self.change;
        self.outcome
    }
}

/// The schema's name of an attribute, or the one given.
fn schema_name(schema: &Schema, desc: &str) -> String {
    schema
        .attr(desc)
        .map_or_else(|| desc.to_owned(), |d| d.name.clone())
}

/// Applies the changes of a modify request to `e`, which may not grow past `max_bytes`.
fn apply_changes(
    schema: &Schema,
    e: &mut Entry,
    changes: &[Change],
    strict: bool,
    replaced_last: bool,
    max_bytes: usize,
) -> Result<(), Refusal> {
    for ch in changes {
        let name = lossy(&ch.modification.name);
        let key = schema.canonical(&name);
        let vals: Vec<&[u8]> = ch
            .modification
            .values
            .iter()
            .map(|v| v.0.as_slice())
            .collect();
        let fresh = |vals: Vec<&[u8]>| Attribute {
            name: Arc::from(dn_attr_name(&name)),
            key: Arc::from(key.as_str()),
            values: vals.into_iter().map(|v| Value::new(v.to_vec())).collect(),
        };
        let no_values = |change: &'static str| Refusal {
            change,
            ..Refusal::new(Outcome::ProtocolError, Situation::ChangeNeedsValues)
                .attribute(schema_name(schema, &name))
        };
        match ch.operation {
            0 => {
                if vals.is_empty() {
                    return Err(no_values("add"));
                }
                match e.get_mut(&key) {
                    Some(a) => {
                        let mut present: HashSet<(bool, Vec<u8>)> = a
                            .values
                            .iter()
                            .map(|x| value_key(schema, &key, &x.bytes))
                            .collect();
                        for (i, v) in vals.into_iter().enumerate() {
                            if present.insert(value_key(schema, &key, v)) {
                                a.values.push(Value::new(v.to_vec()));
                            } else if strict {
                                return Err(Refusal {
                                    change: "add",
                                    ..Refusal::new(
                                        Outcome::AttributeOrValueExists,
                                        Situation::ValueExists,
                                    )
                                    .attribute(schema_name(schema, &name))
                                    .index(i)
                                });
                            }
                        }
                    }
                    None => e.attributes.push(fresh(vals)),
                }
            }
            1 => {
                let missing = |s: Situation| Refusal {
                    change: "delete",
                    ..Refusal::new(Outcome::NoSuchAttribute, s)
                        .attribute(schema_name(schema, &name))
                };
                let Some(pos) = e.attributes.iter().position(|a| *a.key == *key) else {
                    return Err(missing(Situation::AttributeMissing));
                };
                if vals.is_empty() {
                    e.attributes.remove(pos);
                } else {
                    let Some(a) = e.attributes.get_mut(pos) else {
                        return Err(missing(Situation::AttributeMissing));
                    };
                    // Each value named must be one the attribute has; each removes one.
                    let mut named: HashMap<(bool, Vec<u8>), usize> = HashMap::new();
                    for v in &vals {
                        let n = named.entry(value_key(schema, &key, v)).or_default();
                        *n = n.saturating_add(1);
                    }
                    a.values.retain(
                        |x| match named.get_mut(&value_key(schema, &key, &x.bytes)) {
                            Some(n) if *n > 0 => {
                                *n -= 1;
                                false
                            }
                            _ => true,
                        },
                    );
                    if named.values().any(|n| *n > 0) {
                        return Err(missing(Situation::ValueMissing));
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
                    (Some(p), false) if replaced_last => {
                        e.attributes.remove(p);
                        e.attributes.push(fresh(vals));
                    }
                    (Some(p), false) => {
                        if let Some(a) = e.attributes.get_mut(p) {
                            a.values = vals.into_iter().map(|v| Value::new(v.to_vec())).collect();
                        }
                    }
                    (None, false) => e.attributes.push(fresh(vals)),
                }
            }
            3 => {
                let [delta] = vals.as_slice() else {
                    return Err(Outcome::ProtocolError.into());
                };
                let delta = crate::schema::parse_int(delta).ok_or(Outcome::ProtocolError)?;
                let Some(a) = e.get_mut(&key) else {
                    return Err(Refusal {
                        change: "increment",
                        ..Refusal::new(Outcome::NoSuchAttribute, Situation::AttributeMissing)
                            .attribute(schema_name(schema, &name))
                    });
                };
                for v in &mut a.values {
                    let cur = crate::schema::parse_int(&v.bytes).ok_or(Outcome::ProtocolError)?;
                    let next = cur.checked_add(delta).ok_or(Outcome::ProtocolError)?;
                    *v = Value::new(next.to_string().into_bytes());
                }
            }
            _ => {
                return Err(Refusal::new(
                    Outcome::ProtocolError,
                    Situation::ModifyOperationUnknown,
                ));
            }
        }
        // Checked per change: the work of the next one depends on the size so far.
        if e.approx_bytes() > max_bytes {
            return Err(Outcome::OverlayFull.into());
        }
    }
    Ok(())
}

/// A written attribute in the directory's forms: the schema's attribute name, class names
/// for objectClass values, DNs without surrounding spaces.
fn canonical_attribute(schema: &Schema, pa: &PartialAttribute) -> PartialAttribute {
    let name = lossy(&pa.name);
    let key = schema.canonical(&name);
    let new_name = match (schema.attr(&name), name.split_once(';')) {
        (Some(d), Some((_, options))) => format!("{};{options}", d.name),
        (Some(d), None) => d.name.clone(),
        (None, _) => name.clone(),
    };
    let values = pa
        .values
        .iter()
        .map(|v| {
            if key == OBJECT_CLASS_KEY
                && let Ok(text) = std::str::from_utf8(v)
                && let Some(class) = schema.object_class(text)
            {
                return Octets::from(class.name.as_str());
            }
            if schema.syntax(&key) == Syntax::Dn
                && let Some(dn) = canonical_dn(schema, v)
            {
                return Octets::from(dn);
            }
            v.clone()
        })
        .collect();
    PartialAttribute {
        name: Octets::from(new_name),
        values,
    }
}

fn canonical_dn(schema: &Schema, dn: &[u8]) -> Option<String> {
    dn::pretty_with(dn, &|t| schema_name(schema, t)).ok()
}

/// A write request in the directory's forms.
fn canonical_request(schema: &Schema, op: &ProtocolOp) -> ProtocolOp {
    let dn = |d: &Octets| canonical_dn(schema, d).map_or_else(|| d.clone(), Octets::from);
    match op {
        ProtocolOp::AddRequest(a) => ProtocolOp::AddRequest(AddRequest {
            dn: dn(&a.dn),
            attributes: a
                .attributes
                .iter()
                .map(|x| canonical_attribute(schema, x))
                .collect(),
        }),
        ProtocolOp::ModifyRequest(m) => ProtocolOp::ModifyRequest(ModifyRequest {
            dn: m.dn.clone(),
            changes: m
                .changes
                .iter()
                .map(|c| Change {
                    operation: c.operation,
                    modification: canonical_attribute(schema, &c.modification),
                })
                .collect(),
        }),
        ProtocolOp::ModifyDnRequest(m) => ProtocolOp::ModifyDnRequest(ModifyDnRequest {
            dn: m.dn.clone(),
            new_rdn: dn(&m.new_rdn),
            delete_old_rdn: m.delete_old_rdn,
            new_superior: m.new_superior.clone(),
        }),
        other => other.clone(),
    }
}

/// What an accepted write changed, for the read controls.
#[derive(Default)]
struct Effect {
    before: Option<Entry>,
    after: Option<Entry>,
}

/// A pre-read or post-read request control.
struct ReadRequest {
    oid: String,
    attributes: Vec<Octets>,
    post: bool,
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

    /// Why the target or the new password of a password modify request is not accepted,
    /// and what the persona says about it.
    fn password_refusal(
        &self,
        pm: &PasswdModify,
        old_answered: bool,
    ) -> Option<(Outcome, Option<Situation>)> {
        let h = Arc::clone(&self.h);
        let store = h.directory();
        let schema = store.schema();
        let refuse = |outcome, situation| Some((outcome, Some(situation)));
        if pm.new.as_deref().is_some_and(<[u8]>::is_empty)
            && self.enforces(Situation::PasswordNewEmpty)
        {
            return refuse(Outcome::UnwillingToPerform, Situation::PasswordNewEmpty);
        }
        let target = match pm.user.as_deref() {
            Some(user) => match schema.normalize_dn(user) {
                Ok(ndn) => {
                    let view = self.overlay_view();
                    if Self::lookup_view(store, view.as_ref(), &ndn).is_none()
                        && self.enforces(Situation::PasswordUserMissing)
                    {
                        return refuse(Outcome::NoSuchObject, Situation::PasswordUserMissing);
                    }
                    Some(ndn)
                }
                Err(_) if self.enforces(Situation::PasswordUserInvalid) => {
                    return refuse(Outcome::InvalidDnSyntax, Situation::PasswordUserInvalid);
                }
                // Not a DN: the server's own user identifier, judged by the persona.
                Err(_) => None,
            },
            None => self.bound_ndn.clone(),
        };
        // The persona's answer to an old password comes before the question of access.
        if old_answered && pm.old.is_some() {
            return None;
        }
        let access = self.p.writes.access.as_ref()?;
        let key = schema.canonical("userPassword");
        let allowed = self.identity.principal().is_none()
            || target.is_some_and(|ndn| self.may_write(schema, &ndn, Some(&key)));
        (!allowed).then_some((access.denied, None))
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

    /// The assertion control's verdict on `entry` (`None`: no assertion or it holds).
    fn assertion_outcome(
        &self,
        controls: &[Control],
        entry: &Entry,
        id: Option<crate::store::EntryId>,
    ) -> Option<Outcome> {
        let p = Arc::clone(&self.p);
        let c = controls.iter().find(|c| {
            let oid = lossy(&c.oid);
            p.controls
                .iter()
                .any(|s| s.oid == oid && s.kind == ControlKind::Assertion)
        })?;
        let ctx = DecodeCtx::new(p.limits.decode, p.tolerance);
        let v = c.value.as_ref()?;
        let mut r = Reader::new(v, &ctx);
        let Ok(t) = r.read() else {
            return Some(Outcome::ProtocolError);
        };
        let Ok(f) = crate::filter::decode_filter(
            &r,
            &t,
            crate::filter::FilterLimits {
                max_items: ctx.limits.max_filter_items,
                max_depth: ctx.limits.max_filter_depth,
            },
        ) else {
            return Some(Outcome::ProtocolError);
        };
        let h = Arc::clone(&self.h);
        let hidden = self.hidden_keys();
        let self_only = self.self_only_keys();
        let bound = self.bound_ndn.as_deref();
        let entry_rule =
            |k: &str, e: &Entry| -> bool { self_only.contains(k) && bound != Some(&*e.ndn) };
        let view = self.overlay_view();
        let ev = Evaluator::new(
            h.directory(),
            &p.matching,
            &*hidden,
            self.env.now(),
            p.limits.max_filter_steps,
        )
        .with_entry_hidden(&entry_rule)
        .with_overlay(view.as_ref());
        match ev.eval(&f, EntryView { entry, id }) {
            Ok(crate::eval::Tri::True) => None,
            _ => Some(Outcome::AssertionFailed),
        }
    }

    /// Compare against the persona's root entry.
    fn compare_root(&self, c: &CompareRequest) -> Outcome {
        let p = Arc::clone(&self.p);
        if matches!(self.identity, Identity::Anonymous) && !p.root_dse.anonymous_readable {
            return p.access.anonymous.denied;
        }
        let h = Arc::clone(&self.h);
        let schema = h.directory().schema();
        let attr = lossy(&c.ava.attribute);
        let key = schema.canonical(&attr);
        let Some(a) = p
            .root_dse
            .attributes
            .iter()
            .find(|a| schema.canonical(&a.name) == key)
        else {
            return if schema.is_known(&attr) {
                Outcome::NoSuchAttribute
            } else {
                Outcome::UndefinedAttribute
            };
        };
        if !schema.has_equality(&key) {
            return Outcome::InappropriateMatching;
        }
        let now = self.env.now();
        if a.values
            .iter()
            .any(|v| same_value(schema, &key, &v.render(now), &c.ava.value))
        {
            Outcome::CompareTrue
        } else {
            Outcome::CompareFalse
        }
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
            &|k| matches!(k, ControlKind::ManageDsaIt | ControlKind::Assertion),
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
        if ndn.is_empty() && p.root_dse.comparable {
            return self.compare_root(c);
        }
        let view = self.overlay_view();
        let Some((e, eid)) = Self::lookup_view(store, view.as_ref(), &ndn) else {
            tpl.matched = Self::closest(store, view.as_ref(), &ndn);
            return Outcome::NoSuchObject;
        };
        if self.entry_hidden(&e, eid) {
            tpl.matched = Self::closest(store, view.as_ref(), &ndn);
            return Outcome::NoSuchObject;
        }
        if let Some(o) = self.assertion_outcome(controls, &e, eid) {
            return o;
        }
        let attr = lossy(&c.ava.attribute);
        let key = schema.canonical(&attr);
        if self.hidden_attr_on(&key, &e.ndn) {
            return Outcome::InsufficientAccess;
        }
        if schema.attr(&attr).is_some_and(|d| !d.equality) {
            return Outcome::InappropriateMatching;
        }
        if self.enforces(Situation::CompareDnAttribute)
            && store.constructed_rules().iter().any(|r| {
                matches!(r, ConstructedRule::Dn { .. }) && schema.canonical(r.attribute()) == key
            })
        {
            tpl.situation = Some(Situation::CompareDnAttribute);
            return Outcome::UnwillingToPerform;
        }
        // An assertion value that is not of the attribute's syntax, where the persona
        // distinguishes it from "not equal".
        let unknown_class = key == OBJECT_CLASS_KEY
            && schema.has_object_classes()
            && p.matching.unknown_object_class != UnknownEval::Evaluate
            && schema.class_key(&c.ava.value).is_none();
        let empty = c.ava.value.is_empty()
            && schema.syntax(&key) != Syntax::Octet
            && self.enforces(Situation::CompareValueInvalid);
        if unknown_class
            || empty
            || p.defines(Outcome::InvalidAttributeSyntax)
                && schema.normalize(&key, &c.ava.value).is_none()
        {
            tpl.situation = Some(Situation::CompareValueInvalid);
            return Outcome::InvalidAttributeSyntax;
        }
        // A tagged variant of the attribute, which holds no values.
        let tagged = p.matching.attribute_options == AttributeOptions::Distinct
            && schema::has_tagging_option(&attr);
        let none = |_: &str| false;
        let evaluator = Evaluator::new(
            store,
            &p.matching,
            &none,
            self.env.now(),
            p.limits.max_filter_steps,
        )
        .with_overlay(view.as_ref());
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
        if values.is_empty() || tagged {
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
        let mut sensitive_attributes = BTreeSet::new();
        let written = self.write_outcome(id, &op, controls, &mut tpl, &mut sensitive_attributes);
        let (outcome, reads) = match written {
            Ok(reads) => (Outcome::WriteAccepted, reads),
            Err(refusal) => (refusal.apply(&mut tpl), Vec::new()),
        };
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
            controls: controls.to_vec(),
            sensitive_attributes,
        })));
        self.pace(self.p.pacing.other, t0).await;
        let resp = match op {
            ProtocolOp::AddRequest(_) => ProtocolOp::AddResponse(res),
            ProtocolOp::ModifyRequest(_) => ProtocolOp::ModifyResponse(res),
            ProtocolOp::DelRequest(_) => ProtocolOp::DelResponse(res),
            _ => ProtocolOp::ModifyDnResponse(res),
        };
        let reads = (!reads.is_empty()).then_some(reads);
        self.send_msg(id, resp, reads).await
    }

    /// Whether `writes.access` lets the bound identity write the attribute with canonical
    /// key `attribute` (`None`: the entry itself: add, delete, rename) of the entry `ndn`.
    pub(super) fn may_write(&self, schema: &Schema, ndn: &str, attribute: Option<&str>) -> bool {
        let Some(access) = &self.p.writes.access else {
            return true;
        };
        let rule = access.rules.iter().find(|r| match attribute {
            Some(k) => {
                r.attributes.is_empty() || r.attributes.iter().any(|a| schema.canonical(a) == k)
            }
            None => r.attributes.is_empty(),
        });
        rule.is_some_and(|r| {
            r.who.iter().any(|w| match w {
                Writer::Anyone => true,
                Writer::Administrators => self.identity.class() == IdentityClass::Privileged,
                Writer::Own => self.bound_ndn.as_deref() == Some(ndn),
            })
        })
    }

    /// The outcome `writes.access` gives a refused write.
    fn denied(&self, situation: Situation) -> Refusal {
        let outcome = self
            .p
            .writes
            .access
            .as_ref()
            .map_or(Outcome::InsufficientAccess, |a| a.denied);
        Refusal::new(outcome, situation)
    }

    /// Canonical keys of the attributes the server sets itself.
    fn server_set(&self, schema: &Schema) -> HashSet<String> {
        self.p
            .writes
            .operational
            .as_ref()
            .map_or_else(HashSet::new, |o| {
                o.on_add
                    .iter()
                    .chain(&o.on_modify)
                    .map(|a| schema.canonical(&a.name))
                    .collect()
            })
    }

    /// Sets the server's own attributes on an entry being added or changed.
    fn set_operational(&self, schema: &Schema, e: &mut Entry, added: bool) {
        let Some(operational) = &self.p.writes.operational else {
            return;
        };
        let list = if added {
            &operational.on_add
        } else {
            &operational.on_modify
        };
        for a in list {
            let value = match &a.source {
                OperationalSource::Writer => match &self.identity {
                    Identity::Anonymous => None,
                    Identity::Bound { dn, principal, .. } => {
                        Some(dn.clone().unwrap_or_else(|| principal.clone()).into_bytes())
                    }
                },
                OperationalSource::StructuralClass => {
                    let classes: Vec<&[u8]> = e
                        .get(OBJECT_CLASS_KEY)
                        .map(|a| a.values.iter().map(|v| &*v.bytes).collect())
                        .unwrap_or_default();
                    match schema.structural_class(&classes) {
                        Ok(Some(c)) => Some(c.name.clone().into_bytes()),
                        _ => None,
                    }
                }
                OperationalSource::Uuid => {
                    let mut b: [u8; 16] = rsh_base::random_array(self.env.as_ref());
                    // Version 4, RFC 4122 variant.
                    b[6] = (b[6] & 0x0f) | 0x40;
                    b[8] = (b[8] & 0x3f) | 0x80;
                    let h = hex::encode(b);
                    let part = |r: std::ops::Range<usize>| h.get(r).unwrap_or_default();
                    Some(
                        format!(
                            "{}-{}-{}-{}-{}",
                            part(0..8),
                            part(8..12),
                            part(12..16),
                            part(16..20),
                            part(20..32)
                        )
                        .into_bytes(),
                    )
                }
                OperationalSource::Value { value } => Some(value.render(self.env.now())),
            };
            let key = schema.canonical(&a.name);
            e.attributes.retain(|x| *x.key != *key);
            if let Some(v) = value {
                e.attributes.push(Attribute {
                    name: Arc::from(a.name.as_str()),
                    key: Arc::from(key.as_str()),
                    values: vec![Value::new(v)],
                });
            }
        }
    }

    /// The values a request gives an attribute, where the persona checks them.
    fn check_values(&self, schema: &Schema, name: &str, values: &[Octets]) -> Result<(), Refusal> {
        let key = schema.canonical(name);
        let at = |s: Situation, outcome: Outcome, i: usize| {
            Refusal::new(outcome, s)
                .attribute(schema_name(schema, name))
                .index(i)
        };
        if key == OBJECT_CLASS_KEY
            && schema.has_object_classes()
            && self.enforces(Situation::ObjectClassUnknown)
            && let Some(i) = values.iter().position(|v| schema.class_key(v).is_none())
        {
            return Err(at(
                Situation::ObjectClassUnknown,
                Outcome::InvalidAttributeSyntax,
                i,
            ));
        }
        if self.enforces(Situation::ValueInvalid)
            && let Some(i) = values.iter().position(|v| !valid_value(schema, &key, v))
        {
            return Err(at(
                Situation::ValueInvalid,
                Outcome::InvalidAttributeSyntax,
                i,
            ));
        }
        if self.enforces(Situation::ValueRepeated) {
            let mut first: HashMap<(bool, Vec<u8>), usize> = HashMap::new();
            for (i, v) in values.iter().enumerate() {
                if let Some(&at_first) = first.get(&value_key(schema, &key, v)) {
                    return Err(at(
                        Situation::ValueRepeated,
                        Outcome::AttributeOrValueExists,
                        at_first,
                    ));
                }
                first.insert(value_key(schema, &key, v), i);
            }
        }
        Ok(())
    }

    /// The checks of a request that need no entry, made only where the persona asks.
    fn check_request(&self, schema: &Schema, op: &ProtocolOp) -> Result<(), Refusal> {
        let type_checks = |name: &str| -> Result<(), Refusal> {
            if self.enforces(Situation::AttributeUndefined) && !schema.is_known(name) {
                return Err(Refusal::new(
                    Outcome::UndefinedAttributeType,
                    Situation::AttributeUndefined,
                )
                .attribute(name));
            }
            if self.enforces(Situation::NoUserModification)
                && schema.attr(name).is_some_and(|d| d.no_user_modification)
            {
                return Err(Refusal::new(
                    Outcome::ConstraintViolation,
                    Situation::NoUserModification,
                )
                .attribute(schema_name(schema, name)));
            }
            Ok(())
        };
        match op {
            ProtocolOp::AddRequest(a) => {
                if a.attributes.is_empty() && self.enforces(Situation::AddWithoutAttributes) {
                    return Err(Refusal::new(
                        Outcome::ProtocolError,
                        Situation::AddWithoutAttributes,
                    ));
                }
                let mut seen: HashSet<String> = HashSet::new();
                for x in &a.attributes {
                    let name = lossy(&x.name);
                    type_checks(&name)?;
                    if x.values.is_empty() && self.enforces(Situation::AddAttributeWithoutValues) {
                        return Err(Refusal::new(
                            Outcome::ProtocolError,
                            Situation::AddAttributeWithoutValues,
                        ));
                    }
                    self.check_values(schema, &name, &x.values)?;
                    let mut description = schema.canonical(&name);
                    if self.p.matching.attribute_options == AttributeOptions::Distinct {
                        // A tagged variant is a description of its own.
                        let mut options: Vec<String> = name
                            .split(';')
                            .skip(1)
                            .map(str::to_ascii_lowercase)
                            .collect();
                        options.sort_unstable();
                        for option in options {
                            description.push(';');
                            description.push_str(&option);
                        }
                    }
                    if !seen.insert(description) && self.enforces(Situation::AttributeRepeated) {
                        return Err(Refusal::new(
                            Outcome::AttributeOrValueExists,
                            Situation::AttributeRepeated,
                        )
                        .attribute(schema_name(schema, &name)));
                    }
                }
            }
            ProtocolOp::ModifyRequest(m) => {
                for c in &m.changes {
                    let name = lossy(&c.modification.name);
                    if !(0..=3).contains(&c.operation)
                        && self.enforces(Situation::ModifyOperationUnknown)
                    {
                        return Err(Refusal::new(
                            Outcome::ProtocolError,
                            Situation::ModifyOperationUnknown,
                        ));
                    }
                    type_checks(&name)?;
                    if c.operation == 0
                        && c.modification.values.is_empty()
                        && self.enforces(Situation::ChangeNeedsValues)
                    {
                        return Err(Refusal {
                            change: "add",
                            ..Refusal::new(Outcome::ProtocolError, Situation::ChangeNeedsValues)
                                .attribute(schema_name(schema, &name))
                        });
                    }
                    if c.operation == 3 {
                        if self.enforces(Situation::IncrementInapplicable)
                            && schema.syntax(&name) != Syntax::Integer
                        {
                            return Err(Refusal::new(
                                Outcome::ConstraintViolation,
                                Situation::IncrementInapplicable,
                            )
                            .attribute(schema_name(schema, &name)));
                        }
                    } else if c.operation != 1 {
                        self.check_values(schema, &name, &c.modification.values)?;
                    }
                }
            }
            ProtocolOp::ModifyDnRequest(m) if self.enforces(Situation::NewRdnInvalid) => {
                let fine = Dn::parse(&m.new_rdn).is_ok_and(|d| {
                    matches!(d.rdns.as_slice(), [rdn] if rdn.iter().all(|a| schema.is_known(&a.attr)))
                });
                if !fine {
                    return Err(Refusal::new(
                        Outcome::InvalidDnSyntax,
                        Situation::NewRdnInvalid,
                    ));
                }
            }
            _ => {}
        }
        Ok(())
    }

    /// Schema checks of an entry an overlay write would produce (`requested`: canonical keys
    /// the request writes).
    fn schema_violation(
        &self,
        schema: &Schema,
        e: &Entry,
        requested: &[String],
    ) -> Option<Refusal> {
        let named = |key: &str| schema_name(schema, key);
        for k in requested {
            if schema.attr(k).is_some_and(|d| d.no_user_modification) {
                return Some(
                    Refusal::new(Outcome::ConstraintViolation, Situation::NoUserModification)
                        .attribute(named(k)),
                );
            }
        }
        if !schema.has_object_classes() {
            return None;
        }
        let own = self.server_set(schema);
        for a in &e.attributes {
            if !schema.is_known(&a.name) && !own.contains(&*a.key) {
                return Some(
                    Refusal::new(
                        Outcome::UndefinedAttributeType,
                        Situation::AttributeUndefined,
                    )
                    .attribute(&*a.name),
                );
            }
            let def = schema.attr(&a.key);
            if def.is_some_and(|d| d.single_valued) && a.values.len() > 1 {
                return Some(
                    Refusal::new(Outcome::ConstraintViolation, Situation::SingleValued)
                        .attribute(named(&a.key)),
                );
            }
            if let Some(i) = a
                .values
                .iter()
                .position(|v| schema.normalize(&a.key, &v.bytes).is_none())
            {
                return Some(
                    Refusal::new(Outcome::InvalidAttributeSyntax, Situation::ValueInvalid)
                        .attribute(named(&a.key))
                        .index(i),
                );
            }
            // The values of an attribute are a set (RFC 4512 §2.3).
            if requested.iter().any(|k| *k == *a.key) {
                let mut seen = HashSet::new();
                if let Some(i) = a
                    .values
                    .iter()
                    .position(|v| !seen.insert(value_key(schema, &a.key, &v.bytes)))
                {
                    return Some(
                        Refusal::new(Outcome::AttributeOrValueExists, Situation::ValueRepeated)
                            .attribute(named(&a.key))
                            .index(i),
                    );
                }
            }
        }
        let violation = |s: Situation| Some(Refusal::new(Outcome::ObjectClassViolation, s));
        let Some(classes) = e.get(OBJECT_CLASS_KEY) else {
            return violation(Situation::ObjectClassMissing);
        };
        let classes: Vec<&[u8]> = classes.values.iter().map(|v| &*v.bytes).collect();
        let req = schema.requirements(&classes);
        if let Some(i) = classes.iter().position(|v| schema.class_key(v).is_none()) {
            return violation(Situation::ObjectClassUnknown)
                .map(|r| r.index(i).attribute(named(OBJECT_CLASS_KEY)));
        }
        // Exactly one chain of structural classes (RFC 4512 §2.4.2).
        match schema.structural_class(&classes) {
            Ok(Some(_)) => {}
            Ok(None) => return violation(Situation::StructuralClassMissing),
            Err(()) => {
                let (first, other) = schema.structural_conflict(&classes).unwrap_or_default();
                return violation(Situation::StructuralClassConflict).map(|r| Refusal {
                    class: first.to_owned(),
                    other: other.to_owned(),
                    ..r
                });
            }
        }
        for m in &req.must {
            if e.get(m).is_none() {
                let class = schema.requiring_class(&classes, m).unwrap_or_default();
                return violation(Situation::AttributeRequired).map(|r| Refusal {
                    class: class.to_owned(),
                    ..r.attribute(named(m))
                });
            }
        }
        if !req.open {
            for a in &e.attributes {
                if !schema.is_operational(&a.key)
                    && !own.contains(&*a.key)
                    && !req.may.iter().any(|k| *k == *a.key)
                {
                    return violation(Situation::AttributeNotAllowed)
                        .map(|r| r.attribute(named(&a.key)));
                }
            }
        }
        // The RDN's values must be among the entry's.
        if let Ok(parsed) = Dn::parse(e.dn.as_bytes())
            && let Some(first) = parsed.rdns.first()
        {
            for ava in first {
                let key = schema.canonical(&ava.attr);
                let present = e.get(&key).is_some_and(|a| {
                    a.values
                        .iter()
                        .any(|v| same_value(schema, &key, &v.bytes, &ava.value))
                });
                if !present {
                    return Some(
                        Refusal::new(Outcome::NotAllowedOnRdn, Situation::NamingAttributeRemoved)
                            .attribute(named(&key)),
                    );
                }
            }
        }
        None
    }

    /// The pre-read and post-read controls of a write.
    fn read_requests(
        &mut self,
        id: i64,
        controls: &[Control],
    ) -> Result<Vec<ReadRequest>, Refusal> {
        let p = Arc::clone(&self.p);
        let mut out: Vec<ReadRequest> = Vec::new();
        for c in controls {
            let oid = lossy(&c.oid);
            let post = match p.controls.iter().find(|s| s.oid == oid).map(|s| &s.kind) {
                Some(ControlKind::PreRead) => false,
                Some(ControlKind::PostRead) => true,
                _ => continue,
            };
            let ctx = DecodeCtx::new(p.limits.decode, p.tolerance);
            let attributes = c.value.as_ref().and_then(|v| {
                let mut r = Reader::new(v, &ctx);
                let seq = r.expect(Tag::SEQUENCE, "attribute selection").ok()?;
                let mut inner = r.child(&seq).ok()?;
                let mut list = Vec::new();
                while !inner.is_empty() {
                    let t = inner.read().ok()?;
                    list.push(Octets(inner.octets(&t).ok()?));
                    if list.len() > p.limits.decode.max_attributes as usize {
                        return None;
                    }
                }
                r.is_empty().then_some(list)
            });
            let Some(attributes) = attributes else {
                self.anomaly(
                    AnomalyKind::BadOperation,
                    Some(id),
                    "read entry control value",
                    Vec::new(),
                    c.value.as_ref().map(|v| v.0.as_slice()).unwrap_or_default(),
                );
                let situation = if post {
                    Situation::PostReadInvalid
                } else {
                    Situation::PreReadInvalid
                };
                return Err(Refusal::new(Outcome::ProtocolError, situation));
            };
            // One of each kind; a repeated one changes nothing.
            if !out.iter().any(|x| x.post == post) {
                out.push(ReadRequest {
                    oid,
                    attributes,
                    post,
                });
            }
        }
        Ok(out)
    }

    /// The response control answering a pre-read or post-read: `entry` as the principal
    /// with `view` may read it.
    fn read_entry(
        &mut self,
        id: i64,
        store: &dyn DirectoryStore,
        view: Option<&PrincipalView>,
        entry: &Entry,
        request: &ReadRequest,
        disclosed: &mut BTreeSet<String>,
    ) -> Control {
        let p = Arc::clone(&self.p);
        let sel = self.selection(&request.attributes, store.schema());
        let refs = self.attr_refs(store, entry);
        let eid = store.lookup(&entry.ndn);
        let none = |_: &str| false;
        let seen = self.seeing(store, &p, &none, view);
        let (msg, revealed) = self.render(
            store,
            &entry.dn,
            &entry.ndn,
            refs,
            Some((entry, eid)),
            Some(&seen),
            &sel,
            false,
            &[],
        );
        let via = if request.post {
            "post_read"
        } else {
            "pre_read"
        };
        disclosed.extend(revealed.sensitive);
        let mut tokens = revealed.tokens;
        if let Some(t) = &entry.token {
            tokens.push((t.to_string(), None));
        }
        for (token, attribute) in tokens {
            self.summary.honeytokens.insert(token.clone());
            self.emit(LdapEvent::HoneytokenRead {
                message_id: id,
                token,
                dn: entry.dn.to_string(),
                attribute,
                via: via.into(),
            });
        }
        Control {
            oid: Octets::from(request.oid.as_str()),
            criticality: None,
            value: Some(Octets(encode_op(
                &ProtocolOp::SearchResultEntry(msg),
                &p.encoding.lengths,
            ))),
        }
    }

    /// Carries out a write; the response controls of one that succeeds.
    fn write_outcome(
        &mut self,
        id: i64,
        op: &ProtocolOp,
        controls: &[Control],
        tpl: &mut Tpl,
        disclosed: &mut BTreeSet<String>,
    ) -> Result<Vec<Control>, Refusal> {
        let adds = matches!(op, ProtocolOp::AddRequest(_));
        let deletes = matches!(op, ProtocolOp::DelRequest(_));
        if let Some(o) = self.check_controls(
            id,
            controls,
            &|k| match k {
                ControlKind::ManageDsaIt | ControlKind::Assertion => true,
                ControlKind::PreRead => !adds,
                ControlKind::PostRead => !deletes,
                _ => false,
            },
            tpl,
        ) {
            return Err(Refusal {
                situation: tpl.situation,
                ..o.into()
            });
        }
        let reads = self.read_requests(id, controls)?;
        let p = Arc::clone(&self.p);
        let h = Arc::clone(&self.h);
        let overlay = h.overlay().filter(|_| p.writes.mode == WriteMode::Overlay);
        let checks_first = p.writes.checks_before_refusal;
        let principal = self.identity.principal().map(str::to_owned);
        let store = h.directory();
        let schema = store.schema();
        let in_context = |ndn: &str| {
            store
                .naming_contexts()
                .iter()
                .any(|nc| dn::is_under(ndn, nc))
        };
        let subschema = |ndn: &str| {
            p.search
                .base_only_entries
                .iter()
                .any(|d| schema.normalize_dn(d.as_bytes()).is_ok_and(|d| d == ndn))
        };
        let target = match op {
            ProtocolOp::AddRequest(a) => &a.dn,
            ProtocolOp::DelRequest(d) => d,
            ProtocolOp::ModifyRequest(m) => &m.dn,
            ProtocolOp::ModifyDnRequest(m) => &m.dn,
            _ => return Err(Outcome::ProtocolError.into()),
        };
        // Some servers know a target they do not hold before they ask who is asking.
        if !adds
            && self.enforces(Situation::OutsideContextsWrite)
            && let Ok(ndn) = schema.normalize_dn(target)
            && !ndn.is_empty()
            && !in_context(&ndn)
            && !subschema(&ndn)
        {
            return Err(Refusal::new(
                Outcome::UnwillingToPerform,
                Situation::OutsideContextsWrite,
            ));
        }
        if !checks_first {
            if principal.is_none() {
                return Err(p.writes.anonymous.into());
            }
            if overlay.is_none() {
                return Err(Outcome::WriteRefused.into());
            }
        }
        // DN syntax, then (refuse mode with checks) the naming context and the bind.
        let Ok(ndn) = schema.normalize_dn(target) else {
            return Err(Refusal::new(Outcome::InvalidDnSyntax, Situation::DnInvalid));
        };
        if checks_first {
            if adds && !ndn.is_empty() && !in_context(&ndn) {
                return Err(Outcome::WriteOutsideNamingContexts.into());
            }
            if principal.is_none() {
                return Err(p.writes.anonymous.into());
            }
        }
        let Some(principal) = principal else {
            return Err(p.writes.anonymous.into());
        };
        // The root entry and the subschema are not entries to write.
        let special = match op {
            ProtocolOp::AddRequest(_) if ndn.is_empty() => {
                Some((Situation::AddRootDse, Outcome::EntryAlreadyExists))
            }
            ProtocolOp::DelRequest(_) if ndn.is_empty() => {
                Some((Situation::DeleteRootDse, Outcome::UnwillingToPerform))
            }
            ProtocolOp::ModifyRequest(_) if ndn.is_empty() => {
                Some((Situation::ModifyRootDse, Outcome::UnwillingToPerform))
            }
            ProtocolOp::DelRequest(_) if subschema(&ndn) => {
                Some((Situation::DeleteSubschema, Outcome::UnwillingToPerform))
            }
            ProtocolOp::ModifyRequest(_) if subschema(&ndn) => {
                Some((Situation::ModifySubschema, Outcome::UnwillingToPerform))
            }
            _ => None,
        };
        if let Some((s, o)) = special
            && self.enforces(s)
        {
            return Err(Refusal::new(o, s));
        }
        self.check_request(schema, op)?;
        let canonical;
        let op = if p.writes.canonical_forms {
            canonical = canonical_request(schema, op);
            &canonical
        } else {
            op
        };
        // Refusal after the existence checks (refuse mode with checks).
        let refusal = overlay.is_none().then_some(match op {
            ProtocolOp::AddRequest(_) => Outcome::AddRefused,
            ProtocolOp::DelRequest(_) => Outcome::DeleteRefused,
            ProtocolOp::ModifyRequest(_) => Outcome::ModifyRefused,
            _ => Outcome::ModifyDnRefused,
        });
        let view = self.current_view();
        let view = view.as_ref();
        let limits = OverlayLimits {
            max_entries_per_principal: p.writes.max_entries_per_principal,
            max_bytes_per_principal: p.writes.max_bytes_per_principal,
            max_principals: p.writes.max_principals,
        };
        let checks = p.writes.schema_checks;
        let mut effect = Effect::default();
        let (batch, note): (Vec<(String, OverlayEntry)>, ChangeNote) = match op {
            ProtocolOp::AddRequest(a) => {
                if !in_context(&ndn) || store.naming_contexts().contains(&ndn) {
                    tpl.matched = Self::closest(store, view, &ndn);
                    return Err(if in_context(&ndn) {
                        Outcome::EntryAlreadyExists
                    } else {
                        Outcome::NoSuchObject
                    }
                    .into());
                }
                let exists = Self::lookup_view(store, view, &ndn).is_some();
                let (_, parent) = dn::split_first(&ndn);
                if !exists && Self::lookup_view(store, view, parent).is_none() {
                    tpl.matched = Self::closest(store, view, &ndn);
                    return Err(Outcome::NoSuchObject.into());
                }
                if !self.may_write(schema, &ndn, None) {
                    return Err(self.denied(Situation::AddDenied));
                }
                if exists {
                    return Err(Outcome::EntryAlreadyExists.into());
                }
                if let Some(o) = refusal {
                    return Err(o.into());
                }
                let mut entry = Entry {
                    dn: lossy(&a.dn).into(),
                    ndn: ndn.clone().into(),
                    attributes: attributes_from(schema, &a.attributes),
                    token: None,
                };
                if let Ok(parsed) = Dn::parse(&a.dn)
                    && let Some(first) = parsed.rdns.first()
                {
                    add_naming_values(schema, &mut entry, first);
                }
                if checks {
                    let requested: Vec<String> = a
                        .attributes
                        .iter()
                        .map(|x| schema.canonical(&lossy(&x.name)))
                        .collect();
                    if let Some(refusal) = self.schema_violation(schema, &entry, &requested) {
                        return Err(refusal);
                    }
                }
                self.set_operational(schema, &mut entry, true);
                effect.after = Some(entry.clone());
                let note = ChangeNote {
                    kind: ChangeKind::Add,
                    ndn: ndn.clone(),
                    entry: entry.clone(),
                    previous_dn: None,
                };
                (vec![(ndn, OverlayEntry::Present(entry))], note)
            }
            ProtocolOp::DelRequest(_) => {
                let Some((e, eid)) = Self::lookup_view(store, view, &ndn) else {
                    tpl.matched = Self::closest(store, view, &ndn);
                    return Err(Outcome::NoSuchObject.into());
                };
                if self.entry_hidden(&e, eid) {
                    tpl.matched = Self::closest(store, view, &ndn);
                    return Err(Outcome::NoSuchObject.into());
                }
                if let Some(o) = self.assertion_outcome(controls, &e, eid) {
                    return Err(o.into());
                }
                if let Some(o) = refusal {
                    return Err(o.into());
                }
                if !self.may_write(schema, &ndn, None) {
                    return Err(self.denied(Situation::DeleteDenied));
                }
                if has_children(store, view, &ndn) {
                    return Err(Refusal::new(
                        Outcome::NotAllowedOnNonLeaf,
                        Situation::NotLeaf,
                    ));
                }
                effect.before = Some(e.clone().into_owned());
                let note = ChangeNote {
                    kind: ChangeKind::Delete,
                    ndn: ndn.clone(),
                    entry: e.into_owned(),
                    previous_dn: None,
                };
                (vec![(ndn, OverlayEntry::Deleted)], note)
            }
            ProtocolOp::ModifyRequest(m) => {
                let Some((e, eid)) = Self::lookup_view(store, view, &ndn) else {
                    tpl.matched = Self::closest(store, view, &ndn);
                    return Err(Outcome::NoSuchObject.into());
                };
                if self.entry_hidden(&e, eid) {
                    tpl.matched = Self::closest(store, view, &ndn);
                    return Err(Outcome::NoSuchObject.into());
                }
                if let Some(o) = self.assertion_outcome(controls, &e, eid) {
                    return Err(o.into());
                }
                if let Some(o) = refusal {
                    return Err(o.into());
                }
                if (m.changes.is_empty() && !self.may_write(schema, &ndn, None))
                    || m.changes.iter().any(|c| {
                        let key = schema.canonical(&lossy(&c.modification.name));
                        !self.may_write(schema, &ndn, Some(&key))
                    })
                {
                    return Err(self.denied(Situation::ModifyDenied));
                }
                effect.before = Some(e.clone().into_owned());
                let before = e.get(OBJECT_CLASS_KEY).cloned();
                let mut next = e.into_owned();
                apply_changes(
                    schema,
                    &mut next,
                    &m.changes,
                    checks,
                    p.writes.replaced_attribute_last,
                    p.writes.max_bytes_per_principal,
                )?;
                if checks {
                    if let Some((class, other)) =
                        structural_class_change(schema, before.as_ref(), next.get(OBJECT_CLASS_KEY))
                    {
                        return Err(Refusal {
                            class,
                            other,
                            ..Refusal::new(
                                Outcome::ObjectClassModsProhibited,
                                Situation::StructuralClassChange,
                            )
                        });
                    }
                    let requested: Vec<String> = m
                        .changes
                        .iter()
                        .map(|c| schema.canonical(&lossy(&c.modification.name)))
                        .collect();
                    if let Some(refusal) = self.schema_violation(schema, &next, &requested) {
                        return Err(refusal);
                    }
                }
                self.set_operational(schema, &mut next, false);
                effect.after = Some(next.clone());
                let note = ChangeNote {
                    kind: ChangeKind::Modify,
                    ndn: ndn.clone(),
                    entry: next.clone(),
                    previous_dn: None,
                };
                (vec![(ndn, OverlayEntry::Present(next))], note)
            }
            ProtocolOp::ModifyDnRequest(m) => {
                let (batch, note, before) = self.rename(store, view, m, controls, refusal, tpl)?;
                effect.before = Some(before);
                effect.after = Some(note.entry.clone());
                (batch, note)
            }
            _ => return Err(Outcome::ProtocolError.into()),
        };
        let Some(overlay) = overlay else {
            return Err(Outcome::WriteRefused.into());
        };
        let mut responses = Vec::new();
        if let Some(entry) = &effect.before {
            for r in reads.iter().filter(|r| !r.post) {
                responses.push(self.read_entry(id, store, view, entry, r, disclosed));
            }
        }
        if overlay
            .put_noted(&principal, batch, limits, vec![note])
            .is_err()
        {
            self.anomaly(
                AnomalyKind::Other,
                Some(id),
                "write overlay full",
                Vec::new(),
                &[],
            );
            return Err(Outcome::OverlayFull.into());
        }
        if let Some(entry) = &effect.after {
            let written = self.current_view();
            for r in reads.iter().filter(|r| r.post) {
                responses.push(self.read_entry(id, store, written.as_ref(), entry, r, disclosed));
            }
        }
        Ok(responses)
    }

    /// Entries under `ndn` as the principal sees them (stored ones not deleted, overlay
    /// versions, added ones), at most `max`; `None` beyond.
    fn descendants(
        &self,
        store: &dyn DirectoryStore,
        view: Option<&PrincipalView>,
        ndn: &str,
        max: usize,
    ) -> Option<Vec<Entry>> {
        let mut out: Vec<Entry> = Vec::new();
        if let Some(id) = store.lookup(ndn) {
            let mut ids = Vec::new();
            store.subtree(id, &mut ids);
            for i in ids {
                if i == id {
                    continue;
                }
                let Some(e) = store.entry(i) else { continue };
                let e = match view.and_then(|v| v.get(&e.ndn)) {
                    Some(OverlayEntry::Deleted) => continue,
                    Some(OverlayEntry::Present(x)) => x.clone(),
                    None => e.clone(),
                };
                out.push(e);
                if out.len() > max {
                    return None;
                }
            }
        }
        if let Some(v) = view {
            for (k, st) in &v.entries {
                if let OverlayEntry::Present(e) = st
                    && store.lookup(k).is_none()
                    && k != ndn
                    && dn::is_under(k, ndn)
                {
                    out.push(e.clone());
                    if out.len() > max {
                        return None;
                    }
                }
            }
        }
        Some(out)
    }

    #[allow(clippy::type_complexity)]
    fn rename(
        &self,
        store: &dyn DirectoryStore,
        view: Option<&PrincipalView>,
        m: &ModifyDnRequest,
        controls: &[Control],
        refusal: Option<Outcome>,
        tpl: &mut Tpl,
    ) -> Result<(Vec<(String, OverlayEntry)>, ChangeNote, Entry), Refusal> {
        let schema = store.schema();
        let p = Arc::clone(&self.p);
        let ndn = schema
            .normalize_dn(&m.dn)
            .map_err(|_| Outcome::InvalidDnSyntax)?;
        let Some((e, eid)) = Self::lookup_view(store, view, &ndn) else {
            tpl.matched = Self::closest(store, view, &ndn);
            return Err(Outcome::NoSuchObject.into());
        };
        if self.entry_hidden(&e, eid) {
            tpl.matched = Self::closest(store, view, &ndn);
            return Err(Outcome::NoSuchObject.into());
        }
        if let Some(o) = self.assertion_outcome(controls, &e, eid) {
            return Err(o.into());
        }
        if let Some(o) = refusal {
            return Err(o.into());
        }
        if !self.may_write(schema, &ndn, None) {
            return Err(self.denied(Situation::RenameDenied));
        }
        let context = |ndn: &str| {
            store
                .naming_contexts()
                .iter()
                .any(|nc| dn::is_under(ndn, nc))
        };
        if self.enforces(Situation::RenameAcrossServers)
            && (store.naming_contexts().contains(&ndn)
                || m.new_superior
                    .as_ref()
                    .and_then(|s| schema.normalize_dn(s).ok())
                    .is_some_and(|s| !context(&s)))
        {
            return Err(Refusal::new(
                Outcome::UnwillingToPerform,
                Situation::RenameAcrossServers,
            ));
        }
        let subtree = if has_children(store, view, &ndn) {
            if !p.writes.rename_subtrees {
                return Err(Refusal::new(
                    Outcome::NotAllowedOnNonLeaf,
                    Situation::NotLeaf,
                ));
            }
            let max = p.writes.max_entries_per_principal as usize;
            self.descendants(store, view, &ndn, max)
                .ok_or(Outcome::OverlayFull)?
        } else {
            Vec::new()
        };
        let rdn = Dn::parse(&m.new_rdn).map_err(|_| Outcome::InvalidDnSyntax)?;
        let [new_rdn] = rdn.rdns.as_slice() else {
            return Err(Outcome::InvalidDnSyntax.into());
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
                        return Err(Refusal::new(
                            Outcome::NoSuchObject,
                            Situation::NewSuperiorMissing,
                        ));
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
            return Err(Outcome::UnwillingToPerform.into());
        }
        if new_ndn != ndn && dn::is_under(&new_ndn, &ndn) {
            // Moving an entry under itself.
            return Err(Refusal::new(
                Outcome::UnwillingToPerform,
                Situation::RenameBelowItself,
            ));
        }
        if new_ndn != ndn && Self::lookup_view(store, view, &new_ndn).is_some() {
            return Err(Outcome::EntryAlreadyExists.into());
        }
        let before = e.clone().into_owned();
        let old_dn = e.dn.to_string();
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
        add_naming_values(schema, &mut next, new_rdn);
        let new_dn = match p.writes.canonical_forms {
            true => canonical_dn(schema, new_dn.as_bytes()).unwrap_or(new_dn),
            false => new_dn,
        };
        next.dn = new_dn.clone().into();
        next.ndn = new_ndn.clone().into();
        if p.writes.schema_checks {
            let requested: Vec<String> =
                new_rdn.iter().map(|a| schema.canonical(&a.attr)).collect();
            if let Some(refusal) = self.schema_violation(schema, &next, &requested) {
                return Err(refusal);
            }
        }
        self.set_operational(schema, &mut next, false);
        let note = ChangeNote {
            kind: ChangeKind::ModifyDn,
            ndn: new_ndn.clone(),
            entry: next.clone(),
            previous_dn: Some(old_dn.clone()),
        };
        // A rename that changes only the spelling keeps the normalised DN.
        let mut batch = Vec::new();
        if new_ndn != ndn {
            batch.push((ndn.clone(), OverlayEntry::Deleted));
        }
        batch.push((new_ndn.clone(), OverlayEntry::Present(next)));
        // Descendants keep their relative names under the new DN.
        let base_rdns = Dn::parse(old_dn.as_bytes()).map_or(0, |d| d.rdns.len());
        for mut d in subtree {
            let depth = Dn::parse(d.dn.as_bytes()).map_or(0, |x| x.rdns.len());
            let rel = depth.saturating_sub(base_rdns);
            let mut rest: &str = &d.dn;
            let mut parts: Vec<&str> = Vec::new();
            for _ in 0..rel {
                let (first, tail) = dn::split_first(rest);
                parts.push(first.trim());
                rest = tail;
            }
            let moved = format!("{},{}", parts.join(","), new_dn);
            let moved_ndn = schema
                .normalize_dn(moved.as_bytes())
                .map_err(|_| Outcome::InvalidDnSyntax)?;
            let old_ndn = d.ndn.to_string();
            d.dn = moved.into();
            d.ndn = moved_ndn.clone().into();
            if old_ndn != moved_ndn {
                batch.push((old_ndn, OverlayEntry::Deleted));
            }
            batch.push((moved_ndn, OverlayEntry::Present(d)));
        }
        Ok((batch, note, before))
    }

    /// A password generated for a password-modify request (RFC 3062 genPasswd).
    fn generate_password(&self, g: &GeneratedPassword) -> String {
        let alphabet: Vec<char> = g.alphabet.chars().collect();
        let n = alphabet.len();
        let mut out = String::new();
        if n == 0 {
            return out;
        }
        // Rejection sampling keeps the choice uniform.
        let limit = 256 - (256 % n);
        let mut produced = 0usize;
        let mut guard = 0usize;
        while produced < usize::from(g.length) && guard < 64 {
            guard += 1;
            let mut buf = [0u8; 64];
            self.env.fill_random(&mut buf);
            for b in buf {
                if produced >= usize::from(g.length) {
                    break;
                }
                if usize::from(b) < limit
                    && let Some(c) = alphabet.get(usize::from(b) % n)
                {
                    out.push(*c);
                    produced += 1;
                }
            }
        }
        out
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
            Some(ExtendedKind::Cancel) => "cancel",
            Some(ExtendedKind::Static { .. }) => "static",
        };
        let echo = match &spec {
            Some(s) => s.response_name,
            None => p.encoding.echo_unknown_extended_name,
        };
        let mut resp_value: Option<Octets> = None;
        let mut start_tls = false;
        let mut cancelled: Option<i64> = None;
        let mut intermediates: Vec<IntermediateSpec> = Vec::new();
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
            if spec.reject_value && value.is_some() {
                break 'o Outcome::ExtendedValueUnexpected;
            }
            if spec.require_value && value.is_none() {
                break 'o Outcome::ExtendedValueMissing;
            }
            match &spec.kind {
                ExtendedKind::Refuse { outcome } => *outcome,
                ExtendedKind::Static {
                    outcome,
                    value: v,
                    intermediates: list,
                } => {
                    let env = Arc::clone(&self.env);
                    let mut random = |b: &mut [u8]| env.fill_random(b);
                    let mut counter = self.template_counter;
                    let req = value.as_ref().map(|x| x.0.as_slice()).unwrap_or_default();
                    resp_value = v.as_ref().map(|t| {
                        Octets(t.encode(&mut TemplateInput {
                            random: &mut random,
                            counter: &mut counter,
                            request_value: req,
                        }))
                    });
                    self.template_counter = counter;
                    intermediates = list.clone();
                    *outcome
                }
                ExtendedKind::Cancel => {
                    let ctx = DecodeCtx::new(p.limits.decode, p.tolerance);
                    let Some(v) = &value else {
                        break 'o Outcome::CancelMissingId;
                    };
                    let Some(target) = super::persist::parse_cancel(v, &ctx) else {
                        tpl.situation = Some(Situation::CancelValueInvalid);
                        self.anomaly(
                            AnomalyKind::BadOperation,
                            Some(id),
                            "cancel value",
                            Vec::new(),
                            v,
                        );
                        break 'o Outcome::ProtocolError;
                    };
                    if self.persist.iter().any(|x| x.message_id == target) {
                        cancelled = Some(target);
                        Outcome::CancelSuccess
                    } else {
                        Outcome::CancelNoSuchOperation
                    }
                }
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
                ExtendedKind::PasswordModify {
                    accept,
                    generate,
                    other_users,
                    with_old_password,
                } => {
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
                    let h = Arc::clone(&self.h);
                    let other = pm.user.as_deref().is_some_and(|u| {
                        h.directory().schema().normalize_dn(u).ok() != self.bound_ndn
                    });
                    let mut generated: Option<String> = None;
                    let refused = self.password_refusal(&pm, with_old_password.is_some());
                    if let Some((_, situation)) = refused {
                        tpl.situation = situation;
                    }
                    let outcome = match (other_users, with_old_password) {
                        _ if refused.is_some() => refused.map_or(Outcome::ProtocolError, |r| r.0),
                        (Some(o), _) if other => *o,
                        (_, Some(o)) if pm.old.is_some() => *o,
                        _ if *accept && self.identity.principal().is_some() => {
                            if pm.new.is_none()
                                && let Some(g) = generate
                            {
                                let pw = self.generate_password(g);
                                let inner = crate::ber::tlv(
                                    Tag::ctx(0, false),
                                    pw.as_bytes(),
                                    crate::ber::LengthForm::Minimal,
                                );
                                resp_value = Some(Octets(crate::ber::tlv(
                                    Tag::SEQUENCE,
                                    &inner,
                                    crate::ber::LengthForm::Minimal,
                                )));
                                generated = Some(pw);
                            }
                            Outcome::PasswordModifyAccepted
                        }
                        _ => Outcome::PasswordModifyRefused,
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
                        new_password: pm.new.map(Octets).or(generated.map(Octets::from)),
                        outcome,
                    });
                    outcome
                }
                ExtendedKind::StartTls => {
                    if self.tls {
                        Outcome::StartTlsAlreadyActive
                    } else if self.layer.is_some()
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
                value.clone()
            },
            outcome,
            result_code: res.code,
        });
        self.pace(p.pacing.other, t0).await;
        if let Some(target) = cancelled {
            self.end_persistent(target, Some(Outcome::Canceled)).await?;
        }
        if !intermediates.is_empty() {
            let env = Arc::clone(&self.env);
            let req = value.as_ref().map(|x| x.0.clone()).unwrap_or_default();
            for i in &intermediates {
                let mut random = |b: &mut [u8]| env.fill_random(b);
                let mut counter = self.template_counter;
                let v = i.value.as_ref().map(|t| {
                    Octets(t.encode(&mut TemplateInput {
                        random: &mut random,
                        counter: &mut counter,
                        request_value: &req,
                    }))
                });
                self.template_counter = counter;
                self.send_msg(
                    id,
                    ProtocolOp::IntermediateResponse {
                        name: i.name.as_deref().map(Octets::from),
                        value: v,
                    },
                    None,
                )
                .await?;
            }
        }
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
                if self.p.start_tls.resets_identity {
                    self.identity = Identity::Anonymous;
                    self.bound_ndn = None;
                }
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
