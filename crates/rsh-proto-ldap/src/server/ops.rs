//! Compare, writes (refused, or kept in the principal's private overlay), and extended
//! operations (StartTLS, who am I, password modify, refused ones).

use std::borrow::Cow;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::sync::Arc;

use base64::Engine as _;
use rsh_base::{AuthDecision, CapturedCredential, CapturedSecret};

use super::bind::{secret_of, split_name};
use super::checks::{Checked, Failed, RequestChange};
use super::objects::{mark_origin, put};
use super::record::{Holds, PASSWD_MODIFY_OID};
use super::search::{AssertionFault, parse_assertion};
use super::{Conn, Identity, Tpl, lossy};
use crate::ber::{DecodeCtx, Reader, Tag};
use crate::dn::{self, Ava};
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
    ControlKind, ControlOp, Diagnostic, DnEscapes, ExtendedKind, ExtendedSpec, GeneratedPassword,
    IntermediateSpec, OperationalSource, Outcome, PipelinedAction, Situation, StoredPassword,
    TemplateInput, Visibility, WriteMode, WriteRule, Writer, expand_template,
};
use crate::schema::{
    DescriptionKind, OBJECT_CLASS_KEY, PasswordEncoding, Schema, Syntax, ValueForm,
};
use crate::secrets;
use sha1::{Digest as _, Sha1};

use crate::store::{Attribute, ConstructedRule, DirectoryStore, Entry, Value};

/// The key of a description in a write: tagged variants apart where the persona keeps them so.
fn write_key(schema: &Schema, desc: &str, distinct: bool) -> String {
    if distinct {
        schema.variant_key(desc)
    } else {
        schema.canonical(desc)
    }
}

/// The type of `name` followed by the options of `key`.
fn described(name: &str, key: &str) -> String {
    let options = key.find(';').and_then(|i| key.get(i..)).unwrap_or_default();
    format!("{}{options}", dn_attr_name(name))
}

/// How a diagnostic names a description: the schema's name of the type and, where variants
/// are apart, their options.
fn label(schema: &Schema, desc: &str, distinct: bool) -> String {
    let named = schema_name(schema, desc);
    if distinct {
        described(&named, &schema.variant_key(desc))
    } else {
        named
    }
}

/// Builds the attributes of an entry from request attributes, merging repeated names.
fn attributes_from(schema: &Schema, list: &[PartialAttribute], distinct: bool) -> Vec<Attribute> {
    let mut out: Vec<Attribute> = Vec::new();
    for pa in list {
        let name = lossy(&pa.name);
        let key = write_key(schema, &name, distinct);
        let values = pa.values.iter().map(|v| Value::new(v.0.clone()));
        match out.iter_mut().find(|a| *a.key == *key) {
            Some(a) => a.values.extend(values),
            None => out.push(Attribute {
                name: Arc::from(described(&name, &key).as_str()),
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
        Syntax::CaseIgnore | Syntax::CaseExact => {
            !v.is_empty() && std::str::from_utf8(v).is_ok() && schema.well_formed(key, v)
        }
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
pub(super) struct Refusal {
    outcome: Outcome,
    situation: Option<Situation>,
    attribute: Option<String>,
    index: usize,
    class: Box<str>,
    /// The second object class of a message about two.
    other: Box<str>,
    change: &'static str,
    value: Box<str>,
    /// What the rule that refused says in place of the outcome.
    rule: Option<Box<Diagnostic>>,
}

impl From<Outcome> for Refusal {
    fn from(outcome: Outcome) -> Self {
        Self {
            outcome,
            situation: None,
            attribute: None,
            index: 0,
            class: Box::default(),
            other: Box::default(),
            change: "",
            value: Box::default(),
            rule: None,
        }
    }
}

impl Refusal {
    /// A refusal worded by a persona rule.
    pub(super) fn worded(outcome: Outcome, rule: &Diagnostic) -> Self {
        Self {
            rule: Some(Box::new(rule.clone())),
            ..outcome.into()
        }
    }

    pub(super) fn new(outcome: Outcome, situation: Situation) -> Self {
        Self {
            situation: Some(situation),
            ..outcome.into()
        }
    }

    pub(super) fn attribute(mut self, name: impl Into<String>) -> Self {
        self.attribute = Some(name.into());
        self
    }

    pub(super) fn class_name(mut self, class: impl Into<String>) -> Self {
        self.class = class.into().into_boxed_str();
        self
    }

    pub(super) fn other(mut self, other: impl Into<String>) -> Self {
        self.other = other.into().into_boxed_str();
        self
    }

    pub(super) fn value(mut self, value: impl Into<String>) -> Self {
        self.value = value.into().into_boxed_str();
        self
    }

    fn index(mut self, index: usize) -> Self {
        self.index = index;
        self
    }

    /// Puts what the message needs into `tpl`.
    fn apply(self, tpl: &mut Tpl) -> Outcome {
        tpl.situation = self.situation;
        if self.rule.is_some() {
            tpl.fault = self.rule;
        }
        if let Some(a) = self.attribute {
            tpl.attribute = a;
        }
        tpl.index = self.index;
        tpl.class = self.class.into();
        tpl.other = self.other.into();
        tpl.change = self.change;
        tpl.value = self.value.into();
        self.outcome
    }
}

/// Most children counted for the answer about an entry that is not a leaf.
const MAX_COUNTED_CHILDREN: usize = 4096;

impl From<Failed<'_>> for Refusal {
    fn from(f: Failed<'_>) -> Self {
        let mut refusal = Refusal::from(Outcome::ConstraintViolation)
            .attribute(f.attribute)
            .value(f.value)
            .other(f.other);
        refusal.rule = Some(Box::new(Diagnostic {
            code: Some(f.check.code),
            message: f.check.message.clone(),
            ..Diagnostic::default()
        }));
        refusal
    }
}

/// The schema's name of an attribute, or the one given.
fn schema_name(schema: &Schema, desc: &str) -> String {
    schema
        .attr(desc)
        .map_or_else(|| desc.to_owned(), |d| d.name.clone())
}

/// How the changes of a modify request apply.
#[derive(Clone, Copy)]
struct ChangeRules {
    /// The persona's write checks are made.
    strict: bool,
    /// The permissive modify control.
    permissive: bool,
    /// Deleting what is not there succeeds.
    deletes_missing: bool,
    replaced_last: bool,
    /// The entry may not grow past this.
    max_bytes: usize,
    /// Tagged variants are attributes of their own.
    distinct: bool,
}

/// Most values of the entry the changes of one write may read again (a delete or an
/// increment reads the values of its attribute, and a security descriptor written over one
/// held counts one for each 32 bytes of it). A request past it is refused: its work would
/// grow with the number of changes times the number of values, and the sender chooses both.
const MAX_VALUES_READ_AGAIN: usize = 1 << 19;

/// The most filter steps of the assertion control of a write or compare: it is judged on one
/// entry inside the operation, with nothing to give way at. Past it the assertion does not
/// hold.
const MAX_ASSERTION_STEPS: u64 = 65_536;

/// Applies the changes of a modify request to `e`.
fn apply_changes(
    schema: &Schema,
    e: &mut Entry,
    changes: &[Change],
    rules: ChangeRules,
) -> Result<(), Refusal> {
    let ChangeRules {
        strict,
        permissive,
        deletes_missing,
        replaced_last,
        max_bytes,
        distinct,
    } = rules;
    // What the values of an attribute compare by, kept from one add to the next.
    let mut held: HashMap<String, HashSet<(bool, Vec<u8>)>> = HashMap::new();
    // `e.approx_bytes()`, kept up to date by what each change takes and gives.
    let mut size = e.approx_bytes();
    let mut read_again = 0usize;
    for ch in changes {
        let name = lossy(&ch.modification.name);
        let key = write_key(schema, &name, distinct);
        let vals: Vec<&[u8]> = ch
            .modification
            .values
            .iter()
            .map(|v| v.0.as_slice())
            .collect();
        let fresh = |vals: Vec<&[u8]>| Attribute {
            name: Arc::from(described(&name, &key).as_str()),
            key: Arc::from(key.as_str()),
            values: vals.into_iter().map(|v| Value::new(v.to_vec())).collect(),
        };
        let no_values = |change: &'static str| Refusal {
            change,
            ..Refusal::new(Outcome::ProtocolError, Situation::ChangeNeedsValues)
                .attribute(label(schema, &name, distinct))
        };
        match ch.operation {
            0 => {
                if vals.is_empty() {
                    return Err(no_values("add"));
                }
                match e.get_mut(&key) {
                    Some(a) => {
                        if !held.contains_key(&key) {
                            read_again = read_again.saturating_add(a.values.len());
                            let keys = a.values.iter();
                            let keys = keys.map(|x| value_key(schema, &key, &x.bytes));
                            held.insert(key.clone(), keys.collect());
                        }
                        let present = held.entry(key.clone()).or_default();
                        for (i, v) in vals.into_iter().enumerate() {
                            if present.insert(value_key(schema, &key, v)) {
                                size = size.saturating_add(v.len() + 32);
                                a.values.push(Value::new(v.to_vec()));
                            } else if strict && !permissive {
                                return Err(Refusal {
                                    change: "add",
                                    ..Refusal::new(
                                        Outcome::AttributeOrValueExists,
                                        Situation::ValueExists,
                                    )
                                    .attribute(label(schema, &name, distinct))
                                    .index(i)
                                });
                            }
                        }
                    }
                    None => {
                        let a = fresh(vals);
                        size = size.saturating_add(a.approx_bytes());
                        e.attributes.push(a);
                    }
                }
            }
            1 => {
                held.remove(&key);
                let missing = |s: Situation| Refusal {
                    change: "delete",
                    ..Refusal::new(Outcome::NoSuchAttribute, s)
                        .attribute(label(schema, &name, distinct))
                };
                let Some(pos) = e.attributes.iter().position(|a| *a.key == *key) else {
                    if permissive || deletes_missing {
                        continue;
                    }
                    return Err(missing(Situation::AttributeMissing));
                };
                if vals.is_empty() {
                    let gone = e.attributes.remove(pos);
                    size = size.saturating_sub(gone.approx_bytes());
                } else {
                    let Some(a) = e.attributes.get_mut(pos) else {
                        return Err(missing(Situation::AttributeMissing));
                    };
                    read_again = read_again.saturating_add(a.values.len());
                    size = size.saturating_sub(a.approx_bytes());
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
                    if named.values().any(|n| *n > 0) && !deletes_missing {
                        return Err(missing(if permissive {
                            Situation::PermissiveValueMissing
                        } else {
                            Situation::ValueMissing
                        }));
                    }
                    if a.values.is_empty() {
                        e.attributes.remove(pos);
                    } else {
                        size = size.saturating_add(a.approx_bytes());
                    }
                }
            }
            2 => {
                held.remove(&key);
                let pos = e.attributes.iter().position(|a| *a.key == *key);
                match (pos, vals.is_empty()) {
                    (Some(p), true) => {
                        let gone = e.attributes.remove(p);
                        size = size.saturating_sub(gone.approx_bytes());
                    }
                    (None, true) => {}
                    (Some(p), false) if replaced_last => {
                        let gone = e.attributes.remove(p);
                        let a = fresh(vals);
                        size = size.saturating_sub(gone.approx_bytes());
                        size = size.saturating_add(a.approx_bytes());
                        e.attributes.push(a);
                    }
                    (Some(p), false) => {
                        if let Some(a) = e.attributes.get_mut(p) {
                            size = size.saturating_sub(a.approx_bytes());
                            a.values = vals.into_iter().map(|v| Value::new(v.to_vec())).collect();
                            size = size.saturating_add(a.approx_bytes());
                        }
                    }
                    (None, false) => {
                        let a = fresh(vals);
                        size = size.saturating_add(a.approx_bytes());
                        e.attributes.push(a);
                    }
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
                            .attribute(label(schema, &name, distinct))
                    });
                };
                held.remove(&key);
                read_again = read_again.saturating_add(a.values.len());
                size = size.saturating_sub(a.approx_bytes());
                for v in &mut a.values {
                    let cur = crate::schema::parse_int(&v.bytes).ok_or(Outcome::ProtocolError)?;
                    let next = cur.checked_add(delta).ok_or(Outcome::ProtocolError)?;
                    *v = Value::new(next.to_string().into_bytes());
                }
                size = size.saturating_add(a.approx_bytes());
            }
            _ => {
                return Err(Refusal::new(
                    Outcome::ProtocolError,
                    Situation::ModifyOperationUnknown,
                ));
            }
        }
        // Checked per change: the work of the next one depends on the size so far.
        if size > max_bytes || read_again > MAX_VALUES_READ_AGAIN {
            return Err(Outcome::OverlayFull.into());
        }
    }
    debug_assert_eq!(size, e.approx_bytes());
    Ok(())
}

/// A written attribute in the directory's forms: the schema's attribute name, class names
/// for objectClass values, DNs without surrounding spaces.
fn canonical_attribute(
    schema: &Schema,
    pa: &PartialAttribute,
    capitals: bool,
    escapes: Option<&DnEscapes>,
) -> PartialAttribute {
    let name = lossy(&pa.name);
    let key = schema.canonical(&name);
    // Options are kept lower-cased, once each and in order.
    let new_name = match (schema.attr(&name), name.split_once(';')) {
        (Some(d), Some((_, options))) => {
            let mut options: Vec<String> = options
                .split(';')
                .filter(|o| !o.is_empty())
                .map(str::to_ascii_lowercase)
                .collect();
            options.sort_unstable();
            options.dedup();
            options.iter().fold(d.name.clone(), |n, o| n + ";" + o)
        }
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
                && let Some(dn) = canonical_dn(schema, v, capitals, escapes)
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

pub(super) fn canonical_dn(
    schema: &Schema,
    dn: &[u8],
    capitals: bool,
    escapes: Option<&DnEscapes>,
) -> Option<String> {
    let parsed = schema.parse_dn(dn).ok()?;
    let name = |t: &str| {
        let name = schema_name(schema, t);
        if capitals {
            name.to_ascii_uppercase()
        } else {
            name
        }
    };
    Some(dn::write_back(&parsed, &name, escapes))
}

/// A write request in the directory's forms.
fn canonical_request(
    schema: &Schema,
    op: &ProtocolOp,
    capitals: bool,
    escapes: Option<&DnEscapes>,
) -> ProtocolOp {
    let dn = |d: &Octets| {
        canonical_dn(schema, d, capitals, escapes).map_or_else(|| d.clone(), Octets::from)
    };
    match op {
        ProtocolOp::AddRequest(a) => ProtocolOp::AddRequest(AddRequest {
            dn: dn(&a.dn),
            attributes: a
                .attributes
                .iter()
                .map(|x| canonical_attribute(schema, x, capitals, escapes))
                .collect(),
        }),
        ProtocolOp::ModifyRequest(m) => ProtocolOp::ModifyRequest(ModifyRequest {
            dn: m.dn.clone(),
            changes: m
                .changes
                .iter()
                .map(|c| Change {
                    operation: c.operation,
                    modification: canonical_attribute(schema, &c.modification, capitals, escapes),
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

/// How the value of `description` is read as a password, when it holds one.
fn password_encoding(schema: &Schema, description: &str) -> Option<PasswordEncoding> {
    schema.attr(description).and_then(|d| d.password)
}

/// The credential of a password modify: the old password, when it was sent.
fn password_credential(
    username: Option<String>,
    domain: Option<String>,
    old: Option<&[u8]>,
) -> CapturedCredential {
    CapturedCredential {
        mechanism: "ldap-password-modify".into(),
        username,
        domain,
        workstation: None,
        secret: old.map(secret_of).unwrap_or(CapturedSecret::None),
    }
}

fn extended_kind_name(spec: Option<&ExtendedSpec>) -> &'static str {
    match spec.map(|s| &s.kind) {
        None => "unsupported",
        Some(ExtendedKind::StartTls) => "start_tls",
        Some(ExtendedKind::WhoAmI { .. }) => "who_am_i",
        Some(ExtendedKind::PasswordModify { .. }) => "password_modify",
        Some(ExtendedKind::Refuse { .. }) => "refused",
        Some(ExtendedKind::Cancel) => "cancel",
        Some(ExtendedKind::Static { .. }) => "static",
    }
}

/// What a write asks for.
struct WriteFacts {
    name: &'static str,
    dn: Octets,
    /// Modify operation code (`-1` for adds) and attribute.
    changes: Vec<(i64, PartialAttribute)>,
    new_rdn: Option<Octets>,
    new_superior: Option<Octets>,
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
    pub(super) fn current_view(&self) -> Option<PrincipalView> {
        let key = self.overlay_key()?;
        let h = Arc::clone(&self.h);
        Some(h.overlay()?.view(&key))
    }

    /// Whether the authentication policy accepts the old password of a password change
    /// for its target, as it would a simple bind.
    async fn old_password_verified(&mut self, pm: &PasswdModify, target: Option<&str>) -> bool {
        let (Some(old), Some(target)) = (pm.old.as_deref(), target) else {
            return false;
        };
        if old.is_empty() {
            return false;
        }
        let (username, domain) = split_name(target);
        let cred = CapturedCredential {
            mechanism: "simple-bind".into(),
            username: Some(username),
            domain,
            workstation: None,
            secret: secret_of(old),
        };
        let view = self.bind_view();
        let decision = self
            .password_decision(target.as_bytes(), old, &cred, view.as_ref())
            .await;
        matches!(decision, AuthDecision::Accept { .. })
    }

    /// `writes.objects.password_change`: a modify that only deletes a password and adds
    /// another, asked by anyone who knows the old one. `Ok`: the change is allowed (the
    /// entry's normalised DN). `None`: not such a change.
    async fn password_change(&mut self, m: &ModifyRequest) -> Option<Result<String, Refusal>> {
        let p = Arc::clone(&self.p);
        let rule = p.writes.objects.as_ref()?.password_change.as_ref()?;
        if p.writes.mode != WriteMode::Overlay {
            return None;
        }
        self.identity.principal()?;
        let h = Arc::clone(&self.h);
        let store = h.directory();
        let schema = store.schema();
        let [first, second] = m.changes.as_slice() else {
            return None;
        };
        let (delete, add) = match (first.operation, second.operation) {
            (1, 0) => (first, second),
            (0, 1) => (second, first),
            _ => return None,
        };
        let key = schema.canonical(&rule.attribute);
        let encoding = password_encoding(schema, &rule.attribute)?;
        let password = |c: &Change| {
            if schema.canonical(&lossy(&c.modification.name)) != key {
                return None;
            }
            let [value] = c.modification.values.as_slice() else {
                return None;
            };
            match secrets::decode_password(encoding, &value.0) {
                CapturedSecret::Plaintext { password } => Some(password.into_bytes()),
                CapturedSecret::PlaintextBytes { password } => Some(password),
                _ => None,
            }
        };
        let (old, new) = (password(delete)?, password(add)?);
        let ndn = schema.normalize_dn(&m.dn).ok()?;
        let view = self.bind_view();
        let (entry, eid) = Self::lookup_view(store, view.as_ref(), &ndn)?;
        if self.entry_hidden(&entry, eid) {
            return None;
        }
        let entry = entry.into_owned();
        // The current password, not the one a change just replaced.
        let written = h
            .overlay()
            .and_then(|o| o.password(&self.password_key(), &ndn))
            .filter(|w| w.only);
        let right = match written {
            Some(w) => w.values.contains(&crate::overlay::password_digest(&old)),
            None => {
                let pm = PasswdModify {
                    old: Some(old.clone()),
                    ..PasswdModify::default()
                };
                self.old_password_verified(&pm, Some(&entry.dn)).await
            }
        };
        if !right {
            return Some(Err(Refusal::worded(
                Outcome::ConstraintViolation,
                &rule.wrong_old,
            )));
        }
        let number = |e: &Entry, name: &str| {
            e.get(&schema.canonical(name))
                .and_then(|a| a.values.first())
                .and_then(|v| crate::schema::parse_int(&v.bytes))
        };
        let minimum = store
            .naming_contexts()
            .iter()
            .find(|nc| dn::is_under(&ndn, nc))
            .and_then(|nc| Self::lookup_view(store, view.as_ref(), nc))
            .and_then(|(root, _)| number(&root, &rule.minimum_age))
            .map_or(0, i128::saturating_neg);
        let now = i128::from(crate::values::filetime(self.env.now()));
        if number(&entry, &rule.set_time)
            .is_some_and(|set| set != 0 && now.saturating_sub(set) < minimum)
        {
            return Some(Err(Refusal::worded(
                Outcome::ConstraintViolation,
                &rule.too_young,
            )));
        }
        if old == new {
            return Some(Err(Refusal::worded(
                Outcome::ConstraintViolation,
                &rule.reused,
            )));
        }
        Some(Ok(ndn))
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
        self.emit_compare(id, c, outcome, res.code);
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
    ) -> Option<(Outcome, Option<Situation>)> {
        let p = Arc::clone(&self.p);
        let c = controls.iter().find(|c| {
            let oid = lossy(&c.oid);
            p.controls
                .iter()
                .any(|s| s.oid == oid && s.kind == ControlKind::Assertion)
        })?;
        let ctx = DecodeCtx::new(p.limits.decode, p.tolerance);
        let f = match parse_assertion(c.value.as_ref().map(|v| v.0.as_slice()), &ctx) {
            Ok(f) => f,
            Err(AssertionFault::Undecodable) => return Some((Outcome::ProtocolError, None)),
            Err(AssertionFault::Missing(s)) => return Some((Outcome::ProtocolError, Some(s))),
            Err(AssertionFault::Read(f)) => {
                return Some((Outcome::ProtocolError, Situation::of_fault(f)));
            }
        };
        let h = Arc::clone(&self.h);
        let hidden = self.hidden_keys();
        let entry_rule = self.entry_rule();
        let absent_rule = self.absent_rule();
        let view = self.overlay_view();
        // This runs inside the operation, with nothing to give way at.
        let ev = Evaluator::new(
            h.directory(),
            &p.matching,
            &*hidden,
            self.env.now(),
            p.limits.max_filter_steps.min(MAX_ASSERTION_STEPS),
        )
        .with_entry_hidden(&*entry_rule)
        .with_entry_absent(&*absent_rule)
        .with_overlay(view.as_ref());
        match ev.eval(&f, EntryView { entry, id }) {
            Ok(crate::eval::Tri::True) => None,
            _ => Some((Outcome::AssertionFailed, None)),
        }
    }

    /// Whether the request carries a no-operation control the persona answers.
    fn no_operation(&self, controls: &[Control]) -> bool {
        self.enforces(Situation::NoOperation)
            && controls.iter().any(|c| {
                let oid = lossy(&c.oid);
                self.p
                    .controls
                    .iter()
                    .any(|s| s.oid == oid && s.kind == ControlKind::NoOperation)
            })
    }

    /// What is wrong with a compare's assertion itself: its description or its value.
    fn assertion_fault(&mut self, c: &CompareRequest, tpl: &mut Tpl) -> Option<Outcome> {
        let h = Arc::clone(&self.h);
        let p = Arc::clone(&self.p);
        let schema = h.directory().schema();
        let attr = lossy(&c.ava.attribute);
        let distinct = p.matching.attribute_options == AttributeOptions::Distinct;
        let key = write_key(schema, &attr, distinct);
        // A description that is not one, or with an option the server does not know.
        if attr.is_empty() && self.enforces(Situation::FilterAttributeEmpty) {
            tpl.situation = Some(Situation::FilterAttributeEmpty);
            return Some(Outcome::UndefinedAttribute);
        }
        if self.enforces(Situation::FilterAttributeInvalid)
            && !attr
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-;.".contains(&b))
        {
            tpl.situation = Some(Situation::FilterAttributeInvalid);
            return Some(Outcome::UndefinedAttribute);
        }
        if p.matching.attribute_options == AttributeOptions::Distinct
            && let Some(known) = &p.matching.known_options
            && schema.description_kind(&attr, known) == DescriptionKind::Unrecognised
        {
            return Some(Outcome::UndefinedAttribute);
        }
        if p.matching.compare_assertion_first && !schema.is_known(&attr) {
            return Some(Outcome::UndefinedAttribute);
        }
        if schema.attr(&attr).is_some_and(|d| !d.equality) {
            return Some(Outcome::InappropriateMatching);
        }
        // An assertion value that is not of the attribute's syntax, where the persona
        // distinguishes it from "not equal".
        let unknown_class = key == OBJECT_CLASS_KEY
            && schema.has_object_classes()
            && p.matching.unknown_object_class != UnknownEval::Evaluate
            && schema.class_key(&c.ava.value).is_none();
        // The empty value is one of a DN, of an IA5 string and of octets.
        let may_be_empty = matches!(schema.syntax(&key), Syntax::Octet)
            || p.matching.compare_assertion_first
                && (schema.syntax(&key) == Syntax::Dn
                    || schema
                        .attr(&key)
                        .is_some_and(|a| a.value_form == Some(ValueForm::Ia5)));
        let empty = c.ava.value.is_empty()
            && !may_be_empty
            && self.enforces(Situation::CompareValueInvalid);
        if unknown_class
            || empty
            || p.defines(Outcome::InvalidAttributeSyntax)
                && schema.normalize(&key, &c.ava.value).is_none()
        {
            tpl.situation = Some(Situation::CompareValueInvalid);
            return Some(Outcome::InvalidAttributeSyntax);
        }
        None
    }

    /// Compare against the persona's root entry.
    fn compare_root(&self, c: &CompareRequest) -> Outcome {
        let p = Arc::clone(&self.p);
        if matches!(self.identity, Identity::Anonymous) && !p.root_dse.anonymous_readable {
            return p.access.anonymous.denied;
        }
        if p.root_dse.compare_always_true {
            return Outcome::CompareTrue;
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
        if let Some(o) = self.check_controls(id, controls, ControlOp::Compare, tpl) {
            return o;
        }
        let policy = self.class_policy();
        // A root entry whose compare is always true answers those who may read it, whether
        // or not they may compare anything else.
        let root = &self.p.root_dse;
        let open_root = c.dn.is_empty() && root.comparable && root.compare_always_true;
        if !policy.compare && !open_root {
            return policy.denied;
        }
        let h = Arc::clone(&self.h);
        let p = Arc::clone(&self.p);
        let store = h.directory();
        let schema = store.schema();
        let Ok(ndn) = schema.normalize_dn(&c.dn) else {
            return Outcome::InvalidDnSyntax;
        };
        // Some servers judge the assertion before they look for the entry.
        if p.matching.compare_assertion_first
            && let Some(o) = self.assertion_fault(c, tpl)
        {
            return o;
        }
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
        if let Some((o, situation)) = self.assertion_outcome(controls, &e, eid) {
            tpl.situation = situation;
            return o;
        }
        let attr = lossy(&c.ava.attribute);
        let distinct = p.matching.attribute_options == AttributeOptions::Distinct;
        let key = write_key(schema, &attr, distinct);
        if !p.matching.compare_assertion_first
            && let Some(o) = self.assertion_fault(c, tpl)
        {
            return o;
        }
        let kind = key.split(';').next().unwrap_or_default();
        if p.access.never_returned_compare_false && self.cp.never.contains(kind) {
            return Outcome::CompareFalse;
        }
        if self.hidden_attr_on(&key, &e.ndn) || self.is_bare(&e) {
            return Outcome::InsufficientAccess;
        }
        if self.enforces(Situation::CompareDnAttribute)
            && store.constructed_rules().iter().any(|r| {
                matches!(r, ConstructedRule::Dn { .. }) && schema.canonical(r.attribute()) == key
            })
        {
            tpl.situation = Some(Situation::CompareDnAttribute);
            return Outcome::UnwillingToPerform;
        }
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

    /// Takes the passwords an add or a modify carries out of its changes, one credential
    /// event each.
    fn take_written_passwords(
        &mut self,
        id: i64,
        dn: &Octets,
        changes: &mut [(i64, PartialAttribute)],
    ) {
        let h = Arc::clone(&self.h);
        let schema = h.directory().schema();
        for (operation, attribute) in changes {
            // Modify operation 1 deletes the values it names.
            let mechanism = if *operation == 1 {
                "ldap-password-delete"
            } else {
                "ldap-password-write"
            };
            for v in &mut attribute.values {
                if let Some(secret) = secrets::take(schema, &attribute.name.0, v) {
                    self.keep_password(id, dn, &attribute.name, mechanism, secret);
                }
            }
        }
    }

    /// Counts a write, captures the passwords it carries and returns what it asks for
    /// (`None`: not a write).
    fn write_facts(&mut self, id: i64, op: &ProtocolOp) -> Option<WriteFacts> {
        let (name, dn, changes, new_rdn, new_superior) = match op {
            ProtocolOp::AddRequest(a) => (
                "add",
                a.dn.clone(),
                a.attributes.iter().map(|x| (-1, x.clone())).collect(),
                None,
                None,
            ),
            ProtocolOp::ModifyRequest(m) => (
                "modify",
                m.dn.clone(),
                m.changes
                    .iter()
                    .map(|c| (c.operation, c.modification.clone()))
                    .collect(),
                None,
                None,
            ),
            ProtocolOp::DelRequest(d) => ("delete", d.clone(), Vec::new(), None, None),
            ProtocolOp::ModifyDnRequest(m) => (
                "modify_dn",
                m.dn.clone(),
                Vec::new(),
                Some(m.new_rdn.clone()),
                m.new_superior.clone(),
            ),
            _ => return None,
        };
        self.summary.writes = self.summary.writes.saturating_add(1);
        let mut facts = WriteFacts {
            name,
            dn,
            changes,
            new_rdn,
            new_superior,
        };
        self.take_written_passwords(id, &facts.dn, &mut facts.changes);
        Some(facts)
    }

    /// Keeps the passwords an accepted add or modify wrote, for its author's next bind.
    fn remember_written(&self, op: &ProtocolOp, dn: &Octets) {
        let h = Arc::clone(&self.h);
        let schema = h.directory().schema();
        let attributes: Vec<(i64, &PartialAttribute)> = match op {
            ProtocolOp::AddRequest(a) => a.attributes.iter().map(|x| (-1, x)).collect(),
            ProtocolOp::ModifyRequest(m) => m
                .changes
                .iter()
                .map(|c| (c.operation, &c.modification))
                .collect(),
            ProtocolOp::DelRequest(d) => {
                if let (Some(o), Ok(ndn)) = (h.overlay(), schema.normalize_dn(d)) {
                    o.remove_account(&self.password_key(), &ndn);
                }
                return;
            }
            // A rename moves them as it is made (see `write`).
            ProtocolOp::ModifyDnRequest(_) => return,
            _ => return,
        };
        // Deleting a password beside the new one replaces it, as a password change does.
        // Where the persona says which attributes set the password, the others are only
        // attributes; and of several values written at once the last counts.
        let sets = self
            .p
            .writes
            .objects
            .as_ref()
            .and_then(|o| o.password_time.as_ref());
        let is_password = |pa: &PartialAttribute| {
            password_encoding(schema, &lossy(&pa.name)).is_some()
                && (sets.is_none() || self.is_password(schema, &lossy(&pa.name)))
        };
        let deleted = attributes.iter().any(|(o, a)| *o == 1 && is_password(a));
        let mut values = Vec::new();
        let mut replaced = deleted;
        for (operation, attribute) in &attributes {
            let Some(encoding) = password_encoding(schema, &lossy(&attribute.name)) else {
                continue;
            };
            if !is_password(attribute) || !matches!(operation, -1 | 0 | 2) {
                continue;
            }
            replaced |= matches!(operation, -1 | 2);
            let skipped = match sets {
                Some(_) => attribute.values.len().saturating_sub(1),
                None => 0,
            };
            values.extend(
                attribute
                    .values
                    .iter()
                    .skip(skipped)
                    .filter_map(|v| match secrets::decode_password(encoding, v) {
                        CapturedSecret::Plaintext { password } => Some(password.into_bytes()),
                        CapturedSecret::PlaintextBytes { password } => Some(password),
                        _ => None,
                    })
                    // A stored hash (`{SSHA}…`) does not say which password it is.
                    .filter(|p| !p.starts_with(b"{")),
            );
        }
        if let Ok(ndn) = schema.normalize_dn(dn) {
            self.remember_password(&ndn, values, replaced);
        }
    }

    /// Writes `password` to the entry `ndn` as `to` says, hashed, as a modify by the bound
    /// identity would: refused where such a modify is.
    fn store_password(&mut self, id: i64, ndn: &str, password: &[u8], to: &StoredPassword) {
        let mut salt = vec![0u8; usize::from(to.salt_bytes)];
        self.env.fill_random(&mut salt);
        let mut hashed = Sha1::new();
        hashed.update(password);
        hashed.update(&salt);
        let mut digest = hashed.finalize().to_vec();
        digest.extend_from_slice(&salt);
        let value = format!(
            "{{SSHA}}{}",
            base64::engine::general_purpose::STANDARD.encode(digest)
        );
        let op = ProtocolOp::ModifyRequest(ModifyRequest {
            dn: Octets(ndn.as_bytes().to_vec()),
            changes: vec![Change {
                operation: 2,
                modification: PartialAttribute {
                    name: Octets(to.attribute.as_bytes().to_vec()),
                    values: vec![Octets(value.into_bytes())],
                },
            }],
        });
        let mut tpl = Tpl::default();
        let _ = self.write_outcome(id, &op, &[], &mut tpl, &mut BTreeSet::new());
    }

    /// Keeps a password written to the entry `ndn` (see [`Conn::password_decision`]).
    fn remember_password(&self, ndn: &str, values: Vec<Vec<u8>>, replaced: bool) {
        let h = Arc::clone(&self.h);
        let Some(overlay) = h.overlay() else {
            return;
        };
        if values.is_empty() {
            return;
        }
        let principal = (self.bound_ndn.as_deref() == Some(ndn))
            .then(|| self.identity.principal().map(str::to_owned))
            .flatten();
        overlay.set_password(
            &self.password_key(),
            ndn,
            values,
            replaced,
            principal,
            self.env.now(),
        );
    }

    /// Records a write that meets a reaction instead of being performed.
    pub(super) fn record_write(
        &mut self,
        id: i64,
        op: &ProtocolOp,
        controls: &[Control],
        outcome: Outcome,
    ) {
        let Some(facts) = self.write_facts(id, op) else {
            return;
        };
        let result_code = self.result(outcome, &Tpl::default()).code;
        let mut controls = controls.to_vec();
        self.take_control_passwords(id, &facts.dn, &mut controls);
        self.emit(LdapEvent::Write(Box::new(WriteEvent {
            message_id: id,
            op: facts.name.to_owned(),
            dn: facts.dn,
            changes: facts.changes,
            new_rdn: facts.new_rdn,
            new_superior: facts.new_superior,
            accepted: false,
            outcome,
            result_code,
            principal: self.identity.principal().map(str::to_owned),
            controls,
            sensitive_attributes: BTreeSet::new(),
        })));
    }

    /// Records a password modify that was not looked at: refused early, or unreadable.
    fn record_password_modify(&mut self, id: i64, value: &Octets, outcome: Outcome) {
        let ctx = DecodeCtx::new(self.p.limits.decode, self.p.tolerance);
        let Some(pm) = parse_passwd_modify(&value.0, &ctx) else {
            self.anomaly(
                AnomalyKind::BadOperation,
                Some(id),
                format!("password modify value ({} bytes withheld)", value.0.len()),
                Vec::new(),
                &[],
            );
            let cap = self.p.limits.max_event_bytes;
            let bytes = value.0.get(..value.0.len().min(cap)).unwrap_or_default();
            self.emit(LdapEvent::PasswordModify {
                message_id: id,
                user_identity: None,
                credential: CapturedCredential {
                    mechanism: "ldap-password-modify".into(),
                    username: None,
                    domain: None,
                    workstation: None,
                    secret: CapturedSecret::PlaintextBytes {
                        password: bytes.to_vec(),
                    },
                },
                new_password: None,
                outcome,
            });
            return;
        };
        let (username, domain) = self.password_user(&pm);
        let new_password = self.take_new_password(id, pm.user.as_deref(), pm.new.as_deref());
        self.emit(LdapEvent::PasswordModify {
            message_id: id,
            user_identity: pm.user.map(Octets),
            credential: password_credential(username, domain, pm.old.as_deref()),
            new_password,
            outcome,
        });
    }

    /// The new password a client sends with a password modify goes into a credential event
    /// of its own; what is returned stands for it in the operation's event.
    fn take_new_password(
        &mut self,
        id: i64,
        user: Option<&[u8]>,
        new: Option<&[u8]>,
    ) -> Option<Octets> {
        let new = new?;
        if !new.is_empty() {
            let dn = user
                .map(<[u8]>::to_vec)
                .or_else(|| self.bound_ndn.clone().map(String::into_bytes))
                .unwrap_or_default();
            let attribute = Octets::from("userPassword");
            let secret = secrets::decode_password(PasswordEncoding::Plain, new);
            self.keep_password(id, &Octets(dn), &attribute, "ldap-password-write", secret);
        }
        Some(Octets(vec![b'*'; new.len()]))
    }

    /// Whose password a password modify changes: the identity it names, else the bound
    /// one.
    fn password_user(&self, pm: &PasswdModify) -> (Option<String>, Option<String>) {
        let user = pm
            .user
            .as_deref()
            .map(lossy)
            .or_else(|| self.identity.principal().map(str::to_owned));
        match user {
            Some(u) => {
                let (u, d) = split_name(&u);
                (Some(u), d)
            }
            None => (None, None),
        }
    }

    /// Records an extended operation that meets a reaction instead of being performed.
    pub(super) fn record_extended(
        &mut self,
        id: i64,
        name: Octets,
        value: Option<Octets>,
        outcome: Outcome,
    ) {
        let oid = lossy(&name);
        let spec = self.p.extended.iter().find(|s| s.oid == oid);
        let kind = extended_kind_name(spec);
        let password = kind == "password_modify" || oid == PASSWD_MODIFY_OID;
        if password && let Some(v) = &value {
            self.record_password_modify(id, v, outcome);
        }
        let result_code = self.result(outcome, &Tpl::default()).code;
        self.emit(LdapEvent::Extended {
            message_id: id,
            oid: name,
            kind: kind.into(),
            value: if password { None } else { value },
            outcome,
            result_code,
        });
    }

    pub(crate) async fn write(
        &mut self,
        id: i64,
        op: ProtocolOp,
        controls: &[Control],
    ) -> Result<(), EndReason> {
        let t0 = self.env.monotonic();
        let Some(WriteFacts {
            name,
            dn: dn_bytes,
            changes,
            new_rdn,
            new_superior,
        }) = self.write_facts(id, &op)
        else {
            return Ok(());
        };
        let mut tpl = Tpl {
            dn: lossy(&dn_bytes),
            op: name.to_owned(),
            ..Tpl::default()
        };
        let mut sensitive_attributes = BTreeSet::new();
        let change = match &op {
            ProtocolOp::ModifyRequest(m) => self.password_change(m).await,
            _ => None,
        };
        let written = match change {
            Some(Err(refusal)) => Err(refusal),
            change => {
                self.password_change = change.and_then(Result::ok);
                let done =
                    self.write_outcome(id, &op, controls, &mut tpl, &mut sensitive_attributes);
                self.password_change = None;
                done
            }
        };
        let (outcome, reads) = match written {
            Ok(reads) => (Outcome::WriteAccepted, reads),
            Err(refusal) => (refusal.apply(&mut tpl), Vec::new()),
        };
        if outcome == Outcome::WriteAccepted {
            self.remember_written(&op, &dn_bytes);
        }
        let res = self.result(outcome, &tpl);
        let mut recorded = controls.to_vec();
        self.take_control_passwords(id, &dn_bytes, &mut recorded);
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
            controls: recorded,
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
        if self.p.writes.access.is_none() {
            return true;
        }
        self.write_rule(schema, attribute).is_some_and(|r| {
            r.who.iter().any(|w| match w {
                Writer::Anyone => true,
                Writer::Administrators => self.identity.class() == IdentityClass::Privileged,
                Writer::Own => self.bound_ndn.as_deref() == Some(ndn),
            })
        })
    }

    /// The descriptor writes among `changes`: refused as the server refuses them, or what
    /// the entry holds afterwards.
    fn descriptor_write(
        &self,
        schema: &Schema,
        e: &Entry,
        given: Option<&Entry>,
        changes: &[Change],
        privileged: bool,
    ) -> Result<Option<(String, Vec<u8>)>, Refusal> {
        let Some(d) = self
            .p
            .writes
            .objects
            .as_ref()
            .and_then(|o| o.descriptor.as_ref())
        else {
            return Ok(None);
        };
        let key = schema.canonical(&d.attribute);
        let flags = self.operation.sd_flags;
        let value_of = |e: &Entry| {
            e.get(&key)
                .and_then(|a| a.values.first())
                .map(|v| v.bytes.to_vec())
        };
        let mut held = value_of(e);
        let given = given.and_then(value_of);
        let mut after = None;
        let mut read_again = 0usize;
        for c in changes
            .iter()
            .filter(|c| schema.canonical(&lossy(&c.modification.name)) == key)
        {
            let refuse = |say: &Diagnostic| {
                Err(Refusal::worded(Outcome::ConstraintViolation, say).attribute(&d.attribute))
            };
            let value = match (c.operation, c.modification.values.as_slice()) {
                (1, _) => return refuse(&d.deleted),
                (2, []) => return refuse(&d.cleared),
                (0 | 2, [_, _, ..]) => return refuse(&d.added),
                (0, [_]) if held.is_some() => return refuse(&d.added),
                (0 | 2, [value]) => &value.0,
                _ => continue,
            };
            if value.is_empty() {
                return refuse(&d.empty);
            }
            if !crate::sd::is_descriptor(value) {
                return refuse(match flags {
                    Some(_) => &d.malformed_with_flags,
                    None => &d.malformed,
                });
            }
            // Without a control, or with none of the parts named, all of them are written.
            let parts = flags.filter(|f| f & 0xF != 0).unwrap_or(0xF);
            if !privileged {
                return refuse(if parts & 1 != 0 {
                    &d.owner_denied
                } else {
                    &d.denied
                });
            }
            // The one held is taken apart again for every change.
            read_again = read_again.saturating_add(held.as_ref().map_or(0, |h| h.len() / 32));
            if read_again > MAX_VALUES_READ_AGAIN {
                return Err(Outcome::OverlayFull.into());
            }
            held = crate::sd::written(held.as_deref(), given.as_deref(), value, parts);
            let Some(now) = held.clone() else {
                return refuse(&d.malformed);
            };
            after = Some((d.attribute.clone(), now));
        }
        Ok(after)
    }

    /// The first rule of `writes.access` about `attribute`.
    fn write_rule(&self, schema: &Schema, attribute: Option<&str>) -> Option<&WriteRule> {
        self.p
            .writes
            .access
            .as_ref()?
            .rules
            .iter()
            .find(|r| match attribute {
                Some(k) => {
                    r.attributes.is_empty() || r.attributes.iter().any(|a| schema.canonical(a) == k)
                }
                None => r.attributes.is_empty(),
            })
    }

    /// The first value of `attribute` of the entry the identity is bound as.
    fn bound_value(&self, attribute: &str) -> Option<String> {
        let h = Arc::clone(&self.h);
        let store = h.directory();
        let view = self.bind_view();
        let (entry, _) = Self::lookup_view(store, view.as_ref(), self.bound_ndn.as_deref()?)?;
        let key = store.schema().canonical(attribute);
        let value = entry.get(&key)?.values.first()?;
        Some(lossy(&value.bytes))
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
            // Under relax rules an add keeps what the client sent.
            if added && self.relaxed() && e.get(&key).is_some() {
                continue;
            }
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

    /// The values a request gives an attribute, where the persona checks them. `change`
    /// is what the request does with them, for the message.
    fn check_values(
        &self,
        schema: &Schema,
        name: &str,
        values: &[Octets],
        change: &'static str,
    ) -> Result<(), Refusal> {
        let key = schema.canonical(name);
        let distinct = self.p.matching.attribute_options == AttributeOptions::Distinct;
        let at = |s: Situation, outcome: Outcome, i: usize| {
            let mut refusal = Refusal::new(outcome, s)
                .attribute(label(schema, name, distinct))
                .value(values.get(i).map(|v| lossy(v)).unwrap_or_default())
                .index(i);
            refusal.change = change;
            refusal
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
        if values.len() > 1
            && !self.is_password(schema, name)
            && self.enforces(Situation::SingleValued)
            && schema.attr(&key).is_some_and(|d| d.single_valued)
        {
            return Err(at(Situation::SingleValued, Outcome::ConstraintViolation, 0));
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

    /// Whether the request may send attributes users cannot modify (relax rules).
    fn relaxed(&self) -> bool {
        self.operation.relax && self.identity.class() == IdentityClass::Privileged
    }

    /// The checks of a request that need no entry, made only where the persona asks.
    /// `syntax_only` leaves out those that follow from what the server lets users write.
    fn check_request(
        &self,
        schema: &Schema,
        op: &ProtocolOp,
        syntax_only: bool,
    ) -> Result<(), Refusal> {
        let distinct = self.p.matching.attribute_options == AttributeOptions::Distinct;
        let type_checks = |name: &str| -> Result<(), Refusal> {
            if self.enforces(Situation::AttributeUndefined) && !schema.is_known(name) {
                return Err(Refusal::new(
                    Outcome::UndefinedAttributeType,
                    Situation::AttributeUndefined,
                )
                .attribute(name));
            }
            if distinct
                && let Some(known) = &self.p.matching.known_options
                && schema.description_kind(name, known) == DescriptionKind::Unrecognised
            {
                let binary = name
                    .split(';')
                    .skip(1)
                    .any(|o| o.eq_ignore_ascii_case("binary"));
                let situation = if binary {
                    Situation::BinaryOptionUnsupported
                } else {
                    Situation::AttributeOptionUnknown
                };
                if self.enforces(situation) {
                    return Err(
                        Refusal::new(Outcome::UndefinedAttributeType, situation).attribute(name)
                    );
                }
            }
            if !syntax_only
                && self.enforces(Situation::NoUserModification)
                && !self.relaxed()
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
                        )
                        .attribute(schema_name(schema, &name)));
                    }
                    self.check_values(schema, &name, &x.values, "ADD object")?;
                    let description = write_key(schema, &name, distinct);
                    if !seen.insert(description) && self.enforces(Situation::AttributeRepeated) {
                        return Err(Refusal::new(
                            Outcome::AttributeOrValueExists,
                            Situation::AttributeRepeated,
                        )
                        .attribute(label(schema, &name, distinct)));
                    }
                }
                if !syntax_only
                    && (schema.has_object_classes() || self.makes_objects())
                    && self.enforces(Situation::ObjectClassMissing)
                    && !a
                        .attributes
                        .iter()
                        .any(|x| schema.canonical(&lossy(&x.name)) == OBJECT_CLASS_KEY)
                {
                    return Err(Refusal::new(
                        Outcome::ObjectClassViolation,
                        Situation::ObjectClassMissing,
                    ));
                }
            }
            ProtocolOp::ModifyRequest(m) => {
                if m.changes.is_empty() && self.enforces(Situation::ModifyWithoutChanges) {
                    return Err(Refusal::new(
                        Outcome::UnwillingToPerform,
                        Situation::ModifyWithoutChanges,
                    ));
                }
                for c in &m.changes {
                    let name = lossy(&c.modification.name);
                    if c.operation == 3 && self.enforces(Situation::IncrementUnsupported) {
                        return Err(Refusal::new(
                            Outcome::ProtocolError,
                            Situation::IncrementUnsupported,
                        ));
                    }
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
                        let change = if c.operation == 0 { "ADD" } else { "REPLACE" };
                        self.check_values(schema, &name, &c.modification.values, change)?;
                    }
                }
            }
            ProtocolOp::ModifyDnRequest(m) if self.enforces(Situation::NewRdnInvalid) => {
                let fine = schema.parse_dn(&m.new_rdn).is_ok_and(|d| {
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
        let distinct = self.p.matching.attribute_options == AttributeOptions::Distinct;
        let named = |key: &str| label(schema, key, distinct);
        let kind = |key: &str| key.split(';').next().unwrap_or_default().to_owned();
        for k in requested {
            if !self.relaxed() && schema.attr(k).is_some_and(|d| d.no_user_modification) {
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
        // Names that start with a NUL are the engine's own notes on the entry.
        for a in e.attributes.iter().filter(|a| !a.key.starts_with('\0')) {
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
                let situation = if self.enforces(Situation::SingleValuedAdd) {
                    Situation::SingleValuedAdd
                } else {
                    Situation::SingleValued
                };
                return Some(
                    Refusal::new(Outcome::ConstraintViolation, situation).attribute(named(&a.key)),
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
                    class: first.into(),
                    other: other.into(),
                    ..r
                });
            }
        }
        // The RDN's values must be among the entry's: reported before a missing required
        // attribute (pm-delreqattr-*).
        if let Ok(parsed) = schema.parse_dn(e.dn.as_bytes())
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
                    let situation = if e.get(&key).is_none()
                        && self.enforces(Situation::NamingAttributeAbsent)
                    {
                        Situation::NamingAttributeAbsent
                    } else {
                        Situation::NamingAttributeRemoved
                    };
                    return Some(
                        Refusal::new(Outcome::NotAllowedOnRdn, situation).attribute(named(&key)),
                    );
                }
            }
        }
        for m in &req.must {
            if !e.attributes.iter().any(|a| kind(&a.key) == **m) {
                let class = schema.requiring_class(&classes, m).unwrap_or_default();
                return violation(Situation::AttributeRequired).map(|r| Refusal {
                    class: class.into(),
                    ..r.attribute(named(m))
                });
            }
        }
        if !req.open {
            for a in e.attributes.iter().filter(|a| !a.key.starts_with('\0')) {
                if !schema.is_operational(&a.key)
                    && !own.contains(&*a.key)
                    && !req.may.iter().any(|k| *k == kind(&a.key))
                {
                    return violation(Situation::AttributeNotAllowed)
                        .map(|r| r.attribute(named(&a.key)));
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
            let missing = match c.value.as_ref() {
                None if post => Some(Situation::PostReadAbsent),
                None => Some(Situation::PreReadAbsent),
                Some(v) if v.0.is_empty() && post => Some(Situation::PostReadEmpty),
                Some(v) if v.0.is_empty() => Some(Situation::PreReadEmpty),
                Some(_) => None,
            };
            if let Some(situation) = missing.filter(|s| self.enforces(*s)) {
                return Err(Refusal::new(Outcome::ProtocolError, situation));
            }
            let attributes = c.value.as_ref().and_then(|v| {
                let mut r = Reader::new(v, &ctx);
                // A server reading the value as a stream takes any outer tag.
                let seq = r.read().ok()?;
                if seq.tag != Tag::SEQUENCE && !p.tolerance.wrong_tag {
                    return None;
                }
                let mut inner = Reader::new(seq.value, &ctx);
                let mut list = Vec::new();
                while !inner.is_empty() {
                    let t = inner.read().ok()?;
                    list.push(Octets(inner.octets(&t).ok()?));
                    if list.len() > p.limits.decode.max_attributes as usize {
                        return None;
                    }
                }
                (r.is_empty() || p.tolerance.trailing_data).then_some(list)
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
            let mut attributes = attributes;
            if self.enforces(Situation::ReadAttributeUnknown) {
                let schema = self.h.directory().schema();
                let special = |a: &[u8]| matches!(a, b"*" | b"+" | b"1.1");
                let unknown = |a: &Octets| !special(&a.0) && !schema.is_known(&lossy(&a.0));
                if let Some(a) = attributes.iter().find(|a| unknown(a)) {
                    if c.critical() {
                        return Err(Refusal::new(
                            Outcome::UndefinedAttribute,
                            Situation::ReadAttributeUnknown,
                        )
                        .attribute(lossy(&a.0)));
                    }
                    attributes.retain(|a| !unknown(a));
                    if attributes.is_empty() {
                        attributes.push(Octets(b"1.1".to_vec()));
                    }
                }
            }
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
        let kind = match op {
            ProtocolOp::AddRequest(_) => ControlOp::Add,
            ProtocolOp::DelRequest(_) => ControlOp::Delete,
            ProtocolOp::ModifyDnRequest(_) => ControlOp::Rename,
            _ => ControlOp::Modify,
        };
        if let Some(o) = self.check_controls(id, controls, kind, tpl) {
            return Err(Refusal {
                situation: tpl.situation,
                ..o.into()
            });
        }
        let reads = self.read_requests(id, controls)?;
        let p = Arc::clone(&self.p);
        if p.writes.require_delete_old_rdn
            && matches!(op, ProtocolOp::ModifyDnRequest(m) if !m.delete_old_rdn)
        {
            return Err(Refusal::new(
                Outcome::UnwillingToPerform,
                Situation::OldRdnKept,
            ));
        }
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
        let hidden = |ndn: &str| {
            p.writes.hidden_contexts.iter().any(|d| {
                schema
                    .normalize_dn(d.as_bytes())
                    .is_ok_and(|d| dn::is_under(ndn, &d))
            })
        };
        // Some servers know a target they do not hold before they ask who is asking.
        if !adds
            && self.enforces(Situation::OutsideContextsWrite)
            && let Ok(ndn) = schema.normalize_dn(target)
            && !ndn.is_empty()
            && !in_context(&ndn)
            && !subschema(&ndn)
            && !hidden(&ndn)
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
            let rename = matches!(op, ProtocolOp::ModifyDnRequest(_))
                && self.enforces(Situation::RenameDnInvalid);
            let situation = if rename {
                Situation::RenameDnInvalid
            } else {
                Situation::DnInvalid
            };
            return Err(Refusal::new(Outcome::InvalidDnSyntax, situation));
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
            ProtocolOp::ModifyDnRequest(_) if ndn.is_empty() => {
                Some((Situation::RenameRootDse, Outcome::UnwillingToPerform))
            }
            ProtocolOp::AddRequest(_) if subschema(&ndn) => {
                Some((Situation::AddSubschema, Outcome::EntryAlreadyExists))
            }
            ProtocolOp::DelRequest(_) if subschema(&ndn) => {
                Some((Situation::DeleteSubschema, Outcome::UnwillingToPerform))
            }
            ProtocolOp::ModifyRequest(_) if subschema(&ndn) => {
                Some((Situation::ModifySubschema, Outcome::UnwillingToPerform))
            }
            _ => None,
        };
        if p.writes.request_checks_first {
            // Nothing lies below a subschema entry.
            let parent = dn::split_first(&ndn).1;
            if !parent.is_empty()
                && subschema(parent)
                && self.enforces(Situation::OutsideContextsWrite)
            {
                return Err(Refusal::new(
                    Outcome::UnwillingToPerform,
                    Situation::OutsideContextsWrite,
                ));
            }
            if let Some((s, o)) = special
                && self.enforces(s)
            {
                return Err(Refusal::new(o, s));
            }
            self.check_request(schema, op, true)?;
            if let ProtocolOp::ModifyDnRequest(m) = op
                && let Some(superior) = &m.new_superior
                && schema
                    .normalize_dn(superior)
                    .is_ok_and(|s| dn::is_under(&s, &ndn))
            {
                return Err(Refusal::new(
                    Outcome::UnwillingToPerform,
                    Situation::RenameBelowItself,
                ));
            }
        }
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
        // A modify of the root entry that asks for an operation.
        if let ProtocolOp::ModifyRequest(m) = op
            && ndn.is_empty()
            && let Some(first) = m.changes.first()
            && let Some(wanted) = p.writes.root_operations.iter().find(|o| {
                o.attribute
                    .eq_ignore_ascii_case(&lossy(&first.modification.name))
            })
        {
            if self.identity.class() == IdentityClass::Privileged {
                return Ok(Vec::new());
            }
            return Err(Refusal {
                rule: Some(Box::new(wanted.denied.clone())),
                ..Outcome::InsufficientAccess.into()
            });
        }
        if let Some((s, o)) = special
            && self.enforces(s)
        {
            return Err(Refusal::new(o, s));
        }
        self.check_request(schema, op, false)?;
        let canonical;
        let op = if p.writes.canonical_forms {
            let escapes = p.writes.dn_escapes.as_ref();
            canonical = canonical_request(schema, op, self.makes_objects(), escapes);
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
        let distinct = p.matching.attribute_options == AttributeOptions::Distinct;
        let limits = OverlayLimits {
            max_entries_per_principal: p.writes.max_entries_per_principal,
            max_bytes_per_principal: p.writes.max_bytes_per_principal,
            max_principals: p.writes.max_principals,
        };
        let checks = p.writes.schema_checks;
        let mut effect = Effect::default();
        let target_ndn = ndn.clone();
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
                    return Err(Refusal::new(
                        Outcome::NoSuchObject,
                        Situation::AddParentMissing,
                    ));
                }
                if exists {
                    return Err(
                        Refusal::new(Outcome::EntryAlreadyExists, Situation::EntryExists)
                            .other(lossy(&a.dn)),
                    );
                }
                let requested: Vec<RequestChange<'_>> =
                    a.attributes.iter().map(|x| (0, x)).collect();
                let asked = Entry {
                    dn: lossy(&a.dn).into(),
                    ndn: ndn.clone().into(),
                    attributes: attributes_from(schema, &a.attributes, distinct),
                    token: None,
                };
                let on = Checked {
                    store,
                    view,
                    entry: &asked,
                    operation: ControlOp::Add,
                };
                if let Some(failed) = self.check_names(schema, ControlOp::Add, &a.dn, &ndn, true) {
                    return Err(failed.into());
                }
                if let Some(failed) = self.check_writes(&on, &requested, true) {
                    return Err(failed.into());
                }
                let named = |entry: &mut Entry| {
                    if let Ok(parsed) = schema.parse_dn(&a.dn)
                        && let Some(first) = parsed.rdns.first()
                    {
                        add_naming_values(schema, entry, first);
                    }
                };
                let written_keys: Vec<String> = a
                    .attributes
                    .iter()
                    .map(|x| write_key(schema, &lossy(&x.name), distinct))
                    .collect();
                if checks && p.writes.schema_checks_before_access {
                    let mut entry = asked.clone();
                    named(&mut entry);
                    if let Some(refusal) = self.schema_violation(schema, &entry, &written_keys) {
                        return Err(refusal);
                    }
                }
                // What the parent can hold is judged before who is asking.
                let holder = self.parent_entry(store, view, &ndn);
                if let Some(holder) = &holder {
                    self.may_hold(holder, &asked, false)?;
                }
                let creates = !self.may_write(schema, &ndn, None)
                    && holder.as_ref().is_some_and(|h| self.creatable(h, &asked));
                if !self.may_write(schema, &ndn, None) && !creates {
                    return Err(self.denied(Situation::AddDenied));
                }
                if let Some(o) = refusal {
                    return Err(o.into());
                }
                if let Some(failed) = self.check_writes(&on, &requested, false) {
                    return Err(failed.into());
                }
                let mut entry = Entry {
                    dn: lossy(&a.dn).into(),
                    ndn: ndn.clone().into(),
                    attributes: attributes_from(schema, &a.attributes, distinct),
                    token: None,
                };
                named(&mut entry);
                if checks
                    && let Some(refusal) = self.schema_violation(schema, &entry, &written_keys)
                {
                    return Err(refusal);
                }
                for a in &mut entry.attributes {
                    for v in &mut a.values {
                        if let Some(kept) = self.canonical_value(&a.name, &v.bytes) {
                            *v = Value::new(kept);
                        }
                    }
                }
                self.set_operational(schema, &mut entry, true);
                if let Some(parent) = self.parent_entry(store, view, &ndn) {
                    self.complete_add(store, view, &parent, &lossy(&a.dn), &asked, &mut entry)?;
                }
                let written: Vec<(i64, &PartialAttribute)> =
                    a.attributes.iter().map(|x| (0, x)).collect();
                let stamp = self.password_stamp(schema, &written)?;
                self.apply_stamp(schema, stamp, None, &mut entry);
                if creates {
                    self.mark_created(&mut entry);
                }
                effect.after = Some(entry.clone());
                let note = ChangeNote {
                    kind: ChangeKind::Add,
                    ndn: ndn.clone(),
                    entry: entry.clone(),
                    previous_dn: None,
                };
                let mut batch = self.linked(store, view, None, Some(&entry));
                batch.insert(0, (ndn, OverlayEntry::Present(entry)));
                (batch, note)
            }
            ProtocolOp::DelRequest(_) => {
                let Some((e, eid)) = Self::lookup_view(store, view, &ndn) else {
                    tpl.matched = Self::closest(store, view, &ndn);
                    return Err(Refusal::new(
                        Outcome::NoSuchObject,
                        Situation::DeleteTargetMissing,
                    ));
                };
                if self.entry_hidden(&e, eid) {
                    tpl.matched = Self::closest(store, view, &ndn);
                    return Err(Refusal::new(
                        Outcome::NoSuchObject,
                        Situation::DeleteTargetMissing,
                    ));
                }
                // Judged before who is asking.
                if let Some(failed) = self.check_names(schema, ControlOp::Delete, b"", &ndn, true) {
                    return Err(failed.into());
                }
                if self.is_undeletable(&e) {
                    return Err(Refusal::new(
                        Outcome::UnwillingToPerform,
                        Situation::DeleteNotPermitted,
                    ));
                }
                if let Some((o, situation)) = self.assertion_outcome(controls, &e, eid) {
                    return Err(Refusal {
                        situation,
                        ..o.into()
                    });
                }
                if let Some(o) = refusal {
                    return Err(o.into());
                }
                let tree = self.operation.tree_delete;
                if !self.may_write(schema, &ndn, None) && !self.created_it(&e) {
                    if tree && self.enforces(Situation::TreeDeleteDenied) {
                        return Err(Refusal::new(
                            Outcome::InsufficientAccess,
                            Situation::TreeDeleteDenied,
                        ));
                    }
                    return Err(self.denied(Situation::DeleteDenied));
                }
                let mut below = Vec::new();
                if tree && has_children(store, view, &ndn) {
                    let max = p.writes.max_entries_per_principal as usize;
                    below = self
                        .descendants(store, view, &ndn, max)
                        .ok_or_else(|| Refusal::from(Outcome::OverlayFull))?;
                }
                if !tree && has_children(store, view, &ndn) {
                    let max = p.writes.max_entries_per_principal as usize;
                    let children = self
                        .descendants(store, view, &ndn, max.max(MAX_COUNTED_CHILDREN))
                        .map_or(0, |d| {
                            let direct = |e: &&Entry| dn::split_first(&e.ndn).1 == ndn;
                            d.iter().filter(direct).count()
                        });
                    return Err(
                        Refusal::new(Outcome::NotAllowedOnNonLeaf, Situation::NotLeaf)
                            .index(children),
                    );
                }
                effect.before = Some(e.clone().into_owned());
                let note = ChangeNote {
                    kind: ChangeKind::Delete,
                    ndn: ndn.clone(),
                    entry: e.into_owned(),
                    previous_dn: None,
                };
                let mut batch = self.linked(store, view, effect.before.as_ref(), None);
                batch.insert(0, (ndn, OverlayEntry::Deleted));
                // A tree delete's entries, and what named them.
                for child in &below {
                    batch.extend(self.linked(store, view, Some(child), None));
                }
                batch.extend(
                    below
                        .into_iter()
                        .map(|c| (c.ndn.to_string(), OverlayEntry::Deleted)),
                );
                (batch, note)
            }
            ProtocolOp::ModifyRequest(m) => {
                let Some((e, eid)) = Self::lookup_view(store, view, &ndn) else {
                    tpl.matched = Self::closest(store, view, &ndn);
                    return Err(Refusal::new(
                        Outcome::NoSuchObject,
                        Situation::ModifyTargetMissing,
                    ));
                };
                if self.entry_hidden(&e, eid) {
                    tpl.matched = Self::closest(store, view, &ndn);
                    return Err(Refusal::new(
                        Outcome::NoSuchObject,
                        Situation::ModifyTargetMissing,
                    ));
                }
                if let Some((o, situation)) = self.assertion_outcome(controls, &e, eid) {
                    return Err(Refusal {
                        situation,
                        ..o.into()
                    });
                }
                if let Some(o) = refusal {
                    return Err(o.into());
                }
                let requested: Vec<RequestChange<'_>> = m
                    .changes
                    .iter()
                    .map(|c| (c.operation, &c.modification))
                    .collect();
                let on = Checked {
                    store,
                    view,
                    entry: &e,
                    operation: ControlOp::Modify,
                };
                if let Some(failed) = self.check_writes(&on, &requested, true) {
                    return Err(failed.into());
                }
                let owned = self.created_it(&e);
                // A security descriptor is judged, and merged, by its parts.
                let privileged = owned || self.identity.class() == IdentityClass::Privileged;
                let given = store.lookup(&e.ndn).and_then(|id| store.entry(id));
                let descriptor =
                    self.descriptor_write(schema, &e, given, &m.changes, privileged)?;
                if m.changes.is_empty() && !owned && !self.may_write(schema, &ndn, None) {
                    return Err(self.denied(Situation::ModifyDenied));
                }
                // A password change is allowed by the old password, not by the rules.
                let granted = self.password_change.as_deref() == Some(&*ndn);
                if let Some(key) = m
                    .changes
                    .iter()
                    .map(|c| schema.canonical(&lossy(&c.modification.name)))
                    .find(|key| !owned && !granted && !self.may_write(schema, &ndn, Some(key)))
                {
                    return Err(Refusal {
                        rule: self
                            .write_rule(schema, Some(&key))
                            .and_then(|r| r.refusal.clone())
                            .map(Box::new),
                        ..self.denied(Situation::ModifyDenied)
                    });
                }
                if let Some(failed) = self.check_writes(&on, &requested, false) {
                    return Err(failed.into());
                }
                effect.before = Some(e.clone().into_owned());
                let before = e.get(OBJECT_CLASS_KEY).cloned();
                let mut next = e.into_owned();
                let rules = ChangeRules {
                    strict: checks || self.enforces(Situation::ValueExists),
                    permissive: self.operation.permissive,
                    deletes_missing: self.operation.deletes_missing,
                    replaced_last: p.writes.replaced_attribute_last,
                    max_bytes: p.writes.max_bytes_per_principal,
                    distinct,
                };
                if self.enforces(Situation::SingleValuedAdd)
                    && let Some(name) = self
                        .second_value(&next, &m.changes)
                        .filter(|name| !self.is_password(schema, name))
                        .or_else(|| self.added_beside(schema, &next, &m.changes))
                {
                    return Err(Refusal::new(
                        Outcome::ConstraintViolation,
                        Situation::SingleValuedAdd,
                    )
                    .attribute(name));
                }
                // The password time is stamped by the server, not written as sent.
                let written: Vec<(i64, &PartialAttribute)> = m
                    .changes
                    .iter()
                    .map(|c| (c.operation, &c.modification))
                    .collect();
                let stamp = self.password_stamp(schema, &written)?;
                let mut changes: Vec<Change> = m
                    .changes
                    .iter()
                    .filter(|c| !self.is_stamp(schema, &c.modification.name))
                    .cloned()
                    .collect();
                // A password change leaves the new password, whatever the entry held.
                if granted {
                    changes.retain(|c| c.operation != 1);
                    for c in &mut changes {
                        c.operation = 2;
                    }
                }
                // Of several passwords written at once, the last is the password.
                for c in &mut changes {
                    let name = lossy(&c.modification.name);
                    if c.operation != 1 && self.is_password(schema, &name) {
                        let last = c.modification.values.pop();
                        c.modification.values.clear();
                        c.modification.values.extend(last);
                    }
                }
                for c in &mut changes {
                    let name = lossy(&c.modification.name);
                    for v in &mut c.modification.values {
                        if let Some(kept) = self.canonical_value(&name, &v.0) {
                            v.0 = kept;
                        }
                    }
                }
                apply_changes(schema, &mut next, &changes, rules)?;
                if self.enforces(Situation::SingleValuedAdd)
                    && let Some(c) = m.changes.iter().filter(|c| c.operation != 1).find(|c| {
                        let name = lossy(&c.modification.name);
                        schema.attr(&name).is_some_and(|d| d.single_valued)
                            && next
                                .get(&write_key(schema, &name, distinct))
                                .is_some_and(|a| a.values.len() > 1)
                    })
                {
                    let name = lossy(&c.modification.name);
                    return Err(Refusal::new(
                        Outcome::ConstraintViolation,
                        Situation::SingleValuedAdd,
                    )
                    .attribute(label(schema, &name, distinct)));
                }
                let written: Vec<String> = m
                    .changes
                    .iter()
                    .map(|c| lossy(&c.modification.name))
                    .collect();
                self.resolve_references(store, view, &written, &mut next);
                self.settle_written(schema, &written, &mut next, true);
                self.apply_stamp(schema, stamp, effect.before.as_ref(), &mut next);
                if let Some((attribute, value)) = descriptor {
                    put(&mut next, schema, &attribute, vec![value]);
                }
                if checks {
                    if let Some((class, other)) =
                        structural_class_change(schema, before.as_ref(), next.get(OBJECT_CLASS_KEY))
                    {
                        return Err(Refusal {
                            class: class.into(),
                            other: other.into(),
                            ..Refusal::new(
                                Outcome::ObjectClassModsProhibited,
                                Situation::StructuralClassChange,
                            )
                        });
                    }
                    let requested: Vec<String> = m
                        .changes
                        .iter()
                        .map(|c| write_key(schema, &lossy(&c.modification.name), distinct))
                        .collect();
                    if let Some(refusal) = self.schema_violation(schema, &next, &requested) {
                        return Err(refusal);
                    }
                }
                self.set_operational(schema, &mut next, false);
                self.touch(schema, view, &mut next);
                effect.after = Some(next.clone());
                let note = ChangeNote {
                    kind: ChangeKind::Modify,
                    ndn: ndn.clone(),
                    entry: next.clone(),
                    previous_dn: None,
                };
                let mut batch = self.linked(store, view, effect.before.as_ref(), Some(&next));
                batch.insert(0, (ndn, OverlayEntry::Present(next)));
                (batch, note)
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
        if self.no_operation(controls) {
            return Err(Refusal::new(Outcome::Success, Situation::NoOperation));
        }
        let mut responses = Vec::new();
        if let Some(entry) = &effect.before {
            for r in reads.iter().filter(|r| !r.post) {
                responses.push(self.read_entry(id, store, view, entry, r, disclosed));
            }
        }
        // What a rename leaves behind, below the entry too: the accounts go with it.
        let moved: Vec<(String, String)> = match op {
            ProtocolOp::ModifyDnRequest(_) => batch
                .iter()
                .filter(|(_, state)| matches!(state, OverlayEntry::Deleted))
                .filter_map(|(old, _)| {
                    let below = old.strip_suffix(target_ndn.as_str())?;
                    Some((old.clone(), format!("{below}{}", note.ndn)))
                })
                .collect(),
            _ => Vec::new(),
        };
        let key = self.overlay_key().unwrap_or(principal);
        if p.writes.visibility == Visibility::Actor {
            overlay.make_room(&key, limits.max_principals);
        }
        if p.writes.visibility == Visibility::Principal {
            overlay.note_author(&self.password_key(), &key);
        }
        if overlay.put_noted(&key, batch, limits, vec![note]).is_err() {
            self.anomaly(
                AnomalyKind::Other,
                Some(id),
                "write overlay full",
                Vec::new(),
                &[],
            );
            return Err(Outcome::OverlayFull.into());
        }
        for (from, to) in moved {
            overlay.rename_account(&self.password_key(), &from, &to);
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

    /// `writes.rename_checks_first`: what a modify DN names, judged before who asks.
    fn rename_names(
        &self,
        store: &dyn DirectoryStore,
        view: Option<&PrincipalView>,
        m: &ModifyDnRequest,
        ndn: &str,
        tpl: &mut Tpl,
    ) -> Result<(), Refusal> {
        let schema = store.schema();
        let superior = match &m.new_superior {
            Some(s) => Some(schema.normalize_dn(s).map_err(|_| {
                Refusal::new(Outcome::InvalidDnSyntax, Situation::NewSuperiorInvalid)
            })?),
            None => None,
        };
        let parent = superior.as_deref().unwrap_or(dn::split_first(ndn).1);
        if Self::lookup_view(store, view, parent).is_none() {
            tpl.matched = Self::closest(store, view, parent);
            return Err(Refusal::new(
                Outcome::NoSuchObject,
                Situation::NewSuperiorMissing,
            ));
        }
        let found = Self::lookup_view(store, view, ndn);
        let Some((e, _)) = found.filter(|(e, eid)| !self.entry_hidden(e, *eid)) else {
            tpl.matched = Self::closest(store, view, ndn);
            return Err(Refusal::new(
                Outcome::NoSuchObject,
                Situation::RenameTargetMissing,
            ));
        };
        if let Ok(rdn) = schema.parse_dn(&m.new_rdn)
            && let Some(ava) = rdn.rdns.first().and_then(|r| r.first())
            && let Some(class) = self.misnamed(&e, &ava.attr)
        {
            return Err(
                Refusal::new(Outcome::UnwillingToPerform, Situation::RenameRdnInvalid)
                    .attribute(ava.attr.clone())
                    .class_name(class),
            );
        }
        Ok(())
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
        if let Some(failed) = self.check_names(schema, ControlOp::Rename, &m.new_rdn, &ndn, true) {
            return Err(failed.into());
        }
        if p.writes.rename_checks_first && refusal.is_none() {
            self.rename_names(store, view, m, &ndn, tpl)?;
        }
        if p.writes.rename_access_first
            && refusal.is_none()
            && !self.may_write(schema, &ndn, None)
            && Self::lookup_view(store, view, dn::split_first(&ndn).1).is_some()
        {
            return Err(self.denied(Situation::RenameDenied));
        }
        let Some((e, eid)) = Self::lookup_view(store, view, &ndn) else {
            tpl.matched = Self::closest(store, view, &ndn);
            return Err(Refusal::new(
                Outcome::NoSuchObject,
                Situation::RenameTargetMissing,
            ));
        };
        if self.entry_hidden(&e, eid) {
            tpl.matched = Self::closest(store, view, &ndn);
            return Err(Outcome::NoSuchObject.into());
        }
        if let Some((o, situation)) = self.assertion_outcome(controls, &e, eid) {
            return Err(Refusal {
                situation,
                ..o.into()
            });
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
        let rdn = schema
            .parse_dn(&m.new_rdn)
            .map_err(|_| Outcome::InvalidDnSyntax)?;
        let [new_rdn] = rdn.rdns.as_slice() else {
            return Err(Outcome::InvalidDnSyntax.into());
        };
        let (parent_dn, parent_ndn): (Cow<'_, str>, String) = match &m.new_superior {
            Some(s) => {
                let pn = schema.normalize_dn(s).map_err(|_| {
                    Refusal::new(Outcome::InvalidDnSyntax, Situation::NewSuperiorInvalid)
                })?;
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
        let parent = Self::lookup_view(store, view, &parent_ndn).map(|(p, _)| p.into_owned());
        if m.new_superior.is_some()
            && let Some(parent) = &parent
        {
            self.may_hold(parent, &e, true)?;
        }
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
            return Err(
                Refusal::new(Outcome::EntryAlreadyExists, Situation::EntryExists).other(new_dn),
            );
        }
        let before = e.clone().into_owned();
        let old_dn = e.dn.to_string();
        let mut next = e.into_owned();
        // Old RDN values, when asked to remove them.
        if m.delete_old_rdn
            && let Ok(old) = schema.parse_dn(next.dn.as_bytes())
            && let Some(first) = old.rdns.first()
        {
            let keeps = p
                .writes
                .objects
                .as_ref()
                .is_some_and(|o| o.keep_other_naming_attribute);
            for ava in first {
                let key = schema.canonical(&ava.attr);
                if keeps && !new_rdn.iter().any(|a| schema.canonical(&a.attr) == key) {
                    continue;
                }
                if let Some(a) = next.get_mut(&key) {
                    a.values
                        .retain(|v| !same_value(schema, &key, &v.bytes, &ava.value));
                }
            }
            next.attributes.retain(|a| !a.values.is_empty());
        }
        add_naming_values(schema, &mut next, new_rdn);
        let new_dn = match p.writes.canonical_forms {
            true => {
                let escapes = p.writes.dn_escapes.as_ref();
                canonical_dn(schema, new_dn.as_bytes(), self.makes_objects(), escapes)
                    .unwrap_or(new_dn)
            }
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
        self.complete_rename(schema, view, parent.as_ref(), &rdn_text, &mut next);
        if new_ndn != ndn {
            mark_origin(store, &mut next, &ndn);
        }
        let new_dn = next.dn.to_string();
        // A rename that changes only the spelling keeps the normalised DN.
        let mut batch = Vec::new();
        if new_ndn != ndn {
            batch.push((ndn.clone(), OverlayEntry::Deleted));
        }
        // What the rename moves, and the new DN of each old name.
        let mut renames = HashMap::from([(ndn.clone(), new_dn.clone())]);
        let mut moved_entries = vec![next];
        // Descendants keep their relative names under the new DN.
        let base_rdns = schema
            .parse_dn(old_dn.as_bytes())
            .map_or(0, |d| d.rdns.len());
        for mut d in subtree {
            let depth = schema.parse_dn(d.dn.as_bytes()).map_or(0, |x| x.rdns.len());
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
            d.dn = moved.clone().into();
            d.ndn = moved_ndn.clone().into();
            renames.insert(old_ndn.clone(), moved);
            if old_ndn != moved_ndn {
                mark_origin(store, &mut d, &old_ndn);
                batch.push((old_ndn, OverlayEntry::Deleted));
            }
            moved_entries.push(d);
        }
        let links = self.relink_moved(store, view, &mut moved_entries, &renames);
        let note = ChangeNote {
            kind: ChangeKind::ModifyDn,
            ndn: new_ndn.clone(),
            entry: moved_entries
                .first()
                .cloned()
                .unwrap_or_else(|| before.clone()),
            previous_dn: Some(old_dn.clone()),
        };
        batch.extend(
            moved_entries
                .into_iter()
                .map(|e| (e.ndn.to_string(), OverlayEntry::Present(e))),
        );
        // Entries the batch moves already carry their own changes.
        let written: HashSet<String> = batch.iter().map(|(n, _)| n.clone()).collect();
        batch.extend(links.into_iter().filter(|(n, _)| !written.contains(n)));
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
        let kind_name = extended_kind_name(spec.as_ref());
        // A password modify is captured as one whether or not it is looked at.
        let is_password = kind_name == "password_modify" || oid == PASSWD_MODIFY_OID;
        let mut password_recorded = false;
        let echo = match &spec {
            Some(s) => s.response_name,
            None => p.encoding.echo_unknown_extended_name,
        };
        let mut resp_value: Option<Octets> = None;
        let mut start_tls = false;
        let mut cancelled: Option<i64> = None;
        let mut intermediates: Vec<IntermediateSpec> = Vec::new();
        let outcome = 'o: {
            if let Some(o) = self.check_controls(id, controls, ControlOp::Extended, &mut tpl) {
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
                    if v.is_empty() && self.enforces(Situation::CancelValueEmpty) {
                        tpl.situation = Some(Situation::CancelValueEmpty);
                        break 'o Outcome::ProtocolError;
                    }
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
                    } else if target == id && self.enforces(Situation::CancelSelf) {
                        tpl.situation = Some(Situation::CancelSelf);
                        Outcome::CancelSuccess
                    } else {
                        Outcome::CancelNoSuchOperation
                    }
                }
                ExtendedKind::WhoAmI {
                    template,
                    anonymous_value,
                    anonymous_no_value,
                    value_of,
                } => {
                    let text = match &self.identity {
                        Identity::Anonymous => {
                            (!*anonymous_no_value).then(|| anonymous_value.clone())
                        }
                        Identity::Bound { principal, dn, .. } => {
                            let dn = dn.clone().unwrap_or_default();
                            let principal = principal.clone();
                            let value = value_of
                                .as_deref()
                                .and_then(|a| self.bound_value(a))
                                .unwrap_or_else(|| principal.clone());
                            Some(expand_template(template, &|n| match n {
                                "dn" => Some(dn.clone()),
                                "principal" => Some(principal.clone()),
                                "value" => Some(value.clone()),
                                _ => None,
                            }))
                        }
                    };
                    resp_value = text.map(Octets::from);
                    Outcome::ExtendedSuccess
                }
                ExtendedKind::PasswordModify {
                    accept,
                    generate,
                    other_users,
                    with_old_password,
                    verify_old_password,
                    stored,
                } => {
                    let ctx = DecodeCtx::new(p.limits.decode, p.tolerance);
                    let raw = value.as_ref().map(|v| v.0.as_slice()).unwrap_or_default();
                    let Some(pm) = parse_passwd_modify(raw, &ctx) else {
                        break 'o Outcome::ProtocolError;
                    };
                    let user_target = pm
                        .user
                        .as_deref()
                        .map(lossy)
                        .or_else(|| self.identity.principal().map(str::to_owned));
                    let (username, domain) = self.password_user(&pm);
                    let h = Arc::clone(&self.h);
                    let other = pm.user.as_deref().is_some_and(|u| {
                        h.directory().schema().normalize_dn(u).ok() != self.bound_ndn
                    });
                    let mut generated: Option<String> = None;
                    let old_verified = *verify_old_password
                        && self
                            .old_password_verified(&pm, user_target.as_deref())
                            .await;
                    let old_answered = with_old_password.is_some() && !old_verified;
                    let refused = self.password_refusal(&pm, old_answered);
                    if let Some((_, situation)) = refused {
                        tpl.situation = situation;
                    }
                    let outcome = match (other_users, with_old_password) {
                        _ if refused.is_some() => refused.map_or(Outcome::ProtocolError, |r| r.0),
                        (Some(o), _) if other => *o,
                        (_, Some(o)) if pm.old.is_some() && !old_verified => *o,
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
                    if outcome == Outcome::PasswordModifyAccepted {
                        let ndn = match pm.user.as_deref() {
                            Some(user) => self.account(user, self.bind_view().as_ref()),
                            None => self.bound_ndn.clone(),
                        };
                        let new = pm
                            .new
                            .clone()
                            .or_else(|| generated.as_ref().map(|g| g.clone().into_bytes()));
                        if let (Some(ndn), Some(new)) = (ndn, new) {
                            if let Some(to) = stored {
                                self.store_password(id, &ndn, &new, to);
                            }
                            self.remember_password(&ndn, vec![new], true);
                        }
                    }
                    password_recorded = true;
                    let new_password = self
                        .take_new_password(id, pm.user.as_deref(), pm.new.as_deref())
                        .or(generated.map(Octets::from));
                    self.emit(LdapEvent::PasswordModify {
                        message_id: id,
                        user_identity: pm.user.map(Octets),
                        credential: password_credential(username, domain, pm.old.as_deref()),
                        new_password,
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
        if is_password
            && !password_recorded
            && let Some(v) = &value
        {
            self.record_password_modify(id, v, outcome);
        }
        let res = self.result(outcome, &tpl);
        self.emit(LdapEvent::Extended {
            message_id: id,
            oid: name.clone(),
            kind: kind_name.into(),
            value: if is_password { None } else { value.clone() },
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
        let (pipelined, held) = self.take_pipelined();
        let count = pipelined.len();
        if count > 0 {
            let whole = self.holds(&pipelined) != Holds::Nothing;
            let secret = self.record_dropped(held) || whole;
            self.anomaly(
                AnomalyKind::StartTlsPipelined,
                Some(id),
                format!(
                    "{count} bytes before the TLS handshake{}",
                    if secret { " (withheld)" } else { "" }
                ),
                Vec::new(),
                if secret { &[] } else { &pipelined },
            );
            if action == PipelinedAction::Close {
                return Err(EndReason::StartTlsPipelined);
            }
        }
        // No handshake with a client that is gone.
        if self.gone() {
            return Ok(());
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
