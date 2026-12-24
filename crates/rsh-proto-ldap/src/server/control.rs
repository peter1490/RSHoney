//! Request controls: whether one applies to the operation, what is wrong with it, and what
//! it changes about the operation. All of it comes from the persona's [`ControlSpec`]s.

use std::collections::HashSet;

use crate::ber::{self, DecodeCtx, Reader, Tag};
use crate::events::{AnomalyKind, IdentityClass};
use crate::filter::{Filter, FilterLimits, decode_filter};
use crate::msg::Control;
use crate::persona::{ControlKind, ControlOp, ControlSpec, Diagnostic, Outcome, Situation, is_oid};

use super::bind::Account;
use super::{Conn, Identity, Tpl, lossy};

/// What the controls of the request being served change about it.
#[derive(Default)]
pub(crate) struct Operation {
    /// The identity and bound DN to return to after a proxied operation.
    restore: Option<(Identity, Option<String>)>,
    /// Text put on results that have none.
    pub note: Option<String>,
    /// The matched values filter of the search.
    pub values_filter: Option<ValuesFilter>,
    pub permissive: bool,
    /// Deleting a value or attribute that is not there succeeds.
    pub deletes_missing: bool,
    /// A delete takes the entries below with it.
    pub tree_delete: bool,
    /// The parts of a security descriptor the SD flags control names.
    pub sd_flags: Option<u32>,
    pub relax: bool,
    /// No continuation references are sent.
    pub no_references: bool,
    /// Entries of the partitions below the base are searched too, answered in this order
    /// of partitions.
    pub phantom: Option<Vec<String>>,
}

/// The matched values control of a search.
pub(crate) struct ValuesFilter {
    pub items: Vec<Filter>,
    /// What trying every item on one value costs: the items, and one for every 64 bytes
    /// of the control's value.
    pub weight: u64,
    /// Canonical keys of the attributes returned without values when none matches.
    pub computed: HashSet<String>,
}

/// What to do with one control of a request.
pub(super) enum Gate {
    /// Nothing: it is unknown or does not apply, and is not critical.
    Skip,
    Fail(Outcome),
    Apply(ControlKind),
}

/// Why a matched values control gives no filter.
pub(super) enum ValuesFault {
    NotSequence,
    Undecodable,
}

/// Whether a control of this kind applies to `op` when the persona does not list the
/// operations.
fn implied(kind: &ControlKind, op: ControlOp) -> bool {
    use ControlOp::{Add, Bind, Compare, Delete, Extended, Modify, Rename, Search};
    let write = matches!(op, Add | Modify | Delete | Rename);
    match kind {
        ControlKind::Ignore | ControlKind::Unregistered { .. } => true,
        ControlKind::TreeDelete => op == Delete,
        ControlKind::ManageDsaIt | ControlKind::Assertion => {
            write || matches!(op, Search | Compare)
        }
        ControlKind::NoOperation => write || op == Search,
        ControlKind::PreRead => write && op != Add,
        ControlKind::PostRead => write && op != Delete,
        ControlKind::ProxiedAuthorization { .. } => !matches!(op, Bind),
        ControlKind::SessionTracking { .. } => {
            write || matches!(op, Bind | Search | Compare | Extended)
        }
        ControlKind::PermissiveModify { .. } => op == Modify,
        ControlKind::RelaxRules => write,
        _ => op == Search,
    }
}

/// What a matched values control asks for.
pub(super) struct ValuesRead {
    pub items: Vec<Filter>,
    /// The list had elements, whether or not any of them is an item that can match.
    pub any: bool,
    /// An attribute value assertion that could not be read.
    pub broken: bool,
}

/// The matched values filter carried by `v`: the items of a SEQUENCE. Bytes after it are
/// not looked at. With `lenient`, each item is read on its own (see
/// `ControlKind::MatchedValues::lenient_items`).
pub(super) fn parse_values_filter(
    v: &[u8],
    ctx: &DecodeCtx,
    lenient: bool,
) -> Result<ValuesRead, ValuesFault> {
    let mut r = Reader::new(v, ctx);
    let seq = r.read().map_err(|_| ValuesFault::Undecodable)?;
    if seq.tag != Tag::SEQUENCE {
        return Err(ValuesFault::NotSequence);
    }
    let mut c = r.child(&seq).map_err(|_| ValuesFault::Undecodable)?;
    let limits = FilterLimits {
        max_items: ctx.limits.max_filter_items,
        max_depth: ctx.limits.max_filter_depth,
    };
    let mut items = Vec::new();
    let (mut seen, mut broken) = (0u32, false);
    while !c.is_empty() {
        if seen >= limits.max_items {
            return Err(ValuesFault::Undecodable);
        }
        let t = match c.read() {
            Ok(t) => t,
            Err(_) if lenient => break,
            Err(_) => return Err(ValuesFault::Undecodable),
        };
        seen += 1;
        // The simple items are the context choices 3 to 9; `and`, `or` and `not` are none.
        let simple = t.tag.class == ber::Class::Context && (3..=9).contains(&t.tag.number);
        if lenient && !simple {
            continue;
        }
        // Where the server reads filters by position, so are these.
        let read = if lenient && ctx.tolerance.positional_search {
            crate::positional::filter_of_value(t.raw, ctx).ok()
        } else {
            decode_filter(&c, &t, limits).ok()
        };
        match read {
            Some(f) => items.push(f),
            None if lenient => broken |= matches!(t.tag.number, 3 | 5 | 6 | 8),
            None => return Err(ValuesFault::Undecodable),
        }
    }
    Ok(ValuesRead {
        any: seen > 0,
        items,
        broken,
    })
}

/// `SEQUENCE { flags INTEGER }`.
fn parse_flags(v: &[u8], ctx: &DecodeCtx) -> Option<i64> {
    let mut r = Reader::new(v, ctx);
    let seq = r.expect(Tag::SEQUENCE, "searchOptions").ok()?;
    let mut c = r.child(&seq).ok()?;
    let n = c.expect(Tag::INTEGER, "flags").ok()?;
    c.integer(&n).ok()
}

/// The format OID of a session tracking value.
fn parse_session(v: &[u8], ctx: &DecodeCtx) -> Option<Vec<u8>> {
    let mut r = Reader::new(v, ctx);
    let seq = r.expect(Tag::SEQUENCE, "sessionTracking").ok()?;
    let mut c = r.child(&seq).ok()?;
    let mut fields = Vec::new();
    for _ in 0..4 {
        let t = c.expect(Tag::OCTET_STRING, "sessionTracking").ok()?;
        fields.push(c.octets(&t).ok()?);
    }
    fields.into_iter().nth(2)
}

impl Conn {
    /// Looks at control `c`, which follows `earlier` in the request for `op`: whether it is
    /// known, whether it applies and whether it is itself at fault.
    pub(super) fn gate(
        &mut self,
        id: i64,
        c: &Control,
        earlier: &[Control],
        op: ControlOp,
        tpl: &mut Tpl,
    ) -> Gate {
        let oid = lossy(&c.oid);
        let p = std::sync::Arc::clone(&self.p);
        let Some(spec) = p.controls.iter().find(|s| s.oid == oid) else {
            self.anomaly(
                AnomalyKind::UnknownControl,
                Some(id),
                oid.clone(),
                Vec::new(),
                &[],
            );
            if c.critical() {
                tpl.oid = oid;
                return Gate::Fail(Outcome::UnavailableCriticalExtension);
            }
            return Gate::Skip;
        };
        let applies = spec
            .operations
            .as_ref()
            .map_or_else(|| implied(&spec.kind, op), |ops| ops.contains(&op));
        if !applies {
            if c.critical() {
                tpl.oid = oid;
                match &spec.faults.not_applicable {
                    Some(fault) => tpl.fault = Some(Box::new(fault.clone())),
                    None => tpl.situation = Some(Situation::ControlNotApplicable),
                }
                return Gate::Fail(Outcome::UnavailableCriticalExtension);
            }
            return Gate::Skip;
        }
        if let ControlKind::Unregistered { refusal } = &spec.kind {
            if !c.critical() {
                return Gate::Skip;
            }
            tpl.oid = oid;
            tpl.fault = Some(Box::new(refusal.clone()));
            return Gate::Fail(Outcome::UnavailableCriticalExtension);
        }
        if let Some(fault) = fault_of(spec, c, earlier) {
            tpl.oid = oid;
            tpl.fault = Some(Box::new(fault.clone()));
            return Gate::Fail(Outcome::ProtocolError);
        }
        if self.p.encoding.undecodable_control_as_unknown && !self.readable(&spec.kind, c) {
            if c.critical() {
                tpl.oid = oid;
                return Gate::Fail(Outcome::UnavailableCriticalExtension);
            }
            return Gate::Skip;
        }
        Gate::Apply(spec.kind.clone())
    }

    /// What a control that passed [`Conn::gate`] does, for the kinds that are alike on every
    /// operation. `Some` is the outcome that refuses the request.
    pub(super) fn apply_control(
        &mut self,
        kind: &ControlKind,
        c: &Control,
        undecodable: Option<&Diagnostic>,
        tpl: &mut Tpl,
    ) -> Option<Outcome> {
        let ctx = DecodeCtx::new(self.p.limits.decode, self.p.tolerance);
        let value = c.value.as_ref().map(|v| v.0.as_slice()).unwrap_or_default();
        let unreadable = |tpl: &mut Tpl| {
            tpl.fault = undecodable.map(|d| Box::new(d.clone()));
            Some(Outcome::ProtocolError)
        };
        match kind {
            ControlKind::ProxiedAuthorization {
                anonymous,
                unmapped,
                denied,
            } => {
                let mut refuse = |d: &Diagnostic| {
                    tpl.fault = Some(Box::new(d.clone()));
                    Some(Outcome::ProtocolError)
                };
                if matches!(self.identity, Identity::Anonymous) {
                    return refuse(anonymous);
                }
                let text = lossy(value);
                let target = if text.is_empty() {
                    None
                } else if let Some(rest) = strip_prefix_ci(&text, "dn:") {
                    let rest = rest.trim_start();
                    if rest.is_empty() {
                        None
                    } else {
                        let h = std::sync::Arc::clone(&self.h);
                        match h.directory().schema().normalize_dn(rest.as_bytes()) {
                            Ok(ndn) => Some(ndn),
                            Err(_) => return refuse(unmapped),
                        }
                    }
                } else if strip_prefix_ci(&text, "u:").is_some() {
                    return refuse(denied);
                } else {
                    return refuse(unmapped);
                };
                if target.is_some() && target == self.bound_ndn {
                    return None;
                }
                if target.is_some() && self.identity.class() != IdentityClass::Privileged {
                    return refuse(denied);
                }
                self.assume(target);
                None
            }
            ControlKind::SearchOptions {
                known_flags,
                unknown_flags,
                domain_scope_flag,
                phantom_root_flag,
                phantom_order,
            } => {
                let Some(flags) = parse_flags(value, &ctx) else {
                    return unreadable(tpl);
                };
                if flags & (domain_scope_flag | phantom_root_flag) != 0 {
                    self.operation.no_references = true;
                }
                if flags & phantom_root_flag != 0 {
                    self.operation.phantom = Some(phantom_order.clone());
                }
                if flags & !known_flags != 0 && c.critical() {
                    tpl.fault = Some(Box::new(unknown_flags.clone()));
                    return Some(Outcome::UnwillingToPerform);
                }
                None
            }
            ControlKind::SessionTracking { bad_format } => {
                let Some(format) = parse_session(value, &ctx) else {
                    return unreadable(tpl);
                };
                if !is_oid(&lossy(&format)) {
                    self.operation.note = Some(bad_format.clone());
                }
                None
            }
            ControlKind::PermissiveModify {
                missing_values_succeed,
            } => {
                self.operation.permissive = !missing_values_succeed;
                self.operation.deletes_missing = *missing_values_succeed;
                None
            }
            ControlKind::TreeDelete => {
                self.operation.tree_delete = true;
                None
            }
            ControlKind::SdFlags { .. } => {
                self.operation.sd_flags = super::search::parse_sd_flags(value, &ctx);
                None
            }
            ControlKind::RelaxRules => {
                self.operation.relax = true;
                None
            }
            _ => None,
        }
    }

    /// Serves the rest of the request as `target` (`None`: anonymously).
    fn assume(&mut self, target: Option<String>) {
        let identity = match &target {
            None => Identity::Anonymous,
            Some(ndn) => {
                let h = std::sync::Arc::clone(&self.h);
                let view = self.bind_view();
                let account =
                    Self::lookup_view(h.directory(), view.as_ref(), ndn).map(|(e, id)| Account {
                        entry: e.into_owned(),
                        id,
                    });
                Identity::Bound {
                    principal: ndn.clone(),
                    dn: Some(ndn.clone()),
                    class: self.class_for(ndn, account.as_ref(), view.as_ref()),
                }
            }
        };
        let was = std::mem::replace(&mut self.identity, identity);
        let was_ndn = std::mem::replace(&mut self.bound_ndn, target);
        self.operation.restore.get_or_insert((was, was_ndn));
    }

    /// Forgets what the controls of the request changed.
    pub(super) fn end_operation(&mut self) {
        let done = std::mem::take(&mut self.operation);
        if let Some((identity, ndn)) = done.restore {
            self.identity = identity;
            self.bound_ndn = ndn;
        }
    }

    /// Checks the controls of an operation other than a search, in request order, and
    /// applies them.
    pub(super) fn check_controls(
        &mut self,
        id: i64,
        controls: &[Control],
        op: ControlOp,
        tpl: &mut Tpl,
    ) -> Option<Outcome> {
        let mut manage = false;
        for (i, c) in controls.iter().enumerate() {
            let earlier = controls.get(..i).unwrap_or_default();
            let kind = match self.gate(id, c, earlier, op, tpl) {
                Gate::Skip => continue,
                Gate::Fail(o) => return Some(o),
                Gate::Apply(kind) => kind,
            };
            if kind == ControlKind::ManageDsaIt {
                if let Some(situation) = self.manage_dsa_it_fault(c, manage) {
                    tpl.situation = Some(situation);
                    return Some(Outcome::ProtocolError);
                }
                manage = true;
            }
            let undecodable = self.undecodable(c);
            if let Some(o) = self.apply_control(&kind, c, undecodable.as_ref(), tpl) {
                return Some(o);
            }
        }
        // A text left by a control is not carried onto the result of a write or a bind.
        if !matches!(op, ControlOp::Compare | ControlOp::Extended) {
            self.operation.note = None;
        }
        None
    }

    /// The persona's answer to a value of control `c` that cannot be read.
    pub(super) fn undecodable(&self, c: &Control) -> Option<Diagnostic> {
        let oid = lossy(&c.oid);
        self.p
            .controls
            .iter()
            .find(|s| s.oid == oid)
            .and_then(|s| s.faults.undecodable.clone())
    }
}

/// `text` after `prefix`, compared without case.
fn strip_prefix_ci<'a>(text: &'a str, prefix: &str) -> Option<&'a str> {
    let head = text.get(..prefix.len())?;
    head.eq_ignore_ascii_case(prefix)
        .then(|| text.get(prefix.len()..))
        .flatten()
}

/// The fault of `c` against its spec, given the controls before it.
fn fault_of<'s>(spec: &'s ControlSpec, c: &Control, earlier: &[Control]) -> Option<&'s Diagnostic> {
    let f = &spec.faults;
    let value = c.value.as_ref().map(|v| v.0.as_slice());
    let repeated = || {
        earlier.iter().any(|e| {
            let oid = lossy(&e.oid);
            oid == spec.oid || spec.conflicts_with.contains(&oid)
        })
    };
    let when = |fault: &'s Option<Diagnostic>, holds: bool| fault.as_ref().filter(|_| holds);
    when(&f.critical, c.critical())
        .or_else(|| when(&f.not_critical, !c.critical()))
        .or_else(|| f.repeated.as_ref().filter(|_| repeated()))
        .or_else(|| when(&f.value_absent, value.is_none()))
        .or_else(|| when(&f.value_empty, value.is_some_and(<[u8]>::is_empty)))
        .or_else(|| when(&f.value_present, value.is_some()))
        .or_else(|| when(&f.value_nonempty, value.is_some_and(|v| !v.is_empty())))
}
