//! What is recorded about a request that is not performed: the event of its operation
//! with the credentials it carried, and, where its bytes cannot be read, the bytes.
//!
//! An anomaly never carries the bytes of a request that can hold a secret: it names the
//! place, the length and a reason, and the bytes go into a credential event.

use std::sync::Arc;

use rsh_base::{CapturedCredential, CapturedSecret};

use super::bind::split_name;
use super::{Conn, Incoming, control, lossy, search};
use crate::ber::DecodeCtx;
use crate::events::{AnomalyKind, BindEvent, LdapEvent};
use crate::filter::Filter;
use crate::msg::{CompareRequest, Control, ProtocolOp};
use crate::octets::Octets;
use crate::persona::{ControlKind, Outcome, Reaction};
use crate::secrets::{self, PASSWORD_NAMES};

/// The assertion control (RFC 4528) and the matched values control (RFC 3876).
const ASSERTION_OID: &str = "1.3.6.1.1.12";
const MATCHED_VALUES_OID: &str = "1.2.826.0.1.3344810.2.3";

/// The password modify extended operation (RFC 3062).
pub(crate) const PASSWD_MODIFY_OID: &str = "1.3.6.1.4.1.4203.1.11.1";

/// What a run of received bytes is, as far as secrets go.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Holds {
    /// Nothing that can be a secret: an anomaly may carry the bytes.
    Nothing,
    /// A bind request.
    Bind,
    /// A password modify request.
    PasswordModify,
    /// Anything else that names a password attribute or cannot be told.
    Other,
}

/// Classifies `raw`; `names` are the schema's password attributes.
pub(crate) fn holds<'a>(raw: &[u8], names: impl IntoIterator<Item = &'a str>) -> Holds {
    if mentions(raw, PASSWD_MODIFY_OID) {
        return Holds::PasswordModify;
    }
    let names: Vec<&str> = names.into_iter().collect();
    let named = || {
        PASSWORD_NAMES
            .iter()
            .chain(&names)
            .any(|n| mentions(raw, n))
    };
    let number = operation_number(raw);
    // A bind behind garbage, or inside a message that declares too long a length.
    if number != Some(0) && (1..raw.len()).any(|i| envelope(raw, i) == Some(0)) {
        return Holds::Bind;
    }
    // Application tags: bind 0, unbind 2, delete 10, abandon 16, extended 23.
    match number {
        Some(0) => Holds::Bind,
        Some(23) => Holds::Other,
        Some(2 | 10 | 16) => Holds::Nothing,
        Some(_) if named() => Holds::Other,
        Some(_) => Holds::Nothing,
        // An envelope cut or bent before its operation: what follows cannot be told.
        None if raw.first() == Some(&0x30) && raw.len() >= 8 => Holds::Other,
        None if named() => Holds::Other,
        None => Holds::Nothing,
    }
}

fn mentions(raw: &[u8], name: &str) -> bool {
    let n = name.as_bytes();
    !n.is_empty() && raw.windows(n.len()).any(|w| w.eq_ignore_ascii_case(n))
}

/// A BER length (`None` inside: indefinite).
fn length(bytes: &mut impl Iterator<Item = u8>) -> Option<Option<usize>> {
    let first = bytes.next()?;
    if first < 0x80 {
        return Some(Some(usize::from(first)));
    }
    if first == 0x80 {
        return Some(None);
    }
    let mut n = 0usize;
    for _ in 0..(first & 0x7f) {
        n = n
            .checked_mul(256)?
            .checked_add(usize::from(bytes.next()?))?;
    }
    Some(Some(n))
}

/// The application tag number of the operation in `raw`, where it starts like an LDAP
/// message as far as that.
fn operation_number(raw: &[u8]) -> Option<u32> {
    let mut bytes = raw.iter().copied();
    if bytes.next()? != 0x30 {
        return None;
    }
    length(&mut bytes)?;
    if bytes.next()? != 0x02 {
        return None;
    }
    for _ in 0..length(&mut bytes)?? {
        bytes.next()?;
    }
    let tag = bytes.next()?;
    if tag & 0xC0 != 0x40 {
        return None;
    }
    if tag & 0x1F != 0x1F {
        return Some(u32::from(tag & 0x1F));
    }
    let mut n = 0u32;
    loop {
        let b = bytes.next()?;
        n = n.checked_mul(128)?.checked_add(u32::from(b & 0x7F))?;
        if b & 0x80 == 0 {
            return Some(n);
        }
    }
}

/// The operation of the message that starts at `at`, where there is a whole envelope
/// there: a sequence, a message identifier of one to four bytes and a request's tag.
fn envelope(raw: &[u8], at: usize) -> Option<u32> {
    let rest = raw.get(at..)?;
    let mut bytes = rest.iter().copied();
    if bytes.next()? != 0x30 {
        return None;
    }
    length(&mut bytes)??;
    if bytes.next()? != 0x02 || !(1..=4).contains(&bytes.next()?) {
        return None;
    }
    operation_number(rest).filter(|n| matches!(n, 0 | 2 | 3 | 6 | 8 | 10 | 12 | 14 | 16 | 23))
}

/// Where bytes that frame nothing stop: at the next request, when what starts `raw` is
/// not an LDAP message at all.
pub(crate) fn garbage_end(raw: &[u8]) -> usize {
    if operation_number(raw).is_some() {
        return raw.len();
    }
    (1..raw.len())
        .find(|i| envelope(raw, *i).is_some())
        .unwrap_or(raw.len())
}

/// Header and content lengths of the element at the start of `raw`, where its header is
/// there and definite.
fn element(raw: &[u8]) -> Option<(usize, usize)> {
    let mut at = 1usize;
    if raw.first()? & 0x1f == 0x1f {
        while raw.get(at)? & 0x80 != 0 {
            at = at.checked_add(1).filter(|n| *n <= 5)?;
        }
        at = at.checked_add(1)?;
    }
    let first = *raw.get(at)?;
    at = at.checked_add(1)?;
    if first < 0x80 {
        return Some((at, usize::from(first)));
    }
    let count = usize::from(first & 0x7f);
    if count == 0 || count > 4 {
        return None;
    }
    let mut length = 0usize;
    for _ in 0..count {
        length = length
            .checked_mul(256)?
            .checked_add(usize::from(*raw.get(at)?))?;
        at = at.checked_add(1)?;
    }
    Some((at, length))
}

/// Whether what there is of `tail` can be the start of a request's envelope.
fn may_start_request(tail: &[u8]) -> bool {
    let mut bytes = tail.iter().copied();
    if bytes.next() != Some(0x30) {
        return false;
    }
    let Some(first) = bytes.next() else {
        return true;
    };
    if first == 0x80 || first > 0x84 {
        return false;
    }
    for _ in 0..first.saturating_sub(0x80) {
        if bytes.next().is_none() {
            return true;
        }
    }
    if bytes.next().is_some_and(|b| b != 0x02) {
        return false;
    }
    !bytes.next().is_some_and(|b| !(1..=4).contains(&b))
}

/// The start of a request that a wrong declared length cuts apart from the rest of it.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct CutApart {
    /// Its bytes so far, as the request is to be read.
    pub bytes: Vec<u8>,
    /// How much of the frame stays a thing of its own.
    pub keep: usize,
}

/// Whether `bytes` start like a request.
pub(crate) fn is_request(bytes: &[u8]) -> bool {
    envelope(bytes, 0).is_some()
}

/// The request that `frame`, which did not decode, leaves in two pieces at its declared
/// length: its own, where its operation says it goes on behind the end, or one that starts
/// inside it and goes on behind it.
pub(crate) fn cut_apart(frame: &[u8], max: usize) -> Option<CutApart> {
    if let Some(cut) = longer_than_said(frame, max) {
        return Some(cut);
    }
    let mut at = 1;
    while at < frame.len() {
        let tail = frame.get(at..)?;
        if envelope(frame, at).is_some() {
            let (header, content) = element(tail)?;
            let length = header.checked_add(content)?;
            if length <= tail.len() {
                at = at.saturating_add(length);
                continue;
            }
            return (length <= max).then(|| CutApart {
                bytes: tail.to_vec(),
                keep: at,
            });
        }
        // Too little of it is here to say what it is: the frame keeps what it has.
        if tail.len() <= 12 && may_start_request(tail) && operation_number(tail).is_none() {
            return Some(CutApart {
                bytes: tail.to_vec(),
                keep: frame.len(),
            });
        }
        at = at.saturating_add(1);
    }
    None
}

/// A message whose operation is longer than the message says it is, with its envelope
/// put right.
fn longer_than_said(frame: &[u8], max: usize) -> Option<CutApart> {
    if frame.first() != Some(&0x30) {
        return None;
    }
    let (header, _) = element(frame)?;
    let id = frame.get(header..)?;
    if id.first() != Some(&0x02) {
        return None;
    }
    let (id_header, id_length) = element(id)?;
    let op_at = header.checked_add(id_header)?.checked_add(id_length)?;
    let op = frame.get(op_at..)?;
    // Bind, search, modify, add, compare, extended: what can carry a secret.
    if op
        .first()
        .is_none_or(|tag| tag & 0xc0 != 0x40 || !matches!(tag & 0x1f, 0 | 3 | 6 | 8 | 14 | 23))
    {
        return None;
    }
    let (op_header, op_length) = element(op)?;
    let end = op_at.checked_add(op_header)?.checked_add(op_length)?;
    if end <= frame.len() || end > max {
        return None;
    }
    let content = end.checked_sub(header)?;
    let mut bytes = vec![0x30];
    crate::ber::push_len(&mut bytes, content, crate::ber::LengthForm::Minimal);
    bytes.extend_from_slice(frame.get(header..)?);
    Some(CutApart { bytes, keep: 0 })
}

/// How far the request that starts `bytes` goes: its length once its header is there,
/// `Some(None)` while it is not, `None` when this is no request.
pub(crate) fn whole_length(bytes: &[u8]) -> Option<Option<usize>> {
    match element(bytes) {
        Some((header, content)) => {
            if bytes.first() != Some(&0x30) {
                return None;
            }
            let length = header.checked_add(content)?;
            // What is there must still look like a request.
            (envelope(bytes, 0).is_some() || bytes.len() < header.saturating_add(8))
                .then_some(Some(length))
        }
        None => (bytes.len() <= 12 && may_start_request(bytes)).then_some(None),
    }
}

/// The event that keeps the bytes of a request that cannot be read and can hold a
/// secret.
pub(crate) fn unread_event(
    holds: Holds,
    message_id: i64,
    result_code: i64,
    tls: bool,
    bytes: Vec<u8>,
) -> Option<LdapEvent> {
    let credential = |mechanism: &str| CapturedCredential {
        mechanism: mechanism.into(),
        username: None,
        domain: None,
        workstation: None,
        secret: CapturedSecret::PlaintextBytes { password: bytes },
    };
    Some(match holds {
        Holds::Nothing => return None,
        Holds::Bind => LdapEvent::Bind(BindEvent {
            message_id,
            version: 0,
            name: Octets::default(),
            method: "unread".into(),
            mechanism: None,
            leg: 1,
            credential: Some(credential("ldap-unread-bind")),
            decision: None,
            outcome: Outcome::ProtocolError,
            result_code,
            principal: None,
            entry_dn: None,
            tls,
            channel_binding: None,
            layer: None,
        }),
        Holds::PasswordModify => LdapEvent::PasswordModify {
            message_id,
            user_identity: None,
            credential: credential("ldap-password-modify"),
            new_password: None,
            outcome: Outcome::ProtocolError,
        },
        Holds::Other => LdapEvent::PasswordWrite {
            message_id,
            dn: Octets::default(),
            attribute: "unread-request".into(),
            credential: credential("ldap-unread-request"),
        },
    })
}

/// The outcome the request is recorded with when it meets reaction `r`.
pub(super) fn outcome_of(r: Reaction) -> Outcome {
    match r {
        Reaction::Notice { outcome }
        | Reaction::NoticeTwice { outcome }
        | Reaction::NoticeKept { outcome }
        | Reaction::Respond { outcome, .. } => outcome,
        Reaction::Ignore | Reaction::Close | Reaction::Stall => Outcome::ProtocolError,
    }
}

impl Conn {
    /// A password outside a bind or a password modify, in the event of its own.
    pub(super) fn keep_password(
        &mut self,
        id: i64,
        dn: &Octets,
        attribute: &Octets,
        mechanism: &str,
        secret: CapturedSecret,
    ) {
        let (user, domain) = split_name(&lossy(dn));
        self.emit(LdapEvent::PasswordWrite {
            message_id: id,
            dn: dn.clone(),
            attribute: lossy(attribute),
            credential: CapturedCredential {
                mechanism: mechanism.into(),
                username: Some(user),
                domain,
                workstation: None,
                secret,
            },
        });
    }

    /// The compare event, its value hidden where it is a password.
    pub(super) fn emit_compare(
        &mut self,
        id: i64,
        c: CompareRequest,
        outcome: Outcome,
        result_code: i64,
    ) {
        let h = Arc::clone(&self.h);
        let schema = h.directory().schema();
        let mut value = c.ava.value;
        if let Some(secret) = secrets::take(schema, &c.ava.attribute.0, &mut value) {
            self.keep_password(id, &c.dn, &c.ava.attribute, "ldap-password-compare", secret);
        }
        self.emit(LdapEvent::Compare {
            message_id: id,
            dn: c.dn,
            attribute: c.ava.attribute,
            value,
            outcome,
            result_code,
        });
    }

    /// Takes the passwords a filter asserts out of it. `true` when there was one.
    pub(super) fn take_asserted(&mut self, id: i64, dn: &Octets, filter: &mut Filter) -> bool {
        let h = Arc::clone(&self.h);
        let mut taken = Vec::new();
        secrets::take_from_filter(h.directory().schema(), filter, &mut taken);
        let any = !taken.is_empty();
        for t in taken {
            self.keep_password(id, dn, &t.attribute, "ldap-password-filter", t.secret);
        }
        any
    }

    /// Assertion and matched-values controls carry filters. One that asserts a password, or
    /// that names a password attribute and does not read, is hidden whole and kept whole in
    /// a credential event.
    pub(super) fn take_control_passwords(
        &mut self,
        id: i64,
        dn: &Octets,
        controls: &mut [Control],
    ) {
        let h = Arc::clone(&self.h);
        let schema = h.directory().schema();
        let ctx = DecodeCtx::new(self.p.limits.decode, self.p.tolerance);
        for c in controls {
            let Some(value) = &c.value else {
                continue;
            };
            if !self.carries_filters(&c.oid) || !secrets::names_password(schema, &value.0) {
                continue;
            }
            let mut filters = match search::parse_assertion(Some(&value.0), &ctx) {
                Ok(f) => Some(vec![f]),
                Err(_) => None,
            };
            if filters.is_none() {
                // Read strictly: a value that does not read whole is taken to assert one.
                filters = control::parse_values_filter(&value.0, &ctx, false)
                    .ok()
                    .map(|read| read.items);
            }
            let asserts = filters.is_none_or(|mut filters| {
                let mut taken = Vec::new();
                for f in &mut filters {
                    secrets::take_from_filter(schema, f, &mut taken);
                }
                !taken.is_empty()
            });
            if asserts {
                let secret = CapturedSecret::PlaintextBytes {
                    password: value.0.clone(),
                };
                let hidden = secrets::stars(value);
                self.keep_password(id, dn, &c.oid, "ldap-password-filter", secret);
                c.value = Some(hidden);
            }
        }
    }

    fn carries_filters(&self, oid: &Octets) -> bool {
        let oid = lossy(oid);
        oid == ASSERTION_OID
            || oid == MATCHED_VALUES_OID
            || self.p.controls.iter().any(|s| {
                s.oid == oid
                    && matches!(
                        s.kind,
                        ControlKind::Assertion | ControlKind::MatchedValues { .. }
                    )
            })
    }

    pub(super) fn holds(&self, raw: &[u8]) -> Holds {
        holds(raw, self.h.directory().schema().password_names())
    }

    /// An anomaly about the bytes of a request. One that can hold a secret is named by
    /// its length only; where nothing else records the request (`unread`), its bytes go
    /// into a credential event.
    pub(super) fn request_anomaly(
        &mut self,
        kind: AnomalyKind,
        message_id: Option<i64>,
        detail: &str,
        deviations: Vec<crate::ber::Deviation>,
        raw: &[u8],
        unread: bool,
    ) {
        let holds = self.holds(raw);
        if holds == Holds::Nothing {
            // Past the point where framing was lost, a piece of a request cannot be told
            // from garbage: it is named, not quoted.
            let raw = if self.framing_lost && unread {
                &[]
            } else {
                raw
            };
            self.anomaly(kind, message_id, detail, deviations, raw);
            return;
        }
        let detail = format!("{detail} ({} bytes withheld)", raw.len());
        self.anomaly(kind, message_id, detail, deviations, &[]);
        if unread {
            self.keep_bytes(message_id, holds, raw);
        }
    }

    pub(super) fn keep_bytes(&mut self, message_id: Option<i64>, holds: Holds, raw: &[u8]) {
        let cap = self.p.limits.max_event_bytes;
        let bytes = raw.get(..raw.len().min(cap)).unwrap_or_default().to_vec();
        let code = self
            .result(Outcome::ProtocolError, &super::Tpl::default())
            .code;
        let message_id = message_id.unwrap_or(0);
        if let Some(event) = unread_event(holds, message_id, code, self.tls, bytes) {
            if holds == Holds::Bind {
                self.summary.binds = self.summary.binds.saturating_add(1);
            }
            self.emit(event);
        }
    }

    /// Records a request that is answered, or dropped, without being performed: the
    /// event of its operation, with the credentials it carried.
    pub(super) fn record_refused(
        &mut self,
        id: i64,
        op: ProtocolOp,
        controls: &[Control],
        filter_raw: Option<Vec<u8>>,
        raw: &[u8],
        outcome: Outcome,
    ) {
        match op {
            ProtocolOp::BindRequest(b) => self.record_bind(id, &b, outcome),
            ProtocolOp::SearchRequest(s) => {
                let filter_raw = filter_raw.unwrap_or_default();
                self.record_search(id, &s, controls.to_vec(), filter_raw, outcome);
            }
            op @ (ProtocolOp::AddRequest(_)
            | ProtocolOp::ModifyRequest(_)
            | ProtocolOp::DelRequest(_)
            | ProtocolOp::ModifyDnRequest(_)) => self.record_write(id, &op, controls, outcome),
            ProtocolOp::CompareRequest(c) => {
                let result_code = self.result(outcome, &super::Tpl::default()).code;
                self.emit_compare(id, c, outcome, result_code);
            }
            ProtocolOp::ExtendedRequest { name, value } => {
                self.record_extended(id, name, value, outcome);
            }
            ProtocolOp::AbandonRequest(target) => self.emit(LdapEvent::Abandon {
                message_id: id,
                target,
                effective: false,
            }),
            ProtocolOp::UnbindRequest => self.emit(LdapEvent::Unbind { message_id: id }),
            ProtocolOp::Unknown { .. } => self.request_anomaly(
                AnomalyKind::UnknownOperation,
                Some(id),
                "unknown operation",
                Vec::new(),
                raw,
                true,
            ),
            _ => self.request_anomaly(
                AnomalyKind::ResponseFromClient,
                Some(id),
                "response from the client",
                Vec::new(),
                raw,
                true,
            ),
        }
    }

    /// Records the requests among `held`, which are dropped unperformed; `true` when one
    /// of them can hold a secret.
    pub(super) fn record_dropped(&mut self, held: Vec<Incoming>) -> bool {
        let mut secret = false;
        for incoming in held {
            match incoming {
                Incoming::Msg { decoded, raw } => {
                    secret |= self.holds(&raw) != Holds::Nothing;
                    let id = decoded.message.message_id;
                    let controls = decoded.message.controls.unwrap_or_default();
                    self.record_refused(
                        id,
                        decoded.message.op,
                        &controls,
                        decoded.filter_raw,
                        &raw,
                        Outcome::ProtocolError,
                    );
                }
                Incoming::Unframeable { raw, .. } => {
                    let holds = self.holds(&raw);
                    secret |= holds != Holds::Nothing;
                    self.keep_bytes(None, holds, &raw);
                    self.framing_lost = true;
                }
                Incoming::Bad { raw, .. } => {
                    let holds = self.holds(&raw);
                    secret |= holds != Holds::Nothing;
                    self.keep_bytes(None, holds, &raw);
                    self.framing_lost = true;
                }
                Incoming::Wrapped { raw } => {
                    let holds = self.holds(&raw);
                    secret |= holds != Holds::Nothing;
                    self.keep_bytes(None, holds, &raw);
                }
            }
        }
        secret
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    proptest! {
        /// Whatever was received, looking for a request cut apart ends and stays inside.
        #[test]
        fn looking_for_a_cut_survives_any_bytes(
            bytes in proptest::collection::vec(prop_oneof![
                Just(0x30u8), Just(0x02), Just(0x01), Just(0x60), Just(0x63), Just(0x84),
                Just(0x81), Just(0x7f), Just(0xff), any::<u8>(),
            ], 0..300),
        ) {
            if let Some(cut) = cut_apart(&bytes, 4096) {
                prop_assert!(cut.keep <= bytes.len());
                prop_assert!(cut.bytes.len() <= bytes.len() + 6);
                let _ = whole_length(&cut.bytes);
            }
            let _ = whole_length(&bytes);
            let _ = is_request(&bytes);
        }
    }

    #[test]
    fn classification_of_received_bytes() {
        let none = std::iter::empty::<&str>;
        // Bind, plain, cut short, with a long-form length and a high-form tag.
        let bind = [0x30, 0x0c, 0x02, 0x01, 0x01, 0x60, 0x07, 0x02, 0x01, 0x03];
        assert_eq!(holds(&bind, none()), Holds::Bind);
        assert_eq!(holds(&bind[..6], none()), Holds::Bind);
        assert_eq!(
            holds(&[0x30, 0x84, 0, 0, 0, 9, 0x02, 0x01, 0x01, 0x60], none()),
            Holds::Bind
        );
        assert_eq!(
            holds(&[0x30, 0x80, 0x02, 0x01, 0x01, 0x7f, 0x00], none()),
            Holds::Bind
        );
        // A search that names no password, and one that does.
        let search = [0x30, 0x05, 0x02, 0x01, 0x01, 0x63, 0x00];
        assert_eq!(holds(&search, none()), Holds::Nothing);
        let mut named = search.to_vec();
        named.extend_from_slice(b"USERPassword");
        assert_eq!(holds(&named, none()), Holds::Other);
        let mut marked = search.to_vec();
        marked.extend_from_slice(b"sambaNTPassword");
        assert_eq!(holds(&marked, ["sambantpassword"]), Holds::Other);
        assert_eq!(
            holds(PASSWD_MODIFY_OID.as_bytes(), none()),
            Holds::PasswordModify
        );
        // Not LDAP, or too short to hold anything.
        assert_eq!(holds(b"GET / HTTP/1.1\r\n\r\n", none()), Holds::Nothing);
        assert_eq!(holds(&[0x30, 0x10, 0x02], none()), Holds::Nothing);
        assert_eq!(holds(&[0x30; 16], none()), Holds::Other);
        assert_eq!(holds(&[], none()), Holds::Nothing);
    }

    proptest::proptest! {
        #[test]
        fn classification_never_panics(raw in proptest::collection::vec(proptest::num::u8::ANY, 0..64)) {
            let _ = holds(&raw, ["x"]);
        }
    }
}
