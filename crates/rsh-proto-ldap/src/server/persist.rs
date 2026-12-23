//! Searches that stay open: persistent search (draft-ietf-ldapext-psearch) and content
//! synchronisation (RFC 4533, refreshOnly and refreshAndPersist), both served from the
//! changes the bound principal makes in its write overlay; and the cancel operation
//! (RFC 3909) that ends them.
//!
//! Only the principal's own overlay changes exist for it (the shared directory never
//! changes), so a sync cookie is the principal's change sequence number rendered through the
//! persona's template. Changes made on other connections of the same principal wake the
//! connection through [`crate::overlay::WriteOverlay::changed`].

use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash, Hasher};
use std::sync::Arc;

use super::{Conn, Tpl};
use crate::ber::{self, DecodeCtx, LengthForm, Reader, Tag};
use crate::dn;
use crate::eval::{EntryView, Evaluator, Tri};
use crate::events::EndReason;
use crate::filter::Filter;
use crate::msg::{Control, ProtocolOp, SearchResultEntry};
use crate::octets::Octets;
use crate::overlay::{ChangeKind, ChangeRecord};
use crate::persona::Outcome;
use crate::store::{DirectoryStore, Entry};

/// What an open search sends on changes.
#[derive(Clone, Debug)]
pub(crate) enum PersistMode {
    Psearch {
        change_types: i64,
        return_ecs: bool,
        ecn_oid: Option<String>,
    },
    Sync(SyncParams),
}

/// Content-synchronisation parameters of a search.
#[derive(Clone, Debug)]
pub(crate) struct SyncParams {
    pub state_oid: String,
    pub done_oid: String,
    pub info_name: Option<String>,
    pub uuid_attribute: Option<String>,
    pub cookie_template: String,
    pub refresh_deletes: bool,
}

/// An open persistent or synchronising search.
#[derive(Clone, Debug)]
pub(crate) struct Persistent {
    pub message_id: i64,
    pub mode: PersistMode,
    pub base_ndn: String,
    pub scope: i64,
    pub filter: Filter,
    pub attributes: Vec<Octets>,
    pub types_only: bool,
    /// Last change sequence number already processed.
    pub seen: u64,
}

/// Sync request control value (RFC 4533 §2.2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SyncRequest {
    /// 1 refreshOnly, 3 refreshAndPersist.
    pub mode: i64,
    pub cookie: Option<Vec<u8>>,
    /// Full content rather than an error when the cookie cannot be used.
    pub reload_hint: bool,
}

pub(crate) fn parse_sync_request(v: &[u8], ctx: &DecodeCtx) -> Option<SyncRequest> {
    let mut r = Reader::new(v, ctx);
    let seq = r.expect(Tag::SEQUENCE, "sync request").ok()?;
    let mut c = r.child(&seq).ok()?;
    let m = c.expect(Tag::ENUMERATED, "mode").ok()?;
    let mode = c.integer(&m).ok()?;
    if mode != 1 && mode != 3 {
        return None;
    }
    let mut cookie = None;
    if let Some(t) = c.read_if(Tag::OCTET_STRING).ok()? {
        cookie = Some(c.octets(&t).ok()?);
    }
    let mut reload_hint = false;
    if let Some(t) = c.read_if(Tag::BOOLEAN).ok()? {
        reload_hint = c.boolean(&t).ok()?;
    }
    Some(SyncRequest {
        mode,
        cookie,
        reload_hint,
    })
}

/// Persistent search control value: (changeTypes, changesOnly, returnECs).
pub(crate) fn parse_psearch(v: &[u8], ctx: &DecodeCtx) -> Option<(i64, bool, bool)> {
    let mut r = Reader::new(v, ctx);
    let seq = r.expect(Tag::SEQUENCE, "persistent search").ok()?;
    let mut c = r.child(&seq).ok()?;
    let t = c.expect(Tag::INTEGER, "changeTypes").ok()?;
    let types = c.integer(&t).ok()?;
    let o = c.expect(Tag::BOOLEAN, "changesOnly").ok()?;
    let changes_only = c.boolean(&o).ok()?;
    let e = c.expect(Tag::BOOLEAN, "returnECs").ok()?;
    let return_ecs = c.boolean(&e).ok()?;
    if !(1..=15).contains(&types) {
        return None;
    }
    Some((types, changes_only, return_ecs))
}

/// Cancel request value: the message ID to cancel.
pub(crate) fn parse_cancel(v: &[u8], ctx: &DecodeCtx) -> Option<i64> {
    let mut r = Reader::new(v, ctx);
    let seq = r.expect(Tag::SEQUENCE, "cancel").ok()?;
    let mut c = r.child(&seq).ok()?;
    let t = c.expect(Tag::INTEGER, "cancelID").ok()?;
    c.integer(&t).ok()
}

/// The cookie text for `seq`.
pub(crate) fn render_cookie(template: &str, seq: u64) -> Vec<u8> {
    template.replacen("{seq}", &seq.to_string(), 1).into_bytes()
}

/// The sequence number a cookie carries, `None` when it does not follow the template.
pub(crate) fn parse_cookie(template: &str, cookie: &[u8]) -> Option<u64> {
    let (pre, post) = template.split_once("{seq}")?;
    let text = std::str::from_utf8(cookie).ok()?;
    let digits = text.strip_prefix(pre)?.strip_suffix(post)?;
    if digits.is_empty() || digits.len() > 20 || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    digits.parse().ok()
}

/// The 16-byte entry UUID: from `attr` when it holds RFC 4122 text, else derived from the
/// normalised DN (stable for the decoy's lifetime).
pub(crate) fn entry_uuid(entry: &Entry, attr: Option<&str>) -> [u8; 16] {
    if let Some(a) = attr
        && let Some(v) = entry
            .get(&a.to_ascii_lowercase())
            .and_then(|x| x.values.first())
    {
        let hexed: String = String::from_utf8_lossy(&v.bytes)
            .chars()
            .filter(|c| *c != '-')
            .collect();
        if let Ok(b) = hex::decode(hexed)
            && let Ok(arr) = <[u8; 16]>::try_from(b.as_slice())
        {
            return arr;
        }
    }
    let mut out = [0u8; 16];
    for (i, half) in out.chunks_mut(8).enumerate() {
        let mut h = DefaultHasher::new();
        i.hash(&mut h);
        entry.ndn.hash(&mut h);
        half.copy_from_slice(&h.finish().to_be_bytes());
    }
    // Version 4 / variant 1 bits, as random UUIDs carry.
    if let Some(b) = out.get_mut(6) {
        *b = (*b & 0x0f) | 0x40;
    }
    if let Some(b) = out.get_mut(8) {
        *b = (*b & 0x3f) | 0x80;
    }
    out
}

fn seq_of(items: &[Vec<u8>]) -> Vec<u8> {
    ber::tlv(Tag::SEQUENCE, &items.concat(), LengthForm::Minimal)
}

/// Sync State control value: state 0 present, 1 add, 2 modify, 3 delete.
pub(crate) fn sync_state(state: i64, uuid: &[u8; 16], cookie: Option<&[u8]>) -> Vec<u8> {
    let mut items = vec![
        ber::tlv(
            Tag::ENUMERATED,
            &ber::int_content(state),
            LengthForm::Minimal,
        ),
        ber::tlv(Tag::OCTET_STRING, uuid, LengthForm::Minimal),
    ];
    if let Some(c) = cookie {
        items.push(ber::tlv(Tag::OCTET_STRING, c, LengthForm::Minimal));
    }
    seq_of(&items)
}

/// Sync Done control value.
pub(crate) fn sync_done(cookie: &[u8], refresh_deletes: bool) -> Vec<u8> {
    let mut items = vec![ber::tlv(Tag::OCTET_STRING, cookie, LengthForm::Minimal)];
    if refresh_deletes {
        items.push(ber::tlv(Tag::BOOLEAN, &[0xff], LengthForm::Minimal));
    }
    seq_of(&items)
}

/// syncInfoValue ending the refresh stage: refreshDelete `[1]` after a delete phase,
/// refreshPresent `[2]` after a present phase, each `{ cookie, refreshDone TRUE }` (TRUE
/// is the default, so it is omitted).
pub(crate) fn sync_info_refresh_done(cookie: &[u8], delete_phase: bool) -> Vec<u8> {
    let inner = ber::tlv(Tag::OCTET_STRING, cookie, LengthForm::Minimal);
    let choice = if delete_phase { 1 } else { 2 };
    ber::tlv(Tag::ctx(choice, true), &inner, LengthForm::Minimal)
}

/// Entry change notification value.
fn ecn_value(kind: ChangeKind, previous: Option<&str>) -> Vec<u8> {
    let mut items = vec![ber::tlv(
        Tag::ENUMERATED,
        &ber::int_content(kind.psearch_bit()),
        LengthForm::Minimal,
    )];
    if let (ChangeKind::ModifyDn, Some(p)) = (kind, previous) {
        items.push(ber::tlv(
            Tag::OCTET_STRING,
            p.as_bytes(),
            LengthForm::Minimal,
        ));
    }
    seq_of(&items)
}

impl Conn {
    /// Whether `ndn` lies in the scope of a search of `base` with `scope`.
    pub(crate) fn in_scope(ndn: &str, base: &str, scope: i64) -> bool {
        match scope {
            0 => ndn == base,
            1 => !ndn.is_empty() && dn::split_first(ndn).1 == base && ndn != base,
            3 => ndn != base && dn::is_under(ndn, base),
            _ => dn::is_under(ndn, base),
        }
    }

    /// Whether `change` concerns the open search `ps` (scope, access, filter).
    fn change_matches(
        &self,
        store: &dyn DirectoryStore,
        ps: &Persistent,
        c: &ChangeRecord,
    ) -> bool {
        if !Self::in_scope(&c.ndn, &ps.base_ndn, ps.scope) {
            return false;
        }
        let eid = store.lookup(&c.ndn);
        if self.entry_hidden(&c.entry, eid) {
            return false;
        }
        let p = Arc::clone(&self.p);
        let hidden = self.hidden_keys();
        let bound = self.bound_ndn.clone();
        let self_only = self.self_only_keys();
        let entry_rule = move |k: &str, e: &Entry| -> bool {
            self_only.contains(k) && bound.as_deref() != Some(&*e.ndn)
        };
        let view = self.overlay_view();
        let ev = Evaluator::new(
            store,
            &p.matching,
            &hidden,
            self.env.now(),
            p.limits.max_filter_steps,
        )
        .with_entry_hidden(&entry_rule)
        .with_overlay(view.as_ref());
        matches!(
            ev.eval(
                &ps.filter,
                EntryView {
                    entry: &c.entry,
                    id: eid
                }
            ),
            Ok(Tri::True)
        )
    }

    /// Sends the changes recorded since each open search last looked.
    pub(crate) async fn push_persistent(&mut self) -> Result<(), EndReason> {
        if self.persist.is_empty() {
            return Ok(());
        }
        let Some(principal) = self.identity.principal().map(str::to_owned) else {
            return Ok(());
        };
        let h = Arc::clone(&self.h);
        let Some(overlay) = h.overlay() else {
            return Ok(());
        };
        let store = h.directory();
        let mut list = std::mem::take(&mut self.persist);
        let mut result = Ok(());
        for ps in &mut list {
            let (changes, _) = overlay.changes_since(&principal, ps.seen);
            for c in changes {
                ps.seen = c.seq;
                if !self.change_matches(store, ps, &c) {
                    continue;
                }
                if let Err(e) = self.send_change(store, ps, &c).await {
                    result = Err(e);
                    break;
                }
            }
            if result.is_err() {
                break;
            }
        }
        // Searches opened while sending (none can be) and the processed list.
        list.append(&mut self.persist);
        self.persist = list;
        result
    }

    async fn send_change(
        &mut self,
        store: &dyn DirectoryStore,
        ps: &Persistent,
        c: &ChangeRecord,
    ) -> Result<(), EndReason> {
        let eid = store.lookup(&c.ndn);
        let schema = store.schema();
        let (controls, entry) = match &ps.mode {
            PersistMode::Psearch {
                change_types,
                return_ecs,
                ecn_oid,
            } => {
                if change_types & c.kind.psearch_bit() == 0 {
                    return Ok(());
                }
                let sel = self.selection(&ps.attributes, schema);
                let refs = self.attr_refs(store, &c.entry);
                let view = self.overlay_view();
                let p = Arc::clone(&self.p);
                let none = |_: &str| false;
                let seen = self.seeing(store, &p, &none, view.as_ref());
                let (msg, _) = self.render(
                    store,
                    &c.entry.dn,
                    &c.ndn,
                    refs,
                    Some((&c.entry, eid)),
                    Some(&seen),
                    &sel,
                    ps.types_only,
                    &[],
                );
                let controls = match (return_ecs, ecn_oid) {
                    (true, Some(oid)) => Some(vec![Control {
                        oid: Octets::from(oid.as_str()),
                        criticality: None,
                        value: Some(Octets(ecn_value(c.kind, c.previous_dn.as_deref()))),
                    }]),
                    _ => None,
                };
                (controls, msg)
            }
            PersistMode::Sync(sp) => {
                let uuid = entry_uuid(&c.entry, sp.uuid_attribute.as_deref());
                let cookie = render_cookie(&sp.cookie_template, c.seq);
                let (state, msg) = if c.kind == ChangeKind::Delete {
                    (
                        3,
                        SearchResultEntry {
                            dn: Octets::from(&*c.entry.dn),
                            attributes: Vec::new(),
                        },
                    )
                } else {
                    let sel = self.selection(&ps.attributes, schema);
                    let refs = self.attr_refs(store, &c.entry);
                    let view = self.overlay_view();
                    let p = Arc::clone(&self.p);
                    let none = |_: &str| false;
                    let seen = self.seeing(store, &p, &none, view.as_ref());
                    let (msg, _) = self.render(
                        store,
                        &c.entry.dn,
                        &c.ndn,
                        refs,
                        Some((&c.entry, eid)),
                        Some(&seen),
                        &sel,
                        ps.types_only,
                        &[],
                    );
                    (if c.kind == ChangeKind::Add { 1 } else { 2 }, msg)
                };
                let ctl = Control {
                    oid: Octets::from(sp.state_oid.as_str()),
                    criticality: None,
                    value: Some(Octets(sync_state(state, &uuid, Some(&cookie)))),
                };
                (Some(vec![ctl]), msg)
            }
        };
        self.summary.entries_returned = self.summary.entries_returned.saturating_add(1);
        self.send_msg(
            ps.message_id,
            ProtocolOp::SearchResultEntry(entry),
            controls,
        )
        .await
    }

    /// Ends the open search `target` with `outcome`; `false` when there is none.
    pub(crate) async fn end_persistent(
        &mut self,
        target: i64,
        outcome: Option<Outcome>,
    ) -> Result<bool, EndReason> {
        let Some(i) = self.persist.iter().position(|p| p.message_id == target) else {
            return Ok(false);
        };
        let ps = self.persist.remove(i);
        if let Some(o) = outcome {
            let res = self.result(o, &Tpl::default());
            let controls = match &ps.mode {
                PersistMode::Sync(sp) => {
                    let seq = self.overlay_seq();
                    Some(vec![Control {
                        oid: Octets::from(sp.done_oid.as_str()),
                        criticality: None,
                        value: Some(Octets(sync_done(
                            &render_cookie(&sp.cookie_template, seq),
                            false,
                        ))),
                    }])
                }
                PersistMode::Psearch { .. } => None,
            };
            self.send_msg(ps.message_id, ProtocolOp::SearchResultDone(res), controls)
                .await?;
        }
        Ok(true)
    }

    /// The principal's latest change sequence number.
    pub(crate) fn overlay_seq(&self) -> u64 {
        let Some(principal) = self.identity.principal() else {
            return 0;
        };
        self.h.overlay().map_or(0, |o| o.seq(principal))
    }

    /// Sends the incremental refresh of a sync search whose cookie carries `since`: the
    /// changes after it that concern the search, with their states. Returns the entries sent.
    pub(crate) async fn sync_incremental(
        &mut self,
        ps: &Persistent,
        since: u64,
    ) -> Result<u64, EndReason> {
        let Some(principal) = self.identity.principal().map(str::to_owned) else {
            return Ok(0);
        };
        let h = Arc::clone(&self.h);
        let Some(overlay) = h.overlay() else {
            return Ok(0);
        };
        let store = h.directory();
        let (changes, _) = overlay.changes_since(&principal, since);
        // Only the latest change of each entry matters to the client.
        let mut last: Vec<&ChangeRecord> = Vec::new();
        for c in changes.iter().rev() {
            if !last.iter().any(|x| x.ndn == c.ndn) {
                last.push(c);
            }
        }
        last.reverse();
        let mut sent = 0;
        for c in last {
            if !self.change_matches(store, ps, c) {
                continue;
            }
            self.send_change(store, ps, c).await?;
            sent += 1;
        }
        Ok(sent)
    }

    /// Whether the principal's change log still covers changes after `since`.
    pub(crate) fn sync_cookie_usable(&self, since: u64) -> bool {
        let Some(principal) = self.identity.principal() else {
            return since == 0;
        };
        let Some(o) = self.h.overlay() else {
            return since == 0;
        };
        let seq = o.seq(principal);
        if since > seq {
            return false;
        }
        !o.changes_since(principal, since).1
    }
}
