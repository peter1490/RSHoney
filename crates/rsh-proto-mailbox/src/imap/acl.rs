//! Access control lists (RFC 4314): the five commands, and the rights the other commands
//! need. The logged-in user owns every mailbox they see; the lists only change what that user
//! (and nobody else) can do in this decoy.

use std::sync::Arc;

use super::{R, Session, lossy};
use crate::events::AnomalyKind;
use crate::persona::{ImapAcl, ImapReply};
use crate::store::{Acl, StoreError};
use crate::template::Values;

/// A set of rights: one bit per lowercase letter and digit.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub(crate) struct Rights(u64);

fn bit(c: char) -> u64 {
    let i = match c {
        'a'..='z' => u32::from(c) - u32::from('a'),
        '0'..='9' => 26 + u32::from(c) - u32::from('0'),
        _ => return 0,
    };
    1u64.checked_shl(i).unwrap_or(0)
}

impl Rights {
    /// What a session has on a server without ACL.
    pub(crate) const ALL: Rights = Rights(u64::MAX);

    pub(crate) fn of(s: &str) -> Rights {
        Rights(s.chars().fold(0, |a, c| a | bit(c)))
    }

    pub(crate) fn has(self, c: char) -> bool {
        self.0 & bit(c) != 0
    }

    /// At least one of the rights in `s`.
    pub(crate) fn any(self, s: &str) -> bool {
        s.chars().any(|c| self.has(c))
    }

    pub(crate) fn union(self, o: Rights) -> Rights {
        Rights(self.0 | o.0)
    }

    pub(crate) fn minus(self, o: Rights) -> Rights {
        Rights(self.0 & !o.0)
    }

    fn is_empty(self) -> bool {
        self.0 == 0
    }

    /// Whether this set of rights may set or clear `flag` (RFC 4314 §4).
    pub(crate) fn may_change(self, flag: &str) -> bool {
        if flag.eq_ignore_ascii_case("\\Seen") {
            self.has('s')
        } else if flag.eq_ignore_ascii_case("\\Deleted") {
            self.has('t')
        } else {
            self.has('w')
        }
    }

    /// Every flag may be changed.
    pub(crate) fn all_flags(self) -> bool {
        self.has('s') && self.has('t') && self.has('w')
    }
}

/// How SETACL changes an entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Change {
    Replace,
    Add,
    Remove,
}

impl ImapAcl {
    /// The rights a virtual right stands for.
    fn members(&self, c: char) -> Option<Rights> {
        let mut buf = [0u8; 4];
        self.virtual_rights
            .get(c.encode_utf8(&mut buf) as &str)
            .map(|m| Rights::of(m))
    }

    /// Parses the third argument of SETACL. `None` when it names a right the server does not
    /// know.
    pub(crate) fn parse_change(&self, s: &[u8]) -> Option<(Change, Rights)> {
        let (change, rest) = match s.split_first() {
            Some((b'+', r)) => (Change::Add, r),
            Some((b'-', r)) => (Change::Remove, r),
            _ => (Change::Replace, s),
        };
        let mut out = Rights::default();
        for &b in rest {
            let c = char::from(b);
            if !b.is_ascii() || !self.rights.contains(c) {
                return None;
            }
            out = out.union(self.members(c).unwrap_or(Rights(bit(c))));
        }
        Some((change, out))
    }

    /// The rights as sent: in the persona's order, a virtual right present when one of its
    /// members is.
    pub(crate) fn render(&self, r: Rights) -> String {
        self.rights
            .chars()
            .filter(|&c| match self.members(c) {
                Some(m) => m.0 & r.0 != 0,
                None => r.has(c),
            })
            .collect()
    }

    /// The rights an identifier can never lose.
    fn always(&self, owner: bool) -> Rights {
        Rights::of(if owner {
            &self.owner_always
        } else {
            &self.others_always
        })
    }

    /// What an entry becomes: rights tied together are granted only all at once, and the
    /// forced ones are always there.
    pub(crate) fn normalise(&self, mut r: Rights, owner: bool) -> Rights {
        for group in &self.listrights_optional {
            let real = group
                .chars()
                .filter(|&c| self.members(c).is_none())
                .fold(Rights::default(), |a, c| a.union(Rights(bit(c))));
            if !real.minus(r).is_empty() {
                r = r.minus(real);
            }
        }
        r.union(self.always(owner))
    }

    /// The list of a mailbox nobody changed: its owner alone.
    pub(crate) fn default_list(&self, owner: &str) -> Acl {
        let r = Rights::of(&self.owner_rights).union(self.always(true));
        vec![(owner.to_owned(), self.render(r))]
    }

    /// What `user`, the owner, may do under `list`: the union of the entries for the user and
    /// for `anyone`, less the negative entries, plus what the owner always has.
    pub(crate) fn effective(&self, list: Option<&Acl>, user: &str) -> Rights {
        let Some(list) = list else {
            return Rights::of(&self.owner_rights).union(self.always(true));
        };
        let mut yes = Rights::default();
        let mut no = Rights::default();
        for (id, rights) in list {
            let (negative, id) = match id.strip_prefix('-') {
                Some(x) => (true, x),
                None => (false, id.as_str()),
            };
            if id != user && id != "anyone" {
                continue;
            }
            // Stored rights hold no virtual letter that is not implied by a real one.
            let r = rights
                .chars()
                .filter(|&c| self.members(c).is_none())
                .fold(Rights::default(), |a, c| a.union(Rights(bit(c))));
            if negative {
                no = no.union(r);
            } else {
                yes = yes.union(r);
            }
        }
        yes.minus(no).union(self.always(true))
    }

    /// `list` after SETACL of `identifier`. `None` when it would exceed `max` entries.
    pub(crate) fn apply(
        &self,
        mut list: Acl,
        identifier: &str,
        owner: bool,
        change: Change,
        rights: Rights,
        max: usize,
    ) -> Option<Acl> {
        let at = list.iter().position(|(i, _)| i == identifier);
        let old = at
            .and_then(|i| list.get(i))
            .map(|(_, r)| {
                r.chars()
                    .filter(|&c| self.members(c).is_none())
                    .fold(Rights::default(), |a, c| a.union(Rights(bit(c))))
            })
            .unwrap_or_default();
        let new = match change {
            Change::Replace => rights,
            Change::Add => old.union(rights),
            Change::Remove => old.minus(rights),
        };
        let new = self.normalise(new, owner);
        if new.is_empty() && !self.keep_empty_entries {
            if let Some(i) = at {
                list.remove(i);
            }
            return Some(list);
        }
        let entry = (identifier.to_owned(), self.render(new));
        match at.and_then(|i| list.get_mut(i)) {
            Some(e) => *e = entry,
            None => {
                if list.len() >= max {
                    return None;
                }
                list.push(entry);
            }
        }
        Some(list)
    }
}

/// An identifier a command may name (RFC 4314 §3): text, without control characters.
fn identifier(raw: &[u8], max: usize) -> Option<String> {
    let s = std::str::from_utf8(raw).ok()?;
    (!s.is_empty() && s.len() <= max && !s.chars().any(char::is_control)).then(|| s.to_owned())
}

/// Which of the ACL commands.
pub(crate) enum AclCommand {
    Get,
    My,
    ListRights(Vec<u8>),
    Set(Vec<u8>, Vec<u8>),
    Delete(Vec<u8>),
}

impl Session {
    fn acl_active(&self) -> bool {
        self.p.acl.is_some() && self.has_cap("ACL")
    }

    /// What the logged-in user may do with `folder`.
    pub(super) async fn rights_on(&mut self, folder: &str) -> Rights {
        let p = Arc::clone(&self.p);
        let Some(a) = p.acl.as_ref().filter(|_| self.acl_active()) else {
            return Rights::ALL;
        };
        let principal = self.principal();
        let handler = Arc::clone(&self.handler);
        let list = handler
            .mail_store()
            .acl(&principal, folder)
            .await
            .ok()
            .flatten();
        a.effective(list.as_ref(), &principal)
    }

    /// The reply to a command lacking a right: a mailbox the user may not even list is not
    /// disclosed (RFC 4314 §6).
    pub(super) fn denial(p: &crate::persona::ImapPersona, has: Rights) -> &ImapReply {
        match &p.acl {
            Some(a) if has.has('l') => &a.denied,
            _ => &p.errors.no_such_mailbox,
        }
    }

    /// Checks that the user has one of `needed` on `folder`; otherwise answers and returns
    /// `false`.
    pub(super) async fn need_right(
        &mut self,
        tag: &str,
        folder: &str,
        shown: &str,
        needed: &str,
    ) -> R<bool> {
        let has = self.rights_on(folder).await;
        if has.any(needed) {
            return Ok(true);
        }
        let p = Arc::clone(&self.p);
        self.send_mb(Self::denial(&p, has), tag, shown).await?;
        Ok(false)
    }

    /// The closest existing ancestor of `name`, which CREATE and RENAME need `k` on.
    pub(super) async fn parent_of(&mut self, name: &str) -> Option<String> {
        let handler = Arc::clone(&self.handler);
        let store = handler.mail_store();
        let delim = store.delimiter();
        let principal = self.principal();
        let folders = store.folders(&principal).await.ok()?;
        let mut rest = name;
        while let Some((parent, _)) = rest.rsplit_once(delim) {
            if let Some(f) = folders
                .iter()
                .find(|f| crate::store::same_folder(&f.name, parent))
            {
                return Some(f.name.clone());
            }
            rest = parent;
        }
        None
    }

    pub(super) async fn cmd_acl(&mut self, tag: &str, raw: &[u8], command: AclCommand) -> R {
        let p = Arc::clone(&self.p);
        let shown = lossy(raw);
        let Some(a) = p.acl.as_ref() else {
            return self
                .send(&p.errors.unknown_command, tag, Values::default())
                .await;
        };
        let Some(name) = self.decode_name(raw) else {
            return self.send_mb(&p.errors.no_such_mailbox, tag, &shown).await;
        };
        let handler = Arc::clone(&self.handler);
        let store = handler.mail_store();
        let principal = self.principal();
        if let Err(e) = store.status(&principal, &name).await
            && e != StoreError::NotSelectable
        {
            return self.send_mb(Self::store_reply(&p, &e), tag, &shown).await;
        }
        let needed = match command {
            AclCommand::My => "lrikxa",
            _ => "a",
        };
        if !self.need_right(tag, &name, &shown, needed).await? {
            return Ok(());
        }
        let current = store.acl(&principal, &name).await.ok().flatten();
        let st = self.string_style();
        let mut mailbox = Vec::new();
        super::wire::mailbox(
            &mut mailbox,
            &self.wire_name(&name),
            p.syntax.mailbox_quoting,
            st,
        );
        let word = |out: &mut Vec<u8>, s: &str| {
            out.push(b' ');
            super::wire::astring(out, s.as_bytes(), st);
        };
        let max_id = p.limits.acl_identifier_max;
        match command {
            AclCommand::Get => {
                let list = current.unwrap_or_else(|| a.default_list(&principal));
                let mut out = b"* ACL ".to_vec();
                out.extend_from_slice(&mailbox);
                for (id, rights) in &list {
                    word(&mut out, id);
                    word(&mut out, rights);
                }
                out.extend_from_slice(b"\r\n");
                self.queue(&out).await?;
                self.send_mb(&a.getacl_ok, tag, &shown).await
            }
            AclCommand::My => {
                let has = a.effective(current.as_ref(), &principal);
                let mut out = b"* MYRIGHTS ".to_vec();
                out.extend_from_slice(&mailbox);
                word(&mut out, &a.render(has));
                out.extend_from_slice(b"\r\n");
                self.queue(&out).await?;
                self.send_mb(&a.myrights_ok, tag, &shown).await
            }
            AclCommand::ListRights(raw_id) => {
                let Some(id) = identifier(&raw_id, max_id) else {
                    return self.send_mb(&a.bad_identifier, tag, &shown).await;
                };
                let required = a.always(id == principal);
                let mut out = b"* LISTRIGHTS ".to_vec();
                out.extend_from_slice(&mailbox);
                word(&mut out, &id);
                word(&mut out, &a.render(required));
                for group in &a.listrights_optional {
                    // Rights already listed as required are not listed again (§3.7).
                    let virtual_one = group.chars().all(|c| a.members(c).is_some());
                    if virtual_one || !Rights::of(group).minus(required).is_empty() {
                        word(&mut out, group);
                    }
                }
                out.extend_from_slice(b"\r\n");
                self.queue(&out).await?;
                self.send_mb(&a.listrights_ok, tag, &shown).await
            }
            AclCommand::Set(raw_id, raw_rights) => {
                self.anomaly(
                    AnomalyKind::AclChangeAttempt,
                    format!(
                        "SETACL {name:?} {:?} {:?}",
                        lossy(&raw_id),
                        lossy(&raw_rights)
                    ),
                    None,
                );
                let Some(id) = identifier(&raw_id, max_id) else {
                    return self.send_mb(&a.bad_identifier, tag, &shown).await;
                };
                let Some((change, rights)) = a.parse_change(&raw_rights) else {
                    let v = Values {
                        mailbox: Some(&shown),
                        arg: Some(&lossy(&raw_rights)),
                        ..Values::default()
                    };
                    return self.send(&a.bad_rights, tag, v).await;
                };
                let list = current.unwrap_or_else(|| a.default_list(&principal));
                let owner = id == principal;
                let applied = a.apply(list, &id, owner, change, rights, p.limits.acl_entries_max);
                let stored = match applied {
                    Some(l) => store.set_acl(&principal, &name, l).await.is_ok(),
                    None => false,
                };
                let r = if stored { &a.setacl_ok } else { &a.refused };
                self.send_mb(r, tag, &shown).await
            }
            AclCommand::Delete(raw_id) => {
                self.anomaly(
                    AnomalyKind::AclChangeAttempt,
                    format!("DELETEACL {name:?} {:?}", lossy(&raw_id)),
                    None,
                );
                let Some(id) = identifier(&raw_id, max_id) else {
                    return self.send_mb(&a.bad_identifier, tag, &shown).await;
                };
                let mut list = current.unwrap_or_else(|| a.default_list(&principal));
                list.retain(|(i, _)| *i != id);
                let stored = store.set_acl(&principal, &name, list).await.is_ok();
                let r = if stored { &a.deleteacl_ok } else { &a.refused };
                self.send_mb(r, tag, &shown).await
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn acl() -> ImapAcl {
        serde_yaml_ng::from_str(
            r#"
rights: lrswipkxtecda
virtual_rights: { c: kx, d: et }
owner_rights: lrswipkxtea
owner_always: la
listrights_optional: [l, r, s, w, i, p, k, x, t, e, c, d, a]
getacl_ok: "OK x"
setacl_ok: "OK x"
deleteacl_ok: "OK x"
listrights_ok: "OK x"
myrights_ok: "OK x"
bad_rights: "BAD x"
bad_identifier: "BAD x"
denied: "NO x"
refused: "NO x"
"#,
        )
        .expect("test persona")
    }

    /// The virtual rights of RFC 4314 §2.1.1.
    #[test]
    fn virtual_rights_expand_and_show() {
        let a = acl();
        // "lrswida": `d` stands for `e` and `t`, and is reported with them.
        let (change, r) = a.parse_change(b"lrswida").expect("known rights");
        assert_eq!(change, Change::Replace);
        assert_eq!(a.render(r), "lrswiteda");
        // `k` alone brings `c`.
        let (_, r) = a.parse_change(b"lrswik").expect("known rights");
        assert_eq!(a.render(r), "lrswikc");
    }

    #[test]
    fn unknown_and_uppercase_rights_are_refused() {
        let a = acl();
        assert!(a.parse_change(b"lrQswicda").is_none());
        assert!(a.parse_change(b"lrqswicda").is_none());
        assert!(a.parse_change(b"+-r").is_none());
        assert!(a.parse_change(&[0xff]).is_none());
    }

    #[test]
    fn modifications_and_negative_rights() {
        let a = acl();
        let list = a.default_list("fred");
        assert_eq!(a.effective(Some(&list), "fred"), a.effective(None, "fred"));
        let (c, r) = a.parse_change(b"-w").expect("known");
        let list = a.apply(list, "fred", true, c, r, 8).expect("fits");
        assert!(!a.effective(Some(&list), "fred").has('w'));
        let (c, r) = a.parse_change(b"w").expect("known");
        let list = a.apply(list, "anyone", false, c, r, 8).expect("fits");
        assert!(a.effective(Some(&list), "fred").has('w'));
        let list = a.apply(list, "-fred", false, c, r, 8).expect("fits");
        assert!(!a.effective(Some(&list), "fred").has('w'));
        // The owner cannot lose what is always granted.
        let (c, r) = a.parse_change(b"").expect("empty is valid");
        let list = a.apply(list, "fred", true, c, r, 8).expect("fits");
        let has = a.effective(Some(&list), "fred");
        assert!(has.has('l') && has.has('a') && !has.has('r'));
    }

    #[test]
    fn tied_rights_are_granted_together() {
        let mut a = acl();
        a.listrights_optional = vec!["lr".into(), "s".into(), "te".into()];
        assert_eq!(a.render(a.normalise(Rights::of("ls"), false)), "s");
        assert_eq!(a.render(a.normalise(Rights::of("lrte"), false)), "lrted");
    }

    proptest! {
        #[test]
        fn arbitrary_rights_and_entries(
            ops in proptest::collection::vec(
                (proptest::collection::vec(any::<u8>(), 0..12), 0usize..4),
                0..24,
            )
        ) {
            let a = acl();
            let ids = ["fred", "anyone", "-fred", "other"];
            let mut list = a.default_list("fred");
            for (raw, who) in ops {
                let id = ids[who];
                if let Some((c, r)) = a.parse_change(&raw)
                    && let Some(l) = a.apply(list.clone(), id, who == 0, c, r, 3)
                {
                    list = l;
                }
                prop_assert!(list.len() <= 3);
                let has = a.effective(Some(&list), "fred");
                prop_assert!(has.has('a') && has.has('l'));
                for (_, r) in &list {
                    prop_assert!(r.chars().all(|c| a.rights.contains(c)));
                }
            }
        }

        #[test]
        fn identifiers_never_panic(raw in proptest::collection::vec(any::<u8>(), 0..64)) {
            if let Some(s) = identifier(&raw, 32) {
                prop_assert!(!s.is_empty() && s.len() <= 32);
            }
        }
    }
}
