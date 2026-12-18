//! ACL users kept in the scope's state (`persona.acl`): `ACL SETUSER`, `DELUSER`, `USERS`,
//! `LIST`, `GETUSER`, `WHOAMI` and `LOG`, logins of the users created there, and the
//! `requirepass` password of the default user.

use std::sync::Arc;

use bytes::Bytes;
use sha2::{Digest, Sha256};

use super::server::bounded;
use super::{
    Done, Reply, Session, Vars, arg, bulk, count, lossy, null, parse_int, raw_text, upper,
};
use crate::events::{AnomalyKind, EndReason};
use crate::persona::{AclField, AclRuleKind, AclSpec};
use crate::state::{AclLogEntry, AclUser};

/// SHA-256 of a password, lower-case hexadecimal (as `ACL LIST` shows it after `#`).
fn password_hash(pass: &[u8]) -> String {
    hex::encode(Sha256::digest(pass))
}

/// Rules counted against `acl.max_rules`.
fn rule_count(u: &AclUser) -> usize {
    u.passwords
        .len()
        .saturating_add(u.flags.len())
        .saturating_add(u.keys.len())
        .saturating_add(u.channels.len())
        .saturating_add(u.commands.len())
}

/// Adds `item` to `list` once, at the end.
fn push_unique(list: &mut Vec<String>, item: String) {
    list.retain(|x| *x != item);
    list.push(item);
}

/// Applies one `ACL SETUSER` rule. `Err`: the rule is not understood.
fn apply_rule(u: &mut AclUser, rule: &[u8], spec: &AclSpec, max_len: usize) -> Result<(), ()> {
    let text = bounded(raw_text(rule), max_len);
    let lower = text.to_ascii_lowercase();
    match lower.as_str() {
        "on" => u.enabled = true,
        "off" => u.enabled = false,
        "nopass" => {
            u.nopass = true;
            u.passwords.clear();
        }
        "resetpass" => {
            u.nopass = false;
            u.passwords.clear();
        }
        "allkeys" => u.keys = vec!["~*".into()],
        "resetkeys" => u.keys.clear(),
        "allchannels" => u.channels = vec!["&*".into()],
        "resetchannels" => u.channels.clear(),
        "allcommands" | "+@all" => u.commands = vec!["+@all".into()],
        "nocommands" | "-@all" => u.commands = vec!["-@all".into()],
        "sanitize-payload" | "skip-sanitize-payload" => {
            u.flags
                .retain(|f| f != "sanitize-payload" && f != "skip-sanitize-payload");
            u.flags.push(lower);
        }
        "clearselectors" => {}
        "reset" => {
            let name = std::mem::take(&mut u.name);
            *u = AclUser::new(&name);
            // `reset` among the new-user rules would recurse: skipped.
            for r in spec
                .new_user_rules
                .iter()
                .filter(|r| !r.eq_ignore_ascii_case("reset"))
            {
                apply_rule(u, r.as_bytes(), spec, max_len)?;
            }
        }
        _ => match rule.first() {
            Some(b'>') => {
                u.nopass = false;
                push_unique(
                    &mut u.passwords,
                    password_hash(rule.get(1..).unwrap_or(&[])),
                );
            }
            Some(b'<') => {
                let h = password_hash(rule.get(1..).unwrap_or(&[]));
                if !u.passwords.contains(&h) {
                    return Err(());
                }
                u.passwords.retain(|x| *x != h);
            }
            Some(b'#') | Some(b'!') => {
                let h = text.get(1..).unwrap_or("").to_ascii_lowercase();
                if h.len() != 64 || !h.bytes().all(|c| c.is_ascii_hexdigit()) {
                    return Err(());
                }
                if rule.first() == Some(&b'#') {
                    u.nopass = false;
                    push_unique(&mut u.passwords, h);
                } else {
                    if !u.passwords.contains(&h) {
                        return Err(());
                    }
                    u.passwords.retain(|x| *x != h);
                }
            }
            Some(b'~') => push_unique(&mut u.keys, text),
            Some(b'%') if text.contains('~') => push_unique(&mut u.keys, text),
            Some(b'&') => push_unique(&mut u.channels, text),
            Some(b'+') | Some(b'-') if rule.len() > 1 => {
                // A later rule for the same command replaces the earlier one.
                let body = text.get(1..).unwrap_or("").to_owned();
                u.commands.retain(|c| c.get(1..) != Some(body.as_str()));
                u.commands.push(text);
            }
            _ => return Err(()),
        },
    }
    Ok(())
}

/// The rules of `u` in `ACL LIST` form.
fn describe(u: &AclUser, order: &[AclRuleKind]) -> String {
    let mut parts: Vec<String> = Vec::new();
    for k in order {
        match k {
            AclRuleKind::Flags => parts.extend(flags(u)),
            AclRuleKind::Passwords => parts.extend(u.passwords.iter().map(|h| format!("#{h}"))),
            AclRuleKind::Keys => parts.extend(u.keys.iter().cloned()),
            AclRuleKind::Channels => parts.extend(u.channels.iter().cloned()),
            AclRuleKind::Commands => parts.extend(u.commands.iter().cloned()),
        }
    }
    parts.join(" ")
}

/// `on`/`off`, `nopass`, then the other flags.
fn flags(u: &AclUser) -> Vec<String> {
    let mut out = vec![if u.enabled { "on" } else { "off" }.to_owned()];
    if u.nopass {
        out.push("nopass".into());
    }
    out.extend(u.flags.iter().cloned());
    out
}

/// `ms` milliseconds as seconds, in the shortest decimal form.
fn age_text(ms: u64) -> String {
    let mut s = format!("{}.{:03}", ms / 1000, ms % 1000);
    while s.ends_with('0') {
        s.pop();
    }
    if s.ends_with('.') {
        s.pop();
    }
    s
}

impl Session {
    /// A persona user as its rules make it.
    fn persona_user(&self, spec: &AclSpec, name: &str) -> Option<AclUser> {
        let us = spec.users.iter().find(|u| u.name == name)?;
        let mut u = AclUser::new(&us.name);
        for r in &us.rules {
            // Validated by nothing else: an unknown rule is skipped.
            let _ = apply_rule(&mut u, r.as_bytes(), spec, self.p.limits.max_state_value);
        }
        Some(u)
    }

    /// Every user of the scope, sorted by name.
    fn acl_users(&self, spec: &AclSpec) -> Vec<AclUser> {
        let (created, deleted) = self.with_state(|s| (s.acl_users.clone(), s.acl_deleted.clone()));
        let mut out: Vec<AclUser> = spec
            .users
            .iter()
            .filter(|u| !deleted.contains(&u.name) && !created.iter().any(|c| c.name == u.name))
            .filter_map(|u| self.persona_user(spec, &u.name))
            .collect();
        out.extend(created);
        out.sort_by(|a, b| a.name.as_bytes().cmp(b.name.as_bytes()));
        out
    }

    /// The user `name`, if the scope has one.
    fn acl_user(&self, spec: &AclSpec, name: &str) -> Option<AclUser> {
        let (created, deleted) = self.with_state(|s| {
            (
                s.acl_users.iter().find(|u| u.name == name).cloned(),
                s.acl_deleted.iter().any(|d| d == name),
            )
        });
        match created {
            Some(u) => Some(u),
            None if deleted => None,
            None => self.persona_user(spec, name),
        }
    }

    /// The default user's password is set in this scope (`CONFIG SET requirepass`,
    /// `ACL SETUSER default >…`): new connections must log in.
    pub(super) fn default_guarded(&self) -> bool {
        let default = self.p.auth.default_user.clone();
        if self.p.acl.is_some() {
            return self.with_state(|s| {
                s.acl_users
                    .iter()
                    .find(|u| u.name == default)
                    .is_some_and(|u| !u.nopass || !u.enabled)
            });
        }
        self.with_state(|s| s.config_value("requirepass").is_some_and(|v| !v.is_empty()))
    }

    /// What the scope's state says about `user` logging in with `pass`: `None` when it has
    /// nothing to say (the persona and the auth policy decide, as without state).
    pub(super) fn state_verdict(&self, user: Option<&[u8]>, pass: &[u8]) -> Option<bool> {
        let name = user.map_or_else(|| self.p.auth.default_user.clone(), lossy);
        if self.p.acl.is_none() {
            if name != self.p.auth.default_user {
                return None;
            }
            let pw = self.with_state(|s| s.config_value("requirepass").map(str::to_owned))?;
            return (!pw.is_empty()).then(|| pw.as_bytes() == pass);
        }
        let (created, deleted) = self.with_state(|s| {
            (
                s.acl_users.iter().find(|u| u.name == name).cloned(),
                s.acl_deleted.iter().any(|d| *d == name),
            )
        });
        match created {
            Some(u) => {
                let hash = password_hash(pass);
                Some(u.enabled && (u.nopass || u.passwords.contains(&hash)))
            }
            None if deleted => Some(false),
            // A persona user the scope did not change: as without state.
            None => None,
        }
    }

    /// `CONFIG SET requirepass`: the default user's password.
    pub(super) fn acl_requirepass(&mut self, pw: &str) {
        let Some(spec) = self.p.acl.clone() else {
            return;
        };
        let name = self.p.auth.default_user.clone();
        let Some(mut u) = self.acl_user(&spec, &name) else {
            return;
        };
        if pw.is_empty() {
            u.nopass = true;
            u.passwords.clear();
        } else {
            u.nopass = false;
            u.passwords = vec![password_hash(pw.as_bytes())];
        }
        self.with_state(|s| {
            s.acl_users.retain(|x| x.name != u.name);
            s.acl_users.push(u);
        });
    }

    /// A refused login, in `ACL LOG`.
    pub(super) fn acl_log_auth(&mut self, username: &str) {
        let Some(log) = self.p.acl.as_ref().and_then(|a| a.log.clone()) else {
            return;
        };
        let max = self.p.acl.as_ref().map_or(0, |a| a.max_log);
        if max == 0 {
            return;
        }
        let now = self.now_ms();
        let client_info = self.render(&self.p.replies.client_info, &[]);
        let username = bounded(username.to_owned(), self.p.limits.max_state_value);
        self.with_state(|s| {
            let same = |e: &AclLogEntry| {
                e.reason == log.auth_reason
                    && e.context == log.auth_context
                    && e.object == log.auth_object
                    && e.username == username
                    && now.saturating_sub(e.updated_ms) < log.group_ms
            };
            if let Some(pos) = s.acl_log.iter().position(same)
                && let Some(mut e) = s.acl_log.remove(pos)
            {
                e.count = e.count.saturating_add(1);
                e.updated_ms = now;
                e.client_info.clone_from(&client_info);
                s.acl_log.push_front(e);
                return;
            }
            let e = AclLogEntry {
                count: 1,
                reason: log.auth_reason.clone(),
                context: log.auth_context.clone(),
                object: log.auth_object.clone(),
                username: username.clone(),
                created_ms: now,
                updated_ms: now,
                client_info: client_info.clone(),
                entry_id: s.acl_log_next_id,
            };
            s.acl_log_next_id = s.acl_log_next_id.saturating_add(1);
            s.acl_log.push_front(e);
            s.acl_log.truncate(max);
        });
    }

    /// `ACL` subcommands the engine answers from the scope's state; `None`: answered from
    /// recordings as without `persona.acl`.
    pub(super) fn acl_cmd(&mut self, canon: &str, args: &[Bytes]) -> Option<Done> {
        let spec = self.p.acl.clone()?;
        Some(match upper(arg(args, 1)).as_str() {
            "WHOAMI" => {
                let u = self
                    .user
                    .clone()
                    .unwrap_or_else(|| self.p.auth.default_user.clone());
                Done::reply(bulk(Bytes::from(u)))
            }
            "USERS" => {
                let names = self
                    .acl_users(&spec)
                    .into_iter()
                    .map(|u| bulk(Bytes::from(u.name)))
                    .collect();
                Done::reply(self.agg_array(names))
            }
            "LIST" => {
                let lines = self
                    .acl_users(&spec)
                    .into_iter()
                    .map(|u| {
                        let v: Vars = vec![
                            ("name", u.name.clone()),
                            ("acl_rules", describe(&u, &spec.rule_order)),
                        ];
                        bulk(Bytes::from(self.render(&spec.list_line, &v)))
                    })
                    .collect();
                Done::reply(self.agg_array(lines))
            }
            "GETUSER" => {
                let name = lossy(arg(args, 2));
                match self.acl_user(&spec, &name) {
                    None => Done::reply(null()),
                    Some(u) => Done::reply(self.getuser(&u, &spec)),
                }
            }
            "SETUSER" => self.acl_setuser(&spec, canon, args),
            "DELUSER" => return self.acl_deluser(&spec, args),
            "LOG" => return self.acl_log(&spec, canon, args),
            _ => return None,
        })
    }

    fn getuser(&self, u: &AclUser, spec: &AclSpec) -> Reply {
        let strings = |v: &[String]| -> Vec<Reply> {
            v.iter().map(|x| bulk(Bytes::from(x.clone()))).collect()
        };
        let joined = |v: &[String]| bulk(Bytes::from(v.join(" ")));
        let pairs = spec
            .getuser_fields
            .iter()
            .map(|f| {
                let value = match f {
                    AclField::Flags => self.agg_array(strings(&flags(u))),
                    AclField::Passwords => self.agg_array(strings(&u.passwords)),
                    AclField::Commands => joined(&u.commands),
                    AclField::Keys => joined(&u.keys),
                    AclField::Channels => joined(&u.channels),
                    AclField::Selectors => self.agg_array(vec![]),
                };
                (bulk(Bytes::from_static(f.name().as_bytes())), value)
            })
            .collect();
        self.agg_map(pairs)
    }

    fn acl_setuser(&mut self, spec: &AclSpec, canon: &str, args: &[Bytes]) -> Done {
        let p = Arc::clone(&self.p);
        let max_len = p.limits.max_state_value;
        let name = bounded(raw_text(arg(args, 2)), max_len);
        self.admin("ACL SETUSER", args);
        let existing = self.acl_user(spec, &name);
        let is_new = existing.is_none();
        let mut u = match existing {
            Some(u) => u,
            None => {
                let mut u = AclUser::new(&name);
                for r in &spec.new_user_rules {
                    let _ = apply_rule(&mut u, r.as_bytes(), spec, max_len);
                }
                u
            }
        };
        for rule in args.iter().skip(3) {
            if apply_rule(&mut u, rule, spec, max_len).is_err() {
                return match &spec.bad_rule {
                    Some(r) => {
                        let v: Vars = vec![("arg", raw_text(rule))];
                        Done::reply(self.err_with(r, canon, args, v))
                    }
                    None => self.miss(canon, args),
                };
            }
            if rule_count(&u) > spec.max_rules {
                self.anomaly(AnomalyKind::StateFull, format!("ACL rules of {name}"));
                return Done::reply(self.err(&p.errors.oom, canon, args));
            }
        }
        let users = self.acl_users(spec).len();
        if is_new && users >= spec.max_users {
            self.anomaly(AnomalyKind::StateFull, "ACL users");
            return Done::reply(self.err(&p.errors.oom, canon, args));
        }
        self.with_state(|s| {
            s.acl_deleted.retain(|d| *d != u.name);
            s.acl_users.retain(|x| x.name != u.name);
            s.acl_users.push(u);
        });
        Done::reply(self.ok())
    }

    fn acl_deluser(&mut self, spec: &AclSpec, args: &[Bytes]) -> Option<Done> {
        let default = self.p.auth.default_user.clone();
        let names: Vec<String> = args.iter().skip(2).map(|a| lossy(a)).collect();
        if names.iter().any(|n| *n == default) {
            let r = spec.delete_default.as_ref()?;
            self.admin("ACL DELUSER", args);
            return Some(Done::reply(self.err(r, "acl|deluser", args)));
        }
        self.admin("ACL DELUSER", args);
        let mut deleted = 0usize;
        let mut me = false;
        let current = self.user.clone();
        for n in names {
            if self.acl_user(spec, &n).is_none() {
                continue;
            }
            let in_persona = spec.users.iter().any(|u| u.name == n);
            self.with_state(|s| {
                s.acl_users.retain(|u| u.name != n);
                if in_persona && !s.acl_deleted.contains(&n) {
                    s.acl_deleted.push(n.clone());
                }
            });
            deleted = deleted.saturating_add(1);
            me |= current.as_deref() == Some(n.as_str());
        }
        let d = Done::reply(count(deleted));
        Some(if me && spec.delete_closes {
            d.closing(EndReason::UserDeleted)
        } else {
            d
        })
    }

    fn acl_log(&mut self, spec: &AclSpec, canon: &str, args: &[Bytes]) -> Option<Done> {
        let log = spec.log.clone()?;
        let p = Arc::clone(&self.p);
        let n = match args.get(2) {
            None => log.default_count,
            Some(a) if a.eq_ignore_ascii_case(b"RESET") => {
                self.with_state(|s| s.acl_log.clear());
                return Some(Done::reply(self.ok()));
            }
            Some(a) => match parse_int(a) {
                Some(n) if n >= 0 => usize::try_from(n).unwrap_or(usize::MAX),
                _ => return Some(Done::reply(self.err(&p.errors.not_integer, canon, args))),
            },
        };
        let now = self.now_ms();
        let entries: Vec<AclLogEntry> =
            self.with_state(|s| s.acl_log.iter().take(n).cloned().collect());
        let items = entries
            .into_iter()
            .map(|e| {
                let v: Vars = vec![
                    ("count", e.count.to_string()),
                    ("reason", e.reason),
                    ("context", e.context),
                    ("object", e.object),
                    ("username", e.username),
                    ("age_seconds", age_text(now.saturating_sub(e.created_ms))),
                    ("client_info", e.client_info),
                    ("entry_id", e.entry_id.to_string()),
                    ("created_ms", e.created_ms.to_string()),
                    ("updated_ms", e.updated_ms.to_string()),
                ];
                let pairs = log
                    .fields
                    .iter()
                    .map(|(k, r)| (bulk(Bytes::from(k.clone())), self.build(r, &v)))
                    .collect();
                self.agg_map(pairs)
            })
            .collect();
        Some(Done::reply(self.agg_array(items)))
    }
}
