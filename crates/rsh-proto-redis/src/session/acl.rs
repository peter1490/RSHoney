//! ACL users kept in the scope's state (`persona.acl`): `ACL SETUSER`, `DELUSER`, `USERS`,
//! `LIST`, `GETUSER`, `WHOAMI` and `LOG`, logins of the users created there, and the
//! `requirepass` password of the default user.

use std::sync::Arc;

use bytes::Bytes;
use sha2::{Digest, Sha256};

use super::core::{KeyRef, command_categories, keys_of};
use super::server::bounded;
use super::{
    Done, Reply, Session, Vars, arg, bulk, count, lossy, null, parse_int, raw_text, upper,
};
use crate::events::{AnomalyKind, EndReason};
use crate::persona::{AclField, AclLogDenials, AclRuleKind, AclSpec, RedisPersona};
use crate::resp::Value;
use crate::state::{AclLogEntry, AclSelector, AclUser};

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
        .saturating_add(
            u.selectors
                .iter()
                .map(|s| 1 + s.commands.len() + s.keys.len() + s.channels.len())
                .sum(),
        )
}

/// Joins the arguments of each selector (`(~a` `+get)` is one rule). `Err`: the argument that
/// opened a selector which is never closed.
fn merge_selectors(rules: &[Bytes]) -> Result<Vec<Bytes>, Bytes> {
    let mut out = Vec::with_capacity(rules.len());
    let mut open: Option<(Bytes, Vec<u8>)> = None;
    for rule in rules {
        let closes = rule.ends_with(b")");
        match &mut open {
            Some((_, text)) => {
                text.push(b' ');
                text.extend_from_slice(rule);
                if closes && let Some((_, text)) = open.take() {
                    out.push(Bytes::from(text));
                }
            }
            None if rule.starts_with(b"(") && !closes => {
                open = Some((rule.clone(), rule.to_vec()));
            }
            None => out.push(rule.clone()),
        }
    }
    match open {
        Some((start, _)) => Err(start),
        None => Ok(out),
    }
}

/// The selector `(…)` with the rules between its parentheses.
fn selector(
    rules: &[u8],
    spec: &AclSpec,
    p: &RedisPersona,
    max_len: usize,
) -> Result<AclSelector, Refused> {
    let mut s = AclUser::new("");
    s.commands = vec!["-@all".into()];
    for rule in rules.split(|&b| b == b' ').filter(|r| !r.is_empty()) {
        let text = raw_text(rule).to_ascii_lowercase();
        let allowed = matches!(rule.first(), Some(b'~' | b'%' | b'&' | b'+' | b'-'))
            || matches!(
                text.as_str(),
                "allkeys"
                    | "resetkeys"
                    | "allchannels"
                    | "resetchannels"
                    | "allcommands"
                    | "nocommands"
            );
        if !allowed {
            return Err(Refused::Syntax);
        }
        apply_rule(&mut s, rule, spec, p, max_len)?;
        if rule_count(&s) > spec.max_rules {
            break;
        }
    }
    let mut out = AclSelector::default();
    (out.commands, out.keys, out.channels) = (s.commands, s.keys, s.channels);
    Ok(out)
}

/// Adds `item` to `list` once; one already there keeps its place.
fn push_unique(list: &mut Vec<String>, item: String) {
    if !list.contains(&item) {
        list.push(item);
    }
}

/// Why a rule is refused.
#[derive(Debug)]
enum Refused {
    UnknownName,
    Syntax,
    NoPassword,
    BadHash,
    PatternAfterAll,
    KeyAfterAll,
    Unmatched,
    FirstArgOfSubcommand,
}

/// A `+command` or `-@category` rule names something the persona has. `allow`: a `+` rule,
/// the only kind that may name a first argument.
fn check_name(body: &str, allow: bool, spec: &AclSpec, p: &RedisPersona) -> Result<(), Refused> {
    if let Some(category) = body.strip_prefix('@') {
        let known = category.eq_ignore_ascii_case("all")
            || spec
                .categories
                .iter()
                .any(|c| c.eq_ignore_ascii_case(category));
        return if known {
            Ok(())
        } else {
            Err(Refused::UnknownName)
        };
    }
    let mut parts = body.splitn(3, '|');
    let command = parts.next().unwrap_or_default();
    let (second, third) = (parts.next(), parts.next());
    let known = (!command.is_empty())
        .then(|| p.command(&command.to_ascii_uppercase()))
        .flatten()
        .ok_or(Refused::UnknownName)?;
    let Some(second) = second else {
        return Ok(());
    };
    if second.is_empty() {
        return Err(Refused::Syntax);
    }
    if known.subcommands.is_empty() {
        // A first argument.
        return if allow && third.is_none() {
            Ok(())
        } else {
            Err(Refused::UnknownName)
        };
    }
    if !known
        .subcommands
        .iter()
        .any(|s| s.name.eq_ignore_ascii_case(second))
    {
        return Err(Refused::UnknownName);
    }
    if third.is_some() {
        return Err(Refused::FirstArgOfSubcommand);
    }
    Ok(())
}

/// A byte no key or channel pattern may hold.
fn is_space_or_nul(b: u8) -> bool {
    matches!(b, b'\0' | b' ' | b'\t' | b'\n' | b'\x0b' | b'\x0c' | b'\r')
}

/// A key pattern that both reads and writes every key, written with `%` and not as `~*`.
/// The server keeps the two apart: only `~*` (and `allkeys`) refuses a later pattern.
const EVERY_KEY_BY_PERMISSION: &str = "%RW~*";

/// `%R~x`, `%W~x`, `%RW~x`: what the pattern allows, and its glob.
fn key_pattern(text: &str) -> Result<(bool, bool, &str), Refused> {
    let (mut read, mut write) = (false, false);
    let mut rest = text.get(1..).unwrap_or("").chars();
    let glob = loop {
        match rest.next() {
            Some('R' | 'r') if !read => read = true,
            Some('W' | 'w') if !write => write = true,
            Some('~') => break rest.as_str(),
            None => break "",
            Some(_) => return Err(Refused::Syntax),
        }
    };
    if read || write {
        Ok((read, write, glob))
    } else {
        Err(Refused::Syntax)
    }
}

/// What a stored pattern allows, and its glob.
fn stored_pattern(pattern: &str) -> Option<(bool, bool, &str)> {
    let (permission, glob) = pattern.split_once('~')?;
    match permission {
        "" | "%RW" | "%WR" => Some((true, true, glob)),
        "%R" => Some((true, false, glob)),
        "%W" => Some((false, true, glob)),
        _ => None,
    }
}

/// Key patterns as `ACL LIST` and `GETUSER` write them.
fn shown_patterns(keys: &[String]) -> Vec<String> {
    keys.iter()
        .map(|k| {
            if k == EVERY_KEY_BY_PERMISSION {
                "~*".to_owned()
            } else {
                k.clone()
            }
        })
        .collect()
}

/// Adds a key pattern (`~x` or `%…~x`); a strict persona refuses another one after all keys,
/// and, as the server, keeps one pattern of each glob that allows what any of them allowed.
fn add_key(u: &mut AclUser, text: &str, strict: bool) -> Result<(), Refused> {
    if strict && text == "~*" {
        u.keys = vec![text.to_owned()];
        return Ok(());
    }
    if strict && u.keys.iter().any(|k| k == "~*") {
        return Err(Refused::KeyAfterAll);
    }
    if !strict {
        push_unique(&mut u.keys, text.to_owned());
        return Ok(());
    }
    let (read, write, glob) = match text.strip_prefix('~') {
        Some(glob) => (true, true, glob),
        None => key_pattern(text)?,
    };
    if glob.bytes().any(is_space_or_nul) {
        return Err(Refused::Syntax);
    }
    let written = |read: bool, write: bool| match (read, write) {
        (true, true) if glob == "*" => EVERY_KEY_BY_PERMISSION.to_owned(),
        (true, true) => format!("~{glob}"),
        (true, false) => format!("%R~{glob}"),
        _ => format!("%W~{glob}"),
    };
    let same = u.keys.iter_mut().find_map(|k| {
        let (r, w, g) = stored_pattern(k)?;
        (g == glob).then_some((r, w, k))
    });
    match same {
        Some((r, w, slot)) => *slot = written(read || r, write || w),
        None => u.keys.push(written(read, write)),
    }
    Ok(())
}

/// What a user lacks for a command line. Ordered by how far the check got.
pub(super) enum Denied {
    Command,
    Key(Bytes),
    Channel(Bytes),
}

/// The channels a command names, and whether they are matched as they are written
/// (`PSUBSCRIBE`) rather than by the user's patterns.
fn channels_of(command: &str, args: &[Bytes]) -> (Vec<Bytes>, bool) {
    let rest = args.get(1..).unwrap_or(&[]);
    match command {
        "publish" | "spublish" => (rest.first().cloned().into_iter().collect(), false),
        "subscribe" | "ssubscribe" => (rest.to_vec(), false),
        "psubscribe" => (rest.to_vec(), true),
        _ => (Vec::new(), false),
    }
}

/// One set of permissions: the user's own, or a selector's.
struct Permissions<'a> {
    commands: &'a [String],
    keys: &'a [String],
    channels: &'a [String],
}

/// What a command needs.
struct Needs<'a> {
    command: &'a str,
    /// The first argument, which a `+command|argument` rule names.
    first: Option<&'a [u8]>,
    categories: &'a [String],
    keys: &'a [KeyRef],
    channels: (Vec<Bytes>, bool),
}

impl Permissions<'_> {
    /// `Err`: what is missing, and where on the command line it stands (0: the command).
    fn permits(&self, needs: &Needs<'_>) -> Result<(), (Denied, usize)> {
        let container = needs.command.split('|').next().unwrap_or(needs.command);
        let mut allowed = false;
        for rule in self.commands {
            let (yes, what) = match rule.strip_prefix('+') {
                Some(what) => (true, what),
                None => (false, rule.strip_prefix('-').unwrap_or(rule)),
            };
            let covers = match what.strip_prefix('@') {
                Some("all") => true,
                Some(category) => needs.categories.iter().any(|c| c == category),
                None => {
                    what == needs.command
                        || what == container
                        || what.split_once('|').is_some_and(|(name, first)| {
                            name == needs.command
                                && needs
                                    .first
                                    .is_some_and(|a| a.eq_ignore_ascii_case(first.as_bytes()))
                        })
                }
            };
            if covers {
                allowed = yes;
            }
        }
        if !allowed {
            return Err((Denied::Command, 0));
        }
        for KeyRef { at, key, flags } in needs.keys {
            let has = |f: &str| flags.iter().any(|x| x == f);
            // As the server asks: to read a key whose value the command reads, to write one
            // it adds to, changes or deletes. A key only looked at (`EXISTS`, `STRLEN`) asks
            // for neither, and any pattern that matches it will do.
            let reads = has("access");
            let writes = has("insert") || has("update") || has("delete");
            let open = self.keys.iter().any(|pattern| {
                stored_pattern(pattern).is_some_and(|(read, write, glob)| {
                    (read || !reads)
                        && (write || !writes)
                        && crate::keyspace::glob_match(glob.as_bytes(), key, false)
                })
            });
            if !open {
                return Err((Denied::Key(key.clone()), *at));
            }
        }
        let (channels, literal) = &needs.channels;
        for (i, channel) in channels.iter().enumerate() {
            let open = self.channels.iter().any(|pattern| {
                let Some(glob) = pattern.strip_prefix('&') else {
                    return false;
                };
                glob == "*"
                    || if *literal {
                        glob.as_bytes() == channel.as_ref()
                    } else {
                        crate::keyspace::glob_match(glob.as_bytes(), channel, false)
                    }
            });
            if !open {
                return Err((Denied::Channel(channel.clone()), i.saturating_add(1)));
            }
        }
        Ok(())
    }
}

/// Whether the user, or one of its selectors, may run the command; the refusal that got
/// furthest: a channel before a key before the command, and of two keys the later one.
fn evaluate(u: &AclUser, needs: &Needs<'_>) -> Result<(), Denied> {
    let own = Permissions {
        commands: &u.commands,
        keys: &u.keys,
        channels: &u.channels,
    };
    let selectors = u.selectors.iter().map(|s| Permissions {
        commands: &s.commands,
        keys: &s.keys,
        channels: &s.channels,
    });
    let rank = |d: &Denied| match d {
        Denied::Command => 0,
        Denied::Key(_) => 1,
        Denied::Channel(_) => 2,
    };
    let mut furthest: Option<(Denied, usize)> = None;
    for p in std::iter::once(own).chain(selectors) {
        match p.permits(needs) {
            Ok(()) => return Ok(()),
            Err((d, at)) => {
                if furthest
                    .as_ref()
                    .is_none_or(|(f, was)| (rank(&d), at) > (rank(f), *was))
                {
                    furthest = Some((d, at));
                }
            }
        }
    }
    Err(furthest.map_or(Denied::Command, |(d, _)| d))
}

/// Applies one `ACL SETUSER` rule.
fn apply_rule(
    u: &mut AclUser,
    rule: &[u8],
    spec: &AclSpec,
    p: &RedisPersona,
    max_len: usize,
) -> Result<(), Refused> {
    let text = bounded(raw_text(rule), max_len);
    let strict = spec.rule_errors.is_some();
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
        // A rule of nothing changes nothing.
        "" if strict => {}
        "sanitize-payload" | "skip-sanitize-payload" => {
            u.flags
                .retain(|f| f != "sanitize-payload" && f != "skip-sanitize-payload");
            u.flags.push(lower);
        }
        "clearselectors" => u.selectors.clear(),
        "reset" => {
            let name = std::mem::take(&mut u.name);
            *u = AclUser::new(&name);
            // `reset` among the new-user rules would recurse: skipped.
            for r in spec
                .new_user_rules
                .iter()
                .filter(|r| !r.eq_ignore_ascii_case("reset"))
            {
                apply_rule(u, r.as_bytes(), spec, p, max_len)?;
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
                    return Err(Refused::NoPassword);
                }
                u.passwords.retain(|x| *x != h);
            }
            Some(b'#') | Some(b'!') => {
                let given = text.get(1..).unwrap_or("");
                let h = given.to_ascii_lowercase();
                if h.len() != 64
                    || !h.bytes().all(|c| c.is_ascii_hexdigit())
                    || (strict && given != h)
                {
                    return Err(Refused::BadHash);
                }
                if rule.first() == Some(&b'#') {
                    u.nopass = false;
                    push_unique(&mut u.passwords, h);
                } else {
                    if !u.passwords.contains(&h) {
                        return Err(Refused::NoPassword);
                    }
                    u.passwords.retain(|x| *x != h);
                }
            }
            Some(b'~') => add_key(u, &text, strict)?,
            Some(b'%') if strict || text.contains('~') => add_key(u, &text, strict)?,
            Some(b'&') => {
                if strict && u.channels.iter().any(|c| c == "&*") && text != "&*" {
                    return Err(Refused::PatternAfterAll);
                }
                if strict && text.bytes().any(is_space_or_nul) {
                    return Err(Refused::Syntax);
                }
                if strict && text == "&*" {
                    u.channels.clear();
                }
                push_unique(&mut u.channels, text);
            }
            Some(sign @ (b'+' | b'-')) if rule.len() > 1 => {
                // Commands, categories and first arguments are compared without case, and
                // listed in lower case.
                let body = text.get(1..).unwrap_or("").to_ascii_lowercase();
                if strict {
                    check_name(&body, *sign == b'+', spec, p)?;
                }
                // A later rule replaces the earlier ones of the same name, and the rule of a
                // command those of its subcommands and first arguments.
                u.commands.retain(|c| {
                    !c.get(1..).is_some_and(|old| {
                        old.strip_prefix(body.as_str())
                            .is_some_and(|rest| rest.is_empty() || rest.starts_with('|'))
                    })
                });
                u.commands.push(format!("{}{body}", char::from(*sign)));
            }
            Some(b'+' | b'-') if strict => return Err(Refused::UnknownName),
            Some(b'(') if strict => {
                let Some(inner) = rule.get(1..).and_then(|r| r.strip_suffix(b")")) else {
                    return Err(Refused::Unmatched);
                };
                let s = selector(inner, spec, p, max_len)?;
                u.selectors.push(s);
            }
            _ => return Err(Refused::Syntax),
        },
    }
    Ok(())
}

/// The rules of `u` in `ACL LIST` form.
fn describe(u: &AclUser, spec: &AclSpec) -> String {
    let mut parts: Vec<String> = Vec::new();
    for k in &spec.rule_order {
        match k {
            AclRuleKind::Flags => parts.extend(flags(u)),
            AclRuleKind::Passwords => parts.extend(u.passwords.iter().map(|h| format!("#{h}"))),
            AclRuleKind::Keys => parts.extend(shown_patterns(&u.keys)),
            AclRuleKind::Channels => {
                if let Some(reset) = &spec.list_reset_channels
                    && !u.channels.iter().any(|c| c == "&*")
                {
                    parts.push(reset.clone());
                }
                parts.extend(u.channels.iter().cloned());
            }
            AclRuleKind::Commands => parts.extend(u.commands.iter().cloned()),
        }
    }
    for s in &u.selectors {
        let mut inner = shown_patterns(&s.keys);
        if let Some(reset) = &spec.list_reset_channels
            && !s.channels.iter().any(|c| c == "&*")
        {
            inner.push(reset.clone());
        }
        inner.extend(s.channels.iter().cloned());
        inner.extend(s.commands.iter().cloned());
        parts.push(format!("({})", inner.join(" ")));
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
            let _ = apply_rule(
                &mut u,
                r.as_bytes(),
                spec,
                &self.p,
                self.p.limits.max_state_value,
            );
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

    /// What `name` lacks to run `command` (lower case, `container|sub` for a subcommand) on
    /// `keys` (with their access flags); `None`: not decided here (no ACL block, or a channel
    /// is refused, whose `DRYRUN` text is not captured).
    pub(super) fn acl_dryrun(
        &self,
        name: &str,
        command: &str,
        categories: &[String],
        keys: &[KeyRef],
        args: &[Bytes],
    ) -> Option<Result<(), Denied>> {
        let spec = self.p.acl.clone()?;
        let u = self.acl_user(&spec, name)?;
        let needs = Needs {
            command,
            first: args.get(1).map(Bytes::as_ref),
            categories,
            keys,
            channels: channels_of(command, args),
        };
        Some(evaluate(&u, &needs))
    }

    /// Why the connection's user may not run this command; `None`: it may, or the persona
    /// does not enforce permissions.
    pub(super) fn acl_denial(
        &self,
        command: &str,
        flags: &[String],
        args: &[Bytes],
    ) -> Option<(String, Denied)> {
        self.acl_denial_of(self.user.as_deref(), command, flags, args)
    }

    /// [`Session::acl_denial`] for the user of another connection (`None`: the default).
    pub(super) fn acl_denial_of(
        &self,
        user: Option<&str>,
        command: &str,
        flags: &[String],
        args: &[Bytes],
    ) -> Option<(String, Denied)> {
        let spec = self.p.acl.as_ref()?;
        spec.denied.as_ref()?;
        // `AUTH`, `HELLO` and the like are open to everybody.
        if flags.iter().any(|f| f == "no_auth" || f == "no-auth") {
            return None;
        }
        let name = user.map_or_else(|| self.p.auth.default_user.clone(), str::to_owned);
        let u = self.acl_user(spec, &name)?;
        let has = |list: &[String], what: &str| list.iter().any(|x| x == what);
        if u.commands.len() == 1
            && has(&u.commands, "+@all")
            && has(&u.keys, "~*")
            && has(&u.channels, "&*")
        {
            return None;
        }
        let table = self.p.table();
        let entry = table.as_ref().and_then(|t| t.by_name.get(command));
        let categories = entry.map(command_categories).unwrap_or_default();
        let keys = entry
            .and_then(|e| keys_of(command, e, args))
            .unwrap_or_default();
        let needs = Needs {
            command,
            first: args.get(1).map(Bytes::as_ref),
            categories: &categories,
            keys: &keys,
            channels: channels_of(command, args),
        };
        evaluate(&u, &needs).err().map(|d| (name, d))
    }

    /// The connection's user was deleted, or may no longer listen to a channel it is
    /// subscribed to: the server closes it.
    pub(super) fn acl_revoked(&self) -> Option<EndReason> {
        let spec = self.p.acl.as_ref()?;
        spec.denied.as_ref()?;
        let name = self.user.as_ref()?;
        let Some(u) = self.acl_user(spec, name) else {
            return spec.delete_closes.then_some(EndReason::UserDeleted);
        };
        let allowed = |channel: &Bytes, literal: bool| {
            u.channels.iter().any(|c| c == "&*")
                || u.selectors
                    .iter()
                    .flat_map(|s| &s.channels)
                    .chain(&u.channels)
                    .filter_map(|c| c.strip_prefix('&'))
                    .any(|glob| {
                        glob == "*"
                            || if literal {
                                glob.as_bytes() == channel.as_ref()
                            } else {
                                crate::keyspace::glob_match(glob.as_bytes(), channel, false)
                            }
                    })
        };
        let kept = self.channels.iter().all(|c| allowed(c, false))
            && self.shard.iter().all(|c| allowed(c, false))
            && self.patterns.iter().all(|c| allowed(c, true));
        (!kept).then_some(EndReason::PermissionsRevoked)
    }

    /// The error of a command of a transaction that may no longer run.
    pub(super) fn acl_exec_refusal(&mut self, command: &str, denied: &Denied) -> Reply {
        let spec = self.p.acl.as_ref().and_then(|a| a.denied.as_ref());
        let chosen = spec.and_then(|d| match denied {
            Denied::Command => d.exec_command.clone(),
            Denied::Key(_) => d.exec_key.clone(),
            Denied::Channel(_) => d.exec_channel.clone(),
        });
        let spec = chosen.unwrap_or_else(|| {
            // Without the texts of a transaction, the ones of a command.
            let spec = self.p.acl.as_ref().and_then(|a| a.denied.as_ref());
            spec.map_or_else(
                || self.p.errors.syntax.clone(),
                |d| match denied {
                    Denied::Command => d.command.clone(),
                    Denied::Key(_) => d.key.clone(),
                    Denied::Channel(_) => d.channel.clone(),
                },
            )
        });
        let user = self
            .user
            .clone()
            .unwrap_or_else(|| self.p.auth.default_user.clone());
        let vars = vec![("arg", user), ("arg2", command.to_owned())];
        self.err_with(&spec, command, &[], vars)
    }

    /// The error of a refusal.
    pub(super) fn acl_refusal(&mut self, user: &str, command: &str, denied: &Denied) -> Reply {
        let Some(texts) = self.p.acl.as_ref().and_then(|a| a.denied.clone()) else {
            let e = self.p.errors.syntax.clone();
            return self.err(&e, command, &[]);
        };
        let spec = match denied {
            Denied::Command => &texts.command,
            Denied::Key(_) => &texts.key,
            Denied::Channel(_) => &texts.channel,
        };
        let vars = vec![("arg", user.to_owned()), ("arg2", command.to_owned())];
        self.err_with(spec, command, &[], vars)
    }

    /// Records a refused command in `ACL LOG`; `context`: how it was run.
    pub(super) fn acl_log_denial(
        &mut self,
        user: &str,
        command: &str,
        denied: &Denied,
        context: fn(&AclLogDenials) -> &str,
    ) {
        let Some(words) = self
            .p
            .acl
            .as_ref()
            .and_then(|a| a.log.as_ref())
            .and_then(|l| l.denied.clone())
        else {
            return;
        };
        let (reason, object) = match denied {
            Denied::Command => (words.command_reason.clone(), command.to_owned()),
            Denied::Key(k) => (words.key_reason.clone(), lossy(k)),
            Denied::Channel(c) => (words.channel_reason.clone(), lossy(c)),
        };
        let context = context(&words).to_owned();
        self.acl_log_entry(reason, context, object, user);
    }

    /// Whether the scope has the user `name`.
    pub(super) fn acl_user_exists(&self, name: &[u8]) -> bool {
        let name = String::from_utf8_lossy(name);
        match self.p.acl.clone() {
            Some(spec) => self.acl_user(&spec, &name).is_some(),
            None => name == self.p.auth.default_user,
        }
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
                s.acl_deleted.contains(&name),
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
        let Some(log) = self.p.acl.as_ref().and_then(|a| a.log.as_ref()) else {
            return;
        };
        let (reason, context, object) = (
            log.auth_reason.clone(),
            log.auth_context.clone(),
            log.auth_object.clone(),
        );
        self.acl_log_entry(reason, context, object, username);
    }

    fn acl_log_entry(&mut self, reason: String, context: String, object: String, username: &str) {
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
        let object = bounded(object, self.p.limits.max_state_value);
        self.with_state(|s| {
            let same = |e: &AclLogEntry| {
                e.reason == reason
                    && e.context == context
                    && e.object == object
                    && e.username == username
                    && now.saturating_sub(e.updated_ms) < log.group_ms
            };
            let scan = if log.group_scan == 0 {
                usize::MAX
            } else {
                log.group_scan
            };
            if let Some(pos) = s.acl_log.iter().take(scan).position(same)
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
                reason: reason.clone(),
                context: context.clone(),
                object: object.clone(),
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
                        let v: Vars =
                            vec![("name", u.name.clone()), ("acl_rules", describe(&u, &spec))];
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
                    // A set in RESP3.
                    AclField::Flags => Reply::V(Value::Set(
                        flags(u)
                            .into_iter()
                            .map(|f| Value::Bulk(Bytes::from(f)))
                            .collect(),
                    )),
                    AclField::Passwords => self.agg_array(strings(&u.passwords)),
                    AclField::Commands => joined(&u.commands),
                    AclField::Keys => joined(&shown_patterns(&u.keys)),
                    AclField::Channels => joined(&u.channels),
                    AclField::Selectors => {
                        let selectors = u
                            .selectors
                            .iter()
                            .map(|s| {
                                let pair = |field: AclField, v: &[String]| {
                                    (bulk(Bytes::from_static(field.name().as_bytes())), joined(v))
                                };
                                self.agg_map(vec![
                                    pair(AclField::Commands, &s.commands),
                                    pair(AclField::Keys, &shown_patterns(&s.keys)),
                                    pair(AclField::Channels, &s.channels),
                                ])
                            })
                            .collect();
                        self.agg_array(selectors)
                    }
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
        if let Some(refusal) = &spec.bad_username
            && arg(args, 2).iter().any(|&b| b == b' ' || b == 0)
        {
            return Done::reply(self.err(refusal, canon, args));
        }
        let existing = self.acl_user(spec, &name);
        let is_new = existing.is_none();
        let mut u = match existing {
            Some(u) => u,
            None => {
                let mut u = AclUser::new(&name);
                for r in &spec.new_user_rules {
                    let _ = apply_rule(&mut u, r.as_bytes(), spec, &p, max_len);
                }
                u
            }
        };
        let given = args.get(3..).unwrap_or(&[]);
        let rules = match &spec.rule_errors {
            Some(e) => match merge_selectors(given) {
                Ok(rules) => rules,
                Err(start) => {
                    let v: Vars = vec![("arg", raw_text(&start))];
                    return Done::reply(self.err_with(&e.unmatched_selector, canon, args, v));
                }
            },
            None => given.to_vec(),
        };
        for rule in &rules {
            if let Err(why) = apply_rule(&mut u, rule, spec, &p, max_len) {
                let by_kind = spec.rule_errors.as_ref().map(|e| match why {
                    Refused::UnknownName => &e.unknown_command,
                    Refused::Syntax => &e.syntax,
                    Refused::NoPassword => &e.no_password,
                    Refused::BadHash => &e.bad_hash,
                    Refused::PatternAfterAll => &e.pattern_after_all,
                    Refused::KeyAfterAll => &e.key_after_all,
                    Refused::Unmatched => &e.unmatched_selector,
                    Refused::FirstArgOfSubcommand => e
                        .first_arg_of_subcommand
                        .as_ref()
                        .unwrap_or(&e.unknown_command),
                });
                let fallback = spec
                    .bad_rule
                    .as_ref()
                    .filter(|_| spec.rule_errors.is_none());
                return match by_kind.or(fallback) {
                    Some(r) => {
                        // The server writes the rule as a C string: up to its first null byte.
                        let shown = rule.split(|&c| c == 0).next().unwrap_or_default();
                        let v: Vars = vec![("arg", raw_text(shown))];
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
        if names.contains(&default) {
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
        if args.len() > 3 {
            let spec = &p.data_types.core.as_ref()?.subcommand_arity;
            return Some(Done::reply(self.err(spec, canon, args)));
        }
        let n = match args.get(2) {
            None => log.default_count,
            Some(a) if a.eq_ignore_ascii_case(b"RESET") => {
                self.with_state(|s| s.acl_log.clear());
                return Some(Done::reply(self.ok()));
            }
            // A count below zero asks for none.
            Some(a) => match parse_int(a) {
                Some(n) => usize::try_from(n).unwrap_or(0),
                None => return Some(Done::reply(self.err(&p.errors.not_integer, canon, args))),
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
