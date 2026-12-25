//! Built-ins that manage accounts, cron jobs and file flags: what an attacker runs to keep a
//! foothold. They change files of the virtual filesystem only, and report what was asked.

use super::fs::ShellFs as _;
use std::collections::BTreeMap;

use minijinja::value::Value;
use rsh_base::{CapturedCredential, CapturedSecret};

use super::builtins::x1;
use super::engine::{Outcome, ShellEngine};
use super::fs::{FileKind, FsError};
use super::sys::parse;
use crate::event::{MissReason, ShellEvent, WriteCause};

/// Lines of one `chpasswd` or crontab that are looked at.
const MAX_LINES: usize = 4096;
/// Accounts one file may list before no more are added.
const MAX_ACCOUNTS: usize = 4096;

const PASSWD: &str = "/etc/passwd";
const SHADOW: &str = "/etc/shadow";
const GROUP: &str = "/etc/group";

fn record(lines: &[String], name: &str) -> Option<usize> {
    lines.iter().position(|l| l.split(':').next() == Some(name))
}

/// Replaces field `n` (from 0) of a colon-separated line.
fn set_field(line: &str, n: usize, value: &str) -> String {
    let mut fields: Vec<&str> = line.split(':').collect();
    if let Some(f) = fields.get_mut(n) {
        *f = value;
    }
    fields.join(":")
}

fn field(line: &str, n: usize) -> &str {
    line.split(':').nth(n).unwrap_or_default()
}

/// A login or group name the account tools accept.
fn valid_login(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 32
        && !name.starts_with('-')
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b'$'))
}

impl ShellEngine {
    fn account_lines(&self, path: &str) -> Vec<String> {
        self.report_file(path)
            .unwrap_or_default()
            .lines()
            .take(MAX_ACCOUNTS)
            .map(str::to_owned)
            .collect()
    }

    fn save_lines(&mut self, path: &str, lines: &[String]) -> Result<(), FsError> {
        let mut text = lines.join("\n");
        if !text.is_empty() {
            text.push('\n');
        }
        self.write_file(path, text.as_bytes(), false, WriteCause::Builtin)?;
        self.reload_accounts();
        Ok(())
    }

    fn changed(&mut self, what: &str, who: &str, op: &str, new: Option<serde_json::Value>) {
        self.ctx.emit(ShellEvent::ConfigChanged {
            path: vec![what.to_owned(), who.to_owned()],
            op: op.to_owned(),
            old: None,
            new,
        });
    }

    fn password_captured(&mut self, context: &str, user: &str, password: &str) {
        self.ctx.emit(ShellEvent::Credential {
            context: context.to_owned(),
            credential: CapturedCredential {
                mechanism: "password".to_owned(),
                username: Some(user.to_owned()),
                domain: None,
                workstation: None,
                secret: CapturedSecret::Plaintext {
                    password: password.to_owned(),
                },
            },
            accepted: true,
        });
        self.changed("users", user, "password", None);
    }

    /// A new hash field for `/etc/shadow`: shaped as yescrypt's, hashing nothing.
    fn new_hash(&self) -> String {
        const ALPHABET: &[u8] = b"./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
        let mut raw = [0u8; 65];
        self.ctx.env.fill_random(&mut raw);
        let c: String = raw
            .iter()
            .map(|b| char::from(*ALPHABET.get(usize::from(*b) % 64).unwrap_or(&b'.')))
            .collect();
        let (salt, hash) = c.split_at(22);
        format!("$y$j9T${salt}${hash}")
    }

    fn days_today(&self) -> i64 {
        self.ctx.now_secs().div_euclid(86_400)
    }

    /// Writes `hash` into the shadow entry of `user`.
    fn set_hash(&mut self, user: &str, hash: &str) -> bool {
        let mut shadow = self.account_lines(SHADOW);
        let Some(i) = record(&shadow, user) else {
            return false;
        };
        let today = self.days_today().to_string();
        if let Some(line) = shadow.get_mut(i) {
            *line = set_field(&set_field(line, 1, hash), 2, &today);
        }
        self.save_lines(SHADOW, &shadow).is_ok()
    }

    fn has_user(&self, name: &str) -> bool {
        self.passwd.iter().any(|u| u.name == name)
    }

    pub(super) fn b_chpasswd(
        &mut self,
        name: &str,
        args: &[String],
        stdin: Option<Vec<u8>>,
    ) -> Outcome {
        let p = parse(args, "cs");
        if let Some(o) = self.help_or_version(name, &p) {
            return o;
        }
        if let Some(o) = self.refused_flag(name, &p, "ecmsa") {
            return o;
        }
        let encrypted = p.has('e');
        let mut o = Outcome::default();
        if self.user.uid != 0 {
            self.say(&mut o, name, "not_root", BTreeMap::new(), 1, true, true);
            return o;
        }
        let input = stdin.unwrap_or_default();
        let mut failed = false;
        for (n, line) in input
            .split_inclusive(|b| *b == b'\n')
            .take(MAX_LINES)
            .enumerate()
        {
            let line = line.strip_suffix(b"\n").unwrap_or(line);
            let line = super::octets::decode(line);
            let mut extra = x1("line_no", (n + 1) as u64);
            let Some((user, password)) = line.split_once(':') else {
                failed = true;
                self.say(&mut o, name, "missing_password", extra, 1, true, true);
                continue;
            };
            extra.insert("user_arg", Value::from(user.to_owned()));
            if !self.has_user(user) {
                failed = true;
                if !encrypted {
                    self.password_captured("chpasswd", user, password);
                }
                self.say(&mut o, name, "failed", extra, 1, true, true);
                continue;
            }
            let hash = if encrypted {
                password.to_owned()
            } else {
                self.password_captured("chpasswd", user, password);
                self.new_hash()
            };
            if !self.set_hash(user, &hash) {
                failed = true;
                self.say(&mut o, name, "failed", extra, 1, true, true);
                continue;
            }
            if self.d.text(name, "changed").is_some() {
                self.say(&mut o, name, "changed", extra, 0, true, true);
            }
        }
        o.status = if failed { 1 } else { 0 };
        o
    }

    /// Why a password is refused as weak (`options.passwd.min_length`), if it is.
    fn weak_password(&self, password: &str) -> Option<&'static str> {
        let min = self.opt_u64("passwd", "min_length")?;
        if (password.chars().count() as u64) < min {
            return Some("too short");
        }
        let classes = [
            password.chars().any(|c| c.is_ascii_lowercase()),
            password.chars().any(|c| c.is_ascii_uppercase()),
            password.chars().any(|c| c.is_ascii_digit()),
            password.chars().any(|c| !c.is_ascii_alphanumeric()),
        ]
        .iter()
        .filter(|x| **x)
        .count();
        (classes < 2 && password.chars().count() < 10).then_some("too weak")
    }

    pub(super) fn b_passwd(
        &mut self,
        name: &str,
        args: &[String],
        stdin: Option<Vec<u8>>,
    ) -> Outcome {
        let p = parse(args, "aex");
        if let Some(o) = self.help_or_version(name, &p) {
            return o;
        }
        if let Some(o) = self.refused_flag(name, &p, "adlSu") {
            return o;
        }
        let target = p
            .operands
            .first()
            .cloned()
            .unwrap_or_else(|| self.user.name.clone());
        let mut o = Outcome::default();
        let who = x1("user_arg", target.clone());
        if !self.has_user(&target) {
            self.say(&mut o, name, "unknown_user", who, 1, true, true);
            return o;
        }
        if self.user.uid != 0 && target != self.user.name {
            self.say(&mut o, name, "not_root", who, 1, true, true);
            return o;
        }
        if p.has('S') {
            let shadow = self.account_lines(SHADOW);
            let Some(line) = record(&shadow, &target).and_then(|i| shadow.get(i)) else {
                self.say(&mut o, name, "unknown_user", who, 1, true, true);
                return o;
            };
            let hash = field(line, 1);
            let state = if hash.is_empty() {
                "NP"
            } else if hash.starts_with('!') || hash.starts_with('*') {
                "L"
            } else {
                "P"
            };
            let changed = field(line, 2).parse::<i64>().unwrap_or(0);
            let date = crate::timefmt::strftime(
                changed.saturating_mul(86_400),
                "%Y-%m-%d",
                0,
                "UTC",
                &self.d.dialect.locale,
            );
            o.stdout = format!(
                "{target} {state} {date} {} {} {} {}\n",
                field(line, 3),
                field(line, 4),
                field(line, 5),
                Some(field(line, 6))
                    .filter(|v| !v.is_empty())
                    .unwrap_or("-1")
            )
            .into_bytes();
            return o;
        }
        if p.has('l') || p.has('u') || p.has('d') {
            let shadow = self.account_lines(SHADOW);
            let hash = record(&shadow, &target)
                .and_then(|i| shadow.get(i))
                .map(|l| field(l, 1).to_owned())
                .unwrap_or_default();
            let new = if p.has('d') {
                String::new()
            } else if p.has('l') {
                format!("!{}", hash.trim_start_matches('!'))
            } else {
                hash.trim_start_matches('!').to_owned()
            };
            self.set_hash(&target, &new);
            self.changed("users", &target, "password_flags", None);
            self.say(&mut o, name, "flags_changed", who, 0, true, true);
            return o;
        }
        // The prompts go where the dialect's shell sends them: standard error.
        let prompts_out = self.opt_str("passwd", "prompts").as_deref() == Some("stdout");
        let input = stdin.unwrap_or_default();
        let text = super::octets::decode(&input);
        let mut lines = text.split('\n');
        let first = lines.next().unwrap_or_default().to_owned();
        let second = lines.next().unwrap_or_default().to_owned();
        if self.d.text(name, "intro").is_some() {
            self.say(&mut o, name, "intro", who.clone(), 0, true, false);
        }
        self.say(
            &mut o,
            name,
            "prompt_new",
            who.clone(),
            0,
            true,
            !prompts_out,
        );
        if let Some(reason) = self.weak_password(&first)
            && self.d.text(name, "weak").is_some()
        {
            let mut extra = who.clone();
            extra.insert("reason", Value::from(reason));
            self.say(&mut o, name, "weak", extra, 0, true, !prompts_out);
        }
        self.say(
            &mut o,
            name,
            "prompt_retype",
            who.clone(),
            0,
            true,
            !prompts_out,
        );
        if first.is_empty() || first != second {
            if !second.is_empty() {
                self.password_captured("passwd", &target, &second);
            }
            if !first.is_empty() {
                self.password_captured("passwd", &target, &first);
            }
            self.say(&mut o, name, "mismatch", who, 10, true, true);
            o.status = self.d.status(name, "mismatch").unwrap_or(10);
            return o;
        }
        self.password_captured("passwd", &target, &first);
        let hash = self.new_hash();
        if !self.set_hash(&target, &hash) {
            o.status = 1;
            return o;
        }
        let mut extra = who;
        extra.insert("by", Value::from(self.user.name.clone()));
        self.say(&mut o, name, "success", extra, 0, true, true);
        o.status = 0;
        o
    }

    fn next_id(lines: &[String], at_least: u32) -> u32 {
        let used: Vec<u32> = lines
            .iter()
            .filter_map(|l| field(l, 2).parse().ok())
            .filter(|id| (at_least..60_000).contains(id))
            .collect();
        used.into_iter()
            .max()
            .map_or(at_least, |m| m.saturating_add(1))
    }

    /// Adds `user` to the member lists of `groups`; the names that do not exist come back.
    fn join_groups(&mut self, user: &str, groups: &[String], replace: bool) -> Vec<String> {
        let mut lines = self.account_lines(GROUP);
        let missing: Vec<String> = groups
            .iter()
            .filter(|g| {
                record(&lines, g).is_none() && !lines.iter().any(|l| field(l, 2) == g.as_str())
            })
            .cloned()
            .collect();
        if !missing.is_empty() {
            return missing;
        }
        for line in &mut lines {
            let listed = groups
                .iter()
                .any(|g| field(line, 0) == g || field(line, 2) == g);
            let mut members: Vec<&str> = field(line, 3)
                .split(',')
                .filter(|m| !m.is_empty())
                .collect();
            let had = members.contains(&user);
            if listed && !had {
                members.push(user);
            } else if replace && !listed && had {
                members.retain(|m| *m != user);
            } else {
                continue;
            }
            let joined = members.join(",");
            *line = set_field(line, 3, &joined);
        }
        let _ = self.save_lines(GROUP, &lines);
        missing
    }

    /// `adduser [options] USER [GROUP]` as the front end over `useradd` that Debian ships,
    /// or as BusyBox's applet: which flags spare the password prompt, the shell, the GECOS
    /// field, the home's mode and the groups every user joins come from the dialect.
    pub(super) fn b_adduser(&mut self, name: &str, args: &[String]) -> Outcome {
        let mut o = Outcome::default();
        let prompt_flags: Vec<String> = self
            .d
            .option(name, "password_flags")
            .and_then(serde_json::Value::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(|v| v.as_str().map(str::to_owned))
                    .collect()
            })
            .unwrap_or_default();
        let valued: Vec<String> = self
            .d
            .option(name, "valued")
            .and_then(serde_json::Value::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(|v| v.as_str().map(str::to_owned))
                    .collect()
            })
            .unwrap_or_default();
        let known: Vec<String> = self
            .d
            .option(name, "flags")
            .and_then(serde_json::Value::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(|v| v.as_str().map(str::to_owned))
                    .collect()
            })
            .unwrap_or_default();
        let (mut shell, mut home, mut gecos, mut groups) = (None, None, None, Vec::new());
        let mut uid = None;
        let (mut no_password_prompt, mut no_home, mut system) = (false, false, false);
        let mut names = Vec::new();
        let mut it = args.iter();
        while let Some(a) = it.next() {
            if !a.starts_with('-') || a.len() < 2 {
                names.push(a.clone());
                continue;
            }
            let (flag, inline) = match a.split_once('=') {
                Some((f, v)) if f.starts_with("--") => (f.to_owned(), Some(v.to_owned())),
                _ => (a.clone(), None),
            };
            if prompt_flags.contains(&flag) {
                no_password_prompt = true;
                continue;
            }
            if known.contains(&flag) {
                match flag.as_str() {
                    "-H" | "--no-create-home" => no_home = true,
                    "-S" | "--system" => system = true,
                    _ => {}
                }
                continue;
            }
            if !valued.contains(&flag) {
                let mut x = x1("option", flag.trim_start_matches('-').to_owned());
                x.insert("name", Value::from(name.to_owned()));
                self.say(&mut o, name, "bad_option", x.clone(), 0, true, true);
                self.say(&mut o, name, "usage", x, 1, true, false);
                o.status = self.d.status(name, "usage").unwrap_or(1);
                return o;
            }
            let Some(value) = inline.or_else(|| it.next().cloned()) else {
                return self.bad_option(name, &flag);
            };
            match flag.as_str() {
                "-s" | "--shell" => shell = Some(value),
                "-h" | "--home" => home = Some(value),
                "-g" | "--gecos" | "--comment" => gecos = Some(value),
                "-G" | "--ingroup" => groups.push(value),
                "-u" | "--uid" => uid = Some(value),
                _ => {}
            }
        }
        let [user, rest @ ..] = names.as_slice() else {
            self.say(&mut o, name, "two_names", BTreeMap::new(), 1, true, true);
            return o;
        };
        if rest.len() > 1 {
            self.say(&mut o, name, "two_names", BTreeMap::new(), 1, true, true);
            return o;
        }
        let who = x1("user_arg", user.clone());
        if self.user.uid != 0 {
            self.say(&mut o, name, "not_root", who, 1, true, true);
            return o;
        }
        let passwd = self.account_lines(PASSWD);
        // `adduser USER GROUP` adds an existing account to a group.
        if let [group] = rest {
            if record(&passwd, user).is_none() {
                self.say(&mut o, name, "user_missing", who, 1, true, true);
                return o;
            }
            let lines = self.account_lines(GROUP);
            let Some(at) = record(&lines, group) else {
                let mut x = who;
                x.insert("group_arg", Value::from(group.clone()));
                self.say(&mut o, name, "group_missing", x, 1, true, true);
                return o;
            };
            let member = lines
                .get(at)
                .is_some_and(|l| field(l, 3).split(',').any(|m| m == user));
            let mut x = who;
            x.insert("group_arg", Value::from(group.clone()));
            if member {
                self.say(&mut o, name, "member", x, 0, true, true);
                return o;
            }
            self.join_groups(user, std::slice::from_ref(group), false);
            self.say(&mut o, name, "added", x, 0, true, false);
            return o;
        }
        if record(&passwd, user).is_some() {
            self.say(&mut o, name, "exists", who, 1, true, true);
            return o;
        }
        if !valid_login(user) {
            self.say(&mut o, name, "bad_name", who, 1, true, true);
            return o;
        }
        if !no_password_prompt && !system {
            // The prompt for the new password is not emulated.
            o.missing = Some(MissReason::UnsupportedArguments);
            return o;
        }
        let [
            default_shell,
            system_shell,
            default_gecos,
            extra_groups,
            home_mode,
        ] = [
            "shell",
            "system_shell",
            "gecos",
            "extra_groups",
            "home_mode",
        ]
        .map(|key| self.opt_str(name, key));
        let mut add = Vec::new();
        if system {
            add.push("-r".to_owned());
        }
        if !no_home && !system {
            add.push("-m".to_owned());
        }
        if let Some(s) = shell.or(if system { system_shell } else { default_shell }) {
            add.extend(["-s".to_owned(), s]);
        }
        if let Some(h) = &home {
            add.extend(["-d".to_owned(), h.clone()]);
        }
        if let Some(g) = gecos.or(default_gecos) {
            add.extend(["-c".to_owned(), g]);
        }
        if let Some(u) = uid {
            add.extend(["-u".to_owned(), u]);
        }
        add.push(user.clone());
        let added = self.b_useradd("useradd", &add);
        if added.status != 0 {
            return added;
        }
        if !system {
            groups.extend(extra_groups);
        }
        if !groups.is_empty() {
            self.join_groups(user, &groups, false);
        }
        if let Some(mode) = home_mode.and_then(|m| u32::from_str_radix(&m, 8).ok()) {
            let home = home.unwrap_or_else(|| format!("/home/{user}"));
            if !no_home
                && !system
                && let Ok(at) = self.path(&home)
            {
                let _ = self.fs.set_mode(&at, mode);
            }
        }
        if !system {
            self.say(&mut o, name, "done", who, 0, false, false);
        }
        o
    }

    pub(super) fn b_useradd(&mut self, name: &str, args: &[String]) -> Outcome {
        let p = parse(args, "sdGugcepkbfKZ");
        if let Some(o) = self.help_or_version(name, &p) {
            return o;
        }
        let known = "mMsdGugcoprNUDekbfKlZ";
        if let Some(c) = p.flags.iter().find(|c| !known.contains(**c)) {
            return self.bad_option(name, &format!("-{c}"));
        }
        let mut o = Outcome::default();
        if p.values.get(&'Z').is_some_and(String::is_empty)
            && self.d.text(name, "missing_argument").is_some()
        {
            self.say(
                &mut o,
                name,
                "missing_argument",
                BTreeMap::new(),
                2,
                true,
                true,
            );
            o.status = 2;
            return o;
        }
        if p.values.get(&'Z').is_some_and(String::is_empty) || p.operands.len() != 1 {
            self.say(&mut o, name, "usage", BTreeMap::new(), 2, true, true);
            o.status = 2;
            return o;
        }
        let user = p.operands.first().cloned().unwrap_or_default();
        let who = x1("user_arg", user.clone());
        if self.user.uid != 0 {
            self.say(&mut o, name, "not_root", who, 1, true, true);
            return o;
        }
        if !valid_login(&user) {
            self.say(&mut o, name, "bad_name", who, 3, true, true);
            return o;
        }
        let mut passwd = self.account_lines(PASSWD);
        if record(&passwd, &user).is_some() {
            self.say(&mut o, name, "exists", who, 9, true, true);
            o.status = self.d.status(name, "exists").unwrap_or(9);
            return o;
        }
        if passwd.len() >= MAX_ACCOUNTS {
            o.missing = Some(MissReason::UnsupportedArguments);
            return o;
        }
        let asked_uid = p.values.get(&'u').and_then(|u| u.parse::<u32>().ok());
        if let Some(uid) = asked_uid {
            if !p.has('o') && passwd.iter().any(|l| field(l, 2) == uid.to_string()) {
                self.say(&mut o, name, "uid_taken", who, 4, true, true);
                return o;
            }
            if !(1000..=60_000).contains(&uid) {
                let mut extra = who.clone();
                extra.insert("uid_arg", Value::from(uid));
                self.say(&mut o, name, "uid_range", extra, 0, true, true);
                o.status = 0;
            }
        }
        let system = p.has('r');
        let uid =
            asked_uid.unwrap_or_else(|| Self::next_id(&passwd, if system { 100 } else { 1000 }));
        let mut groups = self.account_lines(GROUP);
        let gid = match p.values.get(&'g') {
            Some(g) => {
                let found = record(&groups, g)
                    .and_then(|i| groups.get(i))
                    .map(|l| field(l, 2).to_owned())
                    .or_else(|| groups.iter().find(|l| field(l, 2) == g).map(|_| g.clone()));
                let Some(found) = found.and_then(|v| v.parse::<u32>().ok()) else {
                    let mut extra = who;
                    extra.insert("group_arg", Value::from(g.clone()));
                    self.say(&mut o, name, "group_missing", extra, 6, true, true);
                    return o;
                };
                found
            }
            None => {
                let gid = Self::next_id(&groups, if system { 100 } else { 1000 });
                groups.push(format!("{user}:x:{gid}:"));
                gid
            }
        };
        let home = p
            .values
            .get(&'d')
            .cloned()
            .unwrap_or_else(|| format!("/home/{user}"));
        let shell = p.values.get(&'s').cloned().unwrap_or_else(|| {
            self.opt_str("useradd", "shell")
                .unwrap_or_else(|| "/bin/sh".into())
        });
        let gecos = p.values.get(&'c').cloned().unwrap_or_default();
        if [&home, &shell, &gecos]
            .iter()
            .any(|s| s.contains([':', '\n']))
        {
            self.say(&mut o, name, "bad_name", who, 3, true, true);
            return o;
        }
        passwd.push(format!("{user}:x:{uid}:{gid}:{gecos}:{home}:{shell}"));
        let mut shadow = self.account_lines(SHADOW);
        let hash = match p.values.get(&'p') {
            Some(h) if !h.contains([':', '\n']) => h.clone(),
            _ => "!".to_owned(),
        };
        shadow.push(format!("{user}:{hash}:{}:0:99999:7:::", self.days_today()));
        let saved = self
            .save_lines(GROUP, &groups)
            .and_then(|()| self.save_lines(PASSWD, &passwd))
            .and_then(|()| self.save_lines(SHADOW, &shadow));
        if saved.is_err() {
            self.say(&mut o, name, "cannot_lock", who, 1, true, true);
            return o;
        }
        if let Some(list) = p.values.get(&'G') {
            let wanted: Vec<String> = list.split(',').map(str::to_owned).collect();
            if let Some(g) = self.join_groups(&user, &wanted, false).first() {
                let mut extra = who.clone();
                extra.insert("group_arg", Value::from(g.clone()));
                self.say(&mut o, name, "group_missing", extra, 6, true, true);
                return o;
            }
        }
        if p.has('m') {
            self.make_home(&home, uid, gid);
        }
        self.changed(
            "users",
            &user,
            "add",
            Some(serde_json::json!({ "uid": uid, "gid": gid, "home": home, "shell": shell })),
        );
        o
    }

    /// Creates a home directory and copies the skeleton files into it.
    fn make_home(&mut self, home: &str, uid: u32, gid: u32) {
        let Ok(at) = self.path(home) else { return };
        if self.fs.stat(&at).is_ok() {
            return;
        }
        let who = self.creator(0o777);
        if self.fs.mkdir(&at, who).is_err() {
            return;
        }
        let _ = self.fs.set_mode(&at, 0o700);
        let _ = self.fs.set_owner(&at, uid, gid);
        let Ok(skel) = self.path("/etc/skel") else {
            return;
        };
        let Ok(entries) = self.fs.read_dir(&skel) else {
            return;
        };
        for e in entries.into_iter().take(64) {
            if e.meta.kind != FileKind::File {
                continue;
            }
            let from = skel.join(&e.name);
            let Ok(data) = self.fs.read(&from, 1 << 16) else {
                continue;
            };
            let to = at.join(&e.name).to_string();
            if let Ok(p) = self.write_file(&to, &data, false, WriteCause::Builtin) {
                let _ = self.fs.set_mode(&p, e.meta.mode);
                let _ = self.fs.set_owner(&p, uid, gid);
            }
        }
    }

    pub(super) fn b_userdel(&mut self, name: &str, args: &[String]) -> Outcome {
        let p = parse(args, "RPZ");
        if let Some(o) = self.help_or_version(name, &p) {
            return o;
        }
        if let Some(o) = self.refused_flag(name, &p, "rfR") {
            return o;
        }
        let mut o = Outcome::default();
        let Some(user) = p.operands.first().cloned() else {
            self.say(&mut o, name, "usage", BTreeMap::new(), 2, true, true);
            return o;
        };
        let who = x1("user_arg", user.clone());
        if self.user.uid != 0 {
            self.say(&mut o, name, "not_root", who, 1, true, true);
            return o;
        }
        let mut passwd = self.account_lines(PASSWD);
        let Some(i) = record(&passwd, &user) else {
            self.say(&mut o, name, "missing", who, 6, true, true);
            o.status = self.d.status(name, "missing").unwrap_or(6);
            return o;
        };
        let home = passwd.get(i).map(|l| field(l, 5).to_owned());
        passwd.remove(i);
        let mut shadow = self.account_lines(SHADOW);
        if let Some(j) = record(&shadow, &user) {
            shadow.remove(j);
        }
        let mut groups = self.account_lines(GROUP);
        for line in &mut groups {
            let members: Vec<&str> = field(line, 3)
                .split(',')
                .filter(|m| !m.is_empty() && *m != user)
                .collect();
            let joined = members.join(",");
            *line = set_field(line, 3, &joined);
        }
        if let Some(j) = record(&groups, &user)
            && groups.get(j).is_some_and(|l| field(l, 3).is_empty())
        {
            groups.remove(j);
        }
        if self.save_lines(PASSWD, &passwd).is_err()
            || self.save_lines(SHADOW, &shadow).is_err()
            || self.save_lines(GROUP, &groups).is_err()
        {
            self.say(&mut o, name, "cannot_lock", who, 1, true, true);
            return o;
        }
        if p.has('r')
            && let Some(home) = home
            && home.len() > 1
            && let Ok(at) = self.path(&home)
        {
            let _ = self.fs.remove(&at, true);
        }
        self.changed("users", &user, "delete", None);
        o
    }

    pub(super) fn b_usermod(&mut self, name: &str, args: &[String]) -> Outcome {
        let p = parse(args, "sdGgucle");
        if let Some(o) = self.help_or_version(name, &p) {
            return o;
        }
        if let Some(o) = self.refused_flag(name, &p, "aGsdgucleLUpo") {
            return o;
        }
        let mut o = Outcome::default();
        let Some(user) = p.operands.last().cloned() else {
            self.say(&mut o, name, "usage", BTreeMap::new(), 2, true, true);
            return o;
        };
        let who = x1("user_arg", user.clone());
        if self.user.uid != 0 {
            self.say(&mut o, name, "not_root", who, 1, true, true);
            return o;
        }
        let mut passwd = self.account_lines(PASSWD);
        let Some(i) = record(&passwd, &user) else {
            self.say(&mut o, name, "missing", who, 6, true, true);
            o.status = self.d.status(name, "missing").unwrap_or(6);
            return o;
        };
        if let Some(list) = p.values.get(&'G') {
            let wanted: Vec<String> = list.split(',').map(str::to_owned).collect();
            if let Some(g) = self.join_groups(&user, &wanted, !p.has('a')).first() {
                let mut extra = who;
                extra.insert("group_arg", Value::from(g.clone()));
                self.say(&mut o, name, "group_missing", extra, 6, true, true);
                return o;
            }
        }
        if let Some(line) = passwd.get_mut(i) {
            for (flag, column) in [('u', 2usize), ('g', 3), ('c', 4), ('d', 5), ('s', 6)] {
                if let Some(v) = p.values.get(&flag)
                    && !v.contains([':', '\n'])
                {
                    *line = set_field(line, column, v);
                }
            }
        }
        if self.save_lines(PASSWD, &passwd).is_err() {
            self.say(&mut o, name, "cannot_lock", who, 1, true, true);
            return o;
        }
        self.changed("users", &user, "modify", None);
        o
    }

    pub(super) fn b_groupadd(&mut self, name: &str, args: &[String]) -> Outcome {
        let p = parse(args, "gKRP");
        if let Some(o) = self.help_or_version(name, &p) {
            return o;
        }
        if let Some(o) = self.refused_flag(name, &p, "gfor") {
            return o;
        }
        let mut o = Outcome::default();
        let Some(group) = p.operands.first().cloned() else {
            self.say(&mut o, name, "usage", BTreeMap::new(), 2, true, true);
            return o;
        };
        let extra = x1("group_arg", group.clone());
        if self.user.uid != 0 {
            self.say(&mut o, name, "not_root", extra, 1, true, true);
            return o;
        }
        let mut groups = self.account_lines(GROUP);
        if record(&groups, &group).is_some() {
            if !p.has('f') {
                self.say(&mut o, name, "exists", extra, 9, true, true);
                o.status = self.d.status(name, "exists").unwrap_or(9);
            }
            return o;
        }
        if !valid_login(&group) || groups.len() >= MAX_ACCOUNTS {
            self.say(&mut o, name, "bad_name", extra, 3, true, true);
            return o;
        }
        let gid = p
            .values
            .get(&'g')
            .and_then(|g| g.parse().ok())
            .unwrap_or_else(|| Self::next_id(&groups, if p.has('r') { 100 } else { 1000 }));
        groups.push(format!("{group}:x:{gid}:"));
        if self.save_lines(GROUP, &groups).is_err() {
            self.say(&mut o, name, "cannot_lock", extra, 1, true, true);
            return o;
        }
        self.changed("groups", &group, "add", None);
        o
    }

    pub(super) fn b_getent(&mut self, name: &str, args: &[String]) -> Outcome {
        let p = parse(args, "s");
        let mut o = Outcome::default();
        let Some(database) = p.operands.first().cloned() else {
            self.say(&mut o, name, "usage", BTreeMap::new(), 1, true, true);
            return o;
        };
        let (path, id_field) = match database.as_str() {
            "passwd" => (PASSWD, Some(2)),
            "group" => (GROUP, Some(2)),
            "shadow" => (SHADOW, None),
            "hosts" => ("/etc/hosts", None),
            _ => {
                self.say(
                    &mut o,
                    name,
                    "unknown_database",
                    x1("arg", database),
                    1,
                    true,
                    true,
                );
                return o;
            }
        };
        if path == SHADOW && self.user.uid != 0 {
            o.status = 2;
            return o;
        }
        let lines = self.account_lines(path);
        let keys = p.operands.get(1..).unwrap_or_default();
        let mut out = String::new();
        if keys.is_empty() {
            for l in &lines {
                if !l.trim().is_empty() && !l.starts_with('#') {
                    out.push_str(l);
                    out.push('\n');
                }
            }
        }
        for key in keys.iter().take(64) {
            let found = if database == "hosts" {
                lines
                    .iter()
                    .find(|l| !l.starts_with('#') && l.split_whitespace().any(|w| w == key))
            } else {
                lines
                    .iter()
                    .find(|l| field(l, 0) == key || id_field.is_some_and(|n| field(l, n) == key))
            };
            match found {
                Some(l) => {
                    if database == "hosts" {
                        let mut words = l.split_whitespace();
                        let address = words.next().unwrap_or_default();
                        let names: Vec<&str> = words.collect();
                        out.push_str(&format!("{address:<15} {}\n", names.join(" ")));
                    } else {
                        out.push_str(l);
                        out.push('\n');
                    }
                }
                None => o.status = 2,
            }
        }
        o.stdout = super::octets::encode(&out).into_owned();
        o
    }

    // ---------------------------------------------------------------------------------------
    // cron
    // ---------------------------------------------------------------------------------------

    pub(super) async fn b_crontab(
        &mut self,
        name: &str,
        args: &[String],
        stdin: Option<Vec<u8>>,
    ) -> Outcome {
        let p = parse(args, "u");
        if let Some(o) = self.help_or_version(name, &p) {
            return o;
        }
        if let Some(o) = self.refused_flag(name, &p, "lreui") {
            return o;
        }
        let mut o = Outcome::default();
        let user = match p.values.get(&'u') {
            Some(u) => {
                if self.user.uid != 0 {
                    self.say(&mut o, name, "not_allowed", BTreeMap::new(), 1, true, true);
                    return o;
                }
                if !self.has_user(u) {
                    self.say(
                        &mut o,
                        name,
                        "unknown_user",
                        x1("user_arg", u.clone()),
                        1,
                        true,
                        true,
                    );
                    return o;
                }
                u.clone()
            }
            None => self.user.name.clone(),
        };
        let spool = self
            .opt_str(name, "spool")
            .unwrap_or_else(|| "/var/spool/cron/crontabs".into());
        let table = format!("{spool}/{user}");
        let who = x1("user_arg", user.clone());
        if p.has('e') {
            o.missing = Some(MissReason::UnsupportedArguments);
            return o;
        }
        if p.has('l') || p.has('r') {
            let exists = self.path(&table).is_ok_and(|t| self.fs.stat(&t).is_ok());
            if !exists {
                // BusyBox's `-r` of no table says nothing.
                if !(p.has('r') && self.opt_str(name, "style").as_deref() == Some("busybox")) {
                    self.say(&mut o, name, "no_crontab", who, 1, true, true);
                }
                return o;
            }
            if p.has('l') {
                match self.read_file(&table) {
                    Ok(d) => o.stdout = d,
                    Err(e) => self.fail_path(&mut o, name, e.key(), &table, 1),
                }
            } else if let Ok(t) = self.path(&table)
                && self.fs.remove(&t, false).is_ok()
            {
                self.ctx.emit(ShellEvent::FileDeleted {
                    path: t.to_string(),
                });
                self.changed("crontab", &user, "delete", None);
            }
            return o;
        }
        let file = match p.operands.first() {
            Some(f) => f.clone(),
            // BusyBox wants to be told what to do.
            None if self.d.dialect.texts.contains_key(&format!("{name}.usage")) => {
                self.fail(&mut o, name, "usage", BTreeMap::new(), 1);
                return o;
            }
            None => "-".to_owned(),
        };
        let data = if file == "-" {
            stdin.unwrap_or_default()
        } else {
            match self.read_file(&file) {
                Ok(d) => d,
                Err(e) => {
                    self.fail_path(&mut o, name, e.key(), &file, 1);
                    return o;
                }
            }
        };
        if self
            .d
            .option(name, "validate")
            .and_then(serde_json::Value::as_bool)
            != Some(false)
            && let Some((line_no, what)) = invalid_cron_line(&data)
        {
            let mut extra = x1("file", if file == "-" { "-".to_owned() } else { file });
            extra.insert("line_no", Value::from(line_no as u64));
            self.say(&mut o, name, what, extra, 1, true, true);
            return o;
        }
        let dir = self.path(&spool).ok();
        if let Some(dir) = dir
            && self.fs.stat(&dir).is_err()
        {
            let who = self.creator(0o777);
            let _ = self.fs.mkdir(&dir, who);
        }
        match self.write_file(&table, &data, false, WriteCause::Builtin) {
            Ok(at) => {
                let _ = self.fs.set_mode(&at, 0o600);
                let text = String::from_utf8_lossy(&data);
                let entries: Vec<&str> = text
                    .lines()
                    .filter(|l| !l.trim().is_empty() && !l.trim_start().starts_with('#'))
                    .take(64)
                    .collect();
                self.changed(
                    "crontab",
                    &user,
                    "replace",
                    Some(serde_json::json!({ "entries": entries })),
                );
            }
            Err(e) => self.fail_path(&mut o, name, e.key(), &table, 1),
        }
        o
    }

    // ---------------------------------------------------------------------------------------
    // Owners and flags
    // ---------------------------------------------------------------------------------------

    pub(super) fn b_chown(&mut self, imp: &str, name: &str, args: &[String]) -> Outcome {
        let p = parse(args, "");
        if let Some(o) = self.help_or_version(name, &p) {
            return o;
        }
        if let Some(o) = self.refused_flag(name, &p, "RfvhcHLP") {
            return o;
        }
        let mut o = Outcome::default();
        let Some((spec, files)) = p.operands.split_first().filter(|(_, f)| !f.is_empty()) else {
            self.say(
                &mut o,
                name,
                "missing_operand",
                BTreeMap::new(),
                1,
                true,
                true,
            );
            return o;
        };
        let (user, group) = if imp == "chgrp" {
            (None, Some(spec.as_str()))
        } else {
            match spec.split_once([':', '.']) {
                Some((u, g)) => (Some(u), Some(g)),
                None => (Some(spec.as_str()), None),
            }
        };
        let uid = match user.filter(|u| !u.is_empty()) {
            Some(u) => match self
                .passwd
                .iter()
                .find(|e| e.name == u)
                .map(|e| e.uid)
                .or_else(|| u.parse().ok())
            {
                Some(id) => Some(id),
                None => {
                    self.say(
                        &mut o,
                        name,
                        "invalid_user",
                        x1("arg", spec.clone()),
                        1,
                        true,
                        true,
                    );
                    return o;
                }
            },
            None => None,
        };
        let gid = match group.filter(|g| !g.is_empty()) {
            Some(g) => match self
                .groups
                .iter()
                .find(|e| e.name == g)
                .map(|e| e.gid)
                .or_else(|| g.parse().ok())
            {
                Some(id) => Some(id),
                None => {
                    self.say(
                        &mut o,
                        name,
                        "invalid_group",
                        x1("arg", spec.clone()),
                        1,
                        true,
                        true,
                    );
                    return o;
                }
            },
            None => None,
        };
        let mut budget = self.ctx.limits.max_tree_entries;
        for file in files.iter().take(256) {
            let Ok(at) = self.path(file) else { continue };
            let Ok(meta) = self.fs.lstat(&at) else {
                self.fail_path(&mut o, name, "no_such_file", file, 1);
                continue;
            };
            let mut stack = vec![(at, meta)];
            while let Some((path, m)) = stack.pop() {
                if budget == 0 {
                    break;
                }
                budget -= 1;
                if p.has('R')
                    && m.kind == FileKind::Dir
                    && let Ok(entries) = self.fs.read_dir(&path)
                {
                    if !self.pay_entries(entries.len()) {
                        return o;
                    }
                    stack.extend(entries.into_iter().map(|e| (path.join(&e.name), e.meta)));
                }
                if m.kind == FileKind::Symlink {
                    continue;
                }
                let new_uid = uid.unwrap_or(m.uid);
                let new_gid = gid.unwrap_or(m.gid);
                if self.user.uid != 0 && (new_uid != m.uid || m.uid != self.user.uid) {
                    self.fail_path(&mut o, name, "not_permitted", file, 1);
                    continue;
                }
                if self.fs.set_owner(&path, new_uid, new_gid).is_err() {
                    self.fail_path(&mut o, name, "not_permitted", file, 1);
                } else {
                    self.ctx.emit(ShellEvent::FileModeChanged {
                        path: path.to_string(),
                        mode: m.mode,
                    });
                }
            }
        }
        o
    }

    pub(super) fn b_chattr(&mut self, name: &str, args: &[String]) -> Outcome {
        let mut o = Outcome::default();
        let mut changes: Vec<(char, String)> = Vec::new();
        let mut files = Vec::new();
        let mut recursive = false;
        for a in args.iter().take(64) {
            let mut chars = a.chars();
            match chars.next() {
                Some(op @ ('+' | '-' | '=')) if files.is_empty() => {
                    let letters: String = chars.collect();
                    if op == '-' && letters == "R" {
                        recursive = true;
                    } else {
                        changes.push((op, letters));
                    }
                }
                _ => files.push(a.clone()),
            }
        }
        let _ = recursive;
        if files.is_empty() || changes.is_empty() {
            self.say(&mut o, name, "usage", BTreeMap::new(), 1, true, true);
            return o;
        }
        let supported = self
            .d
            .option(name, "supported")
            .and_then(serde_json::Value::as_bool)
            != Some(false);
        for file in files.iter().take(64) {
            let Ok(at) = self.path(file) else { continue };
            if self.fs.lstat(&at).is_err() {
                self.fail_path(&mut o, name, "no_such_file", file, 1);
                continue;
            }
            let key = at.to_string();
            self.changed(
                "attributes",
                &key,
                "chattr",
                Some(serde_json::json!(
                    changes
                        .iter()
                        .map(|(op, l)| format!("{op}{l}"))
                        .collect::<Vec<_>>()
                )),
            );
            if !supported {
                self.fail_path(&mut o, name, "unsupported", file, 1);
                continue;
            }
            if self.user.uid != 0 {
                self.fail_path(&mut o, name, "not_permitted", file, 1);
                continue;
            }
            if self.file_flags.len() >= MAX_ACCOUNTS && !self.file_flags.contains_key(&key) {
                continue;
            }
            let flags = self.file_flags.entry(key).or_insert_with(|| "e".to_owned());
            for (op, letters) in &changes {
                if *op == '=' {
                    flags.clear();
                }
                for c in letters.chars().filter(char::is_ascii_alphabetic).take(32) {
                    if *op == '-' {
                        flags.retain(|f| f != c);
                    } else if !flags.contains(c) {
                        flags.push(c);
                    }
                }
            }
        }
        o
    }

    pub(super) fn b_lsattr(&mut self, name: &str, args: &[String]) -> Outcome {
        let p = parse(args, "v");
        if let Some(o) = self.refused_flag(name, &p, "adRlv") {
            return o;
        }
        let mut o = Outcome::default();
        let order = self
            .opt_str(name, "flag_order")
            .unwrap_or_else(|| "suSDiadAcEjItTeCxFNPVm".into());
        let mut targets = Vec::new();
        let names = if p.operands.is_empty() {
            vec![".".to_owned()]
        } else {
            p.operands.clone()
        };
        for want in names.iter().take(64) {
            let Ok(at) = self.path(want) else { continue };
            let Ok(meta) = self.fs.lstat(&at) else {
                self.fail_path(&mut o, name, "no_such_file", want, 1);
                continue;
            };
            if meta.kind == FileKind::Dir && !p.has('d') {
                let Ok(entries) = self.fs.read_dir(&at) else {
                    continue;
                };
                if !self.pay_entries(entries.len()) {
                    return o;
                }
                for e in entries.into_iter().take(1024) {
                    if !e.name.starts_with('.') || p.has('a') {
                        targets.push((
                            format!("{}/{}", want.trim_end_matches('/'), e.name),
                            at.join(&e.name).to_string(),
                        ));
                    }
                }
            } else {
                targets.push((want.clone(), at.to_string()));
            }
        }
        for (shown, key) in targets {
            let set = self
                .file_flags
                .get(&key)
                .cloned()
                .unwrap_or_else(|| "e".into());
            let flags: String = order
                .chars()
                .map(|c| if set.contains(c) { c } else { '-' })
                .collect();
            let mut extra = x1("path", shown);
            extra.insert("flags_text", Value::from(flags));
            self.say(&mut o, name, "line", extra, 0, true, false);
        }
        o
    }
}

/// The first line a crontab would be refused for: its number and the text key saying why.
fn invalid_cron_line(data: &[u8]) -> Option<(usize, &'static str)> {
    const FIELDS: [(&str, u32, u32); 5] = [
        ("bad_minute", 0, 59),
        ("bad_hour", 0, 23),
        ("bad_day", 1, 31),
        ("bad_month", 1, 12),
        ("bad_weekday", 0, 7),
    ];
    let text = String::from_utf8_lossy(data);
    for (n, line) in text.lines().take(MAX_LINES).enumerate() {
        let line = line.trim_start();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let first = line.split_whitespace().next().unwrap_or_default();
        // `NAME=value` sets the environment of the entries that follow.
        if (first.contains('=')
            || line
                .split('=')
                .next()
                .is_some_and(|w| super::syntax::valid_name(w.as_bytes())))
            && line.contains('=')
        {
            continue;
        }
        if let Some(at) = first.strip_prefix('@') {
            let known = [
                "reboot", "yearly", "annually", "monthly", "weekly", "daily", "midnight", "hourly",
            ];
            if !known.contains(&at) || line.split_whitespace().nth(1).is_none() {
                return Some((n, "bad_minute"));
            }
            continue;
        }
        let words: Vec<&str> = line.split_whitespace().collect();
        for (k, (key, low, high)) in FIELDS.iter().enumerate() {
            let Some(word) = words.get(k) else {
                return Some((n, *key));
            };
            if !cron_field(word, *low, *high, k >= 3) {
                return Some((n, *key));
            }
        }
        if words.len() < 6 {
            return Some((n, "bad_command"));
        }
    }
    None
}

fn cron_field(word: &str, low: u32, high: u32, names: bool) -> bool {
    word.split(',').all(|part| {
        let (range, step) = match part.split_once('/') {
            Some((r, s)) => (r, Some(s)),
            None => (part, None),
        };
        if step.is_some_and(|s| s.parse::<u32>().map_or(true, |n| n == 0)) {
            return false;
        }
        if range == "*" {
            return true;
        }
        range.split('-').all(|v| {
            v.parse::<u32>().map_or(
                names && v.len() == 3 && v.bytes().all(|b| b.is_ascii_alphabetic()),
                |n| (low..=high).contains(&n),
            )
        })
    })
}

#[cfg(test)]
mod tests {
    use super::{cron_field, invalid_cron_line};

    #[test]
    fn cron_lines_are_checked_field_by_field() {
        assert_eq!(invalid_cron_line(b"* * * * * id\n"), None);
        assert_eq!(invalid_cron_line(b"*/5 1-3 * jan mon,fri id\n"), None);
        assert_eq!(invalid_cron_line(b"@reboot /tmp/x\nPATH=/bin\n# c\n"), None);
        assert_eq!(invalid_cron_line(b"bad line\n"), Some((0, "bad_minute")));
        assert_eq!(invalid_cron_line(b"* * * * *\n"), Some((0, "bad_command")));
        assert!(!cron_field("61", 0, 59, false));
    }

    proptest::proptest! {
        #[test]
        fn arbitrary_crontabs_do_not_panic(data: Vec<u8>) {
            let _ = invalid_cron_line(&data);
        }
    }
}
