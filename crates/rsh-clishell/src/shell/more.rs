//! `sudo`, `su`, `shred`, `truncate` and `base32`, over the virtual filesystem and the
//! persona's accounts. Commands run as another account run here, in a child of the shell:
//! nothing is executed on the machine the emulator runs on.

use std::collections::BTreeMap;

use minijinja::value::Value;

use super::builtins::x1;
use super::engine::{Outcome, ShellEngine};
use super::fs::{FileKind, FsError, ShellFs as _};
use super::octets;
use crate::engine::{Interaction, Response};
use crate::event::{MissReason, ShellEvent, WriteCause};

/// The base32 alphabet of RFC 4648.
const BASE32: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

fn base32_encode(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len().div_ceil(5).saturating_mul(8));
    for chunk in data.chunks(5) {
        let mut block = [0u8; 5];
        for (to, from) in block.iter_mut().zip(chunk) {
            *to = *from;
        }
        let bits = block.iter().fold(0u64, |acc, b| (acc << 8) | u64::from(*b));
        // 8, 16, 24, 32 and 40 bits fill 2, 4, 5, 7 and 8 characters.
        let used = (chunk.len() * 8).div_ceil(5);
        for i in 0..8 {
            if i < used {
                let at = ((bits >> (35 - 5 * i)) & 31) as usize;
                out.push(BASE32.get(at).copied().unwrap_or(b'='));
            } else {
                out.push(b'=');
            }
        }
    }
    out
}

/// `None` for input that is not base32.
fn base32_decode(data: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(data.len() / 8 * 5 + 5);
    let (mut bits, mut have) = (0u64, 0u32);
    for &c in data {
        if c.is_ascii_whitespace() {
            continue;
        }
        if c == b'=' {
            break;
        }
        let value = BASE32.iter().position(|a| *a == c)? as u64;
        bits = ((bits << 5) | value) & 0xffff_ffff_ffff;
        have += 5;
        if have >= 8 {
            have -= 8;
            out.push((bits >> have) as u8);
        }
    }
    Some(out)
}

/// A size of `truncate -s`: a number with an optional `K`, `M`, `G` suffix.
fn size_of(text: &str) -> Option<u64> {
    let (digits, unit) = match text.find(|c: char| !c.is_ascii_digit()) {
        Some(at) => (text.get(..at)?, text.get(at..)?),
        None => (text, ""),
    };
    let unit: u64 = match unit {
        "" => 1,
        "K" | "k" | "KiB" => 1 << 10,
        "M" | "MiB" => 1 << 20,
        "G" | "GiB" => 1 << 30,
        "KB" => 1000,
        "MB" => 1_000_000,
        "GB" => 1_000_000_000,
        _ => return None,
    };
    digits.parse::<u64>().ok()?.checked_mul(unit)
}

impl ShellEngine {
    /// `base32 [-d] [-i] [-w N] [file]`.
    pub(super) fn b_base32(
        &mut self,
        name: &str,
        args: &[String],
        stdin: Option<Vec<u8>>,
    ) -> Outcome {
        let mut o = Outcome::default();
        let (mut decode, mut wrap) = (false, 76usize);
        let mut file = None;
        let mut it = args.iter();
        while let Some(a) = it.next() {
            match a.as_str() {
                "-d" | "--decode" => decode = true,
                "-i" | "--ignore-garbage" | "--" => {}
                s if s.starts_with("-w") || s.starts_with("--wrap=") => {
                    let value = match s.strip_prefix("--wrap=").or_else(|| s.get(2..)) {
                        Some(v) if !v.is_empty() => Some(v.to_owned()),
                        _ => it.next().cloned(),
                    };
                    match value.and_then(|v| v.parse().ok()) {
                        Some(w) => wrap = w,
                        None => return self.bad_option(name, s),
                    }
                }
                s if s.len() > 1 && s.starts_with('-') => return self.bad_option(name, s),
                s => file = Some(s.to_owned()),
            }
        }
        let data = match &file {
            Some(f) if f != "-" => match self.read_file(f) {
                Ok(d) => d,
                Err(e) => {
                    self.fail_path(&mut o, name, e.key(), f, 1);
                    return o;
                }
            },
            _ => stdin.unwrap_or_default(),
        };
        if !self.ctx.meter.work(64 + data.len() as u64 / 8)
            || !self.ctx.meter.build(data.len().saturating_mul(3))
        {
            return o;
        }
        if decode {
            match base32_decode(&data) {
                Some(d) => o.stdout = d,
                None => self.fail(&mut o, name, "invalid_input", BTreeMap::new(), 1),
            }
            return o;
        }
        let encoded = base32_encode(&data);
        if wrap == 0 {
            o.stdout = encoded;
        } else {
            for chunk in encoded.chunks(wrap) {
                o.stdout.extend_from_slice(chunk);
                o.stdout.push(b'\n');
            }
        }
        o
    }

    /// `truncate -s SIZE [-c] file…`.
    pub(super) fn b_truncate(&mut self, name: &str, args: &[String]) -> Outcome {
        let mut o = Outcome::default();
        let mut size = None;
        let mut no_create = false;
        let mut files = Vec::new();
        let mut it = args.iter();
        while let Some(a) = it.next() {
            match a.as_str() {
                "-c" | "--no-create" => no_create = true,
                "--" => {}
                s if s.starts_with("-s") || s.starts_with("--size") => {
                    let value = match s.strip_prefix("--size=").or_else(|| s.get(2..)) {
                        Some(v) if !v.is_empty() && v != "ize" => Some(v.to_owned()),
                        _ => it.next().cloned(),
                    };
                    size = value;
                    if size.is_none() {
                        return self.bad_option(name, s);
                    }
                }
                s if s.len() > 1 && s.starts_with('-') => return self.bad_option(name, s),
                s => files.push(s.to_owned()),
            }
        }
        let Some(size) = size else {
            self.fail(&mut o, name, "missing_size", BTreeMap::new(), 1);
            return o;
        };
        let (relative, digits) = match size.as_bytes().first() {
            Some(b'+') => (1i8, size.get(1..).unwrap_or_default()),
            Some(b'-') => (-1, size.get(1..).unwrap_or_default()),
            _ => (0, size.as_str()),
        };
        let Some(amount) = size_of(digits) else {
            self.fail(&mut o, name, "invalid_number", x1("arg", size.clone()), 1);
            return o;
        };
        if files.is_empty() {
            self.fail(&mut o, name, "missing_operand", BTreeMap::new(), 1);
            return o;
        }
        for f in files.iter().take(256) {
            let existing = match self.read_file(f) {
                Ok(d) => Some(d),
                Err(FsError::NotFound) => None,
                Err(e) => {
                    self.fail_path(&mut o, name, e.key(), f, 1);
                    continue;
                }
            };
            if existing.is_none() && no_create {
                continue;
            }
            let mut data = existing.unwrap_or_default();
            let old = data.len() as u64;
            let new = match relative {
                1 => old.saturating_add(amount),
                -1 => old.saturating_sub(amount),
                _ => amount,
            };
            let max = self.ctx.limits.max_file_bytes;
            let Ok(new) = usize::try_from(new)
                .map_err(|_| ())
                .and_then(|n| if n <= max { Ok(n) } else { Err(()) })
            else {
                self.fail_path(&mut o, name, FsError::TooLarge.key(), f, 1);
                continue;
            };
            if !self.ctx.meter.build(new) {
                break;
            }
            data.resize(new, 0);
            if let Err(e) = self.write_file(f, &data, false, WriteCause::Redirect) {
                self.fail_path(&mut o, name, e.key(), f, 1);
            }
        }
        o
    }

    /// `shred [-uzfvx] [-n N] file…`: the content is overwritten; with `-u` the file goes.
    pub(super) fn b_shred(&mut self, name: &str, args: &[String]) -> Outcome {
        let mut o = Outcome::default();
        let (mut remove, mut zero) = (false, false);
        let mut files = Vec::new();
        let mut it = args.iter();
        while let Some(a) = it.next() {
            match a.as_str() {
                "--remove" => remove = true,
                "--zero" => zero = true,
                "--force" | "--exact" | "--" => {}
                "-n" | "--iterations" | "-s" | "--size" => {
                    it.next();
                }
                s if s.starts_with('-') && s.len() > 1 => {
                    let flags = s.get(1..).unwrap_or_default();
                    let flags = flags.split(['n', 's']).next().unwrap_or_default();
                    if let Some(c) = flags.chars().find(|c| !"uzfx".contains(*c)) {
                        // `-v` reports every pass, which is not reproduced.
                        return self.bad_option(name, &format!("-{c}"));
                    }
                    remove |= flags.contains('u');
                    zero |= flags.contains('z');
                }
                s => files.push(s.to_owned()),
            }
        }
        if files.is_empty() {
            self.fail(&mut o, name, "missing_operand", BTreeMap::new(), 1);
            return o;
        }
        for f in files.iter().take(256) {
            let meta = self.path(f).and_then(|p| self.fs.stat(&p).map(|m| (p, m)));
            let (path, meta) = match meta {
                Ok(x) => x,
                Err(e) => {
                    self.fail_path(&mut o, name, e.key(), f, 1);
                    continue;
                }
            };
            if meta.kind != FileKind::File {
                continue;
            }
            let size = usize::try_from(meta.size)
                .unwrap_or(usize::MAX)
                .min(self.ctx.limits.max_file_bytes);
            if !self.ctx.meter.build(size) {
                break;
            }
            let mut data = vec![0u8; size];
            if !zero {
                self.ctx.env.fill_random(&mut data);
            }
            let result = self
                .write_file(f, &data, false, WriteCause::Redirect)
                .and_then(|_| {
                    if remove {
                        self.fs.remove(&path, false)
                    } else {
                        Ok(())
                    }
                });
            match result {
                Ok(()) if remove => self.ctx.emit(ShellEvent::FileDeleted {
                    path: path.to_string(),
                }),
                Ok(()) => {}
                Err(e) => self.fail_path(&mut o, name, e.key(), f, 1),
            }
        }
        o
    }

    /// Runs `argv` as the account `user` in a child of the shell, then returns to the
    /// session's account.
    async fn run_as(
        &mut self,
        user: &str,
        argv: Vec<Vec<u8>>,
        stdin: Option<Vec<u8>>,
        login: bool,
        out: &mut Response,
        io: &mut dyn Interaction,
    ) -> Option<Outcome> {
        let target = self.passwd.iter().find(|u| u.name == user)?.clone();
        let scope = self.enter_subshell();
        let before = std::mem::replace(&mut self.user, target.clone());
        self.fs.owner = (target.uid, target.gid);
        for (k, v) in [
            ("HOME", target.home.clone()),
            ("USER", target.name.clone()),
            ("LOGNAME", target.name.clone()),
        ] {
            self.set_var(k.to_owned(), v);
            self.vars.set_exported(k, true);
        }
        if login && let Ok(home) = super::fs::VPath::parse(&target.home) {
            self.fs.cwd = home.clone();
            self.cwd = home;
        }
        let o = self.dispatch(argv, stdin, false, out, io).await;
        self.leave_subshell(scope, out, io).await;
        self.fs.owner = (before.uid, before.gid);
        self.user = before;
        Some(o)
    }

    /// `su [-] [-c command] [-s shell] [user]`, from the superuser. Asking for a password
    /// and interactive shells are not emulated.
    pub(super) async fn b_su(
        &mut self,
        name: &str,
        args: &[String],
        stdin: Option<Vec<u8>>,
        out: &mut Response,
        io: &mut dyn Interaction,
    ) -> Outcome {
        let mut command = None;
        let mut login = false;
        let mut shell = None;
        let mut user = None;
        let mut it = args.iter();
        while let Some(a) = it.next() {
            match a.as_str() {
                "-" | "-l" | "--login" => login = true,
                "-m" | "-p" | "--preserve-environment" | "--" => {}
                "-c" | "--command" => command = it.next().cloned(),
                "-s" | "--shell" => shell = it.next().cloned(),
                s if s.len() > 1 && s.starts_with('-') => return self.bad_option(name, s),
                s if user.is_none() => user = Some(s.to_owned()),
                _ => break,
            }
        }
        let user = user.unwrap_or_else(|| "root".to_owned());
        let mut o = Outcome::default();
        let Some(target) = self.passwd.iter().find(|u| u.name == user).cloned() else {
            self.say(
                &mut o,
                name,
                "unknown_user",
                x1("user", user),
                1,
                true,
                true,
            );
            return o;
        };
        let Some(command) = command else {
            o.missing = Some(MissReason::UnsupportedArguments);
            return o;
        };
        if self.user.uid != 0 {
            o.missing = Some(MissReason::UnsupportedArguments);
            return o;
        }
        let shell = shell.unwrap_or(target.shell);
        let argv = [shell.as_str(), "-c", &command]
            .iter()
            .map(|a| octets::encode(a).into_owned())
            .collect();
        match self.run_as(&user, argv, stdin, login, out, io).await {
            Some(o) => o,
            None => Outcome::status(1),
        }
    }

    /// `sudo [-u user] [-l] [-n] [--] command`, from the superuser.
    pub(super) async fn b_sudo(
        &mut self,
        name: &str,
        argv: &[Vec<u8>],
        stdin: Option<Vec<u8>>,
        out: &mut Response,
        io: &mut dyn Interaction,
    ) -> Outcome {
        let args: Vec<String> = argv.iter().skip(1).map(|a| octets::decode(a)).collect();
        let mut user = "root".to_owned();
        let mut list = false;
        let mut login = false;
        let mut at = 0;
        while let Some(a) = args.get(at) {
            match a.as_str() {
                "--" => {
                    at += 1;
                    break;
                }
                "-l" | "--list" => list = true,
                "-n" | "-E" | "-H" | "-S" | "-k" | "-b" | "--non-interactive" => {}
                "-i" | "--login" => login = true,
                "-u" | "--user" => {
                    at += 1;
                    user = args.get(at).cloned().unwrap_or_default();
                }
                s if s.starts_with("-u") && s.len() > 2 => {
                    user = s.get(2..).unwrap_or_default().to_owned();
                }
                s if s.len() > 1 && s.starts_with('-') => return self.bad_option(name, s),
                s if s.contains('=') && !s.starts_with('=') => {
                    // `sudo VAR=value command`
                    if let Some((k, v)) = s.split_once('=')
                        && super::syntax::valid_name(k.as_bytes())
                    {
                        self.set_var(k.to_owned(), v.to_owned());
                        self.vars.set_exported(k, true);
                    }
                }
                _ => break,
            }
            at += 1;
        }
        let mut o = Outcome::default();
        if self.user.uid != 0 {
            o.missing = Some(MissReason::UnsupportedArguments);
            return o;
        }
        let rest: Vec<Vec<u8>> = argv.iter().skip(1 + at).cloned().collect();
        if list {
            let mut x = BTreeMap::new();
            x.insert("user", Value::from(self.user.name.clone()));
            x.insert("host", Value::from(self.facts_str("hostname")));
            self.say(&mut o, name, "list", x, 0, true, false);
            return o;
        }
        if rest.is_empty() {
            // `sudo -i`, `sudo -s`: an interactive shell, which is not emulated.
            if login {
                o.missing = Some(MissReason::UnsupportedArguments);
            } else {
                self.say(&mut o, name, "usage", BTreeMap::new(), 1, true, true);
            }
            return o;
        }
        let caller = self.user.name.clone();
        self.set_var("SUDO_USER".to_owned(), caller);
        self.vars.set_exported("SUDO_USER", true);
        let result = self.run_as(&user, rest, stdin, login, out, io).await;
        self.vars.unset("SUDO_USER");
        match result {
            Some(o) => o,
            None => {
                self.say(
                    &mut o,
                    name,
                    "unknown_user",
                    x1("user", user),
                    1,
                    true,
                    true,
                );
                o
            }
        }
    }

    fn facts_str(&self, key: &str) -> String {
        self.facts
            .get(key)
            .and_then(serde_json::Value::as_str)
            .unwrap_or_default()
            .to_owned()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn base32_vectors() {
        // RFC 4648 section 10.
        for (plain, coded) in [
            ("", ""),
            ("f", "MY======"),
            ("fo", "MZXQ===="),
            ("foo", "MZXW6==="),
            ("foob", "MZXW6YQ="),
            ("fooba", "MZXW6YTB"),
            ("foobar", "MZXW6YTBOI======"),
        ] {
            assert_eq!(base32_encode(plain.as_bytes()), coded.as_bytes());
            assert_eq!(base32_decode(coded.as_bytes()), Some(plain.into()));
        }
        assert_eq!(base32_decode(b"!"), None);
    }

    proptest! {
        #[test]
        fn base32_round_trips(data in proptest::collection::vec(any::<u8>(), 0..200)) {
            prop_assert_eq!(base32_decode(&base32_encode(&data)), Some(data));
        }

        #[test]
        fn sizes_and_decoding_never_panic(s in ".{0,40}") {
            let _ = size_of(&s);
            let _ = base32_decode(s.as_bytes());
        }
    }
}
