//! Built-in commands of the `cmd` engine. Every message and listing line is a dialect text
//! (`<command>.<key>` then `<key>`); a missing text makes the answer a miss.

use std::collections::BTreeMap;

use minijinja::value::Value;

use super::engine::{CmdEngine, Flow, Res, WinPath, has_wildcard, parse_int};
use super::parse::split_args;
use crate::engine::{InputLine, Interaction};
use crate::event::{MissReason, ShellEvent, WriteCause};
use crate::shell::{FileKind, FileMeta, FsError, attribute};
use crate::template::to_value;

pub(super) fn x1(k: &'static str, v: impl Into<Value>) -> BTreeMap<&'static str, Value> {
    let mut m = BTreeMap::new();
    m.insert(k, v.into());
    m
}

fn unsupported() -> Res {
    Res {
        missing: Some(MissReason::UnsupportedArguments),
        ..Res::default()
    }
}

/// Switches (`/x`, also glued: `/b/s`) and operands of an argument list.
pub(super) fn switches(args: &[String]) -> (Vec<String>, Vec<String>) {
    let mut sw = Vec::new();
    let mut ops = Vec::new();
    for a in args {
        if a.starts_with('/') && a.len() > 1 {
            sw.extend(
                a.split('/')
                    .filter(|s| !s.is_empty())
                    .map(str::to_ascii_lowercase),
            );
        } else {
            ops.push(a.clone());
        }
    }
    (sw, ops)
}

/// `"text"` → `text`; anything after the last quote goes too.
fn unquoted(s: &str) -> &str {
    match s.strip_prefix('"') {
        Some(q) => q.rfind('"').map_or(q, |e| q.get(..e).unwrap_or_default()),
        None => s,
    }
}

/// The argument text after the delimiter that ended the command name.
fn after_delim(rest: &str) -> &str {
    let mut c = rest.chars();
    match c.next() {
        Some(_) => c.as_str(),
        None => "",
    }
}

impl CmdEngine {
    /// Runs built-in `imp` invoked as `name` with the raw argument text `rest`.
    pub(super) async fn builtin(
        &mut self,
        imp: &str,
        name: &str,
        rest: &str,
        stdin: Option<Vec<u8>>,
        io: &mut dyn Interaction,
    ) -> Res {
        match imp {
            "echo" => self.b_echo(name, rest),
            "cd" => self.b_cd(name, rest),
            "dir" => self.b_dir(name, rest),
            "type" => self.b_type(name, rest),
            "copy" => Box::pin(self.b_copy(name, rest, io)).await,
            "del" => Box::pin(self.b_del(name, rest, io)).await,
            "mkdir" => self.b_mkdir(name, rest),
            "more" => self.b_more(name, rest, stdin),
            "findstr" => self.b_findstr(name, rest, stdin),
            "find" => self.b_find(name, rest, stdin),
            "sort" => self.b_sort(name, rest, stdin),
            "reg" | "sc" | "schtasks" | "wmic" => self.b_admin(imp, name, after_delim(rest)),
            "where" => self.b_where(name, rest),
            "set" => Box::pin(self.b_set(name, rest, stdin, io)).await,
            "net" => self.b_net(name, rest),
            "whoami" | "hostname" | "ipconfig" | "systeminfo" | "tasklist" | "ver" => {
                self.b_info(name, rest)
            }
            "cls" => {
                let mut r = Res::keep(self.status);
                if let Some(t) = self.text(name, "output", BTreeMap::new()) {
                    r.stdout = t.into_bytes();
                }
                r
            }
            "exit" => self.b_exit(rest),
            "cmd" => Box::pin(self.b_cmd(name, rest, io)).await,
            "call" => Box::pin(self.b_call(rest, io)).await,
            "start" => Box::pin(self.b_start(rest, io)).await,
            "goto" => self.b_goto(rest),
            "shift" => self.b_shift(rest),
            "setlocal" => self.b_setlocal(rest),
            "endlocal" => self.b_endlocal(),
            "pushd" => self.b_pushd(name, rest),
            "popd" => self.b_popd(),
            "ren" => self.b_ren(name, rest),
            "move" => Box::pin(self.b_move(name, rest, io)).await,
            "rmdir" => Box::pin(self.b_rmdir(name, rest, io)).await,
            "attrib" => self.b_attrib(name, rest),
            "xcopy" => Box::pin(self.b_xcopy(name, rest, io)).await,
            "certutil" => Box::pin(self.b_certutil(name, rest)).await,
            "bitsadmin" => Box::pin(self.b_bitsadmin(name, rest)).await,
            "powershell" => Box::pin(self.b_powershell(name, rest)).await,
            // `rem` with a `/?`-like tail: no effect.
            _ => Res::keep(self.status),
        }
    }

    fn b_echo(&mut self, name: &str, rest: &str) -> Res {
        let first = rest.chars().next();
        let body = after_delim(rest);
        if first.is_none() || (first.is_some_and(char::is_whitespace) && body.trim().is_empty()) {
            let mut r = Res::keep(self.status);
            self.say(&mut r, name, "state", x1("on", self.echo_on));
            return r;
        }
        if first.is_some_and(char::is_whitespace) {
            let t = body.trim();
            if t.eq_ignore_ascii_case("on") || t.eq_ignore_ascii_case("off") {
                self.echo_on = t.eq_ignore_ascii_case("on");
                return Res::keep(self.status);
            }
        }
        let mut r = Res::keep(self.status);
        r.stdout = format!("{body}\n").into_bytes();
        r
    }

    fn b_cd(&mut self, name: &str, rest: &str) -> Res {
        let mut arg = rest.trim();
        let mut switch_drive = false;
        if arg.len() >= 2
            && arg.get(..2).is_some_and(|s| s.eq_ignore_ascii_case("/d"))
            && arg.get(2..3).is_none_or(|c| c.trim().is_empty())
        {
            switch_drive = true;
            arg = arg.get(2..).unwrap_or_default().trim();
        }
        let arg = arg.replace('"', "");
        let arg = arg.trim();
        if arg.is_empty() {
            return Res {
                stdout: format!("{}\n", self.cwd()).into_bytes(),
                ..Default::default()
            };
        }
        let mut ch = arg.chars();
        if let (Some(c), Some(':'), None) = (ch.next(), ch.next(), ch.next())
            && c.is_ascii_alphabetic()
            && !switch_drive
        {
            let d = c.to_ascii_uppercase();
            if self.d.drive_root(d).is_none() {
                let mut r = Res::default();
                self.fail(&mut r, name, "drive_not_found", BTreeMap::new(), 1);
                return r;
            }
            let wp = WinPath {
                drive: d,
                comps: self.cwds.get(&d).cloned().unwrap_or_default(),
            };
            return Res {
                stdout: format!("{}\n", wp.show()).into_bytes(),
                ..Default::default()
            };
        }
        let target = self.resolve(arg).and_then(|(vp, shown)| {
            let m = self.fs.stat(&vp)?;
            if m.kind != FileKind::Dir {
                return Err(FsError::NotADirectory);
            }
            Ok(shown)
        });
        match target {
            Ok(shown) => {
                let from = self.cwd();
                if shown.drive == self.drive || switch_drive {
                    self.drive = shown.drive;
                }
                self.cwds.insert(shown.drive, shown.comps);
                self.ctx.emit(ShellEvent::DirectoryChanged {
                    from,
                    to: self.cwd(),
                });
                Res::default()
            }
            Err(FsError::NotFound)
                if self
                    .d
                    .drive_root(self.parse_win(arg).map_or(self.drive, |w| w.drive))
                    .is_none() =>
            {
                let mut r = Res::default();
                self.fail(&mut r, name, "drive_not_found", BTreeMap::new(), 1);
                r
            }
            Err(e) => {
                let mut r = Res::default();
                self.fail_path(&mut r, name, Self::err_key(e, false), arg, 1);
                r
            }
        }
    }

    /// Size with the dialect's digit grouping (`dir.digit_group_separator`).
    fn grouped(&self, n: u64) -> String {
        let digits = n.to_string();
        let Some(sep) = self.opt_str("dir", "digit_group_separator") else {
            return digits;
        };
        let mut out = String::new();
        let len = digits.len();
        for (i, c) in digits.chars().enumerate() {
            if i > 0 && (len - i).is_multiple_of(3) {
                out.push_str(&sep);
            }
            out.push(c);
        }
        out
    }

    fn entry_ctx(&self, name: &str, m: &FileMeta, path: &WinPath) -> BTreeMap<&'static str, Value> {
        let mut x = BTreeMap::new();
        x.insert("name", Value::from(name.to_owned()));
        x.insert("path", Value::from(path.show()));
        x.insert("is_dir", Value::from(m.kind == FileKind::Dir));
        x.insert("size", Value::from(m.size));
        x.insert("size_grouped", Value::from(self.grouped(m.size)));
        x.insert("mtime", Value::from(m.mtime));
        x
    }

    fn b_dir(&mut self, name: &str, rest: &str) -> Res {
        let args = split_args(rest, false);
        let (sw, ops) = switches(&args);
        let (mut bare, mut recursive) = (false, false);
        // Without `/a`, hidden and system entries stay out; `/a` alone shows them all.
        let mut attributes: Option<Vec<(u32, bool)>> = None;
        for s in &sw {
            match s.chars().next() {
                Some('b') if s == "b" => bare = true,
                Some('s') if s == "s" => recursive = true,
                Some('a') => {
                    let mut wanted = Vec::new();
                    let mut on = true;
                    for c in s.chars().skip(1) {
                        let bit = match c {
                            '-' => {
                                on = false;
                                continue;
                            }
                            ':' => continue,
                            'r' => attribute::READONLY,
                            'h' => attribute::HIDDEN,
                            's' => attribute::SYSTEM,
                            'a' => attribute::ARCHIVE,
                            // Directories are told by their kind.
                            'd' => 0,
                            _ => return unsupported(),
                        };
                        wanted.push((bit, on));
                        on = true;
                    }
                    attributes = Some(wanted);
                }
                Some('o' | 'p' | '-') => {}
                _ => return unsupported(),
            }
        }
        let ops = if ops.is_empty() {
            vec![".".to_owned()]
        } else {
            ops
        };
        let mut r = Res::default();
        if !bare {
            self.say(&mut r, name, "header", x1("drive", self.drive.to_string()));
        }
        let (mut files, mut dirs, mut bytes) = (0u64, 0u64, 0u64);
        let mut found_any = false;
        let cap = self.ctx.limits.max_tree_entries;
        for op in &ops {
            let Ok(wp) = self.parse_win(op) else {
                self.fail(&mut r, name, "syntax_incorrect", BTreeMap::new(), 1);
                continue;
            };
            let last = wp.name().unwrap_or_default().to_owned();
            let (dir, pattern) = if has_wildcard(&last) {
                (wp.parent(), last)
            } else {
                match self
                    .locate(&wp)
                    .and_then(|(vp, s)| Ok((self.fs.stat(&vp)?, s)))
                {
                    Ok((m, s)) if m.kind == FileKind::Dir => (s, "*".to_owned()),
                    Ok((_, s)) => (s.parent(), s.name().unwrap_or_default().to_owned()),
                    Err(_) => (wp.parent(), last),
                }
            };
            let Ok((_, dir)) = self.locate(&dir) else {
                continue;
            };
            // Directories to list, preorder.
            let mut todo = vec![dir];
            let mut seen = 0usize;
            while let Some(d) = todo.pop() {
                seen += 1;
                if seen > cap {
                    break;
                }
                let mut entries = self.matches_in(&d, &pattern).unwrap_or_default();
                entries.retain(|(_, m)| match &attributes {
                    None => self.visible(m),
                    Some(wanted) => wanted.iter().all(|(bit, on)| {
                        let has = match bit {
                            0 => m.kind == FileKind::Dir,
                            bit => self.attributes_of(m) & bit != 0,
                        };
                        has == *on
                    }),
                });
                if recursive && let Ok(all) = self.matches_in(&d, "*") {
                    let mut subs: Vec<WinPath> = all
                        .into_iter()
                        .filter(|(_, m)| {
                            m.kind == FileKind::Dir && (attributes.is_some() || self.visible(m))
                        })
                        .map(|(n, _)| d.join(&n))
                        .collect();
                    subs.reverse();
                    todo.extend(subs);
                }
                let mut list: Vec<(String, FileMeta)> = Vec::new();
                if !bare
                    && !d.comps.is_empty()
                    && (pattern == "*" || pattern == "*.*")
                    && self.opt_bool(name, "dot_entries")
                {
                    let me = self
                        .locate(&d)
                        .ok()
                        .and_then(|(vp, _)| self.fs.stat(&vp).ok());
                    let up = self
                        .locate(&d.parent())
                        .ok()
                        .and_then(|(vp, _)| self.fs.stat(&vp).ok());
                    if let (Some(a), Some(b)) = (me, up) {
                        list.push((".".into(), a));
                        list.push(("..".into(), b));
                    }
                }
                list.extend(entries);
                if list.is_empty() {
                    continue;
                }
                found_any = true;
                if bare {
                    for (n, m) in &list {
                        let x = self.entry_ctx(n, m, &d.join(n));
                        let mut x = x;
                        x.insert("recursive", Value::from(recursive));
                        self.say(&mut r, name, "bare_entry", x);
                        if r.missing.is_some() || r.stdout.len() > self.ctx.limits.max_output_bytes
                        {
                            return r;
                        }
                    }
                    continue;
                }
                self.say(&mut r, name, "directory_of", x1("path", d.show()));
                let (mut f, mut b) = (0u64, 0u64);
                for (n, m) in &list {
                    if m.kind == FileKind::Dir {
                        dirs += 1;
                    } else {
                        f += 1;
                        b = b.saturating_add(m.size);
                    }
                    let x = self.entry_ctx(n, m, &d.join(n));
                    self.say(&mut r, name, "entry", x);
                    if r.missing.is_some() || r.stdout.len() > self.ctx.limits.max_output_bytes {
                        return r;
                    }
                }
                files += f;
                bytes = bytes.saturating_add(b);
                let mut x = x1("files", f);
                x.insert("bytes", Value::from(b));
                x.insert("bytes_grouped", Value::from(self.grouped(b)));
                self.say(&mut r, name, "dir_summary", x);
            }
        }
        if !found_any {
            self.fail(&mut r, name, "file_not_found", BTreeMap::new(), 1);
            return r;
        }
        if !bare {
            let mut x = x1("files", files);
            x.insert("dirs", Value::from(dirs));
            x.insert("bytes", Value::from(bytes));
            x.insert("bytes_grouped", Value::from(self.grouped(bytes)));
            x.insert("recursive", Value::from(recursive));
            self.say(&mut r, name, "footer", x);
        }
        r
    }

    fn b_type(&mut self, name: &str, rest: &str) -> Res {
        let ops = split_args(rest, false);
        let mut r = Res::default();
        if ops.is_empty() {
            self.fail(&mut r, name, "syntax_incorrect", BTreeMap::new(), 1);
            return r;
        }
        for op in &ops {
            let items = match self.items(op, false) {
                Ok(v) => v,
                Err(e) => {
                    self.fail_path(&mut r, name, Self::err_key(e, true), op, 1);
                    continue;
                }
            };
            let many = items.len() > 1 || has_wildcard(op);
            let mut any = false;
            for super::files::Item { shown, vp, meta: m } in items {
                any = true;
                if m.kind == FileKind::Dir {
                    self.fail_path(&mut r, name, "access_denied", &shown.show(), 1);
                    continue;
                }
                if many && let Some(t) = self.text(name, "file_header", x1("path", shown.show())) {
                    r.stderr.extend_from_slice(t.as_bytes());
                }
                match self.read_file(&vp) {
                    Ok(d) => r.stdout.extend(d),
                    Err(e) => {
                        self.fail_path(&mut r, name, Self::err_key(e, true), &shown.show(), 1)
                    }
                }
                if r.stdout.len() > self.ctx.limits.max_output_bytes {
                    return r;
                }
            }
            if !any {
                self.fail_path(&mut r, name, "file_not_found", op, 1);
            }
        }
        r
    }

    async fn b_copy(&mut self, name: &str, rest: &str, io: &mut dyn Interaction) -> Res {
        let args = split_args(rest, false);
        let (sw, ops) = switches(&args);
        if sw
            .iter()
            .any(|s| !matches!(s.as_str(), "y" | "-y" | "b" | "a" | "v" | "z" | "d"))
        {
            return unsupported();
        }
        if ops.iter().any(|o| o.contains('+')) {
            let yes = sw.iter().any(|s| s == "y");
            return Box::pin(self.copy_joined(name, &ops, yes, io)).await;
        }
        let mut r = Res::default();
        let (src, dst) = match ops.as_slice() {
            [s] => (s.clone(), ".".to_owned()),
            [s, d] => (s.clone(), d.clone()),
            _ => {
                self.fail(&mut r, name, "syntax_incorrect", BTreeMap::new(), 1);
                return r;
            }
        };
        // Hidden and system files are not copied, whether a wildcard or a name leads to them.
        let srcs: Vec<(WinPath, crate::shell::VPath)> = match self.expand_operand(&src) {
            Ok(v) => v
                .into_iter()
                .filter(|(_, _, m)| {
                    m.as_ref()
                        .is_some_and(|m| m.kind != FileKind::Dir && self.visible(m))
                })
                .map(|(w, vp, _)| (w, vp))
                .collect(),
            Err(_) => Vec::new(),
        };
        let yes = sw.iter().any(|s| s == "y");
        if srcs.is_empty() {
            self.fail_path(&mut r, name, "file_not_found", &src, 1);
            return r;
        }
        let (dvp, dshown) = match self.resolve(&dst) {
            Ok(v) => v,
            Err(e) => {
                self.fail_path(&mut r, name, Self::err_key(e, false), &dst, 1);
                return r;
            }
        };
        let to_dir = self.fs.stat(&dvp).is_ok_and(|m| m.kind == FileKind::Dir);
        let mut count = 0u64;
        let mut concat: Vec<u8> = Vec::new();
        for (shown, vp) in &srcs {
            let data = match self.read_file(vp) {
                Ok(d) => d,
                Err(e) => {
                    self.fail_path(&mut r, name, Self::err_key(e, true), &shown.show(), 1);
                    continue;
                }
            };
            if to_dir {
                let fname = shown.name().unwrap_or_default().to_owned();
                let (tvp, tshown) = match self.locate(&dshown.join(&fname)) {
                    Ok(v) => v,
                    Err(_) => continue,
                };
                if tvp == *vp {
                    self.fail(&mut r, name, "same_file", BTreeMap::new(), 1);
                    return r;
                }
                if let Ok(m) = self.fs.stat(&tvp) {
                    if !self.visible(&m) || self.read_only(&m) {
                        self.fail_path(&mut r, name, "access_denied", &tshown.show(), 1);
                        continue;
                    }
                    if !yes && !self.may_overwrite(name, &tshown, io, &mut r).await {
                        continue;
                    }
                }
                match self.write_file(&tvp, &data, false, WriteCause::Copy) {
                    Ok(()) => count += 1,
                    Err(e) => {
                        self.fail_path(&mut r, name, Self::err_key(e, false), &dst, 1);
                        return r;
                    }
                }
            } else {
                if dvp == *vp {
                    self.fail(&mut r, name, "same_file", BTreeMap::new(), 1);
                    return r;
                }
                concat.extend(data);
                count += 1;
            }
        }
        if !to_dir && count > 0 {
            if let Ok(m) = self.fs.stat(&dvp) {
                if !self.visible(&m) || self.read_only(&m) {
                    self.fail_path(&mut r, name, "access_denied", &dshown.show(), 1);
                    return r;
                }
                if !yes && !self.may_overwrite(name, &dshown, io, &mut r).await {
                    self.say(&mut r, name, "copied", x1("count", 0u64));
                    return r;
                }
            }
            if let Err(e) = self.write_file(&dvp, &concat, false, WriteCause::Copy) {
                self.fail_path(&mut r, name, Self::err_key(e, false), &dst, 1);
                return r;
            }
            // Several sources into one file count as one copy.
            if srcs.len() > 1 {
                count = 1;
            }
        }
        self.say(&mut r, name, "copied", x1("count", count));
        r
    }

    /// `copy a+b[+…] [destination]`: the sources one after the other, byte for byte, into the
    /// destination, or into the first source when none is named.
    async fn copy_joined(
        &mut self,
        name: &str,
        ops: &[String],
        yes: bool,
        io: &mut dyn Interaction,
    ) -> Res {
        // Blanks may stand around the `+`.
        let mut groups: Vec<Vec<&str>> = Vec::new();
        let mut join = false;
        for op in ops {
            let trimmed = op.trim_matches('+');
            let joins = join || op.starts_with('+');
            join = op.ends_with('+');
            let parts = trimmed.split('+').filter(|p| !p.is_empty());
            if joins && let Some(last) = groups.last_mut() {
                last.extend(parts);
            } else if !trimmed.is_empty() {
                groups.push(parts.collect());
            }
        }
        let mut r = Res::default();
        let (sources, dst) = match groups.as_slice() {
            [s] => (s, s.first().copied().unwrap_or_default()),
            [s, d] if d.len() == 1 => (s, d.first().copied().unwrap_or_default()),
            _ => {
                self.fail(&mut r, name, "syntax_incorrect", BTreeMap::new(), 1);
                return r;
            }
        };
        let mut joined: Vec<u8> = Vec::new();
        let mut first = None;
        for src in sources {
            let items: Vec<(WinPath, crate::shell::VPath)> = self
                .expand_operand(src)
                .unwrap_or_default()
                .into_iter()
                .filter(|(_, _, m)| {
                    m.as_ref()
                        .is_some_and(|m| m.kind != FileKind::Dir && self.visible(m))
                })
                .map(|(w, vp, _)| (w, vp))
                .collect();
            if items.is_empty() {
                self.fail_path(&mut r, name, "file_not_found", src, 1);
                return r;
            }
            for (shown, vp) in items {
                let data = match self.read_file(&vp) {
                    Ok(d) => d,
                    Err(e) => {
                        self.fail_path(&mut r, name, Self::err_key(e, true), &shown.show(), 1);
                        return r;
                    }
                };
                if let Some(t) = self.text(name, "source", x1("path", shown.show())) {
                    r.stdout.extend_from_slice(t.as_bytes());
                }
                if joined.len().saturating_add(data.len()) > self.ctx.limits.max_file_bytes
                    || !self.ctx.meter.build(data.len())
                {
                    self.fail_path(&mut r, name, "disk_full", dst, 1);
                    return r;
                }
                first.get_or_insert_with(|| shown.name().unwrap_or_default().to_owned());
                joined.extend(data);
            }
        }
        let target = self.resolve(dst).and_then(|(vp, shown)| {
            if self.fs.stat(&vp).is_ok_and(|m| m.kind == FileKind::Dir) {
                self.locate(&shown.join(first.as_deref().unwrap_or_default()))
            } else {
                Ok((vp, shown))
            }
        });
        let (vp, shown) = match target {
            Ok(v) => v,
            Err(e) => {
                self.fail_path(&mut r, name, Self::err_key(e, false), dst, 1);
                return r;
            }
        };
        if let Ok(m) = self.fs.stat(&vp) {
            if !self.visible(&m) || self.read_only(&m) {
                self.fail_path(&mut r, name, "access_denied", &shown.show(), 1);
                return r;
            }
            // Writing over the first source, as without a destination, asks nothing.
            if groups.len() > 1 && !yes && !self.may_overwrite(name, &shown, io, &mut r).await {
                self.say(&mut r, name, "copied", x1("count", 0u64));
                return r;
            }
        }
        match self.write_file(&vp, &joined, false, WriteCause::Copy) {
            Ok(()) => self.say(&mut r, name, "copied", x1("count", 1u64)),
            Err(e) => self.fail_path(&mut r, name, Self::err_key(e, false), dst, 1),
        }
        r
    }

    async fn b_del(&mut self, name: &str, rest: &str, io: &mut dyn Interaction) -> Res {
        let args = split_args(rest, false);
        let (sw, ops) = switches(&args);
        let (mut quiet, mut force, mut all, mut below) = (false, false, false, false);
        for s in &sw {
            match s.as_str() {
                "q" => quiet = true,
                "f" => force = true,
                "s" => below = true,
                s if s.starts_with('a') => all = true,
                _ => return unsupported(),
            }
        }
        let mut r = Res::default();
        if ops.is_empty() {
            self.fail(&mut r, name, "syntax_incorrect", BTreeMap::new(), 1);
            return r;
        }
        for op in &ops {
            if below {
                self.del_below(&mut r, name, op, (quiet, force, all), io)
                    .await;
                continue;
            }
            let items = match self.expand_operand(op) {
                Ok(v) => v,
                Err(e) => {
                    self.fail_path(&mut r, name, Self::err_key(e, true), op, 1);
                    continue;
                }
            };
            let existing: Vec<_> = items
                .into_iter()
                .filter(|(_, _, m)| {
                    m.as_ref()
                        .is_some_and(|m| all || m.kind == FileKind::Dir || self.visible(m))
                })
                .collect();
            if existing.is_empty() {
                let shown = self
                    .parse_win(op)
                    .map(|w| w.show())
                    .unwrap_or_else(|_| op.clone());
                self.fail_path(&mut r, name, "could_not_find", &shown, 0);
                continue;
            }
            for (shown, vp, m) in existing {
                let is_dir = m.is_some_and(|m| m.kind == FileKind::Dir);
                let targets: Vec<crate::shell::VPath> = if is_dir {
                    if !quiet {
                        let Some(prompt) = self.text(name, "confirm", x1("path", shown.show()))
                        else {
                            return unsupported();
                        };
                        if !io.shows_prompts() {
                            r.stdout.extend_from_slice(prompt.as_bytes());
                        }
                        let answer = io.ask(Vec::new(), prompt.into_bytes(), true).await;
                        let yes = answer
                            .as_deref()
                            .and_then(|a| a.iter().find(|c| !c.is_ascii_whitespace()))
                            .is_some_and(|c| c.eq_ignore_ascii_case(&b'y'));
                        if !yes {
                            continue;
                        }
                    }
                    match self.fs.read_dir(&vp) {
                        Ok(v) => v
                            .into_iter()
                            .filter(|e| {
                                e.meta.kind != FileKind::Dir && (all || self.visible(&e.meta))
                            })
                            .map(|e| vp.join(&e.name))
                            .collect(),
                        Err(_) => Vec::new(),
                    }
                } else {
                    vec![vp]
                };
                for t in targets {
                    if !force && self.fs.stat(&t).is_ok_and(|m| self.read_only(&m)) {
                        self.fail_path(&mut r, name, "access_denied", &shown.show(), 1);
                        continue;
                    }
                    match self.fs.remove(&t, false) {
                        Ok(()) => self.ctx.emit(ShellEvent::FileDeleted {
                            path: t.to_string(),
                        }),
                        Err(e) => {
                            self.fail_path(&mut r, name, Self::err_key(e, true), &shown.show(), 1)
                        }
                    }
                }
            }
        }
        r
    }

    /// Where `/s` starts and what it looks for: a directory stands for everything in it.
    pub(super) fn below(&self, op: &str) -> Result<(WinPath, String), FsError> {
        let wp = self.parse_win(op)?;
        let (_, shown) = self.locate(&wp.parent())?;
        let last = wp.name().unwrap_or_default().to_owned();
        if !has_wildcard(&last)
            && let Ok((vp, dir)) = self.locate(&wp)
            && self.fs.stat(&vp).is_ok_and(|m| m.kind == FileKind::Dir)
        {
            return Ok((dir, "*".to_owned()));
        }
        Ok((shown, last))
    }

    /// `del /s`: the matching files of a directory and of those below it, each named.
    async fn del_below(
        &mut self,
        r: &mut Res,
        name: &str,
        op: &str,
        (quiet, force, all): (bool, bool, bool),
        io: &mut dyn Interaction,
    ) {
        let (dir, pattern) = match self.below(op) {
            Ok(v) => v,
            Err(e) => {
                self.fail_path(r, name, Self::err_key(e, true), op, 1);
                return;
            }
        };
        let found: Vec<super::files::Item> = self
            .walk(&dir, &pattern, true)
            .into_iter()
            .filter(|i| i.meta.kind != FileKind::Dir && (all || self.visible(&i.meta)))
            .collect();
        if found.is_empty() {
            self.fail_path(r, name, "could_not_find", &dir.join(&pattern).show(), 0);
            return;
        }
        if pattern == "*" && !quiet {
            let Some(prompt) = self.text(name, "confirm", x1("path", dir.show())) else {
                r.missing = Some(MissReason::UnsupportedArguments);
                return;
            };
            if !io.shows_prompts() {
                r.stdout.extend_from_slice(prompt.as_bytes());
            }
            let answer = io.ask(Vec::new(), prompt.into_bytes(), true).await;
            let yes = answer
                .as_deref()
                .and_then(|a| a.iter().find(|c| !c.is_ascii_whitespace()))
                .is_some_and(|c| c.eq_ignore_ascii_case(&b'y'));
            if !yes {
                return;
            }
        }
        for super::files::Item { shown, vp, meta } in found {
            if !force && self.read_only(&meta) {
                self.fail_path(r, name, "access_denied", &shown.show(), 1);
                continue;
            }
            match self.fs.remove(&vp, false) {
                Ok(()) => {
                    self.ctx.emit(ShellEvent::FileDeleted {
                        path: vp.to_string(),
                    });
                    self.say(r, name, "deleted", x1("path", shown.show()));
                }
                Err(e) => self.fail_path(r, name, Self::err_key(e, true), &shown.show(), 1),
            }
            if r.stdout.len() > self.ctx.limits.max_output_bytes
                || self.ctx.meter.exhausted().is_some()
            {
                return;
            }
        }
    }

    fn b_mkdir(&mut self, name: &str, rest: &str) -> Res {
        let ops = split_args(rest, false);
        let mut r = Res::default();
        if ops.is_empty() {
            self.fail(&mut r, name, "syntax_incorrect", BTreeMap::new(), 1);
            return r;
        }
        for op in &ops {
            let wp = match self.parse_win(op) {
                Ok(w) => w,
                Err(e) => {
                    self.fail_path(&mut r, name, Self::err_key(e, false), op, 1);
                    continue;
                }
            };
            if let Ok((vp, _)) = self.locate(&wp)
                && self.fs.lstat(&vp).is_ok()
            {
                self.fail_path(&mut r, name, "already_exists", op, 1);
                continue;
            }
            // Intermediate directories are created too (command extensions).
            let mut cur = WinPath {
                drive: wp.drive,
                comps: Vec::new(),
            };
            for c in &wp.comps {
                cur = cur.join(c);
                let res = self
                    .locate(&cur)
                    .and_then(|(vp, _)| match self.fs.stat(&vp) {
                        Ok(m) if m.kind == FileKind::Dir => Ok(()),
                        Ok(_) => Err(FsError::Exists),
                        Err(FsError::NotFound) => {
                            let who = self.creator(0o755);
                            self.fs.mkdir(&vp, who)
                        }
                        Err(e) => Err(e),
                    });
                if let Err(e) = res {
                    self.fail_path(&mut r, name, Self::err_key(e, false), op, 1);
                    break;
                }
            }
        }
        r
    }

    fn b_more(&mut self, name: &str, rest: &str, stdin: Option<Vec<u8>>) -> Res {
        let ops: Vec<String> = split_args(rest, false)
            .into_iter()
            .filter(|a| !a.starts_with('/') && !a.starts_with('+'))
            .collect();
        let mut r = Res::default();
        if ops.is_empty() {
            r.stdout = stdin.unwrap_or_default();
            return r;
        }
        for op in &ops {
            match self.resolve(op).and_then(|(vp, _)| self.read_file(&vp)) {
                Ok(d) => r.stdout.extend(d),
                Err(e) => self.fail_path(&mut r, name, Self::err_key(e, true), op, 1),
            }
        }
        r
    }

    fn b_findstr(&mut self, name: &str, rest: &str, stdin: Option<Vec<u8>>) -> Res {
        let args = split_args(rest, false);
        let mut icase = false;
        let (mut invert, mut number, mut only_files) = (false, false, false);
        let (mut regex_mode, mut literal) = (false, false);
        let (mut begin, mut end) = (false, false);
        let mut below = false;
        let mut strings: Vec<String> = Vec::new();
        let mut ops = Vec::new();
        for a in &args {
            if let Some(sw) = a.strip_prefix('/').filter(|s| !s.is_empty()) {
                let lower = sw.to_ascii_lowercase();
                if let Some(c) = lower.strip_prefix("c:") {
                    let _ = c;
                    strings.push(sw.get(2..).unwrap_or_default().to_owned());
                    continue;
                }
                for ch in lower.chars() {
                    match ch {
                        'i' => icase = true,
                        'v' => invert = true,
                        'n' => number = true,
                        'm' => only_files = true,
                        'r' => regex_mode = true,
                        'l' => literal = true,
                        'b' => begin = true,
                        'e' => end = true,
                        'x' => {
                            begin = true;
                            end = true;
                        }
                        's' => below = true,
                        'o' | 'p' => {}
                        _ => return unsupported(),
                    }
                }
            } else {
                ops.push(a.clone());
            }
        }
        let mut files = ops;
        if strings.is_empty() {
            if files.is_empty() {
                let mut r = Res::default();
                self.fail(&mut r, name, "bad_command_line", BTreeMap::new(), 2);
                return r;
            }
            let s = files.remove(0);
            strings = s.split_whitespace().map(str::to_owned).collect();
            if !regex_mode && !literal {
                regex_mode = strings
                    .first()
                    .is_some_and(|f| f.contains(['.', '*', '^', '$', '[', '\\']));
            }
        }
        let mut res = Vec::new();
        let mut bodies = Vec::new();
        for s in &strings {
            let body = if regex_mode && !literal {
                findstr_regex(s)
            } else {
                regex::escape(s)
            };
            let pat = format!(
                "{}{}{}",
                if begin { "^" } else { "" },
                body,
                if end { "$" } else { "" }
            );
            match regex::RegexBuilder::new(&pat)
                .case_insensitive(icase)
                .size_limit(1 << 20)
                .build()
            {
                Ok(re) => res.push(re),
                Err(_) => return unsupported(),
            }
            bodies.push(pat);
        }
        let mut r = Res::default();
        let mut inputs: Vec<(String, Vec<u8>)> = Vec::new();
        let mut show_file = false;
        if files.is_empty() {
            inputs.push((String::new(), stdin.unwrap_or_default()));
        } else {
            show_file = below || files.len() > 1 || files.iter().any(|f| has_wildcard(f));
            for f in &files {
                let items = if below {
                    // Names are shown from where the search started.
                    self.below(f)
                        .map(|(dir, pattern)| self.walk(&dir, &pattern, true))
                        .unwrap_or_default()
                        .into_iter()
                        .map(|i| (i.shown, i.vp, Some(i.meta)))
                        .collect()
                } else {
                    self.expand_operand(f).unwrap_or_default()
                };
                let mut any = false;
                for (shown, vp, m) in items {
                    if m.is_none_or(|m| m.kind == FileKind::Dir) {
                        continue;
                    }
                    any = true;
                    match self.read_file(&vp) {
                        Ok(d) => {
                            let label = if f.contains(['\\', ':']) {
                                shown.show()
                            } else if below {
                                let cwd = self.parse_win(".").map(|w| w.show()).unwrap_or_default();
                                let full = shown.show();
                                full.strip_prefix(&cwd)
                                    .map(|s| s.trim_start_matches('\\').to_owned())
                                    .unwrap_or(full)
                            } else {
                                shown.name().unwrap_or_default().to_owned()
                            };
                            inputs.push((label, d));
                        }
                        Err(_) => self.fail_path(&mut r, name, "cannot_open", f, 1),
                    }
                }
                if !any {
                    self.fail_path(&mut r, name, "cannot_open", f, 1);
                }
            }
        }
        let mut matched = false;
        for (label, data) in inputs {
            // Every pattern may be tried on every line.
            let work = bodies.iter().fold(data.len() as u64 / 16, |sum, p| {
                sum.saturating_add(crate::shell::text::match_cost(p, data.len()))
            });
            if !self.charge(work) || !self.charge_bytes(data.len()) {
                return r;
            }
            let text = String::from_utf8_lossy(&data).into_owned();
            let mut file_matched = false;
            // Nothing follows the last terminator.
            let body = text.strip_suffix('\n').unwrap_or(&text);
            for (i, line) in body.split('\n').enumerate() {
                let line = line.strip_suffix('\r').unwrap_or(line);
                let hit = res.iter().any(|re| re.is_match(line)) != invert;
                if !hit {
                    continue;
                }
                matched = true;
                file_matched = true;
                if only_files {
                    break;
                }
                let mut x = x1("file", label.clone());
                x.insert("number", Value::from(i + 1));
                x.insert("line", Value::from(line.to_owned()));
                x.insert("show_file", Value::from(show_file));
                x.insert("show_number", Value::from(number));
                self.say(&mut r, name, "match", x);
                if r.missing.is_some() || r.stdout.len() > self.ctx.limits.max_output_bytes {
                    return r;
                }
            }
            if only_files && file_matched {
                self.say(&mut r, name, "file_match", x1("file", label));
            }
        }
        r.status = if matched { 0 } else { 1 };
        r
    }

    fn b_where(&mut self, name: &str, rest: &str) -> Res {
        let args = split_args(rest, false);
        let (sw, pats) = switches(&args);
        let mut quiet = false;
        for s in &sw {
            match s.as_str() {
                "q" => quiet = true,
                "f" => {}
                _ => return unsupported(),
            }
        }
        let mut r = Res::default();
        if pats.is_empty() {
            self.fail(&mut r, name, "syntax_incorrect", BTreeMap::new(), 2);
            return r;
        }
        let mut dirs = vec![self.cwd_path()];
        for p in self.get_var("PATH").unwrap_or_default().split(';') {
            if let Ok(w) = self.parse_win(p.trim()) {
                dirs.push(w);
            }
            if dirs.len() > 256 {
                break;
            }
        }
        let exts: Vec<String> = self
            .get_var("PATHEXT")
            .unwrap_or_default()
            .split(';')
            .filter(|e| !e.is_empty())
            .map(str::to_owned)
            .collect();
        for pat in &pats {
            let suffixes: Vec<String> = if pat.contains('.') || exts.is_empty() {
                vec![String::new()]
            } else {
                exts.clone()
            };
            let mut found: Vec<String> = Vec::new();
            for d in &dirs {
                for ext in &suffixes {
                    let Ok(v) = self.matches_in(d, &format!("{pat}{ext}")) else {
                        continue;
                    };
                    let Ok((_, shown)) = self.locate(d) else {
                        continue;
                    };
                    for (n, m) in v {
                        if m.kind == FileKind::Dir {
                            continue;
                        }
                        let p = shown.join(&n).show();
                        if !found.iter().any(|f| f.eq_ignore_ascii_case(&p)) {
                            found.push(p);
                        }
                    }
                }
            }
            if found.is_empty() {
                self.fail(&mut r, name, "not_found", x1("pattern", pat.clone()), 1);
                continue;
            }
            if !quiet {
                for p in found {
                    self.say(&mut r, name, "match", x1("path", p));
                }
            }
        }
        r
    }

    async fn b_set(
        &mut self,
        name: &str,
        rest: &str,
        stdin: Option<Vec<u8>>,
        io: &mut dyn Interaction,
    ) -> Res {
        let body = after_delim(rest);
        let t = body.trim_start();
        let lower = t.to_ascii_lowercase();
        if lower.starts_with("/a") && t.get(2..3).is_none_or(|c| c.trim().is_empty() || c == "\"") {
            return self.set_arith(name, t.get(2..).unwrap_or_default());
        }
        if lower.starts_with("/p") && t.get(2..3).is_none_or(|c| c.trim().is_empty()) {
            return self
                .set_prompt(name, t.get(2..).unwrap_or_default(), stdin, io)
                .await;
        }
        let mut r = Res::default();
        if t.trim().is_empty() {
            let mut all: Vec<(String, String)> = self.vars.values().cloned().collect();
            all.sort_by_key(|(k, _)| k.to_ascii_uppercase());
            for (k, v) in all {
                let mut x = x1("name", k);
                x.insert("value", Value::from(v));
                self.say(&mut r, name, "entry", x);
                if r.missing.is_some() {
                    return r;
                }
            }
            return r;
        }
        // `set "name=value"`: the outer quotes go, and anything after the last one.
        let assignment = unquoted(t).to_owned();
        if let Some((k, v)) = assignment.split_once('=') {
            if k.is_empty() {
                self.fail(&mut r, name, "syntax_incorrect", BTreeMap::new(), 1);
                return r;
            }
            self.set_var(k, v);
            return r;
        }
        let prefix = assignment.trim().to_ascii_uppercase();
        let mut hits: Vec<(String, String)> = self
            .vars
            .iter()
            .filter(|(k, _)| k.starts_with(&prefix))
            .map(|(_, v)| v.clone())
            .collect();
        if hits.is_empty() {
            self.fail(
                &mut r,
                name,
                "not_defined",
                x1("name", assignment.trim().to_owned()),
                1,
            );
            return r;
        }
        hits.sort_by_key(|(k, _)| k.to_ascii_uppercase());
        for (k, v) in hits {
            let mut x = x1("name", k);
            x.insert("value", Value::from(v));
            self.say(&mut r, name, "entry", x);
        }
        r
    }

    fn set_arith(&mut self, name: &str, expr: &str) -> Res {
        let mut r = Res::default();
        let expr = expr.trim().replace('"', "");
        if expr.is_empty() {
            self.fail(&mut r, name, "missing_operand", BTreeMap::new(), 1);
            return r;
        }
        if !self.charge(expr.len() as u64 + 16) {
            return r;
        }
        let mut a = Arith {
            s: expr.chars().collect(),
            pos: 0,
            depth: 0,
            max_depth: self.ctx.limits.max_syntax_depth.max(4),
            assigns: Vec::new(),
            eng: self,
        };
        let result = a.list();
        let assigns = std::mem::take(&mut a.assigns);
        match result {
            Ok(v) => {
                for (k, val) in assigns {
                    self.set_var(&k, &val.to_string());
                }
                // A batch file does not show the result.
                if self.batch.is_empty() {
                    r.stdout = v.to_string().into_bytes();
                }
            }
            Err(key) => self.fail(&mut r, name, key, BTreeMap::new(), 1),
        }
        r
    }

    async fn set_prompt(
        &mut self,
        name: &str,
        spec: &str,
        stdin: Option<Vec<u8>>,
        io: &mut dyn Interaction,
    ) -> Res {
        let mut r = Res::default();
        // The prompt is everything after `=`, trailing blanks included; quotes around it
        // (or around the whole assignment) go.
        let spec = unquoted(spec.trim_start());
        let Some((var, prompt)) = spec.split_once('=') else {
            self.fail(&mut r, name, "syntax_incorrect", BTreeMap::new(), 1);
            return r;
        };
        let prompt = unquoted(prompt);
        let value = match stdin {
            Some(d) => {
                r.stdout = prompt.as_bytes().to_vec();
                let line = d.split(|b| *b == b'\n').next().unwrap_or_default();
                Some(
                    String::from_utf8_lossy(line)
                        .trim_end_matches('\r')
                        .to_owned(),
                )
            }
            None => {
                if !io.shows_prompts() {
                    r.stdout = prompt.as_bytes().to_vec();
                }
                match io.read_input(prompt.as_bytes().to_vec(), true).await {
                    InputLine::Line(l) => Some(String::from_utf8_lossy(&l).into_owned()),
                    _ => None,
                }
            }
        };
        match value {
            Some(v) if !v.is_empty() => self.set_var(var.trim(), &v),
            _ => r.status = self.d.status(name, "no_input").unwrap_or(1),
        }
        r
    }

    fn b_info(&mut self, name: &str, rest: &str) -> Res {
        let args = split_args(after_delim(rest), false);
        let key = if args.is_empty() {
            "output".to_owned()
        } else {
            args.iter()
                .map(|a| {
                    a.trim_start_matches(['/', '-'])
                        .to_ascii_lowercase()
                        .chars()
                        .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
                        .collect::<String>()
                })
                .collect::<Vec<_>>()
                .join("_")
        };
        if self.d.dialect.texts.get(&format!("{name}.{key}")).is_none() {
            return unsupported();
        }
        let mut r = Res::default();
        self.say(&mut r, name, &key, x1("args", to_value(&args)));
        r.status = self.d.status(name, &key).unwrap_or(0);
        r
    }

    fn b_net(&mut self, name: &str, rest: &str) -> Res {
        let args = split_args(after_delim(rest), false);
        let sub = args.first().map(|a| a.to_ascii_lowercase());
        if matches!(sub.as_deref(), Some("user" | "users")) && args.len() == 2 {
            let who = args.get(1).cloned().unwrap_or_default();
            let account = self
                .persona
                .facts
                .get("users")
                .and_then(serde_json::Value::as_array)
                .and_then(|v| {
                    v.iter().find(|u| {
                        u.get("name")
                            .and_then(serde_json::Value::as_str)
                            .is_some_and(|n| n.eq_ignore_ascii_case(&who))
                    })
                })
                .cloned();
            let mut r = Res::default();
            match account {
                Some(a) => self.say(&mut r, name, "user_detail", x1("account", to_value(&a))),
                None => self.fail(&mut r, name, "user_not_found", x1("name", who), 2),
            }
            return r;
        }
        self.b_info(name, rest)
    }

    fn b_exit(&mut self, rest: &str) -> Res {
        let args = split_args(rest, false);
        let batch = args.first().is_some_and(|a| a.eq_ignore_ascii_case("/b"));
        let code = args
            .iter()
            .find(|a| !a.starts_with('/'))
            .and_then(|a| parse_int(a))
            .map(|v| v as i32);
        let status = code.unwrap_or(self.status);
        // `/b` leaves the batch context; where there is none it ends the processor.
        if batch && !self.batch.is_empty() {
            self.flow = Some(Flow::Return);
        } else {
            self.logout = true;
        }
        Res::status(status)
    }

    /// `start ["title"] [/b] [/d dir] [switches] program args`. Without `/b` the program
    /// gets a window of its own: nothing of its output is seen here.
    async fn b_start(&mut self, rest: &str, io: &mut dyn Interaction) -> Res {
        let mut t = after_delim(rest).trim_start();
        let mut shared = false;
        let mut titled = false;
        loop {
            if !titled && let Some(q) = t.strip_prefix('"') {
                titled = true;
                t = q
                    .find('"')
                    .and_then(|i| q.get(i + 1..))
                    .unwrap_or_default()
                    .trim_start();
                continue;
            }
            if !t.starts_with('/') {
                break;
            }
            let end = t.find(char::is_whitespace).unwrap_or(t.len());
            let switch = t.get(1..end).unwrap_or_default().to_ascii_lowercase();
            t = t.get(end..).unwrap_or_default().trim_start();
            match switch.as_str() {
                "b" => shared = true,
                // The directory of `/d` is its own word.
                "d" => {
                    let end = t.find(char::is_whitespace).unwrap_or(t.len());
                    t = t.get(end..).unwrap_or_default().trim_start();
                }
                _ => {}
            }
        }
        if t.is_empty() {
            return Res::keep(self.status);
        }
        if self.depth >= self.ctx.limits.max_nesting {
            return self.nesting_refused("start");
        }
        let saved = self.snapshot();
        let logout = self.logout;
        let flow = self.flow.take();
        self.depth += 1;
        self.capture += 1;
        let mut r = self.run_simple(t, None, io).await;
        self.capture -= 1;
        self.depth -= 1;
        self.restore(saved);
        self.logout = logout;
        self.flow = flow;
        if !shared {
            r.stdout.clear();
            r.stderr.clear();
        }
        r.status = 0;
        r
    }

    async fn b_cmd(&mut self, name: &str, rest: &str, io: &mut dyn Interaction) -> Res {
        let mut t = after_delim(rest).trim_start();
        let mut delayed = None;
        let mut run = false;
        loop {
            let lower = t.to_ascii_lowercase();
            if !lower.starts_with('/') {
                break;
            }
            let end = t.find(char::is_whitespace).unwrap_or(t.len());
            let sw = lower.get(1..end).unwrap_or_default().to_owned();
            // `/c` and `/k` end the switches: the rest is the command (`/ccommand` too).
            if let Some(c) = sw.strip_prefix('c').or_else(|| sw.strip_prefix('k')) {
                run = true;
                let skip = if c.is_empty() { end } else { 2 };
                t = t.get(skip..).unwrap_or_default();
                break;
            }
            match sw.as_str() {
                "v:on" => delayed = Some(true),
                "v:off" => delayed = Some(false),
                "q" | "d" | "a" | "u" | "s" | "e:on" | "e:off" | "x" | "y" => {}
                s if s.starts_with("t:") || s.starts_with("f:") => {}
                _ => return unsupported(),
            }
            t = t.get(end..).unwrap_or_default().trim_start();
        }
        if !run {
            let mut r = Res::default();
            if let Some(b) = self.text(name, "banner", BTreeMap::new()) {
                r.stdout = b.into_bytes();
            }
            return r;
        }
        let mut command = t.trim().to_owned();
        if command.len() >= 2 && command.starts_with('"') && command.ends_with('"') {
            command = command
                .get(1..command.len() - 1)
                .unwrap_or_default()
                .to_owned();
        }
        let mut out = self.run_child(&command, delayed, io).await;
        if out.cut {
            self.note_cut();
        }
        let mut r = Res::keep(self.status);
        r.stdout = out.take_stdout();
        for (_, b, _) in out.chunks {
            r.stderr.extend(b);
        }
        r
    }
}

/// A findstr regular expression in Rust syntax: `.` `*` `^` `$` `[class]`, `\<` `\>` word
/// boundaries, `\x` escapes; everything else literal.
fn findstr_regex(s: &str) -> String {
    let mut out = String::new();
    let mut chars = s.chars().peekable();
    let mut in_class = false;
    while let Some(c) = chars.next() {
        if in_class {
            if c == ']' {
                in_class = false;
                out.push(']');
            } else if c == '\\' || c == '[' {
                out.push('\\');
                out.push(c);
            } else {
                out.push(c);
            }
            continue;
        }
        match c {
            '.' | '*' | '^' | '$' => out.push(c),
            '[' => {
                in_class = true;
                out.push('[');
                if chars.peek() == Some(&'^') {
                    out.push('^');
                    chars.next();
                }
            }
            '\\' => match chars.next() {
                Some('<' | '>') => out.push_str("\\b"),
                Some(n) => out.push_str(&regex::escape(&n.to_string())),
                None => out.push_str("\\\\"),
            },
            c => out.push_str(&regex::escape(&c.to_string())),
        }
    }
    if in_class {
        out.push(']');
    }
    out
}

/// `set /a`: 32-bit integer expressions with assignments, as `cmd` evaluates them.
struct Arith<'e> {
    s: Vec<char>,
    pos: usize,
    depth: usize,
    max_depth: usize,
    /// Assignments, applied when the whole expression succeeded.
    assigns: Vec<(String, i32)>,
    eng: &'e CmdEngine,
}

type AResult = Result<i32, &'static str>;

impl Arith<'_> {
    fn skip(&mut self) {
        while self.s.get(self.pos).is_some_and(|c| c.is_whitespace()) {
            self.pos += 1;
        }
    }

    fn peek_op(&mut self, op: &str) -> bool {
        self.skip();
        let n = op.chars().count();
        let w: String = self
            .s
            .get(self.pos..self.pos + n)
            .unwrap_or_default()
            .iter()
            .collect();
        w == op
    }

    fn eat(&mut self, op: &str) -> bool {
        if self.peek_op(op) {
            self.pos += op.chars().count();
            true
        } else {
            false
        }
    }

    fn var(&self, name: &str) -> i32 {
        if let Some((_, v)) = self
            .assigns
            .iter()
            .rev()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
        {
            return *v;
        }
        self.eng
            .get_var(name)
            .and_then(|v| parse_int(&v))
            .map_or(0, |v| v as i32)
    }

    fn list(&mut self) -> AResult {
        let mut v = self.assign()?;
        while self.eat(",") {
            v = self.assign()?;
        }
        self.skip();
        if self.pos < self.s.len() {
            return Err("missing_operator");
        }
        Ok(v)
    }

    fn assign(&mut self) -> AResult {
        self.depth += 1;
        if self.depth > self.max_depth {
            return Err("missing_operand");
        }
        self.skip();
        let save = self.pos;
        let mut name = String::new();
        while let Some(&c) = self.s.get(self.pos) {
            if c.is_alphanumeric() || matches!(c, '_' | '$' | '#' | '@' | '.') {
                name.push(c);
                self.pos += 1;
            } else {
                break;
            }
        }
        if !name.is_empty() && !name.starts_with(|c: char| c.is_ascii_digit()) {
            for op in [
                "<<=", ">>=", "+=", "-=", "*=", "/=", "%=", "&=", "^=", "|=", "=",
            ] {
                if self.peek_op(op) && !(op == "=" && self.peek_op("==")) {
                    self.pos += op.chars().count();
                    let rhs = self.assign()?;
                    let cur = self.var(&name);
                    let v = match op {
                        "=" => rhs,
                        "+=" => cur.wrapping_add(rhs),
                        "-=" => cur.wrapping_sub(rhs),
                        "*=" => cur.wrapping_mul(rhs),
                        "/=" => cur.checked_div(rhs).ok_or("divide_by_zero")?,
                        "%=" => cur.checked_rem(rhs).ok_or("divide_by_zero")?,
                        "&=" => cur & rhs,
                        "^=" => cur ^ rhs,
                        "|=" => cur | rhs,
                        "<<=" => cur.wrapping_shl(u32::try_from(rhs).unwrap_or(0)),
                        _ => cur.wrapping_shr(u32::try_from(rhs).unwrap_or(0)),
                    };
                    self.assigns.push((name, v));
                    self.depth -= 1;
                    return Ok(v);
                }
            }
        }
        self.pos = save;
        let v = self.bitor()?;
        self.depth -= 1;
        Ok(v)
    }

    fn bitor(&mut self) -> AResult {
        let mut v = self.bitxor()?;
        while !self.peek_op("|=") && self.eat("|") {
            v |= self.bitxor()?;
        }
        Ok(v)
    }

    fn bitxor(&mut self) -> AResult {
        let mut v = self.bitand()?;
        while !self.peek_op("^=") && self.eat("^") {
            v ^= self.bitand()?;
        }
        Ok(v)
    }

    fn bitand(&mut self) -> AResult {
        let mut v = self.shift()?;
        while !self.peek_op("&=") && self.eat("&") {
            v &= self.shift()?;
        }
        Ok(v)
    }

    fn shift(&mut self) -> AResult {
        let mut v = self.additive()?;
        loop {
            if !self.peek_op("<<=") && self.eat("<<") {
                let r = self.additive()?;
                v = v.wrapping_shl(u32::try_from(r).unwrap_or(0));
            } else if !self.peek_op(">>=") && self.eat(">>") {
                let r = self.additive()?;
                v = v.wrapping_shr(u32::try_from(r).unwrap_or(0));
            } else {
                return Ok(v);
            }
        }
    }

    fn additive(&mut self) -> AResult {
        let mut v = self.term()?;
        loop {
            if !self.peek_op("+=") && self.eat("+") {
                v = v.wrapping_add(self.term()?);
            } else if !self.peek_op("-=") && self.eat("-") {
                v = v.wrapping_sub(self.term()?);
            } else {
                return Ok(v);
            }
        }
    }

    fn term(&mut self) -> AResult {
        let mut v = self.unary()?;
        loop {
            if !self.peek_op("*=") && self.eat("*") {
                v = v.wrapping_mul(self.unary()?);
            } else if !self.peek_op("/=") && self.eat("/") {
                let r = self.unary()?;
                v = v.checked_div(r).ok_or("divide_by_zero")?;
            } else if !self.peek_op("%=") && self.eat("%") {
                let r = self.unary()?;
                v = v.checked_rem(r).ok_or("divide_by_zero")?;
            } else {
                return Ok(v);
            }
        }
    }

    fn unary(&mut self) -> AResult {
        self.depth += 1;
        if self.depth > self.max_depth {
            return Err("missing_operand");
        }
        let v = if self.eat("-") {
            self.unary()?.wrapping_neg()
        } else if self.eat("+") {
            self.unary()?
        } else if self.eat("!") {
            i32::from(self.unary()? == 0)
        } else if self.eat("~") {
            !self.unary()?
        } else {
            self.primary()?
        };
        self.depth -= 1;
        Ok(v)
    }

    fn primary(&mut self) -> AResult {
        self.skip();
        if self.eat("(") {
            let v = self.assign()?;
            if !self.eat(")") {
                return Err("unbalanced_parenthesis");
            }
            return Ok(v);
        }
        let mut word = String::new();
        while let Some(&c) = self.s.get(self.pos) {
            if c.is_alphanumeric() || matches!(c, '_' | '$' | '#' | '@' | '.') {
                word.push(c);
                self.pos += 1;
            } else {
                break;
            }
        }
        if word.is_empty() {
            return Err("missing_operand");
        }
        if word.starts_with(|c: char| c.is_ascii_digit()) {
            return parse_int(&word)
                .and_then(|v| i32::try_from(v).ok())
                .ok_or("invalid_number");
        }
        Ok(self.var(&word))
    }
}
