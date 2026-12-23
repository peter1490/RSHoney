//! The commands that move, delete and describe files: `ren`, `move`, `rmdir`, `attrib`,
//! `xcopy`, `pushd` and `popd`, and the rules hidden, system and read-only files follow.

use std::collections::BTreeMap;

use minijinja::value::Value;
use sha2::{Digest, Sha256};

use super::builtins::{switches, x1};
use super::engine::{CmdEngine, Res, WinPath, has_wildcard};
use super::parse::split_args;
use crate::engine::Interaction;
use crate::event::{ShellEvent, WriteCause};
use crate::shell::{Appended, FileKind, FileMeta, FsError, VPath, attribute};
use crate::term::CompletionResult;

/// Directories `pushd` remembers.
const MAX_PUSHED: usize = 32;

/// Commands whose argument can only be a directory.
const DIRECTORY_COMMANDS: &[&str] = &["cd", "chdir", "md", "mkdir", "rd", "rmdir", "pushd"];
/// Characters that make a completed name need quotes.
const QUOTED: &str = " &()[]{}^=;!'+,`~";

/// What Tab last did, so that the next Tab moves on.
pub(super) struct Completion {
    /// The line up to the cursor as the completion left it.
    line: Vec<u8>,
    /// Where the completed word starts.
    start: usize,
    names: Vec<String>,
    index: usize,
}

/// A file or directory an operand names.
pub(super) struct Item {
    pub shown: WinPath,
    pub vp: VPath,
    pub meta: FileMeta,
}

/// The name a `ren` pattern gives `name`: `*` takes the rest of the old part, `?` one
/// character of it, anything else replaces one; the part before the last dot and the
/// extension are treated apart.
fn renamed(name: &str, pattern: &str) -> String {
    fn split(s: &str) -> (&str, Option<&str>) {
        match s.rfind('.') {
            Some(i) => (
                s.get(..i).unwrap_or_default(),
                Some(s.get(i + 1..).unwrap_or_default()),
            ),
            None => (s, None),
        }
    }
    fn apply(part: &str, pattern: &str) -> String {
        let mut old = part.chars();
        let mut out = String::new();
        for c in pattern.chars() {
            match c {
                '*' => out.extend(old.by_ref()),
                '?' => out.extend(old.next()),
                c => {
                    out.push(c);
                    old.next();
                }
            }
        }
        out
    }
    if !has_wildcard(pattern) {
        return pattern.to_owned();
    }
    let (stem, ext) = split(name);
    let (pstem, pext) = split(pattern);
    let mut out = apply(stem, pstem);
    if let Some(p) = pext {
        let e = apply(ext.unwrap_or_default(), p);
        if !e.is_empty() {
            out.push('.');
            out.push_str(&e);
        }
    }
    out
}

impl CmdEngine {
    // ---------------------------------------------------------------------------------------
    // Completion
    // ---------------------------------------------------------------------------------------

    pub(super) fn complete_name(&self, before: &[u8]) -> CompletionResult {
        let mut state = self
            .completion
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let next = match state.take() {
            Some(c) if c.line == before => Completion {
                index: (c.index + 1) % c.names.len().max(1),
                ..c
            },
            _ => {
                let Some((start, names)) = self.completions(before) else {
                    return CompletionResult::default();
                };
                Completion {
                    line: Vec::new(),
                    start,
                    names,
                    index: 0,
                }
            }
        };
        let Some(name) = next.names.get(next.index) else {
            return CompletionResult::default();
        };
        let mut line = before.get(..next.start).unwrap_or_default().to_vec();
        line.extend_from_slice(name.as_bytes());
        let result = CompletionResult {
            erase: before.len().saturating_sub(next.start),
            insert: name.as_bytes().to_vec(),
            ..CompletionResult::default()
        };
        *state = Some(Completion { line, ..next });
        result
    }

    /// Where the word before the cursor starts, and the names it begins.
    fn completions(&self, before: &[u8]) -> Option<(usize, Vec<String>)> {
        let text = std::str::from_utf8(before).ok()?;
        let mut start = 0;
        let mut quoted = false;
        for (i, c) in text.char_indices() {
            if c == '"' {
                quoted = !quoted;
            } else if !quoted && (c.is_whitespace() || "&|<>=".contains(c)) {
                start = i + c.len_utf8();
            }
        }
        let word = text.get(start..)?.replace('"', "");
        let (dir, prefix) = match word.rfind(['\\', '/', ':']) {
            Some(i) => (word.get(..=i)?, word.get(i + 1..)?),
            None => ("", word.as_str()),
        };
        let command = text
            .get(..start)?
            .rsplit(['&', '|', '('])
            .next()?
            .split_whitespace()
            .next()
            .unwrap_or_default()
            .to_ascii_lowercase();
        let only_directories = DIRECTORY_COMMANDS.contains(&command.as_str());
        let wp = if dir.is_empty() {
            self.cwd_path()
        } else {
            self.parse_win(dir).ok()?
        };
        let prefix = prefix.to_lowercase();
        let names: Vec<String> = self
            .matches_in(&wp, "*")
            .ok()?
            .into_iter()
            .filter(|(n, m)| {
                n.to_lowercase().starts_with(&prefix)
                    && self.visible(m)
                    && (!only_directories || m.kind == FileKind::Dir)
            })
            .map(|(n, _)| {
                let full = format!("{dir}{n}");
                if full.contains(|c| QUOTED.contains(c)) {
                    format!("\"{full}\"")
                } else {
                    full
                }
            })
            .collect();
        (!names.is_empty()).then_some((start, names))
    }

    // ---------------------------------------------------------------------------------------
    // Attributes
    // ---------------------------------------------------------------------------------------

    /// Whether listings and wildcards show the entry without being asked for it.
    pub(super) fn visible(&self, m: &FileMeta) -> bool {
        self.attributes_of(m) & (attribute::HIDDEN | attribute::SYSTEM) == 0
    }

    pub(super) fn read_only(&self, m: &FileMeta) -> bool {
        m.kind != FileKind::Dir && self.attributes_of(m) & attribute::READONLY != 0
    }

    /// What exists at an operand, wildcards matching hidden files only with `hidden`.
    pub(super) fn items(&self, op: &str, hidden: bool) -> Result<Vec<Item>, FsError> {
        let wild = self.parse_win(op)?.name().is_some_and(has_wildcard);
        Ok(self
            .expand_operand(op)?
            .into_iter()
            .filter_map(|(shown, vp, m)| m.map(|meta| Item { shown, vp, meta }))
            .filter(|i| hidden || !wild || self.visible(&i.meta))
            .collect())
    }

    /// Emits what a rename or move did.
    fn report_move(&mut self, from: &VPath, to: &VPath) {
        self.ctx.emit(ShellEvent::FileDeleted {
            path: from.to_string(),
        });
        if self.fs.stat(to).is_ok_and(|m| m.kind == FileKind::Dir) {
            return;
        }
        // Read even when that ends the line: what was moved is evidence. Callers that move
        // several files stop at the budget.
        let max = self.ctx.limits.max_file_bytes;
        let size = self.fs.stat(to).map_or(0, |m| m.size);
        let size = usize::try_from(size).unwrap_or(usize::MAX).min(max);
        self.ctx.meter.work(size as u64 / 64);
        self.ctx.meter.build(size);
        let file = match self.fs.read(to, max) {
            Ok(d) => Appended {
                size: d.len() as u64,
                sha256: Some(Sha256::digest(&d).into()),
            },
            Err(_) => Appended {
                size: self.fs.stat(to).map_or(0, |m| m.size),
                sha256: None,
            },
        };
        self.ctx
            .report_write(to.to_string(), file, WriteCause::Move);
    }

    /// Whether the current directory is `dir` or inside it.
    fn holds_cwd(&self, dir: &WinPath) -> bool {
        let cwd = self.cwd_path();
        cwd.drive == dir.drive
            && cwd.comps.len() >= dir.comps.len()
            && cwd
                .comps
                .iter()
                .zip(&dir.comps)
                .all(|(a, b)| a.eq_ignore_ascii_case(b))
    }

    /// Asks before replacing `path` where `cmd` does: not in batch files, not with `/y`,
    /// and only when the dialect has the question.
    pub(super) async fn may_overwrite(
        &mut self,
        name: &str,
        path: &WinPath,
        io: &mut dyn Interaction,
        r: &mut Res,
    ) -> bool {
        if !self.batch.is_empty() {
            return true;
        }
        let Some(prompt) = self.text(name, "overwrite", x1("path", path.show())) else {
            return true;
        };
        self.confirm(prompt, "ya", io, r).await
    }

    /// Writes a question and reads whether the answer starts with one of `yes`.
    pub(super) async fn confirm(
        &mut self,
        prompt: String,
        yes: &str,
        io: &mut dyn Interaction,
        r: &mut Res,
    ) -> bool {
        if !io.shows_prompts() {
            r.stdout.extend_from_slice(prompt.as_bytes());
        }
        io.ask(Vec::new(), prompt.into_bytes(), true)
            .await
            .as_deref()
            .and_then(|a| a.iter().find(|c| !c.is_ascii_whitespace()))
            .is_some_and(|c| yes.as_bytes().contains(&c.to_ascii_lowercase()))
    }

    // ---------------------------------------------------------------------------------------
    // Directory stack
    // ---------------------------------------------------------------------------------------

    pub(super) fn b_pushd(&mut self, name: &str, rest: &str) -> Res {
        let arg = rest.trim().replace('"', "");
        let mut r = Res::default();
        if arg.is_empty() {
            for (drive, comps) in self.pushed.clone().into_iter().rev() {
                let path = WinPath { drive, comps }.show();
                self.say(&mut r, name, "entry", x1("path", path));
            }
            return r;
        }
        if self.pushed.len() >= MAX_PUSHED {
            self.anomaly("nesting_limit", "pushd".to_owned());
            return r;
        }
        let back = (self.drive, self.cwd_path().comps);
        let target = self.resolve(&arg).and_then(|(vp, shown)| {
            if self.fs.stat(&vp)?.kind != FileKind::Dir {
                return Err(FsError::NotADirectory);
            }
            Ok(shown)
        });
        match target {
            Ok(shown) => {
                self.pushed.push(back);
                self.enter_directory(shown);
            }
            Err(e) => self.fail_path(&mut r, name, Self::err_key(e, false), &arg, 1),
        }
        r
    }

    pub(super) fn b_popd(&mut self) -> Res {
        if let Some((drive, comps)) = self.pushed.pop() {
            self.enter_directory(WinPath { drive, comps });
        }
        Res::default()
    }

    fn enter_directory(&mut self, to: WinPath) {
        let from = self.cwd();
        self.drive = to.drive;
        self.cwds.insert(to.drive, to.comps);
        self.ctx.emit(ShellEvent::DirectoryChanged {
            from,
            to: self.cwd(),
        });
    }

    // ---------------------------------------------------------------------------------------
    // Rename and move
    // ---------------------------------------------------------------------------------------

    pub(super) fn b_ren(&mut self, name: &str, rest: &str) -> Res {
        let args = split_args(rest, false);
        let mut r = Res::default();
        let [from, to] = args.as_slice() else {
            self.fail(&mut r, name, "syntax_incorrect", BTreeMap::new(), 1);
            return r;
        };
        if to.contains(['\\', '/', ':', '<', '>', '|']) {
            self.fail(&mut r, name, "syntax_incorrect", BTreeMap::new(), 1);
            return r;
        }
        let items = self.items(from, false).unwrap_or_default();
        if items.is_empty() {
            self.fail_path(&mut r, name, "file_not_found", from, 1);
            return r;
        }
        for item in items {
            let old = item.shown.name().unwrap_or_default().to_owned();
            let new = renamed(&old, to);
            if new.is_empty() || new.len() > self.ctx.limits.max_name_bytes {
                self.fail(&mut r, name, "syntax_incorrect", BTreeMap::new(), 1);
                break;
            }
            let target = item.shown.parent().join(&new);
            let done = self.locate(&target).and_then(|(tvp, _)| {
                // Another spelling of the same name is a rename too.
                if tvp != item.vp && self.fs.lstat(&tvp).is_ok() {
                    return Err(FsError::Exists);
                }
                let to = item.vp.parent().join(&new);
                if to != item.vp {
                    self.fs.rename(&item.vp, &to)?;
                }
                Ok(to)
            });
            match done {
                Ok(to) => self.report_move(&item.vp.clone(), &to),
                Err(FsError::Exists) => {
                    self.fail_path(&mut r, name, "duplicate", &new, 1);
                }
                Err(e) => self.fail_path(&mut r, name, Self::err_key(e, true), from, 1),
            }
        }
        r
    }

    pub(super) async fn b_move(&mut self, name: &str, rest: &str, io: &mut dyn Interaction) -> Res {
        let args = split_args(rest, false);
        let (sw, ops) = switches(&args);
        let mut r = Res::default();
        let yes = sw.iter().any(|s| s == "y");
        if sw.iter().any(|s| s != "y" && s != "-y") {
            self.fail(&mut r, name, "syntax_incorrect", BTreeMap::new(), 1);
            return r;
        }
        let (src, dst) = match ops.as_slice() {
            [s] => (s.clone(), ".".to_owned()),
            [s, d] => (s.clone(), d.clone()),
            _ => {
                self.fail(&mut r, name, "syntax_incorrect", BTreeMap::new(), 1);
                return r;
            }
        };
        let items = self.items(&src, false).unwrap_or_default();
        if items.is_empty() {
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
        let into = self.fs.stat(&dvp).is_ok_and(|m| m.kind == FileKind::Dir);
        if items.len() > 1 && !into {
            self.fail_path(&mut r, name, "path_not_found", &dst, 1);
            return r;
        }
        let (mut files, mut dirs) = (0u64, 0u64);
        for item in items {
            let leaf = item.shown.name().unwrap_or_default().to_owned();
            let target = if into {
                self.locate(&dshown.join(&leaf))
            } else {
                Ok((dvp.clone(), dshown.clone()))
            };
            let Ok((tvp, tshown)) = target else {
                continue;
            };
            let is_dir = item.meta.kind == FileKind::Dir;
            if is_dir && self.holds_cwd(&item.shown) {
                self.fail(&mut r, name, "in_use", BTreeMap::new(), 1);
                continue;
            }
            if tvp != item.vp
                && let Ok(existing) = self.fs.lstat(&tvp)
            {
                if existing.kind == FileKind::Dir || is_dir || self.read_only(&existing) {
                    self.fail_path(&mut r, name, "access_denied", &tshown.show(), 1);
                    continue;
                }
                if !yes && !self.may_overwrite(name, &tshown, io, &mut r).await {
                    continue;
                }
            }
            if tvp == item.vp {
                continue;
            }
            match self.fs.rename(&item.vp, &tvp) {
                Ok(()) => {
                    if is_dir {
                        dirs += 1;
                    } else {
                        files += 1;
                    }
                    self.report_move(&item.vp, &tvp);
                }
                Err(e) => self.fail_path(&mut r, name, Self::err_key(e, false), &dst, 1),
            }
        }
        for (count, is_dir) in [(files, false), (dirs, true)] {
            if count > 0 {
                let mut x = x1("count", count);
                x.insert("is_dir", Value::from(is_dir));
                self.say(&mut r, name, "moved", x);
            }
        }
        r
    }

    // ---------------------------------------------------------------------------------------
    // rmdir
    // ---------------------------------------------------------------------------------------

    pub(super) async fn b_rmdir(
        &mut self,
        name: &str,
        rest: &str,
        io: &mut dyn Interaction,
    ) -> Res {
        let args = split_args(rest, false);
        let (sw, ops) = switches(&args);
        let mut r = Res::default();
        if ops.is_empty() || sw.iter().any(|s| s != "s" && s != "q") {
            self.fail(&mut r, name, "syntax_incorrect", BTreeMap::new(), 1);
            return r;
        }
        let tree = sw.iter().any(|s| s == "s");
        let quiet = sw.iter().any(|s| s == "q");
        for op in &ops {
            let found = self
                .resolve(op)
                .and_then(|(vp, shown)| Ok((self.fs.lstat(&vp)?, vp, shown)));
            let (meta, vp, shown) = match found {
                Ok(f) => f,
                Err(e) => {
                    self.fail_path(&mut r, name, Self::err_key(e, true), op, 2);
                    continue;
                }
            };
            if meta.kind != FileKind::Dir {
                self.fail_path(&mut r, name, "invalid_directory", op, 1);
                continue;
            }
            if self.holds_cwd(&shown) || shown.comps.is_empty() {
                self.fail(&mut r, name, "in_use", BTreeMap::new(), 1);
                continue;
            }
            let done = if tree {
                if !quiet {
                    let Some(prompt) = self.text(name, "confirm", x1("path", shown.show())) else {
                        self.fail(&mut r, name, "access_denied", BTreeMap::new(), 1);
                        continue;
                    };
                    if !self.confirm(prompt, "y", io, &mut r).await {
                        continue;
                    }
                }
                self.fs.remove(&vp, true)
            } else {
                self.fs.remove_dir(&vp)
            };
            match done {
                Ok(()) => self.ctx.emit(ShellEvent::FileDeleted {
                    path: vp.to_string(),
                }),
                Err(e) => self.fail_path(&mut r, name, Self::err_key(e, true), op, 1),
            }
        }
        r
    }

    // ---------------------------------------------------------------------------------------
    // attrib
    // ---------------------------------------------------------------------------------------

    /// Every entry below `dir` (and `dir`'s own) matching `pattern`, preorder, bounded.
    pub(super) fn walk(&self, dir: &WinPath, pattern: &str, recursive: bool) -> Vec<Item> {
        let cap = self.ctx.limits.max_tree_entries;
        let mut todo = vec![dir.clone()];
        let mut out = Vec::new();
        let mut visited = 0usize;
        while let Some(d) = todo.pop() {
            visited += 1;
            if visited > cap || out.len() >= cap || self.ctx.meter.exhausted().is_some() {
                break;
            }
            let Ok((dir, d)) = self.locate(&d) else {
                continue;
            };
            for (name, meta) in self.matches_in(&d, pattern).unwrap_or_default() {
                out.push(Item {
                    shown: d.join(&name),
                    vp: dir.join(&name),
                    meta,
                });
            }
            if recursive {
                let mut subs: Vec<WinPath> = self
                    .matches_in(&d, "*")
                    .unwrap_or_default()
                    .into_iter()
                    .filter(|(_, m)| m.kind == FileKind::Dir)
                    .map(|(n, _)| d.join(&n))
                    .collect();
                subs.reverse();
                todo.extend(subs);
            }
        }
        out
    }

    pub(super) fn b_attrib(&mut self, name: &str, rest: &str) -> Res {
        let args = split_args(rest, false);
        let (mut set, mut clear) = (0u32, 0u32);
        let mut plain = Vec::new();
        for a in &args {
            let mut chars = a.chars();
            let sign = chars.next();
            let letter = chars.next().map(|c| c.to_ascii_lowercase());
            let bit = match letter {
                Some('r') => attribute::READONLY,
                Some('h') => attribute::HIDDEN,
                Some('s') => attribute::SYSTEM,
                Some('a') => attribute::ARCHIVE,
                _ => 0,
            };
            match sign {
                Some('+') if bit != 0 && chars.next().is_none() => set |= bit,
                Some('-') if bit != 0 && chars.next().is_none() => clear |= bit,
                _ => plain.push(a.clone()),
            }
        }
        let (sw, ops) = switches(&plain);
        let mut r = Res::default();
        if ops.len() > 1 || sw.iter().any(|s| !matches!(s.as_str(), "s" | "d" | "l")) {
            self.fail(&mut r, name, "syntax_incorrect", BTreeMap::new(), 1);
            return r;
        }
        let recursive = sw.iter().any(|s| s == "s");
        let with_dirs = sw.iter().any(|s| s == "d");
        let op = ops.first().cloned().unwrap_or_else(|| "*".to_owned());
        let Ok(wp) = self.parse_win(&op) else {
            self.fail_path(&mut r, name, "not_found", &op, 1);
            return r;
        };
        let named_dir = !has_wildcard(&op)
            && self
                .locate(&wp)
                .is_ok_and(|(vp, _)| self.fs.stat(&vp).is_ok_and(|m| m.kind == FileKind::Dir));
        let items: Vec<Item> = if named_dir && !recursive {
            self.items(&op, true).unwrap_or_default()
        } else {
            let pattern = wp.name().unwrap_or("*").to_owned();
            let wild = has_wildcard(&op);
            self.walk(&wp.parent(), &pattern, recursive)
                .into_iter()
                .filter(|i| i.meta.kind != FileKind::Dir || with_dirs || !wild)
                .collect()
        };
        if items.is_empty() {
            let shown = wp.show();
            self.fail_path(&mut r, name, "not_found", &shown, 1);
            return r;
        }
        for item in items {
            let bits = self.attributes_of(&item.meta);
            if set == 0 && clear == 0 {
                let mut x = x1("path", item.shown.show());
                x.insert("readonly", Value::from(bits & attribute::READONLY != 0));
                x.insert("hidden", Value::from(bits & attribute::HIDDEN != 0));
                x.insert("system", Value::from(bits & attribute::SYSTEM != 0));
                x.insert("archive", Value::from(bits & attribute::ARCHIVE != 0));
                self.say(&mut r, name, "entry", x);
                if r.missing.is_some() || r.stdout.len() > self.ctx.limits.max_output_bytes {
                    break;
                }
                continue;
            }
            // System and hidden files change only when that attribute is dealt with.
            let touched = set | clear;
            let stuck = [
                (attribute::SYSTEM, "not_resetting_system"),
                (attribute::HIDDEN, "not_resetting_hidden"),
            ]
            .into_iter()
            .find(|(bit, _)| bits & bit != 0 && touched & bit == 0);
            if let Some((_, key)) = stuck {
                let shown = item.shown.show();
                self.fail_path(&mut r, name, key, &shown, 1);
                continue;
            }
            if let Err(e) = self.fs.set_attributes(&item.vp, (bits | set) & !clear) {
                let shown = item.shown.show();
                self.fail_path(&mut r, name, Self::err_key(e, true), &shown, 1);
            }
        }
        r
    }

    // ---------------------------------------------------------------------------------------
    // xcopy
    // ---------------------------------------------------------------------------------------

    pub(super) async fn b_xcopy(
        &mut self,
        name: &str,
        rest: &str,
        io: &mut dyn Interaction,
    ) -> Res {
        let args = split_args(rest, false);
        let (sw, ops) = switches(&args);
        let has = |k: &str| sw.iter().any(|s| s == k);
        let mut r = Res::default();
        const KNOWN: &[&str] = &[
            "s", "e", "y", "-y", "i", "q", "h", "k", "c", "r", "f", "v", "z", "d", "g", "o", "x",
        ];
        let (src, dst) = match ops.as_slice() {
            [s] if sw.iter().all(|s| KNOWN.contains(&s.as_str())) => (s.clone(), ".".to_owned()),
            [s, d] if sw.iter().all(|s| KNOWN.contains(&s.as_str())) => (s.clone(), d.clone()),
            _ => {
                self.fail(&mut r, name, "syntax_incorrect", BTreeMap::new(), 4);
                return r;
            }
        };
        let recursive = has("s") || has("e");
        let Ok(swp) = self.parse_win(&src) else {
            self.fail_path(&mut r, name, "file_not_found", &src, 4);
            return r;
        };
        let source_dir = !has_wildcard(&src)
            && self
                .locate(&swp)
                .is_ok_and(|(vp, _)| self.fs.stat(&vp).is_ok_and(|m| m.kind == FileKind::Dir));
        let (root, pattern) = if source_dir {
            (swp.clone(), "*".to_owned())
        } else {
            (swp.parent(), swp.name().unwrap_or("*").to_owned())
        };
        let Ok((_, root)) = self.locate(&root) else {
            self.fail_path(&mut r, name, "file_not_found", &src, 4);
            return r;
        };
        let hidden = has("h");
        let items: Vec<Item> = self
            .walk(&root, &pattern, recursive)
            .into_iter()
            .filter(|i| hidden || self.visible(&i.meta))
            .collect();
        let files = items
            .iter()
            .filter(|i| i.meta.kind != FileKind::Dir)
            .count();
        if files == 0 && !(has("e") && source_dir) {
            self.fail_path(&mut r, name, "file_not_found", &src, 4);
            return r;
        }
        let Ok((dvp, dshown)) = self.resolve(&dst) else {
            self.fail_path(&mut r, name, "path_not_found", &dst, 4);
            return r;
        };
        let target = self.fs.stat(&dvp).ok();
        let mut into =
            target.as_ref().is_some_and(|m| m.kind == FileKind::Dir) || dst.ends_with(['\\', '/']);
        if target.is_none() && !into {
            if has("i") && (source_dir || has_wildcard(&src)) {
                into = true;
            } else {
                let Some(prompt) = self.text(name, "file_or_dir", x1("path", dshown.show())) else {
                    self.fail_path(&mut r, name, "path_not_found", &dst, 4);
                    return r;
                };
                if !io.shows_prompts() {
                    r.stdout.extend_from_slice(prompt.as_bytes());
                }
                let answer = io.ask(Vec::new(), prompt.into_bytes(), true).await;
                match answer
                    .as_deref()
                    .and_then(|a| a.first())
                    .map(u8::to_ascii_lowercase)
                {
                    Some(b'd') => into = true,
                    Some(b'f') => {}
                    _ => {
                        r.status = 2;
                        return r;
                    }
                }
            }
        }
        let mut count = 0u64;
        let mut budget = self.ctx.limits.max_file_bytes.saturating_mul(4);
        // The source walk was made before anything is written: copying a tree into itself
        // ends.
        for item in items {
            let rel: Vec<String> = item
                .shown
                .comps
                .get(root.comps.len()..)
                .unwrap_or_default()
                .to_vec();
            let mut to = dshown.clone();
            if into {
                to.comps.extend(rel.iter().cloned());
            }
            if to.comps.len() > self.ctx.limits.max_path_depth {
                continue;
            }
            if item.meta.kind == FileKind::Dir {
                if has("e") && into {
                    self.make_directories(&to);
                }
                continue;
            }
            if into {
                self.make_directories(&to.parent());
            }
            let Ok((tvp, tshown)) = self.locate(&to) else {
                continue;
            };
            if tvp == item.vp {
                self.fail(&mut r, name, "same_file", BTreeMap::new(), 4);
                break;
            }
            if let Ok(existing) = self.fs.stat(&tvp) {
                if !self.visible(&existing) || (self.read_only(&existing) && !has("r")) {
                    self.fail_path(&mut r, name, "access_denied", &tshown.show(), 4);
                    if has("c") {
                        continue;
                    }
                    break;
                }
                if !has("y") && !self.may_overwrite(name, &tshown, io, &mut r).await {
                    continue;
                }
            }
            let copied = self.read_file(&item.vp).and_then(|data| {
                budget = budget.checked_sub(data.len()).ok_or(FsError::NoSpace)?;
                self.write_file(&tvp, &data, false, WriteCause::Copy)
            });
            match copied {
                Ok(()) => {
                    count += 1;
                    if !has("q") {
                        let mut full = src.clone();
                        if !source_dir {
                            full = match src.rfind(['\\', '/', ':']) {
                                Some(i) => src.get(..=i).unwrap_or_default().to_owned(),
                                None => String::new(),
                            };
                        } else if !full.ends_with(['\\', '/']) {
                            full.push('\\');
                        }
                        full.push_str(&rel.join("\\"));
                        self.say(&mut r, name, "file", x1("path", full));
                    }
                }
                Err(e) => {
                    self.fail_path(&mut r, name, Self::err_key(e, false), &dst, 4);
                    break;
                }
            }
        }
        self.say(&mut r, name, "copied", x1("count", count));
        r
    }

    /// Creates a directory and its missing parents; errors show when the file is written.
    fn make_directories(&mut self, dir: &WinPath) {
        let mut cur = WinPath {
            drive: dir.drive,
            comps: Vec::new(),
        };
        for c in &dir.comps {
            cur = cur.join(c);
            if let Ok((vp, _)) = self.locate(&cur)
                && self.fs.lstat(&vp).is_err()
            {
                let who = self.creator(0o755);
                let _ = self.fs.mkdir(&vp, who);
            }
        }
    }
}
