//! Commands that change the virtual filesystem beyond RFC 959: `MFMT`, the `SITE`
//! sub-commands of ProFTPD's `mod_site_misc` (`MKDIR`, `RMDIR`, `SYMLINK`, `UTIME`,
//! `CHGRP`), and the filesystem walks they and `SITE CPTO` need. Everything stays inside the
//! session's [`FtpFileSystem`]; each walk is bounded by `limits.max_listing_entries`.

use std::collections::BTreeMap;
use std::sync::Arc;

use crate::events::{FsOp, FtpEventKind};
use crate::fs::{FileKind, FileMeta, FsError, FtpFileSystem, WriteMode};
use crate::path::FtpPath;
use crate::persona::{ErrorTexts, MffReplies, MfmtReplies, SiteCopy, SiteOp, format_unix};
use crate::session::{Change, Extra, Flow, Session, days_from_civil};

/// Which `SITE` sub-command of [`SiteOp`] shape is run.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SiteVerb {
    Chgrp,
    Utime,
    Mkdir,
    Rmdir,
    Symlink,
}

impl ErrorTexts {
    /// The words for one failure.
    pub(crate) fn of(&self, e: &FsError) -> &str {
        match e {
            FsError::NotFound => &self.not_found,
            FsError::PermissionDenied => &self.permission_denied,
            FsError::NotADirectory => &self.not_a_directory,
            FsError::IsADirectory => &self.is_directory,
            FsError::AlreadyExists => &self.exists,
            FsError::NotEmpty => &self.not_empty,
            FsError::Busy => self.busy.as_ref().unwrap_or(&self.other),
            FsError::InvalidArgument => self.invalid_argument.as_ref().unwrap_or(&self.other),
            FsError::NameTooLong => self.name_too_long.as_ref().unwrap_or(&self.other),
            FsError::NoSpace | FsError::ReadOnly | FsError::Unsupported | FsError::Other(_) => {
                &self.other
            }
        }
    }
}

/// The first and last second an ext4 filesystem keeps.
const EXT4_TIMES: (i64, i64) = (i32::MIN as i64, 0x3_7FFF_FFFF);

/// `YYYYMMDDhhmm[ss]` as Unix seconds; `None` when it is not a date.
fn civil_time(t: &[u8]) -> Option<i64> {
    civil(t, false)
}

/// [`civil_time`]; with `normalise`, month and day 0 and a day past the end of its month are
/// counted on as `mktime` does, and the result is clamped to [`EXT4_TIMES`].
fn civil(t: &[u8], normalise: bool) -> Option<i64> {
    let field = |from: usize, to: usize| -> Option<i64> {
        let d = t.get(from..to)?;
        d.iter()
            .all(u8::is_ascii_digit)
            .then(|| d.iter().fold(0i64, |n, &b| n * 10 + i64::from(b - b'0')))
    };
    let year = field(0, 4)?;
    let month = field(4, 6)?;
    let day = field(6, 8)?;
    let hour = field(8, 10)?;
    let minute = field(10, 12)?;
    let second = match t.len() {
        12 => 0,
        14 => field(12, 14)?,
        _ => return None,
    };
    if normalise {
        if month > 12 || day > 31 || hour > 23 || minute > 59 || second > 59 {
            return None;
        }
    } else if !(1..=12).contains(&month) || hour > 23 || minute > 59 || second > 61 {
        return None;
    }
    let (year, month) = if month == 0 {
        (year - 1, 12)
    } else {
        (year, month)
    };
    let first = days_from_civil(year, month);
    let next = if month == 12 {
        days_from_civil(year + 1, 1)
    } else {
        days_from_civil(year, month + 1)
    };
    if !normalise && (day < 1 || day > next - first) {
        return None;
    }
    let secs = (first + day - 1) * 86_400 + hour * 3_600 + minute * 60 + second;
    Some(if normalise {
        secs.clamp(EXT4_TIMES.0, EXT4_TIMES.1)
    } else {
        secs
    })
}

/// One symbolic clause (`[ugoa]*[+-=][rwxst]+`) applied to `mode`, as ProFTPD's `SITE CHMOD`
/// reads it: `s` is set-user-ID whoever it is given to, and `=` replaces the whole mode.
pub(crate) fn symbolic_mode(mode: u32, text: &[u8], umask: u32) -> Option<u32> {
    let mut who = 0u32;
    let mut rest = text;
    while let Some((&c, tail)) = rest.split_first() {
        who |= match c {
            b'u' => 0o700,
            b'g' => 0o070,
            b'o' => 0o007,
            b'a' => 0o777,
            _ => break,
        };
        rest = tail;
    }
    let (&op, perms) = rest.split_first()?;
    if !matches!(op, b'+' | b'-' | b'=') || perms.is_empty() {
        return None;
    }
    let mut bits = 0u32;
    let mut special = 0u32;
    for &c in perms {
        match c {
            b'r' => bits |= 0o444,
            b'w' => bits |= 0o222,
            b'x' => bits |= 0o111,
            b's' => special |= 0o4000,
            b't' => special |= 0o1000,
            _ => return None,
        }
    }
    // With nobody named, the umask holds bits back.
    let mask = if who == 0 { 0o777 & !umask } else { who };
    let bits = (bits & mask) | special;
    Some(match op {
        b'+' => mode | bits,
        b'-' => mode & !bits,
        _ => bits,
    })
}

/// One fact of an `MFF` command.
enum FactChange<'a> {
    Modify(i64),
    Mode(u32),
    Group(&'a [u8]),
}

/// The first word and what follows the space after it.
fn two_words(v: &[u8]) -> (&[u8], &[u8]) {
    match v.iter().position(|&b| b == b' ') {
        Some(i) => (
            v.get(..i).unwrap_or_default(),
            v.get(i.saturating_add(1)..).unwrap_or_default(),
        ),
        None => (v, &[]),
    }
}

impl Session {
    /// The words `{reason}` takes for `e`.
    pub(crate) fn reason(&self, e: &FsError) -> String {
        self.persona
            .error_texts
            .as_ref()
            .map_or_else(String::new, |t| t.of(e).to_owned())
    }

    /// `stat` as the session's user sees it: every directory on the way must exist and be
    /// searchable.
    pub(crate) async fn examine(
        &mut self,
        fs: &dyn FtpFileSystem,
        path: &FtpPath,
    ) -> Result<FileMeta, FsError> {
        if self.unix.is_some() {
            let mut at = FtpPath::root();
            for c in path.components() {
                let m = fs.stat(&at).await?;
                if !m.is_dir() {
                    return Err(FsError::NotADirectory);
                }
                if !self.may(&m, 1) {
                    return Err(FsError::PermissionDenied);
                }
                at = at.join(c);
            }
        }
        fs.stat(path).await
    }

    /// `MFF <fact>=<value>;... <path>`: `modify`, `UNIX.mode` and `UNIX.group`.
    pub(crate) async fn cmd_mff(&mut self, arg: Option<&[u8]>, r: &MffReplies) -> Flow {
        let all = arg.unwrap_or_default();
        let (facts, path_raw) = two_words(all);
        if facts.is_empty() || path_raw.is_empty() {
            return self.reply(&r.bad_argument, &Extra::default()).await;
        }
        let mut changes = Vec::new();
        for fact in facts.split(|&b| b == b';').filter(|f| !f.is_empty()) {
            let eq = fact.iter().position(|&b| b == b'=').unwrap_or(fact.len());
            let name = fact.get(..eq).unwrap_or_default();
            let value = fact.get(eq.saturating_add(1)..).unwrap_or_default();
            let change = if name.eq_ignore_ascii_case(b"modify") {
                civil_time(value).map(FactChange::Modify)
            } else if name.eq_ignore_ascii_case(b"unix.mode") {
                std::str::from_utf8(value)
                    .ok()
                    .filter(|v| !v.is_empty() && v.len() <= 4)
                    .and_then(|v| u32::from_str_radix(v, 8).ok())
                    .map(FactChange::Mode)
            } else if name.eq_ignore_ascii_case(b"unix.group") {
                Some(FactChange::Group(value))
            } else {
                let x = Extra {
                    arg: Some(fact),
                    ..Extra::default()
                };
                return self.reply(&r.unknown_fact, &x).await;
            };
            let Some(change) = change else {
                let x = Extra {
                    arg: Some(value),
                    ..Extra::default()
                };
                return self.reply(&r.bad_value, &x).await;
            };
            // Each kind of change once: a later one replaces an earlier one.
            changes.retain(|c| std::mem::discriminant(c) != std::mem::discriminant(&change));
            changes.push(change);
        }
        let x = Extra {
            arg: Some(path_raw),
            ..Extra::default()
        };
        let (Some(target), Some(fs)) = (self.site_path(path_raw), self.fs()) else {
            return self.reply(&r.fail, &x).await;
        };
        if let Err(e) = self.examine(fs.as_ref(), &target).await {
            let reply = match &r.fail_other {
                Some(o) if e != FsError::NotFound => o,
                _ => &r.fail,
            };
            return self.refused(reply, &x, &e).await;
        }
        for change in changes {
            let (op, to, res) = match change {
                FactChange::Modify(t) => {
                    let res = self.set_time_of(fs.as_ref(), &target, t).await;
                    (FsOp::SetTime, t.to_string(), res)
                }
                FactChange::Mode(mode) => {
                    let allowed = self.can_write(&target, false)
                        && fs.stat(&target).await.is_ok_and(|m| self.owns(&m));
                    let res = if allowed {
                        fs.set_mode(&target, mode).await
                    } else {
                        Err(FsError::PermissionDenied)
                    };
                    (FsOp::Chmod, format!("{mode:o}"), res)
                }
                FactChange::Group(g) => {
                    let res = self
                        .change_group(fs.as_ref(), &target, g, &BTreeMap::new())
                        .await;
                    let to = String::from_utf8_lossy(g).into_owned();
                    (FsOp::ChangeGroup, to, res)
                }
            };
            self.emit(FtpEventKind::FsChange {
                op,
                path: target.display_lossy(),
                to: Some(to),
                error: res.clone().err(),
            });
            if res.is_err() {
                return self.reply(&r.denied, &x).await;
            }
        }
        let x = Extra {
            arg: Some(all),
            ..Extra::default()
        };
        self.reply(&r.ok, &x).await
    }

    /// `MFMT <YYYYMMDDhhmmss> <path>`.
    pub(crate) async fn cmd_mfmt(&mut self, arg: Option<&[u8]>, r: &MfmtReplies) -> Flow {
        let (time_raw, path_raw) = two_words(arg.unwrap_or_default());
        if time_raw.is_empty() || path_raw.is_empty() {
            return self.reply(&r.bad_argument, &Extra::default()).await;
        }
        if time_raw.len() != 14 || !time_raw.iter().all(u8::is_ascii_digit) {
            let x = Extra {
                arg: Some(time_raw),
                ..Extra::default()
            };
            return self.reply(&r.bad_time, &x).await;
        }
        let x = Extra {
            arg: Some(path_raw),
            ..Extra::default()
        };
        let Some(time) = civil_time(time_raw) else {
            return self.reply(&r.bad_date, &x).await;
        };
        let (Some(target), Some(fs)) = (self.site_path(path_raw), self.fs()) else {
            return self.reply(&r.fail, &x).await;
        };
        let meta = match self.examine(fs.as_ref(), &target).await {
            Ok(m) => m,
            Err(e) => {
                let reply = match &r.fail_other {
                    Some(o) if e != FsError::NotFound => o,
                    _ => &r.fail,
                };
                return self.refused(reply, &x, &e).await;
            }
        };
        let res = if self.can_write(&target, false) && self.owns(&meta) {
            fs.set_mtime(&target, time).await
        } else {
            Err(FsError::PermissionDenied)
        };
        self.emit(FtpEventKind::FsChange {
            op: FsOp::SetTime,
            path: target.display_lossy(),
            to: Some(time.to_string()),
            error: res.clone().err(),
        });
        match res {
            Ok(()) => {
                let shown = format_unix(&r.format, time, 0).unwrap_or_default();
                let x = Extra {
                    mtime: Some(&shown),
                    ..x
                };
                self.reply(&r.ok, &x).await
            }
            Err(_) => self.reply(&r.denied, &x).await,
        }
    }

    /// One `SITE` sub-command with a [`SiteOp`]. `site_arg` is everything after `SITE`,
    /// `rest` what follows the sub-command.
    pub(crate) async fn site_op(
        &mut self,
        verb: SiteVerb,
        site_arg: &[u8],
        rest: Option<&[u8]>,
        r: &SiteOp,
    ) -> Flow {
        let x = Extra {
            site_arg: Some(site_arg),
            arg: rest,
            ..Extra::default()
        };
        let rest = rest.unwrap_or_default();
        let (mut first, mut second) = two_words(rest);
        let (utc_form, normalises, symlink_absolute, groups) =
            self.persona.commands.site.as_ref().map_or(
                (false, false, false, Default::default()),
                |s| {
                    (
                        s.utime_utc_form,
                        s.utime_normalises,
                        s.symlink_absolute,
                        s.groups.clone(),
                    )
                },
            );
        // `<path> <atime> <mtime> <ctime> UTC`: the path comes first, and the second time
        // is that of modification. Five words ending in `UTC` are this form whatever they
        // hold, and the times are looked at before the path.
        if verb == SiteVerb::Utime && utc_form {
            let words: Vec<&[u8]> = rest
                .split(|&b| b == b' ')
                .filter(|w| !w.is_empty())
                .collect();
            if let [path, a, m, c, zone] = words.as_slice()
                && zone.eq_ignore_ascii_case(b"UTC")
            {
                if ![a, m, c].iter().all(|t| civil(t, normalises).is_some()) {
                    let r = r.bad_value.as_ref().unwrap_or(&r.bad_argument);
                    return self.reply(r, &x).await;
                }
                (first, second) = (m, path);
            }
        }
        let two_parameters = matches!(verb, SiteVerb::Chgrp | SiteVerb::Utime | SiteVerb::Symlink);
        if first.is_empty() || (two_parameters && second.is_empty()) {
            return self.reply(&r.bad_argument, &x).await;
        }
        let operand = match verb {
            SiteVerb::Chgrp | SiteVerb::Utime => second,
            SiteVerb::Mkdir | SiteVerb::Rmdir => rest,
            SiteVerb::Symlink => first,
        };
        let x = Extra {
            operand: Some(operand),
            ..x
        };
        let time = if verb == SiteVerb::Utime {
            match civil(first, normalises) {
                Some(t) => t,
                None => {
                    let r = r.bad_value.as_ref().unwrap_or(&r.bad_argument);
                    return self.reply(r, &x).await;
                }
            }
        } else {
            0
        };
        let named = if verb == SiteVerb::Symlink {
            second
        } else {
            operand
        };
        let (Some(target), Some(fs)) = (self.site_path(named), self.fs()) else {
            return self.reply(&r.fail, &x).await;
        };
        let shown = self.display(&target);
        let x = Extra {
            path: Some(&shown),
            ..x
        };
        let named = match verb {
            SiteVerb::Chgrp => Some("CHGRP"),
            SiteVerb::Utime => Some("UTIME"),
            SiteVerb::Symlink => Some("SYMLINK"),
            SiteVerb::Mkdir | SiteVerb::Rmdir => None,
        };
        if let Some(name) = named
            && let Some(e) = self.way_error(fs.as_ref(), &target, name).await
        {
            return self.refused(&r.fail, &x, &e).await;
        }
        let outcome = match verb {
            SiteVerb::Chgrp => {
                self.change_group(fs.as_ref(), &target, first, &groups)
                    .await
            }
            SiteVerb::Utime => self.set_time_of(fs.as_ref(), &target, time).await,
            SiteVerb::Mkdir => self.make_path(fs.as_ref(), &target).await,
            SiteVerb::Rmdir => self.remove_tree(fs.as_ref(), &target).await,
            SiteVerb::Symlink => {
                self.link(fs.as_ref(), first, &target, symlink_absolute)
                    .await
            }
        };
        let (op, to) = match verb {
            SiteVerb::Chgrp => (
                FsOp::ChangeGroup,
                Some(String::from_utf8_lossy(first).into_owned()),
            ),
            SiteVerb::Utime => (FsOp::SetTime, Some(time.to_string())),
            SiteVerb::Mkdir => (FsOp::Mkdir, None),
            SiteVerb::Rmdir => (FsOp::Rmdir, None),
            SiteVerb::Symlink => (
                FsOp::Symlink,
                Some(String::from_utf8_lossy(first).into_owned()),
            ),
        };
        self.emit(FtpEventKind::FsChange {
            op,
            path: target.display_lossy(),
            to,
            error: outcome.clone().err(),
        });
        match outcome {
            Ok(()) => self.reply(&r.ok, &x).await,
            Err(e) => {
                let why = self.reason(&e);
                let x = Extra {
                    reason: Some(&why),
                    ..x
                };
                match (&e, &r.denied) {
                    (FsError::PermissionDenied, Some(d)) => self.reply(d, &x).await,
                    _ => self.reply(&r.fail, &x).await,
                }
            }
        }
    }

    /// The group of the session's home directory, the only one `CHGRP` may give.
    async fn own_group(&mut self, fs: &dyn FtpFileSystem) -> Option<String> {
        let home = self.home.clone();
        fs.stat(&home).await.ok().map(|m| m.group)
    }

    async fn change_group(
        &mut self,
        fs: &dyn FtpFileSystem,
        target: &FtpPath,
        group: &[u8],
        groups: &BTreeMap<String, u32>,
    ) -> Result<(), FsError> {
        let meta = self.examine(fs, target).await?;
        let own = self.own_group(fs).await;
        let mine = if groups.is_empty() {
            own.is_some_and(|g| g.as_bytes() == group)
        } else {
            let own_gid = own.as_deref().and_then(|g| groups.get(g)).copied();
            let digits = group.strip_prefix(b"-").unwrap_or(group);
            if digits.first().is_some_and(u8::is_ascii_digit) {
                if !digits.iter().all(u8::is_ascii_digit) {
                    return Err(FsError::InvalidArgument);
                }
                let n = std::str::from_utf8(group)
                    .ok()
                    .and_then(|g| g.parse::<i64>().ok());
                // `-1` (and its unsigned twin) changes nothing.
                matches!(n, Some(-1))
                    || matches!(n, Some(n) if n == i64::from(u32::MAX))
                    || n.is_some_and(|n| own_gid.map(i64::from) == Some(n))
            } else {
                let name = std::str::from_utf8(group).map_err(|_| FsError::InvalidArgument)?;
                let gid = groups.get(name).ok_or(FsError::InvalidArgument)?;
                own_gid == Some(*gid)
            }
        };
        // The session's own files and its own group: nothing changes.
        if self.can_write(target, false) && self.owns(&meta) && mine {
            Ok(())
        } else {
            Err(FsError::PermissionDenied)
        }
    }

    async fn set_time_of(
        &mut self,
        fs: &dyn FtpFileSystem,
        target: &FtpPath,
        time: i64,
    ) -> Result<(), FsError> {
        let meta = self.examine(fs, target).await?;
        if !(self.can_write(target, false) && self.owns(&meta)) {
            return Err(FsError::PermissionDenied);
        }
        fs.set_mtime(target, time).await
    }

    /// `mkdir -p`.
    async fn make_path(&mut self, fs: &dyn FtpFileSystem, target: &FtpPath) -> Result<(), FsError> {
        let now = self.now_unix();
        let mut at = FtpPath::root();
        for c in target.components() {
            at = at.join(c);
            match self.examine(fs, &at).await {
                Ok(m) if m.is_dir() => continue,
                Ok(_) => return Err(FsError::NotADirectory),
                Err(FsError::NotFound) => {}
                Err(e) => return Err(e),
            }
            if !(self.can_write(&at, false) && self.unix_allows(fs, &at, Change::Entry).await) {
                return Err(FsError::PermissionDenied);
            }
            fs.mkdir(&at, now).await?;
            self.claim_new(fs, &at, 0o777).await;
            self.touch_parent(fs, &at).await;
        }
        Ok(())
    }

    /// Removes a directory and what is in it, deepest first.
    async fn remove_tree(
        &mut self,
        fs: &dyn FtpFileSystem,
        target: &FtpPath,
    ) -> Result<(), FsError> {
        let meta = self.examine(fs, target).await?;
        if !meta.is_dir() {
            return Err(FsError::NotADirectory);
        }
        let max = self.persona.limits.max_listing_entries;
        let mut found = vec![(target.clone(), true)];
        let mut next = 0;
        while let Some((path, is_dir)) = found.get(next).cloned() {
            next += 1;
            if !(self.can_write(&path, false) && self.unix_allows(fs, &path, Change::Entry).await) {
                return Err(FsError::PermissionDenied);
            }
            if !is_dir {
                continue;
            }
            for e in fs.list(&path, max).await? {
                if found.len() >= max {
                    return Err(FsError::NoSpace);
                }
                found.push((path.join(&e.name), e.meta.is_dir()));
            }
        }
        // Children were found after their parents.
        for (path, is_dir) in found.iter().rev() {
            if *is_dir {
                fs.remove_dir(path).await?;
            } else {
                fs.remove_file(path).await?;
            }
        }
        self.touch_parent(fs, target).await;
        Ok(())
    }

    /// A symbolic link at `target` to `source`, which must exist.
    async fn link(
        &mut self,
        fs: &dyn FtpFileSystem,
        source: &[u8],
        target: &FtpPath,
        absolute: bool,
    ) -> Result<(), FsError> {
        let from = self.site_path(source).ok_or(FsError::NotFound)?;
        self.examine(fs, &from).await?;
        if !(self.can_write(target, false) && self.unix_allows(fs, target, Change::Entry).await) {
            return Err(FsError::PermissionDenied);
        }
        let recorded = if absolute {
            self.display(&from)
        } else {
            source.to_vec()
        };
        let now = self.now_unix();
        fs.symlink(target, &recorded, now).await?;
        self.claim_link(fs, target).await;
        self.touch_parent(fs, target).await;
        Ok(())
    }

    /// Why the way to `path` cannot be walked, as the reply to `verb` tells it. `None` when
    /// it can, and always without `commands.walk_errors`.
    pub(crate) async fn way_error(
        &mut self,
        fs: &dyn FtpFileSystem,
        path: &FtpPath,
        verb: &str,
    ) -> Option<FsError> {
        let p = Arc::clone(&self.persona);
        let w = p.commands.walk_errors.as_ref()?;
        let mut at = FtpPath::root();
        let mut why = None;
        for c in path.components() {
            why = match fs.stat(&at).await {
                Ok(m) if !m.is_dir() => Some(FsError::NotADirectory),
                Ok(m) if !self.may(&m, 1) => Some(FsError::PermissionDenied),
                Ok(_) => None,
                Err(e) => Some(e),
            };
            if why.is_some() {
                break;
            }
            at = at.join(c);
        }
        let listed = |verbs: &[String]| verbs.iter().any(|v| v == verb);
        match why? {
            FsError::NotADirectory if listed(&w.missing_for_not_a_directory) => {
                Some(FsError::NotFound)
            }
            FsError::PermissionDenied if listed(&w.missing_for_denied) => Some(FsError::NotFound),
            e => Some(e),
        }
    }

    /// What the name `path` itself is, a symbolic link not followed.
    pub(crate) async fn lstat(
        &mut self,
        fs: &dyn FtpFileSystem,
        path: &FtpPath,
    ) -> Result<FileMeta, FsError> {
        if let Some(name) = path.name() {
            let parent = path.parent();
            // The directories on the way must be there and searchable.
            self.examine(fs, &parent).await?;
            let max = self.persona.limits.max_listing_entries;
            if let Some(e) = fs
                .list(&parent, max)
                .await?
                .into_iter()
                .find(|e| e.name == name)
                && matches!(e.meta.kind, FileKind::Symlink { .. })
            {
                return Ok(e.meta);
            }
        }
        self.examine(fs, path).await
    }

    /// Copies a file, or with `directories` a directory and what is in it, for `SITE CPTO`
    /// and `SITE COPY`. The whole copy is at most `max_bytes`. Symbolic links are copied as
    /// links where `copies_links`, and left out otherwise. A directory is merged into an
    /// existing one where `merges_directories`, with the parents of the destination made.
    pub(crate) async fn copy_node(
        &mut self,
        fs: &dyn FtpFileSystem,
        from: &FtpPath,
        to: &FtpPath,
        c: &SiteCopy,
    ) -> Result<(), FsError> {
        let meta = if c.copies_links {
            self.lstat(fs, from).await?
        } else {
            self.examine(fs, from).await?
        };
        if !matches!(meta.kind, FileKind::Symlink { .. }) && !self.may(&meta, 4) {
            return Err(FsError::PermissionDenied);
        }
        if c.invalid_sources.iter().any(|p| FtpPath::parse(p) == *from) {
            return Err(FsError::InvalidArgument);
        }
        if meta.is_dir() && !c.directories {
            return Err(FsError::PermissionDenied);
        }
        let merge = meta.is_dir() && c.merges_directories;
        if merge {
            // The missing parents of the destination are made, as far as they may be.
            let parent = to.parent();
            if fs.stat(&parent).await.is_err() {
                self.make_path(fs, &parent).await?;
            }
        }
        let parent = self.examine(fs, &to.parent()).await?;
        if !parent.is_dir() {
            return Err(FsError::NotADirectory);
        }
        let existing = fs.stat(to).await.ok();
        if existing.as_ref().is_some_and(FileMeta::is_dir) && !merge {
            return Err(FsError::IsADirectory);
        }
        if !self.unix_allows(fs, to, Change::Content).await {
            return Err(FsError::PermissionDenied);
        }
        if meta.is_dir() && !c.merges_directories && to.starts_with(from) {
            return Err(FsError::PermissionDenied);
        }
        let now = self.now_unix();
        let max = self.persona.limits.max_listing_entries;
        let mut queue = vec![(from.clone(), to.clone(), meta)];
        let mut next = 0;
        let mut total = 0u64;
        while let Some((from, into, meta)) = queue.get(next).cloned() {
            next += 1;
            let new = fs.stat(&into).await.is_err();
            if let FileKind::Symlink { target } = &meta.kind {
                if !new {
                    fs.remove_file(&into).await?;
                }
                fs.symlink(&into, target, now).await?;
                self.claim_link(fs, &into).await;
                self.touch_parent(fs, &into).await;
                continue;
            }
            if meta.is_dir() {
                if new {
                    fs.mkdir(&into, now).await?;
                }
                if !self.may(&meta, 4) {
                    return Err(FsError::PermissionDenied);
                }
                for e in fs.list(&from, max).await? {
                    if queue.len() >= max {
                        return Err(FsError::NoSpace);
                    }
                    if matches!(e.meta.kind, FileKind::Symlink { .. }) && !c.copies_links {
                        continue;
                    }
                    let child = from.join(&e.name);
                    // A directory copied into itself does not copy its own copy.
                    if child == *to {
                        continue;
                    }
                    queue.push((child, into.join(&e.name), e.meta));
                }
            } else {
                if !self.may(&meta, 4) {
                    return Err(FsError::PermissionDenied);
                }
                total = total.saturating_add(meta.size);
                if total > c.max_bytes {
                    return Err(FsError::NoSpace);
                }
                copy_file(fs, &from, &into, meta.size, now).await?;
            }
            if new {
                self.claim_new(fs, &into, if meta.is_dir() { 0o777 } else { 0o666 })
                    .await;
                if c.keeps_mode && !meta.is_dir() {
                    // A filesystem that keeps no modes is left as it is.
                    let _ = fs.set_mode(&into, meta.mode & 0o777).await;
                }
                self.touch_parent(fs, &into).await;
            }
        }
        Ok(())
    }
}

/// Copies one file inside the filesystem, a piece at a time.
async fn copy_file(
    fs: &dyn FtpFileSystem,
    from: &FtpPath,
    to: &FtpPath,
    size: u64,
    now: i64,
) -> Result<(), FsError> {
    let mut w = fs.open_write(to, WriteMode::Store, 0, now).await?;
    let mut off = 0u64;
    while off < size {
        let want = usize::try_from((size - off).min(64 * 1024)).unwrap_or(64 * 1024);
        let chunk = fs.read(from, off, want).await?;
        if chunk.is_empty() {
            break;
        }
        off = off.saturating_add(chunk.len() as u64);
        w.write(&chunk).await?;
    }
    w.finish().await
}

#[cfg(test)]
mod tests {
    use super::civil_time;

    #[test]
    fn dates() {
        assert_eq!(civil_time(b"19700101000000"), Some(0));
        assert_eq!(civil_time(b"197001010001"), Some(60));
        assert_eq!(civil_time(b"20240229120000"), Some(1_709_208_000));
        assert_eq!(civil_time(b"20230229120000"), None);
        assert_eq!(civil_time(b"20251301000000"), None);
        assert_eq!(civil_time(b"2025"), None);
        assert_eq!(civil_time(b"2025010100000x"), None);
    }

    proptest::proptest! {
        #[test]
        fn civil_time_never_panics(
            t in proptest::collection::vec(proptest::prelude::any::<u8>(), 0..20),
        ) {
            let _ = civil_time(&t);
        }

        #[test]
        fn digit_times_never_panic(t in "[0-9]{12}|[0-9]{14}") {
            let _ = civil_time(t.as_bytes());
        }
    }
}
