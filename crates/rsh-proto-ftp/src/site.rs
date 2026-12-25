//! Commands that change the virtual filesystem beyond RFC 959: `MFMT`, the `SITE`
//! sub-commands of ProFTPD's `mod_site_misc` (`MKDIR`, `RMDIR`, `SYMLINK`, `UTIME`,
//! `CHGRP`), and the filesystem walks they and `SITE CPTO` need. Everything stays inside the
//! session's [`FtpFileSystem`]; each walk is bounded by `limits.max_listing_entries`.

use std::collections::BTreeMap;
use std::sync::Arc;

use crate::events::{FsOp, FtpEventKind};
use crate::fs::{DirEntry, FileKind, FileMeta, FsError, FtpFileSystem, WriteMode};
use crate::path::FtpPath;
use crate::persona::{ErrorTexts, MffReplies, MfmtReplies, SiteCopy, SiteOp, format_unix};
use crate::session::{Change, Extra, Flow, Session, days_from_civil};

/// How many directories deep `SITE RMDIR` goes, links followed, before it gives up.
const MAX_REMOVE_DEPTH: usize = 64;

/// Why a copy failed, where the words for it are not always the error's own.
#[derive(Clone, Debug)]
pub(crate) enum CopyError {
    /// The directory that was to take a directory copy could not be made.
    Destination(FsError),
    /// A directory to be copied may not be read.
    Unreadable,
    Other(FsError),
}

impl CopyError {
    /// The filesystem error behind it.
    pub(crate) fn cause(&self) -> FsError {
        match self {
            CopyError::Destination(e) | CopyError::Other(e) => e.clone(),
            CopyError::Unreadable => FsError::PermissionDenied,
        }
    }
}

impl From<FsError> for CopyError {
    fn from(e: FsError) -> Self {
        CopyError::Other(e)
    }
}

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

/// `YYYYMMDDhhmmss` read as `sscanf` reads `%4d%2d%2d%2d%2d%2d`: each field needs a digit
/// and takes no more than its width, and what follows the last one is ignored. The month,
/// day and hour must be possible ones, minutes and seconds carry over, and nothing before
/// 1970 is accepted.
fn loose_time(t: &[u8]) -> Option<i64> {
    let mut rest = t;
    let mut fields = [0i64; 6];
    for (field, width) in fields.iter_mut().zip([4usize, 2, 2, 2, 2, 2]) {
        let n = rest
            .iter()
            .take(width)
            .take_while(|b| b.is_ascii_digit())
            .count();
        if n == 0 {
            return None;
        }
        let (digits, after) = rest.split_at_checked(n)?;
        *field = digits
            .iter()
            .fold(0, |v, &b| v * 10 + i64::from(b.wrapping_sub(b'0')));
        rest = after;
    }
    let [year, month, day, hour, minute, second] = fields;
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) || hour > 23 {
        return None;
    }
    let days = days_from_civil(year, month) + day - 1;
    let secs = days * 86_400 + hour * 3_600 + minute * 60 + second;
    (secs >= 0).then(|| secs.min(EXT4_TIMES.1))
}

/// The text before the first `.`.
fn before_dot(t: &[u8]) -> &[u8] {
    t.split(|&b| b == b'.').next().unwrap_or_default()
}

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
        if self.unix.is_none() {
            return fs.stat(path).await;
        }
        let walk = fs.walk(path, true).await;
        match self.walk_refusal(&walk) {
            Some(e) => Err(e),
            None => walk.node,
        }
    }

    /// `MFF <fact>=<value>;... <path>`: `modify`, `UNIX.mode` and `UNIX.group`.
    pub(crate) async fn cmd_mff(&mut self, arg: Option<&[u8]>, r: &MffReplies) -> Flow {
        let all = arg.unwrap_or_default();
        let (facts, path_raw) = two_words(all);
        if path_raw.is_empty() || (facts.is_empty() && !r.loose_values) {
            return self.reply(&r.bad_argument, &Extra::default()).await;
        }
        if r.loose_values && !facts.is_empty() && !facts.contains(&b';') {
            let x = Extra {
                arg: Some(facts),
                ..Extra::default()
            };
            return self.refused(&r.fail, &x, &FsError::InvalidArgument).await;
        }
        let mut changes = Vec::new();
        // Where the echo of the facts ends: at the `.` of the first `modify` that has one.
        let mut echo_end = None;
        let mut next = 0usize;
        for fact in facts.split(|&b| b == b';') {
            let start = next;
            next = next.saturating_add(fact.len()).saturating_add(1);
            if fact.is_empty() {
                continue;
            }
            let eq = fact.iter().position(|&b| b == b'=').unwrap_or(fact.len());
            let name = fact.get(..eq).unwrap_or_default();
            let value = fact.get(eq.saturating_add(1)..).unwrap_or_default();
            // What a refusal of this value names.
            let mut at_fault = if r.loose_values { path_raw } else { value };
            let change = if name.eq_ignore_ascii_case(b"modify") {
                if !r.loose_values {
                    civil_time(value).map(FactChange::Modify)
                } else if value.len() < 14 {
                    at_fault = value;
                    None
                } else {
                    let shown = before_dot(value);
                    if shown.len() < value.len() && echo_end.is_none() {
                        let dot = eq.saturating_add(1).saturating_add(shown.len());
                        echo_end = Some(start.saturating_add(dot));
                    }
                    loose_time(shown).map(FactChange::Modify)
                }
            } else if name.eq_ignore_ascii_case(b"unix.mode") {
                if r.loose_values {
                    value
                        .iter()
                        .all(|b| (b'0'..=b'7').contains(b))
                        .then(|| {
                            value.iter().fold(0u32, |m, &b| {
                                (m << 3 | u32::from(b.wrapping_sub(b'0'))) & 0o7777
                            })
                        })
                        .map(FactChange::Mode)
                } else {
                    std::str::from_utf8(value)
                        .ok()
                        .filter(|v| !v.is_empty() && v.len() <= 4)
                        .and_then(|v| u32::from_str_radix(v, 8).ok())
                        .map(FactChange::Mode)
                }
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
                    arg: Some(at_fault),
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
                    let persona = Arc::clone(&self.persona);
                    let none = BTreeMap::new();
                    let groups = persona.commands.site.as_ref().map_or(&none, |s| &s.groups);
                    let res = self.change_group(fs.as_ref(), &target, g, groups).await;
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
            if let Err(e) = res {
                // A group the host does not have is a bad value, not a refusal.
                let reply = if r.loose_values && e == FsError::InvalidArgument {
                    &r.bad_value
                } else {
                    &r.denied
                };
                return self.reply(reply, &x).await;
            }
        }
        let cut = echo_end.and_then(|n| facts.get(..n));
        let shortened = cut.map(|c| [c, b" ", path_raw].concat());
        let x = Extra {
            arg: Some(shortened.as_deref().unwrap_or(all)),
            ..Extra::default()
        };
        self.reply(&r.ok, &x).await
    }

    /// `MFMT <YYYYMMDDhhmmss> <path>`.
    pub(crate) async fn cmd_mfmt(&mut self, arg: Option<&[u8]>, r: &MfmtReplies) -> Flow {
        let (time_raw, path_raw) = two_words(arg.unwrap_or_default());
        if path_raw.is_empty() || (time_raw.is_empty() && !r.loose_values) {
            return self.reply(&r.bad_argument, &Extra::default()).await;
        }
        let x = Extra {
            arg: Some(path_raw),
            ..Extra::default()
        };
        // Two spaces after the command leave no time, and what follows names no file.
        if time_raw.is_empty() {
            return self.refused(&r.fail, &x, &FsError::NotFound).await;
        }
        let well_formed = if r.loose_values {
            time_raw.len() >= 14
        } else {
            time_raw.len() == 14 && time_raw.iter().all(u8::is_ascii_digit)
        };
        if !well_formed {
            let x = Extra {
                arg: Some(time_raw),
                ..Extra::default()
            };
            return self.reply(&r.bad_time, &x).await;
        }
        let as_given = before_dot(time_raw);
        let time = if r.loose_values {
            loose_time(as_given)
        } else {
            civil_time(time_raw)
        };
        let Some(time) = time else {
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
                let shown = if r.loose_values {
                    String::from_utf8_lossy(as_given).into_owned()
                } else {
                    format_unix(&r.format, time, 0).unwrap_or_default()
                };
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

    /// Removes a directory and what is in it, as `mod_site_misc` does: each entry is looked
    /// at through symbolic links, so a link to a directory has that directory emptied and
    /// then cannot itself be removed as one, and a link that leads nowhere is passed over,
    /// which leaves the directory not empty. The first failure ends the work.
    async fn remove_tree(
        &mut self,
        fs: &dyn FtpFileSystem,
        target: &FtpPath,
    ) -> Result<(), FsError> {
        let meta = self.examine(fs, target).await?;
        if !meta.is_dir() {
            return Err(FsError::NotADirectory);
        }
        if !self.can_write(target, false) {
            return Err(FsError::PermissionDenied);
        }
        let max = self.persona.limits.max_listing_entries;
        let deepest = target.components().len().saturating_add(MAX_REMOVE_DEPTH);
        // A path, and whether its entries have been dealt with: then, or for what is no
        // directory, it is removed.
        let mut work = vec![(target.clone(), true, false)];
        let mut seen = 0usize;
        while let Some((path, is_dir, emptied)) = work.pop() {
            if !is_dir || emptied {
                if !self.unix_allows(fs, &path, Change::Entry).await {
                    return Err(FsError::PermissionDenied);
                }
                if is_dir {
                    fs.remove_dir(&path).await?;
                } else {
                    fs.remove_file(&path).await?;
                }
                continue;
            }
            if path.components().len() > deepest {
                return Err(FsError::NameTooLong);
            }
            let meta = self.examine(fs, &path).await?;
            if !self.may(&meta, 4) {
                return Err(FsError::PermissionDenied);
            }
            work.push((path.clone(), true, true));
            let mut inside = Vec::new();
            for e in self.in_directory_order(fs, &path, max).await? {
                seen = seen.saturating_add(1);
                if seen > max {
                    return Err(FsError::NoSpace);
                }
                let child = path.join(&e.name);
                if let Ok(m) = fs.stat(&child).await {
                    inside.push((child, m.is_dir(), false));
                }
            }
            work.extend(inside.into_iter().rev());
        }
        self.touch_parent(fs, target).await;
        Ok(())
    }

    /// The entries of a directory in the order `readdir` returns them, where known.
    async fn in_directory_order(
        &mut self,
        fs: &dyn FtpFileSystem,
        dir: &FtpPath,
        max: usize,
    ) -> Result<Vec<DirEntry>, FsError> {
        let mut entries = fs.list(dir, max).await?;
        if let Some(order) = fs.directory_order(dir).await {
            let rank: BTreeMap<&[u8], usize> = order
                .iter()
                .enumerate()
                .map(|(i, n)| (n.as_slice(), i))
                .collect();
            entries.sort_by_key(|e| rank.get(e.name.as_slice()).copied().unwrap_or(usize::MAX));
        }
        Ok(entries)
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
        let walk = fs.walk(path, false).await;
        let why = self.walk_refusal(&walk);
        let listed = |verbs: &[String]| verbs.iter().any(|v| v == verb);
        match why? {
            FsError::NotADirectory if listed(&w.missing_for_not_a_directory) => {
                Some(FsError::NotFound)
            }
            FsError::PermissionDenied if listed(&w.missing_for_denied) => Some(FsError::NotFound),
            e => Some(e),
        }
    }

    /// What the name `path` itself is, a symbolic link not followed. The directories on
    /// the way must be there and searchable.
    pub(crate) async fn lstat(
        &mut self,
        fs: &dyn FtpFileSystem,
        path: &FtpPath,
    ) -> Result<FileMeta, FsError> {
        let walk = fs.walk(path, false).await;
        match self.walk_refusal(&walk) {
            Some(e) => Err(e),
            None => walk.node,
        }
    }

    /// Copies a file, or with `directories` a directory and what is in it, for `SITE CPTO`
    /// and `SITE COPY`. The whole copy is at most `max_bytes`. Symbolic links are copied as
    /// links where `copies_links`, and left out otherwise. A directory is merged into an
    /// existing one where `merges_directories`, with the parents of the destination made.
    /// The work goes depth first in directory order, and the first failure ends it, what
    /// has been copied staying.
    pub(crate) async fn copy_node(
        &mut self,
        fs: &dyn FtpFileSystem,
        from: &FtpPath,
        to: &FtpPath,
        c: &SiteCopy,
    ) -> Result<(), CopyError> {
        let meta = if c.copies_links {
            self.lstat(fs, from).await?
        } else {
            self.examine(fs, from).await?
        };
        let is_file = matches!(meta.kind, FileKind::File);
        if is_file && !self.may(&meta, 4) {
            return Err(FsError::PermissionDenied.into());
        }
        if c.invalid_sources.iter().any(|p| FtpPath::parse(p) == *from) {
            return Err(FsError::InvalidArgument.into());
        }
        if meta.is_dir() && !c.directories {
            return Err(FsError::PermissionDenied.into());
        }
        if meta.is_dir() && c.merges_directories {
            // The destination, with its missing parents, comes before anything else. What
            // is there already, a file even, is left: what would go into it fails.
            if fs.stat(to).await.is_err() {
                self.make_path(fs, to)
                    .await
                    .map_err(CopyError::Destination)?;
            }
        } else {
            if !self.examine(fs, &to.parent()).await?.is_dir() {
                return Err(FsError::NotADirectory.into());
            }
            match fs.stat(to).await {
                Ok(m) if m.is_dir() => return Err(FsError::IsADirectory.into()),
                // Looking the name up fails before anything asks who may write there.
                Err(FsError::NameTooLong) => return Err(FsError::NameTooLong.into()),
                _ => {}
            }
            if !self.unix_allows(fs, to, Change::Content).await {
                return Err(FsError::PermissionDenied.into());
            }
            if meta.is_dir() && to.starts_with(from) {
                return Err(FsError::PermissionDenied.into());
            }
        }
        let now = self.now_unix();
        let max = self.persona.limits.max_listing_entries;
        let mut work = vec![(from.clone(), to.clone(), meta)];
        let mut found = 1usize;
        let mut total = 0u64;
        while let Some((from, into, meta)) = work.pop() {
            if let FileKind::Symlink { target } = &meta.kind {
                if self.lstat(fs, &into).await.is_ok() {
                    return Err(FsError::AlreadyExists.into());
                }
                if !self.unix_allows(fs, &into, Change::Entry).await {
                    return Err(FsError::PermissionDenied.into());
                }
                fs.symlink(&into, target, now).await?;
                self.claim_link(fs, &into).await;
                self.touch_parent(fs, &into).await;
                continue;
            }
            let there = fs.stat(&into).await.ok();
            if meta.is_dir() {
                match &there {
                    Some(m) if !m.is_dir() && !c.merges_directories => {
                        return Err(FsError::NotADirectory.into());
                    }
                    Some(_) => {}
                    None => {
                        if !self.unix_allows(fs, &into, Change::Entry).await {
                            return Err(CopyError::Destination(FsError::PermissionDenied));
                        }
                        fs.mkdir(&into, now).await.map_err(CopyError::Destination)?;
                        self.claim_new(fs, &into, 0o777).await;
                        self.touch_parent(fs, &into).await;
                    }
                }
                if !self.may(&meta, 4) {
                    return Err(CopyError::Unreadable);
                }
                let mut inside = Vec::new();
                for e in self.in_directory_order(fs, &from, max).await? {
                    if found >= max {
                        return Err(FsError::NoSpace.into());
                    }
                    if matches!(e.meta.kind, FileKind::Symlink { .. }) && !c.copies_links {
                        continue;
                    }
                    let child = from.join(&e.name);
                    // A directory copied into itself does not copy its own copy.
                    if child == *to {
                        continue;
                    }
                    found += 1;
                    inside.push((child, into.join(&e.name), e.meta));
                }
                work.extend(inside.into_iter().rev());
                continue;
            }
            // A file onto itself stays as it is.
            if there.is_some() && fs.walk(&from, true).await.path == fs.walk(&into, true).await.path
            {
                continue;
            }
            if there.as_ref().is_some_and(FileMeta::is_dir) {
                return Err(FsError::IsADirectory.into());
            }
            if !fs.stat(&into.parent()).await.is_ok_and(|m| m.is_dir()) {
                return Err(FsError::NotADirectory.into());
            }
            if !(self.unix_allows(fs, &into, Change::Content).await && self.may(&meta, 4)) {
                return Err(FsError::PermissionDenied.into());
            }
            total = total.saturating_add(meta.size);
            if total > c.max_bytes {
                return Err(FsError::NoSpace.into());
            }
            copy_file(fs, &from, &into, meta.size, now).await?;
            if there.is_none() {
                self.claim_new(fs, &into, 0o666).await;
                if c.keeps_mode {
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
