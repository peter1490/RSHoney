//! Listings whose argument is a directory, or a directory and a name filter
//! (`listing.argument: directory_or_filter`): the `ls`-like behaviour of servers that pass
//! the argument to `opendir` and fall back to a glob on the last component.

use std::collections::BTreeMap;
use std::sync::Arc;

use crate::fs::{DirEntry, FileKind, FtpFileSystem};
use crate::listing;
use crate::path::{self, FtpPath};
use crate::persona::HiddenFiles;
use crate::session::Session;

/// Most pattern steps spent matching one name (patterns are attacker input).
const GLOB_BUDGET: u32 = 20_000;

/// A listing built from a directory-or-filter argument.
pub(crate) struct Filtered {
    /// Lines, without line ending.
    pub lines: Vec<Vec<u8>>,
    /// The directory listed (or that could not be opened, when it resolved).
    pub dir: Option<FtpPath>,
    /// The directory could be opened.
    pub opened: bool,
}

impl Session {
    /// Builds a listing. `long`: long lines (`LIST`, `STAT`), else names (`NLST`, where `-l`
    /// asks for long lines). `force_all`: as with `-a` (`STAT`).
    pub(crate) async fn filtered_listing(
        &mut self,
        arg: Option<&[u8]>,
        long: bool,
        force_all: bool,
    ) -> Filtered {
        let p = Arc::clone(&self.persona);
        let rules = &p.listing;
        let honoured = rules.honoured_flags.as_deref().unwrap_or("aAd").as_bytes();
        // One option word, only at the very start; the operand follows the first space.
        let (opts, operand): (&[u8], &[u8]) = match arg {
            Some(a) if a.first() == Some(&b'-') => {
                let w = a.get(1..).unwrap_or_default();
                match w.iter().position(|&b| b == b' ') {
                    Some(i) => (
                        w.get(..i).unwrap_or_default(),
                        w.get(i.saturating_add(1)..).unwrap_or_default(),
                    ),
                    None => (w, &[]),
                }
            }
            Some(a) => (&[], a),
            None => (&[], &[]),
        };
        let has = |c: u8| opts.contains(&c) && honoured.contains(&c);
        let mut all = force_all || has(b'a') || has(b'A');
        let time = has(b't');
        // `-t` lists the newest first; `-r` reverses whatever order applies.
        let reverse = has(b'r') != time;
        let classify = has(b'F');
        let long = long || has(b'l');

        let none = Filtered {
            lines: Vec::new(),
            dir: None,
            opened: false,
        };
        let Some(fs) = self.fs() else { return none };
        let mut dir_given: Vec<u8> = b".".to_vec();
        let mut filter: Vec<u8> = operand.to_vec();
        let mut dir = None;
        if !filter.is_empty() {
            if let Some(d) = self.open_dir(fs.as_ref(), &filter).await {
                dir = Some(d);
                dir_given = std::mem::take(&mut filter);
            } else if let Some(i) = filter.iter().rposition(|&b| b == b'/') {
                let d = filter.get(..i).unwrap_or_default();
                dir_given = if d.is_empty() {
                    b"/".to_vec()
                } else {
                    d.to_vec()
                };
                filter = filter
                    .get(i.saturating_add(1)..)
                    .unwrap_or_default()
                    .to_vec();
            }
        }
        if dir.is_none() {
            dir = self.open_dir(fs.as_ref(), &dir_given).await;
        }
        let Some(dir) = dir else {
            let resolved = self.resolve_quiet(&dir_given);
            return Filtered {
                lines: Vec::new(),
                dir: resolved,
                opened: false,
            };
        };
        let Ok(dir_meta) = fs.stat(&dir).await else {
            return none;
        };
        let mut entries = fs
            .list(&dir, p.limits.max_listing_entries)
            .await
            .unwrap_or_default();
        if rules.dot_entries {
            // `readdir` returns them too; the jail root is its own parent.
            let parent = if dir == self.root {
                dir_meta.clone()
            } else {
                fs.stat(&dir.parent())
                    .await
                    .unwrap_or_else(|_| dir_meta.clone())
            };
            entries.push(DirEntry {
                name: b".".to_vec(),
                meta: dir_meta.clone(),
            });
            entries.push(DirEntry {
                name: b"..".to_vec(),
                meta: parent,
            });
        }
        if let Some(order) = fs.directory_order(&dir).await {
            // `readdir` order, which a stable sort keeps for ties.
            let rank: BTreeMap<&[u8], usize> = order
                .iter()
                .enumerate()
                .map(|(i, n)| (n.as_slice(), i))
                .collect();
            entries.sort_by_key(|e| rank.get(e.name.as_slice()).copied().unwrap_or(usize::MAX));
        }
        if rules.dot_filter_implies_all && filter.first() == Some(&b'.') {
            all = true;
        }
        let show_hidden = match rules.hidden {
            HiddenFiles::Never => false,
            HiddenFiles::WithAllFlag => all,
            HiddenFiles::Always => true,
        };
        // Long lines, time sorting and classification need each entry's metadata, which
        // needs search permission on the directory.
        let needs_stat = long || time || classify;
        let searchable = self.may(&dir_meta, 1);
        let mut kept: Vec<DirEntry> = entries
            .into_iter()
            .filter(|e| show_hidden || e.name.first() != Some(&b'.'))
            .filter(|e| filter.is_empty() || glob_match(&filter, &e.name))
            .filter(|_| !needs_stat || searchable)
            .collect();
        // A stable sort whose comparison `-r` inverts: ties keep the directory's order in
        // both directions.
        kept.sort_by(|a, b| {
            let o = if time {
                a.meta.mtime.cmp(&b.meta.mtime)
            } else {
                listing::compare(rules, a, b)
            };
            if reverse { o.reverse() } else { o }
        });
        let marks = rules.classify.clone().unwrap_or_default();
        let now = self.now_unix();
        let prefix: Vec<u8> = if dir_given == b"." {
            Vec::new()
        } else {
            let mut v = dir_given.clone();
            if v.last() != Some(&b'/') {
                v.push(b'/');
            }
            v
        };
        let mut lines = Vec::with_capacity(kept.len());
        for e in kept {
            let is_dir = e.meta.is_dir();
            let is_link = matches!(e.meta.kind, FileKind::Symlink { .. });
            if long {
                let mut name = e.name.clone();
                if classify && is_dir {
                    name.extend_from_slice(marks.long_dir.as_bytes());
                }
                if classify && is_link {
                    name.extend_from_slice(marks.long_symlink.as_bytes());
                }
                lines.push(listing::long_line(rules, &name, &e.meta, now));
            } else {
                let mut name = prefix.clone();
                name.extend(e.name.iter().copied().filter(|&b| b != b'\r' && b != b'\n'));
                if classify && is_dir {
                    name.extend_from_slice(marks.name_dir.as_bytes());
                }
                if classify && is_link {
                    name.extend_from_slice(marks.name_symlink.as_bytes());
                }
                lines.push(name);
            }
        }
        Filtered {
            lines,
            dir: Some(dir),
            opened: true,
        }
    }

    /// Resolves `given` and opens it as a directory: it must exist, be a directory (after
    /// links), be reachable and be readable.
    async fn open_dir(&mut self, fs: &dyn FtpFileSystem, given: &[u8]) -> Option<FtpPath> {
        let p = Arc::clone(&self.persona);
        let r = path::resolve(
            &self.cwd,
            &self.root,
            given,
            &p.paths,
            p.limits.max_path_bytes,
        );
        if !r.shapes.is_empty() {
            self.path_anomaly(&r.shapes, given);
        }
        let target = r.path?;
        let meta = fs.stat(&target).await.ok()?;
        if !meta.is_dir() || !self.may(&meta, 4) || !self.may_reach(fs, &target).await {
            return None;
        }
        Some(target)
    }

    /// Resolves a path without reporting anomalies.
    fn resolve_quiet(&self, given: &[u8]) -> Option<FtpPath> {
        let p = &self.persona;
        path::resolve(
            &self.cwd,
            &self.root,
            given,
            &p.paths,
            p.limits.max_path_bytes,
        )
        .path
    }
}

/// Glob match of `name` against `pat`: `*` (any run), `?` (any byte), `{a,b}` (one of the
/// alternatives, not nested); everything else, `[` included, is literal. Gives up (no match)
/// past a fixed work budget.
pub(crate) fn glob_match(pat: &[u8], name: &[u8]) -> bool {
    glob_match_with(pat, name, true)
}

/// [`glob_match`], with `{a,b}` recognised only when `braces`.
pub(crate) fn glob_match_with(pat: &[u8], name: &[u8], braces: bool) -> bool {
    glob_match_opts(pat, name, braces, false)
}

/// [`glob_match_with`], with `[a-z]` and `[!a]` classes recognised when `brackets`.
pub(crate) fn glob_match_opts(pat: &[u8], name: &[u8], braces: bool, brackets: bool) -> bool {
    let mut budget = GLOB_BUDGET;
    glob(pat, name, &mut budget, Syntax { braces, brackets })
}

#[derive(Clone, Copy)]
struct Syntax {
    braces: bool,
    brackets: bool,
}

/// Whether `c` is in the class that `pat` starts (the bytes after `[`), and what follows
/// the class; `None` when it has no closing `]`.
fn class(pat: &[u8], c: u8) -> Option<(bool, &[u8])> {
    let (negated, body) = match pat.split_first() {
        Some((b'!' | b'^', rest)) => (true, rest),
        _ => (false, pat),
    };
    // A `]` in first place is a member.
    let close = body
        .iter()
        .skip(1)
        .position(|&b| b == b']')?
        .checked_add(1)?;
    let members = body.get(..close)?;
    let after = body.get(close.checked_add(1)?..)?;
    let mut found = false;
    let mut i = 0;
    while let Some(&low) = members.get(i) {
        match (
            members.get(i.saturating_add(1)),
            members.get(i.saturating_add(2)),
        ) {
            (Some(b'-'), Some(&high)) => {
                found |= (low..=high).contains(&c);
                i = i.saturating_add(3);
            }
            _ => {
                found |= low == c;
                i = i.saturating_add(1);
            }
        }
    }
    Some((found != negated, after))
}

fn glob(pat: &[u8], name: &[u8], budget: &mut u32, syntax: Syntax) -> bool {
    if *budget == 0 {
        return false;
    }
    *budget -= 1;
    let Some((&c, rest)) = pat.split_first() else {
        return name.is_empty();
    };
    match c {
        b'*' => {
            // Collapse runs of `*`.
            let rest = {
                let n = rest.iter().take_while(|&&b| b == b'*').count();
                rest.get(n..).unwrap_or_default()
            };
            (0..=name.len()).any(|i| glob(rest, name.get(i..).unwrap_or_default(), budget, syntax))
        }
        b'?' => match name.split_first() {
            Some((_, tail)) => glob(rest, tail, budget, syntax),
            None => false,
        },
        b'[' if syntax.brackets => {
            let Some((&first, tail)) = name.split_first() else {
                return false;
            };
            match class(rest, first) {
                Some((true, after)) => glob(after, tail, budget, syntax),
                Some((false, _)) => false,
                None => first == c && glob(rest, tail, budget, syntax),
            }
        }
        b'{' if syntax.braces => match rest.iter().position(|&b| b == b'}') {
            Some(end) => {
                let inner = rest.get(..end).unwrap_or_default();
                let after = rest.get(end.saturating_add(1)..).unwrap_or_default();
                inner.split(|&b| b == b',').any(|alt| {
                    let mut p = alt.to_vec();
                    p.extend_from_slice(after);
                    glob(&p, name, budget, syntax)
                })
            }
            None => {
                name.first() == Some(&c)
                    && glob(rest, name.get(1..).unwrap_or_default(), budget, syntax)
            }
        },
        _ => {
            name.first() == Some(&c)
                && glob(rest, name.get(1..).unwrap_or_default(), budget, syntax)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::glob_match;

    #[test]
    fn globs() {
        assert!(glob_match(b"*", b"a"));
        assert!(glob_match(b"*", b""));
        assert!(glob_match(b"*.csv", b"stock.csv"));
        assert!(!glob_match(b"*.csv", b"stock.txt"));
        assert!(glob_match(b"R?ADME.txt", b"README.txt"));
        assert!(glob_match(b"{README,incoming}*", b"incoming"));
        assert!(glob_match(b"{README,incoming}*", b"README.txt"));
        assert!(!glob_match(b"[R]EADME.txt", b"README.txt"));
        assert!(glob_match(b"[R]EADME.txt", b"[R]EADME.txt"));
        assert!(glob_match(b"a{b", b"a{b"));
        assert!(!glob_match(b"shadow", b"shadowx"));
    }

    #[test]
    fn classes() {
        let m = |p: &[u8], n: &[u8]| super::glob_match_opts(p, n, false, true);
        assert!(m(b"[r]eports", b"reports"));
        assert!(m(b"[a-z]eports", b"reports"));
        assert!(m(b"[!a]eports", b"reports"));
        assert!(!m(b"[!r]eports", b"reports"));
        assert!(!m(b"[abc]eports", b"reports"));
        assert!(m(b"a[]]b", b"a]b"));
        assert!(m(b"a[b", b"a[b"));
        assert!(!m(b"{a,b}", b"a"));
    }

    #[test]
    fn pathological_patterns_end() {
        let pat = b"*a*a*a*a*a*a*a*a*a*a*a*a*a*a*a*a*a*a*a*b";
        let name = [b'a'; 200];
        assert!(!glob_match(pat, &name));
        let braces = b"{a,b}{a,b}{a,b}{a,b}{a,b}{a,b}{a,b}{a,b}{a,b}{a,b}{a,b}{a,b}c".repeat(4);
        assert!(!glob_match(&braces, &[b'a'; 60]));
    }

    proptest::proptest! {
        #[test]
        fn glob_never_panics(
            pat in proptest::collection::vec(proptest::prelude::any::<u8>(), 0..64),
            name in proptest::collection::vec(proptest::prelude::any::<u8>(), 0..64),
        ) {
            let _ = glob_match(&pat, &name);
            let _ = super::glob_match_opts(&pat, &name, true, true);
        }

        #[test]
        fn literal_patterns_match_themselves(name in "[A-Za-z0-9._-]{0,40}") {
            proptest::prop_assert!(glob_match(name.as_bytes(), name.as_bytes()));
        }
    }
}
