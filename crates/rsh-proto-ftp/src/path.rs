//! Virtual paths: byte components, resolution inside a jail, and traversal shapes.
//!
//! Paths never touch the host. A [`FtpPath`] is a list of byte components from the root of
//! the virtual filesystem; resolution of an attacker argument can never leave the session's
//! jail, and every suspicious shape is reported.

use std::fmt;

use serde::{Deserialize, Serialize};

use crate::persona::{DotDotAboveRoot, PathRules};

/// An absolute, normalised path in the virtual filesystem.
#[derive(Clone, Default, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct FtpPath(Vec<Vec<u8>>);

/// A path is looked up in a map by the slice of its names, so a walk down it needs no copy
/// per level. (The derived order and hash of the path are those of the slice.)
impl std::borrow::Borrow<[Vec<u8>]> for FtpPath {
    fn borrow(&self) -> &[Vec<u8>] {
        &self.0
    }
}

impl FtpPath {
    /// The root, `/`.
    pub fn root() -> Self {
        Self(Vec::new())
    }

    /// A path from its components. Empty, `.` and `..` components and components with `/`
    /// or NUL are dropped.
    pub fn from_components(components: Vec<Vec<u8>>) -> Self {
        Self(
            components
                .into_iter()
                .filter(|c| {
                    !c.is_empty()
                        && c.as_slice() != b"."
                        && c.as_slice() != b".."
                        && !c.contains(&b'/')
                        && !c.contains(&0)
                })
                .collect(),
        )
    }

    /// Parses a trusted absolute path (configuration, seeds): `/`-separated, `.` ignored,
    /// `..` pops.
    pub fn parse(s: &str) -> Self {
        let mut out: Vec<Vec<u8>> = Vec::new();
        for c in s.split('/') {
            match c {
                "" | "." => {}
                ".." => {
                    out.pop();
                }
                other => out.push(other.as_bytes().to_vec()),
            }
        }
        Self(out)
    }

    /// The components.
    pub fn components(&self) -> &[Vec<u8>] {
        &self.0
    }

    /// Whether this is `/`.
    pub fn is_root(&self) -> bool {
        self.0.is_empty()
    }

    /// The parent (`/` for `/`).
    pub fn parent(&self) -> FtpPath {
        let mut p = self.0.clone();
        p.pop();
        Self(p)
    }

    /// The last component.
    pub fn name(&self) -> Option<&[u8]> {
        self.0.last().map(Vec::as_slice)
    }

    /// This path with `name` appended.
    pub fn join(&self, name: &[u8]) -> FtpPath {
        let mut p = self.0.clone();
        p.push(name.to_vec());
        Self(p)
    }

    /// Whether `prefix` is an ancestor of (or equal to) this path.
    pub fn starts_with(&self, prefix: &FtpPath) -> bool {
        self.0.starts_with(&prefix.0)
    }

    /// This path relative to `root`, as an absolute path (the jail view). A path outside
    /// `root` maps to `/`.
    pub fn relative_to(&self, root: &FtpPath) -> FtpPath {
        match self.0.get(root.0.len()..) {
            Some(rest) if self.starts_with(root) => Self(rest.to_vec()),
            _ => Self::root(),
        }
    }

    /// `root` with this (jail-relative) path appended.
    pub fn under(&self, root: &FtpPath) -> FtpPath {
        let mut p = root.0.clone();
        p.extend(self.0.iter().cloned());
        Self(p)
    }

    /// `/a/b` as bytes.
    pub fn to_bytes(&self) -> Vec<u8> {
        if self.0.is_empty() {
            return b"/".to_vec();
        }
        let mut out = Vec::new();
        for c in &self.0 {
            out.push(b'/');
            out.extend_from_slice(c);
        }
        out
    }

    /// Lossy string form.
    pub fn display_lossy(&self) -> String {
        String::from_utf8_lossy(&self.to_bytes()).into_owned()
    }

    /// Total length of the byte form.
    pub fn byte_len(&self) -> usize {
        self.0.iter().fold(0usize, |acc, c| {
            acc.saturating_add(c.len()).saturating_add(1)
        })
    }
}

impl fmt::Debug for FtpPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "FtpPath({:?})", self.display_lossy())
    }
}

impl fmt::Display for FtpPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.display_lossy())
    }
}

/// A suspicious shape seen in a path argument.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PathShape {
    /// More `..` than the depth: an attempt to climb out of the root.
    AboveRoot,
    /// `..\` or `\..` when backslash is not a separator (Windows-style traversal).
    BackslashTraversal,
    /// A NUL byte.
    NulByte,
    /// Percent-encoded dot, slash or backslash (`%2e`, `%2f`, `%5c`).
    PercentEncoded,
    /// A drive letter (`C:`) or UNC prefix (`\\`).
    DrivePrefix,
    /// Longer than the persona's path limit.
    TooLong,
}

/// Result of resolving an argument.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Resolved {
    /// The full path in the filesystem, or `None` if it cannot exist.
    pub path: Option<FtpPath>,
    /// Suspicious shapes, each at most once.
    pub shapes: Vec<PathShape>,
}

/// Resolves `arg` against `cwd` inside `root` (both full filesystem paths; `cwd` is under
/// `root`).
pub(crate) fn resolve(
    cwd: &FtpPath,
    root: &FtpPath,
    arg: &[u8],
    rules: &PathRules,
    max_bytes: usize,
) -> Resolved {
    let mut shapes = Vec::new();
    let mut add = |s: PathShape| {
        if !shapes.contains(&s) {
            shapes.push(s);
        }
    };
    if arg.contains(&0) {
        add(PathShape::NulByte);
    }
    let lower = arg.to_ascii_lowercase();
    if [b"%2e".as_slice(), b"%2f", b"%5c"]
        .iter()
        .any(|p| lower.windows(3).any(|w| w == *p))
    {
        add(PathShape::PercentEncoded);
    }
    if !rules.backslash_separator
        && (arg.windows(3).any(|w| w == b"..\\") || arg.windows(3).any(|w| w == b"\\.."))
    {
        add(PathShape::BackslashTraversal);
    }
    if (arg.len() >= 2
        && arg.first().is_some_and(u8::is_ascii_alphabetic)
        && arg.get(1) == Some(&b':'))
        || arg.starts_with(b"\\\\")
    {
        add(PathShape::DrivePrefix);
    }
    if arg.len() > max_bytes {
        add(PathShape::TooLong);
        return Resolved { path: None, shapes };
    }

    let is_sep = |b: u8| b == b'/' || (rules.backslash_separator && b == b'\\');
    let absolute = arg.first().is_some_and(|&b| is_sep(b));
    let mut comps: Vec<Vec<u8>> = if absolute {
        root.components().to_vec()
    } else {
        cwd.components().to_vec()
    };
    let floor = root.components().len();
    let mut failed = false;
    for c in arg.split(|&b| is_sep(b)) {
        match c {
            b"" | b"." => {}
            b".." => {
                if comps.len() > floor {
                    comps.pop();
                } else {
                    add(PathShape::AboveRoot);
                    if rules.dotdot_above_root == DotDotAboveRoot::Fail {
                        failed = true;
                    }
                }
            }
            other => {
                if other.contains(&0) {
                    failed = true;
                }
                comps.push(other.to_vec());
            }
        }
    }
    let path = FtpPath(comps);
    if failed || path.byte_len() > max_bytes.saturating_add(root.byte_len()) {
        return Resolved { path: None, shapes };
    }
    Resolved {
        path: Some(path),
        shapes,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::persona::{EmptyArgument, TildeRules};

    fn rules(backslash: bool, fail: bool) -> PathRules {
        PathRules {
            backslash_separator: backslash,
            empty_argument: EmptyArgument::CurrentDirectory,
            dotdot_above_root: if fail {
                DotDotAboveRoot::Fail
            } else {
                DotDotAboveRoot::Clamp
            },
            tilde_home: false,
            tilde: TildeRules::default(),
        }
    }

    fn r(cwd: &str, root: &str, arg: &[u8], rules: &PathRules) -> Resolved {
        resolve(&FtpPath::parse(cwd), &FtpPath::parse(root), arg, rules, 256)
    }

    #[test]
    fn resolution_table() {
        let clamp = rules(false, false);
        type Case<'a> = (&'a str, &'a str, &'a [u8], Option<&'a str>, &'a [PathShape]);
        let cases: &[Case<'_>] = &[
            ("/", "/", b"pub", Some("/pub"), &[]),
            ("/pub", "/", b"..", Some("/"), &[]),
            (
                "/pub",
                "/",
                b"../../etc/passwd",
                Some("/etc/passwd"),
                &[PathShape::AboveRoot],
            ),
            (
                "/srv/ftp/pub",
                "/srv/ftp",
                b"/../../etc",
                Some("/srv/ftp/etc"),
                &[PathShape::AboveRoot],
            ),
            (
                "/srv/ftp",
                "/srv/ftp",
                b"a/./b//c/",
                Some("/srv/ftp/a/b/c"),
                &[],
            ),
            (
                "/",
                "/",
                b"..\\..\\windows",
                Some("/..\\..\\windows"),
                &[PathShape::BackslashTraversal],
            ),
            (
                "/",
                "/",
                b"%2e%2e/x",
                Some("/%2e%2e/x"),
                &[PathShape::PercentEncoded],
            ),
            (
                "/",
                "/",
                b"C:\\boot.ini",
                Some("/C:\\boot.ini"),
                &[PathShape::DrivePrefix],
            ),
            ("/", "/", b"", Some("/"), &[]),
        ];
        for (cwd, root, arg, want, shapes) in cases {
            let got = r(cwd, root, arg, &clamp);
            assert_eq!(
                got.path.as_ref().map(FtpPath::display_lossy).as_deref(),
                *want,
                "{arg:?}"
            );
            assert_eq!(got.shapes.as_slice(), *shapes, "{arg:?}");
        }
    }

    #[test]
    fn backslash_separator_and_fail_mode() {
        let got = r("/a", "/", b"..\\..\\b", &rules(true, false));
        assert_eq!(got.path.unwrap().display_lossy(), "/b");
        let got = r("/", "/", b"../x", &rules(false, true));
        assert!(got.path.is_none());
        assert_eq!(got.shapes, vec![PathShape::AboveRoot]);
    }

    #[test]
    fn nul_and_long() {
        let got = r("/", "/", b"a\0b", &rules(false, false));
        assert!(got.path.is_none());
        assert_eq!(got.shapes, vec![PathShape::NulByte]);
        let long = vec![b'a'; 300];
        let got = r("/", "/", &long, &rules(false, false));
        assert!(got.path.is_none());
        assert_eq!(got.shapes, vec![PathShape::TooLong]);
    }

    #[test]
    fn jail_views() {
        let root = FtpPath::parse("/srv/ftp");
        let p = FtpPath::parse("/srv/ftp/pub/a");
        assert_eq!(p.relative_to(&root).display_lossy(), "/pub/a");
        assert_eq!(FtpPath::parse("/etc").relative_to(&root), FtpPath::root());
        assert_eq!(
            FtpPath::parse("/x").under(&root).display_lossy(),
            "/srv/ftp/x"
        );
        assert_eq!(FtpPath::root().to_bytes(), b"/");
    }
}
