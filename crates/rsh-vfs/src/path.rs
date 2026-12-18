//! Path syntax: flavours, the descriptor's path rules, parsing of attacker-supplied paths and
//! canonical virtual paths.
//!
//! Parsing never touches a tree; it turns a string into components and validates each name.
//! Resolution against a tree (symbolic links, `..` handled physically) lives in the
//! filesystem module. Nothing here can name anything outside the virtual root: a path is a
//! list of names, and `..` at the root stays at the root.

use std::collections::BTreeSet;
use std::fmt;

use serde::{Deserialize, Serialize};

use crate::error::VfsError;
use crate::events::AnomalyKind;

/// Operating-system family whose path syntax and semantics a filesystem follows.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Flavor {
    /// `/` separator, NUL forbidden in names, POSIX permission bits.
    Unix,
    /// `\` and `/` separators, optional drive letters, attribute bits, forbidden characters
    /// `<>:"|?*` and control characters.
    Windows,
}

/// How `..` components are processed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DotDot {
    /// Resolved against the tree as encountered, after following symbolic links (POSIX).
    Physical,
    /// Removed syntactically before the tree is consulted (Win32 path normalisation).
    Lexical,
    /// Any `..` component makes the path invalid ([`VfsError::InvalidName`]).
    Reject,
}

/// Link count reported for directories.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DirLinkCount {
    /// Two plus the number of subdirectories (ext4 and most Unix filesystems).
    SubdirsPlusTwo,
    /// Always one (Btrfs, NTFS as seen through most interfaces).
    One,
}

/// Path syntax and naming rules of one filesystem. Part of the manifest: every value an
/// attacker could fingerprint comes from the descriptor, not from this crate.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PathRules {
    /// Path syntax family.
    pub flavor: Flavor,
    /// Whether names that differ only by case are different entries. Case-insensitive
    /// filesystems preserve the case a name was created with.
    pub case_sensitive: bool,
    /// How `..` components are processed.
    pub dotdot: DotDot,
    /// Maximum length of one name: bytes for Unix, UTF-16 code units for Windows.
    pub max_component_len: usize,
    /// Maximum length of a path given to an operation, same unit as `max_component_len`.
    /// For the Windows flavour it also bounds the canonical path of created entries.
    pub max_path_len: usize,
    /// Maximum depth of the tree (number of components below the root). Bounds memory and
    /// recursion; creating or moving something deeper fails with [`VfsError::PathTooLong`].
    pub max_depth: usize,
    /// Maximum number of symbolic links followed while resolving one path.
    pub max_symlink_hops: u32,
    /// Windows: drive letters the filesystem has, for example `["C"]`. Empty means the tree is
    /// a share or a single volume addressed without a drive (`\dir\file`).
    #[serde(default)]
    pub drives: Vec<char>,
    /// Windows: reserved device names, compared case-insensitively (for example `CON`).
    #[serde(default)]
    pub reserved_names: Vec<String>,
    /// Windows: whether a reserved name followed by an extension (`CON.txt`) is reserved too.
    #[serde(default)]
    pub reserved_names_with_extension: bool,
    /// Windows: strip trailing dots and spaces from every component (Win32 normalisation).
    #[serde(default)]
    pub strip_trailing_dots_spaces: bool,
    /// Windows: accept and strip the default data-stream suffix `::$DATA`.
    #[serde(default)]
    pub strip_default_stream: bool,
    /// Windows: generate and accept 8.3 short names.
    #[serde(default)]
    pub short_names: bool,
    /// Windows: accept named alternate data streams (`name:stream` and
    /// `name:stream:$DATA`) on the last component of a path. Off: such names are refused
    /// with [`VfsError::InvalidName`].
    #[serde(default)]
    pub alternate_streams: bool,
    /// Link count reported for directories.
    pub dir_link_count: DirLinkCount,
    /// Allocation unit used to report block counts.
    pub block_size: u64,
}

/// A canonical path inside the virtual tree: the display names of each component from the
/// root. For the Windows flavour with drives, the first component is the drive letter.
///
/// A `VPath` is only produced by resolution or by [`VPath::root`], so it never contains `.`,
/// `..` or separators.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct VPath {
    names: Vec<String>,
}

impl VPath {
    /// The root of the tree. For a Windows filesystem with drives, use
    /// [`crate::Vfs::default_cwd`] instead.
    pub fn root() -> Self {
        Self::default()
    }

    pub(crate) fn from_names(names: Vec<String>) -> Self {
        Self { names }
    }

    /// Component names from the root.
    pub fn names(&self) -> &[String] {
        &self.names
    }

    /// The last component, or `None` for the root.
    pub fn file_name(&self) -> Option<&str> {
        self.names.last().map(String::as_str)
    }

    /// The parent path, or `None` for the root.
    pub fn parent(&self) -> Option<VPath> {
        let (_, init) = self.names.split_last()?;
        Some(VPath {
            names: init.to_vec(),
        })
    }

    /// Number of components.
    pub fn depth(&self) -> usize {
        self.names.len()
    }
}

/// One syntactic component.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Comp {
    Cur,
    Parent,
    Name(String),
}

/// Where a parsed path starts.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Anchor {
    /// Relative to the working directory.
    Relative,
    /// The root (Unix), or the root of the working directory's drive (Windows).
    Root,
    /// The root of the given drive (`C:\`).
    Drive(String),
    /// Relative to the working directory if it is on that drive, else the drive root (`C:x`).
    DriveRelative(String),
}

/// Result of parsing one path string.
#[derive(Clone, Debug)]
pub(crate) struct Parsed {
    pub anchor: Anchor,
    pub comps: Vec<Comp>,
    /// The input ended with a separator.
    pub trailing_sep: bool,
    /// The last syntactic component was `.` or `..`.
    pub last_is_dot: bool,
    /// Named alternate data stream of the last component (Windows, when the rules accept
    /// them), as written.
    pub stream: Option<String>,
}

const WIN_FORBIDDEN: &[char] = &['<', '>', ':', '"', '|', '?', '*'];
const DEFAULT_STREAM: &str = "::$DATA";
/// Characters allowed in an 8.3 name besides ASCII letters and digits.
const SHORT_NAME_EXTRA: &str = "!#$%&'()-@^_`{}~";

impl PathRules {
    /// Comparison key of a name: the name itself when case-sensitive, otherwise a per-character
    /// simple upper-casing (one character maps to one character, as filesystem up-case tables
    /// do).
    pub fn fold(&self, name: &str) -> String {
        if self.case_sensitive {
            return name.to_owned();
        }
        name.chars()
            .map(|c| {
                let mut up = c.to_uppercase();
                match (up.next(), up.next()) {
                    (Some(u), None) => u,
                    _ => c,
                }
            })
            .collect()
    }

    /// Length of a string in the flavour's unit.
    pub fn len_units(&self, s: &str) -> usize {
        match self.flavor {
            Flavor::Unix => s.len(),
            Flavor::Windows => s.encode_utf16().count(),
        }
    }

    /// Whether the tree's top level is drive letters.
    pub fn has_drives(&self) -> bool {
        self.flavor == Flavor::Windows && !self.drives.is_empty()
    }

    /// Number of leading components that `..` can never remove (the drive, if any).
    pub(crate) fn min_depth(&self) -> usize {
        usize::from(self.has_drives())
    }

    /// The drive component for a letter, if the filesystem has that drive.
    pub(crate) fn drive_name(&self, letter: char) -> Option<String> {
        let up = letter.to_ascii_uppercase();
        self.drives
            .iter()
            .any(|d| d.to_ascii_uppercase() == up)
            .then(|| up.to_string())
    }

    /// Formats a canonical path in the flavour's syntax.
    pub fn display(&self, path: &VPath) -> String {
        match self.flavor {
            Flavor::Unix => {
                if path.names.is_empty() {
                    "/".to_owned()
                } else {
                    let mut s = String::new();
                    for n in &path.names {
                        s.push('/');
                        s.push_str(n);
                    }
                    s
                }
            }
            Flavor::Windows => {
                let mut s = String::new();
                let rest = if self.has_drives() {
                    match path.names.split_first() {
                        Some((drive, rest)) => {
                            s.push_str(drive);
                            s.push(':');
                            rest
                        }
                        None => &[][..],
                    }
                } else {
                    &path.names[..]
                };
                if rest.is_empty() {
                    s.push('\\');
                }
                for n in rest {
                    s.push('\\');
                    s.push_str(n);
                }
                s
            }
        }
    }

    fn is_sep(&self, c: char) -> bool {
        match self.flavor {
            Flavor::Unix => c == '/',
            Flavor::Windows => c == '\\' || c == '/',
        }
    }

    /// Parses `input`. `max_input_bytes` is the hard resource limit applied before anything
    /// else. Anomalies worth reporting (traversal tricks, stripped suffixes) are added to
    /// `anomalies` even when parsing fails.
    pub(crate) fn parse(
        &self,
        input: &str,
        max_input_bytes: usize,
        anomalies: &mut BTreeSet<AnomalyKind>,
    ) -> Result<Parsed, VfsError> {
        if input.len() > max_input_bytes || self.len_units(input) > self.max_path_len {
            anomalies.insert(AnomalyKind::OversizedPath);
            return Err(VfsError::PathTooLong);
        }
        if input.is_empty() {
            return Err(VfsError::NotFound);
        }
        let (anchor, rest) = match self.flavor {
            Flavor::Unix => {
                if input.starts_with('/') {
                    (Anchor::Root, input)
                } else {
                    (Anchor::Relative, input)
                }
            }
            Flavor::Windows => self.parse_windows_anchor(input, anomalies)?,
        };
        let mut comps = Vec::new();
        let mut last_is_dot = false;
        let mut trailing_sep = false;
        let mut stream: Option<String> = None;
        for raw in rest.split(|c| self.is_sep(c)) {
            if raw.is_empty() {
                trailing_sep = true;
                continue;
            }
            trailing_sep = false;
            // A stream names part of the last component only.
            if stream.is_some() {
                anomalies.insert(AnomalyKind::StreamSyntax);
                return Err(VfsError::InvalidName);
            }
            let (comp, s) = self.parse_component_stream(raw, anomalies)?;
            if s.is_some() && !matches!(comp, Comp::Name(_)) {
                anomalies.insert(AnomalyKind::StreamSyntax);
                return Err(VfsError::InvalidName);
            }
            stream = s;
            last_is_dot = matches!(comp, Comp::Cur | Comp::Parent);
            if comp == Comp::Parent && self.dotdot == DotDot::Reject {
                anomalies.insert(AnomalyKind::DotDot);
                return Err(VfsError::InvalidName);
            }
            if comp == Comp::Parent {
                anomalies.insert(AnomalyKind::DotDot);
            }
            comps.push(comp);
        }
        // A path made only of separators ends "with" a separator but names the root.
        if comps.is_empty() {
            trailing_sep = false;
        }
        if stream.is_some() && trailing_sep {
            anomalies.insert(AnomalyKind::StreamSyntax);
            return Err(VfsError::InvalidName);
        }
        Ok(Parsed {
            anchor,
            comps,
            trailing_sep,
            last_is_dot,
            stream,
        })
    }

    fn parse_windows_anchor<'a>(
        &self,
        input: &'a str,
        anomalies: &mut BTreeSet<AnomalyKind>,
    ) -> Result<(Anchor, &'a str), VfsError> {
        let mut s = input;
        // Device and verbatim prefixes: accepted only when followed by a drive.
        for prefix in ["\\\\?\\", "\\\\.\\", "\\??\\"] {
            if let Some(after) = s.strip_prefix(prefix) {
                anomalies.insert(AnomalyKind::VerbatimPrefix);
                if !self.has_drives() {
                    return Err(VfsError::InvalidName);
                }
                let mut chars = after.chars();
                match (chars.next(), chars.next()) {
                    (Some(l), Some(':')) if l.is_ascii_alphabetic() => s = after,
                    _ => return Err(VfsError::InvalidName),
                }
                break;
            }
        }
        let mut chars = s.chars();
        let first = chars.next();
        let second = chars.next();
        if first.is_some_and(|c| self.is_sep(c)) && second.is_some_and(|c| self.is_sep(c)) {
            anomalies.insert(AnomalyKind::UncPath);
            return Err(VfsError::InvalidName);
        }
        if self.has_drives()
            && let (Some(l), Some(':')) = (first, second)
            && l.is_ascii_alphabetic()
        {
            let drive = self.drive_name(l).ok_or(VfsError::NoSuchDrive)?;
            // Both characters are ASCII, so byte offset 2 is a character boundary.
            let rest = s.get(2..).unwrap_or("");
            let absolute = rest.chars().next().is_some_and(|c| self.is_sep(c));
            return Ok(if absolute {
                (Anchor::Drive(drive), rest)
            } else {
                (Anchor::DriveRelative(drive), rest)
            });
        }
        if first.is_some_and(|c| self.is_sep(c)) {
            Ok((Anchor::Root, s))
        } else {
            Ok((Anchor::Relative, s))
        }
    }

    /// One component with its named stream, when the rules accept streams.
    fn parse_component_stream(
        &self,
        raw: &str,
        anomalies: &mut BTreeSet<AnomalyKind>,
    ) -> Result<(Comp, Option<String>), VfsError> {
        if self.flavor != Flavor::Windows || !self.alternate_streams || !raw.contains(':') {
            return Ok((self.parse_component(raw, anomalies)?, None));
        }
        // `name::$DATA` is the default stream: handled (or refused) as before.
        if self.strip_default_stream
            && let Some(split) = raw.len().checked_sub(DEFAULT_STREAM.len())
            && raw
                .get(split..)
                .is_some_and(|t| t.eq_ignore_ascii_case(DEFAULT_STREAM))
            && raw.get(..split).is_some_and(|h| !h.contains(':'))
        {
            return Ok((self.parse_component(raw, anomalies)?, None));
        }
        let mut parts = raw.splitn(3, ':');
        let name = parts.next().unwrap_or_default();
        let stream = parts.next().unwrap_or_default();
        let kind = parts.next();
        let bad = |anomalies: &mut BTreeSet<AnomalyKind>| {
            anomalies.insert(AnomalyKind::StreamSyntax);
            Err(VfsError::InvalidName)
        };
        if let Some(k) = kind
            && !k.eq_ignore_ascii_case("$DATA")
        {
            return bad(anomalies);
        }
        if name.is_empty() || stream.is_empty() {
            return bad(anomalies);
        }
        if stream
            .chars()
            .any(|c| c == '\0' || c == '/' || c == '\\' || c == ':' || (c as u32) < 0x20)
        {
            return bad(anomalies);
        }
        self.check_len(stream, anomalies)?;
        anomalies.insert(AnomalyKind::AlternateStream);
        let comp = self.parse_component(name, anomalies)?;
        Ok((comp, Some(stream.to_owned())))
    }

    fn parse_component(
        &self,
        raw: &str,
        anomalies: &mut BTreeSet<AnomalyKind>,
    ) -> Result<Comp, VfsError> {
        match raw {
            "." => return Ok(Comp::Cur),
            ".." => return Ok(Comp::Parent),
            _ => {}
        }
        match self.flavor {
            Flavor::Unix => {
                if raw.contains('\0') {
                    anomalies.insert(AnomalyKind::NulByte);
                    return Err(VfsError::InvalidName);
                }
                self.check_len(raw, anomalies)?;
                Ok(Comp::Name(raw.to_owned()))
            }
            Flavor::Windows => self.parse_windows_component(raw, anomalies),
        }
    }

    fn parse_windows_component(
        &self,
        raw: &str,
        anomalies: &mut BTreeSet<AnomalyKind>,
    ) -> Result<Comp, VfsError> {
        let mut s = raw;
        if self.strip_default_stream
            && s.len() >= DEFAULT_STREAM.len()
            && let Some(split) = s.len().checked_sub(DEFAULT_STREAM.len())
            && let (Some(head), Some(tail)) = (s.get(..split), s.get(split..))
            && tail.eq_ignore_ascii_case(DEFAULT_STREAM)
        {
            anomalies.insert(AnomalyKind::DefaultStreamSuffix);
            s = head;
            match s {
                "." => return Ok(Comp::Cur),
                ".." => return Ok(Comp::Parent),
                _ => {}
            }
        }
        if self.strip_trailing_dots_spaces {
            let spaces_trimmed = s.trim_end_matches(' ');
            match spaces_trimmed {
                "." => return Ok(Comp::Cur),
                ".." => {
                    if spaces_trimmed.len() != s.len() {
                        anomalies.insert(AnomalyKind::TrailingDotsSpaces);
                    }
                    return Ok(Comp::Parent);
                }
                _ => {}
            }
            let trimmed = s.trim_end_matches(['.', ' ']);
            if trimmed.len() != s.len() {
                anomalies.insert(AnomalyKind::TrailingDotsSpaces);
            }
            if trimmed.is_empty() {
                return Ok(Comp::Cur);
            }
            s = trimmed;
        }
        if s.is_empty() {
            return Err(VfsError::InvalidName);
        }
        if s.contains('\0') {
            anomalies.insert(AnomalyKind::NulByte);
            return Err(VfsError::InvalidName);
        }
        if s.chars()
            .any(|c| (c as u32) < 0x20 || WIN_FORBIDDEN.contains(&c))
        {
            if s.contains(':') {
                anomalies.insert(AnomalyKind::StreamSyntax);
            }
            return Err(VfsError::InvalidName);
        }
        if self.is_reserved(s) {
            anomalies.insert(AnomalyKind::ReservedName);
            return Err(VfsError::ReservedName);
        }
        self.check_len(s, anomalies)?;
        Ok(Comp::Name(s.to_owned()))
    }

    fn check_len(&self, s: &str, anomalies: &mut BTreeSet<AnomalyKind>) -> Result<(), VfsError> {
        if self.len_units(s) > self.max_component_len {
            anomalies.insert(AnomalyKind::OversizedPath);
            return Err(VfsError::NameTooLong);
        }
        Ok(())
    }

    fn is_reserved(&self, name: &str) -> bool {
        if self.reserved_names.is_empty() {
            return false;
        }
        let stem = if self.reserved_names_with_extension {
            name.split('.').next().unwrap_or(name)
        } else {
            name
        };
        let stem = stem.trim_end_matches(' ');
        self.reserved_names
            .iter()
            .any(|r| r.eq_ignore_ascii_case(stem) || self.fold(r) == self.fold(stem))
    }

    /// Validates one name as it would be created, returning the stored form.
    pub(crate) fn validate_name(&self, name: &str) -> Result<String, VfsError> {
        let mut ignored = BTreeSet::new();
        match self.parse_component(name, &mut ignored)? {
            Comp::Name(n) if !n.chars().any(|c| self.is_sep(c)) => Ok(n),
            _ => Err(VfsError::InvalidName),
        }
    }

    /// Whether `name` is already a valid 8.3 name (ignoring case), in which case no separate
    /// short name is generated.
    pub(crate) fn is_valid_short_name(name: &str) -> bool {
        let valid = |c: char| c.is_ascii_alphanumeric() || SHORT_NAME_EXTRA.contains(c);
        let (base, ext) = match name.rsplit_once('.') {
            Some((b, e)) => (b, Some(e)),
            None => (name, None),
        };
        if base.is_empty() || base.len() > 8 || !base.chars().all(valid) {
            return false;
        }
        match ext {
            None => true,
            Some(e) => !e.is_empty() && e.len() <= 3 && e.chars().all(valid),
        }
    }

    /// The `n`-th short-name candidate for `name` (`BASE~n.EXT`).
    pub(crate) fn short_name_candidate(name: &str, n: u32) -> String {
        let map = |c: char| -> Option<char> {
            if c == ' ' || c == '.' {
                None
            } else if c.is_ascii_alphanumeric() || SHORT_NAME_EXTRA.contains(c) {
                Some(c.to_ascii_uppercase())
            } else {
                Some('_')
            }
        };
        let trimmed = name.trim_start_matches('.');
        let (base, ext) = match trimmed.rsplit_once('.') {
            Some((b, e)) => (b, e),
            None => (trimmed, ""),
        };
        let suffix = format!("~{n}");
        let room = 8usize.saturating_sub(suffix.len()).clamp(1, 6);
        let mut short: String = base.chars().filter_map(map).take(room).collect();
        if short.is_empty() {
            short.push('_');
        }
        short.push_str(&suffix);
        let ext: String = ext.chars().filter_map(map).take(3).collect();
        if !ext.is_empty() {
            short.push('.');
            short.push_str(&ext);
        }
        short
    }
}

impl fmt::Display for Flavor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Flavor::Unix => "unix",
            Flavor::Windows => "windows",
        })
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub(crate) fn unix_rules() -> PathRules {
        PathRules {
            flavor: Flavor::Unix,
            case_sensitive: true,
            dotdot: DotDot::Physical,
            max_component_len: 255,
            max_path_len: 4096,
            max_depth: 64,
            max_symlink_hops: 40,
            drives: vec![],
            reserved_names: vec![],
            reserved_names_with_extension: false,
            strip_trailing_dots_spaces: false,
            strip_default_stream: false,
            short_names: false,
            alternate_streams: false,
            dir_link_count: DirLinkCount::SubdirsPlusTwo,
            block_size: 4096,
        }
    }

    pub(crate) fn windows_rules() -> PathRules {
        PathRules {
            flavor: Flavor::Windows,
            case_sensitive: false,
            dotdot: DotDot::Lexical,
            max_component_len: 255,
            max_path_len: 260,
            max_depth: 64,
            max_symlink_hops: 31,
            drives: vec!['C'],
            reserved_names: ["CON", "NUL", "AUX", "PRN", "COM1", "LPT1"]
                .map(String::from)
                .to_vec(),
            reserved_names_with_extension: true,
            strip_trailing_dots_spaces: true,
            strip_default_stream: true,
            short_names: true,
            alternate_streams: false,
            dir_link_count: DirLinkCount::One,
            block_size: 4096,
        }
    }

    fn parse(r: &PathRules, s: &str) -> Result<Parsed, VfsError> {
        r.parse(s, 1 << 16, &mut BTreeSet::new())
    }

    #[test]
    fn unix_parse_basics() {
        let r = unix_rules();
        let p = parse(&r, "/a//b/./../c/").unwrap_or_else(|_| unreachable!());
        assert_eq!(p.anchor, Anchor::Root);
        assert_eq!(
            p.comps,
            vec![
                Comp::Name("a".into()),
                Comp::Name("b".into()),
                Comp::Cur,
                Comp::Parent,
                Comp::Name("c".into())
            ]
        );
        assert!(p.trailing_sep);
        assert!(matches!(parse(&r, "a\0b"), Err(VfsError::InvalidName)));
        assert!(matches!(
            parse(&r, &"x".repeat(256)),
            Err(VfsError::NameTooLong)
        ));
        // Backslash is an ordinary character on Unix.
        let p = parse(&r, "..\\..\\etc").unwrap_or_else(|_| unreachable!());
        assert_eq!(p.comps, vec![Comp::Name("..\\..\\etc".into())]);
    }

    #[test]
    fn windows_parse_tricks() {
        let r = windows_rules();
        let mut an = BTreeSet::new();
        let p = r
            .parse("C:\\inetpub\\default.aspx::$DATA", 1 << 16, &mut an)
            .unwrap_or_else(|_| unreachable!());
        assert_eq!(p.anchor, Anchor::Drive("C".into()));
        assert_eq!(p.comps.last(), Some(&Comp::Name("default.aspx".into())));
        assert!(an.contains(&AnomalyKind::DefaultStreamSuffix));
        let p = parse(&r, "web.config. . ").unwrap_or_else(|_| unreachable!());
        assert_eq!(p.comps, vec![Comp::Name("web.config".into())]);
        let p = parse(&r, ".. \\...\\x").unwrap_or_else(|_| unreachable!());
        assert_eq!(
            p.comps,
            vec![Comp::Parent, Comp::Cur, Comp::Name("x".into())]
        );
        assert!(matches!(parse(&r, "con.txt"), Err(VfsError::ReservedName)));
        assert!(matches!(parse(&r, "NUL "), Err(VfsError::ReservedName)));
        assert!(matches!(parse(&r, "x\\a:b"), Err(VfsError::InvalidName)));
        // With drives, `a:b` is drive-relative on a drive the filesystem does not have.
        assert!(matches!(parse(&r, "a:b"), Err(VfsError::NoSuchDrive)));
        assert!(matches!(
            parse(&r, "\\\\srv\\share"),
            Err(VfsError::InvalidName)
        ));
        assert!(matches!(parse(&r, "D:\\x"), Err(VfsError::NoSuchDrive)));
        let p = parse(&r, "\\\\?\\C:\\x").unwrap_or_else(|_| unreachable!());
        assert_eq!(p.anchor, Anchor::Drive("C".into()));
        let p = parse(&r, "c:x/y").unwrap_or_else(|_| unreachable!());
        assert_eq!(p.anchor, Anchor::DriveRelative("C".into()));
    }

    #[test]
    fn short_names() {
        assert!(PathRules::is_valid_short_name("README.TXT"));
        assert!(PathRules::is_valid_short_name("readme.txt"));
        assert!(!PathRules::is_valid_short_name("Program Files"));
        assert_eq!(
            PathRules::short_name_candidate("Program Files", 1),
            "PROGRA~1"
        );
        assert_eq!(PathRules::short_name_candidate(".htaccess", 2), "HTACCE~2");
        assert_eq!(
            PathRules::short_name_candidate("long name.backup", 1),
            "LONGNA~1.BAC"
        );
        assert_eq!(PathRules::short_name_candidate("é", 12), "_~12");
    }

    #[test]
    fn display_and_fold() {
        let w = windows_rules();
        let p = VPath::from_names(vec!["C".into(), "Windows".into()]);
        assert_eq!(w.display(&p), "C:\\Windows");
        assert_eq!(w.display(&VPath::from_names(vec!["C".into()])), "C:\\");
        assert_eq!(w.fold("straße"), "STRAßE");
        let u = unix_rules();
        assert_eq!(u.display(&VPath::root()), "/");
        assert_eq!(u.display(&p), "/C/Windows");
    }
}
