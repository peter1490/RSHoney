//! Captured operating-system images: the files, packages and accounts of a real
//! installation, and what installing each application adds to it.
//!
//! A catalogue carries them on the operating-system product ([`ImageDescriptor`]) and on each
//! application ([`Layer`]); a world carries the ones its hosts use. Everything here is
//! evidence: it is produced by the capture scripts of `capture/`, never written by hand.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::calendar::Date;

/// Largest number of files in one layer.
pub const MAX_LAYER_FILES: usize = 40_000;
/// Largest total of the text contents of one layer, bytes.
pub const MAX_LAYER_CONTENT: usize = 3 << 20;
/// Longest path of a captured file, bytes.
pub const MAX_PATH: usize = 1024;

/// Kind of a captured filesystem entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum FileKind {
    /// Regular file.
    File,
    /// Directory.
    Dir,
    /// Symbolic link.
    Link,
}

impl FileKind {
    fn code(self) -> &'static str {
        match self {
            FileKind::File => "f",
            FileKind::Dir => "d",
            FileKind::Link => "l",
        }
    }

    fn from_code(s: &str) -> Option<Self> {
        match s {
            "f" => Some(FileKind::File),
            "d" => Some(FileKind::Dir),
            "l" => Some(FileKind::Link),
            _ => None,
        }
    }
}

/// One entry of a captured filesystem. Written as a list
/// `[path, kind, mode, uid, gid, size, mtime, target]` with the mode in octal.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "FileRow", into = "FileRow")]
pub struct ImageFile {
    /// Absolute path.
    pub path: String,
    /// Kind.
    pub kind: FileKind,
    /// Permission bits (including set-id and sticky bits).
    pub mode: u32,
    /// Numeric owner.
    pub uid: u32,
    /// Numeric group.
    pub gid: u32,
    /// Size in bytes.
    pub size: u64,
    /// Modification time, seconds since the Unix epoch.
    pub mtime: i64,
    /// Target of a symbolic link.
    pub target: Option<String>,
}

/// The serialized form of an [`ImageFile`].
pub type FileRow = (String, String, String, u32, u32, u64, i64, String);

impl TryFrom<FileRow> for ImageFile {
    type Error = String;

    fn try_from(row: FileRow) -> Result<Self, String> {
        let (path, kind, mode, uid, gid, size, mtime, target) = row;
        let kind = FileKind::from_code(&kind)
            .ok_or_else(|| format!("{path:?}: unknown file kind {kind:?}"))?;
        let mode = u32::from_str_radix(&mode, 8)
            .ok()
            .filter(|m| *m <= 0o7777)
            .ok_or_else(|| format!("{path:?}: mode {mode:?} is not an octal permission mode"))?;
        if !valid_path(&path) {
            return Err(format!("{path:?} is not an absolute, normalised path"));
        }
        if (kind == FileKind::Link) != !target.is_empty() {
            return Err(format!("{path:?}: exactly symbolic links have a target"));
        }
        Ok(ImageFile {
            path,
            kind,
            mode,
            uid,
            gid,
            size,
            mtime,
            target: (!target.is_empty()).then_some(target),
        })
    }
}

impl From<ImageFile> for FileRow {
    fn from(f: ImageFile) -> Self {
        (
            f.path,
            f.kind.code().to_owned(),
            format!("{:o}", f.mode),
            f.uid,
            f.gid,
            f.size,
            f.mtime,
            f.target.unwrap_or_default(),
        )
    }
}

/// Whether `path` is absolute, has no empty, `.` or `..` component and no control character.
pub fn valid_path(path: &str) -> bool {
    if path == "/" {
        return true;
    }
    path.len() <= MAX_PATH
        && path.starts_with('/')
        && !path.ends_with('/')
        && !path.chars().any(char::is_control)
        && path
            .split('/')
            .skip(1)
            .all(|c| !c.is_empty() && c != "." && c != "..")
}

/// One installed package. Written as a list `[name, version, architecture, installed size
/// in KiB, priority, section, maintainer, depends, summary, multi-arch, provides,
/// pre-depends]`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(from = "PackageRow", into = "PackageRow")]
pub struct ImagePackage {
    /// Name.
    pub name: String,
    /// Version as the package manager writes it.
    pub version: String,
    /// Architecture.
    pub architecture: String,
    /// Installed size, KiB.
    pub installed_size: u64,
    /// Priority.
    pub priority: String,
    /// Section.
    pub section: String,
    /// Maintainer.
    pub maintainer: String,
    /// Depends field.
    pub depends: String,
    /// Short description.
    pub summary: String,
    /// `same` for a `Multi-Arch: same` package, whose files the package manager names with
    /// the architecture, else empty.
    pub multi_arch: String,
    /// Provides field.
    pub provides: String,
    /// Pre-Depends field.
    pub pre_depends: String,
}

/// The serialized form of an [`ImagePackage`].
pub type PackageRow = (
    String,
    String,
    String,
    u64,
    String,
    String,
    String,
    String,
    String,
    String,
    String,
    String,
);

impl From<PackageRow> for ImagePackage {
    fn from(r: PackageRow) -> Self {
        ImagePackage {
            name: r.0,
            version: r.1,
            architecture: r.2,
            installed_size: r.3,
            priority: r.4,
            section: r.5,
            maintainer: r.6,
            depends: r.7,
            summary: r.8,
            multi_arch: r.9,
            provides: r.10,
            pre_depends: r.11,
        }
    }
}

impl From<ImagePackage> for PackageRow {
    fn from(p: ImagePackage) -> Self {
        (
            p.name,
            p.version,
            p.architecture,
            p.installed_size,
            p.priority,
            p.section,
            p.maintainer,
            p.depends,
            p.summary,
            p.multi_arch,
            p.provides,
            p.pre_depends,
        )
    }
}

/// What one installation step puts on a system: the base system, or what installing an
/// application adds to or changes in it.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Layer {
    /// Packages installed (with their dependencies not already in the base).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub packages: Vec<ImagePackage>,
    /// Files added or changed.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub files: Vec<ImageFile>,
    /// Text of the configuration and other small files, by path.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub contents: BTreeMap<String, String>,
    /// `passwd` lines of the accounts created.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub users: Vec<String>,
    /// `group` lines of the groups created or changed.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub groups: Vec<String>,
    /// Paths that the step removes.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub removed: Vec<String>,
    /// Packages that the step removes (their configuration files stay).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub removed_packages: Vec<String>,
    /// Packages asked for; the others were installed because these need them.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub requested: Vec<String>,
    /// The package whose version is the application's version, when it is not the first of
    /// `requested` (a metapackage such as `postgresql` has a version of its own).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version_package: Option<String>,
    /// The paths the package database records for each package, of those in `files`: its
    /// files, links and the directories with nothing of the package below them. The
    /// directories on the way are implied.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub lists: BTreeMap<String, Vec<String>>,
    /// `shadow` lines of the accounts, with any password hash replaced.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub shadow: Vec<String>,
}

/// Package manager of a system, which decides the package database and logs it keeps.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PackageManager {
    /// Debian's `dpkg` and `apt`.
    #[default]
    Dpkg,
    /// OpenWrt's `opkg`.
    Opkg,
}

/// A version a package had from a date on: `[package, version, date]`.
pub type VersionRow = (String, String, Date);

/// A banner a service sent in the capture, valid while `package` has `version`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CapturedBanner {
    /// Service name (`ssh`, `smtp`, ...).
    pub service: String,
    /// The first line the service sent.
    pub text: String,
    /// Package whose version the banner tells.
    pub package: String,
    /// Version of that package in the capture.
    pub version: String,
}

/// The image of an operating system, as captured from a pinned installation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ImageDescriptor {
    /// What was captured: image reference and digest.
    pub reference: String,
    /// Day of the capture.
    pub captured: Date,
    /// Package manager.
    pub package_manager: PackageManager,
    /// Package architecture.
    pub architecture: String,
    /// Versions of packages over time, oldest first per package.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub history: Vec<VersionRow>,
    /// Banners seen.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub banners: Vec<CapturedBanner>,
    /// The system without any application.
    pub base: Layer,
}

impl ImageDescriptor {
    /// The version `package` had on `date`: the newest one published by then, else the
    /// oldest known one, else `None` when the history does not list the package.
    pub fn version_at(&self, package: &str, date: Date) -> Option<&str> {
        let mut oldest = None;
        let mut best = None;
        for (name, version, released) in &self.history {
            if name != package {
                continue;
            }
            oldest.get_or_insert(version.as_str());
            if *released <= date {
                best = Some(version.as_str());
            }
        }
        best.or(oldest)
    }
}

/// The upstream part of a package version: without epoch and revision.
fn upstream_of(version: &str) -> &str {
    let v = version.split_once(':').map_or(version, |(_, rest)| rest);
    v.rsplit_once('-').map_or(v, |(upstream, _)| upstream)
}

/// The name at `version` of a package that is named after the version it carries (a Debian
/// kernel, `linux-image-6.12.118+deb13-amd64`, captured at `captured`); `None` for every
/// other package. Its history is under the captured name.
pub fn versioned_name(name: &str, captured: &str, version: &str) -> Option<String> {
    let old = upstream_of(captured);
    (old.matches('.').count() >= 2 && name.contains(old))
        .then(|| name.replacen(old, upstream_of(version), 1))
}

/// Problems of a layer, as text. `where_` names it.
pub(crate) fn check_layer(where_: &str, layer: &Layer, problems: &mut Vec<String>) {
    if layer.files.len() > MAX_LAYER_FILES {
        problems.push(format!("{where_}: more than {MAX_LAYER_FILES} files"));
    }
    let total: usize = layer.contents.values().map(String::len).sum();
    if total > MAX_LAYER_CONTENT {
        problems.push(format!(
            "{where_}: more than {MAX_LAYER_CONTENT} bytes of contents"
        ));
    }
    let mut seen = BTreeSet::new();
    for f in &layer.files {
        if !seen.insert(f.path.as_str()) {
            problems.push(format!("{where_}: {:?} listed twice", f.path));
        }
    }
    let listed: usize = layer.lists.values().map(Vec::len).sum();
    if listed > MAX_LAYER_FILES {
        problems.push(format!(
            "{where_}: more than {MAX_LAYER_FILES} listed paths"
        ));
    }
    for name in layer.lists.keys() {
        // The name becomes a file name in the package database.
        if name.is_empty() || name.contains(['/', '\n', '\0']) {
            problems.push(format!("{where_}: {name:?} is not a package name"));
        }
    }
    for p in layer
        .contents
        .keys()
        .chain(&layer.removed)
        .chain(layer.lists.values().flatten())
    {
        if !valid_path(p) {
            problems.push(format!(
                "{where_}: {p:?} is not an absolute, normalised path"
            ));
        }
    }
    for u in &layer.users {
        if parse_passwd(u).is_none() {
            problems.push(format!("{where_}: {u:?} is not a passwd line"));
        }
    }
    for g in &layer.groups {
        if parse_group(g).is_none() {
            problems.push(format!("{where_}: {g:?} is not a group line"));
        }
    }
    let mut names = BTreeSet::new();
    for p in &layer.packages {
        if p.name.is_empty() || p.version.is_empty() {
            problems.push(format!("{where_}: a package without name or version"));
        }
        if !names.insert(p.name.as_str()) {
            problems.push(format!("{where_}: package {:?} listed twice", p.name));
        }
    }
}

/// The fields of a `passwd` line.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PasswdLine<'a> {
    /// Login name.
    pub name: &'a str,
    /// Numeric user.
    pub uid: u32,
    /// Numeric group.
    pub gid: u32,
    /// Comment.
    pub gecos: &'a str,
    /// Home directory.
    pub home: &'a str,
    /// Login shell.
    pub shell: &'a str,
}

/// Parses a `passwd` line.
pub fn parse_passwd(line: &str) -> Option<PasswdLine<'_>> {
    let mut it = line.split(':');
    let name = it.next()?;
    let _password = it.next()?;
    let uid = it.next()?.parse().ok()?;
    let gid = it.next()?.parse().ok()?;
    let gecos = it.next()?;
    let home = it.next()?;
    let shell = it.next()?;
    (it.next().is_none() && !name.is_empty()).then_some(PasswdLine {
        name,
        uid,
        gid,
        gecos,
        home,
        shell,
    })
}

/// Parses a `group` line into name, numeric group and members.
pub fn parse_group(line: &str) -> Option<(&str, u32, Vec<&str>)> {
    let mut it = line.split(':');
    let name = it.next()?;
    let _password = it.next()?;
    let gid = it.next()?.parse().ok()?;
    let members = it.next()?;
    (it.next().is_none() && !name.is_empty()).then(|| {
        (
            name,
            gid,
            members.split(',').filter(|m| !m.is_empty()).collect(),
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn d(y: i64, m: u8, day: u8) -> Date {
        Date::new(y, m, day).unwrap_or(Date {
            year: 1970,
            month: 1,
            day: 1,
        })
    }

    #[test]
    fn a_file_row_round_trips_with_its_octal_mode() {
        let yaml = "[\"/usr/bin/sudo\", f, \"4755\", 0, 0, 281624, 1716000000, \"\"]";
        let f: ImageFile = serde_yaml_ng::from_str(yaml).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(
            (f.mode, f.kind, f.target.clone()),
            (0o4755, FileKind::File, None)
        );
        let row: FileRow = f.into();
        assert_eq!(row.2, "4755");
    }

    #[test]
    fn bad_rows_are_refused() {
        for yaml in [
            "[\"relative\", f, \"644\", 0, 0, 1, 1, \"\"]",
            "[\"/a/../b\", f, \"644\", 0, 0, 1, 1, \"\"]",
            "[\"/a//b\", f, \"644\", 0, 0, 1, 1, \"\"]",
            "[\"/a/\", d, \"755\", 0, 0, 1, 1, \"\"]",
            "[\"/a\", x, \"644\", 0, 0, 1, 1, \"\"]",
            "[\"/a\", f, \"888\", 0, 0, 1, 1, \"\"]",
            "[\"/a\", f, \"17777\", 0, 0, 1, 1, \"\"]",
            "[\"/a\", l, \"777\", 0, 0, 1, 1, \"\"]",
            "[\"/a\", f, \"644\", 0, 0, 1, 1, \"/b\"]",
        ] {
            assert!(
                serde_yaml_ng::from_str::<ImageFile>(yaml).is_err(),
                "{yaml}"
            );
        }
    }

    #[test]
    fn only_a_package_named_after_its_version_is_renamed() {
        let kernel = "linux-image-6.12.118+deb13-amd64";
        assert_eq!(
            versioned_name(kernel, "6.12.118-1", "6.12.43-1").as_deref(),
            Some("linux-image-6.12.43+deb13-amd64")
        );
        assert_eq!(
            versioned_name("libpython3.13", "3.13.5-2", "3.13.6-1"),
            None
        );
        assert_eq!(
            versioned_name("gcc-14-base", "14.2.0-19", "14.2.0-20"),
            None
        );
    }

    #[test]
    fn a_package_has_the_newest_version_published_by_the_date() {
        let image = ImageDescriptor {
            reference: "r".into(),
            captured: d(2026, 1, 1),
            package_manager: PackageManager::Dpkg,
            architecture: "amd64".into(),
            history: vec![
                ("p".into(), "1".into(), d(2025, 1, 1)),
                ("q".into(), "9".into(), d(2025, 2, 1)),
                ("p".into(), "2".into(), d(2025, 6, 1)),
            ],
            banners: Vec::new(),
            base: Layer::default(),
        };
        assert_eq!(image.version_at("p", d(2024, 1, 1)), Some("1"));
        assert_eq!(image.version_at("p", d(2025, 5, 31)), Some("1"));
        assert_eq!(image.version_at("p", d(2025, 6, 1)), Some("2"));
        assert_eq!(image.version_at("absent", d(2025, 6, 1)), None);
    }

    proptest! {
        #[test]
        fn lines_and_paths_never_panic(text in "\\PC{0,200}") {
            let _ = parse_passwd(&text);
            let _ = parse_group(&text);
            let _ = valid_path(&text);
            let _ = serde_yaml_ng::from_str::<ImageFile>(&text);
            let _ = serde_yaml_ng::from_str::<ImagePackage>(&text);
        }
    }
}
