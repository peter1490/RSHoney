//! Listing layouts: long listings (`LIST`, `STAT <path>`), name lists (`NLST`) and machine
//! listings (`MLSD`, `MLST`). Every layout detail comes from the persona.

use std::fmt;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::fs::{DirEntry, FileKind, FileMeta};
use crate::persona::{
    Fact, HiddenFiles, ListFlags, ListingRules, MlstRules, SortOrder, format_unix,
};

/// Widest column a line format may ask for.
const MAX_WIDTH: usize = 64;

/// A field of a long-listing line.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Field {
    Mode,
    Nlink,
    Owner,
    Group,
    Uid,
    Gid,
    Size,
    SizeOrDir,
    Mtime,
    Name,
    Link,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Align {
    Left,
    Right,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Item {
    Lit(String),
    Field {
        field: Field,
        align: Align,
        width: usize,
    },
}

/// Layout of one long-listing line: literal text and `{field}`, `{field:>N}` (right-aligned in
/// at least N columns) or `{field:<N}` (left-aligned). Fields: `mode` (`drwxr-xr-x`),
/// `nlink`, `owner`, `group`, `uid`, `gid`, `size`, `size_or_dir` (the size, or
/// `listing.dir_size_text` for a directory), `mtime` (recent or old date format), `name`,
/// `link` (`listing.link_arrow` and the target for a symbolic link, empty otherwise).
#[derive(Clone, PartialEq, Eq)]
pub struct LineFormat {
    source: String,
    items: Vec<Item>,
}

impl LineFormat {
    /// Parses a line format.
    pub fn parse(source: &str) -> Result<Self, String> {
        let mut items = Vec::new();
        let mut lit = String::new();
        let mut chars = source.chars().peekable();
        while let Some(c) = chars.next() {
            match c {
                '{' if chars.peek() == Some(&'{') => {
                    chars.next();
                    lit.push('{');
                }
                '}' if chars.peek() == Some(&'}') => {
                    chars.next();
                    lit.push('}');
                }
                '}' => return Err("unmatched '}'".into()),
                '{' => {
                    let mut spec = String::new();
                    let mut closed = false;
                    for n in chars.by_ref() {
                        if n == '}' {
                            closed = true;
                            break;
                        }
                        spec.push(n);
                    }
                    if !closed {
                        return Err("unterminated field".into());
                    }
                    let (name, fmt) = match spec.split_once(':') {
                        Some((n, f)) => (n, Some(f)),
                        None => (spec.as_str(), None),
                    };
                    let field = match name {
                        "mode" => Field::Mode,
                        "nlink" => Field::Nlink,
                        "owner" => Field::Owner,
                        "group" => Field::Group,
                        "uid" => Field::Uid,
                        "gid" => Field::Gid,
                        "size" => Field::Size,
                        "size_or_dir" => Field::SizeOrDir,
                        "mtime" => Field::Mtime,
                        "name" => Field::Name,
                        "link" => Field::Link,
                        other => return Err(format!("unknown field {{{other}}}")),
                    };
                    let (align, width) = match fmt {
                        None => (Align::Left, 0),
                        Some(f) => {
                            let (a, w) = if let Some(w) = f.strip_prefix('>') {
                                (Align::Right, w)
                            } else if let Some(w) = f.strip_prefix('<') {
                                (Align::Left, w)
                            } else {
                                return Err(format!("bad width {f:?}: use >N or <N"));
                            };
                            let w: usize = w.parse().map_err(|_| format!("bad width {f:?}"))?;
                            if w > MAX_WIDTH {
                                return Err(format!("width {w} above {MAX_WIDTH}"));
                            }
                            (a, w)
                        }
                    };
                    if !lit.is_empty() {
                        items.push(Item::Lit(std::mem::take(&mut lit)));
                    }
                    items.push(Item::Field {
                        field,
                        align,
                        width,
                    });
                }
                '\r' | '\n' => return Err("line format must not contain CR or LF".into()),
                other => lit.push(other),
            }
        }
        if !lit.is_empty() {
            items.push(Item::Lit(lit));
        }
        Ok(Self {
            source: source.to_owned(),
            items,
        })
    }

    /// The source text.
    pub fn source(&self) -> &str {
        &self.source
    }
}

impl fmt::Debug for LineFormat {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "LineFormat({:?})", self.source)
    }
}

impl Serialize for LineFormat {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&self.source)
    }
}

impl<'de> Deserialize<'de> for LineFormat {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        LineFormat::parse(&s).map_err(serde::de::Error::custom)
    }
}

/// `drwxr-xr-x` from a node's metadata.
pub fn mode_string(meta: &FileMeta) -> String {
    let t = match meta.kind {
        FileKind::Dir => 'd',
        FileKind::File => '-',
        FileKind::Symlink { .. } => 'l',
    };
    let m = meta.mode;
    let bit = |mask: u32, c: char| if m & mask != 0 { c } else { '-' };
    let special =
        |exec: u32, special: u32, on: char, off: char| match (m & exec != 0, m & special != 0) {
            (true, true) => on,
            (false, true) => off,
            (true, false) => 'x',
            (false, false) => '-',
        };
    let mut s = String::with_capacity(10);
    s.push(t);
    s.push(bit(0o400, 'r'));
    s.push(bit(0o200, 'w'));
    s.push(special(0o100, 0o4000, 's', 'S'));
    s.push(bit(0o040, 'r'));
    s.push(bit(0o020, 'w'));
    s.push(special(0o010, 0o2000, 's', 'S'));
    s.push(bit(0o004, 'r'));
    s.push(bit(0o002, 'w'));
    s.push(special(0o001, 0o1000, 't', 'T'));
    s
}

/// Renders the long-listing date of `mtime` seen at `now`.
pub fn list_date(rules: &ListingRules, mtime: i64, now: i64) -> String {
    let window = i64::try_from(rules.recent_window_secs).unwrap_or(i64::MAX);
    let future = i64::try_from(rules.future_tolerance_secs).unwrap_or(i64::MAX);
    let recent = mtime > now.saturating_sub(window) && mtime <= now.saturating_add(future);
    let f = if recent {
        &rules.recent_date
    } else {
        &rules.old_date
    };
    format_unix(f, mtime, rules.utc_offset_minutes).unwrap_or_default()
}

fn pad(out: &mut Vec<u8>, v: &[u8], align: Align, width: usize) {
    let fill = width.saturating_sub(v.len());
    if align == Align::Right {
        out.extend(std::iter::repeat_n(b' ', fill));
    }
    out.extend_from_slice(v);
    if align == Align::Left {
        out.extend(std::iter::repeat_n(b' ', fill));
    }
}

/// What `LIST` options change in a line.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct LineStyle {
    /// `-n`: numeric owner and group.
    pub numeric: bool,
    /// `-h`: short sizes (`listing.human_sizes`).
    pub human: bool,
    /// `-F`: `/` after a directory's name and after a link's target that is one.
    pub classify: bool,
    /// What `-F` puts after the target of a link: `/` or `*`.
    pub target_suffix: Option<u8>,
}

/// Renders one long-listing line (without line ending).
pub fn long_line(rules: &ListingRules, name: &[u8], meta: &FileMeta, now: i64) -> Vec<u8> {
    styled_line(rules, name, meta, now, LineStyle::default())
}

/// The size as `-h` writes it: below `integer_below` in full, above it in the largest unit
/// with one decimal.
fn human_size(rules: &ListingRules, size: u64) -> String {
    let Some(h) = &rules.human_sizes else {
        return size.to_string();
    };
    if size < h.integer_below {
        return size.to_string();
    }
    #[allow(clippy::cast_precision_loss)]
    let mut value = size as f64;
    let mut unit = 0usize;
    while value >= 1024.0 && unit.saturating_add(1) < h.units.len() {
        value /= 1024.0;
        unit += 1;
    }
    format!("{value:.1}{}", h.units.get(unit).map_or("", String::as_str))
}

/// [`long_line`] with the options of a `LIST` argument.
pub(crate) fn styled_line(
    rules: &ListingRules,
    name: &[u8],
    meta: &FileMeta,
    now: i64,
    style: LineStyle,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(80);
    for item in &rules.line.items {
        match item {
            Item::Lit(s) => out.extend_from_slice(s.as_bytes()),
            Item::Field {
                field,
                align,
                width,
            } => {
                let value: Vec<u8> = match field {
                    Field::Mode => mode_string(meta).into_bytes(),
                    Field::Nlink => meta.nlink.to_string().into_bytes(),
                    Field::Owner if style.numeric => meta.uid.to_string().into_bytes(),
                    Field::Group if style.numeric => meta.gid.to_string().into_bytes(),
                    Field::Owner => meta.owner.clone().into_bytes(),
                    Field::Group => meta.group.clone().into_bytes(),
                    Field::Uid => meta.uid.to_string().into_bytes(),
                    Field::Gid => meta.gid.to_string().into_bytes(),
                    Field::Size if style.human => human_size(rules, meta.size).into_bytes(),
                    Field::Size => meta.size.to_string().into_bytes(),
                    Field::SizeOrDir => {
                        if meta.is_dir() {
                            rules.dir_size_text.clone().into_bytes()
                        } else {
                            meta.size.to_string().into_bytes()
                        }
                    }
                    Field::Mtime => list_date(rules, meta.mtime, now).into_bytes(),
                    Field::Name => {
                        let mut v: Vec<u8> = name
                            .iter()
                            .copied()
                            .filter(|&b| b != b'\r' && b != b'\n')
                            .collect();
                        if style.classify && !matches!(meta.kind, FileKind::Symlink { .. }) {
                            if meta.is_dir() {
                                v.push(b'/');
                            } else if meta.mode & 0o111 != 0 {
                                v.push(b'*');
                            }
                        }
                        v
                    }
                    Field::Link => match &meta.kind {
                        FileKind::Symlink { target } => {
                            let mut v = rules.link_arrow.clone().into_bytes();
                            v.extend(target.iter().copied().filter(|&b| b != b'\r' && b != b'\n'));
                            if style.classify {
                                v.extend(style.target_suffix);
                            }
                            v
                        }
                        _ => Vec::new(),
                    },
                };
                pad(&mut out, &value, *align, *width);
            }
        }
    }
    out
}

/// Options of a `LIST`/`NLST` argument.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ListArgs {
    /// `-a`/`-A`.
    pub all: bool,
    /// `-d`: list the directory itself.
    pub directory: bool,
    /// Path argument, if any.
    pub path: Option<Vec<u8>>,
    /// `-R`.
    pub recursive: bool,
    /// `-A` without `-a`.
    pub almost_all: bool,
    /// `-t`: newest first.
    pub by_time: bool,
    /// `-S`: largest first.
    pub by_size: bool,
    /// `-r`.
    pub reverse: bool,
    /// `-F`.
    pub classify: bool,
    /// `-n`.
    pub numeric: bool,
    /// `-h`.
    pub human: bool,
    /// `-L`: show what a link leads to.
    pub follow: bool,
    /// A name that begins with a dot, listed by itself, is left out (set for `LIST`).
    pub hide_dot_names: bool,
    /// A link named with a `/` behind it lists nothing (set for `LIST`).
    pub empty_for_link_slash: bool,
}

/// Splits option words from the path according to the persona.
#[cfg(test)]
pub(crate) fn parse_list_args(arg: Option<&[u8]>, mode: ListFlags) -> ListArgs {
    parse_list_args_with(arg, mode, "aAd")
}

/// Splits option words from the path, honouring only the option letters in `honoured`.
pub(crate) fn parse_list_args_with(
    arg: Option<&[u8]>,
    mode: ListFlags,
    honoured: &str,
) -> ListArgs {
    let mut out = ListArgs {
        all: false,
        directory: false,
        path: None,
        recursive: false,
        almost_all: false,
        by_time: false,
        by_size: false,
        reverse: false,
        classify: false,
        numeric: false,
        human: false,
        follow: false,
        hide_dot_names: false,
        empty_for_link_slash: false,
    };
    let mut every = false;
    let Some(mut rest) = arg else { return out };
    if mode != ListFlags::AsPath {
        loop {
            let trimmed = trim_start(rest);
            if trimmed.first() != Some(&b'-') {
                rest = trimmed;
                break;
            }
            let end = trimmed
                .iter()
                .position(|&b| b == b' ')
                .unwrap_or(trimmed.len());
            let (word, tail) = trimmed.split_at(end);
            if mode == ListFlags::Honour {
                for &b in word.iter().skip(1) {
                    if !honoured.as_bytes().contains(&b) {
                        continue;
                    }
                    match b {
                        b'a' => {
                            every = true;
                            out.all = true;
                        }
                        b'A' => {
                            out.all = true;
                            out.almost_all = true;
                        }
                        b'd' => out.directory = true,
                        b'R' => out.recursive = true,
                        b't' => out.by_time = true,
                        b'S' => out.by_size = true,
                        b'r' => out.reverse = true,
                        b'F' => out.classify = true,
                        b'n' => out.numeric = true,
                        b'h' => out.human = true,
                        b'L' => out.follow = true,
                        _ => {}
                    }
                }
            }
            rest = tail;
            if tail.is_empty() {
                break;
            }
        }
    }
    if !rest.is_empty() {
        out.path = Some(rest.to_vec());
    }
    // `-a` wins over `-A`.
    out.almost_all &= !every;
    out
}

fn trim_start(v: &[u8]) -> &[u8] {
    let n = v.iter().take_while(|&&b| b == b' ').count();
    v.get(n..).unwrap_or(&[])
}

/// Applies `-t` and `-S` to entries already in the persona's order. Ties keep that order,
/// and `-r` turns round the time or size comparison only, so alone it changes nothing.
pub(crate) fn reorder(entries: &mut [DirEntry], args: &ListArgs) {
    let key = |e: &DirEntry| {
        if args.by_time {
            e.meta.mtime
        } else {
            i64::try_from(e.meta.size).unwrap_or(i64::MAX)
        }
    };
    if args.by_time || args.by_size {
        // Newest and largest first, unless reversed.
        entries.sort_by(|a, b| {
            let order = key(b).cmp(&key(a));
            if args.reverse { order.reverse() } else { order }
        });
    }
}

/// Applies hidden-file rules and the sort order.
pub(crate) fn prepare(
    rules: &ListingRules,
    mut entries: Vec<DirEntry>,
    all: bool,
) -> Vec<DirEntry> {
    let show_hidden = match rules.hidden {
        HiddenFiles::Never => false,
        HiddenFiles::WithAllFlag => all,
        HiddenFiles::Always => true,
    };
    if !show_hidden {
        entries.retain(|e| e.name.first() != Some(&b'.'));
    }
    if rules.sort != SortOrder::Stored {
        entries.sort_by(|a, b| compare(rules, a, b));
    }
    entries
}

/// Order of two entries under `rules.sort` (`Stored` compares equal).
pub(crate) fn compare(rules: &ListingRules, a: &DirEntry, b: &DirEntry) -> std::cmp::Ordering {
    match rules.sort {
        SortOrder::Name => a.name.cmp(&b.name),
        SortOrder::NameCaseInsensitive => a
            .name
            .to_ascii_lowercase()
            .cmp(&b.name.to_ascii_lowercase())
            .then_with(|| a.name.cmp(&b.name)),
        SortOrder::DirsFirst => b
            .meta
            .is_dir()
            .cmp(&a.meta.is_dir())
            .then_with(|| a.name.cmp(&b.name)),
        SortOrder::Stored => std::cmp::Ordering::Equal,
    }
}

/// Sum of entry sizes in 1024-byte blocks, as `total` lines show it.
pub(crate) fn total_blocks(entries: &[DirEntry]) -> u64 {
    entries
        .iter()
        .map(|e| e.meta.size.div_ceil(1024))
        .fold(0u64, u64::saturating_add)
}

/// What the facts of a node depend on, besides the node.
pub(crate) struct FactWho {
    /// The session may change it.
    pub writable: bool,
    /// The session may read it.
    pub readable: bool,
    /// The name `UNIX.ownername` and `UNIX.groupname` give, if not the node's own.
    pub name: Option<String>,
}

/// Kind of an MLSx line.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum MlsKind {
    Entry,
    Cdir,
    Pdir,
}

/// Renders the facts of one MLSx line (`fact=value;...`), without the space and name.
pub(crate) fn facts(
    rules: &MlstRules,
    enabled: &[bool],
    meta: &FileMeta,
    kind: MlsKind,
    full_path: &[u8],
    who: &FactWho,
) -> Vec<u8> {
    let mut out = Vec::new();
    for (spec, on) in rules.facts.iter().zip(enabled.iter()) {
        if !on {
            continue;
        }
        let value: Option<String> = match spec.fact {
            Fact::Type => Some(match (kind, &meta.kind) {
                (MlsKind::Cdir, _) => rules.type_values.cdir.clone(),
                (MlsKind::Pdir, _) => rules.type_values.pdir.clone(),
                (_, FileKind::Dir) => rules.type_values.dir.clone(),
                (_, FileKind::File) => rules.type_values.file.clone(),
                (_, FileKind::Symlink { .. }) => rules.type_values.link.clone(),
            }),
            Fact::Size => (!meta.is_dir()).then(|| meta.size.to_string()),
            Fact::Modify => format_unix(&rules.modify_format, meta.mtime, 0),
            Fact::Perm => Some(match (meta.is_dir(), who.writable) {
                (true, true) => rules.perm.dir_writable.clone(),
                (true, false) => (!who.readable)
                    .then(|| rules.perm.dir_unreadable.clone())
                    .flatten()
                    .unwrap_or_else(|| rules.perm.dir.clone()),
                (false, true) => rules.perm.file_writable.clone(),
                (false, false) => (!who.readable)
                    .then(|| rules.perm.file_unreadable.clone())
                    .flatten()
                    .unwrap_or_else(|| rules.perm.file.clone()),
            }),
            Fact::Unique => Some(match rules.unique_device {
                // A file number of the size real filesystems give.
                Some(dev) => format!("{dev:X}U{:X}", fnv1a(full_path) & 0x00ff_ffff),
                None => format!("{:x}", fnv1a(full_path)),
            }),
            Fact::UnixMode => Some(if rules.mode_leading_zero {
                format!("0{:o}", meta.mode & 0o7777)
            } else {
                format!("{:04o}", meta.mode & 0o7777)
            }),
            Fact::UnixOwner => Some(who.name.clone().unwrap_or_else(|| meta.owner.clone())),
            Fact::UnixGroup => Some(who.name.clone().unwrap_or_else(|| meta.group.clone())),
            Fact::UnixUid => Some(meta.uid.to_string()),
            Fact::UnixGid => Some(meta.gid.to_string()),
        };
        if let Some(v) = value {
            out.extend_from_slice(spec.name.as_bytes());
            out.push(b'=');
            out.extend(v.bytes().filter(|&b| b != b';' && b != b'\r' && b != b'\n'));
            out.push(b';');
        }
    }
    out
}

/// The `{facts}` text of `OPTS MLST` and FEAT: enabled fact names, each followed by `;`.
pub(crate) fn enabled_names(rules: &MlstRules, enabled: &[bool]) -> String {
    let mut s = String::new();
    for (spec, on) in rules.facts.iter().zip(enabled.iter()) {
        if *on {
            s.push_str(&spec.name);
            s.push(';');
        }
    }
    s
}

/// The facts of `list` (`name;name;`) that the server has, in the client's order and as often
/// as asked, spelled as the server spells them. A name without its `;` is ignored.
pub(crate) fn requested_names(rules: &MlstRules, list: &[u8]) -> String {
    let mut out = String::new();
    let mut parts = list.split(|&b| b == b';').peekable();
    while let Some(part) = parts.next() {
        if parts.peek().is_none() || out.len() > 1024 {
            break;
        }
        let spec = rules
            .facts
            .iter()
            .find(|f| part.eq_ignore_ascii_case(f.name.as_bytes()));
        if let Some(spec) = spec {
            out.push_str(&spec.name);
            out.push(';');
        }
    }
    out
}

fn fnv1a(data: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in data {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    h
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::reply::ReplyLineEnding;

    fn rules() -> ListingRules {
        ListingRules {
            line: LineFormat::parse(
                "{mode} {nlink:>3} {owner:<8} {group:<8} {size:>8} {mtime} {name}{link}",
            )
            .unwrap(),
            recent_date: "[month repr:short] [day padding:space] [hour]:[minute]".into(),
            old_date: "[month repr:short] [day padding:space]  [year]".into(),
            recent_window_secs: 15_552_000,
            future_tolerance_secs: 3600,
            utc_offset_minutes: 0,
            line_ending: ReplyLineEnding::Crlf,
            sort: SortOrder::Name,
            hidden: HiddenFiles::WithAllFlag,
            dot_entries: false,
            flags: ListFlags::Honour,
            total_line: None,
            dir_size_text: "<DIR>".into(),
            link_arrow: " -> ".into(),
            missing: None,
            nlst_prefix: false,
            argument: crate::persona::ListArgument::Path,
            honoured_flags: None,
            dot_entries_sorted: false,
            dot_filter_implies_all: false,
            classify: None,
            unreadable: None,
            glob: None,
            missing_after_data: None,
            recursive: false,
            unreadable_is_empty: false,
            nlst_directory_order: false,
            almost_all_without_dots: false,
            human_sizes: None,
            link_argument_from_cwd: false,
            recursive_dot_is_bare: false,
            nlst_skips_dangling_links: false,
            nlst_drops_dot_slash: false,
            nlst_ignores_directory_flag: false,
            hidden_names_need_all: false,
        }
    }

    fn meta(kind: FileKind, mode: u32, size: u64, mtime: i64) -> FileMeta {
        FileMeta {
            kind,
            size,
            mtime,
            mode,
            nlink: 1,
            owner: "ftp".into(),
            group: "ftp".into(),
            uid: 21,
            gid: 21,
        }
    }

    #[test]
    fn modes() {
        assert_eq!(mode_string(&meta(FileKind::Dir, 0o755, 0, 0)), "drwxr-xr-x");
        assert_eq!(
            mode_string(&meta(FileKind::File, 0o4755, 0, 0)),
            "-rwsr-xr-x"
        );
        assert_eq!(
            mode_string(&meta(FileKind::File, 0o2644, 0, 0)),
            "-rw-r-Sr--"
        );
        assert_eq!(
            mode_string(&meta(FileKind::Dir, 0o1777, 0, 0)),
            "drwxrwxrwt"
        );
        assert_eq!(
            mode_string(&meta(FileKind::Dir, 0o1776, 0, 0)),
            "drwxrwxrwT"
        );
        assert_eq!(
            mode_string(&meta(FileKind::Symlink { target: vec![] }, 0o777, 0, 0)),
            "lrwxrwxrwx"
        );
    }

    #[test]
    fn line_layout() {
        let now = 1_767_225_600; // 2026-01-01T00:00:00Z
        let r = rules();
        let m = meta(FileKind::File, 0o644, 1234, now - 86_400);
        assert_eq!(
            String::from_utf8(long_line(&r, b"a.txt", &m, now)).unwrap(),
            "-rw-r--r--   1 ftp      ftp          1234 Dec 31 00:00 a.txt"
        );
        let l = meta(
            FileKind::Symlink {
                target: b"a.txt".to_vec(),
            },
            0o777,
            5,
            0,
        );
        assert_eq!(
            String::from_utf8(long_line(&r, b"ln", &l, now)).unwrap(),
            "lrwxrwxrwx   1 ftp      ftp             5 Jan  1  1970 ln -> a.txt"
        );
    }

    #[test]
    fn line_format_errors() {
        assert!(LineFormat::parse("{nope}").is_err());
        assert!(LineFormat::parse("{size:8}").is_err());
        assert!(LineFormat::parse("{size:>99}").is_err());
        assert!(LineFormat::parse("{size").is_err());
        assert!(LineFormat::parse("a\nb").is_err());
    }

    #[test]
    fn list_args() {
        let a = parse_list_args(Some(b"-la /pub"), ListFlags::Honour);
        assert_eq!(
            (a.all, a.directory, a.path.as_deref()),
            (true, false, Some(&b"/pub"[..]))
        );
        let a = parse_list_args(Some(b"-l -d"), ListFlags::Honour);
        assert_eq!((a.all, a.directory, a.path), (false, true, None));
        let a = parse_list_args(Some(b"-la"), ListFlags::Ignore);
        assert_eq!((a.all, a.path), (false, None));
        let a = parse_list_args(Some(b"-la"), ListFlags::AsPath);
        assert_eq!(a.path.as_deref(), Some(&b"-la"[..]));
        let a = parse_list_args(None, ListFlags::Honour);
        assert_eq!(a.path, None);
    }

    #[test]
    fn hidden_and_sort() {
        let r = rules();
        let e = |n: &str, dir: bool| DirEntry {
            name: n.as_bytes().to_vec(),
            meta: meta(
                if dir { FileKind::Dir } else { FileKind::File },
                0o644,
                0,
                0,
            ),
        };
        let list = vec![e("b", false), e(".h", false), e("A", true), e("a", false)];
        let names = |v: Vec<DirEntry>| -> Vec<String> {
            v.into_iter()
                .map(|e| String::from_utf8(e.name).unwrap())
                .collect()
        };
        assert_eq!(names(prepare(&r, list.clone(), false)), ["A", "a", "b"]);
        assert_eq!(
            names(prepare(&r, list.clone(), true)),
            [".h", "A", "a", "b"]
        );
        let mut r2 = r.clone();
        r2.sort = SortOrder::DirsFirst;
        r2.hidden = HiddenFiles::Never;
        assert_eq!(names(prepare(&r2, list, true)), ["A", "a", "b"]);
    }
}
