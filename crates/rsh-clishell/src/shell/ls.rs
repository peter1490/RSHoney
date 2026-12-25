//! `ls` mechanics: mode strings, human sizes, sorting and the multi-column layout. The
//! long-format layout itself is a dialect template.

use super::dialect::LsSort;
use super::fs::{FileKind, FileMeta};

/// `drwxr-xr-x`-style mode string (POSIX).
pub fn mode_string(m: &FileMeta) -> String {
    let t = match m.kind {
        FileKind::File => '-',
        FileKind::Dir => 'd',
        FileKind::Symlink => 'l',
        FileKind::CharDevice => 'c',
        FileKind::BlockDevice => 'b',
        FileKind::Fifo => 'p',
        FileKind::Socket => 's',
    };
    let bit = |mask: u32, c: char| if m.mode & mask != 0 { c } else { '-' };
    let special =
        |x: u32, s: u32, lower: char, upper: char| match (m.mode & x != 0, m.mode & s != 0) {
            (true, true) => lower,
            (false, true) => upper,
            (true, false) => 'x',
            (false, false) => '-',
        };
    [
        t,
        bit(0o400, 'r'),
        bit(0o200, 'w'),
        special(0o100, 0o4000, 's', 'S'),
        bit(0o040, 'r'),
        bit(0o020, 'w'),
        special(0o010, 0o2000, 's', 'S'),
        bit(0o004, 'r'),
        bit(0o002, 'w'),
        special(0o001, 0o1000, 't', 'T'),
    ]
    .iter()
    .collect()
}

/// Human-readable size in the GNU style (`-h`): one decimal below 10, rounded up.
/// Assumed, not verified against every coreutils/busybox build.
pub fn human_size(size: u64) -> String {
    if size < 1024 {
        return size.to_string();
    }
    let units = ['K', 'M', 'G', 'T', 'P', 'E'];
    let mut v = size as f64 / 1024.0;
    let mut u = 0;
    while v >= 1024.0 && u + 1 < units.len() {
        v /= 1024.0;
        u += 1;
    }
    let unit = units.get(u).copied().unwrap_or('E');
    if v < 10.0 {
        let r = (v * 10.0).ceil() / 10.0;
        if r >= 10.0 {
            format!("{}{unit}", r.ceil() as u64)
        } else {
            format!("{r:.1}{unit}")
        }
    } else {
        format!("{}{unit}", v.ceil() as u64)
    }
}

/// BusyBox's `-h`: bytes below 1024, then one decimal, rounded to nearest.
pub fn human_one_decimal(size: u64) -> String {
    if size < 1024 {
        return size.to_string();
    }
    let units = ['K', 'M', 'G', 'T', 'P', 'E'];
    let mut v = size as f64 / 1024.0;
    let mut u = 0;
    while v >= 1024.0 && u + 1 < units.len() {
        v /= 1024.0;
        u += 1;
    }
    format!("{v:.1}{}", units.get(u).copied().unwrap_or('E'))
}

fn fold_key(name: &str) -> Vec<u8> {
    name.bytes()
        .filter(|b| b.is_ascii_alphanumeric() || *b >= 0x80)
        .map(|b| b.to_ascii_lowercase())
        .collect()
}

/// Sorts names in place.
pub fn sort_names<T>(items: &mut [T], name: impl Fn(&T) -> &str, sort: LsSort) {
    match sort {
        LsSort::Bytewise => items.sort_by(|a, b| name(a).as_bytes().cmp(name(b).as_bytes())),
        LsSort::Folded => items.sort_by(|a, b| {
            fold_key(name(a))
                .cmp(&fold_key(name(b)))
                .then_with(|| name(a).as_bytes().cmp(name(b).as_bytes()))
        }),
    }
}

/// Lays out names as `ls -m` does: separated by commas, a new line before `width` is reached
/// (0: one line).
pub fn commas(names: &[String], width: usize) -> String {
    let mut out = String::new();
    let mut at = 0usize;
    for (i, name) in names.iter().enumerate() {
        let len = name.chars().count();
        if i > 0 {
            if width == 0 || at.saturating_add(len).saturating_add(2) < width {
                out.push_str(", ");
                at = at.saturating_add(2);
            } else {
                out.push_str(",\n");
                at = 0;
            }
        }
        out.push_str(name);
        at = at.saturating_add(len);
    }
    if !names.is_empty() {
        out.push('\n');
    }
    out
}

/// Lays out names as GNU `ls -C` (`across` false) or `ls -x` does. Each name comes with
/// the number of columns it fills, which colour sequences do not count towards. A column is
/// at least three wide, the line stays short of `width` (0: no limit), and the padding is
/// tabs where `tabsize` is not 0 and one of them brings the cursor nearer.
pub fn gnu_columns(
    names: &[(String, usize)],
    width: usize,
    tabsize: usize,
    across: bool,
) -> String {
    let n = names.len();
    if n == 0 {
        return String::new();
    }
    let max_cols = if width == 0 {
        n
    } else {
        (width / 3).clamp(1, n)
    };
    // The entry at `col` of `row` when there are `cols` columns over `rows` rows.
    let at = |row: usize, col: usize, rows: usize, cols: usize| {
        if across {
            row * cols + col
        } else {
            col * rows + row
        }
    };
    let layout = |cols: usize| -> (usize, Vec<usize>) {
        let rows = n.div_ceil(cols);
        let used = if across { cols } else { n.div_ceil(rows) };
        let widths = (0..used)
            .map(|c| {
                let gap = if c + 1 == used { 0 } else { 2 };
                (0..rows)
                    .filter_map(|r| names.get(at(r, c, rows, used)))
                    .map(|(_, len)| len.saturating_add(gap))
                    .max()
                    .unwrap_or(0)
                    .max(3)
            })
            .collect();
        (rows, widths)
    };
    let (rows, widths) = (2..=max_cols)
        .rev()
        .map(layout)
        .find(|(_, w)| width == 0 || w.iter().fold(0usize, |a, b| a.saturating_add(*b)) < width)
        .unwrap_or_else(|| layout(1));
    let cols = widths.len();
    let mut out = String::new();
    for r in 0..rows {
        let mut pos = 0usize;
        for (c, w) in widths.iter().enumerate() {
            let Some((name, len)) = names.get(at(r, c, rows, cols)) else {
                break;
            };
            out.push_str(name);
            let next = c + 1 < cols && names.get(at(r, c + 1, rows, cols)).is_some();
            if !next {
                break;
            }
            let (mut from, to) = (pos.saturating_add(*len), pos.saturating_add(*w));
            while from < to {
                if tabsize != 0 && to / tabsize > (from + 1) / tabsize {
                    out.push('\t');
                    from += tabsize - from % tabsize;
                } else {
                    out.push(' ');
                    from += 1;
                }
            }
            pos = to;
        }
        out.push('\n');
    }
    out
}

/// Lays out names in columns, filled top to bottom, as wide as `width` allows.
pub fn columns(names: &[String], width: usize, gap: usize) -> String {
    if names.is_empty() {
        return String::new();
    }
    let lens: Vec<usize> = names.iter().map(|n| n.chars().count()).collect();
    let n = names.len();
    let max_cols = (width / (1 + gap).max(1)).clamp(1, n);
    let mut best = (1usize, vec![lens.iter().copied().max().unwrap_or(0)]);
    for cols in (2..=max_cols).rev() {
        let rows = n.div_ceil(cols);
        let used_cols = n.div_ceil(rows);
        let mut widths = Vec::with_capacity(used_cols);
        for c in 0..used_cols {
            let w = (0..rows)
                .filter_map(|r| lens.get(c * rows + r))
                .copied()
                .max()
                .unwrap_or(0);
            widths.push(w);
        }
        let total: usize = widths.iter().sum::<usize>() + gap * used_cols.saturating_sub(1);
        if total <= width {
            best = (rows, widths);
            break;
        }
    }
    let (rows, widths) = best;
    let rows = if widths.len() == 1 { n } else { rows };
    let mut out = String::new();
    for r in 0..rows {
        let mut line = String::new();
        for (c, w) in widths.iter().enumerate() {
            let Some(name) = names.get(c * rows + r) else {
                continue;
            };
            let last = names.get((c + 1) * rows + r).is_none();
            line.push_str(name);
            if !last {
                let len = lens.get(c * rows + r).copied().unwrap_or(0);
                line.extend(std::iter::repeat_n(' ', w.saturating_sub(len) + gap));
            }
        }
        out.push_str(&line);
        out.push('\n');
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn meta(kind: FileKind, mode: u32) -> FileMeta {
        FileMeta {
            kind,
            mode,
            uid: 0,
            gid: 0,
            size: 0,
            mtime: 0,
            nlink: 1,
            blocks: 0,
            target: None,
            rdev: None,
            inode: 1,
            attributes: None,
        }
    }

    #[test]
    fn modes() {
        assert_eq!(mode_string(&meta(FileKind::Dir, 0o1777)), "drwxrwxrwt");
        assert_eq!(mode_string(&meta(FileKind::File, 0o4755)), "-rwsr-xr-x");
        assert_eq!(mode_string(&meta(FileKind::File, 0o2644)), "-rw-r-Sr--");
        assert_eq!(mode_string(&meta(FileKind::Symlink, 0o777)), "lrwxrwxrwx");
    }

    #[test]
    fn human() {
        assert_eq!(human_size(1000), "1000");
        assert_eq!(human_size(1025), "1.1K");
        assert_eq!(human_size(4096), "4.0K");
        assert_eq!(human_size(1_200_000), "1.2M");
        assert_eq!(human_size(50 * 1024), "50K");
        assert_eq!(human_size(u64::MAX), "16E");
    }

    #[test]
    fn column_layout() {
        let names: Vec<String> = ["bin", "dev", "etc", "home", "lib", "tmp", "usr", "var"]
            .iter()
            .map(|s| (*s).to_owned())
            .collect();
        assert_eq!(
            columns(&names, 80, 2),
            "bin  dev  etc  home  lib  tmp  usr  var\n"
        );
        assert_eq!(
            columns(&names, 20, 2),
            "bin  etc   lib  usr\ndev  home  tmp  var\n"
        );
        assert_eq!(
            columns(&names, 15, 2),
            "bin  home  usr\ndev  lib   var\netc  tmp\n"
        );
        assert_eq!(columns(&names, 1, 2).lines().count(), 8);
        let mut v = vec!["b".to_owned(), ".a".to_owned(), "A".to_owned()];
        sort_names(&mut v, |s| s.as_str(), LsSort::Folded);
        assert_eq!(v, vec![".a", "A", "b"]);
        sort_names(&mut v, |s| s.as_str(), LsSort::Bytewise);
        assert_eq!(v, vec![".a", "A", "b"]);
    }
}
