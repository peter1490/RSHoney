//! Listing known-answer tests across date boundaries (recent window, future tolerance, year
//! change through the host's UTC offset, leap day) and mode strings.

mod common;

use common::*;
use rsh_proto_ftp::{FileKind, FileMeta, list_date, long_line, mode_string};

const NOW: i64 = START as i64; // 2026-01-01T00:00:00Z
const DAY: i64 = 86_400;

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
fn kestrel_recent_and_old_boundaries() {
    let p = persona("kestrel");
    let r = &p.listing;
    let window = r.recent_window_secs as i64;
    let cases: &[(i64, &str)] = &[
        (NOW - 1, "Dec 31 23:59"),
        (NOW - window, "Jul  5  2025"),
        (NOW - window + 1, "Jul  5 00:00"),
        (NOW - 30 * DAY, "Dec  2 00:00"),
        (NOW + 3600, "Jan  1 01:00"),
        (NOW + 3601, "Jan  1  2026"),
        (1_709_208_000, "Feb 29  2024"), // 2024-02-29T12:00:00Z
        (0, "Jan  1  1970"),
    ];
    for (mtime, want) in cases {
        assert_eq!(list_date(r, *mtime, NOW), *want, "mtime {mtime}");
    }
}

#[test]
fn lumen_offset_moves_dates_across_the_year() {
    let p = persona("lumen");
    let r = &p.listing;
    // UTC+1: 23:30Z on Dec 31 is already the new year locally.
    assert_eq!(list_date(r, NOW - 1800, NOW), "01-01-26  12:30AM");
    assert_eq!(list_date(r, NOW - 3601, NOW), "12-31-25  11:59PM");
    // No future tolerance: one second ahead is "old" (same format on this product).
    assert_eq!(list_date(r, NOW + 1, NOW), "01-01-26  01:00AM");
}

#[test]
fn long_lines_known_answers() {
    let p = persona("kestrel");
    let r = &p.listing;
    let f = meta(FileKind::File, 0o644, 1234, NOW - DAY);
    assert_eq!(
        String::from_utf8(long_line(r, b"a.txt", &f, NOW)).unwrap(),
        "-rw-r--r--   1 ftp      ftp          1234 Dec 31 00:00 a.txt"
    );
    let mut long_owner = f.clone();
    long_owner.owner = "averyveryverylongowner".into();
    long_owner.size = 123_456_789_012;
    assert_eq!(
        String::from_utf8(long_line(r, b"big", &long_owner, NOW)).unwrap(),
        "-rw-r--r--   1 averyveryverylongowner ftp      123456789012 Dec 31 00:00 big"
    );
    let l = meta(
        FileKind::Symlink {
            target: b"../etc/passwd".to_vec(),
        },
        0o777,
        13,
        NOW - 400 * DAY,
    );
    assert_eq!(
        String::from_utf8(long_line(r, b"pw", &l, NOW)).unwrap(),
        "lrwxrwxrwx   1 ftp      ftp            13 Nov 27  2024 pw -> ../etc/passwd"
    );
    // CR and LF in names never reach the wire.
    assert_eq!(
        String::from_utf8(long_line(r, b"evil\r\n226 ok", &f, NOW)).unwrap(),
        "-rw-r--r--   1 ftp      ftp          1234 Dec 31 00:00 evil226 ok"
    );

    let p = persona("lumen");
    let d = meta(FileKind::Dir, 0o755, 4096, NOW - 2 * DAY);
    assert_eq!(
        String::from_utf8(long_line(&p.listing, b"Folder", &d, NOW)).unwrap(),
        "12-30-25  01:00AM          <DIR> Folder"
    );
}

#[test]
fn mode_strings() {
    let cases: &[(FileKind, u32, &str)] = &[
        (FileKind::File, 0o4755, "-rwsr-xr-x"),
        (FileKind::File, 0o2644, "-rw-r-Sr--"),
        (FileKind::Dir, 0o1777, "drwxrwxrwt"),
        (FileKind::Dir, 0o1770, "drwxrwx--T"),
        (FileKind::File, 0, "----------"),
    ];
    for (kind, mode, want) in cases {
        assert_eq!(mode_string(&meta(kind.clone(), *mode, 0, 0)), *want);
    }
}
