//! The files `capture_files.py` sets up on the reference `openssh-10.0p1`, in memory.
//!
//! Shared by `tests/captured_files.rs`, which replays the captures, and
//! `examples/lab_candidate.rs`, which serves the same files over TCP so that real clients can be
//! run against the reference and the engine.
#![allow(dead_code)]

use std::collections::BTreeMap;
use std::sync::Arc;

use crate::memfs::{Entry, Host, MemFs, Node};

/// The lab's account (lab/refs/openssh-10.0p1).
pub const USER: &str = "jsmith";
pub const PASSWORD: &str = "Northwind2026!";

/// What capture_files.py adds to them for its probe session (`PROBE_SETUP`), at the time
/// `now`, with root's entry of the password file.
pub fn add_probe_files(fs: &MemFs, now: u32) {
    let put = |path: &str, node: Node, mode: u32| {
        let mut e = Entry::new(node, mode);
        (e.atime, e.mtime) = (now, now);
        (e.owner, e.uid, e.gid) = (USER, 1000, 1000);
        fs.insert(path, e);
    };
    let home = "/home/jsmith";
    put(
        &format!("{home}/ten"),
        Node::File(b"0123456789".to_vec()),
        0o644,
    );
    put(&format!("{home}/d"), Node::Dir, 0o755);
    put(&format!("{home}/d/sub"), Node::Dir, 0o755);
    put(
        &format!("{home}/dlink"),
        Node::Link("d/sub".to_owned()),
        0o777,
    );
    put(
        &format!("{home}/flink"),
        Node::Link("ten".to_owned()),
        0o777,
    );
    fs.put(
        "/etc/passwd",
        Node::File(b"root:x:0:0:root:/root:/bin/bash\n".to_vec()),
    );
}

/// What capture_files.py set up, at the time `now`.
pub fn reference_fs(now: u32) -> Arc<MemFs> {
    const FIXED: u32 = 1_767_225_600; // 2026-01-01 00:00 UTC
    let mut entries = BTreeMap::new();
    let mut put = |path: &str, node: Node, mode: u32, atime: u32, mtime: u32| {
        let mut e = Entry::new(node, mode);
        (e.atime, e.mtime) = (atime, mtime);
        if path.starts_with("/home/jsmith") {
            (e.owner, e.uid, e.gid) = (USER, 1000, 1000);
        }
        entries.insert(path.to_owned(), e);
    };
    let file = |data: &str| Node::File(data.as_bytes().to_vec());
    let link = |target: &str| Node::Link(target.to_owned());

    for path in ["/", "/home", "/etc", "/dev"] {
        put(path, Node::Dir, 0o755, FIXED, FIXED);
    }
    put("/etc/shadow", file("x\n"), 0o640, FIXED, FIXED);
    put("/etc/hostname", file("decoy\n"), 0o644, FIXED, FIXED);
    put("/dev/null", Node::Device, 0o666, FIXED, FIXED);

    let home = "/home/jsmith";
    let at = |p: &str| format!("{home}/{p}");
    for p in ["cap", "cap/docs"] {
        put(&at(p), Node::Dir, 0o755, FIXED, FIXED);
    }
    put(
        &at("cap/notes.txt"),
        file("first line\nsecond line\n"),
        0o644,
        FIXED,
        FIXED,
    );
    put(&at("cap/docs/a.txt"), file("A"), 0o644, FIXED, FIXED);
    put(&at("cap/link"), link("notes.txt"), 0o777, FIXED, FIXED);

    for p in ["cap2", "many", "age"] {
        put(&at(p), Node::Dir, 0o755, now, now);
    }
    let timed = [
        ("cap2/old", 1_580_702_706),
        ("cap2/recent", now - 3600),
        ("cap2/future", now + 2 * 86_400),
        ("age/d182", now - 182 * 86_400),
        ("age/d183", now - 183 * 86_400),
        ("age/inside", now - 15_767_400),
        ("age/outside", now - 15_768_600),
    ];
    for (p, time) in timed {
        put(&at(p), file(""), 0o644, time, time);
    }
    put(&at("cap2/dangling"), link("/nonexistent"), 0o777, now, now);
    for i in 1..=120 {
        put(&at(&format!("many/f{i:03}")), file(""), 0o644, now, now);
    }

    // The home directory as the listings of its sub-directories show it.
    let mut e = Entry::new(Node::Dir, 0o700);
    (e.owner, e.uid, e.gid) = (USER, 1000, 1000);
    (e.atime, e.mtime, e.nlink) = (FIXED, now, Some(1));
    entries.insert(home.to_owned(), e);

    Arc::new(MemFs::with(
        entries,
        Host {
            home: home.to_owned(),
            now,
            user: (USER, 1000),
            read_only: vec!["/etc".to_owned()],
            unreadable: vec!["/etc/shadow".to_owned()],
            posix: true,
            // Debian gives an account with its own group a umask of 002.
            umask: 0o002,
        },
    ))
}
