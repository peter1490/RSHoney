//! The stores, above all the journal of [`FileRegistry`]: what survives a restart, a crash in
//! the middle of an append, a full journal, compaction and a second opener.

use std::path::Path;
use std::sync::Arc;

use proptest::prelude::*;
use rsh_honeytoken::{
    ExactValue, FileRegistry, FileRegistryLimits, KeyId, KindClass, MemoryRegistry, PlacementId,
    RegistryRecord, RegistryStore,
};

fn record(id: &str, value: &str) -> RegistryRecord {
    RegistryRecord {
        token_id: id.to_owned(),
        kind: "illustrative-kind".to_owned(),
        class: KindClass::Password,
        placement: PlacementId(7),
        key_id: KeyId(1),
        issued_week: 3,
        minted_at: 1_000,
        expires_at: None,
        parts: Vec::new(),
        exact_values: vec![ExactValue {
            role: None,
            value: value.to_owned(),
            case_insensitive: false,
        }],
    }
}

fn ids(store: &dyn RegistryStore) -> Vec<String> {
    store
        .records()
        .unwrap()
        .into_iter()
        .map(|r| r.token_id)
        .collect()
}

fn journal_lines(path: &Path) -> usize {
    std::fs::read(path)
        .unwrap()
        .iter()
        .filter(|b| **b == b'\n')
        .count()
}

/// The length of the journal line that `put(record)` writes, without its newline.
fn line_length(r: &RegistryRecord) -> usize {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("probe.jsonl");
    FileRegistry::open(&path).unwrap().put(r.clone()).unwrap();
    std::fs::read(&path).unwrap().len() - 1
}

#[cfg(unix)]
fn mode(path: &Path) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(path).unwrap().permissions().mode() & 0o777
}

#[test]
fn records_survive_a_restart() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("registry.jsonl");
    {
        let reg = FileRegistry::open(&path).unwrap();
        assert!(reg.is_empty().unwrap());
        reg.put(record("b", "second-value")).unwrap();
        reg.put_all(vec![record("a", "first-value"), record("c", "third-value")])
            .unwrap();
        reg.put(record("a", "first-value-replaced")).unwrap();
        assert!(reg.remove("c").unwrap());
        assert!(!reg.remove("c").unwrap());
        assert!(reg.put(record("", "no-id")).is_err());
        assert!(reg.put(record(&"x".repeat(129), "long-id")).is_err());
    }
    #[cfg(unix)]
    assert_eq!(mode(&path), 0o600);
    let reg = FileRegistry::open(&path).unwrap();
    assert_eq!(ids(&reg), ["a", "b"]);
    assert_eq!(reg.len().unwrap(), 2);
    assert_eq!(
        reg.get("a").unwrap().unwrap(),
        record("a", "first-value-replaced")
    );
    assert_eq!(reg.get("c").unwrap(), None);
    assert_eq!(reg.path(), path);
}

#[test]
fn a_crash_in_the_middle_of_an_append_loses_only_that_append() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("registry.jsonl");
    {
        let reg = FileRegistry::open(&path).unwrap();
        reg.put(record("a", "first-value")).unwrap();
        reg.put(record("b", "second-value")).unwrap();
    }
    let whole = std::fs::read(&path).unwrap();
    // Every point at which the append of "b" can have been cut, the newline included.
    let first = whole.iter().position(|b| *b == b'\n').unwrap() + 1;
    for cut in first..whole.len() {
        std::fs::write(&path, &whole[..cut]).unwrap();
        {
            let reg = FileRegistry::open(&path).unwrap();
            // A line that lost only its newline is whole.
            let expected: &[&str] = if cut == whole.len() - 1 {
                &["a", "b"]
            } else {
                &["a"]
            };
            assert_eq!(ids(&reg), expected, "cut at {cut}");
            reg.put(record("c", "third-value")).unwrap();
        }
        // The next append must not have been glued to what the crash left.
        let reg = FileRegistry::open(&path)
            .unwrap_or_else(|e| panic!("cut at {cut}: reopening failed: {e}"));
        assert!(ids(&reg).contains(&"c".to_owned()), "cut at {cut}");
        assert!(ids(&reg).contains(&"a".to_owned()), "cut at {cut}");
    }
}

#[test]
fn a_damaged_line_inside_the_journal_is_an_error_and_is_left_alone() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("registry.jsonl");
    FileRegistry::open(&path)
        .unwrap()
        .put(record("a", "first-value"))
        .unwrap();
    let good = std::fs::read(&path).unwrap();
    let mut damaged = b"{\"op\":\"put\"\n".to_vec();
    damaged.extend_from_slice(&good);
    std::fs::write(&path, &damaged).unwrap();
    let e = FileRegistry::open(&path).unwrap_err().to_string();
    assert!(e.contains("journal line 1"), "{e}");
    assert_eq!(std::fs::read(&path).unwrap(), damaged);
}

#[test]
fn a_line_of_exactly_the_limit_can_be_read_back() {
    let r = record("a", "boundary-value");
    let len = line_length(&r);
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("registry.jsonl");
    let limits = FileRegistryLimits {
        max_line_bytes: len,
        ..FileRegistryLimits::default()
    };
    {
        let reg = FileRegistry::open_with(&path, limits).unwrap();
        reg.put(r.clone()).unwrap();
        // One byte more is refused, and nothing is written for it.
        assert!(reg.put(record("a", "boundary-value+")).is_err());
        assert_eq!(reg.get("a").unwrap(), Some(r.clone()));
    }
    let reg = FileRegistry::open_with(&path, limits).unwrap();
    assert_eq!(reg.get("a").unwrap(), Some(r));
    drop(reg);
    let smaller = FileRegistryLimits {
        max_line_bytes: len - 1,
        ..limits
    };
    assert!(FileRegistry::open_with(&path, smaller).is_err());
}

#[test]
fn the_record_limit_holds_when_writing_and_when_reading() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("registry.jsonl");
    let limits = FileRegistryLimits {
        max_records: 2,
        ..FileRegistryLimits::default()
    };
    {
        let reg = FileRegistry::open_with(&path, limits).unwrap();
        reg.put(record("a", "v")).unwrap();
        reg.put(record("b", "v")).unwrap();
        assert!(reg.put(record("c", "v")).is_err());
        reg.put(record("a", "replaced-when-full")).unwrap();
        assert!(reg.remove("a").unwrap());
        reg.put(record("c", "v")).unwrap();
    }
    assert_eq!(
        ids(&FileRegistry::open_with(&path, limits).unwrap()),
        ["b", "c"]
    );
    let one = FileRegistryLimits {
        max_records: 1,
        ..limits
    };
    assert!(FileRegistry::open_with(&path, one).is_err());
}

#[test]
fn the_journal_never_grows_past_the_size_at_which_it_is_refused() {
    let len = line_length(&record("a", "some-value")) as u64 + 1;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("registry.jsonl");
    let limits = FileRegistryLimits {
        max_file_bytes: 3 * len,
        ..FileRegistryLimits::default()
    };
    {
        let reg = FileRegistry::open_with(&path, limits).unwrap();
        // Replacing a record over and over compacts instead of growing.
        for _ in 0..10 {
            reg.put(record("a", "some-value")).unwrap();
            assert!(std::fs::metadata(&path).unwrap().len() <= 3 * len);
        }
        reg.put(record("b", "some-value")).unwrap();
        reg.put(record("c", "some-value")).unwrap();
        // Three live records fill it; a fourth is refused and forgotten.
        assert!(reg.put(record("d", "some-value")).is_err());
        assert_eq!(ids(&reg), ["a", "b", "c"]);
        // Removing still works on a full journal.
        assert!(reg.remove("b").unwrap());
        assert!(std::fs::metadata(&path).unwrap().len() <= 3 * len);
        reg.put(record("d", "some-value")).unwrap();
    }
    let reg = FileRegistry::open_with(&path, limits).unwrap();
    assert_eq!(ids(&reg), ["a", "c", "d"]);
    drop(reg);
    let smaller = FileRegistryLimits {
        max_file_bytes: len,
        ..limits
    };
    assert!(FileRegistry::open_with(&path, smaller).is_err());
}

#[test]
fn compaction_keeps_the_records_and_the_mode() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("registry.jsonl");
    // Left over by an interrupted compaction, readable by everyone.
    let stale = dir.path().join("registry.jsonl.compact.tmp");
    std::fs::write(&stale, b"left over").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&stale, std::fs::Permissions::from_mode(0o644)).unwrap();
    }
    {
        let reg = FileRegistry::open(&path).unwrap();
        for i in 0..20 {
            reg.put(record("a", &format!("value-{i}"))).unwrap();
        }
        reg.put(record("b", "other")).unwrap();
        assert_eq!(journal_lines(&path), 21);
        reg.compact().unwrap();
        assert_eq!(journal_lines(&path), 2);
        #[cfg(unix)]
        assert_eq!(mode(&path), 0o600);
        // Appends after a compaction go to the new file.
        reg.put(record("c", "after")).unwrap();
        assert_eq!(journal_lines(&path), 3);
    }
    let reg = FileRegistry::open(&path).unwrap();
    assert_eq!(ids(&reg), ["a", "b", "c"]);
    assert_eq!(reg.get("a").unwrap(), Some(record("a", "value-19")));
    assert!(!stale.exists());
}

#[test]
fn compaction_happens_by_itself() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("registry.jsonl");
    let reg = FileRegistry::open(&path).unwrap();
    for i in 0..1100 {
        reg.put(record("a", &format!("value-{i}"))).unwrap();
    }
    assert!(journal_lines(&path) < 1100);
    assert_eq!(reg.get("a").unwrap(), Some(record("a", "value-1099")));
}

#[test]
fn a_compaction_that_fails_does_not_lose_the_change() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("registry.jsonl");
    // A directory where the temporary file goes makes every compaction fail.
    std::fs::create_dir_all(dir.path().join("registry.jsonl.compact.tmp/in-the-way")).unwrap();
    {
        let reg = FileRegistry::open(&path).unwrap();
        assert!(reg.compact().is_err());
        for i in 0..1100 {
            reg.put(record("a", &format!("value-{i}"))).unwrap();
        }
        assert_eq!(reg.get("a").unwrap(), Some(record("a", "value-1099")));
    }
    let reg = FileRegistry::open(&path).unwrap();
    assert_eq!(reg.get("a").unwrap(), Some(record("a", "value-1099")));
}

#[test]
fn a_journal_has_one_owner_at_a_time() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("registry.jsonl");
    let first = FileRegistry::open(&path).unwrap();
    first.put(record("a", "v")).unwrap();
    let e = FileRegistry::open(&path).unwrap_err().to_string();
    assert!(e.contains("in use"), "{e}");
    // Compaction replaces the journal; the lock must outlive that.
    first.compact().unwrap();
    assert!(FileRegistry::open(&path).is_err());
    assert!(open_in_another_process(&path).contains("LOCKED"));
    // A different journal beside it is independent, whatever its extension.
    let other = FileRegistry::open(dir.path().join("registry.json")).unwrap();
    other.compact().unwrap();
    drop(first);
    assert!(open_in_another_process(&path).contains("OPENED 1"));
    assert_eq!(ids(&FileRegistry::open(&path).unwrap()), ["a"]);
}

const CHILD_PATH: &str = "RSH_HONEYTOKEN_TEST_JOURNAL";

/// Runs `open_the_journal_of_the_parent` in a new process.
fn open_in_another_process(path: &Path) -> String {
    let out = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "open_the_journal_of_the_parent",
            "--nocapture",
            "--test-threads=1",
        ])
        .env(CHILD_PATH, path)
        .output()
        .unwrap();
    String::from_utf8_lossy(&out.stdout).into_owned()
}

#[test]
fn open_the_journal_of_the_parent() {
    let Some(path) = std::env::var_os(CHILD_PATH) else {
        return;
    };
    match FileRegistry::open(std::path::PathBuf::from(path)) {
        Ok(reg) => println!("OPENED {}", reg.len().unwrap()),
        Err(e) => println!("LOCKED {e}"),
    }
}

#[test]
fn threads_share_a_store() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("registry.jsonl");
    let reg = Arc::new(FileRegistry::open(&path).unwrap());
    std::thread::scope(|s| {
        for t in 0..4 {
            let reg = Arc::clone(&reg);
            s.spawn(move || {
                for i in 0..25 {
                    reg.put(record(&format!("{t}-{i}"), "v")).unwrap();
                    if i % 5 == 0 {
                        reg.remove(&format!("{t}-{i}")).unwrap();
                    }
                }
                reg.compact().unwrap();
            });
        }
    });
    let live = ids(reg.as_ref());
    assert_eq!(live.len(), 80);
    drop(reg);
    assert_eq!(ids(&FileRegistry::open(&path).unwrap()), live);
}

#[test]
fn expired_records_are_pruned_from_either_store() {
    let dir = tempfile::tempdir().unwrap();
    let file = FileRegistry::open(dir.path().join("registry.jsonl")).unwrap();
    let memory = MemoryRegistry::new();
    for store in [&file as &dyn RegistryStore, &memory] {
        let mut old = record("old", "expired-value");
        old.expires_at = Some(500);
        let mut new = record("new", "current-value");
        new.expires_at = Some(501);
        store
            .put_all(vec![old, new, record("kept", "forever-value")])
            .unwrap();
        assert_eq!(
            store
                .by_placement("illustrative-kind", PlacementId(7))
                .unwrap()
                .len(),
            3
        );
        assert!(
            store
                .by_placement("illustrative-kind", PlacementId(8))
                .unwrap()
                .is_empty()
        );
        store.active_set(500).unwrap();
        assert_eq!(store.prune_expired(500).unwrap(), 1);
        assert_eq!(ids(store), ["kept", "new"]);
        assert_eq!(store.prune_expired(500).unwrap(), 0);
    }
}

/// Opens on another thread, so that an open that waits for ever fails the test.
#[cfg(unix)]
fn open_without_hanging(path: &Path) -> Result<usize, String> {
    let (done, result) = std::sync::mpsc::channel();
    let path = path.to_owned();
    std::thread::spawn(move || {
        let opened = FileRegistry::open(path)
            .map(|r| r.len().unwrap())
            .map_err(|e| e.to_string());
        let _ = done.send(opened);
    });
    result
        .recv_timeout(std::time::Duration::from_secs(120))
        .expect("open is still waiting")
}

#[cfg(unix)]
fn set_mode(path: &Path, mode: u32) {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
}

#[cfg(unix)]
#[test]
fn opening_takes_back_what_others_may_read_and_removes_a_leftover() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("registry.jsonl");
    let lock = dir.path().join("registry.jsonl.lock");
    let stale = dir.path().join("registry.jsonl.compact.tmp");
    FileRegistry::open(&path)
        .unwrap()
        .put(record("a", "first-value"))
        .unwrap();
    for file in [&path, &lock] {
        set_mode(file, 0o664);
    }
    std::fs::write(&stale, b"left over").unwrap();
    set_mode(&stale, 0o644);
    let reg = FileRegistry::open(&path).unwrap();
    // Before anything is written.
    assert_eq!(mode(&path), 0o600);
    assert_eq!(mode(&lock), 0o600);
    assert!(!stale.exists());
    assert_eq!(ids(&reg), ["a"]);
}

/// A named pipe that only its owner can use, made by the POSIX utility: rustix has no
/// `mknodat` on Apple systems.
#[cfg(unix)]
fn pipe(path: &Path) {
    let status = std::process::Command::new("mkfifo")
        .args(["-m", "600"])
        .arg(path)
        .status()
        .expect("mkfifo, a POSIX utility");
    assert!(status.success(), "mkfifo {}: {status}", path.display());
    use std::os::unix::fs::FileTypeExt;
    assert!(
        std::fs::symlink_metadata(path)
            .unwrap()
            .file_type()
            .is_fifo()
    );
}

#[cfg(unix)]
#[test]
fn a_pipe_or_a_device_in_the_place_of_a_file_is_refused_without_waiting() {
    let dir = tempfile::tempdir().unwrap();
    let as_journal = dir.path().join("a.jsonl");
    pipe(&as_journal);
    let e = open_without_hanging(&as_journal).unwrap_err();
    assert!(e.contains("not a regular file"), "{e}");

    let as_lock = dir.path().join("b.jsonl");
    pipe(&dir.path().join("b.jsonl.lock"));
    assert!(open_without_hanging(&as_lock).is_err());

    let device = dir.path().join("c.jsonl");
    std::os::unix::fs::symlink("/dev/null", &device).unwrap();
    let e = open_without_hanging(&device).unwrap_err();
    assert!(e.contains("not a regular file"), "{e}");
}

#[cfg(unix)]
#[test]
fn a_link_in_the_place_of_the_lock_file_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let other = dir.path().join("other-file");
    std::fs::write(&other, b"not ours to change").unwrap();
    set_mode(&other, 0o644);
    std::os::unix::fs::symlink(&other, dir.path().join("registry.jsonl.lock")).unwrap();
    assert!(FileRegistry::open(dir.path().join("registry.jsonl")).is_err());
    assert_eq!(mode(&other), 0o644);
}

#[cfg(unix)]
#[test]
fn removing_the_lock_file_lets_no_second_owner_in() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("registry.jsonl");
    let lock = dir.path().join("registry.jsonl.lock");
    let first = FileRegistry::open(&path).unwrap();
    first.put(record("a", "first-value")).unwrap();
    for round in ["removed", "replaced"] {
        std::fs::remove_file(&lock).unwrap();
        if round == "replaced" {
            std::fs::write(&lock, b"").unwrap();
        }
        let e = open_without_hanging(&path).unwrap_err();
        assert!(e.contains("in use"), "{round}: {e}");
        assert!(open_in_another_process(&path).contains("LOCKED"), "{round}");
        // The first owner notices too, and changes nothing.
        let e = first.put(record("b", "second-value")).unwrap_err();
        assert!(
            e.to_string().contains("removed or replaced"),
            "{round}: {e}"
        );
        assert!(first.remove("a").is_err(), "{round}");
        assert!(first.compact().is_err(), "{round}");
        assert_eq!(ids(&first), ["a"], "{round}");
    }
    drop(first);
    assert_eq!(ids(&FileRegistry::open(&path).unwrap()), ["a"]);
}

#[cfg(unix)]
#[test]
fn a_journal_replaced_under_the_registry_is_not_written_to() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("registry.jsonl");
    let reg = FileRegistry::open(&path).unwrap();
    reg.put(record("a", "first-value")).unwrap();
    let copy = dir.path().join("copy");
    std::fs::copy(&path, &copy).unwrap();
    std::fs::rename(&copy, &path).unwrap();
    let before = std::fs::read(&path).unwrap();
    assert!(reg.put(record("b", "second-value")).is_err());
    assert!(reg.compact().is_err());
    assert_eq!(std::fs::read(&path).unwrap(), before);
    assert_eq!(ids(&reg), ["a"]);
}

/// Starting a process duplicates every descriptor for a moment; the lock must not stay with
/// the duplicate.
#[cfg(unix)]
#[test]
fn a_registry_can_be_reopened_while_processes_are_being_started() {
    use std::sync::atomic::{AtomicBool, Ordering};
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("registry.jsonl");
    FileRegistry::open(&path)
        .unwrap()
        .put(record("a", "first-value"))
        .unwrap();
    let stop = AtomicBool::new(false);
    let failures = std::thread::scope(|s| {
        for _ in 0..4 {
            s.spawn(|| {
                while !stop.load(Ordering::Relaxed) {
                    let _ = std::process::Command::new("true").status();
                }
            });
        }
        let failures: Vec<String> = (0..300)
            .filter_map(|_| FileRegistry::open(&path).err())
            .map(|e| e.to_string())
            .collect();
        stop.store(true, Ordering::Relaxed);
        failures
    });
    assert_eq!(failures, Vec::<String>::new());
}

/// Runs one test of this binary, with the journal at `path`, under a file size limit of 8
/// blocks (4 or 8 KiB, the shell's choice), and returns what it printed.
#[cfg(unix)]
fn under_size_limit(test: &str, path: &Path) -> String {
    // The signal that would kill the process is ignored, so the write returns an error.
    let out = std::process::Command::new("sh")
        .args(["-c", "trap '' XFSZ; ulimit -f 8; exec \"$0\" \"$@\""])
        .arg(std::env::current_exe().unwrap())
        .args(["--exact", test, "--nocapture", "--test-threads=1"])
        .env(FULL_PATH, path)
        .output()
        .unwrap();
    String::from_utf8_lossy(&out.stdout).into_owned()
}

/// A file size limit cuts an append in the middle, as a full disk does.
#[cfg(unix)]
#[test]
fn a_failed_append_is_removed_from_the_journal() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("registry.jsonl");
    let out = under_size_limit("fill_the_journal_up_to_the_size_limit", &path);
    let stored: usize = out
        .split_once("STORED ")
        .and_then(|(_, rest)| rest.split_whitespace().next())
        .and_then(|n| n.parse().ok())
        .unwrap_or_else(|| panic!("{out}"));
    // The journal opens, with every change that succeeded and no other.
    let reg = FileRegistry::open(&path).unwrap();
    let expected: Vec<String> = (1..stored).map(|i| format!("r{i:02}")).collect();
    assert_eq!(ids(&reg), expected, "{out}");
}

const FULL_PATH: &str = "RSH_HONEYTOKEN_TEST_FULL_JOURNAL";

#[test]
fn fill_the_journal_up_to_the_size_limit() {
    let Some(path) = std::env::var_os(FULL_PATH) else {
        return;
    };
    let reg = FileRegistry::open(std::path::PathBuf::from(path)).unwrap();
    let value = "v".repeat(1500);
    let stored = (0..100)
        .take_while(|i| reg.put(record(&format!("r{i:02}"), &value)).is_ok())
        .count();
    assert!((1..100).contains(&stored), "the limit was not reached");
    // One more change, short enough to fit: nothing may be left in front of it.
    assert!(reg.remove("r00").unwrap());
    println!("STORED {stored}");
}

/// A crash can leave a torn line that reaches past the limit in force at the next start.
/// Once it is cut off, a line that fits is appended.
#[cfg(unix)]
#[test]
fn a_torn_line_past_the_size_limit_is_cut_and_appends_work_again() {
    use std::io::Write;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("registry.jsonl");
    FileRegistry::open(&path)
        .unwrap()
        .put(record("a", "first-value"))
        .unwrap();
    let mut torn = std::fs::OpenOptions::new()
        .append(true)
        .open(&path)
        .unwrap();
    torn.write_all(b"{\"op\":\"put\",\"record\":{\"token_id\":\"")
        .unwrap();
    torn.write_all(&[b'x'; 20_000]).unwrap();
    drop(torn);
    let out = under_size_limit("append_after_the_torn_line_is_cut", &path);
    assert!(out.contains("APPENDED"), "{out}");
    assert_eq!(ids(&FileRegistry::open(&path).unwrap()), ["a", "b"]);
}

#[test]
fn append_after_the_torn_line_is_cut() {
    let Some(path) = std::env::var_os(FULL_PATH) else {
        return;
    };
    let reg = FileRegistry::open(std::path::PathBuf::from(path)).unwrap();
    reg.put(record("b", "second-value")).unwrap();
    println!("APPENDED");
}

/// Pieces of a journal, so that random input reaches past the first byte of the parser.
fn journal_piece() -> impl Strategy<Value = Vec<u8>> {
    let line = |s: &str| Just(s.as_bytes().to_vec());
    prop_oneof![
        line("{\"op\":\"remove\",\"token_id\":\"a\"}\n"),
        line("{\"op\":\"remove\",\"token_id\":\"a\"}"),
        line("{\"op\":\"put\",\"record\":"),
        line("\n"),
        line("   "),
        line("\r\n"),
        proptest::collection::vec(any::<u8>(), 0..40),
    ]
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(128))]

    /// Whatever the file holds, opening it either fails or gives a store that can be written
    /// and read back.
    #[test]
    fn any_journal_that_opens_stays_openable(
        pieces in proptest::collection::vec(journal_piece(), 0..8)
    ) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("registry.jsonl");
        std::fs::write(&path, pieces.concat()).unwrap();
        let limits = FileRegistryLimits {
            max_line_bytes: 4096,
            ..FileRegistryLimits::default()
        };
        if let Ok(reg) = FileRegistry::open_with(&path, limits) {
            reg.put(record("z", "written-after")).unwrap();
            drop(reg);
            let reg = FileRegistry::open_with(&path, limits).unwrap();
            prop_assert_eq!(reg.get("z").unwrap(), Some(record("z", "written-after")));
        }
    }
}

/// Whoever can write in the directory can replace the journal, whatever its own mode.
#[cfg(unix)]
#[test]
fn a_directory_anybody_can_write_to_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let inner = dir.path().join("state");
    std::fs::create_dir(&inner).unwrap();
    let path = inner.join("registry.jsonl");
    set_mode(&inner, 0o777);
    let e = FileRegistry::open(&path)
        .map(|_| ())
        .unwrap_err()
        .to_string();
    assert!(e.contains("can be written to by anybody"), "{e}");
    // The sticky bit protects the file, and a group is only reported.
    for mode in [0o1777, 0o775, 0o700] {
        set_mode(&inner, mode);
        assert!(FileRegistry::open(&path).is_ok(), "{mode:o}");
    }
    // The directory of the file a link names is the one that counts.
    let link = dir.path().join("link.jsonl");
    std::os::unix::fs::symlink(&path, &link).unwrap();
    set_mode(&inner, 0o777);
    assert!(FileRegistry::open(&link).is_err());
    set_mode(&inner, 0o700);
}

/// A refused open leaves no journal behind in a directory that anybody can write to, also
/// when a link names the file.
#[cfg(unix)]
#[test]
fn a_refused_directory_gets_no_journal() {
    let dir = tempfile::tempdir().unwrap();
    let inner = dir.path().join("state");
    std::fs::create_dir(&inner).unwrap();
    set_mode(&inner, 0o777);
    let path = inner.join("registry.jsonl");
    assert!(FileRegistry::open(&path).is_err());
    assert!(!path.exists(), "created before the directory was checked");
    let link = dir.path().join("link.jsonl");
    std::os::unix::fs::symlink(&path, &link).unwrap();
    assert!(FileRegistry::open(&link).is_err());
    assert!(!path.exists(), "created through a link");
    set_mode(&inner, 0o700);
    assert!(FileRegistry::open(&link).is_ok());
    assert!(path.exists());
}
