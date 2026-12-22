//! Per-actor quotas in a shared world, and partial restore of a damaged snapshot.

mod common;

use common::*;
use proptest::prelude::*;
use rsh_vfs::*;

fn quota(max_bytes: u64, max_files: u64, max_nodes: u64) -> QuotaConfig {
    QuotaConfig {
        max_bytes,
        max_files,
        max_file_size: 64,
        max_nodes,
        bytes_error: QuotaError::QuotaExceeded,
        files_error: QuotaError::QuotaExceeded,
        file_size_error: QuotaError::FileTooLarge,
    }
}

fn shared(actor_quota: QuotaConfig) -> Fx {
    let mut cfg = config("fs-shared", WorldMode::Shared);
    cfg.actor_quota = Some(actor_quota);
    Fx::with(UNIX, cfg)
}

async fn check(f: &Fx, a: &Actor) {
    if let Err(e) = f.vfs.check_invariants(a).await {
        panic!("invariant: {e}");
    }
}

#[tokio::test]
async fn one_actor_cannot_use_up_the_others_share() {
    let f = shared(quota(100, 3, 20));
    let a = actor("a");
    let b = actor("b");
    let cwd = f.cwd();
    let v = &f.vfs;
    v.write_file(&a, &cwd, "/tmp/a1", &[b'a'; 60])
        .await
        .unwrap();
    assert_eq!(
        v.write_file(&a, &cwd, "/tmp/a2", &[b'a'; 41]).await,
        Err(VfsError::QuotaExceeded)
    );
    v.write_file(&a, &cwd, "/tmp/a2", &[b'a'; 40])
        .await
        .unwrap();
    assert_eq!(
        v.append(&a, &cwd, "/tmp/a2", b"x", false).await,
        Err(VfsError::QuotaExceeded)
    );
    // The other actor has a share of its own, and sees the first one's files.
    v.write_file(&b, &cwd, "/tmp/b1", &[b'b'; 60])
        .await
        .unwrap();
    assert_eq!(f.read_str(&b, "/tmp/a1").await.unwrap().len(), 60);
    // Shrinking and removing are allowed, and give the space back.
    v.truncate(&a, &cwd, "/tmp/a1", 10).await.unwrap();
    v.write_file(&a, &cwd, "/tmp/a3", &[b'a'; 50])
        .await
        .unwrap();
    assert_eq!(
        v.write_file(&a, &cwd, "/tmp/a4", b"").await,
        Err(VfsError::QuotaExceeded),
        "a fourth file"
    );
    v.unlink(&a, &cwd, "/tmp/a3").await.unwrap();
    v.write_file(&a, &cwd, "/tmp/a4", b"").await.unwrap();
    check(&f, &a).await;
}

#[tokio::test]
async fn the_charge_follows_the_last_writer() {
    let f = shared(quota(100, 10, 50));
    let a = actor("a");
    let b = actor("b");
    let cwd = f.cwd();
    let v = &f.vfs;
    v.write_file(&a, &cwd, "/tmp/f", &[b'a'; 60]).await.unwrap();
    v.write_file(&b, &cwd, "/tmp/own", &[b'b'; 50])
        .await
        .unwrap();
    // Taking the file over would put the second actor over its share.
    assert_eq!(
        v.append(&b, &cwd, "/tmp/f", b"x", false).await,
        Err(VfsError::QuotaExceeded)
    );
    assert_eq!(f.read_str(&b, "/tmp/f").await.unwrap().len(), 60);
    v.truncate(&b, &cwd, "/tmp/f", 20).await.unwrap();
    // The first actor's space is free again.
    v.write_file(&a, &cwd, "/tmp/g", &[b'a'; 64]).await.unwrap();
    assert_eq!(
        v.write_file(&b, &cwd, "/tmp/more", &[b'b'; 40]).await,
        Err(VfsError::QuotaExceeded)
    );
    check(&f, &a).await;
}

#[tokio::test]
async fn an_actor_out_of_quota_can_still_truncate_and_delete_anothers_data() {
    let mut cfg = config("fs-shared", WorldMode::Shared);
    cfg.actor_quota = Some(quota(100, 3, 20));
    let f = Fx::with(ADS, cfg);
    let (a, b) = (actor("a"), actor("b"));
    let cwd = f.cwd();
    let v = &f.vfs;
    let file = r"C:\temp\a.txt";
    let stream = r"C:\temp\a.txt:s";
    v.write_file(&a, &cwd, file, &[b'a'; 40]).await.unwrap();
    v.write_file(&a, &cwd, stream, &[b's'; 40]).await.unwrap();
    for name in [r"C:\temp\b1", r"C:\temp\b2"] {
        v.write_file(&b, &cwd, name, &[b'b'; 50]).await.unwrap();
    }
    v.write_file(&b, &cwd, r"C:\temp\b3", b"").await.unwrap();
    assert_eq!(
        v.append(&b, &cwd, file, b"x", false).await,
        Err(VfsError::QuotaExceeded),
        "b has no room"
    );

    v.truncate(&b, &cwd, stream, 7).await.unwrap();
    v.write_file(&b, &cwd, stream, b"").await.unwrap();
    v.truncate(&b, &cwd, file, 10).await.unwrap();
    v.write_file(&b, &cwd, file, b"").await.unwrap();
    v.unlink(&b, &cwd, stream).await.unwrap();
    // A stream that comes with the system.
    v.unlink(&b, &cwd, r"C:\data\download.exe:Zone.Identifier")
        .await
        .unwrap();
    // Truncating a file that comes with the system makes a changed file, which counts.
    assert_eq!(
        v.truncate(&b, &cwd, r"C:\data\plain.txt", 0).await,
        Err(VfsError::QuotaExceeded)
    );
    v.unlink(&b, &cwd, file).await.unwrap();
    check(&f, &b).await;
    // Nothing moved onto b's account, which is as full as it was, and a's is empty again.
    v.unlink(&b, &cwd, r"C:\temp\b1").await.unwrap();
    v.write_file(&b, &cwd, r"C:\temp\b4", &[b'b'; 50])
        .await
        .unwrap();
    assert_eq!(
        v.append(&b, &cwd, r"C:\temp\b4", b"x", false).await,
        Err(VfsError::QuotaExceeded)
    );
    for name in [r"C:\temp\a1", r"C:\temp\a2"] {
        v.write_file(&a, &cwd, name, &[b'a'; 50]).await.unwrap();
    }
    check(&f, &a).await;
}

#[tokio::test]
async fn links_handles_and_renames_are_charged() {
    let f = shared(quota(100, 10, 6));
    let a = actor("a");
    let b = actor("b");
    let cwd = f.cwd();
    let v = &f.vfs;
    v.write_file(&a, &cwd, "/tmp/f", &[b'a'; 60]).await.unwrap();
    // Renaming by another actor does not move the charge.
    v.rename(&b, &cwd, "/tmp/f", "/tmp/g", RenameOptions::default())
        .await
        .unwrap();
    assert_eq!(
        v.write_file(&a, &cwd, "/tmp/h", &[b'a'; 50]).await,
        Err(VfsError::QuotaExceeded)
    );
    // Removing the file another actor owns frees the owner's share.
    let o = OpenOptions {
        read: true,
        write: true,
        ..OpenOptions::default()
    };
    let (h, _) = v.open(&a, &cwd, "/tmp/g", o).await.unwrap();
    v.unlink(&b, &cwd, "/tmp/g").await.unwrap();
    // Still held open, so still charged.
    assert_eq!(
        v.write_file(&a, &cwd, "/tmp/h", &[b'a'; 50]).await,
        Err(VfsError::QuotaExceeded)
    );
    assert_eq!(
        v.write_at(&a, &h, None, &[b'a'; 5]).await,
        Err(VfsError::FileTooLarge)
    );
    v.close(&a, &h).await.unwrap();
    v.write_file(&a, &cwd, "/tmp/h", &[b'a'; 50]).await.unwrap();
    check(&f, &a).await;
    // Hard links are entries of their own.
    for i in 0..5 {
        v.link(&a, &cwd, "/tmp/h", &format!("/tmp/l{i}"))
            .await
            .unwrap();
    }
    assert_eq!(
        v.link(&a, &cwd, "/tmp/h", "/tmp/more").await,
        Err(VfsError::QuotaExceeded)
    );
    v.link(&b, &cwd, "/tmp/h", "/tmp/theirs").await.unwrap();
    check(&f, &a).await;
    v.remove_all(&a, &cwd, "/tmp").await.unwrap();
    check(&f, &a).await;
    assert_eq!(v.usage(&a).await.unwrap().bytes, 0);
}

#[tokio::test]
async fn the_charges_survive_a_restart() {
    let f = shared(quota(100, 10, 20));
    let a = actor("a");
    let cwd = f.cwd();
    f.vfs
        .write_file(&a, &cwd, "/tmp/f", &[b'a'; 60])
        .await
        .unwrap();
    f.vfs.link(&a, &cwd, "/tmp/f", "/tmp/l").await.unwrap();
    f.vfs.evict(&a).await.unwrap();
    let g = f.restart();
    assert_eq!(
        g.vfs.write_file(&a, &cwd, "/tmp/h", &[b'a'; 41]).await,
        Err(VfsError::QuotaExceeded)
    );
    check(&g, &a).await;
}

#[tokio::test]
async fn private_worlds_ignore_the_actor_quota() {
    let mut cfg = config("fs-private", WorldMode::Private);
    cfg.actor_quota = Some(quota(1, 1, 1));
    let f = Fx::with(UNIX, cfg);
    let a = actor("a");
    f.vfs
        .write_file(&a, &f.cwd(), "/tmp/f", &[b'a'; 60])
        .await
        .unwrap();
}

// ---------------------------------------------------------------------------------------------
// Partial restore
// ---------------------------------------------------------------------------------------------

async fn saved(f: &Fx, a: &Actor) -> OverlaySnapshot {
    let world = f.vfs.world_key(a);
    f.vfs.persist(a).await.unwrap();
    match f.store.load(&f.config.fs_id, &world).await {
        Ok(Some(s)) => s,
        other => panic!("no snapshot: {other:?}"),
    }
}

async fn populated(partial: bool) -> (Fx, Actor, OverlaySnapshot) {
    let mut cfg = config("fs-partial", WorldMode::Private);
    cfg.persist.partial_restore = partial;
    let f = Fx::with(UNIX, cfg);
    let a = actor("a");
    let cwd = f.cwd();
    f.vfs.mkdir(&a, &cwd, "/tmp/dir", None).await.unwrap();
    f.vfs
        .write_file(&a, &cwd, "/tmp/dir/inside", b"inside")
        .await
        .unwrap();
    f.vfs
        .write_file(&a, &cwd, "/tmp/keep", b"keep")
        .await
        .unwrap();
    let snap = saved(&f, &a).await;
    (f, a, snap)
}

/// Stores a damaged snapshot and returns a filesystem that loads it.
async fn reload(f: &Fx, a: &Actor, snap: &OverlaySnapshot) -> Fx {
    f.store
        .save(&f.config.fs_id, &f.vfs.world_key(a), snap)
        .await
        .unwrap();
    f.restart()
}

fn entry_named<'a>(snap: &'a mut OverlaySnapshot, key: &str) -> &'a mut SnapEntry {
    snap.entries
        .iter_mut()
        .find(|e| e.key == key)
        .unwrap_or_else(|| panic!("no entry {key}"))
}

#[tokio::test]
async fn a_damaged_entry_costs_only_itself_and_what_is_below() {
    let (f, a, mut snap) = populated(true).await;
    entry_named(&mut snap, "dir").key = "other".into();
    let g = reload(&f, &a, &snap).await;
    assert_eq!(g.read_str(&a, "/tmp/keep").await.unwrap(), "keep");
    assert_eq!(
        g.read_str(&a, "/tmp/dir/inside").await,
        Err(VfsError::ParentNotFound)
    );
    let report = g.obs.events().into_iter().find_map(|e| match e.kind {
        VfsEventKind::OverlayPartiallyRestored {
            dropped, reasons, ..
        } => Some((dropped, reasons)),
        _ => None,
    });
    let (dropped, reasons) = report.expect("a partial restore event");
    assert_eq!(dropped, 2, "{reasons:?}");
    check(&g, &a).await;
}

#[tokio::test]
async fn without_partial_restore_a_damaged_snapshot_is_refused_whole() {
    let (f, a, mut snap) = populated(false).await;
    entry_named(&mut snap, "dir").key = "other".into();
    let g = reload(&f, &a, &snap).await;
    assert_eq!(g.read_str(&a, "/tmp/keep").await, Err(VfsError::NotFound));
    assert!(
        g.obs
            .events()
            .iter()
            .any(|e| matches!(e.kind, VfsEventKind::OverlayRestoreFailed { .. }))
    );
}

#[tokio::test]
async fn another_version_is_refused_even_with_partial_restore() {
    let (f, a, mut snap) = populated(true).await;
    snap.version += 1;
    let g = reload(&f, &a, &snap).await;
    assert_eq!(g.read_str(&a, "/tmp/keep").await, Err(VfsError::NotFound));
}

// ---------------------------------------------------------------------------------------------
// Random operations
// ---------------------------------------------------------------------------------------------

#[derive(Clone, Debug)]
enum Op {
    Write(u8, u8),
    Append(u8, u8),
    Truncate(u8, u8),
    Unlink(u8),
    Mkdir(u8),
    RemoveAll(u8),
    Rename(u8, u8),
    Link(u8, u8),
    Chmod(u8),
    Open(u8, bool),
    Close(u8),
    WriteHandle(u8, u8),
    SetLenHandle(u8, u8),
    ReadHandle(u8),
    EndSession,
    Restart,
}

/// Paths that collide often: base files, base directories and names under them.
const PATHS: &[&str] = &[
    "/tmp/a",
    "/tmp/b",
    "/tmp/d",
    "/tmp/d/a",
    "/tmp/d/b",
    "/etc",
    "/etc/passwd",
    "/etc/hostname",
    "/var",
    "/var/www",
    "/tmp/d/d",
];

/// The same for a Windows tree with named streams.
const STREAM_PATHS: &[&str] = &[
    r"C:\temp\a",
    r"C:\temp\a:s",
    r"C:\temp\a:t",
    r"C:\data\download.exe",
    r"C:\data\download.exe:Zone.Identifier",
    r"C:\data\plain.txt",
    r"C:\data\plain.txt:x",
    r"C:\temp\d",
    r"C:\temp\d\a",
    r"C:\temp\d\a:s",
    r"C:\data",
    r"C:\temp\d:m",
    r"C:\shared",
    r"C:\shared:meta",
    r"C:\shared:new",
];

fn pick_path(paths: &[&'static str], i: u8) -> &'static str {
    paths
        .get(usize::from(i) % paths.len())
        .copied()
        .unwrap_or_default()
}

fn path(i: u8) -> &'static str {
    pick_path(PATHS, i)
}

fn op() -> impl Strategy<Value = (bool, Op)> {
    let p = 0u8..15;
    let n = 0u8..80;
    (
        any::<bool>(),
        prop_oneof![
            4 => (p.clone(), n.clone()).prop_map(|(a, b)| Op::Write(a, b)),
            2 => (p.clone(), n.clone()).prop_map(|(a, b)| Op::Append(a, b)),
            2 => (p.clone(), n.clone()).prop_map(|(a, b)| Op::Truncate(a, b)),
            3 => p.clone().prop_map(Op::Unlink),
            2 => p.clone().prop_map(Op::Mkdir),
            1 => p.clone().prop_map(Op::RemoveAll),
            3 => (p.clone(), p.clone()).prop_map(|(a, b)| Op::Rename(a, b)),
            3 => (p.clone(), p.clone()).prop_map(|(a, b)| Op::Link(a, b)),
            1 => p.clone().prop_map(Op::Chmod),
            3 => (p, any::<bool>()).prop_map(|(a, w)| Op::Open(a, w)),
            2 => (0u8..8).prop_map(Op::Close),
            2 => (0u8..8, n.clone()).prop_map(|(a, b)| Op::WriteHandle(a, b)),
            1 => (0u8..8, n).prop_map(|(a, b)| Op::SetLenHandle(a, b)),
            2 => (0u8..8).prop_map(Op::ReadHandle),
            1 => Just(Op::EndSession),
            1 => Just(Op::Restart),
        ],
    )
}

/// Named streams of every file in the dump.
async fn all_streams(
    f: &Fx,
    a: &Actor,
    dump: &[(String, Stat, Option<Vec<u8>>)],
) -> Vec<(String, String, Vec<u8>)> {
    let mut out = Vec::new();
    for (p, s, _) in dump {
        if s.file_type != FileType::File {
            continue;
        }
        for st in f.vfs.list_streams(a, &f.cwd(), p).await.unwrap_or_default() {
            let full = format!("{p}:{}", st.name);
            let data = f.read_all(a, &full).await.unwrap_or_default();
            out.push((p.clone(), st.name, data));
        }
    }
    out
}

async fn run_ops(manifest: &str, paths: &[&'static str], mode: WorldMode, ops: Vec<(bool, Op)>) {
    let path = |i: u8| pick_path(paths, i);
    let mut cfg = config("fs-random", mode);
    cfg.quota = quota(400, 12, 60);
    cfg.actor_quota = Some(quota(250, 8, 30));
    let mut f = Fx::with(manifest, cfg);
    let actors = [actor("a"), actor("b")];
    let cwd = f.cwd();
    let mut handles: Vec<(usize, FileHandle)> = Vec::new();
    for (i, (second, op)) in ops.into_iter().enumerate() {
        let who = usize::from(second);
        let a = &actors[who];
        let v = &f.vfs;
        let pick =
            |k: u8| (!handles.is_empty()).then(|| handles[usize::from(k) % handles.len()].clone());
        let data = |n: u8| vec![b'x'; usize::from(n)];
        // Errors are expected; what must hold is the accounting.
        match op.clone() {
            Op::Write(p, n) => ignore(v.write_file(a, &cwd, path(p), &data(n)).await),
            Op::Append(p, n) => ignore(v.append(a, &cwd, path(p), &data(n), true).await),
            Op::Truncate(p, n) => ignore(v.truncate(a, &cwd, path(p), u64::from(n)).await),
            Op::Unlink(p) => ignore(v.unlink(a, &cwd, path(p)).await),
            Op::Mkdir(p) => ignore(v.mkdir(a, &cwd, path(p), None).await),
            Op::RemoveAll(p) => ignore(v.remove_all(a, &cwd, path(p)).await),
            Op::Rename(p, q) => ignore(
                v.rename(a, &cwd, path(p), path(q), RenameOptions { replace: true })
                    .await,
            ),
            Op::Link(p, q) => ignore(v.link(a, &cwd, path(p), path(q)).await),
            Op::Chmod(p) => ignore(v.chmod(a, &cwd, path(p), Mode(0o700)).await),
            Op::Open(p, write) => {
                let o = OpenOptions {
                    read: true,
                    write,
                    create: write,
                    ..OpenOptions::default()
                };
                if let Ok((h, _)) = v.open(a, &cwd, path(p), o).await {
                    handles.push((who, h));
                }
            }
            Op::Close(k) => {
                if let Some((owner, h)) = pick(k) {
                    ignore(v.close(&actors[owner], &h).await);
                }
            }
            Op::WriteHandle(k, n) => {
                if let Some((owner, h)) = pick(k) {
                    ignore(v.write_at(&actors[owner], &h, None, &data(n)).await);
                }
            }
            Op::SetLenHandle(k, n) => {
                if let Some((owner, h)) = pick(k) {
                    ignore(v.set_len(&actors[owner], &h, u64::from(n)).await);
                }
            }
            Op::ReadHandle(k) => {
                if let Some((owner, h)) = pick(k) {
                    ignore(v.read_at(&actors[owner], &h, 0, 100).await);
                }
            }
            Op::EndSession => ignore(v.end_session(a).await),
            Op::Restart => {
                for a in &actors {
                    f.vfs.persist(a).await.unwrap();
                }
                let before = [f.dump(&actors[0]).await, f.dump(&actors[1]).await];
                let mut streams = Vec::new();
                for (a, d) in actors.iter().zip(&before) {
                    streams.push(all_streams(&f, a, d).await);
                }
                let usage = f.vfs.usage(&actors[0]).await.unwrap();
                f.vfs.persist_all().await;
                let g = f.restart();
                for ((a, was), had) in actors.iter().zip(before).zip(streams) {
                    let is = g.dump(a).await;
                    assert_eq!(had, all_streams(&g, a, &is).await, "after restart, op {i}");
                    let brief = |d: &[(String, Stat, Option<Vec<u8>>)]| {
                        d.iter()
                            .map(|(p, s, c)| (p.clone(), s.file_type, s.nlink, c.clone()))
                            .collect::<Vec<_>>()
                    };
                    assert_eq!(brief(&was), brief(&is), "after restart, op {i}");
                }
                // Files only a handle held are gone with the handles; nothing is gained.
                let after = g.vfs.usage(&actors[0]).await.unwrap();
                assert!(after.bytes <= usage.bytes, "op {i}: {usage:?} {after:?}");
                assert!(!g.obs.events().iter().any(|e| matches!(
                    e.kind,
                    VfsEventKind::OverlayRestoreFailed { .. }
                        | VfsEventKind::OverlayPartiallyRestored { .. }
                )));
                f = g;
                handles.clear();
            }
        }
        for a in &actors {
            if let Err(e) = f.vfs.check_invariants(a).await {
                panic!("after op {i} {op:?}: {e}");
            }
            let u = f.vfs.usage(a).await.unwrap();
            assert!(
                u.bytes <= 400 && u.files <= 12,
                "after op {i} {op:?}: {u:?}"
            );
        }
    }
}

/// Discards a result: errors are expected from random operations.
fn ignore<T>(_: T) {}

fn block_on(f: impl Future<Output = ()>) {
    tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap()
        .block_on(f);
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(192))]

    #[test]
    fn shared_world_accounting_holds(ops in prop::collection::vec(op(), 1..60)) {
        block_on(run_ops(UNIX, PATHS, WorldMode::Shared, ops));
    }

    #[test]
    fn private_world_accounting_holds(ops in prop::collection::vec(op(), 1..60)) {
        block_on(run_ops(UNIX, PATHS, WorldMode::Private, ops));
    }

    #[test]
    fn stream_accounting_holds(ops in prop::collection::vec(op(), 1..60)) {
        block_on(run_ops(ADS, STREAM_PATHS, WorldMode::Shared, ops));
    }

    /// A snapshot damaged in any field restores to a consistent overlay or not at all.
    #[test]
    fn damaged_snapshots_never_break_the_overlay(
        partial in any::<bool>(),
        damage in prop::collection::vec((any::<u16>(), 0u8..10, any::<u64>()), 1..6),
        ops in prop::collection::vec(op(), 1..30),
    ) {
        block_on(async move {
            let mut cfg = config("fs-damage", WorldMode::Private);
            cfg.persist.partial_restore = partial;
            let f = Fx::with(UNIX, cfg);
            let a = actor("a");
            let cwd = f.cwd();
            // Something to save whatever the operations do.
            f.vfs.write_file(&a, &cwd, "/tmp/seed", b"s").await.unwrap();
            for (_, o) in &ops {
                match o {
                    Op::Write(p, n) => ignore(
                        f.vfs.write_file(&a, &cwd, path(*p), &vec![b'x'; usize::from(*n)]).await,
                    ),
                    Op::Mkdir(p) => ignore(f.vfs.mkdir(&a, &cwd, path(*p), None).await),
                    Op::Link(p, q) => ignore(f.vfs.link(&a, &cwd, path(*p), path(*q)).await),
                    Op::Unlink(p) => ignore(f.vfs.unlink(&a, &cwd, path(*p)).await),
                    Op::Rename(p, q) => ignore(
                        f.vfs
                            .rename(&a, &cwd, path(*p), path(*q), RenameOptions { replace: true })
                            .await,
                    ),
                    _ => {}
                }
            }
            let mut snap = saved(&f, &a).await;
            for (at, kind, value) in damage {
                damage_snapshot(&mut snap, usize::from(at), kind, value);
            }
            let g = reload(&f, &a, &snap).await;
            g.dump(&a).await;
            if let Err(e) = g.vfs.check_invariants(&a).await {
                panic!("{e}: {snap:?}");
            }
            for p in PATHS {
                ignore(g.vfs.unlink(&a, &cwd, p).await);
                if let Err(e) = g.vfs.check_invariants(&a).await {
                    panic!("after unlink {p}: {e}: {snap:?}");
                }
            }
        });
    }
}

fn damage_snapshot(snap: &mut OverlaySnapshot, at: usize, kind: u8, value: u64) {
    let entries = snap.entries.len();
    let inodes = snap.inodes.len();
    match kind {
        0 if entries > 0 => {
            snap.entries[at % entries].parent = Some((value % 16) as u32);
        }
        1 if entries > 0 => snap.entries[at % entries].parent = None,
        2 if entries > 0 => {
            let other = snap.entries[(value as usize) % entries].clone();
            snap.entries[at % entries] = other;
        }
        3 if entries > 0 => {
            if let SnapBody::Link { inode, .. } = &mut snap.entries[at % entries].body {
                *inode = value % 8;
            } else {
                snap.entries.remove(at % entries);
            }
        }
        4 if inodes > 0 => snap.inodes[at % inodes].nlink = value,
        5 if inodes > 0 => snap.inodes[at % inodes].id = value % 8,
        6 if inodes > 0 => {
            snap.inodes[at % inodes].group = Some(vec!["etc".into(), "passwd".into()]);
        }
        7 if inodes > 0 => {
            let copy = snap.inodes[at % inodes].clone();
            snap.inodes.push(copy);
        }
        8 if entries > 0 => {
            snap.entries[at % entries].key = PATHS[(value as usize) % PATHS.len()]
                .rsplit('/')
                .next()
                .unwrap_or("")
                .to_owned();
        }
        _ => snap.next_shared = value % 4,
    }
}

#[tokio::test]
async fn named_streams_count_against_the_actors_share() {
    let mut cfg = config("fs-shared", WorldMode::Shared);
    cfg.actor_quota = Some(quota(100, 10, 20));
    let f = Fx::with(ADS, cfg);
    let a = actor("a");
    let cwd = f.cwd();
    let v = &f.vfs;
    v.write_file(&a, &cwd, r"C:\temp\f", &[b'a'; 40])
        .await
        .unwrap();
    v.write_file(&a, &cwd, r"C:\temp\f:one", &[b'1'; 40])
        .await
        .unwrap();
    assert_eq!(
        v.write_file(&a, &cwd, r"C:\temp\f:two", &[b'2'; 40]).await,
        Err(VfsError::QuotaExceeded)
    );
    check(&f, &a).await;
}

/// Removing the only stream of a file that is still the system's own charges nothing, so
/// the actor who did it gets no account.
#[tokio::test]
async fn an_actor_charged_nothing_has_no_account() {
    let mut cfg = config("fs-shared", WorldMode::Shared);
    cfg.actor_quota = Some(quota(100, 10, 20));
    let f = Fx::with(ADS, cfg);
    let (a, b) = (actor("a"), actor("b"));
    let cwd = f.cwd();
    let v = &f.vfs;
    v.link(&a, &cwd, r"C:\data\download.exe", r"C:\temp\same.exe")
        .await
        .unwrap();
    v.unlink(&b, &cwd, r"C:\temp\same.exe:Zone.Identifier")
        .await
        .unwrap();
    check(&f, &b).await;
}

/// The streams of a directory are part of what a snapshot brings back, and of its limit.
#[tokio::test]
async fn restored_directory_streams_count_against_the_byte_quota() {
    let mut cfg = config("fs-restore", WorldMode::Private);
    let f = Fx::with(ADS, cfg.clone());
    let a = actor("a");
    let cwd = f.cwd();
    f.vfs
        .write_file(&a, &cwd, r"C:\temp:notes", &[b'n'; 40])
        .await
        .unwrap();
    f.vfs
        .write_file(&a, &cwd, r"C:\temp\f", &[b'f'; 40])
        .await
        .unwrap();
    f.vfs.persist(&a).await.unwrap();
    let kept = f.restart();
    assert_eq!(kept.read_all(&a, r"C:\temp:notes").await.unwrap().len(), 40);
    cfg.quota.max_bytes = 60;
    let small = f.restart_with(cfg);
    assert!(
        small.read_all(&a, r"C:\temp\f").await.is_err(),
        "80 bytes of snapshot fit a quota of 60"
    );
}
