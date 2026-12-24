//! Hard links and open handles.

mod common;

use common::*;
use rsh_vfs::*;

const MANIFEST: &str = r#"
# UNVERIFIED — not captured from a reference system
rules:
  flavor: unix
  case_sensitive: true
  dotdot: physical
  max_component_len: 255
  max_path_len: 4096
  max_depth: 32
  max_symlink_hops: 40
  dir_link_count: subdirs_plus_two
  block_size: 4096
defaults:
  file_mode: "0644"
  dir_mode: "0755"
  symlink_mode: "0777"
  uid: 0
  gid: 0
  mtime: "2024-01-01T00:00:00Z"
  dir_size: 4096
  first_inode: 2
entries:
  - { path: /data/a, type: file, content: { inline: "alpha" } }
  - { path: /data/b, type: hardlink, target: /data/a }
  - { path: /other/c, type: hardlink, target: /data/a }
  - { path: /plain, type: file, content: { inline: "plain" } }
  - { path: /sym, type: symlink, target: plain }
  - { path: /tmp, type: dir, mode: "1777" }
  - path: /secret
    type: file
    content: { inline: "s3cret" }
    honeytoken: { id: ht-secret, kind: password }
"#;

fn fx() -> Fx {
    Fx::with(MANIFEST, config("fs-links", WorldMode::Private))
}

async fn stat(f: &Fx, a: &Actor, p: &str) -> Stat {
    match f.vfs.stat(a, &f.cwd(), p, false).await {
        Ok(s) => s,
        Err(e) => panic!("stat {p}: {e}"),
    }
}

async fn check(f: &Fx, a: &Actor) {
    if let Err(e) = f.vfs.check_invariants(a).await {
        panic!("invariant: {e}");
    }
}

fn read_write() -> OpenOptions {
    OpenOptions {
        read: true,
        write: true,
        ..OpenOptions::default()
    }
}

fn read_only() -> OpenOptions {
    OpenOptions {
        read: true,
        ..OpenOptions::default()
    }
}

async fn open(f: &Fx, a: &Actor, p: &str, o: OpenOptions) -> FileHandle {
    match f.vfs.open(a, &f.cwd(), p, o).await {
        Ok((h, _)) => h,
        Err(e) => panic!("open {p}: {e}"),
    }
}

async fn read_handle(f: &Fx, a: &Actor, h: &FileHandle) -> Result<String, VfsError> {
    f.vfs
        .read_at(a, h, 0, u64::MAX)
        .await
        .map(|b| String::from_utf8_lossy(&b).into_owned())
}

// ---------------------------------------------------------------------------------------------
// Hard links
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn a_new_link_shares_content_and_metadata() {
    let f = fx();
    let a = actor("a");
    let cwd = f.cwd();
    f.vfs.link(&a, &cwd, "/plain", "/tmp/again").await.unwrap();
    let one = stat(&f, &a, "/plain").await;
    let two = stat(&f, &a, "/tmp/again").await;
    assert_eq!((one.nlink, two.nlink), (2, 2));
    assert_eq!(one.meta.inode, two.meta.inode);

    f.vfs
        .write_file(&a, &cwd, "/tmp/again", b"changed")
        .await
        .unwrap();
    assert_eq!(f.read_str(&a, "/plain").await.unwrap(), "changed");
    f.vfs.chmod(&a, &cwd, "/plain", Mode(0o600)).await.unwrap();
    assert_eq!(stat(&f, &a, "/tmp/again").await.meta.mode, Mode(0o600));
    // The content is owned, and charged, once.
    let u = f.vfs.usage(&a).await.unwrap();
    assert_eq!((u.files, u.bytes), (1, 7));
    check(&f, &a).await;

    f.vfs.unlink(&a, &cwd, "/plain").await.unwrap();
    assert_eq!(f.read_str(&a, "/plain").await, Err(VfsError::NotFound));
    assert_eq!(f.read_str(&a, "/tmp/again").await.unwrap(), "changed");
    assert_eq!(stat(&f, &a, "/tmp/again").await.nlink, 1);
    check(&f, &a).await;
    f.vfs.unlink(&a, &cwd, "/tmp/again").await.unwrap();
    let u = f.vfs.usage(&a).await.unwrap();
    assert_eq!((u.files, u.bytes), (0, 0));
    check(&f, &a).await;
}

#[tokio::test]
async fn links_of_the_base_layer_are_one_file() {
    let f = fx();
    let a = actor("a");
    let b = actor("b");
    let cwd = f.cwd();
    assert_eq!(stat(&f, &a, "/data/a").await.nlink, 3);
    assert_eq!(
        stat(&f, &a, "/data/a").await.meta.inode,
        stat(&f, &a, "/other/c").await.meta.inode
    );
    f.vfs
        .append(&a, &cwd, "/data/b", b"!", false)
        .await
        .unwrap();
    for p in ["/data/a", "/data/b", "/other/c"] {
        assert_eq!(f.read_str(&a, p).await.unwrap(), "alpha!", "{p}");
        assert_eq!(f.read_str(&b, p).await.unwrap(), "alpha", "{p}");
    }
    check(&f, &a).await;
    f.vfs.unlink(&a, &cwd, "/data/a").await.unwrap();
    assert_eq!(stat(&f, &a, "/other/c").await.nlink, 2);
    assert_eq!(stat(&f, &b, "/other/c").await.nlink, 3);
    f.vfs.remove_all(&a, &cwd, "/data").await.unwrap();
    assert_eq!(stat(&f, &a, "/other/c").await.nlink, 1);
    assert_eq!(f.read_str(&a, "/other/c").await.unwrap(), "alpha!");
    check(&f, &a).await;
}

#[tokio::test]
async fn removing_untouched_base_names_counts_down() {
    let f = fx();
    let a = actor("a");
    let cwd = f.cwd();
    f.vfs.unlink(&a, &cwd, "/data/b").await.unwrap();
    assert_eq!(stat(&f, &a, "/data/a").await.nlink, 2);
    check(&f, &a).await;
    // The count survives a restart even though no entry of the overlay names the inode.
    f.vfs.end_session(&a).await.unwrap();
    f.vfs.persist(&a).await.unwrap();
    let g = f.restart();
    assert_eq!(stat(&g, &a, "/data/a").await.nlink, 2);
    assert_eq!(stat(&g, &a, "/other/c").await.nlink, 2);
    check(&g, &a).await;
}

#[tokio::test]
async fn link_errors() {
    let f = fx();
    let a = actor("a");
    let cwd = f.cwd();
    let v = &f.vfs;
    assert_eq!(
        v.link(&a, &cwd, "/data", "/tmp/d").await,
        Err(VfsError::NotPermitted)
    );
    assert_eq!(
        v.link(&a, &cwd, "/nope", "/tmp/d").await,
        Err(VfsError::NotFound)
    );
    assert_eq!(
        v.link(&a, &cwd, "/plain", "/secret").await,
        Err(VfsError::AlreadyExists)
    );
    assert_eq!(
        v.link(&a, &cwd, "/plain", "/no/where").await,
        Err(VfsError::ParentNotFound)
    );
    // As Linux answers (`link_new_slash` in tests/fixtures/captured-linux).
    assert_eq!(
        v.link(&a, &cwd, "/plain", "/tmp/x/").await,
        Err(VfsError::NotFound)
    );
    // A symbolic link is followed.
    v.link(&a, &cwd, "/sym", "/tmp/via").await.unwrap();
    assert_eq!(stat(&f, &a, "/tmp/via").await.file_type, FileType::File);
    assert_eq!(stat(&f, &a, "/plain").await.nlink, 2);
    check(&f, &a).await;
}

#[tokio::test]
async fn rename_among_links() {
    let f = fx();
    let a = actor("a");
    let cwd = f.cwd();
    let v = &f.vfs;
    let replace = RenameOptions { replace: true };
    v.link(&a, &cwd, "/plain", "/tmp/l").await.unwrap();
    // Two names of one file: POSIX rename does nothing.
    v.rename(&a, &cwd, "/plain", "/tmp/l", replace)
        .await
        .unwrap();
    assert_eq!(stat(&f, &a, "/plain").await.nlink, 2);
    // Moving a name keeps the link.
    v.rename(&a, &cwd, "/tmp/l", "/tmp/m", replace)
        .await
        .unwrap();
    assert_eq!(stat(&f, &a, "/tmp/m").await.nlink, 2);
    // Replacing a name takes one link away.
    v.write_file(&a, &cwd, "/tmp/new", b"new").await.unwrap();
    v.rename(&a, &cwd, "/tmp/new", "/tmp/m", replace)
        .await
        .unwrap();
    assert_eq!(stat(&f, &a, "/plain").await.nlink, 1);
    assert_eq!(f.read_str(&a, "/plain").await.unwrap(), "plain");
    assert_eq!(f.read_str(&a, "/tmp/m").await.unwrap(), "new");
    // Replacing a member of a base group, too.
    v.write_file(&a, &cwd, "/tmp/new2", b"new2").await.unwrap();
    v.rename(&a, &cwd, "/tmp/new2", "/data/b", replace)
        .await
        .unwrap();
    assert_eq!(stat(&f, &a, "/data/a").await.nlink, 2);
    assert_eq!(f.read_str(&a, "/other/c").await.unwrap(), "alpha");
    check(&f, &a).await;
}

#[tokio::test]
async fn links_survive_persistence() {
    let f = fx();
    let a = actor("a");
    let cwd = f.cwd();
    f.vfs.link(&a, &cwd, "/plain", "/tmp/l").await.unwrap();
    f.vfs.write_file(&a, &cwd, "/tmp/l", b"kept").await.unwrap();
    f.vfs
        .append(&a, &cwd, "/data/a", b"+", false)
        .await
        .unwrap();
    f.vfs.evict(&a).await.unwrap();
    let g = f.restart();
    assert!(
        !g.obs
            .events()
            .iter()
            .any(|e| matches!(e.kind, VfsEventKind::OverlayRestoreFailed { .. }))
    );
    assert_eq!(g.read_str(&a, "/plain").await.unwrap(), "kept");
    assert_eq!(stat(&g, &a, "/tmp/l").await.nlink, 2);
    assert_eq!(g.read_str(&a, "/other/c").await.unwrap(), "alpha+");
    assert_eq!(stat(&g, &a, "/other/c").await.nlink, 3);
    g.vfs.append(&a, &cwd, "/plain", b"!", false).await.unwrap();
    assert_eq!(g.read_str(&a, "/tmp/l").await.unwrap(), "kept!");
    check(&g, &a).await;
}

#[tokio::test]
async fn uploads_through_a_link_are_reported_once() {
    let f = fx();
    let a = actor("a");
    let cwd = f.cwd();
    f.vfs
        .create(&a, &cwd, "/tmp/u", CreateOptions::default())
        .await
        .unwrap();
    f.vfs.link(&a, &cwd, "/tmp/u", "/tmp/v").await.unwrap();
    f.vfs
        .write(&a, &cwd, "/tmp/v", 0, b"payload", false)
        .await
        .unwrap();
    f.vfs.finish_write(&a, &cwd, "/tmp/v").await.unwrap();
    f.vfs.finish_write(&a, &cwd, "/tmp/u").await.unwrap();
    f.vfs.end_session(&a).await.unwrap();
    let ups = uploads(&f.obs);
    assert_eq!(ups.len(), 1, "{ups:?}");
    assert_eq!((ups[0].0.as_str(), ups[0].2), ("/tmp/v", 7));
}

#[tokio::test]
async fn honeytoken_reads_are_reported_through_a_link() {
    let f = fx();
    let a = actor("a");
    let cwd = f.cwd();
    f.vfs
        .link(&a, &cwd, "/secret", "/tmp/innocent")
        .await
        .unwrap();
    assert_eq!(f.read_str(&a, "/tmp/innocent").await.unwrap(), "s3cret");
    assert!(f.obs.events().iter().any(|e| matches!(
        &e.kind,
        VfsEventKind::HoneytokenRead { token_id, .. } if token_id == "ht-secret"
    )));
}

// ---------------------------------------------------------------------------------------------
// Open handles
// ---------------------------------------------------------------------------------------------

#[tokio::test]
async fn a_handle_survives_rename_and_removal() {
    let f = fx();
    let a = actor("a");
    let cwd = f.cwd();
    let v = &f.vfs;
    v.write_file(&a, &cwd, "/tmp/f", b"before").await.unwrap();
    let h = open(&f, &a, "/tmp/f", read_write()).await;
    v.rename(&a, &cwd, "/tmp/f", "/tmp/g", RenameOptions::default())
        .await
        .unwrap();
    assert_eq!(read_handle(&f, &a, &h).await.unwrap(), "before");
    v.write_at(&a, &h, None, b"+after").await.unwrap();
    assert_eq!(f.read_str(&a, "/tmp/g").await.unwrap(), "before+after");
    v.unlink(&a, &cwd, "/tmp/g").await.unwrap();
    assert_eq!(read_handle(&f, &a, &h).await.unwrap(), "before+after");
    assert_eq!(v.stat_handle(&a, &h).await.unwrap().nlink, 0);
    assert_eq!(v.write_at(&a, &h, Some(0), b"B").await, Ok(12));
    assert_eq!(read_handle(&f, &a, &h).await.unwrap(), "Before+after");
    // The bytes stay charged until the last handle closes.
    assert_eq!(v.usage(&a).await.unwrap().bytes, 12);
    check(&f, &a).await;
    v.close(&a, &h).await.unwrap();
    assert_eq!(v.usage(&a).await.unwrap().bytes, 0);
    assert_eq!(v.close(&a, &h).await, Err(VfsError::InvalidArgument));
    assert_eq!(
        read_handle(&f, &a, &h).await,
        Err(VfsError::InvalidArgument)
    );
    check(&f, &a).await;
}

#[tokio::test]
async fn a_handle_on_a_base_file() {
    let f = fx();
    let a = actor("a");
    let cwd = f.cwd();
    let v = &f.vfs;
    // Read before and after the file changes by path.
    let h = open(&f, &a, "/plain", read_only()).await;
    assert_eq!(read_handle(&f, &a, &h).await.unwrap(), "plain");
    assert_eq!(v.usage(&a).await.unwrap().nodes, 0);
    v.append(&a, &cwd, "/plain", b"er", false).await.unwrap();
    assert_eq!(read_handle(&f, &a, &h).await.unwrap(), "plainer");
    v.unlink(&a, &cwd, "/plain").await.unwrap();
    assert_eq!(read_handle(&f, &a, &h).await.unwrap(), "plainer");
    v.close(&a, &h).await.unwrap();
    check(&f, &a).await;

    // Removed without ever being changed.
    let b = actor("b");
    let h = open(&f, &b, "/plain", read_only()).await;
    v.unlink(&b, &cwd, "/plain").await.unwrap();
    assert_eq!(read_handle(&f, &b, &h).await.unwrap(), "plain");
    assert_eq!(v.stat_handle(&b, &h).await.unwrap().nlink, 0);
    check(&f, &b).await;
    v.close(&b, &h).await.unwrap();
    check(&f, &b).await;

    // Removed with its parent directory, or replaced by a rename.
    let c = actor("c");
    let h1 = open(&f, &c, "/data/a", read_only()).await;
    let h2 = open(&f, &c, "/plain", read_only()).await;
    v.remove_all(&c, &cwd, "/data").await.unwrap();
    v.write_file(&c, &cwd, "/tmp/n", b"new").await.unwrap();
    v.rename(
        &c,
        &cwd,
        "/tmp/n",
        "/plain",
        RenameOptions { replace: true },
    )
    .await
    .unwrap();
    assert_eq!(read_handle(&f, &c, &h1).await.unwrap(), "alpha");
    assert_eq!(read_handle(&f, &c, &h2).await.unwrap(), "plain");
    assert_eq!(f.read_str(&c, "/plain").await.unwrap(), "new");
    check(&f, &c).await;
    v.close(&c, &h1).await.unwrap();
    v.close(&c, &h2).await.unwrap();
    check(&f, &c).await;
}

#[tokio::test]
async fn a_handle_survives_removal_of_the_tree_above_it() {
    let f = fx();
    let a = actor("a");
    let cwd = f.cwd();
    let v = &f.vfs;
    v.mkdir(&a, &cwd, "/tmp/d", None).await.unwrap();
    v.mkdir(&a, &cwd, "/tmp/d/e", None).await.unwrap();
    v.write_file(&a, &cwd, "/tmp/d/e/f", b"deep").await.unwrap();
    let h = open(&f, &a, "/tmp/d/e/f", read_only()).await;
    v.remove_all(&a, &cwd, "/tmp/d").await.unwrap();
    assert_eq!(read_handle(&f, &a, &h).await.unwrap(), "deep");
    check(&f, &a).await;
    v.close(&a, &h).await.unwrap();
    assert_eq!(v.usage(&a).await.unwrap().bytes, 0);
    check(&f, &a).await;
}

#[tokio::test]
async fn open_modes_and_errors() {
    let f = fx();
    let a = actor("a");
    let cwd = f.cwd();
    let v = &f.vfs;
    let err = |r: Result<(FileHandle, Stat), VfsError>| r.map(|_| ()).unwrap_err();
    assert_eq!(
        err(v.open(&a, &cwd, "/nope", read_only()).await),
        VfsError::NotFound
    );
    assert_eq!(
        err(v.open(&a, &cwd, "/tmp", read_only()).await),
        VfsError::IsADirectory
    );
    let create_new = OpenOptions {
        write: true,
        create: true,
        exclusive: true,
        ..OpenOptions::default()
    };
    assert_eq!(
        err(v.open(&a, &cwd, "/plain", create_new).await),
        VfsError::AlreadyExists
    );
    assert_eq!(
        err(v.open(&a, &cwd, "/sym", create_new).await),
        VfsError::AlreadyExists
    );
    let h = open(&f, &a, "/tmp/new", create_new).await;
    assert_eq!(
        read_handle(&f, &a, &h).await,
        Err(VfsError::PermissionDenied)
    );
    v.close(&a, &h).await.unwrap();

    let h = open(&f, &a, "/plain", read_only()).await;
    assert_eq!(
        v.write_at(&a, &h, Some(0), b"x").await,
        Err(VfsError::PermissionDenied)
    );
    // `ftruncate` on such a descriptor is EINVAL (`ftrunc_read_only` in
    // tests/fixtures/captured-linux).
    assert_eq!(v.set_len(&a, &h, 0).await, Err(VfsError::InvalidArgument));
    v.close(&a, &h).await.unwrap();

    let append = OpenOptions {
        append: true,
        read: true,
        ..OpenOptions::default()
    };
    let h = open(&f, &a, "/plain", append).await;
    v.write_at(&a, &h, Some(0), b"-tail").await.unwrap();
    assert_eq!(read_handle(&f, &a, &h).await.unwrap(), "plain-tail");
    assert_eq!(v.set_len(&a, &h, 3).await, Ok(3));
    v.write_at(&a, &h, None, b"!").await.unwrap();
    assert_eq!(read_handle(&f, &a, &h).await.unwrap(), "pla!");
    v.close(&a, &h).await.unwrap();

    let truncate = OpenOptions {
        write: true,
        read: true,
        truncate: true,
        ..OpenOptions::default()
    };
    let h = open(&f, &a, "/secret", truncate).await;
    assert_eq!(v.stat_handle(&a, &h).await.unwrap().size, 0);
    v.write_at(&a, &h, Some(4), b"x").await.unwrap();
    assert_eq!(read_handle(&f, &a, &h).await.unwrap(), "\0\0\0\0x");
    assert_eq!(
        v.write_at(&a, &h, Some(u64::MAX), b"x").await,
        Err(VfsError::FileTooLarge)
    );
    assert_eq!(
        v.set_len(&a, &h, u64::MAX).await,
        Err(VfsError::FileTooLarge)
    );
    assert_eq!(
        v.read_at(&a, &h, u64::MAX, u64::MAX).await.unwrap().len(),
        0
    );
    v.close(&a, &h).await.unwrap();
    check(&f, &a).await;
}

#[tokio::test]
async fn a_trailing_slash_creates_nothing() {
    let f = fx();
    let a = actor("a");
    let cwd = f.cwd();
    let opts = OpenOptions {
        write: true,
        create: true,
        ..OpenOptions::default()
    };
    assert!(f.vfs.open(&a, &cwd, "/tmp/x/", opts).await.is_err());
    assert!(
        f.vfs
            .create(&a, &cwd, "/tmp/y/", CreateOptions::default())
            .await
            .is_err()
    );
    assert!(
        f.vfs
            .write(&a, &cwd, "/tmp/z/", 0, b"d", true)
            .await
            .is_err()
    );
    assert!(f.vfs.symlink(&a, &cwd, "/plain", "/tmp/s/").await.is_err());
    assert_eq!(f.names(&a, "/tmp").await.unwrap(), Vec::<String>::new());
    check(&f, &a).await;
}

#[tokio::test]
async fn a_refused_create_leaves_nothing_behind() {
    // The stat after a create must not be able to fail with the file left there.
    let f = fx();
    let a = actor("a").with_creds(creds(1000, 1000, "u"));
    let cwd = f.cwd();
    f.vfs
        .create(&a, &cwd, "/tmp/mine", CreateOptions::default())
        .await
        .unwrap();
    assert_eq!(f.names(&a, "/tmp").await.unwrap(), ["mine"]);
}

#[tokio::test]
async fn handles_belong_to_their_world() {
    let f = fx();
    let a = actor("a");
    let b = actor("b");
    let h = open(&f, &a, "/plain", read_only()).await;
    assert_eq!(
        read_handle(&f, &b, &h).await,
        Err(VfsError::InvalidArgument)
    );
    assert_eq!(f.vfs.close(&b, &h).await, Err(VfsError::InvalidArgument));
    // Eviction and expiry invalidate handles.
    f.vfs.evict(&a).await.unwrap();
    assert_eq!(
        read_handle(&f, &a, &h).await,
        Err(VfsError::InvalidArgument)
    );
    let h = open(&f, &a, "/plain", read_only()).await;
    f.env.advance(std::time::Duration::from_secs(8 * 86_400));
    assert_eq!(
        read_handle(&f, &a, &h).await,
        Err(VfsError::InvalidArgument)
    );
    check(&f, &a).await;
}

#[tokio::test]
async fn handles_are_bounded() {
    let mut cfg = config("fs-links", WorldMode::Private);
    cfg.limits.max_open_handles = 3;
    let f = Fx::with(MANIFEST, cfg);
    let a = actor("a");
    let cwd = f.cwd();
    let mut held = Vec::new();
    for _ in 0..3 {
        held.push(open(&f, &a, "/plain", read_only()).await);
    }
    assert_eq!(
        f.vfs
            .open(&a, &cwd, "/plain", read_only())
            .await
            .map(|_| ()),
        Err(VfsError::Busy)
    );
    // Nothing is truncated or created by an open that is refused.
    let destructive = OpenOptions {
        write: true,
        truncate: true,
        create: true,
        ..OpenOptions::default()
    };
    assert!(f.vfs.open(&a, &cwd, "/secret", destructive).await.is_err());
    assert!(f.vfs.open(&a, &cwd, "/tmp/n", destructive).await.is_err());
    assert_eq!(f.read_str(&a, "/secret").await.unwrap(), "s3cret");
    assert_eq!(f.read_str(&a, "/tmp/n").await, Err(VfsError::NotFound));
    let h = held.pop().unwrap();
    f.vfs.close(&a, &h).await.unwrap();
    open(&f, &a, "/plain", read_only()).await;
}

#[tokio::test]
async fn closing_a_written_handle_reports_the_upload() {
    let f = fx();
    let a = actor("a");
    let cwd = f.cwd();
    let create = OpenOptions {
        write: true,
        create: true,
        ..OpenOptions::default()
    };
    let h = open(&f, &a, "/tmp/drop", create).await;
    f.vfs.write_at(&a, &h, Some(0), b"MZ").await.unwrap();
    f.vfs.write_at(&a, &h, Some(2), b"payload").await.unwrap();
    assert!(uploads(&f.obs).is_empty());
    f.vfs.close(&a, &h).await.unwrap();
    f.vfs.end_session(&a).await.unwrap();
    let ups = uploads(&f.obs);
    assert_eq!(ups.len(), 1, "{ups:?}");
    assert_eq!(
        (ups[0].0.as_str(), ups[0].2, ups[0].3),
        ("/tmp/drop", 9, true)
    );

    // Removed while open: the upload is still reported.
    let h = open(&f, &a, "/tmp/gone", create).await;
    f.vfs
        .write_at(&a, &h, Some(0), b"short-lived")
        .await
        .unwrap();
    f.vfs.unlink(&a, &cwd, "/tmp/gone").await.unwrap();
    f.vfs.close(&a, &h).await.unwrap();
    let ups = uploads(&f.obs);
    assert_eq!(ups.len(), 2, "{ups:?}");
    assert_eq!(ups[1].2, 11);
}

#[tokio::test]
async fn the_end_of_a_session_closes_its_handles() {
    let f = fx();
    let one = Actor::new("a").with_session("s1");
    let two = Actor::new("a").with_session("s2");
    let cwd = f.cwd();
    let h1 = open(&f, &one, "/plain", read_write()).await;
    let h2 = open(&f, &two, "/plain", read_only()).await;
    f.vfs.write_at(&one, &h1, Some(0), b"P").await.unwrap();
    f.vfs.unlink(&one, &cwd, "/plain").await.unwrap();
    f.vfs.end_session(&one).await.unwrap();
    // The handle of the ended session is gone and its write was reported; the other stays.
    assert_eq!(
        read_handle(&f, &one, &h1).await,
        Err(VfsError::InvalidArgument)
    );
    assert_eq!(read_handle(&f, &two, &h2).await.unwrap(), "Plain");
    assert_eq!(uploads(&f.obs).len(), 1);
    f.vfs.end_session(&two).await.unwrap();
    assert_eq!(f.vfs.usage(&two).await.unwrap().bytes, 0);
    check(&f, &two).await;
}

#[tokio::test]
async fn read_only_filesystems_allow_read_handles_only() {
    let mut cfg = config("fs-links", WorldMode::Private);
    cfg.read_only = true;
    let f = Fx::with(MANIFEST, cfg);
    let a = actor("a");
    let cwd = f.cwd();
    let h = open(&f, &a, "/plain", read_only()).await;
    assert_eq!(read_handle(&f, &a, &h).await.unwrap(), "plain");
    for o in [
        read_write(),
        OpenOptions {
            truncate: true,
            ..read_only()
        },
    ] {
        assert_eq!(
            f.vfs.open(&a, &cwd, "/plain", o).await.map(|_| ()),
            Err(VfsError::ReadOnlyFilesystem)
        );
    }
    assert_eq!(
        f.vfs.link(&a, &cwd, "/plain", "/tmp/l").await,
        Err(VfsError::ReadOnlyFilesystem)
    );
}

#[tokio::test]
async fn in_a_shared_world_one_actor_cannot_hold_every_handle() {
    let mut cfg = config("fs-links", WorldMode::Shared);
    cfg.limits.max_open_handles = 8;
    let f = Fx::with(MANIFEST, cfg);
    let (a, b) = (actor("a"), Actor::new("b").with_session("s"));
    let cwd = f.cwd();
    // A quarter of the world's handles is one actor's share.
    let mine = [
        open(&f, &a, "/plain", read_only()).await,
        open(&f, &a, "/plain", read_only()).await,
    ];
    let refused = f
        .vfs
        .open(&a, &cwd, "/plain", read_only())
        .await
        .map(|_| ());
    assert_eq!(refused, Err(VfsError::Busy));
    open(&f, &b, "/plain", read_only()).await;
    open(&f, &b, "/plain", read_only()).await;
    f.vfs.close(&a, &mine[0]).await.unwrap();
    open(&f, &a, "/plain", read_only()).await;
}

#[tokio::test]
async fn the_last_name_of_a_written_file_takes_its_report_with_it() {
    let f = fx();
    let a = actor("a");
    let cwd = f.cwd();
    f.vfs
        .create(&a, &cwd, "/tmp/u", CreateOptions::default())
        .await
        .unwrap();
    f.vfs.link(&a, &cwd, "/tmp/u", "/tmp/v").await.unwrap();
    f.vfs
        .write(&a, &cwd, "/tmp/v", 0, b"payload", false)
        .await
        .unwrap();
    let before = stat(&f, &a, "/tmp/v").await.meta.ctime;
    f.env.advance(std::time::Duration::from_secs(60));
    f.vfs.unlink(&a, &cwd, "/tmp/u").await.unwrap();
    // Losing a name is a change of the file.
    assert!(stat(&f, &a, "/tmp/v").await.meta.ctime > before);
    assert!(!uploads(&f.obs).iter().any(|u| u.2 == 7));
    f.vfs.unlink(&a, &cwd, "/tmp/v").await.unwrap();
    let ups = uploads(&f.obs);
    assert_eq!(ups.iter().filter(|u| u.2 == 7).count(), 1, "{ups:?}");
}

#[tokio::test]
async fn a_handle_needs_the_permission_it_is_opened_for() {
    let f = Fx::unix(WorldMode::Shared);
    let u = actor("u").with_creds(creds(1000, 1000, "deploy"));
    let cwd = f.cwd();
    let read = OpenOptions {
        read: true,
        ..OpenOptions::default()
    };
    for path in ["/etc/passwd", "/etc/hostname"] {
        let (h, _) = f.vfs.open(&u, &cwd, path, read).await.unwrap();
        f.vfs.close(&u, &h).await.unwrap();
        for o in [
            OpenOptions {
                write: true,
                ..read
            },
            OpenOptions {
                append: true,
                ..read
            },
            OpenOptions {
                truncate: true,
                ..read
            },
        ] {
            assert!(f.vfs.open(&u, &cwd, path, o).await.is_err(), "{path} {o:?}");
        }
    }
    assert!(f.vfs.open(&u, &cwd, "/etc/shadow", read).await.is_err());
    assert_eq!(f.read_str(&u, "/etc/hostname").await.unwrap(), "web01\n");
}

// ---------------------------------------------------------------------------------------------
// Access times through handles
// ---------------------------------------------------------------------------------------------

/// The access-time modes that write on a read.
const ATIME: [AtimeMode; 2] = [
    AtimeMode::Relatime {
        relatime_secs: 86_400,
    },
    AtimeMode::Strict,
];

/// The first read through a read-only handle on an unchanged base file copies the entry up:
/// the handle is counted once, so closing it lets the file go.
#[tokio::test]
async fn a_read_that_moves_the_access_time_counts_the_handle_once() {
    for atime in ATIME {
        let mut cfg = config("fs-links", WorldMode::Private);
        cfg.atime = atime;
        let f = Fx::with(MANIFEST, cfg);
        let a = actor("a");
        let cwd = f.cwd();
        let before = stat(&f, &a, "/plain").await.meta.atime;
        f.env.advance(std::time::Duration::from_secs(90_000));
        let first = open(&f, &a, "/plain", read_only()).await;
        let second = open(&f, &a, "/plain", read_only()).await;
        check(&f, &a).await;
        assert_eq!(read_handle(&f, &a, &first).await.unwrap(), "plain");
        check(&f, &a).await;
        assert!(
            stat(&f, &a, "/plain").await.meta.atime > before,
            "{atime:?}"
        );
        assert_eq!(read_handle(&f, &a, &second).await.unwrap(), "plain");
        check(&f, &a).await;
        f.vfs.unlink(&a, &cwd, "/plain").await.unwrap();
        f.vfs.close(&a, &first).await.unwrap();
        check(&f, &a).await;
        f.vfs.close(&a, &second).await.unwrap();
        check(&f, &a).await;
        assert_eq!(f.vfs.usage(&a).await.unwrap().bytes, 0, "{atime:?}");
    }
}

/// Files read, rewritten, removed and closed give their bytes back: an inode that kept a
/// handle counted twice would stay charged until the quota was full.
#[tokio::test]
async fn removed_files_give_their_quota_back_with_access_times_on() {
    let entries: String = (0..12)
        .map(|i| format!("  - {{ path: /d/f{i}, type: file, content: {{ inline: \"x\" }} }}\n"))
        .collect();
    let manifest = format!("{MANIFEST}{entries}");
    for atime in ATIME {
        let mut cfg = config("fs-links", WorldMode::Private);
        cfg.atime = atime;
        let f = Fx::with(&manifest, cfg);
        let a = actor("a");
        let cwd = f.cwd();
        for i in 0..12 {
            let path = format!("/d/f{i}");
            let h = open(&f, &a, &path, read_only()).await;
            assert_eq!(read_handle(&f, &a, &h).await.unwrap(), "x");
            f.vfs
                .write_file(&a, &cwd, &path, &[0u8; 200_000])
                .await
                .unwrap_or_else(|e| panic!("{atime:?} write {i}: {e}"));
            f.vfs.unlink(&a, &cwd, &path).await.unwrap();
            f.vfs.close(&a, &h).await.unwrap();
            check(&f, &a).await;
        }
        let usage = f.vfs.usage(&a).await.unwrap();
        assert_eq!(usage.bytes, 0, "{atime:?}: {usage:?}");
    }
}

/// Operations on handles and names, in any order.
#[derive(Clone, Debug)]
enum HandleOp {
    Open(usize, bool),
    Read(usize),
    Write(usize),
    Close(usize),
    Unlink(usize),
    Rename(usize, usize),
    Link(usize, usize),
    Replace(usize),
}

/// Names of base files (some of them links of one another) and of files that are not there.
const NAMES: [&str; 7] = [
    "/data/a", "/data/b", "/other/c", "/plain", "/secret", "/tmp/x", "/tmp/y",
];

fn handle_op() -> impl proptest::strategy::Strategy<Value = HandleOp> {
    use proptest::prelude::*;
    let name = 0..NAMES.len();
    prop_oneof![
        4 => (name.clone(), any::<bool>()).prop_map(|(p, w)| HandleOp::Open(p, w)),
        4 => (0usize..8).prop_map(HandleOp::Read),
        2 => (0usize..8).prop_map(HandleOp::Write),
        3 => (0usize..8).prop_map(HandleOp::Close),
        2 => name.clone().prop_map(HandleOp::Unlink),
        1 => (name.clone(), name.clone()).prop_map(|(a, b)| HandleOp::Rename(a, b)),
        1 => (name.clone(), name.clone()).prop_map(|(a, b)| HandleOp::Link(a, b)),
        1 => name.prop_map(HandleOp::Replace),
    ]
}

proptest::proptest! {
    #![proptest_config(proptest::prelude::ProptestConfig::with_cases(128))]

    /// The overlay's accounts hold after every operation, whatever writes the access times.
    #[test]
    fn handles_keep_the_accounts_under_every_access_time_mode(
        ops in proptest::collection::vec(handle_op(), 1..40),
        mode in 0usize..3,
    ) {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async {
            let mut cfg = config("fs-links", WorldMode::Private);
            cfg.atime = [AtimeMode::Never, ATIME[0], ATIME[1]][mode];
            let f = Fx::with(MANIFEST, cfg);
            let a = actor("a");
            let cwd = f.cwd();
            let mut held: Vec<FileHandle> = Vec::new();
            for op in ops {
                match op {
                    HandleOp::Open(p, write) => {
                        let o = if write { read_write() } else { read_only() };
                        if let Ok((h, _)) = f.vfs.open(&a, &cwd, NAMES[p], o).await {
                            held.push(h);
                        }
                    }
                    HandleOp::Read(i) => {
                        if let Some(h) = held.get(i) {
                            let _ = f.vfs.read_at(&a, h, 0, 16).await;
                        }
                    }
                    HandleOp::Write(i) => {
                        if let Some(h) = held.get(i) {
                            let _ = f.vfs.write_at(&a, h, Some(1), b"data").await;
                        }
                    }
                    HandleOp::Close(i) => {
                        if i < held.len() {
                            let h = held.remove(i);
                            f.vfs.close(&a, &h).await.unwrap();
                        }
                    }
                    HandleOp::Unlink(p) => {
                        let _ = f.vfs.unlink(&a, &cwd, NAMES[p]).await;
                    }
                    HandleOp::Rename(p, q) => {
                        let _ = f
                            .vfs
                            .rename(&a, &cwd, NAMES[p], NAMES[q], RenameOptions { replace: true })
                            .await;
                    }
                    HandleOp::Link(p, q) => {
                        let _ = f.vfs.link(&a, &cwd, NAMES[p], NAMES[q]).await;
                    }
                    HandleOp::Replace(p) => {
                        let _ = f.vfs.write_file(&a, &cwd, NAMES[p], b"replaced").await;
                    }
                }
                check(&f, &a).await;
            }
            for h in held {
                f.vfs.close(&a, &h).await.unwrap();
                check(&f, &a).await;
            }
        });
    }
}
