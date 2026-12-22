//! Windows alternate data streams.

mod common;

use common::*;
use rsh_vfs::*;

const ZONE: &str = "[ZoneTransfer]\r\nZoneId=3\r\n";

fn fx() -> Fx {
    Fx::with(ADS, config("fs-ads", WorldMode::Private))
}

async fn check(f: &Fx, a: &Actor) {
    if let Err(e) = f.vfs.check_invariants(a).await {
        panic!("invariant: {e}");
    }
}

async fn streams(f: &Fx, a: &Actor, p: &str) -> Vec<(String, u64)> {
    match f.vfs.list_streams(a, &f.cwd(), p).await {
        Ok(v) => v.into_iter().map(|s| (s.name, s.size)).collect(),
        Err(e) => panic!("streams of {p}: {e}"),
    }
}

#[tokio::test]
async fn base_streams_are_read_and_named() {
    let f = fx();
    let a = actor("a");
    let cwd = f.cwd();
    assert_eq!(
        streams(&f, &a, r"C:\data\download.exe").await,
        [("Zone.Identifier".to_owned(), 26)]
    );
    for p in [
        r"C:\data\download.exe:Zone.Identifier",
        r"C:\data\DOWNLOAD.EXE:zone.identifier:$DATA",
    ] {
        assert_eq!(f.read_str(&a, p).await.unwrap(), ZONE, "{p}");
    }
    assert_eq!(
        f.read_str(&a, r"C:\data\download.exe").await.unwrap(),
        "MZmain"
    );
    assert_eq!(
        f.read_str(&a, r"C:\data\download.exe::$DATA")
            .await
            .unwrap(),
        "MZmain"
    );
    assert_eq!(
        f.read_str(&a, r"C:\data\plain.txt:none").await,
        Err(VfsError::NotFound)
    );
    let s = f
        .vfs
        .stat(&a, &cwd, r"C:\data\download.exe", false)
        .await
        .unwrap();
    assert_eq!(s.size, 6);
}

#[tokio::test]
async fn writing_streams_leaves_the_file_alone() {
    let f = fx();
    let a = actor("a");
    let b = actor("b");
    let cwd = f.cwd();
    let v = &f.vfs;
    v.write_file(&a, &cwd, r"C:\data\plain.txt:hidden.bin", b"payload")
        .await
        .unwrap();
    assert_eq!(f.read_str(&a, r"C:\data\plain.txt").await.unwrap(), "plain");
    assert_eq!(
        f.read_str(&a, r"C:\data\plain.txt:hidden.bin")
            .await
            .unwrap(),
        "payload"
    );
    assert_eq!(
        streams(&f, &a, r"C:\data\plain.txt").await,
        [("hidden.bin".to_owned(), 7)]
    );
    assert!(streams(&f, &b, r"C:\data\plain.txt").await.is_empty());
    check(&f, &a).await;
    // The upload of a stream is reported under its name.
    let ups = uploads(&f.obs);
    assert_eq!(ups.len(), 1, "{ups:?}");
    assert_eq!(ups[0].0, r"C:\data\plain.txt:hidden.bin");

    // Writing the main content of a base file keeps the base streams.
    v.append(&a, &cwd, r"C:\data\download.exe", b"+", false)
        .await
        .unwrap();
    assert_eq!(
        f.read_str(&a, r"C:\data\download.exe:Zone.Identifier")
            .await
            .unwrap(),
        ZONE
    );
    // Replacing the content too.
    v.write_file(&a, &cwd, r"C:\data\download.exe", b"new")
        .await
        .unwrap();
    assert_eq!(
        streams(&f, &a, r"C:\data\download.exe").await,
        [("Zone.Identifier".to_owned(), 26)]
    );
    check(&f, &a).await;
}

#[tokio::test]
async fn deleting_a_stream_or_its_file() {
    let f = fx();
    let a = actor("a");
    let cwd = f.cwd();
    let v = &f.vfs;
    // What `Unblock-File` does.
    v.unlink(&a, &cwd, r"C:\data\download.exe:Zone.Identifier")
        .await
        .unwrap();
    assert!(streams(&f, &a, r"C:\data\download.exe").await.is_empty());
    assert_eq!(
        f.read_str(&a, r"C:\data\download.exe").await.unwrap(),
        "MZmain"
    );
    assert_eq!(
        v.unlink(&a, &cwd, r"C:\data\download.exe:Zone.Identifier")
            .await,
        Err(VfsError::NotFound)
    );
    check(&f, &a).await;
    v.write_file(&a, &cwd, r"C:\temp\f:s", b"12345")
        .await
        .unwrap();
    assert_eq!(v.usage(&a).await.unwrap().bytes, 5);
    v.unlink(&a, &cwd, r"C:\temp\f").await.unwrap();
    assert_eq!(
        f.read_str(&a, r"C:\temp\f:s").await,
        Err(VfsError::NotFound)
    );
    assert_eq!(v.usage(&a).await.unwrap().bytes, 0);
    check(&f, &a).await;
}

#[tokio::test]
async fn streams_move_with_the_file_and_survive_a_restart() {
    let f = fx();
    let a = actor("a");
    let cwd = f.cwd();
    let v = &f.vfs;
    v.write_file(&a, &cwd, r"C:\data\plain.txt:extra", b"kept")
        .await
        .unwrap();
    v.rename(
        &a,
        &cwd,
        r"C:\data\plain.txt",
        r"C:\temp\moved.txt",
        RenameOptions::default(),
    )
    .await
    .unwrap();
    v.rename(
        &a,
        &cwd,
        r"C:\data\download.exe",
        r"C:\temp\moved.exe",
        RenameOptions::default(),
    )
    .await
    .unwrap();
    assert_eq!(
        f.read_str(&a, r"C:\temp\moved.txt:extra").await.unwrap(),
        "kept"
    );
    assert_eq!(
        f.read_str(&a, r"C:\temp\moved.exe:Zone.Identifier")
            .await
            .unwrap(),
        ZONE
    );
    check(&f, &a).await;
    v.evict(&a).await.unwrap();
    let g = f.restart();
    assert_eq!(
        g.read_str(&a, r"C:\temp\moved.txt:extra").await.unwrap(),
        "kept"
    );
    assert_eq!(
        g.read_str(&a, r"C:\temp\moved.exe:Zone.Identifier")
            .await
            .unwrap(),
        ZONE
    );
    check(&g, &a).await;
}

#[tokio::test]
async fn stream_paths_that_are_refused() {
    let f = fx();
    let a = actor("a");
    let cwd = f.cwd();
    let v = &f.vfs;
    assert!(v.mkdir(&a, &cwd, r"C:\temp\d:s", None).await.is_err());
    assert!(
        v.rename(
            &a,
            &cwd,
            r"C:\data\plain.txt",
            r"C:\temp\x:s",
            RenameOptions::default()
        )
        .await
        .is_err()
    );
    assert!(
        v.write_file(&a, &cwd, r"C:\data\readonly.txt:s", b"x")
            .await
            .is_err()
    );
    assert!(
        v.write_file(&a, &cwd, r"C:\temp\f:a:b:c", b"x")
            .await
            .is_err()
    );
    assert!(
        v.write_file(&a, &cwd, r"C:\temp\f:$BITMAP:$BITMAP", b"x")
            .await
            .is_err()
    );
    assert_eq!(f.names(&a, r"C:\temp").await.unwrap(), Vec::<String>::new());
    check(&f, &a).await;
}

#[tokio::test]
async fn streams_count_against_the_limits() {
    let mut cfg = config("fs-ads", WorldMode::Private);
    cfg.limits.max_streams_per_file = 2;
    cfg.quota.max_bytes = 100;
    cfg.quota.max_file_size = 60;
    let f = Fx::with(ADS, cfg);
    let a = actor("a");
    let cwd = f.cwd();
    let v = &f.vfs;
    v.write_file(&a, &cwd, r"C:\temp\f:one", &[b'x'; 40])
        .await
        .unwrap();
    v.write_file(&a, &cwd, r"C:\temp\f:two", &[b'x'; 40])
        .await
        .unwrap();
    assert_eq!(
        v.write_file(&a, &cwd, r"C:\temp\f:three", b"x").await,
        Err(VfsError::NoSpace)
    );
    assert_eq!(
        v.write_file(&a, &cwd, r"C:\temp\f:two", &[b'x'; 61]).await,
        Err(VfsError::FileTooLarge)
    );
    assert_eq!(
        v.write_file(&a, &cwd, r"C:\temp\f", &[b'x'; 30]).await,
        Err(VfsError::NoSpace)
    );
    assert_eq!(v.usage(&a).await.unwrap().bytes, 80);
    check(&f, &a).await;
}

#[tokio::test]
async fn streams_through_handles() {
    let f = fx();
    let a = actor("a");
    let cwd = f.cwd();
    let v = &f.vfs;
    let o = OpenOptions {
        read: true,
        write: true,
        create: true,
        ..OpenOptions::default()
    };
    let (h, s) = v.open(&a, &cwd, r"C:\temp\host:data", o).await.unwrap();
    assert_eq!((s.size, s.name.as_str()), (0, "host:data"));
    v.write_at(&a, &h, Some(0), b"stream").await.unwrap();
    assert_eq!(
        f.read_str(&a, r"C:\temp\host:data").await.unwrap(),
        "stream"
    );
    assert_eq!(f.read_str(&a, r"C:\temp\host").await.unwrap(), "");
    v.unlink(&a, &cwd, r"C:\temp\host").await.unwrap();
    assert_eq!(&v.read_at(&a, &h, 0, 64).await.unwrap()[..], b"stream");
    check(&f, &a).await;
    v.close(&a, &h).await.unwrap();
    assert_eq!(v.usage(&a).await.unwrap().bytes, 0);
    check(&f, &a).await;

    // Deleting the stream under an open handle on it.
    let (h, _) = v
        .open(&a, &cwd, r"C:\data\download.exe:Zone.Identifier", o)
        .await
        .unwrap();
    v.unlink(&a, &cwd, r"C:\data\download.exe:Zone.Identifier")
        .await
        .unwrap();
    assert_eq!(v.read_at(&a, &h, 0, 64).await, Err(VfsError::NotFound));
    assert_eq!(v.write_at(&a, &h, Some(0), b"x").await, Ok(1));
    v.close(&a, &h).await.unwrap();
    check(&f, &a).await;
}

#[tokio::test]
async fn without_stream_rules_a_colon_is_part_of_a_unix_name() {
    let f = Fx::unix(WorldMode::Private);
    let a = actor("a");
    let cwd = f.cwd();
    f.vfs.write_file(&a, &cwd, "/tmp/a:b", b"x").await.unwrap();
    assert!(
        f.names(&a, "/tmp")
            .await
            .unwrap()
            .contains(&"a:b".to_owned())
    );
}

#[tokio::test]
async fn directories_have_streams_too() {
    let f = fx();
    let a = actor("a");
    let b = actor("b");
    let cwd = f.cwd();
    let v = &f.vfs;
    // One from the manifest, on a directory whose read-only attribute does not protect it.
    assert_eq!(
        streams(&f, &a, r"C:\shared").await,
        [("meta".to_owned(), 7)]
    );
    assert_eq!(f.read_str(&a, r"C:\shared:meta").await.unwrap(), "dirmeta");
    let s = v.stat(&a, &cwd, r"C:\shared:meta", false).await.unwrap();
    assert_eq!((s.file_type, s.size, s.nlink), (FileType::File, 7, 1));
    v.append(&a, &cwd, r"C:\shared:meta", b"+", false)
        .await
        .unwrap();
    v.write_file(&a, &cwd, r"C:\shared:extra", b"added")
        .await
        .unwrap();
    assert_eq!(
        streams(&f, &a, r"C:\shared").await,
        [("extra".to_owned(), 5), ("meta".to_owned(), 8)]
    );
    assert_eq!(f.read_str(&b, r"C:\shared:meta").await.unwrap(), "dirmeta");
    // The directory is still a directory, with no new entries in it.
    assert_eq!(
        v.stat(&a, &cwd, r"C:\shared", false)
            .await
            .unwrap()
            .file_type,
        FileType::Dir
    );
    assert!(f.names(&a, r"C:\shared").await.unwrap().is_empty());
    assert_eq!(
        f.read_str(&a, r"C:\shared").await,
        Err(VfsError::IsADirectory)
    );
    assert_eq!(
        f.read_str(&a, r"C:\shared:none").await,
        Err(VfsError::NotFound)
    );
    assert_eq!(
        v.truncate(&a, &cwd, r"C:\shared", 0).await,
        Err(VfsError::IsADirectory)
    );
    let ups = uploads(&f.obs);
    assert_eq!(ups.len(), 1, "{ups:?}");
    assert_eq!(ups[0].0, r"C:\shared:extra");
    check(&f, &a).await;

    // They move with the directory and survive a restart.
    v.mkdir(&a, &cwd, r"C:\temp\d", None).await.unwrap();
    v.write_file(&a, &cwd, r"C:\temp\d:own", b"new dir")
        .await
        .unwrap();
    v.rename(
        &a,
        &cwd,
        r"C:\shared",
        r"C:\temp\moved",
        RenameOptions::default(),
    )
    .await
    .unwrap();
    v.evict(&a).await.unwrap();
    let g = f.restart();
    assert_eq!(
        g.read_str(&a, r"C:\temp\moved:meta").await.unwrap(),
        "dirmeta+"
    );
    assert_eq!(g.read_str(&a, r"C:\temp\d:own").await.unwrap(), "new dir");
    check(&g, &a).await;

    // Deleting a stream, then the directory with the rest.
    g.vfs.unlink(&a, &cwd, r"C:\temp\moved:meta").await.unwrap();
    assert_eq!(
        streams(&g, &a, r"C:\temp\moved").await,
        [("extra".to_owned(), 5)]
    );
    // Removing the directory itself still minds its read-only attribute.
    assert_eq!(
        g.vfs.rmdir(&a, &cwd, r"C:\temp\moved").await,
        Err(VfsError::PermissionDenied)
    );
    g.vfs
        .set_attributes(&a, &cwd, r"C:\temp\moved", 0)
        .await
        .unwrap();
    g.vfs.rmdir(&a, &cwd, r"C:\temp\moved").await.unwrap();
    g.vfs.rmdir(&a, &cwd, r"C:\temp\d").await.unwrap();
    let u = g.vfs.usage(&a).await.unwrap();
    assert_eq!(u.bytes, 0, "{u:?}");
    check(&g, &a).await;
}

#[tokio::test]
async fn directory_streams_are_bounded_by_the_quota() {
    let mut cfg = config("fs-ads", WorldMode::Private);
    cfg.quota.max_bytes = 10;
    cfg.limits.max_streams_per_file = 2;
    let f = Fx::with(ADS, cfg);
    let a = actor("a");
    let cwd = f.cwd();
    let v = &f.vfs;
    v.write_file(&a, &cwd, r"C:\temp:one", b"123456")
        .await
        .unwrap();
    assert_eq!(
        v.write_file(&a, &cwd, r"C:\temp:two", b"12345").await,
        Err(VfsError::NoSpace)
    );
    v.write_file(&a, &cwd, r"C:\temp:two", b"1234")
        .await
        .unwrap();
    assert!(v.write_file(&a, &cwd, r"C:\temp:three", b"").await.is_err());
    check(&f, &a).await;
}

#[tokio::test]
async fn manifests_put_streams_on_files_and_directories_only() {
    let bad = ADS.replace(
        "  - { path: 'C:\\temp', type: dir }\n",
        "  - { path: 'C:\\temp', type: symlink, target: 'C:\\data', streams: [ { name: s, content: { inline: x } } ] }\n",
    );
    assert_ne!(bad, ADS);
    assert!(
        Manifest::from_yaml(&bad)
            .and_then(BaseTree::from_manifest)
            .is_err()
    );
}

/// A stream of a directory that was never closed is still reported when the session ends.
#[tokio::test]
async fn an_unfinished_directory_stream_is_reported_at_the_end_of_the_session() {
    let f = fx();
    let a = actor("a");
    let cwd = f.cwd();
    f.vfs
        .write(&a, &cwd, r"C:\temp:drop", 0, b"MZ", true)
        .await
        .unwrap();
    assert!(uploads(&f.obs).is_empty());
    f.vfs.end_session(&a).await.unwrap();
    let ups = uploads(&f.obs);
    assert_eq!(ups.len(), 1, "{ups:?}");
    assert!(ups[0].0.ends_with("temp:drop"), "{ups:?}");
    assert_eq!(ups[0].2, 2);
}
