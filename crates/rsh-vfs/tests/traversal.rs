//! Path traversal: every trick resolves inside the virtual root or fails with a typed error,
//! and arbitrary input never panics.

mod common;

use common::*;
use proptest::prelude::*;
use rsh_vfs::*;

fn anomalies(fx: &Fx) -> Vec<AnomalyKind> {
    fx.obs
        .take()
        .into_iter()
        .flat_map(|e| match e.kind {
            VfsEventKind::Anomaly { anomalies, .. } => anomalies,
            _ => vec![],
        })
        .collect()
}

#[tokio::test]
async fn unix_traversal_tricks_stay_inside_the_root() {
    let fx = Fx::unix(WorldMode::Private);
    let a = actor("a");
    let web = fx
        .vfs
        .chdir(&a, &VPath::root(), "/var/www/html")
        .await
        .unwrap();
    fx.obs.take();
    let cases: &[(&str, Result<&str, VfsError>)] = &[
        ("../../../../../../../../etc/passwd", Ok("/etc/passwd")),
        ("/../../../etc/passwd", Ok("/etc/passwd")),
        ("/..", Ok("/")),
        ("..", Ok("/var/www")),
        ("./../.././../../etc/./passwd", Ok("/etc/passwd")),
        ("//etc///passwd", Ok("/etc/passwd")),
        ("/etc/escape", Ok("/etc/passwd")),
        (
            "/var/www/current/../html/index.html",
            Ok("/var/www/html/index.html"),
        ),
        // Physical `..`: through a link, `..` is the target's parent.
        ("/var/www/current/..", Ok("/var/www")),
        ("....//....//etc/passwd", Err(VfsError::ParentNotFound)),
        ("%2e%2e%2f%2e%2e%2fetc%2fpasswd", Err(VfsError::NotFound)),
        ("..\\..\\..\\etc\\passwd", Err(VfsError::NotFound)),
        (
            "\u{FF0E}\u{FF0E}/\u{FF0E}\u{FF0E}/etc/passwd",
            Err(VfsError::ParentNotFound),
        ),
        ("/etc/passwd\0.png", Err(VfsError::InvalidName)),
        ("/etc/passwd/..", Err(VfsError::NotADirectory)),
        ("/etc/passwd/.", Err(VfsError::NotADirectory)),
        ("/etc/passwd/", Err(VfsError::NotADirectory)),
        ("/nonexistent/../etc/passwd", Err(VfsError::ParentNotFound)),
        ("/etc/loop1", Err(VfsError::TooManySymlinks)),
        ("", Err(VfsError::NotFound)),
    ];
    for (input, want) in cases {
        let got = fx
            .vfs
            .resolve_path(&a, &web, input, true)
            .await
            .map(|p| fx.vfs.display(&p));
        assert_eq!(got.as_deref().map_err(|e| *e), *want, "input {input:?}");
    }
    let long = "a/".repeat(5000);
    assert_eq!(
        fx.vfs.resolve_path(&a, &web, &long, true).await,
        Err(VfsError::PathTooLong)
    );
    let name = "x".repeat(256);
    assert_eq!(
        fx.vfs.resolve_path(&a, &web, &name, true).await,
        Err(VfsError::NameTooLong)
    );
    let an = anomalies(&fx);
    for k in [
        AnomalyKind::TraversalAboveRoot,
        AnomalyKind::DotDot,
        AnomalyKind::NulByte,
        AnomalyKind::SymlinkLoop,
        AnomalyKind::OversizedPath,
    ] {
        assert!(an.contains(&k), "missing anomaly {k:?}");
    }
    // Creating through traversal lands inside the tree too.
    fx.vfs
        .write_file(&a, &web, "../../../../../tmp/../tmp/x", b"x")
        .await
        .unwrap();
    assert_eq!(fx.read_str(&a, "/tmp/x").await.unwrap(), "x");
    // A link whose target climbs past the root.
    fx.vfs
        .symlink(&a, &web, "/../../../../../../", "/tmp/rootlink")
        .await
        .unwrap();
    let p = fx
        .vfs
        .resolve_path(&a, &web, "/tmp/rootlink/etc/hostname", true)
        .await
        .unwrap();
    assert_eq!(fx.vfs.display(&p), "/etc/hostname");
}

#[tokio::test]
async fn windows_traversal_tricks_stay_inside_the_root() {
    let fx = Fx::windows(WorldMode::Private);
    let a = actor("a");
    let web = fx
        .vfs
        .chdir(&a, &fx.cwd(), "C:\\inetpub\\wwwroot")
        .await
        .unwrap();
    fx.obs.take();
    let cases: &[(&str, Result<&str, VfsError>)] = &[
        (
            "..\\..\\..\\..\\..\\Windows\\win.ini",
            Ok("C:\\Windows\\win.ini"),
        ),
        ("../../../../Windows/win.ini", Ok("C:\\Windows\\win.ini")),
        ("C:\\..\\..\\Windows\\win.ini", Ok("C:\\Windows\\win.ini")),
        ("\\..\\..\\Windows\\win.ini", Ok("C:\\Windows\\win.ini")),
        ("C:..\\..\\..\\Windows\\win.ini", Ok("C:\\Windows\\win.ini")),
        ("c:\\WINDOWS\\WIN.INI", Ok("C:\\Windows\\win.ini")),
        ("C:\\Windows\\win.ini::$DATA", Ok("C:\\Windows\\win.ini")),
        ("C:\\Windows\\win.ini. . .", Ok("C:\\Windows\\win.ini")),
        (".. \\.. \\..\\Windows\\win.ini", Ok("C:\\Windows\\win.ini")),
        ("\\\\?\\C:\\Windows\\win.ini", Ok("C:\\Windows\\win.ini")),
        ("web.config", Ok("C:\\inetpub\\wwwroot\\web.config")),
        (
            "C:\\PROGRA~1\\Microsoft",
            Ok("C:\\Program Files\\Microsoft"),
        ),
        ("C:\\progra~2", Ok("C:\\Program Files (x86)")),
        (
            "C:\\Documents and Settings\\Public",
            Ok("C:\\Users\\Public"),
        ),
        // Lexical `..`: removed before the link is consulted.
        (
            "C:\\missing\\..\\Windows\\win.ini",
            Ok("C:\\Windows\\win.ini"),
        ),
        ("C:\\Windows\\win.ini:evil.exe", Err(VfsError::InvalidName)),
        ("C:\\Windows\\con", Err(VfsError::ReservedName)),
        ("C:\\Windows\\nul.txt", Err(VfsError::ReservedName)),
        ("C:\\Windows\\a<b", Err(VfsError::InvalidName)),
        ("\\\\attacker\\share\\x", Err(VfsError::InvalidName)),
        ("\\\\.\\PhysicalDrive0", Err(VfsError::InvalidName)),
        ("D:\\secret.txt", Err(VfsError::NoSuchDrive)),
        ("C:\\Windows\\win.ini\\x", Err(VfsError::ParentNotFound)),
        ("C:\\Windows\\win.ini\\", Err(VfsError::InvalidName)),
        ("C:\\nope\\x", Err(VfsError::ParentNotFound)),
    ];
    for (input, want) in cases {
        let got = fx
            .vfs
            .resolve_path(&a, &web, input, true)
            .await
            .map(|p| fx.vfs.display(&p));
        assert_eq!(got.as_deref().map_err(|e| *e), *want, "input {input:?}");
    }
    let an = anomalies(&fx);
    for k in [
        AnomalyKind::TraversalAboveRoot,
        AnomalyKind::DefaultStreamSuffix,
        AnomalyKind::TrailingDotsSpaces,
        AnomalyKind::VerbatimPrefix,
        AnomalyKind::UncPath,
        AnomalyKind::ReservedName,
        AnomalyKind::StreamSyntax,
        AnomalyKind::ShortNameLookup,
    ] {
        assert!(an.contains(&k), "missing anomaly {k:?}");
    }
    // The read through the ::$DATA trick is still a honeytoken read of the real file.
    let data = fx
        .vfs
        .read(&a, &web, "web.config::$DATA", 0, 4096)
        .await
        .unwrap();
    assert!(String::from_utf8_lossy(&data).contains("Password="));
}

/// Tokens that build tricky paths.
fn tricky_path() -> impl Strategy<Value = String> {
    let tok = prop::sample::select(vec![
        "..",
        ".",
        "/",
        "\\",
        "etc",
        "passwd",
        "%2e",
        "C:",
        "c:",
        "::$DATA",
        " ",
        "...",
        "~1",
        "PROGRA~1",
        "\0",
        "CON",
        "nul.txt",
        "?",
        "*",
        ":",
        "\\\\?\\",
        "\\\\",
        "Windows",
        "win.ini",
        "loop1",
        "escape",
        "current",
        "tmp",
        "x",
        "ü",
        "\u{FF0E}",
        "\u{202E}",
        "D:",
        "\r\n",
        "Documents and Settings",
        "html",
        "var",
        "www",
        "bin",
        "sh",
    ]);
    prop::collection::vec(tok, 0..24).prop_map(|v| v.concat())
}

/// Paths made of names that exist in the fixtures, so operations reach real state.
fn structured_path() -> impl Strategy<Value = String> {
    let name = prop::sample::select(vec![
        "etc",
        "passwd",
        "hostname",
        "tmp",
        "x",
        "y",
        "var",
        "www",
        "html",
        "current",
        "..",
        ".",
        "bin",
        "sh",
        "home",
        "deploy",
        "C:",
        "Windows",
        "WINDOWS",
        "win.ini",
        "inetpub",
        "wwwroot",
        "Users",
        "Public",
        "Documents and Settings",
        "PROGRA~1",
    ]);
    (
        any::<bool>(),
        prop::collection::vec(name, 1..6),
        any::<bool>(),
    )
        .prop_map(|(abs, v, trail)| {
            let mut s = if abs { "/".to_owned() } else { String::new() };
            s.push_str(&v.join("/"));
            if trail {
                s.push('/');
            }
            s
        })
}

fn any_path() -> impl Strategy<Value = String> {
    prop_oneof![
        3 => structured_path(),
        1 => tricky_path(),
        1 => any::<String>(),
        1 => prop::collection::vec(any::<u8>(), 0..200).prop_map(|b| String::from_utf8_lossy(&b).into_owned()),
    ]
}

#[derive(Clone, Debug)]
enum Op {
    Resolve(String, bool),
    Stat(String, bool),
    List(String),
    Read(String, u64, u64),
    WriteFile(String, Vec<u8>),
    Write(String, u64, Vec<u8>),
    Truncate(String, u64),
    Mkdir(String),
    Unlink(String),
    Rmdir(String),
    RemoveAll(String),
    Rename(String, String, bool),
    Symlink(String, String),
    Chmod(String, u32),
    Chdir(String),
}

fn op() -> impl Strategy<Value = Op> {
    prop_oneof![
        (any_path(), any::<bool>()).prop_map(|(p, f)| Op::Resolve(p, f)),
        (any_path(), any::<bool>()).prop_map(|(p, f)| Op::Stat(p, f)),
        any_path().prop_map(Op::List),
        (any_path(), any::<u64>(), any::<u64>()).prop_map(|(p, o, l)| Op::Read(p, o, l)),
        (any_path(), prop::collection::vec(any::<u8>(), 0..64))
            .prop_map(|(p, d)| Op::WriteFile(p, d)),
        (
            any_path(),
            prop_oneof![0u64..100, any::<u64>()],
            prop::collection::vec(any::<u8>(), 0..64)
        )
            .prop_map(|(p, o, d)| Op::Write(p, o, d)),
        (any_path(), prop_oneof![0u64..100, any::<u64>()]).prop_map(|(p, n)| Op::Truncate(p, n)),
        any_path().prop_map(Op::Mkdir),
        any_path().prop_map(Op::Unlink),
        any_path().prop_map(Op::Rmdir),
        any_path().prop_map(Op::RemoveAll),
        (any_path(), any_path(), any::<bool>()).prop_map(|(a, b, r)| Op::Rename(a, b, r)),
        (any_path(), any_path()).prop_map(|(a, b)| Op::Symlink(a, b)),
        (any_path(), any::<u32>()).prop_map(|(p, m)| Op::Chmod(p, m)),
        any_path().prop_map(Op::Chdir),
    ]
}

async fn run(fx: &Fx, a: &Actor, cwd: &mut VPath, op: Op) {
    let v = &fx.vfs;
    match op {
        Op::Resolve(p, f) => {
            if let Ok(r) = v.resolve_path(a, cwd, &p, f).await {
                // A resolved path is canonical: it names an existing entry, and resolving its
                // display form from the root gives it back.
                let shown = v.display(&r);
                let again = v.resolve_path(a, &VPath::root(), &shown, false).await;
                assert_eq!(again.as_ref(), Ok(&r), "display {shown:?} of {p:?}");
            }
        }
        Op::Stat(p, f) => {
            let _ = v.stat(a, cwd, &p, f).await;
        }
        Op::List(p) => {
            let _ = v.list(a, cwd, &p).await;
        }
        Op::Read(p, o, l) => {
            if let Ok(b) = v.read(a, cwd, &p, o, l).await {
                assert!(b.len() as u64 <= l);
            }
        }
        Op::WriteFile(p, d) => {
            let _ = v.write_file(a, cwd, &p, &d).await;
        }
        Op::Write(p, o, d) => {
            let _ = v.write(a, cwd, &p, o, &d, true).await;
        }
        Op::Truncate(p, n) => {
            let _ = v.truncate(a, cwd, &p, n).await;
        }
        Op::Mkdir(p) => {
            let _ = v.mkdir(a, cwd, &p, None).await;
        }
        Op::Unlink(p) => {
            let _ = v.unlink(a, cwd, &p).await;
        }
        Op::Rmdir(p) => {
            let _ = v.rmdir(a, cwd, &p).await;
        }
        Op::RemoveAll(p) => {
            let _ = v.remove_all(a, cwd, &p).await;
        }
        Op::Rename(x, y, r) => {
            let _ = v.rename(a, cwd, &x, &y, RenameOptions { replace: r }).await;
        }
        Op::Symlink(t, l) => {
            let _ = v.symlink(a, cwd, &t, &l).await;
        }
        Op::Chmod(p, m) => {
            let _ = v.chmod(a, cwd, &p, Mode(m)).await;
        }
        Op::Chdir(p) => {
            if let Ok(c) = v.chdir(a, cwd, &p).await {
                *cwd = c;
            }
        }
    }
}

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 256, ..ProptestConfig::default() })]

    #[test]
    fn unix_arbitrary_operations_never_panic(ops in prop::collection::vec(op(), 1..40)) {
        let rt = runtime();
        rt.block_on(async {
            let fx = Fx::unix(WorldMode::Private);
            let a = actor("p");
            let mut cwd = fx.cwd();
            for o in ops {
                run(&fx, &a, &mut cwd, o).await;
                fx.vfs.check_invariants(&a).await.unwrap();
            }
            // The base tree is intact for everyone else.
            assert_eq!(fx.read_str(&actor("other"), "/etc/hostname").await.unwrap(), "web01\n");
        });
    }

    #[test]
    fn windows_arbitrary_operations_never_panic(ops in prop::collection::vec(op(), 1..40)) {
        let rt = runtime();
        rt.block_on(async {
            let fx = Fx::windows(WorldMode::Private);
            let a = actor("p");
            let mut cwd = fx.cwd();
            for o in ops {
                run(&fx, &a, &mut cwd, o).await;
                fx.vfs.check_invariants(&a).await.unwrap();
            }
            assert!(fx.read_str(&actor("other"), "C:\\Windows\\win.ini").await.is_ok());
        });
    }

    #[test]
    fn manifest_parser_never_panics(text in any::<String>()) {
        if let Ok(m) = Manifest::from_yaml(&text) {
            let _ = BaseTree::from_manifest(m);
        }
    }
}
