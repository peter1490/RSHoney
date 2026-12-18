//! Windows flavour: case-insensitive collisions, short names, attributes, rename rules.

mod common;

use common::*;
use rsh_vfs::*;

#[tokio::test]
async fn case_insensitive_names_collide_and_preserve_case() {
    let fx = Fx::windows(WorldMode::Private);
    let a = actor("a");
    let cwd = fx.cwd();
    // Writing with another case modifies the existing file and keeps its name.
    fx.vfs
        .write_file(&a, &cwd, "C:\\WINDOWS\\WIN.INI", b"[evil]\r\n")
        .await
        .unwrap();
    assert_eq!(
        fx.read_str(&a, "c:\\windows\\win.ini").await.unwrap(),
        "[evil]\r\n"
    );
    let names = fx.names(&a, "C:\\Windows").await.unwrap();
    assert!(names.contains(&"win.ini".to_owned()));
    assert!(!names.contains(&"WIN.INI".to_owned()));
    assert_eq!(
        fx.vfs.mkdir(&a, &cwd, "C:\\windows", None).await,
        Err(VfsError::AlreadyExists)
    );
    // A new file keeps the case it was created with; a differently cased create opens it.
    fx.vfs
        .write_file(&a, &cwd, "C:\\Users\\Public\\Notes.TXT", b"1")
        .await
        .unwrap();
    assert_eq!(
        fx.vfs
            .create(
                &a,
                &cwd,
                "C:\\users\\public\\NOTES.txt",
                CreateOptions {
                    exclusive: true,
                    ..Default::default()
                }
            )
            .await,
        Err(VfsError::AlreadyExists)
    );
    assert_eq!(
        fx.names(&a, "C:\\Users\\Public").await.unwrap(),
        vec!["Notes.TXT".to_owned()]
    );
    // Case-only rename changes the displayed name.
    fx.vfs
        .rename(
            &a,
            &cwd,
            "C:\\Users\\Public\\Notes.TXT",
            "C:\\Users\\Public\\notes.txt",
            RenameOptions::default(),
        )
        .await
        .unwrap();
    assert_eq!(
        fx.names(&a, "C:\\Users\\Public").await.unwrap(),
        vec!["notes.txt".to_owned()]
    );
    fx.vfs.check_invariants(&a).await.unwrap();
}

#[test]
fn manifest_with_case_insensitive_duplicates_is_rejected() {
    let text = WINDOWS.replace(
        "  - { path: 'C:\\Users\\Public', type: dir }",
        "  - { path: 'C:\\Users\\Public', type: dir }\n  - { path: 'C:\\USERS\\public\\', type: file }",
    );
    let err = Manifest::from_yaml(&text).and_then(BaseTree::from_manifest);
    assert!(matches!(err, Err(ManifestError::Duplicate(_))), "{err:?}");
}

#[tokio::test]
async fn short_names_are_generated_and_resolvable() {
    let fx = Fx::windows(WorldMode::Private);
    let a = actor("a");
    let cwd = fx.cwd();
    let root = fx.vfs.list(&a, &cwd, "C:\\").await.unwrap();
    let short = |n: &str| {
        root.iter()
            .find(|e| e.name == n)
            .and_then(|e| e.stat.meta.short_name.clone())
    };
    assert_eq!(short("Program Files").as_deref(), Some("PROGRA~1"));
    assert_eq!(short("Program Files (x86)").as_deref(), Some("PROGRA~2"));
    assert_eq!(short("Users"), None);
    assert_eq!(short("boot.ini"), None);
    // New entries get the next free short name.
    fx.vfs
        .mkdir(&a, &cwd, "C:\\Program Data Backup", None)
        .await
        .unwrap();
    let st = fx.vfs.stat(&a, &cwd, "C:\\PROGRA~3", true).await.unwrap();
    assert_eq!(st.name, "Program Data Backup");
    assert_eq!(st.meta.short_name.as_deref(), Some("PROGRA~3"));
    // Directory attribute is reported for directories.
    assert_ne!(st.meta.attributes.0 & attr::DIRECTORY, 0);
}

#[tokio::test]
async fn readonly_attribute_and_rename_rules() {
    let fx = Fx::windows(WorldMode::Private);
    let a = actor("a");
    let cwd = fx.cwd();
    assert_eq!(
        fx.vfs.write_file(&a, &cwd, "C:\\boot.ini", b"x").await,
        Err(VfsError::PermissionDenied)
    );
    assert_eq!(
        fx.vfs.unlink(&a, &cwd, "C:\\boot.ini").await,
        Err(VfsError::PermissionDenied)
    );
    fx.vfs
        .set_attributes(&a, &cwd, "C:\\boot.ini", attr::ARCHIVE)
        .await
        .unwrap();
    fx.vfs.unlink(&a, &cwd, "C:\\boot.ini").await.unwrap();
    // Replacing a directory is refused; a file over a file is allowed with replace.
    fx.vfs
        .mkdir(&a, &cwd, "C:\\Users\\Public\\d", None)
        .await
        .unwrap();
    fx.vfs
        .write_file(&a, &cwd, "C:\\Users\\Public\\f", b"1")
        .await
        .unwrap();
    fx.vfs
        .write_file(&a, &cwd, "C:\\Users\\Public\\g", b"2")
        .await
        .unwrap();
    let replace = RenameOptions { replace: true };
    assert_eq!(
        fx.vfs
            .rename(
                &a,
                &cwd,
                "C:\\Users\\Public\\f",
                "C:\\Users\\Public\\d",
                replace
            )
            .await,
        Err(VfsError::PermissionDenied)
    );
    assert_eq!(
        fx.vfs
            .rename(
                &a,
                &cwd,
                "C:\\Users\\Public\\f",
                "C:\\Users\\Public\\g",
                RenameOptions::default()
            )
            .await,
        Err(VfsError::AlreadyExists)
    );
    fx.vfs
        .rename(
            &a,
            &cwd,
            "C:\\Users\\Public\\f",
            "C:\\Users\\Public\\g",
            replace,
        )
        .await
        .unwrap();
    assert_eq!(fx.read_str(&a, "C:\\Users\\Public\\g").await.unwrap(), "1");
    // Drive roots cannot be removed or renamed.
    assert_eq!(fx.vfs.rmdir(&a, &cwd, "C:\\").await, Err(VfsError::Busy));
    assert_eq!(
        fx.vfs.rename(&a, &cwd, "C:\\", "C:\\x", replace).await,
        Err(VfsError::Busy)
    );
    // Paths longer than the Windows limit cannot be created.
    let deep = format!("C:\\Users\\Public\\{}", "a".repeat(250));
    assert_eq!(
        fx.vfs.mkdir(&a, &cwd, &deep, None).await,
        Err(VfsError::PathTooLong)
    );
    // Hidden/system attributes survive and stat reports them.
    let s = fx
        .vfs
        .stat(&a, &cwd, "C:\\Documents and Settings", false)
        .await
        .unwrap();
    assert_eq!(s.file_type, FileType::Symlink);
    assert_eq!(
        s.meta.attributes.0 & (attr::HIDDEN | attr::SYSTEM),
        attr::HIDDEN | attr::SYSTEM
    );
}

#[tokio::test]
async fn windows_times_round_trip_through_filetime() {
    let fx = Fx::windows(WorldMode::Private);
    let a = actor("a");
    let cwd = fx.cwd();
    let ft = 133_000_000_000_000_000u64;
    let t = Timestamp::from_filetime(ft);
    fx.vfs
        .set_times(
            &a,
            &cwd,
            "C:\\Windows\\win.ini",
            SetTimes {
                btime: Some(t),
                mtime: Some(t),
                atime: None,
            },
            true,
        )
        .await
        .unwrap();
    let s = fx
        .vfs
        .stat(&a, &cwd, "C:\\Windows\\win.ini", true)
        .await
        .unwrap();
    assert_eq!(s.meta.btime.to_filetime(), Some(ft));
    assert_eq!(s.meta.mtime, t);
}

#[tokio::test]
async fn directory_operations_on_files_report_not_a_directory() {
    let fx = Fx::windows(WorldMode::Private);
    let a = actor("a");
    let cwd = fx.cwd();
    assert_eq!(
        fx.vfs.list(&a, &cwd, "C:\\boot.ini").await,
        Err(VfsError::NotADirectory)
    );
    assert_eq!(
        fx.vfs.chdir(&a, &cwd, "C:\\boot.ini").await,
        Err(VfsError::NotADirectory)
    );
    assert_eq!(
        fx.vfs.rmdir(&a, &cwd, "C:\\Windows\\win.ini").await,
        Err(VfsError::NotADirectory)
    );
    // An intermediate file component is "path not found".
    assert_eq!(
        fx.vfs.list(&a, &cwd, "C:\\boot.ini\\x").await,
        Err(VfsError::ParentNotFound)
    );
}
