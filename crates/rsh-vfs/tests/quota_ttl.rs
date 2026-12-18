//! Quotas (with the configured error kinds) and overlay expiry, driven by `TestEnv`.

mod common;

use std::time::Duration;

use common::*;
use rsh_vfs::*;

fn small_quota(mode: WorldMode) -> VfsConfig {
    let mut c = config("fs-q", mode);
    c.quota = QuotaConfig {
        max_bytes: 100,
        max_files: 3,
        max_file_size: 60,
        max_nodes: 20,
        bytes_error: QuotaError::NoSpace,
        files_error: QuotaError::QuotaExceeded,
        file_size_error: QuotaError::FileTooLarge,
    };
    c
}

#[tokio::test]
async fn quotas_report_the_configured_errors_and_change_nothing() {
    let fx = Fx::with(UNIX, small_quota(WorldMode::Private));
    let a = actor("a");
    let cwd = fx.cwd();
    assert_eq!(
        fx.vfs.write_file(&a, &cwd, "/tmp/big", &[0u8; 61]).await,
        Err(VfsError::FileTooLarge)
    );
    assert_eq!(
        fx.vfs.stat(&a, &cwd, "/tmp/big", true).await,
        Err(VfsError::NotFound)
    );
    fx.vfs
        .write_file(&a, &cwd, "/tmp/a", &[1u8; 50])
        .await
        .unwrap();
    fx.vfs
        .write_file(&a, &cwd, "/tmp/b", &[2u8; 40])
        .await
        .unwrap();
    // 50 + 40 + 20 > 100.
    assert_eq!(
        fx.vfs.write_file(&a, &cwd, "/tmp/c", &[3u8; 20]).await,
        Err(VfsError::NoSpace)
    );
    assert_eq!(
        fx.vfs.append(&a, &cwd, "/tmp/b", &[0u8; 11], false).await,
        Err(VfsError::NoSpace)
    );
    assert_eq!(fx.read_all(&a, "/tmp/b").await.unwrap().len(), 40);
    fx.vfs
        .write_file(&a, &cwd, "/tmp/c", &[3u8; 10])
        .await
        .unwrap();
    // Fourth file.
    assert_eq!(
        fx.vfs.write_file(&a, &cwd, "/tmp/d", b"").await,
        Err(VfsError::QuotaExceeded)
    );
    // Modifying a base file counts as a file too.
    assert_eq!(
        fx.vfs.truncate(&a, &cwd, "/etc/hostname", 0).await,
        Err(VfsError::QuotaExceeded)
    );
    // Freeing space makes room again.
    fx.vfs.unlink(&a, &cwd, "/tmp/a").await.unwrap();
    fx.vfs
        .append(&a, &cwd, "/etc/hostname", b"x", false)
        .await
        .unwrap();
    let u = fx.vfs.usage(&a).await.unwrap();
    assert_eq!((u.files, u.bytes), (3, 40 + 10 + 7));
    // Huge offsets and lengths are refused before any allocation.
    assert_eq!(
        fx.vfs
            .write(&a, &cwd, "/tmp/b", u64::MAX - 1, b"xy", false)
            .await,
        Err(VfsError::FileTooLarge)
    );
    assert_eq!(
        fx.vfs.write(&a, &cwd, "/tmp/b", 1 << 40, b"x", false).await,
        Err(VfsError::FileTooLarge)
    );
    assert_eq!(
        fx.vfs.truncate(&a, &cwd, "/tmp/b", u64::MAX).await,
        Err(VfsError::FileTooLarge)
    );
    assert_eq!(
        fx.vfs
            .write(&a, &cwd, "/tmp/new", 1 << 40, b"x", true)
            .await,
        Err(VfsError::FileTooLarge)
    );
    fx.vfs.check_invariants(&a).await.unwrap();
    // Another actor has its own budget.
    fx.vfs
        .write_file(&actor("b"), &cwd, "/tmp/a", &[1u8; 50])
        .await
        .unwrap();
}

#[tokio::test]
async fn node_quota_bounds_directories_and_links() {
    let fx = Fx::with(UNIX, small_quota(WorldMode::Private));
    let a = actor("a");
    let cwd = fx.cwd();
    let mut made = 0;
    for i in 0..40 {
        match fx.vfs.mkdir(&a, &cwd, &format!("/tmp/d{i}"), None).await {
            Ok(()) => made += 1,
            Err(e) => {
                assert_eq!(e, VfsError::QuotaExceeded);
                break;
            }
        }
    }
    assert!((15..20).contains(&made), "made {made}");
    assert!(fx.vfs.usage(&a).await.unwrap().nodes <= 20);
    // Deletions are always allowed.
    fx.vfs.remove_all(&a, &cwd, "/tmp/d0").await.unwrap();
    fx.vfs.unlink(&a, &cwd, "/etc/passwd").await.unwrap();
    fx.vfs.check_invariants(&a).await.unwrap();
}

#[tokio::test]
async fn shared_world_quota_is_shared() {
    let fx = Fx::with(UNIX, small_quota(WorldMode::Shared));
    let cwd = fx.cwd();
    fx.vfs
        .write_file(&actor("a"), &cwd, "/tmp/a", &[1u8; 60])
        .await
        .unwrap();
    assert_eq!(
        fx.vfs
            .write_file(&actor("b"), &cwd, "/tmp/b", &[1u8; 60])
            .await,
        Err(VfsError::NoSpace)
    );
}

#[tokio::test]
async fn windows_quota_errors_come_from_the_configuration() {
    let mut cfg = config("fs-wq", WorldMode::Private);
    cfg.quota.max_bytes = 10;
    cfg.quota.bytes_error = QuotaError::QuotaExceeded;
    let fx = Fx::with(WINDOWS, cfg);
    let a = actor("a");
    assert_eq!(
        fx.vfs
            .write_file(&a, &fx.cwd(), "C:\\Users\\Public\\x.bin", &[0u8; 11])
            .await,
        Err(VfsError::QuotaExceeded)
    );
}

#[tokio::test]
async fn idle_overlays_expire() {
    let mut cfg = config("fs-ttl", WorldMode::Private);
    cfg.ttl = TtlConfig {
        idle_secs: Some(3600),
        max_age_secs: None,
    };
    let fx = Fx::with(UNIX, cfg);
    let a = actor("a");
    let cwd = fx.cwd();
    fx.vfs.write_file(&a, &cwd, "/tmp/x", b"x").await.unwrap();
    fx.env.advance(Duration::from_secs(3000));
    assert!(
        fx.read_all(&a, "/tmp/x").await.is_ok(),
        "activity renews the overlay"
    );
    fx.env.advance(Duration::from_secs(3000));
    assert!(fx.read_all(&a, "/tmp/x").await.is_ok());
    fx.env.advance(Duration::from_secs(3601));
    assert_eq!(fx.read_all(&a, "/tmp/x").await, Err(VfsError::NotFound));
    let ev = fx.obs.events();
    assert!(
        ev.iter()
            .any(|e| matches!(e.kind, VfsEventKind::OverlayExpired { .. }))
    );
    assert!(
        fx.store.raw("fs-ttl", &fx.vfs.world_key(&a)).is_none(),
        "stored copy deleted"
    );
}

#[tokio::test]
async fn max_age_expires_regardless_of_activity_and_sweep_cleans_up() {
    let mut cfg = config("fs-age", WorldMode::Private);
    cfg.ttl = TtlConfig {
        idle_secs: None,
        max_age_secs: Some(86_400),
    };
    let fx = Fx::with(UNIX, cfg);
    let (a, b) = (actor("a"), actor("b"));
    let cwd = fx.cwd();
    fx.vfs.write_file(&a, &cwd, "/tmp/x", b"x").await.unwrap();
    fx.vfs.write_file(&b, &cwd, "/tmp/y", b"y").await.unwrap();
    fx.vfs.evict(&b).await.unwrap();
    for _ in 0..23 {
        fx.env.advance(Duration::from_secs(3600));
        assert!(fx.read_all(&a, "/tmp/x").await.is_ok());
    }
    fx.env.advance(Duration::from_secs(3601));
    // One resident overlay (a) and one only in the store (b).
    assert_eq!(fx.vfs.sweep_expired().await, 2);
    assert_eq!(fx.read_all(&a, "/tmp/x").await, Err(VfsError::NotFound));
    assert_eq!(fx.read_all(&b, "/tmp/y").await, Err(VfsError::NotFound));
    assert_eq!(fx.vfs.sweep_expired().await, 0);
}

#[tokio::test]
async fn resident_world_limit_evicts_and_restores() {
    let mut cfg = config("fs-evict", WorldMode::Private);
    cfg.limits.max_resident_worlds = 2;
    let fx = Fx::with(UNIX, cfg);
    let cwd = fx.cwd();
    for i in 0..5 {
        let a = actor(&format!("a{i}"));
        fx.vfs
            .write_file(&a, &cwd, "/tmp/mine", format!("{i}").as_bytes())
            .await
            .unwrap();
        fx.env.advance(Duration::from_secs(1));
    }
    for i in 0..5 {
        let a = actor(&format!("a{i}"));
        assert_eq!(fx.read_str(&a, "/tmp/mine").await.unwrap(), format!("{i}"));
    }
}
