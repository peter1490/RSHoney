//! Sizes set on a running pool and kept across restarts (`PoolConfig::state_file`).

mod common;

use std::path::Path;
use std::sync::Arc;

use common::*;
use rsh_base::TestEnv;
use rsh_twin::{
    ContainmentProbe, KindSize, MemoryDriver, PoolConfig, RecordingObserver, StaticProbe,
    TwinError, TwinPool,
};

fn config(state_file: &Path, warm: usize, max: usize) -> PoolConfig {
    PoolConfig {
        state_file: Some(state_file.to_owned()),
        ..pool_config(vec![kind_config("web", warm, max)], 16)
    }
}

fn size(warm: usize, max_twins: usize) -> KindSize {
    KindSize { warm, max_twins }
}

fn build(config: PoolConfig) -> Result<TwinPool, TwinError> {
    TwinPool::new(
        config,
        Arc::new(MemoryDriver::new()),
        Arc::new(TestEnv::default()),
        Arc::new(RecordingObserver::default()),
        vec![Arc::new(StaticProbe::healthy("c")) as Arc<dyn ContainmentProbe>],
    )
}

fn size_at_start(config: PoolConfig) -> KindSize {
    build(config)
        .expect("pool")
        .kind_size(&kind("web"))
        .expect("web")
}

#[tokio::test]
async fn a_resize_survives_a_restart() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("sizes.json");
    let pool = build(config(&file, 2, 4)).unwrap();
    assert_eq!(pool.kind_size(&kind("web")), Some(size(2, 4)));
    pool.maintain().await;
    pool.resize(&kind("web"), size(0, 1)).await.unwrap();
    drop(pool);
    let pool = build(config(&file, 2, 4)).unwrap();
    assert_eq!(pool.kind_size(&kind("web")), Some(size(0, 1)));
    assert_eq!(
        pool.maintain().await.created,
        0,
        "nothing above the stored size"
    );
    pool.resize(&kind("web"), size(3, 8)).await.unwrap();
    drop(pool);
    assert_eq!(size_at_start(config(&file, 2, 4)), size(3, 8));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = std::fs::metadata(&file).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
    }
}

#[tokio::test]
async fn a_changed_configuration_is_never_exceeded() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("sizes.json");
    let pool = build(config(&file, 2, 4)).unwrap();
    pool.resize(&kind("web"), size(3, 8)).await.unwrap();
    drop(pool);
    // Lowered in the configuration: it wins over the larger stored size.
    assert_eq!(size_at_start(config(&file, 1, 2)), size(1, 2));
    // Raised in the configuration: the stored size is not exceeded either.
    assert_eq!(size_at_start(config(&file, 9, 12)), size(3, 8));
    // Back to what it was at the resize: the resize holds.
    assert_eq!(size_at_start(config(&file, 2, 4)), size(3, 8));
}

#[tokio::test]
async fn a_damaged_or_missing_place_keeps_the_pool_from_being_built() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("sizes.json");
    for damaged in [
        "",
        "{",
        r#"{"version":2,"kinds":{}}"#,
        r#"{"version":1,"kinds":{},"extra":1}"#,
        r#"{"version":1,"kinds":{"web":{"size":{"warm":5,"max_twins":1},"configured":{"warm":1,"max_twins":1}}}}"#,
        r#"{"version":1,"kinds":{"Not A Kind":{"size":{"warm":1,"max_twins":1},"configured":{"warm":1,"max_twins":1}}}}"#,
    ] {
        std::fs::write(&file, damaged).unwrap();
        let error = build(config(&file, 2, 4)).expect_err(damaged);
        assert!(error.to_string().contains("state_file"), "{error}");
        // The damaged file is left as it is, for someone to look at.
        assert_eq!(std::fs::read_to_string(&file).unwrap(), damaged);
    }
    std::fs::write(&file, vec![b' '; 70_000]).unwrap();
    assert!(build(config(&file, 2, 4)).is_err());
    // A directory in its place, a directory that does not exist, a dangling link.
    assert!(build(config(dir.path(), 2, 4)).is_err());
    assert!(build(config(&dir.path().join("no/sizes.json"), 2, 4)).is_err());
    #[cfg(unix)]
    {
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(dir.path().join("gone"), &link).unwrap();
        assert!(build(config(&link, 2, 4)).is_err());
    }
}

#[tokio::test]
async fn when_the_size_cannot_be_saved_the_pool_only_shrinks() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("sizes.json");
    let pool = build(config(&file, 2, 4)).unwrap();
    pool.maintain().await;
    // The file can no longer be replaced: a directory stands in its place.
    std::fs::remove_file(&file).unwrap();
    std::fs::create_dir(&file).unwrap();

    let error = pool.resize(&kind("web"), size(3, 4)).await.unwrap_err();
    assert!(error.to_string().contains("not changed"), "{error}");
    assert_eq!(pool.kind_size(&kind("web")), Some(size(2, 4)));
    let error = pool.resize(&kind("web"), size(2, 5)).await.unwrap_err();
    assert!(error.to_string().contains("not changed"), "{error}");

    let error = pool.resize(&kind("web"), size(0, 1)).await.unwrap_err();
    assert!(error.to_string().contains("not saved"), "{error}");
    assert_eq!(pool.kind_size(&kind("web")), Some(size(0, 1)));
    assert_eq!(pool.metrics().kinds[&kind("web")].warm, 0, "drained");
    // Once it can be saved again, nothing of the refused sizes is in it.
    std::fs::remove_dir(&file).unwrap();
    pool.resize(&kind("web"), size(0, 1)).await.unwrap();
    drop(pool);
    assert_eq!(size_at_start(config(&file, 2, 4)), size(0, 1));
}

#[tokio::test]
async fn without_a_state_file_a_resize_lasts_until_the_restart() {
    let cfg = pool_config(vec![kind_config("web", 2, 4)], 16);
    let pool = build(cfg.clone()).unwrap();
    pool.resize(&kind("web"), size(0, 1)).await.unwrap();
    drop(pool);
    assert_eq!(size_at_start(cfg), size(2, 4));
}
