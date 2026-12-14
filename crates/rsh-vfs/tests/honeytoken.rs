//! Honeytoken hooks: read notifications with byte ranges, and per-actor minting.

mod common;

use std::sync::atomic::Ordering;

use common::*;
use rsh_vfs::*;

fn reads(obs: &CollectingObserver) -> Vec<(String, String, String, u64, u64)> {
    obs.events()
        .into_iter()
        .filter_map(|e| match e.kind {
            VfsEventKind::HoneytokenRead {
                token_id,
                path,
                offset,
                len,
                ..
            } => Some((e.actor, token_id, path, offset, len)),
            _ => None,
        })
        .collect()
}

fn mints(obs: &CollectingObserver) -> Vec<(String, String, Vec<MintedToken>)> {
    obs.events()
        .into_iter()
        .filter_map(|e| match e.kind {
            VfsEventKind::HoneytokenMinted { tokens, .. } => Some((e.actor, e.world, tokens)),
            _ => None,
        })
        .collect()
}

#[tokio::test]
async fn reading_a_flagged_file_reports_actor_path_and_range() {
    let fx = Fx::unix(WorldMode::Private);
    let a = actor("a");
    let cwd = fx.cwd();
    let full = fx.read_all(&a, "/etc/shadow").await.unwrap();
    fx.vfs.read(&a, &cwd, "/etc/shadow", 5, 10).await.unwrap();
    fx.vfs
        .read(&a, &cwd, "/etc/shadow", 10_000, 10)
        .await
        .unwrap();
    fx.read_all(&a, "/etc/passwd").await.unwrap();
    let r = reads(&fx.obs);
    assert_eq!(r.len(), 3);
    assert_eq!(
        r[0],
        (
            "a".into(),
            "ht-shadow".into(),
            "/etc/shadow".into(),
            0,
            full.len() as u64
        )
    );
    assert_eq!(
        r[1],
        ("a".into(), "ht-shadow".into(), "/etc/shadow".into(), 5, 10)
    );
    assert_eq!(r[2].3, full.len() as u64);
    assert_eq!(r[2].4, 0);
    // Reached through a traversal and a link, it is still the honeytoken.
    fx.vfs
        .symlink(&a, &cwd, "../../etc/shadow", "/tmp/s")
        .await
        .unwrap();
    fx.read_all(&a, "/var/www/html/../../../tmp/s")
        .await
        .unwrap();
    assert_eq!(reads(&fx.obs).len(), 4);
    assert_eq!(reads(&fx.obs)[3].2, "/etc/shadow");
}

#[tokio::test]
async fn renamed_honeytoken_still_reports_and_modified_one_stops() {
    let fx = Fx::unix(WorldMode::Private);
    let a = actor("a");
    let cwd = fx.cwd();
    fx.vfs
        .rename(
            &a,
            &cwd,
            "/etc/shadow",
            "/tmp/loot",
            RenameOptions::default(),
        )
        .await
        .unwrap();
    fx.read_all(&a, "/tmp/loot").await.unwrap();
    assert_eq!(
        reads(&fx.obs).last().map(|r| r.2.clone()),
        Some("/tmp/loot".into())
    );
    fx.vfs
        .append(&a, &cwd, "/tmp/loot", b"x", false)
        .await
        .unwrap();
    let n = reads(&fx.obs).len();
    fx.read_all(&a, "/tmp/loot").await.unwrap();
    assert_eq!(
        reads(&fx.obs).len(),
        n,
        "actor-owned content is not the planted secret"
    );
}

#[tokio::test]
async fn generated_content_is_minted_per_actor_and_stable() {
    let fx = Fx::unix(WorldMode::Private);
    let (a, b) = (actor("a"), actor("b"));
    let cwd = fx.cwd();
    // stat mints (size must be exact) but is not a read.
    let st = fx
        .vfs
        .stat(&a, &cwd, "/var/www/html/wp-config.php", true)
        .await
        .unwrap();
    assert!(reads(&fx.obs).is_empty());
    assert_eq!(mints(&fx.obs).len(), 1);
    let ca = fx
        .read_str(&a, "/var/www/html/wp-config.php")
        .await
        .unwrap();
    assert_eq!(ca.len() as u64, st.size);
    assert_eq!(
        fx.read_str(&a, "/var/www/html/wp-config.php")
            .await
            .unwrap(),
        ca
    );
    let cb = fx
        .read_str(&b, "/var/www/html/wp-config.php")
        .await
        .unwrap();
    assert_ne!(ca, cb, "each actor gets its own secret");
    assert_eq!(fx.provider.calls.load(Ordering::SeqCst), 2);
    let m = mints(&fx.obs);
    assert_eq!(m.len(), 2);
    assert_eq!(m[0].0, "a");
    assert_eq!(m[0].1, "actor:a");
    assert!(ca.contains(&m[0].2[0].value));
    assert!(cb.contains(&m[1].2[0].value));
    assert_eq!(m[0].2[0].token_id, "ht-wpconfig");
    // Reads report the flag of the generated file.
    let r = reads(&fx.obs);
    assert_eq!(r.iter().filter(|x| x.0 == "a").count(), 2);
    assert!(r.iter().all(|x| x.1 == "ht-wpconfig"));
    // A listing also mints for a world that has not seen the file yet.
    let entries = fx
        .vfs
        .list(&actor("c"), &cwd, "/var/www/html")
        .await
        .unwrap();
    let wp = entries.iter().find(|e| e.name == "wp-config.php").unwrap();
    assert!(wp.stat.size > 0);
    assert_eq!(mints(&fx.obs).len(), 3);
}

#[tokio::test]
async fn shared_world_mints_once() {
    let fx = Fx::unix(WorldMode::Shared);
    let ca = fx
        .read_str(&actor("a"), "/var/www/html/wp-config.php")
        .await
        .unwrap();
    let cb = fx
        .read_str(&actor("b"), "/var/www/html/wp-config.php")
        .await
        .unwrap();
    assert_eq!(ca, cb);
    assert_eq!(fx.provider.calls.load(Ordering::SeqCst), 1);
    let r = reads(&fx.obs);
    assert_eq!(
        r.iter().map(|x| x.0.as_str()).collect::<Vec<_>>(),
        vec!["a", "b"]
    );
}

#[tokio::test]
async fn windows_honeytoken_through_stream_suffix() {
    let fx = Fx::windows(WorldMode::Private);
    let a = actor("a");
    fx.read_all(&a, "C:\\inetpub\\wwwroot\\WEB.CONFIG::$DATA")
        .await
        .unwrap();
    let r = reads(&fx.obs);
    assert_eq!(r.len(), 1);
    assert_eq!(r[0].1, "ht-webconfig");
    assert_eq!(r[0].2, "C:\\inetpub\\wwwroot\\web.config");
}

#[test]
fn unregistered_provider_is_a_build_error() {
    let base =
        std::sync::Arc::new(BaseTree::from_manifest(Manifest::from_yaml(UNIX).unwrap()).unwrap());
    assert_eq!(
        base.referenced_providers().into_iter().collect::<Vec<_>>(),
        vec!["wp-config".to_owned()]
    );
    let err = Vfs::builder(
        base,
        config("x", WorldMode::Private),
        std::sync::Arc::new(rsh_base::TestEnv::default()),
    )
    .build();
    assert!(matches!(err, Err(BuildError::UnknownProvider(p)) if p == "wp-config"));
}

#[tokio::test]
async fn base_blobs_can_be_verified() {
    let fx = Fx::unix(WorldMode::Private);
    let base = BaseTree::from_manifest(Manifest::from_yaml(UNIX).unwrap()).unwrap();
    assert!(base.verify_blobs(fx.blobs.as_ref()).await.is_empty());
    let empty = MemoryBlobStore::new(0);
    let problems = base.verify_blobs(&empty).await;
    assert_eq!(
        problems,
        vec![(
            "/var/backups/wordpress.sql".to_owned(),
            BlobProblem::Missing
        )]
    );
    // A corrupt blob is an I/O error at read time, never wrong content.
    fx.blobs
        .corrupt(&Sha256::digest(BLOB), bytes::Bytes::from_static(b"evil"));
    assert_eq!(
        fx.read_all(&actor("a"), "/var/backups/wordpress.sql").await,
        Err(VfsError::Io)
    );
}
