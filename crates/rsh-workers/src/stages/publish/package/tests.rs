#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::fs;

use rsh_base::SystemEnv;
use rsh_publish::package::{PackageVerifier, read_signature, verify_signed_package};
use rsh_publish::sink::file::FileSink;
use rsh_publish::sink::{DeliveryItem, ItemKind};
use serde_json::json;
use sha2::Digest as _;

use super::*;

const SEED: &str = "1111111111111111111111111111111111111111111111111111111111111111";

fn file_config(dir: &Path) -> FileConfig {
    FileConfig {
        name: "airgap".into(),
        directory: dir.to_owned(),
        prefix: "exp".into(),
        format: FileFormat::JsonLines,
        fsync: true,
    }
}

fn package_config(key: &Path, max_file_bytes: u64) -> PackageConfig {
    PackageConfig {
        signing_key_file: key.to_owned(),
        key_id: "unit:1".into(),
        created_by: default_created_by(),
        max_file_bytes,
    }
}

struct Set {
    dir: tempfile::TempDir,
    plain: Arc<dyn Sink>,
    sink: PackagedFileSink,
    public_key: [u8; 32],
}

fn set(max_file_bytes: u64) -> Set {
    let dir = tempfile::tempdir().unwrap();
    let key = dir.path().join("key");
    fs::write(&key, format!("{SEED}\n")).unwrap();
    let cfg = package_config(&key, max_file_bytes);
    let signer = cfg.load_signer().unwrap();
    let public_key = signer.public_key();
    let file = file_config(dir.path());
    let plain: Arc<dyn Sink> = Arc::new(FileSink::new(file.clone()).unwrap());
    let sink = PackagedFileSink::new(
        plain.clone(),
        &file,
        &cfg,
        signer,
        Arc::new(SystemEnv::new()),
    )
    .unwrap();
    Set {
        dir,
        plain,
        sink,
        public_key,
    }
}

fn item(id: &str, value: &str) -> DeliveryItem {
    DeliveryItem {
        id: id.into(),
        kind: ItemKind::Feed,
        severity: None,
        body: json!({ "value": value }),
    }
}

fn batch(id: &str) -> Batch {
    Batch {
        id: id.into(),
        destination: "airgap".into(),
        attempt: 1,
        items: vec![item("pub-1", "198.18.0.1")],
    }
}

fn names(dir: &Path) -> Vec<String> {
    let mut v: Vec<String> = fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .filter(|n| n != "key")
        .collect();
    v.sort();
    v
}

#[tokio::test]
async fn the_package_is_signed_and_holds_the_export() {
    let s = set(default_max_file_bytes());
    s.sink.deliver(&batch("bt-aa")).await.unwrap();
    assert_eq!(
        names(s.dir.path()),
        vec!["exp-bt-aa.jsonl", "exp-bt-aa.package.tar"]
    );
    let export = fs::read(s.dir.path().join("exp-bt-aa.jsonl")).unwrap();
    let tar = fs::read(s.dir.path().join("exp-bt-aa.package.tar")).unwrap();
    let trusted = PackageVerifier::new()
        .with_key("unit:1", &s.public_key)
        .unwrap();
    let (manifest, signature) = verify_signed_package(&tar, &trusted).unwrap();
    assert_eq!(signature.key_id, "unit:1");
    let entry = manifest
        .files
        .iter()
        .find(|f| f.name == "exp-bt-aa.jsonl")
        .expect("the export is listed");
    assert_eq!(entry.sha256, hex::encode(sha2::Sha256::digest(&export)));
    assert!(read_signature(&tar).unwrap().is_some());

    // Another key, or any change of the exported bytes, is refused.
    let other = PackageSigner::from_seed(&[2u8; 32], "unit:1")
        .map(|k| k.public_key())
        .unwrap();
    let wrong = PackageVerifier::new().with_key("unit:1", &other).unwrap();
    assert!(verify_signed_package(&tar, &wrong).is_err());
    let mut bad = tar.clone();
    let at = bad
        .windows(export.len())
        .position(|w| w == export.as_slice())
        .expect("the export is stored as it is");
    bad[at] ^= 1;
    assert!(verify_signed_package(&bad, &trusted).is_err());
}

#[tokio::test]
async fn a_retried_batch_keeps_its_package() {
    let s = set(default_max_file_bytes());
    s.sink.deliver(&batch("bt-bb")).await.unwrap();
    let path = s.dir.path().join("exp-bt-bb.package.tar");
    let first = fs::read(&path).unwrap();
    // A rebuilt package would carry a later time.
    tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    s.sink.deliver(&batch("bt-bb")).await.unwrap();
    assert_eq!(fs::read(&path).unwrap(), first);
}

#[tokio::test]
async fn a_crash_or_failure_after_the_export_is_completed_by_the_retry() {
    let s = set(default_max_file_bytes());
    // The export was written and the process stopped before the package.
    s.plain.deliver(&batch("bt-cc")).await.unwrap();
    let export = fs::read(s.dir.path().join("exp-bt-cc.jsonl")).unwrap();
    // What it left half written is replaced, never taken for a package.
    let tmp = s.dir.path().join(".exp-bt-cc.package.tar.tmp");
    fs::write(&tmp, b"half").unwrap();
    s.sink.deliver(&batch("bt-cc")).await.unwrap();
    assert_eq!(
        names(s.dir.path()),
        vec!["exp-bt-cc.jsonl", "exp-bt-cc.package.tar"]
    );
    assert_eq!(
        fs::read(s.dir.path().join("exp-bt-cc.jsonl")).unwrap(),
        export
    );

    // A package that cannot be written fails the delivery, to be retried.
    let blocked = s.dir.path().join(".exp-bt-dd.package.tar.tmp");
    fs::create_dir(&blocked).unwrap();
    let e = s.sink.deliver(&batch("bt-dd")).await.unwrap_err();
    assert!(e.is_retryable(), "{e:?}");
    assert!(!s.dir.path().join("exp-bt-dd.package.tar").exists());
    // No unsigned copy stays behind: the next batch of these items has another id.
    assert!(!s.dir.path().join("exp-bt-dd.jsonl").exists());
    fs::remove_dir(&blocked).unwrap();
    s.sink.deliver(&batch("bt-dd")).await.unwrap();
    assert!(s.dir.path().join("exp-bt-dd.package.tar").is_file());
}

#[tokio::test]
async fn an_item_over_the_limit_or_an_unusable_id_writes_nothing() {
    let s = set(8);
    for id in ["bt-ee", "bt-ef", "../out"] {
        let e = s.sink.deliver(&batch(id)).await.unwrap_err();
        assert!(!e.is_retryable(), "{e:?}");
        assert_eq!(names(s.dir.path()), Vec::<String>::new(), "{id}");
    }
    let e = s.sink.deliver(&batch("bt-eg")).await.unwrap_err();
    assert!(e.detail().contains("max_file_bytes"), "{e:?}");

    // One item too large among others: nothing of the batch is written.
    let s = set(64);
    let mut b = batch("bt-eh");
    b.items.push(item("pub-2", &"x".repeat(100)));
    assert!(!s.sink.deliver(&b).await.unwrap_err().is_retryable());
    assert_eq!(names(s.dir.path()), Vec::<String>::new());
}

#[tokio::test]
async fn an_oversized_export_is_split_into_signed_parts() {
    // Each line is under 64 bytes, five of them are not under 64 together.
    let s = set(64);
    let mut b = batch("bt-ff");
    for n in 2..=5 {
        b.items
            .push(item(&format!("pub-{n}"), &format!("198.18.0.{n}")));
    }
    let receipt = s.sink.deliver(&b).await.unwrap();
    assert_eq!(receipt.items, 5);
    let written = names(s.dir.path());
    let exports: Vec<&String> = written.iter().filter(|n| n.ends_with(".jsonl")).collect();
    assert!(exports.len() > 1, "{written:?}");
    assert_eq!(written.len(), 2 * exports.len(), "{written:?}");
    let trusted = PackageVerifier::new()
        .with_key("unit:1", &s.public_key)
        .unwrap();
    let mut lines = Vec::new();
    let of = exports.len();
    for n in 1..=of {
        let export = fs::read(s.dir.path().join(format!("exp-bt-ff-{n}of{of}.jsonl"))).unwrap();
        assert!(export.len() <= 64);
        let package = format!("exp-bt-ff-{n}of{of}.package.tar");
        let tar = fs::read(s.dir.path().join(package)).unwrap();
        // Which part of how many is signed.
        let (manifest, _) = verify_signed_package(&tar, &trusted).unwrap();
        assert_eq!(manifest.case_id, format!("exp-bt-ff-{n}of{of}"));
        lines.extend(
            String::from_utf8(export)
                .unwrap()
                .lines()
                .map(str::to_owned),
        );
    }
    // Every item once, in order.
    let expected: Vec<String> = (1..=5)
        .map(|n| format!("{{\"value\":\"198.18.0.{n}\"}}"))
        .collect();
    assert_eq!(lines, expected);

    // A retry of the batch finds what it wrote.
    let before: Vec<Vec<u8>> = written
        .iter()
        .map(|n| fs::read(s.dir.path().join(n)).unwrap())
        .collect();
    s.sink.deliver(&b).await.unwrap();
    assert_eq!(names(s.dir.path()), written);
    let after: Vec<Vec<u8>> = written
        .iter()
        .map(|n| fs::read(s.dir.path().join(n)).unwrap())
        .collect();
    assert_eq!(before, after);
}

#[test]
fn key_files_are_read_bounded_and_never_quoted() {
    let dir = tempfile::tempdir().unwrap();
    let key = dir.path().join("key");
    for good in [
        SEED.to_owned(),
        format!("  {SEED}\r\n"),
        "ERERERERERERERERERERERERERERERERERERERERERE=\n".to_owned(),
    ] {
        fs::write(&key, good).unwrap();
        let signer = load_signer(&key, "unit:1").unwrap();
        let same = PackageSigner::from_seed(&[0x11; 32], "unit:1").unwrap();
        assert_eq!(signer.public_key(), same.public_key());
    }
    let secret = "not-a-key-but-secret";
    fs::write(&key, secret).unwrap();
    let e = load_signer(&key, "unit:1").unwrap_err();
    assert!(!e.contains(secret), "{e}");
    assert!(e.contains("signing_key_file"), "{e}");
    fs::write(&key, "a".repeat(5000)).unwrap();
    assert!(load_signer(&key, "unit:1").is_err());
    assert!(load_signer(dir.path(), "unit:1").is_err());
    assert!(load_signer(&dir.path().join("missing"), "unit:1").is_err());
    fs::write(&key, SEED).unwrap();
    assert!(load_signer(&key, "bad id").is_err());

    let mut cfg = package_config(&key, 0);
    assert!(cfg.validate().is_err());
    cfg.max_file_bytes = 1 << 31;
    assert!(cfg.validate().is_err());
    cfg.max_file_bytes = 1;
    assert!(cfg.validate().is_ok());
    cfg.created_by = "a\nb".into();
    assert!(cfg.validate().is_err());
}
