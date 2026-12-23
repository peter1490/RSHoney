//! The retention reader of a stored manifest: what it names, and that it never panics on what
//! it is given.

mod common;

use common::recorder;
use proptest::prelude::*;
use rsh_base::ConnInfo;
use rsh_recorder::*;

async fn finished(session: &str, label: Option<&str>) -> FinishedSession {
    let (rec, _sink, _obs, _env) = recorder();
    let mut conn = ConnInfo::for_test();
    conn.session_id = session.into();
    let s = rec.start_session(conn);
    let mut meta = BodyMeta::new(BodyRole::Upload);
    meta.label = label.map(str::to_owned);
    s.store_body(meta.clone(), b"one").await.unwrap();
    s.store_body(meta, b"two").await.unwrap();
    s.finish().await.unwrap()
}

#[tokio::test]
async fn it_names_the_artifacts_and_nothing_an_attacker_wrote() {
    // A label that looks like a digest is a name, not an object.
    let lie = "ab".repeat(32);
    let done = finished("ses_a", Some(&lie)).await;
    let refs = manifest_refs(&done.manifest_json).unwrap();
    assert_eq!(refs.session_id, "ses_a");
    let mut expected: Vec<Sha256Digest> =
        done.manifest.artifacts.iter().map(|a| a.sha256).collect();
    expected.sort_unstable();
    expected.dedup();
    assert_eq!(refs.objects, expected);
    assert!(!refs.objects.iter().any(|d| d.to_hex() == lie));
    assert!(!refs.objects.contains(&done.manifest_sha256));
}

#[tokio::test]
async fn an_unknown_format_or_field_is_refused() {
    let done = finished("ses_a", None).await;
    let v: serde_json::Value = serde_json::from_slice(&done.manifest_json).unwrap();
    let mut other = v.clone();
    other["format"] = "rshoney.recorder.session-manifest/2".into();
    let mut extra = v.clone();
    extra["streams_on_disk"] = serde_json::json!(["00".repeat(32)]);
    for changed in [other, extra, serde_json::json!({}), serde_json::json!([1])] {
        let bytes = serde_json::to_vec(&changed).unwrap();
        assert!(manifest_refs(&bytes).is_err(), "{changed}");
    }
    assert_eq!(
        manifest_refs(&vec![b' '; MAX_MANIFEST_BYTES + 1]),
        Err(RefsError::TooLarge(MAX_MANIFEST_BYTES + 1))
    );
}

fn base() -> Vec<u8> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime
        .block_on(finished("ses_p", Some("file.bin")))
        .manifest_json
        .to_vec()
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    #[test]
    fn arbitrary_bytes_never_panic(bytes in proptest::collection::vec(any::<u8>(), 0..4096)) {
        let _ = manifest_refs(&bytes);
    }

    /// A real manifest with bytes changed: refused or read, never a panic.
    #[test]
    fn a_damaged_manifest_never_panics(
        edits in proptest::collection::vec((any::<proptest::sample::Index>(), any::<u8>()), 1..16),
        cut in any::<proptest::sample::Index>(),
    ) {
        static BASE: std::sync::OnceLock<Vec<u8>> = std::sync::OnceLock::new();
        let mut bytes = BASE.get_or_init(base).clone();
        for (at, b) in edits {
            let i = at.index(bytes.len());
            bytes[i] = b;
        }
        let _ = manifest_refs(&bytes);
        let n = cut.index(bytes.len());
        bytes.truncate(n);
        let _ = manifest_refs(&bytes);
    }
}
