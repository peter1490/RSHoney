//! Manifest seal, tamper detection, per-decoy chain and artifact verification.

mod common;

use std::sync::Arc;

use bytes::Bytes;
use common::*;
use rsh_base::{ConnInfo, TestEnv};
use rsh_recorder::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

async fn one_session(rec: &Recorder, session_id: &str, decoy: &str) -> FinishedSession {
    let mut conn = ConnInfo::for_test();
    conn.session_id = session_id.into();
    conn.decoy_id = decoy.into();
    let s = rec.start_session(conn);
    let (mut a, b) = tokio::io::duplex(256);
    let mut io = s.wrap_connection(b);
    a.write_all(session_id.as_bytes()).await.unwrap();
    let mut buf = vec![0u8; session_id.len()];
    io.read_exact(&mut buf).await.unwrap();
    s.store_body(BodyMeta::new(BodyRole::Request), session_id.as_bytes())
        .await
        .unwrap();
    drop(io);
    s.finish().await.unwrap()
}

#[tokio::test]
async fn seal_verifies_and_any_change_breaks_it() {
    let (rec, _sink, _obs, _env) = recorder();
    let done = one_session(&rec, "ses_a", "dcy_1").await;
    let trusted = [rec.trusted_key()];
    let m = verify_manifest_json(&done.manifest_json, &trusted).unwrap();
    verify_manifest(&m, &trusted).unwrap();
    assert_eq!(manifest_sha256(&m).unwrap(), done.manifest_sha256);
    assert_eq!(to_canonical_json(&m).unwrap(), done.manifest_json.to_vec());

    // Pretty-printed (non-canonical) JSON of the same content still verifies.
    let v: serde_json::Value = serde_json::from_slice(&done.manifest_json).unwrap();
    let pretty = serde_json::to_vec_pretty(&v).unwrap();
    assert!(verify_manifest_json(&pretty, &trusted).is_ok());

    // Changing a value.
    let tampered = String::from_utf8(done.manifest_json.to_vec())
        .unwrap()
        .replace("ses_a", "ses_b");
    assert!(matches!(
        verify_manifest_json(tampered.as_bytes(), &trusted),
        Err(VerifyError::BadSignature)
    ));
    // Changing an artifact digest.
    let mut v2 = v.clone();
    v2["artifacts"][0]["sha256"] = serde_json::Value::String("00".repeat(32));
    assert!(matches!(
        verify_manifest_json(&serde_json::to_vec(&v2).unwrap(), &trusted),
        Err(VerifyError::BadSignature)
    ));
    // Adding a field.
    let mut v3 = v.clone();
    v3["note"] = serde_json::Value::String("added later".into());
    assert!(matches!(
        verify_manifest_json(&serde_json::to_vec(&v3).unwrap(), &trusted),
        Err(VerifyError::BadSignature)
    ));
    // Removing the seal.
    let mut v4 = v.clone();
    v4["seal"] = serde_json::Value::Null;
    assert!(matches!(
        verify_manifest_json(&serde_json::to_vec(&v4).unwrap(), &trusted),
        Err(VerifyError::MissingSeal)
    ));
    // Re-signing with another key is detected: that key is not trusted.
    let mut forged = m.clone();
    forged.session_id = "ses_forged".into();
    ManifestSigner::from_seed([9u8; 32], "test-key")
        .seal(&mut forged)
        .unwrap();
    assert!(matches!(
        verify_manifest(&forged, &trusted),
        Err(VerifyError::UntrustedKey(_))
    ));
    // Unknown key id.
    let other = [ManifestSigner::from_seed([7u8; 32], "other-id").trusted_key()];
    assert!(matches!(
        verify_manifest_json(&done.manifest_json, &other),
        Err(VerifyError::UntrustedKey(_))
    ));
    // Garbage in, error out (no panic).
    assert!(verify_manifest_json(b"not json", &trusted).is_err());
    assert!(verify_manifest_json(b"[1,2]", &trusted).is_err());
    assert!(verify_manifest_json(b"{\"seal\":{\"algorithm\":\"rsa\"}}", &trusted).is_err());
}

#[tokio::test]
async fn chain_links_manifests_and_detects_deletion() {
    let (rec, sink, _obs, _env) = recorder();
    let mut ms = Vec::new();
    for i in 0..4 {
        ms.push(one_session(&rec, &format!("ses_{i}"), "dcy_chain").await);
    }
    // A different decoy has its own chain.
    let other = one_session(&rec, "ses_x", "dcy_other").await;
    assert_eq!(other.manifest.chain.sequence, 0);

    let manifests: Vec<SessionManifest> = ms.iter().map(|d| d.manifest.clone()).collect();
    for (i, m) in manifests.iter().enumerate() {
        assert_eq!(m.chain.sequence, i as u64);
    }
    assert_eq!(manifests[0].chain.prev_manifest_sha256, None);
    assert_eq!(
        manifests[2].chain.prev_manifest_sha256,
        Some(ms[1].manifest_sha256)
    );
    let head = verify_chain(&manifests, None).unwrap().unwrap();
    assert_eq!(head.sequence, 3);
    assert_eq!(head.manifest_sha256, ms[3].manifest_sha256);
    assert_eq!(rec.chain().head("dcy_chain"), Some(head.clone()));
    assert_eq!(rec.chain_heads().len(), 2);

    // Deleting a manifest in the middle.
    let mut gap = manifests.clone();
    gap.remove(1);
    assert_eq!(
        verify_chain(&gap, None),
        Err(ChainError::SequenceGap {
            expected: 1,
            found: 2
        })
    );
    // Deleting the first one.
    assert_eq!(
        verify_chain(&manifests[1..], None),
        Err(ChainError::MissingAnchor { sequence: 1 })
    );
    // A segment verifies from an anchor.
    let anchor = verify_chain(&manifests[..2], None).unwrap().unwrap();
    assert_eq!(
        verify_chain(&manifests[2..], Some(&anchor)).unwrap(),
        Some(head.clone())
    );
    // Replacing a manifest by another one with the right sequence number.
    let mut swapped = manifests.clone();
    swapped[2].session_id = "ses_replaced".into();
    assert_eq!(
        verify_chain(&swapped, None),
        Err(ChainError::PrevHashMismatch { sequence: 3 })
    );
    // Reordering.
    let mut reordered = manifests.clone();
    reordered.swap(1, 2);
    assert!(verify_chain(&reordered, None).is_err());
    // Mixing decoys.
    let mut mixed = manifests.clone();
    mixed.push(other.manifest.clone());
    assert!(matches!(
        verify_chain(&mixed, None),
        Err(ChainError::DecoyMismatch { .. })
    ));
    // Tail deletion is caught against the checkpointed head.
    let truncated_head = verify_chain(&manifests[..3], None).unwrap();
    assert_ne!(truncated_head, Some(head));

    // Artifact tampering and deletion.
    let m = &manifests[0];
    let body = m.artifacts.iter().find(|a| a.name == "body-0001").unwrap();
    let wire = m
        .artifacts
        .iter()
        .find(|a| a.name == "wire.pcapng")
        .unwrap();
    sink.tamper(&body.sha256, Bytes::from_static(b"changed"));
    sink.remove(&wire.sha256);
    let checks = verify_artifacts(m, &sink).await.unwrap();
    let status = |n: &str| checks.iter().find(|c| c.name == n).unwrap().status.clone();
    assert!(matches!(
        status("body-0001"),
        ArtifactStatus::Altered { size: 7, .. }
    ));
    assert_eq!(status("wire.pcapng"), ArtifactStatus::Missing);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_finishes_keep_the_chain_contiguous() {
    let (rec, _sink, _obs, _env) = recorder();
    let mut tasks = Vec::new();
    for i in 0..12 {
        let rec = rec.clone();
        tasks.push(tokio::spawn(async move {
            one_session(&rec, &format!("ses_{i}"), "dcy_busy").await
        }));
    }
    let mut ms = Vec::new();
    for t in tasks {
        ms.push(t.await.unwrap().manifest);
    }
    ms.sort_by_key(|m| m.chain.sequence);
    let head = verify_chain(&ms, None).unwrap().unwrap();
    assert_eq!(head.sequence, 11);
    let trusted = [rec.trusted_key()];
    assert!(ms.iter().all(|m| verify_manifest(m, &trusted).is_ok()));
}

#[tokio::test]
async fn chain_resumes_from_checkpointed_heads() {
    let (rec, _sink, _obs, _env) = recorder();
    let first = one_session(&rec, "ses_1", "dcy_r").await;
    let heads = rec.chain_heads();
    // A new recorder (restart) resumes the chain.
    let sink = MemorySink::new();
    let rec2 = Recorder::with_chain(
        RecorderConfig::default(),
        Arc::new(sink),
        Arc::new(NullObserver),
        Arc::new(TestEnv::default()),
        ManifestSigner::from_seed([7u8; 32], "test-key"),
        ManifestChain::with_heads(heads),
    );
    let second = one_session(&rec2, "ses_2", "dcy_r").await;
    assert_eq!(second.manifest.chain.sequence, 1);
    let head = verify_chain(&[first.manifest, second.manifest], None).unwrap();
    assert_eq!(head.map(|h| h.sequence), Some(1));
}
