//! What holds when storage or the checkpoint store fails: a final capture write that fails
//! closed, one recorder per checkpoint file, and a manifest stored while the checkpoint
//! could not be saved.

use std::io::{BufRead, BufReader};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use parking_lot::Mutex;
use rsh_base::{BoxFuture, ConnInfo, Env, TestEnv};
use rsh_recorder::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// Fails the writes (or commits) of the media types named, and passes the rest on.
#[derive(Clone, Default)]
struct FailingSink {
    inner: MemorySink,
    fail: Arc<Mutex<Vec<&'static str>>>,
    /// Media types whose writes fail while listed, in uploads already open too.
    down: Arc<Mutex<Vec<&'static str>>>,
    at_commit: Arc<AtomicBool>,
    /// No upload can be started.
    no_begin: Arc<AtomicBool>,
}

impl FailingSink {
    fn fail(&self, media: &[&'static str]) {
        *self.fail.lock() = media.to_vec();
    }
}

struct FailingUpload {
    inner: Box<dyn ObjectUpload>,
    media: String,
    fails: bool,
    down: Arc<Mutex<Vec<&'static str>>>,
    at_commit: bool,
}

impl FailingUpload {
    fn down(&self) -> bool {
        self.down.lock().iter().any(|m| *m == self.media)
    }
}

fn broken() -> StorageError {
    StorageError::Backend("disk on fire".into())
}

impl ObjectSink for FailingSink {
    fn begin<'a>(
        &'a self,
        media_type: &'a str,
    ) -> BoxFuture<'a, Result<Box<dyn ObjectUpload>, StorageError>> {
        let fails = self.fail.lock().contains(&media_type);
        let at_commit = self.at_commit.load(Ordering::Acquire);
        let no_begin = self.no_begin.load(Ordering::Acquire);
        Box::pin(async move {
            if no_begin {
                return Err(broken());
            }
            Ok(Box::new(FailingUpload {
                inner: self.inner.begin(media_type).await?,
                media: media_type.to_owned(),
                fails,
                down: self.down.clone(),
                at_commit,
            }) as Box<dyn ObjectUpload>)
        })
    }
}

impl ObjectUpload for FailingUpload {
    fn write<'a>(&'a mut self, chunk: &'a [u8]) -> BoxFuture<'a, Result<(), StorageError>> {
        if (self.fails && !self.at_commit) || self.down() {
            return Box::pin(async { Err(broken()) });
        }
        self.inner.write(chunk)
    }

    fn commit(
        self: Box<Self>,
        digest: Sha256Digest,
        size: u64,
    ) -> BoxFuture<'static, Result<sink::CommitOutcome, StorageError>> {
        if self.fails || self.down() {
            return Box::pin(async { Err(broken()) });
        }
        self.inner.commit(digest, size)
    }

    fn abort(self: Box<Self>) -> BoxFuture<'static, ()> {
        self.inner.abort()
    }
}

fn recorder_on(sink: Arc<dyn ObjectSink>, policy: FailurePolicy) -> (Recorder, MemoryObserver) {
    let cfg = RecorderConfig {
        failure_policy: policy,
        ..RecorderConfig::default()
    };
    let obs = MemoryObserver::new(1000);
    let rec = Recorder::new(
        cfg,
        sink,
        Arc::new(obs.clone()),
        Arc::new(TestEnv::default()) as Arc<dyn Env>,
        ManifestSigner::from_seed([7u8; 32], "test-key"),
    );
    (rec, obs)
}

/// A little traffic through a session: it fails once the session must stop.
async fn exchange(session: &SessionHandle) -> std::io::Result<()> {
    let (mut client, server) = tokio::io::duplex(1 << 16);
    let mut io = session.wrap_connection(server);
    client.write_all(b"hello").await?;
    let mut got = [0u8; 5];
    io.read_exact(&mut got).await?;
    io.write_all(b"world").await?;
    client.read_exact(&mut got).await?;
    Ok(())
}

async fn traffic(session: &SessionHandle) {
    exchange(session).await.unwrap();
}

async fn one_session(rec: &Recorder) -> Result<FinishedSession, RecorderError> {
    let session = rec.start_session(ConnInfo::for_test());
    traffic(&session).await;
    session.finish().await
}

#[tokio::test]
async fn a_failed_final_capture_write_fails_closed() {
    for at_commit in [false, true] {
        let sink = FailingSink::default();
        sink.at_commit.store(at_commit, Ordering::Release);
        let (rec, obs) = recorder_on(Arc::new(sink.clone()), FailurePolicy::FailClosed);
        assert!(!rec.capture_lost());

        sink.fail(&["application/x-pcapng"]);
        let session = rec.start_session(ConnInfo::for_test());
        traffic(&session).await;
        // Nothing failed while the session ran: without spilling there is nothing to write.
        assert!(!session.must_stop(), "at_commit={at_commit}");
        let err = session.finish().await.expect_err("the capture was lost");
        let RecorderError::CaptureLost { finished, lost } = err else {
            panic!("{err}");
        };
        assert_eq!(lost, ["wire.pcapng"]);
        // The manifest is stored and says what is missing.
        let m = &finished.manifest;
        assert!(m.artifacts.iter().all(|a| a.name != "wire.pcapng"));
        assert!(
            m.storage_failures
                .iter()
                .any(|f| f.operation == "store wire.pcapng"),
            "{:?}",
            m.storage_failures
        );
        assert!(sink.inner.get(&finished.manifest_sha256).is_some());
        assert!(rec.capture_lost());

        // The next session is told to stop before it is served.
        sink.fail(&[]);
        let session = rec.start_session(ConnInfo::for_test());
        assert!(session.must_stop());
        let mut signal = session.stop_signal();
        assert!(signal.is_set());
        signal.wait().await;
        // Its recorded stream refuses to carry anything.
        assert!(exchange(&session).await.is_err());
        // It is sealed all the same, and storing it whole clears the state.
        let done = session.finish().await.expect("stored whole");
        assert!(
            done.manifest
                .storage_failures
                .iter()
                .any(|f| f.operation == "start session")
        );
        assert!(!rec.capture_lost());
        let session = rec.start_session(ConnInfo::for_test());
        assert!(!session.must_stop());
        session.finish().await.unwrap();

        let failures = obs
            .events()
            .into_iter()
            .filter(|e| matches!(e, RecorderEvent::StorageFailure { .. }))
            .count();
        assert_eq!(failures, 2, "the lost capture, then the refused session");
    }
}

#[tokio::test]
async fn a_failed_manifest_write_fails_closed_and_stays_until_storage_returns() {
    let sink = FailingSink::default();
    let (rec, _obs) = recorder_on(Arc::new(sink.clone()), FailurePolicy::FailClosed);
    sink.fail(&["application/json"]);
    assert!(matches!(
        one_session(&rec).await,
        Err(RecorderError::Storage(_))
    ));
    assert!(rec.capture_lost());
    // Still broken: the refused session does not clear it.
    let session = rec.start_session(ConnInfo::for_test());
    assert!(session.must_stop());
    assert!(session.finish().await.is_err());
    assert!(rec.capture_lost());
    sink.fail(&[]);
    // Storage is back: the next session is still refused, and storing it clears the state.
    let session = rec.start_session(ConnInfo::for_test());
    assert!(session.must_stop());
    session.finish().await.unwrap();
    assert!(!rec.capture_lost());
    one_session(&rec).await.unwrap();
}

#[tokio::test]
async fn a_dropped_session_that_cannot_be_written_fails_closed() {
    let sink = FailingSink::default();
    let (rec, obs) = recorder_on(Arc::new(sink.clone()), FailurePolicy::FailClosed);
    sink.fail(&["application/x-pcapng"]);
    let session = rec.start_session(ConnInfo::for_test());
    traffic(&session).await;
    drop(session);
    for _ in 0..1000 {
        if rec.capture_lost() {
            break;
        }
        tokio::task::yield_now().await;
    }
    assert!(rec.capture_lost(), "{:?}", obs.events());
}

/// A session that lost what it had spilled is not stored whole: storing what is left of it
/// does not end the fail-closed state an earlier loss set.
#[tokio::test]
async fn a_session_that_lost_spilled_content_does_not_clear_the_state() {
    let sink = FailingSink::default();
    let (rec, _obs) = recorder_on(Arc::new(sink.clone()), FailurePolicy::FailClosed);

    let spilled = rec.start_session(ConnInfo::for_test());
    traffic(&spilled).await;
    spilled.spill().await.unwrap();
    let mut late = ConnInfo::for_test();
    late.peer = "198.18.0.9:4000".parse().unwrap();
    let other = rec.start_session(late);
    traffic(&other).await;

    // Storage fails: a later spill of the first session, and the final write of the second.
    traffic(&spilled).await;
    sink.down.lock().push("application/x-pcapng");
    assert!(spilled.spill().await.is_err());
    assert!(matches!(
        other.finish().await,
        Err(RecorderError::CaptureLost { .. })
    ));
    assert!(rec.capture_lost());
    sink.down.lock().clear();

    // What is left of the first is stored, but its capture is not whole.
    let done = spilled.finish().await.unwrap();
    assert!(!done.manifest.storage_failures.is_empty());
    let wire = done
        .manifest
        .artifacts
        .iter()
        .find(|a| a.name == "wire.pcapng")
        .expect("wire capture");
    assert!(wire.truncated);
    assert!(
        rec.capture_lost(),
        "the state was cleared by a lossy session"
    );

    // A session stored whole clears it.
    let session = rec.start_session(ConnInfo::for_test());
    assert!(session.must_stop());
    session.finish().await.unwrap();
    assert!(!rec.capture_lost());
}

/// A session whose upload body was lost is not stored whole either: finishing it, with its
/// captures, after the store is back does not end the fail-closed state.
#[tokio::test]
async fn a_session_that_lost_a_body_does_not_clear_the_state() {
    // The body's upload cannot start, or fails on a write or at its commit.
    for stage in ["begin", "write", "commit"] {
        let sink = FailingSink::default();
        let (rec, _obs) = recorder_on(Arc::new(sink.clone()), FailurePolicy::FailClosed);

        let lossy = rec.start_session(ConnInfo::for_test());
        traffic(&lossy).await;
        let mut late = ConnInfo::for_test();
        late.peer = "198.18.0.9:4000".parse().unwrap();
        let other = rec.start_session(late);
        traffic(&other).await;

        let meta = BodyMeta::new(BodyRole::Upload);
        let body = "application/octet-stream";
        match stage {
            "begin" => {
                sink.no_begin.store(true, Ordering::Release);
                assert!(lossy.store_body(meta, b"uploaded bytes").await.is_err());
                sink.no_begin.store(false, Ordering::Release);
            }
            "write" => {
                let mut writer = lossy.body_writer(meta).await.unwrap();
                writer.write(b"first half").await.unwrap();
                sink.down.lock().push(body);
                assert!(writer.write(b" second half").await.is_err());
            }
            _ => {
                let mut writer = lossy.body_writer(meta).await.unwrap();
                writer.write(b"all of it").await.unwrap();
                sink.down.lock().push(body);
                assert!(writer.finish().await.is_err());
            }
        }
        assert!(lossy.must_stop(), "{stage}");

        // Another session loses its captures and sets the state.
        sink.down.lock().push("application/x-pcapng");
        assert!(matches!(
            other.finish().await,
            Err(RecorderError::CaptureLost { .. })
        ));
        assert!(rec.capture_lost(), "{stage}");
        sink.down.lock().clear();

        let done = lossy.finish().await.unwrap();
        let names: Vec<&str> = done
            .manifest
            .artifacts
            .iter()
            .map(|a| a.name.as_str())
            .collect();
        assert_eq!(names, ["wire.pcapng"], "{stage}");
        assert!(rec.capture_lost(), "{stage}: cleared by a lossy session");

        // A session stored whole clears it.
        let session = rec.start_session(ConnInfo::for_test());
        assert!(session.must_stop());
        session.finish().await.unwrap();
        assert!(!rec.capture_lost(), "{stage}");
    }
}

/// A body still being written when the session finishes is named in the manifest; with a
/// wait configured, one that completes within it is stored.
#[tokio::test]
async fn a_body_still_being_written_at_finish_is_listed() {
    for wait_ms in [0u32, 30_000] {
        let cfg = RecorderConfig {
            body_finish_wait_ms: wait_ms,
            ..RecorderConfig::default()
        };
        let rec = Recorder::new(
            cfg,
            Arc::new(MemorySink::new()),
            Arc::new(NullObserver),
            Arc::new(TestEnv::default()) as Arc<dyn Env>,
            ManifestSigner::from_seed([7u8; 32], "test-key"),
        );
        let session = rec.start_session(ConnInfo::for_test());
        let mut body = session
            .body_writer(BodyMeta::new(BodyRole::Upload))
            .await
            .unwrap();
        body.write(b"half").await.unwrap();
        let (done, late) = tokio::join!(session.finish(), async {
            // Give the finish a turn to start waiting before the body completes.
            tokio::task::yield_now().await;
            if wait_ms > 0 {
                body.write(b" and the rest").await.unwrap();
                Some(body.finish().await)
            } else {
                None
            }
        });
        let m = done.unwrap().manifest;
        if wait_ms == 0 {
            assert_eq!(m.bodies_in_progress.len(), 1, "{:?}", m.bodies_in_progress);
            assert!(m.artifacts.iter().all(|a| a.name != "body-0001"));
        } else {
            late.unwrap().expect("stored in time");
            assert!(m.bodies_in_progress.is_empty());
            let stored = m.artifacts.iter().find(|a| a.name == "body-0001");
            assert_eq!(stored.expect("listed").size, 17);
        }
    }
}

#[tokio::test]
async fn under_continue_unrecorded_a_lost_capture_is_listed_and_nothing_stops() {
    let sink = FailingSink::default();
    let (rec, _obs) = recorder_on(Arc::new(sink.clone()), FailurePolicy::ContinueUnrecorded);
    sink.fail(&["application/x-pcapng"]);
    let done = one_session(&rec).await.expect("finish succeeds");
    assert!(!done.manifest.storage_failures.is_empty());
    assert!(!rec.capture_lost());
    assert!(!rec.start_session(ConnInfo::for_test()).must_stop());
}

/// A checkpoint store whose saves fail while `down`.
#[derive(Clone, Default)]
struct FlakyStore {
    inner: MemoryCheckpointStore,
    down: Arc<AtomicBool>,
}

impl CheckpointStore for FlakyStore {
    fn load(&self) -> BoxFuture<'_, Result<Option<ChainCheckpoint>, StorageError>> {
        self.inner.load()
    }

    fn save<'a>(
        &'a self,
        checkpoint: &'a ChainCheckpoint,
    ) -> BoxFuture<'a, Result<(), StorageError>> {
        if self.down.load(Ordering::Acquire) {
            return Box::pin(async { Err(broken()) });
        }
        self.inner.save(checkpoint)
    }
}

async fn checkpointed(
    store: &FlakyStore,
    sink: Arc<dyn ObjectSink>,
    source: &dyn ObjectSource,
) -> (Recorder, RecoveryReport) {
    let (chain, report) = recover_chain(store, source).await.unwrap();
    let rec = Recorder::with_checkpoint(
        RecorderConfig::default(),
        sink,
        Arc::new(NullObserver),
        Arc::new(TestEnv::default()) as Arc<dyn Env>,
        ManifestSigner::from_seed([7u8; 32], "test-key"),
        chain,
        Arc::new(store.clone()),
    );
    (rec, report)
}

/// Manifests stored while the checkpoint store was failing are found again after a restart,
/// and the chain goes on without reusing a sequence number.
async fn outage_then_restart(sink: Arc<dyn ObjectSink>, source: Arc<dyn ObjectSource>) {
    let store = FlakyStore::default();
    let mut manifests = Vec::new();
    let (rec, _) = checkpointed(&store, sink.clone(), source.as_ref()).await;
    manifests.push(one_session(&rec).await.unwrap().manifest);
    store.down.store(true, Ordering::Release);
    for _ in 0..2 {
        let done = one_session(&rec).await.expect("the manifest is stored");
        manifests.push(done.manifest);
    }
    // The checkpoint still stands at the first manifest.
    let saved = store.inner.get().unwrap();
    assert_eq!(saved.heads[0].sequence, 0);
    drop(rec);

    store.down.store(false, Ordering::Release);
    let (rec, report) = checkpointed(&store, sink, source.as_ref()).await;
    assert_eq!(report.advanced.len(), 1, "{report:?}");
    assert_eq!(report.advanced[0].sequence, 2);
    assert!(report.discarded.is_empty(), "{report:?}");
    assert_eq!(rec.chain_heads()[0].sequence, 2);
    manifests.push(one_session(&rec).await.unwrap().manifest);
    let head = verify_chain(&manifests, None).unwrap().unwrap();
    assert_eq!(head.sequence, 3);
}

#[tokio::test]
async fn manifests_stored_during_a_checkpoint_outage_are_recovered_from_memory() {
    let sink = MemorySink::new();
    outage_then_restart(Arc::new(sink.clone()), Arc::new(sink)).await;
}

#[tokio::test]
async fn manifests_stored_during_a_checkpoint_outage_are_recovered_from_a_directory() {
    let dir = tempfile::tempdir().unwrap();
    let sink = DirSink::open(dir.path(), true).await.unwrap();
    // A second handle on the same directory, as a restarted process would open it.
    let again = DirSink::open(dir.path(), true).await.unwrap();
    // A stray file among the heads is passed over.
    std::fs::create_dir_all(dir.path().join("chain-heads")).unwrap();
    std::fs::write(dir.path().join("chain-heads/stray.json"), b"not a head").unwrap();
    std::fs::write(
        dir.path().join("chain-heads/huge.json"),
        vec![b' '; 1 << 20],
    )
    .unwrap();
    outage_then_restart(Arc::new(sink), Arc::new(again)).await;
}

/// A recorded head is taken only if the stored manifests lead from it back to the head the
/// checkpoint holds.
#[tokio::test]
async fn a_recorded_head_that_does_not_follow_the_checkpoint_is_discarded() {
    let store = FlakyStore::default();
    let sink = MemorySink::new();
    let (rec, _) = checkpointed(&store, Arc::new(sink.clone()), &sink).await;
    let first = one_session(&rec).await.unwrap();
    drop(rec);
    let decoy = first.manifest.decoy_id.clone();

    // A manifest of a second, unrelated chain of the same decoy (sequence 1 of another
    // history), stored in the same object store.
    let other = FlakyStore::default();
    let (stranger, _) = checkpointed(&other, Arc::new(sink.clone()), &MemorySink::new()).await;
    let session = stranger.start_session(ConnInfo::for_test());
    let mut conn = ConnInfo::for_test();
    conn.peer = "198.18.0.9:4000".parse().unwrap();
    session.finish().await.unwrap();
    let second = stranger.start_session(conn).finish().await.unwrap();
    assert_eq!(second.manifest.chain.sequence, 1);
    assert_ne!(
        second.manifest.chain.prev_manifest_sha256,
        Some(first.manifest_sha256)
    );

    let mut forged = vec![
        // Not following.
        ChainHead {
            decoy_id: decoy.clone(),
            sequence: 1,
            manifest_sha256: second.manifest_sha256,
        },
        // Not stored.
        ChainHead {
            decoy_id: decoy.clone(),
            sequence: 1,
            manifest_sha256: Sha256Digest::of(b"nothing"),
        },
        // Stored, but under another sequence than claimed.
        ChainHead {
            decoy_id: decoy.clone(),
            sequence: 9,
            manifest_sha256: second.manifest_sha256,
        },
    ];
    while let Some(head) = forged.pop() {
        sink.record_chain_head(&head).await.unwrap();
        let (chain, report) = recover_chain(&store, &sink).await.unwrap();
        assert!(report.advanced.is_empty(), "{report:?}");
        assert_eq!(report.discarded.len(), 1, "{report:?}");
        assert_eq!(chain.head(&decoy).unwrap().sequence, 0);
    }
}

/// A recorded head farther from the checkpoint than recovery walks is not dropped, which
/// would start a second branch of the chain: recovery fails and nothing is saved.
#[tokio::test]
async fn a_head_too_far_to_follow_stops_recovery_instead_of_forking() {
    let store = FlakyStore::default();
    let sink = MemorySink::new();
    let (rec, _) = checkpointed(&store, Arc::new(sink.clone()), &sink).await;
    let mut manifests = vec![one_session(&rec).await.unwrap().manifest];
    store.down.store(true, Ordering::Release);
    for _ in 0..3 {
        manifests.push(one_session(&rec).await.unwrap().manifest);
    }
    drop(rec);
    store.down.store(false, Ordering::Release);
    let before = store.inner.get().unwrap();

    // Three manifests past the head, two walked.
    let err = recover_chain_within(&store, &sink, 2).await.unwrap_err();
    assert!(err.to_string().contains("sequence 3"), "{err}");
    assert_eq!(store.inner.get().unwrap(), before);

    // With enough to walk the chain goes on where it was.
    let (chain, report) = recover_chain_within(&store, &sink, 3).await.unwrap();
    assert_eq!(report.advanced.len(), 1, "{report:?}");
    assert!(!report.heads_unread);
    let (rec, _) = checkpointed(&store, Arc::new(sink.clone()), &sink).await;
    drop(chain);
    manifests.push(one_session(&rec).await.unwrap().manifest);
    assert_eq!(verify_chain(&manifests, None).unwrap().unwrap().sequence, 4);
}

#[tokio::test]
async fn more_recorded_heads_than_are_read_are_reported() {
    let store = FlakyStore::default();
    let sink = MemorySink::new();
    for n in 0..=MAX_RECORDED_HEADS {
        let head = ChainHead {
            decoy_id: format!("decoy-{n:05}"),
            sequence: 0,
            manifest_sha256: Sha256Digest::of(n.to_string().as_bytes()),
        };
        sink.record_chain_head(&head).await.unwrap();
    }
    let (_, report) = recover_chain(&store, &sink).await.unwrap();
    assert!(report.heads_unread);
    assert_eq!(report.discarded.len(), MAX_RECORDED_HEADS, "none is stored");
}

#[tokio::test]
async fn a_checkpoint_file_serves_one_recorder_at_a_time() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("chain.json");
    let sink = MemorySink::new();
    let store = Arc::new(FileCheckpointStore::new(&path, false));
    let (chain, _) = recover_chain(store.as_ref(), &sink).await.unwrap();
    let first = Recorder::with_checkpoint(
        RecorderConfig::default(),
        Arc::new(sink.clone()),
        Arc::new(NullObserver),
        Arc::new(TestEnv::default()) as Arc<dyn Env>,
        ManifestSigner::from_seed([7u8; 32], "test-key"),
        chain,
        store.clone(),
    );
    one_session(&first).await.unwrap();
    let written = std::fs::read(&path).unwrap();

    // A second recorder on the same file is refused at start-up, even through the same
    // store value, and reading the checkpoint is not.
    for second in [FileCheckpointStore::new(&path, false), (*store).clone()] {
        let err = recover_chain(&second, &sink).await.expect_err("refused");
        assert!(err.to_string().contains("in use"), "{err}");
        assert!(second.load().await.unwrap().is_some());
    }
    // One given a chain built elsewhere never writes the file.
    let obs = MemoryObserver::new(100);
    let intruder = Recorder::with_checkpoint(
        RecorderConfig::default(),
        Arc::new(sink.clone()),
        Arc::new(obs.clone()),
        Arc::new(TestEnv::default()) as Arc<dyn Env>,
        ManifestSigner::from_seed([7u8; 32], "test-key"),
        ManifestChain::new(),
        Arc::new(FileCheckpointStore::new(&path, false)),
    );
    assert!(intruder.save_checkpoint().await.is_err());
    one_session(&intruder).await.unwrap();
    assert_eq!(std::fs::read(&path).unwrap(), written);
    assert!(obs.events().iter().any(
        |e| matches!(e, RecorderEvent::StorageFailure { operation, .. }
            if operation.starts_with("checkpoint"))
    ));

    // Dropping the recorder gives the file up.
    drop(first);
    recover_chain(&FileCheckpointStore::new(&path, false), &sink)
        .await
        .expect("free again");
}

/// Run by `the_claim_of_a_killed_process_is_released` in a process of its own.
#[tokio::test]
async fn claim_holder_process() {
    let Ok(path) = std::env::var("RSH_RECORDER_CLAIM_PATH") else {
        return;
    };
    let store = FileCheckpointStore::new(path, false);
    let _claim = store.claim().unwrap();
    println!("claimed");
    std::thread::sleep(std::time::Duration::from_secs(60));
}

/// The claim is a lock of the operating system: it holds across processes and a killed
/// process leaves none behind.
#[test]
fn the_claim_of_a_killed_process_is_released() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("chain.json");
    let mut child = Command::new(std::env::current_exe().unwrap())
        .args([
            "claim_holder_process",
            "--exact",
            "--nocapture",
            "--test-threads=1",
        ])
        .env("RSH_RECORDER_CLAIM_PATH", &path)
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut out = BufReader::new(child.stdout.take().unwrap());
    let mut line = String::new();
    loop {
        line.clear();
        assert!(
            out.read_line(&mut line).unwrap() > 0,
            "the child ended early"
        );
        if line.contains("claimed") {
            break;
        }
    }
    let store = FileCheckpointStore::new(&path, false);
    let refused = store.claim();
    child.kill().unwrap();
    child.wait().unwrap();
    assert!(refused.is_err(), "held by the other process");
    assert!(
        store.claim().unwrap().is_some(),
        "released with the process"
    );
}
